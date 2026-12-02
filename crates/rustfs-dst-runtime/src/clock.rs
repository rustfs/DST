// Copyright 2026 RustFS Team
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Deterministic and production clock abstractions for RustFS.
//!
//! All wall-clock reads (`SystemTime`), monotonic timestamps (`Instant`),
//! lease expiration checks, retry backoffs, and sleep timers in RustFS should
//! flow through [`Clock`] rather than calling `std::time` or `tokio::time`
//! directly.

use async_trait::async_trait;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Notify;

/// Monotonic virtual or real timestamp expressed as nanoseconds since an
/// arbitrary epoch (process start in production, zero in simulation).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SimInstant(pub u64);

impl SimInstant {
    pub const ZERO: Self = Self(0);

    pub fn from_millis(ms: u64) -> Self {
        Self(ms.saturating_mul(1_000_000))
    }

    pub fn as_millis(self) -> u64 {
        self.0 / 1_000_000
    }

    pub fn checked_add(self, dur: Duration) -> Option<Self> {
        let nanos = u64::try_from(dur.as_nanos()).ok()?;
        self.0.checked_add(nanos).map(Self)
    }

    pub fn saturating_add(self, dur: Duration) -> Self {
        let nanos = u64::try_from(dur.as_nanos()).unwrap_or(u64::MAX);
        Self(self.0.saturating_add(nanos))
    }

    pub fn saturating_duration_since(self, earlier: Self) -> Duration {
        Duration::from_nanos(self.0.saturating_sub(earlier.0))
    }
}

/// Unified time abstraction replacing direct `std::time` and `tokio::time`
/// usage inside RustFS.
#[async_trait]
pub trait Clock: Send + Sync + std::fmt::Debug {
    /// Current wall-clock time (may jump forward or backward under clock skew).
    fn now_system(&self) -> SystemTime;

    /// Current monotonic instant (never moves backward on a single node).
    fn now_instant(&self) -> SimInstant;

    /// Wall-clock milliseconds since UNIX epoch.
    fn now_unix_ms(&self) -> i64 {
        match self.now_system().duration_since(UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
            Err(e) => -(i64::try_from(e.duration().as_millis()).unwrap_or(i64::MAX)),
        }
    }

    /// Suspend the caller for `duration` according to this clock.
    async fn sleep(&self, duration: Duration);
}

/// Production [`Clock`] backed by `std::time` and `tokio::time`.
#[derive(Debug)]
pub struct RealClock {
    origin: std::time::Instant,
}

impl Default for RealClock {
    fn default() -> Self {
        Self::new()
    }
}

impl RealClock {
    pub fn new() -> Self {
        Self {
            origin: std::time::Instant::now(),
        }
    }
}

#[async_trait]
impl Clock for RealClock {
    fn now_system(&self) -> SystemTime {
        SystemTime::now()
    }

    fn now_instant(&self) -> SimInstant {
        let nanos = u64::try_from(self.origin.elapsed().as_nanos()).unwrap_or(u64::MAX);
        SimInstant(nanos)
    }

    async fn sleep(&self, duration: Duration) {
        tokio::time::sleep(duration).await;
    }
}

#[derive(Debug)]
struct SimClockInner {
    /// Base simulated wall-clock epoch in milliseconds since UNIX_EPOCH.
    base_unix_ms: i64,
    /// Global simulated monotonic time in nanoseconds.
    now_ns: u64,
    /// Optional per-node wall-clock skew in milliseconds (can be negative).
    node_skew_ms: BTreeMap<String, i64>,
    /// Optional per-node monotonic drift multiplier in parts-per-million
    /// relative to 1_000_000 (e.g., +50_000 = 5% fast, -50_000 = 5% slow).
    node_drift_ppm: BTreeMap<String, i64>,
    /// Incrementally accumulated per-node monotonic nanoseconds so changing or
    /// clearing `node_drift_ppm` never causes a monotonic clock to jump backward.
    node_accumulated_ns: BTreeMap<String, u64>,
    /// Wake-up waiters for global clock indexed by deadline instant.
    waiters: BTreeMap<u64, Vec<Arc<Notify>>>,
    /// Wake-up waiters for node-scoped clocks indexed by `(node_id -> node_deadline_ns)`.
    node_waiters: BTreeMap<String, BTreeMap<u64, Vec<Arc<Notify>>>>,
}

/// Deterministic virtual clock with per-node clock skew, step jumps, and
/// monotonic drift injection.
///
/// Time only advances when [`SimClock::advance`] or [`SimClock::advance_to`]
/// is called by the simulator driver (or when `auto_advance` is enabled for
/// lightweight unit tests).
#[derive(Clone, Debug)]
pub struct SimClock {
    inner: Arc<Mutex<SimClockInner>>,
    node_id: Option<String>,
    auto_advance: bool,
}

// Invert the clamped drift rate, rounding up to the first global instant at
// which the node clock can reach a local deadline.
fn global_duration_ns(local_ns: u64, ppm: i64) -> u64 {
    let rate = (1_000_000 + ppm) as u128;
    u64::try_from((u128::from(local_ns) * 1_000_000).div_ceil(rate)).unwrap_or(u64::MAX)
}

impl SimClock {
    const MAX_DRIFT_PPM: i64 = 500_000;

    /// Earliest global duration in which a peer clock can exhaust the given TTL.
    pub fn minimum_global_ttl(ttl: Duration) -> Duration {
        let fastest = (1_000_000 + Self::MAX_DRIFT_PPM) as u128;
        let ns = ttl.as_nanos() * 1_000_000 / fastest;
        Duration::from_nanos(u64::try_from(ns).unwrap_or(u64::MAX))
    }

    /// Fixed default simulation epoch: `2026-01-01T00:00:00Z` in milliseconds.
    pub const DEFAULT_EPOCH_MS: i64 = 1_767_225_600_000;

    /// Create a new deterministic simulation clock starting at `DEFAULT_EPOCH_MS`.
    pub fn new() -> Self {
        Self::with_epoch_ms(Self::DEFAULT_EPOCH_MS)
    }

    /// Create a new simulation clock starting at an explicit UNIX millisecond epoch.
    pub fn with_epoch_ms(base_unix_ms: i64) -> Self {
        Self {
            inner: Arc::new(Mutex::new(SimClockInner {
                base_unix_ms,
                now_ns: 0,
                node_skew_ms: BTreeMap::new(),
                node_drift_ppm: BTreeMap::new(),
                node_accumulated_ns: BTreeMap::new(),
                waiters: BTreeMap::new(),
                node_waiters: BTreeMap::new(),
            })),
            node_id: None,
            auto_advance: false,
        }
    }

    /// Enable automatic instant advancement on [`Clock::sleep`], useful for
    /// single-threaded sequential simulation drivers without a separate ticker task.
    pub fn with_auto_advance(mut self, enabled: bool) -> Self {
        self.auto_advance = enabled;
        self
    }

    /// Derive a node-scoped clock view sharing the same global timeline while
    /// applying that node's injected wall-clock skew and monotonic drift.
    pub fn for_node(&self, node_id: impl Into<String>) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            node_id: Some(node_id.into()),
            auto_advance: self.auto_advance,
        }
    }

    /// Inject a wall-clock skew (in milliseconds; positive = ahead, negative = behind)
    /// for a specific node.
    pub fn set_node_skew_ms(&self, node_id: impl Into<String>, skew_ms: i64) {
        let mut inner = self.inner.lock().expect("SimClock lock poisoned");
        inner.node_skew_ms.insert(node_id.into(), skew_ms);
    }

    /// Inject a monotonic clock drift in parts-per-million for a node
    /// (clamped to `[-500_000, +500_000]`).
    pub fn set_node_drift_ppm(&self, node_id: impl Into<String>, drift_ppm: i64) {
        let mut inner = self.inner.lock().expect("SimClock lock poisoned");
        let id = node_id.into();
        let cur_ns = inner.now_ns;
        inner
            .node_accumulated_ns
            .entry(id.clone())
            .or_insert(cur_ns);
        inner.node_drift_ppm.insert(
            id,
            drift_ppm.clamp(-Self::MAX_DRIFT_PPM, Self::MAX_DRIFT_PPM),
        );
    }

    /// Reset all injected skews and drifts across all nodes without moving any
    /// node's accumulated monotonic instant backward.
    pub fn clear_faults(&self) {
        let mut inner = self.inner.lock().expect("SimClock lock poisoned");
        inner.node_skew_ms.clear();
        inner.node_drift_ppm.clear();
    }

    /// Advance simulated time by `delta` and wake any timers whose deadline has passed.
    pub fn advance(&self, delta: Duration) {
        let delta_ns = u64::try_from(delta.as_nanos()).unwrap_or(u64::MAX);
        let to_wake = {
            let mut inner = self.inner.lock().expect("SimClock lock poisoned");
            inner.now_ns = inner.now_ns.saturating_add(delta_ns);
            let drifts = inner.node_drift_ppm.clone();
            let mut updated_nodes = Vec::with_capacity(inner.node_accumulated_ns.len());
            for (id, acc_ns) in &mut inner.node_accumulated_ns {
                let ppm = drifts.get(id).copied().unwrap_or(0);
                let scaled = (delta_ns as i128) * (1_000_000 + i128::from(ppm)) / 1_000_000;
                let step = u64::try_from(scaled.max(0)).unwrap_or(u64::MAX);
                *acc_ns = acc_ns.saturating_add(step);
                updated_nodes.push((id.clone(), *acc_ns));
            }
            let now = inner.now_ns;
            let ready_keys: Vec<u64> = inner.waiters.range(..=now).map(|(&k, _)| k).collect();
            let mut wakes = Vec::new();
            for key in ready_keys {
                if let Some(list) = inner.waiters.remove(&key) {
                    wakes.extend(list);
                }
            }
            for (id, node_now) in updated_nodes {
                if let Some(node_map) = inner.node_waiters.get_mut(&id) {
                    let ready: Vec<u64> = node_map.range(..=node_now).map(|(&k, _)| k).collect();
                    for key in ready {
                        if let Some(list) = node_map.remove(&key) {
                            wakes.extend(list);
                        }
                    }
                }
            }
            wakes
        };
        for notify in to_wake {
            notify.notify_waiters();
        }
    }

    /// Advance simulated time directly to `target` if `target` is in the future.
    pub fn advance_to(&self, target: SimInstant) {
        let current = self.global_instant();
        if target > current {
            self.advance(target.saturating_duration_since(current));
        }
    }

    /// Read the unskewed global monotonic instant.
    pub fn global_instant(&self) -> SimInstant {
        let inner = self.inner.lock().expect("SimClock lock poisoned");
        SimInstant(inner.now_ns)
    }

    /// Return the earliest scheduled timer deadline, if any task is parked in [`Clock::sleep`].
    pub fn next_waiter_deadline(&self) -> Option<SimInstant> {
        let inner = self.inner.lock().expect("SimClock lock poisoned");
        let global = inner.waiters.keys().next().copied();
        let nodes = inner.node_waiters.iter().filter_map(|(id, waiters)| {
            let (&local_deadline, _) = waiters.first_key_value()?;
            let local_now = inner.node_accumulated_ns[id];
            let ppm = inner.node_drift_ppm.get(id).copied().unwrap_or(0);
            Some(inner.now_ns.saturating_add(global_duration_ns(
                local_deadline.saturating_sub(local_now),
                ppm,
            )))
        });
        global.into_iter().chain(nodes).min().map(SimInstant)
    }

    /// Return total number of sleeping tasks currently registered on this virtual clock.
    pub fn pending_waiters(&self) -> usize {
        let inner = self.inner.lock().expect("SimClock lock poisoned");
        inner
            .waiters
            .values()
            .chain(inner.node_waiters.values().flat_map(|map| map.values()))
            .map(Vec::len)
            .sum()
    }

    /// Advance the virtual clock directly to the earliest pending waiter deadline
    /// (if any) and wake all tasks scheduled for that instant.
    pub fn advance_to_next_waiter(&self) -> Option<SimInstant> {
        let next = self.next_waiter_deadline()?;
        self.advance_to(next);
        Some(next)
    }

    /// Deterministically drive concurrent tasks parked on this virtual clock
    /// (with `auto_advance = false`) inside a single-threaded Tokio runtime until
    /// `done()` returns `true` or `max_virtual_dur` of virtual time has elapsed.
    ///
    /// Returns `true` if `done()` was reached within the virtual time budget.
    pub async fn drive_until<F>(&self, max_virtual_dur: Duration, mut done: F) -> bool
    where
        F: FnMut() -> bool,
    {
        const DRAIN_YIELDS_PER_TICK: usize = 32;
        const STALL_RECOVERY_YIELDS: usize = 512;
        const MAX_DRIVE_STEPS: usize = 1_000_000;

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            assert_eq!(
                handle.runtime_flavor(),
                tokio::runtime::RuntimeFlavor::CurrentThread,
                "SimClock::drive_until requires a single-threaded (current_thread) Tokio runtime"
            );
        }

        let limit = self.global_instant().saturating_add(max_virtual_dur);
        for _step in 0..MAX_DRIVE_STEPS {
            // Drain runnable tasks deterministically before advancing virtual time.
            for _ in 0..DRAIN_YIELDS_PER_TICK {
                if done() {
                    return true;
                }
                tokio::task::yield_now().await;
            }
            if done() {
                return true;
            }

            let next = match self.next_waiter_deadline() {
                Some(deadline) => deadline,
                None => {
                    // Tasks may be cascading through multi-hop JoinSets or Notify queues
                    // (>16 polls) before registering their next SimClock timer.
                    let mut late_deadline = None;
                    for _ in 0..STALL_RECOVERY_YIELDS {
                        if done() {
                            return true;
                        }
                        tokio::task::yield_now().await;
                        if let Some(d) = self.next_waiter_deadline() {
                            late_deadline = Some(d);
                            break;
                        }
                    }
                    let Some(d) = late_deadline else {
                        return done();
                    };
                    d
                }
            };

            if next > limit {
                self.advance_to(limit);
                for _ in 0..DRAIN_YIELDS_PER_TICK {
                    if done() {
                        return true;
                    }
                    tokio::task::yield_now().await;
                }
                return done();
            }

            if next <= self.global_instant() {
                // Flush any waiter registered at or behind `now_ns`.
                self.advance(Duration::ZERO);
            } else {
                self.advance_to(next);
            }
        }
        done()
    }

    fn effective_instant(&self, inner: &SimClockInner) -> SimInstant {
        let ns = self
            .node_id
            .as_ref()
            .and_then(|id| inner.node_accumulated_ns.get(id).copied())
            .unwrap_or(inner.now_ns);
        SimInstant(ns)
    }
}

impl Default for SimClock {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Clock for SimClock {
    fn now_system(&self) -> SystemTime {
        let inner = self.inner.lock().expect("SimClock lock poisoned");
        let elapsed_ms = i64::try_from(self.effective_instant(&inner).as_millis()).unwrap_or(0);
        let skew_ms = self
            .node_id
            .as_ref()
            .and_then(|id| inner.node_skew_ms.get(id).copied())
            .unwrap_or(0);
        let total_ms = inner
            .base_unix_ms
            .saturating_add(elapsed_ms)
            .saturating_add(skew_ms);
        if total_ms >= 0 {
            UNIX_EPOCH + Duration::from_millis(total_ms as u64)
        } else {
            UNIX_EPOCH
                .checked_sub(Duration::from_millis(total_ms.unsigned_abs()))
                .unwrap_or(UNIX_EPOCH)
        }
    }

    fn now_instant(&self) -> SimInstant {
        let inner = self.inner.lock().expect("SimClock lock poisoned");
        self.effective_instant(&inner)
    }

    async fn sleep(&self, duration: Duration) {
        if duration.is_zero() {
            return;
        }
        let delta_ns = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        if self.auto_advance {
            let global_delta = if let Some(node_id) = &self.node_id {
                let ppm = {
                    let mut inner = self.inner.lock().expect("SimClock lock poisoned");
                    let cur = inner.now_ns;
                    inner
                        .node_accumulated_ns
                        .entry(node_id.clone())
                        .or_insert(cur);
                    inner.node_drift_ppm.get(node_id).copied().unwrap_or(0)
                };
                Duration::from_nanos(global_duration_ns(delta_ns, ppm))
            } else {
                duration
            };
            self.advance(global_delta);
            return;
        }
        // Register interest before checking the deadline. `Notify::notified`
        // drops a `notify_waiters` that arrives before the future is polled,
        // which previously hung the sleeper if `advance` won that race.
        let notify = Arc::new(Notify::new());
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        {
            let mut inner = self.inner.lock().expect("SimClock lock poisoned");
            if let Some(node_id) = &self.node_id {
                let global_now = inner.now_ns;
                let node_now = *inner
                    .node_accumulated_ns
                    .entry(node_id.clone())
                    .or_insert(global_now);
                let deadline = node_now.saturating_add(delta_ns);
                if node_now >= deadline {
                    return;
                }
                inner
                    .node_waiters
                    .entry(node_id.clone())
                    .or_default()
                    .entry(deadline)
                    .or_default()
                    .push(Arc::clone(&notify));
            } else {
                let deadline = inner.now_ns.saturating_add(delta_ns);
                if inner.now_ns >= deadline {
                    return;
                }
                inner
                    .waiters
                    .entry(deadline)
                    .or_default()
                    .push(Arc::clone(&notify));
            }
        }
        notified.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sim_clock_skew_and_drift_are_deterministic() {
        let clock = SimClock::new();
        let n1 = clock.for_node("n1");
        let n2 = clock.for_node("n2");

        clock.set_node_skew_ms("n2", 5_000);
        clock.set_node_drift_ppm("n1", 100_000); // +10% fast

        clock.advance(Duration::from_secs(10));
        assert_eq!(n1.now_instant().as_millis(), 11_000);
        assert_eq!(n2.now_instant().as_millis(), 10_000);
        assert_eq!(n2.now_unix_ms() - n1.now_unix_ms(), 4_000);
    }

    #[tokio::test]
    async fn sim_clock_wakes_sleepers_on_advance() {
        let clock = SimClock::new();
        let c2 = clock.clone();
        let handle = tokio::spawn(async move {
            c2.sleep(Duration::from_secs(3)).await;
            c2.now_instant().as_millis()
        });
        tokio::task::yield_now().await;
        clock.advance(Duration::from_secs(2));
        tokio::task::yield_now().await;
        assert!(!handle.is_finished());
        clock.advance(Duration::from_secs(1));
        let finished_ms = handle.await.unwrap();
        assert_eq!(finished_ms, 3_000);
    }

    #[test]
    fn clearing_drift_never_moves_monotonic_clock_backward() {
        let clock = SimClock::new();
        let n1 = clock.for_node("n1");
        clock.set_node_drift_ppm("n1", 100_000);
        clock.advance(Duration::from_secs(10));
        let before_clear = n1.now_instant();
        assert_eq!(before_clear.as_millis(), 11_000);

        clock.clear_faults();
        let after_clear = n1.now_instant();
        assert_eq!(after_clear, before_clear);

        clock.advance(Duration::from_secs(5));
        assert_eq!(n1.now_instant().as_millis(), 16_000);
    }

    #[tokio::test]
    async fn node_clock_sleep_scales_with_monotonic_drift() {
        let clock = SimClock::new();
        let fast = clock.for_node("fast");
        let slow = clock.for_node("slow");
        clock.set_node_drift_ppm("fast", 100_000); // +10% fast: 11s local in 10s global
        clock.set_node_drift_ppm("slow", -200_000); // -20% slow: 8s local in 10s global

        let fast_clone = fast.clone();
        let h_fast = tokio::spawn(async move {
            fast_clone.sleep(Duration::from_secs(11)).await;
            fast_clone.now_instant().as_millis()
        });
        let slow_clone = slow.clone();
        let h_slow = tokio::spawn(async move {
            slow_clone.sleep(Duration::from_secs(8)).await;
            slow_clone.now_instant().as_millis()
        });
        tokio::task::yield_now().await;

        clock.advance(Duration::from_secs(9));
        tokio::task::yield_now().await;
        assert!(!h_fast.is_finished());
        assert!(!h_slow.is_finished());

        clock.advance(Duration::from_secs(1));
        assert_eq!(h_fast.await.unwrap(), 11_000);
        assert_eq!(h_slow.await.unwrap(), 8_000);

        // Auto-advance node sleep also scales global time by drift rate.
        let auto = SimClock::new().with_auto_advance(true);
        let auto_fast = auto.for_node("n1");
        auto.set_node_drift_ppm("n1", 100_000);
        auto_fast.sleep(Duration::from_secs(11)).await;
        assert_eq!(auto.global_instant().as_millis(), 10_000);
        assert_eq!(auto_fast.now_instant().as_millis(), 11_000);
    }

    #[tokio::test]
    async fn event_driver_tracks_pending_node_deadlines_when_drift_changes() {
        let clock = SimClock::new();
        let node = clock.for_node("slow");
        let task = tokio::spawn(async move { node.sleep(Duration::from_millis(10)).await });
        tokio::task::yield_now().await;
        assert_eq!(clock.pending_waiters(), 1);
        assert_eq!(
            clock.next_waiter_deadline(),
            Some(SimInstant::from_millis(10))
        );
        clock.set_node_drift_ppm("slow", -500_000);
        assert_eq!(
            clock.next_waiter_deadline(),
            Some(SimInstant::from_millis(20))
        );
        assert!(
            clock
                .drive_until(Duration::from_millis(20), || task.is_finished())
                .await
        );
        task.await.unwrap();
        assert_eq!(clock.pending_waiters(), 0);
        assert_eq!(clock.global_instant(), SimInstant::from_millis(20));
    }

    #[tokio::test]
    async fn discrete_event_driver_multiplexes_concurrent_sleepers() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let clock = SimClock::new(); // auto_advance = false
        let events = Arc::new(Mutex::new(Vec::new()));
        let done_count = Arc::new(AtomicUsize::new(0));

        let c1 = clock.clone();
        let e1 = Arc::clone(&events);
        let d1 = Arc::clone(&done_count);
        let t1 = tokio::spawn(async move {
            c1.sleep(Duration::from_millis(30)).await;
            e1.lock()
                .unwrap()
                .push(("t1", c1.global_instant().as_millis()));
            d1.fetch_add(1, Ordering::SeqCst);
        });

        let c2 = clock.clone();
        let e2 = Arc::clone(&events);
        let d2 = Arc::clone(&done_count);
        let t2 = tokio::spawn(async move {
            c2.sleep(Duration::from_millis(10)).await;
            e2.lock()
                .unwrap()
                .push(("t2", c2.global_instant().as_millis()));
            c2.sleep(Duration::from_millis(40)).await;
            e2.lock()
                .unwrap()
                .push(("t2", c2.global_instant().as_millis()));
            d2.fetch_add(1, Ordering::SeqCst);
        });

        let completed = clock
            .drive_until(Duration::from_secs(1), || {
                done_count.load(Ordering::SeqCst) == 2
            })
            .await;
        assert!(completed);
        t1.await.unwrap();
        t2.await.unwrap();
        assert_eq!(
            *events.lock().unwrap(),
            vec![("t2", 10), ("t1", 30), ("t2", 50)]
        );
    }

    #[tokio::test]
    async fn drive_until_survives_deep_async_hop_chains_before_timer_registration() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let clock = SimClock::new();
        let finished = Arc::new(AtomicBool::new(false));
        let c_task = clock.clone();
        let f_task = Arc::clone(&finished);

        let handle = tokio::spawn(async move {
            // Perform 64 cooperative async hops (> old 16-yield limit) before sleeping on SimClock.
            for _ in 0..64 {
                tokio::task::yield_now().await;
            }
            c_task.sleep(Duration::from_millis(25)).await;
            f_task.store(true, Ordering::SeqCst);
        });

        let ok = clock
            .drive_until(Duration::from_secs(1), || finished.load(Ordering::SeqCst))
            .await;
        assert!(
            ok,
            "drive_until exited prematurely before deep hop chain parked"
        );
        handle.await.unwrap();
        assert_eq!(clock.global_instant().as_millis(), 25);
    }
}
