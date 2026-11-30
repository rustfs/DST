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
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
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
struct WaiterEntry {
    node_id: Option<String>,
    /// Target monotonic instant on `node_id`'s clock (or global clock when `None`).
    local_deadline_ns: u64,
    notify: Arc<Notify>,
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
    /// Sub-nanosecond fractional remainder (in parts of `1_000_000`) per node so
    /// small ticks preserve exact drift rate.
    node_drift_rem: BTreeMap<String, i128>,
    /// Nodes currently experiencing a stop-the-world (SIGSTOP / GC / kernel) pause.
    paused_nodes: BTreeSet<String>,
    /// Waiters blocked on a paused node resuming.
    resume_waiters: BTreeMap<String, Vec<Arc<Notify>>>,
    /// Monotonic waiter identifier for deterministic registration & cancellation cleanup.
    next_waiter_id: u64,
    /// Active sleep waiters keyed by waiter ID.
    waiters: BTreeMap<u64, WaiterEntry>,
}

impl SimClockInner {
    fn effective_ns(&self, node_id: Option<&str>) -> u64 {
        node_id
            .and_then(|id| self.node_accumulated_ns.get(id).copied())
            .unwrap_or(self.now_ns)
    }

    fn drift_ppm(&self, node_id: Option<&str>) -> i64 {
        node_id
            .and_then(|id| self.node_drift_ppm.get(id).copied())
            .unwrap_or(0)
    }

    fn ready_waiters(&mut self) -> Vec<Arc<Notify>> {
        let ready_ids: Vec<u64> = self
            .waiters
            .iter()
            .filter_map(|(&id, entry)| {
                let current = self.effective_ns(entry.node_id.as_deref());
                (current >= entry.local_deadline_ns).then_some(id)
            })
            .collect();
        let mut wakes = Vec::with_capacity(ready_ids.len());
        for id in ready_ids {
            if let Some(entry) = self.waiters.remove(&id) {
                wakes.push(entry.notify);
            }
        }
        wakes
    }

    fn next_global_delta_ns(&self) -> Option<u64> {
        let mut min_delta: Option<u64> = None;
        for entry in self.waiters.values() {
            let current = self.effective_ns(entry.node_id.as_deref());
            if current >= entry.local_deadline_ns {
                return Some(0);
            }
            let remaining_local = entry.local_deadline_ns - current;
            let rate = 1_000_000i128 + i128::from(self.drift_ppm(entry.node_id.as_deref()));
            let rem = entry
                .node_id
                .as_deref()
                .and_then(|id| self.node_drift_rem.get(id).copied())
                .unwrap_or(0);
            // Solve `ceil((remaining_local * 1_000_000 - rem) / rate)`.
            let numerator = (i128::from(remaining_local) * 1_000_000 - rem).max(1);
            let global_needed = ((numerator + rate - 1) / rate).max(1);
            let delta = u64::try_from(global_needed).unwrap_or(u64::MAX);
            min_delta = Some(match min_delta {
                Some(prev) => prev.min(delta),
                None => delta,
            });
        }
        min_delta
    }
}

struct WaiterGuard {
    inner: Arc<Mutex<SimClockInner>>,
    waiter_id: u64,
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.waiters.remove(&self.waiter_id);
        }
    }
}

/// Deterministic virtual clock with per-node clock skew, step jumps,
/// drift-accurate monotonic timers, node STW pause modeling, and discrete-event
/// time advancement.
///
/// Time only advances when [`SimClock::advance`], [`SimClock::advance_to`], or
/// [`SimClock::advance_to_next_waiter`] is called by the simulator driver (or
/// when `auto_advance` is enabled for lightweight sequential tests).
#[derive(Clone, Debug)]
pub struct SimClock {
    waiter_added: Arc<Notify>,
    inner: Arc<Mutex<SimClockInner>>,
    node_id: Option<String>,
    auto_advance: bool,
}

impl SimClock {
    const MAX_DRIFT_PPM: i64 = 500_000;

    /// Conservative global deadline for a lease granted after `start` on any
    /// supported monotonic clock, including a voter running at maximum drift.
    pub fn earliest_monotonic_expiry(start: SimInstant, ttl_ms: u64) -> SimInstant {
        let max_rate = (1_000_000 + Self::MAX_DRIFT_PPM) as u128;
        let global_ns = u128::from(ttl_ms) * 1_000_000 * 1_000_000 / max_rate;
        start.saturating_add(Duration::from_nanos(
            u64::try_from(global_ns).unwrap_or(u64::MAX),
        ))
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
            waiter_added: Arc::new(Notify::new()),
            inner: Arc::new(Mutex::new(SimClockInner {
                base_unix_ms,
                now_ns: 0,
                node_skew_ms: BTreeMap::new(),
                node_drift_ppm: BTreeMap::new(),
                node_accumulated_ns: BTreeMap::new(),
                node_drift_rem: BTreeMap::new(),
                paused_nodes: BTreeSet::new(),
                resume_waiters: BTreeMap::new(),
                next_waiter_id: 1,
                waiters: BTreeMap::new(),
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
            waiter_added: Arc::clone(&self.waiter_added),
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

    /// Simulate an OS reboot on `node_id`, resetting its local `CLOCK_MONOTONIC`
    /// to zero while leaving global time and other nodes unaffected.
    pub fn reset_node_monotonic(&self, node_id: impl Into<String>) {
        let mut inner = self.inner.lock().expect("SimClock lock poisoned");
        let id = node_id.into();
        inner.node_accumulated_ns.insert(id.clone(), 0);
        inner.node_drift_rem.insert(id, 0);
    }

    /// Pause or resume a node (modeling a SIGSTOP / GC STW / kernel stall).
    /// While paused, [`SimClock::wait_if_paused`] suspends until resumed while
    /// global cluster time continues advancing.
    pub fn set_node_paused(&self, node_id: impl Into<String>, paused: bool) {
        let id = node_id.into();
        let to_wake = {
            let mut inner = self.inner.lock().expect("SimClock lock poisoned");
            if paused {
                inner.paused_nodes.insert(id);
                Vec::new()
            } else {
                inner.paused_nodes.remove(&id);
                inner.resume_waiters.remove(&id).unwrap_or_default()
            }
        };
        for notify in to_wake {
            notify.notify_waiters();
        }
    }

    /// Return `true` if `node_id` is currently paused.
    pub fn is_node_paused(&self, node_id: &str) -> bool {
        let inner = self.inner.lock().expect("SimClock lock poisoned");
        inner.paused_nodes.contains(node_id)
    }

    /// Suspend if this node-scoped clock's node is currently paused.
    pub async fn wait_if_paused(&self) {
        let Some(node_id) = &self.node_id else {
            return;
        };
        loop {
            let notify = Arc::new(Notify::new());
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut inner = self.inner.lock().expect("SimClock lock poisoned");
                if !inner.paused_nodes.contains(node_id) {
                    return;
                }
                inner
                    .resume_waiters
                    .entry(node_id.clone())
                    .or_default()
                    .push(Arc::clone(&notify));
            }
            notified.await;
        }
    }

    /// Reset all injected skews, drifts, and pauses across all nodes without
    /// moving any node's accumulated monotonic instant backward.
    pub fn clear_faults(&self) {
        let to_wake = {
            let mut inner = self.inner.lock().expect("SimClock lock poisoned");
            inner.node_skew_ms.clear();
            inner.node_drift_ppm.clear();
            inner.paused_nodes.clear();
            let mut wakes = Vec::new();
            for list in std::mem::take(&mut inner.resume_waiters).into_values() {
                wakes.extend(list);
            }
            wakes
        };
        for notify in to_wake {
            notify.notify_waiters();
        }
    }

    /// Number of currently parked sleep timers.
    pub fn waiter_count(&self) -> usize {
        self.inner
            .lock()
            .expect("SimClock lock poisoned")
            .waiters
            .len()
    }

    /// Compute the global virtual duration until the earliest parked timer expires.
    pub fn next_waiter_delta(&self) -> Option<Duration> {
        let inner = self.inner.lock().expect("SimClock lock poisoned");
        inner.next_global_delta_ns().map(Duration::from_nanos)
    }

    /// Drive an async workload future to completion in deterministic
    /// discrete-event order: every time all runnable tasks park on [`Clock::sleep`],
    /// virtual time jumps to the earliest pending timer deadline.
    pub async fn drive_to_completion<F>(&self, fut: F) -> F::Output
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let mut handle = tokio::spawn(fut);
        let mut idle_yields = 0usize;
        let mut last_waiters = self.waiter_count();
        loop {
            if handle.is_finished() {
                return handle
                    .await
                    .expect("discrete-event driven task panicked or cancelled");
            }
            tokio::task::yield_now().await;
            if handle.is_finished() {
                return handle
                    .await
                    .expect("discrete-event driven task panicked or cancelled");
            }
            let cur_waiters = self.waiter_count();
            if cur_waiters != last_waiters {
                last_waiters = cur_waiters;
                idle_yields = 0;
                continue;
            }
            idle_yields += 1;
            // Allow freshly spawned child tasks to poll and register timers before advancing.
            if idle_yields >= 4 {
                let added = self.waiter_added.notified();
                tokio::pin!(added);
                added.as_mut().enable();
                if self.advance_to_next_waiter().is_some() {
                    idle_yields = 0;
                    last_waiters = self.waiter_count();
                } else {
                    // Runnable work can register its first timer after any number of yields.
                    tokio::select! {
                        biased;
                        out = &mut handle => return out.expect("discrete-event driven task panicked or cancelled"),
                        () = &mut added => idle_yields = 0,
                    }
                }
            }
        }
    }

    /// Advance simulated time by `delta` and wake any timers whose deadline has passed.
    pub fn advance(&self, delta: Duration) {
        let delta_ns = u64::try_from(delta.as_nanos()).unwrap_or(u64::MAX);
        let to_wake = {
            let mut inner = self.inner.lock().expect("SimClock lock poisoned");
            inner.now_ns = inner.now_ns.saturating_add(delta_ns);
            let drifts = inner.node_drift_ppm.clone();
            let node_ids: Vec<String> = inner.node_accumulated_ns.keys().cloned().collect();
            for id in node_ids {
                let ppm = drifts.get(&id).copied().unwrap_or(0);
                let prev_rem = inner.node_drift_rem.get(&id).copied().unwrap_or(0);
                let total_scaled = i128::from(delta_ns) * (1_000_000 + i128::from(ppm)) + prev_rem;
                let step_i128 = total_scaled / 1_000_000;
                let new_rem = total_scaled % 1_000_000;
                inner.node_drift_rem.insert(id.clone(), new_rem);
                let step = u64::try_from(step_i128.max(0)).unwrap_or(u64::MAX);
                if let Some(acc_ns) = inner.node_accumulated_ns.get_mut(&id) {
                    *acc_ns = acc_ns.saturating_add(step);
                }
            }
            inner.ready_waiters()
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
        inner
            .next_global_delta_ns()
            .map(|delta| SimInstant(inner.now_ns.saturating_add(delta)))
    }

    /// Return total number of sleeping tasks currently registered on this virtual clock.
    pub fn pending_waiters(&self) -> usize {
        let inner = self.inner.lock().expect("SimClock lock poisoned");
        inner.waiters.len()
    }

    /// Advance the virtual clock directly to the earliest pending waiter deadline
    /// (if any) and wake all tasks scheduled for that instant.
    pub fn advance_to_next_waiter(&self) -> Option<SimInstant> {
        let next = self.next_waiter_deadline()?;
        self.advance(next.saturating_duration_since(self.global_instant()));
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
        SimInstant(inner.effective_ns(self.node_id.as_deref()))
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
            // Respect per-node drift rate even in auto-advance mode: sleeping `duration`
            // on a +10% fast node advances global time by `duration / 1.1`.
            let global_delta = {
                let inner = self.inner.lock().expect("SimClock lock poisoned");
                let rate = 1_000_000i128 + i128::from(inner.drift_ppm(self.node_id.as_deref()));
                let needed = ((i128::from(delta_ns) * 1_000_000 + rate - 1) / rate).max(1);
                Duration::from_nanos(u64::try_from(needed).unwrap_or(u64::MAX))
            };
            self.advance(global_delta);
            return;
        }

        // Register interest before checking the deadline so `advance` cannot win a wakeup race.
        let notify = Arc::new(Notify::new());
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let _guard = {
            let mut inner = self.inner.lock().expect("SimClock lock poisoned");
            let current_local = inner.effective_ns(self.node_id.as_deref());
            let local_deadline_ns = current_local.saturating_add(delta_ns);
            if current_local >= local_deadline_ns {
                return;
            }
            let waiter_id = inner.next_waiter_id;
            inner.next_waiter_id += 1;
            inner.waiters.insert(
                waiter_id,
                WaiterEntry {
                    node_id: self.node_id.clone(),
                    local_deadline_ns,
                    notify: Arc::clone(&notify),
                },
            );
            WaiterGuard {
                inner: Arc::clone(&self.inner),
                waiter_id,
            }
        };
        self.waiter_added.notify_waiters();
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

    #[tokio::test]
    async fn drifting_node_sleep_fires_on_local_monotonic_deadline() {
        let clock = SimClock::new();
        // Fast node (+25% drift) sleeping 10s wakes at 8s global time;
        // slow node (-20% drift) sleeping 10s wakes at 12.5s global time!
        clock.set_node_drift_ppm("fast", 250_000);
        clock.set_node_drift_ppm("slow", -200_000);
        let fast = clock.for_node("fast");
        let slow = clock.for_node("slow");
        let global = clock.clone();

        let (fast_global_ms, slow_global_ms) = clock
            .drive_to_completion(async move {
                let g1 = global.clone();
                let g2 = global.clone();
                tokio::join!(
                    async move {
                        fast.sleep(Duration::from_secs(10)).await;
                        g1.global_instant().as_millis()
                    },
                    async move {
                        slow.sleep(Duration::from_secs(10)).await;
                        g2.global_instant().as_millis()
                    }
                )
            })
            .await;

        assert_eq!(fast_global_ms, 8_000);
        assert_eq!(slow_global_ms, 12_500);
    }

    #[tokio::test(start_paused = true)]
    async fn driver_wakes_when_workload_registers_its_first_timer_late() {
        let clock = SimClock::new();
        let worker_clock = clock.clone();
        let driven = clock.drive_to_completion(async move {
            for _ in 0..32 {
                tokio::task::yield_now().await;
            }
            worker_clock.sleep(Duration::from_millis(7)).await;
        });
        tokio::time::timeout(Duration::from_secs(1), driven)
            .await
            .expect("the timer driver stalled");
        assert_eq!(clock.global_instant().as_millis(), 7);
    }

    #[tokio::test]
    async fn discrete_event_driver_orders_concurrent_timers_by_virtual_time() {
        let clock = SimClock::new();
        let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let o1 = Arc::clone(&order);
        let o2 = Arc::clone(&order);
        let c1 = clock.clone();
        let c2 = clock.clone();

        clock
            .drive_to_completion(async move {
                let t_slow = tokio::spawn(async move {
                    c1.sleep(Duration::from_millis(50)).await;
                    o1.lock().unwrap().push("slow-50ms");
                });
                let t_fast = tokio::spawn(async move {
                    c2.sleep(Duration::from_millis(5)).await;
                    o2.lock().unwrap().push("fast-5ms");
                });
                let _ = tokio::join!(t_slow, t_fast);
            })
            .await;

        assert_eq!(*order.lock().unwrap(), vec!["fast-5ms", "slow-50ms"]);
        assert_eq!(clock.global_instant().as_millis(), 50);
    }

    #[tokio::test]
    async fn dropped_sleep_future_cleans_up_waiter() {
        let clock = SimClock::new();
        let sleeper = clock.sleep(Duration::from_secs(100));
        {
            tokio::pin!(sleeper);
            tokio::select! {
                biased;
                _ = &mut sleeper => {},
                _ = tokio::task::yield_now() => {},
            }
        }
        assert_eq!(clock.waiter_count(), 0);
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

    #[test]
    fn reboot_monotonic_reset_zeroes_only_restarted_node() {
        let clock = SimClock::new();
        let n1 = clock.for_node("n1");
        let n2 = clock.for_node("n2");
        clock.advance(Duration::from_secs(20));
        clock.reset_node_monotonic("n1");
        assert_eq!(n1.now_instant(), SimInstant::ZERO);
        assert_eq!(n2.now_instant().as_millis(), 20_000);
        clock.advance(Duration::from_secs(5));
        assert_eq!(n1.now_instant().as_millis(), 5_000);
        assert_eq!(n2.now_instant().as_millis(), 25_000);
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
