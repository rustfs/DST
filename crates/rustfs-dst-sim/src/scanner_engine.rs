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

//! Unified 6-duty concurrent Data Scanner simulation engine on real [`SimCluster`]s.
//!
//! Mirrors RustFS's `crates/scanner` architecture (`ScannerItem::apply_actions_cancellable`,
//! `ScannerWorkSource`, `ScannerDiskIoBudget`, `DynamicSleeper`, `ScannerCycleBudget`)
//! while verifying all 8 cross-duty correctness and isolation invariants (INV-1..INV-8):
//!
//! - **INV-1 (Heal-Before-Propagate)**: Silent bitrot is RS-reconstructed and healed
//!   before ILM cold-tier transition or bucket/site replication ever propagates bytes.
//! - **INV-2 (No Resurrection)**: ILM-expired or foreground-deleted objects never
//!   resurrect via concurrent Heal, MRF replay, Read-Repair, or Site Replication.
//! - **INV-3 (WORM Supremacy)**: COMPLIANCE/GOVERNANCE/LegalHold versions are never
//!   removed by ILM expiry, clock skew, or replication delete propagation.
//! - **INV-4 (ILM-Repl Convergence)**: ILM expiry on `PENDING`/`FAILED` replicated
//!   objects never wedges queues; zero active-active replication loops.
//! - **INV-5 (Certified Usage Ground-Truth)**: Post-convergence certified usage counts
//!   and logical bytes equal exact live store state across all buckets.
//! - **INV-6 (6-Source Anti-Starvation & Anti-Vacuity)**: All 6 `ScannerWorkSource`s
//!   (`usage`, `lifecycle`, `bucket_replication`, `site_replication`, `heal`, `bitrot`)
//!   perform verified non-zero work under fair bucket quantum slicing.
//! - **INV-7 (Unrecoverable Bitrot Containment)**: Objects with `> parity_shards`
//!   corrupted shards are quarantined/reported without wedging the scanner or MRF.
//! - **INV-8 (Foreground Isolation & I/O Budget)**: Checked in `scanner_perf.rs`.

use crate::ecstore::{
    ClusterSimConfig, MrfIntent, MrfReason, PutConditions, SimCluster, StoreError, XlMeta,
};
use crate::erasure::sha256_hex;
use crate::oracle::ConsistencyOracle;
use crate::topology::TopologySpec;
use bytes::Bytes;
use rustfs_dst_faults::crash::CrashPoint;
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_faults::scheduler::{FaultAction, SwizzleClogScheduler};
use rustfs_dst_runtime::clock::{Clock, SimClock};
use rustfs_dst_runtime::disk::{
    DiskIo, DiskMediaClass, DiskPerfConfig, IoClass, SimDiskIo, with_io_class,
};
use rustfs_dst_runtime::network::LinkFaultProfile;
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Mirrors `rustfs_scanner_metrics::metrics::ScannerWorkSource`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ScannerWorkSource {
    Usage,
    Lifecycle,
    BucketReplication,
    SiteReplication,
    Heal,
    Bitrot,
}

impl ScannerWorkSource {
    pub const ALL: [Self; 6] = [
        Self::Usage,
        Self::Lifecycle,
        Self::BucketReplication,
        Self::SiteReplication,
        Self::Heal,
        Self::Bitrot,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Usage => "usage",
            Self::Lifecycle => "lifecycle",
            Self::BucketReplication => "bucket_replication",
            Self::SiteReplication => "site_replication",
            Self::Heal => "heal",
            Self::Bitrot => "bitrot",
        }
    }
}

/// Per-source execution telemetry matching `ScannerSourceWorkSnapshot`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceWorkCounters {
    pub checked: u64,
    pub queued: u64,
    pub executed: u64,
    pub failed: u64,
    pub skipped: u64,
    pub missed: u64,
}

/// Scanner pacing preset matching `rustfs_config::ScannerSpeed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SimScannerSpeed {
    Fastest,
    Fast,
    Default,
    Slow,
    Slowest,
}

impl SimScannerSpeed {
    pub const fn sleep_factor(self) -> f64 {
        match self {
            Self::Fastest => 0.0,
            Self::Fast => 0.5,
            Self::Default => 2.0,
            Self::Slow => 10.0,
            Self::Slowest => 100.0,
        }
    }

    pub const fn max_sleep_ms(self) -> u64 {
        match self {
            Self::Fastest => 0,
            Self::Fast => 250,
            Self::Default => 1_000,
            Self::Slow => 15_000,
            Self::Slowest => 15_000,
        }
    }
}

/// Per-disk token-bucket background I/O budget mirroring
/// `crates/scanner/src/sleeper/io_budget.rs`.
#[derive(Clone, Debug)]
pub struct SimDiskIoBudget {
    inner: Arc<Mutex<IoBudgetInner>>,
    clock: SimClock,
}

#[derive(Debug)]
struct IoBudgetInner {
    media: DiskMediaClass,
    rate_iops: Option<u64>,
    rate_bytes_per_sec: Option<u64>,
    tokens_iops: f64,
    tokens_bytes: f64,
    refilled_ns: u64,
    charged_ops: u64,
    charged_bytes: u64,
    wait_events: u64,
    wait_ns_total: u64,
}

impl SimDiskIoBudget {
    pub const MAX_WAIT: Duration = Duration::from_secs(1);
    /// Bound initial burst accumulation to a 100ms window so short scanner cycles
    /// cannot coast through an entire pass on a pre-filled 1-second token reserve.
    pub const BURST_WINDOW_SECS: f64 = 0.10;

    pub fn new(
        clock: SimClock,
        media: DiskMediaClass,
        rate_iops: Option<u64>,
        rate_bytes_per_sec: Option<u64>,
    ) -> Self {
        let now_ns = clock.now_instant().0;
        Self {
            inner: Arc::new(Mutex::new(IoBudgetInner {
                media,
                rate_iops,
                rate_bytes_per_sec,
                tokens_iops: rate_iops
                    .map(|r| ((r as f64) * Self::BURST_WINDOW_SECS).max(1.0))
                    .unwrap_or(0.0),
                tokens_bytes: rate_bytes_per_sec
                    .map(|r| ((r as f64) * Self::BURST_WINDOW_SECS).max(1.0))
                    .unwrap_or(0.0),
                refilled_ns: now_ns,
                charged_ops: 0,
                charged_bytes: 0,
                wait_events: 0,
                wait_ns_total: 0,
            })),
            clock,
        }
    }

    /// Charge `ops` and `bytes` and sleep out any token-bucket deficit on `SimClock`.
    /// Preserves full negative token debt across calls rather than clamping away excess debt.
    pub async fn admit(&self, ops: u64, bytes: u64) -> Duration {
        let now_ns = self.clock.now_instant().0;
        let wait = {
            let mut st = self.inner.lock().expect("IoBudget lock poisoned");
            let elapsed_s = (now_ns.saturating_sub(st.refilled_ns) as f64) / 1_000_000_000.0;
            st.refilled_ns = now_ns;
            st.charged_ops = st.charged_ops.saturating_add(ops);
            st.charged_bytes = st.charged_bytes.saturating_add(bytes);

            let mut wait_s = 0.0f64;
            if let Some(rate) = st.rate_iops {
                let cap = ((rate as f64) * Self::BURST_WINDOW_SECS).max(1.0);
                st.tokens_iops = (st.tokens_iops + elapsed_s * (rate as f64)).min(cap);
                st.tokens_iops -= ops as f64;
                if st.tokens_iops < 0.0 {
                    let w = if rate > 0 {
                        (-st.tokens_iops / (rate as f64)).min(1.0)
                    } else {
                        1.0
                    };
                    wait_s = wait_s.max(w);
                }
            }
            if let Some(rate) = st.rate_bytes_per_sec {
                let cap = ((rate as f64) * Self::BURST_WINDOW_SECS).max(1.0);
                st.tokens_bytes = (st.tokens_bytes + elapsed_s * (rate as f64)).min(cap);
                st.tokens_bytes -= bytes as f64;
                if st.tokens_bytes < 0.0 {
                    let w = if rate > 0 {
                        (-st.tokens_bytes / (rate as f64)).min(1.0)
                    } else {
                        1.0
                    };
                    wait_s = wait_s.max(w);
                }
            }
            let wait = Duration::from_secs_f64(wait_s).min(Self::MAX_WAIT);
            if !wait.is_zero() {
                st.wait_events += 1;
                st.wait_ns_total = st
                    .wait_ns_total
                    .saturating_add(u64::try_from(wait.as_nanos()).unwrap_or(u64::MAX));
            }
            wait
        };
        if !wait.is_zero() {
            self.clock.sleep(wait).await;
        }
        wait
    }

    pub fn snapshot(&self) -> (DiskMediaClass, u64, u64, u64, u64) {
        let st = self.inner.lock().expect("IoBudget lock poisoned");
        (
            st.media,
            st.charged_ops,
            st.charged_bytes,
            st.wait_events,
            st.wait_ns_total,
        )
    }
}

/// Mirrors `crates/scanner/src/workload_admission.rs` foreground pressure tracker.
#[derive(Clone, Debug, Default)]
pub struct SimWorkloadAdmission {
    fg_reads: Arc<AtomicU64>,
    fg_writes: Arc<AtomicU64>,
}

impl SimWorkloadAdmission {
    pub fn enter_fg_read(&self) -> FgActivityGuard {
        self.fg_reads.fetch_add(1, Ordering::Relaxed);
        FgActivityGuard {
            counter: Arc::clone(&self.fg_reads),
        }
    }

    pub fn enter_fg_write(&self) -> FgActivityGuard {
        self.fg_writes.fetch_add(1, Ordering::Relaxed);
        FgActivityGuard {
            counter: Arc::clone(&self.fg_writes),
        }
    }

    pub fn active_foreground(&self) -> u64 {
        self.fg_reads
            .load(Ordering::Relaxed)
            .saturating_add(self.fg_writes.load(Ordering::Relaxed))
    }
}

pub struct FgActivityGuard {
    counter: Arc<AtomicU64>,
}

impl Drop for FgActivityGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Proportional pacing & foreground backoff controller mirroring `DynamicSleeper`.
#[derive(Clone, Debug)]
pub struct SimPacingController {
    pub speed: SimScannerSpeed,
    pub idle_mode: bool,
    pub budget: Option<SimDiskIoBudget>,
    pub admission: SimWorkloadAdmission,
    pub clock: SimClock,
    pub throttle_sleep_events: Arc<AtomicU64>,
    pub throttle_sleep_ns: Arc<AtomicU64>,
    pub yield_events: Arc<AtomicU64>,
}

impl SimPacingController {
    pub fn new(
        clock: SimClock,
        speed: SimScannerSpeed,
        idle_mode: bool,
        budget: Option<SimDiskIoBudget>,
        admission: SimWorkloadAdmission,
    ) -> Self {
        Self {
            speed,
            idle_mode,
            budget,
            admission,
            clock,
            throttle_sleep_events: Arc::new(AtomicU64::new(0)),
            throttle_sleep_ns: Arc::new(AtomicU64::new(0)),
            yield_events: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Pre-I/O admission gate mirroring `workload_admission.rs` + `io_budget.rs`:
    /// waits out foreground pressure and per-disk token-bucket debt *before*
    /// submitting background disk I/O so spinning drives are never flooded ahead
    /// of active foreground requests.
    pub async fn admit_before_io(&self, ops: u64, bytes: u64) {
        if let Some(budget) = &self.budget {
            let _ = budget.admit(ops, bytes).await;
        }
        if !self.idle_mode {
            return;
        }
        // Back off while foreground requests are actively in flight (bounded to avoid starvation).
        for _ in 0..8 {
            let fg = self.admission.active_foreground();
            if fg == 0 {
                break;
            }
            self.yield_events.fetch_add(1, Ordering::Relaxed);
            let backoff = Duration::from_millis(fg.saturating_mul(10).min(100));
            self.throttle_sleep_events.fetch_add(1, Ordering::Relaxed);
            self.throttle_sleep_ns.fetch_add(
                u64::try_from(backoff.as_nanos()).unwrap_or(u64::MAX),
                Ordering::Relaxed,
            );
            self.clock.sleep(backoff).await;
        }
    }

    /// Pace one scanner operation: charges per-disk I/O budget (always active when configured)
    /// and applies proportional + foreground-pressure backoff when `idle_mode` is true.
    pub async fn pace_op(&self, work_elapsed: Duration, ops: u64, bytes: u64) {
        if let Some(budget) = &self.budget {
            let _ = budget.admit(ops, bytes).await;
        }
        let fg = self.admission.active_foreground();
        if fg > 0 {
            self.yield_events.fetch_add(1, Ordering::Relaxed);
            tokio::task::yield_now().await;
        }
        if !self.idle_mode {
            return;
        }
        let factor = self.speed.sleep_factor();
        let max_sleep = Duration::from_millis(self.speed.max_sleep_ms());
        let prop = if factor > 0.0 && !max_sleep.is_zero() {
            Duration::from_secs_f64(work_elapsed.as_secs_f64() * factor)
                .max(Duration::from_millis(1))
                .min(max_sleep)
        } else {
            Duration::ZERO
        };
        let fg_backoff = if fg > 0 && (factor > 0.0 || self.budget.is_some()) {
            Duration::from_millis(fg.saturating_mul(10).min(250))
        } else {
            Duration::ZERO
        };
        let sleep_dur = prop.max(fg_backoff);
        if !sleep_dur.is_zero() {
            self.throttle_sleep_events.fetch_add(1, Ordering::Relaxed);
            self.throttle_sleep_ns.fetch_add(
                u64::try_from(sleep_dur.as_nanos()).unwrap_or(u64::MAX),
                Ordering::Relaxed,
            );
            self.clock.sleep(sleep_dur).await;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WormMode {
    Compliance,
    Governance,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplStatus {
    Pending,
    Failed,
    Completed,
    Replica,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransitionStatus {
    #[default]
    Pending,
    Complete,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierStub {
    pub tier_name: String,
    pub remote_key: String,
    pub payload_sha256: String,
    pub generation: u64,
    #[serde(default)]
    pub transition_status: TransitionStatus,
    #[serde(default)]
    pub rule_signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IlmRule {
    pub id: String,
    pub prefix: String,
    pub required_tags: BTreeMap<String, String>,
    pub expire_after_secs: Option<u64>,
    #[serde(default)]
    pub noncurrent_expire_after_secs: Option<u64>,
    pub transition_after_secs: Option<u64>,
    pub transition_tier: Option<String>,
    pub min_size_bytes: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketReplRule {
    pub target_name: String,
    pub prefix: String,
    pub replicate_delete_markers: bool,
    pub existing_object_replication: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernedObject {
    pub bucket: String,
    pub key: String,
    pub version_id: String,
    pub generation: u64,
    pub logical_size: u64,
    pub payload_sha256: String,
    pub created_ns: u64,
    pub tags: BTreeMap<String, String>,
    pub worm_mode: Option<WormMode>,
    pub retain_until_ns: u64,
    pub legal_hold: bool,
    pub deleted: bool,
    pub expired_by_ilm: bool,
    pub tier_stub: Option<TierStub>,
    #[serde(default)]
    pub is_noncurrent: bool,
    #[serde(default)]
    pub restore_ongoing: bool,
    #[serde(default)]
    pub restore_expires_ns: Option<u64>,
    pub repl_status: BTreeMap<String, ReplStatus>,
    pub site_origin: String,
    pub site_stamp: u64,
    pub unrecoverable_quarantined: bool,
}

impl GovernedObject {
    pub fn is_worm_protected(&self, now_mono_ns: u64) -> bool {
        self.legal_hold || (self.worm_mode.is_some() && now_mono_ns < self.retain_until_ns)
    }
}

/// Certified usage snapshot published per bucket by [`SimDataScanner`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketUsageSnapshot {
    pub live_objects: u64,
    pub delete_markers: u64,
    pub logical_bytes: u64,
    pub tiered_objects: u64,
    pub replicated_objects: u64,
    pub pending_repl_objects: u64,
    pub failed_repl_objects: u64,
    pub certified_cycle: u64,
    pub certified_epoch: u64,
}

/// Cold remote tier backed by a crash-consistent [`SimDiskIo`] with outage toggle.
#[derive(Clone, Debug)]
pub struct SimRemoteTier {
    pub name: String,
    pub disk: SimDiskIo,
    pub offline: Arc<Mutex<bool>>,
    pub free_version_gc_queue: Arc<Mutex<Vec<String>>>,
}

impl SimRemoteTier {
    pub fn new(name: impl Into<String>, rng: SimRng) -> Self {
        let name = name.into();
        Self {
            disk: SimDiskIo::new(format!("tier:{name}"), rng),
            name,
            offline: Arc::new(Mutex::new(false)),
            free_version_gc_queue: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn set_offline(&self, down: bool) {
        *self.offline.lock().expect("tier offline lock") = down;
    }

    pub fn is_offline(&self) -> bool {
        *self.offline.lock().expect("tier offline lock")
    }

    pub async fn put_remote(&self, key: &str, data: Bytes) -> Result<(), String> {
        if self.is_offline() {
            return Err("remote tier offline".to_string());
        }
        self.disk
            .write_file(key, data)
            .await
            .map_err(|e| e.to_string())?;
        self.disk.fsync_file(key).await.map_err(|e| e.to_string())?;
        Ok(())
    }

    pub async fn get_remote(&self, key: &str) -> Result<Bytes, String> {
        if self.is_offline() {
            return Err("remote tier offline".to_string());
        }
        self.disk.read_file(key).await.map_err(|e| e.to_string())
    }

    pub async fn delete_remote(&self, key: &str) -> Result<(), String> {
        if self.is_offline() {
            return Err("remote tier offline".to_string());
        }
        match self.disk.remove_file(key).await {
            Ok(()) => Ok(()),
            Err(rustfs_dst_runtime::disk::DiskError::NotFound(_)) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// Snapshot of a full unified scanner run, matching `crates/scanner-metrics` fields.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SimScannerSummary {
    pub leader_epoch: u64,
    pub completed_cycles: u64,
    pub objects_scanned: u64,
    pub sources: BTreeMap<String, SourceWorkCounters>,
    pub published_usage: BTreeMap<String, BucketUsageSnapshot>,
    pub mrf_drained: u64,
    pub read_repair_drained: u64,
    pub bitrot_healed_before_propagate: u64,
    pub unrecoverable_quarantined: u64,
    pub replication_loops_blocked: u64,
    pub resurrections_blocked: u64,
    pub worm_deletions_blocked: u64,
    pub checkpoint_resumes: u64,
    pub buckets_served_per_cycle: Vec<BTreeSet<String>>,
}

/// Unified 6-duty Data Scanner operating over real `SimCluster` storage engines.
pub struct SimDataScanner {
    pub site_a: Arc<SimCluster>,
    pub site_b: Arc<SimCluster>,
    pub repl_targets: BTreeMap<String, Arc<SimCluster>>,
    pub remote_tiers: BTreeMap<String, SimRemoteTier>,
    pub clock: SimClock,
    pub rng: SimRng,
    pub pacing: SimPacingController,
    pub probes: ProbeRegistry,

    // Policies
    pub ilm_rules: BTreeMap<String, Vec<IlmRule>>,
    pub bucket_repl_rules: BTreeMap<String, Vec<BucketReplRule>>,
    pub site_repl_buckets: BTreeSet<String>,

    // State & Governance Metadata
    pub objects_a: BTreeMap<String, GovernedObject>,
    pub objects_b: BTreeMap<String, GovernedObject>,
    /// Per-site `(site_label, "{bucket}/{key}")` highest deleted generation fence (INV-2).
    pub tombstone_generations: BTreeMap<(String, String), u64>,
    /// Idempotent per-site `(site_label, "{bucket}/{key}")` quarantine set (INV-7).
    pub quarantined_keys: BTreeSet<(String, String)>,
    pub repl_target_offline: BTreeSet<String>,
    pub site_link_partitioned: bool,
    pub repl_mrf_backlog: VecDeque<(String, String, String)>, // (bucket, key, target)

    // Scheduling / Checkpoint / Telemetry
    pub bitrot_cycle_ns: u64,
    pub deep_verify_cooldown_ns: u64,
    pub last_bitrot_ns: u64,
    pub bucket_quantum_objects: usize,
    pub bucket_checkpoints: BTreeMap<String, String>,
    /// Buckets that already finished their full 0..N scan in the active multi-cycle sweep.
    pub sweep_completed_buckets: BTreeSet<String>,
    /// Partial usage accumulator across checkpoint-sliced bucket scans.
    pub in_progress_usage: BTreeMap<String, BucketUsageSnapshot>,
    /// Latest completed per-bucket usage snapshots derived purely from drive-walk item scans.
    pub completed_bucket_usage: BTreeMap<String, BucketUsageSnapshot>,
    pub leader_epoch: u64,
    pub cycle: u64,
    pub summary: SimScannerSummary,
    /// Latest usage-state bootstrap status observed by [`Self::run_cycle`] (`rustfs/backlog#3489`).
    pub last_usage_bootstrap_status: crate::scanner::UsageBootstrapStatus,
    /// When `true`, step 8 durably persists `.rustfs.sys/buckets/.usage.v2.json` across drives.
    pub persist_usage_v2_floor: bool,
}

impl SimDataScanner {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        site_a: Arc<SimCluster>,
        site_b: Arc<SimCluster>,
        repl_targets: BTreeMap<String, Arc<SimCluster>>,
        remote_tiers: BTreeMap<String, SimRemoteTier>,
        clock: SimClock,
        rng: SimRng,
        pacing: SimPacingController,
        probes: ProbeRegistry,
    ) -> Self {
        let mut sources = BTreeMap::new();
        for src in ScannerWorkSource::ALL {
            sources.insert(src.as_str().to_string(), SourceWorkCounters::default());
        }
        Self {
            site_a,
            site_b,
            repl_targets,
            remote_tiers,
            clock,
            rng,
            pacing,
            probes,
            ilm_rules: BTreeMap::new(),
            bucket_repl_rules: BTreeMap::new(),
            site_repl_buckets: BTreeSet::new(),
            objects_a: BTreeMap::new(),
            objects_b: BTreeMap::new(),
            tombstone_generations: BTreeMap::new(),
            quarantined_keys: BTreeSet::new(),
            repl_target_offline: BTreeSet::new(),
            site_link_partitioned: false,
            repl_mrf_backlog: VecDeque::new(),
            bitrot_cycle_ns: 0,
            deep_verify_cooldown_ns: 0,
            last_bitrot_ns: 0,
            bucket_quantum_objects: usize::MAX,
            bucket_checkpoints: BTreeMap::new(),
            sweep_completed_buckets: BTreeSet::new(),
            in_progress_usage: BTreeMap::new(),
            completed_bucket_usage: BTreeMap::new(),
            leader_epoch: 1,
            cycle: 0,
            summary: SimScannerSummary {
                leader_epoch: 1,
                sources,
                ..Default::default()
            },
            last_usage_bootstrap_status: crate::scanner::UsageBootstrapStatus::Ready,
            persist_usage_v2_floor: false,
        }
    }

    fn site_key(on_site_b: bool, full: &str) -> (String, String) {
        (
            if on_site_b { "site-b" } else { "site-a" }.to_string(),
            full.to_string(),
        )
    }

    fn record_tombstone(&mut self, on_site_b: bool, full: &str, generation: u64) {
        let sk = Self::site_key(on_site_b, full);
        let next = self
            .tombstone_generations
            .get(&sk)
            .copied()
            .unwrap_or(0)
            .max(generation);
        self.tombstone_generations.insert(sk, next);
    }

    fn tombstone_gen(&self, on_site_b: bool, full: &str) -> Option<u64> {
        self.tombstone_generations
            .get(&Self::site_key(on_site_b, full))
            .copied()
    }

    fn is_quarantined(&self, on_site_b: bool, full: &str) -> bool {
        if self
            .quarantined_keys
            .contains(&Self::site_key(on_site_b, full))
        {
            return true;
        }
        let map = if on_site_b {
            &self.objects_b
        } else {
            &self.objects_a
        };
        map.get(full).is_some_and(|o| o.unrecoverable_quarantined)
    }

    fn quarantine_unrecoverable(
        &mut self,
        on_site_b: bool,
        full: &str,
        trace: &mut Vec<String>,
        context: &str,
    ) {
        let sk = Self::site_key(on_site_b, full);
        let newly_quarantined = self.quarantined_keys.insert(sk);
        let map_mut = if on_site_b {
            &mut self.objects_b
        } else {
            &mut self.objects_a
        };
        if let Some(obj) = map_mut.get_mut(full) {
            obj.unrecoverable_quarantined = true;
        }
        if newly_quarantined {
            self.summary.unrecoverable_quarantined += 1;
            self.src_mut(ScannerWorkSource::Bitrot).failed += 1;
            self.probes.reachable(
                "scanner.unrecoverable_bitrot_contained",
                json!({"key": full, "site": if on_site_b { "site-b" } else { "site-a" }, "context": context}),
            );
            trace.push(format!("unrecoverable_bitrot_contained={full}:{context}"));
        }
    }

    fn ilm_rules_signature(rules: &[IlmRule]) -> String {
        let encoded = serde_json::to_vec(rules).unwrap_or_default();
        sha256_hex(&encoded)
    }

    fn default_repl_status_for_bucket(
        &self,
        bucket: &str,
        key: &str,
    ) -> BTreeMap<String, ReplStatus> {
        let mut repl_status = BTreeMap::new();
        if let Some(rules) = self.bucket_repl_rules.get(bucket) {
            for rule in rules {
                if key.starts_with(&rule.prefix) {
                    repl_status.insert(rule.target_name.clone(), ReplStatus::Pending);
                }
            }
        }
        repl_status
    }

    fn src_mut(&mut self, src: ScannerWorkSource) -> &mut SourceWorkCounters {
        self.summary
            .sources
            .entry(src.as_str().to_string())
            .or_default()
    }

    /// Put an object into Site A (or Site B when `on_site_b = true`) through the real
    /// erasure-coded [`SimCluster`] under `IoClass::ForegroundWrite` and register its
    /// governance metadata (tags, WORM, replication status, site causal stamp).
    #[allow(clippy::too_many_arguments)]
    pub async fn fg_put_object(
        &mut self,
        on_site_b: bool,
        bucket: &str,
        key: &str,
        payload: &[u8],
        tags: BTreeMap<String, String>,
        worm_mode: Option<WormMode>,
        retain_for_secs: u64,
        legal_hold: bool,
    ) -> Result<GovernedObject, StoreError> {
        let _guard = self.pacing.admission.enter_fg_write();
        let cluster = if on_site_b {
            Arc::clone(&self.site_b)
        } else {
            Arc::clone(&self.site_a)
        };
        let via = cluster.topology.node_ids()[0].clone();
        let put_res = with_io_class(
            IoClass::ForegroundWrite,
            cluster.put_object(&via, bucket, key, payload, PutConditions::default()),
        )
        .await?;

        let now_ns = self.clock.now_instant().0;
        let full = format!("{bucket}/{key}");
        let repl_status = if on_site_b {
            BTreeMap::new()
        } else {
            self.default_repl_status_for_bucket(bucket, key)
        };
        let site_stamp = now_ns.max(1);
        let obj = GovernedObject {
            bucket: bucket.to_string(),
            key: key.to_string(),
            version_id: put_res.version_id,
            generation: put_res.generation,
            logical_size: payload.len() as u64,
            payload_sha256: put_res.payload_sha256,
            created_ns: now_ns,
            tags,
            worm_mode,
            retain_until_ns: now_ns.saturating_add(retain_for_secs.saturating_mul(1_000_000_000)),
            legal_hold,
            deleted: false,
            expired_by_ilm: false,
            tier_stub: None,
            is_noncurrent: false,
            restore_ongoing: false,
            restore_expires_ns: None,
            repl_status,
            site_origin: if on_site_b { "site-b" } else { "site-a" }.to_string(),
            site_stamp,
            unrecoverable_quarantined: false,
        };
        if on_site_b {
            self.objects_b.insert(full, obj.clone());
        } else {
            self.objects_a.insert(full, obj.clone());
        }
        Ok(obj)
    }

    /// Ingest an inbound bucket-replication replica (`X-Amz-Replication-Status: REPLICA`)
    /// onto Site A (and mirror onto `origin_target` if registered) so scanner loop-prevention
    /// (`ReplStatus::Replica`) is exercised against active-active re-replication storms.
    pub async fn ingest_inbound_bucket_replica(
        &mut self,
        bucket: &str,
        key: &str,
        payload: &[u8],
        origin_target: &str,
    ) -> Result<GovernedObject, StoreError> {
        if let Some(peer) = self.repl_targets.get(origin_target).cloned() {
            let pvia = peer.topology.node_ids()[0].clone();
            let _ = with_io_class(
                IoClass::ScannerBucketRepl,
                peer.put_object(&pvia, bucket, key, payload, PutConditions::default()),
            )
            .await?;
        }
        let via = self.site_a.topology.node_ids()[0].clone();
        let put_res = with_io_class(
            IoClass::ScannerBucketRepl,
            self.site_a
                .put_object(&via, bucket, key, payload, PutConditions::default()),
        )
        .await?;
        let now_ns = self.clock.now_instant().0;
        let full = format!("{bucket}/{key}");
        let mut repl_status = self.default_repl_status_for_bucket(bucket, key);
        repl_status.insert(origin_target.to_string(), ReplStatus::Replica);
        let obj = GovernedObject {
            bucket: bucket.to_string(),
            key: key.to_string(),
            version_id: put_res.version_id,
            generation: put_res.generation,
            logical_size: payload.len() as u64,
            payload_sha256: put_res.payload_sha256,
            created_ns: now_ns,
            tags: BTreeMap::new(),
            worm_mode: None,
            retain_until_ns: 0,
            legal_hold: false,
            deleted: false,
            expired_by_ilm: false,
            tier_stub: None,
            is_noncurrent: false,
            restore_ongoing: false,
            restore_expires_ns: None,
            repl_status,
            site_origin: origin_target.to_string(),
            site_stamp: now_ns.max(1),
            unrecoverable_quarantined: false,
        };
        self.objects_a.insert(full, obj.clone());
        Ok(obj)
    }

    /// Foreground DELETE respecting WORM Object Lock (INV-3) and recording tombstones (INV-2).
    pub async fn fg_delete_object(
        &mut self,
        on_site_b: bool,
        bucket: &str,
        key: &str,
    ) -> Result<(), String> {
        let _guard = self.pacing.admission.enter_fg_write();
        let full = format!("{bucket}/{key}");
        let now_ns = self.clock.now_instant().0;
        let map = if on_site_b {
            &self.objects_b
        } else {
            &self.objects_a
        };
        if let Some(existing) = map.get(&full)
            && existing.is_worm_protected(now_ns)
        {
            self.summary.worm_deletions_blocked += 1;
            return Err("AccessDenied: WORM Object Lock active".to_string());
        }
        let cluster = if on_site_b {
            Arc::clone(&self.site_b)
        } else {
            Arc::clone(&self.site_a)
        };
        let via = cluster.topology.node_ids()[0].clone();
        let del_res = with_io_class(
            IoClass::ForegroundWrite,
            cluster.delete_object(&via, bucket, key),
        )
        .await
        .map_err(|e| e.to_string())?;

        self.record_tombstone(on_site_b, &full, del_res.generation);
        let map_mut = if on_site_b {
            &mut self.objects_b
        } else {
            &mut self.objects_a
        };
        if let Some(obj) = map_mut.get_mut(&full) {
            obj.deleted = true;
            obj.generation = del_res.generation;
            obj.version_id = del_res.version_id;
            obj.site_stamp = now_ns.max(obj.site_stamp + 1);
            for status in obj.repl_status.values_mut() {
                *status = ReplStatus::Pending;
            }
        }
        Ok(())
    }

    /// Execute one unified 6-duty Data Scanner cycle across real `SimCluster` drives.
    pub async fn run_cycle(&mut self, trace: &mut Vec<String>) -> u64 {
        let mut ops = 0u64;
        self.cycle += 1;
        let cycle_id = self.cycle;
        let nodes = self.site_a.topology.node_ids();

        // 1. Acquire scanner leader lock on QuorumLockClient (simulating leader failover).
        let leader_node = if self
            .site_a
            .buggify
            .should_fire_with_prob("scanner.checkpoint_lock_timeout", 0.35)
            && nodes.len() > 1
        {
            self.leader_epoch += 1;
            self.summary.leader_epoch = self.leader_epoch;
            self.probes.reachable(
                "scanner.leader_failover_with_checkpoint",
                json!({"cycle": cycle_id, "epoch": self.leader_epoch}),
            );
            nodes[(cycle_id as usize) % nodes.len()].clone()
        } else {
            nodes[0].clone()
        };

        let lock_client = self.site_a.lock_client(&leader_node);
        let lock_owner = format!("scanner-leader-e{}-c{cycle_id}", self.leader_epoch);
        let lease = match lock_client
            .acquire(".rustfs.sys/scanner-leader", &lock_owner, 5_000, false)
            .await
        {
            Ok(lease) => Some(lease),
            Err(_) => {
                // Retry once via another online node if leader is partitioned/crashed.
                let mut acquired = None;
                for alt in &nodes {
                    if let Ok(l) = self
                        .site_a
                        .lock_client(alt)
                        .acquire(".rustfs.sys/scanner-leader", &lock_owner, 5_000, false)
                        .await
                    {
                        self.leader_epoch += 1;
                        self.summary.leader_epoch = self.leader_epoch;
                        acquired = Some(l);
                        break;
                    }
                }
                acquired
            }
        };
        let Some(lease) = lease else {
            trace.push(format!("cycle={cycle_id} deferred=no_leader_quorum"));
            return ops;
        };

        // Choose an online coordinator node for RPCs.
        let coord = nodes
            .iter()
            .find(|n| !self.site_a.network.is_node_down(n))
            .cloned()
            .unwrap_or_else(|| nodes[0].clone());

        // 2. Drain Read-Repair & MRF queues first (anti-starvation priority lanes).
        ops += self.drain_priority_heal_queues(&coord, trace).await;

        // 3. Drain remote tier free-version GC backlog (recovers CrashPoint::IlmDeleteBeforeRemoteFree).
        ops += self.drain_remote_tier_gc().await;

        // 4. Determine whether deep bitrot verification is active in this cycle.
        let now_ns = self.clock.now_instant().0;
        let deep_bitrot_active = now_ns.saturating_sub(self.last_bitrot_ns) >= self.bitrot_cycle_ns;
        if deep_bitrot_active {
            self.last_bitrot_ns = now_ns;
        }

        // 5. Discover objects directly from online Site A drives (real drive walk).
        let mut discovered_by_bucket: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (node_id, drive_idx, _) in self.site_a.drive_slots() {
            for (b, k) in self.site_a.scan_drive_objects(&node_id, drive_idx) {
                discovered_by_bucket.entry(b).or_default().insert(k);
            }
        }
        // Also include keys tracked in governance map (e.g., if drives were partially offline).
        for obj in self.objects_a.values() {
            discovered_by_bucket
                .entry(obj.bucket.clone())
                .or_default()
                .insert(obj.key.clone());
        }

        // Order buckets fairly with per-bucket checkpoint resume so a huge bucket never starves others.
        let mut bucket_order: Vec<String> = discovered_by_bucket.keys().cloned().collect();
        let usage_bootstrap =
            crate::scanner::inspect_cluster_usage_bootstrap(&self.site_a, &bucket_order);
        self.last_usage_bootstrap_status = usage_bootstrap.clone();
        if usage_bootstrap != crate::scanner::UsageBootstrapStatus::Ready {
            self.src_mut(ScannerWorkSource::Usage).failed += 1;
            self.summary.published_usage.clear();
            lock_client.release(&lease).await;
            trace.push(format!(
                "cycle={cycle_id} usage_bootstrap_blocked={usage_bootstrap:?}"
            ));
            return ops;
        }
        if let Some(resume_b) = self.bucket_checkpoints.keys().next().cloned()
            && let Some(pos) = bucket_order.iter().position(|b| b == &resume_b)
        {
            bucket_order.rotate_left(pos);
            self.summary.checkpoint_resumes += 1;
            self.probes.reachable(
                "scanner.bucket_quantum_checkpoint_resumed",
                json!({"cycle": cycle_id, "bucket": resume_b}),
            );
        }

        let mut served_buckets = BTreeSet::new();
        let mut completed_in_cycle = 0u64;
        let continuing_sweep = !self.bucket_checkpoints.is_empty();
        if !continuing_sweep {
            self.sweep_completed_buckets.clear();
        }
        self.completed_bucket_usage
            .retain(|b, _| discovered_by_bucket.contains_key(b));

        for bucket in bucket_order {
            if continuing_sweep && self.sweep_completed_buckets.contains(&bucket) {
                continue;
            }
            served_buckets.insert(bucket.clone());
            let resume_from = self.bucket_checkpoints.get(&bucket).cloned();
            let mut bucket_usage = if resume_from.is_some() {
                let mut partial = self.in_progress_usage.remove(&bucket).unwrap_or_default();
                partial.certified_cycle = cycle_id;
                partial.certified_epoch = self.leader_epoch;
                partial
            } else {
                BucketUsageSnapshot {
                    certified_cycle: cycle_id,
                    certified_epoch: self.leader_epoch,
                    ..Default::default()
                }
            };
            let keys: Vec<String> = discovered_by_bucket
                .get(&bucket)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|k| resume_from.as_ref().is_none_or(|rf| k >= rf))
                .collect();

            let mut bucket_truncated = false;
            for (bucket_budget_used, key) in keys.into_iter().enumerate() {
                if bucket_budget_used >= self.bucket_quantum_objects {
                    self.bucket_checkpoints.insert(bucket.clone(), key);
                    bucket_truncated = true;
                    break;
                }
                ops += 1;
                self.summary.objects_scanned += 1;

                let est_bytes = self
                    .objects_a
                    .get(&format!("{bucket}/{key}"))
                    .map(|o| o.logical_size.max(512))
                    .unwrap_or(1024);
                let step_start = self.clock.now_instant();
                self.pacing.admit_before_io(1, est_bytes).await;
                self.process_single_item(
                    &coord,
                    &bucket,
                    &key,
                    deep_bitrot_active,
                    &mut bucket_usage,
                    trace,
                )
                .await;
                let elapsed = self
                    .clock
                    .now_instant()
                    .saturating_duration_since(step_start);
                self.pacing.pace_op(elapsed, 1, est_bytes).await;
            }
            if bucket_truncated {
                self.in_progress_usage.insert(bucket, bucket_usage);
            } else {
                self.bucket_checkpoints.remove(&bucket);
                self.sweep_completed_buckets.insert(bucket.clone());
                self.completed_bucket_usage.insert(bucket, bucket_usage);
                completed_in_cycle += 1;
            }
        }

        // 6. Drain Bucket Replication MRF retry backlog.
        ops += self.drain_replication_backlog(&coord, trace).await;

        // 7. Site Replication active-active boundary signal & anti-entropy reconciliation.
        ops += self.reconcile_site_replication(&coord, trace).await;

        // 8. Publish certified usage snapshot directly from scanned `completed_bucket_usage`
        // once all bucket checkpoints have drained (testing CrashPoint::UsagePublishBeforeRename).
        if self.bucket_checkpoints.is_empty()
            && self.completed_bucket_usage.len() == discovered_by_bucket.len()
        {
            self.sweep_completed_buckets.clear();
            self.src_mut(ScannerWorkSource::Usage).checked += completed_in_cycle.max(1);
            let publish_key = format!("usage/cycle-{cycle_id}");
            let staged_ok = if self
                .site_a
                .crashes
                .take_if_armed(CrashPoint::UsagePublishBeforeRename, &publish_key)
            {
                self.probes.reachable(
                    "scanner.usage_publish_crash_recovered",
                    json!({"cycle": cycle_id}),
                );
                self.src_mut(ScannerWorkSource::Usage).failed += 1;
                trace.push(format!("cycle={cycle_id} usage_publish_crashed"));
                false
            } else {
                true
            };
            if staged_ok {
                for snap in self.completed_bucket_usage.values_mut() {
                    snap.certified_cycle = cycle_id;
                    snap.certified_epoch = self.leader_epoch;
                }
                self.summary.published_usage = self.completed_bucket_usage.clone();
                if self.persist_usage_v2_floor {
                    let encoded = serde_json::to_vec(&self.summary.published_usage)
                        .expect("serialize published_usage v2 floor");
                    crate::scanner::write_durable_metadata_all_drives(
                        &self.site_a,
                        crate::scanner::V2_DATA_USAGE_OBJECT_NAME,
                        &encoded,
                    )
                    .await;
                }
                self.src_mut(ScannerWorkSource::Usage).executed +=
                    self.summary.published_usage.len() as u64;
            }
        }

        self.summary.buckets_served_per_cycle.push(served_buckets);
        self.summary.completed_cycles += 1;
        lock_client.release(&lease).await;
        trace.push(format!(
            "cycle={cycle_id} epoch={} scanned={} deep={deep_bitrot_active}",
            self.leader_epoch, self.summary.objects_scanned
        ));
        ops
    }

    async fn drain_priority_heal_queues(&mut self, coord: &str, trace: &mut Vec<String>) -> u64 {
        let mut ops = 0u64;
        let read_repairs = self.site_a.drain_read_repair_intents();
        let mrfs = self.site_a.drain_mrf_intents();

        let mut intents: Vec<(bool, MrfIntent)> = read_repairs
            .into_iter()
            .map(|m| (true, m))
            .chain(mrfs.into_iter().map(|m| (false, m)))
            .collect();

        // Deduplicate by (bucket, key) while preserving priority lane order.
        let mut seen = BTreeSet::new();
        intents.retain(|(_, m)| seen.insert((m.bucket.clone(), m.key.clone())));

        for (is_rr, intent) in intents {
            ops += 1;
            let full = format!("{}/{}", intent.bucket, intent.key);
            // INV-2: Never resurrect an ILM-expired or deleted object via stale MRF/RR!
            if let Some(tomb_gen) = self.tombstone_gen(false, &full)
                && intent.generation < tomb_gen
            {
                self.summary.resurrections_blocked += 1;
                self.src_mut(ScannerWorkSource::Heal).skipped += 1;
                self.probes.reachable(
                    "scanner.mrf_stale_resurrection_blocked",
                    json!({"key": full, "intent_gen": intent.generation, "tomb_gen": tomb_gen}),
                );
                continue;
            }

            self.src_mut(ScannerWorkSource::Heal).checked += 1;
            self.src_mut(ScannerWorkSource::Heal).queued += 1;
            self.pacing.admit_before_io(2, 2048).await;
            let io_class = if is_rr {
                IoClass::ScannerHeal
            } else {
                IoClass::ScannerMrf
            };
            let heal_res = with_io_class(
                io_class,
                self.site_a
                    .heal_object_locked(coord, &intent.bucket, &intent.key),
            )
            .await;
            match heal_res {
                Ok(repaired) => {
                    self.src_mut(ScannerWorkSource::Heal).executed += 1;
                    if is_rr {
                        self.summary.read_repair_drained += 1;
                    } else {
                        self.summary.mrf_drained += 1;
                    }
                    if intent.reason == MrfReason::ReadRepairBitrot && repaired > 0 {
                        self.src_mut(ScannerWorkSource::Bitrot).executed += 1;
                    }
                }
                Err(StoreError::UnrecoverableBitrot { .. }) => {
                    // Quarantine PERMANENT unrecoverable corruption instead of infinite retry storm (INV-7).
                    self.quarantine_unrecoverable(false, &full, trace, "priority_heal_queue");
                }
                Err(_) => {
                    self.src_mut(ScannerWorkSource::Heal).failed += 1;
                }
            }
        }
        ops
    }

    async fn drain_remote_tier_gc(&mut self) -> u64 {
        let mut ops = 0u64;
        let tier_names: Vec<String> = self.remote_tiers.keys().cloned().collect();
        for tname in tier_names {
            let tier = self.remote_tiers.get(&tname).expect("tier").clone();
            if tier.is_offline() {
                continue;
            }
            let pending: Vec<String> = {
                let mut q = tier.free_version_gc_queue.lock().expect("gc queue");
                std::mem::take(&mut *q)
            };
            let mut retry = Vec::new();
            for rkey in pending {
                ops += 1;
                if tier.delete_remote(&rkey).await.is_err() {
                    retry.push(rkey);
                }
            }
            if !retry.is_empty() {
                tier.free_version_gc_queue
                    .lock()
                    .expect("gc queue")
                    .extend(retry);
            }
        }
        ops
    }

    fn account_item_usage(
        &mut self,
        full: &str,
        ilm_transitioned: bool,
        bucket_usage: &mut BucketUsageSnapshot,
    ) {
        if let Some(cur) = self.objects_a.get(full).cloned() {
            self.src_mut(ScannerWorkSource::Usage).checked += 1;
            if cur.deleted {
                bucket_usage.delete_markers += 1;
            } else {
                bucket_usage.live_objects += 1;
                bucket_usage.logical_bytes += cur.logical_size;
                if cur.tier_stub.is_some() || ilm_transitioned {
                    bucket_usage.tiered_objects += 1;
                }
            }
            for status in cur.repl_status.values() {
                match status {
                    ReplStatus::Completed => bucket_usage.replicated_objects += 1,
                    ReplStatus::Pending => bucket_usage.pending_repl_objects += 1,
                    ReplStatus::Failed => bucket_usage.failed_repl_objects += 1,
                    ReplStatus::Replica => {}
                }
            }
        }
    }

    /// Synchronize governance metadata for keys written or overwritten directly on `site_a`
    /// outside `fg_put_object` (such as concurrent `cluster.put_object` foreground load),
    /// ensuring drive-walked keys always undergo heal, bitrot, replication, and usage accounting.
    async fn ensure_tracked_on_site_a(
        &mut self,
        coord: &str,
        bucket: &str,
        key: &str,
    ) -> Option<GovernedObject> {
        let full = format!("{bucket}/{key}");
        let needs_inspect = match self.objects_a.get(&full) {
            None => true,
            Some(existing) => existing.site_origin == "external",
        };
        if needs_inspect {
            let inspected = with_io_class(
                IoClass::ScannerUsage,
                self.site_a.inspect_object_state(coord, bucket, key),
            )
            .await;
            match inspected {
                Ok(Some(meta)) => {
                    let now_ns = self.clock.now_instant().0;
                    let repl_status = self.default_repl_status_for_bucket(bucket, key);
                    let entry =
                        self.objects_a
                            .entry(full.clone())
                            .or_insert_with(|| GovernedObject {
                                bucket: bucket.to_string(),
                                key: key.to_string(),
                                version_id: meta.version_id.clone(),
                                generation: meta.generation,
                                logical_size: meta.orig_len as u64,
                                payload_sha256: meta.payload_sha256.clone(),
                                created_ns: now_ns,
                                tags: BTreeMap::new(),
                                worm_mode: None,
                                retain_until_ns: 0,
                                legal_hold: false,
                                deleted: meta.is_delete_marker,
                                expired_by_ilm: false,
                                tier_stub: None,
                                is_noncurrent: false,
                                restore_ongoing: false,
                                restore_expires_ns: None,
                                repl_status: repl_status.clone(),
                                site_origin: "external".to_string(),
                                site_stamp: now_ns.max(1),
                                unrecoverable_quarantined: false,
                            });
                    if meta.generation > entry.generation {
                        entry.generation = meta.generation;
                        entry.version_id = meta.version_id;
                        entry.logical_size = meta.orig_len as u64;
                        entry.payload_sha256 = meta.payload_sha256;
                        entry.deleted = meta.is_delete_marker;
                        entry.site_stamp = now_ns.max(entry.site_stamp + 1);
                        entry.repl_status = repl_status;
                    }
                }
                Ok(None) => {
                    // Only uncommitted orphans on disk: reconcile via heal and skip usage.
                    let _ = with_io_class(
                        IoClass::ScannerHeal,
                        self.site_a.scrub_and_heal_object(coord, bucket, key),
                    )
                    .await;
                    return None;
                }
                Err(_) => {
                    self.src_mut(ScannerWorkSource::Heal).failed += 1;
                    return self.objects_a.get(&full).cloned();
                }
            }
        }
        self.objects_a.get(&full).cloned()
    }

    async fn process_single_item(
        &mut self,
        coord: &str,
        bucket: &str,
        key: &str,
        deep_bitrot_active: bool,
        bucket_usage: &mut BucketUsageSnapshot,
        trace: &mut Vec<String>,
    ) {
        let full = format!("{bucket}/{key}");
        let now_ns = self.clock.now_instant().0;

        let Some(obj_snapshot) = self.ensure_tracked_on_site_a(coord, bucket, key).await else {
            return;
        };

        // Skip already quarantined unrecoverable objects cleanly while preserving on-disk
        // metadata usage accounting (INV-5 & INV-7).
        if self.is_quarantined(false, &full) {
            self.src_mut(ScannerWorkSource::Bitrot).skipped += 1;
            self.account_item_usage(&full, false, bucket_usage);
            return;
        }

        // --- Step A: Evaluate ILM Rules (mirroring item_actions.rs) ---
        let mut ilm_deleted = false;
        let mut ilm_transitioned = false;
        if !obj_snapshot.deleted
            && let Some(rules) = self.ilm_rules.get(bucket).cloned()
            && !rules.is_empty()
        {
            let rules_sig = Self::ilm_rules_signature(&rules);
            let has_exp_or_noncurrent = rules
                .iter()
                .any(|r| r.expire_after_secs.is_some() || r.noncurrent_expire_after_secs.is_some());
            let can_fast_skip_settled_stub = !has_exp_or_noncurrent
                && !obj_snapshot.is_noncurrent
                && !obj_snapshot.restore_ongoing
                && obj_snapshot.restore_expires_ns.is_none()
                && obj_snapshot.tier_stub.as_ref().is_some_and(|stub| {
                    stub.transition_status == TransitionStatus::Complete
                        && stub.rule_signature == rules_sig
                });

            if can_fast_skip_settled_stub {
                self.src_mut(ScannerWorkSource::Lifecycle).skipped += 1;
                self.probes.reachable(
                    "scanner.ilm_settled_stub_fast_skipped",
                    json!({"key": full, "rule_sig": rules_sig}),
                );
            } else {
                self.src_mut(ScannerWorkSource::Lifecycle).checked += 1;
                if !obj_snapshot.restore_ongoing
                    && let Some(exp_ns) = obj_snapshot.restore_expires_ns
                    && now_ns >= exp_ns
                    && let Some(obj) = self.objects_a.get_mut(&full)
                {
                    obj.restore_expires_ns = None;
                }
                let mut transition_failed = false;
                for rule in &rules {
                    if !key.starts_with(&rule.prefix) {
                        continue;
                    }
                    if !rule
                        .required_tags
                        .iter()
                        .all(|(tk, tv)| obj_snapshot.tags.get(tk) == Some(tv))
                    {
                        continue;
                    }
                    if let Some(min_sz) = rule.min_size_bytes
                        && obj_snapshot.logical_size < min_sz
                    {
                        continue;
                    }
                    let age_secs = now_ns.saturating_sub(obj_snapshot.created_ns) / 1_000_000_000;

                    // 1. ILM Expiration (current or noncurrent)
                    let effective_exp_secs = if obj_snapshot.is_noncurrent {
                        rule.noncurrent_expire_after_secs
                    } else {
                        rule.expire_after_secs
                    };
                    if let Some(exp_secs) = effective_exp_secs
                        && age_secs >= exp_secs
                    {
                        // INV-3: WORM Protection dominates ILM Expiration even under clock skew!
                        if obj_snapshot.is_worm_protected(now_ns) {
                            self.summary.worm_deletions_blocked += 1;
                            self.src_mut(ScannerWorkSource::Lifecycle).skipped += 1;
                            self.probes.always(
                                "invariant.inv3_worm_immune_to_ilm",
                                true,
                                json!({"key": full, "rule": rule.id}),
                            );
                            continue;
                        }
                        self.src_mut(ScannerWorkSource::Lifecycle).queued += 1;
                        self.pacing.admit_before_io(3, 1024).await;
                        let del_res = with_io_class(
                            IoClass::ScannerLifecycle,
                            self.site_a.delete_object(coord, bucket, key),
                        )
                        .await;
                        if let Ok(dr) = del_res {
                            ilm_deleted = true;
                            self.src_mut(ScannerWorkSource::Lifecycle).executed += 1;
                            self.record_tombstone(false, &full, dr.generation);
                            // Remote tier free-version GC + CrashPoint::IlmDeleteBeforeRemoteFree.
                            if let Some(stub) = &obj_snapshot.tier_stub
                                && let Some(tier) = self.remote_tiers.get(&stub.tier_name).cloned()
                            {
                                if self
                                    .site_a
                                    .crashes
                                    .take_if_armed(CrashPoint::IlmDeleteBeforeRemoteFree, &full)
                                {
                                    tier.free_version_gc_queue
                                        .lock()
                                        .expect("gc queue")
                                        .push(stub.remote_key.clone());
                                    self.probes.reachable(
                                        "scanner.ilm_delete_before_remote_free_queued",
                                        json!({"key": full}),
                                    );
                                } else if tier.delete_remote(&stub.remote_key).await.is_err() {
                                    tier.free_version_gc_queue
                                        .lock()
                                        .expect("gc queue")
                                        .push(stub.remote_key.clone());
                                }
                            }
                            if let Some(obj) = self.objects_a.get_mut(&full) {
                                obj.deleted = true;
                                obj.expired_by_ilm = true;
                                obj.generation = dr.generation;
                                obj.version_id = dr.version_id;
                                obj.tier_stub = None;
                                obj.site_stamp = now_ns.max(obj.site_stamp + 1);
                                // INV-4: If bucket replication rules propagate delete markers, mark pending.
                                for status in obj.repl_status.values_mut() {
                                    if *status != ReplStatus::Replica {
                                        *status = ReplStatus::Pending;
                                    }
                                }
                            }
                            // Immediately settle delete marker replication if applicable (INV-4).
                            self.process_bucket_replication(coord, bucket, key, trace)
                                .await;
                            break;
                        } else {
                            self.src_mut(ScannerWorkSource::Lifecycle).failed += 1;
                        }
                    }

                    // 2. ILM Cold-Tier Transition
                    if !ilm_deleted
                        && !obj_snapshot.is_noncurrent
                        && let (Some(tr_secs), Some(tier_name)) =
                            (rule.transition_after_secs, &rule.transition_tier)
                        && age_secs >= tr_secs
                    {
                        if let Some(existing) = &obj_snapshot.tier_stub
                            && existing.transition_status == TransitionStatus::Complete
                            && existing.tier_name == *tier_name
                        {
                            if let Some(obj) = self.objects_a.get_mut(&full)
                                && let Some(stub) = obj.tier_stub.as_mut()
                            {
                                stub.rule_signature = rules_sig.clone();
                            }
                            ilm_transitioned = true;
                            break;
                        }
                        if let Some(tier) = self.remote_tiers.get(tier_name).cloned() {
                            self.src_mut(ScannerWorkSource::Lifecycle).queued += 1;
                            self.pacing
                                .admit_before_io(4, obj_snapshot.logical_size.max(1024))
                                .await;
                            // INV-1 (Heal-Before-Propagate): Deep heal & verify payload BEFORE transitioning!
                            match with_io_class(
                                IoClass::ScannerBitrot,
                                self.site_a.scrub_and_heal_object(coord, bucket, key),
                            )
                            .await
                            {
                                Ok(healed) => {
                                    if healed > 0 {
                                        self.summary.bitrot_healed_before_propagate += 1;
                                        self.src_mut(ScannerWorkSource::Bitrot).executed += 1;
                                        self.src_mut(ScannerWorkSource::Heal).queued += 1;
                                        self.src_mut(ScannerWorkSource::Heal).executed += 1;
                                        self.probes.reachable(
                                            "scanner.heal_before_ilm_transition",
                                            json!({"key": full, "healed": healed}),
                                        );
                                    }
                                }
                                Err(StoreError::UnrecoverableBitrot { .. }) => {
                                    self.quarantine_unrecoverable(
                                        false,
                                        &full,
                                        trace,
                                        "ilm_transition",
                                    );
                                    self.src_mut(ScannerWorkSource::Lifecycle).failed += 1;
                                    self.account_item_usage(&full, false, bucket_usage);
                                    return;
                                }
                                Err(_) => {
                                    self.src_mut(ScannerWorkSource::Heal).failed += 1;
                                    self.src_mut(ScannerWorkSource::Lifecycle).failed += 1;
                                    transition_failed = true;
                                    break;
                                }
                            }
                            let got = with_io_class(
                                IoClass::ScannerLifecycle,
                                self.site_a.get_object(coord, bucket, key),
                            )
                            .await;
                            match got {
                                Ok(res) => {
                                    let remote_key = format!("{bucket}/{key}/{}", res.version_id);
                                    if tier
                                        .put_remote(&remote_key, Bytes::from(res.payload.clone()))
                                        .await
                                        .is_ok()
                                    {
                                        if self.site_a.crashes.take_if_armed(
                                            CrashPoint::IlmTierBeforeStubFsync,
                                            &full,
                                        ) {
                                            // Crash before local stub commits: object remains safely local!
                                            self.probes.reachable(
                                                "scanner.ilm_tier_crash_before_stub_safe",
                                                json!({"key": full}),
                                            );
                                            self.src_mut(ScannerWorkSource::Lifecycle).failed += 1;
                                            transition_failed = true;
                                        } else {
                                            if let Some(obj) = self.objects_a.get_mut(&full) {
                                                obj.tier_stub = Some(TierStub {
                                                    tier_name: tier_name.clone(),
                                                    remote_key,
                                                    payload_sha256: res.payload_sha256,
                                                    generation: res.generation,
                                                    transition_status: TransitionStatus::Complete,
                                                    rule_signature: rules_sig.clone(),
                                                });
                                            }
                                            ilm_transitioned = true;
                                            self.src_mut(ScannerWorkSource::Lifecycle).executed +=
                                                1;
                                        }
                                    } else {
                                        self.src_mut(ScannerWorkSource::Lifecycle).failed += 1;
                                        transition_failed = true;
                                    }
                                }
                                Err(_) => {
                                    self.src_mut(ScannerWorkSource::Lifecycle).failed += 1;
                                    transition_failed = true;
                                }
                            }
                            break;
                        }
                    }
                }
                if !ilm_deleted
                    && !transition_failed
                    && !has_exp_or_noncurrent
                    && !obj_snapshot.is_noncurrent
                    && let Some(obj) = self.objects_a.get_mut(&full)
                    && !obj.restore_ongoing
                    && obj.restore_expires_ns.is_none()
                    && let Some(stub) = obj.tier_stub.as_mut()
                    && stub.transition_status == TransitionStatus::Complete
                {
                    stub.rule_signature = rules_sig;
                }
            }
        }

        // --- Step B: Deep Bitrot & Background Heal (for retained non-quarantined objects) ---
        if !ilm_deleted && !self.is_quarantined(false, &full) {
            let object_age_ns = now_ns.saturating_sub(obj_snapshot.created_ns);
            let run_deep = deep_bitrot_active && object_age_ns >= self.deep_verify_cooldown_ns;
            if run_deep {
                self.src_mut(ScannerWorkSource::Bitrot).checked += 1;
            }
            self.src_mut(ScannerWorkSource::Heal).checked += 1;

            let io_class = if run_deep {
                IoClass::ScannerBitrot
            } else {
                IoClass::ScannerHeal
            };
            self.pacing
                .admit_before_io(2, obj_snapshot.logical_size.max(1024))
                .await;
            let heal_res = with_io_class(
                io_class,
                self.site_a.scrub_and_heal_object(coord, bucket, key),
            )
            .await;
            match heal_res {
                Ok(repaired) => {
                    if repaired > 0 {
                        self.src_mut(ScannerWorkSource::Heal).queued += 1;
                        self.src_mut(ScannerWorkSource::Heal).executed += 1;
                        if run_deep {
                            self.src_mut(ScannerWorkSource::Bitrot).queued += 1;
                            self.src_mut(ScannerWorkSource::Bitrot).executed += 1;
                        }
                    } else if run_deep {
                        // Healthy verified deep scan still counts as executed check.
                        self.src_mut(ScannerWorkSource::Bitrot).executed += 1;
                    }
                }
                Err(StoreError::UnrecoverableBitrot { .. }) => {
                    self.quarantine_unrecoverable(false, &full, trace, "deep_bitrot");
                    self.account_item_usage(&full, false, bucket_usage);
                    return;
                }
                Err(_) => {
                    self.src_mut(ScannerWorkSource::Heal).failed += 1;
                }
            }

            // --- Step C: Bucket Replication Repair Admission ---
            self.process_bucket_replication(coord, bucket, key, trace)
                .await;
        }

        // --- Step D: Per-item Usage Accounting ---
        self.account_item_usage(&full, ilm_transitioned, bucket_usage);
    }

    async fn process_bucket_replication(
        &mut self,
        coord: &str,
        bucket: &str,
        key: &str,
        trace: &mut Vec<String>,
    ) {
        let Some(rules) = self.bucket_repl_rules.get(bucket).cloned() else {
            return;
        };
        let full = format!("{bucket}/{key}");
        let Some(obj) = self.objects_a.get(&full).cloned() else {
            return;
        };
        if obj.unrecoverable_quarantined {
            return;
        }

        for rule in rules {
            if !key.starts_with(&rule.prefix) {
                continue;
            }
            let cur_status = obj
                .repl_status
                .get(&rule.target_name)
                .copied()
                .unwrap_or(ReplStatus::Pending);
            if matches!(cur_status, ReplStatus::Completed | ReplStatus::Replica) {
                if cur_status == ReplStatus::Replica {
                    self.summary.replication_loops_blocked += 1;
                }
                continue;
            }
            if obj.deleted && !rule.replicate_delete_markers {
                if let Some(o) = self.objects_a.get_mut(&full) {
                    o.repl_status
                        .insert(rule.target_name.clone(), ReplStatus::Completed);
                }
                continue;
            }

            self.src_mut(ScannerWorkSource::BucketReplication).checked += 1;
            self.src_mut(ScannerWorkSource::BucketReplication).queued += 1;

            if self.repl_target_offline.contains(&rule.target_name) {
                if let Some(o) = self.objects_a.get_mut(&full) {
                    o.repl_status
                        .insert(rule.target_name.clone(), ReplStatus::Failed);
                }
                if self
                    .site_a
                    .crashes
                    .take_if_armed(CrashPoint::ReplBacklogBeforeFsync, &full)
                {
                    // Even if volatile backlog is lost on crash, scanner drive walk rediscovers FAILED/PENDING xl.meta!
                    self.probes.reachable(
                        "scanner.repl_backlog_crash_recovered_by_walk",
                        json!({"key": full, "target": rule.target_name}),
                    );
                } else {
                    self.repl_mrf_backlog.push_back((
                        bucket.to_string(),
                        key.to_string(),
                        rule.target_name.clone(),
                    ));
                }
                self.src_mut(ScannerWorkSource::BucketReplication).failed += 1;
                continue;
            }

            let Some(target_cluster) = self.repl_targets.get(&rule.target_name).cloned() else {
                continue;
            };
            let target_via = target_cluster.topology.node_ids()[0].clone();

            if obj.deleted {
                let res = with_io_class(
                    IoClass::ScannerBucketRepl,
                    target_cluster.delete_object(&target_via, bucket, key),
                )
                .await;
                if res.is_ok() {
                    if let Some(o) = self.objects_a.get_mut(&full) {
                        o.repl_status
                            .insert(rule.target_name.clone(), ReplStatus::Completed);
                    }
                    self.src_mut(ScannerWorkSource::BucketReplication).executed += 1;
                } else {
                    self.src_mut(ScannerWorkSource::BucketReplication).failed += 1;
                }
                continue;
            }

            // INV-1 (Heal-Before-Propagate): Repair any degraded/bitrot shards before replicating!
            self.pacing
                .admit_before_io(4, obj.logical_size.max(1024))
                .await;
            match with_io_class(
                IoClass::ScannerBitrot,
                self.site_a.scrub_and_heal_object(coord, bucket, key),
            )
            .await
            {
                Ok(healed) => {
                    if healed > 0 {
                        self.summary.bitrot_healed_before_propagate += 1;
                        self.src_mut(ScannerWorkSource::Bitrot).executed += 1;
                        self.src_mut(ScannerWorkSource::Heal).queued += 1;
                        self.src_mut(ScannerWorkSource::Heal).executed += 1;
                        self.probes.reachable(
                            "scanner.heal_before_bucket_replication",
                            json!({"key": full, "healed": healed}),
                        );
                    }
                }
                Err(StoreError::UnrecoverableBitrot { .. }) => {
                    self.quarantine_unrecoverable(false, &full, trace, "bucket_replication");
                    self.src_mut(ScannerWorkSource::BucketReplication).failed += 1;
                    return;
                }
                Err(_) => {
                    if let Some(o) = self.objects_a.get_mut(&full) {
                        o.repl_status
                            .insert(rule.target_name.clone(), ReplStatus::Failed);
                    }
                    self.repl_mrf_backlog.push_back((
                        bucket.to_string(),
                        key.to_string(),
                        rule.target_name.clone(),
                    ));
                    self.src_mut(ScannerWorkSource::Heal).failed += 1;
                    self.src_mut(ScannerWorkSource::BucketReplication).failed += 1;
                    continue;
                }
            }

            let got = with_io_class(
                IoClass::ScannerBucketRepl,
                self.site_a.get_object(coord, bucket, key),
            )
            .await;
            match got {
                Ok(res) => {
                    let put_res = with_io_class(
                        IoClass::ScannerBucketRepl,
                        target_cluster.put_object(
                            &target_via,
                            bucket,
                            key,
                            &res.payload,
                            PutConditions::default(),
                        ),
                    )
                    .await;
                    if put_res.is_ok() {
                        if let Some(o) = self.objects_a.get_mut(&full) {
                            o.repl_status
                                .insert(rule.target_name.clone(), ReplStatus::Completed);
                        }
                        self.src_mut(ScannerWorkSource::BucketReplication).executed += 1;
                    } else {
                        if let Some(o) = self.objects_a.get_mut(&full) {
                            o.repl_status
                                .insert(rule.target_name.clone(), ReplStatus::Failed);
                        }
                        self.repl_mrf_backlog.push_back((
                            bucket.to_string(),
                            key.to_string(),
                            rule.target_name.clone(),
                        ));
                        self.src_mut(ScannerWorkSource::BucketReplication).failed += 1;
                    }
                }
                Err(_) => {
                    self.src_mut(ScannerWorkSource::BucketReplication).failed += 1;
                }
            }
        }
    }

    async fn drain_replication_backlog(&mut self, coord: &str, trace: &mut Vec<String>) -> u64 {
        let mut ops = 0u64;
        let len = self.repl_mrf_backlog.len();
        for _ in 0..len {
            let Some((b, k, target)) = self.repl_mrf_backlog.pop_front() else {
                break;
            };
            if self.repl_target_offline.contains(&target) {
                self.repl_mrf_backlog.push_back((b, k, target));
                continue;
            }
            ops += 1;
            self.process_bucket_replication(coord, &b, &k, trace).await;
        }
        ops
    }

    /// Active-active Site Replication anti-entropy driven by Scanner boundary signals.
    /// Enforces INV-1 (heal before sync), INV-2 (tombstones dominate stale live peers),
    /// INV-4 (zero replication loop), and INV-5 (idempotent non-inflating accounting).
    async fn reconcile_site_replication(&mut self, coord_a: &str, trace: &mut Vec<String>) -> u64 {
        let mut ops = 0u64;
        if self.site_repl_buckets.is_empty() {
            return ops;
        }
        if self.site_link_partitioned {
            self.src_mut(ScannerWorkSource::SiteReplication).skipped += 1;
            trace.push("site_repl_deferred=wan_partitioned".to_string());
            return ops;
        }

        let coord_b = self
            .site_b
            .topology
            .node_ids()
            .into_iter()
            .find(|n| !self.site_b.network.is_node_down(n))
            .unwrap_or_else(|| self.site_b.topology.node_ids()[0].clone());

        let mut all_keys = BTreeSet::new();
        for obj in self.objects_a.values().chain(self.objects_b.values()) {
            if self.site_repl_buckets.contains(&obj.bucket) {
                all_keys.insert(format!("{}/{}", obj.bucket, obj.key));
            }
        }

        for full in all_keys {
            self.src_mut(ScannerWorkSource::SiteReplication).checked += 1;
            let a_opt = self.objects_a.get(&full).cloned();
            let b_opt = self.objects_b.get(&full).cloned();
            if a_opt.as_ref().is_some_and(|o| o.unrecoverable_quarantined)
                || b_opt.as_ref().is_some_and(|o| o.unrecoverable_quarantined)
            {
                continue;
            }

            // Already converged on same state & digest -> block loop (INV-4).
            if let (Some(a), Some(b)) = (&a_opt, &b_opt)
                && a.deleted == b.deleted
                && a.payload_sha256 == b.payload_sha256
                && a.site_stamp == b.site_stamp
            {
                self.summary.replication_loops_blocked += 1;
                continue;
            }

            // Choose winning causal state: tombstones win ties and strictly higher stamps win.
            let a_wins = match (&a_opt, &b_opt) {
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (Some(a), Some(b)) => {
                    if a.deleted && !b.deleted && a.site_stamp >= b.site_stamp {
                        true
                    } else if b.deleted && !a.deleted && b.site_stamp >= a.site_stamp {
                        false
                    } else {
                        (a.site_stamp, &a.site_origin) >= (b.site_stamp, &b.site_origin)
                    }
                }
                (None, None) => continue,
            };

            let (winner, src_cluster, dst_cluster, src_coord, dst_coord, dst_is_b) = if a_wins {
                (
                    a_opt.expect("a"),
                    Arc::clone(&self.site_a),
                    Arc::clone(&self.site_b),
                    coord_a.to_string(),
                    coord_b.clone(),
                    true,
                )
            } else {
                (
                    b_opt.expect("b"),
                    Arc::clone(&self.site_b),
                    Arc::clone(&self.site_a),
                    coord_b.clone(),
                    coord_a.to_string(),
                    false,
                )
            };

            // INV-2 guard (symmetric across Site A and Site B): never let a stale live peer
            // overwrite a newer local ILM/delete tombstone on either site.
            let dst_map_ref = if dst_is_b {
                &self.objects_b
            } else {
                &self.objects_a
            };
            if !winner.deleted
                && let Some(tomb_gen) = self.tombstone_gen(dst_is_b, &full)
                && dst_map_ref
                    .get(&full)
                    .is_some_and(|local| local.deleted && local.generation >= tomb_gen)
            {
                self.summary.resurrections_blocked += 1;
                self.probes.reachable(
                    "scanner.site_repl_resurrection_blocked",
                    json!({"key": full, "dst_site": if dst_is_b { "site-b" } else { "site-a" }}),
                );
                continue;
            }

            self.src_mut(ScannerWorkSource::SiteReplication).queued += 1;
            self.pacing
                .admit_before_io(4, winner.logical_size.max(1024))
                .await;
            ops += 1;

            if winner.deleted {
                // INV-3 guard: never delete a WORM-protected target.
                let now_ns = self.clock.now_instant().0;
                let dst_map = if dst_is_b {
                    &self.objects_b
                } else {
                    &self.objects_a
                };
                if dst_map
                    .get(&full)
                    .is_some_and(|d| d.is_worm_protected(now_ns))
                {
                    self.summary.worm_deletions_blocked += 1;
                    self.src_mut(ScannerWorkSource::SiteReplication).skipped += 1;
                    continue;
                }
                if let Ok(del_res) = with_io_class(
                    IoClass::ScannerSiteRepl,
                    dst_cluster.delete_object(&dst_coord, &winner.bucket, &winner.key),
                )
                .await
                {
                    self.record_tombstone(dst_is_b, &full, del_res.generation);
                    let mut synced = winner.clone();
                    synced.deleted = true;
                    synced.generation = del_res.generation;
                    synced.version_id = del_res.version_id;
                    synced.tier_stub = None;
                    synced.repl_status = if dst_is_b {
                        BTreeMap::new()
                    } else {
                        self.default_repl_status_for_bucket(&winner.bucket, &winner.key)
                    };
                    if dst_is_b {
                        self.objects_b.insert(full.clone(), synced);
                    } else {
                        self.objects_a.insert(full.clone(), synced);
                    }
                    self.src_mut(ScannerWorkSource::SiteReplication).executed += 1;
                } else {
                    self.src_mut(ScannerWorkSource::SiteReplication).failed += 1;
                }
            } else {
                // INV-1: Heal source bitrot before syncing across sites!
                let src_is_b = !a_wins;
                match with_io_class(
                    IoClass::ScannerBitrot,
                    src_cluster.scrub_and_heal_object(&src_coord, &winner.bucket, &winner.key),
                )
                .await
                {
                    Ok(healed) => {
                        if healed > 0 {
                            self.summary.bitrot_healed_before_propagate += 1;
                            self.src_mut(ScannerWorkSource::Bitrot).executed += 1;
                            self.src_mut(ScannerWorkSource::Heal).queued += 1;
                            self.src_mut(ScannerWorkSource::Heal).executed += 1;
                            self.probes.reachable(
                                "scanner.heal_before_site_replication",
                                json!({"key": full, "healed": healed}),
                            );
                        }
                    }
                    Err(StoreError::UnrecoverableBitrot { .. }) => {
                        self.quarantine_unrecoverable(src_is_b, &full, trace, "site_replication");
                        self.src_mut(ScannerWorkSource::SiteReplication).failed += 1;
                        continue;
                    }
                    Err(_) => {
                        self.src_mut(ScannerWorkSource::Heal).failed += 1;
                        self.src_mut(ScannerWorkSource::SiteReplication).failed += 1;
                        continue;
                    }
                }

                if let Ok(got) = with_io_class(
                    IoClass::ScannerSiteRepl,
                    src_cluster.get_object(&src_coord, &winner.bucket, &winner.key),
                )
                .await
                    && let Ok(put_res) = with_io_class(
                        IoClass::ScannerSiteRepl,
                        dst_cluster.put_object(
                            &dst_coord,
                            &winner.bucket,
                            &winner.key,
                            &got.payload,
                            PutConditions::default(),
                        ),
                    )
                    .await
                {
                    let prev_dst = if dst_is_b {
                        self.objects_b.get(&full)
                    } else {
                        self.objects_a.get(&full)
                    };
                    let preserved_tier_stub = prev_dst
                        .filter(|d| d.payload_sha256 == got.payload_sha256)
                        .and_then(|d| d.tier_stub.clone());
                    let dst_repl_status = if dst_is_b {
                        BTreeMap::new()
                    } else if let Some(prev) =
                        prev_dst.filter(|d| d.payload_sha256 == got.payload_sha256)
                    {
                        prev.repl_status.clone()
                    } else {
                        self.default_repl_status_for_bucket(&winner.bucket, &winner.key)
                    };
                    let mut synced = winner.clone();
                    synced.generation = put_res.generation;
                    synced.version_id = put_res.version_id;
                    synced.payload_sha256 = got.payload_sha256;
                    synced.tier_stub = preserved_tier_stub;
                    synced.repl_status = dst_repl_status;
                    if dst_is_b {
                        self.objects_b.insert(full.clone(), synced);
                    } else {
                        self.objects_a.insert(full.clone(), synced);
                    }
                    self.src_mut(ScannerWorkSource::SiteReplication).executed += 1;
                } else {
                    self.src_mut(ScannerWorkSource::SiteReplication).failed += 1;
                }
            }
        }
        ops
    }

    /// Verify INV-1 through INV-7 end-to-end against real `SimCluster`s and `SimRemoteTier`s.
    pub async fn verify_invariants(
        &self,
        oracle: &mut ConsistencyOracle,
        require_all_6_sources: bool,
    ) {
        let via_a = self.site_a.topology.node_ids()[0].clone();
        let via_b = self.site_b.topology.node_ids()[0].clone();

        // INV-1: Every tiered, bucket-replicated, and site-replicated object is bit-exact (zero bitrot propagated).
        for (full, obj) in &self.objects_a {
            if obj.unrecoverable_quarantined {
                continue;
            }
            // Check remote tier integrity.
            if let Some(stub) = &obj.tier_stub
                && let Some(tier) = self.remote_tiers.get(&stub.tier_name)
                && !tier.is_offline()
            {
                match tier.get_remote(&stub.remote_key).await {
                    Ok(bytes) => {
                        let actual = sha256_hex(&bytes);
                        let ok = actual == obj.payload_sha256;
                        self.probes.always(
                            "invariant.inv1_tier_payload_bit_exact",
                            ok,
                            json!({"key": full, "tier": stub.tier_name}),
                        );
                        if !ok {
                            oracle.record_violation(
                                "inv1_heal_before_propagate",
                                full,
                                format!(
                                    "tiered copy corrupted: expected {}, got {actual}",
                                    obj.payload_sha256
                                ),
                            );
                        }
                    }
                    Err(e) => {
                        oracle.record_violation(
                            "inv1_heal_before_propagate",
                            full,
                            format!("tiered copy unreadable: {e}"),
                        );
                    }
                }
            }

            // Check bucket replication targets (INV-1 & INV-4).
            if let Some(rules) = self.bucket_repl_rules.get(&obj.bucket) {
                for rule in rules {
                    if !obj.key.starts_with(&rule.prefix)
                        || self.repl_target_offline.contains(&rule.target_name)
                    {
                        continue;
                    }
                    let Some(target) = self.repl_targets.get(&rule.target_name) else {
                        continue;
                    };
                    let tvia = target.topology.node_ids()[0].clone();
                    if obj.deleted {
                        if rule.replicate_delete_markers {
                            let res = target.get_object(&tvia, &obj.bucket, &obj.key).await;
                            let gone = matches!(res, Err(StoreError::NotFound(_)));
                            self.probes.always(
                                "invariant.inv4_repl_delete_marker_converged",
                                gone,
                                json!({"key": full, "target": rule.target_name}),
                            );
                            if !gone {
                                oracle.record_violation(
                                    "inv4_ilm_repl_convergence",
                                    full,
                                    format!(
                                        "deleted object still visible on target {}",
                                        rule.target_name
                                    ),
                                );
                            }
                        }
                    } else {
                        match target.get_object(&tvia, &obj.bucket, &obj.key).await {
                            Ok(got) => {
                                let ok = got.payload_sha256 == obj.payload_sha256;
                                self.probes.always(
                                    "invariant.inv1_bucket_repl_bit_exact",
                                    ok,
                                    json!({"key": full, "target": rule.target_name}),
                                );
                                if !ok {
                                    oracle.record_violation(
                                        "inv1_heal_before_propagate",
                                        full,
                                        format!(
                                            "bucket replica digest mismatch on {}",
                                            rule.target_name
                                        ),
                                    );
                                }
                            }
                            Err(e) => {
                                oracle.record_violation(
                                    "inv4_ilm_repl_convergence",
                                    full,
                                    format!("replica missing on {}: {e}", rule.target_name),
                                );
                            }
                        }
                    }
                }
            }

            // INV-2: Deleted / ILM-expired objects MUST NOT be readable on Site A (zero resurrection).
            if obj.deleted {
                let res = self.site_a.get_object(&via_a, &obj.bucket, &obj.key).await;
                let gone = matches!(res, Err(StoreError::NotFound(_)));
                self.probes.always(
                    "invariant.inv2_no_resurrection",
                    gone,
                    json!({"key": full, "expired_by_ilm": obj.expired_by_ilm}),
                );
                if !gone {
                    oracle.record_violation(
                        "inv2_no_resurrection",
                        full,
                        format!("deleted/expired object resurrected on site_a: {res:?}"),
                    );
                }
            } else {
                // INV-3 & data durability: Live non-quarantined objects must be readable & bit-exact!
                match self.site_a.get_object(&via_a, &obj.bucket, &obj.key).await {
                    Ok(got) => {
                        let ok = got.payload_sha256 == obj.payload_sha256;
                        self.probes.always(
                            "invariant.inv3_live_and_worm_intact",
                            ok,
                            json!({"key": full, "worm": obj.worm_mode.is_some() || obj.legal_hold}),
                        );
                        if !ok {
                            oracle.record_violation(
                                "inv3_worm_and_integrity",
                                full,
                                format!(
                                    "digest mismatch on site_a: expected {}, got {}",
                                    obj.payload_sha256, got.payload_sha256
                                ),
                            );
                        }
                    }
                    Err(e) => {
                        oracle.record_violation(
                            "inv3_worm_and_integrity",
                            full,
                            format!("live/WORM object unreadable on site_a: {e}"),
                        );
                    }
                }
            }
        }

        // Site Replication convergence check (INV-1, INV-2, INV-4) when WAN link is healed.
        if !self.site_link_partitioned {
            for bucket in &self.site_repl_buckets {
                let mut keys = BTreeSet::new();
                for obj in self.objects_a.values().chain(self.objects_b.values()) {
                    if &obj.bucket == bucket && !obj.unrecoverable_quarantined {
                        keys.insert(obj.key.clone());
                    }
                }
                for key in keys {
                    let full = format!("{bucket}/{key}");
                    let res_a = self.site_a.get_object(&via_a, bucket, &key).await;
                    let res_b = self.site_b.get_object(&via_b, bucket, &key).await;
                    let converged = match (&res_a, &res_b) {
                        (Ok(a), Ok(b)) => a.payload_sha256 == b.payload_sha256,
                        (Err(StoreError::NotFound(_)), Err(StoreError::NotFound(_))) => true,
                        _ => false,
                    };
                    self.probes.always(
                        "invariant.inv4_site_repl_converged",
                        converged,
                        json!({"key": full}),
                    );
                    if !converged {
                        oracle.record_violation(
                            "inv4_site_repl_convergence",
                            &full,
                            format!(
                                "site_a and site_b diverged: a={:?}, b={:?}",
                                res_a.is_ok(),
                                res_b.is_ok()
                            ),
                        );
                    }
                }
            }
        }

        // INV-5: Certified usage matches independent ground-truth quorum state scanned
        // directly from `self.site_a`'s physical simulated drives (never `self.objects_a`).
        let mut on_disk_by_bucket: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (node_id, drive_idx, _) in self.site_a.drive_slots() {
            for (b, k) in self.site_a.scan_drive_objects(&node_id, drive_idx) {
                on_disk_by_bucket.entry(b).or_default().insert(k);
            }
        }
        for b in self.summary.published_usage.keys() {
            on_disk_by_bucket.entry(b.clone()).or_default();
        }
        let mut expected_usage: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new(); // (live, del, bytes)
        for (bucket, keys) in on_disk_by_bucket {
            let entry = expected_usage.entry(bucket.clone()).or_default();
            for key in keys {
                match self
                    .site_a
                    .inspect_object_state(&via_a, &bucket, &key)
                    .await
                {
                    Ok(Some(meta)) => {
                        if meta.is_delete_marker {
                            entry.1 += 1;
                        } else {
                            entry.0 += 1;
                            entry.2 += meta.orig_len as u64;
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        oracle.record_violation(
                            "inv5_certified_usage",
                            format!("{bucket}/{key}"),
                            format!("failed reading ground-truth object state on site_a: {e}"),
                        );
                    }
                }
            }
        }
        for (bucket, (exp_live, exp_del, exp_bytes)) in expected_usage {
            let pub_u = self
                .summary
                .published_usage
                .get(&bucket)
                .cloned()
                .unwrap_or_default();
            let exact = pub_u.live_objects == exp_live
                && pub_u.delete_markers == exp_del
                && pub_u.logical_bytes == exp_bytes
                && pub_u.certified_cycle > 0;
            self.probes.always(
                "invariant.inv5_certified_usage_exact",
                exact,
                json!({
                    "bucket": bucket,
                    "expected_live": exp_live,
                    "published_live": pub_u.live_objects,
                    "expected_bytes": exp_bytes,
                    "published_bytes": pub_u.logical_bytes
                }),
            );
            if !exact {
                oracle.record_violation(
                    "inv5_certified_usage",
                    &bucket,
                    format!(
                        "usage mismatch: expected (live={exp_live}, del={exp_del}, bytes={exp_bytes}), got (live={}, del={}, bytes={}, cycle={})",
                        pub_u.live_objects, pub_u.delete_markers, pub_u.logical_bytes, pub_u.certified_cycle
                    ),
                );
            }
        }

        // INV-6: Anti-Vacuity & Anti-Starvation across all 6 ScannerWorkSources.
        if require_all_6_sources {
            for src in ScannerWorkSource::ALL {
                let c = self
                    .summary
                    .sources
                    .get(src.as_str())
                    .copied()
                    .unwrap_or_default();
                let active = c.checked > 0 && c.executed > 0;
                self.probes.always(
                    &format!("invariant.inv6_source_active_{}", src.as_str()),
                    active,
                    json!({"source": src.as_str(), "checked": c.checked, "executed": c.executed}),
                );
                if !active {
                    oracle.record_violation(
                        "inv6_anti_vacuity",
                        src.as_str(),
                        format!(
                            "ScannerWorkSource::{} did not execute verified work: {:?}",
                            src.as_str(),
                            c
                        ),
                    );
                }
            }
        }
    }
}

fn deterministic_bytes(rng: &SimRng, min_len: usize, max_len: usize) -> Vec<u8> {
    let span = max_len.saturating_sub(min_len).max(1);
    let len = min_len + rng.gen_range_usize(span);
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        let v = rng.next_u64().to_le_bytes();
        let n = chunk.len();
        chunk.copy_from_slice(&v[..n]);
    }
    out
}

/// [S8] `scanner-all-duties-concurrent`: Runs all 6 Data Scanner responsibilities
/// simultaneously (Usage, SiteRepl, Lifecycle, BucketRepl, Bitrot, Heal/MRF) over real
/// `SimCluster` instances + remote cold tier under concurrent foreground traffic and faults.
pub async fn run_scanner_all_duties_concurrent_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let clock = SimClock::new().with_auto_advance(true);
    let rng = SimRng::from_seed(seed).fork("scanner-all-duties");
    let cfg = ClusterSimConfig {
        auto_advance_clock: true,
        disk_perf: None,
        buggify_prob: 0.35,
    };
    let site_a = Arc::new(SimCluster::new_with_shared_clock(
        topology,
        seed.wrapping_add(101),
        clock.clone(),
        cfg.clone(),
    ));
    let site_b = Arc::new(SimCluster::new_with_shared_clock(
        topology,
        seed.wrapping_add(202),
        clock.clone(),
        cfg.clone(),
    ));
    let repl_target = Arc::new(SimCluster::new_with_shared_clock(
        topology,
        seed.wrapping_add(303),
        clock.clone(),
        cfg,
    ));

    let mut repl_targets = BTreeMap::new();
    repl_targets.insert("dr-target".to_string(), Arc::clone(&repl_target));
    let mut remote_tiers = BTreeMap::new();
    remote_tiers.insert(
        "COLD-S3".to_string(),
        SimRemoteTier::new("COLD-S3", rng.fork("tier-cold")),
    );

    let admission = SimWorkloadAdmission::default();
    let budget = SimDiskIoBudget::new(
        clock.clone(),
        DiskMediaClass::Flash,
        Some(500),
        Some(64 * 1024 * 1024),
    );
    let pacing = SimPacingController::new(
        clock.clone(),
        SimScannerSpeed::Default,
        true,
        Some(budget),
        admission,
    );

    let mut scanner = SimDataScanner::new(
        Arc::clone(&site_a),
        Arc::clone(&site_b),
        repl_targets,
        remote_tiers,
        clock.clone(),
        rng.fork("scanner"),
        pacing,
        probes.clone(),
    );

    // Configure all 6 duties across 4 buckets.
    scanner.ilm_rules.insert(
        "bkt-ilm".to_string(),
        vec![
            IlmRule {
                id: "expire-tmp".to_string(),
                prefix: "tmp/".to_string(),
                required_tags: BTreeMap::from([("env".to_string(), "ephemeral".to_string())]),
                expire_after_secs: Some(60),
                noncurrent_expire_after_secs: None,
                transition_after_secs: None,
                transition_tier: None,
                min_size_bytes: None,
            },
            IlmRule {
                id: "tier-archive".to_string(),
                prefix: "archive/".to_string(),
                required_tags: BTreeMap::new(),
                expire_after_secs: None,
                noncurrent_expire_after_secs: None,
                transition_after_secs: Some(30),
                transition_tier: Some("COLD-S3".to_string()),
                min_size_bytes: Some(256),
            },
        ],
    );
    scanner.bucket_repl_rules.insert(
        "bkt-repl".to_string(),
        vec![BucketReplRule {
            target_name: "dr-target".to_string(),
            prefix: "prod/".to_string(),
            replicate_delete_markers: true,
            existing_object_replication: true,
        }],
    );
    scanner.site_repl_buckets.insert("bkt-site".to_string());
    scanner.bucket_quantum_objects = 3; // Exercise fair bucket slicing + checkpoint resume!

    let mut ops = 0u64;
    let nodes = site_a.topology.node_ids();

    // 1. Seed objects across all duty buckets.
    // ILM expiry (unprotected + WORM-protected) and cold-tier archive.
    let eph_tags = BTreeMap::from([("env".to_string(), "ephemeral".to_string())]);
    let prod_tags = BTreeMap::from([("env".to_string(), "prod".to_string())]);
    for i in 0..3 {
        let p = deterministic_bytes(&rng, 512, 2048);
        scanner
            .fg_put_object(
                false,
                "bkt-ilm",
                &format!("tmp/exp-{i}"),
                &p,
                eph_tags.clone(),
                None,
                0,
                false,
            )
            .await
            .expect("seed exp");
        ops += 1;
    }
    let worm_p = deterministic_bytes(&rng, 512, 1024);
    scanner
        .fg_put_object(
            false,
            "bkt-ilm",
            "tmp/worm-locked",
            &worm_p,
            eph_tags.clone(),
            Some(WormMode::Compliance),
            3600,
            true,
        )
        .await
        .expect("seed worm");
    ops += 1;

    let mut archive_versions = Vec::new();
    for i in 0..2 {
        let p = deterministic_bytes(&rng, 512, 2048);
        let obj = scanner
            .fg_put_object(
                false,
                "bkt-ilm",
                &format!("archive/cold-{i}"),
                &p,
                prod_tags.clone(),
                None,
                0,
                false,
            )
            .await
            .expect("seed archive");
        archive_versions.push((obj.key, obj.version_id));
        ops += 1;
    }

    // Bucket replication objects (some written while target is offline to force MRF backfill).
    scanner.repl_target_offline.insert("dr-target".to_string());
    let mut repl_versions = Vec::new();
    for i in 0..3 {
        let p = deterministic_bytes(&rng, 512, 1536);
        let obj = scanner
            .fg_put_object(
                false,
                "bkt-repl",
                &format!("prod/item-{i}"),
                &p,
                BTreeMap::new(),
                None,
                0,
                false,
            )
            .await
            .expect("seed repl");
        repl_versions.push((obj.key, obj.version_id));
        ops += 1;
    }

    // Seed an inbound `ReplStatus::Replica` object to exercise active-active bucket-replication
    // loop prevention (`replication_loops_blocked > 0`).
    let inbound_p = deterministic_bytes(&rng, 512, 1024);
    scanner
        .ingest_inbound_bucket_replica(
            "bkt-repl",
            "prod/inbound-replica-0",
            &inbound_p,
            "dr-target",
        )
        .await
        .expect("seed inbound bucket replica");
    ops += 1;

    // Active-active Site Replication objects written on BOTH Site A and Site B while WAN partitioned.
    scanner.site_link_partitioned = true;
    for i in 0..2 {
        let pa = deterministic_bytes(&rng, 512, 1536);
        scanner
            .fg_put_object(
                false,
                "bkt-site",
                &format!("a-obj-{i}"),
                &pa,
                BTreeMap::new(),
                None,
                0,
                false,
            )
            .await
            .expect("seed site a");
        let pb = deterministic_bytes(&rng, 512, 1536);
        scanner
            .fg_put_object(
                true,
                "bkt-site",
                &format!("b-obj-{i}"),
                &pb,
                BTreeMap::new(),
                None,
                0,
                false,
            )
            .await
            .expect("seed site b");
        ops += 2;
    }

    // Degraded-drive write to emit real MRF intent on bkt-heal.
    let degraded_node = nodes[rng.gen_range_usize(nodes.len())].clone();
    site_a.set_drive_offline(&degraded_node, 0, true);
    let heal_p = deterministic_bytes(&rng, 1024, 2048);
    let heal_obj = scanner
        .fg_put_object(
            false,
            "bkt-heal",
            "mrf-target",
            &heal_p,
            BTreeMap::new(),
            None,
            0,
            false,
        )
        .await
        .expect("degraded put should meet write quorum");
    ops += 1;
    site_a.set_drive_offline(&degraded_node, 0, false);

    // 2. Inject real silent bitrot & 1-byte tail truncation on cold archive, replication, and heal objects!
    let target_node = &nodes[0];
    let (ref arch_k, ref arch_v) = archive_versions[0];
    site_a.inject_object_bitrot(target_node, 0, "bkt-ilm", arch_k, arch_v);
    let (ref rep_k, ref rep_v) = repl_versions[0];
    site_a.inject_object_tail_truncate(target_node, 0, "bkt-repl", rep_k, rep_v, 1);
    site_a.inject_object_bitrot(
        &nodes[nodes.len() - 1],
        0,
        "bkt-heal",
        &heal_obj.key,
        &heal_obj.version_id,
    );

    // 3. Advance virtual clock past ILM transition (30s) & expiry (60s), inject +30d hostile wall skew on n1 (INV-3 check!).
    clock.set_node_skew_ms(&nodes[0], 30 * 24 * 3600 * 1000);
    clock.advance(Duration::from_secs(75));

    // Cycle 1: target & site link still degraded/offline (builds MRF/backlog, runs ILM + bitrot + usage).
    ops += scanner.run_cycle(trace).await;

    // 4. Heal target & site WAN link, clear hostile skew, delete 1 replicated object (tests DeleteMarker repl), run convergence cycles.
    scanner.repl_target_offline.clear();
    scanner.site_link_partitioned = false;
    clock.clear_faults();
    let _ = scanner
        .fg_delete_object(false, "bkt-repl", "prod/item-2")
        .await;
    // Attempt forbidden delete on WORM object -> must be rejected!
    let worm_del = scanner
        .fg_delete_object(false, "bkt-ilm", "tmp/worm-locked")
        .await;
    probes.always(
        "invariant.inv3_fg_worm_delete_rejected",
        worm_del.is_err(),
        json!({"bucket": "bkt-ilm", "key": "tmp/worm-locked"}),
    );

    // Run enough cycles to drain checkpoints, backlogs, site anti-entropy, and publish certified usage.
    for _ in 0..4 {
        clock.advance(Duration::from_secs(5));
        ops += scanner.run_cycle(trace).await;
    }
    for _ in 0..8 {
        if scanner.bucket_checkpoints.is_empty() {
            break;
        }
        clock.advance(Duration::from_secs(1));
        ops += scanner.run_cycle(trace).await;
    }
    probes.always(
        "invariant.inv4_repl_loop_blocked",
        scanner.summary.replication_loops_blocked > 0,
        json!({"loops_blocked": scanner.summary.replication_loops_blocked}),
    );

    // Verify all 7 correctness invariants (INV-1..INV-7) & 6-source anti-vacuity!
    scanner.verify_invariants(oracle, true).await;

    // Verify all clusters converged physically on disk after healing.
    let errs_a = site_a
        .verify_cluster_convergence("bkt-heal", &["mrf-target".to_string()])
        .await;
    if !errs_a.is_empty() {
        oracle.record_violation("heal_convergence", "bkt-heal/mrf-target", errs_a.join("; "));
    }

    // Record multi-cluster durable state hashes into trace for bit-exact replay verification!
    trace.push(format!(
        "all_duties_hashes a={} b={} repl={}",
        hex_prefix(&site_a.all_durable_state_hash()),
        hex_prefix(&site_b.all_durable_state_hash()),
        hex_prefix(&repl_target.all_durable_state_hash()),
    ));
    ops
}

/// [S9] `scanner-cross-duty-ordering-chaos`: Adversarial cross-duty ordering & crash-point
/// chaos exercising all 5 scanner `CrashPoint`s, Swizzle-Clog scheduler actions, ILM-vs-SiteRepl
/// resurrection battles, bitrot-before-transition/replication, and mid-cycle crashes.
pub async fn run_scanner_cross_duty_ordering_chaos_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let clock = SimClock::new().with_auto_advance(true);
    let rng = SimRng::from_seed(seed).fork("scanner-cross-duty-chaos");
    let cfg_a = ClusterSimConfig {
        auto_advance_clock: true,
        disk_perf: Some(DiskPerfConfig::flash_default()),
        buggify_prob: 0.45,
    };
    let cfg_peer = ClusterSimConfig {
        auto_advance_clock: true,
        disk_perf: None,
        buggify_prob: 0.45,
    };
    let site_a = Arc::new(SimCluster::new_with_shared_clock(
        topology,
        seed.wrapping_add(401),
        clock.clone(),
        cfg_a,
    ));
    let site_b = Arc::new(SimCluster::new_with_shared_clock(
        topology,
        seed.wrapping_add(502),
        clock.clone(),
        cfg_peer.clone(),
    ));
    let repl_target = Arc::new(SimCluster::new_with_shared_clock(
        topology,
        seed.wrapping_add(603),
        clock.clone(),
        cfg_peer,
    ));

    let mut repl_targets = BTreeMap::new();
    repl_targets.insert("dr-chaos".to_string(), Arc::clone(&repl_target));
    let mut remote_tiers = BTreeMap::new();
    remote_tiers.insert(
        "WARM-TIER".to_string(),
        SimRemoteTier::new("WARM-TIER", rng.fork("warm-tier")),
    );

    let pacing = SimPacingController::new(
        clock.clone(),
        SimScannerSpeed::Fast,
        true,
        None,
        SimWorkloadAdmission::default(),
    );
    let mut scanner = SimDataScanner::new(
        Arc::clone(&site_a),
        Arc::clone(&site_b),
        repl_targets,
        remote_tiers,
        clock.clone(),
        rng.fork("chaos-scanner"),
        pacing,
        probes.clone(),
    );

    scanner.ilm_rules.insert(
        "chaos-bkt".to_string(),
        vec![
            IlmRule {
                id: "exp-fast".to_string(),
                prefix: "exp/".to_string(),
                required_tags: BTreeMap::new(),
                expire_after_secs: Some(20),
                noncurrent_expire_after_secs: None,
                transition_after_secs: None,
                transition_tier: None,
                min_size_bytes: None,
            },
            IlmRule {
                id: "tier-fast".to_string(),
                prefix: "tier/".to_string(),
                required_tags: BTreeMap::new(),
                expire_after_secs: None,
                noncurrent_expire_after_secs: None,
                transition_after_secs: Some(10),
                transition_tier: Some("WARM-TIER".to_string()),
                min_size_bytes: None,
            },
        ],
    );
    scanner.bucket_repl_rules.insert(
        "chaos-bkt".to_string(),
        vec![BucketReplRule {
            target_name: "dr-chaos".to_string(),
            prefix: "".to_string(),
            replicate_delete_markers: true,
            existing_object_replication: true,
        }],
    );
    scanner.site_repl_buckets.insert("chaos-bkt".to_string());

    let mut ops = 0u64;
    let nodes = site_a.topology.node_ids();

    // Seed race targets on Site A and duplicate stale copy on Site B to test resurrection guard!
    let p_exp = deterministic_bytes(&rng, 512, 1024);
    let exp_obj = scanner
        .fg_put_object(
            false,
            "chaos-bkt",
            "exp/race-1",
            &p_exp,
            BTreeMap::new(),
            None,
            0,
            false,
        )
        .await
        .expect("seed exp");
    scanner
        .fg_put_object(
            true,
            "chaos-bkt",
            "exp/race-1",
            &p_exp,
            BTreeMap::new(),
            None,
            0,
            false,
        )
        .await
        .expect("seed exp on site b");

    let p_tier = deterministic_bytes(&rng, 512, 1024);
    let tier_obj = scanner
        .fg_put_object(
            false,
            "chaos-bkt",
            "tier/race-2",
            &p_tier,
            BTreeMap::new(),
            None,
            0,
            false,
        )
        .await
        .expect("seed tier");

    let p_live = deterministic_bytes(&rng, 512, 1024);
    let live_obj = scanner
        .fg_put_object(
            false,
            "chaos-bkt",
            "live/race-3",
            &p_live,
            BTreeMap::new(),
            Some(WormMode::Governance),
            3600,
            false,
        )
        .await
        .expect("seed live");

    // Seed one degraded-write object so real MRF heal intent is always queued.
    site_a.set_drive_offline(&nodes[0], 0, true);
    let p_mrf = deterministic_bytes(&rng, 512, 1024);
    let _mrf_obj = scanner
        .fg_put_object(
            false,
            "chaos-bkt",
            "mrf/race-4",
            &p_mrf,
            BTreeMap::new(),
            None,
            0,
            false,
        )
        .await
        .expect("seed mrf");
    site_a.set_drive_offline(&nodes[0], 0, false);
    ops += 5;

    // Arm all 5 scanner CrashPoints deterministically!
    site_a
        .crashes
        .arm(CrashPoint::IlmTierBeforeStubFsync, "chaos-bkt/tier/race-2");
    site_a
        .crashes
        .arm(CrashPoint::UsagePublishBeforeRename, "usage/cycle-1");
    site_a.crashes.arm(
        CrashPoint::HealWriteBeforeMetaFsync,
        "chaos-bkt/live/race-3",
    );
    site_a
        .crashes
        .arm(CrashPoint::ReplBacklogBeforeFsync, "chaos-bkt/live/race-3");
    site_a.crashes.arm(
        CrashPoint::IlmDeleteBeforeRemoteFree,
        "chaos-bkt/exp/race-1",
    );

    // Inject bitrot on objects about to be transitioned and replicated (INV-1)!
    site_a.inject_object_bitrot(
        &nodes[0],
        0,
        "chaos-bkt",
        &tier_obj.key,
        &tier_obj.version_id,
    );
    site_a.inject_object_bitrot(
        &nodes[0],
        0,
        "chaos-bkt",
        &live_obj.key,
        &live_obj.version_id,
    );
    site_a.inject_object_bitrot(&nodes[0], 0, "chaos-bkt", &exp_obj.key, &exp_obj.version_id);

    // Run deterministic Swizzle-Clog scanner chaos schedule across cycles.
    let scheduler = SwizzleClogScheduler::new(
        nodes.clone(),
        topology.drives_per_node,
        rng.fork("chaos-sched"),
    );
    let mut live_corrupt_slots: BTreeSet<(String, usize)> = BTreeSet::from([(nodes[0].clone(), 0)]);
    let mut tier_corrupt_slots: BTreeSet<(String, usize)> = BTreeSet::from([(nodes[0].clone(), 0)]);
    let mut enospc_slots: BTreeSet<(String, usize)> = BTreeSet::new();
    let max_tolerable_fault_drives = topology.parity_shards;

    let plan = scheduler.generate_scanner_chaos_plan(8, &["dr-chaos".to_string()]);
    for action in plan {
        match action {
            FaultAction::PartitionHalves { group_a, group_b } => {
                site_a.network.partition_groups(&group_a, &group_b);
            }
            FaultAction::AsymmetricCut { from, to } => {
                site_a.network.partition_one_way(from, to);
            }
            FaultAction::IsolateNode { node } => {
                site_a.network.isolate_node(&node);
            }
            FaultAction::ClogLink {
                from,
                to,
                drop_pct,
                reply_drop_pct,
                max_delay_ms,
            } => {
                site_a.network.set_link_profile(
                    from,
                    to,
                    LinkFaultProfile {
                        partitioned: false,
                        drop_prob: f64::from(drop_pct) / 100.0,
                        post_apply_reply_drop_prob: f64::from(reply_drop_pct) / 100.0,
                        min_delay_ms: 1,
                        max_delay_ms,
                    },
                );
            }
            FaultAction::CrashNode { node } => {
                site_a.crash_node(&node);
            }
            FaultAction::RestartNode { node } => {
                site_a.restart_node(&node);
            }
            FaultAction::DriveOffline { node, drive_idx } => {
                site_a.set_drive_offline(&node, drive_idx, true);
            }
            FaultAction::DriveOnline { node, drive_idx } => {
                site_a.set_drive_offline(&node, drive_idx, false);
            }
            FaultAction::ClockSkew { node, skew_ms } => {
                site_a.clock.set_node_skew_ms(&node, skew_ms);
                probes.reachable(
                    "scanner.chaos_clock_skew_injected",
                    json!({"node": node, "skew_ms": skew_ms}),
                );
            }
            FaultAction::BitrotShard { node, drive_idx }
            | FaultAction::BitrotDrive { node, drive_idx } => {
                if live_corrupt_slots.len() < max_tolerable_fault_drives
                    && site_a.inject_object_bitrot(
                        &node,
                        drive_idx,
                        "chaos-bkt",
                        &live_obj.key,
                        &live_obj.version_id,
                    )
                {
                    live_corrupt_slots.insert((node, drive_idx));
                }
            }
            FaultAction::TailTruncateShard { node, drive_idx } => {
                if tier_corrupt_slots.len() < max_tolerable_fault_drives
                    && site_a.inject_object_tail_truncate(
                        &node,
                        drive_idx,
                        "chaos-bkt",
                        &tier_obj.key,
                        &tier_obj.version_id,
                        1,
                    )
                {
                    tier_corrupt_slots.insert((node, drive_idx));
                }
            }
            FaultAction::WipeDrive { node, drive_idx } => {
                if live_corrupt_slots.len() < max_tolerable_fault_drives
                    && tier_corrupt_slots.len() < max_tolerable_fault_drives
                {
                    site_a.wipe_drive(&node, drive_idx);
                    live_corrupt_slots.insert((node.clone(), drive_idx));
                    tier_corrupt_slots.insert((node, drive_idx));
                }
            }
            FaultAction::DriveGraySlow {
                node,
                drive_idx,
                factor,
            } => {
                site_a.set_drive_gray_slowdown(&node, drive_idx, factor);
                probes.reachable(
                    "scanner.chaos_drive_gray_slow_injected",
                    json!({"node": node, "drive": drive_idx, "factor": factor}),
                );
            }
            FaultAction::DriveEnospc { node, drive_idx } => {
                let max_enospc = topology.total_drives.saturating_sub(topology.write_quorum);
                if enospc_slots.len() < max_enospc
                    || enospc_slots.contains(&(node.clone(), drive_idx))
                {
                    site_a.set_drive_capacity(&node, drive_idx, Some(0));
                    enospc_slots.insert((node.clone(), drive_idx));
                    probes.reachable(
                        "scanner.chaos_drive_enospc_injected",
                        json!({"node": node, "drive": drive_idx}),
                    );
                }
            }
            FaultAction::RemoteTargetOutage { target, down } => {
                if down {
                    scanner.repl_target_offline.insert(target);
                } else {
                    scanner.repl_target_offline.remove(&target);
                }
            }
            FaultAction::HealAll => {
                site_a.heal_infrastructure();
                enospc_slots.clear();
                scanner.repl_target_offline.clear();
                scanner.site_link_partitioned = false;
            }
        }
        clock.advance(Duration::from_secs(6));
        ops += scanner.run_cycle(trace).await;
    }

    // Heal all faults & run final convergence cycles so every crash-interrupted duty completes.
    site_a.heal_infrastructure();
    site_b.heal_infrastructure();
    repl_target.heal_infrastructure();
    scanner.repl_target_offline.clear();
    scanner.site_link_partitioned = false;
    clock.advance(Duration::from_secs(30));

    for _ in 0..3 {
        ops += scanner.run_cycle(trace).await;
    }

    // Verify all 7 invariants (including INV-1 bit-exact tier/repl, INV-2 no resurrection, INV-5 exact usage).
    scanner.verify_invariants(oracle, true).await;

    trace.push(format!(
        "chaos_hashes a={} b={} repl={} healed_before_prop={}",
        hex_prefix(&site_a.all_durable_state_hash()),
        hex_prefix(&site_b.all_durable_state_hash()),
        hex_prefix(&repl_target.all_durable_state_hash()),
        scanner.summary.bitrot_healed_before_propagate,
    ));
    ops
}

/// Disposition of a single object during auto-replacement drive healing (`#9918`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplacementHealDisposition {
    /// Target replacement drive holds a verified committed shard matching quorum.
    TargetOk,
    /// Object (or listed version) was authoritatively deleted between heal listing
    /// and per-object repair; settled without transient skip or retry exhaustion.
    AuthoritativelyAbsent,
    /// Live object repair verified without the target replacement drive committed (`!ok`);
    /// remains retryable up to the bounded retry limit.
    TargetUncommitted,
}

/// Per-object repair receipt produced by [`SimReplacementDriveHeal`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplacementRepairReceipt {
    pub bucket: String,
    pub key: String,
    pub version_id: Option<String>,
    pub disposition: ReplacementHealDisposition,
    pub removed: bool,
    pub error: Option<String>,
}

/// Entry captured during heal listing before per-object repair runs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListedReplacementEntry {
    pub bucket: String,
    pub key: String,
    /// `None` for unversioned objects; `Some(version_id)` for versioned objects.
    pub version_id: Option<String>,
}

/// Models RustFS auto-replacement drive heal state transitions (`#9918`).
///
/// Tracks `healing: true` while rebuilding a replacement drive, clearing it once
/// all listed entries resolve as `TargetOk` or `AuthoritativelyAbsent` (zero
/// transient skips, no 3-attempt retry exhaustion), while genuinely uncommitted
/// live targets (`TargetUncommitted`) continue retrying up to `max_retries`.
#[derive(Clone, Debug)]
pub struct SimReplacementDriveHeal {
    pub node_id: String,
    pub drive_idx: usize,
    pub healing: bool,
    pub transient_skips: u32,
    pub attempts: u32,
    pub max_retries: u32,
    pub retry_exhausted: bool,
    pub healed_objects: u64,
    pub absent_settled: u64,
    pub pending_entries: Vec<ListedReplacementEntry>,
    pub receipts: Vec<ReplacementRepairReceipt>,
}

impl SimReplacementDriveHeal {
    pub const DEFAULT_MAX_RETRIES: u32 = 3;

    pub fn new(
        node_id: impl Into<String>,
        drive_idx: usize,
        listed: Vec<ListedReplacementEntry>,
    ) -> Self {
        Self {
            node_id: node_id.into(),
            drive_idx,
            healing: true,
            transient_skips: 0,
            attempts: 0,
            max_retries: Self::DEFAULT_MAX_RETRIES,
            retry_exhausted: false,
            healed_objects: 0,
            absent_settled: 0,
            pending_entries: listed,
            receipts: Vec::new(),
        }
    }

    async fn target_has_committed_live_shard(
        &self,
        cluster: &SimCluster,
        bucket: &str,
        key: &str,
        quorum_meta: &XlMeta,
    ) -> bool {
        let Some(disk) = cluster
            .nodes
            .get(&self.node_id)
            .and_then(|env| env.disks.get(self.drive_idx))
        else {
            return false;
        };
        if disk.is_offline() {
            return false;
        }
        let meta_path = format!("{bucket}/{key}/xl.meta");
        let Ok(bytes) = disk.read_file(&meta_path).await else {
            return false;
        };
        let Ok(disk_meta) = serde_json::from_slice::<XlMeta>(&bytes) else {
            return false;
        };
        if disk_meta.generation != quorum_meta.generation
            || disk_meta.version_id != quorum_meta.version_id
            || disk_meta.is_delete_marker
        {
            return false;
        }
        let part_path = format!("{bucket}/{key}/{}/part.1", disk_meta.version_id);
        disk.read_file(&part_path)
            .await
            .is_ok_and(|part| sha256_hex(&part) == disk_meta.shard_sha256)
    }

    async fn cleanup_absent_target_residue(
        &self,
        cluster: &SimCluster,
        entry: &ListedReplacementEntry,
        fully_absent: bool,
    ) {
        let Some(disk) = cluster
            .nodes
            .get(&self.node_id)
            .and_then(|env| env.disks.get(self.drive_idx))
        else {
            return;
        };
        if disk.is_offline() {
            return;
        }
        let prefix = format!("{}/{}/", entry.bucket, entry.key);
        let paths: Vec<String> = disk
            .all_files()
            .into_iter()
            .filter(|p| {
                if !p.starts_with(&prefix) {
                    return false;
                }
                if fully_absent {
                    true
                } else if let Some(vid) = &entry.version_id {
                    p.starts_with(&format!("{prefix}{vid}/"))
                } else {
                    false
                }
            })
            .collect();
        for p in paths {
            let _ = disk.remove_file(&p).await;
        }
    }

    /// Execute one per-object repair pass over `pending_entries`.
    pub async fn run_rebuild_pass(
        &mut self,
        cluster: &SimCluster,
        coord: &str,
    ) -> Vec<ReplacementRepairReceipt> {
        if !self.healing || self.retry_exhausted {
            return Vec::new();
        }
        self.attempts += 1;
        let entries = std::mem::take(&mut self.pending_entries);
        let mut remaining = Vec::new();
        let mut pass_receipts = Vec::new();

        for entry in entries {
            let heal_res = cluster
                .heal_object_locked(coord, &entry.bucket, &entry.key)
                .await;
            let inspect_res = cluster
                .inspect_object_state(coord, &entry.bucket, &entry.key)
                .await;

            match inspect_res {
                Ok(None) => {
                    // Authoritatively absent (e.g. unversioned absence-delete / watermark).
                    self.cleanup_absent_target_residue(cluster, &entry, true)
                        .await;
                    self.absent_settled += 1;
                    let receipt = ReplacementRepairReceipt {
                        bucket: entry.bucket,
                        key: entry.key,
                        version_id: entry.version_id,
                        disposition: ReplacementHealDisposition::AuthoritativelyAbsent,
                        removed: true,
                        error: None,
                    };
                    pass_receipts.push(receipt.clone());
                    self.receipts.push(receipt);
                }
                Ok(Some(quorum_meta))
                    if quorum_meta.is_delete_marker
                        || entry
                            .version_id
                            .as_ref()
                            .is_some_and(|listed_vid| listed_vid != &quorum_meta.version_id) =>
                {
                    // Listed version (or unversioned key now bearing a delete marker) is
                    // authoritatively absent on quorum.
                    self.cleanup_absent_target_residue(cluster, &entry, false)
                        .await;
                    self.absent_settled += 1;
                    let receipt = ReplacementRepairReceipt {
                        bucket: entry.bucket,
                        key: entry.key,
                        version_id: entry.version_id,
                        disposition: ReplacementHealDisposition::AuthoritativelyAbsent,
                        removed: true,
                        error: None,
                    };
                    pass_receipts.push(receipt.clone());
                    self.receipts.push(receipt);
                }
                Ok(Some(quorum_meta)) => {
                    let target_ok = heal_res.is_ok()
                        && self
                            .target_has_committed_live_shard(
                                cluster,
                                &entry.bucket,
                                &entry.key,
                                &quorum_meta,
                            )
                            .await;
                    if target_ok {
                        self.healed_objects += 1;
                        let receipt = ReplacementRepairReceipt {
                            bucket: entry.bucket,
                            key: entry.key,
                            version_id: entry.version_id,
                            disposition: ReplacementHealDisposition::TargetOk,
                            removed: false,
                            error: None,
                        };
                        pass_receipts.push(receipt.clone());
                        self.receipts.push(receipt);
                    } else {
                        self.transient_skips += 1;
                        let err_msg = match heal_res {
                            Err(e) => e.to_string(),
                            Ok(_) => "repair verified without target shard ok".to_string(),
                        };
                        let receipt = ReplacementRepairReceipt {
                            bucket: entry.bucket.clone(),
                            key: entry.key.clone(),
                            version_id: entry.version_id.clone(),
                            disposition: ReplacementHealDisposition::TargetUncommitted,
                            removed: false,
                            error: Some(err_msg),
                        };
                        pass_receipts.push(receipt.clone());
                        self.receipts.push(receipt);
                        remaining.push(entry);
                    }
                }
                Err(e) => {
                    self.transient_skips += 1;
                    let receipt = ReplacementRepairReceipt {
                        bucket: entry.bucket.clone(),
                        key: entry.key.clone(),
                        version_id: entry.version_id.clone(),
                        disposition: ReplacementHealDisposition::TargetUncommitted,
                        removed: false,
                        error: Some(e.to_string()),
                    };
                    pass_receipts.push(receipt.clone());
                    self.receipts.push(receipt);
                    remaining.push(entry);
                }
            }
        }

        self.pending_entries = remaining;
        if self.pending_entries.is_empty() {
            self.healing = false;
        } else if self.attempts >= self.max_retries {
            self.retry_exhausted = true;
        }
        pass_receipts
    }
}

/// [S11] `scanner-drive-replacement-and-unrecoverable-bitrot`: Exercises full bare-drive
/// wipe (`SimDiskIo::wipe_drive`) rebuilt autonomously by Data Scanner, alongside an object
/// with `> parity_shards` corrupted shards (unrecoverable bitrot, INV-7) and ENOSPC delete
/// recovery — verifying unrecoverable corruption is cleanly quarantined without wedging the
/// scanner or blocking healthy healing, ILM, replication, or usage accounting.
pub async fn run_scanner_drive_replacement_and_unrecoverable_bitrot_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let clock = SimClock::new().with_auto_advance(true);
    let rng = SimRng::from_seed(seed).fork("scanner-drive-replace-unrec");
    let cfg = ClusterSimConfig {
        auto_advance_clock: true,
        disk_perf: None,
        buggify_prob: 0.25,
    };
    let site_a = Arc::new(SimCluster::new_with_shared_clock(
        topology,
        seed.wrapping_add(701),
        clock.clone(),
        cfg.clone(),
    ));
    let site_b = Arc::new(SimCluster::new_with_shared_clock(
        topology,
        seed.wrapping_add(802),
        clock.clone(),
        cfg.clone(),
    ));
    let repl_target = Arc::new(SimCluster::new_with_shared_clock(
        topology,
        seed.wrapping_add(903),
        clock.clone(),
        cfg,
    ));
    let mut repl_targets = BTreeMap::new();
    repl_targets.insert("dr-replace".to_string(), Arc::clone(&repl_target));

    let pacing = SimPacingController::new(
        clock.clone(),
        SimScannerSpeed::Fast,
        true,
        None,
        SimWorkloadAdmission::default(),
    );
    let mut scanner = SimDataScanner::new(
        Arc::clone(&site_a),
        Arc::clone(&site_b),
        repl_targets,
        BTreeMap::new(),
        clock.clone(),
        rng.fork("scanner"),
        pacing,
        probes.clone(),
    );

    scanner.bucket_repl_rules.insert(
        "bkt-replace".to_string(),
        vec![BucketReplRule {
            target_name: "dr-replace".to_string(),
            prefix: "keep/".to_string(),
            replicate_delete_markers: true,
            existing_object_replication: true,
        }],
    );

    let mut ops = 0u64;
    let mut healthy_keys = Vec::new();
    for i in 0..4 {
        let p = deterministic_bytes(&rng, 512, 1536);
        let obj = scanner
            .fg_put_object(
                false,
                "bkt-replace",
                &format!("keep/healthy-{i}"),
                &p,
                BTreeMap::new(),
                None,
                0,
                false,
            )
            .await
            .expect("seed healthy");
        healthy_keys.push(obj.key);
        ops += 1;
    }

    // Seed one doomed object and corrupt `parity_shards + 1` shards -> strictly unrecoverable!
    let doomed_p = deterministic_bytes(&rng, 512, 1024);
    let doomed = scanner
        .fg_put_object(
            false,
            "bkt-replace",
            "doomed/corrupt",
            &doomed_p,
            BTreeMap::new(),
            None,
            0,
            false,
        )
        .await
        .expect("seed doomed");
    ops += 1;

    let slots = site_a.drive_slots();
    let corrupt_count = (topology.parity_shards + 1).min(slots.len());
    for (node_id, drive_idx, _) in slots.iter().take(corrupt_count) {
        site_a.inject_object_bitrot(
            node_id,
            *drive_idx,
            "bkt-replace",
            &doomed.key,
            &doomed.version_id,
        );
    }

    // Wipe an entire drive on the last node (bare-disk replacement) — leaves `total - 1 >= data_shards`
    // healthy shards for all healthy objects!
    let (wipe_node, wipe_drive, _) = slots[slots.len() - 1].clone();
    site_a.wipe_drive(&wipe_node, wipe_drive);
    probes.reachable(
        "scanner.wiped_drive_replacement_triggered",
        json!({"node": wipe_node, "drive": wipe_drive}),
    );

    // Run scanner cycles: must rebuild wiped drive for all healthy objects, replicate them,
    // publish certified usage, AND cleanly quarantine `doomed/corrupt` without wedging (INV-7)!
    for _ in 0..3 {
        clock.advance(Duration::from_secs(5));
        ops += scanner.run_cycle(trace).await;
    }

    // Check INV-7: doomed object was quarantined and did not block healthy objects.
    let quarantined = scanner
        .objects_a
        .get("bkt-replace/doomed/corrupt")
        .is_some_and(|o| o.unrecoverable_quarantined);
    probes.always(
        "invariant.inv7_unrecoverable_bitrot_quarantined",
        quarantined,
        json!({"corrupted_shards": corrupt_count, "parity": topology.parity_shards}),
    );
    if !quarantined {
        oracle.record_violation(
            "inv7_unrecoverable_bitrot",
            "bkt-replace/doomed/corrupt",
            "unrecoverable bitrot object was not quarantined",
        );
    }

    // Check wiped drive was physically rebuilt for every healthy object!
    let conv = site_a
        .verify_cluster_convergence("bkt-replace", &healthy_keys)
        .await;
    probes.always(
        "invariant.wiped_drive_rebuilt_converged",
        conv.is_empty(),
        json!({"keys": healthy_keys.len(), "errors": conv}),
    );
    if !conv.is_empty() {
        oracle.record_violation(
            "wiped_drive_rebuild",
            "bkt-replace",
            format!(
                "healthy objects not rebuilt onto wiped drive: {}",
                conv.join("; ")
            ),
        );
    }

    // Verify all healthy invariants (INV-1..INV-5).
    scanner.verify_invariants(oracle, false).await;

    // Exercise #9918: Auto-replacement rebuild where unversioned & versioned objects
    // are deleted between heal listing and per-object repair -> AuthoritativelyAbsent
    // with post-cleanup removed=true, error=None, zero transient skips, no 3-attempt
    // retry exhaustion, and healing=false; while a genuinely uncommitted target still retries.
    let coord = topology.node_ids()[0].clone();
    let _put_unv = site_a
        .put_object(
            &coord,
            "bkt-replace-race",
            "unv-deleted",
            b"unversioned-before-delete",
            PutConditions::default(),
        )
        .await
        .expect("seed unversioned race object");
    let put_ver = site_a
        .put_object(
            &coord,
            "bkt-replace-race",
            "ver-deleted",
            b"versioned-before-delete",
            PutConditions::default(),
        )
        .await
        .expect("seed versioned race object");
    let _put_live = site_a
        .put_object(
            &coord,
            "bkt-replace-race",
            "still-live",
            b"live-object-survives",
            PutConditions::default(),
        )
        .await
        .expect("seed live race object");
    ops += 3;

    let (race_node, race_drive, _) = slots[slots.len() - 1].clone();
    site_a.wipe_drive(&race_node, race_drive);

    // Heal listing captures all 3 objects prior to concurrent deletions.
    let listed = vec![
        ListedReplacementEntry {
            bucket: "bkt-replace-race".to_string(),
            key: "unv-deleted".to_string(),
            version_id: None,
        },
        ListedReplacementEntry {
            bucket: "bkt-replace-race".to_string(),
            key: "ver-deleted".to_string(),
            version_id: Some(put_ver.version_id.clone()),
        },
        ListedReplacementEntry {
            bucket: "bkt-replace-race".to_string(),
            key: "still-live".to_string(),
            version_id: None,
        },
    ];

    // Delete unversioned and versioned objects between heal listing and per-object repair.
    site_a
        .delete_object_unversioned_absence(&coord, "bkt-replace-race", "unv-deleted")
        .await
        .expect("delete unversioned between listing and repair");
    site_a
        .delete_object(&coord, "bkt-replace-race", "ver-deleted")
        .await
        .expect("delete versioned between listing and repair");
    ops += 2;

    let mut repl_heal = SimReplacementDriveHeal::new(&race_node, race_drive, listed);
    let receipts = repl_heal.run_rebuild_pass(&site_a, &coord).await;
    ops += 1;

    let absent_receipts_ok = receipts.iter().take(2).all(|r| {
        r.disposition == ReplacementHealDisposition::AuthoritativelyAbsent
            && r.removed
            && r.error.is_none()
    });
    let live_receipt_ok = receipts.get(2).is_some_and(|r| {
        r.disposition == ReplacementHealDisposition::TargetOk && r.error.is_none()
    });
    let replacement_cleared_ok = absent_receipts_ok
        && live_receipt_ok
        && repl_heal.transient_skips == 0
        && !repl_heal.retry_exhausted
        && repl_heal.attempts == 1
        && !repl_heal.healing;

    probes.always(
        "invariant.replacement_heal_absent_clears_healing",
        replacement_cleared_ok,
        json!({
            "transient_skips": repl_heal.transient_skips,
            "attempts": repl_heal.attempts,
            "healing": repl_heal.healing,
            "absent_settled": repl_heal.absent_settled
        }),
    );
    if !replacement_cleared_ok {
        oracle.record_violation(
            "replacement_heal_absent_stuck",
            "bkt-replace-race",
            "replacement drive stayed in healing or flagged transient skip on AuthoritativelyAbsent object",
        );
    }

    trace.push(format!(
        "replace_hashes a={} repl={} quarantined={} absent_settled={}",
        hex_prefix(&site_a.all_durable_state_hash()),
        hex_prefix(&repl_target.all_durable_state_hash()),
        scanner.summary.unrecoverable_quarantined,
        repl_heal.absent_settled,
    ));
    ops
}

fn hex_prefix(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(16);
    for b in &bytes[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::TopologyKind;

    #[tokio::test]
    async fn disk_io_budget_throttles_when_iops_or_bytes_exceeded() {
        let clock = SimClock::new().with_auto_advance(true);
        // 20 IOPS with 100ms burst window -> initial burst cap is 2.0 tokens.
        let budget = SimDiskIoBudget::new(clock, DiskMediaClass::Rotational, Some(20), Some(4096));
        for _ in 0..2 {
            assert_eq!(budget.admit(1, 128).await, Duration::ZERO);
        }
        // 3rd op MUST be delayed by >= 50ms (1 / 20 IOPS).
        let wait = budget.admit(1, 128).await;
        assert!(
            wait >= Duration::from_millis(49),
            "expected >=50ms wait, got {wait:?}"
        );
        // Charging a large multi-op burst (30 ops = 1.5s at 20 IOPS) caps single sleep at 1s
        // while preserving the remaining 0.5s negative debt for the next admit!
        let capped_wait = budget.admit(30, 128).await;
        assert_eq!(capped_wait, SimDiskIoBudget::MAX_WAIT);
        let residual_debt_wait = budget.admit(1, 128).await;
        assert!(
            residual_debt_wait >= Duration::from_millis(540),
            "expected preserved negative debt (~550ms), got {residual_debt_wait:?}"
        );
        let (_media, charged_ops, charged_bytes, wait_events, _wait_ns) = budget.snapshot();
        assert_eq!(charged_ops, 34);
        assert_eq!(charged_bytes, 5 * 128);
        assert!(wait_events >= 3);
    }

    #[tokio::test]
    async fn ilm_transition_unrecoverable_bitrot_quarantines_once_without_double_counting() {
        let clock = SimClock::new().with_auto_advance(true);
        let topo = TopologyKind::ThreeByTwo.spec();
        let cfg = ClusterSimConfig {
            auto_advance_clock: true,
            disk_perf: None,
            buggify_prob: 0.0,
        };
        let site_a = Arc::new(SimCluster::new_with_shared_clock(
            topo,
            91,
            clock.clone(),
            cfg.clone(),
        ));
        let site_b = Arc::new(SimCluster::new_with_shared_clock(
            topo,
            92,
            clock.clone(),
            cfg,
        ));
        let mut remote_tiers = BTreeMap::new();
        remote_tiers.insert(
            "COLD".to_string(),
            SimRemoteTier::new("COLD", SimRng::from_seed(93)),
        );
        let probes = ProbeRegistry::new();
        let pacing = SimPacingController::new(
            clock.clone(),
            SimScannerSpeed::Fast,
            true,
            None,
            SimWorkloadAdmission::default(),
        );
        let mut scanner = SimDataScanner::new(
            Arc::clone(&site_a),
            site_b,
            BTreeMap::new(),
            remote_tiers,
            clock.clone(),
            SimRng::from_seed(94),
            pacing,
            probes,
        );
        scanner.ilm_rules.insert(
            "bkt".to_string(),
            vec![IlmRule {
                id: "to-cold".to_string(),
                prefix: "arch/".to_string(),
                required_tags: BTreeMap::new(),
                expire_after_secs: None,
                noncurrent_expire_after_secs: None,
                transition_after_secs: Some(5),
                transition_tier: Some("COLD".to_string()),
                min_size_bytes: None,
            }],
        );
        let obj = scanner
            .fg_put_object(
                false,
                "bkt",
                "arch/doomed",
                b"payload-for-cold-transition",
                BTreeMap::new(),
                None,
                0,
                false,
            )
            .await
            .expect("seed");
        // Corrupt parity + 1 = 4 shards on 3x2.
        for (node_id, drive_idx, _) in site_a.drive_slots().into_iter().take(4) {
            assert!(site_a.inject_object_bitrot(
                &node_id,
                drive_idx,
                "bkt",
                &obj.key,
                &obj.version_id
            ));
        }
        clock.advance(Duration::from_secs(10));
        let mut trace = Vec::new();
        scanner.run_cycle(&mut trace).await;
        assert_eq!(scanner.summary.unrecoverable_quarantined, 1);
        assert_eq!(scanner.summary.sources["bitrot"].failed, 1);

        // A second cycle skips the quarantined object without incrementing quarantine/failure counts.
        scanner.run_cycle(&mut trace).await;
        assert_eq!(scanner.summary.unrecoverable_quarantined, 1);
        assert_eq!(scanner.summary.sources["bitrot"].failed, 1);
        assert_eq!(scanner.summary.sources["bitrot"].skipped, 1);
    }

    #[tokio::test]
    async fn anti_vacuity_flags_unexercised_work_sources() {
        let clock = SimClock::new().with_auto_advance(true);
        let topo = TopologyKind::ThreeByTwo.spec();
        let cfg = ClusterSimConfig::default();
        let site_a = Arc::new(SimCluster::new_with_shared_clock(
            topo,
            1,
            clock.clone(),
            cfg.clone(),
        ));
        let site_b = Arc::new(SimCluster::new_with_shared_clock(
            topo,
            2,
            clock.clone(),
            cfg,
        ));
        let probes = ProbeRegistry::new();
        let pacing = SimPacingController::new(
            clock.clone(),
            SimScannerSpeed::Fast,
            true,
            None,
            SimWorkloadAdmission::default(),
        );
        let scanner = SimDataScanner::new(
            site_a,
            site_b,
            BTreeMap::new(),
            BTreeMap::new(),
            clock,
            SimRng::from_seed(3),
            pacing,
            probes.clone(),
        );
        let mut oracle = ConsistencyOracle::new(probes);
        scanner.verify_invariants(&mut oracle, true).await;
        assert!(
            oracle
                .violations()
                .iter()
                .any(|v| v.invariant == "inv6_anti_vacuity"),
            "idle scanner MUST trip inv6_anti_vacuity"
        );
    }

    fn build_unit_test_scanner(seed: u64) -> (SimClock, Arc<SimCluster>, SimDataScanner) {
        let clock = SimClock::new().with_auto_advance(true);
        let topo = TopologyKind::ThreeByTwo.spec();
        let cfg = ClusterSimConfig {
            auto_advance_clock: true,
            disk_perf: None,
            buggify_prob: 0.0,
        };
        let site_a = Arc::new(SimCluster::new_with_shared_clock(
            topo,
            seed,
            clock.clone(),
            cfg.clone(),
        ));
        let site_b = Arc::new(SimCluster::new_with_shared_clock(
            topo,
            seed + 1,
            clock.clone(),
            cfg,
        ));
        let mut remote_tiers = BTreeMap::new();
        remote_tiers.insert(
            "COLD".to_string(),
            SimRemoteTier::new("COLD", SimRng::from_seed(seed + 2)),
        );
        remote_tiers.insert(
            "COLD-2".to_string(),
            SimRemoteTier::new("COLD-2", SimRng::from_seed(seed + 3)),
        );
        let probes = ProbeRegistry::new();
        let pacing = SimPacingController::new(
            clock.clone(),
            SimScannerSpeed::Fast,
            true,
            None,
            SimWorkloadAdmission::default(),
        );
        let scanner = SimDataScanner::new(
            Arc::clone(&site_a),
            site_b,
            BTreeMap::new(),
            remote_tiers,
            clock.clone(),
            SimRng::from_seed(seed + 4),
            pacing,
            probes,
        );
        (clock, site_a, scanner)
    }

    #[tokio::test]
    async fn settled_cold_tier_stub_fast_skips_under_transition_only_rules_and_skips_unconfigured_buckets()
     {
        let (clock, _site_a, mut scanner) = build_unit_test_scanner(9932);
        scanner.ilm_rules.insert(
            "bkt-trans-only".to_string(),
            vec![IlmRule {
                id: "to-cold".to_string(),
                prefix: "arch/".to_string(),
                required_tags: BTreeMap::new(),
                expire_after_secs: None,
                noncurrent_expire_after_secs: None,
                transition_after_secs: Some(5),
                transition_tier: Some("COLD".to_string()),
                min_size_bytes: None,
            }],
        );
        // Unconfigured bucket (no entry) and empty-ruleset bucket must both skip ILM checks.
        scanner
            .ilm_rules
            .insert("bkt-empty-rules".to_string(), Vec::new());

        scanner
            .fg_put_object(
                false,
                "bkt-trans-only",
                "arch/settled",
                b"cold-tier-payload",
                BTreeMap::new(),
                None,
                0,
                false,
            )
            .await
            .expect("seed transitioned object");
        scanner
            .fg_put_object(
                false,
                "bkt-unconfigured",
                "plain/obj",
                b"unconfigured-payload",
                BTreeMap::new(),
                None,
                0,
                false,
            )
            .await
            .expect("seed unconfigured bucket object");
        scanner
            .fg_put_object(
                false,
                "bkt-empty-rules",
                "plain/empty",
                b"empty-rules-payload",
                BTreeMap::new(),
                None,
                0,
                false,
            )
            .await
            .expect("seed empty-rules bucket object");

        // Cycle 1: transitions `arch/settled` to `TRANSITION_COMPLETE` cold-tier stub.
        clock.advance(Duration::from_secs(10));
        let mut trace = Vec::new();
        scanner.run_cycle(&mut trace).await;

        assert_eq!(scanner.summary.sources["lifecycle"].checked, 1);
        assert_eq!(scanner.summary.sources["lifecycle"].executed, 1);
        assert_eq!(scanner.summary.sources["lifecycle"].skipped, 0);
        let stub = scanner
            .objects_a
            .get("bkt-trans-only/arch/settled")
            .and_then(|o| o.tier_stub.as_ref())
            .expect("settled tier stub");
        assert_eq!(stub.transition_status, TransitionStatus::Complete);

        // Repeated cycles on the settled TRANSITION_COMPLETE stub must exhibit zero
        // `lifecycle.checked` growth while incrementing `lifecycle.skipped`.
        for expected_skips in 1..=3u64 {
            clock.advance(Duration::from_secs(10));
            scanner.run_cycle(&mut trace).await;
            assert_eq!(
                scanner.summary.sources["lifecycle"].checked, 1,
                "repeated cycle {expected_skips} must not increment lifecycle.checked"
            );
            assert_eq!(
                scanner.summary.sources["lifecycle"].skipped, expected_skips,
                "repeated cycle {expected_skips} must increment lifecycle.skipped"
            );
        }
    }

    #[tokio::test]
    async fn settled_cold_tier_stub_invalidates_fast_skip_on_rule_change_expiration_noncurrent_and_restore()
     {
        let (clock, _site_a, mut scanner) = build_unit_test_scanner(19932);
        scanner.ilm_rules.insert(
            "bkt-inval".to_string(),
            vec![IlmRule {
                id: "to-cold".to_string(),
                prefix: "arch/".to_string(),
                required_tags: BTreeMap::new(),
                expire_after_secs: None,
                noncurrent_expire_after_secs: None,
                transition_after_secs: Some(5),
                transition_tier: Some("COLD".to_string()),
                min_size_bytes: None,
            }],
        );
        scanner
            .fg_put_object(
                false,
                "bkt-inval",
                "arch/item",
                b"cold-invalidation-payload",
                BTreeMap::new(),
                None,
                0,
                false,
            )
            .await
            .expect("seed");

        clock.advance(Duration::from_secs(10));
        let mut trace = Vec::new();
        scanner.run_cycle(&mut trace).await;
        assert_eq!(scanner.summary.sources["lifecycle"].checked, 1);

        // Settled cycle fast-skips cleanly.
        clock.advance(Duration::from_secs(5));
        scanner.run_cycle(&mut trace).await;
        assert_eq!(scanner.summary.sources["lifecycle"].checked, 1);
        assert_eq!(scanner.summary.sources["lifecycle"].skipped, 1);

        // 1. Rule change (transition tier / threshold changed) invalidates fast-skip once,
        //    re-transitions to COLD-2, and then fast-skips on the following cycle.
        scanner.ilm_rules.insert(
            "bkt-inval".to_string(),
            vec![IlmRule {
                id: "to-cold-2".to_string(),
                prefix: "arch/".to_string(),
                required_tags: BTreeMap::new(),
                expire_after_secs: None,
                noncurrent_expire_after_secs: None,
                transition_after_secs: Some(5),
                transition_tier: Some("COLD-2".to_string()),
                min_size_bytes: None,
            }],
        );
        clock.advance(Duration::from_secs(5));
        scanner.run_cycle(&mut trace).await;
        assert_eq!(scanner.summary.sources["lifecycle"].checked, 2);
        assert_eq!(
            scanner.objects_a["bkt-inval/arch/item"]
                .tier_stub
                .as_ref()
                .map(|s| s.tier_name.as_str()),
            Some("COLD-2")
        );
        clock.advance(Duration::from_secs(5));
        scanner.run_cycle(&mut trace).await;
        assert_eq!(scanner.summary.sources["lifecycle"].checked, 2);
        assert_eq!(scanner.summary.sources["lifecycle"].skipped, 2);

        // 2. Restore ongoing / restore_expires invalidates fast-skip.
        scanner
            .objects_a
            .get_mut("bkt-inval/arch/item")
            .expect("obj")
            .restore_ongoing = true;
        clock.advance(Duration::from_secs(5));
        scanner.run_cycle(&mut trace).await;
        assert_eq!(scanner.summary.sources["lifecycle"].checked, 3);
        assert_eq!(scanner.summary.sources["lifecycle"].skipped, 2);

        let now_ns = clock.now_instant().0;
        let obj = scanner
            .objects_a
            .get_mut("bkt-inval/arch/item")
            .expect("obj");
        obj.restore_ongoing = false;
        obj.restore_expires_ns = Some(now_ns + 10_000_000_000);
        clock.advance(Duration::from_secs(5));
        scanner.run_cycle(&mut trace).await;
        assert_eq!(scanner.summary.sources["lifecycle"].checked, 4);

        // Once restore_expires elapses, the next evaluation clears it so the following cycle fast-skips again.
        clock.advance(Duration::from_secs(10));
        scanner.run_cycle(&mut trace).await;
        assert_eq!(scanner.summary.sources["lifecycle"].checked, 5);
        assert!(
            scanner.objects_a["bkt-inval/arch/item"]
                .restore_expires_ns
                .is_none()
        );
        clock.advance(Duration::from_secs(5));
        scanner.run_cycle(&mut trace).await;
        assert_eq!(scanner.summary.sources["lifecycle"].checked, 5);
        assert_eq!(scanner.summary.sources["lifecycle"].skipped, 3);

        // 3. Adding a noncurrent expiration rule invalidates fast-skip and evaluates.
        scanner.ilm_rules.insert(
            "bkt-inval".to_string(),
            vec![IlmRule {
                id: "nc-exp".to_string(),
                prefix: "arch/".to_string(),
                required_tags: BTreeMap::new(),
                expire_after_secs: None,
                noncurrent_expire_after_secs: Some(15),
                transition_after_secs: Some(5),
                transition_tier: Some("COLD-2".to_string()),
                min_size_bytes: None,
            }],
        );
        clock.advance(Duration::from_secs(5));
        scanner.run_cycle(&mut trace).await;
        assert_eq!(scanner.summary.sources["lifecycle"].checked, 6);

        // 4. Adding an expiration rule evaluates and expires the object.
        scanner.ilm_rules.insert(
            "bkt-inval".to_string(),
            vec![IlmRule {
                id: "exp-now".to_string(),
                prefix: "arch/".to_string(),
                required_tags: BTreeMap::new(),
                expire_after_secs: Some(10),
                noncurrent_expire_after_secs: None,
                transition_after_secs: None,
                transition_tier: None,
                min_size_bytes: None,
            }],
        );
        clock.advance(Duration::from_secs(5));
        scanner.run_cycle(&mut trace).await;
        assert_eq!(scanner.summary.sources["lifecycle"].checked, 7);
        assert!(scanner.objects_a["bkt-inval/arch/item"].deleted);
    }

    #[tokio::test]
    async fn replacement_heal_deleted_unversioned_and_versioned_objects_clear_healing_without_retries()
     {
        let clock = SimClock::new().with_auto_advance(true);
        let topo = TopologyKind::FourByFour.spec();
        let cluster = SimCluster::new_with_shared_clock(
            topo,
            9918,
            clock,
            ClusterSimConfig {
                auto_advance_clock: true,
                disk_perf: None,
                buggify_prob: 0.0,
            },
        );
        let nodes = topo.node_ids();
        let coord = nodes[0].clone();

        let _unv = cluster
            .put_object(
                &coord,
                "bkt-9918",
                "unv/item",
                b"unversioned-payload",
                PutConditions::default(),
            )
            .await
            .expect("put unversioned");
        let ver = cluster
            .put_object(
                &coord,
                "bkt-9918",
                "ver/item",
                b"versioned-payload",
                PutConditions::default(),
            )
            .await
            .expect("put versioned");
        let _live = cluster
            .put_object(
                &coord,
                "bkt-9918",
                "live/item",
                b"live-payload",
                PutConditions::default(),
            )
            .await
            .expect("put live");

        // Wipe replacement drive (last slot) and record heal listing prior to deletes.
        let slots = cluster.drive_slots();
        let (wipe_node, wipe_drive, _) = slots[slots.len() - 1].clone();
        cluster.wipe_drive(&wipe_node, wipe_drive);

        // Plant stale target residue for `unv/item` to verify post-cleanup `removed=true`
        // physically removes target residue on disk.
        let stale_path = format!("bkt-9918/ver/item/{}/part.1", ver.version_id);
        cluster.nodes[&wipe_node].disks[wipe_drive]
            .write_file(&stale_path, Bytes::from_static(b"stale-version-shard"))
            .await
            .expect("seed stale version shard");

        let listed = vec![
            ListedReplacementEntry {
                bucket: "bkt-9918".to_string(),
                key: "unv/item".to_string(),
                version_id: None,
            },
            ListedReplacementEntry {
                bucket: "bkt-9918".to_string(),
                key: "ver/item".to_string(),
                version_id: Some(ver.version_id.clone()),
            },
            ListedReplacementEntry {
                bucket: "bkt-9918".to_string(),
                key: "live/item".to_string(),
                version_id: None,
            },
        ];

        // Delete both unversioned and versioned objects between heal listing and repair.
        cluster
            .delete_object_unversioned_absence(&coord, "bkt-9918", "unv/item")
            .await
            .expect("delete unversioned");
        cluster
            .delete_object(&coord, "bkt-9918", "ver/item")
            .await
            .expect("delete versioned");

        let mut heal = SimReplacementDriveHeal::new(&wipe_node, wipe_drive, listed);
        assert!(heal.healing);

        let receipts = heal.run_rebuild_pass(&cluster, &coord).await;
        assert_eq!(receipts.len(), 3);
        assert_eq!(
            receipts[0].disposition,
            ReplacementHealDisposition::AuthoritativelyAbsent
        );
        assert!(receipts[0].removed);
        assert_eq!(receipts[0].error, None);

        assert_eq!(
            receipts[1].disposition,
            ReplacementHealDisposition::AuthoritativelyAbsent
        );
        assert!(receipts[1].removed);
        assert_eq!(receipts[1].error, None);
        assert!(
            cluster.nodes[&wipe_node].disks[wipe_drive]
                .read_file(&stale_path)
                .await
                .is_err(),
            "post-cleanup must remove stale version residue on replacement drive"
        );

        assert_eq!(
            receipts[2].disposition,
            ReplacementHealDisposition::TargetOk
        );
        assert_eq!(receipts[2].error, None);

        assert_eq!(heal.transient_skips, 0);
        assert!(!heal.retry_exhausted);
        assert_eq!(heal.attempts, 1);
        assert_eq!(heal.absent_settled, 2);
        assert_eq!(heal.healed_objects, 1);
        assert!(
            !heal.healing,
            "replacement drive must clear healing=true once absent and live entries settle"
        );
    }

    #[tokio::test]
    async fn replacement_heal_genuinely_uncommitted_target_still_retries_and_exhausts_at_three() {
        let clock = SimClock::new().with_auto_advance(true);
        let topo = TopologyKind::FourByFour.spec();
        let cluster = SimCluster::new_with_shared_clock(
            topo,
            19918,
            clock,
            ClusterSimConfig {
                auto_advance_clock: true,
                disk_perf: None,
                buggify_prob: 0.0,
            },
        );
        let nodes = topo.node_ids();
        let coord = nodes[0].clone();

        cluster
            .put_object(
                &coord,
                "bkt-uncommitted",
                "live/stuck",
                b"must-commit-to-target",
                PutConditions::default(),
            )
            .await
            .expect("put live object");

        let slots = cluster.drive_slots();
        let (wipe_node, wipe_drive, _) = slots[slots.len() - 1].clone();
        cluster.wipe_drive(&wipe_node, wipe_drive);
        // Take the target replacement drive offline so repair runs without target `ok`!
        cluster.set_drive_offline(&wipe_node, wipe_drive, true);

        let listed = vec![ListedReplacementEntry {
            bucket: "bkt-uncommitted".to_string(),
            key: "live/stuck".to_string(),
            version_id: None,
        }];
        let mut heal = SimReplacementDriveHeal::new(&wipe_node, wipe_drive, listed);

        // Attempts 1 and 2 see TargetUncommitted and keep healing=true without exhaustion yet.
        for expected_attempt in 1..=2u32 {
            let receipts = heal.run_rebuild_pass(&cluster, &coord).await;
            assert_eq!(receipts.len(), 1);
            assert_eq!(
                receipts[0].disposition,
                ReplacementHealDisposition::TargetUncommitted
            );
            assert!(!receipts[0].removed);
            assert!(receipts[0].error.is_some());
            assert_eq!(heal.attempts, expected_attempt);
            assert_eq!(heal.transient_skips, expected_attempt);
            assert!(heal.healing);
            assert!(!heal.retry_exhausted);
        }

        // Attempt 3 still uncommitted -> hits 3-attempt retry exhaustion and keeps healing=true.
        let receipts_3 = heal.run_rebuild_pass(&cluster, &coord).await;
        assert_eq!(
            receipts_3[0].disposition,
            ReplacementHealDisposition::TargetUncommitted
        );
        assert_eq!(heal.attempts, 3);
        assert_eq!(heal.transient_skips, 3);
        assert!(heal.retry_exhausted);
        assert!(heal.healing);

        // Also verify recovery if the target drive returns online before the 3-attempt cap.
        let mut heal_recover = SimReplacementDriveHeal::new(
            &wipe_node,
            wipe_drive,
            vec![ListedReplacementEntry {
                bucket: "bkt-uncommitted".to_string(),
                key: "live/stuck".to_string(),
                version_id: None,
            }],
        );
        let r1 = heal_recover.run_rebuild_pass(&cluster, &coord).await;
        assert_eq!(
            r1[0].disposition,
            ReplacementHealDisposition::TargetUncommitted
        );
        assert!(heal_recover.healing);
        cluster.set_drive_offline(&wipe_node, wipe_drive, false);
        let r2 = heal_recover.run_rebuild_pass(&cluster, &coord).await;
        assert_eq!(r2[0].disposition, ReplacementHealDisposition::TargetOk);
        assert!(!heal_recover.healing);
        assert!(!heal_recover.retry_exhausted);
        assert_eq!(heal_recover.transient_skips, 1);
    }
}
