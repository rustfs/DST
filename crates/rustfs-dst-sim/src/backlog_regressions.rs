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

//! Deterministic DST regression scenarios for real `rustfs/backlog` production bugs:
//!
//! 1. [`run_upgrade_scanner_usage_deadlock_scenario`] (`rustfs/backlog#3489`):
//!    Drives [`crate::scanner_engine::SimDataScanner`] and [`crate::scanner`]
//!    usage-state reset/migration directly against durable `beta.11` `.usage.json`
//!    and per-bucket `.usage-cache.bin` (+ `.bkp`) fixtures on `SimCluster` drives.
//! 2. [`run_multipool_repl_lock_reentry_scenario`] (`rustfs/backlog#3485`):
//!    Uses discrete-event concurrent tasks on [`SimClock::drive_until`] so a
//!    concurrent `HEAD`/`GET` genuinely parks on the object namespace read lock
//!    *while* the outer multi-pool write lock is still held during replication
//!    status write-back (reproducing 503 deadlock under re-entry and 200 OK in
//!    `< 50ms` under capability reuse).
//! 3. [`run_repl_read_proxy_delete_marker_scenario`] (`rustfs/backlog#3478`):
//!    Backs `ReplicatedSite` strictly on durable [`SimCluster`] storage with zero
//!    volatile version side-maps, proving across a cold [`SimCluster::reopen`]
//!    that an authoritative local latest `DeleteMarker` returns 404/405 instead
//!    of proxying a stale target version while still proxying historical versions
//!    and truly missing keys.
//! 4. [`run_rebalance_mpu_incarnation_scenario`] (`rustfs/backlog#3475`, `#3476`):
//!    Active rebalance keeps in-flight Multipart `ListParts` visible on source
//!    pools across owner restarts (`#3475`) and admits legacy `beta.11` buckets
//!    lacking a persisted incarnation sidecar without requiring prior config/tag
//!    mutations (`#3476`).

use crate::ecstore::{ClusterSimConfig, PutConditions, SimCluster, StoreError};
use crate::erasure::sha256_hex;
use crate::lock::DEFAULT_MAX_LEASE_TTL_MS;
use crate::oracle::ConsistencyOracle;
use crate::scanner::{
    LEGACY_DATA_USAGE_OBJECT_NAME, SCANNER_LEADER_LOCK_RESOURCE, UsageBootstrapStatus,
    UsageStateResetMode, V2_DATA_USAGE_OBJECT_NAME, legacy_bucket_usage_cache_bkp_path,
    legacy_bucket_usage_cache_path, migrate_legacy_beta11_usage_state, reset_cluster_usage_state,
    write_durable_metadata_all_drives,
};
use crate::scanner_engine::{
    SimDataScanner, SimDiskIoBudget, SimPacingController, SimScannerSpeed, SimWorkloadAdmission,
};
use crate::topology::TopologySpec;
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::clock::{Clock, SimClock};
use rustfs_dst_runtime::disk::DiskMediaClass;
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

fn deterministic_payload(rng: &SimRng, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    rng.fill_bytes(&mut buf);
    buf
}

fn clean_cluster(topology: TopologySpec, seed: u64, probes: ProbeRegistry) -> SimCluster {
    let mut cluster = SimCluster::new_with_config(
        topology,
        seed,
        ClusterSimConfig {
            auto_advance_clock: true,
            disk_perf: None,
            buggify_prob: 0.0,
        },
    );
    cluster.probes = probes;
    cluster
}

// ===========================================================================
// 1. rustfs/backlog#3489: Upgrade Scanner Usage-State Deadlock
//    Drives `crate::scanner_engine::SimDataScanner` and `crate::scanner`
// ===========================================================================

async fn build_legacy_beta11_scanner(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    buckets: &[String],
) -> (SimDataScanner, BTreeMap<(String, String), (String, usize)>) {
    let clock = SimClock::new().with_auto_advance(true);
    let rng = SimRng::from_seed(seed ^ 0x3489_0001);
    let mut site_a = SimCluster::new_with_shared_clock(
        topology,
        seed,
        clock.clone(),
        ClusterSimConfig {
            auto_advance_clock: true,
            disk_perf: None,
            buggify_prob: 0.0,
        },
    );
    site_a.probes = probes.clone();
    let mut site_b = SimCluster::new_with_shared_clock(
        topology,
        seed.wrapping_add(17),
        clock.clone(),
        ClusterSimConfig {
            auto_advance_clock: true,
            disk_perf: None,
            buggify_prob: 0.0,
        },
    );
    site_b.probes = probes.clone();

    let admission = SimWorkloadAdmission::default();
    let budget = SimDiskIoBudget::new(clock.clone(), DiskMediaClass::Flash, None, None);
    let pacing = SimPacingController::new(
        clock.clone(),
        SimScannerSpeed::Fastest,
        false,
        Some(budget),
        admission,
    );

    let mut scanner = SimDataScanner::new(
        Arc::new(site_a),
        Arc::new(site_b),
        BTreeMap::new(),
        BTreeMap::new(),
        clock,
        rng.fork("scanner"),
        pacing,
        probes,
    );
    scanner.persist_usage_v2_floor = true;

    let mut manifest = BTreeMap::new();
    for (b_idx, bucket) in buckets.iter().enumerate() {
        for obj_idx in 0..3usize {
            let key = format!("dir-{b_idx}/obj-{obj_idx}");
            let payload = deterministic_payload(&rng, 256 + (b_idx * 100 + obj_idx * 73));
            let sha = sha256_hex(&payload);
            scanner
                .fg_put_object(
                    false,
                    bucket,
                    &key,
                    &payload,
                    BTreeMap::new(),
                    None,
                    0,
                    false,
                )
                .await
                .expect("seed beta.11 object via SimDataScanner");
            manifest.insert((bucket.clone(), key), (sha, payload.len()));
        }
    }

    // Plant legacy beta.11 `.usage.json` and per-bucket `.usage-cache.bin` (+ `.bkp`)
    // durably across every drive of `scanner.site_a`.
    write_durable_metadata_all_drives(
        &scanner.site_a,
        LEGACY_DATA_USAGE_OBJECT_NAME,
        br#"{"format":"beta.11-v1","fenced_floor":false}"#,
    )
    .await;
    for bucket in buckets {
        write_durable_metadata_all_drives(
            &scanner.site_a,
            &legacy_bucket_usage_cache_path(bucket),
            b"BETA11_LEGACY_CACHE_MAGIC_V1",
        )
        .await;
        write_durable_metadata_all_drives(
            &scanner.site_a,
            &legacy_bucket_usage_cache_bkp_path(bucket),
            b"BETA11_LEGACY_CACHE_BKP_V1",
        )
        .await;
    }

    (scanner, manifest)
}

fn published_usage_matches_manifest(
    scanner: &SimDataScanner,
    buckets: &[String],
    manifest: &BTreeMap<(String, String), (String, usize)>,
) -> bool {
    if scanner.summary.published_usage.len() != buckets.len() {
        return false;
    }
    for bucket in buckets {
        let Some(snap) = scanner.summary.published_usage.get(bucket) else {
            return false;
        };
        let exp_objs = manifest.keys().filter(|(b, _)| b == bucket).count() as u64;
        let exp_bytes: u64 = manifest
            .iter()
            .filter(|((b, _), _)| b == bucket)
            .map(|(_, (_, len))| *len as u64)
            .sum();
        if snap.live_objects != exp_objs || snap.logical_bytes != exp_bytes {
            return false;
        }
    }
    true
}

/// Entrypoint for [`crate::scenarios::ScenarioKind::UpgradeScannerUsageDeadlock`] (`rustfs/backlog#3489`).
pub async fn run_upgrade_scanner_usage_deadlock_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let buckets = vec!["alpha".to_string(), "beta".to_string()];
    let mut ops = 0u64;

    // 1. Build a real `SimDataScanner` over legacy beta.11 durable media and reproduce
    //    both deadlock layers through `SimDataScanner::run_cycle`.
    let (mut scanner, manifest) =
        build_legacy_beta11_scanner(topology, seed, probes.clone(), &buckets).await;
    ops += manifest.len() as u64;

    // Cycle 1: un-migrated `.usage.json` blocks `SimDataScanner` with UsageFloorLoadFailed.
    ops += scanner.run_cycle(trace).await;
    let initial_blocked = scanner.last_usage_bootstrap_status
        == UsageBootstrapStatus::UsageFloorLoadFailed
        && scanner.summary.completed_cycles == 0
        && scanner.summary.published_usage.is_empty();

    // Buggy pre-fix reset (top-level only) leaves `.usage-cache.bin` behind ->
    // `SimDataScanner::run_cycle` fails one layer deeper with RemoteNamespaceCacheLoadFailed.
    reset_cluster_usage_state(
        &scanner.site_a,
        &buckets,
        UsageStateResetMode::TopLevelOnlyLegacyBug,
    )
    .await
    .expect("top-level legacy reset");
    ops += scanner.run_cycle(trace).await;
    let partial_blocked = matches!(
        scanner.last_usage_bootstrap_status,
        UsageBootstrapStatus::RemoteNamespaceCacheLoadFailed { .. }
    ) && scanner.summary.completed_cycles == 0
        && scanner.summary.published_usage.is_empty();

    let neg_ok = initial_blocked && partial_blocked;
    probes.always(
        "backlog3489.negative_control_reproduces_deadlock",
        neg_ok,
        json!({
            "initial_blocked": initial_blocked,
            "partial_blocked": partial_blocked,
            "last_status": format!("{:?}", scanner.last_usage_bootstrap_status),
        }),
    );
    if !neg_ok {
        oracle.record_violation(
            "backlog3489_negative_control",
            "scanner_usage",
            format!(
                "SimDataScanner failed to reproduce #3489 deadlock: initial={initial_blocked}, partial={partial_blocked}"
            ),
        );
    }

    // 2. Fixed Path A: `reset_cluster_usage_state(..., FullRebuild)` under real
    //    `.rustfs.sys/scanner-leader` lock contention -> fails closed with LockUnavailable
    //    when leader holds the lock, then succeeds on retry, clears per-bucket
    //    `.usage-cache.bin` (+ `.bkp`), survives restart, and converges `SimDataScanner`!
    let nodes = scanner.site_a.topology.node_ids();
    let via = nodes[0].clone();
    let held_leader_lease = scanner
        .site_a
        .lock_client(&via)
        .acquire(
            SCANNER_LEADER_LOCK_RESOURCE,
            "busy-supervisor",
            5_000,
            false,
        )
        .await
        .expect("acquire leader lock for busy check");
    let busy_res =
        reset_cluster_usage_state(&scanner.site_a, &buckets, UsageStateResetMode::FullRebuild)
            .await;
    let leader_busy_rejected = matches!(busy_res, Err(StoreError::LockUnavailable(_)));
    scanner
        .site_a
        .lock_client(&via)
        .release(&held_leader_lease)
        .await;

    let reset_ok =
        reset_cluster_usage_state(&scanner.site_a, &buckets, UsageStateResetMode::FullRebuild)
            .await
            .is_ok();

    // Crash and restart a node to verify durable removal of legacy per-bucket caches.
    let victim = nodes[nodes.len() - 1].clone();
    scanner.site_a.crash_node(&victim);
    scanner.site_a.restart_node(&victim);
    if scanner.site_a.topology.nodes == 1 {
        scanner
            .clock
            .advance(Duration::from_millis(DEFAULT_MAX_LEASE_TTL_MS + 1));
    }

    ops += scanner.run_cycle(trace).await;
    let v2_floor_persisted = scanner.site_a.nodes.values().all(|env| {
        env.disks.iter().all(|d| {
            d.read_durable_file_sync(V2_DATA_USAGE_OBJECT_NAME)
                .is_some()
        })
    });
    let rebuild_ok = leader_busy_rejected
        && reset_ok
        && scanner.last_usage_bootstrap_status == UsageBootstrapStatus::Ready
        && scanner.summary.completed_cycles == 1
        && v2_floor_persisted
        && published_usage_matches_manifest(&scanner, &buckets, &manifest);

    probes.always(
        "backlog3489.full_rebuild_clears_per_bucket_cache_and_converges",
        rebuild_ok,
        json!({
            "leader_busy_rejected": leader_busy_rejected,
            "completed_cycles": scanner.summary.completed_cycles,
            "v2_floor_persisted": v2_floor_persisted,
        }),
    );
    if !rebuild_ok {
        oracle.record_violation(
            "backlog3489_full_rebuild",
            "scanner_usage",
            format!(
                "SimDataScanner failed to converge after full-rebuild: status={:?}, cycles={}, busy_rej={leader_busy_rejected}",
                scanner.last_usage_bootstrap_status, scanner.summary.completed_cycles
            ),
        );
    }

    // Verify full object manifest byte-identity on `scanner.site_a`.
    let mut manifests_intact = true;
    for ((bkt, key), (expected_sha, expected_len)) in &manifest {
        match scanner.site_a.get_object(&via, bkt, key).await {
            Ok(got)
                if sha256_hex(&got.payload) == *expected_sha
                    && got.payload.len() == *expected_len => {}
            other => {
                manifests_intact = false;
                oracle.record_violation(
                    "backlog3489_manifest_drift",
                    format!("{bkt}/{key}"),
                    format!("object corrupted during usage recovery: {other:?}"),
                );
            }
        }
        ops += 1;
    }
    probes.always(
        "backlog3489.object_manifests_byte_identical_after_recovery",
        manifests_intact,
        json!({"objects": manifest.len()}),
    );

    // 3. Fixed Path B: Direct-upgrade automatic compat migration through `crate::scanner`
    //    allows a fresh `SimDataScanner` to converge in 1 cycle with zero manual reset!
    let (mut scanner_auto, manifest_auto) =
        build_legacy_beta11_scanner(topology, seed.wrapping_add(1), probes.clone(), &buckets).await;
    let migrated = migrate_legacy_beta11_usage_state(&scanner_auto.site_a, &buckets).await;
    ops += scanner_auto.run_cycle(trace).await;

    let auto_ok = migrated
        && scanner_auto.last_usage_bootstrap_status == UsageBootstrapStatus::Ready
        && scanner_auto.summary.completed_cycles == 1
        && published_usage_matches_manifest(&scanner_auto, &buckets, &manifest_auto);
    probes.always(
        "backlog3489.direct_upgrade_auto_migrates_without_deadlock",
        auto_ok,
        json!({
            "migrated": migrated,
            "completed_cycles": scanner_auto.summary.completed_cycles,
        }),
    );
    if !auto_ok {
        oracle.record_violation(
            "backlog3489_auto_migration",
            "scanner_usage",
            format!(
                "SimDataScanner direct-upgrade auto-migration failed: migrated={migrated}, status={:?}",
                scanner_auto.last_usage_bootstrap_status
            ),
        );
    }

    trace.push(format!(
        "backlog3489:scanner_cycles={}:rebuild_ok={rebuild_ok}:auto_ok={auto_ok}",
        scanner.summary.completed_cycles
    ));
    ops
}

// ===========================================================================
// 2. rustfs/backlog#3485: Multi-Pool Replication Status Write-Back Lock Re-Entry
//    True discrete-event concurrent read/write lock contention via SimClock::drive_until
// ===========================================================================

const LOCK_TIMEOUT_MS: u64 = 5_000;

#[derive(Clone, Debug, PartialEq, Eq)]
struct HeldWriteLockCapability {
    pool_domain: String,
    resource: String,
    req_id: String,
    fence_token: u64,
}

#[derive(Debug)]
struct AsyncDomainSlot {
    writer: Option<(String, u64)>,
    readers: usize,
    next_fence: u64,
    notify: Arc<Notify>,
}

impl Default for AsyncDomainSlot {
    fn default() -> Self {
        Self {
            writer: None,
            readers: 0,
            next_fence: 1,
            notify: Arc::new(Notify::new()),
        }
    }
}

/// Async multi-pool object namespace RW lock backed by discrete-event [`SimClock`]
/// and [`tokio::sync::Notify`], allowing concurrent readers and writers to genuinely
/// park and race against the 5000ms namespace lock timeout.
#[derive(Clone)]
struct AsyncMultiPoolNamespaceLock {
    clock: SimClock,
    domains: Arc<Mutex<BTreeMap<(String, String), AsyncDomainSlot>>>,
}

impl AsyncMultiPoolNamespaceLock {
    fn new(clock: SimClock) -> Self {
        Self {
            clock,
            domains: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    async fn acquire_write(
        &self,
        pool_domain: &str,
        resource: &str,
        req_id: &str,
        timeout: Duration,
    ) -> Result<HeldWriteLockCapability, u16> {
        let deadline = self.clock.global_instant().saturating_add(timeout);
        loop {
            let notify = {
                let mut guard = self.domains.lock().expect("lock table poisoned");
                let entry = guard
                    .entry((pool_domain.to_string(), resource.to_string()))
                    .or_default();
                if entry.writer.is_none() && entry.readers == 0 {
                    let fence = entry.next_fence;
                    entry.next_fence += 1;
                    entry.writer = Some((req_id.to_string(), fence));
                    return Ok(HeldWriteLockCapability {
                        pool_domain: pool_domain.to_string(),
                        resource: resource.to_string(),
                        req_id: req_id.to_string(),
                        fence_token: fence,
                    });
                }
                Arc::clone(&entry.notify)
            };

            let now = self.clock.global_instant();
            if now >= deadline {
                return Err(503);
            }
            let remaining = deadline.saturating_duration_since(now);
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            tokio::select! {
                _ = notified.as_mut() => {}
                _ = self.clock.sleep(remaining) => {
                    return Err(503);
                }
            }
        }
    }

    /// Acquire a shared read lock while returning `(observed_active_writer, wait_ms)`.
    /// `observed_active_writer` proves the reader genuinely arrived while a write lock
    /// was actively held and had to wait for release!
    async fn acquire_read(
        &self,
        pool_domain: &str,
        resource: &str,
        timeout: Duration,
    ) -> Result<(bool, u64), (bool, u16)> {
        let start = self.clock.global_instant();
        let deadline = start.saturating_add(timeout);
        let mut observed_active_writer = false;

        loop {
            let notify = {
                let mut guard = self.domains.lock().expect("lock table poisoned");
                let entry = guard
                    .entry((pool_domain.to_string(), resource.to_string()))
                    .or_default();
                if entry.writer.is_none() {
                    entry.readers += 1;
                    let wait_ms = self
                        .clock
                        .global_instant()
                        .saturating_duration_since(start)
                        .as_millis() as u64;
                    return Ok((observed_active_writer, wait_ms));
                }
                observed_active_writer = true;
                Arc::clone(&entry.notify)
            };

            let now = self.clock.global_instant();
            if now >= deadline {
                return Err((observed_active_writer, 503));
            }
            let remaining = deadline.saturating_duration_since(now);
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            tokio::select! {
                _ = notified.as_mut() => {}
                _ = self.clock.sleep(remaining) => {
                    return Err((observed_active_writer, 503));
                }
            }
        }
    }

    fn is_capability_valid(&self, cap: &HeldWriteLockCapability) -> bool {
        let guard = self.domains.lock().expect("lock table poisoned");
        guard
            .get(&(cap.pool_domain.clone(), cap.resource.clone()))
            .and_then(|e| e.writer.as_ref())
            .is_some_and(|(owner, fence)| owner == &cap.req_id && *fence == cap.fence_token)
    }

    fn release_write(&self, cap: &HeldWriteLockCapability) {
        let notify = {
            let mut guard = self.domains.lock().expect("lock table poisoned");
            guard
                .get_mut(&(cap.pool_domain.clone(), cap.resource.clone()))
                .and_then(|entry| {
                    if entry
                        .writer
                        .as_ref()
                        .is_some_and(|(o, f)| o == &cap.req_id && *f == cap.fence_token)
                    {
                        entry.writer = None;
                        Some(Arc::clone(&entry.notify))
                    } else {
                        None
                    }
                })
        };
        if let Some(n) = notify {
            n.notify_waiters();
        }
    }

    fn release_read(&self, pool_domain: &str, resource: &str) {
        let notify = {
            let mut guard = self.domains.lock().expect("lock table poisoned");
            guard
                .get_mut(&(pool_domain.to_string(), resource.to_string()))
                .map(|entry| {
                    entry.readers = entry.readers.saturating_sub(1);
                    Arc::clone(&entry.notify)
                })
        };
        if let Some(n) = notify {
            n.notify_waiters();
        }
    }

    fn force_expire_writer(&self, pool_domain: &str, resource: &str) {
        let notify = {
            let mut guard = self.domains.lock().expect("lock table poisoned");
            guard
                .get_mut(&(pool_domain.to_string(), resource.to_string()))
                .map(|entry| {
                    entry.writer = None;
                    Arc::clone(&entry.notify)
                })
        };
        if let Some(n) = notify {
            n.notify_waiters();
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ReplMetaRecord {
    version_id: String,
    payload_sha256: String,
    repl_status: String,
    last_fence: u64,
}

type ReadLockOutcome = Result<(bool, u64), (bool, u16)>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WritebackOutcome {
    Updated,
    LockTimeout503,
    StaleFenceOrVersionRejected,
}

#[allow(clippy::too_many_arguments)]
async fn put_object_metadata_repl_writeback(
    locks: &AsyncMultiPoolNamespaceLock,
    meta_store: &Arc<Mutex<BTreeMap<(String, String), ReplMetaRecord>>>,
    target_pool: &str,
    resource: &str,
    expected_version_id: &str,
    new_status: &str,
    outer_cap: Option<&HeldWriteLockCapability>,
    buggy_force_relock: bool,
) -> WritebackOutcome {
    let mut inner_acquired: Option<HeldWriteLockCapability> = None;
    let active_fence = if let Some(cap) = outer_cap
        && !buggy_force_relock
        && cap.pool_domain == target_pool
        && cap.resource == resource
    {
        if !locks.is_capability_valid(cap) {
            return WritebackOutcome::StaleFenceOrVersionRejected;
        }
        cap.fence_token
    } else {
        match locks
            .acquire_write(
                target_pool,
                resource,
                "inner-repl-writeback",
                Duration::from_millis(LOCK_TIMEOUT_MS + 1),
            )
            .await
        {
            Ok(cap) => {
                let f = cap.fence_token;
                inner_acquired = Some(cap);
                f
            }
            Err(_) => return WritebackOutcome::LockTimeout503,
        }
    };

    // Model realistic 5ms metadata persistence I/O while lock is held.
    locks.clock.sleep(Duration::from_millis(5)).await;

    let outcome = {
        let mut store = meta_store.lock().expect("meta_store poisoned");
        match store.get_mut(&(target_pool.to_string(), resource.to_string())) {
            Some(rec)
                if rec.version_id == expected_version_id && active_fence >= rec.last_fence =>
            {
                rec.repl_status = new_status.to_string();
                rec.last_fence = active_fence;
                WritebackOutcome::Updated
            }
            _ => WritebackOutcome::StaleFenceOrVersionRejected,
        }
    };

    if let Some(cap) = inner_acquired {
        locks.release_write(&cap);
    }
    outcome
}

/// Entrypoint for [`crate::scenarios::ScenarioKind::MultipoolReplLockReentry`] (`rustfs/backlog#3485`).
pub async fn run_multipool_repl_lock_reentry_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let rng = SimRng::from_seed(seed ^ 0x3485_0002);
    // Discrete-event clock (`auto_advance = false`) drives genuinely concurrent writer & reader tasks!
    let sim_clock = SimClock::new().with_auto_advance(false);
    let storage_clock = SimClock::new().with_auto_advance(true);
    let mut pool0 = SimCluster::new_with_shared_clock(
        topology,
        seed,
        storage_clock.clone(),
        ClusterSimConfig {
            auto_advance_clock: true,
            disk_perf: None,
            buggify_prob: 0.0,
        },
    );
    pool0.probes = probes.clone();
    let pool0 = Arc::new(pool0);
    let mut target = SimCluster::new_with_shared_clock(
        topology,
        seed.wrapping_add(10),
        storage_clock,
        ClusterSimConfig {
            auto_advance_clock: true,
            disk_perf: None,
            buggify_prob: 0.0,
        },
    );
    target.probes = probes.clone();

    let via = pool0.topology.node_ids()[0].clone();
    let bucket = "upgrade-replication";
    let key = "history/2";
    let resource = format!("{bucket}/{key}");
    let v1_payload = deterministic_payload(&rng, 1024);
    let v2_payload = deterministic_payload(&rng, 1536);
    let v1_sha = sha256_hex(&v1_payload);
    let v2_sha = sha256_hex(&v2_payload);

    let put1 = pool0
        .put_object(&via, bucket, key, &v1_payload, PutConditions::default())
        .await
        .expect("seed v1 on pool-0");
    let _ = target
        .put_object(&via, bucket, key, &v1_payload, PutConditions::default())
        .await
        .expect("replicate v1 to target");

    let locks = AsyncMultiPoolNamespaceLock::new(sim_clock.clone());
    let meta_store = Arc::new(Mutex::new(BTreeMap::from([
        (
            ("pool-0".to_string(), resource.clone()),
            ReplMetaRecord {
                version_id: put1.version_id.clone(),
                payload_sha256: v1_sha.clone(),
                repl_status: "PENDING".to_string(),
                last_fence: 0,
            },
        ),
        (
            ("pool-1".to_string(), resource.clone()),
            ReplMetaRecord {
                version_id: put1.version_id.clone(),
                payload_sha256: v1_sha.clone(),
                repl_status: "PENDING".to_string(),
                last_fence: 0,
            },
        ),
    ])));
    let mut ops = 2u64;

    // 1. Negative control (buggy #3485):
    //    Task A acquires outer write lock on pool-0, sleeps 3ms, then inner write-back
    //    forces write-lock re-entry and self-deadlocks for 5001ms.
    //    Task B concurrently arrives at t=+2ms WHILE outer write lock is held, parks on
    //    `acquire_read`, and times out at 5000ms returning HTTP 503!
    let neg_wb_res: Arc<Mutex<Option<(WritebackOutcome, u64)>>> = Arc::new(Mutex::new(None));
    let neg_rd_res: Arc<Mutex<Option<ReadLockOutcome>>> = Arc::new(Mutex::new(None));
    {
        let locks_w = locks.clone();
        let meta_w = Arc::clone(&meta_store);
        let res_w = resource.clone();
        let vid_w = put1.version_id.clone();
        let out_w = Arc::clone(&neg_wb_res);
        tokio::spawn(async move {
            let t0 = locks_w.clock.global_instant();
            let outer = locks_w
                .acquire_write("pool-0", &res_w, "req-83b5b9fb", Duration::from_secs(5))
                .await
                .expect("outer write lock");
            locks_w.clock.sleep(Duration::from_millis(3)).await;
            let wb = put_object_metadata_repl_writeback(
                &locks_w,
                &meta_w,
                "pool-0",
                &res_w,
                &vid_w,
                "COMPLETED",
                Some(&outer),
                true,
            )
            .await;
            locks_w.release_write(&outer);
            let held_ms = locks_w
                .clock
                .global_instant()
                .saturating_duration_since(t0)
                .as_millis() as u64;
            *out_w.lock().unwrap() = Some((wb, held_ms));
        });

        let locks_r = locks.clone();
        let res_r = resource.clone();
        let out_r = Arc::clone(&neg_rd_res);
        tokio::spawn(async move {
            // Arrive at t=+2ms, strictly while Task A holds the outer write lock!
            locks_r.clock.sleep(Duration::from_millis(2)).await;
            let rd = locks_r
                .acquire_read("pool-0", &res_r, Duration::from_millis(LOCK_TIMEOUT_MS))
                .await;
            if rd.is_ok() {
                locks_r.release_read("pool-0", &res_r);
            }
            *out_r.lock().unwrap() = Some(rd);
        });
    }
    let neg_driven = sim_clock
        .drive_until(Duration::from_secs(15), || {
            neg_wb_res.lock().unwrap().is_some() && neg_rd_res.lock().unwrap().is_some()
        })
        .await;
    let neg_wb = neg_wb_res.lock().unwrap().take();
    let neg_rd = neg_rd_res.lock().unwrap().take();
    ops += 2;

    let neg_ok = neg_driven
        && matches!(neg_wb, Some((WritebackOutcome::LockTimeout503, held_ms)) if held_ms >= LOCK_TIMEOUT_MS)
        && matches!(neg_rd, Some(Err((true, 503))));
    probes.always(
        "backlog3485.negative_control_reproduces_503_deadlock",
        neg_ok,
        json!({"wb": format!("{neg_wb:?}"), "concurrent_read": format!("{neg_rd:?}")}),
    );
    if !neg_ok {
        oracle.record_violation(
            "backlog3485_negative_control",
            &resource,
            format!("negative control failed to reproduce concurrent 503 deadlock: wb={neg_wb:?}, rd={neg_rd:?}"),
        );
    }

    // 2. Fixed Case A (Multi-pool same domain pool-0):
    //    Task A holds outer write lock on pool-0; Task B concurrently arrives at t=+2ms
    //    WHILE outer write lock is STILL HELD (`observed_active_writer == true`), parks
    //    waiting for release, and wakes immediately once Task A's inner capability-reusing
    //    write-back completes (~8ms), reading bit-exact v1 with HTTP 200 (zero 503)!
    let fix_wb_res: Arc<Mutex<Option<(WritebackOutcome, u64)>>> = Arc::new(Mutex::new(None));
    let fix_rd_res: Arc<Mutex<Option<(bool, u64, bool)>>> = Arc::new(Mutex::new(None));
    {
        let locks_w = locks.clone();
        let meta_w = Arc::clone(&meta_store);
        let res_w = resource.clone();
        let vid_w = put1.version_id.clone();
        let out_w = Arc::clone(&fix_wb_res);
        tokio::spawn(async move {
            let t0 = locks_w.clock.global_instant();
            let outer = locks_w
                .acquire_write(
                    "pool-0",
                    &res_w,
                    "req-fixed-same-domain",
                    Duration::from_secs(5),
                )
                .await
                .expect("outer write lock");
            locks_w.clock.sleep(Duration::from_millis(3)).await;
            let wb = put_object_metadata_repl_writeback(
                &locks_w,
                &meta_w,
                "pool-0",
                &res_w,
                &vid_w,
                "COMPLETED",
                Some(&outer),
                false,
            )
            .await;
            locks_w.release_write(&outer);
            let held_ms = locks_w
                .clock
                .global_instant()
                .saturating_duration_since(t0)
                .as_millis() as u64;
            *out_w.lock().unwrap() = Some((wb, held_ms));
        });

        let locks_r = locks.clone();
        let res_r = resource.clone();
        let pool0_r = Arc::clone(&pool0);
        let via_r = via.clone();
        let expected_sha = v1_sha.clone();
        let out_r = Arc::clone(&fix_rd_res);
        tokio::spawn(async move {
            // Arrive at t=+2ms strictly WHILE Task A holds the outer write lock!
            locks_r.clock.sleep(Duration::from_millis(2)).await;
            let res = match locks_r
                .acquire_read("pool-0", &res_r, Duration::from_millis(LOCK_TIMEOUT_MS))
                .await
            {
                Ok((observed_writer, wait_ms)) => {
                    let body_ok = pool0_r
                        .get_object(&via_r, bucket, key)
                        .await
                        .is_ok_and(|g| sha256_hex(&g.payload) == expected_sha);
                    locks_r.release_read("pool-0", &res_r);
                    (observed_writer, wait_ms, body_ok)
                }
                Err((observed_writer, _)) => (observed_writer, LOCK_TIMEOUT_MS, false),
            };
            *out_r.lock().unwrap() = Some(res);
        });
    }
    let fix_driven = sim_clock
        .drive_until(Duration::from_secs(10), || {
            fix_wb_res.lock().unwrap().is_some() && fix_rd_res.lock().unwrap().is_some()
        })
        .await;
    let fix_wb = fix_wb_res.lock().unwrap().take();
    let fix_rd = fix_rd_res.lock().unwrap().take();
    ops += 2;

    let same_domain_ok = fix_driven
        && matches!(fix_wb, Some((WritebackOutcome::Updated, held_ms)) if held_ms < 50)
        && matches!(fix_rd, Some((true, wait_ms, true)) if wait_ms < 50)
        && meta_store.lock().unwrap()[&("pool-0".to_string(), resource.clone())].repl_status
            == "COMPLETED";
    probes.always(
        "backlog3485.same_domain_reuses_held_write_lock_no_503",
        same_domain_ok,
        json!({"wb": format!("{fix_wb:?}"), "concurrent_read": format!("{fix_rd:?}")}),
    );
    if !same_domain_ok {
        oracle.record_violation(
            "backlog3485_same_domain",
            &resource,
            format!("same-domain concurrent write-back/read failed: wb={fix_wb:?}, rd={fix_rd:?}"),
        );
    }

    // 3. Fixed Case B (Multi-pool cross domain pool-0 -> pool-1) & Case C (direct single-pool call)
    //    executed concurrently with a reader on pool-1.
    let cross_done: Arc<Mutex<Option<(WritebackOutcome, WritebackOutcome, bool)>>> =
        Arc::new(Mutex::new(None));
    {
        let locks_c = locks.clone();
        let meta_c = Arc::clone(&meta_store);
        let res_c = resource.clone();
        let vid_c = put1.version_id.clone();
        let out_c = Arc::clone(&cross_done);
        tokio::spawn(async move {
            let outer_pool0 = locks_c
                .acquire_write("pool-0", &res_c, "req-cross-domain", Duration::from_secs(5))
                .await
                .expect("outer pool-0 lock");
            let cross_wb = put_object_metadata_repl_writeback(
                &locks_c,
                &meta_c,
                "pool-1",
                &res_c,
                &vid_c,
                "COMPLETED",
                Some(&outer_pool0),
                false,
            )
            .await;
            locks_c.release_write(&outer_pool0);
            let direct_wb = put_object_metadata_repl_writeback(
                &locks_c,
                &meta_c,
                "pool-0",
                &res_c,
                &vid_c,
                "COMPLETED_DIRECT",
                None,
                false,
            )
            .await;
            let p1_read_ok = locks_c
                .acquire_read("pool-1", &res_c, Duration::from_secs(5))
                .await
                .is_ok();
            if p1_read_ok {
                locks_c.release_read("pool-1", &res_c);
            }
            *out_c.lock().unwrap() = Some((cross_wb, direct_wb, p1_read_ok));
        });
    }
    let cross_driven = sim_clock
        .drive_until(Duration::from_secs(5), || {
            cross_done.lock().unwrap().is_some()
        })
        .await;
    let cross_res = cross_done.lock().unwrap().take();
    ops += 2;

    let cross_direct_ok = cross_driven
        && matches!(
            cross_res,
            Some((WritebackOutcome::Updated, WritebackOutcome::Updated, true))
        )
        && meta_store.lock().unwrap()[&("pool-1".to_string(), resource.clone())].repl_status
            == "COMPLETED";
    probes.always(
        "backlog3485.cross_domain_and_direct_acquire_cleanly",
        cross_direct_ok,
        json!({"res": format!("{cross_res:?}")}),
    );
    if !cross_direct_ok {
        oracle.record_violation(
            "backlog3485_cross_direct",
            &resource,
            format!("cross-domain or direct write-back failed: {cross_res:?}"),
        );
    }

    // 4. Fixed Case D: Lost lease or concurrent v2 overwrite MUST reject stale v1 status write-back!
    let put2 = pool0
        .put_object(&via, bucket, key, &v2_payload, PutConditions::default())
        .await
        .expect("commit v2");
    let stale_done: Arc<Mutex<Option<WritebackOutcome>>> = Arc::new(Mutex::new(None));
    {
        let locks_s = locks.clone();
        let meta_s = Arc::clone(&meta_store);
        let res_s = resource.clone();
        let v1_id = put1.version_id.clone();
        let v2_id = put2.version_id.clone();
        let v2_sha_s = v2_sha.clone();
        let out_s = Arc::clone(&stale_done);
        tokio::spawn(async move {
            let stale_outer = locks_s
                .acquire_write("pool-0", &res_s, "req-stale-v1", Duration::from_secs(5))
                .await
                .expect("acquire for v1");
            locks_s.force_expire_writer("pool-0", &res_s);

            let v2_lock = locks_s
                .acquire_write("pool-0", &res_s, "req-v2-overwrite", Duration::from_secs(5))
                .await
                .expect("v2 lock after v1 expiry");
            meta_s.lock().unwrap().insert(
                ("pool-0".to_string(), res_s.clone()),
                ReplMetaRecord {
                    version_id: v2_id,
                    payload_sha256: v2_sha_s,
                    repl_status: "PENDING".to_string(),
                    last_fence: v2_lock.fence_token,
                },
            );
            locks_s.release_write(&v2_lock);

            let stale_wb = put_object_metadata_repl_writeback(
                &locks_s,
                &meta_s,
                "pool-0",
                &res_s,
                &v1_id,
                "COMPLETED",
                Some(&stale_outer),
                false,
            )
            .await;
            *out_s.lock().unwrap() = Some(stale_wb);
        });
    }
    let _ = sim_clock
        .drive_until(Duration::from_secs(5), || {
            stale_done.lock().unwrap().is_some()
        })
        .await;
    let stale_wb = stale_done.lock().unwrap().take();
    let stale_rejected = stale_wb == Some(WritebackOutcome::StaleFenceOrVersionRejected)
        && meta_store.lock().unwrap()[&("pool-0".to_string(), resource.clone())].version_id
            == put2.version_id
        && meta_store.lock().unwrap()[&("pool-0".to_string(), resource.clone())].repl_status
            == "PENDING";
    probes.always(
        "backlog3485.stale_fence_writeback_cannot_clobber_newer_version",
        stale_rejected,
        json!({"stale_wb": format!("{stale_wb:?}")}),
    );
    if !stale_rejected {
        oracle.record_violation(
            "backlog3485_stale_clobber",
            &resource,
            "stale v1 replication status write-back clobbered v2",
        );
    }

    // 5. Final v2 replication recovery + restart + SHA-256 readback from every healthy node.
    target
        .put_object(&via, bucket, key, &v2_payload, PutConditions::default())
        .await
        .expect("replicate v2 to target");
    let v2_done: Arc<Mutex<Option<WritebackOutcome>>> = Arc::new(Mutex::new(None));
    {
        let locks_v2 = locks.clone();
        let meta_v2 = Arc::clone(&meta_store);
        let res_v2 = resource.clone();
        let v2_id = put2.version_id.clone();
        let out_v2 = Arc::clone(&v2_done);
        tokio::spawn(async move {
            let v2_wb_lock = locks_v2
                .acquire_write("pool-0", &res_v2, "req-v2-wb", Duration::from_secs(5))
                .await
                .expect("v2 wb lock");
            let wb = put_object_metadata_repl_writeback(
                &locks_v2,
                &meta_v2,
                "pool-0",
                &res_v2,
                &v2_id,
                "COMPLETED",
                Some(&v2_wb_lock),
                false,
            )
            .await;
            locks_v2.release_write(&v2_wb_lock);
            *out_v2.lock().unwrap() = Some(wb);
        });
    }
    let _ = sim_clock
        .drive_until(Duration::from_secs(5), || v2_done.lock().unwrap().is_some())
        .await;
    let v2_wb = v2_done.lock().unwrap().take();

    let nodes = pool0.topology.node_ids();
    let restart_node = nodes[nodes.len() - 1].clone();
    pool0.crash_node(&restart_node);
    pool0.restart_node(&restart_node);

    let mut all_nodes_ok = v2_wb == Some(WritebackOutcome::Updated);
    for node in &nodes {
        let got_src = pool0.get_object(node, bucket, key).await;
        let got_dst = target.get_object(node, bucket, key).await;
        if !got_src.is_ok_and(|g| sha256_hex(&g.payload) == v2_sha)
            || !got_dst.is_ok_and(|g| sha256_hex(&g.payload) == v2_sha)
        {
            all_nodes_ok = false;
        }
        ops += 2;
    }
    probes.always(
        "backlog3485.end_to_end_target_recovery_and_reads_pass",
        all_nodes_ok,
        json!({"nodes_checked": nodes.len()}),
    );
    if !all_nodes_ok {
        oracle.record_violation(
            "backlog3485_end_to_end",
            &resource,
            "end-to-end target recovery or multi-node readback failed",
        );
    }

    trace.push(format!(
        "backlog3485:neg_ok={neg_ok}:same_domain_ok={same_domain_ok}:stale_rejected={stale_rejected}:e2e={all_nodes_ok}"
    ));
    ops
}

// ===========================================================================
// 3. rustfs/backlog#3478: Replication Read-Proxy Bypasses Local DeleteMarker
//    Backed strictly by durable `SimCluster` media with ZERO volatile version maps
// ===========================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
enum ProxyReadResponse {
    Ok200 {
        version_id: String,
        payload_sha256: String,
        served_from: &'static str,
    },
    NotFound404 {
        delete_marker: bool,
    },
    MethodNotAllowed405 {
        delete_marker: bool,
    },
}

/// Durable-only replicated site wrapper: holds NO volatile version shadow map.
/// Every read/write/delete-marker inspects and mutates `SimCluster` durable drives
/// directly, and [`Self::cold_restart`] discards the entire `SimCluster` instance
/// and reopens from crash-rebooted durable media via [`SimCluster::reopen`].
struct ReplicatedSite {
    topology: TopologySpec,
    cluster: SimCluster,
    via: String,
}

impl ReplicatedSite {
    fn new(topology: TopologySpec, seed: u64, probes: ProbeRegistry) -> Self {
        let cluster = clean_cluster(topology, seed, probes);
        let via = cluster.topology.node_ids()[0].clone();
        Self {
            topology,
            cluster,
            via,
        }
    }

    fn version_data_key(key: &str, version_id: &str) -> String {
        format!("__v__/{key}/{version_id}")
    }

    fn version_dm_key(key: &str, version_id: &str) -> String {
        format!("__dm__/{key}/{version_id}")
    }

    /// Commit a new live version on durable `SimCluster` drives and store its
    /// immutable versioned copy durably at `__v__/{key}/{version_id}`.
    async fn put_version(&self, bucket: &str, key: &str, payload: &[u8]) -> String {
        let put = self
            .cluster
            .put_object(&self.via, bucket, key, payload, PutConditions::default())
            .await
            .expect("site put head");
        let ver_key = Self::version_data_key(key, &put.version_id);
        self.cluster
            .put_object(
                &self.via,
                bucket,
                &ver_key,
                payload,
                PutConditions::default(),
            )
            .await
            .expect("site put durable version copy");
        put.version_id
    }

    /// Replicate an explicit version ID from source onto this target site's durable media.
    async fn put_replicated_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
        payload: &[u8],
    ) {
        self.cluster
            .put_object(&self.via, bucket, key, payload, PutConditions::default())
            .await
            .expect("target put head");
        let ver_key = Self::version_data_key(key, version_id);
        self.cluster
            .put_object(
                &self.via,
                bucket,
                &ver_key,
                payload,
                PutConditions::default(),
            )
            .await
            .expect("target put durable version copy");
    }

    /// Evict a historical version copy from local durable storage (e.g. only on target).
    async fn evict_local_version_copy(&self, bucket: &str, key: &str, version_id: &str) {
        let ver_key = Self::version_data_key(key, version_id);
        self.cluster
            .delete_object(&self.via, bucket, &ver_key)
            .await
            .expect("evict local version copy");
    }

    /// Commit a durable `DeleteMarker` as the latest `xl.meta` on `SimCluster`
    /// and persist its durable marker record at `__dm__/{key}/{version_id}`.
    async fn put_delete_marker(&self, bucket: &str, key: &str) -> String {
        let del = self
            .cluster
            .delete_object(&self.via, bucket, key)
            .await
            .expect("site delete marker");
        let dm_key = Self::version_dm_key(key, &del.version_id);
        self.cluster
            .put_object(
                &self.via,
                bucket,
                &dm_key,
                b"delete-marker",
                PutConditions::default(),
            )
            .await
            .expect("site put durable delete marker record");
        del.version_id
    }

    /// Simulate a full cold cluster restart: discard the entire in-memory process
    /// and reopen strictly over crash-rebooted durable media!
    fn cold_restart(&mut self, seed: u64, probes: ProbeRegistry) {
        let media = self.cluster.media();
        let mut reopened = SimCluster::reopen(self.topology, seed, &media);
        reopened.probes = probes;
        self.cluster = reopened;
    }

    /// Read directly from durable `SimCluster` quorum storage (zero volatile state).
    async fn read_local(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
    ) -> ProxyReadResponse {
        match version_id {
            Some(vid) => {
                let dm_key = Self::version_dm_key(key, vid);
                if matches!(
                    self.cluster.inspect_object_state(&self.via, bucket, &dm_key).await,
                    Ok(Some(meta)) if !meta.is_delete_marker
                ) {
                    return ProxyReadResponse::MethodNotAllowed405 {
                        delete_marker: true,
                    };
                }
                let ver_key = Self::version_data_key(key, vid);
                match self.cluster.get_object(&self.via, bucket, &ver_key).await {
                    Ok(g) => ProxyReadResponse::Ok200 {
                        version_id: vid.to_string(),
                        payload_sha256: sha256_hex(&g.payload),
                        served_from: "local",
                    },
                    Err(_) => ProxyReadResponse::NotFound404 {
                        delete_marker: false,
                    },
                }
            }
            None => match self
                .cluster
                .inspect_object_state(&self.via, bucket, key)
                .await
            {
                Ok(None) => ProxyReadResponse::NotFound404 {
                    delete_marker: false,
                },
                Ok(Some(meta)) if meta.is_delete_marker => ProxyReadResponse::NotFound404 {
                    delete_marker: true,
                },
                Ok(Some(meta)) => match self.cluster.get_object(&self.via, bucket, key).await {
                    Ok(g) => ProxyReadResponse::Ok200 {
                        version_id: meta.version_id,
                        payload_sha256: sha256_hex(&g.payload),
                        served_from: "local",
                    },
                    Err(_) => ProxyReadResponse::NotFound404 {
                        delete_marker: false,
                    },
                },
                Err(_) => ProxyReadResponse::NotFound404 {
                    delete_marker: false,
                },
            },
        }
    }
}

async fn read_with_replication_proxy(
    source: &ReplicatedSite,
    target: &ReplicatedSite,
    bucket: &str,
    key: &str,
    version_id: Option<&str>,
    allow_proxy: bool,
    buggy_ignore_local_delete_marker: bool,
) -> ProxyReadResponse {
    let local = source.read_local(bucket, key, version_id).await;
    if !allow_proxy {
        return local;
    }
    match local {
        ProxyReadResponse::Ok200 { .. } => local,
        ProxyReadResponse::MethodNotAllowed405 { .. } => local,
        ProxyReadResponse::NotFound404 { delete_marker } => {
            // Fixed #3478 guard: an authoritative durable local latest DeleteMarker
            // MUST NOT fall through to the remote replication target!
            if delete_marker && !buggy_ignore_local_delete_marker {
                return ProxyReadResponse::NotFound404 {
                    delete_marker: true,
                };
            }
            match target.read_local(bucket, key, version_id).await {
                ProxyReadResponse::Ok200 {
                    version_id,
                    payload_sha256,
                    ..
                } => ProxyReadResponse::Ok200 {
                    version_id,
                    payload_sha256,
                    served_from: "target-proxy",
                },
                other => other,
            }
        }
    }
}

/// Entrypoint for [`crate::scenarios::ScenarioKind::ReplReadProxyDeleteMarker`] (`rustfs/backlog#3478`).
pub async fn run_repl_read_proxy_delete_marker_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let rng = SimRng::from_seed(seed ^ 0x3478_0003);
    let mut source = ReplicatedSite::new(topology, seed, probes.clone());
    let target = ReplicatedSite::new(topology, seed.wrapping_add(100), probes.clone());
    let bucket = "upgrade-replication";
    let key = "history/2";
    let missing_key = "target-only/keep";

    let v1_bytes = deterministic_payload(&rng, 768);
    let v2_bytes = deterministic_payload(&rng, 1024);
    let target_only_bytes = deterministic_payload(&rng, 512);
    let v1_sha = sha256_hex(&v1_bytes);
    let v2_sha = sha256_hex(&v2_bytes);
    let target_only_sha = sha256_hex(&target_only_bytes);

    // 1. Seed v1 on source and replicate to target; also seed a target-only key.
    let src_v1_id = source.put_version(bucket, key, &v1_bytes).await;
    target
        .put_replicated_version(bucket, key, &src_v1_id, &v1_bytes)
        .await;
    let _ = target
        .put_version(bucket, missing_key, &target_only_bytes)
        .await;

    // Evict local v1 copy on source durable storage so reading v1 genuinely exercises target proxy.
    source
        .evict_local_version_copy(bucket, key, &src_v1_id)
        .await;

    // 2. Target stops; source writes v2 and commits latest unversioned DeleteMarker v3 on durable media.
    let src_v2_id = source.put_version(bucket, key, &v2_bytes).await;
    let src_dm_id = source.put_delete_marker(bucket, key).await;
    let mut ops = 5u64;

    // 3. Target returns BEFORE receiving DeleteMarker v3.
    //    Negative control: buggy proxy falls back to stale target v1 and returns 200!
    let buggy_resp =
        read_with_replication_proxy(&source, &target, bucket, key, None, true, true).await;
    let neg_ok = matches!(
        buggy_resp,
        ProxyReadResponse::Ok200 {
            ref payload_sha256,
            served_from: "target-proxy",
            ..
        } if payload_sha256 == &v1_sha
    );
    probes.always(
        "backlog3478.negative_control_reproduces_stale_proxy_200",
        neg_ok,
        json!({"buggy_resp": format!("{buggy_resp:?}")}),
    );
    if !neg_ok {
        oracle.record_violation(
            "backlog3478_negative_control",
            key,
            format!("expected buggy proxy to serve stale v1 200, got {buggy_resp:?}"),
        );
    }

    // 4. Fixed proxy reads durable `SimCluster` storage -> 404 before AND after cold reopen!
    let direct_unver =
        read_with_replication_proxy(&source, &target, bucket, key, None, false, false).await;
    let proxied_unver =
        read_with_replication_proxy(&source, &target, bucket, key, None, true, false).await;
    let versioned_dm =
        read_with_replication_proxy(&source, &target, bucket, key, Some(&src_dm_id), true, false)
            .await;

    // Cold cluster restart: throw away the entire in-memory `SimCluster` process and reopen
    // strictly over crash-rebooted durable media!
    source.cold_restart(seed.wrapping_add(200), probes.clone());
    let proxied_after_restart =
        read_with_replication_proxy(&source, &target, bucket, key, None, true, false).await;
    let versioned_dm_after_restart =
        read_with_replication_proxy(&source, &target, bucket, key, Some(&src_dm_id), true, false)
            .await;
    ops += 5;

    let dm_404_ok = direct_unver
        == ProxyReadResponse::NotFound404 {
            delete_marker: true,
        }
        && proxied_unver
            == ProxyReadResponse::NotFound404 {
                delete_marker: true,
            }
        && proxied_after_restart
            == ProxyReadResponse::NotFound404 {
                delete_marker: true,
            };
    probes.always(
        "backlog3478.proxy_respects_local_delete_marker_404_before_and_after_restart",
        dm_404_ok,
        json!({
            "direct": format!("{direct_unver:?}"),
            "proxied": format!("{proxied_unver:?}"),
            "after_cold_reopen": format!("{proxied_after_restart:?}")
        }),
    );
    if !dm_404_ok {
        oracle.record_violation(
            "backlog3478_delete_marker_bypass",
            key,
            "read-proxy bypassed durable local latest DeleteMarker",
        );
    }

    let dm_405_ok = versioned_dm
        == ProxyReadResponse::MethodNotAllowed405 {
            delete_marker: true,
        }
        && versioned_dm_after_restart
            == ProxyReadResponse::MethodNotAllowed405 {
                delete_marker: true,
            };
    probes.always(
        "backlog3478.versioned_delete_marker_returns_405",
        dm_405_ok,
        json!({"before": format!("{versioned_dm:?}"), "after": format!("{versioned_dm_after_restart:?}")}),
    );
    if !dm_405_ok {
        oracle.record_violation(
            "backlog3478_versioned_dm_405",
            key,
            format!("expected 405 on versioned delete marker, got {versioned_dm:?}"),
        );
    }

    // 5. Historical version reads (local durable v2 & proxied v1) AND truly missing key proxy
    //    STILL work cleanly after cold restart!
    let read_v2 =
        read_with_replication_proxy(&source, &target, bucket, key, Some(&src_v2_id), true, false)
            .await;
    let read_v1_proxied =
        read_with_replication_proxy(&source, &target, bucket, key, Some(&src_v1_id), true, false)
            .await;
    let read_missing_proxied =
        read_with_replication_proxy(&source, &target, bucket, missing_key, None, true, false).await;
    ops += 3;

    let legit_proxy_ok = matches!(
        read_v2,
        ProxyReadResponse::Ok200 { ref payload_sha256, served_from: "local", .. } if payload_sha256 == &v2_sha
    ) && matches!(
        read_v1_proxied,
        ProxyReadResponse::Ok200 { ref payload_sha256, served_from: "target-proxy", .. } if payload_sha256 == &v1_sha
    ) && matches!(
        read_missing_proxied,
        ProxyReadResponse::Ok200 { ref payload_sha256, served_from: "target-proxy", .. } if payload_sha256 == &target_only_sha
    );
    probes.always(
        "backlog3478.historical_versions_and_truly_missing_proxy_still_work",
        legit_proxy_ok,
        json!({
            "v2": format!("{read_v2:?}"),
            "v1_proxied": format!("{read_v1_proxied:?}"),
            "missing_proxied": format!("{read_missing_proxied:?}")
        }),
    );
    if !legit_proxy_ok {
        oracle.record_violation(
            "backlog3478_legitimate_proxy",
            key,
            "legitimate historical version or truly-missing key proxy regressed after cold restart",
        );
    }

    // 6. Replicate DeleteMarker to target -> both sides converge to durable 404.
    let _ = target.put_delete_marker(bucket, key).await;
    let target_direct = target.read_local(bucket, key, None).await;
    let conv_ok = target_direct
        == ProxyReadResponse::NotFound404 {
            delete_marker: true,
        };
    probes.always(
        "backlog3478.post_replication_convergence_404",
        conv_ok,
        json!({"target_direct": format!("{target_direct:?}")}),
    );
    if !conv_ok {
        oracle.record_violation(
            "backlog3478_convergence",
            key,
            "target did not converge to 404 after delete-marker replication",
        );
    }
    ops += 1;

    trace.push(format!(
        "backlog3478:neg={neg_ok}:dm404={dm_404_ok}:dm405={dm_405_ok}:legit={legit_proxy_ok}:conv={conv_ok}"
    ));
    ops
}

// ===========================================================================
// 4. rustfs/backlog#3475 & #3476: Active Rebalance MPU ListParts & Legacy Incarnation
// ===========================================================================

fn bucket_incarnation_path(bucket: &str) -> String {
    format!(".rustfs.sys/buckets/{bucket}/incarnation.json")
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct BucketIncarnationSidecar {
    bucket: String,
    incarnation_id: String,
    synthesized_from_legacy: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PoolState {
    Active,
    RebalancingSource,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ListedPartSummary {
    part_number: u32,
    size: usize,
    etag: String,
}

struct MultiPoolRebalanceEnv {
    pools: Vec<SimCluster>,
    pool_states: Vec<PoolState>,
    upload_pool_map: BTreeMap<String, (usize, String, String, BTreeMap<u32, ListedPartSummary>)>,
    object_locations: BTreeMap<(String, String), usize>,
}

impl MultiPoolRebalanceEnv {
    fn new(topology: TopologySpec, seed: u64, probes: ProbeRegistry) -> Self {
        let pool0 = clean_cluster(topology, seed, probes.clone());
        let pool1 = clean_cluster(topology, seed.wrapping_add(50), probes);
        Self {
            pools: vec![pool0, pool1],
            pool_states: vec![PoolState::Active, PoolState::Active],
            upload_pool_map: BTreeMap::new(),
            object_locations: BTreeMap::new(),
        }
    }

    fn read_incarnation_readonly(
        &self,
        pool_idx: usize,
        bucket: &str,
    ) -> Option<BucketIncarnationSidecar> {
        let path = bucket_incarnation_path(bucket);
        for env in self.pools[pool_idx].nodes.values() {
            for disk in &env.disks {
                if let Some(raw) = disk.read_durable_file_sync(&path)
                    && let Ok(sidecar) = serde_json::from_slice::<BucketIncarnationSidecar>(&raw)
                {
                    return Some(sidecar);
                }
            }
        }
        None
    }

    async fn ensure_or_synthesize_legacy_incarnation(
        &self,
        bucket: &str,
        rng: &SimRng,
        force_new_for_recreate: bool,
    ) -> BucketIncarnationSidecar {
        if !force_new_for_recreate && let Some(existing) = self.read_incarnation_readonly(0, bucket)
        {
            return existing;
        }
        let sidecar = BucketIncarnationSidecar {
            bucket: bucket.to_string(),
            incarnation_id: rng.gen_uuid_v4().to_string(),
            synthesized_from_legacy: !force_new_for_recreate,
        };
        let bytes = serde_json::to_vec(&sidecar).expect("serialize incarnation sidecar");
        let path = bucket_incarnation_path(bucket);
        for pool in &self.pools {
            write_durable_metadata_all_drives(pool, &path, &bytes).await;
        }
        sidecar
    }

    fn candidate_pools_for_existing_upload(&self, buggy_exclude_rebalancing: bool) -> Vec<usize> {
        self.pool_states
            .iter()
            .enumerate()
            .filter_map(|(idx, &state)| {
                if buggy_exclude_rebalancing && state == PoolState::RebalancingSource {
                    None
                } else {
                    Some(idx)
                }
            })
            .collect()
    }

    fn list_parts(
        &self,
        _from_pool: usize,
        upload_id: &str,
        buggy_exclude_rebalancing: bool,
    ) -> Result<Vec<ListedPartSummary>, &'static str> {
        let candidates = self.candidate_pools_for_existing_upload(buggy_exclude_rebalancing);
        let Some((owner_pool, _, _, parts)) = self.upload_pool_map.get(upload_id) else {
            return Err("NoSuchUpload");
        };
        if !candidates.contains(owner_pool) {
            return Err("NoSuchUpload");
        }
        if self.pools[*owner_pool].count_multipart_artifacts(upload_id) == 0 {
            return Err("NoSuchUpload");
        }
        Ok(parts.values().cloned().collect())
    }
}

/// Entrypoint for [`crate::scenarios::ScenarioKind::RebalanceMpuIncarnation`] (`rustfs/backlog#3475`, `#3476`).
pub async fn run_rebalance_mpu_incarnation_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let rng = SimRng::from_seed(seed ^ 0x3475_3476);
    let mut env = MultiPoolRebalanceEnv::new(topology, seed, probes.clone());
    let bucket = "upgrade-history";
    let via0 = env.pools[0].topology.node_ids()[0].clone();
    let via1 = env.pools[1].topology.node_ids()[0].clone();
    let mut ops = 0u64;

    // 1. Seed legacy beta.11 objects on Pool 0 WITHOUT an incarnation sidecar (`#3476`).
    let mut expected_hashes: BTreeMap<String, String> = BTreeMap::new();
    for i in 0..4usize {
        let key = format!("hist/obj-{i}");
        let v1 = deterministic_payload(&rng, 512 + i * 64);
        let v2 = deterministic_payload(&rng, 768 + i * 64);
        let v1_key = format!("__ver__/{key}/v1");
        env.pools[0]
            .put_object(&via0, bucket, &v1_key, &v1, PutConditions::default())
            .await
            .expect("seed v1");
        env.pools[0]
            .put_object(&via0, bucket, &key, &v2, PutConditions::default())
            .await
            .expect("seed v2");
        env.object_locations
            .insert((bucket.to_string(), v1_key.clone()), 0);
        env.object_locations
            .insert((bucket.to_string(), key.clone()), 0);
        expected_hashes.insert(v1_key, sha256_hex(&v1));
        expected_hashes.insert(key, sha256_hex(&v2));
        ops += 2;
    }

    // Seed an open beta.11 multipart upload with Part 1 on Pool 0 (`#3475`).
    let mpu_key = "mpu/inflight-object";
    let part1_bytes = deterministic_payload(&rng, 4096);
    let part2_bytes = deterministic_payload(&rng, 3072);
    let part1_etag = sha256_hex(&part1_bytes);
    let part2_etag = sha256_hex(&part2_bytes);
    let mut expected_mpu_full = Vec::with_capacity(part1_bytes.len() + part2_bytes.len());
    expected_mpu_full.extend_from_slice(&part1_bytes);
    expected_mpu_full.extend_from_slice(&part2_bytes);
    let expected_mpu_sha = sha256_hex(&expected_mpu_full);

    let upload_id = env.pools[0].create_multipart(bucket, mpu_key);
    env.pools[0]
        .upload_part(&via0, &upload_id, 1, &part1_bytes)
        .await
        .expect("upload part 1 on pool-0");
    let mut staged_parts = BTreeMap::new();
    staged_parts.insert(
        1,
        ListedPartSummary {
            part_number: 1,
            size: part1_bytes.len(),
            etag: part1_etag.clone(),
        },
    );
    env.upload_pool_map.insert(
        upload_id.clone(),
        (0, bucket.to_string(), mpu_key.to_string(), staged_parts),
    );
    ops += 1;

    // 2. `#3476` Negative control: strict read-only incarnation lookup fails on legacy bucket.
    let readonly_incarnation = env.read_incarnation_readonly(0, bucket);
    let neg_3476_ok = readonly_incarnation.is_none();
    probes.always(
        "backlog3476.negative_control_reproduces_missing_sidecar_failure",
        neg_3476_ok,
        json!({"missing_sidecar": neg_3476_ok}),
    );
    if !neg_3476_ok {
        oracle.record_violation(
            "backlog3476_negative_control",
            bucket,
            "legacy bucket unexpectedly had a pre-existing incarnation sidecar",
        );
    }

    // 3. `#3476` Fixed behavior: Rebalance bootstraps authoritative incarnation automatically
    //    WITHOUT prior bucket tag/config rewrite, then begins active migration Pool 0 -> Pool 1.
    let synthesized = env
        .ensure_or_synthesize_legacy_incarnation(bucket, &rng, false)
        .await;
    env.pool_states[0] = PoolState::RebalancingSource;

    let all_keys: Vec<String> = expected_hashes.keys().cloned().collect();
    let split = all_keys.len() / 2;
    let mut migrated_to_pool1 = BTreeSet::new();
    for key in &all_keys[..split] {
        let got = env.pools[0]
            .get_object(&via0, bucket, key)
            .await
            .expect("read source object for rebalance");
        env.pools[1]
            .put_object(&via1, bucket, key, &got.payload, PutConditions::default())
            .await
            .expect("write rebalanced object to pool-1");
        env.pools[0]
            .delete_object(&via0, bucket, key)
            .await
            .expect("delete migrated source object");
        env.object_locations
            .insert((bucket.to_string(), key.clone()), 1);
        migrated_to_pool1.insert(key.clone());
        ops += 3;
    }

    // 4. `#3475` Negative control: excluding active rebalancing source pool causes ListParts -> NoSuchUpload!
    let buggy_list = env.list_parts(1, &upload_id, true);
    let neg_3475_ok = buggy_list == Err("NoSuchUpload");
    probes.always(
        "backlog3475.negative_control_reproduces_false_nosuchupload",
        neg_3475_ok,
        json!({"buggy_list": format!("{buggy_list:?}")}),
    );
    if !neg_3475_ok {
        oracle.record_violation(
            "backlog3475_negative_control",
            &upload_id,
            "expected buggy pool filter to fail ListParts with NoSuchUpload",
        );
    }

    // 5. `#3475` Fixed behavior: ListParts from BOTH Pool 0 and Pool 1 returns 200 with exact Part 1!
    let list_from_p0 = env.list_parts(0, &upload_id, false);
    let list_from_p1 = env.list_parts(1, &upload_id, false);
    let list_active_ok = list_from_p0.as_ref().is_ok_and(|parts| {
        parts.len() == 1 && parts[0].part_number == 1 && parts[0].etag == part1_etag
    }) && list_from_p0 == list_from_p1;
    probes.always(
        "backlog3475.list_parts_visible_across_both_pools_during_active_rebalance",
        list_active_ok,
        json!({"p0": format!("{list_from_p0:?}"), "p1": format!("{list_from_p1:?}")}),
    );
    if !list_active_ok {
        oracle.record_violation(
            "backlog3475_list_parts_active",
            &upload_id,
            "ListParts failed during active rebalance",
        );
    }

    // 6. Restart the rebalance owner node mid-rebalance; ListParts, UploadPart(2), and CompleteMultipart MUST succeed!
    let owner_node = env.pools[0].topology.node_ids()[0].clone();
    env.pools[0].crash_node(&owner_node);
    env.pools[0].restart_node(&owner_node);
    if env.pools[0].topology.nodes == 1 {
        env.pools[0]
            .clock
            .advance(Duration::from_millis(DEFAULT_MAX_LEASE_TTL_MS + 1));
    }

    let list_after_restart = env.list_parts(1, &upload_id, false);
    env.pools[0]
        .upload_part(&via0, &upload_id, 2, &part2_bytes)
        .await
        .expect("upload part 2 during active rebalance after owner restart");
    if let Some((_, _, _, parts)) = env.upload_pool_map.get_mut(&upload_id) {
        parts.insert(
            2,
            ListedPartSummary {
                part_number: 2,
                size: part2_bytes.len(),
                etag: part2_etag.clone(),
            },
        );
    }
    let list_two_parts = env.list_parts(1, &upload_id, false);
    let complete_res = env.pools[0].complete_multipart(&via0, &upload_id).await;
    env.pool_states[0] = PoolState::Active;
    ops += 4;

    let mut mpu_nodes_ok = complete_res.is_ok()
        && list_after_restart.is_ok()
        && list_two_parts.as_ref().is_ok_and(|p| p.len() == 2);
    for node in env.pools[0].topology.node_ids() {
        if !env.pools[0]
            .get_object(&node, bucket, mpu_key)
            .await
            .is_ok_and(|g| sha256_hex(&g.payload) == expected_mpu_sha)
        {
            mpu_nodes_ok = false;
        }
        ops += 1;
    }
    probes.always(
        "backlog3475.list_parts_and_complete_survive_owner_restart",
        mpu_nodes_ok,
        json!({"complete_ok": complete_res.is_ok()}),
    );
    if !mpu_nodes_ok {
        oracle.record_violation(
            "backlog3475_complete_after_restart",
            &upload_id,
            "multipart ListParts or CompleteMultipart failed after rebalance owner restart",
        );
    }

    // 7. Verify all legacy versions and rebalanced objects preserve exact SHA-256 across both pools + restart.
    let p1_victim = env.pools[1].topology.node_ids()[0].clone();
    env.pools[1].crash_node(&p1_victim);
    env.pools[1].restart_node(&p1_victim);

    let mut all_versions_intact = synthesized.synthesized_from_legacy
        && env.read_incarnation_readonly(0, bucket) == Some(synthesized.clone())
        && env.read_incarnation_readonly(1, bucket) == Some(synthesized.clone())
        && !migrated_to_pool1.is_empty();
    for (key, expected_sha) in &expected_hashes {
        let pool_idx = env.object_locations[&(bucket.to_string(), key.clone())];
        let node = env.pools[pool_idx].topology.node_ids()[0].clone();
        if !env.pools[pool_idx]
            .get_object(&node, bucket, key)
            .await
            .is_ok_and(|g| sha256_hex(&g.payload) == *expected_sha)
        {
            all_versions_intact = false;
        }
        ops += 1;
    }
    probes.always(
        "backlog3476.legacy_bucket_rebalances_without_prior_tag_write",
        all_versions_intact,
        json!({"migrated": migrated_to_pool1.len(), "total": expected_hashes.len()}),
    );
    if !all_versions_intact {
        oracle.record_violation(
            "backlog3476_rebalance_integrity",
            bucket,
            "legacy bucket rebalance lost version integrity or incarnation durability",
        );
    }

    // 8. Verify deleting and recreating a bucket produces a strictly distinct incarnation ID.
    let recreated = env
        .ensure_or_synthesize_legacy_incarnation(bucket, &rng, true)
        .await;
    let distinct_incarnation = recreated.incarnation_id != synthesized.incarnation_id;
    probes.always(
        "backlog3476.bucket_recreate_gets_distinct_incarnation",
        distinct_incarnation,
        json!({"old": synthesized.incarnation_id, "new": recreated.incarnation_id}),
    );
    if !distinct_incarnation {
        oracle.record_violation(
            "backlog3476_incarnation_reuse",
            bucket,
            "recreated bucket reused retired incarnation ID",
        );
    }

    trace.push(format!(
        "backlog3475_3476:migrated={}:list_active={list_active_ok}:mpu_ok={mpu_nodes_ok}:incarnation_ok={all_versions_intact}",
        migrated_to_pool1.len()
    ));
    ops
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::TopologyKind;

    #[tokio::test]
    async fn all_four_backlog_regression_scenarios_pass_and_are_deterministic() {
        for topo in [
            TopologyKind::OneByOne,
            TopologyKind::ThreeByTwo,
            TopologyKind::FourByTwo,
            TopologyKind::FourByFour,
        ] {
            let spec = topo.spec();

            for (name, seed) in [
                ("3489", 3489u64),
                ("3485", 3485u64),
                ("3478", 3478u64),
                ("3475", 3475u64),
            ] {
                let p1 = ProbeRegistry::new();
                let mut o1 = ConsistencyOracle::new(p1.clone());
                let mut t1 = Vec::new();

                let p2 = ProbeRegistry::new();
                let mut o2 = ConsistencyOracle::new(p2.clone());
                let mut t2 = Vec::new();

                let (ops1, ops2) = match name {
                    "3489" => (
                        run_upgrade_scanner_usage_deadlock_scenario(
                            spec,
                            seed,
                            p1.clone(),
                            &mut o1,
                            &mut t1,
                        )
                        .await,
                        run_upgrade_scanner_usage_deadlock_scenario(
                            spec,
                            seed,
                            p2.clone(),
                            &mut o2,
                            &mut t2,
                        )
                        .await,
                    ),
                    "3485" => (
                        run_multipool_repl_lock_reentry_scenario(
                            spec,
                            seed,
                            p1.clone(),
                            &mut o1,
                            &mut t1,
                        )
                        .await,
                        run_multipool_repl_lock_reentry_scenario(
                            spec,
                            seed,
                            p2.clone(),
                            &mut o2,
                            &mut t2,
                        )
                        .await,
                    ),
                    "3478" => (
                        run_repl_read_proxy_delete_marker_scenario(
                            spec,
                            seed,
                            p1.clone(),
                            &mut o1,
                            &mut t1,
                        )
                        .await,
                        run_repl_read_proxy_delete_marker_scenario(
                            spec,
                            seed,
                            p2.clone(),
                            &mut o2,
                            &mut t2,
                        )
                        .await,
                    ),
                    _ => (
                        run_rebalance_mpu_incarnation_scenario(
                            spec,
                            seed,
                            p1.clone(),
                            &mut o1,
                            &mut t1,
                        )
                        .await,
                        run_rebalance_mpu_incarnation_scenario(
                            spec,
                            seed,
                            p2.clone(),
                            &mut o2,
                            &mut t2,
                        )
                        .await,
                    ),
                };

                assert!(
                    o1.is_valid(),
                    "backlog#{name} failed on {topo}: {:?}",
                    o1.violations()
                );
                assert_eq!(ops1, ops2, "ops drift on backlog#{name} ({topo})");
                assert_eq!(t1, t2, "trace drift on backlog#{name} ({topo})");
                assert_eq!(
                    p1.snapshot(),
                    p2.snapshot(),
                    "probes drift on backlog#{name} ({topo})"
                );
            }
        }
    }

    #[tokio::test]
    async fn backlog3478_cold_reopen_reads_durable_delete_marker_without_volatile_state() {
        let topo = TopologyKind::ThreeByTwo.spec();
        let probes = ProbeRegistry::new();
        let mut site = ReplicatedSite::new(topo, 3478, probes.clone());
        let v1_id = site.put_version("bkt", "k", b"durable-v1").await;
        let dm_id = site.put_delete_marker("bkt", "k").await;

        // Completely replace the in-memory `SimCluster` with a reopened instance over durable media.
        site.cold_restart(9999, probes);

        assert_eq!(
            site.read_local("bkt", "k", None).await,
            ProxyReadResponse::NotFound404 {
                delete_marker: true
            }
        );
        assert_eq!(
            site.read_local("bkt", "k", Some(&dm_id)).await,
            ProxyReadResponse::MethodNotAllowed405 {
                delete_marker: true
            }
        );
        assert!(matches!(
            site.read_local("bkt", "k", Some(&v1_id)).await,
            ProxyReadResponse::Ok200 { .. }
        ));
    }
}
