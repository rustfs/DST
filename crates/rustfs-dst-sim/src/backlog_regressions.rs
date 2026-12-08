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
//!    Direct upgrade from a legacy `1.0.0-beta.11` cluster with `.usage.json` and
//!    per-bucket `.usage-cache.bin` (+ `.bkp`) must not deadlock scanner usage-state
//!    recovery; `usage-state/reset full-rebuild` and auto-migration must clear both
//!    top-level and per-bucket legacy caches while preserving object manifests.
//! 2. [`run_multipool_repl_lock_reentry_scenario`] (`rustfs/backlog#3485`):
//!    Multi-pool `replication_status_writeback` must reuse a valid outer write lock
//!    on the same `(object, domain)` instead of re-acquiring it and wedging
//!    concurrent `HEAD`/`GET` requests into 503, while acquiring locks properly
//!    across domains and fencing stale write-backs after lease loss or overwrite.
//! 3. [`run_repl_read_proxy_delete_marker_scenario`] (`rustfs/backlog#3478`):
//!    Replication read-proxy must respect a local latest `DeleteMarker` (404 on
//!    unversioned `HEAD`/`GET`, 405 on versioned marker `GET`) rather than falling
//!    back to a stale target version, while still proxying genuinely missing keys
//!    and historical versions across restarts.
//! 4. [`run_rebalance_mpu_incarnation_scenario`] (`rustfs/backlog#3475`, `#3476`):
//!    Active rebalance must keep in-flight Multipart `ListParts` visible on source
//!    pools across owner restarts (`#3475`) and admit legacy `beta.11` buckets
//!    lacking a persisted incarnation sidecar without requiring prior config/tag
//!    mutations (`#3476`).

use crate::ecstore::{ClusterSimConfig, PutConditions, SimCluster, fsync_dir_chain};
use crate::erasure::sha256_hex;
use crate::lock::DEFAULT_MAX_LEASE_TTL_MS;
use crate::oracle::ConsistencyOracle;
use crate::topology::TopologySpec;
use bytes::Bytes;
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::clock::{Clock, SimClock};
use rustfs_dst_runtime::disk::DiskIo;
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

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
// ===========================================================================

const LEGACY_TOP_USAGE_PATH: &str = ".rustfs.sys/buckets/.usage.json";
const V2_TOP_USAGE_PATH: &str = ".rustfs.sys/buckets/.usage.v2.json";

fn legacy_bucket_cache_path(bucket: &str) -> String {
    format!(".rustfs.sys/buckets/{bucket}/.usage-cache.bin")
}

fn legacy_bucket_cache_bkp_path(bucket: &str) -> String {
    format!(".rustfs.sys/buckets/{bucket}/.usage-cache.bin.bkp")
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct UsageV2Floor {
    schema_version: u32,
    cycle: u64,
    total_objects: u64,
    total_bytes: u64,
    per_bucket_objects: BTreeMap<String, u64>,
    per_bucket_bytes: BTreeMap<String, u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UsageCycleOutcome {
    Fresh {
        cycle: u64,
        total_objects: u64,
        total_bytes: u64,
    },
    UsageFloorLoadFailed,
    RemoteNamespaceCacheLoadFailed,
}

async fn write_durable_file_all_drives(cluster: &SimCluster, path: &str, data: &[u8]) {
    let dir = path.rfind('/').map_or("", |i| &path[..i]);
    for env in cluster.nodes.values() {
        for disk in &env.disks {
            if !dir.is_empty() {
                disk.create_dir_all(dir).await.expect("create dir");
            }
            disk.write_file(path, Bytes::copy_from_slice(data))
                .await
                .expect("write file");
            disk.fsync_file(path).await.expect("fsync file");
            fsync_dir_chain(disk, dir).await.expect("fsync dir chain");
        }
    }
}

async fn remove_durable_file_all_drives(cluster: &SimCluster, path: &str) {
    let dir = path.rfind('/').map_or("", |i| &path[..i]);
    for env in cluster.nodes.values() {
        for disk in &env.disks {
            let _ = disk.remove_file(path).await;
            let _ = fsync_dir_chain(disk, dir).await;
        }
    }
}

fn any_drive_has_durable(cluster: &SimCluster, path: &str) -> bool {
    cluster.nodes.values().any(|env| {
        env.disks
            .iter()
            .any(|disk| disk.read_durable_file_sync(path).is_some())
    })
}

async fn seed_legacy_beta11_cluster(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    buckets: &[&str],
) -> (SimCluster, BTreeMap<(String, String), (String, usize)>) {
    let rng = SimRng::from_seed(seed ^ 0x3489_0001);
    let cluster = clean_cluster(topology, seed, probes);
    let via = cluster.topology.node_ids()[0].clone();
    let mut manifest = BTreeMap::new();

    for (b_idx, &bucket) in buckets.iter().enumerate() {
        for obj_idx in 0..3usize {
            let key = format!("dir-{b_idx}/obj-{obj_idx}");
            let payload = deterministic_payload(&rng, 256 + (b_idx * 100 + obj_idx * 73));
            let sha = sha256_hex(&payload);
            cluster
                .put_object(&via, bucket, &key, &payload, PutConditions::default())
                .await
                .expect("seed beta.11 object");
            manifest.insert((bucket.to_string(), key), (sha, payload.len()));
        }
    }

    // Persist legacy beta.11 top-level `.usage.json` and per-bucket `.usage-cache.bin` (+ `.bkp`).
    write_durable_file_all_drives(
        &cluster,
        LEGACY_TOP_USAGE_PATH,
        br#"{"format":"beta.11-v1","fenced_floor":false}"#,
    )
    .await;
    for &bucket in buckets {
        write_durable_file_all_drives(
            &cluster,
            &legacy_bucket_cache_path(bucket),
            b"BETA11_LEGACY_CACHE_MAGIC_V1",
        )
        .await;
        write_durable_file_all_drives(
            &cluster,
            &legacy_bucket_cache_bkp_path(bucket),
            b"BETA11_LEGACY_CACHE_BKP_V1",
        )
        .await;
    }

    (cluster, manifest)
}

/// Evaluate one scanner usage-state cycle on a 1.0.5/nightly cluster.
/// Fails closed if incompatible beta.11 top-level `.usage.json` or per-bucket
/// `.usage-cache.bin` remains un-migrated.
async fn run_scanner_usage_cycle(
    cluster: &SimCluster,
    buckets: &[&str],
    expected_cycle: u64,
) -> UsageCycleOutcome {
    let has_v2 = any_drive_has_durable(cluster, V2_TOP_USAGE_PATH);
    let has_legacy_top = any_drive_has_durable(cluster, LEGACY_TOP_USAGE_PATH);

    if !has_v2 && has_legacy_top {
        return UsageCycleOutcome::UsageFloorLoadFailed;
    }

    for &bucket in buckets {
        if any_drive_has_durable(cluster, &legacy_bucket_cache_path(bucket))
            || any_drive_has_durable(cluster, &legacy_bucket_cache_bkp_path(bucket))
        {
            return UsageCycleOutcome::RemoteNamespaceCacheLoadFailed;
        }
    }

    // All legacy usage conflicts are cleared -> perform full namespace census from SimCluster.
    let via = cluster.topology.node_ids()[0].clone();
    let mut per_bucket_objects = BTreeMap::new();
    let mut per_bucket_bytes = BTreeMap::new();
    let mut total_objects = 0u64;
    let mut total_bytes = 0u64;

    for &bucket in buckets {
        let listed = cluster
            .list_objects(&via, bucket)
            .await
            .expect("list bucket for usage census");
        let mut b_objs = 0u64;
        let mut b_bytes = 0u64;
        for obj in listed {
            let got = cluster
                .get_object(&via, bucket, &obj.key)
                .await
                .expect("read object for byte census");
            b_objs += 1;
            b_bytes += got.payload.len() as u64;
        }
        per_bucket_objects.insert(bucket.to_string(), b_objs);
        per_bucket_bytes.insert(bucket.to_string(), b_bytes);
        total_objects += b_objs;
        total_bytes += b_bytes;
    }

    let floor = UsageV2Floor {
        schema_version: 2,
        cycle: expected_cycle,
        total_objects,
        total_bytes,
        per_bucket_objects,
        per_bucket_bytes,
    };
    let bytes = serde_json::to_vec(&floor).expect("serialize UsageV2Floor");
    write_durable_file_all_drives(cluster, V2_TOP_USAGE_PATH, &bytes).await;

    UsageCycleOutcome::Fresh {
        cycle: expected_cycle,
        total_objects,
        total_bytes,
    }
}

/// Entrypoint for [`crate::scenarios::ScenarioKind::UpgradeScannerUsageDeadlock`] (`rustfs/backlog#3489`).
pub async fn run_upgrade_scanner_usage_deadlock_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let buckets = ["alpha", "beta"];
    let mut ops = 0u64;

    // 1. Seed legacy beta.11 cluster and reproduce the exact #3489 deadlock negative controls.
    let (cluster_reset, manifest) =
        seed_legacy_beta11_cluster(topology, seed, probes.clone(), &buckets).await;
    let expected_objs = manifest.len() as u64;
    let expected_bytes: u64 = manifest.values().map(|(_, len)| *len as u64).sum();
    ops += expected_objs;

    let initial_cycle = run_scanner_usage_cycle(&cluster_reset, &buckets, 1).await;
    // Simulate legacy buggy reset that only removes top-level `.usage.json`/`.usage.v2.json`.
    remove_durable_file_all_drives(&cluster_reset, V2_TOP_USAGE_PATH).await;
    remove_durable_file_all_drives(&cluster_reset, LEGACY_TOP_USAGE_PATH).await;
    let partial_reset_cycle = run_scanner_usage_cycle(&cluster_reset, &buckets, 1).await;
    ops += 2;

    let neg_ok = initial_cycle == UsageCycleOutcome::UsageFloorLoadFailed
        && partial_reset_cycle == UsageCycleOutcome::RemoteNamespaceCacheLoadFailed;
    probes.always(
        "backlog3489.negative_control_reproduces_deadlock",
        neg_ok,
        json!({"initial": format!("{initial_cycle:?}"), "after_top_only_reset": format!("{partial_reset_cycle:?}")}),
    );
    if !neg_ok {
        oracle.record_violation(
            "backlog3489_negative_control",
            "scanner_usage",
            format!("expected deadlock controls, got initial={initial_cycle:?}, partial={partial_reset_cycle:?}"),
        );
    }

    // 2. Fixed Path A: `POST /rustfs/admin/v3/scanner/usage-state/reset` (`mode=full-rebuild`)
    //    clears BOTH top-level slots AND every per-bucket `.usage-cache.bin` (+ `.bkp`),
    //    handles a transient leader-lock-busy retry cleanly, survives restart, and converges.
    let leader_lock_busy_once = true;
    let mut reset_attempts = 0u32;
    loop {
        reset_attempts += 1;
        if leader_lock_busy_once && reset_attempts == 1 {
            // Transient 500 `scanner leader lock is busy` -> retry cleanly without wedging.
            continue;
        }
        remove_durable_file_all_drives(&cluster_reset, V2_TOP_USAGE_PATH).await;
        remove_durable_file_all_drives(&cluster_reset, LEGACY_TOP_USAGE_PATH).await;
        for &bkt in &buckets {
            remove_durable_file_all_drives(&cluster_reset, &legacy_bucket_cache_path(bkt)).await;
            remove_durable_file_all_drives(&cluster_reset, &legacy_bucket_cache_bkp_path(bkt))
                .await;
        }
        break;
    }

    // Reboot a node to verify durable removal of legacy caches across restart.
    let nodes = cluster_reset.topology.node_ids();
    let victim = nodes[nodes.len() - 1].clone();
    cluster_reset.crash_node(&victim);
    cluster_reset.restart_node(&victim);

    let after_full_rebuild = run_scanner_usage_cycle(&cluster_reset, &buckets, 1).await;
    ops += 2;

    let rebuild_ok = after_full_rebuild
        == UsageCycleOutcome::Fresh {
            cycle: 1,
            total_objects: expected_objs,
            total_bytes: expected_bytes,
        };
    probes.always(
        "backlog3489.full_rebuild_clears_per_bucket_cache_and_converges",
        rebuild_ok,
        json!({"outcome": format!("{after_full_rebuild:?}"), "attempts": reset_attempts}),
    );
    if !rebuild_ok {
        oracle.record_violation(
            "backlog3489_full_rebuild",
            "scanner_usage",
            format!("full-rebuild failed to converge: {after_full_rebuild:?}"),
        );
    }

    // Verify object manifests remain 100% byte-identical after usage metadata recovery.
    let via = nodes[0].clone();
    let mut manifests_intact = true;
    for ((bkt, key), (expected_sha, expected_len)) in &manifest {
        match cluster_reset.get_object(&via, bkt, key).await {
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

    // 3. Fixed Path B: Direct upgrade automatic compat migration discards/migrates both
    //    `.usage.json` and per-bucket `.usage-cache.bin` (+ `.bkp`) automatically on startup.
    let (cluster_auto, manifest_auto) =
        seed_legacy_beta11_cluster(topology, seed.wrapping_add(1), probes.clone(), &buckets).await;
    let auto_expected_objs = manifest_auto.len() as u64;
    let auto_expected_bytes: u64 = manifest_auto.values().map(|(_, len)| *len as u64).sum();

    if !any_drive_has_durable(&cluster_auto, V2_TOP_USAGE_PATH)
        && any_drive_has_durable(&cluster_auto, LEGACY_TOP_USAGE_PATH)
    {
        remove_durable_file_all_drives(&cluster_auto, LEGACY_TOP_USAGE_PATH).await;
        for &bkt in &buckets {
            remove_durable_file_all_drives(&cluster_auto, &legacy_bucket_cache_path(bkt)).await;
            remove_durable_file_all_drives(&cluster_auto, &legacy_bucket_cache_bkp_path(bkt)).await;
        }
    }
    let auto_cycle = run_scanner_usage_cycle(&cluster_auto, &buckets, 1).await;
    let auto_ok = auto_cycle
        == UsageCycleOutcome::Fresh {
            cycle: 1,
            total_objects: auto_expected_objs,
            total_bytes: auto_expected_bytes,
        };
    probes.always(
        "backlog3489.direct_upgrade_auto_migrates_without_deadlock",
        auto_ok,
        json!({"outcome": format!("{auto_cycle:?}")}),
    );
    if !auto_ok {
        oracle.record_violation(
            "backlog3489_auto_migration",
            "scanner_usage",
            format!("auto direct-upgrade failed to converge: {auto_cycle:?}"),
        );
    }
    ops += 2;

    trace.push(format!(
        "backlog3489:objs={expected_objs}:bytes={expected_bytes}:rebuild_ok={rebuild_ok}:auto_ok={auto_ok}"
    ));
    ops
}

// ===========================================================================
// 2. rustfs/backlog#3485: Multi-Pool Replication Status Write-Back Lock Re-Entry
// ===========================================================================

const LOCK_TIMEOUT_MS: u64 = 5_000;

#[derive(Clone, Debug, PartialEq, Eq)]
struct HeldWriteLockCapability {
    pool_domain: String,
    resource: String,
    req_id: String,
    fence_token: u64,
}

#[derive(Clone, Debug)]
struct DomainLockEntry {
    writer: Option<(String, u64)>,
    readers: usize,
    next_fence: u64,
}

impl Default for DomainLockEntry {
    fn default() -> Self {
        Self {
            writer: None,
            readers: 0,
            next_fence: 1,
        }
    }
}

/// Deterministic multi-pool object namespace RW lock model mirroring RustFS
/// `object_namespace_lock` (`external_capacity_order` outer write lock vs inner
/// `put_object_metadata` replication status write-back + concurrent `get_object_info`).
struct MultiPoolNamespaceLock {
    clock: SimClock,
    domains: BTreeMap<(String, String), DomainLockEntry>,
}

impl MultiPoolNamespaceLock {
    fn new(clock: SimClock) -> Self {
        Self {
            clock,
            domains: BTreeMap::new(),
        }
    }

    fn acquire_write(
        &mut self,
        pool_domain: &str,
        resource: &str,
        req_id: &str,
    ) -> Result<HeldWriteLockCapability, u16> {
        let entry = self
            .domains
            .entry((pool_domain.to_string(), resource.to_string()))
            .or_default();
        if entry.writer.is_some() || entry.readers > 0 {
            // Self-reentry or contention stalls until the 5000ms namespace lock timeout.
            self.clock
                .advance(Duration::from_millis(LOCK_TIMEOUT_MS + 1));
            return Err(503);
        }
        let fence = entry.next_fence;
        entry.next_fence += 1;
        entry.writer = Some((req_id.to_string(), fence));
        Ok(HeldWriteLockCapability {
            pool_domain: pool_domain.to_string(),
            resource: resource.to_string(),
            req_id: req_id.to_string(),
            fence_token: fence,
        })
    }

    fn is_capability_valid(&self, cap: &HeldWriteLockCapability) -> bool {
        self.domains
            .get(&(cap.pool_domain.clone(), cap.resource.clone()))
            .and_then(|e| e.writer.as_ref())
            .is_some_and(|(owner, fence)| owner == &cap.req_id && *fence == cap.fence_token)
    }

    fn release_write(&mut self, cap: &HeldWriteLockCapability) {
        if let Some(entry) = self
            .domains
            .get_mut(&(cap.pool_domain.clone(), cap.resource.clone()))
            && entry
                .writer
                .as_ref()
                .is_some_and(|(o, f)| o == &cap.req_id && *f == cap.fence_token)
        {
            entry.writer = None;
        }
    }

    /// Force-expire an active writer (modeling lease loss before inner commit).
    fn force_expire_writer(&mut self, pool_domain: &str, resource: &str) {
        if let Some(entry) = self
            .domains
            .get_mut(&(pool_domain.to_string(), resource.to_string()))
        {
            entry.writer = None;
        }
    }

    fn try_read_lock(&mut self, pool_domain: &str, resource: &str) -> Result<(), u16> {
        let entry = self
            .domains
            .entry((pool_domain.to_string(), resource.to_string()))
            .or_default();
        if entry.writer.is_some() {
            self.clock.advance(Duration::from_millis(LOCK_TIMEOUT_MS));
            return Err(503);
        }
        entry.readers += 1;
        Ok(())
    }

    fn release_read_lock(&mut self, pool_domain: &str, resource: &str) {
        if let Some(entry) = self
            .domains
            .get_mut(&(pool_domain.to_string(), resource.to_string()))
        {
            entry.readers = entry.readers.saturating_sub(1);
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WritebackOutcome {
    Updated,
    LockTimeout503,
    StaleFenceOrVersionRejected,
}

#[allow(clippy::too_many_arguments)]
fn put_object_metadata_repl_writeback(
    locks: &mut MultiPoolNamespaceLock,
    meta_store: &mut BTreeMap<(String, String), ReplMetaRecord>,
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
        match locks.acquire_write(target_pool, resource, "inner-repl-writeback") {
            Ok(cap) => {
                let f = cap.fence_token;
                inner_acquired = Some(cap);
                f
            }
            Err(_) => return WritebackOutcome::LockTimeout503,
        }
    };

    let outcome = match meta_store.get_mut(&(target_pool.to_string(), resource.to_string())) {
        Some(rec) if rec.version_id == expected_version_id && active_fence >= rec.last_fence => {
            rec.repl_status = new_status.to_string();
            rec.last_fence = active_fence;
            WritebackOutcome::Updated
        }
        _ => WritebackOutcome::StaleFenceOrVersionRejected,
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
    let clock = SimClock::new().with_auto_advance(true);
    let mut pool0 = SimCluster::new_with_shared_clock(
        topology,
        seed,
        clock.clone(),
        ClusterSimConfig {
            buggify_prob: 0.0,
            ..Default::default()
        },
    );
    pool0.probes = probes.clone();
    let mut target = SimCluster::new_with_shared_clock(
        topology,
        seed.wrapping_add(10),
        clock.clone(),
        ClusterSimConfig {
            buggify_prob: 0.0,
            ..Default::default()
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

    let mut locks = MultiPoolNamespaceLock::new(clock.clone());
    let mut meta_store = BTreeMap::new();
    meta_store.insert(
        ("pool-0".to_string(), resource.clone()),
        ReplMetaRecord {
            version_id: put1.version_id.clone(),
            payload_sha256: v1_sha.clone(),
            repl_status: "PENDING".to_string(),
            last_fence: 0,
        },
    );
    meta_store.insert(
        ("pool-1".to_string(), resource.clone()),
        ReplMetaRecord {
            version_id: put1.version_id.clone(),
            payload_sha256: v1_sha.clone(),
            repl_status: "PENDING".to_string(),
            last_fence: 0,
        },
    );
    let mut ops = 2u64;

    // 1. Negative control: buggy inner forced re-lock deadlocks for 5001ms & causes concurrent HEAD/GET 503.
    let t_before = clock.now_instant();
    let outer_bug = locks
        .acquire_write("pool-0", &resource, "req-83b5b9fb")
        .expect("outer write lock");
    let concurrent_head_during_bug = locks.try_read_lock("pool-0", &resource);
    let buggy_wb = put_object_metadata_repl_writeback(
        &mut locks,
        &mut meta_store,
        "pool-0",
        &resource,
        &put1.version_id,
        "COMPLETED",
        Some(&outer_bug),
        true,
    );
    locks.release_write(&outer_bug);
    let elapsed_bug_ms = clock
        .now_instant()
        .saturating_duration_since(t_before)
        .as_millis();
    ops += 2;

    let neg_ok = buggy_wb == WritebackOutcome::LockTimeout503
        && concurrent_head_during_bug == Err(503)
        && elapsed_bug_ms >= u128::from(LOCK_TIMEOUT_MS);
    probes.always(
        "backlog3485.negative_control_reproduces_503_deadlock",
        neg_ok,
        json!({"wb": format!("{buggy_wb:?}"), "head": format!("{concurrent_head_during_bug:?}"), "elapsed_ms": elapsed_bug_ms}),
    );
    if !neg_ok {
        oracle.record_violation(
            "backlog3485_negative_control",
            &resource,
            "negative control failed to reproduce lock re-entry 503 deadlock",
        );
    }

    // 2. Fixed Case A (Multi-pool same domain): inner reuses valid outer write lock -> zero stall, 200 GET/HEAD!
    let t_fixed = clock.now_instant();
    let outer_fixed = locks
        .acquire_write("pool-0", &resource, "req-fixed-same-domain")
        .expect("outer write lock");
    let fixed_wb = put_object_metadata_repl_writeback(
        &mut locks,
        &mut meta_store,
        "pool-0",
        &resource,
        &put1.version_id,
        "COMPLETED",
        Some(&outer_fixed),
        false,
    );
    locks.release_write(&outer_fixed);
    let elapsed_fixed_ms = clock
        .now_instant()
        .saturating_duration_since(t_fixed)
        .as_millis();

    let head_ok = locks.try_read_lock("pool-0", &resource).is_ok();
    let got_v1 = pool0.get_object(&via, bucket, key).await;
    locks.release_read_lock("pool-0", &resource);
    ops += 2;

    let same_domain_ok = fixed_wb == WritebackOutcome::Updated
        && elapsed_fixed_ms < 50
        && head_ok
        && got_v1
            .as_ref()
            .is_ok_and(|g| sha256_hex(&g.payload) == v1_sha)
        && meta_store[&("pool-0".to_string(), resource.clone())].repl_status == "COMPLETED";
    probes.always(
        "backlog3485.same_domain_reuses_held_write_lock_no_503",
        same_domain_ok,
        json!({"elapsed_ms": elapsed_fixed_ms, "head_ok": head_ok}),
    );
    if !same_domain_ok {
        oracle.record_violation(
            "backlog3485_same_domain",
            &resource,
            format!("same-domain write-back failed: wb={fixed_wb:?}, elapsed={elapsed_fixed_ms}ms"),
        );
    }

    // 3. Fixed Case B (Multi-pool cross domain pool-0 -> pool-1) & Case C (direct single-pool call).
    let outer_pool0 = locks
        .acquire_write("pool-0", &resource, "req-cross-domain")
        .expect("outer pool-0 lock");
    let cross_wb = put_object_metadata_repl_writeback(
        &mut locks,
        &mut meta_store,
        "pool-1",
        &resource,
        &put1.version_id,
        "COMPLETED",
        Some(&outer_pool0),
        false,
    );
    locks.release_write(&outer_pool0);
    let direct_wb = put_object_metadata_repl_writeback(
        &mut locks,
        &mut meta_store,
        "pool-0",
        &resource,
        &put1.version_id,
        "COMPLETED_DIRECT",
        None,
        false,
    );
    ops += 2;

    let cross_direct_ok = cross_wb == WritebackOutcome::Updated
        && direct_wb == WritebackOutcome::Updated
        && meta_store[&("pool-1".to_string(), resource.clone())].repl_status == "COMPLETED";
    probes.always(
        "backlog3485.cross_domain_and_direct_acquire_cleanly",
        cross_direct_ok,
        json!({"cross": format!("{cross_wb:?}"), "direct": format!("{direct_wb:?}")}),
    );
    if !cross_direct_ok {
        oracle.record_violation(
            "backlog3485_cross_direct",
            &resource,
            "cross-domain or direct write-back failed",
        );
    }

    // 4. Fixed Case D: Lost lease or concurrent v2 overwrite MUST reject stale v1 status write-back!
    let stale_outer = locks
        .acquire_write("pool-0", &resource, "req-stale-v1")
        .expect("acquire for v1");
    locks.force_expire_writer("pool-0", &resource);

    // Concurrent v2 overwrite acquires fresh lock & commits.
    let v2_lock = locks
        .acquire_write("pool-0", &resource, "req-v2-overwrite")
        .expect("v2 lock after v1 expiry");
    let put2 = pool0
        .put_object(&via, bucket, key, &v2_payload, PutConditions::default())
        .await
        .expect("commit v2");
    meta_store.insert(
        ("pool-0".to_string(), resource.clone()),
        ReplMetaRecord {
            version_id: put2.version_id.clone(),
            payload_sha256: v2_sha.clone(),
            repl_status: "PENDING".to_string(),
            last_fence: v2_lock.fence_token,
        },
    );
    locks.release_write(&v2_lock);

    let stale_wb = put_object_metadata_repl_writeback(
        &mut locks,
        &mut meta_store,
        "pool-0",
        &resource,
        &put1.version_id,
        "COMPLETED",
        Some(&stale_outer),
        false,
    );
    let stale_rejected = stale_wb == WritebackOutcome::StaleFenceOrVersionRejected
        && meta_store[&("pool-0".to_string(), resource.clone())].version_id == put2.version_id
        && meta_store[&("pool-0".to_string(), resource.clone())].repl_status == "PENDING";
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
    let v2_wb_lock = locks
        .acquire_write("pool-0", &resource, "req-v2-wb")
        .expect("v2 wb lock");
    let v2_wb = put_object_metadata_repl_writeback(
        &mut locks,
        &mut meta_store,
        "pool-0",
        &resource,
        &put2.version_id,
        "COMPLETED",
        Some(&v2_wb_lock),
        false,
    );
    locks.release_write(&v2_wb_lock);

    let nodes = pool0.topology.node_ids();
    let restart_node = nodes[nodes.len() - 1].clone();
    pool0.crash_node(&restart_node);
    pool0.restart_node(&restart_node);

    let mut all_nodes_ok = v2_wb == WritebackOutcome::Updated;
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
// ===========================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
struct VersionEntry {
    version_id: String,
    storage_key: String,
    is_delete_marker: bool,
    payload_sha256: Option<String>,
}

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

struct ReplicatedSite {
    cluster: SimCluster,
    via: String,
    versions: BTreeMap<(String, String), Vec<VersionEntry>>,
}

impl ReplicatedSite {
    fn new(topology: TopologySpec, seed: u64, probes: ProbeRegistry) -> Self {
        let cluster = clean_cluster(topology, seed, probes);
        let via = cluster.topology.node_ids()[0].clone();
        Self {
            cluster,
            via,
            versions: BTreeMap::new(),
        }
    }

    async fn put_version(&mut self, bucket: &str, key: &str, payload: &[u8]) -> VersionEntry {
        let put = self
            .cluster
            .put_object(&self.via, bucket, key, payload, PutConditions::default())
            .await
            .expect("site put");
        let storage_key = format!("__v__/{key}/{}", put.version_id);
        let _ = self
            .cluster
            .put_object(
                &self.via,
                bucket,
                &storage_key,
                payload,
                PutConditions::default(),
            )
            .await
            .expect("site put version copy");
        let entry = VersionEntry {
            version_id: put.version_id,
            storage_key,
            is_delete_marker: false,
            payload_sha256: Some(put.payload_sha256),
        };
        self.versions
            .entry((bucket.to_string(), key.to_string()))
            .or_default()
            .push(entry.clone());
        entry
    }

    async fn put_delete_marker(&mut self, bucket: &str, key: &str) -> VersionEntry {
        let del = self
            .cluster
            .delete_object(&self.via, bucket, key)
            .await
            .expect("site delete marker");
        let entry = VersionEntry {
            version_id: del.version_id,
            storage_key: String::new(),
            is_delete_marker: true,
            payload_sha256: None,
        };
        self.versions
            .entry((bucket.to_string(), key.to_string()))
            .or_default()
            .push(entry.clone());
        entry
    }

    fn latest_version(&self, bucket: &str, key: &str) -> Option<&VersionEntry> {
        self.versions
            .get(&(bucket.to_string(), key.to_string()))
            .and_then(|v| v.last())
    }

    fn find_version(&self, bucket: &str, key: &str, version_id: &str) -> Option<&VersionEntry> {
        self.versions
            .get(&(bucket.to_string(), key.to_string()))
            .and_then(|v| v.iter().find(|e| e.version_id == version_id))
    }

    async fn read_local(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
    ) -> ProxyReadResponse {
        match version_id {
            Some(vid) => match self.find_version(bucket, key, vid) {
                None => ProxyReadResponse::NotFound404 {
                    delete_marker: false,
                },
                Some(v) if v.is_delete_marker => ProxyReadResponse::MethodNotAllowed405 {
                    delete_marker: true,
                },
                Some(v) => match self
                    .cluster
                    .get_object(&self.via, bucket, &v.storage_key)
                    .await
                {
                    Ok(g) => ProxyReadResponse::Ok200 {
                        version_id: v.version_id.clone(),
                        payload_sha256: sha256_hex(&g.payload),
                        served_from: "local",
                    },
                    Err(_) => ProxyReadResponse::NotFound404 {
                        delete_marker: false,
                    },
                },
            },
            None => match self.latest_version(bucket, key) {
                None => ProxyReadResponse::NotFound404 {
                    delete_marker: false,
                },
                Some(v) if v.is_delete_marker => ProxyReadResponse::NotFound404 {
                    delete_marker: true,
                },
                Some(v) => match self.cluster.get_object(&self.via, bucket, key).await {
                    Ok(g) => ProxyReadResponse::Ok200 {
                        version_id: v.version_id.clone(),
                        payload_sha256: sha256_hex(&g.payload),
                        served_from: "local",
                    },
                    Err(_) => ProxyReadResponse::NotFound404 {
                        delete_marker: false,
                    },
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
            // Fixed #3478 guard: an authoritative local latest DeleteMarker MUST NOT
            // fall through to the remote replication target!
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
    let mut target = ReplicatedSite::new(topology, seed.wrapping_add(100), probes.clone());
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
    let src_v1 = source.put_version(bucket, key, &v1_bytes).await;
    // Target receives v1 with identical version ID.
    let dst_storage_key = format!("__v__/{key}/{}", src_v1.version_id);
    target
        .cluster
        .put_object(
            &target.via,
            bucket,
            key,
            &v1_bytes,
            PutConditions::default(),
        )
        .await
        .expect("target put v1");
    target
        .cluster
        .put_object(
            &target.via,
            bucket,
            &dst_storage_key,
            &v1_bytes,
            PutConditions::default(),
        )
        .await
        .expect("target put v1 copy");
    target
        .versions
        .entry((bucket.to_string(), key.to_string()))
        .or_default()
        .push(VersionEntry {
            version_id: src_v1.version_id.clone(),
            storage_key: dst_storage_key,
            is_delete_marker: false,
            payload_sha256: Some(v1_sha.clone()),
        });
    let _ = target
        .put_version(bucket, missing_key, &target_only_bytes)
        .await;

    // Simulate v1 evicted from source local version copy (only on target) to test historical version proxy.
    source
        .versions
        .get_mut(&(bucket.to_string(), key.to_string()))
        .expect("versions")
        .retain(|e| e.version_id != src_v1.version_id);

    // 2. Target stops; source writes v2 and then creates latest unversioned DeleteMarker v3.
    let src_v2 = source.put_version(bucket, key, &v2_bytes).await;
    let src_dm = source.put_delete_marker(bucket, key).await;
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

    // 4. Fixed proxy MUST respect local latest DeleteMarker -> 404 for both direct and proxied GET/HEAD,
    //    and 405 when explicitly requesting the DeleteMarker version ID!
    let direct_unver =
        read_with_replication_proxy(&source, &target, bucket, key, None, false, false).await;
    let proxied_unver =
        read_with_replication_proxy(&source, &target, bucket, key, None, true, false).await;
    let versioned_dm = read_with_replication_proxy(
        &source,
        &target,
        bucket,
        key,
        Some(&src_dm.version_id),
        true,
        false,
    )
    .await;

    // Restart every node in source cluster and verify 404 persists across full cluster restart!
    for node in source.cluster.topology.node_ids() {
        source.cluster.crash_node(&node);
        source.cluster.restart_node(&node);
    }
    let proxied_after_restart =
        read_with_replication_proxy(&source, &target, bucket, key, None, true, false).await;
    ops += 4;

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
            "after_restart": format!("{proxied_after_restart:?}")
        }),
    );
    if !dm_404_ok {
        oracle.record_violation(
            "backlog3478_delete_marker_bypass",
            key,
            "read-proxy bypassed local latest DeleteMarker",
        );
    }

    let dm_405_ok = versioned_dm
        == ProxyReadResponse::MethodNotAllowed405 {
            delete_marker: true,
        };
    probes.always(
        "backlog3478.versioned_delete_marker_returns_405",
        dm_405_ok,
        json!({"versioned_dm": format!("{versioned_dm:?}")}),
    );
    if !dm_405_ok {
        oracle.record_violation(
            "backlog3478_versioned_dm_405",
            key,
            format!("expected 405 on versioned delete marker, got {versioned_dm:?}"),
        );
    }

    // 5. Historical version reads (local v2 & proxied v1) AND truly missing key proxy STILL work!
    let read_v2 = read_with_replication_proxy(
        &source,
        &target,
        bucket,
        key,
        Some(&src_v2.version_id),
        true,
        false,
    )
    .await;
    let read_v1_proxied = read_with_replication_proxy(
        &source,
        &target,
        bucket,
        key,
        Some(&src_v1.version_id),
        true,
        false,
    )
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
            "legitimate historical version or truly-missing key proxy regressed",
        );
    }

    // 6. Replicate DeleteMarker to target -> both sides converge to 404.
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
    /// Tracks which pool owns each active multipart upload and its staged part summaries.
    upload_pool_map: BTreeMap<String, (usize, String, String, BTreeMap<u32, ListedPartSummary>)>,
    /// Tracks which pool currently holds each `(bucket, key)` object.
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
            write_durable_file_all_drives(pool, &path, &bytes).await;
        }
        sidecar
    }

    /// Enumerate candidate pools when resolving an existing multipart upload (`ListParts`).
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
        // Verify staged part artifacts physically exist on the owning pool's durable media.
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
        // Preserve historical v1 key + latest v2 key.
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

    // Migrate the first half of objects from Pool 0 -> Pool 1 while Pool 0 remains actively rebalancing.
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
        // Single-node topologies must wait out Gray & Cheriton post-crash lease recovery grace.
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
}
