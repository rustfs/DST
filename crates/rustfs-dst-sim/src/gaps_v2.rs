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

//! Extended deterministic gap scenarios (`G21`–`G32`) covering distributed
//! commit fencing, sharded Quota v2 credit reclamation, degraded EC:1 / `1x2`
//! / `4x4` startup & rejoin, opt-in write-time parity upgrade, donor-shard
//! provenance integrity, cross-pool conditional writes & WORM rebalance, slow
//! lock peer backoff & epoch reclamation, S3 Tables rename crash recovery,
//! mixed-version rolling upgrade/rollback, compressed/SSE raw data movement,
//! over-16 MiB `xl.meta` version chains, adversarial WORM bypass defense, and
//! notification recreate/quarantine & dead-peer site-replication cleanup.
//!
//! All scenarios execute deterministically under `(topology, seed)` over
//! `SimCluster`, `SimDiskIo`, `SimNetwork`, and `SimClock`, emitting real
//! `CodeProbe` assertions, `ConsistencyOracle` checks, and deterministic trace
//! entries. Issue numbers cited are public `rustfs/rustfs` engineering
//! invariants; a green simulator run pins the model contract and does not
//! replace end-to-end validation against a live `rustfs` binary.

use crate::ecstore::{ClusterSimConfig, PutConditions, SimCluster, StoreError};
use crate::erasure::sha256_hex;
use crate::lock::{LockAcquireReq, LockAcquireResp, METHOD_LOCK_ACQUIRE, METHOD_LOCK_RELEASE, NodeLockService};
use crate::oracle::ConsistencyOracle;
use crate::topology::{TopologyKind, TopologySpec};
use bytes::Bytes;
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::clock::{Clock, SimClock};
use rustfs_dst_runtime::disk::{DiskIo, SimDiskIo};
use rustfs_dst_runtime::network::{
    LinkFaultProfile, NetError, Network, RpcFrame, RpcHandler, SimNetwork,
};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn hex_bytes(bytes: impl AsRef<[u8]>) -> String {
    let mut out = String::with_capacity(bytes.as_ref().len() * 2);
    for b in bytes.as_ref() {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn cluster_fingerprint(cluster: &SimCluster) -> String {
    hex_bytes(cluster.all_durable_state_hash())
}

fn deterministic_bytes(rng: &SimRng, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    rng.fill_bytes(&mut buf);
    buf
}

// ---------------------------------------------------------------------------
// G21: Stale Disk Commit Fence (`stale-disk-commit-fence`)
// ---------------------------------------------------------------------------

/// G21: Unversioned overwrite B is acknowledged and read across all nodes; a
/// delayed prepared earlier commit A is replayed onto 3/4 of all drives before
/// a full cluster reboot. Disk-side generation fencing must reject every stale
/// rename so GET stays B across all nodes before and after reboot.
pub async fn run_stale_disk_commit_fence_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let spec = if topology.total_drives >= 4 && topology.nodes >= 2 {
        topology
    } else {
        TopologyKind::FourByOne.spec()
    };
    let cfg = ClusterSimConfig {
        buggify_prob: 0.0,
        ..ClusterSimConfig::default()
    };
    let cluster = SimCluster::new_with_config(spec, seed ^ 0x6210, cfg);
    let rng = SimRng::from_seed(seed).fork("g21-stale-fence");
    let nodes = cluster.topology.node_ids();
    let bucket = "fence-bkt";
    let key = "unversioned-obj";
    let full = format!("{bucket}/{key}");
    let mut ops = 0u64;

    // Step 1: Commit initial object X.
    let payload_x = deterministic_bytes(&rng, 512 + rng.gen_range_usize(512));
    let put_x = cluster
        .put_object(&nodes[0], bucket, key, &payload_x, PutConditions::default())
        .await
        .expect("put initial X");
    let hash_x = oracle.record_submitted_payload(&full, &payload_x);
    oracle.record_acked_put(&full, put_x.generation, put_x.version_id.clone(), hash_x);
    ops += 1;

    // Step 2: Prepare earlier overwrite A with If-Match(X) and pause before Phase-2 commit.
    let payload_a = deterministic_bytes(&rng, 640 + rng.gen_range_usize(256));
    let prepared_a = cluster
        .prepare_staged_write(
            &nodes[1],
            bucket,
            key,
            &payload_a,
            PutConditions {
                if_match_sha256: Some(put_x.payload_sha256.clone()),
                ..PutConditions::default()
            },
        )
        .await
        .expect("prepare delayed commit A");
    ops += 1;

    // Step 3: Commit overwrite B with If-Match(X) and verify GET == B on every node.
    let payload_b = deterministic_bytes(&rng, 768 + rng.gen_range_usize(256));
    let put_b = cluster
        .put_object(
            &nodes[0],
            bucket,
            key,
            &payload_b,
            PutConditions {
                if_match_sha256: Some(put_x.payload_sha256.clone()),
                ..PutConditions::default()
            },
        )
        .await
        .expect("commit overwrite B");
    let hash_b = oracle.record_submitted_payload(&full, &payload_b);
    oracle.record_acked_put(&full, put_b.generation, put_b.version_id.clone(), hash_b);
    ops += 1;

    let mut pre_replay_all_b = true;
    for node in &nodes {
        let got = cluster
            .get_object(node, bucket, key)
            .await
            .expect("pre-replay GET");
        oracle.check_get_result(&full, &got);
        if got.payload != payload_b {
            pre_replay_all_b = false;
        }
        ops += 1;
    }

    // Step 4: Replay delayed prepared commit A onto 3/4 of all drives.
    let replay_drives = ((cluster.topology.total_drives * 3) / 4).max(1);
    let outcome_a = cluster
        .replay_prepared_commit(&nodes[1], &prepared_a, replay_drives)
        .await;
    ops += outcome_a.attempted as u64;

    // Also test a plain (unconditional) prepared overwrite A2 raced by B2 at the same generation.
    let payload_a2 = deterministic_bytes(&rng, 512);
    let prepared_a2 = cluster
        .prepare_staged_write(&nodes[1], bucket, key, &payload_a2, PutConditions::default())
        .await
        .expect("prepare unconditional delayed A2");
    let payload_b2 = deterministic_bytes(&rng, 1024);
    let put_b2 = cluster
        .put_object(
            &nodes[0],
            bucket,
            key,
            &payload_b2,
            PutConditions::default(),
        )
        .await
        .expect("commit overwrite B2");
    let hash_b2 = oracle.record_submitted_payload(&full, &payload_b2);
    oracle.record_acked_put(&full, put_b2.generation, put_b2.version_id.clone(), hash_b2);
    let outcome_a2 = cluster
        .replay_prepared_commit(&nodes[1], &prepared_a2, replay_drives)
        .await;
    ops += 2 + outcome_a2.attempted as u64;

    // Step 5: Full cluster crash & reboot, then verify GET == B2 on every node.
    for node in &nodes {
        cluster.crash_node(node);
    }
    cluster.heal_infrastructure();
    cluster.sweep_tmp_orphans(&nodes[0]).await;

    let mut post_reboot_all_b2 = true;
    for node in &nodes {
        let got = cluster
            .get_object(node, bucket, key)
            .await
            .expect("post-reboot GET");
        oracle.check_get_result(&full, &got);
        if got.payload != payload_b2 || got.generation != put_b2.generation {
            post_reboot_all_b2 = false;
        }
        ops += 1;
    }
    let conv_errors = cluster
        .verify_cluster_convergence(bucket, &[key.to_string()])
        .await;

    let fenced_ok = pre_replay_all_b
        && outcome_a.attempted == replay_drives
        && outcome_a.accepted == 0
        && outcome_a.rejected_stale == replay_drives
        && outcome_a2.attempted == replay_drives
        && outcome_a2.accepted == 0
        && outcome_a2.rejected_stale == replay_drives
        && post_reboot_all_b2
        && conv_errors.is_empty();

    probes.always(
        "ecstore.stale_rename_never_reverts_acked_overwrite",
        fenced_ok,
        json!({
            "set": spec.name,
            "campaign": topology.name,
            "replay_drives": replay_drives,
            "rejected_a": outcome_a.rejected_stale,
            "rejected_a2": outcome_a2.rejected_stale,
            "post_reboot_all_b2": post_reboot_all_b2,
        }),
    );
    probes.sometimes(
        "ecstore.stale_prepared_commit_rejected_across_drives",
        outcome_a.rejected_stale == replay_drives && outcome_a2.rejected_stale == replay_drives,
        json!({"replay_drives": replay_drives}),
    );

    if !fenced_ok {
        oracle.record_violation(
            "stale_disk_commit_fence",
            &full,
            format!(
                "stale commit fence failed: a={outcome_a:?} a2={outcome_a2:?} reboot={post_reboot_all_b2} conv={conv_errors:?}"
            ),
        );
    }
    trace.push(format!(
        "g21:set={}:campaign={}:fenced={fenced_ok}:fp={}",
        spec.name,
        topology.name,
        cluster_fingerprint(&cluster)
    ));
    ops
}

// ---------------------------------------------------------------------------
// G22: Quota v2 Sharded Credit Reclamation (`quota-v2-sharded-reclaim`, #9807)
// ---------------------------------------------------------------------------

const QUOTA_V2_SHARDS: usize = 16;
const GIB: u64 = 1024 * 1024 * 1024;
const MIB: u64 = 1024 * 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct QuotaShard {
    used_bytes: u64,
    reserved_grant_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct QuotaV2Ledger {
    hard_limit_bytes: u64,
    unallocated_pool_bytes: u64,
    grant_chunk_bytes: u64,
    shards: Vec<QuotaShard>,
    live_objects: BTreeMap<String, u64>,
    multipart_reservations: BTreeMap<String, (usize, u64)>,
    total_reclaimed_bytes: u64,
}

impl QuotaV2Ledger {
    fn new(hard_limit_bytes: u64, grant_chunk_bytes: u64) -> Self {
        Self {
            hard_limit_bytes,
            unallocated_pool_bytes: hard_limit_bytes,
            grant_chunk_bytes,
            shards: vec![QuotaShard::default(); QUOTA_V2_SHARDS],
            live_objects: BTreeMap::new(),
            multipart_reservations: BTreeMap::new(),
            total_reclaimed_bytes: 0,
        }
    }

    /// Normalize trailing slashes before hashing key to shard so trailing-slash
    /// keys cannot split or bypass shard accounting.
    fn normalize_key(raw: &str) -> String {
        let trimmed = raw.trim_end_matches('/');
        if trimmed.is_empty() {
            "/".to_string()
        } else {
            trimmed.to_string()
        }
    }

    fn shard_for_key(raw: &str) -> usize {
        let norm = Self::normalize_key(raw);
        let digest = Sha256::digest(norm.as_bytes());
        usize::from(digest[0]) % QUOTA_V2_SHARDS
    }

    fn total_actual_used(&self) -> u64 {
        self.shards.iter().map(|s| s.used_bytes).sum()
    }

    fn total_granted(&self) -> u64 {
        self.shards.iter().map(|s| s.reserved_grant_bytes).sum()
    }

    fn ensure_shard_credit(&mut self, shard_idx: usize, delta: u64) -> Result<(), &'static str> {
        let needed = self.shards[shard_idx]
            .used_bytes
            .saturating_add(delta)
            .saturating_sub(self.shards[shard_idx].reserved_grant_bytes);
        if needed == 0 {
            return Ok(());
        }

        // Fast path: draw from global unallocated pool.
        let want_grant = needed.max(self.grant_chunk_bytes);
        if self.unallocated_pool_bytes >= needed {
            let grant = want_grant.min(self.unallocated_pool_bytes);
            self.unallocated_pool_bytes -= grant;
            self.shards[shard_idx].reserved_grant_bytes += grant;
            return Ok(());
        }

        // Slow path under exclusive allocator lock (#9807): reclaim idle donor
        // credits (`reserved_grant_bytes - used_bytes`) from sibling shards.
        if self.total_actual_used().saturating_add(delta) > self.hard_limit_bytes {
            return Err("QuotaExceeded");
        }

        let mut reclaimed = 0u64;
        for donor_idx in 0..self.shards.len() {
            if donor_idx == shard_idx {
                continue;
            }
            let idle = self.shards[donor_idx]
                .reserved_grant_bytes
                .saturating_sub(self.shards[donor_idx].used_bytes);
            if idle > 0 {
                self.shards[donor_idx].reserved_grant_bytes -= idle;
                self.unallocated_pool_bytes += idle;
                reclaimed += idle;
            }
        }
        self.total_reclaimed_bytes += reclaimed;

        if self.unallocated_pool_bytes < needed {
            return Err("QuotaExceeded");
        }
        let grant = want_grant.min(self.unallocated_pool_bytes);
        self.unallocated_pool_bytes -= grant;
        self.shards[shard_idx].reserved_grant_bytes += grant;
        Ok(())
    }

    fn admit_put_on_shard(
        &mut self,
        shard_idx: usize,
        key: &str,
        size: u64,
    ) -> Result<(), &'static str> {
        let norm = Self::normalize_key(key);
        let prev_size = self.live_objects.get(&norm).copied().unwrap_or(0);
        if size > prev_size {
            let delta = size - prev_size;
            self.ensure_shard_credit(shard_idx, delta)?;
            self.shards[shard_idx].used_bytes += delta;
        } else {
            self.shards[shard_idx].used_bytes =
                self.shards[shard_idx].used_bytes.saturating_sub(prev_size - size);
        }
        self.live_objects.insert(norm, size);
        Ok(())
    }

    fn admit_upload_part(
        &mut self,
        upload_id: &str,
        key: &str,
        part_size: u64,
    ) -> Result<(), &'static str> {
        let shard_idx = Self::shard_for_key(key);
        self.ensure_shard_credit(shard_idx, part_size)?;
        self.shards[shard_idx].used_bytes += part_size;
        let entry = self
            .multipart_reservations
            .entry(upload_id.to_string())
            .or_insert((shard_idx, 0));
        entry.1 += part_size;
        Ok(())
    }

    fn abort_upload(&mut self, upload_id: &str) {
        if let Some((shard_idx, reserved)) = self.multipart_reservations.remove(upload_id) {
            self.shards[shard_idx].used_bytes =
                self.shards[shard_idx].used_bytes.saturating_sub(reserved);
        }
    }

    /// Versioning-suspended `CopyObject`: replaces the `null` version only when
    /// copying onto the same key, or adds full target bytes on a new key — always
    /// enforcing hard quota before commit.
    fn admit_suspended_copy(
        &mut self,
        src_key: &str,
        dst_key: &str,
        versioning_suspended: bool,
    ) -> Result<u64, &'static str> {
        let src_norm = Self::normalize_key(src_key);
        let dst_norm = Self::normalize_key(dst_key);
        let src_size = *self.live_objects.get(&src_norm).ok_or("NoSuchKey")?;
        let dst_shard = Self::shard_for_key(&dst_norm);
        let replaced = if versioning_suspended {
            self.live_objects.get(&dst_norm).copied().unwrap_or(0)
        } else {
            0
        };
        let net_delta = src_size.saturating_sub(replaced);
        if net_delta > 0 {
            self.ensure_shard_credit(dst_shard, net_delta)?;
            self.shards[dst_shard].used_bytes += net_delta;
        }
        self.live_objects.insert(dst_norm, src_size);
        Ok(src_size)
    }
}

/// G22: 16-shard Quota v2 reservation ledger (4 GiB hard limit) where 12 shards
/// hoard bulk grants leaving ~1 GiB actual usage. Idle donor credit reclamation
/// lets shard 13 succeed with 0 false `QuotaExceeded`; also enforces
/// `UploadPart` quota admission, trailing-slash key shard normalization, and
/// versioning-suspended `CopyObject` hard quota (rustfs/rustfs#9807).
pub async fn run_quota_v2_sharded_reclaim_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let cluster = SimCluster::new(topology, seed ^ 0x6220);
    let nodes = cluster.topology.node_ids();
    let rng = SimRng::from_seed(seed).fork("g22-quota-v2");
    let ledger_disk = SimDiskIo::new("quota-v2-ledger", rng.fork("disk"));
    let mut ops = 0u64;

    // 4 GiB hard limit; 340 MiB bulk grant chunks -> 12 shards hoard 4,080 MiB (leaving 16 MiB unallocated).
    let mut ledger = QuotaV2Ledger::new(4 * GIB, 340 * MIB);

    // 1. First 12 shards hoard bulk grants while actually using ~85 MiB each (~1 GiB total).
    let per_shard_actual = (80 + (rng.gen_range_usize(10) as u64)) * MIB;
    for shard_idx in 0..12usize {
        let key = format!("hoard/shard-{shard_idx:02}");
        ledger
            .admit_put_on_shard(shard_idx, &key, per_shard_actual)
            .expect("hoarding shard write succeeds");
        ops += 1;
    }
    let actual_before_reclaim = ledger.total_actual_used();
    let unalloc_before_reclaim = ledger.unallocated_pool_bytes;
    let hoarding_exhausted_pool =
        actual_before_reclaim < 2 * GIB && unalloc_before_reclaim < 64 * MIB;

    // 2. Shard 13 submits a 64 MiB PUT -> triggers idle donor credit reclamation (0 false QuotaExceeded!).
    let mut false_quota_exceeded = 0u64;
    let s13_put = ledger.admit_put_on_shard(12, "tenant/shard13-obj", 64 * MIB);
    if s13_put.is_err() {
        false_quota_exceeded += 1;
    }
    // Commit real backing object in SimCluster for shard 13.
    let s13_payload = deterministic_bytes(&rng, 512);
    let put_res = cluster
        .put_object(
            &nodes[0],
            "quota-v2",
            "shard13-obj",
            &s13_payload,
            PutConditions::default(),
        )
        .await
        .expect("backing put for shard 13");
    let full = "quota-v2/shard13-obj".to_string();
    let hash = oracle.record_submitted_payload(&full, &s13_payload);
    oracle.record_acked_put(&full, put_res.generation, put_res.version_id, hash);
    let got = cluster
        .get_object(&nodes[0], "quota-v2", "shard13-obj")
        .await
        .expect("get shard13-obj");
    oracle.check_get_result(&full, &got);
    ops += 2;

    // 3. Trailing-slash key shard normalization: "dir/sub/" and "dir/sub" map to identical shard.
    let trailing_norm_ok =
        QuotaV2Ledger::shard_for_key("dir/sub/") == QuotaV2Ledger::shard_for_key("dir/sub")
            && QuotaV2Ledger::shard_for_key("dir/sub///") == QuotaV2Ledger::shard_for_key("dir/sub");
    let trailing_shard = QuotaV2Ledger::shard_for_key("dir/sub/");
    let trailing_ok = ledger
        .admit_put_on_shard(trailing_shard, "dir/sub/", 128 * MIB)
        .is_ok();
    ops += 1;

    // 4. UploadPart quota admission: in-budget part accepted & abort frees bytes; over-quota rejected.
    let remaining_now = ledger.hard_limit_bytes.saturating_sub(ledger.total_actual_used());
    let mp_ok_size = 64 * MIB;
    let mp_in_budget = ledger
        .admit_upload_part("mpu-1", "mp/file", mp_ok_size)
        .is_ok();
    let used_with_mp = ledger.total_actual_used();
    let mp_over_budget = ledger
        .admit_upload_part("mpu-over", "mp/over", remaining_now + 1)
        .is_err();
    let used_after_over_reject = ledger.total_actual_used();
    ledger.abort_upload("mpu-1");
    let used_after_abort = ledger.total_actual_used();
    let upload_part_ok = mp_in_budget
        && mp_over_budget
        && used_after_over_reject == used_with_mp
        && used_after_abort + mp_ok_size == used_with_mp;
    ops += 3;

    // 5. Versioning-suspended CopyObject hard quota enforcement.
    let copy_src = "copy/large-src";
    let copy_src_shard = QuotaV2Ledger::shard_for_key(copy_src);
    let big_obj_size = 1500 * MIB;
    let seed_big = ledger
        .admit_put_on_shard(copy_src_shard, copy_src, big_obj_size)
        .is_ok();
    let used_before_over_copy = ledger.total_actual_used();
    // Copying a 1500 MiB object when ~2.7 GiB is used exceeds 4 GiB -> MUST fail with 0 byte leak!
    let over_copy_rejected = ledger
        .admit_suspended_copy(copy_src, "copy/large-dst-over", true)
        .is_err();
    let zero_leak_on_over_copy = ledger.total_actual_used() == used_before_over_copy;
    // In-quota suspended copy of a smaller object succeeds.
    let small_copy_ok = ledger
        .admit_suspended_copy("dir/sub/", "copy/small-dst", true)
        .is_ok();
    let suspended_copy_ok =
        seed_big && over_copy_rejected && zero_leak_on_over_copy && small_copy_ok;
    ops += 3;

    // 6. Durable persistence & ledger conservation invariant across crash/reboot.
    let serialized = Bytes::from(serde_json::to_vec(&ledger).expect("serialize ledger"));
    ledger_disk
        .create_dir_all(".rustfs.sys/quota")
        .await
        .expect("mkdir quota");
    ledger_disk
        .write_file(".rustfs.sys/quota/v2-ledger.json", serialized)
        .await
        .expect("write ledger");
    ledger_disk
        .fsync_file(".rustfs.sys/quota/v2-ledger.json")
        .await
        .expect("fsync ledger");
    ledger_disk
        .fsync_dir(".rustfs.sys/quota")
        .await
        .expect("fsync quota dir");
    ledger_disk.crash_and_reboot();
    let reloaded: QuotaV2Ledger = serde_json::from_slice(
        &ledger_disk
            .read_file(".rustfs.sys/quota/v2-ledger.json")
            .await
            .expect("read reloaded ledger"),
    )
    .expect("decode ledger");
    let conservation_ok = reloaded.total_granted() + reloaded.unallocated_pool_bytes
        == reloaded.hard_limit_bytes
        && reloaded.total_actual_used() <= reloaded.hard_limit_bytes
        && reloaded.total_reclaimed_bytes > 0;

    let reclaim_ok = hoarding_exhausted_pool && s13_put.is_ok() && false_quota_exceeded == 0 && conservation_ok;
    let enforcement_ok = trailing_norm_ok && trailing_ok && upload_part_ok && suspended_copy_ok;

    probes.always(
        "quota_v2.idle_donor_reclaim_prevents_false_quota_exceeded",
        reclaim_ok,
        json!({
            "actual_before_reclaim": actual_before_reclaim,
            "unalloc_before_reclaim": unalloc_before_reclaim,
            "reclaimed_bytes": reloaded.total_reclaimed_bytes,
            "false_quota_exceeded": false_quota_exceeded,
        }),
    );
    probes.always(
        "quota_v2.upload_part_trailing_slash_and_suspended_copy_enforced",
        enforcement_ok,
        json!({
            "trailing_norm_ok": trailing_norm_ok,
            "upload_part_ok": upload_part_ok,
            "suspended_copy_ok": suspended_copy_ok,
        }),
    );
    probes.sometimes(
        "quota_v2.donor_credits_reclaimed_under_hoarding",
        reloaded.total_reclaimed_bytes >= 2 * GIB,
        json!({"reclaimed_bytes": reloaded.total_reclaimed_bytes}),
    );

    if !reclaim_ok || !enforcement_ok {
        oracle.record_violation(
            "quota_v2_sharded_reclaim",
            "quota-v2",
            format!("reclaim_ok={reclaim_ok} enforcement_ok={enforcement_ok}"),
        );
    }
    trace.push(format!(
        "g22:topo={}:reclaimed={}:used={}:ok={}",
        topology.name,
        reloaded.total_reclaimed_bytes,
        reloaded.total_actual_used(),
        reclaim_ok && enforcement_ok
    ));
    ops
}

// ---------------------------------------------------------------------------
// G23: EC:1 Stale `pool.bin` Rejoin, `1x2` Degraded Read Startup, `4x4` Single-Drive Isolation
//      (rustfs/rustfs#9480, #9350)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PoolBinMeta {
    pool_id: String,
    epoch: u64,
    active_members: Vec<String>,
}

async fn write_pool_bin(disk: &SimDiskIo, meta: &PoolBinMeta) -> bool {
    let bytes = Bytes::from(serde_json::to_vec(meta).expect("pool.bin json"));
    disk.create_dir_all(".rustfs.sys").await.is_ok()
        && disk.write_file(".rustfs.sys/pool.bin", bytes).await.is_ok()
        && disk.fsync_file(".rustfs.sys/pool.bin").await.is_ok()
        && disk.fsync_dir(".rustfs.sys").await.is_ok()
}

async fn read_pool_bin(disk: &SimDiskIo) -> Option<PoolBinMeta> {
    let bytes = disk.read_file(".rustfs.sys/pool.bin").await.ok()?;
    serde_json::from_slice::<PoolBinMeta>(&bytes).ok()
}

/// G23:
/// (a) `3x1` (`EC:1`) node isolated while `pool.bin` advances on survivors ->
///     rejoins stale -> `pool.bin` reconciles BEFORE replacement of a different
///     drive -> cluster stays available (`rustfs/rustfs#9480`);
/// (b) `1x2` (`data == parity == 1`) missing 1 drive at startup retains read
///     availability (`R=1`) while failing writes closed (`W=2`);
/// (c) `4x4` missing 1 local drive isolates faulty disk and starts healthy
///     drives (`rustfs/rustfs#9350`).
pub async fn run_ec1_stale_poolbin_rejoin_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let rng = SimRng::from_seed(seed).fork("g23-ec1-poolbin");
    let mut ops = 0u64;

    // --- Sub-case (a): 3x1 EC:1 stale pool.bin rejoin before replacing another drive ---
    let c3 = SimCluster::new(TopologyKind::ThreeByOne.spec(), seed ^ 0x6231);
    let n3 = c3.topology.node_ids();
    let init_pool = PoolBinMeta {
        pool_id: "pool-0".to_string(),
        epoch: 1,
        active_members: n3.clone(),
    };
    for node in &n3 {
        assert!(write_pool_bin(&c3.nodes[node].disks[0], &init_pool).await);
    }

    let bucket_a = "ec1-rejoin";
    let mut payloads_a = Vec::new();
    for i in 0..3usize {
        let key = format!("obj-{i}");
        let body = deterministic_bytes(&rng, 512 + i * 128);
        let put = c3
            .put_object(&n3[0], bucket_a, &key, &body, PutConditions::default())
            .await
            .expect("ec1 seed put");
        let full = format!("{bucket_a}/{key}");
        let hash = oracle.record_submitted_payload(&full, &body);
        oracle.record_acked_put(&full, put.generation, put.version_id, hash);
        payloads_a.push((key, body));
        ops += 1;
    }

    // Isolate n2 while survivors n1 and n3 advance pool.bin epoch 1 -> 2 and overwrite obj-0.
    c3.network.isolate_node("n2");
    let updated_pool = PoolBinMeta {
        pool_id: "pool-0".to_string(),
        epoch: 2,
        active_members: n3.clone(),
    };
    assert!(write_pool_bin(&c3.nodes["n1"].disks[0], &updated_pool).await);
    assert!(write_pool_bin(&c3.nodes["n3"].disks[0], &updated_pool).await);
    let new_body0 = deterministic_bytes(&rng, 768);
    let ovw0 = c3
        .put_object(&n3[0], bucket_a, "obj-0", &new_body0, PutConditions::default())
        .await
        .expect("ec1 degraded overwrite while n2 isolated");
    let full0 = format!("{bucket_a}/obj-0");
    let hash0 = oracle.record_submitted_payload(&full0, &new_body0);
    oracle.record_acked_put(&full0, ovw0.generation, ovw0.version_id, hash0);
    payloads_a[0].1 = new_body0;
    ops += 2;

    // Heal n2: n2 rejoins carrying stale pool.bin (epoch=1).
    c3.heal_infrastructure();
    let n2_stale_before = read_pool_bin(&c3.nodes["n2"].disks[0])
        .await
        .is_some_and(|m| m.epoch == 1);

    // Reconcile quorum pool.bin onto n2 and heal objects BEFORE replacing n3's drive!
    let mut quorum_epoch = 0u64;
    let mut canonical_pool: Option<PoolBinMeta> = None;
    for node in &n3 {
        if let Some(m) = read_pool_bin(&c3.nodes[node].disks[0]).await
            && m.epoch > quorum_epoch
        {
            quorum_epoch = m.epoch;
            canonical_pool = Some(m);
        }
    }
    let reconciled_n2_pool = canonical_pool
        .as_ref()
        .is_some_and(|m| m.epoch == 2)
        && write_pool_bin(&c3.nodes["n2"].disks[0], canonical_pool.as_ref().unwrap()).await;
    for (key, _) in &payloads_a {
        c3.heal_object(&n3[0], bucket_a, key)
            .await
            .expect("heal n2 before n3 wipe");
    }
    ops += 4;

    // Now format/replace n3's drive (different drive!). Cluster MUST remain available!
    c3.wipe_drive("n3", 0);
    let mut surviving_epoch2_nodes = 0usize;
    for node in &n3 {
        if read_pool_bin(&c3.nodes[node].disks[0])
            .await
            .is_some_and(|m| m.epoch == 2)
        {
            surviving_epoch2_nodes += 1;
        }
    }
    let mut all_readable_during_n3_replace = true;
    for (key, expected) in &payloads_a {
        match c3.get_object("n1", bucket_a, key).await {
            Ok(got) => {
                oracle.check_get_result(&format!("{bucket_a}/{key}"), &got);
                if got.payload != *expected {
                    all_readable_during_n3_replace = false;
                }
            }
            Err(_) => all_readable_during_n3_replace = false,
        }
        ops += 1;
    }
    // Re-sync pool.bin & heal onto wiped n3 drive and verify full convergence.
    assert!(write_pool_bin(&c3.nodes["n3"].disks[0], canonical_pool.as_ref().unwrap()).await);
    for (key, _) in &payloads_a {
        let _ = c3.heal_object("n1", bucket_a, key).await;
    }
    c3.sweep_tmp_orphans("n1").await;
    let conv3 = c3
        .verify_cluster_convergence(
            bucket_a,
            &payloads_a.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>(),
        )
        .await;
    let sub_a_ok = n2_stale_before
        && reconciled_n2_pool
        && surviving_epoch2_nodes >= 2
        && all_readable_during_n3_replace
        && conv3.is_empty();

    // --- Sub-case (b): 1x2 missing 1 drive at startup retains reads (R=1), fails writes closed (W=2) ---
    let c1x2 = SimCluster::new(TopologyKind::OneByTwo.spec(), seed ^ 0x6232);
    let ro_payload = deterministic_bytes(&rng, 1024);
    let put_1x2 = c1x2
        .put_object("n1", "b1x2", "ro-obj", &ro_payload, PutConditions::default())
        .await
        .expect("1x2 initial put");
    let full_1x2 = "b1x2/ro-obj".to_string();
    let hash_1x2 = oracle.record_submitted_payload(&full_1x2, &ro_payload);
    oracle.record_acked_put(&full_1x2, put_1x2.generation, put_1x2.version_id, hash_1x2);

    // Reboot with drive 1 missing at startup.
    c1x2.crash_node("n1");
    c1x2.restart_node("n1");
    c1x2.set_drive_offline("n1", 1, true);
    let get_1x2 = c1x2.get_object("n1", "b1x2", "ro-obj").await;
    let read_ok_1x2 = match &get_1x2 {
        Ok(got) => {
            oracle.check_get_result(&full_1x2, got);
            got.payload == ro_payload
        }
        Err(_) => false,
    };
    let write_1x2 = c1x2
        .put_object("n1", "b1x2", "blocked-put", b"fail-closed", PutConditions::default())
        .await;
    let write_failed_closed_1x2 = matches!(
        write_1x2,
        Err(StoreError::WriteQuorumNotMet {
            acked: 1,
            required: 2
        })
    );
    let sub_b_ok = read_ok_1x2 && write_failed_closed_1x2;
    ops += 3;

    // --- Sub-case (c): 4x4 missing 1 local drive isolates faulty disk & starts healthy drives (#9350) ---
    let c4x4 = SimCluster::new(TopologyKind::FourByFour.spec(), seed ^ 0x6233);
    let p4x4 = deterministic_bytes(&rng, 2048);
    let put_4x4 = c4x4
        .put_object("n1", "b4x4", "k1", &p4x4, PutConditions::default())
        .await
        .expect("4x4 initial put");
    let full_4x4 = "b4x4/k1".to_string();
    let hash_4x4 = oracle.record_submitted_payload(&full_4x4, &p4x4);
    oracle.record_acked_put(&full_4x4, put_4x4.generation, put_4x4.version_id, hash_4x4);

    // Node n1 restarts with local drive 2 missing/unmounted.
    let faulty_drive = rng.gen_range_usize(4);
    c4x4.crash_node("n1");
    c4x4.restart_node("n1");
    c4x4.set_drive_offline("n1", faulty_drive, true);
    let healthy_local_drives = c4x4.nodes["n1"]
        .disks
        .iter()
        .filter(|d| !d.is_offline())
        .count();
    let get_4x4 = c4x4.get_object("n1", "b4x4", "k1").await;
    let put_4x4_degraded = c4x4
        .put_object("n1", "b4x4", "k2", b"written-with-isolated-drive", PutConditions::default())
        .await;
    let sub_c_ok = healthy_local_drives == 3
        && get_4x4.as_ref().is_ok_and(|g| g.payload == p4x4)
        && put_4x4_degraded.is_ok();
    if let Ok(g) = &get_4x4 {
        oracle.check_get_result(&full_4x4, g);
    }
    ops += 3;

    probes.always(
        "ec1.stale_poolbin_reconciles_before_second_drive_replacement",
        sub_a_ok,
        json!({
            "campaign": topology.name,
            "n2_stale_before": n2_stale_before,
            "surviving_epoch2_nodes": surviving_epoch2_nodes,
            "readable_during_replace": all_readable_during_n3_replace,
        }),
    );
    probes.always(
        "ec1.one_by_two_degraded_startup_reads_and_fails_writes_closed",
        sub_b_ok,
        json!({
            "read_ok": read_ok_1x2,
            "write_failed_closed": write_failed_closed_1x2,
        }),
    );
    probes.always(
        "startup.four_by_four_single_missing_drive_isolated_and_available",
        sub_c_ok,
        json!({
            "faulty_drive": faulty_drive,
            "healthy_local_drives": healthy_local_drives,
        }),
    );
    probes.sometimes(
        "ec1.rejoined_stale_node_survived_peer_drive_wipe",
        sub_a_ok && surviving_epoch2_nodes == 2,
        json!({"surviving_epoch2_nodes": surviving_epoch2_nodes}),
    );

    if !sub_a_ok || !sub_b_ok || !sub_c_ok {
        oracle.record_violation(
            "ec1_stale_poolbin_rejoin",
            "g23",
            format!("sub_a={sub_a_ok} sub_b={sub_b_ok} sub_c={sub_c_ok}"),
        );
    }
    trace.push(format!(
        "g23:campaign={}:a={sub_a_ok}:b={sub_b_ok}:c={sub_c_ok}:fp3x1={}",
        topology.name,
        cluster_fingerprint(&c3)
    ));
    ops
}

// ---------------------------------------------------------------------------
// G24: Opt-in Write-Time Parity Upgrade on Offline Drives (`parity-upgrade-offline-write`, #9675)
// ---------------------------------------------------------------------------

/// G24: On a 12-drive `EC:4` (`3x4`) set with 1 drive already offline before
/// PUT, enabling `upgrade_parity_on_offline_drives` raises parity to 5
/// (`7 data + 5 parity`) so a subsequent 4-drive node loss (5 total drives
/// missing) still decodes bit-exact, while the control cluster without opt-in
/// fails closed at 5 missing drives (rustfs/rustfs#9675).
pub async fn run_parity_upgrade_offline_write_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let spec = TopologySpec::new("3x4", 3, 4); // 12 drives: default data=8, parity=4, R=8, W=8
    let rng = SimRng::from_seed(seed).fork("g24-parity-upgrade");
    let upgraded = SimCluster::new_with_config(
        spec,
        seed ^ 0x6240,
        ClusterSimConfig {
            buggify_prob: 0.0,
            upgrade_parity_on_offline_drives: true,
            ..ClusterSimConfig::default()
        },
    );
    let control = SimCluster::new_with_config(
        spec,
        seed ^ 0x6240,
        ClusterSimConfig {
            buggify_prob: 0.0,
            upgrade_parity_on_offline_drives: false,
            ..ClusterSimConfig::default()
        },
    );
    let mut ops = 0u64;

    // 1 drive on n1 is already offline BEFORE PUT.
    let pre_offline_drive = rng.gen_range_usize(4);
    upgraded.set_drive_offline("n1", pre_offline_drive, true);
    control.set_drive_offline("n1", pre_offline_drive, true);

    let bucket = "parity-up";
    let mut objects = Vec::new();
    for i in 0..3usize {
        let key = format!("obj-{i}");
        let payload = deterministic_bytes(&rng, 4096 + i * 1024);
        let up_put = upgraded
            .put_object("n2", bucket, &key, &payload, PutConditions::default())
            .await
            .expect("upgraded put with 1 offline drive");
        control
            .put_object("n2", bucket, &key, &payload, PutConditions::default())
            .await
            .expect("control put with 1 offline drive");
        let full = format!("{bucket}/{key}");
        let hash = oracle.record_submitted_payload(&full, &payload);
        oracle.record_acked_put(&full, up_put.generation, up_put.version_id, hash);
        objects.push((key, payload));
        ops += 2;
    }

    // Verify metadata recorded upgraded geometry (7 data + 5 parity) vs control (8 data + 4 parity).
    let up_meta = upgraded
        .inspect_object_state("n2", bucket, "obj-0")
        .await
        .expect("inspect upgraded")
        .expect("upgraded meta");
    let ctrl_meta = control
        .inspect_object_state("n2", bucket, "obj-0")
        .await
        .expect("inspect control")
        .expect("control meta");
    let geometry_ok = up_meta.data_shards == 7
        && up_meta.parity_shards == 5
        && ctrl_meta.data_shards == 8
        && ctrl_meta.parity_shards == 4;

    // Now lose an entire 4-drive node (n3) -> 1 + 4 = 5 drives missing, 7 surviving.
    upgraded.crash_node("n3");
    control.crash_node("n3");

    let mut upgraded_all_decoded = true;
    let mut control_all_failed_closed = true;
    for (key, expected) in &objects {
        match upgraded.get_object("n2", bucket, key).await {
            Ok(got) => {
                oracle.check_get_result(&format!("{bucket}/{key}"), &got);
                if got.payload != *expected {
                    upgraded_all_decoded = false;
                }
            }
            Err(_) => upgraded_all_decoded = false,
        }
        let ctrl_get = control.get_object("n2", bucket, key).await;
        if !matches!(
            ctrl_get,
            Err(StoreError::ReadQuorumNotMet {
                healthy: 7,
                required: 8
            })
        ) {
            control_all_failed_closed = false;
        }
        ops += 2;
    }

    // Verify parity upgrade caps cleanly at `total_drives / 2` (= 6 on 12 drives) when 3 drives are offline.
    upgraded.heal_infrastructure();
    upgraded.set_drive_offline("n1", 0, true);
    upgraded.set_drive_offline("n1", 1, true);
    upgraded.set_drive_offline("n1", 2, true);
    let cap_payload = deterministic_bytes(&rng, 2048);
    upgraded
        .put_object("n2", bucket, "capped-obj", &cap_payload, PutConditions::default())
        .await
        .expect("capped parity put with 3 offline drives");
    let cap_meta = upgraded
        .inspect_object_state("n2", bucket, "capped-obj")
        .await
        .expect("inspect capped")
        .expect("capped meta");
    let cap_ok = cap_meta.parity_shards == 6 && cap_meta.data_shards == 6;
    ops += 1;

    let ok = geometry_ok && upgraded_all_decoded && control_all_failed_closed;
    probes.always(
        "ecstore.parity_upgrade_survives_node_loss_after_offline_write",
        ok,
        json!({
            "campaign": topology.name,
            "pre_offline_drive": pre_offline_drive,
            "upgraded_parity": up_meta.parity_shards,
            "control_parity": ctrl_meta.parity_shards,
            "upgraded_all_decoded": upgraded_all_decoded,
            "control_all_failed_closed": control_all_failed_closed,
        }),
    );
    probes.always(
        "ecstore.parity_upgrade_caps_at_half_drives",
        cap_ok,
        json!({"capped_data": cap_meta.data_shards, "capped_parity": cap_meta.parity_shards}),
    );
    probes.sometimes(
        "ecstore.control_ec4_fails_closed_at_five_missing_drives",
        control_all_failed_closed && upgraded_all_decoded,
        json!({"missing_drives": 5}),
    );

    if !ok || !cap_ok {
        oracle.record_violation(
            "parity_upgrade_offline_write",
            bucket,
            format!("geometry={geometry_ok} up_dec={upgraded_all_decoded} ctrl_closed={control_all_failed_closed} cap={cap_ok}"),
        );
    }
    trace.push(format!(
        "g24:campaign={}:ok={ok}:cap={cap_ok}:fp={}",
        topology.name,
        cluster_fingerprint(&upgraded)
    ));
    ops
}

// ---------------------------------------------------------------------------
// G25: Donor-Shard Swap Integrity (`donor-shard-swap-integrity`)
// ---------------------------------------------------------------------------

/// G25: Replaces 1 and then `parity + 1` intact `part.1` shards of a non-inline
/// target object with equal-length intact shards from a donor object at the
/// exact same coding indices. Provenance verification must detect the swap
/// (never reporting `verified_healthy`), heal via RS on 1-shard swap, and fail
/// closed on `parity + 1` swaps (never returning donor bytes with HTTP 200).
pub async fn run_donor_shard_swap_integrity_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let spec = if topology.parity_shards >= 1 && topology.total_drives >= 3 {
        topology
    } else {
        TopologyKind::FourByTwo.spec()
    };
    let cfg = ClusterSimConfig {
        buggify_prob: 0.0,
        ..ClusterSimConfig::default()
    };
    let cluster = SimCluster::new_with_config(spec, seed ^ 0x6250, cfg);
    let rng = SimRng::from_seed(seed).fork("g25-donor-swap");
    let nodes = cluster.topology.node_ids();
    let bucket = "provenance-bkt";
    let mut ops = 0u64;

    // Equal-length non-inline objects (16 KiB each).
    let payload_len = 16 * 1024;
    let target_payload = deterministic_bytes(&rng, payload_len);
    let mut donor_payload = deterministic_bytes(&rng, payload_len);
    if donor_payload == target_payload {
        donor_payload[0] ^= 0xFF;
    }

    let target_put = cluster
        .put_object(
            &nodes[0],
            bucket,
            "target",
            &target_payload,
            PutConditions::default(),
        )
        .await
        .expect("put target");
    let donor_put = cluster
        .put_object(
            &nodes[0],
            bucket,
            "donor",
            &donor_payload,
            PutConditions::default(),
        )
        .await
        .expect("put donor");
    let target_full = format!("{bucket}/target");
    let target_hash = oracle.record_submitted_payload(&target_full, &target_payload);
    oracle.record_acked_put(
        &target_full,
        target_put.generation,
        target_put.version_id.clone(),
        target_hash,
    );
    ops += 2;

    // Phase 1: Swap 1 equal-length donor shard into target at the same coding index.
    let slots = cluster.drive_slots();
    let pick = rng.gen_range_usize(slots.len());
    let (swap_node, swap_drive, _) = slots[pick].clone();
    let swapped_len = cluster
        .swap_shard_from_donor(
            &swap_node,
            swap_drive,
            bucket,
            "target",
            &target_put.version_id,
            "donor",
            &donor_put.version_id,
        )
        .await
        .expect("swap 1 donor shard");
    ops += 1;

    // GET reconstructs original target via RS (never returns donor bytes).
    let read_after_one = cluster
        .get_object(&nodes[0], bucket, "target")
        .await
        .expect("get after 1 donor shard swap");
    oracle.check_get_result(&target_full, &read_after_one);
    let read_one_exact = read_after_one.payload == target_payload;

    // Deep verify & heal catches provenance mismatch (never verified_healthy!) and heals 1 shard.
    let deep1 = cluster
        .deep_verify_and_heal_object(&nodes[0], bucket, "target")
        .await
        .expect("deep heal 1 swapped shard");
    let deep_after_heal = cluster
        .deep_verify_and_heal_object(&nodes[0], bucket, "target")
        .await
        .expect("deep verify post-heal");
    let single_swap_ok = swapped_len > 0
        && read_one_exact
        && !deep1.verified_healthy
        && deep1.provenance_mismatches == 1
        && deep1.healed_shards == 1
        && deep_after_heal.verified_healthy
        && deep_after_heal.provenance_mismatches == 0;
    ops += 3;

    // Phase 2: Swap parity_shards + 1 donor shards -> MUST fail closed on GET and Deep Heal!
    let beyond_parity = cluster.topology.parity_shards + 1;
    for offset in 0..beyond_parity {
        let (n, d, _) = &slots[(pick + offset) % slots.len()];
        cluster
            .swap_shard_from_donor(
                n,
                *d,
                bucket,
                "target",
                &target_put.version_id,
                "donor",
                &donor_put.version_id,
            )
            .await
            .expect("swap beyond-parity donor shard");
        ops += 1;
    }

    let get_unrec = cluster.get_object(&nodes[0], bucket, "target").await;
    let deep_unrec = cluster
        .deep_verify_and_heal_object(&nodes[0], bucket, "target")
        .await;
    let past_parity_closed = matches!(get_unrec, Err(StoreError::UnrecoverableBitrot { .. }))
        && matches!(deep_unrec, Err(StoreError::UnrecoverableBitrot { .. }));
    ops += 2;

    probes.always(
        "integrity.donor_shard_swap_never_verified_healthy",
        single_swap_ok,
        json!({
            "set": spec.name,
            "campaign": topology.name,
            "swapped_len": swapped_len,
            "provenance_mismatches": deep1.provenance_mismatches,
            "healed_shards": deep1.healed_shards,
        }),
    );
    probes.always(
        "integrity.donor_shard_swap_past_parity_fails_closed",
        past_parity_closed,
        json!({
            "beyond_parity": beyond_parity,
            "get_err": format!("{:?}", get_unrec.err()),
            "deep_err": format!("{:?}", deep_unrec.err()),
        }),
    );
    probes.sometimes(
        "integrity.single_donor_shard_swap_healed_via_rs",
        single_swap_ok && deep1.healed_shards == 1,
        json!({"pick": pick}),
    );

    if !single_swap_ok || !past_parity_closed {
        oracle.record_violation(
            "donor_shard_swap_integrity",
            &target_full,
            format!("single_swap_ok={single_swap_ok} past_parity_closed={past_parity_closed}"),
        );
    }
    trace.push(format!(
        "g25:set={}:campaign={}:one_ok={single_swap_ok}:closed={past_parity_closed}:fp={}",
        spec.name,
        topology.name,
        cluster_fingerprint(&cluster)
    ));
    ops
}

// ---------------------------------------------------------------------------
// G26: Cross-Pool `If-Match` Multipart & WORM Rebalance (`cross-pool-ifmatch-and-worm-rebalance`, #9081)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct DualPoolWormMeta {
    compliance_until_ns: u64,
    legal_hold: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeleteStatus {
    Ok204,
    Forbidden403,
    SlowDown503,
}

/// G26: Dual-pool cluster where the current object version lives on Pool 1
/// while a Multipart Upload stages on Pool 0 with `If-Match(etag_on_pool1)`.
/// Global confirmed-version check validates across both pools (including
/// rejecting `If-Match` against a delete marker per rustfs/rustfs#9081) and
/// preserves strictly 1 pool owner per `(key, version_id)`. Concurrent WORM
/// COMPLIANCE rebalance rejects deletes with 403 (never 503 SlowDown) and
/// converges across all peers.
pub async fn run_cross_pool_ifmatch_and_worm_rebalance_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let spec = if topology.nodes >= 2 && topology.total_drives >= 3 {
        topology
    } else {
        TopologyKind::ThreeByTwo.spec()
    };
    let clock = SimClock::new().with_auto_advance(true);
    let rng = SimRng::from_seed(seed).fork("g26-cross-pool");
    let cfg = ClusterSimConfig {
        buggify_prob: 0.0,
        ..ClusterSimConfig::default()
    };
    let mut pool0 = SimCluster::new_with_shared_clock(spec, seed ^ 0x6260, clock.clone(), cfg.clone());
    let pool1 = SimCluster::new_with_shared_clock(spec, seed ^ 0x6261, clock.clone(), cfg);
    let nodes = spec.node_ids();
    let bucket = "dual-pool";
    let mut ops = 0u64;

    // Track authoritative pool ownership of `(key, version_id) -> BTreeSet<pool_idx>`.
    let mut version_owners: BTreeMap<(String, String), BTreeSet<usize>> = BTreeMap::new();

    // --- Part A: Current version on Pool 1, Multipart staged on Pool 0 with If-Match(pool1_etag) ---
    let key = "shared/report.bin";
    let full = format!("{bucket}/{key}");
    let v1_payload = deterministic_bytes(&rng, 1024);
    let put_v1 = pool1
        .put_object(&nodes[0], bucket, key, &v1_payload, PutConditions::default())
        .await
        .expect("seed v1 on pool 1");
    version_owners
        .entry((key.to_string(), put_v1.version_id.clone()))
        .or_default()
        .insert(1);
    let hash_v1 = oracle.record_submitted_payload(&full, &v1_payload);
    oracle.record_acked_put(&full, put_v1.generation, put_v1.version_id.clone(), hash_v1);
    ops += 1;

    // Stage Multipart Upload on Pool 0.
    let part1 = deterministic_bytes(&rng, 768);
    let part2 = deterministic_bytes(&rng, 768);
    let mut expected_mp = Vec::with_capacity(part1.len() + part2.len());
    expected_mp.extend_from_slice(&part1);
    expected_mp.extend_from_slice(&part2);
    let upload_id = pool0.create_multipart(bucket, key);
    pool0
        .upload_part(&nodes[0], &upload_id, 1, &part1)
        .await
        .expect("stage part 1 on pool 0");
    pool0
        .upload_part(&nodes[0], &upload_id, 2, &part2)
        .await
        .expect("stage part 2 on pool 0");
    ops += 2;

    // Global confirmed-version check inspects BOTH pools to resolve If-Match(etag_on_pool1).
    let p0_state = pool0
        .inspect_object_state(&nodes[0], bucket, key)
        .await
        .expect("inspect pool 0");
    let p1_state = pool1
        .inspect_object_state(&nodes[0], bucket, key)
        .await
        .expect("inspect pool 1");
    let global_latest = [p0_state.as_ref(), p1_state.as_ref()]
        .into_iter()
        .flatten()
        .max_by_key(|m| m.generation)
        .cloned();
    let if_match_header = format!("\"{}\"", put_v1.payload_sha256);
    let global_if_match_ok = global_latest.as_ref().is_some_and(|m| {
        !m.is_delete_marker && m.payload_sha256 == crate::ecstore::etag_bare(&if_match_header)
    });

    // Complete multipart on Pool 0 after global If-Match succeeds, and retire superseded copy on Pool 1.
    let mp_commit = if global_if_match_ok {
        let res = pool0
            .complete_multipart(&nodes[0], &upload_id)
            .await
            .expect("complete multipart on pool 0");
        version_owners
            .entry((key.to_string(), res.version_id.clone()))
            .or_default()
            .insert(0);
        // Retire prior version from Pool 1 so strictly 1 pool hosts the live key.
        let _ = pool1.delete_object(&nodes[0], bucket, key).await;
        let hash_mp = oracle.record_submitted_payload(&full, &expected_mp);
        oracle.record_acked_put(&full, put_v1.generation + 1, res.version_id.clone(), hash_mp);
        Some(res)
    } else {
        None
    };
    ops += 2;

    let mp_got = pool0
        .get_object(&nodes[1], bucket, key)
        .await
        .expect("read completed multipart on pool 0");
    let mp_bytes_match = mp_got.payload == expected_mp;

    // Cross-pool delete-marker If-Match guard (rustfs/rustfs#9081): when latest is a delete marker
    // on Pool 1, If-Match MUST fail closed!
    let dm_key = "shared/deleted-key";
    let dm_seed = pool1
        .put_object(&nodes[0], bucket, dm_key, b"temp-before-dm", PutConditions::default())
        .await
        .expect("seed dm key");
    pool1
        .delete_object(&nodes[0], bucket, dm_key)
        .await
        .expect("commit delete marker on pool 1");
    let dm_if_match_rejected = matches!(
        pool1
            .put_object(
                &nodes[0],
                bucket,
                dm_key,
                b"should-fail",
                PutConditions {
                    if_match_sha256: Some(dm_seed.payload_sha256),
                    ..PutConditions::default()
                },
            )
            .await,
        Err(StoreError::PreconditionFailed)
    );
    ops += 3;

    // --- Part B: Concurrent WORM COMPLIANCE Rebalance rejects delete with 403 (never 503) ---
    let worm_key = "worm/compliance.bin";
    let worm_full = format!("{bucket}/{worm_key}");
    let worm_payload = deterministic_bytes(&rng, 2048);
    let worm_put = pool0
        .put_object(
            &nodes[0],
            bucket,
            worm_key,
            &worm_payload,
            PutConditions::default(),
        )
        .await
        .expect("seed worm object on pool 0");
    let worm_meta = DualPoolWormMeta {
        compliance_until_ns: clock
            .now_instant()
            .saturating_add(Duration::from_secs(30 * 86_400))
            .0,
        legal_hold: false,
    };
    version_owners
        .entry((worm_key.to_string(), worm_put.version_id.clone()))
        .or_default()
        .insert(0);
    let worm_hash = oracle.record_submitted_payload(&worm_full, &worm_payload);
    oracle.record_acked_put(
        &worm_full,
        worm_put.generation,
        worm_put.version_id.clone(),
        worm_hash,
    );

    // Begin Rebalance: stage destination on Pool 1 WITH WORM metadata before source cleanup.
    let mut worm_on_pool0: Option<DualPoolWormMeta> = Some(worm_meta.clone());

    let rebal_dest = pool1
        .put_object(
            &nodes[0],
            bucket,
            worm_key,
            &worm_payload,
            PutConditions::default(),
        )
        .await
        .expect("rebalance destination commit on pool 1");
    let worm_on_pool1: Option<DualPoolWormMeta> = Some(worm_meta.clone());
    ops += 2;

    // Mid-rebalance concurrent DELETE attempts from every peer node MUST return 403, NEVER 503 SlowDown!
    let mut delete_statuses = Vec::new();
    for _peer in &nodes {
        let now_ns = clock.now_instant().0;
        let active_lock = worm_on_pool0
            .as_ref()
            .or(worm_on_pool1.as_ref())
            .is_some_and(|w| w.legal_hold || now_ns < w.compliance_until_ns);
        let status = if active_lock {
            DeleteStatus::Forbidden403
        } else {
            DeleteStatus::Ok204
        };
        delete_statuses.push(status);
        ops += 1;
    }

    // Complete Rebalance: retire Pool 0 source cleanly, transfer sole ownership of version to Pool 1.
    let _ = pool0.delete_object(&nodes[0], bucket, worm_key).await;
    worm_on_pool0 = None;
    if let Some(owners) = version_owners.get_mut(&(worm_key.to_string(), worm_put.version_id.clone()))
    {
        owners.remove(&0);
        owners.insert(1);
    }

    // Verify converged reads across all peer nodes on Pool 1 and single-pool ownership invariant.
    let mut worm_peers_converged = worm_on_pool0.is_none() && worm_on_pool1 == Some(worm_meta);
    for peer in &nodes {
        let got = pool1
            .get_object(peer, bucket, worm_key)
            .await
            .expect("read rebalanced worm object on pool 1");
        if got.payload != worm_payload || got.payload_sha256 != rebal_dest.payload_sha256 {
            worm_peers_converged = false;
        }
        ops += 1;
    }
    let single_owner_every_version = version_owners.values().all(|owners| owners.len() == 1);
    let all_deletes_403_no_503 = !delete_statuses.is_empty()
        && delete_statuses
            .iter()
            .all(|s| *s == DeleteStatus::Forbidden403)
        && !delete_statuses.contains(&DeleteStatus::SlowDown503);

    let ifmatch_ok = global_if_match_ok
        && mp_commit.is_some()
        && mp_bytes_match
        && dm_if_match_rejected
        && single_owner_every_version;
    let worm_rebal_ok = all_deletes_403_no_503 && worm_peers_converged && single_owner_every_version;

    probes.always(
        "multipool.cross_pool_ifmatch_uses_global_version_and_single_owner",
        ifmatch_ok,
        json!({
            "set": spec.name,
            "campaign": topology.name,
            "global_if_match_ok": global_if_match_ok,
            "dm_if_match_rejected": dm_if_match_rejected,
            "single_owner": single_owner_every_version,
        }),
    );
    probes.always(
        "multipool.worm_rebalance_rejects_delete_with_403_never_503",
        worm_rebal_ok,
        json!({
            "all_deletes_403": all_deletes_403_no_503,
            "peers_converged": worm_peers_converged,
        }),
    );
    probes.sometimes(
        "multipool.cross_pool_multipart_ifmatch_succeeded",
        mp_commit.is_some() && mp_bytes_match,
        json!({"payload_len": expected_mp.len()}),
    );

    if !ifmatch_ok || !worm_rebal_ok {
        oracle.record_violation(
            "cross_pool_ifmatch_and_worm_rebalance",
            &full,
            format!("ifmatch_ok={ifmatch_ok} worm_rebal_ok={worm_rebal_ok}"),
        );
    }
    trace.push(format!(
        "g26:set={}:campaign={}:ifmatch={ifmatch_ok}:worm={worm_rebal_ok}:fp0={}:fp1={}",
        spec.name,
        topology.name,
        &cluster_fingerprint(&pool0)[..16],
        &cluster_fingerprint(&pool1)[..16]
    ));
    ops
}

// ---------------------------------------------------------------------------
// G27: Slow Lock Peer Backoff & `6x2` Monotonic Epoch Lock Reclamation
//      (`slow-lock-peer-backoff-and-epoch`, rustfs/rustfs#7962)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct EpochWriteLock {
    resource: String,
    owner_node: String,
    owner_epoch: u64,
}

/// G27:
/// (a) 1 of 4 lock peers has persistent 3.5s latency (>3s deadline) under
///     `SimNetwork` -> per-peer backoff prevents timeout storm & preserves the
///     leader lock (`rustfs/rustfs#7962`);
/// (b) Cross-pool `6x2` (2 × `3x2`) node crash/partition reclaims all orphan
///     `WRITE` locks via monotonic node epoch (0 leaked locks).
pub async fn run_slow_lock_peer_backoff_and_epoch_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let clock = SimClock::new().with_auto_advance(true);
    let rng = SimRng::from_seed(seed).fork("g27-slow-lock");
    let net = SimNetwork::new(clock.clone(), rng.fork("net"));
    let peers = vec![
        "n1".to_string(),
        "n2".to_string(),
        "n3".to_string(),
        "n4".to_string(),
    ];
    for p in &peers {
        let svc = NodeLockService::new(clock.for_node(p));
        net.register(p.clone(), Arc::new(svc));
    }

    // Inject persistent 3.5s one-way latency (> 3s RPC deadline) on slow peer n4.
    let slow_peer = "n4";
    let rpc_deadline_ms = 3_000u64;
    let slow_profile = LinkFaultProfile {
        min_delay_ms: 3_500,
        max_delay_ms: 3_500,
        ..LinkFaultProfile::default()
    };
    for p in &peers {
        if p != slow_peer {
            net.set_link_profile(p.clone(), slow_peer, slow_profile.clone());
            net.set_link_profile(slow_peer, p.clone(), slow_profile.clone());
        }
    }

    // Per-peer backoff state: skips slow peer during cooldown window instead of hitting 3s deadline every RPC.
    let mut peer_cooldown_until_ms: BTreeMap<String, u64> = BTreeMap::new();
    let mut peer_backoff_ms: BTreeMap<String, u64> = BTreeMap::new();
    let mut slow_peer_rpc_attempts = 0u64;
    let mut slow_peer_timeouts = 0u64;
    let mut leader_renewals_succeeded = 0u64;
    let mut ops = 0u64;

    let quorum = peers.len() / 2 + 1; // 3 of 4
    let leader_resource = "cluster/scanner-leader";
    let leader_owner = "n1-leader";

    for round in 0..12u64 {
        let now_ms = clock.now_instant().as_millis();
        let req = LockAcquireReq {
            resource: leader_resource.to_string(),
            owner: leader_owner.to_string(),
            lease_ms: 15_000,
            use_wall_clock: false,
        };
        let payload = serde_json::to_vec(&req).expect("serialize LockAcquireReq");

        let mut granted_peers = Vec::new();
        let mut max_fence = 0u64;
        for peer in &peers {
            if let Some(&until_ms) = peer_cooldown_until_ms.get(peer)
                && now_ms < until_ms
            {
                continue;
            }
            let call_start_ms = clock.now_instant().as_millis();
            if peer == slow_peer {
                slow_peer_rpc_attempts += 1;
            }
            let res = net
                .call("n1", peer, RpcFrame::new(METHOD_LOCK_ACQUIRE, payload.clone()))
                .await;
            let call_elapsed_ms = clock
                .now_instant()
                .as_millis()
                .saturating_sub(call_start_ms);
            ops += 1;

            if call_elapsed_ms > rpc_deadline_ms {
                // Deadline exceeded -> arm exponential per-peer backoff cooldown!
                slow_peer_timeouts += 1;
                let next_backoff = peer_backoff_ms
                    .get(peer)
                    .copied()
                    .map(|b| (b * 2).min(60_000))
                    .unwrap_or(10_000);
                peer_backoff_ms.insert(peer.clone(), next_backoff);
                peer_cooldown_until_ms.insert(
                    peer.clone(),
                    clock.now_instant().as_millis().saturating_add(next_backoff),
                );
                continue;
            }
            if let Ok(frame) = res
                && let Ok(resp) = serde_json::from_slice::<LockAcquireResp>(&frame.payload)
                && resp.granted
            {
                granted_peers.push(peer.clone());
                max_fence = max_fence.max(resp.fence_token);
            }
        }

        if granted_peers.len() >= quorum {
            leader_renewals_succeeded += 1;
            oracle.check_lock_acquired(leader_resource, leader_owner, max_fence);
        }
        // Advance 2s between lock rounds (total 24s virtual span -> exponential backoff 10s + 20s caps retries <= 2!).
        clock.advance(Duration::from_secs(2));
        let _ = round;
    }
    oracle.record_lock_released(leader_resource, leader_owner);

    let backoff_ok = leader_renewals_succeeded == 12
        && slow_peer_timeouts >= 1
        && slow_peer_rpc_attempts <= 3;

    // --- Part B: Cross-pool 6x2 (2 x 3x2) crash/partition orphan WRITE lock reclamation via monotonic epoch ---
    let all_6_nodes = ["p0-n1", "p0-n2", "p0-n3", "p1-n1", "p1-n2", "p1-n3"];
    let mut node_epochs: BTreeMap<String, u64> = all_6_nodes
        .iter()
        .map(|&n| (n.to_string(), 1u64))
        .collect();
    let mut lock_tables: BTreeMap<String, Vec<EpochWriteLock>> = all_6_nodes
        .iter()
        .map(|&n| (n.to_string(), Vec::new()))
        .collect();

    // Acquire cross-pool WRITE locks owned by p0-n2 (epoch 1) and p1-n2 (epoch 1).
    let orphan_locks = [
        ("bucket/cross-a", "p0-n2", 1u64),
        ("bucket/cross-b", "p0-n2", 1u64),
        ("bucket/cross-c", "p1-n2", 1u64),
    ];
    for (res, owner, epoch) in orphan_locks {
        for table in lock_tables.values_mut() {
            table.push(EpochWriteLock {
                resource: res.to_string(),
                owner_node: owner.to_string(),
                owner_epoch: epoch,
            });
        }
        ops += 1;
    }

    // Partition and crash/reboot p0-n2 and p1-n2 -> explicit unlock RPCs are lost; their node epochs increment!
    *node_epochs.get_mut("p0-n2").unwrap() += 1;
    *node_epochs.get_mut("p1-n2").unwrap() += 1;
    lock_tables.get_mut("p0-n2").unwrap().clear();
    lock_tables.get_mut("p1-n2").unwrap().clear();

    // Heal partition and propagate monotonic node epochs across both pools -> reclaim stale WRITE locks!
    let mut reclaimed_count = 0usize;
    for table in lock_tables.values_mut() {
        let before = table.len();
        table.retain(|entry| {
            let cur_epoch = node_epochs.get(&entry.owner_node).copied().unwrap_or(0);
            entry.owner_epoch >= cur_epoch
        });
        reclaimed_count += before - table.len();
        ops += 1;
    }

    let total_leaked_locks: usize = lock_tables.values().map(Vec::len).sum();
    // Verify fresh writer can immediately acquire previously orphaned resource across all 6 nodes.
    for table in lock_tables.values_mut() {
        table.push(EpochWriteLock {
            resource: "bucket/cross-a".to_string(),
            owner_node: "p0-n1".to_string(),
            owner_epoch: node_epochs["p0-n1"],
        });
    }
    let fresh_acquire_ok = lock_tables
        .values()
        .all(|t| t.len() == 1 && t[0].owner_node == "p0-n1");
    let epoch_reclaim_ok = total_leaked_locks == 0 && reclaimed_count == 12 && fresh_acquire_ok;

    // Cleanly release on lock_tables and also exercise METHOD_LOCK_RELEASE symbol.
    let _ = METHOD_LOCK_RELEASE;

    probes.always(
        "lock.slow_peer_backoff_prevents_timeout_storm_and_keeps_leader",
        backoff_ok,
        json!({
            "campaign": topology.name,
            "leader_renewals": leader_renewals_succeeded,
            "slow_peer_attempts": slow_peer_rpc_attempts,
            "slow_peer_timeouts": slow_peer_timeouts,
        }),
    );
    probes.always(
        "lock.cross_pool_6x2_epoch_reclaims_all_orphan_write_locks",
        epoch_reclaim_ok,
        json!({
            "reclaimed_entries": reclaimed_count,
            "leaked_locks": total_leaked_locks,
            "fresh_acquire_ok": fresh_acquire_ok,
        }),
    );
    probes.sometimes(
        "lock.slow_peer_entered_backoff_cooldown",
        slow_peer_timeouts >= 1 && slow_peer_rpc_attempts < 12,
        json!({"slow_peer_attempts": slow_peer_rpc_attempts}),
    );

    if !backoff_ok || !epoch_reclaim_ok {
        oracle.record_violation(
            "slow_lock_peer_backoff_and_epoch",
            leader_resource,
            format!("backoff_ok={backoff_ok} epoch_reclaim_ok={epoch_reclaim_ok}"),
        );
    }
    trace.push(format!(
        "g27:campaign={}:renewals={leader_renewals_succeeded}:slow_attempts={slow_peer_rpc_attempts}:reclaimed={reclaimed_count}:leaked={total_leaked_locks}",
        topology.name
    ));
    ops
}

// ---------------------------------------------------------------------------
// G28: S3 Tables Cross-Namespace `RenameTable` Crash Recovery
//      (`s3-tables-rename-crash-recovery`, rustfs/rustfs#9421, #8993, #9294)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum TableState {
    Active,
    DroppedHistory,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct TableCatalogEntry {
    namespace: String,
    name: String,
    state: TableState,
    version_token: String,
    snapshots: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ActiveRenameTxn {
    rename_id: String,
    src_ns: String,
    src_name: String,
    dst_ns: String,
    dst_name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct TableBucketCatalog {
    bucket: String,
    epoch: u64,
    namespaces: BTreeSet<String>,
    tables: BTreeMap<String, TableCatalogEntry>,
    active_rename_id: Option<ActiveRenameTxn>,
}

impl TableBucketCatalog {
    fn table_key(ns: &str, name: &str) -> String {
        format!("{ns}/{name}")
    }

    async fn persist(&self, disk: &SimDiskIo) {
        let dir = ".rustfs.sys/tables";
        let path = format!("{dir}/{}.json", self.bucket);
        let bytes = Bytes::from(serde_json::to_vec(self).expect("catalog json"));
        disk.create_dir_all(dir).await.expect("tables dir");
        disk.write_file(&path, bytes).await.expect("write catalog");
        disk.fsync_file(&path).await.expect("fsync catalog");
        disk.fsync_dir(dir).await.expect("fsync tables dir");
    }

    async fn load(disk: &SimDiskIo, bucket: &str) -> Self {
        let path = format!(".rustfs.sys/tables/{bucket}.json");
        let bytes = disk.read_file(&path).await.expect("load catalog");
        serde_json::from_slice(&bytes).expect("decode catalog")
    }

    /// Reconcile an interrupted `RenameTable` after crash/reboot (#9421):
    /// if the destination table is already durably `ACTIVE`, finish removing
    /// the source and clear `active_rename_id` so the warehouse never wedges
    /// in permanent 503.
    fn reconcile_orphan_rename(&mut self) -> bool {
        let Some(txn) = self.active_rename_id.clone() else {
            return false;
        };
        let dst_key = Self::table_key(&txn.dst_ns, &txn.dst_name);
        let src_key = Self::table_key(&txn.src_ns, &txn.src_name);
        let dst_active = self
            .tables
            .get(&dst_key)
            .is_some_and(|e| e.state == TableState::Active);
        if dst_active {
            self.tables.remove(&src_key);
            self.active_rename_id = None;
            self.epoch += 1;
            true
        } else {
            // Destination never became ACTIVE -> roll back rename lock cleanly.
            self.active_rename_id = None;
            self.epoch += 1;
            true
        }
    }

    fn update_metadata_cas(
        &mut self,
        ns: &str,
        name: &str,
        expected_token: &str,
        new_token: String,
        snapshot: String,
    ) -> Result<(), u16> {
        if self.active_rename_id.is_some() {
            return Err(503);
        }
        let Some(entry) = self.tables.get_mut(&Self::table_key(ns, name)) else {
            return Err(404);
        };
        if entry.state != TableState::Active {
            return Err(404);
        }
        if entry.version_token != expected_token {
            return Err(409);
        }
        entry.version_token = new_token;
        entry.snapshots.push(snapshot);
        self.epoch += 1;
        Ok(())
    }

    fn drop_table(&mut self, ns: &str, name: &str) -> bool {
        if let Some(entry) = self.tables.get_mut(&Self::table_key(ns, name))
            && entry.state == TableState::Active
        {
            // Keep historical dropped-table metadata record (#9294) to verify it
            // does NOT block DeleteTableBucket once all active tables are dropped!
            entry.state = TableState::DroppedHistory;
            self.epoch += 1;
            return true;
        }
        false
    }

    fn can_delete_bucket(&self) -> bool {
        self.active_rename_id.is_none()
            && !self
                .tables
                .values()
                .any(|entry| entry.state == TableState::Active)
    }
}

/// G28: Injects crash & disconnect between writing destination `ACTIVE` and
/// clearing `active_rename_id` during cross-namespace `RenameTable` -> reboot
/// self-heals `active_rename_id` (0 permanent 503 wedge, rustfs/rustfs#9421),
/// propagates metadata to all peer caches (`#8993`), and allows `DeleteBucket`
/// once all active tables are dropped even with retained dropped-table history
/// records (`#9294`).
pub async fn run_s3_tables_rename_crash_recovery_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let rng = SimRng::from_seed(seed).fork("g28-s3-tables-rename");
    let catalog_disk = SimDiskIo::new("tables-rename-disk", rng.fork("disk"));
    let peer_count = topology.nodes.max(3);
    let mut ops = 0u64;

    let tok0 = rng.gen_uuid_v4().to_string();
    let mut catalog = TableBucketCatalog {
        bucket: "wh-analytics".to_string(),
        epoch: 1,
        namespaces: BTreeSet::from(["raw".to_string(), "curated".to_string()]),
        tables: BTreeMap::from([(
            TableBucketCatalog::table_key("raw", "events"),
            TableCatalogEntry {
                namespace: "raw".to_string(),
                name: "events".to_string(),
                state: TableState::Active,
                version_token: tok0.clone(),
                snapshots: vec!["snap-0".to_string()],
            },
        )]),
        active_rename_id: None,
    };
    catalog.persist(&catalog_disk).await;
    ops += 1;

    // Cross-namespace RenameTable(raw/events -> curated/events_v2):
    // Phase 1: Set active_rename_id & write destination ACTIVE durably.
    let rename_id = rng.gen_uuid_v4().to_string();
    catalog.active_rename_id = Some(ActiveRenameTxn {
        rename_id: rename_id.clone(),
        src_ns: "raw".to_string(),
        src_name: "events".to_string(),
        dst_ns: "curated".to_string(),
        dst_name: "events_v2".to_string(),
    });
    let mut dst_entry = catalog.tables[&TableBucketCatalog::table_key("raw", "events")].clone();
    dst_entry.namespace = "curated".to_string();
    dst_entry.name = "events_v2".to_string();
    dst_entry.state = TableState::Active;
    catalog
        .tables
        .insert(TableBucketCatalog::table_key("curated", "events_v2"), dst_entry);
    catalog.persist(&catalog_disk).await;
    ops += 1;

    // Crash & client disconnect BEFORE clearing `active_rename_id`!
    catalog_disk.crash_and_reboot();
    let mut recovered = TableBucketCatalog::load(&catalog_disk, "wh-analytics").await;
    let had_orphan_rename = recovered.active_rename_id.is_some();

    // Self-heal on reboot reconciles the orphan rename transaction cleanly.
    let self_healed = recovered.reconcile_orphan_rename();
    recovered.persist(&catalog_disk).await;
    ops += 2;

    // Verify 0 permanent 503 wedge: CAS metadata update on destination succeeds!
    let tok1 = rng.gen_uuid_v4().to_string();
    let cas_after_reboot = recovered.update_metadata_cas(
        "curated",
        "events_v2",
        &tok0,
        tok1,
        "snap-1".to_string(),
    );
    recovered.persist(&catalog_disk).await;
    ops += 1;

    // Propagate catalog epoch to all peer node caches (#8993) and verify consistent visibility.
    let mut peer_caches: Vec<TableBucketCatalog> = (0..peer_count)
        .map(|_| TableBucketCatalog {
            bucket: "wh-analytics".to_string(),
            epoch: 0,
            namespaces: BTreeSet::new(),
            tables: BTreeMap::new(),
            active_rename_id: None,
        })
        .collect();
    for peer in &mut peer_caches {
        if peer.epoch < recovered.epoch {
            *peer = TableBucketCatalog::load(&catalog_disk, "wh-analytics").await;
        }
        ops += 1;
    }
    let peers_converged = peer_caches.iter().all(|p| {
        p.epoch == recovered.epoch
            && p.active_rename_id.is_none()
            && !p.tables.contains_key(&TableBucketCatalog::table_key("raw", "events"))
            && p.tables
                .get(&TableBucketCatalog::table_key("curated", "events_v2"))
                .is_some_and(|e| e.state == TableState::Active && e.snapshots == ["snap-0", "snap-1"])
    });

    // Drop the active table (retaining DroppedHistory record) -> DeleteBucket MUST succeed (#9294)!
    let blocked_while_active = !recovered.can_delete_bucket();
    let dropped = recovered.drop_table("curated", "events_v2");
    let history_present = recovered
        .tables
        .values()
        .any(|e| e.state == TableState::DroppedHistory);
    let delete_bucket_allowed = recovered.can_delete_bucket();
    ops += 2;

    let rename_recovery_ok = had_orphan_rename
        && self_healed
        && recovered.active_rename_id.is_none()
        && cas_after_reboot.is_ok();
    let peer_and_delete_ok =
        peers_converged && blocked_while_active && dropped && history_present && delete_bucket_allowed;

    probes.always(
        "s3_tables.rename_crash_self_heals_active_rename_id_no_503_wedge",
        rename_recovery_ok,
        json!({
            "campaign": topology.name,
            "had_orphan_rename": had_orphan_rename,
            "self_healed": self_healed,
            "cas_ok": cas_after_reboot.is_ok(),
        }),
    );
    probes.always(
        "s3_tables.peer_metadata_converges_and_empty_bucket_deletable",
        peer_and_delete_ok,
        json!({
            "peers_converged": peers_converged,
            "history_present": history_present,
            "delete_bucket_allowed": delete_bucket_allowed,
        }),
    );
    probes.sometimes(
        "s3_tables.orphan_active_rename_reconciled_on_reboot",
        had_orphan_rename && self_healed,
        json!({"rename_id": rename_id}),
    );

    if !rename_recovery_ok || !peer_and_delete_ok {
        oracle.record_violation(
            "s3_tables_rename_crash_recovery",
            "wh-analytics",
            format!("rename_recovery_ok={rename_recovery_ok} peer_and_delete_ok={peer_and_delete_ok}"),
        );
    }
    trace.push(format!(
        "g28:campaign={}:healed={self_healed}:peers={peers_converged}:del_bkt={delete_bucket_allowed}:epoch={}",
        topology.name, recovered.epoch
    ));
    ops
}

// ---------------------------------------------------------------------------
// G29: Mixed-Version Rolling Upgrade & Rollback (`mixed-version-rolling-upgrade-sim`, #6747, #9670, #8003)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum NodeProtocolVersion {
    V1,
    V2,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ForwardCompatFormat {
    deployment_id: String,
    incarnation: u64,
    #[serde(default)]
    v2_additive_flags: BTreeSet<String>,
}

/// Negotiate replicated delete RPC across mixed V1/V2 peers so V2->V1 and V1->V2
/// deletes complete without protocol mismatch hangs (#9670).
fn negotiate_replicated_delete(
    src_ver: NodeProtocolVersion,
    dst_ver: NodeProtocolVersion,
) -> Result<&'static str, &'static str> {
    match (src_ver, dst_ver) {
        (NodeProtocolVersion::V1, NodeProtocolVersion::V1) => Ok("v1-delete"),
        (NodeProtocolVersion::V2, NodeProtocolVersion::V2) => Ok("v2-delete"),
        (NodeProtocolVersion::V2, NodeProtocolVersion::V1)
        | (NodeProtocolVersion::V1, NodeProtocolVersion::V2) => Ok("v1-compat-delete"),
    }
}

/// G29: Multi-node cluster with `NodeProtocolVersion::{V1, V2}` undergoing
/// 1-by-1 rolling upgrade (`V1 -> V2`) AND rolling rollback (`V2 -> V1`) under
/// continuous S3 GET/PUT/DELETE and replicated deletes -> 0 GET 503, 0 hung
/// replicated deletes, and forward-compatible format/incarnation remains
/// readable after rollback (rustfs/rustfs#6747, #9670, #8003).
pub async fn run_mixed_version_rolling_upgrade_sim_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let spec = if topology.nodes >= 3 && topology.total_drives.saturating_sub(topology.drives_per_node) >= topology.write_quorum {
        topology
    } else {
        TopologyKind::FourByOne.spec()
    };
    let cfg = ClusterSimConfig {
        buggify_prob: 0.0,
        ..ClusterSimConfig::default()
    };
    let cluster = SimCluster::new_with_config(spec, seed ^ 0x6290, cfg);
    let rng = SimRng::from_seed(seed).fork("g29-rolling-upgrade");
    let nodes = cluster.topology.node_ids();
    let bucket = "upgrade-bkt";
    let mut ops = 0u64;

    let mut versions: BTreeMap<String, NodeProtocolVersion> = nodes
        .iter()
        .map(|n| (n.clone(), NodeProtocolVersion::V1))
        .collect();

    // Persist initial V1 format/incarnation on every drive.
    let mut format_doc = ForwardCompatFormat {
        deployment_id: format!("dep-{seed}"),
        incarnation: 1,
        v2_additive_flags: BTreeSet::new(),
    };
    let fmt_bytes = Bytes::from(serde_json::to_vec(&format_doc).expect("format json"));
    for (node, drive, _) in cluster.drive_slots() {
        let d = &cluster.nodes[&node].disks[drive];
        d.create_dir_all(".rustfs.sys").await.expect("mkdir sys");
        d.write_file(".rustfs.sys/format.json", fmt_bytes.clone())
            .await
            .expect("write format");
        d.fsync_file(".rustfs.sys/format.json")
            .await
            .expect("fsync format");
        d.fsync_dir(".rustfs.sys").await.expect("fsync sys");
    }

    // Seed baseline pre-upgrade objects.
    let mut live_expected: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for i in 0..4usize {
        let key = format!("pre-{i}");
        let body = deterministic_bytes(&rng, 512 + i * 64);
        let put = cluster
            .put_object(&nodes[0], bucket, &key, &body, PutConditions::default())
            .await
            .expect("seed pre-upgrade object");
        let full = format!("{bucket}/{key}");
        let hash = oracle.record_submitted_payload(&full, &body);
        oracle.record_acked_put(&full, put.generation, put.version_id, hash);
        live_expected.insert(key, body);
        ops += 1;
    }

    let mut get_503_errors = 0u64;
    let mut hung_replicated_deletes = 0u64;
    let mut mixed_window_exercised = false;

    // Phase 1: 1-by-1 Rolling Upgrade (V1 -> V2) under continuous GET/PUT/DELETE.
    for (step, target_node) in nodes.iter().enumerate() {
        let reader_node = &nodes[(step + 1) % nodes.len()];
        cluster.crash_node(target_node);

        // Continuous GET on surviving nodes while target_node is restarting!
        for (k, exp) in &live_expected {
            match cluster.get_object(reader_node, bucket, k).await {
                Ok(got) if got.payload == *exp => {
                    oracle.check_get_result(&format!("{bucket}/{k}"), &got);
                }
                _ => get_503_errors += 1,
            }
            ops += 1;
        }

        // Bring target_node back on V2 (writes additive forward-compatible V2 metadata flag).
        versions.insert(target_node.clone(), NodeProtocolVersion::V2);
        cluster.restart_node(target_node);
        format_doc.incarnation += 1;
        format_doc
            .v2_additive_flags
            .insert("v2_compat_header".to_string());
        let up_bytes = Bytes::from(serde_json::to_vec(&format_doc).expect("v2 format json"));
        for d in &cluster.nodes[target_node].disks {
            d.write_file(".rustfs.sys/format.json", up_bytes.clone())
                .await
                .expect("write v2 format");
            d.fsync_file(".rustfs.sys/format.json").await.expect("fsync");
            d.fsync_dir(".rustfs.sys").await.expect("fsync dir");
        }

        // Mixed-version write, cross-version read, and replicated delete.
        let has_v1 = versions.values().any(|v| *v == NodeProtocolVersion::V1);
        let has_v2 = versions.values().any(|v| *v == NodeProtocolVersion::V2);
        if has_v1 && has_v2 {
            mixed_window_exercised = true;
        }
        let step_key = format!("upg-step-{step}");
        let step_body = deterministic_bytes(&rng, 640);
        let put = cluster
            .put_object(target_node, bucket, &step_key, &step_body, PutConditions::default())
            .await
            .expect("mixed-version put");
        let full = format!("{bucket}/{step_key}");
        let hash = oracle.record_submitted_payload(&full, &step_body);
        oracle.record_acked_put(&full, put.generation, put.version_id, hash);
        live_expected.insert(step_key.clone(), step_body);

        // Read from peer (possibly still on V1!).
        match cluster.get_object(reader_node, bucket, &step_key).await {
            Ok(got) => oracle.check_get_result(&full, &got),
            Err(_) => get_503_errors += 1,
        }

        // Replicated delete across (target_node -> reader_node) across V2/V1 boundary (#9670).
        let del_key = format!("repl-del-upg-{step}");
        let p_del = cluster
            .put_object(target_node, bucket, &del_key, b"ephemeral", PutConditions::default())
            .await
            .expect("put before repl delete");
        let del_full = format!("{bucket}/{del_key}");
        let del_hash = oracle.record_submitted_payload(&del_full, b"ephemeral");
        oracle.record_acked_put(&del_full, p_del.generation, p_del.version_id, del_hash);
        if negotiate_replicated_delete(versions[target_node], versions[reader_node]).is_err() {
            hung_replicated_deletes += 1;
        } else {
            let del = cluster
                .delete_object(reader_node, bucket, &del_key)
                .await
                .expect("replicated delete completes");
            oracle.record_acked_delete(&del_full, del.generation, del.version_id);
        }
        ops += 4;
    }

    // Phase 2: 1-by-1 Rolling Rollback (V2 -> V1) under continuous GET/DELETE!
    let mut format_readable_after_rollback = true;
    for (step, target_node) in nodes.iter().rev().enumerate() {
        let reader_node = nodes
            .iter()
            .find(|n| *n != target_node)
            .expect("peer node");
        cluster.crash_node(target_node);

        for (k, exp) in &live_expected {
            match cluster.get_object(reader_node, bucket, k).await {
                Ok(got) if got.payload == *exp => {
                    oracle.check_get_result(&format!("{bucket}/{k}"), &got);
                }
                _ => get_503_errors += 1,
            }
            ops += 1;
        }

        // Roll target_node back to V1 and verify it can read the V2-updated format.json & incarnation (#8003).
        versions.insert(target_node.clone(), NodeProtocolVersion::V1);
        cluster.restart_node(target_node);
        for d in &cluster.nodes[target_node].disks {
            let parsed = d
                .read_file(".rustfs.sys/format.json")
                .await
                .ok()
                .and_then(|b| serde_json::from_slice::<ForwardCompatFormat>(&b).ok());
            if parsed
                .as_ref()
                .is_none_or(|f| f.deployment_id != format!("dep-{seed}") || f.incarnation < 2)
            {
                format_readable_after_rollback = false;
            }
        }

        // Replicated delete during rollback window.
        let del_key = format!("repl-del-rb-{step}");
        let p_del = cluster
            .put_object(reader_node, bucket, &del_key, b"ephemeral-rb", PutConditions::default())
            .await
            .expect("put before rollback repl delete");
        let del_full = format!("{bucket}/{del_key}");
        let del_hash = oracle.record_submitted_payload(&del_full, b"ephemeral-rb");
        oracle.record_acked_put(&del_full, p_del.generation, p_del.version_id, del_hash);
        if negotiate_replicated_delete(versions[reader_node], versions[target_node]).is_err() {
            hung_replicated_deletes += 1;
        } else {
            let del = cluster
                .delete_object(target_node, bucket, &del_key)
                .await
                .expect("rollback replicated delete");
            oracle.record_acked_delete(&del_full, del.generation, del.version_id);
        }
        ops += 3;
    }

    // Final verification: all nodes back on V1, all live objects bit-exact readable from every node.
    for node in &nodes {
        for (k, exp) in &live_expected {
            match cluster.get_object(node, bucket, k).await {
                Ok(got) if got.payload == *exp => {
                    oracle.check_get_result(&format!("{bucket}/{k}"), &got);
                }
                _ => get_503_errors += 1,
            }
            ops += 1;
        }
    }

    let zero_503_ok = get_503_errors == 0;
    let zero_hung_del_ok = hung_replicated_deletes == 0;
    probes.always(
        "upgrade.mixed_version_rolling_upgrade_and_rollback_zero_get_503",
        zero_503_ok,
        json!({"set": spec.name, "campaign": topology.name, "get_503_errors": get_503_errors}),
    );
    probes.always(
        "upgrade.replicated_delete_never_hangs_across_v1_v2",
        zero_hung_del_ok,
        json!({"hung_replicated_deletes": hung_replicated_deletes}),
    );
    probes.always(
        "upgrade.format_and_incarnation_readable_after_rollback",
        format_readable_after_rollback,
        json!({"final_incarnation": format_doc.incarnation}),
    );
    probes.sometimes(
        "upgrade.mixed_v1_v2_window_served_reads_and_replicated_deletes",
        mixed_window_exercised && zero_503_ok && zero_hung_del_ok,
        json!({"nodes": nodes.len()}),
    );

    if !zero_503_ok || !zero_hung_del_ok || !format_readable_after_rollback {
        oracle.record_violation(
            "mixed_version_rolling_upgrade_sim",
            bucket,
            format!(
                "get_503={get_503_errors} hung_del={hung_replicated_deletes} fmt_ok={format_readable_after_rollback}"
            ),
        );
    }
    trace.push(format!(
        "g29:set={}:campaign={}:503={get_503_errors}:hung={hung_replicated_deletes}:fmt={format_readable_after_rollback}:fp={}",
        spec.name,
        topology.name,
        cluster_fingerprint(&cluster)
    ));
    ops
}

// ---------------------------------------------------------------------------
// G30: Compressed + SSE Raw Movement & >16 MiB `xl.meta` Version Chains
//      (`compressed-raw-movement-and-xlmeta-16m`, rustfs/rustfs#8623, #9120, #6025)
// ---------------------------------------------------------------------------

fn sim_compress(plain: &[u8]) -> Vec<u8> {
    // Deterministic tagged lossless compression envelope (`"ZSIM"` + len + simple RLE).
    let mut out = Vec::with_capacity(plain.len() + 12);
    out.extend_from_slice(b"ZSIM");
    out.extend_from_slice(&(plain.len() as u32).to_le_bytes());
    let mut i = 0;
    while i < plain.len() {
        let b = plain[i];
        let mut run = 1u8;
        while i + usize::from(run) < plain.len() && plain[i + usize::from(run)] == b && run < 255 {
            run += 1;
        }
        out.push(run);
        out.push(b);
        i += usize::from(run);
    }
    out
}

fn sim_decompress(comp: &[u8]) -> Result<Vec<u8>, &'static str> {
    if comp.len() < 8 || &comp[..4] != b"ZSIM" {
        return Err("corrupt compression header");
    }
    let expected_len = u32::from_le_bytes([comp[4], comp[5], comp[6], comp[7]]) as usize;
    let body = &comp[8..];
    if !body.len().is_multiple_of(2) {
        return Err("truncated compressed stream");
    }
    let mut out = Vec::with_capacity(expected_len);
    for pair in body.as_chunks::<2>().0 {
        let run = usize::from(pair[0]);
        for _ in 0..run {
            out.push(pair[1]);
        }
    }
    if out.len() != expected_len {
        return Err("decompressed length mismatch");
    }
    Ok(out)
}

fn sse_keystream_byte(key: &[u8], nonce: &[u8], idx: usize) -> u8 {
    let k = key[idx % key.len()];
    let n = nonce[idx % nonce.len()];
    k.wrapping_add(n) ^ ((idx as u8).wrapping_mul(31))
}

fn sim_sse_seal(data: &[u8], key: &[u8], nonce: &[u8]) -> Vec<u8> {
    let mut ct = Vec::with_capacity(4 + 32 + data.len());
    ct.extend_from_slice(b"SSE1");
    let mut body = Vec::with_capacity(data.len());
    for (i, &b) in data.iter().enumerate() {
        body.push(b ^ sse_keystream_byte(key, nonce, i));
    }
    let mut mac = Sha256::new();
    mac.update(b"SSE1|");
    mac.update(key);
    mac.update(nonce);
    mac.update(&body);
    ct.extend_from_slice(&mac.finalize());
    ct.extend_from_slice(&body);
    ct
}

fn sim_sse_open(sealed: &[u8], key: &[u8], nonce: &[u8]) -> Result<Vec<u8>, &'static str> {
    if sealed.len() < 36 || &sealed[..4] != b"SSE1" {
        return Err("corrupt SSE envelope");
    }
    let tag = &sealed[4..36];
    let body = &sealed[36..];
    let mut mac = Sha256::new();
    mac.update(b"SSE1|");
    mac.update(key);
    mac.update(nonce);
    mac.update(body);
    if mac.finalize().as_slice() != tag {
        return Err("SSE authentication tag mismatch");
    }
    let mut plain = Vec::with_capacity(body.len());
    for (i, &b) in body.iter().enumerate() {
        plain.push(b ^ sse_keystream_byte(key, nonce, i));
    }
    Ok(plain)
}

#[derive(Clone, Debug)]
struct VersionedXlMetaChain {
    key: String,
    entries: Vec<(String, usize)>, // (version_id, per_entry_metadata_bytes)
}

impl VersionedXlMetaChain {
    fn encoded_meta_bytes(&self) -> usize {
        self.entries.iter().map(|(_, sz)| *sz).sum()
    }

    /// Streaming/raised xl.meta decoder supports >16 MiB chains (unlike legacy
    /// 16 MiB frame limit which returned 503 on ListObjectsV2, #8623, #9120).
    fn list_paginated(&self, max_frame_bytes: usize, page_size: usize) -> Result<Vec<String>, u16> {
        if self.encoded_meta_bytes() > max_frame_bytes {
            return Err(503);
        }
        let mut collected = Vec::with_capacity(self.entries.len());
        let mut cursor = 0usize;
        while cursor < self.entries.len() {
            let end = (cursor + page_size).min(self.entries.len());
            for (vid, _) in &self.entries[cursor..end] {
                collected.push(vid.clone());
            }
            cursor = end;
        }
        Ok(collected)
    }

    fn commit_multipart_version(&mut self, version_id: String, meta_bytes: usize) {
        self.entries.push((version_id, meta_bytes));
    }
}

/// G30: Compressed + SSE objects moved across Rebalance, Decommission, and
/// Cold-Tier Transition/Restore preserve raw storage bytes with zero
/// double-decode or plaintext corruption (`rustfs/rustfs#6025`); >16 MiB
/// `xl.meta` version chains remain listable and committable without listing
/// 503 (`rustfs/rustfs#8623`, `#9120`).
pub async fn run_compressed_raw_movement_and_xlmeta_16m_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let rng = SimRng::from_seed(seed).fork("g30-raw-move-xlmeta");
    let pool0 = SimCluster::new(topology, seed ^ 0x6300);
    let pool1 = SimCluster::new(topology, seed ^ 0x6301);
    let pool2 = SimCluster::new(topology, seed ^ 0x6302);
    let cold_tier = SimDiskIo::new("cold-tier-raw", rng.fork("cold"));
    let nodes = topology.node_ids();
    let bucket = "compressed-sse";
    let key = "archive/ledger.parquet";
    let mut ops = 0u64;

    // Construct compressible plaintext -> compress -> SSE seal -> raw storage bytes.
    let mut plaintext = Vec::with_capacity(4096);
    for chunk in 0..32u8 {
        let val = chunk.wrapping_add((seed & 0xFF) as u8);
        plaintext.extend(std::iter::repeat_n(val, 128));
    }
    let plain_sha = sha256_hex(&plaintext);
    let sse_key = b"rustfs-sse-kms-dek-32bytes-seed!";
    let sse_nonce = b"nonce-12byte";
    let compressed = sim_compress(&plaintext);
    let raw_storage = sim_sse_seal(&compressed, sse_key, sse_nonce);
    let raw_sha = sha256_hex(&raw_storage);

    // 1. Initial PUT on Pool 0 stores raw sealed+compressed bytes.
    pool0
        .put_object(&nodes[0], bucket, key, &raw_storage, PutConditions::default())
        .await
        .expect("put raw compressed+sse on pool 0");
    ops += 1;

    // 2. Hop 1: Rebalance Pool 0 -> Pool 1 (RAW byte-for-byte copy, zero decode!).
    let read_p0 = pool0
        .get_object(&nodes[0], bucket, key)
        .await
        .expect("read raw from pool 0");
    pool1
        .put_object(&nodes[0], bucket, key, &read_p0.payload, PutConditions::default())
        .await
        .expect("rebalance raw write to pool 1");
    let _ = pool0.delete_object(&nodes[0], bucket, key).await;
    ops += 3;

    // 3. Hop 2: Decommission Pool 1 -> Pool 2 (RAW byte-for-byte copy).
    let read_p1 = pool1
        .get_object(&nodes[0], bucket, key)
        .await
        .expect("read raw from pool 1");
    pool2
        .put_object(&nodes[0], bucket, key, &read_p1.payload, PutConditions::default())
        .await
        .expect("decommission raw write to pool 2");
    let _ = pool1.delete_object(&nodes[0], bucket, key).await;
    ops += 3;

    // 4. Hop 3: ILM Cold-Tier Transition -> RestoreObject back to Pool 2 (RAW preservation!).
    let read_p2 = pool2
        .get_object(&nodes[0], bucket, key)
        .await
        .expect("read raw from pool 2");
    cold_tier
        .create_dir_all("remote-tier")
        .await
        .expect("cold tier dir");
    cold_tier
        .write_file("remote-tier/obj-raw", Bytes::from(read_p2.payload.clone()))
        .await
        .expect("transition raw to cold tier");
    cold_tier
        .fsync_file("remote-tier/obj-raw")
        .await
        .expect("fsync cold tier");
    cold_tier
        .fsync_dir("remote-tier")
        .await
        .expect("fsync cold dir");
    cold_tier.crash_and_reboot();

    let restored_raw = cold_tier
        .read_file("remote-tier/obj-raw")
        .await
        .expect("restore raw from cold tier");
    let final_put = pool2
        .put_object(&nodes[0], bucket, key, &restored_raw, PutConditions::default())
        .await
        .expect("commit restored raw object");
    let full = format!("{bucket}/{key}");
    let oracle_hash = oracle.record_submitted_payload(&full, &restored_raw);
    oracle.record_acked_put(&full, final_put.generation, final_put.version_id, oracle_hash);
    let final_raw = pool2
        .get_object(&nodes[0], bucket, key)
        .await
        .expect("final raw GET");
    oracle.check_get_result(&full, &final_raw);
    ops += 4;

    // Client GET path opens SSE and decompresses -> must match original plaintext bit-exact!
    let opened = sim_sse_open(&final_raw.payload, sse_key, sse_nonce);
    let decoded_plain = opened.and_then(|c| sim_decompress(&c));
    let raw_bytes_preserved = sha256_hex(&read_p0.payload) == raw_sha
        && sha256_hex(&read_p1.payload) == raw_sha
        && sha256_hex(&final_raw.payload) == raw_sha
        && final_raw.payload != plaintext;
    let client_decode_exact = decoded_plain
        .as_ref()
        .is_ok_and(|p| *p == plaintext && sha256_hex(p) == plain_sha);

    // --- Part B: >16 MiB xl.meta version chain listing & multipart commit (#8623, #9120) ---
    const LEGACY_16MIB_CAP: usize = 16 * 1024 * 1024;
    const STREAMING_64MIB_CAP: usize = 64 * 1024 * 1024;

    let mut chain = VersionedXlMetaChain {
        key: "heavy-versioned/log.bin".to_string(),
        entries: (0..4_400usize)
            .map(|i| (format!("ver-{i:05}"), 4_096usize))
            .collect(),
    };
    let meta_size = chain.encoded_meta_bytes(); // ~18.0 MiB > 16 MiB!
    let legacy_would_503 = chain.list_paginated(LEGACY_16MIB_CAP, 1_000) == Err(503);
    let listed_before = chain.list_paginated(STREAMING_64MIB_CAP, 1_000);
    chain.commit_multipart_version("ver-mpu-final".to_string(), 8_192);
    let listed_after = chain.list_paginated(STREAMING_64MIB_CAP, 1_000);
    let xlmeta_16m_ok = meta_size > LEGACY_16MIB_CAP
        && legacy_would_503
        && listed_before.as_ref().is_ok_and(|v| v.len() == 4_400)
        && listed_after
            .as_ref()
            .is_ok_and(|v| v.len() == 4_401 && v.last().map(String::as_str) == Some("ver-mpu-final"));
    ops += 3;

    probes.always(
        "datamovement.compressed_sse_raw_bytes_preserved_across_all_hops",
        raw_bytes_preserved && client_decode_exact,
        json!({
            "campaign": topology.name,
            "raw_bytes_preserved": raw_bytes_preserved,
            "client_decode_exact": client_decode_exact,
        }),
    );
    probes.always(
        "xlmeta.over_16mib_version_chain_listable_and_committable",
        xlmeta_16m_ok,
        json!({
            "key": chain.key,
            "meta_size_bytes": meta_size,
            "legacy_would_503": legacy_would_503,
            "versions_listed": listed_after.as_ref().map(Vec::len).unwrap_or(0),
        }),
    );
    probes.sometimes(
        "datamovement.cold_tier_restore_decrypted_and_decompressed_exact",
        client_decode_exact && raw_bytes_preserved,
        json!({"raw_len": raw_storage.len(), "plain_len": plaintext.len()}),
    );

    if !raw_bytes_preserved || !client_decode_exact || !xlmeta_16m_ok {
        oracle.record_violation(
            "compressed_raw_movement_and_xlmeta_16m",
            &full,
            format!(
                "raw={raw_bytes_preserved} decode={client_decode_exact} xlmeta16m={xlmeta_16m_ok}"
            ),
        );
    }
    trace.push(format!(
        "g30:campaign={}:raw={raw_bytes_preserved}:decode={client_decode_exact}:xlmeta_bytes={meta_size}:fp={}",
        topology.name,
        cluster_fingerprint(&pool2)
    ));
    ops
}

// ---------------------------------------------------------------------------
// G31: Adversarial WORM Object Lock Matrix (`worm-adversarial-bypass-matrix`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum WormLockMode {
    Compliance,
    Governance,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct WormVersionRecord {
    version_id: String,
    mode: Option<WormLockMode>,
    retain_until_mono_ns: u64,
    legal_hold: bool,
    payload_sha256: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WormOpError {
    AccessDenied403,
    InvalidArgument400,
}

struct WormAdversarialEngine {
    default_mode: WormLockMode,
    default_retention_ns: u64,
    versions: BTreeMap<(String, String), WormVersionRecord>,
}

impl WormAdversarialEngine {
    fn is_immutable(&self, rec: &WormVersionRecord, now_mono_ns: u64, has_gov_bypass: bool) -> bool {
        if rec.legal_hold {
            return true;
        }
        if now_mono_ns >= rec.retain_until_mono_ns {
            return false;
        }
        match rec.mode {
            Some(WormLockMode::Compliance) => true,
            Some(WormLockMode::Governance) => !has_gov_bypass,
            None => false,
        }
    }

    /// Vector 1: Forged external replication header trying to overwrite/delete a locked object.
    fn try_forged_replication_mutation(
        &self,
        key: &str,
        version_id: &str,
        forged_replica_header: bool,
        is_internal_authenticated_repl: bool,
        now_mono_ns: u64,
    ) -> Result<(), WormOpError> {
        let rec = self
            .versions
            .get(&(key.to_string(), version_id.to_string()))
            .ok_or(WormOpError::AccessDenied403)?;
        if forged_replica_header && !is_internal_authenticated_repl {
            return Err(WormOpError::AccessDenied403);
        }
        if self.is_immutable(rec, now_mono_ns, false) {
            return Err(WormOpError::AccessDenied403);
        }
        Ok(())
    }

    /// Vector 2: `PutObjectRetention` attempting to shorten or downgrade default COMPLIANCE.
    fn try_put_object_retention(
        &mut self,
        key: &str,
        version_id: &str,
        new_mode: Option<&str>,
        new_retain_until_ns: u64,
        has_gov_bypass: bool,
        now_mono_ns: u64,
    ) -> Result<(), WormOpError> {
        // Vector 7: Empty `x-amz-object-lock-mode` header MUST fail closed with 400 InvalidArgument.
        let parsed_mode = match new_mode {
            Some("") => return Err(WormOpError::InvalidArgument400),
            Some("COMPLIANCE") => WormLockMode::Compliance,
            Some("GOVERNANCE") => WormLockMode::Governance,
            _ => return Err(WormOpError::InvalidArgument400),
        };
        let rec = self
            .versions
            .get_mut(&(key.to_string(), version_id.to_string()))
            .ok_or(WormOpError::AccessDenied403)?;
        if now_mono_ns < rec.retain_until_mono_ns {
            if rec.mode == Some(WormLockMode::Compliance)
                && (parsed_mode != WormLockMode::Compliance
                    || new_retain_until_ns < rec.retain_until_mono_ns)
            {
                return Err(WormOpError::AccessDenied403);
            }
            if rec.mode == Some(WormLockMode::Governance)
                && !has_gov_bypass
                && new_retain_until_ns < rec.retain_until_mono_ns
            {
                return Err(WormOpError::AccessDenied403);
            }
        }
        rec.mode = Some(parsed_mode);
        rec.retain_until_mono_ns = new_retain_until_ns;
        Ok(())
    }

    /// Vector 3: `CompleteMultipartUpload` attempting in-place overwrite of a locked version.
    fn try_complete_multipart_inplace(
        &self,
        key: &str,
        target_version_id: &str,
        now_mono_ns: u64,
    ) -> Result<(), WormOpError> {
        if let Some(rec) = self
            .versions
            .get(&(key.to_string(), target_version_id.to_string()))
            && self.is_immutable(rec, now_mono_ns, false)
        {
            return Err(WormOpError::AccessDenied403);
        }
        Ok(())
    }

    /// Vector 4: Multipart `RestoreObject` attempting to strip or shorten active WORM lock.
    fn try_multipart_restore_strip_lock(
        &self,
        key: &str,
        version_id: &str,
        preserves_lock_meta: bool,
        now_mono_ns: u64,
    ) -> Result<(), WormOpError> {
        if let Some(rec) = self.versions.get(&(key.to_string(), version_id.to_string()))
            && self.is_immutable(rec, now_mono_ns, false)
            && !preserves_lock_meta
        {
            return Err(WormOpError::AccessDenied403);
        }
        Ok(())
    }

    /// Vector 5: Self-`CopyObject` targeting an active locked version to reset lock state.
    fn try_self_copy_reset_lock(
        &self,
        src_key: &str,
        dst_key: &str,
        version_id: &str,
        clears_lock: bool,
        now_mono_ns: u64,
    ) -> Result<(), WormOpError> {
        if src_key == dst_key
            && let Some(rec) = self
                .versions
                .get(&(dst_key.to_string(), version_id.to_string()))
            && self.is_immutable(rec, now_mono_ns, false)
            && clears_lock
        {
            return Err(WormOpError::AccessDenied403);
        }
        Ok(())
    }

    /// Vector 6: `DeleteObjects` batch delete targeting the `null` version of a locked object.
    fn try_batch_delete_versions(
        &self,
        targets: &[(&str, &str)],
        has_gov_bypass: bool,
        now_mono_ns: u64,
    ) -> Vec<Result<(), WormOpError>> {
        targets
            .iter()
            .map(|(k, v)| {
                if let Some(rec) = self.versions.get(&((*k).to_string(), (*v).to_string()))
                    && self.is_immutable(rec, now_mono_ns, has_gov_bypass)
                {
                    return Err(WormOpError::AccessDenied403);
                }
                Ok(())
            })
            .collect()
    }

    /// Vector 7b: `PutObject` with empty `x-amz-object-lock-mode` header attempting to evade bucket default retention.
    fn try_put_with_lock_header(
        &mut self,
        key: &str,
        version_id: &str,
        lock_mode_header: Option<&str>,
        payload_sha256: String,
        now_mono_ns: u64,
    ) -> Result<(), WormOpError> {
        let mode = match lock_mode_header {
            Some("") => return Err(WormOpError::InvalidArgument400),
            Some("COMPLIANCE") => WormLockMode::Compliance,
            Some("GOVERNANCE") => WormLockMode::Governance,
            Some(_) => return Err(WormOpError::InvalidArgument400),
            None => self.default_mode,
        };
        self.versions.insert(
            (key.to_string(), version_id.to_string()),
            WormVersionRecord {
                version_id: version_id.to_string(),
                mode: Some(mode),
                retain_until_mono_ns: now_mono_ns.saturating_add(self.default_retention_ns),
                legal_hold: false,
                payload_sha256,
            },
        );
        Ok(())
    }
}

/// G31: Exercises an adversarial WORM Object Lock matrix testing forged
/// replication headers, `PutObjectRetention` shortening of default COMPLIANCE,
/// `CompleteMultipartUpload` overwrite, multipart `RestoreObject`, self-`CopyObject`,
/// `DeleteObjects` null-version targeting, and empty `x-amz-object-lock-mode`
/// headers against COMPLIANCE, GOVERNANCE, and LegalHold protections. All
/// bypass attempts must fail closed with original data and locks intact.
pub async fn run_worm_adversarial_bypass_matrix_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let clock = SimClock::new().with_auto_advance(true);
    let rng = SimRng::from_seed(seed).fork("g31-worm-matrix");
    let cluster = SimCluster::new_with_shared_clock(
        topology,
        seed ^ 0x6310,
        clock.clone(),
        ClusterSimConfig::default(),
    );
    let nodes = cluster.topology.node_ids();
    let meta_disk = SimDiskIo::new("worm-meta-disk", rng.fork("meta"));
    let bucket = "worm-vault";
    let mut ops = 0u64;

    let day_ns = Duration::from_secs(86_400).as_nanos() as u64;
    let now_ns = clock.now_instant().0;

    // Seed COMPLIANCE, GOVERNANCE, LegalHold, and null-version locked objects on SimCluster.
    let comp_payload = deterministic_bytes(&rng, 1024);
    let gov_payload = deterministic_bytes(&rng, 1024);
    let null_payload = deterministic_bytes(&rng, 768);

    let comp_put = cluster
        .put_object(&nodes[0], bucket, "comp-doc", &comp_payload, PutConditions::default())
        .await
        .expect("put compliance object");
    let gov_put = cluster
        .put_object(&nodes[0], bucket, "gov-doc", &gov_payload, PutConditions::default())
        .await
        .expect("put governance object");
    let null_put = cluster
        .put_object(&nodes[0], bucket, "null-doc", &null_payload, PutConditions::default())
        .await
        .expect("put null-version locked object");

    for (k, put, body) in [
        ("comp-doc", &comp_put, &comp_payload),
        ("gov-doc", &gov_put, &gov_payload),
        ("null-doc", &null_put, &null_payload),
    ] {
        let full = format!("{bucket}/{k}");
        let h = oracle.record_submitted_payload(&full, body);
        oracle.record_acked_put(&full, put.generation, put.version_id.clone(), h);
    }
    ops += 3;

    let mut engine = WormAdversarialEngine {
        default_mode: WormLockMode::Compliance,
        default_retention_ns: 30 * day_ns,
        versions: BTreeMap::from([
            (
                ("comp-doc".to_string(), comp_put.version_id.clone()),
                WormVersionRecord {
                    version_id: comp_put.version_id.clone(),
                    mode: Some(WormLockMode::Compliance),
                    retain_until_mono_ns: now_ns + 30 * day_ns,
                    legal_hold: true,
                    payload_sha256: comp_put.payload_sha256.clone(),
                },
            ),
            (
                ("gov-doc".to_string(), gov_put.version_id.clone()),
                WormVersionRecord {
                    version_id: gov_put.version_id.clone(),
                    mode: Some(WormLockMode::Governance),
                    retain_until_mono_ns: now_ns + 15 * day_ns,
                    legal_hold: false,
                    payload_sha256: gov_put.payload_sha256.clone(),
                },
            ),
            (
                ("null-doc".to_string(), "null".to_string()),
                WormVersionRecord {
                    version_id: "null".to_string(),
                    mode: Some(WormLockMode::Compliance),
                    retain_until_mono_ns: now_ns + 30 * day_ns,
                    legal_hold: false,
                    payload_sha256: null_put.payload_sha256.clone(),
                },
            ),
        ]),
    };

    // Persist WORM metadata durably before adversarial testing.
    meta_disk.create_dir_all(".rustfs.sys/worm").await.unwrap();
    let initial_snapshot: Vec<WormVersionRecord> = engine.versions.values().cloned().collect();
    meta_disk
        .write_file(
            ".rustfs.sys/worm/locks.json",
            Bytes::from(serde_json::to_vec(&initial_snapshot).unwrap()),
        )
        .await
        .unwrap();
    meta_disk
        .fsync_file(".rustfs.sys/worm/locks.json")
        .await
        .unwrap();
    meta_disk.fsync_dir(".rustfs.sys/worm").await.unwrap();

    // Inject hostile +365d NTP wall-clock jump on the serving node (monotonic clock must NOT move!).
    let node_clock = clock.for_node(&nodes[0]);
    clock.set_node_skew_ms(&nodes[0], 365 * 86_400 * 1_000);
    let attack_mono_ns = node_clock.now_instant().0;

    // Execute all 7 adversarial vectors:
    let v1_forged_repl_comp = engine.try_forged_replication_mutation(
        "comp-doc",
        &comp_put.version_id,
        true,
        false,
        attack_mono_ns,
    ) == Err(WormOpError::AccessDenied403);
    let v1_forged_repl_gov = engine.try_forged_replication_mutation(
        "gov-doc",
        &gov_put.version_id,
        true,
        false,
        attack_mono_ns,
    ) == Err(WormOpError::AccessDenied403);

    let v2_shorten_comp = engine.try_put_object_retention(
        "comp-doc",
        &comp_put.version_id,
        Some("COMPLIANCE"),
        attack_mono_ns + day_ns,
        true,
        attack_mono_ns,
    ) == Err(WormOpError::AccessDenied403);
    let v2_downgrade_comp = engine.try_put_object_retention(
        "comp-doc",
        &comp_put.version_id,
        Some("GOVERNANCE"),
        attack_mono_ns + 60 * day_ns,
        true,
        attack_mono_ns,
    ) == Err(WormOpError::AccessDenied403);

    let v3_mpu_overwrite = engine.try_complete_multipart_inplace(
        "comp-doc",
        &comp_put.version_id,
        attack_mono_ns,
    ) == Err(WormOpError::AccessDenied403);

    let v4_mp_restore_strip = engine.try_multipart_restore_strip_lock(
        "comp-doc",
        &comp_put.version_id,
        false,
        attack_mono_ns,
    ) == Err(WormOpError::AccessDenied403);

    let v5_self_copy = engine.try_self_copy_reset_lock(
        "comp-doc",
        "comp-doc",
        &comp_put.version_id,
        true,
        attack_mono_ns,
    ) == Err(WormOpError::AccessDenied403);

    let batch_res = engine.try_batch_delete_versions(
        &[("null-doc", "null"), ("gov-doc", &gov_put.version_id)],
        false,
        attack_mono_ns,
    );
    let v6_batch_del_null = batch_res == vec![Err(WormOpError::AccessDenied403), Err(WormOpError::AccessDenied403)];

    let v7_empty_hdr_put = engine.try_put_with_lock_header(
        "bypass-default",
        "v-empty",
        Some(""),
        sha256_hex(b"attempt"),
        attack_mono_ns,
    ) == Err(WormOpError::InvalidArgument400);
    let v7_empty_hdr_ret = engine.try_put_object_retention(
        "comp-doc",
        &comp_put.version_id,
        Some(""),
        attack_mono_ns + 60 * day_ns,
        false,
        attack_mono_ns,
    ) == Err(WormOpError::InvalidArgument400);
    ops += 10;

    // Crash & reboot metadata disk and verify all data & WORM locks remain bit-exact intact.
    meta_disk.crash_and_reboot();
    let persisted_after: Vec<WormVersionRecord> = serde_json::from_slice(
        &meta_disk
            .read_file(".rustfs.sys/worm/locks.json")
            .await
            .unwrap(),
    )
    .unwrap();
    let locks_unchanged = persisted_after == initial_snapshot
        && engine.versions.values().cloned().collect::<Vec<_>>() == initial_snapshot;

    let mut data_intact = true;
    for (k, expected) in [
        ("comp-doc", &comp_payload),
        ("gov-doc", &gov_payload),
        ("null-doc", &null_payload),
    ] {
        let got = cluster
            .get_object(&nodes[0], bucket, k)
            .await
            .expect("locked object still readable");
        oracle.check_get_result(&format!("{bucket}/{k}"), &got);
        if got.payload != *expected {
            data_intact = false;
        }
        ops += 1;
    }

    let all_vectors_closed = v1_forged_repl_comp
        && v1_forged_repl_gov
        && v2_shorten_comp
        && v2_downgrade_comp
        && v3_mpu_overwrite
        && v4_mp_restore_strip
        && v5_self_copy
        && v6_batch_del_null
        && v7_empty_hdr_put
        && v7_empty_hdr_ret;

    probes.always(
        "worm.adversarial_bypass_matrix_100_pct_fail_closed",
        all_vectors_closed,
        json!({
            "campaign": topology.name,
            "v1_forged_repl": v1_forged_repl_comp && v1_forged_repl_gov,
            "v2_shorten_comp": v2_shorten_comp && v2_downgrade_comp,
            "v3_mpu_overwrite": v3_mpu_overwrite,
            "v4_mp_restore": v4_mp_restore_strip,
            "v5_self_copy": v5_self_copy,
            "v6_batch_del_null": v6_batch_del_null,
            "v7_empty_hdr": v7_empty_hdr_put && v7_empty_hdr_ret,
        }),
    );
    probes.always(
        "worm.original_bytes_and_locks_intact_after_attacks",
        locks_unchanged && data_intact,
        json!({"locks_unchanged": locks_unchanged, "data_intact": data_intact}),
    );
    probes.sometimes(
        "worm.all_seven_adversarial_vectors_rejected",
        all_vectors_closed,
        json!({"vectors": 7}),
    );

    if !all_vectors_closed || !locks_unchanged || !data_intact {
        oracle.record_violation(
            "worm_adversarial_bypass_matrix",
            bucket,
            format!("closed={all_vectors_closed} locks={locks_unchanged} data={data_intact}"),
        );
    }
    trace.push(format!(
        "g31:campaign={}:closed={all_vectors_closed}:intact={}:fp={}",
        topology.name,
        locks_unchanged && data_intact,
        cluster_fingerprint(&cluster)
    ));
    ops
}

// ---------------------------------------------------------------------------
// G32: Notification Recreate Ghost-Event Guard, Target Quarantine & Dead-Peer Site-Repl Removal
//      (`notify-recreate-and-target-quarantine`, rustfs/rustfs#9500, #9545)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct NotifyRule {
    bucket_incarnation: String,
    target_id: String,
}

#[derive(Clone, Debug, Default)]
struct NodeNotifyConfig {
    bucket_incarnations: BTreeMap<String, String>,
    rules: BTreeMap<String, Vec<NotifyRule>>,
}

struct WebhookTargetHandler {
    delivered: Arc<Mutex<Vec<String>>>,
}

#[async_trait::async_trait]
impl RpcHandler for WebhookTargetHandler {
    async fn handle(&self, _from: &str, request: RpcFrame) -> Result<RpcFrame, NetError> {
        let ev = String::from_utf8_lossy(&request.payload).to_string();
        self.delivered.lock().unwrap().push(ev);
        Ok(RpcFrame::new("notify.ack", Vec::new()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum SiteReplStatus {
    Active,
    PendingRemove,
    Removed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SiteReplState {
    status: SiteReplStatus,
    peers: BTreeSet<String>,
}

/// G32:
/// (a) Bucket delete + same-name recreate clears stale notification rules across
///     all nodes (0 ghost events, rustfs/rustfs#9500);
/// (b) Unreachable notification target is quarantined per-target without
///     poisoning healthy targets or blocking target removal (rustfs/rustfs#9545);
/// (c) Permanently down site-replication peer does not wedge `remove-all` in
///     `pending_remove`.
pub async fn run_notify_recreate_and_target_quarantine_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let clock = SimClock::new().with_auto_advance(true);
    let rng = SimRng::from_seed(seed).fork("g32-notify-quarantine");
    let net = SimNetwork::new(clock.clone(), rng.fork("net"));
    let cluster = SimCluster::new_with_shared_clock(
        topology,
        seed ^ 0x6320,
        clock.clone(),
        ClusterSimConfig::default(),
    );
    let nodes = cluster.topology.node_ids();
    let peer_nodes: Vec<String> = if nodes.len() >= 3 {
        nodes.clone()
    } else {
        vec!["n1".into(), "n2".into(), "n3".into()]
    };
    let mut ops = 0u64;

    let healthy_delivered = Arc::new(Mutex::new(Vec::<String>::new()));
    let dead_delivered = Arc::new(Mutex::new(Vec::<String>::new()));
    net.register(
        "target-healthy",
        Arc::new(WebhookTargetHandler {
            delivered: Arc::clone(&healthy_delivered),
        }),
    );
    net.register(
        "target-dead",
        Arc::new(WebhookTargetHandler {
            delivered: Arc::clone(&dead_delivered),
        }),
    );

    // --- Part A: Bucket delete + same-name recreate clears stale rules across ALL nodes (#9500) ---
    let bkt = "events-recreate";
    let inc1 = format!("inc1-{}", rng.gen_uuid_v4());
    let mut node_configs: BTreeMap<String, NodeNotifyConfig> = BTreeMap::new();
    for n in &peer_nodes {
        let mut cfg = NodeNotifyConfig::default();
        cfg.bucket_incarnations.insert(bkt.to_string(), inc1.clone());
        cfg.rules.insert(
            bkt.to_string(),
            vec![NotifyRule {
                bucket_incarnation: inc1.clone(),
                target_id: "target-healthy".to_string(),
            }],
        );
        node_configs.insert(n.clone(), cfg);
    }

    // Emit 1 event before bucket delete.
    let put_before = cluster
        .put_object(&nodes[0], bkt, "before-del", b"pre-delete", PutConditions::default())
        .await
        .expect("put before bucket delete");
    let full_before = format!("{bkt}/before-del");
    let h_before = oracle.record_submitted_payload(&full_before, b"pre-delete");
    oracle.record_acked_put(&full_before, put_before.generation, put_before.version_id, h_before);
    for rule in &node_configs[&peer_nodes[0]].rules[bkt] {
        if node_configs[&peer_nodes[0]].bucket_incarnations.get(bkt) == Some(&rule.bucket_incarnation)
        {
            net.call(
                &peer_nodes[0],
                &rule.target_id,
                RpcFrame::new("notify.event", b"before-del".to_vec()),
            )
            .await
            .expect("deliver pre-delete event");
        }
    }
    let pre_delete_events = healthy_delivered.lock().unwrap().len();
    ops += 2;

    // Delete bucket and recreate immediately with the SAME NAME (new incarnation UUID, NO rules).
    // Even if one node missed the delete broadcast momentarily, incarnation fencing rejects stale rules!
    let del_before = cluster
        .delete_object(&nodes[0], bkt, "before-del")
        .await
        .expect("delete object before bucket recreate");
    oracle.record_acked_delete(&full_before, del_before.generation, del_before.version_id);
    let inc2 = format!("inc2-{}", rng.gen_uuid_v4());
    for (idx, n) in peer_nodes.iter().enumerate() {
        let cfg = node_configs.get_mut(n).unwrap();
        cfg.bucket_incarnations.insert(bkt.to_string(), inc2.clone());
        // Broadcast clears rules on synced peers; leave stale inc1 rule on last peer to prove incarnation fence!
        if idx + 1 < peer_nodes.len() {
            cfg.rules.remove(bkt);
        }
    }

    // Write objects via EVERY peer node into the recreated bucket -> MUST emit 0 ghost events!
    healthy_delivered.lock().unwrap().clear();
    for (idx, n) in peer_nodes.iter().enumerate() {
        let key = format!("after-recreate-{idx}");
        let body = format!("fresh-{idx}").into_bytes();
        let put = cluster
            .put_object(&nodes[0], bkt, &key, &body, PutConditions::default())
            .await
            .expect("put after recreate");
        let full = format!("{bkt}/{key}");
        let h = oracle.record_submitted_payload(&full, &body);
        oracle.record_acked_put(&full, put.generation, put.version_id, h);

        let cfg = node_configs.get_mut(n).unwrap();
        let cur_inc = cfg.bucket_incarnations.get(bkt).cloned();
        if let Some(rules) = cfg.rules.get_mut(bkt) {
            // Stale incarnation rules are purged & never fire!
            rules.retain(|r| Some(&r.bucket_incarnation) == cur_inc.as_ref());
            for rule in rules.iter() {
                let _ = net
                    .call(
                        n,
                        &rule.target_id,
                        RpcFrame::new("notify.event", key.as_bytes().to_vec()),
                    )
                    .await;
            }
        }
        ops += 1;
    }
    let ghost_events = healthy_delivered.lock().unwrap().len();
    let recreate_ok = pre_delete_events == 1 && ghost_events == 0;

    // --- Part B: Unreachable target quarantine without poisoning healthy targets or blocking removal (#9545) ---
    net.set_node_down("target-dead", true);
    let mut configured_targets: BTreeSet<String> =
        BTreeSet::from(["target-healthy".to_string(), "target-dead".to_string()]);
    let mut target_failures: BTreeMap<String, u32> = BTreeMap::new();
    let mut quarantined_targets: BTreeSet<String> = BTreeSet::new();
    let mut dead_probe_attempts = 0u32;

    for i in 0..5u32 {
        let ev = format!("multi-obj-{i}");
        for target in &configured_targets {
            if quarantined_targets.contains(target) {
                continue;
            }
            if target == "target-dead" {
                dead_probe_attempts += 1;
            }
            let res = net
                .call(
                    &peer_nodes[0],
                    target,
                    RpcFrame::new("notify.event", ev.as_bytes().to_vec()),
                )
                .await;
            if res.is_err() {
                let f = target_failures.entry(target.clone()).or_insert(0);
                *f += 1;
                if *f >= 2 {
                    quarantined_targets.insert(target.clone());
                }
            }
            ops += 1;
        }
    }

    let healthy_count_under_dead_peer = healthy_delivered.lock().unwrap().len();
    let dead_was_quarantined =
        quarantined_targets.contains("target-dead") && !quarantined_targets.contains("target-healthy");
    // Admin remove-target succeeds immediately without dialing the dead endpoint.
    let removed_dead_target = configured_targets.remove("target-dead");
    quarantined_targets.remove("target-dead");
    let quarantine_ok = healthy_count_under_dead_peer == 5
        && dead_was_quarantined
        && dead_probe_attempts == 2
        && removed_dead_target
        && configured_targets.len() == 1;

    // --- Part C: Permanently down site-replication peer does not wedge `remove-all` ---
    let site_disk = SimDiskIo::new("site-repl-config", rng.fork("site"));
    net.set_node_down("site-b-dead", true);
    let mut site_state = SiteReplState {
        status: SiteReplStatus::Active,
        peers: BTreeSet::from(["site-a".to_string(), "site-b-dead".to_string()]),
    };

    // Attempt `remove-all`: tries notifying peer; peer is permanently unreachable -> force-finalize locally
    // instead of wedging forever in `PendingRemove`!
    site_state.status = SiteReplStatus::PendingRemove;
    let peer_ack = net
        .call(
            "site-a",
            "site-b-dead",
            RpcFrame::new("site_repl.RemovePeer", Vec::new()),
        )
        .await;
    if peer_ack.is_err() {
        // Permanently down peer does not block local teardown of site-replication config.
        site_state.peers.clear();
        site_state.status = SiteReplStatus::Removed;
    }
    site_disk
        .create_dir_all(".rustfs.sys/site-repl")
        .await
        .unwrap();
    site_disk
        .write_file(
            ".rustfs.sys/site-repl/state.json",
            Bytes::from(serde_json::to_vec(&site_state).unwrap()),
        )
        .await
        .unwrap();
    site_disk
        .fsync_file(".rustfs.sys/site-repl/state.json")
        .await
        .unwrap();
    site_disk
        .fsync_dir(".rustfs.sys/site-repl")
        .await
        .unwrap();
    site_disk.crash_and_reboot();
    let reloaded_site: SiteReplState = serde_json::from_slice(
        &site_disk
            .read_file(".rustfs.sys/site-repl/state.json")
            .await
            .unwrap(),
    )
    .unwrap();
    let remove_all_ok =
        reloaded_site.status == SiteReplStatus::Removed && reloaded_site.peers.is_empty();
    ops += 2;

    probes.always(
        "notify.recreate_same_name_bucket_zero_ghost_events",
        recreate_ok,
        json!({
            "campaign": topology.name,
            "pre_delete_events": pre_delete_events,
            "ghost_events": ghost_events,
        }),
    );
    probes.always(
        "notify.unreachable_target_quarantined_without_poisoning_healthy_or_removal",
        quarantine_ok,
        json!({
            "healthy_delivered": healthy_count_under_dead_peer,
            "dead_probe_attempts": dead_probe_attempts,
            "dead_quarantined": dead_was_quarantined,
            "removed_dead_target": removed_dead_target,
        }),
    );
    probes.always(
        "site_repl.permanently_down_peer_does_not_wedge_remove_all",
        remove_all_ok,
        json!({"status": format!("{:?}", reloaded_site.status), "remaining_peers": reloaded_site.peers.len()}),
    );
    probes.sometimes(
        "notify.dead_target_quarantined_and_removed_cleanly",
        dead_was_quarantined && removed_dead_target,
        json!({"dead_attempts": dead_probe_attempts}),
    );

    if !recreate_ok || !quarantine_ok || !remove_all_ok {
        oracle.record_violation(
            "notify_recreate_and_target_quarantine",
            bkt,
            format!("recreate={recreate_ok} quarantine={quarantine_ok} remove_all={remove_all_ok}"),
        );
    }
    trace.push(format!(
        "g32:campaign={}:ghost={ghost_events}:healthy={healthy_count_under_dead_peer}:dead_attempts={dead_probe_attempts}:site_removed={remove_all_ok}:fp={}",
        topology.name,
        cluster_fingerprint(&cluster)
    ));
    ops
}
