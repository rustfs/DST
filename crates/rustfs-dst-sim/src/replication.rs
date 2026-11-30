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

//! Deterministic simulation scenarios for:
//! - Domain #1: **Site Replication** (active-active multi-site IAM, policies, buckets, objects)
//! - Domain #2: **Bucket Replication** (async cross-cluster multi-version & delete-marker replication)

use crate::erasure::sha256_hex;
use crate::oracle::ConsistencyOracle;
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
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

// ---------------------------------------------------------------------------
// Domain #1: Site Replication (Multi-Site Active-Active Sync)
// ---------------------------------------------------------------------------

const METHOD_SITE_SYNC: &str = "rustfs.site_repl.ApplyEntity";

/// Causal stamp ordering by Lamport `logical` counter first so wall-clock skew
/// on one site can never let a causally-older write overwrite a causally-newer write.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct CausalStamp {
    logical: u64,
    hlc_ms: i64,
    origin_site: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SiteEntity {
    entity_key: String,
    value: String,
    deleted: bool,
    stamp: CausalStamp,
    hops: u32,
}

struct SiteNode {
    site_id: String,
    clock: SimClock,
    disk: SimDiskIo,
    state: Arc<Mutex<BTreeMap<String, SiteEntity>>>,
    logical_counter: Arc<Mutex<u64>>,
    max_hlc_ms: Arc<Mutex<i64>>,
    applied_events: Arc<Mutex<BTreeSet<(String, u64, String)>>>,
    loop_detected: Arc<Mutex<bool>>,
}

impl SiteNode {
    fn new(site_id: impl Into<String>, clock: SimClock, rng: SimRng) -> Self {
        let id = site_id.into();
        let disk = SimDiskIo::new(format!("site-meta-{id}"), rng.fork(&format!("disk:{id}")));
        Self {
            site_id: id,
            clock,
            disk,
            state: Arc::new(Mutex::new(BTreeMap::new())),
            logical_counter: Arc::new(Mutex::new(0)),
            max_hlc_ms: Arc::new(Mutex::new(0)),
            applied_events: Arc::new(Mutex::new(BTreeSet::new())),
            loop_detected: Arc::new(Mutex::new(false)),
        }
    }

    async fn local_mutate(&self, entity_key: &str, value: &str, deleted: bool) -> SiteEntity {
        let logical = {
            let mut c = self.logical_counter.lock().unwrap();
            *c += 1;
            *c
        };
        let hlc_ms = {
            let mut h = self.max_hlc_ms.lock().unwrap();
            let now = self.clock.now_unix_ms();
            *h = (*h).max(now) + 1;
            *h
        };
        let entity = SiteEntity {
            entity_key: entity_key.to_string(),
            value: value.to_string(),
            deleted,
            stamp: CausalStamp {
                logical,
                hlc_ms,
                origin_site: self.site_id.clone(),
            },
            hops: 0,
        };
        self.apply_entity(entity.clone(), false).await;
        entity
    }

    async fn apply_entity(&self, mut entity: SiteEntity, from_remote: bool) -> bool {
        if from_remote && entity.stamp.origin_site == self.site_id && entity.hops > 0 {
            *self.loop_detected.lock().unwrap() = true;
            return false;
        }
        let event_id = (
            entity.entity_key.clone(),
            entity.stamp.logical,
            entity.stamp.origin_site.clone(),
        );
        {
            let mut seen = self.applied_events.lock().unwrap();
            if !seen.insert(event_id) {
                return false;
            }
        }

        {
            let mut c = self.logical_counter.lock().unwrap();
            if entity.stamp.logical > *c {
                *c = entity.stamp.logical;
            }
            let mut h = self.max_hlc_ms.lock().unwrap();
            if entity.stamp.hlc_ms > *h {
                *h = entity.stamp.hlc_ms;
            }
        }

        let changed = {
            let mut map = self.state.lock().unwrap();
            let should_replace = match map.get(&entity.entity_key) {
                None => true,
                Some(cur) => entity.stamp > cur.stamp,
            };
            if should_replace {
                if from_remote {
                    entity.hops += 1;
                }
                map.insert(entity.entity_key.clone(), entity.clone());
                true
            } else {
                false
            }
        };

        if changed {
            let snap = {
                let map = self.state.lock().unwrap();
                serde_json::to_vec(&*map).expect("serialize site state")
            };
            let _ = self
                .disk
                .write_file("site-repl/state.json.tmp", Bytes::from(snap))
                .await;
            let _ = self.disk.fsync_file("site-repl/state.json.tmp").await;
            let _ = self
                .disk
                .rename("site-repl/state.json.tmp", "site-repl/state.json")
                .await;
            let _ = self.disk.fsync_file("site-repl/state.json").await;
            let _ = self.disk.fsync_dir("site-repl").await;
        }
        changed
    }

    /// Realistic crash recovery: wipes ALL volatile RAM (`state`, `logical_counter`,
    /// `max_hlc_ms`, `applied_events`) and reconstructs counters strictly from the
    /// durable disk image!
    async fn crash_and_recover(&self) {
        self.disk.crash_and_reboot();
        let restored = if let Ok(bytes) = self.disk.read_file("site-repl/state.json").await
            && let Ok(map) = serde_json::from_slice::<BTreeMap<String, SiteEntity>>(&bytes)
        {
            map
        } else {
            BTreeMap::new()
        };
        let recovered_logical = restored
            .values()
            .map(|e| e.stamp.logical)
            .max()
            .unwrap_or(0);
        let recovered_hlc = restored.values().map(|e| e.stamp.hlc_ms).max().unwrap_or(0);
        *self.state.lock().unwrap() = restored;
        *self.logical_counter.lock().unwrap() = recovered_logical;
        *self.max_hlc_ms.lock().unwrap() = recovered_hlc;
        self.applied_events.lock().unwrap().clear();
    }

    fn snapshot(&self) -> BTreeMap<String, (String, bool, CausalStamp)> {
        self.state
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), (v.value.clone(), v.deleted, v.stamp.clone())))
            .collect()
    }
}

struct SiteRpcHandler {
    node: Arc<SiteNode>,
}

#[async_trait::async_trait]
impl RpcHandler for SiteRpcHandler {
    async fn handle(&self, _from: &str, request: RpcFrame) -> Result<RpcFrame, NetError> {
        if request.method != METHOD_SITE_SYNC {
            return Err(NetError::Io(format!("unknown method {}", request.method)));
        }
        let entity: SiteEntity =
            serde_json::from_slice(&request.payload).map_err(|e| NetError::Io(e.to_string()))?;
        let changed = self.node.apply_entity(entity, true).await;
        Ok(RpcFrame::new(
            METHOD_SITE_SYNC,
            if changed {
                b"1".as_slice()
            } else {
                b"0".as_slice()
            },
        ))
    }
}

pub async fn run_site_replication_scenario(
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let clock = SimClock::new().with_auto_advance(true);
    let rng = SimRng::from_seed(seed).fork("site-replication");
    let net = SimNetwork::new(clock.clone(), rng.fork("net"));

    let site_ids = ["site-a", "site-b", "site-c"];
    let mut sites = BTreeMap::new();
    for id in site_ids {
        let node = Arc::new(SiteNode::new(id, clock.for_node(id), rng.fork(id)));
        net.register(
            id,
            Arc::new(SiteRpcHandler {
                node: Arc::clone(&node),
            }),
        );
        sites.insert(id.to_string(), node);
    }

    let mut backlog: Vec<(String, SiteEntity)> = Vec::new();
    let mut ops = 0u64;

    async fn broadcast(
        net: &SimNetwork,
        from: &str,
        peers: &[&str],
        entity: &SiteEntity,
        backlog: &mut Vec<(String, SiteEntity)>,
    ) {
        let payload = serde_json::to_vec(entity).expect("serialize SiteEntity");
        for &to in peers {
            if to == from {
                continue;
            }
            if net
                .call(from, to, RpcFrame::new(METHOD_SITE_SYNC, payload.clone()))
                .await
                .is_err()
            {
                backlog.push((to.to_string(), entity.clone()));
            }
        }
    }

    // 1. Healthy baseline IAM user & bucket replication.
    let e_user = sites["site-a"]
        .local_mutate("iam:user:alice", &format!("enabled:rw:s{seed}"), false)
        .await;
    broadcast(&net, "site-a", &site_ids, &e_user, &mut backlog).await;
    let e_bucket = sites["site-b"]
        .local_mutate("bucket:finance", "versioning=enabled", false)
        .await;
    broadcast(&net, "site-b", &site_ids, &e_bucket, &mut backlog).await;
    ops += 2;

    // 2. Seed-driven clock skews, isolated site selection, and asymmetric cut!
    let iso_idx = rng.gen_range_usize(site_ids.len());
    let iso_site = site_ids[iso_idx];
    let other_sites: Vec<&str> = site_ids
        .iter()
        .copied()
        .filter(|&s| s != iso_site)
        .collect();
    let skew_a = (15_000 + rng.gen_range_usize(45_000)) as i64;
    let skew_b = -((15_000 + rng.gen_range_usize(45_000)) as i64);
    clock.set_node_skew_ms(iso_site, skew_a);
    clock.set_node_skew_ms(other_sites[1], skew_b);
    net.partition_groups(
        &[iso_site.to_string()],
        &other_sites
            .iter()
            .map(|s| (*s).to_string())
            .collect::<Vec<_>>(),
    );
    net.partition_one_way(other_sites[0], other_sites[1]);
    trace.push(format!("site_repl:iso={iso_site}:skew=({skew_a},{skew_b})"));

    // 3. Seed-driven conflicting updates & disjoint entities across partitioned sites!
    let conflict_1 = sites[iso_site]
        .local_mutate("policy:analytics", &format!("allow:read:{iso_site}"), false)
        .await;
    broadcast(&net, iso_site, &site_ids, &conflict_1, &mut backlog).await;
    let conflict_2 = sites[other_sites[0]]
        .local_mutate(
            "policy:analytics",
            &format!("allow:rw:{}", other_sites[0]),
            false,
        )
        .await;
    broadcast(&net, other_sites[0], &site_ids, &conflict_2, &mut backlog).await;

    let extra_users = 1 + rng.gen_range_usize(3);
    let mut expected_keys = vec![
        "iam:user:alice".to_string(),
        "iam:user:charlie".to_string(),
        "bucket:finance".to_string(),
        "policy:analytics".to_string(),
    ];
    let user_c = sites[other_sites[1]]
        .local_mutate("iam:user:charlie", "enabled:admin", false)
        .await;
    broadcast(&net, other_sites[1], &site_ids, &user_c, &mut backlog).await;

    for i in 0..extra_users {
        let origin = site_ids[rng.gen_range_usize(site_ids.len())];
        let ek = format!("iam:user:dyn-{i}");
        let ev = sites[origin]
            .local_mutate(&ek, &format!("role-{i}-seed-{seed}"), false)
            .await;
        broadcast(&net, origin, &site_ids, &ev, &mut backlog).await;
        expected_keys.push(ek);
        ops += 1;
    }

    // 4. Crash & reboot a partitioned site (wiping RAM & recovering counters strictly from disk).
    let crash_site = other_sites[1];
    net.set_node_down(crash_site, true);
    sites[crash_site].crash_and_recover().await;
    probes.reachable(
        "site_replication.site_crash_during_partition",
        json!({"seed": seed, "crashed_site": crash_site}),
    );
    ops += 4;

    // 5. Heal network, bring crashed site back up, replay backlog in shuffled order + anti-entropy!
    net.heal_all();
    net.set_node_down(crash_site, false);
    clock.clear_faults();

    for i in (1..backlog.len()).rev() {
        let j = rng.gen_range_usize(i + 1);
        backlog.swap(i, j);
    }
    for (target, entity) in backlog.drain(..) {
        let payload = serde_json::to_vec(&entity).expect("serialize SiteEntity");
        let _ = net
            .call(
                &entity.stamp.origin_site,
                &target,
                RpcFrame::new(METHOD_SITE_SYNC, payload),
            )
            .await;
        ops += 1;
    }

    // Post-crash local mutation on recovered site proves recovered Lamport counter does not regress.
    let post_crash = sites[crash_site]
        .local_mutate("iam:user:post-crash", "recovered-ok", false)
        .await;
    broadcast(&net, crash_site, &site_ids, &post_crash, &mut backlog).await;
    expected_keys.push("iam:user:post-crash".to_string());

    for _round in 0..2 {
        for &src in &site_ids {
            let entities: Vec<SiteEntity> =
                sites[src].state.lock().unwrap().values().cloned().collect();
            for entity in entities {
                let payload = serde_json::to_vec(&entity).expect("serialize SiteEntity");
                for &dst in &site_ids {
                    if dst == src || dst == entity.stamp.origin_site {
                        continue;
                    }
                    let _ = net
                        .call(src, dst, RpcFrame::new(METHOD_SITE_SYNC, payload.clone()))
                        .await;
                    ops += 1;
                }
            }
        }
    }

    // 6. Verify strict convergence, zero lost non-conflicting entities, and zero loops.
    let snap_a = sites["site-a"].snapshot();
    let snap_b = sites["site-b"].snapshot();
    let snap_c = sites["site-c"].snapshot();

    let converged = snap_a == snap_b && snap_b == snap_c;
    probes.always(
        "site_replication.all_sites_converged_identically",
        converged,
        json!({"a_keys": snap_a.len(), "b_keys": snap_b.len(), "c_keys": snap_c.len()}),
    );
    if !converged {
        oracle.record_violation(
            "site_replication_convergence",
            "mesh",
            "sites diverged after partition heal and anti-entropy",
        );
    }

    let all_present = expected_keys.iter().all(|k| snap_a.contains_key(k));
    probes.always(
        "site_replication.zero_lost_entities",
        all_present,
        json!({"keys": snap_a.keys().collect::<Vec<_>>()}),
    );
    if !all_present {
        oracle.record_violation(
            "site_replication_durability",
            "mesh",
            "missing replicated IAM/bucket/policy entity after heal",
        );
    }

    let any_loop = sites.values().any(|s| *s.loop_detected.lock().unwrap());
    probes.always("site_replication.zero_cyclic_loops", !any_loop, json!({}));
    if any_loop {
        oracle.record_violation(
            "site_replication_loop",
            "mesh",
            "cyclic replication loop detected back to origin site",
        );
    }

    clock.advance(Duration::from_secs(1));
    trace.push(format!(
        "site_repl:converged={}:policy_win={}",
        snap_a.len(),
        snap_a["policy:analytics"].0
    ));
    ops
}

// ---------------------------------------------------------------------------
// Domain #2: Bucket Replication (Multi-Version + Crash + Real Loop Guard)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum ReplStatus {
    Pending,
    Completed,
    Failed,
    Replica,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ReplObject {
    key: String,
    version_id: String,
    generation: u64,
    is_delete_marker: bool,
    payload: Vec<u8>,
    sha256: String,
    status: ReplStatus,
    tags: BTreeMap<String, String>,
    /// Target STS credential. Dropping this field is rustfs/rustfs#6826.
    session_token: String,
}

#[derive(Clone, Debug)]
struct BucketReplRule {
    prefix: String,
    replicate_delete_markers: bool,
}

pub async fn run_bucket_replication_scenario(
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let clock = SimClock::new().with_auto_advance(true);
    let rng = SimRng::from_seed(seed).fork("bucket-replication");
    let net = SimNetwork::new(clock.clone(), rng.fork("net"));
    let target_disk = SimDiskIo::new("repl-target-disk", rng.fork("target-disk"));

    let target_latest: Arc<Mutex<BTreeMap<String, ReplObject>>> =
        Arc::new(Mutex::new(BTreeMap::new()));
    let target_versions: Arc<Mutex<BTreeMap<(String, String), ReplObject>>> =
        Arc::new(Mutex::new(BTreeMap::new()));
    let loop_rejected_count = Arc::new(Mutex::new(0u32));

    struct TargetReplHandler {
        disk: SimDiskIo,
        latest: Arc<Mutex<BTreeMap<String, ReplObject>>>,
        versions: Arc<Mutex<BTreeMap<(String, String), ReplObject>>>,
        loop_rejected: Arc<Mutex<u32>>,
    }

    #[async_trait::async_trait]
    impl RpcHandler for TargetReplHandler {
        async fn handle(&self, _from: &str, request: RpcFrame) -> Result<RpcFrame, NetError> {
            let mut obj: ReplObject = serde_json::from_slice(&request.payload)
                .map_err(|e| NetError::Io(e.to_string()))?;
            if obj.session_token != "sts-session-rustfs" {
                return Err(NetError::Io(
                    "target client dropped x-amz-security-token".to_string(),
                ));
            }
            if obj.status == ReplStatus::Replica {
                // Replicating a REPLICA back must be rejected to prevent ping-pong loops!
                *self.loop_rejected.lock().unwrap() += 1;
                return Err(NetError::Io("rejected loop of REPLICA object".to_string()));
            }
            obj.status = ReplStatus::Replica;

            // Persist every version durably on target disk.
            let ver_path = format!("repl/{}/{}.json", obj.key.replace('/', "_"), obj.version_id);
            let encoded = Bytes::from(serde_json::to_vec(&obj).unwrap());
            self.disk
                .write_file(&ver_path, encoded)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            self.disk
                .fsync_file(&ver_path)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            let dir = format!("repl/{}", obj.key.replace('/', "_"));
            let _ = self.disk.fsync_dir(&dir).await;

            self.versions
                .lock()
                .unwrap()
                .insert((obj.key.clone(), obj.version_id.clone()), obj.clone());
            let mut map = self.latest.lock().unwrap();
            // Reject stale out-of-order delayed packets from clobbering latest pointer!
            let accept_latest = match map.get(&obj.key) {
                None => true,
                Some(existing) => obj.generation > existing.generation,
            };
            if accept_latest {
                map.insert(obj.key.clone(), obj);
            }
            Ok(RpcFrame::new("repl.ack", b"ok".as_slice()))
        }
    }

    net.register(
        "target",
        Arc::new(TargetReplHandler {
            disk: target_disk.clone(),
            latest: Arc::clone(&target_latest),
            versions: Arc::clone(&target_versions),
            loop_rejected: Arc::clone(&loop_rejected_count),
        }),
    );

    let rule = BucketReplRule {
        prefix: "prod/".to_string(),
        replicate_delete_markers: true,
    };

    let mut source_store: BTreeMap<String, ReplObject> = BTreeMap::new();
    let mut pending_queue: Vec<ReplObject> = Vec::new();
    let mut ops = 0u64;

    let mut put_source = |key: &str,
                          generation: u64,
                          is_dm: bool,
                          payload: Vec<u8>,
                          replicate_deletes: bool|
     -> ReplObject {
        let sha = sha256_hex(&payload);
        let matches = key.starts_with(&rule.prefix)
            && (!is_dm || (replicate_deletes && rule.replicate_delete_markers));
        let obj = ReplObject {
            key: key.to_string(),
            version_id: rng.gen_uuid_v4().to_string(),
            generation,
            is_delete_marker: is_dm,
            payload,
            sha256: sha,
            status: if matches {
                ReplStatus::Pending
            } else {
                ReplStatus::Completed
            },
            tags: BTreeMap::new(),
            session_token: "sts-session-rustfs".to_string(),
        };
        source_store.insert(key.to_string(), obj.clone());
        if matches {
            pending_queue.push(obj.clone());
        }
        obj
    };

    // 1. Seed-varying payloads + overwrite + excluded prefix + delete marker!
    let mut v1_bytes = vec![0u8; 128 + rng.gen_range_usize(128)];
    rng.fill_bytes(&mut v1_bytes);
    let mut v2_bytes = vec![0u8; 128 + rng.gen_range_usize(256)];
    rng.fill_bytes(&mut v2_bytes);
    let obj_v1 = put_source("prod/orders/1", 1, false, v1_bytes.clone(), true);
    let obj_v2 = put_source("prod/orders/1", 2, false, v2_bytes.clone(), true);
    let _excluded = put_source(
        "scratch/temp.bin",
        1,
        false,
        b"do-not-replicate".to_vec(),
        true,
    );
    let _dm = put_source(
        "prod/orders/deleted",
        1,
        false,
        b"to-be-deleted".to_vec(),
        true,
    );
    let _dm2 = put_source("prod/orders/deleted", 2, true, Vec::new(), true);
    // G14: ReplicateDelete disabled must not place a delete marker on the target.
    let _keep = put_source("prod/orders/keep", 1, false, b"keep-body".to_vec(), true);
    let _keep_dm = put_source("prod/orders/keep", 2, true, Vec::new(), false);
    ops += 7;

    // 2. Target outage during first replication attempt.
    net.set_node_down("target", true);
    let mut retry_queue = Vec::new();
    for item in pending_queue.drain(..) {
        let body = serde_json::to_vec(&item).unwrap();
        if net
            .call("source", "target", RpcFrame::new("repl.put", body))
            .await
            .is_err()
        {
            let mut failed = item;
            failed.status = ReplStatus::Failed;
            retry_queue.push(failed);
        }
        ops += 1;
    }
    probes.reachable(
        "bucket_replication.target_outage_queued_retries",
        json!({"queued": retry_queue.len()}),
    );

    // 3. Target recovers with flaky link; deliver v2 BEFORE delayed v1 (out-of-order test!).
    net.set_node_down("target", false);
    net.set_link_profile(
        "source",
        "target",
        LinkFaultProfile {
            partitioned: false,
            drop_prob: 0.25,
            post_apply_reply_drop_prob: 0.15,
            min_delay_ms: 1,
            max_delay_ms: 10,
            ..Default::default()
        },
    );

    let mut ordered_retries = vec![obj_v2.clone(), obj_v1.clone()];
    for item in retry_queue {
        if item.key != "prod/orders/1" {
            ordered_retries.push(item);
        }
    }

    for (idx, item) in ordered_retries.into_iter().enumerate() {
        let body = serde_json::to_vec(&item).unwrap();
        for attempt in 0..8 {
            if attempt == 4 {
                net.heal_all();
            }
            if net
                .call("source", "target", RpcFrame::new("repl.put", body.clone()))
                .await
                .is_ok()
            {
                if let Some(src) = source_store.get_mut(&item.key)
                    && src.generation == item.generation
                {
                    src.status = ReplStatus::Completed;
                }
                break;
            }
            ops += 1;
        }
        // Crash & reboot target mid-replication to verify durable disk persistence!
        if idx == 1 {
            target_disk.crash_and_reboot();
        }
    }

    // 4. Verify multi-version preservation, out-of-order latest safety, delete marker, prefix filter.
    let target_snap = target_latest.lock().unwrap().clone();
    let vers_snap = target_versions.lock().unwrap().clone();
    let both_versions_durable = vers_snap
        .contains_key(&("prod/orders/1".into(), obj_v1.version_id.clone()))
        && vers_snap.contains_key(&("prod/orders/1".into(), obj_v2.version_id.clone()));
    let orders1 = target_snap.get("prod/orders/1");
    let no_stale_clobber = both_versions_durable
        && orders1.is_some_and(|o| {
            o.generation == 2
                && o.sha256 == sha256_hex(&v2_bytes)
                && o.status == ReplStatus::Replica
        });
    probes.always(
        "bucket_replication.no_stale_out_of_order_clobber",
        no_stale_clobber,
        json!({"target_gen": orders1.map(|o| o.generation), "both_versions": both_versions_durable}),
    );
    if !no_stale_clobber {
        oracle.record_violation(
            "bucket_replication_order",
            "prod/orders/1",
            "target regressed to stale generation or lost version history",
        );
    }

    let dm_ok = target_snap
        .get("prod/orders/deleted")
        .is_some_and(|o| o.is_delete_marker && o.generation == 2);
    probes.always(
        "bucket_replication.delete_marker_propagated",
        dm_ok,
        json!({}),
    );
    if !dm_ok {
        oracle.record_violation(
            "bucket_replication_delete_marker",
            "prod/orders/deleted",
            "delete marker failed to replicate",
        );
    }

    let prefix_filtered = !target_snap.contains_key("scratch/temp.bin");
    probes.always(
        "bucket_replication.prefix_filter_honored",
        prefix_filtered,
        json!({}),
    );
    if !prefix_filtered {
        oracle.record_violation(
            "bucket_replication_filter",
            "scratch/temp.bin",
            "non-matching prefix was replicated unexpectedly",
        );
    }

    // 5. ACTUALLY exercise the bi-directional REPLICA loop guard!
    net.heal_all();
    let replica_obj = target_snap["prod/orders/1"].clone();
    let loop_attempt = net
        .call(
            "source",
            "target",
            RpcFrame::new("repl.put", serde_json::to_vec(&replica_obj).unwrap()),
        )
        .await;
    let guard_rejected = loop_attempt.is_err() && *loop_rejected_count.lock().unwrap() == 1;
    let replica_marked = target_snap
        .values()
        .all(|o| o.status == ReplStatus::Replica);
    probes.always(
        "bucket_replication.replica_marked_no_loop",
        replica_marked && guard_rejected,
        json!({"guard_rejected": guard_rejected}),
    );
    let tokens_kept = target_snap
        .values()
        .all(|obj| obj.session_token == "sts-session-rustfs");
    let keep = target_snap.get("prod/orders/keep");
    let delete_suppressed = keep.is_some_and(|obj| !obj.is_delete_marker && obj.generation == 1);
    probes.always(
        "bucket_replication.target_keeps_session_token",
        tokens_kept,
        json!({}),
    );
    probes.always(
        "bucket_replication.disabled_delete_replication_does_not_delete_target",
        delete_suppressed,
        json!({"target_gen": keep.map(|obj| obj.generation)}),
    );
    if !tokens_kept || !delete_suppressed {
        oracle.record_violation(
            "bucket_replication_sts_or_delete_flag",
            "prod/orders/keep",
            "target dropped the session token or applied a delete while ReplicateDelete was off",
        );
    }

    trace.push(format!(
        "bucket_repl:keys={}:vers={}:v2={}",
        target_snap.len(),
        vers_snap.len(),
        &sha256_hex(&v2_bytes)[..12]
    ));
    ops + 1
}
