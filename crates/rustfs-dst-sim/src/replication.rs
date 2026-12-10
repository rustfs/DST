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
//! - Domain #2: **Bucket Replication** (async cross-cluster version & delete-marker replication)

use crate::erasure::sha256_hex;
use crate::oracle::ConsistencyOracle;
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

/// Hybrid Logical Clock (HLC) causal stamp so wall-clock skew on one site can
/// never let a causally-older write overwrite a causally-newer write ([S-04]).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct CausalStamp {
    logical: u64,
    hlc_ms: i64,
    origin_site: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SiteEntity {
    entity_key: String, // e.g. "iam:user:alice", "policy:readonly", "bucket:app", "obj:app/k1"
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

    /// Apply a local or replicated entity using deterministic causal LWW rules.
    /// Returns `true` if the state changed (new winning version), `false` if duplicate/stale.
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

        // Advance local Lamport & HLC clocks past incoming causal stamp.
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
                .write_file("site-repl/state.json", bytes::Bytes::from(snap))
                .await;
            let _ = self.disk.fsync_file("site-repl/state.json").await;
            let _ = crate::ecstore::fsync_dir_chain(&self.disk, "site-repl").await;
        }
        changed
    }

    async fn crash_and_recover(&self) {
        self.disk.crash_and_reboot();
        if let Ok(bytes) = self.disk.read_file("site-repl/state.json").await
            && let Ok(restored) = serde_json::from_slice::<BTreeMap<String, SiteEntity>>(&bytes)
        {
            *self.state.lock().unwrap() = restored;
        } else {
            self.state.lock().unwrap().clear();
        }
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

    // Helper: push an entity from origin to all peers, queuing failed deliveries for anti-entropy retry.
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

    // 1. Healthy baseline IAM user, policy, bucket, and object replication.
    let e_user = sites["site-a"]
        .local_mutate("iam:user:alice", "enabled:readwrite", false)
        .await;
    broadcast(&net, "site-a", &site_ids, &e_user, &mut backlog).await;
    let e_bucket = sites["site-b"]
        .local_mutate("bucket:finance", "versioning=enabled", false)
        .await;
    broadcast(&net, "site-b", &site_ids, &e_bucket, &mut backlog).await;
    ops += 2;

    // 2. Inject clock skew (+/- 30s) + partition site-a from {site-b, site-c} + asymmetric cut b->c.
    clock.set_node_skew_ms("site-a", 30_000);
    clock.set_node_skew_ms("site-c", -25_000);
    net.partition_groups(
        &["site-a".to_string()],
        &["site-b".to_string(), "site-c".to_string()],
    );
    net.partition_one_way("site-b", "site-c");
    trace.push("site_repl:partition_and_skew".to_string());

    // 3. Split-brain conflicting policy updates + disjoint user/object creations across partitions.
    let conflict_a = sites["site-a"]
        .local_mutate("policy:analytics", "allow:s3:GetObject", false)
        .await;
    broadcast(&net, "site-a", &site_ids, &conflict_a, &mut backlog).await;
    let conflict_b = sites["site-b"]
        .local_mutate("policy:analytics", "allow:s3:GetObject,PutObject", false)
        .await;
    broadcast(&net, "site-b", &site_ids, &conflict_b, &mut backlog).await;

    let user_c = sites["site-c"]
        .local_mutate("iam:user:charlie", "enabled:admin", false)
        .await;
    broadcast(&net, "site-c", &site_ids, &user_c, &mut backlog).await;

    // 4. Crash & reboot site-c mid-partition.
    net.set_node_down("site-c", true);
    sites["site-c"].crash_and_recover().await;
    probes.reachable(
        "site_replication.site_crash_during_partition",
        json!({"seed": seed}),
    );
    ops += 4;

    // 5. Heal network, bring site-c back up, replay backlog + full anti-entropy gossip twice (idempotency!).
    net.heal_all();
    net.set_node_down("site-c", false);
    clock.clear_faults();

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

    // Two full anti-entropy mesh sync rounds (also proves idempotent replay & zero replication loops).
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

    let required_keys = [
        "iam:user:alice",
        "iam:user:charlie",
        "bucket:finance",
        "policy:analytics",
    ];
    let all_present = required_keys.iter().all(|k| snap_a.contains_key(*k));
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
    trace.push(format!("site_repl:converged_entities={}", snap_a.len()));
    ops
}

// ---------------------------------------------------------------------------
// Domain #2: Bucket Replication (Cross-Cluster Async Object & Delete-Marker)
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReplicationQueueAdmission {
    Queued,
    Skipped,
    Missed,
}

/// Models `ReplicationPool::queue_replica_delete_task` (`rustfs/rustfs#9892-B5`):
/// awaiting worker-list lookup (`workers.read()`) MUST happen BEFORE claiming an
/// `in_flight` slot, so cancelling the admission future under `workers` write-lock
/// contention never leaks the key in `in_flight` and leaves retries `Queued`.
struct SimReplicationPool {
    workers: tokio::sync::RwLock<Vec<tokio::sync::mpsc::Sender<ReplObject>>>,
    in_flight: Mutex<BTreeSet<(String, String)>>,
}

impl SimReplicationPool {
    fn new() -> Self {
        Self {
            workers: tokio::sync::RwLock::new(Vec::new()),
            in_flight: Mutex::new(BTreeSet::new()),
        }
    }

    async fn worker_queue_channel(
        &self,
        key: &str,
    ) -> Option<tokio::sync::mpsc::Sender<ReplObject>> {
        let workers = self.workers.read().await;
        if workers.is_empty() {
            return None;
        }
        let idx = key
            .bytes()
            .fold(0usize, |acc, b| acc.wrapping_add(b as usize))
            % workers.len();
        Some(workers[idx].clone())
    }

    async fn queue_replica_delete_task(&self, obj: ReplObject) -> ReplicationQueueAdmission {
        // Resolve the worker channel before mutating `in_flight` so a cancelled
        // wait on `workers` never leaves an orphaned in-flight entry.
        let Some(channel) = self.worker_queue_channel(&obj.key).await else {
            return ReplicationQueueAdmission::Missed;
        };
        let entry = (obj.key.clone(), obj.version_id.clone());
        {
            let mut in_flight = self.in_flight.lock().expect("in_flight lock");
            if !in_flight.insert(entry.clone()) {
                return ReplicationQueueAdmission::Skipped;
            }
        }
        if channel.try_send(obj).is_err() {
            self.in_flight
                .lock()
                .expect("in_flight lock")
                .remove(&entry);
            return ReplicationQueueAdmission::Missed;
        }
        ReplicationQueueAdmission::Queued
    }

    fn finish_delete(&self, obj: &ReplObject) {
        self.in_flight
            .lock()
            .expect("in_flight lock")
            .remove(&(obj.key.clone(), obj.version_id.clone()));
    }

    fn in_flight_len(&self) -> usize {
        self.in_flight.lock().expect("in_flight lock").len()
    }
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

    let target_store: Arc<Mutex<BTreeMap<String, ReplObject>>> =
        Arc::new(Mutex::new(BTreeMap::new()));
    let target_ref = Arc::clone(&target_store);
    let target_loop_triggered = Arc::new(Mutex::new(false));
    let loop_ref = Arc::clone(&target_loop_triggered);

    struct TargetReplHandler {
        store: Arc<Mutex<BTreeMap<String, ReplObject>>>,
        loop_flag: Arc<Mutex<bool>>,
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
                *self.loop_flag.lock().unwrap() = true;
                return Err(NetError::Io("rejected loop of REPLICA object".to_string()));
            }
            obj.status = ReplStatus::Replica;
            let mut map = self.store.lock().unwrap();
            // Reject stale out-of-order delayed replication packets!
            let accept = match map.get(&obj.key) {
                None => true,
                Some(existing) => obj.generation > existing.generation,
            };
            if accept {
                map.insert(obj.key.clone(), obj);
            }
            Ok(RpcFrame::new("repl.ack", b"ok".as_slice()))
        }
    }

    net.register(
        "target",
        Arc::new(TargetReplHandler {
            store: target_ref,
            loop_flag: loop_ref,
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

    // 1. Write matching objects, a non-matching object, and an overwrite on same key.
    let v1_bytes = b"prod-order-v1-payload".to_vec();
    let v2_bytes = b"prod-order-v2-latest-payload".to_vec();
    let obj_v1 = put_source("prod/orders/1", 1, false, v1_bytes, true);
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

    // 2. Simulate target outage + packet loss during first replication attempt.
    net.set_node_down("target", true);
    let mut retry_queue = Vec::new();
    for item in pending_queue.drain(..) {
        let body = serde_json::to_vec(&item).unwrap();
        match net
            .call("source", "target", RpcFrame::new("repl.put", body))
            .await
        {
            Ok(_) => {}
            Err(_) => {
                let mut failed = item;
                failed.status = ReplStatus::Failed;
                retry_queue.push(failed);
            }
        }
        ops += 1;
    }
    probes.reachable(
        "bucket_replication.target_outage_queued_retries",
        json!({"queued": retry_queue.len()}),
    );

    // 3. Bring target back online with flaky link, deliver v2 BEFORE delayed v1 (out-of-order test!).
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
        },
    );

    // Deliver obj_v2 first, then stale obj_v1 afterwards!
    let mut ordered_retries = vec![obj_v2.clone(), obj_v1.clone()];
    for item in retry_queue {
        if item.key != "prod/orders/1" {
            ordered_retries.push(item);
        }
    }

    for item in ordered_retries {
        let body = serde_json::to_vec(&item).unwrap();
        // Retry until acknowledged (or heal link after 5 retries).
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
    }

    // 4. Verify bi-directional loop guard: REPLICA objects must never re-enqueue.
    let target_snap = target_store.lock().unwrap().clone();
    let orders1 = target_snap.get("prod/orders/1");
    let no_stale_clobber = orders1.is_some_and(|o| {
        o.generation == 2 && o.sha256 == sha256_hex(&v2_bytes) && o.status == ReplStatus::Replica
    });
    probes.always(
        "bucket_replication.no_stale_out_of_order_clobber",
        no_stale_clobber,
        json!({"target_gen": orders1.map(|o| o.generation)}),
    );
    if !no_stale_clobber {
        oracle.record_violation(
            "bucket_replication_order",
            "prod/orders/1",
            "target regressed to stale generation or corrupted SHA-256",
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

    // Explicitly verify a REPLICA object is NOT re-replicated in bi-directional configs.
    let replica_requeue_blocked = target_snap
        .values()
        .all(|o| o.status == ReplStatus::Replica);
    probes.always(
        "bucket_replication.replica_marked_no_loop",
        replica_requeue_blocked && !*target_loop_triggered.lock().unwrap(),
        json!({}),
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

    // 5. PR #9892-B5: Cancelled `queue_replica_delete_task` admission under
    //    `workers` write-lock contention must leave `in_flight` empty (0) so
    //    subsequent retry returns `Queued` and replicates cleanly.
    net.heal_all();
    let pool = SimReplicationPool::new();
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    let mut workers_guard = pool.workers.write().await;
    workers_guard.push(tx);

    let cancel_delete = ReplObject {
        key: "prod/orders/cancelled-delete".to_string(),
        version_id: rng.gen_uuid_v4().to_string(),
        generation: 1,
        is_delete_marker: true,
        payload: Vec::new(),
        sha256: sha256_hex(&[]),
        status: ReplStatus::Pending,
        tags: BTreeMap::new(),
        session_token: "sts-session-rustfs".to_string(),
    };
    let mut waiting = Box::pin(pool.queue_replica_delete_task(cancel_delete.clone()));
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    let was_pending = std::future::Future::poll(waiting.as_mut(), &mut cx).is_pending();
    // Cancel the blocked admission before releasing the `workers` write lock.
    drop(waiting);
    let empty_after_cancel = pool.in_flight_len() == 0;
    drop(workers_guard);

    let retry_admission = pool.queue_replica_delete_task(cancel_delete.clone()).await;
    let duplicate_while_in_flight = pool.queue_replica_delete_task(cancel_delete.clone()).await;
    let replicated_after_retry = match rx.try_recv() {
        Ok(queued_obj) => {
            let body = serde_json::to_vec(&queued_obj).expect("serialize queued delete");
            let acked = net
                .call("source", "target", RpcFrame::new("repl.put", body))
                .await
                .is_ok();
            pool.finish_delete(&queued_obj);
            ops += 1;
            acked
        }
        Err(_) => false,
    };
    let empty_after_finish = pool.in_flight_len() == 0;
    let target_has_cancelled_delete = target_store
        .lock()
        .unwrap()
        .get("prod/orders/cancelled-delete")
        .is_some_and(|o| {
            o.is_delete_marker
                && o.version_id == cancel_delete.version_id
                && o.status == ReplStatus::Replica
        });

    let cancelled_admission_ok = was_pending
        && empty_after_cancel
        && retry_admission == ReplicationQueueAdmission::Queued
        && duplicate_while_in_flight == ReplicationQueueAdmission::Skipped
        && replicated_after_retry
        && empty_after_finish
        && target_has_cancelled_delete;
    probes.always(
        "bucket_replication.cancelled_delete_admission_remains_retryable",
        cancelled_admission_ok,
        json!({
            "was_pending": was_pending,
            "empty_after_cancel": empty_after_cancel,
            "retry_admission": format!("{retry_admission:?}"),
            "duplicate_while_in_flight": format!("{duplicate_while_in_flight:?}"),
            "empty_after_finish": empty_after_finish,
            "replicated_after_retry": replicated_after_retry,
            "target_has_cancelled_delete": target_has_cancelled_delete,
        }),
    );
    if !cancelled_admission_ok {
        oracle.record_violation(
            "bucket_replication_cancelled_delete_admission",
            "prod/orders/cancelled-delete",
            "cancelled replica delete admission leaked in_flight state or failed retry replication",
        );
    }

    let final_target_len = target_store.lock().unwrap().len();
    trace.push(format!("bucket_repl:replicated_keys={final_target_len}"));
    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn expired_retention_rejection_survives_crash_without_blocking_other_targets() {
        let disk = SimDiskIo::new("retention-rejection", SimRng::from_seed(10261));
        let status = "version-status.json";
        let expired_until = 100_i64;
        let targets = ["rejected", "transient", "accepts-expired-retention"];

        // The model persists the target's rejection and FAILED status in one
        // object-version update. A transient target has no rejection evidence.
        let initial = BTreeMap::from([
            (targets[0], ("FAILED", Some(expired_until))),
            (targets[1], ("FAILED", None)),
            (targets[2], ("COMPLETED", None)),
        ]);
        let encoded = serde_json::to_vec(&initial).expect("serialize status");
        disk.write_file("next.json", encoded.into())
            .await
            .expect("stage status");
        disk.fsync_file("next.json").await.expect("sync status");
        disk.rename("next.json", status)
            .await
            .expect("publish status");
        disk.fsync_dir("").await.expect("sync directory");

        // Recovered scanner and MRF reads should agree across process crashes.
        for _ in 0..4 {
            disk.crash_and_reboot();
            let persisted = disk.read_file(status).await.expect("read committed status");
            let recovered: BTreeMap<String, (String, Option<i64>)> =
                serde_json::from_slice(&persisted).expect("decode recovered status");
            let admit = |deadline, manual| {
                targets
                    .into_iter()
                    .filter(|arn| {
                        let (status, rejected_deadline) = &recovered[*arn];
                        manual || (status == "FAILED" && *rejected_deadline != Some(deadline))
                    })
                    .collect::<Vec<_>>()
            };
            assert_eq!(admit(expired_until, false), ["transient"]);
            assert!(admit(expired_until, true).contains(&"rejected"));
            assert!(admit(expired_until + 1, false).contains(&"rejected"));
            assert_eq!(recovered["rejected"].0, "FAILED");
        }
    }
}
