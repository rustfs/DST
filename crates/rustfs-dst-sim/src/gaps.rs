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

//! Gap scenarios for open `rustfs/rustfs` issues.
//!
//! These runs execute `SimECStore`, the erasure codec, or a small state machine
//! in this repository. A passing report is not evidence that `rustfs/rustfs`
//! itself has the same behavior. Issue numbers record the intended product
//! invariant.

use crate::ecstore::{
    ConditionalRead, InlineObjectMeta, PutConditions, SimCluster, StoreError, conditional_read,
};
use crate::erasure::{decode_data, range_http_status, read_range};
use crate::oracle::ConsistencyOracle;
use crate::topology::{TopologyKind, TopologySpec};
use bytes::Bytes;
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::clock::Clock;
use rustfs_dst_runtime::disk::{DiskIo, SimDiskIo};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

fn hex_bytes(bytes: impl AsRef<[u8]>) -> String {
    bytes
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn cluster_fingerprint(cluster: &SimCluster) -> String {
    let mut hasher = Sha256::new();
    for (node_id, env) in &cluster.nodes {
        for (idx, disk) in env.disks.iter().enumerate() {
            hasher.update(node_id.as_bytes());
            hasher.update((idx as u64).to_le_bytes());
            hasher.update(disk.durable_state_hash());
        }
    }
    hex_bytes(hasher.finalize())
}

fn range_status_of_store(result: &Result<crate::ecstore::RangeGet, StoreError>) -> u16 {
    match result {
        Ok(read) => read.status,
        Err(_) => 500,
    }
}

async fn load_shards(
    cluster: &SimCluster,
    bucket: &str,
    key: &str,
    version_id: &str,
) -> Vec<Option<Vec<u8>>> {
    let mut slots = vec![None; cluster.topology.total_drives];
    for (node, drive, global) in cluster.drive_slots() {
        let path = format!("{bucket}/{key}/{version_id}/part.1");
        let disk = &cluster.nodes[&node].disks[drive];
        slots[global] = disk.read_file(&path).await.ok().map(|bytes| bytes.to_vec());
    }
    slots
}

async fn exercise_ec0_set(
    cluster: &SimCluster,
    probes: &ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
    label: &str,
) -> u64 {
    let nodes = cluster.topology.node_ids();
    let bucket = format!("ec0-{label}");
    let key = "obj";
    let payload = b"ec0-payload-for-range-get!!".to_vec();
    let put = cluster
        .put_object(&nodes[0], &bucket, key, &payload, PutConditions::default())
        .await
        .expect("ec0 put");
    let full = format!("{bucket}/{key}");
    let hash = oracle.record_submitted_payload(&full, &payload);
    oracle.record_acked_put(&full, put.generation, put.version_id.clone(), hash);
    let got = cluster
        .get_object(&nodes[0], &bucket, key)
        .await
        .expect("ec0 get");
    oracle.check_get_result(&full, &got);
    let intact = cluster
        .get_object_range(&nodes[0], &bucket, key, 2, 8)
        .await
        .expect("intact range");
    let intact_ok = intact.status == 206 && intact.body == payload[2..8];

    let slots = load_shards(cluster, &bucket, key, &put.version_id).await;
    let mut punched_closed =
        slots.len() == cluster.topology.total_drives && slots.iter().all(Option::is_some);
    for idx in 0..cluster.topology.data_shards {
        let mut punched = slots.clone();
        punched[idx] = None;
        let decoded = decode_data(
            &punched,
            cluster.topology.data_shards,
            cluster.topology.parity_shards,
            payload.len(),
        );
        let ranged = read_range(
            &punched,
            cluster.topology.data_shards,
            cluster.topology.parity_shards,
            payload.len(),
            0,
            4,
        );
        if decoded.is_ok() || range_http_status(&ranged) == 206 {
            punched_closed = false;
        }
    }

    let (node, drive, _) = cluster.drive_slots()[0].clone();
    let removed = cluster
        .remove_object_data_shard(&node, drive, &bucket, key, &put.version_id)
        .await;
    let get_missing = cluster.get_object(&nodes[0], &bucket, key).await;
    let range_missing = cluster
        .get_object_range(&nodes[0], &bucket, key, 0, 4)
        .await;
    let _ = cluster.heal_object(&nodes[0], &bucket, key).await;
    let still_missing = cluster.get_object(&nodes[0], &bucket, key).await.is_err();
    let fail_closed = removed
        && get_missing.is_err()
        && range_missing.is_err()
        && range_status_of_store(&range_missing) != 206
        && still_missing
        && punched_closed
        && intact_ok;
    probes.always(
        "ec0.missing_data_shard_get_and_range_fail_closed",
        fail_closed,
        json!({
            "label": label,
            "parity": cluster.topology.parity_shards,
            "drives": cluster.topology.total_drives,
            "range_status": range_status_of_store(&range_missing),
        }),
    );
    if !fail_closed {
        oracle.record_violation(
            "ec0_fail_closed",
            &full,
            "missing EC:0 data shard decoded or Range GET returned 206",
        );
    }
    trace.push(format!(
        "ec0:{label}:fail_closed={fail_closed}:fp={}",
        cluster_fingerprint(cluster)
    ));
    4
}

/// G01 / G20. 1x1 SNSD and a 4-drive EC:0 set. Missing any data shard must not
/// decode, and Range GET must not answer 206. Intent: rustfs/rustfs#9764.
pub async fn run_ec0_fail_closed_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    trace.push(format!("campaign:{}", topology.name));
    let snsd = SimCluster::new(TopologyKind::OneByOne.spec(), seed);
    let multi = SimCluster::new(TopologySpec::with_parity("ec0-4", 4, 1, 0), seed ^ 0xEC0);
    exercise_ec0_set(&snsd, &probes, oracle, trace, "1x1").await
        + exercise_ec0_set(&multi, &probes, oracle, trace, "ec0-4").await
}

#[derive(Clone, Debug)]
struct ObjVersion {
    version_id: String,
    seq: u64,
    is_delete_marker: bool,
}

struct VersionChain {
    versions: Vec<ObjVersion>,
}

impl VersionChain {
    fn latest(&self) -> Option<&ObjVersion> {
        self.versions.iter().max_by_key(|version| version.seq)
    }

    fn exactly_one_latest(&self) -> bool {
        let max = self.versions.iter().map(|version| version.seq).max();
        self.versions
            .iter()
            .filter(|version| Some(version.seq) == max)
            .count()
            == 1
    }

    /// Suspended DELETE replaces the null version with a delete marker that is
    /// the newest entry, even when an older null delete marker already exists.
    fn suspended_delete(&mut self) {
        let next = self
            .versions
            .iter()
            .map(|version| version.seq)
            .max()
            .unwrap_or(0)
            + 1;
        self.versions.retain(|version| version.version_id != "null");
        self.versions.push(ObjVersion {
            version_id: "null".to_string(),
            seq: next,
            is_delete_marker: true,
        });
    }
}

/// G03. Suspended versioning must not leave a newer object as `isLatest` when a
/// null delete marker already exists. Intent: rustfs/rustfs#9713.
pub async fn run_suspended_versioning_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let cluster = SimCluster::new(topology, seed);
    let nodes = cluster.topology.node_ids();
    let bucket = "suspended";
    let key = "obj";
    let full = format!("{bucket}/{key}");
    let v1 = b"version-enabled-v1".to_vec();
    let v2 = b"version-enabled-v2".to_vec();
    let put1 = cluster
        .put_object(&nodes[0], bucket, key, &v1, PutConditions::default())
        .await
        .expect("versioned put v1");
    let put2 = cluster
        .put_object(&nodes[0], bucket, key, &v2, PutConditions::default())
        .await
        .expect("versioned put v2");
    let v2_id = put2.version_id.clone();
    let mut chain = VersionChain {
        versions: vec![
            ObjVersion {
                version_id: "null".to_string(),
                seq: 0,
                is_delete_marker: true,
            },
            ObjVersion {
                version_id: put1.version_id.clone(),
                seq: 1,
                is_delete_marker: false,
            },
            ObjVersion {
                version_id: v2_id,
                seq: 2,
                is_delete_marker: false,
            },
        ],
    };
    // The older null marker must not keep the newer object current after DELETE.
    chain.suspended_delete();
    let hash = oracle.record_submitted_payload(&full, &v2);
    oracle.record_acked_put(&full, put2.generation, put2.version_id.clone(), hash);
    let deleted = cluster
        .delete_object(&nodes[0], bucket, key)
        .await
        .expect("suspended delete");
    oracle.record_acked_delete(&full, deleted.generation, deleted.version_id.clone());

    if nodes.len() > 1 {
        cluster.network.isolate_node(&nodes[nodes.len() - 1]);
        let _ = cluster.delete_object(&nodes[0], bucket, "other").await;
        cluster.heal_infrastructure();
    }
    cluster.crash_node(&nodes[0]);
    cluster.restart_node(&nodes[0]);
    let hidden = cluster.get_object(&nodes[0], bucket, key).await;
    if let Err(StoreError::NotFound(_)) = &hidden {
        oracle.check_read_not_found(&full);
    }
    let latest = chain.latest().cloned();
    let latest_is_null_marker = latest.as_ref().is_some_and(|version| {
        version.version_id == "null" && version.is_delete_marker && chain.exactly_one_latest()
    });
    let older_object_not_latest = chain.versions.iter().any(|version| {
        version.seq == 2
            && !version.is_delete_marker
            && latest
                .as_ref()
                .is_some_and(|current| version.seq != current.seq)
    });
    let data_plane_hidden = matches!(hidden, Err(StoreError::NotFound(_)));
    let ok = latest_is_null_marker && older_object_not_latest && data_plane_hidden;
    probes.always(
        "versioning.suspended_delete_null_marker_is_latest",
        ok,
        json!({
            "latest": latest.map(|version| version.version_id.clone()),
            "hidden": data_plane_hidden,
        }),
    );
    if !ok {
        oracle.record_violation(
            "suspended_version_is_latest",
            &full,
            "suspended delete left a newer object version current",
        );
    }
    trace.push(format!(
        "suspended:latest_dm={latest_is_null_marker}:fp={}",
        cluster_fingerprint(&cluster)
    ));
    4
}

#[derive(Clone, Copy)]
struct LockPeer {
    id: &'static str,
    delay_ms: u64,
}

/// Quorum acquire that does not wait out a straggler once enough peers have
/// answered inside the budget. A schedule can still return
/// `namespace_lock_timeout` when quorum itself is late.
fn replay_lock_acquire(
    peers: &[LockPeer],
    quorum: usize,
    budget_ms: u64,
) -> Result<u64, &'static str> {
    let mut order = peers.to_vec();
    order.sort_by_key(|peer| (peer.delay_ms, peer.id));
    let mut granted = 0usize;
    let mut elapsed = 0u64;
    for peer in order {
        if peer.delay_ms > budget_ms || granted >= quorum {
            break;
        }
        elapsed = elapsed.max(peer.delay_ms);
        granted += 1;
    }
    if granted >= quorum && elapsed <= budget_ms {
        Ok(elapsed)
    } else {
        Err("namespace_lock_timeout")
    }
}

/// G08. Replays a 503 schedule and checks Head/GET on `SimECStore` after one
/// node stops while write quorum remains. Intent: #9329 #8822 #9586 #9518 #9028.
pub async fn run_lock_congestion_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let fast = [
        LockPeer {
            id: "n1",
            delay_ms: 10,
        },
        LockPeer {
            id: "n2",
            delay_ms: 10,
        },
        LockPeer {
            id: "n3",
            delay_ms: 10,
        },
        LockPeer {
            id: "n4",
            delay_ms: 8_000,
        },
    ];
    let stalled = [
        LockPeer {
            id: "n1",
            delay_ms: 8_000,
        },
        LockPeer {
            id: "n2",
            delay_ms: 8_000,
        },
        LockPeer {
            id: "n3",
            delay_ms: 8_000,
        },
        LockPeer {
            id: "n4",
            delay_ms: 10,
        },
    ];
    let straggler = replay_lock_acquire(&fast, 3, 5_000);
    let storm = replay_lock_acquire(&stalled, 3, 5_000);
    let schedule_ok = straggler == Ok(10) && storm == Err("namespace_lock_timeout");

    let cluster = SimCluster::new(topology, seed);
    let nodes = cluster.topology.node_ids();
    let bucket = "lock-budget";
    let payload = b"small-object-under-congestion".to_vec();
    let before = cluster.clock.now_instant().as_millis();
    let put = cluster
        .put_object(&nodes[0], bucket, "a", &payload, PutConditions::default())
        .await
        .expect("put under healthy quorum");
    let elapsed = cluster
        .clock
        .now_instant()
        .as_millis()
        .saturating_sub(before);
    let full = format!("{bucket}/a");
    let hash = oracle.record_submitted_payload(&full, &payload);
    oracle.record_acked_put(&full, put.generation, put.version_id, hash);

    if nodes.len() > 1 {
        cluster.crash_node(&nodes[1]);
    }
    let head = cluster.head_object(&nodes[0], bucket, "a").await;
    let get = cluster.get_object(&nodes[0], bucket, "a").await;
    let put_b = cluster
        .put_object(
            &nodes[0],
            bucket,
            "b",
            b"after-stop",
            PutConditions::default(),
        )
        .await;
    let coherent = match (&head, &get) {
        (Ok(head), Ok(got)) => {
            oracle.check_get_result(&full, got);
            head.payload_sha256 == got.payload_sha256 && !format!("{get:?}").contains("SlowDown")
        }
        _ => false,
    };
    let within_budget = elapsed < 5_000 && put_b.is_ok();
    let ok = schedule_ok && coherent && within_budget;
    probes.always(
        "lock.quorum_acquire_does_not_wait_out_straggler",
        schedule_ok,
        json!({"straggler_ms": straggler.ok(), "storm": storm.err()}),
    );
    probes.always(
        "lock.head_200_implies_get_not_503",
        coherent && within_budget,
        json!({"elapsed_ms": elapsed, "nodes": nodes.len()}),
    );
    if !ok {
        oracle.record_violation(
            "namespace_lock_timeout",
            &full,
            "quorum still met but PUT stalled or Head/GET split into SlowDown",
        );
    }
    trace.push(format!(
        "lock:schedule={schedule_ok}:elapsed={elapsed}:coherent={coherent}:fp={}",
        cluster_fingerprint(&cluster)
    ));
    3
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FormatState {
    Absent,
    Sealed,
    Poison,
}

struct NodeBoot {
    resolves_local: bool,
    configured_drives: usize,
    enumerated_drives: usize,
    format: FormatState,
    ready: bool,
    peer_dials: u64,
}

impl NodeBoot {
    fn reboot(&mut self) {
        if self.resolves_local {
            self.enumerated_drives = self.configured_drives;
        } else {
            self.enumerated_drives = 0;
        }
        self.ready =
            self.resolves_local && self.enumerated_drives > 0 && self.format == FormatState::Sealed;
        if self.ready {
            self.peer_dials = self.peer_dials.saturating_add(1);
        }
    }
}

async fn seal_format(disk: &SimDiskIo, deployment_id: &str, crash_before_rename: bool) -> bool {
    disk.create_dir_all(".rustfs.sys")
        .await
        .expect("format dir");
    let body = format!(r#"{{"deployment_id":"{deployment_id}","version":1}}"#);
    disk.write_file(".rustfs.sys/format.json.tmp", Bytes::from(body))
        .await
        .expect("stage format");
    disk.fsync_file(".rustfs.sys/format.json.tmp")
        .await
        .expect("fsync format tmp");
    disk.fsync_dir(".rustfs.sys")
        .await
        .expect("fsync format dir");
    if crash_before_rename {
        disk.crash_and_reboot();
        if disk.read_file(".rustfs.sys/format.json").await.is_ok() {
            return false;
        }
    }
    disk.rename(".rustfs.sys/format.json.tmp", ".rustfs.sys/format.json")
        .await
        .expect("publish format");
    disk.fsync_file(".rustfs.sys/format.json")
        .await
        .expect("fsync format");
    disk.fsync_dir(".rustfs.sys")
        .await
        .expect("fsync published dir");
    disk.crash_and_reboot();
    disk.read_file(".rustfs.sys/format.json")
        .await
        .ok()
        .is_some_and(|bytes| {
            serde_json::from_slice::<serde_json::Value>(&bytes).is_ok_and(|value| {
                value["deployment_id"].as_str() == Some(deployment_id) && value["version"] == 1
            })
        })
}

/// G09. First format is retryable after a crash, a poisoned `format.json` does
/// not stay ready, and a non-local DNS answer must not report ready with zero
/// drives. Intent: #9270 #9509 #9511 #9553 #9627.
///
/// This is a bootstrap state machine on `SimDiskIo`. It does not execute
/// upstream format code.
pub async fn run_format_bootstrap_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let rng = SimRng::from_seed(seed).fork("format-bootstrap");
    let disk = SimDiskIo::new("boot-0", rng.fork("disk"));
    let deployment_id = rng.gen_uuid_v4().to_string();
    let pool_meta =
        serde_json::to_vec(&json!({"pool": deployment_id})).expect("serialize pool metadata");
    let interrupted_retryable = seal_format(&disk, &deployment_id, true).await;
    let mut boot = NodeBoot {
        resolves_local: true,
        configured_drives: topology.total_drives.max(1),
        enumerated_drives: 0,
        format: if interrupted_retryable {
            FormatState::Sealed
        } else {
            FormatState::Absent
        },
        ready: false,
        peer_dials: 0,
    };
    boot.reboot();
    let sealed_ready = boot.ready && boot.peer_dials == 1;

    disk.write_file(".rustfs.sys/format.json", Bytes::from_static(b"{not-json"))
        .await
        .expect("poison format");
    disk.fsync_file(".rustfs.sys/format.json")
        .await
        .expect("fsync poison");
    disk.fsync_dir(".rustfs.sys")
        .await
        .expect("fsync poison dir");
    disk.crash_and_reboot();
    let poison_visible = disk
        .read_file(".rustfs.sys/format.json")
        .await
        .ok()
        .is_some_and(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).is_err());
    boot.format = FormatState::Poison;
    boot.ready = false;
    boot.peer_dials = 0;
    boot.reboot();
    let poison_not_ready = poison_visible && !boot.ready && boot.peer_dials == 0;
    let repaired = seal_format(&disk, &deployment_id, false).await;
    boot.format = FormatState::Sealed;
    boot.reboot();
    let repaired_ready = repaired && boot.ready;

    boot.resolves_local = false;
    boot.format = FormatState::Sealed;
    boot.peer_dials = 0;
    boot.reboot();
    let dns_closed = !boot.ready && boot.enumerated_drives == 0 && boot.peer_dials == 0;

    let peer = SimDiskIo::new("boot-peer", rng.fork("peer"));
    peer.create_dir_all(".rustfs.sys").await.expect("peer dir");
    peer.write_file(".rustfs.sys/pool.meta", Bytes::copy_from_slice(&pool_meta))
        .await
        .expect("peer pool meta");
    peer.fsync_file(".rustfs.sys/pool.meta")
        .await
        .expect("fsync pool");
    peer.fsync_dir(".rustfs.sys").await.expect("fsync peer dir");
    let rejoining = SimDiskIo::new("boot-rejoin", rng.fork("rejoin"));
    rejoining
        .create_dir_all(".rustfs.sys")
        .await
        .expect("rejoin dir");
    rejoining
        .write_file(".rustfs.sys/pool.meta", Bytes::copy_from_slice(&pool_meta))
        .await
        .expect("rejoin pool meta");
    rejoining
        .fsync_file(".rustfs.sys/pool.meta")
        .await
        .expect("fsync rejoin pool");
    rejoining
        .fsync_dir(".rustfs.sys")
        .await
        .expect("fsync rejoin dir");
    rejoining.crash_and_reboot();
    let peer_meta = peer
        .read_file(".rustfs.sys/pool.meta")
        .await
        .expect("read peer");
    let local_meta = rejoining
        .read_file(".rustfs.sys/pool.meta")
        .await
        .expect("read local pool");
    let pool_matches = peer_meta == local_meta;
    let rebuilt = pool_matches && seal_format(&rejoining, &deployment_id, false).await;

    let ok = interrupted_retryable
        && sealed_ready
        && poison_not_ready
        && repaired_ready
        && dns_closed
        && rebuilt;
    probes.always(
        "bootstrap.format_crash_dns_and_rebuild_fail_closed",
        ok,
        json!({
            "interrupted_retryable": interrupted_retryable,
            "poison_not_ready": poison_not_ready,
            "dns_zero_drives_ready": boot.ready,
            "rebuilt": rebuilt,
        }),
    );
    if !ok {
        oracle.record_violation(
            "format_bootstrap",
            "format.json",
            "bootstrap became ready with a partial format, poison file, or zero local drives",
        );
    }
    trace.push(format!(
        "bootstrap:ok={ok}:topology={}:rejoined_disk={}",
        topology.name,
        hex_bytes(rejoining.durable_state_hash())
    ));
    6
}

/// G06. Quoted and unquoted ETags, `If-None-Match: *`, and conditional GET
/// metadata for inline and stored objects. Intent: #1458 #9136.
pub async fn run_conditional_etag_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let cluster = SimCluster::new(topology, seed);
    let nodes = cluster.topology.node_ids();
    let bucket = "cond";
    let key = "obj";
    let payload = b"conditional-etag-body".to_vec();
    let put = cluster
        .put_object(&nodes[0], bucket, key, &payload, PutConditions::default())
        .await
        .expect("seed conditional object");
    let etag = put.payload_sha256.clone();
    let unquoted_match = cluster
        .put_object(
            &nodes[0],
            bucket,
            key,
            b"match-unquoted",
            PutConditions {
                if_match_sha256: Some(etag.clone()),
                ..PutConditions::default()
            },
        )
        .await;
    let current = cluster
        .get_object(&nodes[0], bucket, key)
        .await
        .expect("read after unquoted match");
    let rng = cluster.rng.fork("conditional-replacement");
    let mut replacement = vec![0u8; 1 + rng.gen_range_usize(1024)];
    rng.fill_bytes(&mut replacement);
    let quoted_match = cluster
        .put_object(
            &nodes[0],
            bucket,
            key,
            &replacement,
            PutConditions {
                if_match_sha256: Some(format!("\"{}\"", current.payload_sha256)),
                ..PutConditions::default()
            },
        )
        .await;
    let wrong = cluster
        .put_object(
            &nodes[0],
            bucket,
            key,
            b"nope",
            PutConditions {
                if_match_sha256: Some("deadbeef".to_string()),
                ..PutConditions::default()
            },
        )
        .await;
    let live = cluster
        .get_object(&nodes[0], bucket, key)
        .await
        .expect("live etag");
    let none_unquoted = cluster
        .put_object(
            &nodes[0],
            bucket,
            key,
            b"blocked",
            PutConditions {
                if_none_match_etag: Some(live.payload_sha256.clone()),
                ..PutConditions::default()
            },
        )
        .await;
    let none_quoted = cluster
        .put_object(
            &nodes[0],
            bucket,
            key,
            b"blocked",
            PutConditions {
                if_none_match_etag: Some(format!("\"{}\"", live.payload_sha256)),
                ..PutConditions::default()
            },
        )
        .await;
    let none_star = cluster
        .put_object(
            &nodes[0],
            bucket,
            key,
            b"blocked",
            PutConditions {
                if_none_match_etag: Some("*".to_string()),
                ..PutConditions::default()
            },
        )
        .await;

    let inline = InlineObjectMeta {
        user_metadata: BTreeMap::from([("mode".to_string(), "inline".to_string())]),
        inline: true,
    };
    let stored = InlineObjectMeta {
        user_metadata: BTreeMap::from([("mode".to_string(), "stored".to_string())]),
        inline: false,
    };
    let live_quoted = format!("\"{}\"", live.payload_sha256);
    let inline_304 = conditional_read(
        &live.payload_sha256,
        &inline,
        Some(&live.payload_sha256),
        None,
    );
    let inline_304_quoted =
        conditional_read(&live.payload_sha256, &inline, Some(&live_quoted), None);
    let stored_304 = conditional_read(
        &live.payload_sha256,
        &stored,
        Some(&format!("\"{}\"", live.payload_sha256)),
        None,
    );
    let metadata_kept = matches!(
        (&inline_304, &inline_304_quoted, &stored_304),
        (
            ConditionalRead::NotModified { metadata: a },
            ConditionalRead::NotModified { metadata: b },
            ConditionalRead::NotModified { metadata: c },
        ) if a.get("mode").map(String::as_str) == Some("inline")
            && b.get("mode").map(String::as_str) == Some("inline")
            && c.get("mode").map(String::as_str) == Some("stored")
    );
    let mismatch_fails = matches!(
        conditional_read(&live.payload_sha256, &inline, None, Some("nope")),
        ConditionalRead::Failed
    );
    let writes_ok = live.payload == replacement
        && unquoted_match.is_ok()
        && quoted_match.is_ok()
        && matches!(wrong, Err(StoreError::PreconditionFailed))
        && matches!(none_unquoted, Err(StoreError::PreconditionFailed))
        && matches!(none_quoted, Err(StoreError::PreconditionFailed))
        && matches!(none_star, Err(StoreError::PreconditionFailed));
    let full = format!("{bucket}/{key}");
    let hash = oracle.record_submitted_payload(&full, &live.payload);
    oracle.record_acked_put(&full, live.generation, live.version_id.clone(), hash);
    oracle.check_get_result(&full, &live);
    let ok = writes_ok && metadata_kept && mismatch_fails;
    probes.always(
        "s3.etag_quotes_and_conditional_get_keep_metadata",
        ok,
        json!({"writes_ok": writes_ok, "metadata_kept": metadata_kept}),
    );
    if !ok {
        oracle.record_violation(
            "conditional_etag",
            &full,
            "unquoted ETag or conditional GET metadata check failed",
        );
    }
    trace.push(format!(
        "cond:ok={ok}:etag_prefix={}",
        &live.payload_sha256[..8]
    ));
    8
}

/// G10. Three-node EC:1 heals one missing data shard and fails closed when the
/// loss exceeds parity. Intent: #8953. Listing-scale and gray-disk issues in the
/// same cluster are not modeled.
pub async fn run_ec1_heal_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let spec = if topology.parity_shards == 1 && topology.nodes >= 3 {
        topology
    } else {
        TopologyKind::ThreeByOne.spec()
    };
    let cluster = SimCluster::new(spec, seed);
    let nodes = cluster.topology.node_ids();
    let bucket = "ec1";
    let key = "obj";
    let payload = b"ec1-heal-payload-xxxxxxxx".to_vec();
    let put = cluster
        .put_object(&nodes[0], bucket, key, &payload, PutConditions::default())
        .await
        .expect("ec1 put");
    let full = format!("{bucket}/{key}");
    let hash = oracle.record_submitted_payload(&full, &payload);
    oracle.record_acked_put(&full, put.generation, put.version_id.clone(), hash);
    let slot0 = cluster
        .drive_slots()
        .into_iter()
        .find(|slot| slot.2 == 0)
        .expect("shard 0");
    assert!(
        cluster
            .remove_object_data_shard(&slot0.0, slot0.1, bucket, key, &put.version_id)
            .await
    );
    let rebuilt = cluster
        .get_object(&nodes[0], bucket, key)
        .await
        .expect("ec1 rebuild");
    oracle.check_get_result(&full, &rebuilt);
    let range = cluster
        .get_object_range(&nodes[0], bucket, key, 1, 4)
        .await
        .expect("ec1 range");
    let range_ok = range.status == 206 && range.body == payload[1..4];
    let healed = cluster
        .heal_object(&nodes[0], bucket, key)
        .await
        .expect("ec1 heal");
    let slot1 = cluster
        .drive_slots()
        .into_iter()
        .find(|slot| slot.2 == 1)
        .expect("shard 1");
    assert!(
        cluster
            .remove_object_data_shard(&slot0.0, slot0.1, bucket, key, &put.version_id)
            .await
    );
    assert!(
        cluster
            .remove_object_data_shard(&slot1.0, slot1.1, bucket, key, &put.version_id)
            .await
    );
    let lost = cluster.get_object(&nodes[0], bucket, key).await;
    let lost_range = cluster.get_object_range(&nodes[0], bucket, key, 0, 3).await;
    let ok = rebuilt.payload == payload
        && range_ok
        && healed >= 1
        && lost.is_err()
        && lost_range.is_err()
        && range_status_of_store(&lost_range) != 206;
    probes.always(
        "ec1.one_missing_shard_heals_two_missing_fail_closed",
        ok,
        json!({"healed": healed, "set": spec.name, "campaign": topology.name}),
    );
    if !ok {
        oracle.record_violation(
            "ec1_heal",
            &full,
            "EC:1 did not rebuild one missing shard or Range GET succeeded past parity",
        );
    }
    trace.push(format!(
        "ec1:set={}:healed={healed}:ok={ok}:fp={}",
        spec.name,
        cluster_fingerprint(&cluster)
    ));
    5
}
