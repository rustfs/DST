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

//! Model dispatch snapshots and callback ordering within one timeout correlation window.
//! A recovery probe is an explicit success. This model exercises neither wall-clock expiry
//! nor real RPC transports. Its routing decisions drive the existing SimECStore quorum path.

use crate::ecstore::{PutConditions, PutResult, SimCluster, StoreError};
use crate::topology::TopologySpec;
use rustfs_dst_runtime::rng::RngSource;
use serde_json::json;
use std::collections::BTreeSet;

#[derive(Clone, Default)]
struct Drive {
    progress: u64,
    faulty: bool,
}

struct Dispatched {
    drive: usize,
    drive_progress: u64,
    peer_progress: u64,
}

#[derive(Default)]
struct Peer {
    progress: u64,
    drives: Vec<Drive>,
    // Distinct endpoints that missed a deadline since the last peer progress.
    timed_out: BTreeSet<usize>,
}

impl Peer {
    fn dispatch(&self, drive: usize) -> Dispatched {
        Dispatched {
            drive,
            drive_progress: self.drives[drive].progress,
            peer_progress: self.progress,
        }
    }

    fn success(&mut self, drive: usize) {
        self.drives[drive].progress += 1;
        self.drives[drive].faulty = false;
        self.progress += 1;
        self.timed_out.clear();
    }

    fn timeout(&mut self, request: Dispatched) {
        let drive = &mut self.drives[request.drive];
        if drive.progress == request.drive_progress {
            drive.faulty = true;
        }
        if self.progress == request.peer_progress {
            self.timed_out.insert(request.drive);
        }
    }

    fn degraded(&self) -> bool {
        self.timed_out.len() >= 2
    }

    fn routes(&self, drive: usize) -> bool {
        !self.degraded() && !self.drives[drive].faulty
    }
}

// SimECStore reads current metadata before staging a write. On layouts with
// equal read/write thresholds the metadata read is the first operation to fail.
fn put_matches_quorum(
    result: &Result<PutResult, StoreError>,
    online: usize,
    topo: TopologySpec,
) -> bool {
    if online < topo.read_quorum {
        matches!(result, Err(StoreError::ReadQuorumNotMet { healthy, required })
            if *healthy == online && *required == topo.read_quorum)
    } else if online < topo.write_quorum {
        matches!(result, Err(StoreError::WriteQuorumNotMet { acked, required })
            if *acked == online && *required == topo.write_quorum)
    } else {
        result.is_ok()
    }
}

pub(crate) async fn run(
    cluster: &SimCluster,
    rng: &impl RngSource,
    trace: &mut Vec<String>,
) -> u64 {
    let topo = cluster.topology;
    let nodes = topo.node_ids();
    let width = topo.drives_per_node;
    let target = rng.gen_range_usize(topo.nodes);
    let first = rng.gen_range_usize(width);
    let second = (first + 1) % width;
    // Small sets may tolerate only one lost drive. Use same-drive progress in that
    // case so the independently expected survivors can still form a write quorum.
    let progressing = if topo.total_drives - topo.write_quorum < 2 {
        first
    } else {
        (first + 2) % width
    };
    let mut peers: Vec<_> = (0..topo.nodes)
        .map(|_| Peer {
            drives: vec![Drive::default(); width],
            ..Peer::default()
        })
        .collect();

    // Dispatch before a healthy completion, then deliver both delayed callbacks. With
    // two drives the completion is on the first drive; with one it is on the only drive.
    let peer = &mut peers[target];
    let mut pending = [peer.dispatch(first), peer.dispatch(second)];
    peer.success(progressing);
    if rng.gen_bool(0.5) {
        pending.reverse();
    }
    for request in pending {
        trace.push(format!("stale-timeout:{target}:{}", request.drive));
        peer.timeout(request);
    }
    let expected_fault = |p, d| p == target && (d == first || d == second) && d != progressing;
    let stale_ok = peer.timed_out.is_empty()
        && (0..width).all(|d| peer.drives[d].faulty == expected_fault(target, d));
    cluster.probes.always(
        "peer_health.stale_timeouts_preserve_progress",
        stale_ok,
        json!({"peer": target, "first": first, "second": second, "succeeded": progressing,
               "correlated": peer.timed_out}),
    );

    // Size the physical outage from the dispatched schedule, independently of the
    // health model. Leave exactly write quorum, including the drive that succeeded.
    let mut expected_eligible: Vec<_> = (0..topo.nodes)
        .flat_map(|p| (0..width).map(move |d| (p, d)))
        .filter(|&(p, d)| !expected_fault(p, d) && (p, d) != (target, progressing))
        .collect();
    let spare = expected_eligible.len() + 1 - topo.write_quorum;
    let offline: BTreeSet<_> = expected_eligible.drain(..spare).collect();
    for (p, node) in nodes.iter().enumerate() {
        for d in 0..width {
            cluster.set_drive_offline(node, d, offline.contains(&(p, d)) || !peers[p].routes(d));
        }
    }
    let bucket = "peer-progress";
    let data = b"at-quorum";
    let at = cluster
        .put_object(&nodes[0], bucket, "ack", data, PutConditions::default())
        .await;
    let read = cluster.get_object(&nodes[0], bucket, "ack").await;
    let at_ok = at.is_ok() && read.as_ref().is_ok_and(|v| v.payload == data);
    cluster.probes.always("peer_health.write_at_quorum", at_ok,
        json!({"required": topo.write_quorum, "write": format!("{at:?}"), "read_matches": read.as_ref().is_ok_and(|v| v.payload == data)}));

    cluster.set_drive_offline(&nodes[target], progressing, true);
    let below = cluster
        .put_object(
            &nodes[0],
            bucket,
            "unavailable",
            b"refuse",
            PutConditions::default(),
        )
        .await;
    let below_ok = put_matches_quorum(&below, topo.write_quorum - 1, topo);
    cluster.probes.always(
        "peer_health.write_below_quorum",
        below_ok,
        json!({"required": topo.write_quorum, "write": format!("{below:?}")}),
    );

    // A different peer's success cannot heal this one. Repeated timeouts on one
    // drive count once; two distinct endpoints in this generation suppress the peer.
    let peer = &mut peers[target];
    // Recover both endpoints before starting the independent no-progress window.
    peer.success(first);
    peer.success(second);
    let a = peer.dispatch(first);
    let duplicate = peer.dispatch(first);
    let b = peer.dispatch(second);
    let late = peer.dispatch(first);
    if topo.nodes > 1 {
        peers[(target + 1) % topo.nodes].success(0);
    }
    let peer = &mut peers[target];
    peer.timeout(a);
    peer.timeout(duplicate);
    let one = !peer.degraded() && peer.drives[first].faulty;
    peer.timeout(b);
    let genuine = peer.degraded() == (width > 1) && !peer.routes(first);
    let correlated = peer.timed_out.len();
    cluster.probes.always("peer_health.distinct_stalls_in_one_generation", one && genuine,
        json!({"peer": target, "distinct": correlated, "drives_per_node": width, "degraded": peer.degraded()}));
    // Apply that peer-wide routing decision to the store. Unrelated faults remain.
    let other_drives = (0..topo.nodes)
        .filter(|&p| p != target)
        .flat_map(|p| (0..width).map(move |d| (p, d)))
        .filter(|slot| !offline.contains(slot))
        .count();
    for d in 0..width {
        cluster.set_drive_offline(
            &nodes[target],
            d,
            offline.contains(&(target, d)) || !peer.routes(d),
        );
    }
    let outage = cluster
        .put_object(
            &nodes[0],
            bucket,
            "during-outage",
            b"write",
            PutConditions::default(),
        )
        .await;
    let outage_ok = put_matches_quorum(&outage, other_drives, topo);
    cluster.probes.always("peer_health.outage_respects_remaining_quorum", outage_ok,
        json!({"other_drives": other_drives, "required": topo.write_quorum, "write": format!("{outage:?}")}));
    peer.success(first);
    peer.timeout(late);
    let reopened =
        peer.timed_out.is_empty() && peer.routes(first) && (width == 1 || !peer.routes(second));
    cluster.probes.always(
        "peer_health.probe_reopens_healthy_drive",
        reopened,
        json!({"first": first, "second": second, "peer_degraded": peer.degraded()}),
    );

    // Restore the physical faults and explicitly complete a recovery probe for every drive.
    for (p, node) in nodes.iter().enumerate() {
        for d in 0..width {
            peers[p].success(d);
            cluster.set_drive_offline(node, d, !peers[p].routes(d));
        }
    }
    let recovered = cluster
        .put_object(
            &nodes[0],
            bucket,
            "recovered",
            b"new",
            PutConditions::default(),
        )
        .await;
    let ack = cluster.get_object(&nodes[0], bucket, "ack").await;
    let rejected = cluster.get_object(&nodes[0], bucket, "unavailable").await;
    let recovered_ok = recovered.is_ok()
        && ack.as_ref().is_ok_and(|v| v.payload == data)
        && matches!(rejected, Err(StoreError::NotFound(_)));
    cluster.probes.always("peer_health.recovery_preserves_ack", recovered_ok,
        json!({"write": format!("{recovered:?}"), "ack_matches": ack.as_ref().is_ok_and(|v| v.payload == data), "rejected_absent": matches!(rejected, Err(StoreError::NotFound(_)))}));
    trace.push(format!("peer={target}:progress={progressing}:offline={offline:?}:stale={stale_ok}:at={at_ok}:below={below_ok}:distinct={correlated}:outage={outage_ok}:reopen={reopened}:recovered={recovered_ok}"));
    7 // simulated object operations, excluding health callbacks
}
