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

//! Model coverage for rustfs/rustfs#10164 at the EC 12+4 boundary.

use rustfs_dst_runtime::clock::Clock;
use rustfs_dst_sim::{
    ecstore::{PutConditions, SimCluster, StoreError},
    topology::TopologyKind,
};
use std::{collections::BTreeSet, time::Duration};

#[tokio::test]
async fn quorum_boundary_preserves_repairs_and_healthy_set_progress() {
    for seed in [0, 10164, u64::MAX] {
        let topology = TopologyKind::FourByFour.spec();
        let degraded = SimCluster::new(topology, seed);
        let healthy = SimCluster::new(topology, seed ^ 1);
        let nodes = topology.node_ids();
        let peer = &nodes[3];
        let coordinator = &nodes[0];
        let bucket = "heal-quorum";
        let payload = b"durable value";
        let mut pending = BTreeSet::from(["first", "second"]);

        for key in ["first", "second", "canary"] {
            let put = degraded
                .put_object(coordinator, bucket, key, payload, PutConditions::default())
                .await
                .expect("seed committed value before outage");
            if pending.contains(key) {
                assert!(degraded.inject_object_bitrot(
                    coordinator,
                    0,
                    bucket,
                    key,
                    &put.version_id
                ));
            }
        }

        degraded.crash_node(peer);
        for key in &pending {
            assert!(matches!(
                degraded.heal_object(coordinator, bucket, key).await,
                Err(StoreError::ReadQuorumNotMet {
                    healthy: 11,
                    required: 12
                }) | Err(StoreError::UnrecoverableBitrot {
                    healthy: 11,
                    required: 12,
                    ..
                })
            ));
        }
        assert_eq!(
            pending.len(),
            2,
            "failed attempts do not discharge responsibility"
        );

        let cooldown = degraded
            .clock
            .now_instant()
            .saturating_add(Duration::from_secs(2));
        assert!(degraded.clock.now_instant() < cooldown);
        degraded
            .get_object(coordinator, bucket, "canary")
            .await
            .expect("an intact object still has a quorum on the degraded set");
        let put = healthy
            .put_object(
                coordinator,
                bucket,
                "repairable",
                payload,
                PutConditions::default(),
            )
            .await
            .expect("healthy set continues to accept writes");
        assert!(healthy.inject_object_bitrot(
            coordinator,
            0,
            bucket,
            "repairable",
            &put.version_id
        ));
        assert_eq!(
            healthy
                .heal_object(coordinator, bucket, "repairable")
                .await
                .expect("healthy set repairs"),
            1
        );

        degraded.restart_node(peer);
        degraded.clock.advance_to(cooldown);
        for key in ["first", "second"] {
            assert_eq!(
                degraded
                    .heal_object(coordinator, bucket, key)
                    .await
                    .expect("repair after rejoin"),
                1
            );
            assert!(
                pending.remove(key),
                "successful repair retires the exact obligation"
            );
        }
        assert!(pending.is_empty());
    }
}
