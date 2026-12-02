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

//! Integration test suite proving determinism and invariant preservation across
//! all RustFS DST scenarios (8 core + 19 enterprise + 11 scanner chaos + 4 composite/hot-reload + 7 gap)
//! and official topologies (`4x4`, `3x2`, `4x2`). Gap scenarios are also run on
//! `1x1`, `1x4`, and `3x1`. Historical scenarios are not campaign-tested on those
//! topologies; several of them index a second node.

use rustfs_dst_sim::scenarios::{ScenarioKind, run_scenario};
use rustfs_dst_sim::topology::TopologyKind;

#[test]
fn all_scenarios_pass_across_4x4_3x2_and_4x2() {
    assert_eq!(ScenarioKind::ALL.len(), 49);
    assert_eq!(ScenarioKind::GAPS.len(), 7);
    assert_eq!(ScenarioKind::CORE.len(), 8);
    assert_eq!(ScenarioKind::ENTERPRISE.len(), 19);
    assert_eq!(ScenarioKind::SCANNER.len(), 11);
    assert_eq!(ScenarioKind::COMPOSITE.len(), 4);

    for topo in [
        TopologyKind::FourByFour,
        TopologyKind::ThreeByTwo,
        TopologyKind::FourByTwo,
    ] {
        for scenario in ScenarioKind::ALL {
            let report = run_scenario(scenario, topo, 2026);
            assert!(
                report.passed,
                "scenario {scenario} on {topo} failed: {:?}",
                report.violations
            );
            assert!(!report.trace_sha256.is_empty());
        }
    }
}

#[test]
fn gap_scenarios_pass_on_1x1_1x4_and_3x1() {
    for topo in [
        TopologyKind::OneByOne,
        TopologyKind::OneByFour,
        TopologyKind::ThreeByOne,
    ] {
        for scenario in ScenarioKind::GAPS {
            let report = run_scenario(scenario, topo, 2026);
            assert!(
                report.passed,
                "gap scenario {scenario} on {topo} failed: {:?}",
                report.violations
            );
        }
    }
}

#[test]
fn peer_health_progress_exercises_quorum_boundaries_on_each_topology() {
    for topology in [
        TopologyKind::OneByOne,
        TopologyKind::OneByFour,
        TopologyKind::ThreeByOne,
        TopologyKind::ThreeByTwo,
        TopologyKind::FourByTwo,
        TopologyKind::FourByFour,
    ] {
        let report = run_scenario(ScenarioKind::PeerHealthProgress, topology, 2026);
        assert!(report.passed, "{topology}: {:?}", report.violations);
        for invariant in [
            "peer_health.stale_timeouts_preserve_progress",
            "peer_health.write_at_quorum",
            "peer_health.write_below_quorum",
            "peer_health.distinct_stalls_in_one_generation",
            "peer_health.outage_respects_remaining_quorum",
            "peer_health.probe_reopens_healthy_drive",
            "peer_health.recovery_preserves_ack",
        ] {
            let stats = &report.probes[invariant];
            assert_eq!(stats.pass_count, 1, "{topology}: {invariant}");
            assert_eq!(stats.fail_count, 0, "{topology}: {invariant}");
        }
    }
}

#[test]
fn turmoil_tcp_scenario_follows_topology_node_count() {
    let four = run_scenario(ScenarioKind::TurmoilTcpCluster, TopologyKind::FourByFour, 7);
    let three = run_scenario(ScenarioKind::TurmoilTcpCluster, TopologyKind::ThreeByTwo, 7);
    assert!(four.passed, "4-node turmoil failed: {:?}", four.violations);
    assert!(
        three.passed,
        "3-node turmoil failed: {:?}",
        three.violations
    );
    assert_ne!(
        four.trace_sha256, three.trace_sha256,
        "3x2 turmoil reused the 4-node trace"
    );
}

#[test]
fn identical_seeds_produce_identical_passing_reports() {
    for scenario in ScenarioKind::ALL {
        let a = run_scenario(scenario, TopologyKind::FourByFour, 42_4242);
        let b = run_scenario(scenario, TopologyKind::FourByFour, 42_4242);
        assert!(a.passed, "{scenario} failed: {:?}", a.violations);
        assert_eq!(a, b, "non-determinism detected in scenario {scenario}!");
    }
}

#[test]
fn multi_seed_swizzle_clog_enterprise_and_scanner_chaos_hold_all_invariants() {
    for seed in 1..=15u64 {
        for topo in [TopologyKind::FourByFour, TopologyKind::ThreeByTwo] {
            let chaos = run_scenario(ScenarioKind::SwizzleClogChaos, topo, seed);
            assert!(
                chaos.passed,
                "SwizzleClogChaos failed on {topo} seed={seed}: {:?}",
                chaos.violations
            );
            for scenario in ScenarioKind::SCANNER {
                let rep = run_scenario(scenario, topo, seed);
                assert!(
                    rep.passed,
                    "scanner scenario {scenario} failed on {topo} seed={seed}: {:?}",
                    rep.violations
                );
            }
            for scenario in ScenarioKind::COMPOSITE {
                let rep = run_scenario(scenario, topo, seed);
                assert!(
                    rep.passed,
                    "composite scenario {scenario} failed on {topo} seed={seed}: {:?}",
                    rep.violations
                );
            }
        }
        for scenario in ScenarioKind::ENTERPRISE {
            let rep = run_scenario(scenario, TopologyKind::FourByFour, seed);
            assert!(
                rep.passed,
                "enterprise scenario {scenario} failed on 4x4 seed={seed}: {:?}",
                rep.violations
            );
        }
    }
}
