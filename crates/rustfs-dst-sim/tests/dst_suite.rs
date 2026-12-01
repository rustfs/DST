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
//! all RustFS DST scenarios (7 core + 19 enterprise + 12 scanner chaos + 4 composite/hot-reload + 7 gap + 12 gap-v2 = 61)
//! and official topologies (`4x4`, `3x2`, `4x2`). Gap and gap-v2 scenarios are
//! additionally exercised across `1x1`, `1x2`, `1x4`, `3x1`, and `4x1`. Historical
//! scenarios are not campaign-tested on single-node topologies; several of them
//! index a second node.

use rustfs_dst_sim::scenarios::{ScenarioKind, run_scenario};
use rustfs_dst_sim::topology::TopologyKind;

#[test]
fn all_scenarios_pass_across_4x4_3x2_and_4x2() {
    assert_eq!(ScenarioKind::ALL.len(), 61);
    assert_eq!(ScenarioKind::GAPS.len(), 7);
    assert_eq!(ScenarioKind::GAPS_V2.len(), 12);
    assert_eq!(ScenarioKind::CORE.len(), 7);
    assert_eq!(ScenarioKind::ENTERPRISE.len(), 19);
    assert_eq!(ScenarioKind::SCANNER.len(), 12);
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
fn gap_scenarios_pass_on_1x1_1x2_1x4_3x1_and_4x1() {
    for topo in [
        TopologyKind::OneByOne,
        TopologyKind::OneByTwo,
        TopologyKind::OneByFour,
        TopologyKind::ThreeByOne,
        TopologyKind::FourByOne,
    ] {
        for scenario in ScenarioKind::GAPS {
            let report = run_scenario(scenario, topo, 2026);
            assert!(
                report.passed,
                "gap scenario {scenario} on {topo} failed: {:?}",
                report.violations
            );
        }
        for scenario in ScenarioKind::GAPS_V2 {
            let report = run_scenario(scenario, topo, 2026);
            assert!(
                report.passed,
                "gap-v2 scenario {scenario} on {topo} failed: {:?}",
                report.violations
            );
            assert!(!report.trace_sha256.is_empty());
        }
    }
}

#[test]
fn gap_v2_and_s12_multi_seed_determinism_and_invariants() {
    for topo in [
        TopologyKind::FourByFour,
        TopologyKind::FourByOne,
        TopologyKind::ThreeByOne,
        TopologyKind::OneByTwo,
    ] {
        for scenario in ScenarioKind::GAPS_V2 {
            for seed in 1..=5u64 {
                let r1 = run_scenario(scenario, topo, seed);
                assert!(
                    r1.passed,
                    "gap-v2 {scenario} on {topo} seed={seed} failed: {:?}",
                    r1.violations
                );
                if seed == 1 {
                    let r2 = run_scenario(scenario, topo, seed);
                    assert_eq!(
                        r1, r2,
                        "non-determinism in {scenario} on {topo} seed={seed}"
                    );
                }
            }
        }
    }
    for topo in [
        TopologyKind::FourByFour,
        TopologyKind::ThreeByTwo,
        TopologyKind::ThreeByOne,
        TopologyKind::OneByTwo,
    ] {
        for seed in 1..=5u64 {
            let rep = run_scenario(ScenarioKind::ScannerBkpQuorumAndFreshMrf, topo, seed);
            assert!(
                rep.passed,
                "S12 failed on {topo} seed={seed}: {:?}",
                rep.violations
            );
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
