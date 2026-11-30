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

//! Tests replay, seed diversity, checker sensitivity, and storage invariants.

use rustfs_dst_sim::advanced::run_oracle_mutation_self_tests;
use rustfs_dst_sim::scenarios::{ScenarioKind, run_scenario};
use rustfs_dst_sim::topology::TopologyKind;

fn supported_scenarios(topo: TopologyKind) -> impl Iterator<Item = ScenarioKind> {
    ScenarioKind::ALL
        .into_iter()
        .filter(move |scenario| scenario.supports_topology(topo))
}

#[test]
fn scenario_matrix_passes() {
    assert_eq!(ScenarioKind::ALL.len(), 52);
    assert_eq!(ScenarioKind::GAPS.len(), 7);
    assert_eq!(ScenarioKind::CORE.len(), 10);
    assert_eq!(ScenarioKind::ENTERPRISE.len(), 20);
    assert_eq!(ScenarioKind::SCANNER.len(), 11);
    assert_eq!(ScenarioKind::COMPOSITE.len(), 4);

    for topo in [
        TopologyKind::OneByOne,
        TopologyKind::OneByFour,
        TopologyKind::FourByFour,
        TopologyKind::ThreeByTwo,
        TopologyKind::FourByTwo,
    ] {
        for scenario in supported_scenarios(topo) {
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
fn turmoil_tcp_scenario_follows_topology_node_count() {
    let one_by_one = run_scenario(ScenarioKind::TurmoilTcpCluster, TopologyKind::OneByOne, 7);
    let one_by_four = run_scenario(ScenarioKind::TurmoilTcpCluster, TopologyKind::OneByFour, 7);
    let four = run_scenario(ScenarioKind::TurmoilTcpCluster, TopologyKind::FourByFour, 7);
    let three = run_scenario(ScenarioKind::TurmoilTcpCluster, TopologyKind::ThreeByTwo, 7);
    assert!(
        one_by_one.passed,
        "1x1 turmoil failed: {:?}",
        one_by_one.violations
    );
    assert!(
        one_by_four.passed,
        "1x4 turmoil failed: {:?}",
        one_by_four.violations
    );
    assert!(four.passed, "4-node turmoil failed: {:?}", four.violations);
    assert!(
        three.passed,
        "3-node turmoil failed: {:?}",
        three.violations
    );
    assert!(
        !four.probes.is_empty(),
        "turmoil scenario must export CodeProbe coverage metrics"
    );
    assert_ne!(
        one_by_one.trace_sha256, one_by_four.trace_sha256,
        "1x1 and 1x4 turmoil traces collided"
    );
    assert_ne!(
        four.trace_sha256, three.trace_sha256,
        "3x2 turmoil reused the 4-node trace"
    );
}

#[test]
fn oracle_mutation_self_tests_all_pass() {
    let results = run_oracle_mutation_self_tests();
    assert!(results.len() >= 7);
    for r in results {
        assert!(r.passed, "self-test {} failed: {}", r.name, r.detail);
    }
}

#[test]
fn distinct_seeds_explore_distinct_traces() {
    for topo in [
        TopologyKind::OneByOne,
        TopologyKind::OneByFour,
        TopologyKind::FourByFour,
    ] {
        for scenario in supported_scenarios(topo) {
            let a = run_scenario(scenario, topo, 101);
            let b = run_scenario(scenario, topo, 202);
            assert!(
                a.passed,
                "{scenario} on {topo} seed=101 failed: {:?}",
                a.violations
            );
            assert!(
                b.passed,
                "{scenario} on {topo} seed=202 failed: {:?}",
                b.violations
            );
            assert_ne!(
                a.trace_sha256, b.trace_sha256,
                "scenario {scenario} on {topo} produced identical trace for seed=101 and seed=202 (seed-invariant!)"
            );
        }
    }
}

#[test]
fn identical_seeds_produce_identical_passing_reports() {
    for topo in [
        TopologyKind::OneByOne,
        TopologyKind::OneByFour,
        TopologyKind::FourByFour,
    ] {
        for scenario in supported_scenarios(topo) {
            let a = run_scenario(scenario, topo, 42_4242);
            let b = run_scenario(scenario, topo, 42_4242);
            assert!(a.passed, "{scenario} on {topo} failed: {:?}", a.violations);
            assert_eq!(
                a, b,
                "non-determinism detected in scenario {scenario} on {topo}!"
            );
        }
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
