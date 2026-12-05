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
//! all RustFS DST scenarios
//! and official topologies (`4x4`, `3x2`, `4x2`). Gap scenarios are also run on
//! `1x1`, `1x4`, and `3x1`. Historical scenarios are not campaign-tested on those
//! topologies; several of them index a second node.

use rustfs_dst_sim::scenarios::{ScenarioKind, run_scenario};
use rustfs_dst_sim::topology::TopologyKind;

#[test]
fn all_scenarios_pass_across_4x4_3x2_and_4x2() {
    assert_eq!(ScenarioKind::ALL.len(), 50);
    assert_eq!(ScenarioKind::GAPS.len(), 8);
    assert_eq!(ScenarioKind::CORE.len(), 7);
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
            if scenario == ScenarioKind::PoolExpansionGates {
                assert!(
                    report.model_trace.iter().any(|event| {
                        event
                            .get("admission_policy_commit")
                            .and_then(|value| value.as_str())
                            == Some("7aac2a2c5b7c882e68c1ce017d8256be2feea27f")
                    }),
                    "pool expansion evidence missing admission_policy_commit"
                );
                assert!(
                    report.model_trace.iter().any(|event| {
                        event.get("pool_fingerprint").is_some()
                            && event["pools"].as_array().is_some_and(|pools| {
                                pools.iter().any(|pool| {
                                    pool["sets"].as_array().is_some_and(|sets| {
                                        sets.iter().any(|set| {
                                            set["durable"]
                                                .as_str()
                                                .is_some_and(|hash| hash.len() == 64)
                                                && set["network"].as_array().is_some_and(|events| {
                                                    events.iter().any(|rpc| {
                                                        rpc.get("method").is_some()
                                                            && rpc.get("seq").is_some()
                                                    })
                                                })
                                        })
                                    })
                                })
                            })
                    }),
                    "expansion determinism hash is missing exercised pool durable state and network traces"
                );
            }
        }
    }
}

#[test]
fn if_match_recovers_after_transient_contention_in_nightly_seeds() {
    for (topology, seed) in [
        (TopologyKind::FourByFour, 3584),
        (TopologyKind::FourByFour, 3961),
        (TopologyKind::ThreeByTwo, 3568),
        (TopologyKind::ThreeByTwo, 3611),
        (TopologyKind::ThreeByTwo, 3994),
        (TopologyKind::FourByTwo, 3584),
    ] {
        let report = run_scenario(ScenarioKind::ErasureQuorum, topology, seed);
        assert!(
            report.passed,
            "{topology} seed={seed}: {:?}",
            report.violations
        );
        let retry = &report.probes["ecstore.if_match_retried_after_lock_contention"];
        assert_eq!(retry.pass_count, 1, "{topology} seed={seed}");
    }
}

#[test]
fn if_none_match_recovers_after_transient_contention_in_nightly_seeds() {
    for (topology, seed) in [
        (TopologyKind::ThreeByTwo, 3141),
        (TopologyKind::ThreeByTwo, 4069),
    ] {
        let report = run_scenario(ScenarioKind::ErasureQuorum, topology, seed);
        assert!(
            report.passed,
            "{topology} seed={seed}: {:?}",
            report.violations
        );
        let retry = &report.probes["ecstore.if_none_match_retried_after_lock_contention"];
        assert_eq!(retry.pass_count, 1, "{topology} seed={seed}");
        let rejected = &report.probes["invariant.if_none_match_rejects_after_success"];
        assert_eq!(rejected.pass_count, 1, "{topology} seed={seed}");
        assert_eq!(rejected.fail_count, 0, "{topology} seed={seed}");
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
fn peer_dns_bootstrap_checks_warmup_timeout_expiry_and_quiet_recovery() {
    let report = run_scenario(
        ScenarioKind::PeerDnsBootstrap,
        TopologyKind::ThreeByTwo,
        9811,
    );
    assert!(report.passed, "{:?}", report.violations);
    for (name, count) in [
        ("bootstrap_peer", 1),
        ("bootstrap_timeout", 1),
        ("before_expiry", 2),
        ("expired_peer", 2),
        ("quiet_recovery", 2),
        ("removed_peer", 2),
        ("public_client", 2),
        ("console_peer", 2),
        ("progress", 2),
    ] {
        let probe = &report.probes[&format!("peer_dns.{name}")];
        assert_eq!(probe.pass_count, count, "{name}");
        assert_eq!(probe.fail_count, 0, "{name}");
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
