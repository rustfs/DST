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
//! all RustFS DST scenarios (7 core + 21 enterprise + 11 scanner chaos + 4 composite/hot-reload + 7 gap)
//! and official topologies (`4x4`, `3x2`, `4x2`). Gap scenarios are also run on
//! `1x1`, `1x4`, and `3x1`. Historical scenarios are not campaign-tested on those
//! topologies; several of them index a second node.

use rustfs_dst_sim::scenarios::{ScenarioKind, run_scenario};
use rustfs_dst_sim::topology::TopologyKind;

#[test]
fn all_scenarios_pass_across_4x4_3x2_and_4x2() {
    assert_eq!(ScenarioKind::ALL.len(), 50);
    assert_eq!(ScenarioKind::GAPS.len(), 7);
    assert_eq!(ScenarioKind::CORE.len(), 7);
    assert_eq!(ScenarioKind::ENTERPRISE.len(), 21);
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
fn encrypted_storage_and_oidc_cache_faults_are_exercised() {
    let scenarios: &[(ScenarioKind, &[(&str, u64)])] = &[
        (
            ScenarioKind::OidcStsAuth,
            &[
                ("oidc.jwks_verifiers_refresh_independently", 1),
                ("oidc.jwks_cache_max_staleness_enforced", 1),
                ("oidc.jwks_verifiers_converge_after_outage", 1),
            ],
        ),
        (
            ScenarioKind::EncryptedObjectCommit,
            &[
                ("encrypted.commit_crash_is_old_or_new", 6),
                ("encrypted.ack_survives_reboot", 1),
                ("encrypted.body_without_envelope_stays_hidden", 1),
                ("encrypted.version_and_range_match_plaintext", 6),
                ("encrypted.cold_kms_failure_returns_no_plaintext", 6),
            ],
        ),
        (
            ScenarioKind::EncryptedLifecycleTransition,
            &[
                ("encrypted_ilm.crash_preserves_readable_version", 6),
                ("encrypted_ilm.cold_copy_matches_envelope", 6),
                ("encrypted_ilm.kms_outage_and_recovery", 1),
                ("encrypted_ilm.stale_transition_preserves_current", 1),
                ("encrypted_ilm.versioned_reads_after_rotation", 1),
                ("encrypted_ilm.failed_archive_keeps_hot", 1),
                ("encrypted_ilm.rotation_during_transition_recovers", 1),
            ],
        ),
    ];

    for &(scenario, expected) in scenarios {
        let report = run_scenario(scenario, TopologyKind::FourByFour, 2026);
        assert!(report.passed, "{scenario}: {:?}", report.violations);
        for &(id, minimum_hits) in expected {
            let probe = report
                .probes
                .get(id)
                .unwrap_or_else(|| panic!("{scenario} skipped {id}"));
            assert!(
                probe.pass_count >= minimum_hits,
                "{scenario}: {id} had only {} observations (expected at least {minimum_hits})",
                probe.pass_count
            );
        }
    }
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
