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
    assert_eq!(ScenarioKind::ALL.len(), 60);
    assert_eq!(ScenarioKind::GAPS.len(), 16);
    assert_eq!(ScenarioKind::CORE.len(), 9);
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
                            .get("admission_policy")
                            .and_then(|value| value.as_str())
                            == Some("uniform-stripe-width-and-ec-parity")
                            && event.get("hot_execution").and_then(|value| value.as_str())
                                == Some("direct-api-and-file-staged")
                            && event
                                .get("supports_1x1_expansion")
                                .and_then(|value| value.as_bool())
                                == Some(true)
                            && event
                                .get("rejects_mixed_stripe_width")
                                .and_then(|value| value.as_bool())
                                == Some(true)
                    }),
                    "pool expansion evidence missing authoritative uniform-W/M admission policy metadata"
                );
                for must_probe in [
                    "pool_expansion_gates.startup_matrix",
                    "pool_expansion_gates.rejection_matrix",
                    "pool_expansion_gates.direct_and_file_staged_hot_expand",
                    "pool_expansion_gates.persist_failure",
                    "pool_expansion_gates.crash_partial_commit_and_retry",
                    "pool_expansion_gates.generation_fencing",
                    "pool_expansion_gates.zero_conflicting_generation_writes",
                    "pool_expansion_gates.inherited_parity",
                    "pool_expansion_gates.identical_volumes_config_drift",
                    "pool_expansion_gates.rolling_and_full_restart",
                    "pool_expansion_gates.rebalance_safety",
                    "pool_expansion_gates.decommission_safety",
                    "pool_expansion_gates.rsi_bug15_superseded_null_delete_recovery",
                    "pool_expansion_gates.rsi_bug16_heterogeneous_three_pool_w16",
                    "pool_expansion_gates.rsi_bug17_standby_format_init_retryable_preflight",
                    "pool_expansion_gates.rsi_bug18_divergent_rollback_and_absence_delete_bucket",
                    "pool_expansion_gates.rsi_bug19_scanner_leader_hot_reload_rebind",
                    "pool_expansion_gates.rsi_bug21_watchdog_nonblocking_movement_gate",
                    "pool_expansion_gates.rsi_bug22_delete_recovery_runtime_and_delete_bucket",
                    "pool_expansion_gates.snsd-same-host.equal",
                    "pool_expansion_gates.snsd-new-host.equal",
                    "pool_expansion_gates.snmd-path.equal",
                    "pool_expansion_gates.snmd-url.equal",
                    "pool_expansion_gates.snmd-to-2x2.equal",
                    "pool_expansion_gates.3x2.equal",
                    "pool_expansion_gates.4x2.equal",
                    "pool_expansion_gates.4x4-to-4x8.equal",
                    "pool_expansion_gates.multiple-sets.equal",
                ] {
                    assert!(
                        report
                            .probes
                            .get(must_probe)
                            .is_some_and(|st| st.pass_count > 0 && st.fail_count == 0),
                        "pool expansion required probe {must_probe} was not hit cleanly"
                    );
                }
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
fn pool_expansion_rsi_regressions_bug15_through_bug19_are_deterministic() {
    let rsi_probes = [
        "pool_expansion_gates.rsi_bug15_superseded_null_delete_recovery",
        "pool_expansion_gates.rsi_bug16_heterogeneous_three_pool_w16",
        "pool_expansion_gates.rsi_bug17_standby_format_init_retryable_preflight",
        "pool_expansion_gates.rsi_bug18_divergent_rollback_and_absence_delete_bucket",
        "pool_expansion_gates.rsi_bug19_scanner_leader_hot_reload_rebind",
    ];
    for seed in [2026u64, 2027, 3412] {
        let first = run_scenario(
            ScenarioKind::PoolExpansionGates,
            TopologyKind::FourByFour,
            seed,
        );
        let second = run_scenario(
            ScenarioKind::PoolExpansionGates,
            TopologyKind::FourByFour,
            seed,
        );
        assert!(
            first.passed,
            "PoolExpansionGates seed={seed} failed: {:?}",
            first.violations
        );
        assert_eq!(
            first, second,
            "non-determinism detected in PoolExpansionGates RSI regressions seed={seed}"
        );
        for probe in rsi_probes {
            assert!(
                first
                    .probes
                    .get(probe)
                    .is_some_and(|st| st.pass_count > 0 && st.fail_count == 0),
                "RSI regression probe {probe} not hit cleanly on seed={seed}"
            );
        }
        for bug_num in 15u64..=19 {
            assert!(
                first
                    .model_trace
                    .iter()
                    .any(|ev| ev.get("rsi_bug").and_then(|v| v.as_u64()) == Some(bug_num)),
                "missing model_trace evidence for RSI bug #{bug_num} on seed={seed}"
            );
        }
    }
}

#[test]
fn pool_expansion_rsi_bug21_watchdog_nonblocking_movement_gate_is_deterministic() {
    let probe = "pool_expansion_gates.rsi_bug21_watchdog_nonblocking_movement_gate";
    for seed in [2026u64, 2027, 3412] {
        let first = run_scenario(
            ScenarioKind::PoolExpansionGates,
            TopologyKind::FourByFour,
            seed,
        );
        let second = run_scenario(
            ScenarioKind::PoolExpansionGates,
            TopologyKind::FourByFour,
            seed,
        );
        assert!(
            first.passed,
            "PoolExpansionGates seed={seed} failed: {:?}",
            first.violations
        );
        assert_eq!(
            first, second,
            "non-determinism detected in PoolExpansionGates Bug #21 regression seed={seed}"
        );
        assert!(
            first
                .probes
                .get(probe)
                .is_some_and(|st| st.pass_count > 0 && st.fail_count == 0),
            "RSI regression probe {probe} not hit cleanly on seed={seed}"
        );
        assert!(
            first.model_trace.iter().any(|ev| {
                ev.get("rsi_bug").and_then(|v| v.as_u64()) == Some(21)
                    && ev
                        .get("idle_busy_noop_without_starvation")
                        .and_then(|v| v.as_bool())
                        == Some(true)
                    && ev
                        .get("active_decommission_retryable_deferral")
                        .and_then(|v| v.as_bool())
                        == Some(true)
                    && ev
                        .get("recovery_admitted_after_lease_release")
                        .and_then(|v| v.as_bool())
                        == Some(true)
            }),
            "missing model_trace evidence for RSI bug #21 on seed={seed}"
        );
    }
}

#[test]
fn pool_expansion_rsi_bug22_delete_recovery_runtime_and_delete_bucket_is_deterministic() {
    let probe = "pool_expansion_gates.rsi_bug22_delete_recovery_runtime_and_delete_bucket";
    for seed in [2026u64, 2027, 3412] {
        let first = run_scenario(
            ScenarioKind::PoolExpansionGates,
            TopologyKind::FourByFour,
            seed,
        );
        let second = run_scenario(
            ScenarioKind::PoolExpansionGates,
            TopologyKind::FourByFour,
            seed,
        );
        assert!(
            first.passed,
            "PoolExpansionGates seed={seed} failed: {:?}",
            first.violations
        );
        assert_eq!(
            first, second,
            "non-determinism detected in PoolExpansionGates Bug #22 regression seed={seed}"
        );
        assert!(
            first
                .probes
                .get(probe)
                .is_some_and(|st| st.pass_count > 0 && st.fail_count == 0),
            "RSI regression probe {probe} not hit cleanly on seed={seed}"
        );
        assert!(
            first.model_trace.iter().any(|ev| {
                ev.get("rsi_bug").and_then(|v| v.as_u64()) == Some(22)
                    && ev["bug22a_bucket_not_found_dropped"]["pending_keys"].as_u64() == Some(0)
                    && ev["bug22a_bucket_not_found_dropped"]["failed_spins"].as_u64() == Some(0)
                    && ev["bug22b_remote_peer_return_wakeup"]["woken_on_affected_set"].as_u64()
                        == Some(1)
                    && ev["bug22b_remote_peer_return_wakeup"]["wake_latency_ms"].as_u64() == Some(0)
                    && ev["bug22c_delete_bucket_recovery_settlement"]["immediate_delete_http_status"]
                        .as_u64()
                        == Some(200)
                    && ev["bug22c_delete_bucket_recovery_settlement"]
                        ["raw_residue_preserved_http_status"]
                        .as_u64()
                        == Some(409)
                    && ev["bug22d_multi_receipt_adopt_commit"]
                        ["witness_only_conflict_classified_without_loop"]
                        .as_bool()
                        == Some(true)
            }),
            "missing model_trace evidence for RSI bug #22 on seed={seed}"
        );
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

#[tokio::test]
async fn rolling_restart_preserves_reads_after_peer_readmission() {
    use rustfs_dst_sim::ecstore::{PutConditions, SimCluster, StoreError};

    let topology = TopologyKind::ThreeByOne.spec();
    let cluster = SimCluster::new(topology, 3467);
    let bucket = "restart";
    let key = "acknowledged-object";
    let payload = b"acknowledged before restart";
    cluster
        .put_object("n1", bucket, key, payload, PutConditions::default())
        .await
        .expect("seed the erasure set before restarting members");

    cluster.crash_node("n1");
    // Model a survivor still dialing the previous address after n1 starts again.
    cluster.network.partition_one_way("n3", "n1");
    cluster.restart_node("n1");
    assert!(!cluster.network.is_node_down("n1"));
    assert_eq!(
        cluster.get_object("n1", bucket, key).await.unwrap().payload,
        payload,
        "the restarted member can already read using n2"
    );
    assert_eq!(
        cluster.get_object("n3", bucket, key).await.unwrap().payload,
        payload,
        "n2 still carries reads for the survivor that has not re-admitted n1"
    );

    // A rollout advancing on liveness or local read quorum stops n2 too soon.
    cluster.crash_node("n2");
    assert!(matches!(
        cluster.get_object("n3", bucket, key).await,
        Err(StoreError::ReadQuorumNotMet {
            healthy: 1,
            required: 2,
        })
    ));
    cluster.restart_node("n2");

    cluster.network.heal_all();
    cluster.crash_node("n2");
    assert_eq!(
        cluster.get_object("n3", bucket, key).await.unwrap().payload,
        payload,
        "the same next restart preserves the acknowledged bytes after peer readmission"
    );
}

#[tokio::test]
async fn single_disk_range_reads_follow_overwrite_across_restart() {
    use rustfs_dst_sim::ecstore::{PutConditions, SimCluster, StoreError};

    // Model the data contract for rustfs/rustfs#10059. The in-memory disk only
    // models readability and durability, so there is no allocator timing assertion.
    const MIB: usize = 1024 * 1024;
    let cluster = SimCluster::new(TopologyKind::OneByOne.spec(), 10_059);
    let bucket = "range-reads";
    let key = "analytical-object";
    let original_len = 4 * MIB;
    let replacement_len = 3 * MIB;

    for (length, generation) in [(original_len, 1), (replacement_len, 2)] {
        let payload: Vec<u8> = (0..length)
            .map(|offset| (offset % 251 + offset / MIB + generation) as u8)
            .collect();
        cluster
            .put_object("n1", bucket, key, &payload, PutConditions::default())
            .await
            .expect("commit the object before issuing range reads");
        if generation == 2 {
            cluster.crash_node("n1");
            cluster.restart_node("n1");
        }

        let first_range = MIB - 7..2 * MIB + 9;
        for range in [first_range.clone(), 2 * MIB - 11..2 * MIB + 13, first_range] {
            let got = cluster
                .get_object_range("n1", bucket, key, range.start, range.end)
                .await
                .expect("committed partial read");
            assert_eq!(got.status, 206);
            assert_eq!(got.total_len, length);
            assert!(
                got.body == payload[range.clone()],
                "generation {generation}, range {range:?}"
            );
        }
    }

    assert!(matches!(
        cluster.get_object_range("n1", bucket, key, replacement_len + 1, original_len).await,
        Err(StoreError::InvalidRange { len, .. }) if len == replacement_len
    ));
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

#[test]
fn overwrite_recovery_fencing_verifies_all_pr9892_probes_deterministically() {
    let required = [
        "overwrite.abort_receipt_recovers_committed_predecessor",
        "overwrite.unwitnessed_clock_skew_never_destroys_v2",
        "overwrite.consecutive_failures_never_resurrect_sub_wq_v3",
        "overwrite.delayed_undo_cannot_clobber_newer_put_or_tags",
        "overwrite.mixed_version_and_incarnation_fenced",
        "overwrite.mid_rollback_fence_loss_stops_and_invalidates_cache",
        "ec2.split_2_2_slowtail_waits_for_fourth_reply",
        "tagging.versioned_get_preserves_tag_count_after_restart",
    ];
    for topo in [TopologyKind::ThreeByTwo, TopologyKind::FourByFour] {
        for seed in 1..=5u64 {
            let first = run_scenario(ScenarioKind::OverwriteRecoveryFencing, topo, seed);
            let second = run_scenario(ScenarioKind::OverwriteRecoveryFencing, topo, seed);
            assert!(
                first.passed,
                "OverwriteRecoveryFencing failed on {topo} seed={seed}: {:?}",
                first.violations
            );
            assert_eq!(
                first, second,
                "non-determinism in OverwriteRecoveryFencing ({topo} seed={seed})"
            );
            for probe_id in required {
                let stats = first
                    .probes
                    .get(probe_id)
                    .unwrap_or_else(|| panic!("missing probe {probe_id}"));
                assert!(stats.pass_count > 0, "{probe_id} was not hit");
                assert_eq!(stats.fail_count, 0, "{probe_id} had failures");
            }
        }
    }
}

#[test]
fn bulk_delete_windowed_io_verifies_all_pr9707_pr9893_pr9892_probes_deterministically() {
    let required = [
        "bulk_delete.lazy_windows_release_early_for_overlapping_puts",
        "bulk_delete.linux_unicode_upper_xldir_split_and_overlaps_grouped",
        "bulk_delete.hotkey_and_alias_coalescing_dedup_cache_inv",
        "bulk_delete.per_row_preconditions_and_degraded_worm_access_denied",
        "bulk_delete.shared_per_set_io_budget_16_reads_32_journals",
        "bulk_delete.s3c1307_deadline_suspended_null_and_post_restart_inventory",
    ];
    for topo in [TopologyKind::FourByFour, TopologyKind::ThreeByTwo] {
        for seed in 1..=5u64 {
            let first = run_scenario(ScenarioKind::BulkDeleteWindowedIoAndCoalescing, topo, seed);
            let second = run_scenario(ScenarioKind::BulkDeleteWindowedIoAndCoalescing, topo, seed);
            assert!(
                first.passed,
                "BulkDeleteWindowedIoAndCoalescing failed on {topo} seed={seed}: {:?}",
                first.violations
            );
            assert_eq!(
                first, second,
                "non-determinism in BulkDeleteWindowedIoAndCoalescing ({topo} seed={seed})"
            );
            for probe_id in required {
                let stats = first
                    .probes
                    .get(probe_id)
                    .unwrap_or_else(|| panic!("missing probe {probe_id}"));
                assert!(stats.pass_count > 0, "{probe_id} was not hit");
                assert_eq!(stats.fail_count, 0, "{probe_id} had failures");
            }
        }
    }
}

#[test]
fn bucket_replication_cancelled_delete_admission_probe_passes() {
    for topo in [TopologyKind::FourByFour, TopologyKind::ThreeByTwo] {
        let report = run_scenario(ScenarioKind::BucketReplication, topo, 2026);
        assert!(
            report.passed,
            "BucketReplication failed on {topo}: {:?}",
            report.violations
        );
        let probe = report
            .probes
            .get("bucket_replication.cancelled_delete_admission_remains_retryable")
            .expect("missing cancelled delete admission probe");
        assert_eq!(probe.pass_count, 1);
        assert_eq!(probe.fail_count, 0);
    }
}

#[test]
fn reliability_gate_scenarios_pass_deterministically_with_required_probes() {
    let cases: &[(ScenarioKind, &[&str])] = &[
        (
            ScenarioKind::CancelSafety,
            &[
                "cancel_safety.put.drop_guard_fired",
                "cancel_safety.put.zero_orphaned_locks",
                "cancel_safety.put.zero_torn_meta_or_data",
                "cancel_safety.put.old_or_new_exact",
                "cancel_safety.put.subsequent_op_succeeds",
                "cancel_safety.put.swept_to_completion",
                "cancel_safety.lock_acquire.zero_orphaned_locks",
                "cancel_safety.lock_renew.fence_monotonic",
                "cancel_safety.lock_renew.zero_orphaned_locks",
                "cancel_safety.lock_renew.post_cancel_fence_monotonic",
                "cancel_safety.lock.swept_to_completion",
                "cancel_safety.mpu.zero_orphaned_locks",
                "cancel_safety.mpu.zero_leaked_parts",
                "cancel_safety.mpu.zero_torn_meta_or_data",
                "cancel_safety.mpu.old_or_new_exact",
                "cancel_safety.mpu.subsequent_op_succeeds",
                "cancel_safety.mpu.swept_to_completion",
                "cancel_safety.heal.zero_orphaned_locks",
                "cancel_safety.heal.object_intact_after_cancel",
                "cancel_safety.heal.zero_torn_after_retry",
                "cancel_safety.heal.subsequent_op_succeeds",
                "cancel_safety.heal.swept_to_completion",
            ],
        ),
        (
            ScenarioKind::RefinementOracle,
            &[
                "refinement_oracle.all_commands_refined",
                "refinement_oracle.shrinker_minimizes_synthetic_bug",
            ],
        ),
        (
            ScenarioKind::UpgradeScannerUsageDeadlock,
            &[
                "backlog3489.negative_control_reproduces_deadlock",
                "backlog3489.full_rebuild_clears_per_bucket_cache_and_converges",
                "backlog3489.direct_upgrade_auto_migrates_without_deadlock",
                "backlog3489.object_manifests_byte_identical_after_recovery",
            ],
        ),
        (
            ScenarioKind::MultipoolReplLockReentry,
            &[
                "backlog3485.negative_control_reproduces_503_deadlock",
                "backlog3485.same_domain_reuses_held_write_lock_no_503",
                "backlog3485.cross_domain_and_direct_acquire_cleanly",
                "backlog3485.stale_fence_writeback_cannot_clobber_newer_version",
                "backlog3485.end_to_end_target_recovery_and_reads_pass",
            ],
        ),
        (
            ScenarioKind::ReplReadProxyDeleteMarker,
            &[
                "backlog3478.negative_control_reproduces_stale_proxy_200",
                "backlog3478.proxy_respects_local_delete_marker_404_before_and_after_restart",
                "backlog3478.versioned_delete_marker_returns_405",
                "backlog3478.historical_versions_and_truly_missing_proxy_still_work",
                "backlog3478.post_replication_convergence_404",
            ],
        ),
        (
            ScenarioKind::RebalanceMpuIncarnation,
            &[
                "backlog3476.negative_control_reproduces_missing_sidecar_failure",
                "backlog3476.legacy_bucket_rebalances_without_prior_tag_write",
                "backlog3476.bucket_recreate_gets_distinct_incarnation",
                "backlog3475.negative_control_reproduces_false_nosuchupload",
                "backlog3475.list_parts_visible_across_both_pools_during_active_rebalance",
                "backlog3475.list_parts_and_complete_survive_owner_restart",
            ],
        ),
    ];

    for topo in [TopologyKind::FourByFour, TopologyKind::ThreeByTwo] {
        for &(scenario, probes) in cases {
            let first = run_scenario(scenario, topo, 2026);
            let second = run_scenario(scenario, topo, 2026);
            assert!(
                first.passed,
                "{scenario} failed on {topo}: {:?}",
                first.violations
            );
            assert_eq!(first, second, "non-determinism in {scenario} ({topo})");
            for &probe_id in probes {
                let st = first
                    .probes
                    .get(probe_id)
                    .unwrap_or_else(|| panic!("missing probe {probe_id} in {scenario}"));
                assert!(st.pass_count > 0, "{probe_id} was not hit in {scenario}");
                assert_eq!(st.fail_count, 0, "{probe_id} had failures in {scenario}");
            }
        }
    }
}

#[test]
fn delete_legacy_ambiguous_verifies_issue_9669_probes_deterministically() {
    let required = [
        "delete_legacy_ambiguous.txa_receipts_and_txb_backup_preserved",
        "delete_legacy_ambiguous.exact_recovery_surfaces_legacy_ambiguous_and_stops_requeue",
        "delete_legacy_ambiguous.keyed_heal_storage_repair_op_emitted_and_deduplicated",
        "delete_legacy_ambiguous.mrf_parked_rejects_risk_acceptance_and_stops_redispatch",
        "delete_legacy_ambiguous.restart_reinspect_and_post_resolution_recheck_converge",
        "delete_legacy_ambiguous.mutants_unparked_loop_and_backup_loss_rejected",
    ];
    let mut traces = std::collections::BTreeSet::new();
    for topo in [
        TopologyKind::FourByFour,
        TopologyKind::ThreeByTwo,
        TopologyKind::FourByTwo,
    ] {
        for seed in 1..=5u64 {
            let first = run_scenario(ScenarioKind::DeleteLegacyAmbiguous, topo, seed);
            let second = run_scenario(ScenarioKind::DeleteLegacyAmbiguous, topo, seed);
            assert!(
                first.passed,
                "DeleteLegacyAmbiguous failed on {topo} seed={seed}: {:?}",
                first.violations
            );
            assert_eq!(
                first, second,
                "non-determinism in DeleteLegacyAmbiguous ({topo} seed={seed})"
            );
            if seed == 1 {
                traces.insert(first.trace_sha256.clone());
            }
            for probe_id in required {
                let stats = first
                    .probes
                    .get(probe_id)
                    .unwrap_or_else(|| panic!("missing probe {probe_id}"));
                assert!(stats.pass_count > 0, "{probe_id} was not hit");
                assert_eq!(stats.fail_count, 0, "{probe_id} had failures");
            }
        }
    }
    assert_eq!(
        traces.len(),
        3,
        "each topology must drive a distinct cluster execution trace"
    );
}
