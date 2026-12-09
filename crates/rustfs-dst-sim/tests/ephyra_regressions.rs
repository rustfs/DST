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

//! Ephyra methodology regressions, protocol boundary oracles, and 128-node
//! deterministic scale simulations for RustFS DST.

use rustfs_dst_sim::ecstore::{
    ChecksumAlgorithm, CompressionPersistMode, CompressionTotalInfo, ListObjectsV2Req,
    PutConditions, SimCluster, SimCompressionCluster, SsecCustomerKey, StoreError, crc32_hex,
};
use rustfs_dst_sim::ephyra_harness::{
    EphyraConfig, ListAmplificationParams, MultiSetScaleCluster, ReplayCase, S3SimOp, Shrinker,
    StatefulOpGenerator, StatefulS3ExplorerOracle, TargetAmplificationExplorer,
    filter_replay_cases, load_replay_corpus,
};
use rustfs_dst_sim::erasure::{RangeError, RangeSpec, sha256_hex};
use rustfs_dst_sim::lock::{BatchLockMode, BatchLockRequest, SimBatchLockManager};
use rustfs_dst_sim::topology::TopologyKind;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

fn corpus_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/ephyra_regressions.jsonl")
}

#[tokio::test]
async fn ephyra_jsonl_corpus_replay() {
    let cases = load_replay_corpus(&corpus_path()).expect("load ephyra_regressions.jsonl");
    assert!(cases.len() >= 5, "expected >= 5 regression corpus cases");

    let cfg = EphyraConfig::from_env();
    let selected: Vec<&ReplayCase> = match cfg.replay {
        Some(ref sel) => {
            let m = filter_replay_cases(&cases, sel);
            if m.is_empty() {
                cases.iter().collect()
            } else {
                m
            }
        }
        None => cases.iter().collect(),
    };

    for case in selected {
        match case.kind.as_str() {
            "batch_lock_self_deadlock" => {
                let items: Vec<(u8, bool)> =
                    serde_json::from_value(case.shrunk.clone()).expect("batch lock shrunk items");
                assert_eq!(items, vec![(1, true), (1, false)]);
                let mgr = SimBatchLockManager::new(16);

                let mut buggy = BatchLockRequest::new("single-owner")
                    .with_all_or_nothing(true)
                    .with_coalesce_duplicates(false);
                for &(kid, is_write) in &items {
                    let k = format!("bkt/k-{kid}");
                    if is_write {
                        buggy.add_exclusive(k);
                    } else {
                        buggy.add_shared(k);
                    }
                }
                let buggy_res = mgr.acquire_locks_batch(buggy).await;
                assert!(!buggy_res.all_acquired);
                assert!(buggy_res.self_deadlocked);
                drop(buggy_res);

                let mut fixed = BatchLockRequest::new("single-owner")
                    .with_all_or_nothing(true)
                    .with_coalesce_duplicates(true);
                for &(kid, is_write) in &items {
                    let k = format!("bkt/k-{kid}");
                    if is_write {
                        fixed.add_exclusive(k);
                    } else {
                        fixed.add_shared(k);
                    }
                }
                let fixed_res = mgr.acquire_locks_batch(fixed).await;
                assert!(fixed_res.all_acquired);
                assert!(!fixed_res.self_deadlocked);
                assert_eq!(fixed_res.coalesced_count, 1);
                assert_eq!(fixed_res.guards[0].mode(), BatchLockMode::Exclusive);
                drop(fixed_res);
                assert_eq!(mgr.current_lock_counts(), (0, 0));
            }
            "range_spec_zero_byte_suffix" => {
                let len = case.shrunk["object_len"].as_u64().unwrap();
                let header = case.shrunk["header"].as_str().unwrap();
                let spec = RangeSpec::parse(header).expect("parse suffix range");
                let resolved = spec.resolve(len);
                assert_eq!(resolved, Err(RangeError::NotSatisfiable));
                assert_eq!(RangeSpec::http_status(&resolved), 416);
            }
            "folded_prefix_start_after" => {
                let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), case.seed);
                let bucket = "replay-folded";
                for k in case.shrunk["keys"].as_array().unwrap() {
                    cluster
                        .put_object(
                            "n1",
                            bucket,
                            k.as_str().unwrap(),
                            b"x",
                            PutConditions::default(),
                        )
                        .await
                        .unwrap();
                }
                let resp = cluster
                    .list_objects_v2(
                        "n1",
                        &ListObjectsV2Req {
                            bucket: bucket.to_string(),
                            prefix: case.shrunk["prefix"].as_str().unwrap().to_string(),
                            delimiter: case.shrunk["delimiter"].as_str().unwrap().to_string(),
                            start_after: Some(
                                case.shrunk["start_after"].as_str().unwrap().to_string(),
                            ),
                            continuation_token: None,
                            max_keys: 100,
                        },
                    )
                    .await
                    .unwrap();
                assert!(resp.common_prefixes.is_empty());
                assert!(resp.contents.is_empty());
            }
            "ssec_checksum_mpu_complete" => {
                let mut cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), case.seed);
                let key = SsecCustomerKey::new([0x77u8; 32]);
                let uid = cluster
                    .create_multipart_ssec("bkt", "obj", Some(&key), ChecksumAlgorithm::Sha256)
                    .unwrap();
                let part = vec![0x11u8; case.shrunk["parts"][0].as_u64().unwrap() as usize];
                let sum = sha256_hex(&part);
                cluster
                    .upload_part_ssec("n1", &uid, 1, &part, Some(&key), Some(&sum))
                    .await
                    .unwrap();
                let err = cluster
                    .complete_multipart_ssec("n1", &uid, None)
                    .await
                    .unwrap_err();
                assert_eq!(err.http_status(), 400);
            }
            "compression_shutdown_cas" => {
                let n = case.shrunk["nodes"].as_u64().unwrap() as usize;
                let node_ids: Vec<String> = (1..=n).map(|i| format!("n{i:03}")).collect();
                let fixed =
                    SimCompressionCluster::new(&node_ids, CompressionPersistMode::FixedDeltaCas);
                let dirty_nodes: Vec<usize> = case.shrunk["dirty_nodes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_u64().unwrap() as usize)
                    .collect();
                let bytes = case.shrunk["bytes_per_op"].as_u64().unwrap();
                for &idx in &dirty_nodes {
                    fixed.record_on_node(&node_ids[idx], bytes, bytes / 2, 1_000);
                }
                let res = fixed.shutdown_all_simultaneous().await;
                assert!(res.iter().all(|(_, r)| r.is_ok()));
                let total = fixed.backend_total();
                assert_eq!(
                    total,
                    CompressionTotalInfo {
                        original_bytes_total: bytes * dirty_nodes.len() as u64,
                        compressed_bytes_total: (bytes / 2) * dirty_nodes.len() as u64,
                        compression_operations_total: dirty_nodes.len() as u64,
                    }
                );
            }
            other => panic!("unexpected corpus kind: {other}"),
        }
    }
}

#[test]
fn shrinker_ddmin_and_param_bisection_minimality_self_test() {
    // 12-op valid stateful sequence containing an injected 2-op synthetic fault:
    // CreateMultipart(99) + UploadPart(99) + Put/Get/List noise + FaultPair(Put("trigger-a"), Delete("trigger-b"))
    let trace = vec![
        S3SimOp::PutObject {
            key: "noise-1".into(),
            payload_len: 128,
            payload_seed: 1,
        },
        S3SimOp::CreateMultipart {
            upload_ref: 99,
            key: "mpu-k".into(),
            use_ssec: false,
            checksum: ChecksumAlgorithm::None,
        },
        S3SimOp::GetObject {
            key: "noise-1".into(),
        },
        S3SimOp::PutObject {
            key: "trigger-a".into(),
            payload_len: 512,
            payload_seed: 2,
        },
        S3SimOp::UploadPart {
            upload_ref: 99,
            part_number: 1,
            payload_len: 64,
            payload_seed: 3,
            provide_ssec_key: false,
            provide_checksum: false,
        },
        S3SimOp::ListObjectsV2 {
            prefix: String::new(),
            delimiter: "/".into(),
            start_after: None,
            max_keys: 16,
        },
        S3SimOp::CompleteMultipart {
            upload_ref: 99,
            provide_ssec_key: true,
        },
        S3SimOp::RangeGet {
            key: "noise-1".into(),
            spec: RangeSpec::ByteRange {
                start: 0,
                end: Some(15),
            },
        },
        S3SimOp::PutObject {
            key: "noise-2".into(),
            payload_len: 256,
            payload_seed: 4,
        },
        S3SimOp::DeleteObject {
            key: "trigger-b".into(),
        },
        S3SimOp::HealObject {
            key: "noise-1".into(),
        },
        S3SimOp::BatchLock {
            owner: "o1".into(),
            items: vec![(0, false), (1, true), (2, false)],
            coalesce_duplicates: true,
        },
    ];
    assert_eq!(trace.len(), 12);

    // Synthetic fault fires iff PutObject("trigger-a") precedes DeleteObject("trigger-b").
    let fault_predicate = |seq: &[S3SimOp]| -> bool {
        let pos_a = seq
            .iter()
            .position(|op| matches!(op, S3SimOp::PutObject { key, .. } if key == "trigger-a"));
        let pos_b = seq
            .iter()
            .position(|op| matches!(op, S3SimOp::DeleteObject { key } if key == "trigger-b"));
        matches!((pos_a, pos_b), (Some(a), Some(b)) if a < b)
    };

    let report = Shrinker::shrink_with_params(
        &trace,
        StatefulOpGenerator::is_valid_sequence,
        fault_predicate,
        S3SimOp::param_shrink_candidates,
    );

    assert_eq!(report.original_len, 12);
    assert_eq!(report.shrunk_len, 2);
    assert!(StatefulOpGenerator::is_valid_sequence(&report.minimized));
    assert_eq!(
        report.minimized,
        vec![
            S3SimOp::PutObject {
                key: "trigger-a".into(),
                payload_len: 0,
                payload_seed: 2,
            },
            S3SimOp::DeleteObject {
                key: "trigger-b".into(),
            },
        ]
    );
}

#[tokio::test]
async fn ephyra_stateful_s3_model_exploration_multi_seed() {
    let cfg = EphyraConfig::from_env();
    let seeds = [cfg.seed, cfg.seed ^ 0x9e37_79b9_7f4a_7c15, 2026_0042];

    // Also verify FourByFour (exercises CrashNode/RestartNode/HealObject + versioned oracle).
    for topo in [
        TopologyKind::ThreeByTwo.spec(),
        TopologyKind::FourByFour.spec(),
    ] {
        for seed in seeds {
            let generator = StatefulOpGenerator::new(seed, topo.nodes);
            let ops = generator.generate_sequence(22);
            assert!(StatefulOpGenerator::is_valid_sequence(&ops));
            let executed = StatefulS3ExplorerOracle::run_and_verify(topo, seed, &ops)
                .await
                .unwrap_or_else(|e| {
                    panic!(
                        "stateful S3 exploration failed on {} for seed {seed}: {e}",
                        topo.name
                    )
                });
            assert_eq!(executed, ops.len());

            // Determinism check: identical seed produces bit-identical op sequence.
            let ops2 = StatefulOpGenerator::new(seed, topo.nodes).generate_sequence(22);
            assert_eq!(ops, ops2);
        }
    }
}

#[tokio::test]
async fn ephyra_target_amplification_explorer_bounded() {
    let report = TargetAmplificationExplorer::explore(2026_1208, 12)
        .await
        .expect("target amplification explorer");
    assert!(
        report.bounded_invariant_ok,
        "unbounded amplification detected: {report:?}"
    );
    assert!(
        report.max_objects_tested > 28,
        "expected uncapped object count > 28 in amplification exploration, got {}",
        report.max_objects_tested
    );
    assert!(report.worst_list_amplification > 0.0);
    assert!(report.worst_churn_ops_per_mutation > 0.0);

    // Regression: paginated `ListObjectsV2` real disk I/O ops per returned key must stay
    // sub-quadratic (constant/bounded as N grows from 16 to 64 objects with `max_keys = 1`).
    let small_amp =
        TargetAmplificationExplorer::measure_list_amplification(&ListAmplificationParams {
            prefix_depth: 2,
            fanout_dirs: 8,
            live_keys: 16,
            tombstone_ratio_pct: 50,
            max_keys: 1,
            use_delimiter: false,
        })
        .await
        .expect("small list amplification");
    let large_amp =
        TargetAmplificationExplorer::measure_list_amplification(&ListAmplificationParams {
            prefix_depth: 2,
            fanout_dirs: 8,
            live_keys: 64,
            tombstone_ratio_pct: 50,
            max_keys: 1,
            use_delimiter: false,
        })
        .await
        .expect("large list amplification");
    assert!(
        large_amp <= small_amp * 1.5 + 2.0,
        "paginated list disk amplification regressed super-linearly: small={small_amp:.2}, large={large_amp:.2}"
    );
}

#[tokio::test]
async fn batch_lock_coalescing_fixes_self_deadlock_and_preserves_cross_owner_conflicts() {
    let mgr = Arc::new(SimBatchLockManager::new(16));

    // Pre-fix uncoalesced [(1, true), (1, false)] self-deadlocks for same owner.
    let mut uncoalesced = BatchLockRequest::new("owner-1")
        .with_all_or_nothing(true)
        .with_coalesce_duplicates(false);
    uncoalesced.add_exclusive("bkt/k-1");
    uncoalesced.add_shared("bkt/k-1");
    let res_bug = mgr.acquire_locks_batch(uncoalesced).await;
    assert!(!res_bug.all_acquired);
    assert!(res_bug.self_deadlocked);
    drop(res_bug);

    // Coalesced [(1, true), (1, false)] and [(1, false), (1, true)] upgrade to Exclusive and succeed.
    for order in [[(1u8, true), (1, false)], [(1, false), (1, true)]] {
        let mut req = BatchLockRequest::new("owner-1")
            .with_all_or_nothing(true)
            .with_coalesce_duplicates(true);
        for (kid, is_write) in order {
            if is_write {
                req.add_exclusive(format!("bkt/k-{kid}"));
            } else {
                req.add_shared(format!("bkt/k-{kid}"));
            }
        }
        let res = mgr.acquire_locks_batch(req).await;
        assert!(res.all_acquired);
        assert!(!res.self_deadlocked);
        assert_eq!(res.coalesced_count, 1);
        assert_eq!(res.guards[0].mode(), BatchLockMode::Exclusive);

        // Cross-owner Exclusive/Shared request MUST conflict while owner-1 holds Exclusive!
        let mut other = BatchLockRequest::new("owner-2")
            .with_all_or_nothing(true)
            .with_coalesce_duplicates(true);
        other.add_shared("bkt/k-1");
        let conflict = mgr.acquire_locks_batch(other).await;
        assert!(!conflict.all_acquired);
        assert!(!conflict.self_deadlocked);
        drop(conflict);
        drop(res);
    }

    // Two distinct owners acquiring Shared on the same key succeed concurrently.
    let mut s1 = BatchLockRequest::new("reader-a");
    s1.add_shared("bkt/shared-k");
    let g1 = mgr.acquire_locks_batch(s1).await;
    assert!(g1.all_acquired);

    let mut s2 = BatchLockRequest::new("reader-b");
    s2.add_shared("bkt/shared-k");
    let g2 = mgr.acquire_locks_batch(s2).await;
    assert!(g2.all_acquired);

    drop(g1);
    drop(g2);
    assert_eq!(mgr.current_lock_counts(), (0, 0));
}

#[tokio::test]
async fn compression_tracker_eliminates_shutdown_lock_storm_and_lost_updates() {
    let nodes: Vec<String> = (1..=16).map(|i| format!("n{i:02}")).collect();

    // 1. Legacy mode:
    //    - Single-node shutdown succeeds without artificial LockUnavailable.
    let single_legacy = SimCompressionCluster::new(
        &["n01".to_string()],
        CompressionPersistMode::LegacyBuggyOverwrite,
    );
    let single_res = single_legacy.shutdown_all_simultaneous().await;
    assert_eq!(single_res.len(), 1);
    assert!(single_res[0].1.is_ok());

    //    - 16-node concurrent shutdown triggers real lock contention timeouts.
    let legacy = SimCompressionCluster::new(&nodes, CompressionPersistMode::LegacyBuggyOverwrite);
    let legacy_res = legacy.shutdown_all_simultaneous().await;
    assert_eq!(legacy.metrics().lock_acquire_attempts, 16);
    let legacy_timeouts = legacy_res
        .iter()
        .filter(|(_, r)| matches!(r, Err(StoreError::LockUnavailable(_))))
        .count();
    assert!(
        legacy_timeouts >= 10 && legacy.metrics().backend_writes >= 1,
        "expected genuine concurrent contention (both winners and LockUnavailable timeouts), got timeouts={legacy_timeouts}, metrics={:?}",
        legacy.metrics()
    );
    assert_eq!(
        legacy.metrics().lock_timeouts_or_quorum_errors,
        legacy_timeouts as u64
    );

    //    - Multi-node dirty LegacyBuggyOverwrite causes genuine RMW lost updates.
    let two_nodes = vec!["n01".to_string(), "n02".to_string()];
    let legacy_rmw =
        SimCompressionCluster::new(&two_nodes, CompressionPersistMode::LegacyBuggyOverwrite);
    legacy_rmw.record_on_node("n01", 1000, 400, 1_000);
    legacy_rmw.record_on_node("n02", 2000, 800, 1_000);
    let rmw_res = legacy_rmw.shutdown_all_simultaneous().await;
    assert!(rmw_res.iter().all(|(_, r)| r.is_ok()));
    assert_eq!(
        legacy_rmw.backend_total().compression_operations_total,
        1,
        "legacy snapshot overwrite should lose one concurrent node's update"
    );

    // 2. Fixed mode: 16 clean nodes perform ZERO lock acquisitions and ZERO I/O.
    let fixed = SimCompressionCluster::new(&nodes, CompressionPersistMode::FixedDeltaCas);
    let clean_res = fixed.shutdown_all_simultaneous().await;
    assert!(clean_res.iter().all(|(_, r)| r.is_ok()));
    assert_eq!(fixed.metrics().lock_acquire_attempts, 0);
    assert_eq!(fixed.metrics().backend_writes, 0);
    assert_eq!(fixed.metrics().skipped_clean_shutdowns, 16);

    // 3. Fixed debounce (`&&` + RAII single-flight `in_flight` guard) under burst & concurrent flush.
    for i in 0..250 {
        let flushed = fixed.record_on_node("n01", 100, 40, i * 10);
        assert!(!flushed, "must not flush before 30_000ms min_interval");
    }
    assert!(fixed.record_on_node("n01", 100, 40, 35_000));
    assert!(!fixed.record_on_node("n01", 100, 40, 35_001));

    // Poll `flush_node_background` into Pending so `in_flight` is actively held,
    // verify duplicate flush is suppressed AND dropping/cancelling resets `in_flight` to `false`.
    {
        use std::future::Future;
        use std::pin::pin;
        use std::task::{Context, Poll, Waker};

        let mut bg_fut = pin!(fixed.flush_node_background("n01"));
        let mut cx = Context::from_waker(Waker::noop());
        let p = bg_fut.as_mut().poll(&mut cx);
        assert!(matches!(p, Poll::Pending));
        assert!(
            fixed.is_node_in_flight("n01"),
            "in_flight must be true while background flush is suspended"
        );
        // Second concurrent flush while in_flight is held must skip via single-flight.
        fixed.flush_node_background("n01").await.unwrap();
        assert_eq!(fixed.metrics().skipped_single_flight, 1);
    }
    assert!(
        !fixed.is_node_in_flight("n01"),
        "dropping flush future must reset in_flight to false via RAII Drop guard"
    );
    assert!(
        fixed.is_node_dirty("n01"),
        "cancelling flush future must roll back pending delta"
    );
    fixed.flush_node_background("n01").await.unwrap();
    assert!(!fixed.is_node_in_flight("n01"));
    assert!(!fixed.is_node_dirty("n01"));

    // 4. Multi-node dirty shutdown CAS merges exact totals, rolls back & resets `in_flight` on I/O error.
    let dirty_cluster = SimCompressionCluster::new(&nodes, CompressionPersistMode::FixedDeltaCas);
    for (idx, nid) in nodes.iter().enumerate() {
        dirty_cluster.record_on_node(nid, (idx as u64 + 1) * 1000, (idx as u64 + 1) * 400, 5_000);
    }
    dirty_cluster.set_inject_io_failure(true);
    let fail_res = dirty_cluster.shutdown_all_simultaneous().await;
    assert!(fail_res.iter().all(|(_, r)| r.is_err()));
    assert_eq!(dirty_cluster.metrics().rollbacks_on_io_failure, 16);
    assert!(dirty_cluster.is_node_dirty("n01"));
    assert!(
        nodes
            .iter()
            .all(|nid| !dirty_cluster.is_node_in_flight(nid)),
        "in_flight must reset to false even after I/O failure"
    );

    dirty_cluster.set_inject_io_failure(false);
    let ok_res = dirty_cluster.shutdown_all_simultaneous().await;
    assert!(ok_res.iter().all(|(_, r)| r.is_ok()));
    assert!(
        nodes
            .iter()
            .all(|nid| !dirty_cluster.is_node_in_flight(nid))
    );
    let expected_orig: u64 = (1..=16).map(|i| i * 1000).sum();
    let expected_comp: u64 = (1..=16).map(|i| i * 400).sum();
    assert_eq!(
        dirty_cluster.backend_total(),
        CompressionTotalInfo {
            original_bytes_total: expected_orig,
            compressed_bytes_total: expected_comp,
            compression_operations_total: 16,
        }
    );

    // 5. Concurrent `shutdown_flush_node` MUST wait for an in-flight `flush_node_background`
    //    (even after `persist_node_inner` has cleared `dirty`/`pending_delta`), and must flush
    //    any delta rolled back if the in-flight background flush fails or is cancelled.
    {
        use std::future::Future;
        use std::pin::pin;
        use std::task::{Context, Poll, Waker};

        // 5a: Background flush completes cleanly -> shutdown waits until persisted.
        let race_ok =
            SimCompressionCluster::new(&["n01".to_string()], CompressionPersistMode::FixedDeltaCas);
        race_ok.record_on_node("n01", 500, 200, 1_000);
        let mut bg_fut = pin!(race_ok.flush_node_background("n01"));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(bg_fut.as_mut().poll(&mut cx), Poll::Pending));
        assert!(race_ok.is_node_in_flight("n01"));
        assert!(!race_ok.is_node_dirty("n01"));

        let mut sd_fut = pin!(race_ok.shutdown_flush_node("n01"));
        assert!(
            matches!(sd_fut.as_mut().poll(&mut cx), Poll::Pending),
            "shutdown_flush_node must not return early while background flush is in flight"
        );
        bg_fut.await.unwrap();
        sd_fut.await.unwrap();
        assert_eq!(
            race_ok.backend_total(),
            CompressionTotalInfo {
                original_bytes_total: 500,
                compressed_bytes_total: 200,
                compression_operations_total: 1,
            }
        );

        // 5b: Background flush is cancelled (rolls back delta) -> waiting shutdown persists it.
        let race_cancel =
            SimCompressionCluster::new(&["n01".to_string()], CompressionPersistMode::FixedDeltaCas);
        race_cancel.record_on_node("n01", 750, 300, 1_000);
        let mut sd_fut = pin!(race_cancel.shutdown_flush_node("n01"));
        {
            let mut bg_fut = pin!(race_cancel.flush_node_background("n01"));
            assert!(matches!(bg_fut.as_mut().poll(&mut cx), Poll::Pending));
            assert!(
                matches!(sd_fut.as_mut().poll(&mut cx), Poll::Pending),
                "shutdown_flush_node must wait while cancelled-to-be background flush holds in_flight"
            );
        }
        // `bg_fut` dropped -> rolled back `pending_delta` & released `in_flight`.
        sd_fut.await.unwrap();
        assert!(!race_cancel.is_node_dirty("n01"));
        assert!(!race_cancel.is_node_in_flight("n01"));
        assert_eq!(
            race_cancel.backend_total(),
            CompressionTotalInfo {
                original_bytes_total: 750,
                compressed_bytes_total: 300,
                compression_operations_total: 1,
            }
        );
    }
}

#[tokio::test]
async fn range_spec_zero_byte_suffix_and_overflow_invariants() {
    // 0-byte object suffix ranges `bytes=-N` must return 416 RangeNotSatisfiable (`PR #10056`).
    for hdr in ["bytes=-1", "bytes=-5", "bytes=-0", "bytes=0-0", "bytes=0-"] {
        let spec = RangeSpec::parse(hdr).unwrap();
        let res = spec.resolve(0);
        assert_eq!(res, Err(RangeError::NotSatisfiable), "hdr={hdr}");
        assert_eq!(RangeSpec::http_status(&res), 416);
    }

    // Signed i64 overflow protection (`i64::MIN` suffix & `u64::MAX` boundaries).
    assert_eq!(
        RangeSpec::resolve_signed_i64(true, i64::MIN, -1, 1024),
        Err(RangeError::Overflow)
    );
    assert_eq!(
        RangeSpec::parse("bytes=18446744073709551615-18446744073709551615")
            .unwrap()
            .resolve(u64::MAX),
        Err(RangeError::NotSatisfiable)
    );

    // End-to-end against SimCluster with a real 0-byte erasure-coded object.
    let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 10056);
    cluster
        .put_object("n1", "rng-bkt", "empty.bin", b"", PutConditions::default())
        .await
        .unwrap();
    let err = cluster
        .get_object_http_range(
            "n1",
            "rng-bkt",
            "empty.bin",
            &RangeSpec::Suffix { length: 5 },
        )
        .await
        .unwrap_err();
    assert_eq!(err, StoreError::RangeNotSatisfiable);
    assert_eq!(err.http_status(), 416);
}

#[tokio::test]
async fn list_objects_v2_folded_prefix_start_after_and_tombstones() {
    let cluster = SimCluster::new(TopologyKind::FourByFour.spec(), 202612083);
    let bucket = "folded-bkt";
    for k in [
        "dir2/a/b/c/deep2",
        "dir2/a/b/c/tombstone-me",
        "dir2/a/d/leaf",
        "dir2/a/top",
    ] {
        cluster
            .put_object("n1", bucket, k, b"payload", PutConditions::default())
            .await
            .unwrap();
    }
    cluster
        .delete_object("n1", bucket, "dir2/a/b/c/tombstone-me")
        .await
        .unwrap();

    // Case 1: `"dir2/a/b/c/deep2"` folds to `"dir2/a/b/"`, which is < `"dir2/a/b/c/deep"` (`'/'` < `'c'`).
    // Only `"dir2/a/d/"` and `"dir2/a/top"` come after `"dir2/a/b/c/deep"`.
    let resp = cluster
        .list_objects_v2(
            "n1",
            &ListObjectsV2Req {
                bucket: bucket.to_string(),
                prefix: "dir2/a/".to_string(),
                delimiter: "/".to_string(),
                start_after: Some("dir2/a/b/c/deep".to_string()),
                continuation_token: None,
                max_keys: 10,
            },
        )
        .await
        .unwrap();
    assert_eq!(resp.common_prefixes, vec!["dir2/a/d/".to_string()]);
    assert_eq!(
        resp.contents
            .iter()
            .map(|o| o.key.as_str())
            .collect::<Vec<_>>(),
        vec!["dir2/a/top"]
    );
    assert!(!resp.is_truncated);

    // Case 2: No `start_after` returns both folded prefixes `"dir2/a/b/"`, `"dir2/a/d/"` and `"dir2/a/top"`.
    let resp_all = cluster
        .list_objects_v2(
            "n1",
            &ListObjectsV2Req {
                bucket: bucket.to_string(),
                prefix: "dir2/a/".to_string(),
                delimiter: "/".to_string(),
                start_after: None,
                continuation_token: None,
                max_keys: 2,
            },
        )
        .await
        .unwrap();
    assert!(resp_all.is_truncated);
    assert_eq!(
        resp_all.common_prefixes,
        vec!["dir2/a/b/".to_string(), "dir2/a/d/".to_string()]
    );
    assert!(resp_all.contents.is_empty());
    let page2 = cluster
        .list_objects_v2(
            "n1",
            &ListObjectsV2Req {
                bucket: bucket.to_string(),
                prefix: "dir2/a/".to_string(),
                delimiter: "/".to_string(),
                start_after: None,
                continuation_token: resp_all.next_continuation_token,
                max_keys: 2,
            },
        )
        .await
        .unwrap();
    assert!(!page2.is_truncated);
    assert_eq!(
        page2
            .contents
            .iter()
            .map(|o| o.key.as_str())
            .collect::<Vec<_>>(),
        vec!["dir2/a/top"]
    );
}

#[tokio::test]
async fn ssec_checksum_mpu_cross_part_range_and_degraded_delete_marker_heal() {
    let mut cluster = SimCluster::new(TopologyKind::FourByFour.spec(), 10106);
    cluster.enable_bucket_versioning("sec-bkt");

    let ssec = SsecCustomerKey::new([0x33u8; 32]);
    let wrong_ssec = SsecCustomerKey::new([0x99u8; 32]);

    // 1. SSE-C + CRC32 Multipart upload.
    let uid = cluster
        .create_multipart_ssec("sec-bkt", "mpu-ssec", Some(&ssec), ChecksumAlgorithm::Crc32)
        .unwrap();
    let p1: Vec<u8> = (0..100u8).collect();
    let p2: Vec<u8> = (100..200u8).collect();
    let c1 = crc32_hex(&p1);
    let c2 = crc32_hex(&p2);
    cluster
        .upload_part_ssec("n1", &uid, 1, &p1, Some(&ssec), Some(&c1))
        .await
        .unwrap();
    cluster
        .upload_part_ssec("n1", &uid, 2, &p2, Some(&ssec), Some(&c2))
        .await
        .unwrap();

    // Complete WITHOUT customer key MUST fail with 400 InvalidRequest.
    let no_key_err = cluster
        .complete_multipart_ssec("n1", &uid, None)
        .await
        .unwrap_err();
    assert_eq!(no_key_err.http_status(), 400);

    // Complete WITH customer key succeeds.
    cluster
        .complete_multipart_ssec("n1", &uid, Some(&ssec))
        .await
        .unwrap();

    // Cross-part seam Range GET (bytes 80..=129 spans Part 1 tail & Part 2 head).
    let seam = cluster
        .get_object_range_ssec(
            "n1",
            "sec-bkt",
            "mpu-ssec",
            &RangeSpec::ByteRange {
                start: 80,
                end: Some(129),
            },
            Some(&ssec),
        )
        .await
        .unwrap();
    assert_eq!(seam.status, 206);
    assert_eq!(seam.body, (80..=129u8).collect::<Vec<_>>());

    // Wrong SSE-C key fails cleanly.
    let wrong = cluster
        .get_object_range_ssec(
            "n1",
            "sec-bkt",
            "mpu-ssec",
            &RangeSpec::ByteRange {
                start: 0,
                end: Some(9),
            },
            Some(&wrong_ssec),
        )
        .await
        .unwrap_err();
    assert_eq!(wrong.http_status(), 400);

    // 2. Degraded-node offline versioned DeleteMarker heal (`#10106`).
    let v1 = cluster
        .put_object(
            "n1",
            "sec-bkt",
            "ver-obj",
            b"version-1-data",
            PutConditions::default(),
        )
        .await
        .unwrap();
    cluster.crash_node("n4");
    cluster
        .delete_object("n1", "sec-bkt", "ver-obj")
        .await
        .unwrap();

    cluster.restart_node("n4");
    cluster
        .heal_object("n1", "sec-bkt", "ver-obj")
        .await
        .unwrap();

    assert!(matches!(
        cluster.get_object("n1", "sec-bkt", "ver-obj").await,
        Err(StoreError::NotFound(_))
    ));
    let versions = cluster
        .list_object_versions("n1", "sec-bkt", "ver-obj")
        .await
        .unwrap();
    assert_eq!(versions.len(), 2);
    assert!(!versions[0].is_delete_marker);
    assert!(versions[1].is_delete_marker);
    let recovered_v1 = cluster
        .get_object_version("n1", "sec-bkt", "ver-obj", &v1.version_id)
        .await
        .unwrap();
    assert_eq!(recovered_v1.payload, b"version-1-data");
}

#[tokio::test]
async fn sim_128node_multipool_32x2_32x2_64x2_expand_and_shutdown() {
    // Stage 1: 32x2 baseline (32 nodes, 64 drives, 4 erasure sets x 16).
    let mut scale = MultiSetScaleCluster::new_32x2(20_261_281);
    scale.enable_bucket_versioning("scale-bkt");
    assert_eq!(scale.total_nodes(), 32);
    assert_eq!(scale.total_drives(), 64);
    assert_eq!(scale.total_erasure_sets(), 4);

    let mut historical_v1 = Vec::new();
    for i in 0..16 {
        let key = format!("hist/obj-{i:02}");
        let payload = format!("historical-payload-{i:02}-{}", "x".repeat(64)).into_bytes();
        let (_, _, put) = scale
            .put_object("scale-bkt", &key, &payload, Some(0))
            .await
            .unwrap();
        historical_v1.push((key, payload, put.version_id));
    }
    let pool0_hashes_before = scale.pool_durable_hashes(0);

    // Stage 2: Hot-expand +32x2 -> 64 nodes / 128 drives / 8 erasure sets.
    let p1 = scale.add_pool(32, 2).unwrap();
    assert_eq!(p1, 1);
    assert_eq!(scale.total_nodes(), 64);
    assert_eq!(scale.total_drives(), 128);
    assert_eq!(scale.total_erasure_sets(), 8);
    assert_eq!(scale.pool_durable_hashes(0), pool0_hashes_before);

    // Stage 3: Hot-expand +64x2 -> 128 nodes / 256 drives / 16 erasure sets.
    let p2 = scale.add_pool(64, 2).unwrap();
    assert_eq!(p2, 2);
    assert_eq!(scale.total_nodes(), 128);
    assert_eq!(scale.total_drives(), 256);
    assert_eq!(scale.total_erasure_sets(), 16);
    assert_eq!(scale.pool_durable_hashes(0), pool0_hashes_before);

    // Write pool-1 and pool-2 versioned objects across the expanded 16-set cluster.
    let mut all_versioned = Vec::new();
    for (pidx, tag) in [(0usize, "p0"), (1usize, "p1"), (2usize, "p2")] {
        for j in 0..4 {
            let key = format!("ver/{tag}-{j}");
            let payload = format!("pool-{pidx}-data-{j}").into_bytes();
            let (_, _, put) = scale
                .put_object("scale-bkt", &key, &payload, Some(pidx))
                .await
                .unwrap();
            all_versioned.push((key, payload, put.version_id));
        }
    }

    // Verify all pre-expansion historical objects are untouched & readable across 128 nodes.
    for (key, payload, _) in &historical_v1 {
        let got = scale.get_object("scale-bkt", key).await.unwrap();
        assert_eq!(&got.payload, payload);
    }

    // Cross-3-pool 6-node degraded outage (2 nodes down per pool = 6 nodes offline).
    // Pick 2 non-adjacent nodes from each pool so every affected 8x2 set loses at most 2 drives (<= parity 4).
    let outage_vnodes = [0usize, 8, 32, 40, 64, 72];
    for &vn in &outage_vnodes {
        scale.crash_virtual_node(vn);
    }

    // Delete one versioned object per pool while 6 nodes across the 3 pools are offline.
    let deleted_targets = [
        all_versioned[0].clone(),
        all_versioned[4].clone(),
        all_versioned[8].clone(),
    ];
    for (key, _, _) in &deleted_targets {
        scale.delete_object("scale-bkt", key).await.unwrap();
    }

    // Rejoin all 6 nodes and heal versioned DeleteMarkers across all 3 pools.
    for &vn in &outage_vnodes {
        scale.restart_virtual_node(vn);
    }
    for (key, orig_payload, orig_vid) in &deleted_targets {
        scale.heal_object("scale-bkt", key).await.unwrap();
        assert!(matches!(
            scale.get_object("scale-bkt", key).await,
            Err(StoreError::NotFound(_))
        ));
        let vers = scale.list_object_versions("scale-bkt", key).await.unwrap();
        assert_eq!(vers.len(), 2);
        assert!(!vers[0].is_delete_marker);
        assert!(vers[1].is_delete_marker);
        let recovered = scale
            .get_object_version("scale-bkt", key, orig_vid)
            .await
            .unwrap();
        assert_eq!(&recovered.payload, orig_payload);
    }

    // 128-node simultaneous shutdown with SimCompressionTracker:
    // 1) Clean state: ZERO lock attempts and ZERO I/O across all 128 nodes.
    let clean_shutdown = scale.compression.shutdown_all_simultaneous().await;
    assert_eq!(clean_shutdown.len(), 128);
    assert!(clean_shutdown.iter().all(|(_, r)| r.is_ok()));
    let m_clean = scale.compression.metrics();
    assert_eq!(m_clean.lock_acquire_attempts, 0);
    assert_eq!(m_clean.lock_timeouts_or_quorum_errors, 0);
    assert_eq!(m_clean.skipped_clean_shutdowns, 128);

    // 2) Dirty state across all 128 nodes: exact sum preserved without lost updates.
    let names = scale.node_names();
    let mut expected_orig = 0u64;
    let mut expected_comp = 0u64;
    for (idx, nid) in names.iter().enumerate() {
        let orig = (idx as u64 + 1) * 512;
        let comp = (idx as u64 + 1) * 200;
        scale.compression.record_on_node(nid, orig, comp, 1_000);
        expected_orig += orig;
        expected_comp += comp;
    }
    let dirty_shutdown = scale.compression.shutdown_all_simultaneous().await;
    assert!(dirty_shutdown.iter().all(|(_, r)| r.is_ok()));
    assert_eq!(
        scale.compression.backend_total(),
        CompressionTotalInfo {
            original_bytes_total: expected_orig,
            compressed_bytes_total: expected_comp,
            compression_operations_total: 128,
        }
    );
}

#[tokio::test]
async fn sim_128node_512drive_128x4_list_fanout_and_batch_lock() {
    // 128 virtual nodes x 4 drives = 512 drives, 32 erasure sets x 16 (`4x4`).
    let mut scale = MultiSetScaleCluster::new_128x4(20_265_122);
    assert_eq!(scale.total_nodes(), 128);
    assert_eq!(scale.total_drives(), 512);
    assert_eq!(scale.total_erasure_sets(), 32);

    let bucket = "wide-512-bkt";
    // Populate keys hashed across all 32 erasure sets, with deep folded prefixes and tombstones.
    let mut expected_sets_hit = BTreeSet::new();
    let mut expected_live = BTreeSet::new();
    for i in 0..96usize {
        let group = i % 6;
        let key = format!("tenant/g{group:02}/sub/item-{i:03}");
        let (_, set_idx, _) = scale
            .put_object(bucket, &key, format!("val-{i}").as_bytes(), Some(0))
            .await
            .unwrap();
        expected_sets_hit.insert(set_idx);
        if i % 3 == 0 {
            scale.delete_object(bucket, &key).await.unwrap();
        } else {
            expected_live.insert(key);
        }
    }
    // Add folded prefix edge case across 32 sets.
    scale
        .put_object(bucket, "dir2/a/b/c/deep2", b"edge", Some(0))
        .await
        .unwrap();
    scale
        .put_object(bucket, "dir2/a/d/leaf", b"leaf", Some(0))
        .await
        .unwrap();
    assert!(
        expected_sets_hit.len() >= 28,
        "expected keys spread widely across 32 erasure sets, got {}",
        expected_sets_hit.len()
    );

    // 1. Folded-prefix StartAfter across all 32 sets.
    let folded = scale
        .list_objects_v2_fanout(&ListObjectsV2Req {
            bucket: bucket.to_string(),
            prefix: "dir2/a/".to_string(),
            delimiter: "/".to_string(),
            start_after: Some("dir2/a/b/c/deep".to_string()),
            continuation_token: None,
            max_keys: 16,
        })
        .await
        .unwrap();
    assert_eq!(folded.common_prefixes, vec!["dir2/a/d/".to_string()]);
    assert!(folded.contents.is_empty());

    // 2. Paginated full fanout across all 32 sets (`max_keys = 7`) with 33% tombstones.
    let mut cursor = None;
    let mut collected = BTreeSet::new();
    let mut pages = 0usize;
    loop {
        pages += 1;
        let page = scale
            .list_objects_v2_fanout(&ListObjectsV2Req {
                bucket: bucket.to_string(),
                prefix: "tenant/".to_string(),
                delimiter: String::new(),
                start_after: None,
                continuation_token: cursor.clone(),
                max_keys: 7,
            })
            .await
            .unwrap();
        for o in page.contents {
            collected.insert(o.key);
        }
        if !page.is_truncated {
            break;
        }
        cursor = page.next_continuation_token;
        assert!(pages <= 20, "pagination exceeded expected bounds");
    }
    assert_eq!(collected, expected_live);

    // 3. 128-way concurrent batch lock coalescing across 128 virtual node owners.
    let mgr = Arc::new(scale.batch_locks.clone());
    let mut handles = Vec::with_capacity(128);
    for owner_idx in 0..128usize {
        let mgr_c = Arc::clone(&mgr);
        handles.push(tokio::spawn(async move {
            let owner = format!("n{:03}", owner_idx + 1);
            let mut req = BatchLockRequest::new(&owner)
                .with_all_or_nothing(true)
                .with_coalesce_duplicates(true);
            // Each owner requests duplicate keys (both Shared and Exclusive) on its own key
            // plus a shared read on a cluster-wide config key!
            let own_key = format!("slot/key-{owner_idx:03}");
            req.add_shared(own_key.clone());
            req.add_exclusive(own_key);
            req.add_shared("cluster/global-config");
            let res = mgr_c.acquire_locks_batch(req).await;
            assert!(res.all_acquired, "{owner} failed coalesced batch lock");
            assert!(!res.self_deadlocked);
            assert_eq!(res.coalesced_count, 2);
            drop(res);
        }));
    }
    for h in handles {
        h.await.expect("128-way batch lock task");
    }
    assert_eq!(mgr.current_lock_counts(), (0, 0));
}

#[tokio::test]
async fn sim_256node_multipool_64x2_64x2_128x2_expand_and_shutdown() {
    // Stage 1: 64x2 baseline (64 nodes, 128 drives, 8 erasure sets x 16).
    let mut scale = MultiSetScaleCluster::new_64x2(20_262_561);
    scale.enable_bucket_versioning("scale-256-bkt");
    assert_eq!(scale.total_nodes(), 64);
    assert_eq!(scale.total_drives(), 128);
    assert_eq!(scale.total_erasure_sets(), 8);

    let mut historical_v1 = Vec::new();
    for i in 0..24 {
        let key = format!("hist/obj-{i:02}");
        let payload = format!("historical-256-payload-{i:02}-{}", "x".repeat(64)).into_bytes();
        let (_, _, put) = scale
            .put_object("scale-256-bkt", &key, &payload, Some(0))
            .await
            .unwrap();
        historical_v1.push((key, payload, put.version_id));
    }
    let pool0_hashes_before = scale.pool_durable_hashes(0);

    // Stage 2: Hot-expand +64x2 -> 128 nodes / 256 drives / 16 erasure sets.
    let p1 = scale.add_pool(64, 2).unwrap();
    assert_eq!(p1, 1);
    assert_eq!(scale.total_nodes(), 128);
    assert_eq!(scale.total_drives(), 256);
    assert_eq!(scale.total_erasure_sets(), 16);
    assert_eq!(scale.pool_durable_hashes(0), pool0_hashes_before);

    // Stage 3: Hot-expand +128x2 -> 256 nodes / 512 drives / 32 erasure sets ([8, 8, 16]).
    let p2 = scale.add_pool(128, 2).unwrap();
    assert_eq!(p2, 2);
    assert_eq!(scale.total_nodes(), 256);
    assert_eq!(scale.total_drives(), 512);
    assert_eq!(scale.total_erasure_sets(), 32);
    let set_counts: Vec<usize> = scale.pools.iter().map(|p| p.sets.len()).collect();
    assert_eq!(set_counts, vec![8, 8, 16]);
    let names = scale.node_names();
    assert_eq!(names.first().map(String::as_str), Some("n001"));
    assert_eq!(names.last().map(String::as_str), Some("n256"));
    assert_eq!(scale.pool_durable_hashes(0), pool0_hashes_before);

    // Write versioned objects across all 3 pools in the 32-set cluster.
    let mut all_versioned = Vec::new();
    for (pidx, tag) in [(0usize, "p0"), (1usize, "p1"), (2usize, "p2")] {
        for j in 0..4 {
            let key = format!("ver/{tag}-{j}");
            let payload = format!("pool-{pidx}-256-data-{j}").into_bytes();
            let (_, _, put) = scale
                .put_object("scale-256-bkt", &key, &payload, Some(pidx))
                .await
                .unwrap();
            all_versioned.push((key, payload, put.version_id));
        }
    }

    // Verify all pre-expansion historical objects remain intact across 256 nodes.
    for (key, payload, _) in &historical_v1 {
        let got = scale.get_object("scale-256-bkt", key).await.unwrap();
        assert_eq!(&got.payload, payload);
    }

    // Cross-3-pool 3-node degraded fault (1 node offline per pool: n001, n065, n129).
    // Each affected 8x2 set loses 2 drives (<= parity 4).
    let outage_vnodes = [0usize, 64, 128];
    for &vn in &outage_vnodes {
        scale.crash_virtual_node(vn);
    }

    // Delete one versioned object per pool while the 3 cross-pool nodes are offline.
    let deleted_targets = [
        all_versioned[0].clone(),
        all_versioned[4].clone(),
        all_versioned[8].clone(),
    ];
    for (key, _, _) in &deleted_targets {
        scale.delete_object("scale-256-bkt", key).await.unwrap();
    }

    // Restart all 3 faulted nodes and heal versioned DeleteMarkers across all 3 pools.
    for &vn in &outage_vnodes {
        scale.restart_virtual_node(vn);
    }
    for (key, orig_payload, orig_vid) in &deleted_targets {
        scale.heal_object("scale-256-bkt", key).await.unwrap();
        assert!(matches!(
            scale.get_object("scale-256-bkt", key).await,
            Err(StoreError::NotFound(_))
        ));
        let vers = scale
            .list_object_versions("scale-256-bkt", key)
            .await
            .unwrap();
        assert_eq!(vers.len(), 2);
        assert!(!vers[0].is_delete_marker);
        assert!(vers[1].is_delete_marker);
        let recovered = scale
            .get_object_version("scale-256-bkt", key, orig_vid)
            .await
            .unwrap();
        assert_eq!(&recovered.payload, orig_payload);
    }

    // 256-node simultaneous shutdown with SimCompressionCluster (FixedDeltaCas):
    // 1) Clean state: zero lock attempts and zero .compression.json lock errors across 256 nodes.
    let clean_shutdown = scale.compression.shutdown_all_simultaneous().await;
    assert_eq!(clean_shutdown.len(), 256);
    assert!(clean_shutdown.iter().all(|(_, r)| r.is_ok()));
    let m_clean = scale.compression.metrics();
    assert_eq!(m_clean.lock_acquire_attempts, 0);
    assert_eq!(m_clean.lock_timeouts_or_quorum_errors, 0);
    assert_eq!(m_clean.skipped_clean_shutdowns, 256);

    // 2) Dirty state across all 256 nodes: exact merged compression byte delta preserved.
    let mut expected_orig = 0u64;
    let mut expected_comp = 0u64;
    for (idx, nid) in names.iter().enumerate() {
        let orig = (idx as u64 + 1) * 512;
        let comp = (idx as u64 + 1) * 200;
        scale.compression.record_on_node(nid, orig, comp, 1_000);
        expected_orig += orig;
        expected_comp += comp;
    }
    let dirty_shutdown = scale.compression.shutdown_all_simultaneous().await;
    assert_eq!(dirty_shutdown.len(), 256);
    assert!(dirty_shutdown.iter().all(|(_, r)| r.is_ok()));
    let m_dirty = scale.compression.metrics();
    assert_eq!(m_dirty.lock_timeouts_or_quorum_errors, 0);
    assert_eq!(
        scale.compression.backend_total(),
        CompressionTotalInfo {
            original_bytes_total: expected_orig,
            compressed_bytes_total: expected_comp,
            compression_operations_total: 256,
        }
    );
}

#[tokio::test]
async fn sim_256node_1024drive_256x4_list_fanout_and_batch_lock() {
    // 256 virtual nodes x 4 drives = 1,024 drives, 64 erasure sets x 16 (`4x4`).
    let mut scale = MultiSetScaleCluster::new_256x4(20_261_024);
    assert_eq!(scale.total_nodes(), 256);
    assert_eq!(scale.total_drives(), 1024);
    assert_eq!(scale.total_erasure_sets(), 64);
    let names = scale.node_names();
    assert_eq!(names.first().map(String::as_str), Some("n001"));
    assert_eq!(names.last().map(String::as_str), Some("n256"));

    let bucket = "wide-1024-bkt";
    // Populate keys hashed across the 64 erasure sets, with folded prefixes and tombstones.
    let mut expected_sets_hit = BTreeSet::new();
    let mut expected_live = BTreeSet::new();
    let mut faulted_set_keys: Vec<(usize, String, Vec<u8>)> = Vec::new();
    for i in 0..256usize {
        let group = i % 8;
        let key = format!("tenant/g{group:02}/sub/item-{i:03}");
        let payload = format!("val-256-{i}").into_bytes();
        let (_, set_idx, _) = scale
            .put_object(bucket, &key, &payload, Some(0))
            .await
            .unwrap();
        expected_sets_hit.insert(set_idx);
        if i % 3 == 0 {
            scale.delete_object(bucket, &key).await.unwrap();
        } else {
            if set_idx < 4 {
                faulted_set_keys.push((set_idx, key.clone(), payload));
            }
            expected_live.insert(key);
        }
    }
    scale
        .put_object(bucket, "dir2/a/b/c/deep2", b"edge", Some(0))
        .await
        .unwrap();
    scale
        .put_object(bucket, "dir2/a/d/leaf", b"leaf", Some(0))
        .await
        .unwrap();
    assert!(
        expected_sets_hit.len() >= 56,
        "expected keys spread widely across 64 erasure sets, got {}",
        expected_sets_hit.len()
    );
    assert!(
        !faulted_set_keys.is_empty(),
        "expected live keys landing in the first 4 erasure sets"
    );

    // 1. Folded-prefix StartAfter across all 64 sets.
    let folded = scale
        .list_objects_v2_fanout(&ListObjectsV2Req {
            bucket: bucket.to_string(),
            prefix: "dir2/a/".to_string(),
            delimiter: "/".to_string(),
            start_after: Some("dir2/a/b/c/deep".to_string()),
            continuation_token: None,
            max_keys: 16,
        })
        .await
        .unwrap();
    assert_eq!(folded.common_prefixes, vec!["dir2/a/d/".to_string()]);
    assert!(folded.contents.is_empty());

    // 2. Paginated full fanout across all 64 sets (`max_keys = 11`) with tombstones.
    let mut cursor = None;
    let mut collected = BTreeSet::new();
    let mut pages = 0usize;
    loop {
        pages += 1;
        let page = scale
            .list_objects_v2_fanout(&ListObjectsV2Req {
                bucket: bucket.to_string(),
                prefix: "tenant/".to_string(),
                delimiter: String::new(),
                start_after: None,
                continuation_token: cursor.clone(),
                max_keys: 11,
            })
            .await
            .unwrap();
        for o in page.contents {
            collected.insert(o.key);
        }
        if !page.is_truncated {
            break;
        }
        cursor = page.next_continuation_token;
        assert!(pages <= 32, "pagination exceeded expected bounds");
    }
    assert_eq!(collected, expected_live);

    // 3. 4-node (16-drive) cross-set degraded fault + read/heal across sets 0..4.
    let outage_vnodes = [0usize, 4, 8, 12];
    for &vn in &outage_vnodes {
        scale.crash_virtual_node(vn);
    }
    let mut updated_targets = Vec::new();
    for (idx, (_, key, orig_payload)) in faulted_set_keys.iter().take(4).enumerate() {
        let degraded_read = scale.get_object(bucket, key).await.unwrap();
        assert_eq!(&degraded_read.payload, orig_payload);

        let updated = format!("healed-after-4node-fault-{idx}").into_bytes();
        scale
            .put_object(bucket, key, &updated, Some(0))
            .await
            .unwrap();
        let after_degraded_put = scale.get_object(bucket, key).await.unwrap();
        assert_eq!(after_degraded_put.payload, updated);
        updated_targets.push((key.clone(), updated));
    }
    for &vn in &outage_vnodes {
        scale.restart_virtual_node(vn);
    }
    for (key, expected_payload) in &updated_targets {
        scale.heal_object(bucket, key).await.unwrap();
        let healed_read = scale.get_object(bucket, key).await.unwrap();
        assert_eq!(&healed_read.payload, expected_payload);
    }

    // 4. 256-way concurrent batch lock coalescing across 256 virtual node owners.
    let mgr = Arc::new(scale.batch_locks.clone());
    let mut handles = Vec::with_capacity(256);
    for owner_idx in 0..256usize {
        let mgr_c = Arc::clone(&mgr);
        handles.push(tokio::spawn(async move {
            let owner = format!("n{:03}", owner_idx + 1);
            let mut req = BatchLockRequest::new(&owner)
                .with_all_or_nothing(true)
                .with_coalesce_duplicates(true);
            let own_key = format!("slot/key-{owner_idx:03}");
            req.add_shared(own_key.clone());
            req.add_exclusive(own_key);
            req.add_shared("cluster/global-config");
            let res = mgr_c.acquire_locks_batch(req).await;
            assert!(res.all_acquired, "{owner} failed coalesced batch lock");
            assert!(!res.self_deadlocked);
            assert!(res.failed_locks.is_empty());
            assert_eq!(res.coalesced_count, 2);
            drop(res);
        }));
    }
    for h in handles {
        h.await.expect("256-way batch lock task");
    }
    assert_eq!(mgr.current_lock_counts(), (0, 0));
}

#[test]
fn shrinker_enforces_step_budget_and_cycle_guard() {
    // 1. Cycle guard: cyclic candidate generator (0 <-> 1) must terminate without hanging.
    let cyclic_candidates = |op: &S3SimOp| -> Vec<S3SimOp> {
        match op {
            S3SimOp::PutObject {
                key,
                payload_len,
                payload_seed,
            } => vec![S3SimOp::PutObject {
                key: key.clone(),
                payload_len: if *payload_len == 0 { 1 } else { 0 },
                payload_seed: *payload_seed,
            }],
            _ => Vec::new(),
        }
    };
    let trace = vec![S3SimOp::PutObject {
        key: "cyclic".into(),
        payload_len: 1,
        payload_seed: 7,
    }];
    let cycle_report = Shrinker::shrink_with_budget(
        &trace,
        64,
        |_| true,
        |seq| matches!(seq, [S3SimOp::PutObject { key, .. }] if key == "cyclic"),
        cyclic_candidates,
    );
    assert!(!cycle_report.budget_exhausted);
    assert_eq!(cycle_report.param_bisection_steps, 1);

    // 2. Step budget exhaustion: small budget halts cleanly and marks `budget_exhausted`.
    let large_trace: Vec<S3SimOp> = (0..16)
        .map(|i| S3SimOp::PutObject {
            key: format!("k-{i}"),
            payload_len: 64,
            payload_seed: i as u64,
        })
        .collect();
    let budgeted = Shrinker::shrink_with_budget(
        &large_trace,
        3,
        |_| true,
        |_| true,
        S3SimOp::param_shrink_candidates,
    );
    assert!(budgeted.budget_exhausted);
    assert!(budgeted.ddmin_steps + budgeted.param_bisection_steps <= 3);
}

#[tokio::test]
async fn shrinker_async_minimizes_stateful_oracle_failure() {
    let topo = TopologyKind::ThreeByTwo.spec();
    let trace = vec![
        S3SimOp::PutObject {
            key: "noise-1".into(),
            payload_len: 128,
            payload_seed: 1,
        },
        S3SimOp::ListObjectsV2 {
            prefix: String::new(),
            delimiter: "/".into(),
            start_after: None,
            max_keys: 4,
        },
        S3SimOp::CreateMultipart {
            upload_ref: 7,
            key: "mpu-fail".into(),
            use_ssec: false,
            checksum: ChecksumAlgorithm::Sha256,
        },
        S3SimOp::GetObject {
            key: "noise-1".into(),
        },
        S3SimOp::UploadPart {
            upload_ref: 7,
            part_number: 1,
            payload_len: 256,
            payload_seed: 9,
            provide_ssec_key: false,
            provide_checksum: false,
        },
        S3SimOp::PutObject {
            key: "noise-2".into(),
            payload_len: 64,
            payload_seed: 2,
        },
        S3SimOp::HealObject {
            key: "noise-1".into(),
        },
    ];
    let report = Shrinker::shrink_async_with_params(
        &trace,
        StatefulOpGenerator::is_valid_sequence,
        |seq| {
            let owned = seq.to_vec();
            async move {
                StatefulS3ExplorerOracle::run_and_verify(topo, 991, &owned)
                    .await
                    .is_err()
            }
        },
        S3SimOp::param_shrink_candidates,
    )
    .await;

    assert_eq!(report.original_len, 7);
    assert_eq!(report.shrunk_len, 2);
    assert!(!report.budget_exhausted);
    assert_eq!(
        report.minimized,
        vec![
            S3SimOp::CreateMultipart {
                upload_ref: 7,
                key: "mpu-fail".into(),
                use_ssec: false,
                checksum: ChecksumAlgorithm::Sha256,
            },
            S3SimOp::UploadPart {
                upload_ref: 7,
                part_number: 1,
                payload_len: 1,
                payload_seed: 9,
                provide_ssec_key: false,
                provide_checksum: false,
            },
        ]
    );
}

#[tokio::test]
async fn scale_cluster_add_pool_rejects_zero_drives_and_fanout_pushes_cursors() {
    let mut scale = MultiSetScaleCluster::new_32x2(777);
    assert!(matches!(
        scale.add_pool(32, 0),
        Err(StoreError::InvalidRequest(_))
    ));
    assert!(matches!(
        scale.add_pool(0, 2),
        Err(StoreError::InvalidRequest(_))
    ));
    assert!(matches!(
        scale.add_pool(16, 3),
        Err(StoreError::InvalidRequest(_))
    ));

    // Populate 60 keys and paginate with max_keys=5, verifying cursor pushdown keeps
    // scanned entries per page bounded rather than O(N^2) scanning all 60 keys every page.
    let bucket = "cursor-pushdown";
    for i in 0..60usize {
        scale
            .put_object(bucket, &format!("k/{i:03}"), b"v", Some(0))
            .await
            .unwrap();
    }
    let mut cursor = None;
    let mut collected = Vec::new();
    let mut total_scanned = 0usize;
    loop {
        let page = scale
            .list_objects_v2_fanout(&ListObjectsV2Req {
                bucket: bucket.to_string(),
                prefix: "k/".to_string(),
                delimiter: String::new(),
                start_after: None,
                continuation_token: cursor.clone(),
                max_keys: 5,
            })
            .await
            .unwrap();
        total_scanned += page.scanned_entries;
        for obj in page.contents {
            collected.push(obj.key);
        }
        if !page.is_truncated {
            break;
        }
        cursor = page.next_continuation_token;
    }
    assert_eq!(collected.len(), 60);
    // Without cursor pushdown: 12 pages * 60 keys * 16 drives = 11,520 scans.
    // With per-set cursor + max_keys pushdown: each of 4 sets scans <= 6 items per page.
    assert!(
        total_scanned < 5_000,
        "expected per-set cursor pushdown to avoid O(N^2) full-bucket scans, got {total_scanned}"
    );
}

#[tokio::test]
async fn ecstore_versioned_heal_network_routing_and_versions_json_error_propagation() {
    use rustfs_dst_runtime::disk::DiskIo;

    let cluster = SimCluster::new(TopologyKind::FourByFour.spec(), 202_648);
    cluster.enable_bucket_versioning("vbkt");
    let v1 = cluster
        .put_object(
            "n1",
            "vbkt",
            "obj",
            b"hist-v1-payload",
            PutConditions::default(),
        )
        .await
        .unwrap();
    let v2 = cluster
        .put_object(
            "n1",
            "vbkt",
            "obj",
            b"curr-v2-payload",
            PutConditions::default(),
        )
        .await
        .unwrap();

    // 1. Corrupt `versions.json` on n4:0 -> handle_heal_write & handle_commit must propagate
    //    parse error instead of silently overwriting prior version history!
    let corrupt_bytes = bytes::Bytes::from_static(b"{not-valid-json");
    cluster.nodes["n4"].disks[0]
        .write_file("vbkt/obj/versions.json", corrupt_bytes.clone())
        .await
        .unwrap();
    cluster.nodes["n4"].disks[0]
        .fsync_file("vbkt/obj/versions.json")
        .await
        .unwrap();
    // Wipe n4:0 current xl.meta so heal_object attempts handle_heal_write on n4:0;
    // handle_heal_write must error rather than clobbering the corrupt versions.json!
    cluster.nodes["n4"].disks[0]
        .remove_file("vbkt/obj/xl.meta")
        .await
        .unwrap();
    let _ = cluster.heal_object("n1", "vbkt", "obj").await.unwrap();
    assert_eq!(
        cluster.nodes["n4"].disks[0]
            .read_file("vbkt/obj/versions.json")
            .await
            .unwrap(),
        corrupt_bytes,
        "handle_heal_write must not swallow parse errors and overwrite versions.json"
    );

    // Similarly, commit on a quorum with corrupt versions.json must fail rather than overwrite!
    let cluster_corrupt = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 202_649);
    cluster_corrupt.enable_bucket_versioning("cbkt");
    cluster_corrupt
        .put_object("n1", "cbkt", "k", b"v1", PutConditions::default())
        .await
        .unwrap();
    for (nid, disk_idx, _) in cluster_corrupt.drive_slots() {
        cluster_corrupt.nodes[&nid].disks[disk_idx]
            .write_file(
                "cbkt/k/versions.json",
                bytes::Bytes::from_static(b"{corrupt"),
            )
            .await
            .unwrap();
    }
    let put_err = cluster_corrupt
        .put_object("n1", "cbkt", "k", b"v2", PutConditions::default())
        .await;
    assert!(
        put_err.is_err(),
        "handle_commit must propagate corrupt versions.json error instead of overwriting: {put_err:?}"
    );
    for (nid, disk_idx, _) in cluster_corrupt.drive_slots() {
        assert_eq!(
            cluster_corrupt.nodes[&nid].disks[disk_idx]
                .read_file("cbkt/k/versions.json")
                .await
                .unwrap(),
            bytes::Bytes::from_static(b"{corrupt")
        );
    }

    // 2. Repair n4:0 cleanly, then test `heal_object` skipping healthy drives AND healing
    //    missing historical `{v1}/part.1` shards!
    cluster.wipe_drive("n4", 0);
    let healed = cluster.heal_object("n1", "vbkt", "obj").await.unwrap();
    assert_eq!(healed, 1);

    // Now delete ONLY historical `{v1}/part.1` on n4:0 (while current v2 xl.meta/part.1 and
    // versions.json remain intact!), snapshot network trace, and call `heal_object`:
    // - n1, n2, n3 and n4:1..3 MUST be skipped (0 HealWrite RPCs!)
    // - ONLY n4:0 receives historical shard repair!
    cluster.nodes["n4"].disks[0]
        .remove_file(&format!("vbkt/obj/{}/part.1", v1.version_id))
        .await
        .unwrap();
    let trace_before = cluster.network.trace_snapshot().len();
    let hist_healed = cluster.heal_object("n1", "vbkt", "obj").await.unwrap();
    assert_eq!(
        hist_healed, 1,
        "only the drive missing historical v1/part.1 should be healed; healthy up-to-date drives skipped"
    );
    let trace = cluster.network.trace_snapshot();
    let heal_writes: Vec<&str> = trace[trace_before..]
        .iter()
        .filter(|ev| ev.method == "rustfs.disk.HealWrite")
        .map(|ev| ev.to.as_str())
        .collect();
    assert_eq!(
        heal_writes,
        vec!["n4"],
        "healthy up-to-date drives must be skipped on versioned heal, got HealWrites to {heal_writes:?}"
    );
    assert!(
        cluster.nodes["n4"].disks[0]
            .read_file(&format!("vbkt/obj/{}/part.1", v1.version_id))
            .await
            .is_ok(),
        "historical v1/part.1 shard must be healed onto n4:0"
    );
    // Calling heal_object again skips ALL 16 drives and sends zero HealWrite RPCs.
    let trace_before_noop = cluster.network.trace_snapshot().len();
    assert_eq!(cluster.heal_object("n1", "vbkt", "obj").await.unwrap(), 0);
    let noop_heal_writes = cluster.network.trace_snapshot()[trace_before_noop..]
        .iter()
        .filter(|ev| ev.method == "rustfs.disk.HealWrite")
        .count();
    assert_eq!(noop_heal_writes, 0);
    let got_v2 = cluster
        .get_object_version("n1", "vbkt", "obj", &v2.version_id)
        .await
        .unwrap();
    assert_eq!(got_v2.payload, b"curr-v2-payload");

    // 3. `get_object_version` MUST route through `self.network` so isolating n1 fails quorum!
    cluster.network.isolate_node("n1");
    let part_err = cluster
        .get_object_version("n1", "vbkt", "obj", &v1.version_id)
        .await;
    assert!(
        matches!(part_err, Err(StoreError::ReadQuorumNotMet { .. })),
        "isolated n1 must fail get_object_version via network quorum, got {part_err:?}"
    );
    cluster.network.heal_all();
    let got_v1 = cluster
        .get_object_version("n1", "vbkt", "obj", &v1.version_id)
        .await
        .unwrap();
    assert_eq!(got_v1.payload, b"hist-v1-payload");
}
