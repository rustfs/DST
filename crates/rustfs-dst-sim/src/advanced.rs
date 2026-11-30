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

//! Advanced storage, OS, and distributed-systems DST scenarios & tester
//! mutation self-tests:
//! - `concurrent-linearizability`: True discrete-event multi-client concurrent
//!   PUT/GET/DELETE/CAS history verified by Wing-Gong/Porcupine [`LinearizabilityChecker`].
//! - `fs-crash-matrix`: Exhaustive 9-point `CrashPoint` matrix, multi-drive crashes,
//!   ALICE reordered/partial writeback & sector tearing, `fsyncgate` EIO, `EROFS`,
//!   LSE, phantom lost writes, and `CorruptMeta` quorum-intersection survival.
//! - `gray-failure-fencing`: Fail-slow drives, monotonic clock drift, STW node
//!   pauses, zombie-writer stale-fence rejection, `RLock`/`WLock` + renewal, and
//!   non-transitive bridge partitions.
//! - `s3-versioning-consistency`: Full S3 multi-version `PUT`/`GET(versionId)`/
//!   delete-marker/delete-version resurrection under bitrot, crashes, and heal.
//! - [`run_oracle_mutation_self_tests`]: "Watch the Watchmen" negative self-tests
//!   proving the oracle, linearizability checker, probe catalog, ALICE disk model,
//!   and `ddmin` shrinker catch real injected bugs.

use crate::ecstore::{PutConditions, SimCluster, StoreError};
use crate::erasure::sha256_hex;
use crate::lock::LockMode;
use crate::oracle::{
    ConsistencyOracle, HistoryOp, LinearizabilityChecker, LinearizabilityVerdict, RegisterOp,
    RegisterOutcome,
};
use crate::topology::TopologySpec;
use bytes::Bytes;
use rustfs_dst_faults::crash::CrashPoint;
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_faults::scheduler::{FaultAction, SwizzleClogScheduler, shrink_fault_plan};
use rustfs_dst_runtime::clock::Clock;
use rustfs_dst_runtime::disk::{DiskError, DiskFaultConfig, DiskIo, SimDiskIo};
use rustfs_dst_runtime::network::LinkFaultProfile;
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn rand_payload(rng: &SimRng, min_len: usize, max_len: usize) -> Vec<u8> {
    let len = min_len + rng.gen_range_usize(max_len - min_len + 1);
    let mut buf = vec![0u8; len];
    rng.fill_bytes(&mut buf);
    buf
}

// ---------------------------------------------------------------------------
// Core #8: Concurrent Linearizability (Discrete-Event + Wing-Gong Checker)
// ---------------------------------------------------------------------------

pub async fn run_concurrent_linearizability_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    probes.register_catalog(
        &[
            "linearizability.concurrent_cas_contention_exercised",
            "linearizability.wing_gong_history_verified",
        ],
        &[],
    );

    // True discrete-event cluster (`auto_advance = false`) so concurrent RPCs
    // interleave strictly by virtual timestamp when driven by `drive_to_completion`!
    let cluster = Arc::new(SimCluster::new_discrete_event(topology, seed));
    cluster.network.set_default_profile(LinkFaultProfile {
        min_delay_ms: 1,
        max_delay_ms: 12,
        drop_prob: 0.03,
        post_apply_reply_drop_prob: 0.03,
        ..Default::default()
    });

    let bucket = "lin-bkt";
    let keys = ["hot-a".to_string(), "hot-b".to_string()];
    let nodes = topology.node_ids();
    let history = Arc::new(Mutex::new(LinearizabilityChecker::new()));
    let op_seq = Arc::new(AtomicUsize::new(1));
    let cas_conflicts = Arc::new(AtomicUsize::new(0));
    let root_rng = SimRng::from_seed(seed).fork("concurrent-lin");

    // Drive 4 concurrent clients + 1 concurrent fault nemesis on the discrete-event clock!
    let c_drive = Arc::clone(&cluster);
    let h_drive = Arc::clone(&history);
    let seq_drive = Arc::clone(&op_seq);
    let cas_drive = Arc::clone(&cas_conflicts);
    let nodes_drive = nodes.clone();
    let keys_drive = keys.clone();
    let clock = cluster.clock.clone();

    clock
        .drive_to_completion(async move {
            let mut join_set = tokio::task::JoinSet::new();

            // 4 concurrent clients issuing overlapping PUT / GET / DELETE / If-Match / If-None-Match.
            for client_idx in 0..4usize {
                let cluster = Arc::clone(&c_drive);
                let history = Arc::clone(&h_drive);
                let op_seq = Arc::clone(&seq_drive);
                let cas_hits = Arc::clone(&cas_drive);
                let nodes = nodes_drive.clone();
                let keys = keys_drive.clone();
                let crng = root_rng.fork(&format!("client-{client_idx}"));
                let client_name = format!("c{client_idx}");

                join_set.spawn(async move {
                    let mut last_seen_sha: Option<String> = None;
                    for step in 0..10usize {
                        // Stagger start times deterministically so operation intervals truly overlap!
                        let jitter = 1 + crng.gen_range_usize(15) as u64;
                        cluster.clock.sleep(Duration::from_millis(jitter)).await;

                        let key = &keys[crng.gen_range_usize(keys.len())];
                        let via = &nodes[crng.gen_range_usize(nodes.len())];
                        let id = op_seq.fetch_add(1, Ordering::SeqCst);
                        let invoke_ns = cluster.clock.global_instant().0;

                        let roll = crng.gen_range_usize(100);
                        let (op, outcome) = if roll < 30 {
                            let payload = rand_payload(&crng, 64, 256);
                            let sha = sha256_hex(&payload);
                            let res = cluster
                                .put_object(via, bucket, key, &payload, PutConditions::default())
                                .await;
                            let out = match res {
                                Ok(_) => {
                                    last_seen_sha = Some(sha.clone());
                                    RegisterOutcome::WriteOk
                                }
                                Err(StoreError::Indeterminate { .. }) => {
                                    RegisterOutcome::Indeterminate
                                }
                                Err(_) => RegisterOutcome::Failed,
                            };
                            (
                                RegisterOp::Put {
                                    payload_sha256: sha,
                                },
                                out,
                            )
                        } else if roll < 45 {
                            let payload = rand_payload(&crng, 64, 192);
                            let sha = sha256_hex(&payload);
                            let res = cluster
                                .put_object(
                                    via,
                                    bucket,
                                    key,
                                    &payload,
                                    PutConditions {
                                        if_none_match_any: true,
                                        if_match_sha256: None,
                                        ..Default::default()
                                    },
                                )
                                .await;
                            let out = match res {
                                Ok(_) => {
                                    last_seen_sha = Some(sha.clone());
                                    RegisterOutcome::WriteOk
                                }
                                Err(StoreError::PreconditionFailed) => {
                                    cas_hits.fetch_add(1, Ordering::SeqCst);
                                    RegisterOutcome::PreconditionFailed
                                }
                                Err(StoreError::Indeterminate { .. }) => {
                                    RegisterOutcome::Indeterminate
                                }
                                Err(_) => RegisterOutcome::Failed,
                            };
                            (
                                RegisterOp::PutIfNoneMatch {
                                    payload_sha256: sha,
                                },
                                out,
                            )
                        } else if roll < 60 && last_seen_sha.is_some() {
                            let expected = last_seen_sha.clone().unwrap();
                            let payload = rand_payload(&crng, 64, 192);
                            let sha = sha256_hex(&payload);
                            let res = cluster
                                .put_object(
                                    via,
                                    bucket,
                                    key,
                                    &payload,
                                    PutConditions {
                                        if_none_match_any: false,
                                        if_match_sha256: Some(expected.clone()),
                                        ..Default::default()
                                    },
                                )
                                .await;
                            let out = match res {
                                Ok(_) => {
                                    last_seen_sha = Some(sha.clone());
                                    RegisterOutcome::WriteOk
                                }
                                Err(StoreError::PreconditionFailed) => {
                                    cas_hits.fetch_add(1, Ordering::SeqCst);
                                    RegisterOutcome::PreconditionFailed
                                }
                                Err(StoreError::Indeterminate { .. }) => {
                                    RegisterOutcome::Indeterminate
                                }
                                Err(_) => RegisterOutcome::Failed,
                            };
                            (
                                RegisterOp::PutIfMatch {
                                    expected_sha256: expected,
                                    payload_sha256: sha,
                                },
                                out,
                            )
                        } else if roll < 75 && step > 0 {
                            let res = cluster.delete_object(via, bucket, key).await;
                            let out = match res {
                                Ok(_) => RegisterOutcome::WriteOk,
                                Err(StoreError::Indeterminate { .. }) => {
                                    RegisterOutcome::Indeterminate
                                }
                                Err(_) => RegisterOutcome::Failed,
                            };
                            (RegisterOp::Delete, out)
                        } else {
                            let res = cluster.get_object(via, bucket, key).await;
                            let out = match res {
                                Ok(got) => {
                                    last_seen_sha = Some(got.payload_sha256.clone());
                                    RegisterOutcome::ReadFound {
                                        payload_sha256: got.payload_sha256,
                                    }
                                }
                                Err(StoreError::NotFound(_)) => RegisterOutcome::ReadNotFound,
                                Err(_) => RegisterOutcome::Failed,
                            };
                            (RegisterOp::Get, out)
                        };

                        let finish_ns = cluster.clock.global_instant().0;
                        history.lock().unwrap().record(HistoryOp {
                            id,
                            key: format!("{bucket}/{key}"),
                            client: client_name.clone(),
                            invoke_ns,
                            finish_ns,
                            op,
                            outcome,
                        });
                    }
                });
            }

            // Concurrent fault nemesis: isolates a node briefly mid-workload (or pauses the
            // single node on 1x1/1x4 topologies), then heals!
            let nem_cluster = Arc::clone(&c_drive);
            let nem_nodes = nodes_drive.clone();
            let nem_rng = root_rng.fork("nemesis");
            join_set.spawn(async move {
                nem_cluster.clock.sleep(Duration::from_millis(40)).await;
                let victim = &nem_nodes[nem_rng.gen_range_usize(nem_nodes.len())];
                if nem_nodes.len() > 1 {
                    nem_cluster.network.isolate_node(victim);
                    nem_cluster.clock.sleep(Duration::from_millis(60)).await;
                } else {
                    nem_cluster.pause_node(victim);
                    nem_cluster.clock.sleep(Duration::from_millis(20)).await;
                    nem_cluster.resume_node(victim);
                }
                nem_cluster.heal_infrastructure();
                nem_cluster.network.set_default_profile(LinkFaultProfile {
                    min_delay_ms: 1,
                    max_delay_ms: 8,
                    drop_prob: 0.02,
                    post_apply_reply_drop_prob: 0.02,
                    ..Default::default()
                });
            });

            join_set.join_all().await;
        })
        .await;

    // Explicit concurrent CAS burst on a dedicated key so CAS contention probe is guaranteed!
    // Clear packet drops so both writers execute cleanly while preserving overlapping latency
    // and deterministic lock-contention retry backoff (proving both zero split-brain & liveness).
    let c_cas = Arc::clone(&cluster);
    let n0 = nodes[0].clone();
    let n1 = nodes[1 % nodes.len()].clone();
    let cas_key = "cas-burst";
    cluster.heal_infrastructure();
    cluster.network.set_default_profile(LinkFaultProfile {
        min_delay_ms: 1,
        max_delay_ms: 4,
        ..Default::default()
    });
    let (r_a, r_b) = cluster
        .clock
        .drive_to_completion(async move {
            let ca = Arc::clone(&c_cas);
            let cb = Arc::clone(&c_cas);
            let put_with_lock_retry = |c: Arc<SimCluster>,
                                       node: String,
                                       payload: &'static [u8],
                                       backoff_ms: u64| async move {
                for _ in 0..5 {
                    let res = c
                        .put_object(
                            &node,
                            bucket,
                            cas_key,
                            payload,
                            PutConditions {
                                if_none_match_any: true,
                                if_match_sha256: None,
                                ..Default::default()
                            },
                        )
                        .await;
                    if !matches!(res, Err(StoreError::LockUnavailable(_))) {
                        return res;
                    }
                    c.clock.sleep(Duration::from_millis(backoff_ms)).await;
                }
                Err(StoreError::LockUnavailable("retries exhausted".into()))
            };
            tokio::join!(
                put_with_lock_retry(ca, n0, b"cas-winner-a", 3),
                put_with_lock_retry(cb, n1, b"cas-winner-b", 7),
            )
        })
        .await;
    let cas_winners = usize::from(r_a.is_ok()) + usize::from(r_b.is_ok());
    probes.always(
        "invariant.concurrent_if_none_match_single_winner",
        cas_winners == 1,
        json!({"winners": cas_winners, "a": format!("{r_a:?}"), "b": format!("{r_b:?}")}),
    );
    if cas_winners != 1 {
        oracle.record_violation(
            "concurrent_cas_split_brain",
            format!("{bucket}/{cas_key}"),
            format!("expected 1 If-None-Match winner, got {cas_winners}"),
        );
    }
    let burst_conflicts = usize::from(matches!(r_a, Err(StoreError::PreconditionFailed)))
        + usize::from(matches!(r_b, Err(StoreError::PreconditionFailed)));
    let conflicts = cas_conflicts.load(Ordering::SeqCst) + burst_conflicts;
    if conflicts > 0 {
        probes.reachable(
            "linearizability.concurrent_cas_contention_exercised",
            json!({"conflicts": conflicts}),
        );
    }

    // Run exact Wing-Gong / Porcupine concurrent linearizability verification!
    let checker = history.lock().unwrap().clone();
    let total_ops = checker.len() as u64 + 2;
    match checker.check_all() {
        LinearizabilityVerdict::Linearizable { witnesses } => {
            probes.always(
                "invariant.concurrent_history_linearizable",
                true,
                json!({"ops": checker.len(), "keys_verified": witnesses.len()}),
            );
            probes.reachable(
                "linearizability.wing_gong_history_verified",
                json!({"ops": checker.len()}),
            );
            trace.push(format!(
                "concurrent_lin:ops={}:keys={}:time_ms={}:disk={}",
                checker.len(),
                witnesses.len(),
                cluster.clock.global_instant().as_millis(),
                &sha256_hex(&cluster.nodes[&nodes[0]].disks[0].durable_state_hash())[..16]
            ));
        }
        LinearizabilityVerdict::Violation { key, detail } => {
            probes.always(
                "invariant.concurrent_history_linearizable",
                false,
                json!({"key": key, "detail": detail}),
            );
            oracle.record_violation("concurrent_linearizability", key, detail);
        }
    }

    // Heal & verify full cluster convergence after concurrent chaos.
    cluster.heal_infrastructure();
    cluster
        .network
        .set_default_profile(LinkFaultProfile::default());
    let c_heal = Arc::clone(&cluster);
    let heal_keys = vec![
        "hot-a".to_string(),
        "hot-b".to_string(),
        cas_key.to_string(),
    ];
    let heal_nodes = nodes.clone();
    let conv_errors = cluster
        .clock
        .drive_to_completion(async move {
            for k in &heal_keys {
                let _ = c_heal.heal_object(&heal_nodes[0], bucket, k).await;
            }
            c_heal.sweep_tmp_orphans(&heal_nodes[0]).await;
            c_heal.verify_cluster_convergence(bucket, &heal_keys).await
        })
        .await;
    for err in conv_errors {
        oracle.record_violation("concurrent_lin_convergence", bucket, err);
    }

    total_ops
}

// ---------------------------------------------------------------------------
// Core #9: ALICE Filesystem Crash Matrix, fsyncgate, EROFS, LSE & Lost Writes
// ---------------------------------------------------------------------------

pub async fn run_fs_crash_matrix_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    probes.register_catalog(
        &[
            "fs_crash.multipart_after_commit_crash_survived",
            "fs_crash.delete_crash_windows_survived",
            "fs_crash.heal_crash_window_survived",
            "fs_crash.alice_reordered_writeback_survived",
            "fs_crash.fsyncgate_erofs_lse_lost_write_survived",
        ],
        &[],
    );

    let mut cluster = SimCluster::new(topology, seed);
    let rng = SimRng::from_seed(seed).fork("fs-crash-matrix");
    let nodes = topology.node_ids();
    let slots = cluster.drive_slots();
    let bucket = "fs-matrix";
    let mut ops = 0u64;
    let mut keys = Vec::new();

    // 1. Exhaustive multi-drive commit crash windows (2 drives crash simultaneously!).
    for (idx, cp) in [
        CrashPoint::MetaWriteAfterTmpBeforeRename,
        CrashPoint::RenameAfterDataRename,
        CrashPoint::RenameAfterBackupBeforeMetaCommit,
        CrashPoint::RenameAfterMetaCommit,
    ]
    .iter()
    .enumerate()
    {
        let key = format!("multi-crash-{idx}");
        let full = format!("{bucket}/{key}");
        keys.push(key.clone());

        let v1 = rand_payload(&rng, 512, 1024);
        let h1 = oracle.record_submitted_payload(&full, &v1);
        let p1 = cluster
            .put_object(&nodes[0], bucket, &key, &v1, PutConditions::default())
            .await
            .expect("v1");
        oracle.record_acked_put(&full, p1.generation, p1.version_id, h1);

        // Arm simultaneous drive crashes bounded by topology fault tolerance
        // (2 drives on 4x4/3x2/4x2/1x4; 1 drive on 1x1).
        let crash_drives = topology.parity_shards.clamp(1, 2);
        cluster.crashes.arm_count(*cp, &full, crash_drives);
        let v2 = rand_payload(&rng, 512, 1024);
        let h2 = oracle.record_submitted_payload(&full, &v2);
        match cluster
            .put_object(&nodes[0], bucket, &key, &v2, PutConditions::default())
            .await
        {
            Ok(p2) => oracle.record_acked_put(&full, p2.generation, p2.version_id, h2),
            Err(StoreError::Indeterminate {
                generation,
                version_id,
            }) => oracle.record_indeterminate_put(&full, generation, version_id, h2),
            Err(_) => {}
        }
        let got = cluster
            .get_object(&nodes[1 % nodes.len()], bucket, &key)
            .await
            .expect("intact old or new after simultaneous crash");
        oracle.check_get_result(&full, &got);
        let _ = cluster.heal_object(&nodes[0], bucket, &key).await;
        ops += 3;
    }

    // 2. Multipart post-commit crash (`MultipartAfterCommitBeforeCleanup` — previously uncovered!).
    {
        let key = "mp-post-commit-crash".to_string();
        let full = format!("{bucket}/{key}");
        keys.push(key.clone());

        let upload_id = cluster.create_multipart(bucket, &key);
        let part1 = rand_payload(&rng, 400, 800);
        let part2 = rand_payload(&rng, 400, 800);
        let mut combined = part1.clone();
        combined.extend_from_slice(&part2);
        let h_mp = oracle.record_submitted_payload(&full, &combined);

        cluster
            .upload_part(&nodes[0], &upload_id, 1, &part1)
            .await
            .expect("mp part1");
        cluster
            .upload_part(&nodes[1 % nodes.len()], &upload_id, 2, &part2)
            .await
            .expect("mp part2");
        cluster
            .crashes
            .arm(CrashPoint::MultipartAfterCommitBeforeCleanup, &full);
        match cluster.complete_multipart(&nodes[0], &upload_id).await {
            Ok(completed) => {
                oracle.record_acked_put(&full, completed.generation, completed.version_id, h_mp);
            }
            Err(_) if topology.total_drives == 1 => {
                // On 1x1 (W=1, m=0), crashing the sole drive rolls back sub-quorum; retrying
                // complete_multipart after reboot must commit bit-exact cleanly!
                let retried = cluster
                    .complete_multipart(&nodes[0], &upload_id)
                    .await
                    .expect("1x1 multipart retry after post-commit crash must succeed");
                oracle.record_acked_put(&full, retried.generation, retried.version_id, h_mp);
            }
            Err(e) => panic!("multipart tolerates 1 post-commit crash: {e}"),
        }
        let got = cluster
            .get_object(&nodes[1 % nodes.len()], bucket, &key)
            .await
            .expect("multipart object readable after post-commit crash");
        oracle.check_get_result(&full, &got);
        probes.reachable(
            "fs_crash.multipart_after_commit_crash_survived",
            json!({"key": full}),
        );
        let _ = cluster.heal_object(&nodes[0], bucket, &key).await;
        ops += 4;
    }

    // 3. Delete commit crash windows (`DeleteBeforeMetaRename`, `DeleteAfterMetaRenameBeforeFsync`).
    for (idx, cp) in [
        CrashPoint::DeleteBeforeMetaRename,
        CrashPoint::DeleteAfterMetaRenameBeforeFsync,
    ]
    .iter()
    .enumerate()
    {
        let key = format!("del-crash-{idx}");
        let full = format!("{bucket}/{key}");
        keys.push(key.clone());

        let v1 = rand_payload(&rng, 256, 512);
        let h1 = oracle.record_submitted_payload(&full, &v1);
        let p1 = cluster
            .put_object(&nodes[0], bucket, &key, &v1, PutConditions::default())
            .await
            .expect("seed delete key");
        oracle.record_acked_put(&full, p1.generation, p1.version_id, h1);

        cluster.crashes.arm(*cp, &full);
        match cluster.delete_object(&nodes[0], bucket, &key).await {
            Ok(d) => oracle.record_acked_delete(&full, d.generation, d.version_id),
            Err(StoreError::Indeterminate {
                generation,
                version_id,
            }) => oracle.record_indeterminate_delete(&full, generation, version_id),
            Err(_) => {}
        }
        match cluster
            .get_object(&nodes[1 % nodes.len()], bucket, &key)
            .await
        {
            Ok(got) => oracle.check_get_result(&full, &got),
            Err(StoreError::NotFound(_)) => oracle.check_read_not_found(&full),
            Err(e) => oracle.record_violation("delete_crash_read", &full, e.to_string()),
        }
        let _ = cluster.heal_object(&nodes[0], bucket, &key).await;
        ops += 3;
    }
    probes.reachable("fs_crash.delete_crash_windows_survived", json!({}));

    // 4. Heal crash window (`HealAfterShardWriteBeforeMetaRename`) + retry heals cleanly.
    {
        let key = "heal-crash-obj".to_string();
        let full = format!("{bucket}/{key}");
        keys.push(key.clone());
        let body = rand_payload(&rng, 512, 1024);
        let h = oracle.record_submitted_payload(&full, &body);
        let p = cluster
            .put_object(&nodes[0], bucket, &key, &body, PutConditions::default())
            .await
            .expect("put heal obj");
        oracle.record_acked_put(&full, p.generation, p.version_id.clone(), h);
        let (vn, vd, _) = &slots[0];
        assert!(cluster.inject_object_bitrot(vn, *vd, bucket, &key, &p.version_id));
        assert!(cluster.inject_xl_meta_bitrot(vn, *vd, bucket, &key));
        if topology.parity_shards == 0 {
            // 1x1 (zero parity): corrupting the sole drive MUST fail closed on read/heal
            // rather than returning corrupted bytes; overwrite restores cleanly.
            let fail_closed = matches!(
                cluster.get_object(&nodes[0], bucket, &key).await,
                Err(StoreError::ReadQuorumNotMet { .. })
            );
            probes.always(
                "fs_crash.heal_retry_succeeds",
                fail_closed,
                json!({"mode": "single_drive_fail_closed"}),
            );
            let h_re = oracle.record_submitted_payload(&full, &body);
            let p_re = cluster
                .put_object(&nodes[0], bucket, &key, &body, PutConditions::default())
                .await
                .expect("1x1 overwrite after corrupt meta/data restores object");
            oracle.record_acked_put(&full, p_re.generation, p_re.version_id, h_re);
            let got = cluster
                .get_object(&nodes[0], bucket, &key)
                .await
                .expect("get after 1x1 overwrite");
            oracle.check_get_result(&full, &got);
        } else {
            cluster.crashes.arm_on_drive(
                CrashPoint::HealAfterShardWriteBeforeMetaRename,
                &full,
                *vd,
            );
            let _ = cluster.heal_object(&nodes[0], bucket, &key).await;
            let retried = cluster
                .heal_object(&nodes[0], bucket, &key)
                .await
                .expect("retry heal after crash");
            probes.always(
                "fs_crash.heal_retry_succeeds",
                retried == 1,
                json!({"retried": retried}),
            );
            let got = cluster
                .get_object(&nodes[1 % nodes.len()], bucket, &key)
                .await
                .expect("get");
            oracle.check_get_result(&full, &got);
        }
        probes.reachable("fs_crash.heal_crash_window_survived", json!({"key": full}));
        ops += 3;
    }

    // 5. ALICE-style reordered/partial writeback crash + fsyncgate + EROFS + LSE + phantom lost write!
    {
        let key = "alice-os-faults".to_string();
        let full = format!("{bucket}/{key}");
        keys.push(key.clone());

        let v1 = rand_payload(&rng, 1024, 2048);
        let h1 = oracle.record_submitted_payload(&full, &v1);
        let p1 = cluster
            .put_object(&nodes[0], bucket, &key, &v1, PutConditions::default())
            .await
            .expect("put v1");
        oracle.record_acked_put(&full, p1.generation, p1.version_id.clone(), h1);

        let reader = &nodes[1 % nodes.len()];
        let writer = &nodes[nodes.len() - 1];

        if slots.len() == 1 {
            // Single-drive (1x1 SNSD): exercise every OS fault sequentially against the sole
            // drive and assert fail-closed atomicity (zero partial/corrupt committed state).
            let (n0, d0, _) = &slots[0];

            // 5a. fsyncgate (`fsync_error_prob: 1.0`) + ALICE crash -> write fails, v1 intact!
            cluster.set_drive_faults(
                n0,
                *d0,
                DiskFaultConfig {
                    fsync_error_prob: 1.0,
                    partial_flush_prob: 0.7,
                    ..Default::default()
                },
            );
            let v_fail = rand_payload(&rng, 1024, 2048);
            assert!(
                cluster
                    .put_object(writer, bucket, &key, &v_fail, PutConditions::default())
                    .await
                    .is_err(),
                "1x1 write must fail closed on fsyncgate"
            );
            cluster.crash_node_alice(&nodes[0]);
            cluster.restart_node(&nodes[0]);
            cluster.heal_infrastructure();
            let got_v1 = cluster
                .get_object(reader, bucket, &key)
                .await
                .expect("v1 must survive fsyncgate + ALICE crash on 1x1");
            oracle.check_get_result(&full, &got_v1);

            // 5b. Read-only remount (`EROFS`) -> write fails closed, v1 still readable!
            cluster.set_drive_faults(
                n0,
                *d0,
                DiskFaultConfig {
                    read_only: true,
                    ..Default::default()
                },
            );
            assert!(
                cluster
                    .put_object(writer, bucket, &key, &v_fail, PutConditions::default())
                    .await
                    .is_err(),
                "1x1 write must fail closed on EROFS"
            );
            cluster.heal_infrastructure();

            // 5c. Latent Sector Error (LSE) -> read fails closed, clean v2 overwrite restores!
            let part_v1_path = format!("{bucket}/{key}/{}/part.1", p1.version_id);
            assert!(cluster.nodes[n0].disks[*d0].inject_latent_sector_error(&part_v1_path));
            assert!(
                matches!(
                    cluster.get_object(reader, bucket, &key).await,
                    Err(StoreError::ReadQuorumNotMet { .. })
                ),
                "1x1 LSE must fail closed instead of returning silent corruption"
            );
            let v2 = rand_payload(&rng, 1024, 2048);
            let h2 = oracle.record_submitted_payload(&full, &v2);
            let p2 = cluster
                .put_object(writer, bucket, &key, &v2, PutConditions::default())
                .await
                .expect("1x1 overwrite v2 restores after LSE");
            oracle.record_acked_put(&full, p2.generation, p2.version_id, h2);

            // 5d. Phantom lost write on v3 -> power-loss reboot leaves prior durable v2 intact!
            cluster.set_drive_faults(
                n0,
                *d0,
                DiskFaultConfig {
                    lost_write_prob: 1.0,
                    ..Default::default()
                },
            );
            let v3 = rand_payload(&rng, 1024, 2048);
            let h3 = oracle.record_submitted_payload(&full, &v3);
            let _ = cluster
                .put_object(writer, bucket, &key, &v3, PutConditions::default())
                .await;
            cluster.crash_node(n0);
            cluster.restart_node(n0);
            cluster.heal_infrastructure();
            // After reboot on zero-parity 1x1 under lying firmware (`lost_write_prob = 1.0`),
            // read MUST either return bit-exact prior v2 OR fail closed (`ReadQuorumNotMet`) —
            // NEVER silently return corrupt/torn bytes! Clean overwrite of v3 restores convergence.
            match cluster.get_object(reader, bucket, &key).await {
                Ok(got_post_lost) => oracle.check_get_result(&full, &got_post_lost),
                Err(StoreError::ReadQuorumNotMet { .. }) => {}
                Err(e) => oracle.record_violation("snsd_phantom_lost_write", &full, e.to_string()),
            }
            let p3 = cluster
                .put_object(writer, bucket, &key, &v3, PutConditions::default())
                .await
                .expect("1x1 clean commit of v3 after recovery");
            oracle.record_acked_put(&full, p3.generation, p3.version_id, h3);
        } else {
            // Multi-drive erasure topologies (`1x4`, `3x2`, `4x2`, `4x4`):
            // Write fault budget = `total_drives - write_quorum` (1 on 1x4, 2 on 3x2, 3 on 4x2, 4 on 4x4).
            let write_fault_budget = topology.total_drives.saturating_sub(topology.write_quorum);
            let (n0, d0, _) = &slots[0];
            let (n1, d1, _) = &slots[1];
            let (n2, d2, _) = &slots[2];

            cluster.set_drive_faults(
                n0,
                *d0,
                DiskFaultConfig {
                    fsync_error_prob: 1.0,
                    partial_flush_prob: 0.7,
                    ..Default::default()
                },
            );
            if write_fault_budget >= 2 {
                cluster.set_drive_faults(
                    n1,
                    *d1,
                    DiskFaultConfig {
                        read_only: true,
                        ..Default::default()
                    },
                );
            }

            let v2 = rand_payload(&rng, 1024, 2048);
            let h2 = oracle.record_submitted_payload(&full, &v2);
            let p2 = cluster
                .put_object(writer, bucket, &key, &v2, PutConditions::default())
                .await
                .expect("write quorum must tolerate fsyncgate (+ EROFS when budget >= 2)");
            oracle.record_acked_put(&full, p2.generation, p2.version_id.clone(), h2);

            // ALICE power-loss crash on node 0 (reordered partial page-cache writeback!), then reboot!
            cluster.crash_node_alice(&nodes[0]);
            cluster.restart_node(&nodes[0]);
            cluster.heal_infrastructure();

            // When write_fault_budget == 1 (e.g. 1x4 with W=3, N=4), exercise EROFS separately
            // so EROFS is still strictly verified within 1-drive write fault budget!
            let active_v = if write_fault_budget < 2 {
                cluster.set_drive_faults(
                    n1,
                    *d1,
                    DiskFaultConfig {
                        read_only: true,
                        ..Default::default()
                    },
                );
                let v2b = rand_payload(&rng, 1024, 2048);
                let h2b = oracle.record_submitted_payload(&full, &v2b);
                let p2b = cluster
                    .put_object(writer, bucket, &key, &v2b, PutConditions::default())
                    .await
                    .expect("write quorum must tolerate 1 EROFS drive");
                oracle.record_acked_put(&full, p2b.generation, p2b.version_id.clone(), h2b);
                cluster.heal_infrastructure();
                p2b.version_id
            } else {
                p2.version_id.clone()
            };

            // Inject Latent Sector Error (LSE) on Drive 2's shard + verify RS read survives!
            let part_path = format!("{bucket}/{key}/{active_v}/part.1");
            assert!(cluster.nodes[n2].disks[*d2].inject_latent_sector_error(&part_path));
            let got_lse = cluster
                .get_object(reader, bucket, &key)
                .await
                .expect("read must survive ALICE crash + LSE on 1 shard");
            oracle.check_get_result(&full, &got_lse);

            // Phantom / lost write on Drive 0 during v3, followed by power-loss reboot & heal!
            cluster.set_drive_faults(
                n0,
                *d0,
                DiskFaultConfig {
                    lost_write_prob: 1.0,
                    ..Default::default()
                },
            );
            let v3 = rand_payload(&rng, 1024, 2048);
            let h3 = oracle.record_submitted_payload(&full, &v3);
            let p3 = cluster
                .put_object(reader, bucket, &key, &v3, PutConditions::default())
                .await
                .expect("v3 succeeds despite 1 lost-write drive");
            oracle.record_acked_put(&full, p3.generation, p3.version_id, h3);
            cluster.crash_node(n0);
            cluster.restart_node(n0);
            cluster.heal_infrastructure();

            let got_v3 = cluster
                .get_object(&nodes[0], bucket, &key)
                .await
                .expect("v3 survives phantom lost write on 1 drive");
            oracle.check_get_result(&full, &got_v3);
            let _ = cluster.heal_object(&nodes[0], bucket, &key).await;
        }

        probes.reachable("fs_crash.alice_reordered_writeback_survived", json!({}));
        probes.reachable(
            "fs_crash.fsyncgate_erofs_lse_lost_write_survived",
            json!({}),
        );
        ops += 6;
    }

    cluster.heal_infrastructure();
    cluster.sweep_tmp_orphans(&nodes[0]).await;
    for err in cluster.verify_cluster_convergence(bucket, &keys).await {
        oracle.record_violation("fs_crash_matrix_convergence", bucket, err);
    }

    trace.push(format!(
        "fs_crash_matrix:keys={}:crashes={}:disk={}",
        keys.len(),
        cluster.nodes[&nodes[0]].disks[0].crash_count(),
        &sha256_hex(&cluster.nodes[&nodes[0]].disks[0].durable_state_hash())[..16]
    ));
    ops
}

// ---------------------------------------------------------------------------
// Core #10: Gray Failures (Fail-Slow Drives), Clock Drift, STW Pause, Zombie
//           Writer Fencing, RLock/WLock Renewal & Non-Transitive Bridge Partition
// ---------------------------------------------------------------------------

pub async fn run_gray_failure_fencing_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    probes.register_catalog(
        &[
            "gray_failure.fail_slow_drive_tolerated",
            "gray_failure.zombie_writer_fenced_after_pause_and_drift",
            "gray_failure.rlock_wlock_renewal_verified",
            "gray_failure.bridge_partition_quorum_safe",
        ],
        &[],
    );

    let cluster = SimCluster::new(topology, seed);
    let rng = SimRng::from_seed(seed).fork("gray-failure-fencing");
    let nodes = topology.node_ids();
    let slots = cluster.drive_slots();
    let bucket = "gray-bkt";
    let mut ops = 0u64;

    // 1. Fail-Slow drive (FAST '18 gray failure): inject 200..600ms I/O stall on 1 drive.
    let slow_delay_ms = 200 + rng.gen_range_usize(400) as u64;
    let (sn, sd, _) = &slots[rng.gen_range_usize(slots.len())];
    cluster.nodes[sn].disks[*sd].set_io_delay_ms(slow_delay_ms, slow_delay_ms);

    let key = "fenced-ledger";
    let full = format!("{bucket}/{key}");
    let v1 = rand_payload(&rng, 512, 1024);
    let h1 = oracle.record_submitted_payload(&full, &v1);
    let p1 = cluster
        .put_object(&nodes[0], bucket, key, &v1, PutConditions::default())
        .await
        .expect("PUT must succeed despite 1 fail-slow drive");
    oracle.record_acked_put(&full, p1.generation, p1.version_id.clone(), h1);
    let got1 = cluster
        .get_object(&nodes[1 % nodes.len()], bucket, key)
        .await
        .expect("GET under fail-slow drive");
    oracle.check_get_result(&full, &got1);
    probes.reachable(
        "gray_failure.fail_slow_drive_tolerated",
        json!({"slow_drive": format!("{sn}:data{}", sd + 1), "delay_ms": slow_delay_ms}),
    );
    cluster.heal_infrastructure();
    ops += 2;

    // 2. Monotonic clock drift (-20% slow holder vs +20% fast peers) + STW Pause -> Zombie Write!
    let peer_node = &nodes[1 % nodes.len()];
    let c0 = cluster.lock_client(&nodes[0]);
    let c1 = cluster.lock_client(peer_node);
    if nodes.len() > 1 {
        cluster.clock.set_node_drift_ppm(&nodes[0], -200_000);
        for peer in &nodes[1..] {
            cluster.clock.set_node_drift_ppm(peer, 200_000);
        }
    }
    let stale_lease = c0
        .acquire(&full, "zombie-holder", 5_000, false)
        .await
        .expect("n1 acquires initial lease");
    oracle.check_lock_acquired(&full, "zombie-holder", stale_lease.fence_token);

    // Pause n1 (SIGSTOP / STW GC) while global time advances past lease expiry.
    // On multi-node: n1's slow clock thinks only 3.6s elapsed (< 5s), while fast peers saw 5.4s (> 5s -> expired!).
    // On single-node (1x1/1x4): pause n1 across a 5.5s expiry window, then resume so fresh writer takes over.
    cluster.pause_node(&nodes[0]);
    if nodes.len() > 1 {
        cluster.clock.advance(Duration::from_millis(4_500));
    } else {
        cluster.clock.advance(Duration::from_millis(5_500));
        cluster.resume_node(&nodes[0]);
    }

    // Healthy writer legitimately acquires quorum lock with strictly higher fence token and commits v2!
    oracle.record_lock_released(&full, "zombie-holder");
    let fresh_lease = c1
        .acquire(&full, "healthy-writer", 5_000, false)
        .await
        .expect("peers expired stale lease and granted fresh lock");
    oracle.check_lock_acquired(&full, "healthy-writer", fresh_lease.fence_token);
    c1.release(&fresh_lease).await;
    oracle.record_lock_released(&full, "healthy-writer");

    let v2 = rand_payload(&rng, 512, 1024);
    let h2 = oracle.record_submitted_payload(&full, &v2);
    let p2 = cluster
        .put_object(peer_node, bucket, key, &v2, PutConditions::default())
        .await
        .expect("v2 commits on surviving majority while stale holder is fenced");
    oracle.record_acked_put(&full, p2.generation, p2.version_id.clone(), h2);

    // n1 wakes up from STW pause still believing it holds `stale_lease` and fires a ZOMBIE WRITE!
    cluster.resume_node(&nodes[0]);
    cluster.clock.clear_faults();
    let zombie_res = cluster
        .attempt_zombie_write_with_stale_fence(
            &nodes[0],
            bucket,
            key,
            b"CORRUPT-ZOMBIE-PAYLOAD",
            p2.generation + 1,
            stale_lease.fence_token,
        )
        .await;
    let zombie_blocked = matches!(zombie_res, Err(StoreError::StaleFence(_)));
    probes.always(
        "invariant.zombie_writer_rejected_by_storage_fence",
        zombie_blocked,
        json!({"stale_fence": stale_lease.fence_token, "outcome": format!("{zombie_res:?}")}),
    );
    if !zombie_blocked {
        oracle.record_violation(
            "zombie_fence_breach",
            &full,
            format!("zombie write with stale fence was not rejected: {zombie_res:?}"),
        );
    }
    let after_zombie = cluster
        .get_object(&nodes[2 % nodes.len()], bucket, key)
        .await
        .expect("v2 intact after zombie rejection");
    oracle.check_get_result(&full, &after_zombie);
    probes.reachable(
        "gray_failure.zombie_writer_fenced_after_pause_and_drift",
        json!({"stale_fence": stale_lease.fence_token, "fresh_fence": fresh_lease.fence_token}),
    );
    ops += 4;

    // 3. Shared RLock vs Exclusive WLock + Lease Renewal.
    let res_rw = "gray-bkt/rw-resource";
    let r1 = c0
        .acquire_with_mode(res_rw, "reader-1", 4_000, false, LockMode::Shared)
        .await
        .expect("reader-1 shared");
    let r2 = c1
        .acquire_with_mode(res_rw, "reader-2", 4_000, false, LockMode::Shared)
        .await
        .expect("reader-2 shared coexists");
    let writer_blocked = c0
        .acquire(res_rw, "writer-blocked", 4_000, false)
        .await
        .is_err();
    cluster.clock.advance(Duration::from_secs(3));
    let renewed_ok = c0.renew(&r1, 4_000, false).await.is_ok();
    c1.release(&r2).await;
    cluster.clock.advance(Duration::from_secs(2));
    let still_blocked_after_renew = c1
        .acquire(res_rw, "writer-blocked", 4_000, false)
        .await
        .is_err();
    c0.release(&r1).await;
    let writer_acquired = c1.acquire(res_rw, "writer-ok", 4_000, false).await;
    let rw_ok =
        writer_blocked && renewed_ok && still_blocked_after_renew && writer_acquired.is_ok();
    probes.always("invariant.rlock_wlock_renewal_safety", rw_ok, json!({}));
    if let Ok(wl) = writer_acquired {
        c1.release(&wl).await;
    }
    probes.reachable("gray_failure.rlock_wlock_renewal_verified", json!({}));
    ops += 4;

    // 4. Non-Transitive Bridge Partition (`left <-> bridge <-> right`, `left <-X-> right`):
    //    `bridge` can reach all nodes (commits v3 cleanly), while isolated `left` cannot reach
    //    `right` and must never violate quorum or observe stale state!
    if nodes.len() >= 3 {
        let left = vec![nodes[0].clone()];
        let bridge = vec![nodes[1].clone()];
        let right = nodes[2..].to_vec();
        cluster.network.partition_bridge(&left, &bridge, &right);

        let v3 = rand_payload(&rng, 512, 1024);
        let h3 = oracle.record_submitted_payload(&full, &v3);
        let p3 = cluster
            .put_object(&bridge[0], bucket, key, &v3, PutConditions::default())
            .await
            .expect("bridge node sees all nodes and commits v3");
        oracle.record_acked_put(&full, p3.generation, p3.version_id, h3);

        // `left` node cannot talk to `right` -> either fails closed (ReadQuorumNotMet) or returns exact v3!
        match cluster.get_object(&left[0], bucket, key).await {
            Ok(got) => oracle.check_get_result(&full, &got),
            Err(StoreError::ReadQuorumNotMet { .. }) => {}
            Err(e) => oracle.record_violation("bridge_partition_read", &full, e.to_string()),
        }
        probes.reachable(
            "gray_failure.bridge_partition_quorum_safe",
            json!({"left": left, "bridge": bridge, "right": right}),
        );
    } else {
        // Single-node topology (1x1 / 1x4): verify local commit & read consistency cleanly.
        let v3 = rand_payload(&rng, 512, 1024);
        let h3 = oracle.record_submitted_payload(&full, &v3);
        let p3 = cluster
            .put_object(&nodes[0], bucket, key, &v3, PutConditions::default())
            .await
            .expect("single-node v3 commit");
        oracle.record_acked_put(&full, p3.generation, p3.version_id, h3);
        let got = cluster
            .get_object(&nodes[0], bucket, key)
            .await
            .expect("single-node v3 read");
        oracle.check_get_result(&full, &got);
        probes.reachable(
            "gray_failure.bridge_partition_quorum_safe",
            json!({"mode": "single_node_local"}),
        );
    }

    cluster.heal_infrastructure();
    let _ = cluster.heal_object(&nodes[0], bucket, key).await;
    cluster.sweep_tmp_orphans(&nodes[0]).await;
    for err in cluster
        .verify_cluster_convergence(bucket, &[key.to_string()])
        .await
    {
        oracle.record_violation("gray_failure_convergence", bucket, err);
    }

    trace.push(format!(
        "gray_failure:slow={slow_delay_ms}ms:zombie_blocked={zombie_blocked}:rw={rw_ok}:disk={}",
        &sha256_hex(&cluster.nodes[&nodes[0]].disks[0].durable_state_hash())[..16]
    ));
    ops + 2
}

// ---------------------------------------------------------------------------
// Enterprise #20: S3 Versioning Consistency (Multi-Version + DeleteMarker + Bitrot)
// ---------------------------------------------------------------------------

pub async fn run_s3_versioning_consistency_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    probes.register_catalog(
        &[
            "versioning.historical_version_bitrot_reconstructed",
            "versioning.delete_marker_removal_resurrected_prior",
        ],
        &[],
    );

    let cluster = SimCluster::new(topology, seed);
    let rng = SimRng::from_seed(seed).fork("s3-versioning");
    let nodes = topology.node_ids();
    let slots = cluster.drive_slots();
    let bucket = "versioned-bkt";
    let key = "ledger.parquet";
    let full = format!("{bucket}/{key}");
    let mut ops = 0u64;

    let b1 = rand_payload(&rng, 512, 1280);
    let b2 = rand_payload(&rng, 512, 1280);
    let b3 = rand_payload(&rng, 512, 1280);

    let v1 = cluster
        .put_object_versioned(&nodes[0], bucket, key, &b1, PutConditions::default())
        .await
        .expect("put v1");
    let v2 = cluster
        .put_object_versioned(
            &nodes[1 % nodes.len()],
            bucket,
            key,
            &b2,
            PutConditions::default(),
        )
        .await
        .expect("put v2");
    let v3 = cluster
        .put_object_versioned(
            &nodes[2 % nodes.len()],
            bucket,
            key,
            &b3,
            PutConditions::default(),
        )
        .await
        .expect("put v3");
    let dm = cluster
        .delete_object_versioned(&nodes[0], bucket, key)
        .await
        .expect("delete marker");
    ops += 4;

    // Current GET must return NotFound due to top delete marker.
    let peer = &nodes[1 % nodes.len()];
    let current_hidden = matches!(
        cluster.get_object(peer, bucket, key).await,
        Err(StoreError::NotFound(_))
    );
    probes.always(
        "invariant.versioned_delete_marker_hides_current",
        current_hidden,
        json!({}),
    );

    // Inject silent bitrot on `parity_shards` drives of HISTORICAL version v1!
    let hist_exact = if topology.parity_shards == 0 {
        // 1x1 (zero parity): corrupting v1 on the sole drive MUST fail closed on v1 reads
        // while leaving sibling versions v2 and v3 bit-exact!
        let (ref nid, didx, _) = slots[0];
        assert!(cluster.inject_object_bitrot(nid, didx, bucket, key, &v1.version_id));
        let v1_fail_closed = matches!(
            cluster
                .get_object_version(&nodes[0], bucket, key, &v1.version_id)
                .await,
            Err(StoreError::ReadQuorumNotMet { .. })
        );
        let got_v2 = cluster
            .get_object_version(peer, bucket, key, &v2.version_id)
            .await
            .expect("historical v2 readable");
        let got_v3 = cluster
            .get_object_version(&nodes[2 % nodes.len()], bucket, key, &v3.version_id)
            .await
            .expect("historical v3 readable");
        v1_fail_closed && got_v2.payload == b2 && got_v3.payload == b3
    } else {
        let mut pool: Vec<usize> = (0..slots.len()).collect();
        for _ in 0..topology.parity_shards {
            let pick = rng.gen_range_usize(pool.len());
            let idx = pool.swap_remove(pick);
            let (ref nid, didx, _) = slots[idx];
            assert!(cluster.inject_object_bitrot(nid, didx, bucket, key, &v1.version_id));
        }

        // Historical v1 MUST still reconstruct bit-exact via Reed-Solomon despite max-parity bitrot!
        let got_v1 = cluster
            .get_object_version(&nodes[0], bucket, key, &v1.version_id)
            .await
            .expect("historical v1 reconstructs bit-exact under parity bitrot");
        let got_v2 = cluster
            .get_object_version(peer, bucket, key, &v2.version_id)
            .await
            .expect("historical v2 readable");
        let got_v3 = cluster
            .get_object_version(&nodes[2 % nodes.len()], bucket, key, &v3.version_id)
            .await
            .expect("historical v3 readable");
        got_v1.payload == b1 && got_v2.payload == b2 && got_v3.payload == b3
    };
    probes.always(
        "invariant.versioned_historical_reads_bit_exact",
        hist_exact,
        json!({}),
    );
    if !hist_exact {
        oracle.record_violation(
            "versioning_historical_integrity",
            &full,
            "historical version payload mismatch",
        );
    }
    probes.reachable(
        "versioning.historical_version_bitrot_reconstructed",
        json!({"corrupted_shards": topology.parity_shards, "zero_parity_fail_closed": topology.parity_shards == 0}),
    );
    ops += 3;

    // Crash & reboot one node, then permanently delete the Delete Marker -> v3 MUST resurface as current!
    let victim = &nodes[rng.gen_range_usize(nodes.len())];
    cluster.crash_node(victim);
    cluster.restart_node(victim);

    cluster
        .delete_object_version(&nodes[0], bucket, key, &dm.version_id)
        .await
        .expect("delete delete-marker");
    let resurrected = cluster
        .get_object(peer, bucket, key)
        .await
        .expect("v3 resurrected as current after deleting delete marker");
    let resurr_ok = resurrected.version_id == v3.version_id && resurrected.payload == b3;
    probes.always(
        "invariant.deleting_delete_marker_restores_prior_version",
        resurr_ok,
        json!({"restored_version": resurrected.version_id}),
    );
    if !resurr_ok {
        oracle.record_violation(
            "versioning_resurrection",
            &full,
            "deleting delete marker did not restore v3",
        );
    }
    probes.reachable(
        "versioning.delete_marker_removal_resurrected_prior",
        json!({"restored": v3.version_id}),
    );

    // Permanently delete middle version v2 -> ListObjectVersions shows exact [v1, v3] with v3 latest!
    cluster
        .delete_object_version(&nodes[0], bucket, key, &v2.version_id)
        .await
        .expect("permanently delete v2");
    let v2_gone = matches!(
        cluster
            .get_object_version(&nodes[0], bucket, key, &v2.version_id)
            .await,
        Err(StoreError::NotFound(_))
    );
    let versions = cluster
        .list_object_versions(peer, bucket, key)
        .await
        .expect("list versions");
    let list_exact = versions.len() == 2
        && versions[0].version_id == v1.version_id
        && !versions[0].is_latest
        && versions[1].version_id == v3.version_id
        && versions[1].is_latest;
    probes.always(
        "invariant.versioned_list_and_permanent_delete_exact",
        v2_gone && list_exact,
        json!({"versions": versions.len(), "v2_gone": v2_gone}),
    );
    if !v2_gone || !list_exact {
        oracle.record_violation(
            "versioning_list",
            &full,
            "version list or permanent version deletion mismatch",
        );
    }

    let _ = cluster.heal_object(&nodes[0], bucket, key).await;
    cluster.sweep_tmp_orphans(&nodes[0]).await;
    for err in cluster
        .verify_cluster_convergence(bucket, &[key.to_string()])
        .await
    {
        oracle.record_violation("versioning_convergence", bucket, err);
    }

    trace.push(format!(
        "s3_versioning:v1={}:v3={}",
        &v1.payload_sha256[..10],
        &v3.payload_sha256[..10]
    ));
    ops + 4
}

// ---------------------------------------------------------------------------
// Mutation / Negative Self-Tests ("Testing the Tester")
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfTestResult {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

/// Run the full "Testing the Tester" mutation self-test suite proving that every
/// verification layer (ConsistencyOracle, Wing-Gong LinearizabilityChecker,
/// ProbeRegistry must-hit catalog, ALICE SimDiskIo crash model, and ddmin
/// fault-plan shrinker) catches real injected faults with zero false confidence.
pub fn run_oracle_mutation_self_tests() -> Vec<SelfTestResult> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("self-test runtime");

    let mut results = Vec::new();

    // 1. ConsistencyOracle catches stale read & bitrot corruption.
    {
        let mut oracle = ConsistencyOracle::new(ProbeRegistry::new());
        let h1 = oracle.record_submitted_payload("b/k", b"v1");
        oracle.record_acked_put("b/k", 1, "ver-1".into(), h1);
        let h2 = oracle.record_submitted_payload("b/k", b"v2");
        oracle.record_acked_put("b/k", 2, "ver-2".into(), h2);
        oracle.check_read_present("b/k", 1, b"v1"); // Stale read!
        oracle.check_read_present("b/k", 2, b"CORRUPT"); // Bitrot!
        let caught = !oracle.is_valid()
            && oracle
                .violations()
                .iter()
                .any(|v| v.invariant == "linearizable_read")
            && oracle
                .violations()
                .iter()
                .any(|v| v.invariant == "bit_exact_integrity");
        results.push(SelfTestResult {
            name: "oracle_catches_stale_read_and_bitrot".into(),
            passed: caught,
            detail: format!("detected {} violations", oracle.violations().len()),
        });
    }

    // 2. ConsistencyOracle catches split-brain lock AND monotonic fence regression across release.
    {
        let mut oracle = ConsistencyOracle::new(ProbeRegistry::new());
        oracle.check_lock_acquired("res", "owner-1", 42);
        oracle.record_lock_released("res", "owner-1");
        oracle.check_lock_acquired("res", "owner-2", 41); // Regressed fence!
        oracle.check_lock_acquired("res", "owner-3", 50); // Split-brain overlap!
        let caught = oracle
            .violations()
            .iter()
            .any(|v| v.invariant == "lock_monotonic_fencing")
            && oracle
                .violations()
                .iter()
                .any(|v| v.invariant == "lock_mutual_exclusion");
        results.push(SelfTestResult {
            name: "oracle_catches_lock_split_brain_and_fence_regression".into(),
            passed: caught,
            detail: format!("detected {} violations", oracle.violations().len()),
        });
    }

    // 3. LinearizabilityChecker catches split-brain CAS (2 winners on same If-Match).
    {
        let mut checker = LinearizabilityChecker::new();
        checker.record(HistoryOp {
            id: 1,
            key: "k".into(),
            client: "c1".into(),
            invoke_ns: 0,
            finish_ns: 5,
            op: RegisterOp::Put {
                payload_sha256: "v1".into(),
            },
            outcome: RegisterOutcome::WriteOk,
        });
        checker.record(HistoryOp {
            id: 2,
            key: "k".into(),
            client: "c1".into(),
            invoke_ns: 10,
            finish_ns: 20,
            op: RegisterOp::PutIfMatch {
                expected_sha256: "v1".into(),
                payload_sha256: "v2a".into(),
            },
            outcome: RegisterOutcome::WriteOk,
        });
        checker.record(HistoryOp {
            id: 3,
            key: "k".into(),
            client: "c2".into(),
            invoke_ns: 10,
            finish_ns: 20,
            op: RegisterOp::PutIfMatch {
                expected_sha256: "v1".into(),
                payload_sha256: "v2b".into(),
            },
            outcome: RegisterOutcome::WriteOk,
        });
        let caught = matches!(
            checker.check_all(),
            LinearizabilityVerdict::Violation { .. }
        );
        results.push(SelfTestResult {
            name: "linearizability_catches_split_brain_cas".into(),
            passed: caught,
            detail: "split-brain double If-Match winner rejected".into(),
        });
    }

    // 4. LinearizabilityChecker catches non-linearizable concurrent read cycle (oscillation).
    {
        let mut checker = LinearizabilityChecker::new();
        checker.record(HistoryOp {
            id: 1,
            key: "k".into(),
            client: "c1".into(),
            invoke_ns: 0,
            finish_ns: 10,
            op: RegisterOp::Put {
                payload_sha256: "v1".into(),
            },
            outcome: RegisterOutcome::Indeterminate,
        });
        checker.record(HistoryOp {
            id: 2,
            key: "k".into(),
            client: "c2".into(),
            invoke_ns: 15,
            finish_ns: 20,
            op: RegisterOp::Get,
            outcome: RegisterOutcome::ReadFound {
                payload_sha256: "v1".into(),
            },
        });
        checker.record(HistoryOp {
            id: 3,
            key: "k".into(),
            client: "c3".into(),
            invoke_ns: 25,
            finish_ns: 30,
            op: RegisterOp::Get,
            outcome: RegisterOutcome::ReadNotFound,
        });
        let caught = matches!(
            checker.check_all(),
            LinearizabilityVerdict::Violation { .. }
        );
        results.push(SelfTestResult {
            name: "linearizability_catches_indeterminate_oscillation".into(),
            passed: caught,
            detail: "disappearing observed indeterminate write rejected".into(),
        });
    }

    // 5. ProbeRegistry catalog catches unhit Reachable & Sometimes dead branches.
    {
        let reg = ProbeRegistry::new();
        reg.register_catalog(&["dead.reachable"], &["dead.sometimes"]);
        let unhit = reg.unhit_must_hit();
        let caught = unhit.len() == 2;
        results.push(SelfTestResult {
            name: "probe_catalog_catches_unhit_must_hit_branches".into(),
            passed: caught,
            detail: format!("reported {} unhit must-hit probes", unhit.len()),
        });
    }

    // 6. ALICE SimDiskIo crash model exposes un-fsynced overwrite tearing & EROFS.
    {
        let caught = rt.block_on(async {
            let old = Bytes::from(vec![b'X'; 1024]);
            let new = Bytes::from(vec![b'Y'; 1024]);
            let mut saw_tear = false;
            for s in 1..=30u64 {
                let d = SimDiskIo::new("mut-alice", SimRng::from_seed(s));
                d.write_file("a/f", old.clone()).await.unwrap();
                d.fsync_file("a/f").await.unwrap();
                d.fsync_dir("a").await.unwrap();
                d.write_file("a/f", new.clone()).await.unwrap();
                d.set_faults(DiskFaultConfig {
                    partial_flush_prob: 1.0,
                    ..Default::default()
                });
                d.crash_and_reboot_with_reordered_writeback();
                let after = d.read_file("a/f").await.unwrap();
                if after != old && after != new {
                    saw_tear = true;
                    break;
                }
            }
            let ro_disk = SimDiskIo::new("ro", SimRng::from_seed(1));
            ro_disk.set_read_only(true);
            let erofs = matches!(
                ro_disk.write_file("x", Bytes::from_static(b"1")).await,
                Err(DiskError::ReadOnly(_))
            );
            saw_tear && erofs
        });
        results.push(SelfTestResult {
            name: "alice_disk_exposes_unfsynced_tear_and_erofs".into(),
            passed: caught,
            detail: "un-fsynced overwrite tear and EROFS caught".into(),
        });
    }

    // 7. ddmin fault-plan shrinker reduces 30-step plan to exact 2-step minimal counterexample.
    {
        let sched = SwizzleClogScheduler::new(
            vec!["n1".into(), "n2".into(), "n3".into(), "n4".into()],
            4,
            SimRng::from_seed(2026),
        );
        let mut plan = sched.generate_plan(28);
        plan.insert(4, FaultAction::PauseNode { node: "n1".into() });
        plan.insert(
            19,
            FaultAction::DriveBitrot {
                node: "n2".into(),
                drive_idx: 1,
            },
        );
        let shrunk = shrink_fault_plan(&plan, |sub| {
            let p = sub
                .iter()
                .position(|a| matches!(a, FaultAction::PauseNode { node } if node == "n1"));
            let b = sub.iter().position(
                |a| matches!(a, FaultAction::DriveBitrot { node, drive_idx } if node == "n2" && *drive_idx == 1),
            );
            matches!((p, b), (Some(pi), Some(bi)) if pi < bi)
        });
        let passed = shrunk.len() == 2;
        results.push(SelfTestResult {
            name: "ddmin_shrinks_fault_plan_to_minimal_counterexample".into(),
            passed,
            detail: format!("shrunk {} steps -> {} steps", plan.len(), shrunk.len()),
        });
    }

    results
}
