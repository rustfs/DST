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

//! Deterministic async `Cancel Safety` verification for RustFS storage mutations.
//!
//! Wraps multi-step async storage operations — **quorum PUT**, **distributed lock
//! acquisition & renewal**, **multipart commit**, and **online bitrot heal** — in
//! [`rustfs_dst_faults::cancel::cancel_after_pending`] and systematically drops
//! each in-flight future at **every single `Poll::Pending` yield boundary**
//! `0, 1, 2, ...` until completion.
//!
//! After every yield-boundary drop + cancel recovery, verifies:
//! 1. **Zero orphaned locks**: every lock peer has zero lingering leases on the resource.
//! 2. **Zero torn/mixed metadata vs data**: every drive's `xl.meta` matches its shard
//!    digest and zero `.rustfs.sys/tmp` or `.rustfs.sys/multipart` orphans leak.
//! 3. **Zero corrupted committed objects**: reads return exact pre-op or exact post-op
//!    committed bytes ("old-or-new-never-mixed").
//! 4. **Clean subsequent progress**: follow-up mutations and reads on the same key
//!    succeed immediately without TTL stalls or deadlocks.

use crate::ecstore::{ClusterSimConfig, PutConditions, SimCluster};
use crate::erasure::sha256_hex;
use crate::lock::{DEFAULT_MAX_LEASE_TTL_MS, DistributedLease, QuorumLockClient};
use crate::oracle::ConsistencyOracle;
use crate::topology::TopologySpec;
use rustfs_dst_faults::cancel::{CancelOutcome, cancel_after_pending};
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde_json::json;
use std::sync::{Arc, Mutex};

/// Maximum poll-yield sweep depth per operation (sufficient for 16-drive 4x4 topologies).
const MAX_YIELD_CUTS: usize = 256;

/// Shared cancellation-tracking state updated synchronously when an in-flight
/// async mutation's [`CancelSafeGuard`] is dropped before explicit disarming.
#[derive(Clone, Debug)]
struct CancelTracker {
    resource: String,
    owner: String,
    tracked_attempts: Arc<Mutex<Vec<u64>>>,
    dropped_without_disarm: Arc<Mutex<bool>>,
    active_lease: Arc<Mutex<Option<DistributedLease>>>,
}

impl CancelTracker {
    fn new(resource: impl Into<String>, owner: impl Into<String>) -> Self {
        Self {
            resource: resource.into(),
            owner: owner.into(),
            tracked_attempts: Arc::new(Mutex::new(Vec::new())),
            dropped_without_disarm: Arc::new(Mutex::new(false)),
            active_lease: Arc::new(Mutex::new(None)),
        }
    }

    fn guard(&self) -> CancelSafeGuard {
        CancelSafeGuard {
            tracker: self.clone(),
            disarmed: false,
        }
    }

    fn was_cancelled(&self) -> bool {
        *self
            .dropped_without_disarm
            .lock()
            .expect("cancel tracker poisoned")
    }

    fn record_lease(&self, lease: &DistributedLease) {
        *self.active_lease.lock().expect("active_lease poisoned") = Some(lease.clone());
    }

    fn clear_lease(&self) {
        *self.active_lease.lock().expect("active_lease poisoned") = None;
    }

    /// Deterministically execute async cancellation cleanup for any tracked
    /// lock attempts or acquired leases recorded before the future was dropped.
    async fn release_tracked_locks(&self, lock_client: &QuorumLockClient) {
        let lease = self
            .active_lease
            .lock()
            .expect("active_lease poisoned")
            .take();
        if let Some(l) = lease {
            lock_client.release(&l).await;
        }
        let attempts: Vec<u64> = self
            .tracked_attempts
            .lock()
            .expect("tracked_attempts poisoned")
            .drain(..)
            .collect();
        for attempt_id in attempts {
            lock_client
                .release_attempt_on_all_peers(&self.resource, &self.owner, attempt_id)
                .await;
        }
    }
}

/// Synchronous RAII drop guard embedded inside multi-step async mutations.
/// Dropping the future at any `.await` yield point triggers `Drop::drop`
/// immediately, signaling cancellation cleanup.
struct CancelSafeGuard {
    tracker: CancelTracker,
    disarmed: bool,
}

impl CancelSafeGuard {
    fn disarm(mut self) {
        self.disarmed = true;
    }
}

impl Drop for CancelSafeGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            *self
                .tracker
                .dropped_without_disarm
                .lock()
                .expect("cancel tracker poisoned") = true;
        }
    }
}

fn deterministic_bytes(rng: &SimRng, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    rng.fill_bytes(&mut buf);
    buf
}

fn record_always_invariant(
    probes: &ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    probe_id: &str,
    cond: bool,
    key: &str,
    details: serde_json::Value,
    violation_detail: impl FnOnce() -> String,
) {
    probes.always(probe_id, cond, details);
    if !cond {
        oracle.record_violation(probe_id, key, violation_detail());
    }
}

fn fresh_cluster(topology: TopologySpec, seed: u64, probes: ProbeRegistry) -> SimCluster {
    let mut cluster = SimCluster::new_with_config(
        topology,
        seed,
        ClusterSimConfig {
            auto_advance_clock: true,
            disk_perf: None,
            buggify_prob: 0.0,
        },
    );
    cluster.probes = probes;
    cluster
}

/// 1. Exhaustively cancel a multi-step quorum PUT at every `Poll::Pending` yield boundary.
async fn verify_quorum_put_cancel_safety(
    topology: TopologySpec,
    seed: u64,
    probes: &ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let rng = SimRng::from_seed(seed ^ 0xCA01_0001);
    let bucket = "cancel-put";
    let key = "obj-quorum";
    let resource = format!("{bucket}/{key}");
    let v1 = deterministic_bytes(&rng, 1024);
    let v2 = deterministic_bytes(&rng, 1536);
    let v3 = deterministic_bytes(&rng, 768);
    let v1_sha = sha256_hex(&v1);
    let v2_sha = sha256_hex(&v2);
    let v3_sha = sha256_hex(&v3);

    let mut ops = 0u64;
    let mut cancelled_cuts = 0usize;
    let mut completed = false;
    let mut observed_partial_commit_rollback = false;

    for cut in 0..=MAX_YIELD_CUTS {
        let cluster = fresh_cluster(topology, seed.wrapping_add(100), probes.clone());
        let nodes = cluster.topology.node_ids();
        let via = nodes[cut % nodes.len()].clone();

        // Seed committed v1 (gen=1).
        let put1 = cluster
            .put_object(&via, bucket, key, &v1, PutConditions::default())
            .await
            .expect("seed v1 put");
        assert_eq!(put1.generation, 1);

        let tracker = CancelTracker::new(&resource, format!("put-writer-cut-{cut}"));
        let lock_client = cluster.lock_client(&via);

        let fut_tracker = tracker.clone();
        let fut_lock_client = lock_client.clone();
        let fut_cluster = &cluster;
        let fut_via = via.clone();
        let fut_v2 = v2.clone();

        let outcome = cancel_after_pending(
            async move {
                let guard = fut_tracker.guard();
                let lease = fut_lock_client
                    .acquire_tracked(
                        &fut_tracker.resource,
                        &fut_tracker.owner,
                        DEFAULT_MAX_LEASE_TTL_MS,
                        false,
                        &fut_tracker.tracked_attempts,
                    )
                    .await
                    .map_err(|e| format!("lock acquire: {e}"))?;
                fut_tracker.record_lease(&lease);

                let _meta = fut_cluster
                    .inspect_object_state(&fut_via, bucket, key)
                    .await
                    .map_err(|e| format!("inspect: {e}"))?;

                let res = fut_cluster
                    .put_object_with_explicit_fence(
                        &fut_via,
                        bucket,
                        key,
                        &fut_v2,
                        lease.fence_token,
                    )
                    .await
                    .map_err(|e| format!("put: {e}"))?;

                fut_lock_client.release(&lease).await;
                fut_tracker.clear_lease();
                guard.disarm();
                Ok::<_, String>(res)
            },
            cut,
        )
        .await;
        ops += 1;

        match outcome {
            CancelOutcome::Cancelled { .. } => {
                cancelled_cuts += 1;
                // On cut == 0 (pre-start cancellation), the future is dropped before
                // its first poll so the inner guard has not been constructed yet.
                record_always_invariant(
                    probes,
                    oracle,
                    "cancel_safety.put.drop_guard_fired",
                    cut == 0 || tracker.was_cancelled(),
                    &resource,
                    json!({"cut": cut}),
                    || format!("cut={cut}: PUT drop guard did not fire on mid-flight cancellation"),
                );
                // Detect if partial sub-quorum writes existed before recovery.
                let pre_torn_or_split = cluster.get_object(&via, bucket, key).await.is_err();
                if pre_torn_or_split {
                    observed_partial_commit_rollback = true;
                }

                // Run cancel recovery: release tracked locks + rollback sub-quorum or heal committed gen=2.
                tracker.release_tracked_locks(&lock_client).await;
                if let Err(err) = cluster.recover_cancelled_write(&via, bucket, key, 2).await {
                    oracle.record_violation(
                        "cancel_safety_put_recovery",
                        &resource,
                        format!("cut={cut}: recovery failed: {err}"),
                    );
                }
            }
            CancelOutcome::Completed { value, .. } => {
                completed = true;
                if let Err(err) = value {
                    oracle.record_violation(
                        "cancel_safety_put_complete",
                        &resource,
                        format!("final cut={cut} failed unexpectedly: {err}"),
                    );
                }
                cluster.sweep_tmp_orphans(&via).await;
            }
        }

        // Invariant 1: Zero orphaned locks across all lock peers.
        let leaked_locks = cluster.active_lock_count(&resource);
        probes.always(
            "cancel_safety.put.zero_orphaned_locks",
            leaked_locks == 0,
            json!({"cut": cut, "leaked_locks": leaked_locks}),
        );
        if leaked_locks != 0 {
            oracle.record_violation(
                "cancel_safety_orphaned_lock",
                &resource,
                format!("cut={cut}: {leaked_locks} orphaned locks remained after PUT cancel"),
            );
        }

        // Invariant 2: Zero torn/mixed metadata vs shard data.
        let torn = cluster.verify_no_torn_meta_or_data(bucket, key);
        probes.always(
            "cancel_safety.put.zero_torn_meta_or_data",
            torn.is_empty(),
            json!({"cut": cut, "errors": torn}),
        );
        if !torn.is_empty() {
            oracle.record_violation(
                "cancel_safety_torn_state",
                &resource,
                format!("cut={cut}: torn meta/data after PUT cancel: {torn:?}"),
            );
        }

        // Invariant 3: Old-or-new-never-mixed committed object integrity.
        match cluster.get_object(&via, bucket, key).await {
            Ok(got) => {
                let got_sha = sha256_hex(&got.payload);
                let valid = got_sha == v1_sha || got_sha == v2_sha;
                probes.always(
                    "cancel_safety.put.old_or_new_exact",
                    valid && got.payload_sha256 == got_sha,
                    json!({"cut": cut, "gen": got.generation}),
                );
                if !valid || got.payload_sha256 != got_sha {
                    oracle.record_violation(
                        "cancel_safety_corrupted_object",
                        &resource,
                        format!("cut={cut}: got unexpected sha {got_sha}"),
                    );
                }
            }
            Err(err) => {
                oracle.record_violation(
                    "cancel_safety_unreadable_object",
                    &resource,
                    format!("cut={cut}: get_object failed after recovery: {err}"),
                );
            }
        }

        // Invariant 4: Subsequent operation on the same key succeeds cleanly & converges.
        let put3 = cluster
            .put_object(&via, bucket, key, &v3, PutConditions::default())
            .await;
        let follow_up_ok = match put3 {
            Ok(_) => cluster
                .get_object(&via, bucket, key)
                .await
                .is_ok_and(|g| sha256_hex(&g.payload) == v3_sha),
            Err(_) => false,
        };
        probes.always(
            "cancel_safety.put.subsequent_op_succeeds",
            follow_up_ok,
            json!({"cut": cut}),
        );
        if !follow_up_ok {
            oracle.record_violation(
                "cancel_safety_subsequent_op",
                &resource,
                format!("cut={cut}: follow-up PUT/GET failed after PUT cancellation"),
            );
        }
        let conv = cluster
            .verify_cluster_convergence(bucket, &[key.to_string()])
            .await;
        if !conv.is_empty() {
            oracle.record_violation(
                "cancel_safety_convergence",
                &resource,
                format!("cut={cut}: convergence errors: {conv:?}"),
            );
        }
        ops += 2;

        if completed {
            break;
        }
    }

    record_always_invariant(
        probes,
        oracle,
        "cancel_safety.put.swept_to_completion",
        completed && cancelled_cuts >= 2,
        &resource,
        json!({"cancelled_cuts": cancelled_cuts, "partial_commit_rollback": observed_partial_commit_rollback}),
        || {
            format!(
                "PUT yield sweep did not complete cleanly: completed={completed}, cancelled_cuts={cancelled_cuts}"
            )
        },
    );
    probes.reachable(
        "cancel_safety.quorum_put_swept",
        json!({"cancelled_cuts": cancelled_cuts}),
    );
    trace.push(format!(
        "cancel_put:cuts={cancelled_cuts}:completed={completed}:partial_rb={observed_partial_commit_rollback}"
    ));
    ops
}

/// 2. Exhaustively cancel distributed lock acquisition & lease renewal at every yield boundary.
async fn verify_lock_acquire_and_renew_cancel_safety(
    topology: TopologySpec,
    seed: u64,
    probes: &ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let resource = "cancel-lock/res-1";
    let mut ops = 0u64;

    // 2a. Lock acquisition yield sweep.
    let mut acq_cancelled = 0usize;
    let mut acq_completed = false;
    for cut in 0..=MAX_YIELD_CUTS {
        let cluster = fresh_cluster(topology, seed.wrapping_add(200), probes.clone());
        let nodes = cluster.topology.node_ids();
        let via = nodes[cut % nodes.len()].clone();
        let lock_client = cluster.lock_client(&via);
        let tracker = CancelTracker::new(resource, format!("acq-owner-{cut}"));

        let ft = tracker.clone();
        let flc = lock_client.clone();
        let outcome = cancel_after_pending(
            async move {
                let guard = ft.guard();
                let lease = flc
                    .acquire_tracked(
                        &ft.resource,
                        &ft.owner,
                        DEFAULT_MAX_LEASE_TTL_MS,
                        false,
                        &ft.tracked_attempts,
                    )
                    .await?;
                ft.record_lease(&lease);
                flc.release(&lease).await;
                ft.clear_lease();
                guard.disarm();
                Ok::<_, crate::lock::LockError>(lease.fence_token)
            },
            cut,
        )
        .await;
        ops += 1;

        match outcome {
            CancelOutcome::Cancelled { .. } => {
                acq_cancelled += 1;
                tracker.release_tracked_locks(&lock_client).await;
            }
            CancelOutcome::Completed { value, .. } => {
                acq_completed = true;
                if let Err(err) = value {
                    oracle.record_violation(
                        "cancel_safety_lock_acquire",
                        resource,
                        format!("final cut={cut}: acquire failed: {err}"),
                    );
                }
            }
        }

        let leaked = cluster.active_lock_count(resource);
        probes.always(
            "cancel_safety.lock_acquire.zero_orphaned_locks",
            leaked == 0,
            json!({"cut": cut, "leaked": leaked}),
        );
        if leaked != 0 {
            oracle.record_violation(
                "cancel_safety_lock_orphaned",
                resource,
                format!("cut={cut}: {leaked} orphaned leases after acquire cancel"),
            );
        }

        // Contender must immediately acquire without TTL wait.
        let contender = lock_client
            .acquire(
                resource,
                "contender-after-cancel",
                DEFAULT_MAX_LEASE_TTL_MS,
                false,
            )
            .await;
        match contender {
            Ok(lease) => {
                lock_client.release(&lease).await;
            }
            Err(err) => {
                oracle.record_violation(
                    "cancel_safety_lock_contender_blocked",
                    resource,
                    format!("cut={cut}: contender blocked after cancel cleanup: {err}"),
                );
            }
        }
        ops += 1;
        if acq_completed {
            break;
        }
    }

    // 2b. Lock lease renewal yield sweep.
    let mut renew_cancelled = 0usize;
    let mut renew_completed = false;
    for cut in 0..=MAX_YIELD_CUTS {
        let cluster = fresh_cluster(topology, seed.wrapping_add(300), probes.clone());
        let nodes = cluster.topology.node_ids();
        let via = nodes[cut % nodes.len()].clone();
        let lock_client = cluster.lock_client(&via);
        let owner = format!("renew-owner-{cut}");

        let initial_lease = lock_client
            .acquire(resource, &owner, DEFAULT_MAX_LEASE_TTL_MS, false)
            .await
            .expect("initial lease for renew test");
        let initial_fence = initial_lease.fence_token;

        let tracker = CancelTracker::new(resource, &owner);
        tracker.record_lease(&initial_lease);

        let ft = tracker.clone();
        let flc = lock_client.clone();
        let init_clone = initial_lease.clone();
        let outcome = cancel_after_pending(
            async move {
                let guard = ft.guard();
                let renewed = flc
                    .renew_tracked(
                        &init_clone,
                        DEFAULT_MAX_LEASE_TTL_MS,
                        false,
                        &ft.tracked_attempts,
                    )
                    .await?;
                ft.record_lease(&renewed);
                flc.release(&renewed).await;
                ft.clear_lease();
                guard.disarm();
                Ok::<_, crate::lock::LockError>(renewed.fence_token)
            },
            cut,
        )
        .await;
        ops += 1;

        match outcome {
            CancelOutcome::Cancelled { .. } => {
                renew_cancelled += 1;
                tracker.release_tracked_locks(&lock_client).await;
            }
            CancelOutcome::Completed { value, .. } => {
                renew_completed = true;
                match value {
                    Ok(new_fence) => {
                        record_always_invariant(
                            probes,
                            oracle,
                            "cancel_safety.lock_renew.fence_monotonic",
                            new_fence > initial_fence,
                            resource,
                            json!({"initial": initial_fence, "renewed": new_fence}),
                            || {
                                format!(
                                    "cut={cut}: renewed fence token {new_fence} did not advance past {initial_fence}"
                                )
                            },
                        );
                    }
                    Err(err) => {
                        oracle.record_violation(
                            "cancel_safety_lock_renew",
                            resource,
                            format!("final cut={cut}: renew failed: {err}"),
                        );
                    }
                }
            }
        }

        let leaked = cluster.active_lock_count(resource);
        probes.always(
            "cancel_safety.lock_renew.zero_orphaned_locks",
            leaked == 0,
            json!({"cut": cut, "leaked": leaked}),
        );
        if leaked != 0 {
            oracle.record_violation(
                "cancel_safety_renew_orphaned_lock",
                resource,
                format!("cut={cut}: {leaked} orphaned leases after renew cancel"),
            );
        }

        // Next owner acquires immediately with strictly higher fence token.
        match lock_client
            .acquire(
                resource,
                "post-renew-owner",
                DEFAULT_MAX_LEASE_TTL_MS,
                false,
            )
            .await
        {
            Ok(next_lease) => {
                let mono = next_lease.fence_token > initial_fence;
                probes.always(
                    "cancel_safety.lock_renew.post_cancel_fence_monotonic",
                    mono,
                    json!({"cut": cut, "initial": initial_fence, "next": next_lease.fence_token}),
                );
                if !mono {
                    oracle.record_violation(
                        "cancel_safety_fence_regression",
                        resource,
                        format!(
                            "cut={cut}: fence regressed {} <= {initial_fence}",
                            next_lease.fence_token
                        ),
                    );
                }
                lock_client.release(&next_lease).await;
            }
            Err(err) => {
                oracle.record_violation(
                    "cancel_safety_post_renew_acquire",
                    resource,
                    format!("cut={cut}: post-renew acquire failed: {err}"),
                );
            }
        }
        ops += 1;
        if renew_completed {
            break;
        }
    }

    record_always_invariant(
        probes,
        oracle,
        "cancel_safety.lock.swept_to_completion",
        acq_completed && renew_completed && acq_cancelled >= 1 && renew_cancelled >= 1,
        resource,
        json!({"acq_cancelled": acq_cancelled, "renew_cancelled": renew_cancelled}),
        || {
            format!(
                "lock acquire/renew yield sweep incomplete: acq_completed={acq_completed} ({acq_cancelled} cuts), renew_completed={renew_completed} ({renew_cancelled} cuts)"
            )
        },
    );
    probes.reachable(
        "cancel_safety.lock_acquire_renew_swept",
        json!({"acq_cancelled": acq_cancelled, "renew_cancelled": renew_cancelled}),
    );
    trace.push(format!(
        "cancel_lock:acq_cuts={acq_cancelled}:renew_cuts={renew_cancelled}"
    ));
    ops
}

/// 3. Exhaustively cancel multipart commit at every `Poll::Pending` yield boundary.
async fn verify_multipart_commit_cancel_safety(
    topology: TopologySpec,
    seed: u64,
    probes: &ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let rng = SimRng::from_seed(seed ^ 0xCA03_0003);
    let bucket = "cancel-mpu";
    let key = "obj-multipart";
    let resource = format!("{bucket}/{key}");

    let v0 = deterministic_bytes(&rng, 512);
    let part1 = deterministic_bytes(&rng, 640);
    let part2 = deterministic_bytes(&rng, 768);
    let mut expected_mpu = Vec::with_capacity(part1.len() + part2.len());
    expected_mpu.extend_from_slice(&part1);
    expected_mpu.extend_from_slice(&part2);
    let v_after = deterministic_bytes(&rng, 400);

    let v0_sha = sha256_hex(&v0);
    let mpu_sha = sha256_hex(&expected_mpu);
    let after_sha = sha256_hex(&v_after);

    let mut ops = 0u64;
    let mut cancelled_cuts = 0usize;
    let mut completed = false;

    for cut in 0..=MAX_YIELD_CUTS {
        let mut cluster = fresh_cluster(topology, seed.wrapping_add(400), probes.clone());
        let nodes = cluster.topology.node_ids();
        let via = nodes[cut % nodes.len()].clone();

        let _ = cluster
            .put_object(&via, bucket, key, &v0, PutConditions::default())
            .await
            .expect("seed v0");
        let upload_id = cluster.create_multipart(bucket, key);
        cluster
            .upload_part(&via, &upload_id, 1, &part1)
            .await
            .expect("stage part 1");
        cluster
            .upload_part(&via, &upload_id, 2, &part2)
            .await
            .expect("stage part 2");

        let tracker = CancelTracker::new(&resource, format!("mpu-committer-{cut}"));
        let lock_client = cluster.lock_client(&via);
        let outcome = {
            let ft = tracker.clone();
            let flc = lock_client.clone();
            let fut_via = via.clone();
            let fut_uid = upload_id.clone();
            let cluster_ref = &mut cluster;
            cancel_after_pending(
                async move {
                    let guard = ft.guard();
                    let lease = flc
                        .acquire_tracked(
                            &ft.resource,
                            &ft.owner,
                            DEFAULT_MAX_LEASE_TTL_MS,
                            false,
                            &ft.tracked_attempts,
                        )
                        .await
                        .map_err(|e| format!("mpu lock: {e}"))?;
                    ft.record_lease(&lease);

                    let res = cluster_ref
                        .complete_multipart_with_explicit_fence(
                            &fut_via,
                            &fut_uid,
                            lease.fence_token,
                        )
                        .await
                        .map_err(|e| format!("complete_multipart: {e}"))?;

                    flc.release(&lease).await;
                    ft.clear_lease();
                    guard.disarm();
                    Ok::<_, String>(res)
                },
                cut,
            )
            .await
        };
        ops += 1;

        match outcome {
            CancelOutcome::Cancelled { .. } => {
                cancelled_cuts += 1;
                tracker.release_tracked_locks(&lock_client).await;
                if let Err(err) = cluster.recover_cancelled_write(&via, bucket, key, 2).await {
                    oracle.record_violation(
                        "cancel_safety_mpu_recovery",
                        &resource,
                        format!("cut={cut}: mpu recovery failed: {err}"),
                    );
                }
                // Reclaim staged multipart parts on cancellation cleanup.
                cluster.abort_multipart(&via, &upload_id).await;
            }
            CancelOutcome::Completed { value, .. } => {
                completed = true;
                if let Err(err) = value {
                    oracle.record_violation(
                        "cancel_safety_mpu_complete",
                        &resource,
                        format!("final cut={cut}: complete_multipart failed: {err}"),
                    );
                }
                cluster.sweep_tmp_orphans(&via).await;
            }
        }

        let leaked_locks = cluster.active_lock_count(&resource);
        probes.always(
            "cancel_safety.mpu.zero_orphaned_locks",
            leaked_locks == 0,
            json!({"cut": cut, "leaked_locks": leaked_locks}),
        );
        if leaked_locks != 0 {
            oracle.record_violation(
                "cancel_safety_mpu_orphaned_lock",
                &resource,
                format!("cut={cut}: {leaked_locks} orphaned locks after MPU cancel"),
            );
        }

        let leaked_parts = cluster.count_multipart_artifacts(&upload_id);
        probes.always(
            "cancel_safety.mpu.zero_leaked_parts",
            leaked_parts == 0,
            json!({"cut": cut, "leaked_parts": leaked_parts}),
        );
        if leaked_parts != 0 {
            oracle.record_violation(
                "cancel_safety_mpu_leaked_parts",
                &resource,
                format!("cut={cut}: {leaked_parts} leaked multipart files after recovery"),
            );
        }

        let torn = cluster.verify_no_torn_meta_or_data(bucket, key);
        probes.always(
            "cancel_safety.mpu.zero_torn_meta_or_data",
            torn.is_empty(),
            json!({"cut": cut, "errors": torn}),
        );
        if !torn.is_empty() {
            oracle.record_violation(
                "cancel_safety_mpu_torn",
                &resource,
                format!("cut={cut}: torn state after MPU cancel: {torn:?}"),
            );
        }

        match cluster.get_object(&via, bucket, key).await {
            Ok(got) => {
                let got_sha = sha256_hex(&got.payload);
                let valid = got_sha == v0_sha || got_sha == mpu_sha;
                probes.always(
                    "cancel_safety.mpu.old_or_new_exact",
                    valid && got.payload_sha256 == got_sha,
                    json!({"cut": cut, "gen": got.generation}),
                );
                if !valid || got.payload_sha256 != got_sha {
                    oracle.record_violation(
                        "cancel_safety_mpu_corrupted",
                        &resource,
                        format!("cut={cut}: unexpected MPU read sha {got_sha}"),
                    );
                }
            }
            Err(err) => {
                oracle.record_violation(
                    "cancel_safety_mpu_unreadable",
                    &resource,
                    format!("cut={cut}: get_object failed after MPU cancel: {err}"),
                );
            }
        }

        // Subsequent overwrite on same key succeeds cleanly.
        let follow_up_ok = cluster
            .put_object(&via, bucket, key, &v_after, PutConditions::default())
            .await
            .is_ok()
            && cluster
                .get_object(&via, bucket, key)
                .await
                .is_ok_and(|g| sha256_hex(&g.payload) == after_sha);
        probes.always(
            "cancel_safety.mpu.subsequent_op_succeeds",
            follow_up_ok,
            json!({"cut": cut}),
        );
        if !follow_up_ok {
            oracle.record_violation(
                "cancel_safety_mpu_subsequent_op",
                &resource,
                format!("cut={cut}: subsequent PUT/GET failed after MPU cancel"),
            );
        }
        ops += 2;
        if completed {
            break;
        }
    }

    record_always_invariant(
        probes,
        oracle,
        "cancel_safety.mpu.swept_to_completion",
        completed && cancelled_cuts >= 2,
        &resource,
        json!({"cancelled_cuts": cancelled_cuts}),
        || {
            format!(
                "multipart commit yield sweep incomplete: completed={completed}, cancelled_cuts={cancelled_cuts}"
            )
        },
    );
    probes.reachable(
        "cancel_safety.multipart_commit_swept",
        json!({"cancelled_cuts": cancelled_cuts}),
    );
    trace.push(format!(
        "cancel_mpu:cuts={cancelled_cuts}:completed={completed}"
    ));
    ops
}

/// 4. Exhaustively cancel online bitrot heal at every `Poll::Pending` yield boundary.
async fn verify_online_heal_cancel_safety(
    topology: TopologySpec,
    seed: u64,
    probes: &ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let rng = SimRng::from_seed(seed ^ 0xCA04_0004);
    let bucket = "cancel-heal";
    let key = "obj-heal";
    let resource = format!("{bucket}/{key}");

    let v1 = deterministic_bytes(&rng, 1280);
    let v2 = deterministic_bytes(&rng, 960);
    let v1_sha = sha256_hex(&v1);
    let v2_sha = sha256_hex(&v2);

    let mut ops = 0u64;
    let mut cancelled_cuts = 0usize;
    let mut completed = false;

    for cut in 0..=MAX_YIELD_CUTS {
        let cluster = fresh_cluster(topology, seed.wrapping_add(500), probes.clone());
        let nodes = cluster.topology.node_ids();
        let via = nodes[cut % nodes.len()].clone();

        let put1 = cluster
            .put_object(&via, bucket, key, &v1, PutConditions::default())
            .await
            .expect("seed v1 for heal");

        // Inject silent bitrot on up to min(2, parity_shards) drives so online heal has real repair work.
        let corrupt_slots = topology.parity_shards.min(2);
        for (node_id, drive_idx, _) in cluster.drive_slots().into_iter().take(corrupt_slots) {
            cluster.inject_object_bitrot(&node_id, drive_idx, bucket, key, &put1.version_id);
        }

        let tracker = CancelTracker::new(&resource, format!("healer-{cut}"));
        let lock_client = cluster.lock_client(&via);
        let outcome = {
            let ft = tracker.clone();
            let flc = lock_client.clone();
            let fut_via = via.clone();
            let cluster_ref = &cluster;
            cancel_after_pending(
                async move {
                    let guard = ft.guard();
                    let lease = flc
                        .acquire_tracked(
                            &ft.resource,
                            &ft.owner,
                            DEFAULT_MAX_LEASE_TTL_MS,
                            false,
                            &ft.tracked_attempts,
                        )
                        .await
                        .map_err(|e| format!("heal lock: {e}"))?;
                    ft.record_lease(&lease);

                    let healed = cluster_ref
                        .heal_object(&fut_via, bucket, key)
                        .await
                        .map_err(|e| format!("heal: {e}"))?;

                    flc.release(&lease).await;
                    ft.clear_lease();
                    guard.disarm();
                    Ok::<_, String>(healed)
                },
                cut,
            )
            .await
        };
        ops += 1;

        match outcome {
            CancelOutcome::Cancelled { .. } => {
                cancelled_cuts += 1;
                tracker.release_tracked_locks(&lock_client).await;
            }
            CancelOutcome::Completed { value, .. } => {
                completed = true;
                if let Err(err) = value {
                    oracle.record_violation(
                        "cancel_safety_heal_complete",
                        &resource,
                        format!("final cut={cut}: heal failed: {err}"),
                    );
                }
            }
        }

        let leaked_locks = cluster.active_lock_count(&resource);
        probes.always(
            "cancel_safety.heal.zero_orphaned_locks",
            leaked_locks == 0,
            json!({"cut": cut, "leaked_locks": leaked_locks}),
        );
        if leaked_locks != 0 {
            oracle.record_violation(
                "cancel_safety_heal_orphaned_lock",
                &resource,
                format!("cut={cut}: {leaked_locks} orphaned locks after heal cancel"),
            );
        }

        // Committed object must remain bit-exact immediately after mid-heal cancellation.
        let read_ok = cluster
            .get_object(&via, bucket, key)
            .await
            .is_ok_and(|g| sha256_hex(&g.payload) == v1_sha && g.payload_sha256 == v1_sha);
        probes.always(
            "cancel_safety.heal.object_intact_after_cancel",
            read_ok,
            json!({"cut": cut}),
        );
        if !read_ok {
            oracle.record_violation(
                "cancel_safety_heal_corrupted",
                &resource,
                format!("cut={cut}: object unreadable or corrupted after heal cancel"),
            );
        }

        // Follow-up heal converges all drives cleanly with zero torn meta/data.
        if let Err(err) = cluster.heal_object(&via, bucket, key).await {
            oracle.record_violation(
                "cancel_safety_heal_retry",
                &resource,
                format!("cut={cut}: follow-up heal failed: {err}"),
            );
        }
        cluster.sweep_tmp_orphans(&via).await;
        let torn = cluster.verify_no_torn_meta_or_data(bucket, key);
        probes.always(
            "cancel_safety.heal.zero_torn_after_retry",
            torn.is_empty(),
            json!({"cut": cut, "errors": torn}),
        );
        if !torn.is_empty() {
            oracle.record_violation(
                "cancel_safety_heal_torn",
                &resource,
                format!("cut={cut}: torn state after follow-up heal: {torn:?}"),
            );
        }

        // Subsequent PUT/GET on the same key succeeds cleanly.
        let follow_up_ok = cluster
            .put_object(&via, bucket, key, &v2, PutConditions::default())
            .await
            .is_ok()
            && cluster
                .get_object(&via, bucket, key)
                .await
                .is_ok_and(|g| sha256_hex(&g.payload) == v2_sha);
        probes.always(
            "cancel_safety.heal.subsequent_op_succeeds",
            follow_up_ok,
            json!({"cut": cut}),
        );
        if !follow_up_ok {
            oracle.record_violation(
                "cancel_safety_heal_subsequent_op",
                &resource,
                format!("cut={cut}: subsequent PUT/GET failed after heal cancel"),
            );
        }
        ops += 2;
        if completed {
            break;
        }
    }

    record_always_invariant(
        probes,
        oracle,
        "cancel_safety.heal.swept_to_completion",
        completed && cancelled_cuts >= 2,
        &resource,
        json!({"cancelled_cuts": cancelled_cuts}),
        || {
            format!(
                "online heal yield sweep incomplete: completed={completed}, cancelled_cuts={cancelled_cuts}"
            )
        },
    );
    probes.reachable(
        "cancel_safety.online_heal_swept",
        json!({"cancelled_cuts": cancelled_cuts}),
    );
    trace.push(format!(
        "cancel_heal:cuts={cancelled_cuts}:completed={completed}"
    ));
    ops
}

/// Entrypoint for [`crate::scenarios::ScenarioKind::CancelSafety`].
pub async fn run_cancel_safety_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let mut ops = 0u64;
    ops += verify_quorum_put_cancel_safety(topology, seed, &probes, oracle, trace).await;
    ops +=
        verify_lock_acquire_and_renew_cancel_safety(topology, seed, &probes, oracle, trace).await;
    ops += verify_multipart_commit_cancel_safety(topology, seed, &probes, oracle, trace).await;
    ops += verify_online_heal_cancel_safety(topology, seed, &probes, oracle, trace).await;
    ops
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::TopologyKind;

    #[tokio::test]
    async fn unguarded_mid_flight_put_cancellation_exposes_orphaned_lock_negative_control() {
        let cluster = fresh_cluster(TopologyKind::ThreeByTwo.spec(), 9001, ProbeRegistry::new());
        let resource = "neg/obj";
        let lock_client = cluster.lock_client("n1");

        // Drop a raw unguarded acquire+hold future right after lock acquisition
        // WITHOUT calling CancelTracker::release_tracked_locks.
        let outcome = cancel_after_pending(
            async {
                let _lease = lock_client
                    .acquire(resource, "raw-leaker", DEFAULT_MAX_LEASE_TTL_MS, false)
                    .await
                    .expect("acquire");
                // Extra yield while holding the lease; dropping here leaks the lease.
                tokio::task::yield_now().await;
            },
            // Yield past the acquire RPCs so we cancel while the lease is held.
            8,
        )
        .await;

        assert!(
            outcome.is_cancelled(),
            "expected cancellation during held lease"
        );
        assert!(
            cluster.active_lock_count(resource) > 0,
            "negative control: dropping unguarded lease holder must leave orphaned lock(s)"
        );
    }

    #[tokio::test]
    async fn cancel_safety_scenario_passes_and_is_bit_exact_deterministic() {
        for topo in [
            TopologyKind::OneByOne,
            TopologyKind::ThreeByTwo,
            TopologyKind::FourByFour,
        ] {
            let probes1 = ProbeRegistry::new();
            let mut oracle1 = ConsistencyOracle::new(probes1.clone());
            let mut trace1 = Vec::new();
            let ops1 = run_cancel_safety_scenario(
                topo.spec(),
                2026,
                probes1.clone(),
                &mut oracle1,
                &mut trace1,
            )
            .await;

            let probes2 = ProbeRegistry::new();
            let mut oracle2 = ConsistencyOracle::new(probes2.clone());
            let mut trace2 = Vec::new();
            let ops2 = run_cancel_safety_scenario(
                topo.spec(),
                2026,
                probes2.clone(),
                &mut oracle2,
                &mut trace2,
            )
            .await;

            assert!(
                oracle1.is_valid(),
                "cancel-safety failed on {topo}: {:?}",
                oracle1.violations()
            );
            assert_eq!(ops1, ops2);
            assert_eq!(trace1, trace2);
            assert_eq!(probes1.snapshot(), probes2.snapshot());
        }
    }

    #[test]
    fn violated_cancel_safety_invariant_records_both_probe_and_oracle_violation() {
        let probes = ProbeRegistry::new();
        let mut oracle = ConsistencyOracle::new(probes.clone());
        for probe_id in [
            "cancel_safety.put.drop_guard_fired",
            "cancel_safety.put.swept_to_completion",
            "cancel_safety.lock.swept_to_completion",
            "cancel_safety.mpu.swept_to_completion",
            "cancel_safety.heal.swept_to_completion",
            "cancel_safety.lock_renew.fence_monotonic",
        ] {
            record_always_invariant(
                &probes,
                &mut oracle,
                probe_id,
                false,
                "test/key",
                json!({"synthetic": true}),
                || format!("synthetic failure for {probe_id}"),
            );
        }
        assert!(
            !oracle.is_valid(),
            "violated cancel-safety invariant must fail closed"
        );
        assert_eq!(oracle.violations().len(), 6);
        assert!(!probes.violations().is_empty());
    }
}
