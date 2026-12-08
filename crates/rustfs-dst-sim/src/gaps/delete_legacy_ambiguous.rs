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

//! Deterministic model for `rustfs/rustfs#9669`: finished delete transaction
//! (`TxA CommitFinished` on 12/12 drives, 0/12 `xl.meta`) coexisting with a
//! separate unjournaled legacy backup (`TxB LegacyAmbiguous xl.meta.bkp` on
//! 1/12 drives, absent on 11/12).

use crate::ecstore::{
    AdoptCommitSelectionMode, ClusterSimConfig, DeleteBucketOutcome, DeleteReceipt,
    DeleteReceiptKind, DeleteRecoveryOutcome, DeleteRecoveryStepResult, PutConditions, SimCluster,
    StoreError, fsync_dir_chain,
};
use crate::oracle::ConsistencyOracle;
use crate::topology::TopologySpec;
use bytes::Bytes;
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::disk::{DiskError, DiskIo, SimDiskIo};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;

const MRF_STATE_DIR: &str = ".rustfs.sys/mrf";
const MRF_STATE_PATH: &str = ".rustfs.sys/mrf/partial-write-responsibilities.json";
const TXA_RECEIPT_FILE: &str = ".delete-receipt-txa-commit-finished.json";
const LEGACY_BKP_BYTES: &[u8] = b"RUSTFS-LEGACY-UNJOURNALED-XL-META-BKP-TXB";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExecutionMode {
    Fixed9669,
    MutantUnparkedLoop,
    MutantBackupLoss,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum MrfResponsibilityStatus {
    Pending,
    BlockedDeleteLegacyAmbiguous,
    Converged,
}

impl MrfResponsibilityStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::BlockedDeleteLegacyAmbiguous => "blocked_delete_legacy_ambiguous",
            Self::Converged => "converged",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct MrfPartialWriteResponsibility {
    id: String,
    kind: String,
    bucket: String,
    object: String,
    version_id: Option<String>,
    bucket_incarnation_id: u64,
    status: MrfResponsibilityStatus,
    drive_slot: Option<usize>,
    residue_entry: Option<String>,
    dispatch_count: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MrfResponsibilityView {
    id: String,
    status: &'static str,
    bucket: String,
    object: String,
    version_id: Option<String>,
    drive_slot: Option<usize>,
    residue_entry: Option<String>,
    dispatch_count: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MrfActionError {
    NotFound,
    RiskAcceptanceRejected { id: String, state: &'static str },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum HealEventSource {
    IncarnationFencedHeal,
    MrfObjectHeal,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct HealStorageRepairOpEvent {
    op: String,
    result: String,
    source: HealEventSource,
    bucket: String,
    object: String,
    version_id: Option<String>,
    reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct RepairOpDedupKey {
    source: HealEventSource,
    op: String,
    result: String,
    bucket: String,
    object: String,
    version_id: Option<String>,
    reason: String,
}

#[derive(Clone, Debug, Default)]
struct StorageEventLog {
    emitted: Vec<HealStorageRepairOpEvent>,
    seen_keys: BTreeSet<RepairOpDedupKey>,
    suppressed_repeats: u64,
}

impl StorageEventLog {
    fn emit(&mut self, event: HealStorageRepairOpEvent, deduplicate: bool) {
        let key = RepairOpDedupKey {
            source: event.source,
            op: event.op.clone(),
            result: event.result.clone(),
            bucket: event.bucket.clone(),
            object: event.object.clone(),
            version_id: event.version_id.clone(),
            reason: event.reason.clone(),
        };
        if deduplicate && !self.seen_keys.insert(key) {
            self.suppressed_repeats += 1;
            return;
        }
        self.emitted.push(event);
    }

    fn clear_dedup_epoch(&mut self) {
        self.seen_keys.clear();
    }

    fn failed_events_for_source(&self, source: HealEventSource) -> Vec<&HealStorageRepairOpEvent> {
        self.emitted
            .iter()
            .filter(|ev| {
                ev.source == source && ev.op == "heal_storage_repair_op" && ev.result == "failed"
            })
            .collect()
    }
}

struct DurableMrfCoordinator {
    mode: ExecutionMode,
    disk: SimDiskIo,
    entries: Vec<MrfPartialWriteResponsibility>,
}

impl DurableMrfCoordinator {
    async fn open(mode: ExecutionMode, disk: SimDiskIo) -> Self {
        let entries = match disk.read_file(MRF_STATE_PATH).await {
            Ok(raw) => serde_json::from_slice(&raw).expect("decode persisted MRF state"),
            Err(DiskError::NotFound(_)) => Vec::new(),
            Err(err) => panic!("unexpected MRF read error: {err}"),
        };
        Self {
            mode,
            disk,
            entries,
        }
    }

    async fn persist(&self) {
        let payload = serde_json::to_vec(&self.entries).expect("encode MRF entries");
        self.disk
            .write_file(MRF_STATE_PATH, Bytes::from(payload))
            .await
            .expect("write MRF entries");
        self.disk
            .fsync_file(MRF_STATE_PATH)
            .await
            .expect("fsync MRF entries");
        fsync_dir_chain(&self.disk, MRF_STATE_DIR)
            .await
            .expect("fsync MRF dir chain");
    }

    async fn enqueue_partial_write(
        &mut self,
        id: impl Into<String>,
        bucket: impl Into<String>,
        object: impl Into<String>,
        version_id: Option<String>,
        bucket_incarnation_id: u64,
    ) {
        self.entries.push(MrfPartialWriteResponsibility {
            id: id.into(),
            kind: "partial_write".to_string(),
            bucket: bucket.into(),
            object: object.into(),
            version_id,
            bucket_incarnation_id,
            status: MrfResponsibilityStatus::Pending,
            drive_slot: None,
            residue_entry: None,
            dispatch_count: 0,
        });
        self.persist().await;
    }

    fn list_responsibilities(&self) -> Vec<MrfResponsibilityView> {
        self.entries
            .iter()
            .filter(|entry| entry.status != MrfResponsibilityStatus::Converged)
            .map(|entry| MrfResponsibilityView {
                id: entry.id.clone(),
                status: entry.status.as_str(),
                bucket: entry.bucket.clone(),
                object: entry.object.clone(),
                version_id: entry.version_id.clone(),
                drive_slot: entry.drive_slot,
                residue_entry: entry.residue_entry.clone(),
                dispatch_count: entry.dispatch_count,
            })
            .collect()
    }

    async fn accept_risk(&mut self, id: &str) -> Result<(), MrfActionError> {
        let Some(pos) = self.entries.iter().position(|entry| entry.id == id) else {
            return Err(MrfActionError::NotFound);
        };
        if self.entries[pos].status == MrfResponsibilityStatus::BlockedDeleteLegacyAmbiguous
            && self.mode != ExecutionMode::MutantBackupLoss
        {
            return Err(MrfActionError::RiskAcceptanceRejected {
                id: id.to_string(),
                state: MrfResponsibilityStatus::BlockedDeleteLegacyAmbiguous.as_str(),
            });
        }
        self.entries[pos].status = MrfResponsibilityStatus::Converged;
        self.persist().await;
        Ok(())
    }

    async fn step_worker(
        &mut self,
        cluster: &SimCluster,
        via_node: &str,
        events: &mut StorageEventLog,
    ) -> usize {
        let mut dispatched = 0usize;
        let mut mutated = false;
        let deduplicate = self.mode != ExecutionMode::MutantUnparkedLoop;

        for entry in &mut self.entries {
            let should_dispatch = match entry.status {
                MrfResponsibilityStatus::Pending => true,
                MrfResponsibilityStatus::BlockedDeleteLegacyAmbiguous => {
                    self.mode == ExecutionMode::MutantUnparkedLoop
                }
                MrfResponsibilityStatus::Converged => false,
            };
            if !should_dispatch {
                continue;
            }
            entry.dispatch_count += 1;
            dispatched += 1;
            mutated = true;

            if self.mode == ExecutionMode::MutantBackupLoss {
                purge_legacy_backup_and_receipts(cluster, &entry.bucket, &entry.object).await;
                entry.status = MrfResponsibilityStatus::Converged;
                continue;
            }

            match cluster
                .recover_unversioned_delete_multi_receipt(
                    via_node,
                    &entry.bucket,
                    &entry.object,
                    None,
                    AdoptCommitSelectionMode::PerCopyMatchingAuthority,
                )
                .await
            {
                Ok(DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous {
                    drive_slot,
                    residue_entry,
                }) => {
                    events.emit(
                        HealStorageRepairOpEvent {
                            op: "heal_storage_repair_op".to_string(),
                            result: "failed".to_string(),
                            source: HealEventSource::MrfObjectHeal,
                            bucket: entry.bucket.clone(),
                            object: entry.object.clone(),
                            version_id: entry.version_id.clone(),
                            reason: "DeleteRecoveryLegacyAmbiguous".to_string(),
                        },
                        deduplicate,
                    );
                    entry.drive_slot = Some(drive_slot);
                    entry.residue_entry = Some(residue_entry);
                    if self.mode == ExecutionMode::Fixed9669 {
                        entry.status = MrfResponsibilityStatus::BlockedDeleteLegacyAmbiguous;
                    }
                }
                Ok(
                    DeleteRecoveryOutcome::AdoptedAndSettled { .. }
                    | DeleteRecoveryOutcome::MultiReceiptAdoptedAndSettled { .. },
                ) => {
                    entry.status = MrfResponsibilityStatus::Converged;
                    entry.drive_slot = None;
                    entry.residue_entry = None;
                }
                Ok(_) | Err(_) => {}
            }
        }
        if mutated {
            self.persist().await;
        }
        dispatched
    }

    async fn recheck(
        &mut self,
        cluster: &SimCluster,
        via_node: &str,
        bucket: &str,
        object: &str,
        version_id: Option<&str>,
        events: &mut StorageEventLog,
    ) -> Result<DeleteRecoveryOutcome, StoreError> {
        let deduplicate = self.mode != ExecutionMode::MutantUnparkedLoop;
        let outcome = cluster
            .recover_unversioned_delete_multi_receipt(
                via_node,
                bucket,
                object,
                None,
                AdoptCommitSelectionMode::PerCopyMatchingAuthority,
            )
            .await?;

        let mut changed = false;
        for entry in &mut self.entries {
            if entry.bucket == bucket
                && entry.object == object
                && entry.version_id.as_deref() == version_id
                && entry.status != MrfResponsibilityStatus::Converged
            {
                match &outcome {
                    DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous {
                        drive_slot,
                        residue_entry,
                    } => {
                        events.emit(
                            HealStorageRepairOpEvent {
                                op: "heal_storage_repair_op".to_string(),
                                result: "failed".to_string(),
                                source: HealEventSource::MrfObjectHeal,
                                bucket: entry.bucket.clone(),
                                object: entry.object.clone(),
                                version_id: entry.version_id.clone(),
                                reason: "DeleteRecoveryLegacyAmbiguous".to_string(),
                            },
                            deduplicate,
                        );
                        entry.drive_slot = Some(*drive_slot);
                        entry.residue_entry = Some(residue_entry.clone());
                        if self.mode == ExecutionMode::Fixed9669 {
                            entry.status = MrfResponsibilityStatus::BlockedDeleteLegacyAmbiguous;
                        }
                        changed = true;
                    }
                    DeleteRecoveryOutcome::AdoptedAndSettled { .. }
                    | DeleteRecoveryOutcome::MultiReceiptAdoptedAndSettled { .. } => {
                        entry.status = MrfResponsibilityStatus::Converged;
                        entry.drive_slot = None;
                        entry.residue_entry = None;
                        changed = true;
                    }
                    _ => {}
                }
            }
        }
        if changed {
            self.persist().await;
        }
        Ok(outcome)
    }
}

struct IncarnationHealRequest<'a> {
    via_node: &'a str,
    bucket: &'a str,
    object: &'a str,
    version_id: Option<&'a str>,
    expected_incarnation: u64,
    actual_incarnation: u64,
}

async fn heal_object_incarnation_fenced(
    cluster: &SimCluster,
    req: &IncarnationHealRequest<'_>,
    mode: ExecutionMode,
    events: &mut StorageEventLog,
) -> Result<DeleteRecoveryOutcome, StoreError> {
    if req.expected_incarnation != req.actual_incarnation {
        return Err(StoreError::Internal(format!(
            "bucket incarnation mismatch: expected {}, actual {}",
            req.expected_incarnation, req.actual_incarnation
        )));
    }
    if mode == ExecutionMode::MutantBackupLoss {
        purge_legacy_backup_and_receipts(cluster, req.bucket, req.object).await;
        return Ok(DeleteRecoveryOutcome::AdoptedAndSettled {
            superseded_drives_adopted: 0,
            rollback_backups_settled: 1,
        });
    }
    let deduplicate = mode != ExecutionMode::MutantUnparkedLoop;
    let outcome = cluster
        .recover_unversioned_delete_multi_receipt(
            req.via_node,
            req.bucket,
            req.object,
            None,
            AdoptCommitSelectionMode::PerCopyMatchingAuthority,
        )
        .await?;
    if matches!(
        outcome,
        DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous { .. }
    ) {
        events.emit(
            HealStorageRepairOpEvent {
                op: "heal_storage_repair_op".to_string(),
                result: "failed".to_string(),
                source: HealEventSource::IncarnationFencedHeal,
                bucket: req.bucket.to_string(),
                object: req.object.to_string(),
                version_id: req.version_id.map(str::to_string),
                reason: "DeleteRecoveryLegacyAmbiguous".to_string(),
            },
            deduplicate,
        );
    }
    Ok(outcome)
}

async fn purge_legacy_backup_and_receipts(cluster: &SimCluster, bucket: &str, key: &str) {
    let obj_dir = format!("{bucket}/{key}");
    for (node_id, drive_idx, _) in cluster.drive_slots() {
        let disk = &cluster.nodes[&node_id].disks[drive_idx];
        let _ = disk.remove_file(&format!("{obj_dir}/xl.meta.bkp")).await;
        let _ = disk
            .remove_file(&format!("{obj_dir}/{TXA_RECEIPT_FILE}"))
            .await;
        let _ = disk.fsync_dir(&obj_dir).await;
    }
}

async fn seed_12_drive_ec4_txa_and_txb_legacy_bkp(
    seed: u64,
    bucket: &str,
    key: &str,
    bkp_slot: usize,
) -> (SimCluster, String, DeleteReceipt) {
    let ec4_12 = TopologySpec::new("3x4", 3, 4);
    assert_eq!(ec4_12.total_drives, 12);
    assert_eq!(ec4_12.parity_shards, 4);
    assert_eq!(ec4_12.data_shards, 8);

    let cluster = SimCluster::new_with_config(
        ec4_12,
        seed,
        ClusterSimConfig {
            buggify_prob: 0.0,
            ..Default::default()
        },
    );
    let nodes = cluster.topology.node_ids();
    let put = cluster
        .put_object(
            &nodes[0],
            bucket,
            key,
            b"issue-9669-payload-12-drive-ec4",
            PutConditions::default(),
        )
        .await
        .expect("seed object on 12-drive EC:4 set");
    let del_gen = cluster
        .delete_object_unversioned_absence(&nodes[0], bucket, key)
        .await
        .expect("commit TxA delete on 12-drive EC:4 set");

    let txa_receipt = DeleteReceipt {
        receipt_id: "txa-commit-finished".to_string(),
        authority_peer: nodes[0].clone(),
        bucket: bucket.to_string(),
        key: key.to_string(),
        delete_generation: del_gen,
        target_version_id: Some(put.version_id.clone()),
        kind: DeleteReceiptKind::CommitAuthority,
    };
    let receipt_bytes = Bytes::from(serde_json::to_vec(&txa_receipt).unwrap());
    let obj_dir = format!("{bucket}/{key}");
    for (node_id, drive_idx, global_idx) in cluster.drive_slots() {
        let disk = &cluster.nodes[&node_id].disks[drive_idx];
        let receipt_path = format!("{obj_dir}/{TXA_RECEIPT_FILE}");
        disk.write_file(&receipt_path, receipt_bytes.clone())
            .await
            .expect("write TxA receipt");
        disk.fsync_file(&receipt_path)
            .await
            .expect("fsync TxA receipt");
        if global_idx == bkp_slot {
            let bkp_path = format!("{obj_dir}/xl.meta.bkp");
            disk.write_file(&bkp_path, Bytes::from_static(LEGACY_BKP_BYTES))
                .await
                .expect("plant TxB unjournaled xl.meta.bkp on 1/12 drive");
            disk.fsync_file(&bkp_path).await.expect("fsync TxB backup");
        }
        fsync_dir_chain(disk, &obj_dir)
            .await
            .expect("fsync key dir chain");
    }

    (cluster, put.version_id, txa_receipt)
}

async fn count_disk_artifacts(
    cluster: &SimCluster,
    bucket: &str,
    key: &str,
) -> (usize, usize, usize, Option<Vec<u8>>) {
    let obj_dir = format!("{bucket}/{key}");
    let mut xl_meta_count = 0usize;
    let mut txa_receipt_count = 0usize;
    let mut bkp_count = 0usize;
    let mut bkp_bytes = None;

    for (node_id, drive_idx, _) in cluster.drive_slots() {
        let disk = &cluster.nodes[&node_id].disks[drive_idx];
        if disk.read_file(&format!("{obj_dir}/xl.meta")).await.is_ok() {
            xl_meta_count += 1;
        }
        if disk
            .read_file(&format!("{obj_dir}/{TXA_RECEIPT_FILE}"))
            .await
            .is_ok()
        {
            txa_receipt_count += 1;
        }
        if let Ok(raw) = disk.read_file(&format!("{obj_dir}/xl.meta.bkp")).await {
            bkp_count += 1;
            bkp_bytes = Some(raw.to_vec());
        }
    }
    (xl_meta_count, txa_receipt_count, bkp_count, bkp_bytes)
}

#[derive(Debug)]
struct ScenarioExecutionResult {
    ops: u64,
    backup_and_receipts_preserved: bool,
    exact_recovery_legacy_ambiguous_no_slowdown: bool,
    background_requeue_stopped: bool,
    keyed_events_emitted_and_deduplicated: bool,
    parked_with_identity_and_risk_rejected: bool,
    no_redispatch_loop: bool,
    restart_reinspection_clean: bool,
    post_resolution_recheck_converged: bool,
    incarnation_mismatch_fenced: bool,
    violations: Vec<(&'static str, String)>,
}

async fn execute_issue_9669_run(seed: u64, mode: ExecutionMode) -> ScenarioExecutionResult {
    let rng = SimRng::from_seed(seed).fork("issue-9669");
    let bkp_slot = rng.gen_range_usize(12);
    let bucket = "bkt-9669";
    let key = "obj-9669";
    let mut ops = 0u64;
    let mut violations = Vec::new();

    let (cluster, version_id, txa_receipt) =
        seed_12_drive_ec4_txa_and_txb_legacy_bkp(seed ^ 0x9669, bucket, key, bkp_slot).await;
    ops += 2;

    let initial_counts = count_disk_artifacts(&cluster, bucket, key).await;
    if initial_counts != (0, 12, 1, Some(LEGACY_BKP_BYTES.to_vec())) {
        violations.push((
            "initial_state_mismatch",
            format!("unexpected initial 12-drive state: {initial_counts:?}"),
        ));
    }

    let mrf_disk = SimDiskIo::new("mrf-state-disk", rng.fork("mrf-disk"));
    let mut coordinator = DurableMrfCoordinator::open(mode, mrf_disk).await;
    let mut events = StorageEventLog::default();

    // 1. Exact-key recovery surfaces DeleteRecoveryLegacyAmbiguous (never SlowDown)
    //    and preserves both TxB xl.meta.bkp and all 12/12 TxA receipts.
    let exact_res = if mode == ExecutionMode::MutantUnparkedLoop {
        Err(StoreError::Internal("SlowDown".to_string()))
    } else if mode == ExecutionMode::MutantBackupLoss {
        purge_legacy_backup_and_receipts(&cluster, bucket, key).await;
        Ok(DeleteRecoveryOutcome::AdoptedAndSettled {
            superseded_drives_adopted: 0,
            rollback_backups_settled: 1,
        })
    } else {
        cluster
            .recover_unversioned_delete_multi_receipt(
                "n1",
                bucket,
                key,
                None,
                AdoptCommitSelectionMode::PerCopyMatchingAuthority,
            )
            .await
    };
    ops += 1;

    let exact_recovery_legacy_ambiguous_no_slowdown = match &exact_res {
        Ok(DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous {
            drive_slot,
            residue_entry,
        }) => *drive_slot == bkp_slot && residue_entry == "xl.meta.bkp",
        _ => false,
    };
    if !exact_recovery_legacy_ambiguous_no_slowdown {
        violations.push((
            "exact_recovery_not_legacy_ambiguous",
            format!("expected DeleteRecoveryLegacyAmbiguous(slot={bkp_slot}), got {exact_res:?}"),
        ));
    }

    // 2. Background DeleteRecoveryRuntime stops requeue cleanly without spinning.
    cluster.enqueue_delete_recovery_hint(bucket, key, txa_receipt.delete_generation, 0);
    let first_poll = cluster.poll_delete_recovery("n1", 0).await;
    let second_poll = cluster.poll_delete_recovery("n1", 5_000).await;
    let rt_metrics = cluster.delete_recovery_metrics();
    ops += 2;
    let background_requeue_stopped = matches!(
        first_poll.as_slice(),
        [DeleteRecoveryStepResult::ParkedUnadoptableConflict {
            bucket: b,
            key: k,
            outcome: DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous { drive_slot, residue_entry }
        }] if b == bucket && k == key && *drive_slot == bkp_slot && residue_entry == "xl.meta.bkp"
    ) && second_poll.is_empty()
        && rt_metrics.pending_keys == 0
        && rt_metrics.unadoptable_conflicts_parked == 1
        && rt_metrics.failed_spins == 0
        && mode != ExecutionMode::MutantUnparkedLoop;
    if !background_requeue_stopped {
        violations.push((
            "background_requeue_not_stopped",
            format!("poll1={first_poll:?}, poll2={second_poll:?}, metrics={rt_metrics:?}"),
        ));
    }

    // 3. Incarnation-fenced object heal emits keyed heal_storage_repair_op (result=failed)
    //    with bucket/object/version_id and suppresses repeats; incarnation mismatch fails closed.
    let incarnation = 7u64;
    let mismatch = heal_object_incarnation_fenced(
        &cluster,
        &IncarnationHealRequest {
            via_node: "n1",
            bucket,
            object: key,
            version_id: Some(&version_id),
            expected_incarnation: incarnation,
            actual_incarnation: incarnation + 1,
        },
        mode,
        &mut events,
    )
    .await;
    let incarnation_mismatch_fenced = mismatch.is_err();
    for _ in 0..5 {
        let _ = heal_object_incarnation_fenced(
            &cluster,
            &IncarnationHealRequest {
                via_node: "n1",
                bucket,
                object: key,
                version_id: Some(&version_id),
                expected_incarnation: incarnation,
                actual_incarnation: incarnation,
            },
            mode,
            &mut events,
        )
        .await;
        ops += 1;
    }

    // 4. Durable MRF partial-write responsibility parks in blocked_delete_legacy_ambiguous,
    //    exposes key identity in listing, rejects risk acceptance, emits deduplicated keyed
    //    heal_storage_repair_op, and stops re-dispatching repeated failing tasks.
    coordinator
        .enqueue_partial_write(
            "mrf-pw-9669",
            bucket,
            key,
            Some(version_id.clone()),
            incarnation,
        )
        .await;
    let initial_dispatch = coordinator.step_worker(&cluster, "n1", &mut events).await;
    let mut later_dispatches = 0usize;
    for _ in 0..15 {
        later_dispatches += coordinator.step_worker(&cluster, "n1", &mut events).await;
        ops += 1;
    }

    let listed = coordinator.list_responsibilities();
    let risk_res = coordinator.accept_risk("mrf-pw-9669").await;
    let listed_after_risk = coordinator.list_responsibilities();

    let parked_with_identity_and_risk_rejected = listed.len() == 1
        && listed[0].status == "blocked_delete_legacy_ambiguous"
        && listed[0].bucket == bucket
        && listed[0].object == key
        && listed[0].version_id.as_deref() == Some(version_id.as_str())
        && listed[0].drive_slot == Some(bkp_slot)
        && listed[0].residue_entry.as_deref() == Some("xl.meta.bkp")
        && risk_res
            == Err(MrfActionError::RiskAcceptanceRejected {
                id: "mrf-pw-9669".to_string(),
                state: "blocked_delete_legacy_ambiguous",
            })
        && listed_after_risk == listed;
    if !parked_with_identity_and_risk_rejected {
        violations.push((
            "mrf_parking_or_risk_rejection_failed",
            format!("listed={listed:?}, risk_res={risk_res:?}"),
        ));
    }

    let no_redispatch_loop = initial_dispatch == 1
        && later_dispatches == 0
        && listed.first().is_some_and(|e| e.dispatch_count == 1);
    if !no_redispatch_loop {
        violations.push((
            "unparked_mrf_loop",
            format!("initial_dispatch={initial_dispatch}, later_dispatches={later_dispatches}"),
        ));
    }

    let inc_events = events.failed_events_for_source(HealEventSource::IncarnationFencedHeal);
    let mrf_events = events.failed_events_for_source(HealEventSource::MrfObjectHeal);
    let keyed_events_emitted_and_deduplicated = inc_events.len() == 1
        && mrf_events.len() == 1
        && inc_events[0].bucket == bucket
        && inc_events[0].object == key
        && inc_events[0].version_id.as_deref() == Some(version_id.as_str())
        && mrf_events[0].bucket == bucket
        && mrf_events[0].object == key
        && mrf_events[0].version_id.as_deref() == Some(version_id.as_str())
        && events.suppressed_repeats >= 4;
    if !keyed_events_emitted_and_deduplicated {
        violations.push((
            "duplicate_or_missing_repair_op_event",
            format!(
                "inc_events={}, mrf_events={}, suppressed={}",
                inc_events.len(),
                mrf_events.len(),
                events.suppressed_repeats
            ),
        ));
    }

    let counts_before_restart = count_disk_artifacts(&cluster, bucket, key).await;
    let backup_and_receipts_preserved =
        counts_before_restart == (0, 12, 1, Some(LEGACY_BKP_BYTES.to_vec()));
    if !backup_and_receipts_preserved {
        violations.push((
            "ambiguous_backup_or_txa_receipts_lost",
            format!("counts={counts_before_restart:?}"),
        ));
    }

    // 5. Simulate full crash/restart and re-inspection while residue is still present.
    for env in cluster.nodes.values() {
        for disk in &env.disks {
            disk.crash_and_reboot();
        }
    }
    coordinator.disk.crash_and_reboot();
    let mut restarted_coordinator =
        DurableMrfCoordinator::open(mode, coordinator.disk.clone()).await;
    events.clear_dedup_epoch();
    let reinspect_res = restarted_coordinator
        .recheck(&cluster, "n1", bucket, key, Some(&version_id), &mut events)
        .await;
    let reinspect_repeat_res = restarted_coordinator
        .recheck(&cluster, "n1", bucket, key, Some(&version_id), &mut events)
        .await;
    let post_restart_dispatch = restarted_coordinator
        .step_worker(&cluster, "n1", &mut events)
        .await;
    let post_restart_counts = count_disk_artifacts(&cluster, bucket, key).await;
    let post_restart_listed = restarted_coordinator.list_responsibilities();
    ops += 3;

    let restart_reinspection_clean = matches!(
        (&reinspect_res, &reinspect_repeat_res),
        (
            Ok(DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous { .. }),
            Ok(DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous { .. }),
        )
    ) && post_restart_dispatch == 0
        && post_restart_counts == (0, 12, 1, Some(LEGACY_BKP_BYTES.to_vec()))
        && post_restart_listed.len() == 1
        && post_restart_listed[0].status == "blocked_delete_legacy_ambiguous"
        && events
            .failed_events_for_source(HealEventSource::MrfObjectHeal)
            .len()
            == 2;
    if !restart_reinspection_clean {
        violations.push((
            "restart_reinspection_failed",
            format!(
                "reinspect={reinspect_res:?}, dispatch={post_restart_dispatch}, counts={post_restart_counts:?}"
            ),
        ));
    }

    // 6. Operator resolves ambiguous residue on the 1/12 drive and invokes `recheck` ->
    //    TxA receipts settle across all 12 drives, MRF converges, and DeleteBucket succeeds.
    let (bkp_node, bkp_drive, _) = cluster
        .drive_slots()
        .into_iter()
        .find(|(_, _, global_idx)| *global_idx == bkp_slot)
        .expect("locate 1/12 backup drive slot");
    let obj_dir = format!("{bucket}/{key}");
    let bkp_disk = &cluster.nodes[&bkp_node].disks[bkp_drive];
    let _ = bkp_disk
        .remove_file(&format!("{obj_dir}/xl.meta.bkp"))
        .await;
    let _ = bkp_disk.fsync_dir(&obj_dir).await;

    let recheck_after_resolve = restarted_coordinator
        .recheck(&cluster, "n1", bucket, key, Some(&version_id), &mut events)
        .await;
    let final_listed = restarted_coordinator.list_responsibilities();
    let final_counts = count_disk_artifacts(&cluster, bucket, key).await;
    let delete_bucket_res = cluster.delete_bucket("n1", bucket).await;
    ops += 2;

    // Verify convergence persists across another crash/reboot.
    restarted_coordinator.disk.crash_and_reboot();
    let post_converge_reloaded =
        DurableMrfCoordinator::open(mode, restarted_coordinator.disk.clone()).await;
    let post_resolution_recheck_converged = matches!(
        recheck_after_resolve,
        Ok(DeleteRecoveryOutcome::MultiReceiptAdoptedAndSettled {
            receipts_cleaned: 12,
            ..
        } | DeleteRecoveryOutcome::AdoptedAndSettled { .. })
    ) && final_listed.is_empty()
        && post_converge_reloaded.list_responsibilities().is_empty()
        && final_counts == (0, 0, 0, None)
        && delete_bucket_res == Ok(DeleteBucketOutcome::Deleted);
    if !post_resolution_recheck_converged {
        violations.push((
            "post_resolution_recheck_did_not_converge",
            format!(
                "recheck={recheck_after_resolve:?}, listed={final_listed:?}, counts={final_counts:?}, delete_bucket={delete_bucket_res:?}"
            ),
        ));
    }

    ScenarioExecutionResult {
        ops,
        backup_and_receipts_preserved,
        exact_recovery_legacy_ambiguous_no_slowdown,
        background_requeue_stopped,
        keyed_events_emitted_and_deduplicated,
        parked_with_identity_and_risk_rejected,
        no_redispatch_loop,
        restart_reinspection_clean,
        post_resolution_recheck_converged,
        incarnation_mismatch_fenced,
        violations,
    }
}

/// G25. Deterministic DST scenario modeling `rustfs/rustfs#9669`:
/// 12-drive EC:4 finished delete (`TxA CommitFinished`, 12/12 receipts, 0/12 `xl.meta`)
/// coexisting with an unjournaled legacy backup (`TxB LegacyAmbiguous xl.meta.bkp` on
/// 1/12 drives, absent on 11/12).
pub(crate) async fn run_delete_legacy_ambiguous_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let fixed = execute_issue_9669_run(seed, ExecutionMode::Fixed9669).await;
    let mutant_loop =
        execute_issue_9669_run(seed ^ 0xBAD1, ExecutionMode::MutantUnparkedLoop).await;
    let mutant_loss = execute_issue_9669_run(seed ^ 0xBAD2, ExecutionMode::MutantBackupLoss).await;

    let loop_detected = !mutant_loop.no_redispatch_loop
        && !mutant_loop.background_requeue_stopped
        && !mutant_loop.keyed_events_emitted_and_deduplicated
        && !mutant_loop.violations.is_empty();
    let backup_loss_detected = !mutant_loss.backup_and_receipts_preserved
        && !mutant_loss.parked_with_identity_and_risk_rejected
        && !mutant_loss.violations.is_empty();
    let mutants_detected = loop_detected && backup_loss_detected;

    probes.always(
        "delete_legacy_ambiguous.txa_receipts_and_txb_backup_preserved",
        fixed.backup_and_receipts_preserved,
        json!({"preserved": fixed.backup_and_receipts_preserved}),
    );
    probes.always(
        "delete_legacy_ambiguous.exact_recovery_surfaces_legacy_ambiguous_and_stops_requeue",
        fixed.exact_recovery_legacy_ambiguous_no_slowdown && fixed.background_requeue_stopped,
        json!({
            "exact_recovery": fixed.exact_recovery_legacy_ambiguous_no_slowdown,
            "requeue_stopped": fixed.background_requeue_stopped,
        }),
    );
    probes.always(
        "delete_legacy_ambiguous.keyed_heal_storage_repair_op_emitted_and_deduplicated",
        fixed.keyed_events_emitted_and_deduplicated && fixed.incarnation_mismatch_fenced,
        json!({
            "deduplicated": fixed.keyed_events_emitted_and_deduplicated,
            "incarnation_fenced": fixed.incarnation_mismatch_fenced,
        }),
    );
    probes.always(
        "delete_legacy_ambiguous.mrf_parked_rejects_risk_acceptance_and_stops_redispatch",
        fixed.parked_with_identity_and_risk_rejected && fixed.no_redispatch_loop,
        json!({
            "parked_and_risk_rejected": fixed.parked_with_identity_and_risk_rejected,
            "no_redispatch": fixed.no_redispatch_loop,
        }),
    );
    probes.always(
        "delete_legacy_ambiguous.restart_reinspect_and_post_resolution_recheck_converge",
        fixed.restart_reinspection_clean && fixed.post_resolution_recheck_converged,
        json!({
            "restart_reinspect": fixed.restart_reinspection_clean,
            "recheck_converged": fixed.post_resolution_recheck_converged,
        }),
    );
    probes.always(
        "delete_legacy_ambiguous.mutants_unparked_loop_and_backup_loss_rejected",
        mutants_detected,
        json!({
            "loop_detected": loop_detected,
            "backup_loss_detected": backup_loss_detected,
        }),
    );

    for (invariant, detail) in &fixed.violations {
        oracle.record_violation(*invariant, "bkt-9669/obj-9669", detail.clone());
    }
    if !mutants_detected {
        oracle.record_violation(
            "delete_legacy_ambiguous_mutant_sensitivity",
            "bkt-9669/obj-9669",
            format!(
                "mutant checks insensitive: loop_detected={loop_detected}, backup_loss_detected={backup_loss_detected}"
            ),
        );
    }

    trace.push(format!(
        "delete_legacy_ambiguous:campaign={}:preserved={}:requeue_stopped={}:dedup={}:parked={}:restart={}:converged={}:mutants={mutants_detected}",
        topology.name,
        fixed.backup_and_receipts_preserved,
        fixed.background_requeue_stopped,
        fixed.keyed_events_emitted_and_deduplicated,
        fixed.parked_with_identity_and_risk_rejected,
        fixed.restart_reinspection_clean,
        fixed.post_resolution_recheck_converged
    ));

    fixed.ops + mutant_loop.ops + mutant_loss.ops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn txa_committed_delete_and_txb_legacy_bkp_preserve_backup_and_park_mrf() {
        let res = execute_issue_9669_run(9669, ExecutionMode::Fixed9669).await;
        assert!(
            res.violations.is_empty(),
            "unexpected violations: {:?}",
            res.violations
        );
        assert!(res.backup_and_receipts_preserved);
        assert!(res.exact_recovery_legacy_ambiguous_no_slowdown);
        assert!(res.background_requeue_stopped);
        assert!(res.keyed_events_emitted_and_deduplicated);
        assert!(res.parked_with_identity_and_risk_rejected);
        assert!(res.no_redispatch_loop);
    }

    #[tokio::test]
    async fn restart_reinspection_and_operator_resolution_recheck_converge() {
        let res = execute_issue_9669_run(19669, ExecutionMode::Fixed9669).await;
        assert!(
            res.violations.is_empty(),
            "unexpected violations: {:?}",
            res.violations
        );
        assert!(res.restart_reinspection_clean);
        assert!(res.post_resolution_recheck_converged);
        assert!(res.incarnation_mismatch_fenced);
    }

    #[tokio::test]
    async fn mutant_unparked_mrf_loop_violates_invariants() {
        let res = execute_issue_9669_run(9669, ExecutionMode::MutantUnparkedLoop).await;
        assert!(!res.no_redispatch_loop);
        assert!(!res.background_requeue_stopped);
        assert!(!res.keyed_events_emitted_and_deduplicated);
        assert!(
            res.violations
                .iter()
                .any(|(inv, _)| *inv == "unparked_mrf_loop"),
            "expected unparked_mrf_loop violation, got {:?}",
            res.violations
        );
        assert!(
            res.violations
                .iter()
                .any(|(inv, _)| *inv == "duplicate_or_missing_repair_op_event"),
            "expected duplicate repair op violation, got {:?}",
            res.violations
        );
    }

    #[tokio::test]
    async fn mutant_backup_loss_and_risk_acceptance_violate_invariants() {
        let res = execute_issue_9669_run(9669, ExecutionMode::MutantBackupLoss).await;
        assert!(!res.backup_and_receipts_preserved);
        assert!(!res.parked_with_identity_and_risk_rejected);
        assert!(
            res.violations
                .iter()
                .any(|(inv, _)| *inv == "ambiguous_backup_or_txa_receipts_lost"),
            "expected ambiguous_backup_or_txa_receipts_lost violation, got {:?}",
            res.violations
        );
        assert!(
            res.violations
                .iter()
                .any(|(inv, _)| *inv == "mrf_parking_or_risk_rejection_failed"),
            "expected mrf_parking_or_risk_rejection_failed violation, got {:?}",
            res.violations
        );
    }

    #[tokio::test]
    async fn incarnation_mismatch_fails_closed_without_mutating_backup() {
        let bucket = "bkt-inc";
        let key = "obj-inc";
        let bkp_slot = 5usize;
        let (cluster, version_id, _) =
            seed_12_drive_ec4_txa_and_txb_legacy_bkp(96_691, bucket, key, bkp_slot).await;
        let mut events = StorageEventLog::default();
        let err = heal_object_incarnation_fenced(
            &cluster,
            &IncarnationHealRequest {
                via_node: "n1",
                bucket,
                object: key,
                version_id: Some(&version_id),
                expected_incarnation: 10,
                actual_incarnation: 11,
            },
            ExecutionMode::Fixed9669,
            &mut events,
        )
        .await;
        assert!(err.is_err());
        assert!(events.emitted.is_empty());
        assert_eq!(
            count_disk_artifacts(&cluster, bucket, key).await,
            (0, 12, 1, Some(LEGACY_BKP_BYTES.to_vec()))
        );
    }
}
