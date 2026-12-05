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

//! Simulated RustFS Erasure-Coded Storage Engine (`SimECStore`) built purely
//! over [`rustfs_dst_runtime`] traits (`Clock`, `RngSource`, `Network`, `DiskIo`).
//!
//! Faithfully models:
//! - RustFS `xl.meta` atomic two-phase commit (`tmp` -> `part` rename ->
//!   `xl.meta.bkp` -> atomic `xl.meta` rename -> `fsync_dir`)
//! - Strict quorum intersection (`W + R > N`, never serving stale generations)
//! - GF(2^8) Reed-Solomon encoding, bitrot detection via SHA-256, and online healing
//! - Distributed quorum locking via [`QuorumLockClient`]
//! - Multipart upload staging, atomic commit, and abort cleanup
//! - Commit crash points ([`CrashPoint`]) and two-stage [`Buggify`] injection

use crate::erasure::{encode, reconstruct, sha256_hex};
use crate::lock::{
    DEFAULT_MAX_LEASE_TTL_MS, METHOD_LOCK_ACQUIRE, METHOD_LOCK_CONFIRM, METHOD_LOCK_RELEASE,
    NodeLockService, QuorumLockClient,
};
use crate::topology::TopologySpec;
use async_trait::async_trait;
use bytes::Bytes;
use rustfs_dst_faults::buggify::Buggify;
use rustfs_dst_faults::crash::{CrashPoint, CrashRegistry};
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::SimNodeEnv;
use rustfs_dst_runtime::clock::{Clock, SimClock};
use rustfs_dst_runtime::disk::{
    DiskError, DiskIo, DiskIoMetrics, DiskPerfConfig, SimDiskIo, current_io_class, with_io_class,
};
use rustfs_dst_runtime::network::{NetError, Network, RpcFrame, RpcHandler, SimNetwork};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;

const METHOD_DISK_STAGE: &str = "rustfs.disk.StageShard";
const METHOD_DISK_COMMIT: &str = "rustfs.disk.CommitShard";
const METHOD_DISK_ROLLBACK: &str = "rustfs.disk.RollbackMeta";
const METHOD_DISK_RECLAIM_DELETED: &str = "rustfs.disk.ReclaimDeleted";
const METHOD_DISK_READ: &str = "rustfs.disk.ReadShard";
const METHOD_DISK_LIST_BUCKET: &str = "rustfs.disk.ListBucket";
const METHOD_DISK_HEAL_WRITE: &str = "rustfs.disk.HealWrite";
const METHOD_DISK_STAGE_PART: &str = "rustfs.disk.StagePart";
const METHOD_DISK_READ_PART: &str = "rustfs.disk.ReadPart";
const METHOD_DISK_CLEANUP_MP: &str = "rustfs.disk.CleanupMultipart";
const METHOD_DISK_CLEANUP_PART: &str = "rustfs.disk.CleanupPart";
const METHOD_DISK_SWEEP_TMP: &str = "rustfs.disk.SweepTmp";
const METHOD_DISK_ABSENCE_DELETE: &str = "rustfs.disk.AbsenceDelete";
const METHOD_DISK_INSPECT_KEY_DIR: &str = "rustfs.disk.InspectKeyDir";
const METHOD_DISK_SETTLE_ABSENCE: &str = "rustfs.disk.SettleAbsence";
const METHOD_DISK_RECLAIM_ROLLBACK: &str = "rustfs.disk.ReclaimRollback";
const METHOD_DISK_DELETE_BUCKET: &str = "rustfs.disk.DeleteBucket";

/// Explicitly fsync `dir` and every ancestor directory up to the drive root `""`
/// so newly created directory hierarchies survive abrupt power loss under strict
/// POSIX directory durability semantics.
pub(crate) async fn fsync_dir_chain(disk: &SimDiskIo, dir: &str) -> Result<(), DiskError> {
    let mut current = dir.trim_matches('/');
    loop {
        disk.fsync_dir(current).await?;
        if current.is_empty() {
            break;
        }
        current = match current.rfind('/') {
            Some(idx) => &current[..idx],
            None => "",
        };
    }
    Ok(())
}

type ShardReadEntry = (usize, XlMeta, Option<Vec<u8>>);

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum StoreError {
    #[error("object not found: {0}")]
    NotFound(String),
    #[error("write quorum not met: acked {acked}, need {required}")]
    WriteQuorumNotMet { acked: usize, required: usize },
    #[error("read quorum not met: healthy {healthy}, need {required}")]
    ReadQuorumNotMet { healthy: usize, required: usize },
    #[error("unrecoverable bitrot: healthy {healthy}, need {required}, corrupted {corrupted}")]
    UnrecoverableBitrot {
        healthy: usize,
        required: usize,
        corrupted: usize,
    },
    #[error("write outcome indeterminate (reply dropped after remote apply) at gen {generation}")]
    Indeterminate { generation: u64, version_id: String },
    #[error("precondition failed (If-Match / If-None-Match mismatch)")]
    PreconditionFailed,
    #[error("invalid range start={start} end={end} len={len}")]
    InvalidRange {
        start: usize,
        end: usize,
        len: usize,
    },
    #[error("distributed lock unavailable: {0}")]
    LockUnavailable(String),
    #[error("multipart upload not found: {0}")]
    UploadNotFound(String),
    #[error("internal storage error: {0}")]
    Internal(String),
}

/// On-disk `xl.meta` descriptor modeled after RustFS's `rustfs-filemeta::FileInfo`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct XlMeta {
    pub bucket: String,
    pub key: String,
    pub version_id: String,
    pub generation: u64,
    #[serde(default)]
    pub fence_token: u64,
    pub is_delete_marker: bool,
    pub orig_len: usize,
    pub payload_sha256: String,
    pub shard_index: usize,
    pub shard_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutResult {
    pub generation: u64,
    pub version_id: String,
    pub payload_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetResult {
    pub generation: u64,
    pub version_id: String,
    pub payload: Vec<u8>,
    pub payload_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadResult {
    pub generation: u64,
    pub version_id: String,
    pub payload_sha256: String,
    pub orig_len: usize,
}

/// Range GET that exists only after a successful reconstruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RangeGet {
    pub status: u16,
    pub body: Vec<u8>,
    pub total_len: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedObject {
    pub key: String,
    pub generation: u64,
    pub version_id: String,
    pub payload_sha256: String,
}

/// Structured write rollback backup persisted at `<bucket>/<key>/<rollback_dir>/xl.meta.bkp`
/// during an overwrite so crash/partition recovery can distinguish pure write rollback backups
/// from unknown legacy residue.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackBackupMeta {
    pub bucket: String,
    pub key: String,
    pub old_data_dir: String,
    pub old_generation: u64,
    pub new_data_dir: String,
    pub new_generation: u64,
    pub is_pure_write_rollback: bool,
}

/// Classification produced by unversioned delete recovery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeleteRecoveryOutcome {
    /// Strictly older superseded lagging null generations and/or pure write rollback backups
    /// were adopted and settled cleanly across all drives.
    AdoptedAndSettled {
        superseded_drives_adopted: usize,
        rollback_backups_settled: usize,
    },
    /// A drive holds a strictly newer (or unproven concurrent) live generation that cannot be
    /// removed by an older delete.
    BlockedDeleteGenerationConflict {
        conflicting_generation: u64,
        delete_generation: u64,
    },
    /// Unknown non-rollback legacy residue remains on a drive when quorum is absent; fail closed.
    DeleteRecoveryLegacyAmbiguous {
        drive_slot: usize,
        residue_entry: String,
    },
}

/// Result of `SimCluster::delete_bucket`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeleteBucketOutcome {
    Deleted,
    BucketNotEmpty {
        drive_slot: usize,
        remaining: Vec<String>,
    },
}

#[derive(Clone, Debug, Default)]
pub struct PutConditions {
    pub if_match_sha256: Option<String>,
    pub if_none_match_any: bool,
    /// Specific `If-None-Match` etag. Quotes are ignored. `"*"` matches any live object.
    pub if_none_match_etag: Option<String>,
}

/// Strip whitespace and optional S3 double quotes from an ETag.
pub fn etag_bare(raw: &str) -> &str {
    raw.trim().trim_matches('"')
}

/// User metadata carried beside an object. Conditional GET must return it for
/// both inline and non-inline objects (rustfs/rustfs#9136).
#[derive(Clone, Debug, Default)]
pub struct InlineObjectMeta {
    pub user_metadata: BTreeMap<String, String>,
    pub inline: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConditionalRead {
    Ok { metadata: BTreeMap<String, String> },
    NotModified { metadata: BTreeMap<String, String> },
    Failed,
}

/// Evaluate conditional GET headers. A 304 keeps user metadata, including inline objects.
pub fn conditional_read(
    etag: &str,
    meta: &InlineObjectMeta,
    if_none_match: Option<&str>,
    if_match: Option<&str>,
) -> ConditionalRead {
    if let Some(expected) = if_match
        && etag_bare(expected) != etag
    {
        return ConditionalRead::Failed;
    }
    if let Some(presented) = if_none_match {
        let bare = etag_bare(presented);
        if bare == "*" || bare == etag {
            return ConditionalRead::NotModified {
                metadata: meta.user_metadata.clone(),
            };
        }
    }
    // `inline` does not change the metadata that a 200 or 304 returns.
    let _ = meta.inline;
    ConditionalRead::Ok {
        metadata: meta.user_metadata.clone(),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CommitShardReq {
    drive_idx: usize,
    tx_id: String,
    #[serde(default)]
    fence_token: u64,
    meta: XlMeta,
    shard_bytes: Vec<u8>,
    is_multipart_commit: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RollbackMetaReq {
    drive_idx: usize,
    bucket: String,
    key: String,
    failed_generation: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReclaimDeletedReq {
    drive_idx: usize,
    bucket: String,
    key: String,
    delete_generation: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReadShardReq {
    drive_idx: usize,
    bucket: String,
    key: String,
    include_data: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum ReadShardResp {
    NotFound,
    /// `xl.meta` exists on an online drive but failed CRC/JSON decode (`rustfs#5837`).
    CorruptMeta,
    Found {
        meta: XlMeta,
        shard_bytes: Option<Vec<u8>>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ListBucketReq {
    drive_idx: usize,
    bucket: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ListBucketResp {
    metas: Vec<XlMeta>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct HealWriteReq {
    drive_idx: usize,
    meta: XlMeta,
    shard_bytes: Vec<u8>,
    /// True when the cluster verified all drives and proved any higher local
    /// generation is an unrecoverable uncommitted orphan (< data_shards).
    force_overwrite_orphan: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StagePartReq {
    drive_idx: usize,
    upload_id: String,
    part_number: u32,
    attempt_id: String,
    part_etag: String,
    shard_sha256: String,
    shard_bytes: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PartOnDiskMeta {
    part_etag: String,
    shard_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReadPartResp {
    part_etag: String,
    shard_sha256: String,
    shard_bytes: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReadPartReq {
    drive_idx: usize,
    upload_id: String,
    part_number: u32,
    attempt_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CleanupMultipartReq {
    drive_idx: usize,
    upload_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CleanupPartReq {
    drive_idx: usize,
    upload_id: String,
    part_number: u32,
    attempt_id: String,
}

fn multipart_part_path(upload_id: &str, part_number: u32, attempt_id: &str) -> String {
    format!(".rustfs.sys/multipart/{upload_id}/part.{part_number}.{attempt_id}")
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SweepTmpReq {
    drive_idx: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AbsenceDeleteReq {
    drive_idx: usize,
    bucket: String,
    key: String,
    delete_generation: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct InspectKeyDirReq {
    drive_idx: usize,
    bucket: String,
    key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct InspectKeyDirResp {
    dir_exists: bool,
    meta: Option<XlMeta>,
    corrupt_meta: bool,
    flat_bkp_meta: Option<XlMeta>,
    rollback_backups: Vec<(String, RollbackBackupMeta)>,
    other_entries: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SettleAbsenceReq {
    drive_idx: usize,
    bucket: String,
    key: String,
    delete_generation: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SettleAbsenceResp {
    adopted_superseded_meta: bool,
    settled_rollback_backups: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReclaimRollbackReq {
    drive_idx: usize,
    bucket: String,
    key: String,
    quorum_generation: u64,
    quorum_data_dir: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReclaimRollbackResp {
    reclaimed_backups: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DeleteBucketReq {
    drive_idx: usize,
    bucket: String,
    dry_run: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DeleteBucketResp {
    remaining: Vec<String>,
}

/// Combined per-node RPC router hosting local drives and local lock table.
struct NodeRpcServer {
    node_id: String,
    disks: Vec<Arc<SimDiskIo>>,
    locks: NodeLockService,
    crashes: CrashRegistry,
    buggify: Buggify,
    probes: ProbeRegistry,
}

impl NodeRpcServer {
    fn disk(&self, idx: usize) -> Result<&Arc<SimDiskIo>, NetError> {
        self.disks
            .get(idx)
            .ok_or_else(|| NetError::Io(format!("invalid drive_idx {idx}")))
    }

    fn check_fence_and_gen(
        &self,
        full_key: &str,
        drive_idx: usize,
        req_fence: u64,
        req_gen: u64,
        existing_meta: &XlMeta,
    ) -> Result<(), NetError> {
        if req_fence > 0 && existing_meta.fence_token > 0 && req_fence <= existing_meta.fence_token
        {
            self.probes.reachable(
                "ecstore.stale_fence_rejected",
                json!({
                    "key": full_key,
                    "node": self.node_id,
                    "drive": drive_idx,
                    "req_fence": req_fence,
                    "existing_fence": existing_meta.fence_token,
                }),
            );
            return Err(NetError::Io(format!(
                "stale fence_token {} <= existing {}",
                req_fence, existing_meta.fence_token
            )));
        }
        if existing_meta.generation >= req_gen {
            return Err(NetError::Io(format!(
                "stale generation {} <= existing {}",
                req_gen, existing_meta.generation
            )));
        }
        Ok(())
    }

    async fn handle_stage(&self, req: CommitShardReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let full_key = format!("{}/{}", req.meta.bucket, req.meta.key);
        let tmp_dir = format!(".rustfs.sys/tmp/{}", req.tx_id);
        let tmp_part = format!("{tmp_dir}/part.1");
        let tmp_meta = format!("{tmp_dir}/xl.meta");
        let obj_dir = format!("{}/{}", req.meta.bucket, req.meta.key);
        let dst_meta = format!("{obj_dir}/xl.meta");

        let existing_meta = disk
            .read_file(&dst_meta)
            .await
            .ok()
            .and_then(|bytes| serde_json::from_slice::<XlMeta>(&bytes).ok());

        // Reject stale fence tokens and stale generations upfront on storage nodes.
        if let Some(ref existing) = existing_meta {
            self.check_fence_and_gen(
                &full_key,
                req.drive_idx,
                req.fence_token,
                req.meta.generation,
                existing,
            )?;
        }

        let meta_bytes =
            Bytes::from(serde_json::to_vec(&req.meta).map_err(|e| NetError::Io(e.to_string()))?);

        // Phase 1: Stage shard + xl.meta in `.rustfs.sys/tmp/<tx_id>` and fsync.
        disk.create_dir_all(&tmp_dir)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        if !req.meta.is_delete_marker {
            disk.write_file(&tmp_part, Bytes::from(req.shard_bytes))
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.fsync_file(&tmp_part)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
        }

        // ENOSPC-safe delete marker staging (#9461): when deleting on a 100%-full
        // drive, reclaim orphaned tmp space and (if still full) unlink the target
        // object's old data shard before writing the tiny delete-marker metadata.
        match disk.write_file(&tmp_meta, meta_bytes.clone()).await {
            Ok(()) => {}
            Err(DiskError::NoSpace) if req.meta.is_delete_marker => {
                if let Ok(entries) = disk.list_dir(".rustfs.sys/tmp").await {
                    for entry in entries {
                        if entry != req.tx_id {
                            let _ = disk
                                .remove_dir_all(&format!(".rustfs.sys/tmp/{entry}"))
                                .await;
                        }
                    }
                    let _ = disk.fsync_dir(".rustfs.sys/tmp").await;
                }
                if matches!(
                    disk.write_file(&tmp_meta, meta_bytes.clone()).await,
                    Err(DiskError::NoSpace)
                ) {
                    if let Some(ref existing) = existing_meta
                        && !existing.is_delete_marker
                    {
                        let _ = disk
                            .remove_dir_all(&format!("{obj_dir}/{}", existing.version_id))
                            .await;
                        let _ = disk.fsync_dir(&obj_dir).await;
                    }
                    disk.write_file(&tmp_meta, meta_bytes)
                        .await
                        .map_err(|e| NetError::Io(e.to_string()))?;
                }
            }
            Err(e) => return Err(NetError::Io(e.to_string())),
        }

        disk.fsync_file(&tmp_meta)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        let _ = fsync_dir_chain(disk, &tmp_dir).await;

        // Crash window: MetaWriteAfterTmpBeforeRename (pre-commit).
        if self.crashes.take_if_armed_on_drive(
            CrashPoint::MetaWriteAfterTmpBeforeRename,
            &full_key,
            &self.node_id,
            req.drive_idx,
        ) {
            disk.crash_and_reboot();
            return Err(NetError::Io(
                "crash at MetaWriteAfterTmpBeforeRename".to_string(),
            ));
        }

        if req.is_multipart_commit
            && self.crashes.take_if_armed_on_drive(
                CrashPoint::MultipartBeforeCommitRename,
                &full_key,
                &self.node_id,
                req.drive_idx,
            )
        {
            disk.crash_and_reboot();
            return Err(NetError::Io(
                "crash at MultipartBeforeCommitRename".to_string(),
            ));
        }

        Ok(RpcFrame::new(METHOD_DISK_STAGE, Vec::new()))
    }

    async fn handle_commit(&self, req: CommitShardReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let full_key = format!("{}/{}", req.meta.bucket, req.meta.key);
        let tmp_dir = format!(".rustfs.sys/tmp/{}", req.tx_id);
        let tmp_part = format!("{tmp_dir}/part.1");
        let tmp_meta = format!("{tmp_dir}/xl.meta");
        let obj_dir = format!("{}/{}", req.meta.bucket, req.meta.key);
        let ver_dir = format!("{obj_dir}/{}", req.meta.version_id);
        let dst_part = format!("{ver_dir}/part.1");
        let dst_meta = format!("{obj_dir}/xl.meta");
        let bkp_meta = format!("{obj_dir}/xl.meta.bkp");

        // Reject stale fence tokens and stale generation writes on disk.
        if let Ok(existing_bytes) = disk.read_file(&dst_meta).await
            && let Ok(existing_meta) = serde_json::from_slice::<XlMeta>(&existing_bytes)
            && let Err(err) = self.check_fence_and_gen(
                &full_key,
                req.drive_idx,
                req.fence_token,
                req.meta.generation,
                &existing_meta,
            )
        {
            let _ = disk.remove_dir_all(&tmp_dir).await;
            return Err(err);
        }

        // Step 2: Publish staged data shard into versioned directory.
        disk.create_dir_all(&obj_dir)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        if !req.meta.is_delete_marker {
            disk.create_dir_all(&ver_dir)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.rename(&tmp_part, &dst_part)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.fsync_file(&dst_part)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.fsync_dir(&ver_dir)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
        }

        // Crash window: RenameAfterDataRename (pre-commit).
        if self.crashes.take_if_armed_on_drive(
            CrashPoint::RenameAfterDataRename,
            &full_key,
            &self.node_id,
            req.drive_idx,
        ) {
            disk.crash_and_reboot();
            return Err(NetError::Io("crash at RenameAfterDataRename".to_string()));
        }

        // Step 3: Write rollback backup `xl.meta.bkp` if an old version exists.
        if let Ok(old_meta) = disk.read_file(&dst_meta).await {
            match disk.write_file(&bkp_meta, old_meta).await {
                Ok(()) => {
                    disk.fsync_file(&bkp_meta)
                        .await
                        .map_err(|e| NetError::Io(e.to_string()))?;
                }
                Err(DiskError::NoSpace) if req.meta.is_delete_marker => {
                    // On a 100%-full drive, delete-marker commit proceeds without
                    // allocating an extra backup copy.
                }
                Err(e) => return Err(NetError::Io(e.to_string())),
            }
        }

        // Crash window: RenameAfterBackupBeforeMetaCommit (pre-commit).
        if self.crashes.take_if_armed_on_drive(
            CrashPoint::RenameAfterBackupBeforeMetaCommit,
            &full_key,
            &self.node_id,
            req.drive_idx,
        ) {
            disk.crash_and_reboot();
            return Err(NetError::Io(
                "crash at RenameAfterBackupBeforeMetaCommit".to_string(),
            ));
        }

        // Step 4: Atomic commit rename `tmp/xl.meta` -> `obj/xl.meta`.
        disk.rename(&tmp_meta, &dst_meta)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;

        // Crash window: RenameAfterMetaCommit (after volatile rename, before fsync_dir).
        if self.crashes.take_if_armed_on_drive(
            CrashPoint::RenameAfterMetaCommit,
            &full_key,
            &self.node_id,
            req.drive_idx,
        ) {
            disk.crash_and_reboot();
            return Err(NetError::Io("crash at RenameAfterMetaCommit".to_string()));
        }

        // Step 5: Seal commit durability with `fsync_file` + explicit parent `fsync_dir` chain.
        disk.fsync_file(&dst_meta)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        fsync_dir_chain(disk, &obj_dir)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;

        if req.is_multipart_commit
            && self.crashes.take_if_armed_on_drive(
                CrashPoint::MultipartAfterCommitBeforeCleanup,
                &full_key,
                &self.node_id,
                req.drive_idx,
            )
        {
            disk.crash_and_reboot();
            return Err(NetError::Io(
                "crash at MultipartAfterCommitBeforeCleanup".to_string(),
            ));
        }

        // Step 6: Clean up temp dir (unless buggify leaves an orphan for GC).
        let skip_tmp_cleanup = self
            .buggify
            .should_fire_with_prob("ecstore.skip_tmp_cleanup", 0.15);
        self.probes.sometimes(
            "ecstore.buggify_fired",
            skip_tmp_cleanup,
            json!({"site": "ecstore.skip_tmp_cleanup"}),
        );
        if !skip_tmp_cleanup {
            let _ = disk.remove_dir_all(&tmp_dir).await;
            let _ = disk.fsync_dir(".rustfs.sys/tmp").await;
        }
        let _ = disk.fsync_dir(&obj_dir).await;

        Ok(RpcFrame::new(METHOD_DISK_COMMIT, Vec::new()))
    }

    async fn handle_rollback(&self, req: RollbackMetaReq) -> Result<RpcFrame, NetError> {
        let delay_rollback = self
            .buggify
            .should_fire_with_prob("ecstore.delay_rollback_cleanup", 0.20);
        self.probes.sometimes(
            "ecstore.buggify_fired",
            delay_rollback,
            json!({"site": "ecstore.delay_rollback_cleanup"}),
        );
        if delay_rollback {
            tokio::task::yield_now().await;
        }

        let disk = self.disk(req.drive_idx)?;
        let obj_dir = format!("{}/{}", req.bucket, req.key);
        let dst_meta = format!("{obj_dir}/xl.meta");
        let bkp_meta = format!("{obj_dir}/xl.meta.bkp");

        if let Ok(cur_bytes) = disk.read_file(&dst_meta).await
            && let Ok(cur_meta) = serde_json::from_slice::<XlMeta>(&cur_bytes)
            && cur_meta.generation == req.failed_generation
        {
            if let Ok(bkp_bytes) = disk.read_file(&bkp_meta).await {
                let _ = disk.write_file(&dst_meta, bkp_bytes).await;
                let _ = disk.fsync_file(&dst_meta).await;
                let _ = disk.remove_file(&bkp_meta).await;
            } else {
                // Unconditionally remove `dst_meta` even when `failed_generation > 1`
                // on a drive that missed earlier generations ([D-03]).
                let _ = disk.remove_file(&dst_meta).await;
            }
            let _ = disk
                .remove_dir_all(&format!("{obj_dir}/{}", cur_meta.version_id))
                .await;
            let _ = disk.fsync_dir(&obj_dir).await;
        }
        Ok(RpcFrame::new(METHOD_DISK_ROLLBACK, Vec::new()))
    }

    async fn handle_reclaim_deleted(&self, req: ReclaimDeletedReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let obj_dir = format!("{}/{}", req.bucket, req.key);
        let dst_meta = format!("{obj_dir}/xl.meta");
        if let Ok(cur_bytes) = disk.read_file(&dst_meta).await
            && let Ok(cur_meta) = serde_json::from_slice::<XlMeta>(&cur_bytes)
            && cur_meta.is_delete_marker
            && cur_meta.generation >= req.delete_generation
            && let Ok(entries) = disk.list_dir(&obj_dir).await
        {
            for entry in entries {
                if entry != "xl.meta" {
                    let entry_path = format!("{obj_dir}/{entry}");
                    if disk.stat(&entry_path).await.is_ok_and(|s| s.is_dir) {
                        let _ = disk.remove_dir_all(&entry_path).await;
                    } else {
                        let _ = disk.remove_file(&entry_path).await;
                    }
                }
            }
            let _ = disk.fsync_dir(&obj_dir).await;
        }
        Ok(RpcFrame::new(METHOD_DISK_RECLAIM_DELETED, Vec::new()))
    }

    async fn handle_read(&self, req: ReadShardReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let dst_meta = format!("{}/{}/xl.meta", req.bucket, req.key);
        let resp = match disk.read_file(&dst_meta).await {
            Err(DiskError::NotFound(_)) => ReadShardResp::NotFound,
            Err(e) => return Err(NetError::Io(e.to_string())),
            Ok(bytes) => match serde_json::from_slice::<XlMeta>(&bytes) {
                Err(_) => ReadShardResp::CorruptMeta,
                Ok(meta) => {
                    let shard_bytes = if req.include_data && !meta.is_delete_marker {
                        let part_path =
                            format!("{}/{}/{}/part.1", req.bucket, req.key, meta.version_id);
                        match disk.read_file(&part_path).await {
                            Ok(b) => Some(b.to_vec()),
                            Err(_) => None,
                        }
                    } else {
                        None
                    };
                    ReadShardResp::Found { meta, shard_bytes }
                }
            },
        };
        let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
        Ok(RpcFrame::new(METHOD_DISK_READ, payload))
    }

    async fn handle_list_bucket(&self, req: ListBucketReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let keys = match disk.list_dir(&req.bucket).await {
            Ok(list) => list,
            Err(DiskError::NotFound(_)) => Vec::new(),
            Err(e) => return Err(NetError::Io(e.to_string())),
        };
        let mut metas = Vec::new();
        for key in keys {
            let meta_path = format!("{}/{key}/xl.meta", req.bucket);
            if let Ok(bytes) = disk.read_file(&meta_path).await
                && let Ok(meta) = serde_json::from_slice::<XlMeta>(&bytes)
            {
                metas.push(meta);
            }
        }
        let payload = serde_json::to_vec(&ListBucketResp { metas })
            .map_err(|e| NetError::Io(e.to_string()))?;
        Ok(RpcFrame::new(METHOD_DISK_LIST_BUCKET, payload))
    }

    async fn handle_heal_write(&self, req: HealWriteReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let obj_dir = format!("{}/{}", req.meta.bucket, req.meta.key);
        let ver_dir = format!("{obj_dir}/{}", req.meta.version_id);
        let dst_part = format!("{ver_dir}/part.1");
        let dst_meta = format!("{obj_dir}/xl.meta");

        // Never overwrite a strictly newer committed generation during heal
        // unless the cluster proved the local entry is an unrecoverable orphan.
        if !req.force_overwrite_orphan
            && let Ok(existing_bytes) = disk.read_file(&dst_meta).await
            && let Ok(existing_meta) = serde_json::from_slice::<XlMeta>(&existing_bytes)
            && existing_meta.generation > req.meta.generation
        {
            return Ok(RpcFrame::new(METHOD_DISK_HEAL_WRITE, Vec::new()));
        }

        disk.create_dir_all(&obj_dir)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        if !req.meta.is_delete_marker {
            disk.create_dir_all(&ver_dir)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.write_file(&dst_part, Bytes::from(req.shard_bytes))
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.fsync_file(&dst_part)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.fsync_dir(&ver_dir)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
        }
        let meta_bytes =
            Bytes::from(serde_json::to_vec(&req.meta).map_err(|e| NetError::Io(e.to_string()))?);
        disk.write_file(&dst_meta, meta_bytes)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        let full_key = format!("{}/{}", req.meta.bucket, req.meta.key);
        if self
            .crashes
            .take_if_armed(CrashPoint::HealWriteBeforeMetaFsync, &full_key)
        {
            disk.crash_and_reboot();
            return Err(NetError::NodeDown(
                "crash:HealWriteBeforeMetaFsync".to_string(),
            ));
        }
        disk.fsync_file(&dst_meta)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        fsync_dir_chain(disk, &obj_dir)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        Ok(RpcFrame::new(METHOD_DISK_HEAL_WRITE, Vec::new()))
    }

    async fn handle_stage_part(&self, req: StagePartReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let dir = format!(".rustfs.sys/multipart/{}", req.upload_id);
        let path = multipart_part_path(&req.upload_id, req.part_number, &req.attempt_id);
        let meta_path = format!("{path}.meta");
        let meta = PartOnDiskMeta {
            part_etag: req.part_etag,
            shard_sha256: req.shard_sha256,
        };
        let meta_bytes =
            Bytes::from(serde_json::to_vec(&meta).map_err(|e| NetError::Io(e.to_string()))?);
        disk.create_dir_all(&dir)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        disk.write_file(&path, Bytes::from(req.shard_bytes))
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        disk.fsync_file(&path)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        disk.write_file(&meta_path, meta_bytes)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        disk.fsync_file(&meta_path)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        fsync_dir_chain(disk, &dir)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        Ok(RpcFrame::new(METHOD_DISK_STAGE_PART, Vec::new()))
    }

    async fn handle_read_part(&self, req: ReadPartReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let path = multipart_part_path(&req.upload_id, req.part_number, &req.attempt_id);
        let meta_path = format!("{path}.meta");
        let meta_bytes = disk
            .read_file(&meta_path)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        let meta: PartOnDiskMeta = serde_json::from_slice(&meta_bytes)
            .map_err(|e| NetError::Io(format!("corrupt part meta: {e}")))?;
        let data = disk
            .read_file(&path)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        if sha256_hex(&data) != meta.shard_sha256 {
            return Err(NetError::Io("staged part checksum mismatch".to_string()));
        }
        let resp = ReadPartResp {
            part_etag: meta.part_etag,
            shard_sha256: meta.shard_sha256,
            shard_bytes: data.to_vec(),
        };
        let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
        Ok(RpcFrame::new(METHOD_DISK_READ_PART, payload))
    }

    async fn handle_cleanup_part(&self, req: CleanupPartReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let dir = format!(".rustfs.sys/multipart/{}", req.upload_id);
        let path = multipart_part_path(&req.upload_id, req.part_number, &req.attempt_id);
        let meta_path = format!("{path}.meta");
        let _ = disk.remove_file(&path).await;
        let _ = disk.remove_file(&meta_path).await;
        let _ = disk.fsync_dir(&dir).await;
        Ok(RpcFrame::new(METHOD_DISK_CLEANUP_PART, Vec::new()))
    }

    async fn handle_cleanup_mp(&self, req: CleanupMultipartReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let dir = format!(".rustfs.sys/multipart/{}", req.upload_id);
        let _ = disk.remove_dir_all(&dir).await;
        let _ = disk.fsync_dir(".rustfs.sys/multipart").await;
        Ok(RpcFrame::new(METHOD_DISK_CLEANUP_MP, Vec::new()))
    }

    async fn handle_sweep_tmp(&self, req: SweepTmpReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        if let Ok(entries) = disk.list_dir(".rustfs.sys/tmp").await {
            for entry in entries {
                let _ = disk
                    .remove_dir_all(&format!(".rustfs.sys/tmp/{entry}"))
                    .await;
            }
            let _ = disk.fsync_dir(".rustfs.sys/tmp").await;
        }
        Ok(RpcFrame::new(METHOD_DISK_SWEEP_TMP, Vec::new()))
    }

    async fn handle_absence_delete(&self, req: AbsenceDeleteReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let obj_dir = format!("{}/{}", req.bucket, req.key);
        let entries = match disk.list_dir(&obj_dir).await {
            Ok(entries) => entries,
            Err(DiskError::NotFound(_)) => {
                return Ok(RpcFrame::new(METHOD_DISK_ABSENCE_DELETE, Vec::new()));
            }
            Err(e) => return Err(NetError::Io(e.to_string())),
        };
        let _ = entries;
        let dst_meta = format!("{obj_dir}/xl.meta");
        if let Ok(raw) = disk.read_file(&dst_meta).await
            && let Ok(meta) = serde_json::from_slice::<XlMeta>(&raw)
        {
            if meta.generation >= req.delete_generation {
                return Err(NetError::Io(format!(
                    "stale absence delete_generation {} <= existing {}",
                    req.delete_generation, meta.generation
                )));
            }
            let _ = disk.remove_file(&dst_meta).await;
            if !meta.version_id.is_empty() {
                let _ = disk
                    .remove_dir_all(&format!("{obj_dir}/{}", meta.version_id))
                    .await;
            }
        }
        let flat_bkp = format!("{obj_dir}/xl.meta.bkp");
        if let Ok(raw) = disk.read_file(&flat_bkp).await
            && let Ok(bkp) = serde_json::from_slice::<XlMeta>(&raw)
            && bkp.generation < req.delete_generation
        {
            let _ = disk.remove_file(&flat_bkp).await;
            if !bkp.version_id.is_empty() {
                let _ = disk
                    .remove_dir_all(&format!("{obj_dir}/{}", bkp.version_id))
                    .await;
            }
        }
        let remaining = disk.list_dir(&obj_dir).await.unwrap_or_default();
        if remaining.is_empty() {
            let _ = disk.remove_dir_all(&obj_dir).await;
            let _ = disk.fsync_dir(&req.bucket).await;
        } else {
            let _ = disk.fsync_dir(&obj_dir).await;
        }
        Ok(RpcFrame::new(METHOD_DISK_ABSENCE_DELETE, Vec::new()))
    }

    async fn handle_inspect_key_dir(&self, req: InspectKeyDirReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let obj_dir = format!("{}/{}", req.bucket, req.key);
        let entries = match disk.list_dir(&obj_dir).await {
            Ok(entries) => entries,
            Err(DiskError::NotFound(_)) => {
                let resp = InspectKeyDirResp {
                    dir_exists: false,
                    meta: None,
                    corrupt_meta: false,
                    flat_bkp_meta: None,
                    rollback_backups: Vec::new(),
                    other_entries: Vec::new(),
                };
                let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
                return Ok(RpcFrame::new(METHOD_DISK_INSPECT_KEY_DIR, payload));
            }
            Err(e) => return Err(NetError::Io(e.to_string())),
        };

        let mut meta = None;
        let mut corrupt_meta = false;
        let mut flat_bkp_meta = None;
        let mut rollback_backups = Vec::new();
        let mut rollback_dirs = BTreeSet::new();
        let mut other_entries = Vec::new();

        if entries.iter().any(|e| e == "xl.meta") {
            match disk.read_file(&format!("{obj_dir}/xl.meta")).await {
                Ok(raw) => match serde_json::from_slice::<XlMeta>(&raw) {
                    Ok(m) => meta = Some(m),
                    Err(_) => corrupt_meta = true,
                },
                Err(e) => return Err(NetError::Io(e.to_string())),
            }
        }
        if entries.iter().any(|e| e == "xl.meta.bkp") {
            match disk.read_file(&format!("{obj_dir}/xl.meta.bkp")).await {
                Ok(raw) => match serde_json::from_slice::<XlMeta>(&raw) {
                    Ok(m) => flat_bkp_meta = Some(m),
                    Err(_) => other_entries.push("xl.meta.bkp".to_string()),
                },
                Err(e) => return Err(NetError::Io(e.to_string())),
            }
        }

        for entry in &entries {
            if entry == "xl.meta" || entry == "xl.meta.bkp" {
                continue;
            }
            let nested_bkp = format!("{obj_dir}/{entry}/xl.meta.bkp");
            if let Ok(raw) = disk.read_file(&nested_bkp).await {
                match serde_json::from_slice::<RollbackBackupMeta>(&raw) {
                    Ok(rb) => {
                        rollback_dirs.insert(entry.clone());
                        rollback_backups.push((entry.clone(), rb));
                    }
                    Err(_) => other_entries.push(format!("{entry}/xl.meta.bkp")),
                }
            }
        }

        let mut owned_data_dirs = BTreeSet::new();
        if let Some(ref m) = meta {
            owned_data_dirs.insert(m.version_id.clone());
        }
        if let Some(ref b) = flat_bkp_meta {
            owned_data_dirs.insert(b.version_id.clone());
        }
        for (_, rb) in &rollback_backups {
            if rb.is_pure_write_rollback {
                owned_data_dirs.insert(rb.old_data_dir.clone());
                owned_data_dirs.insert(rb.new_data_dir.clone());
            }
        }

        for entry in &entries {
            if entry == "xl.meta"
                || entry == "xl.meta.bkp"
                || rollback_dirs.contains(entry)
                || owned_data_dirs.contains(entry)
            {
                continue;
            }
            other_entries.push(entry.clone());
        }

        let resp = InspectKeyDirResp {
            dir_exists: true,
            meta,
            corrupt_meta,
            flat_bkp_meta,
            rollback_backups,
            other_entries,
        };
        let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
        Ok(RpcFrame::new(METHOD_DISK_INSPECT_KEY_DIR, payload))
    }

    async fn handle_settle_absence(&self, req: SettleAbsenceReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let obj_dir = format!("{}/{}", req.bucket, req.key);
        let entries = match disk.list_dir(&obj_dir).await {
            Ok(entries) => entries,
            Err(DiskError::NotFound(_)) => {
                let resp = SettleAbsenceResp {
                    adopted_superseded_meta: false,
                    settled_rollback_backups: 0,
                };
                let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
                return Ok(RpcFrame::new(METHOD_DISK_SETTLE_ABSENCE, payload));
            }
            Err(e) => return Err(NetError::Io(e.to_string())),
        };

        let mut adopted_superseded_meta = false;
        let mut settled_rollback_backups = 0usize;

        let dst_meta = format!("{obj_dir}/xl.meta");
        if let Ok(raw) = disk.read_file(&dst_meta).await
            && let Ok(meta) = serde_json::from_slice::<XlMeta>(&raw)
            && meta.generation < req.delete_generation
        {
            let _ = disk.remove_file(&dst_meta).await;
            if !meta.version_id.is_empty() {
                let _ = disk
                    .remove_dir_all(&format!("{obj_dir}/{}", meta.version_id))
                    .await;
            }
            adopted_superseded_meta = true;
        }

        let flat_bkp = format!("{obj_dir}/xl.meta.bkp");
        if let Ok(raw) = disk.read_file(&flat_bkp).await
            && let Ok(bkp) = serde_json::from_slice::<XlMeta>(&raw)
            && bkp.generation < req.delete_generation
        {
            let _ = disk.remove_file(&flat_bkp).await;
            if !bkp.version_id.is_empty() {
                let _ = disk
                    .remove_dir_all(&format!("{obj_dir}/{}", bkp.version_id))
                    .await;
            }
            settled_rollback_backups += 1;
        }

        for entry in entries {
            if entry == "xl.meta" || entry == "xl.meta.bkp" {
                continue;
            }
            let nested_bkp = format!("{obj_dir}/{entry}/xl.meta.bkp");
            if let Ok(raw) = disk.read_file(&nested_bkp).await
                && let Ok(rb) = serde_json::from_slice::<RollbackBackupMeta>(&raw)
                && rb.is_pure_write_rollback
                && rb.old_generation < req.delete_generation
            {
                let _ = disk.remove_dir_all(&format!("{obj_dir}/{entry}")).await;
                if !rb.old_data_dir.is_empty() {
                    let _ = disk
                        .remove_dir_all(&format!("{obj_dir}/{}", rb.old_data_dir))
                        .await;
                }
                if rb.new_generation < req.delete_generation && !rb.new_data_dir.is_empty() {
                    let _ = disk
                        .remove_dir_all(&format!("{obj_dir}/{}", rb.new_data_dir))
                        .await;
                }
                settled_rollback_backups += 1;
            }
        }

        let remaining = disk.list_dir(&obj_dir).await.unwrap_or_default();
        if remaining.is_empty() {
            let _ = disk.remove_dir_all(&obj_dir).await;
            let _ = disk.fsync_dir(&req.bucket).await;
        } else {
            let _ = disk.fsync_dir(&obj_dir).await;
        }

        let resp = SettleAbsenceResp {
            adopted_superseded_meta,
            settled_rollback_backups,
        };
        let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
        Ok(RpcFrame::new(METHOD_DISK_SETTLE_ABSENCE, payload))
    }

    async fn handle_reclaim_rollback(&self, req: ReclaimRollbackReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let obj_dir = format!("{}/{}", req.bucket, req.key);
        let entries = match disk.list_dir(&obj_dir).await {
            Ok(entries) => entries,
            Err(DiskError::NotFound(_)) => {
                let resp = ReclaimRollbackResp {
                    reclaimed_backups: 0,
                };
                let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
                return Ok(RpcFrame::new(METHOD_DISK_RECLAIM_ROLLBACK, payload));
            }
            Err(e) => return Err(NetError::Io(e.to_string())),
        };

        let mut reclaimed_backups = 0usize;

        let flat_bkp = format!("{obj_dir}/xl.meta.bkp");
        if let Ok(raw) = disk.read_file(&flat_bkp).await
            && let Ok(bkp) = serde_json::from_slice::<XlMeta>(&raw)
            && bkp.generation < req.quorum_generation
        {
            let _ = disk.remove_file(&flat_bkp).await;
            if !bkp.version_id.is_empty() && bkp.version_id != req.quorum_data_dir {
                let _ = disk
                    .remove_dir_all(&format!("{obj_dir}/{}", bkp.version_id))
                    .await;
            }
            reclaimed_backups += 1;
        }

        for entry in entries {
            if entry == "xl.meta" || entry == "xl.meta.bkp" {
                continue;
            }
            let nested_bkp = format!("{obj_dir}/{entry}/xl.meta.bkp");
            if let Ok(raw) = disk.read_file(&nested_bkp).await
                && let Ok(rb) = serde_json::from_slice::<RollbackBackupMeta>(&raw)
                && rb.is_pure_write_rollback
                && rb.old_generation < req.quorum_generation
                && rb.old_data_dir != req.quorum_data_dir
            {
                let _ = disk.remove_dir_all(&format!("{obj_dir}/{entry}")).await;
                if !rb.old_data_dir.is_empty() {
                    let _ = disk
                        .remove_dir_all(&format!("{obj_dir}/{}", rb.old_data_dir))
                        .await;
                }
                reclaimed_backups += 1;
            }
        }

        if reclaimed_backups > 0 {
            let _ = disk.fsync_dir(&obj_dir).await;
        }
        let resp = ReclaimRollbackResp { reclaimed_backups };
        let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
        Ok(RpcFrame::new(METHOD_DISK_RECLAIM_ROLLBACK, payload))
    }

    async fn handle_delete_bucket(&self, req: DeleteBucketReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let remaining = match disk.list_dir(&req.bucket).await {
            Ok(entries) if entries.is_empty() => {
                if !req.dry_run {
                    disk.remove_dir_all(&req.bucket)
                        .await
                        .map_err(|e| NetError::Io(e.to_string()))?;
                    disk.fsync_dir("")
                        .await
                        .map_err(|e| NetError::Io(e.to_string()))?;
                }
                Vec::new()
            }
            Ok(entries) => entries,
            Err(DiskError::NotFound(_)) => Vec::new(),
            Err(e) => return Err(NetError::Io(e.to_string())),
        };
        let resp = DeleteBucketResp { remaining };
        let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
        Ok(RpcFrame::new(METHOD_DISK_DELETE_BUCKET, payload))
    }
}

#[async_trait]
impl RpcHandler for NodeRpcServer {
    async fn handle(&self, from: &str, request: RpcFrame) -> Result<RpcFrame, NetError> {
        let extra_yield = self
            .buggify
            .should_fire_with_prob("ecstore.extra_rpc_yield", 0.15);
        self.probes.sometimes(
            "ecstore.buggify_fired",
            extra_yield,
            json!({"site": "ecstore.extra_rpc_yield"}),
        );
        if extra_yield {
            tokio::task::yield_now().await;
        }
        match request.method.as_str() {
            METHOD_LOCK_ACQUIRE | METHOD_LOCK_CONFIRM | METHOD_LOCK_RELEASE => {
                self.locks.handle(from, request).await
            }
            METHOD_DISK_STAGE => {
                let req: CommitShardReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_stage(req).await
            }
            METHOD_DISK_COMMIT => {
                let req: CommitShardReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_commit(req).await
            }
            METHOD_DISK_ROLLBACK => {
                let req: RollbackMetaReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_rollback(req).await
            }
            METHOD_DISK_RECLAIM_DELETED => {
                let req: ReclaimDeletedReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_reclaim_deleted(req).await
            }
            METHOD_DISK_READ => {
                let req: ReadShardReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_read(req).await
            }
            METHOD_DISK_LIST_BUCKET => {
                let req: ListBucketReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_list_bucket(req).await
            }
            METHOD_DISK_HEAL_WRITE => {
                let req: HealWriteReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_heal_write(req).await
            }
            METHOD_DISK_STAGE_PART => {
                let req: StagePartReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_stage_part(req).await
            }
            METHOD_DISK_READ_PART => {
                let req: ReadPartReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_read_part(req).await
            }
            METHOD_DISK_CLEANUP_MP => {
                let req: CleanupMultipartReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_cleanup_mp(req).await
            }
            METHOD_DISK_CLEANUP_PART => {
                let req: CleanupPartReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_cleanup_part(req).await
            }
            METHOD_DISK_SWEEP_TMP => {
                let req: SweepTmpReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_sweep_tmp(req).await
            }
            METHOD_DISK_ABSENCE_DELETE => {
                let req: AbsenceDeleteReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_absence_delete(req).await
            }
            METHOD_DISK_INSPECT_KEY_DIR => {
                let req: InspectKeyDirReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_inspect_key_dir(req).await
            }
            METHOD_DISK_SETTLE_ABSENCE => {
                let req: SettleAbsenceReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_settle_absence(req).await
            }
            METHOD_DISK_RECLAIM_ROLLBACK => {
                let req: ReclaimRollbackReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_reclaim_rollback(req).await
            }
            METHOD_DISK_DELETE_BUCKET => {
                let req: DeleteBucketReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_delete_bucket(req).await
            }
            other => Err(NetError::Io(format!("unknown RPC method: {other}"))),
        }
    }
}

/// Active multipart upload metadata tracked on the coordinator.
#[derive(Clone, Debug)]
struct MultipartSession {
    bucket: String,
    key: String,
    parts: BTreeMap<u32, MultipartPart>,
}

#[derive(Clone, Debug)]
struct MultipartPart {
    attempt_id: String,
    etag: String,
    original_len: usize,
}

/// Reason a background repair intent was emitted by `SimCluster`'s data path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MrfReason {
    DegradedWrite,
    DegradedDelete,
    ReadRepairBitrot,
    ReadRepairDegraded,
    CorruptMeta,
}

/// Real data-path MRF / inline Read-Repair intent emitted by [`SimCluster`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MrfIntent {
    pub bucket: String,
    pub key: String,
    pub version_id: String,
    pub generation: u64,
    pub reason: MrfReason,
    pub enqueued_ns: u64,
}

/// Optional cluster simulation configuration controlling discrete-event time and
/// per-drive latency/IOPS/bandwidth contention modeling.
#[derive(Clone, Debug)]
pub struct ClusterSimConfig {
    pub auto_advance_clock: bool,
    pub disk_perf: Option<DiskPerfConfig>,
    pub buggify_prob: f64,
}

impl Default for ClusterSimConfig {
    fn default() -> Self {
        Self {
            auto_advance_clock: true,
            disk_perf: None,
            buggify_prob: 0.35,
        }
    }
}

/// A simulated multi-node RustFS cluster wired over deterministic runtime traits.
pub struct SimCluster {
    pub topology: TopologySpec,
    pub clock: SimClock,
    pub rng: SimRng,
    pub network: SimNetwork,
    pub nodes: BTreeMap<String, SimNodeEnv>,
    pub lock_services: BTreeMap<String, NodeLockService>,
    pub crashes: CrashRegistry,
    pub buggify: Buggify,
    pub probes: ProbeRegistry,
    pub mrf_intents: Arc<Mutex<Vec<MrfIntent>>>,
    pub read_repair_intents: Arc<Mutex<Vec<MrfIntent>>>,
    multipart_sessions: BTreeMap<String, MultipartSession>,
}

pub(crate) type ClusterMedia = BTreeMap<String, (Vec<Arc<SimDiskIo>>, Arc<SimDiskIo>)>;

impl SimCluster {
    pub fn new(topology: TopologySpec, seed: u64) -> Self {
        Self::new_with_config(topology, seed, ClusterSimConfig::default())
    }

    pub fn new_with_config(topology: TopologySpec, seed: u64, config: ClusterSimConfig) -> Self {
        let clock = SimClock::new().with_auto_advance(config.auto_advance_clock);
        Self::new_with_shared_clock(topology, seed, clock, config)
    }

    /// Construct a simulated cluster bound to an existing shared [`SimClock`],
    /// enabling multi-site / cross-cluster replication on one unified virtual timeline.
    pub fn new_with_shared_clock(
        topology: TopologySpec,
        seed: u64,
        clock: SimClock,
        config: ClusterSimConfig,
    ) -> Self {
        Self::open_with_media(topology, seed, clock, config, None)
    }

    pub(crate) fn media(&self) -> ClusterMedia {
        self.nodes
            .iter()
            .map(|(id, node)| {
                (
                    id.clone(),
                    (node.disks.clone(), self.lock_services[id].epoch_disk()),
                )
            })
            .collect()
    }

    /// Start fresh RPC handlers and lock services over a prior process's durable media.
    pub(crate) fn reopen(topology: TopologySpec, seed: u64, media: &ClusterMedia) -> Self {
        let config = ClusterSimConfig {
            buggify_prob: 0.0,
            ..Default::default()
        };
        for (data, lock) in media.values() {
            for disk in data.iter().chain([lock]) {
                disk.crash_and_reboot();
            }
        }
        let clock = SimClock::new().with_auto_advance(config.auto_advance_clock);
        Self::open_with_media(topology, seed, clock, config, Some(media))
    }

    fn open_with_media(
        topology: TopologySpec,
        seed: u64,
        clock: SimClock,
        config: ClusterSimConfig,
        media: Option<&ClusterMedia>,
    ) -> Self {
        let rng = SimRng::from_seed(seed);
        let network = SimNetwork::new(clock.clone(), rng.fork("network"));
        let crashes = CrashRegistry::new();
        let buggify = Buggify::seeded(seed, config.buggify_prob);
        let probes = ProbeRegistry::new();

        let mut nodes = BTreeMap::new();
        let mut lock_services = BTreeMap::new();
        for node_id in topology.node_ids() {
            let (env, lock_disk) = if let Some(media) = media {
                let (disks, lock_disk) = &media[&node_id];
                assert_eq!(disks.len(), topology.drives_per_node);
                (
                    SimNodeEnv {
                        node_id: node_id.clone(),
                        clock: clock.for_node(&node_id),
                        rng: rng.fork(&format!("node:{node_id}")),
                        network: network.clone(),
                        disks: disks.clone(),
                    },
                    lock_disk.clone(),
                )
            } else {
                let env = SimNodeEnv::new_with_disk_perf(
                    node_id.clone(),
                    &clock,
                    &rng,
                    network.clone(),
                    topology.drives_per_node,
                    config.disk_perf.clone(),
                );
                let lock_disk = Arc::new(SimDiskIo::new(
                    format!("{node_id}:lock"),
                    env.rng.fork("lock-epoch-disk"),
                ));
                (env, lock_disk)
            };
            let lock_svc = NodeLockService::with_runtime(
                env.clock.clone(),
                lock_disk,
                Duration::from_millis(DEFAULT_MAX_LEASE_TTL_MS),
                buggify.clone(),
                probes.clone(),
            );
            let server = Arc::new(NodeRpcServer {
                node_id: node_id.clone(),
                disks: env.disks.clone(),
                locks: lock_svc.clone(),
                crashes: crashes.clone(),
                buggify: buggify.clone(),
                probes: probes.clone(),
            });
            network.register(node_id.clone(), server);
            lock_services.insert(node_id.clone(), lock_svc);
            nodes.insert(node_id, env);
        }

        Self {
            topology,
            clock,
            rng,
            network,
            nodes,
            lock_services,
            crashes,
            buggify,
            probes,
            mrf_intents: Arc::new(Mutex::new(Vec::new())),
            read_repair_intents: Arc::new(Mutex::new(Vec::new())),
            multipart_sessions: BTreeMap::new(),
        }
    }

    /// Drain pending write/delete-path MRF repair intents emitted by degraded quorums.
    pub fn drain_mrf_intents(&self) -> Vec<MrfIntent> {
        let mut guard = self.mrf_intents.lock().expect("mrf_intents lock poisoned");
        std::mem::take(&mut *guard)
    }

    /// Drain pending inline read-repair intents emitted on bitrot/degraded reads.
    pub fn drain_read_repair_intents(&self) -> Vec<MrfIntent> {
        let mut guard = self
            .read_repair_intents
            .lock()
            .expect("read_repair_intents lock poisoned");
        std::mem::take(&mut *guard)
    }

    /// Wipe a drive completely to simulate bare-disk replacement.
    pub fn wipe_drive(&self, node_id: &str, drive_idx: usize) {
        if let Some(env) = self.nodes.get(node_id)
            && let Some(disk) = env.disks.get(drive_idx)
        {
            disk.wipe_drive();
        }
    }

    /// Adjust single-drive gray-failure latency multiplier (1 = healthy).
    pub fn set_drive_gray_slowdown(&self, node_id: &str, drive_idx: usize, factor: u32) {
        if let Some(env) = self.nodes.get(node_id)
            && let Some(disk) = env.disks.get(drive_idx)
        {
            disk.set_gray_slowdown(factor);
        }
    }

    /// Set or clear byte capacity quota on a drive (for ENOSPC fault injection).
    pub fn set_drive_capacity(&self, node_id: &str, drive_idx: usize, capacity: Option<u64>) {
        if let Some(env) = self.nodes.get(node_id)
            && let Some(disk) = env.disks.get(drive_idx)
        {
            disk.set_capacity_bytes(capacity);
        }
    }

    /// Enumerate `(bucket, key)` pairs stored on a specific drive by walking its
    /// actual `xl.meta` entries (real drive-walk discovery for Data Scanner).
    pub fn scan_drive_objects(&self, node_id: &str, drive_idx: usize) -> Vec<(String, String)> {
        let Some(env) = self.nodes.get(node_id) else {
            return Vec::new();
        };
        let Some(disk) = env.disks.get(drive_idx) else {
            return Vec::new();
        };
        if disk.is_offline() {
            return Vec::new();
        }
        let mut out = BTreeSet::new();
        for path in disk.all_files() {
            if path.starts_with(".rustfs.sys/") {
                continue;
            }
            if let Some(prefix) = path.strip_suffix("/xl.meta")
                && let Some((bucket, key)) = prefix.split_once('/')
                && !bucket.is_empty()
                && !key.is_empty()
            {
                out.insert((bucket.to_string(), key.to_string()));
            }
        }
        out.into_iter().collect()
    }

    /// Aggregate virtual latency and I/O class metrics across every drive in the cluster.
    pub fn aggregate_disk_metrics(&self) -> DiskIoMetrics {
        let mut agg = DiskIoMetrics::default();
        for env in self.nodes.values() {
            for disk in &env.disks {
                let m = disk.metrics_snapshot();
                agg.fg_read_latencies_ns.extend(m.fg_read_latencies_ns);
                agg.fg_write_latencies_ns.extend(m.fg_write_latencies_ns);
                agg.fg_ops_total += m.fg_ops_total;
                agg.fg_bytes_total += m.fg_bytes_total;
                agg.bg_ops_total += m.bg_ops_total;
                agg.bg_bytes_total += m.bg_bytes_total;
                agg.bg_window_peak_iops = agg.bg_window_peak_iops.max(m.bg_window_peak_iops);
                agg.bg_window_peak_bytes_per_sec = agg
                    .bg_window_peak_bytes_per_sec
                    .max(m.bg_window_peak_bytes_per_sec);
                agg.fg_queue_wait_ns_total += m.fg_queue_wait_ns_total;
                agg.busy_ns_total += m.busy_ns_total;
                for (k, v) in m.ops_by_class {
                    *agg.ops_by_class.entry(k).or_insert(0) += v;
                }
                for (k, v) in m.bytes_by_class {
                    *agg.bytes_by_class.entry(k).or_insert(0) += v;
                }
            }
        }
        agg
    }

    /// Reset virtual disk metrics across all drives (e.g., after seeding warmup).
    pub fn reset_all_disk_metrics(&self) {
        for env in self.nodes.values() {
            for disk in &env.disks {
                disk.reset_metrics();
            }
        }
    }

    /// Deterministic SHA-256 over all drives' durable state hashes in this cluster.
    pub fn all_durable_state_hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        for (node_id, env) in &self.nodes {
            for (idx, disk) in env.disks.iter().enumerate() {
                hasher.update(node_id.as_bytes());
                hasher.update(idx.to_le_bytes());
                hasher.update(disk.durable_state_hash());
            }
        }
        hasher.finalize().into()
    }

    /// Enumerate every drive slot `(node_id, local_drive_idx, global_shard_idx)`.
    pub fn drive_slots(&self) -> Vec<(String, usize, usize)> {
        let mut slots = Vec::with_capacity(self.topology.total_drives);
        let mut global_idx = 0usize;
        for (node_id, env) in &self.nodes {
            for local_idx in 0..env.disks.len() {
                slots.push((node_id.clone(), local_idx, global_idx));
                global_idx += 1;
            }
        }
        slots
    }

    pub fn lock_client(&self, via_node: &str) -> QuorumLockClient {
        QuorumLockClient::new(via_node, self.topology.node_ids(), self.network.clone())
    }

    /// Simulate hard power loss on a node: drops un-fsynced disk buffers, clears
    /// volatile locks, and marks node unreachable on the network.
    pub fn crash_node(&self, node_id: &str) {
        self.network.set_node_down(node_id, true);
        if let Some(env) = self.nodes.get(node_id) {
            for disk in &env.disks {
                disk.crash_and_reboot();
            }
        }
        if let Some(lock_svc) = self.lock_services.get(node_id) {
            lock_svc.clear_on_crash();
        }
    }

    /// Bring a previously crashed node back online.
    pub fn restart_node(&self, node_id: &str) {
        self.network.set_node_down(node_id, false);
    }

    /// Take a single drive offline or back online.
    pub fn set_drive_offline(&self, node_id: &str, drive_idx: usize, offline: bool) {
        if let Some(env) = self.nodes.get(node_id)
            && let Some(disk) = env.disks.get(drive_idx)
        {
            disk.set_offline(offline);
        }
    }

    /// Inject silent bitrot on a specific object's shard on `(node_id, drive_idx)`.
    pub fn inject_object_bitrot(
        &self,
        node_id: &str,
        drive_idx: usize,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> bool {
        let Some(env) = self.nodes.get(node_id) else {
            return false;
        };
        let Some(disk) = env.disks.get(drive_idx) else {
            return false;
        };
        let path = format!("{bucket}/{key}/{version_id}/part.1");
        disk.inject_bitrot(&path)
    }

    /// Inject silent bitrot directly into `xl.meta` on `(node_id, drive_idx)`
    /// (reproduces `rustfs/rustfs#5837`).
    pub fn inject_xl_meta_bitrot(
        &self,
        node_id: &str,
        drive_idx: usize,
        bucket: &str,
        key: &str,
    ) -> bool {
        let Some(env) = self.nodes.get(node_id) else {
            return false;
        };
        let Some(disk) = env.disks.get(drive_idx) else {
            return false;
        };
        let path = format!("{bucket}/{key}/xl.meta");
        disk.inject_bitrot(&path)
    }

    /// Inject silent tail-truncation corruption on an object's shard
    /// (reproduces `rustfs/rustfs#8005` 1-byte tail truncation).
    pub fn inject_object_tail_truncate(
        &self,
        node_id: &str,
        drive_idx: usize,
        bucket: &str,
        key: &str,
        version_id: &str,
        trim_bytes: usize,
    ) -> bool {
        let Some(env) = self.nodes.get(node_id) else {
            return false;
        };
        let Some(disk) = env.disks.get(drive_idx) else {
            return false;
        };
        let path = format!("{bucket}/{key}/{version_id}/part.1");
        disk.inject_tail_truncate(&path, trim_bytes)
    }

    /// Heal all network partitions, restart all downed nodes, bring all drives
    /// online, clear gray slowdowns and ENOSPC quotas, and reset clock skews.
    pub fn heal_infrastructure(&self) {
        self.network.heal_all();
        self.clock.clear_faults();
        for (node_id, env) in &self.nodes {
            self.network.set_node_down(node_id, false);
            for disk in &env.disks {
                disk.set_offline(false);
                disk.set_gray_slowdown(1);
                disk.set_capacity_bytes(None);
            }
        }
    }

    async fn read_all_metas(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        include_data: bool,
    ) -> (usize, Vec<(usize, XlMeta, Option<Vec<u8>>)>) {
        let slots = self.drive_slots();
        let io_class = current_io_class();
        let mut join_set = tokio::task::JoinSet::new();
        for (ord, (node_id, drive_idx, global_idx)) in slots.into_iter().enumerate() {
            let net = self.network.clone();
            let caller = via_node.to_string();
            let req = ReadShardReq {
                drive_idx,
                bucket: bucket.to_string(),
                key: key.to_string(),
                include_data,
            };
            let payload = serde_json::to_vec(&req).expect("serialize ReadShardReq");
            join_set.spawn(with_io_class(io_class, async move {
                let res = net
                    .call(&caller, &node_id, RpcFrame::new(METHOD_DISK_READ, payload))
                    .await;
                (ord, node_id, drive_idx, global_idx, res)
            }));
        }
        let mut ordered = vec![None; self.topology.total_drives];
        while let Some(Ok((ord, node_id, drive_idx, global_idx, res))) = join_set.join_next().await
        {
            ordered[ord] = Some((node_id, drive_idx, global_idx, res));
        }

        let mut responded = 0usize;
        let mut found = Vec::new();
        for (node_id, drive_idx, global_idx, res) in ordered.into_iter().flatten() {
            if let Ok(frame) = res
                && let Ok(resp) = serde_json::from_slice::<ReadShardResp>(&frame.payload)
            {
                responded += 1;
                match resp {
                    ReadShardResp::Found { meta, shard_bytes } => {
                        found.push((global_idx, meta, shard_bytes));
                    }
                    ReadShardResp::CorruptMeta => {
                        self.probes.reachable(
                            "ecstore.xl_meta_bitrot_detected",
                            json!({"bucket": bucket, "key": key, "node": node_id, "drive": drive_idx}),
                        );
                    }
                    ReadShardResp::NotFound => {}
                }
            }
        }
        (responded, found)
    }

    /// Execute an erasure-coded `PutObject` with optional conditional headers.
    pub async fn put_object(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        payload: &[u8],
        conditions: PutConditions,
    ) -> Result<PutResult, StoreError> {
        self.commit_object_inner(
            via_node, bucket, key, payload, false, conditions, false, None, None,
        )
        .await
    }

    /// Execute a versioned `DeleteObject` committing a delete marker across write quorum.
    pub async fn delete_object(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<PutResult, StoreError> {
        self.commit_object_inner(
            via_node,
            bucket,
            key,
            &[],
            true,
            PutConditions::default(),
            false,
            None,
            None,
        )
        .await
    }

    /// Copy an existing committed version during modelled pool data movement.
    pub(crate) async fn copy_live_version(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        object: &GetResult,
    ) -> Result<PutResult, StoreError> {
        self.commit_object_inner(
            via_node,
            bucket,
            key,
            &object.payload,
            false,
            PutConditions {
                if_none_match_any: true,
                ..Default::default()
            },
            false,
            None,
            Some((object.generation, &object.version_id)),
        )
        .await
    }

    /// Roll back an exact copied version on the destination cluster when a pool
    /// move aborts after detecting a concurrent source overwrite or delete.
    pub(crate) async fn abort_copied_version(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        generation: u64,
        version_id: &str,
    ) -> Result<(), StoreError> {
        let resource = format!("{bucket}/{key}");
        let lock_client = self.lock_client(via_node);
        let owner = format!("{via_node}-{}", self.rng.gen_uuid_v4());
        let lease = lock_client
            .acquire(&resource, &owner, DEFAULT_MAX_LEASE_TTL_MS, false)
            .await
            .map_err(|e| StoreError::LockUnavailable(e.to_string()))?;

        let (_responded, found) = self.read_all_metas(via_node, bucket, key, false).await;
        let matching_slots: BTreeSet<usize> = found
            .iter()
            .filter(|(_, meta, _)| meta.generation == generation && meta.version_id == version_id)
            .map(|(global_idx, _, _)| *global_idx)
            .collect();
        for (node_id, drive_idx, global_idx) in self.drive_slots() {
            if !matching_slots.contains(&global_idx) {
                continue;
            }
            let rb = RollbackMetaReq {
                drive_idx,
                bucket: bucket.to_string(),
                key: key.to_string(),
                failed_generation: generation,
            };
            let rb_bytes = serde_json::to_vec(&rb).expect("serialize RollbackMetaReq");
            let _ = self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_ROLLBACK, rb_bytes),
                )
                .await;
        }
        lock_client.release(&lease).await;
        Ok(())
    }

    /// Execute a storage commit carrying an explicit `fence_token` without
    /// acquiring a new lock (used to test storage-node stale-fence rejection
    /// against zombie writers holding an expired lease).
    pub async fn put_object_with_explicit_fence(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        payload: &[u8],
        fence_token: u64,
    ) -> Result<PutResult, StoreError> {
        self.commit_object_inner(
            via_node,
            bucket,
            key,
            payload,
            false,
            PutConditions::default(),
            false,
            Some(fence_token),
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_object_inner(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        payload: &[u8],
        is_delete_marker: bool,
        conditions: PutConditions,
        is_multipart_commit: bool,
        explicit_fence: Option<u64>,
        copied_version: Option<(u64, &str)>,
    ) -> Result<PutResult, StoreError> {
        let resource = format!("{bucket}/{key}");
        let lock_client = self.lock_client(via_node);
        let (lease_opt, fence_token) = if let Some(explicit) = explicit_fence {
            (None, explicit)
        } else {
            let owner = format!("{via_node}-{}", self.rng.gen_uuid_v4());
            let lease = lock_client
                .acquire(&resource, &owner, DEFAULT_MAX_LEASE_TTL_MS, false)
                .await
                .map_err(|e| StoreError::LockUnavailable(e.to_string()))?;
            let token = lease.fence_token;
            (Some(lease), token)
        };

        let (responded, found) = self.read_all_metas(via_node, bucket, key, false).await;
        let read_quorum_failed = responded < self.topology.read_quorum;
        self.probes.sometimes(
            "ecstore.quorum_rejection",
            read_quorum_failed,
            json!({"op": "commit_read_meta", "key": resource, "responded": responded}),
        );
        if read_quorum_failed {
            if let Some(ref lease) = lease_opt {
                lock_client.release(lease).await;
            }
            return Err(StoreError::ReadQuorumNotMet {
                healthy: responded,
                required: self.topology.read_quorum,
            });
        }

        let current_latest = found
            .iter()
            .max_by_key(|(_, m, _)| m.generation)
            .map(|(_, m, _)| m.clone());

        // Enforce S3 conditional write headers (`If-None-Match: *` and `If-Match`).
        if conditions.if_none_match_any
            && let Some(cur) = &current_latest
            && (!cur.is_delete_marker || copied_version.is_some())
        {
            if let Some(ref lease) = lease_opt {
                lock_client.release(lease).await;
            }
            return Err(StoreError::PreconditionFailed);
        }
        if let Some(expected) = &conditions.if_none_match_etag {
            let bare = etag_bare(expected);
            let blocked = current_latest.as_ref().is_some_and(|meta| {
                !meta.is_delete_marker && (bare == "*" || bare == meta.payload_sha256)
            });
            if blocked {
                if let Some(ref lease) = lease_opt {
                    lock_client.release(lease).await;
                }
                return Err(StoreError::PreconditionFailed);
            }
        }
        if let Some(expected_etag) = &conditions.if_match_sha256 {
            let bare = etag_bare(expected_etag);
            let matches = current_latest
                .as_ref()
                .is_some_and(|m| !m.is_delete_marker && bare == m.payload_sha256);
            if !matches {
                if let Some(ref lease) = lease_opt {
                    lock_client.release(lease).await;
                }
                return Err(StoreError::PreconditionFailed);
            }
        }

        let (next_gen, version_id) = match copied_version {
            Some((generation, version_id)) => (generation, version_id.to_owned()),
            None => (
                current_latest
                    .as_ref()
                    .map_or(1, |meta| meta.generation + 1),
                self.rng.gen_uuid_v4().to_string(),
            ),
        };
        let tx_id = self.rng.gen_uuid_v4().to_string();
        let payload_sha256 = sha256_hex(payload);

        let shards = if is_delete_marker {
            Vec::new()
        } else {
            encode(
                payload,
                self.topology.data_shards,
                self.topology.parity_shards,
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?
        };

        let slots = self.drive_slots();
        let mut req_payloads = Vec::with_capacity(slots.len());
        for (node_id, drive_idx, global_idx) in &slots {
            let (shard_bytes, shard_sha256) = if is_delete_marker {
                (Vec::new(), String::new())
            } else {
                let s = &shards[*global_idx];
                (s.bytes.clone(), s.sha256_hex.clone())
            };
            let meta = XlMeta {
                bucket: bucket.to_string(),
                key: key.to_string(),
                version_id: version_id.clone(),
                generation: next_gen,
                fence_token,
                is_delete_marker,
                orig_len: payload.len(),
                payload_sha256: payload_sha256.clone(),
                shard_index: *global_idx,
                shard_sha256,
            };
            let req = CommitShardReq {
                drive_idx: *drive_idx,
                tx_id: tx_id.clone(),
                fence_token,
                meta,
                shard_bytes,
                is_multipart_commit,
            };
            req_payloads.push((
                node_id.clone(),
                *drive_idx,
                serde_json::to_vec(&req).expect("serialize CommitShardReq"),
            ));
        }

        // Phase 1: Stage shards in `.rustfs.sys/tmp/<tx_id>` concurrently across all drives.
        // If staging fails to reach write quorum, abort BEFORE renaming `xl.meta` on any drive!
        let io_class = current_io_class();
        let mut stage_join = tokio::task::JoinSet::new();
        for (ord, (node_id, drive_idx, req_bytes)) in req_payloads.iter().cloned().enumerate() {
            let net = self.network.clone();
            let caller = via_node.to_string();
            stage_join.spawn(with_io_class(io_class, async move {
                let res = net
                    .call(
                        &caller,
                        &node_id,
                        RpcFrame::new(METHOD_DISK_STAGE, req_bytes),
                    )
                    .await;
                (ord, node_id, drive_idx, res)
            }));
        }
        let mut stage_results = vec![None; req_payloads.len()];
        while let Some(Ok((ord, node_id, drive_idx, res))) = stage_join.join_next().await {
            stage_results[ord] = Some((node_id, drive_idx, res));
        }

        let mut staged_indices = Vec::new();
        for (ord, (_node_id, _drive_idx, res)) in stage_results.into_iter().flatten().enumerate() {
            // Treat opaque `NetError::ReplyLost` conservatively as possibly staged.
            if matches!(res, Ok(_) | Err(NetError::ReplyLost { .. })) {
                staged_indices.push(ord);
            }
        }

        let stage_quorum_failed = staged_indices.len() < self.topology.write_quorum;
        self.probes.sometimes(
            "ecstore.quorum_rejection",
            stage_quorum_failed,
            json!({"op": "stage", "key": resource, "staged": staged_indices.len()}),
        );
        if stage_quorum_failed {
            self.probes.reachable(
                "ecstore.write_quorum_rollback",
                json!({"key": resource, "acked": staged_indices.len(), "required": self.topology.write_quorum}),
            );
            if let Some(ref lease) = lease_opt {
                lock_client.release(lease).await;
            }
            return Err(StoreError::WriteQuorumNotMet {
                acked: staged_indices.len(),
                required: self.topology.write_quorum,
            });
        }

        // Phase 2: Publish `xl.meta` concurrently across all staged drives.
        let mut commit_join = tokio::task::JoinSet::new();
        for ord in staged_indices {
            let (node_id, drive_idx, req_bytes) = req_payloads[ord].clone();
            let net = self.network.clone();
            let caller = via_node.to_string();
            commit_join.spawn(with_io_class(io_class, async move {
                let res = net
                    .call(
                        &caller,
                        &node_id,
                        RpcFrame::new(METHOD_DISK_COMMIT, req_bytes),
                    )
                    .await;
                (ord, node_id, drive_idx, res)
            }));
        }
        let mut commit_results = vec![None; req_payloads.len()];
        while let Some(Ok((ord, node_id, drive_idx, res))) = commit_join.join_next().await {
            commit_results[ord] = Some((node_id, drive_idx, res));
        }

        let mut acked = 0usize;
        let mut reply_lost = 0usize;
        let mut committed_slots = Vec::new();
        for (node_id, drive_idx, res) in commit_results.into_iter().flatten() {
            match res {
                Ok(_) => {
                    acked += 1;
                    committed_slots.push((node_id, drive_idx));
                }
                Err(NetError::ReplyLost { .. }) => {
                    // Opaque reply loss on a mutating RPC MUST be treated conservatively
                    // as indeterminate (we cannot assume the remote drive did not commit).
                    reply_lost += 1;
                    committed_slots.push((node_id.clone(), drive_idx));
                    self.probes.reachable(
                        "ecstore.reply_lost_indeterminate",
                        json!({"key": resource, "node": node_id, "drive": drive_idx}),
                    );
                }
                Err(_) => {}
            }
        }

        let commit_quorum_failed = acked < self.topology.write_quorum;
        self.probes.sometimes(
            "ecstore.quorum_rejection",
            commit_quorum_failed,
            json!({"op": "commit", "key": resource, "acked": acked, "reply_lost": reply_lost}),
        );

        if !commit_quorum_failed {
            self.probes.sometimes(
                "ecstore.degraded_quorum_put_succeeded",
                acked < self.topology.total_drives,
                json!({"key": resource, "acked": acked, "total": self.topology.total_drives}),
            );
            if acked < self.topology.total_drives {
                self.mrf_intents
                    .lock()
                    .expect("mrf_intents lock poisoned")
                    .push(MrfIntent {
                        bucket: bucket.to_string(),
                        key: key.to_string(),
                        version_id: version_id.clone(),
                        generation: next_gen,
                        reason: if is_delete_marker {
                            MrfReason::DegradedDelete
                        } else {
                            MrfReason::DegradedWrite
                        },
                        enqueued_ns: self.clock.now_instant().0,
                    });
            }
            if is_delete_marker {
                for (node_id, drive_idx, _) in self.drive_slots() {
                    let reclaim = ReclaimDeletedReq {
                        drive_idx,
                        bucket: bucket.to_string(),
                        key: key.to_string(),
                        delete_generation: next_gen,
                    };
                    let reclaim_bytes =
                        serde_json::to_vec(&reclaim).expect("serialize ReclaimDeletedReq");
                    let _ = self
                        .network
                        .call(
                            via_node,
                            &node_id,
                            RpcFrame::new(METHOD_DISK_RECLAIM_DELETED, reclaim_bytes),
                        )
                        .await;
                }
            }
            if let Some(ref lease) = lease_opt {
                lock_client.release(lease).await;
            }
            return Ok(PutResult {
                generation: next_gen,
                version_id,
                payload_sha256,
            });
        }

        if acked + reply_lost >= self.topology.write_quorum {
            if let Some(ref lease) = lease_opt {
                lock_client.release(lease).await;
            }
            return Err(StoreError::Indeterminate {
                generation: next_gen,
                version_id,
            });
        }

        // Write definitely failed below quorum -> roll back partial commits.
        let delay_rollback = self
            .buggify
            .should_fire_with_prob("ecstore.delay_rollback_cleanup", 0.20);
        self.probes.sometimes(
            "ecstore.buggify_fired",
            delay_rollback,
            json!({"site": "ecstore.delay_rollback_cleanup"}),
        );
        if delay_rollback {
            tokio::task::yield_now().await;
        }
        self.probes.reachable(
            "ecstore.write_quorum_rollback",
            json!({"key": resource, "acked": acked, "required": self.topology.write_quorum}),
        );
        for (node_id, drive_idx) in committed_slots {
            let rb = RollbackMetaReq {
                drive_idx,
                bucket: bucket.to_string(),
                key: key.to_string(),
                failed_generation: next_gen,
            };
            let rb_bytes = serde_json::to_vec(&rb).expect("serialize RollbackMetaReq");
            let _ = self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_ROLLBACK, rb_bytes),
                )
                .await;
        }
        if let Some(ref lease) = lease_opt {
            lock_client.release(lease).await;
        }
        Err(StoreError::WriteQuorumNotMet {
            acked,
            required: self.topology.write_quorum,
        })
    }

    /// Execute a linearizable erasure-coded `GetObject` with bitrot detection
    /// and Reed-Solomon reconstruction.
    pub async fn get_object(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<GetResult, StoreError> {
        let extra_probe = self
            .buggify
            .should_fire_with_prob("ecstore.partial_read_quorum_extra_probe", 0.15);
        self.probes.sometimes(
            "ecstore.buggify_fired",
            extra_probe,
            json!({"site": "ecstore.partial_read_quorum_extra_probe"}),
        );
        if extra_probe {
            let _ = self.read_all_metas(via_node, bucket, key, false).await;
            tokio::task::yield_now().await;
        }
        let (responded, found) = self.read_all_metas(via_node, bucket, key, true).await;
        let read_quorum_failed = responded < self.topology.read_quorum;
        self.probes.sometimes(
            "ecstore.quorum_rejection",
            read_quorum_failed,
            json!({"op": "get", "bucket": bucket, "key": key, "responded": responded}),
        );
        if read_quorum_failed {
            return Err(StoreError::ReadQuorumNotMet {
                healthy: responded,
                required: self.topology.read_quorum,
            });
        }

        if found.is_empty() {
            return Err(StoreError::NotFound(format!("{bucket}/{key}")));
        }

        let unreachable = self.topology.total_drives.saturating_sub(responded);
        let mut by_gen_ver: BTreeMap<(u64, String), Vec<&ShardReadEntry>> = BTreeMap::new();
        for entry in &found {
            by_gen_ver
                .entry((entry.1.generation, entry.1.version_id.clone()))
                .or_default()
                .push(entry);
        }
        // Order candidates by generation descending, breaking same-generation ties
        // (e.g. an uncommitted orphan vs a committed retry at the same generation)
        // by vote count descending so the quorum-winning version is evaluated first.
        let mut ordered_candidates: Vec<Vec<&ShardReadEntry>> = by_gen_ver.into_values().collect();
        ordered_candidates.sort_by(|a, b| {
            let gen_cmp = b[0].1.generation.cmp(&a[0].1.generation);
            if gen_cmp != std::cmp::Ordering::Equal {
                gen_cmp
            } else {
                b.len()
                    .cmp(&a.len())
                    .then_with(|| b[0].1.version_id.cmp(&a[0].1.version_id))
            }
        });

        // Newest generation first. Any version (data or delete marker) whose
        // cumulative support `votes + skipped_higher_votes + unreachable < write_quorum`
        // provably failed write quorum and is skipped as an orphan; conversely,
        // if `votes + skipped_higher_votes < write_quorum` while `max_possible >= write_quorum`,
        // we fail closed with `ReadQuorumNotMet` so we never serve an uncommitted
        // generation that a later heal would roll back.
        let mut skipped_higher_votes = 0usize;
        for top_entries in ordered_candidates {
            let canonical = &top_entries[0].1;
            let votes = top_entries.len();
            let max_possible = votes + skipped_higher_votes + unreachable;

            if max_possible < self.topology.write_quorum {
                skipped_higher_votes += votes;
                self.probes.reachable(
                    "ecstore.skipped_provably_uncommitted_orphan",
                    json!({"bucket": bucket, "key": key, "orphan_gen": canonical.generation}),
                );
                continue;
            }

            if votes + skipped_higher_votes < self.topology.write_quorum {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: votes + skipped_higher_votes,
                    required: self.topology.write_quorum,
                });
            }

            if canonical.is_delete_marker {
                return Err(StoreError::NotFound(format!("{bucket}/{key}")));
            }

            // Verify per-shard SHA-256 checksums to filter out silent bitrot!
            let mut healthy_shards = Vec::new();
            let mut bitrot_detected = false;
            for (_global_idx, meta, maybe_bytes) in &top_entries {
                if let Some(bytes) = maybe_bytes {
                    if sha256_hex(bytes) == meta.shard_sha256 {
                        healthy_shards.push((meta.shard_index, bytes.clone()));
                    } else {
                        bitrot_detected = true;
                        self.probes.reachable(
                            "ecstore.bitrot_detected_on_read",
                            json!({"bucket": bucket, "key": key, "shard": meta.shard_index}),
                        );
                    }
                }
            }
            healthy_shards.sort_by_key(|(idx, _)| *idx);
            healthy_shards.dedup_by_key(|(idx, _)| *idx);

            if healthy_shards.len() < self.topology.data_shards {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: healthy_shards.len(),
                    required: self.topology.data_shards,
                });
            }

            let payload = reconstruct(
                &healthy_shards,
                self.topology.data_shards,
                self.topology.parity_shards,
                canonical.orig_len,
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;

            let computed_hash = sha256_hex(&payload);
            self.probes.always(
                "ecstore.reconstructed_payload_matches_meta_sha256",
                computed_hash == canonical.payload_sha256,
                json!({"bucket": bucket, "key": key, "gen": canonical.generation}),
            );
            if computed_hash != canonical.payload_sha256 {
                return Err(StoreError::Internal(
                    "reconstructed payload digest mismatch".to_string(),
                ));
            }

            self.probes.sometimes(
                "ecstore.bitrot_transparently_reconstructed",
                bitrot_detected,
                json!({"bucket": bucket, "key": key}),
            );
            if bitrot_detected || healthy_shards.len() < self.topology.total_drives {
                self.read_repair_intents
                    .lock()
                    .expect("read_repair_intents lock poisoned")
                    .push(MrfIntent {
                        bucket: bucket.to_string(),
                        key: key.to_string(),
                        version_id: canonical.version_id.clone(),
                        generation: canonical.generation,
                        reason: if bitrot_detected {
                            MrfReason::ReadRepairBitrot
                        } else {
                            MrfReason::ReadRepairDegraded
                        },
                        enqueued_ns: self.clock.now_instant().0,
                    });
            }

            return Ok(GetResult {
                generation: canonical.generation,
                version_id: canonical.version_id.clone(),
                payload,
                payload_sha256: canonical.payload_sha256.clone(),
            });
        }

        Err(StoreError::NotFound(format!("{bucket}/{key}")))
    }

    /// Inspect the canonical committed `XlMeta` for `(bucket, key)` across read quorum,
    /// returning `Ok(Some(meta))` for both live objects and committed delete markers,
    /// or `Ok(None)` when absent or only uncommitted `< write_quorum` orphans exist.
    pub async fn inspect_object_state(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<Option<XlMeta>, StoreError> {
        let (responded, found) = self.read_all_metas(via_node, bucket, key, false).await;
        if responded < self.topology.read_quorum {
            return Err(StoreError::ReadQuorumNotMet {
                healthy: responded,
                required: self.topology.read_quorum,
            });
        }
        if found.is_empty() {
            return Ok(None);
        }
        let unreachable = self.topology.total_drives.saturating_sub(responded);
        let mut by_gen: BTreeMap<u64, Vec<&ShardReadEntry>> = BTreeMap::new();
        for entry in &found {
            by_gen.entry(entry.1.generation).or_default().push(entry);
        }
        let mut skipped_higher_votes = 0usize;
        for (_gen, entries) in by_gen.into_iter().rev() {
            let canonical = &entries[0].1;
            let votes = entries.len();
            let max_possible = votes + skipped_higher_votes + unreachable;
            if max_possible < self.topology.write_quorum {
                skipped_higher_votes += votes;
                continue;
            }
            if canonical.is_delete_marker {
                if votes + skipped_higher_votes >= self.topology.write_quorum {
                    return Ok(Some(canonical.clone()));
                }
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: votes,
                    required: self.topology.write_quorum,
                });
            }
            if votes >= self.topology.read_quorum {
                return Ok(Some(canonical.clone()));
            }
            if votes + unreachable < self.topology.read_quorum {
                skipped_higher_votes += votes;
                continue;
            }
            return Err(StoreError::ReadQuorumNotMet {
                healthy: votes,
                required: self.topology.read_quorum,
            });
        }
        Ok(None)
    }

    /// Metadata HEAD. Does not reconstruct shard bytes.
    pub async fn head_object(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<HeadResult, StoreError> {
        let (responded, found) = self.read_all_metas(via_node, bucket, key, false).await;
        if responded < self.topology.read_quorum {
            return Err(StoreError::ReadQuorumNotMet {
                healthy: responded,
                required: self.topology.read_quorum,
            });
        }
        if found.is_empty() {
            return Err(StoreError::NotFound(format!("{bucket}/{key}")));
        }
        let mut by_gen: BTreeMap<u64, Vec<&ShardReadEntry>> = BTreeMap::new();
        for entry in &found {
            by_gen.entry(entry.1.generation).or_default().push(entry);
        }
        for (_gen, entries) in by_gen.into_iter().rev() {
            let canonical = &entries[0].1;
            if canonical.is_delete_marker {
                if entries.len() >= self.topology.write_quorum {
                    return Err(StoreError::NotFound(format!("{bucket}/{key}")));
                }
                continue;
            }
            return Ok(HeadResult {
                generation: canonical.generation,
                version_id: canonical.version_id.clone(),
                payload_sha256: canonical.payload_sha256.clone(),
                orig_len: canonical.orig_len,
            });
        }
        Err(StoreError::NotFound(format!("{bucket}/{key}")))
    }

    /// Range GET. A missing shard that `get_object` cannot rebuild is an error
    /// with no 206 body (rustfs/rustfs#9764).
    pub async fn get_object_range(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        start: usize,
        end: usize,
    ) -> Result<RangeGet, StoreError> {
        let got = self.get_object(via_node, bucket, key).await?;
        if start > end || end > got.payload.len() {
            return Err(StoreError::InvalidRange {
                start,
                end,
                len: got.payload.len(),
            });
        }
        let body = got.payload[start..end].to_vec();
        let status = if start == 0 && end == got.payload.len() {
            200
        } else {
            206
        };
        Ok(RangeGet {
            status,
            body,
            total_len: got.payload.len(),
        })
    }

    /// Delete one data shard file while leaving `xl.meta` in place.
    pub async fn remove_object_data_shard(
        &self,
        node_id: &str,
        drive_idx: usize,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> bool {
        let Some(env) = self.nodes.get(node_id) else {
            return false;
        };
        let Some(disk) = env.disks.get(drive_idx) else {
            return false;
        };
        let path = format!("{bucket}/{key}/{version_id}/part.1");
        disk.remove_file(&path).await.is_ok()
    }

    /// Quorum-merged `ListObjectsV2` returning all live keys in `bucket`.
    pub async fn list_objects(
        &self,
        via_node: &str,
        bucket: &str,
    ) -> Result<Vec<ListedObject>, StoreError> {
        let mut responded = 0usize;
        let mut by_key: BTreeMap<String, Vec<XlMeta>> = BTreeMap::new();
        for (node_id, drive_idx, _) in self.drive_slots() {
            let req = ListBucketReq {
                drive_idx,
                bucket: bucket.to_string(),
            };
            let req_bytes = serde_json::to_vec(&req).expect("serialize ListBucketReq");
            if let Ok(frame) = self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_LIST_BUCKET, req_bytes),
                )
                .await
                && let Ok(resp) = serde_json::from_slice::<ListBucketResp>(&frame.payload)
            {
                responded += 1;
                for meta in resp.metas {
                    by_key.entry(meta.key.clone()).or_default().push(meta);
                }
            }
        }
        if responded < self.topology.read_quorum {
            return Err(StoreError::ReadQuorumNotMet {
                healthy: responded,
                required: self.topology.read_quorum,
            });
        }

        let unreachable = self.topology.total_drives.saturating_sub(responded);
        let mut out = Vec::new();
        for (key, metas) in by_key {
            let mut gens: Vec<u64> = metas.iter().map(|meta| meta.generation).collect();
            gens.sort_unstable();
            gens.dedup();
            let mut choice: Option<&XlMeta> = None;
            let mut ambiguous = false;
            let mut skipped_higher_votes = 0usize;
            for generation in gens.into_iter().rev() {
                let top: Vec<&XlMeta> = metas
                    .iter()
                    .filter(|meta| meta.generation == generation)
                    .collect();
                let votes = top.len();
                let max_possible = votes + skipped_higher_votes + unreachable;
                if max_possible < self.topology.write_quorum {
                    skipped_higher_votes += votes;
                    continue;
                }
                if top[0].is_delete_marker {
                    if votes + skipped_higher_votes >= self.topology.write_quorum {
                        choice = None;
                        break;
                    }
                    ambiguous = true;
                    break;
                }
                if votes + skipped_higher_votes >= self.topology.write_quorum {
                    choice = Some(top[0]);
                    break;
                }
                ambiguous = true;
                break;
            }
            if ambiguous {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: responded,
                    required: self.topology.read_quorum,
                });
            }
            if let Some(meta) = choice {
                out.push(ListedObject {
                    key,
                    generation: meta.generation,
                    version_id: meta.version_id.clone(),
                    payload_sha256: meta.payload_sha256.clone(),
                });
            }
        }
        Ok(out)
    }

    /// Create a new multipart upload session.
    pub fn create_multipart(&mut self, bucket: &str, key: &str) -> String {
        let upload_id = self.rng.gen_uuid_v4().to_string();
        self.multipart_sessions.insert(
            upload_id.clone(),
            MultipartSession {
                bucket: bucket.to_string(),
                key: key.to_string(),
                parts: BTreeMap::new(),
            },
        );
        upload_id
    }

    /// Upload and erasure-code a single multipart part onto write quorum drives.
    pub async fn upload_part(
        &mut self,
        via_node: &str,
        upload_id: &str,
        part_number: u32,
        data: &[u8],
    ) -> Result<(), StoreError> {
        if !self.multipart_sessions.contains_key(upload_id) {
            return Err(StoreError::UploadNotFound(upload_id.to_string()));
        }
        let shards = encode(data, self.topology.data_shards, self.topology.parity_shards)
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let part = MultipartPart {
            attempt_id: self.rng.gen_uuid_v4().to_string(),
            etag: sha256_hex(data),
            original_len: data.len(),
        };

        let mut acked = 0usize;
        for (node_id, drive_idx, global_idx) in self.drive_slots() {
            let shard = &shards[global_idx];
            let req = StagePartReq {
                drive_idx,
                upload_id: upload_id.to_string(),
                part_number,
                attempt_id: part.attempt_id.clone(),
                part_etag: part.etag.clone(),
                shard_sha256: shard.sha256_hex.clone(),
                shard_bytes: shard.bytes.clone(),
            };
            let payload = serde_json::to_vec(&req).expect("serialize StagePartReq");
            if self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_STAGE_PART, payload),
                )
                .await
                .is_ok()
            {
                acked += 1;
            }
        }

        if acked < self.topology.write_quorum {
            self.cleanup_multipart_part(via_node, upload_id, part_number, &part.attempt_id)
                .await;
            return Err(StoreError::WriteQuorumNotMet {
                acked,
                required: self.topology.write_quorum,
            });
        }

        let previous = self
            .multipart_sessions
            .get_mut(upload_id)
            .expect("upload session cannot change during staging")
            .parts
            .insert(part_number, part);
        if let Some(previous) = previous {
            self.cleanup_multipart_part(via_node, upload_id, part_number, &previous.attempt_id)
                .await;
        }
        Ok(())
    }

    async fn cleanup_multipart_part(
        &self,
        via_node: &str,
        upload_id: &str,
        part_number: u32,
        attempt_id: &str,
    ) {
        for (node_id, drive_idx, _) in self.drive_slots() {
            let req = CleanupPartReq {
                drive_idx,
                upload_id: upload_id.to_string(),
                part_number,
                attempt_id: attempt_id.to_string(),
            };
            let payload = serde_json::to_vec(&req).expect("serialize CleanupPartReq");
            let _ = self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_CLEANUP_PART, payload),
                )
                .await;
        }
    }

    /// Atomically assemble staged multipart parts and commit the final object.
    pub async fn complete_multipart(
        &mut self,
        via_node: &str,
        upload_id: &str,
    ) -> Result<PutResult, StoreError> {
        let sess = self
            .multipart_sessions
            .get(upload_id)
            .cloned()
            .ok_or_else(|| StoreError::UploadNotFound(upload_id.to_string()))?;

        let mut assembled = Vec::new();
        for (&part_number, part) in &sess.parts {
            let mut shards = Vec::new();
            for (node_id, drive_idx, global_idx) in self.drive_slots() {
                let req = ReadPartReq {
                    drive_idx,
                    upload_id: upload_id.to_string(),
                    part_number,
                    attempt_id: part.attempt_id.clone(),
                };
                let payload = serde_json::to_vec(&req).expect("serialize ReadPartReq");
                let Ok(frame) = self
                    .network
                    .call(
                        via_node,
                        &node_id,
                        RpcFrame::new(METHOD_DISK_READ_PART, payload),
                    )
                    .await
                else {
                    continue;
                };
                let Ok(resp) = serde_json::from_slice::<ReadPartResp>(&frame.payload) else {
                    continue;
                };
                if resp.part_etag == part.etag && sha256_hex(&resp.shard_bytes) == resp.shard_sha256
                {
                    shards.push((global_idx, resp.shard_bytes));
                }
            }
            if shards.len() < self.topology.data_shards {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: shards.len(),
                    required: self.topology.data_shards,
                });
            }
            let part_bytes = reconstruct(
                &shards,
                self.topology.data_shards,
                self.topology.parity_shards,
                part.original_len,
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
            if sha256_hex(&part_bytes) != part.etag {
                return Err(StoreError::Internal(format!(
                    "reconstructed payload digest mismatch for part {part_number}"
                )));
            }
            assembled.extend_from_slice(&part_bytes);
        }

        let res = self
            .commit_object_inner(
                via_node,
                &sess.bucket,
                &sess.key,
                &assembled,
                false,
                PutConditions::default(),
                true,
                None,
                None,
            )
            .await?;

        self.cleanup_multipart_parts(via_node, upload_id).await;
        self.multipart_sessions.remove(upload_id);
        Ok(res)
    }

    /// Abort a multipart upload and reclaim staged parts across all reachable drives.
    pub async fn abort_multipart(&mut self, via_node: &str, upload_id: &str) {
        self.cleanup_multipart_parts(via_node, upload_id).await;
        self.multipart_sessions.remove(upload_id);
    }

    async fn cleanup_multipart_parts(&self, via_node: &str, upload_id: &str) {
        for (node_id, drive_idx, _) in self.drive_slots() {
            let req = CleanupMultipartReq {
                drive_idx,
                upload_id: upload_id.to_string(),
            };
            let payload = serde_json::to_vec(&req).expect("serialize CleanupMultipartReq");
            let _ = self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_CLEANUP_MP, payload),
                )
                .await;
        }
    }

    /// Heal a single object across all drives in the erasure set:
    /// reconstructs missing, stale, or bitrot-corrupted shards from any `k`
    /// healthy shards at the highest generation and writes them durably.
    pub async fn heal_object(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<usize, StoreError> {
        self.heal_object_inner(via_node, bucket, key, None).await
    }

    async fn heal_object_inner(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        mut lease_ctx: Option<(&QuorumLockClient, &mut crate::lock::DistributedLease, u64)>,
    ) -> Result<usize, StoreError> {
        let mut last_renewed = self.clock.now_instant();
        let (responded, found) = self.read_all_metas(via_node, bucket, key, true).await;
        if found.is_empty() {
            return Ok(0);
        }

        let unreachable = self.topology.total_drives.saturating_sub(responded);
        let mut by_gen_ver: BTreeMap<(u64, String), Vec<&ShardReadEntry>> = BTreeMap::new();
        for entry in &found {
            by_gen_ver
                .entry((entry.1.generation, entry.1.version_id.clone()))
                .or_default()
                .push(entry);
        }
        let mut ordered_candidates: Vec<Vec<&ShardReadEntry>> = by_gen_ver.into_values().collect();
        ordered_candidates.sort_by(|a, b| {
            let gen_cmp = b[0].1.generation.cmp(&a[0].1.generation);
            if gen_cmp != std::cmp::Ordering::Equal {
                gen_cmp
            } else {
                b.len()
                    .cmp(&a.len())
                    .then_with(|| b[0].1.version_id.cmp(&a[0].1.version_id))
            }
        });

        // Select the highest generation that is recoverable (>= data_shards
        // healthy shards or >= write_quorum delete markers). Any higher
        // generation with `entries.len() + unreachable < write_quorum` is a
        // provably uncommitted orphan and will be reconciled.
        let mut selected: Option<(XlMeta, BTreeMap<usize, Vec<u8>>, bool)> = None;
        let mut skipped_orphan = false;
        let mut skipped_higher_votes = 0usize;
        for entries in ordered_candidates {
            let canonical = &entries[0].1;
            let votes = entries.len();
            // On `k == m` (`3x2`, `4x2`), `data_shards < write_quorum`: any generation
            // with `votes + skipped_higher_votes + unreachable < write_quorum` provably
            // failed write quorum and MUST be rolled back / overwritten ([D-01]).
            if votes + skipped_higher_votes + unreachable < self.topology.write_quorum {
                skipped_orphan = true;
                skipped_higher_votes += votes;
                continue;
            }
            let mut healthy_by_slot: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
            for (global_idx, meta, maybe_bytes) in &entries {
                if canonical.is_delete_marker {
                    healthy_by_slot.insert(*global_idx, Vec::new());
                } else if let Some(bytes) = maybe_bytes
                    && sha256_hex(bytes) == meta.shard_sha256
                {
                    healthy_by_slot.insert(*global_idx, bytes.clone());
                }
            }
            let min_needed = if canonical.is_delete_marker {
                self.topology
                    .write_quorum
                    .saturating_sub(skipped_higher_votes)
            } else {
                self.topology.data_shards
            };
            if healthy_by_slot.len() >= min_needed {
                selected = Some((canonical.clone(), healthy_by_slot, skipped_orphan));
                break;
            }
            // A generation whose `votes >= write_quorum` is provably committed, NOT an
            // uncommitted orphan. Distinguish permanent unrecoverable corruption
            // (`healthy + unreachable < min_needed`, i.e., even bringing every offline
            // drive back cannot meet read quorum) from transient partitions/offline drives
            // (`healthy + unreachable >= min_needed`).
            if votes >= self.topology.write_quorum {
                if healthy_by_slot.len() + unreachable < min_needed {
                    let reachable_slots = self.topology.total_drives.saturating_sub(unreachable);
                    return Err(StoreError::UnrecoverableBitrot {
                        healthy: healthy_by_slot.len(),
                        required: min_needed,
                        corrupted: reachable_slots.saturating_sub(healthy_by_slot.len()),
                    });
                }
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: healthy_by_slot.len(),
                    required: min_needed,
                });
            }
            if healthy_by_slot.len() + unreachable < min_needed {
                skipped_orphan = true;
                skipped_higher_votes += votes;
                continue;
            }
            return Err(StoreError::ReadQuorumNotMet {
                healthy: healthy_by_slot.len(),
                required: min_needed,
            });
        }

        let Some((canonical, healthy_by_slot, force_overwrite_orphan)) = selected else {
            return Ok(0);
        };

        let repaired_shards = if canonical.is_delete_marker {
            Vec::new()
        } else {
            let avail: Vec<(usize, Vec<u8>)> = healthy_by_slot
                .iter()
                .map(|(&idx, b)| (idx, b.clone()))
                .collect();
            let payload = reconstruct(
                &avail,
                self.topology.data_shards,
                self.topology.parity_shards,
                canonical.orig_len,
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
            encode(
                &payload,
                self.topology.data_shards,
                self.topology.parity_shards,
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?
        };

        let mut heal_slots = self.drive_slots();
        let reorder_heal = self
            .buggify
            .should_fire_with_prob("ecstore.reorder_heal_drives", 0.25);
        self.probes.sometimes(
            "ecstore.buggify_fired",
            reorder_heal,
            json!({"site": "ecstore.reorder_heal_drives"}),
        );
        if reorder_heal {
            heal_slots.reverse();
        }

        let mut healed_count = 0usize;
        for (node_id, drive_idx, global_idx) in heal_slots {
            if healthy_by_slot.contains_key(&global_idx) {
                continue;
            }
            if let Some((lock_client, lease, lease_ms)) = lease_ctx.as_mut() {
                let elapsed = self
                    .clock
                    .now_instant()
                    .saturating_duration_since(last_renewed);
                if elapsed >= std::time::Duration::from_millis(*lease_ms / 2) {
                    **lease = lock_client
                        .acquire(&lease.resource, &lease.owner, *lease_ms, false)
                        .await
                        .map_err(|e| StoreError::LockUnavailable(e.to_string()))?;
                    last_renewed = self.clock.now_instant();
                }
            }
            let (shard_bytes, shard_sha256) = if canonical.is_delete_marker {
                (Vec::new(), String::new())
            } else {
                let s = &repaired_shards[global_idx];
                (s.bytes.clone(), s.sha256_hex.clone())
            };
            let mut repaired_meta = canonical.clone();
            repaired_meta.shard_index = global_idx;
            repaired_meta.shard_sha256 = shard_sha256;

            let req = HealWriteReq {
                drive_idx,
                meta: repaired_meta,
                shard_bytes,
                force_overwrite_orphan,
            };
            let req_bytes = serde_json::to_vec(&req).expect("serialize HealWriteReq");
            if self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_HEAL_WRITE, req_bytes),
                )
                .await
                .is_ok()
            {
                healed_count += 1;
            }
        }
        if healed_count > 0 {
            self.probes.reachable(
                "ecstore.heal_repaired_shards",
                json!({"bucket": bucket, "key": key, "healed_count": healed_count}),
            );
        }
        Ok(healed_count)
    }

    /// Lock-free deep scrub followed by lock-guarded repair only when drift, missing
    /// shards, orphans, or bitrot are detected — matching production scanner behavior
    /// so healthy scrubs never block concurrent foreground `PUT`/`DELETE` writers.
    pub async fn scrub_and_heal_object(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<usize, StoreError> {
        let (responded, found) = self.read_all_metas(via_node, bucket, key, true).await;
        if found.is_empty() {
            return Ok(0);
        }
        if responded == self.topology.total_drives && found.len() == self.topology.total_drives {
            let gen0 = found[0].1.generation;
            let del0 = found[0].1.is_delete_marker;
            let all_healthy = found.iter().all(|(_, meta, maybe_bytes)| {
                meta.generation == gen0
                    && meta.is_delete_marker == del0
                    && (del0
                        || maybe_bytes
                            .as_ref()
                            .is_some_and(|b| sha256_hex(b) == meta.shard_sha256))
            });
            if all_healthy {
                return Ok(0);
            }
        }
        self.heal_object_locked(via_node, bucket, key).await
    }

    /// Distributed-lock-guarded heal preventing races with concurrent foreground
    /// PUT/DELETE mutations on `(bucket, key)`, with automatic monotonic lease
    /// renewal across gray-slow drive repairs.
    pub async fn heal_object_locked(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<usize, StoreError> {
        const HEAL_LEASE_MS: u64 = 5_000;
        let resource = format!("{bucket}/{key}");
        let lock_client = self.lock_client(via_node);
        let owner = format!("heal-{via_node}-{}", self.rng.gen_uuid_v4());
        let mut lease = lock_client
            .acquire(&resource, &owner, HEAL_LEASE_MS, false)
            .await
            .map_err(|e| StoreError::LockUnavailable(e.to_string()))?;
        let res = self
            .heal_object_inner(
                via_node,
                bucket,
                key,
                Some((&lock_client, &mut lease, HEAL_LEASE_MS)),
            )
            .await;
        lock_client.release(&lease).await;
        res
    }

    /// Sweep orphaned `.rustfs.sys/tmp/` staging directories across all drives.
    pub async fn sweep_tmp_orphans(&self, via_node: &str) {
        for (node_id, drive_idx, _) in self.drive_slots() {
            let req = SweepTmpReq { drive_idx };
            let payload = serde_json::to_vec(&req).expect("serialize SweepTmpReq");
            let _ = self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_SWEEP_TMP, payload),
                )
                .await;
        }
    }

    /// Persist a durable structured write rollback backup at
    /// `<bucket>/<key>/<rollback_dir>/xl.meta.bkp` on a specific drive.
    pub async fn write_rollback_backup(
        &self,
        node_id: &str,
        drive_idx: usize,
        bucket: &str,
        key: &str,
        rollback_dir: &str,
        backup: &RollbackBackupMeta,
    ) -> Result<(), StoreError> {
        let disk = self
            .nodes
            .get(node_id)
            .and_then(|env| env.disks.get(drive_idx))
            .ok_or_else(|| StoreError::Internal(format!("unknown drive {node_id}:{drive_idx}")))?;
        let dir = format!("{bucket}/{key}/{rollback_dir}");
        let path = format!("{dir}/xl.meta.bkp");
        let bytes = Bytes::from(
            serde_json::to_vec(backup).map_err(|e| StoreError::Internal(e.to_string()))?,
        );
        disk.create_dir_all(&dir)
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        disk.write_file(&path, bytes)
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        disk.fsync_file(&path)
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        fsync_dir_chain(disk, &dir)
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(())
    }

    /// Reclaim lagging `rollback_dir/xl.meta.bkp` backups (including when `old_data_dir != quorum data_dir`
    /// after a partitioned overwrite) once quorum has committed a strictly newer live generation,
    /// then heal lagging drives to full `N/N` convergence (Bug #18A).
    pub async fn reclaim_divergent_rollback_backups(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<usize, StoreError> {
        let Some(quorum_meta) = self.inspect_object_state(via_node, bucket, key).await? else {
            return Err(StoreError::NotFound(format!("{bucket}/{key}")));
        };
        if quorum_meta.is_delete_marker {
            return Err(StoreError::NotFound(format!("{bucket}/{key}")));
        }

        let mut total_reclaimed = 0usize;
        for (node_id, drive_idx, _) in self.drive_slots() {
            let req = ReclaimRollbackReq {
                drive_idx,
                bucket: bucket.to_string(),
                key: key.to_string(),
                quorum_generation: quorum_meta.generation,
                quorum_data_dir: quorum_meta.version_id.clone(),
            };
            let payload = serde_json::to_vec(&req).expect("serialize ReclaimRollbackReq");
            if let Ok(frame) = self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_RECLAIM_ROLLBACK, payload),
                )
                .await
                && let Ok(resp) = serde_json::from_slice::<ReclaimRollbackResp>(&frame.payload)
            {
                total_reclaimed += resp.reclaimed_backups;
            }
        }
        if total_reclaimed > 0 {
            self.probes.reachable(
                "ecstore.divergent_rollback_backup_reclaimed",
                json!({
                    "bucket": bucket,
                    "key": key,
                    "quorum_generation": quorum_meta.generation,
                    "quorum_data_dir": quorum_meta.version_id,
                    "reclaimed_backups": total_reclaimed,
                }),
            );
        }
        let _ = self.heal_object(via_node, bucket, key).await?;
        Ok(total_reclaimed)
    }

    /// Execute an unversioned committed absence-delete across write quorum drives:
    /// removes `xl.meta` and live data shards on all reachable drives and returns the
    /// committed `delete_generation` (`superseded_generation + 1`) used by delete recovery.
    pub async fn delete_object_unversioned_absence(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<u64, StoreError> {
        let resource = format!("{bucket}/{key}");
        let lock_client = self.lock_client(via_node);
        let owner = format!("absence-del-{via_node}-{}", self.rng.gen_uuid_v4());
        let lease = lock_client
            .acquire(&resource, &owner, DEFAULT_MAX_LEASE_TTL_MS, false)
            .await
            .map_err(|e| StoreError::LockUnavailable(e.to_string()))?;

        let (responded, found) = self.read_all_metas(via_node, bucket, key, false).await;
        if responded < self.topology.write_quorum {
            lock_client.release(&lease).await;
            return Err(StoreError::WriteQuorumNotMet {
                acked: responded,
                required: self.topology.write_quorum,
            });
        }
        let delete_generation = found
            .iter()
            .map(|(_, m, _)| m.generation)
            .max()
            .unwrap_or(0)
            + 1;

        let mut acked = 0usize;
        for (node_id, drive_idx, _) in self.drive_slots() {
            let req = AbsenceDeleteReq {
                drive_idx,
                bucket: bucket.to_string(),
                key: key.to_string(),
                delete_generation,
            };
            let payload = serde_json::to_vec(&req).expect("serialize AbsenceDeleteReq");
            if self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_ABSENCE_DELETE, payload),
                )
                .await
                .is_ok()
            {
                acked += 1;
            }
        }
        lock_client.release(&lease).await;
        if acked < self.topology.write_quorum {
            return Err(StoreError::WriteQuorumNotMet {
                acked,
                required: self.topology.write_quorum,
            });
        }
        Ok(delete_generation)
    }

    /// Reconcile lagging drives after a committed unversioned absence-delete (Bugs #15 & #18B):
    /// - Adopts strictly older superseded null generations (`local_gen < delete_generation`,
    ///   even when a lagging drive missed an intermediate partitioned overwrite) instead of
    ///   parking as `BlockedDeleteGenerationConflict`.
    /// - Settles pure write rollback backups (`rollback_dir/xl.meta.bkp` and flat `xl.meta.bkp`)
    ///   so `delete_bucket` succeeds cleanly without `DeleteRecoveryLegacyAmbiguous`.
    /// - Fails closed with `BlockedDeleteGenerationConflict` on strictly newer/unproven live
    ///   generations (`local_gen >= delete_generation`) and with `DeleteRecoveryLegacyAmbiguous`
    ///   on unknown non-rollback legacy residue.
    pub async fn recover_unversioned_delete(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        delete_generation: u64,
    ) -> Result<DeleteRecoveryOutcome, StoreError> {
        let mut responded = 0usize;
        let mut absent_meta_drives = 0usize;
        let mut inspected = Vec::new();
        for (node_id, drive_idx, global_idx) in self.drive_slots() {
            let req = InspectKeyDirReq {
                drive_idx,
                bucket: bucket.to_string(),
                key: key.to_string(),
            };
            let payload = serde_json::to_vec(&req).expect("serialize InspectKeyDirReq");
            if let Ok(frame) = self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_INSPECT_KEY_DIR, payload),
                )
                .await
                && let Ok(resp) = serde_json::from_slice::<InspectKeyDirResp>(&frame.payload)
            {
                responded += 1;
                if resp.meta.is_none() && !resp.corrupt_meta {
                    absent_meta_drives += 1;
                }
                inspected.push((node_id, drive_idx, global_idx, resp));
            }
        }
        if responded < self.topology.read_quorum || absent_meta_drives < self.topology.write_quorum
        {
            return Err(StoreError::ReadQuorumNotMet {
                healthy: absent_meta_drives,
                required: self.topology.write_quorum,
            });
        }

        // Guard 1: Any live generation >= delete_generation MUST fail closed as conflict!
        for (_, _, _, resp) in &inspected {
            if let Some(ref meta) = resp.meta
                && !meta.is_delete_marker
                && meta.generation >= delete_generation
            {
                self.probes.reachable(
                    "ecstore.delete_recovery_blocked_newer_generation",
                    json!({
                        "bucket": bucket,
                        "key": key,
                        "conflicting_generation": meta.generation,
                        "delete_generation": delete_generation,
                    }),
                );
                return Ok(DeleteRecoveryOutcome::BlockedDeleteGenerationConflict {
                    conflicting_generation: meta.generation,
                    delete_generation,
                });
            }
        }

        // Guard 2: Any unknown/non-rollback legacy residue or corrupt metadata MUST fail closed!
        for (_, _, global_idx, resp) in &inspected {
            if resp.corrupt_meta {
                self.probes.reachable(
                    "ecstore.delete_recovery_legacy_ambiguous",
                    json!({"bucket": bucket, "key": key, "slot": global_idx, "entry": "xl.meta"}),
                );
                return Ok(DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous {
                    drive_slot: *global_idx,
                    residue_entry: "xl.meta".to_string(),
                });
            }
            if let Some(unknown) = resp.other_entries.first() {
                self.probes.reachable(
                    "ecstore.delete_recovery_legacy_ambiguous",
                    json!({"bucket": bucket, "key": key, "slot": global_idx, "entry": unknown}),
                );
                return Ok(DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous {
                    drive_slot: *global_idx,
                    residue_entry: unknown.clone(),
                });
            }
            for (rb_dir, rb) in &resp.rollback_backups {
                if !rb.is_pure_write_rollback || rb.old_generation >= delete_generation {
                    self.probes.reachable(
                        "ecstore.delete_recovery_legacy_ambiguous",
                        json!({"bucket": bucket, "key": key, "slot": global_idx, "entry": rb_dir}),
                    );
                    return Ok(DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous {
                        drive_slot: *global_idx,
                        residue_entry: rb_dir.clone(),
                    });
                }
            }
        }

        // Adopt strictly older superseded null generations & settle pure write rollback backups.
        let mut superseded_drives_adopted = 0usize;
        let mut rollback_backups_settled = 0usize;
        for (node_id, drive_idx, _, resp) in inspected {
            if !resp.dir_exists {
                continue;
            }
            let req = SettleAbsenceReq {
                drive_idx,
                bucket: bucket.to_string(),
                key: key.to_string(),
                delete_generation,
            };
            let payload = serde_json::to_vec(&req).expect("serialize SettleAbsenceReq");
            if let Ok(frame) = self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_SETTLE_ABSENCE, payload),
                )
                .await
                && let Ok(settle) = serde_json::from_slice::<SettleAbsenceResp>(&frame.payload)
            {
                if settle.adopted_superseded_meta {
                    superseded_drives_adopted += 1;
                }
                rollback_backups_settled += settle.settled_rollback_backups;
            }
        }
        if superseded_drives_adopted > 0 {
            self.probes.reachable(
                "ecstore.delete_recovery_adopted_superseded_null_gen",
                json!({
                    "bucket": bucket,
                    "key": key,
                    "delete_generation": delete_generation,
                    "adopted_drives": superseded_drives_adopted,
                }),
            );
        }
        if rollback_backups_settled > 0 {
            self.probes.reachable(
                "ecstore.delete_recovery_settled_rollback_backups",
                json!({
                    "bucket": bucket,
                    "key": key,
                    "delete_generation": delete_generation,
                    "settled_backups": rollback_backups_settled,
                }),
            );
        }
        Ok(DeleteRecoveryOutcome::AdoptedAndSettled {
            superseded_drives_adopted,
            rollback_backups_settled,
        })
    }

    /// Delete an empty bucket across every drive in the erasure set, failing closed with
    /// `BucketNotEmpty` if any drive still retains object directories or residue.
    pub async fn delete_bucket(
        &self,
        via_node: &str,
        bucket: &str,
    ) -> Result<DeleteBucketOutcome, StoreError> {
        let slots = self.drive_slots();
        // Phase 1: Dry-run emptiness verification on every drive before mutating any drive.
        for (node_id, drive_idx, global_idx) in &slots {
            let req = DeleteBucketReq {
                drive_idx: *drive_idx,
                bucket: bucket.to_string(),
                dry_run: true,
            };
            let payload = serde_json::to_vec(&req).expect("serialize DeleteBucketReq");
            let frame = self
                .network
                .call(
                    via_node,
                    node_id,
                    RpcFrame::new(METHOD_DISK_DELETE_BUCKET, payload),
                )
                .await
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            let resp: DeleteBucketResp = serde_json::from_slice(&frame.payload)
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            if !resp.remaining.is_empty() {
                return Ok(DeleteBucketOutcome::BucketNotEmpty {
                    drive_slot: *global_idx,
                    remaining: resp.remaining,
                });
            }
        }
        // Phase 2: All drives verified empty -> durably delete bucket directory everywhere.
        for (node_id, drive_idx, _) in slots {
            let req = DeleteBucketReq {
                drive_idx,
                bucket: bucket.to_string(),
                dry_run: false,
            };
            let payload = serde_json::to_vec(&req).expect("serialize DeleteBucketReq");
            let _ = self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_DELETE_BUCKET, payload),
                )
                .await
                .map_err(|e| StoreError::Internal(e.to_string()))?;
        }
        Ok(DeleteBucketOutcome::Deleted)
    }

    /// Check that each key has matching generation and version metadata on
    /// every drive, with valid shard checksums for live objects. Supply keys
    /// with an expected live object or retained delete marker. Check
    /// intentionally absent keys through the read or list APIs.
    ///
    /// Also report any remaining `.rustfs.sys/tmp/` orphans.
    pub async fn verify_cluster_convergence(&self, bucket: &str, keys: &[String]) -> Vec<String> {
        let mut errors = Vec::new();
        for key in keys {
            let mut versions = BTreeSet::new();
            let mut valid_drives = 0usize;
            for (node_id, drive_idx, _) in self.drive_slots() {
                let disk = &self.nodes[&node_id].disks[drive_idx];
                let meta_path = format!("{bucket}/{key}/xl.meta");
                if let Ok(bytes) = disk.read_file(&meta_path).await
                    && let Ok(meta) = serde_json::from_slice::<XlMeta>(&bytes)
                {
                    versions.insert((meta.generation, meta.version_id.clone()));
                    if meta.is_delete_marker {
                        valid_drives += 1;
                    } else {
                        let part_path = format!("{bucket}/{key}/{}/part.1", meta.version_id);
                        if let Ok(part_bytes) = disk.read_file(&part_path).await {
                            if sha256_hex(&part_bytes) == meta.shard_sha256 {
                                valid_drives += 1;
                            } else {
                                errors.push(format!(
                                    "{bucket}/{key} on {node_id}:data{} still has bitrot after heal",
                                    drive_idx + 1
                                ));
                            }
                        }
                    }
                }
            }
            if versions.len() > 1 {
                errors.push(format!(
                    "{bucket}/{key} diverged generations/versions across drives after heal: {versions:?}"
                ));
            }
            if valid_drives != self.topology.total_drives {
                errors.push(format!(
                    "{bucket}/{key} converged only {valid_drives}/{} drives",
                    self.topology.total_drives
                ));
            }
        }

        // Verify zero temp staging leaks after sweep.
        for (node_id, env) in &self.nodes {
            for (idx, disk) in env.disks.iter().enumerate() {
                let orphans: Vec<String> = disk
                    .all_files()
                    .into_iter()
                    .filter(|p| p.starts_with(".rustfs.sys/tmp/"))
                    .collect();
                if !orphans.is_empty() {
                    errors.push(format!(
                        "{node_id}:data{} leaked {} tmp orphan files: {:?}",
                        idx + 1,
                        orphans.len(),
                        orphans
                    ));
                }
            }
        }
        errors
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::TopologyKind;
    use rustfs_dst_runtime::disk::DiskIo;

    #[tokio::test]
    async fn convergence_requires_metadata_for_live_keys_and_delete_markers() {
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 42);
        let keys = ["live".to_owned(), "deleted".to_owned()];
        for key in &keys {
            cluster
                .put_object("n1", "bkt", key, b"payload", PutConditions::default())
                .await
                .expect("put object");
        }
        cluster
            .delete_object("n1", "bkt", "deleted")
            .await
            .expect("commit delete marker");
        cluster.sweep_tmp_orphans("n1").await;
        let errors = cluster.verify_cluster_convergence("bkt", &keys).await;
        assert!(errors.is_empty(), "{errors:?}");

        for (node_id, drive_idx, _) in cluster.drive_slots() {
            let disk = &cluster.nodes[&node_id].disks[drive_idx];
            for key in &keys {
                disk.remove_file(&format!("bkt/{key}/xl.meta"))
                    .await
                    .expect("remove committed metadata");
            }
        }
        let errors = cluster.verify_cluster_convergence("bkt", &keys).await;
        for key in &keys {
            let expected = format!(
                "bkt/{key} converged only 0/{} drives",
                cluster.topology.total_drives
            );
            assert!(errors.contains(&expected), "{errors:?}");
        }
    }

    async fn plant_meta(cluster: &SimCluster, drives: usize, meta: &XlMeta) {
        let bytes = Bytes::from(serde_json::to_vec(meta).expect("meta"));
        let path = format!("{}/{}/xl.meta", meta.bucket, meta.key);
        for (node_id, drive_idx, _) in cluster.drive_slots().into_iter().take(drives) {
            cluster.nodes[&node_id].disks[drive_idx]
                .write_file(&path, bytes.clone())
                .await
                .expect("plant xl.meta");
        }
    }

    fn delete_meta(generation: u64) -> XlMeta {
        XlMeta {
            bucket: "bkt".to_string(),
            key: "obj".to_string(),
            version_id: format!("del-{generation}"),
            generation,
            fence_token: 0,
            is_delete_marker: true,
            orig_len: 0,
            payload_sha256: String::new(),
            shard_index: 0,
            shard_sha256: String::new(),
        }
    }

    #[tokio::test]
    async fn sub_write_quorum_delete_marker_does_not_hide_the_object() {
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 11);
        let payload = b"ledger-v1-visible";
        let put = cluster
            .put_object("n1", "bkt", "obj", payload, PutConditions::default())
            .await
            .expect("put");
        // 3x2 write quorum is 4. Three delete markers used to satisfy read
        // quorum (3) and were reported as NotFound.
        plant_meta(&cluster, 3, &delete_meta(put.generation + 1)).await;

        let got = cluster
            .get_object("n2", "bkt", "obj")
            .await
            .expect("older object remains readable");
        assert_eq!(got.payload, payload);
        assert_eq!(got.generation, put.generation);

        let listed = cluster.list_objects("n1", "bkt").await.expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].key, "obj");

        plant_meta(
            &cluster,
            cluster.topology.total_drives,
            &delete_meta(put.generation + 2),
        )
        .await;
        assert!(matches!(
            cluster.get_object("n1", "bkt", "obj").await,
            Err(StoreError::NotFound(_))
        ));
        let listed = cluster
            .list_objects("n1", "bkt")
            .await
            .expect("list after quorum delete");
        assert!(listed.is_empty());
    }

    #[tokio::test]
    async fn unreadable_uncommitted_version_falls_back_to_older_object() {
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 12);
        let payload = b"committed-v1";
        let put = cluster
            .put_object("n1", "bkt", "obj", payload, PutConditions::default())
            .await
            .expect("put");
        let mut bogus = delete_meta(put.generation + 1);
        bogus.is_delete_marker = false;
        bogus.orig_len = 4;
        bogus.payload_sha256 = "not-a-real-payload".to_string();
        bogus.shard_sha256 = "00".to_string();
        // Metadata without a matching shard cannot be reconstructed, and three
        // copies are below write quorum, so GET must return v1 instead of failing closed.
        plant_meta(&cluster, 3, &bogus).await;
        let got = cluster
            .get_object("n3", "bkt", "obj")
            .await
            .expect("fallback");
        assert_eq!(got.payload, payload);
        assert_eq!(got.generation, put.generation);
    }

    #[tokio::test]
    async fn heal_does_not_promote_a_sub_write_quorum_delete() {
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 13);
        let payload = b"keep-me";
        let put = cluster
            .put_object("n1", "bkt", "obj", payload, PutConditions::default())
            .await
            .expect("put");
        plant_meta(&cluster, 3, &delete_meta(put.generation + 1)).await;
        cluster.heal_object("n1", "bkt", "obj").await.expect("heal");
        let got = cluster
            .get_object("n2", "bkt", "obj")
            .await
            .expect("still live");
        assert_eq!(got.payload, payload);
        let errors = cluster
            .verify_cluster_convergence("bkt", &["obj".to_string()])
            .await;
        assert!(errors.is_empty(), "{errors:?}");
    }

    #[tokio::test]
    async fn failed_upload_part_removes_only_that_attempt() {
        let mut cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 14);
        for (node_id, drive_idx, _) in cluster.drive_slots().into_iter().skip(3) {
            cluster.set_drive_offline(&node_id, drive_idx, true);
        }
        let upload_id = cluster.create_multipart("bkt", "obj");
        let err = cluster
            .upload_part("n1", &upload_id, 1, b"partial-part-bytes")
            .await;
        assert!(matches!(err, Err(StoreError::WriteQuorumNotMet { .. })));
        for env in cluster.nodes.values() {
            for disk in &env.disks {
                let leaked: Vec<String> = disk
                    .all_files()
                    .into_iter()
                    .filter(|path| path.contains("multipart"))
                    .collect();
                assert!(leaked.is_empty(), "{leaked:?}");
            }
        }
    }
    #[tokio::test]
    async fn failed_replacement_preserves_the_acknowledged_part() {
        let original = b"acknowledged-part";
        for replacement in [original.as_slice(), b"different-payload"] {
            let mut cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 15);
            let upload_id = cluster.create_multipart("bkt", "obj");
            // The acknowledged part initially exists on exactly the write quorum.
            for (node, drive, _) in cluster.drive_slots().into_iter().skip(4) {
                cluster.set_drive_offline(&node, drive, true);
            }
            cluster
                .upload_part("n1", &upload_id, 1, original)
                .await
                .expect("initial part");

            for (node, drive, _) in cluster.drive_slots().into_iter().skip(3) {
                cluster.set_drive_offline(&node, drive, true);
            }
            assert!(matches!(
                cluster.upload_part("n1", &upload_id, 1, replacement).await,
                Err(StoreError::WriteQuorumNotMet { .. })
            ));
            cluster.heal_infrastructure();

            cluster
                .complete_multipart("n1", &upload_id)
                .await
                .expect("previously acknowledged part must still complete");
            let got = cluster.get_object("n2", "bkt", "obj").await.expect("get");
            assert_eq!(got.payload, original);
        }
    }

    #[tokio::test]
    async fn successful_replacement_is_selected_by_completion() {
        let mut cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 16);
        let upload_id = cluster.create_multipart("bkt", "obj");
        cluster
            .upload_part("n1", &upload_id, 1, b"old-part")
            .await
            .expect("initial part");
        cluster
            .upload_part("n1", &upload_id, 1, b"new-part-with-different-length")
            .await
            .expect("replace part");

        cluster
            .complete_multipart("n1", &upload_id)
            .await
            .expect("complete replacement");
        let got = cluster.get_object("n2", "bkt", "obj").await.expect("get");
        assert_eq!(got.payload, b"new-part-with-different-length");
    }

    #[tokio::test]
    async fn sub_write_quorum_data_version_does_not_shadow_older_object_or_get_healed() {
        // 3x2: N=6, k=3, m=3, R=3, W=4. Planting 3 valid shards of v2 (< W=4)
        // must NEVER shadow v1 in GET/LIST or get promoted by heal_object ([D-01]).
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 21);
        let v1 = b"committed-v1-payload";
        let put1 = cluster
            .put_object("n1", "bkt", "obj", v1, PutConditions::default())
            .await
            .expect("put v1");

        let v2 = b"uncommitted-v2-payload";
        let shards_v2 = encode(v2, 3, 3).expect("encode v2");
        for (node_id, drive_idx, global_idx) in cluster.drive_slots().into_iter().take(3) {
            let disk = &cluster.nodes[&node_id].disks[drive_idx];
            let ver_id = "orphan-v2".to_string();
            let part_path = format!("bkt/obj/{ver_id}/part.1");
            disk.write_file(&part_path, Bytes::from(shards_v2[global_idx].bytes.clone()))
                .await
                .unwrap();
            let meta = XlMeta {
                bucket: "bkt".into(),
                key: "obj".into(),
                version_id: ver_id,
                generation: put1.generation + 1,
                fence_token: 0,
                is_delete_marker: false,
                orig_len: v2.len(),
                payload_sha256: sha256_hex(v2),
                shard_index: global_idx,
                shard_sha256: shards_v2[global_idx].sha256_hex.clone(),
            };
            disk.write_file(
                "bkt/obj/xl.meta",
                Bytes::from(serde_json::to_vec(&meta).unwrap()),
            )
            .await
            .unwrap();
        }

        let got = cluster
            .get_object("n2", "bkt", "obj")
            .await
            .expect("v1 readable");
        assert_eq!(got.payload, v1);
        assert_eq!(got.generation, put1.generation);

        let listed = cluster.list_objects("n1", "bkt").await.expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].generation, put1.generation);

        cluster
            .heal_object("n1", "bkt", "obj")
            .await
            .expect("heal rolls back orphan v2");
        let errors = cluster
            .verify_cluster_convergence("bkt", &["obj".to_string()])
            .await;
        assert!(errors.is_empty(), "{errors:?}");
        let after_heal = cluster
            .get_object("n3", "bkt", "obj")
            .await
            .expect("after heal");
        assert_eq!(after_heal.payload, v1);
    }

    #[tokio::test]
    async fn rollback_cleans_uncommitted_meta_when_drive_missed_first_generation() {
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 22);
        // Take n3:data2 offline during gen=1 so it has no xl.meta and no xl.meta.bkp.
        cluster.set_drive_offline("n3", 1, true);
        cluster
            .put_object("n1", "bkt", "obj", b"v1", PutConditions::default())
            .await
            .expect("v1 degraded put");
        cluster.set_drive_offline("n3", 1, false);

        // Plant failed gen=2 directly on n3:data2 (which has no xl.meta.bkp) and invoke rollback.
        let disk = &cluster.nodes["n3"].disks[1];
        let meta = XlMeta {
            bucket: "bkt".into(),
            key: "obj".into(),
            version_id: "failed-g2".into(),
            generation: 2,
            fence_token: 0,
            is_delete_marker: false,
            orig_len: 2,
            payload_sha256: sha256_hex(b"v2"),
            shard_index: 5,
            shard_sha256: sha256_hex(b"v2"),
        };
        disk.write_file(
            "bkt/obj/xl.meta",
            Bytes::from(serde_json::to_vec(&meta).unwrap()),
        )
        .await
        .unwrap();
        let rb = RollbackMetaReq {
            drive_idx: 1,
            bucket: "bkt".into(),
            key: "obj".into(),
            failed_generation: 2,
        };
        cluster
            .network
            .call(
                "n1",
                "n3",
                RpcFrame::new(METHOD_DISK_ROLLBACK, serde_json::to_vec(&rb).unwrap()),
            )
            .await
            .unwrap();
        assert!(matches!(
            disk.read_file("bkt/obj/xl.meta").await,
            Err(DiskError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn concurrent_writers_with_if_match_cas_serialize_linearizably() {
        let cluster = Arc::new(SimCluster::new(TopologyKind::FourByFour.spec(), 23));
        let init = cluster
            .put_object("n1", "bkt", "cas-key", b"base", PutConditions::default())
            .await
            .expect("seed base");

        let c_a = Arc::clone(&cluster);
        let c_b = Arc::clone(&cluster);
        let etag_a = init.payload_sha256.clone();
        let etag_b = init.payload_sha256;

        let (res_a, res_b) = tokio::join!(
            c_a.put_object(
                "n1",
                "bkt",
                "cas-key",
                b"writer-a",
                PutConditions {
                    if_match_sha256: Some(etag_a),
                    ..PutConditions::default()
                }
            ),
            c_b.put_object(
                "n2",
                "bkt",
                "cas-key",
                b"writer-b",
                PutConditions {
                    if_match_sha256: Some(etag_b),
                    ..PutConditions::default()
                }
            )
        );
        let successes = usize::from(res_a.is_ok()) + usize::from(res_b.is_ok());
        assert_eq!(
            successes, 1,
            "expected exactly 1 CAS winner: a={res_a:?}, b={res_b:?}"
        );
    }

    #[tokio::test]
    async fn storage_nodes_reject_stale_fence_token_writes() {
        let cluster = SimCluster::new(TopologyKind::FourByFour.spec(), 27);
        cluster
            .put_object_with_explicit_fence("n1", "bkt", "fenced", b"v-new-fence", 10)
            .await
            .expect("commit with fence 10");

        let stale = cluster
            .put_object_with_explicit_fence("n2", "bkt", "fenced", b"zombie-stale-write", 5)
            .await;
        assert!(
            matches!(stale, Err(StoreError::WriteQuorumNotMet { .. })),
            "stale fence write must be rejected by storage nodes: {stale:?}"
        );
        let got = cluster
            .get_object("n3", "bkt", "fenced")
            .await
            .expect("read intact object");
        assert_eq!(got.payload, b"v-new-fence");
        let probes = cluster.probes.snapshot();
        assert!(
            probes
                .get("ecstore.stale_fence_rejected")
                .is_some_and(|s| s.pass_count > 0)
        );
    }

    #[tokio::test]
    async fn delete_object_succeeds_under_100_percent_enospc_and_reclaims_space() {
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 31);
        let big = vec![0x5Au8; 16 * 1024];
        cluster
            .put_object("n1", "bkt", "obj-full", &big, PutConditions::default())
            .await
            .expect("seed large object");

        // Freeze every drive at its exact current byte usage (100% ENOSPC).
        for env in cluster.nodes.values() {
            for disk in &env.disks {
                disk.set_capacity_bytes(Some(disk.used_bytes()));
            }
        }

        // New PUT must fail because every drive is at ENOSPC.
        let blocked = cluster
            .put_object(
                "n1",
                "bkt",
                "obj-next",
                b"blocked-by-enospc",
                PutConditions::default(),
            )
            .await;
        assert!(matches!(blocked, Err(StoreError::WriteQuorumNotMet { .. })));

        // DeleteObject MUST succeed through SimCluster under 100% ENOSPC and free space.
        cluster
            .delete_object("n1", "bkt", "obj-full")
            .await
            .expect("delete_object must succeed under ENOSPC");
        assert!(matches!(
            cluster.get_object("n2", "bkt", "obj-full").await,
            Err(StoreError::NotFound(_))
        ));

        // Follow-up PUT must now succeed using the reclaimed drive space.
        cluster
            .put_object(
                "n1",
                "bkt",
                "obj-next",
                b"reclaimed-space-works",
                PutConditions::default(),
            )
            .await
            .expect("put after ENOSPC delete reclaim");
        let got = cluster.get_object("n3", "bkt", "obj-next").await.unwrap();
        assert_eq!(got.payload, b"reclaimed-space-works");
    }

    #[tokio::test]
    async fn heal_fails_closed_on_committed_object_with_unrecoverable_bitrot() {
        let cluster = SimCluster::new(TopologyKind::FourByFour.spec(), 29);
        let v1 = cluster
            .put_object("n1", "bkt", "obj", b"v1-data", PutConditions::default())
            .await
            .expect("put v1");
        let v2 = cluster
            .put_object("n1", "bkt", "obj", b"v2-data", PutConditions::default())
            .await
            .expect("put v2");
        assert!(v2.generation > v1.generation);

        // Corrupt parity_shards + 1 (= 5) shards on committed v2 so only 11 < 12 remain healthy.
        for (node_id, drive_idx, _) in cluster.drive_slots().into_iter().take(5) {
            assert!(cluster.inject_object_bitrot(
                &node_id,
                drive_idx,
                "bkt",
                "obj",
                &v2.version_id
            ));
        }

        let err = cluster.heal_object("n1", "bkt", "obj").await;
        assert!(
            matches!(
                err,
                Err(StoreError::UnrecoverableBitrot {
                    healthy: 11,
                    required: 12,
                    corrupted: 5
                })
            ),
            "expected UnrecoverableBitrot for committed unrecoverable object, got {err:?}"
        );
    }

    #[tokio::test]
    async fn heal_object_locked_enforces_lock_contention_and_renews_lease_under_slowdown() {
        let cfg = ClusterSimConfig {
            auto_advance_clock: true,
            disk_perf: Some(DiskPerfConfig::hdd_default()),
            buggify_prob: 0.0,
        };
        let cluster = SimCluster::new_with_config(TopologyKind::ThreeByTwo.spec(), 37, cfg);
        let put = cluster
            .put_object(
                "n1",
                "bkt",
                "locked-obj",
                b"important-payload",
                PutConditions::default(),
            )
            .await
            .expect("put");

        // Contention check: holding an active foreground lock on `bkt/locked-obj` MUST
        // reject `heal_object_locked` with `StoreError::LockUnavailable`.
        let fg_lock = cluster.lock_client("n1");
        let held = fg_lock
            .acquire("bkt/locked-obj", "fg-writer", 10_000, false)
            .await
            .expect("fg lock");
        let contended = cluster.heal_object_locked("n2", "bkt", "locked-obj").await;
        assert!(
            matches!(contended, Err(StoreError::LockUnavailable(_))),
            "expected LockUnavailable while lock held, got {contended:?}"
        );
        fg_lock.release(&held).await;

        // Wipe 2 drives and apply heavy 40x gray slowdown so repair spans > 2.5s virtual time,
        // exercising automatic lease renewal inside `heal_object_locked`.
        cluster.wipe_drive("n2", 0);
        cluster.wipe_drive("n3", 0);
        cluster.set_drive_gray_slowdown("n2", 0, 40);
        cluster.set_drive_gray_slowdown("n3", 0, 40);
        let healed = cluster
            .heal_object_locked("n1", "bkt", "locked-obj")
            .await
            .expect("heal with lease renewal");
        assert_eq!(healed, 2);

        // Also verify wiped drives + bitrot past parity reports total missing/corrupted > 0.
        cluster.wipe_drive("n2", 0);
        cluster.wipe_drive("n3", 0);
        assert!(cluster.inject_object_bitrot("n1", 0, "bkt", "locked-obj", &put.version_id));
        assert!(cluster.inject_object_bitrot("n1", 1, "bkt", "locked-obj", &put.version_id));
        let unrec = cluster.heal_object_locked("n1", "bkt", "locked-obj").await;
        assert!(
            matches!(
                unrec,
                Err(StoreError::UnrecoverableBitrot {
                    healthy: 2,
                    required: 3,
                    corrupted: 4
                })
            ),
            "expected corrupted=4 (2 wiped + 2 bitrot), got {unrec:?}"
        );
    }

    #[tokio::test]
    async fn bug15_partitioned_unversioned_overwrite_then_delete_adopts_superseded_null_generation()
    {
        let cluster = SimCluster::new(TopologyKind::FourByFour.spec(), 1501);
        let bucket = "bug15-unversioned";
        let key = "overwrite-then-delete";

        // 1. Seed v1 (gen=1) on all 16 drives.
        let v1 = cluster
            .put_object("n1", bucket, key, b"null-gen-1", PutConditions::default())
            .await
            .expect("put v1");
        assert_eq!(v1.generation, 1);

        // 2. Partition/take lagging drive n4:data0 offline during overwrite + absence-delete.
        cluster.set_drive_offline("n4", 0, true);
        let v2 = cluster
            .put_object(
                "n1",
                bucket,
                key,
                b"null-gen-2-overwrite",
                PutConditions::default(),
            )
            .await
            .expect("overwrite v2 on quorum");
        assert_eq!(v2.generation, 2);
        assert_ne!(v1.version_id, v2.version_id);

        let delete_gen = cluster
            .delete_object_unversioned_absence("n1", bucket, key)
            .await
            .expect("unversioned absence-delete on quorum");
        assert_eq!(delete_gen, 3);

        // 3. Rejoin lagging drive (still holding strictly older superseded gen=1 / v1 data_dir).
        cluster.set_drive_offline("n4", 0, false);
        let lagging_meta: XlMeta = serde_json::from_slice(
            &cluster.nodes["n4"].disks[0]
                .read_file(&format!("{bucket}/{key}/xl.meta"))
                .await
                .expect("lagging drive still holds gen=1 xl.meta"),
        )
        .expect("decode lagging xl.meta");
        assert_eq!(lagging_meta.generation, 1);
        assert_eq!(lagging_meta.version_id, v1.version_id);

        // DeleteBucket must fail BEFORE recovery because lagging drive still has stale gen=1.
        assert!(matches!(
            cluster
                .delete_bucket("n1", bucket)
                .await
                .expect("delete_bucket"),
            DeleteBucketOutcome::BucketNotEmpty { .. }
        ));

        // 4. Bug #15 fix: delete recovery adopts the strictly older superseded null generation
        //    cleanly instead of parking as BlockedDeleteGenerationConflict!
        let outcome = cluster
            .recover_unversioned_delete("n1", bucket, key, delete_gen)
            .await
            .expect("recover unversioned delete");
        assert_eq!(
            outcome,
            DeleteRecoveryOutcome::AdoptedAndSettled {
                superseded_drives_adopted: 1,
                rollback_backups_settled: 0,
            }
        );
        assert!(matches!(
            cluster.get_object("n2", bucket, key).await,
            Err(StoreError::NotFound(_))
        ));
        assert!(
            cluster
                .list_objects("n1", bucket)
                .await
                .expect("list")
                .is_empty()
        );
        assert_eq!(
            cluster
                .delete_bucket("n1", bucket)
                .await
                .expect("delete_bucket"),
            DeleteBucketOutcome::Deleted
        );

        // Crash & reboot every drive: bucket deletion must remain durable!
        for env in cluster.nodes.values() {
            for disk in &env.disks {
                disk.crash_and_reboot();
            }
        }
        assert_eq!(
            cluster
                .delete_bucket("n1", bucket)
                .await
                .expect("delete_bucket after reboot"),
            DeleteBucketOutcome::Deleted
        );

        // Negative control: a strictly NEWER live generation (> delete_gen) on a drive MUST
        // still park fail-closed as BlockedDeleteGenerationConflict!
        let conflict_bucket = "bug15-newer-conflict";
        let conflict_key = "newer-live-incarnation";
        cluster
            .put_object(
                "n1",
                conflict_bucket,
                conflict_key,
                b"v1",
                PutConditions::default(),
            )
            .await
            .expect("put v1");
        let stale_del_gen = cluster
            .delete_object_unversioned_absence("n1", conflict_bucket, conflict_key)
            .await
            .expect("delete v1");
        assert_eq!(stale_del_gen, 2);
        // Simulate a newer incarnation written on one drive with gen=3 > stale_del_gen=2.
        let newer_meta = XlMeta {
            bucket: conflict_bucket.into(),
            key: conflict_key.into(),
            version_id: "newer-v3".into(),
            generation: 3,
            fence_token: 0,
            is_delete_marker: false,
            orig_len: 4,
            payload_sha256: sha256_hex(b"live"),
            shard_index: 0,
            shard_sha256: sha256_hex(b"live"),
        };
        let d0 = &cluster.nodes["n1"].disks[0];
        d0.create_dir_all(&format!("{conflict_bucket}/{conflict_key}"))
            .await
            .unwrap();
        d0.write_file(
            &format!("{conflict_bucket}/{conflict_key}/xl.meta"),
            Bytes::from(serde_json::to_vec(&newer_meta).unwrap()),
        )
        .await
        .unwrap();
        let blocked = cluster
            .recover_unversioned_delete("n1", conflict_bucket, conflict_key, stale_del_gen)
            .await
            .expect("recover must classify conflict");
        assert_eq!(
            blocked,
            DeleteRecoveryOutcome::BlockedDeleteGenerationConflict {
                conflicting_generation: 3,
                delete_generation: 2,
            }
        );
    }

    #[tokio::test]
    async fn bug18a_partitioned_overwrite_reclaims_divergent_rollback_backup() {
        let cluster = SimCluster::new(TopologyKind::FourByFour.spec(), 1801);
        let bucket = "bug18a-rollback";
        let key = "divergent-overwrite";

        // 1. Put v1 (D1, gen=1) across all 16 drives.
        let v1 = cluster
            .put_object("n1", bucket, key, b"payload-v1", PutConditions::default())
            .await
            .expect("put v1");

        // 2. Partition lagging drive n4:data0 during v2 (D2, gen=2).
        cluster.set_drive_offline("n4", 0, true);
        let v2 = cluster
            .put_object("n1", bucket, key, b"payload-v2", PutConditions::default())
            .await
            .expect("put v2");
        assert_eq!(v2.generation, 2);

        // 3. Rejoin n4:data0; v3 (D3, gen=3) commits on quorum while n4:data0 records a lagging
        //    rollback_dir/xl.meta.bkp whose old_data_dir (D1) != quorum data_dir (D3) AND != D2!
        cluster.set_drive_offline("n4", 0, false);
        cluster.set_drive_offline("n4", 0, true);
        let v3 = cluster
            .put_object(
                "n1",
                bucket,
                key,
                b"payload-v3-quorum",
                PutConditions::default(),
            )
            .await
            .expect("put v3");
        assert_eq!(v3.generation, 3);
        cluster.set_drive_offline("n4", 0, false);

        let divergent_bkp = RollbackBackupMeta {
            bucket: bucket.into(),
            key: key.into(),
            old_data_dir: v1.version_id.clone(),
            old_generation: v1.generation,
            new_data_dir: v3.version_id.clone(),
            new_generation: v3.generation,
            is_pure_write_rollback: true,
        };
        cluster
            .write_rollback_backup("n4", 0, bucket, key, "rb-divergent-18a", &divergent_bkp)
            .await
            .expect("plant divergent rollback backup");

        // 4. Reclaim divergent rollback backups and heal lagging drive to quorum D3.
        let reclaimed = cluster
            .reclaim_divergent_rollback_backups("n1", bucket, key)
            .await
            .expect("reclaim divergent rollback backups");
        assert!(reclaimed >= 1);

        // Verify zero rollback backups or obsolete D1 shards remain on n4:data0 and full convergence.
        let n4_files = cluster.nodes["n4"].disks[0].all_files();
        assert!(
            !n4_files.iter().any(|p| p.contains("xl.meta.bkp")),
            "lagging rollback_dir/xl.meta.bkp was not reclaimed: {n4_files:?}"
        );
        assert!(
            !n4_files.iter().any(|p| p.contains(&v1.version_id)),
            "obsolete old_data_dir shard was not reclaimed: {n4_files:?}"
        );
        let got = cluster
            .get_object("n2", bucket, key)
            .await
            .expect("read v3");
        assert_eq!(got.payload, b"payload-v3-quorum");
        let errors = cluster
            .verify_cluster_convergence(bucket, &[key.to_string()])
            .await;
        assert!(errors.is_empty(), "{errors:?}");

        // Negative control: a rollback backup pointing at live quorum_data_dir (old_gen == quorum_gen)
        // MUST NOT destroy the live quorum data dir!
        let live_guard_bkp = RollbackBackupMeta {
            bucket: bucket.into(),
            key: key.into(),
            old_data_dir: v3.version_id.clone(),
            old_generation: v3.generation,
            new_data_dir: "uncommitted-v4".into(),
            new_generation: v3.generation + 1,
            is_pure_write_rollback: true,
        };
        cluster
            .write_rollback_backup("n4", 0, bucket, key, "rb-live-guard", &live_guard_bkp)
            .await
            .expect("plant live guard rollback backup");
        let reclaimed_live = cluster
            .reclaim_divergent_rollback_backups("n1", bucket, key)
            .await
            .expect("reclaim check");
        assert_eq!(reclaimed_live, 0);
        assert_eq!(
            cluster.get_object("n3", bucket, key).await.unwrap().payload,
            b"payload-v3-quorum"
        );
    }

    #[tokio::test]
    async fn bug18b_committed_absence_delete_settles_pure_write_rollback_backups_for_delete_bucket()
    {
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 1802);
        let bucket = "bug18b-delete-bucket";
        let key = "pure-write-rollback";

        let v1 = cluster
            .put_object("n1", bucket, key, b"v1-data", PutConditions::default())
            .await
            .expect("put v1");
        let v2 = cluster
            .put_object("n1", bucket, key, b"v2-data", PutConditions::default())
            .await
            .expect("put v2");

        // Plant stranded pure write rollback backups on two drives before committed absence-delete.
        let pure_bkp = RollbackBackupMeta {
            bucket: bucket.into(),
            key: key.into(),
            old_data_dir: v1.version_id.clone(),
            old_generation: v1.generation,
            new_data_dir: v2.version_id.clone(),
            new_generation: v2.generation,
            is_pure_write_rollback: true,
        };
        cluster
            .write_rollback_backup("n2", 0, bucket, key, "rb-write-0", &pure_bkp)
            .await
            .expect("plant backup 0");
        cluster
            .write_rollback_backup("n3", 1, bucket, key, "rb-write-1", &pure_bkp)
            .await
            .expect("plant backup 1");

        // Commit unversioned absence-delete across quorum.
        let delete_gen = cluster
            .delete_object_unversioned_absence("n1", bucket, key)
            .await
            .expect("absence delete");
        assert_eq!(delete_gen, 3);

        // Before recovery, DeleteBucket fails with BucketNotEmpty due to stranded rollback backups.
        assert!(matches!(
            cluster
                .delete_bucket("n1", bucket)
                .await
                .expect("pre-recovery delete_bucket"),
            DeleteBucketOutcome::BucketNotEmpty { .. }
        ));

        // Bug #18B fix: delete recovery settles pure write rollback backups cleanly instead of
        // returning DeleteRecoveryLegacyAmbiguous, allowing DeleteBucket to succeed!
        let settled = cluster
            .recover_unversioned_delete("n1", bucket, key, delete_gen)
            .await
            .expect("settle rollback backups");
        assert_eq!(
            settled,
            DeleteRecoveryOutcome::AdoptedAndSettled {
                superseded_drives_adopted: 0,
                rollback_backups_settled: 2,
            }
        );
        assert_eq!(
            cluster
                .delete_bucket("n1", bucket)
                .await
                .expect("delete_bucket"),
            DeleteBucketOutcome::Deleted
        );

        // Negative control: unknown non-rollback legacy residue MUST still fail closed as
        // DeleteRecoveryLegacyAmbiguous and block DeleteBucket!
        let legacy_bucket = "bug18b-unknown-legacy";
        let legacy_key = "unknown-residue";
        cluster
            .put_object(
                "n1",
                legacy_bucket,
                legacy_key,
                b"live",
                PutConditions::default(),
            )
            .await
            .expect("put");
        let legacy_del_gen = cluster
            .delete_object_unversioned_absence("n1", legacy_bucket, legacy_key)
            .await
            .expect("absence delete");
        let d = &cluster.nodes["n2"].disks[0];
        d.create_dir_all(&format!("{legacy_bucket}/{legacy_key}"))
            .await
            .unwrap();
        d.write_file(
            &format!("{legacy_bucket}/{legacy_key}/unknown-legacy.dat"),
            Bytes::from_static(b"ambiguous-user-file"),
        )
        .await
        .unwrap();
        let ambiguous = cluster
            .recover_unversioned_delete("n1", legacy_bucket, legacy_key, legacy_del_gen)
            .await
            .expect("classify unknown legacy");
        assert!(matches!(
            ambiguous,
            DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous {
                ref residue_entry,
                ..
            } if residue_entry == "unknown-legacy.dat"
        ));
        assert!(matches!(
            cluster
                .delete_bucket("n1", legacy_bucket)
                .await
                .expect("delete_bucket"),
            DeleteBucketOutcome::BucketNotEmpty { .. }
        ));
    }
}
