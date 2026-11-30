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
    METHOD_LOCK_ACQUIRE, METHOD_LOCK_CANCEL, METHOD_LOCK_CONFIRM, METHOD_LOCK_RELEASE,
    METHOD_LOCK_RENEW, NodeLockService, QuorumLockClient,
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
    DiskError, DiskFaultConfig, DiskIo, DiskIoMetrics, DiskPerfConfig, SimDiskIo, current_io_class,
    with_io_class,
};
use rustfs_dst_runtime::network::{NetError, Network, RpcFrame, RpcHandler, SimNetwork};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use thiserror::Error;

const METHOD_DISK_STAGE: &str = "rustfs.disk.StageShard";
const METHOD_DISK_COMMIT: &str = "rustfs.disk.CommitShard";
const METHOD_DISK_ROLLBACK: &str = "rustfs.disk.RollbackMeta";
const METHOD_DISK_CLEANUP_BKP: &str = "rustfs.disk.CleanupBackup";
const METHOD_DISK_CLEANUP_TX: &str = "rustfs.disk.CleanupTx";
const METHOD_DISK_READ: &str = "rustfs.disk.ReadShard";
const METHOD_DISK_LIST_BUCKET: &str = "rustfs.disk.ListBucket";
const METHOD_DISK_HEAL_WRITE: &str = "rustfs.disk.HealWrite";
const METHOD_DISK_STAGE_PART: &str = "rustfs.disk.StagePart";
const METHOD_DISK_READ_PART: &str = "rustfs.disk.ReadPart";
const METHOD_DISK_CLEANUP_MP: &str = "rustfs.disk.CleanupMultipart";
const METHOD_DISK_CLEANUP_PART: &str = "rustfs.disk.CleanupPart";
const METHOD_DISK_SWEEP_TMP: &str = "rustfs.disk.SweepTmp";

type ShardReadEntry = (usize, XlMeta, Option<Vec<u8>>);

/// Version history entry embedded inside `xl.meta` for versioned S3 buckets
/// (mirroring `rustfs-filemeta::FileMeta` multi-version atomic metadata).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionEntry {
    pub version_id: String,
    pub generation: u64,
    pub is_delete_marker: bool,
    pub orig_len: usize,
    pub payload_sha256: String,
    pub shard_sha256: String,
}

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
    #[error("stale fencing token rejected: {0}")]
    StaleFence(String),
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
    /// Monotonic distributed-lock fencing epoch that authorized this commit.
    #[serde(default)]
    pub fence_token: u64,
    pub is_delete_marker: bool,
    pub orig_len: usize,
    pub payload_sha256: String,
    pub shard_index: usize,
    pub shard_sha256: String,
    /// Full version stack (oldest -> newest) when written via versioned S3 APIs.
    #[serde(default)]
    pub version_history: Vec<VersionEntry>,
}

impl XlMeta {
    fn visible_versions(&self) -> Vec<VersionEntry> {
        // A permanent deletion writes an internal tombstone with an empty digest.
        // Ordinary deletes store SHA-256 of the empty payload.
        if self.version_history.is_empty()
            && !(self.is_delete_marker && self.payload_sha256.is_empty())
        {
            vec![VersionEntry {
                version_id: self.version_id.clone(),
                generation: self.generation,
                is_delete_marker: self.is_delete_marker,
                orig_len: self.orig_len,
                payload_sha256: self.payload_sha256.clone(),
                shard_sha256: self.shard_sha256.clone(),
            }]
        } else {
            self.version_history.clone()
        }
    }
}

/// Use the quorum-selected version stack on every drive. Only that drive can
/// supply its historical shard checksums; a drive that missed a version has none.
fn history_for_drive(versions: &[VersionEntry], local_meta: Option<&XlMeta>) -> Vec<VersionEntry> {
    let checksums: BTreeMap<_, _> = local_meta
        .into_iter()
        .flat_map(XlMeta::visible_versions)
        .map(|v| (v.version_id, v.shard_sha256))
        .collect();
    let mut history = versions.to_vec();
    for entry in &mut history {
        entry.shard_sha256 = checksums
            .get(&entry.version_id)
            .cloned()
            .unwrap_or_default();
    }
    history
}

/// Summary of an object version returned by [`SimCluster::list_object_versions`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectVersionInfo {
    pub version_id: String,
    pub generation: u64,
    pub is_latest: bool,
    pub is_delete_marker: bool,
    pub payload_sha256: String,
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
    #[serde(default)]
    failed_version_id: String,
    /// Metadata-only version deletions reuse a previously committed shard.
    #[serde(default)]
    preserve_version_data: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CleanupTxReq {
    drive_idx: usize,
    tx_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CleanupBkpReq {
    drive_idx: usize,
    bucket: String,
    key: String,
    committed_generation: u64,
    committed_version_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReadShardReq {
    drive_idx: usize,
    bucket: String,
    key: String,
    include_data: bool,
    /// When `Some(ver)`, read the specific historical version's shard from `version_history`.
    #[serde(default)]
    requested_version_id: Option<String>,
}

#[allow(clippy::large_enum_variant)]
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
    /// Keys whose `xl.meta` existed on this drive but failed JSON/CRC decode.
    #[serde(default)]
    corrupt_keys: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct HealWriteReq {
    tx_id: String,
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

/// Combined per-node RPC router hosting local drives and local lock table.
struct NodeRpcServer {
    disks: Vec<Arc<SimDiskIo>>,
    locks: NodeLockService,
    crashes: CrashRegistry,
    buggify: Buggify,
}

impl NodeRpcServer {
    fn disk(&self, idx: usize) -> Result<&Arc<SimDiskIo>, NetError> {
        self.disks
            .get(idx)
            .ok_or_else(|| NetError::Io(format!("invalid drive_idx {idx}")))
    }

    async fn handle_stage(&self, req: CommitShardReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let full_key = format!("{}/{}", req.meta.bucket, req.meta.key);
        let tmp_dir = format!(".rustfs.sys/tmp/{}", req.tx_id);
        let tmp_part = format!("{tmp_dir}/part.1");
        let tmp_meta = format!("{tmp_dir}/xl.meta");
        let dst_meta = format!("{}/{}/xl.meta", req.meta.bucket, req.meta.key);

        // Reject stale generation or stale fencing token writes upfront (disk fence).
        if let Ok(existing_bytes) = disk.read_file(&dst_meta).await
            && let Ok(existing_meta) = serde_json::from_slice::<XlMeta>(&existing_bytes)
        {
            if req.meta.fence_token > 0 && existing_meta.fence_token > req.meta.fence_token {
                return Err(NetError::Io(format!(
                    "stale fence_token {} < existing {}",
                    req.meta.fence_token, existing_meta.fence_token
                )));
            }
            if existing_meta.generation >= req.meta.generation {
                return Err(NetError::Io(format!(
                    "stale generation {} <= existing {}",
                    req.meta.generation, existing_meta.generation
                )));
            }
        }

        let meta_bytes =
            Bytes::from(serde_json::to_vec(&req.meta).map_err(|e| NetError::Io(e.to_string()))?);

        // Phase 1: Stage shard + xl.meta in `.rustfs.sys/tmp/<tx_id>` and fsync.
        disk.create_dir_all(&tmp_dir)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        if !req.meta.is_delete_marker && !req.shard_bytes.is_empty() {
            disk.write_file(&tmp_part, Bytes::from(req.shard_bytes))
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.fsync_file(&tmp_part)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
        }
        disk.write_file(&tmp_meta, meta_bytes)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        disk.fsync_file(&tmp_meta)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        disk.fsync_dir(&tmp_dir)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;

        // Crash window: MetaWriteAfterTmpBeforeRename (pre-commit).
        if self.crashes.take_if_armed_for_drive(
            CrashPoint::MetaWriteAfterTmpBeforeRename,
            &full_key,
            req.drive_idx,
        ) {
            disk.crash_and_reboot();
            return Err(NetError::Io(
                "crash at MetaWriteAfterTmpBeforeRename".to_string(),
            ));
        }

        if req.is_multipart_commit
            && self.crashes.take_if_armed_for_drive(
                CrashPoint::MultipartBeforeCommitRename,
                &full_key,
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

        // Reject stale generation or stale fencing token writes (disk fence).
        if let Ok(existing_bytes) = disk.read_file(&dst_meta).await
            && let Ok(existing_meta) = serde_json::from_slice::<XlMeta>(&existing_bytes)
        {
            if req.meta.fence_token > 0 && existing_meta.fence_token > req.meta.fence_token {
                let _ = disk.remove_dir_all(&tmp_dir).await;
                return Err(NetError::Io(format!(
                    "stale fence_token {} < existing {}",
                    req.meta.fence_token, existing_meta.fence_token
                )));
            }
            if existing_meta.generation >= req.meta.generation {
                let _ = disk.remove_dir_all(&tmp_dir).await;
                return Err(NetError::Io(format!(
                    "stale generation {} <= existing {}",
                    req.meta.generation, existing_meta.generation
                )));
            }
        }

        // Step 2: Ensure bucket & object directories are durable BEFORE the atomic
        // `xl.meta` commit rename so no post-commit `fsync_dir(bucket)` failure can ever
        // leave a ghost-committed `xl.meta` after reporting `Err` to the coordinator!
        disk.create_dir_all(&obj_dir)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        if let Err(e) = disk.fsync_dir(&req.meta.bucket).await {
            disk.crash_and_reboot();
            return Err(NetError::Io(e.to_string()));
        }
        if !req.meta.is_delete_marker && !req.shard_bytes.is_empty() {
            disk.create_dir_all(&ver_dir)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.rename(&tmp_part, &dst_part)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            if let Err(e) = disk.fsync_file(&dst_part).await {
                disk.crash_and_reboot();
                return Err(NetError::Io(e.to_string()));
            }
            if let Err(e) = disk.fsync_dir(&ver_dir).await {
                disk.crash_and_reboot();
                return Err(NetError::Io(e.to_string()));
            }
            if let Err(e) = disk.fsync_dir(&obj_dir).await {
                disk.crash_and_reboot();
                return Err(NetError::Io(e.to_string()));
            }
        }

        // Crash window: RenameAfterDataRename (pre-commit).
        if self.crashes.take_if_armed_for_drive(
            CrashPoint::RenameAfterDataRename,
            &full_key,
            req.drive_idx,
        ) {
            disk.crash_and_reboot();
            return Err(NetError::Io("crash at RenameAfterDataRename".to_string()));
        }

        // Step 3: Write and durably link rollback backup `xl.meta.bkp` BEFORE replacing `xl.meta`.
        if let Ok(old_meta) = disk.read_file(&dst_meta).await {
            disk.write_file(&bkp_meta, old_meta)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            if let Err(e) = disk.fsync_file(&bkp_meta).await {
                disk.crash_and_reboot();
                return Err(NetError::Io(e.to_string()));
            }
            if let Err(e) = disk.fsync_dir(&obj_dir).await {
                disk.crash_and_reboot();
                return Err(NetError::Io(e.to_string()));
            }
        }

        // Crash window: RenameAfterBackupBeforeMetaCommit (pre-commit).
        if self.crashes.take_if_armed_for_drive(
            CrashPoint::RenameAfterBackupBeforeMetaCommit,
            &full_key,
            req.drive_idx,
        ) {
            disk.crash_and_reboot();
            return Err(NetError::Io(
                "crash at RenameAfterBackupBeforeMetaCommit".to_string(),
            ));
        }

        if req.meta.is_delete_marker
            && self.crashes.take_if_armed_for_drive(
                CrashPoint::DeleteBeforeMetaRename,
                &full_key,
                req.drive_idx,
            )
        {
            disk.crash_and_reboot();
            return Err(NetError::Io("crash at DeleteBeforeMetaRename".to_string()));
        }

        // Step 4: Atomic commit rename `tmp/xl.meta` -> `obj/xl.meta`.
        disk.rename(&tmp_meta, &dst_meta)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;

        // Crash window: RenameAfterMetaCommit (after volatile rename, before fsync_dir).
        if self.crashes.take_if_armed_for_drive(
            CrashPoint::RenameAfterMetaCommit,
            &full_key,
            req.drive_idx,
        ) {
            disk.crash_and_reboot();
            return Err(NetError::Io("crash at RenameAfterMetaCommit".to_string()));
        }

        if req.meta.is_delete_marker
            && self.crashes.take_if_armed_for_drive(
                CrashPoint::DeleteAfterMetaRenameBeforeFsync,
                &full_key,
                req.drive_idx,
            )
        {
            disk.crash_and_reboot();
            return Err(NetError::Io(
                "crash at DeleteAfterMetaRenameBeforeFsync".to_string(),
            ));
        }

        // Step 5: Seal commit durability with `fsync_file` + `fsync_dir` (the single final
        // atomic commit point — `bucket` dir and `xl.meta.bkp` were already synced in Steps 2-3).
        // On fsync EIO (`fsyncgate`), drop volatile state back to durable disk image
        // before returning error so un-flushed renames never linger as readable cache!
        if let Err(e) = disk.fsync_file(&dst_meta).await {
            disk.crash_and_reboot();
            return Err(NetError::Io(e.to_string()));
        }
        if let Err(e) = disk.fsync_dir(&obj_dir).await {
            disk.crash_and_reboot();
            return Err(NetError::Io(e.to_string()));
        }

        if req.is_multipart_commit
            && self.crashes.take_if_armed_for_drive(
                CrashPoint::MultipartAfterCommitBeforeCleanup,
                &full_key,
                req.drive_idx,
            )
        {
            disk.crash_and_reboot();
            return Err(NetError::Io(
                "crash at MultipartAfterCommitBeforeCleanup".to_string(),
            ));
        }

        // Step 6: Clean up temp dir (unless buggify leaves an orphan for GC testing).
        // CRITICAL 2PC SAFETY: Keep `xl.meta.bkp` intact until the coordinator confirms
        // cluster write quorum and sends `METHOD_DISK_CLEANUP_BKP`, so a sub-quorum
        // rollback can ALWAYS atomically restore the previous committed `xl.meta`!
        if !self
            .buggify
            .should_fire_with_prob("ecstore.skip_tmp_cleanup", 0.15)
        {
            let _ = disk.remove_dir_all(&tmp_dir).await;
            let _ = disk.fsync_dir(".rustfs.sys/tmp").await;
        }

        Ok(RpcFrame::new(METHOD_DISK_COMMIT, Vec::new()))
    }

    async fn handle_cleanup_bkp(&self, req: CleanupBkpReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let obj_dir = format!("{}/{}", req.bucket, req.key);
        let dst_meta = format!("{obj_dir}/xl.meta");
        let bkp_meta = format!("{obj_dir}/xl.meta.bkp");

        if !self
            .buggify
            .should_fire_with_prob("ecstore.skip_bkp_cleanup", 0.05)
            && let Ok(cur_bytes) = disk.read_file(&dst_meta).await
            && let Ok(cur_meta) = serde_json::from_slice::<XlMeta>(&cur_bytes)
            && cur_meta.generation == req.committed_generation
            && cur_meta.version_id == req.committed_version_id
            && disk.stat(&bkp_meta).await.is_ok()
        {
            let _ = disk.remove_file(&bkp_meta).await;
            let _ = disk.fsync_dir(&obj_dir).await;
        }
        Ok(RpcFrame::new(METHOD_DISK_CLEANUP_BKP, Vec::new()))
    }

    async fn handle_rollback(&self, req: RollbackMetaReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let obj_dir = format!("{}/{}", req.bucket, req.key);
        let dst_meta = format!("{obj_dir}/xl.meta");
        let bkp_meta = format!("{obj_dir}/xl.meta.bkp");

        if let Ok(cur_bytes) = disk.read_file(&dst_meta).await
            && let Ok(cur_meta) = serde_json::from_slice::<XlMeta>(&cur_bytes)
            && cur_meta.generation == req.failed_generation
            && (req.failed_version_id.is_empty() || cur_meta.version_id == req.failed_version_id)
        {
            // Restore backup ATOMICALLY via rename (never in-place write_file!).
            if disk.stat(&bkp_meta).await.is_ok() {
                let _ = disk.rename(&bkp_meta, &dst_meta).await;
                let _ = disk.fsync_file(&dst_meta).await;
            } else {
                // Unconditionally remove `dst_meta` even when `failed_generation > 1`
                // on a drive that missed earlier generations ([D-03]).
                let _ = disk.remove_file(&dst_meta).await;
            }
            if !req.preserve_version_data {
                let _ = disk
                    .remove_dir_all(&format!("{obj_dir}/{}", cur_meta.version_id))
                    .await;
            }
            let _ = disk.fsync_dir(&obj_dir).await;
        }
        Ok(RpcFrame::new(METHOD_DISK_ROLLBACK, Vec::new()))
    }

    async fn handle_cleanup_tx(&self, req: CleanupTxReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let tmp_dir = format!(".rustfs.sys/tmp/{}", req.tx_id);
        let _ = disk.remove_dir_all(&tmp_dir).await;
        let _ = disk.fsync_dir(".rustfs.sys/tmp").await;
        Ok(RpcFrame::new(METHOD_DISK_CLEANUP_TX, Vec::new()))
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
                    let shard_bytes = if req.include_data {
                        let target_ver = req
                            .requested_version_id
                            .as_deref()
                            .unwrap_or(&meta.version_id);
                        let is_dm = if let Some(req_ver) = &req.requested_version_id {
                            meta.version_history
                                .iter()
                                .find(|v| &v.version_id == req_ver)
                                .map(|v| v.is_delete_marker)
                                .unwrap_or(meta.is_delete_marker && *req_ver == meta.version_id)
                        } else {
                            meta.is_delete_marker
                        };
                        if !is_dm {
                            let part_path =
                                format!("{}/{}/{target_ver}/part.1", req.bucket, req.key);
                            disk.read_file(&part_path).await.ok().map(|b| b.to_vec())
                        } else {
                            None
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
        let mut corrupt_keys = Vec::new();
        for key in keys {
            let meta_path = format!("{}/{key}/xl.meta", req.bucket);
            match disk.read_file(&meta_path).await {
                Ok(bytes) => match serde_json::from_slice::<XlMeta>(&bytes) {
                    Ok(meta) => metas.push(meta),
                    Err(_) => corrupt_keys.push(key),
                },
                Err(DiskError::NotFound(_)) => {}
                Err(_) => corrupt_keys.push(key),
            }
        }
        let payload = serde_json::to_vec(&ListBucketResp {
            metas,
            corrupt_keys,
        })
        .map_err(|e| NetError::Io(e.to_string()))?;
        Ok(RpcFrame::new(METHOD_DISK_LIST_BUCKET, payload))
    }

    async fn handle_heal_write(&self, req: HealWriteReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let full_key = format!("{}/{}", req.meta.bucket, req.meta.key);
        let obj_dir = format!("{}/{}", req.meta.bucket, req.meta.key);
        let ver_dir = format!("{obj_dir}/{}", req.meta.version_id);
        let dst_part = format!("{ver_dir}/part.1");
        let dst_meta = format!("{obj_dir}/xl.meta");
        let bkp_meta = format!("{obj_dir}/xl.meta.bkp");
        let heal_tmp_dir = format!(".rustfs.sys/tmp/heal-{}", req.tx_id);
        let tmp_part = format!("{heal_tmp_dir}/part.1");
        let tmp_meta = format!("{heal_tmp_dir}/xl.meta");

        // Never overwrite a strictly newer committed generation during heal
        // unless the cluster proved the local entry is an unrecoverable orphan.
        let mut orphan_ver_to_clean: Option<String> = None;
        if let Ok(existing_bytes) = disk.read_file(&dst_meta).await
            && let Ok(existing_meta) = serde_json::from_slice::<XlMeta>(&existing_bytes)
        {
            if !req.force_overwrite_orphan
                && (existing_meta.generation > req.meta.generation
                    || (existing_meta.generation == req.meta.generation
                        && existing_meta.fence_token > req.meta.fence_token))
            {
                return Ok(RpcFrame::new(METHOD_DISK_HEAL_WRITE, Vec::new()));
            }
            if req.force_overwrite_orphan
                && existing_meta.version_id != req.meta.version_id
                && !req
                    .meta
                    .version_history
                    .iter()
                    .any(|v| v.version_id == existing_meta.version_id)
            {
                orphan_ver_to_clean = Some(existing_meta.version_id);
            }
        }

        // Atomic crash-consistent heal: stage in `.rustfs.sys/tmp/heal-...`,
        // fsync files, then atomically rename into place (NEVER in-place overwrite!).
        disk.create_dir_all(&heal_tmp_dir)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        disk.create_dir_all(&obj_dir)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;

        if !req.meta.is_delete_marker && !req.shard_bytes.is_empty() {
            disk.write_file(&tmp_part, Bytes::from(req.shard_bytes))
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.fsync_file(&tmp_part)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.create_dir_all(&ver_dir)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.rename(&tmp_part, &dst_part)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            if let Err(e) = disk.fsync_file(&dst_part).await {
                disk.crash_and_reboot();
                return Err(NetError::Io(e.to_string()));
            }
            if let Err(e) = disk.fsync_dir(&ver_dir).await {
                disk.crash_and_reboot();
                return Err(NetError::Io(e.to_string()));
            }
        }

        let meta_bytes =
            Bytes::from(serde_json::to_vec(&req.meta).map_err(|e| NetError::Io(e.to_string()))?);
        disk.write_file(&tmp_meta, meta_bytes)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        disk.fsync_file(&tmp_meta)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        disk.fsync_dir(&heal_tmp_dir)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;

        if self.crashes.take_if_armed_for_drive(
            CrashPoint::HealAfterShardWriteBeforeMetaRename,
            &full_key,
            req.drive_idx,
        ) {
            disk.crash_and_reboot();
            return Err(NetError::Io(
                "crash at HealAfterShardWriteBeforeMetaRename".to_string(),
            ));
        }

        disk.rename(&tmp_meta, &dst_meta)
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
        let _ = disk.remove_file(&bkp_meta).await;
        if let Some(orphan_ver) = orphan_ver_to_clean {
            let _ = disk
                .remove_dir_all(&format!("{obj_dir}/{orphan_ver}"))
                .await;
        }
        disk.fsync_dir(&obj_dir)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        disk.fsync_dir(&req.meta.bucket)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        let _ = disk.remove_dir_all(&heal_tmp_dir).await;
        let _ = disk.fsync_dir(".rustfs.sys/tmp").await;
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
        disk.fsync_dir(&dir)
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
        // Also sweep any stranded `xl.meta.bkp` files whose `xl.meta` already committed.
        let bkp_files: Vec<String> = disk
            .all_files()
            .into_iter()
            .filter(|p| p.ends_with("/xl.meta.bkp"))
            .collect();
        for bkp in bkp_files {
            let meta_path = bkp.trim_end_matches(".bkp");
            if disk.stat(meta_path).await.is_ok() {
                let _ = disk.remove_file(&bkp).await;
                if let Some((parent, _)) = bkp.rsplit_once('/') {
                    let _ = disk.fsync_dir(parent).await;
                }
            }
        }
        Ok(RpcFrame::new(METHOD_DISK_SWEEP_TMP, Vec::new()))
    }
}

#[async_trait]
impl RpcHandler for NodeRpcServer {
    async fn handle(&self, from: &str, request: RpcFrame) -> Result<RpcFrame, NetError> {
        match request.method.as_str() {
            METHOD_LOCK_ACQUIRE | METHOD_LOCK_CONFIRM | METHOD_LOCK_CANCEL | METHOD_LOCK_RENEW
            | METHOD_LOCK_RELEASE => self.locks.handle(from, request).await,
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
            METHOD_DISK_CLEANUP_BKP => {
                let req: CleanupBkpReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_cleanup_bkp(req).await
            }
            METHOD_DISK_CLEANUP_TX => {
                let req: CleanupTxReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_cleanup_tx(req).await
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

impl SimCluster {
    pub fn new(topology: TopologySpec, seed: u64) -> Self {
        Self::new_with_config(topology, seed, ClusterSimConfig::default())
    }

    pub fn new_discrete_event(topology: TopologySpec, seed: u64) -> Self {
        Self::new_with_config(
            topology,
            seed,
            ClusterSimConfig {
                auto_advance_clock: false,
                ..Default::default()
            },
        )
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
        let rng = SimRng::from_seed(seed);
        let network = SimNetwork::new(clock.clone(), rng.fork("network"));
        let crashes = CrashRegistry::new();
        let buggify = Buggify::seeded(seed, config.buggify_prob);
        let probes = ProbeRegistry::new();

        let mut nodes = BTreeMap::new();
        let mut lock_services = BTreeMap::new();
        for node_id in topology.node_ids() {
            let env = SimNodeEnv::new_with_disk_perf(
                node_id.clone(),
                &clock,
                &rng,
                network.clone(),
                topology.drives_per_node,
                config.disk_perf.clone(),
            );
            let lock_svc = if topology.nodes == 1 {
                NodeLockService::new_local(env.clock.clone())
            } else {
                NodeLockService::new(env.clock.clone())
            };
            let server = Arc::new(NodeRpcServer {
                disks: env.disks.clone(),
                locks: lock_svc.clone(),
                crashes: crashes.clone(),
                buggify: buggify.clone(),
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

    /// Simulate an ALICE-style power loss on a node (partial/reordered dirty page-cache
    /// flush + silent sector tearing on un-fsynced writes).
    pub fn crash_node_alice(&self, node_id: &str) {
        self.network.set_node_down(node_id, true);
        if let Some(env) = self.nodes.get(node_id) {
            for disk in &env.disks {
                disk.crash_and_reboot_with_reordered_writeback();
            }
        }
        if let Some(lock_svc) = self.lock_services.get(node_id) {
            lock_svc.clear_on_crash();
        }
    }

    /// Pause/freeze a node (SIGSTOP / GC STW) without losing volatile state.
    pub fn pause_node(&self, node_id: &str) {
        self.network.set_node_paused(node_id, true);
        self.clock.set_node_paused(node_id, true);
    }

    /// Resume a previously paused node.
    pub fn resume_node(&self, node_id: &str) {
        self.network.set_node_paused(node_id, false);
        self.clock.set_node_paused(node_id, false);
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

    /// Configure full [`DiskFaultConfig`] on a single drive (fail-slow, EROFS, fsync EIO, etc.).
    pub fn set_drive_faults(&self, node_id: &str, drive_idx: usize, faults: DiskFaultConfig) {
        if let Some(env) = self.nodes.get(node_id)
            && let Some(disk) = env.disks.get(drive_idx)
        {
            disk.set_faults(faults);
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

    /// Clear network, disk, node, and clock faults before the recovery phase.
    pub fn heal_infrastructure(&self) {
        self.network.heal_all();
        self.clock.clear_faults();
        for (node_id, env) in &self.nodes {
            self.network.set_node_down(node_id, false);
            self.network.set_node_paused(node_id, false);
            for disk in &env.disks {
                disk.set_faults(DiskFaultConfig::default());
                disk.clear_latent_sector_errors();
                disk.set_gray_slowdown(1);
            }
        }
    }

    /// Read `xl.meta` (and optional shard bytes) from all drives.
    ///
    /// Returns `(healthy_responded, corrupt_meta_count, found_entries)`.
    /// Drives returning `CorruptMeta` are NOT counted in `healthy_responded`
    /// because their metadata is unknown — counting them as non-holders would
    /// shrink `unknown_drives` and violate quorum intersection (`W + R > N`).
    async fn read_all_metas(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        include_data: bool,
        requested_version_id: Option<String>,
    ) -> (usize, usize, Vec<ShardReadEntry>) {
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
                requested_version_id: requested_version_id.clone(),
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
        for (ord, node_id, drive_idx, global_idx, res) in join_set.join_all().await {
            ordered[ord] = Some((node_id, drive_idx, global_idx, res));
        }

        let mut healthy_responded = 0usize;
        let mut corrupt_meta_count = 0usize;
        let mut found = Vec::new();
        for (node_id, drive_idx, global_idx, res) in ordered.into_iter().flatten() {
            if let Ok(frame) = res
                && let Ok(resp) = serde_json::from_slice::<ReadShardResp>(&frame.payload)
            {
                match resp {
                    ReadShardResp::Found { meta, shard_bytes } => {
                        healthy_responded += 1;
                        found.push((global_idx, meta, shard_bytes));
                    }
                    ReadShardResp::CorruptMeta => {
                        corrupt_meta_count += 1;
                        self.probes.reachable(
                            "ecstore.xl_meta_bitrot_detected",
                            json!({"bucket": bucket, "key": key, "node": node_id, "drive": drive_idx}),
                        );
                    }
                    ReadShardResp::NotFound => {
                        healthy_responded += 1;
                    }
                }
            }
        }
        (healthy_responded, corrupt_meta_count, found)
    }

    /// Resolve the highest quorum-valid `XlMeta` from `found`, skipping provably
    /// uncommitted orphans (`votes + skipped_higher_votes + unknown < write_quorum`).
    fn resolve_quorum_latest_meta(
        &self,
        healthy_responded: usize,
        found: &[ShardReadEntry],
    ) -> Result<Option<XlMeta>, StoreError> {
        let unknown = self.topology.total_drives.saturating_sub(healthy_responded);
        let mut by_ver: BTreeMap<(u64, u64, String), Vec<&ShardReadEntry>> = BTreeMap::new();
        for entry in found {
            by_ver
                .entry((
                    entry.1.generation,
                    entry.1.fence_token,
                    entry.1.version_id.clone(),
                ))
                .or_default()
                .push(entry);
        }
        let mut skipped_higher_votes = 0usize;
        for (_ver_key, entries) in by_ver.into_iter().rev() {
            let votes = entries.len();
            if votes + skipped_higher_votes + unknown < self.topology.write_quorum {
                skipped_higher_votes += votes;
                continue;
            }
            // Unreadable drives and overwritten votes can make a commit possible,
            // but they cannot certify a version's conditions or version history.
            if votes < self.topology.write_quorum {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: votes,
                    required: self.topology.write_quorum,
                });
            }
            return Ok(Some(entries[0].1.clone()));
        }
        Ok(None)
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
            via_node, bucket, key, payload, false, conditions, false, false, None,
        )
        .await
    }

    /// Execute a versioned `PutObject`, appending the new version to `xl.meta`'s
    /// atomic `version_history` stack so older versions remain readable by `version_id`.
    pub async fn put_object_versioned(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        payload: &[u8],
        conditions: PutConditions,
    ) -> Result<PutResult, StoreError> {
        self.commit_object_inner(
            via_node, bucket, key, payload, false, conditions, false, true, None,
        )
        .await
    }

    /// Execute a `DeleteObject` committing a delete marker across write quorum.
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
            false,
            None,
        )
        .await
    }

    /// Execute a versioned `DeleteObject` (appending a delete marker to `version_history`).
    pub async fn delete_object_versioned(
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
            true,
            None,
        )
        .await
    }

    /// Permanently delete a specific `version_id` from a versioned object's history.
    /// Removing a top delete marker atomically exposes the previous live version again!
    pub async fn delete_object_version(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        target_version_id: &str,
    ) -> Result<PutResult, StoreError> {
        self.commit_object_inner(
            via_node,
            bucket,
            key,
            &[],
            false,
            PutConditions::default(),
            false,
            true,
            Some(target_version_id.to_string()),
        )
        .await
    }

    /// Read a specific historical `version_id` from a versioned object with full
    /// bitrot detection and Reed-Solomon reconstruction.
    pub async fn get_object_version(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        target_version_id: &str,
    ) -> Result<GetResult, StoreError> {
        let (healthy_responded, _corrupt, found) = self
            .read_all_metas(
                via_node,
                bucket,
                key,
                true,
                Some(target_version_id.to_string()),
            )
            .await;
        if healthy_responded < self.topology.read_quorum {
            return Err(StoreError::ReadQuorumNotMet {
                healthy: healthy_responded,
                required: self.topology.read_quorum,
            });
        }
        let Some(latest) = self.resolve_quorum_latest_meta(healthy_responded, &found)? else {
            return Err(StoreError::NotFound(format!(
                "{bucket}/{key}?versionId={target_version_id}"
            )));
        };
        let Some(ver_entry) = latest
            .visible_versions()
            .into_iter()
            .find(|v| v.version_id == target_version_id)
        else {
            return Err(StoreError::NotFound(format!(
                "{bucket}/{key}?versionId={target_version_id}"
            )));
        };
        if ver_entry.is_delete_marker {
            return Err(StoreError::NotFound(format!(
                "{bucket}/{key}?versionId={target_version_id} (delete marker)"
            )));
        }

        let mut healthy_shards = Vec::new();
        for (global_idx, meta, maybe_bytes) in &found {
            let local_version = meta
                .visible_versions()
                .into_iter()
                .find(|v| v.version_id == target_version_id);
            if let (Some(bytes), Some(local)) = (maybe_bytes, local_version)
                && sha256_hex(bytes) == local.shard_sha256
            {
                healthy_shards.push((*global_idx, bytes.clone()));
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
            ver_entry.orig_len,
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        let computed = sha256_hex(&payload);
        if computed != ver_entry.payload_sha256 {
            return Err(StoreError::Internal(
                "reconstructed historical version digest mismatch".to_string(),
            ));
        }
        Ok(GetResult {
            generation: ver_entry.generation,
            version_id: ver_entry.version_id.clone(),
            payload,
            payload_sha256: ver_entry.payload_sha256.clone(),
        })
    }

    /// List all versions (oldest -> newest, marking `is_latest`) for a versioned object.
    pub async fn list_object_versions(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<Vec<ObjectVersionInfo>, StoreError> {
        let (healthy_responded, _corrupt, found) = self
            .read_all_metas(via_node, bucket, key, false, None)
            .await;
        if healthy_responded < self.topology.read_quorum {
            return Err(StoreError::ReadQuorumNotMet {
                healthy: healthy_responded,
                required: self.topology.read_quorum,
            });
        }
        let Some(latest) = self.resolve_quorum_latest_meta(healthy_responded, &found)? else {
            return Ok(Vec::new());
        };
        let versions = latest.visible_versions();
        let last_idx = versions.len().saturating_sub(1);
        Ok(versions
            .into_iter()
            .enumerate()
            .map(|(i, v)| ObjectVersionInfo {
                version_id: v.version_id.clone(),
                generation: v.generation,
                is_latest: i == last_idx,
                is_delete_marker: v.is_delete_marker,
                payload_sha256: v.payload_sha256.clone(),
            })
            .collect())
    }

    /// Attempt an adversarial zombie write carrying a stale expired `fence_token`
    /// (bypassing lock acquisition, simulating a node waking up after a STW pause
    /// believing it still owns an expired lease). Storage-layer fencing MUST reject it!
    pub async fn attempt_zombie_write_with_stale_fence(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        payload: &[u8],
        stale_generation: u64,
        stale_fence_token: u64,
    ) -> Result<PutResult, StoreError> {
        let shards = encode(
            payload,
            self.topology.data_shards,
            self.topology.parity_shards,
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        let version_id = format!("zombie-{}", self.rng.gen_uuid_v4());
        let tx_id = format!("zombie-tx-{}", self.rng.gen_uuid_v4());
        let payload_sha256 = sha256_hex(payload);
        let slots = self.drive_slots();

        let mut staged = Vec::new();
        let mut fence_rejected = 0usize;
        for (node_id, drive_idx, global_idx) in &slots {
            let s = &shards[*global_idx];
            let meta = XlMeta {
                bucket: bucket.to_string(),
                key: key.to_string(),
                version_id: version_id.clone(),
                generation: stale_generation,
                fence_token: stale_fence_token,
                is_delete_marker: false,
                orig_len: payload.len(),
                payload_sha256: payload_sha256.clone(),
                shard_index: *global_idx,
                shard_sha256: s.sha256_hex.clone(),
                version_history: Vec::new(),
            };
            let req = CommitShardReq {
                drive_idx: *drive_idx,
                tx_id: tx_id.clone(),
                meta,
                shard_bytes: s.bytes.clone(),
                is_multipart_commit: false,
            };
            let req_bytes = serde_json::to_vec(&req).expect("serialize zombie req");
            match self
                .network
                .call(
                    via_node,
                    node_id,
                    RpcFrame::new(METHOD_DISK_STAGE, req_bytes.clone()),
                )
                .await
            {
                Ok(_) => staged.push((node_id.clone(), *drive_idx, req_bytes)),
                Err(NetError::Io(msg)) if msg.contains("stale fence_token") => {
                    fence_rejected += 1;
                }
                Err(_) => {}
            }
        }
        if fence_rejected > 0 {
            self.probes.reachable(
                "ecstore.stale_fence_zombie_rejected",
                json!({"key": format!("{bucket}/{key}"), "stale_fence": stale_fence_token, "rejected_drives": fence_rejected}),
            );
        }
        if staged.len() < self.topology.write_quorum {
            for (node_id, drive_idx, _) in staged {
                let cleanup = CleanupTxReq {
                    drive_idx,
                    tx_id: tx_id.clone(),
                };
                let _ = self
                    .network
                    .call(
                        via_node,
                        &node_id,
                        RpcFrame::new(
                            METHOD_DISK_CLEANUP_TX,
                            serde_json::to_vec(&cleanup).expect("cleanup"),
                        ),
                    )
                    .await;
            }
            if fence_rejected > 0 {
                return Err(StoreError::StaleFence(format!(
                    "zombie fence {stale_fence_token} rejected on {fence_rejected} drives"
                )));
            }
            return Err(StoreError::WriteQuorumNotMet {
                acked: 0,
                required: self.topology.write_quorum,
            });
        }
        let mut acked = 0usize;
        for (node_id, _drive_idx, req_bytes) in staged {
            if self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_COMMIT, req_bytes),
                )
                .await
                .is_ok()
            {
                acked += 1;
            }
        }
        if acked >= self.topology.write_quorum {
            Ok(PutResult {
                generation: stale_generation,
                version_id,
                payload_sha256,
            })
        } else {
            Err(StoreError::StaleFence(format!(
                "zombie commit failed quorum ({acked}/{})",
                self.topology.write_quorum
            )))
        }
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
        keep_version_history: bool,
        remove_version_id: Option<String>,
    ) -> Result<PutResult, StoreError> {
        let resource = format!("{bucket}/{key}");
        let lock_client = self.lock_client(via_node);
        let owner = format!("{via_node}-{}", self.rng.gen_uuid_v4());
        let lease = lock_client
            .acquire(&resource, &owner, 10_000, false)
            .await
            .map_err(|e| StoreError::LockUnavailable(e.to_string()))?;

        let (healthy_responded, corrupt, found) = self
            .read_all_metas(via_node, bucket, key, false, None)
            .await;
        let has_conditions = conditions.if_none_match_any
            || conditions.if_match_sha256.is_some()
            || conditions.if_none_match_etag.is_some();
        // On zero-parity single-drive deployments (1x1 SNSD), an online drive whose
        // `xl.meta` suffered unrecoverable bitrot must still allow an unconditional,
        // non-versioned overwrite/delete so the key is not permanently wedged, while
        // conditional (CAS) and versioned operations still fail closed.
        let zero_parity_corrupt_overwrite = self.topology.parity_shards == 0
            && !has_conditions
            && !keep_version_history
            && remove_version_id.is_none()
            && corrupt > 0
            && healthy_responded + corrupt >= self.topology.read_quorum;
        if healthy_responded < self.topology.read_quorum && !zero_parity_corrupt_overwrite {
            lock_client.release(&lease).await;
            return Err(StoreError::ReadQuorumNotMet {
                healthy: healthy_responded,
                required: self.topology.read_quorum,
            });
        }

        // Resolve preconditions ONLY against quorum-valid metadata (never against a
        // 1-drive provably uncommitted orphan!), while bumping `next_gen` above ALL
        // observed generations so the new commit supersedes any leftover orphans.
        let current_latest = if has_conditions || keep_version_history {
            match self.resolve_quorum_latest_meta(healthy_responded, &found) {
                Ok(meta) => meta,
                Err(error) => {
                    lock_client.release(&lease).await;
                    return Err(error);
                }
            }
        } else {
            None
        };
        let max_seen_gen = found
            .iter()
            .map(|(_, m, _)| m.generation)
            .max()
            .unwrap_or(0);
        let max_seen_fence = found
            .iter()
            .map(|(_, m, _)| m.fence_token)
            .max()
            .unwrap_or(0);

        // Enforce S3 conditional write headers (`If-None-Match: *` and `If-Match`).
        if conditions.if_none_match_any
            && let Some(cur) = &current_latest
            && !cur.is_delete_marker
        {
            lock_client.release(&lease).await;
            return Err(StoreError::PreconditionFailed);
        }
        if let Some(expected) = &conditions.if_none_match_etag {
            let bare = etag_bare(expected);
            let blocked = current_latest.as_ref().is_some_and(|meta| {
                !meta.is_delete_marker && (bare == "*" || bare == meta.payload_sha256)
            });
            if blocked {
                lock_client.release(&lease).await;
                return Err(StoreError::PreconditionFailed);
            }
        }
        if let Some(expected_etag) = &conditions.if_match_sha256 {
            let bare = etag_bare(expected_etag);
            let matches = current_latest
                .as_ref()
                .is_some_and(|m| !m.is_delete_marker && bare == m.payload_sha256);
            if !matches {
                lock_client.release(&lease).await;
                return Err(StoreError::PreconditionFailed);
            }
        }

        let next_gen = if zero_parity_corrupt_overwrite {
            max_seen_gen.max(lease.fence_token) + 1
        } else {
            max_seen_gen + 1
        };
        let commit_fence = lease.fence_token.max(max_seen_fence + 1);
        let tx_id = self.rng.gen_uuid_v4().to_string();

        let base_history = if keep_version_history {
            current_latest
                .as_ref()
                .map(XlMeta::visible_versions)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let local_metas: BTreeMap<_, _> =
            found.iter().map(|(slot, meta, _)| (*slot, meta)).collect();

        // Handle permanent deletion of a specific historical version (`DeleteObject(versionId)`).
        if let Some(target_ver) = remove_version_id {
            if !base_history.iter().any(|v| v.version_id == target_ver) {
                lock_client.release(&lease).await;
                return Err(StoreError::NotFound(format!(
                    "{resource}?versionId={target_ver}"
                )));
            }
            let new_top = base_history
                .iter()
                .rfind(|v| v.version_id != target_ver)
                .cloned();
            let slots = self.drive_slots();
            let mut req_payloads = Vec::with_capacity(slots.len());
            let (out_ver, out_sha) = match &new_top {
                Some(top) => (top.version_id.clone(), top.payload_sha256.clone()),
                None => (self.rng.gen_uuid_v4().to_string(), String::new()),
            };
            for (node_id, drive_idx, global_idx) in &slots {
                let mut slot_hist =
                    history_for_drive(&base_history, local_metas.get(global_idx).copied());
                slot_hist.retain(|v| v.version_id != target_ver);
                let meta = match slot_hist.last() {
                    Some(top) => XlMeta {
                        bucket: bucket.to_string(),
                        key: key.to_string(),
                        version_id: top.version_id.clone(),
                        generation: next_gen,
                        fence_token: commit_fence,
                        is_delete_marker: top.is_delete_marker,
                        orig_len: top.orig_len,
                        payload_sha256: top.payload_sha256.clone(),
                        shard_index: *global_idx,
                        shard_sha256: top.shard_sha256.clone(),
                        version_history: slot_hist,
                    },
                    None => XlMeta {
                        bucket: bucket.to_string(),
                        key: key.to_string(),
                        version_id: out_ver.clone(),
                        generation: next_gen,
                        fence_token: commit_fence,
                        is_delete_marker: true,
                        orig_len: 0,
                        payload_sha256: String::new(),
                        shard_index: *global_idx,
                        shard_sha256: String::new(),
                        version_history: Vec::new(),
                    },
                };
                let req = CommitShardReq {
                    drive_idx: *drive_idx,
                    tx_id: tx_id.clone(),
                    meta,
                    shard_bytes: Vec::new(),
                    is_multipart_commit: false,
                };
                req_payloads.push((
                    node_id.clone(),
                    *drive_idx,
                    serde_json::to_vec(&req).expect("serialize CommitShardReq"),
                ));
            }
            return self
                .execute_two_phase_commit(
                    via_node,
                    bucket,
                    key,
                    &resource,
                    &tx_id,
                    next_gen,
                    out_ver,
                    out_sha,
                    MrfReason::DegradedDelete,
                    true,
                    req_payloads,
                    &lock_client,
                    &lease,
                )
                .await;
        }

        let version_id = self.rng.gen_uuid_v4().to_string();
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
            let version_history = if keep_version_history {
                let mut hist =
                    history_for_drive(&base_history, local_metas.get(global_idx).copied());
                hist.push(VersionEntry {
                    version_id: version_id.clone(),
                    generation: next_gen,
                    is_delete_marker,
                    orig_len: payload.len(),
                    payload_sha256: payload_sha256.clone(),
                    shard_sha256: shard_sha256.clone(),
                });
                hist
            } else {
                Vec::new()
            };
            let meta = XlMeta {
                bucket: bucket.to_string(),
                key: key.to_string(),
                version_id: version_id.clone(),
                generation: next_gen,
                fence_token: commit_fence,
                is_delete_marker,
                orig_len: payload.len(),
                payload_sha256: payload_sha256.clone(),
                shard_index: *global_idx,
                shard_sha256,
                version_history,
            };
            let req = CommitShardReq {
                drive_idx: *drive_idx,
                tx_id: tx_id.clone(),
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

        self.execute_two_phase_commit(
            via_node,
            bucket,
            key,
            &resource,
            &tx_id,
            next_gen,
            version_id,
            payload_sha256,
            if is_delete_marker {
                MrfReason::DegradedDelete
            } else {
                MrfReason::DegradedWrite
            },
            false,
            req_payloads,
            &lock_client,
            &lease,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_two_phase_commit(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        resource: &str,
        tx_id: &str,
        next_gen: u64,
        version_id: String,
        payload_sha256: String,
        degraded_reason: MrfReason,
        preserve_version_data: bool,
        req_payloads: Vec<(String, usize, Vec<u8>)>,
        lock_client: &QuorumLockClient,
        lease: &crate::lock::DistributedLease,
    ) -> Result<PutResult, StoreError> {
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
        for (ord, node_id, drive_idx, res) in stage_join.join_all().await {
            stage_results[ord] = Some((node_id, drive_idx, res));
        }

        let mut staged_indices = Vec::new();
        for (ord, (_node_id, _drive_idx, res)) in stage_results.into_iter().flatten().enumerate() {
            if matches!(res, Ok(_) | Err(NetError::ReplyDroppedAfterApply { .. })) {
                staged_indices.push(ord);
            }
        }

        if staged_indices.len() < self.topology.write_quorum {
            self.probes.reachable(
                "ecstore.write_quorum_rollback",
                json!({"key": resource, "acked": staged_indices.len(), "required": self.topology.write_quorum}),
            );
            // Clean up staged `.rustfs.sys/tmp/<tx_id>` on drives that accepted stage.
            for ord in &staged_indices {
                let (node_id, drive_idx, _) = &req_payloads[*ord];
                let cleanup = CleanupTxReq {
                    drive_idx: *drive_idx,
                    tx_id: tx_id.to_string(),
                };
                let _ = self
                    .network
                    .call(
                        via_node,
                        node_id,
                        RpcFrame::new(
                            METHOD_DISK_CLEANUP_TX,
                            serde_json::to_vec(&cleanup).expect("serialize CleanupTxReq"),
                        ),
                    )
                    .await;
            }
            lock_client.release(lease).await;
            return Err(StoreError::WriteQuorumNotMet {
                acked: staged_indices.len(),
                required: self.topology.write_quorum,
            });
        }

        // Phase 2: Publish `xl.meta` concurrently across all staged drives.
        let mut attempted_commit_slots = Vec::with_capacity(staged_indices.len());
        let mut commit_join = tokio::task::JoinSet::new();
        for ord in staged_indices {
            let (node_id, drive_idx, req_bytes) = req_payloads[ord].clone();
            attempted_commit_slots.push((node_id.clone(), drive_idx));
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
        for (ord, node_id, drive_idx, res) in commit_join.join_all().await {
            commit_results[ord] = Some((node_id, drive_idx, res));
        }

        let mut acked = 0usize;
        let mut reply_dropped = 0usize;
        let mut committed_slots = Vec::new();
        for (node_id, drive_idx, res) in commit_results.into_iter().flatten() {
            match res {
                Ok(_) => {
                    acked += 1;
                    committed_slots.push((node_id, drive_idx));
                }
                Err(NetError::ReplyDroppedAfterApply { .. }) => {
                    reply_dropped += 1;
                    committed_slots.push((node_id.clone(), drive_idx));
                    self.probes.reachable(
                        "ecstore.reply_dropped_after_apply",
                        json!({"key": resource, "node": node_id, "drive": drive_idx}),
                    );
                }
                Err(_) => {}
            }
        }

        if acked >= self.topology.write_quorum {
            if acked < self.topology.total_drives {
                self.probes.sometimes(
                    "ecstore.degraded_quorum_put_succeeded",
                    true,
                    json!({"key": resource, "acked": acked, "total": self.topology.total_drives}),
                );
                self.mrf_intents
                    .lock()
                    .expect("mrf_intents lock poisoned")
                    .push(MrfIntent {
                        bucket: bucket.to_string(),
                        key: key.to_string(),
                        version_id: version_id.clone(),
                        generation: next_gen,
                        reason: degraded_reason,
                        enqueued_ns: self.clock.now_instant().0,
                    });
            }
            // Phase 3 (post-quorum finalize): now that cluster write quorum is durable,
            // safely remove rollback `xl.meta.bkp` files on committed drives.
            for (node_id, drive_idx) in &committed_slots {
                let cleanup = CleanupBkpReq {
                    drive_idx: *drive_idx,
                    bucket: bucket.to_string(),
                    key: key.to_string(),
                    committed_generation: next_gen,
                    committed_version_id: version_id.clone(),
                };
                let _ = self
                    .network
                    .call(
                        via_node,
                        node_id,
                        RpcFrame::new(
                            METHOD_DISK_CLEANUP_BKP,
                            serde_json::to_vec(&cleanup).expect("serialize CleanupBkpReq"),
                        ),
                    )
                    .await;
            }
            lock_client.release(lease).await;
            return Ok(PutResult {
                generation: next_gen,
                version_id,
                payload_sha256,
            });
        }

        if acked + reply_dropped >= self.topology.write_quorum {
            lock_client.release(lease).await;
            return Err(StoreError::Indeterminate {
                generation: next_gen,
                version_id,
            });
        }

        // Write definitely failed below quorum -> roll back partial commits matching EXACT
        // (gen, version_id) across ALL drives that were sent Phase-2 commit (including drives
        // that crashed after committing, e.g. MultipartAfterCommitBeforeCleanup).
        self.probes.reachable(
            "ecstore.write_quorum_rollback",
            json!({"key": resource, "acked": acked, "required": self.topology.write_quorum}),
        );
        for (node_id, drive_idx) in attempted_commit_slots {
            let rb = RollbackMetaReq {
                drive_idx,
                bucket: bucket.to_string(),
                key: key.to_string(),
                failed_generation: next_gen,
                failed_version_id: version_id.clone(),
                preserve_version_data,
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
        lock_client.release(lease).await;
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
        let (healthy_responded, _corrupt_meta, found) =
            self.read_all_metas(via_node, bucket, key, true, None).await;
        if healthy_responded < self.topology.read_quorum {
            return Err(StoreError::ReadQuorumNotMet {
                healthy: healthy_responded,
                required: self.topology.read_quorum,
            });
        }

        if found.is_empty() {
            return Err(StoreError::NotFound(format!("{bucket}/{key}")));
        }

        // Unknown drives include BOTH unreachable/offline drives AND `CorruptMeta` drives!
        let unknown = self.topology.total_drives.saturating_sub(healthy_responded);
        // Group strictly by `(generation, fence_token, version_id)` so shards from
        // distinct concurrent/zombie versions can NEVER be mixed in Reed-Solomon decoding.
        let mut by_ver: BTreeMap<(u64, u64, String), Vec<&ShardReadEntry>> = BTreeMap::new();
        for entry in &found {
            by_ver
                .entry((
                    entry.1.generation,
                    entry.1.fence_token,
                    entry.1.version_id.clone(),
                ))
                .or_default()
                .push(entry);
        }

        let mut skipped_higher_votes = 0usize;
        for (_ver_key, top_entries) in by_ver.into_iter().rev() {
            let canonical = &top_entries[0].1;
            let votes = top_entries.len();
            let max_possible = votes + skipped_higher_votes + unknown;

            if max_possible < self.topology.write_quorum {
                skipped_higher_votes += votes;
                self.probes.reachable(
                    "ecstore.skipped_provably_uncommitted_orphan",
                    json!({"bucket": bucket, "key": key, "orphan_gen": canonical.generation}),
                );
                continue;
            }

            if canonical.is_delete_marker {
                if votes + skipped_higher_votes >= self.topology.write_quorum {
                    return Err(StoreError::NotFound(format!("{bucket}/{key}")));
                }
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: votes,
                    required: self.topology.write_quorum,
                });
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

            if bitrot_detected || healthy_shards.len() < self.topology.total_drives {
                if bitrot_detected {
                    self.probes.sometimes(
                        "ecstore.bitrot_transparently_reconstructed",
                        true,
                        json!({"bucket": bucket, "key": key}),
                    );
                }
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
        let (responded, _, found) = self
            .read_all_metas(via_node, bucket, key, false, None)
            .await;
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
        let mut by_gen = BTreeMap::<_, Vec<&ShardReadEntry>>::new();
        for entry in &found {
            by_gen
                .entry((entry.1.generation, entry.1.fence_token, &entry.1.version_id))
                .or_default()
                .push(entry);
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
        let meta = self
            .inspect_object_state(via_node, bucket, key)
            .await?
            .filter(|meta| !meta.is_delete_marker)
            .ok_or_else(|| StoreError::NotFound(format!("{bucket}/{key}")))?;
        Ok(HeadResult {
            generation: meta.generation,
            version_id: meta.version_id,
            payload_sha256: meta.payload_sha256,
            orig_len: meta.orig_len,
        })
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
        let mut corrupt_by_key: BTreeMap<String, usize> = BTreeMap::new();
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
                for ck in resp.corrupt_keys {
                    by_key.entry(ck.clone()).or_default();
                    *corrupt_by_key.entry(ck).or_insert(0) += 1;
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
            let key_unknown = unreachable + corrupt_by_key.get(&key).copied().unwrap_or(0);
            if key_unknown >= self.topology.write_quorum {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: self.topology.total_drives - key_unknown,
                    required: self.topology.read_quorum,
                });
            }
            let mut by_ver: BTreeMap<(u64, u64, String), Vec<&XlMeta>> = BTreeMap::new();
            for meta in &metas {
                by_ver
                    .entry((meta.generation, meta.fence_token, meta.version_id.clone()))
                    .or_default()
                    .push(meta);
            }
            let mut choice: Option<&XlMeta> = None;
            let mut ambiguous = false;
            let mut skipped_higher_votes = 0usize;
            for (_ver_key, top) in by_ver.into_iter().rev() {
                let votes = top.len();
                let max_possible = votes + skipped_higher_votes + key_unknown;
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
                if votes >= self.topology.read_quorum {
                    choice = Some(top[0]);
                    break;
                }
                if votes + key_unknown < self.topology.read_quorum {
                    skipped_higher_votes += votes;
                    continue;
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
                false,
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
    /// healthy shards at the highest quorum-valid `(generation, fence_token, version_id)`
    /// and writes them atomically and durably.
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
        let (healthy_responded, _corrupt_meta, found) =
            self.read_all_metas(via_node, bucket, key, true, None).await;
        if healthy_responded < self.topology.read_quorum {
            return Err(StoreError::ReadQuorumNotMet {
                healthy: healthy_responded,
                required: self.topology.read_quorum,
            });
        }
        if found.is_empty() {
            return Ok(0);
        }

        // Unknown drives include BOTH unreachable/offline AND `CorruptMeta` drives!
        let unknown = self.topology.total_drives.saturating_sub(healthy_responded);
        let mut by_ver: BTreeMap<(u64, u64, String), Vec<&ShardReadEntry>> = BTreeMap::new();
        for entry in &found {
            by_ver
                .entry((
                    entry.1.generation,
                    entry.1.fence_token,
                    entry.1.version_id.clone(),
                ))
                .or_default()
                .push(entry);
        }

        // Select the highest `(generation, fence_token, version_id)` that is
        // recoverable (>= data_shards healthy shards or >= write_quorum delete markers).
        // Any higher version with `votes + skipped_higher_votes + unknown < write_quorum`
        // is a provably uncommitted orphan and will be reconciled.
        let mut selected: Option<(XlMeta, BTreeMap<usize, Vec<u8>>, bool)> = None;
        let mut skipped_orphan = false;
        let mut skipped_higher_votes = 0usize;
        for (_ver_key, entries) in by_ver.into_iter().rev() {
            let canonical = &entries[0].1;
            let votes = entries.len();
            if votes + skipped_higher_votes + unknown < self.topology.write_quorum {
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
            if votes >= self.topology.write_quorum && healthy_by_slot.len() + unknown < min_needed {
                return Err(StoreError::UnrecoverableBitrot {
                    healthy: healthy_by_slot.len(),
                    required: min_needed,
                    corrupted: healthy_responded.saturating_sub(healthy_by_slot.len()),
                });
            }
            return Err(StoreError::ReadQuorumNotMet {
                healthy: healthy_by_slot.len(),
                required: min_needed,
            });
        }

        let Some((canonical, healthy_by_slot, force_overwrite_orphan)) = selected else {
            return Ok(0);
        };

        if healthy_by_slot.len() == self.topology.total_drives {
            return Ok(0);
        }
        let tx_id = self.rng.gen_uuid_v4().to_string();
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

        let mut healed_count = 0usize;
        for (node_id, drive_idx, global_idx) in self.drive_slots() {
            if healthy_by_slot.contains_key(&global_idx) {
                continue;
            }
            if let Some((lock_client, lease, lease_ms)) = lease_ctx.as_mut() {
                let elapsed = self
                    .clock
                    .now_instant()
                    .saturating_duration_since(last_renewed);
                if elapsed >= std::time::Duration::from_millis(*lease_ms / 2) {
                    lock_client
                        .renew(lease, *lease_ms, false)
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
            if !canonical.version_history.is_empty() {
                let local = found
                    .iter()
                    .find(|(slot, _, _)| *slot == global_idx)
                    .map(|(_, meta, _)| meta);
                repaired_meta.version_history =
                    history_for_drive(&canonical.version_history, local);
                if let Some(top) = repaired_meta.version_history.last_mut() {
                    top.shard_sha256.clone_from(&shard_sha256);
                }
            }
            repaired_meta.shard_sha256 = shard_sha256;

            let req = HealWriteReq {
                tx_id: tx_id.clone(),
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
        let (responded, _, found) = self.read_all_metas(via_node, bucket, key, true, None).await;
        if found.is_empty() && responded == self.topology.total_drives {
            return Ok(0);
        }
        if responded == self.topology.total_drives && found.len() == self.topology.total_drives {
            let gen0 = found[0].1.generation;
            let del0 = found[0].1.is_delete_marker;
            let all_healthy = found.iter().all(|(_, meta, maybe_bytes)| {
                meta.generation == gen0
                    && meta.fence_token == found[0].1.fence_token
                    && meta.version_id == found[0].1.version_id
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

    /// Sweep orphaned `.rustfs.sys/tmp/` staging directories and stranded
    /// `xl.meta.bkp` files across all drives.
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

    /// Verify post-heal convergence: every drive in the erasure set holds the
    /// identical highest-generation durable `xl.meta` and valid shard checksum
    /// for every known key, and zero `.rustfs.sys/tmp/` or `xl.meta.bkp`
    /// artifacts remain leaked.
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
                    "{bucket}/{key} diverged (generation, version) across drives after heal: {versions:?}"
                ));
            }
            if !versions.is_empty() && valid_drives != self.topology.total_drives {
                errors.push(format!(
                    "{bucket}/{key} converged only {valid_drives}/{} drives",
                    self.topology.total_drives
                ));
            }
        }

        // Verify zero temp staging leaks, zero stranded `xl.meta.bkp` leaks, and
        // zero un-fsynced dirty object files across all drives.
        for (node_id, env) in &self.nodes {
            for (idx, disk) in env.disks.iter().enumerate() {
                let all_files = disk.all_files();
                let orphans: Vec<String> = all_files
                    .iter()
                    .filter(|p| p.starts_with(".rustfs.sys/tmp/"))
                    .cloned()
                    .collect();
                if !orphans.is_empty() {
                    errors.push(format!(
                        "{node_id}:data{} leaked {} tmp orphan files: {:?}",
                        idx + 1,
                        orphans.len(),
                        orphans
                    ));
                }
                let leaked_bkp: Vec<String> = all_files
                    .iter()
                    .filter(|p| p.ends_with("/xl.meta.bkp"))
                    .cloned()
                    .collect();
                if !leaked_bkp.is_empty() {
                    errors.push(format!(
                        "{node_id}:data{} leaked {} xl.meta.bkp backup files: {:?}",
                        idx + 1,
                        leaked_bkp.len(),
                        leaked_bkp
                    ));
                }
                let dirty_meta: Vec<String> = disk
                    .dirty_file_paths()
                    .into_iter()
                    .filter(|p| p.starts_with(&format!("{bucket}/")))
                    .collect();
                if !dirty_meta.is_empty() {
                    errors.push(format!(
                        "{node_id}:data{} has un-fsynced dirty object files after heal: {:?}",
                        idx + 1,
                        dirty_meta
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
            version_history: Vec::new(),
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
                version_history: Vec::new(),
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
            version_history: Vec::new(),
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
            failed_version_id: "failed-g2".into(),
            preserve_version_data: false,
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
    async fn corrupt_xl_meta_on_quorum_committed_write_never_falls_back_or_loses_data_on_heal() {
        // P0-1 regression test on 3x2 (N=6, k=3, m=3, W=4):
        // Gen 1 ("OLD") committed on all 6 drives.
        // Gen 2 ("NEW") committed on 4 drives (W=4, acknowledged!); 2 drives stayed offline.
        // Drive 0 then suffers 1-byte xl.meta bitrot (CorruptMeta).
        // GET MUST return Gen 2 ("NEW"), and HEAL MUST converge all 6 drives to Gen 2!
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 71);
        cluster
            .put_object("n1", "bkt", "obj", b"OLD-V1", PutConditions::default())
            .await
            .expect("put v1");

        // Take 2 drives (n3:data1, n3:data2) offline -> 4 drives remain (= W=4).
        let slots = cluster.drive_slots();
        for (n, d, _) in &slots[4..6] {
            cluster.set_drive_offline(n, *d, true);
        }
        let put2 = cluster
            .put_object(
                "n1",
                "bkt",
                "obj",
                b"NEW-V2-ACKED",
                PutConditions::default(),
            )
            .await
            .expect("gen 2 commits on W=4 drives");
        for (n, d, _) in &slots[4..6] {
            cluster.set_drive_offline(n, *d, false);
        }

        // Corrupt xl.meta on drive 0 -> now only 3 drives report valid Gen 2 + 1 CorruptMeta + 2 Gen 1!
        assert!(cluster.inject_xl_meta_bitrot(&slots[0].0, slots[0].1, "bkt", "obj"));

        let got = cluster
            .get_object("n2", "bkt", "obj")
            .await
            .expect("GET must reconstruct acknowledged Gen 2, never fall back to Gen 1!");
        assert_eq!(got.generation, put2.generation);
        assert_eq!(got.payload, b"NEW-V2-ACKED");

        let healed = cluster
            .heal_object("n1", "bkt", "obj")
            .await
            .expect("heal converges to Gen 2");
        assert_eq!(healed, 3);
        let after = cluster
            .get_object("n3", "bkt", "obj")
            .await
            .expect("post-heal read");
        assert_eq!(after.payload, b"NEW-V2-ACKED");
        let errs = cluster
            .verify_cluster_convergence("bkt", &["obj".to_string()])
            .await;
        assert!(errs.is_empty(), "{errs:?}");
    }

    #[tokio::test]
    async fn stale_fence_zombie_writer_rejected_by_storage_drives() {
        // P0-2 regression test: storage drives reject a zombie write carrying an
        // expired fencing token lower than the latest committed `xl.meta.fence_token`.
        let cluster = SimCluster::new(TopologyKind::FourByFour.spec(), 72);
        let p1 = cluster
            .put_object("n1", "bkt", "obj", b"v1", PutConditions::default())
            .await
            .expect("v1");
        let p2 = cluster
            .put_object("n2", "bkt", "obj", b"v2-fresh", PutConditions::default())
            .await
            .expect("v2");
        assert!(p2.generation > p1.generation);

        let zombie = cluster
            .attempt_zombie_write_with_stale_fence(
                "n1",
                "bkt",
                "obj",
                b"zombie-corrupt-v3",
                p2.generation + 1,
                1, // Stale fence token strictly below p2's fence!
            )
            .await;
        assert!(
            matches!(zombie, Err(StoreError::StaleFence(_))),
            "expected StaleFence rejection, got {zombie:?}"
        );
        let got = cluster.get_object("n3", "bkt", "obj").await.expect("get");
        assert_eq!(got.payload, b"v2-fresh");
    }

    #[tokio::test]
    async fn overwrite_cleans_xl_meta_bkp_and_atomic_heal_survives_crash() {
        // P0-3 regression test: clean commit removes `xl.meta.bkp`, and arming
        // `HealAfterShardWriteBeforeMetaRename` leaves pre-heal state uncorrupted.
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 73);
        cluster.buggify.set_enabled(false);
        cluster
            .put_object("n1", "bkt", "obj", b"v1", PutConditions::default())
            .await
            .expect("v1");
        let p2 = cluster
            .put_object("n1", "bkt", "obj", b"v2", PutConditions::default())
            .await
            .expect("v2");

        // Zero xl.meta.bkp files may remain after clean overwrite.
        let errs = cluster
            .verify_cluster_convergence("bkt", &["obj".to_string()])
            .await;
        assert!(errs.is_empty(), "{errs:?}");

        // Inject bitrot on BOTH shard & xl.meta on drive 0, arm crash mid-heal on drive 0
        // (after atomic shard rename, before meta rename), verify retry heals xl.meta cleanly!
        let slots = cluster.drive_slots();
        assert!(cluster.inject_object_bitrot(
            &slots[0].0,
            slots[0].1,
            "bkt",
            "obj",
            &p2.version_id
        ));
        assert!(cluster.inject_xl_meta_bitrot(&slots[0].0, slots[0].1, "bkt", "obj"));
        cluster.crashes.arm_on_drive(
            CrashPoint::HealAfterShardWriteBeforeMetaRename,
            "bkt/obj",
            slots[0].1,
        );
        let _ = cluster.heal_object("n1", "bkt", "obj").await;
        let healed_retry = cluster
            .heal_object("n1", "bkt", "obj")
            .await
            .expect("retry heal after crash");
        assert_eq!(healed_retry, 1);
        cluster.sweep_tmp_orphans("n1").await;
        let errs2 = cluster
            .verify_cluster_convergence("bkt", &["obj".to_string()])
            .await;
        assert!(errs2.is_empty(), "{errs2:?}");
    }

    #[tokio::test]
    async fn uncommitted_orphan_does_not_break_if_match_or_if_none_match() {
        // P0-4 regression test: a 1-drive uncommitted orphan on 3x2 must NOT break
        // `If-Match` against the true committed version or `If-None-Match: *`!
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 74);
        let p1 = cluster
            .put_object("n1", "bkt", "obj", b"v1-base", PutConditions::default())
            .await
            .expect("v1");
        // Plant 1-drive uncommitted delete marker orphan at gen=2.
        plant_meta(&cluster, 1, &delete_meta(p1.generation + 1)).await;

        // `If-None-Match: *` MUST STILL REJECT because gen=1 is live!
        let bad_create = cluster
            .put_object(
                "n2",
                "bkt",
                "obj",
                b"should-fail",
                PutConditions {
                    if_none_match_any: true,
                    if_match_sha256: None,
                    ..Default::default()
                },
            )
            .await;
        assert!(matches!(bad_create, Err(StoreError::PreconditionFailed)));

        // `If-Match: sha(v1)` MUST STILL SUCCEED despite the 1-drive orphan!
        let ok_cas = cluster
            .put_object(
                "n2",
                "bkt",
                "obj",
                b"v2-cas",
                PutConditions {
                    if_none_match_any: false,
                    if_match_sha256: Some(p1.payload_sha256),
                    ..Default::default()
                },
            )
            .await
            .expect("If-Match against committed v1 must succeed");
        assert!(ok_cas.generation > p1.generation + 1);
    }

    #[tokio::test]
    async fn ambiguous_delete_marker_cannot_authorize_conditional_or_versioned_operations() {
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 81);
        let live = cluster
            .put_object_versioned("n1", "bkt", "obj", b"acked", PutConditions::default())
            .await
            .unwrap();
        plant_meta(&cluster, 1, &delete_meta(live.generation + 1)).await;
        for (node, drive, _) in cluster.drive_slots().into_iter().skip(1).take(3) {
            assert!(cluster.inject_xl_meta_bitrot(&node, drive, "bkt", "obj"));
        }
        // Three drives respond with valid metadata: one orphan marker and two
        // older live copies. Three undecodable responses cannot confirm a delete.
        let create = PutConditions {
            if_none_match_any: true,
            ..Default::default()
        };
        let result = cluster
            .put_object("n1", "bkt", "obj", b"wrong", create)
            .await;
        assert!(
            matches!(result, Err(StoreError::ReadQuorumNotMet { .. })),
            "{result:?}"
        );
        assert!(matches!(
            cluster.list_object_versions("n1", "bkt", "obj").await,
            Err(StoreError::ReadQuorumNotMet { .. })
        ));
        assert!(matches!(
            cluster
                .get_object_version("n1", "bkt", "obj", &live.version_id)
                .await,
            Err(StoreError::ReadQuorumNotMet { .. })
        ));
        // An unconditional replacement needs no prior history. The rejected
        // conditional operation also must have released its lease.
        cluster
            .put_object("n1", "bkt", "obj", b"replacement", PutConditions::default())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn list_fails_closed_when_only_corrupt_metadata_observes_a_key() {
        let cluster = SimCluster::new(TopologyKind::OneByOne.spec(), 76);
        cluster
            .put_object("n1", "bkt", "obj", b"acked", PutConditions::default())
            .await
            .unwrap();
        assert!(cluster.inject_xl_meta_bitrot("n1", 0, "bkt", "obj"));
        assert!(matches!(
            cluster.list_objects("n1", "bkt").await,
            Err(StoreError::ReadQuorumNotMet { .. })
        ));
        assert!(matches!(
            cluster.heal_object("n1", "bkt", "obj").await,
            Err(StoreError::ReadQuorumNotMet { .. })
        ));
    }

    #[tokio::test]
    async fn deleting_the_only_version_leaves_no_visible_marker() {
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 77);
        let put = cluster
            .put_object_versioned("n1", "bkt", "obj", b"v1", PutConditions::default())
            .await
            .unwrap();
        cluster
            .delete_object_version("n1", "bkt", "obj", &put.version_id)
            .await
            .unwrap();
        assert!(
            cluster
                .list_object_versions("n1", "bkt", "obj")
                .await
                .unwrap()
                .is_empty()
        );
        let next = cluster
            .put_object_versioned("n1", "bkt", "obj", b"v2", PutConditions::default())
            .await
            .unwrap();
        let versions = cluster
            .list_object_versions("n1", "bkt", "obj")
            .await
            .unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].version_id, next.version_id);
    }

    #[tokio::test]
    async fn degraded_versioned_write_preserves_history_on_rejoining_drives() {
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 78);
        cluster.set_drive_offline("n1", 0, true);
        cluster.set_drive_offline("n1", 1, true);
        let v1 = cluster
            .put_object_versioned("n2", "bkt", "obj", b"v1", PutConditions::default())
            .await
            .unwrap();
        cluster.set_drive_offline("n1", 0, false);
        cluster.set_drive_offline("n1", 1, false);
        let v2 = cluster
            .put_object_versioned("n2", "bkt", "obj", b"v2", PutConditions::default())
            .await
            .unwrap();
        let versions = cluster
            .list_object_versions("n1", "bkt", "obj")
            .await
            .unwrap();
        assert_eq!(
            versions.iter().map(|v| &v.version_id).collect::<Vec<_>>(),
            vec![&v1.version_id, &v2.version_id]
        );
        assert_eq!(
            cluster
                .get_object_version("n1", "bkt", "obj", &v1.version_id)
                .await
                .unwrap()
                .payload,
            b"v1"
        );
    }

    #[tokio::test]
    async fn failed_version_delete_preserves_shards_for_surviving_versions() {
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 79);
        let v1 = cluster
            .put_object_versioned("n1", "bkt", "obj", b"v1", PutConditions::default())
            .await
            .unwrap();
        let v2 = cluster
            .put_object_versioned("n1", "bkt", "obj", b"v2", PutConditions::default())
            .await
            .unwrap();
        cluster
            .crashes
            .arm_count(CrashPoint::RenameAfterDataRename, "bkt/obj", 3);
        assert!(matches!(
            cluster
                .delete_object_version("n1", "bkt", "obj", &v1.version_id)
                .await,
            Err(StoreError::WriteQuorumNotMet { .. })
        ));
        for (node, drive, _) in cluster.drive_slots() {
            assert!(
                cluster.nodes[&node].disks[drive]
                    .read_file(&format!("bkt/obj/{}/part.1", v2.version_id))
                    .await
                    .is_ok(),
                "{node}:data{drive} lost the acknowledged shard"
            );
        }
    }

    #[tokio::test]
    async fn versioned_put_get_delete_marker_and_delete_version_resurrects_previous() {
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 75);
        let v1 = cluster
            .put_object_versioned("n1", "vbkt", "doc", b"version-1", PutConditions::default())
            .await
            .expect("v1");
        let v2 = cluster
            .put_object_versioned("n2", "vbkt", "doc", b"version-2", PutConditions::default())
            .await
            .expect("v2");
        let dm = cluster
            .delete_object_versioned("n3", "vbkt", "doc")
            .await
            .expect("dm");

        // Latest is delete marker -> GET returns NotFound, yet v1 & v2 remain readable by versionId!
        assert!(matches!(
            cluster.get_object("n1", "vbkt", "doc").await,
            Err(StoreError::NotFound(_))
        ));
        assert_eq!(
            cluster
                .get_object_version("n2", "vbkt", "doc", &v1.version_id)
                .await
                .unwrap()
                .payload,
            b"version-1"
        );
        assert_eq!(
            cluster
                .get_object_version("n3", "vbkt", "doc", &v2.version_id)
                .await
                .unwrap()
                .payload,
            b"version-2"
        );

        // Deleting the delete marker atomically restores v2 as current!
        cluster
            .delete_object_version("n1", "vbkt", "doc", &dm.version_id)
            .await
            .expect("delete dm");
        let restored = cluster.get_object("n2", "vbkt", "doc").await.unwrap();
        assert_eq!(restored.version_id, v2.version_id);
        assert_eq!(restored.payload, b"version-2");

        let versions = cluster
            .list_object_versions("n1", "vbkt", "doc")
            .await
            .unwrap();
        assert_eq!(versions.len(), 2);
        assert!(versions[1].is_latest && versions[1].version_id == v2.version_id);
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
    async fn concurrent_heals_of_same_generation_keys_keep_their_shards_separate() {
        let cluster = SimCluster::new_with_config(
            TopologyKind::ThreeByTwo.spec(),
            301,
            ClusterSimConfig {
                auto_advance_clock: false,
                disk_perf: Some(DiskPerfConfig::flash_default()),
                buggify_prob: 0.0,
            },
        );
        let clock = cluster.clock.clone();
        clock
            .drive_to_completion(async move {
                let keys = [
                    ("apples", b"first payload".as_slice()),
                    ("berries", b"second payload".as_slice()),
                ];
                for (key, bytes) in keys {
                    let put = cluster
                        .put_object("n1", "bkt", key, bytes, PutConditions::default())
                        .await
                        .unwrap();
                    assert_eq!(put.generation, 1);
                    assert!(cluster.inject_object_bitrot("n1", 0, "bkt", key, &put.version_id));
                }

                let (first, second) = tokio::join!(
                    cluster.heal_object_locked("n1", "bkt", "apples"),
                    cluster.heal_object_locked("n1", "bkt", "berries"),
                );
                assert_eq!(first.unwrap(), 1);
                assert_eq!(second.unwrap(), 1);
                let keys = keys.map(|(key, _)| key.to_owned());
                let errors = cluster.verify_cluster_convergence("bkt", &keys).await;
                assert!(errors.is_empty(), "{errors:?}");
            })
            .await;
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
}
