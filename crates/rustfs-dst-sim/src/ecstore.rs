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
use crate::lock::{METHOD_LOCK_ACQUIRE, METHOD_LOCK_RELEASE, NodeLockService, QuorumLockClient};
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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use thiserror::Error;

const METHOD_DISK_STAGE: &str = "rustfs.disk.StageShard";
const METHOD_DISK_COMMIT: &str = "rustfs.disk.CommitShard";
const METHOD_DISK_ROLLBACK: &str = "rustfs.disk.RollbackMeta";
const METHOD_DISK_READ: &str = "rustfs.disk.ReadShard";
const METHOD_DISK_LIST_BUCKET: &str = "rustfs.disk.ListBucket";
const METHOD_DISK_HEAL_WRITE: &str = "rustfs.disk.HealWrite";
const METHOD_DISK_STAGE_PART: &str = "rustfs.disk.StagePart";
const METHOD_DISK_READ_PART: &str = "rustfs.disk.ReadPart";
const METHOD_DISK_CLEANUP_MP: &str = "rustfs.disk.CleanupMultipart";
const METHOD_DISK_CLEANUP_PART: &str = "rustfs.disk.CleanupPart";
const METHOD_DISK_SWEEP_TMP: &str = "rustfs.disk.SweepTmp";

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

/// Compute a cryptographic provenance MAC binding a shard's bytes to its exact
/// `(bucket, key, version_id, part_num, shard_index)` identity.
///
/// Prevents equal-length intact shards transplanted from a donor object at the
/// same coding index from passing verification or deep heal.
pub fn shard_provenance_mac(
    bucket: &str,
    key: &str,
    version_id: &str,
    part_num: u32,
    shard_index: usize,
    shard_bytes: &[u8],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"rustfs-shard-provenance-v2|");
    hasher.update(bucket.as_bytes());
    hasher.update(b"|");
    hasher.update(key.as_bytes());
    hasher.update(b"|");
    hasher.update(version_id.as_bytes());
    hasher.update(b"|");
    hasher.update(part_num.to_le_bytes());
    hasher.update(b"|");
    hasher.update((shard_index as u64).to_le_bytes());
    hasher.update(b"|");
    hasher.update(shard_bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// On-disk `xl.meta` descriptor modeled after RustFS's `rustfs-filemeta::FileInfo`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct XlMeta {
    pub bucket: String,
    pub key: String,
    pub version_id: String,
    pub generation: u64,
    pub is_delete_marker: bool,
    pub orig_len: usize,
    pub payload_sha256: String,
    pub shard_index: usize,
    pub shard_sha256: String,
    /// Provenance MAC binding shard bytes to `(bucket, key, version_id, part_num, shard_index)`.
    #[serde(default)]
    pub shard_provenance: String,
    /// Per-object erasure data shard count (`0` falls back to cluster topology default).
    #[serde(default)]
    pub data_shards: usize,
    /// Per-object erasure parity shard count (paired with `data_shards`).
    #[serde(default)]
    pub parity_shards: usize,
}

impl XlMeta {
    pub fn effective_data_shards(&self, topo: &TopologySpec) -> usize {
        if self.data_shards > 0 {
            self.data_shards
        } else {
            topo.data_shards
        }
    }

    pub fn effective_parity_shards(&self, topo: &TopologySpec) -> usize {
        if self.data_shards > 0 {
            self.parity_shards
        } else {
            topo.parity_shards
        }
    }

    pub fn effective_write_quorum(&self, topo: &TopologySpec) -> usize {
        if self.data_shards == 0 {
            topo.write_quorum
        } else {
            let d = self.data_shards;
            let p = self.parity_shards;
            if d == p { d + 1 } else { d }
        }
    }

    /// Verify both shard payload checksum and object/version/index provenance binding.
    pub fn verify_shard_integrity(&self, bytes: &[u8]) -> bool {
        if sha256_hex(bytes) != self.shard_sha256 {
            return false;
        }
        if !self.shard_provenance.is_empty() {
            let expected = shard_provenance_mac(
                &self.bucket,
                &self.key,
                &self.version_id,
                1,
                self.shard_index,
                bytes,
            );
            if expected != self.shard_provenance {
                return false;
            }
        }
        true
    }
}

/// Captured Phase-1 staged write whose Phase-2 `CommitShard` RPCs can be
/// replayed out-of-order to test disk-side generation fencing.
#[derive(Clone, Debug)]
pub struct PreparedWrite {
    pub bucket: String,
    pub key: String,
    pub generation: u64,
    pub version_id: String,
    pub payload_sha256: String,
    pub tx_id: String,
    commit_reqs: Vec<(String, usize, Vec<u8>)>,
}

/// Summary of replaying a captured [`PreparedWrite`] across drives.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayCommitOutcome {
    pub attempted: usize,
    pub accepted: usize,
    pub rejected_stale: usize,
    pub other_errors: usize,
}

/// Outcome of provenance-checked deep verification & heal on an object.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeepHealReport {
    pub verified_healthy: bool,
    pub provenance_mismatches: usize,
    pub bitrot_mismatches: usize,
    pub healed_shards: usize,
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
    /// Optional generation of the object observed when preparing this write.
    #[serde(default)]
    expected_prev_generation: Option<u64>,
    /// Optional ETag (`If-Match`) verified at prepare time and re-checked atomically on disk.
    #[serde(default)]
    expected_prev_etag: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RollbackMetaReq {
    drive_idx: usize,
    bucket: String,
    key: String,
    failed_generation: u64,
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
        meta: Box<XlMeta>,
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

/// Combined per-node RPC router hosting local drives and local lock table.
struct NodeRpcServer {
    disks: Vec<Arc<SimDiskIo>>,
    locks: NodeLockService,
    crashes: CrashRegistry,
    buggify: Buggify,
    probes: ProbeRegistry,
}

fn commit_is_fenced(
    existing_meta: &XlMeta,
    incoming_gen: u64,
    expected_prev_gen: Option<u64>,
    expected_prev_etag: Option<&str>,
) -> bool {
    if existing_meta.generation >= incoming_gen {
        return true;
    }
    if let Some(exp_etag) = expected_prev_etag
        && existing_meta.generation >= expected_prev_gen.unwrap_or(0)
        && existing_meta.payload_sha256 != exp_etag
    {
        return true;
    }
    false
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

        // Reject stale generation writes upfront (generation fence on disk).
        if let Ok(existing_bytes) = disk.read_file(&dst_meta).await
            && let Ok(existing_meta) = serde_json::from_slice::<XlMeta>(&existing_bytes)
            && commit_is_fenced(
                &existing_meta,
                req.meta.generation,
                req.expected_prev_generation,
                req.expected_prev_etag.as_deref(),
            )
        {
            self.probes.reachable(
                "ecstore.stale_commit_fenced",
                json!({
                    "phase": "stage",
                    "key": full_key,
                    "incoming_gen": req.meta.generation,
                    "existing_gen": existing_meta.generation,
                }),
            );
            return Err(NetError::Io(format!(
                "stale generation {} <= existing {}",
                req.meta.generation, existing_meta.generation
            )));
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
        disk.write_file(&tmp_meta, meta_bytes)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        disk.fsync_file(&tmp_meta)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        let _ = disk.fsync_dir(&tmp_dir).await;
        let _ = disk.fsync_dir(".rustfs.sys/tmp").await;

        // Crash window: MetaWriteAfterTmpBeforeRename (pre-commit).
        if self
            .crashes
            .take_if_armed(CrashPoint::MetaWriteAfterTmpBeforeRename, &full_key)
        {
            disk.crash_and_reboot();
            return Err(NetError::Io(
                "crash at MetaWriteAfterTmpBeforeRename".to_string(),
            ));
        }

        if req.is_multipart_commit
            && self
                .crashes
                .take_if_armed(CrashPoint::MultipartBeforeCommitRename, &full_key)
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

        // Reject stale generation / mismatched precondition writes before touching destination.
        if let Ok(existing_bytes) = disk.read_file(&dst_meta).await
            && let Ok(existing_meta) = serde_json::from_slice::<XlMeta>(&existing_bytes)
            && commit_is_fenced(
                &existing_meta,
                req.meta.generation,
                req.expected_prev_generation,
                req.expected_prev_etag.as_deref(),
            )
        {
            let _ = disk.remove_dir_all(&tmp_dir).await;
            self.probes.reachable(
                "ecstore.stale_commit_fenced",
                json!({
                    "phase": "commit_precheck",
                    "key": full_key,
                    "incoming_gen": req.meta.generation,
                    "existing_gen": existing_meta.generation,
                }),
            );
            return Err(NetError::Io(format!(
                "stale generation {} <= existing {}",
                req.meta.generation, existing_meta.generation
            )));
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
        if self
            .crashes
            .take_if_armed(CrashPoint::RenameAfterDataRename, &full_key)
        {
            disk.crash_and_reboot();
            return Err(NetError::Io("crash at RenameAfterDataRename".to_string()));
        }

        // Step 3: Write rollback backup `xl.meta.bkp` if an old version exists.
        if let Ok(old_meta) = disk.read_file(&dst_meta).await {
            disk.write_file(&bkp_meta, old_meta)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.fsync_file(&bkp_meta)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
        }

        // Crash window: RenameAfterBackupBeforeMetaCommit (pre-commit).
        if self
            .crashes
            .take_if_armed(CrashPoint::RenameAfterBackupBeforeMetaCommit, &full_key)
        {
            disk.crash_and_reboot();
            return Err(NetError::Io(
                "crash at RenameAfterBackupBeforeMetaCommit".to_string(),
            ));
        }

        // Step 4: Atomic generation-fenced commit rename `tmp/xl.meta` -> `obj/xl.meta`.
        let incoming_gen = req.meta.generation;
        let expected_prev_gen = req.expected_prev_generation;
        let expected_prev_etag = req.expected_prev_etag.clone();
        if let Err(err) = disk
            .rename_conditional(&tmp_meta, &dst_meta, move |existing_bytes| {
                match serde_json::from_slice::<XlMeta>(existing_bytes) {
                    Ok(existing_meta) => !commit_is_fenced(
                        &existing_meta,
                        incoming_gen,
                        expected_prev_gen,
                        expected_prev_etag.as_deref(),
                    ),
                    Err(_) => true,
                }
            })
            .await
        {
            let _ = disk.remove_dir_all(&tmp_dir).await;
            if matches!(err, DiskError::StaleGeneration(_)) {
                self.probes.reachable(
                    "ecstore.stale_commit_fenced",
                    json!({
                        "phase": "rename_conditional",
                        "key": full_key,
                        "incoming_gen": incoming_gen,
                    }),
                );
                return Err(NetError::Io(format!(
                    "stale generation {incoming_gen} fenced at atomic rename"
                )));
            }
            return Err(NetError::Io(err.to_string()));
        }

        // Crash window: RenameAfterMetaCommit (after volatile rename, before fsync_dir).
        if self
            .crashes
            .take_if_armed(CrashPoint::RenameAfterMetaCommit, &full_key)
        {
            disk.crash_and_reboot();
            return Err(NetError::Io("crash at RenameAfterMetaCommit".to_string()));
        }

        // Step 5: Seal commit durability with `fsync_file` + `fsync_dir`.
        disk.fsync_file(&dst_meta)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        disk.fsync_dir(&obj_dir)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        let _ = disk.fsync_dir(&req.meta.bucket).await;

        if req.is_multipart_commit
            && self
                .crashes
                .take_if_armed(CrashPoint::MultipartAfterCommitBeforeCleanup, &full_key)
        {
            disk.crash_and_reboot();
            return Err(NetError::Io(
                "crash at MultipartAfterCommitBeforeCleanup".to_string(),
            ));
        }

        // Step 6: Clean up temp dir (unless buggify leaves an orphan for GC).
        if !self
            .buggify
            .should_fire_with_prob("ecstore.skip_tmp_cleanup", 0.15)
        {
            let _ = disk.remove_dir_all(&tmp_dir).await;
        }
        let _ = disk.fsync_dir(&obj_dir).await;

        Ok(RpcFrame::new(METHOD_DISK_COMMIT, Vec::new()))
    }

    async fn handle_rollback(&self, req: RollbackMetaReq) -> Result<RpcFrame, NetError> {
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
                    ReadShardResp::Found {
                        meta: Box::new(meta),
                        shard_bytes,
                    }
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
        disk.fsync_dir(&obj_dir)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        let _ = disk.fsync_dir(&req.meta.bucket).await;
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
        Ok(RpcFrame::new(METHOD_DISK_SWEEP_TMP, Vec::new()))
    }
}

#[async_trait]
impl RpcHandler for NodeRpcServer {
    async fn handle(&self, from: &str, request: RpcFrame) -> Result<RpcFrame, NetError> {
        match request.method.as_str() {
            METHOD_LOCK_ACQUIRE | METHOD_LOCK_RELEASE => self.locks.handle(from, request).await,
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
    /// Opt-in write-time parity upgrade when known drives are offline at write
    /// time (raises parity up to `total_drives / 2`, e.g. `rustfs/rustfs#9675`).
    pub upgrade_parity_on_offline_drives: bool,
}

impl Default for ClusterSimConfig {
    fn default() -> Self {
        Self {
            auto_advance_clock: true,
            disk_perf: None,
            buggify_prob: 0.35,
            upgrade_parity_on_offline_drives: false,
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
    upgrade_parity_on_offline_drives: Arc<AtomicBool>,
    multipart_sessions: BTreeMap<String, MultipartSession>,
}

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
            let lock_svc = NodeLockService::new(env.clock.clone());
            let server = Arc::new(NodeRpcServer {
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
            upgrade_parity_on_offline_drives: Arc::new(AtomicBool::new(
                config.upgrade_parity_on_offline_drives,
            )),
            multipart_sessions: BTreeMap::new(),
        }
    }

    /// Enable or disable opt-in write-time parity upgrade when known drives are offline.
    pub fn set_upgrade_parity_on_offline_drives(&self, enabled: bool) {
        self.upgrade_parity_on_offline_drives
            .store(enabled, Ordering::SeqCst);
    }

    /// Return whether opt-in write-time parity upgrade is enabled.
    pub fn upgrade_parity_on_offline_drives(&self) -> bool {
        self.upgrade_parity_on_offline_drives.load(Ordering::SeqCst)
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
                        found.push((global_idx, *meta, shard_bytes));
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
        self.commit_object_inner(via_node, bucket, key, payload, false, conditions, false)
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
        )
        .await
    }

    /// Determine effective `(data_shards, parity_shards, write_quorum)` for a write,
    /// applying opt-in parity upgrade when known drives are offline (capped at `total_drives / 2`).
    fn select_write_erasure_geometry(
        &self,
        responded: usize,
        is_delete_marker: bool,
        resource: &str,
    ) -> (usize, usize, usize) {
        if is_delete_marker || !self.upgrade_parity_on_offline_drives() {
            return (
                self.topology.data_shards,
                self.topology.parity_shards,
                self.topology.write_quorum,
            );
        }
        let known_offline = self.topology.total_drives.saturating_sub(responded);
        if known_offline == 0 {
            return (
                self.topology.data_shards,
                self.topology.parity_shards,
                self.topology.write_quorum,
            );
        }
        let max_parity = self.topology.total_drives / 2;
        let parity = self
            .topology
            .parity_shards
            .saturating_add(known_offline)
            .min(max_parity);
        let data = self.topology.total_drives.saturating_sub(parity).max(1);
        let write_quorum = if data == parity { data + 1 } else { data };
        if parity > self.topology.parity_shards {
            self.probes.reachable(
                "ecstore.write_parity_upgraded_on_offline_drives",
                json!({
                    "key": resource,
                    "known_offline": known_offline,
                    "default_parity": self.topology.parity_shards,
                    "upgraded_parity": parity,
                    "data_shards": data,
                }),
            );
        }
        (data, parity, write_quorum)
    }

    /// Execute Phase-1 staging for a write and return the prepared Phase-2 commit
    /// RPC payloads without committing them, allowing deterministic out-of-order
    /// delayed commit replay tests (generation fencing).
    pub async fn prepare_staged_write(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        payload: &[u8],
        conditions: PutConditions,
    ) -> Result<PreparedWrite, StoreError> {
        let resource = format!("{bucket}/{key}");
        let lock_client = self.lock_client(via_node);
        let owner = format!("{via_node}-prep-{}", self.rng.gen_uuid_v4());
        let lease = lock_client
            .acquire(&resource, &owner, 10_000, false)
            .await
            .map_err(|e| StoreError::LockUnavailable(e.to_string()))?;

        let (responded, found) = self.read_all_metas(via_node, bucket, key, false).await;
        if responded < self.topology.read_quorum {
            lock_client.release(&lease).await;
            return Err(StoreError::ReadQuorumNotMet {
                healthy: responded,
                required: self.topology.read_quorum,
            });
        }

        let current_latest = found
            .iter()
            .max_by_key(|(_, m, _)| m.generation)
            .map(|(_, m, _)| m.clone());

        if conditions.if_none_match_any
            && let Some(cur) = &current_latest
            && !cur.is_delete_marker
        {
            lock_client.release(&lease).await;
            return Err(StoreError::PreconditionFailed);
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

        let expected_prev_generation = current_latest.as_ref().map(|m| m.generation);
        let expected_prev_etag = conditions
            .if_match_sha256
            .as_deref()
            .map(|e| etag_bare(e).to_string());
        let next_gen = current_latest
            .as_ref()
            .map(|m| m.generation + 1)
            .unwrap_or(1);
        let version_id = self.rng.gen_uuid_v4().to_string();
        let tx_id = self.rng.gen_uuid_v4().to_string();
        let payload_sha256 = sha256_hex(payload);
        let (eff_data, eff_parity, eff_write_quorum) =
            self.select_write_erasure_geometry(responded, false, &resource);

        let shards = encode(payload, eff_data, eff_parity)
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let slots = self.drive_slots();
        let mut req_payloads = Vec::with_capacity(slots.len());
        for (node_id, drive_idx, global_idx) in &slots {
            let s = &shards[*global_idx];
            let shard_provenance = shard_provenance_mac(
                bucket,
                key,
                &version_id,
                1,
                *global_idx,
                &s.bytes,
            );
            let meta = XlMeta {
                bucket: bucket.to_string(),
                key: key.to_string(),
                version_id: version_id.clone(),
                generation: next_gen,
                is_delete_marker: false,
                orig_len: payload.len(),
                payload_sha256: payload_sha256.clone(),
                shard_index: *global_idx,
                shard_sha256: s.sha256_hex.clone(),
                shard_provenance,
                data_shards: eff_data,
                parity_shards: eff_parity,
            };
            let req = CommitShardReq {
                drive_idx: *drive_idx,
                tx_id: tx_id.clone(),
                meta,
                shard_bytes: s.bytes.clone(),
                is_multipart_commit: false,
                expected_prev_generation,
                expected_prev_etag: expected_prev_etag.clone(),
            };
            req_payloads.push((
                node_id.clone(),
                *drive_idx,
                serde_json::to_vec(&req).expect("serialize CommitShardReq"),
            ));
        }

        let mut staged = 0usize;
        for (node_id, _drive_idx, req_bytes) in &req_payloads {
            if self
                .network
                .call(
                    via_node,
                    node_id,
                    RpcFrame::new(METHOD_DISK_STAGE, req_bytes.clone()),
                )
                .await
                .is_ok()
            {
                staged += 1;
            }
        }
        lock_client.release(&lease).await;

        if staged < eff_write_quorum {
            return Err(StoreError::WriteQuorumNotMet {
                acked: staged,
                required: eff_write_quorum,
            });
        }

        Ok(PreparedWrite {
            bucket: bucket.to_string(),
            key: key.to_string(),
            generation: next_gen,
            version_id,
            payload_sha256,
            tx_id,
            commit_reqs: req_payloads,
        })
    }

    /// Replay up to `drive_limit` captured Phase-2 `CommitShard` RPCs from a
    /// [`PreparedWrite`] (simulating a delayed stale disk commit arriving after
    /// a newer overwrite was acknowledged).
    pub async fn replay_prepared_commit(
        &self,
        via_node: &str,
        prepared: &PreparedWrite,
        drive_limit: usize,
    ) -> ReplayCommitOutcome {
        let mut out = ReplayCommitOutcome::default();
        for (node_id, _drive_idx, req_bytes) in prepared.commit_reqs.iter().take(drive_limit) {
            out.attempted += 1;
            match self
                .network
                .call(
                    via_node,
                    node_id,
                    RpcFrame::new(METHOD_DISK_COMMIT, req_bytes.clone()),
                )
                .await
            {
                Ok(_) => out.accepted += 1,
                Err(NetError::Io(msg)) if msg.contains("stale generation") => {
                    out.rejected_stale += 1;
                }
                Err(_) => out.other_errors += 1,
            }
        }
        out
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
    ) -> Result<PutResult, StoreError> {
        let resource = format!("{bucket}/{key}");
        let lock_client = self.lock_client(via_node);
        let owner = format!("{via_node}-{}", self.rng.gen_uuid_v4());
        let lease = lock_client
            .acquire(&resource, &owner, 10_000, false)
            .await
            .map_err(|e| StoreError::LockUnavailable(e.to_string()))?;

        let (responded, found) = self.read_all_metas(via_node, bucket, key, false).await;
        if responded < self.topology.read_quorum {
            lock_client.release(&lease).await;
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

        let expected_prev_generation = current_latest.as_ref().map(|m| m.generation);
        let expected_prev_etag = conditions
            .if_match_sha256
            .as_deref()
            .map(|e| etag_bare(e).to_string());
        let next_gen = current_latest
            .as_ref()
            .map(|m| m.generation + 1)
            .unwrap_or(1);
        let version_id = self.rng.gen_uuid_v4().to_string();
        let tx_id = self.rng.gen_uuid_v4().to_string();
        let payload_sha256 = sha256_hex(payload);

        let (eff_data, eff_parity, eff_write_quorum) =
            self.select_write_erasure_geometry(responded, is_delete_marker, &resource);

        let shards = if is_delete_marker {
            Vec::new()
        } else {
            encode(payload, eff_data, eff_parity)
                .map_err(|e| StoreError::Internal(e.to_string()))?
        };

        let slots = self.drive_slots();
        let mut req_payloads = Vec::with_capacity(slots.len());
        for (node_id, drive_idx, global_idx) in &slots {
            let (shard_bytes, shard_sha256, shard_provenance) = if is_delete_marker {
                (Vec::new(), String::new(), String::new())
            } else {
                let s = &shards[*global_idx];
                let prov = shard_provenance_mac(
                    bucket,
                    key,
                    &version_id,
                    1,
                    *global_idx,
                    &s.bytes,
                );
                (s.bytes.clone(), s.sha256_hex.clone(), prov)
            };
            let meta = XlMeta {
                bucket: bucket.to_string(),
                key: key.to_string(),
                version_id: version_id.clone(),
                generation: next_gen,
                is_delete_marker,
                orig_len: payload.len(),
                payload_sha256: payload_sha256.clone(),
                shard_index: *global_idx,
                shard_sha256,
                shard_provenance,
                data_shards: eff_data,
                parity_shards: eff_parity,
            };
            let req = CommitShardReq {
                drive_idx: *drive_idx,
                tx_id: tx_id.clone(),
                meta,
                shard_bytes,
                is_multipart_commit,
                expected_prev_generation,
                expected_prev_etag: expected_prev_etag.clone(),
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
            if matches!(res, Ok(_) | Err(NetError::ReplyDroppedAfterApply { .. })) {
                staged_indices.push(ord);
            }
        }

        if staged_indices.len() < eff_write_quorum {
            self.probes.reachable(
                "ecstore.write_quorum_rollback",
                json!({"key": resource, "acked": staged_indices.len(), "required": eff_write_quorum}),
            );
            lock_client.release(&lease).await;
            return Err(StoreError::WriteQuorumNotMet {
                acked: staged_indices.len(),
                required: eff_write_quorum,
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

        if acked >= eff_write_quorum {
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
                        reason: if is_delete_marker {
                            MrfReason::DegradedDelete
                        } else {
                            MrfReason::DegradedWrite
                        },
                        enqueued_ns: self.clock.now_instant().0,
                    });
            }
            lock_client.release(&lease).await;
            return Ok(PutResult {
                generation: next_gen,
                version_id,
                payload_sha256,
            });
        }

        if acked + reply_dropped >= eff_write_quorum {
            lock_client.release(&lease).await;
            return Err(StoreError::Indeterminate {
                generation: next_gen,
                version_id,
            });
        }

        // Write definitely failed below quorum -> roll back partial commits.
        self.probes.reachable(
            "ecstore.write_quorum_rollback",
            json!({"key": resource, "acked": acked, "required": eff_write_quorum}),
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
        lock_client.release(&lease).await;
        Err(StoreError::WriteQuorumNotMet {
            acked,
            required: eff_write_quorum,
        })
    }

    /// Execute a linearizable erasure-coded `GetObject` with bitrot & shard
    /// provenance verification and per-object Reed-Solomon reconstruction.
    pub async fn get_object(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<GetResult, StoreError> {
        let (responded, found) = self.read_all_metas(via_node, bucket, key, true).await;
        if found.is_empty() {
            if responded < self.topology.read_quorum {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: responded,
                    required: self.topology.read_quorum,
                });
            }
            return Err(StoreError::NotFound(format!("{bucket}/{key}")));
        }

        let unreachable = self.topology.total_drives.saturating_sub(responded);
        let mut by_gen: BTreeMap<u64, Vec<&ShardReadEntry>> = BTreeMap::new();
        for entry in &found {
            by_gen.entry(entry.1.generation).or_default().push(entry);
        }

        // Newest generation first. Respects per-object `(data_shards, parity_shards)`
        // when written with opt-in parity upgrade while preserving strict quorum
        // intersection (`W + R > N`).
        let mut skipped_higher_votes = 0usize;
        for (_gen, top_entries) in by_gen.into_iter().rev() {
            let canonical = &top_entries[0].1;
            let eff_data = canonical.effective_data_shards(&self.topology);
            let eff_parity = canonical.effective_parity_shards(&self.topology);
            let eff_write_quorum = canonical.effective_write_quorum(&self.topology);
            let eff_read_quorum = eff_data;

            if responded < eff_read_quorum {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: responded,
                    required: eff_read_quorum,
                });
            }

            let votes = top_entries.len();
            // Drives holding higher generations that were already proven to be
            // uncommitted orphans previously held an older generation (or were empty).
            let max_possible = votes + skipped_higher_votes + unreachable;

            // Any version (delete marker OR data object) whose cumulative support
            // `votes + skipped_higher_votes + unreachable < write_quorum` provably
            // never reached write quorum ([D-01]).
            if max_possible < eff_write_quorum {
                skipped_higher_votes += votes;
                self.probes.reachable(
                    "ecstore.skipped_provably_uncommitted_orphan",
                    json!({"bucket": bucket, "key": key, "orphan_gen": canonical.generation}),
                );
                continue;
            }

            if canonical.is_delete_marker {
                if votes + skipped_higher_votes >= eff_write_quorum {
                    return Err(StoreError::NotFound(format!("{bucket}/{key}")));
                }
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: votes,
                    required: eff_write_quorum,
                });
            }

            // Verify per-shard SHA-256 checksums and object/version/index provenance!
            let mut healthy_shards = Vec::new();
            let mut bitrot_detected = false;
            for (_global_idx, meta, maybe_bytes) in &top_entries {
                if let Some(bytes) = maybe_bytes {
                    if meta.verify_shard_integrity(bytes) {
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

            if healthy_shards.len() < eff_data {
                if max_possible < eff_write_quorum {
                    self.probes.reachable(
                        "ecstore.skipped_provably_uncommitted_orphan",
                        json!({"bucket": bucket, "key": key, "orphan_gen": canonical.generation}),
                    );
                    continue;
                }
                if bitrot_detected
                    && votes >= eff_write_quorum
                    && healthy_shards.len() + unreachable < eff_data
                {
                    let reachable_slots = self.topology.total_drives.saturating_sub(unreachable);
                    return Err(StoreError::UnrecoverableBitrot {
                        healthy: healthy_shards.len(),
                        required: eff_data,
                        corrupted: reachable_slots.saturating_sub(healthy_shards.len()),
                    });
                }
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: healthy_shards.len(),
                    required: eff_data,
                });
            }

            let payload = reconstruct(
                &healthy_shards,
                eff_data,
                eff_parity,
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
        let (responded, found) = self.read_all_metas(via_node, bucket, key, false).await;
        if found.is_empty() {
            if responded < self.topology.read_quorum {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: responded,
                    required: self.topology.read_quorum,
                });
            }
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
            let eff_read = canonical.effective_data_shards(&self.topology);
            let eff_write = canonical.effective_write_quorum(&self.topology);
            if responded < eff_read {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: responded,
                    required: eff_read,
                });
            }
            let votes = entries.len();
            let max_possible = votes + skipped_higher_votes + unreachable;
            if max_possible < eff_write {
                skipped_higher_votes += votes;
                continue;
            }
            if canonical.is_delete_marker {
                if votes + skipped_higher_votes >= eff_write {
                    return Ok(Some(canonical.clone()));
                }
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: votes,
                    required: eff_write,
                });
            }
            if votes >= eff_read {
                return Ok(Some(canonical.clone()));
            }
            if votes + unreachable < eff_read {
                skipped_higher_votes += votes;
                continue;
            }
            return Err(StoreError::ReadQuorumNotMet {
                healthy: votes,
                required: eff_read,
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
        if found.is_empty() {
            if responded < self.topology.read_quorum {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: responded,
                    required: self.topology.read_quorum,
                });
            }
            return Err(StoreError::NotFound(format!("{bucket}/{key}")));
        }
        let mut by_gen: BTreeMap<u64, Vec<&ShardReadEntry>> = BTreeMap::new();
        for entry in &found {
            by_gen.entry(entry.1.generation).or_default().push(entry);
        }
        for (_gen, entries) in by_gen.into_iter().rev() {
            let canonical = &entries[0].1;
            let eff_read = canonical.effective_data_shards(&self.topology);
            let eff_write = canonical.effective_write_quorum(&self.topology);
            if responded < eff_read {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: responded,
                    required: eff_read,
                });
            }
            if canonical.is_delete_marker {
                if entries.len() >= eff_write {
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
                if votes >= self.topology.read_quorum {
                    choice = Some(top[0]);
                    break;
                }
                if votes + unreachable < self.topology.read_quorum {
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

    /// Replace `target`'s persisted `part.1` shard on `(node_id, drive_idx)` with
    /// `donor`'s intact, equal-length `part.1` shard at the same coding index.
    ///
    /// Simulates a cross-object donor-shard transplant where byte length and
    /// donor-local shard integrity remain valid, exercising shard provenance
    /// verification during reads and deep heal.
    #[allow(clippy::too_many_arguments)]
    pub async fn swap_shard_from_donor(
        &self,
        node_id: &str,
        drive_idx: usize,
        bucket: &str,
        target_key: &str,
        target_version_id: &str,
        donor_key: &str,
        donor_version_id: &str,
    ) -> Result<usize, StoreError> {
        let Some(env) = self.nodes.get(node_id) else {
            return Err(StoreError::NotFound(node_id.to_string()));
        };
        let Some(disk) = env.disks.get(drive_idx) else {
            return Err(StoreError::NotFound(format!("{node_id}:data{drive_idx}")));
        };
        let target_path = format!("{bucket}/{target_key}/{target_version_id}/part.1");
        let donor_path = format!("{bucket}/{donor_key}/{donor_version_id}/part.1");
        let target_bytes = disk
            .read_file(&target_path)
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let donor_bytes = disk
            .read_file(&donor_path)
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        if target_bytes.len() != donor_bytes.len() {
            return Err(StoreError::Internal(format!(
                "donor shard len {} != target shard len {}",
                donor_bytes.len(),
                target_bytes.len()
            )));
        }
        disk.replace_file_bytes_durable(&target_path, donor_bytes)
            .map_err(|e| StoreError::Internal(e.to_string()))
    }

    /// Perform provenance-checked deep verification and RS healing for `(bucket, key)`.
    ///
    /// Never marks a substituted donor shard as `verified_healthy`. Rebuilds
    /// mismatched shards when at least `effective_data_shards` provenance-verified
    /// shards survive, and fails closed with [`StoreError::UnrecoverableBitrot`]
    /// when more than `effective_parity_shards` are substituted or corrupted.
    pub async fn deep_verify_and_heal_object(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<DeepHealReport, StoreError> {
        let (responded, found) = self.read_all_metas(via_node, bucket, key, true).await;
        if found.is_empty() {
            return Err(StoreError::NotFound(format!("{bucket}/{key}")));
        }

        let unreachable = self.topology.total_drives.saturating_sub(responded);
        let max_gen = found.iter().map(|(_, m, _)| m.generation).max().unwrap_or(0);
        let top_entries: Vec<&ShardReadEntry> = found
            .iter()
            .filter(|(_, m, _)| m.generation == max_gen)
            .collect();
        let canonical = &top_entries[0].1;
        let eff_data = canonical.effective_data_shards(&self.topology);

        if canonical.is_delete_marker {
            let healed_shards = self.heal_object(via_node, bucket, key).await?;
            return Ok(DeepHealReport {
                verified_healthy: healed_shards == 0 && top_entries.len() == self.topology.total_drives,
                provenance_mismatches: 0,
                bitrot_mismatches: 0,
                healed_shards,
            });
        }

        let expected_shard_len = canonical.orig_len.div_ceil(eff_data).max(1);
        let mut provenance_mismatches = 0usize;
        let mut bitrot_mismatches = 0usize;
        let mut verified = 0usize;

        for (_global_idx, meta, maybe_bytes) in &top_entries {
            match maybe_bytes {
                Some(bytes) => {
                    let prov_ok = meta.shard_provenance.is_empty()
                        || shard_provenance_mac(
                            &meta.bucket,
                            &meta.key,
                            &meta.version_id,
                            1,
                            meta.shard_index,
                            bytes,
                        ) == meta.shard_provenance;
                    let hash_ok = sha256_hex(bytes) == meta.shard_sha256;
                    if prov_ok && hash_ok && bytes.len() == expected_shard_len {
                        verified += 1;
                    } else {
                        if !prov_ok && bytes.len() == expected_shard_len {
                            provenance_mismatches += 1;
                            self.probes.reachable(
                                "ecstore.shard_provenance_mismatch_detected",
                                json!({
                                    "bucket": bucket,
                                    "key": key,
                                    "shard": meta.shard_index,
                                }),
                            );
                        } else {
                            bitrot_mismatches += 1;
                        }
                    }
                }
                None => {
                    bitrot_mismatches += 1;
                }
            }
        }

        if verified + unreachable < eff_data {
            let reachable_slots = self.topology.total_drives.saturating_sub(unreachable);
            return Err(StoreError::UnrecoverableBitrot {
                healthy: verified,
                required: eff_data,
                corrupted: reachable_slots.saturating_sub(verified),
            });
        }

        let healed_shards = if provenance_mismatches > 0
            || bitrot_mismatches > 0
            || top_entries.len() < self.topology.total_drives
        {
            self.heal_object(via_node, bucket, key).await?
        } else {
            0
        };

        Ok(DeepHealReport {
            verified_healthy: provenance_mismatches == 0
                && bitrot_mismatches == 0
                && healed_shards == 0
                && verified == self.topology.total_drives,
            provenance_mismatches,
            bitrot_mismatches,
            healed_shards,
        })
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
        let mut by_gen: BTreeMap<u64, Vec<&ShardReadEntry>> = BTreeMap::new();
        for entry in &found {
            by_gen.entry(entry.1.generation).or_default().push(entry);
        }

        // Select the highest generation that is recoverable (>= eff_data
        // healthy shards or >= eff_write_quorum delete markers). Any higher
        // generation with `entries.len() + unreachable < eff_write_quorum` is a
        // provably uncommitted orphan and will be reconciled.
        let mut selected: Option<(XlMeta, BTreeMap<usize, Vec<u8>>, bool)> = None;
        let mut skipped_orphan = false;
        let mut skipped_higher_votes = 0usize;
        for (_gen, entries) in by_gen.into_iter().rev() {
            let canonical = &entries[0].1;
            let eff_data = canonical.effective_data_shards(&self.topology);
            let eff_write_quorum = canonical.effective_write_quorum(&self.topology);
            let votes = entries.len();
            // On `k == m` (`3x2`, `4x2`), `data_shards < write_quorum`: any generation
            // with `votes + skipped_higher_votes + unreachable < write_quorum` provably
            // failed write quorum and MUST be rolled back / overwritten ([D-01]).
            if votes + skipped_higher_votes + unreachable < eff_write_quorum {
                skipped_orphan = true;
                skipped_higher_votes += votes;
                continue;
            }
            let mut healthy_by_slot: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
            for (global_idx, meta, maybe_bytes) in &entries {
                if canonical.is_delete_marker {
                    healthy_by_slot.insert(*global_idx, Vec::new());
                } else if let Some(bytes) = maybe_bytes
                    && meta.verify_shard_integrity(bytes)
                {
                    healthy_by_slot.insert(*global_idx, bytes.clone());
                }
            }
            let min_needed = if canonical.is_delete_marker {
                eff_write_quorum.saturating_sub(skipped_higher_votes)
            } else {
                eff_data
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
            if votes >= eff_write_quorum {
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
        let eff_data = canonical.effective_data_shards(&self.topology);
        let eff_parity = canonical.effective_parity_shards(&self.topology);

        let repaired_shards = if canonical.is_delete_marker {
            Vec::new()
        } else {
            let avail: Vec<(usize, Vec<u8>)> = healthy_by_slot
                .iter()
                .map(|(&idx, b)| (idx, b.clone()))
                .collect();
            let payload = reconstruct(&avail, eff_data, eff_parity, canonical.orig_len)
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            encode(&payload, eff_data, eff_parity)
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
                    **lease = lock_client
                        .acquire(&lease.resource, &lease.owner, *lease_ms, false)
                        .await
                        .map_err(|e| StoreError::LockUnavailable(e.to_string()))?;
                    last_renewed = self.clock.now_instant();
                }
            }
            let (shard_bytes, shard_sha256, shard_provenance) = if canonical.is_delete_marker {
                (Vec::new(), String::new(), String::new())
            } else {
                let s = &repaired_shards[global_idx];
                let prov = shard_provenance_mac(
                    &canonical.bucket,
                    &canonical.key,
                    &canonical.version_id,
                    1,
                    global_idx,
                    &s.bytes,
                );
                (s.bytes.clone(), s.sha256_hex.clone(), prov)
            };
            let mut repaired_meta = canonical.clone();
            repaired_meta.shard_index = global_idx;
            repaired_meta.shard_sha256 = shard_sha256;
            repaired_meta.shard_provenance = shard_provenance;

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
                            .is_some_and(|b| meta.verify_shard_integrity(b)))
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

    /// Verify post-heal convergence: every drive in the erasure set holds the
    /// identical highest-generation `xl.meta` and valid shard checksum for every
    /// known key, and zero `.rustfs.sys/tmp/` orphans remain.
    pub async fn verify_cluster_convergence(&self, bucket: &str, keys: &[String]) -> Vec<String> {
        let mut errors = Vec::new();
        for key in keys {
            let mut generations = BTreeSet::new();
            let mut valid_drives = 0usize;
            for (node_id, drive_idx, _) in self.drive_slots() {
                let disk = &self.nodes[&node_id].disks[drive_idx];
                let meta_path = format!("{bucket}/{key}/xl.meta");
                if let Ok(bytes) = disk.read_file(&meta_path).await
                    && let Ok(meta) = serde_json::from_slice::<XlMeta>(&bytes)
                {
                    generations.insert(meta.generation);
                    if meta.is_delete_marker {
                        valid_drives += 1;
                    } else {
                        let part_path = format!("{bucket}/{key}/{}/part.1", meta.version_id);
                        if let Ok(part_bytes) = disk.read_file(&part_path).await {
                            if meta.verify_shard_integrity(&part_bytes) {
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
            if generations.len() > 1 {
                errors.push(format!(
                    "{bucket}/{key} diverged generations across drives after heal: {generations:?}"
                ));
            }
            if !generations.is_empty() && valid_drives != self.topology.total_drives {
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
            is_delete_marker: true,
            orig_len: 0,
            payload_sha256: String::new(),
            shard_index: 0,
            shard_sha256: String::new(),
            shard_provenance: String::new(),
            data_shards: 0,
            parity_shards: 0,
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
                is_delete_marker: false,
                orig_len: v2.len(),
                payload_sha256: sha256_hex(v2),
                shard_index: global_idx,
                shard_sha256: shards_v2[global_idx].sha256_hex.clone(),
                shard_provenance: String::new(),
                data_shards: 0,
                parity_shards: 0,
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
            is_delete_marker: false,
            orig_len: 2,
            payload_sha256: sha256_hex(b"v2"),
            shard_index: 5,
            shard_sha256: sha256_hex(b"v2"),
            shard_provenance: String::new(),
            data_shards: 0,
            parity_shards: 0,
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
            ..ClusterSimConfig::default()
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
    async fn stale_prepared_commit_is_fenced_after_newer_overwrite_and_reboot() {
        let cluster = SimCluster::new(TopologyKind::FourByOne.spec(), 41);
        let init = cluster
            .put_object("n1", "bkt", "k", b"payload-X", PutConditions::default())
            .await
            .expect("put X");

        let prepared_a = cluster
            .prepare_staged_write(
                "n2",
                "bkt",
                "k",
                b"stale-payload-A",
                PutConditions {
                    if_match_sha256: Some(init.payload_sha256.clone()),
                    ..PutConditions::default()
                },
            )
            .await
            .expect("prepare A");

        cluster
            .put_object(
                "n1",
                "bkt",
                "k",
                b"committed-payload-B",
                PutConditions {
                    if_match_sha256: Some(init.payload_sha256),
                    ..PutConditions::default()
                },
            )
            .await
            .expect("put B");

        // Replay stale prepared commit A onto 3/4 drives -> must be 100% fenced!
        let outcome = cluster.replay_prepared_commit("n2", &prepared_a, 3).await;
        assert_eq!(outcome.attempted, 3);
        assert_eq!(outcome.accepted, 0);
        assert_eq!(outcome.rejected_stale, 3);

        // Full cluster reboot and verify GET == B on every node.
        for node in cluster.topology.node_ids() {
            cluster.crash_node(&node);
        }
        cluster.heal_infrastructure();
        for node in cluster.topology.node_ids() {
            let got = cluster
                .get_object(&node, "bkt", "k")
                .await
                .expect("get after reboot");
            assert_eq!(got.payload, b"committed-payload-B");
        }
    }

    #[tokio::test]
    async fn donor_shard_swap_caught_by_provenance_heals_one_and_fails_closed_past_parity() {
        let cluster = SimCluster::new(TopologyKind::FourByTwo.spec(), 42);
        let target_payload = vec![0xA5u8; 4096];
        let donor_payload = vec![0x5Au8; 4096];
        let target = cluster
            .put_object(
                "n1",
                "bkt",
                "target",
                &target_payload,
                PutConditions::default(),
            )
            .await
            .expect("put target");
        let donor = cluster
            .put_object(
                "n1",
                "bkt",
                "donor",
                &donor_payload,
                PutConditions::default(),
            )
            .await
            .expect("put donor");

        // Swap 1 intact equal-length donor shard into target at coding index 0.
        let slot0 = cluster.drive_slots()[0].clone();
        cluster
            .swap_shard_from_donor(
                &slot0.0,
                slot0.1,
                "bkt",
                "target",
                &target.version_id,
                "donor",
                &donor.version_id,
            )
            .await
            .expect("swap 1 shard");

        let report = cluster
            .deep_verify_and_heal_object("n1", "bkt", "target")
            .await
            .expect("deep verify heals 1 swapped shard");
        assert!(!report.verified_healthy);
        assert_eq!(report.provenance_mismatches, 1);
        assert_eq!(report.healed_shards, 1);
        let got = cluster
            .get_object("n2", "bkt", "target")
            .await
            .expect("rebuilt target");
        assert_eq!(got.payload, target_payload);

        // Swap parity+1 (= 5) donor shards -> both deep heal and GET MUST fail closed!
        for (node, drive, _) in cluster
            .drive_slots()
            .into_iter()
            .take(cluster.topology.parity_shards + 1)
        {
            cluster
                .swap_shard_from_donor(
                    &node,
                    drive,
                    "bkt",
                    "target",
                    &target.version_id,
                    "donor",
                    &donor.version_id,
                )
                .await
                .expect("swap donor shard");
        }
        assert!(matches!(
            cluster.get_object("n1", "bkt", "target").await,
            Err(StoreError::UnrecoverableBitrot { .. })
        ));
        assert!(matches!(
            cluster
                .deep_verify_and_heal_object("n1", "bkt", "target")
                .await,
            Err(StoreError::UnrecoverableBitrot { .. })
        ));
    }

    #[tokio::test]
    async fn opt_in_parity_upgrade_on_offline_drive_survives_subsequent_node_loss() {
        let topo = TopologySpec::new("3x4", 3, 4); // 12 drives, EC:4 (data=8, parity=4)
        let payload = vec![0x3Cu8; 8192];

        let cfg_on = ClusterSimConfig {
            upgrade_parity_on_offline_drives: true,
            ..ClusterSimConfig::default()
        };
        let upgraded = SimCluster::new_with_config(topo, 43, cfg_on);
        let control = SimCluster::new(topo, 43);

        // Take 1 drive offline on n1 BEFORE PUT on both clusters.
        upgraded.set_drive_offline("n1", 0, true);
        control.set_drive_offline("n1", 0, true);

        upgraded
            .put_object("n2", "bkt", "obj", &payload, PutConditions::default())
            .await
            .expect("upgraded put");
        control
            .put_object("n2", "bkt", "obj", &payload, PutConditions::default())
            .await
            .expect("control put");

        let meta_up = upgraded
            .inspect_object_state("n2", "bkt", "obj")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(meta_up.data_shards, 7);
        assert_eq!(meta_up.parity_shards, 5);

        // Now lose an entire 4-drive node (n3) -> 5 total drives missing!
        upgraded.crash_node("n3");
        control.crash_node("n3");

        let got = upgraded
            .get_object("n2", "bkt", "obj")
            .await
            .expect("upgraded 7+5 object survives 5 missing drives");
        assert_eq!(got.payload, payload);
        assert!(
            matches!(
                control.get_object("n2", "bkt", "obj").await,
                Err(StoreError::ReadQuorumNotMet {
                    healthy: 7,
                    required: 8
                })
            ),
            "control 8+4 object must fail closed at 5 missing drives"
        );
    }
}
