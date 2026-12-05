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

//! Deterministic simulation scenario covering failed overwrite recovery fencing,
//! mixed-version and bucket-incarnation undo guards, mid-rollback fence loss and
//! metadata cache invalidation, EC:2 `2+2` split slowtail reads, and versioned
//! object tagging persistence across node restarts (`rustfs/rustfs#9892`).

use crate::ecstore::fsync_dir_chain;
use crate::erasure::sha256_hex;
use crate::oracle::ConsistencyOracle;
use crate::topology::{TopologyKind, TopologySpec};
use async_trait::async_trait;
use bytes::Bytes;
use rustfs_dst_faults::probe::{AssertionKind, ProbeRegistry};
use rustfs_dst_runtime::clock::{Clock, SimClock};
use rustfs_dst_runtime::disk::{DiskError, DiskIo, SimDiskIo};
use rustfs_dst_runtime::network::{NetError, Network, RpcFrame, RpcHandler, SimNetwork};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;
use uuid::Uuid;

/// On-disk metadata filename mirrored from `rustfs/crates/ecstore`.
pub const STORAGE_FORMAT_FILE: &str = "xl.meta";
/// Preserved predecessor metadata filename created during unversioned overwrite.
pub const STORAGE_FORMAT_FILE_BACKUP: &str = "xl.meta.bkp";
/// Abort witness receipt produced only when an overwrite provably failed below write quorum.
pub const OVERWRITE_ABORT_RECEIPT: &str = "xl.meta.overwrite-aborted";

const METHOD_DELETE_VERSION: &str = "rustfs.node.DeleteVersion";
const METHOD_DELETE_VERSION_AT_INCARNATION: &str = "rustfs.node.DeleteVersionAtIncarnation";
const METHOD_UNDO_FAILED_OVERWRITE: &str = "rustfs.node.UndoFailedOverwrite";

const QUOTA_MUTATION_FENCE_METADATA_KEY: &str = "x-rustfs-internal-quota-fence";
const TIER_FREE_VERSION_ID_KEY: &str = "x-rustfs-internal-tier-fv-id";

/// Cryptographic binding between the failed live `xl.meta` and the preserved
/// predecessor `xl.meta.bkp`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverwriteRollbackProof {
    pub live: [u8; 32],
    pub backup: [u8; 32],
}

impl OverwriteRollbackProof {
    pub fn from_metadata(live: &[u8], backup: &[u8]) -> Self {
        Self {
            live: Sha256::digest(live).into(),
            backup: Sha256::digest(backup).into(),
        }
    }

    pub fn receipt(&self) -> [u8; 64] {
        let mut bytes = [0u8; 64];
        bytes[..32].copy_from_slice(&self.live);
        bytes[32..].copy_from_slice(&self.backup);
        bytes
    }
}

/// Undo authorization mode emitted by the original failed overwrite coordinator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginalOverwriteUndo {
    /// Indeterminate peers may have reached write quorum; check exact generation and emit no receipt.
    CheckGeneration,
    /// Every acknowledged and indeterminate slot together fell below write quorum; persist abort receipt.
    RecordAbort,
}

/// Per-slot dispatch state tracked by the overwrite rename coordinator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenameDispatchState {
    NotDispatched,
    RejectedBeforePublication,
    MayHavePublished,
}

/// Storage / RPC error classes modeled for overwrite rollback and fencing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OverwriteDiskError {
    DiskOngoingReq,
    DiskNotFound,
    UnsupportedDisk,
    InvalidArgument,
    PermissionDenied,
    FileCorrupt,
    Timeout,
}

/// Determine whether a failed rename is provably below `write_quorum`.
///
/// Only a complete slot inventory where `acked + MayHavePublished < write_quorum`
/// may authorize [`OriginalOverwriteUndo::RecordAbort`].
pub fn rename_provably_below_quorum(
    slots: usize,
    errors: &[Option<OverwriteDiskError>],
    dispatch: &[RenameDispatchState],
    write_quorum: usize,
) -> bool {
    slots == errors.len()
        && slots == dispatch.len()
        && write_quorum <= slots
        && errors
            .iter()
            .zip(dispatch)
            .filter(|(err, state)| {
                err.is_none() || matches!(state, RenameDispatchState::MayHavePublished)
            })
            .count()
            < write_quorum
}

type QuorumKey = (Uuid, i64, usize, String, Option<Uuid>, bool);

/// Serialized per-drive `xl.meta` image stored on [`SimDiskIo`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverwriteXlMeta {
    pub bucket: String,
    pub key: String,
    pub version_id: Option<Uuid>,
    pub num_versions: usize,
    pub deleted: bool,
    pub mod_time_secs: i64,
    pub size: usize,
    pub etag: String,
    pub data_dir: Option<Uuid>,
    pub inline_data: Vec<u8>,
    pub metadata: BTreeMap<String, String>,
    pub tags: BTreeMap<String, String>,
}

impl OverwriteXlMeta {
    fn new_null(
        bucket: &str,
        key: &str,
        mod_time_secs: i64,
        data_dir: Uuid,
        payload: &[u8],
    ) -> Self {
        Self {
            bucket: bucket.to_string(),
            key: key.to_string(),
            version_id: None,
            num_versions: 1,
            deleted: false,
            mod_time_secs,
            size: payload.len(),
            etag: sha256_hex(payload),
            data_dir: Some(data_dir),
            inline_data: payload.to_vec(),
            metadata: BTreeMap::new(),
            tags: BTreeMap::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn new_versioned(
        bucket: &str,
        key: &str,
        version_id: Uuid,
        num_versions: usize,
        mod_time_secs: i64,
        data_dir: Uuid,
        payload: &[u8],
        tags: BTreeMap<String, String>,
    ) -> Self {
        Self {
            bucket: bucket.to_string(),
            key: key.to_string(),
            version_id: Some(version_id),
            num_versions,
            deleted: false,
            mod_time_secs,
            size: payload.len(),
            etag: sha256_hex(payload),
            data_dir: Some(data_dir),
            inline_data: payload.to_vec(),
            metadata: BTreeMap::new(),
            tags,
        }
    }

    fn quorum_key(&self) -> QuorumKey {
        (
            self.version_id.unwrap_or_default(),
            self.mod_time_secs,
            self.size,
            self.etag.clone(),
            self.data_dir,
            self.deleted,
        )
    }

    fn is_unversioned_single_live(&self) -> bool {
        self.version_id.is_none_or(|id| id.is_nil()) && self.num_versions <= 1 && !self.deleted
    }

    fn tagging_count(&self) -> usize {
        self.tags.len()
    }

    fn normalized_for_generation_compare(&self, resolved_dir: Option<Uuid>) -> Self {
        let mut out = self.clone();
        out.data_dir = resolved_dir;
        out.version_id = Some(out.version_id.unwrap_or_default());
        out.metadata.remove(QUOTA_MUTATION_FENCE_METADATA_KEY);
        out.metadata.remove(TIER_FREE_VERSION_ID_KEY);
        out
    }

    fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("serialize OverwriteXlMeta")
    }

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        serde_json::from_slice(bytes).ok()
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct OverwriteDeleteOptions {
    undo_write: bool,
    undo_delete: bool,
    recursive: bool,
    immediate: bool,
    recoverable_delete: bool,
    force_del_marker: bool,
    old_data_dir: Option<Uuid>,
    original_overwrite: Option<OriginalOverwriteUndo>,
    expected_overwrite: Option<OverwriteRollbackProof>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DeleteVersionRpcRequest {
    bucket_incarnation_id: Option<Uuid>,
    slot_index: usize,
    bucket: String,
    key: String,
    file_info: OverwriteXlMeta,
    opts: OverwriteDeleteOptions,
    canonical_body_digest: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DeleteVersionRpcResponse {
    success: bool,
    error: Option<OverwriteDiskError>,
}

impl DeleteVersionRpcRequest {
    fn canonical_digest(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.bucket.as_bytes());
        hasher.update(b"|");
        hasher.update(self.key.as_bytes());
        hasher.update(b"|");
        hasher.update((self.slot_index as u64).to_le_bytes());
        if let Some(incarnation) = self.bucket_incarnation_id {
            hasher.update(incarnation.as_bytes());
        }
        hasher.update(serde_json::to_vec(&self.file_info).expect("file_info"));
        hasher.update(serde_json::to_vec(&self.opts).expect("opts"));
        let digest = hasher.finalize();
        let mut out = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    fn sign(mut self) -> Self {
        self.canonical_body_digest = Some(self.canonical_digest());
        self
    }

    fn verify_digest(&self) -> bool {
        self.canonical_body_digest
            .as_deref()
            .is_some_and(|d| d == self.canonical_digest())
    }
}

/// Per-node metadata cache with invalidation counter.
#[derive(Clone, Debug, Default)]
struct NodeMetadataCache {
    entries: BTreeMap<(String, String), OverwriteXlMeta>,
    invalidation_count: usize,
    invalidation_phases: Vec<String>,
}

impl NodeMetadataCache {
    fn insert(&mut self, bucket: &str, key: &str, meta: OverwriteXlMeta) {
        self.entries
            .insert((bucket.to_string(), key.to_string()), meta);
    }

    fn get(&self, bucket: &str, key: &str) -> Option<&OverwriteXlMeta> {
        self.entries.get(&(bucket.to_string(), key.to_string()))
    }

    fn invalidate(&mut self, bucket: &str, key: &str, phase: &str) {
        self.entries.remove(&(bucket.to_string(), key.to_string()));
        self.invalidation_count += 1;
        self.invalidation_phases
            .push(format!("{phase}:{bucket}/{key}"));
    }

    fn clear_all(&mut self) {
        self.entries.clear();
    }
}

fn live_meta_path(bucket: &str, key: &str) -> String {
    format!("{bucket}/{key}/{STORAGE_FORMAT_FILE}")
}

fn backup_dir_path(bucket: &str, key: &str, rollback_dir: Uuid) -> String {
    format!("{bucket}/{key}/{rollback_dir}")
}

fn backup_meta_path(bucket: &str, key: &str, rollback_dir: Uuid) -> String {
    format!("{bucket}/{key}/{rollback_dir}/{STORAGE_FORMAT_FILE_BACKUP}")
}

fn abort_receipt_path(bucket: &str, key: &str, rollback_dir: Uuid) -> String {
    format!("{bucket}/{key}/{rollback_dir}/{OVERWRITE_ABORT_RECEIPT}")
}

async fn write_durable_bytes(disk: &SimDiskIo, path: &str, data: &[u8]) -> Result<(), DiskError> {
    let parent = path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
    if !parent.is_empty() {
        disk.create_dir_all(parent).await?;
    }
    let tmp = format!("{path}.tmp");
    disk.write_file(&tmp, Bytes::copy_from_slice(data)).await?;
    disk.fsync_file(&tmp).await?;
    if !parent.is_empty() {
        fsync_dir_chain(disk, parent).await?;
    }
    disk.rename(&tmp, path).await?;
    disk.fsync_file(path).await?;
    if !parent.is_empty() {
        fsync_dir_chain(disk, parent).await?;
    }
    Ok(())
}

/// Apply guarded overwrite undo on a single [`SimDiskIo`], mirroring
/// `LocalDisk::delete_version` in `rustfs/crates/ecstore/src/disk/local.rs`.
async fn local_undo_overwrite(
    disk: &SimDiskIo,
    bucket: &str,
    key: &str,
    fi: &OverwriteXlMeta,
    opts: &OverwriteDeleteOptions,
    interrupt_after_receipt: Option<&Mutex<BTreeSet<String>>>,
) -> Result<(), OverwriteDiskError> {
    if (opts.original_overwrite.is_some() || opts.expected_overwrite.is_some())
        && (!opts.undo_write
            || opts.undo_delete
            || opts.old_data_dir.is_none()
            || opts.recursive
            || opts.immediate
            || opts.recoverable_delete
            || opts.force_del_marker
            || fi.deleted
            || fi.version_id.is_some_and(|id| !id.is_nil())
            || key.starts_with('/')
            || bucket == ".rustfs.sys"
            || (opts.original_overwrite.is_some() && opts.expected_overwrite.is_some()))
    {
        return Err(OverwriteDiskError::FileCorrupt);
    }

    let Some(rollback_dir) = opts
        .old_data_dir
        .filter(|_| opts.original_overwrite.is_some() || opts.expected_overwrite.is_some())
    else {
        return Err(OverwriteDiskError::InvalidArgument);
    };

    let xl_path = live_meta_path(bucket, key);
    let bkp_path = backup_meta_path(bucket, key, rollback_dir);
    let receipt_path = abort_receipt_path(bucket, key, rollback_dir);

    let live_bytes = disk
        .read_file(&xl_path)
        .await
        .map_err(|_| OverwriteDiskError::DiskNotFound)?;

    if let Some(expected) = &opts.expected_overwrite {
        let backup_bytes = disk
            .read_file(&bkp_path)
            .await
            .map_err(|_| OverwriteDiskError::DiskOngoingReq)?;
        let proof = OverwriteRollbackProof::from_metadata(&live_bytes, &backup_bytes);
        let receipt_bytes = disk
            .read_file(&receipt_path)
            .await
            .map_err(|_| OverwriteDiskError::DiskOngoingReq)?;
        if expected != &proof || receipt_bytes.as_ref() != proof.receipt() {
            return Err(OverwriteDiskError::DiskOngoingReq);
        }
    } else if let Some(mode) = opts.original_overwrite {
        let current =
            OverwriteXlMeta::from_bytes(&live_bytes).ok_or(OverwriteDiskError::FileCorrupt)?;
        let same_dir = current.data_dir == fi.data_dir
            || (fi.data_dir.is_none() && current.data_dir == Some(rollback_dir));
        if current.version_id.unwrap_or_default() != fi.version_id.unwrap_or_default()
            || current.mod_time_secs != fi.mod_time_secs
            || current.size != fi.size
            || current.etag != fi.etag
            || !same_dir
            || current.deleted
        {
            return Err(OverwriteDiskError::DiskOngoingReq);
        }

        // Tag-only or user-metadata-only mutations can keep identical payload,
        // data_dir, and mod_time; compare the full normalized stored version.
        if current.normalized_for_generation_compare(current.data_dir)
            != fi.normalized_for_generation_compare(current.data_dir)
        {
            return Err(OverwriteDiskError::DiskOngoingReq);
        }

        if mode == OriginalOverwriteUndo::RecordAbort
            && current.num_versions <= 1
            && let Ok(backup_bytes) = disk.read_file(&bkp_path).await
        {
            let proof = OverwriteRollbackProof::from_metadata(&live_bytes, &backup_bytes);
            write_durable_bytes(disk, &receipt_path, &proof.receipt())
                .await
                .map_err(|_| OverwriteDiskError::DiskOngoingReq)?;
            let obj_key = format!("{bucket}/{key}");
            if let Some(hook) = interrupt_after_receipt
                && hook.lock().expect("interrupt hook").remove(&obj_key)
            {
                return Err(OverwriteDiskError::DiskOngoingReq);
            }
        }
    }

    let backup_bytes = disk
        .read_file(&bkp_path)
        .await
        .map_err(|_| OverwriteDiskError::DiskOngoingReq)?;
    write_durable_bytes(disk, &xl_path, &backup_bytes)
        .await
        .map_err(|_| OverwriteDiskError::DiskOngoingReq)?;
    let _ = disk.remove_file(&bkp_path).await;
    let _ = disk.remove_file(&receipt_path).await;
    let _ = fsync_dir_chain(disk, &backup_dir_path(bucket, key, rollback_dir)).await;
    Ok(())
}

/// Modern peer implementing `DeleteVersion`, `DeleteVersionAtIncarnation`, and
/// `UndoFailedOverwrite` with strict method/option and bucket-incarnation checks.
struct ModernOverwritePeer {
    disks: Vec<SimDiskIo>,
    bucket_incarnations: Arc<Mutex<BTreeMap<String, Uuid>>>,
    method_counts: Arc<Mutex<BTreeMap<String, usize>>>,
    interrupt_after_receipt: Arc<Mutex<BTreeSet<String>>>,
}

#[async_trait]
impl RpcHandler for ModernOverwritePeer {
    async fn handle(&self, _from: &str, request: RpcFrame) -> Result<RpcFrame, NetError> {
        {
            let mut counts = self.method_counts.lock().expect("method counts");
            *counts.entry(request.method.clone()).or_insert(0) += 1;
        }
        let req: DeleteVersionRpcRequest =
            serde_json::from_slice(&request.payload).map_err(|e| NetError::Io(e.to_string()))?;

        let response = match request.method.as_str() {
            METHOD_DELETE_VERSION => {
                if req.bucket_incarnation_id.is_some()
                    || req.opts.original_overwrite.is_some()
                    || req.opts.expected_overwrite.is_some()
                {
                    DeleteVersionRpcResponse {
                        success: false,
                        error: Some(OverwriteDiskError::InvalidArgument),
                    }
                } else {
                    DeleteVersionRpcResponse {
                        success: true,
                        error: None,
                    }
                }
            }
            METHOD_UNDO_FAILED_OVERWRITE => {
                if !req.verify_digest() {
                    DeleteVersionRpcResponse {
                        success: false,
                        error: Some(OverwriteDiskError::PermissionDenied),
                    }
                } else if req.opts.original_overwrite.is_none()
                    || req.opts.expected_overwrite.is_some()
                {
                    DeleteVersionRpcResponse {
                        success: false,
                        error: Some(OverwriteDiskError::InvalidArgument),
                    }
                } else if let Some(disk) = self.disks.get(req.slot_index) {
                    match local_undo_overwrite(
                        disk,
                        &req.bucket,
                        &req.key,
                        &req.file_info,
                        &req.opts,
                        Some(&self.interrupt_after_receipt),
                    )
                    .await
                    {
                        Ok(()) => DeleteVersionRpcResponse {
                            success: true,
                            error: None,
                        },
                        Err(err) => DeleteVersionRpcResponse {
                            success: false,
                            error: Some(err),
                        },
                    }
                } else {
                    DeleteVersionRpcResponse {
                        success: false,
                        error: Some(OverwriteDiskError::DiskNotFound),
                    }
                }
            }
            METHOD_DELETE_VERSION_AT_INCARNATION => {
                if !req.verify_digest() {
                    DeleteVersionRpcResponse {
                        success: false,
                        error: Some(OverwriteDiskError::PermissionDenied),
                    }
                } else if req
                    .bucket_incarnation_id
                    .is_none_or(|incarnation| incarnation.is_nil())
                    || req.opts.original_overwrite.is_some()
                {
                    DeleteVersionRpcResponse {
                        success: false,
                        error: Some(OverwriteDiskError::InvalidArgument),
                    }
                } else {
                    let expected_incarnation = req.bucket_incarnation_id.expect("checked non-nil");
                    let current_incarnation = self
                        .bucket_incarnations
                        .lock()
                        .expect("bucket incarnations")
                        .get(&req.bucket)
                        .copied();
                    if current_incarnation != Some(expected_incarnation) {
                        DeleteVersionRpcResponse {
                            success: false,
                            error: Some(OverwriteDiskError::DiskOngoingReq),
                        }
                    } else if let Some(disk) = self.disks.get(req.slot_index) {
                        match local_undo_overwrite(
                            disk,
                            &req.bucket,
                            &req.key,
                            &req.file_info,
                            &req.opts,
                            None,
                        )
                        .await
                        {
                            Ok(()) => DeleteVersionRpcResponse {
                                success: true,
                                error: None,
                            },
                            Err(err) => DeleteVersionRpcResponse {
                                success: false,
                                error: Some(err),
                            },
                        }
                    } else {
                        DeleteVersionRpcResponse {
                            success: false,
                            error: Some(OverwriteDiskError::DiskNotFound),
                        }
                    }
                }
            }
            _ => DeleteVersionRpcResponse {
                success: false,
                error: Some(OverwriteDiskError::UnsupportedDisk),
            },
        };

        Ok(RpcFrame::new(
            request.method,
            serde_json::to_vec(&response).expect("serialize rpc response"),
        ))
    }
}

/// Legacy peer that predates `UndoFailedOverwrite` and `DeleteVersionAtIncarnation`.
struct LegacyOverwritePeer {
    observed_methods: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl RpcHandler for LegacyOverwritePeer {
    async fn handle(&self, _from: &str, request: RpcFrame) -> Result<RpcFrame, NetError> {
        self.observed_methods
            .lock()
            .expect("observed methods")
            .push(request.method.clone());
        let response = match request.method.as_str() {
            METHOD_UNDO_FAILED_OVERWRITE | METHOD_DELETE_VERSION_AT_INCARNATION => {
                DeleteVersionRpcResponse {
                    success: false,
                    error: Some(OverwriteDiskError::UnsupportedDisk),
                }
            }
            METHOD_DELETE_VERSION => DeleteVersionRpcResponse {
                success: true,
                error: None,
            },
            _ => DeleteVersionRpcResponse {
                success: false,
                error: Some(OverwriteDiskError::UnsupportedDisk),
            },
        };
        Ok(RpcFrame::new(
            request.method,
            serde_json::to_vec(&response).expect("serialize legacy response"),
        ))
    }
}

/// Client-side RPC dispatcher enforcing non-fallback on mixed-version peers.
async fn dispatch_overwrite_undo_rpc(
    net: &SimNetwork,
    from: &str,
    to: &str,
    req: DeleteVersionRpcRequest,
) -> Result<(), OverwriteDiskError> {
    let method = if req.opts.original_overwrite.is_some() {
        // Older targets do not verify the failed writer's generation;
        // never fall back to legacy `DeleteVersion`.
        METHOD_UNDO_FAILED_OVERWRITE
    } else if req.opts.expected_overwrite.is_some() {
        if req.bucket_incarnation_id.is_none() {
            return Err(OverwriteDiskError::UnsupportedDisk);
        }
        METHOD_DELETE_VERSION_AT_INCARNATION
    } else if req.bucket_incarnation_id.is_some() {
        METHOD_DELETE_VERSION_AT_INCARNATION
    } else {
        METHOD_DELETE_VERSION
    };

    let signed = req.sign();
    let frame = net
        .call(
            from,
            to,
            RpcFrame::new(method, serde_json::to_vec(&signed).expect("encode req")),
        )
        .await
        .map_err(|_| OverwriteDiskError::Timeout)?;
    let resp: DeleteVersionRpcResponse =
        serde_json::from_slice(&frame.payload).map_err(|_| OverwriteDiskError::FileCorrupt)?;
    if resp.success {
        Ok(())
    } else {
        Err(resp.error.unwrap_or(OverwriteDiskError::DiskOngoingReq))
    }
}

#[derive(Clone, Debug)]
struct IncompleteOverwriteSlotRollback {
    slot_index: usize,
    rollback_dir: Uuid,
    undo_file_info: OverwriteXlMeta,
    proof: OverwriteRollbackProof,
}

#[derive(Clone, Debug)]
struct IncompleteOverwriteResolution {
    winner: OverwriteXlMeta,
    rollbacks: Vec<IncompleteOverwriteSlotRollback>,
}

async fn read_all_live_metas(
    disks: &[SimDiskIo],
    bucket: &str,
    key: &str,
) -> Vec<Option<OverwriteXlMeta>> {
    let mut out = Vec::with_capacity(disks.len());
    let path = live_meta_path(bucket, key);
    for disk in disks {
        let meta = disk
            .read_file(&path)
            .await
            .ok()
            .and_then(|bytes| OverwriteXlMeta::from_bytes(&bytes));
        out.push(meta);
    }
    out
}

fn newest_live_generation_below_write_quorum(
    metas: &[Option<OverwriteXlMeta>],
    write_quorum: usize,
) -> Option<QuorumKey> {
    let mut counts: BTreeMap<QuorumKey, usize> = BTreeMap::new();
    let mut newest: Option<(i64, QuorumKey)> = None;

    for meta in metas.iter().flatten() {
        let qk = meta.quorum_key();
        *counts.entry(qk.clone()).or_insert(0) += 1;
        match &newest {
            None => newest = Some((meta.mod_time_secs, qk)),
            Some((best_ts, best_qk)) if (meta.mod_time_secs, &qk) > (*best_ts, best_qk) => {
                newest = Some((meta.mod_time_secs, qk));
            }
            _ => {}
        }
    }

    let (_, newest_key) = newest?;
    let count = counts.get(&newest_key).copied().unwrap_or(0);
    (count < write_quorum).then_some(newest_key)
}

fn may_have_incomplete_null_overwrite(
    metas: &[Option<OverwriteXlMeta>],
    write_quorum: usize,
) -> bool {
    if metas.iter().any(Option::is_none) {
        // Fail closed when any drive is missing metadata (e.g. replaced drive).
        return false;
    }
    if !metas
        .iter()
        .flatten()
        .all(OverwriteXlMeta::is_unversioned_single_live)
    {
        return false;
    }
    newest_live_generation_below_write_quorum(metas, write_quorum).is_some()
}

/// Inspect a single drive's object directory for a uniquely witnessed
/// `(rollback_dir, backup_meta, proof)` bound to `live_fi`.
async fn load_witnessed_overwrite_backup(
    disk: &SimDiskIo,
    bucket: &str,
    key: &str,
    live_fi: &OverwriteXlMeta,
) -> Option<Option<(Uuid, OverwriteXlMeta, OverwriteRollbackProof)>> {
    let obj_prefix = format!("{bucket}/{key}/");
    let files: Vec<String> = disk
        .all_files()
        .into_iter()
        .filter(|path| path.starts_with(&obj_prefix))
        .collect();
    let live_bytes = disk.read_file(&live_meta_path(bucket, key)).await.ok()?;
    let actual_live = OverwriteXlMeta::from_bytes(&live_bytes)?;
    if !actual_live.is_unversioned_single_live() || actual_live.quorum_key() != live_fi.quorum_key()
    {
        return None;
    }

    let mut subdirs: BTreeMap<Uuid, BTreeSet<String>> = BTreeMap::new();
    for file in files {
        let Some(rest) = file.strip_prefix(&obj_prefix) else {
            continue;
        };
        let Some((dir_name, file_name)) = rest.split_once('/') else {
            continue;
        };
        if file_name.contains('/') {
            continue;
        }
        if let Ok(uuid) = Uuid::parse_str(dir_name) {
            subdirs
                .entry(uuid)
                .or_default()
                .insert(file_name.to_string());
        }
    }

    let live_qk = live_fi.quorum_key();
    let mut best: Option<(Uuid, OverwriteXlMeta, OverwriteRollbackProof)> = None;

    for (candidate_dir, entries) in subdirs {
        // Both `xl.meta.bkp` AND `xl.meta.overwrite-aborted` MUST be present.
        if !entries.contains(STORAGE_FORMAT_FILE_BACKUP)
            || !entries.contains(OVERWRITE_ABORT_RECEIPT)
        {
            continue;
        }
        let bkp_bytes = match disk
            .read_file(&backup_meta_path(bucket, key, candidate_dir))
            .await
        {
            Ok(b) => b,
            Err(_) => continue,
        };
        let receipt_bytes = match disk
            .read_file(&abort_receipt_path(bucket, key, candidate_dir))
            .await
        {
            Ok(r) => r,
            Err(_) => continue,
        };
        let proof = OverwriteRollbackProof::from_metadata(&live_bytes, &bkp_bytes);
        if receipt_bytes.as_ref() != proof.receipt() {
            continue;
        }
        let Some(bkp_fi) = OverwriteXlMeta::from_bytes(&bkp_bytes) else {
            continue;
        };
        if !bkp_fi.is_unversioned_single_live() || bkp_fi.quorum_key() == live_qk {
            continue;
        }
        if best.is_some() {
            // Two distinct witnessed predecessor receipts for one live image disagree.
            return None;
        }
        best = Some((candidate_dir, bkp_fi, proof));
    }

    Some(best)
}

/// Discover witnessed incomplete-overwrite rollbacks that reconstruct a
/// predecessor present on at least `write_quorum` distinct slots.
async fn discover_incomplete_overwrite_rollbacks(
    disks: &[SimDiskIo],
    bucket: &str,
    key: &str,
    write_quorum: usize,
) -> Option<IncompleteOverwriteResolution> {
    let mut candidate_metas = read_all_live_metas(disks, bucket, key).await;
    if !may_have_incomplete_null_overwrite(&candidate_metas, write_quorum) {
        return None;
    }

    let mut rolled_back_slots = vec![false; disks.len()];
    let mut rollbacks = Vec::new();

    for _step in 0..disks.len() {
        let newest_key = newest_live_generation_below_write_quorum(&candidate_metas, write_quorum)?;
        let mut step_rolled_back = false;

        for (slot_index, disk) in disks.iter().enumerate() {
            if rolled_back_slots[slot_index] {
                continue;
            }
            let live_fi = candidate_metas[slot_index].clone()?;
            if live_fi.quorum_key() != newest_key {
                continue;
            }
            let loaded = load_witnessed_overwrite_backup(disk, bucket, key, &live_fi).await?;
            let Some((rollback_dir, bkp_fi, proof)) = loaded else {
                continue;
            };
            rolled_back_slots[slot_index] = true;
            candidate_metas[slot_index] = Some(bkp_fi);
            rollbacks.push(IncompleteOverwriteSlotRollback {
                slot_index,
                rollback_dir,
                undo_file_info: live_fi,
                proof,
            });
            step_rolled_back = true;
        }

        if !step_rolled_back {
            break;
        }

        // Check whether a single predecessor now has >= write_quorum copies AND
        // every rolled-back slot matches that exact winning predecessor.
        let mut counts: BTreeMap<QuorumKey, usize> = BTreeMap::new();
        for meta in candidate_metas.iter().flatten() {
            *counts.entry(meta.quorum_key()).or_insert(0) += 1;
        }
        if let Some((winning_qk, _)) = counts
            .iter()
            .filter(|&(_, &c)| c >= write_quorum)
            .max_by_key(|&(_, &c)| c)
        {
            let mut copies = 0usize;
            let mut winner = None;
            for (idx, meta) in candidate_metas.iter().enumerate() {
                let Some(m) = meta else {
                    return None;
                };
                if &m.quorum_key() == winning_qk {
                    copies += 1;
                    if winner.is_none() {
                        winner = Some(m.clone());
                    }
                } else if rolled_back_slots[idx] {
                    // Never restore a slot to a different predecessor.
                    return None;
                }
            }
            if copies >= write_quorum {
                return Some(IncompleteOverwriteResolution {
                    winner: winner.expect("winning meta"),
                    rollbacks,
                });
            }
        }
    }

    None
}

/// Quorum read with witnessed incomplete-overwrite discovery.
async fn quorum_read_with_overwrite_discovery(
    disks: &[SimDiskIo],
    bucket: &str,
    key: &str,
    read_quorum: usize,
    write_quorum: usize,
) -> Result<OverwriteXlMeta, OverwriteDiskError> {
    let metas = read_all_live_metas(disks, bucket, key).await;
    let mut counts: BTreeMap<QuorumKey, (usize, usize)> = BTreeMap::new();
    for (idx, meta) in metas.iter().enumerate() {
        if let Some(m) = meta {
            counts
                .entry(m.quorum_key())
                .and_modify(|(c, _)| *c += 1)
                .or_insert((1, idx));
        }
    }
    if let Some((_, (_, sample_idx))) = counts
        .iter()
        .filter(|&(_, &(count, _))| count >= read_quorum)
        .max_by_key(|&(_, &(count, _))| count)
    {
        return Ok(metas[*sample_idx].clone().expect("sample meta"));
    }

    if let Some(resolution) =
        discover_incomplete_overwrite_rollbacks(disks, bucket, key, write_quorum).await
    {
        return Ok(resolution.winner);
    }

    Err(OverwriteDiskError::DiskNotFound)
}

#[derive(Clone)]
struct OverwriteHealConfig<'a> {
    has_write_lock: bool,
    has_namespace_owner: bool,
    commit_fence: Option<&'a (dyn Fn() -> bool + Send + Sync)>,
    remote_slot: Option<usize>,
    bucket_incarnation_id: Option<Uuid>,
}

/// Fenced incomplete-overwrite rollback + repair mirroring
/// `heal_incomplete_overwrite` and `try_recover_incomplete_overwrite_meta`.
#[allow(clippy::too_many_arguments)]
async fn heal_incomplete_overwrite_set<F, Fut>(
    disks: &[SimDiskIo],
    net: &SimNetwork,
    remote_peer: &str,
    cache: &Arc<Mutex<NodeMetadataCache>>,
    bucket: &str,
    key: &str,
    write_quorum: usize,
    cfg: OverwriteHealConfig<'_>,
    after_slot_restored: F,
) -> Result<OverwriteXlMeta, OverwriteDiskError>
where
    F: Fn(usize) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    if !cfg.has_write_lock && (!cfg.has_namespace_owner || cfg.commit_fence.is_none()) {
        // `no_lock` without explicit outer owner + live fence is forbidden.
        return Err(OverwriteDiskError::DiskOngoingReq);
    }

    let Some(resolution) =
        discover_incomplete_overwrite_rollbacks(disks, bucket, key, write_quorum).await
    else {
        return Err(OverwriteDiskError::DiskNotFound);
    };

    if cfg.commit_fence.is_some_and(|check| !check()) {
        return Err(OverwriteDiskError::DiskOngoingReq);
    }

    // Pre-rollback invalidation revokes cached snapshots even if rollback aborts mid-way.
    cache
        .lock()
        .expect("cache lock")
        .invalidate(bucket, key, "pre_rollback");

    let rollback_result: Result<(), OverwriteDiskError> = async {
        for rb in &resolution.rollbacks {
            if cfg.commit_fence.is_some_and(|check| !check()) {
                return Err(OverwriteDiskError::DiskOngoingReq);
            }
            let opts = OverwriteDeleteOptions {
                undo_write: true,
                old_data_dir: Some(rb.rollback_dir),
                expected_overwrite: Some(rb.proof.clone()),
                ..Default::default()
            };
            if cfg.remote_slot == Some(rb.slot_index) {
                dispatch_overwrite_undo_rpc(
                    net,
                    "coordinator",
                    remote_peer,
                    DeleteVersionRpcRequest {
                        bucket_incarnation_id: cfg.bucket_incarnation_id,
                        slot_index: rb.slot_index,
                        bucket: bucket.to_string(),
                        key: key.to_string(),
                        file_info: rb.undo_file_info.clone(),
                        opts,
                        canonical_body_digest: None,
                    },
                )
                .await?;
            } else {
                local_undo_overwrite(
                    &disks[rb.slot_index],
                    bucket,
                    key,
                    &rb.undo_file_info,
                    &opts,
                    None,
                )
                .await?;
            }
            after_slot_restored(rb.slot_index).await;
        }
        Ok(())
    }
    .await;

    // Post-rollback invalidation always runs, including on mid-rollback fence loss.
    cache
        .lock()
        .expect("cache lock")
        .invalidate(bucket, key, "post_rollback");

    rollback_result?;

    if cfg.commit_fence.is_some_and(|check| !check()) {
        return Err(OverwriteDiskError::DiskOngoingReq);
    }

    // Repair remaining stale slots (e.g. V1 drives) to the recovered committed winner.
    let winner_bytes = resolution.winner.to_bytes();
    let xl_path = live_meta_path(bucket, key);
    for disk in disks {
        let current = disk
            .read_file(&xl_path)
            .await
            .ok()
            .and_then(|b| OverwriteXlMeta::from_bytes(&b));
        if current.as_ref().map(OverwriteXlMeta::quorum_key) != Some(resolution.winner.quorum_key())
        {
            write_durable_bytes(disk, &xl_path, &winner_bytes)
                .await
                .map_err(|_| OverwriteDiskError::DiskOngoingReq)?;
        }
    }

    Ok(resolution.winner)
}

async fn seed_generation_on_all_drives(
    disks: &[SimDiskIo],
    bucket: &str,
    key: &str,
    meta: &OverwriteXlMeta,
) -> Vec<Vec<u8>> {
    let bytes = meta.to_bytes();
    let path = live_meta_path(bucket, key);
    let mut copies = Vec::with_capacity(disks.len());
    for disk in disks {
        write_durable_bytes(disk, &path, &bytes)
            .await
            .expect("seed generation xl.meta");
        copies.push(bytes.clone());
    }
    copies
}

fn deterministic_body(rng: &SimRng, tag: u8, len: usize) -> Vec<u8> {
    let mut out = vec![tag; len];
    let mut salt = [0u8; 8];
    rng.fill_bytes(&mut salt);
    for (i, b) in salt.into_iter().enumerate() {
        if i < out.len() {
            out[i] ^= b;
        }
    }
    out
}

/// Simulated `read_all_fileinfo_observed` on a 4-drive set verifying that an
/// EC:2 `2+2` split (and EC:0 control) waits for the delayed 4th drive rather
/// than stopping early at 3 replies.
struct SlowtailReadOutcome {
    total_responses: usize,
    elapsed_ms: u64,
    waited_while_paused: bool,
    running_after_complete: usize,
    errors: usize,
}

async fn run_slowtail_metadata_fanout(
    clock: &SimClock,
    drive_generations: [u64; 4],
    parity: usize,
    slowtail_delay_ms: u64,
) -> SlowtailReadOutcome {
    let write_quorum = if parity == 0 {
        4
    } else {
        let data = 4 - parity;
        if data == parity { data + 1 } else { data }
    };

    let paused = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let running = Arc::new(AtomicUsize::new(0));
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(usize, u64)>();

    for (slot, gen_id) in drive_generations.into_iter().enumerate() {
        let tx = tx.clone();
        let clock = clock.clone();
        let paused = Arc::clone(&paused);
        let release = Arc::clone(&release);
        let running = Arc::clone(&running);
        running.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            if slot == 3 {
                paused.notify_one();
                release.notified().await;
                clock.sleep(Duration::from_millis(slowtail_delay_ms)).await;
            }
            let _ = tx.send((slot, gen_id));
            running.fetch_sub(1, Ordering::SeqCst);
        });
    }
    drop(tx);

    let reader_task = tokio::spawn(async move {
        let mut replies: Vec<(usize, u64)> = Vec::new();
        let mut counts: BTreeMap<u64, usize> = BTreeMap::new();
        while let Some((slot, gen_id)) = rx.recv().await {
            replies.push((slot, gen_id));
            let c = counts.entry(gen_id).or_insert(0);
            *c += 1;
            // Early-stop is valid ONLY when parity > 0 AND one generation reaches write_quorum.
            if parity > 0 && *c >= write_quorum {
                break;
            }
        }
        replies
    });

    // Wait until slow drive 3 reaches its pause barrier and fast drives 0..3 deliver.
    paused.notified().await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }

    let waited_while_paused = !reader_task.is_finished();
    let started_ms = clock.now_instant().as_millis();
    release.notify_one();
    tokio::task::yield_now().await;
    clock.advance(Duration::from_millis(slowtail_delay_ms));
    let replies = reader_task.await.expect("slowtail reader join");
    let elapsed_ms = clock.now_instant().as_millis().saturating_sub(started_ms);
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }

    SlowtailReadOutcome {
        total_responses: replies.len(),
        elapsed_ms,
        waited_while_paused,
        running_after_complete: running.load(Ordering::SeqCst),
        errors: 0,
    }
}

/// Comprehensive PR `#9892` regression scenario covering overwrite abort receipts,
/// clock-skew fail-closed protection, consecutive failure non-resurrection,
/// generation/tag-fenced delayed undo, mixed-version & bucket-incarnation RPC
/// fencing, mid-rollback fence loss + cache invalidation, EC:2 `2+2` split
/// slowtail reads, and versioned object tagging survival across restarts.
pub async fn run_overwrite_recovery_fencing_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    probes.register_must_hit(
        "overwrite.remote_incarnation_heal_consumed_receipts",
        AssertionKind::Reachable,
    );
    probes.register_must_hit(
        "overwrite.mid_rollback_fence_loss_aborted",
        AssertionKind::Reachable,
    );
    probes.register_must_hit(
        "ec2.split_2_2_slowtail_waited_reached",
        AssertionKind::Sometimes,
    );
    probes.register_must_hit(
        "tagging.versioned_restart_verified",
        AssertionKind::Reachable,
    );

    let root_rng = SimRng::from_seed(seed).fork("overwrite-recovery-fencing");
    let clock = SimClock::new();
    let net = SimNetwork::new(clock.clone(), root_rng.fork("net"));
    let mut ops = 0u64;

    trace.push(format!(
        "overwrite_recovery:topo={}:seed={seed}",
        topology.name
    ));

    // =========================================================================
    // Phase 1: 3x2 [V3, V3, V2, V2, V1, V1] with abort receipt -> serves V2
    //          + remote DeleteVersionAtIncarnation heal consumes backups/receipts
    //          + indeterminate quorum never writes abort receipt
    //          + blank replacement drives fail closed.
    // =========================================================================
    {
        let rng = root_rng.fork("phase1-abort-receipt");
        let bucket = "overwrite-abort-receipt";
        let key = "split-obj";
        let disks: Vec<SimDiskIo> = (0..6)
            .map(|i| SimDiskIo::new(format!("p1-d{i}"), rng.fork(&format!("disk-{i}"))))
            .collect();
        let incarnations = Arc::new(Mutex::new(BTreeMap::new()));
        let inc1 = rng.gen_uuid_v4();
        incarnations
            .lock()
            .expect("incarnations")
            .insert(bucket.to_string(), inc1);
        let method_counts = Arc::new(Mutex::new(BTreeMap::new()));
        let interrupt_hook = Arc::new(Mutex::new(BTreeSet::new()));

        net.register(
            "p1-remote",
            Arc::new(ModernOverwritePeer {
                disks: disks.clone(),
                bucket_incarnations: Arc::clone(&incarnations),
                method_counts: Arc::clone(&method_counts),
                interrupt_after_receipt: Arc::clone(&interrupt_hook),
            }),
        );

        let v1_body = deterministic_body(&rng, 0x11, 138);
        let v2_body = deterministic_body(&rng, 0x22, 138);
        let v3_body = deterministic_body(&rng, 0x33, 138);
        let v1_dir = rng.gen_uuid_v4();
        let v2_dir = rng.gen_uuid_v4();
        let v3_dir = rng.gen_uuid_v4();

        let v1 = OverwriteXlMeta::new_null(bucket, key, 100, v1_dir, &v1_body);
        let v2 = OverwriteXlMeta::new_null(bucket, key, 200, v2_dir, &v2_body);
        let v3 = OverwriteXlMeta::new_null(bucket, key, 300, v3_dir, &v3_body);

        let v1_bytes = seed_generation_on_all_drives(&disks, bucket, key, &v1).await;
        let v2_bytes = seed_generation_on_all_drives(&disks, bucket, key, &v2).await;
        let v3_bytes = seed_generation_on_all_drives(&disks, bucket, key, &v3).await;

        // Verify rename_provably_below_quorum gate:
        // - Indeterminate: 2 acked + 2 reply_lost (MayHavePublished) = 4 >= W=4 -> false (CheckGeneration)
        // - Definitive failure: 2 acked + 1 reply_lost = 3 < W=4 -> true (RecordAbort)
        let indet_errs = [
            None,
            None,
            Some(OverwriteDiskError::Timeout),
            Some(OverwriteDiskError::Timeout),
            Some(OverwriteDiskError::DiskNotFound),
            Some(OverwriteDiskError::DiskNotFound),
        ];
        let mut dispatch = [
            RenameDispatchState::MayHavePublished,
            RenameDispatchState::MayHavePublished,
            RenameDispatchState::MayHavePublished,
            RenameDispatchState::MayHavePublished,
            RenameDispatchState::NotDispatched,
            RenameDispatchState::RejectedBeforePublication,
        ];
        let indet_blocks_receipt = !rename_provably_below_quorum(6, &indet_errs, &dispatch, 4);
        dispatch[3] = RenameDispatchState::RejectedBeforePublication;
        let def_allows_receipt = rename_provably_below_quorum(6, &indet_errs, &dispatch, 4);
        let incomplete_inventory_blocked =
            !rename_provably_below_quorum(6, &indet_errs[..5], &dispatch, 4)
                && !rename_provably_below_quorum(6, &indet_errs, &dispatch[..5], 4);

        // Install split [V3, V3, V2, V2, V1, V1]:
        // - Slots 0..2: live V3 + preserved V2 backup + RecordAbort interrupted right after writing receipt
        // - Slots 2..4: live V2
        // - Slots 4..6: stale V1
        for (slot, disk) in disks.iter().enumerate() {
            let live = match slot {
                0 | 1 => &v3_bytes[slot],
                2 | 3 => &v2_bytes[slot],
                _ => &v1_bytes[slot],
            };
            write_durable_bytes(disk, &live_meta_path(bucket, key), live)
                .await
                .expect("install split slot");
        }
        for slot in 0..2 {
            write_durable_bytes(
                &disks[slot],
                &backup_meta_path(bucket, key, v2_dir),
                &v2_bytes[slot],
            )
            .await
            .expect("write V2 backup");
            interrupt_hook
                .lock()
                .expect("hook")
                .insert(format!("{bucket}/{key}"));
            let res = local_undo_overwrite(
                &disks[slot],
                bucket,
                key,
                &v3,
                &OverwriteDeleteOptions {
                    undo_write: true,
                    old_data_dir: Some(v2_dir),
                    original_overwrite: Some(OriginalOverwriteUndo::RecordAbort),
                    ..Default::default()
                },
                Some(&interrupt_hook),
            )
            .await;
            assert_eq!(res, Err(OverwriteDiskError::DiskOngoingReq));
        }
        // Leftover unsigned V1 backup on slot 0 must never shadow witnessed V2 backup.
        let unsigned_dir = rng.gen_uuid_v4();
        write_durable_bytes(
            &disks[0],
            &backup_meta_path(bucket, key, unsigned_dir),
            &v1_bytes[0],
        )
        .await
        .expect("install unsigned stale backup");

        // Positive read gate BEFORE heal: serves committed V2 immediately.
        let pre_heal = quorum_read_with_overwrite_discovery(&disks, bucket, key, 3, 4).await;
        let pre_heal_serves_v2 = pre_heal
            .as_ref()
            .is_ok_and(|m| m.inline_data == v2_body && m.etag == v2.etag);

        // Remove unsigned stale fixture before heal verification, then run remote incarnation heal
        // routing slot 0 over `DeleteVersionAtIncarnation` RPC.
        let _ = disks[0]
            .remove_file(&backup_meta_path(bucket, key, unsigned_dir))
            .await;

        let cache = Arc::new(Mutex::new(NodeMetadataCache::default()));
        cache.lock().expect("cache").insert(bucket, key, v3.clone());
        let healed = heal_incomplete_overwrite_set(
            &disks,
            &net,
            "p1-remote",
            &cache,
            bucket,
            key,
            4,
            OverwriteHealConfig {
                has_write_lock: true,
                has_namespace_owner: true,
                commit_fence: None,
                remote_slot: Some(0),
                bucket_incarnation_id: Some(inc1),
            },
            |_| async {},
        )
        .await;

        let scoped_rpc_hits = method_counts
            .lock()
            .expect("counts")
            .get(METHOD_DELETE_VERSION_AT_INCARNATION)
            .copied()
            .unwrap_or(0);
        let mut all_converged_v2 = true;
        let mut all_backups_and_receipts_consumed = true;
        for (slot, disk) in disks.iter().enumerate() {
            let live = disk.read_file(&live_meta_path(bucket, key)).await.ok();
            if live.as_deref() != Some(v2_bytes[slot].as_slice()) {
                all_converged_v2 = false;
            }
            if slot < 2
                && (disk
                    .read_file(&backup_meta_path(bucket, key, v2_dir))
                    .await
                    .is_ok()
                    || disk
                        .read_file(&abort_receipt_path(bucket, key, v2_dir))
                        .await
                        .is_ok())
            {
                all_backups_and_receipts_consumed = false;
            }
        }
        let post_heal = quorum_read_with_overwrite_discovery(&disks, bucket, key, 3, 4).await;
        let post_heal_serves_v2 = post_heal
            .as_ref()
            .is_ok_and(|m| m.inline_data == v2_body && m.etag == v2.etag);

        // Fail-closed replacement-drive check: blank slots 0..2 => discovery returns None.
        let blank_disks: Vec<SimDiskIo> = (0..6)
            .map(|i| SimDiskIo::new(format!("p1-blank-{i}"), rng.fork(&format!("blank-{i}"))))
            .collect();
        for slot in 2..6 {
            let b = if slot < 4 {
                &v2_bytes[slot]
            } else {
                &v1_bytes[slot]
            };
            write_durable_bytes(&blank_disks[slot], &live_meta_path(bucket, key), b)
                .await
                .expect("seed non-blank slot");
        }
        let replacement_fails_closed =
            discover_incomplete_overwrite_rollbacks(&blank_disks, bucket, key, 4)
                .await
                .is_none();

        let ok = indet_blocks_receipt
            && def_allows_receipt
            && incomplete_inventory_blocked
            && pre_heal_serves_v2
            && healed.is_ok()
            && scoped_rpc_hits == 1
            && all_converged_v2
            && all_backups_and_receipts_consumed
            && post_heal_serves_v2
            && replacement_fails_closed;

        probes.always(
            "overwrite.abort_receipt_recovers_committed_predecessor",
            ok,
            json!({
                "pre_heal_serves_v2": pre_heal_serves_v2,
                "scoped_rpc_hits": scoped_rpc_hits,
                "all_converged_v2": all_converged_v2,
                "consumed": all_backups_and_receipts_consumed,
                "replacement_fails_closed": replacement_fails_closed,
            }),
        );
        if ok {
            probes.reachable(
                "overwrite.remote_incarnation_heal_consumed_receipts",
                json!({"scoped_rpc_hits": scoped_rpc_hits}),
            );
        } else {
            oracle.record_violation(
                "overwrite_abort_receipt_recovery",
                format!("{bucket}/{key}"),
                "abort receipt did not recover V2 or remote heal did not consume backups/receipts",
            );
        }
        trace.push(format!(
            "p1:ok={ok}:rpc={scoped_rpc_hits}:d0={}",
            sha256_hex(&disks[0].durable_state_hash())
        ));
        ops += 10;
    }

    // =========================================================================
    // Phase 2: Unwitnessed clock skew [V2, V2, V3, V3, V1, V1] with
    //          V2.mod_time > V3.mod_time and unsigned V1 backup -> fails closed,
    //          never serves V1, never modifies live slots.
    // =========================================================================
    {
        let rng = root_rng.fork("phase2-clock-skew");
        let bucket = "overwrite-clock-skew";
        let key = "skew-obj";
        let disks: Vec<SimDiskIo> = (0..6)
            .map(|i| SimDiskIo::new(format!("p2-d{i}"), rng.fork(&format!("disk-{i}"))))
            .collect();

        let v1_body = deterministic_body(&rng, 0x01, 138);
        let v2_body = deterministic_body(&rng, 0x02, 138);
        let v3_body = deterministic_body(&rng, 0x03, 138);
        let v1_dir = rng.gen_uuid_v4();
        let v2_dir = rng.gen_uuid_v4();
        let v3_dir = rng.gen_uuid_v4();

        // Skewed clock: committed V2 has timestamp 10 > V3 timestamp 3.
        let v1 = OverwriteXlMeta::new_null(bucket, key, 1, v1_dir, &v1_body);
        let v2 = OverwriteXlMeta::new_null(bucket, key, 10, v2_dir, &v2_body);
        let v3 = OverwriteXlMeta::new_null(bucket, key, 3, v3_dir, &v3_body);

        let v1_bytes = v1.to_bytes();
        let v2_bytes = v2.to_bytes();
        let v3_bytes = v3.to_bytes();
        let layout = [
            &v2_bytes, &v2_bytes, &v3_bytes, &v3_bytes, &v1_bytes, &v1_bytes,
        ];

        for (slot, disk) in disks.iter().enumerate() {
            write_durable_bytes(disk, &live_meta_path(bucket, key), layout[slot])
                .await
                .expect("install skew live");
            if slot < 2 {
                // Old unwitnessed V1 backup (NO `xl.meta.overwrite-aborted` receipt!).
                write_durable_bytes(disk, &backup_meta_path(bucket, key, v1_dir), &v1_bytes)
                    .await
                    .expect("install unwitnessed V1 backup");
            }
        }

        let read_res = quorum_read_with_overwrite_discovery(&disks, bucket, key, 3, 4).await;
        let cache = Arc::new(Mutex::new(NodeMetadataCache::default()));
        let heal_res = heal_incomplete_overwrite_set(
            &disks,
            &net,
            "unused",
            &cache,
            bucket,
            key,
            4,
            OverwriteHealConfig {
                has_write_lock: true,
                has_namespace_owner: true,
                commit_fence: None,
                remote_slot: None,
                bucket_incarnation_id: None,
            },
            |_| async {},
        )
        .await;

        let mut all_live_intact = true;
        for (slot, disk) in disks.iter().enumerate() {
            if disk
                .read_file(&live_meta_path(bucket, key))
                .await
                .as_deref()
                .ok()
                != Some(layout[slot].as_slice())
            {
                all_live_intact = false;
            }
        }
        let ok = read_res.is_err() && heal_res.is_err() && all_live_intact;
        probes.always(
            "overwrite.unwitnessed_clock_skew_never_destroys_v2",
            ok,
            json!({
                "read_failed_closed": read_res.is_err(),
                "heal_failed_closed": heal_res.is_err(),
                "all_live_intact": all_live_intact,
            }),
        );
        if !ok {
            oracle.record_violation(
                "overwrite_clock_skew",
                format!("{bucket}/{key}"),
                "unwitnessed backup under clock skew rolled back V2 or served V1",
            );
        }
        trace.push(format!("p2:ok={ok}"));
        ops += 4;
    }

    // =========================================================================
    // Phase 3: Consecutive failures [V4, V4, V2, V2, V3, V1] with valid V4->V3
    //          receipts -> reconstructed V3 reaches only R=3 < W=4 -> fails
    //          closed, never resurrects or serves sub-WQ V3.
    // =========================================================================
    {
        let rng = root_rng.fork("phase3-consecutive-failures");
        let bucket = "overwrite-consecutive";
        let key = "consec-obj";
        let disks: Vec<SimDiskIo> = (0..6)
            .map(|i| SimDiskIo::new(format!("p3-d{i}"), rng.fork(&format!("disk-{i}"))))
            .collect();

        let v1 = OverwriteXlMeta::new_null(
            bucket,
            key,
            1,
            rng.gen_uuid_v4(),
            &deterministic_body(&rng, 0x10, 138),
        );
        let v2 = OverwriteXlMeta::new_null(
            bucket,
            key,
            2,
            rng.gen_uuid_v4(),
            &deterministic_body(&rng, 0x20, 138),
        );
        let v3_dir = rng.gen_uuid_v4();
        let v3 =
            OverwriteXlMeta::new_null(bucket, key, 3, v3_dir, &deterministic_body(&rng, 0x30, 138));
        let v4 = OverwriteXlMeta::new_null(
            bucket,
            key,
            4,
            rng.gen_uuid_v4(),
            &deterministic_body(&rng, 0x40, 138),
        );

        let v1_bytes = v1.to_bytes();
        let v2_bytes = v2.to_bytes();
        let v3_bytes = v3.to_bytes();
        let v4_bytes = v4.to_bytes();
        // V2 committed on 0..4; V3 failed reaching 0, 1, 4 (3 < W=4); V4 failed reaching 0, 1.
        let layout = [
            &v4_bytes, &v4_bytes, &v2_bytes, &v2_bytes, &v3_bytes, &v1_bytes,
        ];

        for (slot, disk) in disks.iter().enumerate() {
            write_durable_bytes(disk, &live_meta_path(bucket, key), layout[slot])
                .await
                .expect("install consecutive live");
            if slot < 2 {
                write_durable_bytes(disk, &backup_meta_path(bucket, key, v3_dir), &v3_bytes)
                    .await
                    .expect("install V3 backup");
                let proof = OverwriteRollbackProof::from_metadata(&v4_bytes, &v3_bytes);
                write_durable_bytes(
                    disk,
                    &abort_receipt_path(bucket, key, v3_dir),
                    &proof.receipt(),
                )
                .await
                .expect("install V4->V3 receipt");
            }
        }

        let read_res = quorum_read_with_overwrite_discovery(&disks, bucket, key, 3, 4).await;
        let cache = Arc::new(Mutex::new(NodeMetadataCache::default()));
        let heal_res = heal_incomplete_overwrite_set(
            &disks,
            &net,
            "unused",
            &cache,
            bucket,
            key,
            4,
            OverwriteHealConfig {
                has_write_lock: true,
                has_namespace_owner: true,
                commit_fence: None,
                remote_slot: None,
                bucket_incarnation_id: None,
            },
            |_| async {},
        )
        .await;

        let mut all_live_intact = true;
        for (slot, disk) in disks.iter().enumerate() {
            if disk
                .read_file(&live_meta_path(bucket, key))
                .await
                .as_deref()
                .ok()
                != Some(layout[slot].as_slice())
            {
                all_live_intact = false;
            }
        }
        let ok = read_res.is_err() && heal_res.is_err() && all_live_intact;
        probes.always(
            "overwrite.consecutive_failures_never_resurrect_sub_wq_v3",
            ok,
            json!({
                "read_failed_closed": read_res.is_err(),
                "heal_failed_closed": heal_res.is_err(),
                "all_live_intact": all_live_intact,
            }),
        );
        if !ok {
            oracle.record_violation(
                "overwrite_consecutive_failures",
                format!("{bucket}/{key}"),
                "consecutive failed overwrites resurrected uncommitted sub-WQ V3",
            );
        }
        trace.push(format!("p3:ok={ok}"));
        ops += 4;
    }

    // =========================================================================
    // Phase 4: Delayed `CheckGeneration` undo rejected after newer PUT or
    //          tag/metadata-only mutation; valid matching slot succeeds WITHOUT
    //          emitting any abort receipt.
    // =========================================================================
    {
        let rng = root_rng.fork("phase4-delayed-undo");
        let bucket = "overwrite-delayed-undo";
        let key = "obj";
        let disk = SimDiskIo::new("p4-d0", rng.fork("disk-0"));

        let prev_dir = rng.gen_uuid_v4();
        let failed_dir = rng.gen_uuid_v4();
        let newer_dir = rng.gen_uuid_v4();

        let prev = OverwriteXlMeta::new_null(
            bucket,
            key,
            10,
            prev_dir,
            &deterministic_body(&rng, 0xA1, 128),
        );
        let failed = OverwriteXlMeta::new_null(
            bucket,
            key,
            20,
            failed_dir,
            &deterministic_body(&rng, 0xA2, 128),
        );
        let mut retagged = failed.clone();
        retagged
            .tags
            .insert("retention-audit".to_string(), "retagged".to_string());
        let mut meta_mutated = failed.clone();
        meta_mutated.metadata.insert(
            "x-amz-meta-scope".to_string(),
            "changed-since-rename".to_string(),
        );
        let newer_put = OverwriteXlMeta::new_null(
            bucket,
            key,
            30,
            newer_dir,
            &deterministic_body(&rng, 0xA3, 128),
        );

        let check_opts = OverwriteDeleteOptions {
            undo_write: true,
            old_data_dir: Some(prev_dir),
            original_overwrite: Some(OriginalOverwriteUndo::CheckGeneration),
            ..Default::default()
        };

        write_durable_bytes(
            &disk,
            &backup_meta_path(bucket, key, prev_dir),
            &prev.to_bytes(),
        )
        .await
        .expect("write backup");

        // 4a. Newer PUT supersedes failed generation -> rejected.
        write_durable_bytes(&disk, &live_meta_path(bucket, key), &newer_put.to_bytes())
            .await
            .expect("install newer put");
        let newer_rejected = local_undo_overwrite(&disk, bucket, key, &failed, &check_opts, None)
            .await
            == Err(OverwriteDiskError::DiskOngoingReq);
        let newer_preserved = disk
            .read_file(&live_meta_path(bucket, key))
            .await
            .as_deref()
            .ok()
            == Some(newer_put.to_bytes().as_slice());

        // 4b. Tag-only mutation keeping same payload, data_dir, and mod_time -> rejected.
        write_durable_bytes(&disk, &live_meta_path(bucket, key), &retagged.to_bytes())
            .await
            .expect("install retagged");
        let retag_rejected = local_undo_overwrite(&disk, bucket, key, &failed, &check_opts, None)
            .await
            == Err(OverwriteDiskError::DiskOngoingReq);
        let retag_preserved = disk
            .read_file(&live_meta_path(bucket, key))
            .await
            .as_deref()
            .ok()
            == Some(retagged.to_bytes().as_slice());

        // 4c. User-metadata-only mutation -> rejected.
        write_durable_bytes(
            &disk,
            &live_meta_path(bucket, key),
            &meta_mutated.to_bytes(),
        )
        .await
        .expect("install meta mutated");
        let meta_rejected = local_undo_overwrite(&disk, bucket, key, &failed, &check_opts, None)
            .await
            == Err(OverwriteDiskError::DiskOngoingReq);

        // 4d. Exact matching generation succeeds under CheckGeneration and emits NO receipt.
        write_durable_bytes(&disk, &live_meta_path(bucket, key), &failed.to_bytes())
            .await
            .expect("install exact failed");
        let interrupt_hook = Mutex::new(BTreeSet::from([format!("{bucket}/{key}")]));
        let exact_ok = local_undo_overwrite(
            &disk,
            bucket,
            key,
            &failed,
            &check_opts,
            Some(&interrupt_hook),
        )
        .await
        .is_ok();
        let hook_never_fired = interrupt_hook
            .lock()
            .expect("hook")
            .contains(&format!("{bucket}/{key}"));
        let restored_prev = disk
            .read_file(&live_meta_path(bucket, key))
            .await
            .as_deref()
            .ok()
            == Some(prev.to_bytes().as_slice());
        let no_receipt_emitted = disk
            .read_file(&abort_receipt_path(bucket, key, prev_dir))
            .await
            .is_err();

        let ok = newer_rejected
            && newer_preserved
            && retag_rejected
            && retag_preserved
            && meta_rejected
            && exact_ok
            && hook_never_fired
            && restored_prev
            && no_receipt_emitted;
        probes.always(
            "overwrite.delayed_undo_cannot_clobber_newer_put_or_tags",
            ok,
            json!({
                "newer_rejected": newer_rejected,
                "retag_rejected": retag_rejected,
                "meta_rejected": meta_rejected,
                "exact_ok": exact_ok,
                "no_receipt_emitted": no_receipt_emitted,
            }),
        );
        if !ok {
            oracle.record_violation(
                "overwrite_delayed_undo",
                format!("{bucket}/{key}"),
                "delayed CheckGeneration undo clobbered newer PUT/tags or emitted receipt",
            );
        }
        trace.push(format!("p4:ok={ok}"));
        ops += 6;
    }

    // =========================================================================
    // Phase 5: Mixed-version legacy peer non-fallback on UndoFailedOverwrite +
    //          recreated bucket incarnation rejects stale DeleteVersionAtIncarnation
    //          + both live/backup digests in OverwriteRollbackProof enforced.
    // =========================================================================
    {
        let rng = root_rng.fork("phase5-mixed-version-and-incarnation");
        let bucket = "overwrite-fenced-bucket";
        let key = "destination";
        let disk = SimDiskIo::new("p5-d0", rng.fork("disk-0"));
        let observed_legacy = Arc::new(Mutex::new(Vec::new()));
        net.register(
            "p5-legacy",
            Arc::new(LegacyOverwritePeer {
                observed_methods: Arc::clone(&observed_legacy),
            }),
        );

        let retired_incarnation = rng.gen_uuid_v4();
        let current_incarnation = rng.gen_uuid_v4();
        let incarnations = Arc::new(Mutex::new(BTreeMap::from([(
            bucket.to_string(),
            current_incarnation,
        )])));
        let method_counts = Arc::new(Mutex::new(BTreeMap::new()));
        net.register(
            "p5-modern",
            Arc::new(ModernOverwritePeer {
                disks: vec![disk.clone()],
                bucket_incarnations: Arc::clone(&incarnations),
                method_counts: Arc::clone(&method_counts),
                interrupt_after_receipt: Arc::new(Mutex::new(BTreeSet::new())),
            }),
        );

        // 5a. Legacy peer rejects both CheckGeneration and RecordAbort via
        //     UndoFailedOverwrite with ZERO fallback to DeleteVersion.
        let prev_dir = rng.gen_uuid_v4();
        let prev = OverwriteXlMeta::new_null(
            bucket,
            key,
            50,
            prev_dir,
            &deterministic_body(&rng, 0x51, 96),
        );
        let live = OverwriteXlMeta::new_null(
            bucket,
            key,
            60,
            rng.gen_uuid_v4(),
            &deterministic_body(&rng, 0x52, 96),
        );

        let mut legacy_non_fallback = true;
        for mode in [
            OriginalOverwriteUndo::CheckGeneration,
            OriginalOverwriteUndo::RecordAbort,
        ] {
            let res = dispatch_overwrite_undo_rpc(
                &net,
                "coordinator",
                "p5-legacy",
                DeleteVersionRpcRequest {
                    bucket_incarnation_id: None,
                    slot_index: 0,
                    bucket: bucket.to_string(),
                    key: key.to_string(),
                    file_info: live.clone(),
                    opts: OverwriteDeleteOptions {
                        undo_write: true,
                        old_data_dir: Some(prev_dir),
                        original_overwrite: Some(mode),
                        ..Default::default()
                    },
                    canonical_body_digest: None,
                },
            )
            .await;
            if res != Err(OverwriteDiskError::UnsupportedDisk) {
                legacy_non_fallback = false;
            }
        }
        let observed = observed_legacy.lock().expect("observed").clone();
        let only_undo_failed_overwrite = observed
            == vec![
                METHOD_UNDO_FAILED_OVERWRITE.to_string(),
                METHOD_UNDO_FAILED_OVERWRITE.to_string(),
            ];

        // 5b. Modern peer rejects mismatched method/option crossings.
        let legacy_boundary_rejects_original = {
            let req = DeleteVersionRpcRequest {
                bucket_incarnation_id: None,
                slot_index: 0,
                bucket: bucket.to_string(),
                key: key.to_string(),
                file_info: live.clone(),
                opts: OverwriteDeleteOptions {
                    undo_write: true,
                    old_data_dir: Some(prev_dir),
                    original_overwrite: Some(OriginalOverwriteUndo::RecordAbort),
                    ..Default::default()
                },
                canonical_body_digest: None,
            }
            .sign();
            let frame = net
                .call(
                    "coordinator",
                    "p5-modern",
                    RpcFrame::new(
                        METHOD_DELETE_VERSION,
                        serde_json::to_vec(&req).expect("req"),
                    ),
                )
                .await
                .expect("rpc");
            let resp: DeleteVersionRpcResponse =
                serde_json::from_slice(&frame.payload).expect("resp");
            !resp.success && resp.error == Some(OverwriteDiskError::InvalidArgument)
        };
        let undo_boundary_rejects_plain = {
            let req = DeleteVersionRpcRequest {
                bucket_incarnation_id: None,
                slot_index: 0,
                bucket: bucket.to_string(),
                key: key.to_string(),
                file_info: live.clone(),
                opts: OverwriteDeleteOptions {
                    undo_write: true,
                    old_data_dir: Some(prev_dir),
                    original_overwrite: None,
                    ..Default::default()
                },
                canonical_body_digest: None,
            }
            .sign();
            let frame = net
                .call(
                    "coordinator",
                    "p5-modern",
                    RpcFrame::new(
                        METHOD_UNDO_FAILED_OVERWRITE,
                        serde_json::to_vec(&req).expect("req"),
                    ),
                )
                .await
                .expect("rpc");
            let resp: DeleteVersionRpcResponse =
                serde_json::from_slice(&frame.payload).expect("resp");
            !resp.success && resp.error == Some(OverwriteDiskError::InvalidArgument)
        };

        // 5c. Bucket incarnation fence + dual-digest proof enforcement on DeleteVersionAtIncarnation.
        let prev_bytes = prev.to_bytes();
        let live_bytes = live.to_bytes();
        let proof = OverwriteRollbackProof::from_metadata(&live_bytes, &prev_bytes);
        write_durable_bytes(&disk, &live_meta_path(bucket, key), &live_bytes)
            .await
            .expect("live");
        write_durable_bytes(&disk, &backup_meta_path(bucket, key, prev_dir), &prev_bytes)
            .await
            .expect("backup");
        write_durable_bytes(
            &disk,
            &abort_receipt_path(bucket, key, prev_dir),
            &proof.receipt(),
        )
        .await
        .expect("receipt");

        let make_scoped_req = |incarnation: Option<Uuid>| DeleteVersionRpcRequest {
            bucket_incarnation_id: incarnation,
            slot_index: 0,
            bucket: bucket.to_string(),
            key: key.to_string(),
            file_info: live.clone(),
            opts: OverwriteDeleteOptions {
                undo_write: true,
                old_data_dir: Some(prev_dir),
                expected_overwrite: Some(proof.clone()),
                ..Default::default()
            },
            canonical_body_digest: None,
        };

        // Missing incarnation rejected client-side without falling back to legacy DeleteVersion.
        let missing_inc_rejected =
            dispatch_overwrite_undo_rpc(&net, "coordinator", "p5-modern", make_scoped_req(None))
                .await
                == Err(OverwriteDiskError::UnsupportedDisk);

        // Retired incarnation (bucket deleted & recreated) rejected; live & backup untouched.
        let mut stale_checks_ok = true;
        for (incarnation, on_disk_live, on_disk_bkp) in [
            (retired_incarnation, &live_bytes, &prev_bytes),
            (current_incarnation, &prev_bytes, &prev_bytes),
            (current_incarnation, &live_bytes, &live_bytes),
        ] {
            write_durable_bytes(&disk, &live_meta_path(bucket, key), on_disk_live)
                .await
                .expect("set live");
            write_durable_bytes(&disk, &backup_meta_path(bucket, key, prev_dir), on_disk_bkp)
                .await
                .expect("set bkp");
            let res = dispatch_overwrite_undo_rpc(
                &net,
                "coordinator",
                "p5-modern",
                make_scoped_req(Some(incarnation)),
            )
            .await;
            let live_still = disk
                .read_file(&live_meta_path(bucket, key))
                .await
                .as_deref()
                .ok()
                == Some(on_disk_live.as_slice());
            let bkp_still = disk
                .read_file(&backup_meta_path(bucket, key, prev_dir))
                .await
                .as_deref()
                .ok()
                == Some(on_disk_bkp.as_slice());
            if res.is_ok() || !live_still || !bkp_still {
                stale_checks_ok = false;
            }
        }

        // Restore valid matching live + backup and verify current incarnation succeeds.
        write_durable_bytes(&disk, &live_meta_path(bucket, key), &live_bytes)
            .await
            .expect("restore live");
        write_durable_bytes(&disk, &backup_meta_path(bucket, key, prev_dir), &prev_bytes)
            .await
            .expect("restore bkp");
        let valid_current_ok = dispatch_overwrite_undo_rpc(
            &net,
            "coordinator",
            "p5-modern",
            make_scoped_req(Some(current_incarnation)),
        )
        .await
        .is_ok();
        let restored_to_prev = disk
            .read_file(&live_meta_path(bucket, key))
            .await
            .as_deref()
            .ok()
            == Some(prev_bytes.as_slice());

        let ok = legacy_non_fallback
            && only_undo_failed_overwrite
            && legacy_boundary_rejects_original
            && undo_boundary_rejects_plain
            && missing_inc_rejected
            && stale_checks_ok
            && valid_current_ok
            && restored_to_prev;

        probes.always(
            "overwrite.mixed_version_and_incarnation_fenced",
            ok,
            json!({
                "only_undo_failed_overwrite": only_undo_failed_overwrite,
                "boundary_guarded": legacy_boundary_rejects_original && undo_boundary_rejects_plain,
                "stale_checks_ok": stale_checks_ok,
                "valid_current_ok": valid_current_ok,
            }),
        );
        if !ok {
            oracle.record_violation(
                "overwrite_mixed_version_and_incarnation",
                format!("{bucket}/{key}"),
                "mixed-version non-fallback or bucket incarnation fencing failed",
            );
        }
        trace.push(format!("p5:ok={ok}"));
        ops += 8;
    }

    // =========================================================================
    // Phase 6: Mid-rollback fence loss between rollback slots stops with
    //          DiskOngoingReq, preserves concurrent newer PUT, and invalidates
    //          per-node metadata cache both pre- and post-rollback.
    // =========================================================================
    {
        let rng = root_rng.fork("phase6-mid-rollback-fence-loss");
        let bucket = "overwrite-fence-loss";
        let key = "fence-obj";
        let disks: Vec<SimDiskIo> = (0..6)
            .map(|i| SimDiskIo::new(format!("p6-d{i}"), rng.fork(&format!("disk-{i}"))))
            .collect();

        let v1_body = deterministic_body(&rng, 0x61, 137);
        let v2_body = deterministic_body(&rng, 0x62, 137);
        let v3_body = deterministic_body(&rng, 0x63, 137);
        let v_new_body = deterministic_body(&rng, 0x74, 137);
        let v1_dir = rng.gen_uuid_v4();
        let v2_dir = rng.gen_uuid_v4();
        let v3_dir = rng.gen_uuid_v4();
        let v_new_dir = rng.gen_uuid_v4();

        let v1 = OverwriteXlMeta::new_null(bucket, key, 10, v1_dir, &v1_body);
        let v2 = OverwriteXlMeta::new_null(bucket, key, 20, v2_dir, &v2_body);
        let v3 = OverwriteXlMeta::new_null(bucket, key, 30, v3_dir, &v3_body);
        let v_new = OverwriteXlMeta::new_null(bucket, key, 40, v_new_dir, &v_new_body);

        let v1_bytes = v1.to_bytes();
        let v2_bytes = v2.to_bytes();
        let v3_bytes = v3.to_bytes();
        let v_new_bytes = v_new.to_bytes();

        for (slot, disk) in disks.iter().enumerate() {
            let live = match slot {
                0 | 1 => &v3_bytes,
                2 | 3 => &v2_bytes,
                _ => &v1_bytes,
            };
            write_durable_bytes(disk, &live_meta_path(bucket, key), live)
                .await
                .expect("install p6 slot");
            if slot < 2 {
                write_durable_bytes(disk, &backup_meta_path(bucket, key, v2_dir), &v2_bytes)
                    .await
                    .expect("write p6 backup");
                let proof = OverwriteRollbackProof::from_metadata(&v3_bytes, &v2_bytes);
                write_durable_bytes(
                    disk,
                    &abort_receipt_path(bucket, key, v2_dir),
                    &proof.receipt(),
                )
                .await
                .expect("write p6 receipt");
            }
        }

        let cache = Arc::new(Mutex::new(NodeMetadataCache::default()));
        // Also verify `no_lock` without explicit `(namespace_owner, commit_fence)` is rejected.
        let unowned_rejected = heal_incomplete_overwrite_set(
            &disks,
            &net,
            "unused",
            &cache,
            bucket,
            key,
            4,
            OverwriteHealConfig {
                has_write_lock: false,
                has_namespace_owner: false,
                commit_fence: None,
                remote_slot: None,
                bucket_incarnation_id: None,
            },
            |_| async {},
        )
        .await
            == Err(OverwriteDiskError::DiskOngoingReq);

        // Seed stale snapshot in per-node cache.
        cache.lock().expect("cache").insert(bucket, key, v3.clone());
        let fence = Arc::new(AtomicBool::new(true));
        let fence_check = Arc::clone(&fence);
        let can_commit = move || fence_check.load(Ordering::Acquire);
        let pre_inv_seen = Arc::new(AtomicBool::new(false));
        let pre_inv_flag = Arc::clone(&pre_inv_seen);
        let cache_ref = Arc::clone(&cache);
        let disks_for_writer = disks.clone();
        let fence_dropper = Arc::clone(&fence);

        let heal_res = heal_incomplete_overwrite_set(
            &disks,
            &net,
            "unused",
            &cache,
            bucket,
            key,
            4,
            OverwriteHealConfig {
                has_write_lock: true,
                has_namespace_owner: true,
                commit_fence: Some(&can_commit),
                remote_slot: None,
                bucket_incarnation_id: None,
            },
            |slot_restored| {
                let pre_inv_flag = Arc::clone(&pre_inv_flag);
                let cache_ref = Arc::clone(&cache_ref);
                let disks_for_writer = disks_for_writer.clone();
                let fence_dropper = Arc::clone(&fence_dropper);
                let v_new_bytes = v_new_bytes.clone();
                let v2_stale = v2.clone();
                async move {
                    if slot_restored == 0 {
                        // Confirm pre-rollback invalidation already happened before slot 0 completed.
                        let pre_ok = {
                            let c = cache_ref.lock().expect("cache");
                            c.invalidation_count == 1 && c.get(bucket, key).is_none()
                        };
                        if pre_ok {
                            pre_inv_flag.store(true, Ordering::Release);
                        }
                        // Lose the fence and commit a brand-new PUT across all drives.
                        fence_dropper.store(false, Ordering::Release);
                        for d in &disks_for_writer {
                            write_durable_bytes(d, &live_meta_path(bucket, key), &v_new_bytes)
                                .await
                                .expect("concurrent writer commit");
                        }
                        // Re-populate a stale cache entry to prove post-rollback invalidation purges it too.
                        cache_ref
                            .lock()
                            .expect("cache")
                            .insert(bucket, key, v2_stale);
                    }
                }
            },
        )
        .await;

        let aborted_with_ongoing = heal_res == Err(OverwriteDiskError::DiskOngoingReq);
        let (inv_count, cache_empty, phases) = {
            let c = cache.lock().expect("cache");
            (
                c.invalidation_count,
                c.get(bucket, key).is_none(),
                c.invalidation_phases.clone(),
            )
        };
        let cache_invalidated_pre_and_post =
            pre_inv_seen.load(Ordering::Acquire) && inv_count == 2 && cache_empty;
        let read_after = quorum_read_with_overwrite_discovery(&disks, bucket, key, 3, 4).await;
        let new_put_intact = read_after
            .as_ref()
            .is_ok_and(|m| m.inline_data == v_new_body && m.etag == v_new.etag);

        let ok = unowned_rejected
            && aborted_with_ongoing
            && cache_invalidated_pre_and_post
            && new_put_intact;
        probes.always(
            "overwrite.mid_rollback_fence_loss_stops_and_invalidates_cache",
            ok,
            json!({
                "unowned_rejected": unowned_rejected,
                "aborted_with_ongoing": aborted_with_ongoing,
                "invalidation_count": inv_count,
                "phases": phases,
                "new_put_intact": new_put_intact,
            }),
        );
        if ok {
            probes.reachable(
                "overwrite.mid_rollback_fence_loss_aborted",
                json!({"invalidation_count": inv_count}),
            );
        } else {
            oracle.record_violation(
                "overwrite_mid_rollback_fence_loss",
                format!("{bucket}/{key}"),
                "mid-rollback fence loss failed to stop cleanly or missed pre/post cache invalidation",
            );
        }
        trace.push(format!("p6:ok={ok}:inv={inv_count}"));
        ops += 6;
    }

    // =========================================================================
    // Phase 7: 1x4 EC:2 `2+2` split slowtail waits for 4th drive reply (plus
    //          EC:0 control and healthy EC:2 early-stop contrast).
    // =========================================================================
    {
        let delay_ms = 150 + (seed % 5) * 10;
        let split_ec2 = run_slowtail_metadata_fanout(&clock, [1, 1, 2, 2], 2, delay_ms).await;
        let ec0_ctrl = run_slowtail_metadata_fanout(&clock, [1, 1, 1, 1], 0, delay_ms).await;
        let healthy_ec2 = run_slowtail_metadata_fanout(&clock, [1, 1, 1, 1], 2, delay_ms).await;

        let split_waited = split_ec2.waited_while_paused
            && split_ec2.total_responses == 4
            && split_ec2.elapsed_ms >= delay_ms
            && split_ec2.running_after_complete == 0
            && split_ec2.errors == 0;
        let ec0_waited = ec0_ctrl.waited_while_paused
            && ec0_ctrl.total_responses == 4
            && ec0_ctrl.elapsed_ms >= delay_ms
            && ec0_ctrl.running_after_complete == 0;
        let healthy_stopped_early = !healthy_ec2.waited_while_paused
            && healthy_ec2.total_responses == 3
            && healthy_ec2.running_after_complete == 0;

        let ok = split_waited && ec0_waited && healthy_stopped_early;
        probes.always(
            "ec2.split_2_2_slowtail_waits_for_fourth_reply",
            ok,
            json!({
                "delay_ms": delay_ms,
                "split_responses": split_ec2.total_responses,
                "split_elapsed_ms": split_ec2.elapsed_ms,
                "ec0_responses": ec0_ctrl.total_responses,
                "healthy_early_responses": healthy_ec2.total_responses,
            }),
        );
        probes.sometimes(
            "ec2.split_2_2_slowtail_waited_reached",
            split_waited,
            json!({"elapsed_ms": split_ec2.elapsed_ms}),
        );
        if !ok {
            oracle.record_violation(
                "ec2_split_2_2_slowtail",
                "1x4-ec2",
                "EC:2 2+2 split stopped early before receiving the fourth drive reply",
            );
        }
        trace.push(format!(
            "p7:ok={ok}:split_ms={}:early={}",
            split_ec2.elapsed_ms, healthy_ec2.total_responses
        ));
        ops += 3;
    }

    // =========================================================================
    // Phase 8: Versioned PUT tags & `x-amz-tagging-count` survive full cluster
    //          crash + reboot on the active campaign topology.
    // =========================================================================
    {
        let rng = root_rng.fork("phase8-versioned-tags-restart");
        let bucket = "versioned-tags-bucket";
        let key = "report";
        let disks: Vec<SimDiskIo> = (0..topology.total_drives)
            .map(|i| {
                SimDiskIo::new(
                    format!("{}-tag-d{i}", topology.name),
                    rng.fork(&format!("tag-disk-{i}")),
                )
            })
            .collect();

        let v1_id = rng.gen_uuid_v4();
        let v2_id = rng.gen_uuid_v4();
        let v1_body = deterministic_body(&rng, 0x81, 96);
        let v2_body = deterministic_body(&rng, 0x82, 112);

        let v1_tags = BTreeMap::from([
            ("env".to_string(), "finance".to_string()),
            ("tier".to_string(), "gold".to_string()),
            ("seed".to_string(), format!("s{seed}")),
        ]);
        let v2_tags = BTreeMap::from([
            ("env".to_string(), "finance".to_string()),
            ("classification".to_string(), "restricted".to_string()),
        ]);

        let v1_meta = OverwriteXlMeta::new_versioned(
            bucket,
            key,
            v1_id,
            1,
            1_000,
            rng.gen_uuid_v4(),
            &v1_body,
            v1_tags.clone(),
        );
        let v2_meta = OverwriteXlMeta::new_versioned(
            bucket,
            key,
            v2_id,
            2,
            2_000,
            rng.gen_uuid_v4(),
            &v2_body,
            v2_tags.clone(),
        );

        let mut cache = NodeMetadataCache::default();
        let v1_path = format!("{bucket}/{key}/versions/{v1_id}/{STORAGE_FORMAT_FILE}");
        let v2_path = format!("{bucket}/{key}/versions/{v2_id}/{STORAGE_FORMAT_FILE}");
        for disk in &disks {
            write_durable_bytes(disk, &v1_path, &v1_meta.to_bytes())
                .await
                .expect("persist v1 tagged meta");
            write_durable_bytes(disk, &v2_path, &v2_meta.to_bytes())
                .await
                .expect("persist v2 tagged meta");
        }
        cache.insert(bucket, &format!("{key}@{v1_id}"), v1_meta.clone());
        cache.insert(bucket, &format!("{key}@{v2_id}"), v2_meta.clone());

        // Crash & reboot all drives and clear volatile metadata cache.
        for disk in &disks {
            disk.crash_and_reboot();
        }
        cache.clear_all();

        let mut v1_ok_drives = 0usize;
        let mut v2_ok_drives = 0usize;
        for disk in &disks {
            if let Ok(raw) = disk.read_file(&v1_path).await
                && let Some(m) = OverwriteXlMeta::from_bytes(&raw)
                && m.version_id == Some(v1_id)
                && m.inline_data == v1_body
                && m.tags == v1_tags
                && m.tagging_count() == 3
            {
                v1_ok_drives += 1;
            }
            if let Ok(raw) = disk.read_file(&v2_path).await
                && let Some(m) = OverwriteXlMeta::from_bytes(&raw)
                && m.version_id == Some(v2_id)
                && m.inline_data == v2_body
                && m.tags == v2_tags
                && m.tagging_count() == 2
            {
                v2_ok_drives += 1;
            }
        }

        let ok = v1_ok_drives == topology.total_drives
            && v2_ok_drives == topology.total_drives
            && v1_ok_drives >= topology.read_quorum
            && v2_ok_drives >= topology.read_quorum;

        probes.always(
            "tagging.versioned_get_preserves_tag_count_after_restart",
            ok,
            json!({
                "topology": topology.name,
                "v1_ok_drives": v1_ok_drives,
                "v2_ok_drives": v2_ok_drives,
                "v1_tag_count": v1_tags.len(),
                "v2_tag_count": v2_tags.len(),
            }),
        );
        if ok {
            probes.reachable(
                "tagging.versioned_restart_verified",
                json!({"topology": topology.name, "drives": topology.total_drives}),
            );
        } else {
            oracle.record_violation(
                "versioned_tagging_restart",
                format!("{bucket}/{key}"),
                "versioned object tags or x-amz-tagging-count did not survive reboot",
            );
        }
        trace.push(format!(
            "p8:ok={ok}:drives={}:fp={}",
            topology.total_drives,
            sha256_hex(&disks[0].durable_state_hash())
        ));
        ops += 4;
    }

    // Include deterministic network trace count in trace digest.
    let net_events = net.trace_snapshot().len();
    trace.push(format!("overwrite_recovery:net_events={net_events}"));
    // Keep TopologyKind import used cleanly in tests & scenario metadata.
    let _ = TopologyKind::ThreeByTwo;
    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollback_proof_binds_both_live_and_backup_metadata_digests() {
        let proof = OverwriteRollbackProof::from_metadata(b"live-v3", b"backup-v2");
        assert_eq!(proof.receipt().len(), 64);
        assert_eq!(&proof.receipt()[..32], &proof.live);
        assert_eq!(&proof.receipt()[32..], &proof.backup);
        assert_ne!(
            proof,
            OverwriteRollbackProof::from_metadata(b"live-v4", b"backup-v2")
        );
        assert_ne!(
            proof,
            OverwriteRollbackProof::from_metadata(b"live-v3", b"backup-v1")
        );
    }

    #[test]
    fn rename_provably_below_quorum_excludes_indeterminate_and_incomplete_inventory() {
        let errs = [
            None,
            None,
            Some(OverwriteDiskError::Timeout),
            Some(OverwriteDiskError::Timeout),
            Some(OverwriteDiskError::DiskNotFound),
            Some(OverwriteDiskError::DiskNotFound),
        ];
        let mut dispatch = [
            RenameDispatchState::MayHavePublished,
            RenameDispatchState::MayHavePublished,
            RenameDispatchState::MayHavePublished,
            RenameDispatchState::MayHavePublished,
            RenameDispatchState::NotDispatched,
            RenameDispatchState::RejectedBeforePublication,
        ];
        assert!(!rename_provably_below_quorum(6, &errs, &dispatch, 4));
        dispatch[3] = RenameDispatchState::RejectedBeforePublication;
        assert!(rename_provably_below_quorum(6, &errs, &dispatch, 4));
        assert!(!rename_provably_below_quorum(6, &errs[..5], &dispatch, 4));
        assert!(!rename_provably_below_quorum(6, &errs, &dispatch[..5], 4));
    }
}
