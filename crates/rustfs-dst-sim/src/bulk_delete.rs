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

//! Deterministic simulation scenario covering windowed bulk-delete lock
//! ownership, platform path independence & `__XLDIR__` encoding, hot-key and
//! alias marker coalescing with deduplicated per-spelling cache invalidation,
//! per-row preconditions and degraded WORM `AccessDenied` preservation, shared
//! per-set bulk-delete I/O budgets (`16` source reads / `32` journal
//! publications), S3C-1307 deadline + Suspended older-null replacement +
//! post-restart inventory reconciliation (`rustfs/rustfs#9707`, `#9893`, `#9892`),
//! and Round-4 healthy multi-pool marker windowing, proportional distributed
//! window sizing (`32`..`96` keys), parallel suspended-bucket null-version lock
//! checks, and bounded-budget batched prepared-delete RPCs with legacy fallback
//! (`rustfs/rustfs#9991`).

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
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, Semaphore};
use uuid::Uuid;

/// Minimum physical keys per local bulk-delete lock window (`#9707`).
pub const BULK_DELETE_MIN_WINDOW_KEYS: usize = 8;
/// Minimum physical keys per distributed bulk-delete lock window on a single pool (`#9991`).
pub const BULK_DELETE_DISTRIBUTED_SINGLE_POOL_WINDOW_KEYS: usize = 32;
/// Maximum proportional distributed window floor across 3+ pools (`#9991`).
pub const BULK_DELETE_DISTRIBUTED_MAX_WINDOW_KEYS: usize = 96;
/// Maximum concurrent lock windows dispatched for a single bulk-delete request (`#9707`).
pub const BULK_DELETE_MAX_WINDOWS: usize = 4;
/// Per-(pool, set) source metadata read concurrency limit shared across windows (`#9893`).
pub const BULK_DELETE_SOURCE_READS: usize = 16;
/// Per-(pool, set) journal publication concurrency limit shared across windows (`#9893`).
pub const BULK_DELETE_JOURNAL_PUBLICATIONS: usize = 32;
/// Bounded entry count per batched prepared-delete RPC frame (`#9991`).
pub const BULK_DELETE_PREPARED_BATCH_CHUNK: usize = 16;
/// Directory-object on-disk encoding suffix (`rustfs_utils::path::GLOBAL_DIR_SUFFIX`).
pub const GLOBAL_DIR_SUFFIX: &str = "__XLDIR__";

pub const METHOD_TRY_PUBLISH_PREPARED_BATCH: &str = "rustfs.node.TryPublishPreparedBatch";
pub const METHOD_TRY_FINISH_AND_FINALIZE_PREPARED_BATCH: &str =
    "rustfs.node.TryFinishAndFinalizePreparedBatch";
pub const METHOD_TRY_PUBLISH_PREPARED_LEGACY: &str = "rustfs.node.TryPublishPrepared";
pub const METHOD_TRY_FINISH_AND_FINALIZE_PREPARED_LEGACY: &str =
    "rustfs.node.TryFinishAndFinalizePrepared";

/// Compute proportional distributed lock-window floor: `32` keys on 1 pool,
/// scaling linearly by pool count (`64` on 2 pools, capped at `96` on 3+ pools).
pub fn distributed_min_window_keys(pool_count: usize) -> usize {
    pool_count
        .clamp(1, 3)
        .saturating_mul(BULK_DELETE_DISTRIBUTED_SINGLE_POOL_WINDOW_KEYS)
        .min(BULK_DELETE_DISTRIBUTED_MAX_WINDOW_KEYS)
}

/// Encode a trailing-slash directory object (`dir/`) to `dir__XLDIR__`.
pub fn encode_dir_object(object: &str) -> String {
    if let Some(trimmed) = object.strip_suffix('/') {
        let trimmed = trimmed.trim_end_matches('/');
        format!("{trimmed}{GLOBAL_DIR_SUFFIX}")
    } else {
        object.to_string()
    }
}

/// Decode `dir__XLDIR__` back to `dir/`.
pub fn decode_dir_object(object: &str) -> String {
    if let Some(trimmed) = object.strip_suffix(GLOBAL_DIR_SUFFIX) {
        format!("{trimmed}/")
    } else {
        object.to_string()
    }
}

/// Canonical physical disk identity for an object name (`fold_object_name_path_separators`).
///
/// On Windows (`backslash_is_separator == true`), `\` is treated as a path
/// separator and empty segments are dropped so `a\b`, `a\\b`, and `a/b` map to
/// the same `xl.meta` identity. Elsewhere `\` is a literal key byte.
pub fn object_name_disk_identity(object: &str, backslash_is_separator: bool) -> Cow<'_, str> {
    if !backslash_is_separator || !object.contains('\\') {
        return Cow::Borrowed(object);
    }
    let segments: Vec<&str> = object
        .split(['/', '\\'])
        .filter(|segment| !segment.is_empty())
        .collect();
    Cow::Owned(segments.join("/"))
}

fn is_windows_reserved_device_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let stem = match name.find('.') {
        Some(idx) => &name[..idx],
        None => name,
    }
    .trim_end();

    if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
        .iter()
        .any(|reserved| stem.eq_ignore_ascii_case(reserved))
    {
        return true;
    }
    let (Some(base), Some(suffix)) = (stem.get(..3), stem.get(3..)) else {
        return false;
    };
    if !base.eq_ignore_ascii_case("COM") && !base.eq_ignore_ascii_case("LPT") {
        return false;
    }
    let mut chars = suffix.chars();
    matches!(
        (chars.next(), chars.next()),
        (Some('1'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'), None)
    )
}

/// Validate a single path segment against Windows filename rules (`check_windows_file_name`).
pub fn check_windows_file_name(segment: &str) -> bool {
    if segment.is_empty() {
        return false;
    }
    if segment.len() > 255 && segment.encode_utf16().count() > 255 {
        return false;
    }
    let bytes = segment.as_bytes();
    if bytes.iter().any(|&b| {
        b <= 31
            || matches!(
                b,
                b'<' | b'>' | b':' | b'"' | b'/' | b'\\' | b'|' | b'?' | b'*'
            )
    }) {
        return false;
    }
    if matches!(bytes.last(), Some(b' ' | b'.')) {
        return false;
    }
    !is_windows_reserved_device_name(segment)
}

/// Verify whether a set of disk-identity object names is path-independent
/// enough to split across multiple bulk-delete lock windows (`#9707`).
pub fn delete_paths_are_independent<'a>(
    names: impl Iterator<Item = &'a str>,
    fold_case: bool,
) -> bool {
    let mut paths: BTreeSet<Cow<'a, str>> = BTreeSet::new();
    for name in names {
        if name.split('/').any(|segment| {
            matches!(segment, "" | "." | "..")
                || (fold_case
                    && (!segment.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
                    }) || !check_windows_file_name(segment)))
        }) {
            return false;
        }
        let path = if fold_case {
            Cow::Owned(name.to_ascii_lowercase())
        } else {
            Cow::Borrowed(name)
        };
        if !paths.insert(path) {
            return false;
        }
    }
    paths.iter().all(|path| {
        path.match_indices('/')
            .all(|(end, _)| !paths.contains(&path[..end]))
    })
}

/// Expected generation identity attached to an individual bulk-delete row (`#9892`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedDeleteIdentity {
    pub data_dir: Option<Uuid>,
    pub mod_time_secs: i64,
    pub is_delete_marker: bool,
}

/// Preflight conditional generation snapshot (`#9707`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CurrentDeleteGeneration {
    Absent,
    Present {
        version_id: Option<Uuid>,
        data_dir: Option<Uuid>,
        mod_time_secs: i64,
        delete_marker: bool,
        etag: String,
    },
}

/// One requested entry inside a `DeleteObjects` batch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SimObjectToDelete {
    pub object_name: String,
    pub version_id: Option<Uuid>,
    pub synthetic_version_id: bool,
    pub expected_identity: Option<ExpectedDeleteIdentity>,
    pub delete_condition: Option<String>,
    pub has_replication_fields: bool,
}

/// Storage error classes surfaced per row in bulk delete.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BulkDeleteError {
    AccessDenied,
    PreconditionFailed,
    ErasureWriteQuorum,
    ReadQuorumNotMet,
    LockUnavailable,
    BucketIncarnationMismatch,
    UnsupportedBatchRpc,
}

/// Per-row response returned by `DeleteObjects`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SimDeletedObject {
    pub object_name: String,
    pub version_id: Option<Uuid>,
    pub delete_marker: bool,
    pub delete_marker_version_id: Option<Uuid>,
    pub delete_marker_mtime_secs: Option<i64>,
    pub coalesced_delete_marker_key: Option<String>,
    pub found: bool,
}

/// Per-row accounting receipt emitted only once per committed physical mutation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SimDeleteAccounting {
    pub version_id: Option<Uuid>,
    pub removed_current_object: bool,
}

/// Request options controlling bulk-delete windowing, I/O budgets, and fencing.
#[derive(Clone, Default)]
pub struct BulkDeleteOptions {
    pub no_lock: bool,
    pub single_pool: bool,
    pub pool_count: usize,
    pub has_active_decommission_or_rebalance: bool,
    pub distributed: bool,
    pub fold_case: bool,
    pub backslash_is_separator: bool,
    pub replication_request: bool,
    pub data_movement: bool,
    pub has_http_preconditions: bool,
    pub expected_bucket_incarnation_id: Option<Uuid>,
    pub current_generations: Option<BTreeMap<String, CurrentDeleteGeneration>>,
    pub bulk_delete_io_budget: Option<Arc<BulkDeleteIoBudget>>,
    pub pool_index: usize,
    pub set_index: usize,
}

impl BulkDeleteOptions {
    pub fn effective_pool_count(&self) -> usize {
        self.pool_count.max(1)
    }
}

/// Plan lock windows for a `DeleteObjects` batch with proportional distributed
/// sizing across `pool_count` pools (`#9707`, `#9991`).
pub fn delete_lock_windows_for_pools(
    objects: Vec<SimObjectToDelete>,
    distributed: bool,
    pool_count: usize,
    fold_case: bool,
    backslash_is_separator: bool,
) -> Vec<Vec<(usize, SimObjectToDelete)>> {
    let mut identities: BTreeMap<String, usize> = BTreeMap::new();
    let mut key_slots: Vec<usize> = Vec::new();
    let mut ordinals: Vec<usize> = Vec::with_capacity(objects.len());

    for object in &objects {
        let identity =
            object_name_disk_identity(&object.object_name, backslash_is_separator).into_owned();
        let ordinal = *identities.entry(identity).or_insert_with(|| {
            key_slots.push(0);
            key_slots.len() - 1
        });
        key_slots[ordinal] += 1;
        ordinals.push(ordinal);
    }

    if !delete_paths_are_independent(identities.keys().map(String::as_str), fold_case) {
        return vec![objects.into_iter().enumerate().collect()];
    }

    let min_window_keys = if distributed {
        distributed_min_window_keys(pool_count)
    } else {
        BULK_DELETE_MIN_WINDOW_KEYS
    };

    let key_count = key_slots.len();
    let repeated = key_slots.iter().filter(|&&slots| slots > 1).count();
    let mut assignments = Vec::with_capacity(key_count);

    if distributed && repeated > 0 && repeated < key_count {
        let repeated_lanes = (repeated * BULK_DELETE_MAX_WINDOWS)
            .div_ceil(key_count)
            .min(BULK_DELETE_MAX_WINDOWS - 1);
        let repeated_width = repeated.div_ceil(repeated_lanes);
        let repeated_windows = repeated.div_ceil(repeated_width);
        let single_width = (key_count - repeated)
            .div_ceil(BULK_DELETE_MAX_WINDOWS - repeated_windows)
            .max(min_window_keys);
        let (mut next_repeated, mut next_single) = (0usize, 0usize);
        for slots in key_slots {
            let window = if slots > 1 {
                let index = next_repeated / repeated_width;
                next_repeated += 1;
                index
            } else {
                let index = repeated_windows + next_single / single_width;
                next_single += 1;
                index
            };
            assignments.push(window);
        }
    } else {
        let width = if distributed {
            key_count
                .div_ceil(BULK_DELETE_MAX_WINDOWS)
                .max(min_window_keys)
        } else {
            BULK_DELETE_MIN_WINDOW_KEYS
        };
        assignments.extend((0..key_count).map(|i| i / width));
    }

    let window_count = assignments.iter().copied().max().map_or(0, |n| n + 1);
    let mut windows: Vec<Vec<(usize, SimObjectToDelete)>> =
        (0..window_count).map(|_| Vec::new()).collect();
    for (index, (object, ordinal)) in objects.into_iter().zip(ordinals).enumerate() {
        windows[assignments[ordinal]].push((index, object));
    }
    windows
}

/// Plan lock windows for a `DeleteObjects` batch (`#9707`, single-pool distributed default `32`).
pub fn delete_lock_windows(
    objects: Vec<SimObjectToDelete>,
    distributed: bool,
    fold_case: bool,
    backslash_is_separator: bool,
) -> Vec<Vec<(usize, SimObjectToDelete)>> {
    delete_lock_windows_for_pools(objects, distributed, 1, fold_case, backslash_is_separator)
}

/// Shared per-`(pool, set)` bulk-delete I/O permit table (`#9893`).
#[derive(Default)]
pub struct BulkDeleteIoBudget {
    sets: Mutex<BTreeMap<(usize, usize), Arc<BulkDeleteSetIo>>>,
}

impl BulkDeleteIoBudget {
    pub fn for_set(&self, pool: usize, set: usize) -> Arc<BulkDeleteSetIo> {
        Arc::clone(
            self.sets
                .lock()
                .expect("BulkDeleteIoBudget lock")
                .entry((pool, set))
                .or_default(),
        )
    }
}

/// Per-erasure-set concurrency semaphores and peak-occupancy telemetry (`#9893`).
pub struct BulkDeleteSetIo {
    pub source_reads: Semaphore,
    pub journal_publications: Semaphore,
    active_reads: AtomicUsize,
    peak_reads: AtomicUsize,
    total_reads: AtomicUsize,
    active_journals: AtomicUsize,
    peak_journals: AtomicUsize,
    total_journals: AtomicUsize,
}

impl Default for BulkDeleteSetIo {
    fn default() -> Self {
        Self {
            source_reads: Semaphore::new(BULK_DELETE_SOURCE_READS),
            journal_publications: Semaphore::new(BULK_DELETE_JOURNAL_PUBLICATIONS),
            active_reads: AtomicUsize::new(0),
            peak_reads: AtomicUsize::new(0),
            total_reads: AtomicUsize::new(0),
            active_journals: AtomicUsize::new(0),
            peak_journals: AtomicUsize::new(0),
            total_journals: AtomicUsize::new(0),
        }
    }
}

impl BulkDeleteSetIo {
    fn record_read_enter(&self) {
        self.total_reads.fetch_add(1, Ordering::Relaxed);
        let active = self.active_reads.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_reads.fetch_max(active, Ordering::SeqCst);
    }

    fn record_read_exit(&self) {
        self.active_reads.fetch_sub(1, Ordering::SeqCst);
    }

    fn record_journal_enter(&self) {
        self.total_journals.fetch_add(1, Ordering::Relaxed);
        let active = self.active_journals.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_journals.fetch_max(active, Ordering::SeqCst);
    }

    fn record_journal_exit(&self) {
        self.active_journals.fetch_sub(1, Ordering::SeqCst);
    }

    pub fn peak_reads(&self) -> usize {
        self.peak_reads.load(Ordering::SeqCst)
    }

    pub fn peak_journals(&self) -> usize {
        self.peak_journals.load(Ordering::SeqCst)
    }
}

/// Deduplication identity for replication, audit, and metrics side effects (`#9707`).
pub fn delete_objects_action_identity(
    deleted: &SimDeletedObject,
    requested_version_id: Option<Uuid>,
) -> (String, Option<Uuid>, bool) {
    let creates_delete_marker = deleted.delete_marker && requested_version_id.is_none();
    let (action_key, target_version) = if creates_delete_marker {
        (
            deleted
                .coalesced_delete_marker_key
                .as_ref()
                .unwrap_or(&deleted.object_name),
            deleted.delete_marker_version_id,
        )
    } else {
        (
            &deleted.object_name,
            deleted.version_id.or(requested_version_id),
        )
    };
    (
        action_key.clone(),
        target_version.filter(|version| !version.is_nil()),
        creates_delete_marker,
    )
}

fn project_coalesced_marker_results(
    deleted: &mut [SimDeletedObject],
    errors: &mut [Option<BulkDeleteError>],
    accounting: &mut [Option<SimDeleteAccounting>],
    coalesced_slots: &[(usize, usize)],
) {
    for &(slot, representative) in coalesced_slots {
        if errors[slot].is_some() {
            continue;
        }
        if let Some(error) = errors[representative] {
            errors[slot] = Some(error);
            continue;
        }
        let mut committed = deleted[representative].clone();
        if committed.coalesced_delete_marker_key.is_none() {
            committed.coalesced_delete_marker_key = Some(decode_dir_object(&committed.object_name));
        }
        committed.object_name = std::mem::take(&mut deleted[slot].object_name);
        deleted[slot] = committed;
        accounting[slot] = None;
    }
}

fn batch_delete_group_generation<'a>(
    group_indices: &[usize],
    objects: &[SimObjectToDelete],
    generations: &'a BTreeMap<String, CurrentDeleteGeneration>,
) -> Result<Option<&'a CurrentDeleteGeneration>, BulkDeleteError> {
    let mut observed = group_indices
        .iter()
        .filter_map(|&idx| generations.get(&objects[idx].object_name));
    let expected = observed.next();
    if let Some(expected) = expected
        && observed.any(|generation| generation != expected)
    {
        return Err(BulkDeleteError::PreconditionFailed);
    }
    Ok(expected)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum BucketVersioningMode {
    Unversioned,
    Enabled,
    Suspended,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct StoredVersion {
    /// `None` represents the `"null"` version ID (used in Unversioned or Suspended mode).
    version_id: Option<Uuid>,
    seq: u64,
    mod_time_secs: i64,
    data_dir: Option<Uuid>,
    is_delete_marker: bool,
    worm_locked: bool,
    etag: String,
    payload: Vec<u8>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct ObjectVersionHistory {
    logical_name: String,
    next_seq: u64,
    versions: Vec<StoredVersion>,
}

impl ObjectVersionHistory {
    fn latest(&self) -> Option<&StoredVersion> {
        self.versions.iter().max_by_key(|v| v.seq)
    }

    fn has_older_null_version(&self) -> bool {
        let Some(latest) = self.latest() else {
            return false;
        };
        self.versions
            .iter()
            .any(|v| v.version_id.is_none_or(|id| id.is_nil()) && v.seq <= latest.seq)
    }

    fn find_version(&self, version_id: Option<Uuid>) -> Option<&StoredVersion> {
        let want_null = version_id.is_none_or(|id| id.is_nil());
        self.versions.iter().find(|v| {
            if want_null {
                v.version_id.is_none_or(|id| id.is_nil())
            } else {
                v.version_id == version_id
            }
        })
    }
}

/// Deterministic slow-unlink pause hook for testing early window lock release.
struct SlowUnlinkHook {
    target_physical_key: String,
    entered: Arc<Notify>,
    release: Arc<Notify>,
    armed: Mutex<bool>,
}

/// Simulated distributed erasure store modeling PR `#9707`, `#9893`, `#9892-B4`, and `#9991`.
struct SimBulkDeleteStore {
    topology: TopologySpec,
    clock: SimClock,
    rng: SimRng,
    disks: Vec<SimDiskIo>,
    online_mask: Mutex<Vec<bool>>,
    bucket_versioning: Mutex<BTreeMap<String, BucketVersioningMode>>,
    bucket_incarnations: Mutex<BTreeMap<String, Uuid>>,
    /// Active physical key locks held per `(bucket, physical_identity)`.
    active_locks: Mutex<BTreeSet<(String, String)>>,
    peak_held_locks: AtomicUsize,
    /// Per-spelling metadata cache invalidation counts per `(bucket, wire_spelling)`.
    cache_invalidations: Mutex<BTreeMap<(String, String), usize>>,
    slow_unlink: Mutex<Option<Arc<SlowUnlinkHook>>>,
    /// Concurrency telemetry for parallel suspended-bucket null-version lock checks (`#9991`).
    active_null_lock_checks: AtomicUsize,
    peak_null_lock_checks: AtomicUsize,
    total_null_lock_checks: AtomicUsize,
    last_planned_window_count: AtomicUsize,
    /// Deterministic per-op virtual I/O latencies in milliseconds.
    read_latency_ms: u64,
    journal_latency_ms: u64,
}

async fn write_history_durable(
    disk: &SimDiskIo,
    bucket: &str,
    physical_key: &str,
    history: &ObjectVersionHistory,
) -> Result<(), DiskError> {
    let path = format!("{bucket}/{physical_key}/xl.meta");
    let parent = path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
    if !parent.is_empty() {
        disk.create_dir_all(parent).await?;
    }
    let tmp = format!("{path}.tmp");
    let bytes = serde_json::to_vec(history).expect("serialize ObjectVersionHistory");
    disk.write_file(&tmp, Bytes::from(bytes)).await?;
    disk.fsync_file(&tmp).await?;
    disk.rename(&tmp, &path).await?;
    disk.fsync_file(&path).await?;
    if !parent.is_empty() {
        fsync_dir_chain(disk, parent).await?;
    }
    Ok(())
}

async fn read_history_from_disk(
    disk: &SimDiskIo,
    bucket: &str,
    physical_key: &str,
) -> Option<ObjectVersionHistory> {
    let path = format!("{bucket}/{physical_key}/xl.meta");
    let bytes = disk.read_file(&path).await.ok()?;
    serde_json::from_slice(&bytes).ok()
}

impl SimBulkDeleteStore {
    fn new(
        topology: TopologySpec,
        clock: SimClock,
        rng: SimRng,
        read_latency_ms: u64,
        journal_latency_ms: u64,
    ) -> Arc<Self> {
        let disks: Vec<SimDiskIo> = (0..topology.total_drives)
            .map(|i| {
                SimDiskIo::new(
                    format!("bd-{}-d{i}", topology.name),
                    rng.fork(&format!("disk-{i}")),
                )
            })
            .collect();
        let online_mask = vec![true; topology.total_drives];
        Arc::new(Self {
            topology,
            clock,
            rng,
            disks,
            online_mask: Mutex::new(online_mask),
            bucket_versioning: Mutex::new(BTreeMap::new()),
            bucket_incarnations: Mutex::new(BTreeMap::new()),
            active_locks: Mutex::new(BTreeSet::new()),
            peak_held_locks: AtomicUsize::new(0),
            cache_invalidations: Mutex::new(BTreeMap::new()),
            slow_unlink: Mutex::new(None),
            active_null_lock_checks: AtomicUsize::new(0),
            peak_null_lock_checks: AtomicUsize::new(0),
            total_null_lock_checks: AtomicUsize::new(0),
            last_planned_window_count: AtomicUsize::new(0),
            read_latency_ms,
            journal_latency_ms,
        })
    }

    fn create_bucket(&self, bucket: &str, mode: BucketVersioningMode) -> Uuid {
        let incarnation = self.rng.gen_uuid_v4();
        self.bucket_versioning
            .lock()
            .expect("versioning")
            .insert(bucket.to_string(), mode);
        self.bucket_incarnations
            .lock()
            .expect("incarnations")
            .insert(bucket.to_string(), incarnation);
        incarnation
    }

    fn set_bucket_versioning(&self, bucket: &str, mode: BucketVersioningMode) {
        self.bucket_versioning
            .lock()
            .expect("versioning")
            .insert(bucket.to_string(), mode);
    }

    fn set_online_drive_count(&self, online: usize) {
        let mut mask = self.online_mask.lock().expect("online mask");
        for (idx, flag) in mask.iter_mut().enumerate() {
            *flag = idx < online;
        }
    }

    fn online_indices(&self) -> Vec<usize> {
        self.online_mask
            .lock()
            .expect("online mask")
            .iter()
            .enumerate()
            .filter_map(|(i, &up)| up.then_some(i))
            .collect()
    }

    fn try_acquire_lock(&self, bucket: &str, physical_key: &str) -> bool {
        let mut locks = self.active_locks.lock().expect("active locks");
        let acquired = locks.insert((bucket.to_string(), physical_key.to_string()));
        if acquired {
            self.peak_held_locks
                .fetch_max(locks.len(), Ordering::SeqCst);
        }
        acquired
    }

    fn release_locks(&self, bucket: &str, keys: &[String]) {
        let mut locks = self.active_locks.lock().expect("active locks");
        for k in keys {
            locks.remove(&(bucket.to_string(), k.clone()));
        }
    }

    fn is_locked(&self, bucket: &str, physical_key: &str) -> bool {
        self.active_locks
            .lock()
            .expect("active locks")
            .contains(&(bucket.to_string(), physical_key.to_string()))
    }

    fn invalidate_cache_spelling(&self, bucket: &str, wire_spelling: &str) {
        let mut inv = self
            .cache_invalidations
            .lock()
            .expect("cache invalidations");
        *inv.entry((bucket.to_string(), wire_spelling.to_string()))
            .or_insert(0) += 1;
    }

    fn cache_invalidation_count(&self, bucket: &str, wire_spelling: &str) -> usize {
        self.cache_invalidations
            .lock()
            .expect("cache invalidations")
            .get(&(bucket.to_string(), wire_spelling.to_string()))
            .copied()
            .unwrap_or(0)
    }

    fn reset_cache_invalidations(&self) {
        self.cache_invalidations
            .lock()
            .expect("cache invalidations")
            .clear();
    }

    fn record_null_lock_enter(&self) {
        self.total_null_lock_checks.fetch_add(1, Ordering::Relaxed);
        let active = self.active_null_lock_checks.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_null_lock_checks
            .fetch_max(active, Ordering::SeqCst);
    }

    fn record_null_lock_exit(&self) {
        self.active_null_lock_checks.fetch_sub(1, Ordering::SeqCst);
    }

    fn peak_null_lock_checks(&self) -> usize {
        self.peak_null_lock_checks.load(Ordering::SeqCst)
    }

    fn total_null_lock_checks(&self) -> usize {
        self.total_null_lock_checks.load(Ordering::SeqCst)
    }

    fn last_planned_window_count(&self) -> usize {
        self.last_planned_window_count.load(Ordering::SeqCst)
    }

    fn install_slow_unlink(&self, physical_key: &str) -> (Arc<Notify>, Arc<Notify>) {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        *self.slow_unlink.lock().expect("slow unlink") = Some(Arc::new(SlowUnlinkHook {
            target_physical_key: physical_key.to_string(),
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            armed: Mutex::new(true),
        }));
        (entered, release)
    }

    async fn read_quorum_history(
        &self,
        bucket: &str,
        physical_key: &str,
    ) -> Result<Option<ObjectVersionHistory>, BulkDeleteError> {
        let online = self.online_indices();
        if online.len() < self.topology.read_quorum {
            return Err(BulkDeleteError::ReadQuorumNotMet);
        }
        let mut best: Option<ObjectVersionHistory> = None;
        for idx in online {
            if let Some(hist) = read_history_from_disk(&self.disks[idx], bucket, physical_key).await
                && best.as_ref().is_none_or(|cur| hist.next_seq > cur.next_seq)
            {
                best = Some(hist);
            }
        }
        Ok(best)
    }

    async fn put_object(
        &self,
        bucket: &str,
        wire_key: &str,
        payload: &[u8],
        worm_locked: bool,
        backslash_is_separator: bool,
    ) -> Result<StoredVersion, BulkDeleteError> {
        let encoded = encode_dir_object(wire_key);
        let physical_key = object_name_disk_identity(&encoded, backslash_is_separator).into_owned();
        if !self.try_acquire_lock(bucket, &physical_key) {
            return Err(BulkDeleteError::LockUnavailable);
        }
        let result = self
            .put_object_locked(bucket, &physical_key, wire_key, payload, worm_locked)
            .await;
        self.release_locks(bucket, &[physical_key]);
        result
    }

    async fn put_object_locked(
        &self,
        bucket: &str,
        physical_key: &str,
        logical_name: &str,
        payload: &[u8],
        worm_locked: bool,
    ) -> Result<StoredVersion, BulkDeleteError> {
        let online = self.online_indices();
        if online.len() < self.topology.write_quorum {
            return Err(BulkDeleteError::ErasureWriteQuorum);
        }
        let mode = self
            .bucket_versioning
            .lock()
            .expect("versioning")
            .get(bucket)
            .copied()
            .unwrap_or(BucketVersioningMode::Unversioned);

        let mut history = self
            .read_quorum_history(bucket, physical_key)
            .await?
            .unwrap_or_else(|| ObjectVersionHistory {
                logical_name: logical_name.to_string(),
                next_seq: 0,
                versions: Vec::new(),
            });
        history.next_seq += 1;
        let seq = history.next_seq;
        let key_rng = self.rng.fork(&format!("put:{bucket}:{physical_key}:{seq}"));
        let version_id = match mode {
            BucketVersioningMode::Enabled => Some(key_rng.gen_uuid_v4()),
            BucketVersioningMode::Unversioned | BucketVersioningMode::Suspended => None,
        };
        let entry = StoredVersion {
            version_id,
            seq,
            mod_time_secs: self.clock.now_unix_ms() / 1_000 + seq as i64,
            data_dir: Some(key_rng.gen_uuid_v4()),
            is_delete_marker: false,
            worm_locked,
            etag: sha256_hex(payload),
            payload: payload.to_vec(),
        };

        match mode {
            BucketVersioningMode::Unversioned => {
                history.versions.clear();
                history.versions.push(entry.clone());
            }
            BucketVersioningMode::Suspended => {
                history
                    .versions
                    .retain(|v| !v.version_id.is_none_or(|id| id.is_nil()));
                history.versions.push(entry.clone());
            }
            BucketVersioningMode::Enabled => {
                history.versions.push(entry.clone());
            }
        }

        for idx in online {
            write_history_durable(&self.disks[idx], bucket, physical_key, &history)
                .await
                .map_err(|_| BulkDeleteError::ErasureWriteQuorum)?;
        }
        Ok(entry)
    }

    async fn list_all_versions_from_disk(
        &self,
        disk_index: usize,
        bucket: &str,
    ) -> BTreeMap<String, Vec<StoredVersion>> {
        let prefix = format!("{bucket}/");
        let files: Vec<String> = self.disks[disk_index]
            .all_files()
            .into_iter()
            .filter(|path| path.starts_with(&prefix))
            .collect();
        let mut out = BTreeMap::new();
        for file in files {
            if !file.ends_with("/xl.meta") {
                continue;
            }
            if let Ok(raw) = self.disks[disk_index].read_file(&file).await
                && let Ok(hist) = serde_json::from_slice::<ObjectVersionHistory>(&raw)
                && !hist.versions.is_empty()
            {
                out.insert(hist.logical_name, hist.versions);
            }
        }
        out
    }

    fn crash_and_reboot_all(&self) {
        for disk in &self.disks {
            disk.crash_and_reboot();
        }
    }

    /// Execute `DeleteObjects` with bounded lock windows (`#9707`), shared
    /// per-set I/O budget (`#9893`), per-row preconditions and degraded WORM
    /// preservation (`#9892-B4`), and per-spelling cache invalidation dedup.
    async fn delete_objects(
        self: &Arc<Self>,
        bucket: &str,
        objects: Vec<SimObjectToDelete>,
        mut opts: BulkDeleteOptions,
    ) -> (
        Vec<SimDeletedObject>,
        Vec<Option<BulkDeleteError>>,
        Vec<Option<SimDeleteAccounting>>,
    ) {
        let mode = self
            .bucket_versioning
            .lock()
            .expect("versioning")
            .get(bucket)
            .copied()
            .unwrap_or(BucketVersioningMode::Unversioned);

        let creates_latest_marker = |object: &SimObjectToDelete| {
            object.version_id.is_none()
                && matches!(
                    mode,
                    BucketVersioningMode::Enabled | BucketVersioningMode::Suspended
                )
        };

        let min_window_keys = if opts.distributed {
            distributed_min_window_keys(opts.effective_pool_count())
        } else {
            BULK_DELETE_MIN_WINDOW_KEYS
        };

        // `#9991` Round-4: Healthy multi-pool marker windowing is gated only by
        // `!has_active_decommission_or_rebalance` rather than disabling whenever `!single_pool`.
        if objects.len() <= min_window_keys
            || opts.no_lock
            || objects.iter().any(|o| o.delete_condition.is_some())
            || (opts.has_active_decommission_or_rebalance
                && objects.iter().any(creates_latest_marker))
        {
            self.last_planned_window_count.store(1, Ordering::SeqCst);
            return self.delete_window_inner(bucket, objects, opts, 0).await;
        }

        let len = objects.len();
        let windows = delete_lock_windows_for_pools(
            objects,
            opts.distributed,
            opts.effective_pool_count(),
            opts.fold_case,
            opts.backslash_is_separator,
        );
        self.last_planned_window_count
            .store(windows.len(), Ordering::SeqCst);
        if windows.len() > 1 && opts.bulk_delete_io_budget.is_none() {
            opts.bulk_delete_io_budget = Some(Arc::default());
        }

        let mut deleted = vec![SimDeletedObject::default(); len];
        let mut errors = vec![None; len];
        let mut accounting = vec![None; len];

        // Dispatch up to `BULK_DELETE_MAX_WINDOWS` lazily; an inactive window
        // holds zero physical locks until an active window finishes.
        let active_limit = Arc::new(Semaphore::new(BULK_DELETE_MAX_WINDOWS));
        let mut join_handles = Vec::with_capacity(windows.len());

        for (win_idx, window) in windows.into_iter().enumerate() {
            let permit = active_limit
                .clone()
                .acquire_owned()
                .await
                .expect("window limit semaphore");
            let store = Arc::clone(self);
            let bucket_owned = bucket.to_string();
            let win_opts = opts.clone();
            join_handles.push(tokio::spawn(async move {
                let _permit = permit;
                let (indices, entries): (Vec<usize>, Vec<SimObjectToDelete>) =
                    window.into_iter().unzip();
                let res = store
                    .delete_window_inner(&bucket_owned, entries, win_opts, win_idx)
                    .await;
                (indices, res)
            }));
        }

        for handle in join_handles {
            let (indices, (w_deleted, w_errors, w_accounting)) =
                handle.await.expect("bulk delete window join");
            for (slot, ((d, e), a)) in indices
                .into_iter()
                .zip(w_deleted.into_iter().zip(w_errors).zip(w_accounting))
            {
                deleted[slot] = d;
                errors[slot] = e;
                accounting[slot] = a;
            }
        }

        (deleted, errors, accounting)
    }

    async fn delete_window_inner(
        self: &Arc<Self>,
        bucket: &str,
        objects: Vec<SimObjectToDelete>,
        opts: BulkDeleteOptions,
        window_index: usize,
    ) -> (
        Vec<SimDeletedObject>,
        Vec<Option<BulkDeleteError>>,
        Vec<Option<SimDeleteAccounting>>,
    ) {
        let len = objects.len();
        let mut del_objects: Vec<SimDeletedObject> = objects
            .iter()
            .map(|o| SimDeletedObject {
                object_name: o.object_name.clone(),
                version_id: o.version_id,
                ..Default::default()
            })
            .collect();
        let mut del_errs: Vec<Option<BulkDeleteError>> = vec![None; len];
        let mut accounting: Vec<Option<SimDeleteAccounting>> = vec![None; len];

        // Bucket incarnation fence check.
        if let Some(expected_inc) = opts.expected_bucket_incarnation_id {
            let current_inc = self
                .bucket_incarnations
                .lock()
                .expect("incarnations")
                .get(bucket)
                .copied();
            if current_inc != Some(expected_inc) {
                del_errs.fill(Some(BulkDeleteError::BucketIncarnationMismatch));
                return (del_objects, del_errs, accounting);
            }
        }

        // Compute physical disk identities (`lock_names`) using `__XLDIR__` + separator folding.
        let lock_names: Vec<String> = objects
            .iter()
            .map(|o| {
                let encoded = encode_dir_object(&o.object_name);
                object_name_disk_identity(&encoded, opts.backslash_is_separator).into_owned()
            })
            .collect();

        // 1. Acquire deduplicated physical write locks (sorted order, no deadlock).
        let mut acquired_locks = Vec::new();
        let mut failed_locks: BTreeSet<String> = BTreeSet::new();
        if !opts.no_lock {
            let unique_locks: BTreeSet<String> = lock_names.iter().cloned().collect();
            for key in unique_locks {
                if self.try_acquire_lock(bucket, &key) {
                    acquired_locks.push(key);
                } else {
                    failed_locks.insert(key);
                }
            }
            for (idx, lock_key) in lock_names.iter().enumerate() {
                if failed_locks.contains(lock_key) {
                    del_errs[idx] = Some(BulkDeleteError::LockUnavailable);
                    del_objects[idx].object_name.clear();
                }
            }
        }

        // 2. Pre-delete metadata cache invalidation deduplicated per wire spelling (`HashSet<&str>`).
        let mut invalidated_names: HashSet<&str> = HashSet::new();
        for object in &objects {
            if invalidated_names.insert(object.object_name.as_str()) {
                self.invalidate_cache_spelling(bucket, &object.object_name);
            }
        }
        invalidated_names.clear();

        let mode = self
            .bucket_versioning
            .lock()
            .expect("versioning")
            .get(bucket)
            .copied()
            .unwrap_or(BucketVersioningMode::Unversioned);

        let can_share_result = |object: &SimObjectToDelete| {
            object.expected_identity.is_none()
                && !object.synthetic_version_id
                && !object.has_replication_fields
                && !opts.replication_request
                && !opts.data_movement
                && !opts.has_http_preconditions
        };

        // 3. Coalesce identical unguarded versionless delete-marker rows before source read.
        let mut marker_representatives: HashMap<&str, usize> = HashMap::new();
        let mut duplicate_markers: Vec<(usize, usize)> = Vec::new();
        let mut admitted_for_read: Vec<bool> = vec![false; len];

        for (idx, object) in objects.iter().enumerate() {
            if del_errs[idx].is_some() {
                continue;
            }
            let guarded = opts
                .current_generations
                .as_ref()
                .is_some_and(|g| g.contains_key(&object.object_name));
            let creates_dm = object.version_id.is_none()
                && matches!(
                    mode,
                    BucketVersioningMode::Enabled | BucketVersioningMode::Suspended
                );
            if creates_dm && !guarded && can_share_result(object) {
                let rep = *marker_representatives
                    .entry(object.object_name.as_str())
                    .or_insert(idx);
                if rep != idx {
                    duplicate_markers.push((idx, rep));
                    continue;
                }
            }
            admitted_for_read[idx] = true;
        }

        // 4. Source metadata read phase bounded by shared per-set `BULK_DELETE_SOURCE_READS` (16).
        let set_io = opts
            .bulk_delete_io_budget
            .as_ref()
            .map(|budget| budget.for_set(opts.pool_index, opts.set_index));

        let mut source_histories: BTreeMap<
            usize,
            Result<Option<ObjectVersionHistory>, BulkDeleteError>,
        > = BTreeMap::new();
        let read_indices: Vec<usize> = (0..len).filter(|&i| admitted_for_read[i]).collect();

        for chunk in read_indices.chunks(BULK_DELETE_SOURCE_READS) {
            let mut handles = Vec::with_capacity(chunk.len());
            for &idx in chunk {
                let store = Arc::clone(self);
                let bucket_owned = bucket.to_string();
                let phys_key = lock_names[idx].clone();
                let set_io_ref = set_io.clone();
                handles.push(tokio::spawn(async move {
                    let _permit = match &set_io_ref {
                        Some(io) => {
                            let p = io.source_reads.acquire().await.expect("source_reads sem");
                            io.record_read_enter();
                            Some(p)
                        }
                        None => None,
                    };
                    if store.read_latency_ms > 0 {
                        store
                            .clock
                            .advance(Duration::from_millis(store.read_latency_ms));
                    }
                    tokio::task::yield_now().await;
                    let res = store.read_quorum_history(&bucket_owned, &phys_key).await;
                    if let Some(io) = &set_io_ref {
                        io.record_read_exit();
                    }
                    (idx, res)
                }));
            }
            for h in handles {
                let (idx, res) = h.await.expect("source read join");
                source_histories.insert(idx, res);
            }
        }

        // 4b. Parallel suspended-bucket null-version lock checks (`#9991` Round-4):
        //     Versionless deletes in a `Suspended` bucket overwrite/replace the `"null"`
        //     version slot; inspect all target `"null"` versions concurrently (bounded
        //     by `BULK_DELETE_SOURCE_READS`) instead of serialized per-key checks.
        let mut suspended_null_locked: BTreeMap<usize, bool> = BTreeMap::new();
        if mode == BucketVersioningMode::Suspended {
            let null_check_indices: Vec<usize> = read_indices
                .iter()
                .copied()
                .filter(|&idx| objects[idx].version_id.is_none())
                .collect();
            for chunk in null_check_indices.chunks(BULK_DELETE_SOURCE_READS) {
                let mut handles = Vec::with_capacity(chunk.len());
                for &idx in chunk {
                    let store = Arc::clone(self);
                    let bucket_owned = bucket.to_string();
                    let phys_key = lock_names[idx].clone();
                    let set_io_ref = set_io.clone();
                    handles.push(tokio::spawn(async move {
                        let _permit = match &set_io_ref {
                            Some(io) => {
                                let p = io.source_reads.acquire().await.expect("source_reads sem");
                                io.record_read_enter();
                                Some(p)
                            }
                            None => None,
                        };
                        store.record_null_lock_enter();
                        tokio::task::yield_now().await;
                        let is_locked = store
                            .read_quorum_history(&bucket_owned, &phys_key)
                            .await
                            .ok()
                            .flatten()
                            .and_then(|h| h.find_version(None).cloned())
                            .is_some_and(|v| v.worm_locked);
                        store.record_null_lock_exit();
                        if let Some(io) = &set_io_ref {
                            io.record_read_exit();
                        }
                        (idx, is_locked)
                    }));
                }
                for h in handles {
                    let (idx, is_locked) = h.await.expect("suspended null lock check join");
                    suspended_null_locked.insert(idx, is_locked);
                }
                if self.read_latency_ms > 0 {
                    self.clock
                        .advance(Duration::from_millis(self.read_latency_ms));
                }
            }
        }

        // 5. Admission: WORM lock check, expected_identity guard, and grouping by physical key.
        #[derive(Clone, Debug)]
        struct PlannedMutation {
            idx: usize,
            is_delete_marker: bool,
            explicit_version_id: Option<Uuid>,
            replace_older_null: bool,
        }

        let mut vers_map: BTreeMap<String, Vec<PlannedMutation>> = BTreeMap::new();
        for (idx, object) in objects.iter().enumerate() {
            if !admitted_for_read[idx] || del_errs[idx].is_some() {
                continue;
            }
            let hist_opt = match source_histories.get(&idx) {
                Some(Ok(h)) => h.as_ref(),
                Some(Err(err)) => {
                    del_errs[idx] = Some(*err);
                    continue;
                }
                None => continue,
            };

            // Verify `expected_identity` precondition per row.
            if let Some(expected) = &object.expected_identity {
                let matches = hist_opt
                    .and_then(ObjectVersionHistory::latest)
                    .is_some_and(|cur| {
                        cur.data_dir == expected.data_dir
                            && cur.mod_time_secs == expected.mod_time_secs
                            && cur.is_delete_marker == expected.is_delete_marker
                    });
                if !matches {
                    del_errs[idx] = Some(BulkDeleteError::PreconditionFailed);
                    continue;
                }
            }

            // Check WORM lock (COMPLIANCE/LegalHold) on explicit version deletes, unversioned
            // deletes, or Suspended versionless deletes replacing an existing `"null"` version.
            let is_dm = object.version_id.is_none()
                && matches!(
                    mode,
                    BucketVersioningMode::Enabled | BucketVersioningMode::Suspended
                );
            if mode == BucketVersioningMode::Suspended
                && is_dm
                && suspended_null_locked.get(&idx).copied().unwrap_or(false)
            {
                del_errs[idx] = Some(BulkDeleteError::AccessDenied);
                continue;
            }
            if !is_dm && let Some(hist) = hist_opt {
                let target_locked = match object.version_id {
                    Some(vid) => hist.find_version(Some(vid)).is_some_and(|v| v.worm_locked),
                    None => hist.latest().is_some_and(|v| v.worm_locked),
                };
                if target_locked {
                    del_errs[idx] = Some(BulkDeleteError::AccessDenied);
                    continue;
                }
            }

            let replace_older_null = mode == BucketVersioningMode::Suspended
                && object.version_id.is_none()
                && is_dm
                && !opts.data_movement
                && hist_opt.is_some_and(ObjectVersionHistory::has_older_null_version);

            vers_map
                .entry(lock_names[idx].clone())
                .or_default()
                .push(PlannedMutation {
                    idx,
                    is_delete_marker: is_dm,
                    explicit_version_id: object.version_id,
                    replace_older_null,
                });
        }

        // 6. Group conditional-generation conflict check + alias delete-marker coalescing.
        let mut groups: Vec<(String, Vec<PlannedMutation>)> = Vec::with_capacity(vers_map.len());
        let mut coalesced_markers: Vec<(usize, usize)> = Vec::new();
        for (phys_key, mut mutations) in vers_map {
            if let Some(gens) = &opts.current_generations {
                let indices: Vec<usize> = mutations.iter().map(|m| m.idx).collect();
                if let Err(err) = batch_delete_group_generation(&indices, &objects, gens) {
                    for m in mutations {
                        del_errs[m.idx] = Some(err);
                    }
                    continue;
                }
            }
            // Place non-marker (explicit version / unversioned) removals before marker creations.
            mutations.sort_by_key(|m| m.is_delete_marker);
            if let Some(first_dm_pos) = mutations.iter().position(|m| m.is_delete_marker) {
                let rep = mutations[first_dm_pos].idx;
                for extra in &mutations[first_dm_pos + 1..] {
                    coalesced_markers.push((extra.idx, rep));
                }
                mutations.truncate(first_dm_pos + 1);
            }
            groups.push((phys_key, mutations));
        }

        // 7. Journal publication phase bounded by shared per-set `BULK_DELETE_JOURNAL_PUBLICATIONS` (32).
        let online = self.online_indices();
        let missing_group_error = (online.len() < self.topology.write_quorum)
            .then_some(BulkDeleteError::ErasureWriteQuorum);

        let mut group_by_object: Vec<Option<usize>> = vec![None; len];
        let mut group_results: Vec<Option<BulkDeleteError>> = vec![None; groups.len()];

        for (g_idx, (_, mutations)) in groups.iter().enumerate() {
            for m in mutations {
                group_by_object[m.idx] = Some(g_idx);
            }
        }

        let mut pub_handles = Vec::with_capacity(groups.len());
        for (g_idx, (phys_key, mutations)) in groups.into_iter().enumerate() {
            let store = Arc::clone(self);
            let bucket_owned = bucket.to_string();
            let set_io_ref = set_io.clone();
            let online_snapshot = online.clone();
            let first_wire_name = objects[mutations[0].idx].object_name.clone();
            pub_handles.push(tokio::spawn(async move {
                let _permit = match &set_io_ref {
                    Some(io) => {
                        let p = io
                            .journal_publications
                            .acquire()
                            .await
                            .expect("journal_publications sem");
                        io.record_journal_enter();
                        Some(p)
                    }
                    None => None,
                };
                if store.journal_latency_ms > 0 {
                    store
                        .clock
                        .advance(Duration::from_millis(store.journal_latency_ms));
                }
                tokio::task::yield_now().await;

                // Optional slow-unlink hook pauses physical cleanup of a single targeted key.
                let pause_hook = {
                    let guard = store.slow_unlink.lock().expect("slow unlink");
                    guard
                        .as_ref()
                        .filter(|h| h.target_physical_key == phys_key)
                        .cloned()
                };
                if let Some(hook) = pause_hook {
                    let should_pause = {
                        let mut armed = hook.armed.lock().expect("armed");
                        if *armed {
                            *armed = false;
                            true
                        } else {
                            false
                        }
                    };
                    if should_pause {
                        hook.entered.notify_one();
                        hook.release.notified().await;
                    }
                }

                let mut slot_outcomes: Vec<(usize, SimDeletedObject, Option<SimDeleteAccounting>)> =
                    Vec::new();
                let group_err = if let Some(err) = missing_group_error {
                    Some(err)
                } else {
                    let mut hist = store
                        .read_quorum_history(&bucket_owned, &phys_key)
                        .await
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| ObjectVersionHistory {
                            logical_name: decode_dir_object(&first_wire_name),
                            next_seq: 0,
                            versions: Vec::new(),
                        });

                    for m in &mutations {
                        if m.is_delete_marker {
                            if m.replace_older_null {
                                // Prepend plain `null` removal so the fresh null marker is strictly `isLatest`.
                                hist.versions
                                    .retain(|v| !v.version_id.is_none_or(|id| id.is_nil()));
                            }
                            hist.next_seq += 1;
                            let seq = hist.next_seq;
                            let dm_rng = store.rng.fork(&format!(
                                "dm:{bucket_owned}:{phys_key}:{window_index}:{seq}"
                            ));
                            let dm_vid = match mode {
                                BucketVersioningMode::Enabled => Some(dm_rng.gen_uuid_v4()),
                                BucketVersioningMode::Suspended
                                | BucketVersioningMode::Unversioned => Some(Uuid::nil()),
                            };
                            let mtime = store.clock.now_unix_ms() / 1_000 + seq as i64;
                            hist.versions.push(StoredVersion {
                                version_id: dm_vid.filter(|id| !id.is_nil()),
                                seq,
                                mod_time_secs: mtime,
                                data_dir: None,
                                is_delete_marker: true,
                                worm_locked: false,
                                etag: String::new(),
                                payload: Vec::new(),
                            });
                            slot_outcomes.push((
                                m.idx,
                                SimDeletedObject {
                                    object_name: first_wire_name.clone(),
                                    version_id: None,
                                    delete_marker: true,
                                    delete_marker_version_id: dm_vid,
                                    delete_marker_mtime_secs: Some(mtime),
                                    coalesced_delete_marker_key: None,
                                    found: true,
                                },
                                None,
                            ));
                        } else if let Some(vid) = m.explicit_version_id {
                            let want_null = vid.is_nil();
                            let before = hist.versions.len();
                            hist.versions.retain(|v| {
                                if want_null {
                                    !v.version_id.is_none_or(|id| id.is_nil())
                                } else {
                                    v.version_id != Some(vid)
                                }
                            });
                            let removed = hist.versions.len() < before;
                            slot_outcomes.push((
                                m.idx,
                                SimDeletedObject {
                                    object_name: first_wire_name.clone(),
                                    version_id: Some(vid),
                                    delete_marker: false,
                                    delete_marker_version_id: None,
                                    delete_marker_mtime_secs: None,
                                    coalesced_delete_marker_key: None,
                                    found: removed,
                                },
                                removed.then_some(SimDeleteAccounting {
                                    version_id: Some(vid),
                                    removed_current_object: false,
                                }),
                            ));
                        } else {
                            // Unversioned current object delete.
                            let removed = !hist.versions.is_empty();
                            hist.versions.clear();
                            slot_outcomes.push((
                                m.idx,
                                SimDeletedObject {
                                    object_name: first_wire_name.clone(),
                                    version_id: None,
                                    delete_marker: false,
                                    delete_marker_version_id: None,
                                    delete_marker_mtime_secs: None,
                                    coalesced_delete_marker_key: None,
                                    found: true,
                                },
                                removed.then_some(SimDeleteAccounting {
                                    version_id: None,
                                    removed_current_object: true,
                                }),
                            ));
                        }
                    }

                    let mut write_failed = false;
                    for idx in online_snapshot {
                        if write_history_durable(&store.disks[idx], &bucket_owned, &phys_key, &hist)
                            .await
                            .is_err()
                        {
                            write_failed = true;
                        }
                    }
                    write_failed.then_some(BulkDeleteError::ErasureWriteQuorum)
                };

                if let Some(io) = &set_io_ref {
                    io.record_journal_exit();
                }
                (g_idx, group_err, slot_outcomes)
            }));
        }

        for h in pub_handles {
            let (g_idx, group_err, slot_outcomes) = h.await.expect("journal publish join");
            group_results[g_idx] = group_err;
            if group_err.is_none() {
                for (slot_idx, mut outcome, acct) in slot_outcomes {
                    outcome.object_name = objects[slot_idx].object_name.clone();
                    del_objects[slot_idx] = outcome;
                    accounting[slot_idx] = acct;
                }
            }
        }

        // 8. Final per-row result loop (`#9892-B4` fix):
        //    NEVER overwrite an existing admission error (such as WORM AccessDenied
        //    or PreconditionFailed) with `missing_group_error` (`ErasureWriteQuorum`).
        for obj_idx in 0..len {
            if del_errs[obj_idx].is_some() {
                continue;
            }
            let has_err = match group_by_object[obj_idx] {
                Some(group_index) => group_results[group_index],
                None => missing_group_error,
            };
            if let Some(err) = has_err {
                del_errs[obj_idx] = Some(err);
            }
        }

        // 9. Project coalesced alias markers, then admission-skipped duplicate markers.
        project_coalesced_marker_results(
            &mut del_objects,
            &mut del_errs,
            &mut accounting,
            &coalesced_markers,
        );
        project_coalesced_marker_results(
            &mut del_objects,
            &mut del_errs,
            &mut accounting,
            &duplicate_markers,
        );

        // 10. Post-delete cache invalidation deduplicated per wire spelling (`HashSet<&str>`).
        //     Failed rows MUST receive 0 post-invalidations.
        for (object, err) in objects.iter().zip(del_errs.iter()) {
            if err.is_none() && invalidated_names.insert(object.object_name.as_str()) {
                self.invalidate_cache_spelling(bucket, &object.object_name);
            }
        }

        // 11. Release THIS window's physical locks immediately so concurrent PUTs can proceed.
        if !opts.no_lock {
            self.release_locks(bucket, &acquired_locks);
        }

        (del_objects, del_errs, accounting)
    }
}

/// Batched prepared-delete RPC wire types (`rustfs/rustfs#9991` Round-4).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PreparedPublishEntry {
    entry_id: usize,
    physical_key: String,
    logical_name: String,
    worm_locked: bool,
    new_history: ObjectVersionHistory,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PreparedPublishBatchRequest {
    bucket: String,
    tx_id: Uuid,
    entries: Vec<PreparedPublishEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PreparedPublishLegacyRequest {
    bucket: String,
    tx_id: Uuid,
    entry: PreparedPublishEntry,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PreparedEntryStatus {
    entry_id: usize,
    error: Option<BulkDeleteError>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PreparedBatchResponse {
    unsupported_batch: bool,
    results: Vec<PreparedEntryStatus>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PreparedFinalizeEntry {
    entry_id: usize,
    physical_key: String,
    commit: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PreparedFinalizeBatchRequest {
    bucket: String,
    tx_id: Uuid,
    entries: Vec<PreparedFinalizeEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PreparedFinalizeLegacyRequest {
    bucket: String,
    tx_id: Uuid,
    entry: PreparedFinalizeEntry,
}

fn prepared_stage_path(bucket: &str, tx_id: Uuid, entry_id: usize) -> String {
    format!("{bucket}/.prepared/{tx_id}/{entry_id}.json")
}

async fn apply_prepared_publish_entry(
    disks: &[SimDiskIo],
    bucket: &str,
    tx_id: Uuid,
    entry: &PreparedPublishEntry,
) -> PreparedEntryStatus {
    if entry.worm_locked {
        return PreparedEntryStatus {
            entry_id: entry.entry_id,
            error: Some(BulkDeleteError::AccessDenied),
        };
    }
    let stage = prepared_stage_path(bucket, tx_id, entry.entry_id);
    let bytes = serde_json::to_vec(&entry.new_history).expect("serialize staged history");
    for disk in disks {
        if let Some((parent, _)) = stage.rsplit_once('/')
            && disk.create_dir_all(parent).await.is_err()
        {
            return PreparedEntryStatus {
                entry_id: entry.entry_id,
                error: Some(BulkDeleteError::ErasureWriteQuorum),
            };
        }
        if disk
            .write_file(&stage, Bytes::copy_from_slice(&bytes))
            .await
            .is_err()
            || disk.fsync_file(&stage).await.is_err()
        {
            return PreparedEntryStatus {
                entry_id: entry.entry_id,
                error: Some(BulkDeleteError::ErasureWriteQuorum),
            };
        }
    }
    PreparedEntryStatus {
        entry_id: entry.entry_id,
        error: None,
    }
}

async fn apply_prepared_finalize_entry(
    disks: &[SimDiskIo],
    bucket: &str,
    tx_id: Uuid,
    entry: &PreparedFinalizeEntry,
) -> PreparedEntryStatus {
    let stage = prepared_stage_path(bucket, tx_id, entry.entry_id);
    for disk in disks {
        if entry.commit {
            let Ok(raw) = disk.read_file(&stage).await else {
                return PreparedEntryStatus {
                    entry_id: entry.entry_id,
                    error: Some(BulkDeleteError::ErasureWriteQuorum),
                };
            };
            let Ok(history) = serde_json::from_slice::<ObjectVersionHistory>(&raw) else {
                return PreparedEntryStatus {
                    entry_id: entry.entry_id,
                    error: Some(BulkDeleteError::ErasureWriteQuorum),
                };
            };
            if write_history_durable(disk, bucket, &entry.physical_key, &history)
                .await
                .is_err()
            {
                return PreparedEntryStatus {
                    entry_id: entry.entry_id,
                    error: Some(BulkDeleteError::ErasureWriteQuorum),
                };
            }
        }
        let _ = disk.remove_file(&stage).await;
    }
    PreparedEntryStatus {
        entry_id: entry.entry_id,
        error: None,
    }
}

struct PreparedDeletePeer {
    disks: Vec<SimDiskIo>,
    legacy_only: bool,
    method_counts: Arc<Mutex<BTreeMap<String, usize>>>,
}

#[async_trait]
impl RpcHandler for PreparedDeletePeer {
    async fn handle(&self, _from: &str, request: RpcFrame) -> Result<RpcFrame, NetError> {
        {
            let mut counts = self.method_counts.lock().expect("method counts");
            *counts.entry(request.method.clone()).or_insert(0) += 1;
        }
        let resp = match request.method.as_str() {
            METHOD_TRY_PUBLISH_PREPARED_BATCH => {
                if self.legacy_only {
                    PreparedBatchResponse {
                        unsupported_batch: true,
                        results: Vec::new(),
                    }
                } else {
                    let req: PreparedPublishBatchRequest = serde_json::from_slice(&request.payload)
                        .map_err(|e| NetError::Io(e.to_string()))?;
                    let mut results = Vec::with_capacity(req.entries.len());
                    for entry in &req.entries {
                        results.push(
                            apply_prepared_publish_entry(
                                &self.disks,
                                &req.bucket,
                                req.tx_id,
                                entry,
                            )
                            .await,
                        );
                    }
                    PreparedBatchResponse {
                        unsupported_batch: false,
                        results,
                    }
                }
            }
            METHOD_TRY_FINISH_AND_FINALIZE_PREPARED_BATCH => {
                if self.legacy_only {
                    PreparedBatchResponse {
                        unsupported_batch: true,
                        results: Vec::new(),
                    }
                } else {
                    let req: PreparedFinalizeBatchRequest =
                        serde_json::from_slice(&request.payload)
                            .map_err(|e| NetError::Io(e.to_string()))?;
                    let mut results = Vec::with_capacity(req.entries.len());
                    for entry in &req.entries {
                        results.push(
                            apply_prepared_finalize_entry(
                                &self.disks,
                                &req.bucket,
                                req.tx_id,
                                entry,
                            )
                            .await,
                        );
                    }
                    PreparedBatchResponse {
                        unsupported_batch: false,
                        results,
                    }
                }
            }
            METHOD_TRY_PUBLISH_PREPARED_LEGACY => {
                let req: PreparedPublishLegacyRequest = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                let status =
                    apply_prepared_publish_entry(&self.disks, &req.bucket, req.tx_id, &req.entry)
                        .await;
                PreparedBatchResponse {
                    unsupported_batch: false,
                    results: vec![status],
                }
            }
            METHOD_TRY_FINISH_AND_FINALIZE_PREPARED_LEGACY => {
                let req: PreparedFinalizeLegacyRequest =
                    serde_json::from_slice(&request.payload)
                        .map_err(|e| NetError::Io(e.to_string()))?;
                let status =
                    apply_prepared_finalize_entry(&self.disks, &req.bucket, req.tx_id, &req.entry)
                        .await;
                PreparedBatchResponse {
                    unsupported_batch: false,
                    results: vec![status],
                }
            }
            _ => PreparedBatchResponse {
                unsupported_batch: true,
                results: Vec::new(),
            },
        };
        Ok(RpcFrame::new(
            request.method,
            serde_json::to_vec(&resp).expect("encode PreparedBatchResponse"),
        ))
    }
}

struct PreparedBatchDispatchTarget<'a> {
    peers: &'a [String],
    drives_per_peer: usize,
    write_quorum: usize,
    io_budget: &'a Arc<BulkDeleteIoBudget>,
    pool_index: usize,
    set_index: usize,
}

async fn dispatch_prepared_delete_batch(
    net: &SimNetwork,
    target: &PreparedBatchDispatchTarget<'_>,
    bucket: &str,
    tx_id: Uuid,
    entries: &[PreparedPublishEntry],
) -> Vec<Option<BulkDeleteError>> {
    let set_io = target
        .io_budget
        .for_set(target.pool_index, target.set_index);
    let mut publish_acks: BTreeMap<usize, usize> = BTreeMap::new();
    let mut entry_errors: BTreeMap<usize, BulkDeleteError> = BTreeMap::new();
    let mut peer_legacy: BTreeMap<String, bool> =
        target.peers.iter().map(|p| (p.clone(), false)).collect();

    // 1. Bounded-budget batched `TryPublishPreparedBatch` with automatic legacy fallback.
    for chunk in entries.chunks(BULK_DELETE_PREPARED_BATCH_CHUNK) {
        let mut handles = Vec::with_capacity(target.peers.len());
        for peer in target.peers {
            let net = net.clone();
            let peer = peer.clone();
            let bucket = bucket.to_string();
            let chunk_vec = chunk.to_vec();
            let set_io = Arc::clone(&set_io);
            let use_legacy = peer_legacy.get(&peer).copied().unwrap_or(false);
            handles.push(tokio::spawn(async move {
                let _permit = set_io
                    .journal_publications
                    .acquire()
                    .await
                    .expect("journal_publications permit");
                set_io.record_journal_enter();
                let mut fell_back = use_legacy;
                let statuses = if !use_legacy {
                    let req = PreparedPublishBatchRequest {
                        bucket: bucket.clone(),
                        tx_id,
                        entries: chunk_vec.clone(),
                    };
                    let frame = net
                        .call(
                            "coordinator",
                            &peer,
                            RpcFrame::new(
                                METHOD_TRY_PUBLISH_PREPARED_BATCH,
                                serde_json::to_vec(&req).expect("encode batch publish"),
                            ),
                        )
                        .await;
                    match frame {
                        Ok(f) => {
                            let resp: PreparedBatchResponse =
                                serde_json::from_slice(&f.payload).expect("decode batch resp");
                            if resp.unsupported_batch {
                                fell_back = true;
                                Vec::new()
                            } else {
                                resp.results
                            }
                        }
                        Err(_) => Vec::new(),
                    }
                } else {
                    Vec::new()
                };

                let final_statuses = if fell_back {
                    let mut legacy_out = Vec::with_capacity(chunk_vec.len());
                    for entry in chunk_vec {
                        let req = PreparedPublishLegacyRequest {
                            bucket: bucket.clone(),
                            tx_id,
                            entry,
                        };
                        if let Ok(f) = net
                            .call(
                                "coordinator",
                                &peer,
                                RpcFrame::new(
                                    METHOD_TRY_PUBLISH_PREPARED_LEGACY,
                                    serde_json::to_vec(&req).expect("encode legacy publish"),
                                ),
                            )
                            .await
                            && let Ok(resp) =
                                serde_json::from_slice::<PreparedBatchResponse>(&f.payload)
                        {
                            legacy_out.extend(resp.results);
                        }
                    }
                    legacy_out
                } else {
                    statuses
                };

                set_io.record_journal_exit();
                (peer, fell_back, final_statuses)
            }));
        }
        for h in handles {
            let (peer, fell_back, statuses) = h.await.expect("publish batch join");
            if fell_back {
                peer_legacy.insert(peer, true);
            }
            for st in statuses {
                if let Some(err) = st.error {
                    entry_errors.entry(st.entry_id).or_insert(err);
                } else {
                    *publish_acks.entry(st.entry_id).or_insert(0) += target.drives_per_peer;
                }
            }
        }
    }

    // 2. Bounded-budget batched `TryFinishAndFinalizePreparedBatch` with legacy fallback.
    let finalize_entries: Vec<PreparedFinalizeEntry> = entries
        .iter()
        .map(|e| {
            let acks = publish_acks.get(&e.entry_id).copied().unwrap_or(0);
            let commit = acks >= target.write_quorum && !entry_errors.contains_key(&e.entry_id);
            PreparedFinalizeEntry {
                entry_id: e.entry_id,
                physical_key: e.physical_key.clone(),
                commit,
            }
        })
        .collect();

    let mut finalize_acks: BTreeMap<usize, usize> = BTreeMap::new();
    for chunk in finalize_entries.chunks(BULK_DELETE_PREPARED_BATCH_CHUNK) {
        let mut handles = Vec::with_capacity(target.peers.len());
        for peer in target.peers {
            let net = net.clone();
            let peer = peer.clone();
            let bucket = bucket.to_string();
            let chunk_vec = chunk.to_vec();
            let set_io = Arc::clone(&set_io);
            let use_legacy = peer_legacy.get(&peer).copied().unwrap_or(false);
            handles.push(tokio::spawn(async move {
                let _permit = set_io
                    .journal_publications
                    .acquire()
                    .await
                    .expect("journal_publications permit");
                set_io.record_journal_enter();
                let mut fell_back = use_legacy;
                let statuses = if !use_legacy {
                    let req = PreparedFinalizeBatchRequest {
                        bucket: bucket.clone(),
                        tx_id,
                        entries: chunk_vec.clone(),
                    };
                    let frame = net
                        .call(
                            "coordinator",
                            &peer,
                            RpcFrame::new(
                                METHOD_TRY_FINISH_AND_FINALIZE_PREPARED_BATCH,
                                serde_json::to_vec(&req).expect("encode batch finalize"),
                            ),
                        )
                        .await;
                    match frame {
                        Ok(f) => {
                            let resp: PreparedBatchResponse =
                                serde_json::from_slice(&f.payload).expect("decode batch resp");
                            if resp.unsupported_batch {
                                fell_back = true;
                                Vec::new()
                            } else {
                                resp.results
                            }
                        }
                        Err(_) => Vec::new(),
                    }
                } else {
                    Vec::new()
                };

                let final_statuses = if fell_back {
                    let mut legacy_out = Vec::with_capacity(chunk_vec.len());
                    for entry in chunk_vec {
                        let req = PreparedFinalizeLegacyRequest {
                            bucket: bucket.clone(),
                            tx_id,
                            entry,
                        };
                        if let Ok(f) = net
                            .call(
                                "coordinator",
                                &peer,
                                RpcFrame::new(
                                    METHOD_TRY_FINISH_AND_FINALIZE_PREPARED_LEGACY,
                                    serde_json::to_vec(&req).expect("encode legacy finalize"),
                                ),
                            )
                            .await
                            && let Ok(resp) =
                                serde_json::from_slice::<PreparedBatchResponse>(&f.payload)
                        {
                            legacy_out.extend(resp.results);
                        }
                    }
                    legacy_out
                } else {
                    statuses
                };

                set_io.record_journal_exit();
                (peer, fell_back, final_statuses)
            }));
        }
        for h in handles {
            let (peer, fell_back, statuses) = h.await.expect("finalize batch join");
            if fell_back {
                peer_legacy.insert(peer, true);
            }
            for st in statuses {
                if let Some(err) = st.error {
                    entry_errors.entry(st.entry_id).or_insert(err);
                } else {
                    *finalize_acks.entry(st.entry_id).or_insert(0) += target.drives_per_peer;
                }
            }
        }
    }

    entries
        .iter()
        .map(|e| {
            if let Some(err) = entry_errors.get(&e.entry_id) {
                Some(*err)
            } else if finalize_acks.get(&e.entry_id).copied().unwrap_or(0) >= target.write_quorum {
                None
            } else {
                Some(BulkDeleteError::ErasureWriteQuorum)
            }
        })
        .collect()
}

/// Comprehensive PR `#9707` + `#9893` + `#9892-B4` + `#9991` Round-4 regression scenario.
pub async fn run_bulk_delete_windowed_io_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    probes.register_must_hit(
        "bulk_delete.early_release_unblocked_overlapping_put",
        AssertionKind::Reachable,
    );
    probes.register_must_hit(
        "bulk_delete.degraded_worm_access_denied_preserved",
        AssertionKind::Reachable,
    );
    probes.register_must_hit(
        "bulk_delete.io_budget_backpressure_observed",
        AssertionKind::Sometimes,
    );
    probes.register_must_hit(
        "bulk_delete.s3c1307_post_restart_reconciled",
        AssertionKind::Reachable,
    );
    probes.register_must_hit(
        "bulk_delete.multipool_marker_windowing_enabled",
        AssertionKind::Reachable,
    );
    probes.register_must_hit(
        "bulk_delete.suspended_null_lock_blocked_worm",
        AssertionKind::Reachable,
    );
    probes.register_must_hit(
        "bulk_delete.prepared_batch_legacy_fallback_succeeded",
        AssertionKind::Reachable,
    );

    let root_rng = SimRng::from_seed(seed).fork("bulk-delete-windowed-io");
    let clock = SimClock::new();
    let mut ops = 0u64;

    trace.push(format!("bulk_delete:topo={}:seed={seed}", topology.name));

    // =========================================================================
    // Phase 1: Lazy windows (MIN=8, MAX=4), distributed 4-wave & hot-key lane
    //          separation, and early lock release unblocking overlapping PUTs
    //          while an unrelated window is paused in slow physical unlink.
    // =========================================================================
    {
        let rng = root_rng.fork("phase1-lazy-windows");
        // 1a. 1000-key distributed -> 4 windows x 250; 1000-key local -> 125 windows x 8.
        let thousand: Vec<SimObjectToDelete> = (0..1000)
            .map(|i| SimObjectToDelete {
                object_name: format!("key-{i}"),
                ..Default::default()
            })
            .collect();
        let dist_windows = delete_lock_windows(thousand.clone(), true, false, false);
        let dist_wave_ok = dist_windows.len() == BULK_DELETE_MAX_WINDOWS
            && dist_windows.iter().all(|w| w.len() == 250);

        let local_windows = delete_lock_windows(thousand, false, false, false);
        let local_wave_ok = local_windows.len() == 1000_usize.div_ceil(BULK_DELETE_MIN_WINDOW_KEYS)
            && local_windows
                .iter()
                .all(|w| w.len() <= BULK_DELETE_MIN_WINDOW_KEYS);

        // 1b. Mixed distributed repeated hot-key lane isolation (985 distinct + 15 repeats of key-800).
        let mut hot_batch: Vec<SimObjectToDelete> = (0..985)
            .map(|i| SimObjectToDelete {
                object_name: format!("key-{i}"),
                ..Default::default()
            })
            .collect();
        for _ in 0..15 {
            hot_batch.push(hot_batch[800].clone());
        }
        let hot_windows = delete_lock_windows(hot_batch, true, false, false);
        let hot_lane_ok = hot_windows.len() == BULK_DELETE_MAX_WINDOWS
            && hot_windows
                .iter()
                .find(|w| w.iter().any(|(idx, _)| *idx == 800))
                .is_some_and(|w| {
                    w.len() == 16 && w.iter().all(|(_, o)| o.object_name == "key-800")
                });

        // 1c. Live early-release test: window 0 (completed-0..7) finishes and releases
        //     its locks while window 1 (`stalled-key`) is paused mid-unlink.
        let store = SimBulkDeleteStore::new(topology, clock.clone(), rng.fork("early-store"), 0, 0);
        let bucket = "early-release-bucket";
        store.create_bucket(bucket, BucketVersioningMode::Unversioned);
        for i in 0..BULK_DELETE_MIN_WINDOW_KEYS {
            store
                .put_object(
                    bucket,
                    &format!("completed-{i}"),
                    format!("initial-{i}-s{seed}").as_bytes(),
                    false,
                    false,
                )
                .await
                .expect("seed completed key");
        }
        store
            .put_object(bucket, "stalled-key", b"stalled-body", false, false)
            .await
            .expect("seed stalled key");

        let (entered, release) = store.install_slow_unlink("stalled-key");
        let mut entries: Vec<SimObjectToDelete> = (0..BULK_DELETE_MIN_WINDOW_KEYS)
            .map(|i| SimObjectToDelete {
                object_name: format!("completed-{i}"),
                ..Default::default()
            })
            .collect();
        entries.push(SimObjectToDelete {
            object_name: "stalled-key".to_string(),
            ..Default::default()
        });

        let deleting_store = Arc::clone(&store);
        let delete_task = tokio::spawn(async move {
            deleting_store
                .delete_objects(
                    bucket,
                    entries,
                    BulkDeleteOptions {
                        single_pool: true,
                        distributed: false,
                        ..Default::default()
                    },
                )
                .await
        });

        entered.notified().await;
        // Wait deterministically for window 0 (`completed-0..7`) to finish its
        // physical delete and release its key locks while window 1 stays paused.
        for _ in 0..512 {
            let completed_deleted = !store.is_locked(bucket, "completed-0")
                && store
                    .read_quorum_history(bucket, "completed-0")
                    .await
                    .ok()
                    .flatten()
                    .is_none_or(|h| h.versions.is_empty());
            if completed_deleted {
                break;
            }
            tokio::task::yield_now().await;
        }

        // While window 1 is still stalled, window 0 MUST have released `completed-0`
        // so an overlapping PUT succeeds immediately, while `stalled-key` stays locked!
        let delete_still_pending = !delete_task.is_finished();
        let stalled_still_locked = store.is_locked(bucket, "stalled-key");
        let completed_unlocked = !store.is_locked(bucket, "completed-0");
        let overlapping_payload = format!("overlapping-put-s{seed}").into_bytes();
        let overlapping_put_ok = store
            .put_object(bucket, "completed-0", &overlapping_payload, false, false)
            .await
            .is_ok();
        let stalled_put_blocked = store
            .put_object(bucket, "stalled-key", b"must-not-race", false, false)
            .await
            == Err(BulkDeleteError::LockUnavailable);

        release.notify_one();
        let (deleted, errors, _) = delete_task.await.expect("join delete task");
        let delete_settled_ok =
            deleted.len() == BULK_DELETE_MIN_WINDOW_KEYS + 1 && errors.iter().all(Option::is_none);
        let post_overlapping_intact = store
            .read_quorum_history(bucket, "completed-0")
            .await
            .ok()
            .flatten()
            .and_then(|h| h.latest().cloned())
            .is_some_and(|v| v.payload == overlapping_payload);
        let stalled_released_after = !store.is_locked(bucket, "stalled-key");

        let ok = dist_wave_ok
            && local_wave_ok
            && hot_lane_ok
            && delete_still_pending
            && stalled_still_locked
            && completed_unlocked
            && overlapping_put_ok
            && stalled_put_blocked
            && delete_settled_ok
            && post_overlapping_intact
            && stalled_released_after;

        probes.always(
            "bulk_delete.lazy_windows_release_early_for_overlapping_puts",
            ok,
            json!({
                "dist_wave_ok": dist_wave_ok,
                "local_wave_ok": local_wave_ok,
                "hot_lane_ok": hot_lane_ok,
                "overlapping_put_ok": overlapping_put_ok,
                "stalled_still_locked": stalled_still_locked,
            }),
        );
        if ok {
            probes.reachable(
                "bulk_delete.early_release_unblocked_overlapping_put",
                json!({"seed": seed}),
            );
        } else {
            oracle.record_violation(
                "bulk_delete_lazy_windows",
                bucket,
                "lazy lock windows failed to release completed keys early for overlapping PUTs",
            );
        }
        trace.push(format!("bd_p1:ok={ok}"));
        ops += 12;
    }

    // =========================================================================
    // Phase 2: Linux Unicode / uppercase / `__XLDIR__` split across windows,
    //          case-fold / Windows reserved & short names grouped, and
    //          structural path overlaps always grouped into one batch.
    // =========================================================================
    {
        // 2a. Linux (`fold_case = false`): uppercase, Unicode, and encoded `__XLDIR__` split!
        let linux_independent = delete_paths_are_independent(
            ["Object", "object", "café", "αβγ/item"].into_iter(),
            false,
        );
        let mut xldir_local_batch: Vec<SimObjectToDelete> = (0..BULK_DELETE_MIN_WINDOW_KEYS)
            .map(|i| SimObjectToDelete {
                object_name: format!("prefix/item-{i}.txt"),
                ..Default::default()
            })
            .collect();
        xldir_local_batch.push(SimObjectToDelete {
            object_name: encode_dir_object("prefix/"),
            ..Default::default()
        });
        let mut xldir_dist_batch: Vec<SimObjectToDelete> = (0
            ..BULK_DELETE_DISTRIBUTED_SINGLE_POOL_WINDOW_KEYS)
            .map(|i| SimObjectToDelete {
                object_name: format!("prefix/item-{i}.txt"),
                ..Default::default()
            })
            .collect();
        xldir_dist_batch.push(SimObjectToDelete {
            object_name: encode_dir_object("prefix/"),
            ..Default::default()
        });
        let xldir_local = delete_lock_windows(xldir_local_batch, false, false, false);
        let xldir_dist = delete_lock_windows(xldir_dist_batch, true, false, false);
        let xldir_split_ok = xldir_local.len() == 2
            && xldir_dist.len() == 2
            && xldir_local[1][0].1.object_name == "prefix__XLDIR__"
            && xldir_dist[1][0].1.object_name == "prefix__XLDIR__";

        let mut linux_unicode_upper: Vec<SimObjectToDelete> = (0..BULK_DELETE_MIN_WINDOW_KEYS)
            .map(|i| SimObjectToDelete {
                object_name: format!("Object-{i}/café"),
                ..Default::default()
            })
            .collect();
        linux_unicode_upper.push(SimObjectToDelete {
            object_name: "object-0/café".to_string(),
            ..Default::default()
        });
        let linux_unicode_splits =
            delete_lock_windows(linux_unicode_upper, false, false, false).len() == 2;

        // 2b. Case-folding (`fold_case = true`): case conflicts, reserved DOS names,
        //     trailing dot, 8.3 tilde, and non-ASCII are NOT independent.
        let mut fold_case_guards_ok = true;
        for pair in [
            ["Object", "object"],
            ["PARENT", "parent/child"],
            ["object", "NUL"],
            ["object", "CON.txt"],
            ["object", "name."],
            ["object", "longna~1"],
            ["object", "café"],
        ] {
            if delete_paths_are_independent(pair.into_iter(), true) {
                fold_case_guards_ok = false;
            }
        }
        // Distinct ASCII keys under different-cased prefixes stay independent under fold_case=true.
        let fold_distinct_ok =
            delete_paths_are_independent(["prefix/first.txt", "PREFIX/second"].into_iter(), true);

        // 2c. Structural path overlaps stay in 1 window across both local and distributed modes.
        let mut overlaps_grouped_ok = true;
        for (first, last) in [
            ("parent", "parent/child"),
            ("parent/child", "parent"),
            ("name/child", "name//child"),
            ("name/child", "name/./child"),
            ("child", "name/../child"),
        ] {
            let batch: Vec<SimObjectToDelete> = std::iter::once(first.to_string())
                .chain((0..BULK_DELETE_MIN_WINDOW_KEYS).map(|i| format!("separate/{i}")))
                .chain([last.to_string(), first.to_string()])
                .map(|object_name| SimObjectToDelete {
                    object_name,
                    ..Default::default()
                })
                .collect();
            for distributed in [false, true] {
                let windows = delete_lock_windows(batch.clone(), distributed, false, false);
                if windows.len() != 1
                    || !windows[0].iter().enumerate().all(|(i, (orig, obj))| {
                        i == *orig && obj.object_name == batch[i].object_name
                    })
                {
                    overlaps_grouped_ok = false;
                }
            }
        }

        // 2d. Windows `\` separator folding merges `key/0` and `key\0` into one window,
        //     whereas Linux treats `key\0` as a distinct literal key.
        let mut win_batch: Vec<SimObjectToDelete> = (0
            ..=BULK_DELETE_DISTRIBUTED_SINGLE_POOL_WINDOW_KEYS)
            .map(|i| SimObjectToDelete {
                object_name: format!("key/{i}"),
                ..Default::default()
            })
            .collect();
        win_batch.push(SimObjectToDelete {
            object_name: r"key\0".to_string(),
            ..Default::default()
        });
        let win_alias_idx = win_batch.len() - 1;
        let win_windows = delete_lock_windows(win_batch.clone(), true, true, true);
        let linux_windows = delete_lock_windows(win_batch, true, false, false);
        let win_grouped_alias = win_windows.len() > 1
            && win_windows
                .iter()
                .find(|w| w.iter().any(|(idx, _)| *idx == 0))
                .is_some_and(|w| w.iter().any(|(idx, _)| *idx == win_alias_idx));
        let linux_distinct_backslash = linux_windows.len() > 1
            && !linux_windows
                .iter()
                .find(|w| w.iter().any(|(idx, _)| *idx == 0))
                .is_some_and(|w| w.iter().any(|(idx, _)| *idx == win_alias_idx));

        let ok = linux_independent
            && xldir_split_ok
            && linux_unicode_splits
            && fold_case_guards_ok
            && fold_distinct_ok
            && overlaps_grouped_ok
            && win_grouped_alias
            && linux_distinct_backslash;

        probes.always(
            "bulk_delete.linux_unicode_upper_xldir_split_and_overlaps_grouped",
            ok,
            json!({
                "xldir_split_ok": xldir_split_ok,
                "linux_unicode_splits": linux_unicode_splits,
                "fold_case_guards_ok": fold_case_guards_ok,
                "overlaps_grouped_ok": overlaps_grouped_ok,
                "win_grouped_alias": win_grouped_alias,
                "linux_distinct_backslash": linux_distinct_backslash,
            }),
        );
        if !ok {
            oracle.record_violation(
                "bulk_delete_path_independence",
                "paths",
                "path independence or window grouping diverged from #9707 rules",
            );
        }
        trace.push(format!("bd_p2:ok={ok}"));
        ops += 8;
    }

    // =========================================================================
    // Phase 3: Hot-key (16 identical + 1 explicit version) and Windows alias
    //          coalescing + per-spelling HashSet<&str> cache-invalidation count
    //          (2 per successful spelling; 1 pre + 0 post on failed row) +
    //          single-counted action identity.
    // =========================================================================
    {
        let rng = root_rng.fork("phase3-hotkey-alias-coalescing");
        let store = SimBulkDeleteStore::new(topology, clock.clone(), rng.fork("store"), 0, 0);
        let bucket = "coalesce-bucket";
        store.create_bucket(bucket, BucketVersioningMode::Enabled);

        // 3a. 16 identical versionless rows + 1 explicit historical version row ->
        //     1 persisted marker echoed across all 16 slots, 2 cache invalidations total!
        let key = "target/key";
        let v1 = store
            .put_object(bucket, key, b"remove-this-version", false, false)
            .await
            .expect("seed v1");
        let v2 = store
            .put_object(bucket, key, b"retain-this-version", false, false)
            .await
            .expect("seed v2");
        let v1_id = v1.version_id.expect("v1 id");
        let v2_id = v2.version_id.expect("v2 id");

        let mut requested = vec![
            SimObjectToDelete {
                object_name: key.to_string(),
                ..Default::default()
            };
            16
        ];
        requested.insert(
            1,
            SimObjectToDelete {
                object_name: key.to_string(),
                version_id: Some(v1_id),
                ..Default::default()
            },
        );
        store.reset_cache_invalidations();
        let (deleted, errors, _) = store
            .delete_objects(
                bucket,
                requested,
                BulkDeleteOptions {
                    single_pool: true,
                    distributed: true,
                    ..Default::default()
                },
            )
            .await;

        let hotkey_inv_is_2 = store.cache_invalidation_count(bucket, key) == 2;
        let hotkey_marker_id = deleted[0].delete_marker_version_id;
        let hotkey_slots_ok = errors.iter().all(Option::is_none)
            && deleted.len() == 17
            && deleted[1].version_id == Some(v1_id)
            && !deleted[1].delete_marker
            && hotkey_marker_id.is_some_and(|id| !id.is_nil())
            && deleted
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != 1)
                .all(|(i, d)| {
                    d.object_name == key
                        && d.delete_marker
                        && d.found
                        && d.delete_marker_version_id == hotkey_marker_id
                        && d.coalesced_delete_marker_key.as_deref() == (i != 0).then_some(key)
                });
        let stored_versions = store
            .read_quorum_history(bucket, key)
            .await
            .expect("read hist")
            .expect("exists")
            .versions;
        let hotkey_persisted_once = stored_versions.len() == 2
            && stored_versions
                .iter()
                .any(|v| v.is_delete_marker && v.version_id == hotkey_marker_id)
            && stored_versions
                .iter()
                .any(|v| !v.is_delete_marker && v.version_id == Some(v2_id));

        // 3b. Windows mixed marker aliases (`nested/object`, `nested\object`, `nested/object`) ->
        //     1 physical lock, 1 persisted marker, 2 invalidations per distinct spelling,
        //     original wire spellings preserved, single-counted action identity.
        let canonical = "nested/object";
        let alias = r"nested\object";
        let _nested_v1 = store
            .put_object(bucket, canonical, b"retained-alias-body", false, true)
            .await
            .expect("seed nested");
        store.reset_cache_invalidations();
        let alias_reqs = [canonical, alias, canonical]
            .into_iter()
            .map(|name| SimObjectToDelete {
                object_name: name.to_string(),
                ..Default::default()
            })
            .collect();
        let (a_del, a_err, a_acct) = store
            .delete_objects(
                bucket,
                alias_reqs,
                BulkDeleteOptions {
                    single_pool: true,
                    distributed: true,
                    fold_case: true,
                    backslash_is_separator: true,
                    ..Default::default()
                },
            )
            .await;
        let alias_marker = a_del[0].delete_marker_version_id;
        let alias_slots_ok = a_err.iter().all(Option::is_none)
            && a_acct.iter().all(Option::is_none)
            && alias_marker.is_some_and(|id| !id.is_nil())
            && a_del[0].object_name == canonical
            && a_del[1].object_name == alias
            && a_del[2].object_name == canonical
            && a_del[0].coalesced_delete_marker_key.is_none()
            && a_del[1].coalesced_delete_marker_key.as_deref() == Some(canonical)
            && a_del[2].coalesced_delete_marker_key.as_deref() == Some(canonical)
            && a_del
                .iter()
                .all(|d| d.delete_marker && d.found && d.delete_marker_version_id == alias_marker);
        let alias_inv_per_spelling_ok = store.cache_invalidation_count(bucket, canonical) == 2
            && store.cache_invalidation_count(bucket, alias) == 2;

        // Verify `delete_objects_action_identity` counts coalesced alias & nil/null markers ONCE.
        let mut actions = BTreeSet::new();
        let first_action_new = actions.insert(delete_objects_action_identity(&a_del[0], None));
        let alias_action_deduped = !actions.insert(delete_objects_action_identity(&a_del[1], None));
        let null_marker = SimDeletedObject {
            object_name: canonical.to_string(),
            delete_marker: true,
            delete_marker_version_id: None,
            ..Default::default()
        };
        let null_alias = SimDeletedObject {
            object_name: alias.to_string(),
            delete_marker: true,
            delete_marker_version_id: Some(Uuid::nil()),
            coalesced_delete_marker_key: Some(canonical.to_string()),
            ..Default::default()
        };
        let null_first_new = actions.insert(delete_objects_action_identity(&null_marker, None));
        let null_alias_deduped = !actions.insert(delete_objects_action_identity(&null_alias, None));
        let action_identity_ok =
            first_action_new && alias_action_deduped && null_first_new && null_alias_deduped;

        // 3c. Failed row gets ONLY 1 pre-invalidation and 0 post-invalidations!
        let locked_key = "worm/failed-row";
        let locked_v = store
            .put_object(bucket, locked_key, b"worm-protected", true, false)
            .await
            .expect("seed worm");
        store.reset_cache_invalidations();
        let (_, failed_errs, _) = store
            .delete_objects(
                bucket,
                vec![SimObjectToDelete {
                    object_name: locked_key.to_string(),
                    version_id: locked_v.version_id,
                    ..Default::default()
                }],
                BulkDeleteOptions {
                    single_pool: true,
                    ..Default::default()
                },
            )
            .await;
        let failed_row_zero_post_inv = failed_errs == vec![Some(BulkDeleteError::AccessDenied)]
            && store.cache_invalidation_count(bucket, locked_key) == 1;

        let ok = hotkey_inv_is_2
            && hotkey_slots_ok
            && hotkey_persisted_once
            && alias_slots_ok
            && alias_inv_per_spelling_ok
            && action_identity_ok
            && failed_row_zero_post_inv;

        probes.always(
            "bulk_delete.hotkey_and_alias_coalescing_dedup_cache_inv",
            ok,
            json!({
                "hotkey_inv": store.cache_invalidation_count(bucket, key),
                "hotkey_persisted_once": hotkey_persisted_once,
                "alias_slots_ok": alias_slots_ok,
                "alias_inv_per_spelling_ok": alias_inv_per_spelling_ok,
                "action_identity_ok": action_identity_ok,
                "failed_row_zero_post_inv": failed_row_zero_post_inv,
            }),
        );
        if !ok {
            oracle.record_violation(
                "bulk_delete_coalescing_and_cache_inv",
                bucket,
                "hot-key/alias coalescing or per-spelling cache invalidation dedup violated",
            );
        }
        trace.push(format!("bd_p3:ok={ok}"));
        ops += 10;
    }

    // =========================================================================
    // Phase 4: Per-row preconditions (`dir/` + `dir/?versionId=null`,
    //          `[valid, stale]` in BOTH orders, conflicting alias generations)
    //          AND degraded WORM `AccessDenied` preservation when R <= online < W.
    // =========================================================================
    {
        let rng = root_rng.fork("phase4-preconditions-and-degraded-worm");
        // 4a. `dir/` + `dir/?versionId=null` in one batch stay distinct (no coalescing
        //     of explicit null-version delete into versionless delete marker).
        let store = SimBulkDeleteStore::new(topology, clock.clone(), rng.fork("precond"), 0, 0);
        let dir_bucket = "dir-precond-bucket";
        store.create_bucket(dir_bucket, BucketVersioningMode::Suspended);
        store
            .put_object(dir_bucket, "dir/", b"", false, false)
            .await
            .expect("seed dir/");
        let (dir_del, dir_err, _) = store
            .delete_objects(
                dir_bucket,
                vec![
                    SimObjectToDelete {
                        object_name: "dir/".to_string(),
                        version_id: None,
                        ..Default::default()
                    },
                    SimObjectToDelete {
                        object_name: "dir/".to_string(),
                        version_id: Some(Uuid::nil()),
                        ..Default::default()
                    },
                ],
                BulkDeleteOptions {
                    single_pool: true,
                    ..Default::default()
                },
            )
            .await;
        let dir_null_distinct_ok = dir_err == vec![None, None]
            && dir_del[0].delete_marker
            && dir_del[0].version_id.is_none()
            && !dir_del[1].delete_marker
            && dir_del[1].version_id == Some(Uuid::nil())
            && dir_del[1].found;

        // 4b. `[valid, stale]` AND `[stale, valid]` (both orders!) with `expected_identity`
        //     under a bucket incarnation fence keep independent admission & receipts.
        let guard_bucket = "dup-guarded-bucket";
        let inc = store.create_bucket(guard_bucket, BucketVersioningMode::Unversioned);
        let mut both_orders_ok = true;
        for (key, valid_first) in [("a-object", true), ("b-object", false)] {
            let current = store
                .put_object(
                    guard_bucket,
                    key,
                    format!("body-{key}").as_bytes(),
                    false,
                    false,
                )
                .await
                .expect("seed guarded object");
            let valid = SimObjectToDelete {
                object_name: key.to_string(),
                expected_identity: Some(ExpectedDeleteIdentity {
                    data_dir: current.data_dir,
                    mod_time_secs: current.mod_time_secs,
                    is_delete_marker: false,
                }),
                ..Default::default()
            };
            let stale = SimObjectToDelete {
                object_name: key.to_string(),
                expected_identity: Some(ExpectedDeleteIdentity {
                    data_dir: Some(rng.gen_uuid_v4()),
                    mod_time_secs: current.mod_time_secs,
                    is_delete_marker: false,
                }),
                ..Default::default()
            };
            let rows = if valid_first {
                vec![valid, stale]
            } else {
                vec![stale, valid]
            };
            let (_, errs, receipts) = store
                .delete_objects(
                    guard_bucket,
                    rows,
                    BulkDeleteOptions {
                        single_pool: true,
                        expected_bucket_incarnation_id: Some(inc),
                        ..Default::default()
                    },
                )
                .await;
            let valid_idx = usize::from(!valid_first);
            let stale_idx = 1 - valid_idx;
            let valid_passed = errs[valid_idx].is_none()
                && receipts[valid_idx]
                    .as_ref()
                    .is_some_and(|r| r.removed_current_object);
            let stale_failed = errs[stale_idx] == Some(BulkDeleteError::PreconditionFailed)
                && receipts[stale_idx].is_none();
            if !valid_passed || !stale_failed {
                both_orders_ok = false;
            }
        }

        // 4c. Conflicting conditional generations across Windows aliases -> PreconditionFailed.
        let present = CurrentDeleteGeneration::Present {
            version_id: Some(rng.gen_uuid_v4()),
            data_dir: Some(rng.gen_uuid_v4()),
            mod_time_secs: 100,
            delete_marker: false,
            etag: "historical-object".to_string(),
        };
        let conflict_objs = [
            SimObjectToDelete {
                object_name: "nested/object".to_string(),
                ..Default::default()
            },
            SimObjectToDelete {
                object_name: r"nested\object".to_string(),
                ..Default::default()
            },
        ];
        let mut gens = BTreeMap::from([
            ("nested/object".to_string(), CurrentDeleteGeneration::Absent),
            (r"nested\object".to_string(), present.clone()),
        ]);
        let alias_conflict_rejected = batch_delete_group_generation(&[0, 1], &conflict_objs, &gens)
            == Err(BulkDeleteError::PreconditionFailed);
        gens.insert("nested/object".to_string(), present.clone());
        let alias_agree_ok =
            batch_delete_group_generation(&[0, 1], &conflict_objs, &gens) == Ok(Some(&present));

        // 4d. Degraded WORM `AccessDenied` preservation when `R <= online < W`.
        //     Use a 3x2 erasure set (R=3, W=4) with exactly 3 drives online so
        //     source reads succeed (3 >= R) while journal writes fail (3 < W).
        let degraded_topo = if topology.read_quorum < topology.write_quorum {
            topology
        } else {
            TopologyKind::ThreeByTwo.spec()
        };
        let worm_store = SimBulkDeleteStore::new(
            degraded_topo,
            clock.clone(),
            rng.fork("degraded-worm"),
            0,
            0,
        );
        let worm_bucket = "degraded-worm-bucket";
        worm_store.create_bucket(worm_bucket, BucketVersioningMode::Enabled);
        let locked_ver = worm_store
            .put_object(worm_bucket, "locked.bin", b"compliance-locked", true, false)
            .await
            .expect("seed locked");
        let unlocked_ver = worm_store
            .put_object(worm_bucket, "unlocked.bin", b"normal-object", false, false)
            .await
            .expect("seed unlocked");

        // Degrade to R <= online < W!
        worm_store.set_online_drive_count(degraded_topo.read_quorum);
        let (_, degraded_errs, _) = worm_store
            .delete_objects(
                worm_bucket,
                vec![
                    SimObjectToDelete {
                        object_name: "locked.bin".to_string(),
                        version_id: locked_ver.version_id,
                        ..Default::default()
                    },
                    SimObjectToDelete {
                        object_name: "unlocked.bin".to_string(),
                        version_id: unlocked_ver.version_id,
                        ..Default::default()
                    },
                ],
                BulkDeleteOptions {
                    single_pool: true,
                    ..Default::default()
                },
            )
            .await;

        let worm_preserved = degraded_errs[0] == Some(BulkDeleteError::AccessDenied)
            && degraded_errs[1] == Some(BulkDeleteError::ErasureWriteQuorum);

        let ok = dir_null_distinct_ok
            && both_orders_ok
            && alias_conflict_rejected
            && alias_agree_ok
            && worm_preserved;

        probes.always(
            "bulk_delete.per_row_preconditions_and_degraded_worm_access_denied",
            ok,
            json!({
                "dir_null_distinct_ok": dir_null_distinct_ok,
                "both_orders_ok": both_orders_ok,
                "alias_conflict_rejected": alias_conflict_rejected,
                "worm_preserved": worm_preserved,
                "degraded_online": degraded_topo.read_quorum,
                "degraded_write_quorum": degraded_topo.write_quorum,
            }),
        );
        if worm_preserved {
            probes.reachable(
                "bulk_delete.degraded_worm_access_denied_preserved",
                json!({
                    "topology": degraded_topo.name,
                    "online": degraded_topo.read_quorum,
                    "write_quorum": degraded_topo.write_quorum,
                }),
            );
        }
        if !ok {
            oracle.record_violation(
                "bulk_delete_preconditions_and_worm",
                worm_bucket,
                "per-row preconditions or degraded WORM AccessDenied preservation failed",
            );
        }
        trace.push(format!("bd_p4:ok={ok}:worm={worm_preserved}"));
        ops += 10;
    }

    // =========================================================================
    // Phase 5: Shared per-`(pool, set)` I/O budget (`16` source reads / `32`
    //          journal publications) across 4 active windows + isolation across
    //          distinct sets/pools/requests (`#9893`).
    // =========================================================================
    {
        let rng = root_rng.fork("phase5-shared-io-budget");
        let budget = Arc::new(BulkDeleteIoBudget::default());

        // 5a. Direct permit isolation test matching `#9893` unit test.
        let set_0_1_a = budget.for_set(0, 1);
        let set_0_1_b = budget.for_set(0, 1);
        let held_reads = set_0_1_a
            .source_reads
            .try_acquire_many(BULK_DELETE_SOURCE_READS as u32)
            .expect("reserve 16 reads");
        let held_journals = set_0_1_a
            .journal_publications
            .try_acquire_many(BULK_DELETE_JOURNAL_PUBLICATIONS as u32)
            .expect("reserve 32 journals");
        let same_set_blocked = set_0_1_b.source_reads.try_acquire().is_err()
            && set_0_1_b.journal_publications.try_acquire().is_err();
        let other_sets_unblocked = [
            budget.for_set(0, 2),
            budget.for_set(1, 1),
            BulkDeleteIoBudget::default().for_set(0, 1),
        ]
        .into_iter()
        .all(|independent| {
            independent.source_reads.try_acquire().is_ok()
                && independent.journal_publications.try_acquire().is_ok()
        });
        drop(held_reads);
        drop(held_journals);

        // 5b. Live 4-window saturation test against `(pool=0, set=0)` with 128 keys:
        //     4 active windows would schedule 64 reads / 128 journals without the
        //     shared budget; with `BulkDeleteIoBudget`, peak stays <= 16 / <= 32!
        let store =
            SimBulkDeleteStore::new(topology, clock.clone(), rng.fork("budget-store"), 0, 0);
        let bucket = "budget-saturation";
        store.create_bucket(bucket, BucketVersioningMode::Enabled);
        let mut batch = Vec::with_capacity(128);
        for i in 0..128 {
            let key = format!("obj-{i:03}");
            store
                .put_object(bucket, &key, b"budget-body", false, false)
                .await
                .expect("seed budget key");
            batch.push(SimObjectToDelete {
                object_name: key,
                ..Default::default()
            });
        }
        let req_budget = Arc::new(BulkDeleteIoBudget::default());
        let (deleted, errors, _) = store
            .delete_objects(
                bucket,
                batch,
                BulkDeleteOptions {
                    single_pool: true,
                    distributed: true,
                    bulk_delete_io_budget: Some(Arc::clone(&req_budget)),
                    pool_index: 0,
                    set_index: 0,
                    ..Default::default()
                },
            )
            .await;

        let set_stats = req_budget.for_set(0, 0);
        let peak_reads = set_stats.peak_reads();
        let peak_journals = set_stats.peak_journals();
        let reads_bounded = peak_reads > 0 && peak_reads <= BULK_DELETE_SOURCE_READS;
        let journals_bounded =
            peak_journals > 0 && peak_journals <= BULK_DELETE_JOURNAL_PUBLICATIONS;
        let backpressure_observed = peak_reads == BULK_DELETE_SOURCE_READS
            && peak_journals == BULK_DELETE_JOURNAL_PUBLICATIONS;
        let all_deleted_ok = deleted.len() == 128 && errors.iter().all(Option::is_none);

        let ok = same_set_blocked
            && other_sets_unblocked
            && reads_bounded
            && journals_bounded
            && backpressure_observed
            && all_deleted_ok;

        probes.always(
            "bulk_delete.shared_per_set_io_budget_16_reads_32_journals",
            ok,
            json!({
                "same_set_blocked": same_set_blocked,
                "other_sets_unblocked": other_sets_unblocked,
                "peak_reads": peak_reads,
                "peak_journals": peak_journals,
            }),
        );
        probes.sometimes(
            "bulk_delete.io_budget_backpressure_observed",
            backpressure_observed,
            json!({"peak_reads": peak_reads, "peak_journals": peak_journals}),
        );
        if !ok {
            oracle.record_violation(
                "bulk_delete_shared_io_budget",
                bucket,
                "shared per-set I/O budget exceeded 16 reads / 32 journals or broke set isolation",
            );
        }
        trace.push(format!(
            "bd_p5:ok={ok}:peak_r={peak_reads}:peak_j={peak_journals}"
        ));
        ops += 128;
    }

    // =========================================================================
    // Phase 6: S3C-1307 10-second deadline (32-key control + 128-key + hot-key
    //          duplicates + overlapping PUTs), multi-version Suspended
    //          older-null replacement, full crash + restart inventory
    //          reconciliation across all drives, and clean final purge.
    // =========================================================================
    {
        let rng = root_rng.fork("phase6-s3c1307-suspended-restart");
        // Deterministic per-op virtual latency: 1ms read + 2ms journal.
        // 128 keys across 4 windows under shared 16/32 caps completes well inside 10,000ms.
        let store =
            SimBulkDeleteStore::new(topology, clock.clone(), rng.fork("s3c1307-store"), 1, 2);

        // 6a. 32-key control run inside 10,000ms virtual deadline.
        let ctrl_bucket = "s3c1307-ctrl-32";
        store.create_bucket(ctrl_bucket, BucketVersioningMode::Enabled);
        let mut ctrl_batch = Vec::with_capacity(32);
        for i in 0..32 {
            let k = format!("ctrl-{i:02}");
            store
                .put_object(ctrl_bucket, &k, b"ctrl", false, false)
                .await
                .expect("seed ctrl");
            ctrl_batch.push(SimObjectToDelete {
                object_name: k,
                ..Default::default()
            });
        }
        let ctrl_start = clock.now_instant().as_millis();
        let (_, ctrl_errs, _) = store
            .delete_objects(
                ctrl_bucket,
                ctrl_batch,
                BulkDeleteOptions {
                    single_pool: true,
                    distributed: true,
                    ..Default::default()
                },
            )
            .await;
        let ctrl_elapsed_ms = clock.now_instant().as_millis().saturating_sub(ctrl_start);
        let ctrl_ok = ctrl_errs.iter().all(Option::is_none) && ctrl_elapsed_ms < 10_000;

        // 6b. 128 physical keys + 16 duplicate hot-key rows + overlapping PUTs inside 10s deadline.
        let main_bucket = "s3c1307-main-128";
        store.create_bucket(main_bucket, BucketVersioningMode::Enabled);
        let mut seeded_versions: BTreeMap<String, Uuid> = BTreeMap::new();
        let mut main_batch = Vec::with_capacity(144);
        for i in 0..128 {
            let k = format!("s3c1307/obj-{i:03}");
            let v = store
                .put_object(
                    main_bucket,
                    &k,
                    format!("payload-{i}-s{seed}").as_bytes(),
                    false,
                    false,
                )
                .await
                .expect("seed 128");
            seeded_versions.insert(k.clone(), v.version_id.expect("vid"));
            main_batch.push(SimObjectToDelete {
                object_name: k,
                ..Default::default()
            });
        }
        // Add 16 duplicate hot-key entries targeting `s3c1307/obj-064`.
        for _ in 0..16 {
            main_batch.push(SimObjectToDelete {
                object_name: "s3c1307/obj-064".to_string(),
                ..Default::default()
            });
        }

        let main_start = clock.now_instant().as_millis();
        let (main_del, main_errs, _) = store
            .delete_objects(
                main_bucket,
                main_batch,
                BulkDeleteOptions {
                    single_pool: true,
                    distributed: true,
                    ..Default::default()
                },
            )
            .await;
        let main_elapsed_ms = clock.now_instant().as_millis().saturating_sub(main_start);
        let main_within_deadline =
            main_errs.iter().all(Option::is_none) && main_elapsed_ms < 10_000;

        // Overlapping post-window PUTs on 4 keys (simulating concurrent client writes).
        let mut overlapping_puts: BTreeMap<String, Uuid> = BTreeMap::new();
        for idx in [0usize, 32, 64, 127] {
            let k = format!("s3c1307/obj-{idx:03}");
            let v = store
                .put_object(
                    main_bucket,
                    &k,
                    format!("overlap-new-{idx}-s{seed}").as_bytes(),
                    false,
                    false,
                )
                .await
                .expect("overlapping put");
            overlapping_puts.insert(k, v.version_id.expect("overlap vid"));
        }

        // 6c. Multi-version Suspended bucket with older `null` delete marker below
        //     newer versioned objects V1 and V2 -> versionless DELETE must replace
        //     the older null marker so the fresh `null` marker is strictly `isLatest`!
        let susp_bucket = "s3c1307-suspended";
        store.create_bucket(susp_bucket, BucketVersioningMode::Suspended);
        // Step 1: initial null delete marker (seq=1).
        let (_, init_dm_err, _) = store
            .delete_objects(
                susp_bucket,
                vec![SimObjectToDelete {
                    object_name: "doc".to_string(),
                    ..Default::default()
                }],
                BulkDeleteOptions {
                    single_pool: true,
                    ..Default::default()
                },
            )
            .await;
        // Step 2: switch to Enabled and PUT V1 (seq=2) and V2 (seq=3).
        store.set_bucket_versioning(susp_bucket, BucketVersioningMode::Enabled);
        let sv1 = store
            .put_object(susp_bucket, "doc", b"susp-v1", false, false)
            .await
            .expect("susp v1");
        let sv2 = store
            .put_object(susp_bucket, "doc", b"susp-v2", false, false)
            .await
            .expect("susp v2");
        // Step 3: switch back to Suspended and issue versionless bulk delete.
        store.set_bucket_versioning(susp_bucket, BucketVersioningMode::Suspended);
        let (susp_del, susp_err, _) = store
            .delete_objects(
                susp_bucket,
                vec![SimObjectToDelete {
                    object_name: "doc".to_string(),
                    ..Default::default()
                }],
                BulkDeleteOptions {
                    single_pool: true,
                    ..Default::default()
                },
            )
            .await;

        // 6d. Crash & reboot ALL drives, then reconcile inventory from EVERY drive!
        store.crash_and_reboot_all();

        let mut returned_markers: BTreeMap<String, Uuid> = BTreeMap::new();
        for d in &main_del {
            let vid = d.delete_marker_version_id.expect("dm vid");
            if let Some(prev) = returned_markers.insert(d.object_name.clone(), vid) {
                // Every duplicate slot for `s3c1307/obj-064` MUST echo the identical marker ID!
                assert_eq!(prev, vid);
            }
        }

        let mut all_drives_reconciled = true;
        for drive_idx in 0..topology.total_drives {
            let inv = store
                .list_all_versions_from_disk(drive_idx, main_bucket)
                .await;
            if inv.len() != 128 {
                all_drives_reconciled = false;
            }
            for (k, dm_id) in &returned_markers {
                let Some(versions) = inv.get(k) else {
                    all_drives_reconciled = false;
                    continue;
                };
                let has_seed = versions.iter().any(|v| {
                    !v.is_delete_marker && v.version_id == seeded_versions.get(k).copied()
                });
                let has_dm = versions
                    .iter()
                    .any(|v| v.is_delete_marker && v.version_id == Some(*dm_id));
                let has_overlap = match overlapping_puts.get(k) {
                    Some(ovid) => {
                        versions.len() == 3
                            && versions.iter().max_by_key(|v| v.seq).is_some_and(|latest| {
                                !latest.is_delete_marker && latest.version_id == Some(*ovid)
                            })
                    }
                    None => {
                        versions.len() == 2
                            && versions.iter().max_by_key(|v| v.seq).is_some_and(|latest| {
                                latest.is_delete_marker && latest.version_id == Some(*dm_id)
                            })
                    }
                };
                if !has_seed || !has_dm || !has_overlap {
                    all_drives_reconciled = false;
                }
            }

            // Reconcile Suspended older-null replacement across restart on EVERY drive.
            let susp_inv = store
                .list_all_versions_from_disk(drive_idx, susp_bucket)
                .await;
            let susp_ok_drive = susp_inv.get("doc").is_some_and(|versions| {
                let null_count = versions
                    .iter()
                    .filter(|v| v.version_id.is_none_or(|id| id.is_nil()))
                    .count();
                let latest_is_null_dm =
                    versions.iter().max_by_key(|v| v.seq).is_some_and(|latest| {
                        latest.is_delete_marker && latest.version_id.is_none_or(|id| id.is_nil())
                    });
                let retains_v1_v2 = versions.iter().any(|v| v.version_id == sv1.version_id)
                    && versions.iter().any(|v| v.version_id == sv2.version_id);
                versions.len() == 3 && null_count == 1 && latest_is_null_dm && retains_v1_v2
            });
            if !susp_ok_drive {
                all_drives_reconciled = false;
            }
        }

        // 6e. Final cleanup: delete every remaining version & marker in `main_bucket` and verify empty inventory!
        let current_inv = store.list_all_versions_from_disk(0, main_bucket).await;
        let mut cleanup_rows = Vec::new();
        for (k, versions) in current_inv {
            for v in versions {
                cleanup_rows.push(SimObjectToDelete {
                    object_name: k.clone(),
                    version_id: Some(v.version_id.unwrap_or_default()),
                    ..Default::default()
                });
            }
        }
        let (_, cleanup_errs, _) = store
            .delete_objects(
                main_bucket,
                cleanup_rows,
                BulkDeleteOptions {
                    single_pool: true,
                    distributed: true,
                    ..Default::default()
                },
            )
            .await;
        let cleanup_empty = cleanup_errs.iter().all(Option::is_none)
            && store
                .list_all_versions_from_disk(0, main_bucket)
                .await
                .is_empty();

        let susp_delete_ok = init_dm_err == vec![None]
            && susp_err == vec![None]
            && susp_del[0].delete_marker
            && susp_del[0].delete_marker_version_id == Some(Uuid::nil());

        let ok = ctrl_ok
            && main_within_deadline
            && susp_delete_ok
            && all_drives_reconciled
            && cleanup_empty;

        probes.always(
            "bulk_delete.s3c1307_deadline_suspended_null_and_post_restart_inventory",
            ok,
            json!({
                "topology": topology.name,
                "ctrl_elapsed_ms": ctrl_elapsed_ms,
                "main_elapsed_ms": main_elapsed_ms,
                "susp_delete_ok": susp_delete_ok,
                "all_drives_reconciled": all_drives_reconciled,
                "cleanup_empty": cleanup_empty,
            }),
        );
        if ok {
            probes.reachable(
                "bulk_delete.s3c1307_post_restart_reconciled",
                json!({
                    "topology": topology.name,
                    "main_elapsed_ms": main_elapsed_ms,
                    "drives": topology.total_drives,
                }),
            );
        } else {
            oracle.record_violation(
                "bulk_delete_s3c1307_inventory",
                main_bucket,
                "S3C-1307 deadline, suspended null-marker replacement, or post-restart inventory failed",
            );
        }
        trace.push(format!(
            "bd_p6:ok={ok}:ctrl_ms={ctrl_elapsed_ms}:main_ms={main_elapsed_ms}:fp={}",
            sha256_hex(&store.disks[0].durable_state_hash())
        ));
        ops += 180;
    }

    // =========================================================================
    // Phase 7 (`#9991` Round-4): Healthy multi-pool marker windowing gated by
    //          `!has_active_decommission_or_rebalance`, proportional distributed
    //          window sizing (`32` -> `64` -> `96` keys), and parallel
    //          suspended-bucket null-version lock checks.
    // =========================================================================
    {
        let rng = root_rng.fork("phase7-multipool-windowing-and-parallel-null-lock");

        // 7a. Proportional distributed window sizing (`32` single-pool, `64` on 2 pools, `96` on 3+ pools).
        let sizing_ok = distributed_min_window_keys(1) == 32
            && distributed_min_window_keys(2) == 64
            && distributed_min_window_keys(3) == 96
            && distributed_min_window_keys(5) == 96;

        let batch_192: Vec<SimObjectToDelete> = (0..192)
            .map(|i| SimObjectToDelete {
                object_name: format!("scale/k-{i:03}"),
                ..Default::default()
            })
            .collect();
        let w_1pool = delete_lock_windows_for_pools(batch_192.clone(), true, 1, false, false);
        let w_2pool = delete_lock_windows_for_pools(batch_192.clone(), true, 2, false, false);
        let w_3pool = delete_lock_windows_for_pools(batch_192.clone(), true, 3, false, false);
        let w_4pool = delete_lock_windows_for_pools(batch_192, true, 4, false, false);
        let proportional_windows_ok = w_1pool.len() == 4
            && w_1pool.iter().all(|w| w.len() == 48)
            && w_2pool.len() == 3
            && w_2pool.iter().all(|w| w.len() == 64)
            && w_3pool.len() == 2
            && w_3pool.iter().all(|w| w.len() == 96)
            && w_4pool.len() == 2
            && w_4pool.iter().all(|w| w.len() == 96);

        // 7b. Healthy multi-pool marker windowing (`single_pool: false, pool_count: 2`,
        //     `has_active_decommission_or_rebalance: false`) enables multiple windows,
        //     whereas active decommission/rebalance gates marker windowing to 1 window.
        let store =
            SimBulkDeleteStore::new(topology, clock.clone(), rng.fork("multipool-store"), 0, 0);
        let mp_bucket = "multipool-marker-windowing";
        store.create_bucket(mp_bucket, BucketVersioningMode::Enabled);
        let mut mp_healthy_batch = Vec::with_capacity(128);
        for i in 0..128 {
            let k = format!("mp-healthy-{i:03}");
            store
                .put_object(mp_bucket, &k, b"mp-body", false, false)
                .await
                .expect("seed healthy multipool");
            mp_healthy_batch.push(SimObjectToDelete {
                object_name: k,
                ..Default::default()
            });
        }
        let (_, mp_healthy_errs, _) = store
            .delete_objects(
                mp_bucket,
                mp_healthy_batch,
                BulkDeleteOptions {
                    single_pool: false,
                    pool_count: 2,
                    has_active_decommission_or_rebalance: false,
                    distributed: true,
                    ..Default::default()
                },
            )
            .await;
        let healthy_multipool_windowed =
            mp_healthy_errs.iter().all(Option::is_none) && store.last_planned_window_count() == 2;

        let mut mp_decomm_batch = Vec::with_capacity(128);
        for i in 0..128 {
            let k = format!("mp-decomm-{i:03}");
            store
                .put_object(mp_bucket, &k, b"mp-decomm", false, false)
                .await
                .expect("seed decomm multipool");
            mp_decomm_batch.push(SimObjectToDelete {
                object_name: k,
                ..Default::default()
            });
        }
        let (_, mp_decomm_errs, _) = store
            .delete_objects(
                mp_bucket,
                mp_decomm_batch,
                BulkDeleteOptions {
                    single_pool: false,
                    pool_count: 2,
                    has_active_decommission_or_rebalance: true,
                    distributed: true,
                    ..Default::default()
                },
            )
            .await;
        let active_decomm_gated_to_single_window =
            mp_decomm_errs.iter().all(Option::is_none) && store.last_planned_window_count() == 1;

        // 7c. Parallel suspended-bucket null-version lock checks:
        //     32 keys with `read_latency_ms = 10` complete in 2 parallel waves (`20ms`,
        //     `peak_null_lock_checks == 16`), and block a WORM-locked `"null"` version
        //     underneath a newer non-null `v1` with `AccessDenied` while leaving `v1`
        //     and `null` intact.
        let susp_store = SimBulkDeleteStore::new(
            topology,
            clock.clone(),
            rng.fork("susp-parallel-store"),
            10,
            0,
        );
        let susp_bucket = "susp-parallel-null-lock";
        susp_store.create_bucket(susp_bucket, BucketVersioningMode::Suspended);
        let mut susp_batch = Vec::with_capacity(32);
        let locked_key = "susp-obj-000";
        let unlocked_with_v1 = "susp-obj-001";
        let locked_null_v = susp_store
            .put_object(susp_bucket, locked_key, b"locked-null-body", true, false)
            .await
            .expect("seed locked null");
        assert!(locked_null_v.version_id.is_none());
        let unlocked_null_v = susp_store
            .put_object(
                susp_bucket,
                unlocked_with_v1,
                b"unlocked-null-body",
                false,
                false,
            )
            .await
            .expect("seed unlocked null");
        assert!(unlocked_null_v.version_id.is_none());

        // Put newer non-null versions on top of both keys in Enabled mode, then switch back to Suspended.
        susp_store.set_bucket_versioning(susp_bucket, BucketVersioningMode::Enabled);
        let top_v1_locked = susp_store
            .put_object(
                susp_bucket,
                locked_key,
                b"newer-v1-over-locked",
                false,
                false,
            )
            .await
            .expect("seed newer v1 over locked null");
        let top_v1_unlocked = susp_store
            .put_object(
                susp_bucket,
                unlocked_with_v1,
                b"newer-v1-over-unlocked",
                false,
                false,
            )
            .await
            .expect("seed newer v1 over unlocked null");
        susp_store.set_bucket_versioning(susp_bucket, BucketVersioningMode::Suspended);

        susp_batch.push(SimObjectToDelete {
            object_name: locked_key.to_string(),
            ..Default::default()
        });
        susp_batch.push(SimObjectToDelete {
            object_name: unlocked_with_v1.to_string(),
            ..Default::default()
        });
        for i in 2..32 {
            let k = format!("susp-obj-{i:03}");
            susp_store
                .put_object(susp_bucket, &k, b"susp-null-body", false, false)
                .await
                .expect("seed susp");
            susp_batch.push(SimObjectToDelete {
                object_name: k,
                ..Default::default()
            });
        }

        let budget = Arc::new(BulkDeleteIoBudget::default());
        let t0 = clock.now_instant().as_millis();
        let (susp_del, susp_errs, _) = susp_store
            .delete_objects(
                susp_bucket,
                susp_batch,
                BulkDeleteOptions {
                    single_pool: false,
                    pool_count: 2,
                    has_active_decommission_or_rebalance: false,
                    distributed: true,
                    bulk_delete_io_budget: Some(Arc::clone(&budget)),
                    ..Default::default()
                },
            )
            .await;
        let susp_elapsed_ms = clock.now_instant().as_millis().saturating_sub(t0);
        // 32 source reads (32 * 10ms = 320ms) + 2 parallel waves of 16 null-lock checks
        // (2 * 10ms = 20ms) = 340ms, far below sequential 320 + 320 = 640ms, with peak == 16.
        let parallel_checks_ok = susp_store.peak_null_lock_checks() == BULK_DELETE_SOURCE_READS
            && susp_store.total_null_lock_checks() == 32
            && susp_elapsed_ms <= 400;

        let locked_null_blocked = susp_errs[0] == Some(BulkDeleteError::AccessDenied)
            && susp_errs[1..].iter().all(Option::is_none)
            && susp_del[1].delete_marker
            && susp_del[1].delete_marker_version_id == Some(Uuid::nil());

        let locked_hist = susp_store
            .read_quorum_history(susp_bucket, locked_key)
            .await
            .expect("read locked")
            .expect("exists");
        let locked_preserved = locked_hist.versions.len() == 2
            && locked_hist
                .find_version(None)
                .is_some_and(|v| v.worm_locked)
            && locked_hist.latest().and_then(|v| v.version_id) == top_v1_locked.version_id;

        let unlocked_hist = susp_store
            .read_quorum_history(susp_bucket, unlocked_with_v1)
            .await
            .expect("read unlocked")
            .expect("exists");
        let unlocked_replaced_with_null_dm = unlocked_hist.versions.len() == 2
            && unlocked_hist
                .versions
                .iter()
                .any(|v| v.version_id == top_v1_unlocked.version_id)
            && unlocked_hist
                .latest()
                .is_some_and(|v| v.is_delete_marker && v.version_id.is_none_or(|id| id.is_nil()));

        let ok = sizing_ok
            && proportional_windows_ok
            && healthy_multipool_windowed
            && active_decomm_gated_to_single_window
            && parallel_checks_ok
            && locked_null_blocked
            && locked_preserved
            && unlocked_replaced_with_null_dm;

        probes.always(
            "bulk_delete.healthy_multipool_windowing_and_proportional_sizing",
            sizing_ok
                && proportional_windows_ok
                && healthy_multipool_windowed
                && active_decomm_gated_to_single_window,
            json!({
                "sizing_ok": sizing_ok,
                "proportional_windows_ok": proportional_windows_ok,
                "healthy_multipool_windowed": healthy_multipool_windowed,
                "active_decomm_gated_to_single_window": active_decomm_gated_to_single_window,
            }),
        );
        probes.always(
            "bulk_delete.parallel_suspended_null_lock_checks",
            parallel_checks_ok
                && locked_null_blocked
                && locked_preserved
                && unlocked_replaced_with_null_dm,
            json!({
                "peak_null_lock_checks": susp_store.peak_null_lock_checks(),
                "total_null_lock_checks": susp_store.total_null_lock_checks(),
                "susp_elapsed_ms": susp_elapsed_ms,
                "locked_null_blocked": locked_null_blocked,
                "locked_preserved": locked_preserved,
                "unlocked_replaced_with_null_dm": unlocked_replaced_with_null_dm,
            }),
        );
        if ok {
            probes.reachable(
                "bulk_delete.multipool_marker_windowing_enabled",
                json!({"w_2pool": 3, "w_3pool": 2}),
            );
            probes.reachable(
                "bulk_delete.suspended_null_lock_blocked_worm",
                json!({"peak_null_lock_checks": susp_store.peak_null_lock_checks()}),
            );
        } else {
            oracle.record_violation(
                "bulk_delete_multipool_and_parallel_null_lock",
                mp_bucket,
                "multi-pool windowing, proportional sizing, or parallel suspended null lock checks failed",
            );
        }
        trace.push(format!(
            "bd_p7:ok={ok}:peak_null={}:elapsed_ms={susp_elapsed_ms}",
            susp_store.peak_null_lock_checks()
        ));
        ops += 288;
    }

    // =========================================================================
    // Phase 8 (`#9991` Round-4): Bounded-budget batched prepared-delete RPCs
    //          (`TryPublishPreparedBatch` / `TryFinishAndFinalizePreparedBatch`)
    //          with automatic legacy fallback on mixed-version peers.
    // =========================================================================
    {
        let rng = root_rng.fork("phase8-batched-prepared-delete-rpcs");
        let rpc_topo = TopologyKind::ThreeByTwo.spec(); // 3 nodes x 2 drives = 6 drives, W = 4
        let net = SimNetwork::new(clock.clone(), rng.fork("net"));

        let make_entries =
            |count: usize, worm_idx: Option<usize>, tag: &str| -> Vec<PreparedPublishEntry> {
                (0..count)
                    .map(|i| {
                        let phys = format!("prep-{tag}-{i:03}");
                        let mut hist = ObjectVersionHistory {
                            logical_name: phys.clone(),
                            next_seq: 2,
                            versions: vec![StoredVersion {
                                version_id: Some(Uuid::nil()),
                                seq: 2,
                                mod_time_secs: 200 + i as i64,
                                data_dir: None,
                                is_delete_marker: true,
                                worm_locked: false,
                                etag: String::new(),
                                payload: Vec::new(),
                            }],
                        };
                        if worm_idx == Some(i) {
                            hist.versions[0].worm_locked = true;
                        }
                        PreparedPublishEntry {
                            entry_id: i,
                            physical_key: phys,
                            logical_name: format!("prep-{tag}-{i:03}"),
                            worm_locked: worm_idx == Some(i),
                            new_history: hist,
                        }
                    })
                    .collect()
            };

        // 8a. All-modern 3x2 cluster with 48 entries across 3 bounded chunks of 16.
        let mut modern_peers = Vec::new();
        let mut modern_counts = Vec::new();
        let mut modern_disks = Vec::new();
        for node_idx in 0..rpc_topo.nodes {
            let peer_id = format!("bd-modern-n{node_idx}");
            let disks: Vec<SimDiskIo> = (0..rpc_topo.drives_per_node)
                .map(|d| {
                    SimDiskIo::new(
                        format!("{peer_id}-d{d}"),
                        rng.fork(&format!("mod-{node_idx}-{d}")),
                    )
                })
                .collect();
            let counts = Arc::new(Mutex::new(BTreeMap::new()));
            net.register(
                peer_id.clone(),
                Arc::new(PreparedDeletePeer {
                    disks: disks.clone(),
                    legacy_only: false,
                    method_counts: Arc::clone(&counts),
                }),
            );
            modern_peers.push(peer_id);
            modern_counts.push(counts);
            modern_disks.extend(disks);
        }

        let modern_budget = Arc::new(BulkDeleteIoBudget::default());
        let modern_entries = make_entries(48, None, "mod");
        let modern_errs = dispatch_prepared_delete_batch(
            &net,
            &PreparedBatchDispatchTarget {
                peers: &modern_peers,
                drives_per_peer: rpc_topo.drives_per_node,
                write_quorum: rpc_topo.write_quorum,
                io_budget: &modern_budget,
                pool_index: 0,
                set_index: 0,
            },
            "prep-modern-bucket",
            rng.gen_uuid_v4(),
            &modern_entries,
        )
        .await;

        let modern_set_io = modern_budget.for_set(0, 0);
        let modern_batch_rpcs_ok = modern_errs.iter().all(Option::is_none)
            && modern_set_io.peak_journals() > 0
            && modern_set_io.peak_journals() <= BULK_DELETE_JOURNAL_PUBLICATIONS
            && modern_counts.iter().all(|c| {
                let m = c.lock().expect("counts");
                m.get(METHOD_TRY_PUBLISH_PREPARED_BATCH)
                    .copied()
                    .unwrap_or(0)
                    == 3
                    && m.get(METHOD_TRY_FINISH_AND_FINALIZE_PREPARED_BATCH)
                        .copied()
                        .unwrap_or(0)
                        == 3
                    && m.get(METHOD_TRY_PUBLISH_PREPARED_LEGACY)
                        .copied()
                        .unwrap_or(0)
                        == 0
                    && m.get(METHOD_TRY_FINISH_AND_FINALIZE_PREPARED_LEGACY)
                        .copied()
                        .unwrap_or(0)
                        == 0
            });
        for disk in &modern_disks {
            disk.crash_and_reboot();
        }
        let mut modern_durable_ok = true;
        for disk in &modern_disks {
            for e in &modern_entries {
                if read_history_from_disk(disk, "prep-modern-bucket", &e.physical_key)
                    .await
                    .is_none()
                {
                    modern_durable_ok = false;
                }
            }
        }

        // 8b. Mixed-version 3x2 cluster: `n0`, `n1` modern; `n2` legacy (`legacy_only = true`).
        //     32 entries (with entry 5 WORM-locked -> `AccessDenied` without poisoning siblings).
        let mut mixed_peers = Vec::new();
        let mut mixed_counts = Vec::new();
        let mut mixed_disks = Vec::new();
        for node_idx in 0..rpc_topo.nodes {
            let peer_id = format!("bd-mixed-n{node_idx}");
            let disks: Vec<SimDiskIo> = (0..rpc_topo.drives_per_node)
                .map(|d| {
                    SimDiskIo::new(
                        format!("{peer_id}-d{d}"),
                        rng.fork(&format!("mix-{node_idx}-{d}")),
                    )
                })
                .collect();
            let counts = Arc::new(Mutex::new(BTreeMap::new()));
            net.register(
                peer_id.clone(),
                Arc::new(PreparedDeletePeer {
                    disks: disks.clone(),
                    legacy_only: node_idx == 2,
                    method_counts: Arc::clone(&counts),
                }),
            );
            mixed_peers.push(peer_id);
            mixed_counts.push(counts);
            mixed_disks.extend(disks);
        }

        let mixed_budget = Arc::new(BulkDeleteIoBudget::default());
        let mixed_entries = make_entries(32, Some(5), "mix");
        let mixed_errs = dispatch_prepared_delete_batch(
            &net,
            &PreparedBatchDispatchTarget {
                peers: &mixed_peers,
                drives_per_peer: rpc_topo.drives_per_node,
                write_quorum: rpc_topo.write_quorum,
                io_budget: &mixed_budget,
                pool_index: 0,
                set_index: 1,
            },
            "prep-mixed-bucket",
            rng.gen_uuid_v4(),
            &mixed_entries,
        )
        .await;

        let mixed_errs_ok = mixed_errs.iter().enumerate().all(|(i, err)| {
            if i == 5 {
                *err == Some(BulkDeleteError::AccessDenied)
            } else {
                err.is_none()
            }
        });

        let n0_batch_only = {
            let m = mixed_counts[0].lock().expect("n0 counts");
            m.get(METHOD_TRY_PUBLISH_PREPARED_BATCH)
                .copied()
                .unwrap_or(0)
                == 2
                && m.get(METHOD_TRY_FINISH_AND_FINALIZE_PREPARED_BATCH)
                    .copied()
                    .unwrap_or(0)
                    == 2
                && m.get(METHOD_TRY_PUBLISH_PREPARED_LEGACY)
                    .copied()
                    .unwrap_or(0)
                    == 0
        };
        let n2_legacy_fallback_ok = {
            let m = mixed_counts[2].lock().expect("n2 counts");
            // Only the first chunk probes `TryPublishPreparedBatch`; after unsupported
            // response, chunk 2 and finalize go straight to legacy RPCs!
            m.get(METHOD_TRY_PUBLISH_PREPARED_BATCH)
                .copied()
                .unwrap_or(0)
                == 1
                && m.get(METHOD_TRY_FINISH_AND_FINALIZE_PREPARED_BATCH)
                    .copied()
                    .unwrap_or(0)
                    == 0
                && m.get(METHOD_TRY_PUBLISH_PREPARED_LEGACY)
                    .copied()
                    .unwrap_or(0)
                    == 32
                && m.get(METHOD_TRY_FINISH_AND_FINALIZE_PREPARED_LEGACY)
                    .copied()
                    .unwrap_or(0)
                    == 32
        };

        for disk in &mixed_disks {
            disk.crash_and_reboot();
        }
        let mut mixed_durable_ok = true;
        for disk in &mixed_disks {
            for (i, e) in mixed_entries.iter().enumerate() {
                let exists = read_history_from_disk(disk, "prep-mixed-bucket", &e.physical_key)
                    .await
                    .is_some();
                if (i == 5 && exists) || (i != 5 && !exists) {
                    mixed_durable_ok = false;
                }
            }
        }

        let ok = modern_batch_rpcs_ok
            && modern_durable_ok
            && mixed_errs_ok
            && n0_batch_only
            && n2_legacy_fallback_ok
            && mixed_durable_ok;

        probes.always(
            "bulk_delete.batched_prepared_delete_rpcs_with_legacy_fallback",
            ok,
            json!({
                "modern_batch_rpcs_ok": modern_batch_rpcs_ok,
                "modern_durable_ok": modern_durable_ok,
                "mixed_errs_ok": mixed_errs_ok,
                "n0_batch_only": n0_batch_only,
                "n2_legacy_fallback_ok": n2_legacy_fallback_ok,
                "mixed_durable_ok": mixed_durable_ok,
            }),
        );
        if ok {
            probes.reachable(
                "bulk_delete.prepared_batch_legacy_fallback_succeeded",
                json!({"modern_entries": 48, "mixed_entries": 32}),
            );
        } else {
            oracle.record_violation(
                "bulk_delete_batched_prepared_rpcs",
                "prep-mixed-bucket",
                "batched prepared-delete RPCs or legacy fallback violated durability/isolation",
            );
        }
        trace.push(format!(
            "bd_p8:ok={ok}:net_ev={}",
            net.trace_snapshot().len()
        ));
        ops += 80;
    }

    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_object_name_identity_and_dir_encoding_match_rustfs() {
        assert_eq!(encode_dir_object("dir/"), "dir__XLDIR__");
        assert_eq!(decode_dir_object("dir__XLDIR__"), "dir/");
        assert_eq!(object_name_disk_identity(r"a\b\\c", true), "a/b/c");
        assert_eq!(object_name_disk_identity(r"a\b", false), r"a\b");
    }

    #[test]
    fn delete_paths_independence_handles_linux_unicode_and_windows_reserved_names() {
        assert!(delete_paths_are_independent(
            [
                "Object",
                "object",
                "café",
                "prefix__XLDIR__",
                "prefix/item.txt"
            ]
            .into_iter(),
            false
        ));
        for bad in [
            ["Object", "object"],
            ["PARENT", "parent/child"],
            ["object", "NUL"],
            ["object", "COM1.txt"],
            ["object", "name."],
            ["object", "longna~1"],
            ["object", "café"],
        ] {
            assert!(
                !delete_paths_are_independent(bad.into_iter(), true),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn distributed_window_sizing_scales_proportionally_across_pools() {
        assert_eq!(distributed_min_window_keys(1), 32);
        assert_eq!(distributed_min_window_keys(2), 64);
        assert_eq!(distributed_min_window_keys(3), 96);
        assert_eq!(distributed_min_window_keys(6), 96);

        let batch: Vec<SimObjectToDelete> = (0..192)
            .map(|i| SimObjectToDelete {
                object_name: format!("obj-{i:03}"),
                ..Default::default()
            })
            .collect();
        assert_eq!(
            delete_lock_windows_for_pools(batch.clone(), true, 1, false, false).len(),
            4
        );
        assert_eq!(
            delete_lock_windows_for_pools(batch.clone(), true, 2, false, false).len(),
            3
        );
        assert_eq!(
            delete_lock_windows_for_pools(batch, true, 3, false, false).len(),
            2
        );
    }
}
