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

//! Deterministic crash-consistent disk I/O abstraction for RustFS.
//!
//! [`SimDiskIo`] explicitly separates the **volatile page cache** from the
//! **durable media layer** so that RustFS's write-temp -> `fsync_file` ->
//! `rename` -> `fsync_dir` durability protocol can be tested against abrupt
//! power loss ([`SimDiskIo::crash_and_reboot`]), torn writes, silent bitrot,
//! `ENOSPC`, and drive-offline faults.

use crate::clock::{Clock, SimClock};
use crate::rng::{RngSource, SimRng};
use async_trait::async_trait;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::Notify;

/// Workload traffic class scoped via [`with_io_class`] so [`SimDiskIo`] can
/// account foreground vs. background I/O contention without altering [`DiskIo`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IoClass {
    #[default]
    ForegroundRead,
    ForegroundWrite,
    ScannerUsage,
    ScannerLifecycle,
    ScannerBucketRepl,
    ScannerSiteRepl,
    ScannerBitrot,
    ScannerHeal,
    ScannerMrf,
}

impl IoClass {
    pub const fn is_foreground(self) -> bool {
        matches!(self, Self::ForegroundRead | Self::ForegroundWrite)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ForegroundRead => "fg_read",
            Self::ForegroundWrite => "fg_write",
            Self::ScannerUsage => "scanner_usage",
            Self::ScannerLifecycle => "scanner_lifecycle",
            Self::ScannerBucketRepl => "scanner_bucket_repl",
            Self::ScannerSiteRepl => "scanner_site_repl",
            Self::ScannerBitrot => "scanner_bitrot",
            Self::ScannerHeal => "scanner_heal",
            Self::ScannerMrf => "scanner_mrf",
        }
    }
}

tokio::task_local! {
    static CURRENT_IO_CLASS: IoClass;
}

/// Run an async operation under a specific [`IoClass`] for [`SimDiskIo`] latency
/// and budget attribution.
pub async fn with_io_class<F: std::future::Future>(class: IoClass, fut: F) -> F::Output {
    CURRENT_IO_CLASS.scope(class, fut).await
}

/// Return the active [`IoClass`] for the current Tokio task (defaults to `ForegroundRead`).
pub fn current_io_class() -> IoClass {
    CURRENT_IO_CLASS
        .try_with(|c| *c)
        .unwrap_or(IoClass::ForegroundRead)
}

/// Physical disk media profile for virtual I/O latency and saturation modeling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiskMediaClass {
    Rotational,
    Flash,
}

/// Optional deterministic performance & queue-contention profile for [`SimDiskIo`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskPerfConfig {
    pub media: DiskMediaClass,
    pub base_read_latency_us: u64,
    pub base_write_latency_us: u64,
    pub base_fsync_latency_us: u64,
    pub base_list_latency_us: u64,
    pub max_iops: u64,
    pub max_bytes_per_sec: u64,
    /// Dynamic slowdown multiplier (1 = healthy, >1 = gray-failure slow disk).
    pub gray_slowdown_factor: u32,
    /// When true, foreground requests get priority admission ahead of queued background ops.
    pub fg_priority_queue: bool,
}

impl DiskPerfConfig {
    /// Typical spinning HDD profile (seek-bound IOPS and ~150 MiB/s sequential throughput).
    pub fn hdd_default() -> Self {
        Self {
            media: DiskMediaClass::Rotational,
            base_read_latency_us: 3_500,
            base_write_latency_us: 4_500,
            base_fsync_latency_us: 6_000,
            base_list_latency_us: 2_000,
            max_iops: 200,
            max_bytes_per_sec: 150 * 1024 * 1024,
            gray_slowdown_factor: 1,
            fg_priority_queue: true,
        }
    }

    /// Typical NVMe/Flash SSD profile (low microsecond latency, high IOPS & bandwidth).
    pub fn flash_default() -> Self {
        Self {
            media: DiskMediaClass::Flash,
            base_read_latency_us: 120,
            base_write_latency_us: 180,
            base_fsync_latency_us: 300,
            base_list_latency_us: 90,
            max_iops: 15_000,
            max_bytes_per_sec: 1_500 * 1024 * 1024,
            gray_slowdown_factor: 1,
            fg_priority_queue: true,
        }
    }
}

/// Deterministic per-drive I/O telemetry captured by [`SimDiskIo`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskIoMetrics {
    pub fg_read_latencies_ns: Vec<u64>,
    pub fg_write_latencies_ns: Vec<u64>,
    pub ops_by_class: BTreeMap<String, u64>,
    pub bytes_by_class: BTreeMap<String, u64>,
    pub fg_ops_total: u64,
    pub fg_bytes_total: u64,
    pub bg_ops_total: u64,
    pub bg_bytes_total: u64,
    pub bg_window_peak_iops: u64,
    pub bg_window_peak_bytes_per_sec: u64,
    pub fg_queue_wait_ns_total: u64,
    pub busy_ns_total: u64,
}

#[derive(Clone, Copy, Debug)]
enum DiskOpKind {
    Read,
    Write,
    Fsync,
    List,
    Meta,
}

/// Unified disk I/O errors modeled after RustFS's `ecstore::disk::DiskError`.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum DiskError {
    #[error("file or directory not found: {0}")]
    NotFound(String),
    #[error("disk is offline")]
    Offline,
    #[error("no space left on device (ENOSPC)")]
    NoSpace,
    #[error("injected I/O error: {0}")]
    Io(String),
    #[error("invalid path: {0}")]
    InvalidPath(String),
    #[error("already exists: {0}")]
    AlreadyExists(String),
}

/// Basic file metadata returned by [`DiskIo::stat`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileStat {
    pub size: u64,
    pub is_dir: bool,
}

/// Unified disk I/O trait replacing direct `tokio::fs` / `std::fs` calls in
/// RustFS's `LocalDisk`.
#[async_trait]
pub trait DiskIo: Send + Sync + std::fmt::Debug {
    async fn create_dir_all(&self, path: &str) -> Result<(), DiskError>;
    async fn write_file(&self, path: &str, data: Bytes) -> Result<(), DiskError>;
    async fn read_file(&self, path: &str) -> Result<Bytes, DiskError>;
    async fn rename(&self, from: &str, to: &str) -> Result<(), DiskError>;
    async fn remove_file(&self, path: &str) -> Result<(), DiskError>;
    async fn remove_dir_all(&self, path: &str) -> Result<(), DiskError>;
    async fn fsync_file(&self, path: &str) -> Result<(), DiskError>;
    async fn fsync_dir(&self, path: &str) -> Result<(), DiskError>;
    async fn list_dir(&self, path: &str) -> Result<Vec<String>, DiskError>;
    async fn stat(&self, path: &str) -> Result<FileStat, DiskError>;
}

/// Production [`DiskIo`] backed by `tokio::fs` rooted at a drive mount path.
#[derive(Clone, Debug)]
pub struct RealDiskIo {
    root: PathBuf,
}

impl RealDiskIo {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn resolve(&self, rel: &str) -> Result<PathBuf, DiskError> {
        let cleaned = normalize_path(rel)?;
        if cleaned.is_empty() {
            return Ok(self.root.clone());
        }
        Ok(self.root.join(cleaned))
    }
}

fn map_io_err(path: &str, err: std::io::Error) -> DiskError {
    match err.kind() {
        std::io::ErrorKind::NotFound => DiskError::NotFound(path.to_string()),
        std::io::ErrorKind::AlreadyExists => DiskError::AlreadyExists(path.to_string()),
        std::io::ErrorKind::StorageFull => DiskError::NoSpace,
        _ => DiskError::Io(err.to_string()),
    }
}

#[async_trait]
impl DiskIo for RealDiskIo {
    async fn create_dir_all(&self, path: &str) -> Result<(), DiskError> {
        let full = self.resolve(path)?;
        tokio::fs::create_dir_all(&full)
            .await
            .map_err(|e| map_io_err(path, e))
    }

    async fn write_file(&self, path: &str, data: Bytes) -> Result<(), DiskError> {
        let full = self.resolve(path)?;
        if let Some(parent) = full.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| map_io_err(path, e))?;
        }
        tokio::fs::write(&full, &data)
            .await
            .map_err(|e| map_io_err(path, e))
    }

    async fn read_file(&self, path: &str) -> Result<Bytes, DiskError> {
        let full = self.resolve(path)?;
        let bytes = tokio::fs::read(&full)
            .await
            .map_err(|e| map_io_err(path, e))?;
        Ok(Bytes::from(bytes))
    }

    async fn rename(&self, from: &str, to: &str) -> Result<(), DiskError> {
        let src = self.resolve(from)?;
        let dst = self.resolve(to)?;
        if let Some(parent) = dst.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| map_io_err(to, e))?;
        }
        tokio::fs::rename(&src, &dst)
            .await
            .map_err(|e| map_io_err(from, e))
    }

    async fn remove_file(&self, path: &str) -> Result<(), DiskError> {
        let full = self.resolve(path)?;
        tokio::fs::remove_file(&full)
            .await
            .map_err(|e| map_io_err(path, e))
    }

    async fn remove_dir_all(&self, path: &str) -> Result<(), DiskError> {
        let full = self.resolve(path)?;
        tokio::fs::remove_dir_all(&full)
            .await
            .map_err(|e| map_io_err(path, e))
    }

    async fn fsync_file(&self, path: &str) -> Result<(), DiskError> {
        let full = self.resolve(path)?;
        let file = tokio::fs::OpenOptions::new()
            .read(true)
            .open(&full)
            .await
            .map_err(|e| map_io_err(path, e))?;
        file.sync_all().await.map_err(|e| map_io_err(path, e))
    }

    async fn fsync_dir(&self, path: &str) -> Result<(), DiskError> {
        let full = self.resolve(path)?;
        let dir = tokio::fs::File::open(&full)
            .await
            .map_err(|e| map_io_err(path, e))?;
        dir.sync_all().await.map_err(|e| map_io_err(path, e))
    }

    async fn list_dir(&self, path: &str) -> Result<Vec<String>, DiskError> {
        let full = self.resolve(path)?;
        let mut entries = tokio::fs::read_dir(&full)
            .await
            .map_err(|e| map_io_err(path, e))?;
        let mut out = Vec::new();
        while let Some(entry) = entries
            .next_entry()
            .await
            .map_err(|e| map_io_err(path, e))?
        {
            if let Some(name) = entry.file_name().to_str() {
                out.push(name.to_string());
            }
        }
        out.sort();
        Ok(out)
    }

    async fn stat(&self, path: &str) -> Result<FileStat, DiskError> {
        let full = self.resolve(path)?;
        let meta = tokio::fs::metadata(&full)
            .await
            .map_err(|e| map_io_err(path, e))?;
        Ok(FileStat {
            size: meta.len(),
            is_dir: meta.is_dir(),
        })
    }
}

/// OS page / filesystem block granularity (4 KiB) used by ALICE dirty-block
/// subset persistence on simulated power loss.
pub const ALICE_BLOCK_SIZE: usize = 4096;

/// Hardware sector granularity (512 B) used by ALICE mid-block sector-tear
/// persistence on simulated power loss.
pub const ALICE_SECTOR_SIZE: usize = 512;

/// Power-loss persistence model applied by [`SimDiskIo::crash_and_reboot`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrashSemantics {
    /// Classic binary drop-all model: every un-`fsync`ed file write and
    /// un-`fsync_dir`ed directory mutation is discarded cleanly on reboot.
    #[default]
    CleanUnfsyncedDrop,
    /// ALICE / CrashMonkey (Pillai et al., OSDI '14; Mohan et al., OSDI '18)
    /// power-loss model: already-`fsync`ed inodes and directory entries remain
    /// 100% intact, while un-`fsync`ed dirty files and un-`fsync_dir`ed leaf
    /// directory entries deterministically (via [`SimRng`]) persist an
    /// out-of-order subset of dirty 4 KiB blocks, 512-byte sector-torn
    /// prefixes, zero-filled delayed-allocation extents, or zero-length
    /// metadata-only inodes. A completed background writeback can also survive intact.
    DirtySubsetAndSectorTear,
}

/// Fault injection parameters for a simulated drive.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DiskFaultConfig {
    /// Drive completely unreachable (`DiskError::Offline`).
    pub offline: bool,
    /// Optional byte quota; writes exceeding this fail with `DiskError::NoSpace`.
    pub capacity_bytes: Option<u64>,
    /// Probability `[0.0, 1.0]` of an injected write I/O error.
    pub write_error_prob: f64,
    /// Probability `[0.0, 1.0]` of an injected read I/O error.
    pub read_error_prob: f64,
    /// Probability `[0.0, 1.0]` that a write tears (persists only a prefix) before returning `Io`.
    pub torn_write_prob: f64,
    /// Power-loss crash persistence model (defaults to [`CrashSemantics::CleanUnfsyncedDrop`]).
    #[serde(default)]
    pub crash_semantics: CrashSemantics,
}

/// Inode tracked separately from directory entries so file bytes and names
/// become durable at different barriers.
///
/// - [`DiskIo::fsync_file`] copies `volatile_data` into `durable_data`, clears
///   `dirty_data`, and does not publish the directory entry.
/// - [`DiskIo::fsync_dir`] publishes ONLY this single directory's child names
///   (`volatile_children` -> `durable_children`). It does **not** flush dirty
///   file bytes and does **not** implicitly fsync ancestor directories.
#[derive(Clone, Debug)]
struct Inode {
    is_dir: bool,
    volatile_data: Bytes,
    durable_data: Option<Bytes>,
    dirty_data: bool,
    volatile_children: BTreeMap<String, u64>,
    durable_children: BTreeMap<String, u64>,
}

impl Inode {
    fn file() -> Self {
        Self {
            is_dir: false,
            volatile_data: Bytes::new(),
            durable_data: None,
            dirty_data: true,
            volatile_children: BTreeMap::new(),
            durable_children: BTreeMap::new(),
        }
    }

    fn dir() -> Self {
        Self {
            is_dir: true,
            volatile_data: Bytes::new(),
            durable_data: None,
            dirty_data: false,
            volatile_children: BTreeMap::new(),
            durable_children: BTreeMap::new(),
        }
    }
}

#[derive(Debug)]
struct SimDiskInner {
    id: String,
    inodes: BTreeMap<u64, Inode>,
    next_inode: u64,
    root: u64,
    faults: DiskFaultConfig,
    /// Total power-loss crashes simulated on this drive.
    crash_count: u64,
    /// Optional virtual performance & queue-contention profile.
    perf: Option<DiskPerfConfig>,
    /// True while a single physical I/O operation occupies the simulated drive head.
    head_busy: bool,
    /// Virtual nanosecond instant when the currently active physical I/O finishes.
    head_busy_until_ns: u64,
    /// Monotonic ticket allocator for deterministic FIFO ordering within priority classes.
    next_ticket: u64,
    /// Waiting foreground I/O requests `(ticket, notify)`.
    fg_waiters: VecDeque<(u64, Arc<Notify>)>,
    /// Waiting background (or unprioritized) I/O requests `(ticket, notify)`.
    bg_waiters: VecDeque<(u64, Arc<Notify>)>,
    /// Per-virtual-second background `(ops, bytes)` buckets for sliding peak tracking.
    bg_sec_buckets: BTreeMap<u64, (u64, u64)>,
    /// Collected deterministic latency & I/O class metrics.
    metrics: DiskIoMetrics,
}

impl SimDiskInner {
    fn empty(id: String) -> Self {
        let root = 1;
        let mut inodes = BTreeMap::new();
        inodes.insert(root, Inode::dir());
        Self {
            id,
            inodes,
            next_inode: 2,
            root,
            faults: DiskFaultConfig::default(),
            crash_count: 0,
            perf: None,
            head_busy: false,
            head_busy_until_ns: 0,
            next_ticket: 1,
            fg_waiters: VecDeque::new(),
            bg_waiters: VecDeque::new(),
            bg_sec_buckets: BTreeMap::new(),
            metrics: DiskIoMetrics::default(),
        }
    }

    fn wake_next_waiter(&self) {
        if let Some((_, notify)) = self.fg_waiters.front().or_else(|| self.bg_waiters.front()) {
            notify.notify_one();
        }
    }

    fn check_can_ensure_dir(&self, path: &str) -> Result<(), DiskError> {
        let mut id = self.root;
        if path.is_empty() {
            return Ok(());
        }
        for part in path.split('/') {
            if let Some(child) = self
                .inodes
                .get(&id)
                .and_then(|inode| inode.volatile_children.get(part))
                .copied()
            {
                if !self.inodes.get(&child).is_some_and(|inode| inode.is_dir) {
                    return Err(DiskError::AlreadyExists(path.to_string()));
                }
                id = child;
            } else {
                break;
            }
        }
        Ok(())
    }

    fn alloc(&mut self, is_dir: bool) -> u64 {
        let id = self.next_inode;
        self.next_inode += 1;
        self.inodes
            .insert(id, if is_dir { Inode::dir() } else { Inode::file() });
        id
    }

    fn children(&self, id: u64, durable: bool) -> Option<&BTreeMap<String, u64>> {
        let inode = self.inodes.get(&id)?;
        Some(if durable {
            &inode.durable_children
        } else {
            &inode.volatile_children
        })
    }

    fn lookup(&self, path: &str, durable: bool) -> Option<u64> {
        let mut id = self.root;
        if path.is_empty() {
            return Some(id);
        }
        for part in path.split('/') {
            id = *self.children(id, durable)?.get(part)?;
        }
        Some(id)
    }

    fn ensure_online(&self) -> Result<(), DiskError> {
        if self.faults.offline {
            Err(DiskError::Offline)
        } else {
            Ok(())
        }
    }

    /// Create missing volatile directories along `path` and return the directory inode.
    fn ensure_volatile_dir(&mut self, path: &str) -> Result<u64, DiskError> {
        let mut id = self.root;
        if path.is_empty() {
            return Ok(id);
        }
        for part in path.split('/') {
            if let Some(child) = self
                .inodes
                .get(&id)
                .and_then(|inode| inode.volatile_children.get(part))
                .copied()
            {
                if !self.inodes.get(&child).is_some_and(|inode| inode.is_dir) {
                    return Err(DiskError::AlreadyExists(path.to_string()));
                }
                id = child;
            } else {
                let child = self.alloc(true);
                self.inodes
                    .get_mut(&id)
                    .expect("parent inode")
                    .volatile_children
                    .insert(part.to_string(), child);
                id = child;
            }
        }
        Ok(id)
    }

    fn total_volatile_bytes(&self) -> u64 {
        let mut seen = BTreeSet::new();
        let mut stack = vec![self.root];
        let mut total = 0u64;
        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }
            if let Some(inode) = self.inodes.get(&id) {
                if inode.is_dir {
                    stack.extend(inode.volatile_children.values().copied());
                } else {
                    total += inode.volatile_data.len() as u64;
                }
            }
        }
        total
    }

    fn crash_and_reboot_clean(&mut self) {
        for inode in self.inodes.values_mut() {
            inode.volatile_children = inode.durable_children.clone();
            if !inode.is_dir {
                inode.volatile_data = inode.durable_data.clone().unwrap_or_else(Bytes::new);
                inode.dirty_data = false;
            }
        }
        self.gc_unreachable();
        self.crash_count += 1;
    }

    fn crash_and_reboot_alice(&mut self, rng: &SimRng) {
        // 1. Track all inodes currently referenced by durable directory entries,
        //    plus all inodes still live in volatile directories so cross-directory
        //    POSIX `rename` never loses a durable file at both endpoints or
        //    aliases one inode ID across two paths.
        let mut claimed_inodes = BTreeSet::new();
        let mut volatile_live_inodes = BTreeSet::new();
        claimed_inodes.insert(self.root);
        volatile_live_inodes.insert(self.root);
        for inode in self.inodes.values() {
            if inode.is_dir {
                claimed_inodes.extend(inode.durable_children.values().copied());
                volatile_live_inodes.extend(inode.volatile_children.values().copied());
            }
        }

        let file_inodes: BTreeSet<u64> = self
            .inodes
            .iter()
            .filter_map(|(&id, inode)| (!inode.is_dir).then_some(id))
            .collect();

        let dir_ids: Vec<u64> = self
            .inodes
            .iter()
            .filter_map(|(&id, inode)| inode.is_dir.then_some(id))
            .collect();

        // 2. Reconstruct directory entries: all `fsync_dir`ed entries survive
        //    intact unless an un-fsynced `remove_file` flushed in background
        //    journal commit; un-fsynced leaf file creations/renames may also
        //    persist out-of-order before `fsync_dir`.
        for dir_id in dir_ids {
            let inode = self.inodes.get(&dir_id).expect("dir inode");
            if inode.volatile_children == inode.durable_children {
                continue;
            }
            let mut next_children = inode.durable_children.clone();

            let unlinked_names: Vec<String> = inode
                .durable_children
                .iter()
                .filter_map(|(name, &child_id)| {
                    let unlinked_everywhere = !inode.volatile_children.contains_key(name)
                        && !volatile_live_inodes.contains(&child_id)
                        && file_inodes.contains(&child_id);
                    unlinked_everywhere.then(|| name.clone())
                })
                .collect();
            for name in unlinked_names {
                if rng.gen_bool(0.5)
                    && let Some(old_id) = next_children.remove(&name)
                {
                    claimed_inodes.remove(&old_id);
                }
            }

            let dirty_entries: Vec<(String, u64)> = inode
                .volatile_children
                .iter()
                .filter_map(|(name, &vol_id)| {
                    let changed = inode.durable_children.get(name) != Some(&vol_id);
                    (changed && file_inodes.contains(&vol_id)).then(|| (name.clone(), vol_id))
                })
                .collect();
            for (name, vol_id) in dirty_entries {
                if !claimed_inodes.contains(&vol_id) && rng.gen_bool(0.5) {
                    if let Some(replaced_id) = next_children.insert(name, vol_id) {
                        claimed_inodes.remove(&replaced_id);
                    }
                    claimed_inodes.insert(vol_id);
                }
            }

            let inode_mut = self.inodes.get_mut(&dir_id).expect("dir inode");
            inode_mut.volatile_children = next_children.clone();
            inode_mut.durable_children = next_children;
        }

        // 3. Reconstruct file inodes: clean (`fsync_file`d) files remain 100%
        //    intact; dirty un-`fsync_file`d files undergo ALICE block/sector
        //    power-loss reconstruction and become the rebooted media state.
        for inode in self.inodes.values_mut() {
            if inode.is_dir {
                continue;
            }
            let post_crash = if inode.dirty_data {
                reconstruct_alice_dirty_file(inode.durable_data.as_ref(), &inode.volatile_data, rng)
            } else {
                inode.durable_data.clone().unwrap_or_else(Bytes::new)
            };
            inode.volatile_data = post_crash.clone();
            inode.durable_data = Some(post_crash);
            inode.dirty_data = false;
        }

        self.gc_unreachable();
        self.crash_count += 1;
    }

    fn gc_unreachable(&mut self) {
        let mut reachable = BTreeSet::new();
        let mut stack = vec![self.root];
        while let Some(id) = stack.pop() {
            if !reachable.insert(id) {
                continue;
            }
            if let Some(inode) = self.inodes.get(&id) {
                stack.extend(inode.volatile_children.values().copied());
            }
        }
        self.inodes.retain(|id, _| reachable.contains(id));
    }

    fn walk(
        &self,
        id: u64,
        prefix: &str,
        durable: bool,
        files: &mut Vec<(String, Bytes)>,
        dirs: &mut Vec<String>,
    ) {
        if let Some(inode) = self.inodes.get(&id)
            && inode.is_dir
        {
            dirs.push(prefix.to_string());
        }
        let Some(children) = self.children(id, durable) else {
            return;
        };
        for (name, child) in children {
            let path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            let Some(inode) = self.inodes.get(child) else {
                continue;
            };
            if inode.is_dir {
                self.walk(*child, &path, durable, files, dirs);
            } else {
                let data = if durable {
                    inode.durable_data.clone().unwrap_or_else(Bytes::new)
                } else {
                    inode.volatile_data.clone()
                };
                files.push((path, data));
            }
        }
    }
}

fn base_unflushed_buffer(durable: Option<&Bytes>, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    if let Some(old) = durable {
        let copy_len = old.len().min(len);
        out[..copy_len].copy_from_slice(&old[..copy_len]);
    }
    out
}

fn apply_sub_block_tear(out: &mut [u8], volatile: &Bytes, start: usize, end: usize, rng: &SimRng) {
    let blk_len = end - start;
    if blk_len == 0 {
        return;
    }
    let sectors = blk_len.div_ceil(ALICE_SECTOR_SIZE);
    if sectors >= 2 {
        // Persist 1..(sectors - 1) complete 512-byte sectors of this 4 KiB block.
        let kept_sectors = 1 + rng.gen_range_usize(sectors - 1);
        let tear_bytes = (kept_sectors * ALICE_SECTOR_SIZE).min(blk_len);
        out[start..start + tear_bytes].copy_from_slice(&volatile[start..start + tear_bytes]);
    } else if blk_len >= 2 {
        // Sub-sector file (2..=512 bytes, e.g. compact xl.meta): persist strict prefix.
        let cut = 1 + rng.gen_range_usize(blk_len - 1);
        out[start..start + cut].copy_from_slice(&volatile[start..start + cut]);
    }
}

/// Reconstruct post-power-loss bytes for an un-`fsync`ed dirty file inode under
/// [`CrashSemantics::DirtySubsetAndSectorTear`] (ALICE / CrashMonkey model).
fn reconstruct_alice_dirty_file(durable: Option<&Bytes>, volatile: &Bytes, rng: &SimRng) -> Bytes {
    if volatile.is_empty() {
        return if rng.gen_bool(0.5) {
            Bytes::new()
        } else {
            durable.cloned().unwrap_or_else(Bytes::new)
        };
    }

    match rng.gen_range_usize(5) {
        // Mode 0: Metadata-only zero-length inode (or prior durable revert on O_TRUNC overwrite).
        0 => match durable {
            Some(old) if rng.gen_bool(0.5) => old.clone(),
            _ => Bytes::new(),
        },

        // Mode 1: XFS / ext4 `data=writeback` delayed-allocation hazard —
        // `i_size = volatile.len()` committed before new data extents flushed,
        // exposing `0x00` null bytes (or prior durable prefix + `0x00` tail).
        1 => {
            let mut out = vec![0u8; volatile.len()];
            if let Some(old) = durable
                && rng.gen_bool(0.5)
            {
                let copy_len = old.len().min(volatile.len());
                out[..copy_len].copy_from_slice(&old[..copy_len]);
            }
            Bytes::from(out)
        }

        // Mode 2: Out-of-order 4 KiB (`ALICE_BLOCK_SIZE`) dirty page-cache subset.
        // Persists a deterministic non-empty proper subset of dirty 4 KiB blocks
        // while un-flushed blocks read back as `0x00` (or prior `durable` bytes).
        2 => {
            let len = volatile.len();
            let mut out = base_unflushed_buffer(durable, len);
            let num_blocks = len.div_ceil(ALICE_BLOCK_SIZE);
            if num_blocks >= 2 {
                let forced_flush = rng.gen_range_usize(num_blocks);
                let mut forced_drop = rng.gen_range_usize(num_blocks - 1);
                if forced_drop >= forced_flush {
                    forced_drop += 1;
                }
                for blk in 0..num_blocks {
                    let flush = if blk == forced_flush {
                        true
                    } else if blk == forced_drop {
                        false
                    } else {
                        rng.gen_bool(0.5)
                    };
                    if flush {
                        let start = blk * ALICE_BLOCK_SIZE;
                        let end = (start + ALICE_BLOCK_SIZE).min(len);
                        out[start..end].copy_from_slice(&volatile[start..end]);
                    }
                }
            } else {
                apply_sub_block_tear(&mut out, volatile, 0, len, rng);
            }
            Bytes::from(out)
        }

        // The complete dirty file can reach disk before an explicit fsync.
        4 => volatile.clone(),

        // Mode 3: 512-byte (`ALICE_SECTOR_SIZE`) hardware sector tear inside a
        // 4 KiB block during power loss mid-program.
        _ => {
            let len = volatile.len();
            let mut out = base_unflushed_buffer(durable, len);
            let num_blocks = len.div_ceil(ALICE_BLOCK_SIZE);
            let tear_blk = rng.gen_range_usize(num_blocks);
            for blk in 0..num_blocks {
                let start = blk * ALICE_BLOCK_SIZE;
                let end = (start + ALICE_BLOCK_SIZE).min(len);
                if blk == tear_blk {
                    apply_sub_block_tear(&mut out, volatile, start, end, rng);
                } else if rng.gen_bool(0.5) {
                    out[start..end].copy_from_slice(&volatile[start..end]);
                }
            }
            Bytes::from(out)
        }
    }
}

fn compute_service_ns(perf: &DiskPerfConfig, kind: DiskOpKind, bytes: u64) -> u64 {
    let base_us = match kind {
        DiskOpKind::Read => perf.base_read_latency_us,
        DiskOpKind::Write => perf.base_write_latency_us,
        DiskOpKind::Fsync => perf.base_fsync_latency_us,
        DiskOpKind::List => perf.base_list_latency_us,
        DiskOpKind::Meta => perf.base_read_latency_us / 2,
    };
    let xfer_ns = if bytes > 0 && perf.max_bytes_per_sec > 0 {
        (u128::from(bytes) * 1_000_000_000u128 / u128::from(perf.max_bytes_per_sec))
            .min(u128::from(u64::MAX)) as u64
    } else {
        0
    };
    let iops_ns = 1_000_000_000u64.checked_div(perf.max_iops).unwrap_or(0);
    let slowdown = u64::from(perf.gray_slowdown_factor.max(1));
    base_us
        .saturating_mul(1_000)
        .saturating_add(xfer_ns)
        .max(iops_ns)
        .saturating_mul(slowdown)
}

struct QueueTicketGuard {
    inner: Arc<Mutex<SimDiskInner>>,
    ticket: u64,
    in_fg_queue: bool,
    claimed: bool,
}

impl Drop for QueueTicketGuard {
    fn drop(&mut self) {
        if self.claimed {
            return;
        }
        if let Ok(mut inner) = self.inner.lock() {
            if self.in_fg_queue {
                inner.fg_waiters.retain(|(t, _)| *t != self.ticket);
            } else {
                inner.bg_waiters.retain(|(t, _)| *t != self.ticket);
            }
            if !inner.head_busy {
                inner.wake_next_waiter();
            }
        }
    }
}

struct HeadBusyGuard {
    inner: Arc<Mutex<SimDiskInner>>,
}

impl Drop for HeadBusyGuard {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.head_busy = false;
            inner.wake_next_waiter();
        }
    }
}

fn split_parent(path: &str) -> (&str, &str) {
    match path.rfind('/') {
        Some(idx) => (&path[..idx], &path[idx + 1..]),
        None => ("", path),
    }
}

/// Deterministic crash-consistent virtual disk simulator.
///
/// Models:
/// - **Inode bytes vs directory entries**: `fsync_file` persists file bytes
///   only. `fsync_dir` persists that directory's names and makes the directory
///   reachable from the root. It does not flush dirty file data.
/// - **Power loss ([`SimDiskIo::crash_and_reboot`] / [`SimDiskIo::crash_and_reboot_alice`])**:
///   supports both classic clean un-fsynced drop ([`CrashSemantics::CleanUnfsyncedDrop`])
///   and ALICE/CrashMonkey dirty 4 KiB block subset + 512 B sector tear fidelity
///   ([`CrashSemantics::DirtySubsetAndSectorTear`]).
/// - **Bitrot ([`SimDiskIo::inject_bitrot`])**: flips a deterministic byte in a
///   persisted file on both layers to test checksum detection & erasure healing.
/// - **Capacity, EIO, torn writes, and offline drives**.
#[derive(Clone, Debug)]
pub struct SimDiskIo {
    inner: Arc<Mutex<SimDiskInner>>,
    rng: SimRng,
    clock: Option<SimClock>,
}

impl SimDiskIo {
    pub fn new(id: impl Into<String>, rng: SimRng) -> Self {
        Self {
            inner: Arc::new(Mutex::new(SimDiskInner::empty(id.into()))),
            rng,
            clock: None,
        }
    }

    /// Construct a simulated drive attached to a virtual clock and physical
    /// latency/IOPS/bandwidth contention model.
    pub fn new_with_perf(
        id: impl Into<String>,
        rng: SimRng,
        clock: SimClock,
        perf: DiskPerfConfig,
    ) -> Self {
        let mut inner = SimDiskInner::empty(id.into());
        inner.perf = Some(perf);
        Self {
            inner: Arc::new(Mutex::new(inner)),
            rng,
            clock: Some(clock),
        }
    }

    pub fn set_perf_config(&self, perf: Option<DiskPerfConfig>) {
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        inner.perf = perf;
    }

    /// Dynamically adjust gray-failure latency multiplier (1 = healthy, >1 = degraded slow disk).
    pub fn set_gray_slowdown(&self, factor: u32) {
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        if let Some(perf) = inner.perf.as_mut() {
            perf.gray_slowdown_factor = factor.max(1);
        }
    }

    pub fn metrics_snapshot(&self) -> DiskIoMetrics {
        self.inner
            .lock()
            .expect("SimDiskIo lock poisoned")
            .metrics
            .clone()
    }

    pub fn reset_metrics(&self) {
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        inner.metrics = DiskIoMetrics::default();
        inner.bg_sec_buckets.clear();
        if !inner.head_busy {
            inner.head_busy_until_ns = self.clock.as_ref().map(|c| c.now_instant().0).unwrap_or(0);
        }
    }

    /// Model non-preemptive single-server physical drive service time + priority queue
    /// contention against `self.clock`. Guarantees `<= 100%` physical drive utilization:
    /// at most one I/O occupies the drive head at any virtual nanosecond, foreground
    /// waiters jump ahead of queued background waiters, and an arriving foreground op
    /// waits for the exact residual service time of the single in-flight op (if any).
    /// No-op when `clock` or `perf` is `None` (preserves 0ns legacy behavior).
    async fn simulate_io(&self, kind: DiskOpKind, bytes: u64) {
        let Some(clock) = &self.clock else {
            return;
        };
        let arrival_ns = clock.now_instant().0;
        let class = current_io_class();

        let (ticket, in_fg_queue, notify) = {
            let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
            let Some(perf) = inner.perf.as_ref() else {
                return;
            };
            let in_fg = perf.fg_priority_queue && class.is_foreground();
            let ticket = inner.next_ticket;
            inner.next_ticket += 1;
            let notify = Arc::new(Notify::new());
            if in_fg {
                inner.fg_waiters.push_back((ticket, Arc::clone(&notify)));
            } else {
                inner.bg_waiters.push_back((ticket, Arc::clone(&notify)));
            }
            (ticket, in_fg, notify)
        };

        let mut ticket_guard = QueueTicketGuard {
            inner: Arc::clone(&self.inner),
            ticket,
            in_fg_queue,
            claimed: false,
        };

        let sleep_ns = loop {
            if !class.is_foreground() {
                let fg_prio = self
                    .inner
                    .lock()
                    .expect("SimDiskIo lock poisoned")
                    .perf
                    .as_ref()
                    .is_some_and(|p| p.fg_priority_queue);
                if fg_prio {
                    // Allow any foreground task completing an I/O step on this same
                    // virtual tick (including across 2-phase JoinSet hops) to enqueue
                    // its next step ahead of background work.
                    for _ in 0..4 {
                        tokio::task::yield_now().await;
                    }
                }
            }

            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
                let Some(perf) = inner.perf.clone() else {
                    ticket_guard.claimed = true;
                    if in_fg_queue {
                        inner.fg_waiters.retain(|(t, _)| *t != ticket);
                    } else {
                        inner.bg_waiters.retain(|(t, _)| *t != ticket);
                    }
                    inner.wake_next_waiter();
                    return;
                };

                let my_turn = !inner.head_busy
                    && if in_fg_queue {
                        inner.fg_waiters.front().is_some_and(|(t, _)| *t == ticket)
                    } else {
                        inner.fg_waiters.is_empty()
                            && inner.bg_waiters.front().is_some_and(|(t, _)| *t == ticket)
                    };

                if my_turn {
                    if in_fg_queue {
                        inner.fg_waiters.pop_front();
                    } else {
                        inner.bg_waiters.pop_front();
                    }
                    ticket_guard.claimed = true;

                    let now_ns = clock.now_instant().0;
                    let start_ns = now_ns.max(inner.head_busy_until_ns);
                    let service_ns = compute_service_ns(&perf, kind, bytes);
                    let finish_ns = start_ns.saturating_add(service_ns);
                    inner.head_busy = true;
                    inner.head_busy_until_ns = finish_ns;

                    let total_ns = finish_ns.saturating_sub(arrival_ns);
                    let queue_wait_ns = start_ns.saturating_sub(arrival_ns);
                    inner.metrics.busy_ns_total =
                        inner.metrics.busy_ns_total.saturating_add(service_ns);

                    *inner
                        .metrics
                        .ops_by_class
                        .entry(class.as_str().to_string())
                        .or_insert(0) += 1;
                    *inner
                        .metrics
                        .bytes_by_class
                        .entry(class.as_str().to_string())
                        .or_insert(0) += bytes;
                    if class.is_foreground() {
                        inner.metrics.fg_ops_total += 1;
                        inner.metrics.fg_bytes_total += bytes;
                        inner.metrics.fg_queue_wait_ns_total = inner
                            .metrics
                            .fg_queue_wait_ns_total
                            .saturating_add(queue_wait_ns);
                        match class {
                            IoClass::ForegroundRead => {
                                inner.metrics.fg_read_latencies_ns.push(total_ns);
                            }
                            IoClass::ForegroundWrite => {
                                inner.metrics.fg_write_latencies_ns.push(total_ns);
                            }
                            _ => {}
                        }
                    } else {
                        inner.metrics.bg_ops_total += 1;
                        inner.metrics.bg_bytes_total += bytes;
                        let sec = start_ns / 1_000_000_000;
                        let (sec_ops, sec_bytes) = {
                            let entry = inner.bg_sec_buckets.entry(sec).or_insert((0, 0));
                            entry.0 += 1;
                            entry.1 += bytes;
                            (entry.0, entry.1)
                        };
                        if sec_ops > inner.metrics.bg_window_peak_iops {
                            inner.metrics.bg_window_peak_iops = sec_ops;
                        }
                        if sec_bytes > inner.metrics.bg_window_peak_bytes_per_sec {
                            inner.metrics.bg_window_peak_bytes_per_sec = sec_bytes;
                        }
                    }

                    break finish_ns.saturating_sub(now_ns);
                }
            }
            notified.await;
        };

        let _head_guard = HeadBusyGuard {
            inner: Arc::clone(&self.inner),
        };
        if sleep_ns > 0 {
            clock.sleep(Duration::from_nanos(sleep_ns)).await;
        }
    }

    pub fn id(&self) -> String {
        self.inner
            .lock()
            .expect("SimDiskIo lock poisoned")
            .id
            .clone()
    }

    pub fn set_faults(&self, faults: DiskFaultConfig) {
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        inner.faults = faults;
    }

    pub fn set_crash_semantics(&self, semantics: CrashSemantics) {
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        inner.faults.crash_semantics = semantics;
    }

    pub fn crash_semantics(&self) -> CrashSemantics {
        self.inner
            .lock()
            .expect("SimDiskIo lock poisoned")
            .faults
            .crash_semantics
    }

    pub fn set_offline(&self, offline: bool) {
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        inner.faults.offline = offline;
    }

    pub fn set_capacity_bytes(&self, capacity_bytes: Option<u64>) {
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        inner.faults.capacity_bytes = capacity_bytes;
    }

    /// Return remaining byte capacity when a quota is configured, or `None` if unlimited.
    pub fn available_capacity_bytes(&self) -> Option<u64> {
        let inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        inner
            .faults
            .capacity_bytes
            .map(|cap| cap.saturating_sub(inner.total_volatile_bytes()))
    }

    pub fn is_offline(&self) -> bool {
        self.inner
            .lock()
            .expect("SimDiskIo lock poisoned")
            .faults
            .offline
    }

    /// Simulate an abrupt power failure and reboot according to this drive's
    /// configured [`CrashSemantics`].
    pub fn crash_and_reboot(&self) {
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        match inner.faults.crash_semantics {
            CrashSemantics::CleanUnfsyncedDrop => inner.crash_and_reboot_clean(),
            CrashSemantics::DirtySubsetAndSectorTear => inner.crash_and_reboot_alice(&self.rng),
        }
    }

    /// Simulate an abrupt ALICE / CrashMonkey power failure and reboot
    /// ([`CrashSemantics::DirtySubsetAndSectorTear`]), persisting a seeded
    /// subset of dirty 4 KiB blocks, 512 B sector tears, zero-filled unwritten
    /// extents, or zero-length metadata-only inodes for un-`fsync`ed files
    /// while preserving all `fsync`ed data 100% intact.
    pub fn crash_and_reboot_alice(&self) {
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        inner.crash_and_reboot_alice(&self.rng);
    }

    /// Deterministically corrupt one byte of `path` on both volatile and durable
    /// layers when they still have the same length (silent bitrot). Returns
    /// `true` if the file existed and was flipped.
    pub fn inject_bitrot(&self, path: &str) -> bool {
        let Ok(norm) = normalize_path(path) else {
            return false;
        };
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        let Some(id) = inner.lookup(&norm, false) else {
            return false;
        };
        let Some(existing) = inner.inodes.get(&id).and_then(|inode| {
            if inode.is_dir || inode.volatile_data.is_empty() {
                None
            } else {
                Some(inode.volatile_data.clone())
            }
        }) else {
            return false;
        };
        let idx = self.rng.gen_range_usize(existing.len());
        let mut corrupted = existing.to_vec();
        corrupted[idx] ^= 0xFF;
        let bytes = Bytes::from(corrupted);
        let inode = inner.inodes.get_mut(&id).expect("inode");
        if inode
            .durable_data
            .as_ref()
            .is_some_and(|durable| durable.len() == existing.len())
        {
            let mut durable = inode.durable_data.as_ref().expect("durable bytes").to_vec();
            durable[idx] ^= 0xFF;
            inode.durable_data = Some(Bytes::from(durable));
        }
        inode.volatile_data = bytes;
        true
    }

    /// Deterministically truncate `trim_bytes` from the tail of `path` on both
    /// volatile and durable layers (simulating silent tail-truncation corruption,
    /// e.g. `rustfs/rustfs#8005`). Returns `true` if the file was shrunk.
    pub fn inject_tail_truncate(&self, path: &str, trim_bytes: usize) -> bool {
        if trim_bytes == 0 {
            return false;
        }
        let Ok(norm) = normalize_path(path) else {
            return false;
        };
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        let Some(id) = inner.lookup(&norm, false) else {
            return false;
        };
        let Some(existing) = inner.inodes.get(&id).and_then(|inode| {
            if inode.is_dir || inode.volatile_data.len() <= trim_bytes {
                None
            } else {
                Some(inode.volatile_data.clone())
            }
        }) else {
            return false;
        };
        let new_len = existing.len() - trim_bytes;
        let truncated = existing.slice(..new_len);
        let inode = inner.inodes.get_mut(&id).expect("inode");
        if inode
            .durable_data
            .as_ref()
            .is_some_and(|durable| durable.len() == existing.len())
        {
            inode.durable_data = Some(truncated.clone());
        }
        inode.volatile_data = truncated;
        true
    }

    /// Return current total volatile byte usage across all files on this drive.
    pub fn used_bytes(&self) -> u64 {
        self.inner
            .lock()
            .expect("SimDiskIo lock poisoned")
            .total_volatile_bytes()
    }

    /// Wipe the entire drive (simulating drive replacement with a fresh empty disk).
    pub fn wipe_drive(&self) {
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        let id = inner.id.clone();
        let faults = inner.faults.clone();
        let crash_count = inner.crash_count;
        let perf = inner.perf.clone();
        let head_busy = inner.head_busy;
        let head_busy_until_ns = inner.head_busy_until_ns;
        let next_ticket = inner.next_ticket;
        let fg_waiters = std::mem::take(&mut inner.fg_waiters);
        let bg_waiters = std::mem::take(&mut inner.bg_waiters);
        let metrics = inner.metrics.clone();
        let bg_sec_buckets = inner.bg_sec_buckets.clone();
        *inner = SimDiskInner::empty(id);
        inner.faults = faults;
        inner.crash_count = crash_count;
        inner.perf = perf;
        inner.head_busy = head_busy;
        inner.head_busy_until_ns = head_busy_until_ns;
        inner.next_ticket = next_ticket;
        inner.fg_waiters = fg_waiters;
        inner.bg_waiters = bg_waiters;
        inner.metrics = metrics;
        inner.bg_sec_buckets = bg_sec_buckets;
    }

    /// Return all file paths currently present in the volatile image.
    pub fn all_files(&self) -> Vec<String> {
        let inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        let mut files = Vec::new();
        let mut dirs = Vec::new();
        inner.walk(inner.root, "", false, &mut files, &mut dirs);
        files.into_iter().map(|(path, _)| path).collect()
    }

    /// Compute a deterministic SHA-256 digest of the durable namespace.
    pub fn durable_state_hash(&self) -> [u8; 32] {
        let inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        let mut files = Vec::new();
        let mut dirs = Vec::new();
        inner.walk(inner.root, "", true, &mut files, &mut dirs);
        let mut hasher = Sha256::new();
        for dir in dirs {
            hasher.update(b"D:");
            hasher.update(dir.as_bytes());
            hasher.update(b"\n");
        }
        for (path, data) in files {
            hasher.update(b"F:");
            hasher.update(path.as_bytes());
            hasher.update(b"=");
            hasher.update(&data);
            hasher.update(b"\n");
        }
        hasher.finalize().into()
    }

    /// Synchronously read a durable file from the crash-consistent media layer
    /// (used for crash-recovery bootstrap hooks such as lock-epoch reload).
    pub fn read_durable_file_sync(&self, path: &str) -> Option<Bytes> {
        let norm = normalize_path(path).ok()?;
        let inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        let id = inner.lookup(&norm, true)?;
        let inode = inner.inodes.get(&id)?;
        if inode.is_dir {
            return None;
        }
        inode.durable_data.clone()
    }

    /// Synchronously read a file from the live volatile namespace (if present and not unlinked).
    pub fn read_volatile_file_sync(&self, path: &str) -> Option<Bytes> {
        let norm = normalize_path(path).ok()?;
        let inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        let id = inner.lookup(&norm, false)?;
        let inode = inner.inodes.get(&id)?;
        if inode.is_dir {
            return None;
        }
        Some(inode.volatile_data.clone())
    }

    pub fn crash_count(&self) -> u64 {
        self.inner
            .lock()
            .expect("SimDiskIo lock poisoned")
            .crash_count
    }
}

fn normalize_path(raw: &str) -> Result<String, DiskError> {
    let mut parts = Vec::new();
    for segment in raw.split('/') {
        match segment {
            "" | "." => continue,
            ".." => return Err(DiskError::InvalidPath(raw.to_string())),
            s => parts.push(s),
        }
    }
    Ok(parts.join("/"))
}

#[async_trait]
impl DiskIo for SimDiskIo {
    async fn create_dir_all(&self, path: &str) -> Result<(), DiskError> {
        tokio::task::yield_now().await;
        let norm = normalize_path(path)?;
        {
            let inner = self.inner.lock().expect("SimDiskIo lock poisoned");
            inner.ensure_online()?;
            inner.check_can_ensure_dir(&norm)?;
        }
        self.simulate_io(DiskOpKind::Meta, 0).await;
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        inner.ensure_online()?;
        inner.ensure_volatile_dir(&norm)?;
        Ok(())
    }

    async fn write_file(&self, path: &str, data: Bytes) -> Result<(), DiskError> {
        tokio::task::yield_now().await;
        let norm = normalize_path(path)?;
        if norm.is_empty() {
            return Err(DiskError::InvalidPath(path.to_string()));
        }
        let len = data.len() as u64;
        {
            let inner = self.inner.lock().expect("SimDiskIo lock poisoned");
            inner.ensure_online()?;
            if self.rng.gen_bool(inner.faults.write_error_prob) {
                return Err(DiskError::Io("injected write failure".to_string()));
            }
            let (parent_path, name) = split_parent(&norm);
            inner.check_can_ensure_dir(parent_path)?;
            let existing = inner
                .lookup(parent_path, false)
                .and_then(|pid| inner.inodes.get(&pid))
                .and_then(|inode| inode.volatile_children.get(name))
                .copied();
            if let Some(id) = existing
                && inner.inodes.get(&id).is_some_and(|inode| inode.is_dir)
            {
                return Err(DiskError::AlreadyExists(path.to_string()));
            }
            if let Some(cap) = inner.faults.capacity_bytes {
                let old_len = existing
                    .and_then(|id| inner.inodes.get(&id))
                    .map(|inode| inode.volatile_data.len() as u64)
                    .unwrap_or(0);
                let projected = inner.total_volatile_bytes().saturating_sub(old_len) + len;
                if projected > cap {
                    return Err(DiskError::NoSpace);
                }
            }
        }
        self.simulate_io(DiskOpKind::Write, len).await;
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        inner.ensure_online()?;
        let (parent_path, name) = split_parent(&norm);
        let parent_id = inner.ensure_volatile_dir(parent_path)?;
        let existing = inner
            .inodes
            .get(&parent_id)
            .and_then(|inode| inode.volatile_children.get(name))
            .copied();
        if let Some(id) = existing
            && inner.inodes.get(&id).is_some_and(|inode| inode.is_dir)
        {
            return Err(DiskError::AlreadyExists(path.to_string()));
        }
        if let Some(cap) = inner.faults.capacity_bytes {
            let old_len = existing
                .and_then(|id| inner.inodes.get(&id))
                .map(|inode| inode.volatile_data.len() as u64)
                .unwrap_or(0);
            let projected = inner.total_volatile_bytes().saturating_sub(old_len) + len;
            if projected > cap {
                return Err(DiskError::NoSpace);
            }
        }
        let torn = self.rng.gen_bool(inner.faults.torn_write_prob) && data.len() > 1;
        let stored = if torn {
            let cut = 1 + self.rng.gen_range_usize(data.len() - 1);
            data.slice(..cut)
        } else {
            data
        };
        if let Some(id) = existing {
            let inode = inner.inodes.get_mut(&id).expect("file inode");
            inode.volatile_data = stored;
            inode.dirty_data = true;
        } else {
            let id = inner.alloc(false);
            let inode = inner.inodes.get_mut(&id).expect("new file");
            inode.volatile_data = stored;
            inode.dirty_data = true;
            inner
                .inodes
                .get_mut(&parent_id)
                .expect("parent dir")
                .volatile_children
                .insert(name.to_string(), id);
        }
        if torn {
            return Err(DiskError::Io("injected torn write".to_string()));
        }
        Ok(())
    }

    async fn read_file(&self, path: &str) -> Result<Bytes, DiskError> {
        tokio::task::yield_now().await;
        let norm = normalize_path(path)?;
        let (result, len) = {
            let inner = self.inner.lock().expect("SimDiskIo lock poisoned");
            inner.ensure_online()?;
            if self.rng.gen_bool(inner.faults.read_error_prob) {
                return Err(DiskError::Io("injected read failure".to_string()));
            }
            let id = inner
                .lookup(&norm, false)
                .ok_or_else(|| DiskError::NotFound(path.to_string()))?;
            let inode = inner.inodes.get(&id).expect("inode");
            if inode.is_dir {
                return Err(DiskError::InvalidPath(path.to_string()));
            }
            let data = inode.volatile_data.clone();
            let len = data.len() as u64;
            (data, len)
        };
        self.simulate_io(DiskOpKind::Read, len).await;
        self.inner
            .lock()
            .expect("SimDiskIo lock poisoned")
            .ensure_online()?;
        Ok(result)
    }

    async fn rename(&self, from: &str, to: &str) -> Result<(), DiskError> {
        tokio::task::yield_now().await;
        let src = normalize_path(from)?;
        let dst = normalize_path(to)?;
        if src.is_empty() || dst.is_empty() {
            return Err(DiskError::InvalidPath(from.to_string()));
        }
        {
            let inner = self.inner.lock().expect("SimDiskIo lock poisoned");
            inner.ensure_online()?;
            if self.rng.gen_bool(inner.faults.write_error_prob) {
                return Err(DiskError::Io("injected rename failure".to_string()));
            }
            let (src_parent, src_name) = split_parent(&src);
            let src_parent_id = inner
                .lookup(src_parent, false)
                .ok_or_else(|| DiskError::NotFound(from.to_string()))?;
            let _ = inner
                .inodes
                .get(&src_parent_id)
                .and_then(|inode| inode.volatile_children.get(src_name))
                .ok_or_else(|| DiskError::NotFound(from.to_string()))?;
            let (dst_parent, _) = split_parent(&dst);
            inner.check_can_ensure_dir(dst_parent)?;
        }
        self.simulate_io(DiskOpKind::Meta, 0).await;
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        inner.ensure_online()?;
        let (src_parent, src_name) = split_parent(&src);
        let src_parent_id = inner
            .lookup(src_parent, false)
            .ok_or_else(|| DiskError::NotFound(from.to_string()))?;
        let src_id = inner
            .inodes
            .get(&src_parent_id)
            .and_then(|inode| inode.volatile_children.get(src_name))
            .copied()
            .ok_or_else(|| DiskError::NotFound(from.to_string()))?;
        let src_is_dir = inner.inodes.get(&src_id).is_some_and(|inode| inode.is_dir);
        if src == dst {
            return Ok(());
        }
        if src_is_dir && dst.starts_with(&format!("{src}/")) {
            return Err(DiskError::InvalidPath(format!(
                "cannot rename directory {from} into its own subtree {to}"
            )));
        }
        let (dst_parent, dst_name) = split_parent(&dst);
        let dst_parent_id = inner.ensure_volatile_dir(dst_parent)?;
        if let Some(dst_id) = inner
            .inodes
            .get(&dst_parent_id)
            .and_then(|inode| inode.volatile_children.get(dst_name))
            .copied()
        {
            let dst_is_dir = inner.inodes.get(&dst_id).is_some_and(|inode| inode.is_dir);
            if src_is_dir != dst_is_dir {
                return Err(DiskError::InvalidPath(format!(
                    "POSIX rename type mismatch: cannot replace {} with {}",
                    if dst_is_dir { "directory" } else { "file" },
                    if src_is_dir { "directory" } else { "file" },
                )));
            }
            if dst_is_dir
                && !inner
                    .inodes
                    .get(&dst_id)
                    .expect("dst dir")
                    .volatile_children
                    .is_empty()
            {
                return Err(DiskError::AlreadyExists(to.to_string()));
            }
        }
        inner
            .inodes
            .get_mut(&src_parent_id)
            .expect("src parent")
            .volatile_children
            .remove(src_name);
        inner
            .inodes
            .get_mut(&dst_parent_id)
            .expect("dst parent")
            .volatile_children
            .insert(dst_name.to_string(), src_id);
        Ok(())
    }

    async fn remove_file(&self, path: &str) -> Result<(), DiskError> {
        tokio::task::yield_now().await;
        let norm = normalize_path(path)?;
        {
            let inner = self.inner.lock().expect("SimDiskIo lock poisoned");
            inner.ensure_online()?;
            let (parent, name) = split_parent(&norm);
            let parent_id = inner
                .lookup(parent, false)
                .ok_or_else(|| DiskError::NotFound(path.to_string()))?;
            let child = inner
                .inodes
                .get(&parent_id)
                .and_then(|inode| inode.volatile_children.get(name))
                .copied()
                .ok_or_else(|| DiskError::NotFound(path.to_string()))?;
            if inner.inodes.get(&child).is_some_and(|inode| inode.is_dir) {
                return Err(DiskError::InvalidPath(path.to_string()));
            }
        }
        self.simulate_io(DiskOpKind::Meta, 0).await;
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        inner.ensure_online()?;
        if self.rng.gen_bool(inner.faults.write_error_prob) {
            return Err(DiskError::Io("injected remove_file failure".to_string()));
        }
        let (parent, name) = split_parent(&norm);
        let parent_id = inner
            .lookup(parent, false)
            .ok_or_else(|| DiskError::NotFound(path.to_string()))?;
        let child = inner
            .inodes
            .get(&parent_id)
            .and_then(|inode| inode.volatile_children.get(name))
            .copied()
            .ok_or_else(|| DiskError::NotFound(path.to_string()))?;
        if inner.inodes.get(&child).is_some_and(|inode| inode.is_dir) {
            return Err(DiskError::InvalidPath(path.to_string()));
        }
        inner
            .inodes
            .get_mut(&parent_id)
            .expect("parent")
            .volatile_children
            .remove(name);
        Ok(())
    }

    async fn remove_dir_all(&self, path: &str) -> Result<(), DiskError> {
        tokio::task::yield_now().await;
        let norm = normalize_path(path)?;
        self.inner
            .lock()
            .expect("SimDiskIo lock poisoned")
            .ensure_online()?;
        self.simulate_io(DiskOpKind::Meta, 0).await;
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        inner.ensure_online()?;
        if norm.is_empty() {
            let root = inner.root;
            if let Some(inode) = inner.inodes.get_mut(&root) {
                inode.volatile_children.clear();
            }
            return Ok(());
        }
        let (parent, name) = split_parent(&norm);
        let Some(parent_id) = inner.lookup(parent, false) else {
            return Ok(());
        };
        inner
            .inodes
            .get_mut(&parent_id)
            .expect("parent")
            .volatile_children
            .remove(name);
        Ok(())
    }

    async fn fsync_file(&self, path: &str) -> Result<(), DiskError> {
        tokio::task::yield_now().await;
        let norm = normalize_path(path)?;
        {
            let inner = self.inner.lock().expect("SimDiskIo lock poisoned");
            inner.ensure_online()?;
            let id = inner
                .lookup(&norm, false)
                .ok_or_else(|| DiskError::NotFound(path.to_string()))?;
            if inner.inodes.get(&id).is_some_and(|inode| inode.is_dir) {
                return Err(DiskError::InvalidPath(path.to_string()));
            }
        }
        self.simulate_io(DiskOpKind::Fsync, 0).await;
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        inner.ensure_online()?;
        if self.rng.gen_bool(inner.faults.write_error_prob) {
            return Err(DiskError::Io("injected fsync_file failure".to_string()));
        }
        let id = inner
            .lookup(&norm, false)
            .ok_or_else(|| DiskError::NotFound(path.to_string()))?;
        let inode = inner.inodes.get_mut(&id).expect("inode");
        if inode.is_dir {
            return Err(DiskError::InvalidPath(path.to_string()));
        }
        inode.durable_data = Some(inode.volatile_data.clone());
        inode.dirty_data = false;
        Ok(())
    }

    async fn fsync_dir(&self, path: &str) -> Result<(), DiskError> {
        tokio::task::yield_now().await;
        let norm = normalize_path(path)?;
        {
            let inner = self.inner.lock().expect("SimDiskIo lock poisoned");
            inner.ensure_online()?;
            let id = inner
                .lookup(&norm, false)
                .ok_or_else(|| DiskError::NotFound(path.to_string()))?;
            if !inner.inodes.get(&id).is_some_and(|inode| inode.is_dir) {
                return Err(DiskError::InvalidPath(path.to_string()));
            }
        }
        self.simulate_io(DiskOpKind::Fsync, 0).await;
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        inner.ensure_online()?;
        if self.rng.gen_bool(inner.faults.write_error_prob) {
            return Err(DiskError::Io("injected fsync_dir failure".to_string()));
        }
        let id = inner
            .lookup(&norm, false)
            .ok_or_else(|| DiskError::NotFound(path.to_string()))?;
        if !inner.inodes.get(&id).is_some_and(|inode| inode.is_dir) {
            return Err(DiskError::InvalidPath(path.to_string()));
        }
        // POSIX fidelity: fsync ONLY this directory's entries — never silently
        // publish un-fsynced ancestor directories!
        let children = inner
            .inodes
            .get(&id)
            .expect("dir")
            .volatile_children
            .clone();
        inner.inodes.get_mut(&id).expect("dir").durable_children = children;
        Ok(())
    }

    async fn list_dir(&self, path: &str) -> Result<Vec<String>, DiskError> {
        tokio::task::yield_now().await;
        let norm = normalize_path(path)?;
        {
            let inner = self.inner.lock().expect("SimDiskIo lock poisoned");
            inner.ensure_online()?;
            let id = inner
                .lookup(&norm, false)
                .ok_or_else(|| DiskError::NotFound(path.to_string()))?;
            if !inner.inodes.get(&id).is_some_and(|inode| inode.is_dir) {
                return Err(DiskError::InvalidPath(path.to_string()));
            }
        }
        self.simulate_io(DiskOpKind::List, 0).await;
        let inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        inner.ensure_online()?;
        let id = inner
            .lookup(&norm, false)
            .ok_or_else(|| DiskError::NotFound(path.to_string()))?;
        let inode = inner.inodes.get(&id).expect("inode");
        if !inode.is_dir {
            return Err(DiskError::InvalidPath(path.to_string()));
        }
        Ok(inode.volatile_children.keys().cloned().collect())
    }

    async fn stat(&self, path: &str) -> Result<FileStat, DiskError> {
        tokio::task::yield_now().await;
        let norm = normalize_path(path)?;
        {
            let inner = self.inner.lock().expect("SimDiskIo lock poisoned");
            inner.ensure_online()?;
            let _ = inner
                .lookup(&norm, false)
                .ok_or_else(|| DiskError::NotFound(path.to_string()))?;
        }
        self.simulate_io(DiskOpKind::Meta, 0).await;
        let inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        inner.ensure_online()?;
        let id = inner
            .lookup(&norm, false)
            .ok_or_else(|| DiskError::NotFound(path.to_string()))?;
        let inode = inner.inodes.get(&id).expect("inode");
        if inode.is_dir {
            Ok(FileStat {
                size: 0,
                is_dir: true,
            })
        } else {
            Ok(FileStat {
                size: inode.volatile_data.len() as u64,
                is_dir: false,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn fsync_chain(disk: &SimDiskIo, dir: &str) {
        let mut cur = dir;
        loop {
            disk.fsync_dir(cur).await.unwrap();
            if cur.is_empty() {
                break;
            }
            cur = split_parent(cur).0;
        }
    }

    #[tokio::test]
    async fn power_loss_drops_unfsynced_writes_and_preserves_fsynced_commits() {
        let disk = SimDiskIo::new("d1", SimRng::from_seed(7));
        disk.create_dir_all("bucket/obj").await.unwrap();
        disk.write_file("bucket/obj/xl.meta", Bytes::from_static(b"v1"))
            .await
            .unwrap();
        disk.fsync_file("bucket/obj/xl.meta").await.unwrap();
        fsync_chain(&disk, "bucket/obj").await;

        // Stage v2 without fsyncing directory -> power loss must revert to v1!
        disk.write_file("bucket/obj/xl.meta.tmp", Bytes::from_static(b"v2"))
            .await
            .unwrap();
        disk.rename("bucket/obj/xl.meta.tmp", "bucket/obj/xl.meta")
            .await
            .unwrap();
        disk.crash_and_reboot();

        let after_crash = disk.read_file("bucket/obj/xl.meta").await.unwrap();
        assert_eq!(after_crash, Bytes::from_static(b"v1"));
    }

    #[tokio::test]
    async fn fsync_dir_does_not_silently_persist_unfsynced_ancestor_dirs() {
        let disk = SimDiskIo::new("d1", SimRng::from_seed(8));
        disk.create_dir_all("bucket/obj").await.unwrap();
        disk.write_file("bucket/obj/xl.meta", Bytes::from_static(b"v1"))
            .await
            .unwrap();
        disk.fsync_file("bucket/obj/xl.meta").await.unwrap();
        // Fsync ONLY the leaf directory without fsyncing "bucket" or root "".
        disk.fsync_dir("bucket/obj").await.unwrap();
        disk.crash_and_reboot();

        // Missing parent fsync must lose the newly created subtree on power loss!
        assert!(matches!(
            disk.read_file("bucket/obj/xl.meta").await,
            Err(DiskError::NotFound(_))
        ));

        // Now fsync the entire newly created directory chain -> survives crash!
        disk.create_dir_all("bucket/obj").await.unwrap();
        disk.write_file("bucket/obj/xl.meta", Bytes::from_static(b"v1"))
            .await
            .unwrap();
        disk.fsync_file("bucket/obj/xl.meta").await.unwrap();
        fsync_chain(&disk, "bucket/obj").await;
        disk.crash_and_reboot();
        assert_eq!(
            disk.read_file("bucket/obj/xl.meta").await.unwrap(),
            Bytes::from_static(b"v1")
        );
    }

    #[tokio::test]
    async fn bitrot_flips_persisted_bytes_deterministically() {
        let d1 = SimDiskIo::new("d1", SimRng::from_seed(99));
        let d2 = SimDiskIo::new("d1", SimRng::from_seed(99));
        let payload = Bytes::from_static(b"rustfs-erasure-shard-payload");
        d1.write_file("s/part.1", payload.clone()).await.unwrap();
        d2.write_file("s/part.1", payload.clone()).await.unwrap();
        d1.fsync_file("s/part.1").await.unwrap();
        d2.fsync_file("s/part.1").await.unwrap();

        assert!(d1.inject_bitrot("s/part.1"));
        assert!(d2.inject_bitrot("s/part.1"));
        let b1 = d1.read_file("s/part.1").await.unwrap();
        let b2 = d2.read_file("s/part.1").await.unwrap();
        assert_ne!(b1, payload);
        assert_eq!(b1, b2);
    }

    #[tokio::test]
    async fn fsync_file_without_directory_sync_does_not_survive_crash() {
        let disk = SimDiskIo::new("d1", SimRng::from_seed(3));
        disk.create_dir_all("bucket/obj").await.unwrap();
        disk.write_file("bucket/obj/xl.meta", Bytes::from_static(b"v1"))
            .await
            .unwrap();
        disk.fsync_file("bucket/obj/xl.meta").await.unwrap();
        disk.crash_and_reboot();
        assert!(matches!(
            disk.read_file("bucket/obj/xl.meta").await,
            Err(DiskError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn fsync_dir_does_not_persist_dirty_file_bytes() {
        let disk = SimDiskIo::new("d1", SimRng::from_seed(4));
        disk.create_dir_all("bucket/obj").await.unwrap();
        disk.write_file("bucket/obj/xl.meta", Bytes::from_static(b"v1"))
            .await
            .unwrap();
        disk.fsync_file("bucket/obj/xl.meta").await.unwrap();
        fsync_chain(&disk, "bucket/obj").await;

        disk.write_file("bucket/obj/xl.meta", Bytes::from_static(b"v2-dirty"))
            .await
            .unwrap();
        disk.fsync_dir("bucket/obj").await.unwrap();
        disk.crash_and_reboot();

        let after = disk.read_file("bucket/obj/xl.meta").await.unwrap();
        assert_eq!(after, Bytes::from_static(b"v1"));
    }

    #[tokio::test]
    async fn rename_without_dir_fsync_keeps_the_old_directory_entry() {
        let disk = SimDiskIo::new("d1", SimRng::from_seed(5));
        disk.create_dir_all("bucket/obj").await.unwrap();
        disk.write_file("bucket/obj/xl.meta", Bytes::from_static(b"v1"))
            .await
            .unwrap();
        disk.fsync_file("bucket/obj/xl.meta").await.unwrap();
        fsync_chain(&disk, "bucket/obj").await;

        disk.rename("bucket/obj/xl.meta", "bucket/obj/xl.meta.next")
            .await
            .unwrap();
        disk.fsync_file("bucket/obj/xl.meta.next").await.unwrap();
        disk.crash_and_reboot();

        assert_eq!(
            disk.read_file("bucket/obj/xl.meta").await.unwrap(),
            Bytes::from_static(b"v1")
        );
        assert_eq!(
            disk.read_file("bucket/obj/xl.meta.next").await,
            Err(DiskError::NotFound("bucket/obj/xl.meta.next".to_string()))
        );
    }

    #[tokio::test]
    async fn tail_truncate_shrinks_persisted_bytes() {
        let disk = SimDiskIo::new("d1", SimRng::from_seed(101));
        let payload = Bytes::from_static(b"rustfs-shard-0123456789");
        disk.write_file("b/k/part.1", payload.clone())
            .await
            .unwrap();
        disk.fsync_file("b/k/part.1").await.unwrap();
        fsync_chain(&disk, "b/k").await;

        assert!(disk.inject_tail_truncate("b/k/part.1", 1));
        assert_eq!(
            disk.read_file("b/k/part.1").await.unwrap().len(),
            payload.len() - 1
        );
        assert_eq!(disk.used_bytes(), (payload.len() - 1) as u64);
        disk.crash_and_reboot();
        assert_eq!(
            disk.read_file("b/k/part.1").await.unwrap().len(),
            payload.len() - 1
        );
    }

    #[tokio::test]
    async fn write_error_prob_injects_io_on_fsync_and_remove() {
        let disk = SimDiskIo::new("d1", SimRng::from_seed(17));
        disk.write_file("b/f.txt", Bytes::from_static(b"data"))
            .await
            .unwrap();
        disk.set_faults(DiskFaultConfig {
            write_error_prob: 1.0,
            ..Default::default()
        });
        assert!(matches!(
            disk.fsync_file("b/f.txt").await,
            Err(DiskError::Io(_))
        ));
        assert!(matches!(disk.fsync_dir("b").await, Err(DiskError::Io(_))));
        assert!(matches!(
            disk.remove_file("b/f.txt").await,
            Err(DiskError::Io(_))
        ));
    }

    #[tokio::test]
    async fn rename_rejects_posix_file_dir_type_mismatch() {
        let disk = SimDiskIo::new("d1", SimRng::from_seed(29));
        disk.create_dir_all("a/dir_dst").await.unwrap();
        disk.write_file("a/file_src", Bytes::from_static(b"payload"))
            .await
            .unwrap();

        assert!(matches!(
            disk.rename("a/file_src", "a/dir_dst").await,
            Err(DiskError::InvalidPath(_))
        ));
        assert!(matches!(
            disk.rename("a/dir_dst", "a/file_src").await,
            Err(DiskError::InvalidPath(_))
        ));
        // Both original entries remain intact.
        assert_eq!(
            disk.read_file("a/file_src").await.unwrap(),
            Bytes::from_static(b"payload")
        );
        assert!(disk.stat("a/dir_dst").await.unwrap().is_dir);
    }

    #[tokio::test]
    async fn torn_write_followed_by_crash_and_reboot_recovers_durable_state() {
        let disk = SimDiskIo::new("d1", SimRng::from_seed(42));
        disk.write_file("b/obj/xl.meta", Bytes::from_static(b"durable-v1-complete"))
            .await
            .unwrap();
        disk.fsync_file("b/obj/xl.meta").await.unwrap();
        fsync_chain(&disk, "b/obj").await;

        // Enable 100% torn writes and overwrite in-place -> returns Io with torn volatile prefix.
        disk.set_faults(DiskFaultConfig {
            torn_write_prob: 1.0,
            ..Default::default()
        });
        let err = disk
            .write_file(
                "b/obj/xl.meta",
                Bytes::from_static(b"brand-new-v2-payload-that-tears"),
            )
            .await;
        assert!(matches!(err, Err(DiskError::Io(_))));

        // Volatile page cache holds only a torn prefix (< full v2 length).
        let volatile = disk.read_file("b/obj/xl.meta").await.unwrap();
        assert!(volatile.len() < b"brand-new-v2-payload-that-tears".len());
        assert!(b"brand-new-v2-payload-that-tears".starts_with(&volatile));

        // Power loss before fsync discards the torn volatile write and restores v1!
        disk.crash_and_reboot();
        assert_eq!(
            disk.read_file("b/obj/xl.meta").await.unwrap(),
            Bytes::from_static(b"durable-v1-complete")
        );

        // Torn new file without fsync also vanishes completely after crash_and_reboot.
        let err2 = disk
            .write_file("b/obj/new.tmp", Bytes::from_static(b"partial-temp-data"))
            .await;
        assert!(matches!(err2, Err(DiskError::Io(_))));
        assert!(disk.read_file("b/obj/new.tmp").await.is_ok());
        disk.crash_and_reboot();
        assert!(matches!(
            disk.read_file("b/obj/new.tmp").await,
            Err(DiskError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn alice_crash_exposes_missing_fsync_file_before_rename_across_all_modes() {
        // Construct a 16 KiB (4 x 4 KiB blocks) non-zero shard payload where each
        // 512 B sector has a distinct non-zero byte pattern.
        let mut raw = vec![0u8; 4 * ALICE_BLOCK_SIZE];
        for (sector_idx, sector) in raw.chunks_mut(ALICE_SECTOR_SIZE).enumerate() {
            let fill = 0xA0u8.wrapping_add(sector_idx as u8);
            sector.fill(if fill == 0 { 0x5A } else { fill });
        }
        let payload = Bytes::from(raw);

        let mut saw_intact = false;
        let mut saw_zero_len = false;
        let mut saw_all_zero_extent = false;
        let mut saw_block_subset = false;
        let mut saw_sector_tear = false;

        for seed in 1..=64u64 {
            let disk = SimDiskIo::new("alice-bug", SimRng::from_seed(seed));
            disk.create_dir_all(".rustfs.sys/tmp/tx1").await.unwrap();
            disk.create_dir_all("bucket/obj").await.unwrap();
            fsync_chain(&disk, "bucket/obj").await;

            // BUGGY COMMIT: write temp -> OMIT `fsync_file` -> rename -> `fsync_dir`!
            disk.write_file(".rustfs.sys/tmp/tx1/part.1", payload.clone())
                .await
                .unwrap();
            disk.rename(".rustfs.sys/tmp/tx1/part.1", "bucket/obj/part.1")
                .await
                .unwrap();
            disk.fsync_dir("bucket/obj").await.unwrap();

            disk.crash_and_reboot_alice();

            let post = disk.read_file("bucket/obj/part.1").await.unwrap();
            if post == payload {
                saw_intact = true;
            } else if post.is_empty() {
                saw_zero_len = true;
            } else {
                assert_eq!(post.len(), payload.len());
                if post.iter().all(|&b| b == 0) {
                    saw_all_zero_extent = true;
                } else {
                    // Check whether any 4 KiB block tore at an intra-block 512 B sector boundary.
                    let mut has_partial_block = false;
                    let mut intact_blocks = 0usize;
                    let mut zero_blocks = 0usize;
                    for (blk_idx, blk) in post.chunks(ALICE_BLOCK_SIZE).enumerate() {
                        let expected_blk =
                            &payload[blk_idx * ALICE_BLOCK_SIZE..(blk_idx + 1) * ALICE_BLOCK_SIZE];
                        if blk == expected_blk {
                            intact_blocks += 1;
                        } else if blk.iter().all(|&b| b == 0) {
                            zero_blocks += 1;
                        } else {
                            has_partial_block = true;
                            // Verify prefix matches expected sectors and tail is zeroed.
                            let zero_tail_start =
                                blk.iter().position(|&b| b == 0).expect("torn zero tail");
                            assert_eq!(zero_tail_start % ALICE_SECTOR_SIZE, 0);
                            assert_eq!(&blk[..zero_tail_start], &expected_blk[..zero_tail_start]);
                            assert!(blk[zero_tail_start..].iter().all(|&b| b == 0));
                        }
                    }
                    if has_partial_block {
                        saw_sector_tear = true;
                    } else if intact_blocks > 0 && zero_blocks > 0 {
                        saw_block_subset = true;
                    }
                }
            }
        }

        assert!(saw_intact, "background writeback must be able to finish");
        assert!(
            saw_zero_len,
            "ALICE mode must exercise 0-byte metadata-only inodes"
        );
        assert!(
            saw_all_zero_extent,
            "ALICE mode must exercise XFS/ext4 full-size 0x00 delayed-allocation extents"
        );
        assert!(
            saw_block_subset,
            "ALICE mode must exercise out-of-order 4 KiB dirty block subsets"
        );
        assert!(
            saw_sector_tear,
            "ALICE mode must exercise 512 B intra-block sector tears"
        );
    }

    #[tokio::test]
    async fn alice_crash_preserves_proper_write_fsync_file_rename_fsync_dir_protocol() {
        let v1 = Bytes::from(vec![0x11u8; 3 * ALICE_BLOCK_SIZE + 777]);
        let v2 = Bytes::from(vec![0x22u8; 4 * ALICE_BLOCK_SIZE + 333]);

        for seed in 1..=64u64 {
            let disk = SimDiskIo::new("alice-safe", SimRng::from_seed(seed));
            disk.set_crash_semantics(CrashSemantics::DirtySubsetAndSectorTear);
            assert_eq!(
                disk.crash_semantics(),
                CrashSemantics::DirtySubsetAndSectorTear
            );

            // Initial create using full POSIX durability protocol:
            // write_file(tmp) -> fsync_file(tmp) -> rename(tmp, dst) -> fsync_dir(chain).
            disk.create_dir_all(".rustfs.sys/tmp/tx1").await.unwrap();
            disk.create_dir_all("bucket/obj").await.unwrap();
            disk.write_file(".rustfs.sys/tmp/tx1/xl.meta", v1.clone())
                .await
                .unwrap();
            disk.fsync_file(".rustfs.sys/tmp/tx1/xl.meta")
                .await
                .unwrap();
            disk.rename(".rustfs.sys/tmp/tx1/xl.meta", "bucket/obj/xl.meta")
                .await
                .unwrap();
            fsync_chain(&disk, "bucket/obj").await;

            disk.crash_and_reboot();
            assert_eq!(disk.read_file("bucket/obj/xl.meta").await.unwrap(), v1);

            // Atomic overwrite v1 -> v2 using full POSIX durability protocol:
            disk.create_dir_all(".rustfs.sys/tmp/tx2").await.unwrap();
            disk.write_file(".rustfs.sys/tmp/tx2/xl.meta", v2.clone())
                .await
                .unwrap();
            disk.fsync_file(".rustfs.sys/tmp/tx2/xl.meta")
                .await
                .unwrap();
            disk.rename(".rustfs.sys/tmp/tx2/xl.meta", "bucket/obj/xl.meta")
                .await
                .unwrap();
            disk.fsync_dir("bucket/obj").await.unwrap();

            disk.crash_and_reboot();
            assert_eq!(disk.read_file("bucket/obj/xl.meta").await.unwrap(), v2);
        }
    }

    #[tokio::test]
    async fn alice_crash_before_fsync_dir_with_fsynced_temp_is_strictly_old_or_new() {
        let v1 = Bytes::from(vec![0xAAu8; 2 * ALICE_BLOCK_SIZE + 19]);
        let v2 = Bytes::from(vec![0xBBu8; 3 * ALICE_BLOCK_SIZE + 29]);
        let mut saw_v1 = false;
        let mut saw_v2 = false;

        for seed in 1..=64u64 {
            let disk = SimDiskIo::new("alice-pre-dir-sync", SimRng::from_seed(seed));
            disk.create_dir_all("bucket/obj").await.unwrap();
            disk.write_file("bucket/obj/xl.meta", v1.clone())
                .await
                .unwrap();
            disk.fsync_file("bucket/obj/xl.meta").await.unwrap();
            fsync_chain(&disk, "bucket/obj").await;

            // Stage v2 AND fsync_file(tmp), then rename into bucket/obj, then crash BEFORE fsync_dir!
            disk.create_dir_all(".rustfs.sys/tmp/tx").await.unwrap();
            disk.write_file(".rustfs.sys/tmp/tx/xl.meta", v2.clone())
                .await
                .unwrap();
            disk.fsync_file(".rustfs.sys/tmp/tx/xl.meta").await.unwrap();
            disk.rename(".rustfs.sys/tmp/tx/xl.meta", "bucket/obj/xl.meta")
                .await
                .unwrap();

            disk.crash_and_reboot_alice();

            let after = disk.read_file("bucket/obj/xl.meta").await.unwrap();
            if after == v1 {
                saw_v1 = true;
            } else if after == v2 {
                saw_v2 = true;
            } else {
                panic!(
                    "seed={seed}: observed non-atomic chimera length={}",
                    after.len()
                );
            }
        }

        assert!(
            saw_v1 && saw_v2,
            "ALICE dentry writeback must explore both pre-rename (v1) and post-rename (v2) states"
        );
    }

    #[tokio::test]
    async fn alice_crash_is_bit_deterministic_and_preserves_cross_dir_durable_rename() {
        for seed in 1..=32u64 {
            let d1 = SimDiskIo::new("d", SimRng::from_seed(seed));
            let d2 = SimDiskIo::new("d", SimRng::from_seed(seed));
            for d in [&d1, &d2] {
                d.set_faults(DiskFaultConfig {
                    crash_semantics: CrashSemantics::DirtySubsetAndSectorTear,
                    ..Default::default()
                });
                d.create_dir_all("src_dir").await.unwrap();
                d.create_dir_all("dst_dir").await.unwrap();
                d.create_dir_all("dirty_dir").await.unwrap();
                d.write_file(
                    "src_dir/committed.bin",
                    Bytes::from_static(b"durable-bytes"),
                )
                .await
                .unwrap();
                d.fsync_file("src_dir/committed.bin").await.unwrap();
                fsync_chain(d, "src_dir").await;
                fsync_chain(d, "dst_dir").await;
                fsync_chain(d, "dirty_dir").await;

                // Cross-directory rename without fsync_dir on either src_dir or dst_dir,
                // plus an un-fsynced dirty file inside an fsynced directory (`dirty_dir`).
                d.rename("src_dir/committed.bin", "dst_dir/committed.bin")
                    .await
                    .unwrap();
                d.write_file("dirty_dir/dirty.bin", Bytes::from(vec![0x7Fu8; 9000]))
                    .await
                    .unwrap();
                d.fsync_dir("dirty_dir").await.unwrap();
                d.crash_and_reboot();
            }

            assert_eq!(d1.durable_state_hash(), d2.durable_state_hash());

            // `committed.bin` was durable before cross-directory rename -> must exist intact!
            let in_src = d1.read_file("src_dir/committed.bin").await.ok();
            let in_dst = d1.read_file("dst_dir/committed.bin").await.ok();
            assert!(
                in_src.as_deref() == Some(b"durable-bytes".as_slice())
                    || in_dst.as_deref() == Some(b"durable-bytes".as_slice()),
                "seed={seed}: durable file must never vanish on cross-directory rename"
            );
            assert!(
                !(in_src.is_some() && in_dst.is_some()),
                "seed={seed}: single rename must never duplicate durable file into both directories"
            );
        }
    }

    #[tokio::test]
    async fn sim_disk_perf_tracks_fg_vs_bg_iops_bytes_and_metrics() {
        let clock = SimClock::new().with_auto_advance(true);
        let disk = SimDiskIo::new_with_perf(
            "hdd-0",
            SimRng::from_seed(31),
            clock,
            DiskPerfConfig::hdd_default(),
        );
        let payload = Bytes::from(vec![0xAB; 4096]);
        with_io_class(IoClass::ForegroundWrite, async {
            disk.write_file("b/k/fg", payload.clone()).await.unwrap();
            disk.fsync_file("b/k/fg").await.unwrap();
        })
        .await;
        with_io_class(IoClass::ScannerBitrot, async {
            let got = disk.read_file("b/k/fg").await.unwrap();
            assert_eq!(got.len(), 4096);
        })
        .await;
        let m = disk.metrics_snapshot();
        assert_eq!(m.fg_ops_total, 2);
        assert_eq!(m.fg_bytes_total, 4096);
        assert_eq!(m.bg_ops_total, 1);
        assert_eq!(m.bg_bytes_total, 4096);
        assert_eq!(m.fg_write_latencies_ns.len(), 2);
        assert!(m.bg_window_peak_iops >= 1);
        assert_eq!(m.bg_window_peak_bytes_per_sec, 4096);
    }

    #[tokio::test]
    async fn fg_priority_queue_preempts_queued_bg_without_exceeding_100_pct_utilization() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let clock = SimClock::new(); // discrete-event mode (auto_advance = false)
        let mut perf = DiskPerfConfig::hdd_default();
        perf.base_write_latency_us = 10_000; // 10ms per write
        perf.base_read_latency_us = 4_000; // 4ms per read
        perf.max_iops = 1_000; // 1ms floor so base latency dominates
        perf.fg_priority_queue = true;

        let disk = Arc::new(SimDiskIo::new_with_perf(
            "hdd-prio",
            SimRng::from_seed(77),
            clock.clone(),
            perf,
        ));

        // Seed file without perf first so read_file succeeds.
        disk.set_perf_config(None);
        disk.write_file("b/hot", Bytes::from_static(b"payload"))
            .await
            .unwrap();
        let mut perf_on = DiskPerfConfig::hdd_default();
        perf_on.base_write_latency_us = 10_000;
        perf_on.base_read_latency_us = 4_000;
        perf_on.max_iops = 1_000;
        perf_on.fg_priority_queue = true;
        disk.set_perf_config(Some(perf_on));
        disk.reset_metrics();

        let completion_log = Arc::new(Mutex::new(Vec::<(&'static str, u64)>::new()));
        let done = Arc::new(AtomicUsize::new(0));

        // t=0ms: BG1 starts a 10ms write (occupies head [0ms, 10ms)).
        let d_bg1 = Arc::clone(&disk);
        let log_bg1 = Arc::clone(&completion_log);
        let done_bg1 = Arc::clone(&done);
        let c_bg1 = clock.clone();
        tokio::spawn(with_io_class(IoClass::ScannerBitrot, async move {
            d_bg1
                .write_file("b/bg1", Bytes::from_static(b"bg1"))
                .await
                .unwrap();
            log_bg1
                .lock()
                .unwrap()
                .push(("bg1", c_bg1.global_instant().as_millis()));
            done_bg1.fetch_add(1, Ordering::SeqCst);
        }));

        // t=1ms: BG2 arrives while BG1 is on the head -> parks in bg_waiters.
        let d_bg2 = Arc::clone(&disk);
        let log_bg2 = Arc::clone(&completion_log);
        let done_bg2 = Arc::clone(&done);
        let c_bg2 = clock.clone();
        tokio::spawn(with_io_class(IoClass::ScannerHeal, async move {
            c_bg2.sleep(Duration::from_millis(1)).await;
            d_bg2
                .write_file("b/bg2", Bytes::from_static(b"bg2"))
                .await
                .unwrap();
            log_bg2
                .lock()
                .unwrap()
                .push(("bg2", c_bg2.global_instant().as_millis()));
            done_bg2.fetch_add(1, Ordering::SeqCst);
        }));

        // t=3ms: FG arrives while BG1 has 7ms residual service time and BG2 is queued.
        // FG MUST wait the exact 7ms residual of BG1 (start at 10ms, finish at 14ms),
        // preempting BG2 which MUST be delayed to [14ms, 24ms)!
        let d_fg = Arc::clone(&disk);
        let log_fg = Arc::clone(&completion_log);
        let done_fg = Arc::clone(&done);
        let c_fg = clock.clone();
        tokio::spawn(with_io_class(IoClass::ForegroundRead, async move {
            c_fg.sleep(Duration::from_millis(3)).await;
            let _ = d_fg.read_file("b/hot").await.unwrap();
            log_fg
                .lock()
                .unwrap()
                .push(("fg", c_fg.global_instant().as_millis()));
            done_fg.fetch_add(1, Ordering::SeqCst);
        }));

        assert!(
            clock
                .drive_until(Duration::from_secs(1), || done.load(Ordering::SeqCst) == 3)
                .await
        );

        let timeline = completion_log.lock().unwrap().clone();
        assert_eq!(timeline, vec![("bg1", 10), ("fg", 14), ("bg2", 24)]);

        let m = disk.metrics_snapshot();
        let total_elapsed_ns = clock.global_instant().0;
        assert!(
            (24_000_000..24_001_000).contains(&total_elapsed_ns),
            "unexpected elapsed={total_elapsed_ns}"
        );
        assert!(
            m.busy_ns_total <= total_elapsed_ns,
            "drive utilization exceeded 100%: busy={} > elapsed={}",
            m.busy_ns_total,
            total_elapsed_ns
        );
        assert_eq!(m.busy_ns_total, total_elapsed_ns);
        assert!(
            (7_000_000..7_001_000).contains(&m.fg_queue_wait_ns_total),
            "expected ~7ms residual tail wait, got {}",
            m.fg_queue_wait_ns_total
        );
    }

    #[tokio::test]
    async fn gray_slowdown_and_offline_or_not_found_prechecks_behave_accurately() {
        let clock = SimClock::new().with_auto_advance(true);
        let mut perf = DiskPerfConfig::flash_default();
        perf.base_write_latency_us = 200;
        perf.max_iops = 100_000;
        let disk = SimDiskIo::new_with_perf("nvme-0", SimRng::from_seed(5), clock.clone(), perf);

        // Offline, NotFound, InvalidPath, and NoSpace errors MUST NOT inflate metrics or advance head.
        disk.set_offline(true);
        assert_eq!(
            disk.write_file("b/x", Bytes::from_static(b"123")).await,
            Err(DiskError::Offline)
        );
        disk.set_offline(false);
        assert_eq!(
            disk.fsync_file("b/missing").await,
            Err(DiskError::NotFound("b/missing".to_string()))
        );
        assert_eq!(
            disk.remove_file("b/missing").await,
            Err(DiskError::NotFound("b/missing".to_string()))
        );
        disk.set_capacity_bytes(Some(2));
        assert_eq!(
            disk.write_file("b/too-big", Bytes::from_static(b"1234"))
                .await,
            Err(DiskError::NoSpace)
        );
        disk.set_capacity_bytes(None);

        let m0 = disk.metrics_snapshot();
        assert_eq!(m0.fg_ops_total, 0);
        assert_eq!(m0.bg_ops_total, 0);
        assert_eq!(clock.global_instant().0, 0);

        // Healthy write (factor=1) takes ~200us; gray-slow write (factor=5) takes ~1000us.
        disk.write_file("b/ok1", Bytes::from_static(b"ab"))
            .await
            .unwrap();
        let t1 = clock.global_instant().0;
        assert!(
            (200_000..250_000).contains(&t1),
            "unexpected healthy t1={t1}"
        );

        disk.set_gray_slowdown(5);
        disk.write_file("b/ok2", Bytes::from_static(b"ab"))
            .await
            .unwrap();
        let dt_slow = clock.global_instant().0 - t1;
        assert!(
            (1_000_000..1_100_000).contains(&dt_slow),
            "expected 5x slowdown (~1ms), got {dt_slow}ns"
        );
    }
}
