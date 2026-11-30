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
//! `rename` -> `fsync_dir` durability protocol can be tested against:
//! - Abrupt power loss ([`SimDiskIo::crash_and_reboot`])
//! - ALICE-style reordered/partial dirty page-cache writeback & silent sector
//!   tearing ([`SimDiskIo::crash_and_reboot_with_reordered_writeback`])
//! - Torn writes, silent bitrot, tail truncation, latent sector errors (LSE),
//!   phantom/lost writes, `fsync` EIO ("fsyncgate"), `ENOSPC`, `EROFS`
//!   read-only mounts, fail-slow drive latency, and offline drives.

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
    #[error("read-only filesystem (EROFS): {0}")]
    ReadOnly(String),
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
        std::io::ErrorKind::ReadOnlyFilesystem => DiskError::ReadOnly(path.to_string()),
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

/// Fault injection parameters for a simulated drive.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DiskFaultConfig {
    /// Drive completely unreachable (`DiskError::Offline`).
    pub offline: bool,
    /// Drive remounted read-only (`DiskError::ReadOnly` on all mutating ops).
    #[serde(default)]
    pub read_only: bool,
    /// Optional byte quota; writes exceeding this fail with `DiskError::NoSpace`.
    pub capacity_bytes: Option<u64>,
    /// Probability `[0.0, 1.0]` of an injected write/rename/remove I/O error.
    pub write_error_prob: f64,
    /// Probability `[0.0, 1.0]` of an injected read/list/stat I/O error.
    pub read_error_prob: f64,
    /// Probability `[0.0, 1.0]` that a write tears (persists only a prefix) before returning `Io`.
    pub torn_write_prob: f64,
    /// Probability `[0.0, 1.0]` that `fsync_file` or `fsync_dir` fails with EIO ("fsyncgate").
    #[serde(default)]
    pub fsync_error_prob: f64,
    /// Probability `[0.0, 1.0]` of a phantom/lost write where `fsync_file` returns `Ok(())`
    /// while silently failing to persist the new bytes to durable media.
    #[serde(default)]
    pub lost_write_prob: f64,
    /// Minimum virtual I/O latency in milliseconds (fail-slow gray-failure drive modeling).
    #[serde(default)]
    pub min_io_delay_ms: u64,
    /// Maximum virtual I/O latency in milliseconds.
    #[serde(default)]
    pub max_io_delay_ms: u64,
    /// Probability `[0.0, 1.0]` per dirty inode/dir entry of partial/reordered page-cache
    /// flush during [`SimDiskIo::crash_and_reboot_with_reordered_writeback`].
    #[serde(default)]
    pub partial_flush_prob: f64,
}

/// Inode tracked separately from directory entries so file bytes and names
/// become durable at different barriers.
///
/// - [`DiskIo::fsync_file`] copies `volatile_data` into `durable_data` and does
///   not publish the directory entry.
/// - [`DiskIo::fsync_dir`] publishes this directory's child names and makes the
///   directory reachable from the filesystem root. It does **not** flush dirty
///   file bytes.
#[derive(Clone, Debug)]
struct Inode {
    is_dir: bool,
    volatile_data: Bytes,
    durable_data: Option<Bytes>,
    volatile_children: BTreeMap<String, u64>,
    durable_children: BTreeMap<String, u64>,
}

impl Inode {
    fn file() -> Self {
        Self {
            is_dir: false,
            volatile_data: Bytes::new(),
            durable_data: None,
            volatile_children: BTreeMap::new(),
            durable_children: BTreeMap::new(),
        }
    }

    fn dir() -> Self {
        Self {
            is_dir: true,
            volatile_data: Bytes::new(),
            durable_data: None,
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
    /// Inode IDs affected by persistent Latent Sector Errors (LSE) returning EIO on read.
    lse_inodes: BTreeSet<u64>,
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
            lse_inodes: BTreeSet::new(),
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

    fn ensure_writable(&self, path: &str) -> Result<(), DiskError> {
        self.ensure_online()?;
        if self.faults.read_only {
            Err(DiskError::ReadOnly(path.to_string()))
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

    /// Link each path component into its parent's durable directory so a nested
    /// `fsync_dir` stays reachable after power loss. Sibling entries of those
    /// parents are left untouched — only this chain is published.
    fn publish_volatile_path(&mut self, path: &str) {
        let mut parent = self.root;
        for part in path.split('/').filter(|part| !part.is_empty()) {
            let Some(child) = self
                .inodes
                .get(&parent)
                .and_then(|inode| inode.volatile_children.get(part))
                .copied()
            else {
                return;
            };
            self.inodes
                .get_mut(&parent)
                .expect("parent inode")
                .durable_children
                .insert(part.to_string(), child);
            parent = child;
        }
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

    fn crash_and_reboot(&mut self) {
        for inode in self.inodes.values_mut() {
            inode.volatile_children = inode.durable_children.clone();
            if !inode.is_dir {
                inode.volatile_data = inode.durable_data.clone().unwrap_or_else(Bytes::new);
            }
        }
        self.gc_unreachable();
        self.crash_count += 1;
    }

    /// ALICE-style crash consistency simulation (Pillai et al., OSDI '14):
    /// before power loss, dirty page-cache data and directory entries may be
    /// partially flushed out of order, and dirty file overwrites can tear at
    /// sector boundaries (mixing old durable blocks with new volatile bytes or
    /// zero-filled tails) without ever having returned `EIO` to `write_file`.
    fn crash_and_reboot_with_reordered_writeback(&mut self, rng: &SimRng) {
        let flush_prob = if self.faults.partial_flush_prob > 0.0 {
            self.faults.partial_flush_prob
        } else {
            0.5
        };

        let inode_ids: Vec<u64> = self.inodes.keys().copied().collect();
        for id in inode_ids {
            let Some(inode) = self.inodes.get_mut(&id) else {
                continue;
            };
            if inode.is_dir {
                // Independently flush a random subset of dirty directory additions/removals.
                let mut next_durable = inode.durable_children.clone();
                let all_names: BTreeSet<String> = inode
                    .volatile_children
                    .keys()
                    .chain(inode.durable_children.keys())
                    .cloned()
                    .collect();
                for name in all_names {
                    let v = inode.volatile_children.get(&name).copied();
                    let d = inode.durable_children.get(&name).copied();
                    if v != d && rng.gen_bool(flush_prob) {
                        match v {
                            Some(child_id) => {
                                next_durable.insert(name, child_id);
                            }
                            None => {
                                next_durable.remove(&name);
                            }
                        }
                    }
                }
                inode.durable_children = next_durable.clone();
                inode.volatile_children = next_durable;
            } else {
                let is_dirty = inode
                    .durable_data
                    .as_ref()
                    .is_none_or(|d| d != &inode.volatile_data);
                if is_dirty && rng.gen_bool(flush_prob) {
                    // Decide between full out-of-order flush vs silent power-loss sector tear.
                    let roll = rng.gen_range_usize(3);
                    let persisted = match roll {
                        0 => inode.volatile_data.clone(),
                        1 => {
                            // Silent prefix tear (e.g., partial sector writeback / zero tail).
                            let v = &inode.volatile_data;
                            if v.len() > 1 {
                                let cut = if v.len() > 512 {
                                    (1 + rng.gen_range_usize(v.len() / 512)) * 512
                                } else {
                                    1 + rng.gen_range_usize(v.len() - 1)
                                }
                                .min(v.len() - 1);
                                let mut torn = Vec::with_capacity(v.len());
                                torn.extend_from_slice(&v[..cut]);
                                if let Some(old) = &inode.durable_data {
                                    // Mix prefix of new bytes with suffix of old durable bytes!
                                    if old.len() > cut {
                                        torn.extend_from_slice(&old[cut..]);
                                    } else {
                                        torn.resize(v.len(), 0u8);
                                    }
                                } else {
                                    torn.resize(v.len(), 0u8);
                                }
                                Bytes::from(torn)
                            } else {
                                Bytes::new()
                            }
                        }
                        _ => {
                            // Zero-length or partial truncation on un-fsynced write.
                            let v = &inode.volatile_data;
                            if v.len() > 1 {
                                let cut = 1 + rng.gen_range_usize(v.len() - 1);
                                v.slice(..cut)
                            } else {
                                Bytes::new()
                            }
                        }
                    };
                    inode.durable_data = Some(persisted.clone());
                    inode.volatile_data = persisted;
                } else {
                    inode.volatile_data = inode.durable_data.clone().unwrap_or_else(Bytes::new);
                }
            }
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
        self.lse_inodes.retain(|id| reachable.contains(id));
    }

    fn walk(
        &self,
        id: u64,
        prefix: &str,
        durable: bool,
        visited: &mut BTreeSet<u64>,
        files: &mut Vec<(String, Bytes)>,
        dirs: &mut Vec<String>,
    ) {
        if !visited.insert(id) {
            return;
        }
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
                self.walk(*child, &path, durable, visited, files, dirs);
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
/// - **Power loss ([`SimDiskIo::crash_and_reboot`])**: restores every inode
///   from its durable bytes and durable directory links.
/// - **ALICE reordered writeback ([`SimDiskIo::crash_and_reboot_with_reordered_writeback`])**:
///   explores partial out-of-order page-cache flushes and silent sector tears.
/// - **Bitrot, tail truncation, LSE, lost writes, `fsync` EIO, `EROFS`, fail-slow
///   I/O latency, `ENOSPC`, torn writes, and offline drives**.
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

    /// Create a simulated disk attached to a [`SimClock`] so fail-slow I/O
    /// latency faults (`min_io_delay_ms` / `max_io_delay_ms`) advance virtual time.
    pub fn with_clock(id: impl Into<String>, rng: SimRng, clock: SimClock) -> Self {
        Self {
            inner: Arc::new(Mutex::new(SimDiskInner::empty(id.into()))),
            rng,
            clock: Some(clock),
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

    pub fn faults(&self) -> DiskFaultConfig {
        self.inner
            .lock()
            .expect("SimDiskIo lock poisoned")
            .faults
            .clone()
    }

    pub fn set_offline(&self, offline: bool) {
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        inner.faults.offline = offline;
    }

    pub fn set_read_only(&self, read_only: bool) {
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        inner.faults.read_only = read_only;
    }

    pub fn is_read_only(&self) -> bool {
        self.inner
            .lock()
            .expect("SimDiskIo lock poisoned")
            .faults
            .read_only
    }

    pub fn set_io_delay_ms(&self, min_ms: u64, max_ms: u64) {
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        inner.faults.min_io_delay_ms = min_ms;
        inner.faults.max_io_delay_ms = max_ms.max(min_ms);
    }

    pub fn set_capacity_bytes(&self, capacity_bytes: Option<u64>) {
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        inner.faults.capacity_bytes = capacity_bytes;
    }

    pub fn is_offline(&self) -> bool {
        self.inner
            .lock()
            .expect("SimDiskIo lock poisoned")
            .faults
            .offline
    }

    async fn maybe_io_delay(&self) {
        let Some(clock) = &self.clock else {
            return;
        };
        let (min_ms, max_ms) = {
            let inner = self.inner.lock().expect("SimDiskIo lock poisoned");
            (inner.faults.min_io_delay_ms, inner.faults.max_io_delay_ms)
        };
        if max_ms == 0 {
            return;
        }
        let delay_ms = if max_ms <= min_ms {
            min_ms
        } else {
            min_ms + self.rng.gen_range_usize((max_ms - min_ms + 1) as usize) as u64
        };
        if delay_ms > 0 {
            clock.sleep(Duration::from_millis(delay_ms)).await;
        }
    }

    /// Simulate an abrupt power failure and reboot: every un-fsynced write or
    /// directory mutation is lost, and the OS boots from the durable image.
    pub fn crash_and_reboot(&self) {
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        inner.crash_and_reboot();
    }

    /// Simulate an ALICE-style power failure where dirty page-cache writes and
    /// directory entries may be partially flushed out-of-order or silently torn
    /// at sector boundaries before reboot.
    pub fn crash_and_reboot_with_reordered_writeback(&self) {
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        inner.crash_and_reboot_with_reordered_writeback(&self.rng);
    }

    /// Deterministically corrupt one byte of `path` on both volatile and durable
    /// layers (silent bitrot). Returns `true` if the file existed and was flipped.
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
        if let Some(durable_bytes) = inode.durable_data.as_ref()
            && !durable_bytes.is_empty()
        {
            let mut durable = durable_bytes.to_vec();
            let d_idx = idx % durable.len();
            durable[d_idx] ^= 0xFF;
            inode.durable_data = Some(Bytes::from(durable));
        }
        inode.volatile_data = bytes;
        true
    }

    /// Deterministically inject a persistent Latent Sector Error (LSE) on `path`:
    /// subsequent reads of that inode fail with `DiskError::Io("latent sector error")`
    /// until the file is rewritten or replaced.
    pub fn inject_latent_sector_error(&self, path: &str) -> bool {
        let Ok(norm) = normalize_path(path) else {
            return false;
        };
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        let Some(id) = inner.lookup(&norm, false) else {
            return false;
        };
        if inner.inodes.get(&id).is_some_and(|inode| !inode.is_dir) {
            inner.lse_inodes.insert(id);
            true
        } else {
            false
        }
    }

    /// Clear all injected latent sector errors on this drive.
    pub fn clear_latent_sector_errors(&self) {
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        inner.lse_inodes.clear();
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
        if let Some(durable_bytes) = inode.durable_data.as_ref()
            && durable_bytes.len() > trim_bytes
        {
            inode.durable_data = Some(durable_bytes.slice(..durable_bytes.len() - trim_bytes));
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
        let mut visited = BTreeSet::new();
        let mut files = Vec::new();
        let mut dirs = Vec::new();
        inner.walk(inner.root, "", false, &mut visited, &mut files, &mut dirs);
        files.into_iter().map(|(path, _)| path).collect()
    }

    /// Return all file paths currently present in the durable (post-fsync) image.
    pub fn durable_files(&self) -> Vec<String> {
        let inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        let mut visited = BTreeSet::new();
        let mut files = Vec::new();
        let mut dirs = Vec::new();
        inner.walk(inner.root, "", true, &mut visited, &mut files, &mut dirs);
        files.into_iter().map(|(path, _)| path).collect()
    }

    /// Return paths whose volatile contents or visibility are NOT yet durably synced.
    pub fn dirty_file_paths(&self) -> Vec<String> {
        let inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        let mut v_visited = BTreeSet::new();
        let mut v_files = Vec::new();
        let mut v_dirs = Vec::new();
        inner.walk(
            inner.root,
            "",
            false,
            &mut v_visited,
            &mut v_files,
            &mut v_dirs,
        );

        let mut d_visited = BTreeSet::new();
        let mut d_files = Vec::new();
        let mut d_dirs = Vec::new();
        inner.walk(
            inner.root,
            "",
            true,
            &mut d_visited,
            &mut d_files,
            &mut d_dirs,
        );

        let d_map: BTreeMap<String, Bytes> = d_files.into_iter().collect();
        let mut dirty = Vec::new();
        for (path, data) in v_files {
            if d_map.get(&path) != Some(&data) {
                dirty.push(path);
            }
        }
        dirty
    }

    /// Compute a collision-free length-prefixed SHA-256 digest of the durable namespace.
    pub fn durable_state_hash(&self) -> [u8; 32] {
        let inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        let mut visited = BTreeSet::new();
        let mut files = Vec::new();
        let mut dirs = Vec::new();
        inner.walk(inner.root, "", true, &mut visited, &mut files, &mut dirs);
        let mut hasher = Sha256::new();
        for dir in dirs {
            hasher.update(b"D");
            hasher.update((dir.len() as u64).to_le_bytes());
            hasher.update(dir.as_bytes());
        }
        for (path, data) in files {
            hasher.update(b"F");
            hasher.update((path.len() as u64).to_le_bytes());
            hasher.update(path.as_bytes());
            hasher.update((data.len() as u64).to_le_bytes());
            hasher.update(&data);
        }
        hasher.finalize().into()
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
        let norm = normalize_path(path)?;
        self.maybe_io_delay().await;
        {
            let inner = self.inner.lock().expect("SimDiskIo lock poisoned");
            inner.ensure_online()?;
            inner.check_can_ensure_dir(&norm)?;
        }
        self.simulate_io(DiskOpKind::Meta, 0).await;
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        inner.ensure_writable(path)?;
        inner.ensure_volatile_dir(&norm)?;
        Ok(())
    }

    async fn write_file(&self, path: &str, data: Bytes) -> Result<(), DiskError> {
        let norm = normalize_path(path)?;
        if norm.is_empty() {
            return Err(DiskError::InvalidPath(path.to_string()));
        }
        self.maybe_io_delay().await;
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
        inner.ensure_writable(path)?;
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
            inner.inodes.get_mut(&id).expect("file inode").volatile_data = stored;
            // Rewriting an inode remaps bad sectors on healthy rewrite.
            inner.lse_inodes.remove(&id);
        } else {
            let id = inner.alloc(false);
            inner.inodes.get_mut(&id).expect("new file").volatile_data = stored;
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
        let norm = normalize_path(path)?;
        self.maybe_io_delay().await;
        let (result, len) = {
            let inner = self.inner.lock().expect("SimDiskIo lock poisoned");
            inner.ensure_online()?;
            if self.rng.gen_bool(inner.faults.read_error_prob) {
                return Err(DiskError::Io("injected read failure".to_string()));
            }
            let id = inner
                .lookup(&norm, false)
                .ok_or_else(|| DiskError::NotFound(path.to_string()))?;
            if inner.lse_inodes.contains(&id) {
                return Err(DiskError::Io(format!("latent sector error on {path}")));
            }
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
        let src = normalize_path(from)?;
        let dst = normalize_path(to)?;
        if src.is_empty() || dst.is_empty() {
            return Err(DiskError::InvalidPath(from.to_string()));
        }
        self.maybe_io_delay().await;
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
        inner.ensure_writable(to)?;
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
        if src == dst {
            return Ok(());
        }
        let src_is_dir = inner.inodes.get(&src_id).is_some_and(|inode| inode.is_dir);
        // Prevent directory inode cycles (`rename("a", "a/b")`).
        if src_is_dir && dst.starts_with(&format!("{src}/")) {
            return Err(DiskError::InvalidPath(to.to_string()));
        }
        let (dst_parent, dst_name) = split_parent(&dst);
        let dst_parent_id = inner.ensure_volatile_dir(dst_parent)?;
        if let Some(existing_dst_id) = inner
            .inodes
            .get(&dst_parent_id)
            .and_then(|inode| inode.volatile_children.get(dst_name))
            .copied()
            && let Some(existing_dst) = inner.inodes.get(&existing_dst_id)
        {
            match (src_is_dir, existing_dst.is_dir) {
                (false, true) => return Err(DiskError::AlreadyExists(to.to_string())),
                (true, false) => return Err(DiskError::InvalidPath(to.to_string())),
                (true, true) if !existing_dst.volatile_children.is_empty() => {
                    return Err(DiskError::AlreadyExists(to.to_string()));
                }
                _ => {}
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
        let norm = normalize_path(path)?;
        if norm.is_empty() {
            return Err(DiskError::InvalidPath(path.to_string()));
        }
        self.maybe_io_delay().await;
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
        inner.ensure_writable(path)?;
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
        let norm = normalize_path(path)?;
        self.maybe_io_delay().await;
        self.inner
            .lock()
            .expect("SimDiskIo lock poisoned")
            .ensure_online()?;
        self.simulate_io(DiskOpKind::Meta, 0).await;
        let mut inner = self.inner.lock().expect("SimDiskIo lock poisoned");
        inner.ensure_writable(path)?;
        if self.rng.gen_bool(inner.faults.write_error_prob) {
            return Err(DiskError::Io("injected remove_dir_all failure".to_string()));
        }
        if norm.is_empty() {
            let root = inner.root;
            if let Some(inode) = inner.inodes.get_mut(&root) {
                inode.volatile_children.clear();
            }
            return Ok(());
        }
        let (parent, name) = split_parent(&norm);
        let parent_id = inner
            .lookup(parent, false)
            .ok_or_else(|| DiskError::NotFound(path.to_string()))?;
        let removed = inner
            .inodes
            .get_mut(&parent_id)
            .expect("parent")
            .volatile_children
            .remove(name);
        if removed.is_none() {
            return Err(DiskError::NotFound(path.to_string()));
        }
        Ok(())
    }

    async fn fsync_file(&self, path: &str) -> Result<(), DiskError> {
        let norm = normalize_path(path)?;
        self.maybe_io_delay().await;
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
        if self.rng.gen_bool(inner.faults.fsync_error_prob) {
            return Err(DiskError::Io("injected fsync_file EIO".to_string()));
        }
        let id = inner
            .lookup(&norm, false)
            .ok_or_else(|| DiskError::NotFound(path.to_string()))?;
        let lost_write = self.rng.gen_bool(inner.faults.lost_write_prob);
        let inode = inner.inodes.get_mut(&id).expect("inode");
        if inode.is_dir {
            return Err(DiskError::InvalidPath(path.to_string()));
        }
        if !lost_write {
            inode.durable_data = Some(inode.volatile_data.clone());
        }
        Ok(())
    }

    async fn fsync_dir(&self, path: &str) -> Result<(), DiskError> {
        let norm = normalize_path(path)?;
        self.maybe_io_delay().await;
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
        if self.rng.gen_bool(inner.faults.fsync_error_prob) {
            return Err(DiskError::Io("injected fsync_dir EIO".to_string()));
        }
        let id = inner
            .lookup(&norm, false)
            .ok_or_else(|| DiskError::NotFound(path.to_string()))?;
        if !inner.inodes.get(&id).is_some_and(|inode| inode.is_dir) {
            return Err(DiskError::InvalidPath(path.to_string()));
        }
        if !norm.is_empty() {
            inner.publish_volatile_path(&norm);
        }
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
        let norm = normalize_path(path)?;
        self.maybe_io_delay().await;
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
        if self.rng.gen_bool(inner.faults.read_error_prob) {
            return Err(DiskError::Io("injected list_dir failure".to_string()));
        }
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
        let norm = normalize_path(path)?;
        self.maybe_io_delay().await;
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
        if self.rng.gen_bool(inner.faults.read_error_prob) {
            return Err(DiskError::Io("injected stat failure".to_string()));
        }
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

    #[tokio::test]
    async fn power_loss_drops_unfsynced_writes_and_preserves_fsynced_commits() {
        let disk = SimDiskIo::new("d1", SimRng::from_seed(7));
        disk.create_dir_all("bucket/obj").await.unwrap();
        disk.write_file("bucket/obj/xl.meta", Bytes::from_static(b"v1"))
            .await
            .unwrap();
        disk.fsync_file("bucket/obj/xl.meta").await.unwrap();
        disk.fsync_dir("bucket/obj").await.unwrap();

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
        disk.fsync_dir("bucket/obj").await.unwrap();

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
        disk.fsync_dir("bucket/obj").await.unwrap();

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
    async fn posix_rename_rejects_cycles_and_type_mismatches() {
        let disk = SimDiskIo::new("d1", SimRng::from_seed(17));
        disk.create_dir_all("dir_a/sub").await.unwrap();
        disk.write_file("file_x", Bytes::from_static(b"hello"))
            .await
            .unwrap();
        disk.write_file("dir_a/sub/f", Bytes::from_static(b"1"))
            .await
            .unwrap();

        // Ancestor into descendant must fail (no inode cycle!).
        assert!(matches!(
            disk.rename("dir_a", "dir_a/sub/loop").await,
            Err(DiskError::InvalidPath(_))
        ));
        // File overwriting directory must fail.
        assert!(matches!(
            disk.rename("file_x", "dir_a").await,
            Err(DiskError::AlreadyExists(_))
        ));
        // Directory overwriting file must fail.
        assert!(matches!(
            disk.rename("dir_a/sub", "file_x").await,
            Err(DiskError::InvalidPath(_))
        ));
        // Non-empty directory overwrite must fail.
        disk.create_dir_all("dir_b").await.unwrap();
        assert!(matches!(
            disk.rename("dir_b", "dir_a").await,
            Err(DiskError::AlreadyExists(_))
        ));
    }

    #[tokio::test]
    async fn read_only_fsync_eio_lse_and_lost_write_faults_behave_realistically() {
        let disk = SimDiskIo::new("d1", SimRng::from_seed(33));
        disk.write_file("b/f", Bytes::from_static(b"v1"))
            .await
            .unwrap();
        disk.fsync_file("b/f").await.unwrap();
        disk.fsync_dir("b").await.unwrap();

        // Read-only mount rejects mutations while allowing reads.
        disk.set_read_only(true);
        assert!(matches!(
            disk.write_file("b/f2", Bytes::from_static(b"x")).await,
            Err(DiskError::ReadOnly(_))
        ));
        assert_eq!(
            disk.read_file("b/f").await.unwrap(),
            Bytes::from_static(b"v1")
        );
        disk.set_read_only(false);

        // fsyncgate EIO on fsync_file leaves durable media at v1.
        disk.set_faults(DiskFaultConfig {
            fsync_error_prob: 1.0,
            ..Default::default()
        });
        disk.write_file("b/f", Bytes::from_static(b"v2-unflushed"))
            .await
            .unwrap();
        assert!(matches!(
            disk.fsync_file("b/f").await,
            Err(DiskError::Io(_))
        ));
        disk.set_faults(DiskFaultConfig::default());
        disk.crash_and_reboot();
        assert_eq!(
            disk.read_file("b/f").await.unwrap(),
            Bytes::from_static(b"v1")
        );

        // Phantom / lost write: fsync_file returns Ok, yet durable layer retains v1.
        disk.set_faults(DiskFaultConfig {
            lost_write_prob: 1.0,
            ..Default::default()
        });
        disk.write_file("b/f", Bytes::from_static(b"v3-phantom"))
            .await
            .unwrap();
        disk.fsync_file("b/f").await.unwrap();
        disk.set_faults(DiskFaultConfig::default());
        disk.crash_and_reboot();
        assert_eq!(
            disk.read_file("b/f").await.unwrap(),
            Bytes::from_static(b"v1")
        );

        // Latent sector error fails read deterministically until rewritten.
        assert!(disk.inject_latent_sector_error("b/f"));
        assert!(matches!(disk.read_file("b/f").await, Err(DiskError::Io(_))));
        disk.write_file("b/f", Bytes::from_static(b"v4-healed"))
            .await
            .unwrap();
        assert_eq!(
            disk.read_file("b/f").await.unwrap(),
            Bytes::from_static(b"v4-healed")
        );
    }

    #[tokio::test]
    async fn alice_reordered_writeback_can_expose_unfsynced_sector_tear() {
        let mut saw_tear_or_partial = false;
        let old_bytes = Bytes::from(vec![b'A'; 1024]);
        let new_bytes = Bytes::from(vec![b'B'; 1024]);
        for seed in 1..=30u64 {
            let disk = SimDiskIo::new("alice", SimRng::from_seed(seed));
            disk.write_file("b/k", old_bytes.clone()).await.unwrap();
            disk.fsync_file("b/k").await.unwrap();
            disk.fsync_dir("b").await.unwrap();
            // Overwrite in place WITHOUT fsync_file, then crash with reordered writeback!
            disk.write_file("b/k", new_bytes.clone()).await.unwrap();
            disk.set_faults(DiskFaultConfig {
                partial_flush_prob: 1.0,
                ..Default::default()
            });
            disk.crash_and_reboot_with_reordered_writeback();
            let after = disk.read_file("b/k").await.unwrap();
            if after != old_bytes && after != new_bytes {
                saw_tear_or_partial = true;
                break;
            }
        }
        assert!(
            saw_tear_or_partial,
            "ALICE reordered crash must expose silent un-fsynced sector tearing"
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
        disk.fsync_dir("b/k").await.unwrap();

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
