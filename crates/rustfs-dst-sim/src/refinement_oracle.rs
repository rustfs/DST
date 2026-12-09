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

//! AWS S3 ShardStore-style executable reference model refinement (`RefS3Oracle`)
//! paired with a seeded S3 command generator and a delta-debugging automatic
//! sequence shrinker.
//!
//! Models:
//! - Buckets with `Unversioned`, `Enabled`, and `Suspended` versioning
//! - Version histories and S3 DeleteMarkers
//! - Conditional writes (`If-None-Match: *`, `If-Match: <etag>`)
//! - Multipart upload staging, atomic commit, and abort cleanup
//! - WORM `COMPLIANCE` retention under deterministic virtual time
//! - Crash-refinement allowed-subset semantics: when a faulted/crashed mutation
//!   completes indeterminately, the SUT may refine any state in the legal
//!   pre/post subset, and subsequent reads prune the allowed set. An empty
//!   allowed set proves a refinement violation and triggers automatic shrinking.

use crate::ecstore::{ClusterSimConfig, PutConditions, SimCluster};
use crate::erasure::sha256_hex;
use crate::oracle::ConsistencyOracle;
use crate::topology::TopologySpec;
use rustfs_dst_faults::crash::CrashPoint;
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::time::Duration;

// ---------------------------------------------------------------------------
// S3 Command Algebra & Observations
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum VersioningMode {
    Unversioned,
    Enabled,
    Suspended,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum WriteConditionSpec {
    None,
    IfNoneMatchAny,
    /// Match the SHA-256 of the most recently known live payload for this key
    /// (or a bogus sentinel if none exists).
    IfMatchCurrent,
    /// Intentionally mismatched ETag to exercise 412 PreconditionFailed.
    IfMatchWrong,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CrashSpec {
    Clean,
    /// Arm a crash window during the write and reboot the affected drive/node.
    CrashDuringCommit,
}

/// Deterministic command executed against both [`RefS3Oracle`] and [`RefinementSut`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum S3Command {
    CreateBucket {
        bucket: String,
        versioning: VersioningMode,
        worm_enabled: bool,
    },
    PutObject {
        bucket: String,
        key: String,
        payload_seed: u64,
        payload_len: usize,
        condition: WriteConditionSpec,
        worm_retain_delta_ms: Option<u64>,
        crash: CrashSpec,
    },
    GetObject {
        bucket: String,
        key: String,
    },
    GetObjectVersion {
        bucket: String,
        key: String,
        version_idx: usize,
    },
    DeleteObject {
        bucket: String,
        key: String,
        crash: CrashSpec,
    },
    DeleteObjectVersion {
        bucket: String,
        key: String,
        version_idx: usize,
    },
    ListObjects {
        bucket: String,
    },
    CreateMultipart {
        bucket: String,
        key: String,
        slot: u8,
    },
    UploadPart {
        slot: u8,
        part_number: u32,
        payload_seed: u64,
        payload_len: usize,
    },
    CompleteMultipart {
        slot: u8,
        crash: CrashSpec,
    },
    AbortMultipart {
        slot: u8,
    },
    AdvanceClock {
        delta_ms: u64,
    },
    CrashAndHeal {
        inject_bitrot: bool,
    },
}

/// Observable S3 outcome returned by both the SUT and the executable reference model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum S3Observation {
    Ok,
    PutOk {
        payload_sha256: String,
    },
    GetOk {
        payload_sha256: String,
    },
    ListOk {
        entries: Vec<(String, String)>,
    },
    NotFound,
    PreconditionFailed,
    AccessDeniedWorm,
    NoSuchUpload,
    InvalidPartOrder,
    /// Returned when a write experienced an injected crash/indeterminate failure
    /// and may or may not have reached durable quorum.
    CrashedIndeterminate,
}

/// Refinement mismatch returned when the SUT violates [`RefS3Oracle`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefinementFailure {
    pub step_index: usize,
    pub command: S3Command,
    pub actual: S3Observation,
    pub expected_samples: Vec<S3Observation>,
    pub detail: String,
}

fn synth_payload(seed: u64, len: usize) -> Vec<u8> {
    let rng = SimRng::from_seed(seed ^ 0x5333_9E37_79B9_7F4A);
    let mut buf = vec![0u8; len];
    rng.fill_bytes(&mut buf);
    buf
}

// ---------------------------------------------------------------------------
// Pure In-Memory Executable Reference Model (`RefS3Oracle`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RefObjectVersion {
    pub seq_id: u64,
    pub payload_sha256: Option<String>,
    pub is_delete_marker: bool,
    pub retain_until_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RefMultipartUpload {
    pub bucket: String,
    pub key: String,
    pub parts: BTreeMap<u32, Vec<u8>>,
    pub active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RefBucket {
    pub versioning: VersioningMode,
    pub worm_enabled: bool,
    pub objects: BTreeMap<String, Vec<RefObjectVersion>>,
}

/// Pure mathematical state of the executable S3 reference specification.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RefS3State {
    pub clock_ms: u64,
    pub next_seq: u64,
    pub buckets: BTreeMap<String, RefBucket>,
    pub uploads: BTreeMap<u8, RefMultipartUpload>,
}

impl RefS3State {
    fn current_version(&self, bucket: &str, key: &str) -> Option<&RefObjectVersion> {
        self.buckets.get(bucket)?.objects.get(key)?.last()
    }

    fn current_live_sha(&self, bucket: &str, key: &str) -> Option<&str> {
        let cur = self.current_version(bucket, key)?;
        if cur.is_delete_marker {
            None
        } else {
            cur.payload_sha256.as_deref()
        }
    }

    fn is_worm_locked(&self, ver: &RefObjectVersion) -> bool {
        ver.retain_until_ms
            .is_some_and(|until| self.clock_ms < until)
    }

    /// Execute one deterministic transition against this reference state.
    pub fn step(&self, cmd: &S3Command) -> (Self, S3Observation) {
        let mut next = self.clone();
        match cmd {
            S3Command::CreateBucket {
                bucket,
                versioning,
                worm_enabled,
            } => {
                next.buckets
                    .entry(bucket.clone())
                    .or_insert_with(|| RefBucket {
                        versioning: *versioning,
                        worm_enabled: *worm_enabled,
                        objects: BTreeMap::new(),
                    });
                (next, S3Observation::Ok)
            }
            S3Command::PutObject {
                bucket,
                key,
                payload_seed,
                payload_len,
                condition,
                worm_retain_delta_ms,
                ..
            } => {
                let Some(bkt_ro) = self.buckets.get(bucket) else {
                    return (next, S3Observation::NotFound);
                };
                let cur_live = self.current_live_sha(bucket, key);
                match condition {
                    WriteConditionSpec::None => {}
                    WriteConditionSpec::IfNoneMatchAny => {
                        if cur_live.is_some() {
                            return (next, S3Observation::PreconditionFailed);
                        }
                    }
                    WriteConditionSpec::IfMatchCurrent => {
                        if cur_live.is_none() {
                            return (next, S3Observation::NotFound);
                        }
                    }
                    WriteConditionSpec::IfMatchWrong => {
                        if cur_live.is_none() {
                            return (next, S3Observation::NotFound);
                        }
                        return (next, S3Observation::PreconditionFailed);
                    }
                }
                // On an unversioned WORM bucket, overwriting a locked object in-place is forbidden.
                if bkt_ro.versioning == VersioningMode::Unversioned
                    && let Some(cur) = self.current_version(bucket, key)
                    && self.is_worm_locked(cur)
                {
                    return (next, S3Observation::AccessDeniedWorm);
                }

                let payload = synth_payload(*payload_seed, *payload_len);
                let sha = sha256_hex(&payload);
                next.next_seq += 1;
                let retain_until_ms = if bkt_ro.worm_enabled {
                    worm_retain_delta_ms.map(|d| next.clock_ms.saturating_add(d))
                } else {
                    None
                };
                let ver = RefObjectVersion {
                    seq_id: next.next_seq,
                    payload_sha256: Some(sha.clone()),
                    is_delete_marker: false,
                    retain_until_ms,
                };
                let bkt = next.buckets.get_mut(bucket).expect("checked");
                let versions = bkt.objects.entry(key.clone()).or_default();
                match bkt.versioning {
                    VersioningMode::Unversioned => {
                        versions.clear();
                        versions.push(ver);
                    }
                    VersioningMode::Enabled => {
                        versions.push(ver);
                    }
                    VersioningMode::Suspended => {
                        // Replace previous null/suspended head if present, else append.
                        if versions.last().is_some_and(|v| !v.is_delete_marker) {
                            versions.pop();
                        }
                        versions.push(ver);
                    }
                }
                (
                    next,
                    S3Observation::PutOk {
                        payload_sha256: sha,
                    },
                )
            }
            S3Command::GetObject { bucket, key } => match self.current_live_sha(bucket, key) {
                Some(sha) => (
                    next,
                    S3Observation::GetOk {
                        payload_sha256: sha.to_string(),
                    },
                ),
                None => (next, S3Observation::NotFound),
            },
            S3Command::GetObjectVersion {
                bucket,
                key,
                version_idx,
            } => {
                let ver = self
                    .buckets
                    .get(bucket)
                    .and_then(|b| b.objects.get(key))
                    .and_then(|v| v.get(*version_idx));
                match ver {
                    Some(v) if !v.is_delete_marker => (
                        next,
                        S3Observation::GetOk {
                            payload_sha256: v.payload_sha256.clone().unwrap_or_default(),
                        },
                    ),
                    _ => (next, S3Observation::NotFound),
                }
            }
            S3Command::DeleteObject { bucket, key, .. } => {
                let Some(bkt_ro) = self.buckets.get(bucket) else {
                    return (next, S3Observation::NotFound);
                };
                match bkt_ro.versioning {
                    VersioningMode::Unversioned => {
                        if let Some(cur) = self.current_version(bucket, key)
                            && self.is_worm_locked(cur)
                        {
                            return (next, S3Observation::AccessDeniedWorm);
                        }
                        let bkt = next.buckets.get_mut(bucket).expect("checked");
                        bkt.objects.remove(key);
                        (next, S3Observation::Ok)
                    }
                    VersioningMode::Enabled | VersioningMode::Suspended => {
                        // Unversioned DELETE in a versioned/suspended bucket appends a DeleteMarker
                        // without destroying existing WORM-locked historical versions.
                        next.next_seq += 1;
                        let dm = RefObjectVersion {
                            seq_id: next.next_seq,
                            payload_sha256: None,
                            is_delete_marker: true,
                            retain_until_ms: None,
                        };
                        let bkt = next.buckets.get_mut(bucket).expect("checked");
                        bkt.objects.entry(key.clone()).or_default().push(dm);
                        (next, S3Observation::Ok)
                    }
                }
            }
            S3Command::DeleteObjectVersion {
                bucket,
                key,
                version_idx,
            } => {
                let Some(bkt_ro) = self.buckets.get(bucket) else {
                    return (next, S3Observation::NotFound);
                };
                let Some(ver) = bkt_ro.objects.get(key).and_then(|v| v.get(*version_idx)) else {
                    return (next, S3Observation::NotFound);
                };
                if self.is_worm_locked(ver) {
                    return (next, S3Observation::AccessDeniedWorm);
                }
                let bkt = next.buckets.get_mut(bucket).expect("checked");
                if let Some(versions) = bkt.objects.get_mut(key) {
                    versions.remove(*version_idx);
                    if versions.is_empty() {
                        bkt.objects.remove(key);
                    }
                }
                (next, S3Observation::Ok)
            }
            S3Command::ListObjects { bucket } => {
                let Some(bkt) = self.buckets.get(bucket) else {
                    return (next, S3Observation::NotFound);
                };
                let entries: Vec<(String, String)> = bkt
                    .objects
                    .iter()
                    .filter_map(|(k, vers)| {
                        let head = vers.last()?;
                        if head.is_delete_marker {
                            None
                        } else {
                            Some((k.clone(), head.payload_sha256.clone()?))
                        }
                    })
                    .collect();
                (next, S3Observation::ListOk { entries })
            }
            S3Command::CreateMultipart { bucket, key, slot } => {
                if !self.buckets.contains_key(bucket) {
                    return (next, S3Observation::NotFound);
                }
                next.uploads.insert(
                    *slot,
                    RefMultipartUpload {
                        bucket: bucket.clone(),
                        key: key.clone(),
                        parts: BTreeMap::new(),
                        active: true,
                    },
                );
                (next, S3Observation::Ok)
            }
            S3Command::UploadPart {
                slot,
                part_number,
                payload_seed,
                payload_len,
            } => {
                let Some(upload) = next.uploads.get_mut(slot) else {
                    return (next, S3Observation::NoSuchUpload);
                };
                if !upload.active || *part_number == 0 {
                    return (next, S3Observation::NoSuchUpload);
                }
                let bytes = synth_payload(*payload_seed, *payload_len);
                upload.parts.insert(*part_number, bytes);
                (next, S3Observation::Ok)
            }
            S3Command::CompleteMultipart { slot, .. } => {
                let Some(upload) = next.uploads.get(slot).cloned() else {
                    return (next, S3Observation::NoSuchUpload);
                };
                if !upload.active {
                    return (next, S3Observation::NoSuchUpload);
                }
                if upload.parts.is_empty() {
                    return (next, S3Observation::InvalidPartOrder);
                }
                let Some(bkt_ro) = next.buckets.get(&upload.bucket) else {
                    return (next, S3Observation::NotFound);
                };
                if bkt_ro.versioning == VersioningMode::Unversioned
                    && let Some(cur) = self.current_version(&upload.bucket, &upload.key)
                    && self.is_worm_locked(cur)
                {
                    return (next, S3Observation::AccessDeniedWorm);
                }

                let mut assembled = Vec::new();
                for bytes in upload.parts.values() {
                    assembled.extend_from_slice(bytes);
                }
                let sha = sha256_hex(&assembled);
                next.next_seq += 1;
                let ver = RefObjectVersion {
                    seq_id: next.next_seq,
                    payload_sha256: Some(sha.clone()),
                    is_delete_marker: false,
                    retain_until_ms: None,
                };
                let bkt = next.buckets.get_mut(&upload.bucket).expect("checked");
                let versions = bkt.objects.entry(upload.key.clone()).or_default();
                match bkt.versioning {
                    VersioningMode::Unversioned => {
                        versions.clear();
                        versions.push(ver);
                    }
                    VersioningMode::Enabled => versions.push(ver),
                    VersioningMode::Suspended => {
                        if versions.last().is_some_and(|v| !v.is_delete_marker) {
                            versions.pop();
                        }
                        versions.push(ver);
                    }
                }
                if let Some(u) = next.uploads.get_mut(slot) {
                    u.active = false;
                }
                (
                    next,
                    S3Observation::PutOk {
                        payload_sha256: sha,
                    },
                )
            }
            S3Command::AbortMultipart { slot } => {
                if let Some(u) = next.uploads.get_mut(slot) {
                    u.active = false;
                    u.parts.clear();
                }
                (next, S3Observation::Ok)
            }
            S3Command::AdvanceClock { delta_ms } => {
                next.clock_ms = next.clock_ms.saturating_add(*delta_ms);
                (next, S3Observation::Ok)
            }
            S3Command::CrashAndHeal { .. } => (next, S3Observation::Ok),
        }
    }
}

/// Crash-refinement executable oracle tracking the exact allowed subset of
/// [`RefS3State`]s consistent with every observation so far.
#[derive(Clone, Debug)]
pub struct RefS3Oracle {
    allowed: Vec<RefS3State>,
    /// Maximum allowed state-set width before pruning (crash operations are bounded).
    max_states: usize,
    pub crash_branches_explored: usize,
    pub crash_branches_pruned: usize,
}

impl Default for RefS3Oracle {
    fn default() -> Self {
        Self::new()
    }
}

impl RefS3Oracle {
    pub fn new() -> Self {
        Self {
            allowed: vec![RefS3State::default()],
            max_states: 64,
            crash_branches_explored: 0,
            crash_branches_pruned: 0,
        }
    }

    pub fn allowed_state_count(&self) -> usize {
        self.allowed.len()
    }

    /// Advance the reference model and verify `actual` refines at least one
    /// legal state in `self.allowed`.
    pub fn observe(
        &mut self,
        step_index: usize,
        cmd: &S3Command,
        actual: &S3Observation,
    ) -> Result<(), Box<RefinementFailure>> {
        let mut next_allowed = BTreeSet::new();
        let mut expected_samples = Vec::new();

        let is_crash_indeterminate = matches!(actual, S3Observation::CrashedIndeterminate)
            && matches!(
                cmd,
                S3Command::PutObject {
                    crash: CrashSpec::CrashDuringCommit,
                    ..
                } | S3Command::DeleteObject {
                    crash: CrashSpec::CrashDuringCommit,
                    ..
                } | S3Command::CompleteMultipart {
                    crash: CrashSpec::CrashDuringCommit,
                    ..
                }
            );

        for state in &self.allowed {
            let (post, expected) = state.step(cmd);
            if is_crash_indeterminate {
                // ShardStore crash-refinement allowed-subset semantics:
                // An interrupted write may have either rolled back / lost un-fsynced
                // state (`state`) OR durably reached quorum (`post`).
                next_allowed.insert(state.clone());
                if matches!(expected, S3Observation::PutOk { .. } | S3Observation::Ok) {
                    next_allowed.insert(post);
                }
                self.crash_branches_explored += 1;
            } else {
                if expected == *actual {
                    next_allowed.insert(post);
                } else if expected_samples.len() < 4 && !expected_samples.contains(&expected) {
                    expected_samples.push(expected);
                }
            }
        }

        if next_allowed.is_empty() {
            return Err(Box::new(RefinementFailure {
                step_index,
                command: cmd.clone(),
                actual: actual.clone(),
                expected_samples,
                detail: format!(
                    "SUT observation {actual:?} at step {step_index} ({cmd:?}) refines ZERO states out of {} allowed reference states",
                    self.allowed.len()
                ),
            }));
        }

        let prev_len = self.allowed.len();
        self.allowed = next_allowed.into_iter().take(self.max_states).collect();
        if self.allowed.len() < prev_len {
            self.crash_branches_pruned += prev_len - self.allowed.len();
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Real `SimCluster`-Backed SUT Adapter (plus synthetic bug modes for tests)
// ---------------------------------------------------------------------------

/// Optional synthetic bug injection modes used exclusively in unit tests and
/// shrinker self-verification to prove the oracle + shrinker catch and minimize
/// real semantic violations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SyntheticBugMode {
    #[default]
    None,
    /// Ignore `If-None-Match: *` and allow overwriting an existing object.
    IgnoreIfNoneMatch,
    /// Skip WORM COMPLIANCE retention checks during `DeleteObjectVersion`.
    DropWormComplianceCheck,
    /// Allow `CompleteMultipart` even after `AbortMultipart`.
    ResurrectAbortedMultipart,
    /// Return stale previous version on `GetObject` when latest version is a DeleteMarker.
    SkipDeleteMarkerOnGet,
}

#[derive(Clone, Debug)]
struct SutVersionEntry {
    version_id: String,
    storage_key: String,
    payload_sha256: Option<String>,
    is_delete_marker: bool,
    retain_until_ms: Option<u64>,
}

#[derive(Clone, Debug)]
struct SutBucket {
    versioning: VersioningMode,
    worm_enabled: bool,
    versions: BTreeMap<String, Vec<SutVersionEntry>>,
}

#[derive(Clone, Debug)]
struct SutUpload {
    bucket: String,
    key: String,
    upload_id: String,
    parts: BTreeMap<u32, Vec<u8>>,
    active: bool,
}

/// System Under Test wrapping a real [`SimCluster`] (erasure coding, quorum
/// commit, crash points, bitrot heal, multipart) with bucket versioning and
/// WORM compliance metadata.
pub struct SimClusterRefinementSut {
    cluster: SimCluster,
    via_node: String,
    clock_ms: u64,
    next_ver_seq: u64,
    buckets: BTreeMap<String, SutBucket>,
    uploads: BTreeMap<u8, SutUpload>,
    bug_mode: SyntheticBugMode,
}

impl SimClusterRefinementSut {
    pub fn new(
        topology: TopologySpec,
        seed: u64,
        probes: ProbeRegistry,
        bug_mode: SyntheticBugMode,
    ) -> Self {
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
        let via_node = cluster.topology.node_ids()[0].clone();
        Self {
            cluster,
            via_node,
            clock_ms: 0,
            next_ver_seq: 0,
            buckets: BTreeMap::new(),
            uploads: BTreeMap::new(),
            bug_mode,
        }
    }

    fn current_version(&self, bucket: &str, key: &str) -> Option<&SutVersionEntry> {
        self.buckets.get(bucket)?.versions.get(key)?.last()
    }

    fn is_worm_locked(&self, v: &SutVersionEntry) -> bool {
        v.retain_until_ms.is_some_and(|u| self.clock_ms < u)
    }

    /// Inspect durable media across all cluster drives to find the committed head
    /// `(generation, version_id, is_delete_marker, payload_sha256)` with `>= write_quorum`
    /// durable votes. Works even when transient RPC reply-loss caused an `Indeterminate`
    /// error after quorum drives had already committed on disk.
    fn durable_committed_head(
        &self,
        bucket: &str,
        key: &str,
    ) -> Option<(u64, String, bool, String)> {
        let meta_path = format!("{bucket}/{key}/xl.meta");
        let mut votes: BTreeMap<(u64, String, bool, String), usize> = BTreeMap::new();
        for env in self.cluster.nodes.values() {
            for disk in &env.disks {
                if let Some(raw) = disk.read_durable_file_sync(&meta_path)
                    && let Ok(meta) = serde_json::from_slice::<crate::ecstore::XlMeta>(&raw)
                {
                    *votes
                        .entry((
                            meta.generation,
                            meta.version_id,
                            meta.is_delete_marker,
                            meta.payload_sha256,
                        ))
                        .or_insert(0) += 1;
                }
            }
        }
        votes
            .into_iter()
            .filter(|(_, count)| *count >= self.cluster.topology.write_quorum)
            .max_by_key(|((generation, _, _, _), count)| (*generation, *count))
            .map(|(entry, _)| entry)
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_committed_put_version(
        &mut self,
        bucket: &str,
        key: &str,
        versioning: VersioningMode,
        worm_enabled: bool,
        version_id: String,
        payload: &[u8],
        payload_sha256: String,
        worm_retain_delta_ms: Option<u64>,
    ) {
        self.next_ver_seq += 1;
        let ver_storage_key = format!("__ver__/{key}/v{}", self.next_ver_seq);
        let _ = self
            .cluster
            .put_object(
                &self.via_node,
                bucket,
                &ver_storage_key,
                payload,
                PutConditions::default(),
            )
            .await;
        let retain_until_ms = if worm_enabled {
            worm_retain_delta_ms.map(|d| self.clock_ms.saturating_add(d))
        } else {
            None
        };
        let entry = SutVersionEntry {
            version_id,
            storage_key: ver_storage_key,
            payload_sha256: Some(payload_sha256),
            is_delete_marker: false,
            retain_until_ms,
        };
        let bkt = self.buckets.get_mut(bucket).expect("checked");
        let versions = bkt.versions.entry(key.to_string()).or_default();
        match versioning {
            VersioningMode::Unversioned => {
                versions.clear();
                versions.push(entry);
            }
            VersioningMode::Enabled => versions.push(entry),
            VersioningMode::Suspended => {
                if versions.last().is_some_and(|v| !v.is_delete_marker) {
                    versions.pop();
                }
                versions.push(entry);
            }
        }
    }

    fn record_committed_delete_marker(
        &mut self,
        bucket: &str,
        key: &str,
        versioning: VersioningMode,
        version_id: String,
    ) {
        let bkt = self.buckets.get_mut(bucket).expect("checked");
        match versioning {
            VersioningMode::Unversioned => {
                bkt.versions.remove(key);
            }
            VersioningMode::Enabled | VersioningMode::Suspended => {
                bkt.versions
                    .entry(key.to_string())
                    .or_default()
                    .push(SutVersionEntry {
                        version_id,
                        storage_key: String::new(),
                        payload_sha256: None,
                        is_delete_marker: true,
                        retain_until_ms: None,
                    });
            }
        }
    }

    pub async fn execute(&mut self, cmd: &S3Command) -> S3Observation {
        match cmd {
            S3Command::CreateBucket {
                bucket,
                versioning,
                worm_enabled,
            } => {
                self.buckets
                    .entry(bucket.clone())
                    .or_insert_with(|| SutBucket {
                        versioning: *versioning,
                        worm_enabled: *worm_enabled,
                        versions: BTreeMap::new(),
                    });
                S3Observation::Ok
            }
            S3Command::PutObject {
                bucket,
                key,
                payload_seed,
                payload_len,
                condition,
                worm_retain_delta_ms,
                crash,
            } => {
                let Some(bkt_meta) = self.buckets.get(bucket) else {
                    return S3Observation::NotFound;
                };
                let versioning = bkt_meta.versioning;
                let worm_enabled = bkt_meta.worm_enabled;

                // Evaluate current live state from real SimCluster for conditional checks.
                let cur_live_sha = match self.cluster.get_object(&self.via_node, bucket, key).await
                {
                    Ok(g) => Some(g.payload_sha256),
                    Err(_) => None,
                };

                let put_conds = match condition {
                    WriteConditionSpec::None => PutConditions::default(),
                    WriteConditionSpec::IfNoneMatchAny => {
                        if self.bug_mode == SyntheticBugMode::IgnoreIfNoneMatch {
                            PutConditions::default()
                        } else {
                            PutConditions {
                                if_none_match_any: true,
                                ..Default::default()
                            }
                        }
                    }
                    WriteConditionSpec::IfMatchCurrent => match &cur_live_sha {
                        Some(etag) => PutConditions {
                            if_match_sha256: Some(etag.clone()),
                            ..Default::default()
                        },
                        None => return S3Observation::NotFound,
                    },
                    WriteConditionSpec::IfMatchWrong => {
                        if cur_live_sha.is_none() {
                            return S3Observation::NotFound;
                        }
                        PutConditions {
                            if_match_sha256: Some("00000000000000000000000000000000".to_string()),
                            ..Default::default()
                        }
                    }
                };

                if versioning == VersioningMode::Unversioned
                    && let Some(cur) = self.current_version(bucket, key)
                    && self.is_worm_locked(cur)
                {
                    return S3Observation::AccessDeniedWorm;
                }

                let payload = synth_payload(*payload_seed, *payload_len);
                let full_key = format!("{bucket}/{key}");
                let pre_gen = self
                    .durable_committed_head(bucket, key)
                    .map_or(0, |(g, _, _, _)| g);

                if *crash == CrashSpec::CrashDuringCommit {
                    // Arm pre-commit crash point on drive 0 and execute write.
                    let (n0, d0, _) = self.cluster.drive_slots()[0].clone();
                    self.cluster.crashes.arm_on_drive(
                        CrashPoint::RenameAfterBackupBeforeMetaCommit,
                        &full_key,
                        &n0,
                        d0,
                    );
                }

                match self
                    .cluster
                    .put_object(&self.via_node, bucket, key, &payload, put_conds)
                    .await
                {
                    Ok(res) => {
                        self.record_committed_put_version(
                            bucket,
                            key,
                            versioning,
                            worm_enabled,
                            res.version_id,
                            &payload,
                            res.payload_sha256.clone(),
                            *worm_retain_delta_ms,
                        )
                        .await;
                        if *crash == CrashSpec::CrashDuringCommit {
                            let _ = self.cluster.heal_object(&self.via_node, bucket, key).await;
                            self.cluster.sweep_tmp_orphans(&self.via_node).await;
                            S3Observation::CrashedIndeterminate
                        } else {
                            S3Observation::PutOk {
                                payload_sha256: res.payload_sha256,
                            }
                        }
                    }
                    Err(crate::ecstore::StoreError::PreconditionFailed) => {
                        S3Observation::PreconditionFailed
                    }
                    Err(crate::ecstore::StoreError::NotFound(_)) => S3Observation::NotFound,
                    Err(_) => {
                        let _ = self.cluster.heal_object(&self.via_node, bucket, key).await;
                        self.cluster.sweep_tmp_orphans(&self.via_node).await;
                        // Reconcile `SutBucket.versions` if quorum drives already committed on disk.
                        if let Some((post_gen, post_vid, is_dm, post_sha)) =
                            self.durable_committed_head(bucket, key)
                            && post_gen > pre_gen
                            && !is_dm
                        {
                            self.record_committed_put_version(
                                bucket,
                                key,
                                versioning,
                                worm_enabled,
                                post_vid,
                                &payload,
                                post_sha,
                                *worm_retain_delta_ms,
                            )
                            .await;
                        }
                        S3Observation::CrashedIndeterminate
                    }
                }
            }
            S3Command::GetObject { bucket, key } => {
                if !self.buckets.contains_key(bucket) {
                    return S3Observation::NotFound;
                }
                if self.bug_mode == SyntheticBugMode::SkipDeleteMarkerOnGet
                    && let Some(vers) = self.buckets.get(bucket).and_then(|b| b.versions.get(key))
                    && vers.last().is_some_and(|v| v.is_delete_marker)
                    && let Some(prev) = vers.iter().rev().find(|v| !v.is_delete_marker)
                {
                    return S3Observation::GetOk {
                        payload_sha256: prev.payload_sha256.clone().unwrap_or_default(),
                    };
                }
                match self.cluster.get_object(&self.via_node, bucket, key).await {
                    Ok(got) => S3Observation::GetOk {
                        payload_sha256: sha256_hex(&got.payload),
                    },
                    Err(_) => S3Observation::NotFound,
                }
            }
            S3Command::GetObjectVersion {
                bucket,
                key,
                version_idx,
            } => {
                let entry = self
                    .buckets
                    .get(bucket)
                    .and_then(|b| b.versions.get(key))
                    .and_then(|v| v.get(*version_idx))
                    .cloned();
                match entry {
                    Some(v) if !v.is_delete_marker => {
                        match self
                            .cluster
                            .get_object(&self.via_node, bucket, &v.storage_key)
                            .await
                        {
                            Ok(got) => S3Observation::GetOk {
                                payload_sha256: sha256_hex(&got.payload),
                            },
                            Err(_) => S3Observation::NotFound,
                        }
                    }
                    _ => S3Observation::NotFound,
                }
            }
            S3Command::DeleteObject { bucket, key, crash } => {
                let Some(bkt_meta) = self.buckets.get(bucket) else {
                    return S3Observation::NotFound;
                };
                let versioning = bkt_meta.versioning;
                if versioning == VersioningMode::Unversioned
                    && let Some(cur) = self.current_version(bucket, key)
                    && self.is_worm_locked(cur)
                {
                    return S3Observation::AccessDeniedWorm;
                }

                let pre_gen = self
                    .durable_committed_head(bucket, key)
                    .map_or(0, |(g, _, _, _)| g);

                if *crash == CrashSpec::CrashDuringCommit {
                    let full_key = format!("{bucket}/{key}");
                    let (n0, d0, _) = self.cluster.drive_slots()[0].clone();
                    self.cluster.crashes.arm_on_drive(
                        CrashPoint::RenameAfterMetaCommit,
                        &full_key,
                        &n0,
                        d0,
                    );
                }

                match self
                    .cluster
                    .delete_object(&self.via_node, bucket, key)
                    .await
                {
                    Ok(res) => {
                        self.record_committed_delete_marker(
                            bucket,
                            key,
                            versioning,
                            res.version_id,
                        );
                        if *crash == CrashSpec::CrashDuringCommit {
                            let _ = self.cluster.heal_object(&self.via_node, bucket, key).await;
                            self.cluster.sweep_tmp_orphans(&self.via_node).await;
                            S3Observation::CrashedIndeterminate
                        } else {
                            S3Observation::Ok
                        }
                    }
                    Err(_) => {
                        let _ = self.cluster.heal_object(&self.via_node, bucket, key).await;
                        self.cluster.sweep_tmp_orphans(&self.via_node).await;
                        // Reconcile `SutBucket.versions` if quorum drives durably committed the
                        // delete marker despite `Err(_)` (e.g. `RenameAfterMetaCommit` / reply loss).
                        if let Some((post_gen, post_vid, is_dm, _)) =
                            self.durable_committed_head(bucket, key)
                            && post_gen > pre_gen
                            && is_dm
                        {
                            self.record_committed_delete_marker(bucket, key, versioning, post_vid);
                        }
                        S3Observation::CrashedIndeterminate
                    }
                }
            }
            S3Command::DeleteObjectVersion {
                bucket,
                key,
                version_idx,
            } => {
                let Some(bkt_meta) = self.buckets.get(bucket) else {
                    return S3Observation::NotFound;
                };
                let Some(ver) = bkt_meta.versions.get(key).and_then(|v| v.get(*version_idx)) else {
                    return S3Observation::NotFound;
                };
                if self.bug_mode != SyntheticBugMode::DropWormComplianceCheck
                    && self.is_worm_locked(ver)
                {
                    return S3Observation::AccessDeniedWorm;
                }
                let was_head = bkt_meta
                    .versions
                    .get(key)
                    .is_some_and(|v| *version_idx + 1 == v.len());
                let storage_key = ver.storage_key.clone();
                if !storage_key.is_empty() {
                    let _ = self
                        .cluster
                        .delete_object(&self.via_node, bucket, &storage_key)
                        .await;
                }
                let new_head = {
                    let bkt = self.buckets.get_mut(bucket).expect("checked");
                    let vers = bkt.versions.get_mut(key).expect("checked");
                    vers.remove(*version_idx);
                    let head = vers.last().cloned();
                    if vers.is_empty() {
                        bkt.versions.remove(key);
                    }
                    head
                };
                if was_head {
                    // Re-sync live head key in SimCluster to previous version or delete marker.
                    match new_head {
                        Some(prev) if !prev.is_delete_marker => {
                            if let Ok(got) = self
                                .cluster
                                .get_object(&self.via_node, bucket, &prev.storage_key)
                                .await
                            {
                                let _ = self
                                    .cluster
                                    .put_object(
                                        &self.via_node,
                                        bucket,
                                        key,
                                        &got.payload,
                                        PutConditions::default(),
                                    )
                                    .await;
                            }
                        }
                        _ => {
                            let _ = self
                                .cluster
                                .delete_object(&self.via_node, bucket, key)
                                .await;
                        }
                    }
                }
                S3Observation::Ok
            }
            S3Command::ListObjects { bucket } => {
                if !self.buckets.contains_key(bucket) {
                    return S3Observation::NotFound;
                }
                match self.cluster.list_objects(&self.via_node, bucket).await {
                    Ok(listed) => {
                        let entries: Vec<(String, String)> = listed
                            .into_iter()
                            .filter(|o| !o.key.starts_with("__ver__/"))
                            .map(|o| (o.key, o.payload_sha256))
                            .collect();
                        S3Observation::ListOk { entries }
                    }
                    Err(_) => S3Observation::NotFound,
                }
            }
            S3Command::CreateMultipart { bucket, key, slot } => {
                if !self.buckets.contains_key(bucket) {
                    return S3Observation::NotFound;
                }
                let upload_id = self.cluster.create_multipart(bucket, key);
                self.uploads.insert(
                    *slot,
                    SutUpload {
                        bucket: bucket.clone(),
                        key: key.clone(),
                        upload_id,
                        parts: BTreeMap::new(),
                        active: true,
                    },
                );
                S3Observation::Ok
            }
            S3Command::UploadPart {
                slot,
                part_number,
                payload_seed,
                payload_len,
            } => {
                let Some(upload) = self.uploads.get(slot).cloned() else {
                    return S3Observation::NoSuchUpload;
                };
                if !upload.active || *part_number == 0 {
                    return S3Observation::NoSuchUpload;
                }
                let bytes = synth_payload(*payload_seed, *payload_len);
                if self
                    .cluster
                    .upload_part(&self.via_node, &upload.upload_id, *part_number, &bytes)
                    .await
                    .is_err()
                {
                    return S3Observation::NoSuchUpload;
                }
                if let Some(u) = self.uploads.get_mut(slot) {
                    u.parts.insert(*part_number, bytes);
                }
                S3Observation::Ok
            }
            S3Command::CompleteMultipart { slot, crash } => {
                let Some(upload) = self.uploads.get(slot).cloned() else {
                    return S3Observation::NoSuchUpload;
                };
                if !upload.active && self.bug_mode != SyntheticBugMode::ResurrectAbortedMultipart {
                    return S3Observation::NoSuchUpload;
                }
                if upload.parts.is_empty() {
                    if self.bug_mode == SyntheticBugMode::ResurrectAbortedMultipart
                        && !upload.active
                    {
                        // Synthetic bug: commit empty payload on an aborted upload.
                        let sha = sha256_hex(b"");
                        let _ = self
                            .cluster
                            .put_object(
                                &self.via_node,
                                &upload.bucket,
                                &upload.key,
                                b"",
                                PutConditions::default(),
                            )
                            .await;
                        return S3Observation::PutOk {
                            payload_sha256: sha,
                        };
                    }
                    return S3Observation::InvalidPartOrder;
                }
                let Some(bkt_meta) = self.buckets.get(&upload.bucket) else {
                    return S3Observation::NotFound;
                };
                let versioning = bkt_meta.versioning;
                if versioning == VersioningMode::Unversioned
                    && let Some(cur) = self.current_version(&upload.bucket, &upload.key)
                    && self.is_worm_locked(cur)
                {
                    return S3Observation::AccessDeniedWorm;
                }

                let pre_gen = self
                    .durable_committed_head(&upload.bucket, &upload.key)
                    .map_or(0, |(g, _, _, _)| g);
                let mut assembled = Vec::new();
                for bytes in upload.parts.values() {
                    assembled.extend_from_slice(bytes);
                }

                if *crash == CrashSpec::CrashDuringCommit {
                    let full_key = format!("{}/{}", upload.bucket, upload.key);
                    let (n0, d0, _) = self.cluster.drive_slots()[0].clone();
                    self.cluster.crashes.arm_on_drive(
                        CrashPoint::MultipartBeforeCommitRename,
                        &full_key,
                        &n0,
                        d0,
                    );
                }

                match self
                    .cluster
                    .complete_multipart(&self.via_node, &upload.upload_id)
                    .await
                {
                    Ok(res) => {
                        self.record_committed_put_version(
                            &upload.bucket,
                            &upload.key,
                            versioning,
                            false,
                            res.version_id,
                            &assembled,
                            res.payload_sha256.clone(),
                            None,
                        )
                        .await;
                        if let Some(u) = self.uploads.get_mut(slot) {
                            u.active = false;
                        }
                        if *crash == CrashSpec::CrashDuringCommit {
                            let _ = self
                                .cluster
                                .heal_object(&self.via_node, &upload.bucket, &upload.key)
                                .await;
                            self.cluster.sweep_tmp_orphans(&self.via_node).await;
                            S3Observation::CrashedIndeterminate
                        } else {
                            S3Observation::PutOk {
                                payload_sha256: res.payload_sha256,
                            }
                        }
                    }
                    Err(_) => {
                        let _ = self
                            .cluster
                            .heal_object(&self.via_node, &upload.bucket, &upload.key)
                            .await;
                        self.cluster.sweep_tmp_orphans(&self.via_node).await;
                        // Reconcile `SutBucket.versions` and upload state if quorum committed on disk.
                        if let Some((post_gen, post_vid, is_dm, post_sha)) =
                            self.durable_committed_head(&upload.bucket, &upload.key)
                            && post_gen > pre_gen
                            && !is_dm
                        {
                            self.record_committed_put_version(
                                &upload.bucket,
                                &upload.key,
                                versioning,
                                false,
                                post_vid,
                                &assembled,
                                post_sha,
                                None,
                            )
                            .await;
                            if let Some(u) = self.uploads.get_mut(slot) {
                                u.active = false;
                            }
                            self.cluster
                                .abort_multipart(&self.via_node, &upload.upload_id)
                                .await;
                        }
                        S3Observation::CrashedIndeterminate
                    }
                }
            }
            S3Command::AbortMultipart { slot } => {
                if let Some(u) = self.uploads.get_mut(slot) {
                    let uid = u.upload_id.clone();
                    u.active = false;
                    u.parts.clear();
                    self.cluster.abort_multipart(&self.via_node, &uid).await;
                }
                S3Observation::Ok
            }
            S3Command::AdvanceClock { delta_ms } => {
                self.clock_ms = self.clock_ms.saturating_add(*delta_ms);
                self.cluster.clock.advance(Duration::from_millis(*delta_ms));
                S3Observation::Ok
            }
            S3Command::CrashAndHeal { inject_bitrot } => {
                let nodes = self.cluster.topology.node_ids();
                let victim = nodes[nodes.len() - 1].clone();
                if *inject_bitrot && self.cluster.topology.parity_shards > 0 {
                    let (n0, d0, _) = self.cluster.drive_slots()[0].clone();
                    let live_targets: Vec<(String, String, String)> = self
                        .buckets
                        .iter()
                        .flat_map(|(bkt_name, bkt)| {
                            bkt.versions.iter().filter_map(move |(k, vers)| {
                                let head = vers.last()?;
                                if !head.is_delete_marker {
                                    Some((bkt_name.clone(), k.clone(), head.version_id.clone()))
                                } else {
                                    None
                                }
                            })
                        })
                        .collect();
                    for (bkt, key, vid) in live_targets {
                        self.cluster.inject_object_bitrot(&n0, d0, &bkt, &key, &vid);
                    }
                }
                self.cluster.crash_node(&victim);
                self.cluster.restart_node(&victim);
                if nodes.len() == 1 {
                    // Single-node topologies (1x1, 1x4) must wait out the Gray & Cheriton
                    // post-reboot lock recovery grace window before acquiring new leases.
                    self.cluster.clock.advance(Duration::from_millis(
                        crate::lock::DEFAULT_MAX_LEASE_TTL_MS + 1,
                    ));
                }
                let keys_to_heal: Vec<(String, String)> = self
                    .buckets
                    .iter()
                    .flat_map(|(bkt_name, bkt)| {
                        bkt.versions
                            .keys()
                            .map(move |k| (bkt_name.clone(), k.clone()))
                    })
                    .collect();
                for (bkt, key) in keys_to_heal {
                    let _ = self.cluster.heal_object(&self.via_node, &bkt, &key).await;
                }
                self.cluster.sweep_tmp_orphans(&self.via_node).await;
                S3Observation::Ok
            }
        }
    }
}

/// Replay a command sequence against a fresh [`SimClusterRefinementSut`] and
/// [`RefS3Oracle`], returning the first [`RefinementFailure`] if any step diverges.
pub async fn check_command_sequence(
    topology: TopologySpec,
    seed: u64,
    commands: &[S3Command],
    bug_mode: SyntheticBugMode,
    probes: ProbeRegistry,
) -> Result<RefS3Oracle, Box<RefinementFailure>> {
    let mut sut = SimClusterRefinementSut::new(topology, seed, probes, bug_mode);
    let mut oracle = RefS3Oracle::new();
    for (idx, cmd) in commands.iter().enumerate() {
        let obs = sut.execute(cmd).await;
        oracle.observe(idx, cmd, &obs)?;
    }
    Ok(oracle)
}

// ---------------------------------------------------------------------------
// Seeded Random S3 Command Generator
// ---------------------------------------------------------------------------

/// Deterministically generate a rich mixed S3 command sequence covering buckets,
/// versions, delete markers, conditional writes, multipart staging/commit/abort,
/// WORM compliance retention, and crash/bitrot/heal refinement steps.
pub fn generate_command_sequence(seed: u64, length: usize) -> Vec<S3Command> {
    let rng = SimRng::from_seed(seed ^ 0xA5A5_5A5A_1234_5678);
    let mut cmds = Vec::with_capacity(length.max(6));

    // Seed three canonical bucket configurations covering all versioning/WORM modes.
    cmds.push(S3Command::CreateBucket {
        bucket: "ver-worm".to_string(),
        versioning: VersioningMode::Enabled,
        worm_enabled: true,
    });
    cmds.push(S3Command::CreateBucket {
        bucket: "plain".to_string(),
        versioning: VersioningMode::Unversioned,
        worm_enabled: false,
    });
    cmds.push(S3Command::CreateBucket {
        bucket: "susp".to_string(),
        versioning: VersioningMode::Suspended,
        worm_enabled: false,
    });

    let buckets = ["ver-worm", "plain", "susp"];
    let keys = ["alpha", "beta", "gamma"];
    let mut active_slots = [false; 3];
    let mut part_counters = [1u32; 3];

    while cmds.len() < length {
        let bkt = buckets[rng.gen_range_usize(buckets.len())].to_string();
        let key = keys[rng.gen_range_usize(keys.len())].to_string();
        let roll = rng.gen_range_usize(100);
        let payload_seed = rng.next_u64();
        let payload_len = 64 + rng.gen_range_usize(512);

        let cmd = match roll {
            0..=27 => {
                let cond = match rng.gen_range_usize(5) {
                    0 => WriteConditionSpec::IfNoneMatchAny,
                    1 => WriteConditionSpec::IfMatchCurrent,
                    2 => WriteConditionSpec::IfMatchWrong,
                    _ => WriteConditionSpec::None,
                };
                let worm_retain = if bkt == "ver-worm" && rng.gen_bool(0.45) {
                    Some(5_000)
                } else {
                    None
                };
                let crash = if rng.gen_bool(0.10) && cond == WriteConditionSpec::None {
                    CrashSpec::CrashDuringCommit
                } else {
                    CrashSpec::Clean
                };
                S3Command::PutObject {
                    bucket: bkt,
                    key,
                    payload_seed,
                    payload_len,
                    condition: cond,
                    worm_retain_delta_ms: worm_retain,
                    crash,
                }
            }
            28..=45 => S3Command::GetObject { bucket: bkt, key },
            46..=53 => S3Command::GetObjectVersion {
                bucket: bkt,
                key,
                version_idx: rng.gen_range_usize(3),
            },
            54..=63 => S3Command::DeleteObject {
                bucket: bkt,
                key,
                crash: if rng.gen_bool(0.10) {
                    CrashSpec::CrashDuringCommit
                } else {
                    CrashSpec::Clean
                },
            },
            64..=71 => S3Command::DeleteObjectVersion {
                bucket: bkt,
                key,
                version_idx: rng.gen_range_usize(3),
            },
            72..=77 => S3Command::ListObjects { bucket: bkt },
            78..=82 => {
                let slot = rng.gen_range_usize(3) as u8;
                active_slots[slot as usize] = true;
                part_counters[slot as usize] = 1;
                S3Command::CreateMultipart {
                    bucket: bkt,
                    key,
                    slot,
                }
            }
            83..=88 => {
                let slot = rng.gen_range_usize(3) as u8;
                let part_number = part_counters[slot as usize];
                part_counters[slot as usize] = part_counters[slot as usize].saturating_add(1);
                S3Command::UploadPart {
                    slot,
                    part_number,
                    payload_seed,
                    payload_len: 128 + rng.gen_range_usize(256),
                }
            }
            89..=92 => {
                let slot = rng.gen_range_usize(3) as u8;
                active_slots[slot as usize] = false;
                S3Command::CompleteMultipart {
                    slot,
                    crash: if rng.gen_bool(0.15) {
                        CrashSpec::CrashDuringCommit
                    } else {
                        CrashSpec::Clean
                    },
                }
            }
            93..=95 => {
                let slot = rng.gen_range_usize(3) as u8;
                active_slots[slot as usize] = false;
                S3Command::AbortMultipart { slot }
            }
            96..=97 => S3Command::AdvanceClock { delta_ms: 6_000 },
            _ => S3Command::CrashAndHeal {
                inject_bitrot: rng.gen_bool(0.60),
            },
        };
        cmds.push(cmd);
    }

    cmds
}

// ---------------------------------------------------------------------------
// Automatic Sequence Shrinker (Prefix + ddmin + 1-Minimal Element Sweep)
// ---------------------------------------------------------------------------

/// Result of automatically shrinking a failing command sequence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShrinkResult {
    pub original_len: usize,
    pub minimal_commands: Vec<S3Command>,
    pub evaluations: usize,
    pub failure: RefinementFailure,
}

/// Deterministically shrink a failing command sequence using:
/// 1. Binary search over prefixes (`O(log N)` fast cut).
/// 2. Delta-debugging (`ddmin`, Zeller) trying chunk subsets and complements.
/// 3. Exhaustive single-element deletion sweep guaranteeing **1-minimality**.
/// 4. Parameter simplification (shrinking payload lengths & clock deltas).
pub async fn shrink_command_sequence_async<F, Fut>(
    commands: &[S3Command],
    mut test_fn: F,
) -> Option<ShrinkResult>
where
    F: FnMut(Vec<S3Command>) -> Fut,
    Fut: Future<Output = Option<RefinementFailure>>,
{
    let mut evaluations = 1usize;
    let mut best_failure = test_fn(commands.to_vec()).await?;
    let original_len = commands.len();
    let mut current = commands.to_vec();

    // Phase 1: Binary search shortest failing prefix.
    if current.len() > 1 {
        let mut lo = 1usize;
        let mut hi = current.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            evaluations += 1;
            if let Some(fail) = test_fn(current[..mid].to_vec()).await {
                best_failure = fail;
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        current.truncate(lo);
    }

    // Phase 2: Delta-debugging (ddmin) chunk reduction.
    let mut granularity = 2usize;
    while current.len() >= 2 && granularity <= current.len() {
        let chunk_size = current.len().div_ceil(granularity);
        let mut reduced = false;

        // First try individual chunks (fast aggressive shrink).
        for start in (0..current.len()).step_by(chunk_size) {
            let end = (start + chunk_size).min(current.len());
            if end - start == current.len() {
                continue;
            }
            let candidate = current[start..end].to_vec();
            evaluations += 1;
            if let Some(fail) = test_fn(candidate.clone()).await {
                current = candidate;
                best_failure = fail;
                granularity = 2;
                reduced = true;
                break;
            }
        }
        if reduced {
            continue;
        }

        // Next try chunk complements (removing one chunk at a time).
        for start in (0..current.len()).step_by(chunk_size) {
            let end = (start + chunk_size).min(current.len());
            let mut candidate = Vec::with_capacity(current.len() - (end - start));
            candidate.extend_from_slice(&current[..start]);
            candidate.extend_from_slice(&current[end..]);
            if candidate.is_empty() {
                continue;
            }
            evaluations += 1;
            if let Some(fail) = test_fn(candidate.clone()).await {
                current = candidate;
                best_failure = fail;
                granularity = granularity.saturating_sub(1).max(2);
                reduced = true;
                break;
            }
        }

        if !reduced {
            if granularity >= current.len() {
                break;
            }
            granularity = (granularity * 2).min(current.len());
        }
    }

    // Phase 3: Single-element elimination to fixpoint (guarantees 1-minimality).
    loop {
        let mut removed_any = false;
        let mut idx = 0usize;
        while idx < current.len() && current.len() > 1 {
            let mut candidate = current.clone();
            candidate.remove(idx);
            evaluations += 1;
            if let Some(fail) = test_fn(candidate.clone()).await {
                current = candidate;
                best_failure = fail;
                removed_any = true;
            } else {
                idx += 1;
            }
        }
        if !removed_any {
            break;
        }
    }

    // Phase 4: Parameter simplification (canonicalize payload sizes & crash flags).
    for idx in 0..current.len() {
        let simplified = match &current[idx] {
            S3Command::PutObject {
                bucket,
                key,
                payload_seed,
                payload_len,
                condition,
                worm_retain_delta_ms,
                crash,
            } if *payload_len > 8 => Some(S3Command::PutObject {
                bucket: bucket.clone(),
                key: key.clone(),
                payload_seed: *payload_seed,
                payload_len: 8,
                condition: *condition,
                worm_retain_delta_ms: *worm_retain_delta_ms,
                crash: *crash,
            }),
            S3Command::UploadPart {
                slot,
                part_number,
                payload_seed,
                payload_len,
            } if *payload_len > 8 => Some(S3Command::UploadPart {
                slot: *slot,
                part_number: *part_number,
                payload_seed: *payload_seed,
                payload_len: 8,
            }),
            _ => None,
        };
        if let Some(replacement) = simplified {
            let mut candidate = current.clone();
            candidate[idx] = replacement;
            evaluations += 1;
            if let Some(fail) = test_fn(candidate.clone()).await {
                current = candidate;
                best_failure = fail;
            }
        }
    }

    Some(ShrinkResult {
        original_len,
        minimal_commands: current,
        evaluations,
        failure: best_failure,
    })
}

// ---------------------------------------------------------------------------
// DST Scenario Entrypoint (`ScenarioKind::RefinementOracle`)
// ---------------------------------------------------------------------------

/// Entrypoint for [`crate::scenarios::ScenarioKind::RefinementOracle`].
pub async fn run_refinement_oracle_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let mut ops = 0u64;

    // 1. Run seeded random S3 command workload verifying full refinement against RefS3Oracle.
    let commands = generate_command_sequence(seed, 60);
    let check_res = check_command_sequence(
        topology,
        seed,
        &commands,
        SyntheticBugMode::None,
        probes.clone(),
    )
    .await;
    ops += commands.len() as u64;

    match check_res {
        Ok(ref_oracle) => {
            probes.always(
                "refinement_oracle.all_commands_refined",
                true,
                json!({
                    "commands": commands.len(),
                    "allowed_states_end": ref_oracle.allowed_state_count(),
                    "crash_branches_explored": ref_oracle.crash_branches_explored,
                    "crash_branches_pruned": ref_oracle.crash_branches_pruned,
                }),
            );
            probes.reachable(
                "refinement_oracle.model_verified",
                json!({"commands": commands.len()}),
            );
            trace.push(format!(
                "refinement_clean:ops={}:allowed={}:explored={}:pruned={}",
                commands.len(),
                ref_oracle.allowed_state_count(),
                ref_oracle.crash_branches_explored,
                ref_oracle.crash_branches_pruned
            ));
        }
        Err(failure) => {
            // Automatically shrink the failing sequence to a minimal reproducer!
            let shrunk = shrink_command_sequence_async(&commands, |candidate| {
                let p = ProbeRegistry::new();
                async move {
                    check_command_sequence(topology, seed, &candidate, SyntheticBugMode::None, p)
                        .await
                        .err()
                        .map(|boxed| *boxed)
                }
            })
            .await;
            let minimal_desc = match shrunk {
                Some(s) => format!(
                    "shrunk {} -> {} cmds ({} evals): {:?} | {}",
                    s.original_len,
                    s.minimal_commands.len(),
                    s.evaluations,
                    s.minimal_commands,
                    s.failure.detail
                ),
                None => failure.detail,
            };
            oracle.record_violation("refinement_oracle_mismatch", "s3_model", minimal_desc);
        }
    }

    // 2. Deterministic shrinker self-check: verify an injected synthetic bug in a
    //    seeded sequence is caught by RefS3Oracle and shrunk to <= 4 minimal steps!
    let mut synthetic_seq = generate_command_sequence(seed.wrapping_add(77), 32);
    synthetic_seq.push(S3Command::PutObject {
        bucket: "plain".to_string(),
        key: "shrink-target".to_string(),
        payload_seed: seed ^ 0x1111,
        payload_len: 256,
        condition: WriteConditionSpec::None,
        worm_retain_delta_ms: None,
        crash: CrashSpec::Clean,
    });
    synthetic_seq.push(S3Command::PutObject {
        bucket: "plain".to_string(),
        key: "shrink-target".to_string(),
        payload_seed: seed ^ 0x2222,
        payload_len: 256,
        condition: WriteConditionSpec::IfNoneMatchAny,
        worm_retain_delta_ms: None,
        crash: CrashSpec::Clean,
    });
    let self_check_topo = crate::topology::TopologyKind::OneByOne.spec();
    let shrink_check = shrink_command_sequence_async(&synthetic_seq, |candidate| async move {
        check_command_sequence(
            self_check_topo,
            seed,
            &candidate,
            SyntheticBugMode::IgnoreIfNoneMatch,
            ProbeRegistry::new(),
        )
        .await
        .err()
        .map(|boxed| *boxed)
    })
    .await;
    ops += 1;

    let shrink_ok = shrink_check
        .as_ref()
        .is_some_and(|res| res.minimal_commands.len() <= 3 && res.original_len >= 34);
    probes.always(
        "refinement_oracle.shrinker_minimizes_synthetic_bug",
        shrink_ok,
        json!({
            "original_len": shrink_check.as_ref().map(|r| r.original_len),
            "minimal_len": shrink_check.as_ref().map(|r| r.minimal_commands.len()),
            "evaluations": shrink_check.as_ref().map(|r| r.evaluations),
        }),
    );
    if !shrink_ok {
        oracle.record_violation(
            "refinement_shrinker_failed",
            "shrinker",
            format!("expected minimal_commands.len() <= 3, got {shrink_check:?}"),
        );
    } else if let Some(res) = shrink_check {
        trace.push(format!(
            "refinement_shrinker:orig={}:min={}:evals={}",
            res.original_len,
            res.minimal_commands.len(),
            res.evaluations
        ));
    }

    ops
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::TopologyKind;

    #[tokio::test]
    async fn shrinker_minimizes_if_none_match_bug_to_3_steps_and_is_1_minimal() {
        let mut cmds = generate_command_sequence(2026, 56);
        cmds.push(S3Command::PutObject {
            bucket: "plain".to_string(),
            key: "race-key".to_string(),
            payload_seed: 101,
            payload_len: 512,
            condition: WriteConditionSpec::None,
            worm_retain_delta_ms: None,
            crash: CrashSpec::Clean,
        });
        cmds.push(S3Command::PutObject {
            bucket: "plain".to_string(),
            key: "race-key".to_string(),
            payload_seed: 202,
            payload_len: 512,
            condition: WriteConditionSpec::IfNoneMatchAny,
            worm_retain_delta_ms: None,
            crash: CrashSpec::Clean,
        });

        let topo = TopologyKind::OneByOne.spec();
        let res = shrink_command_sequence_async(&cmds, |cand| async move {
            check_command_sequence(
                topo,
                2026,
                &cand,
                SyntheticBugMode::IgnoreIfNoneMatch,
                ProbeRegistry::new(),
            )
            .await
            .err()
            .map(|boxed| *boxed)
        })
        .await
        .expect("injected bug must fail and shrink");

        assert_eq!(res.original_len, 58);
        assert_eq!(
            res.minimal_commands.len(),
            3,
            "expected [CreateBucket, PutObject, PutObject(IfNoneMatchAny)], got {:?}",
            res.minimal_commands
        );

        // Verify strict 1-minimality: dropping any single step must no longer fail.
        for i in 0..res.minimal_commands.len() {
            let mut sub = res.minimal_commands.clone();
            sub.remove(i);
            let check = check_command_sequence(
                topo,
                2026,
                &sub,
                SyntheticBugMode::IgnoreIfNoneMatch,
                ProbeRegistry::new(),
            )
            .await;
            assert!(
                check.is_ok(),
                "sequence was not 1-minimal: removing index {i} still failed"
            );
        }
    }

    #[tokio::test]
    async fn shrinker_minimizes_worm_compliance_violation_to_3_steps() {
        let mut cmds = generate_command_sequence(3491, 40);
        cmds.push(S3Command::PutObject {
            bucket: "ver-worm".to_string(),
            key: "locked".to_string(),
            payload_seed: 777,
            payload_len: 256,
            condition: WriteConditionSpec::None,
            worm_retain_delta_ms: Some(10_000),
            crash: CrashSpec::Clean,
        });
        cmds.push(S3Command::DeleteObjectVersion {
            bucket: "ver-worm".to_string(),
            key: "locked".to_string(),
            version_idx: 0,
        });

        let topo = TopologyKind::OneByOne.spec();
        let res = shrink_command_sequence_async(&cmds, |cand| async move {
            check_command_sequence(
                topo,
                3491,
                &cand,
                SyntheticBugMode::DropWormComplianceCheck,
                ProbeRegistry::new(),
            )
            .await
            .err()
            .map(|boxed| *boxed)
        })
        .await
        .expect("injected WORM bug must shrink");

        assert!(
            res.minimal_commands.len() <= 3,
            "expected <= 3 minimal commands, got {:?}",
            res.minimal_commands
        );
    }

    #[tokio::test]
    async fn shrinker_minimizes_aborted_multipart_resurrection_bug() {
        let mut cmds = generate_command_sequence(999, 36);
        cmds.push(S3Command::CreateMultipart {
            bucket: "plain".to_string(),
            key: "mpu-bug".to_string(),
            slot: 2,
        });
        cmds.push(S3Command::AbortMultipart { slot: 2 });
        cmds.push(S3Command::CompleteMultipart {
            slot: 2,
            crash: CrashSpec::Clean,
        });

        let topo = TopologyKind::OneByOne.spec();
        let res = shrink_command_sequence_async(&cmds, |cand| async move {
            check_command_sequence(
                topo,
                999,
                &cand,
                SyntheticBugMode::ResurrectAbortedMultipart,
                ProbeRegistry::new(),
            )
            .await
            .err()
            .map(|boxed| *boxed)
        })
        .await
        .expect("injected multipart bug must shrink");

        assert!(
            res.minimal_commands.len() <= 4,
            "expected <= 4 minimal commands, got {:?}",
            res.minimal_commands
        );
    }

    #[tokio::test]
    async fn refinement_oracle_passes_deterministically_across_topologies() {
        for topo in [
            TopologyKind::OneByOne,
            TopologyKind::ThreeByTwo,
            TopologyKind::FourByFour,
        ] {
            let p1 = ProbeRegistry::new();
            let mut o1 = ConsistencyOracle::new(p1.clone());
            let mut t1 = Vec::new();
            let ops1 =
                run_refinement_oracle_scenario(topo.spec(), 2026, p1.clone(), &mut o1, &mut t1)
                    .await;

            let p2 = ProbeRegistry::new();
            let mut o2 = ConsistencyOracle::new(p2.clone());
            let mut t2 = Vec::new();
            let ops2 =
                run_refinement_oracle_scenario(topo.spec(), 2026, p2.clone(), &mut o2, &mut t2)
                    .await;

            assert!(o1.is_valid(), "failed on {topo}: {:?}", o1.violations());
            assert_eq!(ops1, ops2);
            assert_eq!(t1, t2);
            assert_eq!(p1.snapshot(), p2.snapshot());
        }
    }

    #[tokio::test]
    async fn delete_object_crash_after_meta_commit_reconciles_sut_versions_when_disk_committed() {
        use rustfs_dst_runtime::network::LinkFaultProfile;

        // On 3x2 (W=4, lock_quorum=2):
        // - n1->n3 drops post-apply replies (2 drives commit durably on disk, returning ReplyLost).
        // - n1:d0 hits CrashPoint::RenameAfterMetaCommit (1 drive fails commit).
        // - n1:d1 and n2:d0..d1 ack cleanly (3 acks < W=4, but 3 acks + 2 reply_lost = 5 >= W=4).
        // Result: `delete_object` returns `Err(StoreError::Indeterminate)` even though 5/6 drives
        // durably committed the DeleteMarker! `SimClusterRefinementSut` MUST reconcile
        // `SutBucket.versions` so versioned history and `DeleteObjectVersion` stay in sync.
        let topo = TopologyKind::ThreeByTwo.spec();
        let mut sut =
            SimClusterRefinementSut::new(topo, 3491, ProbeRegistry::new(), SyntheticBugMode::None);
        let mut oracle = RefS3Oracle::new();

        let create = S3Command::CreateBucket {
            bucket: "ver-worm".to_string(),
            versioning: VersioningMode::Enabled,
            worm_enabled: false,
        };
        let obs = sut.execute(&create).await;
        oracle.observe(0, &create, &obs).expect("create bucket");

        let put = S3Command::PutObject {
            bucket: "ver-worm".to_string(),
            key: "k".to_string(),
            payload_seed: 42,
            payload_len: 128,
            condition: WriteConditionSpec::None,
            worm_retain_delta_ms: None,
            crash: CrashSpec::Clean,
        };
        let put_obs = sut.execute(&put).await;
        let expected_v1_sha = match &put_obs {
            S3Observation::PutOk { payload_sha256 } => payload_sha256.clone(),
            other => panic!("expected PutOk, got {other:?}"),
        };
        oracle.observe(1, &put, &put_obs).expect("put v1");

        // Trigger post-apply reply loss on n1->n3 so delete_object returns Err(Indeterminate)
        // while 5/6 drives (>= W=4) durably commit the DeleteMarker!
        sut.cluster.network.set_link_profile(
            "n1",
            "n3",
            LinkFaultProfile {
                post_apply_reply_drop_prob: 1.0,
                ..Default::default()
            },
        );
        let del = S3Command::DeleteObject {
            bucket: "ver-worm".to_string(),
            key: "k".to_string(),
            crash: CrashSpec::CrashDuringCommit,
        };
        let del_obs = sut.execute(&del).await;
        assert_eq!(del_obs, S3Observation::CrashedIndeterminate);
        oracle
            .observe(2, &del, &del_obs)
            .expect("indeterminate delete");

        // Heal network and assert durable disk committed gen=2 DeleteMarker AND SutBucket.versions reconciled!
        sut.cluster.network.heal_all();
        let head = sut
            .durable_committed_head("ver-worm", "k")
            .expect("durable head must exist");
        assert!(
            head.0 >= 2 && head.2,
            "durable DeleteMarker must be committed: {head:?}"
        );
        let sut_versions = &sut.buckets["ver-worm"].versions["k"];
        assert_eq!(
            sut_versions.len(),
            2,
            "SutBucket.versions must reconcile committed DeleteMarker after Err(Indeterminate)"
        );
        assert!(sut_versions[1].is_delete_marker);

        // Verify subsequent GetObject (NotFound), GetObjectVersion(0) (v1), ListObjects ([]),
        // and DeleteObjectVersion(1) (removes reconciled DeleteMarker -> restores v1!) ALL refine RefS3Oracle!
        let get_after_del = S3Command::GetObject {
            bucket: "ver-worm".to_string(),
            key: "k".to_string(),
        };
        let obs = sut.execute(&get_after_del).await;
        assert_eq!(obs, S3Observation::NotFound);
        oracle
            .observe(3, &get_after_del, &obs)
            .expect("get after del");

        let get_v0 = S3Command::GetObjectVersion {
            bucket: "ver-worm".to_string(),
            key: "k".to_string(),
            version_idx: 0,
        };
        let obs = sut.execute(&get_v0).await;
        assert_eq!(
            obs,
            S3Observation::GetOk {
                payload_sha256: expected_v1_sha.clone()
            }
        );
        oracle.observe(4, &get_v0, &obs).expect("get v0");

        let del_dm = S3Command::DeleteObjectVersion {
            bucket: "ver-worm".to_string(),
            key: "k".to_string(),
            version_idx: 1,
        };
        let obs = sut.execute(&del_dm).await;
        assert_eq!(obs, S3Observation::Ok);
        oracle
            .observe(5, &del_dm, &obs)
            .expect("delete reconciled dm");

        let get_restored = S3Command::GetObject {
            bucket: "ver-worm".to_string(),
            key: "k".to_string(),
        };
        let obs = sut.execute(&get_restored).await;
        assert_eq!(
            obs,
            S3Observation::GetOk {
                payload_sha256: expected_v1_sha
            }
        );
        oracle
            .observe(6, &get_restored, &obs)
            .expect("get restored v1");
    }
}
