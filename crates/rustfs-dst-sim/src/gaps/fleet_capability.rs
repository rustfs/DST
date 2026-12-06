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

//! Deterministic simulation model for the Fleet Capability Protocol PR 1
//! (`rustfs/rustfs#9973`, `rustfs/backlog#3444`):
//!
//! - [`ClusterCapabilityManifest`] schema v1 fail-closed decoding, `SimDiskIo`
//!   crash-atomic write-temp -> fsync -> rename -> fsync_dir persistence, and
//!   monotonic CAS [`ClusterCapabilityManifest::validate_transition`] (including
//!   Copilot review invariants `#discussion_r4812502933` and
//!   `#discussion_r4812502980`, plus reversible A4 transport strictness).
//! - Lock-free [`FleetCapabilityRuntime`] enforcing monotonic manifest reloads
//!   under concurrent reload interleavings.
//! - Observe-only authenticated RPC capability bitset exchange bound to
//!   `(audience, challenge, boot_epoch, topology_fingerprint)` over [`SimNetwork`],
//!   covering `1.0.x` omission (`Unsupported`), tampered/wrong-topology/partial
//!   headers (`Rejected` without failing RPCs or evicting connections), live
//!   multi-pool topology cutover invalidation & pre-cutover in-flight discard,
//!   topology conflicts, and same-epoch reordered older response suppression.

use crate::ecstore::fsync_dir_chain;
use crate::oracle::ConsistencyOracle;
use crate::topology::TopologySpec;
use async_trait::async_trait;
use bytes::Bytes;
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::clock::{Clock, SimClock};
use rustfs_dst_runtime::disk::{DiskError, DiskIo, SimDiskIo};
use rustfs_dst_runtime::network::{NetError, Network, RpcFrame, RpcHandler, SimNetwork};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Durable manifest path relative to drive root.
pub const CLUSTER_CAPABILITIES_PATH: &str = ".rustfs.sys/cluster-capabilities.json";
/// Expected schema version for `.rustfs.sys/cluster-capabilities.json`.
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Group A reader bit for A1.
pub const CAP_A1_READER: u64 = 1 << 0;
/// Group A persistent format writer bit for A1.
pub const CAP_A1_WRITER: u64 = 1 << 1;
/// Group A reader bit for A2.
pub const CAP_A2_READER: u64 = 1 << 2;
/// Group A persistent format writer bit for A2.
pub const CAP_A2_WRITER: u64 = 1 << 3;
/// Group A reader bit for A3.
pub const CAP_A3_READER: u64 = 1 << 4;
/// Group A persistent format writer bit for A3.
pub const CAP_A3_WRITER: u64 = 1 << 5;
/// Group A reader bit for A4.
pub const CAP_A4_READER: u64 = 1 << 6;
/// Reversible A4 transport-strictness bit (`CAP_RPC_BODY_DIGEST_STRICT_V1`).
pub const CAP_RPC_BODY_DIGEST_STRICT_V1: u64 = 1 << 7;
/// Group B fresh-cluster security posture bit B1.
pub const CAP_B1_SECURITY_POSTURE: u64 = 1 << 16;
/// Group B fresh-cluster security posture bit B2.
pub const CAP_B2_SECURITY_POSTURE: u64 = 1 << 17;
/// Group B opt-in security posture bit B3.
pub const CAP_B3_SECURITY_POSTURE: u64 = 1 << 18;

/// Persistent format write mask pinned by `rustfs/rustfs#9973` (`42`).
pub const PERSISTENT_FORMAT_WRITE_MASK: u64 = CAP_A1_WRITER | CAP_A2_WRITER | CAP_A3_WRITER;
/// Required reader floor for all persistent format writer bits (`21`).
pub const REQUIRED_READER_FLOOR_MASK: u64 = CAP_A1_READER | CAP_A2_READER | CAP_A3_READER;
/// Locally supported Group A reader mask (`85`).
pub const LOCAL_SUPPORTED_READER_MASK: u64 =
    CAP_A1_READER | CAP_A2_READER | CAP_A3_READER | CAP_A4_READER;
/// Fresh-cluster default activated bitmask (`196_778`).
pub const FRESH_DEFAULT_ACTIVATED_MASK: u64 = PERSISTENT_FORMAT_WRITE_MASK
    | CAP_RPC_BODY_DIGEST_STRICT_V1
    | CAP_B1_SECURITY_POSTURE
    | CAP_B2_SECURITY_POSTURE;

const HEADER_CAPABILITY_BITSET: &str = "x-rustfs-rpc-capability-bitset";
const HEADER_CAPABILITY_BITSET_PROOF: &str = "x-rustfs-rpc-capability-bitset-proof";
const METHOD_CAPABILITY_PROBE_RPC: &str = "rustfs.node.CapabilityProbeRpc";

const _: () = {
    assert!(PERSISTENT_FORMAT_WRITE_MASK == 42);
    assert!(REQUIRED_READER_FLOOR_MASK == 21);
    assert!(LOCAL_SUPPORTED_READER_MASK == 85);
    assert!(FRESH_DEFAULT_ACTIVATED_MASK == 196_778);
    assert!((CAP_RPC_BODY_DIGEST_STRICT_V1 & PERSISTENT_FORMAT_WRITE_MASK) == 0);
};

/// Compute the required reader floor bits corresponding to any persistent format write bits.
pub const fn required_readers_for_writers(writer_bits: u64) -> u64 {
    (writer_bits & PERSISTENT_FORMAT_WRITE_MASK) >> 1
}

/// Errors produced by manifest decoding, validation, CAS transitions, or persistence.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ManifestError {
    #[error("unsupported manifest schema_version: {0}")]
    UnsupportedSchemaVersion(u32),
    #[error("failed to decode manifest fail-closed: {0}")]
    DecodeFailed(String),
    #[error("activated persistent format bits missing from ever_activated_format_bits")]
    MissingFormatWatermark,
    #[error("min_reader_floor_bits missing required reader floor for persistent format bits")]
    MissingReaderFloor,
    #[error(
        "historical persistent-format additions missing from ever_activated_format_bits (r4812502933)"
    )]
    HistoricalFormatWatermarkMissing,
    #[error("invalid history structure or non-monotonic history generation")]
    InvalidHistoryStructure,
    #[error("CAS generation must increment by exactly 1 (prev={prev}, next={next})")]
    GenerationNotMonotonic { prev: u64, next: u64 },
    #[error("persistent watermark regressed across CAS transition")]
    WatermarkRegressed,
    #[error("CAS transition deleted, truncated, or rewrote prior history (r4812502980)")]
    HistoryDeletedOrRewritten,
    #[error(
        "CAS transition missing or inconsistent history entry for new generation (r4812502980)"
    )]
    HistoryEntryMismatch,
    #[error("disk persistence failed: {0}")]
    Disk(String),
}

/// Crash injection point during atomic `.rustfs.sys/cluster-capabilities.json` commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManifestCrashWindow {
    BeforeTempFsync,
    BeforeRename,
    AfterRenameBeforeDirFsync,
}

/// Immutable provenance entry appended for each CAS generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityHistoryEntry {
    pub generation: u64,
    pub added_bits: u64,
    pub removed_bits: u64,
    pub reason: String,
}

/// Durable cluster capability ledger (`schema_version = 1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterCapabilityManifest {
    pub schema_version: u32,
    pub generation: u64,
    pub activated_bits: u64,
    pub ever_activated_format_bits: u64,
    pub min_reader_floor_bits: u64,
    pub history: Vec<CapabilityHistoryEntry>,
}

impl ClusterCapabilityManifest {
    /// Create a fresh-cluster bootstrap manifest at generation 1.
    pub fn fresh_bootstrap() -> Self {
        let activated_bits = FRESH_DEFAULT_ACTIVATED_MASK;
        let ever_activated_format_bits = activated_bits & PERSISTENT_FORMAT_WRITE_MASK;
        let min_reader_floor_bits = required_readers_for_writers(ever_activated_format_bits);
        Self {
            schema_version: MANIFEST_SCHEMA_VERSION,
            generation: 1,
            activated_bits,
            ever_activated_format_bits,
            min_reader_floor_bits,
            history: vec![CapabilityHistoryEntry {
                generation: 1,
                added_bits: activated_bits,
                removed_bits: 0,
                reason: "fresh-cluster-bootstrap".to_string(),
            }],
        }
    }

    /// Create an empty pre-activation manifest at generation 0 (e.g., upgraded `1.0.x` ledger).
    pub fn empty_v1() -> Self {
        Self {
            schema_version: MANIFEST_SCHEMA_VERSION,
            generation: 0,
            activated_bits: 0,
            ever_activated_format_bits: 0,
            min_reader_floor_bits: 0,
            history: Vec::new(),
        }
    }

    /// Fail-closed JSON decoding: probes `schema_version` upfront and rejects unknown fields.
    pub fn decode_v1(raw: &[u8]) -> Result<Self, ManifestError> {
        let probe: serde_json::Value =
            serde_json::from_slice(raw).map_err(|e| ManifestError::DecodeFailed(e.to_string()))?;
        let obj = probe.as_object().ok_or_else(|| {
            ManifestError::DecodeFailed("manifest root must be JSON object".into())
        })?;
        let version_val = obj
            .get("schema_version")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| {
                ManifestError::DecodeFailed("missing or non-integer schema_version".into())
            })?;
        let version_u32 = u32::try_from(version_val)
            .map_err(|_| ManifestError::DecodeFailed("schema_version overflows u32".into()))?;
        if version_u32 != MANIFEST_SCHEMA_VERSION {
            return Err(ManifestError::UnsupportedSchemaVersion(version_u32));
        }

        let manifest: Self =
            serde_json::from_slice(raw).map_err(|e| ManifestError::DecodeFailed(e.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validate all structural, watermark, reader-floor, and provenance invariants.
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.schema_version != MANIFEST_SCHEMA_VERSION {
            return Err(ManifestError::UnsupportedSchemaVersion(self.schema_version));
        }

        let active_format_bits = self.activated_bits & PERSISTENT_FORMAT_WRITE_MASK;
        if (active_format_bits & !self.ever_activated_format_bits) != 0 {
            return Err(ManifestError::MissingFormatWatermark);
        }

        let needed_readers = required_readers_for_writers(self.ever_activated_format_bits);
        if (needed_readers & !self.min_reader_floor_bits) != 0 {
            return Err(ManifestError::MissingReaderFloor);
        }

        let mut last_gen = 0u64;
        let mut historical_format_additions = 0u64;
        for entry in &self.history {
            if entry.generation == 0
                || entry.generation <= last_gen
                || entry.generation > self.generation
            {
                return Err(ManifestError::InvalidHistoryStructure);
            }
            last_gen = entry.generation;
            historical_format_additions |= entry.added_bits & PERSISTENT_FORMAT_WRITE_MASK;
        }

        if self.generation == 0 && !self.history.is_empty() {
            return Err(ManifestError::InvalidHistoryStructure);
        }
        if self.generation > 0
            && self
                .history
                .last()
                .is_none_or(|entry| entry.generation != self.generation)
        {
            return Err(ManifestError::InvalidHistoryStructure);
        }

        // Copilot #discussion_r4812502933: reject historical persistent-format additions
        // absent from `ever_activated_format_bits` or `min_reader_floor_bits`.
        if (historical_format_additions & !self.ever_activated_format_bits) != 0 {
            return Err(ManifestError::HistoricalFormatWatermarkMissing);
        }
        let historical_readers = required_readers_for_writers(historical_format_additions);
        if (historical_readers & !self.min_reader_floor_bits) != 0 {
            return Err(ManifestError::MissingReaderFloor);
        }

        Ok(())
    }

    /// Construct the canonical next CAS generation state for `next_activated_bits`.
    pub fn next_transition(&self, next_activated_bits: u64, reason: impl Into<String>) -> Self {
        let next_gen = self.generation + 1;
        let ever_activated_format_bits =
            self.ever_activated_format_bits | (next_activated_bits & PERSISTENT_FORMAT_WRITE_MASK);
        let min_reader_floor_bits =
            self.min_reader_floor_bits | required_readers_for_writers(ever_activated_format_bits);
        let mut history = self.history.clone();
        history.push(CapabilityHistoryEntry {
            generation: next_gen,
            added_bits: next_activated_bits & !self.activated_bits,
            removed_bits: self.activated_bits & !next_activated_bits,
            reason: reason.into(),
        });
        Self {
            schema_version: MANIFEST_SCHEMA_VERSION,
            generation: next_gen,
            activated_bits: next_activated_bits,
            ever_activated_format_bits,
            min_reader_floor_bits,
            history,
        }
    }

    /// Validate a monotonic CAS transition from `prev` to `next`.
    pub fn validate_transition(prev: &Self, next: &Self) -> Result<(), ManifestError> {
        prev.validate()?;
        next.validate()?;

        if next.generation != prev.generation + 1 {
            return Err(ManifestError::GenerationNotMonotonic {
                prev: prev.generation,
                next: next.generation,
            });
        }

        if (next.ever_activated_format_bits & prev.ever_activated_format_bits)
            != prev.ever_activated_format_bits
            || (next.min_reader_floor_bits & prev.min_reader_floor_bits)
                != prev.min_reader_floor_bits
        {
            return Err(ManifestError::WatermarkRegressed);
        }

        // Copilot #discussion_r4812502980: preserve `prev.history` unchanged and
        // require an appended entry for `next.generation` matching the bit delta.
        if next.history.len() != prev.history.len() + 1 {
            return Err(ManifestError::HistoryDeletedOrRewritten);
        }
        if next.history[..prev.history.len()] != prev.history[..] {
            return Err(ManifestError::HistoryDeletedOrRewritten);
        }
        let appended = &next.history[prev.history.len()];
        let expected_added = next.activated_bits & !prev.activated_bits;
        let expected_removed = prev.activated_bits & !next.activated_bits;
        if appended.generation != next.generation
            || appended.added_bits != expected_added
            || appended.removed_bits != expected_removed
        {
            return Err(ManifestError::HistoryEntryMismatch);
        }

        Ok(())
    }
}

/// Persist `next` to `SimDiskIo` using write-temp -> `fsync_file` -> `rename` -> `fsync_dir`,
/// optionally injecting an abrupt `crash_and_reboot()` at `crash_window`.
pub async fn persist_manifest_atomic(
    disk: &SimDiskIo,
    prev: Option<&ClusterCapabilityManifest>,
    next: &ClusterCapabilityManifest,
    crash_window: Option<ManifestCrashWindow>,
    tmp_seq: u64,
) -> Result<(), ManifestError> {
    if let Some(prev_manifest) = prev {
        ClusterCapabilityManifest::validate_transition(prev_manifest, next)?;
    } else {
        next.validate()?;
    }

    let payload =
        serde_json::to_vec_pretty(next).map_err(|e| ManifestError::DecodeFailed(e.to_string()))?;
    disk.create_dir_all(".rustfs.sys")
        .await
        .map_err(|e| ManifestError::Disk(e.to_string()))?;
    let tmp_path = format!("{CLUSTER_CAPABILITIES_PATH}.tmp.{tmp_seq}");
    disk.write_file(&tmp_path, Bytes::from(payload))
        .await
        .map_err(|e| ManifestError::Disk(e.to_string()))?;

    if crash_window == Some(ManifestCrashWindow::BeforeTempFsync) {
        disk.crash_and_reboot();
        return Err(ManifestError::Disk(
            "injected crash before temp fsync".to_string(),
        ));
    }

    disk.fsync_file(&tmp_path)
        .await
        .map_err(|e| ManifestError::Disk(e.to_string()))?;

    if crash_window == Some(ManifestCrashWindow::BeforeRename) {
        disk.crash_and_reboot();
        return Err(ManifestError::Disk(
            "injected crash before atomic rename".to_string(),
        ));
    }

    disk.rename(&tmp_path, CLUSTER_CAPABILITIES_PATH)
        .await
        .map_err(|e| ManifestError::Disk(e.to_string()))?;

    if crash_window == Some(ManifestCrashWindow::AfterRenameBeforeDirFsync) {
        disk.crash_and_reboot();
        return Err(ManifestError::Disk(
            "injected crash before directory fsync".to_string(),
        ));
    }

    disk.fsync_dir(".rustfs.sys")
        .await
        .map_err(|e| ManifestError::Disk(e.to_string()))?;
    fsync_dir_chain(disk, ".rustfs.sys")
        .await
        .map_err(|e| ManifestError::Disk(e.to_string()))?;
    Ok(())
}

/// Load and fail-closed validate `.rustfs.sys/cluster-capabilities.json` from `SimDiskIo`.
pub async fn load_manifest_from_disk(
    disk: &SimDiskIo,
) -> Result<Option<ClusterCapabilityManifest>, ManifestError> {
    match disk.read_file(CLUSTER_CAPABILITIES_PATH).await {
        Ok(bytes) => ClusterCapabilityManifest::decode_v1(&bytes).map(Some),
        Err(DiskError::NotFound(_)) => Ok(None),
        Err(err) => Err(ManifestError::Disk(err.to_string())),
    }
}

/// Snapshot read from [`FleetCapabilityRuntime`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuntimeCapabilitySnapshot {
    pub generation: u64,
    pub activated_bits: u64,
}

/// Lock-free runtime capability view backed by `AtomicU64` (`Acquire`/`Release`)
/// with monotonic generation-guarded reloads.
pub struct FleetCapabilityRuntime {
    seq: AtomicU64,
    generation: AtomicU64,
    activated_bits: AtomicU64,
    reload_lock: Mutex<()>,
}

impl Default for FleetCapabilityRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl FleetCapabilityRuntime {
    /// Construct a fresh runtime initialized to empty (`generation = 0`, `bits = 0`).
    pub fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            generation: AtomicU64::new(0),
            activated_bits: AtomicU64::new(0),
            reload_lock: Mutex::new(()),
        }
    }

    /// Lock-free atomic snapshot using a seqlock over `AtomicU64` (`Acquire`/`Release`).
    pub fn snapshot(&self) -> RuntimeCapabilitySnapshot {
        loop {
            let s1 = self.seq.load(Ordering::Acquire);
            if s1 & 1 == 1 {
                std::hint::spin_loop();
                continue;
            }
            let generation = self.generation.load(Ordering::Acquire);
            let activated_bits = self.activated_bits.load(Ordering::Acquire);
            let s2 = self.seq.load(Ordering::Acquire);
            if s1 == s2 {
                return RuntimeCapabilitySnapshot {
                    generation,
                    activated_bits,
                };
            }
        }
    }

    /// Monotonically reload `manifest` into the runtime.
    ///
    /// Returns `Ok(true)` if applied, `Ok(false)` if a newer or equal generation
    /// is already active (never regresses), and `Err` if `manifest` fails validation.
    pub fn reload(&self, manifest: &ClusterCapabilityManifest) -> Result<bool, ManifestError> {
        manifest.validate()?;
        let _guard = self.reload_lock.lock().expect("runtime reload lock");
        let current_gen = self.generation.load(Ordering::Acquire);
        if manifest.generation <= current_gen {
            return Ok(false);
        }

        let seq = self.seq.load(Ordering::Relaxed);
        self.seq.store(seq + 1, Ordering::Release);
        self.generation
            .store(manifest.generation, Ordering::Release);
        self.activated_bits
            .store(manifest.activated_bits, Ordering::Release);
        self.seq.store(seq + 2, Ordering::Release);
        Ok(true)
    }
}

/// Standard RFC 2104 HMAC-SHA256 without external dependencies.
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut key_block = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let digest: [u8; 32] = Sha256::digest(key).into();
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_LEN];
    let mut opad = [0x5cu8; BLOCK_LEN];
    for i in 0..BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Format `v1:<16-hex-reader>:<16-hex-writer>` capability header.
pub fn format_bitset_header(reader_bits: u64, writer_bits: u64) -> String {
    format!("v1:{reader_bits:016x}:{writer_bits:016x}")
}

/// Fail-closed parser for `x-rustfs-rpc-capability-bitset`.
pub fn parse_bitset_header(raw: &str) -> Result<(u64, u64), &'static str> {
    let mut parts = raw.split(':');
    let Some(version) = parts.next() else {
        return Err("empty-bitset");
    };
    if version != "v1" {
        return Err("unsupported-bitset-version");
    }
    let Some(reader_hex) = parts.next() else {
        return Err("missing-reader-hex");
    };
    let Some(writer_hex) = parts.next() else {
        return Err("missing-writer-hex");
    };
    if parts.next().is_some() {
        return Err("trailing-bitset-segments");
    }
    if reader_hex.len() != 16 || writer_hex.len() != 16 {
        return Err("invalid-hex-width");
    }
    if !reader_hex.bytes().all(|b| b.is_ascii_hexdigit())
        || !writer_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("non-hex-bitset");
    }
    let reader = u64::from_str_radix(reader_hex, 16).map_err(|_| "reader-parse")?;
    let writer = u64::from_str_radix(writer_hex, 16).map_err(|_| "writer-parse")?;
    Ok((reader, writer))
}

fn push_len_prefixed(buf: &mut Vec<u8>, field: &[u8]) {
    buf.extend_from_slice(&(field.len() as u64).to_le_bytes());
    buf.extend_from_slice(field);
}

/// Compute length-prefixed HMAC-SHA256 proof binding capability bitset to
/// `(audience, challenge, boot_epoch, bitset_header, topology_fingerprint)`.
pub fn compute_capability_proof(
    hmac_key: &[u8],
    audience: &str,
    challenge: &str,
    boot_epoch: u64,
    bitset_header: &str,
    topology_fingerprint: &str,
) -> String {
    let mut input = Vec::with_capacity(128);
    push_len_prefixed(&mut input, b"rustfs-rpc-cap-proof-v1");
    push_len_prefixed(&mut input, audience.as_bytes());
    push_len_prefixed(&mut input, challenge.as_bytes());
    input.extend_from_slice(&boot_epoch.to_le_bytes());
    push_len_prefixed(&mut input, bitset_header.as_bytes());
    push_len_prefixed(&mut input, topology_fingerprint.as_bytes());
    hex_encode(&hmac_sha256(hmac_key, &input))
}

fn compute_request_auth(
    hmac_key: &[u8],
    audience: &str,
    challenge: &str,
    payload: &[u8],
) -> String {
    let mut input = Vec::with_capacity(96);
    push_len_prefixed(&mut input, b"rustfs-rpc-req-v1");
    push_len_prefixed(&mut input, audience.as_bytes());
    push_len_prefixed(&mut input, challenge.as_bytes());
    push_len_prefixed(&mut input, payload);
    hex_encode(&hmac_sha256(hmac_key, &input))
}

/// Peer capability observation state recorded in observe-only mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerFleetCapabilityObservation {
    Supported { reader_bits: u64, writer_bits: u64 },
    Unsupported,
    Rejected { reason: String },
}

/// Fault/compatibility behavior injected on a simulated RPC peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerCapabilityBehavior {
    Normal,
    Legacy10xOmitted,
    TamperedBitset,
    TamperedProof,
    WrongTopology(String),
    WrongAudience(String),
    WrongChallenge(String),
    WrongBootEpoch(u64),
    PartialBitsetOnly,
    PartialProofOnly,
    UnknownVersion,
    DuplicateBitsetHeaders,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CapabilityRpcRequest {
    audience: String,
    challenge: String,
    payload: Vec<u8>,
    request_hmac: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CapabilityRpcResponse {
    boot_epoch: u64,
    topology_fingerprint: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// Configurable simulated RPC peer server implementing authenticated capability response emission.
#[derive(Clone)]
pub struct CapabilityRpcPeer {
    state: Arc<Mutex<CapabilityRpcPeerState>>,
    clock: SimClock,
}

struct CapabilityRpcPeerState {
    hmac_key: Vec<u8>,
    audience: String,
    boot_epoch: u64,
    topology_fingerprint: String,
    reader_bits: u64,
    writer_bits: u64,
    behavior: PeerCapabilityBehavior,
    delay_ms: u64,
}

impl CapabilityRpcPeer {
    pub fn new(
        clock: SimClock,
        hmac_key: Vec<u8>,
        audience: impl Into<String>,
        boot_epoch: u64,
        topology_fingerprint: impl Into<String>,
        reader_bits: u64,
        writer_bits: u64,
    ) -> Self {
        Self {
            state: Arc::new(Mutex::new(CapabilityRpcPeerState {
                hmac_key,
                audience: audience.into(),
                boot_epoch,
                topology_fingerprint: topology_fingerprint.into(),
                reader_bits,
                writer_bits,
                behavior: PeerCapabilityBehavior::Normal,
                delay_ms: 0,
            })),
            clock,
        }
    }

    pub fn set_behavior(&self, behavior: PeerCapabilityBehavior) {
        self.state.lock().expect("peer state").behavior = behavior;
    }

    pub fn set_delay_ms(&self, delay_ms: u64) {
        self.state.lock().expect("peer state").delay_ms = delay_ms;
    }

    pub fn set_writer_bits(&self, writer_bits: u64) {
        self.state.lock().expect("peer state").writer_bits = writer_bits;
    }

    pub fn set_topology_fingerprint(&self, fp: impl Into<String>) {
        self.state.lock().expect("peer state").topology_fingerprint = fp.into();
    }

    pub fn bump_boot_epoch(&self, new_epoch: u64) {
        self.state.lock().expect("peer state").boot_epoch = new_epoch;
    }
}

#[async_trait]
impl RpcHandler for CapabilityRpcPeer {
    async fn handle(&self, _from: &str, request: RpcFrame) -> Result<RpcFrame, NetError> {
        if request.method != METHOD_CAPABILITY_PROBE_RPC {
            return Err(NetError::Io(format!("unknown method {}", request.method)));
        }
        let req: CapabilityRpcRequest = serde_json::from_slice(&request.payload)
            .map_err(|e| NetError::Io(format!("bad rpc request: {e}")))?;

        let (delay_ms, response) = {
            let st = self.state.lock().expect("peer state");
            let expected_req_hmac =
                compute_request_auth(&st.hmac_key, &st.audience, &req.challenge, &req.payload);
            if req.audience != st.audience
                || !constant_time_eq(req.request_hmac.as_bytes(), expected_req_hmac.as_bytes())
            {
                return Err(NetError::Io(
                    "request HMAC authentication failed".to_string(),
                ));
            }

            let mut headers = Vec::new();
            // Emit capability headers only after request HMAC auth succeeds and when
            // topology_fingerprint is non-empty (unless legacy 1.0.x mode is active).
            if !st.topology_fingerprint.is_empty() {
                let normal_bitset = format_bitset_header(st.reader_bits, st.writer_bits);
                let normal_proof = compute_capability_proof(
                    &st.hmac_key,
                    &st.audience,
                    &req.challenge,
                    st.boot_epoch,
                    &normal_bitset,
                    &st.topology_fingerprint,
                );
                match &st.behavior {
                    PeerCapabilityBehavior::Normal => {
                        headers.push((HEADER_CAPABILITY_BITSET.to_string(), normal_bitset));
                        headers.push((HEADER_CAPABILITY_BITSET_PROOF.to_string(), normal_proof));
                    }
                    PeerCapabilityBehavior::Legacy10xOmitted => {}
                    PeerCapabilityBehavior::TamperedBitset => {
                        let tampered = format_bitset_header(st.reader_bits, st.writer_bits ^ 1);
                        headers.push((HEADER_CAPABILITY_BITSET.to_string(), tampered));
                        headers.push((HEADER_CAPABILITY_BITSET_PROOF.to_string(), normal_proof));
                    }
                    PeerCapabilityBehavior::TamperedProof => {
                        let mut bad_proof = normal_proof;
                        let replacement = if bad_proof.starts_with('0') { 'f' } else { '0' };
                        bad_proof.replace_range(0..1, &replacement.to_string());
                        headers.push((HEADER_CAPABILITY_BITSET.to_string(), normal_bitset));
                        headers.push((HEADER_CAPABILITY_BITSET_PROOF.to_string(), bad_proof));
                    }
                    PeerCapabilityBehavior::WrongTopology(wrong_fp) => {
                        let proof = compute_capability_proof(
                            &st.hmac_key,
                            &st.audience,
                            &req.challenge,
                            st.boot_epoch,
                            &normal_bitset,
                            wrong_fp,
                        );
                        headers.push((HEADER_CAPABILITY_BITSET.to_string(), normal_bitset));
                        headers.push((HEADER_CAPABILITY_BITSET_PROOF.to_string(), proof));
                    }
                    PeerCapabilityBehavior::WrongAudience(wrong_aud) => {
                        let proof = compute_capability_proof(
                            &st.hmac_key,
                            wrong_aud,
                            &req.challenge,
                            st.boot_epoch,
                            &normal_bitset,
                            &st.topology_fingerprint,
                        );
                        headers.push((HEADER_CAPABILITY_BITSET.to_string(), normal_bitset));
                        headers.push((HEADER_CAPABILITY_BITSET_PROOF.to_string(), proof));
                    }
                    PeerCapabilityBehavior::WrongChallenge(wrong_chal) => {
                        let proof = compute_capability_proof(
                            &st.hmac_key,
                            &st.audience,
                            wrong_chal,
                            st.boot_epoch,
                            &normal_bitset,
                            &st.topology_fingerprint,
                        );
                        headers.push((HEADER_CAPABILITY_BITSET.to_string(), normal_bitset));
                        headers.push((HEADER_CAPABILITY_BITSET_PROOF.to_string(), proof));
                    }
                    PeerCapabilityBehavior::WrongBootEpoch(wrong_epoch) => {
                        let proof = compute_capability_proof(
                            &st.hmac_key,
                            &st.audience,
                            &req.challenge,
                            *wrong_epoch,
                            &normal_bitset,
                            &st.topology_fingerprint,
                        );
                        headers.push((HEADER_CAPABILITY_BITSET.to_string(), normal_bitset));
                        headers.push((HEADER_CAPABILITY_BITSET_PROOF.to_string(), proof));
                    }
                    PeerCapabilityBehavior::PartialBitsetOnly => {
                        headers.push((HEADER_CAPABILITY_BITSET.to_string(), normal_bitset));
                    }
                    PeerCapabilityBehavior::PartialProofOnly => {
                        headers.push((HEADER_CAPABILITY_BITSET_PROOF.to_string(), normal_proof));
                    }
                    PeerCapabilityBehavior::UnknownVersion => {
                        let v2 = format!("v2:{:016x}:{:016x}", st.reader_bits, st.writer_bits);
                        let proof = compute_capability_proof(
                            &st.hmac_key,
                            &st.audience,
                            &req.challenge,
                            st.boot_epoch,
                            &v2,
                            &st.topology_fingerprint,
                        );
                        headers.push((HEADER_CAPABILITY_BITSET.to_string(), v2));
                        headers.push((HEADER_CAPABILITY_BITSET_PROOF.to_string(), proof));
                    }
                    PeerCapabilityBehavior::DuplicateBitsetHeaders => {
                        headers.push((HEADER_CAPABILITY_BITSET.to_string(), normal_bitset.clone()));
                        headers.push((HEADER_CAPABILITY_BITSET.to_string(), normal_bitset));
                        headers.push((HEADER_CAPABILITY_BITSET_PROOF.to_string(), normal_proof));
                    }
                }
            }

            let resp = CapabilityRpcResponse {
                boot_epoch: st.boot_epoch,
                topology_fingerprint: st.topology_fingerprint.clone(),
                headers,
                body: req.payload,
            };
            (st.delay_ms, resp)
        };

        if delay_ms > 0 {
            self.clock.sleep(Duration::from_millis(delay_ms)).await;
        }
        let encoded =
            serde_json::to_vec(&response).map_err(|e| NetError::Io(format!("encode: {e}")))?;
        Ok(RpcFrame::new(METHOD_CAPABILITY_PROBE_RPC, encoded))
    }
}

/// Cached per-peer observation stamped with topology & response sequence metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedPeerObservation {
    pub observation: PeerFleetCapabilityObservation,
    pub boot_epoch: u64,
    pub response_seq: u64,
    pub topology_generation: u64,
    pub topology_fingerprint: String,
}

/// Prepared outgoing RPC token capturing pre-flight challenge and topology epoch.
#[derive(Clone, Debug)]
pub struct PreparedCapabilityRpc {
    pub seq: u64,
    pub challenge: String,
    pub topology_generation: u64,
    pub topology_fingerprint: String,
    pub frame: RpcFrame,
}

/// Outcome of an observe-only capability RPC call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcCallOutcome {
    pub body: Vec<u8>,
    pub discarded_pre_cutover: bool,
    pub ignored_reordered_older: bool,
    pub connection_handle_id: u64,
}

/// Simulated `ReplayScopeChannel` client performing observe-only authenticated
/// capability bitset exchange with live multi-pool cutover & reordering fences.
#[derive(Clone)]
pub struct ReplayScopeChannel {
    state: Arc<Mutex<ChannelState>>,
}

struct ChannelState {
    local_node: String,
    hmac_key: Vec<u8>,
    audience: String,
    active_topology_generation: u64,
    active_topology_fingerprint: String,
    next_seq: u64,
    next_conn_id: u64,
    connections: BTreeMap<String, u64>,
    observations: BTreeMap<String, CachedPeerObservation>,
    discarded_pre_cutover_count: u64,
    ignored_reordered_count: u64,
}

impl ReplayScopeChannel {
    pub fn new(
        local_node: impl Into<String>,
        hmac_key: Vec<u8>,
        audience: impl Into<String>,
        topology_generation: u64,
        topology_fingerprint: impl Into<String>,
    ) -> Self {
        Self {
            state: Arc::new(Mutex::new(ChannelState {
                local_node: local_node.into(),
                hmac_key,
                audience: audience.into(),
                active_topology_generation: topology_generation,
                active_topology_fingerprint: topology_fingerprint.into(),
                next_seq: 1,
                next_conn_id: 100,
                connections: BTreeMap::new(),
                observations: BTreeMap::new(),
                discarded_pre_cutover_count: 0,
                ignored_reordered_count: 0,
            })),
        }
    }

    pub fn local_node(&self) -> String {
        self.state.lock().expect("channel state").local_node.clone()
    }

    /// Perform a live multi-pool topology replacement cutover, invalidating all cached
    /// peer observations bound to prior topologies.
    pub fn cutover_topology(&self, new_generation: u64, new_fingerprint: impl Into<String>) {
        let mut st = self.state.lock().expect("channel state");
        st.active_topology_generation = new_generation;
        st.active_topology_fingerprint = new_fingerprint.into();
        st.observations.clear();
    }

    /// Snapshot the current cached observation for `peer`.
    pub fn observation(&self, peer: &str) -> Option<PeerFleetCapabilityObservation> {
        self.state
            .lock()
            .expect("channel state")
            .observations
            .get(peer)
            .map(|c| c.observation.clone())
    }

    /// Return the active connection handle ID for `peer` (verifies zero eviction on Rejected/Unsupported).
    pub fn connection_handle(&self, peer: &str) -> Option<u64> {
        self.state
            .lock()
            .expect("channel state")
            .connections
            .get(peer)
            .copied()
    }

    pub fn discarded_pre_cutover_count(&self) -> u64 {
        self.state
            .lock()
            .expect("channel state")
            .discarded_pre_cutover_count
    }

    pub fn ignored_reordered_count(&self) -> u64 {
        self.state
            .lock()
            .expect("channel state")
            .ignored_reordered_count
    }

    /// Prepare an authenticated RPC frame bound to current topology & unique challenge.
    pub fn prepare_request(&self, peer: &str, payload: &[u8]) -> PreparedCapabilityRpc {
        let mut st = self.state.lock().expect("channel state");
        if !st.connections.contains_key(peer) {
            let cid = st.next_conn_id;
            st.next_conn_id += 1;
            st.connections.insert(peer.to_string(), cid);
        }
        let seq = st.next_seq;
        st.next_seq += 1;
        let challenge = format!("chal-{seq}-g{}", st.active_topology_generation);
        let request_hmac = compute_request_auth(&st.hmac_key, &st.audience, &challenge, payload);
        let req = CapabilityRpcRequest {
            audience: st.audience.clone(),
            challenge: challenge.clone(),
            payload: payload.to_vec(),
            request_hmac,
        };
        let encoded = serde_json::to_vec(&req).expect("serialize request");
        PreparedCapabilityRpc {
            seq,
            challenge,
            topology_generation: st.active_topology_generation,
            topology_fingerprint: st.active_topology_fingerprint.clone(),
            frame: RpcFrame::new(METHOD_CAPABILITY_PROBE_RPC, encoded),
        }
    }

    /// Process an RPC response in strictly observe-only mode, returning the RPC body without
    /// ever failing or evicting the peer connection due to capability negotiation state.
    pub fn complete_response(
        &self,
        peer: &str,
        prepared: &PreparedCapabilityRpc,
        response_frame: RpcFrame,
    ) -> Result<RpcCallOutcome, NetError> {
        let resp: CapabilityRpcResponse = serde_json::from_slice(&response_frame.payload)
            .map_err(|e| NetError::Io(format!("decode rpc response: {e}")))?;

        let mut st = self.state.lock().expect("channel state");
        let conn_id = *st.connections.get(peer).expect("connection opened");

        // Discard in-flight pre-cutover response observations across topology cutover.
        if prepared.topology_generation != st.active_topology_generation
            || prepared.topology_fingerprint != st.active_topology_fingerprint
        {
            st.discarded_pre_cutover_count += 1;
            return Ok(RpcCallOutcome {
                body: resp.body,
                discarded_pre_cutover: true,
                ignored_reordered_older: false,
                connection_handle_id: conn_id,
            });
        }

        // Verify capability headers strictly in observe-only mode.
        let mut bitset_vals = Vec::new();
        let mut proof_vals = Vec::new();
        for (name, val) in &resp.headers {
            if name.eq_ignore_ascii_case(HEADER_CAPABILITY_BITSET) {
                bitset_vals.push(val.as_str());
            } else if name.eq_ignore_ascii_case(HEADER_CAPABILITY_BITSET_PROOF) {
                proof_vals.push(val.as_str());
            }
        }

        let observation = match (bitset_vals.len(), proof_vals.len()) {
            (0, 0) => PeerFleetCapabilityObservation::Unsupported,
            (1, 1) => {
                let bitset_raw = bitset_vals[0];
                let proof_raw = proof_vals[0];
                if resp.topology_fingerprint != st.active_topology_fingerprint {
                    PeerFleetCapabilityObservation::Rejected {
                        reason: "topology-conflict".to_string(),
                    }
                } else {
                    match parse_bitset_header(bitset_raw) {
                        Err(reason) => PeerFleetCapabilityObservation::Rejected {
                            reason: reason.to_string(),
                        },
                        Ok((reader_bits, writer_bits)) => {
                            let expected_proof = compute_capability_proof(
                                &st.hmac_key,
                                &st.audience,
                                &prepared.challenge,
                                resp.boot_epoch,
                                bitset_raw,
                                &st.active_topology_fingerprint,
                            );
                            if constant_time_eq(proof_raw.as_bytes(), expected_proof.as_bytes()) {
                                PeerFleetCapabilityObservation::Supported {
                                    reader_bits,
                                    writer_bits,
                                }
                            } else {
                                PeerFleetCapabilityObservation::Rejected {
                                    reason: "hmac-proof-mismatch".to_string(),
                                }
                            }
                        }
                    }
                }
            }
            _ => PeerFleetCapabilityObservation::Rejected {
                reason: "partial-or-duplicate-capability-headers".to_string(),
            },
        };

        // Ignore reordered same-epoch older responses (higher boot_epoch always supersedes).
        if let Some(prev) = st.observations.get(peer) {
            let same_topo = prev.topology_generation == st.active_topology_generation
                && prev.topology_fingerprint == st.active_topology_fingerprint;
            if same_topo && resp.boot_epoch == prev.boot_epoch && prepared.seq < prev.response_seq {
                st.ignored_reordered_count += 1;
                return Ok(RpcCallOutcome {
                    body: resp.body,
                    discarded_pre_cutover: false,
                    ignored_reordered_older: true,
                    connection_handle_id: conn_id,
                });
            }
        }

        let active_topo_gen = st.active_topology_generation;
        let active_topo_fp = st.active_topology_fingerprint.clone();
        st.observations.insert(
            peer.to_string(),
            CachedPeerObservation {
                observation,
                boot_epoch: resp.boot_epoch,
                response_seq: prepared.seq,
                topology_generation: active_topo_gen,
                topology_fingerprint: active_topo_fp,
            },
        );

        Ok(RpcCallOutcome {
            body: resp.body,
            discarded_pre_cutover: false,
            ignored_reordered_older: false,
            connection_handle_id: conn_id,
        })
    }

    /// Execute a sequential observe-only RPC call against `peer`.
    pub async fn call_peer(
        &self,
        net: &SimNetwork,
        peer: &str,
        payload: &[u8],
    ) -> Result<RpcCallOutcome, NetError> {
        let prepared = self.prepare_request(peer, payload);
        let from = self.local_node();
        let resp = net.call(&from, peer, prepared.frame.clone()).await?;
        self.complete_response(peer, &prepared, resp)
    }
}

/// Deterministic simulation scenario modeling RustFS PR #9973 (`Fleet Capability Protocol PR 1`).
pub(crate) async fn run_fleet_capability_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let rng = SimRng::from_seed(seed).fork("fleet-capability-protocol");
    let mut ops = 0u64;

    // -------------------------------------------------------------------------
    // Part 1: Schema v1 fail-closed decoding & SimDiskIo crash-atomic persistence
    // -------------------------------------------------------------------------
    let empty = ClusterCapabilityManifest::empty_v1();
    let empty_encoded = serde_json::to_vec(&empty).expect("serialize empty manifest");
    let empty_roundtrip_ok = ClusterCapabilityManifest::decode_v1(&empty_encoded).as_ref()
        == Ok(&empty)
        && ClusterCapabilityManifest::validate_transition(
            &empty,
            &empty.next_transition(CAP_A1_WRITER, "upgrade-from-1.0x"),
        )
        .is_ok();
    let fresh = ClusterCapabilityManifest::fresh_bootstrap();
    let encoded = serde_json::to_vec(&fresh).expect("serialize fresh manifest");
    let roundtrip_ok =
        empty_roundtrip_ok && ClusterCapabilityManifest::decode_v1(&encoded).as_ref() == Ok(&fresh);
    let bad_schema = serde_json::to_vec(&json!({
        "schema_version": 2,
        "generation": 1,
        "activated_bits": FRESH_DEFAULT_ACTIVATED_MASK,
        "ever_activated_format_bits": PERSISTENT_FORMAT_WRITE_MASK,
        "min_reader_floor_bits": REQUIRED_READER_FLOOR_MASK,
        "history": fresh.history,
    }))
    .unwrap();
    let bad_unknown_field = serde_json::to_vec(&json!({
        "schema_version": 1,
        "generation": 1,
        "activated_bits": FRESH_DEFAULT_ACTIVATED_MASK,
        "ever_activated_format_bits": PERSISTENT_FORMAT_WRITE_MASK,
        "min_reader_floor_bits": REQUIRED_READER_FLOOR_MASK,
        "history": fresh.history,
        "unexpected_extra_field": true,
    }))
    .unwrap();
    let decode_fail_closed_ok = roundtrip_ok
        && matches!(
            ClusterCapabilityManifest::decode_v1(&bad_schema),
            Err(ManifestError::UnsupportedSchemaVersion(2))
        )
        && matches!(
            ClusterCapabilityManifest::decode_v1(&bad_unknown_field),
            Err(ManifestError::DecodeFailed(_))
        )
        && ClusterCapabilityManifest::decode_v1(b"{corrupt-json").is_err();
    probes.always(
        "fleet_cap.schema_v1_fail_closed_decode",
        decode_fail_closed_ok,
        json!({ "topology": topology.name, "seed": seed }),
    );
    if !decode_fail_closed_ok {
        oracle.record_violation(
            "fleet_cap_schema_decode",
            CLUSTER_CAPABILITIES_PATH,
            "schema v1 manifest decode did not roundtrip or failed to reject malformed inputs",
        );
    }
    ops += 4;

    // SimDiskIo crash-atomic persistence across seeded crash windows
    let disk = SimDiskIo::new("fleet-cap-ledger", rng.fork("disk"));
    persist_manifest_atomic(&disk, None, &fresh, None, 1)
        .await
        .expect("initial manifest commit");
    let crash_windows = [
        ManifestCrashWindow::BeforeTempFsync,
        ManifestCrashWindow::BeforeRename,
        ManifestCrashWindow::AfterRenameBeforeDirFsync,
    ];
    let chosen_window = crash_windows[(rng.next_u64() as usize) % crash_windows.len()];
    let gen2_disable_a4 = fresh.next_transition(
        fresh.activated_bits & !CAP_RPC_BODY_DIGEST_STRICT_V1,
        "toggle-a4-off",
    );
    let crash_res = persist_manifest_atomic(
        &disk,
        Some(&fresh),
        &gen2_disable_a4,
        Some(chosen_window),
        2,
    )
    .await;
    let recovered_after_crash = load_manifest_from_disk(&disk)
        .await
        .expect("durable manifest after crash must decode cleanly")
        .expect("durable manifest must exist");
    let expected_post_crash = match chosen_window {
        ManifestCrashWindow::BeforeTempFsync | ManifestCrashWindow::BeforeRename => fresh.clone(),
        ManifestCrashWindow::AfterRenameBeforeDirFsync => {
            // Depending on SimDiskIo dir-sync durability semantics, either prev or next is intact,
            // never a torn/corrupt payload.
            if recovered_after_crash.generation == gen2_disable_a4.generation {
                gen2_disable_a4.clone()
            } else {
                fresh.clone()
            }
        }
    };
    // Ensure retry converges cleanly to gen2_disable_a4 if crash left gen=1.
    if recovered_after_crash.generation == fresh.generation {
        persist_manifest_atomic(&disk, Some(&fresh), &gen2_disable_a4, None, 3)
            .await
            .expect("retry manifest commit");
    }
    disk.crash_and_reboot();
    let final_on_disk = load_manifest_from_disk(&disk)
        .await
        .expect("post-reboot load")
        .expect("post-reboot manifest present");
    let disk_atomic_ok = crash_res.is_err()
        && recovered_after_crash == expected_post_crash
        && final_on_disk == gen2_disable_a4;
    probes.always(
        "fleet_cap.simdiskio_crash_atomic_persistence",
        disk_atomic_ok,
        json!({ "window": format!("{chosen_window:?}"), "recovered_gen": recovered_after_crash.generation }),
    );
    if !disk_atomic_ok {
        oracle.record_violation(
            "fleet_cap_crash_atomic",
            CLUSTER_CAPABILITIES_PATH,
            "SimDiskIo crash recovery broke old-or-new manifest atomicity",
        );
    }
    ops += 3;

    // -------------------------------------------------------------------------
    // Part 2: CAS validation invariants (Copilot r4812502933 & r4812502980 + A4)
    // -------------------------------------------------------------------------
    // r4812502933: clearing activated_bits / ever_activated_format_bits / min_reader_floor_bits
    // while bootstrap history still records persistent-format additions must fail closed.
    let mut forgot_watermarks = fresh.clone();
    forgot_watermarks.activated_bits = 0;
    forgot_watermarks.ever_activated_format_bits = 0;
    forgot_watermarks.min_reader_floor_bits = 0;
    let mut forgot_readers_only = fresh.clone();
    forgot_readers_only.min_reader_floor_bits = 0;
    let r4812502933_ok = matches!(
        forgot_watermarks.validate(),
        Err(ManifestError::HistoricalFormatWatermarkMissing)
    ) && matches!(
        forgot_readers_only.validate(),
        Err(ManifestError::MissingReaderFloor)
    );
    probes.always(
        "fleet_cap.cas_rejects_missing_historical_watermark",
        r4812502933_ok,
        json!({ "seed": seed }),
    );
    if !r4812502933_ok {
        oracle.record_violation(
            "fleet_cap_r4812502933",
            CLUSTER_CAPABILITIES_PATH,
            "manifest missing historical format watermark or reader floor was accepted",
        );
    }

    // r4812502980: deleted, truncated, rewritten, or inconsistent history entries on CAS increment.
    let mut deleted_history = gen2_disable_a4.clone();
    deleted_history.history.clear();
    let mut truncated_history = gen2_disable_a4.clone();
    truncated_history.history.pop();
    let mut rewritten_history = gen2_disable_a4.clone();
    rewritten_history.history[0].reason = "rewritten-provenance".to_string();
    let mut inconsistent_new_entry = gen2_disable_a4.clone();
    inconsistent_new_entry.history[1].removed_bits = 0;
    let r4812502980_ok = ClusterCapabilityManifest::validate_transition(&fresh, &deleted_history)
        .is_err()
        && ClusterCapabilityManifest::validate_transition(&fresh, &truncated_history).is_err()
        && matches!(
            ClusterCapabilityManifest::validate_transition(&fresh, &rewritten_history),
            Err(ManifestError::HistoryDeletedOrRewritten)
        )
        && matches!(
            ClusterCapabilityManifest::validate_transition(&fresh, &inconsistent_new_entry),
            Err(ManifestError::HistoryEntryMismatch)
        );
    probes.always(
        "fleet_cap.cas_rejects_deleted_truncated_rewritten_or_inconsistent_history",
        r4812502980_ok,
        json!({ "seed": seed }),
    );
    if !r4812502980_ok {
        oracle.record_violation(
            "fleet_cap_r4812502980",
            CLUSTER_CAPABILITIES_PATH,
            "CAS transition allowed deleted, truncated, rewritten, or inconsistent history",
        );
    }

    // A4 reversibility without altering persistent format watermarks
    let gen3_enable_a4 = gen2_disable_a4.next_transition(
        gen2_disable_a4.activated_bits | CAP_RPC_BODY_DIGEST_STRICT_V1,
        "toggle-a4-on",
    );
    let a4_reversible_ok = ClusterCapabilityManifest::validate_transition(&fresh, &gen2_disable_a4)
        .is_ok()
        && ClusterCapabilityManifest::validate_transition(&gen2_disable_a4, &gen3_enable_a4)
            .is_ok()
        && gen2_disable_a4.ever_activated_format_bits == fresh.ever_activated_format_bits
        && gen2_disable_a4.min_reader_floor_bits == fresh.min_reader_floor_bits
        && gen3_enable_a4.ever_activated_format_bits == fresh.ever_activated_format_bits
        && gen3_enable_a4.min_reader_floor_bits == fresh.min_reader_floor_bits
        && (gen2_disable_a4.activated_bits & CAP_RPC_BODY_DIGEST_STRICT_V1) == 0
        && (gen3_enable_a4.activated_bits & CAP_RPC_BODY_DIGEST_STRICT_V1) != 0;
    probes.always(
        "fleet_cap.a4_transport_strictness_reversible_without_watermark_change",
        a4_reversible_ok,
        json!({ "ever_format_bits": gen3_enable_a4.ever_activated_format_bits }),
    );
    if !a4_reversible_ok {
        oracle.record_violation(
            "fleet_cap_a4_reversibility",
            CLUSTER_CAPABILITIES_PATH,
            "A4 reversibility broke or mutated persistent format watermarks",
        );
    }
    ops += 6;

    // -------------------------------------------------------------------------
    // Part 3: Lock-free runtime monotonic reloads under concurrent interleavings
    // -------------------------------------------------------------------------
    let clock = SimClock::new();
    let runtime = Arc::new(FleetCapabilityRuntime::new());
    let gen4 = gen3_enable_a4.next_transition(
        gen3_enable_a4.activated_bits | CAP_B3_SECURITY_POSTURE,
        "enable-b3",
    );
    let manifests = [
        fresh.clone(),
        gen2_disable_a4.clone(),
        gen3_enable_a4.clone(),
        gen4.clone(),
    ];
    // Deterministic seeded virtual arrival delays (ensures higher generations can arrive before lower).
    let delays_ms = [
        10 + (rng.next_u64() % 40),
        5 + (rng.next_u64() % 40),
        1 + (rng.next_u64() % 15),
        2 + (rng.next_u64() % 20),
    ];
    let observed_gens = Arc::new(Mutex::new(Vec::<u64>::new()));
    let mut reload_tasks = Vec::new();
    for (m, d) in manifests.into_iter().zip(delays_ms) {
        let rt = Arc::clone(&runtime);
        let clk = clock.clone();
        let obs = Arc::clone(&observed_gens);
        reload_tasks.push(tokio::spawn(async move {
            clk.sleep(Duration::from_millis(d)).await;
            let _ = rt.reload(&m).expect("valid manifest");
            obs.lock().expect("obs").push(rt.snapshot().generation);
        }));
    }
    let reloads_finished = clock
        .drive_until(Duration::from_secs(5), || {
            reload_tasks.iter().all(|h| h.is_finished())
        })
        .await;
    for h in reload_tasks {
        let _ = h.await;
    }
    let obs_vec = observed_gens.lock().expect("obs").clone();
    let monotonic_observed = obs_vec.windows(2).all(|w| w[0] <= w[1]);
    let final_snap = runtime.snapshot();
    let runtime_ok = reloads_finished
        && monotonic_observed
        && final_snap.generation == 4
        && final_snap.activated_bits == gen4.activated_bits;
    probes.always(
        "fleet_cap.runtime_monotonic_concurrent_reloads",
        runtime_ok,
        json!({ "observed_gens": obs_vec, "final_gen": final_snap.generation }),
    );
    if !runtime_ok {
        oracle.record_violation(
            "fleet_cap_runtime_monotonic",
            "FleetCapabilityRuntime",
            "concurrent reload regressed generation or failed to converge to gen=4",
        );
    }
    ops += 4;

    // -------------------------------------------------------------------------
    // Part 4: Observe-only authenticated RPC capability exchange
    // -------------------------------------------------------------------------
    let net = SimNetwork::new(clock.clone(), rng.fork("net"));
    let hmac_key = b"rustfs-dst-fleet-cap-hmac-key-v1".to_vec();
    let audience = "rustfs-internode-rpc";
    let topo_fp_v1 = format!("topo-{}-v1", topology.name);
    let topo_fp_v2 = format!("topo-{}-v2-expanded", topology.name);
    let topo_fp_conflict = format!("topo-{}-foreign", topology.name);

    let local_id = "n1";
    let peer_cap_id = "peer-cap";
    let peer_legacy_id = "peer-legacy";
    let peer_cap = CapabilityRpcPeer::new(
        clock.clone(),
        hmac_key.clone(),
        audience,
        10,
        topo_fp_v1.clone(),
        LOCAL_SUPPORTED_READER_MASK,
        gen4.activated_bits,
    );
    let peer_legacy = CapabilityRpcPeer::new(
        clock.clone(),
        hmac_key.clone(),
        audience,
        7,
        topo_fp_v1.clone(),
        0,
        0,
    );
    peer_legacy.set_behavior(PeerCapabilityBehavior::Legacy10xOmitted);

    net.register(peer_cap_id, Arc::new(peer_cap.clone()));
    net.register(peer_legacy_id, Arc::new(peer_legacy.clone()));

    let channel = ReplayScopeChannel::new(local_id, hmac_key, audience, 1, topo_fp_v1.clone());

    // 4a. Valid bound proof -> Supported
    let res_ok = channel
        .call_peer(&net, peer_cap_id, b"ping-valid")
        .await
        .expect("valid peer rpc");
    let supported_ok = res_ok.body == b"ping-valid"
        && channel.observation(peer_cap_id)
            == Some(PeerFleetCapabilityObservation::Supported {
                reader_bits: LOCAL_SUPPORTED_READER_MASK,
                writer_bits: gen4.activated_bits,
            });
    probes.always(
        "fleet_cap.rpc_supported_on_valid_bound_proof",
        supported_ok,
        json!({ "topology": topology.name }),
    );
    if !supported_ok {
        oracle.record_violation(
            "fleet_cap_rpc_supported",
            peer_cap_id,
            "valid bound capability proof did not produce Supported observation",
        );
    }
    let conn_handle_before = channel.connection_handle(peer_cap_id);

    // 4b. 1.0.x legacy peer omitting capability headers -> Unsupported with zero RPC failure
    let legacy_res = channel
        .call_peer(&net, peer_legacy_id, b"ping-legacy")
        .await;
    let legacy_ok = legacy_res.as_ref().is_ok_and(|o| o.body == b"ping-legacy")
        && channel.observation(peer_legacy_id) == Some(PeerFleetCapabilityObservation::Unsupported);
    probes.always(
        "fleet_cap.rpc_unsupported_on_10x_omitted_headers_zero_failure",
        legacy_ok,
        json!({ "topology": topology.name }),
    );
    if !legacy_ok {
        oracle.record_violation(
            "fleet_cap_rpc_legacy_10x",
            peer_legacy_id,
            "1.0.x peer omitting capability headers failed RPC or was not Unsupported",
        );
    }

    // 4c. Negative cases -> Rejected without failing RPC or evicting connections
    let neg_behaviors = [
        PeerCapabilityBehavior::TamperedBitset,
        PeerCapabilityBehavior::TamperedProof,
        PeerCapabilityBehavior::WrongTopology(topo_fp_conflict.clone()),
        PeerCapabilityBehavior::WrongAudience("wrong-aud".to_string()),
        PeerCapabilityBehavior::WrongChallenge("wrong-chal".to_string()),
        PeerCapabilityBehavior::WrongBootEpoch(999),
        PeerCapabilityBehavior::PartialBitsetOnly,
        PeerCapabilityBehavior::PartialProofOnly,
        PeerCapabilityBehavior::UnknownVersion,
        PeerCapabilityBehavior::DuplicateBitsetHeaders,
    ];
    let mut neg_all_ok = true;
    for (idx, beh) in neg_behaviors.into_iter().enumerate() {
        peer_cap.set_behavior(beh);
        let payload = format!("neg-{idx}");
        match channel
            .call_peer(&net, peer_cap_id, payload.as_bytes())
            .await
        {
            Ok(outcome) => {
                let obs_rejected = matches!(
                    channel.observation(peer_cap_id),
                    Some(PeerFleetCapabilityObservation::Rejected { .. })
                );
                let conn_kept = Some(outcome.connection_handle_id) == conn_handle_before;
                if outcome.body != payload.as_bytes() || !obs_rejected || !conn_kept {
                    neg_all_ok = false;
                }
            }
            Err(_) => {
                neg_all_ok = false;
            }
        }
    }
    probes.always(
        "fleet_cap.rpc_rejected_on_tampered_wrong_topo_partial_no_evict",
        neg_all_ok,
        json!({ "conn_preserved": channel.connection_handle(peer_cap_id) == conn_handle_before }),
    );
    if !neg_all_ok {
        oracle.record_violation(
            "fleet_cap_rpc_rejected_observe_only",
            peer_cap_id,
            "negative capability proof failed RPC, evicted connection, or failed to mark Rejected",
        );
    }

    // 4d. Restore valid peer, then exercise:
    //   (i) same-epoch reordered older response suppression,
    //   (ii) topology conflict invalidating prior Supported observation,
    //   (iii) live multi-pool topology cutover invalidation + pre-cutover in-flight discard.
    peer_cap.set_behavior(PeerCapabilityBehavior::Normal);
    let _ = channel
        .call_peer(&net, peer_cap_id, b"restore-supported")
        .await
        .expect("restore supported");

    // Reordered same-epoch older response: seq_old (delayed 40ms, writer_bits=W1) vs seq_new (delayed 5ms, writer_bits=W2).
    let w1 = PERSISTENT_FORMAT_WRITE_MASK;
    let w2 = PERSISTENT_FORMAT_WRITE_MASK | CAP_RPC_BODY_DIGEST_STRICT_V1;
    peer_cap.set_writer_bits(w1);
    peer_cap.set_delay_ms(40);
    let prep_old = channel.prepare_request(peer_cap_id, b"old-seq");
    let net_old = net.clone();
    let from_old = channel.local_node();
    let chan_old = channel.clone();
    let h_old = tokio::spawn(async move {
        let resp = net_old
            .call(&from_old, peer_cap_id, prep_old.frame.clone())
            .await
            .expect("old call");
        chan_old.complete_response(peer_cap_id, &prep_old, resp)
    });

    // Advance slightly so peer reads w1 before we switch peer to w2 + 5ms.
    let _ = clock.drive_until(Duration::from_millis(1), || false).await;
    peer_cap.set_writer_bits(w2);
    peer_cap.set_delay_ms(5);
    let prep_new = channel.prepare_request(peer_cap_id, b"new-seq");
    let net_new = net.clone();
    let from_new = channel.local_node();
    let chan_new = channel.clone();
    let h_new = tokio::spawn(async move {
        let resp = net_new
            .call(&from_new, peer_cap_id, prep_new.frame.clone())
            .await
            .expect("new call");
        chan_new.complete_response(peer_cap_id, &prep_new, resp)
    });

    let reorder_done = clock
        .drive_until(Duration::from_secs(5), || {
            h_old.is_finished() && h_new.is_finished()
        })
        .await;
    let out_old = h_old.await.expect("join old").expect("old outcome");
    let out_new = h_new.await.expect("join new").expect("new outcome");
    let reordered_ignored_ok = reorder_done
        && !out_new.ignored_reordered_older
        && out_old.ignored_reordered_older
        && channel.ignored_reordered_count() >= 1
        && channel.observation(peer_cap_id)
            == Some(PeerFleetCapabilityObservation::Supported {
                reader_bits: LOCAL_SUPPORTED_READER_MASK,
                writer_bits: w2,
            });

    // Topology conflict: peer reports foreign topology fingerprint -> invalidates cached Supported!
    peer_cap.set_delay_ms(0);
    peer_cap.set_topology_fingerprint(topo_fp_conflict.clone());
    let _ = channel
        .call_peer(&net, peer_cap_id, b"topo-conflict")
        .await
        .expect("conflict rpc");
    let conflict_invalidated_ok = matches!(
        channel.observation(peer_cap_id),
        Some(PeerFleetCapabilityObservation::Rejected { ref reason }) if reason == "topology-conflict"
    );

    // Restore v1, re-populate Supported, then start an in-flight RPC before live cutover to v2.
    peer_cap.set_topology_fingerprint(topo_fp_v1.clone());
    let _ = channel
        .call_peer(&net, peer_cap_id, b"pre-cutover-supported")
        .await
        .expect("re-populate v1");
    peer_cap.set_delay_ms(30);
    let prep_inflight = channel.prepare_request(peer_cap_id, b"inflight-pre-cutover");
    let net_in = net.clone();
    let from_in = channel.local_node();
    let chan_in = channel.clone();
    let h_inflight = tokio::spawn(async move {
        let resp = net_in
            .call(&from_in, peer_cap_id, prep_inflight.frame.clone())
            .await
            .expect("inflight call");
        chan_in.complete_response(peer_cap_id, &prep_inflight, resp)
    });
    let _ = clock.drive_until(Duration::from_millis(5), || false).await;

    // Live multi-pool topology cutover invalidates cache immediately while pre-cutover RPC is in-flight.
    channel.cutover_topology(2, topo_fp_v2.clone());
    peer_cap.set_topology_fingerprint(topo_fp_v2.clone());
    peer_cap.set_delay_ms(0);
    let cleared_on_cutover =
        channel.observation(peer_cap_id).is_none() && channel.observation(peer_legacy_id).is_none();

    let cutover_done = clock
        .drive_until(Duration::from_secs(5), || h_inflight.is_finished())
        .await;
    let out_inflight = h_inflight
        .await
        .expect("join inflight")
        .expect("inflight outcome");
    peer_cap.bump_boot_epoch(11);
    let post_cutover_ok = channel
        .call_peer(&net, peer_cap_id, b"post-cutover-v2")
        .await
        .expect("post-cutover rpc");

    let cutover_and_reorder_ok = reordered_ignored_ok
        && conflict_invalidated_ok
        && cleared_on_cutover
        && cutover_done
        && out_inflight.discarded_pre_cutover
        && channel.discarded_pre_cutover_count() >= 1
        && post_cutover_ok.body == b"post-cutover-v2"
        && channel.observation(peer_cap_id)
            == Some(PeerFleetCapabilityObservation::Supported {
                reader_bits: LOCAL_SUPPORTED_READER_MASK,
                writer_bits: w2,
            });
    probes.always(
        "fleet_cap.rpc_cutover_invalidates_and_discards_inflight_and_reordered",
        cutover_and_reorder_ok,
        json!({
            "discarded_pre_cutover": channel.discarded_pre_cutover_count(),
            "ignored_reordered": channel.ignored_reordered_count(),
        }),
    );
    if !cutover_and_reorder_ok {
        oracle.record_violation(
            "fleet_cap_cutover_and_reorder",
            peer_cap_id,
            "topology cutover/conflict or reordered same-epoch observation fence violated",
        );
    }
    ops += 18;

    trace.push(format!(
        "fleet-cap:topo={}:window={chosen_window:?}:final_gen={}:discarded={}:reordered={}:ok={}",
        topology.name,
        final_snap.generation,
        channel.discarded_pre_cutover_count(),
        channel.ignored_reordered_count(),
        decode_fail_closed_ok
            && disk_atomic_ok
            && r4812502933_ok
            && r4812502980_ok
            && a4_reversible_ok
            && runtime_ok
            && supported_ok
            && legacy_ok
            && neg_all_ok
            && cutover_and_reorder_ok,
    ));
    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_v1_rejects_unknown_version_and_unknown_fields_fail_closed() {
        let fresh = ClusterCapabilityManifest::fresh_bootstrap();
        let json = serde_json::to_vec(&fresh).unwrap();
        assert_eq!(
            ClusterCapabilityManifest::decode_v1(&json),
            Ok(fresh.clone())
        );

        let v2 = serde_json::to_vec(&json!({
            "schema_version": 2,
            "generation": 1,
            "activated_bits": FRESH_DEFAULT_ACTIVATED_MASK,
            "ever_activated_format_bits": PERSISTENT_FORMAT_WRITE_MASK,
            "min_reader_floor_bits": REQUIRED_READER_FLOOR_MASK,
            "history": fresh.history,
        }))
        .unwrap();
        assert_eq!(
            ClusterCapabilityManifest::decode_v1(&v2),
            Err(ManifestError::UnsupportedSchemaVersion(2))
        );

        let unknown = serde_json::to_vec(&json!({
            "schema_version": 1,
            "generation": 1,
            "activated_bits": FRESH_DEFAULT_ACTIVATED_MASK,
            "ever_activated_format_bits": PERSISTENT_FORMAT_WRITE_MASK,
            "min_reader_floor_bits": REQUIRED_READER_FLOOR_MASK,
            "history": fresh.history,
            "extra_field": 42,
        }))
        .unwrap();
        assert!(matches!(
            ClusterCapabilityManifest::decode_v1(&unknown),
            Err(ManifestError::DecodeFailed(_))
        ));
    }

    #[test]
    fn copilot_r4812502933_rejects_missing_historical_format_watermark_and_reader_floor() {
        let mut m = ClusterCapabilityManifest::fresh_bootstrap();
        m.activated_bits = 0;
        m.ever_activated_format_bits = 0;
        m.min_reader_floor_bits = 0;
        assert_eq!(
            m.validate(),
            Err(ManifestError::HistoricalFormatWatermarkMissing)
        );

        let mut partial = ClusterCapabilityManifest::fresh_bootstrap();
        partial.activated_bits = 0;
        partial.ever_activated_format_bits = CAP_A1_WRITER;
        assert_eq!(
            partial.validate(),
            Err(ManifestError::HistoricalFormatWatermarkMissing)
        );

        let mut no_reader = ClusterCapabilityManifest::fresh_bootstrap();
        no_reader.min_reader_floor_bits = CAP_A1_READER;
        assert_eq!(no_reader.validate(), Err(ManifestError::MissingReaderFloor));
    }

    #[test]
    fn copilot_r4812502980_rejects_deleted_truncated_rewritten_and_inconsistent_history() {
        let prev = ClusterCapabilityManifest::fresh_bootstrap();
        let next = prev.next_transition(
            prev.activated_bits & !CAP_RPC_BODY_DIGEST_STRICT_V1,
            "disable-a4",
        );
        assert!(ClusterCapabilityManifest::validate_transition(&prev, &next).is_ok());

        let mut deleted = next.clone();
        deleted.history.clear();
        assert!(ClusterCapabilityManifest::validate_transition(&prev, &deleted).is_err());

        let mut truncated = next.clone();
        truncated.history.pop();
        assert!(ClusterCapabilityManifest::validate_transition(&prev, &truncated).is_err());

        let mut rewritten = next.clone();
        rewritten.history[0].reason = "tampered".to_string();
        assert_eq!(
            ClusterCapabilityManifest::validate_transition(&prev, &rewritten),
            Err(ManifestError::HistoryDeletedOrRewritten)
        );

        let mut wrong_added = next.clone();
        wrong_added.history[1].added_bits = CAP_B3_SECURITY_POSTURE;
        assert_eq!(
            ClusterCapabilityManifest::validate_transition(&prev, &wrong_added),
            Err(ManifestError::HistoryEntryMismatch)
        );

        let mut wrong_removed = next.clone();
        wrong_removed.history[1].removed_bits = 0;
        assert_eq!(
            ClusterCapabilityManifest::validate_transition(&prev, &wrong_removed),
            Err(ManifestError::HistoryEntryMismatch)
        );
    }

    #[test]
    fn a4_transport_strictness_is_reversible_without_mutating_format_watermarks() {
        let g1 = ClusterCapabilityManifest::fresh_bootstrap();
        let g2 = g1.next_transition(g1.activated_bits & !CAP_RPC_BODY_DIGEST_STRICT_V1, "a4-off");
        let g3 = g2.next_transition(g2.activated_bits | CAP_RPC_BODY_DIGEST_STRICT_V1, "a4-on");
        assert!(ClusterCapabilityManifest::validate_transition(&g1, &g2).is_ok());
        assert!(ClusterCapabilityManifest::validate_transition(&g2, &g3).is_ok());
        assert_eq!(g1.ever_activated_format_bits, g2.ever_activated_format_bits);
        assert_eq!(g2.ever_activated_format_bits, g3.ever_activated_format_bits);
        assert_eq!(g1.min_reader_floor_bits, g2.min_reader_floor_bits);
        assert_eq!(g2.min_reader_floor_bits, g3.min_reader_floor_bits);
    }

    #[test]
    fn empty_v1_upgrades_monotonically_and_requires_format_watermarks() {
        let g0 = ClusterCapabilityManifest::empty_v1();
        assert!(g0.validate().is_ok());
        let g1 = g0.next_transition(CAP_A1_WRITER, "upgrade-enable-a1");
        assert!(ClusterCapabilityManifest::validate_transition(&g0, &g1).is_ok());
        assert_eq!(g1.ever_activated_format_bits, CAP_A1_WRITER);
        assert_eq!(g1.min_reader_floor_bits, CAP_A1_READER);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn simdiskio_crash_atomic_persistence_preserves_old_or_new() {
        for window in [
            ManifestCrashWindow::BeforeTempFsync,
            ManifestCrashWindow::BeforeRename,
            ManifestCrashWindow::AfterRenameBeforeDirFsync,
        ] {
            let disk = SimDiskIo::new("unit-ledger", SimRng::from_seed(9973));
            let g1 = ClusterCapabilityManifest::fresh_bootstrap();
            persist_manifest_atomic(&disk, None, &g1, None, 1)
                .await
                .unwrap();

            let g2 = g1.next_transition(g1.activated_bits | CAP_B3_SECURITY_POSTURE, "enable-b3");
            assert!(
                persist_manifest_atomic(&disk, Some(&g1), &g2, Some(window), 2)
                    .await
                    .is_err()
            );

            let after = load_manifest_from_disk(&disk)
                .await
                .unwrap()
                .expect("manifest must survive crash");
            assert!(after == g1 || after == g2);
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn runtime_concurrent_reloads_enforce_strict_monotonicity() {
        let rt = Arc::new(FleetCapabilityRuntime::new());
        let g1 = ClusterCapabilityManifest::fresh_bootstrap();
        let g2 = g1.next_transition(g1.activated_bits & !CAP_RPC_BODY_DIGEST_STRICT_V1, "g2");
        let g3 = g2.next_transition(g2.activated_bits | CAP_B3_SECURITY_POSTURE, "g3");

        assert_eq!(rt.reload(&g3), Ok(true));
        // Older generations cannot overwrite g3.
        assert_eq!(rt.reload(&g2), Ok(false));
        assert_eq!(rt.reload(&g1), Ok(false));
        assert_eq!(rt.reload(&g3), Ok(false));
        assert_eq!(
            rt.snapshot(),
            RuntimeCapabilitySnapshot {
                generation: 3,
                activated_bits: g3.activated_bits,
            }
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn observe_only_rpc_handles_supported_legacy_rejected_cutover_and_reorder() {
        let clock = SimClock::new();
        let rng = SimRng::from_seed(9973);
        let net = SimNetwork::new(clock.clone(), rng);
        let key = b"unit-test-hmac-key".to_vec();
        let aud = "rustfs-rpc";

        let peer = CapabilityRpcPeer::new(
            clock.clone(),
            key.clone(),
            aud,
            5,
            "fp-v1",
            LOCAL_SUPPORTED_READER_MASK,
            FRESH_DEFAULT_ACTIVATED_MASK,
        );
        net.register("n2", Arc::new(peer.clone()));

        let ch = ReplayScopeChannel::new("n1", key, aud, 1, "fp-v1");
        let ok = ch.call_peer(&net, "n2", b"hello").await.unwrap();
        let cid = ok.connection_handle_id;
        assert_eq!(
            ch.observation("n2"),
            Some(PeerFleetCapabilityObservation::Supported {
                reader_bits: LOCAL_SUPPORTED_READER_MASK,
                writer_bits: FRESH_DEFAULT_ACTIVATED_MASK,
            })
        );

        // Wrong topology -> Rejected, RPC succeeds, connection preserved.
        peer.set_behavior(PeerCapabilityBehavior::WrongTopology("fp-wrong".into()));
        let wrong_topo = ch.call_peer(&net, "n2", b"still-works").await.unwrap();
        assert_eq!(wrong_topo.body, b"still-works");
        assert_eq!(wrong_topo.connection_handle_id, cid);
        assert!(matches!(
            ch.observation("n2"),
            Some(PeerFleetCapabilityObservation::Rejected { .. })
        ));

        // 1.0.x omitted headers -> Unsupported, RPC succeeds, connection preserved.
        peer.set_behavior(PeerCapabilityBehavior::Legacy10xOmitted);
        let legacy = ch.call_peer(&net, "n2", b"legacy-works").await.unwrap();
        assert_eq!(legacy.body, b"legacy-works");
        assert_eq!(legacy.connection_handle_id, cid);
        assert_eq!(
            ch.observation("n2"),
            Some(PeerFleetCapabilityObservation::Unsupported)
        );

        // Cutover invalidates cache cleanly.
        ch.cutover_topology(2, "fp-v2");
        assert_eq!(ch.observation("n2"), None);
    }
}
