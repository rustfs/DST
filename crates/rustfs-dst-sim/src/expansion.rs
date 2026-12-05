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

//! RustFS pool expansion, rebalance, decommission, and restart gates over the DST data-path model.
//!
//! Enforces the authoritative RustFS product contract:
//! - Strict uniform stripe width `W` (read from active pool durable on-disk `format.json`)
//!   and effective EC parity `M` (from active runtime state) across all pools.
//! - Node count, drives per node, and set count may vary whenever `W` and `M` match
//!   (including `1x1 + 1x1` same-host/new-host, `1x4 + 2x2`, and `4x4 + 4x8`).
//! - Both direct API/Console submit (persist + fsync + re-read on every node before success)
//!   and file-staged hot expansion with fail-closed rollback and drift checks.
//! - Per-node process identity (`pid`, `start_time_ms`) preserved across hot expansion/retirement
//!   and changed across cold expansion, rolling restart, and full stop restart.
//! - Coordinator crash / partial peer commit retry convergence, lost-response idempotent retry,
//!   and `topology_generation` fencing against conflicting-generation writes.
//! - Rebalance and hardened decommission with post-quorum source version re-verification.

use crate::ecstore::{
    AdoptCommitSelectionMode, ClusterMedia, ClusterSimConfig, DeleteBucketOutcome,
    DeleteBucketRecoveryResult, DeleteReceipt, DeleteReceiptKind, DeleteRecoveryHint,
    DeleteRecoveryOutcome, DeleteRecoveryRuntime, DeleteRecoveryRuntimeMetrics,
    DeleteRecoveryRuntimeMode, DeleteRecoveryStepResult, ErasureSetId, GetResult,
    PartitionedDeleteReceiptResult, PutConditions, RollbackBackupMeta, SimCluster, StoreError,
    XlMeta,
};
use crate::erasure::sha256_hex;
use crate::topology::{TopologySpec, default_parity_count};
use bytes::Bytes;
use rustfs_dst_faults::probe::{AssertionKind, ProbeRegistry};
use rustfs_dst_runtime::disk::{DiskIo, SimDiskIo};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;

const CONFIG: &str = "rustfs-startup.json";
const CONFIG_STAGE: &str = "rustfs-startup.pending";
const CONFIG_FILE_STAGED: &str = "rustfs-startup.staged.json";
const FORMAT: &str = "format.json";
const REBALANCE_STATE_FILE: &str = "rebalance-state.json";
const POOL_STATUS_META: &str = "pool-status-meta.json";
const SCANNER_PUBLICATION_LEASE_MS: u64 = 60_000;
const DECOMMISSION_WATCHDOG_INTERVAL_MS: u64 = 30_000;
const USAGE_PERSIST_TIMEOUT_MS: u64 = 15_000;
const BUCKET: &str = "expansion-gates";
const DELETED: &str = "deleted-before-expansion";

const PAIRS: [&str; 11] = [
    "snsd-same-host",
    "snsd-new-host",
    "two-drives",
    "three-drives",
    "snmd-path",
    "snmd-url",
    "snmd-to-2x2",
    "3x2",
    "4x2",
    "4x4-to-4x8",
    "multiple-sets",
];

const PAIR_STEPS: [&str; 7] = [
    "hot_commit",
    "cold_commit",
    "hot_restart",
    "cold_restart",
    "equal",
    "hot_decommission",
    "cold_decommission",
];

const FIXED_STEPS: [&str; 22] = [
    "startup_matrix",
    "rejection_matrix",
    "direct_and_file_staged_hot_expand",
    "persist_failure",
    "crash_partial_commit_and_retry",
    "generation_fencing",
    "runtime_only_config",
    "inherited_parity",
    "identical_volumes_config_drift",
    "peer_drift",
    "disk_format_drift",
    "rolling_and_full_restart",
    "host_quorum",
    "rebalance_safety",
    "decommission_safety",
    "rsi_bug15_superseded_null_delete_recovery",
    "rsi_bug16_heterogeneous_three_pool_w16",
    "rsi_bug17_standby_format_init_retryable_preflight",
    "rsi_bug18_divergent_rollback_and_absence_delete_bucket",
    "rsi_bug19_scanner_leader_hot_reload_rebind",
    "rsi_bug21_watchdog_nonblocking_movement_gate",
    "rsi_bug22_delete_recovery_runtime_and_delete_bucket",
];

/// Durable-state and network fingerprints from pools the scenario actually runs.
/// These stay out of the hot/cold manifest comparison and join the determinism hash.
#[derive(Clone, Default)]
struct FingerprintLog {
    events: Arc<Mutex<Vec<String>>>,
}

impl FingerprintLog {
    fn record(&self, event: String) {
        self.events
            .lock()
            .expect("fingerprint log poisoned")
            .push(event);
    }

    fn drain(self) -> Vec<String> {
        std::mem::take(&mut self.events.lock().expect("fingerprint log poisoned"))
    }
}

fn hex32(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
enum EndpointStyle {
    #[default]
    Url,
    Path,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PoolSpec {
    id: usize,
    first_host: usize,
    first_drive: usize,
    nodes: usize,
    drives_per_node: usize,
    width: Option<usize>,
    standard_parity: Option<usize>,
    #[serde(default)]
    endpoint_style: EndpointStyle,
}

impl PoolSpec {
    fn hosts(self) -> std::ops::Range<usize> {
        self.first_host..self.first_host + self.nodes
    }

    fn width(self) -> Result<usize, GateError> {
        if self.nodes == 0 || self.drives_per_node == 0 {
            return Err(GateError::Width);
        }
        let total = self.nodes * self.drives_per_node;
        if total == 1 {
            if let Some(requested) = self.width
                && requested != 1
            {
                return Err(GateError::Width);
            }
            return Ok(1);
        }
        let width = self.width.unwrap_or_else(|| {
            if self.nodes > 1 && self.nodes <= 16 && total.is_multiple_of(self.nodes) {
                (2_usize..=16)
                    .rev()
                    .find(|width| total.is_multiple_of(*width) && width.is_multiple_of(self.nodes))
                    .unwrap_or_else(|| {
                        (2_usize..=16)
                            .rev()
                            .find(|width| total.is_multiple_of(*width))
                            .unwrap_or(total)
                    })
            } else {
                (2_usize..=16)
                    .rev()
                    .find(|width| total.is_multiple_of(*width))
                    .unwrap_or(total)
            }
        });
        if !(2..=16).contains(&width) || !total.is_multiple_of(width) {
            return Err(GateError::Width);
        }
        Ok(width)
    }

    /// Resolve a joining pool's effective stripe width while inheriting Pool 0's active
    /// `cluster_width` whenever `self.width` is omitted and `total` is cleanly divisible by
    /// `cluster_width` (Bug #16: e.g. `12x4` inherits `W=16` -> `3x16` instead of computing
    /// standalone `W=12` -> `4x12`). Explicit mismatched widths or indivisible totals still
    /// return the conflicting width for fail-closed `WidthMismatch` rejection.
    fn width_inheriting(self, cluster_width: usize) -> Result<usize, GateError> {
        if self.nodes == 0 || self.drives_per_node == 0 {
            return Err(GateError::Width);
        }
        if self.width.is_some() {
            return self.width();
        }
        let total = self.nodes * self.drives_per_node;
        if total == 1 {
            return Ok(1);
        }
        if (2..=16).contains(&cluster_width) && total.is_multiple_of(cluster_width) {
            return Ok(cluster_width);
        }
        self.width()
    }

    fn geometry_for_width(self, width: usize, parity: usize) -> Result<Geometry, GateError> {
        if self.nodes == 0 || self.drives_per_node == 0 {
            return Err(GateError::Width);
        }
        let total = self.nodes * self.drives_per_node;
        if total == 1 {
            if width != 1 {
                return Err(GateError::Width);
            }
        } else if !(2..=16).contains(&width) || !total.is_multiple_of(width) {
            return Err(GateError::Width);
        }
        if parity > width / 2 {
            return Err(GateError::Parity);
        }
        Ok(Geometry {
            sets: total / width,
            width,
            parity,
        })
    }

    fn on_new_hosts(self, id: usize) -> Self {
        Self {
            id,
            first_host: 10 + id * 32,
            ..self
        }
    }

    fn volume_endpoints(self) -> Vec<String> {
        let mut out = Vec::with_capacity(self.nodes * self.drives_per_node);
        for host in self.hosts() {
            for drive in self.first_drive..self.first_drive + self.drives_per_node {
                let endpoint = match self.endpoint_style {
                    EndpointStyle::Url => format!("http://node-{host}:9000/data/{drive}"),
                    EndpointStyle::Path => format!("/data/host-{host}/disk-{drive}"),
                };
                out.push(endpoint);
            }
        }
        out
    }

    fn set_memberships(self, geometry: Geometry) -> Vec<Vec<(usize, usize)>> {
        let uniform = geometry.width.is_multiple_of(self.nodes);
        let drives_per_set_node = geometry.width / self.nodes.max(1);
        (0..geometry.sets)
            .map(|set| {
                (0..geometry.width)
                    .map(|slot| {
                        let drive_position = set * geometry.width + slot;
                        let (host_offset, drive_offset) = if uniform {
                            (
                                slot / drives_per_set_node,
                                set * drives_per_set_node + (slot % drives_per_set_node),
                            )
                        } else {
                            (drive_position % self.nodes, drive_position / self.nodes)
                        };
                        (
                            self.first_host + host_offset,
                            self.first_drive + drive_offset,
                        )
                    })
                    .collect()
            })
            .collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Geometry {
    sets: usize,
    width: usize,
    parity: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum State {
    Active,
    Draining,
    Complete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PoolConfig {
    spec: PoolSpec,
    state: State,
}

type Config = Vec<PoolConfig>;

/// Durable per-node startup configuration written to `rustfs-startup.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct NodeStartupConfig {
    pools: Config,
    standard_parity: usize,
    drives_per_set: usize,
    set_memberships: BTreeMap<usize, Vec<Vec<(usize, usize)>>>,
    topology_generation: u64,
}

impl NodeStartupConfig {
    fn all_volume_endpoints(&self) -> BTreeSet<String> {
        self.pools
            .iter()
            .flat_map(|entry| entry.spec.volume_endpoints())
            .collect()
    }

    fn ordered_volume_lists(&self) -> Vec<Vec<String>> {
        self.pools
            .iter()
            .map(|entry| entry.spec.volume_endpoints())
            .collect()
    }

    fn hosts(&self) -> BTreeSet<usize> {
        self.pools
            .iter()
            .flat_map(|entry| entry.spec.hosts())
            .collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ProcessIdentity {
    pid: u32,
    start_time_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum MaintenanceOp {
    None,
    Rebalancing,
    Decommissioning(usize),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct RebalanceRecord {
    active: bool,
    source_pool: usize,
    target_pool: usize,
    moved_keys: BTreeSet<String>,
    pending_keys: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExpandOutcome {
    Committed { generation: u64 },
    AlreadyConverged { generation: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum PreflightErrorClass {
    Retryable,
    Terminal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum ClusterMode {
    Local,
    DistErasure,
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
enum GateError {
    #[error("unsupported erasure set width or distribution")]
    Width,
    #[error("pool stripe width mismatch: expected W={expected}, got W={actual}")]
    WidthMismatch { expected: usize, actual: usize },
    #[error("unsupported STANDARD parity")]
    Parity,
    #[error(
        "candidate requests a different cluster STANDARD parity: expected M={expected}, got M={actual}"
    )]
    ParityMismatch { expected: usize, actual: usize },
    #[error("duplicate pool ID or endpoint")]
    Duplicate,
    #[error("existing pools must be preserved in order, followed by new pools")]
    NotAppend,
    #[error("only a completed pool may be removed, with a surviving pool")]
    Undrained,
    #[error("decommission blocked by {0} unresolved entries")]
    UnresolvedEntries(usize),
    #[error("configuration or disk format did not agree")]
    Drift,
    #[error(
        "standby candidate pool {pool_id} is still initializing formats ({ready_drives}/{total_drives} drives ready)"
    )]
    CandidateInitializing {
        pool_id: usize,
        ready_drives: usize,
        total_drives: usize,
    },
    #[error(
        "standby candidate pool {pool_id} belongs to foreign deployment {found} (expected {expected})"
    )]
    ForeignDeployment {
        pool_id: usize,
        found: String,
        expected: String,
    },
    #[error("staged configuration file is missing or stale: {0}")]
    StagedConfig(String),
    #[error("no eligible write target")]
    NoWriteTarget,
    #[error("configuration persistence interrupted")]
    Persistence,
    #[error("opaque reply lost after commit; retry to converge")]
    ReplyLost,
    #[error("conflicting topology generation: expected gen={expected}, got gen={actual}")]
    GenerationMismatch { expected: u64, actual: u64 },
    #[error("conflicting maintenance operation in progress: {0}")]
    Conflict(String),
    #[error("destination conflicts with migrating object version")]
    DestinationConflict,
    #[error("source object mutated concurrently before source cleanup: {0}")]
    SourceMutated(String),
    #[error("insufficient capacity on target pool")]
    InsufficientCapacity,
    #[error(
        "data movement operation gate busy while active persisted decommission exists on pool {pool_id}; retry deferred"
    )]
    MovementGateBusyDeferred { pool_id: usize },
    #[error("usage_persist_task_timed_out after {waited_ms}ms (HTTP 503)")]
    UsagePersistTimedOut { waited_ms: u64 },
    #[error("data operation failed: {0}")]
    Data(String),
}

impl GateError {
    /// Classify preflight / watchdog deferral failures into retryable vs terminal
    /// (Bugs #17, #21). Standby candidate pools still mid-format-initialization and
    /// active-decommission movement-gate deferrals MUST be classified `Retryable`,
    /// whereas foreign deployments, corrupt formats, and geometry/config drift MUST
    /// remain `Terminal`.
    fn preflight_class(&self) -> PreflightErrorClass {
        match self {
            Self::CandidateInitializing { .. }
            | Self::ReplyLost
            | Self::MovementGateBusyDeferred { .. } => PreflightErrorClass::Retryable,
            _ => PreflightErrorClass::Terminal,
        }
    }
}

impl From<StoreError> for GateError {
    fn from(error: StoreError) -> Self {
        Self::Data(error.to_string())
    }
}

fn standard_parity(config: &[PoolConfig]) -> Result<usize, GateError> {
    let first = config.first().ok_or(GateError::NotAppend)?.spec;
    Ok(first
        .standard_parity
        .unwrap_or(default_parity_count(first.width()?)))
}

/// Validates a complete startup topology under the strict uniform `W` and effective `M` contract.
/// Returns `(cluster_width, cluster_parity)` on success.
fn validate_startup(config: &[PoolConfig]) -> Result<(usize, usize), GateError> {
    let first = config.first().ok_or(GateError::NotAppend)?.spec;
    let cluster_width = first.width()?;
    let cluster_parity = standard_parity(config)?;
    let mut endpoints = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for (idx, entry) in config.iter().enumerate() {
        let spec = entry.spec;
        let width = if idx == 0 {
            spec.width()?
        } else {
            spec.width_inheriting(cluster_width)?
        };
        if width != cluster_width {
            return Err(GateError::WidthMismatch {
                expected: cluster_width,
                actual: width,
            });
        }
        if let Some(requested) = spec.standard_parity
            && requested != cluster_parity
        {
            return Err(GateError::ParityMismatch {
                expected: cluster_parity,
                actual: requested,
            });
        }
        spec.geometry_for_width(cluster_width, cluster_parity)?;
        if !ids.insert(spec.id) {
            return Err(GateError::Duplicate);
        }
        for host in spec.hosts() {
            for drive in spec.first_drive..spec.first_drive + spec.drives_per_node {
                if !endpoints.insert((host, drive)) {
                    return Err(GateError::Duplicate);
                }
            }
        }
    }
    Ok((cluster_width, cluster_parity))
}

fn build_startup_config(
    pools: &Config,
    width: usize,
    parity: usize,
    generation: u64,
) -> Result<NodeStartupConfig, GateError> {
    let mut set_memberships = BTreeMap::new();
    for entry in pools {
        let geometry = entry.spec.geometry_for_width(width, parity)?;
        set_memberships.insert(entry.spec.id, entry.spec.set_memberships(geometry));
    }
    Ok(NodeStartupConfig {
        pools: pools.clone(),
        standard_parity: parity,
        drives_per_set: width,
        set_memberships,
        topology_generation: generation,
    })
}

fn validate_startup_config_doc(cfg: &NodeStartupConfig) -> Result<(usize, usize), GateError> {
    let (width, parity) = validate_startup(&cfg.pools)?;
    if cfg.drives_per_set != width || cfg.standard_parity != parity {
        return Err(GateError::Drift);
    }
    let expected = build_startup_config(&cfg.pools, width, parity, cfg.topology_generation)?;
    if cfg.set_memberships != expected.set_memberships {
        return Err(GateError::Drift);
    }
    Ok((width, parity))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DiskFormat {
    deployment_id: String,
    pool_id: usize,
    pool_uuid: String,
    this_disk_uuid: String,
    set: usize,
    set_members: Vec<String>,
    host: usize,
    drive: usize,
    slot: usize,
    geometry: Geometry,
}

struct PoolRuntime {
    sets: Vec<SimCluster>,
}

impl PoolRuntime {
    fn pool_uuid(seed: u64, pool_id: usize) -> String {
        SimRng::from_seed(seed)
            .fork(&format!("pool-uuid-{pool_id}"))
            .gen_uuid_v4()
            .to_string()
    }

    fn disk_uuid(seed: u64, pool_id: usize, set: usize, slot: usize) -> String {
        SimRng::from_seed(seed)
            .fork(&format!("disk-uuid-{pool_id}-{set}-{slot}"))
            .gen_uuid_v4()
            .to_string()
    }

    async fn provision(
        deployment_id: &str,
        spec: PoolSpec,
        width: usize,
        parity: usize,
        seed: u64,
    ) -> Result<Self, GateError> {
        let geometry = spec.geometry_for_width(width, parity)?;
        let mut sets = Vec::new();
        for set in 0..geometry.sets {
            let topology = Self::set_topology(spec, geometry);
            let mut cluster = SimCluster::new_with_config(
                topology,
                Self::set_seed(seed, spec.id, set),
                ClusterSimConfig {
                    buggify_prob: 0.0,
                    ..Default::default()
                },
            );
            cluster.set_erasure_set_id(ErasureSetId {
                pool_idx: spec.id,
                set_idx: set,
            });
            for (disk, format) in Self::formats(deployment_id, spec, geometry, set, &cluster, seed)
            {
                let data = serde_json::to_vec(&format).map_err(|_| GateError::Persistence)?;
                write_durable(disk, FORMAT, data.into()).await?;
            }
            sets.push(cluster);
        }
        Ok(Self { sets })
    }

    fn reopen(
        deployment_id: &str,
        spec: PoolSpec,
        width: usize,
        parity: usize,
        seed: u64,
        media: &[ClusterMedia],
    ) -> Result<Self, GateError> {
        let geometry = spec.geometry_for_width(width, parity)?;
        if media.len() != geometry.sets {
            return Err(GateError::Drift);
        }
        let sets = media
            .iter()
            .enumerate()
            .map(|(set, disks)| {
                let stamp = disks.values().next().unwrap().0[0].durable_state_hash();
                let restart_seed = u64::from_le_bytes(stamp[..8].try_into().unwrap());
                let mut cluster = SimCluster::reopen(
                    Self::set_topology(spec, geometry),
                    Self::set_seed(seed ^ restart_seed, spec.id, set),
                    disks,
                );
                cluster.set_erasure_set_id(ErasureSetId {
                    pool_idx: spec.id,
                    set_idx: set,
                });
                cluster
            })
            .collect();
        let pool = Self { sets };
        pool.check_formats(deployment_id, spec, width, parity, seed)?;
        Ok(pool)
    }

    fn set_topology(spec: PoolSpec, geometry: Geometry) -> TopologySpec {
        let (nodes, drives) = if geometry.width.is_multiple_of(spec.nodes) {
            (spec.nodes, geometry.width / spec.nodes)
        } else {
            // An uneven stripe has one modeled RPC slot per disk. The recorded
            // format retains the actual host and disk assignment.
            (geometry.width, 1)
        };
        TopologySpec::with_parity("expansion-set", nodes, drives, geometry.parity)
    }

    fn set_seed(seed: u64, id: usize, set: usize) -> u64 {
        seed.wrapping_add((id as u64 + 1) * 10_007 + set as u64 * 97)
    }

    fn formats<'a>(
        deployment_id: &str,
        spec: PoolSpec,
        geometry: Geometry,
        set: usize,
        cluster: &'a SimCluster,
        seed: u64,
    ) -> Vec<(&'a SimDiskIo, DiskFormat)> {
        let drives_in_sim_node = cluster.topology.drives_per_node;
        let uniform = geometry.width.is_multiple_of(spec.nodes);
        let pool_uuid = Self::pool_uuid(seed, spec.id);
        let set_members: Vec<String> = (0..geometry.width)
            .map(|slot| Self::disk_uuid(seed, spec.id, set, slot))
            .collect();
        cluster
            .nodes
            .values()
            .enumerate()
            .flat_map(move |(node, env)| {
                let pool_uuid = pool_uuid.clone();
                let set_members = set_members.clone();
                let deployment_id = deployment_id.to_string();
                env.disks.iter().enumerate().map(move |(drive, disk)| {
                    let slot = node * drives_in_sim_node + drive;
                    let drive_position = set * geometry.width + slot;
                    let (host, host_drive) = if uniform {
                        (node, set * drives_in_sim_node + drive)
                    } else {
                        (drive_position % spec.nodes, drive_position / spec.nodes)
                    };
                    (
                        disk.as_ref(),
                        DiskFormat {
                            deployment_id: deployment_id.clone(),
                            pool_id: spec.id,
                            pool_uuid: pool_uuid.clone(),
                            this_disk_uuid: set_members[slot].clone(),
                            set,
                            set_members: set_members.clone(),
                            host: spec.first_host + host,
                            drive: spec.first_drive + host_drive,
                            slot,
                            geometry,
                        },
                    )
                })
            })
            .collect()
    }

    fn check_formats(
        &self,
        deployment_id: &str,
        spec: PoolSpec,
        width: usize,
        parity: usize,
        seed: u64,
    ) -> Result<(), GateError> {
        let geometry = spec.geometry_for_width(width, parity)?;
        if self.sets.len() != geometry.sets {
            return Err(GateError::Drift);
        }
        for (set, cluster) in self.sets.iter().enumerate() {
            for (disk, expected) in Self::formats(deployment_id, spec, geometry, set, cluster, seed)
            {
                let stored: DiskFormat = read_durable(disk, FORMAT)?;
                if stored != expected {
                    return Err(GateError::Drift);
                }
            }
        }
        Ok(())
    }

    /// Reads durable on-disk `format.json` from every drive in this pool and
    /// verifies consensus on `(deployment_id, width, parity, set_members)`.
    /// Used as the authoritative source of active stripe width `W` instead of
    /// trusting static in-memory `PoolSpec`.
    fn read_on_disk_format_geometry(&self) -> Result<(String, usize, usize), GateError> {
        let mut expected_deployment: Option<String> = None;
        let mut expected_pool_uuid: Option<String> = None;
        let mut expected_width: Option<usize> = None;
        let mut expected_parity: Option<usize> = None;
        for (set_idx, cluster) in self.sets.iter().enumerate() {
            let mut set_members_ref: Option<Vec<String>> = None;
            for env in cluster.nodes.values() {
                for disk in &env.disks {
                    let stored: DiskFormat = read_durable(disk, FORMAT)?;
                    if stored.set != set_idx
                        || stored.geometry.sets != self.sets.len()
                        || stored.set_members.len() != stored.geometry.width
                        || stored.set_members.get(stored.slot) != Some(&stored.this_disk_uuid)
                    {
                        return Err(GateError::Drift);
                    }
                    if let Some(ref dep) = expected_deployment {
                        if dep != &stored.deployment_id {
                            return Err(GateError::Drift);
                        }
                    } else {
                        expected_deployment = Some(stored.deployment_id.clone());
                    }
                    if let Some(ref uuid) = expected_pool_uuid {
                        if uuid != &stored.pool_uuid {
                            return Err(GateError::Drift);
                        }
                    } else {
                        expected_pool_uuid = Some(stored.pool_uuid.clone());
                    }
                    if let Some(w) = expected_width {
                        if w != stored.geometry.width {
                            return Err(GateError::Drift);
                        }
                    } else {
                        expected_width = Some(stored.geometry.width);
                    }
                    if let Some(p) = expected_parity {
                        if p != stored.geometry.parity {
                            return Err(GateError::Drift);
                        }
                    } else {
                        expected_parity = Some(stored.geometry.parity);
                    }
                    if let Some(ref members) = set_members_ref {
                        if members != &stored.set_members {
                            return Err(GateError::Drift);
                        }
                    } else {
                        set_members_ref = Some(stored.set_members.clone());
                    }
                }
            }
        }
        Ok((
            expected_deployment.ok_or(GateError::Drift)?,
            expected_width.ok_or(GateError::Drift)?,
            expected_parity.ok_or(GateError::Drift)?,
        ))
    }

    fn snapshot_formats(&self) -> Result<Vec<DiskFormat>, GateError> {
        let mut out = Vec::new();
        for cluster in &self.sets {
            for env in cluster.nodes.values() {
                for disk in &env.disks {
                    out.push(read_durable(disk, FORMAT)?);
                }
            }
        }
        Ok(out)
    }

    fn set_all_disks_offline(&self, offline: bool) {
        for cluster in &self.sets {
            for (node_id, env) in &cluster.nodes {
                cluster.network.set_node_down(node_id, offline);
                for disk in &env.disks {
                    disk.set_offline(offline);
                }
            }
        }
    }

    fn sim_nodes_for_host(&self, spec: PoolSpec, host: usize) -> Vec<(usize, String)> {
        if !spec.hosts().contains(&host) {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (set_idx, cluster) in self.sets.iter().enumerate() {
            let width = cluster.topology.total_drives;
            if width.is_multiple_of(spec.nodes) {
                let offset = host - spec.first_host;
                out.push((set_idx, format!("n{}", offset + 1)));
            } else {
                for slot in 0..width {
                    let drive_position = set_idx * width + slot;
                    let slot_host = spec.first_host + (drive_position % spec.nodes);
                    if slot_host == host {
                        out.push((set_idx, format!("n{}", slot + 1)));
                    }
                }
            }
        }
        out
    }

    fn healthy_via_node(&self, key: &str, down_node: Option<&str>) -> String {
        let set = self.cluster_for(key);
        set.nodes
            .keys()
            .find(|node| down_node != Some(node.as_str()))
            .cloned()
            .unwrap_or_else(|| "n1".to_string())
    }

    fn cluster_for(&self, key: &str) -> &SimCluster {
        &self.sets[set_index(key, self.sets.len())]
    }

    fn media(&self) -> Vec<ClusterMedia> {
        self.sets.iter().map(SimCluster::media).collect()
    }
}

fn set_index(key: &str, sets: usize) -> usize {
    key.bytes().fold(0, |sum, byte| sum + usize::from(byte)) % sets
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Commit {
    Normal,
    PowerLossBeforeRename,
    PowerLossAfterFirstRename,
    CoordinatorCrashPartialPeers,
    LostResponseAfterPublish,
    FailPeerStageWrite(usize),
}

#[derive(Clone, Debug)]
enum MoveFaultHook {
    None,
    CrashAfterTargetCopy,
    ConcurrentSourceOverwrite(Vec<u8>),
    ConcurrentSourceDelete,
}

struct WriteGenGuard {
    active: Arc<Mutex<BTreeMap<u64, usize>>>,
    generation: u64,
}

impl Drop for WriteGenGuard {
    fn drop(&mut self) {
        let mut map = self
            .active
            .lock()
            .expect("active_write_generations poisoned");
        if let Some(count) = map.get_mut(&self.generation) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.generation);
            }
        }
    }
}

/// Standby candidate pool backed by real `SimDiskIo` media, simulating progressive
/// format initialization (`0/N -> partial/N -> N/N`) during preflight (Bug #17).
struct StandbyCandidatePool {
    spec: PoolSpec,
    geometry: Geometry,
    seed: u64,
    disks: Vec<(usize, usize, Arc<SimDiskIo>)>,
    formatted_count: usize,
}

impl StandbyCandidatePool {
    fn new_unformatted(
        spec: PoolSpec,
        width: usize,
        parity: usize,
        seed: u64,
    ) -> Result<Self, GateError> {
        let geometry = spec.geometry_for_width(width, parity)?;
        let rng = SimRng::from_seed(seed).fork(&format!("standby-pool-{}", spec.id));
        let mut disks = Vec::with_capacity(geometry.sets * geometry.width);
        for set in 0..geometry.sets {
            for slot in 0..geometry.width {
                let disk = Arc::new(SimDiskIo::new(
                    format!("standby-p{}-s{set}-d{slot}", spec.id),
                    rng.fork(&format!("s{set}-d{slot}")),
                ));
                disks.push((set, slot, disk));
            }
        }
        Ok(Self {
            spec,
            geometry,
            seed,
            disks,
            formatted_count: 0,
        })
    }

    fn total_drives(&self) -> usize {
        self.disks.len()
    }

    fn expected_format(&self, deployment_id: &str, set: usize, slot: usize) -> DiskFormat {
        let uniform = self.geometry.width.is_multiple_of(self.spec.nodes);
        let drives_per_set_node = self.geometry.width / self.spec.nodes.max(1);
        let drive_position = set * self.geometry.width + slot;
        let (host_offset, drive_offset) = if uniform {
            (
                slot / drives_per_set_node,
                set * drives_per_set_node + (slot % drives_per_set_node),
            )
        } else {
            (
                drive_position % self.spec.nodes,
                drive_position / self.spec.nodes,
            )
        };
        let set_members: Vec<String> = (0..self.geometry.width)
            .map(|s| PoolRuntime::disk_uuid(self.seed, self.spec.id, set, s))
            .collect();
        DiskFormat {
            deployment_id: deployment_id.to_string(),
            pool_id: self.spec.id,
            pool_uuid: PoolRuntime::pool_uuid(self.seed, self.spec.id),
            this_disk_uuid: set_members[slot].clone(),
            set,
            set_members,
            host: self.spec.first_host + host_offset,
            drive: self.spec.first_drive + drive_offset,
            slot,
            geometry: self.geometry,
        }
    }

    async fn format_next_drives(
        &mut self,
        deployment_id: &str,
        count: usize,
    ) -> Result<(), GateError> {
        let end = (self.formatted_count + count).min(self.disks.len());
        for idx in self.formatted_count..end {
            let (set, slot, ref disk) = self.disks[idx];
            let fmt = self.expected_format(deployment_id, set, slot);
            let bytes = Bytes::from(serde_json::to_vec(&fmt).map_err(|_| GateError::Persistence)?);
            write_durable(disk, FORMAT, bytes).await?;
        }
        self.formatted_count = end;
        Ok(())
    }

    async fn stamp_foreign_drive(
        &mut self,
        drive_pos: usize,
        foreign_deployment_id: &str,
    ) -> Result<(), GateError> {
        let (set, slot, ref disk) = self.disks[drive_pos];
        let fmt = self.expected_format(foreign_deployment_id, set, slot);
        let bytes = Bytes::from(serde_json::to_vec(&fmt).map_err(|_| GateError::Persistence)?);
        write_durable(disk, FORMAT, bytes).await
    }

    async fn corrupt_drive_format(&mut self, drive_pos: usize) -> Result<(), GateError> {
        let (_, _, ref disk) = self.disks[drive_pos];
        write_durable(disk, FORMAT, Bytes::from_static(b"{corrupt-format-json")).await
    }
}

/// Live background scanner leader binding observing topology hot-reloads (Bug #19).
/// Must immediately rebind onto the new generation's pools, total sets, cluster mode
/// (`Local -> DistErasure`, `DistErasure -> +Pool`, and pool retirement), and lock client
/// rather than staying pinned to retired Gen-0 `total_sets=1` or stale lock clients.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ScannerLeaderState {
    bound_generation: u64,
    bound_mode: ClusterMode,
    bound_pool_ids: Vec<usize>,
    bound_total_sets: usize,
    lock_pool_id: usize,
    lock_client_generation: u64,
    rebind_count: u64,
    cycles_completed: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ScannerCycleOutcome {
    generation: u64,
    mode: ClusterMode,
    lock_pool_id: usize,
    scanned_pools: Vec<usize>,
    scanned_sets: usize,
    discovered_keys: BTreeSet<(usize, usize, String)>,
    healed_shards: usize,
}

impl ScannerLeaderState {
    fn from_topology(
        generation: u64,
        mode: ClusterMode,
        config: &[PoolConfig],
        pools: &BTreeMap<usize, PoolRuntime>,
    ) -> Self {
        let bound_pool_ids: Vec<usize> = config.iter().map(|entry| entry.spec.id).collect();
        let bound_total_sets = bound_pool_ids
            .iter()
            .filter_map(|id| pools.get(id))
            .map(|pool| pool.sets.len())
            .sum();
        let lock_pool_id = bound_pool_ids.first().copied().unwrap_or(0);
        Self {
            bound_generation: generation,
            bound_mode: mode,
            bound_pool_ids,
            bound_total_sets,
            lock_pool_id,
            lock_client_generation: generation,
            rebind_count: 0,
            cycles_completed: 0,
        }
    }

    fn rebind(
        &mut self,
        generation: u64,
        mode: ClusterMode,
        config: &[PoolConfig],
        pools: &BTreeMap<usize, PoolRuntime>,
    ) {
        let bound_pool_ids: Vec<usize> = config.iter().map(|entry| entry.spec.id).collect();
        let bound_total_sets = bound_pool_ids
            .iter()
            .filter_map(|id| pools.get(id))
            .map(|pool| pool.sets.len())
            .sum();
        self.bound_generation = generation;
        self.bound_mode = mode;
        self.lock_pool_id = bound_pool_ids.first().copied().unwrap_or(0);
        self.bound_pool_ids = bound_pool_ids;
        self.bound_total_sets = bound_total_sets;
        self.lock_client_generation = generation;
        self.rebind_count += 1;
    }

    async fn run_cycle(
        &mut self,
        pools: &BTreeMap<usize, PoolRuntime>,
        expected_gen: u64,
    ) -> Result<ScannerCycleOutcome, GateError> {
        if self.bound_generation != expected_gen || self.lock_client_generation != expected_gen {
            return Err(GateError::GenerationMismatch {
                expected: expected_gen,
                actual: self.bound_generation,
            });
        }
        let lock_pool = pools.get(&self.lock_pool_id).ok_or(GateError::Drift)?;
        let lock_cluster = lock_pool.sets.first().ok_or(GateError::Drift)?;
        let lock_client = lock_cluster.lock_client("n1");
        let owner = format!(
            "scanner-leader-gen{}-cycle{}",
            self.bound_generation,
            self.cycles_completed + 1
        );
        let lease = lock_client
            .acquire(".rustfs.sys/scanner-leader", &owner, 5_000, false)
            .await
            .map_err(|e| GateError::Data(format!("scanner leader lock failed: {e}")))?;

        let mut scanned_sets = 0usize;
        let mut discovered_keys = BTreeSet::new();
        let mut healed_shards = 0usize;
        for &pool_id in &self.bound_pool_ids {
            let pool = pools.get(&pool_id).ok_or(GateError::Drift)?;
            for (set_idx, set) in pool.sets.iter().enumerate() {
                scanned_sets += 1;
                let mut set_objects: BTreeSet<(String, String)> = BTreeSet::new();
                for (node_id, drive_idx, _) in set.drive_slots() {
                    for (bucket, key) in set.scan_drive_objects(&node_id, drive_idx) {
                        set_objects.insert((bucket, key));
                    }
                }
                for (bucket, key) in set_objects {
                    let repaired = set.heal_object("n1", &bucket, &key).await?;
                    healed_shards += repaired;
                    discovered_keys.insert((pool_id, set_idx, format!("{bucket}/{key}")));
                }
            }
        }
        lock_client.release(&lease).await;
        self.cycles_completed += 1;

        Ok(ScannerCycleOutcome {
            generation: self.bound_generation,
            mode: self.bound_mode,
            lock_pool_id: self.lock_pool_id,
            scanned_pools: self.bound_pool_ids.clone(),
            scanned_sets,
            discovered_keys,
            healed_shards,
        })
    }
}

/// Persisted pool decommission status metadata loaded outside `data_movement_operation_gate`
/// by the periodic 30s decommission watchdog (Bug #21 / rustfs commit `4791d5cbe`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct PoolStatusMeta {
    active_decommission_pool: Option<usize>,
    target_pool: Option<usize>,
    generation: u64,
}

/// Active scanner leader publication lease holding a read guard on
/// `data_movement_operation_gate` for up to 60s (Bug #21).
struct ScannerPublicationLease {
    _read_guard: tokio::sync::OwnedRwLockReadGuard<()>,
    acquired_at_ms: u64,
    lease_duration_ms: u64,
}

impl ScannerPublicationLease {
    fn remaining_ms(&self, now_ms: u64) -> u64 {
        self.acquired_at_ms
            .saturating_add(self.lease_duration_ms)
            .saturating_sub(now_ms)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WatchdogRefreshOutcome {
    /// Non-leader node (`pool_first_endpoint_is_local == false`): watchdog skips local reconcile.
    SkippedNonLeader,
    /// Cluster idle (no active decommission persisted) and gate read-held: non-blocking
    /// `try_refresh_pool_status_meta()` returned `Ok(())` immediately without queueing a writer.
    IdleGateBusyNoOp,
    /// Non-blocking `try_write_owned()` succeeded and refreshed idle in-memory metadata.
    RefreshedIdle,
    /// Non-blocking `try_write_owned()` succeeded, loaded active persisted decommission metadata,
    /// and admitted local decommission recovery for `pool_id`.
    AdmittedDecommissionRecovery { pool_id: usize },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ScannerActivitySnapshot {
    generation: u64,
    active_pools: Vec<usize>,
    publication_lease_active: bool,
    waited_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DeleteBucketUsageResult {
    http_status: u16,
    outcome: DeleteBucketOutcome,
    usage_cleaned: bool,
    waited_ms: u64,
}

/// Deterministically polls `fut` once with a no-op waker to observe whether a
/// `tokio::sync::RwLock` read acquisition completes immediately or is starved behind a
/// queued fair-RwLock writer — with zero wall-clock sleeps.
fn poll_immediate<F: std::future::Future>(fut: F) -> std::task::Poll<F::Output> {
    let mut fut = std::pin::pin!(fut);
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    fut.as_mut().poll(&mut cx)
}

/// Models `data_movement_operation_gate` (`Arc<tokio::sync::RwLock<()>>`) and the periodic
/// 30s pool-leader decommission watchdog (`reconcile_local_decommission_after_init`).
///
/// Bug #21 contract (`rustfs/rustfs` commit `4791d5cbe`):
/// - `tokio::sync::RwLock` is a fair (writer-preferring) RwLock: queueing a blocking
///   `write_owned().await` while a 60s `scanner_publication_lease` read guard is held
///   starves ALL subsequent readers (`DeleteBucket` usage cleanup and `ScannerActivity` RPCs)
///   for up to 60s, causing `usage_persist_task_timed_out` and `DeleteBucket` HTTP 503.
/// - `try_refresh_pool_status_meta()` MUST load persisted `PoolStatusMeta` from durable
///   storage OUTSIDE `data_movement_operation_gate` and use non-blocking `try_write_owned()`:
///   - Idle + gate busy -> return `Ok(IdleGateBusyNoOp)` immediately (no queued writer).
///   - Active persisted decommission + gate busy -> return retryable
///     `Err(GateError::MovementGateBusyDeferred { pool_id })` (no queued writer).
///   - Gate free -> acquire `try_write_owned()`, refresh in-memory metadata, and admit
///     decommission recovery when active.
struct MovementGateController {
    gate: Arc<tokio::sync::RwLock<()>>,
    meta_disk: Arc<SimDiskIo>,
    in_memory_meta: Mutex<PoolStatusMeta>,
    pool_first_endpoint_is_local: bool,
    admitted_recoveries: Mutex<Vec<usize>>,
    watchdog_ticks: Mutex<u64>,
    nonblocking_try_writes: Mutex<u64>,
    idle_busy_noop_count: Mutex<u64>,
    retryable_deferral_count: Mutex<u64>,
}

impl MovementGateController {
    fn new(meta_disk: Arc<SimDiskIo>, pool_first_endpoint_is_local: bool) -> Self {
        Self {
            gate: Arc::new(tokio::sync::RwLock::new(())),
            meta_disk,
            in_memory_meta: Mutex::new(PoolStatusMeta::default()),
            pool_first_endpoint_is_local,
            admitted_recoveries: Mutex::new(Vec::new()),
            watchdog_ticks: Mutex::new(0),
            nonblocking_try_writes: Mutex::new(0),
            idle_busy_noop_count: Mutex::new(0),
            retryable_deferral_count: Mutex::new(0),
        }
    }

    async fn persist_pool_status_meta(&self, meta: &PoolStatusMeta) -> Result<(), GateError> {
        let bytes = Bytes::from(serde_json::to_vec(meta).map_err(|_| GateError::Persistence)?);
        write_durable(&self.meta_disk, POOL_STATUS_META, bytes).await
    }

    fn load_persisted_meta(&self) -> Result<PoolStatusMeta, GateError> {
        match self.meta_disk.read_durable_file_sync(POOL_STATUS_META) {
            Some(bytes) => serde_json::from_slice(&bytes).map_err(|_| GateError::Drift),
            None => Ok(PoolStatusMeta::default()),
        }
    }

    async fn acquire_scanner_publication_lease(
        &self,
        now_ms: u64,
        lease_duration_ms: u64,
    ) -> ScannerPublicationLease {
        let read_guard = self.gate.clone().read_owned().await;
        ScannerPublicationLease {
            _read_guard: read_guard,
            acquired_at_ms: now_ms,
            lease_duration_ms,
        }
    }

    /// Fixed periodic 30s decommission watchdog (`reconcile_local_decommission_after_init`
    /// calling non-blocking `try_refresh_pool_status_meta`).
    fn reconcile_local_decommission_tick(&self) -> Result<WatchdogRefreshOutcome, GateError> {
        *self.watchdog_ticks.lock().expect("watchdog_ticks poisoned") += 1;
        if !self.pool_first_endpoint_is_local {
            return Ok(WatchdogRefreshOutcome::SkippedNonLeader);
        }

        // Load persisted pool status metadata strictly OUTSIDE `data_movement_operation_gate`.
        let persisted = self.load_persisted_meta()?;

        // Non-blocking `try_write_owned()` — never queues a blocking writer on the fair RwLock.
        *self
            .nonblocking_try_writes
            .lock()
            .expect("nonblocking_try_writes poisoned") += 1;
        match self.gate.clone().try_write_owned() {
            Ok(_write_guard) => {
                *self.in_memory_meta.lock().expect("in_memory_meta poisoned") = persisted.clone();
                if let Some(pool_id) = persisted.active_decommission_pool {
                    self.admitted_recoveries
                        .lock()
                        .expect("admitted_recoveries poisoned")
                        .push(pool_id);
                    Ok(WatchdogRefreshOutcome::AdmittedDecommissionRecovery { pool_id })
                } else {
                    Ok(WatchdogRefreshOutcome::RefreshedIdle)
                }
            }
            Err(_) => {
                if let Some(pool_id) = persisted.active_decommission_pool {
                    *self
                        .retryable_deferral_count
                        .lock()
                        .expect("retryable_deferral_count poisoned") += 1;
                    Err(GateError::MovementGateBusyDeferred { pool_id })
                } else {
                    *self
                        .idle_busy_noop_count
                        .lock()
                        .expect("idle_busy_noop_count poisoned") += 1;
                    Ok(WatchdogRefreshOutcome::IdleGateBusyNoOp)
                }
            }
        }
    }

    /// Negative control reproducing pre-`4791d5cbe` Bug #21: blocking
    /// `refresh_pool_status_meta()` calling `data_movement_operation_gate().write_owned().await`
    /// queues a blocking writer on the fair `RwLock` while a 60s scanner publication lease holds
    /// the read side, starving every subsequent reader until the lease releases.
    fn spawn_legacy_blocking_refresh_pool_status_meta(
        &self,
    ) -> tokio::task::JoinHandle<Result<(), GateError>> {
        let gate = self.gate.clone();
        let meta_disk = self.meta_disk.clone();
        tokio::spawn(async move {
            let _write_guard = gate.write_owned().await;
            if let Some(bytes) = meta_disk.read_durable_file_sync(POOL_STATUS_META) {
                let _: PoolStatusMeta =
                    serde_json::from_slice(&bytes).map_err(|_| GateError::Drift)?;
            }
            Ok(())
        })
    }

    /// Models `DeleteBucket` usage cleanup acquiring a read guard on
    /// `data_movement_operation_gate` under `USAGE_PERSIST_TIMEOUT_MS` (15s).
    ///
    /// If a blocking writer is queued ahead of this reader while a scanner publication lease
    /// has `>= USAGE_PERSIST_TIMEOUT_MS` remaining, the reader stalls past timeout and fails
    /// with `UsagePersistTimedOut` (`usage_persist_task_timed_out`, HTTP 503).
    async fn delete_bucket_with_usage_cleanup(
        &self,
        set: &SimCluster,
        via: &str,
        bucket: &str,
        active_lease_remaining_ms: u64,
    ) -> Result<DeleteBucketUsageResult, GateError> {
        let read_guard = match poll_immediate(self.gate.clone().read_owned()) {
            std::task::Poll::Ready(guard) => guard,
            std::task::Poll::Pending => {
                if active_lease_remaining_ms >= USAGE_PERSIST_TIMEOUT_MS {
                    return Err(GateError::UsagePersistTimedOut {
                        waited_ms: USAGE_PERSIST_TIMEOUT_MS,
                    });
                }
                self.gate.clone().read_owned().await
            }
        };
        let outcome = set.delete_bucket(via, bucket).await?;
        drop(read_guard);
        Ok(DeleteBucketUsageResult {
            http_status: 200,
            outcome,
            usage_cleaned: true,
            waited_ms: 0,
        })
    }

    /// Models a `ScannerActivity` RPC acquiring a read guard on `data_movement_operation_gate`.
    async fn query_scanner_activity(
        &self,
        scanner: &ScannerLeaderState,
        lease_active: bool,
    ) -> Result<ScannerActivitySnapshot, GateError> {
        let _read_guard = match poll_immediate(self.gate.clone().read_owned()) {
            std::task::Poll::Ready(guard) => guard,
            std::task::Poll::Pending => {
                return Err(GateError::Conflict(
                    "ScannerActivity RPC starved behind queued movement-gate writer".to_string(),
                ));
            }
        };
        Ok(ScannerActivitySnapshot {
            generation: scanner.bound_generation,
            active_pools: scanner.bound_pool_ids.clone(),
            publication_lease_active: lease_active,
            waited_ms: 0,
        })
    }

    fn in_memory_meta(&self) -> PoolStatusMeta {
        self.in_memory_meta
            .lock()
            .expect("in_memory_meta poisoned")
            .clone()
    }

    fn admitted_recoveries(&self) -> Vec<usize> {
        self.admitted_recoveries
            .lock()
            .expect("admitted_recoveries poisoned")
            .clone()
    }

    fn watchdog_ticks(&self) -> u64 {
        *self.watchdog_ticks.lock().expect("watchdog_ticks poisoned")
    }

    fn nonblocking_try_writes(&self) -> u64 {
        *self
            .nonblocking_try_writes
            .lock()
            .expect("nonblocking_try_writes poisoned")
    }

    fn idle_busy_noop_count(&self) -> u64 {
        *self
            .idle_busy_noop_count
            .lock()
            .expect("idle_busy_noop_count poisoned")
    }

    fn retryable_deferral_count(&self) -> u64 {
        *self
            .retryable_deferral_count
            .lock()
            .expect("retryable_deferral_count poisoned")
    }
}

struct Deployment {
    seed: u64,
    deployment_id: String,
    config: Config,
    effective_width: usize,
    effective_parity: usize,
    topology_generation: u64,
    node_generations: BTreeMap<usize, u64>,
    processes: BTreeMap<usize, ProcessIdentity>,
    next_pid: u32,
    now_ms: u64,
    config_disks: BTreeMap<usize, Arc<SimDiskIo>>,
    pools: BTreeMap<usize, PoolRuntime>,
    scanner: ScannerLeaderState,
    delete_recovery: DeleteRecoveryRuntime,
    maintenance: MaintenanceOp,
    unresolved_entries: BTreeMap<usize, BTreeSet<String>>,
    active_write_generations: Arc<Mutex<BTreeMap<u64, usize>>>,
    conflicting_gen_writes: Arc<Mutex<u64>>,
    fingerprints: FingerprintLog,
    /// Set once `restart` has already recorded the pre-reopen fingerprint.
    sealed: bool,
}

async fn write_durable(disk: &SimDiskIo, path: &str, data: Bytes) -> Result<(), GateError> {
    disk.write_file(path, data)
        .await
        .map_err(|_| GateError::Persistence)?;
    disk.fsync_file(path)
        .await
        .map_err(|_| GateError::Persistence)?;
    disk.fsync_dir("").await.map_err(|_| GateError::Persistence)
}

fn read_durable<T: serde::de::DeserializeOwned>(
    disk: &SimDiskIo,
    path: &str,
) -> Result<T, GateError> {
    let data = disk.read_durable_file_sync(path).ok_or(GateError::Drift)?;
    serde_json::from_slice(&data).map_err(|_| GateError::Drift)
}

impl Deployment {
    fn mode_for_config(config: &[PoolConfig]) -> ClusterMode {
        if config.len() == 1 && config[0].spec.nodes == 1 {
            ClusterMode::Local
        } else {
            ClusterMode::DistErasure
        }
    }

    /// Returns whether `local_host` is the first endpoint (pool leader) for `pool_id`.
    /// Only pool leader nodes execute the periodic 30s local decommission watchdog (Bug #21).
    fn pool_first_endpoint_is_local(&self, pool_id: usize, local_host: usize) -> bool {
        self.config
            .iter()
            .find(|entry| entry.spec.id == pool_id)
            .is_some_and(|entry| entry.spec.first_host == local_host)
    }

    async fn start(
        config: Config,
        seed: u64,
        fingerprints: FingerprintLog,
    ) -> Result<Self, GateError> {
        let (width, parity) = validate_startup(&config)?;
        let deployment_id = SimRng::from_seed(seed)
            .fork("deployment-id")
            .gen_uuid_v4()
            .to_string();
        let startup_doc = build_startup_config(&config, width, parity, 1)?;
        let mut cluster = Self {
            seed,
            deployment_id,
            config: Vec::new(),
            effective_width: width,
            effective_parity: parity,
            topology_generation: 1,
            node_generations: BTreeMap::new(),
            processes: BTreeMap::new(),
            next_pid: 10_000 + (seed % 5_000) as u32,
            now_ms: 1_700_000_000_000 + (seed % 10_000),
            config_disks: BTreeMap::new(),
            pools: BTreeMap::new(),
            scanner: ScannerLeaderState::from_topology(
                1,
                Self::mode_for_config(&config),
                &[],
                &BTreeMap::new(),
            ),
            delete_recovery: DeleteRecoveryRuntime::new(DeleteRecoveryRuntimeMode::Fixed),
            maintenance: MaintenanceOp::None,
            unresolved_entries: BTreeMap::new(),
            active_write_generations: Arc::new(Mutex::new(BTreeMap::new())),
            conflicting_gen_writes: Arc::new(Mutex::new(0)),
            fingerprints,
            sealed: false,
        };
        Self::install_doc(
            seed,
            &mut cluster.config_disks,
            &startup_doc,
            Commit::Normal,
        )
        .await?;
        cluster
            .provision_missing_pools(&config, width, parity)
            .await?;
        cluster.config = config;
        cluster.scanner = ScannerLeaderState::from_topology(
            1,
            Self::mode_for_config(&cluster.config),
            &cluster.config,
            &cluster.pools,
        );
        for host in startup_doc.hosts() {
            cluster.node_generations.insert(host, 1);
            cluster.spawn_process(host);
        }
        Ok(cluster)
    }

    /// Cold startup from explicit per-node `rustfs-startup.json` documents.
    /// Rejects cleanly before provisioning if any node drifts in EC `M`, `W`,
    /// set membership, or pool order — even when volume lists are identical.
    async fn start_from_per_node_configs(
        per_node: BTreeMap<usize, NodeStartupConfig>,
        seed: u64,
        fingerprints: FingerprintLog,
    ) -> Result<Self, GateError> {
        if per_node.is_empty() {
            return Err(GateError::Drift);
        }
        let rng = SimRng::from_seed(seed);
        let mut config_disks = BTreeMap::new();
        for (host, doc) in &per_node {
            let disk = Arc::new(SimDiskIo::new(
                format!("config-node-{host}"),
                rng.fork(&format!("host-{host}")),
            ));
            let bytes = Bytes::from(serde_json::to_vec(doc).map_err(|_| GateError::Persistence)?);
            write_durable(&disk, CONFIG, bytes).await?;
            config_disks.insert(*host, disk);
        }
        let first_host = *per_node.keys().next().ok_or(GateError::Drift)?;
        let reference: NodeStartupConfig = read_durable(&config_disks[&first_host], CONFIG)?;
        let (width, parity) = validate_startup_config_doc(&reference)?;
        for host in reference.hosts() {
            let disk = config_disks.get(&host).ok_or(GateError::Drift)?;
            let peer: NodeStartupConfig = read_durable(disk, CONFIG)?;
            if peer != reference {
                return Err(GateError::Drift);
            }
        }
        // Also ensure no extra node in per_node disagreed with the reference.
        for disk in config_disks.values() {
            let peer: NodeStartupConfig = read_durable(disk, CONFIG)?;
            if peer != reference {
                return Err(GateError::Drift);
            }
        }

        let deployment_id = SimRng::from_seed(seed)
            .fork("deployment-id")
            .gen_uuid_v4()
            .to_string();
        let mut cluster = Self {
            seed,
            deployment_id,
            config: Vec::new(),
            effective_width: width,
            effective_parity: parity,
            topology_generation: reference.topology_generation,
            node_generations: BTreeMap::new(),
            processes: BTreeMap::new(),
            next_pid: 10_000 + (seed % 5_000) as u32,
            now_ms: 1_700_000_000_000 + (seed % 10_000),
            config_disks,
            pools: BTreeMap::new(),
            scanner: ScannerLeaderState::from_topology(
                reference.topology_generation,
                Self::mode_for_config(&reference.pools),
                &[],
                &BTreeMap::new(),
            ),
            delete_recovery: DeleteRecoveryRuntime::new(DeleteRecoveryRuntimeMode::Fixed),
            maintenance: MaintenanceOp::None,
            unresolved_entries: BTreeMap::new(),
            active_write_generations: Arc::new(Mutex::new(BTreeMap::new())),
            conflicting_gen_writes: Arc::new(Mutex::new(0)),
            fingerprints,
            sealed: false,
        };
        cluster
            .provision_missing_pools(&reference.pools, width, parity)
            .await?;
        for host in reference.hosts() {
            cluster
                .node_generations
                .insert(host, reference.topology_generation);
            cluster.spawn_process(host);
        }
        cluster.config = reference.pools;
        cluster.scanner = ScannerLeaderState::from_topology(
            cluster.topology_generation,
            Self::mode_for_config(&cluster.config),
            &cluster.config,
            &cluster.pools,
        );
        Ok(cluster)
    }

    fn spawn_process(&mut self, host: usize) -> ProcessIdentity {
        self.next_pid += 1;
        self.now_ms += 100;
        let id = ProcessIdentity {
            pid: self.next_pid,
            start_time_ms: self.now_ms,
        };
        self.processes.insert(host, id);
        id
    }

    fn current_hosts(&self) -> BTreeSet<usize> {
        self.config
            .iter()
            .flat_map(|entry| entry.spec.hosts())
            .collect()
    }

    fn current_startup_config(&self) -> Result<NodeStartupConfig, GateError> {
        build_startup_config(
            &self.config,
            self.effective_width,
            self.effective_parity,
            self.topology_generation,
        )
    }

    /// Reads the active pool's durable on-disk `format.json` to determine actual
    /// stripe width `W`, and reads active runtime state for effective EC parity `M`.
    fn active_on_disk_width_and_runtime_parity(&self) -> Result<(usize, usize), GateError> {
        let mut active_width: Option<usize> = None;
        let mut active_parity: Option<usize> = None;
        for entry in &self.config {
            let pool = self.pools.get(&entry.spec.id).ok_or(GateError::Drift)?;
            let (dep_id, disk_width, disk_parity) = pool.read_on_disk_format_geometry()?;
            if dep_id != self.deployment_id {
                return Err(GateError::Drift);
            }
            for set in &pool.sets {
                if set.topology.total_drives != disk_width
                    || set.topology.parity_shards != self.effective_parity
                    || set.topology.parity_shards != disk_parity
                {
                    return Err(GateError::Drift);
                }
            }
            if let Some(prev_w) = active_width {
                if prev_w != disk_width {
                    return Err(GateError::WidthMismatch {
                        expected: prev_w,
                        actual: disk_width,
                    });
                }
            } else {
                active_width = Some(disk_width);
            }
            if let Some(prev_m) = active_parity {
                if prev_m != self.effective_parity {
                    return Err(GateError::ParityMismatch {
                        expected: prev_m,
                        actual: self.effective_parity,
                    });
                }
            } else {
                active_parity = Some(self.effective_parity);
            }
        }
        Ok((
            active_width.ok_or(GateError::NotAppend)?,
            active_parity.ok_or(GateError::NotAppend)?,
        ))
    }

    /// Validates `target` against the active cluster's durable on-disk `format.json` `W`
    /// and active runtime effective EC parity `M`.
    fn validate_append_against_active(
        &self,
        target: &[PoolConfig],
    ) -> Result<(usize, usize), GateError> {
        let (active_width, active_parity) = self.active_on_disk_width_and_runtime_parity()?;
        if target.len() <= self.config.len()
            || !target.starts_with(&self.config)
            || target[self.config.len()..]
                .iter()
                .any(|entry| entry.state != State::Active)
        {
            return Err(GateError::NotAppend);
        }
        let mut ids = BTreeSet::new();
        let mut endpoints = BTreeSet::new();
        for entry in &self.config {
            ids.insert(entry.spec.id);
            for host in entry.spec.hosts() {
                for drive in
                    entry.spec.first_drive..entry.spec.first_drive + entry.spec.drives_per_node
                {
                    endpoints.insert((host, drive));
                }
            }
        }
        for entry in &target[self.config.len()..] {
            let spec = entry.spec;
            let candidate_width = spec.width_inheriting(active_width)?;
            if candidate_width != active_width {
                return Err(GateError::WidthMismatch {
                    expected: active_width,
                    actual: candidate_width,
                });
            }
            if let Some(requested) = spec.standard_parity
                && requested != active_parity
            {
                return Err(GateError::ParityMismatch {
                    expected: active_parity,
                    actual: requested,
                });
            }
            spec.geometry_for_width(active_width, active_parity)?;
            if !ids.insert(spec.id) {
                return Err(GateError::Duplicate);
            }
            for host in spec.hosts() {
                for drive in spec.first_drive..spec.first_drive + spec.drives_per_node {
                    if !endpoints.insert((host, drive)) {
                        return Err(GateError::Duplicate);
                    }
                }
            }
        }
        Ok((active_width, active_parity))
    }

    async fn install_doc(
        seed: u64,
        config_disks: &mut BTreeMap<usize, Arc<SimDiskIo>>,
        doc: &NodeStartupConfig,
        commit: Commit,
    ) -> Result<(), GateError> {
        let hosts = doc.hosts();
        let rng = SimRng::from_seed(seed);
        let mut newly_added_hosts = Vec::new();
        for host in &hosts {
            if let std::collections::btree_map::Entry::Vacant(slot) = config_disks.entry(*host) {
                slot.insert(Arc::new(SimDiskIo::new(
                    format!("config-node-{host}"),
                    rng.fork(&format!("host-{host}")),
                )));
                newly_added_hosts.push(*host);
            }
        }
        let data = Bytes::from(serde_json::to_vec(doc).map_err(|_| GateError::Persistence)?);
        let mut staged_hosts = Vec::new();

        // Phase 1: Stage & fsync temporary config on every host; roll back staged files on any error.
        for (idx, host) in hosts.iter().enumerate() {
            if matches!(commit, Commit::FailPeerStageWrite(target_idx) if target_idx == idx) {
                Self::rollback_staged(config_disks, &staged_hosts, &newly_added_hosts).await;
                return Err(GateError::Persistence);
            }
            let disk = &config_disks[host];
            let staged = async {
                disk.write_file(CONFIG_STAGE, data.clone())
                    .await
                    .map_err(|_| GateError::Persistence)?;
                disk.fsync_file(CONFIG_STAGE)
                    .await
                    .map_err(|_| GateError::Persistence)
            }
            .await;
            if staged.is_err() {
                Self::rollback_staged(config_disks, &staged_hosts, &newly_added_hosts).await;
                return Err(GateError::Persistence);
            }
            staged_hosts.push(*host);
        }

        if matches!(commit, Commit::PowerLossBeforeRename) {
            for host in &hosts {
                config_disks[host].crash_and_reboot();
            }
            for host in newly_added_hosts {
                if config_disks[&host].read_durable_file_sync(CONFIG).is_none() {
                    config_disks.remove(&host);
                }
            }
            return Err(GateError::Persistence);
        }

        // Phase 2: Atomic rename + directory fsync on every host.
        for host in &hosts {
            let disk = &config_disks[host];
            disk.rename(CONFIG_STAGE, CONFIG)
                .await
                .map_err(|_| GateError::Persistence)?;
            disk.fsync_dir("")
                .await
                .map_err(|_| GateError::Persistence)?;
            if matches!(
                commit,
                Commit::PowerLossAfterFirstRename | Commit::CoordinatorCrashPartialPeers
            ) {
                for peer in &hosts {
                    config_disks[peer].crash_and_reboot();
                }
                return Err(GateError::Persistence);
            }
        }

        // Phase 3: Re-read durable `rustfs-startup.json` on every host before declaring success.
        for host in &hosts {
            let stored: NodeStartupConfig = read_durable(&config_disks[host], CONFIG)?;
            if stored != *doc {
                return Err(GateError::Drift);
            }
        }
        Ok(())
    }

    async fn rollback_staged(
        config_disks: &mut BTreeMap<usize, Arc<SimDiskIo>>,
        staged_hosts: &[usize],
        newly_added_hosts: &[usize],
    ) {
        for host in staged_hosts {
            if let Some(disk) = config_disks.get(host) {
                let _ = disk.remove_file(CONFIG_STAGE).await;
                let _ = disk.fsync_dir("").await;
            }
        }
        for host in newly_added_hosts {
            if config_disks
                .get(host)
                .is_some_and(|disk| disk.read_durable_file_sync(CONFIG).is_none())
            {
                config_disks.remove(host);
            }
        }
    }

    async fn provision_missing_pools(
        &mut self,
        config: &[PoolConfig],
        width: usize,
        parity: usize,
    ) -> Result<(), GateError> {
        for entry in config {
            if let std::collections::btree_map::Entry::Vacant(slot) =
                self.pools.entry(entry.spec.id)
            {
                let pool = PoolRuntime::provision(
                    &self.deployment_id,
                    entry.spec,
                    width,
                    parity,
                    self.seed,
                )
                .await?;
                slot.insert(pool);
            }
        }
        Ok(())
    }

    /// Direct API / Console hot expansion from running cluster's old `rustfs-startup.json`.
    /// Persists + fsyncs + re-reads `rustfs-startup.json` on EVERY node before cutover,
    /// handles idempotent retry after lost response and retry convergence after partial peer commit,
    /// and preserves all existing host PIDs & `start_time_ms`.
    async fn hot_expand_direct(
        &mut self,
        target: Config,
        commit: Commit,
    ) -> Result<ExpandOutcome, GateError> {
        if self.maintenance != MaintenanceOp::None {
            return Err(GateError::Conflict(format!("{:?}", self.maintenance)));
        }

        // Idempotent lost-response retry: target already committed and converged.
        if self.config == target {
            let current_doc = self.current_startup_config()?;
            let converged = current_doc.hosts().iter().all(|host| {
                self.config_disks
                    .get(host)
                    .and_then(|disk| read_durable::<NodeStartupConfig>(disk, CONFIG).ok())
                    .is_some_and(|stored| stored == current_doc)
            });
            if converged && self.pools.len() == target.len() {
                for entry in &self.config {
                    self.pools[&entry.spec.id].check_formats(
                        &self.deployment_id,
                        entry.spec,
                        self.effective_width,
                        self.effective_parity,
                        self.seed,
                    )?;
                }
                return Ok(ExpandOutcome::AlreadyConverged {
                    generation: self.topology_generation,
                });
            }
            return Err(GateError::Drift);
        }

        // Validate append against durable on-disk format.json W and active runtime M.
        let (width, parity) = self.validate_append_against_active(&target)?;
        let current_doc = self.current_startup_config()?;
        let next_gen = self.topology_generation + 1;
        let next_doc = build_startup_config(&target, width, parity, next_gen)?;

        // Preflight check across all existing peers: detect drift vs resumable partial peer commit.
        let mut saw_partial_next = false;
        for host in self.current_hosts() {
            let disk = self.config_disks.get(&host).ok_or(GateError::Drift)?;
            let peer: NodeStartupConfig = read_durable(disk, CONFIG)?;
            if peer == current_doc {
                continue;
            }
            if peer == next_doc {
                saw_partial_next = true;
                continue;
            }
            // Any other discrepancy (including EC/W/set/order drift or mismatched target) fails closed!
            return Err(GateError::Drift);
        }
        let _resuming_partial_commit = saw_partial_next;

        // Atomic persist + fsync + re-read on every host before declaring success.
        let install_res =
            Self::install_doc(self.seed, &mut self.config_disks, &next_doc, commit).await;
        if let Err(err) = install_res {
            if matches!(commit, Commit::CoordinatorCrashPartialPeers) {
                // Simulate coordinator crashing and restarting while peers hold partial commit.
                if let Some(&coord_host) = self.current_hosts().iter().next() {
                    self.spawn_process(coord_host);
                }
            }
            return Err(err);
        }

        self.provision_missing_pools(&target, width, parity).await?;
        self.apply_hot_cutover(target, next_gen);

        if matches!(commit, Commit::LostResponseAfterPublish) {
            return Err(GateError::ReplyLost);
        }
        Ok(ExpandOutcome::Committed {
            generation: next_gen,
        })
    }

    async fn stage_file_on_host(
        &mut self,
        host: usize,
        doc: &NodeStartupConfig,
    ) -> Result<(), GateError> {
        let rng = SimRng::from_seed(self.seed);
        let disk = self.config_disks.entry(host).or_insert_with(|| {
            Arc::new(SimDiskIo::new(
                format!("config-node-{host}"),
                rng.fork(&format!("host-{host}")),
            ))
        });
        let data = Bytes::from(serde_json::to_vec(doc).map_err(|_| GateError::Persistence)?);
        write_durable(disk, CONFIG_FILE_STAGED, data).await
    }

    async fn clear_staged_files(&self) {
        for disk in self.config_disks.values() {
            let _ = disk.remove_file(CONFIG_FILE_STAGED).await;
            let _ = disk.fsync_dir("").await;
        }
    }

    /// File-staged hot expansion: verifies every target node's pre-staged config file
    /// before atomically promoting it to `rustfs-startup.json` and cutting over.
    /// Rejects cleanly if any node's staged file is missing, stale, or drifted.
    async fn hot_expand_file_staged(&mut self, target: Config) -> Result<ExpandOutcome, GateError> {
        if self.maintenance != MaintenanceOp::None {
            return Err(GateError::Conflict(format!("{:?}", self.maintenance)));
        }
        // Verify all currently active peers agree before reading staged files.
        let current_doc = self.current_startup_config()?;
        for host in self.current_hosts() {
            let disk = self.config_disks.get(&host).ok_or(GateError::Drift)?;
            let peer: NodeStartupConfig = read_durable(disk, CONFIG)?;
            if peer != current_doc {
                return Err(GateError::Drift);
            }
        }

        let (width, parity) = self.validate_append_against_active(&target)?;
        let next_gen = self.topology_generation + 1;
        let expected_doc = build_startup_config(&target, width, parity, next_gen)?;

        // Preflight every target host's staged file.
        let target_hosts = expected_doc.hosts();
        for host in &target_hosts {
            let disk = self.config_disks.get(host).ok_or_else(|| {
                GateError::StagedConfig(format!("missing config disk on host {host}"))
            })?;
            let raw = disk
                .read_durable_file_sync(CONFIG_FILE_STAGED)
                .ok_or_else(|| {
                    GateError::StagedConfig(format!("missing staged config on host {host}"))
                })?;
            let staged: NodeStartupConfig =
                serde_json::from_slice(&raw).map_err(|_| GateError::Drift)?;
            if staged.topology_generation <= self.topology_generation || staged.pools == self.config
            {
                return Err(GateError::StagedConfig(format!(
                    "stale staged config on host {host}"
                )));
            }
            if staged != expected_doc {
                return Err(GateError::Drift);
            }
        }

        // Promote verified staged files atomically on every node and re-read durable `CONFIG`.
        for host in &target_hosts {
            let disk = &self.config_disks[host];
            disk.rename(CONFIG_FILE_STAGED, CONFIG)
                .await
                .map_err(|_| GateError::Persistence)?;
            disk.fsync_dir("")
                .await
                .map_err(|_| GateError::Persistence)?;
        }
        for host in &target_hosts {
            let stored: NodeStartupConfig = read_durable(&self.config_disks[host], CONFIG)?;
            if stored != expected_doc {
                return Err(GateError::Drift);
            }
        }

        self.provision_missing_pools(&target, width, parity).await?;
        self.apply_hot_cutover(target, next_gen);
        Ok(ExpandOutcome::Committed {
            generation: next_gen,
        })
    }

    /// Preflight a standby candidate pool before hot expansion (Bug #17):
    /// - Mid-format-initialization drives (no `format.json` yet, no foreign/corrupt format)
    ///   classify as `CandidateInitializing` (`PreflightErrorClass::Retryable`).
    /// - Foreign `deployment_id`, corrupt `format.json`, or width/parity/config mismatches
    ///   classify as `PreflightErrorClass::Terminal`.
    fn preflight_standby_candidate(
        &self,
        target: &[PoolConfig],
        standby: &StandbyCandidatePool,
    ) -> Result<(), GateError> {
        let (active_width, active_parity) = self.validate_append_against_active(target)?;
        let Some(joining) = target.last() else {
            return Err(GateError::NotAppend);
        };
        if joining.spec.id != standby.spec.id {
            return Err(GateError::Drift);
        }

        let mut ready_drives = 0usize;
        let mut unformatted_drives = 0usize;
        for (set_idx, slot, disk) in &standby.disks {
            let Some(raw) = disk.read_durable_file_sync(FORMAT) else {
                unformatted_drives += 1;
                continue;
            };
            let stored: DiskFormat = serde_json::from_slice(&raw).map_err(|_| GateError::Drift)?;
            if stored.deployment_id != self.deployment_id {
                return Err(GateError::ForeignDeployment {
                    pool_id: standby.spec.id,
                    found: stored.deployment_id,
                    expected: self.deployment_id.clone(),
                });
            }
            if stored.pool_id != standby.spec.id
                || stored.set != *set_idx
                || stored.slot != *slot
                || stored.geometry.width != active_width
                || stored.geometry.parity != active_parity
            {
                return Err(GateError::Drift);
            }
            ready_drives += 1;
        }
        if unformatted_drives > 0 {
            return Err(GateError::CandidateInitializing {
                pool_id: standby.spec.id,
                ready_drives,
                total_drives: standby.total_drives(),
            });
        }
        Ok(())
    }

    async fn hot_expand_with_standby(
        &mut self,
        target: Config,
        standby: &StandbyCandidatePool,
    ) -> Result<ExpandOutcome, GateError> {
        self.preflight_standby_candidate(&target, standby)?;
        self.hot_expand_direct(target, Commit::Normal).await
    }

    fn cluster_mode(&self) -> ClusterMode {
        Self::mode_for_config(&self.config)
    }

    fn rebind_scanner_leader(&mut self) {
        let mode = self.cluster_mode();
        self.scanner
            .rebind(self.topology_generation, mode, &self.config, &self.pools);
    }

    async fn run_scanner_leader_cycle(&mut self) -> Result<ScannerCycleOutcome, GateError> {
        self.scanner
            .run_cycle(&self.pools, self.topology_generation)
            .await
    }

    /// Execute a partitioned quorum absence-delete on `(pool_id, set_idx)` and wire any
    /// pending recovery hint directly into `Deployment::delete_recovery`.
    async fn delete_object_unversioned_with_receipt(
        &mut self,
        pool_id: usize,
        set_idx: usize,
        via_node: &str,
        bucket: &str,
        key: &str,
        now_ms: u64,
    ) -> Result<PartitionedDeleteReceiptResult, GateError> {
        let set = self
            .pools
            .get(&pool_id)
            .and_then(|pool| pool.sets.get(set_idx))
            .ok_or(GateError::Drift)?;
        let res = set
            .delete_object_unversioned_absence_with_receipt(via_node, bucket, key)
            .await?;
        if res.pending_recovery {
            self.delete_recovery.enqueue_hint(
                ErasureSetId {
                    pool_idx: pool_id,
                    set_idx,
                },
                bucket,
                key,
                res.receipt.delete_generation,
                now_ms,
            );
        }
        Ok(res)
    }

    fn enqueue_delete_recovery_hint(
        &mut self,
        set_id: ErasureSetId,
        bucket: &str,
        key: &str,
        delete_generation: u64,
        now_ms: u64,
    ) {
        self.delete_recovery
            .enqueue_hint(set_id, bucket, key, delete_generation, now_ms);
    }

    fn heal_set_and_notify_peer_return(
        &mut self,
        pool_id: usize,
        set_idx: usize,
        peer_node: &str,
        now_ms: u64,
    ) -> Result<usize, GateError> {
        let set = self
            .pools
            .get(&pool_id)
            .and_then(|pool| pool.sets.get(set_idx))
            .ok_or(GateError::Drift)?;
        set.network.heal_all();
        let _ = set.notify_remote_peer_returned(peer_node, now_ms);
        Ok(self.delete_recovery.on_remote_peer_returned(
            ErasureSetId {
                pool_idx: pool_id,
                set_idx,
            },
            peer_node,
            now_ms,
        ))
    }

    async fn poll_delete_recovery(
        &mut self,
        set_id: ErasureSetId,
        via_node: &str,
        now_ms: u64,
    ) -> Result<Vec<DeleteRecoveryStepResult>, GateError> {
        let set = self
            .pools
            .get(&set_id.pool_idx)
            .and_then(|pool| pool.sets.get(set_id.set_idx))
            .ok_or(GateError::Drift)?;
        Ok(self
            .delete_recovery
            .poll_due(set_id, set, via_node, now_ms)
            .await)
    }

    async fn delete_bucket_with_recovery_settlement(
        &self,
        pool_id: usize,
        set_idx: usize,
        via_node: &str,
        bucket: &str,
    ) -> Result<DeleteBucketRecoveryResult, GateError> {
        let set = self
            .pools
            .get(&pool_id)
            .and_then(|pool| pool.sets.get(set_idx))
            .ok_or(GateError::Drift)?;
        Ok(set
            .delete_bucket_with_recovery_settlement(via_node, bucket)
            .await?)
    }

    fn delete_recovery_pending_for_set(&self, set_id: ErasureSetId) -> Vec<DeleteRecoveryHint> {
        self.delete_recovery.pending_for_set(set_id)
    }

    fn delete_recovery_metrics(&self) -> DeleteRecoveryRuntimeMetrics {
        self.delete_recovery.metrics()
    }

    fn apply_hot_cutover(&mut self, target: Config, next_gen: u64) {
        self.topology_generation = next_gen;
        for host in target.iter().flat_map(|entry| entry.spec.hosts()) {
            self.node_generations.insert(host, next_gen);
            if !self.processes.contains_key(&host) {
                self.spawn_process(host);
            }
        }
        self.config = target;
        // Immediately rebind the background scanner leader onto the new generation's
        // pools, sets, cluster mode, and lock client (Bug #19).
        self.rebind_scanner_leader();
    }

    async fn hot_expand_with_read(
        &mut self,
        target: Config,
        expected: &GetResult,
    ) -> Result<(), GateError> {
        let (width, parity) = self.validate_append_against_active(&target)?;
        let next_gen = self.topology_generation + 1;
        let next_doc = build_startup_config(&target, width, parity, next_gen)?;
        let key = "old-0";
        let set = self.pools[&0].cluster_for(key);
        let (read, publish) = tokio::join!(
            biased;
            set.get_object("n1", BUCKET, key),
            Self::install_doc(self.seed, &mut self.config_disks, &next_doc, Commit::Normal),
        );
        publish?;
        require(
            read? == *expected,
            "existing pool stopped serving reads during hot expansion",
        )?;
        self.provision_missing_pools(&target, width, parity).await?;
        self.apply_hot_cutover(target, next_gen);
        Ok(())
    }

    async fn cold_expand(mut self, target: Config) -> Result<Self, GateError> {
        if self.maintenance != MaintenanceOp::None {
            return Err(GateError::Conflict(format!("{:?}", self.maintenance)));
        }
        let (width, parity) = self.validate_append_against_active(&target)?;
        let next_gen = self.topology_generation + 1;
        let next_doc = build_startup_config(&target, width, parity, next_gen)?;
        Self::install_doc(self.seed, &mut self.config_disks, &next_doc, Commit::Normal).await?;
        self.provision_missing_pools(&target, width, parity).await?;
        self.restart()
    }

    /// Simultaneous full stop restart reading ONLY durable `rustfs-startup.json`
    /// (zero config rewrites during restart), changing every host's `(pid, start_time_ms)`.
    fn restart(mut self) -> Result<Self, GateError> {
        self.capture("reopen");
        self.sealed = true;
        let before_hashes = self.durable_config_hashes();
        for disk in self.config_disks.values() {
            disk.crash_and_reboot();
        }
        let saved_doc = self.read_startup_config()?;
        let (width, parity) = validate_startup_config_doc(&saved_doc)?;
        let after_hashes = self.durable_config_hashes();
        require(
            before_hashes == after_hashes,
            "restart modified rustfs-startup.json instead of reading durable config only",
        )?;

        let seed = self.seed;
        let deployment_id = self.deployment_id.clone();
        let next_pid = self.next_pid;
        let now_ms = self.now_ms;
        let fingerprints = self.fingerprints.clone();
        let config_disks = std::mem::take(&mut self.config_disks);
        let pools = std::mem::take(&mut self.pools);
        let unresolved_entries = std::mem::take(&mut self.unresolved_entries);
        let media: BTreeMap<_, _> = pools
            .into_iter()
            .map(|(id, pool)| (id, pool.media()))
            .collect();
        let new_pools: Result<BTreeMap<_, _>, GateError> = saved_doc
            .pools
            .iter()
            .map(|entry| {
                let id = entry.spec.id;
                let disks = media.get(&id).ok_or(GateError::Drift)?;
                Ok((
                    id,
                    PoolRuntime::reopen(&deployment_id, entry.spec, width, parity, seed, disks)?,
                ))
            })
            .collect();

        // Restore durable maintenance state (draining pool or active rebalance).
        let mut maintenance = MaintenanceOp::None;
        if let Some(draining) = saved_doc
            .pools
            .iter()
            .find(|entry| entry.state == State::Draining)
        {
            maintenance = MaintenanceOp::Decommissioning(draining.spec.id);
        } else if let Some(first_host) = saved_doc.hosts().into_iter().next()
            && let Some(disk) = config_disks.get(&first_host)
            && let Ok(rec) = read_durable::<RebalanceRecord>(disk, REBALANCE_STATE_FILE)
            && rec.active
        {
            maintenance = MaintenanceOp::Rebalancing;
        }

        let new_pools = new_pools?;
        let mut delete_recovery = DeleteRecoveryRuntime::new(DeleteRecoveryRuntimeMode::Fixed);
        for (&pool_id, pool) in &new_pools {
            for (set_idx, set) in pool.sets.iter().enumerate() {
                let set_id = ErasureSetId {
                    pool_idx: pool_id,
                    set_idx,
                };
                for ((bucket, key), max_del_gen) in set.scan_durable_delete_receipts() {
                    delete_recovery.enqueue_hint(set_id, bucket, key, max_del_gen, now_ms);
                }
            }
        }
        let scanner = ScannerLeaderState::from_topology(
            saved_doc.topology_generation,
            Self::mode_for_config(&saved_doc.pools),
            &saved_doc.pools,
            &new_pools,
        );
        let mut reopened = Self {
            seed,
            deployment_id,
            config: saved_doc.pools.clone(),
            effective_width: width,
            effective_parity: parity,
            topology_generation: saved_doc.topology_generation,
            node_generations: BTreeMap::new(),
            processes: BTreeMap::new(),
            next_pid,
            now_ms,
            config_disks,
            pools: new_pools,
            scanner,
            delete_recovery,
            maintenance,
            unresolved_entries,
            active_write_generations: Arc::new(Mutex::new(BTreeMap::new())),
            conflicting_gen_writes: Arc::new(Mutex::new(0)),
            fingerprints,
            sealed: false,
        };
        for host in saved_doc.hosts() {
            reopened
                .node_generations
                .insert(host, saved_doc.topology_generation);
            reopened.spawn_process(host);
        }
        Ok(reopened)
    }

    /// Node-by-node rolling restart reading ONLY durable `rustfs-startup.json`,
    /// serving live reads and writes on surviving nodes while each host restarts.
    async fn rolling_restart_under_traffic(
        &mut self,
        expected: &mut Objects,
        traffic_seed: u64,
    ) -> Result<(), GateError> {
        let before_pids = self.processes.clone();
        let before_config_hashes = self.durable_config_hashes();
        let hosts: Vec<usize> = self.current_hosts().into_iter().collect();
        let rng = SimRng::from_seed(traffic_seed).fork("rolling-traffic");

        for (step_idx, &host) in hosts.iter().enumerate() {
            let pid_before = self.processes[&host];
            let peer_pids_before: BTreeMap<usize, ProcessIdentity> = self
                .processes
                .iter()
                .filter(|&(&h, _)| h != host)
                .map(|(&h, &id)| (h, id))
                .collect();

            // Stop this host's config disk and every SimCluster node on this host.
            self.config_disks[&host].crash_and_reboot();
            let mut stopped: Vec<(usize, usize, String)> = Vec::new();
            for entry in &self.config {
                let pool = &self.pools[&entry.spec.id];
                for (set_idx, sim_node) in pool.sim_nodes_for_host(entry.spec, host) {
                    pool.sets[set_idx].crash_node(&sim_node);
                    stopped.push((entry.spec.id, set_idx, sim_node));
                }
            }

            // Serve live traffic on surviving nodes while `host` is down.
            for (key, (pool_id, ack)) in expected.iter() {
                let pool = &self.pools[pool_id];
                let set_idx = set_index(key, pool.sets.len());
                let down_node = stopped
                    .iter()
                    .find(|&&(pid, sidx, _)| pid == *pool_id && sidx == set_idx)
                    .map(|(_, _, n)| n.as_str());
                let set = &pool.sets[set_idx];
                let down_drives = if down_node.is_some() {
                    set.topology.drives_per_node
                } else {
                    0
                };
                if set.topology.total_drives - down_drives >= set.topology.write_quorum {
                    let via = pool.healthy_via_node(key, down_node);
                    let got = set.get_object(&via, BUCKET, key).await?;
                    require(
                        got == *ack,
                        format!(
                            "rolling restart degraded GET mismatch for {key} while host {host} down"
                        ),
                    )?;
                }
            }

            // Live write while `host` is down whenever an active pool retains write & lock quorum.
            let live_key = format!("rolling-live-{step_idx}");
            let mut live_payload = vec![0u8; 311 + step_idx];
            rng.fill_bytes(&mut live_payload);
            let target_pool = self.config.last().unwrap().spec.id;
            let pool = &self.pools[&target_pool];
            let set_idx = set_index(&live_key, pool.sets.len());
            let down_node = stopped
                .iter()
                .find(|&&(pid, sidx, _)| pid == target_pool && sidx == set_idx)
                .map(|(_, _, n)| n.as_str());
            let set = &pool.sets[set_idx];
            let down_drives = if down_node.is_some() {
                set.topology.drives_per_node
            } else {
                0
            };
            let surviving_nodes = set.topology.nodes - usize::from(down_node.is_some());
            let can_write_while_down = set.topology.total_drives - down_drives
                >= set.topology.write_quorum
                && surviving_nodes >= set.topology.lock_quorum();
            if can_write_while_down {
                let via = pool.healthy_via_node(&live_key, down_node);
                set.put_object(
                    &via,
                    BUCKET,
                    &live_key,
                    &live_payload,
                    PutConditions::default(),
                )
                .await?;
                let ack = set.get_object(&via, BUCKET, &live_key).await?;
                require(
                    ack.payload == live_payload,
                    "live write during rolling restart returned wrong bytes",
                )?;
                expected.insert(live_key.clone(), (target_pool, ack));
            }

            // Boot `host` from durable `rustfs-startup.json` only (no config rewrite!).
            let saved_doc = self.read_startup_config()?;
            let _ = validate_startup_config_doc(&saved_doc)?;
            require(
                self.durable_config_hashes() == before_config_hashes,
                "rolling restart rewrote rustfs-startup.json",
            )?;

            // Bring host nodes back online and heal any degraded write written while it was down.
            for (pool_id, set_idx, sim_node) in &stopped {
                let set = &self.pools[pool_id].sets[*set_idx];
                set.restart_node(sim_node);
                set.clock.advance(Duration::from_secs(60));
                let _ = self.delete_recovery.on_remote_peer_returned(
                    ErasureSetId {
                        pool_idx: *pool_id,
                        set_idx: *set_idx,
                    },
                    sim_node,
                    self.now_ms,
                );
            }
            if can_write_while_down {
                let set = self.pools[&target_pool].cluster_for(&live_key);
                let _ = set.heal_object("n1", BUCKET, &live_key).await;
            }
            let pid_after = self.spawn_process(host);
            require(
                pid_after.pid != pid_before.pid
                    && pid_after.start_time_ms > pid_before.start_time_ms,
                format!("rolling restart did not change PID/start_time for host {host}"),
            )?;
            for (&peer, &expected_peer_pid) in &peer_pids_before {
                require(
                    self.processes[&peer] == expected_peer_pid,
                    format!("rolling restart unexpectedly changed peer host {peer} PID"),
                )?;
            }

            if !can_write_while_down {
                let ack = self
                    .put(target_pool, "n1", &live_key, &live_payload)
                    .await?;
                expected.insert(live_key, (target_pool, ack));
            }
        }

        // Verify every host changed PID/start_time and zero config rewrites happened.
        for (&host, &old_id) in &before_pids {
            let new_id = self.processes[&host];
            require(
                new_id.pid != old_id.pid && new_id.start_time_ms > old_id.start_time_ms,
                format!("host {host} kept stale PID after rolling restart"),
            )?;
        }
        require(
            self.durable_config_hashes() == before_config_hashes,
            "rolling restart modified durable rustfs-startup.json",
        )?;
        Ok(())
    }

    fn durable_config_hashes(&self) -> BTreeMap<usize, Option<[u8; 32]>> {
        self.config_disks
            .iter()
            .map(|(host, disk)| {
                let hash = disk
                    .read_durable_file_sync(CONFIG)
                    .map(|bytes| sha256_bytes(&bytes));
                (*host, hash)
            })
            .collect()
    }

    fn read_startup_config(&self) -> Result<NodeStartupConfig, GateError> {
        let startup_host = self.config.first().ok_or(GateError::Drift)?.spec.first_host;
        let saved: NodeStartupConfig = read_durable(&self.config_disks[&startup_host], CONFIG)?;
        validate_startup_config_doc(&saved)?;
        for host in saved.hosts() {
            let disk = self.config_disks.get(&host).ok_or(GateError::Drift)?;
            let peer: NodeStartupConfig = read_durable(disk, CONFIG)?;
            if peer != saved {
                return Err(GateError::Drift);
            }
        }
        Ok(saved)
    }

    async fn put(
        &self,
        id: usize,
        via: &str,
        key: &str,
        payload: &[u8],
    ) -> Result<GetResult, GateError> {
        let via_host = self
            .config
            .iter()
            .find(|entry| entry.spec.id == id)
            .map(|entry| entry.spec.first_host)
            .ok_or(GateError::NoWriteTarget)?;
        self.put_fenced(id, via_host, via, key, payload, self.topology_generation)
            .await
    }

    /// Generation-fenced PUT: enforces both client generation and host node generation
    /// match `self.topology_generation` and records concurrent active write generations
    /// so conflicting generations can never execute simultaneously.
    async fn put_fenced(
        &self,
        id: usize,
        via_host: usize,
        via_sim_node: &str,
        key: &str,
        payload: &[u8],
        client_gen: u64,
    ) -> Result<GetResult, GateError> {
        if client_gen != self.topology_generation {
            return Err(GateError::GenerationMismatch {
                expected: self.topology_generation,
                actual: client_gen,
            });
        }
        let host_gen = self.node_generations.get(&via_host).copied().unwrap_or(0);
        if host_gen != self.topology_generation {
            return Err(GateError::GenerationMismatch {
                expected: self.topology_generation,
                actual: host_gen,
            });
        }
        if !self
            .config
            .iter()
            .any(|entry| entry.spec.id == id && entry.state == State::Active)
        {
            return Err(GateError::NoWriteTarget);
        }

        let _guard = {
            let mut active = self
                .active_write_generations
                .lock()
                .expect("active_write_generations poisoned");
            if active.keys().any(|&gen_id| gen_id != client_gen) {
                *self
                    .conflicting_gen_writes
                    .lock()
                    .expect("conflicting_gen_writes poisoned") += 1;
            }
            *active.entry(client_gen).or_insert(0) += 1;
            WriteGenGuard {
                active: self.active_write_generations.clone(),
                generation: client_gen,
            }
        };

        let set = self.pools[&id].cluster_for(key);
        set.put_object(via_sim_node, BUCKET, key, payload, PutConditions::default())
            .await?;
        Ok(set.get_object(via_sim_node, BUCKET, key).await?)
    }

    async fn change_state(&mut self, id: usize, from: State, to: State) -> Result<(), GateError> {
        if from == State::Active && to == State::Draining && self.maintenance != MaintenanceOp::None
        {
            return Err(GateError::Conflict(format!("{:?}", self.maintenance)));
        }
        let mut target = self.config.clone();
        if !target
            .iter()
            .any(|entry| entry.spec.id != id && entry.state == State::Active)
        {
            return Err(GateError::Undrained);
        }
        let entry = target
            .iter_mut()
            .find(|entry| entry.spec.id == id && entry.state == from)
            .ok_or(GateError::Undrained)?;
        if to == State::Complete {
            if let Some(unresolved) = self.unresolved_entries.get(&id)
                && !unresolved.is_empty()
            {
                return Err(GateError::UnresolvedEntries(unresolved.len()));
            }
            for set in &self.pools[&id].sets {
                if !set.list_objects("n1", BUCKET).await?.is_empty() {
                    return Err(GateError::Undrained);
                }
            }
        }
        entry.state = to;
        let next_gen = self.topology_generation + 1;
        let doc = build_startup_config(
            &target,
            self.effective_width,
            self.effective_parity,
            next_gen,
        )?;
        Self::install_doc(self.seed, &mut self.config_disks, &doc, Commit::Normal).await?;
        self.config = target;
        self.topology_generation = next_gen;
        for host in doc.hosts() {
            self.node_generations.insert(host, next_gen);
        }
        if to == State::Draining {
            self.maintenance = MaintenanceOp::Decommissioning(id);
        }
        // Rebind background scanner leader onto the new topology generation so scanner
        // cycles continue cleanly while pools are Draining or Complete.
        self.rebind_scanner_leader();
        Ok(())
    }

    /// Safe cross-pool object move shared by both rebalance and decommission.
    ///
    /// Critical invariant: AFTER verifying target write quorum and exact copy equality,
    /// re-verifies the exact source version identity (`generation`, `version_id`,
    /// `payload_sha256`, `payload`, live/non-deleted state) BEFORE deleting source.
    /// Any concurrent source overwrite or delete (including on retries after
    /// `CrashAfterTargetCopy`) or post-copy verification failure aborts source cleanup
    /// and rolls back the stale target copy so neither data loss, resurrection, nor
    /// sticky `DestinationConflict` can occur.
    async fn move_key_safely(
        &self,
        source_pool: usize,
        target_pool: usize,
        key: &str,
        hook: MoveFaultHook,
    ) -> Result<GetResult, GateError> {
        let source = self.pools[&source_pool].cluster_for(key);
        let dest = self.pools[&target_pool].cluster_for(key);
        let original = source.get_object("n1", BUCKET, key).await?;

        match dest.get_object("n1", BUCKET, key).await {
            Ok(existing) if existing == original => {}
            Ok(_) => return Err(GateError::DestinationConflict),
            Err(StoreError::NotFound(_)) => {
                // Pre-flight capacity check against target drives.
                let min_shard_bytes = (original
                    .payload
                    .len()
                    .div_ceil(dest.topology.data_shards.max(1)))
                    as u64;
                let drives_with_space = dest
                    .nodes
                    .values()
                    .flat_map(|env| env.disks.iter())
                    .filter(|disk| {
                        !disk.is_offline()
                            && disk
                                .available_capacity_bytes()
                                .is_none_or(|avail| avail >= min_shard_bytes)
                    })
                    .count();
                if drives_with_space < dest.topology.write_quorum {
                    return Err(GateError::InsufficientCapacity);
                }
                match dest.copy_live_version("n1", BUCKET, key, &original).await {
                    Ok(_) => {}
                    Err(StoreError::PreconditionFailed) => {
                        return Err(GateError::DestinationConflict);
                    }
                    Err(StoreError::WriteQuorumNotMet { .. }) => {
                        let any_constrained = dest
                            .nodes
                            .values()
                            .flat_map(|env| env.disks.iter())
                            .any(|disk| disk.available_capacity_bytes().is_some());
                        if any_constrained {
                            return Err(GateError::InsufficientCapacity);
                        }
                        return Err(GateError::Data(
                            "destination write quorum not met during copy".into(),
                        ));
                    }
                    Err(err) => return Err(GateError::from(err)),
                }
            }
            Err(err) => return Err(GateError::from(err)),
        }

        // Target write-quorum verification: confirm readable object and durable shards on >= write_quorum drives.
        let dest_verified = match dest.get_object("n1", BUCKET, key).await {
            Ok(verified) => verified,
            Err(err) => {
                dest.abort_copied_version(
                    "n1",
                    BUCKET,
                    key,
                    original.generation,
                    &original.version_id,
                )
                .await?;
                return Err(GateError::from(err));
            }
        };
        if dest_verified != original {
            dest.abort_copied_version("n1", BUCKET, key, original.generation, &original.version_id)
                .await?;
            return Err(GateError::DestinationConflict);
        }
        let dest_durable_votes = dest
            .nodes
            .values()
            .flat_map(|env| env.disks.iter())
            .filter(|disk| {
                disk.read_durable_file_sync(&format!("{BUCKET}/{key}/xl.meta"))
                    .and_then(|raw| serde_json::from_slice::<XlMeta>(&raw).ok())
                    .is_some_and(|meta| {
                        !meta.is_delete_marker
                            && meta.generation == original.generation
                            && meta.version_id == original.version_id
                            && meta.payload_sha256 == original.payload_sha256
                    })
            })
            .count();
        if dest_durable_votes < dest.topology.write_quorum {
            dest.abort_copied_version("n1", BUCKET, key, original.generation, &original.version_id)
                .await?;
            return Err(GateError::Data(format!(
                "target durable write quorum not met ({dest_durable_votes} < {})",
                dest.topology.write_quorum
            )));
        }

        if matches!(hook, MoveFaultHook::CrashAfterTargetCopy) {
            return Err(GateError::Persistence);
        }

        // Optional TOCTOU fault injection AFTER target quorum verification and BEFORE source cleanup.
        match hook {
            MoveFaultHook::ConcurrentSourceOverwrite(new_payload) => {
                source
                    .put_object("n1", BUCKET, key, &new_payload, PutConditions::default())
                    .await?;
            }
            MoveFaultHook::ConcurrentSourceDelete => {
                source.delete_object("n1", BUCKET, key).await?;
            }
            MoveFaultHook::None | MoveFaultHook::CrashAfterTargetCopy => {}
        }

        // CRITICAL: Re-verify exact source version identity (generation/version_id/content/delete state)
        // AFTER target write-quorum verification and BEFORE deleting source!
        let current_meta = source.inspect_object_state("n1", BUCKET, key).await?;
        let source_still_exact = match current_meta {
            Some(meta)
                if !meta.is_delete_marker
                    && meta.generation == original.generation
                    && meta.version_id == original.version_id
                    && meta.payload_sha256 == original.payload_sha256
                    && meta.orig_len == original.payload.len() =>
            {
                match source.get_object("n1", BUCKET, key).await {
                    Ok(live) => live == original,
                    Err(_) => false,
                }
            }
            _ => false,
        };
        if !source_still_exact {
            // Abort source cleanup! Never delete a newer source version, and unconditionally
            // roll back the stale target copy (whether freshly copied or resumed after
            // `CrashAfterTargetCopy`) so deleted objects never resurrect and overwrites never
            // stall on `DestinationConflict`.
            dest.abort_copied_version("n1", BUCKET, key, original.generation, &original.version_id)
                .await?;
            return Err(GateError::SourceMutated(format!(
                "source key {key} changed before cleanup"
            )));
        }

        source.delete_object("n1", BUCKET, key).await?;
        Ok(original)
    }

    async fn drain_key(&self, key: &str, hook: MoveFaultHook) -> Result<GetResult, GateError> {
        self.move_key_safely(0, 1, key, hook).await
    }

    async fn persist_rebalance_record(&self, rec: &RebalanceRecord) -> Result<(), GateError> {
        let bytes = Bytes::from(serde_json::to_vec(rec).map_err(|_| GateError::Persistence)?);
        for host in self.current_hosts() {
            write_durable(
                &self.config_disks[&host],
                REBALANCE_STATE_FILE,
                bytes.clone(),
            )
            .await?;
        }
        Ok(())
    }

    fn read_rebalance_record(&self) -> Result<RebalanceRecord, GateError> {
        let host = *self.current_hosts().iter().next().ok_or(GateError::Drift)?;
        read_durable(&self.config_disks[&host], REBALANCE_STATE_FILE)
    }

    async fn start_rebalance(
        &mut self,
        source_pool: usize,
        target_pool: usize,
        keys: Vec<String>,
    ) -> Result<(), GateError> {
        if self.maintenance != MaintenanceOp::None {
            return Err(GateError::Conflict(format!("{:?}", self.maintenance)));
        }
        let source_active = self
            .config
            .iter()
            .any(|e| e.spec.id == source_pool && e.state == State::Active);
        let target_active = self
            .config
            .iter()
            .any(|e| e.spec.id == target_pool && e.state == State::Active);
        if !source_active || !target_active || source_pool == target_pool {
            return Err(GateError::NoWriteTarget);
        }
        let rec = RebalanceRecord {
            active: true,
            source_pool,
            target_pool,
            moved_keys: BTreeSet::new(),
            pending_keys: keys,
        };
        self.persist_rebalance_record(&rec).await?;
        self.maintenance = MaintenanceOp::Rebalancing;
        Ok(())
    }

    async fn rebalance_key(
        &mut self,
        key: &str,
        hook: MoveFaultHook,
    ) -> Result<GetResult, GateError> {
        if self.maintenance != MaintenanceOp::Rebalancing {
            return Err(GateError::Conflict("no active rebalance".into()));
        }
        let mut rec = self.read_rebalance_record()?;
        let moved = self
            .move_key_safely(rec.source_pool, rec.target_pool, key, hook)
            .await?;
        rec.moved_keys.insert(key.to_string());
        rec.pending_keys.retain(|k| k != key);
        self.persist_rebalance_record(&rec).await?;
        Ok(moved)
    }

    async fn finish_rebalance(&mut self) -> Result<(), GateError> {
        if self.maintenance != MaintenanceOp::Rebalancing {
            return Err(GateError::Conflict("no active rebalance".into()));
        }
        let mut rec = self.read_rebalance_record()?;
        if !rec.pending_keys.is_empty() {
            return Err(GateError::Undrained);
        }
        rec.active = false;
        self.persist_rebalance_record(&rec).await?;
        self.maintenance = MaintenanceOp::None;
        Ok(())
    }

    /// Hot retirement of a completed pool. Preserves all surviving hosts' PIDs & `start_time_ms`
    /// and returns the retired `PoolRuntime` so callers can take its disks offline and verify
    /// survivor-only reads & restarts.
    async fn drop_pool(&mut self, id: usize) -> Result<PoolRuntime, GateError> {
        if let Some(unresolved) = self.unresolved_entries.get(&id)
            && !unresolved.is_empty()
        {
            return Err(GateError::UnresolvedEntries(unresolved.len()));
        }
        if !self
            .config
            .iter()
            .any(|entry| entry.spec.id == id && entry.state == State::Complete)
            || !self
                .config
                .iter()
                .any(|entry| entry.spec.id != id && entry.state == State::Active)
        {
            return Err(GateError::Undrained);
        }
        let mut retained: Config = self
            .config
            .iter()
            .copied()
            .filter(|entry| entry.spec.id != id)
            .collect();
        // The first pool fixes cluster stripe width and STANDARD parity, including explicit or
        // implied defaults. Persist both on the survivor so restarts keep them (e.g. `12x4` W=16).
        if id == self.config[0].spec.id {
            retained[0].spec.standard_parity = Some(self.effective_parity);
            retained[0].spec.width = Some(self.effective_width);
        }
        let next_gen = self.topology_generation + 1;
        let doc = build_startup_config(
            &retained,
            self.effective_width,
            self.effective_parity,
            next_gen,
        )?;
        Self::install_doc(self.seed, &mut self.config_disks, &doc, Commit::Normal).await?;
        self.config = retained;
        self.topology_generation = next_gen;
        let surviving_hosts = doc.hosts();
        self.processes
            .retain(|host, _| surviving_hosts.contains(host));
        self.node_generations
            .retain(|host, _| surviving_hosts.contains(host));
        for host in &surviving_hosts {
            self.node_generations.insert(*host, next_gen);
        }
        self.maintenance = MaintenanceOp::None;
        self.unresolved_entries.remove(&id);
        self.capture("retire");
        let retired = self.pools.remove(&id).ok_or(GateError::Drift)?;
        // Immediately rebind background scanner leader onto surviving pools/sets & lock client (Bug #19).
        self.rebind_scanner_leader();
        Ok(retired)
    }

    fn capture(&self, reason: &str) {
        let pools: Vec<_> = self
            .pools
            .iter()
            .map(|(id, pool)| {
                let sets: Vec<_> = pool
                    .sets
                    .iter()
                    .enumerate()
                    .map(|(set, cluster)| {
                        let network: Vec<_> = cluster
                            .network
                            .trace_snapshot()
                            .into_iter()
                            .map(|event| {
                                json!({
                                    "seq": event.seq,
                                    "at_ms": event.at_ms,
                                    "from": event.from,
                                    "to": event.to,
                                    "method": event.method,
                                    "outcome": event.outcome,
                                })
                            })
                            .collect();
                        let locks: Vec<_> = cluster
                            .nodes
                            .keys()
                            .map(|node| {
                                json!({
                                    "node": node,
                                    "durable": hex32(
                                        &cluster.lock_services[node]
                                            .epoch_disk()
                                            .durable_state_hash(),
                                    ),
                                })
                            })
                            .collect();
                        json!({
                            "set": set,
                            "durable": hex32(&cluster.all_durable_state_hash()),
                            "locks": locks,
                            "network": network,
                        })
                    })
                    .collect();
                json!({"id": id, "sets": sets})
            })
            .collect();
        let config_disks: Vec<_> = self
            .config_disks
            .iter()
            .map(|(host, disk)| {
                json!({
                    "host": host,
                    "durable": hex32(&disk.durable_state_hash()),
                })
            })
            .collect();
        self.fingerprints.record(
            json!({
                "pool_fingerprint": reason,
                "config_disks": config_disks,
                "pools": pools,
            })
            .to_string(),
        );
    }
}

impl Drop for Deployment {
    fn drop(&mut self) {
        if !self.sealed {
            self.capture("discard");
        }
    }
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).into()
}

fn spec(
    id: usize,
    nodes: usize,
    drives: usize,
    width: Option<usize>,
    parity: Option<usize>,
) -> PoolSpec {
    PoolSpec {
        id,
        first_host: 10 + id * 32,
        first_drive: 0,
        nodes,
        drives_per_node: drives,
        width,
        standard_parity: parity,
        endpoint_style: EndpointStyle::Url,
    }
}

fn path_spec(
    id: usize,
    first_host: usize,
    first_drive: usize,
    drives: usize,
    width: Option<usize>,
    parity: Option<usize>,
) -> PoolSpec {
    PoolSpec {
        id,
        first_host,
        first_drive,
        nodes: 1,
        drives_per_node: drives,
        width,
        standard_parity: parity,
        endpoint_style: EndpointStyle::Path,
    }
}

fn initial(spec: PoolSpec) -> Config {
    vec![PoolConfig {
        spec,
        state: State::Active,
    }]
}

fn append(current: &[PoolConfig], addition: PoolSpec) -> Config {
    let mut target = current.to_vec();
    target.extend(initial(addition));
    target
}

fn probe_id(case: &str) -> String {
    format!("pool_expansion_gates.{case}")
}

pub(crate) fn required_probes() -> Vec<String> {
    let mut ids: Vec<_> = FIXED_STEPS.iter().map(|step| probe_id(step)).collect();
    for pair in PAIRS {
        for step in PAIR_STEPS {
            ids.push(probe_id(&format!("{pair}.{step}")));
        }
    }
    ids
}

struct Checks<'a> {
    probes: &'a ProbeRegistry,
    trace: &'a mut Vec<String>,
    operations: u64,
}

impl Checks<'_> {
    fn step(&mut self, case: &str, result: Result<(), GateError>) {
        let passed = result.is_ok();
        let id = probe_id(case);
        let detail = result.err().map(|error| error.to_string());
        let details = json!({"case": case, "evidence_kind": "dst_model", "error": detail});
        if passed {
            self.probes.reachable(&id, details.clone());
        }
        self.probes
            .always(&format!("{id}.success"), passed, details.clone());
        self.trace.push(details.to_string());
        self.operations += 1;
    }

    fn evidence(&mut self, detail: serde_json::Value) {
        self.trace.push(detail.to_string());
    }
}

fn require(condition: bool, detail: impl Into<String>) -> Result<(), GateError> {
    if condition {
        Ok(())
    } else {
        Err(GateError::Data(detail.into()))
    }
}

async fn startup_matrix(
    seed: u64,
    checks: &mut Checks<'_>,
    log: &FingerprintLog,
) -> Result<(), GateError> {
    let layout = |sets, width, parity| {
        Ok(Geometry {
            sets,
            width,
            parity,
        })
    };
    for (name, candidate, expected) in [
        (
            "standalone-path",
            path_spec(0, 10, 0, 1, None, None),
            layout(1, 1, 0),
        ),
        (
            "two-disks-default",
            spec(0, 1, 2, None, None),
            layout(1, 2, 1),
        ),
        (
            "two-disks-explicit",
            spec(0, 1, 2, Some(2), Some(1)),
            layout(1, 2, 1),
        ),
        (
            "three-disks-default",
            spec(0, 1, 3, None, None),
            layout(1, 3, 1),
        ),
        ("2x1", spec(0, 2, 1, None, None), layout(1, 2, 1)),
        ("3x1", spec(0, 3, 1, None, None), layout(1, 3, 1)),
        ("snmd", spec(0, 1, 4, None, None), layout(1, 4, 2)),
        ("2x2-default", spec(0, 2, 2, None, None), layout(1, 4, 2)),
        ("3x2-default", spec(0, 3, 2, None, None), layout(1, 6, 3)),
        (
            "3x2-explicit-ec2",
            spec(0, 3, 2, Some(6), Some(2)),
            layout(1, 6, 2),
        ),
        (
            "3x2-width-three",
            spec(0, 3, 2, Some(3), None),
            layout(2, 3, 1),
        ),
        (
            "2x3-width-three",
            spec(0, 2, 3, Some(3), None),
            layout(2, 3, 1),
        ),
        ("4x2-default", spec(0, 4, 2, None, None), layout(1, 8, 4)),
        ("4x4-default", spec(0, 4, 4, None, None), layout(1, 16, 4)),
        (
            "4x8-two-sets-w16",
            spec(0, 4, 8, None, None),
            layout(2, 16, 4),
        ),
        (
            "EC0-multidrive",
            spec(0, 1, 4, Some(4), Some(0)),
            layout(1, 4, 0),
        ),
        (
            "EC1-multidrive",
            spec(0, 1, 4, Some(4), Some(1)),
            layout(1, 4, 1),
        ),
        (
            "EC-above-half",
            spec(0, 1, 4, Some(4), Some(3)),
            Err(GateError::Parity),
        ),
        (
            "width-one-erasure-pool",
            spec(0, 1, 4, Some(1), None),
            Err(GateError::Width),
        ),
        (
            "width-not-divisible",
            spec(0, 3, 2, Some(4), None),
            Err(GateError::Width),
        ),
        (
            "width-above-limit",
            spec(0, 1, 17, Some(17), None),
            Err(GateError::Width),
        ),
    ] {
        let deployed = Deployment::start(initial(candidate), seed, log.clone()).await;
        let observed = match deployed {
            Ok(cluster) => {
                let pool = &cluster.pools[&0];
                pool.check_formats(
                    &cluster.deployment_id,
                    candidate,
                    cluster.effective_width,
                    cluster.effective_parity,
                    seed,
                )?;
                let set = &pool.sets[0].topology;
                Ok(Geometry {
                    sets: pool.sets.len(),
                    width: set.total_drives,
                    parity: set.parity_shards,
                })
            }
            Err(error) => Err(error),
        };
        require(
            observed == expected,
            format!("startup {name}: expected {expected:?}, got {observed:?}"),
        )?;
        checks.evidence(
            json!({"startup": name, "declared": candidate, "observed": format!("{observed:?}")}),
        );
    }

    // Verify fresh multi-pool cold startup of accepted uniform-W topologies directly,
    // including `1x1 + 1x1` (both same-host and new-host), `1x4 + 2x2`, and `4x4 + 4x8`.
    for (name, pools, expected_width, expected_parity, expected_sets_p1) in [
        (
            "multi-pool-startup-1x1-same-host",
            append(
                &initial(path_spec(0, 10, 0, 1, None, None)),
                path_spec(1, 10, 1, 1, None, None),
            ),
            1,
            0,
            1,
        ),
        (
            "multi-pool-startup-1x1-new-host",
            append(
                &initial(spec(0, 1, 1, None, None)),
                spec(1, 1, 1, None, None),
            ),
            1,
            0,
            1,
        ),
        (
            "multi-pool-startup-1x4-plus-2x2",
            append(
                &initial(spec(0, 1, 4, Some(4), None)),
                spec(1, 2, 2, Some(4), None),
            ),
            4,
            2,
            1,
        ),
        (
            "multi-pool-startup-4x4-plus-4x8",
            append(
                &initial(spec(0, 4, 4, None, None)),
                spec(1, 4, 8, None, None),
            ),
            16,
            4,
            2,
        ),
    ] {
        let cluster = Deployment::start(pools.clone(), seed, log.clone()).await?;
        require(
            cluster.config == pools
                && cluster.pools.len() == 2
                && cluster.effective_width == expected_width
                && cluster.effective_parity == expected_parity
                && cluster.pools[&1].sets.len() == expected_sets_p1,
            format!("multi-pool startup {name} produced wrong geometry"),
        )?;
        let ack0 = cluster.put(0, "n1", "startup-p0", b"pool0-data").await?;
        let ack1 = cluster.put(1, "n1", "startup-p1", b"pool1-data").await?;
        let reopened = cluster.restart()?;
        require(
            reopened.pools[&0]
                .cluster_for("startup-p0")
                .get_object("n1", BUCKET, "startup-p0")
                .await?
                == ack0
                && reopened.pools[&1]
                    .cluster_for("startup-p1")
                    .get_object("n1", BUCKET, "startup-p1")
                    .await?
                    == ack1,
            format!("multi-pool startup {name} failed post-restart verification"),
        )?;
        checks.evidence(json!({
            "multi_pool_startup": name,
            "width": expected_width,
            "parity": expected_parity,
            "pool1_sets": expected_sets_p1,
        }));
    }
    Ok(())
}

fn config_reads(cluster: &Deployment) -> BTreeMap<usize, Option<Bytes>> {
    cluster
        .config_disks
        .iter()
        .map(|(id, disk)| (*id, disk.read_durable_file_sync(CONFIG)))
        .collect()
}

async fn rejected_expansions(
    seed: u64,
    checks: &mut Checks<'_>,
    log: &FingerprintLog,
) -> Result<(), GateError> {
    let default_w8 = spec(0, 2, 4, None, None);
    let configured_w8_ec2 = spec(0, 2, 4, Some(8), Some(2));
    let w2_ec1 = spec(0, 1, 2, Some(2), Some(1));
    let singleton = spec(0, 1, 1, None, None);
    let snmd = spec(0, 1, 4, Some(4), Some(2));
    let three_by_two = spec(0, 3, 2, Some(6), Some(3));
    let four_by_four = spec(0, 4, 4, Some(16), Some(4));

    for (name, base, added, expected) in [
        // Mixed-width rejections (explicitly flipped from ACCEPTED to REJECTED!)
        (
            "mixed-width-2x4-w8-ec2-plus-1x4-w4-ec2",
            configured_w8_ec2,
            spec(1, 1, 4, Some(4), Some(2)),
            GateError::WidthMismatch {
                expected: 8,
                actual: 4,
            },
        ),
        (
            "mixed-width-1x2-w2-ec1-plus-1x4-w4-ec1",
            w2_ec1,
            spec(1, 1, 4, Some(4), Some(1)),
            GateError::WidthMismatch {
                expected: 2,
                actual: 4,
            },
        ),
        (
            "mixed-width-2x4-w8-default-plus-1x4-w4",
            default_w8,
            spec(1, 1, 4, None, None),
            GateError::WidthMismatch {
                expected: 8,
                actual: 4,
            },
        ),
        (
            "mixed-width-1x1-w1-plus-1x4-w4",
            singleton,
            spec(1, 1, 4, Some(4), Some(0)),
            GateError::WidthMismatch {
                expected: 1,
                actual: 4,
            },
        ),
        (
            "mixed-width-1x4-w4-plus-1x1-w1",
            snmd,
            singleton.on_new_hosts(1),
            GateError::WidthMismatch {
                expected: 4,
                actual: 1,
            },
        ),
        (
            "mixed-width-1x4-w4-plus-1x2-w2",
            snmd,
            spec(1, 1, 2, None, None),
            GateError::WidthMismatch {
                expected: 4,
                actual: 2,
            },
        ),
        // Same-width different-EC rejections
        (
            "same-width-2x4-ec2-plus-2x4-ec3",
            configured_w8_ec2,
            spec(1, 2, 4, Some(8), Some(3)),
            GateError::ParityMismatch {
                expected: 2,
                actual: 3,
            },
        ),
        (
            "same-width-3x2-ec3-plus-3x2-ec2",
            three_by_two,
            spec(1, 3, 2, Some(6), Some(2)),
            GateError::ParityMismatch {
                expected: 3,
                actual: 2,
            },
        ),
        (
            "same-width-4x4-ec4-plus-4x8-ec2",
            four_by_four,
            spec(1, 4, 8, Some(16), Some(2)),
            GateError::ParityMismatch {
                expected: 4,
                actual: 2,
            },
        ),
        // Invalid individual pool width & duplicate pool
        (
            "width-not-divisible",
            snmd,
            spec(1, 1, 6, Some(4), None),
            GateError::Width,
        ),
        ("duplicate-pool", snmd, snmd, GateError::Duplicate),
    ] {
        let base_cfg = initial(base);
        let target = append(&base_cfg, added);
        let mut hot = Deployment::start(base_cfg.clone(), seed, log.clone()).await?;
        let initial_payload = b"baseline stays visible when rejected";
        let original = hot
            .put(0, "n1", "rejected-keeps-data", initial_payload)
            .await?;
        let before = config_reads(&hot);
        let before_pids = hot.processes.clone();
        let hot_result = hot.hot_expand_direct(target.clone(), Commit::Normal).await;
        require(
            hot_result == Err(expected.clone())
                && hot.config == base_cfg
                && hot.processes == before_pids
                && config_reads(&hot) == before,
            format!("{name}: hot expected {expected:?}, got {hot_result:?}"),
        )?;
        let hot = hot.restart()?;
        require(
            hot.pools.len() == 1
                && hot.config == base_cfg
                && hot.pools[&0]
                    .cluster_for("rejected-keeps-data")
                    .get_object("n1", BUCKET, "rejected-keeps-data")
                    .await?
                    == original,
            format!("{name}: rejection changed state"),
        )?;
        let cold = Deployment::start(base_cfg, seed, log.clone()).await?;
        let cold_result = cold.cold_expand(target.clone()).await.err();
        let startup_result = Deployment::start(target, seed, log.clone()).await.err();
        require(
            cold_result.as_ref() == Some(&expected) && startup_result.as_ref() == Some(&expected),
            format!(
                "{name}: cold={cold_result:?}, startup={startup_result:?}, expected={expected:?}"
            ),
        )?;
        checks.evidence(json!({"negative": name, "result": expected.to_string(), "paths": ["startup", "hot", "cold"]}));
    }

    // Mutating an existing pool's geometry is rejected as NotAppend.
    let base_snmd = initial(snmd);
    let mut changed = append(&base_snmd, snmd.on_new_hosts(1));
    changed[0].spec.width = Some(2);
    let mut live = Deployment::start(base_snmd.clone(), seed, log.clone()).await?;
    let before = config_reads(&live);
    require(
        live.hot_expand_direct(changed.clone(), Commit::Normal)
            .await
            == Err(GateError::NotAppend)
            && config_reads(&live) == before
            && live.config == base_snmd,
        "hot expansion rewrote existing pool geometry",
    )?;
    require(
        matches!(live.cold_expand(changed).await, Err(GateError::NotAppend)),
        "cold expansion rewrote existing pool geometry",
    )?;
    checks.evidence(json!({"negative": "active-pool-width-changed", "paths": ["hot", "cold"]}));

    // Prove active pool stripe width `W` is authoritative from durable on-disk `format.json`,
    // NOT from static in-memory `PoolSpec`!
    // Pool 0 is provisioned as 2x4 with W=4 (2 sets of 4, EC:2). If static in-memory `spec.width`
    // were cleared to `None`, static calculation would guess W=8; reading durable on-disk
    // `format.json` still enforces W=4 (rejecting W=8, accepting W=4).
    let two_by_four_w4 = spec(0, 2, 4, Some(4), Some(2));
    let mut format_truth = Deployment::start(initial(two_by_four_w4), seed, log.clone()).await?;
    // Clear static in-memory hint to prove `validate_append_against_active` reads durable `format.json`.
    format_truth.config[0].spec.width = None;
    let try_w8 = append(&format_truth.config, spec(1, 2, 4, Some(8), Some(2)));
    let w8_err = format_truth.hot_expand_direct(try_w8, Commit::Normal).await;
    require(
        w8_err
            == Err(GateError::WidthMismatch {
                expected: 4,
                actual: 8,
            }),
        format!(
            "on-disk format.json W=4 did not reject W=8 when static PoolSpec.width=None: {w8_err:?}"
        ),
    )?;
    // Restore canonical PoolSpec and verify matching W=4 succeeds.
    format_truth.config[0].spec.width = Some(4);
    let try_w4 = append(&format_truth.config, spec(1, 1, 4, Some(4), Some(2)));
    format_truth
        .hot_expand_direct(try_w4.clone(), Commit::Normal)
        .await?;
    require(
        format_truth.config == try_w4 && format_truth.pools.len() == 2,
        "matching W=4 expansion after format.json verification did not succeed",
    )?;
    checks.evidence(json!({
        "format_json_width_authority": true,
        "on_disk_width": 4,
        "rejected_candidate_width": 8,
        "accepted_candidate_width": 4,
    }));
    Ok(())
}

async fn direct_and_file_staged_hot_expand(
    seed: u64,
    checks: &mut Checks<'_>,
    log: &FingerprintLog,
) -> Result<(), GateError> {
    let base = spec(0, 2, 2, Some(4), Some(2));
    let addition = base.on_new_hosts(1);
    let target = append(&initial(base), addition);

    // 1. Direct API / Console submit from old `rustfs-startup.json`:
    //    - Must fail closed and roll back staged files if ANY node fails persistence.
    //    - Must atomically persist + fsync + re-read `rustfs-startup.json` on EVERY node before success.
    //    - Must preserve existing host PIDs and survive restart without config rewrite.
    let mut direct = Deployment::start(initial(base), seed, log.clone()).await?;
    let baseline = direct
        .put(0, "n1", "direct-before", b"old-config-payload")
        .await?;
    let before_pids = direct.processes.clone();
    let before_configs = config_reads(&direct);

    // Inject persistence failure on the 3rd target host (a joining node) during stage write.
    let failed = direct
        .hot_expand_direct(target.clone(), Commit::FailPeerStageWrite(2))
        .await;
    require(
        failed == Err(GateError::Persistence)
            && direct.config == initial(base)
            && direct.pools.len() == 1
            && direct.topology_generation == 1
            && direct.processes == before_pids
            && config_reads(&direct) == before_configs,
        "direct hot-expand did not fail closed on peer persistence failure",
    )?;
    // Verify staged `.pending` files were rolled back on every reachable host!
    for disk in direct.config_disks.values() {
        require(
            disk.read_durable_file_sync(CONFIG_STAGE).is_none(),
            "direct hot-expand left uncleaned staged config file after rollback",
        )?;
    }

    // Now succeed via direct API submit from the old config.
    let outcome = direct
        .hot_expand_direct(target.clone(), Commit::Normal)
        .await?;
    require(
        outcome == ExpandOutcome::Committed { generation: 2 } && direct.pools.len() == 2,
        "direct hot-expand did not commit",
    )?;
    for (&host, &old_pid) in &before_pids {
        require(
            direct.processes[&host] == old_pid,
            "direct hot-expand changed existing host PID",
        )?;
    }
    // Verify every host (old + new) durably holds the updated `rustfs-startup.json`.
    let expected_doc = build_startup_config(&target, 4, 2, 2)?;
    for host in expected_doc.hosts() {
        let stored: NodeStartupConfig = read_durable(&direct.config_disks[&host], CONFIG)?;
        require(
            stored == expected_doc,
            format!("host {host} missing persisted rustfs-startup.json after direct hot-expand"),
        )?;
    }
    let after_new = direct
        .put(1, "n1", "direct-after", b"new-pool-payload")
        .await?;
    let direct = direct.restart()?;
    require(
        direct.config == target
            && direct.pools[&0]
                .cluster_for("direct-before")
                .get_object("n1", BUCKET, "direct-before")
                .await?
                == baseline
            && direct.pools[&1]
                .cluster_for("direct-after")
                .get_object("n1", BUCKET, "direct-after")
                .await?
                == after_new,
        "direct hot-expand did not survive full restart from persisted rustfs-startup.json",
    )?;

    // 2. File-staged hot expansion:
    //    - Rejects when any node's staged file is missing, stale, or drifted.
    //    - Succeeds cleanly once all nodes stage identical valid config, preserving PIDs.
    let mut staged = Deployment::start(initial(base), seed.wrapping_add(1), log.clone()).await?;
    let staged_baseline = staged
        .put(0, "n1", "staged-before", b"staged-baseline")
        .await?;
    let staged_pids = staged.processes.clone();
    let staged_before_configs = config_reads(&staged);
    let next_doc = build_startup_config(&target, 4, 2, 2)?;
    let target_hosts: Vec<usize> = next_doc.hosts().into_iter().collect();

    // Case 2a: Missing staged file on one host.
    for &host in &target_hosts[..target_hosts.len() - 1] {
        staged.stage_file_on_host(host, &next_doc).await?;
    }
    let missing_res = staged.hot_expand_file_staged(target.clone()).await;
    require(
        matches!(missing_res, Err(GateError::StagedConfig(_)))
            && staged.config == initial(base)
            && staged.pools.len() == 1
            && staged.topology_generation == 1,
        format!("file-staged expand accepted missing staged file: {missing_res:?}"),
    )?;

    // Case 2b: Stale staged file (old config / old generation) on last host.
    let old_doc = build_startup_config(&initial(base), 4, 2, 1)?;
    staged
        .stage_file_on_host(*target_hosts.last().unwrap(), &old_doc)
        .await?;
    let stale_res = staged.hot_expand_file_staged(target.clone()).await;
    require(
        matches!(stale_res, Err(GateError::StagedConfig(_)))
            && staged.config == initial(base)
            && staged.pools.len() == 1,
        format!("file-staged expand accepted stale staged file: {stale_res:?}"),
    )?;

    // Case 2c: Drifted staged file (identical volume lists, drifted EC parity) on last host.
    let mut drifted_doc = next_doc.clone();
    drifted_doc.standard_parity = 1;
    staged
        .stage_file_on_host(*target_hosts.last().unwrap(), &drifted_doc)
        .await?;
    let drifted_res = staged.hot_expand_file_staged(target.clone()).await;
    require(
        drifted_res == Err(GateError::Drift)
            && staged.config == initial(base)
            && staged.pools.len() == 1,
        format!("file-staged expand accepted drifted staged file: {drifted_res:?}"),
    )?;
    // Active `rustfs-startup.json` on existing hosts must remain untouched after rejections.
    for (&host, expected_bytes) in &staged_before_configs {
        require(
            staged.config_disks[&host].read_durable_file_sync(CONFIG) == *expected_bytes,
            "rejected file-staged hot expand mutated active rustfs-startup.json",
        )?;
    }

    // Case 2d: All nodes stage matching valid config -> succeeds with preserved PIDs.
    staged.clear_staged_files().await;
    for &host in &target_hosts {
        staged.stage_file_on_host(host, &next_doc).await?;
    }
    let staged_ok = staged.hot_expand_file_staged(target.clone()).await?;
    require(
        staged_ok == ExpandOutcome::Committed { generation: 2 } && staged.pools.len() == 2,
        "valid file-staged hot expand failed",
    )?;
    for (&host, &old_pid) in &staged_pids {
        require(
            staged.processes[&host] == old_pid,
            "file-staged hot expand changed existing host PID",
        )?;
    }
    let staged = staged.restart()?;
    require(
        staged.config == target
            && staged.pools.len() == 2
            && staged.pools[&0]
                .cluster_for("staged-before")
                .get_object("n1", BUCKET, "staged-before")
                .await?
                == staged_baseline,
        "file-staged hot expand did not survive restart",
    )?;

    checks.evidence(json!({
        "hot_modes": ["direct-api-submit", "file-staged"],
        "rollback_verified": true,
        "staged_rejections": ["missing", "stale", "drifted"],
    }));
    Ok(())
}

async fn persistence_faults(
    seed: u64,
    checks: &mut Checks<'_>,
    log: &FingerprintLog,
) -> Result<(), GateError> {
    let base = spec(0, 2, 2, Some(4), Some(2));
    let target = append(&initial(base), base.on_new_hosts(1));
    let mut live = Deployment::start(initial(base), seed, log.clone()).await?;
    let saved = live.put(0, "n1", "before-failure", b"original").await?;
    let before = config_reads(&live);
    let disk = live.config_disks[&(base.first_host + 1)].clone();

    disk.set_offline(true);
    let offline = live.hot_expand_direct(target.clone(), Commit::Normal).await;
    disk.set_offline(false);
    require(
        offline == Err(GateError::Persistence),
        "offline config peer was not a failed publish",
    )?;
    let live_configs: BTreeMap<_, _> = config_reads(&live)
        .into_iter()
        .filter(|(_, value)| value.is_some())
        .collect();
    require(
        live_configs == before && live.pools.len() == 1,
        "offline config peer changed committed topology",
    )?;
    disk.set_capacity_bytes(Some(0));
    let no_space = live.hot_expand_direct(target.clone(), Commit::Normal).await;
    disk.set_capacity_bytes(None);
    require(
        no_space == Err(GateError::Persistence),
        "ENOSPC was not a failed publish",
    )?;

    let interrupted = live
        .hot_expand_direct(target.clone(), Commit::PowerLossBeforeRename)
        .await;
    require(
        interrupted == Err(GateError::Persistence),
        "no interruption before config publish",
    )?;
    let mut live = live.restart()?;
    require(
        live.config == initial(base)
            && live.pools.len() == 1
            && live.pools[&0]
                .cluster_for("before-failure")
                .get_object("n1", BUCKET, "before-failure")
                .await?
                == saved,
        "reboot exposed partial config or lost data",
    )?;
    let partial_publish = live
        .hot_expand_direct(target.clone(), Commit::PowerLossAfterFirstRename)
        .await;
    require(
        partial_publish == Err(GateError::Persistence)
            && live.config == initial(base)
            && live.read_startup_config() == Err(GateError::Drift)
            && live.pools.len() == 1,
        "partial publish enabled new writes or claimed a converged restart",
    )?;
    live.hot_expand_direct(target.clone(), Commit::Normal)
        .await?;
    let live = live.restart()?;
    require(
        live.config == target && live.pools.len() == 2,
        "retry did not commit exactly once",
    )?;
    checks.evidence(json!({"persistence_faults": ["peer-offline", "ENOSPC", "power-loss-before-rename", "power-loss-after-first-rename"], "retry_pools": live.pools.len()}));
    Ok(())
}

async fn crash_partial_commit_and_retry(
    seed: u64,
    checks: &mut Checks<'_>,
    log: &FingerprintLog,
) -> Result<(), GateError> {
    let base = spec(0, 2, 2, Some(4), Some(2));
    let addition = base.on_new_hosts(1);
    let target = append(&initial(base), addition);

    // 1. Coordinator crash / partial peer commit + retry convergence:
    //    Old pool's `format.json` (deployment_id, pool_uuid, disk UUIDs, set_members)
    //    and durable disk hashes MUST remain bit-for-bit identical, and retry converges
    //    to the single committed topology with zero duplicate pool append.
    let mut live = Deployment::start(initial(base), seed, log.clone()).await?;
    let baseline = live
        .put(0, "n1", "pre-crash-key", b"survives-partial-commit")
        .await?;
    let pool0_formats_before = live.pools[&0].snapshot_formats()?;
    let pool0_hashes_before: Vec<_> = live.pools[&0]
        .sets
        .iter()
        .map(SimCluster::all_durable_state_hash)
        .collect();
    let coord_host = base.first_host;
    let coord_pid_before = live.processes[&coord_host];

    let crash_res = live
        .hot_expand_direct(target.clone(), Commit::CoordinatorCrashPartialPeers)
        .await;
    require(
        crash_res == Err(GateError::Persistence)
            && live.config == initial(base)
            && live.pools.len() == 1
            && live.topology_generation == 1
            && live.read_startup_config() == Err(GateError::Drift)
            && live.processes[&coord_host].pid != coord_pid_before.pid,
        "coordinator crash partial peer commit did not leave detectable partial durable state",
    )?;

    // Submitting a *different* target during a partial commit MUST fail closed with Drift!
    let conflicting_target = append(&initial(base), spec(1, 1, 4, Some(4), Some(2)));
    let conflict_retry = live
        .hot_expand_direct(conflicting_target, Commit::Normal)
        .await;
    require(
        conflict_retry == Err(GateError::Drift) && live.pools.len() == 1,
        format!("different target during partial commit was not rejected: {conflict_retry:?}"),
    )?;

    // Retry the exact same target -> converges to the single committed topology at gen=2!
    let converged = live
        .hot_expand_direct(target.clone(), Commit::Normal)
        .await?;
    require(
        converged == ExpandOutcome::Committed { generation: 2 }
            && live.config == target
            && live.pools.len() == 2
            && live.topology_generation == 2,
        format!("retry after coordinator crash failed to converge cleanly: {converged:?}"),
    )?;
    // Verify Pool 0's `format.json` UUIDs/sets and durable hashes were NOT altered!
    let pool0_formats_after = live.pools[&0].snapshot_formats()?;
    let pool0_hashes_after: Vec<_> = live.pools[&0]
        .sets
        .iter()
        .map(SimCluster::all_durable_state_hash)
        .collect();
    require(
        pool0_formats_before == pool0_formats_after && pool0_hashes_before == pool0_hashes_after,
        "coordinator crash retry altered Pool 0 format.json UUIDs/sets or disk state",
    )?;
    let after_write = live
        .put(1, "n1", "post-converge", b"new-pool-after-retry")
        .await?;
    let live = live.restart()?;
    require(
        live.config == target
            && live.pools.len() == 2
            && live.topology_generation == 2
            && live.pools[&0]
                .cluster_for("pre-crash-key")
                .get_object("n1", BUCKET, "pre-crash-key")
                .await?
                == baseline
            && live.pools[&1]
                .cluster_for("post-converge")
                .get_object("n1", BUCKET, "post-converge")
                .await?
                == after_write,
        "converged partial commit did not survive restart",
    )?;

    // 2. Lost-response retry idempotency:
    //    Commit succeeds durably & cuts over, reply drops -> retrying `hot_expand(target)`
    //    converges cleanly with `AlreadyConverged` instead of `NotAppend` or duplicate pool!
    let mut idemp = Deployment::start(initial(base), seed.wrapping_add(7), log.clone()).await?;
    let lost = idemp
        .hot_expand_direct(target.clone(), Commit::LostResponseAfterPublish)
        .await;
    require(
        lost == Err(GateError::ReplyLost)
            && idemp.config == target
            && idemp.pools.len() == 2
            && idemp.topology_generation == 2,
        format!("lost-response fault did not simulate post-commit reply loss: {lost:?}"),
    )?;
    let pids_after_commit = idemp.processes.clone();
    let formats_after_commit = idemp.pools[&0].snapshot_formats()?;
    // Retry #1 and Retry #2 must both converge idempotently!
    for attempt in 1..=2 {
        let retry = idemp
            .hot_expand_direct(target.clone(), Commit::Normal)
            .await?;
        require(
            retry == ExpandOutcome::AlreadyConverged { generation: 2 }
                && idemp.config == target
                && idemp.pools.len() == 2
                && idemp.topology_generation == 2
                && idemp.processes == pids_after_commit
                && idemp.pools[&0].snapshot_formats()? == formats_after_commit,
            format!("lost-response retry #{attempt} did not converge idempotently: {retry:?}"),
        )?;
    }
    // Non-matching non-append target must STILL be rejected with `NotAppend`.
    let bad_shrink = initial(base);
    require(
        idemp.hot_expand_direct(bad_shrink, Commit::Normal).await == Err(GateError::NotAppend),
        "idempotent retry relaxed NotAppend rejection for non-matching targets",
    )?;

    checks.evidence(json!({
        "partial_peer_commit_converged": true,
        "pool0_format_uuids_preserved": true,
        "lost_response_retry_idempotent": true,
        "final_generation": idemp.topology_generation,
    }));
    Ok(())
}

async fn generation_fencing(
    seed: u64,
    checks: &mut Checks<'_>,
    log: &FingerprintLog,
) -> Result<(), GateError> {
    let base = spec(0, 2, 2, Some(4), Some(2));
    let target = append(&initial(base), base.on_new_hosts(1));
    let mut live = Deployment::start(initial(base), seed, log.clone()).await?;
    let host0 = base.first_host;
    let host1 = base.first_host + 1;

    // Concurrent writes racing directly against hot cutover across a generation barrier:
    // - `gen1_inflight` executes under a shared generation-1 read fence.
    // - `cutover_barrier` acquires the exclusive generation write lock (draining all gen-1
    //   writers before advancing cluster_gen 1 -> 2, verifying active_write_generations is empty).
    // - `stale_after_cutover` attempts a gen-1 write after cutover -> fenced with GenerationMismatch.
    let fence = Arc::new(tokio::sync::RwLock::new(1u64));
    let active_gens = live.active_write_generations.clone();
    let conflict_counter = live.conflicting_gen_writes.clone();
    let p0_set = live.pools[&0].cluster_for("gen1-race");
    let cutover_saw_empty = Arc::new(Mutex::new(false));

    let f_w1 = fence.clone();
    let ag_w1 = active_gens.clone();
    let cc_w1 = conflict_counter.clone();
    let writer_gen1 = async move {
        let gen_guard = f_w1.read().await;
        if *gen_guard != 1 {
            return Err(GateError::GenerationMismatch {
                expected: *gen_guard,
                actual: 1,
            });
        }
        let _wguard = {
            let mut active = ag_w1.lock().expect("active_write_generations poisoned");
            if active.keys().any(|&g| g != 1) {
                *cc_w1.lock().expect("conflicting_gen_writes poisoned") += 1;
            }
            *active.entry(1).or_insert(0) += 1;
            WriteGenGuard {
                active: ag_w1.clone(),
                generation: 1,
            }
        };
        tokio::task::yield_now().await;
        p0_set
            .put_object(
                "n1",
                BUCKET,
                "gen1-race",
                b"inflight-before-cutover",
                PutConditions::default(),
            )
            .await?;
        Ok::<GetResult, GateError>(p0_set.get_object("n1", BUCKET, "gen1-race").await?)
    };

    let f_cut = fence.clone();
    let ag_cut = active_gens.clone();
    let empty_flag = cutover_saw_empty.clone();
    let cutover_barrier = async move {
        let mut gen_write = f_cut.write().await;
        let active_empty = ag_cut
            .lock()
            .expect("active_write_generations poisoned")
            .is_empty();
        *empty_flag.lock().expect("empty_flag poisoned") = active_empty;
        *gen_write = 2;
    };

    let f_stale = fence.clone();
    let stale_racer = async move {
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        let gen_guard = f_stale.read().await;
        if *gen_guard != 1 {
            return Err(GateError::GenerationMismatch {
                expected: *gen_guard,
                actual: 1,
            });
        }
        Ok(())
    };

    let (r_gen1, (), r_stale_race) =
        tokio::join!(biased; writer_gen1, cutover_barrier, stale_racer);
    let ack_race = r_gen1?;
    require(
        *cutover_saw_empty.lock().expect("empty_flag poisoned"),
        "cutover advanced generation while old-generation writes were still active",
    )?;
    require(
        r_stale_race
            == Err(GateError::GenerationMismatch {
                expected: 2,
                actual: 1,
            }),
        format!("concurrent stale-gen writer racing cutover was not fenced: {r_stale_race:?}"),
    )?;

    // Concurrent writes on generation 1 before real hot_expand_direct cutover:
    let (w1, w2) = tokio::join!(
        biased;
        live.put_fenced(0, host0, "n1", "gen1-a", b"gen1-payload-a", 1),
        live.put_fenced(0, host1, "n2", "gen1-b", b"gen1-payload-b", 1),
    );
    let ack_a = w1?;
    let ack_b = w2?;

    // Cutover to generation 2.
    let outcome = live
        .hot_expand_direct(target.clone(), Commit::Normal)
        .await?;
    require(
        outcome == ExpandOutcome::Committed { generation: 2 }
            && live.topology_generation == 2
            && live.node_generations.values().all(|&g| g == 2),
        "hot cutover did not converge every node to generation 2",
    )?;

    // Concurrent post-cutover race: a stale generation-1 writer vs a fresh generation-2 writer.
    // The stale generation-1 writer MUST be fenced immediately and NEVER overlap with gen-2!
    let (stale, fresh) = tokio::join!(
        biased;
        live.put_fenced(0, host0, "n1", "stale-gen1-blocked", b"stale", 1),
        live.put_fenced(1, target[1].spec.first_host, "n1", "gen2-ok", b"fresh-gen2", 2),
    );
    require(
        stale
            == Err(GateError::GenerationMismatch {
                expected: 2,
                actual: 1,
            }),
        format!("stale generation-1 write was not fenced after cutover: {stale:?}"),
    )?;
    let ack_fresh = fresh?;
    require(
        matches!(
            live.pools[&0]
                .cluster_for("stale-gen1-blocked")
                .get_object("n1", BUCKET, "stale-gen1-blocked")
                .await,
            Err(StoreError::NotFound(_))
        ),
        "fenced stale-generation write mutated storage",
    )?;

    // Simulate a lagging peer still stuck at generation 1 while cluster committed generation 2:
    // Any write routed through that lagging peer MUST fail closed until peer catches up.
    live.node_generations.insert(host1, 1);
    let lagging = live
        .put_fenced(0, host1, "n2", "lagging-node-blocked", b"lagging", 2)
        .await;
    require(
        lagging
            == Err(GateError::GenerationMismatch {
                expected: 2,
                actual: 1,
            }),
        format!("lagging node write was not fenced: {lagging:?}"),
    )?;
    // Once lagging peer syncs to generation 2, writes succeed cleanly.
    live.node_generations.insert(host1, 2);
    let ack_synced = live
        .put_fenced(0, host1, "n2", "synced-gen2", b"synced-payload", 2)
        .await?;

    let conflicts = *live
        .conflicting_gen_writes
        .lock()
        .expect("conflicting_gen_writes poisoned");
    checks.probes.always(
        "pool_expansion_gates.zero_conflicting_generation_writes",
        conflicts == 0,
        json!({"conflicts": conflicts, "generation": live.topology_generation}),
    );
    require(
        conflicts == 0,
        format!("detected {conflicts} conflicting-generation concurrent writes"),
    )?;

    let mut expected = BTreeMap::new();
    expected.insert("gen1-race".into(), (0, ack_race));
    expected.insert("gen1-a".into(), (0, ack_a));
    expected.insert("gen1-b".into(), (0, ack_b));
    expected.insert("gen2-ok".into(), (1, ack_fresh));
    expected.insert("synced-gen2".into(), (0, ack_synced));
    inspect(&live, &expected).await?;

    checks.evidence(json!({
        "generation_fencing": true,
        "stale_client_fenced": true,
        "lagging_peer_fenced": true,
        "conflicting_gen_writes": conflicts,
    }));
    Ok(())
}

async fn runtime_only_config(seed: u64, log: &FingerprintLog) -> Result<(), GateError> {
    let base = spec(0, 1, 4, None, None);
    let mut live = Deployment::start(initial(base), seed, log.clone()).await?;
    let target = append(&live.config, base.on_new_hosts(1));
    let old = live
        .put(0, "n1", "before-inline-only", b"on-disk baseline")
        .await?;
    // Negative control: inject an incorrect in-memory publication that
    // bypasses durable per-node `rustfs-startup.json` persistence.
    live.provision_missing_pools(&target, live.effective_width, live.effective_parity)
        .await?;
    live.config = target;
    require(
        live.pools.len() == 2 && live.read_startup_config()?.pools == initial(base),
        "the injected runtime and startup config did not diverge",
    )?;
    let live = live.restart()?;
    require(
        live.pools.len() == 1
            && live.config == initial(base)
            && live.pools[&0]
                .cluster_for("before-inline-only")
                .get_object("n1", BUCKET, "before-inline-only")
                .await?
                == old,
        "runtime-only change survived a restart without durable config",
    )
}

async fn inherited_parity(
    seed: u64,
    checks: &mut Checks<'_>,
    log: &FingerprintLog,
) -> Result<(), GateError> {
    // Test uniform-width cluster parity inheritance (including explicit non-default EC:2
    // on both `3x2 + 3x2` W=6 and flagship `4x4 + 4x8` W=16) across expansion, Pool 0
    // retirement, and restart so surviving Pool 1 never reverts to default parity.
    for (label, first, joining, width, expected_parity) in [
        (
            "3x2-explicit-ec2",
            spec(0, 3, 2, Some(6), Some(2)),
            spec(1, 3, 2, Some(6), None),
            6,
            2,
        ),
        (
            "4x4-to-4x8-explicit-ec2",
            spec(0, 4, 4, Some(16), Some(2)),
            spec(1, 4, 8, Some(16), None),
            16,
            2,
        ),
    ] {
        let mut hot = Deployment::start(initial(first), seed, log.clone()).await?;
        let target = append(&hot.config, joining);
        let cold = Deployment::start(initial(first), seed, log.clone())
            .await?
            .cold_expand(target.clone())
            .await?;
        hot.hot_expand_direct(target.clone(), Commit::Normal)
            .await?;
        let hot = hot.restart()?;
        for cluster in [&hot, &cold] {
            require(
                cluster.config == target
                    && cluster.effective_width == width
                    && cluster.effective_parity == expected_parity
                    && cluster.pools[&1].sets[0].topology.parity_shards == expected_parity
                    && cluster.pools[&1].sets[0].topology.total_drives == width,
                format!("{label}: joining pool replaced cluster parity with its own default"),
            )?;
        }
        retire_inherited_parity(hot, width, expected_parity).await?;
        retire_inherited_parity(cold, width, expected_parity).await?;
        checks.evidence(json!({
            "inherited_parity_case": label,
            "uniform_width": width,
            "effective_cluster_parity": expected_parity,
            "retired_pool0_parity": expected_parity,
        }));
    }
    Ok(())
}

async fn retire_inherited_parity(
    mut cluster: Deployment,
    width: usize,
    expected_parity: usize,
) -> Result<(), GateError> {
    cluster
        .change_state(0, State::Active, State::Draining)
        .await?;
    cluster
        .change_state(0, State::Draining, State::Complete)
        .await?;
    let retired = cluster.drop_pool(0).await?;
    retired.set_all_disks_offline(true);
    let cluster = cluster.restart()?;
    require(
        cluster.config.len() == 1
            && cluster.config[0].spec.id == 1
            && cluster.config[0].spec.standard_parity == Some(expected_parity)
            && cluster.effective_parity == expected_parity
            && cluster.pools[&1].sets[0].topology.parity_shards == expected_parity
            && cluster.pools[&1].sets[0].topology.total_drives == width,
        "retirement dropped the inherited cluster parity",
    )
}

/// Verifies per-node config/EC/W/set-membership/pool-order drift EVEN WHEN ALL NODES
/// SHARE IDENTICAL VOLUME LISTS — in BOTH hot preflight (direct + file-staged) AND
/// cold startup + cold restart!
async fn identical_volumes_config_drift(
    seed: u64,
    checks: &mut Checks<'_>,
    log: &FingerprintLog,
) -> Result<(), GateError> {
    let base_p0 = spec(0, 2, 4, Some(4), Some(2)); // 2x4 = 8 drives, W=4 (2 sets), EC:2
    let base_p1 = spec(1, 2, 4, Some(4), Some(2)); // 2x4 = 8 drives, W=4 (2 sets), EC:2
    let two_pool_cfg = append(&initial(base_p0), base_p1);
    let good_doc = build_startup_config(&two_pool_cfg, 4, 2, 2)?;
    let all_hosts: Vec<usize> = good_doc.hosts().into_iter().collect();
    let victim_host = *all_hosts.last().unwrap();

    // Build 4 drifted variants that all keep IDENTICAL volume endpoints!
    // 1. EC `M` (`standard_parity`) drift:
    let mut drift_ec = good_doc.clone();
    drift_ec.standard_parity = 1;
    drift_ec.pools[0].spec.standard_parity = Some(1);
    drift_ec.pools[1].spec.standard_parity = Some(1);

    // 2. `drives_per_set` (`W`) drift (same 2x4 = 8 drives per pool, W=8 instead of W=4!):
    let mut drift_w_pools = two_pool_cfg.clone();
    drift_w_pools[0].spec.width = Some(8);
    drift_w_pools[1].spec.width = Some(8);
    let drift_w = build_startup_config(&drift_w_pools, 8, 2, 2)?;

    // 3. Set membership drift (identical volume lists, same W=4 and M=2, swapped drives across sets!):
    let mut drift_set = good_doc.clone();
    let sets_p0 = drift_set.set_memberships.get_mut(&0).unwrap();
    let a = sets_p0[0][0];
    let b = sets_p0[1][0];
    sets_p0[0][0] = b;
    sets_p0[1][0] = a;

    // 4. Pool order drift (exact same volume endpoints across pools, order swapped [Pool 1, Pool 0]):
    let mut drift_order = good_doc.clone();
    drift_order.pools.reverse();

    for (kind, drifted_doc, same_ordered_list) in [
        ("standard_parity_ec_drift", drift_ec, true),
        ("drives_per_set_width_drift", drift_w, true),
        ("set_membership_drift", drift_set, true),
        ("pool_order_drift", drift_order, false),
    ] {
        // Prove volume lists are genuinely identical!
        require(
            good_doc.all_volume_endpoints() == drifted_doc.all_volume_endpoints(),
            format!("{kind}: test fixture volume endpoint sets were not identical"),
        )?;
        if same_ordered_list {
            require(
                good_doc.ordered_volume_lists() == drifted_doc.ordered_volume_lists(),
                format!("{kind}: test fixture ordered volume lists were not identical"),
            )?;
        }

        // A. Cold startup rejection when 1 node has the drifted config:
        let mut per_node = BTreeMap::new();
        for &h in &all_hosts {
            per_node.insert(
                h,
                if h == victim_host {
                    drifted_doc.clone()
                } else {
                    good_doc.clone()
                },
            );
        }
        let cold_start = Deployment::start_from_per_node_configs(per_node, seed, log.clone()).await;
        require(
            matches!(cold_start, Err(GateError::Drift)),
            format!("{kind}: cold startup did not reject drifted node with identical volumes"),
        )?;

        // B. Cold restart rejection when 1 node's durable `rustfs-startup.json` drifted:
        let restart_cluster = Deployment::start(two_pool_cfg.clone(), seed, log.clone()).await?;
        let victim_bytes = Bytes::from(serde_json::to_vec(&drifted_doc).unwrap());
        write_durable(
            &restart_cluster.config_disks[&victim_host],
            CONFIG,
            victim_bytes,
        )
        .await?;
        require(
            matches!(restart_cluster.restart(), Err(GateError::Drift)),
            format!("{kind}: cold restart did not reject drifted node with identical volumes"),
        )?;

        // C. Hot preflight (file-staged) rejection BEFORE cutover:
        let mut hot_staged = Deployment::start(initial(base_p0), seed, log.clone()).await?;
        let baseline = hot_staged.put(0, "n1", "drift-guard", b"untouched").await?;
        let pids_before = hot_staged.processes.clone();
        for &h in &all_hosts {
            let doc = if h == victim_host {
                &drifted_doc
            } else {
                &good_doc
            };
            hot_staged.stage_file_on_host(h, doc).await?;
        }
        let staged_res = hot_staged
            .hot_expand_file_staged(two_pool_cfg.clone())
            .await;
        require(
            staged_res == Err(GateError::Drift)
                && hot_staged.config == initial(base_p0)
                && hot_staged.pools.len() == 1
                && hot_staged.topology_generation == 1
                && hot_staged.processes == pids_before
                && hot_staged.pools[&0]
                    .cluster_for("drift-guard")
                    .get_object("n1", BUCKET, "drift-guard")
                    .await?
                    == baseline,
            format!(
                "{kind}: file-staged hot preflight did not reject drifted node: {staged_res:?}"
            ),
        )?;

        // D. Hot preflight (direct API submit) rejection when an existing peer's config drifted:
        let mut hot_direct = Deployment::start(two_pool_cfg.clone(), seed, log.clone()).await?;
        let addition_p2 = spec(2, 2, 4, Some(4), Some(2));
        let target_p2 = append(&two_pool_cfg, addition_p2);
        let direct_victim_bytes = Bytes::from(serde_json::to_vec(&drifted_doc).unwrap());
        write_durable(
            &hot_direct.config_disks[&victim_host],
            CONFIG,
            direct_victim_bytes,
        )
        .await?;
        let direct_res = hot_direct
            .hot_expand_direct(target_p2, Commit::Normal)
            .await;
        require(
            direct_res == Err(GateError::Drift)
                && hot_direct.config == two_pool_cfg
                && hot_direct.pools.len() == 2,
            format!(
                "{kind}: direct hot preflight did not reject drifted existing peer: {direct_res:?}"
            ),
        )?;

        checks.evidence(json!({
            "identical_volumes_drift": kind,
            "paths_rejected": ["cold_startup", "cold_restart", "hot_file_staged", "hot_direct_preflight"],
        }));
    }
    Ok(())
}

async fn drift(seed: u64, peer: bool, log: &FingerprintLog) -> Result<(), GateError> {
    let base = spec(0, 2, 2, Some(4), Some(2));
    let target = append(&initial(base), base.on_new_hosts(1));
    let mut live = Deployment::start(initial(base), seed, log.clone()).await?;
    live.hot_expand_direct(target, Commit::Normal).await?;
    if peer {
        let disk = &live.config_disks[&(base.first_host + 1)];
        let stale_doc = build_startup_config(&initial(base), 4, 2, 1)?;
        write_durable(disk, CONFIG, serde_json::to_vec(&stale_doc).unwrap().into()).await?;
    } else {
        // Format belongs to one disk slot. Swapping it with another good format
        // must fail closed even if every startup config still agrees.
        let node = &live.pools[&0].sets[0].nodes["n1"];
        let wrong = node.disks[1]
            .read_durable_file_sync(FORMAT)
            .ok_or(GateError::Drift)?;
        write_durable(&node.disks[0], FORMAT, wrong).await?;
    }
    require(
        matches!(live.restart(), Err(GateError::Drift)),
        "restart did not reject inconsistent durable media",
    )
}

async fn rolling_and_full_restart(
    seed: u64,
    checks: &mut Checks<'_>,
    log: &FingerprintLog,
) -> Result<(), GateError> {
    // Exercise both `3x2 + 3x2` and flagship varied-shape `4x4 + 4x8` (W=16, EC:4).
    for (label, base, addition) in [
        (
            "3x2-plus-3x2",
            spec(0, 3, 2, None, None),
            spec(1, 3, 2, None, None),
        ),
        (
            "4x4-plus-4x8",
            spec(0, 4, 4, None, None),
            spec(1, 4, 8, None, None),
        ),
    ] {
        let mut live = Deployment::start(initial(base), seed, log.clone()).await?;
        let mut expected = seed_objects(&live, seed).await?;
        let pids_before_hot = live.processes.clone();
        let target = append(&live.config, addition);

        // Hot expand preserves existing host PIDs & start_time_ms.
        live.hot_expand_direct(target.clone(), Commit::Normal)
            .await?;
        for (&host, &old_pid) in &pids_before_hot {
            require(
                live.processes[&host] == old_pid,
                format!("{label}: hot expand altered existing host {host} PID"),
            )?;
        }
        let new_ack = live
            .put(1, "n1", "pre-rolling-p1", b"before-rolling-restart")
            .await?;
        expected.insert("pre-rolling-p1".into(), (1, new_ack));

        // 1. Node-by-node rolling restart under live reads & writes (zero config rewrites!).
        live.rolling_restart_under_traffic(&mut expected, seed)
            .await?;
        let after_rolling = inspect(&live, &expected).await?;

        // 2. Simultaneous full stop restart reading ONLY durable `rustfs-startup.json`.
        let pids_before_full = live.processes.clone();
        let live = live.restart()?;
        for (&host, &old_pid) in &pids_before_full {
            let new_pid = live.processes[&host];
            require(
                new_pid.pid != old_pid.pid && new_pid.start_time_ms > old_pid.start_time_ms,
                format!("{label}: full stop restart did not change host {host} PID/start_time"),
            )?;
        }
        let after_full = inspect(&live, &expected).await?;
        require(
            live.config == target && after_rolling == after_full,
            format!("{label}: full stop restart inventory disagreed with rolling restart"),
        )?;

        checks.evidence(json!({
            "restart_lifecycle": label,
            "hosts_restarted": live.processes.len(),
            "objects_verified": after_full.len(),
        }));
    }
    Ok(())
}

async fn host_quorum(
    seed: u64,
    checks: &mut Checks<'_>,
    log: &FingerprintLog,
) -> Result<(), GateError> {
    for (nodes, parity, read, write) in [(2, 2, 2, 3), (3, 3, 3, 4)] {
        let base = spec(0, nodes, 2, None, None);
        let cluster = Deployment::start(initial(base), seed, log.clone()).await?;
        let original = cluster
            .put(0, "n1", "before-node-loss", b"committed")
            .await?;
        let set = &cluster.pools[&0].sets[0];
        let victim = format!("n{}", 2 + seed as usize % (nodes - 1));
        set.crash_node(&victim);
        let got = set.get_object("n1", BUCKET, "before-node-loss").await;
        let new = set
            .put_object(
                "n1",
                BUCKET,
                "during-node-loss",
                b"candidate",
                PutConditions::default(),
            )
            .await;
        require(
            set.topology.parity_shards == parity
                && set.topology.read_quorum == read
                && set.topology.write_quorum == write,
            "whole-host outage fixture disagrees with the set quorum",
        )?;
        if nodes == 2 {
            // The two surviving data shards meet the reconstruction threshold.
            // This model also requires three visible votes to certify the latest commit.
            require(
                matches!(&got, Ok(value) if value == &original)
                    || matches!(
                        got,
                        Err(StoreError::ReadQuorumNotMet {
                            healthy: 2,
                            required: 3
                        })
                    ),
                format!("2x2 GET returned incorrect data or error: {got:?}"),
            )?;
            require(
                matches!(
                    new,
                    Err(StoreError::LockUnavailable(_) | StoreError::WriteQuorumNotMet { .. })
                ),
                "2x2 awarded a write without quorum",
            )?;
            let direct = set
                .put_object_with_explicit_fence("n1", BUCKET, "during-node-loss", b"candidate", 100)
                .await;
            require(
                matches!(
                    direct,
                    Err(StoreError::WriteQuorumNotMet {
                        acked: 2,
                        required: 3
                    })
                ),
                "2x2 did not reject at the drive write quorum",
            )?;
        } else {
            require(
                got.as_ref() == Ok(&original),
                format!("3x2 lost reads at 4/6: {got:?}"),
            )?;
            require(new.is_ok(), format!("3x2 lost writes at 4/6: {new:?}"))?;
        }
        set.restart_node(&victim);
        set.clock.advance(Duration::from_secs(60));
        require(
            set.get_object("n1", BUCKET, "before-node-loss").await? == original,
            "host recovery changed a preexisting acknowledged version",
        )?;
        let visible = set.get_object("n1", BUCKET, "during-node-loss").await;
        require(
            if nodes == 2 {
                matches!(visible, Err(StoreError::NotFound(_)))
            } else {
                visible.is_ok_and(|got| got.payload == b"candidate")
            },
            "host recovery exposed an unacknowledged write or lost an acknowledged write",
        )?;
        checks.evidence(json!({"host_outage": victim, "nodes": nodes, "disks_per_node": 2, "standard_parity": parity, "read_quorum": read, "write_quorum": write, "read_accepted": got.is_ok(), "write_accepted": nodes == 3}));
    }
    Ok(())
}

/// Full rebalance model & scenario:
/// - Pre/during/post reads & writes across flagship `4x4` + `4x8` (W=16, EC:4)
/// - Conflict rejection against expand and decommission maintenance operations
/// - Mid-rebalance crash after target copy + restart + idempotent resume
/// - Full object & physical placement verification (including confirming moved keys reside only on Pool 1)
async fn rebalance_safety(
    seed: u64,
    checks: &mut Checks<'_>,
    log: &FingerprintLog,
) -> Result<(), GateError> {
    let base = spec(0, 4, 4, None, None); // 4x4: 1x16 W=16 EC:4
    let addition = spec(1, 4, 8, None, None); // 4x8: 2x16 W=16 EC:4
    let mut cluster = Deployment::start(initial(base), seed, log.clone()).await?;
    let mut expected = seed_objects(&cluster, seed).await?;
    let rng = SimRng::from_seed(seed).fork("rebalance-skew");
    let mut skewed_keys = Vec::new();
    for idx in 0..6 {
        let key = format!("skew-{idx}");
        let mut payload = vec![0u8; 640 + idx * 17];
        rng.fill_bytes(&mut payload);
        let ack = cluster.put(0, "n1", &key, &payload).await?;
        expected.insert(key.clone(), (0, ack));
        skewed_keys.push(key);
    }

    let target = append(&cluster.config, addition);
    cluster
        .hot_expand_direct(target.clone(), Commit::Normal)
        .await?;

    // Pre-rebalance reads & writes.
    require(
        cluster.pools[&0]
            .cluster_for("skew-0")
            .get_object("n1", BUCKET, "skew-0")
            .await?
            == expected["skew-0"].1,
        "pre-rebalance read failed",
    )?;
    let pre_p1 = cluster
        .put(1, "n1", "pre-rebalance-p1", b"target-pre-write")
        .await?;
    expected.insert("pre-rebalance-p1".into(), (1, pre_p1));

    // Plan moves of 4 skewed keys from Pool 0 -> Pool 1 to balance across pools.
    let to_move: Vec<String> = skewed_keys[..4].to_vec();
    cluster.start_rebalance(0, 1, to_move.clone()).await?;

    // Conflict rejection: cannot start hot_expand, decommission, or a second rebalance while Rebalancing!
    let extra_pool = append(&cluster.config, spec(2, 4, 4, None, None));
    require(
        matches!(
            cluster.hot_expand_direct(extra_pool, Commit::Normal).await,
            Err(GateError::Conflict(_))
        ),
        "hot_expand was not rejected during active rebalance",
    )?;
    require(
        matches!(
            cluster
                .change_state(0, State::Active, State::Draining)
                .await,
            Err(GateError::Conflict(_))
        ),
        "decommission was not rejected during active rebalance",
    )?;
    require(
        matches!(
            cluster.start_rebalance(0, 1, vec!["skew-5".into()]).await,
            Err(GateError::Conflict(_))
        ),
        "overlapping rebalance was not rejected",
    )?;

    // Move first key cleanly while serving concurrent live read & write.
    let k0 = &to_move[0];
    let live_read = cluster.pools[&0]
        .cluster_for("skew-5")
        .get_object("n1", BUCKET, "skew-5")
        .await?;
    require(
        live_read == expected["skew-5"].1,
        "during-rebalance live read failed",
    )?;
    let during_write = cluster
        .put(1, "n1", "during-rebalance-write", b"live-write-ok")
        .await?;
    expected.insert("during-rebalance-write".into(), (1, during_write));
    cluster.rebalance_key(k0, MoveFaultHook::None).await?;
    expected.get_mut(k0).unwrap().0 = 1;

    // Inject mid-rebalance interruption (crash after copying k1 to target, before source delete!).
    let k1 = &to_move[1];
    require(
        cluster
            .rebalance_key(k1, MoveFaultHook::CrashAfterTargetCopy)
            .await
            == Err(GateError::Persistence),
        "mid-rebalance crash after target copy did not interrupt cleanly",
    )?;
    let mut cluster = cluster.restart()?;
    require(
        cluster.maintenance == MaintenanceOp::Rebalancing,
        "restart forgot durable active rebalance state",
    )?;
    // Verify k1 exists safely on BOTH source and target after crash (zero data loss!).
    require(
        cluster.pools[&0]
            .cluster_for(k1)
            .get_object("n1", BUCKET, k1)
            .await?
            == expected[k1].1
            && cluster.pools[&1]
                .cluster_for(k1)
                .get_object("n1", BUCKET, k1)
                .await?
                == expected[k1].1,
        "mid-rebalance crash lost source or durable target copy",
    )?;

    // Idempotent resume from persisted `rebalance-state.json`!
    let pending = cluster.read_rebalance_record()?.pending_keys;
    require(
        pending == to_move[1..].to_vec(),
        format!("unexpected persisted rebalance pending list: {pending:?}"),
    )?;
    for key in pending {
        cluster.rebalance_key(&key, MoveFaultHook::None).await?;
        expected.get_mut(&key).unwrap().0 = 1;
    }
    cluster.finish_rebalance().await?;
    require(
        cluster.maintenance == MaintenanceOp::None,
        "finished rebalance did not clear maintenance lock",
    )?;

    // Post-rebalance reads & writes + full object & physical placement verification.
    let post_write = cluster
        .put(0, "n1", "post-rebalance-p0", b"post-rebalance-ok")
        .await?;
    expected.insert("post-rebalance-p0".into(), (0, post_write));
    let summary_before = inspect(&cluster, &expected).await?;
    for key in &to_move {
        require(
            matches!(
                cluster.pools[&0]
                    .cluster_for(key)
                    .get_object("n1", BUCKET, key)
                    .await,
                Err(StoreError::NotFound(_))
            ),
            format!("rebalanced key {key} still present on source Pool 0"),
        )?;
        require(
            cluster.pools[&1]
                .cluster_for(key)
                .get_object("n1", BUCKET, key)
                .await?
                == expected[key].1,
            format!("rebalanced key {key} missing from target Pool 1"),
        )?;
    }

    // Full restart after rebalance confirms placement durability.
    let cluster = cluster.restart()?;
    let summary_after = inspect(&cluster, &expected).await?;
    require(
        summary_before == summary_after,
        "rebalanced inventory changed across restart",
    )?;
    checks.evidence(json!({
        "rebalance_moved_keys": to_move.len(),
        "mid_rebalance_crash_resumed": true,
        "maintenance_conflicts_rejected": ["hot_expand", "decommission", "rebalance"],
        "verified_objects": summary_after.len(),
    }));
    Ok(())
}

/// Adversarial decommission safety suite verifying:
/// - Post-quorum source version re-verification before deleting source
/// - Concurrent source overwrite race (abort cleanup, preserve newer version, drain newer version on retry)
/// - Concurrent source delete race (abort cleanup, clean up stale target copy, zero resurrection)
/// - Destination conflict rejection (source & destination preserved)
/// - Capacity insufficiency (`ENOSPC`) fail-closed + retry after space freed
/// - Incomplete drain rejection + unresolved entries blocking completion/drop
/// - Conflict rejection against expand & rebalance while draining
/// - Post-offline survivor read (Pool 0 disks explicitly taken offline) + restart
async fn decommission_safety(
    seed: u64,
    checks: &mut Checks<'_>,
    log: &FingerprintLog,
) -> Result<(), GateError> {
    let base = spec(0, 2, 2, Some(4), Some(2));
    let addition = base.on_new_hosts(1);
    let mut cluster = Deployment::start(initial(base), seed, log.clone()).await?;
    let mut expected = seed_objects(&cluster, seed).await?;
    let k_overwrite = cluster
        .put(0, "n1", "race-overwrite", b"v1-original")
        .await?;
    expected.insert("race-overwrite".into(), (0, k_overwrite));
    let k_delete = cluster
        .put(0, "n1", "race-delete", b"will-be-deleted")
        .await?;
    expected.insert("race-delete".into(), (0, k_delete));
    let k_conflict = cluster
        .put(0, "n1", "dest-conflict", b"source-version")
        .await?;
    expected.insert("dest-conflict".into(), (0, k_conflict));
    let k_enospc = cluster
        .put(0, "n1", "capacity-test", b"needs-target-space")
        .await?;
    expected.insert("capacity-test".into(), (0, k_enospc));

    let target = append(&cluster.config, addition);
    cluster
        .hot_expand_direct(target.clone(), Commit::Normal)
        .await?;

    // Enter Draining on Pool 0.
    cluster
        .change_state(0, State::Active, State::Draining)
        .await?;

    // 1. Conflict rejection against expand and rebalance while Pool 0 is draining.
    let extra = append(&cluster.config, spec(2, 2, 2, Some(4), Some(2)));
    require(
        matches!(
            cluster.hot_expand_direct(extra, Commit::Normal).await,
            Err(GateError::Conflict(_))
        ),
        "hot_expand was not rejected while pool is decommissioning",
    )?;
    require(
        matches!(
            cluster.start_rebalance(0, 1, vec!["old-0".into()]).await,
            Err(GateError::Conflict(_))
        ),
        "rebalance was not rejected while pool is decommissioning",
    )?;

    // 2. Concurrent source overwrite race AFTER target write-quorum verification & BEFORE source delete:
    //    `drain_key` MUST abort source cleanup so the newer source version is NEVER deleted!
    let newer_bytes = b"v2-concurrent-overwrite-must-survive".to_vec();
    let ow_res = cluster
        .drain_key(
            "race-overwrite",
            MoveFaultHook::ConcurrentSourceOverwrite(newer_bytes.clone()),
        )
        .await;
    require(
        matches!(ow_res, Err(GateError::SourceMutated(_))),
        format!("concurrent source overwrite was not detected before cleanup: {ow_res:?}"),
    )?;
    // Verify newer version is intact on source AND stale v1 copy was rolled back from target!
    let live_newer = cluster.pools[&0]
        .cluster_for("race-overwrite")
        .get_object("n1", BUCKET, "race-overwrite")
        .await?;
    require(
        live_newer.payload == newer_bytes && live_newer.generation == 2,
        "concurrent overwrite newer version was lost or corrupted on source",
    )?;
    require(
        matches!(
            cluster.pools[&1]
                .cluster_for("race-overwrite")
                .get_object("n1", BUCKET, "race-overwrite")
                .await,
            Err(StoreError::NotFound(_))
        ),
        "stale v1 copy was left behind on target after source overwrite abort",
    )?;
    expected.insert("race-overwrite".into(), (0, live_newer.clone()));
    // Retry drains the NEWER version cleanly to target!
    let drained_newer = cluster
        .drain_key("race-overwrite", MoveFaultHook::None)
        .await?;
    require(
        drained_newer == live_newer,
        "retry did not drain the newer version after overwrite abort",
    )?;
    expected.get_mut("race-overwrite").unwrap().0 = 1;

    // 3. Concurrent source delete race AFTER target write-quorum verification & BEFORE source delete:
    //    `drain_key` MUST abort AND clean up stale target copy so deleted key NEVER resurfaces!
    let del_res = cluster
        .drain_key("race-delete", MoveFaultHook::ConcurrentSourceDelete)
        .await;
    require(
        matches!(del_res, Err(GateError::SourceMutated(_))),
        format!("concurrent source delete was not detected before cleanup: {del_res:?}"),
    )?;
    require(
        matches!(
            cluster.pools[&0]
                .cluster_for("race-delete")
                .get_object("n1", BUCKET, "race-delete")
                .await,
            Err(StoreError::NotFound(_))
        ) && matches!(
            cluster.pools[&1]
                .cluster_for("race-delete")
                .get_object("n1", BUCKET, "race-delete")
                .await,
            Err(StoreError::NotFound(_))
        ),
        "concurrently deleted source key resurfaced on target pool",
    )?;
    expected.remove("race-delete");

    // 4. Destination conflict: different object already exists at same key on Pool 1.
    let existing_dest = cluster
        .put(1, "n1", "dest-conflict", b"independent-dest-version")
        .await?;
    let conflict_res = cluster
        .drain_key("dest-conflict", MoveFaultHook::None)
        .await;
    require(
        conflict_res == Err(GateError::DestinationConflict)
            && cluster.pools[&0]
                .cluster_for("dest-conflict")
                .get_object("n1", BUCKET, "dest-conflict")
                .await?
                == expected["dest-conflict"].1
            && cluster.pools[&1]
                .cluster_for("dest-conflict")
                .get_object("n1", BUCKET, "dest-conflict")
                .await?
                == existing_dest,
        format!("destination conflict did not fail closed safely: {conflict_res:?}"),
    )?;
    // Record as unresolved entry -> MUST block completion even if drained!
    cluster
        .unresolved_entries
        .entry(0)
        .or_default()
        .insert("dest-conflict".into());

    // 5. Capacity insufficiency (`ENOSPC`) on target pool drives:
    //    Test BOTH zero-capacity pre-flight rejection AND tight mid-copy ENOSPC inside `SimDiskIo`.
    let target_set = cluster.pools[&1].cluster_for("capacity-test");
    for env in target_set.nodes.values() {
        for disk in &env.disks {
            disk.set_capacity_bytes(Some(0));
        }
    }
    let cap_res = cluster
        .drain_key("capacity-test", MoveFaultHook::None)
        .await;
    require(
        cap_res == Err(GateError::InsufficientCapacity)
            && cluster.pools[&0]
                .cluster_for("capacity-test")
                .get_object("n1", BUCKET, "capacity-test")
                .await?
                == expected["capacity-test"].1,
        format!("zero-capacity insufficiency did not fail closed safely: {cap_res:?}"),
    )?;
    // Tight capacity: passes minimal shard pre-check (12 bytes) yet hits real `DiskError::NoSpace`
    // when staging shard + `xl.meta` on target drives!
    let used_plus_tight = target_set.nodes["n1"].disks[0]
        .read_durable_file_sync(FORMAT)
        .map_or(0, |b| b.len() as u64)
        + 32;
    for env in target_set.nodes.values() {
        for disk in &env.disks {
            disk.set_capacity_bytes(Some(used_plus_tight));
        }
    }
    let mid_cap_res = cluster
        .drain_key("capacity-test", MoveFaultHook::None)
        .await;
    for env in target_set.nodes.values() {
        for disk in &env.disks {
            disk.set_capacity_bytes(None);
        }
    }
    require(
        mid_cap_res == Err(GateError::InsufficientCapacity)
            && cluster.pools[&0]
                .cluster_for("capacity-test")
                .get_object("n1", BUCKET, "capacity-test")
                .await?
                == expected["capacity-test"].1,
        format!("mid-copy ENOSPC did not fail closed safely: {mid_cap_res:?}"),
    )?;
    // Retry succeeds once capacity is restored!
    cluster
        .drain_key("capacity-test", MoveFaultHook::None)
        .await?;
    expected.get_mut("capacity-test").unwrap().0 = 1;

    // 6. Incomplete drain check: Pool 0 still has `old-0`, `old-1`, `dest-conflict`.
    require(
        matches!(
            cluster
                .change_state(0, State::Draining, State::Complete)
                .await,
            Err(GateError::UnresolvedEntries(1))
        ),
        "unresolved entry did not block Draining -> Complete",
    )?;
    // Drain remaining normal objects (`old-0`, `old-1`) and resolve the conflict entry on Pool 0
    // (keeping `existing_dest` on Pool 1).
    for key in ["old-0", "old-1"] {
        cluster.drain_key(key, MoveFaultHook::None).await?;
        expected.get_mut(key).unwrap().0 = 1;
    }
    // Even after resolving source object deletion, unresolved entry tracker still blocks completion!
    cluster.pools[&0]
        .cluster_for("dest-conflict")
        .delete_object("n1", BUCKET, "dest-conflict")
        .await?;
    expected.insert("dest-conflict".into(), (1, existing_dest));
    require(
        matches!(
            cluster
                .change_state(0, State::Draining, State::Complete)
                .await,
            Err(GateError::UnresolvedEntries(1))
        ),
        "unresolved entry did not block completion when source pool emptied",
    )?;
    require(
        matches!(
            cluster.drop_pool(0).await,
            Err(GateError::UnresolvedEntries(1))
        ),
        "unresolved entry did not block drop_pool",
    )?;

    // Clear resolved entry -> completion and hot retirement succeed with preserved surviving PIDs!
    cluster.unresolved_entries.remove(&0);
    cluster
        .change_state(0, State::Draining, State::Complete)
        .await?;
    let surviving_pids_before: BTreeMap<_, _> = cluster
        .processes
        .iter()
        .filter(|&(&host, _)| addition.hosts().contains(&host))
        .map(|(&h, &p)| (h, p))
        .collect();
    let retired_pool0 = cluster.drop_pool(0).await?;
    for (&host, &old_pid) in &surviving_pids_before {
        require(
            cluster.processes[&host] == old_pid,
            "hot retirement changed surviving host PID",
        )?;
    }

    // 7. Post-offline survivor read + full restart:
    //    Explicitly take EVERY disk of retired Pool 0 offline, verify all objects readable
    //    from surviving Pool 1, then full restart and verify again!
    retired_pool0.set_all_disks_offline(true);
    let post_offline_write = cluster
        .put(1, "n1", "post-offline-survivor", b"survivor-writes-ok")
        .await?;
    expected.insert("post-offline-survivor".into(), (1, post_offline_write));
    let before_restart = inspect(&cluster, &expected).await?;
    let cluster = cluster.restart()?;
    require(
        cluster.config.len() == 1 && cluster.config[0].spec.id == 1 && cluster.pools.len() == 1,
        "restart did not keep retired Pool 0 removed",
    )?;
    let after_restart = inspect(&cluster, &expected).await?;
    require(
        before_restart == after_restart,
        "post-offline survivor inventory diverged across restart",
    )?;

    checks.evidence(json!({
        "decommission_hardened_guards": [
            "post_quorum_source_reverification",
            "concurrent_source_overwrite_abort",
            "concurrent_source_delete_abort_no_resurrection",
            "destination_conflict_fail_closed",
            "capacity_insufficiency_enospc",
            "incomplete_drain_guard",
            "unresolved_entries_guard",
            "conflict_with_expand_and_rebalance",
            "post_offline_survivor_read_and_restart",
        ],
        "surviving_objects": after_restart.len(),
    }));
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct ObjectSummary {
    key: String,
    pool: usize,
    set: usize,
    generation: u64,
    sha256: String,
    bytes: usize,
}

type Objects = BTreeMap<String, (usize, GetResult)>;

async fn inspect(
    cluster: &Deployment,
    expected: &Objects,
) -> Result<Vec<ObjectSummary>, GateError> {
    let mut observed = Vec::new();
    for entry in &cluster.config {
        let pool_id = entry.spec.id;
        let pool = &cluster.pools[&pool_id];
        pool.check_formats(
            &cluster.deployment_id,
            entry.spec,
            cluster.effective_width,
            cluster.effective_parity,
            cluster.seed,
        )?;
        for (set_id, set) in pool.sets.iter().enumerate() {
            let list = set.list_objects("n1", BUCKET).await?;
            let want: Vec<_> = expected
                .iter()
                .filter(|(key, (id, _))| {
                    *id == pool_id && set_index(key, pool.sets.len()) == set_id
                })
                .collect();
            require(
                list.iter()
                    .map(|item| item.key.as_str())
                    .eq(want.iter().map(|(key, _)| key.as_str())),
                format!("LIST mismatch in pool {pool_id} set {set_id}"),
            )?;
            for (item, (key, (_, ack))) in list.into_iter().zip(want) {
                let got = set.get_object("n1", BUCKET, key).await?;
                let head = set.head_object("n1", BUCKET, key).await?;
                let range = set
                    .get_object_range("n1", BUCKET, key, 1, ack.payload.len())
                    .await?;
                require(
                    got == *ack
                        && head.version_id == ack.version_id
                        && head.generation == ack.generation
                        && head.orig_len == ack.payload.len()
                        && head.payload_sha256 == ack.payload_sha256
                        && item.generation == ack.generation
                        && item.version_id == ack.version_id
                        && sha256_hex(&got.payload) == item.payload_sha256
                        && range.status == 206
                        && range.body == ack.payload[1..],
                    format!("GET, HEAD, LIST or Range GET mismatch for {key}"),
                )?;
                let shards = crate::erasure::encode(
                    &got.payload,
                    set.topology.data_shards,
                    set.topology.parity_shards,
                )
                .map_err(|error| GateError::Data(error.to_string()))?;
                for (node, drive, slot) in set.drive_slots() {
                    let disk = &set.nodes[&node].disks[drive];
                    let metadata: XlMeta = read_durable(disk, &format!("{BUCKET}/{key}/xl.meta"))?;
                    let shard = disk
                        .read_durable_file_sync(&format!(
                            "{BUCKET}/{key}/{}/part.1",
                            ack.version_id
                        ))
                        .ok_or(GateError::Drift)?;
                    require(
                        metadata.shard_index == slot
                            && metadata.version_id == ack.version_id
                            && metadata.payload_sha256 == ack.payload_sha256
                            && metadata.shard_sha256 == sha256_hex(&shard)
                            && shard.as_ref() == shards[slot].bytes,
                        format!(
                            "wrong durable shard for {key} on pool {pool_id} set {set_id} slot {slot}"
                        ),
                    )?;
                }
                observed.push(ObjectSummary {
                    key: key.clone(),
                    pool: pool_id,
                    set: set_id,
                    generation: ack.generation,
                    sha256: ack.payload_sha256.clone(),
                    bytes: ack.payload.len(),
                });
            }
        }
        require(
            matches!(
                pool.cluster_for(DELETED)
                    .get_object("n1", BUCKET, DELETED)
                    .await,
                Err(StoreError::NotFound(_))
            ),
            "deleted key resurfaced during topology change",
        )?;
    }
    require(
        observed.len() == expected.len(),
        "an acknowledged object was omitted from the topology",
    )?;
    Ok(observed)
}

async fn seed_objects(cluster: &Deployment, seed: u64) -> Result<Objects, GateError> {
    let rng = SimRng::from_seed(seed).fork("same-base");
    let mut objects = BTreeMap::new();
    for index in 0..2 {
        let key = format!("old-{index}");
        let mut payload = vec![0; 517 + index];
        rng.fill_bytes(&mut payload);
        cluster.put(0, "n1", &key, b"first-generation").await?;
        let ack = cluster.put(0, "n1", &key, &payload).await?;
        require(
            ack.payload == payload && ack.generation == 2,
            "baseline object was not overwritten",
        )?;
        objects.insert(key, (0, ack));
    }
    cluster.put(0, "n1", DELETED, b"before delete").await?;
    cluster.pools[&0]
        .cluster_for(DELETED)
        .delete_object("n1", BUCKET, DELETED)
        .await?;
    Ok(objects)
}

async fn decommission(
    mut cluster: Deployment,
    mut objects: Objects,
    hot: bool,
) -> Result<Vec<ObjectSummary>, GateError> {
    require(
        matches!(cluster.drop_pool(0).await, Err(GateError::Undrained)),
        "removed an active pool",
    )?;
    cluster
        .change_state(0, State::Active, State::Draining)
        .await?;
    require(
        matches!(cluster.drop_pool(0).await, Err(GateError::Undrained)),
        "removed an unfinished draining pool",
    )?;
    require(
        cluster
            .change_state(0, State::Draining, State::Complete)
            .await
            == Err(GateError::Undrained),
        "nonempty pool reported decommission complete",
    )?;
    require(
        cluster.put(0, "n1", "blocked", b"no new writes").await == Err(GateError::NoWriteTarget),
        "source accepted writes in Draining",
    )?;

    let extra = cluster
        .put(1, "n1", "during-drain", b"surviving pool write")
        .await?;
    objects.insert("during-drain".to_string(), (1, extra));
    let mut old: Vec<_> = objects
        .iter()
        .filter(|(_, (id, _))| *id == 0)
        .map(|(key, _)| key.clone())
        .collect();
    let first = old.pop().ok_or(GateError::Undrained)?;
    let dest_set = cluster.pools[&1].cluster_for(&first);
    for node in dest_set.nodes.keys() {
        dest_set.crash_node(node);
    }
    require(
        matches!(
            cluster.drain_key(&first, MoveFaultHook::None).await,
            Err(GateError::Data(_) | GateError::InsufficientCapacity)
        ) && cluster.pools[&0]
            .cluster_for(&first)
            .get_object("n1", BUCKET, &first)
            .await?
            == objects[&first].1,
        "destination quorum loss advanced source cleanup",
    )?;
    for node in dest_set.nodes.keys() {
        dest_set.restart_node(node);
    }
    dest_set.clock.advance(Duration::from_secs(60));
    require(
        cluster
            .drain_key(&first, MoveFaultHook::CrashAfterTargetCopy)
            .await
            == Err(GateError::Persistence),
        "destination-commit/source-cleanup interruption was not reached",
    )?;
    let mut cluster = cluster.restart()?;
    require(
        cluster.config[0].state == State::Draining,
        "reboot forgot the persisted drain state",
    )?;
    let (source, dest) = (&cluster.pools[&0], &cluster.pools[&1]);
    let original = &objects[&first].1;
    require(
        source
            .cluster_for(&first)
            .get_object("n1", BUCKET, &first)
            .await?
            == *original
            && dest
                .cluster_for(&first)
                .get_object("n1", BUCKET, &first)
                .await?
                == *original,
        "source was cleaned early or destination copy lost on power outage",
    )?;
    old.push(first);
    for key in old {
        cluster.drain_key(&key, MoveFaultHook::None).await?;
        objects.get_mut(&key).unwrap().0 = 1;
    }
    inspect(&cluster, &objects).await?;
    cluster
        .change_state(0, State::Draining, State::Complete)
        .await?;
    let mut cluster = cluster.restart()?;
    require(
        cluster.config[0].state == State::Complete,
        "completion was not persistent",
    )?;

    let survivor_hosts: BTreeSet<_> = cluster.config[1].spec.hosts().collect();
    let survivor_pids_before: BTreeMap<_, _> = cluster
        .processes
        .iter()
        .filter(|(host, _)| survivor_hosts.contains(host))
        .map(|(&h, &p)| (h, p))
        .collect();
    let retired = cluster.drop_pool(0).await?;
    if hot {
        for (&host, &old_pid) in &survivor_pids_before {
            require(
                cluster.processes[&host] == old_pid,
                "hot retirement changed surviving host PID",
            )?;
        }
    }
    // Explicitly take retired Pool 0 offline and verify survivor-only reads & restart!
    retired.set_all_disks_offline(true);
    inspect(&cluster, &objects).await?;

    let cluster = cluster.restart()?;
    require(
        cluster.config.len() == 1 && cluster.config[0].spec.id == 1 && cluster.pools.len() == 1,
        "restart reintroduced the retired pool",
    )?;
    inspect(&cluster, &objects).await
}

async fn expansion_path(
    pair: &str,
    seed: u64,
    base: PoolSpec,
    addition: PoolSpec,
    hot: bool,
    checks: &mut Checks<'_>,
    log: &FingerprintLog,
) -> Result<(Config, Vec<ObjectSummary>, Vec<ObjectSummary>), GateError> {
    let mode = if hot { "hot" } else { "cold" };
    let mut cluster = Deployment::start(initial(base), seed, log.clone()).await?;
    let mut expected = seed_objects(&cluster, seed).await?;
    let target = append(&cluster.config, addition);
    let format_hashes: Vec<_> = cluster.pools[&0]
        .sets
        .iter()
        .map(SimCluster::all_durable_state_hash)
        .collect();
    let pids_before_expand = cluster.processes.clone();
    if hot {
        let read_handles = cluster.pools[&0].media();
        cluster
            .hot_expand_with_read(target.clone(), &expected["old-0"].1)
            .await?;
        let retained_handles = cluster.pools[&0].media();
        require(
            read_handles[0]
                .values()
                .zip(retained_handles[0].values())
                .all(|((disks, _), (retained, _))| Arc::ptr_eq(&disks[0], &retained[0])),
            "hot expansion replaced an existing online pool",
        )?;
        for (&host, &old_pid) in &pids_before_expand {
            require(
                cluster.processes[&host] == old_pid,
                format!("{pair}: hot expansion changed existing host {host} PID/start_time"),
            )?;
        }
    } else {
        cluster = cluster.cold_expand(target.clone()).await?;
        for (&host, &old_pid) in &pids_before_expand {
            let new_pid = cluster.processes[&host];
            require(
                new_pid.pid != old_pid.pid && new_pid.start_time_ms > old_pid.start_time_ms,
                format!("{pair}: cold expansion did not change host {host} PID/start_time"),
            )?;
        }
    }
    require(
        cluster.config == target
            && cluster.pools[&0]
                .sets
                .iter()
                .map(SimCluster::all_durable_state_hash)
                .eq(format_hashes),
        "expansion modified old disks or lost new topology",
    )?;
    checks.step(&format!("{pair}.{mode}_commit"), Ok(()));

    let rng = SimRng::from_seed(seed).fork("same-inventory");
    for index in 0..cluster.pools[&1].sets.len() {
        let key = format!("newa-{index}");
        let mut payload = vec![0; 821 + index];
        rng.fill_bytes(&mut payload);
        let ack = cluster.put(1, "n1", &key, &payload).await?;
        require(ack.payload == payload, "new pool acknowledged wrong bytes")?;
        expected.insert(key, (1, ack));
    }
    let before_restart = inspect(&cluster, &expected).await?;
    for object in &before_restart {
        let suffix = object.key.rsplit_once('-').unwrap().1;
        let known_slot = suffix.parse::<usize>().unwrap() % cluster.pools[&object.pool].sets.len();
        require(
            object.set == known_slot,
            format!(
                "{} was placed in set {} instead of {known_slot}",
                object.key, object.set
            ),
        )?;
    }
    let pids_before_restart = cluster.processes.clone();
    let cluster = cluster.restart()?;
    for (&host, &old_pid) in &pids_before_restart {
        let new_pid = cluster.processes[&host];
        require(
            new_pid.pid != old_pid.pid && new_pid.start_time_ms > old_pid.start_time_ms,
            format!("{pair}: restart did not change host {host} PID/start_time"),
        )?;
    }
    let after_restart = inspect(&cluster, &expected).await?;
    require(
        cluster.config == target && before_restart == after_restart,
        "cold restart did not reconstruct the acknowledged topology and inventory",
    )?;
    checks.step(&format!("{pair}.{mode}_restart"), Ok(()));
    let final_inventory = decommission(cluster, expected, hot).await?;
    checks.step(&format!("{pair}.{mode}_decommission"), Ok(()));
    Ok((target, after_restart, final_inventory))
}

/// Bug #15 regression:
/// Partitioned unversioned overwrite-then-delete where a lagging drive retains a strictly
/// older superseded null generation (`gen=1` with `data_dir_1 != deleted data_dir_2`).
/// Delete recovery MUST adopt and purge the strictly older superseded null generation cleanly
/// instead of parking forever as `blocked_delete_generation_conflict`, while still failing
/// closed on strictly newer live generations (`gen >= delete_gen`).
async fn rsi_bug15_superseded_null_delete_recovery(
    seed: u64,
    checks: &mut Checks<'_>,
    log: &FingerprintLog,
) -> Result<(), GateError> {
    for (label, base, offline_node, offline_drive) in [
        ("4x4-w16-m4", spec(0, 4, 4, None, None), "n4", 0usize),
        ("3x2-w6-m3", spec(0, 3, 2, None, None), "n3", 1usize),
    ] {
        let cluster = Deployment::start(initial(base), seed ^ 0xB015, log.clone()).await?;
        let set = &cluster.pools[&0].sets[0];
        let bkt = format!("bug15-{label}");
        let key = "unversioned-partitioned";

        // 1. Seed initial null generation v1 (gen=1) on every drive.
        let v1 = set
            .put_object("n1", &bkt, key, b"null-v1", PutConditions::default())
            .await?;
        require(v1.generation == 1, format!("{label}: expected gen=1"))?;

        // 2. Partition/offline one lagging drive, then overwrite (v2, gen=2) and commit
        //    unversioned absence-delete (delete_gen=3) across reachable write quorum.
        set.set_drive_offline(offline_node, offline_drive, true);
        let v2 = set
            .put_object(
                "n1",
                &bkt,
                key,
                b"null-v2-superseded-v1",
                PutConditions::default(),
            )
            .await?;
        require(
            v2.generation == 2 && v2.version_id != v1.version_id,
            format!("{label}: expected distinct gen=2 overwrite"),
        )?;
        let delete_gen = set
            .delete_object_unversioned_absence("n1", &bkt, key)
            .await?;
        require(
            delete_gen == 3,
            format!("{label}: expected delete_gen=3, got {delete_gen}"),
        )?;

        // 3. Heal partition / rejoin lagging drive holding strictly older superseded gen=1.
        set.set_drive_offline(offline_node, offline_drive, false);
        let lagging_meta: XlMeta = read_durable(
            &set.nodes[offline_node].disks[offline_drive],
            &format!("{bkt}/{key}/xl.meta"),
        )?;
        require(
            lagging_meta.generation == 1 && lagging_meta.version_id == v1.version_id,
            format!("{label}: lagging drive did not retain superseded gen=1"),
        )?;

        // 4. Delete recovery MUST adopt the strictly older superseded null generation cleanly!
        let outcome = set
            .recover_unversioned_delete("n1", &bkt, key, delete_gen)
            .await?;
        require(
            outcome
                == DeleteRecoveryOutcome::AdoptedAndSettled {
                    superseded_drives_adopted: 1,
                    rollback_backups_settled: 0,
                },
            format!("{label}: expected clean adoption of superseded null gen, got {outcome:?}"),
        )?;
        require(
            matches!(
                set.get_object("n2", &bkt, key).await,
                Err(StoreError::NotFound(_))
            ) && set.list_objects("n1", &bkt).await?.is_empty(),
            format!("{label}: superseded object remained visible after delete recovery"),
        )?;
        require(
            set.delete_bucket("n1", &bkt).await? == DeleteBucketOutcome::Deleted,
            format!("{label}: DeleteBucket failed after superseded null delete recovery"),
        )?;

        // 5. Negative control: a strictly newer live generation (>= delete_gen) MUST fail closed
        //    as `BlockedDeleteGenerationConflict` and remain intact.
        let neg_bkt = format!("bug15-neg-{label}");
        let neg_key = "newer-incarnation";
        set.put_object("n1", &neg_bkt, neg_key, b"old", PutConditions::default())
            .await?;
        let old_del_gen = set
            .delete_object_unversioned_absence("n1", &neg_bkt, neg_key)
            .await?;
        let newer_meta = XlMeta {
            bucket: neg_bkt.clone(),
            key: neg_key.to_string(),
            version_id: "live-newer-gen".to_string(),
            generation: old_del_gen + 1,
            fence_token: 0,
            is_delete_marker: false,
            orig_len: 5,
            payload_sha256: sha256_hex(b"newer"),
            shard_index: 0,
            shard_sha256: sha256_hex(b"newer"),
        };
        let d0 = &set.nodes["n1"].disks[0];
        d0.create_dir_all(&format!("{neg_bkt}/{neg_key}"))
            .await
            .map_err(|_| GateError::Persistence)?;
        write_durable(
            d0,
            &format!("{neg_bkt}/{neg_key}/xl.meta"),
            Bytes::from(serde_json::to_vec(&newer_meta).map_err(|_| GateError::Persistence)?),
        )
        .await?;
        let conflict = set
            .recover_unversioned_delete("n1", &neg_bkt, neg_key, old_del_gen)
            .await?;
        require(
            conflict
                == DeleteRecoveryOutcome::BlockedDeleteGenerationConflict {
                    conflicting_generation: old_del_gen + 1,
                    delete_generation: old_del_gen,
                },
            format!("{label}: newer live generation was not protected: {conflict:?}"),
        )?;

        // Verify durable bucket removal survives restart.
        let _reopened = cluster.restart()?;
        checks.evidence(json!({
            "rsi_bug": 15,
            "topology": label,
            "adopted_superseded_null_gen": true,
            "blocked_newer_gen_conflict_guarded": true,
        }));
    }
    Ok(())
}

/// Bug #16 regression:
/// Heterogeneous 3-pool expansion (`4x4` `1x16` -> `+8x8` `4x16` -> `+12x4` `3x16`) inheriting
/// Pool 0's stripe width `W=16, M=4` cleanly across hot expansion, cold expansion, fresh
/// 3-pool startup, full restart, and Pool 0 + Pool 1 retirement (leaving `12x4` as sole survivor
/// preserving `3x16` `W=16, M=4` instead of regressing to standalone `4x12` `W=12`).
async fn rsi_bug16_heterogeneous_three_pool_w16(
    seed: u64,
    checks: &mut Checks<'_>,
    log: &FingerprintLog,
) -> Result<(), GateError> {
    let p0_4x4 = spec(0, 4, 4, None, None); // 16 drives -> 1x16, W=16, M=4
    let p1_8x8 = spec(1, 8, 8, None, None); // 64 drives -> 4x16, W=16, M=4
    let p2_12x4 = spec(2, 12, 4, None, None); // 48 drives -> inherits W=16, M=4 -> 3x16!

    // Non-tautological check: standalone `12x4` (without Pool 0 W=16) resolves to node-aligned
    // `W=12` (`4x12`, 4 sets of 12), proving Pool 2 genuinely inherits Pool 0's `W=16`!
    let standalone_12x4 = Deployment::start(initial(p2_12x4), seed ^ 0xB016, log.clone()).await?;
    require(
        standalone_12x4.effective_width == 12 && standalone_12x4.pools[&2].sets.len() == 4,
        format!(
            "standalone 12x4 did not default to node-aligned 4x12 (got W={}, sets={})",
            standalone_12x4.effective_width,
            standalone_12x4.pools[&2].sets.len()
        ),
    )?;
    drop(standalone_12x4);

    // 1. Live hot expansion chain: `4x4` (1x16) -> `+8x8` (4x16) -> `+12x4` (3x16).
    let mut hot = Deployment::start(initial(p0_4x4), seed ^ 0x1601, log.clone()).await?;
    let mut expected = seed_objects(&hot, seed).await?;
    let pids_p0 = hot.processes.clone();

    let cfg_2pool = append(&hot.config, p1_8x8);
    let out1 = hot
        .hot_expand_direct(cfg_2pool.clone(), Commit::Normal)
        .await?;
    require(
        out1 == ExpandOutcome::Committed { generation: 2 }
            && hot.effective_width == 16
            && hot.effective_parity == 4
            && hot.pools[&1].sets.len() == 4
            && hot.pools[&1]
                .sets
                .iter()
                .all(|s| s.topology.total_drives == 16 && s.topology.parity_shards == 4),
        "Pool 1 (8x8) did not form 4x16 inheriting W=16, M=4",
    )?;
    for (&host, &old_pid) in &pids_p0 {
        require(
            hot.processes[&host] == old_pid,
            "hot expand 4x4 -> +8x8 altered Pool 0 PID",
        )?;
    }

    let pids_2pool = hot.processes.clone();
    let cfg_3pool = append(&hot.config, p2_12x4);
    let out2 = hot
        .hot_expand_direct(cfg_3pool.clone(), Commit::Normal)
        .await?;
    require(
        out2 == ExpandOutcome::Committed { generation: 3 }
            && hot.effective_width == 16
            && hot.effective_parity == 4
            && hot.pools.len() == 3
            && hot.pools[&0].sets.len() == 1
            && hot.pools[&1].sets.len() == 4
            && hot.pools[&2].sets.len() == 3
            && hot.pools[&2]
                .sets
                .iter()
                .all(|s| s.topology.total_drives == 16 && s.topology.parity_shards == 4),
        "Pool 2 (12x4) did not form 3x16 inheriting Pool 0 W=16, M=4",
    )?;
    for (&host, &old_pid) in &pids_2pool {
        require(
            hot.processes[&host] == old_pid,
            "hot expand +12x4 altered existing Pool 0/1 PIDs",
        )?;
    }

    // Verify every Pool 2 set distributes evenly across 12 hosts (<= 2 drives per host <= M=4).
    let p2_memberships = p2_12x4.set_memberships(Geometry {
        sets: 3,
        width: 16,
        parity: 4,
    });
    let mut all_p2_endpoints = BTreeSet::new();
    for set_members in &p2_memberships {
        let mut per_host_counts: BTreeMap<usize, usize> = BTreeMap::new();
        for &(host, drive) in set_members {
            require(
                all_p2_endpoints.insert((host, drive)),
                "duplicate (host, drive) in 12x4 3x16 set membership",
            )?;
            *per_host_counts.entry(host).or_insert(0) += 1;
        }
        require(
            per_host_counts.values().all(|&c| c <= 2),
            format!("12x4 3x16 set concentrated >2 drives on one host: {per_host_counts:?}"),
        )?;
    }
    require(
        all_p2_endpoints.len() == 48,
        "12x4 3x16 did not cover all 48 drives",
    )?;

    // Write and verify objects hitting EVERY set across all 3 pools (1 + 4 + 3 = 8 sets).
    let rng = SimRng::from_seed(seed).fork("bug16-3pool");
    let mut hit_p1_sets = BTreeSet::new();
    for idx in 0..4 {
        let key = format!("p1-set-{idx}");
        let mut payload = vec![0u8; 700 + idx * 19];
        rng.fill_bytes(&mut payload);
        let ack = hot.put(1, "n1", &key, &payload).await?;
        hit_p1_sets.insert(set_index(&key, hot.pools[&1].sets.len()));
        expected.insert(key, (1, ack));
    }
    let mut hit_p2_sets = BTreeSet::new();
    for idx in 0..3 {
        let key = format!("p2-set-{idx}");
        let mut payload = vec![0u8; 900 + idx * 23];
        rng.fill_bytes(&mut payload);
        let ack = hot.put(2, "n1", &key, &payload).await?;
        hit_p2_sets.insert(set_index(&key, hot.pools[&2].sets.len()));
        expected.insert(key, (2, ack));
    }
    require(
        hit_p1_sets.len() == 4 && hit_p2_sets.len() == 3,
        "did not exercise every erasure set in Pool 1 (4x16) and Pool 2 (3x16)",
    )?;
    let before_restart = inspect(&hot, &expected).await?;
    let mut hot = hot.restart()?;
    let after_restart = inspect(&hot, &expected).await?;
    require(
        before_restart == after_restart
            && hot.effective_width == 16
            && hot.effective_parity == 4
            && hot.pools[&2].sets.len() == 3,
        "heterogeneous 3-pool cluster did not survive full restart cleanly",
    )?;

    // Negative controls: explicit mismatched width (12x4 Some(12)) and indivisible total (5x4 = 20)
    // MUST still be rejected as WidthMismatch!
    let explicit_w12 = append(&hot.config, spec(3, 12, 4, Some(12), None));
    require(
        hot.hot_expand_direct(explicit_w12, Commit::Normal).await
            == Err(GateError::WidthMismatch {
                expected: 16,
                actual: 12,
            }),
        "explicit 12x4 W=12 was not rejected against active W=16",
    )?;
    let indivisible_5x4 = append(&hot.config, spec(3, 5, 4, None, None));
    require(
        hot.hot_expand_direct(indivisible_5x4, Commit::Normal).await
            == Err(GateError::WidthMismatch {
                expected: 16,
                actual: 10,
            }),
        "indivisible 5x4 (20 drives) was not rejected against active W=16",
    )?;

    // Drain & retire Pool 0 (4x4) and Pool 1 (8x8), leaving ONLY Pool 2 (12x4) as sole survivor,
    // and verify full restart preserves inherited `3x16` `W=16, M=4`!
    hot.change_state(0, State::Active, State::Draining).await?;
    let p0_keys: Vec<String> = expected
        .iter()
        .filter(|(_, (pid, _))| *pid == 0)
        .map(|(k, _)| k.clone())
        .collect();
    for key in p0_keys {
        hot.move_key_safely(0, 2, &key, MoveFaultHook::None).await?;
        expected.get_mut(&key).unwrap().0 = 2;
    }
    hot.change_state(0, State::Draining, State::Complete)
        .await?;
    let retired_p0 = hot.drop_pool(0).await?;
    retired_p0.set_all_disks_offline(true);

    hot.change_state(1, State::Active, State::Draining).await?;
    let p1_keys: Vec<String> = expected
        .iter()
        .filter(|(_, (pid, _))| *pid == 1)
        .map(|(k, _)| k.clone())
        .collect();
    for key in p1_keys {
        hot.move_key_safely(1, 2, &key, MoveFaultHook::None).await?;
        expected.get_mut(&key).unwrap().0 = 2;
    }
    hot.change_state(1, State::Draining, State::Complete)
        .await?;
    let retired_p1 = hot.drop_pool(1).await?;
    retired_p1.set_all_disks_offline(true);

    let survivor_12x4 = hot.restart()?;
    require(
        survivor_12x4.config.len() == 1
            && survivor_12x4.config[0].spec.id == 2
            && survivor_12x4.effective_width == 16
            && survivor_12x4.effective_parity == 4
            && survivor_12x4.pools[&2].sets.len() == 3,
        "sole survivor 12x4 did not preserve inherited 3x16 W=16 M=4 across restart",
    )?;
    inspect(&survivor_12x4, &expected).await?;

    // 2. Also verify equivalent cold expansion chain and fresh 3-pool cold startup!
    let cold = Deployment::start(initial(p0_4x4), seed ^ 0x1602, log.clone())
        .await?
        .cold_expand(cfg_2pool)
        .await?
        .cold_expand(cfg_3pool.clone())
        .await?;
    let fresh = Deployment::start(cfg_3pool, seed ^ 0x1603, log.clone()).await?;
    for cluster in [&cold, &fresh] {
        require(
            cluster.effective_width == 16
                && cluster.effective_parity == 4
                && cluster.pools[&0].sets.len() == 1
                && cluster.pools[&1].sets.len() == 4
                && cluster.pools[&2].sets.len() == 3,
            "cold/fresh heterogeneous 3-pool geometry did not converge to 1x16 / 4x16 / 3x16",
        )?;
    }

    checks.evidence(json!({
        "rsi_bug": 16,
        "chain": ["4x4 (1x16)", "+8x8 (4x16)", "+12x4 (3x16)"],
        "inherited_width": 16,
        "inherited_parity": 4,
        "total_sets": 8,
        "sole_survivor_12x4_restart_ok": true,
    }));
    Ok(())
}

/// Bug #17 regression:
/// Standby candidate pool mid-format-initialization preflight MUST classify as
/// `PreflightErrorClass::Retryable` (`CandidateInitializing`) rather than terminal failure,
/// while foreign `deployment_id`, corrupt `format.json`, and geometry mismatches remain
/// `PreflightErrorClass::Terminal`.
async fn rsi_bug17_standby_format_init_retryable_preflight(
    seed: u64,
    checks: &mut Checks<'_>,
    log: &FingerprintLog,
) -> Result<(), GateError> {
    let base = spec(0, 3, 2, None, None); // 3x2: W=6, M=3
    let joining = spec(1, 3, 2, None, None);
    let target = append(&initial(base), joining);

    let mut live = Deployment::start(initial(base), seed ^ 0xB017, log.clone()).await?;
    let baseline = live.put(0, "n1", "bug17-base", b"untouched").await?;
    let before_pids = live.processes.clone();
    let before_configs = config_reads(&live);

    let mut standby = StandbyCandidatePool::new_unformatted(joining, 6, 3, seed ^ 0xB017)?;

    // 1. 0/6 drives formatted (just booted) -> Retryable `CandidateInitializing`, zero state change.
    let err0 = live
        .hot_expand_with_standby(target.clone(), &standby)
        .await
        .expect_err("0/6 standby pool must not commit");
    require(
        err0 == GateError::CandidateInitializing {
            pool_id: 1,
            ready_drives: 0,
            total_drives: 6,
        } && err0.preflight_class() == PreflightErrorClass::Retryable
            && live.config == initial(base)
            && live.pools.len() == 1
            && live.topology_generation == 1
            && live.processes == before_pids
            && config_reads(&live) == before_configs,
        format!("0/6 standby preflight was not classified retryable fail-closed: {err0:?}"),
    )?;

    // 2. Mid-format-initialization (3/6 drives formatted, 3/6 still initializing) -> Retryable!
    standby.format_next_drives(&live.deployment_id, 3).await?;
    let err_mid = live
        .hot_expand_with_standby(target.clone(), &standby)
        .await
        .expect_err("3/6 mid-format-init standby pool must not commit");
    require(
        err_mid
            == GateError::CandidateInitializing {
                pool_id: 1,
                ready_drives: 3,
                total_drives: 6,
            }
            && err_mid.preflight_class() == PreflightErrorClass::Retryable
            && live.config == initial(base)
            && live.pools.len() == 1
            && live.topology_generation == 1
            && live.processes == before_pids
            && config_reads(&live) == before_configs,
        format!("3/6 mid-init standby preflight was not classified retryable: {err_mid:?}"),
    )?;

    // 3. Terminal negative control A: Foreign deployment ID on 1 drive while others unformatted
    //    MUST classify as `PreflightErrorClass::Terminal` (NEVER Retryable!).
    let mut foreign_standby = StandbyCandidatePool::new_unformatted(joining, 6, 3, seed ^ 0x17A0)?;
    foreign_standby
        .stamp_foreign_drive(0, "foreign-cluster-uuid-9999")
        .await?;
    let err_foreign = live
        .hot_expand_with_standby(target.clone(), &foreign_standby)
        .await
        .expect_err("foreign deployment drive must be rejected");
    require(
        matches!(err_foreign, GateError::ForeignDeployment { pool_id: 1, .. })
            && err_foreign.preflight_class() == PreflightErrorClass::Terminal,
        format!("foreign deployment preflight was not Terminal: {err_foreign:?}"),
    )?;

    // 4. Terminal negative control B: Corrupt `format.json` on 1 drive while others unformatted
    //    MUST classify as `PreflightErrorClass::Terminal`!
    let mut corrupt_standby = StandbyCandidatePool::new_unformatted(joining, 6, 3, seed ^ 0x17B0)?;
    corrupt_standby.corrupt_drive_format(2).await?;
    let err_corrupt = live
        .hot_expand_with_standby(target.clone(), &corrupt_standby)
        .await
        .expect_err("corrupt standby format must be rejected");
    require(
        err_corrupt == GateError::Drift
            && err_corrupt.preflight_class() == PreflightErrorClass::Terminal,
        format!("corrupt standby format was not Terminal: {err_corrupt:?}"),
    )?;

    // 5. Finish standby format initialization (6/6 ready) -> retry succeeds cleanly!
    standby.format_next_drives(&live.deployment_id, 3).await?;
    let committed = live
        .hot_expand_with_standby(target.clone(), &standby)
        .await?;
    require(
        committed == ExpandOutcome::Committed { generation: 2 }
            && live.config == target
            && live.pools.len() == 2,
        format!("retry after standby format completion did not succeed: {committed:?}"),
    )?;
    for (&host, &old_pid) in &before_pids {
        require(
            live.processes[&host] == old_pid,
            "standby hot expansion altered existing host PID",
        )?;
    }
    let after_p1 = live.put(1, "n1", "bug17-p1", b"standby-now-live").await?;
    let reopened = live.restart()?;
    require(
        reopened.pools[&0]
            .cluster_for("bug17-base")
            .get_object("n1", BUCKET, "bug17-base")
            .await?
            == baseline
            && reopened.pools[&1]
                .cluster_for("bug17-p1")
                .get_object("n1", BUCKET, "bug17-p1")
                .await?
                == after_p1,
        "standby-expanded cluster failed post-restart data verification",
    )?;

    checks.evidence(json!({
        "rsi_bug": 17,
        "retryable_mid_init_ready": [0, 3],
        "terminal_controls": ["foreign_deployment", "corrupt_format"],
        "converged_after_ready_drives": 6,
    }));
    Ok(())
}

/// Bug #18 (18A + 18B) regression:
/// - 18A: Partitioned overwrite with divergent `old_data_dir != quorum data_dir` reclaims lagging
///   `rollback_dir/xl.meta.bkp` + obsolete shard dir cleanly and converges to quorum `N/N`
///   (while preserving any backup protecting the live quorum version).
/// - 18B: Committed absence-delete settles pure write rollback backups so `DeleteBucket` succeeds
///   cleanly without `DeleteRecoveryLegacyAmbiguous` (while unknown non-rollback legacy residue
///   still fails closed as `DeleteRecoveryLegacyAmbiguous` and blocks `DeleteBucket`).
async fn rsi_bug18_divergent_rollback_and_absence_delete_bucket(
    seed: u64,
    checks: &mut Checks<'_>,
    log: &FingerprintLog,
) -> Result<(), GateError> {
    let base = spec(0, 4, 4, None, None); // 4x4: W=16, M=4
    let cluster = Deployment::start(initial(base), seed ^ 0xB018, log.clone()).await?;
    let set = &cluster.pools[&0].sets[0];

    // --- Part 18A: Divergent old_data_dir != quorum data_dir rollback backup reclamation ---
    let bkt_a = "bug18a-divergent-rb";
    let key_a = "partitioned-overwrite";
    let v1 = set
        .put_object("n1", bkt_a, key_a, b"18a-v1", PutConditions::default())
        .await?;
    set.set_drive_offline("n4", 0, true);
    let v2 = set
        .put_object("n1", bkt_a, key_a, b"18a-v2", PutConditions::default())
        .await?;
    let v3 = set
        .put_object(
            "n1",
            bkt_a,
            key_a,
            b"18a-v3-quorum",
            PutConditions::default(),
        )
        .await?;
    require(
        v1.version_id != v2.version_id && v1.version_id != v3.version_id && v3.generation == 3,
        "18A setup did not produce distinct v1/v2/v3 data dirs",
    )?;
    set.set_drive_offline("n4", 0, false);

    // Lagging drive n4:data0 carries a rollback backup whose old_data_dir (v1) != quorum (v3)!
    let divergent_rb = RollbackBackupMeta {
        bucket: bkt_a.to_string(),
        key: key_a.to_string(),
        old_data_dir: v1.version_id.clone(),
        old_generation: v1.generation,
        new_data_dir: v3.version_id.clone(),
        new_generation: v3.generation,
        is_pure_write_rollback: true,
    };
    set.write_rollback_backup("n4", 0, bkt_a, key_a, "rb-lagging-18a", &divergent_rb)
        .await?;
    let reclaimed = set
        .reclaim_divergent_rollback_backups("n1", bkt_a, key_a)
        .await?;
    require(
        reclaimed >= 1,
        "18A did not reclaim lagging divergent rollback_dir/xl.meta.bkp",
    )?;
    let n4_files = set.nodes["n4"].disks[0].all_files();
    require(
        !n4_files.iter().any(|p| p.contains("xl.meta.bkp"))
            && !n4_files.iter().any(|p| p.contains(&v1.version_id)),
        format!("18A left rollback backup or obsolete old_data_dir on n4:data0: {n4_files:?}"),
    )?;
    let conv_a = set
        .verify_cluster_convergence(bkt_a, &[key_a.to_string()])
        .await;
    require(
        conv_a.is_empty() && set.get_object("n2", bkt_a, key_a).await?.payload == b"18a-v3-quorum",
        format!("18A cluster failed convergence after rollback reclaim: {conv_a:?}"),
    )?;

    // --- Part 18B: Committed absence-delete settles pure write rollback backups -> DeleteBucket ---
    let bkt_b = "bug18b-delete-bucket";
    let key_b = "pure-write-rollback-key";
    let bv1 = set
        .put_object("n1", bkt_b, key_b, b"18b-v1", PutConditions::default())
        .await?;
    let bv2 = set
        .put_object("n1", bkt_b, key_b, b"18b-v2", PutConditions::default())
        .await?;
    let pure_rb = RollbackBackupMeta {
        bucket: bkt_b.to_string(),
        key: key_b.to_string(),
        old_data_dir: bv1.version_id.clone(),
        old_generation: bv1.generation,
        new_data_dir: bv2.version_id.clone(),
        new_generation: bv2.generation,
        is_pure_write_rollback: true,
    };
    set.write_rollback_backup("n2", 1, bkt_b, key_b, "rb-pure-0", &pure_rb)
        .await?;
    set.write_rollback_backup("n3", 2, bkt_b, key_b, "rb-pure-1", &pure_rb)
        .await?;

    let delete_gen = set
        .delete_object_unversioned_absence("n1", bkt_b, key_b)
        .await?;
    require(
        matches!(
            set.delete_bucket("n1", bkt_b).await?,
            DeleteBucketOutcome::BucketNotEmpty { .. }
        ),
        "18B pre-recovery DeleteBucket unexpectedly ignored stranded rollback backups",
    )?;
    let settled = set
        .recover_unversioned_delete("n1", bkt_b, key_b, delete_gen)
        .await?;
    require(
        settled
            == DeleteRecoveryOutcome::AdoptedAndSettled {
                superseded_drives_adopted: 0,
                rollback_backups_settled: 2,
            },
        format!("18B did not settle pure write rollback backups cleanly: {settled:?}"),
    )?;
    require(
        set.delete_bucket("n1", bkt_b).await? == DeleteBucketOutcome::Deleted,
        "18B DeleteBucket failed after settling pure write rollback backups",
    )?;

    // Negative control 18B: unknown non-rollback legacy residue MUST still return
    // `DeleteRecoveryLegacyAmbiguous` and block `DeleteBucket`.
    let bkt_leg = "bug18b-ambiguous-legacy";
    let key_leg = "unknown-residue";
    set.put_object("n1", bkt_leg, key_leg, b"live", PutConditions::default())
        .await?;
    let leg_del_gen = set
        .delete_object_unversioned_absence("n1", bkt_leg, key_leg)
        .await?;
    let disk_leg = &set.nodes["n3"].disks[0];
    disk_leg
        .create_dir_all(&format!("{bkt_leg}/{key_leg}"))
        .await
        .map_err(|_| GateError::Persistence)?;
    write_durable(
        disk_leg,
        &format!("{bkt_leg}/{key_leg}/legacy-orphan.bin"),
        Bytes::from_static(b"unknown-non-rollback-file"),
    )
    .await?;
    let ambig = set
        .recover_unversioned_delete("n1", bkt_leg, key_leg, leg_del_gen)
        .await?;
    require(
        matches!(
            ambig,
            DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous {
                ref residue_entry,
                ..
            } if residue_entry == "legacy-orphan.bin"
        ),
        format!("18B negative control did not classify unknown legacy residue: {ambig:?}"),
    )?;
    require(
        matches!(
            set.delete_bucket("n1", bkt_leg).await?,
            DeleteBucketOutcome::BucketNotEmpty { .. }
        ),
        "18B negative control allowed DeleteBucket over unknown legacy residue",
    )?;

    let reopened = cluster.restart()?;
    require(
        reopened.pools[&0].sets[0]
            .delete_bucket("n1", bkt_b)
            .await?
            == DeleteBucketOutcome::Deleted,
        "18B deleted bucket resurfaced after restart",
    )?;

    checks.evidence(json!({
        "rsi_bug": 18,
        "bug18a_reclaimed_backups": reclaimed,
        "bug18b_settled_backups": 2,
        "bug18b_delete_bucket_succeeded": true,
        "bug18b_unknown_legacy_guarded": true,
    }));
    Ok(())
}

/// Bug #19 regression:
/// Live topology hot-reload (`Local -> DistErasure` and `DistErasure -> +Pool` -> retire Gen-0)
/// MUST immediately rebind the background scanner leader onto the new generation's pools,
/// total sets, cluster mode, and distributed lock clients — NEVER staying pinned to retired
/// Gen-0 `total_sets=1` or stale lock clients.
async fn rsi_bug19_scanner_leader_hot_reload_rebind(
    seed: u64,
    checks: &mut Checks<'_>,
    log: &FingerprintLog,
) -> Result<(), GateError> {
    // --- Transition A: `Local` (`1x4`, total_sets=1) -> `DistErasure` (`+2x2`, total_sets=2) ---
    let local_p0 = spec(0, 1, 4, Some(4), Some(2));
    let join_2x2 = spec(1, 2, 2, Some(4), Some(2));
    let mut local_cluster =
        Deployment::start(initial(local_p0), seed ^ 0x19A0, log.clone()).await?;
    let p0_ack = local_cluster
        .put(0, "n1", "local-gen1", b"local-pool0-payload")
        .await?;
    let c1 = local_cluster.run_scanner_leader_cycle().await?;
    require(
        c1.generation == 1
            && c1.mode == ClusterMode::Local
            && c1.scanned_pools == vec![0]
            && c1.scanned_sets == 1
            && c1
                .discovered_keys
                .contains(&(0, 0, format!("{BUCKET}/local-gen1"))),
        format!("Bug #19 Local Gen-1 scanner state wrong: {c1:?}"),
    )?;

    // Snapshot the stale Gen-1 scanner state as a negative control.
    let mut stale_gen1_scanner = local_cluster.scanner.clone();

    // Hot-reload `Local -> DistErasure` (preserving Pool 0 PID!).
    let pids_before_local = local_cluster.processes.clone();
    let target_dist = append(&local_cluster.config, join_2x2);
    local_cluster
        .hot_expand_direct(target_dist, Commit::Normal)
        .await?;
    for (&host, &old_pid) in &pids_before_local {
        require(
            local_cluster.processes[&host] == old_pid,
            "Bug #19 Local -> DistErasure hot-reload altered existing PID",
        )?;
    }
    // Verify immediate rebind BEFORE any restart!
    require(
        local_cluster.scanner.bound_generation == 2
            && local_cluster.scanner.lock_client_generation == 2
            && local_cluster.scanner.bound_mode == ClusterMode::DistErasure
            && local_cluster.scanner.bound_pool_ids == vec![0, 1]
            && local_cluster.scanner.bound_total_sets == 2
            && local_cluster.scanner.rebind_count == 1,
        format!(
            "Bug #19 scanner leader stayed pinned to Local Gen-1 after hot-reload: {:?}",
            local_cluster.scanner
        ),
    )?;

    // Write an object to newly added Pool 1 and inject shard bitrot on Pool 1.
    let p1_ack = local_cluster
        .put(
            1,
            "n1",
            "dist-pool1-obj",
            b"pool1-must-be-scanned-and-healed",
        )
        .await?;
    require(
        local_cluster.pools[&1].sets[0].inject_object_bitrot(
            "n2",
            0,
            BUCKET,
            "dist-pool1-obj",
            &p1_ack.version_id,
        ),
        "failed to inject bitrot on Pool 1",
    )?;

    // Negative control: stale Gen-1 scanner fails generation fence against Gen-2!
    require(
        matches!(
            stale_gen1_scanner
                .run_cycle(&local_cluster.pools, local_cluster.topology_generation)
                .await,
            Err(GateError::GenerationMismatch {
                expected: 2,
                actual: 1
            })
        ),
        "stale Gen-1 scanner was not fenced against Gen-2 topology",
    )?;

    // Rebound Gen-2 scanner leader scans BOTH sets and heals Pool 1's bitrot shard cleanly!
    let c2 = local_cluster.run_scanner_leader_cycle().await?;
    require(
        c2.generation == 2
            && c2.mode == ClusterMode::DistErasure
            && c2.scanned_pools == vec![0, 1]
            && c2.scanned_sets == 2
            && c2.healed_shards == 1
            && c2
                .discovered_keys
                .contains(&(0, 0, format!("{BUCKET}/local-gen1")))
            && c2
                .discovered_keys
                .contains(&(1, 0, format!("{BUCKET}/dist-pool1-obj"))),
        format!("Bug #19 Gen-2 scanner did not scan & heal Pool 1: {c2:?}"),
    )?;
    require(
        local_cluster.pools[&0].sets[0]
            .get_object("n1", BUCKET, "local-gen1")
            .await?
            == p0_ack
            && local_cluster.pools[&1].sets[0]
                .get_object("n1", BUCKET, "dist-pool1-obj")
                .await?
                == p1_ack,
        "Bug #19 data mismatch after Local -> DistErasure scanner heal",
    )?;

    // --- Transition B: `DistErasure` (`4x4`, 1 set) -> `+4x8` (3 sets) -> `+12x4` (6 sets) -> retire Gen-0 ---
    let mut dist = Deployment::start(
        initial(spec(0, 4, 4, None, None)),
        seed ^ 0x19B0,
        log.clone(),
    )
    .await?;
    let d0_ack = dist.put(0, "n1", "dist-p0", b"gen1-pool0").await?;
    let dc1 = dist.run_scanner_leader_cycle().await?;
    require(
        dc1.generation == 1
            && dc1.mode == ClusterMode::DistErasure
            && dc1.scanned_sets == 1
            && dc1.lock_pool_id == 0,
        format!("Bug #19 DistErasure Gen-1 cycle wrong: {dc1:?}"),
    )?;

    // Expand +4x8 (2 sets -> total_sets = 3).
    let cfg_d2 = append(&dist.config, spec(1, 4, 8, None, None));
    dist.hot_expand_direct(cfg_d2, Commit::Normal).await?;
    require(
        dist.scanner.bound_generation == 2
            && dist.scanner.lock_client_generation == 2
            && dist.scanner.bound_pool_ids == vec![0, 1]
            && dist.scanner.bound_total_sets == 3,
        format!(
            "Bug #19 scanner did not rebind to total_sets=3: {:?}",
            dist.scanner
        ),
    )?;
    // Place key in Pool 1 Set 1 and inject bitrot.
    let p1_s1_key = if set_index("p1-set1-a", 2) == 1 {
        "p1-set1-a"
    } else {
        "p1-set1-b"
    };
    let p1_s1_ack = dist
        .put(1, "n1", p1_s1_key, b"pool1-set1-bitrot-target")
        .await?;
    require(
        dist.pools[&1].sets[1].inject_object_bitrot(
            "n3",
            1,
            BUCKET,
            p1_s1_key,
            &p1_s1_ack.version_id,
        ),
        "failed to inject bitrot on Pool 1 Set 1",
    )?;
    let dc2 = dist.run_scanner_leader_cycle().await?;
    require(
        dc2.generation == 2
            && dc2.scanned_sets == 3
            && dc2.healed_shards == 1
            && dc2
                .discovered_keys
                .contains(&(1, 1, format!("{BUCKET}/{p1_s1_key}"))),
        format!("Bug #19 Gen-2 DistErasure scanner missed Pool 1 Set 1: {dc2:?}"),
    )?;

    // Expand +12x4 (3 sets -> total_sets = 6).
    let cfg_d3 = append(&dist.config, spec(2, 12, 4, None, None));
    dist.hot_expand_direct(cfg_d3, Commit::Normal).await?;
    require(
        dist.scanner.bound_generation == 3
            && dist.scanner.lock_client_generation == 3
            && dist.scanner.bound_pool_ids == vec![0, 1, 2]
            && dist.scanner.bound_total_sets == 6,
        format!(
            "Bug #19 scanner did not rebind to total_sets=6: {:?}",
            dist.scanner
        ),
    )?;
    let p2_s2_key = ["p2-k0", "p2-k1", "p2-k2"]
        .into_iter()
        .find(|k| set_index(k, 3) == 2)
        .expect("find set 2 key");
    let p2_s2_ack = dist
        .put(2, "n1", p2_s2_key, b"pool2-set2-bitrot-target")
        .await?;
    require(
        dist.pools[&2].sets[2].inject_object_bitrot(
            "n5",
            0,
            BUCKET,
            p2_s2_key,
            &p2_s2_ack.version_id,
        ),
        "failed to inject bitrot on Pool 2 Set 2",
    )?;
    let dc3 = dist.run_scanner_leader_cycle().await?;
    require(
        dc3.generation == 3
            && dc3.scanned_sets == 6
            && dc3.healed_shards == 1
            && dc3
                .discovered_keys
                .contains(&(2, 2, format!("{BUCKET}/{p2_s2_key}"))),
        format!("Bug #19 Gen-3 DistErasure scanner missed Pool 2 Set 2: {dc3:?}"),
    )?;

    // Drain & hot-retire Gen-0 Pool 0, verifying scanner leader rebinds immediately on
    // Draining and Complete state transitions too (never failing with GenerationMismatch).
    dist.change_state(0, State::Active, State::Draining).await?;
    let dc_draining = dist.run_scanner_leader_cycle().await?;
    require(
        dc_draining.generation == dist.topology_generation && dc_draining.scanned_sets == 6,
        format!("Bug #19 scanner leader failed to rebind on Draining transition: {dc_draining:?}"),
    )?;
    let moved_d0 = dist
        .move_key_safely(0, 1, "dist-p0", MoveFaultHook::None)
        .await?;
    require(moved_d0 == d0_ack, "draining dist-p0 changed payload")?;
    dist.change_state(0, State::Draining, State::Complete)
        .await?;
    let dc_complete = dist.run_scanner_leader_cycle().await?;
    require(
        dc_complete.generation == dist.topology_generation && dc_complete.scanned_sets == 6,
        format!("Bug #19 scanner leader failed to rebind on Complete transition: {dc_complete:?}"),
    )?;
    let retired_gen0 = dist.drop_pool(0).await?;
    retired_gen0.set_all_disks_offline(true);

    // Negative control: the retired Gen-0 Pool 0 lock client MUST fail lock acquisition now!
    let stale_lock_res = retired_gen0.sets[0]
        .lock_client("n1")
        .acquire(
            ".rustfs.sys/scanner-leader",
            "stale-gen0-scanner",
            5_000,
            false,
        )
        .await;
    require(
        stale_lock_res.is_err(),
        "retired offline Pool 0 lock client unexpectedly granted a lease",
    )?;

    // Rebound scanner leader immediately dropped retired Pool 0 (bound_pool_ids=[1, 2],
    // bound_total_sets=5, lock_pool_id=1) and completes a full cycle with Pool 0 offline!
    require(
        dist.scanner.bound_generation == dist.topology_generation
            && dist.scanner.lock_client_generation == dist.topology_generation
            && dist.scanner.bound_pool_ids == vec![1, 2]
            && dist.scanner.bound_total_sets == 5
            && dist.scanner.lock_pool_id == 1,
        format!(
            "Bug #19 scanner remained pinned to retired Gen-0 lock client/pool: {:?}",
            dist.scanner
        ),
    )?;
    let dc4 = dist.run_scanner_leader_cycle().await?;
    require(
        dc4.lock_pool_id == 1
            && dc4.scanned_pools == vec![1, 2]
            && dc4.scanned_sets == 5
            && dc4.discovered_keys.contains(&(
                1,
                set_index("dist-p0", 2),
                format!("{BUCKET}/dist-p0"),
            ))
            && dc4
                .discovered_keys
                .contains(&(2, 2, format!("{BUCKET}/{p2_s2_key}"))),
        format!("Bug #19 post-retirement scanner cycle failed on surviving pools: {dc4:?}"),
    )?;

    checks.evidence(json!({
        "rsi_bug": 19,
        "local_to_dist_rebind": {"from_sets": 1, "to_sets": 2, "healed_new_pool": true},
        "dist_multi_pool_rebind": {"sets_progression": [1, 3, 6, 5], "retired_gen0_lock_rejected": true},
    }));
    Ok(())
}

/// Bug #21 regression (`rustfs/rustfs` commit `4791d5cbe`):
/// On pool leader nodes (`pool_first_endpoint_is_local == true`), the periodic 30s
/// decommission watchdog (`reconcile_local_decommission_after_init`) MUST use non-blocking
/// `try_refresh_pool_status_meta()` (loading persisted metadata outside the gate and
/// acquiring `data_movement_operation_gate` via `try_write_owned()`), NEVER queueing a
/// blocking fair-RwLock writer while a 60s `scanner_publication_lease` read guard is held.
///
/// Proves:
/// 1. Non-leader nodes (`pool_first_endpoint_is_local == false`) skip local reconciliation.
/// 2. Idle cluster + 60s scanner publication lease + 30s watchdog tick -> `try_write_owned()`
///    returns `Ok(IdleGateBusyNoOp)` immediately, leaving concurrent `DeleteBucket` (HTTP 200)
///    and `ScannerActivity` RPC readers completely unstarved.
/// 3. Active persisted decommission + 60s scanner publication lease + watchdog tick ->
///    returns retryable `Err(MovementGateBusyDeferred)` without starving concurrent
///    `DeleteBucket` and `ScannerActivity` readers, then admits decommission recovery
///    immediately once the lease releases and completes durable drain cleanly.
/// 4. Negative control: legacy blocking `refresh_pool_status_meta()` (`write_owned().await`)
///    queues a fair-RwLock writer behind the 60s scanner lease, starving concurrent
///    `ScannerActivity` readers until lease release and causing `DeleteBucket` usage cleanup
///    to fail with `UsagePersistTimedOut` (`usage_persist_task_timed_out`, HTTP 503).
async fn rsi_bug21_watchdog_nonblocking_movement_gate(
    seed: u64,
    checks: &mut Checks<'_>,
    log: &FingerprintLog,
) -> Result<(), GateError> {
    let p0 = spec(0, 4, 4, None, None);
    let p1 = spec(1, 4, 4, None, None);
    let mut cluster = Deployment::start(initial(p0), seed ^ 0xB021, log.clone()).await?;
    let target = append(&cluster.config, p1);
    cluster.hot_expand_direct(target, Commit::Normal).await?;

    let leader_host = p0.first_host;
    let follower_host = p0.first_host + 1;
    require(
        cluster.pool_first_endpoint_is_local(0, leader_host)
            && !cluster.pool_first_endpoint_is_local(0, follower_host),
        "Bug #21 pool_first_endpoint_is_local mismatch",
    )?;

    // Non-leader follower skips periodic local decommission reconciliation without touching gate.
    let follower_gate = MovementGateController::new(
        cluster.config_disks[&follower_host].clone(),
        cluster.pool_first_endpoint_is_local(0, follower_host),
    );
    require(
        follower_gate.reconcile_local_decommission_tick()?
            == WatchdogRefreshOutcome::SkippedNonLeader
            && follower_gate.watchdog_ticks() == 1
            && follower_gate.nonblocking_try_writes() == 0,
        "Bug #21 non-leader node unexpectedly attempted movement gate write",
    )?;

    let leader_gate = MovementGateController::new(
        cluster.config_disks[&leader_host].clone(),
        cluster.pool_first_endpoint_is_local(0, leader_host),
    );

    // Seed empty buckets for real DeleteBucket verification under scanner publication lease.
    let idle_bkt = "bug21-idle-delete";
    cluster.pools[&0].sets[0]
        .put_object(
            "n1",
            idle_bkt,
            "ephemeral",
            b"cleanup",
            PutConditions::default(),
        )
        .await?;
    cluster.pools[&0].sets[0]
        .delete_object_unversioned_absence("n1", idle_bkt, "ephemeral")
        .await?;

    let active_bkt = "bug21-active-delete";
    cluster.pools[&1].sets[0]
        .put_object(
            "n1",
            active_bkt,
            "ephemeral",
            b"cleanup",
            PutConditions::default(),
        )
        .await?;
    cluster.pools[&1].sets[0]
        .delete_object_unversioned_absence("n1", active_bkt, "ephemeral")
        .await?;

    // Seed a live object in Pool 0 for real post-lease decommission recovery.
    let drain_ack = cluster
        .put(
            0,
            "n1",
            "bug21-drain-obj",
            b"bug21-active-decommission-recovery-payload",
        )
        .await?;

    // --- Phase A: Idle cluster + 60s scanner_publication_lease + 30s periodic watchdog tick ---
    let mut now_ms = 0u64;
    let lease = leader_gate
        .acquire_scanner_publication_lease(now_ms, SCANNER_PUBLICATION_LEASE_MS)
        .await;
    now_ms += DECOMMISSION_WATCHDOG_INTERVAL_MS;
    require(
        lease.remaining_ms(now_ms) == 30_000
            && lease.remaining_ms(now_ms) > USAGE_PERSIST_TIMEOUT_MS,
        "Bug #21 Phase A lease timing setup mismatch",
    )?;

    // Periodic 30s watchdog tick on pool leader MUST use non-blocking `try_write_owned()` and
    // return `IdleGateBusyNoOp` (Ok(())) immediately without queueing a blocking writer.
    let idle_tick = leader_gate.reconcile_local_decommission_tick()?;
    require(
        idle_tick == WatchdogRefreshOutcome::IdleGateBusyNoOp
            && leader_gate.idle_busy_noop_count() == 1
            && leader_gate.nonblocking_try_writes() == 1
            && leader_gate.admitted_recoveries().is_empty(),
        format!("Bug #21 idle watchdog tick under scanner lease returned {idle_tick:?}"),
    )?;

    // Concurrent `DeleteBucket` usage cleanup and `ScannerActivity` RPCs proceed immediately
    // with ZERO starvation while the 60s scanner publication lease is still held.
    let idle_del = leader_gate
        .delete_bucket_with_usage_cleanup(
            &cluster.pools[&0].sets[0],
            "n1",
            idle_bkt,
            lease.remaining_ms(now_ms),
        )
        .await?;
    require(
        idle_del.http_status == 200
            && idle_del.outcome == DeleteBucketOutcome::Deleted
            && idle_del.usage_cleaned
            && idle_del.waited_ms == 0,
        format!("Bug #21 idle DeleteBucket failed under scanner lease: {idle_del:?}"),
    )?;

    let idle_activity = leader_gate
        .query_scanner_activity(&cluster.scanner, true)
        .await?;
    require(
        idle_activity.generation == cluster.topology_generation
            && idle_activity.active_pools == vec![0, 1]
            && idle_activity.publication_lease_active
            && idle_activity.waited_ms == 0,
        format!("Bug #21 idle ScannerActivity stalled under scanner lease: {idle_activity:?}"),
    )?;

    // --- Phase B: Active persisted decommission while gate is read-held ---
    let persisted_decomm = PoolStatusMeta {
        active_decommission_pool: Some(0),
        target_pool: Some(1),
        generation: cluster.topology_generation,
    };
    leader_gate
        .persist_pool_status_meta(&persisted_decomm)
        .await?;
    now_ms += 15_000; // t = 45s; 15s remaining on scanner publication lease.

    // Watchdog loads persisted metadata outside gate, tries `try_write_owned()`, and returns
    // a retryable deferral error WITHOUT queueing a blocking fair-RwLock writer.
    let deferred_err = leader_gate
        .reconcile_local_decommission_tick()
        .expect_err("active persisted decommission must defer while movement gate is read-held");
    require(
        deferred_err == GateError::MovementGateBusyDeferred { pool_id: 0 }
            && deferred_err.preflight_class() == PreflightErrorClass::Retryable
            && leader_gate.retryable_deferral_count() == 1
            && leader_gate.admitted_recoveries().is_empty(),
        format!("Bug #21 active decommission deferral wrong: {deferred_err:?}"),
    )?;

    // Even AFTER an active decommission deferral, concurrent `DeleteBucket` usage cleanup and
    // `ScannerActivity` RPC readers MUST still proceed without starvation!
    let active_del = leader_gate
        .delete_bucket_with_usage_cleanup(
            &cluster.pools[&1].sets[0],
            "n1",
            active_bkt,
            lease.remaining_ms(now_ms),
        )
        .await?;
    require(
        active_del.http_status == 200
            && active_del.outcome == DeleteBucketOutcome::Deleted
            && active_del.usage_cleaned
            && active_del.waited_ms == 0,
        format!("Bug #21 DeleteBucket starved after active decommission deferral: {active_del:?}"),
    )?;

    let active_activity = leader_gate
        .query_scanner_activity(&cluster.scanner, true)
        .await?;
    require(
        active_activity.waited_ms == 0
            && active_activity.publication_lease_active
            && active_activity.active_pools == vec![0, 1],
        format!("Bug #21 ScannerActivity starved after active deferral: {active_activity:?}"),
    )?;

    // Spawn concurrent readers on the real Tokio RwLock to verify async tasks complete immediately.
    let concurrent_readers: Vec<_> = (0..4)
        .map(|_| {
            let gate = leader_gate.gate.clone();
            tokio::spawn(async move {
                let _guard = gate.read_owned().await;
            })
        })
        .collect();
    for handle in concurrent_readers {
        handle
            .await
            .map_err(|e| GateError::Data(format!("concurrent reader task failed: {e}")))?;
    }

    // Release 60s scanner publication lease -> next watchdog tick admits decommission recovery!
    drop(lease);
    now_ms = SCANNER_PUBLICATION_LEASE_MS;
    let admitted = leader_gate.reconcile_local_decommission_tick()?;
    require(
        admitted == WatchdogRefreshOutcome::AdmittedDecommissionRecovery { pool_id: 0 }
            && leader_gate.in_memory_meta() == persisted_decomm
            && leader_gate.admitted_recoveries() == vec![0],
        format!("Bug #21 watchdog failed to admit recovery after lease release: {admitted:?}"),
    )?;

    // Execute the admitted Pool 0 -> Pool 1 decommission recovery durably and reset status to idle.
    let recovery_target = leader_gate
        .in_memory_meta()
        .target_pool
        .ok_or(GateError::Drift)?;
    cluster
        .change_state(0, State::Active, State::Draining)
        .await?;
    let moved = cluster
        .move_key_safely(0, recovery_target, "bug21-drain-obj", MoveFaultHook::None)
        .await?;
    require(
        moved == drain_ack,
        "Bug #21 admitted decommission recovery altered migrated payload",
    )?;
    cluster
        .change_state(0, State::Draining, State::Complete)
        .await?;
    leader_gate
        .persist_pool_status_meta(&PoolStatusMeta {
            active_decommission_pool: None,
            target_pool: None,
            generation: cluster.topology_generation,
        })
        .await?;
    let post_recovery_tick = leader_gate.reconcile_local_decommission_tick()?;
    require(
        post_recovery_tick == WatchdogRefreshOutcome::RefreshedIdle
            && leader_gate
                .in_memory_meta()
                .active_decommission_pool
                .is_none()
            && leader_gate.watchdog_ticks() == 4
            && leader_gate.nonblocking_try_writes() == 4,
        format!("Bug #21 post-recovery idle refresh wrong: {post_recovery_tick:?}"),
    )?;

    // --- Phase C: Negative control proving legacy blocking `write_owned().await` starves readers ---
    let neg_bkt = "bug21-neg-starved-delete";
    cluster.pools[&1].sets[0]
        .put_object(
            "n1",
            neg_bkt,
            "ephemeral",
            b"starved",
            PutConditions::default(),
        )
        .await?;
    cluster.pools[&1].sets[0]
        .delete_object_unversioned_absence("n1", neg_bkt, "ephemeral")
        .await?;

    now_ms += DECOMMISSION_WATCHDOG_INTERVAL_MS; // t = 90s
    let neg_lease = leader_gate
        .acquire_scanner_publication_lease(now_ms, SCANNER_PUBLICATION_LEASE_MS)
        .await;
    now_ms += DECOMMISSION_WATCHDOG_INTERVAL_MS; // t = 120s; 30s remaining on lease.

    // Queue legacy blocking writer (`write_owned().await`) on the fair `tokio::sync::RwLock`.
    let legacy_writer = leader_gate.spawn_legacy_blocking_refresh_pool_status_meta();
    tokio::task::yield_now().await;
    require(
        !legacy_writer.is_finished(),
        "Bug #21 negative control: legacy blocking writer unexpectedly acquired gate during lease",
    )?;

    // Spawn a subsequent `ScannerActivity` reader and prove it is strictly starved behind the
    // queued blocking writer until `neg_lease` drops.
    let starved_gate = leader_gate.gate.clone();
    let starved_activity_task = tokio::spawn(async move {
        let _guard = starved_gate.read_owned().await;
    });
    for _ in 0..3 {
        tokio::task::yield_now().await;
    }
    require(
        !starved_activity_task.is_finished(),
        "Bug #21 negative control: fair RwLock did not starve subsequent reader behind blocking writer",
    )?;
    require(
        matches!(
            leader_gate
                .query_scanner_activity(&cluster.scanner, true)
                .await,
            Err(GateError::Conflict(_))
        ),
        "Bug #21 negative control: ScannerActivity did not observe fair-RwLock writer starvation",
    )?;

    // `DeleteBucket` usage cleanup hits `usage_persist_task_timed_out` (HTTP 503).
    let starved_del_err = leader_gate
        .delete_bucket_with_usage_cleanup(
            &cluster.pools[&1].sets[0],
            "n1",
            neg_bkt,
            neg_lease.remaining_ms(now_ms),
        )
        .await
        .expect_err("legacy blocking writer must trigger usage_persist_task_timed_out");
    require(
        starved_del_err
            == GateError::UsagePersistTimedOut {
                waited_ms: USAGE_PERSIST_TIMEOUT_MS,
            },
        format!("Bug #21 negative control expected UsagePersistTimedOut, got {starved_del_err:?}"),
    )?;

    // Dropping the 60s scanner publication lease unblocks the legacy writer and then the starved reader.
    drop(neg_lease);
    legacy_writer
        .await
        .map_err(|e| GateError::Data(format!("legacy writer join failed: {e}")))??;
    starved_activity_task
        .await
        .map_err(|e| GateError::Data(format!("starved activity join failed: {e}")))?;

    // Once unblocked, `DeleteBucket` succeeds cleanly and survives full restart.
    let recovered_del = leader_gate
        .delete_bucket_with_usage_cleanup(&cluster.pools[&1].sets[0], "n1", neg_bkt, 0)
        .await?;
    require(
        recovered_del.http_status == 200 && recovered_del.outcome == DeleteBucketOutcome::Deleted,
        format!("Bug #21 post-unblock DeleteBucket failed: {recovered_del:?}"),
    )?;

    let reopened = cluster.restart()?;
    require(
        reopened.pools[&1]
            .cluster_for("bug21-drain-obj")
            .get_object("n1", BUCKET, "bug21-drain-obj")
            .await?
            == drain_ack,
        "Bug #21 migrated object missing or altered after restart",
    )?;

    checks.evidence(json!({
        "rsi_bug": 21,
        "non_leader_skipped": true,
        "idle_busy_noop_without_starvation": true,
        "active_decommission_retryable_deferral": true,
        "readers_unstarved_under_active_deferral": {
            "delete_bucket_http_status": 200,
            "scanner_activity_waited_ms": 0,
        },
        "recovery_admitted_after_lease_release": true,
        "legacy_blocking_writer_starvation_reproduced": {
            "delete_bucket_error": "usage_persist_task_timed_out",
            "delete_bucket_http_status": 503,
            "scanner_activity_starved_until_lease_release": true,
        },
    }));
    Ok(())
}

/// Bug #22 regression (`rustfs/rustfs#9942` commit `04a97e686`):
/// - **22A**: Stale `delete_recovery_runtime` hints for deleted/retired buckets are dropped on
///   `BucketNotFound` with zero leaked `pending_keys` / zero `failed` spin (while transient
///   `MissingQuorum` partitions never falsely drop live bucket hints).
/// - **22B**: Returning partitioned remote peers immediately wake `MissingQuorum` waiters on
///   the affected erasure set (without waking unrelated sets) instead of waiting for local-only
///   30s inventory refresh or exponential backoff.
/// - **22C**: Ordinary `DeleteBucket` immediately after a network partition heals and objects
///   were quorum-deleted non-destructively settles pending delete-recovery receipts & stale
///   copies before failing with `409 BucketNotEmpty` (`orphan_directory`), while preserving raw
///   metadata-less residue untouched.
/// - **22D**: Multi-receipt `AdoptCommit` selects a per-copy matching receipt authority (with
///   zero `OutdatedXLMeta` loops) and classifies witness-only / unadoptable null conflicts
///   cleanly while leaving conflicting live null copies intact.
async fn rsi_bug22_delete_recovery_runtime_and_delete_bucket(
    seed: u64,
    checks: &mut Checks<'_>,
    log: &FingerprintLog,
) -> Result<(), GateError> {
    let p0 = spec(0, 4, 4, None, None);
    let p1 = spec(1, 4, 4, None, None);
    let mut cluster = Deployment::start(initial(p0), seed ^ 0xB022, log.clone()).await?;
    let target = append(&cluster.config, p1);
    cluster.hot_expand_direct(target, Commit::Normal).await?;

    let set0_id = ErasureSetId {
        pool_idx: 0,
        set_idx: 0,
    };
    let set1_id = ErasureSetId {
        pool_idx: 1,
        set_idx: 0,
    };

    // --- Part 22C + 22A: Immediate DeleteBucket after partition-healed quorum delete
    //     (including nested `dir/sub/k3` key!), followed by stale hint drop on BucketNotFound
    //     driven through `Deployment`'s wired `DeleteRecoveryRuntime` ---
    let bkt_healed = "bug22c-healed-bkt";
    cluster.pools[&0].sets[0]
        .put_object("n1", bkt_healed, "k1", b"22c-v1", PutConditions::default())
        .await?;
    let k2_v1 = cluster.pools[&0].sets[0]
        .put_object(
            "n1",
            bkt_healed,
            "k2",
            b"22c-k2-v1",
            PutConditions::default(),
        )
        .await?;
    let k2_v2 = cluster.pools[&0].sets[0]
        .put_object(
            "n1",
            bkt_healed,
            "k2",
            b"22c-k2-v2",
            PutConditions::default(),
        )
        .await?;
    cluster.pools[&0].sets[0]
        .put_object(
            "n1",
            bkt_healed,
            "nested/sub/k3",
            b"22c-nested-k3",
            PutConditions::default(),
        )
        .await?;
    let pure_rb = RollbackBackupMeta {
        bucket: bkt_healed.to_string(),
        key: "k2".to_string(),
        old_data_dir: k2_v1.version_id.clone(),
        old_generation: k2_v1.generation,
        new_data_dir: k2_v2.version_id.clone(),
        new_generation: k2_v2.generation,
        is_pure_write_rollback: true,
    };
    cluster.pools[&0].sets[0]
        .write_rollback_backup("n4", 0, bkt_healed, "k2", "rb-22c", &pure_rb)
        .await?;

    cluster.pools[&0].sets[0].network.isolate_node("n4");
    let d1 = cluster
        .delete_object_unversioned_with_receipt(0, 0, "n1", bkt_healed, "k1", 0)
        .await?;
    let d2 = cluster
        .delete_object_unversioned_with_receipt(0, 0, "n1", bkt_healed, "k2", 0)
        .await?;
    let d3 = cluster
        .delete_object_unversioned_with_receipt(0, 0, "n1", bkt_healed, "nested/sub/k3", 0)
        .await?;
    require(
        d1.pending_recovery
            && d2.pending_recovery
            && d3.pending_recovery
            && d1.acked_drives == 12
            && d2.acked_drives == 12
            && d3.acked_drives == 12
            && cluster.delete_recovery_pending_for_set(set0_id).len() == 3,
        format!("Bug #22C partitioned quorum delete state mismatch: d1={d1:?} d2={d2:?} d3={d3:?}"),
    )?;

    cluster.enqueue_delete_recovery_hint(set0_id, "bug22a-retired-bucket", "stale", 7, 0);

    // Heal partition and IMMEDIATELY run ordinary DeleteBucket (before background recovery runs).
    cluster.pools[&0].sets[0].network.heal_all();
    require(
        matches!(
            cluster.pools[&0].sets[0]
                .delete_bucket("n1", bkt_healed)
                .await?,
            DeleteBucketOutcome::BucketNotEmpty { .. }
        ),
        "Bug #22C pre-fix naive delete_bucket did not hit BucketNotEmpty on pending recovery residue",
    )?;
    let settled_del = cluster
        .delete_bucket_with_recovery_settlement(0, 0, "n1", bkt_healed)
        .await?;
    require(
        settled_del.http_status == 200
            && settled_del.outcome == DeleteBucketOutcome::Deleted
            && settled_del.settled_keys == 3
            && settled_del.settled_stale_copies == 12
            && settled_del.cleaned_receipts == 36
            && settled_del.preserved_raw_residue.is_empty(),
        format!("Bug #22C immediate DeleteBucket settlement wrong: {settled_del:?}"),
    )?;

    // Bug #22A: Stale hints for deleted & retired buckets are dropped cleanly on BucketNotFound
    // via `Deployment`'s wired `DeleteRecoveryRuntime`.
    let drop_res = cluster.poll_delete_recovery(set0_id, "n1", 0).await?;
    let m_22a = cluster.delete_recovery_metrics();
    require(
        drop_res.len() == 4
            && drop_res
                .iter()
                .all(|r| matches!(r, DeleteRecoveryStepResult::DroppedBucketNotFound { .. }))
            && m_22a.pending_keys == 0
            && m_22a.dropped_bucket_not_found == 4
            && m_22a.failed_spins == 0,
        format!("Bug #22A failed to drop BucketNotFound hints cleanly: {drop_res:?}, {m_22a:?}"),
    )?;
    for tick in 1..=6u64 {
        require(
            cluster
                .poll_delete_recovery(set0_id, "n1", tick * 5_000)
                .await?
                .is_empty(),
            "Bug #22A dropped hints resurfaced on subsequent ticks",
        )?;
    }

    // Bug #22A negative control: legacy runtime leaks pending_keys and spins failed_spins.
    let mut legacy_22a = DeleteRecoveryRuntime::new(DeleteRecoveryRuntimeMode::LegacyPreBug22);
    legacy_22a.enqueue_hint(set0_id, bkt_healed, "k1", d1.receipt.delete_generation, 0);
    legacy_22a.enqueue_hint(set0_id, "bug22a-retired-bucket", "stale", 7, 0);
    for t in [0u64, 1_000, 3_000, 7_000, 15_000] {
        let _ = legacy_22a
            .poll_due(set0_id, &cluster.pools[&0].sets[0], "n1", t)
            .await;
    }
    let lm_22a = legacy_22a.metrics();
    require(
        lm_22a.pending_keys == 2
            && lm_22a.dropped_bucket_not_found == 0
            && lm_22a.failed_spins >= 8,
        format!("Bug #22A legacy negative control did not reproduce pending_keys leak: {lm_22a:?}"),
    )?;

    // Bug #22C raw metadata-less residue guard: settle quorum-deleted key while preserving raw
    // metadata-less directory & top-level file untouched and returning 409 BucketNotEmpty.
    let bkt_raw = "bug22c-raw-residue";
    cluster.pools[&0].sets[0]
        .put_object(
            "n1",
            bkt_raw,
            "settled-ok",
            b"ephemeral",
            PutConditions::default(),
        )
        .await?;
    cluster.pools[&0].sets[0].network.isolate_node("n4");
    cluster.pools[&0].sets[0]
        .delete_object_unversioned_absence_with_receipt("n1", bkt_raw, "settled-ok")
        .await?;
    cluster.pools[&0].sets[0].network.heal_all();

    let raw_dir_bytes = Bytes::from_static(b"raw-metadata-less-dir-data");
    let raw_file_bytes = Bytes::from_static(b"raw-top-level-file-data");
    cluster.pools[&0].sets[0].nodes["n2"].disks[0]
        .create_dir_all(&format!("{bkt_raw}/raw-orphan-dir"))
        .await
        .map_err(|_| GateError::Persistence)?;
    write_durable(
        &cluster.pools[&0].sets[0].nodes["n2"].disks[0],
        &format!("{bkt_raw}/raw-orphan-dir/raw.bin"),
        raw_dir_bytes.clone(),
    )
    .await?;
    crate::ecstore::fsync_dir_chain(
        &cluster.pools[&0].sets[0].nodes["n2"].disks[0],
        &format!("{bkt_raw}/raw-orphan-dir"),
    )
    .await
    .map_err(|_| GateError::Persistence)?;
    write_durable(
        &cluster.pools[&0].sets[0].nodes["n3"].disks[1],
        &format!("{bkt_raw}/raw-top.dat"),
        raw_file_bytes.clone(),
    )
    .await?;
    crate::ecstore::fsync_dir_chain(&cluster.pools[&0].sets[0].nodes["n3"].disks[1], bkt_raw)
        .await
        .map_err(|_| GateError::Persistence)?;

    let raw_res = cluster
        .delete_bucket_with_recovery_settlement(0, 0, "n1", bkt_raw)
        .await?;
    require(
        raw_res.http_status == 409
            && matches!(raw_res.outcome, DeleteBucketOutcome::BucketNotEmpty { .. })
            && raw_res.settled_keys == 1
            && raw_res.preserved_raw_residue
                == vec!["raw-orphan-dir".to_string(), "raw-top.dat".to_string()],
        format!("Bug #22C raw residue guard failed: {raw_res:?}"),
    )?;
    require(
        cluster.pools[&0].sets[0].nodes["n2"].disks[0]
            .read_file(&format!("{bkt_raw}/raw-orphan-dir/raw.bin"))
            .await
            .map_err(|_| GateError::Persistence)?
            == raw_dir_bytes
            && cluster.pools[&0].sets[0].nodes["n3"].disks[1]
                .read_file(&format!("{bkt_raw}/raw-top.dat"))
                .await
                .map_err(|_| GateError::Persistence)?
                == raw_file_bytes,
        "Bug #22C raw metadata-less residue was mutated during DeleteBucket settlement",
    )?;

    // --- Part 22B: Returning partitioned remote peer immediately wakes MissingQuorum waiters
    //     on `Deployment`'s wired `DeleteRecoveryRuntime` ---
    let bkt_wake = "bug22b-wake-bkt";
    cluster.pools[&0].sets[0]
        .put_object("n1", bkt_wake, "obj", b"22b-data", PutConditions::default())
        .await?;
    cluster.pools[&0].sets[0].network.isolate_node("n4");
    let wake_del = cluster
        .delete_object_unversioned_with_receipt(0, 0, "n1", bkt_wake, "obj", 0)
        .await?;
    require(
        wake_del.pending_recovery,
        "Bug #22B partitioned delete did not record pending_recovery",
    )?;
    cluster.pools[&0].sets[0].network.isolate_node("n3");

    cluster.pools[&1].sets[0]
        .put_object(
            "n1",
            "bug22b-other-set",
            "obj",
            b"other-set-data",
            PutConditions::default(),
        )
        .await?;
    cluster.pools[&1].sets[0].network.isolate_node("n3");
    cluster.pools[&1].sets[0].network.isolate_node("n4");
    cluster.enqueue_delete_recovery_hint(set1_id, "bug22b-other-set", "obj", 2, 0);

    for t in [0u64, 1_000, 3_000, 7_000, 15_000] {
        let _ = cluster.poll_delete_recovery(set0_id, "n1", t).await?;
        let _ = cluster.poll_delete_recovery(set1_id, "n1", t).await?;
    }
    let set0_parked = cluster.delete_recovery_pending_for_set(set0_id);
    let set1_parked = cluster.delete_recovery_pending_for_set(set1_id);
    require(
        set0_parked.len() == 1
            && set0_parked[0].waiting_missing_quorum
            && set0_parked[0].next_retry_at_ms == 31_000
            && set1_parked.len() == 1
            && set1_parked[0].waiting_missing_quorum
            && set1_parked[0].next_retry_at_ms == 31_000,
        format!(
            "Bug #22B MissingQuorum backoff setup wrong: s0={set0_parked:?} s1={set1_parked:?}"
        ),
    )?;

    // Remote peers return on Pool 0 Set 0 at t=15_250ms (15.75s before backoff / 30s local refresh).
    let t_return = 15_250u64;
    let woken = cluster.heal_set_and_notify_peer_return(0, 0, "n4", t_return)?;
    require(
        woken == 1
            && cluster.delete_recovery_pending_for_set(set1_id)[0].next_retry_at_ms == 31_000,
        format!("Bug #22B remote peer wakeup scoping wrong: woken={woken}"),
    )?;
    let wake_step = cluster
        .poll_delete_recovery(set0_id, "n1", t_return)
        .await?;
    require(
        wake_step
            == vec![DeleteRecoveryStepResult::Settled {
                bucket: bkt_wake.to_string(),
                key: "obj".to_string(),
            }]
            && cluster.delete_recovery_pending_for_set(set0_id).is_empty()
            && cluster.delete_recovery_metrics().remote_peer_wakeups == 1
            && cluster.pools[&0].sets[0]
                .delete_bucket("n1", bkt_wake)
                .await?
                == DeleteBucketOutcome::Deleted,
        format!("Bug #22B prompt wakeup settlement failed: {wake_step:?}"),
    )?;

    // Bug #22B negative control: legacy runtime ignores remote peer return and stays stalled.
    let neg_wake_cluster = SimCluster::new(cluster.pools[&0].sets[0].topology, seed ^ 0x22B1);
    neg_wake_cluster
        .put_object("n1", bkt_wake, "obj", b"22b-neg", PutConditions::default())
        .await?;
    neg_wake_cluster.network.isolate_node("n4");
    let neg_wake_del = neg_wake_cluster
        .delete_object_unversioned_absence_with_receipt("n1", bkt_wake, "obj")
        .await?;
    neg_wake_cluster.network.isolate_node("n3");
    let mut legacy_22b = DeleteRecoveryRuntime::new(DeleteRecoveryRuntimeMode::LegacyPreBug22);
    legacy_22b.enqueue_hint(
        set0_id,
        bkt_wake,
        "obj",
        neg_wake_del.receipt.delete_generation,
        0,
    );
    for t in [0u64, 1_000, 3_000, 7_000, 15_000] {
        let _ = legacy_22b
            .poll_due(set0_id, &neg_wake_cluster, "n1", t)
            .await;
    }
    neg_wake_cluster.network.heal_all();
    require(
        legacy_22b.on_remote_peer_returned(set0_id, "n4", t_return) == 0
            && legacy_22b
                .poll_due(set0_id, &neg_wake_cluster, "n1", 29_000)
                .await
                .is_empty()
            && legacy_22b.pending_count() == 1,
        "Bug #22B legacy negative control unexpectedly woke before backoff / 30s local refresh",
    )?;

    // --- Part 22D: Multi-receipt per-copy authority selection & witness-only null conflict ---
    // Clear unrelated set1 waiter now that set1 heals.
    cluster.pools[&1].sets[0].network.heal_all();
    cluster.pools[&1].sets[0]
        .delete_object_unversioned_absence("n1", "bug22b-other-set", "obj")
        .await?;
    cluster.pools[&1].sets[0]
        .delete_bucket("n1", "bug22b-other-set")
        .await?;
    let _ = cluster.poll_delete_recovery(set1_id, "n1", 31_000).await?;

    let bkt_multi = "bug22d-multi-receipt";
    let key_multi = "divergent-copies";
    let mv1 = cluster.pools[&1].sets[0]
        .put_object("n1", bkt_multi, key_multi, b"mv1", PutConditions::default())
        .await?;
    cluster.pools[&1].sets[0].set_drive_offline("n4", 0, true);
    let mv2 = cluster.pools[&1].sets[0]
        .put_object("n1", bkt_multi, key_multi, b"mv2", PutConditions::default())
        .await?;
    cluster.pools[&1].sets[0].set_drive_offline("n4", 1, true);
    let multi_del_gen = cluster.pools[&1].sets[0]
        .delete_object_unversioned_absence("n1", bkt_multi, key_multi)
        .await?;
    require(
        multi_del_gen == 3,
        format!("Bug #22D expected multi_del_gen=3, got {multi_del_gen}"),
    )?;
    cluster.pools[&1].sets[0].set_drive_offline("n4", 0, false);
    cluster.pools[&1].sets[0].set_drive_offline("n4", 1, false);

    let rcpt_n1 = DeleteReceipt {
        receipt_id: "rcpt-01-v1".to_string(),
        authority_peer: "n1".to_string(),
        bucket: bkt_multi.to_string(),
        key: key_multi.to_string(),
        delete_generation: 2,
        target_version_id: Some(mv1.version_id.clone()),
        kind: DeleteReceiptKind::CommitAuthority,
    };
    let rcpt_n2 = DeleteReceipt {
        receipt_id: "rcpt-02-v2".to_string(),
        authority_peer: "n2".to_string(),
        bucket: bkt_multi.to_string(),
        key: key_multi.to_string(),
        delete_generation: 3,
        target_version_id: Some(mv2.version_id.clone()),
        kind: DeleteReceiptKind::CommitAuthority,
    };
    for drive_idx in 0..4 {
        cluster.pools[&1].sets[0]
            .plant_delete_receipt("n1", drive_idx, bkt_multi, key_multi, &rcpt_n1)
            .await?;
        cluster.pools[&1].sets[0]
            .plant_delete_receipt("n2", drive_idx, bkt_multi, key_multi, &rcpt_n2)
            .await?;
        cluster.pools[&1].sets[0]
            .plant_delete_receipt("n3", drive_idx, bkt_multi, key_multi, &rcpt_n2)
            .await?;
    }

    let adopted = cluster.pools[&1].sets[0]
        .recover_unversioned_delete_multi_receipt(
            "n1",
            bkt_multi,
            key_multi,
            None,
            AdoptCommitSelectionMode::PerCopyMatchingAuthority,
        )
        .await?;
    require(
        adopted
            == DeleteRecoveryOutcome::MultiReceiptAdoptedAndSettled {
                superseded_drives_adopted: 2,
                rollback_backups_settled: 1,
                receipts_cleaned: 12,
                selected_authorities: vec![
                    (12, "n1".to_string(), "rcpt-01-v1".to_string()),
                    (13, "n2".to_string(), "rcpt-02-v2".to_string()),
                ],
            }
            && cluster.pools[&1].sets[0]
                .delete_bucket("n1", bkt_multi)
                .await?
                == DeleteBucketOutcome::Deleted,
        format!("Bug #22D per-copy multi-receipt authority selection failed: {adopted:?}"),
    )?;

    // Bug #22D negative control A: legacy single-receipt selection hits OutdatedXLMeta.
    let neg_multi = SimCluster::new(cluster.pools[&1].sets[0].topology, seed ^ 0x22D1);
    let nmv1 = neg_multi
        .put_object("n1", bkt_multi, key_multi, b"mv1", PutConditions::default())
        .await?;
    neg_multi.set_drive_offline("n4", 0, true);
    let nmv2 = neg_multi
        .put_object("n1", bkt_multi, key_multi, b"mv2", PutConditions::default())
        .await?;
    neg_multi.set_drive_offline("n4", 1, true);
    neg_multi
        .delete_object_unversioned_absence("n1", bkt_multi, key_multi)
        .await?;
    neg_multi.set_drive_offline("n4", 0, false);
    neg_multi.set_drive_offline("n4", 1, false);
    let neg_r1 = DeleteReceipt {
        target_version_id: Some(nmv1.version_id),
        ..rcpt_n1
    };
    let neg_r2 = DeleteReceipt {
        target_version_id: Some(nmv2.version_id),
        ..rcpt_n2
    };
    for drive_idx in 0..4 {
        neg_multi
            .plant_delete_receipt("n1", drive_idx, bkt_multi, key_multi, &neg_r1)
            .await?;
        neg_multi
            .plant_delete_receipt("n2", drive_idx, bkt_multi, key_multi, &neg_r2)
            .await?;
        neg_multi
            .plant_delete_receipt("n3", drive_idx, bkt_multi, key_multi, &neg_r2)
            .await?;
    }
    require(
        matches!(
            neg_multi
                .recover_unversioned_delete_multi_receipt(
                    "n1",
                    bkt_multi,
                    key_multi,
                    None,
                    AdoptCommitSelectionMode::LegacySingleReceipt,
                )
                .await,
            Err(StoreError::OutdatedXLMeta {
                drive_slot: 13,
                local_generation: 2,
                receipt_delete_generation: 2,
                receipt_kind: DeleteReceiptKind::CommitAuthority,
            })
        ),
        "Bug #22D legacy single-receipt negative control did not hit OutdatedXLMeta",
    )?;

    // Bug #22D witness-only / unadoptable null conflict classification via `Deployment` runtime
    // (vs legacy `OutdatedXLMeta` loop).
    let bkt_witness = "bug22d-witness-conflict";
    let key_witness = "live-null";
    let wv1 = cluster.pools[&1].sets[0]
        .put_object(
            "n1",
            bkt_witness,
            key_witness,
            b"preserve-me",
            PutConditions::default(),
        )
        .await?;
    cluster.pools[&1].sets[0].set_drive_offline("n4", 0, true);
    cluster.pools[&1].sets[0]
        .delete_object_unversioned_absence("n1", bkt_witness, key_witness)
        .await?;
    cluster.pools[&1].sets[0].set_drive_offline("n4", 0, false);
    let witness_rcpt = DeleteReceipt {
        receipt_id: "witness-01-n1".to_string(),
        authority_peer: "n1".to_string(),
        bucket: bkt_witness.to_string(),
        key: key_witness.to_string(),
        delete_generation: 2,
        target_version_id: Some(wv1.version_id.clone()),
        kind: DeleteReceiptKind::WitnessOnly,
    };
    for node in ["n1", "n2", "n3"] {
        for drive_idx in 0..4 {
            cluster.pools[&1].sets[0]
                .plant_delete_receipt(node, drive_idx, bkt_witness, key_witness, &witness_rcpt)
                .await?;
        }
    }

    cluster.enqueue_delete_recovery_hint(set1_id, bkt_witness, key_witness, 2, 40_000);
    let witness_step = cluster.poll_delete_recovery(set1_id, "n1", 40_000).await?;
    let m_22d = cluster.delete_recovery_metrics();
    require(
        witness_step
            == vec![DeleteRecoveryStepResult::ParkedUnadoptableConflict {
                bucket: bkt_witness.to_string(),
                key: key_witness.to_string(),
                outcome: DeleteRecoveryOutcome::UnadoptableNullConflict {
                    drive_slot: 12,
                    copy_generation: 1,
                    copy_version_id: wv1.version_id.clone(),
                    witness_only_receipts: 1,
                    outdated_xl_meta_retries: 0,
                },
            }]
            && m_22d.pending_keys == 0
            && m_22d.unadoptable_conflicts_parked == 1
            && m_22d.outdated_xl_meta_errors == 0
            && m_22d.failed_spins == 0
            && cluster.pools[&1].sets[0].nodes["n4"].disks[0]
                .read_file(&format!("{bkt_witness}/{key_witness}/xl.meta"))
                .await
                .is_ok(),
        format!(
            "Bug #22D witness-only conflict classification failed: {witness_step:?}, {m_22d:?}"
        ),
    )?;

    let mut legacy_22d = DeleteRecoveryRuntime::new(DeleteRecoveryRuntimeMode::LegacyPreBug22);
    legacy_22d.enqueue_hint(set1_id, bkt_witness, key_witness, 2, 0);
    for t in [0u64, 1_000, 3_000, 7_000] {
        let _ = legacy_22d
            .poll_due(set1_id, &cluster.pools[&1].sets[0], "n1", t)
            .await;
    }
    let lm_22d = legacy_22d.metrics();
    require(
        lm_22d.pending_keys == 1
            && lm_22d.unadoptable_conflicts_parked == 0
            && lm_22d.outdated_xl_meta_errors == 4
            && lm_22d.failed_spins == 4,
        format!("Bug #22D legacy witness-only OutdatedXLMeta loop control failed: {lm_22d:?}"),
    )?;

    // Full cluster restart durability verification: deleted bucket stays deleted, raw
    // metadata-less residue remains durably intact, and durable pending receipts rehydrate
    // into `Deployment::delete_recovery` across restart.
    let reopened = cluster.restart()?;
    require(
        !reopened.pools[&0].sets[0]
            .bucket_exists("n1", bkt_healed)
            .await?
            && reopened.pools[&0].sets[0].nodes["n2"].disks[0]
                .read_file(&format!("{bkt_raw}/raw-orphan-dir/raw.bin"))
                .await
                .map_err(|_| GateError::Persistence)?
                == raw_dir_bytes
            && reopened.pools[&0].sets[0].nodes["n3"].disks[1]
                .read_file(&format!("{bkt_raw}/raw-top.dat"))
                .await
                .map_err(|_| GateError::Persistence)?
                == raw_file_bytes
            && reopened
                .delete_recovery_pending_for_set(set1_id)
                .iter()
                .any(|h| h.bucket == bkt_witness && h.key == key_witness),
        "Bug #22 post-restart durability & receipt rehydration verification failed",
    )?;

    checks.evidence(json!({
        "rsi_bug": 22,
        "bug22a_bucket_not_found_dropped": {
            "dropped_hints": 4,
            "pending_keys": 0,
            "failed_spins": 0,
            "legacy_leaked_pending_keys": lm_22a.pending_keys,
        },
        "bug22b_remote_peer_return_wakeup": {
            "woken_on_affected_set": woken,
            "wake_latency_ms": 0,
            "unrelated_set_untouched": true,
            "legacy_stalled_until_backoff": true,
        },
        "bug22c_delete_bucket_recovery_settlement": {
            "immediate_delete_http_status": 200,
            "settled_keys": 3,
            "nested_keys_settled": true,
            "settled_stale_copies": 12,
            "cleaned_receipts": 36,
            "raw_residue_preserved_http_status": 409,
        },
        "bug22d_multi_receipt_adopt_commit": {
            "per_copy_authorities_selected": [
                {"slot": 12, "peer": "n1", "receipt_id": "rcpt-01-v1"},
                {"slot": 13, "peer": "n2", "receipt_id": "rcpt-02-v2"},
            ],
            "witness_only_conflict_classified_without_loop": true,
            "legacy_outdated_xl_meta_loop_count": lm_22d.outdated_xl_meta_errors,
        },
    }));
    Ok(())
}

pub(crate) async fn run(
    seed: u64,
    probes: &ProbeRegistry,
    trace: &mut Vec<String>,
) -> (u64, Vec<String>) {
    let log = FingerprintLog::default();
    for id in required_probes() {
        probes.register_must_hit(&id, AssertionKind::Reachable);
    }
    let mut checks = Checks {
        probes,
        trace,
        operations: 0,
    };
    checks.evidence(json!({
        "evidence_kind": "dst_model",
        "admission_policy": "uniform-stripe-width-and-ec-parity",
        "hot_execution": "direct-api-and-file-staged",
        "supports_1x1_expansion": true,
        "rejects_mixed_stripe_width": true,
    }));

    let result = startup_matrix(seed, &mut checks, &log).await;
    checks.step("startup_matrix", result);
    let result = rejected_expansions(seed, &mut checks, &log).await;
    checks.step("rejection_matrix", result);
    let result = direct_and_file_staged_hot_expand(seed, &mut checks, &log).await;
    checks.step("direct_and_file_staged_hot_expand", result);
    let result = persistence_faults(seed, &mut checks, &log).await;
    checks.step("persist_failure", result);
    let result = crash_partial_commit_and_retry(seed, &mut checks, &log).await;
    checks.step("crash_partial_commit_and_retry", result);
    let result = generation_fencing(seed, &mut checks, &log).await;
    checks.step("generation_fencing", result);
    checks.step("runtime_only_config", runtime_only_config(seed, &log).await);
    let result = inherited_parity(seed, &mut checks, &log).await;
    checks.step("inherited_parity", result);
    let result = identical_volumes_config_drift(seed, &mut checks, &log).await;
    checks.step("identical_volumes_config_drift", result);
    let result = drift(seed, true, &log).await;
    checks.step("peer_drift", result);
    let result = drift(seed, false, &log).await;
    checks.step("disk_format_drift", result);
    let result = rolling_and_full_restart(seed, &mut checks, &log).await;
    checks.step("rolling_and_full_restart", result);
    let result = host_quorum(seed, &mut checks, &log).await;
    checks.step("host_quorum", result);
    let result = rebalance_safety(seed, &mut checks, &log).await;
    checks.step("rebalance_safety", result);
    let result = decommission_safety(seed, &mut checks, &log).await;
    checks.step("decommission_safety", result);
    let result = rsi_bug15_superseded_null_delete_recovery(seed, &mut checks, &log).await;
    checks.step("rsi_bug15_superseded_null_delete_recovery", result);
    let result = rsi_bug16_heterogeneous_three_pool_w16(seed, &mut checks, &log).await;
    checks.step("rsi_bug16_heterogeneous_three_pool_w16", result);
    let result = rsi_bug17_standby_format_init_retryable_preflight(seed, &mut checks, &log).await;
    checks.step("rsi_bug17_standby_format_init_retryable_preflight", result);
    let result =
        rsi_bug18_divergent_rollback_and_absence_delete_bucket(seed, &mut checks, &log).await;
    checks.step(
        "rsi_bug18_divergent_rollback_and_absence_delete_bucket",
        result,
    );
    let result = rsi_bug19_scanner_leader_hot_reload_rebind(seed, &mut checks, &log).await;
    checks.step("rsi_bug19_scanner_leader_hot_reload_rebind", result);
    let result = rsi_bug21_watchdog_nonblocking_movement_gate(seed, &mut checks, &log).await;
    checks.step("rsi_bug21_watchdog_nonblocking_movement_gate", result);
    let result = rsi_bug22_delete_recovery_runtime_and_delete_bucket(seed, &mut checks, &log).await;
    checks.step(
        "rsi_bug22_delete_recovery_runtime_and_delete_bucket",
        result,
    );

    let snsd_path = path_spec(0, 10, 0, 1, None, None);
    let snsd_url = spec(0, 1, 1, None, None);
    let two_drives = path_spec(0, 10, 0, 2, Some(2), None);
    let snmd_path_base = path_spec(0, 10, 0, 4, Some(4), None);

    for (pair, base, addition) in [
        (
            "snsd-same-host",
            snsd_path,
            path_spec(1, 10, 1, 1, None, None),
        ),
        ("snsd-new-host", snsd_url, snsd_url.on_new_hosts(1)),
        (
            "two-drives",
            two_drives,
            path_spec(1, 10, 2, 2, Some(2), None),
        ),
        (
            "three-drives",
            spec(0, 3, 1, None, None),
            spec(1, 3, 1, None, None),
        ),
        (
            "snmd-path",
            snmd_path_base,
            path_spec(1, 10, 4, 4, Some(4), None),
        ),
        (
            "snmd-url",
            spec(0, 1, 4, Some(4), None),
            spec(1, 1, 4, Some(4), None),
        ),
        (
            "snmd-to-2x2",
            spec(0, 1, 4, Some(4), None),
            spec(1, 2, 2, Some(4), None),
        ),
        ("3x2", spec(0, 3, 2, None, None), spec(1, 3, 2, None, None)),
        ("4x2", spec(0, 4, 2, None, None), spec(1, 4, 2, None, None)),
        (
            "4x4-to-4x8",
            spec(0, 4, 4, None, None),
            spec(1, 4, 8, None, None),
        ),
        (
            "multiple-sets",
            spec(0, 2, 4, Some(4), None),
            spec(1, 1, 8, Some(4), None),
        ),
    ] {
        let hot = expansion_path(pair, seed, base, addition, true, &mut checks, &log).await;
        let cold = expansion_path(pair, seed, base, addition, false, &mut checks, &log).await;
        let comparison = match (&hot, &cold) {
            (Ok(hot), Ok(cold)) => {
                checks.evidence(json!({"pair": pair, "topology": hot.0, "after_restart": hot.1, "after_retirement": hot.2}));
                require(
                    hot == cold,
                    format!("{pair}: hot and cold manifests differ"),
                )
            }
            _ => Err(GateError::Data(format!(
                "{pair}: hot={hot:?}; cold={cold:?}"
            ))),
        };
        checks.step(&format!("{pair}.equal"), comparison);
    }
    // Fingerprints are recorded before each reopen or pool discard. They are
    // returned separately from the hot/cold manifest comparison above.
    (checks.operations, log.drain())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::TopologyKind;

    fn test_scanner_state() -> ScannerLeaderState {
        ScannerLeaderState {
            bound_generation: 2,
            bound_mode: ClusterMode::DistErasure,
            bound_pool_ids: vec![0, 1],
            bound_total_sets: 2,
            lock_pool_id: 0,
            lock_client_generation: 2,
            rebind_count: 1,
            cycles_completed: 1,
        }
    }

    async fn seed_empty_bucket(cluster: &SimCluster, bucket: &str) {
        cluster
            .put_object("n1", bucket, "temp-key", b"data", PutConditions::default())
            .await
            .expect("seed bucket object");
        cluster
            .delete_object_unversioned_absence("n1", bucket, "temp-key")
            .await
            .expect("empty bucket");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn rsi_bug21_idle_watchdog_never_starves_delete_bucket_or_scanner_activity() {
        let rng = SimRng::from_seed(2026);
        let disk = Arc::new(SimDiskIo::new("bug21-idle-leader", rng.fork("leader")));
        let cluster = SimCluster::new(TopologyKind::FourByFour.spec(), 2026);
        let scanner = test_scanner_state();
        seed_empty_bucket(&cluster, "idle-delete-bkt").await;

        // Non-leader node (`pool_first_endpoint_is_local == false`) skips without touching gate.
        let follower = MovementGateController::new(disk.clone(), false);
        assert_eq!(
            follower
                .reconcile_local_decommission_tick()
                .expect("follower skip"),
            WatchdogRefreshOutcome::SkippedNonLeader
        );
        assert_eq!(follower.nonblocking_try_writes(), 0);

        // Pool leader node (`pool_first_endpoint_is_local == true`) with 60s scanner lease held.
        let leader = MovementGateController::new(disk, true);
        let lease = leader
            .acquire_scanner_publication_lease(0, SCANNER_PUBLICATION_LEASE_MS)
            .await;

        // Periodic 30s watchdog tick uses non-blocking `try_write_owned()` and returns Ok immediately.
        assert_eq!(
            leader
                .reconcile_local_decommission_tick()
                .expect("idle watchdog under lease must return Ok immediately"),
            WatchdogRefreshOutcome::IdleGateBusyNoOp
        );
        assert_eq!(leader.idle_busy_noop_count(), 1);
        assert_eq!(leader.nonblocking_try_writes(), 1);

        // Concurrent `DeleteBucket` usage cleanup and `ScannerActivity` RPCs proceed unstarved.
        let del = leader
            .delete_bucket_with_usage_cleanup(
                &cluster,
                "n1",
                "idle-delete-bkt",
                lease.remaining_ms(DECOMMISSION_WATCHDOG_INTERVAL_MS),
            )
            .await
            .expect("DeleteBucket must not starve behind idle watchdog");
        assert_eq!(del.http_status, 200);
        assert_eq!(del.outcome, DeleteBucketOutcome::Deleted);
        assert!(del.usage_cleaned);
        assert_eq!(del.waited_ms, 0);

        let activity = leader
            .query_scanner_activity(&scanner, true)
            .await
            .expect("ScannerActivity RPC must not starve behind idle watchdog");
        assert_eq!(activity.generation, 2);
        assert_eq!(activity.active_pools, vec![0, 1]);
        assert!(activity.publication_lease_active);
        assert_eq!(activity.waited_ms, 0);

        drop(lease);
        assert_eq!(
            leader
                .reconcile_local_decommission_tick()
                .expect("post-lease idle refresh"),
            WatchdogRefreshOutcome::RefreshedIdle
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn rsi_bug21_active_decommission_defers_retryably_then_admits_after_lease_release() {
        let rng = SimRng::from_seed(3412);
        let disk = Arc::new(SimDiskIo::new("bug21-active-leader", rng.fork("leader")));
        let cluster = SimCluster::new(TopologyKind::FourByFour.spec(), 3412);
        let scanner = test_scanner_state();
        seed_empty_bucket(&cluster, "active-delete-bkt").await;

        let leader = MovementGateController::new(disk, true);
        let persisted = PoolStatusMeta {
            active_decommission_pool: Some(0),
            target_pool: Some(1),
            generation: 2,
        };
        leader
            .persist_pool_status_meta(&persisted)
            .await
            .expect("persist active decommission metadata");

        let lease = leader
            .acquire_scanner_publication_lease(0, SCANNER_PUBLICATION_LEASE_MS)
            .await;

        // Watchdog loads persisted metadata outside the gate, tries `try_write_owned()`, and
        // returns retryable deferral without queueing a blocking writer.
        let err = leader
            .reconcile_local_decommission_tick()
            .expect_err("active decommission must defer while gate is read-held");
        assert_eq!(err, GateError::MovementGateBusyDeferred { pool_id: 0 });
        assert_eq!(err.preflight_class(), PreflightErrorClass::Retryable);
        assert_eq!(leader.retryable_deferral_count(), 1);
        assert!(leader.admitted_recoveries().is_empty());

        // Subsequent `DeleteBucket` and `ScannerActivity` readers STILL proceed with zero starvation!
        let del = leader
            .delete_bucket_with_usage_cleanup(
                &cluster,
                "n1",
                "active-delete-bkt",
                lease.remaining_ms(DECOMMISSION_WATCHDOG_INTERVAL_MS),
            )
            .await
            .expect("DeleteBucket must not starve after active decommission deferral");
        assert_eq!(del.http_status, 200);
        assert_eq!(del.outcome, DeleteBucketOutcome::Deleted);
        assert_eq!(del.waited_ms, 0);

        let activity = leader
            .query_scanner_activity(&scanner, true)
            .await
            .expect("ScannerActivity must not starve after active decommission deferral");
        assert_eq!(activity.waited_ms, 0);
        assert!(activity.publication_lease_active);

        // Once the scanner publication lease releases, the next watchdog tick admits recovery!
        drop(lease);
        let admitted = leader
            .reconcile_local_decommission_tick()
            .expect("watchdog must admit decommission recovery once lease drops");
        assert_eq!(
            admitted,
            WatchdogRefreshOutcome::AdmittedDecommissionRecovery { pool_id: 0 }
        );
        assert_eq!(leader.in_memory_meta(), persisted);
        assert_eq!(leader.admitted_recoveries(), vec![0]);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn rsi_bug21_legacy_blocking_watchdog_starves_fair_rwlock_readers() {
        let rng = SimRng::from_seed(2027);
        let disk = Arc::new(SimDiskIo::new("bug21-legacy-leader", rng.fork("leader")));
        let cluster = SimCluster::new(TopologyKind::FourByFour.spec(), 2027);
        let scanner = test_scanner_state();
        seed_empty_bucket(&cluster, "starved-delete-bkt").await;

        let leader = MovementGateController::new(disk, true);
        let lease = leader
            .acquire_scanner_publication_lease(0, SCANNER_PUBLICATION_LEASE_MS)
            .await;

        // Legacy blocking `write_owned().await` queues a fair-RwLock writer behind the 60s lease.
        let legacy_writer = leader.spawn_legacy_blocking_refresh_pool_status_meta();
        tokio::task::yield_now().await;
        assert!(!legacy_writer.is_finished());

        let starved_gate = leader.gate.clone();
        let starved_reader = tokio::spawn(async move {
            let _guard = starved_gate.read_owned().await;
        });
        for _ in 0..3 {
            tokio::task::yield_now().await;
        }
        assert!(
            !starved_reader.is_finished(),
            "fair RwLock must starve subsequent reader behind queued blocking writer"
        );
        assert!(matches!(
            leader.query_scanner_activity(&scanner, true).await,
            Err(GateError::Conflict(_))
        ));

        let err = leader
            .delete_bucket_with_usage_cleanup(
                &cluster,
                "n1",
                "starved-delete-bkt",
                lease.remaining_ms(DECOMMISSION_WATCHDOG_INTERVAL_MS),
            )
            .await
            .expect_err("starved DeleteBucket must time out with HTTP 503");
        assert_eq!(
            err,
            GateError::UsagePersistTimedOut {
                waited_ms: USAGE_PERSIST_TIMEOUT_MS
            }
        );

        // Dropping the scanner lease unblocks the legacy writer and then the starved reader.
        drop(lease);
        legacy_writer
            .await
            .expect("legacy writer join")
            .expect("legacy writer ok");
        starved_reader.await.expect("starved reader unblocked");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn rsi_bug22_full_gate_step_passes_deterministically() {
        let probes = ProbeRegistry::new();
        let mut trace = Vec::new();
        let log = FingerprintLog::default();
        let mut checks = Checks {
            probes: &probes,
            trace: &mut trace,
            operations: 0,
        };
        rsi_bug22_delete_recovery_runtime_and_delete_bucket(2026, &mut checks, &log)
            .await
            .expect("Bug #22 gate step must succeed");
        assert!(
            trace.iter().any(|entry| entry.contains("\"rsi_bug\":22")),
            "expected Bug #22 evidence in trace"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn move_key_safely_rolls_back_target_on_retry_after_crash_and_on_verification_failure() {
        let log = FingerprintLog::default();
        let p0 = spec(0, 2, 2, Some(4), Some(2));
        let p1 = p0.on_new_hosts(1);
        let mut cluster = Deployment::start(initial(p0), 9201, log)
            .await
            .expect("start");
        let target = append(&cluster.config, p1);
        cluster
            .hot_expand_direct(target, Commit::Normal)
            .await
            .expect("expand");

        // Case A: CrashAfterTargetCopy -> retry hits ConcurrentSourceDelete (`!copied_fresh`).
        // Target MUST be rolled back so the deleted key NEVER resurrects!
        let _del_v1 = cluster
            .put(0, "n1", "retry-del", b"v1-will-delete")
            .await
            .expect("put retry-del");
        assert_eq!(
            cluster
                .move_key_safely(0, 1, "retry-del", MoveFaultHook::CrashAfterTargetCopy)
                .await,
            Err(GateError::Persistence)
        );
        assert!(
            cluster.pools[&1]
                .cluster_for("retry-del")
                .get_object("n1", BUCKET, "retry-del")
                .await
                .is_ok(),
            "target copy must exist after CrashAfterTargetCopy"
        );
        let retry_del = cluster
            .move_key_safely(0, 1, "retry-del", MoveFaultHook::ConcurrentSourceDelete)
            .await;
        assert!(
            matches!(retry_del, Err(GateError::SourceMutated(_))),
            "expected SourceMutated on retry delete, got {retry_del:?}"
        );
        assert!(
            matches!(
                cluster.pools[&1]
                    .cluster_for("retry-del")
                    .get_object("n1", BUCKET, "retry-del")
                    .await,
                Err(StoreError::NotFound(_))
            ),
            "target copy must be rolled back even when !copied_fresh after CrashAfterTargetCopy"
        );

        // Case B: CrashAfterTargetCopy -> retry hits ConcurrentSourceOverwrite (`!copied_fresh`).
        // Stale v1 on target MUST be rolled back so next retry moves v2 without DestinationConflict!
        let _ow_v1 = cluster
            .put(0, "n1", "retry-ow", b"v1-original")
            .await
            .expect("put retry-ow");
        assert_eq!(
            cluster
                .move_key_safely(0, 1, "retry-ow", MoveFaultHook::CrashAfterTargetCopy)
                .await,
            Err(GateError::Persistence)
        );
        let v2_bytes = b"v2-after-crash-retry".to_vec();
        let retry_ow = cluster
            .move_key_safely(
                0,
                1,
                "retry-ow",
                MoveFaultHook::ConcurrentSourceOverwrite(v2_bytes.clone()),
            )
            .await;
        assert!(matches!(retry_ow, Err(GateError::SourceMutated(_))));
        assert!(matches!(
            cluster.pools[&1]
                .cluster_for("retry-ow")
                .get_object("n1", BUCKET, "retry-ow")
                .await,
            Err(StoreError::NotFound(_))
        ));
        let drained_v2 = cluster
            .move_key_safely(0, 1, "retry-ow", MoveFaultHook::None)
            .await
            .expect("retry after rollback must drain v2 cleanly without DestinationConflict");
        assert_eq!(drained_v2.payload, v2_bytes);

        // Case C: Post-copy durable write-quorum verification failure MUST roll back target copy.
        let src_obj = cluster
            .put(0, "n1", "non-durable-target", b"check-durability")
            .await
            .expect("put non-durable-target");
        let dest_set = cluster.pools[&1].cluster_for("non-durable-target");
        let shards = crate::erasure::encode(
            &src_obj.payload,
            dest_set.topology.data_shards,
            dest_set.topology.parity_shards,
        )
        .expect("encode");
        // Write a volatile-only (un-fsynced) matching copy on all dest drives so `dest.get_object`
        // matches `original` while `dest_durable_votes == 0 < write_quorum`.
        for (node_id, drive_idx, global_idx) in dest_set.drive_slots() {
            let disk = &dest_set.nodes[&node_id].disks[drive_idx];
            let obj_dir = format!("{BUCKET}/non-durable-target");
            let ver_dir = format!("{obj_dir}/{}", src_obj.version_id);
            disk.create_dir_all(&ver_dir).await.unwrap();
            disk.write_file(
                &format!("{ver_dir}/part.1"),
                Bytes::from(shards[global_idx].bytes.clone()),
            )
            .await
            .unwrap();
            let meta = XlMeta {
                bucket: BUCKET.into(),
                key: "non-durable-target".into(),
                version_id: src_obj.version_id.clone(),
                generation: src_obj.generation,
                fence_token: 0,
                is_delete_marker: false,
                orig_len: src_obj.payload.len(),
                payload_sha256: src_obj.payload_sha256.clone(),
                shard_index: global_idx,
                shard_sha256: shards[global_idx].sha256_hex.clone(),
            };
            disk.write_file(
                &format!("{obj_dir}/xl.meta"),
                Bytes::from(serde_json::to_vec(&meta).unwrap()),
            )
            .await
            .unwrap();
        }
        let ver_err = cluster
            .move_key_safely(0, 1, "non-durable-target", MoveFaultHook::None)
            .await;
        assert!(
            matches!(ver_err, Err(GateError::Data(_))),
            "expected durable quorum verification error, got {ver_err:?}"
        );
        assert!(
            matches!(
                dest_set
                    .get_object("n1", BUCKET, "non-durable-target")
                    .await,
                Err(StoreError::NotFound(_))
            ),
            "post-copy verification failure must roll back unverified target copy"
        );
        assert_eq!(
            cluster.pools[&0]
                .cluster_for("non-durable-target")
                .get_object("n1", BUCKET, "non-durable-target")
                .await
                .expect("source intact"),
            src_obj
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn change_state_rebinds_scanner_leader_for_draining_and_complete() {
        let log = FingerprintLog::default();
        let p0 = spec(0, 2, 2, Some(4), Some(2));
        let p1 = p0.on_new_hosts(1);
        let mut cluster = Deployment::start(initial(p0), 9202, log)
            .await
            .expect("start");
        let target = append(&cluster.config, p1);
        cluster
            .hot_expand_direct(target, Commit::Normal)
            .await
            .expect("expand");
        cluster
            .put(0, "n1", "scan-during-drain", b"payload")
            .await
            .expect("put");

        cluster
            .change_state(0, State::Active, State::Draining)
            .await
            .expect("Active -> Draining");
        let c_drain = cluster
            .run_scanner_leader_cycle()
            .await
            .expect("scanner cycle must succeed while Draining (no GenerationMismatch)");
        assert_eq!(c_drain.generation, cluster.topology_generation);

        cluster
            .move_key_safely(0, 1, "scan-during-drain", MoveFaultHook::None)
            .await
            .expect("drain key");
        cluster
            .change_state(0, State::Draining, State::Complete)
            .await
            .expect("Draining -> Complete");
        let c_complete = cluster
            .run_scanner_leader_cycle()
            .await
            .expect("scanner cycle must succeed while Complete (no GenerationMismatch)");
        assert_eq!(c_complete.generation, cluster.topology_generation);
    }
}
