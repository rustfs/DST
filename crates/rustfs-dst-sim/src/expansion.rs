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

//! RustFS STANDARD parity and documented CLI topology admission over the DST data-path model.

use crate::ecstore::{
    ClusterMedia, ClusterSimConfig, GetResult, PutConditions, SimCluster, StoreError, XlMeta,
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
const FORMAT: &str = "expansion-format.json";
const BUCKET: &str = "expansion-gates";
const DELETED: &str = "deleted-before-expansion";
const PAIRS: [&str; 6] = [
    "two-drives",
    "three-drives",
    "snmd",
    "3x2",
    "mixed-width",
    "multiple-sets",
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PoolSpec {
    id: usize,
    first_host: usize,
    first_drive: usize,
    nodes: usize,
    drives_per_node: usize,
    width: Option<usize>,
    standard_parity: Option<usize>,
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
            return Ok(1);
        }
        let width = self.width.unwrap_or_else(|| {
            (2_usize..=16)
                .rev()
                .find(|width| total.is_multiple_of(*width))
                .unwrap_or(total)
        });
        if !(2..=16).contains(&width) || !total.is_multiple_of(width) {
            return Err(GateError::Width);
        }
        Ok(width)
    }

    fn geometry(self, parity: usize) -> Result<Geometry, GateError> {
        let width = self.width()?;
        if parity > width / 2 {
            return Err(GateError::Parity);
        }
        Ok(Geometry {
            sets: self.nodes * self.drives_per_node / width,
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

#[derive(Clone, Debug, Error, PartialEq, Eq)]
enum GateError {
    #[error("unsupported erasure set width or distribution")]
    Width,
    #[error("unsupported STANDARD parity")]
    Parity,
    #[error("candidate requests a different cluster STANDARD parity")]
    ParityMismatch,
    #[error("a standalone single-path endpoint cannot be added as a separate CLI expansion pool")]
    SingleDrive,
    #[error("duplicate pool ID or endpoint")]
    Duplicate,
    #[error("existing pools must be preserved in order, followed by new pools")]
    NotAppend,
    #[error("only a completed pool may be removed, with a surviving pool")]
    Undrained,
    #[error("configuration or disk format did not agree after restart")]
    Drift,
    #[error("no eligible write target")]
    NoWriteTarget,
    #[error("configuration persistence interrupted")]
    Persistence,
    #[error("data operation failed: {0}")]
    Data(String),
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

fn validate_startup(config: &[PoolConfig]) -> Result<(), GateError> {
    // One cluster-wide STANDARD parity applies to every pool. An explicit
    // value wins; otherwise the first pool's width selects the RustFS default.
    let parity = standard_parity(config)?;
    let mut endpoints = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for entry in config {
        let spec = entry.spec;
        if config.len() > 1 && spec.width()? == 1 {
            return Err(GateError::SingleDrive);
        }
        // The optional declaration models the one cluster-wide env value, not
        // a per-pool storage class. An omitted joining value inherits it.
        if spec
            .standard_parity
            .is_some_and(|requested| requested != parity)
        {
            return Err(GateError::ParityMismatch);
        }
        spec.geometry(parity)?;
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
    Ok(())
}

fn validate_append(current: &[PoolConfig], target: &[PoolConfig]) -> Result<(), GateError> {
    if target.len() <= current.len()
        || !target.starts_with(current)
        || target[current.len()..]
            .iter()
            .any(|entry| entry.state != State::Active)
    {
        return Err(GateError::NotAppend);
    }
    validate_startup(target)
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DiskFormat {
    pool_id: usize,
    set: usize,
    host: usize,
    drive: usize,
    slot: usize,
    geometry: Geometry,
}

struct PoolRuntime {
    sets: Vec<SimCluster>,
}

impl PoolRuntime {
    async fn provision(spec: PoolSpec, parity: usize, seed: u64) -> Result<Self, GateError> {
        let geometry = spec.geometry(parity)?;
        let mut sets = Vec::new();
        for set in 0..geometry.sets {
            let topology = Self::set_topology(spec, geometry);
            let cluster = SimCluster::new_with_config(
                topology,
                Self::set_seed(seed, spec.id, set),
                ClusterSimConfig {
                    buggify_prob: 0.0,
                    ..Default::default()
                },
            );
            for disk in Self::formats(spec, geometry, set, &cluster) {
                let (disk, format) = disk;
                let data = serde_json::to_vec(&format).map_err(|_| GateError::Persistence)?;
                write_durable(disk, FORMAT, data.into()).await?;
            }
            sets.push(cluster);
        }
        Ok(Self { sets })
    }

    fn reopen(
        spec: PoolSpec,
        parity: usize,
        seed: u64,
        media: &[ClusterMedia],
    ) -> Result<Self, GateError> {
        let geometry = spec.geometry(parity)?;
        if media.len() != geometry.sets {
            return Err(GateError::Drift);
        }
        let sets = media
            .iter()
            .enumerate()
            .map(|(set, disks)| {
                let stamp = disks.values().next().unwrap().0[0].durable_state_hash();
                let restart_seed = u64::from_le_bytes(stamp[..8].try_into().unwrap());
                SimCluster::reopen(
                    Self::set_topology(spec, geometry),
                    Self::set_seed(seed ^ restart_seed, spec.id, set),
                    disks,
                )
            })
            .collect();
        let pool = Self { sets };
        pool.check_formats(spec, parity)?;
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

    fn formats(
        spec: PoolSpec,
        geometry: Geometry,
        set: usize,
        cluster: &SimCluster,
    ) -> impl Iterator<Item = (&SimDiskIo, DiskFormat)> {
        let drives_in_sim_node = cluster.topology.drives_per_node;
        let uniform = geometry.width.is_multiple_of(spec.nodes);
        cluster
            .nodes
            .values()
            .enumerate()
            .flat_map(move |(node, env)| {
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
                            pool_id: spec.id,
                            set,
                            host: spec.first_host + host,
                            drive: spec.first_drive + host_drive,
                            slot,
                            geometry,
                        },
                    )
                })
            })
    }

    fn check_formats(&self, spec: PoolSpec, parity: usize) -> Result<(), GateError> {
        let geometry = spec.geometry(parity)?;
        for (set, cluster) in self.sets.iter().enumerate() {
            for (disk, expected) in Self::formats(spec, geometry, set, cluster) {
                let stored: DiskFormat = read_durable(disk, FORMAT)?;
                if stored != expected {
                    return Err(GateError::Drift);
                }
            }
        }
        Ok(())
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

#[derive(Clone, Copy, Debug)]
enum Commit {
    Normal,
    PowerLossBeforeRename,
    PowerLossAfterFirstRename,
}

struct Deployment {
    seed: u64,
    config: Config,
    config_disks: BTreeMap<usize, Arc<SimDiskIo>>,
    pools: BTreeMap<usize, PoolRuntime>,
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
    async fn start(
        config: Config,
        seed: u64,
        fingerprints: FingerprintLog,
    ) -> Result<Self, GateError> {
        validate_startup(&config)?;
        let mut cluster = Self {
            seed,
            config: Vec::new(),
            config_disks: BTreeMap::new(),
            pools: BTreeMap::new(),
            fingerprints,
            sealed: false,
        };
        Self::install(seed, &mut cluster.config_disks, &config, Commit::Normal).await?;
        cluster.provision_missing_pools(&config).await?;
        cluster.config = config;
        Ok(cluster)
    }

    async fn install(
        seed: u64,
        config_disks: &mut BTreeMap<usize, Arc<SimDiskIo>>,
        config: &[PoolConfig],
        commit: Commit,
    ) -> Result<(), GateError> {
        let hosts: BTreeSet<_> = config.iter().flat_map(|entry| entry.spec.hosts()).collect();
        let rng = SimRng::from_seed(seed);
        for host in &hosts {
            config_disks.entry(*host).or_insert_with(|| {
                Arc::new(SimDiskIo::new(
                    format!("config-node-{host}"),
                    rng.fork(&format!("host-{host}")),
                ))
            });
        }
        let data = Bytes::from(serde_json::to_vec(config).map_err(|_| GateError::Persistence)?);
        for host in &hosts {
            let disk = &config_disks[host];
            disk.write_file(CONFIG_STAGE, data.clone())
                .await
                .map_err(|_| GateError::Persistence)?;
            disk.fsync_file(CONFIG_STAGE)
                .await
                .map_err(|_| GateError::Persistence)?;
        }
        if matches!(commit, Commit::PowerLossBeforeRename) {
            for host in &hosts {
                config_disks[host].crash_and_reboot();
            }
            return Err(GateError::Persistence);
        }
        for host in &hosts {
            let disk = &config_disks[host];
            disk.rename(CONFIG_STAGE, CONFIG)
                .await
                .map_err(|_| GateError::Persistence)?;
            disk.fsync_dir("")
                .await
                .map_err(|_| GateError::Persistence)?;
            if matches!(commit, Commit::PowerLossAfterFirstRename) {
                for host in &hosts {
                    config_disks[host].crash_and_reboot();
                }
                return Err(GateError::Persistence);
            }
        }
        for host in &hosts {
            let stored: Config = read_durable(&config_disks[host], CONFIG)?;
            if stored != config {
                return Err(GateError::Drift);
            }
        }
        Ok(())
    }

    async fn provision_missing_pools(&mut self, config: &[PoolConfig]) -> Result<(), GateError> {
        let parity = standard_parity(config)?;
        for entry in config {
            if let std::collections::btree_map::Entry::Vacant(slot) =
                self.pools.entry(entry.spec.id)
            {
                let pool = PoolRuntime::provision(entry.spec, parity, self.seed).await?;
                slot.insert(pool);
            }
        }
        Ok(())
    }

    async fn hot_expand(&mut self, target: Config, commit: Commit) -> Result<(), GateError> {
        validate_append(&self.config, &target)?;
        Self::install(self.seed, &mut self.config_disks, &target, commit).await?;
        self.provision_missing_pools(&target).await?;
        self.config = target;
        Ok(())
    }

    async fn hot_expand_with_read(
        &mut self,
        target: Config,
        expected: &GetResult,
    ) -> Result<(), GateError> {
        validate_append(&self.config, &target)?;
        let key = "old-0";
        let set = self.pools[&0].cluster_for(key);
        let (read, publish) = tokio::join!(
            biased;
            set.get_object("n1", BUCKET, key),
            Self::install(self.seed, &mut self.config_disks, &target, Commit::Normal),
        );
        publish?;
        require(
            read? == *expected,
            "existing pool stopped serving reads during hot expansion",
        )?;
        self.provision_missing_pools(&target).await?;
        self.config = target;
        Ok(())
    }

    async fn cold_expand(mut self, target: Config) -> Result<Self, GateError> {
        validate_append(&self.config, &target)?;
        Self::install(self.seed, &mut self.config_disks, &target, Commit::Normal).await?;
        self.provision_missing_pools(&target).await?;
        self.restart()
    }

    fn restart(mut self) -> Result<Self, GateError> {
        self.capture("reopen");
        self.sealed = true;
        for disk in self.config_disks.values() {
            disk.crash_and_reboot();
        }
        let saved = self.read_startup_config()?;
        let parity = standard_parity(&saved)?;
        let seed = self.seed;
        let fingerprints = self.fingerprints.clone();
        let config_disks = std::mem::take(&mut self.config_disks);
        let pools = std::mem::take(&mut self.pools);
        let media: BTreeMap<_, _> = pools
            .into_iter()
            .map(|(id, pool)| (id, pool.media()))
            .collect();
        let new_pools: Result<BTreeMap<_, _>, GateError> = saved
            .iter()
            .map(|entry| {
                let id = entry.spec.id;
                let disks = media.get(&id).ok_or(GateError::Drift)?;
                Ok((id, PoolRuntime::reopen(entry.spec, parity, seed, disks)?))
            })
            .collect();
        Ok(Self {
            seed,
            config: saved,
            config_disks,
            pools: new_pools?,
            fingerprints,
            sealed: false,
        })
    }

    fn read_startup_config(&self) -> Result<Config, GateError> {
        let startup_host = self.config.first().ok_or(GateError::Drift)?.spec.first_host;
        let saved: Config = read_durable(&self.config_disks[&startup_host], CONFIG)?;
        validate_startup(&saved)?;
        for host in saved.iter().flat_map(|entry| entry.spec.hosts()) {
            let disk = self.config_disks.get(&host).ok_or(GateError::Drift)?;
            let peer: Config = read_durable(disk, CONFIG)?;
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
        if !self
            .config
            .iter()
            .any(|entry| entry.spec.id == id && entry.state == State::Active)
        {
            return Err(GateError::NoWriteTarget);
        }
        let set = self.pools[&id].cluster_for(key);
        set.put_object(via, BUCKET, key, payload, PutConditions::default())
            .await?;
        Ok(set.get_object(via, BUCKET, key).await?)
    }

    async fn change_state(&mut self, id: usize, from: State, to: State) -> Result<(), GateError> {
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
            for set in &self.pools[&id].sets {
                if !set.list_objects("n1", BUCKET).await?.is_empty() {
                    return Err(GateError::Undrained);
                }
            }
        }
        entry.state = to;
        Self::install(self.seed, &mut self.config_disks, &target, Commit::Normal).await?;
        self.config = target;
        Ok(())
    }

    async fn drain_key(&self, key: &str, crash_after_copy: bool) -> Result<(), GateError> {
        let source = self.pools[&0].cluster_for(key);
        let dest = self.pools[&1].cluster_for(key);
        let original = source.get_object("n1", BUCKET, key).await?;
        match dest.get_object("n1", BUCKET, key).await {
            Ok(existing) if existing == original => {}
            Err(StoreError::NotFound(_)) => {
                dest.copy_live_version("n1", BUCKET, key, &original).await?;
            }
            _ => {
                return Err(GateError::Data(
                    "destination conflicts with the draining version".into(),
                ));
            }
        }
        if dest.get_object("n1", BUCKET, key).await? != original {
            return Err(GateError::Data("destination version changed".into()));
        }
        if crash_after_copy {
            return Err(GateError::Persistence);
        }
        source.delete_object("n1", BUCKET, key).await?;
        Ok(())
    }

    async fn drop_pool(&mut self, id: usize) -> Result<(), GateError> {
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
        // The first pool fixes cluster STANDARD parity, including a value
        // implied by its width. Persist that resolved value on the survivor.
        if id == self.config[0].spec.id {
            let parity = standard_parity(&self.config)?;
            retained[0].spec.standard_parity = Some(parity);
        }
        Self::install(self.seed, &mut self.config_disks, &retained, Commit::Normal).await?;
        self.config = retained;
        self.capture("retire");
        self.pools.remove(&id);
        Ok(())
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

const PAIR_STEPS: [&str; 7] = [
    "hot_commit",
    "cold_commit",
    "hot_restart",
    "cold_restart",
    "equal",
    "hot_decommission",
    "cold_decommission",
];

const FIXED_STEPS: [&str; 8] = [
    "startup_matrix",
    "rejection_matrix",
    "persist_failure",
    "runtime_only_config",
    "default_parity_inherited",
    "peer_drift",
    "disk_format_drift",
    "host_quorum",
];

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
            spec(0, 1, 1, None, None),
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
                pool.check_formats(candidate, standard_parity(&cluster.config)?)?;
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
    let configured_w8 = spec(0, 2, 4, Some(8), Some(2));
    let singleton = spec(0, 1, 1, None, None);
    let same_host = PoolSpec {
        id: 1,
        first_drive: 1,
        ..singleton
    };
    let snmd = spec(0, 1, 4, Some(4), Some(2));
    for (name, base, added, expected) in [
        (
            "default-EC4-exceeds-width4",
            default_w8,
            spec(1, 1, 4, None, None),
            GateError::Parity,
        ),
        (
            "joining-configuration-parity-drift",
            configured_w8,
            spec(1, 2, 4, Some(8), Some(3)),
            GateError::ParityMismatch,
        ),
        (
            "CLI-snsd-to-snmd",
            singleton,
            spec(1, 1, 4, None, None),
            GateError::SingleDrive,
        ),
        (
            "CLI-snsd-to-same-host-snsd",
            singleton,
            same_host,
            GateError::SingleDrive,
        ),
        (
            "CLI-snsd-to-new-host-snsd",
            singleton,
            singleton.on_new_hosts(1),
            GateError::SingleDrive,
        ),
        (
            "CLI-snmd-to-snsd",
            snmd,
            singleton.on_new_hosts(1),
            GateError::SingleDrive,
        ),
        (
            "EC2-exceeds-width2",
            snmd,
            spec(1, 1, 2, None, None),
            GateError::Parity,
        ),
        (
            "width-not-divisible",
            snmd,
            spec(1, 1, 6, Some(4), None),
            GateError::Width,
        ),
        ("duplicate-pool", snmd, snmd, GateError::Duplicate),
    ] {
        let base = initial(base);
        let target = append(&base, added);
        let mut hot = Deployment::start(base.clone(), seed, log.clone()).await?;
        let initial_payload = b"baseline stays visible when rejected";
        let original = hot
            .put(0, "n1", "rejected-keeps-data", initial_payload)
            .await?;
        let before = config_reads(&hot);
        let hot_result = hot.hot_expand(target.clone(), Commit::Normal).await;
        let hot = hot.restart()?;
        require(
            hot_result == Err(expected.clone())
                && hot.config == base
                && config_reads(&hot) == before,
            format!("{name}: hot expected {expected:?}, got {hot_result:?}"),
        )?;
        require(
            hot.pools.len() == 1
                && hot.pools[&0]
                    .cluster_for("rejected-keeps-data")
                    .get_object("n1", BUCKET, "rejected-keeps-data")
                    .await?
                    == original,
            format!("{name}: rejection changed state"),
        )?;
        let cold = Deployment::start(base, seed, log.clone()).await?;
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

    let initial = initial(snmd);
    let mut changed = append(&initial, snmd.on_new_hosts(1));
    changed[0].spec.width = Some(2);
    let mut live = Deployment::start(initial.clone(), seed, log.clone()).await?;
    let before = config_reads(&live);
    require(
        live.hot_expand(changed.clone(), Commit::Normal).await == Err(GateError::NotAppend)
            && config_reads(&live) == before
            && live.config == initial,
        "hot expansion rewrote existing pool geometry",
    )?;
    require(
        matches!(live.cold_expand(changed).await, Err(GateError::NotAppend)),
        "cold expansion rewrote existing pool geometry",
    )?;
    checks.evidence(json!({"negative": "active-pool-width-changed", "paths": ["hot", "cold"]}));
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
    let offline = live.hot_expand(target.clone(), Commit::Normal).await;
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
    let no_space = live.hot_expand(target.clone(), Commit::Normal).await;
    disk.set_capacity_bytes(None);
    require(
        no_space == Err(GateError::Persistence),
        "ENOSPC was not a failed publish",
    )?;

    let interrupted = live
        .hot_expand(target.clone(), Commit::PowerLossBeforeRename)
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
        .hot_expand(target.clone(), Commit::PowerLossAfterFirstRename)
        .await;
    require(
        partial_publish == Err(GateError::Persistence)
            && live.config == initial(base)
            && live.read_startup_config() == Err(GateError::Drift)
            && live.pools.len() == 1,
        "partial publish enabled new writes or claimed a converged restart",
    )?;
    live.hot_expand(target.clone(), Commit::Normal).await?;
    let live = live.restart()?;
    require(
        live.config == target && live.pools.len() == 2,
        "retry did not commit exactly once",
    )?;
    checks.evidence(json!({"persistence_faults": ["peer-offline", "ENOSPC", "power-loss-before-rename", "power-loss-after-first-rename"], "retry_pools": live.pools.len()}));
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
    // bypasses the supported file-first hot expansion.
    live.provision_missing_pools(&target).await?;
    live.config = target;
    require(
        live.pools.len() == 2 && live.read_startup_config()? == initial(base),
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

async fn default_parity_inherited(
    seed: u64,
    checks: &mut Checks<'_>,
    log: &FingerprintLog,
) -> Result<(), GateError> {
    let first = spec(0, 1, 2, None, None);
    let mut hot = Deployment::start(initial(first), seed, log.clone()).await?;
    let target = append(&hot.config, spec(1, 1, 4, None, None));
    let cold = Deployment::start(initial(first), seed, log.clone())
        .await?
        .cold_expand(target.clone())
        .await?;
    hot.hot_expand(target.clone(), Commit::Normal).await?;
    let hot = hot.restart()?;
    for cluster in [&hot, &cold] {
        require(
            cluster.config == target
                && cluster.pools[&1].sets[0].topology.parity_shards == 1
                && cluster.pools[&1].sets[0].topology.total_drives == 4,
            "joining pool replaced the cluster-default parity with its own default",
        )?;
    }
    retire_inherited_parity(hot).await?;
    retire_inherited_parity(cold).await?;
    checks.evidence(
        json!({"first_pool_width": 2, "joining_pool_width": 4, "effective_cluster_parity": 1, "retired_pool0_parity": 1}),
    );
    Ok(())
}

async fn retire_inherited_parity(mut cluster: Deployment) -> Result<(), GateError> {
    cluster
        .change_state(0, State::Active, State::Draining)
        .await?;
    cluster
        .change_state(0, State::Draining, State::Complete)
        .await?;
    cluster.drop_pool(0).await?;
    let cluster = cluster.restart()?;
    require(
        cluster.config.len() == 1
            && cluster.config[0].spec.id == 1
            && cluster.config[0].spec.standard_parity == Some(1)
            && cluster.pools[&1].sets[0].topology.parity_shards == 1
            && cluster.pools[&1].sets[0].topology.total_drives == 4,
        "retirement dropped the inherited cluster parity",
    )
}

async fn drift(seed: u64, peer: bool, log: &FingerprintLog) -> Result<(), GateError> {
    let base = spec(0, 2, 2, Some(4), Some(2));
    let target = append(&initial(base), base.on_new_hosts(1));
    let mut live = Deployment::start(initial(base), seed, log.clone()).await?;
    live.hot_expand(target, Commit::Normal).await?;
    if peer {
        let disk = &live.config_disks[&(base.first_host + 1)];
        write_durable(
            disk,
            CONFIG,
            serde_json::to_vec(&initial(base)).unwrap().into(),
        )
        .await?;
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
    let parity = standard_parity(&cluster.config)?;
    for entry in &cluster.config {
        let pool_id = entry.spec.id;
        let pool = &cluster.pools[&pool_id];
        pool.check_formats(entry.spec, parity)?;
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
) -> Result<Vec<ObjectSummary>, GateError> {
    require(
        cluster.drop_pool(0).await == Err(GateError::Undrained),
        "removed an active pool",
    )?;
    cluster
        .change_state(0, State::Active, State::Draining)
        .await?;
    require(
        cluster.drop_pool(0).await == Err(GateError::Undrained),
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
            cluster.drain_key(&first, false).await,
            Err(GateError::Data(_))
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
        cluster.drain_key(&first, true).await == Err(GateError::Persistence),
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
        cluster.drain_key(&key, false).await?;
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
    cluster.drop_pool(0).await?;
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
    } else {
        cluster = cluster.cold_expand(target.clone()).await?;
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
    let cluster = cluster.restart()?;
    let after_restart = inspect(&cluster, &expected).await?;
    require(
        cluster.config == target && before_restart == after_restart,
        "cold restart did not reconstruct the acknowledged topology and inventory",
    )?;
    checks.step(&format!("{pair}.{mode}_restart"), Ok(()));
    let final_inventory = decommission(cluster, expected).await?;
    checks.step(&format!("{pair}.{mode}_decommission"), Ok(()));
    Ok((target, after_restart, final_inventory))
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
        "admission_policy_commit": "7aac2a2c5b7c882e68c1ce017d8256be2feea27f",
        "admission": "documented-cli",
        "hot_execution": "file-first-model-adapter",
    }));

    let result = startup_matrix(seed, &mut checks, &log).await;
    checks.step("startup_matrix", result);
    let result = rejected_expansions(seed, &mut checks, &log).await;
    checks.step("rejection_matrix", result);
    let result = persistence_faults(seed, &mut checks, &log).await;
    checks.step("persist_failure", result);
    checks.step("runtime_only_config", runtime_only_config(seed, &log).await);
    let result = default_parity_inherited(seed, &mut checks, &log).await;
    checks.step("default_parity_inherited", result);
    let result = drift(seed, true, &log).await;
    checks.step("peer_drift", result);
    let result = drift(seed, false, &log).await;
    checks.step("disk_format_drift", result);
    let result = host_quorum(seed, &mut checks, &log).await;
    checks.step("host_quorum", result);

    let two_drives = spec(0, 1, 2, Some(2), None);
    for (pair, base, addition) in [
        (
            "two-drives",
            two_drives,
            PoolSpec {
                id: 1,
                first_drive: 2,
                ..two_drives
            },
        ),
        (
            "three-drives",
            spec(0, 3, 1, None, None),
            spec(1, 3, 1, None, None),
        ),
        (
            "snmd",
            spec(0, 1, 4, Some(4), None),
            spec(1, 1, 4, Some(4), None),
        ),
        ("3x2", spec(0, 3, 2, None, None), spec(1, 3, 2, None, None)),
        (
            "mixed-width",
            spec(0, 2, 4, None, Some(2)),
            spec(1, 1, 4, None, None),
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
