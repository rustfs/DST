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

//! Ephyra-inspired deterministic exploration, `ddmin` + parameter-bisection
//! shrinking, JSONL regression replay, target amplification search, and
//! 128-node virtual cluster scale orchestration for RustFS DST.

use crate::ecstore::{
    ChecksumAlgorithm, ClusterSimConfig, CompressionPersistMode, ListObjectsV2Req,
    ListObjectsV2Resp, ObjectVersionRecord, PutConditions, PutResult, SimCluster,
    SimCompressionCluster, SsecCustomerKey, StoreError, fold_and_paginate_entries,
};
use crate::erasure::{RangeSpec, sha256_hex};
use crate::lock::{BatchLockRequest, SimBatchLockManager};
use crate::topology::TopologySpec;
use rustfs_dst_runtime::disk::DiskPerfConfig;
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::str::FromStr;

/// Selector parsed from `EPHYRA_REPLAY=<seed>[:<iteration>]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplaySelector {
    pub seed: u64,
    pub iteration: Option<u64>,
}

impl FromStr for ReplaySelector {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err("empty EPHYRA_REPLAY selector".to_string());
        }
        if let Some((seed_str, iter_str)) = trimmed.split_once(':') {
            let seed = seed_str
                .parse::<u64>()
                .map_err(|e| format!("invalid replay seed '{seed_str}': {e}"))?;
            let iteration = iter_str
                .parse::<u64>()
                .map_err(|e| format!("invalid replay iteration '{iter_str}': {e}"))?;
            Ok(Self {
                seed,
                iteration: Some(iteration),
            })
        } else {
            let seed = trimmed
                .parse::<u64>()
                .map_err(|e| format!("invalid replay seed '{trimmed}': {e}"))?;
            Ok(Self {
                seed,
                iteration: None,
            })
        }
    }
}

/// Deterministic Ephyra runner configuration compatible with `EPHYRA_SEED` and `EPHYRA_REPLAY`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EphyraConfig {
    pub seed: u64,
    pub replay: Option<ReplaySelector>,
    pub iterations: usize,
    pub max_seq_len: usize,
}

impl Default for EphyraConfig {
    fn default() -> Self {
        Self {
            seed: 2026_1208,
            replay: None,
            iterations: 32,
            max_seq_len: 18,
        }
    }
}

impl EphyraConfig {
    /// Load configuration from `EPHYRA_SEED` and `EPHYRA_REPLAY` environment variables.
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Ok(raw_seed) = std::env::var("EPHYRA_SEED")
            && let Ok(seed) = raw_seed.trim().parse::<u64>()
        {
            cfg.seed = seed;
        }
        if let Ok(raw_replay) = std::env::var("EPHYRA_REPLAY")
            && let Ok(sel) = ReplaySelector::from_str(&raw_replay)
        {
            cfg.seed = sel.seed;
            cfg.replay = Some(sel);
        }
        cfg
    }
}

/// Persisted JSONL regression entry compatible with Ephyra `.ephyra/regressions/*.jsonl`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayCase {
    pub name: String,
    #[serde(default)]
    pub kind: String,
    pub seed: u64,
    pub iteration: u64,
    pub debug: serde_json::Value,
    pub shrunk: serde_json::Value,
    #[serde(default)]
    pub expected: Option<String>,
    #[serde(default)]
    pub created: Option<u64>,
}

impl ReplayCase {
    pub fn matches_selector(&self, sel: &ReplaySelector) -> bool {
        self.seed == sel.seed && sel.iteration.is_none_or(|it| self.iteration == it)
    }
}

/// Parse newline-delimited JSON regression corpus entries (skipping blank/comment lines).
pub fn parse_replay_corpus(contents: &str) -> Result<Vec<ReplayCase>, String> {
    let mut cases = Vec::new();
    for (idx, line) in contents.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let case: ReplayCase = serde_json::from_str(trimmed)
            .map_err(|e| format!("JSONL parse error at line {}: {e}", idx + 1))?;
        cases.push(case);
    }
    Ok(cases)
}

/// Load a JSONL regression corpus file from disk.
pub fn load_replay_corpus(path: &Path) -> Result<Vec<ReplayCase>, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read corpus '{}': {e}", path.display()))?;
    parse_replay_corpus(&raw)
}

/// Filter loaded corpus entries matching `EPHYRA_REPLAY` selector.
pub fn filter_replay_cases<'a>(
    cases: &'a [ReplayCase],
    selector: &ReplaySelector,
) -> Vec<&'a ReplayCase> {
    cases
        .iter()
        .filter(|c| c.matches_selector(selector))
        .collect()
}

/// Report emitted by [`Shrinker::shrink_with_params`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShrinkReport<T> {
    pub original_len: usize,
    pub shrunk_len: usize,
    pub minimized: Vec<T>,
    pub ddmin_steps: usize,
    pub param_bisection_steps: usize,
}

/// Hierarchical `ddmin` + parameter-bisection shrinker preserving sequence validity.
pub struct Shrinker;

impl Shrinker {
    /// Minimize `items` via Zeller & Hildebrandt delta-debugging (`ddmin`), preserving `is_valid`.
    ///
    /// Guarantees that the returned sequence satisfies `is_valid(&res) && fails(&res)` and is
    /// 1-minimal (removing any single element either violates validity or stops failing).
    pub fn ddmin<T, V, F>(items: &[T], is_valid: V, mut fails: F) -> (Vec<T>, usize)
    where
        T: Clone,
        V: Fn(&[T]) -> bool,
        F: FnMut(&[T]) -> bool,
    {
        let mut current = items.to_vec();
        let mut steps = 0usize;
        if current.is_empty() || !is_valid(&current) || !fails(&current) {
            return (current, steps);
        }

        let mut n = 2usize;
        while current.len() >= 2 {
            let len = current.len();
            let chunk_size = len.div_ceil(n);
            let mut reduced = false;

            // Phase 1: Try removing each chunk (complement test — fastest path to 1-minimality).
            let mut start = 0usize;
            while start < len {
                let end = (start + chunk_size).min(len);
                let mut candidate = Vec::with_capacity(len - (end - start));
                candidate.extend_from_slice(&current[..start]);
                candidate.extend_from_slice(&current[end..]);
                steps += 1;
                if !candidate.is_empty() && is_valid(&candidate) && fails(&candidate) {
                    current = candidate;
                    n = (n - 1).max(2);
                    reduced = true;
                    break;
                }
                start = end;
            }
            if reduced {
                continue;
            }

            // Phase 2: Try isolating a single chunk when `n > 2`.
            if n > 2 {
                let mut start = 0usize;
                while start < len {
                    let end = (start + chunk_size).min(len);
                    let candidate = current[start..end].to_vec();
                    steps += 1;
                    if candidate.len() < len && is_valid(&candidate) && fails(&candidate) {
                        current = candidate;
                        n = 2;
                        reduced = true;
                        break;
                    }
                    start = end;
                }
                if reduced {
                    continue;
                }
            }

            if n >= len {
                break;
            }
            n = (n * 2).min(len);
        }

        // Final 1-minimality sweep when length > 1.
        loop {
            let mut removed_one = false;
            for i in 0..current.len() {
                if current.len() <= 1 {
                    break;
                }
                let mut candidate = Vec::with_capacity(current.len() - 1);
                candidate.extend_from_slice(&current[..i]);
                candidate.extend_from_slice(&current[i + 1..]);
                steps += 1;
                if is_valid(&candidate) && fails(&candidate) {
                    current = candidate;
                    removed_one = true;
                    break;
                }
            }
            if !removed_one {
                break;
            }
        }

        (current, steps)
    }

    /// Run `ddmin` sequence minimization followed by hierarchical parameter bisection on each
    /// surviving element while maintaining `is_valid` and `fails`.
    pub fn shrink_with_params<T, V, F, P>(
        items: &[T],
        is_valid: V,
        mut fails: F,
        param_candidates: P,
    ) -> ShrinkReport<T>
    where
        T: Clone,
        V: Fn(&[T]) -> bool,
        F: FnMut(&[T]) -> bool,
        P: Fn(&T) -> Vec<T>,
    {
        let original_len = items.len();
        let (mut current, ddmin_steps) = Self::ddmin(items, &is_valid, &mut fails);
        let mut param_bisection_steps = 0usize;

        loop {
            let mut improved = false;
            for idx in 0..current.len() {
                let candidates = param_candidates(&current[idx]);
                for replacement in candidates {
                    param_bisection_steps += 1;
                    let mut trial = current.clone();
                    trial[idx] = replacement;
                    if is_valid(&trial) && fails(&trial) {
                        current = trial;
                        improved = true;
                        break;
                    }
                }
                if improved {
                    break;
                }
            }
            if !improved {
                break;
            }
        }

        ShrinkReport {
            original_len,
            shrunk_len: current.len(),
            minimized: current,
            ddmin_steps,
            param_bisection_steps,
        }
    }
}

/// Deterministic stateful S3 + distributed storage operation used by Ephyra exploration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum S3SimOp {
    PutObject {
        key: String,
        payload_len: usize,
        payload_seed: u64,
    },
    DeleteObject {
        key: String,
    },
    GetObject {
        key: String,
    },
    RangeGet {
        key: String,
        spec: RangeSpec,
    },
    CreateMultipart {
        upload_ref: u32,
        key: String,
        use_ssec: bool,
        checksum: ChecksumAlgorithm,
    },
    UploadPart {
        upload_ref: u32,
        part_number: u32,
        payload_len: usize,
        payload_seed: u64,
        provide_ssec_key: bool,
        provide_checksum: bool,
    },
    CompleteMultipart {
        upload_ref: u32,
        provide_ssec_key: bool,
    },
    ListObjectsV2 {
        prefix: String,
        delimiter: String,
        start_after: Option<String>,
        max_keys: usize,
    },
    BatchLock {
        owner: String,
        items: Vec<(u8, bool)>,
        coalesce_duplicates: bool,
    },
    CrashNode {
        node_idx: usize,
    },
    RestartNode {
        node_idx: usize,
    },
    HealObject {
        key: String,
    },
}

impl S3SimOp {
    /// Generate parameter-bisection shrink candidates for hierarchical shrinking.
    pub fn param_shrink_candidates(&self) -> Vec<Self> {
        let mut out = Vec::new();
        match self {
            Self::PutObject {
                key,
                payload_len,
                payload_seed,
            } => {
                if *payload_len > 0 {
                    out.push(Self::PutObject {
                        key: key.clone(),
                        payload_len: 0,
                        payload_seed: *payload_seed,
                    });
                    if *payload_len > 1 {
                        out.push(Self::PutObject {
                            key: key.clone(),
                            payload_len: payload_len / 2,
                            payload_seed: *payload_seed,
                        });
                    }
                }
            }
            Self::UploadPart {
                upload_ref,
                part_number,
                payload_len,
                payload_seed,
                provide_ssec_key,
                provide_checksum,
            } => {
                if *payload_len > 1 {
                    out.push(Self::UploadPart {
                        upload_ref: *upload_ref,
                        part_number: *part_number,
                        payload_len: (payload_len / 2).max(1),
                        payload_seed: *payload_seed,
                        provide_ssec_key: *provide_ssec_key,
                        provide_checksum: *provide_checksum,
                    });
                }
            }
            Self::ListObjectsV2 {
                prefix,
                delimiter,
                start_after,
                max_keys,
            } => {
                if *max_keys > 1 {
                    out.push(Self::ListObjectsV2 {
                        prefix: prefix.clone(),
                        delimiter: delimiter.clone(),
                        start_after: start_after.clone(),
                        max_keys: (max_keys / 2).max(1),
                    });
                }
            }
            Self::BatchLock {
                owner,
                items,
                coalesce_duplicates,
            } if items.len() > 2 => {
                out.push(Self::BatchLock {
                    owner: owner.clone(),
                    items: items[..items.len() / 2].to_vec(),
                    coalesce_duplicates: *coalesce_duplicates,
                });
            }
            _ => {}
        }
        out
    }
}

/// Deterministic `ChaCha8` (`SimRng`) stateful S3 operation-sequence generator.
pub struct StatefulOpGenerator {
    rng: SimRng,
    keys: Vec<String>,
    prefixes: Vec<String>,
    node_count: usize,
}

impl StatefulOpGenerator {
    pub fn new(seed: u64, node_count: usize) -> Self {
        Self {
            rng: SimRng::from_seed(seed),
            keys: vec![
                "dir2/a/item1".to_string(),
                "dir2/a/b/c/deep2".to_string(),
                "dir2/a/b/c/deep3".to_string(),
                "dir2/a/d/leaf".to_string(),
                "zero-byte".to_string(),
                "alpha/obj".to_string(),
            ],
            prefixes: vec![String::new(), "dir2/a/".to_string(), "dir2/".to_string()],
            node_count: node_count.max(1),
        }
    }

    /// Generate a valid stateful sequence of `len` operations respecting upload lifecycles
    /// and node crash/restart state.
    pub fn generate_sequence(&self, len: usize) -> Vec<S3SimOp> {
        let mut ops = Vec::with_capacity(len);
        let mut active_uploads: BTreeMap<u32, (String, u32, bool, ChecksumAlgorithm)> =
            BTreeMap::new();
        let mut next_upload_ref: u32 = 1;
        let mut crashed_nodes: BTreeSet<usize> = BTreeSet::new();

        for _ in 0..len {
            let choice = self.rng.gen_range_usize(100);
            let key = self.keys[self.rng.gen_range_usize(self.keys.len())].clone();
            let op = if choice < 24 {
                let payload_len = if self.rng.gen_bool(0.25) {
                    0
                } else {
                    16 + self.rng.gen_range_usize(512)
                };
                S3SimOp::PutObject {
                    key,
                    payload_len,
                    payload_seed: self.rng.next_u64(),
                }
            } else if choice < 36 {
                S3SimOp::DeleteObject { key }
            } else if choice < 48 {
                S3SimOp::GetObject { key }
            } else if choice < 60 {
                let spec = if self.rng.gen_bool(0.45) {
                    RangeSpec::Suffix {
                        length: 1 + self.rng.gen_range_usize(64) as u64,
                    }
                } else {
                    let start = self.rng.gen_range_usize(32) as u64;
                    RangeSpec::ByteRange {
                        start,
                        end: Some(start + self.rng.gen_range_usize(64) as u64),
                    }
                };
                S3SimOp::RangeGet { key, spec }
            } else if choice < 68 && active_uploads.len() < 4 {
                let upload_ref = next_upload_ref;
                next_upload_ref += 1;
                let use_ssec = self.rng.gen_bool(0.6);
                let checksum = match self.rng.gen_range_usize(3) {
                    0 => ChecksumAlgorithm::None,
                    1 => ChecksumAlgorithm::Crc32,
                    _ => ChecksumAlgorithm::Sha256,
                };
                active_uploads.insert(upload_ref, (key.clone(), 0, use_ssec, checksum));
                S3SimOp::CreateMultipart {
                    upload_ref,
                    key,
                    use_ssec,
                    checksum,
                }
            } else if choice < 78 && !active_uploads.is_empty() {
                let refs: Vec<u32> = active_uploads.keys().copied().collect();
                let uref = refs[self.rng.gen_range_usize(refs.len())];
                let entry = active_uploads.get_mut(&uref).expect("upload exists");
                entry.1 += 1;
                S3SimOp::UploadPart {
                    upload_ref: uref,
                    part_number: entry.1,
                    payload_len: 32 + self.rng.gen_range_usize(256),
                    payload_seed: self.rng.next_u64(),
                    provide_ssec_key: true,
                    provide_checksum: true,
                }
            } else if choice < 84
                && let Some(uref) = active_uploads
                    .iter()
                    .find(|(_, (_, parts, _, _))| *parts > 0)
                    .map(|(r, _)| *r)
            {
                let (_, _, use_ssec, checksum) = active_uploads[&uref];
                let provide_ssec_key = if use_ssec && checksum != ChecksumAlgorithm::None {
                    // Only complete cleanly when testing valid flow; or occasionally omit to test 400 gate.
                    self.rng.gen_bool(0.7)
                } else {
                    true
                };
                if provide_ssec_key {
                    active_uploads.remove(&uref);
                }
                S3SimOp::CompleteMultipart {
                    upload_ref: uref,
                    provide_ssec_key,
                }
            } else if choice < 92 {
                let prefix = self.prefixes[self.rng.gen_range_usize(self.prefixes.len())].clone();
                let delimiter = if self.rng.gen_bool(0.75) {
                    "/".to_string()
                } else {
                    String::new()
                };
                let start_after = if self.rng.gen_bool(0.5) {
                    Some("dir2/a/b/c/deep".to_string())
                } else {
                    None
                };
                S3SimOp::ListObjectsV2 {
                    prefix,
                    delimiter,
                    start_after,
                    max_keys: 1 + self.rng.gen_range_usize(4),
                }
            } else if choice < 96 {
                let item_count = 2 + self.rng.gen_range_usize(4);
                let items = (0..item_count)
                    .map(|_| (self.rng.gen_range_usize(3) as u8, self.rng.gen_bool(0.5)))
                    .collect();
                S3SimOp::BatchLock {
                    owner: "ephyra-owner".to_string(),
                    items,
                    coalesce_duplicates: true,
                }
            } else if !crashed_nodes.is_empty() && self.rng.gen_bool(0.6) {
                let node_idx = *crashed_nodes.iter().next().unwrap();
                crashed_nodes.remove(&node_idx);
                S3SimOp::RestartNode { node_idx }
            } else if self.node_count >= 4 && crashed_nodes.is_empty() && self.rng.gen_bool(0.4) {
                let node_idx = 1 + self.rng.gen_range_usize(self.node_count - 1);
                crashed_nodes.insert(node_idx);
                S3SimOp::CrashNode { node_idx }
            } else {
                S3SimOp::HealObject { key }
            };
            ops.push(op);
        }

        // Bring any crashed node back up and heal at tail if needed for clean state.
        for node_idx in crashed_nodes {
            ops.push(S3SimOp::RestartNode { node_idx });
        }
        ops
    }

    /// Structural validity predicate preserved by [`Shrinker::ddmin`].
    pub fn is_valid_sequence(ops: &[S3SimOp]) -> bool {
        let mut active_uploads: BTreeSet<u32> = BTreeSet::new();
        let mut uploaded_parts: BTreeMap<u32, usize> = BTreeMap::new();
        let mut crashed: BTreeSet<usize> = BTreeSet::new();

        for op in ops {
            match op {
                S3SimOp::CreateMultipart { upload_ref, .. } => {
                    if !active_uploads.insert(*upload_ref) {
                        return false;
                    }
                    uploaded_parts.insert(*upload_ref, 0);
                }
                S3SimOp::UploadPart { upload_ref, .. } => {
                    if !active_uploads.contains(upload_ref) {
                        return false;
                    }
                    *uploaded_parts.entry(*upload_ref).or_insert(0) += 1;
                }
                S3SimOp::CompleteMultipart {
                    upload_ref,
                    provide_ssec_key,
                } => {
                    if !active_uploads.contains(upload_ref)
                        || uploaded_parts.get(upload_ref).copied().unwrap_or(0) == 0
                    {
                        return false;
                    }
                    if *provide_ssec_key {
                        active_uploads.remove(upload_ref);
                    }
                }
                S3SimOp::CrashNode { node_idx } => {
                    if !crashed.insert(*node_idx) {
                        return false;
                    }
                }
                S3SimOp::RestartNode { node_idx } if !crashed.remove(node_idx) => {
                    return false;
                }
                _ => {}
            }
        }
        true
    }
}

fn deterministic_payload(len: usize, seed: u64) -> Vec<u8> {
    let rng = SimRng::from_seed(seed);
    let mut buf = vec![0u8; len];
    rng.fill_bytes(&mut buf);
    buf
}

#[derive(Clone, Debug)]
struct RefMultipart {
    key: String,
    use_ssec: bool,
    checksum: ChecksumAlgorithm,
    parts: BTreeMap<u32, Vec<u8>>,
}

/// Stateful S3 reference model Oracle verifying [`SimCluster`] + [`SimBatchLockManager`].
pub struct StatefulS3ExplorerOracle;

impl StatefulS3ExplorerOracle {
    /// Execute `ops` against a fresh `SimCluster` + `SimBatchLockManager` and assert
    /// bit-exact equivalence with the in-memory S3 reference model.
    pub async fn run_and_verify(
        topology: TopologySpec,
        seed: u64,
        ops: &[S3SimOp],
    ) -> Result<usize, String> {
        let mut cluster = SimCluster::new(topology, seed);
        let bucket = "ephyra-oracle-bkt";
        cluster.enable_bucket_versioning(bucket);
        let lock_mgr = SimBatchLockManager::new(16);
        let node_ids = topology.node_ids();
        let via = node_ids[0].clone();
        let ssec_key = SsecCustomerKey::new([0x5Au8; 32]);

        let mut ref_live: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut ref_ssec: BTreeSet<String> = BTreeSet::new();
        let mut ref_mpus: BTreeMap<u32, RefMultipart> = BTreeMap::new();
        let mut ref_upload_ids: BTreeMap<u32, String> = BTreeMap::new();

        for (step, op) in ops.iter().enumerate() {
            match op {
                S3SimOp::PutObject {
                    key,
                    payload_len,
                    payload_seed,
                } => {
                    let payload = deterministic_payload(*payload_len, *payload_seed);
                    cluster
                        .put_object(&via, bucket, key, &payload, PutConditions::default())
                        .await
                        .map_err(|e| format!("step {step} put failed: {e}"))?;
                    ref_live.insert(key.clone(), payload);
                    ref_ssec.remove(key);
                }
                S3SimOp::DeleteObject { key } => {
                    cluster
                        .delete_object(&via, bucket, key)
                        .await
                        .map_err(|e| format!("step {step} delete failed: {e}"))?;
                    ref_live.remove(key);
                    ref_ssec.remove(key);
                }
                S3SimOp::GetObject { key } => {
                    let actual = cluster.get_object(&via, bucket, key).await;
                    if ref_ssec.contains(key) {
                        // Raw object bytes exist (encrypted)
                        if actual.is_err() {
                            return Err(format!("step {step} SSE-C object missing: {actual:?}"));
                        }
                    } else {
                        match (actual, ref_live.get(key)) {
                            (Ok(got), Some(expected)) => {
                                if &got.payload != expected {
                                    return Err(format!(
                                        "step {step} GET payload mismatch on '{key}'"
                                    ));
                                }
                            }
                            (Err(StoreError::NotFound(_)), None) => {}
                            (a, e) => {
                                return Err(format!(
                                    "step {step} GET divergence on '{key}': actual={a:?} expected_present={}",
                                    e.is_some()
                                ));
                            }
                        }
                    }
                }
                S3SimOp::RangeGet { key, spec } => {
                    let key_arg = if ref_ssec.contains(key) {
                        Some(&ssec_key)
                    } else {
                        None
                    };
                    let actual = cluster
                        .get_object_range_ssec(&via, bucket, key, spec, key_arg)
                        .await;
                    match ref_live.get(key) {
                        None => {
                            if !matches!(actual, Err(StoreError::NotFound(_))) {
                                return Err(format!(
                                    "step {step} RangeGet on missing '{key}' returned {actual:?}"
                                ));
                            }
                        }
                        Some(expected) => match spec.slice_bytes(expected) {
                            Ok((status, slice)) => {
                                let got = actual.map_err(|e| {
                                    format!("step {step} expected 206 RangeGet, got {e}")
                                })?;
                                if got.status != status || got.body != slice {
                                    return Err(format!(
                                        "step {step} RangeGet body mismatch on '{key}'"
                                    ));
                                }
                            }
                            Err(_) => {
                                let err = actual.err().ok_or_else(|| {
                                    format!(
                                        "step {step} RangeGet on len={} spec={spec:?} unexpectedly succeeded",
                                        expected.len()
                                    )
                                })?;
                                if err.http_status() != 416 && err.http_status() != 400 {
                                    return Err(format!(
                                        "step {step} expected 416/400 on invalid range, got {}",
                                        err.http_status()
                                    ));
                                }
                            }
                        },
                    }
                }
                S3SimOp::CreateMultipart {
                    upload_ref,
                    key,
                    use_ssec,
                    checksum,
                } => {
                    let uid = cluster
                        .create_multipart_ssec(
                            bucket,
                            key,
                            if *use_ssec { Some(&ssec_key) } else { None },
                            *checksum,
                        )
                        .map_err(|e| format!("step {step} create_multipart failed: {e}"))?;
                    ref_upload_ids.insert(*upload_ref, uid);
                    ref_mpus.insert(
                        *upload_ref,
                        RefMultipart {
                            key: key.clone(),
                            use_ssec: *use_ssec,
                            checksum: *checksum,
                            parts: BTreeMap::new(),
                        },
                    );
                }
                S3SimOp::UploadPart {
                    upload_ref,
                    part_number,
                    payload_len,
                    payload_seed,
                    provide_ssec_key,
                    provide_checksum,
                } => {
                    let uid = ref_upload_ids
                        .get(upload_ref)
                        .ok_or_else(|| format!("step {step} missing upload_ref {upload_ref}"))?
                        .clone();
                    let mpu = ref_mpus
                        .get_mut(upload_ref)
                        .ok_or_else(|| format!("step {step} missing ref_mpu {upload_ref}"))?;
                    let payload = deterministic_payload(*payload_len, *payload_seed);
                    let csum = if *provide_checksum {
                        match mpu.checksum {
                            ChecksumAlgorithm::None => None,
                            ChecksumAlgorithm::Crc32 => Some(crate::ecstore::crc32_hex(&payload)),
                            ChecksumAlgorithm::Sha256 => Some(sha256_hex(&payload)),
                        }
                    } else {
                        None
                    };
                    let key_opt = if mpu.use_ssec && *provide_ssec_key {
                        Some(&ssec_key)
                    } else {
                        None
                    };
                    cluster
                        .upload_part_ssec(
                            &via,
                            &uid,
                            *part_number,
                            &payload,
                            key_opt,
                            csum.as_deref(),
                        )
                        .await
                        .map_err(|e| format!("step {step} upload_part failed: {e}"))?;
                    mpu.parts.insert(*part_number, payload);
                }
                S3SimOp::CompleteMultipart {
                    upload_ref,
                    provide_ssec_key,
                } => {
                    let uid = ref_upload_ids
                        .get(upload_ref)
                        .ok_or_else(|| format!("step {step} missing upload_ref {upload_ref}"))?
                        .clone();
                    let mpu = ref_mpus
                        .get(upload_ref)
                        .ok_or_else(|| format!("step {step} missing ref_mpu {upload_ref}"))?
                        .clone();
                    let key_opt = if mpu.use_ssec && *provide_ssec_key {
                        Some(&ssec_key)
                    } else {
                        None
                    };
                    let res = cluster.complete_multipart_ssec(&via, &uid, key_opt).await;
                    if mpu.use_ssec && mpu.checksum != ChecksumAlgorithm::None && !provide_ssec_key
                    {
                        match res {
                            Err(err) if err.http_status() == 400 => {}
                            other => {
                                return Err(format!(
                                    "step {step} expected 400 InvalidRequest for SSE-C+Checksum without key, got {other:?}"
                                ));
                            }
                        }
                    } else {
                        res.map_err(|e| format!("step {step} complete_multipart failed: {e}"))?;
                        let mut full = Vec::new();
                        for part_bytes in mpu.parts.values() {
                            full.extend_from_slice(part_bytes);
                        }
                        ref_live.insert(mpu.key.clone(), full);
                        if mpu.use_ssec {
                            ref_ssec.insert(mpu.key.clone());
                        } else {
                            ref_ssec.remove(&mpu.key);
                        }
                        ref_mpus.remove(upload_ref);
                        ref_upload_ids.remove(upload_ref);
                    }
                }
                S3SimOp::ListObjectsV2 {
                    prefix,
                    delimiter,
                    start_after,
                    max_keys,
                } => {
                    let req = ListObjectsV2Req {
                        bucket: bucket.to_string(),
                        prefix: prefix.clone(),
                        delimiter: delimiter.clone(),
                        start_after: start_after.clone(),
                        continuation_token: None,
                        max_keys: *max_keys,
                    };
                    let actual = cluster
                        .list_objects_v2(&via, &req)
                        .await
                        .map_err(|e| format!("step {step} list_objects_v2 failed: {e}"))?;
                    let expected_listed: Vec<crate::ecstore::ListedObject> = ref_live
                        .keys()
                        .map(|k| crate::ecstore::ListedObject {
                            key: k.clone(),
                            generation: 0,
                            version_id: String::new(),
                            payload_sha256: String::new(),
                        })
                        .collect();
                    let expected = fold_and_paginate_entries(&expected_listed, 0, &req);
                    let actual_keys: Vec<&str> =
                        actual.contents.iter().map(|o| o.key.as_str()).collect();
                    let expected_keys: Vec<&str> =
                        expected.contents.iter().map(|o| o.key.as_str()).collect();
                    if actual_keys != expected_keys
                        || actual.common_prefixes != expected.common_prefixes
                        || actual.is_truncated != expected.is_truncated
                    {
                        return Err(format!(
                            "step {step} ListObjectsV2 mismatch: actual=({actual_keys:?}, {:?}) expected=({expected_keys:?}, {:?})",
                            actual.common_prefixes, expected.common_prefixes
                        ));
                    }
                }
                S3SimOp::BatchLock {
                    owner,
                    items,
                    coalesce_duplicates,
                } => {
                    let mut req = BatchLockRequest::new(owner)
                        .with_all_or_nothing(true)
                        .with_coalesce_duplicates(*coalesce_duplicates);
                    for &(kid, is_write) in items {
                        let k = format!("k-{kid}");
                        if is_write {
                            req.add_exclusive(k);
                        } else {
                            req.add_shared(k);
                        }
                    }
                    let res = lock_mgr.acquire_locks_batch(req).await;
                    if *coalesce_duplicates && !res.all_acquired {
                        return Err(format!(
                            "step {step} coalesced BatchLock unexpectedly failed: {:?}",
                            res.failed_locks
                        ));
                    }
                    drop(res);
                    let (holders, waiters) = lock_mgr.current_lock_counts();
                    if (holders, waiters) != (0, 0) {
                        return Err(format!(
                            "step {step} BatchLock leaked holders={holders} waiters={waiters}"
                        ));
                    }
                }
                S3SimOp::CrashNode { node_idx } => {
                    let nid = &node_ids[node_idx % node_ids.len()];
                    cluster.crash_node(nid);
                }
                S3SimOp::RestartNode { node_idx } => {
                    let nid = &node_ids[node_idx % node_ids.len()];
                    cluster.restart_node(nid);
                }
                S3SimOp::HealObject { key } => {
                    cluster
                        .heal_object(&via, bucket, key)
                        .await
                        .map_err(|e| format!("step {step} heal_object failed: {e}"))?;
                }
            }
        }
        Ok(ops.len())
    }
}

/// Candidate parameters for `ListObjectsV2` tombstone/prefix fanout amplification (`perf_fuzz` / `target`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListAmplificationParams {
    pub prefix_depth: usize,
    pub fanout_dirs: usize,
    pub live_keys: usize,
    pub tombstone_ratio_pct: usize,
    pub max_keys: usize,
    pub use_delimiter: bool,
}

/// Candidate parameters for `DELETE_CHURN` amplification (`perf_fuzz` / `target`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteChurnParams {
    pub key_count: usize,
    pub overwrite_rounds: usize,
    pub payload_bytes: usize,
}

/// Summary produced by [`TargetAmplificationExplorer`].
#[derive(Clone, Debug, PartialEq)]
pub struct TargetAmplificationReport {
    pub iterations: usize,
    pub worst_list_amplification: f64,
    pub worst_list_params: ListAmplificationParams,
    pub worst_churn_ops_per_mutation: f64,
    pub worst_churn_params: DeleteChurnParams,
    pub bounded_invariant_ok: bool,
}

/// Target-guided amplification explorer (`loops::perf_fuzz` / `loops::target` methodology).
pub struct TargetAmplificationExplorer;

impl TargetAmplificationExplorer {
    /// Search for worst-case `ListObjectsV2` (`max_keys=1..2`, tombstones, prefix fanout) and
    /// `DELETE_CHURN` amplification over `SimCluster`, asserting bounded amplification invariants.
    pub async fn explore(
        seed: u64,
        iterations: usize,
    ) -> Result<TargetAmplificationReport, String> {
        let rng = SimRng::from_seed(seed);
        let mut best_list_amp = 0.0f64;
        let mut best_list_params = ListAmplificationParams {
            prefix_depth: 3,
            fanout_dirs: 6,
            live_keys: 8,
            tombstone_ratio_pct: 50,
            max_keys: 1,
            use_delimiter: false,
        };

        let mut cur_list = best_list_params.clone();
        for _ in 0..iterations.max(1) {
            let candidate = ListAmplificationParams {
                prefix_depth: 1 + rng.gen_range_usize(5),
                fanout_dirs: 2 + rng.gen_range_usize(12),
                live_keys: 4 + rng.gen_range_usize(10),
                tombstone_ratio_pct: 20 + rng.gen_range_usize(65),
                max_keys: 1 + rng.gen_range_usize(2),
                use_delimiter: rng.gen_bool(0.25),
            };
            let amp = Self::measure_list_amplification(&candidate).await?;
            if amp >= best_list_amp {
                best_list_amp = amp;
                best_list_params = candidate.clone();
                cur_list = candidate;
            } else if rng.gen_bool(0.2) {
                cur_list = candidate;
            }
            let _ = &cur_list;
        }

        let mut best_churn_amp = 0.0f64;
        let mut best_churn_params = DeleteChurnParams {
            key_count: 3,
            overwrite_rounds: 3,
            payload_bytes: 256,
        };
        for _ in 0..iterations.max(1) {
            let candidate = DeleteChurnParams {
                key_count: 2 + rng.gen_range_usize(4),
                overwrite_rounds: 2 + rng.gen_range_usize(4),
                payload_bytes: if rng.gen_bool(0.35) {
                    1024
                } else {
                    64 + rng.gen_range_usize(512)
                },
            };
            let amp = Self::measure_delete_churn_amplification(&candidate).await?;
            if amp >= best_churn_amp {
                best_churn_amp = amp;
                best_churn_params = candidate;
            }
        }

        // Bounded amplification invariants:
        // - List scan amplification per returned key must stay bounded linearly by
        //   (1 + tombstone_ratio) * drive_count * bounded_factor (never O(N^2)).
        // - Delete churn disk I/O ops per logical mutation stay bounded by O(total_drives).
        let bounded_list_ok = best_list_amp <= 160.0;
        let bounded_churn_ok = best_churn_amp <= 48.0;

        Ok(TargetAmplificationReport {
            iterations: iterations.max(1),
            worst_list_amplification: best_list_amp,
            worst_list_params: best_list_params,
            worst_churn_ops_per_mutation: best_churn_amp,
            worst_churn_params: best_churn_params,
            bounded_invariant_ok: bounded_list_ok && bounded_churn_ok,
        })
    }

    async fn measure_list_amplification(params: &ListAmplificationParams) -> Result<f64, String> {
        let topology = TopologySpec::new("3x2", 3, 2);
        let cluster = SimCluster::new(topology, 7001);
        let bucket = "perf-list-bkt";
        let via = "n1";

        let prefix_stem = (0..params.prefix_depth)
            .map(|d| format!("d{d}"))
            .collect::<Vec<_>>()
            .join("/");
        let total_objects = params.live_keys
            + (params.live_keys * params.tombstone_ratio_pct)
                / (100 - params.tombstone_ratio_pct).max(1);
        let capped_total = total_objects.min(28);
        let mut live_expected = 0usize;

        for idx in 0..capped_total {
            let dir_idx = idx % params.fanout_dirs.max(1);
            let key = format!("{prefix_stem}/f{dir_idx:02}/obj-{idx:03}");
            cluster
                .put_object(via, bucket, &key, b"v", PutConditions::default())
                .await
                .map_err(|e| format!("perf list put failed: {e}"))?;
            if idx >= params.live_keys {
                cluster
                    .delete_object(via, bucket, &key)
                    .await
                    .map_err(|e| format!("perf list delete failed: {e}"))?;
            } else {
                live_expected += 1;
            }
        }

        let mut token = None;
        let mut returned_total = 0usize;
        let mut total_scanned = 0usize;
        let mut pages = 0usize;
        loop {
            pages += 1;
            let resp = cluster
                .list_objects_v2(
                    via,
                    &ListObjectsV2Req {
                        bucket: bucket.to_string(),
                        prefix: format!("{prefix_stem}/"),
                        delimiter: if params.use_delimiter {
                            "/".to_string()
                        } else {
                            String::new()
                        },
                        start_after: None,
                        continuation_token: token.clone(),
                        max_keys: params.max_keys.max(1),
                    },
                )
                .await
                .map_err(|e| format!("perf list failed: {e}"))?;
            returned_total += resp.key_count;
            total_scanned += resp.scanned_entries;
            if !resp.is_truncated || pages > 64 {
                break;
            }
            token = resp.next_continuation_token;
        }
        if !params.use_delimiter && returned_total != live_expected {
            return Err(format!(
                "list pagination lost keys: got {returned_total} expected {live_expected}"
            ));
        }
        let denom = returned_total.max(1) as f64;
        // Per-drive scanned entries normalized by drive_count
        let normalized_scans = (total_scanned as f64) / (topology.total_drives as f64);
        Ok(normalized_scans / denom)
    }

    async fn measure_delete_churn_amplification(params: &DeleteChurnParams) -> Result<f64, String> {
        let topology = TopologySpec::new("3x2", 3, 2);
        let cluster = SimCluster::new_with_config(
            topology,
            7002,
            ClusterSimConfig {
                disk_perf: Some(DiskPerfConfig::hdd_default()),
                ..Default::default()
            },
        );
        let bucket = "perf-churn-bkt";
        let via = "n1";
        let payload = vec![0x42u8; params.payload_bytes];
        cluster.reset_all_disk_metrics();

        let mut logical_mutations = 0usize;
        for round in 0..params.overwrite_rounds {
            for k in 0..params.key_count {
                let key = format!("churn-{k:02}");
                cluster
                    .put_object(via, bucket, &key, &payload, PutConditions::default())
                    .await
                    .map_err(|e| format!("churn put round={round} failed: {e}"))?;
                logical_mutations += 1;
                cluster
                    .delete_object(via, bucket, &key)
                    .await
                    .map_err(|e| format!("churn delete round={round} failed: {e}"))?;
                logical_mutations += 1;
            }
        }
        let metrics = cluster.aggregate_disk_metrics();
        let disk_ops = metrics.fg_ops_total.saturating_add(metrics.bg_ops_total);
        let denom = (logical_mutations.max(1) * topology.total_drives) as f64;
        Ok((disk_ops as f64) / denom)
    }
}

/// Virtual node coordinate inside [`MultiSetScaleCluster`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VirtualNodeRef {
    pub vnode_name: String,
    pub pool_idx: usize,
    pub set_idx: usize,
    pub local_node_id: String,
}

/// A storage pool composed of one or more 16-drive [`SimCluster`] erasure sets.
pub struct ScalePool {
    pub pool_idx: usize,
    pub nodes: usize,
    pub drives_per_node: usize,
    pub set_topology: TopologySpec,
    pub sets: Vec<SimCluster>,
}

/// Virtual multi-pool, multi-erasure-set cluster supporting 128-node and 256-node
/// (`32x2+32x2+64x2`, `64x2+64x2+128x2`, `128x4`, and `256x4`) deterministic scale
/// simulations over real [`SimCluster`] sets.
pub struct MultiSetScaleCluster {
    pub base_seed: u64,
    pub pools: Vec<ScalePool>,
    pub vnodes: Vec<VirtualNodeRef>,
    pub key_routes: BTreeMap<(String, String), (usize, usize)>,
    pub compression: SimCompressionCluster,
    pub batch_locks: SimBatchLockManager,
    versioned_buckets: BTreeSet<String>,
}

impl MultiSetScaleCluster {
    /// Construct a `32x2` baseline pool (`32` virtual nodes, `64` drives, `4` erasure sets × 16).
    pub fn new_32x2(seed: u64) -> Self {
        let mut cluster = Self {
            base_seed: seed,
            pools: Vec::new(),
            vnodes: Vec::new(),
            key_routes: BTreeMap::new(),
            compression: SimCompressionCluster::new(&[], CompressionPersistMode::FixedDeltaCas),
            batch_locks: SimBatchLockManager::new(64),
            versioned_buckets: BTreeSet::new(),
        };
        cluster.add_pool(32, 2);
        cluster
    }

    /// Construct a `64x2` baseline pool (`64` virtual nodes, `128` drives, `8` erasure sets × 16).
    pub fn new_64x2(seed: u64) -> Self {
        let mut cluster = Self {
            base_seed: seed,
            pools: Vec::new(),
            vnodes: Vec::new(),
            key_routes: BTreeMap::new(),
            compression: SimCompressionCluster::new(&[], CompressionPersistMode::FixedDeltaCas),
            batch_locks: SimBatchLockManager::new(64),
            versioned_buckets: BTreeSet::new(),
        };
        cluster.add_pool(64, 2);
        cluster
    }

    /// Construct a `128x4` full-width cluster (`128` virtual nodes, `512` drives, `32` erasure sets × 16).
    pub fn new_128x4(seed: u64) -> Self {
        let mut cluster = Self {
            base_seed: seed,
            pools: Vec::new(),
            vnodes: Vec::new(),
            key_routes: BTreeMap::new(),
            compression: SimCompressionCluster::new(&[], CompressionPersistMode::FixedDeltaCas),
            batch_locks: SimBatchLockManager::new(128),
            versioned_buckets: BTreeSet::new(),
        };
        cluster.add_pool(128, 4);
        cluster
    }

    /// Construct a `256x4` full-width cluster (`256` virtual nodes, `1,024` drives, `64` erasure sets × 16).
    pub fn new_256x4(seed: u64) -> Self {
        let mut cluster = Self {
            base_seed: seed,
            pools: Vec::new(),
            vnodes: Vec::new(),
            key_routes: BTreeMap::new(),
            compression: SimCompressionCluster::new(&[], CompressionPersistMode::FixedDeltaCas),
            batch_locks: SimBatchLockManager::new(256),
            versioned_buckets: BTreeSet::new(),
        };
        cluster.add_pool(256, 4);
        cluster
    }

    /// Add a new pool (e.g. `+32x2` or `+64x2`) preserving all existing pools and durable states.
    pub fn add_pool(&mut self, nodes: usize, drives_per_node: usize) -> usize {
        let pool_idx = self.pools.len();
        let total_drives = nodes * drives_per_node;
        assert_eq!(
            total_drives % 16,
            0,
            "scale pool drive count ({total_drives}) must partition evenly into 16-drive erasure sets"
        );
        let nodes_per_set = 16 / drives_per_node;
        let set_count = total_drives / 16;
        let set_name = match (nodes_per_set, drives_per_node) {
            (8, 2) => "8x2",
            (4, 4) => "4x4",
            _ => "scale-set",
        };
        let set_topology = TopologySpec::new(set_name, nodes_per_set, drives_per_node);

        let mut sets = Vec::with_capacity(set_count);
        let mut new_vnodes = Vec::with_capacity(nodes);
        let base_vnode_num = self.vnodes.len() + 1;
        let mut v_offset = 0usize;

        for set_idx in 0..set_count {
            let set_seed = self
                .base_seed
                .wrapping_add(((pool_idx as u64 + 1) * 100_003) ^ (set_idx as u64 * 7_919));
            let sim = SimCluster::new(set_topology, set_seed);
            for b in &self.versioned_buckets {
                sim.enable_bucket_versioning(b);
            }
            let local_ids = set_topology.node_ids();
            for local_id in local_ids {
                let vnum = base_vnode_num + v_offset;
                v_offset += 1;
                let vnode_name = format!("n{vnum:03}");
                new_vnodes.push(VirtualNodeRef {
                    vnode_name: vnode_name.clone(),
                    pool_idx,
                    set_idx,
                    local_node_id: local_id,
                });
            }
            sets.push(sim);
        }

        self.pools.push(ScalePool {
            pool_idx,
            nodes,
            drives_per_node,
            set_topology,
            sets,
        });
        self.vnodes.extend(new_vnodes);
        let all_names: Vec<String> = self.vnodes.iter().map(|v| v.vnode_name.clone()).collect();
        // Rebuild compression tracker roster preserving existing node states.
        let mut next_comp = SimCompressionCluster::new(&all_names, self.compression.mode);
        for (k, v) in &self.compression.nodes {
            next_comp.nodes.insert(k.clone(), v.clone());
        }
        *next_comp.backend_total.lock().unwrap() = self.compression.backend_total();
        self.compression = next_comp;
        pool_idx
    }

    pub fn total_nodes(&self) -> usize {
        self.vnodes.len()
    }

    pub fn total_drives(&self) -> usize {
        self.pools.iter().map(|p| p.nodes * p.drives_per_node).sum()
    }

    pub fn total_erasure_sets(&self) -> usize {
        self.pools.iter().map(|p| p.sets.len()).sum()
    }

    pub fn node_names(&self) -> Vec<String> {
        self.vnodes.iter().map(|v| v.vnode_name.clone()).collect()
    }

    pub fn enable_bucket_versioning(&mut self, bucket: &str) {
        self.versioned_buckets.insert(bucket.to_string());
        for pool in &self.pools {
            for set in &pool.sets {
                set.enable_bucket_versioning(bucket);
            }
        }
    }

    /// Snapshot durable state SHA-256 hashes of all erasure sets in `pool_idx`.
    pub fn pool_durable_hashes(&self, pool_idx: usize) -> Vec<[u8; 32]> {
        self.pools[pool_idx]
            .sets
            .iter()
            .map(SimCluster::all_durable_state_hash)
            .collect()
    }

    fn route_existing_or_assign(
        &mut self,
        bucket: &str,
        key: &str,
        pool_idx: Option<usize>,
    ) -> (usize, usize) {
        let full = (bucket.to_string(), key.to_string());
        if let Some(&loc) = self.key_routes.get(&full) {
            return loc;
        }
        let target_pool = pool_idx.unwrap_or_else(|| {
            // Deterministic hash across active pools
            let mut h: u64 = 0x517c_c1b7_2722_0a95;
            for b in key.as_bytes() {
                h = h.wrapping_mul(31).wrapping_add(u64::from(*b));
            }
            (h as usize) % self.pools.len()
        });
        let set_count = self.pools[target_pool].sets.len();
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in key.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        let set_idx = (h as usize) % set_count;
        self.key_routes.insert(full, (target_pool, set_idx));
        (target_pool, set_idx)
    }

    fn active_via_node(set: &SimCluster) -> String {
        for nid in set.topology.node_ids() {
            if !set.network.is_node_down(&nid) {
                return nid;
            }
        }
        set.topology.node_ids()[0].clone()
    }

    pub async fn put_object(
        &mut self,
        bucket: &str,
        key: &str,
        payload: &[u8],
        preferred_pool: Option<usize>,
    ) -> Result<(usize, usize, PutResult), StoreError> {
        let (pidx, sidx) = self.route_existing_or_assign(bucket, key, preferred_pool);
        let set = &self.pools[pidx].sets[sidx];
        let via = Self::active_via_node(set);
        let res = set
            .put_object(&via, bucket, key, payload, PutConditions::default())
            .await?;
        Ok((pidx, sidx, res))
    }

    pub async fn delete_object(
        &mut self,
        bucket: &str,
        key: &str,
    ) -> Result<PutResult, StoreError> {
        let (pidx, sidx) = self.route_existing_or_assign(bucket, key, None);
        let set = &self.pools[pidx].sets[sidx];
        let via = Self::active_via_node(set);
        set.delete_object(&via, bucket, key).await
    }

    pub async fn get_object(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<crate::ecstore::GetResult, StoreError> {
        let &(pidx, sidx) = self
            .key_routes
            .get(&(bucket.to_string(), key.to_string()))
            .ok_or_else(|| StoreError::NotFound(format!("{bucket}/{key}")))?;
        let set = &self.pools[pidx].sets[sidx];
        let via = Self::active_via_node(set);
        set.get_object(&via, bucket, key).await
    }

    pub async fn get_object_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> Result<crate::ecstore::GetResult, StoreError> {
        let &(pidx, sidx) = self
            .key_routes
            .get(&(bucket.to_string(), key.to_string()))
            .ok_or_else(|| StoreError::NotFound(format!("{bucket}/{key}")))?;
        let set = &self.pools[pidx].sets[sidx];
        let via = Self::active_via_node(set);
        set.get_object_version(&via, bucket, key, version_id).await
    }

    pub async fn list_object_versions(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<Vec<ObjectVersionRecord>, StoreError> {
        let &(pidx, sidx) = self
            .key_routes
            .get(&(bucket.to_string(), key.to_string()))
            .ok_or_else(|| StoreError::NotFound(format!("{bucket}/{key}")))?;
        let set = &self.pools[pidx].sets[sidx];
        let via = Self::active_via_node(set);
        set.list_object_versions(&via, bucket, key).await
    }

    pub async fn heal_object(&self, bucket: &str, key: &str) -> Result<usize, StoreError> {
        let &(pidx, sidx) = self
            .key_routes
            .get(&(bucket.to_string(), key.to_string()))
            .ok_or_else(|| StoreError::NotFound(format!("{bucket}/{key}")))?;
        let set = &self.pools[pidx].sets[sidx];
        let via = Self::active_via_node(set);
        set.heal_object(&via, bucket, key).await
    }

    pub fn crash_virtual_node(&self, vnode_idx: usize) {
        let vref = &self.vnodes[vnode_idx];
        self.pools[vref.pool_idx].sets[vref.set_idx].crash_node(&vref.local_node_id);
    }

    pub fn restart_virtual_node(&self, vnode_idx: usize) {
        let vref = &self.vnodes[vnode_idx];
        self.pools[vref.pool_idx].sets[vref.set_idx].restart_node(&vref.local_node_id);
    }

    /// Fan out `ListObjectsV2` across ALL pools and ALL erasure sets, merging live keys and
    /// folded `CommonPrefixes` in AWS S3 lexicographical order with `StartAfter` & `MaxKeys`.
    pub async fn list_objects_v2_fanout(
        &self,
        req: &ListObjectsV2Req,
    ) -> Result<ListObjectsV2Resp, StoreError> {
        let mut all_live = Vec::new();
        let mut total_scanned = 0usize;
        let per_set_req = ListObjectsV2Req {
            bucket: req.bucket.clone(),
            prefix: req.prefix.clone(),
            delimiter: String::new(),
            start_after: None,
            continuation_token: None,
            max_keys: usize::MAX,
        };
        for pool in &self.pools {
            for set in &pool.sets {
                let via = Self::active_via_node(set);
                let resp = set.list_objects_v2(&via, &per_set_req).await?;
                total_scanned = total_scanned.saturating_add(resp.scanned_entries);
                all_live.extend(resp.contents);
            }
        }
        Ok(fold_and_paginate_entries(&all_live, total_scanned, req))
    }
}
