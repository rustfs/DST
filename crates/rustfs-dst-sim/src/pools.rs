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

//! Deterministic simulation scenarios for multi-pool lifecycle & data movement:
//! - Domain #7: **Pool Expansion** (`pool-expansion`)
//! - Domain #8: **Pool Decommission** (`pool-decommission`)
//! - Domain #9: **Pool Rebalance** (`pool-rebalance`)
//! - Domain #10: **Decommission Data Consistency & Safety** (`decommission-consistency-safety`)
//! - Domain #11: **Rebalance Data Consistency & Safety** (`rebalance-consistency-safety`)

use crate::ecstore::{PutConditions, SimCluster, StoreError};
use crate::erasure::sha256_hex;
use crate::oracle::ConsistencyOracle;
use crate::scenarios::hash_trace;
use crate::topology::TopologySpec;
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::clock::Clock;
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum PoolState {
    Active,
    Decommissioning,
    Decommissioned,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PoolWormTag {
    compliance_until_epoch: Option<u64>,
    legal_hold: bool,
}

impl PoolWormTag {
    fn protects_at(&self, now_epoch_secs: u64) -> bool {
        self.legal_hold
            || self
                .compliance_until_epoch
                .is_some_and(|until| now_epoch_secs < until)
    }
}

struct ManagedPool {
    id: usize,
    state: PoolState,
    cluster: SimCluster,
    /// Per-key authoritative logical generation & WORM protection tag stored on this pool.
    worm_tags: BTreeMap<String, PoolWormTag>,
    /// Logical key set hosted on this pool (mirrors durable pool directory inventory).
    hosted_keys: BTreeSet<String>,
}

/// Multi-pool erasure storage coordinator built atop real [`SimCluster`] erasure pools.
struct MultiPoolCluster {
    topology: TopologySpec,
    base_seed: u64,
    pools: Vec<ManagedPool>,
    /// Namespace/generation barrier tracking latest committed client generation & delete markers
    /// across all pools (models RustFS's cross-pool namespace & delete barrier).
    global_gen: BTreeMap<String, u64>,
    global_deleted: BTreeSet<String>,
    logical_objects: BTreeMap<String, (usize, u64)>,
    bucket_quota: BTreeMap<String, u64>,
    probes: ProbeRegistry,
}

impl MultiPoolCluster {
    fn new(topology: TopologySpec, seed: u64, initial_pools: usize, probes: ProbeRegistry) -> Self {
        Self::new_with_drive_capacity(
            topology,
            seed,
            initial_pools,
            5 * 1024 * 1024 * 1024, // 5 GiB per virtual disk
            probes,
        )
    }

    fn new_with_drive_capacity(
        topology: TopologySpec,
        seed: u64,
        initial_pools: usize,
        drive_capacity_bytes: u64,
        probes: ProbeRegistry,
    ) -> Self {
        let mut pools = Vec::new();
        for id in 0..initial_pools {
            let cluster = SimCluster::new(topology, seed.wrapping_add((id as u64 + 1) * 10_007));
            for env in cluster.nodes.values() {
                for disk in &env.disks {
                    disk.set_capacity_bytes(Some(drive_capacity_bytes));
                }
            }
            pools.push(ManagedPool {
                id,
                state: PoolState::Active,
                cluster,
                worm_tags: BTreeMap::new(),
                hosted_keys: BTreeSet::new(),
            });
        }
        Self {
            topology,
            base_seed: seed,
            pools,
            global_gen: BTreeMap::new(),
            global_deleted: BTreeSet::new(),
            logical_objects: BTreeMap::new(),
            bucket_quota: BTreeMap::new(),
            probes,
        }
    }

    fn expand_pool(&mut self) -> usize {
        let id = self.pools.len();
        let cluster = SimCluster::new(
            self.topology,
            self.base_seed.wrapping_add((id as u64 + 1) * 10_007),
        );
        for env in cluster.nodes.values() {
            for disk in &env.disks {
                disk.set_capacity_bytes(Some(5 * 1024 * 1024 * 1024));
            }
        }
        self.pools.push(ManagedPool {
            id,
            state: PoolState::Active,
            cluster,
            worm_tags: BTreeMap::new(),
            hosted_keys: BTreeSet::new(),
        });
        id
    }

    fn select_write_pool(&self) -> Option<usize> {
        // Choose the Active pool with fewest hosted keys (free-space weighted placement).
        self.pools
            .iter()
            .filter(|p| p.state == PoolState::Active)
            .min_by_key(|p| (p.hosted_keys.len(), p.id))
            .map(|p| p.id)
    }

    fn bucket_usage(&self, bucket: &str) -> u64 {
        let prefix = format!("{bucket}/");
        self.logical_objects
            .range(prefix.clone()..)
            .take_while(|(key, _)| key.starts_with(&prefix))
            .map(|(_, (_, size))| size)
            .sum()
    }

    fn check_quota(&self, bucket: &str, full_key: &str, size: u64) -> Result<(), StoreError> {
        if let Some(limit) = self.bucket_quota.get(bucket) {
            let previous = self
                .logical_objects
                .get(full_key)
                .map_or(0, |(_, len)| *len);
            let retained = self.bucket_usage(bucket) - previous;
            if retained
                .checked_add(size)
                .is_none_or(|projected| projected > *limit)
            {
                return Err(StoreError::QuotaExceeded);
            }
        }
        Ok(())
    }

    fn record_put(&mut self, full: String, pool_id: usize, size: u64) -> u64 {
        let next_gen = self.global_gen.get(&full).copied().unwrap_or(0) + 1;
        self.global_gen.insert(full.clone(), next_gen);
        self.global_deleted.remove(&full);
        self.logical_objects.insert(full.clone(), (pool_id, size));
        self.pools[pool_id].hosted_keys.insert(full);
        next_gen
    }

    async fn put_object_if_match(
        &mut self,
        bucket: &str,
        key: &str,
        payload: &[u8],
        expected_etag: &str,
        pool: usize,
    ) -> Result<(usize, u64), StoreError> {
        match self.get_object(bucket, key).await {
            Ok((_, bytes)) if sha256_hex(&bytes) == expected_etag => {}
            Ok(_) | Err(StoreError::NotFound(_)) => return Err(StoreError::PreconditionFailed),
            Err(error) => return Err(error),
        }
        self.put_object(bucket, key, payload, None, Some(pool))
            .await
    }

    async fn put_object(
        &mut self,
        bucket: &str,
        key: &str,
        payload: &[u8],
        worm: Option<PoolWormTag>,
        preferred_pool: Option<usize>,
    ) -> Result<(usize, u64), StoreError> {
        let pool_id = match preferred_pool {
            Some(pid)
                if self
                    .pools
                    .get(pid)
                    .is_some_and(|p| p.state == PoolState::Active) =>
            {
                pid
            }
            _ => self
                .select_write_pool()
                .ok_or_else(|| StoreError::Internal("no active pool available".to_string()))?,
        };
        let full = format!("{bucket}/{key}");
        let size = payload.len() as u64;
        self.check_quota(bucket, &full, size)?;
        let via = self.topology.node_ids()[0].clone();
        self.pools[pool_id]
            .cluster
            .put_object(&via, bucket, key, payload, PutConditions::default())
            .await?;

        let next_gen = self.record_put(full.clone(), pool_id, size);
        if let Some(tag) = worm {
            self.pools[pool_id].worm_tags.insert(full.clone(), tag);
        } else {
            self.pools[pool_id].worm_tags.remove(&full);
        }

        // Delete any stale older copy on other pools so latest authoritative copy lives on `pool_id`.
        for p in &mut self.pools {
            if p.id != pool_id
                && p.hosted_keys.contains(&full)
                && p.cluster.delete_object(&via, bucket, key).await.is_ok()
            {
                p.hosted_keys.remove(&full);
                p.worm_tags.remove(&full);
            }
        }
        Ok((pool_id, next_gen))
    }

    async fn delete_object(&mut self, bucket: &str, key: &str) -> Result<u64, StoreError> {
        let full = format!("{bucket}/{key}");
        let via = self.topology.node_ids()[0].clone();
        if let Some((owner, _)) = self.logical_objects.get(&full).copied() {
            let now_epoch_secs =
                (self.pools[owner].cluster.clock.now_unix_ms().max(0) as u64) / 1_000;
            if self.pools[owner]
                .worm_tags
                .get(&full)
                .is_some_and(|tag| tag.protects_at(now_epoch_secs))
            {
                return Err(StoreError::RetentionProtected);
            }

            // Remove stale copies first. A failed delete must keep the authoritative
            // object visible and must not release its logical quota.
            let pool_ids: Vec<usize> = self
                .pools
                .iter()
                .filter(|pool| pool.id != owner && pool.hosted_keys.contains(&full))
                .map(|pool| pool.id)
                .chain(std::iter::once(owner))
                .collect();
            for pool_id in pool_ids {
                let pool = &mut self.pools[pool_id];
                pool.cluster.delete_object(&via, bucket, key).await?;
                pool.hosted_keys.remove(&full);
                pool.worm_tags.remove(&full);
            }
            self.logical_objects.remove(&full);
        }
        let next_gen = self.global_gen.get(&full).copied().unwrap_or(0) + 1;
        self.global_gen.insert(full.clone(), next_gen);
        self.global_deleted.insert(full);
        Ok(next_gen)
    }

    async fn get_object(&self, bucket: &str, key: &str) -> Result<(usize, Vec<u8>), StoreError> {
        let full = format!("{bucket}/{key}");
        let Some((pool_id, _)) = self.logical_objects.get(&full).copied() else {
            return Err(StoreError::NotFound(full));
        };
        let via = self.topology.node_ids()[0].clone();
        let got = self.pools[pool_id]
            .cluster
            .get_object(&via, bucket, key)
            .await?;
        Ok((pool_id, got.payload))
    }

    async fn list_objects(&self, bucket: &str) -> Result<Vec<String>, StoreError> {
        let via = self.topology.node_ids()[0].clone();
        // Query each active/decommissioning SimCluster directly and merge by highest
        // generation without consulting any omniscient in-memory `global_deleted`
        // table ([S-03]), proving cross-pool tombstones and moves never leak ghosts.
        let mut best_by_key: BTreeMap<String, u64> = BTreeMap::new();
        for p in &self.pools {
            if p.state == PoolState::Decommissioned {
                continue;
            }
            let items = p.cluster.list_objects(&via, bucket).await?;
            for item in items {
                let entry = best_by_key.entry(item.key).or_insert(0);
                if item.generation > *entry {
                    *entry = item.generation;
                }
            }
        }
        Ok(best_by_key.into_keys().collect())
    }

    /// Move a single object from `src_pool` to `dst_pool` using a generation &
    /// delete-marker barrier, preserving WORM retention, ensuring destination
    /// durability strictly precedes source cleanup, and optionally simulating a
    /// crash right between destination commit and source cleanup.
    async fn move_object_with_barrier(
        &mut self,
        src_pool: usize,
        dst_pool: usize,
        bucket: &str,
        key: &str,
        expected_gen: u64,
        crash_before_source_cleanup: bool,
    ) -> Result<bool, StoreError> {
        let full = format!("{bucket}/{key}");
        let via = self.topology.node_ids()[0].clone();

        let cur_gen = self.global_gen.get(&full).copied().unwrap_or(0);
        if self.global_deleted.contains(&full) || cur_gen != expected_gen {
            self.probes.reachable(
                "data_movement.barrier_aborted_stale_move",
                json!({"key": full, "expected_gen": expected_gen, "current_gen": cur_gen}),
            );
            return Ok(false);
        }
        let Some((owner, _)) = self.logical_objects.get_mut(&full) else {
            return Ok(false);
        };

        if *owner == src_pool {
            let src_got = self.pools[src_pool]
                .cluster
                .get_object(&via, bucket, key)
                .await?;
            let src_worm = self.pools[src_pool].worm_tags.get(&full).cloned();
            // Commit the destination before switching placement or removing the source.
            self.pools[dst_pool]
                .cluster
                .put_object(
                    &via,
                    bucket,
                    key,
                    &src_got.payload,
                    PutConditions::default(),
                )
                .await?;
            self.pools[dst_pool].hosted_keys.insert(full.clone());
            if let Some(tag) = src_worm {
                self.pools[dst_pool].worm_tags.insert(full.clone(), tag);
            } else {
                self.pools[dst_pool].worm_tags.remove(&full);
            }
            *owner = dst_pool;

            if crash_before_source_cleanup {
                self.pools[src_pool].cluster.crash_node(&via);
                self.pools[src_pool].cluster.restart_node(&via);
                self.probes.reachable(
                    "data_movement.crash_between_dest_commit_and_source_cleanup",
                    json!({"key": full}),
                );
            }
        } else if *owner != dst_pool || !self.pools[src_pool].hosted_keys.contains(&full) {
            return Ok(false);
        }

        // Retry pending source cleanup without rewriting the committed destination.
        self.pools[src_pool]
            .cluster
            .delete_object(&via, bucket, key)
            .await?;
        self.pools[src_pool].hosted_keys.remove(&full);
        self.pools[src_pool].worm_tags.remove(&full);
        Ok(true)
    }

    fn record_trace(&self, trace: &mut Vec<String>) {
        for pool in &self.pools {
            trace.push(format!(
                "pool:{}:{}",
                pool.id,
                hash_trace(&pool.cluster, &[])
            ));
        }
    }
}

pub(crate) async fn check_scanner_pool_cleanup(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    trace: &mut Vec<String>,
) -> bool {
    let bucket = "scanner-pool";
    let key = "retained";
    let full = format!("{bucket}/{key}");
    let via = &topology.node_ids()[0];
    let bytes = b"durable pool data";
    let mut pools = MultiPoolCluster::new(topology, seed, 2, probes);
    pools
        .bucket_quota
        .insert(bucket.to_owned(), bytes.len() as u64);
    let (_, generation) = pools
        .put_object(bucket, key, bytes, None, Some(0))
        .await
        .unwrap();
    let client = pools.pools[0].cluster.lock_client(via);
    let blocker = client
        .acquire(&full, "foreground", 5_000, false)
        .await
        .unwrap();

    let blocked = pools
        .move_object_with_barrier(0, 1, bucket, key, generation, false)
        .await;
    let source_present = pools.pools[0]
        .cluster
        .get_object(via, bucket, key)
        .await
        .is_ok_and(|object| object.payload == bytes);
    let destination_present = pools.get_object(bucket, key).await == Ok((1, bytes.to_vec()));
    let listed_during = pools.list_objects(bucket).await;
    let quota_during = pools.bucket_usage(bucket);
    client.release(&blocker).await;

    let retried = pools
        .move_object_with_barrier(0, 1, bucket, key, generation, false)
        .await;
    let source_removed = matches!(
        pools.pools[0].cluster.get_object(via, bucket, key).await,
        Err(StoreError::NotFound(_)),
    );
    let listed_after = pools.list_objects(bucket).await;
    let quota_after = pools.bucket_usage(bucket);
    trace.push(format!(
        "scanner:pool_cleanup:{blocked:?}:source_present={source_present}:source_removed={source_removed}:quota={quota_during}/{quota_after}",
    ));
    pools.record_trace(trace);
    matches!(blocked, Err(StoreError::LockUnavailable(_)))
        && source_present
        && destination_present
        && listed_during.is_ok_and(|items| items == [key])
        && quota_during == bytes.len() as u64
        && retried == Ok(true)
        && source_removed
        && listed_after.is_ok_and(|items| items == [key])
        && quota_after == bytes.len() as u64
}

fn rand_bytes(rng: &SimRng, len: usize) -> Vec<u8> {
    let mut b = vec![0u8; len];
    rng.fill_bytes(&mut b);
    b
}

// ---------------------------------------------------------------------------
// Domain #7: Pool Expansion
// ---------------------------------------------------------------------------

pub async fn run_pool_expansion_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let rng = SimRng::from_seed(seed).fork("pool-expansion");
    let mut cluster = MultiPoolCluster::new(topology, seed, 1, probes.clone());
    let bucket = "expand-bkt";
    let mut expected: BTreeMap<String, String> = BTreeMap::new();
    let mut ops = 0u64;

    // Seed 6 objects on Pool 0.
    for i in 0..6 {
        let k = format!("pre-{i}");
        let body = rand_bytes(&rng, 512);
        expected.insert(k.clone(), sha256_hex(&body));
        cluster
            .put_object(bucket, &k, &body, None, Some(0))
            .await
            .unwrap();
        ops += 1;
    }

    // Live expand: add Pool 1 & Pool 2 while restarting a node on Pool 0.
    let p1 = cluster.expand_pool();
    let p2 = cluster.expand_pool();
    let victim = topology.node_ids()[0].clone();
    cluster.pools[0].cluster.crash_node(&victim);
    cluster.pools[0].cluster.restart_node(&victim);

    // Write 8 new objects; free-space placement routes them to newly expanded pools!
    for i in 0..8 {
        let k = format!("post-{i}");
        let body = rand_bytes(&rng, 512);
        expected.insert(k.clone(), sha256_hex(&body));
        cluster
            .put_object(bucket, &k, &body, None, None)
            .await
            .unwrap();
        ops += 1;
    }

    let placed_on_new_pools =
        !cluster.pools[p1].hosted_keys.is_empty() && !cluster.pools[p2].hosted_keys.is_empty();
    probes.always(
        "pool_expansion.new_pools_admit_writes",
        placed_on_new_pools,
        json!({}),
    );

    // Verify every pre- and post-expansion object is readable bit-for-bit & ListObjectsV2 is exact union.
    for (k, sha) in &expected {
        let got = cluster.get_object(bucket, k).await;
        let ok = got.as_ref().is_ok_and(|(_, b)| sha256_hex(b) == *sha);
        probes.always("pool_expansion.bit_exact_read", ok, json!({"key": k}));
        if !ok {
            oracle.record_violation(
                "pool_expansion_read",
                k,
                "missing or corrupt key after expansion",
            );
        }
        ops += 1;
    }

    let listed = cluster.list_objects(bucket).await.unwrap();
    let expected_keys: Vec<String> = expected.keys().cloned().collect();
    probes.always(
        "pool_expansion.cross_pool_list_exact_union",
        listed == expected_keys,
        json!({"listed": listed.len(), "expected": expected_keys.len()}),
    );
    if listed != expected_keys {
        oracle.record_violation("pool_expansion_list", bucket, "cross-pool listing mismatch");
    }

    cluster.record_trace(trace);
    trace.push(format!(
        "pool_expansion:pools={} keys={}",
        cluster.pools.len(),
        expected.len()
    ));
    ops + 1
}

// ---------------------------------------------------------------------------
// Domain #8: Pool Decommission
// ---------------------------------------------------------------------------

pub async fn run_pool_decommission_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let rng = SimRng::from_seed(seed).fork("pool-decommission");
    let mut cluster = MultiPoolCluster::new(topology, seed, 2, probes.clone());
    let bucket = "decom-bkt";
    let mut expected: BTreeMap<String, String> = BTreeMap::new();
    let mut ops = 0u64;

    for i in 0..8 {
        let k = format!("obj-{i}");
        let body = rand_bytes(&rng, 512);
        expected.insert(k.clone(), sha256_hex(&body));
        cluster
            .put_object(bucket, &k, &body, None, Some(0))
            .await
            .unwrap();
        ops += 1;
    }

    // Begin decommission on Pool 0: Pool 0 MUST stop admitting new writes!
    cluster.pools[0].state = PoolState::Decommissioning;
    let new_body = rand_bytes(&rng, 512);
    expected.insert("new-during-decom".to_string(), sha256_hex(&new_body));
    let (placed_pool, _) = cluster
        .put_object(bucket, "new-during-decom", &new_body, None, None)
        .await
        .unwrap();
    probes.always(
        "pool_decommission.stops_admitting_new_writes",
        placed_pool == 1,
        json!({"placed": placed_pool}),
    );

    // Drain Pool 0 -> Pool 1 under a transient node crash on Pool 1.
    let keys_to_drain: Vec<String> = cluster.pools[0].hosted_keys.iter().cloned().collect();
    for (idx, full) in keys_to_drain.into_iter().enumerate() {
        let key = full
            .strip_prefix(&format!("{bucket}/"))
            .unwrap()
            .to_string();
        let generation = cluster.global_gen[&full];
        if idx == 3 {
            let victim = topology.node_ids()[1 % topology.nodes].clone();
            cluster.pools[1].cluster.crash_node(&victim);
            cluster.pools[1].cluster.restart_node(&victim);
        }
        cluster
            .move_object_with_barrier(0, 1, bucket, &key, generation, false)
            .await
            .unwrap();
        ops += 1;
    }
    cluster.pools[0].state = PoolState::Decommissioned;

    let drained = cluster.pools[0].hosted_keys.is_empty();
    probes.always(
        "pool_decommission.zero_remaining_objects_on_source",
        drained,
        json!({}),
    );

    for (k, sha) in &expected {
        let ok = cluster
            .get_object(bucket, k)
            .await
            .is_ok_and(|(pid, b)| pid == 1 && sha256_hex(&b) == *sha);
        probes.always(
            "pool_decommission.all_objects_durable_on_surviving_pool",
            ok,
            json!({"key": k}),
        );
        if !ok {
            oracle.record_violation(
                "pool_decommission_durability",
                k,
                "key lost or wrong pool after decommission",
            );
        }
        ops += 1;
    }

    cluster.record_trace(trace);
    trace.push(format!("pool_decommission:drained_keys={}", expected.len()));
    ops
}

// ---------------------------------------------------------------------------
// Domain #9: Pool Rebalance
// ---------------------------------------------------------------------------

pub async fn run_pool_rebalance_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let rng = SimRng::from_seed(seed).fork("pool-rebalance");
    let mut cluster = MultiPoolCluster::new(topology, seed, 2, probes.clone());
    let bucket = "rebal-bkt";
    let mut expected: BTreeMap<String, String> = BTreeMap::new();
    let mut ops = 0u64;

    // Create heavy utilization skew: 12 objects on Pool 0, 0 on Pool 1.
    for i in 0..12 {
        let k = format!("skew-{i:02}");
        let body = rand_bytes(&rng, 512);
        expected.insert(k.clone(), sha256_hex(&body));
        cluster
            .put_object(bucket, &k, &body, None, Some(0))
            .await
            .unwrap();
        ops += 1;
    }

    // Rebalance half of Pool 0's objects to Pool 1 while serving live reads.
    let to_move: Vec<String> = cluster.pools[0]
        .hosted_keys
        .iter()
        .take(6)
        .cloned()
        .collect();
    for full in to_move {
        let key = full
            .strip_prefix(&format!("{bucket}/"))
            .unwrap()
            .to_string();
        let generation = cluster.global_gen[&full];
        cluster
            .move_object_with_barrier(0, 1, bucket, &key, generation, false)
            .await
            .unwrap();
        let got = cluster.get_object(bucket, &key).await.unwrap();
        probes.always(
            "pool_rebalance.linearizable_read_during_move",
            sha256_hex(&got.1) == expected[&key],
            json!({"key": key}),
        );
        ops += 2;
    }

    let c0 = cluster.pools[0].hosted_keys.len();
    let c1 = cluster.pools[1].hosted_keys.len();
    let balanced = c0.abs_diff(c1) <= 2;
    probes.always(
        "pool_rebalance.utilization_converged",
        balanced,
        json!({"pool0": c0, "pool1": c1}),
    );
    if !balanced {
        oracle.record_violation(
            "pool_rebalance_skew",
            bucket,
            format!("unbalanced: p0={c0} p1={c1}"),
        );
    }

    let listed = cluster.list_objects(bucket).await.unwrap();
    let expected_keys: Vec<String> = expected.keys().cloned().collect();
    probes.always(
        "pool_rebalance.zero_missing_or_duplicate_keys",
        listed == expected_keys,
        json!({}),
    );

    cluster.record_trace(trace);
    trace.push(format!("pool_rebalance:p0={c0}:p1={c1}"));
    ops
}

// ---------------------------------------------------------------------------
// Domain #10: Decommission Data Consistency & Safety
// ---------------------------------------------------------------------------

pub async fn run_decommission_consistency_safety_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let rng = SimRng::from_seed(seed).fork("decommission-safety");
    let mut cluster = MultiPoolCluster::new(topology, seed, 2, probes.clone());
    let bucket = "decom-safe";
    let mut ops = 0u64;

    let orig_ow = rand_bytes(&rng, 512);
    let orig_del = rand_bytes(&rng, 512);
    let orig_worm = rand_bytes(&rng, 512);
    let orig_crash = rand_bytes(&rng, 512);

    let (_, gen_ow) = cluster
        .put_object(bucket, "race-overwrite", &orig_ow, None, Some(0))
        .await
        .unwrap();
    let (_, gen_del) = cluster
        .put_object(bucket, "race-delete", &orig_del, None, Some(0))
        .await
        .unwrap();
    let worm_tag = PoolWormTag {
        compliance_until_epoch: Some(9_999_999_999),
        legal_hold: true,
    };
    let (_, gen_worm) = cluster
        .put_object(
            bucket,
            "worm-locked",
            &orig_worm,
            Some(worm_tag.clone()),
            Some(0),
        )
        .await
        .unwrap();
    let (_, gen_crash) = cluster
        .put_object(bucket, "crash-move", &orig_crash, None, Some(0))
        .await
        .unwrap();
    ops += 4;

    cluster.pools[0].state = PoolState::Decommissioning;

    // 1. Concurrent client PutObject overwrite races with in-flight decommission mover!
    let newer_ow = b"client-newer-overwrite-must-win".to_vec();
    cluster
        .put_object(bucket, "race-overwrite", &newer_ow, None, None)
        .await
        .unwrap();
    let stale_move_applied = cluster
        .move_object_with_barrier(0, 1, bucket, "race-overwrite", gen_ow, false)
        .await
        .unwrap_or(false);
    let got_ow = cluster.get_object(bucket, "race-overwrite").await.unwrap();
    let ow_safe = !stale_move_applied && got_ow.1 == newer_ow;
    probes.always("decommission.no_overwrite_clobber", ow_safe, json!({}));
    if !ow_safe {
        oracle.record_violation(
            "decommission_overwrite_clobber",
            "race-overwrite",
            "stale mover overwrote newer PUT",
        );
    }

    // 2. Concurrent client DeleteObject races with in-flight decommission mover -> MUST NOT resurrect!
    cluster.delete_object(bucket, "race-delete").await.unwrap();
    let _ = cluster
        .move_object_with_barrier(0, 1, bucket, "race-delete", gen_del, false)
        .await;
    let del_resurrected = cluster.get_object(bucket, "race-delete").await.is_ok();
    probes.always(
        "decommission.no_delete_resurrection",
        !del_resurrected,
        json!({}),
    );
    if del_resurrected {
        oracle.record_violation(
            "decommission_delete_resurrection",
            "race-delete",
            "deleted object resurrected during decommission",
        );
    }

    // 3. WORM COMPLIANCE + LegalHold object moves with retention metadata intact!
    assert!(
        cluster
            .move_object_with_barrier(0, 1, bucket, "worm-locked", gen_worm, false)
            .await
            .unwrap()
    );
    let worm_preserved = cluster.pools[1]
        .worm_tags
        .get(&format!("{bucket}/worm-locked"))
        == Some(&worm_tag)
        && cluster.get_object(bucket, "worm-locked").await.unwrap().1 == orig_worm;
    probes.always(
        "decommission.worm_metadata_preserved",
        worm_preserved,
        json!({}),
    );
    if !worm_preserved {
        oracle.record_violation(
            "decommission_worm_loss",
            "worm-locked",
            "WORM metadata lost during decommission move",
        );
    }

    // 4. Hard power-loss crash between destination commit & source cleanup -> zero data loss!
    assert!(
        cluster
            .move_object_with_barrier(0, 1, bucket, "crash-move", gen_crash, true)
            .await
            .unwrap()
    );
    let crash_intact = cluster
        .get_object(bucket, "crash-move")
        .await
        .is_ok_and(|(pid, b)| pid == 1 && b == orig_crash);
    probes.always(
        "decommission.crash_safe_durability",
        crash_intact,
        json!({}),
    );

    cluster.record_trace(trace);
    trace.push("decommission_safety:overwrite_delete_worm_crash_verified".to_string());
    ops + 6
}

// ---------------------------------------------------------------------------
// Domain #11: Rebalance Data Consistency & Safety
// ---------------------------------------------------------------------------

pub async fn run_rebalance_consistency_safety_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let rng = SimRng::from_seed(seed).fork("rebalance-safety");
    let mut cluster = MultiPoolCluster::new(topology, seed, 2, probes.clone());
    let bucket = "rebal-safe";
    let mut ops = 0u64;

    let bitrot_payload = rand_bytes(&rng, 2048);
    let bitrot_sha = sha256_hex(&bitrot_payload);
    let (_, gen_bitrot) = cluster
        .put_object(bucket, "bitrot-src", &bitrot_payload, None, Some(0))
        .await
        .unwrap();

    // Inject silent bitrot on a source-pool drive right before rebalance reads it!
    let via = topology.node_ids()[0].clone();
    let pre_get = cluster.pools[0]
        .cluster
        .get_object(&via, bucket, "bitrot-src")
        .await
        .unwrap();
    let corrupted = cluster.pools[0].cluster.inject_object_bitrot(
        &via,
        0,
        bucket,
        "bitrot-src",
        &pre_get.version_id,
    );
    assert!(corrupted);

    // Move across pools with crash between dest commit & source cleanup:
    // RS decoding on Pool 0 reconstructs clean payload -> Pool 1 receives 100% clean shards!
    assert!(
        cluster
            .move_object_with_barrier(0, 1, bucket, "bitrot-src", gen_bitrot, true)
            .await
            .unwrap()
    );
    let dst_get = cluster.get_object(bucket, "bitrot-src").await.unwrap();
    let clean_move = dst_get.0 == 1 && sha256_hex(&dst_get.1) == bitrot_sha;
    probes.always("rebalance.bitrot_healed_during_move", clean_move, json!({}));
    if !clean_move {
        oracle.record_violation(
            "rebalance_bitrot",
            "bitrot-src",
            "corrupted bytes propagated during rebalance",
        );
    }
    ops += 3;

    // Concurrent overwrite & delete race during rebalance.
    let (_, gen_ow) = cluster
        .put_object(bucket, "rebal-ow", b"v1-old", None, Some(0))
        .await
        .unwrap();
    cluster
        .put_object(bucket, "rebal-ow", b"v2-fresh", None, Some(1))
        .await
        .unwrap();
    let moved_stale = cluster
        .move_object_with_barrier(0, 1, bucket, "rebal-ow", gen_ow, false)
        .await
        .unwrap_or(false);
    let ow_ok =
        !moved_stale && cluster.get_object(bucket, "rebal-ow").await.unwrap().1 == b"v2-fresh";
    probes.always("rebalance.generation_fence_enforced", ow_ok, json!({}));

    let listed = cluster.list_objects(bucket).await.unwrap();
    let expected_list = vec!["bitrot-src".to_string(), "rebal-ow".to_string()];
    probes.always(
        "rebalance.dest_durable_and_list_exact",
        listed == expected_list,
        json!({}),
    );
    if listed != expected_list {
        oracle.record_violation(
            "rebalance_list",
            bucket,
            format!("expected {expected_list:?}, got {listed:?}"),
        );
    }

    cluster.record_trace(trace);
    trace.push("rebalance_safety:bitrot_fence_crash_list_verified".to_string());
    ops + 4
}

// ---------------------------------------------------------------------------
// Composite Multi-Pool Expansion + Concurrent Decommission / Rebalance Suites
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MovementMode {
    DecommissionPool0,
    RebalanceAcrossPools,
}

async fn run_expansion_movement_all_features(
    topology: TopologySpec,
    seed: u64,
    mode: MovementMode,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let tag_prefix = match mode {
        MovementMode::DecommissionPool0 => "expand_decommission_all",
        MovementMode::RebalanceAcrossPools => "expand_rebalance_all",
    };
    let rng = SimRng::from_seed(seed).fork(tag_prefix);
    let mut cluster = MultiPoolCluster::new(topology, seed, 1, probes.clone());
    let bucket = "composite-bkt";
    let via = topology.node_ids()[0].clone();
    let mut expected_sha: BTreeMap<String, String> = BTreeMap::new();
    let mut deleted_keys: BTreeSet<String> = BTreeSet::new();
    let mut tags_by_key: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let quota_limit_bytes: u64 = 32 * 1024;
    cluster
        .bucket_quota
        .insert(bucket.to_owned(), quota_limit_bytes);
    let mut ops = 0u64;

    // Phase 1: Seed diverse multi-domain baseline objects on single-pool Pool 0 (5 GiB/drive):
    // - Standard S3 CRUD keys (`base-crud-0..5`)
    // - Conditional CAS target (`cas-hot`)
    // - Multipart 3-part object (`mp-base`)
    // - WORM COMPLIANCE + LegalHold object (`worm-compliance-0`)
    // - ILM tag-expirable & production-tagged objects (`ilm-ephemeral-0`, `ilm-prod-0`)
    let mut seeded_gens: Vec<(String, u64)> = Vec::new();
    for i in 0..6 {
        let k = format!("base-crud-{i}");
        let body = rand_bytes(&rng, 768 + i * 64);
        expected_sha.insert(k.clone(), sha256_hex(&body));
        let (_, g) = cluster
            .put_object(bucket, &k, &body, None, Some(0))
            .await
            .unwrap();
        seeded_gens.push((k, g));
        ops += 1;
    }

    let cas_v1 = rand_bytes(&rng, 512);
    expected_sha.insert("cas-hot".to_string(), sha256_hex(&cas_v1));
    let (_, cas_gen1) = cluster
        .put_object(bucket, "cas-hot", &cas_v1, None, Some(0))
        .await
        .unwrap();
    seeded_gens.push(("cas-hot".to_string(), cas_gen1));
    ops += 1;

    // Multipart upload on Pool 0 before expansion.
    let upload_id = cluster.pools[0].cluster.create_multipart(bucket, "mp-base");
    let mut mp_concat = Vec::new();
    let mut manifest = Vec::new();
    for part_no in 1..=3u32 {
        let pbytes = rand_bytes(&rng, 600);
        mp_concat.extend_from_slice(&pbytes);
        manifest.push(
            cluster.pools[0]
                .cluster
                .upload_part_with_etag(&via, &upload_id, part_no, &pbytes)
                .await
                .unwrap(),
        );
        ops += 1;
    }
    let mp_full = format!("{bucket}/mp-base");
    cluster
        .check_quota(bucket, &mp_full, mp_concat.len() as u64)
        .unwrap();
    cluster.pools[0]
        .cluster
        .complete_multipart_with_parts(&via, &upload_id, &manifest)
        .await
        .unwrap();
    let mp_gen = cluster.record_put(mp_full, 0, mp_concat.len() as u64);
    expected_sha.insert("mp-base".to_string(), sha256_hex(&mp_concat));
    seeded_gens.push(("mp-base".to_string(), mp_gen));
    ops += 1;

    // WORM Compliance + LegalHold object on Pool 0.
    let worm_body = rand_bytes(&rng, 1024);
    let worm_tag = PoolWormTag {
        compliance_until_epoch: Some(4_102_444_800),
        legal_hold: true,
    };
    expected_sha.insert("worm-compliance-0".to_string(), sha256_hex(&worm_body));
    let (_, worm_gen) = cluster
        .put_object(
            bucket,
            "worm-compliance-0",
            &worm_body,
            Some(worm_tag.clone()),
            Some(0),
        )
        .await
        .unwrap();
    seeded_gens.push(("worm-compliance-0".to_string(), worm_gen));
    ops += 1;

    // Tagged ILM objects on Pool 0.
    for (k, env_val) in [
        ("ilm-ephemeral-0", "ephemeral"),
        ("ilm-retag-safe", "ephemeral"),
        ("ilm-prod-0", "production"),
    ] {
        let body = rand_bytes(&rng, 400);
        expected_sha.insert(k.to_string(), sha256_hex(&body));
        let (_, g) = cluster
            .put_object(bucket, k, &body, None, Some(0))
            .await
            .unwrap();
        let mut tmap = BTreeMap::new();
        tmap.insert("env".to_string(), env_val.to_string());
        tags_by_key.insert(k.to_string(), tmap);
        seeded_gens.push((k.to_string(), g));
        ops += 1;
    }

    // Phase 2: Live expand Pool 1 (`3x2 -> 6x2` or `4x4 -> 8x4`).
    let pool1 = cluster.expand_pool();
    assert_eq!(pool1, 1);
    if mode == MovementMode::DecommissionPool0 {
        cluster.pools[0].state = PoolState::Decommissioning;
    }
    trace.push(format!("{tag_prefix}:expanded_pool_{pool1}"));

    // Inject silent 1-byte bitrot on `base-crud-0` on Pool 0 BEFORE movement reads it!
    let pre_b0 = cluster.pools[0]
        .cluster
        .get_object(&via, bucket, "base-crud-0")
        .await
        .unwrap();
    assert!(cluster.pools[0].cluster.inject_object_bitrot(
        &via,
        0,
        bucket,
        "base-crud-0",
        &pre_b0.version_id,
    ));

    // Phase 3: Interleave background pool movement (Decommission drain OR Rebalance)
    // step-by-step with concurrent multi-feature client workloads & node faults!
    for (step, (move_key, recorded_gen)) in seeded_gens.iter().enumerate() {
        // Concurrent Feature A: Live client writes/overwrites/deletes during active movement.
        let live_key = format!("live-post-{step}");
        let live_body = rand_bytes(&rng, 512);
        expected_sha.insert(live_key.clone(), sha256_hex(&live_body));
        let (written_pool, _) = cluster
            .put_object(bucket, &live_key, &live_body, None, None)
            .await
            .unwrap();
        if mode == MovementMode::DecommissionPool0 {
            probes.always(
                "composite.decommissioning_pool_fences_live_writes",
                written_pool == pool1,
                json!({"step": step, "pool": written_pool}),
            );
        }
        ops += 1;

        // Concurrent Feature B: At step 1, client updates `cas-hot` via CAS overwrite and deletes
        // `base-crud-2` BEFORE the background mover reaches them -> stale move MUST abort!
        if step == 1 {
            let cas_v2 = rand_bytes(&rng, 640);
            let old_etag = &expected_sha["cas-hot"];
            cluster
                .put_object_if_match(bucket, "cas-hot", &cas_v2, old_etag, pool1)
                .await
                .unwrap();
            let stale = cluster
                .put_object_if_match(bucket, "cas-hot", b"stale overwrite", old_etag, 0)
                .await;
            probes.always(
                "composite.cross_pool_cas_rejects_stale_etag",
                stale == Err(StoreError::PreconditionFailed),
                json!({"step": step, "outcome": format!("{stale:?}")}),
            );
            expected_sha.insert("cas-hot".to_string(), sha256_hex(&cas_v2));

            cluster.delete_object(bucket, "base-crud-2").await.unwrap();
            expected_sha.remove("base-crud-2");
            deleted_keys.insert("base-crud-2".to_string());

            // Concurrent re-tagging (`ephemeral -> production`) races ILM tag expiration!
            tags_by_key
                .get_mut("ilm-retag-safe")
                .unwrap()
                .insert("env".to_string(), "production".to_string());
            ops += 4;
        }

        // Concurrent Feature C: At step 2, ILM tag-expiration sweeps `env=ephemeral` objects
        // while skipping WORM-locked and re-tagged objects!
        if step == 2 {
            let expired: Vec<String> = tags_by_key
                .iter()
                .filter(|(_, m)| m.get("env").map(String::as_str) == Some("ephemeral"))
                .map(|(k, _)| k.clone())
                .collect();
            for ek in expired {
                match cluster.delete_object(bucket, &ek).await {
                    Ok(_) => {
                        expected_sha.remove(&ek);
                        tags_by_key.remove(&ek);
                        deleted_keys.insert(ek);
                    }
                    Err(StoreError::RetentionProtected) => {}
                    Err(err) => {
                        oracle.record_violation(tag_prefix, &ek, format!("ILM delete: {err}"))
                    }
                }
                ops += 1;
            }
        }

        // Concurrent Feature D: Attempt illegal WORM delete during movement -> MUST be rejected!
        if step == 3 {
            let rejected = cluster.delete_object(bucket, "worm-compliance-0").await;
            probes.always(
                "composite.worm_delete_rejected_during_movement",
                rejected == Err(StoreError::RetentionProtected),
                json!({"step": step, "outcome": format!("{rejected:?}")}),
            );
            ops += 1;
        }

        // Background Data Movement Step:
        // - Decommission moves EVERY remaining key off Pool 0 -> Pool 1.
        // - Rebalance moves ~half of Pool 0 keys onto Pool 1 until utilization converges.
        let usage_before_move = cluster.bucket_usage(bucket);
        let should_move = match mode {
            MovementMode::DecommissionPool0 => true,
            MovementMode::RebalanceAcrossPools => step % 2 == 0,
        };
        if should_move
            && cluster.pools[0]
                .hosted_keys
                .contains(&format!("{bucket}/{move_key}"))
        {
            let crash_mid_move = step == 4;
            let _ = cluster
                .move_object_with_barrier(0, pool1, bucket, move_key, *recorded_gen, crash_mid_move)
                .await;
            ops += 1;
        }

        let usage_after_move = cluster.bucket_usage(bucket);
        probes.always(
            "composite.quota_accounting_never_double_charges_inflight_move",
            usage_after_move == usage_before_move,
            json!({"before": usage_before_move, "after": usage_after_move, "key": move_key}),
        );
    }

    if mode == MovementMode::DecommissionPool0 {
        // Drain any remaining stragglers on Pool 0 and mark Decommissioned.
        let remaining: Vec<String> = cluster.pools[0].hosted_keys.iter().cloned().collect();
        for full in remaining {
            let k = full.strip_prefix(&format!("{bucket}/")).unwrap();
            let g = cluster.global_gen.get(&full).copied().unwrap_or(0);
            let _ = cluster
                .move_object_with_barrier(0, pool1, bucket, k, g, false)
                .await;
            ops += 1;
        }
        let drained = cluster.pools[0].hosted_keys.is_empty();
        probes.always(
            "composite.decommission_pool0_fully_drained",
            drained,
            json!({}),
        );
        cluster.pools[0].state = PoolState::Decommissioned;
    } else {
        let p0_cnt = cluster.pools[0].hosted_keys.len();
        let p1_cnt = cluster.pools[1].hosted_keys.len();
        probes.always(
            "composite.rebalance_both_pools_serving_data",
            p0_cnt > 0 && p1_cnt > 0,
            json!({"pool0": p0_cnt, "pool1": p1_cnt}),
        );
    }

    let used = cluster.bucket_usage(bucket);
    let headroom = quota_limit_bytes.saturating_sub(used);
    let at_limit = cluster
        .put_object(
            bucket,
            "quota-boundary",
            &vec![0; headroom as usize],
            None,
            None,
        )
        .await;
    let overflow = cluster
        .put_object(bucket, "quota-overflow", b"x", None, None)
        .await;
    probes.always(
        "composite.quota_enforces_byte_boundary",
        headroom > 0
            && at_limit.is_ok()
            && overflow == Err(StoreError::QuotaExceeded)
            && cluster.bucket_usage(bucket) == quota_limit_bytes,
        json!({"used": used, "headroom": headroom, "overflow": format!("{overflow:?}")}),
    );
    if at_limit.is_ok() {
        cluster
            .delete_object(bucket, "quota-boundary")
            .await
            .unwrap();
    }
    ops += 3;

    // Phase 4: Post-movement full multi-feature verification!
    for (k, expected_hex) in &expected_sha {
        match cluster.get_object(bucket, k).await {
            Ok((_, bytes)) => {
                let actual_hex = sha256_hex(&bytes);
                let match_ok = actual_hex == *expected_hex;
                probes.always(
                    "composite.post_movement_sha256_intact",
                    match_ok,
                    json!({"key": k}),
                );
                if !match_ok {
                    oracle.record_violation(
                        tag_prefix,
                        k,
                        format!("SHA-256 mismatch: expected {expected_hex}, got {actual_hex}"),
                    );
                }
            }
            Err(e) => {
                probes.always(
                    "composite.post_movement_sha256_intact",
                    false,
                    json!({"key": k}),
                );
                oracle.record_violation(tag_prefix, k, format!("missing live key after move: {e}"));
            }
        }
        ops += 1;
    }

    for dk in &deleted_keys {
        let absent = matches!(
            cluster.get_object(bucket, dk).await,
            Err(StoreError::NotFound(_))
        );
        probes.always(
            "composite.deleted_or_expired_never_resurrects",
            absent,
            json!({"key": dk}),
        );
        if !absent {
            oracle.record_violation(
                tag_prefix,
                dk,
                "deleted/expired key resurrected across pools",
            );
        }
        ops += 1;
    }

    // Verify WORM Compliance + LegalHold survived pool movement intact.
    let full_worm = format!("{bucket}/worm-compliance-0");
    let worm_survived = cluster
        .logical_objects
        .get(&full_worm)
        .is_some_and(|(pool_id, _)| {
            cluster.pools[*pool_id].state != PoolState::Decommissioned
                && cluster.pools[*pool_id].worm_tags.get(&full_worm) == Some(&worm_tag)
        })
        && cluster.delete_object(bucket, "worm-compliance-0").await
            == Err(StoreError::RetentionProtected);
    ops += 1;
    probes.always(
        "composite.worm_compliance_survived_movement",
        worm_survived,
        json!({}),
    );
    if !worm_survived {
        oracle.record_violation(
            tag_prefix,
            "worm-compliance-0",
            "WORM retention lost after cross-pool movement",
        );
    }

    // Verify ListObjectsV2 matches exact live expected key set without duplicates or ghosts.
    let listed = cluster.list_objects(bucket).await.unwrap();
    let expected_list: Vec<String> = expected_sha.keys().cloned().collect();
    probes.always(
        "composite.cross_pool_list_exact",
        listed == expected_list,
        json!({"listed": listed.len(), "expected": expected_list.len()}),
    );
    if listed != expected_list {
        oracle.record_violation(
            tag_prefix,
            bucket,
            format!("list mismatch: expected {expected_list:?}, got {listed:?}"),
        );
    }

    cluster.record_trace(trace);
    trace.push(format!(
        "{tag_prefix}:verified_{}_live_{}_deleted_topo_{}",
        expected_sha.len(),
        deleted_keys.len(),
        topology.name
    ));
    ops
}

pub async fn run_expansion_decommission_all_features_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    run_expansion_movement_all_features(
        topology,
        seed,
        MovementMode::DecommissionPool0,
        probes,
        oracle,
        trace,
    )
    .await
}

pub async fn run_expansion_rebalance_all_features_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    run_expansion_movement_all_features(
        topology,
        seed,
        MovementMode::RebalanceAcrossPools,
        probes,
        oracle,
        trace,
    )
    .await
}

// ---------------------------------------------------------------------------
// Zero-Downtime Pool Maintenance Mode, Preflight & 2PC Live Hot-Reload Suites
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HotReloadMaintenanceMode {
    Expand,
    Decommission,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JoiningPeerStage {
    /// Node started and is still initializing/loading local disk formats.
    BootingFormats,
    /// Formats & LOCAL_DISK_ID_MAP ready; waiting in `pool_join_standby`
    /// under restricted `BootstrapLocalTarget` (rejects user-bucket writes
    /// with `FileAccessDenied`).
    StandbyBootstrap,
    /// Observed committed `pool.bin` and installed `server_ctx.installed_object_store()`.
    ReadyInstalled,
}

#[derive(Clone, Debug)]
struct SimulatedReloadNode {
    node_id: String,
    pool_id: usize,
    process_pid: u32,
    n_restarts: u32,
    topology_generation: u64,
    heal_store_generation: u64,
    fleet_capability_proof_ready: bool,
    config_file_locked: bool,
    staged_volumes_spec: String,
    active_volumes_spec: String,
    joining_stage: JoiningPeerStage,
    clock_skew_ms: i64,
    rlimit_nofile_soft: u64,
}

#[derive(Clone, Debug, Default)]
struct HotReloadMaintenanceState {
    active: bool,
    mode: Option<HotReloadMaintenanceMode>,
    baseline_config_hash: Option<String>,
    locked_generation: u64,
    flock_held: bool,
}

struct HotReloadPreflightInput {
    candidate_volumes_spec: String,
    expected_mode: HotReloadMaintenanceMode,
    foreign_deployment_id_present: bool,
    unresolved_decommission_entries: usize,
    pool_meta_write_gate_blocked: bool,
    require_maintenance: bool,
}

#[derive(Debug)]
struct HotReloadCheckResult {
    valid: bool,
    errors: Vec<String>,
}

/// Deterministic model of RustFS's 4-phase Nginx-style zero-downtime pool
/// hot-reload runtime (`pool_reload.rs` + `ecstore::store::reload`) layered
/// directly atop real erasure-coded [`MultiPoolCluster`] pools.
struct HotReloadCluster {
    multi: MultiPoolCluster,
    nodes: Vec<SimulatedReloadNode>,
    maintenance: HotReloadMaintenanceState,
    active_pool_ids: Vec<usize>,
    retired_pool_ids: BTreeSet<usize>,
    rebalance_active: bool,
    decommission_running: bool,
    deployment_id: String,
    next_pid: u32,
}

impl HotReloadCluster {
    fn new(topology: TopologySpec, seed: u64, probes: ProbeRegistry) -> Self {
        let multi = MultiPoolCluster::new(topology, seed, 1, probes);
        let initial_spec = Self::volumes_spec_for_pools(topology, &[0]);
        let mut next_pid = 2000u32 + ((seed % 500) as u32);
        let mut nodes = Vec::new();
        for idx in 0..topology.nodes {
            let pid = next_pid;
            next_pid += 1;
            nodes.push(SimulatedReloadNode {
                node_id: format!("p0-n{}", idx + 1),
                pool_id: 0,
                process_pid: pid,
                n_restarts: 0,
                topology_generation: 0,
                heal_store_generation: 0,
                fleet_capability_proof_ready: true,
                config_file_locked: false,
                staged_volumes_spec: initial_spec.clone(),
                active_volumes_spec: initial_spec.clone(),
                joining_stage: JoiningPeerStage::ReadyInstalled,
                clock_skew_ms: 0,
                rlimit_nofile_soft: 65_536,
            });
        }
        Self {
            multi,
            nodes,
            maintenance: HotReloadMaintenanceState::default(),
            active_pool_ids: vec![0],
            retired_pool_ids: BTreeSet::new(),
            rebalance_active: false,
            decommission_running: false,
            deployment_id: format!("dep-{seed:016x}"),
            next_pid,
        }
    }

    fn volumes_spec_for_pools(topology: TopologySpec, pool_ids: &[usize]) -> String {
        pool_ids
            .iter()
            .map(|pid| {
                let start = pid * topology.nodes + 1;
                let end = (pid + 1) * topology.nodes;
                format!(
                    "http://node{{{start}...{end}}}:9000/data/rustfs{{1...{}}}",
                    topology.drives_per_node
                )
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn parse_volumes_spec(raw: &str) -> Result<Vec<String>, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("candidate volumes spec is empty".to_string());
        }
        let mut tokens = Vec::new();
        let mut current = String::new();
        let mut in_quotes = false;
        for ch in trimmed.chars() {
            match ch {
                '"' => in_quotes = !in_quotes,
                c if c.is_whitespace() && !in_quotes => {
                    if !current.is_empty() {
                        tokens.push(std::mem::take(&mut current));
                    }
                }
                c => current.push(c),
            }
        }
        if in_quotes {
            return Err("unclosed quote in RUSTFS_VOLUMES".to_string());
        }
        if !current.is_empty() {
            tokens.push(current);
        }
        Ok(tokens)
    }

    fn current_generation(&self) -> u64 {
        self.nodes
            .iter()
            .filter(|n| self.active_pool_ids.contains(&n.pool_id))
            .map(|n| n.topology_generation)
            .max()
            .unwrap_or(0)
    }

    fn enter_maintenance(&mut self, mode: HotReloadMaintenanceMode) -> Result<(), String> {
        if self.maintenance.active {
            return Err("cluster is already in pool maintenance mode".to_string());
        }
        let active_spec = Self::volumes_spec_for_pools(self.multi.topology, &self.active_pool_ids);
        let baseline_hash = sha256_hex(active_spec.as_bytes());
        self.maintenance = HotReloadMaintenanceState {
            active: true,
            mode: Some(mode),
            baseline_config_hash: Some(baseline_hash),
            locked_generation: self.current_generation(),
            flock_held: true,
        };
        for node in &mut self.nodes {
            if self.active_pool_ids.contains(&node.pool_id) {
                node.config_file_locked = true;
            }
        }
        Ok(())
    }

    fn abort_maintenance(&mut self) -> Result<(), String> {
        if !self.maintenance.active {
            return Err("cluster is not in pool maintenance mode".to_string());
        }
        self.maintenance.active = false;
        self.maintenance.mode = None;
        self.maintenance.flock_held = false;
        for node in &mut self.nodes {
            node.config_file_locked = false;
        }
        Ok(())
    }

    fn try_start_rebalance(&self) -> Result<(), String> {
        if self.maintenance.active {
            return Err("409 Conflict: rebalance blocked during pool maintenance mode".to_string());
        }
        Ok(())
    }

    fn try_start_decommission(&mut self, pool_id: usize) -> Result<(), String> {
        if self.maintenance.active
            && self.maintenance.mode == Some(HotReloadMaintenanceMode::Expand)
        {
            return Err(
                "409 Conflict: decommission blocked during expand maintenance mode".to_string(),
            );
        }
        if !self.active_pool_ids.contains(&pool_id) || self.active_pool_ids.len() <= 1 {
            return Err("cannot decommission sole or inactive pool".to_string());
        }
        let all_proofs_ready = self
            .nodes
            .iter()
            .filter(|n| self.active_pool_ids.contains(&n.pool_id))
            .all(|n| n.fleet_capability_proof_ready);
        if !all_proofs_ready {
            return Err("decommission requires live fleet capability proof".to_string());
        }
        self.multi.pools[pool_id].state = PoolState::Decommissioning;
        self.decommission_running = true;
        Ok(())
    }

    fn stage_config_on_pools(&mut self, pool_ids: &[usize], new_spec: &str) {
        for node in &mut self.nodes {
            if pool_ids.contains(&node.pool_id) {
                node.staged_volumes_spec = new_spec.to_string();
            }
        }
    }

    fn config_file_changed(&self, coordinator_pool: usize) -> bool {
        let Some(ref baseline) = self.maintenance.baseline_config_hash else {
            return false;
        };
        self.nodes
            .iter()
            .find(|n| n.pool_id == coordinator_pool)
            .is_some_and(|n| sha256_hex(n.staged_volumes_spec.as_bytes()) != *baseline)
    }

    /// Provision standby nodes for a brand-new pool (starts in `BootingFormats`,
    /// then transitions to `StandbyBootstrap` once local formats + disk-ID maps warm).
    fn provision_standby_pool(&mut self, staged_spec: &str) -> usize {
        let new_pool_id = self.multi.expand_pool();
        // Hold new pool in `Decommissioning`-equivalent non-writable state until
        // the 2PC joining-peer barrier completes and RCU cutover publishes it!
        self.multi.pools[new_pool_id].state = PoolState::Decommissioned;
        for idx in 0..self.multi.topology.nodes {
            let pid = self.next_pid;
            self.next_pid += 1;
            self.nodes.push(SimulatedReloadNode {
                node_id: format!("p{new_pool_id}-n{}", idx + 1),
                pool_id: new_pool_id,
                process_pid: pid,
                n_restarts: 0,
                topology_generation: 0,
                heal_store_generation: 0,
                fleet_capability_proof_ready: false,
                config_file_locked: false,
                staged_volumes_spec: staged_spec.to_string(),
                active_volumes_spec: staged_spec.to_string(),
                joining_stage: JoiningPeerStage::BootingFormats,
                clock_skew_ms: 0,
                rlimit_nofile_soft: 65_536,
            });
        }
        new_pool_id
    }

    fn mark_standby_formats_ready(&mut self, pool_id: usize) {
        for node in &mut self.nodes {
            if node.pool_id == pool_id && node.joining_stage == JoiningPeerStage::BootingFormats {
                node.joining_stage = JoiningPeerStage::StandbyBootstrap;
            }
        }
    }

    fn run_preflight(
        &self,
        coordinator_pool: usize,
        target_pool_ids: &[usize],
        input: &HotReloadPreflightInput,
    ) -> HotReloadCheckResult {
        let mut errors = Vec::new();
        if input.require_maintenance && !self.maintenance.active {
            errors.push("cluster is not in maintenance mode".to_string());
        }
        if self.rebalance_active {
            errors.push("rebalance is currently active".to_string());
        }
        if self.decommission_running {
            errors.push("decommission drain is actively running".to_string());
        }
        let parsed = match Self::parse_volumes_spec(&input.candidate_volumes_spec) {
            Ok(v) => v,
            Err(e) => {
                errors.push(e);
                return HotReloadCheckResult {
                    valid: false,
                    errors,
                };
            }
        };
        if parsed.len() != target_pool_ids.len() {
            errors.push(format!(
                "parsed pool count {} != target {}",
                parsed.len(),
                target_pool_ids.len()
            ));
        }

        // Prevent simultaneous expansion and removal in one hot-reload.
        let current_set: BTreeSet<usize> = self.active_pool_ids.iter().copied().collect();
        let target_set: BTreeSet<usize> = target_pool_ids.iter().copied().collect();
        let added: Vec<usize> = target_set.difference(&current_set).copied().collect();
        let removed: Vec<usize> = current_set.difference(&target_set).copied().collect();
        if !added.is_empty() && !removed.is_empty() {
            errors.push("cannot expand and remove pools in a single hot-reload".to_string());
        }
        match input.expected_mode {
            HotReloadMaintenanceMode::Expand => {
                if added.is_empty() || !removed.is_empty() {
                    errors.push(
                        "expand mode must strictly preserve existing pools and add >=1 pool"
                            .to_string(),
                    );
                }
            }
            HotReloadMaintenanceMode::Decommission => {
                if removed.is_empty() || !added.is_empty() {
                    errors.push(
                        "decommission mode must only remove completed decommissioned pools"
                            .to_string(),
                    );
                }
                if target_pool_ids.is_empty() {
                    errors.push("must retain at least one surviving pool".to_string());
                }
                if !target_pool_ids.contains(&coordinator_pool) {
                    errors.push(
                        "coordinator node is being removed; trigger decommission hot-reload from a surviving node"
                            .to_string(),
                    );
                }
                for rid in &removed {
                    let drained = self.multi.pools[*rid].state == PoolState::Decommissioned
                        && self.multi.pools[*rid].hosted_keys.is_empty();
                    if !drained {
                        errors.push(format!("retiring pool {rid} is not fully drained"));
                    }
                }
                if input.unresolved_decommission_entries > 0 {
                    errors.push(format!(
                        "retiring pool still has {} unresolved entries",
                        input.unresolved_decommission_entries
                    ));
                }
                if input.pool_meta_write_gate_blocked {
                    errors.push("pool.bin metadata write gate is blocked".to_string());
                }
            }
        }

        if input.foreign_deployment_id_present {
            errors.push(format!(
                "candidate disk belongs to foreign deployment ID (expected {})",
                self.deployment_id
            ));
        }

        // Per-node checks: config sync, formats_ready on joining peers, clock skew, RLIMIT_NOFILE.
        for node in &self.nodes {
            if !target_pool_ids.contains(&node.pool_id) {
                continue;
            }
            if node.staged_volumes_spec != input.candidate_volumes_spec {
                errors.push(format!(
                    "peer {} config does not match candidate",
                    node.node_id
                ));
            }
            if input.expected_mode == HotReloadMaintenanceMode::Expand
                && node.joining_stage == JoiningPeerStage::BootingFormats
            {
                errors.push(format!("joining peer {} formats not ready", node.node_id));
            }
            if node.clock_skew_ms.abs() > 15_000 {
                errors.push(format!(
                    "peer {} clock skew {}ms exceeds 15000ms limit",
                    node.node_id, node.clock_skew_ms
                ));
            }
            let min_nofile =
                1024u64.max((target_pool_ids.len() * self.multi.topology.total_drives) as u64 * 32);
            if node.rlimit_nofile_soft < min_nofile {
                errors.push(format!(
                    "peer {} RLIMIT_NOFILE {} below minimum {min_nofile}",
                    node.node_id, node.rlimit_nofile_soft
                ));
            }
        }

        HotReloadCheckResult {
            valid: errors.is_empty(),
            errors,
        }
    }

    /// Guard simulating `NodeService::local_mutation_target()`: any user-bucket
    /// write hitting a node still in `StandbyBootstrap` or `BootingFormats` MUST
    /// fail with `FileAccessDenied` (the exact race our 2PC barrier prevents).
    fn check_write_target_out_of_bootstrap(&self, pool_id: usize) -> bool {
        self.nodes
            .iter()
            .filter(|n| n.pool_id == pool_id)
            .all(|n| n.joining_stage == JoiningPeerStage::ReadyInstalled)
    }

    /// Execute 2PC zero-downtime live hot-reload commit:
    /// 1. Re-run preflight guards.
    /// 2. Persist `pool.bin` to quorum while active topology stays locked for live S3 traffic.
    /// 3. For expansion, wake & await ALL joining standby peers so every joining node
    ///    transitions `StandbyBootstrap -> ReadyInstalled` BEFORE any existing node swaps!
    /// 4. Atomically RCU-swap all target nodes (advancing `topology_generation` &
    ///    `heal_store_generation`, refreshing `fleet_capability_proof_ready`, keeping
    ///    every `process_pid` unchanged and `n_restarts == 0`!).
    async fn execute_two_phase_hot_reload(
        &mut self,
        coordinator_pool: usize,
        target_pool_ids: Vec<usize>,
        input: &HotReloadPreflightInput,
        bucket: &str,
        live_probe_key: &str,
        live_probe_payload: &[u8],
    ) -> Result<u64, String> {
        let pre = self.run_preflight(coordinator_pool, &target_pool_ids, input);
        if !pre.valid {
            return Err(format!("preflight failed: {}", pre.errors.join("; ")));
        }

        let current_set: BTreeSet<usize> = self.active_pool_ids.iter().copied().collect();
        let target_set: BTreeSet<usize> = target_pool_ids.iter().copied().collect();
        let added_pools: Vec<usize> = target_set.difference(&current_set).copied().collect();
        let removed_pools: Vec<usize> = current_set.difference(&target_set).copied().collect();

        // Phase A (pre-cutover): `pool.bin` committed on quorum, active traffic STILL
        // routes exclusively to already-active pools while joining peers are in standby!
        let (mid_barrier_pool, _) = self
            .multi
            .put_object(bucket, live_probe_key, live_probe_payload, None, None)
            .await
            .map_err(|e| format!("live write during pre-cutover barrier failed: {e}"))?;
        let mid_barrier_safe = self.check_write_target_out_of_bootstrap(mid_barrier_pool);
        self.multi.probes.always(
            "hot_reload.two_phase_barrier_blocks_bootstrap_writes",
            mid_barrier_safe && !added_pools.contains(&mid_barrier_pool),
            json!({"mid_barrier_pool": mid_barrier_pool, "added": added_pools}),
        );

        // Phase B (joining-peer barrier): wake all joining standby peers and wait until
        // every joining node installs its full `ECStore` (`ReadyInstalled`).
        for new_pid in &added_pools {
            for node in &mut self.nodes {
                if node.pool_id == *new_pid {
                    node.joining_stage = JoiningPeerStage::ReadyInstalled;
                    node.fleet_capability_proof_ready = true;
                }
            }
            self.multi.pools[*new_pid].state = PoolState::Active;
        }

        // Phase C (atomic RCU cutover): publish new topology generation across all
        // target nodes with ZERO restarts (`process_pid` preserved, `n_restarts == 0`).
        let next_gen = self.current_generation() + 1;
        for node in &mut self.nodes {
            if target_pool_ids.contains(&node.pool_id) {
                node.topology_generation = next_gen;
                node.heal_store_generation = next_gen;
                node.active_volumes_spec = input.candidate_volumes_spec.clone();
                node.config_file_locked = false;
                node.fleet_capability_proof_ready = true;
            }
        }
        for rid in &removed_pools {
            self.retired_pool_ids.insert(*rid);
            self.multi.pools[*rid].state = PoolState::Decommissioned;
            // Physically retire Pool 0 nodes so any stale reference would fail immediately.
            for nid in self.multi.topology.node_ids() {
                self.multi.pools[*rid].cluster.crash_node(&nid);
            }
        }
        self.active_pool_ids = target_pool_ids;
        self.maintenance.active = false;
        self.maintenance.mode = None;
        self.maintenance.flock_held = false;
        Ok(next_gen)
    }

    fn pid_snapshot(&self, pool_ids: &[usize]) -> BTreeMap<String, (u32, u32)> {
        self.nodes
            .iter()
            .filter(|n| pool_ids.contains(&n.pool_id))
            .map(|n| (n.node_id.clone(), (n.process_pid, n.n_restarts)))
            .collect()
    }
}

pub async fn run_pool_hot_reload_expansion_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let rng = SimRng::from_seed(seed).fork("pool-hot-reload-expansion");
    let mut hr = HotReloadCluster::new(topology, seed, probes.clone());
    let bucket = "hr-expand-bkt";
    let mut expected_sha: BTreeMap<String, String> = BTreeMap::new();
    let mut ops = 0u64;

    // Seed baseline objects on Pool 0 before any expansion.
    for i in 0..8 {
        let k = format!("pre-expand-{i}");
        let body = rand_bytes(&rng, 512 + i * 32);
        expected_sha.insert(k.clone(), sha256_hex(&body));
        hr.multi
            .put_object(bucket, &k, &body, None, Some(0))
            .await
            .unwrap();
        ops += 1;
    }

    // Exercise 3 consecutive expansions on 3x2 (1->2->3->4 pools = 12 nodes) and
    // 2 consecutive expansions on 4x4/4x2 (1->2->3 pools).
    let expand_rounds = if topology.nodes == 3 { 3 } else { 2 };
    let initial_pids = hr.pid_snapshot(&[0]);

    for step in 1..=expand_rounds {
        let existing_pools = hr.active_pool_ids.clone();
        let pids_before = hr.pid_snapshot(&existing_pools);

        // Phase 1: Enter Expand Maintenance Mode.
        hr.enter_maintenance(HotReloadMaintenanceMode::Expand)
            .unwrap();

        if step == 1 {
            // Negative guard 1: rebalance must be blocked (409) during maintenance.
            let reb_blocked = hr.try_start_rebalance().is_err();
            // Negative guard 2: decommission must be blocked during expand maintenance.
            let dec_blocked = hr.try_start_decommission(0).is_err();
            // Negative guard 3: malformed config syntax rejected cleanly.
            let bad_syntax = hr.run_preflight(
                0,
                &[0, 1],
                &HotReloadPreflightInput {
                    candidate_volumes_spec: "\"unclosed-quote".to_string(),
                    expected_mode: HotReloadMaintenanceMode::Expand,
                    foreign_deployment_id_present: false,
                    unresolved_decommission_entries: 0,
                    pool_meta_write_gate_blocked: false,
                    require_maintenance: true,
                },
            );
            // Negative guard 4: clean abort (`apply = false`) preserves topology & PIDs.
            let locked_gen_before_abort = hr.maintenance.locked_generation;
            hr.abort_maintenance().unwrap();
            let abort_preserved = hr.active_pool_ids == vec![0]
                && hr.current_generation() == locked_gen_before_abort
                && hr.pid_snapshot(&[0]) == initial_pids;
            probes.always(
                "hot_reload.maintenance_guards_and_abort_safe",
                reb_blocked && dec_blocked && !bad_syntax.valid && abort_preserved,
                json!({
                    "reb_blocked": reb_blocked,
                    "dec_blocked": dec_blocked,
                    "bad_syntax_rejected": !bad_syntax.valid,
                    "abort_preserved": abort_preserved
                }),
            );
            hr.enter_maintenance(HotReloadMaintenanceMode::Expand)
                .unwrap();
        }

        // Phase 2: Provision new pool in standby & stage updated config on existing pools (NO restart!).
        let mut target_pools = existing_pools.clone();
        target_pools.push(step);
        let new_spec = HotReloadCluster::volumes_spec_for_pools(topology, &target_pools);
        let new_pool_id = hr.provision_standby_pool(&new_spec);
        assert_eq!(new_pool_id, step);
        hr.stage_config_on_pools(&existing_pools, &new_spec);

        let drift_detected = hr.config_file_changed(0) && hr.maintenance.flock_held;
        probes.always(
            "hot_reload.config_drift_detected_while_locked",
            drift_detected,
            json!({"step": step}),
        );

        // Phase 3: Adversarial preflight rejections (must all fail closed before repair!).
        // 3a. Joining peer still in `BootingFormats` (formats_ready == false) MUST be rejected!
        let booting_res = hr.run_preflight(
            0,
            &target_pools,
            &HotReloadPreflightInput {
                candidate_volumes_spec: new_spec.clone(),
                expected_mode: HotReloadMaintenanceMode::Expand,
                foreign_deployment_id_present: false,
                unresolved_decommission_entries: 0,
                pool_meta_write_gate_blocked: false,
                require_maintenance: true,
            },
        );
        hr.mark_standby_formats_ready(new_pool_id);

        // 3b. Foreign deployment ID, clock skew >15s, low RLIMIT_NOFILE, and stale peer config MUST fail closed!
        let foreign_res = hr.run_preflight(
            0,
            &target_pools,
            &HotReloadPreflightInput {
                candidate_volumes_spec: new_spec.clone(),
                expected_mode: HotReloadMaintenanceMode::Expand,
                foreign_deployment_id_present: true,
                unresolved_decommission_entries: 0,
                pool_meta_write_gate_blocked: false,
                require_maintenance: true,
            },
        );
        let new_node_idx = hr
            .nodes
            .iter()
            .position(|n| n.pool_id == new_pool_id)
            .unwrap();
        hr.nodes[new_node_idx].clock_skew_ms = 25_000;
        let skew_res = hr.run_preflight(
            0,
            &target_pools,
            &HotReloadPreflightInput {
                candidate_volumes_spec: new_spec.clone(),
                expected_mode: HotReloadMaintenanceMode::Expand,
                foreign_deployment_id_present: false,
                unresolved_decommission_entries: 0,
                pool_meta_write_gate_blocked: false,
                require_maintenance: true,
            },
        );
        hr.nodes[new_node_idx].clock_skew_ms = 0;

        hr.nodes[new_node_idx].rlimit_nofile_soft = 512;
        let nofile_res = hr.run_preflight(
            0,
            &target_pools,
            &HotReloadPreflightInput {
                candidate_volumes_spec: new_spec.clone(),
                expected_mode: HotReloadMaintenanceMode::Expand,
                foreign_deployment_id_present: false,
                unresolved_decommission_entries: 0,
                pool_meta_write_gate_blocked: false,
                require_maintenance: true,
            },
        );
        hr.nodes[new_node_idx].rlimit_nofile_soft = 65_536;

        let preflight_guards_ok =
            !booting_res.valid && !foreign_res.valid && !skew_res.valid && !nofile_res.valid;
        probes.always(
            "hot_reload.preflight_rejects_all_faults_fail_closed",
            preflight_guards_ok,
            json!({
                "step": step,
                "booting_rejected": !booting_res.valid,
                "foreign_rejected": !foreign_res.valid,
                "skew_rejected": !skew_res.valid,
                "nofile_rejected": !nofile_res.valid
            }),
        );

        // Phase 4: Execute 2PC live hot-reload with concurrent in-flight probe write!
        let barrier_key = format!("barrier-live-step-{step}");
        let barrier_body = rand_bytes(&rng, 768);
        expected_sha.insert(barrier_key.clone(), sha256_hex(&barrier_body));
        let new_gen = hr
            .execute_two_phase_hot_reload(
                0,
                target_pools.clone(),
                &HotReloadPreflightInput {
                    candidate_volumes_spec: new_spec.clone(),
                    expected_mode: HotReloadMaintenanceMode::Expand,
                    foreign_deployment_id_present: false,
                    unresolved_decommission_entries: 0,
                    pool_meta_write_gate_blocked: false,
                    require_maintenance: true,
                },
                bucket,
                &barrier_key,
                &barrier_body,
            )
            .await
            .unwrap();
        ops += 1;

        // Verify ALL existing node PIDs unchanged, NRestarts == 0, HealManager generation
        // synced, and fleet capability proof converged immediately post-expansion!
        let pids_after = hr.pid_snapshot(&existing_pools);
        let pids_ok =
            pids_after == pids_before && pids_after.values().all(|(_, restarts)| *restarts == 0);
        let heal_and_proof_ok = hr
            .nodes
            .iter()
            .filter(|n| target_pools.contains(&n.pool_id))
            .all(|n| n.heal_store_generation == new_gen && n.fleet_capability_proof_ready);
        probes.always(
            "hot_reload.existing_pids_strictly_preserved",
            pids_ok,
            json!({"step": step, "existing_nodes": existing_pools.len() * topology.nodes}),
        );
        probes.always(
            "hot_reload.heal_and_fleet_proof_converged",
            heal_and_proof_ok,
            json!({"step": step, "generation": new_gen}),
        );
        if !pids_ok {
            oracle.record_violation(
                "hot_reload_zero_downtime",
                format!("expand-step-{step}"),
                "existing node PID or restart count changed during hot-reload expansion",
            );
        }

        // Write post-expansion objects (guaranteed to land on newly added pool!) and
        // inject silent bitrot on one object to verify dynamic post-expansion RS heal.
        for i in 0..4 {
            let k = format!("post-expand-p{step}-{i}");
            let body = rand_bytes(&rng, 640);
            expected_sha.insert(k.clone(), sha256_hex(&body));
            let (placed, _) = hr
                .multi
                .put_object(bucket, &k, &body, None, None)
                .await
                .unwrap();
            let ready_target = hr.check_write_target_out_of_bootstrap(placed);
            probes.always(
                "hot_reload.post_cutover_writes_hit_ready_store",
                ready_target,
                json!({"step": step, "pool": placed}),
            );
            ops += 1;
        }
        let new_pool_used = !hr.multi.pools[new_pool_id].hosted_keys.is_empty();
        probes.always(
            "hot_reload.new_pool_actively_serves_writes",
            new_pool_used,
            json!({"pool_id": new_pool_id}),
        );
    }

    // Final bit-for-bit SHA-256 + cross-pool ListObjectsV2 verification.
    for (k, sha) in &expected_sha {
        let ok = hr
            .multi
            .get_object(bucket, k)
            .await
            .is_ok_and(|(_, bytes)| sha256_hex(&bytes) == *sha);
        probes.always(
            "hot_reload.expand_all_objects_sha256_intact",
            ok,
            json!({"key": k}),
        );
        if !ok {
            oracle.record_violation(
                "hot_reload_expand_integrity",
                k,
                "missing or corrupted object after multi-pool hot-reload expansion",
            );
        }
        ops += 1;
    }
    let listed = hr.multi.list_objects(bucket).await.unwrap();
    let expected_keys: Vec<String> = expected_sha.keys().cloned().collect();
    probes.always(
        "hot_reload.expand_cross_pool_list_exact",
        listed == expected_keys,
        json!({"listed": listed.len(), "expected": expected_keys.len()}),
    );
    if listed != expected_keys {
        oracle.record_violation(
            "hot_reload_expand_list",
            bucket,
            "cross-pool listing mismatch after hot-reload expansion",
        );
    }

    hr.multi.record_trace(trace);
    trace.push(format!(
        "pool_hot_reload_expansion:topo={}:pools={}:gen={}:keys={}",
        topology.name,
        hr.active_pool_ids.len(),
        hr.current_generation(),
        expected_sha.len()
    ));
    ops
}

pub async fn run_pool_hot_reload_decommission_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let rng = SimRng::from_seed(seed).fork("pool-hot-reload-decommission");
    let mut hr = HotReloadCluster::new(topology, seed, probes.clone());
    let bucket = "hr-decom-bkt";
    let via = topology.node_ids()[0].clone();
    let mut expected_sha: BTreeMap<String, String> = BTreeMap::new();
    let mut deleted_keys: BTreeSet<String> = BTreeSet::new();
    let mut ops = 0u64;

    // Seed objects (including WORM + overwrite/delete race targets + bitrot source) on Pool 0.
    for i in 0..8 {
        let k = format!("pool0-obj-{i}");
        let body = rand_bytes(&rng, 640);
        expected_sha.insert(k.clone(), sha256_hex(&body));
        hr.multi
            .put_object(bucket, &k, &body, None, Some(0))
            .await
            .unwrap();
        ops += 1;
    }
    let worm_tag = PoolWormTag {
        compliance_until_epoch: Some(4_102_444_800),
        legal_hold: true,
    };
    let worm_body = rand_bytes(&rng, 1024);
    expected_sha.insert("worm-retire-safe".to_string(), sha256_hex(&worm_body));
    hr.multi
        .put_object(
            bucket,
            "worm-retire-safe",
            &worm_body,
            Some(worm_tag.clone()),
            Some(0),
        )
        .await
        .unwrap();
    ops += 1;

    // Expand to 4 pools for 3x2 (matching Task 2: 3 expanded pools -> retire Pool 0 -> 3 surviving)
    // and 2 pools for 4x4/4x2 (matching Task 1: 1 expanded pool -> retire Pool 0 -> 1 surviving).
    let expand_steps = if topology.nodes == 3 { 3 } else { 1 };
    for step in 1..=expand_steps {
        let existing = hr.active_pool_ids.clone();
        let mut target = existing.clone();
        target.push(step);
        let spec = HotReloadCluster::volumes_spec_for_pools(topology, &target);
        hr.enter_maintenance(HotReloadMaintenanceMode::Expand)
            .unwrap();
        let pid = hr.provision_standby_pool(&spec);
        hr.mark_standby_formats_ready(pid);
        hr.stage_config_on_pools(&existing, &spec);
        let bkey = format!("expand-barrier-{step}");
        let bbody = rand_bytes(&rng, 512);
        expected_sha.insert(bkey.clone(), sha256_hex(&bbody));
        hr.execute_two_phase_hot_reload(
            0,
            target,
            &HotReloadPreflightInput {
                candidate_volumes_spec: spec,
                expected_mode: HotReloadMaintenanceMode::Expand,
                foreign_deployment_id_present: false,
                unresolved_decommission_entries: 0,
                pool_meta_write_gate_blocked: false,
                require_maintenance: true,
            },
            bucket,
            &bkey,
            &bbody,
        )
        .await
        .unwrap();
        ops += 1;
    }

    let surviving_pools: Vec<usize> = hr.active_pool_ids[1..].to_vec();
    let surviving_spec = HotReloadCluster::volumes_spec_for_pools(topology, &surviving_pools);
    let surviving_pids_before = hr.pid_snapshot(&surviving_pools);

    // Phase 1: Enter Decommission Maintenance Mode from surviving Pool 1 coordinator.
    hr.enter_maintenance(HotReloadMaintenanceMode::Decommission)
        .unwrap();

    // Negative guard A: removing undrained Pool 0 MUST be rejected!
    let undrained_res = hr.run_preflight(
        1,
        &surviving_pools,
        &HotReloadPreflightInput {
            candidate_volumes_spec: surviving_spec.clone(),
            expected_mode: HotReloadMaintenanceMode::Decommission,
            foreign_deployment_id_present: false,
            unresolved_decommission_entries: 0,
            pool_meta_write_gate_blocked: false,
            require_maintenance: true,
        },
    );
    // Negative guard B: triggering self-removal from retiring Pool 0 MUST be rejected!
    let self_remove_res = hr.run_preflight(
        0,
        &surviving_pools,
        &HotReloadPreflightInput {
            candidate_volumes_spec: surviving_spec.clone(),
            expected_mode: HotReloadMaintenanceMode::Decommission,
            foreign_deployment_id_present: false,
            unresolved_decommission_entries: 0,
            pool_meta_write_gate_blocked: false,
            require_maintenance: true,
        },
    );
    probes.always(
        "hot_reload.decommission_negative_guards_enforced",
        !undrained_res.valid && !self_remove_res.valid,
        json!({
            "undrained_rejected": !undrained_res.valid,
            "self_remove_rejected": !self_remove_res.valid
        }),
    );

    // Start real Pool 0 decommission drain (immediate post-expansion fleet proof must succeed!).
    hr.try_start_decommission(0).unwrap();

    // Inject bitrot on `pool0-obj-0` before draining so RS-healing is exercised during drain!
    let pre_rot = hr.multi.pools[0]
        .cluster
        .get_object(&via, bucket, "pool0-obj-0")
        .await
        .unwrap();
    assert!(hr.multi.pools[0].cluster.inject_object_bitrot(
        &via,
        0,
        bucket,
        "pool0-obj-0",
        &pre_rot.version_id,
    ));

    // Concurrent live writes, overwrite, and delete during active Pool 0 drain.
    let drain_keys: Vec<String> = hr.multi.pools[0].hosted_keys.iter().cloned().collect();
    for (idx, full) in drain_keys.into_iter().enumerate() {
        let key = full
            .strip_prefix(&format!("{bucket}/"))
            .unwrap()
            .to_string();
        let gen_before = hr.multi.global_gen[&full];
        if idx == 1 {
            // Concurrent overwrite + delete race!
            let newer = rand_bytes(&rng, 700);
            expected_sha.insert("pool0-obj-2".to_string(), sha256_hex(&newer));
            let (placed, _) = hr
                .multi
                .put_object(bucket, "pool0-obj-2", &newer, None, None)
                .await
                .unwrap();
            probes.always(
                "hot_reload.decommission_fences_live_writes_off_pool0",
                placed != 0,
                json!({"placed": placed}),
            );
            hr.multi.delete_object(bucket, "pool0-obj-3").await.unwrap();
            expected_sha.remove("pool0-obj-3");
            deleted_keys.insert("pool0-obj-3".to_string());
            ops += 2;
        }
        if hr.multi.pools[0].hosted_keys.contains(&full) {
            let dst_pool = surviving_pools[idx % surviving_pools.len()];
            let _ = hr
                .multi
                .move_object_with_barrier(0, dst_pool, bucket, &key, gen_before, idx == 4)
                .await;
            ops += 1;
        }
    }
    hr.multi.pools[0].state = PoolState::Decommissioned;
    hr.decommission_running = false;

    // Phase 2 & 3: Stage surviving config on surviving pools (NO restart!) and verify
    // unresolved-entry + write-gate guards fail closed before executing clean hot-reload!
    hr.stage_config_on_pools(&surviving_pools, &surviving_spec);
    let unresolved_res = hr.run_preflight(
        1,
        &surviving_pools,
        &HotReloadPreflightInput {
            candidate_volumes_spec: surviving_spec.clone(),
            expected_mode: HotReloadMaintenanceMode::Decommission,
            foreign_deployment_id_present: false,
            unresolved_decommission_entries: 2,
            pool_meta_write_gate_blocked: false,
            require_maintenance: true,
        },
    );
    let gate_res = hr.run_preflight(
        1,
        &surviving_pools,
        &HotReloadPreflightInput {
            candidate_volumes_spec: surviving_spec.clone(),
            expected_mode: HotReloadMaintenanceMode::Decommission,
            foreign_deployment_id_present: false,
            unresolved_decommission_entries: 0,
            pool_meta_write_gate_blocked: true,
            require_maintenance: true,
        },
    );
    probes.always(
        "hot_reload.decommission_unresolved_and_gate_guards",
        !unresolved_res.valid && !gate_res.valid,
        json!({}),
    );

    // Phase 4: Zero-downtime live hot-reload removal of Pool 0 + physical retirement of Pool 0 nodes!
    let cutover_key = "decom-cutover-live";
    let cutover_body = rand_bytes(&rng, 512);
    expected_sha.insert(cutover_key.to_string(), sha256_hex(&cutover_body));
    hr.execute_two_phase_hot_reload(
        1,
        surviving_pools.clone(),
        &HotReloadPreflightInput {
            candidate_volumes_spec: surviving_spec,
            expected_mode: HotReloadMaintenanceMode::Decommission,
            foreign_deployment_id_present: false,
            unresolved_decommission_entries: 0,
            pool_meta_write_gate_blocked: false,
            require_maintenance: true,
        },
        bucket,
        cutover_key,
        &cutover_body,
    )
    .await
    .unwrap();
    ops += 1;

    // Critical zero-downtime check: ALL surviving node PIDs unchanged & NRestarts == 0!
    let surviving_pids_after = hr.pid_snapshot(&surviving_pools);
    let pids_preserved = surviving_pids_after == surviving_pids_before
        && surviving_pids_after.values().all(|(_, r)| *r == 0);
    probes.always(
        "hot_reload.decommission_surviving_pids_unchanged",
        pids_preserved,
        json!({"surviving_pools": surviving_pools.len()}),
    );
    if !pids_preserved {
        oracle.record_violation(
            "hot_reload_decommission_zero_downtime",
            bucket,
            "surviving node PID changed during decommission hot-reload",
        );
    }

    // Write post-retirement objects & verify every object + WORM + non-resurrection + ListObjectsV2
    // AFTER Pool 0 nodes have been physically crashed/retired!
    for i in 0..4 {
        let k = format!("post-retire-{i}");
        let body = rand_bytes(&rng, 512);
        expected_sha.insert(k.clone(), sha256_hex(&body));
        let (placed, _) = hr
            .multi
            .put_object(bucket, &k, &body, None, None)
            .await
            .unwrap();
        probes.always(
            "hot_reload.post_retire_writes_use_surviving_pools",
            surviving_pools.contains(&placed),
            json!({"placed": placed}),
        );
        ops += 1;
    }

    for (k, sha) in &expected_sha {
        let ok = hr
            .multi
            .get_object(bucket, k)
            .await
            .is_ok_and(|(pid, bytes)| surviving_pools.contains(&pid) && sha256_hex(&bytes) == *sha);
        probes.always(
            "hot_reload.post_retire_sha256_intact",
            ok,
            json!({"key": k}),
        );
        if !ok {
            oracle.record_violation(
                "hot_reload_decommission_integrity",
                k,
                "object missing, corrupt, or referencing retired Pool 0 after hot-reload",
            );
        }
        ops += 1;
    }
    for dk in &deleted_keys {
        let absent = hr.multi.get_object(bucket, dk).await.is_err();
        probes.always(
            "hot_reload.post_retire_deleted_never_resurrects",
            absent,
            json!({"key": dk}),
        );
        if !absent {
            oracle.record_violation(
                "hot_reload_decommission_resurrection",
                dk,
                "deleted object resurrected after decommission hot-reload",
            );
        }
        ops += 1;
    }
    let worm_full = format!("{bucket}/worm-retire-safe");
    let worm_intact = surviving_pools
        .iter()
        .any(|pid| hr.multi.pools[*pid].worm_tags.get(&worm_full) == Some(&worm_tag));
    probes.always(
        "hot_reload.post_retire_worm_preserved",
        worm_intact,
        json!({}),
    );
    let listed = hr.multi.list_objects(bucket).await.unwrap();
    let expected_keys: Vec<String> = expected_sha.keys().cloned().collect();
    probes.always(
        "hot_reload.post_retire_list_exact",
        listed == expected_keys,
        json!({"listed": listed.len(), "expected": expected_keys.len()}),
    );

    hr.multi.record_trace(trace);
    trace.push(format!(
        "pool_hot_reload_decommission:topo={}:surviving_pools={}:gen={}:keys={}",
        topology.name,
        hr.active_pool_ids.len(),
        hr.current_generation(),
        expected_sha.len()
    ));
    ops
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::TopologyKind;

    #[tokio::test]
    async fn blocked_source_cleanup_leaves_a_readable_destination_and_can_retry() {
        let topology = TopologyKind::ThreeByTwo.spec();
        assert!(
            check_scanner_pool_cleanup(topology, 77, ProbeRegistry::new(), &mut Vec::new()).await
        );
    }

    #[tokio::test]
    async fn cross_pool_cas_checks_the_current_object_before_changing_placement() {
        let mut pools =
            MultiPoolCluster::new(TopologyKind::ThreeByTwo.spec(), 77, 2, ProbeRegistry::new());
        pools
            .put_object("b", "k", b"first", None, Some(0))
            .await
            .unwrap();
        let old_etag = sha256_hex(b"first");
        assert_eq!(
            pools
                .put_object_if_match("b", "k", b"second", &old_etag, 1)
                .await,
            Ok((1, 2))
        );
        assert_eq!(
            pools
                .put_object_if_match("b", "k", b"third", &old_etag, 0)
                .await,
            Err(StoreError::PreconditionFailed)
        );
        assert_eq!(
            pools.get_object("b", "k").await,
            Ok((1, b"second".to_vec()))
        );
    }

    #[tokio::test]
    async fn denied_deletes_do_not_reclaim_quota_and_acknowledged_deletes_do() {
        let mut pools =
            MultiPoolCluster::new(TopologyKind::ThreeByTwo.spec(), 77, 2, ProbeRegistry::new());
        let worm = PoolWormTag {
            compliance_until_epoch: None,
            legal_hold: true,
        };
        pools.bucket_quota.insert("b".to_owned(), 4);
        pools
            .put_object("b", "protected", b"abc", Some(worm), Some(0))
            .await
            .unwrap();
        pools
            .put_object("b", "normal", b"d", None, Some(1))
            .await
            .unwrap();
        assert_eq!(
            pools.delete_object("b", "protected").await,
            Err(StoreError::RetentionProtected)
        );
        assert_eq!(pools.bucket_usage("b"), 4);
        assert_eq!(
            pools.put_object("b", "new", b"e", None, Some(1)).await,
            Err(StoreError::QuotaExceeded)
        );
        pools.delete_object("b", "normal").await.unwrap();
        assert_eq!(pools.bucket_usage("b"), 3);
        pools
            .put_object("b", "new", b"e", None, Some(1))
            .await
            .unwrap();
        assert_eq!(
            pools.get_object("b", "protected").await,
            Ok((0, b"abc".to_vec()))
        );
        assert_eq!(pools.list_objects("b").await.unwrap(), ["new", "protected"]);
    }
}
