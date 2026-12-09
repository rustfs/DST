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

//! Simulated RustFS distributed quorum lock manager over [`SimNetwork`] and
//! [`SimClock`].
//!
//! Models RustFS's `crates/lock` quorum acquisition, lease TTL expiration, and
//! monotonically increasing fencing tokens (`fence_epoch`), allowing DST to
//! verify mutual exclusion under partitions, message drops, and wall-clock skew.

use bytes::Bytes;
use rustfs_dst_faults::buggify::Buggify;
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::clock::{Clock, SimClock, SimInstant};
use rustfs_dst_runtime::disk::{DiskIo, SimDiskIo};
use rustfs_dst_runtime::network::{NetError, Network, RpcFrame, RpcHandler, SimNetwork};
use rustfs_dst_runtime::rng::SimRng;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;

pub const METHOD_LOCK_ACQUIRE: &str = "rustfs.lock.Acquire";
pub const METHOD_LOCK_CONFIRM: &str = "rustfs.lock.Confirm";
pub const METHOD_LOCK_RELEASE: &str = "rustfs.lock.Release";

/// Default maximum lease TTL configured for crash-safe Gray & Cheriton grace
/// periods after abrupt node power loss.
pub const DEFAULT_MAX_LEASE_TTL_MS: u64 = 10_000;
const LOCK_EPOCH_PATH: &str = ".rustfs.sys/lock/epoch.json";

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum LockError {
    #[error("quorum not reached for lock on {resource}: got {granted}, need {quorum}")]
    QuorumNotReached {
        resource: String,
        granted: usize,
        quorum: usize,
    },
    #[error("lease expired while acquiring {resource}")]
    LeaseExpired { resource: String },
    #[error("lock contention on {resource}")]
    Contended { resource: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LockAcquireReq {
    pub attempt_id: u64,
    pub resource: String,
    pub owner: String,
    pub lease_ms: u64,
    /// When `true`, uses wall-clock time (vulnerable to clock skew — used in negative tests).
    /// Production RustFS lock leases should always use monotonic instants (`false`).
    pub use_wall_clock: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LockAcquireResp {
    pub granted_ttl_ms: u64,
    pub granted: bool,
    pub fence_token: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LockConfirmReq {
    pub attempt_id: u64,
    pub resource: String,
    pub owner: String,
    pub fence_token: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LockReleaseReq {
    pub attempt_id: u64,
    pub resource: String,
    pub owner: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedLockEpoch {
    next_fence: u64,
}

#[derive(Clone, Debug)]
struct LeaseEntry {
    attempt_id: u64,
    use_wall_clock: bool,
    owner: String,
    fence_token: u64,
    expires_monotonic: SimInstant,
    expires_wall_ms: i64,
}

/// Per-node lock table participating in distributed quorum locking.
#[derive(Clone, Debug)]
pub struct NodeLockService {
    clock: SimClock,
    leases: Arc<Mutex<BTreeMap<String, LeaseEntry>>>,
    next_fence: Arc<Mutex<u64>>,
    /// Monotonic lease-recovery grace deadline set after node crash/reboot so a
    /// rebooted node cannot vote for conflicting quorum locks before any pre-crash
    /// lease TTL could have expired (`Gray & Cheriton` crash-safe lease rule).
    recovery_grace_until: Arc<Mutex<SimInstant>>,
    /// Configured maximum lease TTL used to compute `now + max_lease_ttl` on
    /// crash recovery WITHOUT reading lost volatile RAM state.
    max_lease_ttl: Duration,
    /// Durable storage backing monotonic lock-epoch persistence across crashes.
    epoch_disk: Arc<SimDiskIo>,
    epoch_write: Arc<tokio::sync::Mutex<()>>,
    buggify: Buggify,
    probes: ProbeRegistry,
}

impl NodeLockService {
    pub(crate) fn epoch_disk(&self) -> Arc<SimDiskIo> {
        self.epoch_disk.clone()
    }

    pub fn new(clock: SimClock) -> Self {
        Self::with_runtime(
            clock,
            Arc::new(SimDiskIo::new("lock-epoch", SimRng::from_seed(0x10C4_0001))),
            Duration::from_millis(DEFAULT_MAX_LEASE_TTL_MS),
            Buggify::disabled(),
            ProbeRegistry::new(),
        )
    }

    pub fn with_runtime(
        clock: SimClock,
        epoch_disk: Arc<SimDiskIo>,
        max_lease_ttl: Duration,
        buggify: Buggify,
        probes: ProbeRegistry,
    ) -> Self {
        let persisted = epoch_disk
            .read_durable_file_sync(LOCK_EPOCH_PATH)
            .and_then(|b| serde_json::from_slice::<PersistedLockEpoch>(&b).ok())
            .map(|e| e.next_fence)
            .unwrap_or(1);
        Self {
            clock,
            leases: Arc::new(Mutex::new(BTreeMap::new())),
            next_fence: Arc::new(Mutex::new(persisted.max(1))),
            recovery_grace_until: Arc::new(Mutex::new(SimInstant::ZERO)),
            max_lease_ttl,
            epoch_disk,
            epoch_write: Arc::default(),
            buggify,
            probes,
        }
    }

    async fn persist_fence_floor(&self, next_fence: u64) -> Result<(), NetError> {
        let _write = self.epoch_write.lock().await;
        // Concurrent acquire/confirm RPCs must never publish an older epoch
        // after a newer one. Equal floors are already durable.
        if self
            .epoch_disk
            .read_durable_file_sync(LOCK_EPOCH_PATH)
            .and_then(|data| serde_json::from_slice::<PersistedLockEpoch>(&data).ok())
            .is_some_and(|epoch| epoch.next_fence >= next_fence)
        {
            return Ok(());
        }
        let payload = serde_json::to_vec(&PersistedLockEpoch { next_fence })
            .map_err(|e| NetError::Io(e.to_string()))?;
        self.epoch_disk
            .create_dir_all(".rustfs.sys/lock")
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        self.epoch_disk
            .write_file(LOCK_EPOCH_PATH, Bytes::from(payload))
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        self.epoch_disk
            .fsync_file(LOCK_EPOCH_PATH)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        for dir in [".rustfs.sys/lock", ".rustfs.sys", ""] {
            self.epoch_disk
                .fsync_dir(dir)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
        }
        Ok(())
    }

    pub fn try_acquire(&self, req: &LockAcquireReq) -> LockAcquireResp {
        let now_mono = self.clock.now_instant();
        let now_wall = self.clock.now_unix_ms();
        if !req.use_wall_clock && now_mono < *self.recovery_grace_until.lock().unwrap() {
            return LockAcquireResp {
                granted_ttl_ms: 0,
                granted: false,
                fence_token: 0,
            };
        }
        let max_ttl_ms =
            u64::try_from(self.max_lease_ttl.as_millis()).unwrap_or(DEFAULT_MAX_LEASE_TTL_MS);
        let bounded_lease_ms = req.lease_ms.min(max_ttl_ms);

        let mut table = self.leases.lock().expect("NodeLockService lock poisoned");
        let expired = match table.get(&req.resource) {
            None => true,
            Some(existing) if existing.owner == req.owner => true,
            Some(existing) => {
                if req.use_wall_clock {
                    now_wall >= existing.expires_wall_ms
                } else {
                    now_mono >= existing.expires_monotonic
                }
            }
        };
        if !expired {
            return LockAcquireResp {
                granted_ttl_ms: 0,
                granted: false,
                fence_token: 0,
            };
        }

        let mut fence = self.next_fence.lock().expect("fence counter poisoned");
        let token = *fence;
        *fence = fence.saturating_add(1);

        table.insert(
            req.resource.clone(),
            LeaseEntry {
                attempt_id: req.attempt_id,
                use_wall_clock: req.use_wall_clock,
                owner: req.owner.clone(),
                fence_token: token,
                expires_monotonic: now_mono.saturating_add(Duration::from_millis(bounded_lease_ms)),
                expires_wall_ms: now_wall
                    .saturating_add(i64::try_from(bounded_lease_ms).unwrap_or(0)),
            },
        );
        LockAcquireResp {
            granted_ttl_ms: bounded_lease_ms,
            granted: true,
            fence_token: token,
        }
    }

    /// Synchronize this node's fence floor up to a quorum-selected `fence_token + 1`
    /// so every subsequent intersecting quorum is guaranteed a strictly higher token.
    pub fn confirm_fence(&self, req: &LockConfirmReq) -> Option<u64> {
        let mut table = self.leases.lock().expect("NodeLockService lock poisoned");
        let entry = table.get_mut(&req.resource)?;
        let expired = if entry.use_wall_clock {
            self.clock.now_unix_ms() >= entry.expires_wall_ms
        } else {
            self.clock.now_instant() >= entry.expires_monotonic
        };
        if expired
            || entry.owner != req.owner
            || entry.attempt_id != req.attempt_id
            || entry.fence_token > req.fence_token
        {
            return None;
        }
        if req.fence_token > entry.fence_token {
            entry.fence_token = req.fence_token;
        }
        let mut fence = self.next_fence.lock().expect("fence counter poisoned");
        let min_next = req.fence_token.saturating_add(1);
        if min_next > *fence {
            *fence = min_next;
        }
        Some(*fence)
    }

    pub fn release(&self, req: &LockReleaseReq) {
        let mut table = self.leases.lock().expect("NodeLockService lock poisoned");
        if let Some(existing) = table.get(&req.resource)
            && existing.owner == req.owner
            && existing.attempt_id == req.attempt_id
        {
            table.remove(&req.resource);
        }
    }

    /// Inspect whether `resource` currently has a non-expired lease on this peer,
    /// returning `(owner, fence_token)` without mutating state or RNG.
    pub fn active_lease_owner(&self, resource: &str) -> Option<(String, u64)> {
        let now_mono = self.clock.now_instant();
        let now_wall = self.clock.now_unix_ms();
        let table = self.leases.lock().expect("NodeLockService lock poisoned");
        let existing = table.get(resource)?;
        let expired = if existing.use_wall_clock {
            now_wall >= existing.expires_wall_ms
        } else {
            now_mono >= existing.expires_monotonic
        };
        if expired {
            None
        } else {
            Some((existing.owner.clone(), existing.fence_token))
        }
    }

    /// Simulate hard power loss on this lock peer: discard ALL volatile leases
    /// without inspecting RAM, arm the conservative Gray & Cheriton grace window
    /// `now + max_configured_lease_ttl`, reboot the epoch disk, and advance the
    /// fencing epoch strictly above the last durably persisted floor.
    pub fn clear_on_crash(&self) {
        {
            let mut table = self.leases.lock().expect("NodeLockService lock poisoned");
            table.clear();
        }
        self.epoch_disk.crash_and_reboot();

        let durable_floor = self
            .epoch_disk
            .read_durable_file_sync(LOCK_EPOCH_PATH)
            .and_then(|b| serde_json::from_slice::<PersistedLockEpoch>(&b).ok())
            .map(|e| e.next_fence)
            .unwrap_or(1);

        let grace_deadline = self.clock.now_instant().saturating_add(self.max_lease_ttl);
        let mut grace = self
            .recovery_grace_until
            .lock()
            .expect("grace lock poisoned");
        if grace_deadline > *grace {
            *grace = grace_deadline;
        }

        let mut fence = self.next_fence.lock().expect("fence counter poisoned");
        *fence = durable_floor.max(1).saturating_add(1_000);
    }
}

#[async_trait::async_trait]
impl RpcHandler for NodeLockService {
    async fn handle(&self, _from: &str, request: RpcFrame) -> Result<RpcFrame, NetError> {
        match request.method.as_str() {
            METHOD_LOCK_ACQUIRE => {
                let extra_yield = self
                    .buggify
                    .should_fire_with_prob("lock.extra_acquire_yield", 0.20);
                self.probes.sometimes(
                    "ecstore.buggify_fired",
                    extra_yield,
                    json!({"site": "lock.extra_acquire_yield"}),
                );
                if extra_yield {
                    tokio::task::yield_now().await;
                }
                let req: LockAcquireReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                let resp = self.try_acquire(&req);
                if resp.granted {
                    let floor = *self.next_fence.lock().expect("fence counter poisoned");
                    self.persist_fence_floor(floor).await?;
                }
                let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
                Ok(RpcFrame::new(METHOD_LOCK_ACQUIRE, payload))
            }
            METHOD_LOCK_CONFIRM => {
                let req: LockConfirmReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                let Some(floor) = self.confirm_fence(&req) else {
                    return Err(NetError::Io("lock confirmation rejected".to_string()));
                };
                self.persist_fence_floor(floor).await?;
                Ok(RpcFrame::new(METHOD_LOCK_CONFIRM, Vec::new()))
            }
            METHOD_LOCK_RELEASE => {
                let req: LockReleaseReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.release(&req);
                Ok(RpcFrame::new(METHOD_LOCK_RELEASE, Vec::new()))
            }
            other => Err(NetError::Io(format!("unknown lock RPC method: {other}"))),
        }
    }
}

/// Active distributed lock grant carrying its monotonic fencing epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DistributedLease {
    attempt_id: u64,
    pub resource: String,
    pub owner: String,
    pub fence_token: u64,
    pub granted_on: Vec<String>,
}

/// Quorum lock coordinator talking to all cluster lock peers over [`SimNetwork`].
#[derive(Clone, Debug)]
pub struct QuorumLockClient {
    caller_node: String,
    lock_peers: Vec<String>,
    quorum: usize,
    network: SimNetwork,
}

impl QuorumLockClient {
    pub fn new(
        caller_node: impl Into<String>,
        lock_peers: Vec<String>,
        network: SimNetwork,
    ) -> Self {
        let quorum = lock_peers.len() / 2 + 1;
        Self {
            caller_node: caller_node.into(),
            lock_peers,
            quorum,
            network,
        }
    }

    pub async fn acquire(
        &self,
        resource: &str,
        owner: &str,
        lease_ms: u64,
        use_wall_clock: bool,
    ) -> Result<DistributedLease, LockError> {
        // Resolve transient split-vote contention (where `0 < granted < quorum`
        // while `>= quorum` peers responded) with bounded deterministic yields
        // so concurrent writers under interleaved scheduling serialize cleanly
        // without delaying already-held or minority-partition rejections.
        let mut last_err = LockError::QuorumNotReached {
            resource: resource.to_string(),
            granted: 0,
            quorum: self.quorum,
        };
        let owner_jitter = owner
            .bytes()
            .fold(0usize, |acc, b| acc.wrapping_add(usize::from(b)))
            % 3
            + 1;

        for attempt in 0..4usize {
            match self
                .acquire_once(resource, owner, lease_ms, use_wall_clock)
                .await
            {
                Ok(lease) => return Ok(lease),
                Err(LockError::Contended { resource: r }) => {
                    last_err = LockError::Contended { resource: r };
                    if attempt < 3 {
                        for _ in 0..(owner_jitter + attempt) {
                            tokio::task::yield_now().await;
                        }
                        continue;
                    }
                }
                Err(err) => return Err(err),
            }
        }
        Err(last_err)
    }

    async fn acquire_once(
        &self,
        resource: &str,
        owner: &str,
        lease_ms: u64,
        use_wall_clock: bool,
    ) -> Result<DistributedLease, LockError> {
        self.acquire_once_tracked(resource, owner, lease_ms, use_wall_clock, None)
            .await
    }

    /// Acquire a distributed quorum lease while recording every reserved `attempt_id`
    /// into `tracked_attempts` before RPC dispatch so a cancellation drop guard can
    /// deterministically release any partial or confirmed grants without leaking locks.
    pub async fn acquire_tracked(
        &self,
        resource: &str,
        owner: &str,
        lease_ms: u64,
        use_wall_clock: bool,
        tracked_attempts: &Arc<Mutex<Vec<u64>>>,
    ) -> Result<DistributedLease, LockError> {
        self.acquire_once_tracked(
            resource,
            owner,
            lease_ms,
            use_wall_clock,
            Some(tracked_attempts),
        )
        .await
    }

    /// Renew an active quorum lease for the same owner with a strictly monotonic
    /// fencing epoch, recording the attempt ID for cancel-safe rollback on drop.
    pub async fn renew_tracked(
        &self,
        lease: &DistributedLease,
        lease_ms: u64,
        use_wall_clock: bool,
        tracked_attempts: &Arc<Mutex<Vec<u64>>>,
    ) -> Result<DistributedLease, LockError> {
        let renewed = self
            .acquire_once_tracked(
                &lease.resource,
                &lease.owner,
                lease_ms,
                use_wall_clock,
                Some(tracked_attempts),
            )
            .await?;
        if renewed.fence_token <= lease.fence_token {
            self.release(&renewed).await;
            return Err(LockError::LeaseExpired {
                resource: lease.resource.clone(),
            });
        }
        Ok(renewed)
    }

    async fn acquire_once_tracked(
        &self,
        resource: &str,
        owner: &str,
        lease_ms: u64,
        use_wall_clock: bool,
        tracked_attempts: Option<&Arc<Mutex<Vec<u64>>>>,
    ) -> Result<DistributedLease, LockError> {
        let attempt_id = self.network.reserve_request_id();
        if let Some(slot) = tracked_attempts {
            slot.lock()
                .expect("tracked_attempts poisoned")
                .push(attempt_id);
        }
        let start = self.network.clock().global_instant();
        let mut min_ttl_ms = lease_ms;
        let req = LockAcquireReq {
            attempt_id,
            resource: resource.to_string(),
            owner: owner.to_string(),
            lease_ms,
            use_wall_clock,
        };
        let payload = serde_json::to_vec(&req).expect("serialize LockAcquireReq");
        let mut grants = Vec::new();
        let mut reply_lost_peers: Vec<String> = Vec::new();
        let mut responded = 0usize;
        let mut max_fence = 0u64;

        let mut join_set = tokio::task::JoinSet::new();
        for (idx, peer) in self.lock_peers.iter().cloned().enumerate() {
            let net = self.network.clone();
            let caller = self.caller_node.clone();
            let frame = RpcFrame::new(METHOD_LOCK_ACQUIRE, payload.clone());
            join_set
                .spawn(async move { (idx, peer.clone(), net.call(&caller, &peer, frame).await) });
        }
        let mut ordered = vec![None; self.lock_peers.len()];
        while let Some(Ok((idx, peer, res))) = join_set.join_next().await {
            ordered[idx] = Some((peer, res));
        }

        for (peer, res) in ordered.into_iter().flatten() {
            match res {
                Ok(resp_frame) => {
                    responded += 1;
                    if let Ok(resp) = serde_json::from_slice::<LockAcquireResp>(&resp_frame.payload)
                        && resp.granted
                    {
                        min_ttl_ms = min_ttl_ms.min(resp.granted_ttl_ms);
                        max_fence = max_fence.max(resp.fence_token);
                        grants.push(peer);
                    }
                }
                Err(NetError::ReplyLost { .. }) => {
                    // Opaque reply loss: the peer might have granted the lease.
                    reply_lost_peers.push(peer);
                }
                Err(_) => {}
            }
        }

        let mut confirmed = Vec::new();
        if grants.len() >= self.quorum {
            let confirm = LockConfirmReq {
                attempt_id,
                resource: resource.to_string(),
                owner: owner.to_string(),
                fence_token: max_fence,
            };
            let payload = serde_json::to_vec(&confirm).expect("serialize confirm");
            for peer in &grants {
                if self
                    .network
                    .call(
                        &self.caller_node,
                        peer,
                        RpcFrame::new(METHOD_LOCK_CONFIRM, payload.clone()),
                    )
                    .await
                    .is_ok()
                {
                    confirmed.push(peer.clone());
                }
            }
        }

        // Use the smallest voter-granted TTL and fastest supported clock.
        // Cleanup and reply transit also consume this budget.
        let valid_until = start.saturating_add(SimClock::minimum_global_ttl(
            Duration::from_millis(min_ttl_ms),
        ));
        let release = LockReleaseReq {
            attempt_id,
            resource: resource.to_string(),
            owner: owner.to_string(),
        };
        let payload = serde_json::to_vec(&release).expect("serialize release");
        let has_quorum = confirmed.len() >= self.quorum;
        for peer in grants.iter().chain(&reply_lost_peers) {
            if !has_quorum || !confirmed.contains(peer) {
                self.network
                    .call(
                        &self.caller_node,
                        peer,
                        RpcFrame::new(METHOD_LOCK_RELEASE, payload.clone()),
                    )
                    .await
                    .ok();
            }
        }
        if has_quorum && self.network.clock().global_instant() < valid_until {
            return Ok(DistributedLease {
                attempt_id,
                resource: resource.to_string(),
                owner: owner.to_string(),
                fence_token: max_fence,
                granted_on: confirmed,
            });
        }
        if has_quorum {
            for peer in &confirmed {
                self.network
                    .call(
                        &self.caller_node,
                        peer,
                        RpcFrame::new(METHOD_LOCK_RELEASE, payload.clone()),
                    )
                    .await
                    .ok();
            }
        }
        if grants.len() >= self.quorum && self.network.clock().global_instant() >= valid_until {
            return Err(LockError::LeaseExpired {
                resource: resource.to_string(),
            });
        }
        if responded >= self.quorum && !grants.is_empty() {
            return Err(LockError::Contended {
                resource: resource.to_string(),
            });
        }
        Err(LockError::QuorumNotReached {
            resource: resource.to_string(),
            granted: grants.len(),
            quorum: self.quorum,
        })
    }

    pub async fn release(&self, lease: &DistributedLease) {
        let rel = LockReleaseReq {
            resource: lease.resource.clone(),
            owner: lease.owner.clone(),
            attempt_id: lease.attempt_id,
        };
        let rel_payload = serde_json::to_vec(&rel).expect("serialize LockReleaseReq");
        for peer in &lease.granted_on {
            let _ = self
                .network
                .call(
                    &self.caller_node,
                    peer,
                    RpcFrame::new(METHOD_LOCK_RELEASE, rel_payload.clone()),
                )
                .await;
        }
    }

    /// Release a specific `(resource, owner, attempt_id)` across every lock peer.
    /// Scoped strictly to `attempt_id` so cancelling one attempt can never disturb
    /// a newer or contending owner's lease.
    pub async fn release_attempt_on_all_peers(&self, resource: &str, owner: &str, attempt_id: u64) {
        let rel = LockReleaseReq {
            resource: resource.to_string(),
            owner: owner.to_string(),
            attempt_id,
        };
        let rel_payload = serde_json::to_vec(&rel).expect("serialize LockReleaseReq");
        for peer in &self.lock_peers {
            let _ = self
                .network
                .call(
                    &self.caller_node,
                    peer,
                    RpcFrame::new(METHOD_LOCK_RELEASE, rel_payload.clone()),
                )
                .await;
        }
    }
}

/// Lock mode for batch object locking (`BUG-NEW-1` behavioral model).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum BatchLockMode {
    Shared,
    Exclusive,
}

impl BatchLockMode {
    /// Merge two lock modes for the same `(key, owner)` (`Shared + Exclusive -> Exclusive`).
    pub fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Exclusive, _) | (_, Self::Exclusive) => Self::Exclusive,
            (Self::Shared, Self::Shared) => Self::Shared,
        }
    }
}

/// Single key lock item inside a [`BatchLockRequest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchLockItem {
    pub key: String,
    pub owner: String,
    pub mode: BatchLockMode,
    pub priority: u32,
    pub acquire_timeout_ms: u64,
    pub lock_timeout_ms: u64,
}

impl BatchLockItem {
    pub fn shared(key: impl Into<String>, owner: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            owner: owner.into(),
            mode: BatchLockMode::Shared,
            priority: 0,
            acquire_timeout_ms: 50,
            lock_timeout_ms: DEFAULT_MAX_LEASE_TTL_MS,
        }
    }

    pub fn exclusive(key: impl Into<String>, owner: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            owner: owner.into(),
            mode: BatchLockMode::Exclusive,
            priority: 0,
            acquire_timeout_ms: 50,
            lock_timeout_ms: DEFAULT_MAX_LEASE_TTL_MS,
        }
    }
}

/// Batch lock acquisition request modeling `FastObjectLockManager::acquire_locks_batch`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchLockRequest {
    pub owner: String,
    pub requests: Vec<BatchLockItem>,
    pub all_or_nothing: bool,
    /// When `true` (post-`BUG-NEW-1` fix), duplicate `(key, owner)` entries in the same batch
    /// are coalesced (`Shared + Exclusive -> Exclusive`). When `false` (pre-fix control),
    /// duplicates are acquired sequentially and self-deadlock on same-owner conflicts.
    pub coalesce_duplicates: bool,
}

impl BatchLockRequest {
    pub fn new(owner: impl Into<String>) -> Self {
        Self {
            owner: owner.into(),
            requests: Vec::new(),
            all_or_nothing: true,
            coalesce_duplicates: true,
        }
    }

    pub fn with_all_or_nothing(mut self, all_or_nothing: bool) -> Self {
        self.all_or_nothing = all_or_nothing;
        self
    }

    pub fn with_coalesce_duplicates(mut self, coalesce_duplicates: bool) -> Self {
        self.coalesce_duplicates = coalesce_duplicates;
        self
    }

    pub fn add_shared(&mut self, key: impl Into<String>) {
        self.requests
            .push(BatchLockItem::shared(key, self.owner.clone()));
    }

    pub fn add_exclusive(&mut self, key: impl Into<String>) {
        self.requests
            .push(BatchLockItem::exclusive(key, self.owner.clone()));
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ActiveBatchHolder {
    guard_id: u64,
    owner: String,
    mode: BatchLockMode,
}

#[derive(Debug, Default)]
struct SimBatchLockTable {
    next_guard_id: u64,
    shards: Vec<BTreeMap<String, Vec<ActiveBatchHolder>>>,
    waiter_count: usize,
}

impl SimBatchLockTable {
    fn new(num_shards: usize) -> Self {
        Self {
            next_guard_id: 1,
            shards: vec![BTreeMap::new(); num_shards.max(1)],
            waiter_count: 0,
        }
    }

    fn shard_index(&self, key: &str) -> usize {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in key.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        (h as usize) % self.shards.len()
    }
}

/// RAII guard for locks acquired via [`SimBatchLockManager`].
#[derive(Debug)]
pub struct BatchLockGuard {
    key: String,
    guard_id: u64,
    shard_idx: usize,
    mode: BatchLockMode,
    owner: String,
    table: Arc<Mutex<SimBatchLockTable>>,
}

impl BatchLockGuard {
    pub fn key(&self) -> &str {
        &self.key
    }

    pub fn mode(&self) -> BatchLockMode {
        self.mode
    }

    pub fn owner(&self) -> &str {
        &self.owner
    }
}

impl Drop for BatchLockGuard {
    fn drop(&mut self) {
        if let Ok(mut tbl) = self.table.lock()
            && let Some(holders) = tbl.shards[self.shard_idx].get_mut(&self.key)
        {
            holders.retain(|h| h.guard_id != self.guard_id);
            if holders.is_empty() {
                tbl.shards[self.shard_idx].remove(&self.key);
            }
        }
    }
}

struct BatchWaiterGuard {
    table: Arc<Mutex<SimBatchLockTable>>,
}

impl BatchWaiterGuard {
    fn enter(table: &Arc<Mutex<SimBatchLockTable>>) -> Self {
        {
            let mut tbl = table.lock().expect("SimBatchLockTable poisoned");
            tbl.waiter_count += 1;
        }
        Self {
            table: Arc::clone(table),
        }
    }
}

impl Drop for BatchWaiterGuard {
    fn drop(&mut self) {
        if let Ok(mut tbl) = self.table.lock() {
            tbl.waiter_count = tbl.waiter_count.saturating_sub(1);
        }
    }
}

/// Result of [`SimBatchLockManager::acquire_locks_batch`].
#[derive(Debug)]
pub struct BatchLockResult {
    pub all_acquired: bool,
    pub successful_locks: Vec<String>,
    pub failed_locks: Vec<(String, String)>,
    pub self_deadlocked: bool,
    pub coalesced_count: usize,
    pub guards: Vec<BatchLockGuard>,
}

/// Deterministic behavioral model of `FastObjectLockManager::acquire_locks_batch`
/// capturing `BUG-NEW-1` same-owner duplicate-key coalescing vs cross-owner contention.
#[derive(Clone, Debug)]
pub struct SimBatchLockManager {
    table: Arc<Mutex<SimBatchLockTable>>,
    clock: Option<SimClock>,
}

impl SimBatchLockManager {
    pub fn new(num_shards: usize) -> Self {
        Self {
            table: Arc::new(Mutex::new(SimBatchLockTable::new(num_shards))),
            clock: None,
        }
    }

    pub fn with_clock(num_shards: usize, clock: SimClock) -> Self {
        Self {
            table: Arc::new(Mutex::new(SimBatchLockTable::new(num_shards))),
            clock: Some(clock),
        }
    }

    /// Return `(active_holder_count, active_waiter_count)` across all shards.
    pub fn current_lock_counts(&self) -> (usize, usize) {
        let tbl = self.table.lock().expect("SimBatchLockTable poisoned");
        let holders: usize = tbl
            .shards
            .iter()
            .flat_map(|s| s.values())
            .map(Vec::len)
            .sum();
        (holders, tbl.waiter_count)
    }

    fn shard_index(&self, key: &str) -> usize {
        self.table
            .lock()
            .expect("SimBatchLockTable poisoned")
            .shard_index(key)
    }

    /// Sort by `(shard_id, key)` and optionally coalesce duplicate `(key, owner)` requests.
    pub fn prepare_requests(&self, request: &BatchLockRequest) -> Vec<BatchLockItem> {
        let mut items = request.requests.clone();
        items.sort_unstable_by(|a, b| {
            self.shard_index(&a.key)
                .cmp(&self.shard_index(&b.key))
                .then_with(|| a.key.cmp(&b.key))
                .then_with(|| a.owner.cmp(&b.owner))
        });

        if !request.coalesce_duplicates {
            return items;
        }

        let mut coalesced: Vec<BatchLockItem> = Vec::with_capacity(items.len());
        for item in items {
            if let Some(prev) = coalesced.last_mut()
                && prev.key == item.key
                && prev.owner == item.owner
            {
                prev.mode = prev.mode.merge(item.mode);
                prev.priority = prev.priority.max(item.priority);
                prev.acquire_timeout_ms = prev.acquire_timeout_ms.max(item.acquire_timeout_ms);
                prev.lock_timeout_ms = prev.lock_timeout_ms.max(item.lock_timeout_ms);
            } else {
                coalesced.push(item);
            }
        }
        coalesced
    }

    /// Acquire all locks in the batch, modeling both non-reentrant same-owner
    /// self-deadlock (`coalesce_duplicates = false`) and cross-owner conflicts.
    pub async fn acquire_locks_batch(&self, request: BatchLockRequest) -> BatchLockResult {
        let prepared = self.prepare_requests(&request);
        let coalesced_count = prepared.len();
        let mut guards: Vec<BatchLockGuard> = Vec::with_capacity(prepared.len());
        let mut failed_locks: Vec<(String, String)> = Vec::new();
        let mut self_deadlocked = false;

        for item in prepared {
            let shard_idx = self.shard_index(&item.key);
            let mut acquired_guard: Option<BatchLockGuard> = None;
            let mut failure_reason: Option<String> = None;
            let timeout_dur = Duration::from_millis(item.acquire_timeout_ms);
            let start_instant = self.clock.as_ref().map(|c| c.now_instant());
            let mut virtual_elapsed_ms: u64 = 0;
            let step_ms = (item.acquire_timeout_ms / 10).clamp(5, 100);

            loop {
                let step = {
                    let mut tbl = self.table.lock().expect("SimBatchLockTable poisoned");
                    let holders = tbl.shards[shard_idx]
                        .get(&item.key)
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);

                    let same_owner_conflict = holders.iter().any(|h| {
                        h.owner == item.owner
                            && (item.mode == BatchLockMode::Exclusive
                                || h.mode == BatchLockMode::Exclusive)
                    });
                    if same_owner_conflict {
                        Err((
                            true,
                            format!("self-deadlock on duplicate key '{}'", item.key),
                        ))
                    } else {
                        let cross_owner_conflict = holders.iter().any(|h| {
                            h.owner != item.owner
                                && (item.mode == BatchLockMode::Exclusive
                                    || h.mode == BatchLockMode::Exclusive)
                        });
                        if cross_owner_conflict {
                            Err((
                                false,
                                format!("contended by another owner on '{}'", item.key),
                            ))
                        } else {
                            let guard_id = tbl.next_guard_id;
                            tbl.next_guard_id += 1;
                            tbl.shards[shard_idx]
                                .entry(item.key.clone())
                                .or_default()
                                .push(ActiveBatchHolder {
                                    guard_id,
                                    owner: item.owner.clone(),
                                    mode: item.mode,
                                });
                            Ok(BatchLockGuard {
                                key: item.key.clone(),
                                guard_id,
                                shard_idx,
                                mode: item.mode,
                                owner: item.owner.clone(),
                                table: Arc::clone(&self.table),
                            })
                        }
                    }
                };

                match step {
                    Ok(g) => {
                        acquired_guard = Some(g);
                        break;
                    }
                    Err((true, reason)) => {
                        // Same-owner self-deadlock can never resolve by yielding; fail after timeout.
                        self_deadlocked = true;
                        if let (Some(clock), Some(start)) = (&self.clock, start_instant) {
                            let elapsed = clock.now_instant().saturating_duration_since(start);
                            if elapsed < timeout_dur {
                                clock.advance(timeout_dur.saturating_sub(elapsed));
                            }
                        }
                        failure_reason = Some(reason);
                        break;
                    }
                    Err((false, reason)) => {
                        let elapsed = match (&self.clock, start_instant) {
                            (Some(clock), Some(start)) => {
                                clock.now_instant().saturating_duration_since(start)
                            }
                            _ => Duration::from_millis(virtual_elapsed_ms),
                        };
                        if elapsed >= timeout_dur {
                            failure_reason = Some(format!(
                                "{reason} (acquire_timeout_ms={})",
                                item.acquire_timeout_ms
                            ));
                            break;
                        }
                        let remaining_ms =
                            u64::try_from(timeout_dur.saturating_sub(elapsed).as_millis())
                                .unwrap_or(u64::MAX)
                                .max(1);
                        let advance_ms = step_ms.min(remaining_ms);
                        let waiter_guard = BatchWaiterGuard::enter(&self.table);
                        tokio::task::yield_now().await;
                        drop(waiter_guard);
                        if let (Some(clock), Some(start)) = (&self.clock, start_instant) {
                            let post_elapsed = clock.now_instant().saturating_duration_since(start);
                            let target_elapsed =
                                elapsed.saturating_add(Duration::from_millis(advance_ms));
                            if post_elapsed < target_elapsed {
                                clock.advance(target_elapsed.saturating_sub(post_elapsed));
                            }
                        } else {
                            virtual_elapsed_ms = virtual_elapsed_ms.saturating_add(advance_ms);
                        }
                    }
                }
            }

            if let Some(g) = acquired_guard {
                guards.push(g);
            } else {
                let reason = failure_reason.unwrap_or_else(|| "lock timeout".to_string());
                failed_locks.push((item.key, reason));
                if request.all_or_nothing {
                    guards.clear();
                    return BatchLockResult {
                        all_acquired: false,
                        successful_locks: Vec::new(),
                        failed_locks,
                        self_deadlocked,
                        coalesced_count,
                        guards: Vec::new(),
                    };
                }
            }
        }

        let successful_locks = guards.iter().map(|g| g.key().to_string()).collect();
        BatchLockResult {
            all_acquired: failed_locks.is_empty(),
            successful_locks,
            failed_locks,
            self_deadlocked,
            coalesced_count,
            guards,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustfs_dst_runtime::rng::SimRng;

    #[tokio::test]
    async fn confirmations_delayed_past_the_lease_cannot_grant_ownership() {
        use crate::ecstore::SimCluster;
        use crate::topology::TopologyKind;
        use rustfs_dst_runtime::network::LinkFaultProfile;

        for reply_delay_ms in [6, 12] {
            let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 2026);
            cluster.network.set_link_profile(
                "n3",
                "n1",
                LinkFaultProfile {
                    min_delay_ms: reply_delay_ms,
                    max_delay_ms: reply_delay_ms,
                    ..Default::default()
                },
            );
            let client = cluster.lock_client("n1");
            let expired = client.acquire("key", "slow", 10, false).await;
            assert!(
                matches!(expired, Err(LockError::LeaseExpired { .. })),
                "expected the delayed confirmation to exhaust the lease: {expired:?}"
            );

            cluster.network.heal_all();
            assert!(client.acquire("key", "next", 10, false).await.is_ok());
        }
    }

    #[tokio::test]
    async fn lost_reply_cleanup_is_scoped_to_the_original_grant() {
        let svc = NodeLockService::new(SimClock::new());
        let mut request = LockAcquireReq {
            attempt_id: 1,
            owner: "owner".into(),
            resource: "key".into(),
            lease_ms: 10,
            use_wall_clock: false,
        };
        assert!(svc.try_acquire(&request).granted);
        request.attempt_id = 2;
        let replacement = svc.try_acquire(&request);
        let stale = LockReleaseReq {
            attempt_id: 1,
            resource: "key".into(),
            owner: "owner".into(),
        };
        svc.release(&stale);
        assert!(
            svc.confirm_fence(&LockConfirmReq {
                attempt_id: 2,
                resource: "key".into(),
                owner: "owner".into(),
                fence_token: replacement.fence_token
            })
            .is_some()
        );
    }

    #[tokio::test]
    async fn single_node_crash_and_reboot_cannot_cause_quorum_lock_split_brain() {
        let clock = SimClock::new();
        let net = SimNetwork::new(clock.clone(), SimRng::from_seed(42));
        let peers = vec!["n1".to_string(), "n2".to_string(), "n3".to_string()];
        let mut svcs = BTreeMap::new();
        for p in &peers {
            let svc = NodeLockService::new(clock.for_node(p));
            net.register(p.clone(), Arc::new(svc.clone()));
            svcs.insert(p.clone(), svc);
        }

        // Partition n3 so owner-1 acquires quorum lock on {n1, n2}.
        net.isolate_node("n3");
        let c1 = QuorumLockClient::new("n1", peers.clone(), net.clone());
        let lease1 = c1
            .acquire("bucket/obj", "owner-1", 10_000, false)
            .await
            .expect("owner-1 acquires on {n1, n2}");

        // Crash & reboot n2 while healing n3, and isolate n1 so owner-2 talks to {n2, n3}.
        svcs["n2"].clear_on_crash();
        net.heal_all();
        net.isolate_node("n1");

        let c3 = QuorumLockClient::new("n3", peers.clone(), net.clone());
        let split_attempt = c3.acquire("bucket/obj", "owner-2", 10_000, false).await;
        assert!(
            split_attempt.is_err(),
            "rebooted n2 voted before pre-crash lease grace expired: {split_attempt:?}"
        );

        // Once monotonic time advances past the 10s pre-crash lease TTL, owner-2 acquires
        // with a strictly higher epoch-bumped fence token.
        clock.advance(Duration::from_secs(11));
        let lease2 = c3
            .acquire("bucket/obj", "owner-2", 10_000, false)
            .await
            .expect("acquire after grace period");
        assert!(lease2.fence_token > lease1.fence_token);

        // Even if n2 crashes again without holding any lease in RAM, Gray & Cheriton
        // recovery MUST still enforce `max_lease_ttl` and preserve strictly monotonic
        // fence epochs across quorum shifts ({n2, n3} -> {n1, n3})!
        c3.release(&lease2).await;
        net.heal_all();
        svcs["n2"].clear_on_crash();
        // While n2 is in its grace window, {n1, n3} can still acquire and MUST get a
        // fence token strictly greater than `lease2.fence_token` (because n3 confirmed it).
        let lease3 = c1
            .acquire("bucket/obj", "owner-3", 10_000, false)
            .await
            .expect("quorum {n1, n3} succeeds while n2 is in grace");
        assert!(
            lease3.fence_token > lease2.fence_token,
            "fence regressed across quorum shift: {} -> {}",
            lease2.fence_token,
            lease3.fence_token
        );
    }

    #[tokio::test]
    async fn batch_lock_cancelling_across_yield_does_not_leak_waiter_count_or_guards() {
        use std::future::Future;
        use std::pin::pin;
        use std::task::{Context, Poll, Waker};

        let mgr = SimBatchLockManager::new(16);
        let mut req1 = BatchLockRequest::new("holder");
        req1.add_exclusive("k-busy");
        let held = mgr.acquire_locks_batch(req1).await;
        assert!(held.all_acquired);
        assert_eq!(mgr.current_lock_counts(), (1, 0));

        // Put `k-free` on an earlier shard or lexicographically before `k-busy` if same shard,
        // or test both single-key waiter and multi-key partial-acquisition rollback on drop.
        let mut req2 = BatchLockRequest::new("waiter");
        req2.add_exclusive("k-busy");
        {
            let mut fut = pin!(mgr.acquire_locks_batch(req2));
            let mut cx = Context::from_waker(Waker::noop());
            let poll = fut.as_mut().poll(&mut cx);
            assert!(
                matches!(poll, Poll::Pending),
                "expected waiter to suspend on yield_now().await"
            );
            assert_eq!(
                mgr.current_lock_counts(),
                (1, 1),
                "waiter_count must reflect active suspended waiter"
            );
            // Dropping `fut` here simulates task cancellation / tokio::select! drop.
        }
        assert_eq!(
            mgr.current_lock_counts(),
            (1, 0),
            "dropping suspended acquire_locks_batch must decrement waiter_count via RAII guard"
        );

        // Also verify multi-key partial acquisition + wait cancellation rolls back both guard and waiter.
        let mut req3 = BatchLockRequest::new("waiter-multi");
        req3.add_exclusive("k-free-1");
        req3.add_exclusive("k-free-2");
        req3.add_exclusive("k-busy");
        {
            let mut fut = pin!(mgr.acquire_locks_batch(req3));
            let mut cx = Context::from_waker(Waker::noop());
            let poll = fut.as_mut().poll(&mut cx);
            assert!(matches!(poll, Poll::Pending));
            assert_eq!(mgr.current_lock_counts().1, 1);
        }
        assert_eq!(
            mgr.current_lock_counts(),
            (1, 0),
            "cancelling mid-batch must release earlier acquired guards AND decrement waiter_count"
        );
        drop(held);
        assert_eq!(mgr.current_lock_counts(), (0, 0));
    }

    #[tokio::test]
    async fn batch_lock_enforces_acquire_timeout_ms() {
        // 1. `acquire_timeout_ms = 0` fails immediately without waiting.
        let mgr_no_clock = SimBatchLockManager::new(16);
        let mut holder_req = BatchLockRequest::new("holder");
        holder_req.add_exclusive("k-tmo");
        let held = mgr_no_clock.acquire_locks_batch(holder_req).await;
        assert!(held.all_acquired);

        let mut zero_tmo = BatchLockRequest::new("fast-fail");
        zero_tmo.requests.push(BatchLockItem {
            key: "k-tmo".into(),
            owner: "fast-fail".into(),
            mode: BatchLockMode::Exclusive,
            priority: 0,
            acquire_timeout_ms: 0,
            lock_timeout_ms: DEFAULT_MAX_LEASE_TTL_MS,
        });
        let res_zero = mgr_no_clock.acquire_locks_batch(zero_tmo).await;
        assert!(!res_zero.all_acquired);
        assert!(!res_zero.self_deadlocked);
        assert_eq!(mgr_no_clock.current_lock_counts(), (1, 0));

        // 2. Contention resolves after 4 yields: short timeout (10ms) fails, longer timeout (100ms) succeeds!
        let mgr_race = Arc::new(SimBatchLockManager::new(16));
        let mut r_hold = BatchLockRequest::new("holder");
        r_hold.add_exclusive("k-race");
        let held_race = mgr_race.acquire_locks_batch(r_hold).await;
        assert!(held_race.all_acquired);

        let mgr_releaser = Arc::clone(&mgr_race);
        let releaser = tokio::spawn(async move {
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
            drop(held_race);
            let _ = mgr_releaser;
        });

        let mut short_req = BatchLockRequest::new("short");
        short_req.requests.push(BatchLockItem {
            key: "k-race".into(),
            owner: "short".into(),
            mode: BatchLockMode::Exclusive,
            priority: 0,
            acquire_timeout_ms: 10,
            lock_timeout_ms: DEFAULT_MAX_LEASE_TTL_MS,
        });
        let mut long_req = BatchLockRequest::new("long");
        long_req.requests.push(BatchLockItem {
            key: "k-race".into(),
            owner: "long".into(),
            mode: BatchLockMode::Exclusive,
            priority: 0,
            acquire_timeout_ms: 100,
            lock_timeout_ms: DEFAULT_MAX_LEASE_TTL_MS,
        });

        let (short_res, long_res, _) = tokio::join!(
            mgr_race.acquire_locks_batch(short_req),
            mgr_race.acquire_locks_batch(long_req),
            releaser
        );
        assert!(
            !short_res.all_acquired,
            "10ms timeout should expire before holder releases after 4 yields"
        );
        assert!(
            long_res.all_acquired,
            "100ms timeout should outlast 4 yields and acquire once holder releases"
        );
        drop(long_res);
        assert_eq!(mgr_race.current_lock_counts(), (0, 0));

        // 3. With SimClock: clock advances by exact `acquire_timeout_ms` on contention timeout.
        let clock = SimClock::new();
        let mgr_clock = SimBatchLockManager::with_clock(16, clock.clone());
        let mut clk_hold = BatchLockRequest::new("holder");
        clk_hold.add_exclusive("k-clk");
        let held_clk = mgr_clock.acquire_locks_batch(clk_hold).await;
        assert!(held_clk.all_acquired);

        let t0 = clock.now_instant();
        let mut clk_wait = BatchLockRequest::new("waiter");
        clk_wait.requests.push(BatchLockItem {
            key: "k-clk".into(),
            owner: "waiter".into(),
            mode: BatchLockMode::Exclusive,
            priority: 0,
            acquire_timeout_ms: 35,
            lock_timeout_ms: DEFAULT_MAX_LEASE_TTL_MS,
        });
        let clk_res = mgr_clock.acquire_locks_batch(clk_wait).await;
        assert!(!clk_res.all_acquired);
        assert_eq!(
            clock.now_instant().saturating_duration_since(t0),
            Duration::from_millis(35)
        );
        assert_eq!(mgr_clock.current_lock_counts(), (1, 0));
        drop(held_clk);
    }
}
