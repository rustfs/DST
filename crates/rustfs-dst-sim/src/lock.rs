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
//! Models RustFS's `crates/lock` quorum acquisition (`WLock` exclusive &
//! `RLock` shared), lease TTL expiration, lease renewal, monotonically
//! increasing fencing tokens (`fence_epoch`), Gray-Cheriton crash-safe
//! recovery grace barriers (without peeking into lost volatile RAM), and
//! rollback cleanup including indeterminate (`ReplyDroppedAfterApply`) peers.

use rustfs_dst_runtime::clock::{Clock, SimClock, SimInstant};
use rustfs_dst_runtime::network::{NetError, Network, RpcFrame, RpcHandler, SimNetwork};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;

pub const METHOD_LOCK_ACQUIRE: &str = "rustfs.lock.Acquire";
pub const METHOD_LOCK_CONFIRM: &str = "rustfs.lock.ConfirmFence";
pub const METHOD_LOCK_CANCEL: &str = "rustfs.lock.Cancel";
pub const METHOD_LOCK_RENEW: &str = "rustfs.lock.Renew";
pub const METHOD_LOCK_RELEASE: &str = "rustfs.lock.Release";

/// Upper bound on lease TTL enforced by [`NodeLockService`] so rebooted nodes
/// can compute a realistic Gray-Cheriton recovery grace barrier (`now + max_lease_ms`)
/// purely from configuration without reading wiped volatile RAM.
pub const DEFAULT_MAX_LEASE_MS: u64 = 10_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum LockMode {
    #[default]
    Exclusive,
    Shared,
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum LockError {
    #[error("quorum not reached for lock on {resource}: got {granted}, need {quorum}")]
    QuorumNotReached {
        resource: String,
        granted: usize,
        quorum: usize,
    },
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
    #[serde(default)]
    pub mode: LockMode,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LockAcquireResp {
    pub lease_ms: u64,
    pub granted: bool,
    pub fence_token: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LockRenewReq {
    pub resource: String,
    pub owner: String,
    pub fence_token: u64,
    pub lease_ms: u64,
    pub use_wall_clock: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LockRenewResp {
    pub lease_ms: u64,
    pub renewed: bool,
    pub fence_token: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LockReleaseReq {
    pub resource: String,
    pub owner: String,
    pub fence_token: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ConfirmReq {
    resource: String,
    owner: String,
    attempt_id: u64,
    fence_token: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CancelReq {
    resource: String,
    owner: String,
    attempt_id: u64,
}

#[derive(Clone, Debug)]
struct LeaseHolder {
    owner: String,
    attempt_id: u64,
    grant_token: u64,
    fence_token: Option<u64>,
    use_wall_clock: bool,
    expires_monotonic: SimInstant,
    expires_wall_ms: i64,
}

#[derive(Clone, Debug)]
enum ResourceLease {
    Exclusive(LeaseHolder),
    Shared(BTreeMap<String, LeaseHolder>),
}

impl ResourceLease {
    fn holder_mut(&mut self, owner: &str) -> Option<&mut LeaseHolder> {
        match self {
            Self::Exclusive(h) if h.owner == owner => Some(h),
            Self::Shared(holders) => holders.get_mut(owner),
            _ => None,
        }
    }
}

/// Per-node lock table participating in distributed quorum locking.
#[derive(Clone, Debug)]
pub struct NodeLockService {
    clock: SimClock,
    max_lease_ms: u64,
    /// Gray-Cheriton recovery grace duration after a crash/reboot. For distributed
    /// multi-node clusters this equals `max_lease_ms` (preventing split-brain with
    /// surviving peers); for single-node standalone (`LocalLocker`) deployments,
    /// all lock holders die with the sole process so recovery grace is `0`.
    recovery_grace_ms: u64,
    leases: Arc<Mutex<BTreeMap<String, ResourceLease>>>,
    /// Durable fencing epoch counter (persisted across reboots via boot-epoch bump).
    next_fence: Arc<Mutex<u64>>,
    /// Monotonic lease-recovery grace deadline set after node crash/reboot to
    /// `now_mono + recovery_grace_ms` (`Gray & Cheriton` crash-safe lease rule).
    recovery_grace_until: Arc<Mutex<SimInstant>>,
}

impl NodeLockService {
    pub fn new(clock: SimClock) -> Self {
        Self::with_max_lease_ms(clock, DEFAULT_MAX_LEASE_MS)
    }

    /// Single-node standalone (`LocalLocker`) mode: all lock holders live in the
    /// sole node process and die on reboot, so `clear_on_crash` bumps the durable
    /// fencing epoch without blocking local recovery behind a remote-peer grace barrier.
    pub fn new_local(clock: SimClock) -> Self {
        Self {
            clock,
            max_lease_ms: DEFAULT_MAX_LEASE_MS,
            recovery_grace_ms: 0,
            leases: Arc::new(Mutex::new(BTreeMap::new())),
            next_fence: Arc::new(Mutex::new(1)),
            recovery_grace_until: Arc::new(Mutex::new(SimInstant::ZERO)),
        }
    }

    pub fn with_max_lease_ms(clock: SimClock, max_lease_ms: u64) -> Self {
        Self {
            clock,
            max_lease_ms,
            recovery_grace_ms: max_lease_ms,
            leases: Arc::new(Mutex::new(BTreeMap::new())),
            next_fence: Arc::new(Mutex::new(1)),
            recovery_grace_until: Arc::new(Mutex::new(SimInstant::ZERO)),
        }
    }

    fn is_holder_expired(&self, h: &LeaseHolder) -> bool {
        if h.use_wall_clock {
            self.clock.now_unix_ms() >= h.expires_wall_ms
        } else {
            self.clock.now_instant() >= h.expires_monotonic
        }
    }

    pub fn try_acquire(&self, req: &LockAcquireReq) -> LockAcquireResp {
        let now_mono = self.clock.now_instant();
        let now_wall = self.clock.now_unix_ms();
        let clamped_lease_ms = req.lease_ms.min(self.max_lease_ms);

        let denied = LockAcquireResp {
            granted: false,
            fence_token: 0,
            lease_ms: 0,
        };
        if clamped_lease_ms == 0 || now_mono < *self.recovery_grace_until.lock().unwrap() {
            return denied;
        }
        let mut table = self.leases.lock().expect("NodeLockService lock poisoned");
        let existing = table.entry(req.resource.clone());
        if let std::collections::btree_map::Entry::Occupied(mut entry) = existing {
            match entry.get_mut() {
                ResourceLease::Exclusive(h) if self.is_holder_expired(h) => {
                    entry.remove();
                }
                ResourceLease::Shared(holders) => {
                    holders.retain(|_, h| !self.is_holder_expired(h));
                    if holders.is_empty() {
                        entry.remove();
                    }
                }
                _ => {}
            }
        }

        let prior = match (table.get(&req.resource), req.mode) {
            (None, _) => None,
            (Some(ResourceLease::Exclusive(h)), LockMode::Exclusive) if h.owner == req.owner => {
                Some(h)
            }
            (Some(ResourceLease::Shared(holders)), LockMode::Shared) => holders.get(&req.owner),
            _ => return denied,
        };
        if let Some(h) = prior {
            if h.attempt_id == req.attempt_id {
                return LockAcquireResp {
                    granted: true,
                    fence_token: h.grant_token,
                    lease_ms: clamped_lease_ms,
                };
            }
            if h.attempt_id > req.attempt_id {
                return denied;
            }
        }

        let mut counter = self.next_fence.lock().expect("fence counter poisoned");
        let token = *counter;
        let Some(next) = token.checked_add(1) else {
            return denied;
        };
        *counter = next;
        let holder = LeaseHolder {
            owner: req.owner.clone(),
            attempt_id: req.attempt_id,
            grant_token: token,
            fence_token: None,
            use_wall_clock: req.use_wall_clock,
            expires_monotonic: now_mono.saturating_add(Duration::from_millis(clamped_lease_ms)),
            expires_wall_ms: now_wall
                .saturating_add(i64::try_from(clamped_lease_ms).unwrap_or(i64::MAX)),
        };
        match req.mode {
            LockMode::Exclusive => {
                table.insert(req.resource.clone(), ResourceLease::Exclusive(holder));
            }
            LockMode::Shared => {
                let ResourceLease::Shared(holders) = table
                    .entry(req.resource.clone())
                    .or_insert_with(|| ResourceLease::Shared(BTreeMap::new()))
                else {
                    unreachable!("admitted shared grant")
                };
                holders.insert(req.owner.clone(), holder);
            }
        }
        LockAcquireResp {
            granted: true,
            fence_token: token,
            lease_ms: clamped_lease_ms,
        }
    }

    fn confirm(&self, req: &ConfirmReq) -> bool {
        let mut table = self.leases.lock().expect("NodeLockService lock poisoned");
        let Some(h) = table
            .get_mut(&req.resource)
            .and_then(|lease| lease.holder_mut(&req.owner))
        else {
            return false;
        };
        let Some(next) = req.fence_token.checked_add(1) else {
            return false;
        };
        if h.attempt_id != req.attempt_id
            || req.fence_token < h.grant_token
            || h.fence_token.is_some_and(|t| t != req.fence_token)
            || self.is_holder_expired(h)
        {
            return false;
        }
        h.fence_token = Some(req.fence_token);
        let mut counter = self.next_fence.lock().expect("fence counter poisoned");
        *counter = (*counter).max(next);
        true
    }

    pub fn try_renew(&self, req: &LockRenewReq) -> LockRenewResp {
        let now_mono = self.clock.now_instant();
        let now_wall = self.clock.now_unix_ms();
        let clamped_lease_ms = req.lease_ms.min(self.max_lease_ms);

        let mut table = self.leases.lock().expect("NodeLockService lock poisoned");
        if let Some(h) = table
            .get_mut(&req.resource)
            .and_then(|lease| lease.holder_mut(&req.owner))
            && h.fence_token == Some(req.fence_token)
            && h.use_wall_clock == req.use_wall_clock
            && !self.is_holder_expired(h)
            && clamped_lease_ms > 0
        {
            h.expires_monotonic = now_mono.saturating_add(Duration::from_millis(clamped_lease_ms));
            h.expires_wall_ms =
                now_wall.saturating_add(i64::try_from(clamped_lease_ms).unwrap_or(i64::MAX));
            return LockRenewResp {
                renewed: true,
                fence_token: req.fence_token,
                lease_ms: clamped_lease_ms,
            };
        }
        LockRenewResp {
            renewed: false,
            fence_token: 0,
            lease_ms: 0,
        }
    }

    fn remove_holder(
        &self,
        resource: &str,
        owner: &str,
        matches: impl FnOnce(&LeaseHolder) -> bool,
    ) {
        let mut table = self.leases.lock().expect("NodeLockService lock poisoned");
        let Some(lease) = table.get_mut(resource) else {
            return;
        };
        if !lease.holder_mut(owner).is_some_and(|h| matches(h)) {
            return;
        }
        if let ResourceLease::Shared(holders) = lease {
            holders.remove(owner);
            if !holders.is_empty() {
                return;
            }
        }
        table.remove(resource);
    }

    pub fn release(&self, req: &LockReleaseReq) {
        self.remove_holder(&req.resource, &req.owner, |h| {
            h.fence_token == Some(req.fence_token)
        });
    }

    /// Clear volatile in-memory leases on simulated node crash/restart while
    /// arming a realistic Gray-Cheriton lease-recovery grace barrier of
    /// `now_mono + max_lease_ms` (never peeking at lost volatile RAM!) and
    /// advancing the durable boot fencing epoch.
    pub fn clear_on_crash(&self) {
        self.leases
            .lock()
            .expect("NodeLockService lock poisoned")
            .clear();

        if self.recovery_grace_ms > 0 {
            let now_mono = self.clock.now_instant();
            let grace_deadline =
                now_mono.saturating_add(Duration::from_millis(self.recovery_grace_ms));
            let mut grace = self
                .recovery_grace_until
                .lock()
                .expect("grace lock poisoned");
            if grace_deadline > *grace {
                *grace = grace_deadline;
            }
        }
        let mut fence = self.next_fence.lock().expect("fence counter poisoned");
        *fence = fence.saturating_add(1_000);
    }
}

#[async_trait::async_trait]
impl RpcHandler for NodeLockService {
    async fn handle(&self, _from: &str, request: RpcFrame) -> Result<RpcFrame, NetError> {
        match request.method.as_str() {
            METHOD_LOCK_ACQUIRE => {
                let req: LockAcquireReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                let resp = self.try_acquire(&req);
                let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
                Ok(RpcFrame::new(METHOD_LOCK_ACQUIRE, payload))
            }
            METHOD_LOCK_CONFIRM => {
                let req: ConfirmReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                Ok(RpcFrame::new(
                    METHOD_LOCK_CONFIRM,
                    serde_json::to_vec(&self.confirm(&req)).expect("serialize confirmation"),
                ))
            }
            METHOD_LOCK_CANCEL => {
                let req: CancelReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.remove_holder(&req.resource, &req.owner, |h| {
                    h.attempt_id == req.attempt_id
                });
                Ok(RpcFrame::new(METHOD_LOCK_CANCEL, Vec::new()))
            }
            METHOD_LOCK_RENEW => {
                let req: LockRenewReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                let resp = self.try_renew(&req);
                let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
                Ok(RpcFrame::new(METHOD_LOCK_RENEW, payload))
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
    pub resource: String,
    pub owner: String,
    pub fence_token: u64,
    pub mode: LockMode,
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
        self.acquire_with_mode(
            resource,
            owner,
            lease_ms,
            use_wall_clock,
            LockMode::Exclusive,
        )
        .await
    }

    pub async fn acquire_with_mode(
        &self,
        resource: &str,
        owner: &str,
        lease_ms: u64,
        use_wall_clock: bool,
        mode: LockMode,
    ) -> Result<DistributedLease, LockError> {
        let clock = self.network.clock();
        let start = clock.global_instant();
        let attempt_id = self.network.next_request_id();
        let req = LockAcquireReq {
            resource: resource.to_string(),
            owner: owner.to_string(),
            attempt_id,
            lease_ms,
            use_wall_clock,
            mode,
        };
        let replies = self
            .call_peers(&self.lock_peers, METHOD_LOCK_ACQUIRE, &req)
            .await;
        let mut grants = BTreeMap::new();
        let mut uncertain = Vec::new();
        for (peer, reply) in replies {
            match reply {
                Ok(frame) => {
                    if let Ok(vote) = serde_json::from_slice::<LockAcquireResp>(&frame.payload)
                        && vote.granted
                    {
                        grants.insert(peer, vote);
                    }
                }
                Err(
                    NetError::ReplyDroppedAfterApply { .. }
                    | NetError::PacketDropped { .. }
                    | NetError::Timeout { .. },
                ) => uncertain.push(peer),
                Err(_) => {}
            }
        }

        let fence_token = grants.values().map(|g| g.fence_token).max().unwrap_or(0);
        let peers: Vec<_> = grants.keys().cloned().collect();
        let mut confirmed = Vec::new();
        if peers.len() >= self.quorum {
            let req = ConfirmReq {
                resource: resource.to_string(),
                owner: owner.to_string(),
                attempt_id,
                fence_token,
            };
            for (peer, reply) in self.call_peers(&peers, METHOD_LOCK_CONFIRM, &req).await {
                if reply
                    .ok()
                    .and_then(|frame| serde_json::from_slice::<bool>(&frame.payload).ok())
                    == Some(true)
                {
                    confirmed.push(peer);
                }
            }
        }
        let cancel = CancelReq {
            resource: resource.to_string(),
            owner: owner.to_string(),
            attempt_id,
        };
        uncertain.extend(peers.iter().filter(|p| !confirmed.contains(p)).cloned());
        self.call_peers(&uncertain, METHOD_LOCK_CANCEL, &cancel)
            .await;

        let now = clock.global_instant();
        let live: Vec<_> = confirmed
            .iter()
            .filter(|peer| SimClock::earliest_monotonic_expiry(start, grants[*peer].lease_ms) > now)
            .cloned()
            .collect();
        if live.len() >= self.quorum {
            return Ok(DistributedLease {
                resource: resource.to_string(),
                owner: owner.to_string(),
                fence_token,
                mode,
                granted_on: live,
            });
        }
        self.call_peers(&confirmed, METHOD_LOCK_CANCEL, &cancel)
            .await;
        Err(LockError::QuorumNotReached {
            resource: resource.to_string(),
            granted: live.len(),
            quorum: self.quorum,
        })
    }

    async fn call_peers(
        &self,
        peers: &[String],
        method: &str,
        req: &impl Serialize,
    ) -> Vec<(String, Result<RpcFrame, NetError>)> {
        let frame = RpcFrame::new(method, serde_json::to_vec(req).expect("serialize lock RPC"));
        let mut tasks = tokio::task::JoinSet::new();
        for peer in peers.iter().cloned() {
            let net = self.network.clone();
            let caller = self.caller_node.clone();
            let frame = frame.clone();
            tasks.spawn(async move {
                let reply = net.call(&caller, &peer, frame).await;
                (peer, reply)
            });
        }
        let mut replies = tasks.join_all().await;
        replies.sort_by(|a, b| a.0.cmp(&b.0));
        replies
    }

    /// Renew an active lease across quorum peers before its TTL expires.
    pub async fn renew(
        &self,
        lease: &DistributedLease,
        lease_ms: u64,
        use_wall_clock: bool,
    ) -> Result<usize, LockError> {
        let req = LockRenewReq {
            resource: lease.resource.clone(),
            owner: lease.owner.clone(),
            fence_token: lease.fence_token,
            lease_ms,
            use_wall_clock,
        };
        let clock = self.network.clock();
        let start = clock.global_instant();
        let replies = self
            .call_peers(&lease.granted_on, METHOD_LOCK_RENEW, &req)
            .await;
        let now = clock.global_instant();
        let renewed = replies
            .into_iter()
            .filter_map(|(_, reply)| {
                serde_json::from_slice::<LockRenewResp>(&reply.ok()?.payload).ok()
            })
            .filter(|r| {
                r.renewed
                    && r.fence_token == lease.fence_token
                    && SimClock::earliest_monotonic_expiry(start, r.lease_ms) > now
            })
            .count();
        if renewed >= self.quorum {
            Ok(renewed)
        } else {
            Err(LockError::QuorumNotReached {
                resource: lease.resource.clone(),
                granted: renewed,
                quorum: self.quorum,
            })
        }
    }

    pub async fn release(&self, lease: &DistributedLease) {
        let rel = LockReleaseReq {
            resource: lease.resource.clone(),
            owner: lease.owner.clone(),
            fence_token: lease.fence_token,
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

#[cfg(test)]
mod tests {
    use super::*;
    use rustfs_dst_runtime::network::LinkFaultProfile;
    use rustfs_dst_runtime::rng::SimRng;

    #[tokio::test]
    async fn rotating_voters_keep_a_confirmed_fence_across_renewal_and_release() {
        let clock = SimClock::new().with_auto_advance(true);
        let net = SimNetwork::new(clock.clone(), SimRng::from_seed(83));
        let peers: Vec<String> = ["n1", "n2", "n3"].map(str::to_string).into();
        for name in &peers {
            net.register(
                name.clone(),
                Arc::new(NodeLockService::new(clock.for_node(name))),
            );
        }
        let local = QuorumLockClient::new("n1", vec!["n1".to_owned()], net.clone());
        for _ in 0..5 {
            let warmup = local
                .acquire("unrelated", "warmup", 1_000, false)
                .await
                .unwrap();
            local.release(&warmup).await;
        }
        let first_client = QuorumLockClient::new("n1", peers.clone(), net.clone());
        let next_client = QuorumLockClient::new("n3", peers, net.clone());
        net.isolate_node("n3");
        let first = first_client
            .acquire("b/k", "owner", 1_000, false)
            .await
            .unwrap();
        first_client.release(&first).await;
        net.heal_all();
        net.isolate_node("n1");
        let next = next_client
            .acquire("b/k", "owner", 1_000, false)
            .await
            .unwrap();
        assert!(next.fence_token > first.fence_token);
        assert_eq!(next_client.renew(&next, 1_000, false).await.unwrap(), 2);
        net.heal_all();
        assert!(next_client.renew(&first, 1_000, false).await.is_err());
        next_client.release(&first).await;
        assert!(
            next_client
                .acquire("b/k", "other-owner", 1_000, false)
                .await
                .is_err()
        );
        next_client.release(&next).await;
        assert!(
            next_client
                .acquire("b/k", "other-owner", 1_000, false)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn delayed_replies_cannot_return_an_expired_acquisition_or_renewal() {
        let clock = SimClock::new().with_auto_advance(true);
        let net = SimNetwork::new(clock.clone(), SimRng::from_seed(84));
        let peers: Vec<String> = ["n1", "n2", "n3"].map(str::to_string).into();
        for name in &peers {
            net.register(
                name.clone(),
                Arc::new(NodeLockService::new(clock.for_node(name))),
            );
        }
        let client = QuorumLockClient::new("n1", peers, net.clone());
        let lease = client
            .acquire("b/renew", "owner", 1_000, false)
            .await
            .unwrap();
        net.set_link_profile(
            "n3",
            "n1",
            LinkFaultProfile {
                min_delay_ms: 20,
                max_delay_ms: 20,
                ..Default::default()
            },
        );
        assert!(client.acquire("b/new", "owner", 10, false).await.is_err());
        assert!(client.renew(&lease, 10, false).await.is_err());
    }

    #[tokio::test]
    async fn delayed_cancel_cannot_revoke_a_replacement_by_the_same_owner() {
        let clock = SimClock::new();
        let node = NodeLockService::new(clock);
        for mode in [LockMode::Shared, LockMode::Exclusive] {
            let resource = format!("key-{mode:?}");
            for attempt_id in [7, 8] {
                let vote = node.try_acquire(&LockAcquireReq {
                    resource: resource.clone(),
                    owner: "owner".into(),
                    attempt_id,
                    lease_ms: 1_000,
                    use_wall_clock: false,
                    mode,
                });
                assert!(vote.granted);
                let confirmed = ConfirmReq {
                    resource: resource.clone(),
                    owner: "owner".into(),
                    attempt_id,
                    fence_token: vote.fence_token,
                };
                assert!(node.confirm(&confirmed));
                if attempt_id == 8 {
                    let stale = CancelReq {
                        resource: resource.clone(),
                        owner: "owner".into(),
                        attempt_id: 7,
                    };
                    node.handle(
                        "n1",
                        RpcFrame::new(METHOD_LOCK_CANCEL, serde_json::to_vec(&stale).unwrap()),
                    )
                    .await
                    .unwrap();
                    assert!(
                        node.try_renew(&LockRenewReq {
                            resource: resource.clone(),
                            owner: "owner".into(),
                            fence_token: vote.fence_token,
                            lease_ms: 1_000,
                            use_wall_clock: false
                        })
                        .renewed
                    );
                }
            }
        }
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

        // Once monotonic time advances past the 10s max_lease_ms grace period, owner-2 acquires
        // with a strictly higher epoch-bumped fence token.
        clock.advance(Duration::from_secs(11));
        let lease2 = c3
            .acquire("bucket/obj", "owner-2", 10_000, false)
            .await
            .expect("acquire after grace period");
        assert!(lease2.fence_token > lease1.fence_token);
    }

    #[tokio::test]
    async fn shared_rlocks_coexist_and_block_exclusive_wlock_with_renewal() {
        let clock = SimClock::new();
        let net = SimNetwork::new(clock.clone(), SimRng::from_seed(7));
        let peers = vec!["n1".to_string(), "n2".to_string(), "n3".to_string()];
        for p in &peers {
            net.register(p.clone(), Arc::new(NodeLockService::new(clock.for_node(p))));
        }

        let c1 = QuorumLockClient::new("n1", peers.clone(), net.clone());
        let c2 = QuorumLockClient::new("n2", peers.clone(), net.clone());
        let c3 = QuorumLockClient::new("n3", peers.clone(), net.clone());

        let r1 = c1
            .acquire_with_mode("b/k", "reader-1", 5_000, false, LockMode::Shared)
            .await
            .expect("reader-1 shared lock");
        let r2 = c2
            .acquire_with_mode("b/k", "reader-2", 5_000, false, LockMode::Shared)
            .await
            .expect("reader-2 shared lock coexists");
        // Exclusive writer MUST be blocked while shared locks are held!
        assert!(c3.acquire("b/k", "writer-1", 5_000, false).await.is_err());

        // Renew reader-1 at t=4s, advance past original 5s -> reader-1 still blocks writer!
        clock.advance(Duration::from_secs(4));
        assert!(c1.renew(&r1, 5_000, false).await.is_ok());
        c2.release(&r2).await;
        clock.advance(Duration::from_secs(2));
        assert!(c3.acquire("b/k", "writer-1", 5_000, false).await.is_err());

        c1.release(&r1).await;
        let w1 = c3
            .acquire("b/k", "writer-1", 5_000, false)
            .await
            .expect("writer acquires after all readers release");
        assert!(w1.fence_token > r2.fence_token);
    }

    #[tokio::test]
    async fn failed_acquire_rolls_back_reply_dropped_peer_without_leaking_lease() {
        let clock = SimClock::new();
        let net = SimNetwork::new(clock.clone(), SimRng::from_seed(13));
        let peers = vec!["n1".to_string(), "n2".to_string(), "n3".to_string()];
        for p in &peers {
            net.register(p.clone(), Arc::new(NodeLockService::new(clock.for_node(p))));
        }

        // n3 is down; n1->n2 succeeds remotely on n2, but reply is dropped (1 granted on n1 < quorum 2).
        net.set_node_down("n3", true);
        net.set_link_profile(
            "n1",
            "n2",
            LinkFaultProfile {
                post_apply_reply_drop_prob: 1.0,
                ..Default::default()
            },
        );
        let c1 = QuorumLockClient::new("n1", peers.clone(), net.clone());
        assert!(c1.acquire("b/k", "owner-1", 10_000, false).await.is_err());

        // Heal network: rollback MUST have released n2 so owner-2 acquires immediately!
        net.heal_all();
        net.set_node_down("n3", false);
        let c2 = QuorumLockClient::new("n2", peers.clone(), net.clone());
        let lease2 = c2
            .acquire("b/k", "owner-2", 10_000, false)
            .await
            .expect("reply-dropped partial lease was rolled back cleanly");
        assert!(lease2.fence_token >= 1);
    }
}
