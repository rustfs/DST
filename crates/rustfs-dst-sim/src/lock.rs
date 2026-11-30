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

use rustfs_dst_runtime::clock::{Clock, SimClock, SimInstant};
use rustfs_dst_runtime::network::{NetError, Network, RpcFrame, RpcHandler, SimNetwork};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;

pub const METHOD_LOCK_ACQUIRE: &str = "rustfs.lock.Acquire";
pub const METHOD_LOCK_CONFIRM_FENCE: &str = "rustfs.lock.ConfirmFence";
pub(crate) const METHOD_LOCK_CANCEL_GRANT: &str = "rustfs.lock.CancelGrant";
pub const METHOD_LOCK_RELEASE: &str = "rustfs.lock.Release";

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum LockError {
    #[error("quorum not reached for lock on {resource}: got {granted}, need {quorum}")]
    QuorumNotReached {
        resource: String,
        granted: usize,
        quorum: usize,
    },
    #[error("lease validity window elapsed while acquiring {resource}")]
    LeaseExpired { resource: String },
    #[error("lock contention on {resource}")]
    Contended { resource: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LockAcquireReq {
    pub resource: String,
    pub owner: String,
    pub lease_ms: u64,
    /// When `true`, uses wall-clock time (vulnerable to clock skew — used in negative tests).
    /// Production RustFS lock leases should always use monotonic instants (`false`).
    pub use_wall_clock: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LockAcquireResp {
    pub granted: bool,
    pub fence_token: u64,
}

#[derive(Serialize, Deserialize)]
struct LockConfirmFenceReq {
    resource: String,
    owner: String,
    grant_token: u64,
    fence_token: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LockReleaseReq {
    pub resource: String,
    pub owner: String,
    pub fence_token: u64,
}

#[derive(Clone, Debug)]
struct LeaseEntry {
    owner: String,
    grant_token: u64,
    fence_token: Option<u64>,
    expires_monotonic: SimInstant,
    expires_wall_ms: i64,
    use_wall_clock: bool,
}

/// Per-node lock table participating in distributed quorum locking.
#[derive(Clone, Debug)]
pub struct NodeLockService {
    clock: SimClock,
    leases: Arc<Mutex<BTreeMap<String, LeaseEntry>>>,
    next_fence: Arc<Mutex<u64>>,
    /// Monotonic lease-recovery grace deadline set after node crash/reboot so a
    /// rebooted node cannot vote for conflicting quorum locks before any pre-crash
    /// lease TTL has expired (`Gray & Cheriton` crash-safe lease rule).
    recovery_grace_until: Arc<Mutex<SimInstant>>,
}

impl NodeLockService {
    pub fn new(clock: SimClock) -> Self {
        Self {
            clock,
            leases: Arc::new(Mutex::new(BTreeMap::new())),
            next_fence: Arc::new(Mutex::new(1)),
            recovery_grace_until: Arc::new(Mutex::new(SimInstant::ZERO)),
        }
    }

    pub fn try_acquire(&self, req: &LockAcquireReq) -> LockAcquireResp {
        let now_mono = self.clock.now_instant();
        let now_wall = self.clock.now_unix_ms();
        if !req.use_wall_clock && now_mono < *self.recovery_grace_until.lock().unwrap() {
            return LockAcquireResp {
                granted: false,
                fence_token: 0,
            };
        }
        let mut table = self.leases.lock().expect("NodeLockService lock poisoned");
        let expired = match table.get(&req.resource) {
            None => true,
            Some(existing) if existing.owner == req.owner => true,
            Some(existing) => {
                if existing.use_wall_clock {
                    now_wall >= existing.expires_wall_ms
                } else {
                    now_mono >= existing.expires_monotonic
                }
            }
        };
        if !expired {
            return LockAcquireResp {
                granted: false,
                fence_token: 0,
            };
        }

        let mut fence = self.next_fence.lock().expect("fence counter poisoned");
        let token = *fence;
        let Some(next) = token.checked_add(1) else {
            return LockAcquireResp {
                granted: false,
                fence_token: 0,
            };
        };
        *fence = next;

        table.insert(
            req.resource.clone(),
            LeaseEntry {
                owner: req.owner.clone(),
                grant_token: token,
                fence_token: None,
                expires_monotonic: now_mono.saturating_add(Duration::from_millis(req.lease_ms)),
                expires_wall_ms: now_wall
                    .saturating_add(i64::try_from(req.lease_ms).unwrap_or(i64::MAX)),
                use_wall_clock: req.use_wall_clock,
            },
        );
        LockAcquireResp {
            granted: true,
            fence_token: token,
        }
    }

    fn confirm_fence(&self, req: &LockConfirmFenceReq) -> bool {
        let Some(next) = req.fence_token.checked_add(1) else {
            return false;
        };
        let mut table = self.leases.lock().expect("NodeLockService lock poisoned");
        let Some(lease) = table.get_mut(&req.resource) else {
            return false;
        };
        let expired = if lease.use_wall_clock {
            self.clock.now_unix_ms() >= lease.expires_wall_ms
        } else {
            self.clock.now_instant() >= lease.expires_monotonic
        };
        if expired
            || lease.owner != req.owner
            || lease.grant_token != req.grant_token
            || lease
                .fence_token
                .is_some_and(|token| token != req.fence_token)
            || req.fence_token < req.grant_token
        {
            return false;
        }
        let mut fence = self.next_fence.lock().expect("fence counter poisoned");
        *fence = (*fence).max(next);
        lease.fence_token = Some(req.fence_token);
        true
    }

    pub fn release(&self, req: &LockReleaseReq) {
        let mut table = self.leases.lock().expect("NodeLockService lock poisoned");
        if let Some(existing) = table.get(&req.resource)
            && existing.owner == req.owner
            && existing.fence_token == Some(req.fence_token)
        {
            table.remove(&req.resource);
        }
    }

    fn cancel_grant(&self, req: &LockReleaseReq) {
        let mut table = self.leases.lock().expect("NodeLockService lock poisoned");
        if let Some(existing) = table.get(&req.resource)
            && existing.owner == req.owner
            && existing.grant_token == req.fence_token
        {
            table.remove(&req.resource);
        }
    }

    /// Clear volatile in-memory leases on simulated node crash/restart while
    /// arming a lease-recovery grace barrier covering any unexpired pre-crash
    /// leases and bumping the fencing epoch.
    pub fn clear_on_crash(&self) {
        let mut table = self.leases.lock().expect("NodeLockService lock poisoned");
        let max_expiry = table
            .values()
            .map(|e| e.expires_monotonic)
            .max()
            .unwrap_or(SimInstant::ZERO);
        table.clear();
        drop(table);

        let mut grace = self
            .recovery_grace_until
            .lock()
            .expect("grace lock poisoned");
        if max_expiry > *grace {
            *grace = max_expiry;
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
            METHOD_LOCK_CONFIRM_FENCE => {
                let req: LockConfirmFenceReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                let payload = serde_json::to_vec(&self.confirm_fence(&req))
                    .map_err(|e| NetError::Io(e.to_string()))?;
                Ok(RpcFrame::new(METHOD_LOCK_CONFIRM_FENCE, payload))
            }
            METHOD_LOCK_RELEASE | METHOD_LOCK_CANCEL_GRANT => {
                let req: LockReleaseReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                if request.method == METHOD_LOCK_CANCEL_GRANT {
                    self.cancel_grant(&req);
                } else {
                    self.release(&req);
                }
                Ok(RpcFrame::new(request.method, Vec::new()))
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
        // Any grant starts after the first request. Budget the exchange against
        // the fastest possible voter, including time spent on replies and cleanup.
        let clock = self.network.clock();
        let valid_until = clock.earliest_monotonic_expiry(Duration::from_millis(lease_ms));
        let req = LockAcquireReq {
            resource: resource.to_string(),
            owner: owner.to_string(),
            lease_ms,
            use_wall_clock,
        };
        let payload = serde_json::to_vec(&req).expect("serialize LockAcquireReq");
        let mut grants = Vec::new();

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
            if let Ok(resp_frame) = res
                && let Ok(resp) = serde_json::from_slice::<LockAcquireResp>(&resp_frame.payload)
                && resp.granted
            {
                grants.push((peer, resp.fence_token));
            }
        }

        let fence_token = grants
            .iter()
            .map(|(_, token)| *token)
            .max()
            .unwrap_or_default();
        let mut confirmed = Vec::new();
        if grants.len() >= self.quorum {
            // Record the chosen token on a quorum. Any future quorum intersects
            // at least one voter that will issue a strictly greater grant token.
            for (peer, grant_token) in &grants {
                let confirm = LockConfirmFenceReq {
                    resource: resource.to_string(),
                    owner: owner.to_string(),
                    grant_token: *grant_token,
                    fence_token,
                };
                let payload = serde_json::to_vec(&confirm).expect("serialize LockConfirmFenceReq");
                if let Ok(response) = self
                    .network
                    .call(
                        &self.caller_node,
                        peer,
                        RpcFrame::new(METHOD_LOCK_CONFIRM_FENCE, payload),
                    )
                    .await
                    && serde_json::from_slice::<bool>(&response.payload)
                        .is_ok_and(|accepted| accepted)
                {
                    confirmed.push(peer.clone());
                }
            }
        }

        let succeeded = confirmed.len() >= self.quorum;
        // The voter-local grant token identifies this attempt even when its
        // confirmation was applied remotely and the acknowledgement was lost.
        for (peer, grant_token) in &grants {
            if !succeeded || !confirmed.contains(peer) {
                self.end_lease(
                    peer,
                    resource,
                    owner,
                    *grant_token,
                    METHOD_LOCK_CANCEL_GRANT,
                )
                .await;
            }
        }
        if succeeded {
            if clock.global_instant() >= valid_until {
                for (peer, grant_token) in &grants {
                    if confirmed.contains(peer) {
                        self.end_lease(
                            peer,
                            resource,
                            owner,
                            *grant_token,
                            METHOD_LOCK_CANCEL_GRANT,
                        )
                        .await;
                    }
                }
                return Err(LockError::LeaseExpired {
                    resource: resource.to_string(),
                });
            }
            return Ok(DistributedLease {
                resource: resource.to_string(),
                owner: owner.to_string(),
                fence_token,
                granted_on: confirmed,
            });
        }
        Err(LockError::QuorumNotReached {
            resource: resource.to_string(),
            granted: if grants.len() < self.quorum {
                grants.len()
            } else {
                confirmed.len()
            },
            quorum: self.quorum,
        })
    }

    async fn end_lease(
        &self,
        peer: &str,
        resource: &str,
        owner: &str,
        fence_token: u64,
        method: &str,
    ) {
        let release = LockReleaseReq {
            resource: resource.to_string(),
            owner: owner.to_string(),
            fence_token,
        };
        let payload = serde_json::to_vec(&release).expect("serialize LockReleaseReq");
        let _ = self
            .network
            .call(&self.caller_node, peer, RpcFrame::new(method, payload))
            .await;
    }

    pub async fn release(&self, lease: &DistributedLease) {
        for peer in &lease.granted_on {
            self.end_lease(
                peer,
                &lease.resource,
                &lease.owner,
                lease.fence_token,
                METHOD_LOCK_RELEASE,
            )
            .await;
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

        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 2026);
        cluster.network.set_link_profile(
            "n3",
            "n1",
            LinkFaultProfile {
                min_delay_ms: 6,
                max_delay_ms: 6,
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

    #[tokio::test]
    async fn failed_quorum_acquisition_cancels_the_tentative_grant() {
        use crate::ecstore::SimCluster;
        use crate::topology::TopologyKind;

        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 2026);
        cluster.network.isolate_node("n1");
        let client = cluster.lock_client("n1");
        assert!(
            client
                .acquire("bucket/key", "failed", 5_000, false)
                .await
                .is_err()
        );

        cluster.network.heal_all();
        cluster.network.isolate_node("n3");
        let lease = client
            .acquire("bucket/key", "next", 5_000, false)
            .await
            .unwrap();
        assert_eq!(lease.granted_on, ["n1", "n2"]);
    }

    #[tokio::test]
    async fn fencing_token_increases_when_the_node_with_the_highest_counter_leaves() {
        use crate::ecstore::SimCluster;
        use crate::topology::TopologyKind;

        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 2026);
        cluster.crash_node("n1");
        cluster.restart_node("n1");
        cluster.network.isolate_node("n3");
        let first = cluster.lock_client("n1");
        let lease1 = first
            .acquire("bucket/key", "first", 5_000, false)
            .await
            .unwrap();
        assert_eq!(lease1.granted_on, ["n1", "n2"]);
        first.release(&lease1).await;

        cluster.network.heal_all();
        cluster.network.isolate_node("n1");
        let second = cluster.lock_client("n2");
        let lease2 = second
            .acquire("bucket/key", "second", 5_000, false)
            .await
            .unwrap();
        assert_eq!(lease2.granted_on, ["n2", "n3"]);
        assert!(lease2.fence_token > lease1.fence_token);
    }

    #[tokio::test]
    async fn releasing_an_old_lease_does_not_release_its_owner_replacement() {
        use crate::ecstore::SimCluster;
        use crate::topology::TopologyKind;

        let cluster = SimCluster::new(TopologyKind::FourByTwo.spec(), 2027);
        cluster.crash_node("n1");
        cluster.restart_node("n1");
        cluster.network.isolate_node("n4");
        let first_client = cluster.lock_client("n1");
        let first = first_client
            .acquire("bucket/key", "owner", 5_000, false)
            .await
            .unwrap();
        assert_eq!(first.granted_on, ["n1", "n2", "n3"]);

        cluster.network.heal_all();
        cluster.network.isolate_node("n1");
        let second_client = cluster.lock_client("n2");
        let second = second_client
            .acquire("bucket/key", "owner", 5_000, false)
            .await
            .unwrap();
        assert_eq!(second.granted_on, ["n2", "n3", "n4"]);

        cluster.network.heal_all();
        first_client.release(&first).await;
        assert!(
            second_client
                .acquire("bucket/key", "contender", 5_000, false)
                .await
                .is_err()
        );
        second_client.release(&second).await;
        assert!(
            second_client
                .acquire("bucket/key", "contender", 5_000, false)
                .await
                .is_ok()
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
    }
}
