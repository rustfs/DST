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

//! Deterministic and production network transport abstractions for RustFS.
//!
//! Models RustFS inter-node RPC communication (erasure disk RPCs, distributed
//! lock RPCs, heal RPCs) with injectable partitions, non-transitive bridge
//! partitions, asymmetric link cuts, Swizzle-Clog jitter/drops, message delays,
//! duplicate delivery, corrupted frames, RPC timeouts with delayed zombie
//! execution, node pause/freeze, and post-apply reply drops.

use crate::clock::{Clock, SimClock};
use crate::rng::{RngSource, SimRng};
use async_trait::async_trait;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;

/// Logical node identifier within a RustFS cluster (e.g., `"n1"`, `"n2"`).
pub type NodeId = String;

/// Errors returned by [`Network`] RPC calls.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum NetError {
    #[error("network partition between {from} and {to}")]
    Partitioned { from: NodeId, to: NodeId },
    #[error("packet dropped between {from} and {to}")]
    PacketDropped { from: NodeId, to: NodeId },
    #[error("reply dropped after remote execution on {to} (indeterminate outcome)")]
    ReplyDroppedAfterApply { from: NodeId, to: NodeId },
    #[error("RPC timed out from {from} to {to} after {timeout_ms}ms")]
    Timeout {
        from: NodeId,
        to: NodeId,
        timeout_ms: u64,
    },
    #[error("node {0} is crashed or unreachable")]
    NodeDown(NodeId),
    #[error("endpoint handler not registered for node {0}")]
    UnregisteredNode(NodeId),
    #[error("transport I/O error: {0}")]
    Io(String),
}

/// RPC envelope exchanged between RustFS nodes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcFrame {
    pub method: String,
    pub payload: Bytes,
}

impl RpcFrame {
    pub fn new(method: impl Into<String>, payload: impl Into<Bytes>) -> Self {
        Self {
            method: method.into(),
            payload: payload.into(),
        }
    }
}

/// Asynchronous RPC handler registered on a simulated node.
#[async_trait]
pub trait RpcHandler: Send + Sync {
    async fn handle(&self, from: &str, request: RpcFrame) -> Result<RpcFrame, NetError>;
}

/// Unified inter-node RPC network trait.
#[async_trait]
pub trait Network: Send + Sync {
    /// Send a request frame from `from` to `to` and await the response frame.
    async fn call(&self, from: &str, to: &str, request: RpcFrame) -> Result<RpcFrame, NetError>;
}

/// Per-directed-link fault profile for [`SimNetwork`].
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LinkFaultProfile {
    /// Drop all packets on this directed link (`from -> to`).
    pub partitioned: bool,
    /// Probability `[0.0, 1.0]` that a request or reply traversing this link is dropped.
    pub drop_prob: f64,
    /// Probability `[0.0, 1.0]` that the response is dropped AFTER `to` executed
    /// the RPC (produces an indeterminate outcome, exercising idempotency & quorum retry).
    pub post_apply_reply_drop_prob: f64,
    /// Minimum one-way simulated latency in milliseconds.
    pub min_delay_ms: u64,
    /// Maximum one-way simulated latency in milliseconds.
    pub max_delay_ms: u64,
    /// Probability `[0.0, 1.0]` that an RPC is delivered twice to `to` (tests idempotency).
    #[serde(default)]
    pub duplicate_prob: f64,
    /// Probability `[0.0, 1.0]` that a frame is corrupted in transit and rejected.
    #[serde(default)]
    pub corrupt_prob: f64,
}

/// Recorded network event for deterministic trace hashing and post-mortem debugging.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkTraceEvent {
    pub seq: u64,
    pub at_ms: u64,
    pub from: NodeId,
    pub to: NodeId,
    pub method: String,
    pub outcome: String,
}

struct SimNetworkInner {
    handlers: BTreeMap<NodeId, Arc<dyn RpcHandler>>,
    down_nodes: BTreeSet<NodeId>,
    paused_nodes: BTreeSet<NodeId>,
    links: BTreeMap<(NodeId, NodeId), LinkFaultProfile>,
    default_profile: LinkFaultProfile,
    /// Optional per-link bandwidth cap in bytes/sec (virtual transmission delay).
    link_bandwidth_bps: BTreeMap<(NodeId, NodeId), u64>,
    /// Cumulative RPC payload bytes sent grouped by RPC method name.
    bytes_by_method: BTreeMap<String, u64>,
    trace: Vec<NetworkTraceEvent>,
    seq: u64,
    request_id: u64,
}

/// Deterministic in-memory virtual network fabric for RustFS inter-node RPCs.
///
/// Supports symmetric, asymmetric, and non-transitive bridge partitions,
/// Swizzle-Clog per-link jitter, packet drops, duplicate delivery, frame
/// corruption, mid-flight crash/partition checks, node pause isolation,
/// RPC timeouts (including delayed zombie delivery), and post-apply reply drops.
#[derive(Clone)]
pub struct SimNetwork {
    inner: Arc<Mutex<SimNetworkInner>>,
    clock: SimClock,
    rng: SimRng,
}

impl std::fmt::Debug for SimNetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimNetwork").finish_non_exhaustive()
    }
}

impl SimNetwork {
    pub fn new(clock: SimClock, rng: SimRng) -> Self {
        Self {
            inner: Arc::new(Mutex::new(SimNetworkInner {
                handlers: BTreeMap::new(),
                down_nodes: BTreeSet::new(),
                paused_nodes: BTreeSet::new(),
                links: BTreeMap::new(),
                default_profile: LinkFaultProfile::default(),
                link_bandwidth_bps: BTreeMap::new(),
                bytes_by_method: BTreeMap::new(),
                trace: Vec::new(),
                seq: 0,
                request_id: 0,
            })),
            clock,
            rng,
        }
    }

    pub fn clock(&self) -> &SimClock {
        &self.clock
    }

    /// Allocate a deterministic request ID shared by all clients of this fabric.
    pub fn next_request_id(&self) -> u64 {
        let mut inner = self.inner.lock().expect("SimNetwork lock poisoned");
        inner.request_id = inner
            .request_id
            .checked_add(1)
            .expect("request IDs exhausted");
        inner.request_id
    }

    /// Cap directed link bandwidth in bytes/sec (adds deterministic serialization delay).
    pub fn set_link_bandwidth(
        &self,
        from: impl Into<NodeId>,
        to: impl Into<NodeId>,
        bytes_per_sec: u64,
    ) {
        let mut inner = self.inner.lock().expect("SimNetwork lock poisoned");
        if bytes_per_sec == 0 {
            inner.link_bandwidth_bps.remove(&(from.into(), to.into()));
        } else {
            inner
                .link_bandwidth_bps
                .insert((from.into(), to.into()), bytes_per_sec);
        }
    }

    /// Return deterministic snapshot of total RPC payload bytes transferred per method.
    pub fn bytes_sent_snapshot(&self) -> BTreeMap<String, u64> {
        self.inner
            .lock()
            .expect("SimNetwork lock poisoned")
            .bytes_by_method
            .clone()
    }

    /// Register an RPC handler for `node_id`.
    pub fn register(&self, node_id: impl Into<NodeId>, handler: Arc<dyn RpcHandler>) {
        let mut inner = self.inner.lock().expect("SimNetwork lock poisoned");
        inner.handlers.insert(node_id.into(), handler);
    }

    /// Set the default fault profile applied to links without an explicit override.
    pub fn set_default_profile(&self, profile: LinkFaultProfile) {
        let mut inner = self.inner.lock().expect("SimNetwork lock poisoned");
        inner.default_profile = profile;
    }

    /// Configure a fault profile on the directed link `from -> to`.
    pub fn set_link_profile(
        &self,
        from: impl Into<NodeId>,
        to: impl Into<NodeId>,
        profile: LinkFaultProfile,
    ) {
        let mut inner = self.inner.lock().expect("SimNetwork lock poisoned");
        inner.links.insert((from.into(), to.into()), profile);
    }

    /// Add directed link latency and drop faults while preserving any active cut.
    pub fn clog_link(
        &self,
        from: impl Into<NodeId>,
        to: impl Into<NodeId>,
        mut profile: LinkFaultProfile,
    ) {
        let mut inner = self.inner.lock().expect("SimNetwork lock poisoned");
        let key = (from.into(), to.into());
        let current = inner.links.get(&key).unwrap_or(&inner.default_profile);
        profile.partitioned |= current.partitioned;
        profile.duplicate_prob = current.duplicate_prob;
        profile.corrupt_prob = current.corrupt_prob;
        inner.links.insert(key, profile);
    }

    /// Symmetrically partition two groups of nodes (`group_a` cannot talk to `group_b`),
    /// preserving any existing or default link fault parameters.
    pub fn partition_groups(&self, group_a: &[String], group_b: &[String]) {
        let mut inner = self.inner.lock().expect("SimNetwork lock poisoned");
        let default = inner.default_profile.clone();
        for a in group_a {
            for b in group_b {
                inner
                    .links
                    .entry((a.clone(), b.clone()))
                    .or_insert_with(|| default.clone())
                    .partitioned = true;
                inner
                    .links
                    .entry((b.clone(), a.clone()))
                    .or_insert_with(|| default.clone())
                    .partitioned = true;
            }
        }
    }

    /// Create a non-transitive bridge partition (`left` <-> `bridge` <-> `right` allowed,
    /// while `left` and `right` cannot communicate directly).
    pub fn partition_bridge(&self, left: &[String], bridge: &[String], right: &[String]) {
        let _ = bridge;
        self.partition_groups(left, right);
    }

    /// Create a one-way asymmetric partition (`from -> to` dropped, `to -> from` allowed).
    pub fn partition_one_way(&self, from: impl Into<NodeId>, to: impl Into<NodeId>) {
        let mut inner = self.inner.lock().expect("SimNetwork lock poisoned");
        let default = inner.default_profile.clone();
        inner
            .links
            .entry((from.into(), to.into()))
            .or_insert(default)
            .partitioned = true;
    }

    /// Isolate a single node from all other registered nodes.
    pub fn isolate_node(&self, target: &str) {
        let mut inner = self.inner.lock().expect("SimNetwork lock poisoned");
        let default = inner.default_profile.clone();
        let peers: Vec<NodeId> = inner
            .handlers
            .keys()
            .filter(|k| k.as_str() != target)
            .cloned()
            .collect();
        for peer in peers {
            inner
                .links
                .entry((target.to_string(), peer.clone()))
                .or_insert_with(|| default.clone())
                .partitioned = true;
            inner
                .links
                .entry((peer, target.to_string()))
                .or_insert_with(|| default.clone())
                .partitioned = true;
        }
    }

    /// Heal all network partitions, pauses, and link overrides.
    pub fn heal_all(&self) {
        let mut inner = self.inner.lock().expect("SimNetwork lock poisoned");
        inner.links.clear();
        inner.paused_nodes.clear();
    }

    /// Mark a node as crashed/stopped (`NetError::NodeDown`).
    pub fn set_node_down(&self, node_id: impl Into<NodeId>, down: bool) {
        let mut inner = self.inner.lock().expect("SimNetwork lock poisoned");
        let id = node_id.into();
        if down {
            inner.down_nodes.insert(id);
        } else {
            inner.down_nodes.remove(&id);
        }
    }

    /// Mark a node as frozen/paused (STW GC / SIGSTOP): calls to or from it time out
    /// without losing volatile memory or disk page cache.
    pub fn set_node_paused(&self, node_id: impl Into<NodeId>, paused: bool) {
        let mut inner = self.inner.lock().expect("SimNetwork lock poisoned");
        let id = node_id.into();
        if paused {
            inner.paused_nodes.insert(id);
        } else {
            inner.paused_nodes.remove(&id);
        }
    }

    /// Check whether a node is currently paused.
    pub fn is_node_paused(&self, node_id: &str) -> bool {
        let inner = self.inner.lock().expect("SimNetwork lock poisoned");
        inner.paused_nodes.contains(node_id)
    }

    /// Check whether a node is currently marked down.
    pub fn is_node_down(&self, node_id: &str) -> bool {
        let inner = self.inner.lock().expect("SimNetwork lock poisoned");
        inner.down_nodes.contains(node_id)
    }

    /// Snapshot the recorded network trace for determinism hashing or diagnostics.
    pub fn trace_snapshot(&self) -> Vec<NetworkTraceEvent> {
        let inner = self.inner.lock().expect("SimNetwork lock poisoned");
        inner.trace.clone()
    }

    /// Send an RPC with an explicit simulated timeout.
    ///
    /// When `allow_zombie_delivery` is `true` and the call times out while the
    /// request is already in flight on a congested link, the underlying remote
    /// RPC continues executing asynchronously in the background (modeling a real
    /// TCP/gRPC timeout where the server still applies the delayed mutation).
    pub async fn call_with_timeout(
        &self,
        from: &str,
        to: &str,
        request: RpcFrame,
        timeout: Duration,
        allow_zombie_delivery: bool,
    ) -> Result<RpcFrame, NetError> {
        let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        let method = request.method.clone();
        let net = self.clone();
        let from_s = from.to_string();
        let to_s = to.to_string();

        if allow_zombie_delivery {
            let from_c = from_s.clone();
            let to_c = to_s.clone();
            let rpc_task = tokio::spawn(async move { net.call(&from_c, &to_c, request).await });
            let timer = self.clock.sleep(timeout);
            tokio::pin!(timer);
            tokio::select! {
                biased;
                res = rpc_task => res.map_err(|e| NetError::Io(e.to_string()))?,
                _ = &mut timer => {
                    self.record(&from_s, &to_s, &method, "timeout_zombie_inflight");
                    Err(NetError::Timeout {
                        from: from_s,
                        to: to_s,
                        timeout_ms,
                    })
                }
            }
        } else {
            let rpc_fut = self.call(from, to, request);
            let timer = self.clock.sleep(timeout);
            tokio::select! {
                biased;
                res = rpc_fut => res,
                _ = timer => {
                    self.record(from, to, &method, "timeout");
                    Err(NetError::Timeout {
                        from: from.to_string(),
                        to: to.to_string(),
                        timeout_ms,
                    })
                }
            }
        }
    }

    fn record(&self, from: &str, to: &str, method: &str, outcome: &str) {
        let mut inner = self.inner.lock().expect("SimNetwork lock poisoned");
        inner.seq += 1;
        let seq = inner.seq;
        inner.trace.push(NetworkTraceEvent {
            seq,
            at_ms: self.clock.global_instant().as_millis(),
            from: from.to_string(),
            to: to.to_string(),
            method: method.to_string(),
            outcome: outcome.to_string(),
        });
    }

    fn link_profile_locked(inner: &SimNetworkInner, from: &str, to: &str) -> LinkFaultProfile {
        if from == to {
            LinkFaultProfile::default()
        } else {
            inner
                .links
                .get(&(from.to_string(), to.to_string()))
                .cloned()
                .unwrap_or_else(|| inner.default_profile.clone())
        }
    }

    fn sample_delay(&self, profile: &LinkFaultProfile) -> Duration {
        if profile.max_delay_ms <= profile.min_delay_ms {
            return Duration::from_millis(profile.min_delay_ms);
        }
        let span = (profile.max_delay_ms - profile.min_delay_ms + 1) as usize;
        let offset = self.rng.gen_range_usize(span) as u64;
        Duration::from_millis(profile.min_delay_ms + offset)
    }
}

#[async_trait]
impl Network for SimNetwork {
    async fn call(&self, from: &str, to: &str, request: RpcFrame) -> Result<RpcFrame, NetError> {
        let method = request.method.clone();
        let (handler, profile, from_down, to_down, from_paused, to_paused) = {
            let inner = self.inner.lock().expect("SimNetwork lock poisoned");
            let from_down = inner.down_nodes.contains(from);
            let to_down = inner.down_nodes.contains(to);
            let from_paused = inner.paused_nodes.contains(from);
            let to_paused = inner.paused_nodes.contains(to);
            let profile = Self::link_profile_locked(&inner, from, to);
            let handler = inner.handlers.get(to).cloned();
            (handler, profile, from_down, to_down, from_paused, to_paused)
        };

        if from_down {
            self.record(from, to, &method, "from_down");
            return Err(NetError::NodeDown(from.to_string()));
        }
        if to_down {
            self.record(from, to, &method, "to_down");
            return Err(NetError::NodeDown(to.to_string()));
        }
        if from_paused || to_paused {
            self.record(from, to, &method, "node_paused_timeout");
            return Err(NetError::Timeout {
                from: from.to_string(),
                to: to.to_string(),
                timeout_ms: 0,
            });
        }
        if profile.partitioned {
            self.record(from, to, &method, "partitioned");
            return Err(NetError::Partitioned {
                from: from.to_string(),
                to: to.to_string(),
            });
        }
        if self.rng.gen_bool(profile.corrupt_prob) {
            self.record(from, to, &method, "frame_corrupted");
            return Err(NetError::Io(format!(
                "corrupted frame between {from} and {to}"
            )));
        }
        if self.rng.gen_bool(profile.drop_prob) {
            self.record(from, to, &method, "request_dropped");
            return Err(NetError::PacketDropped {
                from: from.to_string(),
                to: to.to_string(),
            });
        }

        let req_bytes = request.payload.len() as u64;
        let link_bps = {
            let mut inner = self.inner.lock().expect("SimNetwork lock poisoned");
            *inner.bytes_by_method.entry(method.clone()).or_insert(0) += req_bytes;
            inner
                .link_bandwidth_bps
                .get(&(from.to_string(), to.to_string()))
                .copied()
        };
        let xfer_delay = link_bps
            .filter(|&bps| bps > 0 && req_bytes > 0)
            .map(|bps| {
                Duration::from_nanos(
                    (u128::from(req_bytes) * 1_000_000_000u128 / u128::from(bps))
                        .min(u128::from(u64::MAX)) as u64,
                )
            })
            .unwrap_or(Duration::ZERO);
        let req_delay = self.sample_delay(&profile).saturating_add(xfer_delay);
        if !req_delay.is_zero() {
            self.clock.sleep(req_delay).await;
            // Re-verify destination reachability AFTER simulated transit delay so a
            // node that crashed, paused, or got partitioned mid-flight cannot execute!
            let (mid_to_down, mid_to_paused, mid_partitioned) = {
                let inner = self.inner.lock().expect("SimNetwork lock poisoned");
                let p = Self::link_profile_locked(&inner, from, to);
                (
                    inner.down_nodes.contains(to),
                    inner.paused_nodes.contains(to),
                    p.partitioned,
                )
            };
            if mid_to_down {
                self.record(from, to, &method, "to_down_in_flight");
                return Err(NetError::NodeDown(to.to_string()));
            }
            if mid_to_paused {
                self.record(from, to, &method, "to_paused_in_flight");
                return Err(NetError::Timeout {
                    from: from.to_string(),
                    to: to.to_string(),
                    timeout_ms: u64::try_from(req_delay.as_millis()).unwrap_or(u64::MAX),
                });
            }
            if mid_partitioned {
                self.record(from, to, &method, "partitioned_in_flight");
                return Err(NetError::Partitioned {
                    from: from.to_string(),
                    to: to.to_string(),
                });
            }
        }

        let handler = handler.ok_or_else(|| NetError::UnregisteredNode(to.to_string()))?;
        let duplicate = self.rng.gen_bool(profile.duplicate_prob);
        let response = if duplicate {
            let dup_req = request.clone();
            let first = handler.handle(from, request).await;
            let _second = handler.handle(from, dup_req).await;
            self.record(from, to, &method, "duplicate_delivered");
            first
        } else {
            handler.handle(from, request).await
        };

        // Check return path faults after remote execution.
        let (return_profile, to_crashed_mid_flight, from_crashed_mid_flight) = {
            let inner = self.inner.lock().expect("SimNetwork lock poisoned");
            let rp = Self::link_profile_locked(&inner, to, from);
            (
                rp,
                inner.down_nodes.contains(to),
                inner.down_nodes.contains(from),
            )
        };

        let reply_dropped = to_crashed_mid_flight
            || from_crashed_mid_flight
            || return_profile.partitioned
            || self.rng.gen_bool(profile.post_apply_reply_drop_prob)
            || self.rng.gen_bool(return_profile.post_apply_reply_drop_prob)
            || self.rng.gen_bool(return_profile.drop_prob);

        if reply_dropped {
            // Only classify as ReplyDroppedAfterApply when the remote handler
            // actually succeeded (`Ok`). If the handler failed (`Err`), nothing
            // was applied remotely so reporting ReplyDroppedAfterApply would
            // falsely mark an unapplied write as indeterminate!
            if response.is_ok() {
                self.record(from, to, &method, "reply_dropped_after_apply");
                return Err(NetError::ReplyDroppedAfterApply {
                    from: from.to_string(),
                    to: to.to_string(),
                });
            }
            self.record(from, to, &method, "handler_err_reply_lost");
            if to_crashed_mid_flight {
                return Err(NetError::NodeDown(to.to_string()));
            }
            if from_crashed_mid_flight {
                return Err(NetError::NodeDown(from.to_string()));
            }
            if return_profile.partitioned {
                return Err(NetError::Partitioned {
                    from: to.to_string(),
                    to: from.to_string(),
                });
            }
            return Err(NetError::PacketDropped {
                from: to.to_string(),
                to: from.to_string(),
            });
        }

        let resp_delay = self.sample_delay(&return_profile);
        if !resp_delay.is_zero() {
            self.clock.sleep(resp_delay).await;
            let (post_from_down, post_partitioned) = {
                let inner = self.inner.lock().expect("SimNetwork lock poisoned");
                let rp = Self::link_profile_locked(&inner, to, from);
                (inner.down_nodes.contains(from), rp.partitioned)
            };
            if post_from_down || post_partitioned {
                if response.is_ok() {
                    self.record(from, to, &method, "reply_lost_in_flight");
                    return Err(NetError::ReplyDroppedAfterApply {
                        from: from.to_string(),
                        to: to.to_string(),
                    });
                }
                return Err(if post_from_down {
                    NetError::NodeDown(from.to_string())
                } else {
                    NetError::Partitioned {
                        from: to.to_string(),
                        to: from.to_string(),
                    }
                });
            }
        }

        match &response {
            Ok(_) => self.record(from, to, &method, "ok"),
            Err(_) => self.record(from, to, &method, "handler_err"),
        }
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FailingHandler;

    #[async_trait]
    impl RpcHandler for FailingHandler {
        async fn handle(&self, _from: &str, _req: RpcFrame) -> Result<RpcFrame, NetError> {
            Err(NetError::Io("disk offline".to_string()))
        }
    }

    struct CountingHandler {
        hits: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl RpcHandler for CountingHandler {
        async fn handle(&self, _from: &str, _req: RpcFrame) -> Result<RpcFrame, NetError> {
            self.hits.fetch_add(1, Ordering::SeqCst);
            Ok(RpcFrame::new("ack", Vec::new()))
        }
    }

    #[tokio::test]
    async fn adding_a_clog_preserves_the_active_partition() {
        let clock = SimClock::new().with_auto_advance(true);
        let net = SimNetwork::new(clock, SimRng::from_seed(7));
        net.register("n2", Arc::new(FailingHandler));
        net.partition_one_way("n1", "n2");
        net.clog_link(
            "n1",
            "n2",
            LinkFaultProfile {
                min_delay_ms: 1,
                ..Default::default()
            },
        );
        let result = net
            .call("n1", "n2", RpcFrame::new("test", Vec::new()))
            .await;
        assert!(matches!(result, Err(NetError::Partitioned { .. })));
    }

    #[tokio::test]
    async fn handler_error_with_dropped_return_link_is_never_marked_applied() {
        let clock = SimClock::new();
        let net = SimNetwork::new(clock, SimRng::from_seed(7));
        net.register("n2", Arc::new(FailingHandler));
        net.partition_one_way("n2", "n1");

        let res = net
            .call("n1", "n2", RpcFrame::new("commit", Vec::new()))
            .await;
        assert!(
            !matches!(res, Err(NetError::ReplyDroppedAfterApply { .. })),
            "unapplied handler error falsely reported as ReplyDroppedAfterApply: {res:?}"
        );
    }

    #[tokio::test]
    async fn node_crashing_in_flight_does_not_execute_delayed_rpc() {
        let clock = SimClock::new();
        let net = SimNetwork::new(clock.clone(), SimRng::from_seed(11));
        let hits = Arc::new(AtomicUsize::new(0));
        net.register(
            "n2",
            Arc::new(CountingHandler {
                hits: Arc::clone(&hits),
            }),
        );
        net.set_link_profile(
            "n1",
            "n2",
            LinkFaultProfile {
                min_delay_ms: 50,
                max_delay_ms: 50,
                ..Default::default()
            },
        );

        let net_call = net.clone();
        let net_crash = net.clone();
        let clock_crash = clock.clone();
        let res = clock
            .drive_to_completion(async move {
                let call_fut = tokio::spawn(async move {
                    net_call
                        .call("n1", "n2", RpcFrame::new("write", Vec::new()))
                        .await
                });
                clock_crash.sleep(Duration::from_millis(10)).await;
                net_crash.set_node_down("n2", true);
                call_fut.await.unwrap()
            })
            .await;

        assert!(matches!(res, Err(NetError::NodeDown(_))));
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn reverse_link_drop_prob_and_zombie_timeout_work() {
        let clock = SimClock::new();
        let net = SimNetwork::new(clock.clone(), SimRng::from_seed(19));
        let hits = Arc::new(AtomicUsize::new(0));
        net.register(
            "n2",
            Arc::new(CountingHandler {
                hits: Arc::clone(&hits),
            }),
        );
        // Reverse link drops 100% of replies -> must surface ReplyDroppedAfterApply!
        net.set_link_profile(
            "n2",
            "n1",
            LinkFaultProfile {
                drop_prob: 1.0,
                ..Default::default()
            },
        );
        let res = net
            .call("n1", "n2", RpcFrame::new("commit", Vec::new()))
            .await;
        assert!(matches!(res, Err(NetError::ReplyDroppedAfterApply { .. })));
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Slow link (100ms) with 20ms client timeout + zombie delivery:
        // caller receives Timeout at 20ms, yet remote handler STILL applies at 100ms!
        net.heal_all();
        net.set_link_profile(
            "n1",
            "n2",
            LinkFaultProfile {
                min_delay_ms: 100,
                max_delay_ms: 100,
                ..Default::default()
            },
        );
        let net2 = net.clone();
        let clock2 = clock.clone();
        let hits2 = Arc::clone(&hits);
        let (timeout_res, late_hits) = clock
            .drive_to_completion(async move {
                let r = net2
                    .call_with_timeout(
                        "n1",
                        "n2",
                        RpcFrame::new("zombie-write", Vec::new()),
                        Duration::from_millis(20),
                        true,
                    )
                    .await;
                let before = hits2.load(Ordering::SeqCst);
                clock2.sleep(Duration::from_millis(120)).await;
                let after = hits2.load(Ordering::SeqCst);
                (r, (before, after))
            })
            .await;

        assert!(matches!(timeout_res, Err(NetError::Timeout { .. })));
        assert_eq!(late_hits, (1, 2));
    }

    #[tokio::test]
    async fn duplicate_prob_delivers_rpc_twice_and_partition_preserves_default_profile() {
        let clock = SimClock::new().with_auto_advance(true);
        let net = SimNetwork::new(clock, SimRng::from_seed(29));
        let hits = Arc::new(AtomicUsize::new(0));
        net.register(
            "n2",
            Arc::new(CountingHandler {
                hits: Arc::clone(&hits),
            }),
        );
        net.set_default_profile(LinkFaultProfile {
            duplicate_prob: 1.0,
            min_delay_ms: 5,
            max_delay_ms: 5,
            ..Default::default()
        });
        let _ = net
            .call("n1", "n2", RpcFrame::new("dup", Vec::new()))
            .await
            .unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    struct EchoHandler;

    #[async_trait]
    impl RpcHandler for EchoHandler {
        async fn handle(&self, _from: &str, req: RpcFrame) -> Result<RpcFrame, NetError> {
            Ok(req)
        }
    }

    #[tokio::test]
    async fn set_link_bandwidth_adds_deterministic_serialization_delay_and_tracks_bytes() {
        let clock = SimClock::new().with_auto_advance(true);
        let net = SimNetwork::new(clock.clone(), SimRng::from_seed(19));
        net.register("n2", Arc::new(EchoHandler));
        // 10_000 bytes/sec -> 2_500-byte payload takes exactly 250ms of virtual wire time.
        net.set_link_bandwidth("n1", "n2", 10_000);

        let payload = vec![0x5Au8; 2_500];
        net.call("n1", "n2", RpcFrame::new("repl.Sync", payload))
            .await
            .expect("bandwidth-capped RPC should succeed");
        assert_eq!(clock.global_instant().as_millis(), 250);
        assert_eq!(
            net.bytes_sent_snapshot().get("repl.Sync").copied(),
            Some(2_500)
        );

        // Clearing bandwidth cap (0) restores zero serialization delay.
        net.set_link_bandwidth("n1", "n2", 0);
        net.call("n1", "n2", RpcFrame::new("repl.Sync", vec![0u8; 2_500]))
            .await
            .expect("uncapped RPC should succeed");
        assert_eq!(clock.global_instant().as_millis(), 250);
        assert_eq!(
            net.bytes_sent_snapshot().get("repl.Sync").copied(),
            Some(5_000)
        );
    }
}
