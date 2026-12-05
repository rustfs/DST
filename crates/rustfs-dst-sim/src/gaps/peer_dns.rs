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

use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::clock::{Clock, SimClock, SimInstant};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde_json::json;
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::sync::watch;

const LOOKUP_BUDGET: Duration = Duration::from_secs(2);
const PEER_TTL: Duration = Duration::from_secs(30);
const REFRESH_INTERVAL: Duration = Duration::from_secs(15);
const RETRY_INTERVAL: Duration = Duration::from_secs(5);
const ORIGINAL_PEER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const REPLACEMENT_PEER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 11);
const PUBLIC_CLIENT: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 10);

#[derive(Default)]
struct PeerSnapshot {
    first_lookup_done: bool,
    answer: Option<(Ipv4Addr, SimInstant)>,
}

async fn resolve_peers(
    clock: SimClock,
    startup_latency: Duration,
    dns_recovers_at: Duration,
    snapshot: watch::Sender<PeerSnapshot>,
) {
    let mut initial = true;
    loop {
        let (latency, answer) = if initial {
            (startup_latency, ORIGINAL_PEER)
        } else if clock
            .now_instant()
            .saturating_duration_since(SimInstant::ZERO)
            < dns_recovers_at
        {
            (LOOKUP_BUDGET + Duration::from_secs(1), ORIGINAL_PEER)
        } else {
            (Duration::from_millis(40), REPLACEMENT_PEER)
        };
        clock.sleep(latency.min(LOOKUP_BUDGET)).await;
        let succeeded = latency < LOOKUP_BUDGET;
        snapshot.send_modify(|state| {
            state.first_lookup_done = true;
            if succeeded {
                state.answer = Some((answer, clock.now_instant().saturating_add(PEER_TTL)));
            }
        });
        if succeeded && !initial {
            return;
        }
        initial = false;
        clock
            .sleep(if succeeded {
                REFRESH_INTERVAL
            } else {
                RETRY_INTERVAL
            })
            .await;
    }
}

/// Models the DNS startup deadline and connection policy selection (rustfs/rustfs#9811).
/// The scripted DNS task uses virtual time and the listener selects a policy once per connection.
pub(crate) async fn run_peer_dns_bootstrap_scenario(
    seed: u64,
    probes: &ProbeRegistry,
    trace: &mut Vec<String>,
) -> u64 {
    let rng = SimRng::from_seed(seed).fork("peer-dns-bootstrap");
    let startup_latency = Duration::from_millis(200 + (rng.next_u64() % 1_600));
    let dns_recovers_at = Duration::from_millis(40_000 + (rng.next_u64() % 4_000));
    let after_recovery = dns_recovers_at + Duration::from_secs(8);
    let mut operations = 0;

    for startup_latency in [startup_latency, startup_latency + LOOKUP_BUDGET] {
        let clock = SimClock::new();
        let (tx, rx) = watch::channel(PeerSnapshot::default());
        let resolver = tokio::spawn(resolve_peers(
            clock.clone(),
            startup_latency,
            dns_recovers_at,
            tx,
        ));
        let startup_succeeded = startup_latency < LOOKUP_BUDGET;
        let first_completed_at = startup_latency.min(LOOKUP_BUDGET);
        let expires_at = first_completed_at + PEER_TTL;
        let before_expiry = expires_at - Duration::from_millis(1);
        let attempts = [
            (
                if startup_succeeded {
                    "bootstrap_peer"
                } else {
                    "bootstrap_timeout"
                },
                Duration::from_millis(1),
                ORIGINAL_PEER,
                false,
                startup_succeeded,
            ),
            (
                "before_expiry",
                before_expiry,
                ORIGINAL_PEER,
                false,
                startup_succeeded,
            ),
            ("expired_peer", expires_at, ORIGINAL_PEER, false, false),
            (
                "quiet_recovery",
                after_recovery,
                REPLACEMENT_PEER,
                false,
                true,
            ),
            ("removed_peer", after_recovery, ORIGINAL_PEER, false, false),
            ("public_client", after_recovery, PUBLIC_CLIENT, false, false),
            (
                "console_peer",
                after_recovery,
                REPLACEMENT_PEER,
                true,
                false,
            ),
        ];
        let connections = attempts.map(|(name, arrives_at, ip, console, expected_peer)| {
            let clock = clock.clone();
            let mut rx = rx.clone();
            tokio::spawn(async move {
                clock.sleep(arrives_at).await;
                let state = rx
                    .wait_for(|state| state.first_lookup_done)
                    .await
                    .expect("resolver published an initial outcome");
                let accepted_at = clock
                    .now_instant()
                    .saturating_duration_since(SimInstant::ZERO);
                let internode = !console
                    && state
                        .answer
                        .is_some_and(|(peer, expiry)| clock.now_instant() < expiry && ip == peer);
                let expected_at = arrives_at.max(first_completed_at);
                (name, internode, accepted_at, expected_peer, expected_at)
            })
        });

        let finished = clock
            .drive_until(Duration::from_secs(60), || {
                resolver.is_finished() && connections.iter().all(|handle| handle.is_finished())
            })
            .await;
        probes.always(
            "peer_dns.progress",
            finished,
            json!({ "startup_lookup_ms": startup_latency.as_millis() }),
        );
        if !finished {
            resolver.abort();
            for connection in connections {
                connection.abort();
            }
            continue;
        }
        resolver.await.expect("virtual resolver");
        for connection in connections {
            let (name, internode, accepted_at, expected_peer, expected_at) =
                connection.await.expect("virtual connection");
            let probe = format!("peer_dns.{name}");
            let details = json!({
                "startup_lookup_ms": startup_latency.as_millis(),
                "dns_recovers_at_ms": dns_recovers_at.as_millis(),
                "accepted_at_ms": accepted_at.as_millis(),
                "expected_at_ms": expected_at.as_millis(),
                "internode": internode,
                "expected_internode": expected_peer,
            });
            probes.always(
                &probe,
                internode == expected_peer && accepted_at == expected_at,
                details.clone(),
            );
            trace.push(format!("{probe}:{details}"));
            operations += 1;
        }
    }
    operations
}
