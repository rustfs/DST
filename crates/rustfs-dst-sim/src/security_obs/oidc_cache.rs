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

//! A verifier may use its last successful JWKS for strictly less than ten
//! simulated seconds. This is a policy of this fixture, independent of any
//! production cache lifetime. Token claims use wall time; cache age is monotonic.
use super::{JwtToken, OIDC_AUDIENCE, OIDC_ISSUER, refresh_jwks, validate};
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::clock::{Clock, SimClock, SimInstant};
use rustfs_dst_runtime::network::SimNetwork;
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::Serialize;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::Duration;

const MAX_AGE_MS: u64 = 10_000;

struct Verifier {
    node: &'static str,
    clock: SimClock,
    keys: BTreeMap<String, String>,
    valid_until: Option<SimInstant>,
}

impl Verifier {
    async fn refresh(&mut self, net: &SimNetwork) -> bool {
        if !refresh_jwks(net, self.node, &mut self.keys).await {
            return false;
        }
        self.valid_until = Some(
            self.clock
                .now_instant()
                .saturating_add(Duration::from_millis(MAX_AGE_MS)),
        );
        true
    }

    fn accepts(&self, token: &JwtToken) -> bool {
        self.valid_until
            .is_some_and(|expiry| self.clock.now_instant() < expiry)
            && validate(
                token,
                self.clock.now_unix_ms(),
                &self.keys,
                &BTreeSet::new(),
            )
    }
}

#[derive(Clone, Copy)]
enum Action {
    Observe,
    RefreshBoth,
    RotateAndRefreshLeader,
    DisconnectAndRefreshBoth,
    ReconnectAndRefreshFollower,
    RefreshLeader,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct Observation {
    elapsed_ms: u64,
    refresh: [Option<bool>; 2],
    // Rows are the leader then follower; columns are the retired and current token.
    accepts: [[bool; 2]; 2],
}

struct Checkpoint {
    label: &'static str,
    action: Action,
    expected: Observation,
}

fn schedule(rotation_ms: u64) -> [Checkpoint; 10] {
    use Action::*;
    let old = [true, false];
    let new = [false, true];
    let neither = [false, false];
    let idle = [None, None];
    let step = |label, elapsed_ms, action, refresh, accepts| Checkpoint {
        label,
        action,
        expected: Observation {
            elapsed_ms,
            refresh,
            accepts,
        },
    };
    [
        step("cold", 0, Observe, idle, [neither, neither]),
        step("primed", 0, RefreshBoth, [Some(true); 2], [old, old]),
        step(
            "rotated",
            rotation_ms,
            RotateAndRefreshLeader,
            [Some(true), None],
            [new, old],
        ),
        step(
            "offline",
            rotation_ms + 500,
            DisconnectAndRefreshBoth,
            [Some(false); 2],
            [new, old],
        ),
        step(
            "before_follower_expiry",
            MAX_AGE_MS - 1,
            Observe,
            idle,
            [new, old],
        ),
        step("follower_expiry", MAX_AGE_MS, Observe, idle, [new, neither]),
        step(
            "before_leader_expiry",
            MAX_AGE_MS + rotation_ms - 1,
            Observe,
            idle,
            [new, neither],
        ),
        step(
            "leader_expiry",
            MAX_AGE_MS + rotation_ms,
            Observe,
            idle,
            [neither, neither],
        ),
        step(
            "follower_back",
            MAX_AGE_MS + rotation_ms + 500,
            ReconnectAndRefreshFollower,
            [None, Some(true)],
            [neither, new],
        ),
        step(
            "converged",
            MAX_AGE_MS + rotation_ms + 1_000,
            RefreshLeader,
            [Some(true), None],
            [new, new],
        ),
    ]
}

// An absent or extra checkpoint is a failed check, including in a phase with no successes.
fn matches_observations(steps: &[Checkpoint], actual: &[Observation]) -> bool {
    !steps.is_empty() && actual.iter().eq(steps.iter().map(|s| &s.expected))
}

fn record_checks(
    probes: &ProbeRegistry,
    names: [&str; 2],
    steps: &[Checkpoint; 10],
    actual: &[Observation],
) {
    for (id, expected, observed) in [
        (
            "oidc.jwks_verifiers_refresh_independently",
            &steps[..3],
            actual.get(..3),
        ),
        (
            "oidc.jwks_cache_max_staleness_enforced",
            &steps[3..8],
            actual.get(3..8),
        ),
        (
            "oidc.jwks_verifiers_converge_after_outage",
            &steps[8..],
            actual.get(8..),
        ),
    ] {
        probes.always(
            id,
            observed.is_some_and(|rows| matches_observations(expected, rows)),
            json!({"leader": names[0], "follower": names[1], "checkpoints": observed}),
        );
    }
}

pub(super) async fn run(
    clock: &SimClock,
    net: &SimNetwork,
    idp_keys: &Mutex<BTreeMap<String, String>>,
    old: &JwtToken,
    probes: &ProbeRegistry,
    trace: &mut Vec<String>,
    rng: &SimRng,
) -> u64 {
    let mut names = ["sts-a", "sts-b"];
    if rng.gen_bool(0.5) {
        names.swap(0, 1);
    }
    let mut verifiers = names.map(|node| Verifier {
        node,
        clock: clock.for_node(node),
        keys: BTreeMap::new(),
        valid_until: None,
    });
    let new = JwtToken::sign(
        "kid-3",
        "idp-key-material-v3",
        OIDC_ISSUER,
        OIDC_AUDIENCE,
        &old.sub,
        old.nbf_unix_ms,
        old.exp_unix_ms,
        &old.policy,
    );
    // Only the leading node refreshes at rotation. On recovery the follower goes first.
    let steps = schedule(1_000 + rng.gen_range_usize(2_001) as u64);
    let start = clock.now_instant();
    let mut actual = Vec::with_capacity(steps.len());
    let mut operations = 0;
    for step in &steps {
        clock.advance_to(start.saturating_add(Duration::from_millis(step.expected.elapsed_ms)));
        let refresh = match step.action {
            Action::Observe => [None, None],
            Action::RefreshBoth | Action::DisconnectAndRefreshBoth => {
                if matches!(step.action, Action::DisconnectAndRefreshBoth) {
                    net.set_node_down("idp", true);
                }
                [
                    Some(verifiers[0].refresh(net).await),
                    Some(verifiers[1].refresh(net).await),
                ]
            }
            Action::RotateAndRefreshLeader => {
                *idp_keys.lock().unwrap() =
                    BTreeMap::from([(new.kid.clone(), "idp-key-material-v3".to_string())]);
                [Some(verifiers[0].refresh(net).await), None]
            }
            Action::ReconnectAndRefreshFollower => {
                net.set_node_down("idp", false);
                [None, Some(verifiers[1].refresh(net).await)]
            }
            Action::RefreshLeader => [Some(verifiers[0].refresh(net).await), None],
        };
        let observed = Observation {
            elapsed_ms: clock
                .now_instant()
                .saturating_duration_since(start)
                .as_millis() as u64,
            refresh,
            accepts: verifiers
                .each_ref()
                .map(|v| [v.accepts(old), v.accepts(&new)]),
        };
        operations += 4 + refresh.iter().flatten().count() as u64;
        trace.push(format!(
            "oidc_cache {} leader={} {observed:?}",
            step.label, names[0]
        ));
        actual.push(observed);
    }

    record_checks(probes, names, &steps, &actual);
    operations
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_oracle_rejects_shared_state_stale_keys_and_incomplete_recovery() {
        let steps = schedule(2_000);
        let good: Vec<_> = steps.iter().map(|s| s.expected.clone()).collect();
        let passes = |observed: &[Observation]| {
            let probes = ProbeRegistry::new();
            record_checks(&probes, ["sts-a", "sts-b"], &steps, observed);
            let stats = probes.snapshot();
            stats.len() == 3
                && stats
                    .values()
                    .all(|p| p.pass_count == 1 && p.fail_count == 0)
        };
        assert!(passes(&good));
        for (index, node, incorrect) in [
            (2, 1, [false, true]),  // follower incorrectly shares the refreshed cache
            (3, 1, [false, false]), // transient outage discarded a still-usable key
            (5, 1, [true, false]),  // failed refresh extended the retired key's lifetime
            (7, 0, [false, true]),  // current key was accepted at its cache deadline
            (8, 0, [false, true]),  // leader recovered without a successful refresh
            (9, 1, [true, true]),   // retired key survived a successful refresh
        ] {
            let mut bad = good.clone();
            bad[index].accepts[node] = incorrect;
            assert!(!passes(&bad), "checkpoint {}", steps[index].label);
        }
        let mut bad = good.clone();
        bad[3].refresh[0] = Some(true);
        assert!(!passes(&bad));
        assert!(!passes(&[]));
        assert!(!passes(&good[..good.len() - 1]));
        let mut extra = good.clone();
        extra.push(good.last().unwrap().clone());
        assert!(!passes(&extra));
    }
}
