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

//! Multi-Invariant Consistency, Durability, and Concurrent Linearizability Oracle
//! for RustFS DST.
//!
//! Includes:
//! 1. [`ConsistencyOracle`] — tracks committed, indeterminate, and deleted object
//!    states across the simulation and enforces read-after-write consistency,
//!    bit-exact SHA-256 integrity, crash atomicity, quorum safety, lock mutual
//!    exclusion + strictly monotonic fencing (even across releases), and heal
//!    convergence.
//! 2. [`LinearizabilityChecker`] — Wing-Gong / Porcupine-style exact concurrent
//!    linearizability verifier over overlapping `[invoke_ns, finish_ns]` S3
//!    register histories (`Put`, `Get`, `Delete`, `If-Match`, `If-None-Match`,
//!    and `Indeterminate` outcomes).

use crate::ecstore::{GetResult, ListedObject};
use crate::erasure::sha256_hex;
use rustfs_dst_faults::probe::ProbeRegistry;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

/// Ground-truth version state recorded by the oracle for a single `(bucket, key)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommittedState {
    pub generation: u64,
    pub version_id: String,
    pub is_deleted: bool,
    pub payload_sha256: Option<String>,
}

/// Violation detected by [`ConsistencyOracle`] or [`LinearizabilityChecker`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvariantViolation {
    pub invariant: String,
    pub key: String,
    pub detail: String,
}

/// Multi-invariant verification oracle for RustFS simulation runs.
#[derive(Clone, Debug)]
pub struct ConsistencyOracle {
    /// Latest durably acknowledged state per `bucket/key`.
    acked: BTreeMap<String, CommittedState>,
    /// All payloads (and generations) whose write returned an indeterminate
    /// error (e.g., reply dropped after apply) and may legally become visible.
    indeterminate: BTreeMap<String, Vec<CommittedState>>,
    /// Set of all payload hashes ever submitted for a key (for bit-exactness check).
    ever_written_hashes: BTreeMap<String, BTreeSet<String>>,
    /// Most recent accepted state, or the earliest possible observed delete.
    observed: BTreeMap<String, CommittedState>,
    /// Active lock holder tracking for mutual exclusion verification.
    active_locks: BTreeMap<String, (String, u64)>,
    /// Highest fencing token ever granted per resource (persisted across releases!).
    max_fence_by_resource: BTreeMap<String, u64>,
    /// Accumulated violations.
    violations: Vec<InvariantViolation>,
    /// Probe telemetry registry.
    probes: ProbeRegistry,
}

impl ConsistencyOracle {
    pub fn new(probes: ProbeRegistry) -> Self {
        Self {
            acked: BTreeMap::new(),
            indeterminate: BTreeMap::new(),
            ever_written_hashes: BTreeMap::new(),
            observed: BTreeMap::new(),
            active_locks: BTreeMap::new(),
            max_fence_by_resource: BTreeMap::new(),
            violations: Vec::new(),
            probes,
        }
    }

    pub fn record_submitted_payload(&mut self, full_key: &str, payload: &[u8]) -> String {
        let hash = sha256_hex(payload);
        self.ever_written_hashes
            .entry(full_key.to_string())
            .or_default()
            .insert(hash.clone());
        hash
    }

    pub fn record_acked_put(
        &mut self,
        full_key: &str,
        generation: u64,
        version_id: String,
        payload_sha256: String,
    ) {
        self.verify_acked_generation_monotonic(full_key, generation);
        self.ever_written_hashes
            .entry(full_key.to_string())
            .or_default()
            .insert(payload_sha256.clone());
        let state = CommittedState {
            generation,
            version_id,
            is_deleted: false,
            payload_sha256: Some(payload_sha256),
        };
        self.acked.insert(full_key.to_string(), state);
        self.indeterminate.remove(full_key);
    }

    pub fn record_acked_delete(&mut self, full_key: &str, generation: u64, version_id: String) {
        self.verify_acked_generation_monotonic(full_key, generation);
        let state = CommittedState {
            generation,
            version_id,
            is_deleted: true,
            payload_sha256: None,
        };
        self.acked.insert(full_key.to_string(), state);
        self.indeterminate.remove(full_key);
    }

    fn verify_acked_generation_monotonic(&mut self, full_key: &str, generation: u64) {
        let prev_acked = self.acked.get(full_key).map(|s| s.generation).unwrap_or(0);
        let prev_observed = self
            .observed
            .get(full_key)
            .map(|s| s.generation)
            .unwrap_or(0);
        let floor = prev_acked.max(prev_observed);
        let monotonic = generation > prev_acked && generation >= floor;
        self.probes.always(
            "invariant.acked_generation_monotonic",
            monotonic,
            json!({"key": full_key, "new_gen": generation, "prev_acked": prev_acked, "prev_observed": prev_observed}),
        );
        if !monotonic {
            self.violations.push(InvariantViolation {
                invariant: "generation_regression".to_string(),
                key: full_key.to_string(),
                detail: format!(
                    "acknowledged generation {generation} regressed below prev_acked={prev_acked} / prev_observed={prev_observed}"
                ),
            });
        }
    }

    pub fn record_indeterminate_delete(
        &mut self,
        full_key: &str,
        generation: u64,
        version_id: String,
    ) {
        self.indeterminate
            .entry(full_key.to_string())
            .or_default()
            .push(CommittedState {
                generation,
                version_id,
                is_deleted: true,
                payload_sha256: None,
            });
    }

    pub fn record_indeterminate_put(
        &mut self,
        full_key: &str,
        generation: u64,
        version_id: String,
        payload_sha256: String,
    ) {
        self.ever_written_hashes
            .entry(full_key.to_string())
            .or_default()
            .insert(payload_sha256.clone());
        self.indeterminate
            .entry(full_key.to_string())
            .or_default()
            .push(CommittedState {
                generation,
                version_id,
                is_deleted: false,
                payload_sha256: Some(payload_sha256),
            });
    }

    /// Verify a successful `GetObject` response including its version and checksum.
    pub fn check_get_result(&mut self, full_key: &str, result: &GetResult) {
        let actual_hash = sha256_hex(&result.payload);
        if result.payload_sha256 != actual_hash {
            self.record_violation(
                "bit_exact_integrity",
                full_key,
                format!(
                    "response checksum {} does not match payload digest {actual_hash}",
                    result.payload_sha256
                ),
            );
        }
        self.check_present(
            full_key,
            result.generation,
            Some(&result.version_id),
            &actual_hash,
        );
    }

    /// Verify an observation without a version ID, for callers that only have bytes.
    pub fn check_read_present(&mut self, full_key: &str, generation: u64, payload: &[u8]) {
        self.check_present(full_key, generation, None, &sha256_hex(payload));
    }

    fn check_present(
        &mut self,
        full_key: &str,
        generation: u64,
        version_id: Option<&str>,
        actual_hash: &str,
    ) {
        let hash_valid = self
            .ever_written_hashes
            .get(full_key)
            .is_some_and(|set| set.contains(actual_hash));
        self.probes.always(
            "invariant.bit_exact_integrity",
            hash_valid,
            json!({"key": full_key, "generation": generation, "sha256": actual_hash}),
        );
        if !hash_valid {
            self.violations.push(InvariantViolation {
                invariant: "bit_exact_integrity".to_string(),
                key: full_key.to_string(),
                detail: format!(
                    "read returned unknown/corrupted payload digest {actual_hash} at gen {generation}"
                ),
            });
        }

        let read_state = self
            .possible_states(full_key)
            .find(|state| {
                !state.is_deleted
                    && state.generation == generation
                    && version_id.is_none_or(|id| state.version_id == id)
                    && state.payload_sha256.as_deref() == Some(actual_hash)
            })
            .cloned();
        self.probes.always(
            "invariant.linearizable_read",
            read_state.is_some(),
            json!({
                "key": full_key,
                "read_gen": generation,
                "version_id": version_id,
                "sha256": actual_hash,
            }),
        );
        if let Some(state) = read_state {
            self.observed.insert(full_key.to_string(), state);
        } else {
            self.violations.push(InvariantViolation {
                invariant: "linearizable_read".to_string(),
                key: full_key.to_string(),
                detail: format!(
                    "read gen={generation}, version={version_id:?}, sha256={actual_hash} matches no possible current state"
                ),
            });
        }
    }

    /// Verify a `NotFound` read and remember the earliest deletion that could explain it.
    pub fn check_read_not_found(&mut self, full_key: &str) {
        let possibly_unwritten =
            !self.acked.contains_key(full_key) && !self.observed.contains_key(full_key);
        let deletion = if possibly_unwritten {
            None
        } else {
            self.possible_states(full_key)
                .filter(|state| state.is_deleted)
                .min_by_key(|state| state.generation)
                .cloned()
        };
        let valid = possibly_unwritten || deletion.is_some();
        self.probes.always(
            "invariant.no_lost_acknowledged_write",
            valid,
            json!({"key": full_key, "possible_delete": deletion}),
        );
        if let Some(state) = deletion {
            self.observed.insert(full_key.to_string(), state);
        } else if !valid {
            self.violations.push(InvariantViolation {
                invariant: "no_lost_acknowledged_write".to_string(),
                key: full_key.to_string(),
                detail: "read returned NotFound with no possible current deletion".to_string(),
            });
        }
    }

    fn possible_states<'a>(&'a self, full_key: &str) -> impl Iterator<Item = &'a CommittedState> {
        let acked = self.acked.get(full_key);
        let observed = self.observed.get(full_key);
        acked
            .into_iter()
            .chain(self.indeterminate.get(full_key).into_iter().flatten())
            .filter(move |state| {
                acked.is_none_or(|ack| state.generation > ack.generation || *state == ack)
                    && observed.is_none_or(|previous| {
                        state.generation > previous.generation || *state == previous
                    })
            })
    }

    /// Verify a complete listing after a sequence of acknowledged mutations.
    pub fn check_acked_listing(&mut self, bucket: &str, listed: &[ListedObject]) {
        let prefix = format!("{bucket}/");
        let expected: Vec<_> = self
            .acked
            .iter()
            .filter_map(|(full_key, state)| {
                let key = full_key.strip_prefix(&prefix)?;
                let payload_sha256 = state.payload_sha256.clone()?;
                Some(ListedObject {
                    key: key.to_string(),
                    generation: state.generation,
                    version_id: state.version_id.clone(),
                    payload_sha256,
                })
            })
            .collect();
        self.probes.always(
            "invariant.list_objects_exact_match",
            listed == expected,
            json!({"bucket": bucket, "listed": format!("{listed:?}"), "expected": format!("{expected:?}")}),
        );
        if listed != expected {
            self.violations.push(InvariantViolation {
                invariant: "list_consistency".to_string(),
                key: bucket.to_string(),
                detail: format!("expected {expected:?}, got {listed:?}"),
            });
        }
    }

    /// Record lock acquisition and verify BOTH mutual exclusion AND strictly
    /// monotonic fencing across releases and re-acquisitions.
    pub fn check_lock_acquired(&mut self, resource: &str, owner: &str, fence_token: u64) {
        if let Some((existing_owner, existing_fence)) = self.active_locks.get(resource) {
            let exclusive = existing_owner == owner;
            self.probes.always(
                "invariant.lock_mutual_exclusion",
                exclusive,
                json!({
                    "resource": resource,
                    "existing_owner": existing_owner,
                    "new_owner": owner,
                    "existing_fence": existing_fence,
                    "new_fence": fence_token,
                }),
            );
            if !exclusive {
                self.violations.push(InvariantViolation {
                    invariant: "lock_mutual_exclusion".to_string(),
                    key: resource.to_string(),
                    detail: format!(
                        "split-brain lock: {owner} (fence={fence_token}) overlapped with {existing_owner} (fence={existing_fence})"
                    ),
                });
            }
        } else {
            self.probes.always(
                "invariant.lock_mutual_exclusion",
                true,
                json!({"resource": resource, "owner": owner, "fence": fence_token}),
            );
        }

        // Verify strict monotonic fencing across the entire history of `resource`,
        // including after previous owners released their locks!
        let prev_max = self
            .max_fence_by_resource
            .get(resource)
            .copied()
            .unwrap_or(0);
        let fence_strictly_monotonic = fence_token > prev_max;
        self.probes.always(
            "invariant.lock_monotonic_fencing",
            fence_strictly_monotonic,
            json!({
                "resource": resource,
                "owner": owner,
                "prev_max_fence": prev_max,
                "new_fence": fence_token,
            }),
        );
        if !fence_strictly_monotonic {
            self.violations.push(InvariantViolation {
                invariant: "lock_monotonic_fencing".to_string(),
                key: resource.to_string(),
                detail: format!(
                    "fence token regressed or duplicated for {owner}: new={fence_token} <= prev_max={prev_max}"
                ),
            });
        } else {
            self.max_fence_by_resource
                .insert(resource.to_string(), fence_token);
        }

        self.active_locks
            .insert(resource.to_string(), (owner.to_string(), fence_token));
    }

    pub fn record_lock_released(&mut self, resource: &str, owner: &str) {
        if let Some((existing, _)) = self.active_locks.get(resource)
            && existing == owner
        {
            self.active_locks.remove(resource);
        }
    }

    /// Record a violation explicitly (e.g., from heal convergence check).
    pub fn record_violation(
        &mut self,
        invariant: impl Into<String>,
        key: impl Into<String>,
        detail: impl Into<String>,
    ) {
        let inv = invariant.into();
        let k = key.into();
        let d = detail.into();
        self.probes.always(
            &format!("invariant.{inv}"),
            false,
            json!({"key": k, "detail": d}),
        );
        self.violations.push(InvariantViolation {
            invariant: inv,
            key: k,
            detail: d,
        });
    }

    pub fn acked_keys(&self) -> &BTreeMap<String, CommittedState> {
        &self.acked
    }

    pub fn violations(&self) -> &[InvariantViolation] {
        &self.violations
    }

    pub fn is_valid(&self) -> bool {
        self.violations.is_empty() && self.probes.violations().is_empty()
    }
}

// ---------------------------------------------------------------------------
// Wing-Gong / Porcupine-Style Concurrent Linearizability Checker
// ---------------------------------------------------------------------------

/// Sequential register operation modeled by [`LinearizabilityChecker`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegisterOp {
    Put {
        payload_sha256: String,
    },
    PutIfNoneMatch {
        payload_sha256: String,
    },
    PutIfMatch {
        expected_sha256: String,
        payload_sha256: String,
    },
    Delete,
    Get,
}

/// Observed outcome of a concurrent operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegisterOutcome {
    /// Mutation succeeded cleanly.
    WriteOk,
    /// Conditional write failed precondition (`If-Match` / `If-None-Match`).
    PreconditionFailed,
    /// Mutation definitely failed without taking effect (e.g. lock unavailable / rollback).
    Failed,
    /// Mutation returned an indeterminate error (e.g. reply drop / timeout): it may
    /// linearize at any instant `>= invoke_ns` OR never take effect.
    Indeterminate,
    /// Read returned a live payload digest.
    ReadFound { payload_sha256: String },
    /// Read observed absence / delete marker.
    ReadNotFound,
}

/// Single recorded invocation/completion interval in a concurrent history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryOp {
    pub id: usize,
    pub key: String,
    pub client: String,
    pub invoke_ns: u64,
    pub finish_ns: u64,
    pub op: RegisterOp,
    pub outcome: RegisterOutcome,
}

/// Result returned by [`LinearizabilityChecker::check_all`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinearizabilityVerdict {
    Linearizable {
        /// Per-key valid linearization order (operation IDs).
        witnesses: BTreeMap<String, Vec<usize>>,
    },
    Violation {
        key: String,
        detail: String,
    },
}

/// Exact Wing-Gong / Porcupine-style concurrent linearizability verifier for S3
/// single-key register semantics (`PUT`, `GET`, `DELETE`, `If-Match`, `If-None-Match`).
#[derive(Clone, Debug, Default)]
pub struct LinearizabilityChecker {
    ops: Vec<HistoryOp>,
}

impl LinearizabilityChecker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&mut self, op: HistoryOp) {
        self.ops.push(op);
    }

    pub fn len(&self) -> usize {
        self.ops.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// Verify linearizability independently for every key present in the history.
    pub fn check_all(&self) -> LinearizabilityVerdict {
        let mut by_key: BTreeMap<String, Vec<HistoryOp>> = BTreeMap::new();
        for op in &self.ops {
            by_key.entry(op.key.clone()).or_default().push(op.clone());
        }
        let mut witnesses = BTreeMap::new();
        for (key, mut key_ops) in by_key {
            key_ops.sort_by_key(|o| (o.invoke_ns, o.finish_ns, o.id));
            match check_key_linearizable(&key_ops) {
                Ok(order) => {
                    witnesses.insert(key, order);
                }
                Err(detail) => {
                    return LinearizabilityVerdict::Violation { key, detail };
                }
            }
        }
        LinearizabilityVerdict::Linearizable { witnesses }
    }
}

/// Apply one register op to current model state `Option<String>` (Some(sha256) or None).
/// Returns `Some(next_state)` if the observed `outcome` is consistent with `state`.
fn step_register_model(
    state: &Option<String>,
    op: &RegisterOp,
    outcome: &RegisterOutcome,
) -> Option<Option<String>> {
    match (op, outcome) {
        (RegisterOp::Put { payload_sha256 }, RegisterOutcome::WriteOk) => {
            Some(Some(payload_sha256.clone()))
        }
        (RegisterOp::Put { payload_sha256 }, RegisterOutcome::Indeterminate) => {
            Some(Some(payload_sha256.clone()))
        }
        (RegisterOp::Put { .. }, RegisterOutcome::Failed) => Some(state.clone()),

        (RegisterOp::PutIfNoneMatch { payload_sha256 }, RegisterOutcome::WriteOk)
        | (RegisterOp::PutIfNoneMatch { payload_sha256 }, RegisterOutcome::Indeterminate) => {
            if state.is_none() {
                Some(Some(payload_sha256.clone()))
            } else {
                None
            }
        }
        (RegisterOp::PutIfNoneMatch { .. }, RegisterOutcome::PreconditionFailed) => {
            if state.is_some() {
                Some(state.clone())
            } else {
                None
            }
        }
        (RegisterOp::PutIfNoneMatch { .. }, RegisterOutcome::Failed) => Some(state.clone()),

        (
            RegisterOp::PutIfMatch {
                expected_sha256,
                payload_sha256,
            },
            RegisterOutcome::WriteOk,
        )
        | (
            RegisterOp::PutIfMatch {
                expected_sha256,
                payload_sha256,
            },
            RegisterOutcome::Indeterminate,
        ) => {
            if state.as_deref() == Some(expected_sha256.as_str()) {
                Some(Some(payload_sha256.clone()))
            } else {
                None
            }
        }
        (
            RegisterOp::PutIfMatch {
                expected_sha256, ..
            },
            RegisterOutcome::PreconditionFailed,
        ) => {
            if state.as_deref() != Some(expected_sha256.as_str()) {
                Some(state.clone())
            } else {
                None
            }
        }
        (RegisterOp::PutIfMatch { .. }, RegisterOutcome::Failed) => Some(state.clone()),

        (RegisterOp::Delete, RegisterOutcome::WriteOk)
        | (RegisterOp::Delete, RegisterOutcome::Indeterminate) => Some(None),
        (RegisterOp::Delete, RegisterOutcome::Failed) => Some(state.clone()),

        (RegisterOp::Get, RegisterOutcome::ReadFound { payload_sha256 }) => {
            if state.as_deref() == Some(payload_sha256.as_str()) {
                Some(state.clone())
            } else {
                None
            }
        }
        (RegisterOp::Get, RegisterOutcome::ReadNotFound) => {
            if state.is_none() {
                Some(None)
            } else {
                None
            }
        }
        (RegisterOp::Get, RegisterOutcome::Failed) => Some(state.clone()),

        _ => None,
    }
}

fn check_key_linearizable(ops: &[HistoryOp]) -> Result<Vec<usize>, String> {
    if ops.len() > 128 {
        return Err(format!(
            "history length {} exceeds exact 128-op bitmask limit; partition into windows",
            ops.len()
        ));
    }
    let n = ops.len();
    // Definite (non-indeterminate) operations MUST all be linearized.
    // Indeterminate mutations MAY be linearized at any point >= invoke_ns or omitted.
    let mut required_mask: u128 = 0;
    for (idx, op) in ops.iter().enumerate() {
        if op.outcome != RegisterOutcome::Indeterminate {
            required_mask |= 1u128 << idx;
        }
    }

    let mut visited: BTreeSet<(u128, Option<String>)> = BTreeSet::new();
    let mut witness: Vec<usize> = Vec::with_capacity(n);

    fn dfs(
        ops: &[HistoryOp],
        required_mask: u128,
        done_mask: u128,
        state: &Option<String>,
        visited: &mut BTreeSet<(u128, Option<String>)>,
        witness: &mut Vec<usize>,
    ) -> bool {
        if (done_mask & required_mask) == required_mask {
            return true;
        }
        if !visited.insert((done_mask, state.clone())) {
            return false;
        }

        // Earliest `finish_ns` among all remaining REQUIRED operations:
        // by Wing-Gong's minimal-finish rule, any next linearized operation `j`
        // must have `invoke_ns <= min_finish` of remaining required ops (no
        // unlinearized required op can strictly precede `j` in real time).
        let mut min_required_finish = u64::MAX;
        for (i, op) in ops.iter().enumerate() {
            if (required_mask & (1u128 << i)) != 0 && (done_mask & (1u128 << i)) == 0 {
                min_required_finish = min_required_finish.min(op.finish_ns);
            }
        }

        // Try definitely-failed non-mutating ops immediately if eligible (free pruning).
        for (idx, op) in ops.iter().enumerate() {
            let bit = 1u128 << idx;
            if (done_mask & bit) != 0 {
                continue;
            }
            if op.invoke_ns > min_required_finish {
                continue;
            }
            // Also verify no earlier unlinearized required op strictly finished before `op.invoke_ns`.
            let blocked = ops.iter().enumerate().any(|(other_idx, other)| {
                let other_bit = 1u128 << other_idx;
                (required_mask & other_bit) != 0
                    && (done_mask & other_bit) == 0
                    && other.finish_ns < op.invoke_ns
            });
            if blocked {
                continue;
            }

            if let Some(next_state) = step_register_model(state, &op.op, &op.outcome) {
                witness.push(op.id);
                if dfs(
                    ops,
                    required_mask,
                    done_mask | bit,
                    &next_state,
                    visited,
                    witness,
                ) {
                    return true;
                }
                witness.pop();
            }
        }
        false
    }

    if dfs(ops, required_mask, 0, &None, &mut visited, &mut witness) {
        Ok(witness)
    } else {
        Err(format!(
            "no valid linearization exists across {} concurrent operations",
            ops.len()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "bucket/key";

    fn get_result(generation: u64, version_id: &str, payload: &[u8]) -> GetResult {
        GetResult {
            generation,
            version_id: version_id.to_string(),
            payload: payload.to_vec(),
            payload_sha256: sha256_hex(payload),
        }
    }

    #[test]
    fn rejects_a_definitely_failed_write_even_if_its_payload_was_submitted() {
        let mut oracle = ConsistencyOracle::new(ProbeRegistry::new());
        oracle.record_submitted_payload(KEY, b"uncommitted");
        oracle.check_get_result(KEY, &get_result(1, "failed", b"uncommitted"));
        assert_eq!(oracle.violations()[0].invariant, "linearizable_read");
    }

    #[test]
    fn a_get_must_match_the_same_mutation_for_generation_version_and_payload() {
        for unexpected in [
            get_result(2, "wrong-version", b"new"),
            get_result(2, "new-version", b"old"),
            get_result(3, "delete-marker", b"new"),
        ] {
            let mut oracle = ConsistencyOracle::new(ProbeRegistry::new());
            oracle.record_acked_put(KEY, 1, "old-version".into(), sha256_hex(b"old"));
            oracle.record_indeterminate_put(KEY, 2, "new-version".into(), sha256_hex(b"new"));
            oracle.record_indeterminate_delete(KEY, 3, "delete-marker".into());
            oracle.check_get_result(KEY, &get_result(2, "new-version", b"new"));
            assert!(oracle.is_valid());
            oracle.check_get_result(KEY, &unexpected);
            assert_eq!(oracle.violations()[0].invariant, "linearizable_read");
        }
    }

    #[test]
    fn sequential_reads_cannot_regress_after_an_indeterminate_mutation_is_observed() {
        let mut oracle = ConsistencyOracle::new(ProbeRegistry::new());
        oracle.record_acked_put(KEY, 1, "old-version".into(), sha256_hex(b"old"));
        oracle.record_indeterminate_delete(KEY, 2, "delete-marker".into());
        oracle.check_read_not_found(KEY);
        assert!(oracle.is_valid());
        oracle.check_get_result(KEY, &get_result(1, "old-version", b"old"));
        assert_eq!(oracle.violations()[0].invariant, "linearizable_read");

        let mut oracle = ConsistencyOracle::new(ProbeRegistry::new());
        oracle.record_indeterminate_put(KEY, 1, "first-version".into(), sha256_hex(b"first"));
        oracle.check_read_not_found(KEY);
        oracle.check_get_result(KEY, &get_result(1, "first-version", b"first"));
        assert!(oracle.is_valid());
        oracle.check_read_not_found(KEY);
        assert_eq!(
            oracle.violations()[0].invariant,
            "no_lost_acknowledged_write"
        );
    }

    #[test]
    fn list_checks_versions_checksums_and_delete_markers_in_addition_to_keys() {
        let mut oracle = ConsistencyOracle::new(ProbeRegistry::new());
        let expected = ListedObject {
            key: "key".to_string(),
            generation: 2,
            version_id: "current".to_string(),
            payload_sha256: sha256_hex(b"current"),
        };
        oracle.record_acked_delete("bucket/another-key", 1, "delete-marker".into());
        oracle.record_acked_put(
            KEY,
            2,
            expected.version_id.clone(),
            expected.payload_sha256.clone(),
        );
        oracle.check_acked_listing("bucket", std::slice::from_ref(&expected));
        assert!(oracle.is_valid());
        oracle.check_acked_listing(
            "bucket",
            &[ListedObject {
                generation: 1,
                version_id: "stale".to_string(),
                payload_sha256: sha256_hex(b"stale"),
                ..expected
            }],
        );
        assert_eq!(oracle.violations()[0].invariant, "list_consistency");
    }

    #[test]
    fn oracle_catches_monotonic_fencing_regression_across_release() {
        let mut oracle = ConsistencyOracle::new(ProbeRegistry::new());
        oracle.check_lock_acquired("res/1", "owner-a", 10);
        oracle.record_lock_released("res/1", "owner-a");
        assert!(oracle.is_valid());
        // Fence regresses from 10 -> 9 after release: MUST be flagged!
        oracle.check_lock_acquired("res/1", "owner-b", 9);
        assert!(!oracle.is_valid());
        assert_eq!(oracle.violations()[0].invariant, "lock_monotonic_fencing");
    }

    #[test]
    fn linearizability_checker_accepts_valid_concurrent_cas_and_rejects_anomalies() {
        // 1. Valid concurrent history: PUT(v1) overlaps with GET(NotFound) and GET(v1),
        // followed by two concurrent If-Match(v1) where exactly ONE succeeds.
        let mut ok_checker = LinearizabilityChecker::new();
        ok_checker.record(HistoryOp {
            id: 1,
            key: "k".into(),
            client: "c1".into(),
            invoke_ns: 0,
            finish_ns: 10,
            op: RegisterOp::Put {
                payload_sha256: "v1".into(),
            },
            outcome: RegisterOutcome::WriteOk,
        });
        ok_checker.record(HistoryOp {
            id: 2,
            key: "k".into(),
            client: "c2".into(),
            invoke_ns: 2,
            finish_ns: 8,
            op: RegisterOp::Get,
            outcome: RegisterOutcome::ReadNotFound,
        });
        ok_checker.record(HistoryOp {
            id: 3,
            key: "k".into(),
            client: "c3".into(),
            invoke_ns: 5,
            finish_ns: 15,
            op: RegisterOp::Get,
            outcome: RegisterOutcome::ReadFound {
                payload_sha256: "v1".into(),
            },
        });
        ok_checker.record(HistoryOp {
            id: 4,
            key: "k".into(),
            client: "c1".into(),
            invoke_ns: 20,
            finish_ns: 30,
            op: RegisterOp::PutIfMatch {
                expected_sha256: "v1".into(),
                payload_sha256: "v2a".into(),
            },
            outcome: RegisterOutcome::WriteOk,
        });
        ok_checker.record(HistoryOp {
            id: 5,
            key: "k".into(),
            client: "c2".into(),
            invoke_ns: 22,
            finish_ns: 32,
            op: RegisterOp::PutIfMatch {
                expected_sha256: "v1".into(),
                payload_sha256: "v2b".into(),
            },
            outcome: RegisterOutcome::PreconditionFailed,
        });
        assert!(matches!(
            ok_checker.check_all(),
            LinearizabilityVerdict::Linearizable { .. }
        ));

        // 2. Mutation test A: Split-brain CAS where BOTH concurrent If-Match(v1) succeed -> MUST FAIL!
        let mut split_cas = LinearizabilityChecker::new();
        split_cas.record(HistoryOp {
            id: 1,
            key: "k".into(),
            client: "c1".into(),
            invoke_ns: 0,
            finish_ns: 5,
            op: RegisterOp::Put {
                payload_sha256: "v1".into(),
            },
            outcome: RegisterOutcome::WriteOk,
        });
        split_cas.record(HistoryOp {
            id: 2,
            key: "k".into(),
            client: "c1".into(),
            invoke_ns: 10,
            finish_ns: 20,
            op: RegisterOp::PutIfMatch {
                expected_sha256: "v1".into(),
                payload_sha256: "v2a".into(),
            },
            outcome: RegisterOutcome::WriteOk,
        });
        split_cas.record(HistoryOp {
            id: 3,
            key: "k".into(),
            client: "c2".into(),
            invoke_ns: 10,
            finish_ns: 20,
            op: RegisterOp::PutIfMatch {
                expected_sha256: "v1".into(),
                payload_sha256: "v2b".into(),
            },
            outcome: RegisterOutcome::WriteOk,
        });
        assert!(matches!(
            split_cas.check_all(),
            LinearizabilityVerdict::Violation { .. }
        ));

        // 3. Mutation test B: Non-linearizable concurrent read cycle (stale read after write completes)!
        let mut stale = LinearizabilityChecker::new();
        stale.record(HistoryOp {
            id: 1,
            key: "k".into(),
            client: "c1".into(),
            invoke_ns: 0,
            finish_ns: 10,
            op: RegisterOp::Put {
                payload_sha256: "v1".into(),
            },
            outcome: RegisterOutcome::WriteOk,
        });
        stale.record(HistoryOp {
            id: 2,
            key: "k".into(),
            client: "c1".into(),
            invoke_ns: 15,
            finish_ns: 25,
            op: RegisterOp::Put {
                payload_sha256: "v2".into(),
            },
            outcome: RegisterOutcome::WriteOk,
        });
        stale.record(HistoryOp {
            id: 3,
            key: "k".into(),
            client: "c2".into(),
            invoke_ns: 30,
            finish_ns: 40,
            op: RegisterOp::Get,
            outcome: RegisterOutcome::ReadFound {
                payload_sha256: "v1".into(),
            },
        });
        assert!(matches!(
            stale.check_all(),
            LinearizabilityVerdict::Violation { .. }
        ));

        // 4. Mutation test C: Indeterminate write becomes visible and then regresses to NotFound!
        let mut osc = LinearizabilityChecker::new();
        osc.record(HistoryOp {
            id: 1,
            key: "k".into(),
            client: "c1".into(),
            invoke_ns: 0,
            finish_ns: 10,
            op: RegisterOp::Put {
                payload_sha256: "v1".into(),
            },
            outcome: RegisterOutcome::Indeterminate,
        });
        osc.record(HistoryOp {
            id: 2,
            key: "k".into(),
            client: "c2".into(),
            invoke_ns: 15,
            finish_ns: 20,
            op: RegisterOp::Get,
            outcome: RegisterOutcome::ReadFound {
                payload_sha256: "v1".into(),
            },
        });
        osc.record(HistoryOp {
            id: 3,
            key: "k".into(),
            client: "c3".into(),
            invoke_ns: 25,
            finish_ns: 30,
            op: RegisterOp::Get,
            outcome: RegisterOutcome::ReadNotFound,
        });
        assert!(matches!(
            osc.check_all(),
            LinearizabilityVerdict::Violation { .. }
        ));
    }
}
