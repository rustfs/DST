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

//! Deterministic Swizzle-Clog fault schedule generator and delta-debugging
//! (`ddmin`) counterexample shrinker.
//!
//! Produces reproducible sequences of symmetric/asymmetric/bridge partitions,
//! link clogging (latency + packet drops + post-apply reply drops), node
//! crashes/restarts/STW pauses, drive offline/online/bitrot/tail-truncate/
//! fail-slow/`fsync` faults, and wall-clock skew/monotonic drift jumps from a
//! single [`SimRng`].

use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};

/// A single discrete fault action applied to a simulated RustFS cluster.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FaultAction {
    /// Split cluster nodes into two mutually isolated partitions.
    PartitionHalves {
        group_a: Vec<String>,
        group_b: Vec<String>,
    },
    /// Non-transitive bridge partition (`left <-> bridge <-> right`, `left <-X-> right`).
    BridgePartition {
        left: Vec<String>,
        bridge: Vec<String>,
        right: Vec<String>,
    },
    /// Drop traffic in one direction (`from -> to`) while keeping `to -> from` open.
    AsymmetricCut { from: String, to: String },
    /// Completely isolate one node from the cluster.
    IsolateNode { node: String },
    /// Clog a directed link with latency, packet loss, and post-apply reply drops.
    ClogLink {
        from: String,
        to: String,
        drop_pct: u8,
        reply_drop_pct: u8,
        max_delay_ms: u64,
    },
    /// Abruptly crash a node (simulating power loss on all its attached drives).
    CrashNode { node: String },
    /// Restart a previously crashed node.
    RestartNode { node: String },
    /// Freeze a node (SIGSTOP / GC STW pause) without crashing its disk.
    PauseNode { node: String },
    /// Resume a previously paused node.
    ResumeNode { node: String },
    /// Take a single drive offline (`node`, `drive_idx`).
    DriveOffline { node: String, drive_idx: usize },
    /// Bring a single drive back online.
    DriveOnline { node: String, drive_idx: usize },
    /// Inject fail-slow gray-failure I/O delay on a single drive.
    DriveSlow {
        node: String,
        drive_idx: usize,
        delay_ms: u64,
    },
    /// Inject silent bitrot on a live object shard on `(node, drive_idx)`.
    DriveBitrot { node: String, drive_idx: usize },
    /// Inject silent tail truncation on a live object shard on `(node, drive_idx)`.
    DriveTailTruncate {
        node: String,
        drive_idx: usize,
        trim_bytes: usize,
    },
    /// Inject transient `fsync` EIO probability on `(node, drive_idx)`.
    DriveFsyncError {
        node: String,
        drive_idx: usize,
        prob_pct: u8,
    },
    /// Inject a wall-clock skew jump on a node.
    ClockSkew { node: String, skew_ms: i64 },
    /// Inject silent bitrot on a shard stored on `(node, drive_idx)`.
    BitrotShard { node: String, drive_idx: usize },
    /// Inject 1-byte tail truncation on a shard stored on `(node, drive_idx)`.
    TailTruncateShard { node: String, drive_idx: usize },
    /// Wipe an entire drive to simulate bare-drive replacement.
    WipeDrive { node: String, drive_idx: usize },
    /// Inject gray-failure latency slowdown on a single drive (`factor > 1`).
    DriveGraySlow {
        node: String,
        drive_idx: usize,
        factor: u32,
    },
    /// Constrain a drive to trigger `ENOSPC` on new writes while still permitting deletes.
    DriveEnospc { node: String, drive_idx: usize },
    /// Toggle a remote replication or cold-tier target outage.
    RemoteTargetOutage { target: String, down: bool },
    /// Inject monotonic clock drift (ppm) on a node.
    ClockDrift { node: String, drift_ppm: i64 },
    /// Heal all network partitions, restart/resume nodes, bring drives online, clear clock faults.
    HealAll,
}

/// Deterministic fault schedule generator parameterized by cluster geometry.
#[derive(Clone, Debug)]
pub struct SwizzleClogScheduler {
    nodes: Vec<String>,
    drives_per_node: usize,
    rng: SimRng,
}

impl SwizzleClogScheduler {
    pub fn new(nodes: Vec<String>, drives_per_node: usize, rng: SimRng) -> Self {
        Self {
            nodes,
            drives_per_node,
            rng,
        }
    }

    /// Generate a deterministic sequence of `steps` fault actions ending with [`FaultAction::HealAll`].
    pub fn generate_plan(&self, steps: usize) -> Vec<FaultAction> {
        self.generate_plan_with_heal_interval(steps, 6)
    }

    /// Generate a fault plan healing every `heal_every` steps (0 disables intermediate heals
    /// to explore deep cascading multi-fault chains).
    pub fn generate_plan_with_heal_interval(
        &self,
        steps: usize,
        heal_every: usize,
    ) -> Vec<FaultAction> {
        let mut plan = Vec::with_capacity(steps + 1);
        for step in 0..steps {
            if heal_every > 0 && step > 0 && step % heal_every == heal_every - 1 {
                plan.push(FaultAction::HealAll);
                continue;
            }
            plan.push(self.next_action());
        }
        plan.push(FaultAction::HealAll);
        plan
    }

    fn shuffled_nodes(&self) -> Vec<String> {
        let n = self.nodes.len();
        let mut indices: Vec<usize> = (0..n).collect();
        for i in (1..indices.len()).rev() {
            let j = self.rng.gen_range_usize(i + 1);
            indices.swap(i, j);
        }
        indices.into_iter().map(|i| self.nodes[i].clone()).collect()
    }

    fn pick_pair(&self) -> (String, String) {
        let n = self.nodes.len();
        let a = self.rng.gen_range_usize(n);
        let mut b = self.rng.gen_range_usize(n - 1);
        if b >= a {
            b += 1;
        }
        (self.nodes[a].clone(), self.nodes[b].clone())
    }

    /// Generate an expanded deterministic chaos plan tailored for concurrent
    /// 6-duty Data Scanner testing (includes silent bitrot, tail truncation,
    /// gray-slow drives, drive wipe/online, ENOSPC, and remote target outages).
    pub fn generate_scanner_chaos_plan(
        &self,
        steps: usize,
        targets: &[String],
    ) -> Vec<FaultAction> {
        let mut plan = Vec::with_capacity(steps + 1);
        for step in 0..steps {
            if step > 0 && step % 6 == 5 {
                plan.push(FaultAction::HealAll);
                continue;
            }
            plan.push(self.next_scanner_action(targets));
        }
        plan.push(FaultAction::HealAll);
        plan
    }

    fn next_scanner_action(&self, targets: &[String]) -> FaultAction {
        let n = self.nodes.len();
        if n == 0 {
            return FaultAction::HealAll;
        }
        let d = self.drives_per_node.max(1);
        match self.rng.gen_range_usize(14) {
            0..=7 => self.next_action(),
            8 => FaultAction::DriveOnline {
                node: self.nodes[self.rng.gen_range_usize(n)].clone(),
                drive_idx: self.rng.gen_range_usize(d),
            },
            9 => FaultAction::BitrotShard {
                node: self.nodes[self.rng.gen_range_usize(n)].clone(),
                drive_idx: self.rng.gen_range_usize(d),
            },
            10 => FaultAction::TailTruncateShard {
                node: self.nodes[self.rng.gen_range_usize(n)].clone(),
                drive_idx: self.rng.gen_range_usize(d),
            },
            11 => FaultAction::DriveGraySlow {
                node: self.nodes[self.rng.gen_range_usize(n)].clone(),
                drive_idx: self.rng.gen_range_usize(d),
                factor: (2 + self.rng.gen_range_usize(6)) as u32,
            },
            12 => FaultAction::DriveEnospc {
                node: self.nodes[self.rng.gen_range_usize(n)].clone(),
                drive_idx: self.rng.gen_range_usize(d),
            },
            _ => {
                let target = if targets.is_empty() {
                    "remote-target".to_string()
                } else {
                    targets[self.rng.gen_range_usize(targets.len())].clone()
                };
                FaultAction::RemoteTargetOutage {
                    target,
                    down: self.rng.gen_bool(0.6),
                }
            }
        }
    }

    fn next_action(&self) -> FaultAction {
        let n = self.nodes.len();
        if n == 0 {
            return FaultAction::HealAll;
        }
        if n == 1 {
            // Single-node (SNSD 1x1 / SNMD 1x4) fault schedule: node crash/restart/pause,
            // drive offline/online/slow/bitrot/tail-truncate/fsync-EIO, and clock faults.
            let node = self.nodes[0].clone();
            let drive_idx = self.rng.gen_range_usize(self.drives_per_node.max(1));
            return match self.rng.gen_range_usize(11) {
                0 => FaultAction::CrashNode { node },
                1 => FaultAction::RestartNode { node },
                2 => FaultAction::PauseNode { node },
                3 => FaultAction::ResumeNode { node },
                4 => FaultAction::DriveOffline { node, drive_idx },
                5 => FaultAction::DriveOnline { node, drive_idx },
                6 => FaultAction::DriveSlow {
                    node,
                    drive_idx,
                    delay_ms: 50 + (self.rng.gen_range_usize(250) as u64),
                },
                7 => FaultAction::DriveBitrot { node, drive_idx },
                8 => FaultAction::DriveTailTruncate {
                    node,
                    drive_idx,
                    trim_bytes: 1 + self.rng.gen_range_usize(8),
                },
                9 => FaultAction::DriveFsyncError {
                    node,
                    drive_idx,
                    prob_pct: 25 + (self.rng.gen_range_usize(45) as u8),
                },
                _ => {
                    if self.rng.gen_bool(0.5) {
                        let skew = (self.rng.gen_range_usize(120_000) as i64) - 60_000;
                        FaultAction::ClockSkew {
                            node,
                            skew_ms: skew,
                        }
                    } else {
                        let drift_ppm = (self.rng.gen_range_usize(40_000) as i64) - 20_000;
                        FaultAction::ClockDrift { node, drift_ppm }
                    }
                }
            };
        }
        match self.rng.gen_range_usize(15) {
            0 => {
                let shuffled = self.shuffled_nodes();
                let split = (n / 2).max(1);
                FaultAction::PartitionHalves {
                    group_a: shuffled[..split].to_vec(),
                    group_b: shuffled[split..].to_vec(),
                }
            }
            1 => {
                if n >= 3 {
                    let shuffled = self.shuffled_nodes();
                    FaultAction::BridgePartition {
                        left: vec![shuffled[0].clone()],
                        bridge: vec![shuffled[1].clone()],
                        right: shuffled[2..].to_vec(),
                    }
                } else {
                    let (from, to) = self.pick_pair();
                    FaultAction::AsymmetricCut { from, to }
                }
            }
            2 => {
                let (from, to) = self.pick_pair();
                FaultAction::AsymmetricCut { from, to }
            }
            3 => {
                let idx = self.rng.gen_range_usize(n);
                FaultAction::IsolateNode {
                    node: self.nodes[idx].clone(),
                }
            }
            4 => {
                let (from, to) = self.pick_pair();
                FaultAction::ClogLink {
                    from,
                    to,
                    drop_pct: (10 + self.rng.gen_range_usize(30)) as u8,
                    reply_drop_pct: (5 + self.rng.gen_range_usize(20)) as u8,
                    max_delay_ms: 5 + self.rng.gen_range_usize(50) as u64,
                }
            }
            5 => {
                let idx = self.rng.gen_range_usize(n);
                FaultAction::CrashNode {
                    node: self.nodes[idx].clone(),
                }
            }
            6 => {
                let idx = self.rng.gen_range_usize(n);
                FaultAction::RestartNode {
                    node: self.nodes[idx].clone(),
                }
            }
            7 => {
                let idx = self.rng.gen_range_usize(n);
                FaultAction::PauseNode {
                    node: self.nodes[idx].clone(),
                }
            }
            8 => {
                let idx = self.rng.gen_range_usize(n);
                FaultAction::ResumeNode {
                    node: self.nodes[idx].clone(),
                }
            }
            9 => {
                let node_idx = self.rng.gen_range_usize(n);
                let drive_idx = self.rng.gen_range_usize(self.drives_per_node.max(1));
                FaultAction::DriveOffline {
                    node: self.nodes[node_idx].clone(),
                    drive_idx,
                }
            }
            10 => {
                let node_idx = self.rng.gen_range_usize(n);
                let drive_idx = self.rng.gen_range_usize(self.drives_per_node.max(1));
                FaultAction::DriveOnline {
                    node: self.nodes[node_idx].clone(),
                    drive_idx,
                }
            }
            11 => {
                let node_idx = self.rng.gen_range_usize(n);
                let drive_idx = self.rng.gen_range_usize(self.drives_per_node.max(1));
                FaultAction::DriveSlow {
                    node: self.nodes[node_idx].clone(),
                    drive_idx,
                    delay_ms: 25 + self.rng.gen_range_usize(250) as u64,
                }
            }
            12 => {
                let node_idx = self.rng.gen_range_usize(n);
                let drive_idx = self.rng.gen_range_usize(self.drives_per_node.max(1));
                if self.rng.gen_bool(0.5) {
                    FaultAction::DriveBitrot {
                        node: self.nodes[node_idx].clone(),
                        drive_idx,
                    }
                } else {
                    FaultAction::DriveTailTruncate {
                        node: self.nodes[node_idx].clone(),
                        drive_idx,
                        trim_bytes: 1 + self.rng.gen_range_usize(4),
                    }
                }
            }
            13 => {
                let node_idx = self.rng.gen_range_usize(n);
                let drive_idx = self.rng.gen_range_usize(self.drives_per_node.max(1));
                FaultAction::DriveFsyncError {
                    node: self.nodes[node_idx].clone(),
                    drive_idx,
                    prob_pct: (10 + self.rng.gen_range_usize(40)) as u8,
                }
            }
            _ => {
                let node_idx = self.rng.gen_range_usize(n);
                if self.rng.gen_bool(0.5) {
                    let sign = if self.rng.gen_bool(0.5) { 1i64 } else { -1i64 };
                    let magnitude = (100 + self.rng.gen_range_usize(5_000)) as i64;
                    FaultAction::ClockSkew {
                        node: self.nodes[node_idx].clone(),
                        skew_ms: sign * magnitude,
                    }
                } else {
                    let sign = if self.rng.gen_bool(0.5) { 1i64 } else { -1i64 };
                    let ppm = (25_000 + self.rng.gen_range_usize(175_000)) as i64;
                    FaultAction::ClockDrift {
                        node: self.nodes[node_idx].clone(),
                        drift_ppm: sign * ppm,
                    }
                }
            }
        }
    }
}

/// Zeller's deterministic delta-debugging (`ddmin`) fault-plan shrinker.
///
/// Given a failing fault sequence `plan` and a deterministic predicate
/// `reproduces(sub_plan) -> bool` (returning `true` when the bug still fires),
/// reduces `plan` to a 1-minimal failing subsequence for effortless root-cause
/// debugging.
pub fn shrink_fault_plan<F>(plan: &[FaultAction], mut reproduces: F) -> Vec<FaultAction>
where
    F: FnMut(&[FaultAction]) -> bool,
{
    if plan.len() <= 1 || !reproduces(plan) {
        return plan.to_vec();
    }
    let mut current = plan.to_vec();
    let mut n = 2usize;

    while current.len() >= 2 {
        let len = current.len();
        let chunks = n;
        let chunk_size = len.div_ceil(chunks);
        let mut reduced = false;

        // Pass 1: Try keeping only one chunk.
        for chunk_idx in 0..chunks {
            let start = chunk_idx * chunk_size;
            if start >= len {
                break;
            }
            let end = (start + chunk_size).min(len);
            let candidate = &current[start..end];
            if !candidate.is_empty() && candidate.len() < len && reproduces(candidate) {
                current = candidate.to_vec();
                n = 2;
                reduced = true;
                break;
            }
        }
        if reduced {
            continue;
        }

        // Pass 2: Try removing one chunk (complement).
        for chunk_idx in 0..chunks {
            let start = chunk_idx * chunk_size;
            if start >= len {
                break;
            }
            let end = (start + chunk_size).min(len);
            let mut complement = Vec::with_capacity(len - (end - start));
            complement.extend_from_slice(&current[..start]);
            complement.extend_from_slice(&current[end..]);
            if !complement.is_empty() && reproduces(&complement) {
                current = complement;
                n = (chunks - 1).max(2);
                reduced = true;
                break;
            }
        }
        if reduced {
            continue;
        }

        if n >= len {
            break;
        }
        n = (n * 2).min(len);
    }

    current
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ddmin_shrinks_30_step_fault_plan_to_exact_2_step_minimal_counterexample() {
        let nodes = vec!["n1".into(), "n2".into(), "n3".into(), "n4".into()];
        let sched = SwizzleClogScheduler::new(nodes, 4, SimRng::from_seed(42));
        let mut plan = sched.generate_plan(28);
        // Inject 2 interacting culprit faults buried inside 30 noise faults.
        plan.insert(
            5,
            FaultAction::CrashNode {
                node: "n2".to_string(),
            },
        );
        plan.insert(
            21,
            FaultAction::ClockDrift {
                node: "n3".to_string(),
                drift_ppm: 150_000,
            },
        );

        let minimal = shrink_fault_plan(&plan, |sub| {
            let crash_pos = sub
                .iter()
                .position(|a| matches!(a, FaultAction::CrashNode { node } if node == "n2"));
            let drift_pos = sub.iter().position(
                |a| matches!(a, FaultAction::ClockDrift { node, drift_ppm } if node == "n3" && *drift_ppm == 150_000),
            );
            matches!((crash_pos, drift_pos), (Some(c), Some(d)) if c < d)
        });

        assert_eq!(
            minimal,
            vec![
                FaultAction::CrashNode {
                    node: "n2".to_string()
                },
                FaultAction::ClockDrift {
                    node: "n3".to_string(),
                    drift_ppm: 150_000
                },
            ]
        );
    }

    #[test]
    fn scheduler_exercises_drive_online_bridge_pause_and_gray_failures() {
        let nodes = vec!["n1".into(), "n2".into(), "n3".into(), "n4".into()];
        let sched = SwizzleClogScheduler::new(nodes, 4, SimRng::from_seed(2026));
        let plan = sched.generate_plan_with_heal_interval(200, 10);
        assert!(
            plan.iter()
                .any(|a| matches!(a, FaultAction::DriveOnline { .. }))
        );
        assert!(
            plan.iter()
                .any(|a| matches!(a, FaultAction::BridgePartition { .. }))
        );
        assert!(
            plan.iter()
                .any(|a| matches!(a, FaultAction::PauseNode { .. }))
        );
        assert!(
            plan.iter()
                .any(|a| matches!(a, FaultAction::DriveSlow { .. }))
        );
        assert!(
            plan.iter()
                .any(|a| matches!(a, FaultAction::ClockDrift { .. }))
        );
    }
}
