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

//! Discrete-event virtual-time foreground I/O isolation, tail-latency, and
//! background I/O budget adherence verifier for RustFS DST (INV-8).
//!
//! Executes deterministic A/B/C runs on the same `(topology, seed)` using
//! `SimClock` (`auto_advance = false`) + [`DiskPerfConfig`] queue contention:
//!
//! - **Run A (Baseline)**: Foreground S3 PUT/GET workload with Scanner disabled.
//! - **Run B (Protected All-6 Active)**: Same foreground workload multiplexed
//!   concurrently with all 6 Data Scanner duties under `SimDiskIoBudget` +
//!   `SimPacingController(Default)` + `SimWorkloadAdmission` + foreground-priority
//!   drive admission. Asserts foreground P95/P99 latency stays within SLA bounds,
//!   background IOPS/BW stays within budget, and all 6 duties perform real work.
//! - **Run C (Unthrottled Counterexample)**: Same HDD workload with throttling
//!   and foreground priority disabled. Asserts the virtual contention model
//!   actually detects foreground P99 degradation (`p99_C > p99_B`), proving the
//!   isolation gate has genuine fault-detection sensitivity.

use crate::ecstore::{ClusterSimConfig, PutConditions, SimCluster};
use crate::oracle::ConsistencyOracle;
use crate::scanner_engine::{
    BucketReplRule, IlmRule, ScannerWorkSource, SimDataScanner, SimDiskIoBudget,
    SimPacingController, SimRemoteTier, SimScannerSpeed, SimWorkloadAdmission,
};
use crate::topology::TopologySpec;
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::clock::{Clock, SimClock};
use rustfs_dst_runtime::disk::{DiskMediaClass, DiskPerfConfig, IoClass, with_io_class};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Aggregated deterministic latency & I/O summary from one virtual-time run.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VirtualPerfSummary {
    pub fg_samples: usize,
    pub fg_p50_ns: u64,
    pub fg_p95_ns: u64,
    pub fg_p99_ns: u64,
    pub fg_mean_ns: u64,
    pub fg_ops_total: u64,
    pub bg_ops_total: u64,
    pub bg_bytes_total: u64,
    pub bg_peak_iops_per_drive: u64,
    pub bg_peak_bps_per_drive: u64,
    pub budget_wait_events: u64,
    pub throttle_sleep_events: u64,
    pub yield_events: u64,
    pub scanner_objects_scanned: u64,
    pub all_six_sources_active: bool,
    pub virtual_elapsed_ms: u64,
}

pub fn percentile_u64(values: &[u64], pct: f64) -> u64 {
    if values.is_empty() {
        return 0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let idx = ((sorted.len() as f64) * pct).ceil() as usize;
    let clamped = idx.saturating_sub(1).min(sorted.len() - 1);
    sorted[clamped]
}

fn make_payload(rng: &SimRng, size: usize) -> Vec<u8> {
    let mut buf = vec![0u8; size];
    for chunk in buf.chunks_mut(8) {
        let b = rng.next_u64().to_le_bytes();
        let n = chunk.len();
        chunk.copy_from_slice(&b[..n]);
    }
    buf
}

#[derive(Clone, Copy, Debug)]
enum PerfRunMode {
    /// Scanner completely disabled (pure foreground baseline).
    BaselineOff,
    /// All 6 duties active with production throttling, disk I/O budget, and foreground priority.
    ThrottledAllSix,
    /// Unthrottled background storm without disk I/O budget or foreground priority (sensitivity check).
    UnthrottledStorm,
}

async fn execute_perf_run(
    topology: TopologySpec,
    seed: u64,
    media: DiskMediaClass,
    mode: PerfRunMode,
    probes: ProbeRegistry,
    trace: &mut Vec<String>,
) -> Result<(VirtualPerfSummary, u64), String> {
    let mut perf = match media {
        DiskMediaClass::Rotational => DiskPerfConfig::hdd_default(),
        DiskMediaClass::Flash => DiskPerfConfig::flash_default(),
    };
    perf.fg_priority_queue = !matches!(mode, PerfRunMode::UnthrottledStorm);
    execute_perf_run_with_perf_disks(topology, seed, media, mode, perf, probes, trace).await
}

async fn execute_perf_run_with_perf_disks(
    topology: TopologySpec,
    seed: u64,
    media: DiskMediaClass,
    mode: PerfRunMode,
    perf: DiskPerfConfig,
    probes: ProbeRegistry,
    trace: &mut Vec<String>,
) -> Result<(VirtualPerfSummary, u64), String> {
    let clock = SimClock::new().with_auto_advance(false);
    let rng = SimRng::from_seed(seed).fork(&format!("perf-live-{media:?}-{mode:?}"));

    let cfg_a = ClusterSimConfig {
        auto_advance_clock: false,
        disk_perf: Some(perf.clone()),
        buggify_prob: 0.0,
    };
    let cfg_peer = ClusterSimConfig {
        auto_advance_clock: false,
        disk_perf: None,
        buggify_prob: 0.0,
    };
    let site_a = Arc::new(SimCluster::new_with_shared_clock(
        topology,
        seed.wrapping_add(11),
        clock.clone(),
        cfg_a,
    ));
    let site_b = Arc::new(SimCluster::new_with_shared_clock(
        topology,
        seed.wrapping_add(22),
        clock.clone(),
        cfg_peer.clone(),
    ));
    let repl_target = Arc::new(SimCluster::new_with_shared_clock(
        topology,
        seed.wrapping_add(33),
        clock.clone(),
        cfg_peer,
    ));

    let mut repl_targets = BTreeMap::new();
    repl_targets.insert("dr-perf".to_string(), Arc::clone(&repl_target));
    let mut remote_tiers = BTreeMap::new();
    remote_tiers.insert(
        "COLD-PERF".to_string(),
        SimRemoteTier::new("COLD-PERF", rng.fork("cold-perf")),
    );

    let admission = SimWorkloadAdmission::default();
    let (speed, idle_mode, budget) = match mode {
        PerfRunMode::BaselineOff => (SimScannerSpeed::Default, true, None),
        PerfRunMode::ThrottledAllSix => {
            let (iops, bps) = match media {
                DiskMediaClass::Rotational => (Some(20), Some(4 * 1024 * 1024)),
                DiskMediaClass::Flash => (Some(120), Some(32 * 1024 * 1024)),
            };
            (
                SimScannerSpeed::Default,
                true,
                Some(SimDiskIoBudget::new(clock.clone(), media, iops, bps)),
            )
        }
        PerfRunMode::UnthrottledStorm => (SimScannerSpeed::Fastest, false, None),
    };
    let pacing = SimPacingController::new(
        clock.clone(),
        speed,
        idle_mode,
        budget.clone(),
        admission.clone(),
    );

    let mut scanner = SimDataScanner::new(
        Arc::clone(&site_a),
        Arc::clone(&site_b),
        repl_targets,
        remote_tiers,
        clock.clone(),
        rng.fork("scanner"),
        pacing.clone(),
        probes,
    );

    scanner.ilm_rules.insert(
        "perf-ilm".to_string(),
        vec![
            IlmRule {
                id: "exp".to_string(),
                prefix: "exp/".to_string(),
                required_tags: BTreeMap::new(),
                expire_after_secs: Some(5),
                transition_after_secs: None,
                transition_tier: None,
                min_size_bytes: None,
            },
            IlmRule {
                id: "tier".to_string(),
                prefix: "tier/".to_string(),
                required_tags: BTreeMap::new(),
                expire_after_secs: None,
                transition_after_secs: Some(5),
                transition_tier: Some("COLD-PERF".to_string()),
                min_size_bytes: None,
            },
        ],
    );
    scanner.bucket_repl_rules.insert(
        "perf-repl".to_string(),
        vec![BucketReplRule {
            target_name: "dr-perf".to_string(),
            prefix: "p/".to_string(),
            replicate_delete_markers: true,
            existing_object_replication: true,
        }],
    );
    scanner.site_repl_buckets.insert("perf-site".to_string());

    // Temporarily disable disk perf during fast seeding, then re-enable before measurement.
    for env in site_a.nodes.values() {
        for disk in &env.disks {
            disk.set_perf_config(None);
        }
    }
    let nodes = site_a.topology.node_ids();
    let fg_bucket = "perf-fg";
    let mut fg_keys = Vec::new();
    for i in 0..6 {
        let p = make_payload(&rng, 4096);
        let obj = scanner
            .fg_put_object(
                false,
                fg_bucket,
                &format!("hot-{i}"),
                &p,
                BTreeMap::new(),
                None,
                0,
                false,
            )
            .await
            .map_err(|e| format!("seed fg failed: {e}"))?;
        fg_keys.push((obj.key, obj.payload_sha256));
    }
    for i in 0..3 {
        let p = make_payload(&rng, 2048);
        let _ = scanner
            .fg_put_object(
                false,
                "perf-ilm",
                &format!("exp/e-{i}"),
                &p,
                BTreeMap::new(),
                None,
                0,
                false,
            )
            .await;
        let _ = scanner
            .fg_put_object(
                false,
                "perf-ilm",
                &format!("tier/t-{i}"),
                &p,
                BTreeMap::new(),
                None,
                0,
                false,
            )
            .await;
        let _ = scanner
            .fg_put_object(
                false,
                "perf-repl",
                &format!("p/r-{i}"),
                &p,
                BTreeMap::new(),
                None,
                0,
                false,
            )
            .await;
        let _ = scanner
            .fg_put_object(
                false,
                "perf-site",
                &format!("s-{i}"),
                &p,
                BTreeMap::new(),
                None,
                0,
                false,
            )
            .await;
    }
    site_a.set_drive_offline(&nodes[0], 0, true);
    let hp = make_payload(&rng, 2048);
    let hobj = scanner
        .fg_put_object(
            false,
            "perf-heal",
            "h-0",
            &hp,
            BTreeMap::new(),
            None,
            0,
            false,
        )
        .await
        .map_err(|e| format!("seed heal failed: {e}"))?;
    site_a.set_drive_offline(&nodes[0], 0, false);
    site_a.inject_object_bitrot(
        &nodes[nodes.len() - 1],
        0,
        "perf-heal",
        &hobj.key,
        &hobj.version_id,
    );

    clock.advance(Duration::from_secs(10));
    for env in site_a.nodes.values() {
        for disk in &env.disks {
            disk.set_perf_config(Some(perf.clone()));
            disk.reset_metrics();
        }
    }

    let start_instant = clock.global_instant();
    let fg_done = Arc::new(AtomicBool::new(false));
    let bg_done = Arc::new(AtomicBool::new(matches!(mode, PerfRunMode::BaselineOff)));

    // Spawn foreground mixed PUT/GET traffic task on the shared discrete-event SimClock.
    let fg_cluster = Arc::clone(&site_a);
    let fg_clock = clock.clone();
    let fg_rng = rng.fork("fg-load");
    let fg_adm = admission.clone();
    let fg_done_flag = Arc::clone(&fg_done);
    let fg_node = nodes[0].clone();
    let fg_latencies = Arc::new(std::sync::Mutex::new(Vec::<u64>::new()));
    let fg_lat_out = Arc::clone(&fg_latencies);

    let fg_keys_for_storm: Vec<String> = fg_keys.iter().map(|(k, _)| k.clone()).collect();
    let fg_task = tokio::spawn(async move {
        struct DoneGuard(Arc<AtomicBool>);
        impl Drop for DoneGuard {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let _done_guard = DoneGuard(fg_done_flag);
        let mut ops = 0u64;
        let interval = match media {
            DiskMediaClass::Rotational => Duration::from_millis(25),
            DiskMediaClass::Flash => Duration::from_millis(6),
        };
        // 64 samples ensure P50 (idx 31), P95 (idx 60), and P99 (idx 63) are distinct order statistics.
        for step in 0..64usize {
            fg_clock.sleep(interval).await;
            let t0 = fg_clock.global_instant();
            if step % 2 == 0 {
                let _g = fg_adm.enter_fg_read();
                let (ref k, ref expected_hash) = fg_keys[step % fg_keys.len()];
                let got = with_io_class(
                    IoClass::ForegroundRead,
                    fg_cluster.get_object(&fg_node, fg_bucket, k),
                )
                .await
                .map_err(|e| format!("fg get failed: {e}"))?;
                if &got.payload_sha256 != expected_hash {
                    return Err(format!("fg get digest mismatch on {k}"));
                }
            } else {
                let _g = fg_adm.enter_fg_write();
                let payload = make_payload(&fg_rng, 4096);
                let wkey = format!("fg-write-{}", step % 4);
                with_io_class(
                    IoClass::ForegroundWrite,
                    fg_cluster.put_object(
                        &fg_node,
                        fg_bucket,
                        &wkey,
                        &payload,
                        PutConditions::default(),
                    ),
                )
                .await
                .map_err(|e| format!("fg put failed: {e}"))?;
            }
            let elapsed_ns = fg_clock
                .global_instant()
                .saturating_duration_since(t0)
                .as_nanos() as u64;
            fg_lat_out.lock().expect("fg lat").push(elapsed_ns);
            ops += 1;
        }
        Ok::<u64, String>(ops)
    });

    // Spawn concurrent background Data Scanner task in active modes.
    let bg_done_flag = Arc::clone(&bg_done);
    let fg_done_for_bg = Arc::clone(&fg_done);
    let storm_cluster = Arc::clone(&site_a);
    let storm_node = nodes[nodes.len() - 1].clone();
    let bg_task = if matches!(mode, PerfRunMode::BaselineOff) {
        None
    } else {
        Some(tokio::spawn(async move {
            let mut storm_workers = tokio::task::JoinSet::new();
            if matches!(mode, PerfRunMode::UnthrottledStorm) {
                for worker_id in 0..2usize {
                    let c = Arc::clone(&storm_cluster);
                    let fg_done_w = Arc::clone(&fg_done_for_bg);
                    let keys_w = fg_keys_for_storm.clone();
                    let via_w = storm_node.clone();
                    storm_workers.spawn(with_io_class(IoClass::ScannerBitrot, async move {
                        let mut scrub_ops = 0u64;
                        let mut idx = worker_id;
                        while !fg_done_w.load(Ordering::SeqCst) && scrub_ops < 24 {
                            let key = &keys_w[idx % keys_w.len()];
                            let _ = c.heal_object(&via_w, fg_bucket, key).await;
                            idx += 1;
                            scrub_ops += 1;
                        }
                        scrub_ops
                    }));
                }
            }
            let mut local_trace = Vec::new();
            let mut bg_ops = 0u64;
            // Run at least 1 complete 6-duty cycle; in UnthrottledStorm keep saturating drives
            // concurrently while foreground is running to prove contention detection.
            let max_cycles = if matches!(mode, PerfRunMode::UnthrottledStorm) {
                4
            } else {
                1
            };
            for _ in 0..max_cycles {
                bg_ops += scanner.run_cycle(&mut local_trace).await;
                if fg_done_for_bg.load(Ordering::SeqCst) {
                    break;
                }
            }
            while let Some(Ok(extra)) = storm_workers.join_next().await {
                bg_ops += extra;
            }
            bg_done_flag.store(true, Ordering::SeqCst);
            (scanner.summary, bg_ops, local_trace)
        }))
    };

    // Deterministically multiplex foreground & background tasks on virtual time!
    let completed = clock
        .drive_until(Duration::from_secs(600), || {
            fg_task.is_finished() && bg_task.as_ref().is_none_or(|t| t.is_finished())
        })
        .await;
    if !completed {
        return Err(format!(
            "perf run {media:?}/{mode:?} did not finish within virtual budget (now_ms={}, fg_finished={}, bg_finished={}, pending_waiters={})",
            clock.global_instant().as_millis(),
            fg_task.is_finished(),
            bg_task.as_ref().is_none_or(|t| t.is_finished()),
            clock.pending_waiters()
        ));
    }

    let fg_ops = fg_task
        .await
        .map_err(|e| format!("fg task join error: {e}"))??;
    let (scanner_summary, bg_ops) = match bg_task {
        Some(handle) => {
            let (sum, ops, bg_trace) = handle
                .await
                .map_err(|e| format!("bg task join error: {e}"))?;
            trace.extend(bg_trace);
            (Some(sum), ops)
        }
        None => (None, 0),
    };

    let lats = fg_latencies.lock().expect("fg lat").clone();
    let agg = site_a.aggregate_disk_metrics();
    let budget_waits = budget.as_ref().map(|b| b.snapshot().3).unwrap_or(0);
    let mean = if lats.is_empty() {
        0
    } else {
        lats.iter().copied().sum::<u64>() / (lats.len() as u64)
    };
    let all_six_active = scanner_summary.as_ref().is_some_and(|sum| {
        ScannerWorkSource::ALL.iter().all(|s| {
            sum.sources
                .get(s.as_str())
                .is_some_and(|c| c.checked > 0 && c.executed > 0)
        })
    });

    let virtual_elapsed_ns = clock
        .global_instant()
        .saturating_duration_since(start_instant)
        .as_nanos() as u64;
    for (node_id, env) in &site_a.nodes {
        for (idx, disk) in env.disks.iter().enumerate() {
            let dm = disk.metrics_snapshot();
            if dm.busy_ns_total > virtual_elapsed_ns {
                return Err(format!(
                    "drive {node_id}:{idx} exceeded 100% utilization: busy={}ns > elapsed={}ns",
                    dm.busy_ns_total, virtual_elapsed_ns
                ));
            }
        }
    }

    let summary = VirtualPerfSummary {
        fg_samples: lats.len(),
        fg_p50_ns: percentile_u64(&lats, 0.50),
        fg_p95_ns: percentile_u64(&lats, 0.95),
        fg_p99_ns: percentile_u64(&lats, 0.99),
        fg_mean_ns: mean,
        fg_ops_total: agg.fg_ops_total,
        bg_ops_total: agg.bg_ops_total,
        bg_bytes_total: agg.bg_bytes_total,
        bg_peak_iops_per_drive: agg.bg_window_peak_iops,
        bg_peak_bps_per_drive: agg.bg_window_peak_bytes_per_sec,
        budget_wait_events: budget_waits,
        throttle_sleep_events: pacing.throttle_sleep_events.load(Ordering::Relaxed),
        yield_events: pacing.yield_events.load(Ordering::Relaxed),
        scanner_objects_scanned: scanner_summary
            .as_ref()
            .map(|s| s.objects_scanned)
            .unwrap_or(0),
        all_six_sources_active: all_six_active,
        virtual_elapsed_ms: clock
            .global_instant()
            .saturating_duration_since(start_instant)
            .as_millis() as u64,
    };
    trace.push(format!(
        "perf:{media:?}:{mode:?}:durable={:02x?}",
        site_a.all_durable_state_hash()
    ));
    Ok((summary, fg_ops + bg_ops))
}

/// [S10] `scanner-fg-io-isolation-and-budget`: Deterministic virtual-time A/B/C
/// verification of INV-8 across both Rotational (HDD) and Flash (NVMe/SSD) media.
pub async fn run_scanner_fg_io_isolation_and_budget_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let mut total_ops = 0u64;

    for (media, max_p99_ratio, max_p95_ratio) in [
        (DiskMediaClass::Rotational, 1.25_f64, 1.20_f64),
        (DiskMediaClass::Flash, 1.15_f64, 1.12_f64),
    ] {
        let label = match media {
            DiskMediaClass::Rotational => "hdd",
            DiskMediaClass::Flash => "flash",
        };
        let (run_a, ops_a) = match execute_perf_run(
            topology,
            seed,
            media,
            PerfRunMode::BaselineOff,
            probes.clone(),
            trace,
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                oracle.record_violation("inv8_perf_baseline", label, e);
                continue;
            }
        };
        let (run_b, ops_b) = match execute_perf_run(
            topology,
            seed,
            media,
            PerfRunMode::ThrottledAllSix,
            probes.clone(),
            trace,
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                oracle.record_violation("inv8_perf_throttled", label, e);
                continue;
            }
        };
        total_ops += ops_a + ops_b;

        // 1. Anti-Vacuity: All 6 ScannerWorkSources MUST perform real work in Run B.
        probes.always(
            &format!("invariant.inv8_{label}_anti_vacuity_all_6_sources"),
            run_b.all_six_sources_active && run_b.bg_ops_total > 0,
            json!({
                "media": label,
                "scanned": run_b.scanner_objects_scanned,
                "bg_ops": run_b.bg_ops_total
            }),
        );
        if !run_b.all_six_sources_active || run_b.bg_ops_total == 0 {
            oracle.record_violation(
                "inv8_anti_vacuity",
                label,
                format!("throttled run was vacuous: {run_b:?}"),
            );
        }

        // 2. Foreground P95 & P99 Tail-Latency Isolation SLA.
        let p95_ratio = (run_b.fg_p95_ns as f64) / (run_a.fg_p95_ns.max(1) as f64);
        let p99_ratio = (run_b.fg_p99_ns as f64) / (run_a.fg_p99_ns.max(1) as f64);
        let sla_ok = p95_ratio <= max_p95_ratio && p99_ratio <= max_p99_ratio;
        probes.always(
            &format!("invariant.inv8_{label}_fg_tail_latency_protected"),
            sla_ok,
            json!({
                "media": label,
                "p95_a_ns": run_a.fg_p95_ns,
                "p95_b_ns": run_b.fg_p95_ns,
                "p95_ratio": p95_ratio,
                "p99_a_ns": run_a.fg_p99_ns,
                "p99_b_ns": run_b.fg_p99_ns,
                "p99_ratio": p99_ratio,
                "max_p99_ratio": max_p99_ratio
            }),
        );
        if !sla_ok {
            oracle.record_violation(
                "inv8_fg_latency_sla",
                label,
                format!(
                    "foreground tail latency exceeded SLA: p95_ratio={p95_ratio:.3} (max {max_p95_ratio}), p99_ratio={p99_ratio:.3} (max {max_p99_ratio})"
                ),
            );
        }

        // 3. Throttling / Budget Control Active Proof & Per-Drive I/O Budget Ceiling
        // (1s window theoretical token-bucket bound: 100ms burst + 1s refill + leader lock).
        let (max_bg_iops, max_bg_bps) = match media {
            DiskMediaClass::Rotational => (45_u64, 8 * 1024 * 1024_u64),
            DiskMediaClass::Flash => (620_u64, 128 * 1024 * 1024_u64),
        };
        let throttle_active = run_b.budget_wait_events > 0 && run_b.throttle_sleep_events > 0;
        let budget_ceiling_ok = run_b.bg_peak_iops_per_drive <= max_bg_iops
            && run_b.bg_peak_bps_per_drive <= max_bg_bps;
        probes.always(
            &format!("invariant.inv8_{label}_throttling_and_budget_engaged"),
            throttle_active && budget_ceiling_ok,
            json!({
                "media": label,
                "budget_waits": run_b.budget_wait_events,
                "throttle_sleeps": run_b.throttle_sleep_events,
                "yields": run_b.yield_events,
                "bg_peak_iops_per_drive": run_b.bg_peak_iops_per_drive,
                "max_bg_iops": max_bg_iops,
                "bg_peak_bps_per_drive": run_b.bg_peak_bps_per_drive,
                "max_bg_bps": max_bg_bps
            }),
        );
        if !throttle_active {
            oracle.record_violation(
                "inv8_throttling_inactive",
                label,
                format!(
                    "expected both disk I/O budget and proportional sleeper to engage: waits={}, sleeps={}",
                    run_b.budget_wait_events, run_b.throttle_sleep_events
                ),
            );
        }
        if !budget_ceiling_ok {
            oracle.record_violation(
                "inv8_disk_io_budget_exceeded",
                label,
                format!(
                    "background peak per-drive I/O exceeded budget ceiling: iops={}/{} bps={}/{}",
                    run_b.bg_peak_iops_per_drive,
                    max_bg_iops,
                    run_b.bg_peak_bps_per_drive,
                    max_bg_bps
                ),
            );
        }

        trace.push(format!(
            "perf_{label} a_p99={} b_p99={} ratio={:.3} bg_ops={} waits={} sleeps={}",
            run_a.fg_p99_ns,
            run_b.fg_p99_ns,
            p99_ratio,
            run_b.bg_ops_total,
            run_b.budget_wait_events,
            run_b.throttle_sleep_events
        ));

        // 4. Counterexample Self-Check on HDD (Run C: Unthrottled Storm MUST measurably hurt fg P99!).
        if media == DiskMediaClass::Rotational {
            let (run_c, ops_c) = match execute_perf_run(
                topology,
                seed,
                media,
                PerfRunMode::UnthrottledStorm,
                probes.clone(),
                trace,
            )
            .await
            {
                Ok(v) => v,
                Err(e) => {
                    oracle.record_violation("inv8_counterexample_run", "hdd", e);
                    continue;
                }
            };
            total_ops += ops_c;
            let detector_sensitive = run_c.fg_p99_ns > run_b.fg_p99_ns;
            probes.always(
                "invariant.inv8_hdd_unthrottled_counterexample_detected",
                detector_sensitive,
                json!({
                    "throttled_p99_ns": run_b.fg_p99_ns,
                    "unthrottled_p99_ns": run_c.fg_p99_ns
                }),
            );
            if !detector_sensitive {
                oracle.record_violation(
                    "inv8_detector_insensitive",
                    "hdd",
                    format!(
                        "unthrottled storm p99 ({}) did not exceed throttled p99 ({})",
                        run_c.fg_p99_ns, run_b.fg_p99_ns
                    ),
                );
            }
            trace.push(format!(
                "perf_hdd_counterexample throttled_p99={} unthrottled_p99={}",
                run_b.fg_p99_ns, run_c.fg_p99_ns
            ));
        }
    }

    total_ops
}
