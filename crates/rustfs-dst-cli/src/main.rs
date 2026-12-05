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

//! `rustfs-dst`: Joshua-style multi-seed deterministic simulation runner,
//! reproducer, and determinism verifier for RustFS.

use clap::{Parser, Subcommand};
use rayon::prelude::*;
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_sim::oracle::InvariantViolation;
use rustfs_dst_sim::scenarios::{ScenarioKind, ScenarioReport, run_scenario};
use rustfs_dst_sim::topology::TopologyKind;
use std::ops::RangeInclusive;
use std::panic::{UnwindSafe, catch_unwind};
use std::process::ExitCode;
use std::str::FromStr;

/// Seed specification accepted by `--seeds`: either a sequential count (`20`),
/// an inclusive range (`1..=20`), or a half-open range (`1..21`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SeedSpec {
    Count(u64),
    InclusiveRange(u64, u64),
}

impl FromStr for SeedSpec {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let trimmed = raw.trim();
        if let Some((start, end)) = trimmed.split_once("..=") {
            let start = start
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("invalid start seed in range '{raw}'"))?;
            let end = end
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("invalid end seed in range '{raw}'"))?;
            if start > end {
                return Err(format!("invalid empty seed range '{raw}'"));
            }
            return Ok(Self::InclusiveRange(start, end));
        }
        if let Some((start, end)) = trimmed.split_once("..") {
            let start = start
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("invalid start seed in range '{raw}'"))?;
            let end = end
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("invalid end seed in range '{raw}'"))?;
            if start >= end {
                return Err(format!("invalid empty seed range '{raw}'"));
            }
            return Ok(Self::InclusiveRange(start, end - 1));
        }
        trimmed
            .parse::<u64>()
            .map(Self::Count)
            .map_err(|_| format!("invalid --seeds value '{raw}' (expected count or start..=end)"))
    }
}

fn resolve_seed_spec(
    start_seed: Option<u64>,
    spec: SeedSpec,
) -> Result<(RangeInclusive<u64>, u64), &'static str> {
    match spec {
        SeedSpec::Count(count) => {
            let range = seed_range(start_seed.unwrap_or(1), count)?;
            Ok((range, count))
        }
        SeedSpec::InclusiveRange(start, end) => {
            if start_seed.is_some() {
                return Err("cannot combine --start-seed with an explicit --seeds range");
            }
            let span = end
                .checked_sub(start)
                .ok_or("seed range start must not exceed end")?;
            let count = span.checked_add(1).ok_or("seed count exceeds u64::MAX")?;
            Ok((start..=end, count))
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "rustfs-dst",
    version,
    about = "Deterministic Simulation Testing (DST) runner for RustFS"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run a multi-seed deterministic simulation campaign in parallel.
    Run {
        /// Scenario slug or "all" to run every scenario.
        #[arg(long, default_value = "all")]
        scenario: String,
        /// RustFS cluster topology: 1x1, 1x4, 3x1, 4x4, 3x2, or 4x2.
        #[arg(long, default_value = "4x4")]
        topology: TopologyKind,
        /// Starting seed (inclusive, defaults to 1 when --seeds is a count).
        #[arg(long)]
        start_seed: Option<u64>,
        /// Number of sequential seeds (e.g. `20`) or an explicit range (e.g. `1..=20`).
        #[arg(long, default_value = "20")]
        seeds: SeedSpec,
        /// Emit machine-readable JSON summary.
        #[arg(long)]
        json: bool,
        /// Include verbose per-seed `model_trace` and per-seed `probes` in passing
        /// `expansion_gate_reports` when `--json` is set. Failures always include
        /// full `model_trace` and `probes`.
        #[arg(long)]
        include_model_trace: bool,
    },
    /// Replay one specific `(scenario, topology, seed)` deterministically.
    Repro {
        #[arg(long)]
        scenario: ScenarioKind,
        #[arg(long, default_value = "4x4")]
        topology: TopologyKind,
        #[arg(long)]
        seed: u64,
    },
    /// Execute each scenario twice with the same seed and compare both passing reports.
    VerifyDeterminism {
        #[arg(long, default_value = "all")]
        scenario: String,
        #[arg(long, default_value = "4x4")]
        topology: TopologyKind,
        #[arg(long, default_value_t = 2026)]
        seed: u64,
    },
    /// List all available DST scenarios.
    ListScenarios,
}

fn coverage_applies(id: &str, scenarios: &[ScenarioKind]) -> bool {
    ScenarioKind::STORAGE_COVERAGE
        .iter()
        .find(|(_, probe_id, _)| *probe_id == id)
        .is_none_or(|(owner, _, _)| scenarios.contains(owner))
}

fn parse_scenario_token(token: &str) -> Result<Vec<ScenarioKind>, String> {
    match token.trim().to_ascii_lowercase().as_str() {
        "all" => Ok(ScenarioKind::ALL.to_vec()),
        "core" => Ok(ScenarioKind::CORE.to_vec()),
        "enterprise" => Ok(ScenarioKind::ENTERPRISE.to_vec()),
        "scanner" => Ok(ScenarioKind::SCANNER.to_vec()),
        "scanner-concurrent" => Ok(vec![
            ScenarioKind::ScannerAllDutiesConcurrent,
            ScenarioKind::ScannerCrossDutyOrderingChaos,
            ScenarioKind::ScannerDriveReplacementAndUnrecoverableBitrot,
        ]),
        "scanner-perf" => Ok(vec![ScenarioKind::ScannerFgIoIsolationAndBudget]),
        "composite" => Ok(ScenarioKind::COMPOSITE.to_vec()),
        "gaps" => Ok(ScenarioKind::GAPS.to_vec()),
        "replication" => Ok(vec![
            ScenarioKind::SiteReplication,
            ScenarioKind::BucketReplication,
        ]),
        "governance" => Ok(vec![
            ScenarioKind::WormObjectLock,
            ScenarioKind::LifecycleTransition,
            ScenarioKind::LifecycleExpiration,
            ScenarioKind::LifecycleTagExpiration,
            ScenarioKind::TieringManagement,
            ScenarioKind::TieredRemoteRestore,
        ]),
        "pools" => Ok(vec![
            ScenarioKind::PoolExpansion,
            ScenarioKind::PoolDecommission,
            ScenarioKind::PoolRebalance,
            ScenarioKind::DecommissionConsistencySafety,
            ScenarioKind::RebalanceConsistencySafety,
            ScenarioKind::ExpansionDecommissionAllFeatures,
            ScenarioKind::ExpansionRebalanceAllFeatures,
            ScenarioKind::PoolHotReloadExpansion,
            ScenarioKind::PoolHotReloadDecommission,
            ScenarioKind::PoolExpansionGates,
        ]),
        "expansion-gates" => Ok(vec![ScenarioKind::PoolExpansionGates]),
        "hot-reload" => Ok(vec![
            ScenarioKind::PoolHotReloadExpansion,
            ScenarioKind::PoolHotReloadDecommission,
        ]),
        "security" => Ok(vec![
            ScenarioKind::OidcStsAuth,
            ScenarioKind::PostObjectSts,
            ScenarioKind::BucketNotification,
            ScenarioKind::AuditLogging,
        ]),
        "data" => Ok(vec![
            ScenarioKind::S3Tables,
            ScenarioKind::CapacityQuota,
            ScenarioKind::OnDemandMigration,
        ]),
        "overwrite-recovery" => Ok(vec![ScenarioKind::OverwriteRecoveryFencing]),
        "bulk-delete" => Ok(vec![ScenarioKind::BulkDeleteWindowedIoAndCoalescing]),
        "pr-regressions" => Ok(vec![
            ScenarioKind::OverwriteRecoveryFencing,
            ScenarioKind::BulkDeleteWindowedIoAndCoalescing,
            ScenarioKind::BucketReplication,
        ]),
        single => single.parse::<ScenarioKind>().map(|sc| vec![sc]),
    }
}

fn parse_scenarios(raw: &str) -> Result<Vec<ScenarioKind>, String> {
    let mut out = Vec::new();
    for token in raw.split(',') {
        for sc in parse_scenario_token(token)? {
            if !out.contains(&sc) {
                out.push(sc);
            }
        }
    }
    Ok(out)
}

fn seed_range(start_seed: u64, count: u64) -> Result<RangeInclusive<u64>, &'static str> {
    let last_offset = count.checked_sub(1).ok_or("--seeds must be at least 1")?;
    let last_seed = start_seed
        .checked_add(last_offset)
        .ok_or("seed range exceeds u64::MAX")?;
    Ok(start_seed..=last_seed)
}

fn run_case(
    scenario: ScenarioKind,
    topology: TopologyKind,
    seed: u64,
    simulate: impl FnOnce(ScenarioKind, TopologyKind, u64) -> ScenarioReport + UnwindSafe,
) -> ScenarioReport {
    match catch_unwind(|| simulate(scenario, topology, seed)) {
        Ok(report) => report,
        Err(panic) => {
            let detail = panic
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| panic.downcast_ref::<&str>().copied())
                .unwrap_or("simulation panicked");
            ScenarioReport {
                scenario,
                topology: topology.to_string(),
                seed,
                passed: false,
                operations: 0,
                trace_sha256: String::new(),
                violations: vec![InvariantViolation {
                    invariant: "simulation_panic".to_string(),
                    key: "scenario".to_string(),
                    detail: detail.to_string(),
                }],
                probes: Default::default(),
                model_trace: Vec::new(),
            }
        }
    }
}

struct CaseOutcome {
    report: ScenarioReport,
    model_trace_events: usize,
    admission_policy_commit: Option<String>,
}

fn extract_admission_policy_commit(model_trace: &[serde_json::Value]) -> Option<String> {
    model_trace.iter().find_map(|event| {
        event
            .get("admission_policy_commit")
            .and_then(|value| value.as_str())
            .map(str::to_owned)
    })
}

fn run_campaign_case(
    scenario: ScenarioKind,
    topology: TopologyKind,
    seed: u64,
    include_model_trace: bool,
    simulate: impl FnOnce(ScenarioKind, TopologyKind, u64) -> ScenarioReport + UnwindSafe,
) -> CaseOutcome {
    let mut report = run_case(scenario, topology, seed, simulate);
    let model_trace_events = report.model_trace.len();
    let admission_policy_commit = extract_admission_policy_commit(&report.model_trace);
    // Drop verbose model_trace immediately on passing runs unless explicitly requested,
    // keeping both peak campaign RAM and Nightly JSON artifacts compact. Failures always
    // retain their full model_trace and probes.
    if report.passed && !include_model_trace {
        report.model_trace.clear();
        report.model_trace.shrink_to_fit();
    }
    CaseOutcome {
        report,
        model_trace_events,
        admission_policy_commit,
    }
}

fn format_expansion_gate_report(
    outcome: CaseOutcome,
    include_model_trace: bool,
) -> serde_json::Value {
    if include_model_trace {
        return serde_json::to_value(outcome.report).expect("serialize ScenarioReport");
    }
    let report = outcome.report;
    let mut entry = serde_json::json!({
        "scenario": report.scenario,
        "topology": report.topology,
        "seed": report.seed,
        "passed": report.passed,
        "operations": report.operations,
        "trace_sha256": report.trace_sha256,
        "violations": report.violations,
        "probe_count": report.probes.len(),
        "model_trace_events": outcome.model_trace_events,
    });
    if let Some(commit) = outcome.admission_policy_commit {
        entry["admission_policy_commit"] = serde_json::Value::String(commit);
    }
    entry
}

struct CampaignAggregation {
    aggregate_probes: ProbeRegistry,
    failures: Vec<ScenarioReport>,
    expansion_gate_reports: Vec<serde_json::Value>,
    total_ops: u64,
    unhit: Vec<rustfs_dst_faults::probe::ProbeStats>,
}

fn aggregate_campaign(
    outcomes: Vec<CaseOutcome>,
    scenarios: &[ScenarioKind],
    seeds: u64,
    include_model_trace: bool,
) -> CampaignAggregation {
    let aggregate_probes = ProbeRegistry::new();
    let mut failures = Vec::new();
    let mut expansion_gate_reports = Vec::new();
    let mut total_ops = 0u64;
    for outcome in outcomes {
        total_ops += outcome.report.operations;
        aggregate_probes.merge_from(&outcome.report.probes);
        if !outcome.report.passed {
            failures.push(outcome.report);
        } else if outcome.report.scenario == ScenarioKind::PoolExpansionGates {
            expansion_gate_reports.push(format_expansion_gate_report(outcome, include_model_trace));
        }
    }

    let unhit = if seeds >= 5 {
        aggregate_probes
            .unhit_must_hit()
            .into_iter()
            .filter(|probe| coverage_applies(&probe.id, scenarios))
            .collect()
    } else {
        Vec::new()
    };

    CampaignAggregation {
        aggregate_probes,
        failures,
        expansion_gate_reports,
        total_ops,
        unhit,
    }
}

fn build_run_json_summary(
    topology: TopologyKind,
    scenarios: &[ScenarioKind],
    range: &RangeInclusive<u64>,
    seeds: u64,
    total_runs: usize,
    agg: &CampaignAggregation,
) -> serde_json::Value {
    serde_json::json!({
        "evidence_kind": "dst_model",
        "topology": topology.to_string(),
        "scenarios": scenarios.iter().map(|scenario| scenario.slug()).collect::<Vec<_>>(),
        "start_seed": range.start(),
        "end_seed": range.end(),
        "seeds_per_scenario": seeds,
        "total_runs": total_runs,
        "passed_runs": total_runs - agg.failures.len(),
        "failed_runs": agg.failures.len(),
        "total_operations": agg.total_ops,
        "probes": agg.aggregate_probes.snapshot(),
        "unhit_must_hit_probes": agg.unhit,
        "expansion_gate_reports": agg.expansion_gate_reports,
        "failures": agg.failures,
    })
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::ListScenarios => {
            println!("Available RustFS DST scenarios:");
            for sc in ScenarioKind::ALL {
                println!("  {:<24} {}", sc.slug(), sc.description());
            }
            ExitCode::SUCCESS
        }
        Command::Repro {
            scenario,
            topology,
            seed,
        } => {
            ProbeRegistry::new().emit_setup_complete(serde_json::json!({
                "mode": "repro",
                "scenario": scenario.slug(),
                "topology": topology.to_string(),
                "seed": seed,
            }));
            let report = run_case(scenario, topology, seed, run_scenario);
            println!(
                "{}",
                serde_json::to_string_pretty(&report).expect("serialize ScenarioReport")
            );
            if report.passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Command::VerifyDeterminism {
            scenario,
            topology,
            seed,
        } => {
            let scenarios = match parse_scenarios(&scenario) {
                Ok(scenarios) => scenarios,
                Err(error) => {
                    eprintln!("error: {error}");
                    return ExitCode::FAILURE;
                }
            };
            ProbeRegistry::new().emit_setup_complete(serde_json::json!({
                "mode": "verify-determinism",
                "topology": topology.to_string(),
                "seed": seed,
            }));
            let mut ok = true;
            for scenario in scenarios {
                let r1 = run_case(scenario, topology, seed, run_scenario);
                let r2 = run_case(scenario, topology, seed, run_scenario);
                if !r1.passed || r1 != r2 {
                    eprintln!(
                        "FAIL replay: scenario={scenario} topo={topology} seed={seed} passed_1={} passed_2={} trace_1={} trace_2={}",
                        r1.passed, r2.passed, r1.trace_sha256, r2.trace_sha256
                    );
                    for (replay, report) in [(1, r1), (2, r2)] {
                        eprintln!(
                            "  replay {replay} operations={} probes={:?} violations={:?}",
                            report.operations, report.probes, report.violations
                        );
                    }
                    ok = false;
                } else {
                    println!(
                        "OK   {:<24} topo={topology} seed={seed} ops={:<4} trace={}",
                        scenario.slug(),
                        r1.operations,
                        &r1.trace_sha256[..16]
                    );
                }
            }
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Command::Run {
            scenario,
            topology,
            start_seed,
            seeds,
            json,
            include_model_trace,
        } => {
            let scenarios = match parse_scenarios(&scenario) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let (range, seeds) = match resolve_seed_spec(start_seed, seeds) {
                Ok(resolved) => resolved,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let Some((seeds_per_scenario, total_runs)) =
                usize::try_from(seeds).ok().and_then(|count| {
                    count
                        .checked_mul(scenarios.len())
                        .map(|total| (count, total))
                })
            else {
                eprintln!("error: campaign run count exceeds platform capacity");
                return ExitCode::FAILURE;
            };

            ProbeRegistry::new().emit_setup_complete(serde_json::json!({
                "mode": "run",
                "topology": topology.to_string(),
                "scenarios": scenarios.iter().map(|s| s.slug()).collect::<Vec<_>>(),
                "start_seed": range.start(),
                "seeds": seeds,
            }));

            let outcomes: Vec<_> = (0..total_runs)
                .into_par_iter()
                .map(|index| {
                    let scenario = scenarios[index / seeds_per_scenario];
                    let seed = range.start() + (index % seeds_per_scenario) as u64;
                    run_campaign_case(scenario, topology, seed, include_model_trace, run_scenario)
                })
                .collect();

            let agg = aggregate_campaign(outcomes, &scenarios, seeds, include_model_trace);

            if json {
                let summary =
                    build_run_json_summary(topology, &scenarios, &range, seeds, total_runs, &agg);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summary).expect("serialize summary")
                );
            } else {
                println!(
                    "RustFS DST Summary: topology={topology} seeds={range:?} runs={} passed={} failed={} ops={}",
                    total_runs,
                    total_runs - agg.failures.len(),
                    agg.failures.len(),
                    agg.total_ops,
                );
                let probes = agg.aggregate_probes.snapshot();
                if !probes.is_empty() {
                    println!(
                        "CodeProbe / Antithesis Coverage ({} properties):",
                        probes.len()
                    );
                    for (id, st) in probes {
                        println!(
                            "  [{:?}] {:<52} pass={} fail={}",
                            st.kind, id, st.pass_count, st.fail_count
                        );
                    }
                }
                for st in &agg.unhit {
                    eprintln!(
                        "UNHIT MUST-HIT PROBE: [{:?}] {} had pass_count=0 across {seeds} seeds",
                        st.kind, st.id
                    );
                }
                for fail in &agg.failures {
                    eprintln!(
                        "FAILURE: scenario={} topology={} seed={} -> repro: rustfs-dst repro --scenario {} --topology {} --seed {}",
                        fail.scenario,
                        fail.topology,
                        fail.seed,
                        fail.scenario.slug(),
                        fail.topology,
                        fail.seed
                    );
                    for v in &fail.violations {
                        eprintln!("  - [{}] {}: {}", v.invariant, v.key, v.detail);
                    }
                }
            }

            if agg.failures.is_empty() && agg.unhit.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selected_campaign_gates_its_own_storage_coverage() {
        let fence = "ecstore.stale_fence_rejected";
        assert!(!coverage_applies(fence, &[ScenarioKind::SiteReplication]));
        assert!(coverage_applies(
            fence,
            &[ScenarioKind::DistributedLockSkew]
        ));
        assert!(coverage_applies(fence, &ScenarioKind::ALL));
        assert!(coverage_applies(
            "other.sometimes",
            &[ScenarioKind::SiteReplication]
        ));
    }

    #[test]
    fn rejects_empty_or_overflowing_campaigns_and_accepts_the_final_seed() {
        assert!(seed_range(1, 0).is_err());
        assert!(seed_range(u64::MAX, 2).is_err());
        assert_eq!(
            seed_range(u64::MAX, 1).unwrap().collect::<Vec<_>>(),
            vec![u64::MAX]
        );
    }

    #[test]
    fn turns_a_scenario_panic_into_a_reproducible_failure_report() {
        let scenario = ScenarioKind::ErasureQuorum;
        let topology = TopologyKind::FourByFour;
        let report = run_case(scenario, topology, 55, |_, _, _| {
            panic!("initial write failed");
        });
        assert!(!report.passed);
        assert_eq!(report.scenario, scenario);
        assert_eq!(report.topology, topology.to_string());
        assert_eq!(report.seed, 55);
        assert_eq!(report.violations[0].invariant, "simulation_panic");
        assert_eq!(report.violations[0].detail, "initial write failed");
    }

    #[test]
    fn parses_scanner_scenario_group_aliases_without_duplicates() {
        let concurrent = parse_scenarios("scanner-concurrent").expect("scanner-concurrent");
        assert_eq!(
            concurrent,
            vec![
                ScenarioKind::ScannerAllDutiesConcurrent,
                ScenarioKind::ScannerCrossDutyOrderingChaos,
                ScenarioKind::ScannerDriveReplacementAndUnrecoverableBitrot,
            ]
        );

        let perf = parse_scenarios("scanner-perf").expect("scanner-perf");
        assert_eq!(perf, vec![ScenarioKind::ScannerFgIoIsolationAndBudget]);

        let combined =
            parse_scenarios("scanner-concurrent,scanner-perf,scanner").expect("combined aliases");
        assert_eq!(combined.len(), ScenarioKind::SCANNER.len());
        for expected in ScenarioKind::SCANNER {
            assert!(combined.contains(&expected), "missing {expected:?}");
        }
    }

    fn sample_expansion_report(seed: u64, passed: bool) -> ScenarioReport {
        let probes = ProbeRegistry::new();
        probes.reachable("pool_expansion_gates.startup_matrix", serde_json::json!({}));
        probes.always(
            "pool_expansion_gates.startup_matrix.success",
            passed,
            serde_json::json!({}),
        );
        ScenarioReport {
            scenario: ScenarioKind::PoolExpansionGates,
            topology: TopologyKind::ThreeByTwo.to_string(),
            seed,
            passed,
            operations: 50,
            trace_sha256: "a".repeat(64),
            violations: if passed {
                Vec::new()
            } else {
                vec![InvariantViolation {
                    invariant: "pool_expansion_gates.startup_matrix.success".to_string(),
                    key: "scenario".to_string(),
                    detail: "assertion failed 1 times".to_string(),
                }]
            },
            probes: probes.snapshot(),
            model_trace: vec![
                serde_json::json!({
                    "evidence_kind": "dst_model",
                    "admission_policy_commit": "7aac2a2c5b7c882e68c1ce017d8256be2feea27f",
                }),
                serde_json::json!({
                    "pool_fingerprint": "reopen",
                    "pools": [{"id": 0, "sets": [{"set": 0, "network": [{"seq": 1, "method": "put"}]}]}],
                }),
            ],
        }
    }

    #[test]
    fn default_json_omits_passing_model_trace_but_preserves_summary_and_failure_traces() {
        let scenarios = vec![ScenarioKind::PoolExpansionGates];
        let outcomes = vec![
            run_campaign_case(
                ScenarioKind::PoolExpansionGates,
                TopologyKind::ThreeByTwo,
                10,
                false,
                |_, _, seed| sample_expansion_report(seed, true),
            ),
            run_campaign_case(
                ScenarioKind::PoolExpansionGates,
                TopologyKind::ThreeByTwo,
                11,
                false,
                |_, _, seed| sample_expansion_report(seed, false),
            ),
        ];
        let agg = aggregate_campaign(outcomes, &scenarios, 2, false);
        let summary =
            build_run_json_summary(TopologyKind::ThreeByTwo, &scenarios, &(10..=11), 2, 2, &agg);

        assert_eq!(summary["passed_runs"], 1);
        assert_eq!(summary["failed_runs"], 1);
        assert_eq!(
            summary["probes"]["pool_expansion_gates.startup_matrix"]["pass_count"],
            2
        );

        let passing = &summary["expansion_gate_reports"][0];
        assert_eq!(passing["seed"], 10);
        assert_eq!(passing["passed"], true);
        assert_eq!(passing["operations"], 50);
        assert_eq!(passing["probe_count"], 2);
        assert_eq!(passing["model_trace_events"], 2);
        assert_eq!(
            passing["admission_policy_commit"],
            "7aac2a2c5b7c882e68c1ce017d8256be2feea27f"
        );
        assert!(passing.get("model_trace").is_none());
        assert!(passing.get("probes").is_none());
        let decoded: ScenarioReport =
            serde_json::from_value(passing.clone()).expect("compact report deserializes");
        assert_eq!(decoded.seed, 10);
        assert!(decoded.passed);
        assert!(decoded.model_trace.is_empty());

        let failing = &summary["failures"][0];
        assert_eq!(failing["seed"], 11);
        assert_eq!(failing["passed"], false);
        assert_eq!(
            failing["model_trace"].as_array().map(Vec::len),
            Some(2),
            "failing runs must retain full model_trace"
        );
        assert!(failing["probes"].is_object());
    }

    #[test]
    fn include_model_trace_flag_retains_full_passing_expansion_report() {
        let scenarios = vec![ScenarioKind::PoolExpansionGates];
        let outcomes = vec![run_campaign_case(
            ScenarioKind::PoolExpansionGates,
            TopologyKind::ThreeByTwo,
            2026,
            true,
            |_, _, seed| sample_expansion_report(seed, true),
        )];
        let agg = aggregate_campaign(outcomes, &scenarios, 1, true);
        let summary = build_run_json_summary(
            TopologyKind::ThreeByTwo,
            &scenarios,
            &(2026..=2026),
            1,
            1,
            &agg,
        );

        let passing = &summary["expansion_gate_reports"][0];
        assert_eq!(passing["seed"], 2026);
        assert_eq!(passing["model_trace"].as_array().map(Vec::len), Some(2));
        assert!(passing["probes"].is_object());
    }

    #[test]
    fn cli_parses_include_model_trace_flag() {
        let default_cli =
            Cli::try_parse_from(["rustfs-dst", "run", "--json"]).expect("parse default run");
        assert!(matches!(
            default_cli.command,
            Command::Run {
                json: true,
                include_model_trace: false,
                ..
            }
        ));

        let verbose_cli =
            Cli::try_parse_from(["rustfs-dst", "run", "--json", "--include-model-trace"])
                .expect("parse verbose run");
        assert!(matches!(
            verbose_cli.command,
            Command::Run {
                json: true,
                include_model_trace: true,
                ..
            }
        ));
    }

    #[test]
    fn parses_pr_regression_scenarios_and_seed_ranges() {
        let parsed =
            parse_scenarios("overwrite-recovery-fencing,bulk-delete-windowed-io").expect("slugs");
        assert_eq!(
            parsed,
            vec![
                ScenarioKind::OverwriteRecoveryFencing,
                ScenarioKind::BulkDeleteWindowedIoAndCoalescing,
            ]
        );
        let group = parse_scenarios("pr-regressions").expect("group");
        assert_eq!(group.len(), 3);

        let (range, count) = resolve_seed_spec(None, "1..=20".parse().expect("inclusive")).unwrap();
        assert_eq!(range, 1..=20);
        assert_eq!(count, 20);

        let (half_open, ho_count) =
            resolve_seed_spec(None, "5..10".parse().expect("half-open")).unwrap();
        assert_eq!(half_open, 5..=9);
        assert_eq!(ho_count, 5);

        let (by_count, cnt) = resolve_seed_spec(Some(10), "4".parse().expect("count")).unwrap();
        assert_eq!(by_count, 10..=13);
        assert_eq!(cnt, 4);

        assert!("20..=1".parse::<SeedSpec>().is_err());
        assert!(resolve_seed_spec(Some(1), "1..=20".parse().unwrap()).is_err());
    }
}
