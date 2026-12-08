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

//! Standardized Gate 1 certification verdict exporter (`--cert-report`) and
//! permanent bug-to-seed regression corpus loader (`corpus/regressions.json`).

use rustfs_dst_sim::scenarios::ScenarioKind;
use rustfs_dst_sim::topology::TopologyKind;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const CERT_SCHEMA_VERSION: u32 = 1;
pub const GATE_ID_DST: &str = "gate_1_dst";
pub const PRODUCER_RUSTFS_DST: &str = "rustfs-dst";

/// Optional candidate metadata embedded into Gate 1 certification reports.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateMetadata {
    pub version: Option<String>,
    pub source_sha: Option<String>,
    pub package_sha256: Option<String>,
}

/// Pass/fail/skip check summary inside a Gate 1 certification verdict.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertSummary {
    pub total_checks: usize,
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
}

/// DST-specific metrics inside a Gate 1 certification verdict.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertMetrics {
    pub scenarios_executed: usize,
    pub total_seeds_executed: usize,
    pub determinism_verified: bool,
}

/// Exact shared JSON contract (`schema_version: 1`) consumed by
/// `rustfs/auto-testing/scripts/release_gate/cert_gate.py`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gate1CertReport {
    pub schema_version: u32,
    pub gate_id: String,
    pub producer: String,
    pub status: String,
    pub generated_at_utc: String,
    pub candidate: CandidateMetadata,
    pub summary: CertSummary,
    pub metrics: CertMetrics,
    pub failures: Vec<serde_json::Value>,
    pub evidence_refs: Vec<String>,
}

impl Gate1CertReport {
    /// Build a Gate 1 certification verdict enforcing fail-closed status semantics:
    /// `status` is `"PASS"` if and only if `summary.failed == 0 && summary.passed > 0`,
    /// otherwise `"FAIL"`.
    pub fn build(
        candidate: CandidateMetadata,
        summary: CertSummary,
        metrics: CertMetrics,
        failures: Vec<serde_json::Value>,
        evidence_refs: Vec<String>,
    ) -> Self {
        let passed_gate = summary.failed == 0 && summary.passed > 0 && failures.is_empty();
        Self {
            schema_version: CERT_SCHEMA_VERSION,
            gate_id: GATE_ID_DST.to_string(),
            producer: PRODUCER_RUSTFS_DST.to_string(),
            status: if passed_gate {
                "PASS".to_string()
            } else {
                "FAIL".to_string()
            },
            generated_at_utc: now_iso8601_utc(),
            candidate,
            summary,
            metrics,
            failures,
            evidence_refs,
        }
    }

    pub fn write_to_path(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|err| format!("failed to create directory {}: {err}", parent.display()))?;
        }
        let body = serde_json::to_string_pretty(self)
            .map_err(|err| format!("failed to serialize Gate 1 cert report: {err}"))?;
        fs::write(path, format!("{body}\n"))
            .map_err(|err| format!("failed to write cert report {}: {err}", path.display()))
    }
}

/// Format current wall-clock UTC timestamp as ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`)
/// without external date/time dependencies.
pub fn now_iso8601_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_secs_iso8601(secs)
}

/// Convert Unix epoch seconds to ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`) using
/// Howard Hinnant's proleptic Gregorian civil-from-days algorithm.
pub fn format_unix_secs_iso8601(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

// ---------------------------------------------------------------------------
// Permanent Bug-to-Seed Regression Corpus (`corpus/regressions.json`)
// ---------------------------------------------------------------------------

/// Raw JSON representation of one pinned regression seed entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawRegressionEntry {
    pub id: String,
    pub backlog_issue: String,
    pub scenario: String,
    pub topology: String,
    pub seed: u64,
    pub description: String,
    pub required: bool,
}

#[derive(Clone, Debug, Deserialize)]
struct RegressionCorpusEnvelope {
    schema_version: Option<u32>,
    #[allow(dead_code)]
    description: Option<String>,
    entries: Vec<RawRegressionEntry>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
enum RegressionCorpusFile {
    Envelope(RegressionCorpusEnvelope),
    Array(Vec<RawRegressionEntry>),
}

/// Validated, executable regression seed entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegressionEntry {
    pub id: String,
    pub backlog_issue: String,
    pub scenario: ScenarioKind,
    pub topology: TopologyKind,
    pub seed: u64,
    pub description: String,
    pub required: bool,
}

/// Load and strictly validate a regression seed corpus file.
/// Fails closed on missing file, malformed JSON, unsupported schema version,
/// empty corpus, duplicate/empty IDs, or unknown scenario/topology slugs.
pub fn load_regression_corpus(path: &Path) -> Result<Vec<RegressionEntry>, String> {
    let raw = fs::read_to_string(path).map_err(|err| {
        format!(
            "failed to read regression corpus '{}': {err}",
            path.display()
        )
    })?;
    parse_regression_corpus_str(&raw)
}

pub fn parse_regression_corpus_str(raw: &str) -> Result<Vec<RegressionEntry>, String> {
    let parsed: RegressionCorpusFile = serde_json::from_str(raw)
        .map_err(|err| format!("invalid regression corpus JSON: {err}"))?;

    let raw_entries = match parsed {
        RegressionCorpusFile::Envelope(env) => {
            if let Some(ver) = env.schema_version
                && ver != 1
            {
                return Err(format!(
                    "unsupported regression corpus schema_version {ver} (expected 1)"
                ));
            }
            env.entries
        }
        RegressionCorpusFile::Array(entries) => entries,
    };

    if raw_entries.is_empty() {
        return Err(
            "regression corpus is empty (fail-closed: at least 1 entry required)".to_string(),
        );
    }

    let mut seen_ids = BTreeSet::new();
    let mut validated = Vec::with_capacity(raw_entries.len());
    for (idx, item) in raw_entries.into_iter().enumerate() {
        let id = item.id.trim().to_string();
        if id.is_empty() {
            return Err(format!("corpus entry #{idx} has an empty 'id'"));
        }
        if !seen_ids.insert(id.clone()) {
            return Err(format!("duplicate regression corpus id '{id}'"));
        }
        if item.backlog_issue.trim().is_empty() {
            return Err(format!("corpus entry '{id}' has an empty 'backlog_issue'"));
        }
        if item.description.trim().is_empty() {
            return Err(format!("corpus entry '{id}' has an empty 'description'"));
        }
        let scenario: ScenarioKind = item
            .scenario
            .parse()
            .map_err(|err| format!("corpus entry '{id}': {err}"))?;
        let topology: TopologyKind = item
            .topology
            .parse()
            .map_err(|err| format!("corpus entry '{id}': {err}"))?;
        validated.push(RegressionEntry {
            id,
            backlog_issue: item.backlog_issue,
            scenario,
            topology,
            seed: item.seed,
            description: item.description,
            required: item.required,
        });
    }

    Ok(validated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso8601_formatter_matches_known_utc_timestamps() {
        assert_eq!(format_unix_secs_iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_unix_secs_iso8601(1_709_164_800),
            "2024-02-29T00:00:00Z"
        );
        assert_eq!(
            format_unix_secs_iso8601(1_796_739_604),
            "2026-12-08T14:20:04Z"
        );
    }

    #[test]
    fn gate1_cert_report_enforces_fail_closed_status_contract() {
        let pass = Gate1CertReport::build(
            CandidateMetadata {
                version: Some("1.0.8-rc1".into()),
                source_sha: Some("abc123".into()),
                package_sha256: None,
            },
            CertSummary {
                total_checks: 5,
                passed: 5,
                failed: 0,
                skipped: 0,
            },
            CertMetrics {
                scenarios_executed: 5,
                total_seeds_executed: 5,
                determinism_verified: true,
            },
            Vec::new(),
            vec!["corpus/regressions.json".into()],
        );
        assert_eq!(pass.status, "PASS");
        let val = serde_json::to_value(&pass).expect("serialize");
        assert_eq!(val["schema_version"], 1);
        assert_eq!(val["gate_id"], "gate_1_dst");
        assert_eq!(val["producer"], "rustfs-dst");
        assert!(val["candidate"]["package_sha256"].is_null());

        // Zero passed checks MUST fail closed even if failed == 0.
        let empty = Gate1CertReport::build(
            CandidateMetadata::default(),
            CertSummary {
                total_checks: 0,
                passed: 0,
                failed: 0,
                skipped: 0,
            },
            CertMetrics::default(),
            Vec::new(),
            Vec::new(),
        );
        assert_eq!(empty.status, "FAIL");

        // Any failure MUST produce FAIL.
        let failed = Gate1CertReport::build(
            CandidateMetadata::default(),
            CertSummary {
                total_checks: 5,
                passed: 4,
                failed: 1,
                skipped: 0,
            },
            CertMetrics {
                scenarios_executed: 5,
                total_seeds_executed: 5,
                determinism_verified: true,
            },
            vec![serde_json::json!({"id": "x"})],
            Vec::new(),
        );
        assert_eq!(failed.status, "FAIL");
    }

    #[test]
    fn regression_corpus_loader_fails_closed_on_empty_unknown_or_duplicate() {
        assert!(parse_regression_corpus_str("[]").is_err());
        assert!(parse_regression_corpus_str(r#"{"schema_version":1,"entries":[]}"#).is_err());
        assert!(
            parse_regression_corpus_str(
                r##"[{"id":"a","backlog_issue":"#1","scenario":"does-not-exist","topology":"4x4","seed":1,"description":"d","required":true}]"##
            )
            .is_err()
        );
        assert!(
            parse_regression_corpus_str(
                r##"[{"id":"dup","backlog_issue":"#1","scenario":"cancel-safety","topology":"4x4","seed":1,"description":"d","required":true},{"id":"dup","backlog_issue":"#2","scenario":"cancel-safety","topology":"4x4","seed":2,"description":"d","required":true}]"##
            )
            .is_err()
        );

        let ok = parse_regression_corpus_str(
            r##"[{"id":"ok1","backlog_issue":"rustfs/backlog#3491","scenario":"cancel-safety","topology":"4x4","seed":2026,"description":"cancel safety","required":true}]"##,
        )
        .expect("valid bare array");
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].scenario, ScenarioKind::CancelSafety);
        assert_eq!(ok[0].topology, TopologyKind::FourByFour);
    }
}
