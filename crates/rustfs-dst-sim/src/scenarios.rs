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

//! Named deterministic simulation scenarios for RustFS DST.
//!
//! Each scenario takes `(topology, seed)` and returns a [`ScenarioReport`]
//! containing all invariant checks, CodeProbe coverage statistics, and a
//! deterministic SHA-256 execution trace digest proving bit-for-bit replay.
//!
//! Issue numbers cited by a scenario are the upstream `rustfs/rustfs` behavior
//! the model is intended to pin. A green run is not a product pass.

use crate::advanced::{
    run_concurrent_linearizability_scenario, run_fs_crash_matrix_scenario,
    run_gray_failure_fencing_scenario, run_s3_versioning_consistency_scenario,
};
use crate::ecstore::{PutConditions, SimCluster, StoreError, XlMeta};
use crate::enterprise_data::{
    run_capacity_quota_scenario, run_on_demand_migration_scenario, run_s3_tables_scenario,
};
use crate::gaps::{
    run_conditional_etag_scenario, run_ec0_fail_closed_scenario, run_ec1_heal_scenario,
    run_format_bootstrap_scenario, run_lock_congestion_scenario, run_suspended_versioning_scenario,
};
use crate::governance::{
    run_lifecycle_expiration_scenario, run_lifecycle_tag_scenario,
    run_lifecycle_transition_scenario, run_tiered_restore_scenario,
    run_tiering_management_scenario, run_worm_scenario,
};
use crate::oracle::{ConsistencyOracle, InvariantViolation};
use crate::pools::{
    run_decommission_consistency_safety_scenario, run_expansion_decommission_all_features_scenario,
    run_expansion_rebalance_all_features_scenario, run_pool_decommission_scenario,
    run_pool_expansion_scenario, run_pool_hot_reload_decommission_scenario,
    run_pool_hot_reload_expansion_scenario, run_pool_rebalance_scenario,
    run_rebalance_consistency_safety_scenario,
};
use crate::replication::{run_bucket_replication_scenario, run_site_replication_scenario};
use crate::scanner::{
    run_scanner_checkpoint_failover_scenario, run_scanner_deep_bitrot_heal_scenario,
    run_scanner_delete_recovery_enospc_scenario, run_scanner_ilm_repl_tier_coupling_scenario,
    run_scanner_mrf_heal_starvation_scenario, run_scanner_pacing_memory_pool_fence_scenario,
    run_scanner_usage_census_durability_scenario,
};
use crate::scanner_engine::{
    run_scanner_all_duties_concurrent_scenario, run_scanner_cross_duty_ordering_chaos_scenario,
    run_scanner_drive_replacement_and_unrecoverable_bitrot_scenario,
};
use crate::scanner_perf::run_scanner_fg_io_isolation_and_budget_scenario;
use crate::security_obs::{
    run_audit_logging_scenario, run_bucket_notification_scenario, run_oidc_sts_scenario,
    run_post_object_sts_scenario,
};
use crate::topology::{TopologyKind, TopologySpec};
use crate::turmoil_cluster::run_turmoil_tcp_quorum_sim_for_topology;
use rustfs_dst_faults::crash::CrashPoint;
use rustfs_dst_faults::probe::{ProbeRegistry, ProbeStats};
use rustfs_dst_faults::scheduler::{FaultAction, SwizzleClogScheduler};
use rustfs_dst_runtime::disk::{DiskFaultConfig, DiskIo};
use rustfs_dst_runtime::network::LinkFaultProfile;
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

/// Deterministic storage, scanner, and fault scenarios.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ScenarioKind {
    // --- Core Storage & Consensus Scenarios (10) ---
    /// Quorum PUT/GET/DELETE/If-Match under node loss & partitions.
    ErasureQuorum,
    /// Exhaustive RustFS `xl.meta` commit crash-point & un-fsynced power-loss matrix.
    CrashConsistency,
    /// Silent bitrot corruption on up to `parity` drives + transparent RS read & heal.
    BitrotHeal,
    /// Multipart upload staging, mid-commit crash, retry, and abort cleanup.
    MultipartCommit,
    /// Distributed quorum lock mutual exclusion under partitions & wall-clock skew.
    DistributedLockSkew,
    /// Real Tokio `turmoil` virtual-TCP multi-node partition & quorum simulation.
    TurmoilTcpCluster,
    /// Full Swizzle-Clog chaos combining partitions, asymmetric cuts, clog, crashes, bitrot, and heal.
    SwizzleClogChaos,
    /// True discrete-event multi-client concurrent PUT/GET/DELETE/CAS linearizability (Wing-Gong / Porcupine).
    ConcurrentLinearizability,
    /// Exhaustive FS & OS crash matrix (multi-drive crashes, ALICE writeback, fsyncgate, EROFS, LSE, lost writes, CorruptMeta quorum).
    FsCrashMatrix,
    /// Gray failures & fencing (fail-slow drives, monotonic drift, STW pauses, zombie writers, RLock/WLock renewal, bridge partitions).
    GrayFailureFencing,

    // --- Enterprise Domain Scenarios (20) ---
    /// #1 Multi-site active-active IAM/policy/bucket/object replication under partitions & skew.
    SiteReplication,
    /// #2 Async cross-cluster bucket version & delete-marker replication with out-of-order & loop guards.
    BucketReplication,
    /// #3 WORM Object Lock (COMPLIANCE, GOVERNANCE, Legal Hold) under hostile NTP clock jumps.
    WormObjectLock,
    /// #4 Virtual-clock lifecycle cold-tier transition racing with overwrites, outages, and crashes.
    LifecycleTransition,
    /// #5 Virtual-clock lifecycle expiration (current, noncurrent, delete markers, multipart, WORM).
    LifecycleExpiration,
    /// #6 Tag-based lifecycle management & expiration (`Prefix + Tag` AND-filter + TOCTOU re-tag barrier).
    LifecycleTagExpiration,
    /// #7 Live multi-pool expansion under concurrent S3 traffic and node restarts.
    PoolExpansion,
    /// #8 Pool decommission write-admission fence and full version drain under faults.
    PoolDecommission,
    /// #9 Multi-pool utilization rebalance under live reads/writes and crash resume.
    PoolRebalance,
    /// #10 Adversarial decommission data consistency & safety (overwrite/delete races, WORM, crash).
    DecommissionConsistencySafety,
    /// #11 Adversarial rebalance data consistency & safety (source bitrot healing, generation fence, crash).
    RebalanceConsistencySafety,
    /// #12 OIDC / STS JWT validation, rotating JWKS, IdP outage caching, and revocation.
    OidcStsAuth,
    /// #13 Bucket notification multi-target fan-out, filters, durable spill queue, and data-path isolation.
    BucketNotification,
    /// #14 Tamper-evident hash-chained audit logging, crash durability, and credential redaction.
    AuditLogging,
    /// #15 Remote tiering management, credential rotation, health flapping, and in-use deletion guard.
    TieringManagement,
    /// #16 Tiered remote data restore (`RestoreObject`), anti-rollback (#3074), and hot-cache TTL expiry.
    TieredRemoteRestore,
    /// #17 S3 Tables (Table Buckets, Namespaces, Iceberg `versionToken` CAS serializability).
    S3Tables,
    /// #18 Distributed HARD & FIFO capacity quotas (PUT, CopyObject, multipart reserve/abort, WORM safety).
    CapacityQuota,
    /// #19 On-demand lazy pull-through migration with local overwrite & tombstone shadowing.
    OnDemandMigration,
    /// #20 S3 multi-version consistency (`versionId` reads, delete-marker removal resurrection, bitrot & crash heal).
    S3VersioningConsistency,

    // --- Scanner-Centric Issue-Driven Chaos Scenarios (11) ---
    /// [S1] Scanner SATB convergence, checkpoint survival across lock timeout/errors, and leader failover (#7108, #8494, #8461, #8457, #8618, #8141, #8297, #8888).
    ScannerCheckpointFailover,
    /// [S2] Scanner usage census durability, follower dirty-journal observation, ENOENT debt safety, read-only /tmp, and ILM decrement (#9520, #9471, #9664, #9672, #8478, #8670, #6958, #8106, #8924).
    ScannerUsageCensusDurability,
    /// [S3] MRF discharge for healthy/legacy/absent objects, anti-starvation priority lanes, and stranded xl.meta.bkp convergence (#9629, #9370, #7951, #7997, #8608, #9671).
    ScannerMrfHealStarvation,
    /// [S4] Deep bitrot in-place heal (no EEXIST), xl.meta corruption, 1-byte tail truncation, stale delete-marker rejoin, and Deep pacing (#5821, #5837, #8005, #8007, #8015, #8764).
    ScannerDeepBitrotHeal,
    /// [S5] Crash mid-delete consistency, outdated generation heal, legacy residue quarantine, ENOSPC DeleteObject, and sub-quorum multipart cleanup (#9517, #8464, #9673, #9594, #9461, #9647, #9015).
    ScannerDeleteRecoveryEnospc,
    /// [S6] Scanner-hosted ILM rule deletion persistence, already-deleted expiry safety, replication backfill/HEAD-405, restore copy-back atomicity, and tier free-version recovery (#8620, #8454, #8768, #7959, #8834, #8758, #9434).
    ScannerIlmReplTierCoupling,
    /// [S7] Bounded scanner cache memory, dynamic concurrency recovery, transient drive fault recovery, >64 part probe, and pool/migration pause-backlog fencing (#8456, #8477, #9469, #7967, #8667, #7968, #8564).
    ScannerPacingMemoryPoolFence,
    /// [S8] Unified 6-duty concurrent Data Scanner (Usage, SiteRepl, ILM, BucketRepl, Bitrot, Heal/MRF) on real SimClusters verifying INV-1..INV-6.
    ScannerAllDutiesConcurrent,
    /// [S9] Cross-duty ordering chaos, all 5 scanner CrashPoints, bitrot-before-propagate, ILM-vs-SiteRepl anti-resurrection, and Swizzle-Clog faults.
    ScannerCrossDutyOrderingChaos,
    /// [S10] Discrete-event virtual-time HDD & Flash foreground I/O isolation, P95/P99 SLA, disk I/O budget adherence, and unthrottled counterexample check (INV-8).
    ScannerFgIoIsolationAndBudget,
    /// [S11] Full wiped-drive replacement rebuild alongside unrecoverable bitrot (> parity_shards) quarantine without scanner wedging (INV-7).
    ScannerDriveReplacementAndUnrecoverableBitrot,

    // --- Multi-Pool Expansion + Concurrent All-Features & Zero-Downtime Hot-Reload Scenarios (4) ---
    /// [C1] Live 3x2/4x4 multi-pool expansion followed by Pool Decommission under concurrent S3 CRUD, Multipart, CAS, WORM, ILM, Quota, and Bitrot healing.
    ExpansionDecommissionAllFeatures,
    /// [C2] Live 3x2/4x4 multi-pool expansion followed by Pool Rebalance under concurrent S3 CRUD, Multipart, CAS, WORM, ILM, Quota, and Bitrot healing.
    ExpansionRebalanceAllFeatures,
    /// [C3] 4-phase Nginx-style zero-downtime live pool expansion (maintenance mode, config/preflight guards, 2PC joining-peer barrier, unchanged PIDs across 3x2 1->4 pools and 4x4 1->3 pools).
    PoolHotReloadExpansion,
    /// [C4] 4-phase zero-downtime pool decommission removal (decommission maintenance mode, undrained/self-removal/unresolved/write-gate guards, live drain + bitrot/WORM safety, Pool 0 physical retirement with unchanged surviving PIDs).
    PoolHotReloadDecommission,

    // --- Gap scenarios. Issue numbers are intent, not a product pass. ---
    /// EC:0 / 1x1 missing data shard and Range GET fail closed (rustfs/rustfs#9764).
    Ec0FailClosed,
    /// Suspended versioning null delete marker stays `isLatest` (rustfs/rustfs#9713).
    SuspendedVersioning,
    /// PostObject form `x-amz-security-token` (rustfs/rustfs#9730, #1073).
    PostObjectSts,
    /// Lock-timeout schedule and Head/GET coherence (rustfs/rustfs#9329, #8822, #9586, #9518, #9028).
    LockCongestion,
    /// format.json / bootstrap / ready-with-zero-drives (rustfs/rustfs#9270, #9509, #9511, #9553, #9627).
    FormatBootstrap,
    /// Quoted and unquoted conditional ETags (rustfs/rustfs#1458, #9136).
    ConditionalEtag,
    /// EC:1 heal of one missing shard (rustfs/rustfs#8953).
    Ec1Heal,
}

impl ScenarioKind {
    pub const CORE: [ScenarioKind; 10] = [
        ScenarioKind::ErasureQuorum,
        ScenarioKind::CrashConsistency,
        ScenarioKind::BitrotHeal,
        ScenarioKind::MultipartCommit,
        ScenarioKind::DistributedLockSkew,
        ScenarioKind::TurmoilTcpCluster,
        ScenarioKind::SwizzleClogChaos,
        ScenarioKind::ConcurrentLinearizability,
        ScenarioKind::FsCrashMatrix,
        ScenarioKind::GrayFailureFencing,
    ];

    pub const ENTERPRISE: [ScenarioKind; 20] = [
        ScenarioKind::SiteReplication,
        ScenarioKind::BucketReplication,
        ScenarioKind::WormObjectLock,
        ScenarioKind::LifecycleTransition,
        ScenarioKind::LifecycleExpiration,
        ScenarioKind::LifecycleTagExpiration,
        ScenarioKind::PoolExpansion,
        ScenarioKind::PoolDecommission,
        ScenarioKind::PoolRebalance,
        ScenarioKind::DecommissionConsistencySafety,
        ScenarioKind::RebalanceConsistencySafety,
        ScenarioKind::OidcStsAuth,
        ScenarioKind::BucketNotification,
        ScenarioKind::AuditLogging,
        ScenarioKind::TieringManagement,
        ScenarioKind::TieredRemoteRestore,
        ScenarioKind::S3Tables,
        ScenarioKind::CapacityQuota,
        ScenarioKind::OnDemandMigration,
        ScenarioKind::S3VersioningConsistency,
    ];

    pub const SCANNER: [ScenarioKind; 11] = [
        ScenarioKind::ScannerCheckpointFailover,
        ScenarioKind::ScannerUsageCensusDurability,
        ScenarioKind::ScannerMrfHealStarvation,
        ScenarioKind::ScannerDeepBitrotHeal,
        ScenarioKind::ScannerDeleteRecoveryEnospc,
        ScenarioKind::ScannerIlmReplTierCoupling,
        ScenarioKind::ScannerPacingMemoryPoolFence,
        ScenarioKind::ScannerAllDutiesConcurrent,
        ScenarioKind::ScannerCrossDutyOrderingChaos,
        ScenarioKind::ScannerFgIoIsolationAndBudget,
        ScenarioKind::ScannerDriveReplacementAndUnrecoverableBitrot,
    ];

    pub const COMPOSITE: [ScenarioKind; 4] = [
        ScenarioKind::ExpansionDecommissionAllFeatures,
        ScenarioKind::ExpansionRebalanceAllFeatures,
        ScenarioKind::PoolHotReloadExpansion,
        ScenarioKind::PoolHotReloadDecommission,
    ];

    pub const GAPS: [ScenarioKind; 7] = [
        ScenarioKind::Ec0FailClosed,
        ScenarioKind::SuspendedVersioning,
        ScenarioKind::PostObjectSts,
        ScenarioKind::LockCongestion,
        ScenarioKind::FormatBootstrap,
        ScenarioKind::ConditionalEtag,
        ScenarioKind::Ec1Heal,
    ];

    pub const ALL: [ScenarioKind; 52] = [
        ScenarioKind::ErasureQuorum,
        ScenarioKind::CrashConsistency,
        ScenarioKind::BitrotHeal,
        ScenarioKind::MultipartCommit,
        ScenarioKind::DistributedLockSkew,
        ScenarioKind::TurmoilTcpCluster,
        ScenarioKind::SwizzleClogChaos,
        ScenarioKind::ConcurrentLinearizability,
        ScenarioKind::FsCrashMatrix,
        ScenarioKind::GrayFailureFencing,
        ScenarioKind::SiteReplication,
        ScenarioKind::BucketReplication,
        ScenarioKind::WormObjectLock,
        ScenarioKind::LifecycleTransition,
        ScenarioKind::LifecycleExpiration,
        ScenarioKind::LifecycleTagExpiration,
        ScenarioKind::PoolExpansion,
        ScenarioKind::PoolDecommission,
        ScenarioKind::PoolRebalance,
        ScenarioKind::DecommissionConsistencySafety,
        ScenarioKind::RebalanceConsistencySafety,
        ScenarioKind::OidcStsAuth,
        ScenarioKind::BucketNotification,
        ScenarioKind::AuditLogging,
        ScenarioKind::TieringManagement,
        ScenarioKind::TieredRemoteRestore,
        ScenarioKind::S3Tables,
        ScenarioKind::CapacityQuota,
        ScenarioKind::OnDemandMigration,
        ScenarioKind::S3VersioningConsistency,
        ScenarioKind::ScannerCheckpointFailover,
        ScenarioKind::ScannerUsageCensusDurability,
        ScenarioKind::ScannerMrfHealStarvation,
        ScenarioKind::ScannerDeepBitrotHeal,
        ScenarioKind::ScannerDeleteRecoveryEnospc,
        ScenarioKind::ScannerIlmReplTierCoupling,
        ScenarioKind::ScannerPacingMemoryPoolFence,
        ScenarioKind::ScannerAllDutiesConcurrent,
        ScenarioKind::ScannerCrossDutyOrderingChaos,
        ScenarioKind::ScannerFgIoIsolationAndBudget,
        ScenarioKind::ScannerDriveReplacementAndUnrecoverableBitrot,
        ScenarioKind::ExpansionDecommissionAllFeatures,
        ScenarioKind::ExpansionRebalanceAllFeatures,
        ScenarioKind::PoolHotReloadExpansion,
        ScenarioKind::PoolHotReloadDecommission,
        ScenarioKind::Ec0FailClosed,
        ScenarioKind::SuspendedVersioning,
        ScenarioKind::PostObjectSts,
        ScenarioKind::LockCongestion,
        ScenarioKind::FormatBootstrap,
        ScenarioKind::ConditionalEtag,
        ScenarioKind::Ec1Heal,
    ];

    /// Whether this scenario has the peers and storage layout its workload exercises.
    pub fn supports_topology(self, topology: TopologyKind) -> bool {
        if topology == TopologyKind::ThreeByOne {
            // The EC:1 topology is exercised by the gap suite. Other fault matrices
            // can combine two failed drives, exceeding this layout's parity budget.
            return Self::GAPS.contains(&self);
        }
        // These fixtures remove or corrupt a drive while requiring a surviving copy.
        topology != TopologyKind::OneByOne
            || !matches!(
                self,
                Self::ScannerAllDutiesConcurrent
                    | Self::ScannerCrossDutyOrderingChaos
                    | Self::ScannerFgIoIsolationAndBudget
                    | Self::ScannerDriveReplacementAndUnrecoverableBitrot
                    | Self::PoolHotReloadDecommission
            )
    }

    pub const fn slug(self) -> &'static str {
        match self {
            Self::ErasureQuorum => "erasure-quorum",
            Self::CrashConsistency => "crash-consistency",
            Self::BitrotHeal => "bitrot-heal",
            Self::MultipartCommit => "multipart-commit",
            Self::DistributedLockSkew => "distributed-lock-skew",
            Self::TurmoilTcpCluster => "turmoil-tcp-cluster",
            Self::SwizzleClogChaos => "swizzle-clog-chaos",
            Self::ConcurrentLinearizability => "concurrent-linearizability",
            Self::FsCrashMatrix => "fs-crash-matrix",
            Self::GrayFailureFencing => "gray-failure-fencing",
            Self::SiteReplication => "site-replication",
            Self::BucketReplication => "bucket-replication",
            Self::WormObjectLock => "worm-object-lock",
            Self::LifecycleTransition => "lifecycle-transition",
            Self::LifecycleExpiration => "lifecycle-expiration",
            Self::LifecycleTagExpiration => "lifecycle-tag-expiration",
            Self::PoolExpansion => "pool-expansion",
            Self::PoolDecommission => "pool-decommission",
            Self::PoolRebalance => "pool-rebalance",
            Self::DecommissionConsistencySafety => "decommission-consistency-safety",
            Self::RebalanceConsistencySafety => "rebalance-consistency-safety",
            Self::OidcStsAuth => "oidc-sts-auth",
            Self::BucketNotification => "bucket-notification",
            Self::AuditLogging => "audit-logging",
            Self::TieringManagement => "tiering-management",
            Self::TieredRemoteRestore => "tiered-remote-restore",
            Self::S3Tables => "s3-tables",
            Self::CapacityQuota => "capacity-quota",
            Self::OnDemandMigration => "on-demand-migration",
            Self::S3VersioningConsistency => "s3-versioning-consistency",
            Self::ScannerCheckpointFailover => "scanner-checkpoint-failover",
            Self::ScannerUsageCensusDurability => "scanner-usage-census-durability",
            Self::ScannerMrfHealStarvation => "scanner-mrf-heal-starvation",
            Self::ScannerDeepBitrotHeal => "scanner-deep-bitrot-heal",
            Self::ScannerDeleteRecoveryEnospc => "scanner-delete-recovery-and-enospc",
            Self::ScannerIlmReplTierCoupling => "scanner-ilm-repl-tier-coupling",
            Self::ScannerPacingMemoryPoolFence => "scanner-pacing-memory-and-pool-fence",
            Self::ScannerAllDutiesConcurrent => "scanner-all-duties-concurrent",
            Self::ScannerCrossDutyOrderingChaos => "scanner-cross-duty-ordering-chaos",
            Self::ScannerFgIoIsolationAndBudget => "scanner-fg-io-isolation-and-budget",
            Self::ScannerDriveReplacementAndUnrecoverableBitrot => {
                "scanner-drive-replacement-and-unrecoverable-bitrot"
            }
            Self::ExpansionDecommissionAllFeatures => "expansion-decommission-all-features",
            Self::ExpansionRebalanceAllFeatures => "expansion-rebalance-all-features",
            Self::PoolHotReloadExpansion => "pool-hot-reload-expansion",
            Self::PoolHotReloadDecommission => "pool-hot-reload-decommission",
            Self::Ec0FailClosed => "ec0-fail-closed",
            Self::SuspendedVersioning => "suspended-versioning",
            Self::PostObjectSts => "post-object-sts",
            Self::LockCongestion => "lock-congestion",
            Self::FormatBootstrap => "format-bootstrap",
            Self::ConditionalEtag => "conditional-etag",
            Self::Ec1Heal => "ec1-heal",
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::ErasureQuorum => {
                "Quorum PUT/GET/DELETE/If-Match linearizability under node loss and network partitions"
            }
            Self::CrashConsistency => {
                "Exhaustive RustFS xl.meta commit CrashPoint and un-fsynced power-loss matrix"
            }
            Self::BitrotHeal => {
                "Silent bitrot injection up to parity limit with transparent RS reconstruction and healing"
            }
            Self::MultipartCommit => {
                "Multipart upload staging, crash-mid-commit atomicity, retry, and abort reclamation"
            }
            Self::DistributedLockSkew => {
                "Distributed quorum lock mutual exclusion and fencing under partitions and clock skew"
            }
            Self::TurmoilTcpCluster => {
                "Real Tokio turmoil virtual-TCP multi-node RS quorum cluster with disk crash and partitions"
            }
            Self::SwizzleClogChaos => {
                "Full Swizzle-Clog chaos: asymmetric/bridge cuts, pauses, reply drops, crashes, drive faults, and convergence"
            }
            Self::ConcurrentLinearizability => {
                "True discrete-event multi-client concurrent PUT/GET/DELETE/CAS linearizability (Wing-Gong / Porcupine)"
            }
            Self::FsCrashMatrix => {
                "Exhaustive 9-point CrashPoint matrix, ALICE reordered writeback, fsyncgate, EROFS, LSE, lost writes, and CorruptMeta quorum"
            }
            Self::GrayFailureFencing => {
                "Fail-slow drives, monotonic clock drift, STW pauses, zombie stale-fence rejection, RLock/WLock renewal, and bridge partitions"
            }
            Self::SiteReplication => {
                "[#1] Multi-site active-active IAM/policy/bucket/object replication under partitions, crashes, and clock skew"
            }
            Self::BucketReplication => {
                "[#2] Cross-cluster version & delete-marker replication under target outage, out-of-order packets, and loop guards"
            }
            Self::WormObjectLock => {
                "[#3] WORM COMPLIANCE/GOVERNANCE/LegalHold immunity against hostile +/-1y NTP jumps and bypass attacks"
            }
            Self::LifecycleTransition => {
                "[#4] Virtual-clock cold-tier transition racing with client overwrites, tier outages, and crashes"
            }
            Self::LifecycleExpiration => {
                "[#5] Virtual-clock current/noncurrent/delete-marker/multipart expiration with WORM lock immunity"
            }
            Self::LifecycleTagExpiration => {
                "[#6] Tag-based lifecycle AND-filters with TOCTOU generation re-check under concurrent re-tagging"
            }
            Self::PoolExpansion => {
                "[#7] Live multi-pool expansion with zero-downtime reads and exact cross-pool listing union"
            }
            Self::PoolDecommission => {
                "[#8] Pool decommission write-admission fence and full version drain across faults"
            }
            Self::PoolRebalance => {
                "[#9] Cross-pool utilization rebalance under live S3 traffic with zero missing or duplicate keys"
            }
            Self::DecommissionConsistencySafety => {
                "[#10] Decommission overwrite/delete race barriers, WORM metadata preservation, and crash durability"
            }
            Self::RebalanceConsistencySafety => {
                "[#11] Rebalance source-shard bitrot RS-healing, generation fences, and destination-before-source ordering"
            }
            Self::OidcStsAuth => {
                "[#12] OIDC/STS JWT validation, JWKS rotation, IdP outage caching, clock skew, and subject revocation"
            }
            Self::BucketNotification => {
                "[#13] Multi-target bucket notification fan-out, filters, crash-durable spill queue, and non-blocking S3 writes"
            }
            Self::AuditLogging => {
                "[#14] Hash-chained crash-durable audit trail with zero missing entries and strict credential redaction"
            }
            Self::TieringManagement => {
                "[#15] Remote cold-tier registry, credential rotation, health flapping, and in-use deletion guard"
            }
            Self::TieredRemoteRestore => {
                "[#16] RestoreObject bit-exactness, anti-rollback (#3074), and virtual-clock hot-cache TTL expiry"
            }
            Self::S3Tables => {
                "[#17] S3 Tables catalog and Iceberg versionToken CAS serializability across crashes"
            }
            Self::CapacityQuota => {
                "[#18] Distributed HARD & FIFO bucket quotas covering PUT, CopyObject, multipart aborts, and WORM locks"
            }
            Self::OnDemandMigration => {
                "[#19] Lazy pull-through migration from legacy S3/MinIO with strict overwrite & tombstone shadowing"
            }
            Self::S3VersioningConsistency => {
                "[#20] S3 multi-version consistency: versionId reads, delete-marker resurrection, bitrot RS recovery, and heal"
            }
            Self::ScannerCheckpointFailover => {
                "[S1] Scanner SATB convergence under continuous writes, checkpoint failover, lock-timeout resilience, and cycle_mismatch recovery"
            }
            Self::ScannerUsageCensusDurability => {
                "[S2] Scanner usage census durability, follower dirty-journal observation, ENOENT debt safety, read-only /tmp fallback, and ILM decrement"
            }
            Self::ScannerMrfHealStarvation => {
                "[S3] MRF discharge for healthy/legacy/absent objects, anti-starvation heal lanes, and stranded xl.meta.bkp convergence"
            }
            Self::ScannerDeepBitrotHeal => {
                "[S4] Deep bitrot in-place heal (no EEXIST), xl.meta corruption, 1-byte tail truncation, stale delete-marker rejoin, and Deep pacing"
            }
            Self::ScannerDeleteRecoveryEnospc => {
                "[S5] Mid-delete crash consistency, outdated generation heal, legacy residue quarantine, ENOSPC DeleteObject, and sub-quorum multipart cleanup"
            }
            Self::ScannerIlmReplTierCoupling => {
                "[S6] Scanner-driven deleted ILM persistence, already-deleted expiry safety, replication backfill/HEAD-405, restore atomicity, and tier recovery"
            }
            Self::ScannerPacingMemoryPoolFence => {
                "[S7] Bounded scanner cache memory, dynamic concurrency recovery, drive fault recovery, >64 part probe, and pool/migration pause-backlog fencing"
            }
            Self::ScannerAllDutiesConcurrent => {
                "[S8] Unified 6-duty concurrent Data Scanner (Usage, SiteRepl, ILM, BucketRepl, Bitrot, Heal/MRF) on real SimClusters verifying INV-1..INV-6"
            }
            Self::ScannerCrossDutyOrderingChaos => {
                "[S9] Cross-duty ordering chaos, all 5 scanner CrashPoints, bitrot-before-propagate, ILM-vs-SiteRepl anti-resurrection, and Swizzle-Clog faults"
            }
            Self::ScannerFgIoIsolationAndBudget => {
                "[S10] Discrete-event virtual-time HDD & Flash foreground I/O isolation, P95/P99 SLA, disk I/O budget adherence, and unthrottled counterexample check (INV-8)"
            }
            Self::ScannerDriveReplacementAndUnrecoverableBitrot => {
                "[S11] Full wiped-drive replacement rebuild alongside unrecoverable bitrot (> parity_shards) quarantine without scanner wedging (INV-7)"
            }
            Self::ExpansionDecommissionAllFeatures => {
                "[C1] Live 3x2/4x4 multi-pool expansion + Pool Decommission under concurrent S3 CRUD, Multipart, CAS, WORM, ILM, Quota, and Bitrot RS-healing"
            }
            Self::ExpansionRebalanceAllFeatures => {
                "[C2] Live 3x2/4x4 multi-pool expansion + Pool Rebalance under concurrent S3 CRUD, Multipart, CAS, WORM, ILM, Quota, and Bitrot RS-healing"
            }
            Self::PoolHotReloadExpansion => {
                "[C3] Zero-downtime 4-phase live pool expansion with maintenance mode, config/preflight guards, 2PC joining-peer barrier, and preserved PIDs"
            }
            Self::PoolHotReloadDecommission => {
                "[C4] Zero-downtime 4-phase live pool decommission removal with maintenance guards, drain safety, physical Pool 0 retirement, and preserved surviving PIDs"
            }
            Self::Ec0FailClosed => {
                "[G01/G20] SimECStore EC:0 and 1x1: a missing data shard must fail GET and Range GET, never 206 (intent: rustfs#9764)"
            }
            Self::SuspendedVersioning => {
                "[G03] Suspended versioning keeps the null delete marker isLatest over a newer object (intent: rustfs#9713)"
            }
            Self::PostObjectSts => {
                "[G02] PostObject accepts x-amz-security-token from the form field and rejects a bad token (intent: rustfs#9730, #1073)"
            }
            Self::LockCongestion => {
                "[G08] Quorum lock budget does not 503 on one straggler; Head 200 implies GET is not SlowDown (intent: rustfs#9329, #8822, #9586, #9518, #9028)"
            }
            Self::FormatBootstrap => {
                "[G09] format.json retry, poisoned format, rebuild, and DNS zero-drive ready fail closed (intent: rustfs#9270, #9509, #9511, #9553, #9627)"
            }
            Self::ConditionalEtag => {
                "[G06] Quoted and unquoted ETags plus conditional GET metadata (intent: rustfs#1458, #9136)"
            }
            Self::Ec1Heal => {
                "[G10] 3-node EC:1 heals one missing data shard and fails closed past parity (intent: rustfs#8953)"
            }
        }
    }
}

impl fmt::Display for ScenarioKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.slug())
    }
}

impl FromStr for ScenarioKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        for kind in Self::ALL {
            if kind.slug().eq_ignore_ascii_case(s.trim()) {
                return Ok(kind);
            }
        }
        Err(format!(
            "unknown scenario '{s}' (available: {})",
            Self::ALL
                .iter()
                .map(|k| k.slug())
                .collect::<Vec<_>>()
                .join(", ")
        ))
    }
}

/// Complete report produced by one deterministic `(scenario, topology, seed)` run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioReport {
    pub scenario: ScenarioKind,
    pub topology: String,
    pub seed: u64,
    pub passed: bool,
    pub operations: u64,
    pub trace_sha256: String,
    pub violations: Vec<InvariantViolation>,
    pub probes: BTreeMap<String, ProbeStats>,
}

/// Execute a single deterministic simulation scenario on a single-threaded Tokio
/// runtime so scheduling order is 100% deterministic for any given seed.
pub fn run_scenario(scenario: ScenarioKind, topology: TopologyKind, seed: u64) -> ScenarioReport {
    if scenario == ScenarioKind::TurmoilTcpCluster {
        return run_turmoil_scenario(topology.spec(), seed);
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build deterministic current-thread tokio runtime");
    rt.block_on(run_scenario_async(scenario, topology.spec(), seed))
}

fn run_turmoil_scenario(topology: TopologySpec, seed: u64) -> ScenarioReport {
    match run_turmoil_tcp_quorum_sim_for_topology(topology, seed) {
        Ok(rep) => {
            let mut violations = Vec::new();
            for probe in rep.probes.values().filter(|p| p.is_violated()) {
                let invariant = probe.id.strip_prefix("invariant.").unwrap_or(&probe.id);
                violations.push(InvariantViolation {
                    invariant: invariant.to_string(),
                    key: "turmoil_cluster".to_string(),
                    detail: format!("assertion failed {} times", probe.fail_count),
                });
            }
            ScenarioReport {
                scenario: ScenarioKind::TurmoilTcpCluster,
                topology: topology.name.to_string(),
                seed,
                passed: violations.is_empty(),
                operations: rep.committed_writes
                    + rep.rejected_partition_writes
                    + rep.verified_reads,
                trace_sha256: rep.trace_sha256,
                violations,
                probes: rep.probes,
            }
        }
        Err(err) => ScenarioReport {
            scenario: ScenarioKind::TurmoilTcpCluster,
            topology: topology.name.to_string(),
            seed,
            passed: false,
            operations: 0,
            trace_sha256: String::new(),
            violations: vec![InvariantViolation {
                invariant: "turmoil_tcp_quorum".to_string(),
                key: "cluster".to_string(),
                detail: err,
            }],
            probes: BTreeMap::new(),
        },
    }
}

fn hash_trace_events(extra_events: &[String]) -> String {
    let mut hasher = Sha256::new();
    for ev in extra_events {
        hasher.update(b"E:");
        hasher.update(ev.as_bytes());
        hasher.update(b"\n");
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hash_trace(cluster: &SimCluster, extra_events: &[String]) -> String {
    let mut hasher = Sha256::new();
    for ev in extra_events {
        hasher.update(b"E:");
        hasher.update(ev.as_bytes());
        hasher.update(b"\n");
    }
    for net_ev in cluster.network.trace_snapshot() {
        hasher.update(b"N:");
        hasher.update(net_ev.seq.to_le_bytes());
        hasher.update(net_ev.at_ms.to_le_bytes());
        hasher.update(net_ev.from.as_bytes());
        hasher.update(b"->");
        hasher.update(net_ev.to.as_bytes());
        hasher.update(net_ev.method.as_bytes());
        hasher.update(net_ev.outcome.as_bytes());
    }
    for (node_id, env) in &cluster.nodes {
        for (idx, disk) in env.disks.iter().enumerate() {
            hasher.update(b"D:");
            hasher.update(node_id.as_bytes());
            hasher.update((idx as u64).to_le_bytes());
            hasher.update(disk.durable_state_hash());
        }
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn deterministic_payload(rng: &SimRng, min_len: usize, max_len: usize) -> Vec<u8> {
    let len = min_len + rng.gen_range_usize(max_len - min_len + 1);
    let mut buf = vec![0u8; len];
    rng.fill_bytes(&mut buf);
    buf
}

async fn run_scenario_async(
    scenario: ScenarioKind,
    topology: TopologySpec,
    seed: u64,
) -> ScenarioReport {
    let mut trace = Vec::new();
    let uses_shared_cluster = matches!(
        scenario,
        ScenarioKind::ErasureQuorum
            | ScenarioKind::CrashConsistency
            | ScenarioKind::BitrotHeal
            | ScenarioKind::MultipartCommit
            | ScenarioKind::DistributedLockSkew
            | ScenarioKind::SwizzleClogChaos
    );

    let (ops, trace_sha256, probes, oracle) = if uses_shared_cluster {
        let mut cluster = SimCluster::new(topology, seed);
        cluster.probes.emit_setup_complete(json!({
            "scenario": scenario.slug(),
            "topology": topology.name,
            "seed": seed,
        }));
        let mut oracle = ConsistencyOracle::new(cluster.probes.clone());
        let workload_rng = cluster.rng.fork("workload");
        let ops = match scenario {
            ScenarioKind::ErasureQuorum => {
                scenario_erasure_quorum(&cluster, &mut oracle, &workload_rng, &mut trace).await
            }
            ScenarioKind::CrashConsistency => {
                scenario_crash_consistency(&cluster, &mut oracle, &workload_rng, &mut trace).await
            }
            ScenarioKind::BitrotHeal => {
                scenario_bitrot_heal(&cluster, &mut oracle, &workload_rng, &mut trace).await
            }
            ScenarioKind::MultipartCommit => {
                scenario_multipart_commit(&mut cluster, &mut oracle, &workload_rng, &mut trace)
                    .await
            }
            ScenarioKind::DistributedLockSkew => {
                scenario_distributed_lock_skew(&cluster, &mut oracle, &workload_rng, &mut trace)
                    .await
            }
            ScenarioKind::SwizzleClogChaos => {
                scenario_swizzle_clog_chaos(&cluster, &mut oracle, &workload_rng, &mut trace).await
            }
            _ => unreachable!("checked uses_shared_cluster"),
        };
        let trace_sha256 = hash_trace(&cluster, &trace);
        let probes = cluster.probes.snapshot();
        (ops, trace_sha256, probes, oracle)
    } else {
        let probe_reg = ProbeRegistry::new();
        probe_reg.emit_setup_complete(json!({
            "scenario": scenario.slug(),
            "topology": topology.name,
            "seed": seed,
        }));
        let mut oracle = ConsistencyOracle::new(probe_reg.clone());
        let ops = match scenario {
            ScenarioKind::ConcurrentLinearizability => {
                run_concurrent_linearizability_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::FsCrashMatrix => {
                run_fs_crash_matrix_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::GrayFailureFencing => {
                run_gray_failure_fencing_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::SiteReplication => {
                run_site_replication_scenario(seed, probe_reg.clone(), &mut oracle, &mut trace)
                    .await
            }
            ScenarioKind::BucketReplication => {
                run_bucket_replication_scenario(seed, probe_reg.clone(), &mut oracle, &mut trace)
                    .await
            }
            ScenarioKind::WormObjectLock => {
                run_worm_scenario(seed, probe_reg.clone(), &mut oracle, &mut trace).await
            }
            ScenarioKind::LifecycleTransition => {
                run_lifecycle_transition_scenario(seed, probe_reg.clone(), &mut oracle, &mut trace)
                    .await
            }
            ScenarioKind::LifecycleExpiration => {
                run_lifecycle_expiration_scenario(seed, probe_reg.clone(), &mut oracle, &mut trace)
                    .await
            }
            ScenarioKind::LifecycleTagExpiration => {
                run_lifecycle_tag_scenario(seed, probe_reg.clone(), &mut oracle, &mut trace).await
            }
            ScenarioKind::PoolExpansion => {
                run_pool_expansion_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::PoolDecommission => {
                run_pool_decommission_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::PoolRebalance => {
                run_pool_rebalance_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::DecommissionConsistencySafety => {
                run_decommission_consistency_safety_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::RebalanceConsistencySafety => {
                run_rebalance_consistency_safety_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::OidcStsAuth => {
                run_oidc_sts_scenario(seed, probe_reg.clone(), &mut oracle, &mut trace).await
            }
            ScenarioKind::BucketNotification => {
                run_bucket_notification_scenario(seed, probe_reg.clone(), &mut oracle, &mut trace)
                    .await
            }
            ScenarioKind::AuditLogging => {
                run_audit_logging_scenario(seed, probe_reg.clone(), &mut oracle, &mut trace).await
            }
            ScenarioKind::TieringManagement => {
                run_tiering_management_scenario(seed, probe_reg.clone(), &mut oracle, &mut trace)
                    .await
            }
            ScenarioKind::TieredRemoteRestore => {
                run_tiered_restore_scenario(seed, probe_reg.clone(), &mut oracle, &mut trace).await
            }
            ScenarioKind::S3Tables => {
                run_s3_tables_scenario(seed, probe_reg.clone(), &mut oracle, &mut trace).await
            }
            ScenarioKind::CapacityQuota => {
                run_capacity_quota_scenario(seed, probe_reg.clone(), &mut oracle, &mut trace).await
            }
            ScenarioKind::OnDemandMigration => {
                run_on_demand_migration_scenario(seed, probe_reg.clone(), &mut oracle, &mut trace)
                    .await
            }
            ScenarioKind::S3VersioningConsistency => {
                run_s3_versioning_consistency_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::ScannerCheckpointFailover => {
                run_scanner_checkpoint_failover_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::ScannerUsageCensusDurability => {
                run_scanner_usage_census_durability_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::ScannerMrfHealStarvation => {
                run_scanner_mrf_heal_starvation_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::ScannerDeepBitrotHeal => {
                run_scanner_deep_bitrot_heal_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::ScannerDeleteRecoveryEnospc => {
                run_scanner_delete_recovery_enospc_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::ScannerIlmReplTierCoupling => {
                run_scanner_ilm_repl_tier_coupling_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::ScannerPacingMemoryPoolFence => {
                run_scanner_pacing_memory_pool_fence_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::ExpansionDecommissionAllFeatures => {
                run_expansion_decommission_all_features_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::ExpansionRebalanceAllFeatures => {
                run_expansion_rebalance_all_features_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::ScannerAllDutiesConcurrent => {
                run_scanner_all_duties_concurrent_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::ScannerCrossDutyOrderingChaos => {
                run_scanner_cross_duty_ordering_chaos_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::ScannerFgIoIsolationAndBudget => {
                run_scanner_fg_io_isolation_and_budget_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::ScannerDriveReplacementAndUnrecoverableBitrot => {
                run_scanner_drive_replacement_and_unrecoverable_bitrot_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::PoolHotReloadExpansion => {
                run_pool_hot_reload_expansion_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::PoolHotReloadDecommission => {
                run_pool_hot_reload_decommission_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::Ec0FailClosed => {
                run_ec0_fail_closed_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::SuspendedVersioning => {
                run_suspended_versioning_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::PostObjectSts => {
                run_post_object_sts_scenario(seed, probe_reg.clone(), &mut oracle, &mut trace).await
            }
            ScenarioKind::LockCongestion => {
                run_lock_congestion_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::FormatBootstrap => {
                run_format_bootstrap_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::ConditionalEtag => {
                run_conditional_etag_scenario(
                    topology,
                    seed,
                    probe_reg.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            }
            ScenarioKind::Ec1Heal => {
                run_ec1_heal_scenario(topology, seed, probe_reg.clone(), &mut oracle, &mut trace)
                    .await
            }
            ScenarioKind::TurmoilTcpCluster
            | ScenarioKind::ErasureQuorum
            | ScenarioKind::CrashConsistency
            | ScenarioKind::BitrotHeal
            | ScenarioKind::MultipartCommit
            | ScenarioKind::DistributedLockSkew
            | ScenarioKind::SwizzleClogChaos => 0,
        };
        let trace_sha256 = hash_trace_events(&trace);
        let probes = probe_reg.snapshot();
        (ops, trace_sha256, probes, oracle)
    };

    let mut violations = oracle.violations().to_vec();
    for probe in probes.values().filter(|probe| probe.is_violated()) {
        let invariant = probe.id.strip_prefix("invariant.").unwrap_or(&probe.id);
        if !violations
            .iter()
            .any(|violation| violation.invariant == invariant)
        {
            violations.push(InvariantViolation {
                invariant: invariant.to_string(),
                key: "scenario".to_string(),
                detail: format!("assertion failed {} times", probe.fail_count),
            });
        }
    }
    ScenarioReport {
        scenario,
        topology: topology.name.to_string(),
        seed,
        passed: violations.is_empty(),
        operations: ops,
        trace_sha256,
        violations,
        probes,
    }
}

async fn scenario_erasure_quorum(
    cluster: &SimCluster,
    oracle: &mut ConsistencyOracle,
    rng: &SimRng,
    trace: &mut Vec<String>,
) -> u64 {
    let nodes = cluster.topology.node_ids();
    let bucket = "dst-quorum";
    let keys: Vec<String> = (0..4).map(|i| format!("obj-{i}")).collect();
    let mut ops = 0u64;

    // 1. Seed initial objects on healthy cluster + test If-None-Match: * precondition.
    for key in &keys {
        let via = &nodes[rng.gen_range_usize(nodes.len())];
        let payload = deterministic_payload(rng, 256, 2048);
        let full = format!("{bucket}/{key}");
        let hash = oracle.record_submitted_payload(&full, &payload);
        let res = cluster
            .put_object(
                via,
                bucket,
                key,
                &payload,
                PutConditions {
                    if_none_match_any: true,
                    ..PutConditions::default()
                },
            )
            .await
            .expect("initial If-None-Match put must succeed");
        oracle.record_acked_put(&full, res.generation, res.version_id, hash.clone());
        trace.push(format!("put:{full}:g{}", res.generation));
        ops += 1;

        // Second If-None-Match: * must fail with PreconditionFailed.
        let dup = cluster
            .put_object(
                via,
                bucket,
                key,
                b"should-reject",
                PutConditions {
                    if_none_match_any: true,
                    ..PutConditions::default()
                },
            )
            .await;
        cluster.probes.always(
            "invariant.if_none_match_rejects_existing",
            matches!(dup, Err(StoreError::PreconditionFailed)),
            json!({"key": full}),
        );
        ops += 1;
    }

    // 2. Degraded fault tolerance & sub-quorum fail-closed verification:
    //    - Multi-node (4x4, 3x2, 4x2): crash 1 node -> degraded write/read succeed; partition halves -> minority write fails closed.
    //    - Single-node multi-disk (1x4 SNMD): take 1 drive offline -> degraded write/read succeed; take 2 drives offline -> write fails closed (2 < W=3) while read succeeds (2 >= R=2).
    //    - Single-node single-disk (1x1 SNSD): reboot preserves fsynced data; offline sole drive -> write & read fail closed.
    if nodes.len() >= 2 {
        let victim = &nodes[rng.gen_range_usize(nodes.len())];
        cluster.crash_node(victim);
        trace.push(format!("crash:{victim}"));

        let live_nodes: Vec<String> = nodes.iter().filter(|n| *n != victim).cloned().collect();
        for key in &keys {
            let via = &live_nodes[rng.gen_range_usize(live_nodes.len())];
            let payload = deterministic_payload(rng, 512, 3072);
            let full = format!("{bucket}/{key}");
            let hash = oracle.record_submitted_payload(&full, &payload);
            let put = cluster
                .put_object(via, bucket, key, &payload, PutConditions::default())
                .await;
            match put {
                Ok(res) => {
                    oracle.record_acked_put(&full, res.generation, res.version_id, hash);
                    trace.push(format!("degraded_put:{full}:g{}", res.generation));
                }
                Err(e) => {
                    oracle.record_violation(
                        "degraded_write_availability",
                        &full,
                        format!("single-node loss should retain write quorum: {e}"),
                    );
                }
            }
            ops += 1;

            let reader = &live_nodes[rng.gen_range_usize(live_nodes.len())];
            match cluster.get_object(reader, bucket, key).await {
                Ok(got) => oracle.check_get_result(&full, &got),
                Err(e) => oracle.record_violation(
                    "degraded_read_availability",
                    &full,
                    format!("single-node loss should retain read quorum: {e}"),
                ),
            }
            ops += 1;
        }

        cluster.heal_infrastructure();
        let mid = nodes.len() / 2;
        let minority = nodes[..mid].to_vec();
        let majority = nodes[mid..].to_vec();
        cluster.network.partition_groups(&minority, &majority);
        trace.push(format!("partition:{minority:?}|{majority:?}"));

        let minority_node = &minority[0];
        let split_put = cluster
            .put_object(
                minority_node,
                bucket,
                &keys[0],
                b"illegal-minority-write",
                PutConditions::default(),
            )
            .await;
        cluster.probes.always(
            "invariant.minority_partition_rejects_write",
            split_put.is_err(),
            json!({"minority": minority, "outcome": format!("{split_put:?}")}),
        );
        if split_put.is_ok() {
            oracle.record_violation(
                "quorum_safety",
                format!("{bucket}/{}", keys[0]),
                "write succeeded on minority partition",
            );
        }
        ops += 1;
    } else if cluster.topology.total_drives >= 4 {
        // SNMD (1x4): 1 drive offline retains write quorum (3 >= W=3) and read quorum (3 >= R=2).
        let d_off = rng.gen_range_usize(cluster.topology.drives_per_node);
        cluster.set_drive_offline(&nodes[0], d_off, true);
        trace.push(format!("snmd_offline_drive:{}:data{}", nodes[0], d_off + 1));

        for key in &keys {
            let payload = deterministic_payload(rng, 512, 3072);
            let full = format!("{bucket}/{key}");
            let hash = oracle.record_submitted_payload(&full, &payload);
            match cluster
                .put_object(&nodes[0], bucket, key, &payload, PutConditions::default())
                .await
            {
                Ok(res) => {
                    oracle.record_acked_put(&full, res.generation, res.version_id, hash);
                    trace.push(format!("degraded_put:{full}:g{}", res.generation));
                }
                Err(e) => oracle.record_violation(
                    "degraded_write_availability",
                    &full,
                    format!("1-drive loss on SNMD should retain write quorum: {e}"),
                ),
            }
            ops += 1;
            match cluster.get_object(&nodes[0], bucket, key).await {
                Ok(got) => oracle.check_get_result(&full, &got),
                Err(e) => oracle.record_violation(
                    "degraded_read_availability",
                    &full,
                    format!("1-drive loss on SNMD should retain read quorum: {e}"),
                ),
            }
            ops += 1;
        }

        // 2 drives offline on 1x4: write MUST fail closed (2 < W=3), read STILL works (2 >= R=2)!
        let d_off2 = (d_off + 1) % cluster.topology.drives_per_node;
        cluster.set_drive_offline(&nodes[0], d_off2, true);
        let sub_q_put = cluster
            .put_object(
                &nodes[0],
                bucket,
                &keys[0],
                b"illegal-subquorum-write",
                PutConditions::default(),
            )
            .await;
        cluster.probes.always(
            "invariant.minority_partition_rejects_write",
            sub_q_put.is_err(),
            json!({"offline_drives": [d_off, d_off2]}),
        );
        if sub_q_put.is_ok() {
            oracle.record_violation(
                "quorum_safety",
                format!("{bucket}/{}", keys[0]),
                "SNMD write succeeded below write quorum",
            );
        }
        match cluster.get_object(&nodes[0], bucket, &keys[0]).await {
            Ok(got) => oracle.check_get_result(&format!("{bucket}/{}", keys[0]), &got),
            Err(e) => oracle.record_violation(
                "degraded_read_availability",
                format!("{bucket}/{}", keys[0]),
                format!("2-drive loss on 1x4 must retain read quorum (R=2): {e}"),
            ),
        }
        ops += 2;
    } else {
        // SNSD (1x1): reboot preserves fsynced data; taking the sole drive offline fails closed.
        cluster.crash_node(&nodes[0]);
        cluster.restart_node(&nodes[0]);
        trace.push(format!("snsd_reboot:{}", nodes[0]));
        for key in &keys {
            let full = format!("{bucket}/{key}");
            match cluster.get_object(&nodes[0], bucket, key).await {
                Ok(got) => oracle.check_get_result(&full, &got),
                Err(e) => oracle.record_violation(
                    "snsd_reboot_durability",
                    &full,
                    format!("fsynced key lost across SNSD reboot: {e}"),
                ),
            }
            let payload = deterministic_payload(rng, 512, 3072);
            let hash = oracle.record_submitted_payload(&full, &payload);
            let res = cluster
                .put_object(&nodes[0], bucket, key, &payload, PutConditions::default())
                .await
                .expect("SNSD overwrite after reboot");
            oracle.record_acked_put(&full, res.generation, res.version_id, hash);
            ops += 2;
        }
        cluster.set_drive_offline(&nodes[0], 0, true);
        let offline_put = cluster
            .put_object(
                &nodes[0],
                bucket,
                &keys[0],
                b"illegal-offline-write",
                PutConditions::default(),
            )
            .await;
        let offline_get = cluster.get_object(&nodes[0], bucket, &keys[0]).await;
        cluster.probes.always(
            "invariant.minority_partition_rejects_write",
            offline_put.is_err() && offline_get.is_err(),
            json!({"snsd_offline": true}),
        );
        if offline_put.is_ok() || offline_get.is_ok() {
            oracle.record_violation(
                "quorum_safety",
                format!("{bucket}/{}", keys[0]),
                "SNSD operation succeeded while sole drive was offline",
            );
        }
        ops += 2;
    }

    // 4. Heal, delete one object, verify delete marker & ListObjectsV2 consistency.
    cluster.heal_infrastructure();
    let reader_node = &nodes[1 % nodes.len()];
    let del_key = &keys[keys.len() - 1];
    let del_full = format!("{bucket}/{del_key}");
    let del = cluster
        .delete_object(&nodes[0], bucket, del_key)
        .await
        .expect("delete on healed cluster");
    oracle.record_acked_delete(&del_full, del.generation, del.version_id);
    ops += 1;

    match cluster.get_object(reader_node, bucket, del_key).await {
        Err(StoreError::NotFound(_)) => oracle.check_read_not_found(&del_full),
        other => oracle.record_violation(
            "delete_visibility",
            &del_full,
            format!("deleted key returned {other:?}"),
        ),
    }
    ops += 1;

    // S3 If-None-Match: * treats a delete marker as "object does not exist".
    let replacement = b"recreated-after-delete";
    let recreated = cluster
        .put_object(
            &nodes[0],
            bucket,
            del_key,
            replacement,
            PutConditions {
                if_none_match_any: true,
                ..PutConditions::default()
            },
        )
        .await;
    cluster.probes.always(
        "invariant.if_none_match_allows_delete_marker",
        recreated.is_ok(),
        json!({"key": del_full, "outcome": format!("{recreated:?}")}),
    );
    match recreated {
        Ok(put) => {
            let digest = oracle.record_submitted_payload(&del_full, replacement);
            oracle.record_acked_put(&del_full, put.generation, put.version_id, digest);
            match cluster.get_object(reader_node, bucket, del_key).await {
                Ok(got) => oracle.check_get_result(&del_full, &got),
                Err(err) => {
                    oracle.record_violation("recreate_visibility", &del_full, err.to_string())
                }
            }
            ops += 1;
        }
        Err(err) => oracle.record_violation(
            "if_none_match_after_delete",
            &del_full,
            format!("If-None-Match rejected a delete marker: {err}"),
        ),
    }
    let deleted_again = cluster
        .delete_object(&nodes[0], bucket, del_key)
        .await
        .expect("delete restored key");
    oracle.record_acked_delete(
        &del_full,
        deleted_again.generation,
        deleted_again.version_id,
    );
    ops += 2;

    // LIST must reflect the acknowledged overwrite and delete before repair runs.
    match cluster.list_objects(&nodes[0], bucket).await {
        Ok(listed) => oracle.check_acked_listing(bucket, &listed),
        Err(err) => oracle.record_violation("list_availability", bucket, err.to_string()),
    }
    ops += 1;

    for key in &keys {
        let _ = cluster.heal_object(&nodes[0], bucket, key).await;
    }
    cluster.sweep_tmp_orphans(&nodes[0]).await;

    for err in cluster.verify_cluster_convergence(bucket, &keys).await {
        oracle.record_violation("heal_convergence", bucket, err);
    }
    ops
}

async fn scenario_crash_consistency(
    cluster: &SimCluster,
    oracle: &mut ConsistencyOracle,
    rng: &SimRng,
    trace: &mut Vec<String>,
) -> u64 {
    let nodes = cluster.topology.node_ids();
    let bucket = "dst-crash";
    let mut ops = 0u64;
    let mut keys = Vec::new();

    for (idx, cp) in [
        CrashPoint::MetaWriteAfterTmpBeforeRename,
        CrashPoint::RenameAfterDataRename,
        CrashPoint::RenameAfterBackupBeforeMetaCommit,
        CrashPoint::RenameAfterMetaCommit,
    ]
    .iter()
    .enumerate()
    {
        let key = format!("crash-obj-{idx}");
        let full = format!("{bucket}/{key}");
        keys.push(key.clone());

        // Commit durable v1 first.
        let v1 = deterministic_payload(rng, 512, 1536);
        let v1_hash = oracle.record_submitted_payload(&full, &v1);
        let r1 = cluster
            .put_object(&nodes[0], bucket, &key, &v1, PutConditions::default())
            .await
            .expect("v1 put must succeed");
        oracle.record_acked_put(&full, r1.generation, r1.version_id, v1_hash.clone());
        ops += 1;

        // Arm the crash point on this key and attempt overwrite v2.
        cluster.crashes.arm(*cp, &full);
        let v2 = deterministic_payload(rng, 512, 1536);
        let v2_hash = oracle.record_submitted_payload(&full, &v2);
        let r2 = cluster
            .put_object(&nodes[0], bucket, &key, &v2, PutConditions::default())
            .await;
        trace.push(format!("crash_window:{cp:?}:{full}:res={}", r2.is_ok()));
        ops += 1;

        // Only 1 drive crashed at the armed point, so either v2 reached write quorum
        // (and all surviving shards are intact v2) or v2 failed and rolled back to v1!
        match r2 {
            Ok(res) => {
                oracle.record_acked_put(&full, res.generation, res.version_id, v2_hash);
            }
            Err(StoreError::Indeterminate {
                generation,
                version_id,
            }) => {
                oracle.record_indeterminate_put(&full, generation, version_id, v2_hash);
            }
            Err(_) => {}
        }

        // Verify "old-or-new-never-mixed" across the entire cluster!
        let got = cluster
            .get_object(&nodes[1 % nodes.len()], bucket, &key)
            .await
            .expect("object must remain readable as intact old or intact new after crash");
        oracle.check_get_result(&full, &got);
        cluster.probes.reachable(
            "ecstore.crash_window_survived_cleanly",
            json!({"crash_point": format!("{cp:?}"), "key": full, "read_gen": got.generation}),
        );
        ops += 1;

        let _ = cluster.heal_object(&nodes[0], bucket, &key).await;
    }

    cluster.sweep_tmp_orphans(&nodes[0]).await;
    for err in cluster.verify_cluster_convergence(bucket, &keys).await {
        oracle.record_violation("crash_heal_convergence", bucket, err);
    }
    ops
}

async fn scenario_bitrot_heal(
    cluster: &SimCluster,
    oracle: &mut ConsistencyOracle,
    rng: &SimRng,
    trace: &mut Vec<String>,
) -> u64 {
    let nodes = cluster.topology.node_ids();
    let bucket = "dst-bitrot";
    let key = "critical-ledger";
    let full = format!("{bucket}/{key}");
    let payload = deterministic_payload(rng, 2048, 8192);
    let hash = oracle.record_submitted_payload(&full, &payload);

    let put = cluster
        .put_object(&nodes[0], bucket, key, &payload, PutConditions::default())
        .await
        .expect("put before bitrot");
    oracle.record_acked_put(&full, put.generation, put.version_id.clone(), hash);

    if cluster.topology.parity_shards == 0 {
        // SNSD (1x1, parity=0): bitrot on the sole drive MUST be detected via SHA-256
        // and fail closed (NEVER silently return corrupted bytes!).
        let slots = cluster.drive_slots();
        let (ref node_id, drive_idx, _) = slots[0];
        assert!(cluster.inject_object_bitrot(node_id, drive_idx, bucket, key, &put.version_id));
        trace.push(format!("snsd_bitrot_detected:{node_id}:data1"));

        let got = cluster.get_object(&nodes[0], bucket, key).await;
        let failed_closed = matches!(got, Err(StoreError::ReadQuorumNotMet { .. }));
        cluster.probes.always(
            "invariant.bitrot_heal_repairs_all_corrupt_drives",
            failed_closed,
            json!({"parity": 0, "failed_closed": failed_closed}),
        );
        if !failed_closed {
            oracle.record_violation(
                "snsd_silent_corruption",
                &full,
                format!("1x1 bitrot must fail closed, got {got:?}"),
            );
        }
        // Fresh overwrite restores clean object on SNSD.
        let fresh = deterministic_payload(rng, 2048, 4096);
        let fresh_hash = oracle.record_submitted_payload(&full, &fresh);
        let p2 = cluster
            .put_object(&nodes[0], bucket, key, &fresh, PutConditions::default())
            .await
            .expect("SNSD overwrite restores healthy object");
        oracle.record_acked_put(&full, p2.generation, p2.version_id, fresh_hash);
        let verify = cluster
            .get_object(&nodes[0], bucket, key)
            .await
            .expect("verify restored SNSD object");
        oracle.check_get_result(&full, &verify);
    } else {
        // Corrupt exactly `parity_shards` distinct drives — the maximum recoverable fault budget!
        let slots = cluster.drive_slots();
        let mut chosen = Vec::new();
        let mut pool: Vec<usize> = (0..slots.len()).collect();
        for _ in 0..cluster.topology.parity_shards {
            let pick = rng.gen_range_usize(pool.len());
            let slot_idx = pool.swap_remove(pick);
            let (ref node_id, drive_idx, _) = slots[slot_idx];
            assert!(cluster.inject_object_bitrot(node_id, drive_idx, bucket, key, &put.version_id));
            chosen.push(format!("{node_id}:data{}", drive_idx + 1));
        }
        trace.push(format!("bitrot_corrupted:{chosen:?}"));

        // Read must detect all corrupted shards via SHA-256 and reconstruct bit-exact payload!
        let got = cluster
            .get_object(&nodes[nodes.len() - 1], bucket, key)
            .await
            .expect("RS must transparently recover from parity_shards bitrotted drives");
        oracle.check_get_result(&full, &got);

        // Run online heal and confirm every bitrotted drive is repaired cleanly.
        let healed = cluster
            .heal_object(&nodes[0], bucket, key)
            .await
            .expect("heal must succeed");
        cluster.probes.always(
            "invariant.bitrot_heal_repairs_all_corrupt_drives",
            healed == cluster.topology.parity_shards,
            json!({"healed": healed, "parity": cluster.topology.parity_shards}),
        );
        if healed != cluster.topology.parity_shards {
            oracle.record_violation(
                "bitrot_heal_count",
                &full,
                format!(
                    "expected {} healed drives, got {healed}",
                    cluster.topology.parity_shards
                ),
            );
        }
    }

    cluster.sweep_tmp_orphans(&nodes[0]).await;
    for err in cluster
        .verify_cluster_convergence(bucket, &[key.to_string()])
        .await
    {
        oracle.record_violation("bitrot_convergence", &full, err);
    }
    4
}

async fn scenario_multipart_commit(
    cluster: &mut SimCluster,
    oracle: &mut ConsistencyOracle,
    rng: &SimRng,
    trace: &mut Vec<String>,
) -> u64 {
    let nodes = cluster.topology.node_ids();
    let bucket = "dst-multipart";
    let key = "large-dataset.parquet";
    let full = format!("{bucket}/{key}");

    // Commit initial baseline v1 so we can prove failed multipart commits never corrupt v1.
    let v1 = deterministic_payload(rng, 256, 512);
    let v1_hash = oracle.record_submitted_payload(&full, &v1);
    let base = cluster
        .put_object(&nodes[0], bucket, key, &v1, PutConditions::default())
        .await
        .expect("baseline v1");
    oracle.record_acked_put(&full, base.generation, base.version_id, v1_hash);

    // Create multipart upload with 3 parts.
    let upload_id = cluster.create_multipart(bucket, key);
    let mut full_mp_payload = Vec::new();
    for part_no in 1..=3u32 {
        let part_data = deterministic_payload(rng, 512, 1536);
        full_mp_payload.extend_from_slice(&part_data);
        cluster
            .upload_part(
                &nodes[part_no as usize % nodes.len()],
                &upload_id,
                part_no,
                &part_data,
            )
            .await
            .expect("upload_part");
    }
    let mp_hash = oracle.record_submitted_payload(&full, &full_mp_payload);

    // Before CompleteMultipartUpload, GetObject MUST still observe only v1 (no partial data)!
    let pre = cluster
        .get_object(&nodes[0], bucket, key)
        .await
        .expect("pre-complete read");
    oracle.check_get_result(&full, &pre);

    // Arm crash window during multipart commit, then complete!
    cluster
        .crashes
        .arm(CrashPoint::MultipartBeforeCommitRename, &full);
    let completed = match cluster.complete_multipart(&nodes[0], &upload_id).await {
        Ok(res) => res,
        Err(_) if cluster.topology.total_drives == 1 => {
            // On 1x1 SNSD (W=1), crashing the sole drive aborts commit cleanly leaving v1 intact;
            // retrying CompleteMultipartUpload must then succeed!
            let still_v1 = cluster
                .get_object(&nodes[0], bucket, key)
                .await
                .expect("v1 intact after SNSD multipart crash");
            oracle.check_get_result(&full, &still_v1);
            cluster
                .complete_multipart(&nodes[0], &upload_id)
                .await
                .expect("SNSD multipart retry must succeed")
        }
        Err(e) => {
            panic!("complete_multipart must tolerate 1 crashed drive within write quorum: {e}")
        }
    };
    oracle.record_acked_put(&full, completed.generation, completed.version_id, mp_hash);
    trace.push(format!(
        "multipart_complete:{full}:g{}",
        completed.generation
    ));

    let post = cluster
        .get_object(&nodes[1 % nodes.len()], bucket, key)
        .await
        .expect("post-complete read");
    oracle.check_get_result(&full, &post);

    // Also test AbortMultipartUpload leaves live object untouched.
    let aborted_id = cluster.create_multipart(bucket, key);
    cluster
        .upload_part(&nodes[0], &aborted_id, 1, b"aborted-part-bytes")
        .await
        .expect("stage aborted part");
    cluster.abort_multipart(&nodes[0], &aborted_id).await;

    let after_abort = cluster
        .get_object(&nodes[0], bucket, key)
        .await
        .expect("read after abort");
    oracle.check_get_result(&full, &after_abort);

    let _ = cluster.heal_object(&nodes[0], bucket, key).await;
    cluster.sweep_tmp_orphans(&nodes[0]).await;
    for err in cluster
        .verify_cluster_convergence(bucket, &[key.to_string()])
        .await
    {
        oracle.record_violation("multipart_convergence", &full, err);
    }
    8
}

async fn scenario_distributed_lock_skew(
    cluster: &SimCluster,
    oracle: &mut ConsistencyOracle,
    rng: &SimRng,
    trace: &mut Vec<String>,
) -> u64 {
    let nodes = cluster.topology.node_ids();
    let resource = "dst-locks/hot-object";
    let mut ops = 0u64;

    // Acquire monotonic-clock quorum lock from n1.
    let c1 = cluster.lock_client(&nodes[0]);
    let c2 = cluster.lock_client(&nodes[1 % nodes.len()]);

    let lease1 = c1
        .acquire(resource, "owner-1", 5_000, false)
        .await
        .expect("owner-1 lock acquire");
    oracle.check_lock_acquired(resource, "owner-1", lease1.fence_token);
    ops += 1;

    // Inject huge +30s..+90s wall-clock jump on ALL nodes! Monotonic leases MUST NOT prematurely expire!
    let mut jumps = Vec::with_capacity(nodes.len());
    for node in &nodes {
        let jump = 30_000 + rng.gen_range_usize(60_000) as i64;
        cluster.clock.set_node_skew_ms(node, jump);
        jumps.push(jump);
    }
    trace.push(format!("clock_skew:wall_jumps_ms={jumps:?}"));

    let contender = c2.acquire(resource, "owner-2", 5_000, false).await;
    cluster.probes.always(
        "invariant.monotonic_lock_immune_to_wall_clock_skew",
        contender.is_err(),
        json!({"contender_outcome": format!("{contender:?}")}),
    );
    if let Ok(bad) = contender {
        oracle.check_lock_acquired(resource, "owner-2", bad.fence_token);
    }
    ops += 1;

    // Advance virtual monotonic clock by 2s (still inside 5s lease) -> must remain exclusive.
    cluster.clock.advance(Duration::from_secs(2));
    assert!(c2.acquire(resource, "owner-2", 5_000, false).await.is_err());
    ops += 1;

    // Release lease1, advance monotonic clock past lease, verify owner-2 acquires with higher fence token!
    c1.release(&lease1).await;
    oracle.record_lock_released(resource, "owner-1");
    cluster.clock.advance(Duration::from_secs(4));

    let lease2 = c2
        .acquire(resource, "owner-2", 5_000, false)
        .await
        .expect("owner-2 acquire after release");
    oracle.check_lock_acquired(resource, "owner-2", lease2.fence_token);
    cluster.probes.always(
        "invariant.lock_fence_token_strictly_monotonic",
        lease2.fence_token > lease1.fence_token,
        json!({"fence1": lease1.fence_token, "fence2": lease2.fence_token}),
    );
    if lease2.fence_token <= lease1.fence_token {
        oracle.record_violation(
            "lock_fence_monotonic",
            resource,
            format!(
                "fence did not advance: {} -> {}",
                lease1.fence_token, lease2.fence_token
            ),
        );
    }
    c2.release(&lease2).await;
    oracle.record_lock_released(resource, "owner-2");
    ops += 2;

    // Negative control: a wall-clock lease MUST expire when skew jumps past
    // its TTL. Monotonic leases above must keep failing that test.
    cluster.clock.clear_faults();
    let wall = "dst-locks/wall-clock-lease";
    let wall_lease = c1
        .acquire(wall, "owner-wall", 5_000, true)
        .await
        .expect("wall-clock lease");
    for node in &nodes {
        cluster.clock.set_node_skew_ms(node, 60_000);
    }
    let stolen = c2.acquire(wall, "owner-wall-2", 5_000, true).await;
    cluster.probes.always(
        "invariant.wall_clock_lease_expires_under_skew",
        stolen.is_ok(),
        json!({"stolen": format!("{stolen:?}"), "fence": wall_lease.fence_token}),
    );
    if stolen.is_err() {
        oracle.record_violation(
            "wall_clock_lease_skew",
            wall,
            "wall-clock lease survived a 60s skew jump",
        );
    }
    ops + 1
}

async fn scenario_swizzle_clog_chaos(
    cluster: &SimCluster,
    oracle: &mut ConsistencyOracle,
    rng: &SimRng,
    trace: &mut Vec<String>,
) -> u64 {
    let nodes = cluster.topology.node_ids();
    let bucket = "dst-chaos";
    let keys: Vec<String> = (0..5).map(|i| format!("k{i}")).collect();
    let scheduler = SwizzleClogScheduler::new(
        nodes.clone(),
        cluster.topology.drives_per_node,
        cluster.rng.fork("swizzle-clog"),
    );
    let plan = scheduler.generate_plan(18);
    let mut ops = 0u64;

    // Seed baseline keys on healthy cluster.
    for key in &keys {
        let payload = deterministic_payload(rng, 128, 1024);
        let full = format!("{bucket}/{key}");
        let hash = oracle.record_submitted_payload(&full, &payload);
        let put = cluster
            .put_object(&nodes[0], bucket, key, &payload, PutConditions::default())
            .await
            .expect("baseline chaos put");
        oracle.record_acked_put(&full, put.generation, put.version_id, hash);
        ops += 1;
    }

    let mut unhealed_corruptions: BTreeMap<String, usize> = BTreeMap::new();
    for (step, action) in plan.iter().enumerate() {
        apply_fault(
            cluster,
            action,
            bucket,
            &keys,
            rng,
            &mut unhealed_corruptions,
        )
        .await;
        trace.push(format!("step{step}:{action:?}"));

        // Execute 3 mixed client operations under active chaos.
        for _ in 0..3 {
            let key = &keys[rng.gen_range_usize(keys.len())];
            let full = format!("{bucket}/{key}");
            let via = &nodes[rng.gen_range_usize(nodes.len())];
            let roll = rng.next_u64() % 100;
            if roll < 45 {
                let payload = deterministic_payload(rng, 128, 1024);
                let hash = oracle.record_submitted_payload(&full, &payload);
                match cluster
                    .put_object(via, bucket, key, &payload, PutConditions::default())
                    .await
                {
                    Ok(res) => {
                        oracle.record_acked_put(&full, res.generation, res.version_id, hash);
                    }
                    Err(StoreError::Indeterminate {
                        generation,
                        version_id,
                    }) => {
                        oracle.record_indeterminate_put(&full, generation, version_id, hash);
                    }
                    Err(_) => {}
                }
            } else if roll < 65 {
                match cluster.delete_object(via, bucket, key).await {
                    Ok(res) => {
                        oracle.record_acked_delete(&full, res.generation, res.version_id);
                    }
                    Err(StoreError::Indeterminate {
                        generation,
                        version_id,
                    }) => {
                        oracle.record_indeterminate_delete(&full, generation, version_id);
                    }
                    Err(_) => {}
                }
            } else {
                match cluster.get_object(via, bucket, key).await {
                    Ok(got) => oracle.check_get_result(&full, &got),
                    Err(StoreError::NotFound(_)) => oracle.check_read_not_found(&full),
                    Err(_) => {}
                }
            }
            ops += 1;
        }
        cluster.clock.advance(Duration::from_millis(250));
    }

    // Final recovery: heal infrastructure, run object healer + tmp GC, verify ALL keys readable & converged!
    cluster.heal_infrastructure();
    for key in &keys {
        let _ = cluster.heal_object(&nodes[0], bucket, key).await;
    }
    cluster.sweep_tmp_orphans(&nodes[0]).await;

    for key in &keys {
        let full = format!("{bucket}/{key}");
        match cluster.get_object(&nodes[0], bucket, key).await {
            Ok(got) => oracle.check_get_result(&full, &got),
            Err(StoreError::NotFound(_)) => oracle.check_read_not_found(&full),
            Err(e) => oracle.record_violation(
                "post_chaos_availability",
                &full,
                format!("key unreadable after full heal: {e}"),
            ),
        }
        ops += 1;
    }

    for err in cluster.verify_cluster_convergence(bucket, &keys).await {
        oracle.record_violation("chaos_convergence", bucket, err);
    }
    ops
}

async fn apply_fault(
    cluster: &SimCluster,
    action: &FaultAction,
    bucket: &str,
    keys: &[String],
    rng: &SimRng,
    unhealed_corruptions: &mut BTreeMap<String, usize>,
) {
    match action {
        FaultAction::PartitionHalves { group_a, group_b } => {
            cluster.network.partition_groups(group_a, group_b);
        }
        FaultAction::BridgePartition {
            left,
            bridge,
            right,
        } => {
            cluster.network.partition_bridge(left, bridge, right);
        }
        FaultAction::AsymmetricCut { from, to } => {
            cluster.network.partition_one_way(from, to);
        }
        FaultAction::IsolateNode { node } => {
            cluster.network.isolate_node(node);
        }
        FaultAction::ClogLink {
            from,
            to,
            drop_pct,
            reply_drop_pct,
            max_delay_ms,
        } => {
            cluster.network.clog_link(
                from,
                to,
                LinkFaultProfile {
                    partitioned: false,
                    drop_prob: f64::from(*drop_pct) / 100.0,
                    post_apply_reply_drop_prob: f64::from(*reply_drop_pct) / 100.0,
                    min_delay_ms: 1,
                    max_delay_ms: *max_delay_ms,
                    ..Default::default()
                },
            );
        }
        FaultAction::CrashNode { node } => {
            cluster.crash_node(node);
        }
        FaultAction::RestartNode { node } => {
            cluster.restart_node(node);
        }
        FaultAction::PauseNode { node } => {
            cluster.pause_node(node);
        }
        FaultAction::ResumeNode { node } => {
            cluster.resume_node(node);
        }
        FaultAction::DriveOffline { node, drive_idx } => {
            cluster.set_drive_offline(node, *drive_idx, true);
        }
        FaultAction::DriveOnline { node, drive_idx } => {
            cluster.set_drive_offline(node, *drive_idx, false);
        }
        FaultAction::DriveSlow {
            node,
            drive_idx,
            delay_ms,
        } => {
            cluster.set_drive_faults(
                node,
                *drive_idx,
                DiskFaultConfig {
                    min_io_delay_ms: *delay_ms,
                    max_io_delay_ms: *delay_ms,
                    ..Default::default()
                },
            );
        }
        FaultAction::DriveBitrot { node, drive_idx }
        | FaultAction::DriveTailTruncate {
            node, drive_idx, ..
        } => {
            if keys.is_empty() || cluster.topology.parity_shards == 0 {
                return;
            }
            // Keep injected unhealed corruptions within RS parity budget between scrubs.
            let max_corrupt = cluster.topology.parity_shards.saturating_sub(1).max(1);
            let key = &keys[rng.gen_range_usize(keys.len())];
            let count = unhealed_corruptions.get(key).copied().unwrap_or(0);
            if count >= max_corrupt {
                return;
            }
            let Some(env) = cluster.nodes.get(node) else {
                return;
            };
            let Some(disk) = env.disks.get(*drive_idx) else {
                return;
            };
            let meta_path = format!("{bucket}/{key}/xl.meta");
            if let Ok(raw) = disk.read_file(&meta_path).await
                && let Ok(meta) = serde_json::from_slice::<XlMeta>(&raw)
                && !meta.is_delete_marker
            {
                // Count how many cluster drives currently hold a valid, uncorrupted shard of
                // this exact `(generation, version_id)` so bitrot injection never pushes an
                // already-degraded stripe past its mathematical RS parity budget (`< k`).
                let mut healthy_same_ver = 0usize;
                let part_path = format!("{bucket}/{key}/{}/part.1", meta.version_id);
                for (nid, didx, _) in cluster.drive_slots() {
                    let d = &cluster.nodes[&nid].disks[didx];
                    if let Ok(m_raw) = d.read_file(&meta_path).await
                        && let Ok(m) = serde_json::from_slice::<XlMeta>(&m_raw)
                        && m.generation == meta.generation
                        && m.version_id == meta.version_id
                        && let Ok(p_raw) = d.read_file(&part_path).await
                        && crate::erasure::sha256_hex(&p_raw) == m.shard_sha256
                    {
                        healthy_same_ver += 1;
                    }
                }
                if healthy_same_ver <= cluster.topology.data_shards {
                    return;
                }
                let injected = match action {
                    FaultAction::DriveBitrot { .. } => cluster.inject_object_bitrot(
                        node,
                        *drive_idx,
                        bucket,
                        key,
                        &meta.version_id,
                    ),
                    FaultAction::DriveTailTruncate { trim_bytes, .. } => cluster
                        .inject_object_tail_truncate(
                            node,
                            *drive_idx,
                            bucket,
                            key,
                            &meta.version_id,
                            *trim_bytes,
                        ),
                    _ => false,
                };
                if injected {
                    *unhealed_corruptions.entry(key.clone()).or_insert(0) += 1;
                }
            }
        }
        FaultAction::DriveFsyncError {
            node,
            drive_idx,
            prob_pct,
        } => {
            cluster.set_drive_faults(
                node,
                *drive_idx,
                DiskFaultConfig {
                    fsync_error_prob: f64::from(*prob_pct) / 100.0,
                    ..Default::default()
                },
            );
        }
        FaultAction::ClockSkew { node, skew_ms } => {
            cluster.clock.set_node_skew_ms(node, *skew_ms);
        }
        FaultAction::ClockDrift { node, drift_ppm } => {
            cluster.clock.set_node_drift_ppm(node, *drift_ppm);
        }
        FaultAction::DriveGraySlow {
            node,
            drive_idx,
            factor,
        } => {
            cluster.set_drive_gray_slowdown(node, *drive_idx, *factor);
        }
        FaultAction::DriveEnospc { node, drive_idx } => {
            cluster.set_drive_capacity(node, *drive_idx, Some(0));
        }
        FaultAction::WipeDrive { node, drive_idx } => {
            cluster.wipe_drive(node, *drive_idx);
        }
        FaultAction::BitrotShard { .. }
        | FaultAction::TailTruncateShard { .. }
        | FaultAction::RemoteTargetOutage { .. } => {
            // Key- or target-scoped actions are applied directly by scanner chaos drivers.
        }
        FaultAction::HealAll => {
            cluster.heal_infrastructure();
            // Run periodic background scrub/heal after recovery windows so
            // silent corruptions from earlier windows do not accumulate past parity.
            let nodes = cluster.topology.node_ids();
            if let Some(via) = nodes.first() {
                for key in keys {
                    let _ = cluster.heal_object(via, bucket, key).await;
                }
            }
            unhealed_corruptions.clear();
        }
    }
}
