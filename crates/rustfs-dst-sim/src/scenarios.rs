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

use crate::backlog_regressions::{
    run_multipool_repl_lock_reentry_scenario, run_rebalance_mpu_incarnation_scenario,
    run_repl_read_proxy_delete_marker_scenario, run_upgrade_scanner_usage_deadlock_scenario,
};
use crate::bulk_delete::run_bulk_delete_windowed_io_scenario;
use crate::cancel_safety::run_cancel_safety_scenario;
use crate::ecstore::{PartChecksum, PutConditions, SimCluster, StoreError};
use crate::enterprise_data::{
    run_capacity_quota_scenario, run_on_demand_migration_scenario, run_s3_tables_scenario,
};
use crate::gaps::{
    run_conditional_etag_scenario, run_delete_legacy_ambiguous_scenario,
    run_ec0_fail_closed_scenario, run_ec1_heal_scenario, run_format_bootstrap_scenario,
    run_lock_congestion_scenario, run_peer_dns_bootstrap_scenario, run_sse_key_routing_scenario,
    run_suspended_versioning_scenario,
};
use crate::governance::{
    run_lifecycle_expiration_scenario, run_lifecycle_tag_scenario,
    run_lifecycle_transition_scenario, run_tiered_restore_scenario,
    run_tiering_management_scenario, run_worm_scenario,
};
use crate::oracle::{ConsistencyOracle, InvariantViolation};
use crate::overwrite_recovery::run_overwrite_recovery_fencing_scenario;
use crate::pools::{
    run_decommission_consistency_safety_scenario, run_expansion_decommission_all_features_scenario,
    run_expansion_rebalance_all_features_scenario, run_pool_decommission_scenario,
    run_pool_expansion_scenario, run_pool_hot_reload_decommission_scenario,
    run_pool_hot_reload_expansion_scenario, run_pool_rebalance_scenario,
    run_rebalance_consistency_safety_scenario,
};
use crate::refinement_oracle::run_refinement_oracle_scenario;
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
use crate::turmoil_cluster::run_turmoil_tcp_quorum_sim;
use rustfs_dst_faults::crash::CrashPoint;
use rustfs_dst_faults::probe::{AssertionKind, ProbeStats};
use rustfs_dst_faults::scheduler::{FaultAction, SwizzleClogScheduler};
use rustfs_dst_runtime::disk::CrashSemantics;
use rustfs_dst_runtime::network::LinkFaultProfile;
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

/// All supported deterministic simulation scenarios.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ScenarioKind {
    // --- Core Storage & Consensus Scenarios (9) ---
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
    /// Exhaustive async yield-boundary cancel-safety verification across PUT, lock acquire/renew, multipart commit, and online heal.
    CancelSafety,
    /// AWS S3 ShardStore-style executable reference model refinement (`RefS3Oracle`) with crash-refinement and delta-debugging shrinker.
    RefinementOracle,

    // --- Enterprise Domain Scenarios (19) ---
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

    // --- Scanner-Centric Issue-Driven Chaos Scenarios (11) ---
    /// [S1] Scanner SATB convergence, checkpoint survival across lock timeout/errors, and leader failover (#7108, #8494, #8461, #8457, #8618, #8141, #8297, #8888).
    ScannerCheckpointFailover,
    /// [S2] Scanner usage census durability, follower dirty-journal observation, ENOENT debt safety, read-only /tmp, and ILM decrement (#9520, #9471, #9664, #9672, #8478, #8670, #6958, #8106, #8924).
    ScannerUsageCensusDurability,
    /// [S3] Model held MRF delete, probe, and replay transitions alongside fair heal lanes and stranded xl.meta.bkp convergence (#9810, #9629, #9370, #7951, #7997, #8608, #9671).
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

    // Declared beside the composite variants. `CORE` remains 7 and `COMPOSITE` remains 4.
    /// [C5] Hot and cold pool expansion, rebalance, decommission, and restart gates under strict uniform stripe width W and effective EC parity M (`backlog#3412`).
    PoolExpansionGates,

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
    /// SSE-S3 wrapping-key selection and recovery across missing KMS default (backlog#3465).
    SseKeyRouting,
    /// EC:1 heal of one missing shard (rustfs/rustfs#8953).
    Ec1Heal,
    /// HTTP/2 policy selection while peer DNS warms, goes stale and recovers (rustfs/rustfs#9811).
    PeerDnsBootstrap,
    /// Failed overwrite abort-receipt recovery, incarnation/mixed-version fencing, EC:2 2+2 slowtail, and versioned tags across restart (rustfs/rustfs#9892).
    OverwriteRecoveryFencing,
    /// Windowed bulk-delete locks, path independence, alias/hot-key coalescing, per-row preconditions, degraded WORM AccessDenied, shared per-set I/O budgets, and S3C-1307 inventory (rustfs/rustfs#9707, #9893, #9892).
    BulkDeleteWindowedIoAndCoalescing,
    /// Direct upgrade from legacy beta.11 cluster with stale per-bucket `.usage-cache.bin` must not deadlock scanner usage-state recovery (rustfs/backlog#3489).
    UpgradeScannerUsageDeadlock,
    /// Multi-pool replication status write-back must reuse valid outer write locks instead of re-acquiring and wedging concurrent GET/HEAD into 503 (rustfs/backlog#3485).
    MultipoolReplLockReentry,
    /// Replication read-proxy must respect local latest DeleteMarker (404/405) rather than serving a stale target version (rustfs/backlog#3478).
    ReplReadProxyDeleteMarker,
    /// Active rebalance must keep in-flight Multipart `ListParts` visible on source pools and admit legacy buckets lacking an incarnation sidecar (rustfs/backlog#3475, #3476).
    RebalanceMpuIncarnation,
    /// Finished delete TxA + unjournaled 1/12 legacy xl.meta.bkp TxB parks MRF in blocked_delete_legacy_ambiguous, suppresses duplicate repair events, and converges on post-resolution recheck (rustfs/rustfs#9669).
    DeleteLegacyAmbiguous,
}

impl ScenarioKind {
    /// Each listed storage branch is required by the workload that exercises it.
    /// Other workloads can still report incidental observations of the branch.
    pub const STORAGE_COVERAGE: &'static [(Self, &'static str, AssertionKind)] = &[
        (
            Self::ErasureQuorum,
            "ecstore.degraded_quorum_put_succeeded",
            AssertionKind::Sometimes,
        ),
        (
            Self::ErasureQuorum,
            "ecstore.quorum_rejection",
            AssertionKind::Sometimes,
        ),
        (
            Self::ErasureQuorum,
            "ecstore.write_quorum_rollback",
            AssertionKind::Reachable,
        ),
        (
            Self::BitrotHeal,
            "ecstore.bitrot_transparently_reconstructed",
            AssertionKind::Sometimes,
        ),
        (
            Self::BitrotHeal,
            "ecstore.heal_repaired_shards",
            AssertionKind::Reachable,
        ),
        (
            Self::DistributedLockSkew,
            "ecstore.stale_fence_rejected",
            AssertionKind::Reachable,
        ),
        (
            Self::SwizzleClogChaos,
            "ecstore.buggify_fired",
            AssertionKind::Sometimes,
        ),
    ];

    pub const CORE: [ScenarioKind; 9] = [
        ScenarioKind::ErasureQuorum,
        ScenarioKind::CrashConsistency,
        ScenarioKind::BitrotHeal,
        ScenarioKind::MultipartCommit,
        ScenarioKind::DistributedLockSkew,
        ScenarioKind::TurmoilTcpCluster,
        ScenarioKind::SwizzleClogChaos,
        ScenarioKind::CancelSafety,
        ScenarioKind::RefinementOracle,
    ];

    pub const ENTERPRISE: [ScenarioKind; 19] = [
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

    pub const GAPS: [ScenarioKind; 16] = [
        ScenarioKind::Ec0FailClosed,
        ScenarioKind::SuspendedVersioning,
        ScenarioKind::PostObjectSts,
        ScenarioKind::LockCongestion,
        ScenarioKind::FormatBootstrap,
        ScenarioKind::ConditionalEtag,
        ScenarioKind::SseKeyRouting,
        ScenarioKind::Ec1Heal,
        ScenarioKind::PeerDnsBootstrap,
        ScenarioKind::OverwriteRecoveryFencing,
        ScenarioKind::BulkDeleteWindowedIoAndCoalescing,
        ScenarioKind::UpgradeScannerUsageDeadlock,
        ScenarioKind::MultipoolReplLockReentry,
        ScenarioKind::ReplReadProxyDeleteMarker,
        ScenarioKind::RebalanceMpuIncarnation,
        ScenarioKind::DeleteLegacyAmbiguous,
    ];

    pub const BACKLOG_REGRESSIONS: [ScenarioKind; 4] = [
        ScenarioKind::UpgradeScannerUsageDeadlock,
        ScenarioKind::MultipoolReplLockReentry,
        ScenarioKind::ReplReadProxyDeleteMarker,
        ScenarioKind::RebalanceMpuIncarnation,
    ];

    pub const ALL: [ScenarioKind; 60] = [
        ScenarioKind::ErasureQuorum,
        ScenarioKind::CrashConsistency,
        ScenarioKind::BitrotHeal,
        ScenarioKind::MultipartCommit,
        ScenarioKind::DistributedLockSkew,
        ScenarioKind::TurmoilTcpCluster,
        ScenarioKind::SwizzleClogChaos,
        ScenarioKind::CancelSafety,
        ScenarioKind::RefinementOracle,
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
        ScenarioKind::PoolExpansionGates,
        ScenarioKind::Ec0FailClosed,
        ScenarioKind::SuspendedVersioning,
        ScenarioKind::PostObjectSts,
        ScenarioKind::LockCongestion,
        ScenarioKind::FormatBootstrap,
        ScenarioKind::ConditionalEtag,
        ScenarioKind::SseKeyRouting,
        ScenarioKind::Ec1Heal,
        ScenarioKind::PeerDnsBootstrap,
        ScenarioKind::OverwriteRecoveryFencing,
        ScenarioKind::BulkDeleteWindowedIoAndCoalescing,
        ScenarioKind::UpgradeScannerUsageDeadlock,
        ScenarioKind::MultipoolReplLockReentry,
        ScenarioKind::ReplReadProxyDeleteMarker,
        ScenarioKind::RebalanceMpuIncarnation,
        ScenarioKind::DeleteLegacyAmbiguous,
    ];

    pub const fn slug(self) -> &'static str {
        match self {
            Self::ErasureQuorum => "erasure-quorum",
            Self::CrashConsistency => "crash-consistency",
            Self::BitrotHeal => "bitrot-heal",
            Self::MultipartCommit => "multipart-commit",
            Self::DistributedLockSkew => "distributed-lock-skew",
            Self::TurmoilTcpCluster => "turmoil-tcp-cluster",
            Self::SwizzleClogChaos => "swizzle-clog-chaos",
            Self::CancelSafety => "cancel-safety",
            Self::RefinementOracle => "refinement-oracle",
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
            Self::PoolExpansionGates => "pool-expansion-gates",
            Self::Ec0FailClosed => "ec0-fail-closed",
            Self::SuspendedVersioning => "suspended-versioning",
            Self::PostObjectSts => "post-object-sts",
            Self::LockCongestion => "lock-congestion",
            Self::FormatBootstrap => "format-bootstrap",
            Self::ConditionalEtag => "conditional-etag",
            Self::SseKeyRouting => "sse-key-routing",
            Self::Ec1Heal => "ec1-heal",
            Self::PeerDnsBootstrap => "peer-dns-bootstrap",
            Self::OverwriteRecoveryFencing => "overwrite-recovery-fencing",
            Self::BulkDeleteWindowedIoAndCoalescing => "bulk-delete-windowed-io",
            Self::UpgradeScannerUsageDeadlock => "upgrade-scanner-usage-deadlock",
            Self::MultipoolReplLockReentry => "multipool-repl-lock-reentry",
            Self::ReplReadProxyDeleteMarker => "repl-read-proxy-delete-marker",
            Self::RebalanceMpuIncarnation => "rebalance-mpu-incarnation",
            Self::DeleteLegacyAmbiguous => "delete-legacy-ambiguous",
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
                "Real Tokio turmoil virtual-TCP multi-node quorum cluster with partitions and holds"
            }
            Self::SwizzleClogChaos => {
                "Full Swizzle-Clog chaos: asymmetric cuts, reply drops, node crashes, drive faults, and convergence"
            }
            Self::CancelSafety => {
                "Exhaustive async yield-boundary cancel-safety across quorum PUT, lock acquire/renew, multipart commit, and online heal"
            }
            Self::RefinementOracle => {
                "AWS S3 ShardStore-style executable reference model refinement (RefS3Oracle) with crash-refinement and delta-debugging shrinker"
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
                "[#13] Multi-target notification fan-out, filters, durable spill queue, data-path isolation, and configuration clear recovery"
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
            Self::ScannerCheckpointFailover => {
                "[S1] Scanner SATB convergence under continuous writes, checkpoint failover, lock-timeout resilience, and cycle_mismatch recovery"
            }
            Self::ScannerUsageCensusDurability => {
                "[S2] Scanner usage census durability, follower dirty-journal observation, ENOENT debt safety, read-only /tmp fallback, and ILM decrement"
            }
            Self::ScannerMrfHealStarvation => {
                "[S3] Model held MRF delete and replay, anti-starvation heal lanes, and stranded xl.meta.bkp convergence"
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
            Self::PoolExpansionGates => {
                "[C5] Hot and cold pool expansion, rebalance, decommission, and restart gates under strict uniform stripe width W and effective EC parity M"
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
            Self::SseKeyRouting => {
                "[G16] SSE-S3 wrapping-key receipts survive restart and KMS outage (intent: backlog#3465)"
            }
            Self::Ec1Heal => {
                "[G10] 3-node EC:1 heals one missing data shard and fails closed past parity (intent: rustfs#8953)"
            }
            Self::PeerDnsBootstrap => {
                "HTTP/2 peer eligibility during warmup, expiry, and traffic-independent DNS recovery (intent: rustfs#9811)"
            }
            Self::OverwriteRecoveryFencing => {
                "[#9892] Failed overwrite abort-receipt recovery, clock-skew & sub-WQ guards, mixed-version/incarnation fencing, mid-rollback cache invalidation, EC:2 2+2 slowtail, and versioned tags across restart"
            }
            Self::BulkDeleteWindowedIoAndCoalescing => {
                "[#9707/#9893/#9892] Windowed bulk-delete early lock release, path independence, hot-key/alias coalescing & dedup cache invalidation, per-row preconditions, degraded WORM AccessDenied, shared 16/32 I/O budget, and S3C-1307 inventory"
            }
            Self::UpgradeScannerUsageDeadlock => {
                "[backlog#3489] Direct beta.11 upgrade and full-rebuild clearing stale per-bucket .usage-cache.bin without scanner usage-state deadlock"
            }
            Self::MultipoolReplLockReentry => {
                "[backlog#3485] Multi-pool replication status write-back reuses held outer write lock without 503 read deadlock while fencing stale write-backs"
            }
            Self::ReplReadProxyDeleteMarker => {
                "[backlog#3478] Replication read-proxy honors local latest DeleteMarker (404/405) across restarts instead of serving stale target versions"
            }
            Self::RebalanceMpuIncarnation => {
                "[backlog#3475/#3476] Active rebalance preserves in-flight Multipart ListParts across owner restarts and admits legacy buckets missing incarnation sidecar"
            }
            Self::DeleteLegacyAmbiguous => {
                "[#9669] Finished delete TxA + 1/12 unjournaled xl.meta.bkp TxB parks MRF in blocked_delete_legacy_ambiguous, suppresses duplicate repair events, and converges on recheck"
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
    #[serde(default)]
    pub probes: BTreeMap<String, ProbeStats>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub model_trace: Vec<serde_json::Value>,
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
    match run_turmoil_tcp_quorum_sim(topology.nodes, seed) {
        Ok(rep) => ScenarioReport {
            scenario: ScenarioKind::TurmoilTcpCluster,
            topology: topology.name.to_string(),
            seed,
            passed: true,
            operations: rep.committed_writes + rep.rejected_partition_writes + rep.verified_reads,
            trace_sha256: rep.trace_sha256,
            violations: Vec::new(),
            probes: BTreeMap::new(),
            model_trace: Vec::new(),
        },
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
            model_trace: Vec::new(),
        },
    }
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
    let mut cluster = SimCluster::new(topology, seed);
    for &(owner, id, kind) in ScenarioKind::STORAGE_COVERAGE {
        if owner == scenario {
            cluster.probes.register_must_hit(id, kind);
        }
    }

    let mut oracle = ConsistencyOracle::new(cluster.probes.clone());
    let workload_rng = cluster.rng.fork("workload");
    let mut trace = Vec::new();
    let mut ops = 0u64;

    match scenario {
        ScenarioKind::ErasureQuorum => {
            ops = scenario_erasure_quorum(&cluster, &mut oracle, &workload_rng, &mut trace).await;
        }
        ScenarioKind::CrashConsistency => {
            ops =
                scenario_crash_consistency(&cluster, &mut oracle, &workload_rng, &mut trace).await;
        }
        ScenarioKind::BitrotHeal => {
            ops = scenario_bitrot_heal(&cluster, &mut oracle, &workload_rng, &mut trace).await;
        }
        ScenarioKind::MultipartCommit => {
            ops = scenario_multipart_commit(&mut cluster, &mut oracle, &workload_rng, &mut trace)
                .await;
        }
        ScenarioKind::DistributedLockSkew => {
            ops = scenario_distributed_lock_skew(&cluster, &mut oracle, &workload_rng, &mut trace)
                .await;
        }
        ScenarioKind::SwizzleClogChaos => {
            ops =
                scenario_swizzle_clog_chaos(&cluster, &mut oracle, &workload_rng, &mut trace).await;
        }
        ScenarioKind::CancelSafety => {
            ops = run_cancel_safety_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::RefinementOracle => {
            ops = run_refinement_oracle_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::SiteReplication => {
            ops = run_site_replication_scenario(
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::BucketReplication => {
            ops = run_bucket_replication_scenario(
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::WormObjectLock => {
            ops = run_worm_scenario(seed, cluster.probes.clone(), &mut oracle, &mut trace).await;
        }
        ScenarioKind::LifecycleTransition => {
            ops = run_lifecycle_transition_scenario(
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::LifecycleExpiration => {
            ops = run_lifecycle_expiration_scenario(
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::LifecycleTagExpiration => {
            ops = run_lifecycle_tag_scenario(seed, cluster.probes.clone(), &mut oracle, &mut trace)
                .await;
        }
        ScenarioKind::PoolExpansion => {
            ops = run_pool_expansion_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::PoolDecommission => {
            ops = run_pool_decommission_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::PoolRebalance => {
            ops = run_pool_rebalance_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::DecommissionConsistencySafety => {
            ops = run_decommission_consistency_safety_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::RebalanceConsistencySafety => {
            ops = run_rebalance_consistency_safety_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::OidcStsAuth => {
            ops =
                run_oidc_sts_scenario(seed, cluster.probes.clone(), &mut oracle, &mut trace).await;
        }
        ScenarioKind::BucketNotification => {
            ops = run_bucket_notification_scenario(
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::AuditLogging => {
            ops = run_audit_logging_scenario(seed, cluster.probes.clone(), &mut oracle, &mut trace)
                .await;
        }
        ScenarioKind::TieringManagement => {
            ops = run_tiering_management_scenario(
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::TieredRemoteRestore => {
            ops =
                run_tiered_restore_scenario(seed, cluster.probes.clone(), &mut oracle, &mut trace)
                    .await;
        }
        ScenarioKind::S3Tables => {
            ops =
                run_s3_tables_scenario(seed, cluster.probes.clone(), &mut oracle, &mut trace).await;
        }
        ScenarioKind::CapacityQuota => {
            ops =
                run_capacity_quota_scenario(seed, cluster.probes.clone(), &mut oracle, &mut trace)
                    .await;
        }
        ScenarioKind::OnDemandMigration => {
            ops = run_on_demand_migration_scenario(
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::ScannerCheckpointFailover => {
            ops = run_scanner_checkpoint_failover_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::ScannerUsageCensusDurability => {
            ops = run_scanner_usage_census_durability_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::ScannerMrfHealStarvation => {
            ops = run_scanner_mrf_heal_starvation_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::ScannerDeepBitrotHeal => {
            ops = run_scanner_deep_bitrot_heal_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::ScannerDeleteRecoveryEnospc => {
            ops = run_scanner_delete_recovery_enospc_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::ScannerIlmReplTierCoupling => {
            ops = run_scanner_ilm_repl_tier_coupling_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::ScannerPacingMemoryPoolFence => {
            ops = run_scanner_pacing_memory_pool_fence_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::ScannerAllDutiesConcurrent => {
            ops = run_scanner_all_duties_concurrent_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::ScannerCrossDutyOrderingChaos => {
            ops = run_scanner_cross_duty_ordering_chaos_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::ScannerFgIoIsolationAndBudget => {
            ops = run_scanner_fg_io_isolation_and_budget_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::ScannerDriveReplacementAndUnrecoverableBitrot => {
            ops = run_scanner_drive_replacement_and_unrecoverable_bitrot_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::ExpansionDecommissionAllFeatures => {
            ops = run_expansion_decommission_all_features_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::ExpansionRebalanceAllFeatures => {
            ops = run_expansion_rebalance_all_features_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::PoolHotReloadExpansion => {
            ops = run_pool_hot_reload_expansion_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::PoolHotReloadDecommission => {
            ops = run_pool_hot_reload_decommission_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::PoolExpansionGates => {
            let (gate_ops, exercised) =
                crate::expansion::run(seed, &cluster.probes, &mut trace).await;
            ops = gate_ops;
            // `cluster` is the unused outer harness. Hash the pools this
            // scenario actually opened: their durable media and RPC traces.
            // Those fingerprints stay out of the hot/cold manifest comparison.
            trace.extend(exercised);
        }
        ScenarioKind::Ec0FailClosed => {
            ops = run_ec0_fail_closed_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::SuspendedVersioning => {
            ops = run_suspended_versioning_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::PostObjectSts => {
            ops =
                run_post_object_sts_scenario(seed, cluster.probes.clone(), &mut oracle, &mut trace)
                    .await;
        }
        ScenarioKind::LockCongestion => {
            ops = run_lock_congestion_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::FormatBootstrap => {
            ops = run_format_bootstrap_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::ConditionalEtag => {
            ops = run_conditional_etag_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::SseKeyRouting => {
            ops =
                run_sse_key_routing_scenario(seed, cluster.probes.clone(), &mut oracle, &mut trace)
                    .await;
        }
        ScenarioKind::Ec1Heal => {
            ops = run_ec1_heal_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::PeerDnsBootstrap => {
            ops = run_peer_dns_bootstrap_scenario(seed, &cluster.probes, &mut trace).await;
        }
        ScenarioKind::OverwriteRecoveryFencing => {
            ops = run_overwrite_recovery_fencing_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::BulkDeleteWindowedIoAndCoalescing => {
            ops = run_bulk_delete_windowed_io_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::UpgradeScannerUsageDeadlock => {
            ops = run_upgrade_scanner_usage_deadlock_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::MultipoolReplLockReentry => {
            ops = run_multipool_repl_lock_reentry_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::ReplReadProxyDeleteMarker => {
            ops = run_repl_read_proxy_delete_marker_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::RebalanceMpuIncarnation => {
            ops = run_rebalance_mpu_incarnation_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::DeleteLegacyAmbiguous => {
            ops = run_delete_legacy_ambiguous_scenario(
                topology,
                seed,
                cluster.probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
        }
        ScenarioKind::TurmoilTcpCluster => {}
    }

    let trace_sha256 = hash_trace(&cluster, &trace);
    let probes = cluster.probes.snapshot();
    let mut violations = oracle.violations().to_vec();
    if scenario == ScenarioKind::PoolExpansionGates {
        for required in crate::expansion::required_probes() {
            if probes
                .get(&required)
                .is_none_or(|probe| probe.pass_count == 0)
            {
                violations.push(InvariantViolation {
                    invariant: "model_coverage_missing".to_string(),
                    key: required,
                    detail: "required issue #3412 probe was not hit in this run".to_string(),
                });
            }
        }
    }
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
        model_trace: if scenario == ScenarioKind::PoolExpansionGates {
            trace
                .into_iter()
                .map(|event| serde_json::from_str(&event).unwrap_or(event.into()))
                .collect()
        } else {
            Vec::new()
        },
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

    // 2. Crash 1 node (within parity tolerance for 4x4, 3x2, and 4x2) -> degraded writes & reads must succeed!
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

        // Read from another surviving node must return exact new payload.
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

    // 3. Partition into halves (loses write quorum on both sides in 4x4/4x2, or minority side in 3x2) -> minority writes MUST fail closed!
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

    // 3b. Drive-level sub-quorum write rejection while all nodes remain up (lock quorum
    // succeeds, disk staging/commit fails closed and exercises write-quorum rollback!).
    cluster.heal_infrastructure();
    let slots = cluster.drive_slots();
    let offline_count = cluster.topology.parity_shards + 1;
    for (node_id, drive_idx, _) in slots.iter().take(offline_count) {
        cluster.set_drive_offline(node_id, *drive_idx, true);
    }
    let drive_subquorum = cluster
        .put_object(
            &nodes[0],
            bucket,
            &keys[0],
            b"illegal-drive-subquorum-write",
            PutConditions::default(),
        )
        .await;
    cluster.probes.always(
        "invariant.drive_subquorum_rejects_write",
        matches!(
            drive_subquorum,
            Err(StoreError::WriteQuorumNotMet { .. } | StoreError::ReadQuorumNotMet { .. })
        ),
        json!({"offline_drives": offline_count, "outcome": format!("{drive_subquorum:?}")}),
    );
    if drive_subquorum.is_ok() {
        oracle.record_violation(
            "drive_quorum_safety",
            format!("{bucket}/{}", keys[0]),
            "write succeeded with parity_shards+1 drives offline",
        );
    }
    ops += 1;

    // 3c. Genuine concurrent interleaved client operations (`tokio::join!`) on shared keys:
    //     - Concurrent `If-None-Match: *` creation race on `cas-create`
    //     - Concurrent `If-Match` CAS overwrites + concurrent reader on `keys[0]`
    //     - Concurrent `PutObject` + `DeleteObject` + `GetObject` on `keys[1]`
    cluster.heal_infrastructure();
    for key in &keys {
        let _ = cluster.heal_object(&nodes[0], bucket, key).await;
    }

    let cas_create_key = "cas-create".to_string();
    let cas_create_full = format!("{bucket}/{cas_create_key}");
    let p_create_a = deterministic_payload(rng, 256, 768);
    let p_create_b = deterministic_payload(rng, 256, 768);
    let h_create_a = oracle.record_submitted_payload(&cas_create_full, &p_create_a);
    let h_create_b = oracle.record_submitted_payload(&cas_create_full, &p_create_b);
    let create_conditions = PutConditions {
        if_none_match_any: true,
        ..Default::default()
    };
    let (mut create_a, create_b) = tokio::join!(
        cluster.put_object(
            &nodes[0],
            bucket,
            &cas_create_key,
            &p_create_a,
            create_conditions.clone(),
        ),
        cluster.put_object(
            &nodes[1 % nodes.len()],
            bucket,
            &cas_create_key,
            &p_create_b,
            create_conditions.clone(),
        ),
    );
    let create_winners = usize::from(create_a.is_ok()) + usize::from(create_b.is_ok());
    cluster.probes.always(
        "invariant.concurrent_if_none_match_at_most_one_winner",
        create_winners <= 1,
        json!({"a": format!("{create_a:?}"), "b": format!("{create_b:?}")}),
    );
    ops += 2;

    // A split vote can leave both attempts without a lock. Each failure here
    // precedes any object write. With the contenders finished and the cluster
    // healthy, one serial retry with `If-None-Match: *` must make progress.
    if matches!(
        (&create_a, &create_b),
        (
            Err(StoreError::LockUnavailable(_)),
            Err(StoreError::LockUnavailable(_))
        )
    ) {
        cluster.probes.reachable(
            "ecstore.if_none_match_retried_after_lock_contention",
            json!({"key": cas_create_full}),
        );
        create_a = cluster
            .put_object(
                &nodes[0],
                bucket,
                &cas_create_key,
                &p_create_a,
                create_conditions.clone(),
            )
            .await;
        ops += 1;
    }
    cluster.probes.always(
        "invariant.if_none_match_one_winner_after_retry",
        usize::from(create_a.is_ok()) + usize::from(create_b.is_ok()) == 1,
        json!({"a": format!("{create_a:?}"), "b": format!("{create_b:?}")}),
    );
    let create_loser = match (create_a, create_b) {
        (Ok(res), Err(_)) => {
            oracle.record_acked_put(&cas_create_full, res.generation, res.version_id, h_create_a);
            Some((&nodes[1 % nodes.len()], &p_create_b))
        }
        (Err(_), Ok(res)) => {
            oracle.record_acked_put(&cas_create_full, res.generation, res.version_id, h_create_b);
            Some((&nodes[0], &p_create_a))
        }
        (Ok(_), Ok(_)) => {
            oracle.record_violation(
                "concurrent_if_none_match",
                &cas_create_full,
                "both concurrent If-None-Match writers won",
            );
            None
        }
        (Err(_), Err(_)) => {
            oracle.record_violation(
                "concurrent_if_none_match",
                &cas_create_full,
                "neither concurrent If-None-Match writer won",
            );
            None
        }
    };

    // Concurrent `If-Match` CAS race + concurrent reader on `keys[0]`.
    let cas_key = &keys[0];
    let cas_full = format!("{bucket}/{cas_key}");
    let base_obj = cluster
        .get_object(&nodes[0], bucket, cas_key)
        .await
        .expect("read base for If-Match race");
    oracle.check_get_result(&cas_full, &base_obj);
    let p_cas_a = deterministic_payload(rng, 256, 768);
    let p_cas_b = deterministic_payload(rng, 256, 768);
    let h_cas_a = oracle.record_submitted_payload(&cas_full, &p_cas_a);
    let h_cas_b = oracle.record_submitted_payload(&cas_full, &p_cas_b);
    let cas_conditions = PutConditions {
        if_match_sha256: Some(base_obj.payload_sha256),
        ..Default::default()
    };
    let (mut cas_a, cas_b, cas_read) = tokio::join!(
        cluster.put_object(&nodes[0], bucket, cas_key, &p_cas_a, cas_conditions.clone()),
        cluster.put_object(
            &nodes[1 % nodes.len()],
            bucket,
            cas_key,
            &p_cas_b,
            cas_conditions.clone(),
        ),
        cluster.get_object(&nodes[2 % nodes.len()], bucket, cas_key),
    );
    let cas_winners = usize::from(cas_a.is_ok()) + usize::from(cas_b.is_ok());
    cluster.probes.always(
        "invariant.concurrent_if_match_at_most_one_winner",
        cas_winners <= 1,
        json!({"a": format!("{cas_a:?}"), "b": format!("{cas_b:?}")}),
    );
    if let Ok(ref res) = cas_a {
        oracle.record_indeterminate_put(
            &cas_full,
            res.generation,
            res.version_id.clone(),
            h_cas_a.clone(),
        );
    }
    if let Ok(ref res) = cas_b {
        oracle.record_indeterminate_put(
            &cas_full,
            res.generation,
            res.version_id.clone(),
            h_cas_b.clone(),
        );
    }
    if let Ok(got) = cas_read {
        oracle.check_get_result(&cas_full, &got);
    }
    ops += 3;

    // A split vote can leave both attempts without a lock. Each failure here
    // precedes any object write. With the contenders finished and the cluster
    // healthy, one serial retry with the original ETag must make progress.
    if matches!(
        (&cas_a, &cas_b),
        (
            Err(StoreError::LockUnavailable(_)),
            Err(StoreError::LockUnavailable(_))
        )
    ) {
        cluster.probes.reachable(
            "ecstore.if_match_retried_after_lock_contention",
            json!({"key": cas_full}),
        );
        cas_a = cluster
            .put_object(&nodes[0], bucket, cas_key, &p_cas_a, cas_conditions.clone())
            .await;
        ops += 1;
    }
    cluster.probes.always(
        "invariant.if_match_one_winner_after_retry",
        usize::from(cas_a.is_ok()) + usize::from(cas_b.is_ok()) == 1,
        json!({"a": format!("{cas_a:?}"), "b": format!("{cas_b:?}")}),
    );
    let winner = match (cas_a, cas_b) {
        (Ok(res), Err(_)) => Some((res, h_cas_a, &nodes[1 % nodes.len()], &p_cas_b)),
        (Err(_), Ok(res)) => Some((res, h_cas_b, &nodes[0], &p_cas_a)),
        _ => None,
    };
    if let Some((res, winner_hash, other_node, other_payload)) = winner {
        oracle.record_acked_put(&cas_full, res.generation, res.version_id, winner_hash);
        let stale = cluster
            .put_object(other_node, bucket, cas_key, other_payload, cas_conditions)
            .await;
        cluster.probes.always(
            "invariant.if_match_rejects_original_etag_after_success",
            matches!(stale, Err(StoreError::PreconditionFailed)),
            json!({"result": format!("{stale:?}")}),
        );
        match cluster.get_object(other_node, bucket, cas_key).await {
            Ok(got) => oracle.check_get_result(&cas_full, &got),
            Err(err) => {
                oracle.record_violation("if_match_winner_readable", &cas_full, err.to_string())
            }
        }
        ops += 2;
    }

    // Verify post-create `If-None-Match: *` rejection and exact readback after
    // the `If-Match` race so non-retry RNG progression for `If-Match` stays unchanged.
    if let Some((other_node, other_payload)) = create_loser {
        let stale = cluster
            .put_object(
                other_node,
                bucket,
                &cas_create_key,
                other_payload,
                create_conditions,
            )
            .await;
        cluster.probes.always(
            "invariant.if_none_match_rejects_after_success",
            matches!(stale, Err(StoreError::PreconditionFailed)),
            json!({"key": cas_create_full, "result": format!("{stale:?}")}),
        );
        match cluster
            .get_object(other_node, bucket, &cas_create_key)
            .await
        {
            Ok(got) => oracle.check_get_result(&cas_create_full, &got),
            Err(err) => oracle.record_violation(
                "if_none_match_winner_readable",
                &cas_create_full,
                err.to_string(),
            ),
        }
        ops += 2;
    }

    // Concurrent `PutObject` + `DeleteObject` + `GetObject` on `keys[1]`.
    let race_key = &keys[1];
    let race_full = format!("{bucket}/{race_key}");
    let p_race = deterministic_payload(rng, 256, 768);
    let h_race = oracle.record_submitted_payload(&race_full, &p_race);
    let (race_put, race_del, race_get) = tokio::join!(
        cluster.put_object(
            &nodes[0],
            bucket,
            race_key,
            &p_race,
            PutConditions::default()
        ),
        cluster.delete_object(&nodes[1 % nodes.len()], bucket, race_key),
        cluster.get_object(&nodes[2 % nodes.len()], bucket, race_key),
    );
    let mut race_muts: Vec<(u64, String, Option<String>)> = Vec::new();
    if let Ok(res) = race_put {
        oracle.record_indeterminate_put(
            &race_full,
            res.generation,
            res.version_id.clone(),
            h_race.clone(),
        );
        race_muts.push((res.generation, res.version_id, Some(h_race)));
    }
    if let Ok(res) = race_del {
        oracle.record_indeterminate_delete(&race_full, res.generation, res.version_id.clone());
        race_muts.push((res.generation, res.version_id, None));
    }
    match race_get {
        Ok(got) => oracle.check_get_result(&race_full, &got),
        Err(StoreError::NotFound(_)) => oracle.check_read_not_found(&race_full),
        Err(_) => {}
    }
    race_muts.sort_by_key(|(g, _, _)| *g);
    for (g, vid, maybe_hash) in race_muts {
        if let Some(h) = maybe_hash {
            oracle.record_acked_put(&race_full, g, vid, h);
        } else {
            oracle.record_acked_delete(&race_full, g, vid);
        }
    }
    ops += 3;

    // 4. Heal, delete one object, verify delete marker & ListObjectsV2 consistency.
    cluster.heal_infrastructure();
    let del_key = &keys[keys.len() - 1];
    let del_full = format!("{bucket}/{del_key}");
    let del = cluster
        .delete_object(&nodes[0], bucket, del_key)
        .await
        .expect("delete on healed cluster");
    oracle.record_acked_delete(&del_full, del.generation, del.version_id);
    ops += 1;

    match cluster.get_object(&nodes[1], bucket, del_key).await {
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
            match cluster.get_object(&nodes[1], bucket, del_key).await {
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

    let mut all_keys = keys;
    all_keys.push(cas_create_key);
    for key in &all_keys {
        let _ = cluster.heal_object(&nodes[0], bucket, key).await;
    }
    cluster.sweep_tmp_orphans(&nodes[0]).await;

    for err in cluster.verify_cluster_convergence(bucket, &all_keys).await {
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
    let slots = cluster.drive_slots();
    let bucket = "dst-crash";
    let mut ops = 0u64;
    let mut keys = Vec::new();
    let base_slot_offset = rng.gen_range_usize(slots.len());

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

        // Rotate the crashed drive index across the erasure set (seeded, not always Drive 0!).
        let (victim_node, victim_drive, victim_global) =
            &slots[(base_slot_offset + idx) % slots.len()];
        let before_crashes = cluster.nodes[victim_node].disks[*victim_drive].crash_count();
        cluster
            .crashes
            .arm_on_drive(*cp, &full, victim_node.clone(), *victim_drive);
        let v2 = deterministic_payload(rng, 512, 1536);
        let v2_hash = oracle.record_submitted_payload(&full, &v2);
        let r2 = cluster
            .put_object(&nodes[0], bucket, &key, &v2, PutConditions::default())
            .await;
        let after_crashes = cluster.nodes[victim_node].disks[*victim_drive].crash_count();
        cluster.probes.always(
            "invariant.crash_point_fired_on_target_drive",
            after_crashes == before_crashes + 1,
            json!({"crash_point": format!("{cp:?}"), "victim_node": victim_node, "victim_drive": victim_drive}),
        );
        trace.push(format!(
            "crash_window:{cp:?}:{full}:slot={victim_global}:res={}",
            r2.is_ok()
        ));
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
            json!({
                "crash_point": format!("{cp:?}"),
                "key": full,
                "victim_node": victim_node,
                "victim_drive": victim_drive,
                "read_gen": got.generation,
            }),
        );
        ops += 1;

        let _ = cluster.heal_object(&nodes[0], bucket, &key).await;
    }

    // ALICE / CrashMonkey (`DirtySubsetAndSectorTear`) power-loss verification:
    // enable dirty 4 KiB block subset + 512 B sector-tear semantics on a target
    // drive across `RenameAfterDataRename` and `RenameAfterMetaCommit` and verify
    // that `SimCluster`'s `write_file -> fsync_file -> rename -> fsync_dir`
    // commit sequence remains 100% atomic (old-or-new-never-mixed).
    for (alice_idx, cp) in [
        CrashPoint::RenameAfterDataRename,
        CrashPoint::RenameAfterMetaCommit,
    ]
    .iter()
    .enumerate()
    {
        let key = format!("alice-crash-obj-{alice_idx}");
        let full = format!("{bucket}/{key}");
        keys.push(key.clone());

        let v1 = deterministic_payload(rng, 4096, 8192);
        let v1_hash = oracle.record_submitted_payload(&full, &v1);
        let r1 = cluster
            .put_object(&nodes[0], bucket, &key, &v1, PutConditions::default())
            .await
            .expect("alice v1 put must succeed");
        oracle.record_acked_put(&full, r1.generation, r1.version_id, v1_hash);
        ops += 1;

        let (victim_node, victim_drive, victim_global) =
            &slots[(base_slot_offset + 4 + alice_idx) % slots.len()];
        let disk = &cluster.nodes[victim_node].disks[*victim_drive];
        disk.set_crash_semantics(CrashSemantics::DirtySubsetAndSectorTear);
        let before_crashes = disk.crash_count();
        cluster
            .crashes
            .arm_on_drive(*cp, &full, victim_node.clone(), *victim_drive);

        let v2 = deterministic_payload(rng, 4096, 8192);
        let v2_hash = oracle.record_submitted_payload(&full, &v2);
        let r2 = cluster
            .put_object(&nodes[0], bucket, &key, &v2, PutConditions::default())
            .await;
        disk.set_crash_semantics(CrashSemantics::CleanUnfsyncedDrop);

        let after_crashes = disk.crash_count();
        cluster.probes.always(
            "invariant.alice_crash_point_fired_on_target_drive",
            after_crashes == before_crashes + 1,
            json!({"crash_point": format!("{cp:?}"), "victim_node": victim_node, "victim_drive": victim_drive}),
        );
        trace.push(format!(
            "alice_crash_window:{cp:?}:{full}:slot={victim_global}:res={}",
            r2.is_ok()
        ));
        ops += 1;

        match r2 {
            Ok(res) => oracle.record_acked_put(&full, res.generation, res.version_id, v2_hash),
            Err(StoreError::Indeterminate {
                generation,
                version_id,
            }) => oracle.record_indeterminate_put(&full, generation, version_id, v2_hash),
            Err(_) => {}
        }

        let got = cluster
            .get_object(&nodes[1 % nodes.len()], bucket, &key)
            .await
            .expect("object must remain intact old or intact new under ALICE power loss");
        oracle.check_get_result(&full, &got);
        cluster.probes.reachable(
            "ecstore.alice_crash_window_survived_cleanly",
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
    let upload_id = cluster.create_multipart_with_sha256(bucket, key, true);
    let mut full_mp_payload = Vec::new();
    for part_no in 1..=3u32 {
        let part_data = deterministic_payload(rng, 512, 1536);
        full_mp_payload.extend_from_slice(&part_data);
        cluster
            .upload_part_with_checksum(
                &nodes[part_no as usize % nodes.len()],
                &upload_id,
                part_no,
                &part_data,
                Some(PartChecksum::Sha256(&crate::erasure::sha256_hex(
                    &part_data,
                ))),
            )
            .await
            .expect("upload_part");
    }
    for (case, checksum) in [
        ("missing", None),
        ("different-algorithm", Some(PartChecksum::Crc32)),
        (
            "wrong-digest",
            Some(PartChecksum::Sha256(&crate::erasure::sha256_hex(
                b"different bytes",
            ))),
        ),
    ] {
        let result = cluster
            .upload_part_with_checksum(
                &nodes[1 % nodes.len()],
                &upload_id,
                1,
                b"rejected replacement",
                checksum,
            )
            .await;
        let expected_error = match case {
            "wrong-digest" => matches!(result, Err(StoreError::PartChecksumMismatch)),
            _ => matches!(result, Err(StoreError::PartChecksumRequired)),
        };
        cluster.probes.always(
            "invariant.multipart_checksum_rejects_replacement",
            expected_error,
            json!({"case": case}),
        );
        trace.push(format!("multipart_checksum:{case}:{expected_error}"));
    }
    let mp_hash = oracle.record_submitted_payload(&full, &full_mp_payload);

    // Before CompleteMultipartUpload, GetObject MUST still observe only v1 (no partial data)!
    let pre = cluster
        .get_object(&nodes[0], bucket, key)
        .await
        .expect("pre-complete read");
    oracle.check_get_result(&full, &pre);

    // Arm pre-commit crash window on a seeded drive during multipart commit, then complete!
    let slots = cluster.drive_slots();
    let (v1_node, v1_drive, _) = &slots[rng.gen_range_usize(slots.len())];
    let v1_before = cluster.nodes[v1_node].disks[*v1_drive].crash_count();
    cluster.crashes.arm_on_drive(
        CrashPoint::MultipartBeforeCommitRename,
        &full,
        v1_node.clone(),
        *v1_drive,
    );
    let completed = cluster
        .complete_multipart(&nodes[0], &upload_id)
        .await
        .expect("complete_multipart must tolerate 1 crashed drive within write quorum");
    let v1_after = cluster.nodes[v1_node].disks[*v1_drive].crash_count();
    cluster.probes.always(
        "invariant.multipart_before_commit_crash_fired",
        v1_after == v1_before + 1,
        json!({"node": v1_node, "drive": v1_drive}),
    );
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

    // Second multipart upload: arm post-commit `MultipartAfterCommitBeforeCleanup` crash window
    // on a rotated seeded drive to verify durability + orphan tmp reclamation after crash!
    let upload_id2 = cluster.create_multipart(bucket, key);
    let mut full_mp_payload2 = Vec::new();
    for part_no in 1..=2u32 {
        let part_data = deterministic_payload(rng, 512, 1024);
        full_mp_payload2.extend_from_slice(&part_data);
        cluster
            .upload_part(
                &nodes[part_no as usize % nodes.len()],
                &upload_id2,
                part_no,
                &part_data,
            )
            .await
            .expect("upload_part round 2");
    }
    let mp_hash2 = oracle.record_submitted_payload(&full, &full_mp_payload2);
    let (v2_node, v2_drive, _) = &slots[(rng.gen_range_usize(slots.len()) + 1) % slots.len()];
    let v2_before = cluster.nodes[v2_node].disks[*v2_drive].crash_count();
    cluster.crashes.arm_on_drive(
        CrashPoint::MultipartAfterCommitBeforeCleanup,
        &full,
        v2_node.clone(),
        *v2_drive,
    );
    let completed2 = cluster
        .complete_multipart(&nodes[0], &upload_id2)
        .await
        .expect("complete_multipart tolerates post-commit crash before cleanup");
    let v2_after = cluster.nodes[v2_node].disks[*v2_drive].crash_count();
    cluster.probes.always(
        "invariant.multipart_after_commit_crash_fired",
        v2_after == v2_before + 1,
        json!({"node": v2_node, "drive": v2_drive}),
    );
    oracle.record_acked_put(
        &full,
        completed2.generation,
        completed2.version_id,
        mp_hash2,
    );
    trace.push(format!(
        "multipart_post_commit_crash:{full}:g{}",
        completed2.generation
    ));

    let post2 = cluster
        .get_object(&nodes[1 % nodes.len()], bucket, key)
        .await
        .expect("post-complete2 read");
    oracle.check_get_result(&full, &post2);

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
    15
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

    // 1. Inject a real network partition: isolate `nodes[0]` (minority) from `nodes[1..]` (majority).
    let minority = vec![nodes[0].clone()];
    let majority = nodes[1..].to_vec();
    cluster.network.partition_groups(&minority, &majority);
    trace.push(format!("lock_partition:{minority:?}|{majority:?}"));

    let c_min = cluster.lock_client(&minority[0]);
    let c_maj = cluster.lock_client(&majority[0]);

    // Minority side MUST be denied quorum lock acquisition!
    let minority_attempt = c_min
        .acquire(resource, "minority-owner", 5_000, false)
        .await;
    cluster.probes.always(
        "invariant.lock_minority_partition_denied",
        minority_attempt.is_err(),
        json!({"minority": minority, "outcome": format!("{minority_attempt:?}")}),
    );
    if let Ok(bad) = minority_attempt {
        oracle.record_violation(
            "lock_minority_quorum",
            resource,
            format!("minority acquired lock with fence {}", bad.fence_token),
        );
    }
    ops += 1;

    // Majority side acquires monotonic-clock quorum lock despite partition.
    let lease1 = c_maj
        .acquire(resource, "owner-1", 5_000, false)
        .await
        .expect("owner-1 lock acquire on majority");
    oracle.check_lock_acquired(resource, "owner-1", lease1.fence_token);
    ops += 1;

    // 2. Heal partition AND inject huge +60s wall-clock jump on ALL nodes!
    // Monotonic leases MUST NOT prematurely expire!
    cluster.network.heal_all();
    for node in &nodes {
        let jump = 30_000 + rng.gen_range_usize(60_000) as i64;
        cluster.clock.set_node_skew_ms(node, jump);
    }
    trace.push("clock_skew:+60s_wall_jump".to_string());

    let contender = c_min.acquire(resource, "owner-2", 5_000, false).await;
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
    assert!(
        c_min
            .acquire(resource, "owner-2", 5_000, false)
            .await
            .is_err()
    );
    ops += 1;

    // 3. Release lease1, advance monotonic clock past lease, verify owner-2 acquires
    // with strictly higher fence token (verified by ConsistencyOracle too!).
    c_maj.release(&lease1).await;
    oracle.record_lock_released(resource, "owner-1", lease1.fence_token);
    cluster.clock.advance(Duration::from_secs(4));

    let lease2 = c_min
        .acquire(resource, "owner-2", 5_000, false)
        .await
        .expect("owner-2 acquire after release");
    oracle.check_lock_acquired(resource, "owner-2", lease2.fence_token);
    cluster.probes.always(
        "invariant.lock_fence_token_strictly_monotonic",
        lease2.fence_token > lease1.fence_token,
        json!({"fence1": lease1.fence_token, "fence2": lease2.fence_token}),
    );
    ops += 2;

    // 4. End-to-end storage-node fencing: owner-2 commits with `lease2.fence_token`,
    // then a delayed zombie write from owner-1 carrying stale `lease1.fence_token`
    // MUST be rejected directly by storage nodes!
    let fenced_bucket = "dst-locks";
    let fenced_key = "fenced-object";
    let fenced_full = format!("{fenced_bucket}/{fenced_key}");
    let auth_payload = b"owner2-authoritative-payload";
    let auth_hash = oracle.record_submitted_payload(&fenced_full, auth_payload);
    let auth_put = cluster
        .put_object_with_explicit_fence(
            &nodes[0],
            fenced_bucket,
            fenced_key,
            auth_payload,
            lease2.fence_token,
        )
        .await
        .expect("authoritative fenced commit must succeed");
    oracle.record_acked_put(
        &fenced_full,
        auth_put.generation,
        auth_put.version_id,
        auth_hash,
    );

    let zombie_put = cluster
        .put_object_with_explicit_fence(
            &nodes[1],
            fenced_bucket,
            fenced_key,
            b"zombie-stale-owner1-overwrite",
            lease1.fence_token,
        )
        .await;
    cluster.probes.always(
        "invariant.stale_fence_write_rejected_by_storage",
        zombie_put.is_err(),
        json!({"stale_fence": lease1.fence_token, "live_fence": lease2.fence_token, "outcome": format!("{zombie_put:?}")}),
    );
    if zombie_put.is_ok() {
        oracle.record_violation(
            "stale_fence_accepted",
            &fenced_full,
            "storage nodes accepted write with stale fence_token",
        );
    }
    let verified = cluster
        .get_object(&nodes[0], fenced_bucket, fenced_key)
        .await
        .expect("fenced object readable");
    oracle.check_get_result(&fenced_full, &verified);

    c_min.release(&lease2).await;
    oracle.record_lock_released(resource, "owner-2", lease2.fence_token);
    ops += 3;

    // 5. Negative control: a wall-clock lease MUST expire when skew jumps past
    // its TTL. Monotonic leases above must keep failing that test.
    cluster.clock.clear_faults();
    let wall = "dst-locks/wall-clock-lease";
    let wall_lease = c_maj
        .acquire(wall, "owner-wall", 5_000, true)
        .await
        .expect("wall-clock lease");
    for node in &nodes {
        cluster.clock.set_node_skew_ms(node, 60_000);
    }
    let stolen = c_min.acquire(wall, "owner-wall-2", 5_000, true).await;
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

#[derive(Clone, Copy)]
enum ChaosOpKind {
    Put,
    Delete,
    Get,
}

enum ChaosOpOutcome {
    Put {
        key: String,
        hash: String,
        res: Result<crate::ecstore::PutResult, StoreError>,
    },
    Delete {
        key: String,
        res: Result<crate::ecstore::PutResult, StoreError>,
    },
    Get {
        key: String,
        res: Result<crate::ecstore::GetResult, StoreError>,
    },
}

async fn run_chaos_op(
    cluster: &SimCluster,
    bucket: &str,
    via: String,
    key: String,
    kind: ChaosOpKind,
    payload: Vec<u8>,
    hash: String,
) -> ChaosOpOutcome {
    match kind {
        ChaosOpKind::Put => {
            let res = cluster
                .put_object(&via, bucket, &key, &payload, PutConditions::default())
                .await;
            ChaosOpOutcome::Put { key, hash, res }
        }
        ChaosOpKind::Delete => {
            let res = cluster.delete_object(&via, bucket, &key).await;
            ChaosOpOutcome::Delete { key, res }
        }
        ChaosOpKind::Get => {
            let res = cluster.get_object(&via, bucket, &key).await;
            ChaosOpOutcome::Get { key, res }
        }
    }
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

    for (step, action) in plan.iter().enumerate() {
        apply_fault(cluster, bucket, action).await;
        trace.push(format!("step{step}:{action:?}"));

        // Execute 3 genuinely concurrent interleaved client operations (`tokio::join!`)
        // under active chaos, exercising real task interleaving across shared keys.
        let mut specs = Vec::with_capacity(3);
        for _ in 0..3 {
            let key = keys[rng.gen_range_usize(keys.len())].clone();
            let full = format!("{bucket}/{key}");
            let via = nodes[rng.gen_range_usize(nodes.len())].clone();
            let roll = rng.next_u64() % 100;
            let (kind, payload, hash) = if roll < 45 {
                let p = deterministic_payload(rng, 128, 1024);
                let h = oracle.record_submitted_payload(&full, &p);
                (ChaosOpKind::Put, p, h)
            } else if roll < 65 {
                (ChaosOpKind::Delete, Vec::new(), String::new())
            } else {
                (ChaosOpKind::Get, Vec::new(), String::new())
            };
            specs.push((via, key, kind, payload, hash));
        }

        let s0 = specs.remove(0);
        let s1 = specs.remove(0);
        let s2 = specs.remove(0);
        let (o0, o1, o2) = tokio::join!(
            run_chaos_op(cluster, bucket, s0.0, s0.1, s0.2, s0.3, s0.4),
            run_chaos_op(cluster, bucket, s1.0, s1.1, s1.2, s1.3, s1.4),
            run_chaos_op(cluster, bucket, s2.0, s2.1, s2.2, s2.3, s2.4),
        );
        ops += 3;

        // Reconcile concurrent batch outcomes into `ConsistencyOracle` per key:
        // 1. Register all batch mutations (acked + indeterminate) as indeterminate first so
        //    concurrent reads that linearized before/between/after writes are valid.
        // 2. Check concurrent reads sorted by generation ascending.
        // 3. Finalize the highest acknowledged mutation per key (preserving any higher-gen
        //    indeterminate mutations above it).
        type BatchMut = (u64, String, Option<String>, bool); // (gen, vid, hash_if_put, is_acked)
        let mut muts_by_key: BTreeMap<String, Vec<BatchMut>> = BTreeMap::new();
        let mut gets_by_key: BTreeMap<String, Vec<crate::ecstore::GetResult>> = BTreeMap::new();
        let mut not_founds_by_key: BTreeMap<String, usize> = BTreeMap::new();

        for outcome in [o0, o1, o2] {
            match outcome {
                ChaosOpOutcome::Put { key, hash, res } => {
                    let full = format!("{bucket}/{key}");
                    match res {
                        Ok(r) => {
                            muts_by_key.entry(full).or_default().push((
                                r.generation,
                                r.version_id,
                                Some(hash),
                                true,
                            ));
                        }
                        Err(StoreError::Indeterminate {
                            generation,
                            version_id,
                        }) => {
                            muts_by_key.entry(full).or_default().push((
                                generation,
                                version_id,
                                Some(hash),
                                false,
                            ));
                        }
                        Err(_) => {}
                    }
                }
                ChaosOpOutcome::Delete { key, res } => {
                    let full = format!("{bucket}/{key}");
                    match res {
                        Ok(r) => {
                            muts_by_key.entry(full).or_default().push((
                                r.generation,
                                r.version_id,
                                None,
                                true,
                            ));
                        }
                        Err(StoreError::Indeterminate {
                            generation,
                            version_id,
                        }) => {
                            muts_by_key
                                .entry(full)
                                .or_default()
                                .push((generation, version_id, None, false));
                        }
                        Err(_) => {}
                    }
                }
                ChaosOpOutcome::Get { key, res } => {
                    let full = format!("{bucket}/{key}");
                    match res {
                        Ok(got) => gets_by_key.entry(full).or_default().push(got),
                        Err(StoreError::NotFound(_)) => {
                            *not_founds_by_key.entry(full).or_insert(0) += 1;
                        }
                        Err(_) => {}
                    }
                }
            }
        }

        let mut touched_keys: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        touched_keys.extend(muts_by_key.keys().cloned());
        touched_keys.extend(gets_by_key.keys().cloned());
        touched_keys.extend(not_founds_by_key.keys().cloned());

        for full in touched_keys {
            let mut batch_muts = muts_by_key.remove(&full).unwrap_or_default();
            batch_muts.sort_by_key(|(g, _, _, _)| *g);
            for (g, vid, maybe_hash, _) in &batch_muts {
                if let Some(h) = maybe_hash {
                    oracle.record_indeterminate_put(&full, *g, vid.clone(), h.clone());
                } else {
                    oracle.record_indeterminate_delete(&full, *g, vid.clone());
                }
            }

            let mut gets = gets_by_key.remove(&full).unwrap_or_default();
            gets.sort_by_key(|g| g.generation);
            let nf_count = not_founds_by_key.remove(&full).unwrap_or(0);
            let prior_was_deleted = oracle.acked_keys().get(&full).is_none_or(|s| s.is_deleted);

            if nf_count > 0 && prior_was_deleted {
                for _ in 0..nf_count {
                    oracle.check_read_not_found(&full);
                }
                for got in &gets {
                    oracle.check_get_result(&full, got);
                }
            } else {
                // Check reads in generation order, placing any `NotFound` at the earliest
                // delete generation present in this batch.
                let earliest_del_gen = batch_muts
                    .iter()
                    .find(|(_, _, h, _)| h.is_none())
                    .map(|(g, _, _, _)| *g);
                let mut nf_checked = false;
                for got in &gets {
                    if nf_count > 0
                        && !nf_checked
                        && earliest_del_gen.is_some_and(|dg| dg < got.generation)
                    {
                        for _ in 0..nf_count {
                            oracle.check_read_not_found(&full);
                        }
                        nf_checked = true;
                    }
                    oracle.check_get_result(&full, got);
                }
                if nf_count > 0 && !nf_checked {
                    for _ in 0..nf_count {
                        oracle.check_read_not_found(&full);
                    }
                }
            }

            if let Some((ack_gen, ack_vid, ack_hash, _)) = batch_muts
                .iter()
                .rev()
                .find(|(_, _, _, is_acked)| *is_acked)
            {
                if let Some(h) = ack_hash {
                    oracle.record_acked_put(&full, *ack_gen, ack_vid.clone(), h.clone());
                } else {
                    oracle.record_acked_delete(&full, *ack_gen, ack_vid.clone());
                }
                for (g, vid, maybe_hash, is_acked) in &batch_muts {
                    if !is_acked && *g > *ack_gen {
                        if let Some(h) = maybe_hash {
                            oracle.record_indeterminate_put(&full, *g, vid.clone(), h.clone());
                        } else {
                            oracle.record_indeterminate_delete(&full, *g, vid.clone());
                        }
                    }
                }
            }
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

async fn apply_fault(cluster: &SimCluster, bucket: &str, action: &FaultAction) {
    match action {
        FaultAction::PartitionHalves { group_a, group_b } => {
            cluster.network.partition_groups(group_a, group_b);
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
            cluster.network.set_link_profile(
                from,
                to,
                LinkFaultProfile {
                    partitioned: false,
                    drop_prob: f64::from(*drop_pct) / 100.0,
                    post_apply_reply_drop_prob: f64::from(*reply_drop_pct) / 100.0,
                    min_delay_ms: 1,
                    max_delay_ms: *max_delay_ms,
                },
            );
        }
        FaultAction::CrashNode { node } => {
            cluster.crash_node(node);
        }
        FaultAction::RestartNode { node } => {
            cluster.restart_node(node);
        }
        FaultAction::DriveOffline { node, drive_idx } => {
            cluster.set_drive_offline(node, *drive_idx, true);
        }
        FaultAction::DriveOnline { node, drive_idx } => {
            cluster.set_drive_offline(node, *drive_idx, false);
        }
        FaultAction::BitrotDrive { node, drive_idx } => {
            use rustfs_dst_runtime::disk::DiskIo;
            let Some(env) = cluster.nodes.get(node) else {
                return;
            };
            let Some(target_disk) = env.disks.get(*drive_idx) else {
                return;
            };
            let prefix = format!("{bucket}/");
            let candidate = target_disk
                .all_files()
                .into_iter()
                .find(|p| p.starts_with(&prefix) && p.ends_with("/xl.meta"));
            if let Some(meta_path) = candidate
                && let Ok(raw) = target_disk.read_file(&meta_path).await
                && let Ok(meta) = serde_json::from_slice::<crate::ecstore::XlMeta>(&raw)
                && !meta.is_delete_marker
            {
                // Count total healthy uncorrupted shards across ALL drives for this
                // exact version (accounting for stale/offline/missing drives as well
                // as previously bitrotted drives) so we stay strictly within the
                // Reed-Solomon information-theoretic recovery bound (`>= data_shards`).
                let mut healthy_for_version = 0usize;
                for (n, di, _) in cluster.drive_slots() {
                    let d = &cluster.nodes[&n].disks[di];
                    if let Ok(mbytes) = d.read_file(&meta_path).await
                        && let Ok(m) = serde_json::from_slice::<crate::ecstore::XlMeta>(&mbytes)
                        && m.version_id == meta.version_id
                    {
                        let ppath = format!("{bucket}/{}/{}/part.1", meta.key, meta.version_id);
                        if d.read_file(&ppath)
                            .await
                            .is_ok_and(|b| crate::erasure::sha256_hex(&b) == m.shard_sha256)
                        {
                            healthy_for_version += 1;
                        }
                    }
                }
                if healthy_for_version > cluster.topology.data_shards {
                    let _ = cluster.inject_object_bitrot(
                        node,
                        *drive_idx,
                        bucket,
                        &meta.key,
                        &meta.version_id,
                    );
                }
            }
        }
        FaultAction::ClockSkew { node, skew_ms } => {
            cluster.clock.set_node_skew_ms(node, *skew_ms);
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
        }
    }
}
