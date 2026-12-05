# RustFS DST Coverage Matrix

> All 50 scenarios execute against standalone deterministic behavioral models (`SimECStore`, `QuorumLockClient`, the Turmoil TCP quorum model, and domain simulators in `crates/rustfs-dst-sim`) built over `rustfs-dst-runtime`. Use the live RustFS binary suites for release evidence.

## Core Storage & Consensus Scenarios (7, `--scenario core`)

| Scenario Slug | Verified Invariants & Fault Modes |
|---|---|
| `erasure-quorum` | Quorum PUT/GET/DELETE, concurrent `If-None-Match` / `If-Match` / `DeleteObject` races, at most one initial concurrent `If-None-Match` and `If-Match` winner with exactly one success after a single bounded retry on dual lock contention, stale precondition rejection and exact readback, single-node degraded quorum, minority partition and sub-quorum rollback, `ListObjectsV2` convergence |
| `crash-consistency` | Exhaustive `xl.meta` commit `CrashPoint` windows rotated across seeded drives + `SimDiskIo::crash_and_reboot` un-fsynced page-cache drop ("old-or-new-never-mixed") |
| `bitrot-heal` | Silent bitrot up to `parity_shards` drives, SHA-256 detection, GF(2^8) RS reconstruction, online healing |
| `multipart-commit` | Staged parts, both `MultipartBeforeCommitRename` and `MultipartAfterCommitBeforeCleanup` crash windows on seeded drives, all-or-nothing visibility, abort cleanup |
| `distributed-lock-skew` | Minority/majority network partition enforcement, quorum lock mutual exclusion & strictly monotonic fencing epochs across sequential acquisitions under +60s wall-clock jumps, storage-node stale-fence rejection, and wall-clock negative control |
| `turmoil-tcp-cluster` | Real Tokio `turmoil::Sim` topology-sized (`3` or `4` nodes) virtual TCP cluster (`partition`, `hold`, `release`, `bounce`, `repair`) |
| `swizzle-clog-chaos` | Combined partitions, asymmetric link cuts, link clog, opaque post-dispatch reply loss, node crashes, drive offline/online recovery, `BitrotDrive` injection, concurrent interleaved client operations, and post-heal convergence |

## Enterprise Domain Scenarios (19, `--scenario enterprise`)

| # | Scenario Slug | Domain | Chaos States & Key Invariants |
|---:|---|---|---|
| 1 | `site-replication` | Site Replication | 3-site active-active mesh, partitions, asymmetric cuts, +/-30s clock skew, site crash -> identical convergence, zero lost IAM/policy/bucket entities, zero replication loops |
| 2 | `bucket-replication` | Bucket Replication | Target outage + spill retry, flaky link + opaque reply loss, out-of-order delayed `gen=1` after `gen=2` -> zero stale clobber, exact SHA-256, delete-marker rules, `REPLICA` loop guard |
| 3 | `worm-object-lock` | WORM / Object Lock | Crash-safe persisted logical high-water-mark WORM clock surviving OS monotonic reset across reboot, hostile +/-365d NTP step attacks, admin bypass attempts, `COMPLIANCE` / `GOVERNANCE` / `LegalHold` -> zero early deletion |
| 4 | `lifecycle-transition` | Lifecycle Transition | Virtual-clock age trigger, stateful `SimNetwork` remote tier outage, crash before stub fsync, concurrent `PutObject` overwrite CAS -> zero silent regression to cold stub |
| 5 | `lifecycle-expiration` | Lifecycle Expiration | Current, noncurrent, orphan delete-marker, incomplete multipart expiry under +30d wall-clock skew & WORM locks -> zero premature/locked expiry |
| 6 | `lifecycle-tag-expiration` | Tag-Based Lifecycle | `Prefix + Tag` AND-rules racing with `PutObjectTagging` -> TOCTOU generation re-validation cancels stale delete |
| 7 | `pool-expansion` | Pool Expansion | Live `Pool 0` -> `Pool 0+1+2` expansion during node restarts -> zero downtime, multi-pool placement, exact cross-pool `ListObjectsV2` union |
| 8 | `pool-decommission` | Pool Decommission | Write-admission fence (`Decommissioning` rejects new writes), full version drain under node crash -> 0 objects left on source |
| 9 | `pool-rebalance` | Pool Rebalance | Skewed multi-pool utilization rebalance under live linearizable reads -> converged spread, zero missing/duplicate keys |
| 10 | `decommission-consistency-safety` | Decommission Data Safety | Concurrent overwrite & delete races, WORM retention preservation, crash between dest commit & source cleanup -> zero clobber, zero resurrection, WORM intact |
| 11 | `rebalance-consistency-safety` | Rebalance Data Safety | Source-shard bitrot RS-reconstructed before cross-pool move, generation fence, dest-durable-before-source-delete -> zero bitrot propagation |
| 12 | `oidc-sts-auth` | OIDC / STS | Rotating JWKS (`kid-1` -> `kid-2`), IdP outage JWKS cache survival, real `SimClock` skew & advancement across `nbf`/`exp` boundaries, forged/wrong-aud/revoked tokens -> 100% fail-closed |
| 13 | `bucket-notification` | Bucket Notification | Webhook + Kafka fan-out, prefix/suffix filters, target outage + crash-durable spill queue -> non-blocking S3 writes, at-least-once delivery |
| 14 | `audit-logging` | Audit Logging | Cryptographic hash-chained WAL, power-loss recovery, credential/token redaction -> zero missing entries, unbroken chain, zero secret leaks |
| 15 | `tiering-management` | Tiering Management | Stateful `SimNetwork` + `SimDiskIo` multi-tier registry (S3/GCS/Azure), credential rotation, live tier outage rejection, in-use deletion guard (`TierInUse`) -> zero dangling stubs |
| 16 | `tiered-remote-restore` | Tiered Remote Restore | Stateful `SimDiskIo` + `SimNetwork` `RestoreObject` bit-exactness across crash/reboot, tier outage retry, anti-rollback protection (`#3074` never bumps `mod_time` even on post-`v2` restore), hot-cache TTL eviction keeping cold stub re-restorable |
| 17 | `s3-tables` | S3 Tables | Table Buckets, Namespaces, concurrent Iceberg `UpdateTableMetadataLocation` `versionToken` CAS + crashes -> strictly 1 winner/token, unbroken snapshot lineage |
| 18 | `capacity-quota` | Capacity Quota | `HARD` & `FIFO` quotas across `PUT`, `CopyObject` (`#7947`), multipart reserve/abort, deletes, and WORM-safe FIFO eviction -> zero over-quota breach or byte leak |
| 19 | `on-demand-migration` | On-Demand Migration | Lazy pull-through from legacy S3/MinIO, legacy outage, background sync -> local `PutObject` & delete tombstones strictly shadow legacy source (zero resurrection) |

## Scanner-Centric Issue-Driven Chaos Scenarios (11, `--scenario scanner`)

Mapped to real `rustfs/rustfs` and `rustfs/backlog` scanner, heal, bitrot, MRF, delete-recovery, lifecycle, replication, and pool-fencing failure classes, plus the unified 6-duty concurrent scanner engine and virtual I/O isolation suites (`--scenario scanner-concurrent`, `--scenario scanner-perf`):

| # | Scenario Slug | Upstream Issues Covered | Chaos States & Key Invariants |
|---:|---|---|---|
| S1 | `scanner-checkpoint-failover` | `#7108`, `#8494`, `#7964`, `#8461`, `#8457`, `#8618`, `#8141`, `#8297`, `#8888`, `#9462`, `backlog#3118`, `backlog#3282` | SATB termination under continuous foreground writes + `PutBucketLifecycle` churn, 5s lock timeout & failed object without halting checkpointing, leader crash/failover checkpoint resume, disk-backed `scanner_cycle_mismatch` epoch self-recovery, `SimNetwork`-backed planned restart follower backoff vs legacy 5-retry pause control, `cycle_max_directories` resumption |
| S2 | `scanner-usage-census-durability` | `#9520`, `#9471`, `#9664`, `#9672`, `#8305`, `#8478`, `#9543`, `#8670`, `#6907`, `#6951`, `#6958`, `#8106`, `#8924`, `backlog#3350` | Leader drains follower dirty-usage journals (exits `usage_not_durable` & `Partial`), mid-walk `ENOENT` preserves siblings with 0 `bucket_failure_debt`, read-only `/tmp` faulted `SimDiskIo` fallback, corrupt legacy `.usage.json` quarantine/self-heal, publication lease heartbeat renewal across multi-chunk flush, post-ILM-expiry count/byte decrement, non-blocking per-bucket quota serving |
| S3 | `scanner-mrf-heal-starvation` | `#9629`, `#9370`, `#8192`, `#5950`, `#7951`, `#7997`, `#8590`, `#8608`, `#9671`, `#9669`, `#9554`, `#9154`, `backlog#2577` | MRF discharge for already-healthy, MinIO-adopted legacy, and absent/deleted-bucket objects (`absent` != `recreate_failed`), weighted priority lanes proving scanner & read-repair complete strictly before MRF burst finishes, stranded `xl.meta.bkp` rollback backup convergence without deleting valid children |
| S4 | `scanner-deep-bitrot-heal` | `#5821`, `#5837`, `#8005`, `#8007`, `#5863`, `#8015`, `#8377`, `#8764`, `backlog#2905` | Real `SimECStore` in-place bitrot heal avoiding `EEXIST`, `xl.meta` CRC/JSON bitrot classification & repair, 1-byte tail-truncated shard (`SimDiskIo::inject_tail_truncate`) detection & RS rebuild, stale delete-marker reconciliation on drive rejoin, Deep-mode cadence budget, real multi-drive `wipe_drive()` coalesced into 1 batched replacement generation and fully healed |
| S5 | `scanner-delete-recovery-and-enospc` | `#9517`, `#9560`, `#8464`, `#8666`, `#9673`, `#9594`, `#9461`, `#9647`, `#9015`, `backlog#3286` | Mid-delete crash consistency (zero phantom invisible keys or bucket resurrection), outdated generation reconciliation on rejoined drive, ignoring `.rustfs` system dirs, per-key exponential backoff + quarantine for ambiguous legacy residue, `SimCluster::delete_object` succeeding on 100%-full (`ENOSPC`) cluster to reclaim space for follow-up PUTs, sub-quorum stale multipart cleanup |
| S6 | `scanner-ilm-repl-tier-coupling` | `#8620`, `#8454`, `#8768`, `#9354`, `#9670`, `#8834`, `#8758`, `#9434`, `#8321`, `#7959`, `#8362`, `backlog#2606` | Deleted lifecycle rule stops expiring across restart, `SimDiskIo` expiry batch handling 450 `NotFound` objects with O(1) error retention while capturing real `DiskError::Io`, replication existing-object backfill resume across restart & zero site-repl size inflation, `SimNetwork` HEAD 405 delete-marker propagation vs HTTP 500 retry control, restore copy-back atomicity, `SimDiskIo`-backed tierless no-op & single-leader tier recovery quarantining bitrotted orphans |
| S7 | `scanner-pacing-memory-and-pool-fence` | `#8456`, `#8961`, `#8121`, `#8477`, `#9469`, `#9488`, `#7967`, `#8667`, `#7968`, `#9196`, `#8564`, `backlog#2932`, `backlog#3296`, `backlog#2147` | Strictly bounded scanner `old_cache` working set, dynamic concurrency recovery after transient `GetObject`, online local drive recovery from transient fault, lock-free periodic status reads, >64 `part.N` paginated probe, crash-persisted monotonic `PauseBacklogProof` rejecting stale epochs, real `QuorumLockClient` contention & retry on `SimCluster` source cleanup, `SimDiskIo` walker excluding internal MRF/usage-progress metadata |
| S8 | `scanner-all-duties-concurrent` | Unified 6-duty engine (`INV-1..INV-6`, `--scenario scanner-concurrent`) | All 6 `ScannerWorkSource` duties (Usage, SiteRepl, Lifecycle, BucketRepl, Bitrot, Heal/MRF) executing concurrently on real `SimCluster`s + remote cold tier under foreground traffic and faults -> heal-before-propagate, zero resurrection, WORM supremacy, ILM-repl convergence, certified ground-truth usage, 6-source anti-starvation |
| S9 | `scanner-cross-duty-ordering-chaos` | Unified 6-duty chaos (`INV-1..INV-7`, `--scenario scanner-concurrent`) | Adversarial cross-duty ordering across all 5 scanner `CrashPoint`s (`UsagePublishBeforeRename`, `IlmTierBeforeStubFsync`, `IlmDeleteBeforeRemoteFree`, `HealWriteBeforeMetaFsync`, `ReplBacklogBeforeFsync`), Swizzle-Clog faults, bitrot-before-propagate, and ILM-vs-SiteRepl anti-resurrection |
| S10 | `scanner-fg-io-isolation-and-budget` | Virtual I/O contention (`INV-8`, `--scenario scanner-perf`) | Deterministic virtual-time A/B/C verification across Rotational (HDD) and Flash media under `SimDiskIoBudget` + `SimPacingController` + foreground-priority drive queues -> P95/P99 SLA bounds, background IOPS/BW budget adherence, 6-source anti-vacuity, and unthrottled counterexample sensitivity (`p99_C > p99_B`) |
| S11 | `scanner-drive-replacement-and-unrecoverable-bitrot` | Drive rebuild & quarantine (`INV-7`, `--scenario scanner-concurrent`) | Full bare-drive wipe (`SimDiskIo::wipe_drive`) autonomously rebuilt by Data Scanner alongside `> parity_shards` unrecoverable bitrot quarantine (`StoreError::UnrecoverableBitrot`) and `ENOSPC` delete recovery without wedging healthy heal, ILM, replication, or usage accounting |

## Composite Multi-Pool & Zero-Downtime Hot-Reload Scenarios (4, `--scenario composite` / `--scenario hot-reload`)

| # | Scenario Slug | Domain | Chaos States & Key Invariants |
|---:|---|---|---|
| C1 | `expansion-decommission-all-features` | Multi-Pool Composite | Live `3x2`/`4x4` expansion + Pool 0 decommission under concurrent S3 CRUD, Multipart, CAS, WORM, ILM tag expiration, Quota, and source-shard bitrot RS-healing |
| C2 | `expansion-rebalance-all-features` | Multi-Pool Composite | Live `3x2`/`4x4` expansion + Cross-Pool Rebalance under concurrent S3 CRUD, Multipart, CAS, WORM, ILM tag expiration, Quota, and source-shard bitrot RS-healing |
| C3 | `pool-hot-reload-expansion` | Zero-Downtime Hot-Reload Expansion | 4-phase Nginx-style maintenance mode (`flock` config pin, `rebalance`/`decommission` 409 guards, malformed syntax rejection, clean `apply=false` abort), fail-closed preflight (`formats_ready`, foreign `deployment_id`, clock skew, `RLIMIT_NOFILE`), 2PC joining-peer barrier preventing `BootstrapLocalTarget` writes, 3 consecutive expansions on `3x2` (1→4 pools) and 2 on `4x4`/`4x2` with strictly unchanged `MainPID`, synced `HealManager` generation, and converged fleet capability proofs |
| C4 | `pool-hot-reload-decommission` | Zero-Downtime Hot-Reload Decommission | Decommission maintenance mode, undrained-pool / self-removal / unresolved-entry / write-gate fail-closed guards, live drain under concurrent overwrites, deletes, WORM Compliance+LegalHold, source bitrot, and mid-move crash, atomic RCU removal + physical Pool 0 node retirement with strictly unchanged surviving `MainPID`, 100% SHA-256 durability, and exact `ListObjectsV2` |

## Pool Expansion Admission (1, `--scenario expansion-gates`)

`PoolExpansionGates` is declared beside the composite variants. `CORE` remains the 7 storage and consensus scenarios. `COMPOSITE` remains the 4 `--scenario composite` scenarios.

| # | Scenario Slug | Domain | Chaos States & Key Invariants |
|---:|---|---|---|
| C5 | `pool-expansion-gates` | `backlog#3412` | Models RustFS STANDARD parity and documented CLI topology admission, including width 2 and 3, default width 6/EC:3 and compatible mixed widths. Paired cold and file-first hot adapter runs check persisted config, reject a runtime-only update after restart, validate set and shard inventories, exercise node-loss quorum, and resume decommission after a crash in the destination commit window. |

## Gap Scenarios (8, `--scenario gaps`)

These scenarios were added against the non-feature issue gap list. `ec0-fail-closed`, `suspended-versioning`, `lock-congestion`, `conditional-etag`, and `ec1-heal` drive `SimECStore`. `post-object-sts` is the security-layer token model. `format-bootstrap` is a `SimDiskIo` bootstrap state machine. `peer-dns-bootstrap` drives a simulated resolver and listener with `SimClock` and models HTTP/2 transport policy selection without running DNS, Hyper, or RustFS.

| Gap | Scenario | Intended rustfs/rustfs issues | What the simulator asserts |
|---|---|---|---|
| G01, G20 | `ec0-fail-closed` | `#9764` | On 1x1 and on a 4-drive EC:0 set, punching any data shard makes `decode_data` / `read_range` return `Err` (HTTP status 500, not 206). `SimECStore` GET and Range GET stay failed after heal |
| G02 | `post-object-sts` | `#9730`, `#1073` | Form-field `x-amz-security-token` is accepted (204/201). Header and query tokens work. A redirect field returns 303. Wrong or missing tokens are 403, not a form-only 400 |
| G03 | `suspended-versioning` | `#9713` | An older null delete marker does not leave the newer object `isLatest` after suspended DELETE. `SimECStore` GET is `NotFound` across a crash |
| G04 | `capacity-quota` (extended) | `#9690`, `#9425`, `#1748` | Two reservations stay outstanding together (no `namespace_lock_timeout`). Delete of a `SimECStore` object frees ledger bytes so another put fits |
| G06 | `conditional-etag` | `#1458`, `#9136` | Quoted and unquoted `If-Match` / `If-None-Match`, including `*`. Conditional GET 304 keeps inline and stored user metadata |
| G08 | `lock-congestion` | `#9329`, `#8822`, `#9586`, `#9518`, `#9028` | A 4-peer schedule returns success in 10ms when 3 peers are fast and 503 only when quorum itself misses the 5s budget. After one node stops, Head and GET of a healthy object still match |
| G09 | `format-bootstrap` | `#9270`, `#9509`, `#9511`, `#9553`, `#9627` | Crash before format rename leaves no final `format.json` and retry seals it. Poisoned JSON is not ready. Non-local DNS enumerates zero drives and does not dial peers. Rebuild keeps matching pool metadata |
| G10 | `ec1-heal` | `#8953` | A 3-node EC:1 set (`3x1`, or the campaign topology when it already has parity 1 and at least 3 nodes) rebuilds one missing data shard, then fails closed when two shards are gone |
| G12 | `s3-tables` (extended) | `#9631`, `#9632`, `#9665` | Empty overwrite/merge is malformed and does not move `versionToken`. A delete with changed files commits and is still in the lineage after crash |
| G14 | `bucket-replication` (extended) | `#6826`, `#5442` | Replicated objects carry the target session token. `ReplicateDelete=false` does not write a target delete marker |
| G15 | `oidc-sts-auth` (extended) | `#7330` | Discovery of only `issuer` + `jwks_uri` allows AssumeRoleWithWebIdentity. An empty document and a wrong `aud` fail |
| G19 | scanner scenarios (strengthened) | `#8297`, `#8764`, `#8667` | Follower pause is latched by an unplanned outage and cleared by planned restart. Replacement generations are per wave, not per drive. Internal metadata is filtered by path, not a constant |
| G21 | `peer-dns-bootstrap` | `#9811` | A queued connection sees the first bounded DNS result. A timeout yields the external policy, failed refreshes cannot extend peer eligibility past expiry, and quiet retries admit a newly resolved peer. Removed peers, public clients, and console connections retain the external policy. |

Not implemented here, on purpose:

- G05 multipart RSS and G18 macOS accept stalls need a real process, allocator, or kqueue. DST cannot see them.
- G16 SSE/KMS is not modeled.
- G07 CreateBucket/Terraform, G11 mixed-version replication, and G13 presigned date/Host are outside this simulator pass.
- G17 hot-reload already stores `process_pid` and compares it across the maintenance transition. That check is not a constant. It still does not exec a rustfs process.
