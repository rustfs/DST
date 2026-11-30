# RustFS DST scenario coverage matrix

Issue numbers below are the upstream behavior a scenario is intended to pin. A green DST run executes this repository's simulator (`SimECStore` or a smaller state machine). It is not a pass of `rustfs/rustfs`.

## Core Storage & Consensus Scenarios (10, `--scenario core`)

| Scenario Slug | Verified Invariants & Fault Modes |
|---|---|
| `erasure-quorum` | Quorum PUT/GET/DELETE, `If-None-Match`, single-node crash degraded quorum, minority partition rejection, `ListObjectsV2` convergence |
| `crash-consistency` | Exhaustive `xl.meta` commit `CrashPoint` windows + `SimDiskIo::crash_and_reboot` un-fsynced page-cache drop ("old-or-new-never-mixed") |
| `bitrot-heal` | Silent bitrot up to `parity_shards` drives, SHA-256 detection, GF(2^8) RS reconstruction, online healing |
| `multipart-commit` | Staged parts, mid-commit crash, all-or-nothing visibility, abort cleanup |
| `distributed-lock-skew` | Quorum lock mutual exclusion & strictly monotonic fencing epochs under +30..90s wall-clock jumps |
| `turmoil-tcp-cluster` | Real Tokio `turmoil::Sim` virtual-TCP 2PC RS quorum cluster with per-host `SimDiskIo` crash/bounce, `fail_rate`, `partition`, `hold`, `release`, `repair`, and `CodeProbe` telemetry |
| `swizzle-clog-chaos` | Combined symmetric/bridge/asymmetric partitions, link clog, reply drops, STW pauses, crashes, fail-slow/`fsync`/bitrot/tail-truncate drive faults, clock drift, and convergence |
| `concurrent-linearizability` | True discrete-event (`auto_advance=false`) 4-client overlapping PUT/GET/DELETE/CAS + nemesis verified by exact Wing-Gong/Porcupine `LinearizabilityChecker` |
| `fs-crash-matrix` | Exhaustive 9-point `CrashPoint` matrix (multi-drive, multipart post-commit, delete, heal), ALICE reordered/partial writeback + sector tearing, `fsyncgate` EIO, `EROFS`, LSE, phantom lost writes, and `CorruptMeta` quorum-intersection survival |
| `gray-failure-fencing` | Fail-slow drives (FAST '18), monotonic clock drift, STW node pauses, zombie stale-fence rejection at storage drives, `RLock`/`WLock` + lease renewal, and non-transitive bridge partitions |

## Enterprise Domain Scenarios (20, `--scenario enterprise`)

| # | Scenario Slug | Domain | Chaos States & Key Invariants |
|---:|---|---|---|
| 1 | `site-replication` | Site Replication | 3-site active-active mesh, partitions, asymmetric cuts, +/-30s clock skew, site crash -> identical convergence, zero lost IAM/policy/bucket entities, zero replication loops |
| 2 | `bucket-replication` | Bucket Replication | Target outage + spill retry, flaky link + reply drops, out-of-order delayed `gen=1` after `gen=2` -> zero stale clobber, exact SHA-256, delete-marker rules, `REPLICA` loop guard |
| 3 | `worm-object-lock` | WORM / Object Lock | Hostile +/-365d NTP step attacks, admin bypass attempts, `COMPLIANCE` / `GOVERNANCE` / `LegalHold`, power-loss during retention extension -> zero early deletion |
| 4 | `lifecycle-transition` | Lifecycle Transition | Virtual-clock age trigger, remote tier outage, crash before stub fsync, concurrent `PutObject` overwrite CAS -> zero silent regression to cold stub |
| 5 | `lifecycle-expiration` | Lifecycle Expiration | Current, noncurrent, orphan delete-marker, incomplete multipart expiry under +30d wall-clock skew & WORM locks -> zero premature/locked expiry |
| 6 | `lifecycle-tag-expiration` | Tag-Based Lifecycle | `Prefix + Tag` AND-rules racing with `PutObjectTagging` -> TOCTOU generation re-validation cancels stale delete |
| 7 | `pool-expansion` | Pool Expansion | Live `Pool 0` -> `Pool 0+1+2` expansion during node restarts -> zero downtime, multi-pool placement, exact cross-pool `ListObjectsV2` union |
| 8 | `pool-decommission` | Pool Decommission | Write-admission fence (`Decommissioning` rejects new writes), full version drain under node crash -> 0 objects left on source |
| 9 | `pool-rebalance` | Pool Rebalance | Skewed multi-pool utilization rebalance under live linearizable reads -> converged spread, zero missing/duplicate keys |
| 10 | `decommission-consistency-safety` | Decommission Data Safety | Concurrent overwrite & delete races, WORM retention preservation, crash between dest commit & source cleanup -> zero clobber, zero resurrection, WORM intact |
| 11 | `rebalance-consistency-safety` | Rebalance Data Safety | Source-shard bitrot RS-reconstructed before cross-pool move, generation fence, dest-durable-before-source-delete -> zero bitrot propagation |
| 12 | `oidc-sts-auth` | OIDC / STS | Rotating JWKS (`kid-1` -> `kid-2`), IdP outage JWKS cache survival, clock-skewed `exp`/`nbf`, forged/wrong-aud/revoked tokens -> 100% fail-closed |
| 13 | `bucket-notification` | Bucket Notification | Webhook + Kafka fan-out, prefix/suffix filters, target outage + crash-durable spill queue -> non-blocking S3 writes, at-least-once delivery |
| 14 | `audit-logging` | Audit Logging | Cryptographic hash-chained WAL, power-loss recovery, credential/token redaction -> zero missing entries, unbroken chain, zero secret leaks |
| 15 | `tiering-management` | Tiering Management | Multi-tier registry (S3/GCS/Azure), credential rotation, health flapping, in-use deletion guard (`TierInUse`) -> zero dangling stubs |
| 16 | `tiered-remote-restore` | Tiered Remote Restore | `RestoreObject` bit-exactness, tier outage retry, anti-rollback protection (`#3074` never bumps `mod_time`), hot-cache TTL eviction keeping cold stub intact |
| 17 | `s3-tables` | S3 Tables | Table Buckets, Namespaces, concurrent Iceberg `UpdateTableMetadataLocation` `versionToken` CAS + crashes -> strictly 1 winner/token, unbroken snapshot lineage |
| 18 | `capacity-quota` | Capacity Quota | `HARD` & `FIFO` quotas across `PUT`, `CopyObject` (`#7947`), multipart reserve/abort, deletes, and WORM-safe FIFO eviction -> zero over-quota breach or byte leak |
| 19 | `on-demand-migration` | On-Demand Migration | Lazy pull-through from legacy S3/MinIO, crash durability, legacy outage, background sync -> local `PutObject` & delete tombstones strictly shadow legacy source (zero resurrection) |
| 20 | `s3-versioning-consistency` | S3 Versioning | Multi-version `PutObject`/`GetObject(versionId)`/`ListObjectVersions`, bitrot on non-current versions, delete-marker creation & permanent removal resurrecting prior version, permanent version deletion, and heal convergence |

## Scanner-Centric Issue-Driven Chaos Scenarios (7, `--scenario scanner`)

Mapped directly to 75+ real `rustfs/rustfs` and `rustfs/backlog` scanner, heal, bitrot, MRF, delete-recovery, lifecycle, replication, and pool-fencing issues:

| # | Scenario Slug | Upstream Issues Covered | Chaos States & Key Invariants |
|---:|---|---|---|
| S1 | `scanner-checkpoint-failover` | `#7108`, `#8494`, `#7964`, `#8461`, `#8457`, `#8618`, `#8141`, `#8297`, `#8888`, `#9462`, `backlog#3118`, `backlog#3282` | SATB termination under continuous foreground writes + `PutBucketLifecycle` churn, 5s lock timeout & failed object without halting checkpointing, leader crash/failover checkpoint resume, `scanner_cycle_mismatch` epoch self-recovery, planned restart follower backoff (>5 retries), `cycle_max_directories` resumption |
| S2 | `scanner-usage-census-durability` | `#9520`, `#9471`, `#9664`, `#9672`, `#8305`, `#8478`, `#9543`, `#8670`, `#6907`, `#6951`, `#6958`, `#8106`, `#8924`, `backlog#3350` | Leader drains follower dirty-usage journals (exits `usage_not_durable` & `Partial`), mid-walk `ENOENT` preserves siblings with 0 `bucket_failure_debt`, read-only `/tmp` fallback, corrupt legacy `.usage.json` quarantine/self-heal, publication lease > persistence budget, post-ILM-expiry count/byte decrement, non-blocking per-bucket quota serving |
| S3 | `scanner-mrf-heal-starvation` | `#9629`, `#9370`, `#8192`, `#5950`, `#7951`, `#7997`, `#8590`, `#8608`, `#9671`, `#9669`, `#9554`, `#9154`, `backlog#2577` | MRF discharge for already-healthy, MinIO-adopted legacy, and absent/deleted-bucket objects (`absent` != `recreate_failed`), weighted priority lanes preventing MRF Normal bursts from starving scanner & read-repair heals, stranded `xl.meta.bkp` rollback backup convergence without deleting valid children |
| S4 | `scanner-deep-bitrot-heal` | `#5821`, `#5837`, `#8005`, `#8007`, `#5863`, `#8015`, `#8377`, `#8764`, `backlog#2905` | Real `SimECStore` in-place bitrot heal avoiding `EEXIST`, `xl.meta` CRC/JSON bitrot classification & repair, 1-byte tail-truncated shard (`SimDiskIo::inject_tail_truncate`) detection & RS rebuild, stale delete-marker reconciliation on drive rejoin, accurate `drives_healed` count, Deep-mode cadence budget, batched multi-drive replacement generation |
| S5 | `scanner-delete-recovery-and-enospc` | `#9517`, `#9560`, `#8464`, `#8666`, `#9673`, `#9594`, `#9461`, `#9647`, `#9015`, `backlog#3286` | Mid-delete crash consistency (zero phantom invisible keys or bucket resurrection), outdated generation reconciliation on rejoined drive, ignoring `.rustfs` system dirs, per-key exponential backoff + quarantine for ambiguous legacy residue, `DeleteObject` succeeding on 100%-full (`ENOSPC`) drive to reclaim space, sub-quorum stale multipart cleanup |
| S6 | `scanner-ilm-repl-tier-coupling` | `#8620`, `#8454`, `#8768`, `#9354`, `#9670`, `#8834`, `#8758`, `#9434`, `#8321`, `#7959`, `#8362`, `backlog#2606` | Deleted lifecycle rule stops expiring across restart, benign `ObjectNotFound` on 500 already-deleted objects with O(1) heap, replication existing-object backfill resume across restart & zero site-repl size inflation, live delete HEAD 405 avoiding infinite HEAL loop, restore copy-back atomicity, tierless no-op & single-leader tier recovery skipping `FileCorrupt` orphans |
| S7 | `scanner-pacing-memory-and-pool-fence` | `#8456`, `#8961`, `#8121`, `#8477`, `#9469`, `#9488`, `#7967`, `#8667`, `#7968`, `#9196`, `#8564`, `backlog#2932`, `backlog#3296`, `backlog#2147` | Strictly bounded scanner `old_cache` working set, dynamic concurrency recovery after transient `GetObject`, online local drive recovery from transient fault, lock-free periodic status reads, >64 `part.N` paginated probe, durable pause-backlog proof monotonicity across reboot, source-cleanup 5s lock-timeout retry, zero `FileCorrupt` during live listing |

## Composite Multi-Pool & Zero-Downtime Hot-Reload Scenarios (4, `--scenario composite` / `--scenario hot-reload`)

| # | Scenario Slug | Domain | Chaos States & Key Invariants |
|---:|---|---|---|
| C1 | `expansion-decommission-all-features` | Multi-Pool Composite | Live `3x2`/`4x4` expansion + Pool 0 decommission under concurrent S3 CRUD, Multipart, CAS, WORM, ILM tag expiration, Quota, and source-shard bitrot RS-healing |
| C2 | `expansion-rebalance-all-features` | Multi-Pool Composite | Live `3x2`/`4x4` expansion + Cross-Pool Rebalance under concurrent S3 CRUD, Multipart, CAS, WORM, ILM tag expiration, Quota, and source-shard bitrot RS-healing |
| C3 | `pool-hot-reload-expansion` | Zero-Downtime Hot-Reload Expansion | 4-phase Nginx-style maintenance mode (`flock` config pin, `rebalance`/`decommission` 409 guards, malformed syntax rejection, clean `apply=false` abort), fail-closed preflight (`formats_ready`, foreign `deployment_id`, clock skew, `RLIMIT_NOFILE`), 2PC joining-peer barrier preventing `BootstrapLocalTarget` writes, 3 consecutive expansions on `3x2` (1→4 pools) and 2 on `4x4`/`4x2` with strictly unchanged `MainPID`, synced `HealManager` generation, and converged fleet capability proofs |
| C4 | `pool-hot-reload-decommission` | Zero-Downtime Hot-Reload Decommission | Decommission maintenance mode, undrained-pool / self-removal / unresolved-entry / write-gate fail-closed guards, live drain under concurrent overwrites, deletes, WORM Compliance+LegalHold, source bitrot, and mid-move crash, atomic RCU removal + physical Pool 0 node retirement with strictly unchanged surviving `MainPID`, 100% SHA-256 durability, and exact `ListObjectsV2` |

## Gap Scenarios (7, `--scenario gaps`)

These scenarios were added against the non-feature issue gap list. `ec0-fail-closed`, `suspended-versioning`, `lock-congestion`, `conditional-etag`, and `ec1-heal` drive `SimECStore`. `post-object-sts` is the security-layer token model. `format-bootstrap` is a `SimDiskIo` bootstrap state machine. None of them execute upstream `ecstore`.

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

Not implemented here, on purpose:

- G05 multipart RSS and G18 macOS accept stalls need a real process, allocator, or kqueue. DST cannot see them.
- G16 SSE/KMS is not modeled.
- G07 CreateBucket/Terraform, G11 mixed-version replication, and G13 presigned date/Host are outside this simulator pass.
- G17 hot-reload already stores `process_pid` and compares it across the maintenance transition. That check is not a constant. It still does not exec a rustfs process.
