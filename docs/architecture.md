# RustFS DST Architecture & Upstream Trait Adoption Blueprint

This document describes how RustFS abstracts non-determinism across its core crates (`crates/ecstore`, `crates/lock`, `crates/heal`, `crates/scanner`) to enable Deterministic Simulation Testing (DST).

## 1. Why Deterministic Simulation Testing?

Traditional integration tests and chaos engineering suffer from two limitations:
- **Non-reproducibility**: A race condition triggered once in 10,000 runs cannot be replayed step-by-step under a debugger.
- **Wall-clock bottleneck**: Testing lease expirations, scanner intervals, and multi-stage heal recoveries in real time takes hours per scenario.

DST eliminates all four sources of non-determinism by injecting trait-based abstractions at the system boundary:

| Non-Deterministic Source | RustFS Production Call Sites | Unified Trait (`rustfs-dst-runtime`) | Simulator Behavior |
|---|---|---|---|
| System time | `SystemTime::now()`, `Instant::now()`, `tokio::time::sleep` in `ecstore`, `lock`, `heal`, `scanner` | `Clock` | Virtual discrete-event clock (`drive_to_completion`) with per-node wall-clock skew, exact monotonic drift, STW pause freezing, and reboot monotonic reset |
| Randomness | `rand::rng()`, `Uuid::new_v4()` for version IDs, upload IDs, temp names, backoff jitter | `RngSource` | ChaCha8 PRNG with SHA-256 domain-separated `fork(label)` sub-streams |
| Network I/O | Inter-node gRPC/Tonic RPCs (`PeerDisk`, `RemoteClient` locks) | `Network` / `turmoil::net` | Symmetric/asymmetric/bridge partitions, Swizzle-Clog jitter, duplicate/corrupt frames, mid-flight crash checks, post-apply reply drop, zombie RPC timeouts |
| Disk I/O | `tokio::fs` / `std::fs` in `ecstore::disk::local::LocalDisk` | `DiskIo` | POSIX fsync separation (`fsync_file` vs `fsync_dir`), ALICE reordered/partial writeback & 512B sector tearing, `fsyncgate` EIO, `EROFS`, LSE, lost writes, fail-slow latency, bitrot, `ENOSPC` |

## 2. Two-Phase Crash-Consistent Commit & Post-Quorum Finalize Model

RustFS commits object overwrites using a staged atomic protocol modeled directly in `rustfs-dst-sim::ecstore`:

1. Acquire distributed quorum lock (`WLock`) and record its monotonic `fence_token`; storage drives reject stale fencing tokens and stale generations upfront.
2. **Phase 1 (Stage)**: Write data shard + `xl.meta` into `.rustfs.sys/tmp/<tx_id>/` and call `fsync_file` + `fsync_dir`. If fewer than write quorum drives stage cleanly, abort and clean `.rustfs.sys/tmp/<tx_id>` without touching live `xl.meta`.
3. **Phase 2 (Commit)**: Rename staged data shard into `<bucket>/<key>/<version_id>/part.1` (`fsync_file` + `fsync_dir`), persist rollback backup `xl.meta.bkp` (`fsync_file`), atomically rename `tmp/xl.meta` -> `<bucket>/<key>/xl.meta`, and seal durability (`fsync_file` + `fsync_dir`). Retain `xl.meta.bkp` until cluster quorum is confirmed.
4. **Phase 3 (Finalize or Rollback)**:
   - On write quorum (`acked >= W`): send `METHOD_DISK_CLEANUP_BKP` to remove `xl.meta.bkp` cleanly.
   - On sub-quorum failure (`acked + reply_dropped < W`): send `METHOD_DISK_ROLLBACK` to atomically `rename(xl.meta.bkp, xl.meta)` restoring the previous version.

`SimDiskIo::crash_and_reboot` and `crash_and_reboot_with_reordered_writeback` (ALICE model) enable exhaustive verification across all 10 `CrashPoint` windows mirroring `rustfs/rustfs/crates/ecstore/src/crash_inject.rs`.

## 3. Incremental Adoption Plan for `rustfs/rustfs`

1. **Phase 1 — Leaf trait adoption (`crates/lock`)**: Parameterize `FastObjectLockManager` and `DistributedLockGuard` lease expiry over `Clock` so lock safety under skew and partitions is verified deterministically.
2. **Phase 2 — Disk I/O boundary (`crates/ecstore/src/disk`)**: Implement `DiskAPI` over `DiskIo` alongside `LocalDisk`, allowing `ECStore` set operations to execute verbatim over `SimDiskIo` with power-loss crashes.
3. **Phase 3 — Inter-node RPC boundary (`crates/ecstore/src/disk`, `crates/protos`)**: Route peer disk & lock RPCs through `Network` (or `turmoil::net` / `madsim-tonic`) so multi-node `ECStore` clusters run inside single-process deterministic simulations.
4. **Phase 4 — Continuous Joshua/Antithesis Fuzzing**: Execute thousands of seeds per PR and nightly sweeps with `CodeProbe` coverage gates.
