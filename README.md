# RustFS DST — Deterministic Simulation Testing

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**RustFS DST** is the official Deterministic Simulation Testing (DST) framework, runtime trait abstraction layer, virtual fault simulator, and multi-seed correctness verifier for [RustFS](https://github.com/rustfs/rustfs).

Inspired by FoundationDB's Flow simulator, Tokio [`turmoil`](https://github.com/tokio-rs/turmoil), [`madsim`](https://github.com/madsim-rs/madsim), and [Antithesis](https://antithesis.com/), RustFS DST uses runtime traits to run a storage model against seeded faults. The scenarios execute `SimECStore` or the Turmoil quorum model. The [upstream adoption plan](docs/architecture.md) describes how to apply these runtime traits to RustFS itself.

## Core Architecture

```
                     ┌──────────────────────────────────────────────┐
                     │       RustFS Storage Engine Subsystems       │
                     │  (ECStore · Distributed Lock · Heal · GC)    │
                     └──────────────────────┬───────────────────────┘
                                            │
                            Unified Determinism Traits
                              (`rustfs-dst-runtime`)
       ┌────────────────────┬───────────────┴──────────────┬────────────────────┐
       ▼                    ▼                              ▼                    ▼
  trait Clock         trait RngSource                trait Network         trait DiskIo
  ├─ RealClock        ├─ RealRng                     ├─ SimNetwork         ├─ RealDiskIo
  └─ SimClock         └─ SimRng (ChaCha8 + fork)     │   (Swizzle-Clog,    └─ SimDiskIo
     (skew, drift,                                   │    asymmetric cuts,    (volatile vs
      virtual time)                                  │    reply drops)         durable fsync,
                                                     └─ turmoil::net           power loss,
                                                        (virtual TCP)          bitrot, ENOSPC)
```

## Workspace Crates

| Crate | Purpose |
|---|---|
| [`rustfs-dst-runtime`](crates/rustfs-dst-runtime) | Unified traits (`Clock`, `RngSource`, `Network`, `DiskIo`, `RuntimeEnv`) with discrete-event `SimClock` (drift, skew, STW pauses, reboot reset), `SimNetwork` (bridge/asymmetric cuts, duplicate/corrupt frames, zombie timeouts), `SimDiskIo` (ALICE reordered/partial writeback, 512B sector tearing, `fsyncgate` EIO, `EROFS`, LSE, lost writes, fail-slow I/O), Tokio `turmoil` TCP adapter, and `madsim` compatibility layer. |
| [`rustfs-dst-faults`](crates/rustfs-dst-faults) | Deterministic `Buggify` (including FDB knob perturbation), pre-registered `CodeProbe` coverage catalog with Antithesis-compatible JSONL emission, 10-point `CrashPoint` registry (multi-drive & drive-scoped), `SwizzleClogScheduler`, and Zeller's `ddmin` counterexample shrinker. |
| [`rustfs-dst-sim`](crates/rustfs-dst-sim) | Simulated RustFS distributed erasure-coded storage engine (`SimECStore`) with GF(2^8) Cauchy Reed-Solomon, disk-side fencing, S3 multi-versioning, atomic 2PC + post-quorum finalize, `RLock`/`WLock` + renewal, real `turmoil` TCP RS cluster, `ConsistencyOracle`, Wing-Gong/Porcupine `LinearizabilityChecker`, 52 scenarios, and 7 mutation self-tests. |
| [`rustfs-dst-cli`](crates/rustfs-dst-cli) | Parallel multi-seed runner (`rustfs-dst run --fail-fast`), single-seed reproducer (`rustfs-dst repro`), determinism & seed-diversity prover (`rustfs-dst verify-determinism --check-seed-diversity`), and tester mutation suite (`rustfs-dst self-test`). |

## Verified Invariants

1. **Concurrent Linearizability & S3 Read-After-Write Consistency**: Concurrent overlapping PUT/GET/DELETE/CAS histories are verified by an exact Wing-Gong/Porcupine `LinearizabilityChecker`; sequential GET/LIST results must match quorum-committed versions (excluding provably uncommitted orphans and counting `CorruptMeta` drives as unknown).
2. **Bit-Exact Data Integrity**: Every readable current or historical version matches the exact SHA-256 of an acknowledged or indeterminate write. Silent bitrot, 1-byte tail truncation, and latent sector errors up to the parity limit are detected and reconstructed transparently.
3. **Crash Atomicity (ALICE + POSIX fsync)**: Abrupt power loss (`crash_and_reboot` and ALICE `crash_and_reboot_with_reordered_writeback`) across all 10 `CrashPoint` windows, `fsyncgate` EIO, `EROFS`, and phantom lost writes never corrupt previously committed versions ("old-or-new-never-mixed").
4. **Quorum Safety & Storage-Side Fencing**: Writes fail closed on minority/bridge partitions and roll back cleanly via retained `xl.meta.bkp` (removed only on post-quorum finalize); storage drives reject zombie writers carrying stale fencing tokens after STW pauses or clock drift.
5. **Distributed Lock Mutual Exclusion (`RLock`/`WLock`) & Monotonic Fencing**: Monotonic-clock quorum leases (with Gray-Cheriton reboot blackout and lease renewal) remain immune to wall-clock skew jumps and issue strictly increasing fencing epochs across releases.
6. **Heal Convergence & Zero Orphan Leaks**: Post-heal, every drive in `4x4` (16 drives, EC:4), `3x2` (6 drives, EC:3), and `4x2` (8 drives, EC:4) converges to the identical `(generation, version_id)` with zero leaked `.rustfs.sys/tmp/`, zero stranded `xl.meta.bkp`, and zero un-fsynced dirty object files.

## Quickstart

```bash
# Run the full unit and integration test suite
cargo test --workspace

# Run tester mutation self-tests ("Watch the Watchmen")
cargo run --release -p rustfs-dst-cli -- self-test

# Compare two passing reports AND verify seed diversity for all 52 scenarios
cargo run --release -p rustfs-dst-cli -- verify-determinism --topology 4x4 --seed 2026 --check-seed-diversity

# Run a 100-seed parallel DST campaign on 4x4 and 3x2 topologies
cargo run --release -p rustfs-dst-cli -- run --scenario all --topology 4x4 --seeds 100
cargo run --release -p rustfs-dst-cli -- run --scenario all --topology 3x2 --seeds 100

# Replay a single failing seed deterministically
cargo run --release -p rustfs-dst-cli -- repro --scenario swizzle-clog-chaos --topology 4x4 --seed 42
```

## Supported Topologies

| Topology | Nodes × Drives | Total Drives | Parity (`m`) | Data (`k`) | Read Quorum (`R`) | Write Quorum (`W`) |
|---|---:|---:|---:|---:|---:|---:|
| `1x1` | 1 × 1 | 1 | 0 | 1 | 1 | 1 |
| `1x4` | 1 × 4 | 4 | 2 | 2 | 2 | 3 |
| `3x1` | 3 × 1 | 3 | 1 | 2 | 2 | 2 |
| `4x4` | 4 × 4 | 16 | 4 | 12 | 12 | 12 |
| `3x2` | 3 × 2 | 6 | 3 | 3 | 3 | 4 |
| `4x2` | 4 × 2 | 8 | 4 | 4 | 4 | 5 |

`1x1` and `1x4` use the same names as the unmerged `feat/full-audit-hardening-and-advanced-dst` branch. The full campaign (`--scenario all`) is validated on `4x4`, `3x2`, and `4x2`. `--scenario gaps` is also validated on `1x1`, `1x4`, and `3x1`. Passing a gap scenario does not mean upstream `rustfs/rustfs` passed that issue.

## Documentation

- [Scenario coverage matrix](docs/coverage-matrix.md)
- [Architecture & Upstream Trait Adoption Blueprint (`rustfs/rustfs`)](docs/architecture.md)
- [Simulation Backends: In-Process, Turmoil, Madsim & Antithesis](docs/antithesis.md)
- [Jepsen Distributed Verification Companion (`rustfs/Jepsen`)](https://github.com/rustfs/Jepsen)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
