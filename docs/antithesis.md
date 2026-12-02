# Simulation Engines: In-Process, Turmoil, Madsim, and Antithesis

RustFS DST is structured into four tiers so deterministic invariants can run locally in milliseconds and integrate with external autonomous simulation platforms:

> **Important Status Note**: This repository currently runs standalone behavioral storage models (`SimECStore`, `QuorumLockClient`, Turmoil quorum cluster, and domain simulators). Upstream `rustfs/rustfs` production crates are not yet linked here.

## 1. In-Process Trait Simulator (`SimEnv`)

- **Best for**: Fast PR CI gates across all 48 scenarios, exhaustive drive-rotated `CrashPoint` matrices, `SimDiskIo` power-loss/torn-write/fsync-barrier testing, and bit-exact SHA-256 trace verification across `4x4`, `3x2`, and `4x2`.
- **How to run**: `cargo run --release -p rustfs-dst-cli -- run --scenario all --topology 4x4 --seeds 25`.

## 2. Tokio `turmoil` Virtual TCP (`turmoil-sim`)

- **Best for**: Exercising real TCP framing, connection resets, socket timeouts, `turmoil::partition`, `turmoil::hold`, `turmoil::release`, `turmoil::repair`, and `turmoil::bounce` without replacing the `tokio` crate.
- **How to run**: `cargo run --release -p rustfs-dst-cli -- repro --scenario turmoil-tcp-cluster --seed 2026`.

## 3. `madsim` Compatibility Hook (`madsim-compat`)

- **Current status**: `crates/rustfs-dst-runtime/src/madsim_compat.rs` currently provides only a compile-time `cfg!(madsim)` probe (`is_madsim_active()`) and a `yield_now()` helper. No `[patch.crates-io]` overrides to `madsim-tokio` or `madsim-tonic` are configured in this workspace, and no upstream `rustfs/rustfs` gRPC crates are linked yet.
- **Intended future role**: Once `rustfs/rustfs` adopts `rustfs-dst-runtime` traits, `madsim` can be enabled in an upstream workspace via Cargo patches plus `RUSTFLAGS="--cfg madsim"` to schedule unmodified `tonic` / `tokio` gRPC servers deterministically.

## 4. Antithesis-Compatible JSONL Telemetry

- **Current status**: `rustfs-dst-faults::probe::ProbeRegistry` directly appends structured Antithesis-compatible JSONL lines to `$ANTITHESIS_OUTPUT_DIR/sdk.jsonl` whenever `ANTITHESIS_OUTPUT_DIR` is set (it does **not** currently link the commercial `antithesis-sdk` Rust crate).
- **Emitted record shapes**:
  - `antithesis_setup` (`"status": "complete"`) -> emitted **once per CLI invocation** in `rustfs-dst-cli` after initialization finishes.
  - `register_must_hit` -> pre-registers must-hit `Sometimes` / `Reachable` probes with `pass_count: 0` (emitting `"hit": false` catalog records) so `ProbeRegistry::unhit_must_hit()` is genuinely enforced across multi-seed campaigns. The storage coverage catalog assigns each required branch to a scenario, so a targeted campaign only gates the storage branches its workloads exercise.
  - `always` (`assert_type: "always"`, `must_hit: true`) -> safety invariants (linearizability, bit-exact integrity, mutual exclusion, monotonic lock fencing).
  - `sometimes` (`assert_type: "sometimes"`, `must_hit: true`) -> liveness and fault-recovery properties evaluated unconditionally with a real boolean condition (e.g., `ecstore.bitrot_transparently_reconstructed`, `ecstore.degraded_quorum_put_succeeded`, `ecstore.quorum_rejection`, `ecstore.buggify_fired`).
  - `reachable` (`assert_type: "reachability"`, `must_hit: true`) -> recovery and fault paths that must be reached across a campaign (e.g., `ecstore.write_quorum_rollback`, `ecstore.stale_fence_rejected`, `ecstore.heal_repaired_shards`, `ecstore.reply_lost_indeterminate`).
  - `unreachable` (`assert_type: "reachability"`, `must_hit: false`) -> forbidden branches that fail immediately if ever hit.

### Running the Antithesis Container Image

See [`antithesis/Dockerfile`](../antithesis/Dockerfile) and [`antithesis/docker-compose.yaml`](../antithesis/docker-compose.yaml) for a workload container image that streams Antithesis-compatible JSONL assertions while executing continuous DST campaigns.
