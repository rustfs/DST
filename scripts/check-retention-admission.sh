#!/usr/bin/env bash
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

dst=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
rustfs=$(cd -- "${1:?Usage: check-retention-admission.sh /path/to/rustfs}" && pwd -P)
test -f "$rustfs/crates/concurrency/Cargo.toml"
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT

ln -s "$rustfs" "$scratch/rustfs"
ln -s "$dst" "$scratch/dst"
cp "$dst/tests/retention_admission.rs" "$scratch/main.rs"

cat > "$scratch/Cargo.toml" <<'MANIFEST'
[package]
name = "retention-admission-dst"
version = "0.1.0"
edition = "2024"
publish = false

[[bin]]
name = "retention-admission-dst"
path = "main.rs"

[dependencies]
bytes = "1"
rustfs-concurrency = { path = "rustfs/crates/concurrency" }
rustfs-dst-runtime = { path = "dst/crates/rustfs-dst-runtime" }
tokio = { version = "1", features = ["macros", "rt"] }
MANIFEST

cargo run --manifest-path "$scratch/Cargo.toml"
