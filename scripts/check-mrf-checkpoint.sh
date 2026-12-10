#!/usr/bin/env bash
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

rustfs=$(cd -- "${1:?Usage: check-mrf-checkpoint.sh /path/to/rustfs}" && pwd -P)
test_name=heal::mrf_queue::tests::dst_admission_tests::dst_mrf_checkpoint_recovers_acknowledged_intents_after_restart
result=$(mktemp)
trap 'rm -f -- "$result"' EXIT

cd -- "$rustfs"
cargo test --locked -p rustfs-heal --lib --features dst "$test_name" -- --exact | tee "$result"
if ! grep -Fxq "test $test_name ... ok" "$result"; then
  echo "Expected the native deterministic MRF checkpoint test to run and pass" >&2
  exit 1
fi
