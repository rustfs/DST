#!/usr/bin/env bash
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

rustfs=$(cd -- "${1:?Usage: check-retention-admission.sh /path/to/rustfs}" && pwd -P)
result=$(mktemp)
trap 'rm -f -- "$result"' EXIT

cd -- "$rustfs"
cargo test --locked -p rustfs --lib \
  app::object_meta::retention::tests::retention_admission_tracks_cancelled_native_metadata_commit \
  -- --exact | tee "$result"
if ! grep -Fxq 'running 1 test' "$result"; then
  echo "Expected the native retention cancellation test to run once" >&2
  exit 1
fi
