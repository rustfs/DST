#!/usr/bin/env bash
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

rustfs=$(cd -- "${1:?Usage: check-http1-etag.sh /path/to/rustfs}" && pwd -P)
test_name=http1_server_preserves_canonical_etag
result=$(mktemp)
trap 'rm -f -- "$result"' EXIT

cd -- "$rustfs"
cargo test --locked -p rustfs --test http1_etag "$test_name" -- --exact | tee "$result"
if ! grep -Fxq "test $test_name ... ok" "$result"; then
  echo "Expected the native HTTP/1 ETag test to run and pass" >&2
  exit 1
fi
