#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
fixtures="${SAKAMOTO_HOST_FIXTURES_DIR:-$repo_root/build-output/host-tests/fixtures}"
binary="$fixtures/sakamoto-fixture-s174-packet-kernel"
if [ ! -f "$binary" ] || [ ! -x "$binary" ]; then
  echo "Missing executable fixture: $binary" >&2
  exit 1
fi
output=$("$binary")
printf '%s\n' "$output"
if [ "$output" != "s174 product packet kernel semantic vectors: PASS" ]; then
  echo "Unexpected fixture output: $binary" >&2
  exit 1
fi
