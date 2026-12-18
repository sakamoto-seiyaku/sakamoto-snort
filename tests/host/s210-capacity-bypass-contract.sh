#!/usr/bin/env bash
set -euo pipefail
repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
fixtures="${SAKAMOTO_HOST_FIXTURES_DIR:-$repo_root/build-output/host-tests/fixtures}"
binary="$fixtures/sakamoto-fixture-s210-capacity-bypass"
if [ ! -f "$binary" ] || [ ! -x "$binary" ]; then
  echo "Missing executable fixture: $binary" >&2
  exit 1
fi
output=$("$binary")
printf '%s\n' "$output"
if [ "$output" != "S210 capacity disposition: retained identity, single settlement, DROP/VPN/content guards PASS" ]; then
  echo "Unexpected fixture output: $binary" >&2
  exit 1
fi

python3 -B "$repo_root/tests/host/s210-capacity-source-contract.py"
