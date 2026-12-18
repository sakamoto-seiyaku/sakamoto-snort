#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
fixtures="${SAKAMOTO_HOST_FIXTURES_DIR:-$repo_root/build-output/host-tests/fixtures}"
binary="$fixtures/sakamoto-fixture-plugin-init"
[[ -f "$binary" && -x "$binary" ]] || {
  echo "Missing executable fixture: $binary" >&2
  exit 1
}
grep -Fq 'message-id setup failure was not fail-closed' \
  "$repo_root/tests/host/fixtures/graph/plugin-init/harness.c"
"$binary"
echo "sakamoto production VPP plugin init contract: PASS"
