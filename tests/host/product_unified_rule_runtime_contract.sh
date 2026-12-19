#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail

# ADR-0011 runtime policy seam: Rust PolicyAuthority owns canonical JSON storage
# + SKIMG002 offline/online compilation, and publishes immutable .skimg + DNS
# configuration to Host VPP via lightweight VAPI (and boot-loads on restart).
repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
: "${PRODUCT_ARTIFACT_DIR:?set PRODUCT_ARTIFACT_DIR to the exact Host Product artifact}"
artifact_root="$(realpath -e -- "$PRODUCT_ARTIFACT_DIR")"
core="$artifact_root/bin/sakamoto-product-core-host"
launcher="$repo_root/tools/product/run-host-vpp.sh"
stopper="$repo_root/tools/product/stop-host-vpp.sh"
residue="$repo_root/tools/product/host-residue-check.sh"
evidence_base="${SAKAMOTO_RULE_RUNTIME_EVIDENCE_DIR:-/tmp}"
mkdir -p -- "$evidence_base"
case_root="$(mktemp -d "$evidence_base/sakamoto-rule-runtime.XXXXXX")"
mkdir -p -- "$case_root/config/skimg2"
chmod 0750 -- "$case_root/config/skimg2"
export LD_LIBRARY_PATH="$artifact_root/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export SAKAMOTO_POLICY_CONFIG_PATH="$case_root/config/canonical-policy.json"
export SAKAMOTO_PRODUCT_SKIMG2_DIR="$case_root/config/skimg2"
vpp_pid=
runtime_dir=
run=

fail() { echo "Product unified rule runtime contract: FAIL: $*" >&2; exit 1; }
require() { grep -Fxq -- "$2" "$1" || fail "missing $2 in $1"; }

stop() {
  [[ -n "$vpp_pid" ]] || return 0
  PRODUCT_ARTIFACT_DIR="$artifact_root" PRODUCT_RUNTIME_DIR="$runtime_dir" \
    "$stopper" >"$case_root/stop-$run.trace" 2>&1 || fail "stop failed"
  wait "$vpp_pid" || true
  vpp_pid=
  PRODUCT_ARTIFACT_DIR="$artifact_root" PRODUCT_RUNTIME_DIR="$runtime_dir" \
    "$residue" >"$case_root/residue-$run.trace" 2>&1 || fail "residue remained"
}
cleanup() {
  local status=$?
  trap - EXIT
  if [[ -n "$vpp_pid" ]]; then
    PRODUCT_ARTIFACT_DIR="$artifact_root" PRODUCT_RUNTIME_DIR="$runtime_dir" \
      "$stopper" >"$case_root/cleanup-$run.trace" 2>&1 || status=1
    wait "$vpp_pid" 2>/dev/null || true
    PRODUCT_ARTIFACT_DIR="$artifact_root" PRODUCT_RUNTIME_DIR="$runtime_dir" \
      "$residue" >"$case_root/cleanup-residue-$run.trace" 2>&1 || status=1
  fi
  exit "$status"
}
trap cleanup EXIT

[[ -x "$core" && -f "$artifact_root/product-vpp-artifact.properties" ]] ||
  fail "exact installed Product artifact is missing"
sha256sum "$artifact_root/product-vpp-artifact.properties" \
  "$artifact_root/lib/vpp_plugins/product_core_plugin.so" "$core" \
  >"$case_root/artifact.sha256"

start() {
  run="$1"
  local gen="$2"
  local boot_name="${3:-}"
  runtime_dir="$repo_root/build-output/product-vpp-runtime-s305-rule-$run-$$"
  printf '%s=%s\n' "$run" "$runtime_dir" >>"$case_root/runtime-paths.trace"
  PRODUCT_ARTIFACT_DIR="$artifact_root" PRODUCT_RUNTIME_DIR="$runtime_dir" \
    SAKAMOTO_PRODUCT_SKIMG2_DIR="$SAKAMOTO_PRODUCT_SKIMG2_DIR" \
    SAKAMOTO_PRODUCT_SKIMG2_BOOT_PATH="$boot_name" \
    PRODUCT_GENERATION="$gen" \
    PRODUCT_WORKER_COUNT=2 "$launcher" >"$case_root/vpp-$run.trace" 2>&1 &
  vpp_pid=$!
  for _ in {1..200}; do
    [[ -S "$runtime_dir/api.sock" ]] && break
    if ! kill -0 "$vpp_pid" 2>/dev/null; then
      cat "$case_root/vpp-$run.trace" >&2
      fail "installed VPP exited before API readiness"
    fi
    sleep 0.05
  done
  [[ -S "$runtime_dir/api.sock" ]] || fail "API socket did not become ready"
}

start first 305001
"$core" rule-query "$runtime_dir/api.sock" 305001 >"$case_root/initial-query.trace"
initial_revision="$(PYTHONDONTWRITEBYTECODE=1 python3 -B - "$case_root/initial-query.trace" <<'PY'
import json, sys
line = [l for l in open(sys.argv[1]).read().splitlines() if l.startswith("{")][-1]
reply = json.loads(line)
assert reply["stage"] == "vpp" and reply["result"] == 0, reply
assert len(reply["configuration"]["rules"]) == 0, reply
print(reply["saved_revision"])
PY
)"
[[ "$initial_revision" =~ ^[0-9]+$ ]] || fail "initial saved revision is missing"
next_revision="$((initial_revision + 1))"

cat >"$case_root/import-live.json" <<'EOF'
{
  "format": "sakamoto-config-v1",
  "rules": [
    {
      "name": "block-dns-udp",
      "source": "contract-test",
      "definition": "0 0 10001 1 4294967295 10 0 17 3 2 10.0.0.1/32 10.0.0.2/32 32000 32000 53 53"
    }
  ],
  "groups": [],
  "edges": [],
  "bindings": [],
  "lists": []
}
EOF

"$core" rule-import "$runtime_dir/api.sock" 305001 "$initial_revision" "$case_root/import-live.json" >"$case_root/apply.trace"
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$case_root/apply.trace" "$next_revision" <<'PY'
import json, sys
line = [l for l in open(sys.argv[1]).read().splitlines() if l.startswith("import.response=")][-1]
reply = json.loads(line.removeprefix("import.response="))
expected_rev = int(sys.argv[2])
assert reply["stage"] == "vpp" and reply["result"] == 0, reply
assert reply["saved_revision"] == expected_rev, reply
assert reply["active_revision"] == expected_rev, reply
assert len(reply["configuration"]["rules"]) == 1, reply
PY

# Stale expected_saved_revision must fail closed with CONFLICT (2) without mutating stored state.
set +e
"$core" rule-import "$runtime_dir/api.sock" 305001 "$initial_revision" "$case_root/import-live.json" >"$case_root/stale-apply.trace"
stale_rc=$?
set -e
[[ "$stale_rc" -ne 0 ]] || fail "stale revision CAS was not rejected"
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$case_root/stale-apply.trace" "$next_revision" <<'PY'
import json, sys
line = [l for l in open(sys.argv[1]).read().splitlines() if l.startswith("import.response=")][-1]
reply = json.loads(line.removeprefix("import.response="))
expected_rev = int(sys.argv[2])
assert reply["result"] == 2, reply
assert reply["saved_revision"] == expected_rev, reply
PY

"$core" rule-query "$runtime_dir/api.sock" 305001 >"$case_root/after-stale-query.trace"
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$case_root/after-stale-query.trace" "$next_revision" <<'PY'
import json, sys
line = [l for l in open(sys.argv[1]).read().splitlines() if l.startswith("{")][-1]
reply = json.loads(line)
expected_rev = int(sys.argv[2])
assert reply["result"] == 0, reply
assert reply["saved_revision"] == expected_rev and reply["active_revision"] == expected_rev, reply
assert len(reply["configuration"]["rules"]) == 1, reply
PY
stop

[[ -s "$SAKAMOTO_POLICY_CONFIG_PATH" ]] || fail "canonical policy config was not persisted"
sha256sum "$SAKAMOTO_POLICY_CONFIG_PATH" >"$case_root/saved-source.sha256"
boot_skimg=""
for f in "$SAKAMOTO_PRODUCT_SKIMG2_DIR"/*.skimg; do
  [ -f "$f" ] || continue
  boot_skimg="$(basename -- "$f")"
done
[[ -n "$boot_skimg" ]] || fail "precompiled skimg2 image is missing"

start second 305002 "$boot_skimg"
"$core" query "$runtime_dir/api.sock" 305002 >"$case_root/restarted-status.trace"
grep -Fxq "query.policy_active_revision=$next_revision" "$case_root/restarted-status.trace" ||
  fail "restarted VPP did not boot-load precompiled skimg2 revision $next_revision"
"$core" rule-query "$runtime_dir/api.sock" 305002 >"$case_root/restarted-query.trace"
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$case_root/restarted-query.trace" "$next_revision" <<'PY'
import json, sys
line = [l for l in open(sys.argv[1]).read().splitlines() if l.startswith("{")][-1]
reply = json.loads(line)
expected_rev = int(sys.argv[2])
assert reply["result"] == 0, reply
assert reply["saved_revision"] == expected_rev and reply["active_revision"] == expected_rev, reply
assert len(reply["configuration"]["rules"]) == 1, reply
PY
sha256sum -c "$case_root/saved-source.sha256" >"$case_root/restart-source-check.trace"
stop

echo "Product unified rule runtime contract: PASS"
