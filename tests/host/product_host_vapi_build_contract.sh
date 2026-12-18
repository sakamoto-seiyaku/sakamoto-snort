#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
fixture_root="$(mktemp -d "${TMPDIR:-/tmp}/sakamoto-product-host-vapi-build.XXXXXX")"
cleanup() {
  if declare -F product_close_build_cache >/dev/null 2>&1; then
    product_close_build_cache
  fi
  rm -rf -- "$fixture_root"
}
trap cleanup EXIT

# This check takes its own cargo/host lock, both standalone and after the
# regression runner releases its Rust-stage lock.
# shellcheck source=tools/product/build-cache.sh
source "$repo_root/tools/product/build-cache.sh"
product_open_build_cache "$repo_root" cargo/host "$fixture_root" \
  "purpose=vapi-build-contract" \
  "rustc=$(rustc -vV | head -n 1)" \
  "cargo=$(cargo --version)" \
  "compiler=$(cc --version | head -n 1)"

wrappers="$repo_root/tests/host/fixtures/vapi-build"
logs="$fixture_root/logs"
mkdir -p "$fixture_root/include" "$fixture_root/generated/vapi" "$fixture_root/lib" "$logs"
touch "$fixture_root/vapi-source.c"

# Fresh input paths invalidate only Product's build script. Dependencies see
# the same toolchain and the same profile on every run.
CARGO_TARGET_DIR="$PRODUCT_BUILD_CACHE_DIR" \
SAKAMOTO_PRODUCT_VAPI_CC_WRAPPER="$wrappers/cc-wrapper.sh" \
SAKAMOTO_PRODUCT_VAPI_AR_WRAPPER="$wrappers/ar-wrapper.sh" \
SAKAMOTO_PRODUCT_VAPI_PATCH_WRAPPER="$wrappers/patch-wrapper.sh" \
SAKAMOTO_VAPI_CONTRACT_LOG_DIR="$logs" \
SAKAMOTO_PRODUCT_VAPI_INCLUDE_DIR="$fixture_root/include" \
SAKAMOTO_PRODUCT_VAPI_GENERATED_DIR="$fixture_root/generated/vapi" \
SAKAMOTO_PRODUCT_VAPI_LIBRARY_DIR="$fixture_root/lib" \
SAKAMOTO_PRODUCT_VAPI_SOURCE="$fixture_root/vapi-source.c" \
SAKAMOTO_PRODUCT_VAPI_REQUIRED=1 \
  cargo check --locked --offline --quiet --profile host-vapi-contract \
    --manifest-path "$repo_root/Cargo.toml" --message-format=json-render-diagnostics \
    -p sakamoto-product-native-sys -p sakamoto-product-core \
    -p sakamoto-product-host -p sakamoto-product-runtime-ffi >"$logs/cargo.jsonl"

# Use this invocation's Cargo events, not build outputs from an older slot.
python3 -B - "$logs/cargo.jsonl" <<'PYTHON'
import json
from pathlib import Path
import sys

required = {"sakamoto_product_native_sys", "sakamoto_product_core_lib",
            "sakamoto_product_core", "sakamoto-product-core-host"}
targets = {}
scripts = {}
for line in Path(sys.argv[1]).read_text().splitlines():
    event = json.loads(line)
    if event["reason"] == "compiler-artifact":
        targets[event["target"]["name"]] = event["package_id"]
    elif event["reason"] == "build-script-executed":
        scripts[event["package_id"]] = event
if missing := required - targets.keys():
    raise SystemExit(f"missing VAPI targets: {sorted(missing)}")
for name in ("sakamoto_product_native_sys", "sakamoto_product_core_lib"):
    script = scripts[targets[name]]
    if "product_vapi" not in script["cfgs"]:
        raise SystemExit(f"{name} did not select VAPI")
    if name == "sakamoto_product_native_sys":
        output = Path(script["out_dir"]).parent / "output"
        if "cargo:mode=vapi" not in output.read_text().splitlines():
            raise SystemExit("Native Sys did not publish VAPI metadata")
PYTHON
product_close_build_cache

# A cached Cargo success without this run's wrapper calls is a failure.
require_call() {
  local tool="$1" fragment="$2"
  if ! grep -Fq -- "$fragment" "$logs/$tool.log"; then
    echo "missing Product VAPI $tool invocation: $fragment" >&2
    exit 1
  fi
}
require_call cc "/src/product/native/sakamoto_product_vapi.c "
require_call cc "/src/product/native/product_observation_transport.c "
require_call patch "$fixture_root/vapi-source.c "
require_call cc "/vapi.c "
require_call ar "/sakamoto_product_vapi_abi.o"
require_call ar "/product_observation_transport.o "
require_call ar "/product_vapi_client.o"

# Project-owned C must retain -Werror for the same two warning classes emitted
# by generated headers, as well as unrelated compiler diagnostics.
cat >"$fixture_root/owned-unused.c" <<'EOF'
int sakamoto_owned_unused(int value) { return 0; }
EOF
cat >"$fixture_root/owned-sign.c" <<'EOF'
int sakamoto_owned_sign(unsigned left, int right) { return left < right; }
EOF
cat >"$fixture_root/owned-implicit.c" <<'EOF'
int sakamoto_owned_implicit(void) { return undeclared_function(); }
EOF
for warning_source in owned-unused owned-sign owned-implicit; do
  if cc -std=c11 -Wall -Wextra -Werror -D_DEFAULT_SOURCE=1 \
      -c "$fixture_root/$warning_source.c" \
      -o "$fixture_root/$warning_source.o" >/dev/null 2>&1; then
    echo "Host VAPI build weakened -Werror for $warning_source" >&2
    exit 1
  fi
done

echo "sakamoto Product Host generated-VAPI build contract: PASS"
