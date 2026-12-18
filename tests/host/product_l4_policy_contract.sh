#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
fixtures="${SAKAMOTO_HOST_FIXTURES_DIR:-$repo_root/build-output/host-tests/fixtures}"

header="$repo_root/src/product/core/policy/product_l4_policy.h"
source="$repo_root/src/product/core/policy/product_l4_policy.c"
test_source="$repo_root/tests/host/product_l4_policy_test.c"

[[ -f "$header" && -f "$source" && -f "$test_source" ]] || {
  echo "SAKAMOTO-192 L4 policy contract: missing standalone module source" >&2
  exit 1
}

# The Host contract must remain independent of VPP/Android/Rust and must not
# accidentally restore the removed Snort C++ or NDK implementation boundary.
for forbidden in '<vlib/' 'jni.h' 'jni/' 'product_core.api' 'extern "C"' \
  'sucre-snort' 'SnortConfig' 'nfq_q_handle'; do
  if grep -Fq "$forbidden" "$header" "$source" "$repo_root/src/product/core/policy/product_policy_cache.c" "$test_source"; then
    echo "SAKAMOTO-192 L4 policy contract: forbidden dependency $forbidden" >&2
    exit 1
  fi
done

baseline="$fixtures/sakamoto-fixture-l4-policy-baseline"
batch="$fixtures/sakamoto-fixture-l4-policy-root-batch"
for binary in "$baseline" "$batch"; do
  [[ -f "$binary" && -x "$binary" ]] || {
    echo "Missing executable fixture: $binary" >&2
    exit 1
  }
done
if [[ "$baseline" -ef "$batch" ]]; then
  echo "Expected distinct variants: $baseline and $batch" >&2
  exit 1
fi
"$baseline"
"$batch"
echo "sakamoto S192 standalone stateless L4 policy contract: PASS"
