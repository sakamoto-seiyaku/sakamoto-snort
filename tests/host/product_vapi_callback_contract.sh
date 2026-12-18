#!/usr/bin/env bash
set -euo pipefail

# Exercise callback failure, request ownership and outcome ambiguity in the
# production bridge with a small API-shaped VAPI stub. Product artifacts use
# the real generated headers and the separate installed-runtime checks.
repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
fixtures="${SAKAMOTO_HOST_FIXTURES_DIR:-$repo_root/build-output/host-tests/fixtures}"
plain="$fixtures/sakamoto-fixture-vapi-callback-plain"
sanitized="$fixtures/sakamoto-fixture-vapi-callback-as"
mode="${SAKAMOTO_VAPI_TEST_SANITIZE:-all}"
if [[ "$mode" != all && "$mode" != 0 && "$mode" != 1 ]]; then
  echo "Unsupported SAKAMOTO_VAPI_TEST_SANITIZE=$mode (expected unset/all, 0, or 1)" >&2
  exit 2
fi
for binary in "${plain}" "${sanitized}"; do
  if [[ "$mode" == 0 && "$binary" == "$sanitized" ]]; then
    continue
  fi
  if [[ "$mode" == 1 && "$binary" == "$plain" ]]; then
    continue
  fi
  if [[ ! -f "$binary" || ! -x "$binary" ]]; then
    echo "Missing prebuilt fixture $binary; build ${binary##*/} first" >&2
    exit 1
  fi
done
if [[ "$mode" == all && "$plain" -ef "$sanitized" ]]; then
  echo "The plain and sanitized VAPI fixtures must be distinct" >&2
  exit 1
fi
if [[ "${SAKAMOTO_VAPI_TEST_KEEP:-0}" == 1 ]]; then
  echo "VAPI test artifacts: $plain $sanitized"
  echo "VAPI test sources: $repo_root/tests/host/fixtures/platform"
fi
if [[ "$mode" != 1 ]]; then
  "$plain"
fi
if [[ "$mode" != 0 ]]; then
  "$sanitized"
fi
echo "sakamoto production VAPI callback contract: PASS"
