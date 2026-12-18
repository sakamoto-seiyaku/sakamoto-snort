#!/bin/sh
set -eu
repo_root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
fixtures="${SAKAMOTO_HOST_FIXTURES_DIR:-$repo_root/build-output/host-tests/fixtures}"
binary="$fixtures/sakamoto-fixture-fragment"
if [ ! -f "$binary" ] || [ ! -x "$binary" ]; then
  echo "Missing executable fixture: $binary" >&2
  exit 1
fi
output=$("$binary")
printf '%s\n' "$output"
if [ "$output" != "fragment core contract PASS" ]; then
  echo "Unexpected fixture output: $binary" >&2
  exit 1
fi
