#!/usr/bin/env bash
set -euo pipefail

# Inspect the actual build.rs invocation without requiring a VPP installation.
args=" $* "
case "$args" in
  *"/src/product/native/sakamoto_product_vapi.c "*)
    required_flags=(-Werror -D_DEFAULT_SOURCE=1)
    ;;
  *"/src/product/native/product_observation_transport.c "*)
    required_flags=(-Werror)
    ;;
  *"/vapi.c "*)
    required_flags=(-fvisibility=hidden)
    ;;
  *)
    echo "unexpected Product VAPI compiler invocation: $*" >&2
    exit 1
    ;;
esac
for required in "${required_flags[@]}"; do
  if [[ "$args" != *" $required "* ]]; then
    echo "missing Host generated-VAPI compiler flag: $required" >&2
    exit 1
  fi
done
for forbidden in -Wno-unused-parameter -Wno-sign-compare; do
  if [[ "$args" == *" $forbidden "* ]]; then
    echo "translation-unit-wide generated-VAPI suppression: $forbidden" >&2
    exit 1
  fi
done
printf '%s\n' "$*" >>"${SAKAMOTO_VAPI_CONTRACT_LOG_DIR:?}/cc.log"
output=""
while [[ "$#" -gt 0 ]]; do
  if [[ "$1" == -o && "$#" -ge 2 ]]; then
    output="$2"
    break
  fi
  shift
done
[[ -n "$output" ]] || exit 1
: >"$output"
