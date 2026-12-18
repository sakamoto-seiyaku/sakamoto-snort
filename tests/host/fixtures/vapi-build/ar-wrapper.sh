#!/usr/bin/env bash
set -euo pipefail

[[ "$2" == */libsakamoto_product_vapi_abi.a ]]
case "$1" in
  crus) [[ $# == 3 && "$3" == */sakamoto_product_vapi_abi.o && -f "$3" ]] ;;
  rus)  [[ $# == 4 && -f "$2" && "$3" == */product_observation_transport.o &&
           "$4" == */product_vapi_client.o && -f "$3" && -f "$4" ]] ;;
  *) echo "unexpected Product VAPI archiver invocation: $*" >&2; exit 1 ;;
esac
printf '%s\n' "$*" >>"${SAKAMOTO_VAPI_CONTRACT_LOG_DIR:?}/ar.log"
printf '!<arch>\n' >"$2"
