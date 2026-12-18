#!/usr/bin/env bash
set -euo pipefail

# The Host and Android artifact builds exercise the real patch application.
[[ "$#" == 7 && "$1" == --batch && "$2" == --forward && "$3" == --fuzz=0 &&
   "$4" == -o && "$5" == */vapi.c && "$6" == "$SAKAMOTO_PRODUCT_VAPI_SOURCE" &&
   "$7" == */src/product/vpp/product-vapi-uds.patch && -s "$7" ]]
printf '%s\n' "$*" >>"${SAKAMOTO_VAPI_CONTRACT_LOG_DIR:?}/patch.log"
cp "$6" "$5"
