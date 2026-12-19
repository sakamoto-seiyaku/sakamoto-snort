#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail

# Keep this historical entry name fail-closed; do not restore its C++ probe.
echo "RETIRED: stellar_lpi_wrapper_android_build_probe.sh targeted the C++ libprotoident path removed by ADR-0009." >&2
echo "See tools/protocol_identification/README.md for reference-only inventories and historical evidence." >&2
exit 2
