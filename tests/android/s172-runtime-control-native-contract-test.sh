#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
abi_header="$repo_root/src/product/include/sakamoto_product_abi.h"
rust_sources=("$repo_root/crates/product-runtime-ffi/src/"*.rs)
build_lib_dir="$repo_root/app/android-runtime/scripts/lib"
ffi_header="$repo_root/src/product/include/sakamoto_product_core_ffi.h"
jni_source="$repo_root/app/android-runtime/src/main/native/sakamoto_product_core_jni.c"
java_source="$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/RuntimeControlNative.java"
build_script="$repo_root/app/android-runtime/scripts/build-debug-apk.sh"

test -f "$abi_header"
test -f "$repo_root/crates/product-runtime-ffi/src/lib.rs"
test -f "$ffi_header"
test -f "$jni_source"
test -f "$java_source"
test -x "$build_script"

# Product Core owns the only opaque session.  The C facade must not expose the
# generated VAPI session type or make JNI call the C transport ABI directly.
for symbol in \
  sakamoto_product_core_connect \
  sakamoto_product_core_query \
  sakamoto_product_core_query_diagnostics \
  sakamoto_product_core_disconnect \
  sakamoto_product_core_destroy \
  sakamoto_product_core_policy_startup_state \
  sakamoto_product_control_server_prepare_session \
  sakamoto_product_control_server_attach_session \
  sakamoto_product_control_server_detach_session \
  sakamoto_product_control_server_invalidate_app_catalog \
  sakamoto_product_control_status; do
  grep -Fq "$symbol" "$ffi_header"
  grep -Fq "$symbol" "${rust_sources[@]}"
done
grep -Fq 'catch_unwind' "${rust_sources[@]}"
grep -Fq 'ProductCore::connect' "${rust_sources[@]}"
grep -Fq 'core.query' "${rust_sources[@]}"
if grep -Fq 'sakamoto_product_session_' "$jni_source"; then
  echo "JNI bridge bypasses the Rust Product Core facade" >&2
  exit 1
fi

# JNI keeps one Rust-owned session across queries and carries the generation
# on every operation.  Compact Runtime Health is returned as a typed Java value
# while Packet Diagnostics live on the separate on-demand diagnostics ABI.
for symbol in \
  nativeConnect \
  nativeQuery \
  nativeDisconnect \
  nativeDestroy \
  nativePolicyStartupState \
  nativeControlPrepareSession \
  nativeControlAttachSession \
  nativeControlDetachSession \
  nativeControlInvalidateAppCatalog \
  nativeControlStatus; do
  grep -Fq "$symbol" "$jni_source"
  grep -Fq "$symbol" "$java_source"
done
grep -Fq 'connect(String apiSocket, long generation)' "$java_source"
grep -Fq 'query()' "$java_source"
grep -Fq 'long generation' "$java_source"
for field in \
  'code' \
  'generation' \
  'coreReady' \
  'adapterAvailable' \
  'protectionRunning' \
  'pluginLoaded' \
  'vapiHandleLive' \
  'generationLive' \
  'artifactId' \
  'apiIdentity' \
  'vppRevision' \
  'errorDetail' \
  'vpnTunFdAttached' \
  'productGraphWorkerCount' \
  'productGraphVppWorkerCount' \
  'productGraphTunIoWorkerIndex' \
  'productGraphWorkerLayoutReady' \
  'policyActiveRevision' \
  'policyL4RuleCount' \
  'policyL4MatchRecords' \
  'policyDropRecords'; do
  grep -Fq "$field" "$java_source"
done
if grep -Fq 'rootNfqueueQueueId' "$java_source" || grep -Fq 'STATUS_WIRE_VALUE_COUNT' "$java_source"; then
  echo "retired 148-field packet-diagnostics wire status remains in Android JNI bridge" >&2
  exit 1
fi
for retired in \
  nativeRuleConfig \
  nativeCompleteRuleConfig \
  nativeControlDispatch \
  policyL4LastMatchRevision \
  RuleConfiguration \
  AndroidManagementCommands; do
  if grep -Fq "$retired" "$jni_source" || grep -Fq "$retired" "$java_source"; then
    echo "retired legacy control symbol remains in Android JNI bridge: $retired" >&2
    exit 1
  fi
done
for field in \
  'root_nfqueue_queue_id' \
  'root_nfqueue_lane_count' \
  'root_nfqueue_verdict_attempts' \
  'root_nfqueue_input_packets' \
  'root_nfqueue_stale_completion_drops'; do
  grep -Fq "$field" "$abi_header"
done
if grep -Fq 'show_version' "$jni_source" || grep -Fq 'show_version' "$java_source"; then
  echo "retired show_version control path remains in the product bridge" >&2
  exit 1
fi

# The bridge is a packaged JNI shared object whose direct dependency is the
# Rust Product Core library.  The APK must carry it beside its dependency.
grep -Fq 'sakamoto_product_core_jni.c' "$build_script" "$build_lib_dir"/*.sh
grep -Fq 'libsakamoto_runtime_control.so' "$build_script" "$build_lib_dir"/*.sh
grep -Fq 'libsakamoto_product_core.so' "$build_script" "$build_lib_dir"/*.sh
grep -Fq 'NEEDED' "$build_script" "$build_lib_dir"/*.sh
grep -Fq 'sakamoto_runtime_control.so' "$build_script" "$build_lib_dir"/*.sh

# Pre-capture subject_map + ObservationStore catalog seeding must happen BEFORE
# observation starts and BEFORE Root NFQUEUE / VPN packet capture begins.
runtime_service="$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/RuntimeService.java"
python3 -B - "$runtime_service" <<'PY'
import sys
from pathlib import Path

text = Path(sys.argv[1]).read_text(encoding="utf-8")
start = text.index("private void continueProductCoreStartup(")
body = text[start:start + 5000]
p_prepare = body.index("prepareControlSession(")
p_obs = body.index("startObservation(")
p_root = body.index("installProductRootNfqueueHook(")
p_vpn = body.index("vpnCapture.start(")
assert p_prepare < p_obs, "prepareControlSession must precede startObservation"
assert p_prepare < p_root, "prepareControlSession must precede installProductRootNfqueueHook"
assert p_prepare < p_vpn, "prepareControlSession must precede vpnCapture.start"
PY

echo "sakamoto-172 Rust Product Core JNI contract: PASS"
