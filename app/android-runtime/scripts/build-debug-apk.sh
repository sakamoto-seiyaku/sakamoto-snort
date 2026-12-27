#!/usr/bin/env bash
set -euo pipefail

# SAKAMOTO-172 Android product build boundary.
#
# This script owns the Android product input boundary and the native staging
# seam. The stage-only path is the first real product build slice: it compiles
# the pinned VPP plugin and Product Core against production generated VAPI, then
# emits only the arm64-v8a inputs consumed by the APK assembler.

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)"
# shellcheck source=tools/product/toolchain-env.sh
source "$repo_root/tools/product/toolchain-env.sh"
scripts_dir="$repo_root/app/android-runtime/scripts"
# shellcheck source=app/android-runtime/scripts/lib/env.sh
source "$scripts_dir/lib/env.sh"
# shellcheck source=app/android-runtime/scripts/lib/inputs.sh
source "$scripts_dir/lib/inputs.sh"
# shellcheck source=app/android-runtime/scripts/lib/vpp_stage.sh
source "$scripts_dir/lib/vpp_stage.sh"
# shellcheck source=app/android-runtime/scripts/lib/hev_stage.sh
source "$scripts_dir/lib/hev_stage.sh"
# shellcheck source=app/android-runtime/scripts/lib/native_libs.sh
source "$scripts_dir/lib/native_libs.sh"
# shellcheck source=app/android-runtime/scripts/lib/java_compile.sh
source "$scripts_dir/lib/java_compile.sh"
# shellcheck source=app/android-runtime/scripts/lib/apk_package.sh
source "$scripts_dir/lib/apk_package.sh"

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  # Accept the same explicit -D switches as standalone HEV. CLI wins over env.
  build_args=()
  for arg in "$@"; do
    case "$arg" in
      -DSAKAMOTO_PRODUCT_VPN_TCP_WINDOW_BYTES=*) SAKAMOTO_PRODUCT_VPN_TCP_WINDOW_BYTES="${arg#*=}" ;;
      -DSAKAMOTO_PRODUCT_VPN_TCP_COMMIT_MSS=*) SAKAMOTO_PRODUCT_VPN_TCP_COMMIT_MSS="${arg#*=}" ;;
      -DSAKAMOTO_PRODUCT_VPN_TCP_CREDIT_PACING=*) SAKAMOTO_PRODUCT_VPN_TCP_CREDIT_PACING="${arg#*=}" ;;
      -DSAKAMOTO_PRODUCT_VPN_REACTOR_CADENCE=*) SAKAMOTO_PRODUCT_VPN_REACTOR_CADENCE="${arg#*=}" ;;
      -DSAKAMOTO_PRODUCT_VPN_UDP_BATCH_SIZE=*) SAKAMOTO_PRODUCT_VPN_UDP_BATCH_SIZE="${arg#*=}" ;;
      -DSAKAMOTO_PRODUCT_VPN_UDP_BATCH_EXPERIMENT=*) SAKAMOTO_PRODUCT_VPN_UDP_BATCH_EXPERIMENT="${arg#*=}" ;;
      -DSAKAMOTO_PRODUCT_VPN_TCP_PROGRESS_EXPERIMENT=*) SAKAMOTO_PRODUCT_VPN_TCP_PROGRESS_EXPERIMENT="${arg#*=}" ;;
      -DSAKAMOTO_PRODUCT_VPN_TCP_BATCH_EXPERIMENT=*) SAKAMOTO_PRODUCT_VPN_TCP_BATCH_EXPERIMENT="${arg#*=}" ;;
      *) build_args+=("$arg") ;;
    esac
  done
  set -- "${build_args[@]}"
fi

configure_android_build "$repo_root"
product_stage_cleanup_dir=""
apk_cleanup_dir=""
check_java_cleanup_dir=""

usage() {
  cat >&2 <<'EOF'
usage: build-debug-apk.sh [--dry-run|--stage-only|--apk-only|--check-java]

  [-DSAKAMOTO_PRODUCT_VPN_{UDP_BATCH,TCP_PROGRESS,TCP_BATCH}_EXPERIMENT=ON|OFF]

  [-DSAKAMOTO_PRODUCT_VPN_TCP_WINDOW_BYTES=131072|262144]
  [-DSAKAMOTO_PRODUCT_VPN_TCP_COMMIT_MSS=1|2|4|8]
  [-DSAKAMOTO_PRODUCT_VPN_TCP_CREDIT_PACING=0|1]
  [-DSAKAMOTO_PRODUCT_VPN_REACTOR_CADENCE=0|1|4]
  [-DSAKAMOTO_PRODUCT_VPN_UDP_BATCH_SIZE=16|32]

Required production VAPI inputs:
  SAKAMOTO_PRODUCT_VAPI_INCLUDE_DIR
  SAKAMOTO_PRODUCT_VAPI_GENERATED_DIR

Optional inputs:
  SAKAMOTO_VPP_STAGE_DIR
  SAKAMOTO_VPP_SOURCE_DIR
  SAKAMOTO_ANDROID_NDK_ROOT
  SAKAMOTO_ANDROID_API
  SAKAMOTO_VPP_PYTHONPATH
  SAKAMOTO_ANDROID_PRODUCT_STAGE_DIR
  SAKAMOTO_ANDROID_VERSION_STATE_FILE
  SAKAMOTO_PRODUCT_BUILD_CACHE_DIR (persistent, below this checkout's build-output)
  SAKAMOTO_PRODUCT_PLUGIN

--stage-only requires SAKAMOTO_VPP_STAGE_DIR and SAKAMOTO_VPP_SOURCE_DIR.
The clean stage supplies the generated headers, host tools, and runtime
libraries; the default experiment stage is never selected by that mode.

--apk-only requires an explicit, previously built product stage in
SAKAMOTO_ANDROID_PRODUCT_STAGE_DIR. It consumes that stage without rebuilding
VPP, Product Core, or the product plugin.

--check-java compiles the NSH Android Java sources and app/android-runtime
Java sources for ANDROID_RUNTIME_BUILD_VARIANT (debug, release-candidate, or
final-release) into an ephemeral temporary directory with zero native stage,
NDK/Rust/VPP, d8, signing, version-counter, or build-output mutation.
EOF
}

die() {
  echo "Android product build: $*" >&2
  exit 2
}

strict_manifest_value() {
  local manifest="$1"
  local key="$2"
  awk -F= -v key="$key" '
    $1 == key { value = substr($0, index($0, "=") + 1); count++ }
    END { if (count != 1) exit 1; print value }
  ' "$manifest" || die "manifest key must occur exactly once: $key"
}

write_product_manifest() {
  cat >"$product_stage_candidate/product-stage.properties" <<EOF
schema=sakamoto-android-product-stage/v1
abi=arm64-v8a
nativeVariant=$native_variant
androidApi=$android_api
vppRevision=$expected_revision
nshGitRev=$nsh_git_rev
artifactId=$product_artifact_id
apiIdentity=$product_api_identity
abiVersion=$product_abi_version
apiVersion=$product_api_version
vppBinarySha256=$vpp_binary_sha256
vppPatchSeriesCount=$vpp_patch_series_count
vppPatchSeriesSha256=$vpp_patch_series_sha256
vppCorePatchSeriesCount=$vpp_core_patch_series_count
vppCorePatchSeriesSha256=$vpp_core_patch_series_sha256
vppProfile=$vpp_profile
vppRuntimePayloadBytes=$vpp_runtime_payload_bytes
vppRuntimeClosureSha256=$vpp_runtime_closure_sha256
vppBinary=lib/arm64-v8a/libvpp_runtime.so
productCore=lib/arm64-v8a/libsakamoto_product_core.so
runtimeControl=lib/arm64-v8a/libsakamoto_runtime_control.so
productPlugin=lib/arm64-v8a/$plugin_name
quicCrypto=mbedtls-3.6.7-aes-gcm-sha256-static-c
domainMatcher=skimg2-native-immutable
quicVersion=1
testFaultHooks=$test_fault_hooks
rootBatchExperiment=$root_batch_experiment
vpnUdpBatchExperiment=$vpn_udp_batch_experiment
vpnTcpBatchExperiment=$vpn_tcp_batch_experiment
vpnTcpProgressExperiment=$vpn_tcp_progress_experiment
vpnTcpCommitMss=$vpn_tcp_commit_mss
vpnTcpCreditPacing=$vpn_tcp_credit_pacing
vpnReactorCadence=$vpn_reactor_cadence
vpnUdpBatchSize=$vpn_udp_batch_size
vpnTcpBufferExperiment=$vpn_tcp_buffer_experiment
vpnTcpBufferBytes=$vpn_tcp_buffer_bytes
vpnLargeSegmentExperiment=$vpn_large_segment_experiment
vpnTunMtu=$vpn_tun_mtu
vpnTcpMss=$vpn_tcp_mss
vpnBufferDataBytes=$vpn_buffer_data_bytes
vpnBufferVirtualOnly=$vpn_buffer_virtual_only
rootVerdictBatchExperiment=$root_verdict_batch_experiment
rootVerdictBatchMode=$root_verdict_batch_mode
policyQualificationCounters=$policy_qualification_counters
androidPgoMode=$android_pgo_mode
androidPgoProfdataSha256=$android_pgo_profdata_sha256
pgo.mode=$android_pgo_mode
pgo.profdata.sha256=$android_pgo_profdata_sha256
generatedVapi=generated-vapi/vapi/product_core.api.vapi.h
bridgeSource=src/product/native/sakamoto_product_vapi.c
EOF
  write_native_digests >>"$product_stage_candidate/product-stage.properties"
}

# Allow source-only callers to exercise the stage contract without a build.
[[ "${BASH_SOURCE[0]}" == "$0" ]] || return 0

mode=build
case "${1:-}" in
  "") ;;
  --dry-run)
    mode=dry-run
    shift
    ;;
  --stage-only)
    mode=stage-only
    shift
    ;;
  --apk-only)
    mode=apk-only
    shift
    ;;
  --check-java)
    mode=check-java
    shift
    ;;
  --help|-h)
    usage
    exit 0
    ;;
  *)
    usage
    die "unknown option: $1"
    ;;
esac
[[ "$#" -eq 0 ]] || die "unexpected arguments: $*"

prepare_build_inputs "$mode"

trap 'exit 130' INT
trap 'exit 143' TERM

build_native_stage() {
  local vpp_source_dir="${SAKAMOTO_VPP_SOURCE_DIR:-}"
  if [[ -n "${SAKAMOTO_ANDROID_NDK_ROOT:-}" ]]; then
    ANDROID_NDK_ROOT="$SAKAMOTO_ANDROID_NDK_ROOT"
  fi
  sakamoto_resolve_android_ndk_root || die "Android NDK is missing"
  local ndk_root="$ANDROID_NDK_ROOT"
  local android_api="${SAKAMOTO_ANDROID_API:-31}"
  local python_path="${SAKAMOTO_VPP_PYTHONPATH:-}"
  local product_stage_input="$stage_only_product_stage_input"
  local product_stage
  local android_target="aarch64-linux-android"
  local ndk_bin
  ndk_bin="$(sakamoto_resolve_ndk_llvm_bin)" || die "Android NDK LLVM bin directory is missing"
  local android_clang="$ndk_bin/${android_target}${android_api}-clang"
  local llvm_ar="$ndk_bin/llvm-ar"
  local llvm_readelf="$ndk_bin/llvm-readelf"
  local llvm_strip="$ndk_bin/llvm-strip"
  local toolchain_file="$ndk_root/build/cmake/android.toolchain.cmake"
  local stage_include_dir vpp_apigen vapi_c_gen vapi_cpp_gen
  local product_stage_parent_input old_product_stage
  local product_stage_parent product_stage_name product_stage_candidate product_stage_lock
  local product_stage_lock_fd python_bin flock_bin build_root plugin_build plugin_source
  local generated_vapi_header cargo_target_dir rust_library jni_library native_dir
  local generated_dir marker vpp_patch_series_count vpp_patch_series_sha256 vpp_profile
  local vpp_runtime_payload_bytes vpp_runtime_closure_sha256 product_artifact_id
  local product_api_identity product_abi_version product_api_version vpp_binary_sha256
  local generated_api_json generated_api_crc product_api_crc
  local nsh_ui_library nsh_git_rev pipeline_digest
  local -A native_digests=()
  local -a cargo_options=(--locked --offline --release)

  [[ -f "$product_source_manifest" ]] || \
    die "product artifact source manifest is missing"
  product_artifact_id="$(strict_manifest_value "$product_source_manifest" artifact.id)"
  product_api_identity="$(strict_manifest_value "$product_source_manifest" product.api.identity)"
  product_abi_version="$(strict_manifest_value "$product_source_manifest" product.abi.version)"
  product_api_version="$(strict_manifest_value "$product_source_manifest" product.api.version)"
  [[ "$product_artifact_id" =~ ^[^[:space:]=]+$ ]] || \
    die "source product artifact identity has an invalid format"
  [[ "$product_api_identity" =~ ^[^[:space:]=]+$ ]] || \
    die "source product API identity has an invalid format"
  [[ "$product_abi_version" == 8 && "$product_api_version" == 1 ]] || \
    die "source product ABI/API versions must be 8/1"

  validate_vpp_stage
  [[ "$product_stage_input" != "/" ]] || \
    die "product stage directory cannot be the filesystem root"
  product_stage_name="$(basename -- "$product_stage_input")"
  [[ -n "$product_stage_name" && "$product_stage_name" != "." &&
     "$product_stage_name" != ".." ]] || \
    die "product stage directory name is invalid"
  product_stage_parent_input="$(dirname -- "$product_stage_input")"
  mkdir -p -- "$product_stage_parent_input"
  product_stage_parent="$(realpath -e "$product_stage_parent_input" 2>/dev/null)" || \
    die "product stage parent cannot be canonicalized"
  if [[ -L "$product_stage_input" ]]; then
    die "refusing to use a symlink as the product stage output"
  fi
  product_stage="$product_stage_parent/$product_stage_name"
  case "${product_stage,,}" in
    *experiments*|*poc*) die "stage-only refuses experiment/POC product output" ;;
  esac
  product_stage_lock="$product_stage_parent/.${product_stage_name}.lock"
  [[ ! -L "$product_stage_lock" ]] || \
    die "product stage lock path is a symlink"
  sakamoto_resolve_python_with_ply || \
    die "host Python3 with 'ply' module is required for Android native build"
  python_bin="$SAKAMOTO_PYTHON"
  flock_bin="$(command -v flock 2>/dev/null || true)"
  [[ -n "$python_bin" && -x "$python_bin" ]] || \
    die "host Python3 is required for atomic product stage publication"
  [[ -n "$flock_bin" && -x "$flock_bin" ]] || \
    die "host flock is required for atomic product stage publication"
  exec {product_stage_lock_fd}>"$product_stage_lock" || \
    die "cannot open product stage lock"
  "$flock_bin" -x "$product_stage_lock_fd" || \
    die "cannot acquire product stage lock"

  assert_owned_product_stage() {
    local existing_marker="$product_stage/.sakamoto-android-product-stage"
    [[ -d "$product_stage" && ! -L "$product_stage" ]] || \
      die "refusing to overwrite an unowned product stage: $product_stage"
    [[ -f "$existing_marker" && ! -L "$existing_marker" ]] || \
      die "refusing to overwrite an unowned product stage: $product_stage"
    [[ "$(<"$existing_marker")" == "sakamoto-android-product-stage/v1" ]] || \
      die "refusing to overwrite an unowned product stage: $product_stage"
  }
  if [[ -e "$product_stage" || -L "$product_stage" ]]; then
    assert_owned_product_stage
  fi
  # Two-tier Build Cache v2: strictly 2 bounded Android slots
  # (android/arm64-production vs android/arm64-debug-fault-hooks) so fault-hook
  # tests never thrash or contaminate production builds.
  # shellcheck source=tools/product/build-cache.sh
  source "$repo_root/tools/product/build-cache.sh"
  # shellcheck disable=SC2119
  product_configure_ccache
  pipeline_digest="$(native_pipeline_digest)"
  local android_cache_slot="android/arm64-production"
  if [[ "$test_fault_hooks" == ON ]]; then
    android_cache_slot="android/arm64-debug-fault-hooks"
  fi
  product_open_build_cache "$repo_root" "$android_cache_slot" "$product_stage" \
    "pipeline=$pipeline_digest" \
    "target=$android_target" \
    "api=$android_api" \
    "ndk=$ndk_root" \
    "compiler=$android_clang" \
    "compiler_version=$("$android_clang" --version | head -n 1)" \
    "cmake=$(cmake --version | head -n 1)" \
    "python=$python_bin" \
    "vpp_source=$vpp_source_dir" \
    "vpp_stage=$stage_dir" \
    "build_type=Release" \
    "test_fault_hooks=$test_fault_hooks" \
    "root_batch=$root_batch_experiment" \
    "vpn_udp_batch=$vpn_udp_batch_experiment" \
    "vpn_tcp_batch=$vpn_tcp_batch_experiment" \
    "vpn_tcp_progress=$vpn_tcp_progress_experiment" \
    "vpn_tcp_window_bytes=$vpn_tcp_window_bytes" \
    "vpn_tcp_commit_mss=$vpn_tcp_commit_mss" \
    "vpn_tcp_credit_pacing=$vpn_tcp_credit_pacing" \
    "vpn_reactor_cadence=$vpn_reactor_cadence" \
    "vpn_udp_batch_size=$vpn_udp_batch_size" \
    "vpn_tcp_buffer=$vpn_tcp_buffer_experiment" \
    "vpn_large_segment=$vpn_large_segment_experiment" \
    "vpn_tun_mtu=$vpn_tun_mtu" \
    "vpn_buffer_data_bytes=$vpn_buffer_data_bytes" \
    "root_verdict_batch=$root_verdict_batch_experiment" \
    "root_verdict_mode=$root_verdict_batch_mode" \
    "policy_qualification=$policy_qualification_counters" \
    "android_pgo_mode=$android_pgo_mode" \
    "android_pgo_dir=$android_pgo_dir" \
    "android_pgo_profdata_sha256=$android_pgo_profdata_sha256"
  build_root="$PRODUCT_BUILD_CACHE_DIR"
  echo "buildCache=$build_root"

  product_open_build_cache "$repo_root" cargo/android-arm64 "$product_stage" \
    "pipeline=$pipeline_digest" \
    "target=$android_target" \
    "api=$android_api" \
    "ndk=$ndk_root" \
    "rustc=$(rustc -vV | head -n 1)" \
    "cargo=$(cargo --version)"
  cargo_target_dir="$PRODUCT_BUILD_CACHE_DIR"

  product_stage_candidate="$(mktemp -d "$product_stage_parent/.${product_stage_name}.build.XXXXXX")"
  product_stage_cleanup_dir="$product_stage_candidate"
  # shellcheck disable=SC2317
  cleanup_product_stage() {
    if [[ -n "$product_stage_cleanup_dir" &&
          -e "$product_stage_cleanup_dir" ]]; then
      rm -rf -- "$product_stage_cleanup_dir"
    fi
    product_close_build_cache
  }
  trap cleanup_product_stage EXIT
  build_vpp_plugin
  generated_api_json="$plugin_build/product_core.api.json"
  [[ -f "$generated_api_json" && ! -L "$generated_api_json" ]] || \
    die "production generated product_core.api.json was not produced"
  product_api_crc="$(strict_manifest_value "$product_source_manifest" product.api.crc)"
  [[ "$product_api_crc" =~ ^[[:xdigit:]]{8}$ ]] || \
    die "source product API CRC has an invalid format"
  generated_api_crc="$(grep -Eio '"vl_api_version"[[:space:]]*:[[:space:]]*"(0x)?[0-9a-f]{1,8}"' \
    "$generated_api_json" |
    sed -E 's/.*"vl_api_version"[[:space:]]*:[[:space:]]*"(0x)?([0-9a-f]{1,8})".*/\2/I' |
    head -n 1)"
  if [[ "$generated_api_crc" =~ ^[[:xdigit:]]{1,7}$ ]]; then
    generated_api_crc="$(printf '%08x' "0x$generated_api_crc")"
  fi
  [[ "$generated_api_crc" =~ ^[[:xdigit:]]{8}$ ]] || \
    die "generated product API CRC is missing"
  [[ "${generated_api_crc,,}" == "${product_api_crc,,}" ]] || \
    die "generated API CRC does not match product identity: actual=${generated_api_crc,,} expected=${product_api_crc,,}"
  [[ "${product_api_identity##*@}" == "${generated_api_crc,,}" ]] || \
    die "generated API CRC does not match product identity: actual=${generated_api_crc,,} identity=$product_api_identity"

  export SAKAMOTO_PRODUCT_VAPI_SOURCE="$vpp_source_dir/src/vpp-api/vapi/vapi.c"
  build_android_rust
  native_dir="$product_stage_candidate/lib/arm64-v8a"
  generated_dir="$product_stage_candidate/generated-vapi/vapi"
  mkdir -p -- "$native_dir" "$generated_dir"
  stage_vpp_runtime
  stage_product_libraries
  validate_product_stage_symlinks "$product_stage_candidate"
  measure_native_digests
  vpp_binary_sha256="${native_digests[libvpp_runtime.so]}"
  verify_vpp_runtime_closure
  verify_native_libraries
  validate_plugin_distribution "$product_stage_candidate"
  nsh_git_rev="$(nsh_native_revision)"
  marker="$product_stage_candidate/.sakamoto-android-product-stage"
  printf '%s\n' 'sakamoto-android-product-stage/v1' >"$marker"
  write_product_manifest

  publish_product_stage_atomic() {
    local operation="$1"
    local target="$2"
    local candidate="$3"
    "$python_bin" - "$operation" "$target" "$candidate" <<'PY'
import ctypes
import os
import sys

AT_FDCWD = -100
RENAME_NOREPLACE = 1
RENAME_EXCHANGE = 2
operation = sys.argv[1]
target_path = os.fsencode(sys.argv[2])
candidate_path = os.fsencode(sys.argv[3])
flags_by_operation = {
    "fresh": RENAME_NOREPLACE,
    "exchange": RENAME_EXCHANGE,
}
try:
    flags = flags_by_operation[operation]
except KeyError:
    print(f"unknown product stage operation: {operation}", file=sys.stderr)
    raise SystemExit(2)

try:
    renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
except AttributeError:
    print("host libc does not provide renameat2", file=sys.stderr)
    raise SystemExit(1)

renameat2.argtypes = [
    ctypes.c_int,
    ctypes.c_char_p,
    ctypes.c_int,
    ctypes.c_char_p,
    ctypes.c_uint,
]
renameat2.restype = ctypes.c_int
if renameat2(
    AT_FDCWD,
    candidate_path,
    AT_FDCWD,
    target_path,
    flags,
) != 0:
    error_number = ctypes.get_errno()
    raise OSError(error_number, os.strerror(error_number))
PY
  }

  PYTHONDONTWRITEBYTECODE=1 "$python_bin" -B "$repo_root/tools/product/output_storage.py" "$product_stage_candidate"

  # Revalidate the exact ownership marker while holding the publisher lock,
  # then publish without removing an existing public stage first.
  if [[ -e "$product_stage" || -L "$product_stage" ]]; then
    assert_owned_product_stage
    if ! publish_product_stage_atomic exchange "$product_stage" "$product_stage_candidate"; then
      die "atomic product stage exchange is unavailable"
    fi
    old_product_stage="$product_stage_candidate"
    product_stage_cleanup_dir=""
    rm -rf -- "$old_product_stage"
  else
    if ! publish_product_stage_atomic fresh "$product_stage" "$product_stage_candidate"; then
      die "atomic product stage publication failed; output appeared during build or atomic no-replace is unavailable"
    fi
    product_stage_cleanup_dir=""
  fi

  echo "mode=stage-only"
  echo "productStage=$product_stage"
  echo "versionCode=$version_code"
  echo "vppRevision=$expected_revision"
  echo "rootBatchExperiment=$root_batch_experiment"
  echo "vpnUdpBatchExperiment=$vpn_udp_batch_experiment"
  echo "vpnTcpBatchExperiment=$vpn_tcp_batch_experiment"
  echo "vpnTcpProgressExperiment=$vpn_tcp_progress_experiment"
  echo "vpnTcpCommitMss=$vpn_tcp_commit_mss"
  echo "vpnTcpCreditPacing=$vpn_tcp_credit_pacing"
  echo "vpnReactorCadence=$vpn_reactor_cadence"
  echo "vpnUdpBatchSize=$vpn_udp_batch_size"
  echo "vpnTcpBufferExperiment=$vpn_tcp_buffer_experiment"
  echo "vpnTcpBufferBytes=$vpn_tcp_buffer_bytes"
  echo "vpnLargeSegmentExperiment=$vpn_large_segment_experiment"
  echo "vpnTunMtu=$vpn_tun_mtu"
  echo "vpnTcpMss=$vpn_tcp_mss"
  echo "vpnBufferDataBytes=$vpn_buffer_data_bytes"
  echo "vpnBufferVirtualOnly=$vpn_buffer_virtual_only"
  echo "rootVerdictBatchExperiment=$root_verdict_batch_experiment"
  echo "rootVerdictBatchMode=$root_verdict_batch_mode"
  echo "policyQualificationCounters=$policy_qualification_counters"
  echo "androidPgoMode=$android_pgo_mode"
  echo "androidPgoProfdataSha256=$android_pgo_profdata_sha256"
  echo "productCore=$product_stage/lib/arm64-v8a/libsakamoto_product_core.so"
  echo "runtimeControl=$product_stage/lib/arm64-v8a/libsakamoto_runtime_control.so"
  echo "productPlugin=$product_stage/lib/arm64-v8a/$plugin_name"
}

build_apk_only() {
  local product_stage_input="$stage_only_product_stage_input"
  local product_stage product_stage_lock product_stage_lock_fd product_marker
  local product_manifest native_dir nsh_git_rev
  local android_api=31
  local target_api=36
  local ndk_llvm_bin android_jar aapt2 d8 zipalign apksigner_jar d8_jar debug_key debug_cert llvm_readelf
  local variant_source_set java_bin javac_bin java_home zip_bin
  local apk_output_input="${SAKAMOTO_ANDROID_APK_OUTPUT_DIR:-$repo_root/app/android-runtime/build/outputs}"
  local apk_output_dir apk_output_path apk_build_dir
  local source_sets="$repo_root/app/android-runtime/src"
  local manifest_input="$source_sets/main/AndroidManifest.xml"
  local -a java_source_dirs=("$source_sets/main/java")
  local -A native_digests=()
  local -a signing_args
  local dex_dir payload_root payload_assets payload_lib unsigned_apk aligned_apk signed_apk
  local artifact elf_header jni_dynamic native_library
  local -a java_sources
  local -a d8_command
  local d8_identity product_artifact_id product_api_identity product_abi_version
  local product_api_version vpp_binary_sha256 vpp_profile vpp_runtime_payload_bytes
  local vpp_runtime_closure_sha256 product_api_crc

  resolve_apk_tools
  [[ -n "$product_stage_input" ]] || \
    die "apk-only requires an explicit product stage"
  # Use the publisher's sibling lock, which survives atomic stage replacement.
  product_stage="$product_stage_input"
  product_stage_lock="$(dirname -- "$product_stage")/.$(basename -- "$product_stage").lock"
  [[ ! -L "$product_stage_lock" ]] || die "product stage lock path is a symlink"
  exec {product_stage_lock_fd}>>"$product_stage_lock" || die "cannot open product stage lock"
  flock -s "$product_stage_lock_fd" || die "cannot acquire shared product stage lock"
  validate_apk_stage
  configure_apk_signing
  apk_output_dir="$(realpath -m -- "$apk_output_input" 2>/dev/null)" || \
    die "APK output directory cannot be canonicalized: $apk_output_input"
  [[ "$apk_output_dir" != "/" ]] || \
    die "APK output directory cannot be the filesystem root"
  mkdir -p -- "$apk_output_dir"
  apk_output_dir="$(realpath -e -- "$apk_output_dir" 2>/dev/null)" || \
    die "APK output directory cannot be resolved: $apk_output_input"
  apk_output_path="$apk_output_dir/sakamoto-runtime-$apk_variant.apk"
  apk_build_dir="$(mktemp -d "$apk_output_dir/.sakamoto-runtime-$apk_variant.build.XXXXXX")"
  apk_cleanup_dir="$apk_build_dir"
  # shellcheck disable=SC2317
  cleanup_apk_build() {
    if [[ -n "$apk_cleanup_dir" && -e "$apk_cleanup_dir" ]]; then
      rm -rf -- "$apk_cleanup_dir"
    fi
    if declare -F product_close_build_cache >/dev/null 2>&1; then
      product_close_build_cache
    fi
  }
  trap cleanup_apk_build EXIT

  stage_apk_assets
  resolve_d8
  # shellcheck source=tools/product/build-cache.sh
  source "$repo_root/tools/product/build-cache.sh"
  product_open_build_cache "$repo_root" apk/bytecode "$apk_output_dir" \
    "androidApi=$android_api" \
    "javaCompatibility=8+nsh17" \
    "sourceSet=$variant_source_set" \
    "androidJar=$android_jar" \
    "java=$java_bin" \
    "javac=$javac_bin" \
    "d8=$d8_identity"
  echo "buildCache=$PRODUCT_BUILD_CACHE_DIR"

  # Stage NSH Java sources into a deterministic cache directory (never under
  # random mktemp apk_build_dir) so unchanged sources hit the bytecode cache.
  local nsh_java_stage="$PRODUCT_BUILD_CACHE_DIR/nsh-java"
  stage_nsh_java_sources "$nsh_java_stage" "$nsh_git_rev"

  compile_apk_bytecode
  assemble_apk
  exec {product_stage_lock_fd}>&-
  sign_apk
  mv -fT -- "$signed_apk" "$apk_output_path"
  [[ -f "$apk_output_path" ]] || die "APK atomic publication did not produce an output"
  rm -rf -- "$apk_build_dir"
  apk_cleanup_dir=""

  echo "mode=apk-only"
  echo "apk=$apk_output_path"
  echo "versionCode=$version_code"
  echo "productStage=$product_stage"
}

if [[ "$mode" == check-java ]]; then
  check_dir="$(mktemp -d "${TMPDIR:-/tmp}/sakamoto-check-java.XXXXXX")"
  check_java_cleanup_dir="$check_dir"
  # shellcheck disable=SC2317
  cleanup_check_java() {
    if [[ -n "${check_java_cleanup_dir:-}" && -e "$check_java_cleanup_dir" ]]; then
      rm -rf -- "$check_java_cleanup_dir"
    fi
  }
  trap cleanup_check_java EXIT

  check_java_only "$check_dir"
  exit 0
fi

if [[ "$mode" == stage-only ]]; then
  build_native_stage
  exit 0
fi

if [[ "$mode" == apk-only ]]; then
  build_apk_only
  exit 0
fi

if [[ "$mode" == dry-run ]]; then
  echo "mode=dry-run"
  echo "vppRevision=$expected_revision"
  echo "stageDir=$stage_dir"
  echo "generatedVapiIncludeDir=$vapi_include_dir"
  echo "generatedVapiSource=$generated_vapi_header"
  echo "generatedVapiRequired=$SAKAMOTO_PRODUCT_VAPI_REQUIRED"
  echo "bridgeSource=$bridge_source"
  echo "pluginName=$plugin_name"
  echo "versionCode=$version_code"
  exit 0
fi

product_plugin="${SAKAMOTO_PRODUCT_PLUGIN:-$repo_root/build-output/product-vpp-android/lib/vpp_plugins/$plugin_build_name}"
[[ -f "$product_plugin" ]] || \
  die "production VPP plugin is missing: $product_plugin"
[[ "$(basename -- "$product_plugin")" == "$plugin_build_name" ]] || \
  die "production VPP plugin must be named $plugin_build_name before Android native packaging"

echo "Android product APK assembly is not enabled until the generated-VAPI JNI bridge and product plugin staging slice is present." >&2
echo "validated versionCode=$version_code vppRevision=$expected_revision plugin=$plugin_name" >&2
exit 2
