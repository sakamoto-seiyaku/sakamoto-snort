#!/usr/bin/env bash
set -euo pipefail

# SAKAMOTO-172 Android product build boundary.
#
# This script owns the Android product input boundary and the native staging
# seam. The stage-only path is the first real product build slice: it compiles
# the pinned VPP plugin and Product Core against production generated VAPI, then
# emits only the arm64-v8a inputs consumed by the APK assembler.

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)"
source "$repo_root/tools/product/toolchain-env.sh"
pin_file="$repo_root/src/product/vpp/pinned-vpp-revision.txt"
product_source_manifest="$repo_root/src/product/vpp/product-vpp-artifact.properties"
bridge_source="$repo_root/src/product/native/sakamoto_product_vapi.c"
jni_source="$repo_root/app/android-runtime/src/main/native/sakamoto_product_core_jni.c"
plugin_build_name="product_core_plugin.so"
plugin_name="libproduct_core_plugin.so"
build_variant="${ANDROID_RUNTIME_BUILD_VARIANT:-debug}"
case "$build_variant" in
  debug) apk_variant=debug; test_fault_hooks=ON ;;
  release-candidate) apk_variant=release-candidate; test_fault_hooks=OFF ;;
  final-release) apk_variant=release; test_fault_hooks=OFF ;;
  *) echo "Unsupported Android runtime build variant: $build_variant" >&2; exit 2 ;;
esac
root_batch_experiment="${SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT:-ON}"
root_verdict_batch_experiment="${SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_EXPERIMENT:-$root_batch_experiment}"
root_verdict_sender_default=sendmmsg
if [[ "$root_verdict_batch_experiment" == ON ]]; then root_verdict_sender_default=packed; fi
root_verdict_batch_mode="${SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE:-$root_verdict_sender_default}"
policy_qualification_counters="${SAKAMOTO_PRODUCT_POLICY_QUALIFICATION_COUNTERS:-$root_batch_experiment}"
android_pgo_mode="${SAKAMOTO_ANDROID_PGO_MODE:-OFF}"
android_pgo_dir="${SAKAMOTO_ANDROID_PGO_DIR:-/data/user/0/com.sakamoto.snort.androidruntime/cache/pgo}"
android_pgo_profdata="${SAKAMOTO_ANDROID_PGO_PROFDATA:-}"
android_pgo_profdata_sha256="none"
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
vpn_udp_batch_experiment="${SAKAMOTO_PRODUCT_VPN_UDP_BATCH_EXPERIMENT-ON}"
if [[ "$vpn_udp_batch_experiment" != ON && "$vpn_udp_batch_experiment" != OFF ]]; then
  echo "SAKAMOTO_PRODUCT_VPN_UDP_BATCH_EXPERIMENT must be ON or OFF" >&2
  exit 2
fi
vpn_large_segment_experiment="${SAKAMOTO_PRODUCT_VPN_LARGE_SEGMENT_EXPERIMENT:-ON}"
if [[ "$vpn_large_segment_experiment" != ON && "$vpn_large_segment_experiment" != OFF ]]; then
  echo "SAKAMOTO_PRODUCT_VPN_LARGE_SEGMENT_EXPERIMENT must be ON or OFF" >&2
  exit 2
fi
vpn_tun_mtu_default=1500
if [[ "$vpn_large_segment_experiment" == ON ]]; then vpn_tun_mtu_default=10000; fi
vpn_tun_mtu="${SAKAMOTO_PRODUCT_VPN_TUN_MTU:-$vpn_tun_mtu_default}"
case "$vpn_large_segment_experiment:$vpn_tun_mtu" in
  OFF:1500) vpn_tcp_mss=1360; vpn_buffer_data_default=2048 ;;
  ON:3000) vpn_tcp_mss=2940; vpn_buffer_data_default=3072 ;;
  ON:10000) vpn_tcp_mss=9940; vpn_buffer_data_default=10240 ;;
  *) echo "SAKAMOTO_PRODUCT_VPN_TUN_MTU must match OFF:1500 or ON:3000/10000" >&2; exit 2 ;;
esac
vpn_buffer_data_bytes="${SAKAMOTO_PRODUCT_VPN_BUFFER_DATA_BYTES:-$vpn_buffer_data_default}"
if [[ "$vpn_buffer_data_bytes" != 2048 && "$vpn_buffer_data_bytes" != 3072 &&
      "$vpn_buffer_data_bytes" != 10240 ]] || ((vpn_buffer_data_bytes <= vpn_tun_mtu)); then
  echo "SAKAMOTO_PRODUCT_VPN_BUFFER_DATA_BYTES must be 2048, 3072 or 10240 and exceed MTU" >&2
  exit 2
fi
vpn_buffer_virtual_only=OFF
if [[ "$vpn_buffer_data_bytes" == 10240 ]]; then vpn_buffer_virtual_only=ON; fi
vpn_tcp_buffer_experiment="${SAKAMOTO_PRODUCT_VPN_TCP_BUFFER_EXPERIMENT:-ON}"
if [[ "$vpn_tcp_buffer_experiment" != ON && "$vpn_tcp_buffer_experiment" != OFF ]]; then
  echo "SAKAMOTO_PRODUCT_VPN_TCP_BUFFER_EXPERIMENT must be ON or OFF" >&2
  exit 2
fi
vpn_tcp_window_default=262144
if [[ "$vpn_tcp_buffer_experiment" == OFF ]]; then vpn_tcp_window_default=131072; fi
vpn_tcp_window_bytes="${SAKAMOTO_PRODUCT_VPN_TCP_WINDOW_BYTES-$vpn_tcp_window_default}"
case "$vpn_tcp_window_bytes" in
  131072|262144) ;;
  *) echo "SAKAMOTO_PRODUCT_VPN_TCP_WINDOW_BYTES must be 131072|262144" >&2; exit 2 ;;
esac
vpn_tcp_commit_mss="${SAKAMOTO_PRODUCT_VPN_TCP_COMMIT_MSS-4}"
case "$vpn_tcp_commit_mss" in
  1|2|4|8) ;;
  *) echo "SAKAMOTO_PRODUCT_VPN_TCP_COMMIT_MSS must be 1|2|4|8" >&2; exit 2 ;;
esac
vpn_tcp_credit_pacing="${SAKAMOTO_PRODUCT_VPN_TCP_CREDIT_PACING-1}"
case "$vpn_tcp_credit_pacing" in
  0|1) ;;
  *) echo "SAKAMOTO_PRODUCT_VPN_TCP_CREDIT_PACING must be 0|1" >&2; exit 2 ;;
esac
vpn_reactor_cadence="${SAKAMOTO_PRODUCT_VPN_REACTOR_CADENCE-0}"
case "$vpn_reactor_cadence" in
  0|1|4) ;;
  *) echo "SAKAMOTO_PRODUCT_VPN_REACTOR_CADENCE must be 0|1|4" >&2; exit 2 ;;
esac
vpn_udp_batch_size="${SAKAMOTO_PRODUCT_VPN_UDP_BATCH_SIZE-16}"
case "$vpn_udp_batch_size" in
  16|32) ;;
  *) echo "SAKAMOTO_PRODUCT_VPN_UDP_BATCH_SIZE must be 16|32" >&2; exit 2 ;;
esac
if [[ "$vpn_tcp_buffer_experiment" == OFF && "$vpn_tcp_window_bytes" != 131072 ]]; then
  echo "256 KiB requires SAKAMOTO_PRODUCT_VPN_TCP_BUFFER_EXPERIMENT=ON" >&2
  exit 2
fi
vpn_tcp_buffer_bytes=32768
if [[ "$vpn_tcp_buffer_experiment" == ON ]]; then vpn_tcp_buffer_bytes=$vpn_tcp_window_bytes; fi
vpn_tcp_progress_experiment="${SAKAMOTO_PRODUCT_VPN_TCP_PROGRESS_EXPERIMENT-OFF}"
if [[ "$vpn_tcp_progress_experiment" != ON && "$vpn_tcp_progress_experiment" != OFF ]]; then
  echo "SAKAMOTO_PRODUCT_VPN_TCP_PROGRESS_EXPERIMENT must be ON or OFF" >&2
  exit 2
fi
vpn_tcp_batch_experiment="${SAKAMOTO_PRODUCT_VPN_TCP_BATCH_EXPERIMENT-OFF}"
if [[ "$vpn_tcp_batch_experiment" != ON && "$vpn_tcp_batch_experiment" != OFF ]]; then
  echo "SAKAMOTO_PRODUCT_VPN_TCP_BATCH_EXPERIMENT must be ON or OFF" >&2
  exit 2
fi
if [[ "$root_batch_experiment" != ON && "$root_batch_experiment" != OFF ]]; then
  echo "SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT must be ON or OFF" >&2
  exit 2
fi
if [[ "$policy_qualification_counters" != ON && "$policy_qualification_counters" != OFF ]]; then
  echo "SAKAMOTO_PRODUCT_POLICY_QUALIFICATION_COUNTERS must be ON or OFF" >&2
  exit 2
fi
if [[ "$root_verdict_batch_experiment" != ON && "$root_verdict_batch_experiment" != OFF ]]; then
  echo "SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_EXPERIMENT must be ON or OFF" >&2
  exit 2
fi
if [[ "$root_verdict_batch_experiment" == ON && "$root_batch_experiment" != ON ]]; then
  echo "Root verdict batching requires SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT=ON" >&2
  exit 2
fi
case "$root_verdict_batch_mode" in
  scalar|sendmmsg|packed) ;;
  *) echo "SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE must be scalar, sendmmsg or packed" >&2; exit 2 ;;
esac
if [[ "$root_verdict_batch_experiment" != ON && "$root_verdict_batch_mode" != sendmmsg ]]; then
  echo "Selecting a Root verdict sender requires SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_EXPERIMENT=ON" >&2
  exit 2
fi
if [[ "$root_batch_experiment" == ON ]]; then policy_qualification_counters=ON; fi
case "$android_pgo_mode" in
  OFF|GENERATE|USE) ;;
  *) echo "SAKAMOTO_ANDROID_PGO_MODE must be OFF, GENERATE, or USE (got: $android_pgo_mode)" >&2; exit 2 ;;
esac
if [[ "$android_pgo_mode" == USE ]]; then
  if [[ -z "$android_pgo_profdata" || ! -f "$android_pgo_profdata" ]]; then
    echo "SAKAMOTO_ANDROID_PGO_MODE=USE requires an existing SAKAMOTO_ANDROID_PGO_PROFDATA file" >&2
    exit 2
  fi
  android_pgo_profdata="$(realpath -e -- "$android_pgo_profdata")"
  android_pgo_profdata_sha256="$(sha256sum "$android_pgo_profdata" | awk '{print $1}')"
fi
expected_vpp_patch_series_count=19
expected_vpp_patch_series_sha256=f22d821fc594a989d88d2c29a032fd5ab37424756a10acb96f6bda2439bff8ac
expected_vpp_core_patch_series_count="$(
  sed -n 's/^vpp.core.patch.count=//p' "$product_source_manifest"
)"
expected_vpp_core_patch_series_sha256="$(
  sed -n 's/^vpp.core.patch.sha256=//p' "$product_source_manifest"
)"
default_stage_dir="$repo_root/build-output/android-vpp-runtime/stage"
default_version_state="$repo_root/build-output/android-vpp-runtime/version-code"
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

[[ -f "$pin_file" ]] || die "pinned VPP revision file is missing"
expected_revision="$(tr -d '[:space:]' < "$pin_file")"
[[ "$expected_revision" =~ ^[[:xdigit:]]{40}$ ]] || \
  die "pinned VPP revision is not a 40-character commit"

[[ -f "$bridge_source" ]] || die "production generated-VAPI bridge source is missing"
[[ -f "$jni_source" ]] || die "Product Core JNI bridge source is missing"

# Both directories are required as a pair for the APK-build boundary. In
# particular, an absent generated directory must not cause a fallback to a
# non-production ABI. Stage-only generates these headers from the pinned VPP
# API and validates them after the plugin build instead.
vapi_include_dir="${SAKAMOTO_PRODUCT_VAPI_INCLUDE_DIR:-}"
vapi_generated_dir="${SAKAMOTO_PRODUCT_VAPI_GENERATED_DIR:-}"
if [[ "$mode" != stage-only && "$mode" != apk-only && "$mode" != check-java ]]; then
  if [[ -z "$vapi_include_dir" || -z "$vapi_generated_dir" ]]; then
    die "generated VAPI inputs are required: set SAKAMOTO_PRODUCT_VAPI_INCLUDE_DIR and SAKAMOTO_PRODUCT_VAPI_GENERATED_DIR"
  fi
  [[ -d "$vapi_include_dir" ]] || \
    die "generated VAPI include directory is missing: $vapi_include_dir"
  [[ -d "$vapi_generated_dir" ]] || \
    die "generated VAPI directory is missing: $vapi_generated_dir"

  generated_vapi_header="$vapi_generated_dir/product_core.api.vapi.h"
  if [[ ! -f "$generated_vapi_header" ]]; then
    generated_vapi_header="$vapi_generated_dir/vapi/product_core.api.vapi.h"
  fi
  [[ -f "$generated_vapi_header" ]] || \
    die "generated VAPI product_core.api.vapi.h is missing"

  require_vapi_header() {
    local name="$1"
    if [[ ! -f "$vapi_include_dir/$name" &&
          ! -f "$vapi_include_dir/vapi/$name" &&
          ! -f "$vapi_generated_dir/$name" &&
          ! -f "$vapi_generated_dir/vapi/$name" ]]; then
      die "generated VAPI header is missing: $name"
    fi
  }
  require_vapi_header memclnt.api.vapi.h
  require_vapi_header vlib.api.vapi.h
fi

stage_dir="${SAKAMOTO_VPP_STAGE_DIR:-$default_stage_dir}"
if [[ "$mode" == stage-only && -z "${SAKAMOTO_VPP_STAGE_DIR:-}" ]]; then
  die "stage-only requires an explicit clean arm64 VPP stage in SAKAMOTO_VPP_STAGE_DIR"
fi
if [[ "$mode" != apk-only && "$mode" != check-java ]]; then
  [[ -d "$stage_dir" ]] || die "VPP stage directory is missing: $stage_dir"
  vpp_binary="$stage_dir/bin/vpp"
  [[ -f "$vpp_binary" && -x "$vpp_binary" ]] || \
    die "VPP stage does not contain an executable bin/vpp: $vpp_binary"
fi

stage_only_product_stage_input=""
if [[ "$mode" == stage-only || "$mode" == apk-only ]]; then
  if [[ "$mode" == apk-only && -z "${SAKAMOTO_ANDROID_PRODUCT_STAGE_DIR:-}" ]]; then
    die "apk-only requires an explicit product stage in SAKAMOTO_ANDROID_PRODUCT_STAGE_DIR"
  fi
  raw_product_stage_input="${SAKAMOTO_ANDROID_PRODUCT_STAGE_DIR:-$repo_root/build-output/android-product-stage}"
  raw_product_stage_leaf="$raw_product_stage_input"
  while [[ "$raw_product_stage_leaf" != "/" &&
            "$raw_product_stage_leaf" == */ ]]; do
    raw_product_stage_leaf="${raw_product_stage_leaf%/}"
  done
  [[ ! -L "$raw_product_stage_leaf" ]] || \
    die "refusing to use a symlink as the product stage output"
  stage_only_product_stage_input="$(realpath -m -- "$raw_product_stage_input" 2>/dev/null)" || \
    die "product stage directory cannot be canonicalized: $raw_product_stage_input"
  [[ "$stage_only_product_stage_input" != "/" ]] || \
    die "product stage directory cannot be the filesystem root"
fi

version_state_file="${SAKAMOTO_ANDROID_VERSION_STATE_FILE:-$default_version_state}"
version_state_dir="$(dirname -- "$version_state_file")"
version_code=""

if [[ "$mode" != check-java ]]; then
  if [[ -n "${SAKAMOTO_ANDROID_VERSION_CODE:-}" ]]; then
    version_code="$SAKAMOTO_ANDROID_VERSION_CODE"
    [[ "$version_code" =~ ^[1-9][0-9]*$ ]] || \
      die "SAKAMOTO_ANDROID_VERSION_CODE must be a positive integer"
  else
    previous_version=0
    if [[ -f "$version_state_file" ]]; then
      previous_version="$(tr -d '[:space:]' < "$version_state_file")"
      [[ "$previous_version" =~ ^[0-9]+$ ]] || \
        die "version state file is invalid: $version_state_file"
    fi
    # Seconds since epoch gives a new debug version even when a prior build was
    # produced on the same day; the state file handles same-second rebuilds.
    epoch_version="$(date +%s)"
    version_code=$((epoch_version > previous_version ? epoch_version : previous_version + 1))
  fi
  if [[ "$mode" != dry-run ]]; then
    mkdir -p -- "$version_state_dir"
    printf '%s\n' "$version_code" > "$version_state_file"
  fi
fi

export SAKAMOTO_PRODUCT_VAPI_REQUIRED=1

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
  local vpp_apigen
  local vapi_c_gen
  local vapi_cpp_gen
  local stage_include_dir
  local stage_host_tools
  local stage_manifest
  local stage_marker
  local stage_path
  local stage_symlink_target
  local stage_symlink_resolved
  local forbidden_stage_path
  local product_stage_parent
  local product_stage_name
  local product_stage_candidate
  local product_stage_lock
  local product_stage_lock_fd
  local python_bin
  local flock_bin
  local build_root
  local plugin_build
  local plugin_install
  local plugin_source
  local generated_vapi_header
  local cargo_target_dir
  local rust_library
  local jni_library
  local native_dir
  local generated_dir
  local marker
  local runtime_library
  local runtime_artifact
  local runtime_name
  local -a runtime_matches
  local source_head
  local source_status
  local vpp_patch_series_count
  local vpp_patch_series_sha256
  local vpp_profile
  local vpp_runtime_payload_bytes
  local measured_vpp_runtime_payload_bytes
  local vpp_runtime_closure_sha256
  local measured_vpp_runtime_closure_sha256
  local product_vpp_runtime_closure_sha256
  local product_artifact_id
  local product_api_identity
  local product_abi_version
  local product_api_version
  local vpp_binary_sha256
  local generated_api_json
  local generated_api_crc
  local product_api_crc
  local artifact_description
  local rust_dynamic
  local jni_dynamic
  local -a cmake_args
  local -a cargo_features=()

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

  [[ -n "$vpp_source_dir" ]] || \
    die "stage-only requires SAKAMOTO_VPP_SOURCE_DIR at the pinned revision"
  [[ -d "$vpp_source_dir" ]] || \
    die "VPP source directory is missing: $vpp_source_dir"
  stage_dir="$(realpath -e "$stage_dir" 2>/dev/null)" || \
    die "VPP stage directory cannot be canonicalized: $stage_dir"
  case "${stage_dir,,}" in
    *experiments*|*poc*) die "stage-only refuses experiment/POC VPP inputs" ;;
  esac
  stage_marker="$stage_dir/.sakamoto-android-vpp-stage"
  stage_manifest="$stage_dir/android-vpp-stage.properties"
  [[ -f "$stage_marker" && ! -L "$stage_marker" ]] || \
    die "VPP stage is missing its owned marker"
  [[ "$(<"$stage_marker")" == "sakamoto-android-vpp-stage/v1" ]] || \
    die "VPP stage has an invalid owned marker"
  [[ -f "$stage_manifest" && ! -L "$stage_manifest" ]] || \
    die "VPP stage manifest is missing"
  require_stage_manifest_line() {
    local expected_line="$1"
    grep -Fxq "$expected_line" "$stage_manifest" || \
      die "VPP stage manifest is missing: $expected_line"
  }
  require_stage_manifest_line "schema=sakamoto-android-vpp-stage/v1"
  require_stage_manifest_line "revision=$expected_revision"
  require_stage_manifest_line "profile=android-api31-arm64"
  require_stage_manifest_line "api=31"
  require_stage_manifest_line "abi=arm64-v8a"
  require_stage_manifest_line "binary=bin/vpp"
  require_stage_manifest_line "libraries=lib"
  require_stage_manifest_line "headers=include"
  require_stage_manifest_line "hostTools=host-tools"
  vpp_patch_series_count="$(sed -n 's/^patchSeriesCount=//p' "$stage_manifest")"
  vpp_patch_series_sha256="$(sed -n 's/^patchSeriesSha256=//p' "$stage_manifest")"
  vpp_core_patch_series_count="$(sed -n 's/^corePatchSeriesCount=//p' "$stage_manifest")"
  vpp_core_patch_series_sha256="$(sed -n 's/^corePatchSeriesSha256=//p' "$stage_manifest")"
  vpp_profile="$(strict_manifest_value "$stage_manifest" profile)"
  vpp_runtime_payload_bytes="$(strict_manifest_value "$stage_manifest" runtimePayloadBytes)"
  vpp_runtime_closure_sha256="$(strict_manifest_value "$stage_manifest" runtimeClosureSha256)"
  [[ "$vpp_patch_series_count" =~ ^[1-9][0-9]*$ ]] || \
    die "VPP stage manifest has an invalid patch series count"
  [[ "$vpp_patch_series_sha256" =~ ^[[:xdigit:]]{64}$ ]] || \
    die "VPP stage manifest has an invalid patch series hash"
  [[ "$vpp_patch_series_count" == "$expected_vpp_patch_series_count" ]] || \
    die "VPP stage manifest has an unexpected patch series count"
  [[ "$vpp_patch_series_sha256" == "$expected_vpp_patch_series_sha256" ]] || \
    die "VPP stage manifest has an unexpected patch series hash"
  [[ "$vpp_core_patch_series_count" == \
       "$expected_vpp_core_patch_series_count" ]] || \
    die "VPP stage manifest has an unexpected common-core patch count"
  [[ "$vpp_core_patch_series_sha256" == \
       "$expected_vpp_core_patch_series_sha256" ]] || \
    die "VPP stage manifest has an unexpected common-core patch hash"
  [[ "$vpp_profile" == android-api31-arm64 ]] || \
    die "VPP stage manifest has an unexpected profile"
  [[ "$vpp_runtime_payload_bytes" =~ ^[1-9][0-9]*$ ]] || \
    die "VPP stage manifest has an invalid runtime payload size"
  [[ "$vpp_runtime_closure_sha256" =~ ^[[:xdigit:]]{64}$ ]] || \
    die "VPP stage manifest has an invalid runtime closure hash"
  measured_vpp_runtime_payload_bytes="$(
    du -sb -- "$stage_dir/bin" "$stage_dir/lib" |
      awk '{ total += $1 } END { print total }'
  )"
  [[ "$vpp_runtime_payload_bytes" == "$measured_vpp_runtime_payload_bytes" ]] || \
    die "VPP stage runtime payload size does not match its artifact closure"
  measured_vpp_runtime_closure_sha256="$(
    for runtime_artifact in \
      "$stage_dir/bin/vpp" \
      "$stage_dir/lib/libsvm.so" \
      "$stage_dir/lib/libvapiclient.so" \
      "$stage_dir/lib/libvlib.so" \
      "$stage_dir/lib/libvlibapi.so" \
      "$stage_dir/lib/libvlibmemory.so" \
      "$stage_dir/lib/libvlibmemoryclient.so" \
      "$stage_dir/lib/libvnet.so" \
      "$stage_dir/lib/libvppinfra.so"; do
      sha256sum "$runtime_artifact" | awk '{ print $1 }'
    done | sha256sum | awk '{ print $1 }'
  )"
  [[ "$vpp_runtime_closure_sha256" == "$measured_vpp_runtime_closure_sha256" ]] || \
    die "VPP stage runtime closure hash does not match its artifacts"
  while IFS= read -r -d '' stage_path; do
    case "${stage_path,,}" in
      *poc*|*experiment*|*fixture*|*nfqueue*|*hev*|*sucre*)
        forbidden_stage_path="$stage_path"
        die "stage-only refuses POC/experiment artifact: $forbidden_stage_path"
        ;;
    esac
  done < <(cd "$stage_dir" && find . -mindepth 1 -print0)
  while IFS= read -r -d '' stage_path; do
    stage_symlink_target="$(readlink -- "$stage_path")" || \
      die "cannot read VPP stage symlink: $stage_path"
    [[ "$stage_symlink_target" != /* ]] || \
      die "VPP stage has an absolute symlink: $stage_path"
    stage_symlink_resolved="$(realpath -e "$stage_path" 2>/dev/null)" || \
      die "VPP stage has a dangling symlink: $stage_path"
    case "$stage_symlink_resolved" in
      "$stage_dir"/*) ;;
      *) die "VPP stage symlink escapes its stage: $stage_path" ;;
    esac
  done < <(find "$stage_dir" -type l -print0)
  stage_include_dir="$stage_dir/include"
  stage_host_tools="$stage_dir/host-tools"
  [[ -d "$stage_include_dir" ]] || die "VPP stage include directory is missing"
  [[ -x "$stage_host_tools/vppapigen" ]] || \
    die "VPP stage host tool vppapigen is missing"
  [[ -f "$stage_host_tools/vapi_c_gen.py" &&
     -f "$stage_host_tools/vapi_cpp_gen.py" ]] || \
    die "VPP stage VAPI generators are missing"
  for header in \
    vppinfra/clib.h \
    vlib/vlib.h \
    vlibapi/api.h \
    vlibmemory/api.h \
    vnet/plugin/plugin.h \
    vnet/vnet.h \
    vpp/app/version.h; do
    [[ -f "$stage_include_dir/$header" ]] || \
      die "VPP stage include is missing: $header"
  done
  for runtime_library in \
    libsvm.so \
    libvapiclient.so \
    libvlib.so \
    libvlibapi.so \
    libvlibmemory.so \
    libvlibmemoryclient.so \
    libvnet.so \
    libvppinfra.so; do
    [[ -f "$stage_dir/lib/$runtime_library" ||
       -L "$stage_dir/lib/$runtime_library" ]] || \
      die "VPP stage runtime library is missing: $runtime_library"
  done
  vpp_source_dir="$(realpath -e "$vpp_source_dir" 2>/dev/null)" || \
    die "VPP source directory cannot be canonicalized"
  case "${vpp_source_dir,,}" in
    *experiments*|*poc*) die "stage-only refuses experiment/POC VPP inputs" ;;
  esac
  [[ -d "$ndk_root" ]] || die "Android NDK directory is missing: $ndk_root"
  [[ "$android_api" == "31" ]] || \
    die "only Android API 31 is supported by the product stage"

  if ! command -v git >/dev/null 2>&1; then
    die "git is required to audit the pinned VPP checkout"
  fi
  if ! source_head="$(git -C "$vpp_source_dir" rev-parse HEAD 2>/dev/null)"; then
    die "VPP source directory is not a Git checkout: $vpp_source_dir"
  fi
  [[ "$source_head" == "$expected_revision" ]] || \
    die "VPP source checkout is not at pinned revision $expected_revision"
  source_status="$(git -C "$vpp_source_dir" status --porcelain 2>/dev/null)" || \
    die "cannot inspect VPP source checkout status: $vpp_source_dir"
  [[ -z "$source_status" ]] || \
    die "VPP source checkout must be clean: $vpp_source_dir"

  [[ -f "$vpp_source_dir/src/cmake/VPPConfig.cmake" ]] || \
    die "pinned VPP CMake integration is missing"
  vpp_apigen="$stage_host_tools/vppapigen"
  vapi_c_gen="$stage_host_tools/vapi_c_gen.py"
  vapi_cpp_gen="$stage_host_tools/vapi_cpp_gen.py"

  [[ -f "$toolchain_file" ]] || \
    die "Android NDK CMake toolchain is missing: $toolchain_file"
  [[ -x "$android_clang" ]] || \
    die "Android arm64 clang is missing: $android_clang"
  [[ -x "$llvm_ar" ]] || die "Android LLVM archiver is missing: $llvm_ar"
  [[ -x "$llvm_readelf" ]] || die "Android LLVM readelf is missing: $llvm_readelf"
  [[ -x "$llvm_strip" ]] || die "Android LLVM strip is missing: $llvm_strip"
  for tool in cmake ninja cargo rustc file readelf; do
    command -v "$tool" >/dev/null 2>&1 || die "required build tool is missing: $tool"
  done

  [[ -f "$stage_dir/lib/libvapiclient.so" ]] || \
    die "VPP stage is missing the VAPI client library"
  if ! compgen -G "$stage_dir/lib/*.so" >/dev/null; then
    die "VPP stage has no core shared libraries"
  fi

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
  source "$repo_root/tools/product/build-cache.sh"
  # shellcheck disable=SC2119
  product_configure_ccache
  local android_cache_slot="android/arm64-production"
  if [[ "$test_fault_hooks" == ON ]]; then
    android_cache_slot="android/arm64-debug-fault-hooks"
  fi
  product_open_build_cache "$repo_root" "$android_cache_slot" "$product_stage" \
    "target=$android_target" \
    "api=$android_api" \
    "ndk=$ndk_root" \
    "compiler=$android_clang" \
    "compiler_version=$($android_clang --version | head -n 1)" \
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
  plugin_build="$build_root/product-plugin-build"
  plugin_install="$build_root/product-plugin-install"

  if [[ -n "$python_path" ]]; then
    export PYTHONPATH="$python_path${PYTHONPATH:+:$PYTHONPATH}"
  fi
  export CC_aarch64_linux_android="$android_clang"
  export AR_aarch64_linux_android="$llvm_ar"
  export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$android_clang"
  svi_ffi_lib="$(bash "$repo_root/tools/product/build-svi-ffi.sh" \
    --target "$android_target" \
    --out-dir "$build_root/svi-ffi" \
    --ar "$llvm_ar" \
    --cargo-target-dir "$cargo_target_dir")"
  cmake_args=(
    -S "$repo_root/src/product/vpp"
    -B "$plugin_build"
    -G Ninja
    "-DPython3_EXECUTABLE=$python_bin"
    "-DSAKAMOTO_SVI_FFI_LIB=$svi_ffi_lib"
    -DCMAKE_BUILD_TYPE=Release
    "-DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=$test_fault_hooks"
    "-DCMAKE_TOOLCHAIN_FILE=$toolchain_file"
    "-DANDROID_STL=c++_static"
    -DANDROID_ABI=arm64-v8a
    "-DANDROID_PLATFORM=android-$android_api"
    -DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON
    "-DVPP_SOURCE_DIR=$vpp_source_dir"
    "-DVPP_INCLUDE_DIR=$stage_include_dir"
    "-DVPP_APIGEN=$vpp_apigen"
    "-DVPP_VAPI_C_GEN=$vapi_c_gen"
    "-DVPP_VAPI_CPP_GEN=$vapi_cpp_gen"
    "-DVPP_LIBRARY_DIR=$stage_dir/lib"
    "-DSAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT=$root_batch_experiment"
    "-DSAKAMOTO_PRODUCT_VPN_UDP_BATCH_EXPERIMENT=$vpn_udp_batch_experiment"
    "-DSAKAMOTO_PRODUCT_VPN_TCP_BATCH_EXPERIMENT=$vpn_tcp_batch_experiment"
    "-DSAKAMOTO_PRODUCT_VPN_TCP_PROGRESS_EXPERIMENT=$vpn_tcp_progress_experiment"
    "-DSAKAMOTO_PRODUCT_VPN_TCP_WINDOW_BYTES=$vpn_tcp_window_bytes"
    "-DSAKAMOTO_PRODUCT_VPN_TCP_COMMIT_MSS=$vpn_tcp_commit_mss"
    "-DSAKAMOTO_PRODUCT_VPN_TCP_CREDIT_PACING=$vpn_tcp_credit_pacing"
    "-DSAKAMOTO_PRODUCT_VPN_REACTOR_CADENCE=$vpn_reactor_cadence"
    "-DSAKAMOTO_PRODUCT_VPN_UDP_BATCH_SIZE=$vpn_udp_batch_size"
    "-DSAKAMOTO_PRODUCT_VPN_TCP_BUFFER_EXPERIMENT=$vpn_tcp_buffer_experiment"
    "-DSAKAMOTO_PRODUCT_VPN_LARGE_SEGMENT_EXPERIMENT=$vpn_large_segment_experiment"
    "-DSAKAMOTO_PRODUCT_VPN_TUN_MTU=$vpn_tun_mtu"
    "-DSAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_EXPERIMENT=$root_verdict_batch_experiment"
    "-DSAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE=$root_verdict_batch_mode"
    "-DSAKAMOTO_PRODUCT_POLICY_QUALIFICATION_COUNTERS=$policy_qualification_counters"
    "-DSAKAMOTO_PRODUCT_ANDROID_PGO_MODE=$android_pgo_mode"
    "-DSAKAMOTO_PRODUCT_ANDROID_PGO_DIR=$android_pgo_dir"
    "-DSAKAMOTO_PRODUCT_ANDROID_PGO_PROFDATA=$android_pgo_profdata"
    -DCMAKE_INSTALL_LIBDIR=lib
    "-DCMAKE_INSTALL_PREFIX=$plugin_install"
  )
  product_configure_cached "$plugin_build" "${cmake_args[@]}"
  # VPP_LIBRARY_DIR is the exact runtime library input directory, not the
  # temporary CMake install destination. Build the plugin in place so the
  # clean input stage is never mutated by an install rule.
  cmake --build "$plugin_build" --target product_core_plugin \
    --parallel "${SAKAMOTO_ANDROID_BUILD_JOBS:-2}"
  local setting expected
  # Check the effective HEV options after Ninja's possible auto-reconfigure.
  for setting in "UDP_BATCH=$vpn_udp_batch_experiment" "TCP_BATCH=$vpn_tcp_batch_experiment" \
                 "TCP_PROGRESS=$vpn_tcp_progress_experiment" "TCP_BUFFER=$vpn_tcp_buffer_experiment"; do
    expected="SAKAMOTO_PRODUCT_VPN_${setting%=*}_EXPERIMENT:BOOL=${setting#*=}"
    if ! grep -Fxq "$expected" "$plugin_build/CMakeCache.txt"; then
      echo "HEV cache does not match requested $expected" >&2
      exit 2
    fi
  done
  for setting in "TCP_WINDOW_BYTES=$vpn_tcp_window_bytes" \
                 "TCP_COMMIT_MSS=$vpn_tcp_commit_mss" \
                 "TCP_CREDIT_PACING=$vpn_tcp_credit_pacing" \
                 "REACTOR_CADENCE=$vpn_reactor_cadence" \
                 "UDP_BATCH_SIZE=$vpn_udp_batch_size"; do
    expected="SAKAMOTO_PRODUCT_VPN_${setting%=*}:STRING=${setting#*=}"
    if ! grep -Fxq "$expected" "$plugin_build/CMakeCache.txt"; then
      echo "HEV cache does not match requested $expected" >&2
      exit 2
    fi
  done
  if ! grep -Fxq "SAKAMOTO_PRODUCT_ANDROID_PGO_MODE:STRING=$android_pgo_mode" "$plugin_build/CMakeCache.txt"; then
    echo "Android PGO cache does not match requested SAKAMOTO_PRODUCT_ANDROID_PGO_MODE=$android_pgo_mode" >&2
    exit 2
  fi
  plugin_source="$plugin_build/lib/vpp_plugins/$plugin_build_name"
  [[ -f "$plugin_source" ]] || \
    die "production VPP plugin was not built: $plugin_source"
  generated_vapi_header="$plugin_build/CMakeFiles/vpp-api/vapi/product_core.api.vapi.h"
  [[ -f "$generated_vapi_header" ]] || \
    die "production generated VAPI header was not produced"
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

  export CC_aarch64_linux_android="$android_clang"
  export AR_aarch64_linux_android="$llvm_ar"
  export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$android_clang"
  export SAKAMOTO_PRODUCT_VAPI_SOURCE="$vpp_source_dir/src/vpp-api/vapi/vapi.c"
  export SAKAMOTO_PRODUCT_VAPI_INCLUDE_DIR="$stage_include_dir"
  export SAKAMOTO_PRODUCT_VAPI_GENERATED_DIR="$plugin_build/CMakeFiles/vpp-api"
  export SAKAMOTO_PRODUCT_VAPI_LIBRARY_DIR="$stage_dir/lib"
  export SAKAMOTO_PRODUCT_VAPI_REQUIRED=1
  export CARGO_TARGET_DIR="$cargo_target_dir"
  if [[ "$test_fault_hooks" == ON ]]; then
    cargo_features=(--features test-fault-hooks)
  fi
  local android_rustflags="${CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS:-}"
  if [[ "$android_rustflags" != *max-page-size=16384* ]]; then
    android_rustflags="${android_rustflags:+$android_rustflags }-C link-arg=-Wl,-z,max-page-size=16384"
  fi
  if [[ "$android_rustflags" != *common-page-size=16384* ]]; then
    android_rustflags="${android_rustflags:+$android_rustflags }-C link-arg=-Wl,-z,common-page-size=16384"
  fi
  export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="$android_rustflags"
  cargo build --locked --offline --release -p sakamoto-product-core --lib --target "$android_target" "${cargo_features[@]}"
  cargo build --locked --offline --release \
    --manifest-path "$repo_root/crates/sakamoto-ui-android/Cargo.toml" \
    --target "$android_target"
  rust_library="$cargo_target_dir/$android_target/release/libsakamoto_product_core.so"
  nsh_ui_library="$cargo_target_dir/$android_target/release/libnsh.so"
  [[ -f "$rust_library" ]] || die "Android Product Core artifact was not produced"
  [[ -f "$nsh_ui_library" ]] || die "Android NSH UI artifact (libnsh.so) was not produced"

  native_dir="$product_stage_candidate/lib/arm64-v8a"
  generated_dir="$product_stage_candidate/generated-vapi/vapi"
  mkdir -p -- "$native_dir" "$generated_dir"
  install -m 0755 "$vpp_binary" "$native_dir/libvpp_runtime.so"
  vpp_binary_sha256="$(sha256sum "$native_dir/libvpp_runtime.so" | awk '{print $1}')"
  [[ "$vpp_binary_sha256" =~ ^[[:xdigit:]]{64}$ ]] || \
    die "installed Product Core VPP executable hash is invalid"
  for runtime_library in \
    libsvm.so \
    libvapiclient.so \
    libvlib.so \
    libvlibapi.so \
    libvlibmemory.so \
    libvlibmemoryclient.so \
    libvnet.so \
    libvppinfra.so; do
    runtime_matches=("$stage_dir/lib/${runtime_library}"*)
    [[ -e "${runtime_matches[0]}" || -L "${runtime_matches[0]}" ]] || \
      die "VPP stage runtime library family is missing: $runtime_library"
    for runtime_artifact in "${runtime_matches[@]}"; do
      [[ -e "$runtime_artifact" || -L "$runtime_artifact" ]] || continue
      runtime_name="$(basename -- "$runtime_artifact")"
      if [[ -L "$runtime_artifact" ]]; then
        # Keep the SONAME symlink and its versioned target together. Android's
        # dynamic linker resolves the NEEDED name recorded by the VPP objects.
        cp -a -- "$runtime_artifact" "$native_dir/$runtime_name"
      else
        install -m 0755 "$runtime_artifact" "$native_dir/$runtime_name"
      fi
    done
    [[ -e "$native_dir/$runtime_library" || -L "$native_dir/$runtime_library" ]] || \
      die "product stage omitted VPP runtime library: $runtime_library"
  done
  install -m 0755 "$rust_library" "$native_dir/libsakamoto_product_core.so"
  install -m 0755 "$nsh_ui_library" "$native_dir/libnsh.so"
  jni_library="$native_dir/libsakamoto_runtime_control.so"
  product_configure_cached "$build_root/jni-build" \
    -S "$repo_root/app/android-runtime/src/main/native" \
    -B "$build_root/jni-build" -G Ninja \
    "-DCMAKE_TOOLCHAIN_FILE=$toolchain_file" \
    -DANDROID_ABI=arm64-v8a "-DANDROID_PLATFORM=android-$android_api" \
    -DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON \
    "-DSAKAMOTO_PRODUCT_CORE_LIBRARY=$rust_library"
  cmake --build "$build_root/jni-build" --parallel "${SAKAMOTO_ANDROID_BUILD_JOBS:-2}"
  install -m 0755 "$build_root/jni-build/libsakamoto_runtime_control.so" "$jni_library"
  [[ -f "$jni_library" ]] || die "Product Core JNI library was not produced"
  # Android PackageManager recognizes only lib/<abi>/lib*.so as native
  # payload. Use the linker-prefixed installed name required by that boundary.
  install -m 0755 "$plugin_source" "$native_dir/$plugin_name"
  # Optional exact unstripped companion for offline profiling. Only staged
  # copies below are stripped; the compilation cache stays reusable.
  if [[ -n "${SAKAMOTO_ANDROID_PRODUCT_SYMBOLS_DIR:-}" ]]; then
    [[ "$SAKAMOTO_ANDROID_PRODUCT_SYMBOLS_DIR" == /* ]] || \
      die "SAKAMOTO_ANDROID_PRODUCT_SYMBOLS_DIR must be absolute"
    mkdir -p -- "$SAKAMOTO_ANDROID_PRODUCT_SYMBOLS_DIR"
    install -m 0755 "$plugin_source" "$SAKAMOTO_ANDROID_PRODUCT_SYMBOLS_DIR/$plugin_name"
  fi
  install -m 0644 "$generated_vapi_header" "$generated_dir/product_core.api.vapi.h"

  verify_android_elf_16k_safety() {
    local elf_path="$1"
    local load_count=0
    local line align_tok align_val
    while IFS= read -r line; do
      case "$line" in
        *LOAD*)
          # Only match program header rows starting with LOAD (leading spaces allowed).
          read -r first_col _ <<< "$line"
          [[ "$first_col" == "LOAD" ]] || continue
          align_tok="${line##* }"
          [[ "$align_tok" =~ ^0x[[:xdigit:]]+$|^[0-9]+$ ]] || \
            die "Android ELF has unparseable PT_LOAD alignment ($align_tok): $elf_path"
          align_val=$(( align_tok ))
          (( align_val >= 16384 )) || \
            die "Android ELF failed 16 KiB PT_LOAD alignment gate ($align_tok < 0x4000): $elf_path"
          load_count=$(( load_count + 1 ))
          ;;
      esac
    done < <("$llvm_readelf" -lW "$elf_path" 2>/dev/null)
    (( load_count > 0 )) || \
      die "Android ELF has no PT_LOAD segments: $elf_path"
    if "$llvm_readelf" -dW "$elf_path" | grep -q "STATIC_TLS"; then
      die "Android ELF contains forbidden STATIC_TLS (dlopen crash risk): $elf_path"
    fi
    if "$llvm_readelf" -rW "$elf_path" | grep -q "R_AARCH64_IRELATIVE"; then
      die "Android ELF contains forbidden R_AARCH64_IRELATIVE (IFUNC): $elf_path"
    fi
  }

  for artifact in \
    "$native_dir/libsakamoto_product_core.so" \
    "$native_dir/libnsh.so" \
    "$native_dir/libsakamoto_runtime_control.so" \
    "$native_dir/$plugin_name"; do
    "$llvm_strip" --strip-unneeded "$artifact" || \
      die "failed to strip Android product ELF: $artifact"
    verify_android_elf_16k_safety "$artifact"
  done
  for runtime_elf in \
    "$native_dir/libvpp_runtime.so" \
    "$native_dir/libsvm.so" \
    "$native_dir/libvapiclient.so" \
    "$native_dir/libvlib.so" \
    "$native_dir/libvlibapi.so" \
    "$native_dir/libvlibmemory.so" \
    "$native_dir/libvlibmemoryclient.so" \
    "$native_dir/libvnet.so" \
    "$native_dir/libvppinfra.so"; do
    verify_android_elf_16k_safety "$runtime_elf"
  done

  product_vpp_runtime_closure_sha256="$(
    for runtime_artifact in \
      "$native_dir/libvpp_runtime.so" \
      "$native_dir/libsvm.so" \
      "$native_dir/libvapiclient.so" \
      "$native_dir/libvlib.so" \
      "$native_dir/libvlibapi.so" \
      "$native_dir/libvlibmemory.so" \
      "$native_dir/libvlibmemoryclient.so" \
      "$native_dir/libvnet.so" \
      "$native_dir/libvppinfra.so"; do
      sha256sum "$runtime_artifact" | awk '{ print $1 }'
    done | sha256sum | awk '{ print $1 }'
  )"
  [[ "$product_vpp_runtime_closure_sha256" == "$vpp_runtime_closure_sha256" ]] || \
    die "product stage VPP runtime closure differs from its clean input stage"

  for artifact in "$native_dir"/*.so*; do
    [[ -e "$artifact" || -L "$artifact" ]] || continue
    artifact_description="$($llvm_readelf -h "$artifact" 2>/dev/null)" || \
      die "cannot inspect staged ELF: $artifact"
    [[ "$artifact_description" == *ELF64* && "$artifact_description" == *AArch64* ]] || \
      die "staged artifact is not an AArch64 ELF: $artifact"
  done
  rust_dynamic="$($llvm_readelf -d "$rust_library" 2>/dev/null)" || \
    die "cannot inspect Product Core dynamic dependencies"
  [[ "$rust_dynamic" != *'libvapiclient.so'* && "$rust_dynamic" == *'libvlibmemoryclient.so'* ]] || \
    die "Product Core does not use the private patched VAPI client"
  jni_dynamic="$($llvm_readelf -d "$jni_library" 2>/dev/null)" || \
    die "cannot inspect Product Core JNI dynamic dependencies"
  [[ "$jni_dynamic" == *'libsakamoto_product_core.so'* ]] || \
    die "Product Core JNI bridge does not link libsakamoto_product_core.so"
  validate_product_stage_symlinks() {
    local root="$1"
    local link target resolved
    while IFS= read -r -d '' link; do
      target="$(readlink -- "$link")" || \
        die "cannot read product stage symlink: $link"
      [[ "$target" != /* ]] || \
        die "product stage has an absolute symlink: $link"
      resolved="$(realpath -e "$link" 2>/dev/null)" || \
        die "product stage has a dangling symlink: $link"
      case "$resolved" in
        "$root"/*) ;;
        *) die "product stage symlink escapes its stage: $link" ;;
      esac
    done < <(find "$root" -type l -print0)
  }
  validate_product_stage_symlinks "$product_stage_candidate"
  # Audit the distribution closure, not temporary compiler inputs. The pinned
  # owner-inline HEV fork is linked into the allowlisted Product plugin; its
  # source/archive build tree is not an APK payload or an external HEV DSO.
  # The persistent compilation cache is outside the candidate distribution.
  # Never delete it during stage publication or a failed build's cleanup.
  forbidden_stage_path=""
  while IFS= read -r -d '' stage_path; do
    case "${stage_path,,}" in
      *poc*|*experiment*|*fixture*|*hev*|*sucre*)
        forbidden_stage_path="$stage_path"
        die "retired or POC artifact entered product stage: $forbidden_stage_path"
        ;;
    esac
  done < <(cd "$product_stage_candidate" && find . -mindepth 1 -print0)
  local nsh_git_rev=""
  nsh_git_rev="$(PYTHONDONTWRITEBYTECODE=1 "$python_bin" -B - "$repo_root/crates/sakamoto-ui-android/Cargo.lock" <<'PY'
import re, sys
from pathlib import Path
text = Path(sys.argv[1]).read_text(encoding="utf-8")
m = re.search(r'name\s*=\s*"nsh-platform-android".*?source\s*=\s*"git\+[^#]+#([0-9a-f]{40})"', text, re.S)
print(m.group(1) if m else "unknown")
PY
)"
  marker="$product_stage_candidate/.sakamoto-android-product-stage"
  printf '%s\n' 'sakamoto-android-product-stage/v1' >"$marker"
  cat >"$product_stage_candidate/product-stage.properties" <<EOF
schema=sakamoto-android-product-stage/v1
abi=arm64-v8a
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
domainMatcher=valkey-rax-05a9c29c62538519d870d6512978f80ac58a758f-vpp-fallible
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
generatedVapi=generated-vapi/vapi/product_core.api.vapi.h
bridgeSource=src/product/native/sakamoto_product_vapi.c
EOF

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
  echo "productCore=$product_stage/lib/arm64-v8a/libsakamoto_product_core.so"
  echo "runtimeControl=$product_stage/lib/arm64-v8a/libsakamoto_runtime_control.so"
  echo "productPlugin=$product_stage/lib/arm64-v8a/$plugin_name"
}

build_apk_only() {
  local product_stage_input="$stage_only_product_stage_input"
  local product_stage
  local product_stage_lock
  local product_stage_lock_fd
  local product_marker
  local product_manifest
  local vpp_patch_series_count
  local vpp_patch_series_sha256
  local native_dir
  local plugin_source
  local stage_path
  local symlink_target
  local symlink_resolved
  local forbidden_path
  local android_api=31
  local target_api=36
  if [[ -n "${SAKAMOTO_ANDROID_NDK_ROOT:-}" ]]; then
    ANDROID_NDK_ROOT="$SAKAMOTO_ANDROID_NDK_ROOT"
  fi
  sakamoto_resolve_android_ndk_root || die "Android NDK is missing"
  local ndk_root="$ANDROID_NDK_ROOT"
  local ndk_llvm_bin
  ndk_llvm_bin="$(sakamoto_resolve_ndk_llvm_bin)" || die "Android NDK LLVM bin is missing"
  local android_jar
  android_jar="$(resolve_android_jar_path)"
  local aapt2="${SAKAMOTO_ANDROID_AAPT2:-}"
  if [[ -z "$aapt2" ]]; then
    aapt2="$(sakamoto_resolve_android_build_tool aapt2)" || die "aapt2 is missing (set SAKAMOTO_ANDROID_BUILD_TOOLS or SAKAMOTO_ANDROID_AAPT2)"
  fi
  local d8="${SAKAMOTO_ANDROID_D8:-}"
  if [[ -z "$d8" ]]; then
    d8="$(sakamoto_resolve_android_build_tool d8)" || die "d8 is missing (set SAKAMOTO_ANDROID_BUILD_TOOLS or SAKAMOTO_ANDROID_D8)"
  fi
  local zipalign="${SAKAMOTO_ANDROID_ZIPALIGN:-}"
  if [[ -z "$zipalign" ]]; then
    zipalign="$(sakamoto_resolve_android_build_tool zipalign)" || die "zipalign is missing (set SAKAMOTO_ANDROID_BUILD_TOOLS or SAKAMOTO_ANDROID_ZIPALIGN)"
  fi
  local apksigner_jar="${SAKAMOTO_ANDROID_APKSIGNER_JAR:-}"
  if [[ -z "$apksigner_jar" ]]; then
    apksigner_jar="$(sakamoto_resolve_apksigner_jar)" || die "apksigner.jar is missing (set SAKAMOTO_ANDROID_BUILD_TOOLS or SAKAMOTO_ANDROID_APKSIGNER_JAR)"
  fi
  local d8_jar="${SAKAMOTO_ANDROID_D8_JAR:-}"
  local debug_key
  debug_key="$(sakamoto_resolve_android_debug_signing_file testkey.pk8 SAKAMOTO_ANDROID_DEBUG_KEY)"
  local debug_cert
  debug_cert="$(sakamoto_resolve_android_debug_signing_file testkey.x509.pem SAKAMOTO_ANDROID_DEBUG_CERT)"
  local llvm_readelf="$ndk_llvm_bin/llvm-readelf"
  local strings_bin
  local java_bin
  local javac_bin
  local java_home
  local zip_bin
  local apk_output_input="${SAKAMOTO_ANDROID_APK_OUTPUT_DIR:-$repo_root/app/android-runtime/build/outputs}"
  local apk_output_dir
  local apk_output_path
  local apk_build_dir
  local source_sets="$repo_root/app/android-runtime/src"
  local manifest_input="$source_sets/main/AndroidManifest.xml"
  local -a java_source_dirs=("$source_sets/main/java")
  local -a signing_args
  local classes_dir
  local dex_dir
  local payload_root
  local payload_assets
  local payload_lib
  local unsigned_apk
  local aligned_apk
  local signed_apk
  local artifact
  local elf_header
  local jni_dynamic
  local native_library
  local javac_log
  local javac_support_dir
  local javac_support_jar
  local -a java_sources
  local -a class_files
  local -a d8_outputs
  local -a d8_command
  local -a bytecode_state_command
  local d8_identity
  local bytecode_cache
  local product_artifact_id
  local product_api_identity
  local product_abi_version
  local product_api_version
  local vpp_binary_sha256
  local vpp_profile
  local vpp_runtime_payload_bytes
  local vpp_runtime_closure_sha256
  local measured_vpp_runtime_closure_sha256
  local product_api_crc
  local plugin_strings
  local plugin_api_identities

  [[ -n "$product_stage_input" ]] || \
    die "apk-only requires an explicit product stage"
  # Use the publisher's sibling lock, which survives atomic stage replacement.
  product_stage="$product_stage_input"
  product_stage_lock="$(dirname -- "$product_stage")/.$(basename -- "$product_stage").lock"
  [[ ! -L "$product_stage_lock" ]] || die "product stage lock path is a symlink"
  exec {product_stage_lock_fd}>>"$product_stage_lock" || die "cannot open product stage lock"
  flock -s "$product_stage_lock_fd" || die "cannot acquire shared product stage lock"
  [[ -d "$product_stage" && ! -L "$product_stage" ]] || \
    die "product stage directory is not a real directory: $product_stage"
  case "${product_stage,,}" in
    *experiments*|*poc*) die "apk-only refuses experiment/POC product stage" ;;
  esac

  product_marker="$product_stage/.sakamoto-android-product-stage"
  product_manifest="$product_stage/product-stage.properties"
  [[ -f "$product_marker" && ! -L "$product_marker" ]] || \
    die "product stage is missing its owned marker"
  [[ "$(<"$product_marker")" == "sakamoto-android-product-stage/v1" ]] || \
    die "product stage has an invalid owned marker"
  [[ -f "$product_manifest" && ! -L "$product_manifest" ]] || \
    die "product stage manifest is missing"
  for manifest_key in artifactId apiIdentity abiVersion apiVersion vppBinarySha256 quicCrypto quicVersion; do
    strict_manifest_value "$product_manifest" "$manifest_key" >/dev/null
  done
  require_product_manifest_line() {
    local expected_line="$1"
    grep -Fxq "$expected_line" "$product_manifest" || \
      die "product stage manifest is missing: $expected_line"
  }
  require_product_manifest_line "schema=sakamoto-android-product-stage/v1"
  require_product_manifest_line "abi=arm64-v8a"
  require_product_manifest_line "androidApi=$android_api"
  require_product_manifest_line "vppRevision=$expected_revision"
  require_product_manifest_line "testFaultHooks=$test_fault_hooks"
  local staged_batch staged_verdict_batch staged_verdict_mode staged_qualification staged_vpn_large_segment
  local staged_vpn_udp_batch staged_vpn_tcp_batch staged_vpn_tcp_progress
  staged_vpn_udp_batch="$(strict_manifest_value "$product_manifest" vpnUdpBatchExperiment)"
  staged_vpn_tcp_batch="$(strict_manifest_value "$product_manifest" vpnTcpBatchExperiment)"
  staged_vpn_tcp_progress="$(strict_manifest_value "$product_manifest" vpnTcpProgressExperiment)"
  local staged_vpn_tcp_commit_mss
  staged_vpn_tcp_commit_mss="$(strict_manifest_value "$product_manifest" vpnTcpCommitMss)"
  local staged_vpn_tcp_credit_pacing
  staged_vpn_tcp_credit_pacing="$(strict_manifest_value "$product_manifest" vpnTcpCreditPacing)"
  local staged_vpn_reactor_cadence
  staged_vpn_reactor_cadence="$(strict_manifest_value "$product_manifest" vpnReactorCadence)"
  local staged_vpn_udp_batch_size
  staged_vpn_udp_batch_size="$(strict_manifest_value "$product_manifest" vpnUdpBatchSize)"
  # Missing buffer fields describe the legacy 32 KiB payload, even though new
  # builds default to ON. Keep that identity so apk-only rejects stale stages.
  local staged_vpn_tcp_buffer staged_vpn_tcp_buffer_bytes
  staged_vpn_tcp_buffer="$(sed -n 's/^vpnTcpBufferExperiment=//p' "$product_manifest")"
  staged_vpn_tcp_buffer_bytes="$(sed -n 's/^vpnTcpBufferBytes=//p' "$product_manifest")"
  staged_vpn_tcp_buffer="${staged_vpn_tcp_buffer:-OFF}"
  staged_vpn_tcp_buffer_bytes="${staged_vpn_tcp_buffer_bytes:-32768}"
  staged_vpn_large_segment="$(sed -n 's/^vpnLargeSegmentExperiment=//p' "$product_manifest")"
  staged_vpn_large_segment="${staged_vpn_large_segment:-OFF}"
  local staged_vpn_mtu staged_vpn_mss staged_vpn_buffer staged_vpn_virtual
  staged_vpn_mtu="$(sed -n 's/^vpnTunMtu=//p' "$product_manifest")"
  staged_vpn_mss="$(sed -n 's/^vpnTcpMss=//p' "$product_manifest")"
  staged_vpn_buffer="$(sed -n 's/^vpnBufferDataBytes=//p' "$product_manifest")"
  staged_vpn_mtu="${staged_vpn_mtu:-1500}"
  staged_vpn_mss="${staged_vpn_mss:-1360}"
  staged_vpn_buffer="${staged_vpn_buffer:-2048}"
  staged_vpn_virtual="$(sed -n 's/^vpnBufferVirtualOnly=//p' "$product_manifest")"
  staged_vpn_virtual="${staged_vpn_virtual:-OFF}"
  staged_batch="$(sed -n 's/^rootBatchExperiment=//p' "$product_manifest")"
  staged_verdict_batch="$(sed -n 's/^rootVerdictBatchExperiment=//p' "$product_manifest")"
  staged_verdict_batch="${staged_verdict_batch:-OFF}"
  staged_verdict_mode="$(sed -n 's/^rootVerdictBatchMode=//p' "$product_manifest")"
  staged_verdict_mode="${staged_verdict_mode:-sendmmsg}"
  staged_qualification="$(sed -n 's/^policyQualificationCounters=//p' "$product_manifest")"
  staged_pgo_mode="$(sed -n 's/^androidPgoMode=//p' "$product_manifest")"
  staged_pgo_sha256="$(sed -n 's/^androidPgoProfdataSha256=//p' "$product_manifest")"
  staged_batch="${staged_batch:-OFF}"
  staged_qualification="${staged_qualification:-OFF}"
  staged_pgo_mode="${staged_pgo_mode:-OFF}"
  staged_pgo_sha256="${staged_pgo_sha256:-none}"
  [[ "$staged_batch" == "$root_batch_experiment" &&
     "$staged_vpn_udp_batch" == "$vpn_udp_batch_experiment" &&
     "$staged_vpn_tcp_batch" == "$vpn_tcp_batch_experiment" &&
     "$staged_vpn_tcp_progress" == "$vpn_tcp_progress_experiment" &&
     "$staged_vpn_tcp_commit_mss" == "$vpn_tcp_commit_mss" &&
     "$staged_vpn_tcp_credit_pacing" == "$vpn_tcp_credit_pacing" &&
     "$staged_vpn_reactor_cadence" == "$vpn_reactor_cadence" &&
     "$staged_vpn_udp_batch_size" == "$vpn_udp_batch_size" &&
     "$staged_vpn_tcp_buffer" == "$vpn_tcp_buffer_experiment" &&
     "$staged_vpn_tcp_buffer_bytes" == "$vpn_tcp_buffer_bytes" &&
     "$staged_vpn_large_segment" == "$vpn_large_segment_experiment" &&
     "$staged_vpn_mtu" == "$vpn_tun_mtu" &&
     "$staged_vpn_mss" == "$vpn_tcp_mss" &&
     "$staged_vpn_buffer" == "$vpn_buffer_data_bytes" &&
     "$staged_vpn_virtual" == "$vpn_buffer_virtual_only" &&
     "$staged_verdict_batch" == "$root_verdict_batch_experiment" &&
     "$staged_verdict_mode" == "$root_verdict_batch_mode" &&
     "$staged_qualification" == "$policy_qualification_counters" &&
     "$staged_pgo_mode" == "$android_pgo_mode" &&
     "$staged_pgo_sha256" == "$android_pgo_profdata_sha256" ]] || \
    die "product stage batch/qualification flags do not match this APK request"
  product_artifact_id="$(strict_manifest_value "$product_source_manifest" artifact.id)"
  product_api_identity="$(strict_manifest_value "$product_source_manifest" product.api.identity)"
  product_abi_version="$(strict_manifest_value "$product_source_manifest" product.abi.version)"
  product_api_version="$(strict_manifest_value "$product_source_manifest" product.api.version)"
  [[ "$product_artifact_id" =~ ^[^[:space:]=]+$ ]] || \
    die "source product artifact identity has an invalid format"
  [[ "$product_api_identity" =~ ^[^[:space:]=]+$ ]] || \
    die "source product API identity has an invalid format"
  [[ "$product_api_identity" =~ ^product_core\.api/1\.0\.0@[[:xdigit:]]{8}$ ]] || \
    die "source product API identity has an invalid CRC marker"
  product_api_crc="${product_api_identity##*@}"
  [[ "$product_abi_version" == 8 && "$product_api_version" == 1 ]] || \
    die "source product ABI/API versions must be 8/1"
  require_product_manifest_line "artifactId=$product_artifact_id"
  require_product_manifest_line "apiIdentity=$product_api_identity"
  require_product_manifest_line "abiVersion=$product_abi_version"
  require_product_manifest_line "apiVersion=$product_api_version"
  vpp_binary_sha256="$(strict_manifest_value "$product_manifest" vppBinarySha256)"
  [[ "$vpp_binary_sha256" =~ ^[[:xdigit:]]{64}$ ]] || \
    die "product stage manifest has an invalid VPP executable hash"
  vpp_patch_series_count="$(sed -n 's/^vppPatchSeriesCount=//p' "$product_manifest")"
  vpp_patch_series_sha256="$(sed -n 's/^vppPatchSeriesSha256=//p' "$product_manifest")"
  vpp_profile="$(strict_manifest_value "$product_manifest" vppProfile)"
  vpp_runtime_payload_bytes="$(strict_manifest_value "$product_manifest" vppRuntimePayloadBytes)"
  vpp_runtime_closure_sha256="$(strict_manifest_value "$product_manifest" vppRuntimeClosureSha256)"
  [[ "$vpp_patch_series_count" =~ ^[1-9][0-9]*$ ]] || \
    die "product stage manifest has an invalid VPP patch series count"
  [[ "$vpp_patch_series_sha256" =~ ^[[:xdigit:]]{64}$ ]] || \
    die "product stage manifest has an invalid VPP patch series hash"
  [[ "$vpp_patch_series_count" == "$expected_vpp_patch_series_count" ]] || \
    die "product stage manifest has an unexpected VPP patch series count"
  [[ "$vpp_patch_series_sha256" == "$expected_vpp_patch_series_sha256" ]] || \
    die "product stage manifest has an unexpected VPP patch series hash"
  [[ "$vpp_profile" == android-api31-arm64 ]] || \
    die "product stage manifest has an unexpected VPP profile"
  [[ "$vpp_runtime_payload_bytes" =~ ^[1-9][0-9]*$ ]] || \
    die "product stage manifest has an invalid VPP runtime payload size"
  [[ "$vpp_runtime_closure_sha256" =~ ^[[:xdigit:]]{64}$ ]] || \
    die "product stage manifest has an invalid VPP runtime closure hash"
  require_product_manifest_line "vppBinary=lib/arm64-v8a/libvpp_runtime.so"
  require_product_manifest_line "productCore=lib/arm64-v8a/libsakamoto_product_core.so"
  require_product_manifest_line "runtimeControl=lib/arm64-v8a/libsakamoto_runtime_control.so"
  require_product_manifest_line "productPlugin=lib/arm64-v8a/$plugin_name"
  require_product_manifest_line "quicCrypto=mbedtls-3.6.7-aes-gcm-sha256-static-c"
  require_product_manifest_line "domainMatcher=valkey-rax-05a9c29c62538519d870d6512978f80ac58a758f-vpp-fallible"
  require_product_manifest_line "quicVersion=1"
  require_product_manifest_line "generatedVapi=generated-vapi/vapi/product_core.api.vapi.h"
  require_product_manifest_line "bridgeSource=src/product/native/sakamoto_product_vapi.c"

  while IFS= read -r -d '' stage_path; do
    case "${stage_path,,}" in
      *poc*|*experiment*|*fixture*|*hev*|*sucre*|*snortd*|*removed-cxx*)
        forbidden_path="$stage_path"
        die "apk-only refuses retired/POC product artifact: $forbidden_path"
        ;;
    esac
  done < <(cd "$product_stage" && find . -mindepth 1 -print0)
  while IFS= read -r -d '' stage_path; do
    symlink_target="$(readlink -- "$stage_path")" || \
      die "cannot read product stage symlink: $stage_path"
    [[ "$symlink_target" != /* ]] || \
      die "product stage has an absolute symlink: $stage_path"
    symlink_resolved="$(realpath -e -- "$stage_path" 2>/dev/null)" || \
      die "product stage has a dangling symlink: $stage_path"
    case "$symlink_resolved" in
      "$product_stage"/*) ;;
      *) die "product stage symlink escapes its stage: $stage_path" ;;
    esac
  done < <(find "$product_stage" -type l -print0)

  native_dir="$product_stage/lib/arm64-v8a"
  for native_library in \
    libvpp_runtime.so \
    libsakamoto_product_core.so \
    libnsh.so \
    libsakamoto_runtime_control.so \
    libsvm.so \
    libvapiclient.so \
    libvlib.so \
    libvlibapi.so \
    libvlibmemory.so \
    libvlibmemoryclient.so \
    libvnet.so \
    libvppinfra.so \
    "$plugin_name"; do
    [[ -f "$native_dir/$native_library" && ! -L "$native_dir/$native_library" ]] || \
      die "product stage native library is missing or not a regular file: $native_library"
  done
  plugin_source="$native_dir/$plugin_name"
  [[ -f "$plugin_source" && ! -L "$plugin_source" ]] || \
    die "product stage plugin is missing or not a regular file"
  strings_bin="$(command -v strings 2>/dev/null || true)"
  [[ -n "$strings_bin" && -x "$strings_bin" ]] || \
    die "strings is required to verify the staged Product Core plugin identity"
  plugin_strings="$("$strings_bin" "$plugin_source" 2>/dev/null)" || \
    die "cannot inspect staged Product Core plugin identity"
  plugin_api_identities="$(printf '%s\n' "$plugin_strings" |
    sed -n -E 's/.*(product_core\.api\/1\.0\.0@[[:xdigit:]]{8}).*/\1/p' |
    sort -u)"
  [[ "$plugin_api_identities" == "$product_api_identity" ]] || \
    die "product_artifact_identity_mismatch: plugin API identity does not match the stage"
  if ! grep -Fq "\"vl_api_version\": \"0x${product_api_crc,,}\"" \
      <<<"$plugin_strings"; then
    die "product_artifact_identity_mismatch: plugin generated API CRC does not match the stage"
  fi
  if [[ "$(sha256sum "$native_dir/libvpp_runtime.so" | awk '{print $1}')" \
      != "$vpp_binary_sha256" ]]; then
    die "product_artifact_hash_mismatch: VPP executable does not match product stage"
  fi
  measured_vpp_runtime_closure_sha256="$(
    for runtime_artifact in \
      "$native_dir/libvpp_runtime.so" \
      "$native_dir/libsvm.so" \
      "$native_dir/libvapiclient.so" \
      "$native_dir/libvlib.so" \
      "$native_dir/libvlibapi.so" \
      "$native_dir/libvlibmemory.so" \
      "$native_dir/libvlibmemoryclient.so" \
      "$native_dir/libvnet.so" \
      "$native_dir/libvppinfra.so"; do
      sha256sum "$runtime_artifact" | awk '{ print $1 }'
    done | sha256sum | awk '{ print $1 }'
  )"
  [[ "$measured_vpp_runtime_closure_sha256" == "$vpp_runtime_closure_sha256" ]] || \
    die "product_artifact_hash_mismatch: VPP runtime closure does not match product stage"

  [[ -f "$android_jar" ]] || die "Android SDK android.jar is missing: $android_jar"
  [[ -x "$aapt2" ]] || die "Android aapt2 is missing: $aapt2"
  [[ -x "$d8" ]] || die "Android d8 is missing: $d8"
  [[ -x "$zipalign" ]] || die "Android zipalign is missing: $zipalign"
  [[ -f "$apksigner_jar" ]] || die "Android apksigner is missing: $apksigner_jar"
  if [[ "$build_variant" == final-release ]]; then
    : "${ANDROID_RUNTIME_RELEASE_SIGNING_KEYSTORE:?missing final release signing keystore}"
    : "${ANDROID_RUNTIME_RELEASE_SIGNING_ALIAS:?missing final release signing alias}"
    : "${ANDROID_RUNTIME_RELEASE_STORE_PASS_FILE:?missing final release store password file}"
    signing_args=(--ks "$ANDROID_RUNTIME_RELEASE_SIGNING_KEYSTORE"
      --ks-key-alias "$ANDROID_RUNTIME_RELEASE_SIGNING_ALIAS"
      --ks-pass "file:$ANDROID_RUNTIME_RELEASE_STORE_PASS_FILE")
    if [[ -n "${ANDROID_RUNTIME_RELEASE_KEY_PASS_FILE:-}" ]]; then
      signing_args+=(--key-pass "file:$ANDROID_RUNTIME_RELEASE_KEY_PASS_FILE")
    fi
  else
    [[ -f "$debug_key" && -f "$debug_cert" ]] || \
      die "Android debug signing key or certificate is missing"
    signing_args=(--key "$debug_key" --cert "$debug_cert")
  fi
  [[ -x "$llvm_readelf" ]] || die "Android LLVM readelf is missing: $llvm_readelf"
  resolve_jdk_toolchain
  java_home="$JDK_JAVA_HOME"
  java_bin="$JDK_JAVA_BIN"
  javac_bin="$JDK_JAVAC_BIN"
  zip_bin="$(command -v zip 2>/dev/null || true)"
  [[ -n "$zip_bin" && -x "$zip_bin" ]] || die "zip is required to package native libraries"
  if [[ -z "$d8_jar" ]]; then
    d8_jar="${d8%/bin/d8}/lib/d8.jar"
  fi
  jni_dynamic="$($llvm_readelf -d "$native_dir/libsakamoto_runtime_control.so" 2>/dev/null)" || \
    die "cannot inspect Product Core JNI dynamic dependencies"
  [[ "$jni_dynamic" == *'libsakamoto_product_core.so'* ]] || \
    die "Product Core JNI bridge does not link libsakamoto_product_core.so"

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

  payload_root="$apk_build_dir/payload"
  payload_assets="$payload_root/assets"
  payload_lib="$payload_root/lib/arm64-v8a"
  mkdir -p -- "$payload_assets" "$payload_lib"
  install -m 0644 "$product_manifest" "$payload_assets/product-stage.properties"
  PYTHONDONTWRITEBYTECODE=1 python3 -B "$repo_root/tools/product/hev-notices.py" --output "$payload_assets/hev-notices.txt"
  install -m 0644 "$repo_root/src/product/NOTICE.tcp" "$payload_assets/product-tcp-notices.txt"
  cat "$repo_root/third_party/rax/README.md" "$repo_root/third_party/rax/LICENSE" > "$payload_assets/product-domain-notices.txt"
  install -m 0644 "$repo_root/third_party/rust-import/NOTICE.txt" "$payload_assets/product-import-notices.txt"
  printf '%s\n' \
    "Sakamoto Vector Identify Engine (SVI) — native clean-room Rust/C protocol verifier (AGPL-3.0-only)." \
    "third_party/libprotoident is no longer linked into the VPP datapath plugin." \
    > "$payload_assets/product-lpi-notices.txt"
  cat "$repo_root/third_party/mbedtls/README.md" \
      "$repo_root/third_party/mbedtls/LICENSE" > "$payload_assets/product-quic-crypto-notices.txt"
  cat "$repo_root/third_party/cares/README.md" \
      "$repo_root/third_party/cares/upstream/LICENSE.md" > "$payload_assets/product-dns-notices.txt"

  local variant_source_set="release"
  if [[ "$build_variant" == debug ]]; then
    variant_source_set="debug"
    java_source_dirs+=("$source_sets/debug/java")
    PYTHONDONTWRITEBYTECODE=1 python3 -B "$repo_root/app/android-runtime/scripts/merge-debug-manifest.py" \
      "$manifest_input" "$source_sets/debug/AndroidManifest.xml" "$apk_build_dir/AndroidManifest.xml"
    manifest_input="$apk_build_dir/AndroidManifest.xml"
  else
    java_source_dirs+=("$source_sets/release/java")
  fi
  mapfile -t java_sources < <(find "${java_source_dirs[@]}" -type f -name '*.java' -print | sort)
  ((${#java_sources[@]} > 0)) || die "Android Java source tree is empty"
  [[ -f "$java_home/lib/modules" ]] || \
    die "JDK module image is missing from java.home: $java_home/lib/modules"
  if [[ -f "$d8_jar" ]]; then
    d8_command=("$java_bin" -cp "$d8_jar" com.android.tools.r8.D8)
    d8_identity="$d8_jar"
  else
    d8_command=("$d8")
    d8_identity="$d8"
  fi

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
  stage_nsh_java_sources "$nsh_java_stage"

  local javac_version=""
  javac_version="$("$javac_bin" -version 2>&1 | head -n 1 || true)"
  local d8_version=""
  d8_version="$("${d8_command[@]}" --version 2>&1 | head -n 1 || true)"
  local jdk_modules_id=""
  if [[ -f "$java_home/lib/modules" ]]; then
    jdk_modules_id="$(stat -c '%s:%Y' "$java_home/lib/modules" 2>/dev/null || echo "$java_home/lib/modules")"
  fi

  bytecode_cache="$PRODUCT_BUILD_CACHE_DIR/bytecode/$variant_source_set"
  classes_dir="$bytecode_cache/classes"
  dex_dir="$bytecode_cache/dex"
  bytecode_state_command=(
    env PYTHONDONTWRITEBYTECODE=1 python3 -B
    "$repo_root/tools/product/apk-bytecode-cache.py"
    --cache "$bytecode_cache"
    --pipeline "${BASH_SOURCE[0]}"
    --flavor "variant=$variant_source_set"
    --flavor "androidApi=$android_api"
    --flavor "javaCompatibility=8+nsh17"
    --flavor "java=$java_bin"
    --flavor "javac=$javac_bin"
    --flavor "javacVersion=$javac_version"
    --flavor "d8=$d8_identity"
    --flavor "d8Version=$d8_version"
    --flavor "jdkModules=$jdk_modules_id"
    --file-hash "androidJar=$android_jar"
    --sources "nsh-java=$nsh_java_stage"
    --sources "main-java=$source_sets/main/java"
    --sources "variant-java=$source_sets/$variant_source_set/java"
  )
  if [[ "$PRODUCT_BUILD_CACHE_STATE" == "hot" ]] && "${bytecode_state_command[@]}" check; then
    echo "bytecodeCompile=reuse"
  else
    echo "bytecodeCompile=javac+d8"
    # Failed or changed input builds cannot retain classes from deleted sources.
    rm -rf -- "$bytecode_cache"
    mkdir -p -- "$classes_dir" "$dex_dir"
    javac_support_dir="$bytecode_cache/javac-support"
    javac_support_jar="$bytecode_cache/javac-support.jar"
    nsh_javac_log="$bytecode_cache/nsh-javac.verbose.log"
    javac_log="$bytecode_cache/javac.verbose.log"
    compile_android_java_sources \
      "$android_jar" "$classes_dir" "$javac_support_dir" "$javac_support_jar" \
      "$nsh_java_stage" "$source_sets" "$variant_source_set" \
      "$nsh_javac_log" "$javac_log" 1
    mapfile -t class_files < <(find "$classes_dir" -type f -name '*.class' -print | sort)
    ((${#class_files[@]} > 0)) || die "Android Java compilation produced no classes"

    "${d8_command[@]}" --lib "$android_jar" --min-api "$android_api" \
      --output "$dex_dir" "${class_files[@]}"
    mapfile -t d8_outputs < <(find "$dex_dir" -mindepth 1 -maxdepth 1 -print | sort)
    if ((${#d8_outputs[@]} != 1)) || [[ "${d8_outputs[0]:-}" != "$dex_dir/classes.dex" ]]; then
      printf 'D8 output must contain only classes.dex; found:\n' >&2
      printf '  %s\n' "${d8_outputs[@]:-<none>}" >&2
      die "D8 produced unexpected classes*.dex output"
    fi

    "${bytecode_state_command[@]}" record
  fi

  "$aapt2" link -o "$apk_build_dir/unsigned.apk" \
    --manifest "$manifest_input" \
    -I "$android_jar" \
    --min-sdk-version "$android_api" \
    --target-sdk-version "$target_api" \
    --version-code "$version_code" \
    --version-name "$apk_variant" \
    -A "$payload_assets"
  unsigned_apk="$apk_build_dir/unsigned-with-libs.apk"
  cp -a -- "$apk_build_dir/unsigned.apk" "$unsigned_apk"
  cp -a -- "$dex_dir/classes.dex" "$apk_build_dir/classes.dex"
  (
    cd "$apk_build_dir"
    "$zip_bin" -q -0 "$unsigned_apk" classes.dex
  )
  for native_library in \
    libvpp_runtime.so \
    libsakamoto_product_core.so \
    libnsh.so \
    libsakamoto_runtime_control.so \
    libsvm.so \
    libvapiclient.so \
    libvlib.so \
    libvlibapi.so \
    libvlibmemory.so \
    libvlibmemoryclient.so \
    libvnet.so \
    libvppinfra.so \
    "$plugin_name"; do
    install -m 0644 "$native_dir/$native_library" "$payload_lib/$native_library"
    artifact="$native_dir/$native_library"
    elf_header="$($llvm_readelf -h "$artifact" 2>/dev/null)" || \
      die "cannot inspect product stage native ELF: $native_library"
    [[ "$elf_header" == *AArch64* ]] || \
      die "product stage native library is not AArch64: $native_library"
  done
  exec {product_stage_lock_fd}>&-
  (
    cd "$payload_root"
    "$zip_bin" -q -r "$unsigned_apk" lib
  )

  aligned_apk="$apk_build_dir/aligned.apk"
  if "$zipalign" -P 16 -f 4 "$unsigned_apk" "$aligned_apk" >/dev/null 2>&1; then
    :
  else
    echo "warning=zipalign_16k_unsupported_fallback_4k" >&2
    "$zipalign" -f -p 4 "$unsigned_apk" "$aligned_apk"
  fi
  signed_apk="$apk_build_dir/signed.apk"
  "$java_bin" -jar "$apksigner_jar" sign \
    "${signing_args[@]}" --out "$signed_apk" "$aligned_apk"
  "$java_bin" -jar "$apksigner_jar" verify --verbose --print-certs "$signed_apk" \
    >/dev/null
  mv -fT -- "$signed_apk" "$apk_output_path"
  [[ -f "$apk_output_path" ]] || die "APK atomic publication did not produce an output"
  rm -rf -- "$apk_build_dir"
  apk_cleanup_dir=""

  echo "mode=apk-only"
  echo "apk=$apk_output_path"
  echo "versionCode=$version_code"
  echo "productStage=$product_stage"
}

resolve_android_jar_path() {
  local android_jar="${SAKAMOTO_ANDROID_ANDROID_JAR:-${SAKAMOTO_ANDROID_JAR:-}}"
  if [[ -z "$android_jar" ]]; then
    android_jar="$(sakamoto_resolve_android_jar)" || \
      die "android.jar is missing (set ANDROID_SDK_ROOT, SAKAMOTO_ANDROID_ANDROID_JAR, or SAKAMOTO_ANDROID_JAR)"
  fi
  [[ -f "$android_jar" ]] || die "Android SDK android.jar is missing: $android_jar"
  printf '%s\n' "$android_jar"
}

resolve_jdk_toolchain() {
  # Resolve every JDK tool from the java.home reported by one selected Java.
  # Mixing PATH entries can silently pair different JDK releases and make the
  # compiler/API-surface check non-reproducible.
  local java_launcher java_home tool_path
  java_launcher="$(command -v java 2>/dev/null || true)"
  [[ -n "$java_launcher" && -x "$java_launcher" ]] || die "Java runtime is missing from PATH"
  java_launcher="$(realpath -e -- "$java_launcher" 2>/dev/null)" || \
    die "Java runtime path cannot be resolved: $java_launcher"
  java_home="$($java_launcher -XshowSettings:properties -version 2>&1 \
    | sed -n 's/^[[:space:]]*java.home = //p' | head -n 1)"
  [[ -n "$java_home" ]] || die "selected Java did not report java.home"
  java_home="$(realpath -e -- "$java_home" 2>/dev/null)" || \
    die "reported java.home cannot be resolved: $java_home"
  JDK_JAVA_HOME="$java_home"
  JDK_JAVA_BIN="$java_home/bin/java"
  JDK_JAVAC_BIN="$java_home/bin/javac"
  JDK_JIMAGE_BIN="$java_home/bin/jimage"
  JDK_JAR_BIN="$java_home/bin/jar"
  [[ "$(realpath -e -- "$JDK_JAVA_BIN" 2>/dev/null)" == "$java_launcher" ]] || \
    die "selected Java is not from reported java.home: $java_home"
  for tool_path in "$JDK_JAVA_BIN" "$JDK_JAVAC_BIN" "$JDK_JIMAGE_BIN" "$JDK_JAR_BIN"; do
    [[ -x "$tool_path" ]] || \
      die "JDK tool is missing from java.home (PATH lookup disabled): $tool_path"
  done
  [[ -f "$JDK_JAVA_HOME/lib/modules" ]] || \
    die "JDK module image is missing from java.home: $JDK_JAVA_HOME/lib/modules"
}

stage_nsh_java_sources() {
  local output_dir="$1"
  local -a staged=()
  PYTHONDONTWRITEBYTECODE=1 python3 -B "$repo_root/app/android-runtime/scripts/stage-nsh-java.py" \
    --manifest "$repo_root/crates/sakamoto-ui-android/Cargo.toml" \
    --output "$output_dir"
  mapfile -t staged < <(find "$output_dir" -type f -name '*.java' -print | sort)
  ((${#staged[@]} > 0)) || die "NSH Android Java runtime source tree is empty"
}

compile_android_java_sources() {
  local android_jar="$1"
  local classes_dir="$2"
  local javac_support_dir="$3"
  local javac_support_jar="$4"
  local nsh_java_stage="$5"
  local source_sets="$6"
  local variant_source_set="$7"
  local nsh_javac_log="$8"
  local javac_log="$9"
  local verbose_mode="${10:-0}"

  local -a nsh_java_sources=()
  local -a android_java_sources=()
  mapfile -t nsh_java_sources < <(find "$nsh_java_stage" -type f -name '*.java' -print | sort)
  ((${#nsh_java_sources[@]} > 0)) || die "NSH Android Java runtime source tree is empty"
  mapfile -t android_java_sources < <(
    find "$source_sets/main/java" "$source_sets/$variant_source_set/java" -type f -name '*.java' -print | sort
  )
  ((${#android_java_sources[@]} > 0)) || die "Android Java source tree is empty"

  mkdir -p -- "$classes_dir" "$javac_support_dir"
  # Android's platform stub omits LambdaMetafactory.metafactory, which javac
  # needs solely to lower Java-8 lambdas.  Add that compiler-only signature
  # from this JDK's module image on the ordinary compiler class path while
  # keeping every Android API class, including java.lang.Process, on the sole
  # Android boot class path. The support class is never packaged.
  "$JDK_JIMAGE_BIN" extract --dir="$javac_support_dir" \
    --include "glob:**/java/lang/invoke/LambdaMetafactory.class" \
    "$JDK_JAVA_HOME/lib/modules" >/dev/null || \
    die "cannot extract the javac LambdaMetafactory support class"
  [[ -f "$javac_support_dir/java.base/java/lang/invoke/LambdaMetafactory.class" ]] || \
    die "javac LambdaMetafactory support class was not extracted"
  "$JDK_JAR_BIN" cf "$javac_support_jar" -C "$javac_support_dir/java.base" \
    java/lang/invoke/LambdaMetafactory.class || \
    die "cannot package the javac LambdaMetafactory support class"

  if ! "$JDK_JAVAC_BIN" -encoding UTF-8 -Xlint:-options --release 17 \
      -classpath "$android_jar" \
      -d "$classes_dir" "${nsh_java_sources[@]}" >"$nsh_javac_log" 2>&1; then
    if [[ "$verbose_mode" == 1 ]]; then
      sed -n '1,160p' "$nsh_javac_log" >&2
      tail -160 "$nsh_javac_log" >&2
      die "NSH Android Java compilation failed; see $nsh_javac_log"
    fi
    cat "$nsh_javac_log" >&2
    die "NSH Android Java compilation failed"
  fi

  local javac_classpath="$android_jar:$javac_support_jar:$classes_dir"
  local -a extra_flags=()
  if [[ "$verbose_mode" == 1 ]]; then
    extra_flags=(-verbose)
  fi
  # -source/-target select Java language/class-file compatibility only.  The
  # boot class path must explicitly point at Android's platform stub or JDK17
  # java.base can leak host-only methods into the generated class files. The
  # verbose log is diagnostic evidence only; its format is not a build gate.
  if ! "$JDK_JAVAC_BIN" -encoding UTF-8 -Xlint:-options -source 8 -target 8 \
      -bootclasspath "$android_jar" -classpath "$javac_classpath" \
      "${extra_flags[@]}" -d "$classes_dir" "${android_java_sources[@]}" >"$javac_log" 2>&1; then
    if [[ "$verbose_mode" == 1 ]]; then
      sed -n '1,160p' "$javac_log" >&2
      tail -160 "$javac_log" >&2
      die "Android Java compilation failed; see $javac_log"
    fi
    cat "$javac_log" >&2
    die "Android Java compilation failed"
  fi

  COMPILED_NSH_JAVA_COUNT="${#nsh_java_sources[@]}"
  COMPILED_ANDROID_JAVA_COUNT="${#android_java_sources[@]}"
}

check_java_only() {
  local android_jar
  android_jar="$(resolve_android_jar_path)"
  resolve_jdk_toolchain

  local source_sets="$repo_root/app/android-runtime/src"
  local variant_source_set="release"
  if [[ "$build_variant" == debug ]]; then
    variant_source_set="debug"
  fi

  local check_dir
  check_dir="$(mktemp -d "${TMPDIR:-/tmp}/sakamoto-check-java.XXXXXX")"
  check_java_cleanup_dir="$check_dir"
  # shellcheck disable=SC2317
  cleanup_check_java() {
    if [[ -n "${check_java_cleanup_dir:-}" && -e "$check_java_cleanup_dir" ]]; then
      rm -rf -- "$check_java_cleanup_dir"
    fi
  }
  trap cleanup_check_java EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM

  local nsh_java_stage="$check_dir/nsh-java"
  local classes_dir="$check_dir/classes"
  local javac_support_dir="$check_dir/javac-support"
  local javac_support_jar="$check_dir/javac-support.jar"
  local nsh_javac_log="$check_dir/nsh-javac.log"
  local javac_log="$check_dir/javac.log"

  stage_nsh_java_sources "$nsh_java_stage"
  compile_android_java_sources \
    "$android_jar" "$classes_dir" "$javac_support_dir" "$javac_support_jar" \
    "$nsh_java_stage" "$source_sets" "$variant_source_set" \
    "$nsh_javac_log" "$javac_log" 0

  local -a class_files=()
  mapfile -t class_files < <(find "$classes_dir" -type f -name '*.class' -print | sort)
  ((${#class_files[@]} > 0)) || die "Android Java compilation produced no classes"

  echo "mode=check-java"
  echo "variant=$build_variant"
  echo "sourceSet=$variant_source_set"
  echo "nshJavaSources=$COMPILED_NSH_JAVA_COUNT"
  echo "androidJavaSources=$COMPILED_ANDROID_JAVA_COUNT"
  echo "compiledClasses=${#class_files[@]}"
}

if [[ "$mode" == check-java ]]; then
  check_java_only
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
