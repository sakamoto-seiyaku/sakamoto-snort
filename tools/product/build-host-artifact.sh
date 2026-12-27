#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

# Build the one official VPP-native product plugin against a verified Product
# Host VPP stage, then build the Rust Product Core with the generated VAPI C
# transport. This script deliberately does not build or copy a POC or the
# retired C++ daemon.

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$repo_root/tools/product/path-helpers.sh"
source "$repo_root/tools/product/toolchain-env.sh"
pin_file="$repo_root/src/product/vpp/pinned-vpp-revision.txt"
source_manifest="$repo_root/src/product/vpp/product-vpp-artifact.properties"
expected_revision="$(tr -d '[:space:]' < "$pin_file")"
stage_raw="${VPP_HOST_STAGE_DIR:-}"
host_evidence="${SAKAMOTO_PRODUCT_HOST_EVIDENCE:-OFF}"
test_fault_hooks="${SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS:-OFF}"
if [[ "$test_fault_hooks" != ON && "$test_fault_hooks" != OFF ]]; then
  echo "SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS must be ON or OFF" >&2
  exit 2
fi
root_batch_experiment="${SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT:-ON}"
root_verdict_batch_experiment="${SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_EXPERIMENT:-$root_batch_experiment}"
root_verdict_sender_default=sendmmsg
if [[ "$root_verdict_batch_experiment" == ON ]]; then root_verdict_sender_default=packed; fi
root_verdict_batch_mode="${SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE:-$root_verdict_sender_default}"
policy_qualification_counters="${SAKAMOTO_PRODUCT_POLICY_QUALIFICATION_COUNTERS:-$root_batch_experiment}"
# Accept the same explicit -D switches as standalone HEV. CLI wins over env.
for arg in "$@"; do
  case "$arg" in
    -DSAKAMOTO_PRODUCT_VPN_TCP_WINDOW_BYTES=*) SAKAMOTO_PRODUCT_VPN_TCP_WINDOW_BYTES="${arg#*=}" ;;
    -DSAKAMOTO_PRODUCT_VPN_TCP_RCV_WND_BYTES=*) SAKAMOTO_PRODUCT_VPN_TCP_RCV_WND_BYTES="${arg#*=}" ;;
    -DSAKAMOTO_PRODUCT_VPN_TCP_COMMIT_MSS=*) SAKAMOTO_PRODUCT_VPN_TCP_COMMIT_MSS="${arg#*=}" ;;
    -DSAKAMOTO_PRODUCT_VPN_TCP_CREDIT_PACING=*) SAKAMOTO_PRODUCT_VPN_TCP_CREDIT_PACING="${arg#*=}" ;;
    -DSAKAMOTO_PRODUCT_VPN_REACTOR_CADENCE=*) SAKAMOTO_PRODUCT_VPN_REACTOR_CADENCE="${arg#*=}" ;;
    -DSAKAMOTO_PRODUCT_VPN_UDP_BATCH_SIZE=*) SAKAMOTO_PRODUCT_VPN_UDP_BATCH_SIZE="${arg#*=}" ;;
    -DSAKAMOTO_PRODUCT_VPN_UDP_BATCH_EXPERIMENT=*) SAKAMOTO_PRODUCT_VPN_UDP_BATCH_EXPERIMENT="${arg#*=}" ;;
    -DSAKAMOTO_PRODUCT_VPN_TCP_PROGRESS_EXPERIMENT=*) SAKAMOTO_PRODUCT_VPN_TCP_PROGRESS_EXPERIMENT="${arg#*=}" ;;
    -DSAKAMOTO_PRODUCT_VPN_TCP_BATCH_EXPERIMENT=*) SAKAMOTO_PRODUCT_VPN_TCP_BATCH_EXPERIMENT="${arg#*=}" ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done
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
vpn_rcv_default=32768
vpn_commit_default=4
if ((vpn_tcp_mss >= 4096)); then
  vpn_rcv_default=59640
  vpn_commit_default=6
fi
vpn_tcp_rcv_wnd_bytes="${SAKAMOTO_PRODUCT_VPN_TCP_RCV_WND_BYTES-$vpn_rcv_default}"
case "$vpn_tcp_rcv_wnd_bytes" in
  32768|59640|61440) ;;
  *) echo "SAKAMOTO_PRODUCT_VPN_TCP_RCV_WND_BYTES must be 32768|59640|61440" >&2; exit 2 ;;
esac
vpn_tcp_commit_mss="${SAKAMOTO_PRODUCT_VPN_TCP_COMMIT_MSS-$vpn_commit_default}"
case "$vpn_tcp_commit_mss" in
  1|2|4|6|8) ;;
  *) echo "SAKAMOTO_PRODUCT_VPN_TCP_COMMIT_MSS must be 1|2|4|6|8" >&2; exit 2 ;;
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
if [[ "$host_evidence" != ON && "$host_evidence" != OFF ]]; then
  echo "SAKAMOTO_PRODUCT_HOST_EVIDENCE must be ON or OFF" >&2
  exit 2
fi
if [[ "$host_evidence" == ON ]]; then
  echo "Legacy Host-only evidence is unavailable on the current VPP pin (removed reassembly interfaces)." >&2
  echo "Use SAKAMOTO_PRODUCT_HOST_EVIDENCE=OFF for the Product mainline." >&2
  exit 2
fi
product_prepare_build_output || exit 2
artifact_root="$(product_validate_artifact_root \
  "${PRODUCT_ARTIFACT_DIR:-$repo_root/build-output/product-vpp-host}")" || exit 2
artifact_marker="$artifact_root/.sakamoto-product-artifact"

usage() {
  echo "usage: VPP_HOST_STAGE_DIR=/path/to/verified/host-stage $0" >&2
}

manifest_value() {
  local manifest="$1"
  local key="$2"
  sed -n "s/^${key}=//p" "$manifest"
}

runtime_closure() {
  local prefix="$1"
  (
    cd "$prefix"
    while IFS= read -r path; do
      if [[ -L "$path" ]]; then
        printf 'link %s %s\n' "$path" "$(readlink -- "$path")"
      else
        printf 'file %s %s\n' "$path" \
          "$(sha256sum -- "$path" | awk '{print $1}')"
      fi
    done < <(find . -type f -o -type l | LC_ALL=C sort)
  ) | sha256sum | awk '{print $1}'
}

if [[ -z "$stage_raw" ]]; then
  usage
  echo "VPP_HOST_STAGE_DIR is required" >&2
  exit 2
fi
stage_dir="$(product_canonical_existing "$stage_raw")" || exit 2
stage_marker="$stage_dir/.sakamoto-product-vpp-stage"
stage_manifest="$stage_dir/host-vpp-stage.properties"
if [[ ! -d "$stage_dir" || -L "$stage_dir" || ! -f "$stage_marker"
      || -L "$stage_marker"
      || "$(tr -d '\r\n' < "$stage_marker")" != \
           sakamoto-product-vpp-stage-v1
      || ! -f "$stage_manifest" || -L "$stage_manifest" ]]; then
  echo "Host VPP stage marker is missing or invalid" >&2
  exit 2
fi
expected_core_count="$(manifest_value "$source_manifest" vpp.core.patch.count)"
expected_core_sha256="$(manifest_value "$source_manifest" vpp.core.patch.sha256)"
if [[ "$(manifest_value "$stage_manifest" vpp.base.revision)" != \
      "$expected_revision" ]]; then
  echo "Host VPP stage base revision mismatch" >&2
  exit 2
fi
if [[ "$(manifest_value "$stage_manifest" vpp.stage.profile)" != host ]]; then
  echo "Host VPP stage profile mismatch" >&2
  exit 2
fi
if [[ "$(manifest_value "$stage_manifest" vpp.core.patch.count)" != \
        "$expected_core_count"
      || "$(manifest_value "$stage_manifest" vpp.core.patch.sha256)" != \
           "$expected_core_sha256" ]]; then
  echo "Host VPP stage core patch identity mismatch" >&2
  exit 2
fi
runtime_closure_sha256="$(
  manifest_value "$stage_manifest" vpp.runtime.closure.sha256
)"
source_closure_sha256="$(
  manifest_value "$stage_manifest" vpp.source.closure.sha256
)"
if [[ ! "$runtime_closure_sha256" =~ ^[[:xdigit:]]{64}$
      || ! "$source_closure_sha256" =~ ^[[:xdigit:]]{64}$ ]]; then
  echo "Host VPP stage closure identity is invalid" >&2
  exit 2
fi

vpp_source="$stage_dir/source"
vpp_prefix="$vpp_source/build-root/install-vpp-native/vpp"
if [[ ! -d "$vpp_source" || ! -e "$vpp_source/.git" ]]; then
  echo "Host VPP stage patched source is missing" >&2
  exit 2
fi
actual_revision="$(git -C "$vpp_source" rev-parse HEAD)"
if [[ "$actual_revision" != "$expected_revision" ]]; then
  echo "Host VPP stage patched source revision mismatch" >&2
  exit 2
fi
source_tree_sha256="$(
  git -C "$vpp_source" diff --binary HEAD | sha256sum | awk '{print $1}'
)"
if [[ "$source_tree_sha256" != \
      "$(manifest_value "$stage_manifest" vpp.source.tree.sha256)" ]]; then
  echo "Host VPP stage patched source tree mismatch" >&2
  exit 2
fi
vpp_prefix="$(product_validate_host_vpp_install_prefix \
  "$vpp_source" "$vpp_prefix")" || exit 2
if [[ "$(runtime_closure "$vpp_prefix")" != "$runtime_closure_sha256" ]]; then
  echo "Host VPP stage runtime closure mismatch" >&2
  exit 2
fi

vpp_bin="$(product_canonical_existing "$vpp_prefix/bin/vpp")" || exit 2
expected_vpp_bin="$(product_canonical_existing "$vpp_prefix/bin/vpp")" || exit 2
if [[ "$vpp_bin" != "$expected_vpp_bin" || ! -x "$vpp_bin" ]]; then
  echo "Host VPP stage executable is invalid" >&2
  exit 2
fi
product_require_within "$vpp_prefix" "$vpp_bin" || exit 2
vpp_include="$(product_canonical_existing "$vpp_prefix/include")" || exit 2
expected_vpp_include="$(product_canonical_existing "$vpp_prefix/include")" || exit 2
if [[ "$vpp_include" != "$expected_vpp_include" || ! -d "$vpp_include" ]]; then
  echo "Host VPP stage include tree is invalid" >&2
  exit 2
fi
product_require_within "$vpp_prefix" "$vpp_include" || exit 2
vpp_lib="$(product_resolve_vpp_library_dir \
  "$vpp_prefix" "")" || exit 2
vpp_apigen="$(product_canonical_existing \
  "$vpp_source/src/tools/vppapigen/vppapigen")" || exit 2
vpp_vapi_gen="$(product_canonical_existing \
  "$vpp_source/src/vpp-api/vapi/vapi_c_gen.py")" || exit 2
vpp_vapi_cpp_gen="$(product_canonical_existing \
  "$vpp_source/src/vpp-api/vapi/vapi_cpp_gen.py")" || exit 2
product_require_within "$vpp_source" "$vpp_apigen" || exit 2
product_require_within "$vpp_source" "$vpp_vapi_gen" || exit 2
product_require_within "$vpp_source" "$vpp_vapi_cpp_gen" || exit 2
if [[ ! -f "$vpp_lib/libvapiclient.so" && ! -f "$vpp_lib/libvapiclient.so.0" ]]; then
  echo "missing pinned VPP libvapiclient; build the official VPP runtime first" >&2
  exit 2
fi

sakamoto_resolve_python_with_ply || exit 2

source "$repo_root/tools/product/build-cache.sh"
product_configure_ccache "$repo_root"
product_open_build_cache "$repo_root" host/vpp-native "$artifact_root" \
  "target=$(rustc -vV | head -n 1)" \
  "cargo=$(cargo --version)" \
  "cmake=$(cmake --version | head -n 1)" \
  "compiler=$(cc --version | head -n 1)" \
  "python=$SAKAMOTO_PYTHON" \
  "vpp_stage=$stage_dir" \
  "vpp_source=$vpp_source" \
  "host_evidence=$host_evidence" \
  "test_fault_hooks=$test_fault_hooks" \
  "root_batch=$root_batch_experiment" \
  "vpn_udp_batch=$vpn_udp_batch_experiment" \
  "vpn_tcp_batch=$vpn_tcp_batch_experiment" \
  "vpn_tcp_progress=$vpn_tcp_progress_experiment" \
  "vpn_tcp_window_bytes=$vpn_tcp_window_bytes" \
  "vpn_tcp_rcv_wnd_bytes=$vpn_tcp_rcv_wnd_bytes" \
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
  "policy_qualification=$policy_qualification_counters"
native_cache_dir="$PRODUCT_BUILD_CACHE_DIR"
echo "buildCache=$native_cache_dir"

product_open_build_cache "$repo_root" cargo/host "$artifact_root" \
  "rustc=$(rustc -vV | head -n 1)" \
  "cargo=$(cargo --version)"
host_cargo_target_dir="$PRODUCT_BUILD_CACHE_DIR"

assert_owned_artifact_root() {
  if [[ ! -d "$artifact_root" || -L "$artifact_root" || ! -f "$artifact_marker" ||
        -L "$artifact_marker" ||
        "$(tr -d '\r\n' < "$artifact_marker")" != \
          "sakamoto-product-artifact-root-v1" ]]; then
    echo "refusing to clean an unvalidated product artifact root: $artifact_root" >&2
    exit 2
  fi
}

artifact_parent="$(dirname -- "$artifact_root")"
artifact_name="$(basename -- "$artifact_root")"
mkdir -p -- "$artifact_parent"
fingerprint_tool="$repo_root/tools/product/host_artifact_identity.py"
artifact_lock="$(python3 -B "$fingerprint_tool" --lock-path "$artifact_root")"
if [[ -L "$artifact_lock" ]]; then
  echo "refusing symlink artifact lock: $artifact_lock" >&2
  exit 2
fi
exec {artifact_lock_fd}>"$artifact_lock"
flock -x "$artifact_lock_fd"

if [[ -e "$artifact_root" || -L "$artifact_root" ]]; then
  assert_owned_artifact_root
fi

# Atomic publish: stage everything in a sibling directory and swap into
# $artifact_root only after the entire build and verification succeeds.
staging_root="$(mktemp -d "$artifact_parent/.${artifact_name}.staging.$$.XXXXXX")"
staging_cleanup_dir="$staging_root"
cleanup_host_artifact() {
  if [[ -n "${staging_cleanup_dir:-}" && -e "$staging_cleanup_dir" ]]; then
    rm -rf -- "$staging_cleanup_dir"
  fi
  product_close_build_cache
}
trap cleanup_host_artifact EXIT

printf '%s\n' 'sakamoto-product-artifact-root-v1' > "$staging_root/.sakamoto-product-artifact"
mkdir -p "$staging_root/bin" "$staging_root/lib"
install -m 0755 "$vpp_bin" "$staging_root/bin/vpp"
mapfile -t vpp_library_names < <(
  find "$vpp_lib" -mindepth 1 -maxdepth 1 \
    \( -type f -o -type l \) -name 'lib*.so*' -printf '%f\n' | LC_ALL=C sort)
if [[ "${#vpp_library_names[@]}" -eq 0 ]]; then
  echo "the pinned VPP install contains no shared runtime libraries" >&2
  exit 2
fi
libraries_manifest="$staging_root/vpp-libraries.sha256"
: > "$libraries_manifest"
for library_name in "${vpp_library_names[@]}"; do
  if [[ ! "$library_name" =~ ^lib[A-Za-z0-9._+-]+$ ]]; then
    echo "unsafe VPP library name: $library_name" >&2
    exit 2
  fi
  core_library="$vpp_lib/$library_name"
  resolved_library="$(realpath -e -- "$core_library")" || exit 2
  product_require_within "$vpp_prefix" "$resolved_library" || exit 2
  cp -a -- "$core_library" "$staging_root/lib/$library_name"
  printf '%s  %s\n' "$(sha256sum -- "$core_library" | awk '{print $1}')" \
    "$library_name" >> "$libraries_manifest"
done
# Publication identity only: never key the incremental build slots by source.
product_fingerprint="$(python3 -B "$fingerprint_tool" --fingerprint)"
svi_ffi_dir="$native_cache_dir/svi-ffi"
svi_ffi_lib="$(bash "$repo_root/tools/product/build-svi-ffi.sh" \
  --target host \
  --out-dir "$svi_ffi_dir" \
  --cargo-target-dir "$host_cargo_target_dir")"
plugin_build="$native_cache_dir/product-plugin-build"
# A warm configure can be skipped even when input bytes changed (restored mtimes).
# Verify the same fork and stable compiler paths under the native slot lock.
"$SAKAMOTO_PYTHON" -B "$repo_root/third_party/hev/stage-hev.py" \
  --output-root "$plugin_build/hev/staged" \
  --compile-root "$plugin_build/hev/compile-inputs" >/dev/null
product_configure_cached "$plugin_build" \
  -S "$repo_root/src/product/vpp" -B "$plugin_build" -G Ninja \
  -DCMAKE_BUILD_TYPE="${SAKAMOTO_HOST_BUILD_TYPE:-Release}" \
  -DPython3_EXECUTABLE="$SAKAMOTO_PYTHON" \
  -DSAKAMOTO_SVI_FFI_LIB="$svi_ffi_lib" \
  -DVPP_SOURCE_DIR="$vpp_source" \
  -DVPP_INCLUDE_DIR="$vpp_include" \
  -DVPP_APIGEN="$vpp_apigen" \
  -DVPP_VAPI_C_GEN="$vpp_vapi_gen" \
  -DVPP_VAPI_CPP_GEN="$vpp_vapi_cpp_gen" \
  -DSAKAMOTO_PRODUCT_VPP_SOURCE_TREE_SHA256="$source_tree_sha256" \
  -DSAKAMOTO_PRODUCT_HOST_EVIDENCE="$host_evidence" \
  -DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS="$test_fault_hooks" \
  -DSAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT="$root_batch_experiment" \
  -DSAKAMOTO_PRODUCT_VPN_UDP_BATCH_EXPERIMENT="$vpn_udp_batch_experiment" \
  -DSAKAMOTO_PRODUCT_VPN_TCP_BATCH_EXPERIMENT="$vpn_tcp_batch_experiment" \
  -DSAKAMOTO_PRODUCT_VPN_TCP_PROGRESS_EXPERIMENT="$vpn_tcp_progress_experiment" \
  -DSAKAMOTO_PRODUCT_VPN_TCP_WINDOW_BYTES="$vpn_tcp_window_bytes" \
  -DSAKAMOTO_PRODUCT_VPN_TCP_RCV_WND_BYTES="$vpn_tcp_rcv_wnd_bytes" \
  -DSAKAMOTO_PRODUCT_VPN_TCP_COMMIT_MSS="$vpn_tcp_commit_mss" \
  -DSAKAMOTO_PRODUCT_VPN_TCP_CREDIT_PACING="$vpn_tcp_credit_pacing" \
  -DSAKAMOTO_PRODUCT_VPN_REACTOR_CADENCE="$vpn_reactor_cadence" \
  -DSAKAMOTO_PRODUCT_VPN_UDP_BATCH_SIZE="$vpn_udp_batch_size" \
  -DSAKAMOTO_PRODUCT_VPN_TCP_BUFFER_EXPERIMENT="$vpn_tcp_buffer_experiment" \
  -DSAKAMOTO_PRODUCT_VPN_LARGE_SEGMENT_EXPERIMENT="$vpn_large_segment_experiment" \
  -DSAKAMOTO_PRODUCT_VPN_TUN_MTU="$vpn_tun_mtu" \
  -DSAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_EXPERIMENT="$root_verdict_batch_experiment" \
  -DSAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE="$root_verdict_batch_mode" \
  -DSAKAMOTO_PRODUCT_POLICY_QUALIFICATION_COUNTERS="$policy_qualification_counters" \
  -DCMAKE_INSTALL_PREFIX="$native_cache_dir/plugin-install" \
  -DCMAKE_INSTALL_LIBDIR=lib
cmake --build "$plugin_build" --target product_core_plugin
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
               "TCP_RCV_WND_BYTES=$vpn_tcp_rcv_wnd_bytes" \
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
cmake --install "$plugin_build" --prefix "$staging_root"

plugin_dir="$staging_root/lib/vpp_plugins"
plugin="$plugin_dir/product_core_plugin.so"
if [[ -L "$plugin_dir" || -L "$plugin" || ! -f "$plugin" ]]; then
  echo "product VPP plugin was not produced at $plugin" >&2
  exit 1
fi
mapfile -t plugin_entries < <(find "$plugin_dir" -mindepth 1 -maxdepth 1 -printf '%f\n' | LC_ALL=C sort)
if [[ "${#plugin_entries[@]}" -ne 1 ||
      "${plugin_entries[0]:-}" != product_core_plugin.so ||
      ! -f "$plugin_dir/product_core_plugin.so" ]]; then
  echo "product artifact must contain exactly one allowlisted plugin" >&2
  printf 'found: %s\n' "${plugin_entries[@]}" >&2
  exit 1
fi
generated_api="$plugin_build/product_core.api.json"
if [[ -L "$generated_api" || ! -f "$generated_api" ]]; then
  echo "official VPP API generator did not produce product_core.api.json" >&2
  exit 1
fi
manifest_api_crc="$(awk -F= '$1 == "product.api.crc" { print $2; exit }' \
  "$repo_root/src/product/vpp/product-vpp-artifact.properties")"
if [[ ! "$manifest_api_crc" =~ ^[[:xdigit:]]{8}$ ]]; then
  echo "product.api.crc in product-vpp-artifact.properties is invalid" >&2
  exit 1
fi
if ! grep -Eiq '"vl_api_version"[[:space:]]*:[[:space:]]*"0x?'"$manifest_api_crc"'"' \
  "$generated_api"; then
  echo "generated product API CRC does not match product-vpp-artifact.properties" >&2
  exit 1
fi
generated_api_install="$staging_root/share/vpp/api/plugins/product_core.api.json"
mkdir -p "$(dirname "$generated_api_install")"
install -m 0644 "$generated_api" "$generated_api_install"
generated_vapi_dir="$plugin_build/CMakeFiles/vpp-api/vapi"
if [[ ! -d "$generated_vapi_dir" ]]; then
  echo "official VPP CMake did not leave generated VAPI headers for Rust" >&2
  exit 1
fi

export SAKAMOTO_PRODUCT_VAPI_SOURCE="$vpp_source/src/vpp-api/vapi/vapi.c"
export SAKAMOTO_PRODUCT_VAPI_INCLUDE_DIR="$vpp_include"
export SAKAMOTO_PRODUCT_VAPI_LIBRARY_DIR="$vpp_lib"
export SAKAMOTO_PRODUCT_VAPI_GENERATED_DIR="$generated_vapi_dir"
export SAKAMOTO_PRODUCT_VAPI_REQUIRED=1
export CARGO_TARGET_DIR="$host_cargo_target_dir"
# Embed private ELF DT_RUNPATH so /usr/bin/sakamoto-product-core-host and the
# staged artifact resolve private VPP shared libraries without polluting global
# /etc/ld.so.conf.d or requiring LD_LIBRARY_PATH (C-P1-09).
env -u CARGO_ENCODED_RUSTFLAGS \
  RUSTFLAGS="${RUSTFLAGS:+${RUSTFLAGS} }-C link-arg=-Wl,--enable-new-dtags -C link-arg=-Wl,-rpath,\$ORIGIN/../lib:/usr/lib/sakamoto/vpp/lib" \
  cargo build --locked --offline --release -p sakamoto-product-host --bin sakamoto-product-core-host
install -m 0755 "$CARGO_TARGET_DIR/release/sakamoto-product-core-host" \
  "$staging_root/bin/sakamoto-product-core-host"

install -Dm0644 "$SAKAMOTO_PRODUCT_VAPI_SOURCE" "$staging_root/include/vapi-client-source.c"
library_manifest="$(python3 -B "$fingerprint_tool" --library-manifest "$staging_root")"
cp "$repo_root/src/product/vpp/product-vpp-artifact.properties" \
  "$staging_root/product-vpp-artifact.properties"
{
  echo "source.revision=$actual_revision"
  echo "productLibManifestSha256=$library_manifest"
  echo "productSourceFingerprint=$product_fingerprint"
  echo "product.test.fault.hooks=$test_fault_hooks"
  echo "vpp.stage.profile=host"
  echo "product.host.evidence=$host_evidence"
  echo "experiment.root.batch=$root_batch_experiment"
  echo "experiment.vpn.udp.batch=$vpn_udp_batch_experiment"
  echo "experiment.vpn.tcp.batch=$vpn_tcp_batch_experiment"
  echo "experiment.vpn.tcp.progress=$vpn_tcp_progress_experiment"
  echo "experiment.vpn.tcp.rcv.wnd.bytes=$vpn_tcp_rcv_wnd_bytes"
  echo "experiment.vpn.tcp.commit.mss=$vpn_tcp_commit_mss"
  echo "experiment.vpn.tcp.credit.pacing=$vpn_tcp_credit_pacing"
  echo "experiment.vpn.reactor.cadence=$vpn_reactor_cadence"
  echo "experiment.vpn.udp.batch.size=$vpn_udp_batch_size"
  echo "experiment.vpn.tcp.buffer=$vpn_tcp_buffer_experiment"
  echo "experiment.vpn.tcp.buffer.bytes=$vpn_tcp_buffer_bytes"
  echo "experiment.vpn.large.segment=$vpn_large_segment_experiment"
  echo "experiment.vpn.tun.mtu=$vpn_tun_mtu"
  echo "experiment.vpn.tcp.mss=$vpn_tcp_mss"
  echo "experiment.vpn.buffer.data.bytes=$vpn_buffer_data_bytes"
  echo "experiment.vpn.buffer.virtual.only=$vpn_buffer_virtual_only"
  echo "experiment.root.verdict.batch=$root_verdict_batch_experiment"
  echo "experiment.root.verdict.mode=$root_verdict_batch_mode"
  echo "experiment.policy.qualification=$policy_qualification_counters"
  echo "quic.crypto=mbedtls-3.6.7-aes-gcm-sha256-static-c"
  echo "domain.matcher=valkey-rax-05a9c29c62538519d870d6512978f80ac58a758f-vpp-fallible"
  echo "quic.version=1"
  echo "vpp.runtime.closure.sha256=$runtime_closure_sha256"
  echo "vpp.source.closure.sha256=$source_closure_sha256"
  echo "vpp.source.tree.sha256=$source_tree_sha256"
  echo "vpp.binary.sha256=$(sha256sum "$vpp_bin" | awk '{print $1}')"
  echo "product.plugin.sha256=$(sha256sum "$plugin" | awk '{print $1}')"
  echo "generated.api.path=share/vpp/api/plugins/product_core.api.json"
  echo "generated.api.sha256=$(sha256sum "$generated_api_install" | awk '{print $1}')"
  echo "vpp.libraries.sha256=vpp-libraries.sha256"
  echo "rust.core.sha256=$(sha256sum "$staging_root/bin/sakamoto-product-core-host" | awk '{print $1}')"
  echo "rust.core.profile=release"
  echo "rust.core.artifact=$CARGO_TARGET_DIR/release/sakamoto-product-core-host"
} >> "$staging_root/product-vpp-artifact.properties"

PYTHONDONTWRITEBYTECODE=1 "$SAKAMOTO_PYTHON" -B \
  "$repo_root/tools/product/output_storage.py" "$staging_root"

publish_host_artifact_atomic() {
  local operation="$1"
  local target="$2"
  local candidate="$3"
  PYTHONDONTWRITEBYTECODE=1 "$SAKAMOTO_PYTHON" -B - "$operation" "$target" "$candidate" <<'PY'
import ctypes
import errno
import os
import sys

AT_FDCWD = -100
RENAME_NOREPLACE = 1
RENAME_EXCHANGE = 2
op = sys.argv[1]
target_path = os.fsencode(sys.argv[2])
candidate_path = os.fsencode(sys.argv[3])
flags_by_op = {
    "fresh": RENAME_NOREPLACE,
    "exchange": RENAME_EXCHANGE,
}
if op not in flags_by_op:
    print(f"unknown host artifact publish operation: {op}", file=sys.stderr)
    raise SystemExit(2)
try:
    renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
except AttributeError:
    print("host libc does not provide renameat2 for atomic artifact publication", file=sys.stderr)
    raise SystemExit(1)
renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
renameat2.restype = ctypes.c_int
if renameat2(AT_FDCWD, candidate_path, AT_FDCWD, target_path, flags_by_op[op]) != 0:
    err = ctypes.get_errno()
    if err in (errno.ENOSYS, errno.EINVAL):
        print(f"atomic renameat2 ({op}) unsupported on filesystem: {os.strerror(err)}", file=sys.stderr)
        raise SystemExit(1)
    raise OSError(err, os.strerror(err))
PY
}

if [[ ! "$product_fingerprint" =~ ^[0-9a-f]{64}$ ||
      "$product_fingerprint" != "$(python3 -B "$fingerprint_tool" --fingerprint)" ]]; then
  echo "Product sources changed during Host build; refusing publication" >&2
  exit 1
fi

if [[ -e "$artifact_root" || -L "$artifact_root" ]]; then
  assert_owned_artifact_root
  publish_host_artifact_atomic exchange "$artifact_root" "$staging_root"
  old_artifact_root="$staging_root"
  staging_cleanup_dir=""
  rm -rf -- "$old_artifact_root"
else
  publish_host_artifact_atomic fresh "$artifact_root" "$staging_root"
  staging_cleanup_dir=""
fi

plugin="$artifact_root/lib/vpp_plugins/product_core_plugin.so"
echo "artifact=$artifact_root"
echo "vpp=$vpp_bin"
echo "plugin=$plugin"
echo "allowlist=product_core_plugin.so"
