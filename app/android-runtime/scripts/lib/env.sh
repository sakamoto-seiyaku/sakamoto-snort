#!/usr/bin/env bash
# Sourced by build-debug-apk.sh; the caller owns stage locks and cleanup.

# Exports variant and cache settings to both build modes.
# shellcheck disable=SC2034
configure_android_build() {
  local repo_root="$1"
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
    *) echo "Unsupported Android runtime build variant: $build_variant" >&2; return 2 ;;
  esac
  # RC and final signing consume the very same release payload.
  native_variant=release
  if [[ "$build_variant" == debug ]]; then native_variant=debug; fi
  vpp_runtime_libraries=(
    libsvm.so libvapiclient.so libvlib.so libvlibapi.so
    libvlibmemory.so libvlibmemoryclient.so libvnet.so libvppinfra.so
  )
  product_native_libraries=(
    libvpp_runtime.so "${vpp_runtime_libraries[@]}"
    libsakamoto_product_core.so libsakamoto_runtime_control.so libnsh.so "$plugin_name"
  )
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
  vpn_udp_batch_experiment="${SAKAMOTO_PRODUCT_VPN_UDP_BATCH_EXPERIMENT-ON}"
  if [[ "$vpn_udp_batch_experiment" != ON && "$vpn_udp_batch_experiment" != OFF ]]; then
    echo "SAKAMOTO_PRODUCT_VPN_UDP_BATCH_EXPERIMENT must be ON or OFF" >&2
    return 2
  fi
  vpn_large_segment_experiment="${SAKAMOTO_PRODUCT_VPN_LARGE_SEGMENT_EXPERIMENT:-ON}"
  if [[ "$vpn_large_segment_experiment" != ON && "$vpn_large_segment_experiment" != OFF ]]; then
    echo "SAKAMOTO_PRODUCT_VPN_LARGE_SEGMENT_EXPERIMENT must be ON or OFF" >&2
    return 2
  fi
  vpn_tun_mtu_default=1500
  if [[ "$vpn_large_segment_experiment" == ON ]]; then vpn_tun_mtu_default=10000; fi
  vpn_tun_mtu="${SAKAMOTO_PRODUCT_VPN_TUN_MTU:-$vpn_tun_mtu_default}"
  case "$vpn_large_segment_experiment:$vpn_tun_mtu" in
    OFF:1500) vpn_tcp_mss=1360; vpn_buffer_data_default=2048 ;;
    ON:3000) vpn_tcp_mss=2940; vpn_buffer_data_default=3072 ;;
    ON:10000) vpn_tcp_mss=9940; vpn_buffer_data_default=10240 ;;
    *) echo "SAKAMOTO_PRODUCT_VPN_TUN_MTU must match OFF:1500 or ON:3000/10000" >&2; return 2 ;;
  esac
  vpn_buffer_data_bytes="${SAKAMOTO_PRODUCT_VPN_BUFFER_DATA_BYTES:-$vpn_buffer_data_default}"
  if [[ "$vpn_buffer_data_bytes" != 2048 && "$vpn_buffer_data_bytes" != 3072 &&
        "$vpn_buffer_data_bytes" != 10240 ]] || ((vpn_buffer_data_bytes <= vpn_tun_mtu)); then
    echo "SAKAMOTO_PRODUCT_VPN_BUFFER_DATA_BYTES must be 2048, 3072 or 10240 and exceed MTU" >&2
    return 2
  fi
  vpn_buffer_virtual_only=OFF
  if [[ "$vpn_buffer_data_bytes" == 10240 ]]; then vpn_buffer_virtual_only=ON; fi
  vpn_tcp_buffer_experiment="${SAKAMOTO_PRODUCT_VPN_TCP_BUFFER_EXPERIMENT:-ON}"
  if [[ "$vpn_tcp_buffer_experiment" != ON && "$vpn_tcp_buffer_experiment" != OFF ]]; then
    echo "SAKAMOTO_PRODUCT_VPN_TCP_BUFFER_EXPERIMENT must be ON or OFF" >&2
    return 2
  fi
  vpn_tcp_window_default=262144
  if [[ "$vpn_tcp_buffer_experiment" == OFF ]]; then vpn_tcp_window_default=131072; fi
  vpn_tcp_window_bytes="${SAKAMOTO_PRODUCT_VPN_TCP_WINDOW_BYTES-$vpn_tcp_window_default}"
  case "$vpn_tcp_window_bytes" in
    131072|262144) ;;
    *) echo "SAKAMOTO_PRODUCT_VPN_TCP_WINDOW_BYTES must be 131072|262144" >&2; return 2 ;;
  esac
  vpn_tcp_commit_mss="${SAKAMOTO_PRODUCT_VPN_TCP_COMMIT_MSS-4}"
  case "$vpn_tcp_commit_mss" in
    1|2|4|8) ;;
    *) echo "SAKAMOTO_PRODUCT_VPN_TCP_COMMIT_MSS must be 1|2|4|8" >&2; return 2 ;;
  esac
  vpn_tcp_credit_pacing="${SAKAMOTO_PRODUCT_VPN_TCP_CREDIT_PACING-1}"
  case "$vpn_tcp_credit_pacing" in
    0|1) ;;
    *) echo "SAKAMOTO_PRODUCT_VPN_TCP_CREDIT_PACING must be 0|1" >&2; return 2 ;;
  esac
  vpn_reactor_cadence="${SAKAMOTO_PRODUCT_VPN_REACTOR_CADENCE-0}"
  case "$vpn_reactor_cadence" in
    0|1|4) ;;
    *) echo "SAKAMOTO_PRODUCT_VPN_REACTOR_CADENCE must be 0|1|4" >&2; return 2 ;;
  esac
  vpn_udp_batch_size="${SAKAMOTO_PRODUCT_VPN_UDP_BATCH_SIZE-16}"
  case "$vpn_udp_batch_size" in
    16|32) ;;
    *) echo "SAKAMOTO_PRODUCT_VPN_UDP_BATCH_SIZE must be 16|32" >&2; return 2 ;;
  esac
  if [[ "$vpn_tcp_buffer_experiment" == OFF && "$vpn_tcp_window_bytes" != 131072 ]]; then
    echo "256 KiB requires SAKAMOTO_PRODUCT_VPN_TCP_BUFFER_EXPERIMENT=ON" >&2
    return 2
  fi
  vpn_tcp_buffer_bytes=32768
  if [[ "$vpn_tcp_buffer_experiment" == ON ]]; then vpn_tcp_buffer_bytes=$vpn_tcp_window_bytes; fi
  vpn_tcp_progress_experiment="${SAKAMOTO_PRODUCT_VPN_TCP_PROGRESS_EXPERIMENT-OFF}"
  if [[ "$vpn_tcp_progress_experiment" != ON && "$vpn_tcp_progress_experiment" != OFF ]]; then
    echo "SAKAMOTO_PRODUCT_VPN_TCP_PROGRESS_EXPERIMENT must be ON or OFF" >&2
    return 2
  fi
  vpn_tcp_batch_experiment="${SAKAMOTO_PRODUCT_VPN_TCP_BATCH_EXPERIMENT-OFF}"
  if [[ "$vpn_tcp_batch_experiment" != ON && "$vpn_tcp_batch_experiment" != OFF ]]; then
    echo "SAKAMOTO_PRODUCT_VPN_TCP_BATCH_EXPERIMENT must be ON or OFF" >&2
    return 2
  fi
  if [[ "$root_batch_experiment" != ON && "$root_batch_experiment" != OFF ]]; then
    echo "SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT must be ON or OFF" >&2
    return 2
  fi
  if [[ "$policy_qualification_counters" != ON && "$policy_qualification_counters" != OFF ]]; then
    echo "SAKAMOTO_PRODUCT_POLICY_QUALIFICATION_COUNTERS must be ON or OFF" >&2
    return 2
  fi
  if [[ "$root_verdict_batch_experiment" != ON && "$root_verdict_batch_experiment" != OFF ]]; then
    echo "SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_EXPERIMENT must be ON or OFF" >&2
    return 2
  fi
  if [[ "$root_verdict_batch_experiment" == ON && "$root_batch_experiment" != ON ]]; then
    echo "Root verdict batching requires SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT=ON" >&2
    return 2
  fi
  case "$root_verdict_batch_mode" in
    scalar|sendmmsg|packed) ;;
    *) echo "SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE must be scalar, sendmmsg or packed" >&2; return 2 ;;
  esac
  if [[ "$root_verdict_batch_experiment" != ON && "$root_verdict_batch_mode" != sendmmsg ]]; then
    echo "Selecting a Root verdict sender requires SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_EXPERIMENT=ON" >&2
    return 2
  fi
  if [[ "$root_batch_experiment" == ON ]]; then policy_qualification_counters=ON; fi
  case "$android_pgo_mode" in
    OFF|GENERATE|USE) ;;
    *) echo "SAKAMOTO_ANDROID_PGO_MODE must be OFF, GENERATE, or USE (got: $android_pgo_mode)" >&2; return 2 ;;
  esac
  if [[ "$android_pgo_mode" == USE ]]; then
    if [[ -z "$android_pgo_profdata" || ! -f "$android_pgo_profdata" ]]; then
      echo "SAKAMOTO_ANDROID_PGO_MODE=USE requires an existing SAKAMOTO_ANDROID_PGO_PROFDATA file" >&2
      return 2
    fi
    android_pgo_profdata="$(realpath -e -- "$android_pgo_profdata")"
    android_pgo_profdata_sha256="$(sha256sum "$android_pgo_profdata" | awk '{print $1}')"
  fi
  expected_vpp_patch_series_count=19
  expected_vpp_patch_series_sha256=605aaed83efd10376f5be25bc1be17ca2f6c66f9322173ce7a77b8a06d10e5ef
  expected_vpp_core_patch_series_count="$(
    sed -n 's/^vpp.core.patch.count=//p' "$product_source_manifest"
  )"
  expected_vpp_core_patch_series_sha256="$(
    sed -n 's/^vpp.core.patch.sha256=//p' "$product_source_manifest"
  )"
  default_stage_dir="$repo_root/build-output/android-vpp-runtime/stage"
  default_version_state="$repo_root/build-output/android-vpp-runtime/version-code"
}

prepare_build_inputs() {
  local mode="$1"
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
  local tool_path
  sakamoto_resolve_jdk || die "cannot resolve a matching JDK"
  JDK_JIMAGE_BIN="$JDK_JAVA_HOME/bin/jimage"
  JDK_JAR_BIN="$JDK_JAVA_HOME/bin/jar"
  for tool_path in "$JDK_JIMAGE_BIN" "$JDK_JAR_BIN"; do
    [[ -f "$tool_path" && -x "$tool_path" ]] || \
      die "JDK tool is missing from java.home (PATH lookup disabled): $tool_path"
  done
  [[ -f "$JDK_JAVA_HOME/lib/modules" ]] || \
    die "JDK module image is missing from java.home: $JDK_JAVA_HOME/lib/modules"
}
