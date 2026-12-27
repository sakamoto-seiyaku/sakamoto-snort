#!/usr/bin/env bash
# Sourced by build-debug-apk.sh; the caller owns stage locks and cleanup.
# Stage variables are scoped by the caller and shared across sourced functions.
# shellcheck disable=SC2154

# Keep the CLI and the full set of sourced modules in the cache identity.
# Use stable labels, independent of the checkout and the function definition site.
apk_pipeline_inputs() {
  local scripts="$repo_root/app/android-runtime/scripts"
  local tools="$repo_root/tools/product"
  pipeline_inputs=(
    --pipeline "$scripts/build-debug-apk.sh"
    --file-hash "build-debug-apk.sh=$scripts/build-debug-apk.sh"
    --file-hash "env.sh=$scripts/lib/env.sh"
    --file-hash "inputs.sh=$scripts/lib/inputs.sh"
    --file-hash "vpp_stage.sh=$scripts/lib/vpp_stage.sh"
    --file-hash "hev_stage.sh=$scripts/lib/hev_stage.sh"
    --file-hash "native_libs.sh=$scripts/lib/native_libs.sh"
    --file-hash "java_compile.sh=$scripts/lib/java_compile.sh"
    --file-hash "apk_package.sh=$scripts/lib/apk_package.sh"
    --file-hash "stage-nsh-java.py=$scripts/stage-nsh-java.py"
    --file-hash "merge-debug-manifest.py=$scripts/merge-debug-manifest.py"
    --file-hash "toolchain-env.sh=$tools/toolchain-env.sh"
    --file-hash "build-cache.sh=$tools/build-cache.sh"
    --file-hash "build-cache.py=$tools/build-cache.py"
    --file-hash "ninja_cmd_audit.py=$tools/ninja_cmd_audit.py"
    --file-hash "apk-bytecode-cache.py=$tools/apk-bytecode-cache.py"
    --file-hash "output_storage.py=$tools/output_storage.py"
    --file-hash "hev-notices.py=$tools/hev-notices.py"
    --file-hash "build-svi-ffi.sh=$tools/build-svi-ffi.sh"
  )
  # Include new modules even before they are promoted to the required list.
  local module spec
  for module in "$scripts"/lib/*.sh; do
    for spec in "${pipeline_inputs[@]}"; do
      [[ "$spec" == *"=$module" ]] && continue 2
    done
    pipeline_inputs+=(--file-hash "${module##*/}=$module")
  done
}

native_pipeline_digest() {
  (cd "$repo_root" && sha256sum \
    app/android-runtime/scripts/build-debug-apk.sh \
    app/android-runtime/scripts/lib/*.sh \
    tools/product/build-svi-ffi.sh \
    tools/product/ninja_cmd_audit.py) | sha256sum | awk '{print $1}'
}

# Record the dependency selected by the same Cargo graph as libnsh.so.
nsh_native_revision() {
  cargo metadata --locked --offline --format-version 1 --filter-platform "$android_target" \
    --manifest-path "$repo_root/crates/sakamoto-ui-android/Cargo.toml" |
    "$python_bin" -B -c '
import json, re, sys
packages = [p for p in json.load(sys.stdin)["packages"] if p["name"] == "nsh-platform-android"]
if len(packages) != 1 or not re.fullmatch(r"git\+.+#[0-9a-f]{40}", packages[0]["source"] or ""):
    raise SystemExit("expected one Git revision for nsh-platform-android")
print(packages[0]["source"].rsplit("#", 1)[1])'
}

# Java-only checks must not run Cargo or acquire its build/cache locks.
# Read the same Git pin that --locked enforces for the Android native build.
nsh_java_revision() {
  python3 -B - "$repo_root" <<'PYTHON'
from pathlib import Path
import re
import sys
import tomllib

root = Path(sys.argv[1])
lock = tomllib.loads((root / "Cargo.lock").read_text())
ui = tomllib.loads((root / "crates/sakamoto-ui-android/Cargo.toml").read_text())
dep = ui["target"]['cfg(target_os = "android")']["dependencies"]["nsh-platform-android"]
sources = [p.get("source", "") for p in lock["package"] if p["name"] == "nsh-platform-android"]
if len(sources) != 1:
    raise SystemExit("expected exactly one locked nsh-platform-android package")
origin, _, revision = sources[0].partition("#")
if origin != f"git+{dep['git']}?tag={dep['tag']}" or not re.fullmatch("[0-9a-f]{40}", revision):
    raise SystemExit("nsh-platform-android Git revision does not match the Android dependency")
print(revision)
PYTHON
}

# Outputs consumed by the next stage.
# shellcheck disable=SC2034
prepare_bytecode_cache_command() {
  local -a pipeline_inputs
  apk_pipeline_inputs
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
    "${pipeline_inputs[@]}"
    --flavor "variant=$variant_source_set"
    --flavor "androidApi=$android_api"
    --flavor "javaCompatibility=8+nsh17"
    --flavor "java=$java_bin"
    --flavor "javac=$javac_bin"
    --flavor "javacVersion=$javac_version"
    --flavor "d8=$d8_identity"
    --flavor "d8Version=$d8_version"
    --flavor "jdkModules=$jdk_modules_id"
    --file-hash "java=$java_bin"
    --file-hash "javac=$javac_bin"
    --file-hash "jimage=$JDK_JIMAGE_BIN"
    --file-hash "jar=$JDK_JAR_BIN"
    --file-hash "jdkModules=$java_home/lib/modules"
    --file-hash "d8=$d8_identity"
    --file-hash "androidJar=$android_jar"
    --sources "nsh-java=$nsh_java_stage"
    --sources "main-java=$source_sets/main/java"
    --sources "variant-java=$source_sets/$variant_source_set/java"
  )
}

require_unique_product_manifest_value() {
  local key="$1" expected="$2" actual
  actual="$(strict_manifest_value "$product_manifest" "$key")" || die "invalid product stage key: $key"
  if [[ "$actual" != "$expected" ]]; then
    case "$key" in
      nativeSha256.*) die "product_artifact_hash_mismatch: $key" ;;
      *) die "product stage manifest mismatch: $key" ;;
    esac
  fi
}

# Outputs consumed by the next stage.
# shellcheck disable=SC2034
validate_product_manifest() {
  product_marker="$product_stage/.sakamoto-android-product-stage"
  product_manifest="$product_stage/product-stage.properties"
  [[ -f "$product_marker" && ! -L "$product_marker" ]] || \
    die "product stage is missing its owned marker"
  [[ "$(<"$product_marker")" == "sakamoto-android-product-stage/v1" ]] || \
    die "product stage has an invalid owned marker"
  [[ -f "$product_manifest" && ! -L "$product_manifest" ]] || \
    die "product stage manifest is missing"
  # Accept only the producer's literal key=value form. Java Properties also
  # recognizes whitespace, ':' and escapes, which could alias a checked key.
  LC_ALL=C awk -F= '
    !/^[a-zA-Z0-9_.-]+=[^[:space:]\\]+$/ || seen[$1]++ {
      print "invalid or repeated product stage key: " $1 > "/dev/stderr"; exit 1
    }
  ' "$product_manifest" || die "invalid product stage manifest"
  require_unique_product_manifest_value schema sakamoto-android-product-stage/v1
  require_unique_product_manifest_value abi arm64-v8a
  require_unique_product_manifest_value androidApi "$android_api"
  require_unique_product_manifest_value vppRevision "$expected_revision"
  require_unique_product_manifest_value testFaultHooks "$test_fault_hooks"
  require_unique_product_manifest_value nativeVariant "$native_variant"
  require_unique_product_manifest_value rootBatchExperiment "$root_batch_experiment"
  require_unique_product_manifest_value vpnUdpBatchExperiment "$vpn_udp_batch_experiment"
  require_unique_product_manifest_value vpnTcpBatchExperiment "$vpn_tcp_batch_experiment"
  require_unique_product_manifest_value vpnTcpProgressExperiment "$vpn_tcp_progress_experiment"
  require_unique_product_manifest_value vpnTcpCommitMss "$vpn_tcp_commit_mss"
  require_unique_product_manifest_value vpnTcpCreditPacing "$vpn_tcp_credit_pacing"
  require_unique_product_manifest_value vpnReactorCadence "$vpn_reactor_cadence"
  require_unique_product_manifest_value vpnUdpBatchSize "$vpn_udp_batch_size"
  require_unique_product_manifest_value vpnTcpBufferExperiment "$vpn_tcp_buffer_experiment"
  require_unique_product_manifest_value vpnTcpBufferBytes "$vpn_tcp_buffer_bytes"
  require_unique_product_manifest_value vpnLargeSegmentExperiment "$vpn_large_segment_experiment"
  require_unique_product_manifest_value vpnTunMtu "$vpn_tun_mtu"
  require_unique_product_manifest_value vpnTcpMss "$vpn_tcp_mss"
  require_unique_product_manifest_value vpnBufferDataBytes "$vpn_buffer_data_bytes"
  require_unique_product_manifest_value vpnBufferVirtualOnly "$vpn_buffer_virtual_only"
  require_unique_product_manifest_value rootVerdictBatchExperiment "$root_verdict_batch_experiment"
  require_unique_product_manifest_value rootVerdictBatchMode "$root_verdict_batch_mode"
  require_unique_product_manifest_value policyQualificationCounters "$policy_qualification_counters"
  require_unique_product_manifest_value androidPgoMode "$android_pgo_mode"
  require_unique_product_manifest_value androidPgoProfdataSha256 "$android_pgo_profdata_sha256"
  require_unique_product_manifest_value pgo.mode "$android_pgo_mode"
  require_unique_product_manifest_value pgo.profdata.sha256 "$android_pgo_profdata_sha256"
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
  require_unique_product_manifest_value artifactId "$product_artifact_id"
  require_unique_product_manifest_value apiIdentity "$product_api_identity"
  require_unique_product_manifest_value abiVersion "$product_abi_version"
  require_unique_product_manifest_value apiVersion "$product_api_version"
  vpp_binary_sha256="$(strict_manifest_value "$product_manifest" vppBinarySha256)"
  [[ "$vpp_binary_sha256" =~ ^[[:xdigit:]]{64}$ ]] || \
    die "product stage manifest has an invalid VPP executable hash"
  require_unique_product_manifest_value vppPatchSeriesCount "$expected_vpp_patch_series_count"
  require_unique_product_manifest_value vppPatchSeriesSha256 "$expected_vpp_patch_series_sha256"
  require_unique_product_manifest_value vppCorePatchSeriesCount "$expected_vpp_core_patch_series_count"
  require_unique_product_manifest_value vppCorePatchSeriesSha256 "$expected_vpp_core_patch_series_sha256"
  require_unique_product_manifest_value vppProfile android-api31-arm64
  vpp_runtime_payload_bytes="$(strict_manifest_value "$product_manifest" vppRuntimePayloadBytes)"
  vpp_runtime_closure_sha256="$(strict_manifest_value "$product_manifest" vppRuntimeClosureSha256)"
  [[ "$vpp_runtime_payload_bytes" =~ ^[1-9][0-9]*$ ]] || \
    die "product stage manifest has an invalid VPP runtime payload size"
  [[ "$vpp_runtime_closure_sha256" =~ ^[[:xdigit:]]{64}$ ]] || \
    die "product stage manifest has an invalid VPP runtime closure hash"
  require_unique_product_manifest_value vppBinary "lib/arm64-v8a/libvpp_runtime.so"
  require_unique_product_manifest_value productCore "lib/arm64-v8a/libsakamoto_product_core.so"
  require_unique_product_manifest_value runtimeControl "lib/arm64-v8a/libsakamoto_runtime_control.so"
  require_unique_product_manifest_value productPlugin "lib/arm64-v8a/$plugin_name"
  require_unique_product_manifest_value quicCrypto "mbedtls-3.6.7-aes-gcm-sha256-static-c"
  require_unique_product_manifest_value domainMatcher "skimg2-native-immutable"
  require_unique_product_manifest_value quicVersion "1"
  require_unique_product_manifest_value generatedVapi "generated-vapi/vapi/product_core.api.vapi.h"
  require_unique_product_manifest_value bridgeSource "src/product/native/sakamoto_product_vapi.c"
}
