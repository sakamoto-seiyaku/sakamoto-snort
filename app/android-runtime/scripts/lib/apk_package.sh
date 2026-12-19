#!/usr/bin/env bash
# Sourced by build-debug-apk.sh; the caller owns stage locks and cleanup.
# Stage variables are scoped by the caller and shared across sourced functions.
# shellcheck disable=SC2154

resolve_apk_tools() {
  if [[ -n "${SAKAMOTO_ANDROID_NDK_ROOT:-}" ]]; then
    export ANDROID_NDK_ROOT="$SAKAMOTO_ANDROID_NDK_ROOT"
  fi
  sakamoto_resolve_android_ndk_root || die "Android NDK is missing"
  ndk_llvm_bin="$(sakamoto_resolve_ndk_llvm_bin)" || die "Android NDK LLVM bin is missing"
  android_jar="$(resolve_android_jar_path)"
  aapt2="${SAKAMOTO_ANDROID_AAPT2:-}"
  if [[ -z "$aapt2" ]]; then
    aapt2="$(sakamoto_resolve_android_build_tool aapt2)" || die "aapt2 is missing (set SAKAMOTO_ANDROID_BUILD_TOOLS or SAKAMOTO_ANDROID_AAPT2)"
  fi
  d8="${SAKAMOTO_ANDROID_D8:-}"
  if [[ -z "$d8" ]]; then
    d8="$(sakamoto_resolve_android_build_tool d8)" || die "d8 is missing (set SAKAMOTO_ANDROID_BUILD_TOOLS or SAKAMOTO_ANDROID_D8)"
  fi
  zipalign="${SAKAMOTO_ANDROID_ZIPALIGN:-}"
  if [[ -z "$zipalign" ]]; then
    zipalign="$(sakamoto_resolve_android_build_tool zipalign)" || die "zipalign is missing (set SAKAMOTO_ANDROID_BUILD_TOOLS or SAKAMOTO_ANDROID_ZIPALIGN)"
  fi
  apksigner_jar="${SAKAMOTO_ANDROID_APKSIGNER_JAR:-}"
  if [[ -z "$apksigner_jar" ]]; then
    apksigner_jar="$(sakamoto_resolve_apksigner_jar)" || die "apksigner.jar is missing (set SAKAMOTO_ANDROID_BUILD_TOOLS or SAKAMOTO_ANDROID_APKSIGNER_JAR)"
  fi
  d8_jar="${SAKAMOTO_ANDROID_D8_JAR:-}"
  debug_key="$(sakamoto_resolve_android_debug_signing_file testkey.pk8 SAKAMOTO_ANDROID_DEBUG_KEY)"
  debug_cert="$(sakamoto_resolve_android_debug_signing_file testkey.x509.pem SAKAMOTO_ANDROID_DEBUG_CERT)"
  llvm_readelf="$ndk_llvm_bin/llvm-readelf"
}

validate_apk_stage() {
  local plugin_source
  local stage_path
  local forbidden_path
  local strings_bin
  local plugin_strings
  local plugin_api_identities
  [[ -d "$product_stage" && ! -L "$product_stage" ]] || \
    die "product stage directory is not a real directory: $product_stage"
  case "${product_stage,,}" in
    *experiments*|*poc*) die "apk-only refuses experiment/POC product stage" ;;
  esac

  validate_product_stage_symlinks "$product_stage"
  validate_product_manifest
  nsh_git_rev="$(nsh_java_revision)"
  require_unique_product_manifest_value nshGitRev "$nsh_git_rev"
  while IFS= read -r -d '' stage_path; do
    case "${stage_path,,}" in
      *poc*|*experiment*|*fixture*|*hev*|*sucre*|*snortd*|*removed-cxx*)
        forbidden_path="$stage_path"
        die "apk-only refuses retired/POC product artifact: $forbidden_path"
        ;;
    esac
  done < <(cd "$product_stage" && find . -mindepth 1 -print0)

  native_dir="$product_stage/lib/arm64-v8a"
  measure_native_digests
  validate_native_digests
  verify_vpp_runtime_closure
  plugin_source="$native_dir/$plugin_name"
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
  if [[ "${native_digests[libvpp_runtime.so]}" != "$vpp_binary_sha256" ]]; then
    die "product_artifact_hash_mismatch: VPP executable does not match product stage"
  fi
}

# Outputs consumed by the next stage.
# shellcheck disable=SC2034
configure_apk_signing() {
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
  jni_dynamic="$("$llvm_readelf" -d "$native_dir/libsakamoto_runtime_control.so" 2>/dev/null)" || \
    die "cannot inspect Product Core JNI dynamic dependencies"
  [[ "$jni_dynamic" == *'libsakamoto_product_core.so'* ]] || \
    die "Product Core JNI bridge does not link libsakamoto_product_core.so"
}

# Outputs consumed by the next stage.
# shellcheck disable=SC2034
stage_apk_assets() {
  payload_root="$apk_build_dir/payload"
  payload_assets="$payload_root/assets"
  payload_lib="$payload_root/lib/arm64-v8a"
  mkdir -p -- "$payload_assets" "$payload_lib"
  install -m 0644 "$product_manifest" "$payload_assets/product-stage.properties"
  stage_hev_notices "$repo_root" "$payload_assets"
  install -m 0644 "$repo_root/src/product/NOTICE.tcp" "$payload_assets/product-tcp-notices.txt"
  printf '%s\n' \
    "Sakamoto SKIMG002 Policy Engine — native clean-room Rust/C immutable domain matcher (AGPL-3.0-only)." \
    "third_party/rax is no longer compiled or linked into the VPP datapath plugin." \
    > "$payload_assets/product-domain-notices.txt"
  install -m 0644 "$repo_root/third_party/rust-import/NOTICE.txt" "$payload_assets/product-import-notices.txt"
  printf '%s\n' \
    "Sakamoto Vector Identify Engine (SVI) — native clean-room Rust/C protocol verifier (AGPL-3.0-only)." \
    "third_party/libprotoident is no longer linked into the VPP datapath plugin." \
    > "$payload_assets/product-lpi-notices.txt"
  cat "$repo_root/third_party/mbedtls/README.md" \
      "$repo_root/third_party/mbedtls/LICENSE" > "$payload_assets/product-quic-crypto-notices.txt"
  cat "$repo_root/third_party/cares/README.md" \
      "$repo_root/third_party/cares/upstream/LICENSE.md" > "$payload_assets/product-dns-notices.txt"

  variant_source_set="release"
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
}

assemble_apk() {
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
    cd "$apk_build_dir" || return 1
    "$zip_bin" -q -0 "$unsigned_apk" classes.dex
  )
  for native_library in "${product_native_libraries[@]}"; do
    install -m 0644 "$native_dir/$native_library" "$payload_lib/$native_library"
    artifact="$native_dir/$native_library"
    elf_header="$("$llvm_readelf" -h "$artifact" 2>/dev/null)" || \
      die "cannot inspect product stage native ELF: $native_library"
    [[ "$elf_header" == *AArch64* ]] || \
      die "product stage native library is not AArch64: $native_library"
  done
}

sign_apk() {
  (
    cd "$payload_root" || return 1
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
}
