#!/usr/bin/env bash
# Sourced by build-debug-apk.sh; the caller owns stage locks and cleanup.
# Stage variables are scoped by the caller and shared across sourced functions.
# shellcheck disable=SC2154

build_android_rust() {
  local -a cargo_features=()
  export CC_aarch64_linux_android="$android_clang"
  export AR_aarch64_linux_android="$llvm_ar"
  export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$android_clang"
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
  cargo build "${cargo_options[@]}" --manifest-path "$repo_root/Cargo.toml" \
    -p sakamoto-product-runtime-ffi --lib --target "$android_target" "${cargo_features[@]}"
  cargo build "${cargo_options[@]}" \
    --manifest-path "$repo_root/crates/sakamoto-ui-android/Cargo.toml" \
    --target "$android_target"
  rust_library="$cargo_target_dir/$android_target/release/libsakamoto_product_core.so"
  nsh_ui_library="$cargo_target_dir/$android_target/release/libnsh.so"
  [[ -f "$rust_library" ]] || die "Android Product Core artifact was not produced"
  [[ -f "$nsh_ui_library" ]] || die "Android NSH UI artifact (libnsh.so) was not produced"
}

stage_product_libraries() {
  local artifact
  install -m 0755 "$rust_library" "$native_dir/libsakamoto_product_core.so"
  install -m 0755 "$nsh_ui_library" "$native_dir/libnsh.so"
  jni_library="$native_dir/libsakamoto_runtime_control.so"
  reconcile_cmake_android_toolchain "$build_root/jni-build"
  product_configure_cached "$build_root/jni-build" \
    -S "$repo_root/app/android-runtime/src/main/native" \
    -B "$build_root/jni-build" -G Ninja \
    "-DCMAKE_TOOLCHAIN_FILE=$toolchain_file" \
    -DANDROID_ABI=arm64-v8a "-DANDROID_PLATFORM=android-$android_api" \
    -DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON \
    "-DSAKAMOTO_PRODUCT_CORE_LIBRARY=$rust_library"
  verify_cmake_android_toolchain "$build_root/jni-build"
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
    local line first_col align_tok align_val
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
    local dyn_out rel_out
    dyn_out="$("$llvm_readelf" -dW "$elf_path" 2>/dev/null)" || \
      die "failed to inspect ELF dynamic section: $elf_path"
    if grep -q "STATIC_TLS" <<< "$dyn_out"; then
      die "Android ELF contains forbidden STATIC_TLS (dlopen crash risk): $elf_path"
    fi
    if grep -Eq '\(NEEDED\).*\[(libstdc\+\+|libc\+\+(_shared|abi)?|libsupc\+\+)\.so' <<< "$dyn_out"; then
      die "Android ELF contains forbidden C++ runtime dependency (ADR-0001): $elf_path"
    fi
    rel_out="$("$llvm_readelf" -rW "$elf_path" 2>/dev/null)" || \
      die "failed to inspect ELF relocations: $elf_path"
    if grep -q "R_AARCH64_IRELATIVE" <<< "$rel_out"; then
      die "Android ELF contains forbidden R_AARCH64_IRELATIVE (IFUNC): $elf_path"
    fi
  }

  for artifact in libsakamoto_product_core.so libnsh.so libsakamoto_runtime_control.so "$plugin_name"; do
    "$llvm_strip" --strip-unneeded "$native_dir/$artifact" || \
      die "failed to strip Android product ELF: $artifact"
    verify_android_elf_16k_safety "$native_dir/$artifact"
  done
  for artifact in libvpp_runtime.so "${vpp_runtime_libraries[@]}"; do
    verify_android_elf_16k_safety "$native_dir/$artifact"
  done
}

verify_native_libraries() {
  local artifact artifact_description
  local rust_dynamic
  local jni_dynamic
  for artifact in "$native_dir"/*.so*; do
    [[ -e "$artifact" || -L "$artifact" ]] || continue
    artifact_description="$("$llvm_readelf" -h "$artifact" 2>/dev/null)" || \
      die "cannot inspect staged ELF: $artifact"
    [[ "$artifact_description" == *ELF64* && "$artifact_description" == *AArch64* ]] || \
      die "staged artifact is not an AArch64 ELF: $artifact"
  done
  rust_dynamic="$("$llvm_readelf" -d "$rust_library" 2>/dev/null)" || \
    die "cannot inspect Product Core dynamic dependencies"
  [[ "$rust_dynamic" != *'libvapiclient.so'* && "$rust_dynamic" == *'libvlibmemoryclient.so'* ]] || \
    die "Product Core does not use the private patched VAPI client"
  jni_dynamic="$("$llvm_readelf" -d "$jni_library" 2>/dev/null)" || \
    die "cannot inspect Product Core JNI dynamic dependencies"
  [[ "$jni_dynamic" == *'libsakamoto_product_core.so'* ]] || \
    die "Product Core JNI bridge does not link libsakamoto_product_core.so"
}

# Hash exactly the files assemble_apk installs, after stripping, under the stage lock.
measure_native_digests() {
  local name path digest
  for name in "${product_native_libraries[@]}"; do
    path="$native_dir/$name"
    [[ -f "$path" && ! -L "$path" ]] || \
      die "product stage native library is missing or not a regular file: $name"
    digest="$(sha256sum <"$path")" || die "cannot hash native library: $name"
    native_digests["$name"]="${digest%% *}"
  done
}

write_native_digests() {
  local name
  for name in "${product_native_libraries[@]}"; do
    printf 'nativeSha256.%s=%s\n' "$name" "${native_digests[$name]}"
  done
}

validate_native_digests() {
  local name
  for name in "${product_native_libraries[@]}"; do
    require_unique_product_manifest_value "nativeSha256.$name" "${native_digests[$name]}"
  done
}

validate_product_stage_symlinks() {
  local root="$1"
  local link target resolved
  find "$root" -type l -print0 | while IFS= read -r -d '' link; do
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
  done || die "cannot validate product stage symlinks: $root"
}
