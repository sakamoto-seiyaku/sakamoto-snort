#!/usr/bin/env bash
set -euo pipefail

# Build the #![no_std] SVI FFI verifier-only static archive (libsvi_ffi.a)
# without bundling unused Rust std/compiler_builtins/eh_personality objects.
# Works identically for Linux host and Android arm64 targets.

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
target="host"
out_dir=""
ar_bin="${AR:-ar}"
cargo_target_dir="${CARGO_TARGET_DIR:-}"

die() {
  echo "build-svi-ffi: $*" >&2
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)
      [[ $# -ge 2 ]] || die "--target requires a value"
      target="$2"
      shift 2
      ;;
    --out-dir)
      [[ $# -ge 2 ]] || die "--out-dir requires a value"
      out_dir="$2"
      shift 2
      ;;
    --ar)
      [[ $# -ge 2 ]] || die "--ar requires a value"
      ar_bin="$2"
      shift 2
      ;;
    --cargo-target-dir)
      [[ $# -ge 2 ]] || die "--cargo-target-dir requires a value"
      cargo_target_dir="$2"
      shift 2
      ;;
    *)
      die "unknown option: $1"
      ;;
  esac
done

[[ -n "$out_dir" ]] || die "--out-dir is required"
mkdir -p -- "$out_dir"

# Use the same NDK as the caller's --ar, not the host ELF tools.
if [[ "$target" == aarch64-linux-android ]]; then
  ndk_bin="$(dirname -- "$(command -v "$ar_bin")")"
  ld_bin="$ndk_bin/ld.lld"
  nm_bin="$ndk_bin/llvm-nm"
else
  ld_bin="${LD:-ld}"
  nm_bin="${NM:-nm}"
fi

obj_path="$out_dir/svi_ffi.o"
archive_path="$out_dir/libsvi_ffi.a"
tmp_archive="$out_dir/.libsvi_ffi.a.tmp.$$"

cargo_args=(
  rustc
  --manifest-path "$repo_root/Cargo.toml"
  -p svi-ffi
  --offline
  --locked
  --release
  --lib
  --crate-type staticlib
  --message-format=json-render-diagnostics
)
if [[ "$target" != "host" ]]; then
  cargo_args+=(--target "$target")
fi
if [[ -n "$cargo_target_dir" ]]; then
  export CARGO_TARGET_DIR="$cargo_target_dir"
fi

# Fat LTO needs a final crate type, not an intermediate rlib. Use Cargo's
# actual artifact (also on cache hits), never an untracked --emit side file.
staticlib="$(
  CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
  CARGO_PROFILE_RELEASE_OPT_LEVEL=3 \
  CARGO_PROFILE_RELEASE_LTO=fat \
  CARGO_PROFILE_RELEASE_PANIC=abort \
    cargo "${cargo_args[@]}" | python3 -B -c '
import json, sys
for event in map(json.loads, sys.stdin):
    if event["reason"] == "compiler-artifact" and event["target"]["name"] == "svi_ffi":
        for path in event["filenames"]:
            if path.endswith(".a"):
                print(path)
'
)"
[[ -f "$staticlib" ]] || die "Cargo did not produce the SVI staticlib"

# Keep only the four ABI roots and their reachable sections. In particular
# the staticlib panic handler must not enter the plugin's verifier archive.
"$ld_bin" -r --gc-sections -u svi_abi_version -u svi_protocol_count \
  -u svi_verify_one -u svi_verify_batch -o "$obj_path" "$staticlib"
symbols="$("$nm_bin" "$obj_path")"
for symbol in svi_abi_version svi_protocol_count svi_verify_one svi_verify_batch; do
  grep -Eq " T ${symbol}$" <<< "$symbols" || die "missing ABI symbol: $symbol"
done
if grep -E 'panic|rust_begin_unwind|rust_eh_personality|_Unwind_|__rust_(alloc|dealloc|realloc)|__rg_| (malloc|calloc|realloc|free)$' <<< "$symbols" >&2; then
  die "SVI verifier depends on panic, unwinding or allocation"
fi

rm -f -- "$tmp_archive"
"$ar_bin" rcs "$tmp_archive" "$obj_path"
mv -f -- "$tmp_archive" "$archive_path"
printf '%s\n' "$archive_path"
