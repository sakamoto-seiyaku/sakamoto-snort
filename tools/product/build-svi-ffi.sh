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
  --crate-type rlib
)
if [[ "$target" != "host" ]]; then
  cargo_args+=(--target "$target")
fi
if [[ -n "$cargo_target_dir" ]]; then
  export CARGO_TARGET_DIR="$cargo_target_dir"
fi

CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
  cargo "${cargo_args[@]}" -- --emit=obj="$obj_path"

rm -f -- "$tmp_archive"
"$ar_bin" rcs "$tmp_archive" "$obj_path"
mv -f -- "$tmp_archive" "$archive_path"
printf '%s\n' "$archive_path"
