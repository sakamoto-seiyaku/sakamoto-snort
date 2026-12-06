#!/usr/bin/env bash
# Two-tier Build Cache v2.1 shell helper:
# - Tier 1: cross-worktree shared ccache & sccache (${XDG_CACHE_HOME:-$HOME/.cache}/sakamoto-snort/{ccache,sccache})
# - Tier 2: per-checkout bounded named build trees under <repo_root>/build-output/.cache-v2/
#   with exclusive flock, warm cargo/* target clone for secondary worktrees, and single flavor-manifest.json per named slot.

_SAKAMOTO_BUILD_CACHE_SH_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
_SAKAMOTO_BUILD_CACHE_PY="$_SAKAMOTO_BUILD_CACHE_SH_DIR/build-cache.py"
_SAKAMOTO_BUILD_CACHE_REPO_ROOT="$(cd "$_SAKAMOTO_BUILD_CACHE_SH_DIR/../.." && pwd)"

if ! declare -F sakamoto_configure_sccache >/dev/null 2>&1; then
  # shellcheck source=./toolchain-env.sh
  source "$_SAKAMOTO_BUILD_CACHE_SH_DIR/toolchain-env.sh"
fi

if ! declare -p PRODUCT_BUILD_CACHE_LOCK_FDS >/dev/null 2>&1; then
  declare -a PRODUCT_BUILD_CACHE_LOCK_FDS=()
fi

product_configure_ccache() {
  local repo_root="${1:-$_SAKAMOTO_BUILD_CACHE_REPO_ROOT}"
  SAKAMOTO_CCACHE_LAUNCHER=""
  # Explicitly clear CMake compiler launchers when ccache is disabled or unavailable
  # so toggling SAKAMOTO_DISABLE_CCACHE=1 on an existing slot clears CMakeCache.txt.
  SAKAMOTO_CMAKE_CCACHE_ARGS=(
    "-DCMAKE_C_COMPILER_LAUNCHER="
    "-DCMAKE_CXX_COMPILER_LAUNCHER="
  )
  if [[ "${SAKAMOTO_DISABLE_CCACHE:-0}" == "1" ]]; then
    return 0
  fi

  local ccache_bin=""
  if ! ccache_bin="$(command -v ccache 2>/dev/null)"; then
    return 0
  fi

  local base_cache="${XDG_CACHE_HOME:-${HOME:-/tmp}/.cache}"
  local ccache_dir="${SAKAMOTO_CCACHE_DIR:-$base_cache/sakamoto-snort/ccache}"

  if ! mkdir -p "$ccache_dir" 2>/dev/null; then
    return 0
  fi
  local probe="$ccache_dir/.sakamoto-write-probe.$$"
  if ! (: > "$probe") 2>/dev/null; then
    return 0
  fi
  rm -f -- "$probe" 2>/dev/null || true

  if ! CCACHE_DIR="$ccache_dir" "$ccache_bin" \
      -o max_size=4G \
      -o compression=true \
      -o hash_dir=false \
      -o sloppiness=time_macros,file_macro >/dev/null 2>&1; then
    return 0
  fi

  export CCACHE_DIR="$ccache_dir"
  export CCACHE_BASEDIR="$repo_root"
  export CCACHE_NOHASHDIR="1"
  export SAKAMOTO_CCACHE_LAUNCHER="$ccache_bin"
  SAKAMOTO_CMAKE_CCACHE_ARGS=(
    "-DCMAKE_C_COMPILER_LAUNCHER=$ccache_bin"
    "-DCMAKE_CXX_COMPILER_LAUNCHER=$ccache_bin"
  )
  return 0
}

product_configure_sccache() {
  sakamoto_configure_sccache
}

product_configure_rust_build_env() {
  sakamoto_configure_rust_build_env "${1:-host}"
}

product_open_build_cache() {
  local repo_root="$1"
  local slot="$2"
  local dest_dir="${3:-}"
  shift 3 || true

  local py="${SAKAMOTO_PYTHON:-python3}"
  local -a base_cmd=(
    env PYTHONDONTWRITEBYTECODE=1 "$py" -B "$_SAKAMOTO_BUILD_CACHE_PY"
    --repo-root "$repo_root"
    --slot "$slot"
  )
  if [[ -n "${SAKAMOTO_PRODUCT_BUILD_CACHE_DIR:-}" ]]; then
    base_cmd+=(--cache-root "$SAKAMOTO_PRODUCT_BUILD_CACHE_DIR")
  fi
  if [[ -n "$dest_dir" ]]; then
    base_cmd+=(--dest "$dest_dir")
  fi
  local kv=""
  for kv in "$@"; do
    base_cmd+=(--input "$kv")
  done

  # Step 1: validate root/slot and resolve lock path before taking exclusive flock.
  local init_json=""
  init_json="$("${base_cmd[@]}" --init-lock-only)"
  local lock_file=""
  lock_file="$(PYTHONDONTWRITEBYTECODE=1 "$py" -B -c 'import json,sys; print(json.loads(sys.argv[1])["lock_file"])' "$init_json")"

  # Step 2: acquire exclusive flock on slot lock file (held until product_close_build_cache or shell exit).
  if [[ -L "$lock_file" ]]; then
    echo "refusing symlink build cache slot lock: $lock_file" >&2
    return 2
  fi
  local lock_fd=""
  exec {lock_fd}>"$lock_file"
  flock -x "$lock_fd"
  PRODUCT_BUILD_CACHE_LOCK_FDS+=("$lock_fd")
  PRODUCT_BUILD_CACHE_LOCK_FD="$lock_fd"

  # Step 3: prepare slot and update flavor-manifest.json under the held lock.
  local prep_json=""
  prep_json="$("${base_cmd[@]}" --lock-held)"

  local parsed=""
  parsed="$(PYTHONDONTWRITEBYTECODE=1 "$py" -B -c '
import json, shlex, sys
d = json.loads(sys.argv[1])
for k, var in (
    ("cache_root", "PRODUCT_BUILD_CACHE_ROOT"),
    ("slot", "PRODUCT_BUILD_CACHE_SLOT"),
    ("build_dir", "PRODUCT_BUILD_CACHE_DIR"),
    ("lock_file", "PRODUCT_BUILD_CACHE_LOCK_FILE"),
    ("manifest", "PRODUCT_BUILD_CACHE_MANIFEST"),
    ("state", "PRODUCT_BUILD_CACHE_STATE"),
    ("seed_status", "PRODUCT_BUILD_CACHE_SEED_STATUS"),
    ("seeded_from", "PRODUCT_BUILD_CACHE_SEEDED_FROM"),
):
    raw = d.get(k)
    val = "" if raw is None else str(raw)
    print(f"{var}={shlex.quote(val)}")
' "$prep_json")"
  eval "$parsed"
  # shellcheck disable=SC2034,SC2153
  product_build_cache_dir="$PRODUCT_BUILD_CACHE_DIR"

  case "$slot" in
    cargo/host)
      sakamoto_configure_rust_build_env host
      ;;
    cargo/*)
      sakamoto_configure_sccache
      ;;
  esac
}

product_configure_cached() {
  local build_dir="$1"
  shift
  local cmake_bin="${product_build_cache_cmake:-cmake}"
  local -a full_args=("$@")
  if [[ -n "${SAKAMOTO_CMAKE_CCACHE_ARGS[*]:-}" ]]; then
    full_args+=("${SAKAMOTO_CMAKE_CCACHE_ARGS[@]}")
  fi

  local args_stamp="$build_dir/.sakamoto-cmake-args.sha256"
  local cache_stamp="$build_dir/.sakamoto-cmake-cache.sha256"
  local args_hash=""
  args_hash="$(printf '%s\0' "$cmake_bin" "${full_args[@]}" | sha256sum | awk '{print $1}')"

  if [[ -f "$build_dir/build.ninja" && -f "$build_dir/CMakeCache.txt" && -f "$args_stamp" && -f "$cache_stamp" ]]; then
    local cur_cache_hash=""
    cur_cache_hash="$(sha256sum "$build_dir/CMakeCache.txt" | awk '{print $1}')"
    if [[ "$(tr -d '\r\n' < "$args_stamp")" == "$args_hash" &&
          "$(tr -d '\r\n' < "$cache_stamp")" == "$cur_cache_hash" ]]; then
      echo "buildConfigure=reuse"
      return 0
    fi
  fi

  mkdir -p -- "$build_dir"
  "$cmake_bin" "${full_args[@]}"
  printf '%s\n' "$args_hash" > "$args_stamp"
  if [[ -f "$build_dir/CMakeCache.txt" ]]; then
    sha256sum "$build_dir/CMakeCache.txt" | awk '{print $1}' > "$cache_stamp"
  fi
}

product_close_build_cache() {
  local fd=""
  for fd in "${PRODUCT_BUILD_CACHE_LOCK_FDS[@]:-}"; do
    [[ -n "$fd" ]] || continue
    eval "exec ${fd}>&-" 2>/dev/null || true
  done
  PRODUCT_BUILD_CACHE_LOCK_FDS=()
  # shellcheck disable=SC2034
  PRODUCT_BUILD_CACHE_LOCK_FD=""
}
