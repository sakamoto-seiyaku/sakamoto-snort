#!/usr/bin/env bash
# Portable toolchain & Python(ply) discovery for Sakamoto host/Android builds.
# Can be sourced by shell entrypoints or invoked directly with --print-* flags
# by Python helpers so all entrypoints share one resolver.

_sakamoto_pick_highest_dir() {
  local parent="$1"
  local required_rel="${2:-}"
  [[ -d "$parent" ]] || return 1
  local candidate best=""
  local -a matches=()
  while IFS= read -r candidate; do
    [[ -n "$candidate" ]] || continue
    if [[ -n "$required_rel" && ! -e "$candidate/$required_rel" ]]; then
      continue
    fi
    matches+=("$candidate")
  done < <(find "$parent" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort -V)
  if (( ${#matches[@]} == 0 )); then
    return 1
  fi
  best="${matches[$(( ${#matches[@]} - 1 ))]}"
  printf '%s\n' "$best"
}

sakamoto_resolve_android_sdk_root() {
  local candidate=""
  if [[ -n "${ANDROID_SDK_ROOT:-}" ]]; then
    if [[ -d "$ANDROID_SDK_ROOT" ]]; then
      export ANDROID_SDK_ROOT
      return 0
    fi
    echo "ANDROID_SDK_ROOT does not point to an existing directory: $ANDROID_SDK_ROOT" >&2
    return 1
  fi
  if [[ -n "${ANDROID_HOME:-}" ]]; then
    if [[ -d "$ANDROID_HOME" ]]; then
      ANDROID_SDK_ROOT="$ANDROID_HOME"
      export ANDROID_SDK_ROOT
      return 0
    fi
    echo "ANDROID_HOME does not point to an existing directory: $ANDROID_HOME" >&2
    return 1
  fi

  local -a candidates=(
    "${SNORT_DEFAULT_ANDROID_SDK_ROOT:-}"
    "${XDG_DATA_HOME:-${HOME:-}/.local/share}/android-sdk"
    "${HOME:-}/Android/Sdk"
    "/opt/android-sdk"
    "/usr/lib/android-sdk"
  )
  for candidate in "${candidates[@]}"; do
    [[ -n "$candidate" && -d "$candidate" ]] || continue
    ANDROID_SDK_ROOT="$candidate"
    export ANDROID_SDK_ROOT
    return 0
  done

  echo "Android SDK not found: set ANDROID_SDK_ROOT (or ANDROID_HOME) to a valid Android SDK directory." >&2
  return 1
}

sakamoto_resolve_android_ndk_root() {
  local explicit=""
  local var_name=""
  if [[ -n "${ANDROID_NDK_ROOT:-}" ]]; then
    explicit="$ANDROID_NDK_ROOT"
    var_name="ANDROID_NDK_ROOT"
  elif [[ -n "${ANDROID_NDK_HOME:-}" ]]; then
    explicit="$ANDROID_NDK_HOME"
    var_name="ANDROID_NDK_HOME"
  elif [[ -n "${ANDROID_NDK:-}" ]]; then
    explicit="$ANDROID_NDK"
    var_name="ANDROID_NDK"
  elif [[ -n "${SAKAMOTO_S172_NDK:-}" ]]; then
    explicit="$SAKAMOTO_S172_NDK"
    var_name="SAKAMOTO_S172_NDK"
  fi

  if [[ -n "$explicit" ]]; then
    if [[ -f "$explicit/build/cmake/android.toolchain.cmake" ]]; then
      ANDROID_NDK_ROOT="$explicit"
      export ANDROID_NDK_ROOT
      return 0
    fi
    echo "$var_name does not contain a valid Android NDK (missing build/cmake/android.toolchain.cmake): $explicit" >&2
    return 1
  fi

  sakamoto_resolve_android_sdk_root 2>/dev/null || true
  local sdk_root="${ANDROID_SDK_ROOT:-}"

  local found=""
  if [[ -n "$sdk_root" ]]; then
    if found="$(_sakamoto_pick_highest_dir "$sdk_root/ndk" "build/cmake/android.toolchain.cmake")"; then
      ANDROID_NDK_ROOT="$found"
      export ANDROID_NDK_ROOT
      return 0
    fi
    if [[ -f "$sdk_root/ndk-bundle/build/cmake/android.toolchain.cmake" ]]; then
      ANDROID_NDK_ROOT="$sdk_root/ndk-bundle"
      export ANDROID_NDK_ROOT
      return 0
    fi
  fi

  if found="$(_sakamoto_pick_highest_dir "/opt" "build/cmake/android.toolchain.cmake")"; then
    ANDROID_NDK_ROOT="$found"
    export ANDROID_NDK_ROOT
    return 0
  fi

  echo "Android NDK not found: set ANDROID_NDK_ROOT (or install an NDK under \$ANDROID_SDK_ROOT/ndk)." >&2
  return 1
}

sakamoto_resolve_android_build_tools() {
  local explicit="${SAKAMOTO_ANDROID_BUILD_TOOLS:-${ANDROID_BUILD_TOOLS:-}}"
  if [[ -n "$explicit" ]]; then
    if [[ -d "$explicit" ]]; then
      SAKAMOTO_ANDROID_BUILD_TOOLS="$explicit"
      export SAKAMOTO_ANDROID_BUILD_TOOLS
      return 0
    fi
    echo "SAKAMOTO_ANDROID_BUILD_TOOLS does not point to an existing directory: $explicit" >&2
    return 1
  fi

  sakamoto_resolve_android_sdk_root 2>/dev/null || true
  local sdk_root="${ANDROID_SDK_ROOT:-}"
  local found=""
  if [[ -n "$sdk_root" ]]; then
    if found="$(_sakamoto_pick_highest_dir "$sdk_root/build-tools" "aapt2")"; then
      SAKAMOTO_ANDROID_BUILD_TOOLS="$found"
      export SAKAMOTO_ANDROID_BUILD_TOOLS
      return 0
    fi
    if found="$(_sakamoto_pick_highest_dir "$sdk_root/build-tools" "dexdump")"; then
      SAKAMOTO_ANDROID_BUILD_TOOLS="$found"
      export SAKAMOTO_ANDROID_BUILD_TOOLS
      return 0
    fi
  fi

  echo "Android build-tools not found: set SAKAMOTO_ANDROID_BUILD_TOOLS or ANDROID_SDK_ROOT." >&2
  return 1
}

sakamoto_resolve_android_build_tool() {
  local tool_name="$1"
  sakamoto_resolve_android_build_tools || return 1
  local tool_path="$SAKAMOTO_ANDROID_BUILD_TOOLS/$tool_name"
  if [[ -x "$tool_path" ]]; then
    printf '%s\n' "$tool_path"
    return 0
  fi
  echo "Android build-tool '$tool_name' not found at: $tool_path" >&2
  return 1
}

sakamoto_resolve_apksigner_jar() {
  if [[ -n "${SAKAMOTO_APKSIGNER_JAR:-}" ]]; then
    if [[ -f "$SAKAMOTO_APKSIGNER_JAR" ]]; then
      printf '%s\n' "$SAKAMOTO_APKSIGNER_JAR"
      return 0
    fi
    echo "SAKAMOTO_APKSIGNER_JAR does not exist: $SAKAMOTO_APKSIGNER_JAR" >&2
    return 1
  fi
  sakamoto_resolve_android_build_tools || return 1
  local jar="$SAKAMOTO_ANDROID_BUILD_TOOLS/lib/apksigner.jar"
  if [[ -f "$jar" ]]; then
    printf '%s\n' "$jar"
    return 0
  fi
  echo "apksigner.jar not found under build-tools: $jar" >&2
  return 1
}

sakamoto_resolve_android_jar() {
  local jar="${SAKAMOTO_ANDROID_ANDROID_JAR:-${SAKAMOTO_ANDROID_JAR:-}}"
  if [[ -n "$jar" ]]; then
    if [[ -f "$jar" && -r "$jar" && -s "$jar" ]]; then
      printf '%s\n' "$jar"
      return 0
    fi
    echo "Configured android.jar is missing, unreadable or empty: $jar (SAKAMOTO_ANDROID_ANDROID_JAR or SAKAMOTO_ANDROID_JAR)" >&2
    return 1
  fi

  # A platform-tools-only SDK (or no SDK at all) must not hide a public stub.
  sakamoto_resolve_android_sdk_root 2>/dev/null || true
  # A host gate may use a temporary HOME. Keep the user's installed tools visible.
  local sdk home account_home
  account_home="$(getent passwd "$EUID" 2>/dev/null | cut -d: -f6)" || account_home=""
  local -a candidates=() platforms lineage=()
  local -a sdks=("${ANDROID_SDK_ROOT:-}")
  for home in "${HOME:-}" "$account_home"; do
    [[ -n "$home" ]] || continue
    [[ "$home/Android/Sdk" == "${ANDROID_SDK_ROOT:-}" ]] || sdks+=("$home/Android/Sdk")
    lineage+=("$home/android/lineage/prebuilts/sdk/36/public/android.jar")
    [[ "$home" != "$account_home" ]] || break
  done
  for sdk in "${sdks[@]}"; do
    [[ -n "$sdk" && -d "$sdk/platforms" ]] || continue
    # Prefer the APK platform, then the newest installed Android platform.
    mapfile -t platforms < <(printf '%s\n' "$sdk"/platforms/android-*/android.jar | sort -Vr)
    candidates+=("$sdk/platforms/android-36/android.jar" "${platforms[@]}")
  done
  if [[ -n "${ANDROID_BUILD_TOP:-}" ]]; then
    candidates+=("$ANDROID_BUILD_TOP/prebuilts/sdk/36/public/android.jar")
  fi
  for jar in "${candidates[@]}" "${lineage[@]}"; do
    if [[ -f "$jar" && -r "$jar" && -s "$jar" ]]; then
      printf '%s\n' "$jar"
      return 0
    fi
  done
  echo "android.jar not found in SDK platforms or Lineage prebuilts; set SAKAMOTO_ANDROID_ANDROID_JAR or ANDROID_SDK_ROOT." >&2
  return 1
}

sakamoto_resolve_jdk() {
  # Match the APK builder: never pair the selected JVM with a different PATH javac.
  local launcher java_home
  launcher="$(command -v java)" || {
    echo "Java runtime not found: put a JDK bin directory on PATH." >&2
    return 1
  }
  if ! java_home="$("$launcher" -XshowSettings:properties -version 2>&1 \
      | sed -n 's/^[[:space:]]*java.home = //p')" \
      || [[ -z "$java_home" || ! "$launcher" -ef "$java_home/bin/java" ]]; then
    echo "Cannot determine a matching java.home for $launcher." >&2
    return 1
  fi
  java_home="$(realpath -e -- "$java_home")" || return 1
  if [[ ! -f "$java_home/bin/javac" || ! -x "$java_home/bin/javac" ]]; then
    echo "javac not found in $java_home/bin: select a full JDK on PATH." >&2
    return 1
  fi
  JDK_JAVA_HOME="$java_home"
  JDK_JAVA_BIN="$JDK_JAVA_HOME/bin/java"
  JDK_JAVAC_BIN="$JDK_JAVA_HOME/bin/javac"
}

sakamoto_resolve_javac() (
  sakamoto_resolve_jdk || return 1
  printf '%s\n' "$JDK_JAVAC_BIN"
)

sakamoto_resolve_android_debug_signing_file() {
  local filename="$1"
  local env_var="$2"
  local explicit="${!env_var:-}"
  if [[ -n "$explicit" ]]; then
    printf '%s\n' "$explicit"
    return 0
  fi
  local candidate
  for candidate in \
    "${ANDROID_BUILD_TOP:-}/build/make/target/product/security/$filename" \
    "${HOME:-}/android/lineage/build/make/target/product/security/$filename"; do
    if [[ -n "$candidate" && -f "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  printf '%s\n' "${HOME:-/tmp}/android/lineage/build/make/target/product/security/$filename"
  return 0
}

sakamoto_resolve_ndk_llvm_bin() {
  sakamoto_resolve_android_ndk_root || return 1
  local default_bin="$ANDROID_NDK_ROOT/toolchains/llvm/prebuilt/linux-x86_64/bin"
  if [[ -d "$default_bin" ]]; then
    printf '%s\n' "$default_bin"
    return 0
  fi
  local found=""
  if found="$(_sakamoto_pick_highest_dir "$ANDROID_NDK_ROOT/toolchains/llvm/prebuilt" "bin")"; then
    printf '%s\n' "$found/bin"
    return 0
  fi
  echo "Android NDK LLVM prebuilt bin directory not found under: $ANDROID_NDK_ROOT" >&2
  return 1
}

_sakamoto_resolve_python_executable() {
  local py="$1"
  [[ -n "$py" ]] || return 1
  if [[ "$py" == */* ]]; then
    [[ -x "$py" && ! -d "$py" ]] || return 1
    printf '%s\n' "$py"
    return 0
  fi
  local resolved=""
  resolved="$(command -v -- "$py" 2>/dev/null)" || return 1
  [[ -x "$resolved" && ! -d "$resolved" ]] || return 1
  printf '%s\n' "$resolved"
}

_sakamoto_python_has_ply() {
  local py=""
  py="$(_sakamoto_resolve_python_executable "$1")" || return 1
  PYTHONDONTWRITEBYTECODE=1 "$py" -B -c "import ply" >/dev/null 2>&1
}

sakamoto_resolve_python_with_ply() {
  if [[ -n "${SAKAMOTO_PYTHON:-}" ]]; then
    local resolved_py=""
    if resolved_py="$(_sakamoto_resolve_python_executable "$SAKAMOTO_PYTHON")" && \
        _sakamoto_python_has_ply "$resolved_py"; then
      SAKAMOTO_PYTHON="$resolved_py"
      export SAKAMOTO_PYTHON
      return 0
    fi
    echo "SAKAMOTO_PYTHON cannot execute or import required 'ply' module: $SAKAMOTO_PYTHON" >&2
    return 1
  fi

  local -a candidates=()
  local path_py=""
  if path_py="$(command -v python3 2>/dev/null)"; then
    candidates+=("$path_py")
  fi
  candidates+=(
    "/usr/bin/python3"
    "/usr/local/bin/python3"
    "/usr/bin/python3.13"
    "/usr/bin/python3.12"
    "/usr/bin/python3.11"
    "/usr/bin/python3.10"
  )

  local cand seen=""
  for cand in "${candidates[@]}"; do
    [[ -n "$cand" ]] || continue
    case ":$seen:" in
      *":$cand:"*) continue ;;
    esac
    seen="${seen}:$cand"
    if _sakamoto_python_has_ply "$cand"; then
      SAKAMOTO_PYTHON="$cand"
      export SAKAMOTO_PYTHON
      return 0
    fi
  done

  echo "No python3 interpreter capable of 'import ply' was found (checked PATH and standard locations). Install python3-ply or set SAKAMOTO_PYTHON." >&2
  return 1
}

sakamoto_configure_sccache() {
  SAKAMOTO_SCCACHE_WRAPPER=""
  if [[ "${SAKAMOTO_DISABLE_SCCACHE:-0}" == "1" ]]; then
    if [[ "${RUSTC_WRAPPER:-}" == *sccache* ]]; then
      unset RUSTC_WRAPPER
    fi
    return 0
  fi

  # Respect an explicit non-sccache RUSTC_WRAPPER provided by the caller.
  if [[ -n "${RUSTC_WRAPPER:-}" && "${RUSTC_WRAPPER}" != *sccache* ]]; then
    return 0
  fi

  local sccache_bin=""
  if ! sccache_bin="$(command -v sccache 2>/dev/null)"; then
    return 0
  fi

  local base_cache="${XDG_CACHE_HOME:-${HOME:-/tmp}/.cache}"
  local sccache_dir="${SAKAMOTO_SCCACHE_DIR:-$base_cache/sakamoto-snort/sccache}"
  local sccache_max="${SAKAMOTO_SCCACHE_MAX_SIZE:-8G}"

  if ! mkdir -p "$sccache_dir" 2>/dev/null; then
    return 0
  fi
  local probe="$sccache_dir/.sakamoto-write-probe.$$"
  if ! (: > "$probe") 2>/dev/null; then
    return 0
  fi
  rm -f -- "$probe" 2>/dev/null || true

  export SCCACHE_DIR="$sccache_dir"
  export SCCACHE_CACHE_SIZE="$sccache_max"
  export RUSTC_WRAPPER="$sccache_bin"
  export CARGO_INCREMENTAL=0
  export SAKAMOTO_SCCACHE_WRAPPER="$sccache_bin"
  return 0
}

sakamoto_configure_host_rust_linker() {
  SAKAMOTO_RUST_HOST_LINKER=""
  if [[ "${SAKAMOTO_DISABLE_MOLD:-0}" == "1" ]]; then
    if [[ "${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS:-}" == "-C link-arg=-fuse-ld=mold" ]]; then
      unset CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS
    fi
    return 0
  fi

  if [[ "$(uname -s 2>/dev/null || true)" != "Linux" || "$(uname -m 2>/dev/null || true)" != "x86_64" ]]; then
    return 0
  fi

  local mold_bin="" clang_bin=""
  if ! mold_bin="$(command -v mold 2>/dev/null)"; then
    return 0
  fi
  if ! clang_bin="$(command -v clang 2>/dev/null)"; then
    return 0
  fi

  # Target-scoped env vars keep Docker containers and cross-targets (e.g. aarch64-linux-android)
  # unaffected and never inject per-worktree --remap-path-prefix flags that defeat sccache.
  if [[ -z "${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER:-}" ]]; then
    export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="$clang_bin"
  fi
  local existing_flags="${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS:-}"
  case " $existing_flags " in
    *"-fuse-ld="*) ;;
    *)
      export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="${existing_flags:+${existing_flags} }-C link-arg=-fuse-ld=mold"
      ;;
  esac
  export SAKAMOTO_RUST_HOST_LINKER="$mold_bin"
  return 0
}

sakamoto_configure_rust_build_env() {
  local target_kind="${1:-host}"
  sakamoto_configure_sccache
  if [[ "$target_kind" == "host" ]]; then
    sakamoto_configure_host_rust_linker
  fi
  return 0
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  set -euo pipefail
  case "${1:-}" in
    --print-python)
      sakamoto_resolve_python_with_ply
      printf '%s\n' "$SAKAMOTO_PYTHON"
      ;;
    --print-android-java)
      android_jar="$(sakamoto_resolve_android_jar)"
      sakamoto_resolve_jdk
      printf 'ANDROID_JAR=%s\nJAVAC=%s\nJAVA=%s\n' "$android_jar" "$JDK_JAVAC_BIN" "$JDK_JAVA_BIN"
      ;;
    --print-android-tools)
      sakamoto_resolve_android_sdk_root
      sakamoto_resolve_android_ndk_root
      sakamoto_resolve_android_build_tools
      printf 'ANDROID_SDK_ROOT=%s\n' "$ANDROID_SDK_ROOT"
      printf 'ANDROID_NDK_ROOT=%s\n' "$ANDROID_NDK_ROOT"
      printf 'SAKAMOTO_ANDROID_BUILD_TOOLS=%s\n' "$SAKAMOTO_ANDROID_BUILD_TOOLS"
      printf 'DEXDUMP=%s\n' "$(sakamoto_resolve_android_build_tool dexdump)"
      printf 'LLVM_BIN=%s\n' "$(sakamoto_resolve_ndk_llvm_bin)"
      ;;
    --print-rust-env)
      sakamoto_configure_rust_build_env "${2:-host}"
      printf 'RUSTC_WRAPPER=%s\n' "${RUSTC_WRAPPER:-}"
      printf 'SCCACHE_DIR=%s\n' "${SCCACHE_DIR:-}"
      printf 'SCCACHE_CACHE_SIZE=%s\n' "${SCCACHE_CACHE_SIZE:-}"
      printf 'CARGO_INCREMENTAL=%s\n' "${CARGO_INCREMENTAL:-}"
      printf 'CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=%s\n' "${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER:-}"
      printf 'CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=%s\n' "${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS:-}"
      ;;
    *)
      echo "usage: $0 [--print-python|--print-android-java|--print-android-tools|--print-rust-env [host|cross]]" >&2
      exit 2
      ;;
  esac
fi
