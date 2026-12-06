#!/usr/bin/env bash
# Portable toolchain & Python(ply) discovery for Sakamoto host/Android builds.
# Can be sourced by shell entrypoints or invoked directly with --print-* flags
# by Python helpers so all entrypoints share one resolver.

_sakamoto_legacy_android_sdk="/home/js/.local/share/android-sdk"
_sakamoto_legacy_android_ndk="/home/js/.local/share/android-sdk/ndk/29.0.14206865"
_sakamoto_legacy_build_tools="/home/js/.local/share/android-sdk/build-tools/36.0.0"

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
    "$_sakamoto_legacy_android_sdk"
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

  local sdk_root=""
  if sdk_root="$(sakamoto_resolve_android_sdk_root 2>/dev/null)"; then
    :
  fi
  sdk_root="${ANDROID_SDK_ROOT:-}"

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

  if [[ -f "$_sakamoto_legacy_android_ndk/build/cmake/android.toolchain.cmake" ]]; then
    ANDROID_NDK_ROOT="$_sakamoto_legacy_android_ndk"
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

  if [[ -d "$_sakamoto_legacy_build_tools" ]]; then
    SAKAMOTO_ANDROID_BUILD_TOOLS="$_sakamoto_legacy_build_tools"
    export SAKAMOTO_ANDROID_BUILD_TOOLS
    return 0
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
  if [[ -n "${SAKAMOTO_ANDROID_JAR:-}" ]]; then
    if [[ -f "$SAKAMOTO_ANDROID_JAR" ]]; then
      printf '%s\n' "$SAKAMOTO_ANDROID_JAR"
      return 0
    fi
    echo "SAKAMOTO_ANDROID_JAR does not exist: $SAKAMOTO_ANDROID_JAR" >&2
    return 1
  fi
  sakamoto_resolve_android_sdk_root || return 1
  if [[ -f "$ANDROID_SDK_ROOT/platforms/android-36/android.jar" ]]; then
    printf '%s\n' "$ANDROID_SDK_ROOT/platforms/android-36/android.jar"
    return 0
  fi
  local found=""
  if found="$(_sakamoto_pick_highest_dir "$ANDROID_SDK_ROOT/platforms" "android.jar")"; then
    printf '%s\n' "$found/android.jar"
    return 0
  fi
  if [[ -f "/home/js/android/lineage/prebuilts/sdk/36/public/android.jar" ]]; then
    printf '%s\n' "/home/js/android/lineage/prebuilts/sdk/36/public/android.jar"
    return 0
  fi
  echo "android.jar not found under ${ANDROID_SDK_ROOT:-unset}/platforms; set SAKAMOTO_ANDROID_JAR or ANDROID_SDK_ROOT." >&2
  return 1
}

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
    "${HOME:-}/android/lineage/build/make/target/product/security/$filename" \
    "/home/js/android/lineage/build/make/target/product/security/$filename"; do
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

_sakamoto_python_has_ply() {
  local py="$1"
  [[ -n "$py" && -x "$py" ]] || return 1
  PYTHONDONTWRITEBYTECODE=1 "$py" -B -c "import ply" >/dev/null 2>&1
}

sakamoto_resolve_python_with_ply() {
  if [[ -n "${SAKAMOTO_PYTHON:-}" ]]; then
    if _sakamoto_python_has_ply "$SAKAMOTO_PYTHON"; then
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

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  set -euo pipefail
  case "${1:-}" in
    --print-python)
      sakamoto_resolve_python_with_ply
      printf '%s\n' "$SAKAMOTO_PYTHON"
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
    *)
      echo "usage: $0 [--print-python|--print-android-tools]" >&2
      exit 2
      ;;
  esac
fi
