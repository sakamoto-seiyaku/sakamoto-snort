#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
export PYTHONDONTWRITEBYTECODE=1 PYTHONOPTIMIZE=0

pixel6a=28201JEGR0XPAJ
host_build=build-output/host-tests

fail() {
    printf 'Core regression: %s\n' "$*" >&2
    exit 1
}

require_host_assertions() {
    python3 -B - "$1/CMakeCache.txt" <<'PY'
from pathlib import Path
import re
import shlex
import sys

cache = {}
for line in Path(sys.argv[1]).read_text().splitlines():
    if not line.startswith(("#", "//")) and "=" in line:
        entry, value = line.split("=", 1)
        cache[entry.split(":", 1)[0]] = value

if cache.get("CMAKE_CONFIGURATION_TYPES", "").strip():
    raise SystemExit("Core regression: multi-config CMake generators are unsupported; use a single-config Debug build")

build_type = cache.get("CMAKE_BUILD_TYPE", "").upper()
if build_type in {"RELEASE", "MINSIZEREL"}:
    raise SystemExit("Core regression: Release/MinSizeRel Host configurations are unsupported; use Debug")

for entry in ("CMAKE_C_FLAGS", f"CMAKE_C_FLAGS_{build_type}"):
    flags = shlex.split(cache.get(entry, ""))
    for index, flag in enumerate(flags):
        if flag == "-D" and index + 1 < len(flags):
            flag += flags[index + 1]
        if re.fullmatch(r"-D\s*NDEBUG(?:=.*)?", flag):
            raise SystemExit(f"Core regression: remove -DNDEBUG from {entry}; Host tests require assertions")
PY
}

start_configured_sccache() {
    # shellcheck source=tests/host/gate/sccache_env.sh
    source "$PWD/tests/host/gate/sccache_env.sh"
    sakamoto_start_configured_sccache "$PWD" || fail "failed to start configured sccache"
}

cmake_cache_value() {
    local cache="$1" key="$2"
    awk -F= -v k="$key" '$0 ~ ("^" k ":[^=]+=") { sub(/^[^=]+=/, ""); print; exit }' "$cache"
}

cmake_launcher_mismatch() {
    local cache="$1/CMakeCache.txt"
    local expected="${SAKAMOTO_CCACHE_LAUNCHER:-}"
    local cur_c cur_cxx
    cur_c="$(cmake_cache_value "$cache" CMAKE_C_COMPILER_LAUNCHER)"
    cur_cxx="$(cmake_cache_value "$cache" CMAKE_CXX_COMPILER_LAUNCHER)"
    [[ "$cur_c" != "$expected" || "$cur_cxx" != "$expected" ]]
}

run_host() {
    start_configured_sccache
    # The coordinator alone holds the lock through configure, execution and cleanup.
    # TMPDIR is assigned by host_lock.py, not by this shell.
    # shellcheck disable=SC2016
    exec python3 -B tests/host/gate/host_lock.py bash -c '
        source tests/run-core-regression.sh
        configure_host
        exec python3 -B tests/host/gate/scheduler.py "$TMPDIR"
    '
}

heap_fixture_needs_configure() {
    local artifact="$1" graph="$host_build/build.ninja" cached
    cached="$(sed -n 's/^SAKAMOTO_CORE_HOST_ARTIFACT:[^=]*=//p' "$host_build/CMakeCache.txt")"
    [[ "$cached" == "$artifact" ]] || return 0
    if [[ -f "$host_build/Makefile" && ! -f "$graph" ]]; then
        graph="$host_build/Makefile"
    fi
    grep -Fq 'sakamoto-fixture-runtime-exec-audit' "$graph" || return 0
    [[ -f "$artifact/include/vapi/product_core.api.vapi.h" ]] || return 1
    [[ "$artifact/product-vpp-artifact.properties" -nt "$graph" ]] ||
        ! grep -Fq 'sakamoto-fixture-client-heap-consumer' "$graph"
}

configure_host() {
    local repo_root="$PWD"
    local -a cmake_gen_args=()
    # shellcheck source=tools/product/build-cache.sh
    source "$repo_root/tools/product/build-cache.sh"
    start_configured_sccache
    # Keep the S363 CLI assertion, but capture it before the audited runtime.
    export SAKAMOTO_HOST_CMAKE_PRESETS="$TMPDIR/cmake-presets.txt"
    cmake --list-presets >"$SAKAMOTO_HOST_CMAKE_PRESETS"
    grep -Fq '"dev-debug"' "$SAKAMOTO_HOST_CMAKE_PRESETS" || fail "missing dev-debug preset"
    product_configure_ccache "$PWD"
    if command -v ninja >/dev/null 2>&1; then
        cmake_gen_args=(-G Ninja)
    fi
    local tree source_dir selected_host_artifact
    selected_host_artifact="$(python3 -B - <<'PYART'
import sys
sys.path.insert(0, "tests/host/gate")
from artifact import verified_artifact
print(verified_artifact().resolve(strict=True))
PYART
    )" || fail "cannot select a verified Host artifact"
    export SAKAMOTO_CORE_HOST_ARTIFACT="$selected_host_artifact"
    for tree in "$host_build" build-output/host-hev-tests; do
        source_dir=.
        local -a options=()
        if [[ "$tree" != "$host_build" ]]; then
            source_dir=third_party/hev
            options+=(-DSAKAMOTO_HEV_TESTS=ON)
        else
            options+=(-DSAKAMOTO_CORE_HOST_ARTIFACT="$selected_host_artifact")
        fi
        options+=(-DCMAKE_EXPORT_COMPILE_COMMANDS:BOOL=ON)
        if [[ ! -f "$tree/CMakeCache.txt" ]]; then
            cmake -S "$source_dir" -B "$tree" "${cmake_gen_args[@]}" \
                -DCMAKE_BUILD_TYPE=Debug "${options[@]}" "${SAKAMOTO_CMAKE_CCACHE_ARGS[@]}"
        else
            require_host_assertions "$tree"
            if { [[ "$tree" == "$host_build" ]] && heap_fixture_needs_configure "$selected_host_artifact"; } ||
                cmake_launcher_mismatch "$tree" || [[ ! -f "$tree/compile_commands.json" ]] ||
                ! grep -qx 'CMAKE_EXPORT_COMPILE_COMMANDS:BOOL=ON' "$tree/CMakeCache.txt"; then
                cmake -S "$source_dir" -B "$tree" "${options[@]}" "${SAKAMOTO_CMAKE_CCACHE_ARGS[@]}"
            fi
        fi
        require_host_assertions "$tree"
    done

}

route_source() {
    awk '{ for (i = 1; i < NF; i++) if ($i == "src") { print $(i+1); exit } }'
}

resolve_android_control_client() {
    local candidate="" common_git="" main_root=""
    if [[ -n "${SAKAMOTO_CORE_CONTROL_CLIENT:-}" ]]; then
        [[ -f "$SAKAMOTO_CORE_CONTROL_CLIENT" && -x "$SAKAMOTO_CORE_CONTROL_CLIENT" ]] ||
            fail "SAKAMOTO_CORE_CONTROL_CLIENT is not an executable file: $SAKAMOTO_CORE_CONTROL_CLIENT"
        realpath -e -- "$SAKAMOTO_CORE_CONTROL_CLIENT"
        return 0
    fi
    common_git="$(git rev-parse --git-common-dir 2>/dev/null || true)"
    if [[ -n "$common_git" ]]; then
        main_root="$(cd "$common_git/.." 2>/dev/null && pwd)" || main_root=""
    fi
    local -a candidates=(
        "$PWD/build-output/.cache-v2/cargo/android-arm64/aarch64-linux-android/release/sakamoto-control"
        "$PWD/build-output/.cache-v2/device-tools/sakamoto-control-android-arm64"
        "$PWD/build-output/s344-phase2/final-closure/sakamoto-control-android-arm64"
    )
    if [[ -n "$main_root" && "$main_root" != "$PWD" ]]; then
        candidates+=(
            "$main_root/build-output/.cache-v2/cargo/android-arm64/aarch64-linux-android/release/sakamoto-control"
            "$main_root/build-output/.cache-v2/device-tools/sakamoto-control-android-arm64"
            "$main_root/build-output/s344-phase2/final-closure/sakamoto-control-android-arm64"
        )
    fi
    for candidate in "${candidates[@]}"; do
        if [[ -f "$candidate" && -x "$candidate" ]]; then
            realpath -e -- "$candidate"
            return 0
        fi
    done
    return 1
}

resolve_host_artifact() {
    local candidate="" common_git="" main_root=""
    if [[ -n "${SAKAMOTO_CORE_HOST_ARTIFACT:-}" ]]; then
        [[ -x "$SAKAMOTO_CORE_HOST_ARTIFACT/bin/sakamoto-product-core-host" ]] ||
            fail "SAKAMOTO_CORE_HOST_ARTIFACT missing bin/sakamoto-product-core-host: $SAKAMOTO_CORE_HOST_ARTIFACT"
        realpath -e -- "$SAKAMOTO_CORE_HOST_ARTIFACT"
        return 0
    fi
    common_git="$(git rev-parse --git-common-dir 2>/dev/null || true)"
    if [[ -n "$common_git" ]]; then
        main_root="$(cd "$common_git/.." 2>/dev/null && pwd)" || main_root=""
    fi
    local -a candidates=("$PWD/build-output/s61-recognition-20261102/product-vpp-host")
    if [[ -n "$main_root" && "$main_root" != "$PWD" ]]; then
        candidates+=("$main_root/build-output/s61-recognition-20261102/product-vpp-host")
    fi
    for candidate in "${candidates[@]}"; do
        if [[ -x "$candidate/bin/sakamoto-product-core-host" ]]; then
            realpath -e -- "$candidate"
            return 0
        fi
    done
    return 1
}

run_device() {
    local serial="$1" endpoint="${SAKAMOTO_CORE_PEER_IPV4:-}" host_artifact control_client apk
    local device_state android_route device_ip host_route output_root output lock_fd lock_path lock_owner
    local t_start t_s332_end t_s344_end
    local -a adb=(./dev/adb -s "$serial")
    [[ -n "$serial" && "$serial" != */* ]] || fail "invalid device serial: $serial"
    output_root="${SAKAMOTO_CORE_DEVICE_OUTPUT_ROOT:-$PWD/build-output/core-regression}"
    mkdir -p "$output_root"
    lock_path="$(python3 -B tests/device/helpers/device_lock.py resolve --serial "$serial")" ||
        fail "cannot resolve device lock path for $serial"
    [[ ! -L "$lock_path" ]] || fail "refusing symlinked device lock file: $lock_path"
    exec {lock_fd}<>"$lock_path"
    if ! flock -xn "$lock_fd"; then
        lock_owner="$(cat "$lock_path" 2>/dev/null || true)"
        fail "cannot lock device $serial ($lock_path)${lock_owner:+; held by $lock_owner}"
    fi
    python3 -B tests/device/helpers/device_lock.py write-metadata \
        --fd "$lock_fd" --serial "$serial" --owner "run-core-regression.sh" --checkout "$PWD" --pid "$$" ||
        fail "cannot record device lock metadata for $serial"

    run_adb() {
        (
            if [[ -n "${lock_fd:-}" ]]; then
                exec {lock_fd}>&-
            fi
            exec "${adb[@]}" "$@"
        )
    }

    device_state="$(run_adb get-state)" || fail "cannot reach device $serial"
    [[ "${device_state%$'\r'}" == device ]] ||
        fail "device $serial is not ready; check ./dev/adb devices -l"

    host_artifact="$(resolve_host_artifact)" ||
        fail "set SAKAMOTO_CORE_HOST_ARTIFACT to an existing Product Host artifact with saved-history support"
    control_client="$(resolve_android_control_client)" ||
        fail "set SAKAMOTO_CORE_CONTROL_CLIENT to an existing arm64 sakamoto-control binary for unified s344 verification"
    apk="${SAKAMOTO_CORE_APK:-}"
    local -a install=()
    if [[ -n "$apk" ]]; then
        [[ -f "$apk" ]] || fail "APK not found: $apk"
        apk="$(realpath -e -- "$apk")" || fail "cannot resolve APK path: $SAKAMOTO_CORE_APK"
        install=(--apk "$apk")
        if [[ "${SAKAMOTO_CORE_FORCE_INSTALL:-0}" == "1" ]]; then
            install+=(--force-install)
        fi
    fi

    if [[ -z "$endpoint" ]]; then
        android_route="$(run_adb shell ip -4 route get 1.1.1.1)" ||
            fail "device $serial has no IPv4 route; connect it to the test network"
        device_ip="$(route_source <<< "$android_route")"
        [[ -n "$device_ip" ]] || fail "no IPv4 source in the Android route: $android_route"
        host_route="$(ip -4 route get "$device_ip")" ||
            fail "Host has no IPv4 route to $device_ip"
        endpoint="$(route_source <<< "$host_route")"
        [[ -n "$endpoint" ]] || fail "set SAKAMOTO_CORE_PEER_IPV4 to the reachable Host test address"
    fi

    output="$(mktemp -d "$output_root/device.XXXXXXXX")"
    mkdir -p "$output/s332" "$output/s344"
    printf 'Device %s | traffic peer %s | evidence %s\n' "$serial" "$endpoint" "$output"
    t_start="$(date +%s)"
    # Phase 1: s332 debug query + UI + Root/VPN + host-saved (verifies/installs APK once).
    # Keep the same open-file description across preflight, s332, and s344.
    SAKAMOTO_CORE_DEVICE_LOCK_FD="$lock_fd" \
        python3 -B tests/device/s332-debug-query.py --serial "$serial" --output "$output/s332" \
        --client "$control_client" --host-artifact "$host_artifact" --endpoint "$endpoint" "${install[@]}"
    t_s332_end="$(date +%s)"
    # s332 stops VPP capture via runtimeStop, which can leave an idle RuntimeService
    # listening on control.sock. Stop the idle service cleanly so s344 starts from
    # exact quiescence (matching standalone s344 preconditions).
    run_adb shell su -c \
        'am stopservice --user 0 -n com.sakamoto.snort.androidruntime/.RuntimeService' \
        >/dev/null 2>&1 || true
    local q_try=0
    while (( q_try < 25 )); do
        if run_adb shell run-as com.sakamoto.snort.androidruntime \
            sh -c 'test ! -e files/product-control/control.sock && test ! -L files/product-control/control.sock' \
            >/dev/null 2>&1; then
            break
        fi
        sleep 0.2
        q_try=$((q_try + 1))
    done
    # Phase 2: s344 control IPC in the same Debug session (no redundant APK reinstall).
    SAKAMOTO_CORE_DEVICE_LOCK_FD="$lock_fd" \
        python3 -B tests/device/s344-control-ipc.py --serial "$serial" --client "$control_client" \
        --output "$output/s344"
    t_s344_end="$(date +%s)"
    printf 'Core regression (--device %s): PASS (s332=%ds s344=%ds total=%ds)\n' \
        "$serial" "$((t_s332_end - t_start))" "$((t_s344_end - t_s332_end))" "$((t_s344_end - t_start))"
}

[[ "${BASH_SOURCE[0]}" == "$0" ]] || return 0

case "${1:-}" in
    --host)    [[ $# == 1 ]] || fail "usage: $0 --host"; run_host ;;
    --pixel6a) [[ $# == 1 ]] || fail "usage: $0 --pixel6a"; run_device "$pixel6a" ;;
    --device)  [[ $# -le 2 && "${2:-}" != -* ]] || fail "usage: $0 --device [serial]"
               run_device "${2:-$pixel6a}" ;;
    *) fail "usage: $0 --host | --pixel6a | --device [serial]" ;;
esac
