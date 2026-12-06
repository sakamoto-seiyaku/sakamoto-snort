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
    python3 - "$host_build/CMakeCache.txt" <<'PY'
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

run_host() {
    local lock_fd
    [[ -d "$host_build" ]] ||
        fail "configure the shared Host tree first: cmake -S . -B $host_build -DCMAKE_BUILD_TYPE=Debug"
    exec {lock_fd}>>"$host_build/.core-regression.lock"
    flock -x "$lock_fd" || fail "cannot lock the shared Host tree: $host_build"
    [[ -f "$host_build/CMakeCache.txt" ]] ||
        fail "configure the shared Host tree first: cmake -S . -B $host_build -DCMAKE_BUILD_TYPE=Debug"
    require_host_assertions

    local -a native_tests=(
        sakamoto-product-host-fixture-abi-test
        sakamoto-product-rule-config-test
        sakamoto-product-l4-policy-test
        sakamoto-product-flow-entry-test
        sakamoto-product-dns-query-test
        sakamoto-product-dns-response-test
    )
    local -a contracts=(
        sakamoto-repository-navigation-contract
        sakamoto-reference-naming-contract
        sakamoto-product-vpp-contract
        sakamoto-android-runtime-contract
        sakamoto-android-runtime-teardown-contract
        sakamoto-control-ipc-protocol
        sakamoto-product-control-socket
    )
    local test_pattern
    test_pattern="$(IFS='|'; printf '%s' "${native_tests[*]}|${contracts[*]}")"
    CARGO_TARGET_DIR="$PWD/$host_build/cargo-target" cargo test --locked -p sakamoto-product-core --features test-fault-hooks
    cmake --build "$host_build" --parallel --target "${native_tests[@]}"
    ctest --test-dir "$host_build" --output-on-failure --no-tests=error -R "^($test_pattern)$"
    bash tests/android/s54-root-permission-boundary-contract-test.sh
    bash tests/android/s54-upgrade-rollback-matrix-contract-test.sh
    bash tests/android/s57-runtime-profile-initialization-contract-test.sh
}

route_source() {
    awk '{ for (i = 1; i < NF; i++) if ($i == "src") { print $(i+1); exit } }'
}

run_device() {
    local serial="$1" endpoint="${SAKAMOTO_CORE_PEER_IPV4:-}" host_artifact apk
    local device_state android_route device_ip host_route output_root output lock_fd lock_path lock_owner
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

    device_state="$("${adb[@]}" get-state)" || fail "cannot reach device $serial"
    [[ "${device_state%$'\r'}" == device ]] ||
        fail "device $serial is not ready; check ./dev/adb devices -l"

    host_artifact="${SAKAMOTO_CORE_HOST_ARTIFACT:-build-output/s61-recognition-20261102/product-vpp-host}"
    [[ -x "$host_artifact/bin/sakamoto-product-core-host" ]] ||
        fail "set SAKAMOTO_CORE_HOST_ARTIFACT to an existing Product Host artifact with saved-history support"
    apk="${SAKAMOTO_CORE_APK:-}"
    local -a install=()
    if [[ -n "$apk" ]]; then
        [[ -f "$apk" ]] || fail "APK not found: $apk"
        apk="$(realpath -e -- "$apk")" || fail "cannot resolve APK path: $SAKAMOTO_CORE_APK"
        install=(--apk "$apk")
    fi

    if [[ -z "$endpoint" ]]; then
        android_route="$("${adb[@]}" shell ip -4 route get 1.1.1.1)" ||
            fail "device $serial has no IPv4 route; connect it to the test network"
        device_ip="$(route_source <<< "$android_route")"
        [[ -n "$device_ip" ]] || fail "no IPv4 source in the Android route: $android_route"
        host_route="$(ip -4 route get "$device_ip")" ||
            fail "Host has no IPv4 route to $device_ip"
        endpoint="$(route_source <<< "$host_route")"
        [[ -n "$endpoint" ]] || fail "set SAKAMOTO_CORE_PEER_IPV4 to the reachable Host test address"
    fi

    output="$(mktemp -d "$output_root/device.XXXXXXXX")"
    printf 'Device %s | traffic peer %s | evidence %s\n' "$serial" "$endpoint" "$output"
    # Keep the same open-file description across preflight and Python cleanup.
    SAKAMOTO_CORE_DEVICE_LOCK_FD="$lock_fd" \
        python3 -B tests/device/s332-debug-query.py --serial "$serial" --output "$output" \
        --host-artifact "$host_artifact" --endpoint "$endpoint" "${install[@]}"
}

case "${1:-}" in
    --host)    [[ $# == 1 ]] || fail "usage: $0 --host"; run_host ;;
    --pixel6a) [[ $# == 1 ]] || fail "usage: $0 --pixel6a"; run_device "$pixel6a" ;;
    --device)  [[ $# -le 2 && "${2:-}" != -* ]] || fail "usage: $0 --device [serial]"
               run_device "${2:-$pixel6a}" ;;
    *) fail "usage: $0 --host | --pixel6a | --device [serial]" ;;
esac
