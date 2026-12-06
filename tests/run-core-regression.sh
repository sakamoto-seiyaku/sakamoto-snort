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

resolve_trusted_tmpdir() {
    python3 -B - "$PWD/$host_build" <<'PY'
import os
from pathlib import Path
import stat
import sys
import tempfile

euid = os.geteuid()
max_base_len = 52  # Keeps <base>/s344-<pid>-<label>/control.sock below SUN_LEN (108).

def ancestors_trusted(path: Path) -> bool:
    cur = path
    while True:
        try:
            st = os.lstat(cur)
        except OSError:
            return False
        if not stat.S_ISDIR(st.st_mode):
            return False
        mode = stat.S_IMODE(st.st_mode)
        sticky_tmp = str(cur) == "/tmp" and st.st_uid == 0 and (mode & stat.S_ISVTX) != 0
        trusted = sticky_tmp or (st.st_uid in (0, euid) and (mode & 0o022) == 0)
        if not trusted:
            return False
        if cur.parent == cur:
            return True
        cur = cur.parent

def writable(path: Path) -> bool:
    try:
        probe = tempfile.mkdtemp(prefix="sk-probe-", dir=str(path))
        os.rmdir(probe)
        return True
    except OSError:
        return False

current = Path(os.environ.get("TMPDIR") or "/tmp")
try:
    resolved_current = current.resolve(strict=True)
except OSError:
    resolved_current = None

if (
    resolved_current is not None
    and len(str(resolved_current)) <= max_base_len
    and ancestors_trusted(resolved_current)
    and writable(resolved_current)
):
    print(f"REUSE\t{resolved_current}")
    raise SystemExit(0)

candidates = []
for env_key in ("XDG_RUNTIME_DIR", "XDG_CACHE_HOME"):
    val = os.environ.get(env_key, "").strip()
    if val:
        candidates.append(Path(val))
home = os.environ.get("HOME", "").strip()
if home:
    candidates.append(Path(home) / ".cache")
if len(sys.argv) > 1 and sys.argv[1]:
    candidates.append(Path(sys.argv[1]))

for cand in candidates:
    try:
        resolved = cand.resolve(strict=True)
    except OSError:
        continue
    if len(str(resolved)) + 12 > max_base_len:
        continue
    if not ancestors_trusted(resolved) or not writable(resolved):
        continue
    ephemeral = Path(tempfile.mkdtemp(prefix="sk-", dir=str(resolved)))
    os.chmod(ephemeral, 0o700)
    print(f"EPHEMERAL\t{ephemeral}")
    raise SystemExit(0)

raise SystemExit(
    "Core regression: cannot locate a short trusted writable TMPDIR for UDS tests"
)
PY
}

host_ephemeral_tmpdir=""

cleanup_host_run() {
    if declare -F product_close_build_cache >/dev/null 2>&1; then
        product_close_build_cache || true
    fi
    if [[ -n "${host_ephemeral_tmpdir:-}" && -d "$host_ephemeral_tmpdir" ]]; then
        rm -rf -- "$host_ephemeral_tmpdir" || true
        host_ephemeral_tmpdir=""
    fi
}

run_host() {
    local repo_root="$PWD"
    local lock_fd
    local tmp_spec="" tmp_mode="" tmp_dir=""
    local cargo_target_dir=""
    local -a cmake_gen_args=()

    mkdir -p "$host_build"
    exec {lock_fd}>>"$host_build/.core-regression.lock"
    flock -x "$lock_fd" || fail "cannot lock the shared Host tree: $host_build"

    # shellcheck source=tools/product/build-cache.sh
    source "$repo_root/tools/product/build-cache.sh"

    trap cleanup_host_run EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    product_configure_ccache
    if [[ ! -f "$host_build/CMakeCache.txt" ]]; then
        echo "[host 0/4] Configuring shared Debug Host tree: $host_build"
        if command -v ninja >/dev/null 2>&1; then
            cmake_gen_args=(-G Ninja)
        fi
        cmake -S . -B "$host_build" "${cmake_gen_args[@]}" \
            -DCMAKE_BUILD_TYPE=Debug "${SAKAMOTO_CMAKE_CCACHE_ARGS[@]}"
    fi
    require_host_assertions

    tmp_spec="$(resolve_trusted_tmpdir)"
    IFS=$'\t' read -r tmp_mode tmp_dir <<< "$tmp_spec"
    if [[ "$tmp_mode" == "EPHEMERAL" ]]; then
        host_ephemeral_tmpdir="$tmp_dir"
    fi
    export TMPDIR="$tmp_dir"

    echo "[host 1/4] Rust workspace & fault-hook tests (offline, v2 cargo/host cache, TMPDIR=$TMPDIR)"
    product_open_build_cache "$repo_root" cargo/host "" \
        "profile=host-regression" \
        "cargo=$(cargo --version)" \
        "rustc=$(rustc --version)"
    cargo_target_dir="$PRODUCT_BUILD_CACHE_DIR"
    CARGO_TARGET_DIR="$cargo_target_dir" cargo test --offline --locked --workspace
    CARGO_TARGET_DIR="$cargo_target_dir" cargo test --offline --locked -p sakamoto-product-core --features test-fault-hooks

    echo "[host 2/4] Native C tests & CTest contracts ($host_build)"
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
        sakamoto-hev-stage-cache-test
    )
    local test_pattern
    test_pattern="$(IFS='|'; printf '%s' "${native_tests[*]}|${contracts[*]}")"
    cmake --build "$host_build" --parallel --target "${native_tests[@]}"
    CARGO_TARGET_DIR="$cargo_target_dir" ctest --test-dir "$host_build" --output-on-failure --no-tests=error -R "^($test_pattern)$"
    product_close_build_cache

    echo "[host 3/4] Android static shell contracts"
    bash tests/android/s54-root-permission-boundary-contract-test.sh
    bash tests/android/s54-upgrade-rollback-matrix-contract-test.sh
    bash tests/android/s57-runtime-profile-initialization-contract-test.sh
    bash tests/android/s59-v1-release-gate-contract-test.sh

    echo "[host 4/4] Host Python contract suites (zero bytecode)"
    PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest \
        tests/host/repository_navigation_test.py \
        tests/host/license_hygiene_test.py \
        tests/host/s340_release_bundle_contract_test.py \
        tests/host/s359_build_cache_v2_test.py \
        tests/host/s360_device_lock_and_backup_test.py \
        tests/host/product_build_cache_test.py \
        tests/host/product_output_cleanup_test.py \
        tests/host/product_output_storage_test.py \
        tests/host/s363_host_gate_and_hygiene_test.py

    echo "Core regression (--host): PASS"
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
