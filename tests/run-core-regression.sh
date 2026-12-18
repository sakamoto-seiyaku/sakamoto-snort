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
host_stage_logdir=""
host_bg_pids=()

remove_bg_pid() {
    local target="$1"
    local -a remaining=()
    local pid
    for pid in "${host_bg_pids[@]}"; do
        if [[ "$pid" != "$target" ]]; then
            remaining+=("$pid")
        fi
    done
    host_bg_pids=("${remaining[@]}")
}

cleanup_host_run() {
    local pid
    local -a to_kill=()
    for pid in "${host_bg_pids[@]}"; do
        if kill -0 "$pid" 2>/dev/null || kill -0 -- -"$pid" 2>/dev/null; then
            kill -TERM -- -"$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
            to_kill+=("$pid")
        fi
    done
    if [[ "${#to_kill[@]}" -gt 0 ]]; then
        local attempt alive
        for (( attempt = 0; attempt < 40; attempt++ )); do
            alive=0
            for pid in "${to_kill[@]}"; do
                if kill -0 "$pid" 2>/dev/null || kill -0 -- -"$pid" 2>/dev/null; then
                    alive=1
                    break
                fi
            done
            [[ "$alive" -eq 0 ]] && break
            sleep 0.05
        done
        for pid in "${to_kill[@]}"; do
            if kill -0 "$pid" 2>/dev/null || kill -0 -- -"$pid" 2>/dev/null; then
                kill -KILL -- -"$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true
            fi
        done
        for pid in "${to_kill[@]}"; do
            wait "$pid" 2>/dev/null || true
        done
    fi
    host_bg_pids=()
    if declare -F product_close_build_cache >/dev/null 2>&1; then
        product_close_build_cache || true
    fi
    if [[ -n "${host_stage_logdir:-}" && -d "$host_stage_logdir" ]]; then
        rm -rf -- "$host_stage_logdir" || true
        host_stage_logdir=""
    fi
    if [[ -n "${host_ephemeral_tmpdir:-}" && -d "$host_ephemeral_tmpdir" ]]; then
        rm -rf -- "$host_ephemeral_tmpdir" || true
        host_ephemeral_tmpdir=""
    fi
}

run_python_suites_parallel() {
    local exec_mode="$1"
    local max_workers="$2"
    shift 2
    local py_runner
    IFS= read -r -d '' py_runner <<'PY' || true
from concurrent.futures import ThreadPoolExecutor
import os
import signal
import subprocess
import sys
import threading
import time

max_workers = max(1, int(sys.argv[1]))
suites = sys.argv[2:]
active_lock = threading.Lock()
active_procs: set[subprocess.Popen[str]] = set()
interrupted = threading.Event()


def _kill_proc_group(proc: subprocess.Popen[str], sig: int) -> None:
    try:
        os.killpg(proc.pid, sig)
    except ProcessLookupError:
        pass
    except OSError:
        if proc.poll() is None:
            try:
                proc.kill() if sig == signal.SIGKILL else proc.terminate()
            except OSError:
                pass


def _reap_proc_group(proc: subprocess.Popen[str]) -> None:
    _kill_proc_group(proc, signal.SIGTERM)
    try:
        proc.wait(timeout=0.5)
    except subprocess.TimeoutExpired:
        _kill_proc_group(proc, signal.SIGKILL)
        proc.wait()


def _terminate_active(signum: int, _frame) -> None:
    interrupted.set()
    with active_lock:
        procs = list(active_procs)
    for proc in procs:
        if proc.poll() is None:
            _kill_proc_group(proc, signal.SIGTERM)
    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline:
        if all(proc.poll() is not None for proc in procs):
            break
        time.sleep(0.02)
    for proc in procs:
        if proc.poll() is None:
            _kill_proc_group(proc, signal.SIGKILL)
    for proc in procs:
        try:
            proc.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            pass
    raise SystemExit(128 + signum)


signal.signal(signal.SIGINT, _terminate_active)
signal.signal(signal.SIGTERM, _terminate_active)


def run_suite(suite: str) -> tuple[str, int, float, str, str]:
    started = time.monotonic()
    if interrupted.is_set():
        return suite, 130, 0.0, "", ""
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONOPTIMIZE"] = "0"
    proc = subprocess.Popen(
        [sys.executable, "-B", "-m", "unittest", suite],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        start_new_session=True,
    )
    with active_lock:
        if interrupted.is_set():
            _reap_proc_group(proc)
            return suite, 130, time.monotonic() - started, "", ""
        active_procs.add(proc)
    try:
        stdout, stderr = proc.communicate()
    finally:
        with active_lock:
            active_procs.discard(proc)
    return suite, proc.returncode, time.monotonic() - started, stdout, stderr


workers = min(len(suites), max_workers)
failed = False
with ThreadPoolExecutor(max_workers=workers) as pool:
    for suite, rc, elapsed, stdout, stderr in pool.map(run_suite, suites):
        status = "PASS" if rc == 0 else f"FAIL (exit {rc})"
        print(f"  [{status}] {suite} ({elapsed:.2f}s)", flush=True)
        if rc != 0:
            failed = True
            if stdout:
                sys.stdout.write(stdout)
            if stderr:
                sys.stderr.write(stderr)
            sys.stdout.flush()
            sys.stderr.flush()

if failed or interrupted.is_set():
    raise SystemExit(1)
PY
    if [[ "$exec_mode" == "setsid-exec" ]]; then
        exec setsid env PYTHONDONTWRITEBYTECODE=1 PYTHONOPTIMIZE=0 \
            python3 -B -c "$py_runner" "$max_workers" "$@"
    else
        PYTHONDONTWRITEBYTECODE=1 PYTHONOPTIMIZE=0 \
            python3 -B -c "$py_runner" "$max_workers" "$@"
    fi
}

run_workspace_rust_tests_parallel() {
    local cargo_target_dir="$1"
    local max_workers="$2"
    CARGO_TARGET_DIR="$cargo_target_dir" PYTHONDONTWRITEBYTECODE=1 \
        python3 -B - "$max_workers" <<'PY'
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time

max_workers = max(1, int(sys.argv[1]))
active_lock = threading.Lock()
active_procs: set[subprocess.Popen[str]] = set()
interrupted = threading.Event()


def _kill_proc_group(proc: subprocess.Popen[str], sig: int) -> None:
    try:
        os.killpg(proc.pid, sig)
    except ProcessLookupError:
        pass
    except OSError:
        if proc.poll() is None:
            try:
                proc.kill() if sig == signal.SIGKILL else proc.terminate()
            except OSError:
                pass


def _reap_proc_group(proc: subprocess.Popen[str]) -> None:
    _kill_proc_group(proc, signal.SIGTERM)
    try:
        proc.wait(timeout=0.5)
    except subprocess.TimeoutExpired:
        _kill_proc_group(proc, signal.SIGKILL)
        proc.wait()


def _terminate_active(signum: int, _frame) -> None:
    interrupted.set()
    with active_lock:
        procs = list(active_procs)
    for proc in procs:
        if proc.poll() is None:
            _kill_proc_group(proc, signal.SIGTERM)
    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline:
        if all(proc.poll() is not None for proc in procs):
            break
        time.sleep(0.02)
    for proc in procs:
        if proc.poll() is None:
            _kill_proc_group(proc, signal.SIGKILL)
    for proc in procs:
        try:
            proc.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            pass
    raise SystemExit(128 + signum)


signal.signal(signal.SIGINT, _terminate_active)
signal.signal(signal.SIGTERM, _terminate_active)

build = subprocess.run(
    [
        "cargo",
        "test",
        "--offline",
        "--locked",
        "--workspace",
        "--no-run",
        "--message-format=json-render-diagnostics",
    ],
    stdout=subprocess.PIPE,
    text=True,
)
if build.returncode != 0:
    raise SystemExit(build.returncode)

targets: list[tuple[str, str, str]] = []
seen: set[str] = set()
for line in build.stdout.splitlines():
    line = line.strip()
    if not line.startswith("{"):
        continue
    msg = json.loads(line)
    if msg.get("reason") != "compiler-artifact":
        continue
    if not msg.get("profile", {}).get("test"):
        continue
    executable = msg.get("executable")
    if not executable or executable in seen:
        continue
    seen.add(executable)
    manifest_dir = str(Path(msg["manifest_path"]).parent)
    target = msg.get("target", {})
    pkg_name = Path(manifest_dir).name
    label = f"{pkg_name}::{target.get('name', Path(executable).name)}"
    targets.append((label, executable, manifest_dir))

if not targets:
    raise SystemExit("Core regression: cargo test --workspace --no-run produced no test executables")


def run_bin(entry: tuple[str, str, str]) -> tuple[str, int, float, str, str]:
    label, executable, manifest_dir = entry
    started = time.monotonic()
    if interrupted.is_set():
        return label, 130, 0.0, "", ""
    env = dict(os.environ)
    env["CARGO_MANIFEST_DIR"] = manifest_dir
    proc = subprocess.Popen(
        [executable],
        cwd=manifest_dir,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        start_new_session=True,
    )
    with active_lock:
        if interrupted.is_set():
            _reap_proc_group(proc)
            return label, 130, time.monotonic() - started, "", ""
        active_procs.add(proc)
    try:
        stdout, stderr = proc.communicate()
    finally:
        with active_lock:
            active_procs.discard(proc)
    return label, proc.returncode, time.monotonic() - started, stdout, stderr


workers = min(len(targets), max_workers)
failed = False
with ThreadPoolExecutor(max_workers=workers) as pool:
    for label, rc, elapsed, stdout, stderr in pool.map(run_bin, targets):
        summary = ""
        for line in reversed(stdout.splitlines()):
            if line.startswith("test result:"):
                summary = line
                break
        status = "PASS" if rc == 0 else f"FAIL (exit {rc})"
        suffix = f" — {summary}" if summary else ""
        print(f"  [{status}] {label} ({elapsed:.2f}s){suffix}", flush=True)
        if rc != 0:
            failed = True
            if stdout:
                sys.stdout.write(stdout)
            if stderr:
                sys.stderr.write(stderr)
            sys.stdout.flush()
            sys.stderr.flush()

if failed or interrupted.is_set():
    raise SystemExit(1)
PY
}

run_host() {
    local repo_root="$PWD"
    local lock_fd
    local tmp_spec="" tmp_mode="" tmp_dir=""
    local cargo_target_dir=""
    local jobs=""
    local -a cmake_gen_args=()

    mkdir -p "$host_build"
    exec {lock_fd}>>"$host_build/.core-regression.lock"
    flock -x "$lock_fd" || fail "cannot lock the shared Host tree: $host_build"

    # shellcheck source=tools/product/build-cache.sh
    source "$repo_root/tools/product/build-cache.sh"

    trap cleanup_host_run EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    product_configure_ccache "$PWD"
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
    jobs="$(nproc 2>/dev/null || echo 4)"
    host_stage_logdir="$(mktemp -d "$TMPDIR/sk-host-logs.XXXXXXXX")"

    local -a native_tests=(
        sakamoto-product-host-fixture-abi-test
        sakamoto-product-rule-config-test
        sakamoto-product-l4-policy-test
        sakamoto-product-flow-entry-test
        sakamoto-product-flow-slab-test
        sakamoto-product-platform-caps-test
        sakamoto-product-flow-tcp-test
        sakamoto-product-flow-sni-test
        sakamoto-product-flow-timeout-test
        sakamoto-product-flow-fast-aging-prod-test
        sakamoto-product-flow-fast-aging-debug-test
        sakamoto-product-dns-query-test
        sakamoto-product-dns-response-test
    )
    local -a contracts=(
        sakamoto-repository-navigation-contract
        sakamoto-reference-naming-contract
        sakamoto-product-vpp-contract
        product_root_dns_receiver
        sakamoto-product-root-defaults-test
        sakamoto-product-packet-batch-test
        sakamoto-product-external-batch-test
        sakamoto-product-policy-batch-test
        sakamoto-product-consumer-terminal-test
        sakamoto-product-flow-pools-lifecycle-test
        sakamoto-android-runtime-contract
        sakamoto-android-runtime-teardown-contract
        sakamoto-control-ipc-protocol
        sakamoto-product-control-socket
        sakamoto-hev-stage-cache-test
    )
    local -a android_contracts=(
        tests/android/s54-root-permission-boundary-contract-test.sh
        tests/android/s54-upgrade-rollback-matrix-contract-test.sh
        tests/android/s57-runtime-profile-initialization-contract-test.sh
        tests/android/s59-v1-release-gate-contract-test.sh
    )
    # Isolated Python suites use only tempdirs/read-only source inspection and
    # never touch build-output/ or source mtimes, so they overlap [host 1/4..2/4].
    local -a isolated_python_suites=(
        tests/android/s332_runner_ownership_test.py
        tests/host/s360_device_lock_and_backup_test.py
        tests/host/s340_release_bundle_contract_test.py
        tests/host/product_build_cache_test.py
        tests/host/license_hygiene_test.py
        tests/host/product_output_cleanup_test.py
        tests/host/product_output_storage_test.py
        tests/host/s371_capacity_parity_test.py
        tests/host/device_script_surface_contract_test.py
    )
    # Repo/cache-sensitive Python suites run in parallel after [host 1/4..3/4]
    # close cargo/host (e.g. s359 mutates a private header mtime temporarily).
    # repository_navigation_test.py already runs in [host 2/4] via CTest
    # (sakamoto-repository-navigation-contract).
    local -a post_build_python_suites=(
        tests/host/s359_build_cache_v2_test.py
        tests/host/s363_host_gate_and_hygiene_test.py
    )
    # Keep in sync with every non-ignored #[cfg(feature = "test-fault-hooks")]
    # integration test under crates/product-core/tests/ (checked by s363 test).
    local -a fault_hook_tests=(
        scaled_disk_pressure_reclaims_ended_detail_and_preserves_exact_totals
        quota_rechecks_freed_pages_before_promoting_or_evicting_history
        scaled_quota_promotes_old_minutes_before_shortening_aggregate_coverage
        real_clock_reconciliation_preserves_fresh_details_across_close_and_generations_fast
        dns_rows_obey_existing_database_byte_pressure
    )

    # Start independent native C build, read-only Android shell contracts, and
    # isolated Python suites in their own sessions with lock_fd closed, before
    # acquiring cargo/host so they never inherit either lock.
    local cmake_log="$host_stage_logdir/cmake-build.log"
    local cmake_pid=""
    (
        exec {lock_fd}>&-
        exec setsid cmake --build "$host_build" --parallel "$jobs" --target "${native_tests[@]}"
    ) >"$cmake_log" 2>&1 &
    cmake_pid=$!
    host_bg_pids+=("$cmake_pid")

    local -a android_pids=()
    local -a android_logs=()
    local idx=0
    local script="" log_file=""
    for script in "${android_contracts[@]}"; do
        log_file="$host_stage_logdir/android-${idx}.log"
        (
            exec {lock_fd}>&-
            exec setsid bash "$script"
        ) >"$log_file" 2>&1 &
        android_pids+=("$!")
        android_logs+=("$log_file")
        host_bg_pids+=("$!")
        idx=$((idx + 1))
    done

    local python_bg_log="$host_stage_logdir/python-isolated.log"
    local python_bg_pid=""
    (
        exec {lock_fd}>&-
        run_python_suites_parallel setsid-exec "$jobs" "${isolated_python_suites[@]}"
    ) >"$python_bg_log" 2>&1 &
    python_bg_pid=$!
    host_bg_pids+=("$python_bg_pid")

    echo "[host 1/4] Rust workspace & fault-hook tests (offline, v2 cargo/host cache, parallel=$jobs, TMPDIR=$TMPDIR)"
    product_open_build_cache "$repo_root" cargo/host "" \
        "profile=host-regression" \
        "cargo=$(cargo --version)" \
        "rustc=$(rustc --version)"
    cargo_target_dir="$PRODUCT_BUILD_CACHE_DIR"
    run_workspace_rust_tests_parallel "$cargo_target_dir" "$jobs"
    CARGO_TARGET_DIR="$cargo_target_dir" cargo test --offline --locked --workspace --doc
    CARGO_TARGET_DIR="$cargo_target_dir" cargo test --offline --locked \
        -p sakamoto-product-core --features test-fault-hooks \
        --test observation_retention --test dns_observation -- \
        --exact "${fault_hook_tests[@]}"

    echo "[host 2/4] Native C tests & CTest contracts ($host_build, parallel=$jobs)"
    local cmake_status=0
    wait "$cmake_pid" || cmake_status=$?
    remove_bg_pid "$cmake_pid"
    if [[ -s "$cmake_log" ]]; then
        cat "$cmake_log"
    fi
    if [[ "$cmake_status" -ne 0 ]]; then
        fail "native C build failed (exit $cmake_status)"
    fi
    local test_pattern
    test_pattern="$(IFS='|'; printf '%s' "${native_tests[*]}|${contracts[*]}")"
    CARGO_TARGET_DIR="$cargo_target_dir" ctest --test-dir "$host_build" \
        --parallel "$jobs" --output-on-failure --no-tests=error -R "^($test_pattern)$"
    product_close_build_cache

    echo "[host 3/4] Android static shell contracts (parallel=${#android_contracts[@]})"
    local android_failed=0
    local step_status=0
    for idx in "${!android_contracts[@]}"; do
        step_status=0
        wait "${android_pids[$idx]}" || step_status=$?
        remove_bg_pid "${android_pids[$idx]}"
        if [[ -s "${android_logs[$idx]}" ]]; then
            cat "${android_logs[$idx]}"
        fi
        if [[ "$step_status" -ne 0 ]]; then
            printf 'Core regression: Android contract failed (%s, exit %d)\n' \
                "${android_contracts[$idx]}" "$step_status" >&2
            android_failed=1
        fi
    done
    if [[ "$android_failed" -ne 0 ]]; then
        exit 1
    fi

    echo "[host 4/4] Host Python contract suites (parallel=$(( ${#isolated_python_suites[@]} + ${#post_build_python_suites[@]} )), zero bytecode)"
    local python_post_status=0
    run_python_suites_parallel direct "$jobs" "${post_build_python_suites[@]}" || python_post_status=$?
    local python_bg_status=0
    wait "$python_bg_pid" || python_bg_status=$?
    remove_bg_pid "$python_bg_pid"
    if [[ -s "$python_bg_log" ]]; then
        cat "$python_bg_log"
    fi
    if [[ "$python_post_status" -ne 0 || "$python_bg_status" -ne 0 ]]; then
        exit 1
    fi

    echo "Core regression (--host): PASS"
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

case "${1:-}" in
    --host)    [[ $# == 1 ]] || fail "usage: $0 --host"; run_host ;;
    --pixel6a) [[ $# == 1 ]] || fail "usage: $0 --pixel6a"; run_device "$pixel6a" ;;
    --device)  [[ $# -le 2 && "${2:-}" != -* ]] || fail "usage: $0 --device [serial]"
               run_device "${2:-$pixel6a}" ;;
    *) fail "usage: $0 --host | --pixel6a | --device [serial]" ;;
esac
