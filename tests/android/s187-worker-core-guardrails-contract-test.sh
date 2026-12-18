#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"

service="$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/RuntimeService.java"
supervisor="${service%/*}/VppProcessSupervisor.java"
placement="${service%/*}/WorkerCpuPlacement.java"
native_status="$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/RuntimeControlNative.java"
abi_header="$repo_root/src/product/include/sakamoto_product_abi.h"
rust_core="$repo_root/crates/product-core/src/lib.rs"
rust_sources=(
  "$repo_root/crates/product-core/src/"*.rs
  "$repo_root/crates/product-native-sys/src/"*.rs
  "$repo_root/crates/product-runtime-ffi/src/"*.rs
)
device_runner="$repo_root/tests/archive/device-legacy-202612/s187-worker-core-guardrails-product.sh"

for file in "$service" "$supervisor" "$placement" "$native_status" "$abi_header" "$rust_core" "$device_runner"; do
  test -f "$file"
done
test ! -x "$device_runner"

grep -Fq 'WorkerCpuPlacement.DEFAULT' "$service"
grep -Fq 'main-core 0' "$placement"

python3 - "$service" "$supervisor" "$native_status" "$abi_header" <<'PYCODE'
import pathlib
import sys

service = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
supervisor = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
native_status = pathlib.Path(sys.argv[3]).read_text(encoding="utf-8")
abi_header = pathlib.Path(sys.argv[4]).read_text(encoding="utf-8")


def body(source, signature):
    start = source.index(signature)
    brace = source.index("{", start)
    depth = 0
    for index in range(brace, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[start:index + 1]
    raise AssertionError("unclosed body for " + signature)


prepare = body(supervisor, "static void prepareProductCoreProfile(")
for token in (
        'activeWorkerPlacement.startupConfig()',
        '"plugin_path " + nativeLibraryPath',
        '"plugins {\\n  path " + nativeLibraryPath',
        "ProductCoreOwner.writeAtomic(new File(profile, \"startup.conf\")"):
    if token not in prepare:
        raise AssertionError("S187 startup placement/config seam missing " + token)
if prepare.index('"plugin_path " + nativeLibraryPath') > prepare.index('"plugins {\\n  path "'):
    raise AssertionError("startup config must still publish plugin_path before allowlist")
if prepare.index('activeWorkerPlacement.startupConfig()') > prepare.index('"unix {'):
    raise AssertionError("S187 CPU placement must be in startup.conf before unix runtime launch config")

start = body(service, "private void startProductCoreRuntime(")
if not (start.index("activeWorkerPlacement = requestedWorkerPlacement") <
        start.index("VppProcessSupervisor.prepareProductCoreProfile(") <
        start.index("vpp.launch(")):
    raise AssertionError("worker placement must be fixed in startup.conf before launch")
capture = body(service, "private void continueProductCoreStartup(")
if not (capture.index("workerCoreConfigMatches(status, activeWorkerPlacement, activeProfile)") <
        capture.index("productCaptureStarted = true") < capture.index("publishProductCoreRunning(")):
    raise AssertionError("published readiness must require the actual configured worker layout")

matches = body(supervisor, "static boolean workerCoreConfigMatches(")
for token in (
        "status.productGraphVppOwnerCores[owner] != activeWorkerPlacement.cpuId(owner)",
        "status.productGraphVppOwnerThreadIndexes[owner] != owner + 1",
        "status.productGraphWorkerCount == activeWorkerPlacement.ownerCount",
        "status.productGraphVppWorkerCount == activeWorkerPlacement.ownerCount",
        "status.productGraphVppMainCore == 0",
        "status.productGraphWorkerLayoutReady != 0"):
    if token not in matches:
        raise AssertionError("live topology validation missing " + token)
publish = body(service, "private boolean publish(")
if "persistenceGate.publish(" not in publish:
    raise AssertionError("the durable runtime-state projection must survive worker validation")
for command in ("resize", "reshard", "setWorker", "setPlacement"):
    if f"native {command}(" in native_status or f"session.{command}(" in service:
        raise AssertionError("worker placement must not mutate on a live session: " + command)
if "workerCoreConfigMatches" in publish:
    raise AssertionError("worker readiness checks belong to live Product Core status")

if "public static final int PRODUCT_ABI_VERSION = 8;" not in native_status or "static Status fromNative(" not in native_status:
    raise AssertionError("S187 Product Core JNI status must use compact typed ABI 8 Runtime Health")
for token in (
        "public final int productGraphWorkerCount",
        "public final int productGraphEnabled",
        "public final int productGraphAccepting",
        "public final int productGraphVppWorkerCount",
        "public final int productGraphVppMainCore",
        "public final int productGraphVppWorker0Core",
        "public final int productGraphVppWorker1Core",
        "public final int productGraphWorkerLayoutReady"):
    if token not in native_status:
        raise AssertionError("S187 native status missing " + token)
for token in (
        "uint64_t product_graph_hash_seed;",
        "uint32_t product_graph_handoff_credits;",
        "uint64_t product_graph_obligation_debt;",
        "uint64_t product_graph_buffer_debt;",
        "uint64_t product_graph_handoff_debt;"):
    if token not in abi_header:
        raise AssertionError("S187 Product Core diagnostics ABI missing " + token)
if "_Static_assert(sizeof(sakamoto_product_status_t) == 1160U" not in abi_header:
    raise AssertionError("S187 Product Core ABI must match compact Runtime Health layout")
PYCODE

for token in \
  'pub product_graph_worker_count: u32' \
  'pub product_graph_vpp_worker_count: u32' \
  'pub product_graph_vpp_main_core: u32' \
  'pub product_graph_worker_layout_ready: u32' \
  'product_graph_worker_count: value.product_graph_worker_count' \
  'product_graph_vpp_worker_count: value.product_graph_vpp_worker_count' \
  'value.product_graph_worker_count = status.product_graph_worker_count' \
  'value.product_graph_vpp_worker_count = status.product_graph_vpp_worker_count' \
  'assert_eq!(size_of::<ProductStatus>(), 1160)'; do
  grep -Fq -- "$token" "${rust_sources[@]}"
done

# Match the device runner's literal source, including its variable references.
# shellcheck disable=SC2016
for token in \
  'SAKAMOTO-187-worker-core-guardrails' \
  'dev/adb' \
  '28201JEGR0XPAJ' \
  'files/product-state/s187-worker-core-guardrails.properties' \
  '.s187-device-run.lock' \
  'if [[ "$run_lock_acquired" == 1 ]]; then' \
  'device_run_lock_acquired true' \
  'threshold_scope=engineering_guardrail_not_release_slo' \
  'pre_registered_thresholds=true' \
  'placement_fixed_before_start' \
  'dynamic_worker_change' \
  'am force-stop "$PACKAGE"' \
  'preflight_force_stop_after_install true' \
  'SAKAMOTO_VPP_OWNER_TOKEN' \
  'adb_devices_contains_serial' \
  'adb-devices.${attempt}.stderr' \
  'owner.properties' \
  'startup.conf' \
  'main_core_configured' \
  'worker_count_configured' \
  'worker_cores_configured' \
  '(^|[[:space:]])workers[[:space:]]+[0-9]' \
  'idle.cpuPct' \
  'active.cpuPct' \
  'dual_stack_tcp_udp_load' \
  'assert_placement_static' \
  'capture_proc_metrics' \
  'pidof libvpp_runtime.so vpp' \
  '^[0-9]+([[:space:]][0-9]+)*' \
  'Cpus_allowed_list' \
  'did not show a main thread pinned to core 0' \
  'fd_count' \
  'thread_count' \
  'rss_kb' \
  'vpn_network_not_found' \
  'vpn_network_retry' \
  'start_probe_activity' \
  'runtimeStart true --es runtimeProfile "$profile"' \
  'debugTrafficBindToVpn "$bind_to_vpn"' \
  'final_residue_clean true'; do
  grep -Fq -- "$token" "$device_runner"
done

if grep -Eq 'sakamoto-app|adb[.]exe|tun-poc|vpnlite|toybox nc|build-release-candidate|build-final-release|rm -rf' "$device_runner"; then
  echo "S187 runner uses a release/retired/historical path" >&2
  exit 1
fi

echo "sakamoto-187 worker/core guardrails contract: PASS"
