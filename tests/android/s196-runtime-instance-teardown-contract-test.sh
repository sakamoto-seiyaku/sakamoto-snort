#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
service="$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/RuntimeService.java"
ownership="${service%/*}/ProductRuntimeOwnership.java"

test -f "$service"
grep -Fq 'private static volatile RuntimeService activeServiceInstance' "$service"
grep -Fq 'private static final ReentrantLock SERVICE_INSTANCE_LOCK' "$service"
grep -Fq 'new RuntimeLifecycleExecutor(SERVICE_INSTANCE_LOCK)' "$service"
grep -Fq 'private volatile boolean serviceInstanceSuperseded' "$service"
grep -Fq 'runtime_service_instance=superseded' "$service"
grep -Fq 'lifecycle_teardown=skipped_superseded_service' "$service"
grep -Fq 'product_core_cleanup=skipped_superseded_service' "$service"
grep -Fq 'product_core_global_cleanup=skipped_superseded_service' "$ownership"

python3 - "$service" "$ownership" <<'PY'
import pathlib
import sys

source = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")


def body(signature, source=source):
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
    raise AssertionError("unclosed method: " + signature)


create = body("public void onCreate()")
claim = body("private void claimServiceInstance()")
stop = body("private boolean stopRuntime()")
residue = body("private boolean stopProductCoreResidue()")
ownership = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
global_stop = body("StopFailure stopResidue(", ownership)
destroy = body("public void onDestroy()")
fail = body("void failProductCoreGeneration(")
startup = body("private void continueProductCoreStartup()")
recovery = body("private boolean recoverRootRuntimeAfterFailure(")
vpn_recovery = body("private boolean recoverVpnFlowStackAfterFailure(")
health_query = body("private void queueHealthQuery(")
stop_inactive = body("private void stopIfInactive(int startId, long expectedEpoch)")
clear_inactive = body("private synchronized void clearInactiveForegroundAndStop(")
signal = body("private boolean signalExactOwner(", ownership)

for token in (
        "previousInstance = activeServiceInstance",
        "activeServiceInstance = this",
        "previousInstance.serviceInstanceSuperseded = true",
        "previousInstance.stopRequested = true"):
    if token not in claim:
        raise AssertionError("service replacement does not fence the old instance: " + token)

if stop.index("isSupersededServiceInstance()") > stop.index("stopProductCoreResidue("):
    raise AssertionError("superseded teardown guard must precede Product Core cleanup")
if residue.index("isSupersededServiceInstance()") > residue.index("initializeProfilePaths"):
    raise AssertionError("superseded residue cleanup guard must precede profile access")
if residue.index("isSupersededServiceInstance()") > residue.index(
        "ownership.stopResidue("):
    raise AssertionError("superseded residue cleanup guard must precede global termination")
if "this::isSupersededServiceInstance" not in residue:
    raise AssertionError("residue cleanup must pass a live instance check to the owner")
def ordered(method, *tokens):
    positions = [method.index(token) for token in tokens]
    assert positions == sorted(positions), tokens


ordered(create, "SERVICE_INSTANCE_LOCK.tryLock()", "claimServiceInstance()",
        "SERVICE_INSTANCE_LOCK.unlock()", "enqueueLifecycle(this::claimServiceInstance)")
ordered(global_stop, "auditProductCoreOwnerForStop", "Action.BLOCK_UNKNOWN",
        "superseded.getAsBoolean()", "terminateGlobalProductCoreProcessesForStop(", "if (cleanupFault)",
        "firewall.productRootNfqueueResidueClean()")
ordered(signal, "readProductCoreOwner(", "owner.generation != current.generation",
        "!owner.token.equals(current.token)", "ProductCoreOwner.buildSignalCommand(")
ordered(startup, "InstallResult.AUTHORIZATION_REQUIRED",
        '"root_authorization_required"', '"Root NFQUEUE INPUT/OUTPUT hooks could not be installed"')
ordered(fail, "publishError(RuntimeRecoveryPolicy.afterCleanup(code, clean)",
        "!clean, ProductCoreLifecycle.UNKNOWN_PID", "recoverRootRuntimeAfterFailure(clean, code, message)")
ordered(recovery, '"root_authorization_required".equals(code)', "recoveryPolicy.afterFailure(",
        "ensureForeground(RuntimeProfile.ROOT)", "startRuntime(RuntimeProfile.ROOT)")
ordered(vpn_recovery, "recoveryPolicy.afterVpnFlowStackFailure(",
        "ensureForeground(RuntimeProfile.VPN)", "startRuntime(RuntimeProfile.VPN)")
ordered(health_query, "observedLifecycleEpoch = explicitLifecycle.current()",
        "refreshRuntimeHealth()", "stopIfInactive(", "observedLifecycleEpoch);")
ordered(stop_inactive, "startId <= 0 || startId != latestStartId",
        "explicitLifecycle.runIfCurrent(expectedEpoch", "clearInactiveForegroundAndStop(startId)")
ordered(clear_inactive, "startId != latestStartId", "stopForeground(true)", "stopSelf(startId)")

if "final boolean ownsServiceInstance = isCurrentServiceInstance()" not in destroy:
    raise AssertionError("onDestroy must capture instance ownership before queuing teardown")
if destroy.index("ownsServiceInstance && isCurrentServiceInstance()") > destroy.index(
        "publish(RuntimeSnapshot.stopping(snapshot))"):
    raise AssertionError("stale onDestroy must not publish an obsolete stopping projection")
if "if (ownsServiceInstance && isCurrentServiceInstance())" not in destroy:
    raise AssertionError("onDestroy teardown must require current instance ownership")
if "if (activeServiceInstance == this)" not in destroy:
    raise AssertionError("onDestroy must not clear a replacement service's authority")
if destroy.index("lifecycle.shutdown()") < destroy.index("activeServiceInstance == this"):
    raise AssertionError("service authority must be cleared before lifecycle shutdown")

print("sakamoto-196 runtime-instance teardown contract: PASS")
PY

out_dir="$(mktemp -d)"
trap 'rm -rf -- "$out_dir"' EXIT
javac --release 8 -d "$out_dir" \
  "${service%/*}/RuntimeLifecycleExecutor.java" \
  "${service%/*}/ExplicitLifecycleQueue.java" \
  "${service%/*}/RootFaultDelivery.java" \
  "${service%/*}/ControlStartPermission.java" \
  "${service%/*}/RuntimeRecoveryPolicy.java" \
  "${service%/*}/BoundedText.java" \
  "$repo_root/tests/android/RuntimeTeardownContractTest.java"
java -cp "$out_dir" com.sakamoto.snort.androidruntime.RuntimeTeardownContractTest
