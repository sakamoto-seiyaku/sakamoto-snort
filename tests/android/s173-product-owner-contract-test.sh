#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
owner="$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/ProductCoreOwner.java"
service="$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/RuntimeService.java"
supervisor="${service%/*}/VppProcessSupervisor.java"
ownership="${service%/*}/ProductRuntimeOwnership.java"
runtime_contract="$repo_root/tests/android/android-runtime-contract-test.sh"

test -f "$owner"
test -f "$service"
grep -Fq 'public final class ProductCoreOwner' "$owner"
if grep -Fq 'public static final class Decision' "$owner" \
    || grep -Fq 'enum CleanupAction' "$owner" \
    || grep -Fq 'decideForStart' "$owner" \
    || grep -Fq 'decideCleanup' "$owner"; then
  echo "Product Core owner seam retains retired single-profile decision APIs" >&2
  exit 1
fi
grep -Fq 'public static final String RECORD_FILE = "owner.properties"' "$owner"
grep -Fq 'public static OwnerRecord read(File file)' "$owner"
grep -Fq 'public static OwnerRecord readPending(File file)' "$owner"
grep -Fq 'isInterruptedPublicationOnly' "$owner"
grep -Fq 'owner record key is duplicate or unknown' "$owner"
grep -Fq 'ProductCoreOwner.OwnerRecord.create' "$service"
grep -Fq 'owner.write(new File(profile, ProductCoreOwner.RECORD_FILE))' "$supervisor"
grep -Fq 'ProductCoreOwner.writeAtomic' "$ownership"
grep -Fq 'ProductCoreOwner.OwnerRecord.readPending' "$ownership"
grep -Fq 'ProductCoreOwner.isInterruptedPublicationOnly' "$ownership"
grep -Fq 'SAKAMOTO_VPP_OWNER_TOKEN", owner.token' "$supervisor"
grep -Fq 'auditProductCoreOwners' "$service"
grep -Fq 'auditProductCoreProfile' "$ownership"
grep -Fq 'buildGlobalProcessAuditCommand' "$ownership"
grep -Fq 'ProductCoreOwner.buildGlobalProcessAuditCommand' "$ownership"
grep -Fq 'auditGlobalProductCoreProcess' "$ownership"
grep -Fq 'ProductCoreOwner.buildProcessAuditCommand' "$ownership"
grep -Fq 'ProductCoreOwner.ProcessState.UNKNOWN' "$ownership"
grep -Fq 'Integer.toString(android.os.Process.myUid())' "$ownership"
grep -Fq 'ProductCoreOwner.Action.BLOCK_LIVE' "$service"
grep -Fq 'ProductCoreOwner.Action.BLOCK_UNKNOWN' "$service"
grep -Fq 'ProductCoreOwner.Action.CLEAN_THEN_START' "$service"
grep -Fq 'ProductCoreOwner.decideGlobalForStart' "$ownership"
grep -Fq 'ownerDecision.highestGeneration()' "$ownership"
grep -Fq 'cleanProductCoreProfile' "$service"
grep -Fq 'ownerAuthority' "$ownership"
grep -Fq 'Restore the' "$ownership"
grep -Fq 'ProductCoreOwner.GlobalDecision postKill' "$service"
grep -Fq 'cleanup_failed' "$service"
grep -Fq 'productCoreSession = null;' "$service"
grep -Fq 'process = null;' "$supervisor"
grep -Fq 'if (ENABLE_TEST_FAULTS && cleanupFaultInjected)' "$service"
grep -Fq 'File.createTempFile' "$owner"
grep -Fq 'candidate.renameTo(target)' "$owner"
grep -Fq 'output.getFD().sync()' "$owner"
grep -Fq 'candidate.delete()' "$owner"
grep -Fq 'owner.properties first' "$supervisor"
if grep -Fq 'process.pid()' "$service" "$supervisor" "$ownership" || grep -Fq 'ProcessHandle' "$service" "$supervisor" "$ownership"; then
  echo "Product Core owner seam uses an unsupported numeric PID API" >&2
  exit 1
fi

grep -Fq 'ProductCoreOwner.java' "$runtime_contract"

python3 - "$service" "$supervisor" "$ownership" <<'PY'
import pathlib
import sys

source = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")

supervisor, ownership = (pathlib.Path(path).read_text(encoding="utf-8")
                         for path in sys.argv[2:])


def method_body(signature, source=source):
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


start = method_body("private void startProductCoreRuntime(")
prepare = method_body("static void prepareProductCoreProfile(", supervisor)
fail = method_body("void failProductCoreGeneration(")
stop = method_body("private boolean stopRuntime(boolean stopService)")
residue = method_body("StopFailure stopResidue(", ownership)
residue_dispatch = method_body("private boolean stopProductCoreResidue(boolean stopService)")

if "return stopProductCoreResidue(stopService)" not in stop:
    raise AssertionError("Product Core STOP can fall through to the legacy cleanup path")
if start.index("auditProductCoreOwners") > start.index("cleanProductCoreResidue(ownerDecision)"):
    raise AssertionError("Product Core START deletes residue before owner audit")
if start.index("&& ENABLE_TEST_FAULTS && cleanupFaultInjected)") > start.index("cleanProductCoreResidue(ownerDecision)"):
    raise AssertionError("Product Core START cleanup fault can be bypassed")
if not (start.index("auditProductCoreOwners") < start.index("productRootNfqueueResidueClean()")
        < start.index("Process process = vpp.launch(")):
    raise AssertionError("Product Core START must clear stale Root hooks after audit but before VPP launch")
if prepare.index("owner.write") > prepare.index("ProductCoreOwner.writeAtomic"):
    raise AssertionError("Product Core START publishes startup before durable owner record")
if "owner.write" not in prepare or "ProductCoreOwner.writeAtomic" not in prepare:
    raise AssertionError("Product Core START launches before durable owner record")
if start.index("prepareProductCoreProfile(profileRoot, payload.nativeDir, owner") \
        > start.index("Process process = vpp.launch("):
    raise AssertionError("Product Core START launches before durable owner record")
if 'environment.put("SAKAMOTO_VPP_OWNER_TOKEN", owner.token)' not in method_body("Process launch(Payload", supervisor):
    raise AssertionError("Product Core launch does not pass the durable token")
if fail.index("if (clean)") > fail.index("productCoreSession = null"):
    raise AssertionError("Product Core failure clears handles outside successful cleanup")
if stop.index("if (!clean)") > stop.index("productCoreSession = null"):
    raise AssertionError("Product Core STOP clears handles before checking cleanup")
if "return false;" not in stop[stop.index("if (!clean)"):stop.index("productCoreSession = null")]:
    raise AssertionError("Product Core STOP does not retain durable owner authority on cleanup failure")
if "auditProductCoreOwnerForStop" not in residue or "cleanProductCoreResidue(ownerDecision)" not in residue:
    raise AssertionError("Product Core STOP residue path lacks its own owner audit/cleanup")
if "ENABLE_TEST_FAULTS && cleanupFaultInjected" not in residue_dispatch \
        or residue.index("if (cleanupFault)") > residue.index("cleanProductCoreResidue(ownerDecision)"):
    raise AssertionError("Product Core STOP residue deletes before cleanup fault barrier")
audit = method_body("ProductCoreOwner.GlobalDecision auditProductCoreOwners(", ownership)
if audit.index("auditGlobalProductCoreProcess") > audit.index("auditProductCoreProfile"):
    raise AssertionError("global executable audit must precede profile decisions")
profile_cleanup = method_body("boolean cleanProductCoreProfile(", ownership)
if profile_cleanup.index("deleteTree(child)") > profile_cleanup.index("owner.delete()"):
    raise AssertionError("owner authority must be deleted after profile contents")
if profile_cleanup.index("owner.delete()") > profile_cleanup.index("profile.delete()"):
    raise AssertionError("owner authority must be deleted immediately before directory")
profile_audit = method_body("private ProductCoreOwner.ProfileFact auditProductCoreProfile(", ownership)
if profile_audit.index("isInterruptedPublicationOnly") > profile_audit.index("owner.sameInstallation"):
    raise AssertionError("pending interrupted repair must precede artifact/revision mismatch")
if stop.index("&& vpp.terminateProductCoreProcess()") \
        > stop.index("ProductCoreOwner.GlobalDecision postKill"):
    raise AssertionError("live STOP publishes cleanup without a post-kill global audit")
PY

echo "sakamoto-173 Product Core owner contract: PASS"
