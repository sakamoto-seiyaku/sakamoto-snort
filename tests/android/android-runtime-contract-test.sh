#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
out_dir="$(mktemp -d)"
trap 'rm -rf "$out_dir"' EXIT

javac -source 8 -target 8 -d "$out_dir" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/RuntimeControlProtocol.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/WorkerCpuPlacement.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/RuntimeControlRequest.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/RuntimeControlOrdering.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/RuntimeRecoveryPolicy.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/RootFaultEvent.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/ExplicitLifecycleQueue.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/RootFaultDelivery.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/RuntimeProfilePreference.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/RuntimeProfile.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/RuntimeProfileInitializationPlan.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/BoundedText.java" \
  "$repo_root/app/android-runtime/src/debug/java/com/sakamoto/snort/androidruntime/RuntimeEvidenceFormatter.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/ProductPacketAdapterContract.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/NetworkContextId.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/ApplicationSubjectId.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/ApplicationProtocolCatalog.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/ApplicationCatalogEntry.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/ApplicationCatalogProvider.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/ApplicationCatalogSnapshot.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/CapabilitySet.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/HealthIssue.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/RuntimeSummary.java" \
  "$repo_root/app/android-runtime/src/debug/java/com/sakamoto/snort/androidruntime/ReleaseDiagnosticsExport.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/RuntimeSnapshot.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/RuntimeStateStore.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/RuntimeControlNative.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/ProductCoreLifecycle.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/ProductCoreOwner.java" \
  "$repo_root/tests/android/RuntimeProfilePreferenceTest.java" \
  "$repo_root/tests/android/ApplicationCatalogSnapshotTest.java" \
  "$repo_root/tests/android/AndroidRuntimeContractTest.java" \
  "$repo_root/tests/android/WorkerCpuPlacementTest.java" \
  "$repo_root/tests/android/RuntimeEvidenceFormatterTest.java" \
  "$repo_root/tests/android/RootFaultEventContractTest.java" \
  "$repo_root/tests/android/RootFaultDeliveryContractTest.java"
java -cp "$out_dir" AndroidRuntimeContractTest \
  "$repo_root/src/product/vpp/product-vpp-artifact.properties" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime" \
  "$repo_root/app/android-runtime/src/debug/java/com/sakamoto/snort/androidruntime"
java -cp "$out_dir" WorkerCpuPlacementTest
java -cp "$out_dir" com.sakamoto.snort.androidruntime.RuntimeEvidenceFormatterTest
java -cp "$out_dir" com.sakamoto.snort.androidruntime.RootFaultEventContractTest
java -cp "$out_dir" com.sakamoto.snort.androidruntime.RootFaultDeliveryContractTest
java -cp "$out_dir" com.sakamoto.snort.androidruntime.ApplicationCatalogSnapshotTest
mkdir -p "$out_dir/stubs/android/os" "$out_dir/stubs/android/util"
cat >"$out_dir/stubs/android/os/SystemClock.java" <<'JAVA'
package android.os;
public final class SystemClock {
    public static long elapsedRealtime() { return System.nanoTime() / 1000000L; }
}
JAVA
cat >"$out_dir/stubs/android/util/Log.java" <<'JAVA'
package android.util;
public final class Log {
    public static int w(String tag, String msg, Throwable tr) { return 0; }
    public static int w(String tag, String msg) { return 0; }
    public static int i(String tag, String msg) { return 0; }
}
JAVA
javac -source 8 -target 8 -cp "$out_dir" -d "$out_dir" \
  "$out_dir/stubs/android/os/SystemClock.java" \
  "$out_dir/stubs/android/util/Log.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/RootNfqueueFirewallController.java" \
  "$repo_root/tests/android/RootNfqueueFirewallControllerTest.java"
java -cp "$out_dir" com.sakamoto.snort.androidruntime.RootNfqueueFirewallControllerTest
python3 "$repo_root/tests/android/s332_runner_ownership_test.py"

echo "android runtime contract seam: PASS"
java -cp "$out_dir" com.sakamoto.snort.androidruntime.RuntimeProfilePreferenceTest
