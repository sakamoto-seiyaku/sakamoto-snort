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
mkdir -p "$out_dir/stubs/android/os" "$out_dir/stubs/android/util" \
  "$out_dir/stubs/android/content/res" "$out_dir/stubs/android/content/pm" \
  "$out_dir/stubs/android/app" "$out_dir/stubs/android/net" "$out_dir/stubs/org/json"
cat >"$out_dir/stubs/android/os/SystemClock.java" <<'JAVA'
package android.os;
public final class SystemClock {
    public static long elapsedRealtime() { return System.nanoTime() / 1000000L; }
    public static long elapsedRealtimeNanos() { return System.nanoTime(); }
}
JAVA
cat >"$out_dir/stubs/android/os/Process.java" <<'JAVA'
package android.os;
public final class Process {
    public static int myUid() { return 10000; }
}
JAVA
cat >"$out_dir/stubs/android/os/Bundle.java" <<'JAVA'
package android.os;
public final class Bundle {
    public void putString(String key, String value) {}
}
JAVA
cat >"$out_dir/stubs/android/os/ResultReceiver.java" <<'JAVA'
package android.os;
public class ResultReceiver {
    public void send(int resultCode, Bundle resultData) {}
}
JAVA
cat >"$out_dir/stubs/android/os/Looper.java" <<'JAVA'
package android.os;
public final class Looper {}
JAVA
cat >"$out_dir/stubs/android/os/Handler.java" <<'JAVA'
package android.os;
public class Handler {
    public Handler(Looper looper) {}
}
JAVA
cat >"$out_dir/stubs/android/os/HandlerThread.java" <<'JAVA'
package android.os;
public class HandlerThread extends Thread {
    public HandlerThread(String name) { super(name); }
    public Looper getLooper() { return new Looper(); }
    public boolean quitSafely() { return true; }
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
cat >"$out_dir/stubs/android/app/Activity.java" <<'JAVA'
package android.app;
public class Activity {
    public static final int RESULT_OK = -1;
    public static final int RESULT_CANCELED = 0;
}
JAVA
cat >"$out_dir/stubs/android/content/SharedPreferences.java" <<'JAVA'
package android.content;
public interface SharedPreferences {
    interface Editor {
        Editor putString(String key, String value);
        Editor remove(String key);
        boolean commit();
    }
    String getString(String key, String defValue);
    Editor edit();
}
JAVA
cat >"$out_dir/stubs/android/content/Intent.java" <<'JAVA'
package android.content;
public class Intent {}
JAVA
cat >"$out_dir/stubs/android/content/res/AssetManager.java" <<'JAVA'
package android.content.res;
import java.io.IOException;
import java.io.InputStream;
public class AssetManager {
    public InputStream open(String fileName) throws IOException { throw new IOException("stub"); }
}
JAVA
cat >"$out_dir/stubs/android/content/pm/ApplicationInfo.java" <<'JAVA'
package android.content.pm;
public class ApplicationInfo {
    public String nativeLibraryDir = "";
    public int uid = 10150;
}
JAVA
cat >"$out_dir/stubs/android/content/Context.java" <<'JAVA'
package android.content;
import android.content.pm.ApplicationInfo;
import android.content.res.AssetManager;
import java.io.File;
public class Context {
    public File getFilesDir() { return new File("."); }
    public AssetManager getAssets() { return new AssetManager(); }
    public ApplicationInfo getApplicationInfo() { return new ApplicationInfo(); }
    public String getPackageName() { return "com.sakamoto.snort.androidruntime"; }
}
JAVA
cat >"$out_dir/stubs/android/net/Network.java" <<'JAVA'
package android.net;
public class Network {}
JAVA
cat >"$out_dir/stubs/android/net/LinkProperties.java" <<'JAVA'
package android.net;
import java.net.InetAddress;
import java.util.Collections;
import java.util.List;
public class LinkProperties {
    public String getInterfaceName() { return null; }
    public List<InetAddress> getDnsServers() { return Collections.emptyList(); }
}
JAVA
cat >"$out_dir/stubs/android/net/NetworkCapabilities.java" <<'JAVA'
package android.net;
public class NetworkCapabilities {
    public static final int TRANSPORT_WIFI = 1;
    public static final int TRANSPORT_CELLULAR = 0;
    public static final int TRANSPORT_VPN = 4;
    public static final int TRANSPORT_ETHERNET = 3;
    public static final int NET_CAPABILITY_INTERNET = 12;
    public static final int NET_CAPABILITY_VALIDATED = 16;
    public boolean hasTransport(int transport) { return false; }
    public boolean hasCapability(int capability) { return false; }
}
JAVA
cat >"$out_dir/stubs/android/net/NetworkRequest.java" <<'JAVA'
package android.net;
public class NetworkRequest {
    public static class Builder {
        public Builder clearCapabilities() { return this; }
        public NetworkRequest build() { return new NetworkRequest(); }
    }
}
JAVA
cat >"$out_dir/stubs/android/net/ConnectivityManager.java" <<'JAVA'
package android.net;
import android.os.Handler;
public class ConnectivityManager {
    public static class NetworkCallback {
        public void onAvailable(Network network) {}
        public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {}
        public void onLinkPropertiesChanged(Network network, LinkProperties props) {}
        public void onLost(Network network) {}
    }
    public void registerNetworkCallback(NetworkRequest req, NetworkCallback cb, Handler h) {}
    public void unregisterNetworkCallback(NetworkCallback cb) {}
    public Network[] getAllNetworks() { return new Network[0]; }
    public Network getActiveNetwork() { return null; }
    public NetworkCapabilities getNetworkCapabilities(Network network) { return null; }
    public LinkProperties getLinkProperties(Network network) { return null; }
}
JAVA
cat >"$out_dir/stubs/org/json/JSONObject.java" <<'JAVA'
package org.json;
public final class JSONObject {
    public static String quote(String s) { return "\"" + (s == null ? "" : s) + "\""; }
}
JAVA
mkdir -p "$out_dir/stubs/com/sakamoto/snort/androidruntime"
cat >"$out_dir/stubs/com/sakamoto/snort/androidruntime/RuntimeDebugFaultHooks.java" <<'JAVA'
package com.sakamoto.snort.androidruntime;
final class RuntimeDebugFaultHooks {
    static final boolean ENABLE_TEST_FAULTS = false;
    static void attach(String runtimePath, long generation, int rawFd, int uid) {}
}
JAVA
mkdir -p "$out_dir/stubs/android/os" "$out_dir/stubs/android/net"
cat >"$out_dir/stubs/android/os/Build.java" <<'JAVA'
package android.os;
public final class Build {
    public static final class VERSION { public static int SDK_INT = 34; }
    public static final class VERSION_CODES { public static final int Q = 29; }
}
JAVA
cat >"$out_dir/stubs/android/os/ParcelFileDescriptor.java" <<'JAVA'
package android.os;
import java.io.Closeable;
import java.io.IOException;
public class ParcelFileDescriptor implements Closeable {
    public static ParcelFileDescriptor adoptFd(int fd) { return new ParcelFileDescriptor(); }
    public int detachFd() { return -1; }
    @Override public void close() throws IOException {}
}
JAVA
cat >"$out_dir/stubs/android/net/VpnService.java" <<'JAVA'
package android.net;
import android.content.Context;
import android.content.Intent;
import android.os.ParcelFileDescriptor;
import java.net.InetAddress;
public class VpnService extends Context {
    public static Intent prepare(Context c) { return null; }
    public boolean isLockdownEnabled() { return false; }
    public boolean setUnderlyingNetworks(Network[] networks) { return true; }
    public class Builder {
        public Builder setSession(String s) { return this; }
        public Builder setMtu(int m) { return this; }
        public Builder addAddress(String a, int p) { return this; }
        public Builder addRoute(String a, int p) { return this; }
        public Builder addDnsServer(InetAddress d) { return this; }
        public Builder addAllowedApplication(String p) throws Exception { return this; }
        public Builder addDisallowedApplication(String p) throws Exception { return this; }
        public ParcelFileDescriptor establish() { return null; }
    }
}
JAVA
cat >"$out_dir/stubs/com/sakamoto/snort/androidruntime/VpnSocketBroker.java" <<'JAVA'
package com.sakamoto.snort.androidruntime;
import android.net.VpnService;
import java.io.IOException;
final class VpnSocketBroker {
    static boolean awaitExit(Thread thread, long timeoutMs) { return true; }
    static VpnSocketBroker start(VpnService s, String r, long g, int o, boolean u, boolean se,
                                 UnderlayNetworkTracker t, Runnable f) throws IOException {
        return new VpnSocketBroker();
    }
    void updateUnderlay(UnderlayNetworkTracker.Underlay u, long e) {}
    void expectStop() {}
    boolean closeAndWait() { return true; }
}
JAVA
cat >"$out_dir/stubs/com/sakamoto/snort/androidruntime/VpnUidBroker.java" <<'JAVA'
package com.sakamoto.snort.androidruntime;
import android.net.VpnService;
import java.io.IOException;
final class VpnUidBroker {
    static VpnUidBroker start(VpnService s, String r, long g, int o, Runnable f) throws IOException {
        return new VpnUidBroker();
    }
    void expectStop() {}
    boolean closeAndWait() { return true; }
}
JAVA
cat >"$out_dir/stubs/com/sakamoto/snort/androidruntime/NativeTunFdClient.java" <<'JAVA'
package com.sakamoto.snort.androidruntime;
import java.io.IOException;
final class NativeTunFdClient {
    static void attachUnknownIdentity(String r, long g, int fd) throws IOException {}
    static void reattachUnknownIdentity(String r, long g, int fd) throws IOException {}
    static boolean stop(String r, long g) { return true; }
    static String lastStopDetail() { return ""; }
}
JAVA
cat >"$out_dir/stubs/com/sakamoto/snort/androidruntime/RuntimeControlNative.java" <<'JAVA'
package com.sakamoto.snort.androidruntime;
final class RuntimeControlNative {
    static final class Status {
        int vpnTunFdAttached;
        boolean adapterAvailable;
        boolean protectionRunning;
    }
    static final class Session {
        boolean isConnected() { return false; }
        Status query() { return new Status(); }
        int publishNetwork(long r, long t, int[] p, int d, byte[] b) { return 0; }
        int stopRootStep() { return 0; }
    }
}
JAVA
cat >"$out_dir/stubs/com/sakamoto/snort/androidruntime/VppProcessSupervisor.java" <<'JAVA'
package com.sakamoto.snort.androidruntime;
final class VppProcessSupervisor {
    static final long STOP_TERM_MILLIS = 1000L;
    static final long STOP_KILL_MILLIS = 1000L;
    static final String VPP_BINARY = "libvpp_runtime.so";
    static boolean processAlive(Process p) { return false; }
}
JAVA
javac -source 8 -target 8 -cp "$out_dir" -d "$out_dir" \
  "$out_dir/stubs/android/os/SystemClock.java" \
  "$out_dir/stubs/android/os/Process.java" \
  "$out_dir/stubs/android/os/Bundle.java" \
  "$out_dir/stubs/android/os/ResultReceiver.java" \
  "$out_dir/stubs/android/os/Looper.java" \
  "$out_dir/stubs/android/os/Handler.java" \
  "$out_dir/stubs/android/os/HandlerThread.java" \
  "$out_dir/stubs/android/os/Build.java" \
  "$out_dir/stubs/android/os/ParcelFileDescriptor.java" \
  "$out_dir/stubs/android/util/Log.java" \
  "$out_dir/stubs/android/app/Activity.java" \
  "$out_dir/stubs/android/content/SharedPreferences.java" \
  "$out_dir/stubs/android/content/Intent.java" \
  "$out_dir/stubs/android/content/res/AssetManager.java" \
  "$out_dir/stubs/android/content/pm/ApplicationInfo.java" \
  "$out_dir/stubs/android/content/Context.java" \
  "$out_dir/stubs/android/net/Network.java" \
  "$out_dir/stubs/android/net/LinkProperties.java" \
  "$out_dir/stubs/android/net/NetworkCapabilities.java" \
  "$out_dir/stubs/android/net/NetworkRequest.java" \
  "$out_dir/stubs/android/net/ConnectivityManager.java" \
  "$out_dir/stubs/android/net/VpnService.java" \
  "$out_dir/stubs/org/json/JSONObject.java" \
  "$out_dir/stubs/com/sakamoto/snort/androidruntime/RuntimeDebugFaultHooks.java" \
  "$out_dir/stubs/com/sakamoto/snort/androidruntime/VpnSocketBroker.java" \
  "$out_dir/stubs/com/sakamoto/snort/androidruntime/VpnUidBroker.java" \
  "$out_dir/stubs/com/sakamoto/snort/androidruntime/NativeTunFdClient.java" \
  "$out_dir/stubs/com/sakamoto/snort/androidruntime/RuntimeControlNative.java" \
  "$out_dir/stubs/com/sakamoto/snort/androidruntime/VppProcessSupervisor.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/support/ErrorMessages.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/support/RuntimePaths.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/control/ControlMessages.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/ProductPacketAdapterContract.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/VpnPacketProfile.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/VpnTunPlatformSession.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/VpnCaptureSession.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/RootNfqueueFirewallController.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/ProductRuntimeOwnership.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/WorkerPlacementPreferences.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/PackageCatalogRefreshCoordinator.java" \
  "$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/UnderlayNetworkTracker.java" \
  "$repo_root/tests/android/RootNfqueueFirewallControllerTest.java" \
  "$repo_root/tests/android/ProductRuntimeOwnershipTest.java" \
  "$repo_root/tests/android/WorkerPlacementPreferencesTest.java" \
  "$repo_root/tests/android/PackageCatalogRefreshCoordinatorTest.java" \
  "$repo_root/tests/android/UnderlayNetworkTrackerTest.java" \
  "$repo_root/tests/android/VpnCaptureSessionTest.java"
java -cp "$out_dir" com.sakamoto.snort.androidruntime.RootNfqueueFirewallControllerTest
java -cp "$out_dir" com.sakamoto.snort.androidruntime.ProductRuntimeOwnershipTest
java -cp "$out_dir" com.sakamoto.snort.androidruntime.WorkerPlacementPreferencesTest
java -cp "$out_dir" com.sakamoto.snort.androidruntime.PackageCatalogRefreshCoordinatorTest
java -cp "$out_dir" com.sakamoto.snort.androidruntime.UnderlayNetworkTrackerTest
java -cp "$out_dir" com.sakamoto.snort.androidruntime.VpnCaptureSessionTest
python3 -B "$repo_root/tests/android/s332_runner_ownership_test.py"

echo "android runtime contract seam: PASS"
java -cp "$out_dir" com.sakamoto.snort.androidruntime.RuntimeProfilePreferenceTest
