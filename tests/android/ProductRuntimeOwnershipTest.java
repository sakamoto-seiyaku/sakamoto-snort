package com.sakamoto.snort.androidruntime;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;

/**
 * Host JVM unit tests for C-P0-02:
 *  - Rootless VPN start/stop skips ROOT su auditing and inspects only app UID.
 *  - On-disk ROOT residue without root auth blocks with root_authorization_required.
 *  - Rooted device starting VPN still audits ROOT to prevent dual-instance conflicts.
 *  - Denied/revoked root auth surfaces root_authorization_required accurately.
 */
public final class ProductRuntimeOwnershipTest {
    private static final class StubEnv implements ProductRuntimeOwnership.Environment {
        final File filesDir;
        final File vpp;
        boolean rootAvailable;
        int myUid = 10250;
        String rootGlobalOutput = "PRODUCT_OWNER_COUNT=0\n";
        int rootGlobalStatus = 0;
        String vpnGlobalOutput = "PRODUCT_OWNER_COUNT=0\n";
        int vpnGlobalStatus = 0;
        final List<RuntimeProfile> invokedProfiles = new ArrayList<>();

        StubEnv(File filesDir, File vpp) {
            this.filesDir = filesDir;
            this.vpp = vpp;
        }

        @Override public boolean isRootAvailable() { return rootAvailable; }
        @Override public String myUidString() { return Integer.toString(myUid); }
        @Override public File filesDir() { return filesDir; }
        @Override public File installedVpp() { return vpp; }

        @Override
        public Properties readProductManifest() {
            Properties props = new Properties();
            props.setProperty("artifactId", "test-artifact");
            props.setProperty("vppRevision", "v26.10-test");
            return props;
        }

        @Override
        public ProductRuntimeOwnership.CommandResult runCommand(String command, RuntimeProfile profile) {
            invokedProfiles.add(profile);
            if (profile == RuntimeProfile.ROOT) {
                if (!rootAvailable) {
                    return new ProductRuntimeOwnership.CommandResult(
                            RootNfqueueFirewallController.ROOT_COMMAND_UNAVAILABLE,
                            "PRODUCT_OWNER_AUDIT_ERROR=root");
                }
                return new ProductRuntimeOwnership.CommandResult(rootGlobalStatus, rootGlobalOutput);
            }
            return new ProductRuntimeOwnership.CommandResult(vpnGlobalStatus, vpnGlobalOutput);
        }
    }

    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    public static void main(String[] args) throws Exception {
        testRootlessVpnStartAndStopSkipSu();
        testRootlessVpnBlocksWhenStaleRootResidueExists();
        testRootedVpnStillDetectsLiveRootOwner();
        testRootDeniedSurfacesRootAuthorizationRequired();
        System.out.println("ProductRuntimeOwnershipTest: PASS");
    }

    private static void testRootlessVpnStartAndStopSkipSu() throws IOException {
        File tmp = Files.createTempDirectory("sakamoto-owner-rootless-").toFile();
        File vpp = new File(tmp, "libvpp_runtime.so");
        Files.write(vpp.toPath(), new byte[] {1});
        StubEnv env = new StubEnv(tmp, vpp);
        env.rootAvailable = false;

        ProductRuntimeOwnership ownership = new ProductRuntimeOwnership(env, null, msg -> {});
        ProductCoreOwner.GlobalDecision startDecision = ownership.auditProductCoreOwners(
                RuntimeProfile.VPN, "test-artifact", "v26.10-test", vpp, false);
        check(startDecision.action == ProductCoreOwner.Action.FRESH_START,
                "rootless VPN fresh start must succeed, got " + startDecision.action
                        + " code=" + startDecision.errorCode + " detail=" + startDecision.detail);
        check(!env.invokedProfiles.contains(RuntimeProfile.ROOT),
                "rootless VPN start must never invoke ROOT su audit: " + env.invokedProfiles);
        check(env.invokedProfiles.contains(RuntimeProfile.VPN),
                "rootless VPN start must still audit app sandbox UID");

        env.invokedProfiles.clear();
        ProductCoreOwner.GlobalDecision stopDecision =
                ownership.auditProductCoreOwnerForStop(RuntimeProfile.VPN);
        check(stopDecision.action == ProductCoreOwner.Action.FRESH_START,
                "rootless VPN stop audit must succeed, got " + stopDecision.action
                        + " code=" + stopDecision.errorCode);
        check(!env.invokedProfiles.contains(RuntimeProfile.ROOT),
                "rootless VPN stop must never invoke ROOT su audit: " + env.invokedProfiles);
    }

    private static void testRootlessVpnBlocksWhenStaleRootResidueExists() throws IOException {
        File tmp = Files.createTempDirectory("sakamoto-owner-stale-root-").toFile();
        File vpp = new File(tmp, "libvpp_runtime.so");
        Files.write(vpp.toPath(), new byte[] {1});
        StubEnv env = new StubEnv(tmp, vpp);
        env.rootAvailable = false;

        ProductRuntimeOwnership ownership = new ProductRuntimeOwnership(env, null, msg -> {});
        File rootDir = ownership.profileDirectory(RuntimeProfile.ROOT);
        File runtime = new File(rootDir, "runtime");
        check(runtime.mkdirs(), "create root runtime dir");
        ProductCoreOwner.OwnerRecord rootOwner = ProductCoreOwner.OwnerRecord.create(
                7L, "00000000-0000-0000-0000-000000000007", RuntimeProfile.ROOT,
                runtime.getCanonicalPath(), new File(runtime, "api.sock").getCanonicalPath(),
                "test-artifact", "v26.10-test");
        rootOwner.write(new File(rootDir, ProductCoreOwner.RECORD_FILE));

        ProductCoreOwner.GlobalDecision decision = ownership.auditProductCoreOwners(
                RuntimeProfile.VPN, "test-artifact", "v26.10-test", vpp, false);
        check(decision.action == ProductCoreOwner.Action.BLOCK_UNKNOWN,
                "existing ROOT residue without root auth must block, got " + decision.action);
        check("root_authorization_required".equals(decision.errorCode),
                "must surface root_authorization_required instead of generic error, got "
                        + decision.errorCode);
    }

    private static void testRootedVpnStillDetectsLiveRootOwner() throws IOException {
        File tmp = Files.createTempDirectory("sakamoto-owner-rooted-conflict-").toFile();
        File vpp = new File(tmp, "libvpp_runtime.so");
        Files.write(vpp.toPath(), new byte[] {1});
        StubEnv env = new StubEnv(tmp, vpp);
        env.rootAvailable = true;
        env.rootGlobalOutput = "PRODUCT_OWNER_COUNT=1\nPRODUCT_OWNER_PID=4242\n";

        ProductRuntimeOwnership ownership = new ProductRuntimeOwnership(env, null, msg -> {});
        ProductCoreOwner.GlobalDecision decision = ownership.auditProductCoreOwners(
                RuntimeProfile.VPN, "test-artifact", "v26.10-test", vpp, false);
        check(decision.action == ProductCoreOwner.Action.BLOCK_LIVE,
                "rooted device with live ROOT VPP must block VPN start, got " + decision.action);
        check("product_core_owner_live".equals(decision.errorCode),
                "live ROOT conflict must report product_core_owner_live, got " + decision.errorCode);
        check(env.invokedProfiles.contains(RuntimeProfile.ROOT),
                "rooted device VPN start must audit ROOT profile");
    }

    private static void testRootDeniedSurfacesRootAuthorizationRequired() throws IOException {
        File tmp = Files.createTempDirectory("sakamoto-owner-root-denied-").toFile();
        File vpp = new File(tmp, "libvpp_runtime.so");
        Files.write(vpp.toPath(), new byte[] {1});
        StubEnv env = new StubEnv(tmp, vpp);
        env.rootAvailable = false;

        ProductRuntimeOwnership ownership = new ProductRuntimeOwnership(env, null, msg -> {});
        ProductCoreOwner.GlobalDecision startDecision = ownership.auditProductCoreOwners(
                RuntimeProfile.ROOT, "test-artifact", "v26.10-test", vpp, false);
        check(startDecision.action == ProductCoreOwner.Action.BLOCK_UNKNOWN
                        && "root_authorization_required".equals(startDecision.errorCode),
                "ROOT start without su must surface root_authorization_required, got "
                        + startDecision.action + " / " + startDecision.errorCode);

        ProductCoreOwner.GlobalDecision stopDecision =
                ownership.auditProductCoreOwnerForStop(RuntimeProfile.ROOT);
        check(stopDecision.action == ProductCoreOwner.Action.BLOCK_UNKNOWN
                        && "root_authorization_required".equals(stopDecision.errorCode),
                "ROOT stop without su must surface root_authorization_required, got "
                        + stopDecision.action + " / " + stopDecision.errorCode);
    }
}
