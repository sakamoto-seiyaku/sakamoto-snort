package com.sakamoto.snort.androidruntime;

import android.content.Context;
import android.util.Log;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Properties;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

import static com.sakamoto.snort.androidruntime.RootNfqueueFirewallController.ROOT_COMMAND_UNAVAILABLE;
import static com.sakamoto.snort.androidruntime.RootNfqueueFirewallController.rootCommandAvailable;
import static com.sakamoto.snort.androidruntime.RootNfqueueFirewallController.rootShell;
import static com.sakamoto.snort.androidruntime.RootNfqueueFirewallController.runRootCommandStatus;
import static com.sakamoto.snort.androidruntime.RuntimeService.messageOf;
import static com.sakamoto.snort.androidruntime.VppProcessSupervisor.STOP_KILL_MILLIS;
import static com.sakamoto.snort.androidruntime.VppProcessSupervisor.STOP_TERM_MILLIS;
import static com.sakamoto.snort.androidruntime.VppProcessSupervisor.VPP_BINARY;

/** Audits and reclaims exact Product Core generation ownership across both profiles. */
final class ProductRuntimeOwnership {

    private static final String TAG = "SakamotoRuntimeOwner";
    private static final String PRODUCT_MANIFEST_ASSET = "product-stage.properties";
    private static final String PRODUCT_CORE_GENERATION_STATE =
            "product-state/product-core-generation.properties";
    private final Context context;
    private final RootNfqueueFirewallController firewall;
    private final Consumer<String> log;

    ProductRuntimeOwnership(Context context, RootNfqueueFirewallController firewall,
                            Consumer<String> log) {
        this.context = context;
        this.firewall = firewall;
        this.log = log;
    }

    boolean terminateProductCoreOwnerProcess(ProductCoreOwner.GlobalDecision decision,
                                             RuntimeProfile activeProfile) {
        ProductCoreOwner.ProfileFact fact = activeProfile == RuntimeProfile.VPN
                ? decision.vpn : decision.root;
        if (decision.action == ProductCoreOwner.Action.BLOCK_UNKNOWN) return false;
        if (!fact.isLive()) return !fact.isUnknown();
        try {
            File vpp = installedVpp();
            long pid = auditProductCoreProcessPid(fact.owner, vpp);
            if (pid <= 0L) {
                return auditProductCoreProcess(fact.owner, vpp) == ProductCoreOwner.ProcessState.GONE;
            }
            log.accept("product_core_owner_terminate=TERM pid=" + pid);
            if (!signalExactOwner(fact.owner, vpp, pid, "TERM")) return false;
            if (waitProductCoreOwnerGone(fact.owner, vpp, STOP_TERM_MILLIS)) return true;
            log.accept("product_core_owner_terminate=KILL pid=" + pid);
            return signalExactOwner(fact.owner, vpp, pid, "KILL")
                    && waitProductCoreOwnerGone(fact.owner, vpp, STOP_KILL_MILLIS);
        } catch (Exception error) {
            log.accept("product_core_owner_terminate=failed " + messageOf(error));
            return false;
        }
    }

    private boolean signalExactOwner(ProductCoreOwner.OwnerRecord owner, File vpp,
                                     long pid, String signal) {
        ProductCoreOwner.OwnerRecord current = readProductCoreOwner(profileDirectory(owner.profile));
        if (!owner.sameInstallation(current) || owner.generation != current.generation
                || !owner.token.equals(current.token)) return false;
        RuntimeOwnershipReconciliation.CommandResult result = runProductCoreCommandResult(
                ProductCoreOwner.buildSignalCommand(owner, vpp.getPath(), expectedUid(owner.profile),
                        pid, signal), owner.profile);
        return result.status == 0;
    }

    boolean verifiedGenerationForStop(ProductCoreOwner.GlobalDecision decision,
                                      RuntimeProfile profile, long generation) {
        ProductCoreOwner.ProfileFact selected = profile == RuntimeProfile.VPN
                ? decision.vpn : decision.root;
        ProductCoreOwner.ProfileFact other = profile == RuntimeProfile.VPN
                ? decision.root : decision.vpn;
        return decision.action != ProductCoreOwner.Action.BLOCK_UNKNOWN && !other.isLive()
                && selected.owner != null && selected.owner.generation == generation;
    }

    boolean waitProductCoreOwnerGone(ProductCoreOwner.OwnerRecord owner, File vpp,
                                             long timeoutMillis) {
        long deadline = System.currentTimeMillis() + timeoutMillis;
        while (true) {
            ProductCoreOwner.ProcessState state = auditProductCoreProcess(owner, vpp);
            if (state == ProductCoreOwner.ProcessState.GONE) {
                return true;
            }
            if (System.currentTimeMillis() >= deadline) {
                return false;
            }
            try {
                Thread.sleep(100L);
            } catch (InterruptedException error) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
    }

    static final class StopFailure {
        final String code;
        final String detail;

        StopFailure(String code, String detail) {
            this.code = code;
            this.detail = detail;
        }
    }

    StopFailure stopResidue(RuntimeProfile activeProfile, BooleanSupplier superseded, boolean cleanupFault) {
        ProductCoreOwner.GlobalDecision ownerDecision = auditProductCoreOwnerForStop(activeProfile);
        if (ownerDecision.action == ProductCoreOwner.Action.BLOCK_UNKNOWN) {
            return new StopFailure(ownerDecision.errorCode, ownerDecision.detail);
        }
        if (superseded.getAsBoolean()) {
            return skipSupersededCleanup();
        }
        if (ownerDecision.action == ProductCoreOwner.Action.BLOCK_LIVE) {
            if (cleanupFault || !terminateGlobalProductCoreProcessesForStop(ownerDecision, superseded)) {
                return new StopFailure(ownerDecision.errorCode, ownerDecision.detail);
            }
            ownerDecision = auditProductCoreOwnerForStop(activeProfile);
        }
        if (ownerDecision.action == ProductCoreOwner.Action.BLOCK_LIVE
                || ownerDecision.action == ProductCoreOwner.Action.BLOCK_UNKNOWN) {
            return new StopFailure(ownerDecision.errorCode, ownerDecision.detail);
        }
        if (superseded.getAsBoolean()) {
            return skipSupersededCleanup();
        }
        if (cleanupFault) {
            return new StopFailure("cleanup_failed", "generation-owned Product Core cleanup failed");
        }
        if ((activeProfile == null || activeProfile == RuntimeProfile.ROOT
                || ownerDecision.shouldClean(RuntimeProfile.ROOT))
                && !firewall.productRootNfqueueResidueClean()) {
            return new StopFailure("cleanup_failed", "Root NFQUEUE hook/queue residue could not be removed");
        }
        if (!cleanProductCoreResidue(ownerDecision)) {
            return new StopFailure("cleanup_failed", "exact Product Core owner profile cleanup failed");
        }
        return null;
    }

    private StopFailure skipSupersededCleanup() {
        log.accept("product_core_global_cleanup=skipped_superseded_service");
        return new StopFailure(null, null);
    }

    Properties readProductManifest() throws IOException {
        Properties properties = new Properties();
        try (InputStream input = context.getAssets().open(PRODUCT_MANIFEST_ASSET)) {
            properties.load(input);
        }
        return properties;
    }

    /**
     * Audit the two fixed app-owned Product Core profiles before START/STOP
     * can replace or remove residue. A missing record or unreadable process
     * scan is unknown; only exact records plus zero-owner scans are cleanable.
     */
    ProductCoreOwner.GlobalDecision auditProductCoreOwners(
            RuntimeProfile selected, String artifactId, String revision, File vpp,
            boolean processHandleLive) throws IOException {
        ProductCoreOwner.ProcessState globalProcessState = auditGlobalProductCoreProcess(vpp);
        ProductCoreOwner.ProfileFact root = auditProductCoreProfile(
                RuntimeProfile.ROOT, artifactId, revision, vpp);
        ProductCoreOwner.ProfileFact vpn = auditProductCoreProfile(
                RuntimeProfile.VPN, artifactId, revision, vpp);
        return ProductCoreOwner.decideGlobalForStart(
                selected, root, vpn, processHandleLive, globalProcessState);
    }

    private ProductCoreOwner.ProfileFact auditProductCoreProfile(
            RuntimeProfile profile, String artifactId, String revision, File vpp)
            throws IOException {
        File profileDirectory = profileDirectory(profile);
        if (!profileDirectory.exists()) {
            return ProductCoreOwner.ProfileFact.absent(profile);
        }
        // A candidate-only publication has no launchable startup/runtime
        // tree. Repair this interrupted fact before comparing artifact or
        // revision, so an upgrade cannot strand it as a permanent mismatch.
        if (ProductCoreOwner.isInterruptedPublicationOnly(profileDirectory)) {
            return ProductCoreOwner.ProfileFact.repairable(profile,
                    "interrupted Product Core publication has no launchable runtime");
        }
        ProductCoreOwner.OwnerRecord owner = readProductCoreOwner(profileDirectory);
        if (owner == null) {
            return ProductCoreOwner.ProfileFact.unknown(profile,
                    "Product Core owner record is missing or malformed");
        }
        ProductCoreOwner.OwnerRecord expected;
        try {
            File runtime = new File(profileDirectory, "runtime").getCanonicalFile();
            File socket = new File(runtime, "api.sock").getCanonicalFile();
            expected = ProductCoreOwner.OwnerRecord.create(owner.generation, owner.token,
                    profile, runtime.getPath(), socket.getPath(), artifactId, revision);
        } catch (RuntimeException error) {
            return ProductCoreOwner.ProfileFact.unknown(profile, owner,
                    "Product Core owner identity is malformed");
        }
        if (!owner.sameInstallation(expected)) {
            return ProductCoreOwner.ProfileFact.unknown(profile, owner,
                    "Product Core owner identity does not match this installation");
        }
        ProductCoreOwner.ProcessState processState = auditProductCoreProcess(owner, vpp);
        if (processState == ProductCoreOwner.ProcessState.LIVE) {
            return ProductCoreOwner.ProfileFact.live(profile, owner);
        }
        if (processState == ProductCoreOwner.ProcessState.GONE) {
            return ProductCoreOwner.ProfileFact.exactGone(profile, owner);
        }
        return ProductCoreOwner.ProfileFact.unknown(profile, owner,
                "Product Core owner process state could not be verified");
    }

    boolean cleanProductCoreResidue(ProductCoreOwner.GlobalDecision ownerDecision) {
        if (ownerDecision.shouldClean(RuntimeProfile.ROOT)) {
            File root = profileDirectory(RuntimeProfile.ROOT);
            if (!cleanProductCoreProfile(root)) {
                return false;
            }
        }
        if (ownerDecision.shouldClean(RuntimeProfile.VPN)) {
            File vpn = profileDirectory(RuntimeProfile.VPN);
            if (!cleanProductCoreProfile(vpn)) {
                return false;
            }
        }
        return true;
    }

    /** Delete generation contents first; owner.properties is the final authority removed. */
    boolean cleanProductCoreProfile(File profile) {
        if (profile == null || !profile.exists()) {
            return true;
        }
        File owner = new File(profile, ProductCoreOwner.RECORD_FILE);
        File[] children = profile.listFiles();
        if (children == null) {
            return false;
        }
        for (File child : children) {
            if (!child.equals(owner) && !deleteTree(child)) {
                return false;
            }
        }
        byte[] ownerAuthority = null;
        if (owner.isFile()) {
            try {
                ownerAuthority = ProductCoreOwner.OwnerRecord.read(owner).encode()
                        .getBytes(StandardCharsets.US_ASCII);
            } catch (IOException error) {
                return false;
            }
        }
        if (owner.exists() && !owner.delete()) {
            return false;
        }
        if (!profile.exists() || profile.delete()) {
            return true;
        }
        // Directory removal can still fail after owner deletion. Restore the
        // complete authority before reporting cleanup failure so a later
        // explicit audit can retry without adopting a new owner.
        if (ownerAuthority != null) {
            try {
                ProductCoreOwner.writeAtomic(owner, ownerAuthority);
            } catch (IOException ignored) {
                // The failed cleanup remains visible; no replacement follows.
            }
        }
        return false;
    }

    ProductCoreOwner.OwnerRecord readProductCoreOwner(File profile) {
        if (profile == null) {
            return null;
        }
        try {
            return ProductCoreOwner.OwnerRecord.readPending(
                    new File(profile, ProductCoreOwner.RECORD_FILE));
        } catch (IOException error) {
            return null;
        }
    }

    long nextProductCoreGeneration(ProductCoreOwner.GlobalDecision ownerDecision, long generation)
            throws IOException {
        long highest = Math.max(generation,
                ownerDecision == null ? 0L : ownerDecision.highestGeneration());
        File state = new File(context.getFilesDir(), PRODUCT_CORE_GENERATION_STATE);
        if (state.isFile()) {
            Properties values = new Properties();
            try (InputStream input = new FileInputStream(state)) {
                values.load(input);
            }
            String persisted = values.getProperty("generation", "").trim();
            if (!persisted.isEmpty()) {
                try {
                    highest = Math.max(highest, Long.parseLong(persisted));
                } catch (NumberFormatException error) {
                    throw new IOException("Product Core generation state is invalid", error);
                }
            }
        }
        long next = highest + 1L;
        if (next <= 0L) {
            throw new IOException("Product Core generation overflow");
        }
        File parent = state.getParentFile();
        if (parent == null || (!parent.isDirectory() && !parent.mkdirs()
                && !parent.isDirectory())) {
            throw new IOException("Product Core generation state directory is unavailable");
        }
        ProductCoreOwner.writeAtomic(state, ("generation=" + next + "\n")
                .getBytes(StandardCharsets.US_ASCII));
        return next;
    }

    private ProductCoreOwner.ProcessState auditProductCoreProcess(
            ProductCoreOwner.OwnerRecord owner, File vpp) {
        try {
            RuntimeOwnershipReconciliation.CommandResult result = runProductCoreCommandResult(
                    ProductCoreOwner.buildProcessAuditCommand(owner, vpp.getPath(),
                            owner.profile == RuntimeProfile.ROOT ? "0"
                                    : Integer.toString(android.os.Process.myUid())),
                    owner.profile);
            return ProductCoreOwner.processState(result.status, result.output);
        } catch (RuntimeException error) {
            log.accept("product_core_owner_audit=unknown " + messageOf(error));
            return ProductCoreOwner.ProcessState.UNKNOWN;
        }
    }

    long auditProductCoreProcessPid(ProductCoreOwner.OwnerRecord owner, File vpp) {
        try {
            RuntimeOwnershipReconciliation.CommandResult result = runProductCoreCommandResult(
                    ProductCoreOwner.buildProcessAuditCommand(owner, vpp.getPath(),
                            owner.profile == RuntimeProfile.ROOT ? "0"
                                    : Integer.toString(android.os.Process.myUid())),
                    owner.profile);
            return ProductCoreOwner.processPid(result.status, result.output);
        } catch (RuntimeException error) {
            log.accept("product_core_owner_pid_audit=unknown " + messageOf(error));
            return ProductCoreOwner.UNKNOWN_PID;
        }
    }

    /** Catch an unregistered VPP in either mutually-exclusive runtime identity. */
    private ProductCoreOwner.ProcessState auditGlobalProductCoreProcess(File vpp) {
        try {
            RuntimeOwnershipReconciliation.CommandResult rootResult = runProductCoreCommandResult(
                    ProductCoreOwner.buildGlobalProcessAuditCommand(vpp.getPath(),
                            "0"), RuntimeProfile.ROOT);
            ProductCoreOwner.ProcessState root = ProductCoreOwner.processState(
                    rootResult.status, rootResult.output);
            if (root != ProductCoreOwner.ProcessState.GONE) {
                return root;
            }
            RuntimeOwnershipReconciliation.CommandResult vpnResult = runProductCoreCommandResult(
                    ProductCoreOwner.buildGlobalProcessAuditCommand(vpp.getPath(),
                            Integer.toString(android.os.Process.myUid())), RuntimeProfile.VPN);
            return ProductCoreOwner.processState(vpnResult.status, vpnResult.output);
        } catch (RuntimeException error) {
            log.accept("product_core_global_owner_audit=unknown " + messageOf(error));
            return ProductCoreOwner.ProcessState.UNKNOWN;
        }
    }

    /** Root owner inspection uses the same bounded privileged runner as launch/cleanup. */
    private RuntimeOwnershipReconciliation.CommandResult runProductCoreCommandResult(
            String command, RuntimeProfile profile) {
        Process process = null;
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try {
            if (profile == RuntimeProfile.ROOT) {
                if (!rootCommandAvailable()) {
                    return new RuntimeOwnershipReconciliation.CommandResult(
                            ROOT_COMMAND_UNAVAILABLE, "PRODUCT_OWNER_AUDIT_ERROR=root");
                }
                process = rootShell(command)
                        .redirectErrorStream(true).start();
            } else {
                process = new ProcessBuilder("/system/bin/sh", "-c", command)
                        .redirectErrorStream(true).start();
            }
            if (!process.waitFor(3L, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                return new RuntimeOwnershipReconciliation.CommandResult(124,
                        "PRODUCT_OWNER_AUDIT_ERROR=timeout");
            }
            try (InputStream input = process.getInputStream()) {
                byte[] buffer = new byte[256];
                int count;
                while ((count = input.read(buffer)) >= 0) {
                    if (count > 0 && output.size() < 4096) {
                        output.write(buffer, 0, Math.min(count, 4096 - output.size()));
                    }
                }
            }
            return new RuntimeOwnershipReconciliation.CommandResult(process.exitValue(),
                    output.toString(StandardCharsets.UTF_8.name()));
        } catch (Exception error) {
            if (process != null) {
                process.destroyForcibly();
            }
            return new RuntimeOwnershipReconciliation.CommandResult(125,
                    "PRODUCT_OWNER_AUDIT_ERROR=runner");
        }
    }

    ProductCoreOwner.GlobalDecision auditProductCoreOwnerForStop(RuntimeProfile activeProfile) {
        try {
            Properties manifest = readProductManifest();
            String artifactId = requiredProductProperty(manifest, "artifactId");
            String revision = requiredProductProperty(manifest, "vppRevision");
            File vpp = installedVpp();
            ProductCoreOwner.ProfileFact root = auditProductCoreProfile(RuntimeProfile.ROOT, artifactId, revision, vpp);
            ProductCoreOwner.ProfileFact vpn = auditProductCoreProfile(RuntimeProfile.VPN, artifactId, revision, vpp);
            if (!verifiedStopTarget(vpp, root) || !verifiedStopTarget(vpp, vpn)) {
                throw new IOException("a live executable has no verified Product Core owner");
            }
            ProductCoreOwner.ProcessState global = root.isLive() || vpn.isLive()
                    ? ProductCoreOwner.ProcessState.LIVE : ProductCoreOwner.ProcessState.GONE;
            return ProductCoreOwner.decideGlobalForStart(activeProfile, root, vpn, false, global);
        } catch (Exception error) {
            String detail = "Product Core owner identity could not be audited: "
                    + messageOf(error);
            return ProductCoreOwner.decideGlobalForStart(activeProfile,
                    ProductCoreOwner.ProfileFact.unknown(RuntimeProfile.ROOT, detail),
                    ProductCoreOwner.ProfileFact.unknown(RuntimeProfile.VPN, detail), false,
                    ProductCoreOwner.ProcessState.UNKNOWN);
        }
    }

    private boolean terminateGlobalProductCoreProcessesForStop(
            ProductCoreOwner.GlobalDecision decision, BooleanSupplier superseded) {
        return !superseded.getAsBoolean() && terminateProductCoreOwnerProcess(decision, RuntimeProfile.ROOT)
                && !superseded.getAsBoolean() && terminateProductCoreOwnerProcess(decision, RuntimeProfile.VPN);
    }

    private boolean verifiedStopTarget(File vpp, ProductCoreOwner.ProfileFact fact) {
        if (fact.isUnknown()) return false;
        RuntimeOwnershipReconciliation.CommandResult global = runProductCoreCommandResult(
                ProductCoreOwner.buildGlobalProcessAuditCommand(vpp.getPath(), expectedUid(fact.profile)),
                fact.profile);
        if (!fact.isLive()) {
            return ProductCoreOwner.processState(global.status, global.output) == ProductCoreOwner.ProcessState.GONE;
        }
        long pid = ProductCoreOwner.processPid(global.status, global.output);
        return pid > 0L && pid == auditProductCoreProcessPid(fact.owner, vpp);
    }

    private File installedVpp() throws IOException {
        File nativeDir = new File(context.getApplicationInfo().nativeLibraryDir).getCanonicalFile();
        return new File(nativeDir, VPP_BINARY).getCanonicalFile();
    }

    private static String expectedUid(RuntimeProfile profile) {
        return profile == RuntimeProfile.ROOT ? "0" : Integer.toString(android.os.Process.myUid());
    }

    File profileDirectory(RuntimeProfile profile) {
        RuntimeProfile selected = profile == null ? RuntimeProfile.ROOT : profile;
        return new File(context.getFilesDir(), "profiles/" + selected.wireName + "/vpp");
    }

    int runPlatformCommandStatus(RuntimeProfile selected, String command,
                                         long timeoutSeconds) {
        RuntimeProfile profileType = selected == null ? RuntimeProfile.ROOT : selected;
        return profileType == RuntimeProfile.ROOT
                ? runRootCommandStatus(command, timeoutSeconds)
                : runAppCommandStatus(command, timeoutSeconds);
    }

    private int runAppCommandStatus(String command, long timeoutSeconds) {
        try {
            Process process = new ProcessBuilder("/system/bin/sh", "-c", command).start();
            if (!process.waitFor(timeoutSeconds, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                return 124;
            }
            return process.exitValue();
        } catch (Exception error) {
            Log.w(TAG, "app command failed", error);
            return 125;
        }
    }

    private static boolean deleteTree(File file) {
        if (!file.exists()) {
            return true;
        }
        File[] children = file.listFiles();
        if (children != null) {
            for (File child : children) {
                if (!deleteTree(child)) {
                    return false;
                }
            }
        }
        return file.delete();
    }

    static String requiredProductProperty(Properties properties, String name)
            throws IOException {
        String value = properties.getProperty(name, "").trim();
        if (value.isEmpty()) {
            throw new IOException("product stage property is missing: " + name);
        }
        return value;
    }

    static int requiredProductIntProperty(Properties properties, String name)
            throws IOException {
        String value = requiredProductProperty(properties, name);
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException error) {
            throw new IOException("product manifest property is not an integer: " + name,
                    error);
        }
    }
}
