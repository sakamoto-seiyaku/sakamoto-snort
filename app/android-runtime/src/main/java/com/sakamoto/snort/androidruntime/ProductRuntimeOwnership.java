package com.sakamoto.snort.androidruntime;

import com.sakamoto.snort.androidruntime.support.RuntimePaths;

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

import static com.sakamoto.snort.androidruntime.support.ErrorMessages.messageOf;
import static com.sakamoto.snort.androidruntime.RootNfqueueFirewallController.ROOT_COMMAND_UNAVAILABLE;
import static com.sakamoto.snort.androidruntime.RootNfqueueFirewallController.rootCommandAvailable;
import static com.sakamoto.snort.androidruntime.RootNfqueueFirewallController.rootShell;
import static com.sakamoto.snort.androidruntime.RootNfqueueFirewallController.runRootCommandStatus;
import static com.sakamoto.snort.androidruntime.VppProcessSupervisor.STOP_KILL_MILLIS;
import static com.sakamoto.snort.androidruntime.VppProcessSupervisor.STOP_TERM_MILLIS;
import static com.sakamoto.snort.androidruntime.VppProcessSupervisor.VPP_BINARY;

/** Audits and reclaims exact Product Core generation ownership across both profiles. */
final class ProductRuntimeOwnership {

    private static final String TAG = "SakamotoRuntimeOwner";
    private static final String PRODUCT_MANIFEST_ASSET = "product-stage.properties";
    private static final String PRODUCT_CORE_GENERATION_STATE =
            "product-state/product-core-generation.properties";
    interface Environment {
        boolean isRootAvailable();
        CommandResult runCommand(String command, RuntimeProfile profile);
        String myUidString();
        File filesDir();
        File installedVpp() throws IOException;
        Properties readProductManifest() throws IOException;
    }

    static final class CommandResult {
        final int status;
        final String output;

        CommandResult(int status, String output) {
            this.status = status;
            this.output = output == null ? "" : output;
        }
    }

    private static final class ProcessAuditResult {
        final ProductCoreOwner.ProcessState state;
        final boolean rootAuthRequired;

        ProcessAuditResult(ProductCoreOwner.ProcessState state, boolean rootAuthRequired) {
            this.state = state;
            this.rootAuthRequired = rootAuthRequired;
        }
    }

    private enum StopTargetStatus {
        OK,
        UNKNOWN,
        ROOT_AUTH_REQUIRED
    }

    private final Environment env;
    private final RootNfqueueFirewallController firewall;
    private final Consumer<String> log;

    ProductRuntimeOwnership(Context context, RootNfqueueFirewallController firewall,
                            Consumer<String> log) {
        this(new AndroidEnvironment(context), firewall, log);
    }

    ProductRuntimeOwnership(Environment env, RootNfqueueFirewallController firewall,
                            Consumer<String> log) {
        this.env = env;
        this.firewall = firewall;
        this.log = log == null ? ignored -> {} : log;
    }

    private static final class AndroidEnvironment implements Environment {
        private final Context context;

        AndroidEnvironment(Context context) {
            this.context = context;
        }

        @Override public boolean isRootAvailable() { return rootCommandAvailable(); }
        @Override public String myUidString() { return Integer.toString(android.os.Process.myUid()); }
        @Override public File filesDir() { return context.getFilesDir(); }

        @Override
        public File installedVpp() throws IOException {
            File nativeDir = new File(context.getApplicationInfo().nativeLibraryDir).getCanonicalFile();
            return new File(nativeDir, VPP_BINARY).getCanonicalFile();
        }

        @Override
        public Properties readProductManifest() throws IOException {
            Properties properties = new Properties();
            try (InputStream input = context.getAssets().open(PRODUCT_MANIFEST_ASSET)) {
                properties.load(input);
            }
            return properties;
        }

        @Override
        public CommandResult runCommand(String command, RuntimeProfile profile) {
            return runSystemProductCoreCommandResult(command, profile);
        }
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
        CommandResult result = runProductCoreCommandResult(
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
                && (firewall == null || !firewall.productRootNfqueueResidueClean())) {
            return new StopFailure(
                    !env.isRootAvailable() ? "root_authorization_required" : "cleanup_failed",
                    "Root NFQUEUE hook/queue residue could not be removed");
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
        return env.readProductManifest();
    }

    /**
     * Audit the two fixed app-owned Product Core profiles before START/STOP
     * can replace or remove residue. A missing record or unreadable process
     * scan is unknown; only exact records plus zero-owner scans are cleanable.
     *
     * <p>When {@code selected == VPN} and the device has neither root command
     * availability nor any on-disk ROOT profile residue, skip privileged
     * {@code su} auditing and inspect only the app's own sandbox UID so
     * rootless devices are never blocked by {@code ROOT_COMMAND_UNAVAILABLE}.</p>
     */
    ProductCoreOwner.GlobalDecision auditProductCoreOwners(
            RuntimeProfile selected, String artifactId, String revision, File vpp,
            boolean processHandleLive) throws IOException {
        boolean skipRootGlobalScan = selected == RuntimeProfile.VPN
                && !profileDirectory(RuntimeProfile.ROOT).exists()
                && !env.isRootAvailable();
        ProcessAuditResult globalProcess = auditGlobalProductCoreProcess(vpp, skipRootGlobalScan);
        ProductCoreOwner.ProfileFact root = auditProductCoreProfile(
                RuntimeProfile.ROOT, artifactId, revision, vpp);
        ProductCoreOwner.ProfileFact vpn = auditProductCoreProfile(
                RuntimeProfile.VPN, artifactId, revision, vpp);
        return ProductCoreOwner.decideGlobalForStart(
                selected, root, vpn, processHandleLive, globalProcess.state,
                globalProcess.rootAuthRequired || root.rootAuthorizationRequired);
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
        ProcessAuditResult processAudit = auditProductCoreProcessResult(owner, vpp);
        if (processAudit.state == ProductCoreOwner.ProcessState.LIVE) {
            return ProductCoreOwner.ProfileFact.live(profile, owner);
        }
        if (processAudit.state == ProductCoreOwner.ProcessState.GONE) {
            return ProductCoreOwner.ProfileFact.exactGone(profile, owner);
        }
        if (processAudit.rootAuthRequired) {
            return ProductCoreOwner.ProfileFact.rootAuthorizationRequired(profile, owner,
                    "KernelSU/root authorization is required to verify ROOT Product Core owner");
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
        File state = new File(env.filesDir(), PRODUCT_CORE_GENERATION_STATE);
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

    private boolean isRootAuthFailure(RuntimeProfile profile, CommandResult result) {
        if (profile != RuntimeProfile.ROOT) return false;
        return result.status == ROOT_COMMAND_UNAVAILABLE
                || (result.status != 0 && result.output.contains("PRODUCT_OWNER_AUDIT_ERROR=root"))
                || (result.status != 0 && !env.isRootAvailable());
    }

    private ProductCoreOwner.ProcessState auditProductCoreProcess(
            ProductCoreOwner.OwnerRecord owner, File vpp) {
        return auditProductCoreProcessResult(owner, vpp).state;
    }

    private ProcessAuditResult auditProductCoreProcessResult(
            ProductCoreOwner.OwnerRecord owner, File vpp) {
        try {
            CommandResult result = runProductCoreCommandResult(
                    ProductCoreOwner.buildProcessAuditCommand(owner, vpp.getPath(),
                            expectedUid(owner.profile)),
                    owner.profile);
            ProductCoreOwner.ProcessState state =
                    ProductCoreOwner.processState(result.status, result.output);
            boolean rootAuth = state == ProductCoreOwner.ProcessState.UNKNOWN
                    && isRootAuthFailure(owner.profile, result);
            return new ProcessAuditResult(state, rootAuth);
        } catch (RuntimeException error) {
            log.accept("product_core_owner_audit=unknown " + messageOf(error));
            return new ProcessAuditResult(ProductCoreOwner.ProcessState.UNKNOWN, false);
        }
    }

    long auditProductCoreProcessPid(ProductCoreOwner.OwnerRecord owner, File vpp) {
        try {
            CommandResult result = runProductCoreCommandResult(
                    ProductCoreOwner.buildProcessAuditCommand(owner, vpp.getPath(),
                            expectedUid(owner.profile)),
                    owner.profile);
            return ProductCoreOwner.processPid(result.status, result.output);
        } catch (RuntimeException error) {
            log.accept("product_core_owner_pid_audit=unknown " + messageOf(error));
            return ProductCoreOwner.UNKNOWN_PID;
        }
    }

    /** Catch an unregistered VPP in either mutually-exclusive runtime identity. */
    private ProcessAuditResult auditGlobalProductCoreProcess(File vpp, boolean skipRootScan) {
        try {
            if (!skipRootScan) {
                CommandResult rootResult = runProductCoreCommandResult(
                        ProductCoreOwner.buildGlobalProcessAuditCommand(vpp.getPath(),
                                "0"), RuntimeProfile.ROOT);
                ProductCoreOwner.ProcessState root = ProductCoreOwner.processState(
                        rootResult.status, rootResult.output);
                if (root != ProductCoreOwner.ProcessState.GONE) {
                    boolean rootAuth = root == ProductCoreOwner.ProcessState.UNKNOWN
                            && isRootAuthFailure(RuntimeProfile.ROOT, rootResult);
                    return new ProcessAuditResult(root, rootAuth);
                }
            }
            CommandResult vpnResult = runProductCoreCommandResult(
                    ProductCoreOwner.buildGlobalProcessAuditCommand(vpp.getPath(),
                            env.myUidString()), RuntimeProfile.VPN);
            return new ProcessAuditResult(
                    ProductCoreOwner.processState(vpnResult.status, vpnResult.output), false);
        } catch (RuntimeException error) {
            log.accept("product_core_global_owner_audit=unknown " + messageOf(error));
            return new ProcessAuditResult(ProductCoreOwner.ProcessState.UNKNOWN, false);
        }
    }

    private CommandResult runProductCoreCommandResult(String command, RuntimeProfile profile) {
        return env.runCommand(command, profile);
    }

    /** Root owner inspection uses the same bounded privileged runner as launch/cleanup. */
    private static CommandResult runSystemProductCoreCommandResult(
            String command, RuntimeProfile profile) {
        Process process = null;
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try {
            if (profile == RuntimeProfile.ROOT) {
                if (!rootCommandAvailable()) {
                    return new CommandResult(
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
                return new CommandResult(124,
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
            return new CommandResult(process.exitValue(),
                    output.toString(StandardCharsets.UTF_8.name()));
        } catch (Exception error) {
            if (process != null) {
                process.destroyForcibly();
            }
            return new CommandResult(125,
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
            StopTargetStatus rootStatus = verifyStopTarget(vpp, root, activeProfile);
            StopTargetStatus vpnStatus = verifyStopTarget(vpp, vpn, activeProfile);
            if (rootStatus == StopTargetStatus.ROOT_AUTH_REQUIRED
                    || vpnStatus == StopTargetStatus.ROOT_AUTH_REQUIRED) {
                return ProductCoreOwner.decideGlobalForStart(activeProfile, root, vpn, false,
                        ProductCoreOwner.ProcessState.UNKNOWN, true);
            }
            if (rootStatus != StopTargetStatus.OK || vpnStatus != StopTargetStatus.OK) {
                return ProductCoreOwner.decideGlobalForStart(activeProfile, root, vpn, false,
                        ProductCoreOwner.ProcessState.UNKNOWN, false);
            }
            ProductCoreOwner.ProcessState global = root.isLive() || vpn.isLive()
                    ? ProductCoreOwner.ProcessState.LIVE : ProductCoreOwner.ProcessState.GONE;
            return ProductCoreOwner.decideGlobalForStart(activeProfile, root, vpn, false, global, false);
        } catch (Exception error) {
            String detail = "Product Core owner identity could not be audited: "
                    + messageOf(error);
            return ProductCoreOwner.decideGlobalForStart(activeProfile,
                    ProductCoreOwner.ProfileFact.unknown(RuntimeProfile.ROOT, detail),
                    ProductCoreOwner.ProfileFact.unknown(RuntimeProfile.VPN, detail), false,
                    ProductCoreOwner.ProcessState.UNKNOWN, false);
        }
    }

    private boolean terminateGlobalProductCoreProcessesForStop(
            ProductCoreOwner.GlobalDecision decision, BooleanSupplier superseded) {
        return !superseded.getAsBoolean() && terminateProductCoreOwnerProcess(decision, RuntimeProfile.ROOT)
                && !superseded.getAsBoolean() && terminateProductCoreOwnerProcess(decision, RuntimeProfile.VPN);
    }

    private StopTargetStatus verifyStopTarget(File vpp, ProductCoreOwner.ProfileFact fact,
                                              RuntimeProfile activeProfile) {
        if (fact.rootAuthorizationRequired) return StopTargetStatus.ROOT_AUTH_REQUIRED;
        if (fact.isUnknown()) return StopTargetStatus.UNKNOWN;
        if (fact.profile == RuntimeProfile.ROOT && activeProfile == RuntimeProfile.VPN
                && !fact.present && !env.isRootAvailable()) {
            return StopTargetStatus.OK;
        }
        CommandResult global = runProductCoreCommandResult(
                ProductCoreOwner.buildGlobalProcessAuditCommand(vpp.getPath(), expectedUid(fact.profile)),
                fact.profile);
        if (isRootAuthFailure(fact.profile, global)) {
            return StopTargetStatus.ROOT_AUTH_REQUIRED;
        }
        if (!fact.isLive()) {
            return ProductCoreOwner.processState(global.status, global.output) == ProductCoreOwner.ProcessState.GONE
                    ? StopTargetStatus.OK : StopTargetStatus.UNKNOWN;
        }
        long pid = ProductCoreOwner.processPid(global.status, global.output);
        return (pid > 0L && pid == auditProductCoreProcessPid(fact.owner, vpp))
                ? StopTargetStatus.OK : StopTargetStatus.UNKNOWN;
    }

    private File installedVpp() throws IOException {
        return env.installedVpp();
    }

    private String expectedUid(RuntimeProfile profile) {
        return profile == RuntimeProfile.ROOT ? "0" : env.myUidString();
    }

    File profileDirectory(RuntimeProfile profile) {
        RuntimeProfile selected = profile == null ? RuntimeProfile.ROOT : profile;
        return RuntimePaths.profileRoot(env.filesDir(), selected.wireName);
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
