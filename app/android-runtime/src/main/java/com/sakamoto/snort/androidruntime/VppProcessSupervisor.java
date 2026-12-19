package com.sakamoto.snort.androidruntime;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

import static com.sakamoto.snort.androidruntime.support.ErrorMessages.messageOf;
import static com.sakamoto.snort.androidruntime.RootNfqueueFirewallController.PRODUCT_ROOT_NFQUEUE_LANES;
import static com.sakamoto.snort.androidruntime.RootNfqueueFirewallController.rootShell;
import static com.sakamoto.snort.androidruntime.RuntimeDebugFaultHooks.ENABLE_TEST_FAULTS;
import static com.sakamoto.snort.androidruntime.support.ShellArguments.quote;

/** Renders and supervises the generation-owned native VPP child. */
final class VppProcessSupervisor {

    static final String VPP_BINARY = "libvpp_runtime.so";
    private static final String PRODUCT_PLUGIN_BINARY = "libproduct_core_plugin.so";
    private static final int ROOT_BUFFERS_PER_NUMA = 8192;
    private static final int VPN_FLOW_ENTRIES = 8192;
    static final long STOP_TERM_MILLIS = 1500L;
    static final long STOP_KILL_MILLIS = 1500L;
    private final Consumer<String> log;
    private volatile Process process;

    VppProcessSupervisor(Consumer<String> log) {
        this.log = log;
    }

    Process process() { return process; }

    void clearExitedProcess() { process = null; }

    Process launch(Payload payload, File profileRoot, ProductCoreOwner.OwnerRecord owner,
                   File skimg2Dir, String skimg2BootPath, int uid, int ownerCount, Integer activeTunIoCpuId,
                   boolean vpnProductFlowStack, boolean vpnGraphValidation, boolean vpnHevValidation,
                   String hevLimits, boolean brokerTiming, String rootFaultSocket, String rootNfqueueFaultMode,
                   String rootExports, Consumer<ProcessBuilder> debugEnvironment) throws IOException {
        RuntimeProfile selected = owner.profile;
        ProcessBuilder builder = buildProductCoreProcessBuilder(
                payload.executable, payload.nativeDir, profileRoot, selected, owner,
                skimg2Dir, skimg2BootPath, uid,
                ownerCount, rootFaultSocket, rootNfqueueFaultMode, rootExports);
        File runtime = new File(profileRoot, "runtime");
        Map<String, String> environment = builder.environment();
        File svm = new File(profileRoot, "shm");
        environment.put("LD_LIBRARY_PATH", payload.nativeDir.getPath());
        environment.put("SAKAMOTO_PRODUCT_GENERATION",
                Long.toString(owner.generation));
        environment.put("SAKAMOTO_VPP_OWNER_TOKEN", owner.token);
        environment.put("SAKAMOTO_VPP_SVM_DIR", svm.getPath());
        environment.put("SAKAMOTO_VPP_RUNTIME_DIR", runtime.getPath());
        environment.put("SAKAMOTO_PRODUCT_SKIMG2_DIR",
                skimg2Dir.getAbsolutePath());
        if (skimg2BootPath != null && !skimg2BootPath.isEmpty()) {
            environment.put("SAKAMOTO_PRODUCT_SKIMG2_BOOT_PATH", skimg2BootPath);
        }
        if (new File(skimg2Dir, "current.dns").isFile()) {
            environment.put("SAKAMOTO_PRODUCT_DNS_BOOT_PATH", "current.dns");
        }
        environment.put("SAKAMOTO_PRODUCT_SKIMG2_OWNER_UID", Integer.toString(uid));
        environment.put("SAKAMOTO_RUNTIME_PROFILE", selected.wireName);
        environment.put("SAKAMOTO_PRODUCT_OWNER_COUNT",
                Integer.toString(ownerCount));
        if (ENABLE_TEST_FAULTS && debugEnvironment != null) debugEnvironment.accept(builder);
        if (selected == RuntimeProfile.VPN)
            configureVpnStartup(environment, activeTunIoCpuId, brokerTiming, vpnHevValidation, hevLimits);
        if (ENABLE_TEST_FAULTS && vpnGraphValidation) {
            environment.put("SAKAMOTO_PRODUCT_VPN_GRAPH_VALIDATION", "1");
        }
        if (vpnProductFlowStack) {
            environment.put("SAKAMOTO_PRODUCT_VPN_PRODUCT", "1");
        }
        if ((ENABLE_TEST_FAULTS && vpnHevValidation) || vpnProductFlowStack) {
            environment.put("SAKAMOTO_PRODUCT_VPN_HEV", "1");
            if (ENABLE_TEST_FAULTS && vpnHevValidation)
                environment.put("SAKAMOTO_PRODUCT_VPN_HEV_TRACE", "1");
        }
        if (selected == RuntimeProfile.ROOT) {
            environment.put("SAKAMOTO_PRODUCT_ROOT_FAULT_SOCKET", rootFaultSocket);
            environment.put("SAKAMOTO_PRODUCT_ROOT_NFQUEUE_QUEUE", "176");
            environment.put("SAKAMOTO_PRODUCT_ROOT_NFQUEUE_LANES", PRODUCT_ROOT_NFQUEUE_LANES);
            environment.put("SAKAMOTO_PRODUCT_ROOT_NFQUEUE_UID", Integer.toString(uid));
            if (ENABLE_TEST_FAULTS && !rootNfqueueFaultMode.isEmpty())
                environment.put("SAKAMOTO_PRODUCT_ROOT_NFQUEUE_FAULT_MODE", rootNfqueueFaultMode);
        }
        return launch(builder, profileRoot);
    }

    static void configureVpnStartup(Map<String, String> environment, int tunIoCpuId,
                                    boolean brokerTiming, boolean hevValidation, String hevLimits)
            throws IOException {
        environment.put("SAKAMOTO_PRODUCT_TUN_IO_CPU_ID", Integer.toString(tunIoCpuId));
        environment.put("SAKAMOTO_PRODUCT_VPN_BROKER_TIMING", brokerTiming ? "1" : "0");
        if (ENABLE_TEST_FAULTS) {
            environment.remove("SAKAMOTO_PRODUCT_VPN_HEV_LIMITS");
            if (hevValidation && hevLimits != null && !hevLimits.isEmpty()) {
                validateHevLimits(hevLimits);
                environment.put("SAKAMOTO_PRODUCT_VPN_HEV_LIMITS", hevLimits);
            }
        }
    }

    // Same startup-only limits as product_vpn_flow_stack_driver_start:
    // sessions, PCBs, sockets, input packets and pbufs (not FlowTable entries).
    private static void validateHevLimits(String limits) throws IOException {
        if (!limits.matches("[0-9]{1,5}(,[0-9]{1,5}){4}"))
            throw new IOException("invalid HEV validation limits");
        String[] values = limits.split(",");
        int[] maximum = {256, 258, 256, 1024, 8192};
        for (int i = 0; i < values.length; ++i) {
            int value = Integer.parseInt(values[i]);
            if (value < (i == 1 ? 3 : 1) || value > maximum[i])
                throw new IOException("HEV validation limit outside reduction range");
        }
    }

    private Process launch(ProcessBuilder builder, File profile) throws IOException {
        builder.redirectErrorStream(true);
        builder.redirectOutput(new File(new File(profile, "logs"), "vpp-stdout.log"));
        process = builder.start();
        return process;
    }

    static void closeStdin(Process process) throws IOException {
        // Product Core never consumes stdin. Close the ordinary Process pipe.
        process.getOutputStream().close();
    }

    static long readPid(File file) {
        try (FileInputStream input = new FileInputStream(file)) {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            byte[] buffer = new byte[32];
            int count;
            while ((count = input.read(buffer)) >= 0) {
                if (count > 0) {
                    bytes.write(buffer, 0, count);
                }
            }
            return Long.parseLong(bytes.toString(StandardCharsets.US_ASCII.name()).trim());
        } catch (Exception ignored) {
            return -1L;
        }
    }

    static boolean processAlive(Process process) {
        return process != null && process.isAlive();
    }

    void monitorProductCoreExit(Process process, java.util.function.IntConsumer onExit) {
        Thread monitor = new Thread(() -> {
            try {
                onExit.accept(process.waitFor());
            } catch (InterruptedException error) {
                Thread.currentThread().interrupt();
            }
        }, "sakamoto-product-core-exit-monitor");
        monitor.start();
    }

    void archiveNativeLog(File files, File profileRoot, String name) {
        // Diagnostic evidence only; preserve before deleting the profile.
        if (profileRoot == null) return;
        try {
            File source = new File(profileRoot, "logs/vpp-stdout.log");
            File destination = new File(files, "product-state/" + name);
            destination.getParentFile().mkdirs();
            java.nio.file.Files.copy(source.toPath(), destination.toPath(),
                    java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException error) {
            log.accept("s237 native_evidence_archive_failed=" + name + ":" + messageOf(error));
        }
    }

    boolean terminateProductCoreProcess() {
        Process process = this.process;
        if (process == null) {
            return true;
        }
        if (!process.isAlive()) {
            return true;
        }
        process.destroy();
        try {
            if (process.waitFor(STOP_TERM_MILLIS, TimeUnit.MILLISECONDS)
                    && !process.isAlive()) {
                return true;
            }
            // A graceful destroy is bounded.  Escalate only while the same
            // Process handle still reports a live child, then wait again
            // before any generation-owned profile is removed.
            if (process.isAlive()) {
                process.destroyForcibly();
            }
            return process.waitFor(STOP_KILL_MILLIS, TimeUnit.MILLISECONDS)
                    && !process.isAlive();
        } catch (InterruptedException error) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    /**
     * Use the same executable and startup file convention across profiles. Only
     * Root crosses the privilege boundary; VPN/core-only remains a direct
     * app-UID VPP child with no Root NFQUEUE capability.
    */
    static ProcessBuilder buildProductCoreProcessBuilder(
            File vpp, File nativeDir, File currentProfile, RuntimeProfile profile,
            ProductCoreOwner.OwnerRecord owner, File skimg2Dir, String skimg2BootPath,
            int uid, String rootExports) {
        return buildProductCoreProcessBuilder(
                vpp, nativeDir, currentProfile, profile, owner, skimg2Dir, skimg2BootPath,
                uid, 0, "", "", rootExports);
    }

    static ProcessBuilder buildProductCoreProcessBuilder(
            File vpp, File nativeDir, File currentProfile, RuntimeProfile profile,
            ProductCoreOwner.OwnerRecord owner, File skimg2Dir, String skimg2BootPath,
            int uid, int ownerCount,
            String rootFaultSocket, String rootNfqueueFaultMode, String rootExports) {
        File startup = new File(currentProfile, "startup.conf");
        if (profile == RuntimeProfile.ROOT) {
            File runtime = new File(currentProfile, "runtime");
            File svm = new File(currentProfile, "shm");
            StringBuilder command = new StringBuilder();
            command.append("export LD_LIBRARY_PATH=").append(quote(nativeDir.getPath()))
                    .append("; export SAKAMOTO_PRODUCT_GENERATION=")
                    .append(quote(Long.toString(owner.generation)))
                    .append("; export SAKAMOTO_VPP_OWNER_TOKEN=").append(quote(owner.token))
                    .append("; export SAKAMOTO_VPP_SVM_DIR=").append(quote(svm.getPath()))
                    .append("; export SAKAMOTO_VPP_RUNTIME_DIR=").append(quote(runtime.getPath()))
                    .append("; export SAKAMOTO_PRODUCT_SKIMG2_DIR=")
                    .append(quote(skimg2Dir.getAbsolutePath()))
                    .append("; export SAKAMOTO_PRODUCT_SKIMG2_OWNER_UID=")
                    .append(quote(Integer.toString(uid)))
                    .append("; export SAKAMOTO_RUNTIME_PROFILE=").append(quote(profile.wireName));
            if (skimg2BootPath != null && !skimg2BootPath.isEmpty()) {
                command.append("; export SAKAMOTO_PRODUCT_SKIMG2_BOOT_PATH=")
                        .append(quote(skimg2BootPath));
            }
            if (new File(skimg2Dir, "current.dns").isFile()) {
                command.append("; export SAKAMOTO_PRODUCT_DNS_BOOT_PATH=\"current.dns\"");
            }
            if (ownerCount > 0) {
                command.append("; export SAKAMOTO_PRODUCT_OWNER_COUNT=")
                        .append(quote(Integer.toString(ownerCount)));
            }
            if (rootFaultSocket != null && !rootFaultSocket.isEmpty()) {
                command.append("; export SAKAMOTO_PRODUCT_ROOT_FAULT_SOCKET=")
                        .append(quote(rootFaultSocket));
            }
            command.append("; export SAKAMOTO_PRODUCT_ROOT_NFQUEUE_QUEUE=\"176\"")
                    .append("; export SAKAMOTO_PRODUCT_ROOT_NFQUEUE_LANES=")
                    .append(quote(PRODUCT_ROOT_NFQUEUE_LANES))
                    .append("; export SAKAMOTO_PRODUCT_ROOT_NFQUEUE_UID=")
                    .append(quote(Integer.toString(uid)))
                    .append("; export SAKAMOTO_PRODUCT_ROOT_CT_FASTPATH=\"0\"");
            if (ENABLE_TEST_FAULTS && rootNfqueueFaultMode != null && !rootNfqueueFaultMode.isEmpty()) {
                command.append("; export SAKAMOTO_PRODUCT_ROOT_NFQUEUE_FAULT_MODE=")
                        .append(quote(rootNfqueueFaultMode));
            }
            command.append(rootExports)
                    .append("; exec ").append(quote(vpp.getPath())).append(" -c ")
                    .append(quote(startup.getPath()));
            return rootShell(command.toString());
        }
        return new ProcessBuilder(vpp.getPath(), "-c", startup.getPath());
    }

    private static String rootBufferConfig(int validationBuffers) throws IOException {
        // Debug can request the ordinary-page control at full capacity. Never
        // shrink Root's pool: FlowEnd allocations share it with receive loans.
        if (validationBuffers != 0 && validationBuffers != ROOT_BUFFERS_PER_NUMA)
            throw new IOException("Root buffer validation requires " + ROOT_BUFFERS_PER_NUMA);
        return "buffers {\n"
                + (validationBuffers == 0 ? "  virtual-only\n" : "  page-size default\n")
                + "  buffers-per-numa " + ROOT_BUFFERS_PER_NUMA + "\n"
                + "  default data-size 2048\n}\n";
    }

    static void prepareProductCoreProfile(File profile, File nativeDir,
            ProductCoreOwner.OwnerRecord owner, WorkerCpuPlacement activeWorkerPlacement,
            Integer activeTunIoCpuId, VpnPacketProfile vpnPacketProfile, int nativeBuffers,
            boolean vpnHevValidation, String hevLimits, int hevFlowEntries)
            throws IOException {
        File runtime = new File(profile, "runtime");
        File logs = new File(profile, "logs");
        File svm = new File(profile, "shm");
        String nativeLibraryPath = safeVppConfigPath(nativeDir);
        if (!profile.isDirectory() && !profile.mkdirs()) {
            throw new IOException("unable to create generation-owned Product Core profile");
        }
        // Publish owner.properties first. If startup publication is
        // interrupted, the complete owner fact remains auditable and the
        // next explicit START can prove it gone, remove this exact profile,
        // and perform a fresh restart. VPP is launched only after both files.
        owner.write(new File(profile, ProductCoreOwner.RECORD_FILE));
        if ((!runtime.isDirectory() && !runtime.mkdirs())
                || (!logs.isDirectory() && !logs.mkdirs())
                || (!svm.isDirectory() && !svm.mkdirs())) {
            throw new IOException("unable to create generation-owned profile directories");
        }
        String config = "plugin_path " + nativeLibraryPath + "\n\n"
                + (owner.profile == RuntimeProfile.VPN
                    ? activeWorkerPlacement.vpnStartupConfig(activeTunIoCpuId)
                    : activeWorkerPlacement.startupConfig())
                + "unix {\n  nodaemon\n  nobanner\n  runtime-dir "
                + runtime.getPath() + "\n  log " + new File(logs, "vpp.log").getPath()
                + "\n  cli-listen " + new File(runtime, "cli.sock").getPath()
                + "\n  cli-no-pager\n}\n\n"
                + "socksvr {\n  socket-name " + new File(runtime, "api.sock").getPath()
                + "\n}\n\napi-segment {\n  prefix sakamoto-product-" + owner.generation
                + "\n}\n\nstatseg {\n  socket-name "
                + new File(runtime, "statseg.sock").getPath() + "\n}\n\n"
                + "plugins {\n  path " + nativeLibraryPath
                + "\n  plugin default { disable }\n  plugin "
                + PRODUCT_PLUGIN_BINARY + " { enable }\n}\n";
        int validationBuffers = ENABLE_TEST_FAULTS ? nativeBuffers : 0;
        config += owner.profile == RuntimeProfile.ROOT
                ? rootBufferConfig(validationBuffers)
                : vpnPacketProfile.bufferConfig(validationBuffers);
        int flowEntries = VPN_FLOW_ENTRIES;
        if (ENABLE_TEST_FAULTS && owner.profile == RuntimeProfile.VPN && vpnHevValidation) {
            // Test-only reductions of actual startup capacity, not runtime
            // resizing, production defaults, or manufactured fault counters.
            if (hevLimits != null && !hevLimits.isEmpty()) validateHevLimits(hevLimits);
            if (hevFlowEntries < 0 || hevFlowEntries > 1024)
                throw new IOException("invalid FlowRuntime validation capacity");
            if (hevFlowEntries != 0)
                flowEntries = hevFlowEntries;
        }
        if (owner.profile == RuntimeProfile.VPN)
            config += "product-flow-runtime { entries " + flowEntries + " }\n";
        ProductCoreOwner.writeAtomic(new File(profile, "startup.conf"),
                config.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Render one trusted native-library directory as a VPP config token.
     * VPP's {@code %s} parser accepts a brace-delimited token and removes
     * backslash escapes, so paths remain a single value even if a platform
     * ever supplies whitespace or a config delimiter. Control characters
     * and colons are rejected because they cannot safely occur in a
     * line-oriented startup configuration or VPP's colon-separated plugin
     * path list.
     */
    private static String safeVppConfigPath(File path) throws IOException {
        if (path == null) {
            throw new IOException("nativeLibraryDir is absent");
        }
        String value = path.getPath();
        if (value.isEmpty() || value.charAt(0) != '/') {
            throw new IOException("nativeLibraryDir is not absolute");
        }
        StringBuilder escaped = new StringBuilder(value.length() + 2);
        escaped.append('{');
        for (int index = 0; index < value.length(); index++) {
            char character = value.charAt(index);
            if (Character.isISOControl(character) || character == '#' || character == ':') {
                throw new IOException(
                        "nativeLibraryDir contains an unsafe startup-config character");
            }
            if (character == '\\' || character == '{' || character == '}') {
                escaped.append('\\');
            }
            escaped.append(character);
        }
        return escaped.append('}').toString();
    }

    static final class PayloadMismatch extends IOException {
        final String code;

        PayloadMismatch(String code, String message) {
            super(message);
            this.code = code;
        }
    }

    static final class Payload {
        final File nativeDir;
        final File executable;
        final VpnPacketProfile packetProfile;
        final String vppRevision;
        final String artifactId;
        final String apiIdentity;
        final int abiVersion;
        final int apiVersion;

        private Payload(File nativeDir, File executable, VpnPacketProfile packetProfile, String vppRevision,
                        String artifactId, String apiIdentity, int abiVersion, int apiVersion) {
            this.nativeDir = nativeDir;
            this.executable = executable;
            this.packetProfile = packetProfile;
            this.vppRevision = vppRevision;
            this.artifactId = artifactId;
            this.apiIdentity = apiIdentity;
            this.abiVersion = abiVersion;
            this.apiVersion = apiVersion;
        }

        static Payload fromStage(Properties productManifest, String nativeLibraryDir, String deviceAbi)
                throws Exception {
            VpnPacketProfile vpnPacketProfile = VpnPacketProfile.fromManifest(productManifest);
            String vppRevision = ProductRuntimeOwnership.requiredProductProperty(productManifest, "vppRevision");
            String artifactId = ProductRuntimeOwnership.requiredProductProperty(productManifest, "artifactId");
            String apiIdentity = ProductRuntimeOwnership.requiredProductProperty(productManifest, "apiIdentity");
            int abiVersion = ProductRuntimeOwnership.requiredProductIntProperty(productManifest, "abiVersion");
            int apiVersion = ProductRuntimeOwnership.requiredProductIntProperty(productManifest, "apiVersion");
            String vppBinarySha256 = ProductRuntimeOwnership.requiredProductProperty(productManifest, "vppBinarySha256");
            if (!vppBinarySha256.matches("[0-9a-fA-F]{64}")) {
                throw new PayloadMismatch("product_artifact_hash_mismatch",
                        "product VPP executable hash has an invalid format");
            }
            if (!"sakamoto-android-product-stage/v1".equals(
                    ProductRuntimeOwnership.requiredProductProperty(productManifest, "schema"))) {
                throw new IOException("unsupported product stage schema");
            }
            String packagedAbi = ProductRuntimeOwnership.requiredProductProperty(productManifest, "abi");
            if (!packagedAbi.equals(deviceAbi)) {
                throw new PayloadMismatch("product_abi_mismatch",
                        "product ABI does not match device ABI");
            }
            if (abiVersion != RuntimeControlNative.PRODUCT_ABI_VERSION || apiVersion != 1) {
                throw new PayloadMismatch("product_protocol_mismatch",
                        "product manifest ABI/API versions are unsupported");
            }

            File nativeDir = new File(nativeLibraryDir).getCanonicalFile();
            File vpp = new File(nativeDir, VPP_BINARY).getCanonicalFile();
            File plugin = new File(nativeDir, PRODUCT_PLUGIN_BINARY).getCanonicalFile();
            if (!nativeDir.isDirectory()
                    || !vpp.isFile() || !vpp.canRead()
                    || !plugin.isFile() || !plugin.canRead()
                    || !nativeDir.equals(vpp.getParentFile())
                    || !nativeDir.equals(plugin.getParentFile())) {
                throw new IOException("Product Core native payload is missing or outside nativeLibraryDir");
            }
            if (!vppBinarySha256.equalsIgnoreCase(sha256(vpp))) {
                throw new PayloadMismatch("product_artifact_hash_mismatch",
                        "installed Product Core VPP executable does not match the stage");
            }
            return new Payload(nativeDir, vpp, vpnPacketProfile, vppRevision, artifactId,
                    apiIdentity, abiVersion, apiVersion);
        }
    }

    private static String sha256(File file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] buffer = new byte[32 * 1024];
        try (InputStream input = new FileInputStream(file)) {
            int count;
            while ((count = input.read(buffer)) >= 0) {
                if (count > 0) {
                    digest.update(buffer, 0, count);
                }
            }
        }
        StringBuilder value = new StringBuilder(64);
        for (byte item : digest.digest()) {
            value.append(String.format(Locale.US, "%02x", item & 0xff));
        }
        return value.toString();
    }

    static WorkerCpuPlacement.NativeStartupFailure nativePlacementStartupFailure(
            File profileRoot, RuntimeProfile activeProfile, Integer activeTunIoCpuId) {
        File stdout = new File(new File(profileRoot, "logs"), "vpp-stdout.log");
        byte[] prefix = new byte[8192];
        try (InputStream input = new FileInputStream(stdout)) {
            int length = input.read(prefix);
            if (length > 0)
                return WorkerCpuPlacement.nativeStartupFailure(
                        new String(prefix, 0, length, StandardCharsets.UTF_8),
                        activeProfile == RuntimeProfile.VPN ? activeTunIoCpuId : null);
        } catch (IOException ignored) {
            // An absent log retains the Product Core connection failure.
        }
        return null;
    }

    static boolean workerCoreConfigMatches(RuntimeControlNative.Status status,
            WorkerCpuPlacement activeWorkerPlacement, RuntimeProfile activeProfile) {
        if (status == null || activeWorkerPlacement == null) {
            return false;
        }
        if (status.productGraphVppOwnerCores == null
                || status.productGraphVppOwnerCores.length != activeWorkerPlacement.ownerCount
                || status.productGraphVppOwnerThreadIndexes == null
                || status.productGraphVppOwnerThreadIndexes.length != activeWorkerPlacement.ownerCount)
            return false;
        for (int owner = 0; owner < activeWorkerPlacement.ownerCount; owner++)
            if (status.productGraphVppOwnerCores[owner] != activeWorkerPlacement.cpuId(owner)
                    || status.productGraphVppOwnerThreadIndexes[owner] != owner + 1)
                return false;
        return status.productGraphWorkerCount == activeWorkerPlacement.ownerCount
                && status.productGraphVppWorkerCount == activeWorkerPlacement.ownerCount
                    + (activeProfile == RuntimeProfile.VPN ? 1 : 0)
                && status.productGraphTunIoWorkerIndex ==
                        (activeProfile == RuntimeProfile.VPN ? activeWorkerPlacement.ownerCount : -1)
                && status.productGraphVppMainCore == 0
                && (activeWorkerPlacement.ownerCount != 1 || activeProfile == RuntimeProfile.VPN
                    || status.productGraphVppWorker1ThreadIndex == -1
                        && status.productGraphVppWorker1Core == -1)
                && status.productGraphWorkerLayoutReady != 0;
    }
}
