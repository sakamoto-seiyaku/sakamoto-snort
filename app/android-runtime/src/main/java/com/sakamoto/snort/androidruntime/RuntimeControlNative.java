package com.sakamoto.snort.androidruntime;

/** JNI facade for the Rust-owned Product Core control session. */
public final class RuntimeControlNative {
    public static final int CONTROL_ABI_VERSION = 1;
    public static final int PRODUCT_ABI_VERSION = 8;
    private static final boolean LOADED;

    static {
        boolean loaded;
        try {
            System.loadLibrary("sakamoto_runtime_control");
            loaded = true;
        } catch (UnsatisfiedLinkError error) {
            loaded = false;
        }
        LOADED = loaded;
    }

    private RuntimeControlNative() {}

    /**
     * Connect one generation and retain the Rust-owned session for subsequent
     * calls to {@link Session#query()}.
     */
    public static Session connect(String apiSocket, long generation) {
        if (!LOADED || apiSocket == null || apiSocket.trim().isEmpty() || generation <= 0L) {
            return Session.unavailable(generation);
        }
        try {
            long[] handleOut = new long[1];
            Status status = nativeConnect(apiSocket, generation, handleOut);
            if (status == null) {
                return Session.unavailable(generation);
            }
            return new Session(handleOut[0], generation, status);
        } catch (RuntimeException error) {
            return Session.unavailable(generation);
        }
    }

    /** Typed JNI factory for compact Runtime Health (ABI 8). */
    public static Status fromNative(
            int abiVersion, int apiVersion, int code, long generation,
            boolean coreReady, boolean adapterAvailable, boolean protectionRunning,
            boolean pluginLoaded, boolean vapiHandleLive, boolean generationLive,
            String artifactId, String apiIdentity, String vppRevision, String errorDetail,
            long vpnTunFdAttached,
            int productGraphWorkerCount, int productGraphVppWorkerCount,
            int productGraphTunIoWorkerIndex, int productGraphVppMainCore,
            int productGraphVppWorker0Core,
            int productGraphVppWorker1ThreadIndex, int productGraphVppWorker1Core,
            int[] productGraphVppOwnerCores, int[] productGraphVppOwnerThreadIndexes,
            int productGraphEnabled, int productGraphAccepting,
            int productGraphWorkerLayoutReady,
            long policyRequestedRevision, long policyActiveRevision,
            long policyGeneration, long policySnapshotHash,
            long policyWorker0Revision, long policyWorker1Revision,
            boolean policySnapshotEmpty, boolean policyDefaultPass,
            int policyGateClaimCount, int policyL4RuleCount,
            int policyLastApplyStatusCode,
            boolean policyMixedRevision, boolean policyArtifactMatch,
            boolean policyGenerationMatch,
            String policySnapshotIdentity,
            long policyDropRecords, long policyL4MatchRecords) {
        if (!validOwnerIds(productGraphVppOwnerCores, productGraphWorkerCount,
                        code == 0 ? -1 : Integer.MIN_VALUE)
                || !validOwnerIds(productGraphVppOwnerThreadIndexes, productGraphWorkerCount,
                        code == 0 ? 0 : Integer.MIN_VALUE)) {
            return Status.unavailable(generation);
        }
        int productGraphVppWorker0ThreadIndex = productGraphVppOwnerThreadIndexes.length > 0
                ? productGraphVppOwnerThreadIndexes[0] : -1;
        return new Status(
                abiVersion, apiVersion, code, code, generation,
                coreReady, adapterAvailable, protectionRunning,
                pluginLoaded, vapiHandleLive, generationLive,
                artifactId, apiIdentity, vppRevision, errorDetail, "", "",
                vpnTunFdAttached,
                productGraphWorkerCount, productGraphVppWorkerCount,
                productGraphTunIoWorkerIndex, productGraphVppMainCore,
                productGraphVppWorker0ThreadIndex, productGraphVppWorker0Core,
                productGraphVppWorker1ThreadIndex, productGraphVppWorker1Core,
                productGraphVppOwnerCores, productGraphVppOwnerThreadIndexes,
                productGraphEnabled, productGraphAccepting,
                productGraphWorkerLayoutReady,
                policyRequestedRevision, policyActiveRevision,
                policyGeneration, policySnapshotHash,
                policyWorker0Revision, policyWorker1Revision,
                policySnapshotEmpty, policyDefaultPass,
                policyGateClaimCount, policyL4RuleCount,
                policyLastApplyStatusCode,
                policyMixedRevision, policyArtifactMatch,
                policyGenerationMatch,
                policySnapshotIdentity,
                policyDropRecords, policyL4MatchRecords);
    }

    private static boolean validOwnerIds(int[] values, int owners, int minValue) {
        if (values == null || owners < 0
                || owners > WorkerCpuPlacement.PINNED_VPP_MAX_WORKERS
                || values.length != owners) {
            return false;
        }
        if (minValue > Integer.MIN_VALUE) {
            for (int value : values) {
                if (value < minValue) {
                    return false;
                }
            }
        }
        return true;
    }

    private static native Status nativeConnect(String apiSocket, long generation, long[] handleOut);
    private static native Status nativeQuery(long handle, long generation);
    private static native long[] nativePolicyStartupState(long handle, long generation);
    private static native int nativeObservationStart(long handle, long generation, String storePath,
            long bootCount);
    private static native int nativeDisconnect(long handle);

    private static native int nativeDestroy(long handle);

    private static native int nativeStopRoot(long handle, long generation);

    private static native int nativePublishNetwork(long handle, long generation,
            long revision, long eventElapsedNs, int[] interfaceContextPairs,
            int dnsIfindex, byte[] originalDns);

    interface ControlDispatcher {
        byte[] dispatchControl(int action, int profile);
    }

    static long startControl(String path, String observationStore, ControlDispatcher dispatcher) {
        return LOADED ? nativeControlStart(path, observationStore, dispatcher) : 0L;
    }

    static void detachControlSession(long server) {
        if (LOADED && server != 0L) nativeControlDetachSession(server);
    }

    static int invalidateControlAppCatalog(long server, boolean refreshNow) {
        if (!LOADED || server == 0L) return -1;
        return nativeControlInvalidateAppCatalog(server, refreshNow);
    }

    static int setControlCtFastpath(long server, boolean configured, boolean enabled,
            int slotMask, int shift, int width, int epoch, int maxEpoch, String degradedReason) {
        if (!LOADED || server == 0L) return -1;
        return nativeControlSetCtFastpath(server, configured, enabled, slotMask, shift, width,
                epoch, maxEpoch, degradedReason == null ? "" : degradedReason);
    }

    static String[] controlPolicyBootPaths(long server) {
        return LOADED && server != 0L ? nativeControlPolicyBootPaths(server) : null;
    }

    static void stopControl(long server) {
        if (server != 0L) nativeControlShutdown(server);
    }

    static byte[] offlineControlStatus(String profile, String state, long statusGeneration,
            String health, boolean protectionRunning, String errorCode, String errorMessage) {
        return LOADED ? nativeControlStatus(0L, 0L, profile, state, statusGeneration,
                health, protectionRunning, errorCode, errorMessage) : null;
    }

    private static native long nativeControlStart(String path, String observationStore,
            ControlDispatcher dispatcher);
    private static native int nativeControlPrepareSession(long server, long handle, long generation);
    private static native int nativeControlAttachSession(long server, long handle, long generation,
            String observationStore);
    private static native void nativeControlDetachSession(long server);
    private static native int nativeControlInvalidateAppCatalog(long server, boolean refreshNow);
    private static native int nativeControlSetCtFastpath(long server, boolean configured,
            boolean enabled, int slotMask, int shift, int width, int epoch, int maxEpoch,
            String degradedReason);
    private static native String[] nativeControlPolicyBootPaths(long server);
    private static native void nativeControlShutdown(long server);
    private static native byte[] nativeControlStatus(long handle, long generation,
            String profile, String state, long statusGeneration,
            String health, boolean protectionRunning,
            String errorCode, String errorMessage);

    /** Minimal VPP policy startup receipt for readiness & repair checks. */
    public static final class PolicyStartupState {
        public final int transportCode;
        public final long generation;
        public final long activeRevision;
        public final int saveError;
        public final int compileError;

        PolicyStartupState(long[] values) {
            if (values == null || values.length < 5) {
                this.transportCode = -1;
                this.generation = 0L;
                this.activeRevision = 0L;
                this.saveError = 0;
                this.compileError = 0;
            } else {
                this.transportCode = (int) values[0];
                this.generation = values[1];
                this.activeRevision = values[2];
                this.saveError = (int) values[3];
                this.compileError = (int) values[4];
            }
        }
    }

    public static final class Session implements AutoCloseable {
        synchronized int prepareForCapture(long server) {
            if (!LOADED || server == 0L || nativeHandle == 0L) return -1;
            return nativeControlPrepareSession(server, nativeHandle, generation);
        }

        synchronized int attachToControlServer(long server, String observationStore) {
            if (!LOADED || server == 0L || nativeHandle == 0L) return -1;
            return nativeControlAttachSession(server, nativeHandle, generation, observationStore);
        }

        /** Supervisor only: 0 draining, 1 native lanes closed, negative error.
         * Ordinary query client close must never stop the runtime. */
        public synchronized int stopRootStep() {
            return nativeHandle == 0L ? -5 : nativeStopRoot(nativeHandle, generation);
        }
        public synchronized int publishNetwork(long revision, long eventElapsedNs,
                                                int[] interfaceContextPairs, int dnsIfindex, byte[] originalDns) {
            if (nativeHandle == 0 || interfaceContextPairs == null) return -1;
            return nativePublishNetwork(nativeHandle, generation, revision,
                    eventElapsedNs, interfaceContextPairs, dnsIfindex, originalDns);
        }
        private long nativeHandle;
        private final long generation;
        private Status lastStatus;

        private Session(long nativeHandle, long generation, Status initialStatus) {
            this.nativeHandle = nativeHandle;
            this.generation = generation;
            this.lastStatus = initialStatus == null ? Status.unavailable() : initialStatus;
        }

        private static Session unavailable(long generation) {
            return new Session(0L, generation, Status.unavailable(generation));
        }

        public long generation() {
            return generation;
        }

        public synchronized boolean isConnected() {
            return nativeHandle != 0L;
        }

        public synchronized PolicyStartupState queryPolicyStartupState() {
            if (!LOADED || nativeHandle == 0L) {
                throw new IllegalStateException("VPP management is unavailable");
            }
            return new PolicyStartupState(nativePolicyStartupState(nativeHandle, generation));
        }

        /** Called by RuntimeService after the generation's policy graph is ready. */
        public synchronized int startObservation(String storePath, long bootCount) {
            if (bootCount < -1L || bootCount > Integer.MAX_VALUE) return -1;
            return !LOADED || nativeHandle == 0L ? -1
                    : nativeObservationStart(nativeHandle, generation, storePath, bootCount);
        }

        public synchronized Status lastStatus() {
            return lastStatus;
        }

        /** Query the same native session and generation used by connect(). */
        public synchronized Status query() {
            if (!LOADED || nativeHandle == 0L) {
                return lastStatus;
            }
            try {
                Status status = nativeQuery(nativeHandle, generation);
                lastStatus = status == null ? Status.unavailable(generation) : status;
                return lastStatus;
            } catch (RuntimeException error) {
                lastStatus = Status.unavailable(generation);
                return lastStatus;
            }
        }

        @Override
        public synchronized void close() {
            closeAndGetStatus();
        }

        /** Close the native session and retain a typed disconnect result. */
        public synchronized Status closeAndGetStatus() {
            if (nativeHandle == 0L) {
                return lastStatus;
            }
            long handle = nativeHandle;
            nativeHandle = 0L;
            int disconnectCode = 0;
            int destroyCode = 0;
            try {
                disconnectCode = nativeDisconnect(handle);
            } finally {
                destroyCode = nativeDestroy(handle);
            }
            if (disconnectCode != 0) {
                lastStatus = Status.nativeFailure(lastStatus, disconnectCode,
                        "Product Core VAPI disconnect failed");
            } else if (destroyCode != 0) {
                lastStatus = Status.nativeFailure(lastStatus, destroyCode,
                        "Product Core native session destroy failed");
            } else {
                // A previous query failure must not be mistaken for a
                // disconnect failure after the native handle closes cleanly.
                lastStatus = Status.nativeFailure(lastStatus, 0, "");
            }
            return lastStatus;
        }
    }

    /** Compact Runtime Health payload projected from VPP ABI 8. */
    public static final class Status {
        public final int abiVersion;
        public final int apiVersion;
        public final int code;
        public final long generation;
        public final boolean coreReady;
        public final boolean adapterAvailable;
        public final boolean protectionRunning;
        public final boolean pluginLoaded;
        public final boolean vapiHandleLive;
        public final boolean generationLive;
        public final String artifactId;
        public final String apiIdentity;
        public final String vppRevision;
        public final String errorDetail;
        public final long vpnTunFdAttached;
        public final int productGraphWorkerCount;
        public final int productGraphVppWorkerCount;
        /** Logical VPP worker position, or -1 when this runtime has no TUN lane. */
        public final int productGraphTunIoWorkerIndex;
        public final int productGraphVppMainCore;
        public final int productGraphVppWorker0ThreadIndex;
        public final int productGraphVppWorker0Core;
        public final int productGraphVppWorker1ThreadIndex;
        public final int productGraphVppWorker1Core;
        public int[] productGraphVppOwnerCores;
        public int[] productGraphVppOwnerThreadIndexes;
        public final int productGraphEnabled;
        public final int productGraphAccepting;
        public final int productGraphWorkerLayoutReady;
        public final long policyRequestedRevision;
        public final long policyActiveRevision;
        public final long policyGeneration;
        public final long policySnapshotHash;
        public final long policyWorker0Revision;
        public final long policyWorker1Revision;
        public final boolean policySnapshotEmpty;
        public final boolean policyDefaultPass;
        public final int policyGateClaimCount;
        public final int policyL4RuleCount;
        public final int policyLastApplyStatusCode;
        public final boolean policyMixedRevision;
        public final boolean policyArtifactMatch;
        public final boolean policyGenerationMatch;
        public final String policySnapshotIdentity;
        public final long policyDropRecords;
        public final long policyL4MatchRecords;

        /* Legacy status metadata aliases retained for existing callers. */
        public final int controlAbiVersion;
        public final int transportCode;
        public final int vppRetval;
        public final String program;
        public final String version;
        public final String buildDate;
        public final String buildDirectory;

        public Status(int abiVersion, int apiVersion, int code, int legacyVppRetval,
                      long generation, boolean coreReady, boolean adapterAvailable,
                      boolean protectionRunning, boolean pluginLoaded,
                      boolean vapiHandleLive, boolean generationLive,
                      String artifactId, String apiIdentity, String vppRevision,
                      String errorDetail, String program, String version) {
            this(abiVersion, apiVersion, code, legacyVppRetval, generation,
                    coreReady, adapterAvailable, protectionRunning, pluginLoaded,
                    vapiHandleLive, generationLive, artifactId, apiIdentity,
                    vppRevision, errorDetail, program, version,
                    0L, 0, 0, -1, -1, -1, -1, -1, -1,
                    null, null, 0, 0, 0,
                    0L, 0L, 0L, 0L, 0L, 0L,
                    false, false, 0, 0, 0, false, false, false, "",
                    0L, 0L);
        }

        public Status(int abiVersion, int apiVersion, int code, int legacyVppRetval,
                      long generation, boolean coreReady, boolean adapterAvailable,
                      boolean protectionRunning, boolean pluginLoaded,
                      boolean vapiHandleLive, boolean generationLive,
                      String artifactId, String apiIdentity, String vppRevision,
                      String errorDetail, String program, String version,
                      long vpnTunFdAttached,
                      int productGraphWorkerCount, int productGraphVppWorkerCount,
                      int productGraphTunIoWorkerIndex, int productGraphVppMainCore,
                      int productGraphVppWorker0ThreadIndex, int productGraphVppWorker0Core,
                      int productGraphVppWorker1ThreadIndex, int productGraphVppWorker1Core,
                      int[] productGraphVppOwnerCores, int[] productGraphVppOwnerThreadIndexes,
                      int productGraphEnabled, int productGraphAccepting,
                      int productGraphWorkerLayoutReady,
                      long policyRequestedRevision, long policyActiveRevision,
                      long policyGeneration, long policySnapshotHash,
                      long policyWorker0Revision, long policyWorker1Revision,
                      boolean policySnapshotEmpty, boolean policyDefaultPass,
                      int policyGateClaimCount, int policyL4RuleCount,
                      int policyLastApplyStatusCode,
                      boolean policyMixedRevision, boolean policyArtifactMatch,
                      boolean policyGenerationMatch,
                      String policySnapshotIdentity,
                      long policyDropRecords, long policyL4MatchRecords) {
            this.abiVersion = abiVersion;
            this.apiVersion = apiVersion;
            this.code = code;
            this.generation = generation;
            this.coreReady = coreReady;
            this.adapterAvailable = adapterAvailable;
            this.protectionRunning = protectionRunning;
            this.pluginLoaded = pluginLoaded;
            this.vapiHandleLive = vapiHandleLive;
            this.generationLive = generationLive;
            this.artifactId = bounded(artifactId);
            this.apiIdentity = bounded(apiIdentity);
            this.vppRevision = bounded(vppRevision);
            this.errorDetail = bounded(errorDetail);
            this.vpnTunFdAttached = vpnTunFdAttached;
            this.productGraphWorkerCount = productGraphWorkerCount;
            this.productGraphVppWorkerCount = productGraphVppWorkerCount;
            this.productGraphTunIoWorkerIndex = productGraphTunIoWorkerIndex;
            this.productGraphVppMainCore = productGraphVppMainCore;
            this.productGraphVppWorker0ThreadIndex = productGraphVppWorker0ThreadIndex;
            this.productGraphVppWorker0Core = productGraphVppWorker0Core;
            this.productGraphVppWorker1ThreadIndex = productGraphVppWorker1ThreadIndex;
            this.productGraphVppWorker1Core = productGraphVppWorker1Core;
            this.productGraphVppOwnerCores = productGraphVppOwnerCores != null
                    ? productGraphVppOwnerCores.clone()
                    : defaultOwnerArray(productGraphWorkerCount,
                            productGraphVppWorker0Core, productGraphVppWorker1Core);
            this.productGraphVppOwnerThreadIndexes = productGraphVppOwnerThreadIndexes != null
                    ? productGraphVppOwnerThreadIndexes.clone()
                    : defaultOwnerArray(productGraphWorkerCount,
                            productGraphVppWorker0ThreadIndex, productGraphVppWorker1ThreadIndex);
            this.productGraphEnabled = productGraphEnabled;
            this.productGraphAccepting = productGraphAccepting;
            this.productGraphWorkerLayoutReady = productGraphWorkerLayoutReady;
            this.policyRequestedRevision = policyRequestedRevision;
            this.policyActiveRevision = policyActiveRevision;
            this.policyGeneration = policyGeneration;
            this.policySnapshotHash = policySnapshotHash;
            this.policyWorker0Revision = policyWorker0Revision;
            this.policyWorker1Revision = policyWorker1Revision;
            this.policySnapshotEmpty = policySnapshotEmpty;
            this.policyDefaultPass = policyDefaultPass;
            this.policyGateClaimCount = policyGateClaimCount;
            this.policyL4RuleCount = policyL4RuleCount;
            this.policyLastApplyStatusCode = policyLastApplyStatusCode;
            this.policyMixedRevision = policyMixedRevision;
            this.policyArtifactMatch = policyArtifactMatch;
            this.policyGenerationMatch = policyGenerationMatch;
            this.policySnapshotIdentity = bounded(policySnapshotIdentity);
            this.policyDropRecords = policyDropRecords;
            this.policyL4MatchRecords = policyL4MatchRecords;
            this.controlAbiVersion = abiVersion;
            this.transportCode = code;
            this.vppRetval = legacyVppRetval;
            this.program = bounded(program);
            this.version = bounded(version);
            this.buildDate = "";
            this.buildDirectory = "";
        }

        /**
         * Source-compatible constructor for migration-only health tests.
         * Product JNI status is constructed from the fixed Product Core ABI.
         */
        public Status(int controlAbiVersion, int transportCode, int vppRetval,
                      String apiIdentity, String program, String version,
                      String buildDate, String buildDirectory) {
            this(controlAbiVersion, controlAbiVersion, transportCode, vppRetval, 0L,
                    false, false, false, false, false, false, "", apiIdentity,
                    version, "", program, version);
        }

        static Status unavailable() {
            return unavailable(-1L);
        }

        private static Status unavailable(long generation) {
            return new Status(-1, -1, -1, -1, generation, false, false, false,
                    false, false, false, "", "", "", "", "", "");
        }

        static Status adapterCloseFailure(Status previous, String detail) {
            return nativeFailure(previous, 11, detail); // Product DISCONNECT_FAILED tag.
        }

        private static Status nativeFailure(Status previous, int code, String detail) {
            Status base = previous == null ? unavailable() : previous;
            return new Status(
                    base.abiVersion, base.apiVersion, code, code, base.generation,
                    base.coreReady, base.adapterAvailable, base.protectionRunning,
                    base.pluginLoaded, base.vapiHandleLive, base.generationLive,
                    base.artifactId, base.apiIdentity, base.vppRevision, detail,
                    base.program, base.version,
                    base.vpnTunFdAttached,
                    base.productGraphWorkerCount, base.productGraphVppWorkerCount,
                    base.productGraphTunIoWorkerIndex, base.productGraphVppMainCore,
                    base.productGraphVppWorker0ThreadIndex, base.productGraphVppWorker0Core,
                    base.productGraphVppWorker1ThreadIndex, base.productGraphVppWorker1Core,
                    base.productGraphVppOwnerCores, base.productGraphVppOwnerThreadIndexes,
                    base.productGraphEnabled, base.productGraphAccepting,
                    base.productGraphWorkerLayoutReady,
                    base.policyRequestedRevision, base.policyActiveRevision,
                    base.policyGeneration, base.policySnapshotHash,
                    base.policyWorker0Revision, base.policyWorker1Revision,
                    base.policySnapshotEmpty, base.policyDefaultPass,
                    base.policyGateClaimCount, base.policyL4RuleCount,
                    base.policyLastApplyStatusCode,
                    base.policyMixedRevision, base.policyArtifactMatch,
                    base.policyGenerationMatch,
                    base.policySnapshotIdentity,
                    base.policyDropRecords, base.policyL4MatchRecords);
        }

        private static int[] defaultOwnerArray(int owners, int first, int second) {
            if (owners == 1) return new int[] {first};
            if (owners == 2) return new int[] {first, second};
            return new int[0];
        }

        private static String bounded(String value) {
            return BoundedText.value(value, RuntimeSnapshot.MAX_TEXT_LENGTH);
        }
    }
}
