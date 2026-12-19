package com.sakamoto.snort.androidruntime;

import com.sakamoto.snort.androidruntime.support.ShellArguments;

import java.io.File;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

import static com.sakamoto.snort.androidruntime.RootNfqueueFirewallController.runRootCommand;

/** Attests an Android generation against its staged VPP identity and waits for committed policy. */
final class ProductCoreReadiness {

    private static final int HEALTH_ATTEMPTS = 80;
    private static final long HEALTH_RETRY_MILLIS = 250L;
    private final Consumer<String> log;
    private VppProcessSupervisor.Payload payload;
    private String connectFailureCode = "";
    private String connectFailureMessage = "";

    ProductCoreReadiness(Consumer<String> log) {
        this.log = log;
    }

    void setPayload(VppProcessSupervisor.Payload payload) { this.payload = payload; }
    String connectFailureCode() { return connectFailureCode; }
    String connectFailureMessage() { return connectFailureMessage; }

    String validateManagement(long generation, RuntimeControlNative.Status status) {
        return ProductCoreLifecycle.validateManagement(generation, payload.artifactId,
                payload.apiIdentity, payload.vppRevision, payload.abiVersion, payload.apiVersion, status);
    }

    String validateRunning(long generation, RuntimeControlNative.Status status, boolean captureExpected) {
        return ProductCoreLifecycle.validate(generation, payload.artifactId, payload.apiIdentity,
                payload.vppRevision, payload.abiVersion, payload.apiVersion, status, captureExpected);
    }

    RuntimeControlNative.Session connect(File socket, Process process, ProductPacketAdapterContract adapter,
                                         long generation, BooleanSupplier stopRequested)
            throws InterruptedException {
        connectFailureCode = "";
        connectFailureMessage = "";
        RuntimeControlNative.Session session = null;
        for (int attempt = 0; attempt < HEALTH_ATTEMPTS; attempt++) {
            if (!ProductCoreLifecycle.canRetryConnection(
                    stopRequested.getAsBoolean(), process.isAlive(), attempt, HEALTH_ATTEMPTS)) {
                if (session != null) {
                    session.close();
                }
                return null;
            }
            if (session != null && session.isConnected()) {
                RuntimeControlNative.Status status = session.query();
                String validation;
                if (status != null && status.code != 0) {
                    validation = ProductCoreLifecycle.failureCode(status);
                } else {
                    validation = validateManagement(generation, status);
                }
                if (validation.isEmpty()) {
                    return session;
                }
                if (!validation.isEmpty()
                        && !"product_core_not_ready".equals(validation)) {
                    logValidationFailure(validation, status);
                    connectFailureCode = validation;
                    connectFailureMessage = status == null
                            ? validation : status.errorDetail;
                }
                if (!ProductCoreLifecycle.isRetryableStartupReadinessFailure(validation)
                        || !ProductCoreLifecycle.shouldKeepSessionForReadinessRetry(
                                validation, session.isConnected())) {
                    session.close();
                    session = null;
                    if (!ProductCoreLifecycle.isRetryableStartupReadinessFailure(validation)) {
                        return null;
                    }
                }
            } else if (socket.exists()) {
                if (adapter.requiresRootAuthorization) {
                    // The Root Product VPP owns socksvr creation. This is a
                    // bounded control-plane permission handoff only; packet
                    // ownership remains in the VPP-native Adapter.
                    runRootCommand("chmod 0666 " + ShellArguments.quote(socket.getPath()), 2L);
                }
                session = RuntimeControlNative.connect(socket.getPath(), generation);
                RuntimeControlNative.Status status = session.lastStatus();
                String validation;
                if (!session.isConnected() || (status != null && status.code != 0)) {
                    validation = ProductCoreLifecycle.failureCode(status);
                } else {
                    validation = validateManagement(generation, status);
                }
                if (session.isConnected() && validation.isEmpty()) {
                    return session;
                }
                boolean startupTransportRace = !session.isConnected()
                        && process.isAlive()
                        && ProductCoreLifecycle.isRetryableStartupTransportFailure(validation);
                if (!validation.isEmpty()
                        && !"product_core_not_ready".equals(validation)
                        && !startupTransportRace) {
                    logValidationFailure(validation, status);
                    connectFailureCode = validation;
                    connectFailureMessage = status == null
                            ? validation : status.errorDetail;
                }
                if (!ProductCoreLifecycle.isRetryableStartupReadinessFailure(validation)
                        && !startupTransportRace) {
                    session.close();
                    session = null;
                    return null;
                }
                if (!ProductCoreLifecycle.shouldKeepSessionForReadinessRetry(
                        validation, session.isConnected())) {
                    session.close();
                    session = null;
                }
            }
            Thread.sleep(HEALTH_RETRY_MILLIS);
        }
        if (session != null) {
            session.close();
        }
        return null;
    }

    /** Maximum active L4 rules permitted by VPP policy snapshot validation. */
    private static final int MAX_ACTIVE_RULES = 65536;

    /** A policy error is repairable; timeout/control/Adapter faults are not policy errors. */
    RuntimeControlNative.Status awaitInitialPolicy(RuntimeControlNative.Session session, Process process,
            RuntimeProfile profile, long generation, BiConsumer<String, String> failure,
            BiConsumer<RuntimeControlNative.Status, RuntimeControlNative.PolicyStartupState> repair) throws InterruptedException {
        RuntimeControlNative.Status lastStatus = null;
        RuntimeControlNative.PolicyStartupState lastConfig = null;
        for (int attempt = 0; attempt < HEALTH_ATTEMPTS; ++attempt) {
            if (process == null || !process.isAlive() || session == null || !session.isConnected()) {
                failure.accept("product_core_session_missing", "Management runtime is unavailable");
                return null;
            }
            RuntimeControlNative.Status status = session.query();
            lastStatus = status;
            String validation = validateManagement(generation, status);
            if (!validation.isEmpty()) {
                failure.accept(validation, "Management status validation failed");
                return null;
            }
            RuntimeControlNative.PolicyStartupState config = session.queryPolicyStartupState();
            lastConfig = config;
            if (config.transportCode != 0 || config.generation != generation) {
                failure.accept("product_core_query_failed", "Rule configuration query failed");
                return null;
            }
            if (config.activeRevision == 0 && (config.compileError != 0 || config.saveError != 0)) {
                repair.accept(status, config);
                return null;
            }
            ProductPacketAdapterContract adapter = ProductPacketAdapterContract.forProfile(profile);
            if (config.activeRevision != 0 && status.policyActiveRevision == config.activeRevision
                    && status.adapterAvailable == adapter.adapterReadyOnStart
                    && status.productGraphEnabled != 0) return status;
            Thread.sleep(HEALTH_RETRY_MILLIS);
        }
        if (lastStatus != null && lastConfig != null) {
            ProductPacketAdapterContract adapter = ProductPacketAdapterContract.forProfile(profile);
            log.accept("product_initial_policy_timeout generation=" + generation
                    + " configActiveRev=" + lastConfig.activeRevision
                    + " statusActiveRev=" + lastStatus.policyActiveRevision
                    + " adapterAvailable=" + lastStatus.adapterAvailable
                    + " expectedAdapter=" + adapter.adapterReadyOnStart
                    + " graphEnabled=" + lastStatus.productGraphEnabled
                    + " snapshotId=" + lastStatus.policySnapshotIdentity);
        }
        failure.accept("product_adapter_readiness_mismatch",
                "Policy or Adapter startup did not become ready");
        return null;
    }

    String validateRuntimePolicySnapshot(long generation, RuntimeControlNative.Status status) {
        // Validate the VPP publication identity, not a retired Java compiler's
        // TCP-only source shape. Rule conditions are VPP-owned and validated there.
        if (status == null || status.code != 0 || status.policyLastApplyStatusCode != 0)
            return "product_policy_apply_failed";
        if (status.policyGeneration != generation || !status.policyGenerationMatch)
            return "product_policy_generation_mismatch";
        if (status.policyActiveRevision == 0L
                || status.policyRequestedRevision != status.policyActiveRevision
                || status.policyWorker0Revision != status.policyActiveRevision
                || status.policyWorker1Revision != status.policyActiveRevision
                || status.policyMixedRevision)
            return "product_policy_revision_mismatch";
        if (!status.policyArtifactMatch || status.policySnapshotHash == 0L
                || status.policySnapshotIdentity == null
                || !status.policySnapshotIdentity.startsWith("skimg2/1/"))
            return "product_policy_snapshot_identity_mismatch";
        if (!status.policyDefaultPass || status.policyGateClaimCount != 0
                || status.policyL4RuleCount < 0 || status.policyL4RuleCount > MAX_ACTIVE_RULES
                || status.policySnapshotEmpty != (status.policyL4RuleCount == 0))
            return "product_policy_snapshot_unsupported";
        return "";
    }

    void logValidationFailure(String validation,
                                                       RuntimeControlNative.Status status) {
        if (status == null) {
            log.accept("product_core_validation_failed code=" + validation
                    + " status=null");
            return;
        }
        log.accept("product_core_validation_failed code=" + validation
                + " generation=" + status.generation
                + " adapterAvailable=" + status.adapterAvailable
                + " protectionRunning=" + status.protectionRunning
                + " graphWorkerCount=" + status.productGraphWorkerCount
                + " vppWorkerCount=" + status.productGraphVppWorkerCount
                + " workerLayoutReady=" + status.productGraphWorkerLayoutReady
                + " mainCore=" + status.productGraphVppMainCore
                + " worker0Core=" + status.productGraphVppWorker0Core
                + " worker1Core=" + status.productGraphVppWorker1Core
                + " graphEnabled=" + status.productGraphEnabled
                + " graphAccepting=" + status.productGraphAccepting);
    }
}
