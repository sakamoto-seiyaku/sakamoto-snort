import com.sakamoto.snort.androidruntime.RuntimeControlProtocol;
import com.sakamoto.snort.androidruntime.RuntimeControlRequest;
import com.sakamoto.snort.androidruntime.RuntimeControlOrdering;
import com.sakamoto.snort.androidruntime.RuntimeControlNative;
import com.sakamoto.snort.androidruntime.RuntimeProfile;
import com.sakamoto.snort.androidruntime.RuntimeProfileInitializationPlan;
import com.sakamoto.snort.androidruntime.RuntimeRecoveryPolicy;
import com.sakamoto.snort.androidruntime.RuntimeOwnershipReconciliation;
import com.sakamoto.snort.androidruntime.RuntimeSnapshot;
import com.sakamoto.snort.androidruntime.RuntimeStateStore;
import com.sakamoto.snort.androidruntime.VppHealthHandshake;
import com.sakamoto.snort.androidruntime.ApplicationSubjectId;
import com.sakamoto.snort.androidruntime.ApplicationProtocolCatalog;
import com.sakamoto.snort.androidruntime.ApplicationCatalogEntry;
import com.sakamoto.snort.androidruntime.NetworkContextId;
import com.sakamoto.snort.androidruntime.ProductPacketAdapterContract;
import com.sakamoto.snort.androidruntime.ProductCoreLifecycle;
import com.sakamoto.snort.androidruntime.ProductCoreOwner;
import com.sakamoto.snort.androidruntime.CapabilitySet;
import com.sakamoto.snort.androidruntime.HealthIssue;
import com.sakamoto.snort.androidruntime.RuntimeSummary;
import com.sakamoto.snort.androidruntime.ReleaseDiagnosticsExport;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.io.IOException;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Public-seam tests for the production Android runtime incubator. */
public final class AndroidRuntimeContractTest {
    public static void main(String[] args) throws Exception {
        java.util.Properties manifest = new java.util.Properties();
        try (java.io.InputStream input = Files.newInputStream(java.nio.file.Paths.get(args[0]))) {
            manifest.load(input);
        }
        check(Integer.parseInt(manifest.getProperty("product.abi.version"))
                        == RuntimeControlNative.PRODUCT_ABI_VERSION,
                "normal RuntimeService manifest gate accepts the shipped Product ABI");
        requestRoundTripIsVersionedAndProfileAware();
        productMutationRequestsAreVersionedServiceRequests();
        profilePreferenceControlsWaitForReadback(java.nio.file.Paths.get(args[1]));
        queuedProfilePreferenceRequestsReceiveFailureOnDestroy(java.nio.file.Paths.get(args[1]));
        lifecycleRequestOrderingRejectsDelayedStarts();
        runtimeProfileInitializationPlanIsExplicitAndRecoverable();
        profileDoesNotExposeAdapterArtifacts();
        productPacketAdapterContractIsExplicit();
        snapshotRoundTripPreservesBoundedHealthAndError();
        runtimeRecoveryPolicyIsBoundedAndActionable();
        runtimeStateWriterCanInjectPersistenceFailure();
        persistenceFailureGateIsFailClosedUntilSafeRecovery();
        durableProjectionReadResultIsExplicit();
        durableOwnershipDecisionFailsClosed();
        globalOwnershipDecisionRequiresOneProjectionConsistentOwner();
        pidlessLiveOwnerIsAdoptable();
        ownershipCleanupDecisionFailsClosed();
        residueOwnershipAuditRetryIsNarrow();
        cleanStopDecisionRequiresGlobalProof();
        ownershipInspectionKeepsIdentityInThePublicSeam();
        pidIdentityUsesPrivilegedProcContext();
        rootProbeUsesPrivilegedContextAndFailsClosed();
        ownershipInspectionBlocksLiveUnreadableEnvironment();
        ownershipScanRechecksProcAfterReadRaces();
        ownershipScanIsValidShell();
        ownershipScanBlocksMatchingIdentityOnMismatchedExecutable();
        ownershipInspectionRejectsSameProfileMultiplicity();
        recordedPidRequiresAnExhaustiveSoleOwnerScan();
        launchShellTransitionFailsClosedUntilStableVpp();
        transientOwnershipAuditRetriesOnlyForActiveRuntime();
        stoppedSnapshotRetainsRecentFailure();
        coreHealthDoesNotClaimAdapterReadiness();
        nativeCoreHandshakeRequiresGeneratedIdentity();
        productCoreNativeStatusFieldOrderIsStable();
        productCoreLifecycleRequiresTheExactLiveGeneration();
        productCoreIdentityValidatorFailsClosed();
        productCoreNativeFailureCodesRemainVisible();
        productCoreFailureRetryPolicyIsNarrow();
        productCoreOwnerDecisionIsFailClosed();
        applicationSubjectIdentityIsCompleteUidOnly();
        applicationProtocolCatalogOwnsStablePolicyIdentity();
        releaseDiagnosticsExportIsDesensitizedAndFeedbackReady();
        runtimeHealthAndCatalogExposeStableUserFacingSeams();
        System.out.println("android runtime contract: PASS");
    }

    private static void profilePreferenceControlsWaitForReadback(Path sources) throws IOException {
        String activity = new String(Files.readAllBytes(sources.resolve("DebugControlActivity.java")),
                StandardCharsets.UTF_8);
        String ui = sourceSection(activity, "private View buildUi()", "LinearLayout ruleButtons");
        check(ui.contains("updateProfileControls();") && !ui.contains("backend.query(this).profile")
                        && ui.contains("if (profileControlsReady() && selected != displayedSelection)"),
                "new UI gates the spinner and Start without using the runtime snapshot");
        String controls = sourceSection(activity, "private boolean profileControlsReady()",
                "private boolean ensureVpnPreparedForStart()");
        check(controls.contains("return profilePreferenceReady && !profileSavePending;")
                        && controls.contains("profileSpinner.setEnabled(enabled);")
                        && controls.contains("startButton.setEnabled(enabled);")
                        && controls.contains("profilePreferenceReady = false;")
                        && controls.contains("Tap Refresh to retry."),
                "a failed initial read keeps both controls gated and exposes retry");
        check(activity.contains("if (profileControlsReady()) startProfile(displayedSelection,"),
                "Start uses the verified profile even when invoked outside the button");

        String resume = sourceSection(activity, "protected void onResume()", "protected void onPause()");
        String request = sourceSection(activity, "private void requestProductProfile(",
                "private boolean profileControlsReady()");
        int saveGuard = request.indexOf("if (profileSavePending) return;");
        check(resume.contains("requestProductProfile(null)") && saveGuard >= 0
                        && saveGuard < request.indexOf("++profileRequestSequence")
                        && request.contains("profileSavePending = true;")
                        && request.contains("sequence != profileRequestSequence")
                        && request.contains("profileSavePending = false;")
                        && request.contains("setProfileSpinnerSelection(selected);")
                        && request.contains("profilePreferenceReady = true;")
                        && request.contains("values.getString(RuntimeControlProtocol.EXTRA_PROFILE_ERROR)"),
                "resume cannot invalidate a save receipt, and readback and errors reach the UI");
    }

    private static void queuedProfilePreferenceRequestsReceiveFailureOnDestroy(Path sources)
            throws IOException {
        String service = new String(Files.readAllBytes(sources.resolve("RuntimeService.java")),
                StandardCharsets.UTF_8);
        String dispatch = sourceSection(service, "final boolean selectingProfile",
                "if (ACTION_PRODUCT_SET_NETWORK_GATE");
        check(dispatch.contains("ACTION_PRODUCT_PROFILE_QUERY.equals(action)")
                        && dispatch.contains("new ProductProfileRequest(profile, reply, startId)")
                        && dispatch.contains("enqueueLifecycle(request)"),
                "preference reads and writes enqueue cancellable work with their result receiver");
        String destroy = sourceSection(service, "public void onDestroy()",
                "private boolean isCurrentServiceInstance()");
        check(destroy.contains("getQueue().drainTo(discarded)")
                        && destroy.contains("((ProductProfileRequest) task).cancel();")
                        && !destroy.contains("getQueue().clear()"),
                "destruction drains the queue and completes discarded preference work");
        String request = sourceSection(service, "private final class ProductProfileRequest",
                "private void handleProductProfile(");
        check(request.contains("replyProductProfile(reply, null, productProfileFailureCode(profile))")
                        && request.contains("if (destroying)")
                        && request.contains("\"product_profile_read_failed\"")
                        && request.contains("\"product_state_persistence_failed\"")
                        && service.contains("Activity.RESULT_OK : Activity.RESULT_CANCELED"),
                "queued operations report read or persistence failure without running after destruction");
    }

    private static String sourceSection(String source, String from, String to) {
        int begin = source.indexOf(from);
        int end = source.indexOf(to, begin + 1);
        check(begin >= 0 && end > begin, "missing source section: " + from);
        return source.substring(begin, end);
    }

    private static void requestRoundTripIsVersionedAndProfileAware() {
        RuntimeControlRequest start = RuntimeControlRequest.start(RuntimeProfile.VPN);
        check(start.protocolVersion == RuntimeControlProtocol.VERSION,
                "start request uses the current protocol version");
        check(RuntimeControlRequest.Action.START == start.action,
                "start action is preserved");
        check(RuntimeProfile.VPN == start.profile, "VPN profile is preserved");
        RuntimeControlRequest restored = RuntimeControlRequest.decode(start.encode());
        check(start.equals(restored), "request wire round-trips");

        RuntimeControlRequest query = RuntimeControlRequest.decode(
                RuntimeControlRequest.query().encode());
        check(RuntimeControlRequest.Action.QUERY == query.action,
                "query is a first-class public action");
        check(query.profile == null, "query does not select a profile");
        check(RuntimeControlRequest.STOP.equals(
                RuntimeControlRequest.stop().encode().get("action")),
                "stop action has a stable wire name");
        RuntimeControlRequest pause = RuntimeControlRequest.decode(
                RuntimeControlRequest.pauseProtection("pause-request").encode());
        check(pause.action == RuntimeControlRequest.Action.PROTECTION_PAUSE
                        && RuntimeControlRequest.PROTECTION_PAUSE.equals(
                        pause.encode().get("action")),
                "Protection Pause is a stable explicit user action");
        RuntimeControlRequest resume = RuntimeControlRequest.decode(
                RuntimeControlRequest.resumeProtection("resume-request").encode());
        check(resume.action == RuntimeControlRequest.Action.PROTECTION_RESUME
                        && resume.profile == null,
                "Protection Resume restarts the retained selected profile");
    }

    private static void productMutationRequestsAreVersionedServiceRequests() {
        RuntimeControlRequest profileQuery = RuntimeControlRequest.queryProductProfile();
        check(profileQuery.action == RuntimeControlRequest.Action.PRODUCT_PROFILE_QUERY
                        && profileQuery.profile == null
                        && profileQuery.equals(RuntimeControlRequest.decode(profileQuery.encode())),
                "selected profile readback is a distinct, versioned service request");
        RuntimeControlRequest profile = RuntimeControlRequest.decode(
                RuntimeControlRequest.selectProductProfile(RuntimeProfile.VPN,
                        "product-profile-request").encode());
        check(profile.protocolVersion == RuntimeControlProtocol.VERSION,
                "product profile mutation carries the current protocol version");
        check(profile.action == RuntimeControlRequest.Action.PRODUCT_PROFILE_SELECT,
                "product profile mutation has a stable service action");
        check(profile.profile == RuntimeProfile.VPN,
                "product profile mutation preserves the selected profile");
        check(profile.applicationSubjectId == null,
                "product profile mutation does not carry an app binding subject");

        ApplicationSubjectId subject = ApplicationSubjectId.fromUid(1010001);
        RuntimeControlRequest gate = RuntimeControlRequest.decode(
                RuntimeControlRequest.setNetworkGate(subject,
                        NetworkContextId.MOBILE,
                        true, "gate-request").encode());
        check(gate.action == RuntimeControlRequest.Action.PRODUCT_SET_NETWORK_GATE,
                "product Network Gate mutation is a first-class service request");
        check(subject.equals(gate.applicationSubjectId),
                "product Network Gate mutation preserves the complete UID subject");
        check(NetworkContextId.WIFI.wireId == 1 && NetworkContextId.MOBILE.wireId == 2
                        && NetworkContextId.VPN.wireId == 3,
                "network scope IDs match the VPP rule configuration");
        check(gate.networkContext == NetworkContextId.MOBILE,
                "product Network Gate mutation preserves typed NetworkContextId");
        check(gate.networkGateBlocked,
                "product Network Gate mutation preserves blocked/open action");
        check(gate.profile == null,
                "product Network Gate mutation does not carry a runtime profile");
        check(RuntimeControlProtocol.ACTION_PRODUCT_SET_NETWORK_GATE.equals(
                        RuntimeControlRequest.PRODUCT_SET_NETWORK_GATE),
                "product Network Gate action has a stable protocol name");
        expectIllegalArgument("product profile select requires profile",
                () -> RuntimeControlRequest.decode(map("protocolVersion",
                        Integer.toString(RuntimeControlProtocol.VERSION),
                        "requestId", "bad-profile",
                        "action", RuntimeControlProtocol.ACTION_PRODUCT_PROFILE_SELECT)));
        expectIllegalArgument("Network Gate without context is rejected",
                () -> RuntimeControlRequest.decode(map("protocolVersion",
                        Integer.toString(RuntimeControlProtocol.VERSION),
                        "requestId", "bad-gate",
                        "action", RuntimeControlProtocol.ACTION_PRODUCT_SET_NETWORK_GATE,
                        "applicationSubjectId", subject.encode())));
    }

    private static void lifecycleRequestOrderingRejectsDelayedStarts() {
        RuntimeControlOrdering ordering = new RuntimeControlOrdering();
        check(ordering.observe(100L, 1) == RuntimeControlOrdering.Decision.ACCEPT,
                "first stamped lifecycle request is accepted");
        check(ordering.observe(200L, 2) == RuntimeControlOrdering.Decision.ACCEPT,
                "newer lifecycle request is accepted");
        check(ordering.observe(150L, 3) == RuntimeControlOrdering.Decision.STALE,
                "delayed older START is rejected after a newer STOP");
        check(ordering.latestRequestTimeMillis() == 200L,
                "stale request cannot replace latest lifecycle timestamp");
        check(ordering.observe(0L, 4) == RuntimeControlOrdering.Decision.STALE,
                "unstamped delayed request fails closed after stamped control");

        RuntimeControlOrdering sameMillisecond = new RuntimeControlOrdering();
        check(sameMillisecond.observe(500L, 8) == RuntimeControlOrdering.Decision.ACCEPT,
                "same-millisecond request baseline is accepted");
        check(sameMillisecond.observe(500L, 7) == RuntimeControlOrdering.Decision.STALE,
                "older start ID breaks same-millisecond ties as stale");
        check(sameMillisecond.observe(500L, 9) == RuntimeControlOrdering.Decision.ACCEPT,
                "newer start ID wins same-millisecond tie");
    }

    private static void runtimeProfileInitializationPlanIsExplicitAndRecoverable() {
        RuntimeProfileInitializationPlan.Inputs initial =
                new RuntimeProfileInitializationPlan.Inputs(
                        true, false, true, false, false, false, null);
        RuntimeProfileInitializationPlan first =
                RuntimeProfileInitializationPlan.from(initial);
        check(first.recommendedProfile == RuntimeProfile.ROOT,
                "Root capability is recommended when present");
        check(first.currentStep
                        == RuntimeProfileInitializationPlan.Step.PROFILE_CONFIRMATION,
                "recommendation still requires explicit profile confirmation");
        check(first.requiresUserConfirmation,
                "recommended profile is not silently selected");
        check(!first.shouldAutoAuthorize && !first.shouldAutoStart
                        && !first.shouldAutoSwitchProfile,
                "initialization plan never grants permissions, starts, or switches runtime");
        check(first.impact.contains("same saved rule configuration"),
                "profile confirmation explains policy preservation");

        RuntimeProfileInitializationPlan notification =
                RuntimeProfileInitializationPlan.from(initial.withSelectedProfile(
                        RuntimeProfile.ROOT));
        check(notification.currentStep
                        == RuntimeProfileInitializationPlan.Step.VISIBLE_NOTIFICATION,
                "visible notification is a gate before profile authorization and launch");

        RuntimeProfileInitializationPlan authorization =
                RuntimeProfileInitializationPlan.from(initial
                        .withSelectedProfile(RuntimeProfile.ROOT)
                        .withNotificationReady(true));
        check(authorization.currentStep
                        == RuntimeProfileInitializationPlan.Step.PROFILE_AUTHORIZATION,
                "Root authorization is a distinct current step");
        check(authorization.currentAction.contains("KernelSU"),
                "Root authorization action is concrete");

        RuntimeProfileInitializationPlan readiness =
                RuntimeProfileInitializationPlan.from(initial
                        .withSelectedProfile(RuntimeProfile.ROOT)
                        .withNotificationReady(true)
                        .withAuthorization(true, false));
        check(readiness.currentStep
                        == RuntimeProfileInitializationPlan.Step.RUNTIME_READINESS,
                "runtime readiness is verified after notification and authorization");
        check(readiness.impact.contains("IPv4/IPv6"),
                "readiness step covers dual-stack packet runtime");

        RuntimeProfileInitializationPlan ready =
                RuntimeProfileInitializationPlan.from(initial
                        .withSelectedProfile(RuntimeProfile.ROOT)
                        .withNotificationReady(true)
                        .withAuthorization(true, false)
                        .withRuntimeReady(true));
        check(ready.currentStep == RuntimeProfileInitializationPlan.Step.READY,
                "successful readiness completes initialization");

        RuntimeProfileInitializationPlan vpnFallback =
                RuntimeProfileInitializationPlan.from(new RuntimeProfileInitializationPlan.Inputs(
                        false, false, true, false, false, false, null));
        check(vpnFallback.recommendedProfile == RuntimeProfile.VPN,
                "VPN is recommended when Root capability is unavailable");
    }

    private static void snapshotRoundTripPreservesBoundedHealthAndError() throws Exception {
        Path files = Files.createTempDirectory("sakamoto-67-runtime");
        RuntimeSnapshot running = RuntimeSnapshot.running(
                RuntimeProfile.ROOT, "vpp-runtime-health/v1", "v26.02-release",
                "arm64-v8a", "artifact-sha256:abc", "ok", 42L);
        RuntimeStateStore.write(files.toFile(), running);
        RuntimeSnapshot restored = RuntimeStateStore.read(files.toFile());
        check(restored.state.equals(RuntimeSnapshot.STATE_RUNNING), "running state round-trips");
        check(restored.profile == RuntimeProfile.ROOT, "root profile round-trips");
        check(RuntimeSnapshot.ADAPTER_ROOT_NFQUEUE.equals(restored.adapterReadiness),
                "running root adapter readiness round-trips");
        check("ok".equals(restored.coreHealth), "core health round-trips separately");
        check(restored.pid == 42L, "owner pid round-trips");

        RuntimeSnapshot product = RuntimeSnapshot.runningProduct(
                RuntimeProfile.ROOT, "vpp-runtime-health/v1", "v26.02-release",
                "artifact-sha256:def", "arm64-v8a",
                RuntimeSnapshot.ADAPTER_ROOT_NFQUEUE, true, 43L, 8L);
        RuntimeStateStore.write(files.toFile(), product);
        RuntimeSnapshot restoredProduct = RuntimeStateStore.read(files.toFile());
        check(restoredProduct.protectionRunning,
                "product protection running state round-trips");
        check(RuntimeSnapshot.ADAPTER_ROOT_NFQUEUE.equals(restoredProduct.adapterReadiness),
                "product adapter readiness round-trips without inference");

        RuntimeSnapshot failure = RuntimeSnapshot.error(
                RuntimeProfile.VPN, "vpp-runtime-health/v1", "v26.02-release",
                "arm64-v8a", "artifact-sha256:abc", "cleanup_failed",
                "socket residue remains", true, 77L);
        RuntimeStateStore.write(files.toFile(), failure);
        RuntimeSnapshot restoredFailure = RuntimeStateStore.read(files.toFile());
        check(restoredFailure.isActive(), "active uncertainty survives an error state");
        check(restoredFailure.errorCode.equals("cleanup_failed"), "error code round-trips");
        check(restoredFailure.errorMessage.length() <= RuntimeSnapshot.MAX_TEXT_LENGTH,
                "error message is bounded");

        RuntimeSnapshot paused = RuntimeSnapshot.paused(RuntimeProfile.ROOT, 7L);
        RuntimeStateStore.write(files.toFile(), paused);
        RuntimeSnapshot restoredPaused = RuntimeStateStore.read(files.toFile());
        check(RuntimeSnapshot.STATE_STOPPED.equals(restoredPaused.state)
                        && RuntimeSnapshot.ERROR_USER_PAUSE.equals(restoredPaused.errorCode)
                        && !restoredPaused.mayBeActive,
                "user pause is distinguishable from ordinary runtime down");
        check(restoredPaused.displayText().contains("paused by user"),
                "user pause renders as product status instead of runtime failure");
    }

    private static void runtimeRecoveryPolicyIsBoundedAndActionable() {
        RuntimeRecoveryPolicy policy = new RuntimeRecoveryPolicy();
        RuntimeRecoveryPolicy.Decision vpnFirst =
                policy.afterVpnFlowStackFailure(0, "unexpected_exit");
        check(vpnFirst.shouldRestart && vpnFirst.attempt == 1
                        && vpnFirst.nextFailureCount == 1 && vpnFirst.backoffMillis == 1000L,
                "VPN Flow Stack has exactly one bounded fresh-generation restart");
        RuntimeRecoveryPolicy.Decision vpnSecond =
                policy.afterVpnFlowStackFailure(vpnFirst.nextFailureCount, "runtime_start_failed");
        check(!vpnSecond.shouldRestart && vpnSecond.requiresUserIntervention
                        && vpnSecond.backoffMillis == 0L
                        && vpnSecond.message.contains("protection stopped"),
                "VPN second failure withdraws protection without another retry");
        check(!policy.afterVpnFlowStackFailure(100, "unexpected_exit").shouldRestart,
                "VPN exhausted budget cannot wrap into another retry");
        check(policy.vpnFlowStackRecoverable("vpn_socket_broker_failed")
                        && policy.vpnFlowStackRecoverable("product_core_not_ready")
                        && policy.vpnFlowStackRecoverable("product_core_connect_failed")
                        && policy.vpnFlowStackRecoverable("product_core_query_failed")
                        && policy.vpnFlowStackRecoverable("product_core_disconnected")
                        && policy.vpnFlowStackRecoverable("product_core_stale_handle")
                        && !policy.vpnFlowStackRecoverable("product_core_protocol_mismatch")
                        && !policy.vpnFlowStackRecoverable("vpn_authorization_revoked")
                        && !policy.vpnFlowStackRecoverable("cleanup_failed")
                        && !policy.vpnFlowStackRecoverable("runtime_state_persistence_unavailable")
                        && !policy.vpnFlowStackRecoverable("root_authorization_required"),
                "VPN retry never overrides cleanup, persistence or authorization failures");
        RuntimeRecoveryPolicy.Decision first =
                policy.afterFailure(0, "unexpected_exit");
        check(first.shouldRestart && first.attempt == 1 && first.backoffMillis == 1000L,
                "automatic recovery first retry uses fixed bounded backoff");
        RuntimeRecoveryPolicy.Decision third =
                policy.afterFailure(2, "health_handshake_failed");
        check(third.shouldRestart && third.attempt == 3 && third.backoffMillis == 15000L,
                "automatic recovery caps retry attempts with fixed final backoff");
        RuntimeRecoveryPolicy.Decision exhausted =
                policy.afterFailure(3, "runtime_start_failed");
        check(!exhausted.shouldRestart && exhausted.requiresUserIntervention
                        && "runtime_recovery_intervention_required".equals(
                        exhausted.statusCode),
                "repeated runtime failures stop automatic restart and request intervention");
        check(!policy.recoverable("root_authorization_required"),
                "permission failures are surfaced to the user instead of auto-restarted");
        check(!policy.vpnFlowStackRecoverable("rule_configuration_not_active")
                        && !policy.recoverable("rule_configuration_not_active")
                        && !policy.vpnFlowStackRecoverable("capture_not_started"),
                "saved configuration errors and pending capture do not trigger crash recovery");
    }

    private static void runtimeStateWriterCanInjectPersistenceFailure() throws Exception {
        Path files = Files.createTempDirectory("sakamoto-67-runtime-writer");
        RuntimeSnapshot snapshot = RuntimeSnapshot.stopped();
        final boolean[] invoked = {false};
        RuntimeStateStore.Writer writer = (root, value) -> {
            invoked[0] = root.equals(files.toFile()) && value == snapshot;
            throw new IOException("injected persistence failure");
        };
        try {
            writer.write(files.toFile(), snapshot);
            throw new AssertionError("injected writer must fail");
        } catch (IOException expected) {
            check(invoked[0], "writer seam receives the target and snapshot");
        }
    }

    private static void persistenceFailureGateIsFailClosedUntilSafeRecovery() throws Exception {
        Path files = Files.createTempDirectory("sakamoto-67-runtime-persistence-gate");
        RuntimeSnapshot initial = RuntimeSnapshot.stopped();
        final boolean[] failWrites = {true};
        RuntimeStateStore.Writer writer = (root, value) -> {
            if (failWrites[0]) {
                throw new IOException("injected persistence failure");
            }
            RuntimeStateStore.write(root, value);
        };
        RuntimeStateStore.PersistenceGate gate =
                new RuntimeStateStore.PersistenceGate(writer, initial);

        RuntimeStateStore.PersistenceGate.Result prelaunch = gate.publish(
                files.toFile(), RuntimeSnapshot.starting(RuntimeProfile.ROOT,
                        "protocol", "version", "artifact", 1L), false);
        check(!prelaunch.persisted, "pre-launch projection failure is reported");
        check(!prelaunch.launchAllowed, "pre-launch projection failure blocks launch");
        check(!prelaunch.cleanupRequired, "pre-launch failure has no owner to clean");
        check(gate.isPersistenceUnavailable(), "projection failure latches unavailable state");
        check("runtime_state_persistence_unavailable".equals(gate.snapshot().errorCode),
                "projection failure exposes a bounded local error snapshot");

        failWrites[0] = false;
        RuntimeStateStore.PersistenceGate.Result ordinary = gate.publish(
                files.toFile(), RuntimeSnapshot.stopped(RuntimeProfile.ROOT, 1L), false);
        check(ordinary.persisted, "an ordinary write can recover the filesystem boundary");
        check(gate.isPersistenceUnavailable(),
                "ordinary write success does not clear the failure latch");

        RuntimeStateStore.PersistenceGate.Result blockedStart = gate.publish(
                files.toFile(), RuntimeSnapshot.starting(RuntimeProfile.ROOT,
                        "protocol", "version", "artifact", 2L), false);
        check(!blockedStart.launchAllowed,
                "a new START remains blocked while recovery is not explicit");

        failWrites[0] = true;
        RuntimeStateStore.PersistenceGate.Result postlaunch = gate.publish(
                files.toFile(), RuntimeSnapshot.running(RuntimeProfile.ROOT,
                        "protocol", "version", "artifact", "abi", "ok", 77L, 2L), true);
        check(!postlaunch.persisted, "post-launch projection failure is reported");
        check(postlaunch.cleanupRequired,
                "post-launch projection failure requires bounded owner cleanup");
        check(gate.snapshot().mayBeActive,
                "post-launch persistence failure retains active uncertainty");

        RuntimeStateStore.PersistenceGate.Result stop = gate.publish(
                files.toFile(), RuntimeSnapshot.stopping(gate.snapshot()), true);
        check(stop.cleanupAllowed,
                "STOP cleanup remains allowed while persistence is unavailable");

        RuntimeStateStore.PersistenceGate.Result unsafeRecovery = gate.recover(
                files.toFile(), false);
        check(!unsafeRecovery.recovered,
                "recovery cannot clear persistence failure before ownership audit");
        failWrites[0] = false;
        RuntimeStateStore.PersistenceGate.Result recovery = gate.recover(files.toFile(), true);
        check(recovery.recovered, "safe ownership audit plus probe clears the latch");
        check(!gate.isPersistenceUnavailable(), "explicit durable recovery clears the latch");
        check(gate.publish(files.toFile(), RuntimeSnapshot.starting(RuntimeProfile.ROOT,
                "protocol", "version", "artifact", 3L), false).launchAllowed,
                "a later START is allowed after explicit durable recovery");
    }

    private static void durableProjectionReadResultIsExplicit() throws Exception {
        Path missing = Files.createTempDirectory("sakamoto-67-runtime-missing");
        RuntimeStateStore.ReadResult absent = RuntimeStateStore.readResult(missing.toFile());
        check(!absent.present, "missing projection is reported as absent");
        check(absent.valid, "missing projection is not a parse failure");
        check(RuntimeSnapshot.STATE_STOPPED.equals(absent.snapshot.state),
                "missing projection starts from an inactive snapshot");

        Path corrupt = Files.createTempDirectory("sakamoto-67-runtime-corrupt");
        Files.createDirectories(corrupt.resolve("runtime-state"));
        Files.write(corrupt.resolve("runtime-state/snapshot.properties"),
                "schemaVersion=not-a-number\nprofile=vpn\nstate=running\n"
                        .getBytes("US-ASCII"));
        RuntimeStateStore.ReadResult unreadable = RuntimeStateStore.readResult(corrupt.toFile());
        check(unreadable.present, "corrupt projection is reported as present");
        check(!unreadable.valid, "corrupt projection is reported as invalid");
        check("state_projection_corrupt".equals(unreadable.snapshot.errorCode),
                "corrupt projection has an explicit bounded error");

        Path corruptPid = Files.createTempDirectory("sakamoto-67-runtime-pid-corrupt");
        Files.createDirectories(corruptPid.resolve("runtime-state"));
        Files.write(corruptPid.resolve("runtime-state/snapshot.properties"),
                "schemaVersion=2\nprofile=vpn\nstate=running\npid=not-a-pid\n"
                        .getBytes("US-ASCII"));
        check(!RuntimeStateStore.readResult(corruptPid.toFile()).valid,
                "malformed durable PID also requires reconciliation");
    }

    private static void durableOwnershipDecisionFailsClosed() {
        check(RuntimeOwnershipReconciliation.Action.ADOPT_ROOT
                        == RuntimeOwnershipReconciliation.decide(
                                RuntimeOwnershipReconciliation.Evidence.LIVE,
                                RuntimeOwnershipReconciliation.Evidence.NONE),
                "one live root owner can be adopted");
        check(RuntimeOwnershipReconciliation.Action.ADOPT_VPN
                        == RuntimeOwnershipReconciliation.decide(
                                RuntimeOwnershipReconciliation.Evidence.NONE,
                                RuntimeOwnershipReconciliation.Evidence.LIVE),
                "one live VPN owner can be adopted");
        check(RuntimeOwnershipReconciliation.Action.CLEAN
                        == RuntimeOwnershipReconciliation.decide(
                                RuntimeOwnershipReconciliation.Evidence.RESIDUE,
                                RuntimeOwnershipReconciliation.Evidence.NONE),
                "one dead residue profile can be cleaned");
        check(RuntimeOwnershipReconciliation.Action.BLOCK
                        == RuntimeOwnershipReconciliation.decide(
                                RuntimeOwnershipReconciliation.Evidence.LIVE,
                                RuntimeOwnershipReconciliation.Evidence.LIVE),
                "two live owners are blocked");
        check(RuntimeOwnershipReconciliation.Action.BLOCK
                        == RuntimeOwnershipReconciliation.decide(
                                RuntimeOwnershipReconciliation.Evidence.UNKNOWN,
                                RuntimeOwnershipReconciliation.Evidence.NONE),
                "unverifiable ownership is blocked");
    }

    private static void globalOwnershipDecisionRequiresOneProjectionConsistentOwner() {
        RuntimeOwnershipReconciliation.ProfileAudit rootLive =
                RuntimeOwnershipReconciliation.ProfileAudit.live(
                        RuntimeProfile.ROOT, 42L, "root owner");
        RuntimeOwnershipReconciliation.ProfileAudit vpnLive =
                RuntimeOwnershipReconciliation.ProfileAudit.live(
                        RuntimeProfile.VPN, 77L, "vpn owner");
        RuntimeOwnershipReconciliation.Projection rootProjection =
                RuntimeOwnershipReconciliation.Projection.known(RuntimeProfile.ROOT, true, 42L);

        RuntimeOwnershipReconciliation.GlobalDecision twoLive =
                RuntimeOwnershipReconciliation.decide(rootLive, vpnLive, rootProjection);
        check(twoLive.action == RuntimeOwnershipReconciliation.Action.BLOCK,
                "a valid Root projection plus a live VPN owner is blocked globally");
        check(twoLive.root == rootLive && twoLive.vpn == vpnLive,
                "global decision retains both profile audit results");

        RuntimeOwnershipReconciliation.ProfileAudit vpnResidue =
                RuntimeOwnershipReconciliation.ProfileAudit.residue(
                        RuntimeProfile.VPN, -1L, "safe residue");
        RuntimeOwnershipReconciliation.GlobalDecision hiddenResidue =
                RuntimeOwnershipReconciliation.decide(rootLive, vpnResidue, rootProjection);
        check(hiddenResidue.action == RuntimeOwnershipReconciliation.Action.BLOCK,
                "an opposite safe residue cannot hide a second-profile ownership conflict");

        RuntimeOwnershipReconciliation.GlobalDecision soleRoot =
                RuntimeOwnershipReconciliation.decide(
                        rootLive,
                        RuntimeOwnershipReconciliation.ProfileAudit.none(RuntimeProfile.VPN),
                        rootProjection);
        check(soleRoot.action == RuntimeOwnershipReconciliation.Action.ADOPT_ROOT,
                "a sole projected Root owner is adoptable");
        check(soleRoot.ownerProfile == RuntimeProfile.ROOT && soleRoot.ownerPid == 42L,
                "Root adoption keeps the audited owner identity");

        RuntimeOwnershipReconciliation.GlobalDecision wrongPid =
                RuntimeOwnershipReconciliation.decide(
                        RuntimeOwnershipReconciliation.ProfileAudit.live(
                                RuntimeProfile.ROOT, 43L, "different owner"),
                        RuntimeOwnershipReconciliation.ProfileAudit.none(RuntimeProfile.VPN),
                        rootProjection);
        check(wrongPid.action == RuntimeOwnershipReconciliation.Action.BLOCK,
                "a projected PID mismatch fails closed");

        RuntimeOwnershipReconciliation.GlobalDecision vpnMismatch =
                RuntimeOwnershipReconciliation.decide(
                        RuntimeOwnershipReconciliation.ProfileAudit.none(RuntimeProfile.ROOT),
                        vpnLive,
                        rootProjection);
        check(vpnMismatch.action == RuntimeOwnershipReconciliation.Action.BLOCK,
                "a live VPN owner cannot replace a projected Root owner silently");

        RuntimeOwnershipReconciliation.GlobalDecision oppositeUnknown =
                RuntimeOwnershipReconciliation.decide(
                        rootLive,
                        RuntimeOwnershipReconciliation.ProfileAudit.unknown(
                                RuntimeProfile.VPN, "VPN audit unavailable"),
                        rootProjection);
        check(oppositeUnknown.action == RuntimeOwnershipReconciliation.Action.BLOCK,
                "an uncertain opposite profile blocks an otherwise valid owner");

        RuntimeOwnershipReconciliation.GlobalDecision missingProjectedPid =
                RuntimeOwnershipReconciliation.decide(
                        rootLive,
                        RuntimeOwnershipReconciliation.ProfileAudit.none(RuntimeProfile.VPN),
                        RuntimeOwnershipReconciliation.Projection.known(
                                RuntimeProfile.ROOT, true, -1L));
        check(missingProjectedPid.action == RuntimeOwnershipReconciliation.Action.ADOPT_ROOT,
                "an active projection without a recorded PID can adopt its exact owner");

        RuntimeOwnershipReconciliation.GlobalDecision missingProjectedPidCrossProfile =
                RuntimeOwnershipReconciliation.decide(
                        RuntimeOwnershipReconciliation.ProfileAudit.none(RuntimeProfile.ROOT),
                        vpnLive,
                        RuntimeOwnershipReconciliation.Projection.known(
                                RuntimeProfile.ROOT, true, -1L));
        check(missingProjectedPidCrossProfile.action == RuntimeOwnershipReconciliation.Action.BLOCK,
                "a missing projected PID cannot make a cross-profile owner safe");

        RuntimeOwnershipReconciliation.GlobalDecision corruptProjection =
                RuntimeOwnershipReconciliation.decide(
                        rootLive,
                        RuntimeOwnershipReconciliation.ProfileAudit.none(RuntimeProfile.VPN),
                        RuntimeOwnershipReconciliation.Projection.unknown());
        check(corruptProjection.action == RuntimeOwnershipReconciliation.Action.ADOPT_ROOT,
                "a sole globally verified owner remains adoptable without a projection");

        RuntimeOwnershipReconciliation.GlobalDecision oppositeResidueSymmetric =
                RuntimeOwnershipReconciliation.decide(
                        RuntimeOwnershipReconciliation.ProfileAudit.residue(
                                RuntimeProfile.ROOT, -1L, "safe residue"),
                        vpnLive,
                        RuntimeOwnershipReconciliation.Projection.unknown());
        check(oppositeResidueSymmetric.action == RuntimeOwnershipReconciliation.Action.BLOCK,
                "safe residue in Root cannot hide a live VPN owner");

        RuntimeOwnershipReconciliation.GlobalDecision soleVpn =
                RuntimeOwnershipReconciliation.decide(
                        RuntimeOwnershipReconciliation.ProfileAudit.none(RuntimeProfile.ROOT),
                        vpnLive,
                        RuntimeOwnershipReconciliation.Projection.known(RuntimeProfile.VPN, true, 77L));
        check(soleVpn.action == RuntimeOwnershipReconciliation.Action.ADOPT_VPN,
                "a sole projected VPN owner is adoptable symmetrically");

        RuntimeOwnershipReconciliation.GlobalDecision clean =
                RuntimeOwnershipReconciliation.decide(
                        RuntimeOwnershipReconciliation.ProfileAudit.residue(
                                RuntimeProfile.ROOT, -1L, "safe residue"),
                        RuntimeOwnershipReconciliation.ProfileAudit.none(RuntimeProfile.VPN),
                        rootProjection);
        check(clean.action == RuntimeOwnershipReconciliation.Action.CLEAN,
                "a globally sole safe residue can be cleaned");
        check(clean.cleanupProfile == RuntimeProfile.ROOT,
                "global cleanup identifies the one residue profile");
    }

    private static void pidlessLiveOwnerIsAdoptable() {
        RuntimeOwnershipReconciliation.OwnershipAudit candidate =
                RuntimeOwnershipReconciliation.OwnershipAudit.live(4242L);
        RuntimeOwnershipReconciliation.ProfileAudit root =
                RuntimeOwnershipReconciliation.classifyDurableProfile(
                        RuntimeProfile.ROOT, true, -1L,
                        RuntimeOwnershipReconciliation.PidIdentity.MISSING, candidate);
        check(root.evidence == RuntimeOwnershipReconciliation.Evidence.LIVE,
                "verified PID-less owner remains live evidence");
        check(root.pid == 4242L, "PID-less live evidence carries the audited PID");
        check(RuntimeOwnershipReconciliation.Action.ADOPT_ROOT
                        == RuntimeOwnershipReconciliation.decide(
                                root.evidence, RuntimeOwnershipReconciliation.Evidence.NONE),
                "verified PID-less owner can be adopted");
    }

    private static void ownershipCleanupDecisionFailsClosed() {
        RuntimeOwnershipReconciliation.CleanupDecision live =
                RuntimeOwnershipReconciliation.decideCleanup(
                        RuntimeProfile.ROOT,
                        RuntimeOwnershipReconciliation.PidIdentity.MISSING,
                        false,
                        RuntimeOwnershipReconciliation.OwnershipAudit.live(4242L),
                        true);
        check(!live.canRemove(), "live audited owner blocks profile cleanup");
        check(live.pid == 4242L, "cleanup block identifies the live owner PID");

        RuntimeOwnershipReconciliation.CleanupDecision unknown =
                RuntimeOwnershipReconciliation.decideCleanup(
                        RuntimeProfile.ROOT,
                        RuntimeOwnershipReconciliation.PidIdentity.MISSING,
                        false,
                        RuntimeOwnershipReconciliation.OwnershipAudit.unknown(
                                "ownership inspection unavailable"),
                        true);
        check(!unknown.canRemove(), "unknown ownership blocks profile cleanup");
    }

    private static void residueOwnershipAuditRetryIsNarrow() {
        RuntimeOwnershipReconciliation.OwnershipAudit transientAudit =
                RuntimeOwnershipReconciliation.OwnershipAudit.unknown(
                        "cleanup_failed",
                        "app-UID /proc ownership scan returned status 120");
        check(RuntimeOwnershipReconciliation.shouldRetryResidueOwnershipAudit(
                        RuntimeOwnershipReconciliation.PidIdentity.MISSING,
                        false, transientAudit),
                "post-exit residue cleanup retries a bounded transient ownership scan race");
        check(!RuntimeOwnershipReconciliation.shouldRetryResidueOwnershipAudit(
                        RuntimeOwnershipReconciliation.PidIdentity.UNKNOWN,
                        false, transientAudit),
                "unverifiable recorded PID cannot use the transient residue retry");
        check(!RuntimeOwnershipReconciliation.shouldRetryResidueOwnershipAudit(
                        RuntimeOwnershipReconciliation.PidIdentity.MISSING,
                        true, transientAudit),
                "live process handle blocks the transient residue retry");
        check(!RuntimeOwnershipReconciliation.shouldRetryResidueOwnershipAudit(
                        RuntimeOwnershipReconciliation.PidIdentity.MISSING,
                        false, RuntimeOwnershipReconciliation.OwnershipAudit.live(4242L)),
                "live audited owner is never retried as transient residue");
        check(!RuntimeOwnershipReconciliation.shouldRetryResidueOwnershipAudit(
                        RuntimeOwnershipReconciliation.PidIdentity.MISSING,
                        false, RuntimeOwnershipReconciliation.OwnershipAudit.unknown(
                                "cleanup_failed", "socket residue remains")),
                "ordinary cleanup failures do not enter the transient residue retry");
        check(!RuntimeOwnershipReconciliation.shouldRetryResidueOwnershipAudit(
                        RuntimeOwnershipReconciliation.PidIdentity.MISSING,
                        false, RuntimeOwnershipReconciliation.OwnershipAudit.unknown(
                                "root_authorization_required",
                                "privileged audit unavailable")),
                "authorization failures remain fail-closed");
    }

    private static void cleanStopDecisionRequiresGlobalProof() {
        RuntimeOwnershipReconciliation.GlobalDecision clean =
                RuntimeOwnershipReconciliation.decide(
                        RuntimeOwnershipReconciliation.ProfileAudit.none(RuntimeProfile.ROOT),
                        RuntimeOwnershipReconciliation.ProfileAudit.none(RuntimeProfile.VPN),
                        RuntimeOwnershipReconciliation.Projection.unknown());
        String transientAudit = "profile residue ownership audit failed: "
                + "root /proc ownership scan returned status 120";
        check(RuntimeOwnershipReconciliation.canFinalizeCleanStop(
                        RuntimeOwnershipReconciliation.PidIdentity.MISSING,
                        false, clean, false, false, "cleanup_failed", transientAudit),
                "status-120 audit race is clean only after global no-owner proof");
        check(!RuntimeOwnershipReconciliation.canFinalizeCleanStop(
                        RuntimeOwnershipReconciliation.PidIdentity.UNKNOWN,
                        false, clean, false, false, "cleanup_failed", transientAudit),
                "unverifiable PID never qualifies for clean stop");
        check(RuntimeOwnershipReconciliation.canFinalizeCleanStop(
                        RuntimeOwnershipReconciliation.PidIdentity.UNKNOWN,
                        false, clean, false, true, "cleanup_failed", transientAudit),
                "successful strong-identity cleanup may clear a stale transient audit");
        check(!RuntimeOwnershipReconciliation.canFinalizeCleanStop(
                        RuntimeOwnershipReconciliation.PidIdentity.MISMATCH,
                        false, clean, false, true, "cleanup_failed", transientAudit),
                "successful cleanup cannot bless a mismatched identity witness");
        check(!RuntimeOwnershipReconciliation.canFinalizeCleanStop(
                        RuntimeOwnershipReconciliation.PidIdentity.MISSING,
                        false, clean, true, true, "cleanup_failed", transientAudit),
                "residual profile blocks clean stop finalization");
        check(!RuntimeOwnershipReconciliation.canFinalizeCleanStop(
                        RuntimeOwnershipReconciliation.PidIdentity.MISSING,
                        false, clean, false, true, "cleanup_failed", "socket residue remains"),
                "ordinary cleanup failures remain fail-closed");
        RuntimeOwnershipReconciliation.GlobalDecision live =
                RuntimeOwnershipReconciliation.decide(
                        RuntimeOwnershipReconciliation.ProfileAudit.live(RuntimeProfile.ROOT, 9L,
                                "owner"),
                        RuntimeOwnershipReconciliation.ProfileAudit.none(RuntimeProfile.VPN),
                        RuntimeOwnershipReconciliation.Projection.unknown());
        check(!RuntimeOwnershipReconciliation.canFinalizeCleanStop(
                        RuntimeOwnershipReconciliation.PidIdentity.MISSING,
                        false, live, false, true, "cleanup_failed", transientAudit),
                "global live ownership blocks clean stop finalization");
        RuntimeOwnershipReconciliation.GlobalDecision unknown =
                RuntimeOwnershipReconciliation.decide(
                        RuntimeOwnershipReconciliation.ProfileAudit.unknown(RuntimeProfile.ROOT,
                                "scanner unavailable"),
                        RuntimeOwnershipReconciliation.ProfileAudit.none(RuntimeProfile.VPN),
                        RuntimeOwnershipReconciliation.Projection.unknown());
        check(!RuntimeOwnershipReconciliation.canFinalizeCleanStop(
                        RuntimeOwnershipReconciliation.PidIdentity.UNKNOWN,
                        false, unknown, false, true, "cleanup_failed", transientAudit),
                "global ownership uncertainty blocks stale error clearing");
    }

    private static void ownershipInspectionKeepsIdentityInThePublicSeam() {
        RuntimeOwnershipReconciliation.ProfileSpec spec =
                new RuntimeOwnershipReconciliation.ProfileSpec(
                        RuntimeProfile.VPN,
                        "/data/user/0/example/files/profiles/vpn/vpp/startup.conf",
                        "/data/user/0/example/files/profiles/vpn/vpp/runtime",
                        "/data/app/example/lib/arm64/libvpp_runtime.so",
                        "0123456789abcdef", "12345678-1234-1234-1234-123456789abc",
                        "10123", 125, "cleanup_failed", "runner unavailable");
        RuntimeOwnershipReconciliation.OwnershipAudit audit =
                RuntimeOwnershipReconciliation.inspect(spec, (profile, command, timeout) -> {
                    check(profile == RuntimeProfile.VPN, "inspection preserves selected profile");
                    check(timeout == 3L, "ownership scan remains bounded");
                    check(command.contains("awk -v startup="),
                            "scan passes startup path to awk without shell-quote ambiguity");
                    check(command.contains("SAKAMOTO_VPP_OWNER_TOKEN="),
                            "scan matches the durable owner token");
                    check(command.contains("SAKAMOTO_RUNTIME_PROFILE=vpn"),
                            "scan matches the selected profile");
                    return new RuntimeOwnershipReconciliation.CommandResult(
                            10, "VPP_OWNER_PID=4242\n");
                });
        check(audit.isVerifiedLive(), "public inspection seam reports a verified live owner");
        check(audit.pid == 4242L, "public inspection seam preserves audited PID");

        RuntimeOwnershipReconciliation.PidIdentity identity =
                RuntimeOwnershipReconciliation.validatePid(spec, 4242L,
                        (profile, command, timeout) ->
                                new RuntimeOwnershipReconciliation.CommandResult(0, ""));
        check(identity == RuntimeOwnershipReconciliation.PidIdentity.MATCH,
                "public PID validation seam accepts a complete identity match");
    }

    private static void pidIdentityUsesPrivilegedProcContext() {
        RuntimeOwnershipReconciliation.ProfileSpec spec = ownershipSpec();
        final String[] identityCommand = {""};
        RuntimeOwnershipReconciliation.PidIdentity identity =
                RuntimeOwnershipReconciliation.validatePid(spec, 4242L,
                        (profile, command, timeout) -> {
                            if (!command.startsWith("if kill -0")) {
                                identityCommand[0] = command;
                            }
                            return new RuntimeOwnershipReconciliation.CommandResult(0, "");
                        });
        check(identity == RuntimeOwnershipReconciliation.PidIdentity.MATCH,
                "root PID identity validation remains a complete match");
        check(identityCommand[0].contains(
                        "runcon u:r:ksu:s0 test -r '/proc/4242/environ'"),
                "root PID identity checks /proc readability in runcon context");
        check(!identityCommand[0].contains("if ! test -r '/proc/4242/environ'"),
                "root PID identity has no unprivileged outer environ check");
        check(identityCommand[0].contains("runcon u:r:ksu:s0 sh -c"),
                "root PID identity reads proc data in runcon context");
    }

    private static void rootProbeUsesPrivilegedContextAndFailsClosed() {
        RuntimeOwnershipReconciliation.ProfileSpec spec = ownershipSpec();
        String probe = RuntimeOwnershipReconciliation.buildProbeCommand(spec, 4242L);
        check(probe.contains("runcon u:r:ksu:s0 sh -c"),
                "root PID probe runs both liveness and /proc existence in the privileged context");
        check(probe.contains("kill -0 4242") && probe.contains("test -e /proc/4242"),
                "root PID probe checks the exact PID in the privileged context");

        final int[] calls = {0};
        RuntimeOwnershipReconciliation.PidIdentity absent =
                RuntimeOwnershipReconciliation.validatePid(spec, 4242L,
                        (profile, command, timeout) -> {
                            calls[0]++;
                            check(command.contains("runcon u:r:ksu:s0"),
                                    "root probe command remains privileged");
                            return new RuntimeOwnershipReconciliation.CommandResult(42, "");
                        });
        check(absent == RuntimeOwnershipReconciliation.PidIdentity.MISSING,
                "a privileged probe proving /proc absence maps to MISSING");
        check(calls[0] == 1, "an absent PID does not trigger identity inspection");

        RuntimeOwnershipReconciliation.PidIdentity inaccessible =
                RuntimeOwnershipReconciliation.validatePid(spec, 4242L,
                        (profile, command, timeout) ->
                                new RuntimeOwnershipReconciliation.CommandResult(2, ""));
        check(inaccessible == RuntimeOwnershipReconciliation.PidIdentity.UNKNOWN,
                "a privileged probe that sees an inaccessible process stays UNKNOWN");

        RuntimeOwnershipReconciliation.PidIdentity probeFailure =
                RuntimeOwnershipReconciliation.validatePid(spec, 4242L,
                        (profile, command, timeout) ->
                                new RuntimeOwnershipReconciliation.CommandResult(125, ""));
        check(probeFailure == RuntimeOwnershipReconciliation.PidIdentity.UNKNOWN,
                "a privileged probe/permission failure stays UNKNOWN");

        RuntimeOwnershipReconciliation.PidIdentity runconFailure =
                RuntimeOwnershipReconciliation.validatePid(spec, 4242L,
                        (profile, command, timeout) ->
                                new RuntimeOwnershipReconciliation.CommandResult(1, ""));
        check(runconFailure == RuntimeOwnershipReconciliation.PidIdentity.UNKNOWN,
                "runcon launcher status 1 is not confused with an absent PID");

        RuntimeOwnershipReconciliation.PidIdentity vanishedDuringIdentity =
                RuntimeOwnershipReconciliation.validatePid(spec, 4242L,
                        (profile, command, timeout) -> {
                            if (command.startsWith("runcon u:r:ksu:s0 sh -c 'if kill -0")) {
                                return new RuntimeOwnershipReconciliation.CommandResult(0, "");
                            }
                            check(command.contains("proc_probe_status=$?"),
                                    "strong PID identity rechecks privileged proc presence after reads");
                            return new RuntimeOwnershipReconciliation.CommandResult(42, "");
                        });
        check(vanishedDuringIdentity
                        == RuntimeOwnershipReconciliation.PidIdentity.MISSING,
                "a PID that vanishes during strong identity validation is already gone");
    }

    private static void ownershipInspectionBlocksLiveUnreadableEnvironment() {
        RuntimeOwnershipReconciliation.ProfileSpec spec = ownershipSpec();
        final String[] scanCommand = {""};
        RuntimeOwnershipReconciliation.OwnershipAudit live =
                RuntimeOwnershipReconciliation.inspect(spec, (profile, command, timeout) -> {
                    scanCommand[0] = command;
                    check(command.contains("env_status=$?"),
                            "ownership scan records unreadable-environment status explicitly");
                    check(command.contains("runtime-dir"),
                            "ownership scan validates the profile runtime directory in startup.conf");
                    check(command.contains("cli-listen"),
                            "ownership scan validates the profile CLI socket in startup.conf");
                    check(command.contains("socket-name"),
                            "ownership scan validates profile API/statseg sockets in startup.conf");
                    check(command.contains("runcon u:r:ksu:s0 sh -c"),
                            "root ownership scan enters the privileged proc reader context");
                    check(command.contains("</proc/$pid/environ"),
                            "root ownership scan opens proc environment inside the reader context");
                    check(command.contains("profile_config_mismatch=0"),
                            "ownership scan defers corrupt startup metadata until a live candidate exists");
                    check(command.contains("profile_config_unverified=0"),
                            "ownership scan distinguishes unreadable startup metadata from stale residue");
                    check(command.contains("runcon u:r:ksu:s0 sh -c"),
                            "root ownership scan checks candidate existence in runcon context");
                    check(!command.contains("if ! test -r \"$proc/environ\""),
                            "root ownership scan has no unprivileged outer environ check");
                    return new RuntimeOwnershipReconciliation.CommandResult(
                            127, "VPP_OWNER_COUNT=0\nVPP_STRONG_IDENTITY_UNVERIFIED=1\n");
                });
        check(live.isUnknown(),
                "a live process with unreadable root /proc/environ remains unknown");
        check("runtime_ownership_unverified".equals(live.errorCode),
                "unreadable root /proc/environ has an explicit unverifiable error");

        final String[] mismatchOutput = {""};
        RuntimeOwnershipReconciliation.OwnershipAudit mismatch =
                RuntimeOwnershipReconciliation.inspect(spec, (profile, command, timeout) -> {
                    mismatchOutput[0] = "VPP_OWNER_COUNT=0\nVPP_STRONG_IDENTITY_MISMATCH=1\n";
                    return new RuntimeOwnershipReconciliation.CommandResult(127, mismatchOutput[0]);
                });
        check(mismatch.isUnknown(),
                "a strong identity mismatch remains fail-closed when environment is denied");
        check(mismatchOutput[0].contains("VPP_STRONG_IDENTITY_MISMATCH"),
                "ownership scan exposes a bounded strong-identity mismatch result");
    }

    private static void ownershipScanRechecksProcAfterReadRaces() {
        String command = RuntimeOwnershipReconciliation.buildOwnershipScanCommand(ownershipSpec());
        check(command.contains("proc_presence_status=$?"),
                "every bounded proc read records the privileged recheck status");
        check(command.contains(
                        "case \"$proc_presence_status\" in 42) : ;; 0|*) uncertain=1 ;; esac"),
                "only the encoded disappearance is ignored; runcon/live failures stay unknown");
        check(!command.contains(
                        "if ! runcon u:r:ksu:s0 test -d \"$proc\"; then continue; fi"),
                "a failed privileged existence recheck is not blindly treated as vanished");
        check(command.contains("env_status=$?"),
                "environment reader status remains explicit after the recheck");
        check(command.contains("[ \"$env_status\" -ne 0 ]"),
                "a live unreadable environment remains an uncertain identity");
        check(command.contains("hash_line=$(") && command.contains("hash_status=$?"),
                "hash reader status remains explicit before accepting executable identity");
        check(command.contains("$snapshot_two_status\" in 0) exit 0"),
                "a transition whose second snapshot is empty is treated as gone");
    }

    private static void ownershipScanIsValidShell() throws Exception {
        assertGeneratedScanSyntax(ownershipSpec(), "root");
        assertGeneratedScanSyntax(new RuntimeOwnershipReconciliation.ProfileSpec(
                RuntimeProfile.VPN,
                "/data/user/0/example/files/profiles/vpn/vpp/startup.conf",
                "/data/user/0/example/files/profiles/vpn/vpp/runtime",
                "/data/app/example/lib/arm64/libvpp_runtime.so",
                "0123456789abcdef", "01234567-0123-0123-0123-0123456789ab",
                "10123", 125, "cleanup_failed", "runner unavailable"), "app-UID");
    }

    private static void assertGeneratedScanSyntax(
            RuntimeOwnershipReconciliation.ProfileSpec spec, String label) throws Exception {
        String command = RuntimeOwnershipReconciliation.buildOwnershipScanCommand(spec);
        Path script = Files.createTempFile("sakamoto-ownership-scan", ".sh");
        try {
            Files.write(script, command.getBytes(StandardCharsets.UTF_8));
            Process syntaxCheck = new ProcessBuilder("sh", "-n", script.toString())
                    .redirectErrorStream(true)
                    .start();
            int status = syntaxCheck.waitFor();
            check(status == 0, "generated " + label + " ownership scan is valid POSIX shell");
        } finally {
            Files.deleteIfExists(script);
        }
    }

    private static void ownershipScanBlocksMatchingIdentityOnMismatchedExecutable() {
        String command = RuntimeOwnershipReconciliation.buildOwnershipScanCommand(ownershipSpec());
        int shellBranch = command.indexOf("elif [ \"$exe\" = '/system/bin/sh' ]");
        int identityBranch = shellBranch < 0 ? -1 : command.indexOf("else ", shellBranch);
        check(identityBranch >= 0,
                "ownership scan has an explicit non-shell executable branch");
        String nonShell = command.substring(identityBranch);
        check(nonShell.contains("/proc/$pid/environ"),
                "mismatched executable candidates are checked against their environment identity");
        check(nonShell.contains("strong_mismatch=1"),
                "matching token/profile/runtime on an old executable blocks as unknown");
        check(nonShell.contains("owner_status") && nonShell.contains("runtime_status")
                        && nonShell.contains("profile_status"),
                "unrelated shell/audit commands are filtered by all identity fields");
    }

    private static void ownershipInspectionRejectsSameProfileMultiplicity() {
        RuntimeOwnershipReconciliation.ProfileSpec spec =
                new RuntimeOwnershipReconciliation.ProfileSpec(
                        RuntimeProfile.ROOT,
                        "/data/user/0/example/files/profiles/root/vpp/startup.conf",
                        "/data/user/0/example/files/profiles/root/vpp/runtime",
                        "/data/app/example/lib/arm64/libvpp_runtime.so",
                        "0123456789abcdef", "01234567-0123-0123-0123-0123456789ab",
                        "0", 120, "root_authorization_required", "runner unavailable");
        RuntimeOwnershipReconciliation.OwnershipAudit audit =
                RuntimeOwnershipReconciliation.inspect(spec, (profile, command, timeout) -> {
                    check(profile == RuntimeProfile.ROOT,
                            "multiplicity inspection preserves the selected profile");
                    check(timeout == 3L,
                            "multiplicity inspection remains bounded");
                    check(command.contains("match_count=0"),
                            "ownership scan counts every verified match");
                    check(command.contains("VPP_OWNER_COUNT="),
                            "ownership scan reports an explicit owner count");
                    check(command.indexOf("done;") < command.lastIndexOf("exit 10"),
                            "ownership scan decides exact-one only after the full loop");
                    return new RuntimeOwnershipReconciliation.CommandResult(
                            11, "VPP_OWNER_COUNT=2\nVPP_OWNER_PID=4242\n");
                });
        check(audit.isUnknown(),
                "same-profile duplicate owners are unknown rather than adoptable");
        check("runtime_ownership_ambiguous".equals(audit.errorCode),
                "same-profile duplicate owners have an explicit ambiguity error");
        check(audit.detail.contains("2 matches"),
                "same-profile ambiguity retains the bounded verified-match count");
        check(audit.pid < 0L,
                "ambiguous ownership never exposes one PID as safe to adopt");
        RuntimeOwnershipReconciliation.ProfileAudit root =
                RuntimeOwnershipReconciliation.classifyDurableProfile(
                        RuntimeProfile.ROOT, true, -1L,
                        RuntimeOwnershipReconciliation.PidIdentity.MISSING, audit);
        check(root.evidence == RuntimeOwnershipReconciliation.Evidence.UNKNOWN,
                "ambiguous same-profile ownership blocks durable reconciliation");
        check(RuntimeOwnershipReconciliation.Action.BLOCK
                        == RuntimeOwnershipReconciliation.decide(
                                root.evidence, RuntimeOwnershipReconciliation.Evidence.NONE),
                "ambiguous same-profile ownership cannot be adopted or cleaned");

        RuntimeOwnershipReconciliation.OwnershipAudit uncertain =
                RuntimeOwnershipReconciliation.inspect(spec, (profile, command, timeout) ->
                        new RuntimeOwnershipReconciliation.CommandResult(127, ""));
        check(uncertain.isUnknown(),
                "candidate identity races remain unknown rather than residue");
        check("runtime_ownership_unverified".equals(uncertain.errorCode),
                "candidate identity races have an explicit unverifiable error");
    }

    private static void transientOwnershipAuditRetriesOnlyForActiveRuntime() {
        RuntimeOwnershipReconciliation.GlobalDecision unverified =
                RuntimeOwnershipReconciliation.decide(
                        RuntimeOwnershipReconciliation.ProfileAudit.unknown(
                                RuntimeProfile.ROOT, "runtime_ownership_unverified",
                                "candidate exited during proc snapshot"),
                        RuntimeOwnershipReconciliation.ProfileAudit.none(RuntimeProfile.VPN),
                        RuntimeOwnershipReconciliation.Projection.unknown());
        check(RuntimeOwnershipReconciliation.shouldRetryOwnershipAudit(unverified, true),
                "active runtime retries a transient ownership-unverified audit");
        check(!RuntimeOwnershipReconciliation.shouldRetryOwnershipAudit(unverified, false),
                "inactive runtime keeps ownership-unverified fail-closed");

        RuntimeOwnershipReconciliation.GlobalDecision transientScanFailure =
                RuntimeOwnershipReconciliation.decide(
                        RuntimeOwnershipReconciliation.ProfileAudit.none(RuntimeProfile.ROOT),
                        RuntimeOwnershipReconciliation.ProfileAudit.unknown(
                                RuntimeProfile.VPN, "cleanup_failed",
                                "app-UID /proc ownership scan returned status 120"),
                        RuntimeOwnershipReconciliation.Projection.known(
                                RuntimeProfile.VPN, true, 7981L));
        check(RuntimeOwnershipReconciliation.shouldRetryOwnershipAudit(
                        transientScanFailure, true),
                "active runtime retries a bounded transient ownership scan failure");
        check(!RuntimeOwnershipReconciliation.shouldRetryOwnershipAudit(
                        transientScanFailure, false),
                "inactive runtime keeps transient ownership scan failure fail-closed");

        RuntimeOwnershipReconciliation.GlobalDecision ordinaryCleanupFailure =
                RuntimeOwnershipReconciliation.decide(
                        RuntimeOwnershipReconciliation.ProfileAudit.none(RuntimeProfile.ROOT),
                        RuntimeOwnershipReconciliation.ProfileAudit.unknown(
                                RuntimeProfile.VPN, "cleanup_failed", "socket residue remains"),
                        RuntimeOwnershipReconciliation.Projection.known(
                                RuntimeProfile.VPN, true, 7981L));
        check(!RuntimeOwnershipReconciliation.shouldRetryOwnershipAudit(
                        ordinaryCleanupFailure, true),
                "ordinary cleanup failures never downgrade into an audit retry");

        RuntimeOwnershipReconciliation.GlobalDecision ambiguous =
                RuntimeOwnershipReconciliation.decide(
                        RuntimeOwnershipReconciliation.ProfileAudit.unknown(
                                RuntimeProfile.ROOT, "runtime_ownership_ambiguous",
                                "duplicate owner"),
                        RuntimeOwnershipReconciliation.ProfileAudit.none(RuntimeProfile.VPN),
                        RuntimeOwnershipReconciliation.Projection.unknown());
        check(!RuntimeOwnershipReconciliation.shouldRetryOwnershipAudit(ambiguous, true),
                "ambiguous ownership never downgrades into a retry");
    }

    private static void recordedPidRequiresAnExhaustiveSoleOwnerScan() {
        RuntimeOwnershipReconciliation.ProfileSpec spec = ownershipSpec();
        final String[] scanCommand = {""};
        RuntimeOwnershipReconciliation.OwnershipAudit duplicate =
                RuntimeOwnershipReconciliation.inspect(spec, (profile, command, timeout) -> {
                    scanCommand[0] = command;
                    check(timeout == 3L, "recorded-PID ownership scan remains bounded");
                    check(command.contains("match_count=0"),
                            "recorded PID path still performs the exhaustive match loop");
                    return new RuntimeOwnershipReconciliation.CommandResult(
                            11, "VPP_OWNER_COUNT=2\nVPP_OWNER_PID=4242\n");
                });
        check(duplicate.isUnknown(),
                "recorded PID plus another verified owner is not adoptable");
        RuntimeOwnershipReconciliation.ProfileAudit blocked =
                RuntimeOwnershipReconciliation.classifyDurableProfile(
                        RuntimeProfile.ROOT, true, 4242L,
                        RuntimeOwnershipReconciliation.PidIdentity.MATCH, duplicate);
        check(blocked.evidence == RuntimeOwnershipReconciliation.Evidence.UNKNOWN,
                "recorded PID plus another owner blocks durable reconciliation");

        RuntimeOwnershipReconciliation.OwnershipAudit sole =
                RuntimeOwnershipReconciliation.inspect(spec, (profile, command, timeout) ->
                        new RuntimeOwnershipReconciliation.CommandResult(
                                10, "VPP_OWNER_COUNT=1\nVPP_OWNER_PID=4242\n"));
        RuntimeOwnershipReconciliation.ProfileAudit live =
                RuntimeOwnershipReconciliation.classifyDurableProfile(
                        RuntimeProfile.ROOT, true, 4242L,
                        RuntimeOwnershipReconciliation.PidIdentity.MATCH, sole);
        check(live.evidence == RuntimeOwnershipReconciliation.Evidence.LIVE,
                "recorded PID matching the exhaustive sole owner remains live");
        check(live.pid == 4242L, "sole-owner adoption preserves the recorded PID");

        check(scanCommand[0].contains("audit_pid=$$"),
                "ownership command identifies its own audit process");
        check(scanCommand[0].contains("is_audit_lineage"),
                "ownership command excludes its own process lineage");
    }

    private static void launchShellTransitionFailsClosedUntilStableVpp() {
        RuntimeOwnershipReconciliation.ProfileSpec spec = ownershipSpec();
        final String[] transitionCommand = {""};
        RuntimeOwnershipReconciliation.OwnershipAudit shell =
                RuntimeOwnershipReconciliation.inspect(spec, (profile, command, timeout) -> {
                    transitionCommand[0] = command;
                    return new RuntimeOwnershipReconciliation.CommandResult(
                            127, "VPP_OWNER_COUNT=0\nVPP_TRANSITION_COUNT=1\n");
                });
        check(shell.isUnknown(),
                "an exact launch-shaped shell remains transitional uncertainty");
        RuntimeOwnershipReconciliation.ProfileAudit blocked =
                RuntimeOwnershipReconciliation.classifyDurableProfile(
                        RuntimeProfile.ROOT, true, -1L,
                        RuntimeOwnershipReconciliation.PidIdentity.MISSING, shell);
        check(blocked.evidence == RuntimeOwnershipReconciliation.Evidence.UNKNOWN,
                "pre-PID launch shell blocks cleanup/replacement");
        check(transitionCommand[0].contains("VPP_TRANSITION_COUNT="),
                "ownership command reports transitional shell evidence");
        check(transitionCommand[0].contains("/system/bin/sh"),
                "ownership command recognizes the platform launch shell");
        check(transitionCommand[0].contains("plugin_path"),
                "shell transition requires the VPP launch command shape");
        check(transitionCommand[0].contains("sleep 0.05"),
                "shell transition uses a bounded stable second snapshot");

        RuntimeOwnershipReconciliation.OwnershipAudit resolved =
                RuntimeOwnershipReconciliation.inspect(spec, (profile, command, timeout) ->
                        new RuntimeOwnershipReconciliation.CommandResult(
                                10, "VPP_OWNER_COUNT=1\nVPP_OWNER_PID=4343\n"));
        RuntimeOwnershipReconciliation.ProfileAudit adopted =
                RuntimeOwnershipReconciliation.classifyDurableProfile(
                        RuntimeProfile.ROOT, true, -1L,
                        RuntimeOwnershipReconciliation.PidIdentity.MISSING, resolved);
        check(adopted.evidence == RuntimeOwnershipReconciliation.Evidence.LIVE,
                "a stable second snapshot with one VPP resolves the transition");
        check(adopted.pid == 4343L, "stable transition adoption uses the verified VPP PID");
    }

    private static RuntimeOwnershipReconciliation.ProfileSpec ownershipSpec() {
        return new RuntimeOwnershipReconciliation.ProfileSpec(
                RuntimeProfile.ROOT,
                "/data/user/0/example/files/profiles/root/vpp/startup.conf",
                "/data/user/0/example/files/profiles/root/vpp/runtime",
                "/data/app/example/lib/arm64/libvpp_runtime.so",
                "0123456789abcdef", "01234567-0123-0123-0123-0123456789ab",
                "0", 120, "root_authorization_required", "runner unavailable");
    }

    private static void stoppedSnapshotRetainsRecentFailure() throws Exception {
        RuntimeSnapshot failure = RuntimeSnapshot.error(
                RuntimeProfile.ROOT, "vpp-runtime-health/v1", "v26.02-release",
                "arm64-v8a", "artifact-sha256:abc", "unexpected_exit",
                "VPP owner exited with status 137", false, -1L, 8L);
        RuntimeSnapshot stopped = RuntimeSnapshot.stoppedAfter(failure);
        check(RuntimeSnapshot.STATE_STOPPED.equals(stopped.state),
                "terminal snapshot is stopped");
        check("unexpected_exit".equals(stopped.errorCode),
                "terminal snapshot retains recent failure code");
        check("VPP owner exited with status 137".equals(stopped.errorMessage),
                "terminal snapshot retains recent failure message");
        check(!stopped.mayBeActive, "terminal failure cannot claim an active owner");
        check(!stopped.isActive(), "terminal failure is inactive");
        check(stopped.generation == 8L, "terminal snapshot retains generation");

        Path files = Files.createTempDirectory("sakamoto-67-stopped-failure");
        RuntimeStateStore.write(files.toFile(), stopped);
        RuntimeSnapshot restored = RuntimeStateStore.read(files.toFile());
        check("unexpected_exit".equals(restored.errorCode),
                "terminal failure code survives persistence");
        check(!restored.mayBeActive, "persisted terminal failure is inactive");
    }

    private static void profileDoesNotExposeAdapterArtifacts() {
        check("root".equals(RuntimeProfile.ROOT.wireName), "root profile wire name is stable");
        check("vpn".equals(RuntimeProfile.VPN.wireName), "VPN profile wire name is stable");
    }

    private static void productPacketAdapterContractIsExplicit() {
        ProductPacketAdapterContract root =
                ProductPacketAdapterContract.forProfile(RuntimeProfile.ROOT);
        check(root.productLaunchAllowed,
                "ROOT product Adapter launch is allowed by the Adapter contract");
        check(ProductPacketAdapterContract.ROOT_ADAPTER.equals(root.adapterName),
                "ROOT Adapter name is stable");
        check(ProductPacketAdapterContract.UID_MISS_UNKNOWN_APPLICATION_NO_HOLD
                        .equals(root.uidMissHandling),
                "ROOT UID miss uses Unknown Application without hold/cache/replay");
        check(!root.requiresVpnPlatformSession,
                "ROOT does not require Android VPN platform establishment");

        ProductPacketAdapterContract vpn =
                ProductPacketAdapterContract.forProfile(RuntimeProfile.VPN);
        check(vpn.productLaunchAllowed && !vpn.adapterReadyOnStart
                        && vpn.adapterReadyAfterHandoff,
                "VPN launches through native TUN/Flow Stack and becomes ready after handoff");
        check(ProductPacketAdapterContract.VPN_ADAPTER.equals(vpn.adapterName),
                "VPN Adapter name is stable");
        check(vpn.platformInterface.contains("VpnService TUN"),
                "VPN contract names the platform TUN fd seam");
        check(vpn.separatesTransportOutcome(),
                "VPN contract separates transport outcome from policy verdict");
        check(vpn.requiresVpnPlatformSession && vpn.enableIpv6,
                "VPN contract preflights Android TUN with dual-stack enabled");
        check(ProductPacketAdapterContract.UID_MISS_UNKNOWN_APPLICATION_NO_HOLD
                        .equals(vpn.uidMissHandling),
                "VPN UID miss uses Unknown Application without hold/cache/replay");
        check(vpn.unavailableErrorCode.isEmpty(),
                "VPN product launch has no fixed unavailable error");
    }

    private static void coreHealthDoesNotClaimAdapterReadiness() {
        VppHealthHandshake.Result healthy = VppHealthHandshake.parse(
                RuntimeProfile.ROOT, "vpp-runtime-health/v1", "v26.02-release", "arm64-v8a",
                "artifact-sha256:abc", 0,
                "Version: v26.02-release\nArtifact: artifact-sha256:abc\n");
        check(healthy.isReady(), "matching core version/artifact health is ready");

        check(VppHealthHandshake.parse(
                RuntimeProfile.VPN, "vpp-runtime-health/v1", "v26.02-release", "arm64-v8a",
                "artifact-sha256:abc", 0,
                "Version: v26.02-release\nArtifact: artifact-sha256:abc\n").isReady(),
                "VPN core health is independent of Adapter readiness");
        check(!VppHealthHandshake.parse(
                RuntimeProfile.ROOT, "vpp-runtime-health/v1", "v26.02-release", "arm64-v8a",
                "artifact-sha256:wrong", 0,
                "Version: v26.02-release\nArtifact: artifact-sha256:abc\n"
                        + "Plugin: nfqueue adapter ready\n").isReady(),
                "artifact identity mismatch fails closed");
        check(!VppHealthHandshake.parse(
                RuntimeProfile.ROOT, "vpp-runtime-health/v1", "v26.02-release", "arm64-v8a",
                "artifact-sha256:abc", 1,
                "Version: v26.02-release\nArtifact: artifact-sha256:abc\n"
                        + "Plugin: nfqueue adapter ready\n").isReady(),
                "non-zero health command fails closed");
        check(VppHealthHandshake.parse(
                "vpp-runtime-health/v1", "v26.02-release", "arm64-v8a", "arm64-v8a", 0,
                "Version: v26.02-release\n").isReady(),
                "legacy health parser remains usable for migration evidence");
    }

    private static void nativeCoreHandshakeRequiresGeneratedIdentity() {
        RuntimeControlNative.Status status = new RuntimeControlNative.Status(
                RuntimeControlNative.CONTROL_ABI_VERSION, 0, 0, "show_version_51077d14",
                "vpp", "v26.02-release", "", "");
        check(VppHealthHandshake.evaluate(RuntimeProfile.ROOT, "vpp-runtime-health/v1",
                "v26.02-release", "arm64-v8a", "sha256:core", "show_version_51077d14",
                status).isReady(), "generated VAPI core identity proves readiness");
        RuntimeSnapshot vpn = RuntimeSnapshot.running(RuntimeProfile.VPN,
                "vpp-runtime-health/v1", "v26.02-release", "sha256:core", "arm64-v8a",
                "ok", 43L);
        check(RuntimeSnapshot.ADAPTER_VPN_TUN_FD_COMPAT.equals(vpn.adapterReadiness),
                "running VPN snapshot exposes VPN/TUN fd compatibility Adapter readiness");
        check(!VppHealthHandshake.evaluate(RuntimeProfile.ROOT, "vpp-runtime-health/v1",
                "v26.02-release", "arm64-v8a", "sha256:core", "wrong-api", status).isReady(),
                "generated API identity mismatch fails closed");
    }

    private static void productCoreNativeStatusFieldOrderIsStable() throws Exception {
        String[] nativeValues = {
                "7", "41", "1", "0", "1", "1", "1", "0",
                "artifact-41", "product_core.api/1.0.0@abcd1234", "v26.02-release",
                "query failed", "2", "3", "176", "177", "2", "3", "44",
                "5", "5", "5", "2", "3", "2", "3", "4", "5", "6", "7",
                "8", "9", "10", "11", "6", "17", "1", "0",
                "4294967295", "177", "99", "12", "13", "14", "15", "16",
                "17", "18", "19", "20", "21", "22", "23", "24", "25",
                "26", "27", "28", "29", "30", "31", "32", "33",
                "2", "8032009842424885559", "32", "2", "0", "1", "1",
                "2", "2", "1", "1", "1", "34", "35", "36"
                , "88", "88", "41", "18446744073709551600", "88", "88",
                "0", "1", "1", "0", "0", "0", "1", "1",
                "network-gate/v1/revision-88/uid-1010001/context-1/blocked",
                "1010001", "1", "1", "136000017", "5836665117071779841",
                "3", "88", "5836665117071779841", "1", "1010001", "1",
                "136000017", "2", "1", "1", "3",
                "0", "0", "0", "0", "0", "0", "0", "0", "0", "0",
                "0", "0", "0", "0", "0", "0", "0", "0", "0", "0",
                "0", "0", "0", "0", "0", "0"
        };
        Method parser = RuntimeControlNative.class.getDeclaredMethod(
                "parseStatus", String[].class, int.class);
        parser.setAccessible(true);
        RuntimeControlNative.Status status = (RuntimeControlNative.Status) parser.invoke(
                null, (Object) nativeValues, 0);
        String[] vpnTopologyValues = Arrays.copyOf(nativeValues, 146);
        vpnTopologyValues[145] = "0";
        RuntimeControlNative.Status vpnTopology =
                (RuntimeControlNative.Status) parser.invoke(
                        null, (Object) vpnTopologyValues, 0);
        check(vpnTopology.productGraphTunIoWorkerIndex == 0,
                "VPN status identifies the current TUN origin worker");
        vpnTopologyValues[145] = "4294967295";
        RuntimeControlNative.Status rootTopology =
                (RuntimeControlNative.Status) parser.invoke(
                        null, (Object) vpnTopologyValues, 0);
        check(rootTopology.productGraphTunIoWorkerIndex == -1,
                "Root status has no VPN TUN lane");
        String[] threeOwnerValues = Arrays.copyOf(vpnTopologyValues, 148);
        threeOwnerValues[63] = "3";
        threeOwnerValues[66] = "3";
        threeOwnerValues[146] = "1,2,1";
        threeOwnerValues[147] = "1,2,3";
        RuntimeControlNative.Status threeOwners =
                (RuntimeControlNative.Status) parser.invoke(
                        null, (Object) threeOwnerValues, 0);
        check(threeOwners.productGraphVppOwnerCores.length == 3
                        && threeOwners.productGraphVppOwnerCores[0] == 1
                        && threeOwners.productGraphVppOwnerCores[1] == 2
                        && threeOwners.productGraphVppOwnerCores[2] == 1,
                "Root status retains every actual ordered owner CPU");
        check(Arrays.equals(threeOwners.productGraphVppOwnerThreadIndexes,
                        new int[] {1, 2, 3}),
                "status retains each actual owner thread index");
        String[] uninitializedValues = Arrays.copyOf(threeOwnerValues, 148);
        uninitializedValues[63] = "0";
        uninitializedValues[66] = "0";
        uninitializedValues[146] = "";
        uninitializedValues[147] = "";
        RuntimeControlNative.Status uninitialized =
                (RuntimeControlNative.Status) parser.invoke(
                        null, (Object) uninitializedValues, 0);
        check(uninitialized.code == 7 && uninitialized.generation == 41
                        && uninitialized.productGraphVppOwnerCores.length == 0
                        && uninitialized.productGraphVppOwnerThreadIndexes.length == 0,
                "uninitialized native status keeps its error and generation");
        check(status.code == 7, "native status code stays in the code field");
        check(status.abiVersion == 2, "native ABI version stays in the ABI field");
        check(status.apiVersion == 3, "native API version stays in the API field");
        check(status.generation == 41L, "native generation stays in the generation field");
        check(status.coreReady && !status.adapterAvailable,
                "native readiness flags preserve their order");
        check(status.pluginLoaded && status.vapiHandleLive && !status.generationLive,
                "native session flags preserve their order");
        check("artifact-41".equals(status.artifactId),
                "native artifact identity stays in the artifact field");
        check("product_core.api/1.0.0@abcd1234".equals(status.apiIdentity),
                "native API identity stays in the API identity field");
        check("v26.02-release".equals(status.vppRevision),
                "native VPP revision stays in the revision field");
        check("query failed".equals(status.errorDetail),
                "native error detail stays in the error field");
        check(status.rootNfqueueQueueId == 176,
                "native Root NFQUEUE queue id stays in the queue field");
        check(status.rootNfqueueQueueLast == 177
                        && status.rootNfqueueLaneCount == 2
                        && status.rootNfqueueReadyLaneMask == 3,
                "native Root NFQUEUE lane summary preserves its order");
        check(status.rootNfqueueGeneration == 44L,
                "native Root NFQUEUE generation stays in the generation field");
        check(status.rootNfqueueVerdictAttempts == 5L
                        && status.rootNfqueueInternalSettlements == 5L
                        && status.rootNfqueueBufferReturns == 5L
                        && status.rootNfqueueOriginLocalCompletions == 2L
                        && status.rootNfqueueOriginRemoteCompletions == 3L
                        && status.rootNfqueueLane0VerdictAttempts == 2L
                        && status.rootNfqueueLane1VerdictAttempts == 3L,
                "native Root NFQUEUE counters preserve their order");
        check(status.rootNfqueueInputPackets == 4L
                        && status.rootNfqueueOutputPackets == 5L
                        && status.rootNfqueueIpv4Packets == 6L
                        && status.rootNfqueueIpv6Packets == 7L
                        && status.rootNfqueueTcpPackets == 8L
                        && status.rootNfqueueUdpPackets == 9L
                        && status.rootNfqueueUidKnownPackets == 10L
                        && status.rootNfqueueUidUnknownPackets == 11L,
                "native Root NFQUEUE S178 aggregate counters preserve their order");
        check(status.rootNfqueueLastIpFamily == 6
                        && status.rootNfqueueLastProtocol == 17
                        && status.rootNfqueueLastHook == 1
                        && status.rootNfqueueLastUidKnown == 0
                        && status.rootNfqueueLastUid == -1
                        && status.rootNfqueueLastQueueId == 177
                        && status.rootNfqueueLastPacketId == 99,
                "native Root NFQUEUE S178 last-packet fields preserve their order");
        check(status.rootNfqueueVerdictSucceeded == 12L
                        && status.rootNfqueueVerdictFailedDefinite == 13L
                        && status.rootNfqueueVerdictOutcomeUnknown == 14L
                        && status.rootNfqueueIngressIdentityMissing == 15L
                        && status.rootNfqueueGraphSubmitFailOpens == 16L
                        && status.rootNfqueueNonOwnerBypasses == 17L
                        && status.rootNfqueueDuplicateCompletionDrops == 18L
                        && status.rootNfqueueStaleCompletionDrops == 19L,
                "native Root NFQUEUE S179 fault counters preserve their order");
        check(status.vpnTunFdAttached == 20L
                        && status.vpnDirectUdp4SocketAttached == 21L
                        && status.vpnDirectUdp4ProtectSucceeded == 22L
                        && status.vpnDirectUdp4BindSucceeded == 23L
                        && status.vpnTunIngressPackets == 24L
                        && status.vpnTunUdp4TunOriginPackets == 25L
                        && status.vpnFlowStackAdmissions == 26L
                        && status.vpnDirectUdp4SendSucceeded == 27L
                        && status.vpnDirectUdp4TransportFailed == 28L
                        && status.vpnFlowStackReturnPackets == 29L
                        && status.vpnFlowStackReturnProvenancePackets == 30L
                        && status.vpnTunWriteCompletions == 31L
                        && status.vpnInfrastructureFaults == 32L
                        && status.vpnDuplicateOrStaleDrops == 33L,
                "native VPN UDP4 Direct Egress counters preserve their order");
        check(status.productGraphWorkerCount == 2
                        && status.productGraphHashSeed == 8032009842424885559L
                        && status.productGraphHandoffCredits == 32,
                "native Product graph worker layout fields preserve their order");
        check(status.productGraphVppWorkerCount == 2
                        && status.productGraphVppMainCore == 0
                        && status.productGraphVppWorker0ThreadIndex == 1
                        && status.productGraphVppWorker0Core == 1
                        && status.productGraphVppWorker1ThreadIndex == 2
                        && status.productGraphVppWorker1Core == 2,
                "native Product graph VPP worker/core placement preserves its order");
        check(status.productGraphEnabled == 1
                        && status.productGraphAccepting == 1
                        && status.productGraphWorkerLayoutReady == 1
                        && status.productGraphObligationDebt == 34L
                        && status.productGraphBufferDebt == 35L
                        && status.productGraphHandoffDebt == 36L,
                "native Product graph guardrail gauges preserve their order");
        check(status.policyRequestedRevision == 88L
                        && status.policyActiveRevision == 88L
                        && status.policyGeneration == 41L
                        && "18446744073709551600".equals(
                        Long.toUnsignedString(status.policySnapshotHash))
                        && status.policyWorker0Revision == 88L
                        && status.policyWorker1Revision == 88L,
                "native Product policy revision/hash fields preserve their order");
        check(!status.policySnapshotEmpty,
                "native Product policy snapshot empty flag preserves its order");
        check(status.policyDefaultPass,
                "native Product policy default-pass flag preserves its order");
        check(status.policyGateClaimCount == 1,
                "native Product policy Gate claim count preserves its order");
        check(status.policyL4RuleCount == 0,
                "native Product policy L4 count preserves its order");
        check(status.policyLastApplyStatusCode == 0,
                "native Product policy last apply status preserves its order");
        check(!status.policyMixedRevision,
                "native Product policy mixed-revision flag preserves its order");
        check(status.policyArtifactMatch,
                "native Product policy artifact-match flag preserves its order");
        check(status.policyGenerationMatch,
                "native Product policy generation-match flag preserves its order");
        check("network-gate/v1/revision-88/uid-1010001/context-1/blocked".equals(
                        status.policySnapshotIdentity),
                "native Product policy snapshot identity preserves its order");
        check(status.policyGateSubjectUid == 1010001
                        && status.policyGateNetworkContext == 1
                        && status.policyGateBlocked
                        && status.policyGateReasonId == 136000017
                        && status.policyGateRuleId == 5836665117071779841L,
                "native Product Gate fields preserve their order");
        check(status.policyDropRecords == 3L
                        && status.policyLastDropRevision == 88L
                        && status.policyLastDropRuleId == 5836665117071779841L
                        && status.policyLastDropCompletionAttempts == 1L
                        && status.policyLastDropUid == 1010001
                        && status.policyLastDropNetworkContext == 1
                        && status.policyLastDropReasonId == 136000017
                        && status.policyLastDropVerdict == 2
                        && status.policyLastDropWinner == 1
                        && status.policyLastDropUidKnown
                        && status.policyLastDropDeviceDirection == 3,
                "native Product Gate drop evidence fields preserve their order");
    }

    private static void productCoreLifecycleRequiresTheExactLiveGeneration() throws Exception {
        Method parser = RuntimeControlNative.class.getDeclaredMethod(
                "parseStatus", String[].class, int.class);
        parser.setAccessible(true);
        String[] readyValues = {
                "0", "42", "1", "0", "0", "1", "1", "1",
                "product-core", "product_core.api/1.0.0@abcd1234",
                "9258530f3804a152578ce11cc7c8a1e9eab88ed0", "", "1", "1",
                "0", "0", "0", "0", "0", "0", "0", "0", "0", "0",
                "0", "0", "0", "0", "0", "0", "0", "0", "0", "0",
                "0", "0", "0", "0", "0", "0", "0", "0", "0", "0",
                "0", "0", "0", "0", "0", "0", "0", "0", "0", "0",
                "0", "0", "0", "0", "0", "0", "0", "0", "0",
                "2", "8032009842424885559", "32", "2", "0", "1", "1",
                "2", "2", "1", "1", "1", "0", "0", "0",
                "0", "0", "0", "0", "0", "0", "0", "0",
                "0", "0", "0", "0", "0", "0", "",
                "0", "0", "0", "0", "0", "0", "0", "0",
                "0", "0", "0", "0", "0", "0", "0", "0",
                "0", "0", "0", "0", "0", "0", "0", "0", "0", "0",
                "0", "0", "0", "0", "0", "0", "0", "0", "0", "0",
                "0", "0", "0", "0", "0", "0"
        };
        RuntimeControlNative.Status ready = (RuntimeControlNative.Status) parser.invoke(
                null, (Object) readyValues, 0);
        check(ProductCoreLifecycle.validWorkerTopology(2, 3, 2),
                "VPN two owners plus dedicated I/O worker is a valid management topology");
        check(!ProductCoreLifecycle.validWorkerTopology(2, 3, 0),
                "a shared owner-0 TUN lane cannot masquerade as a dedicated I/O worker");
        check(!ProductCoreLifecycle.validWorkerTopology(2, 2, 2),
                "an unlaunched I/O worker cannot satisfy VPN topology");
        check(ProductCoreLifecycle.isReady(42L, "product-core",
                        "product_core.api/1.0.0@abcd1234",
                        "9258530f3804a152578ce11cc7c8a1e9eab88ed0", 1, 1, ready),
                "the exact live core-only Product Core generation is ready");
        check(ProductCoreLifecycle.validateManagement(42L, "product-core",
                        "product_core.api/1.0.0@abcd1234",
                        "9258530f3804a152578ce11cc7c8a1e9eab88ed0", 1, 1, ready).isEmpty(),
                "healthy management remains usable without an active policy or Adapter");
        String[] managementValues = readyValues.clone();
        managementValues[72] = managementValues[73] = "0";
        RuntimeControlNative.Status managementOnly = (RuntimeControlNative.Status) parser.invoke(
                null, (Object) managementValues, 0);
        check(!ProductCoreLifecycle.requiresVpnDrain(false, managementOnly),
                "a management-only generation with no graph, policy or TUN needs no TUN drain");
        check(ProductCoreLifecycle.requiresVpnDrain(false, ready),
                "a graph activated by online repair still needs native drain before platform capture");
        check(ProductCoreLifecycle.requiresVpnDrain(true, ready),
                "a started platform capture must always attempt its native drain");
        check(ProductCoreLifecycle.requiresVpnDrain(false, null),
                "missing control evidence cannot authorize skipping the native drain");
        managementValues[0] = "7";
        RuntimeControlNative.Status failedManagement = (RuntimeControlNative.Status) parser.invoke(
                null, (Object) managementValues, 0);
        check("product_core_query_failed".equals(ProductCoreLifecycle.validateManagement(
                        42L, "product-core", "product_core.api/1.0.0@abcd1234",
                        "9258530f3804a152578ce11cc7c8a1e9eab88ed0", 1, 1, failedManagement))
                        && ProductCoreLifecycle.requiresVpnDrain(false, failedManagement),
                "an unavailable control query stays an infrastructure fault during policy repair");

        readyValues[1] = "41";
        RuntimeControlNative.Status stale = (RuntimeControlNative.Status) parser.invoke(
                null, (Object) readyValues, 0);
        check(!ProductCoreLifecycle.isReady(42L, "product-core",
                        "product_core.api/1.0.0@abcd1234",
                        "9258530f3804a152578ce11cc7c8a1e9eab88ed0", 1, 1, stale),
                "a status from another generation is not ready");
        check("product_generation_mismatch".equals(ProductCoreLifecycle.validateManagement(
                        42L, "product-core", "product_core.api/1.0.0@abcd1234",
                        "9258530f3804a152578ce11cc7c8a1e9eab88ed0", 1, 1, stale)),
                "management repair does not bypass generation fencing");

        readyValues[1] = "42";
        readyValues[3] = "1";
        RuntimeControlNative.Status adapter = (RuntimeControlNative.Status) parser.invoke(
                null, (Object) readyValues, 0);
        check(!ProductCoreLifecycle.isReady(42L, "product-core",
                        "product_core.api/1.0.0@abcd1234",
                        "9258530f3804a152578ce11cc7c8a1e9eab88ed0", 1, 1, adapter),
                "SAKAMOTO-172 does not promote an Adapter generation to core-only ready");
        check(ProductCoreLifecycle.canRetryConnection(false, true, 0, 24),
                "a live sidecar gets a bounded retry after its first not-ready reply");
        check(ProductCoreLifecycle.shouldKeepSessionForReadinessRetry(
                        "product_core_not_ready", true),
                "a connected Product Core session is polled while adapter readiness converges");
        check(ProductCoreLifecycle.shouldKeepSessionForReadinessRetry(
                        "product_worker_layout_mismatch", true),
                "a connected Product Core session is polled while worker layout converges");
        check(!ProductCoreLifecycle.shouldKeepSessionForReadinessRetry(
                        "product_core_not_ready", false),
                "an unavailable Product Core connection cannot be retained");
        check(!ProductCoreLifecycle.shouldKeepSessionForReadinessRetry(
                        "product_core_connect_failed", true),
                "a failed VAPI connect is retried by reconnecting, not by retaining a session");
        check(!ProductCoreLifecycle.canRetryConnection(true, true, 0, 24),
                "STOP cancels Product Core connection retries");
        check(!ProductCoreLifecycle.canRetryConnection(false, false, 0, 24),
                "an exited sidecar is never retried as a live generation");
        check(!ProductCoreLifecycle.canRetryConnection(false, true, 24, 24),
                "Product Core connection retries remain bounded");
        check(ProductCoreLifecycle.UNKNOWN_PID == -1L,
                "Product Core projection uses an explicit unknown PID");
        check(ProductCoreLifecycle.shouldClearStaleProfile(true, false, false),
                "a tokenless profile with no live Product Core handle is START-cleanable");
        check(!ProductCoreLifecycle.shouldClearStaleProfile(true, true, false),
                "START never removes a profile while its Product Core process is alive");
        check(!ProductCoreLifecycle.shouldClearStaleProfile(true, false, true),
                "START never removes a profile while its Product Core session remains live");
        RuntimeSnapshot running = RuntimeSnapshot.runningCoreOnly(RuntimeProfile.ROOT,
                "vpp-runtime-health/v1", ready.vppRevision, ready.artifactId,
                "arm64-v8a", ProductCoreLifecycle.UNKNOWN_PID, 42L);
        check(running.pid == ProductCoreLifecycle.UNKNOWN_PID,
                "core-only running projection retains unknown PID");
        check(running.isActive(),
                "unknown PID does not make a ready core-only projection inactive");
        check(RuntimeSnapshot.ADAPTER_UNAVAILABLE.equals(running.adapterReadiness),
                "core-only running state keeps the Adapter unavailable");
        check(running.displayText().contains("Protection: not running"),
                "visible runtime status says protection is not running");
    }

    private static void productCoreIdentityValidatorFailsClosed() throws Exception {
        RuntimeControlNative.Status ready = productStatus(1, 1, 0, 42L,
                "sakamoto-product-vpp-host-v1", "product_core.api/1.0.0@92abd1ba",
                "9258530f3804a152578ce11cc7c8a1e9eab88ed0");
        check(ProductCoreLifecycle.isReady(42L,
                        "sakamoto-product-vpp-host-v1",
                        "product_core.api/1.0.0@92abd1ba",
                        "9258530f3804a152578ce11cc7c8a1e9eab88ed0", 1, 1, ready),
                "matching Product Core identity is ready");

        RuntimeControlNative.Status wrongArtifact = productStatus(1, 1, 0, 42L,
                "wrong-artifact", "product_core.api/1.0.0@92abd1ba",
                "9258530f3804a152578ce11cc7c8a1e9eab88ed0");
        check("product_artifact_identity_mismatch".equals(ProductCoreLifecycle.validate(
                        42L, "sakamoto-product-vpp-host-v1",
                        "product_core.api/1.0.0@92abd1ba",
                        "9258530f3804a152578ce11cc7c8a1e9eab88ed0", 1, 1, wrongArtifact)),
                "wrong artifact identity has a stable failure code");
        check(!ProductCoreLifecycle.isReady(42L,
                        "sakamoto-product-vpp-host-v1",
                        "product_core.api/1.0.0@92abd1ba",
                        "9258530f3804a152578ce11cc7c8a1e9eab88ed0", 1, 1, wrongArtifact),
                "wrong artifact identity cannot become ready");

        RuntimeControlNative.Status wrongApi = productStatus(1, 1, 0, 42L,
                "sakamoto-product-vpp-host-v1", "wrong-api",
                "9258530f3804a152578ce11cc7c8a1e9eab88ed0");
        check("product_api_identity_mismatch".equals(ProductCoreLifecycle.validate(
                        42L, "sakamoto-product-vpp-host-v1",
                        "product_core.api/1.0.0@92abd1ba",
                        "9258530f3804a152578ce11cc7c8a1e9eab88ed0", 1, 1, wrongApi)),
                "wrong generated API identity has a stable failure code");

        RuntimeControlNative.Status wrongRevision = productStatus(1, 1, 0, 42L,
                "sakamoto-product-vpp-host-v1", "product_core.api/1.0.0@92abd1ba",
                "wrong-revision");
        check("product_vpp_revision_mismatch".equals(ProductCoreLifecycle.validate(
                        42L, "sakamoto-product-vpp-host-v1",
                        "product_core.api/1.0.0@92abd1ba",
                        "9258530f3804a152578ce11cc7c8a1e9eab88ed0", 1, 1, wrongRevision)),
                "wrong VPP revision has a stable failure code");

        RuntimeControlNative.Status wrongAbi = productStatus(2, 1, 0, 42L,
                "sakamoto-product-vpp-host-v1", "product_core.api/1.0.0@92abd1ba",
                "9258530f3804a152578ce11cc7c8a1e9eab88ed0");
        check("product_protocol_mismatch".equals(ProductCoreLifecycle.validate(
                        42L, "sakamoto-product-vpp-host-v1",
                        "product_core.api/1.0.0@92abd1ba",
                        "9258530f3804a152578ce11cc7c8a1e9eab88ed0", 1, 1, wrongAbi)),
                "wrong numeric ABI has a stable protocol failure code");
        check(!ProductCoreLifecycle.isReady(42L,
                        "sakamoto-product-vpp-host-v1",
                        "product_core.api/1.0.0@92abd1ba",
                        "9258530f3804a152578ce11cc7c8a1e9eab88ed0", 1, 1, wrongAbi),
                "wrong numeric ABI cannot become ready");

        RuntimeControlNative.Status wrongApiVersion = productStatus(1, 2, 0, 42L,
                "sakamoto-product-vpp-host-v1", "product_core.api/1.0.0@92abd1ba",
                "9258530f3804a152578ce11cc7c8a1e9eab88ed0");
        check("product_protocol_mismatch".equals(ProductCoreLifecycle.validate(
                        42L, "sakamoto-product-vpp-host-v1",
                        "product_core.api/1.0.0@92abd1ba",
                        "9258530f3804a152578ce11cc7c8a1e9eab88ed0", 1, 1,
                        wrongApiVersion)),
                "wrong numeric API has a stable protocol failure code");
        check(!ProductCoreLifecycle.isReady(42L,
                        "sakamoto-product-vpp-host-v1",
                        "product_core.api/1.0.0@92abd1ba",
                        "9258530f3804a152578ce11cc7c8a1e9eab88ed0", 1, 1,
                        wrongApiVersion),
                "wrong numeric API cannot become ready");

        RuntimeControlNative.Status failedReply = productStatus(9, 9, 7, 42L,
                "", "", "");
        check("product_core_query_failed".equals(ProductCoreLifecycle.validate(
                        42L, "sakamoto-product-vpp-host-v1",
                        "product_core.api/1.0.0@92abd1ba",
                        "9258530f3804a152578ce11cc7c8a1e9eab88ed0", 1, 1,
                        failedReply)),
                "failed reply keeps its typed native failure rather than identity mismatch");
    }

    private static RuntimeControlNative.Status productStatus(int abiVersion, int apiVersion,
                                                              int code, long generation,
                                                              String artifactId,
                                                              String apiIdentity,
                                                              String vppRevision) {
        return new RuntimeControlNative.Status(abiVersion, apiVersion, code, code, generation,
                true, false, false, true, true, true, artifactId, apiIdentity, vppRevision,
                "", "", "",
                0L, 0L, 0L, -1,
                0, 0, 0, 0, 0L, 0L, 0L, 0L, 0L, 0L, 0L, 0L,
                0L, 0L, 0L, 0L, 0L, 0L, 0L, 0L,
                0, 0, 0, 0, 0, 0, 0,
                0L, 0L, 0L, 0L, 0L, 0L, 0L, 0L,
                0L, 0L, 0L, 0L, 0L, 0L, 0L, 0L,
                0L, 0L, 0L, 0L, 0L, 0L,
                1, 0L, 0, 1, 0, 0, 0, 0, 0, 1, 1, 1, 0L, 0L, 0L,
                0L, 0L, generation, 0L, 0L, 0L,
                false, false, 0, 0, 0, false, false, false, "",
                0, 0, false, 0, 0L, 0L, 0L, 0L, 0L,
                0, 0, 0, 0, 0, false, 0,
                0L, 0L, 0L, 0L, 0L, 0L,
                0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    }

    private static void productCoreNativeFailureCodesRemainVisible() {
        int[] nativeCodes = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13};
        String[] productCodes = {
                "product_core_invalid_argument",
                "product_core_allocation_failed",
                "product_core_connect_failed",
                "product_core_disconnected",
                "product_core_stale_handle",
                "product_core_api_unavailable",
                "product_core_query_failed",
                "product_core_protocol_mismatch",
                "product_core_internal_error",
                "product_core_unknown_tag",
                "product_core_disconnect_failed",
                "product_policy_store_failed",
                "product_policy_apply_failed"
        };
        for (int index = 0; index < nativeCodes.length; index++) {
            RuntimeControlNative.Status status = productStatus(1, 1, nativeCodes[index], 42L,
                    "", "", "");
            check(productCodes[index].equals(ProductCoreLifecycle.failureCode(status)),
                    "native Product Core code remains visible: " + nativeCodes[index]);
        }
        check("product_core_not_ready".equals(ProductCoreLifecycle.failureCode(
                        productStatus(1, 1, 0, 42L, "", "", ""))),
                "a zero native code without readiness remains not ready");
        check("product_core_unavailable".equals(ProductCoreLifecycle.failureCode(null)),
                "a missing native status remains explicitly unavailable");
        check("product_core_unknown_failure".equals(ProductCoreLifecycle.failureCode(
                        productStatus(1, 1, 0xfeed, 42L, "", "", ""))),
                "an unknown native code remains explicitly unknown");
    }

    private static void productCoreFailureRetryPolicyIsNarrow() {
        check(ProductCoreLifecycle.isRetryableConnectionFailure("product_core_not_ready"),
                "an absent readiness reply may be retried while the sidecar starts");
        check(ProductCoreLifecycle.isRetryableConnectionFailure("product_core_connect_failed"),
                "a VAPI connect race may be retried while the sidecar starts");
        check(!ProductCoreLifecycle.isRetryableConnectionFailure(
                        "product_core_allocation_failed"),
                "allocation failure is surfaced immediately");
        check(!ProductCoreLifecycle.isRetryableConnectionFailure(
                        "product_core_api_unavailable"),
                "missing VAPI API is surfaced immediately");
        check(!ProductCoreLifecycle.isRetryableConnectionFailure(
                        "product_core_query_failed"),
                "a failed VAPI request is surfaced immediately");
        check(!ProductCoreLifecycle.isRetryableConnectionFailure(
                        "product_core_stale_handle"),
                "a stale generation is surfaced immediately");
        check(!ProductCoreLifecycle.isRetryableConnectionFailure(
                        "product_core_protocol_mismatch"),
                "a protocol failure is surfaced immediately");
        check(!ProductCoreLifecycle.isRetryableConnectionFailure(
                        "product_core_unknown_failure"),
                "an unknown native failure is surfaced immediately");
        check(!ProductCoreLifecycle.isRetryableConnectionFailure(
                        "product_worker_layout_mismatch"),
                "worker layout is not a generic connect failure");
        check(ProductCoreLifecycle.isRetryableStartupReadinessFailure(
                        "product_worker_layout_mismatch"),
                "worker layout mismatch may converge during bounded startup readiness");
        check(ProductCoreLifecycle.isRetryableStartupTransportFailure(
                        "product_core_unknown_failure"),
                "an unavailable startup transport is retried only by the startup path");
    }

    private static void productCoreOwnerDecisionIsFailClosed() {
        String realPixelNativeLibraryPath =
                "/data/app/~~6RmWNDoq9QO8jzbNE3R7Hw==/"
                        + "com.sakamoto.snort.androidruntime-foN8T5ZUigkrNeO2lBtk8g==/"
                        + "lib/arm64/libvpp_runtime.so";
        ProductCoreOwner.OwnerRecord expected = ProductCoreOwner.OwnerRecord.create(
                42L, "01234567-0123-0123-0123-0123456789ab", RuntimeProfile.ROOT,
                "/data/user/0/example/files/profiles/root/vpp/runtime",
                "/data/user/0/example/files/profiles/root/vpp/runtime/api.sock",
                "product-core", "vpp-r1");
        check(expected.generation == 42L, "owner record retains generation");
        check(expected.diagnosticPid == ProductCoreOwner.UNKNOWN_PID,
                "owner record keeps PID diagnostic-only and unknown on Android");
        String encoded = expected.encode();
        check(encoded.contains("generation=42"), "owner record writes generation");
        check(encoded.contains("token=01234567-0123-0123-0123-0123456789ab"),
                "owner record writes the generation token");
        check(encoded.contains("apiSocket=/data/user/0/example/files/profiles/root/vpp/runtime/api.sock"),
                "owner record writes the exact API socket path");
        ProductCoreOwner.OwnerRecord restored = ProductCoreOwner.OwnerRecord.parse(encoded);
        check(expected.sameInstallation(restored),
                "owner record round-trips the exact installation identity");
        check(expected.token.equals(restored.token), "owner record round-trips its token");
        ProductCoreOwner.OwnerRecord canonicalPathOwner = ProductCoreOwner.OwnerRecord.create(
                43L, "01234567-0123-0123-0123-0123456789ac", RuntimeProfile.ROOT,
                "/data/app/~~6RmWNDoq9QO8jzbNE3R7Hw==/"
                        + "com.sakamoto.snort.androidruntime-foN8T5ZUigkrNeO2lBtk8g==/runtime",
                "/data/app/~~6RmWNDoq9QO8jzbNE3R7Hw==/"
                        + "com.sakamoto.snort.androidruntime-foN8T5ZUigkrNeO2lBtk8g==/runtime/api.sock",
                "product-core", "vpp-r1");
        ProductCoreOwner.OwnerRecord canonicalPathRestored =
                ProductCoreOwner.OwnerRecord.parse(canonicalPathOwner.encode());
        check(canonicalPathOwner.sameInstallation(canonicalPathRestored)
                        && canonicalPathOwner.token.equals(canonicalPathRestored.token),
                "canonical owner paths round-trip through the durable record");
        String canonicalGlobalCommand = ProductCoreOwner.buildGlobalProcessAuditCommand(
                realPixelNativeLibraryPath, "10123");
        check(canonicalGlobalCommand.contains("case \"$exe\" in '"
                        + realPixelNativeLibraryPath + "'|*/'libvpp_runtime.so'|*/'libvpp_runtime.so (deleted)'"),
                "global owner audit treats an upgraded/deleted same-name VPP executable as live");
        int canonicalGlobalCandidate = canonicalGlobalCommand.indexOf(
                "index(args, executable) > 0");
        int canonicalGlobalReadlink = canonicalGlobalCommand.indexOf("readlink");
        check(canonicalGlobalCandidate >= 0
                        && canonicalGlobalCandidate < canonicalGlobalReadlink,
                "global owner audit filters ps args to product executable candidates before proc exe reads");
        String canonicalOwnerCommand = ProductCoreOwner.buildProcessAuditCommand(
                canonicalPathOwner, realPixelNativeLibraryPath, "10123");
        check(canonicalOwnerCommand.contains("case \"$exe\" in '"
                        + realPixelNativeLibraryPath + "'|*/'libvpp_runtime.so'|*/'libvpp_runtime.so (deleted)'"),
                "owner audit keeps an upgraded/deleted same-name VPP executable tied to its owner");
        int canonicalOwnerCandidate = canonicalOwnerCommand.indexOf(
                "index(args, executable) > 0 || index(args, startup) > 0");
        int canonicalOwnerReadlink = canonicalOwnerCommand.indexOf("readlink");
        check(canonicalOwnerCandidate >= 0 && canonicalOwnerCandidate < canonicalOwnerReadlink,
                "owner audit filters ps args to product candidates before proc exe reads");
        check(canonicalOwnerCommand.contains("grep -F -x -- 'SAKAMOTO_VPP_RUNTIME_DIR="
                        + canonicalPathOwner.runtimePath + "'"),
                "owner audit preserves the canonical owner runtime path");
        expectIllegalArgument("owner record rejects duplicate fields",
                () -> ProductCoreOwner.OwnerRecord.parse(encoded + "generation=43\n"));
        expectIllegalArgument("owner record rejects missing fields",
                () -> ProductCoreOwner.OwnerRecord.parse(encoded.replace("revision=vpp-r1\n", "")));

        ProductCoreOwner.ProfileFact rootAbsent = ProductCoreOwner.ProfileFact.absent(
                RuntimeProfile.ROOT);
        ProductCoreOwner.ProfileFact vpnAbsent = ProductCoreOwner.ProfileFact.absent(
                RuntimeProfile.VPN);
        ProductCoreOwner.GlobalDecision globalFresh = ProductCoreOwner.decideGlobalForStart(
                RuntimeProfile.ROOT, rootAbsent, vpnAbsent, false,
                ProductCoreOwner.ProcessState.GONE);
        check(globalFresh.action == ProductCoreOwner.Action.FRESH_START,
                "both absent Product Core profiles permit a fresh start");
        ProductCoreOwner.GlobalDecision globalHandleLive = ProductCoreOwner.decideGlobalForStart(
                RuntimeProfile.ROOT, rootAbsent, vpnAbsent, true,
                ProductCoreOwner.ProcessState.GONE);
        check(globalHandleLive.action == ProductCoreOwner.Action.BLOCK_LIVE,
                "a live in-process Product Core handle blocks global replacement");
        ProductCoreOwner.GlobalDecision unregisteredLive = ProductCoreOwner.decideGlobalForStart(
                RuntimeProfile.ROOT, rootAbsent, vpnAbsent, false,
                ProductCoreOwner.ProcessState.LIVE);
        check(unregisteredLive.action == ProductCoreOwner.Action.BLOCK_LIVE,
                "an unregistered app-UID VPP blocks even with both profiles absent");
        ProductCoreOwner.GlobalDecision unregisteredUnknown = ProductCoreOwner.decideGlobalForStart(
                RuntimeProfile.ROOT, rootAbsent, vpnAbsent, false,
                ProductCoreOwner.ProcessState.UNKNOWN);
        check(unregisteredUnknown.action == ProductCoreOwner.Action.BLOCK_UNKNOWN,
                "an unregistered global scan failure blocks even with both profiles absent");
        ProductCoreOwner.ProfileFact rootGone = ProductCoreOwner.ProfileFact.exactGone(
                RuntimeProfile.ROOT, expected);
        ProductCoreOwner.ProfileFact vpnGone = ProductCoreOwner.ProfileFact.exactGone(
                RuntimeProfile.VPN, ProductCoreOwner.OwnerRecord.create(
                        50L, "01234567-0123-0123-0123-0123456789ac", RuntimeProfile.VPN,
                        "/data/user/0/example/files/profiles/vpn/vpp/runtime",
                        "/data/user/0/example/files/profiles/vpn/vpp/runtime/api.sock",
                        "product-core", "vpp-r1"));
        ProductCoreOwner.GlobalDecision globalGone = ProductCoreOwner.decideGlobalForStart(
                RuntimeProfile.ROOT, rootGone, vpnGone, false,
                ProductCoreOwner.ProcessState.GONE);
        check(globalGone.action == ProductCoreOwner.Action.CLEAN_THEN_START,
                "global Product Core audit permits cleanup only after both profiles are gone");
        check(globalGone.shouldClean(RuntimeProfile.ROOT)
                        && globalGone.shouldClean(RuntimeProfile.VPN),
                "global cleanup selects only exact gone ROOT and VPN owners");
        check(globalGone.highestGeneration() == 50L,
                "generation allocation observes the highest ROOT or VPN durable generation");
        ProductCoreOwner.GlobalDecision vpnLive = ProductCoreOwner.decideGlobalForStart(
                RuntimeProfile.ROOT, rootGone,
                ProductCoreOwner.ProfileFact.live(RuntimeProfile.VPN, vpnGone.owner), false,
                ProductCoreOwner.ProcessState.GONE);
        check(vpnLive.action == ProductCoreOwner.Action.BLOCK_LIVE,
                "a live opposite-profile owner blocks selected-profile replacement");
        ProductCoreOwner.GlobalDecision vpnUnknown = ProductCoreOwner.decideGlobalForStart(
                RuntimeProfile.ROOT, rootAbsent,
                ProductCoreOwner.ProfileFact.unknown(RuntimeProfile.VPN, "unreadable owner"),
                false, ProductCoreOwner.ProcessState.GONE);
        check(vpnUnknown.action == ProductCoreOwner.Action.BLOCK_UNKNOWN,
                "an unknown opposite-profile owner blocks selected-profile replacement");
        check(!vpnUnknown.shouldClean(RuntimeProfile.ROOT)
                        && !vpnUnknown.shouldClean(RuntimeProfile.VPN),
                "blocked global ownership audit selects no unproven profile for deletion");
        ProductCoreOwner.GlobalDecision repairedFresh = ProductCoreOwner.decideGlobalForStart(
                RuntimeProfile.ROOT, rootAbsent, vpnAbsent, false,
                ProductCoreOwner.ProcessState.GONE);
        check(repairedFresh.action == ProductCoreOwner.Action.FRESH_START,
                "after exact residue repair the next explicit start is fresh");

        try {
            Path ownerDirectory = Files.createTempDirectory("sakamoto-owner-atomic");
            java.io.File ownerFile = ownerDirectory.resolve(ProductCoreOwner.RECORD_FILE).toFile();
            expected.write(ownerFile);
            java.io.File candidate = ownerDirectory.resolve(
                    ".owner.properties.interrupted.tmp").toFile();
            Files.write(candidate.toPath(), "incomplete\n".getBytes(StandardCharsets.US_ASCII));
            check(expected.sameInstallation(ProductCoreOwner.OwnerRecord.read(ownerFile)),
                    "an interrupted owner candidate leaves the previous complete record readable");
            ProductCoreOwner.OwnerRecord replacement = ProductCoreOwner.OwnerRecord.create(
                    43L, "01234567-0123-0123-0123-0123456789ad", RuntimeProfile.ROOT,
                    expected.runtimePath, expected.apiSocket, expected.artifactId, "vpp-r2");
            Files.deleteIfExists(candidate.toPath());
            Files.deleteIfExists(ownerFile.toPath());
            java.io.File pending = ownerDirectory.resolve(
                    ".owner.properties.pending.tmp").toFile();
            Files.write(pending.toPath(), replacement.encode().getBytes(StandardCharsets.US_ASCII));
            check(ProductCoreOwner.isInterruptedPublicationOnly(ownerDirectory.toFile()),
                    "a candidate-only profile is explicitly repairable");
            check(replacement.sameInstallation(
                            ProductCoreOwner.OwnerRecord.readPending(ownerFile)),
                    "a complete owner candidate can be audited after a pre-rename interruption");
            java.io.File duplicatePending = ownerDirectory.resolve(
                    ".owner.properties.duplicate.tmp").toFile();
            Files.write(duplicatePending.toPath(), replacement.encode()
                    .getBytes(StandardCharsets.US_ASCII));
            boolean duplicateRejected = false;
            try {
                ProductCoreOwner.OwnerRecord.readPending(ownerFile);
            } catch (IOException expectedDuplicate) {
                duplicateRejected = true;
            }
            check(duplicateRejected, "duplicate owner candidates are rejected fail-closed");
            Files.deleteIfExists(duplicatePending.toPath());
            replacement.write(ownerFile);
            check(replacement.sameInstallation(ProductCoreOwner.OwnerRecord.read(ownerFile))
                            && replacement.revision.equals(
                            ProductCoreOwner.OwnerRecord.read(ownerFile).revision),
                    "atomic owner replacement publishes one complete new record");
            java.io.File startup = ownerDirectory.resolve("startup.conf").toFile();
            Files.write(startup.toPath(), "old-startup\n".getBytes(StandardCharsets.UTF_8));
            java.io.File startupCandidate = ownerDirectory.resolve(
                    ".startup.conf.interrupted.tmp").toFile();
            Files.write(startupCandidate.toPath(), "incomplete\n".getBytes(StandardCharsets.UTF_8));
            check("old-startup\n".equals(new String(Files.readAllBytes(startup.toPath()),
                    StandardCharsets.UTF_8)),
                    "an interrupted startup candidate leaves the previous complete file readable");
            ProductCoreOwner.writeAtomic(startup, "new-startup\n".getBytes(StandardCharsets.UTF_8));
            check("new-startup\n".equals(new String(Files.readAllBytes(startup.toPath()),
                    StandardCharsets.UTF_8)),
                    "startup configuration uses the same atomic file publication seam");
            Files.deleteIfExists(candidate.toPath());
            Files.deleteIfExists(pending.toPath());
            Files.deleteIfExists(duplicatePending.toPath());
            Files.deleteIfExists(startupCandidate.toPath());
            Files.deleteIfExists(ownerFile.toPath());
            Files.deleteIfExists(startup.toPath());
            Files.deleteIfExists(ownerDirectory);
        } catch (Exception error) {
            throw new AssertionError("atomic owner publication could not be checked", error);
        }

        String globalCommand = ProductCoreOwner.buildGlobalProcessAuditCommand(
                "/data/app/example/lib/arm64-v8a/libvpp_runtime.so", "10123");
        check(globalCommand.contains("expected_uid='10123'"),
                "global owner audit filters unregistered candidates to the app UID first");
        check(!globalCommand.contains("SAKAMOTO_VPP_OWNER_TOKEN="),
                "global owner audit does not require a registered owner token");
        check(globalCommand.contains("readlink")
                        && globalCommand.contains("libvpp_runtime.so"),
                "global owner audit checks the Product Core executable identity");
        check(globalCommand.contains("-v audit_pid=\"$$\"")
                        && globalCommand.contains("$1 != audit_pid")
                        && globalCommand.contains("$3 != \"ps\""),
                "global owner audit excludes its shell and known ps helper row");
        check(globalCommand.contains("-v executable='/data/app/example/lib/arm64-v8a/libvpp_runtime.so'"),
                "global owner audit carries the product executable into the ps prefilter");
        check(globalCommand.contains("index(args, executable) > 0"),
                "global owner audit skips unrelated UID processes before proc exe reads");
        check(globalCommand.contains("if [ ! -e \"$proc\" ]; then continue; fi;"),
                "global owner audit ignores a process that vanished before readlink");
        check(globalCommand.contains("*/'libvpp_runtime.so (deleted)'"),
                "global owner audit catches a still-live Product Core process after APK upgrade");
        try {
            Path globalScript = Files.createTempFile("sakamoto-product-global-owner-audit", ".sh");
            try {
                Files.write(globalScript, globalCommand.getBytes(StandardCharsets.UTF_8));
                Process syntax = new ProcessBuilder("sh", "-n", globalScript.toString())
                        .redirectErrorStream(true).start();
                check(syntax.waitFor() == 0,
                        "global Product Core executable audit command is valid POSIX shell");
            } finally {
                Files.deleteIfExists(globalScript);
            }
        } catch (Exception error) {
            throw new AssertionError("global Product Core audit syntax could not be checked", error);
        }
        check(ProductCoreOwner.ProcessState.LIVE
                        == ProductCoreOwner.processState(0, "PRODUCT_OWNER_COUNT=1\n"),
                "one unregistered exact executable is live");
        check(ProductCoreOwner.ProcessState.GONE
                        == ProductCoreOwner.processState(0, "PRODUCT_OWNER_COUNT=0\n"),
                "zero global executable matches permits fresh evaluation");
        check(ProductCoreOwner.ProcessState.UNKNOWN
                        == ProductCoreOwner.processState(125, "PRODUCT_OWNER_AUDIT_ERROR=ps\n"),
                "global executable scan failure is unknown rather than fresh");

        String command = ProductCoreOwner.buildProcessAuditCommand(expected,
                "/data/app/example/lib/arm64-v8a/libvpp_runtime.so", "10123");
        check(command.contains("SAKAMOTO_VPP_OWNER_TOKEN=" + expected.token),
                "owner audit checks the exact generation token");
        check(command.contains("SAKAMOTO_PRODUCT_GENERATION=42"),
                "owner audit checks the exact generation");
        check(command.contains("SAKAMOTO_VPP_RUNTIME_DIR=" + expected.runtimePath),
                "owner audit checks the exact runtime directory");
        check(command.contains("SAKAMOTO_RUNTIME_PROFILE=root"),
                "owner audit checks the exact runtime profile");
        check(command.contains("ps -A -o PID,UID,args"),
                "owner audit obtains the current-UID filter before proc reads");
        check(command.contains("expected_uid='10123'"),
                "owner audit filters candidates to the app UID first");
        check(command.contains("api.sock"),
                "owner audit carries the exact API socket identity");
        check(command.contains("-v audit_pid=\"$$\"")
                        && command.contains("$1 != audit_pid")
                        && command.contains("$3 != \"ps\""),
                "owner audit excludes its shell and known ps helper row");
        check(command.contains("-v executable='/data/app/example/lib/arm64-v8a/libvpp_runtime.so'")
                        && command.contains("-v startup='/data/user/0/example/files/profiles/root/vpp/startup.conf'"),
                "owner audit carries product executable and startup into the ps prefilter");
        check(command.contains("index(args, executable) > 0 || index(args, startup) > 0"),
                "owner audit skips unrelated UID processes before proc exe reads");
        check(command.contains("if [ ! -e \"$proc\" ]; then continue; fi;"),
                "owner audit ignores a process that vanished before readlink");
        check(command.contains("*/'libvpp_runtime.so (deleted)'"),
                "owner audit catches a still-live generation owner after APK upgrade");
        try {
            Path script = Files.createTempFile("sakamoto-product-owner-audit", ".sh");
            try {
                Files.write(script, command.getBytes(StandardCharsets.UTF_8));
                Process syntax = new ProcessBuilder("sh", "-n", script.toString())
                        .redirectErrorStream(true).start();
                check(syntax.waitFor() == 0,
                        "Product Core owner audit command is valid POSIX shell");
            } finally {
                Files.deleteIfExists(script);
            }
        } catch (Exception error) {
            throw new AssertionError("Product Core owner audit syntax could not be checked", error);
        }
        check(ProductCoreOwner.ProcessState.LIVE
                        == ProductCoreOwner.processState(0, "PRODUCT_OWNER_COUNT=1\n"),
                "one exact process audit match is live");
        check(ProductCoreOwner.ProcessState.GONE
                        == ProductCoreOwner.processState(0, "PRODUCT_OWNER_COUNT=0\n"),
                "zero process audit matches proves gone");
        check(ProductCoreOwner.ProcessState.UNKNOWN
                        == ProductCoreOwner.processState(125, ""),
                "audit command failure is unknown rather than gone");
        check(ProductCoreOwner.ProcessState.UNKNOWN
                        == ProductCoreOwner.processState(0, "PRODUCT_OWNER_COUNT=2\n"),
                "multiple process matches are unknown rather than adoptable");
    }

    private static void applicationSubjectIdentityIsCompleteUidOnly() {
        ApplicationSubjectId owner = ApplicationSubjectId.fromUid(10001);
        ApplicationSubjectId workProfileOwner = ApplicationSubjectId.fromUid(1010001);
        check(owner.userId == 0, "primary user is derived from complete Linux UID");
        check(workProfileOwner.userId == 10, "work profile user is derived from UID");
        check(owner.appId == workProfileOwner.appId,
                "same package appId can exist under different users");
        check(!owner.equals(workProfileOwner),
                "same package across users has distinct ApplicationSubjectId");
        check("android.uid:10001".equals(owner.encode()),
                "subject identity encodes only the Android UID variant");
        check(!owner.encode().contains("com.example"),
                "package metadata is not part of hot-path policy identity");
        check(ApplicationSubjectId.fromUid(1000).appId == 1000,
                "complete Linux UID identity does not discard system package UIDs");
    }

    private static void applicationProtocolCatalogOwnsStablePolicyIdentity() {
        check(ApplicationProtocolCatalog.CATALOG_VERSION == 1,
                "catalog version is a build-time diagnostic version");
        check(ApplicationProtocolCatalog.ID_DNS == 1001
                        && ApplicationProtocolCatalog.ID_HTTP == 1002
                        && ApplicationProtocolCatalog.ID_TLS == 1003
                        && ApplicationProtocolCatalog.ID_QUIC == 1004,
                "catalog ids are project-owned and not qDPI/libprotoident ordinals");
        check(ApplicationProtocolCatalog.byKey("http").id == ApplicationProtocolCatalog.ID_HTTP,
                "lowercase ApplicationProtocolKey resolves to stable id");
        check(ApplicationProtocolCatalog.byMigrationAlias("ssl").id
                        == ApplicationProtocolCatalog.ID_TLS,
                "rename/migration alias resolves explicitly without changing the key mapping");
        check(ApplicationProtocolCatalog.byProviderAlias("lpi:http").id
                        == ApplicationProtocolCatalog.ID_HTTP,
                "provider alias maps recognition evidence without becoming policy identity");
        check(ApplicationProtocolCatalog.byKey("lpi:http") == null,
                "provider-prefixed names are not ApplicationProtocolKey values");
        check(ApplicationProtocolCatalog.byKey("reserved-1000") != null
                        && !ApplicationProtocolCatalog.byKey("reserved-1000").active(),
                "deleted ids stay as reserved/tombstone entries");
        List<Integer> web = ApplicationProtocolCatalog.expandCategory("web");
        check(web.size() == 3
                        && web.contains(Integer.valueOf(ApplicationProtocolCatalog.ID_HTTP))
                        && web.contains(Integer.valueOf(ApplicationProtocolCatalog.ID_TLS))
                        && web.contains(Integer.valueOf(ApplicationProtocolCatalog.ID_QUIC)),
                "category selector expands to exact active protocol ids at Apply");
        check(ApplicationProtocolCatalog.expandCategory("reserved-1000").isEmpty(),
                "category is not a protocol result or hierarchy");
    }

    private static void runtimeHealthAndCatalogExposeStableUserFacingSeams() {
        CapabilitySet capabilities = CapabilitySet.androidL4(true, true);
        check(capabilities.rootProfile && capabilities.vpnProfile
                        && capabilities.profileSwitching && capabilities.networkGate
                        && capabilities.l4Rules && capabilities.activity
                        && !capabilities.protocolRules,
                "Android L4 capability set is explicit and protocol rules remain future work");

        RuntimeSnapshot running = RuntimeSnapshot.running(RuntimeProfile.VPN,
                "control-vnext", "1", "runtime", "arm64", "ok", 4242L, 9L);
        RuntimeSummary summary = RuntimeSummary.fromSnapshot(running, capabilities);
        check(summary.selectedProfile == RuntimeProfile.VPN
                        && RuntimeSnapshot.STATE_RUNNING.equals(summary.state)
                        && summary.healthyForPolicyApply()
                        && !summary.healthIssue.present(),
                "RuntimeSummary projects running profile without exposing runtime internals");

        RuntimeSummary paused = RuntimeSummary.fromSnapshot(
                RuntimeSnapshot.paused(RuntimeProfile.ROOT, 10L), capabilities);
        check(paused.paused
                        && HealthIssue.CATEGORY_PAUSED.equals(paused.healthIssue.category)
                        && paused.healthIssue.action.contains("Resume protection"),
                "HealthIssue maps user pause to an actionable product state");
        RuntimeSummary permission = RuntimeSummary.fromSnapshot(
                RuntimeSnapshot.error(RuntimeProfile.ROOT, "", "", "", "",
                        "root_authorization_required", "Root permission missing",
                        false, -1L), capabilities);
        check(HealthIssue.CATEGORY_PERMISSION.equals(permission.healthIssue.category),
                "HealthIssue maps permission failure without calling it a runtime crash");
        RuntimeSummary invalidSource = RuntimeSummary.fromSnapshot(
                RuntimeSnapshot.error(RuntimeProfile.ROOT, "", "", "", "",
                        "rule_configuration_not_active", "Saved configuration requires correction",
                        true, -1L), capabilities);
        check(HealthIssue.CATEGORY_APPLY_FAILURE.equals(invalidSource.healthIssue.category)
                        && invalidSource.healthIssue.action.contains("saved rules")
                        && !invalidSource.healthIssue.action.contains("previous snapshot"),
                "startup policy failure asks for online correction, not runtime cleanup or a nonexistent snapshot");
        RuntimeSummary repairedSource = RuntimeSummary.fromSnapshot(
                RuntimeSnapshot.error(RuntimeProfile.VPN, "", "", "", "",
                        "capture_not_started", "Policy ready", true, -1L), capabilities);
        check("start_required".equals(repairedSource.healthIssue.category)
                        && repairedSource.healthIssue.action.contains("Start"),
                "repaired policy awaits explicit Start without implying a runtime fault or automatic recovery");
        RuntimeSummary transport = RuntimeSummary.fromSnapshot(
                RuntimeSnapshot.error(RuntimeProfile.VPN, "", "", "", "",
                        "vpn_hev_transport_start_failed", "HEV failed",
                        false, -1L), capabilities);
        check(HealthIssue.CATEGORY_TRANSPORT_FAILURE.equals(transport.healthIssue.category),
                "HealthIssue keeps VPN transport failures separate from policy verdicts");
        RuntimeSummary runtimeFault = RuntimeSummary.fromSnapshot(
                RuntimeSnapshot.error(RuntimeProfile.ROOT, "", "", "", "",
                        "cleanup_failed", "profile residue remains",
                        true, 4242L), capabilities);
        check(HealthIssue.CATEGORY_RUNTIME_FAULT.equals(runtimeFault.healthIssue.category),
                "HealthIssue maps cleanup failures to runtime fault state");
        RuntimeSummary recovery = RuntimeSummary.fromSnapshot(
                RuntimeSnapshot.error(RuntimeProfile.ROOT, "", "", "", "",
                        "runtime_auto_recovery_pending", "recovering",
                        true, 4242L), capabilities);
        check(recovery.recovering
                        && HealthIssue.CATEGORY_RECOVERY.equals(recovery.healthIssue.category),
                "HealthIssue maps recovery into a distinct recovery state");
        HealthIssue applyFailure = HealthIssue.applyFailure(
                "product_policy_runtime_unavailable", "runtime is unavailable");
        check(HealthIssue.CATEGORY_APPLY_FAILURE.equals(applyFailure.category)
                        && applyFailure.action.contains("previous snapshot"),
                "apply failure keeps the previous snapshot visible");

        ApplicationSubjectId primary = ApplicationSubjectId.fromUid(10001);
        ApplicationSubjectId work = ApplicationSubjectId.fromUid(1010001);
        ApplicationCatalogEntry ownerEntry = new ApplicationCatalogEntry(primary,
                "com.example.mail", "Mail", "icon:mail/u0", 0, "Owner", true);
        ApplicationCatalogEntry workEntry = new ApplicationCatalogEntry(work,
                "com.example.mail", "Mail", "icon:mail/u10", 10, "Work", true);
        check(ownerEntry.packageName.equals(workEntry.packageName)
                        && !ownerEntry.subjectId.equals(workEntry.subjectId)
                        && !ownerEntry.iconToken.equals(workEntry.iconToken)
                        && workEntry.toString().contains("1010001")
                        && !workEntry.subjectId.encode().contains("icon:"),
                "catalog selector keeps full profile UIDs separate from package and icon metadata");
    }

    private static void releaseDiagnosticsExportIsDesensitizedAndFeedbackReady() {
        ApplicationSubjectId subject = ApplicationSubjectId.fromUid(1010001);
        RuntimeSnapshot runtime = RuntimeSnapshot.running(RuntimeProfile.VPN,
                "control-vnext", "1", "runtime-arm64", "arm64", "ok", 4242L, 9L);
        ApplicationCatalogEntry row = new ApplicationCatalogEntry(subject, "com.example.mail",
                "Mail", "icon:mail/u10", subject.userId, "Work", true);
        String export = ReleaseDiagnosticsExport.format(runtime, row,
                123456789L);
        check(export.contains("schema=sakamoto.android_l4.release_diagnostics.v2"),
                "release diagnostics schema is stable");
        check(export.contains("privacy=desensitized_no_payload_no_keys")
                        && export.contains("payload=not_exported")
                        && export.contains("keys=not_exported"),
                "release diagnostics declares desensitized no-payload/no-key policy");
        check(export.contains("runtime.profile=vpn")
                        && export.contains("runtime.coreHealth=ok")
                        && export.contains("runtime.abi=arm64")
                        && export.contains("selected.subject=" + subject.encode())
                        && export.contains("health.category="),
                "release diagnostics includes bounded troubleshooting facts");
        check(export.contains("feedback.bug=Bug report")
                        && export.contains("feedback.compatibility=Compatibility report")
                        && export.contains("feedback.feature=Feature request")
                        && export.contains("feedback.help=Help request"),
                "release diagnostics exposes all S59 feedback routes");
        check(!export.contains("payload bytes") && !export.contains("apiKey")
                        && !export.contains("signingKey"),
                "release diagnostics does not expose raw payloads or secret labels");
        check(ReleaseDiagnosticsExport.feedbackSummary().contains("Bug report")
                        && ReleaseDiagnosticsExport.feedbackSummary().contains(
                        "Compatibility report"),
                "feedback summary is user-findable from the UI action");
    }

    private static void check(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }

    private static void expectIllegalArgument(String message, ThrowingRunnable action) {
        try {
            action.run();
            throw new AssertionError(message);
        } catch (IllegalArgumentException expected) {
            // Expected fail-closed validation.
        } catch (Exception error) {
            throw new AssertionError(message + ": " + error);
        }
    }

    private static Map<String, String> map(String... values) {
        if (values.length % 2 != 0) {
            throw new IllegalArgumentException("map helper requires key/value pairs");
        }
        Map<String, String> out = new LinkedHashMap<>();
        for (int i = 0; i < values.length; i += 2) {
            out.put(values[i], values[i + 1]);
        }
        return out;
    }

    private interface ThrowingRunnable {
        void run() throws Exception;
    }
}
