package com.sakamoto.snort.androidruntime;

import android.content.Intent;
import android.content.pm.ApplicationInfo;

import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.util.Properties;

/** Debug-only inputs to the serialized RuntimeService lifecycle. */
final class RuntimeDebugFaultHooks {
    // Must be a Java constant: javac erases guarded Release call sites.
    static final boolean ENABLE_TEST_FAULTS = true;

    static final String EXTRA_CLEANUP_FAULT = "runtimeCleanupFault";
    static final String EXTRA_ROOT_NFQUEUE_FAULT_MODE =
            "runtimeRootNfqueueFaultMode";
    static final String EXTRA_VPN_FAULT_MODE =
            "runtimeVpnFaultMode";
    static final String EXTRA_VPN_FAULT_EVENT =
            "runtimeVpnFaultEvent";
    private static final String EXTRA_OBSERVATION_OPERATION = "observationOperation";

    private RuntimeDebugFaultHooks() {}

    private static boolean debuggable(RuntimeService service) {
        return (service.getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
    }

    static File t27ObservationStore(RuntimeService service) {
        File files = service.getFilesDir();
        return debuggable(service) && new File(files, "observation/t27-test.enabled").isFile()
                ? new File(files, "observation/t27-test/overall.json") : null;
    }

    static int readObservationOperation(RuntimeService service, Intent intent) {
        int operation = intent.getIntExtra(EXTRA_OBSERVATION_OPERATION, 0);
        if (operation < 0 || operation > 2 || (operation != 0 && !debuggable(service))) {
            return -1;
        }
        return operation;
    }

    static void writeObservationOperation(Intent intent, int operation) {
        intent.putExtra(EXTRA_OBSERVATION_OPERATION, operation);
    }

    static String s176ControlledLanResponse(RuntimeService service) {
        File file = new File(service.getFilesDir(), "debug/traffic-probe.properties");
        if (!file.isFile()) {
            return "not_matched";
        }
        Properties values = new Properties();
        try (FileInputStream input = new FileInputStream(file)) {
            values.load(input);
        } catch (IOException error) {
            return "not_matched";
        }
        String result = values.getProperty("result", "");
        return ("tcp_connect_succeeded".equals(result) || "tcp_echo_matched".equals(result))
                ? "matched" : "not_matched";
    }

    static boolean accept(RuntimeService service, Intent intent) {
        if (intent == null || !debuggable(service)) return false;
        if (intent.hasExtra(EXTRA_CLEANUP_FAULT)) {
            final boolean enabled = intent.getBooleanExtra(
                    EXTRA_CLEANUP_FAULT, false);
            service.enqueueLifecycle(() -> setCleanupFault(service, enabled));
        }
        if (intent.hasExtra(EXTRA_ROOT_NFQUEUE_FAULT_MODE)) {
            final String mode = intent.getStringExtra(
                    EXTRA_ROOT_NFQUEUE_FAULT_MODE);
            service.enqueueLifecycle(() -> setRootNfqueueFaultMode(service, mode));
        }
        if (intent.hasExtra(EXTRA_VPN_FAULT_MODE)) {
            final String mode = intent.getStringExtra(
                    EXTRA_VPN_FAULT_MODE);
            service.enqueueLifecycle(() -> setVpnFaultMode(service, mode));
        }
        final boolean hasVpnFaultEvent = intent.hasExtra(EXTRA_VPN_FAULT_EVENT);
        if (hasVpnFaultEvent) {
            final String event = intent.getStringExtra(
                    EXTRA_VPN_FAULT_EVENT);
            service.enqueueLifecycle(() -> handleVpnFaultEvent(service, event));
        }
        return hasVpnFaultEvent;
    }

    static boolean consumeQuery(RuntimeService service, Intent intent) {
        if (intent != null
                && intent.hasExtra("debugNetworkSnapshotMissing")
                && debuggable(service)) {
            final boolean missing = intent.getBooleanExtra("debugNetworkSnapshotMissing", false);
            service.enqueueLifecycle(() -> {
                if (service.platformNetworkSnapshots != null) {
                    setSnapshotMissing(service.platformNetworkSnapshots, missing);
                }
            });
            return true;
        }
        return false;
    }

    private static void setSnapshotMissing(PlatformNetworkSnapshots snapshots, boolean missing) {
        synchronized (snapshots) {
            if (!snapshots.active) return;
            snapshots.debugMissing = missing;
            snapshots.publish(missing ? "controlled_missing" : "controlled_restore");
        }
    }

    static void attach(String runtimePath, long generation, int rawFd, int controlledUid)
            throws IOException {
        if (NativeTunFdClient.call(runtimePath, generation, 1, rawFd, controlledUid) != 0) {
            throw new IOException("native TUN handoff rejected");
        }
    }

    static void applyEnvironment(RuntimeService service, ProcessBuilder builder) {
        String directory = trustDirectory(service);
        if (directory != null) {
            builder.environment().put("SAKAMOTO_PRODUCT_DNS_TEST_TRUST_DIRECTORY", directory);
        }
    }

    static String rootExports(RuntimeService service) {
        StringBuilder exports = new StringBuilder();
        if (!service.rootNfqueueFaultMode.isEmpty()) {
            exports.append("; export SAKAMOTO_PRODUCT_ROOT_NFQUEUE_FAULT_MODE=")
                    .append(RuntimeService.shellQuote(service.rootNfqueueFaultMode));
        }
        String directory = trustDirectory(service);
        if (directory != null) {
            exports.append("; export SAKAMOTO_PRODUCT_DNS_TEST_TRUST_DIRECTORY=")
                    .append(RuntimeService.shellQuote(directory));
        }
        return exports.toString();
    }

    private static String trustDirectory(RuntimeService service) {
        return service.dnsTestTrust && debuggable(service)
                ? new File(service.getFilesDir(), "dns-test-trust").getAbsolutePath() : null;
    }

    private static void setCleanupFault(RuntimeService service, boolean enabled) {
        service.cleanupFaultInjected = enabled;
        service.appendLog("debug cleanup fault=" + enabled);
    }

    private static void setRootNfqueueFaultMode(RuntimeService service, String mode) {
        String normalized = normalizeRootNfqueueFaultMode(mode);
        service.rootNfqueueFaultMode = normalized;
        service.appendLog("debug root nfqueue fault mode=" + normalized);
    }

    private static void setVpnFaultMode(RuntimeService service, String mode) {
        String normalized = normalizeVpnFaultMode(mode);
        service.vpnFaultMode = normalized;
        service.appendLog("debug vpn fault mode=" + normalized);
    }

    private static void handleVpnFaultEvent(RuntimeService service, String event) {
        String normalized = normalizeVpnFaultEvent(event);
        if (normalized.isEmpty()) {
            service.appendLog("ignored VPN fault event=" + event);
            return;
        }
        if (service.snapshot != null
                && RuntimeSnapshot.STATE_ERROR.equals(service.snapshot.state)
                && !service.snapshot.mayBeActive) {
            service.appendLog("ignored VPN fault event=" + normalized
                    + " after terminal error=" + service.snapshot.errorCode);
            return;
        }
        if ("revoke".equals(normalized)) {
            service.handleVpnAuthorizationRevoked("debug");
            return;
        }
        if (service.activeProfile != RuntimeProfile.VPN) {
            service.appendLog("ignored stale VPN fault event=" + normalized
                    + " activeProfile="
                    + (service.activeProfile == null ? "none" : service.activeProfile.wireName));
            return;
        }
        if ("broker_close0".equals(normalized) || "broker_close1".equals(normalized)) {
            int owner = "broker_close0".equals(normalized) ? 0 : 1;
            VpnSocketBroker broker = service.vpnSocketBrokers[owner];
            if (!service.vpnHevValidation || broker == null) {
                service.appendLog("s243 broker_fault=ignored owner=" + owner + " generation=" + service.generation);
                return;
            }
            service.appendLog("s243 broker_fault=channel_close owner=" + owner + " generation=" + service.generation);
            // Leave stopping unset so both peers see a channel failure.
            broker.closeChannel();
            return;
        }
        if ("close_tun".equals(normalized)) {
            RuntimeControlFdClient.AttachResult result = RuntimeControlFdClient.callJson(
                    185, "VPN_FAULT.CLOSE_TUN", new JSONObject());
            writeS185VpnFaultEventStatus(service, "tun_abnormal_close", result);
            if (!result.ok) {
                service.publishError(result.errorCode.isEmpty()
                                ? "vpn_tun_abnormal_close_failed" : result.errorCode,
                        result.errorMessage.isEmpty()
                                ? "VPN TUN fd abnormal-close fault did not reach Product Core"
                                : result.errorMessage,
                        service.currentMayBeActive(), ProductCoreLifecycle.UNKNOWN_PID);
                return;
            }
            service.failProductCoreGeneration("vpn_tun_abnormal_close",
                    "VPN TUN fd was closed by the S185 fault event");
            return;
        }
        if ("native_crash".equals(normalized)) {
            Process process = service.vppProcess;
            boolean crashIssued = false;
            if (process != null && process.isAlive()) {
                service.appendLog("debug vpn native crash fault=process_destroy_forcibly");
                process.destroyForcibly();
                crashIssued = true;
            } else {
                crashIssued = crashProductCoreOwnerProcess(service);
            }
            if (crashIssued || (service.snapshot != null && service.snapshot.isActive())) {
                service.failProductCoreGeneration("unexpected_exit",
                        "VPN Product Core process was destroyed by the S185 native crash fault");
            } else {
                service.publishError("vpn_native_process_not_running",
                        "VPN Product Core process is unavailable for native crash fault",
                        service.currentMayBeActive(), ProductCoreLifecycle.UNKNOWN_PID);
            }
            return;
        }
    }

    private static String normalizeRootNfqueueFaultMode(String mode) {
        String value = mode == null ? "" : mode.trim();
        if (value.isEmpty() || "none".equals(value)) {
            return "";
        }
        switch (value) {
            case "missing_identity":
            case "graph_submit_fail_open":
            case "verdict_failed_definite":
            case "verdict_outcome_unknown":
            case "duplicate_completion":
            case "stale_completion":
                return value;
            default:
                return "";
        }
    }

    private static String normalizeVpnFaultMode(String mode) {
        String value = mode == null ? "" : mode.trim();
        if (value.isEmpty() || "none".equals(value)) {
            return "";
        }
        switch (value) {
            case "establish_null":
            case "protect_false":
            case "bind_failed":
                return value;
            default:
                return "";
        }
    }

    private static String normalizeVpnFaultEvent(String event) {
        String value = event == null ? "" : event.trim();
        switch (value) {
            case "close_tun":
            case "revoke":
            case "native_crash":
            case "broker_close0":
            case "broker_close1":
                return value;
            default:
                return "";
        }
    }

    private static boolean crashProductCoreOwnerProcess(RuntimeService service) {
        RuntimeProfile selected = service.activeProfile == null ? RuntimeProfile.ROOT : service.activeProfile;
        try {
            File profile = service.profileDirectory(selected);
            ProductCoreOwner.OwnerRecord owner = service.readProductCoreOwner(profile);
            if (owner == null) {
                return false;
            }
            File nativeDir = new File(service.getApplicationInfo().nativeLibraryDir).getCanonicalFile();
            File vpp = new File(nativeDir, RuntimeService.VPP_BINARY).getCanonicalFile();
            long pid = service.auditProductCoreProcessPid(owner, vpp);
            if (pid <= 0L) {
                return false;
            }
            service.appendLog("debug vpn native crash fault=owner_kill pid=" + pid);
            service.runPlatformCommandStatus(owner.profile, "kill -KILL " + pid, 2L);
            return service.waitProductCoreOwnerGone(owner, vpp, RuntimeService.STOP_KILL_MILLIS);
        } catch (Exception error) {
            service.appendLog("debug vpn native crash owner_kill_failed=" + RuntimeService.messageOf(error));
            return false;
        }
    }

    private static void writeS185VpnFaultEventStatus(RuntimeService service, String event,
                                                      RuntimeControlFdClient.AttachResult nativeStatus) {
        JSONObject result = nativeStatus != null && nativeStatus.ok
                ? nativeStatus.result : new JSONObject();
        service.lastVpnFaultEvent = BoundedText.value(event, RuntimeSnapshot.MAX_TEXT_LENGTH);
        service.lastVpnFaultTunReady = result.optBoolean("tunReady", false);
        service.lastVpnFaultTransportFdAttached =
                result.optBoolean("transportFdAttached", false);
        service.lastVpnFaultInfrastructureFaults =
                result.optLong("vpnInfrastructureFaults", -1L);
        service.lastVpnFaultDuplicateOrStaleDrops =
                result.optLong("vpnDuplicateOrStaleDrops", -1L);
        String text = "schema=s185-vpn-fault-recovery/v1"
                + "\nstage=fault_event"
                + "\nprofile=vpn"
                + "\nfault_event=" + event
                + "\nvpn_fault_mode=" + service.vpnFaultMode
                + "\nvpn_status_available="
                + (nativeStatus != null && nativeStatus.ok ? "1" : "0")
                + "\nerrorCode="
                + (nativeStatus == null || nativeStatus.ok ? "" : nativeStatus.errorCode)
                + "\nerrorMessage="
                + (nativeStatus == null || nativeStatus.ok ? "" : nativeStatus.errorMessage)
                + "\nproduct.adapter_available="
                + (result.optBoolean("fdAttached", false)
                && result.optBoolean("transportFdAttached", false) ? "1" : "0")
                + "\ntunReady=" + result.optBoolean("tunReady", false)
                + "\ntransportFdAttached=" + result.optBoolean("transportFdAttached", false)
                + "\nvpn_tun_fd_attached=" + result.optLong("vpnTunFdAttached", 0L)
                + "\nvpn_infrastructure_faults="
                + result.optLong("vpnInfrastructureFaults", 0L)
                + "\nvpn_duplicate_or_stale_drops="
                + result.optLong("vpnDuplicateOrStaleDrops", 0L)
                + "\n";
        service.writeBestEffortEvidenceFile(RuntimeService.S185_VPN_FAULT_RECOVERY_STATUS, text);
    }
}
