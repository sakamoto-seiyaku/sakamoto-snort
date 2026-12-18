package com.sakamoto.snort.androidruntime;

import com.sakamoto.snort.androidruntime.support.ErrorMessages;
import com.sakamoto.snort.androidruntime.support.ShellArguments;

import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.util.Log;

import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.util.function.Consumer;
import java.io.IOException;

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

    private RuntimeDebugFaultHooks() {}

    private static boolean debuggable(RuntimeService service) {
        return (service.getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
    }

    static File t27ObservationStore(RuntimeService service) {
        File files = service.getFilesDir();
        return debuggable(service) && new File(files, "observation/t27-test.enabled").isFile()
                ? new File(files, "observation/t27-test/overall.json") : null;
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
                if (service.underlayNetworkTracker != null) {
                    setSnapshotMissing(service.underlayNetworkTracker, missing);
                }
            });
            return true;
        }
        return false;
    }

    private static void setSnapshotMissing(UnderlayNetworkTracker snapshots, boolean missing) {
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

    static Consumer<ProcessBuilder> launchEnvironment(RuntimeService service) {
        return builder -> applyEnvironment(service, builder);
    }

    private static void applyEnvironment(RuntimeService service, ProcessBuilder builder) {
        if (debuggable(service) && "vpn".equals(builder.environment().get("SAKAMOTO_RUNTIME_PROFILE"))) {
            builder.environment().put("SAKAMOTO_PRODUCT_VPN_TCP_TIERED_RING",
                    Log.isLoggable("SakamotoNoTieredRing", Log.DEBUG) ? "0" : "1");
            builder.environment().put("SAKAMOTO_PRODUCT_VPN_DIRECT_CONNECT",
                    Log.isLoggable("SakamotoNoDirectConnect", Log.DEBUG) ? "0" : "1");
            builder.environment().put("SAKAMOTO_PRODUCT_VPN_UDP_SEGMENT",
                    Log.isLoggable("SakamotoNoUdpSegment", Log.DEBUG) ? "0" : "1");
            builder.environment().put("SAKAMOTO_PRODUCT_HTTP_LAZY_COLD",
                    Log.isLoggable("SakamotoEagerHttpCold", Log.DEBUG) ? "0" : "1");
            builder.environment().put("SAKAMOTO_PRODUCT_VPN_TCP_ACK_SCHED",
                    Log.isLoggable("SakamotoNoAckSched", Log.DEBUG) ? "0" : "1");
            builder.environment().put("SAKAMOTO_PRODUCT_VPN_OWNER_LOCAL_RETURN",
                    Log.isLoggable("SakamotoCentralTunWrite", Log.DEBUG) ? "0"
                            : (Log.isLoggable("SakamotoAllLocalTunWrite", Log.DEBUG) ? "all" : "1"));
            builder.environment().put("SAKAMOTO_PRODUCT_VPN_ADMIT_HOLD",
                    Log.isLoggable("SakamotoNoAdmitHold", Log.DEBUG) ? "0" : "1");
            builder.environment().put("SAKAMOTO_PRODUCT_VPN_ADAPTIVE_ALLOC",
                    Log.isLoggable("SakamotoLegacyCaptureAlloc", Log.DEBUG) ? "0" : "1");
            builder.environment().put("SAKAMOTO_PRODUCT_HEV_PRESSURE_DRAIN",
                    Log.isLoggable("SakamotoNoPressureDrain", Log.DEBUG) ? "0" : "1");
            builder.environment().put("SAKAMOTO_PRODUCT_VPN_UDP_GRO",
                    Log.isLoggable("SakamotoNoUdpGro", Log.DEBUG) ? "0" : "1");
            builder.environment().put("SAKAMOTO_PRODUCT_HEV_MULTI_MSS_WRITE",
                    Log.isLoggable("SakamotoSingleMssWrite", Log.DEBUG) ? "0" : "1");
            builder.environment().put("SAKAMOTO_PRODUCT_HEV_ACK_REACTOR",
                    Log.isLoggable("SakamotoLegacyReactor", Log.DEBUG) ? "0" : "1");
            builder.environment().put("SAKAMOTO_PRODUCT_VPN_WINDOW_CREDIT",
                    Log.isLoggable("SakamotoPerPktCredit", Log.DEBUG) ? "0" : "1");
            builder.environment().put("SAKAMOTO_PRODUCT_VPN_CAPTURE_BUF_CACHE",
                    Log.isLoggable("SakamotoNoCaptureBufCache", Log.DEBUG) ? "0" : "1");
            builder.environment().put("SAKAMOTO_PRODUCT_PROTO_SPLIT_LUT",
                    Log.isLoggable("SakamotoUnifiedLut", Log.DEBUG) ? "0" : "1");
            builder.environment().put("SAKAMOTO_PRODUCT_VPN_REACTOR_HINT",
                    Log.isLoggable("SakamotoNoReactorHint", Log.DEBUG) ? "0" : "1");
            if (Log.isLoggable("SakamotoSmallAdmitHold", Log.DEBUG)) {
                builder.environment().put("SAKAMOTO_PRODUCT_VPN_ADMIT_HOLD_LIMIT", "16");
            } else if (Log.isLoggable("SakamotoAdmitHold64", Log.DEBUG)) {
                builder.environment().put("SAKAMOTO_PRODUCT_VPN_ADMIT_HOLD_LIMIT", "64");
            }
            if (Log.isLoggable("SakamotoUdpLutCap2", Log.DEBUG)) {
                builder.environment().put("SAKAMOTO_PRODUCT_UDP_LUT_CAP", "2");
            }
            String weights = "SAKAMOTO_PRODUCT_OWNER_WEIGHTS";
            if (!builder.environment().containsKey(weights)) {
                // The dedicated TUN worker is not a flow owner.
                String owners = builder.environment().get("SAKAMOTO_PRODUCT_OWNER_COUNT");
                if (Log.isLoggable("SakamotoEqualWeights", Log.DEBUG)) {
                    builder.environment().put(weights, String.join(",",
                            java.util.Collections.nCopies(Integer.parseInt(owners), "1")));
                } else if ("4".equals(owners) && Log.isLoggable("SakamotoMidWeight22", Log.DEBUG)) {
                    builder.environment().put(weights, "14,14,14,22");
                } else if ("4".equals(owners) && Log.isLoggable("SakamotoMidWeight25", Log.DEBUG)) {
                    builder.environment().put(weights, "13,13,13,25");
                }
            }
        }
        String directory = trustDirectory(service);
        if (directory != null) {
            builder.environment().put("SAKAMOTO_PRODUCT_DNS_TEST_TRUST_DIRECTORY", directory);
        }
        String fastIdleMs = debugFastIdleMs(service);
        if (fastIdleMs != null) {
            builder.environment().put("SAKAMOTO_PRODUCT_DEBUG_FAST_IDLE_MS", fastIdleMs);
        }
    }

    static String rootExports(RuntimeService service) {
        StringBuilder exports = new StringBuilder();
        if (!service.rootNfqueueFaultMode.isEmpty()) {
            exports.append("; export SAKAMOTO_PRODUCT_ROOT_NFQUEUE_FAULT_MODE=")
                    .append(ShellArguments.quote(service.rootNfqueueFaultMode));
        }
        if (debuggable(service)) {
            exports.append("; export SAKAMOTO_PRODUCT_ROOT_NFQUEUE_GSO=")
                    .append(Log.isLoggable("SakamotoNoRootGso", Log.DEBUG) ? "0" : "1");
        }
        String directory = trustDirectory(service);
        if (directory != null) {
            exports.append("; export SAKAMOTO_PRODUCT_DNS_TEST_TRUST_DIRECTORY=")
                    .append(ShellArguments.quote(directory));
        }
        String fastIdleMs = debugFastIdleMs(service);
        if (fastIdleMs != null) {
            exports.append("; export SAKAMOTO_PRODUCT_DEBUG_FAST_IDLE_MS=")
                    .append(ShellArguments.quote(fastIdleMs));
        }
        return exports.toString();
    }

    private static String debugFastIdleMs(RuntimeService service) {
        if (!debuggable(service)) {
            return null;
        }
        File trigger = new File(service.getFilesDir(), "observation/debug-fast-idle-ms.enabled");
        if (!trigger.isFile()) {
            return null;
        }
        long length = trigger.length();
        if (length == 0) {
            return "3000";
        }
        if (length > 16) {
            return null;
        }
        byte[] buffer = new byte[(int) length];
        try (FileInputStream in = new FileInputStream(trigger)) {
            int offset = 0;
            while (offset < buffer.length) {
                int read = in.read(buffer, offset, buffer.length - offset);
                if (read < 0) break;
                offset += read;
            }
            String raw = new String(buffer, 0, offset, StandardCharsets.US_ASCII).trim();
            if (raw.isEmpty()) {
                return "3000";
            }
            int ms = Integer.parseInt(raw);
            return (ms >= 500 && ms <= 30000) ? Integer.toString(ms) : null;
        } catch (IOException | NumberFormatException ignored) {
            return null;
        }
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
            VpnSocketBroker broker = service.vpnCapture.socketBroker(owner);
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
                    "VPN TUN fd was closed by the Debug fault event");
            return;
        }
        if ("native_crash".equals(normalized)) {
            Process process = service.vpp.process();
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
                        "VPN Product Core process was destroyed by the Debug native crash fault");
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
            File profile = service.ownership.profileDirectory(selected);
            ProductCoreOwner.OwnerRecord owner = service.ownership.readProductCoreOwner(profile);
            if (owner == null) {
                return false;
            }
            File nativeDir = new File(service.getApplicationInfo().nativeLibraryDir).getCanonicalFile();
            File vpp = new File(nativeDir, VppProcessSupervisor.VPP_BINARY).getCanonicalFile();
            long pid = service.ownership.auditProductCoreProcessPid(owner, vpp);
            if (pid <= 0L) {
                return false;
            }
            service.appendLog("debug vpn native crash fault=owner_kill pid=" + pid);
            service.ownership.runPlatformCommandStatus(owner.profile, "kill -KILL " + pid, 2L);
            return service.ownership.waitProductCoreOwnerGone(owner, vpp, VppProcessSupervisor.STOP_KILL_MILLIS);
        } catch (Exception error) {
            service.appendLog("debug vpn native crash owner_kill_failed=" + ErrorMessages.messageOf(error));
            return false;
        }
    }
}
