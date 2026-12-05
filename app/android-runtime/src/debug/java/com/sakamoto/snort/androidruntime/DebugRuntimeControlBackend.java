package com.sakamoto.snort.androidruntime;

import android.content.Context;
import android.content.Intent;

/** Debug Activity commands that are not available in the Release backend. */
final class DebugRuntimeControlBackend extends RuntimeControlBackend {
    public StartResult start(Context context, RuntimeProfile profile,
                             String rootNfqueueFaultMode) {
        return start(context, profile, rootNfqueueFaultMode, null);
    }

    public StartResult start(Context context, RuntimeProfile profile,
                             String rootNfqueueFaultMode, String vpnFaultMode) {
        return start(context, profile, rootNfqueueFaultMode, vpnFaultMode, null);
    }

    public StartResult start(Context context, RuntimeProfile profile,
                             String rootNfqueueFaultMode, String vpnFaultMode,
                             String workerCpuIds) {
        return start(context, profile, rootNfqueueFaultMode, vpnFaultMode,
                workerCpuIds, null);
    }

    public StartResult start(Context context, RuntimeProfile profile,
                             String rootNfqueueFaultMode, String vpnFaultMode,
                             String workerCpuIds, String tunIoCpuId) {
        return start(context, profile, rootNfqueueFaultMode, vpnFaultMode, workerCpuIds, tunIoCpuId, false);
    }

    public StartResult start(Context context, RuntimeProfile profile,
                             String rootNfqueueFaultMode, String vpnFaultMode,
                             String workerCpuIds, String tunIoCpuId, boolean dnsTestTrust) {
        if (!RuntimeService.notificationsReady(context)) {
            return StartResult.NOTIFICATION_REQUIRED;
        }
        Intent intent = requestIntent(context, RuntimeControlRequest.start(profile));
        if (dnsTestTrust) intent.putExtra("debugDnsTestTrust", true);
        applyWorkerPlacement(intent, workerCpuIds, tunIoCpuId);
        if (rootNfqueueFaultMode != null) {
            intent.putExtra(RuntimeDebugFaultHooks.EXTRA_ROOT_NFQUEUE_FAULT_MODE,
                    rootNfqueueFaultMode);
        }
        if (vpnFaultMode != null) {
            intent.putExtra(RuntimeDebugFaultHooks.EXTRA_VPN_FAULT_MODE, vpnFaultMode);
        }
        return startForeground(context, intent);
    }

    public void querySni(Context context, String nonce, int worker, int slot, long incarnation) {
        Intent intent = new Intent(context, RuntimeService.class)
                .setAction(RuntimeControlProtocol.ACTION_SNI_QUERY)
                .putExtra(RuntimeControlProtocol.EXTRA_PROTOCOL_VERSION, RuntimeControlProtocol.VERSION)
                .putExtra("sniNonce", nonce).putExtra("sniWorker", worker)
                .putExtra("sniSlot", slot).putExtra("sniIncarnation", incarnation);
        context.startService(intent);
    }

    /** Debug-only native allocator pressure; the service validates the request. */
    public StartResult startBufferPressureValidation(Context context, RuntimeProfile profile,
                                                       int buffers) {
        if (!RuntimeService.notificationsReady(context)) return StartResult.NOTIFICATION_REQUIRED;
        Intent intent = requestIntent(context, RuntimeControlRequest.start(profile));
        intent.putExtra("debugNativeBuffers", buffers);
        if (profile == RuntimeProfile.VPN) {
            intent.putExtra("debugVpnGraphValidation", true);
            intent.putExtra("debugVpnHevValidation", true);
        }
        context.startForegroundService(intent);
        return StartResult.ACCEPTED;
    }

    public StartResult startVpnGraphValidation(Context context) {
        return startVpnGraphValidation(context, false, false, false);
    }

    public StartResult startVpnGraphValidation(Context context, String tunIoCpuId) {
        return startVpnGraphValidation(context, false, false, false, null, 0,
                tunIoCpuId);
    }

    public StartResult startVpnHevValidation(Context context) {
        return startVpnGraphValidation(context, true, false, false);
    }

    public StartResult startVpnHevValidation(Context context, boolean unknownIdentity, boolean unknownContext) {
        return startVpnGraphValidation(context, true, unknownIdentity, unknownContext);
    }

    public StartResult startVpnHevValidation(Context context, boolean unknownIdentity,
                                              boolean unknownContext, String limits, int flowEntries) {
        return startVpnGraphValidation(context, true, unknownIdentity, unknownContext, limits, flowEntries);
    }

    public StartResult startVpnHevValidation(Context context, boolean unknownIdentity,
                                              boolean unknownContext, String limits, int flowEntries,
                                              String tunIoCpuId) {
        return startVpnHevValidation(context, unknownIdentity, unknownContext, limits,
                flowEntries, null, tunIoCpuId);
    }

    public StartResult startVpnHevValidation(Context context, boolean unknownIdentity,
                                              boolean unknownContext, String limits, int flowEntries,
                                              String workerCpuIds, String tunIoCpuId) {
        return startVpnGraphValidation(context, true, unknownIdentity, unknownContext,
                limits, flowEntries, workerCpuIds, tunIoCpuId);
    }

    private StartResult startVpnGraphValidation(Context context, boolean hev, boolean unknownIdentity, boolean unknownContext) {
        return startVpnGraphValidation(context, hev, unknownIdentity, unknownContext, null, 0);
    }

    private StartResult startVpnGraphValidation(Context context, boolean hev, boolean unknownIdentity,
                                                 boolean unknownContext, String limits, int flowEntries) {
        return startVpnGraphValidation(context, hev, unknownIdentity, unknownContext,
                limits, flowEntries, null);
    }

    private StartResult startVpnGraphValidation(Context context, boolean hev, boolean unknownIdentity,
                                                 boolean unknownContext, String limits, int flowEntries,
                                                 String tunIoCpuId) {
        return startVpnGraphValidation(context, hev, unknownIdentity, unknownContext,
                limits, flowEntries, null, tunIoCpuId);
    }

    private StartResult startVpnGraphValidation(Context context, boolean hev, boolean unknownIdentity,
                                                 boolean unknownContext, String limits, int flowEntries,
                                                 String workerCpuIds, String tunIoCpuId) {
        if (!RuntimeService.notificationsReady(context)) return StartResult.NOTIFICATION_REQUIRED;
        Intent intent = requestIntent(context, RuntimeControlRequest.start(RuntimeProfile.VPN));
        intent.putExtra("debugVpnGraphValidation", true);
        intent.putExtra("debugVpnHevValidation", hev);
        intent.putExtra("debugVpnHevUnknownIdentity", unknownIdentity);
        intent.putExtra("debugVpnHevUnknownContext", unknownContext);
        intent.putExtra("debugVpnHevLimits", limits);
        intent.putExtra("debugVpnFlowEntries", flowEntries);
        applyWorkerPlacement(intent, workerCpuIds, tunIoCpuId);
        context.startForegroundService(intent);
        return StartResult.ACCEPTED;
    }

    /** Debug-only seam used to prove replacement remains blocked on cleanup failure. */
    public void setCleanupFault(Context context, boolean enabled) {
        Intent intent = requestIntent(context, RuntimeControlRequest.query());
        intent.putExtra(RuntimeDebugFaultHooks.EXTRA_CLEANUP_FAULT, enabled);
        context.startService(intent);
    }

    public void setNetworkSnapshotMissing(Context context, boolean missing) {
        Intent intent = requestIntent(context, RuntimeControlRequest.query());
        intent.putExtra("debugNetworkSnapshotMissing", missing);
        context.startService(intent);
    }

    /** Debug-only seam used by S179 Root NFQUEUE fault/recovery acceptance. */
    public void setRootNfqueueFaultMode(Context context, String mode) {
        Intent intent = requestIntent(context, RuntimeControlRequest.query());
        intent.putExtra(RuntimeDebugFaultHooks.EXTRA_ROOT_NFQUEUE_FAULT_MODE,
                mode == null ? "" : mode);
        context.startService(intent);
    }

    /** Debug-only seam used by S185 VPN fault/recovery acceptance. */
    public void setVpnFaultMode(Context context, String mode) {
        Intent intent = requestIntent(context, RuntimeControlRequest.query());
        intent.putExtra(RuntimeDebugFaultHooks.EXTRA_VPN_FAULT_MODE,
                mode == null ? "" : mode);
        context.startService(intent);
    }

    /** Debug-only seam used by S185 to enter VPN revoke/TUN-close paths. */
    public void sendVpnFaultEvent(Context context, String event) {
        Intent intent = requestIntent(context, RuntimeControlRequest.query());
        intent.putExtra(RuntimeDebugFaultHooks.EXTRA_VPN_FAULT_EVENT,
                event == null ? "" : event);
        context.startService(intent);
    }
}
