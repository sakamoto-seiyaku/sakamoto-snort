package com.sakamoto.snort.androidruntime.debug.control;

import android.content.Intent;

import com.sakamoto.snort.androidruntime.RuntimeControlProtocol;
import com.sakamoto.snort.androidruntime.RuntimeProfile;

/** Shared priority and fault extras for headless and visible debug commands. */
public final class DebugIntentArgs {
    private static final String EXTRA_RUNTIME_START = "runtimeStart";
    private static final String EXTRA_RUNTIME_STOP = "runtimeStop";
    private static final String EXTRA_RUNTIME_PAUSE = "runtimePause";
    private static final String EXTRA_RUNTIME_RESUME = "runtimeResume";
    private static final String EXTRA_RUNTIME_PROFILE = "runtimeProfile";
    private static final String EXTRA_RUNTIME_CLEANUP_FAULT = "runtimeCleanupFault";
    private static final String EXTRA_RUNTIME_ROOT_NFQUEUE_FAULT_MODE =
            "runtimeRootNfqueueFaultMode";
    private static final String EXTRA_RUNTIME_VPN_FAULT_MODE =
            "runtimeVpnFaultMode";
    private static final String EXTRA_RUNTIME_VPN_FAULT_EVENT =
            "runtimeVpnFaultEvent";
    private static final String EXTRA_DEBUG_REFRESH = "debugRefresh";

    public enum Action { PAUSE, RESUME, STOP, START, NONE }

    public final Action action;
    public final String profile;
    public final String rootNfqueueFaultMode;
    public final String vpnFaultMode;
    public final String workerCpuIds;
    public final String tunIoCpuId;
    public final boolean refresh;
    final Boolean cleanup;
    final boolean hasRootFault;
    final boolean hasVpnFault;
    final boolean hasVpnEvent;
    final String vpnEvent;

    public DebugIntentArgs(Intent intent) {
        if (intent.getBooleanExtra(EXTRA_RUNTIME_PAUSE, false)) action = Action.PAUSE;
        else if (intent.getBooleanExtra(EXTRA_RUNTIME_RESUME, false)) action = Action.RESUME;
        else if (intent.getBooleanExtra(EXTRA_RUNTIME_STOP, false)) action = Action.STOP;
        else if (intent.getBooleanExtra(EXTRA_RUNTIME_START, false)) action = Action.START;
        else action = Action.NONE;
        profile = intent.getStringExtra(EXTRA_RUNTIME_PROFILE);
        workerCpuIds = intent.getStringExtra(RuntimeControlProtocol.EXTRA_WORKER_CPU_IDS);
        tunIoCpuId = intent.getStringExtra(RuntimeControlProtocol.EXTRA_TUN_IO_CPU_ID);
        refresh = intent.getBooleanExtra(EXTRA_DEBUG_REFRESH, false);
        rootNfqueueFaultMode = intent.getStringExtra(EXTRA_RUNTIME_ROOT_NFQUEUE_FAULT_MODE);
        vpnFaultMode = intent.getStringExtra(EXTRA_RUNTIME_VPN_FAULT_MODE);
        cleanup = intent.hasExtra(EXTRA_RUNTIME_CLEANUP_FAULT)
                ? intent.getBooleanExtra(EXTRA_RUNTIME_CLEANUP_FAULT, false) : null;
        hasRootFault = intent.hasExtra(EXTRA_RUNTIME_ROOT_NFQUEUE_FAULT_MODE);
        hasVpnFault = intent.hasExtra(EXTRA_RUNTIME_VPN_FAULT_MODE);
        hasVpnEvent = intent.hasExtra(EXTRA_RUNTIME_VPN_FAULT_EVENT);
        vpnEvent = intent.getStringExtra(EXTRA_RUNTIME_VPN_FAULT_EVENT);
    }

    public RuntimeProfile requestedProfile() {
        return RuntimeProfile.VPN.wireName.equalsIgnoreCase(profile)
                ? RuntimeProfile.VPN : RuntimeProfile.ROOT;
    }
}
