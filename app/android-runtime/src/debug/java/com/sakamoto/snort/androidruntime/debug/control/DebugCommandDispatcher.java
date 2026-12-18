package com.sakamoto.snort.androidruntime.debug.control;

import android.content.Context;
import android.content.Intent;

import com.sakamoto.snort.androidruntime.DebugRuntimeControlBackend;
import com.sakamoto.snort.androidruntime.RuntimeControlProtocol;
import com.sakamoto.snort.androidruntime.RuntimeProfile;
import com.sakamoto.snort.androidruntime.debug.probe.GraphProbeLauncher;
import com.sakamoto.snort.androidruntime.debug.probe.TrafficCommands;

public final class DebugCommandDispatcher {
    private final Context context;
    private final DebugRuntimeControlBackend backend;
    private final GraphProbeLauncher graph;

    public DebugCommandDispatcher(Context context, DebugRuntimeControlBackend backend) {
        this.context = context;
        this.backend = backend;
        graph = new GraphProbeLauncher(context);
    }

    public boolean applyFaults(DebugIntentArgs args) {
        if (args.cleanup != null) backend.setCleanupFault(context, args.cleanup);
        if (args.hasRootFault) backend.setRootNfqueueFaultMode(context, args.rootNfqueueFaultMode);
        if (args.hasVpnFault) backend.setVpnFaultMode(context, args.vpnFaultMode);
        if (args.hasVpnEvent) backend.sendVpnFaultEvent(context, args.vpnEvent);
        return args.cleanup != null || args.hasRootFault || args.hasVpnFault || args.hasVpnEvent;
    }

    public boolean applyHeadlessControlIntent(Intent intent) {
        if (intent == null || TrafficCommands.hasInteractiveDebugExtras(intent)) {
            return false;
        }
        boolean handled = false;
        boolean debuggable = (context.getApplicationInfo().flags
                & android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0;
        if (debuggable && intent.hasExtra("debugNativeBuffers")) {
            backend.startBufferPressureValidation(context,
                    "vpn".equals(intent.getStringExtra("runtimeProfile"))
                            ? RuntimeProfile.VPN : RuntimeProfile.ROOT,
                    intent.getIntExtra("debugNativeBuffers", 0));
            handled = true;
        } else if (debuggable && intent.getBooleanExtra("debugVpnHevValidation", false)) {
            backend.startVpnHevValidation(context,
                    intent.getBooleanExtra("debugVpnHevUnknownIdentity", false),
                    intent.getBooleanExtra("debugVpnHevUnknownContext", false),
                    intent.getStringExtra("debugVpnHevLimits"),
                    intent.getIntExtra("debugVpnFlowEntries", 0),
                    intent.getStringExtra(RuntimeControlProtocol.EXTRA_WORKER_CPU_IDS),
                    intent.getStringExtra(RuntimeControlProtocol.EXTRA_TUN_IO_CPU_ID));
            handled = true;
        } else if (debuggable && intent.getBooleanExtra("debugVpnGraphValidation", false)) {
            backend.startVpnGraphValidation(context,
                    intent.getStringExtra(RuntimeControlProtocol.EXTRA_TUN_IO_CPU_ID));
            handled = true;
        }
        if (debuggable && graph.launch(intent)) handled = true;
        if (intent.hasExtra("debugNetworkSnapshotMissing")) {
            backend.setNetworkSnapshotMissing(context,
                    intent.getBooleanExtra("debugNetworkSnapshotMissing", false));
            handled = true;
        }
        DebugIntentArgs args = new DebugIntentArgs(intent);
        if (applyFaults(args)) handled = true;
        switch (args.action) {
            case PAUSE:
                backend.pauseProtection(context);
                break;
            case RESUME:
                backend.resumeProtection(context);
                break;
            case STOP:
                backend.stop(context);
                break;
            case START:
                backend.start(context, args.requestedProfile(), args.rootNfqueueFaultMode,
                        args.vpnFaultMode, args.workerCpuIds, args.tunIoCpuId,
                        debuggable && intent.getBooleanExtra("debugDnsTestTrust", false));
                break;
            case NONE:
                break;
        }
        if (args.refresh) backend.queryService(context);
        return handled || args.action != DebugIntentArgs.Action.NONE || args.refresh;
    }
}
