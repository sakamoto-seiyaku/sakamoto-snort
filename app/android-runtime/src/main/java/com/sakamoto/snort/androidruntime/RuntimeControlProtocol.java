package com.sakamoto.snort.androidruntime;

/** Stable, versioned product-control vocabulary shared by the Activity and service. */
public final class RuntimeControlProtocol {
    public static final String ACTION_OBSERVATION_QUERY = "observation_query";
    public static final int VERSION = 1;
    public static final String NAME = "android-runtime-control/v1";

    public static final String ACTION_START = "start";
    public static final String ACTION_QUERY = "query";
    public static final String ACTION_COMPLETE_RULE_CONFIG = "complete_rule_config";
    public static final String ACTION_RULE_IMPORT = "rule_import";
    public static final String ACTION_SNI_QUERY = "sni_query";
    public static final String ACTION_RULE_CONFIG = "rule_config";
    public static final String ACTION_STOP = "stop";
    public static final String ACTION_PROTECTION_PAUSE = "protection_pause";
    public static final String ACTION_PROTECTION_RESUME = "protection_resume";
    public static final String ACTION_PRODUCT_PROFILE_QUERY = "product_profile_query";
    public static final String ACTION_PRODUCT_PROFILE_SELECT = "product_profile_select";
    public static final String ACTION_PRODUCT_SET_NETWORK_GATE =
            "product_set_network_gate";

    public static final String EXTRA_PROTOCOL_VERSION = "runtimeControlProtocolVersion";
    public static final String EXTRA_ACTION = "runtimeControlAction";
    /** Starting slot for the bounded current-flow page in an observation query. */
    public static final String EXTRA_OBSERVATION_CURSOR = "observationCursor";
    static final String EXTRA_PROFILE_REPLY = "runtimeProfileReply";
    static final String EXTRA_PROFILE_ERROR = "runtimeProfileError";
    public static final String EXTRA_PROFILE = "runtimeProfile";
    /** Optional START-only experimental placement: worker 0, then worker 1. */
    public static final String EXTRA_WORKER_CPU_IDS = "runtimeWorkerCpuIds";
    public static final String EXTRA_TUN_IO_CPU_ID = "runtimeTunIoCpuId";
    public static final String EXTRA_APPLICATION_SUBJECT = "applicationSubjectId";
    public static final String EXTRA_NETWORK_CONTEXT = "networkContext";
    public static final String EXTRA_NETWORK_GATE_BLOCKED = "networkGateBlocked";
    public static final String EXTRA_REQUEST_ID = "runtimeRequestId";
    /** Monotonic elapsed ordering lets the service discard delayed stale stop intents. */
    public static final String EXTRA_REQUEST_TIME_MILLIS = "runtimeRequestTimeMillis";
    /** Debug-only fault seam; ignored unless the app is debuggable. */
    public static final String EXTRA_CLEANUP_FAULT = "runtimeCleanupFault";
    /** Debug-only Root NFQUEUE fault mode; ignored unless the app is debuggable. */
    public static final String EXTRA_ROOT_NFQUEUE_FAULT_MODE =
            "runtimeRootNfqueueFaultMode";
    /** Debug-only VPN fault mode; ignored unless the app is debuggable. */
    public static final String EXTRA_VPN_FAULT_MODE =
            "runtimeVpnFaultMode";
    /** Debug-only VPN lifecycle/fd event; ignored unless the app is debuggable. */
    public static final String EXTRA_VPN_FAULT_EVENT =
            "runtimeVpnFaultEvent";
    private RuntimeControlProtocol() {}
}
