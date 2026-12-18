package com.sakamoto.snort.androidruntime.support;

public final class ErrorMessages {
    private ErrorMessages() {}

    public static String messageOf(Exception error) {
        String message = error.getMessage();
        return error.getClass().getSimpleName() + (message == null ? "" : ": " + message);
    }

    public static boolean rootRecoverableFailure(String code) {
        return "root_nfqueue_lane_failed".equals(code)
                || "root_nfqueue_fault_channel_failed".equals(code)
                || "unexpected_exit".equals(code)
                || "product_adapter_readiness_mismatch".equals(code)
                || "runtime_start_failed".equals(code)
                || "product_core_not_ready".equals(code)
                || "product_core_connect_failed".equals(code)
                || "product_core_session_missing".equals(code)
                || "product_core_query_failed".equals(code)
                || "health_process_exited".equals(code)
                || "health_handshake_failed".equals(code)
                || "root_nfqueue_hook_install_failed".equals(code);
    }
}
