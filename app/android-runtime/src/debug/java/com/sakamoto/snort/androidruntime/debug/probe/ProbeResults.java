package com.sakamoto.snort.androidruntime.debug.probe;

final class ProbeResults {
    private ProbeResults() {}

    static final class DebugTrafficProbeBinding {
        final String result;
        final long networkHandle;
        final String error;

        private DebugTrafficProbeBinding(String result, long networkHandle, String error) {
            this.result = result;
            this.networkHandle = networkHandle;
            this.error = error == null ? "" : error;
        }

        static DebugTrafficProbeBinding notRequested() {
            return new DebugTrafficProbeBinding("not_requested", -1L, "");
        }

        static DebugTrafficProbeBinding notAttempted() {
            return new DebugTrafficProbeBinding("not_attempted", -1L, "");
        }

        static DebugTrafficProbeBinding bound(long networkHandle) {
            return new DebugTrafficProbeBinding("bound", networkHandle, "");
        }

        static DebugTrafficProbeBinding failed(
                String result, long networkHandle, String error) {
            return new DebugTrafficProbeBinding(result, networkHandle, error);
        }

        boolean isBound() {
            return "bound".equals(result);
        }
    }

    static final class DebugUdpTrafficProbeResult {
        final String result;
        final String message;
        final String bindResult;
        final long bindNetworkHandle;
        final String bindError;
        final String nonce;
        final int requestBytes;
        final int responseBytes;

        DebugUdpTrafficProbeResult(String result, String message,
                                   DebugTrafficProbeBinding binding) {
            this(result, message, binding, "", 0, 0);
        }

        DebugUdpTrafficProbeResult(String result, String message,
                                   DebugTrafficProbeBinding binding, String nonce,
                                   int requestBytes, int responseBytes) {
            this.result = result == null ? "udp_probe_unknown" : result;
            this.message = message == null ? "" : message;
            this.bindResult = binding == null ? "unknown" : binding.result;
            this.bindNetworkHandle = binding == null ? -1L : binding.networkHandle;
            this.bindError = binding == null ? "" : binding.error;
            this.nonce = nonce == null ? "" : nonce;
            this.requestBytes = Math.max(0, requestBytes);
            this.responseBytes = Math.max(0, responseBytes);
        }
    }

    static final class DebugTrafficProbeResult {
        final String message;
        final String bindResult;
        final long bindNetworkHandle;
        final String bindError;
        final String nonce;
        final int requestBytes;
        final int responseBytes;

        DebugTrafficProbeResult(
                String message, String bindResult, long bindNetworkHandle, String bindError) {
            this(message, bindResult, bindNetworkHandle, bindError, "", 0, 0);
        }

        DebugTrafficProbeResult(
                String message, String bindResult, long bindNetworkHandle, String bindError,
                String nonce, int requestBytes, int responseBytes) {
            this.message = message;
            this.bindResult = bindResult == null ? "unknown" : bindResult;
            this.bindNetworkHandle = bindNetworkHandle;
            this.bindError = bindError == null ? "" : bindError;
            this.nonce = nonce == null ? "" : nonce;
            this.requestBytes = Math.max(0, requestBytes);
            this.responseBytes = Math.max(0, responseBytes);
        }
    }

    static final class DebugListenerProbeResult {
        final String result;
        final String message;
        final String nonce;
        final int requestBytes;
        final int responseBytes;
        final String remote;

        DebugListenerProbeResult(
                String result, String message, String nonce, int requestBytes,
                int responseBytes, String remote) {
            this.result = result == null ? "listener_unknown" : result;
            this.message = message == null ? "" : message;
            this.nonce = nonce == null ? "" : nonce;
            this.requestBytes = Math.max(0, requestBytes);
            this.responseBytes = Math.max(0, responseBytes);
            this.remote = remote == null ? "" : remote;
        }
    }

    static final class DebugDownloadProbeResult {
        final String result;
        final int bytes;
        final long elapsedMillis;
        final String message;

        DebugDownloadProbeResult(String result, int bytes, long elapsedMillis, String message) {
            this.result = result;
            this.bytes = bytes;
            this.elapsedMillis = elapsedMillis;
            this.message = message;
        }
    }
}
