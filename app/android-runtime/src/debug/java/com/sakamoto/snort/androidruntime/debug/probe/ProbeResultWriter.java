package com.sakamoto.snort.androidruntime.debug.probe;

import android.content.Context;

import com.sakamoto.snort.androidruntime.RuntimeControlBackend;
import com.sakamoto.snort.androidruntime.debug.probe.ProbeResults.DebugDownloadProbeResult;
import com.sakamoto.snort.androidruntime.debug.probe.ProbeResults.DebugListenerProbeResult;
import com.sakamoto.snort.androidruntime.debug.probe.ProbeResults.DebugTrafficProbeResult;
import com.sakamoto.snort.androidruntime.debug.probe.ProbeResults.DebugUdpTrafficProbeResult;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

final class ProbeResultWriter {
    private final Context context;
    private final RuntimeControlBackend backend;

    ProbeResultWriter(Context context, RuntimeControlBackend backend) {
        this.context = context;
        this.backend = backend;
    }

    private static final String DEBUG_TRAFFIC_PROBE_RESULT_PATH =
            "debug/traffic-probe.properties";
    private static final String DEBUG_UDP_TRAFFIC_PROBE_RESULT_PATH =
            "debug/udp-traffic-probe.properties";
    private static final String DEBUG_TCP_LISTENER_RESULT_PATH =
            "debug/tcp-listener.properties";
    private static final String DEBUG_UDP_LISTENER_RESULT_PATH =
            "debug/udp-listener.properties";
    private static final String DEBUG_DOWNLOAD_PROBE_RESULT_PATH =
            "debug/download-probe.properties";

    void writeDebugTrafficProbeResult(
            String host, int port, int sourcePort, int timeoutMillis,
            boolean bindToVpn, DebugTrafficProbeResult probeResult) {
        File file = new File(context.getFilesDir(), DEBUG_TRAFFIC_PROBE_RESULT_PATH);
        File parent = file.getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            return;
        }
        String result = probeResult == null ? "" : probeResult.message;
        String bindResult = probeResult == null
                ? (bindToVpn ? "unknown" : "not_requested") : probeResult.bindResult;
        long bindNetworkHandle = probeResult == null ? -1L : probeResult.bindNetworkHandle;
        String bindError = probeResult == null ? "" : probeResult.bindError;
        String nonce = probeResult == null ? "" : probeResult.nonce;
        int requestBytes = probeResult == null ? 0 : probeResult.requestBytes;
        int responseBytes = probeResult == null ? 0 : probeResult.responseBytes;
        String resultCode = debugTrafficProbeResultCode(result);
        String text = "host=" + propertyValue(host) + "\n"
                + "port=" + port + "\n"
                + "sourcePort=" + sourcePort + "\n"
                + "timeoutMillis=" + timeoutMillis + "\n"
                + "nonce=" + propertyValue(nonce) + "\n"
                + "requestBytes=" + requestBytes + "\n"
                + "responseBytes=" + responseBytes + "\n"
                + "bindToVpn=" + bindToVpn + "\n"
                + "bindResult=" + propertyValue(bindResult) + "\n"
                + "bindNetworkHandle=" + bindNetworkHandle + "\n"
                + "bindError=" + propertyValue(bindError) + "\n"
                + "uid=" + android.os.Process.myUid() + "\n"
                + "result=" + propertyValue(resultCode) + "\n"
                + "message=" + propertyValue(result) + "\n";
        try (FileOutputStream out = new FileOutputStream(file, false)) {
            out.write(text.getBytes(StandardCharsets.UTF_8));
        } catch (IOException ignored) {
            // Debug evidence must never change product control behavior.
        }
        backend.queryService(context);
    }

    void writeDebugUdpTrafficProbeResult(
            String host, int port, int sourcePort, int timeoutMillis,
            boolean bindToVpn, DebugUdpTrafficProbeResult probeResult) {
        File file = new File(context.getFilesDir(), DEBUG_UDP_TRAFFIC_PROBE_RESULT_PATH);
        File parent = file.getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            return;
        }
        String result = probeResult == null ? "udp_probe_unknown" : probeResult.result;
        String message = probeResult == null ? "" : probeResult.message;
        String bindResult = probeResult == null
                ? (bindToVpn ? "unknown" : "not_requested") : probeResult.bindResult;
        long bindNetworkHandle = probeResult == null ? -1L : probeResult.bindNetworkHandle;
        String bindError = probeResult == null ? "" : probeResult.bindError;
        String nonce = probeResult == null ? "" : probeResult.nonce;
        int requestBytes = probeResult == null ? 0 : probeResult.requestBytes;
        int responseBytes = probeResult == null ? 0 : probeResult.responseBytes;
        String text = "host=" + propertyValue(host) + "\n"
                + "port=" + port + "\n"
                + "sourcePort=" + sourcePort + "\n"
                + "timeoutMillis=" + timeoutMillis + "\n"
                + "nonce=" + propertyValue(nonce) + "\n"
                + "requestBytes=" + requestBytes + "\n"
                + "responseBytes=" + responseBytes + "\n"
                + "bindToVpn=" + bindToVpn + "\n"
                + "bindResult=" + propertyValue(bindResult) + "\n"
                + "bindNetworkHandle=" + bindNetworkHandle + "\n"
                + "bindError=" + propertyValue(bindError) + "\n"
                + "uid=" + android.os.Process.myUid() + "\n"
                + "result=" + propertyValue(result) + "\n"
                + "message=" + propertyValue(message) + "\n";
        try (FileOutputStream out = new FileOutputStream(file, false)) {
            out.write(text.getBytes(StandardCharsets.UTF_8));
        } catch (IOException ignored) {
            // Debug evidence must never change product control behavior.
        }
        backend.queryService(context);
    }

    void writeDebugTcpListenerResult(
            String host, int port, int timeoutMillis, String expectedNonce,
            DebugListenerProbeResult result) {
        writeDebugListenerResult(DEBUG_TCP_LISTENER_RESULT_PATH, "tcp",
                host, port, timeoutMillis, expectedNonce, result);
    }

    void writeDebugUdpListenerResult(
            String host, int port, int timeoutMillis, String expectedNonce,
            DebugListenerProbeResult result) {
        writeDebugListenerResult(DEBUG_UDP_LISTENER_RESULT_PATH, "udp",
                host, port, timeoutMillis, expectedNonce, result);
    }

    private void writeDebugListenerResult(
            String relativePath, String protocol, String host, int port, int timeoutMillis,
            String expectedNonce, DebugListenerProbeResult result) {
        File file = new File(context.getFilesDir(), relativePath);
        File parent = file.getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            return;
        }
        DebugListenerProbeResult safe = result == null
                ? new DebugListenerProbeResult(
                protocol + "_listener_unknown", "Debug listener result unavailable.",
                "", 0, 0, "")
                : result;
        String text = "protocol=" + propertyValue(protocol) + "\n"
                + "host=" + propertyValue(host) + "\n"
                + "port=" + port + "\n"
                + "timeoutMillis=" + timeoutMillis + "\n"
                + "expectedNonce=" + propertyValue(expectedNonce) + "\n"
                + "remote=" + propertyValue(safe.remote) + "\n"
                + "requestBytes=" + safe.requestBytes + "\n"
                + "responseBytes=" + safe.responseBytes + "\n"
                + "result=" + propertyValue(safe.result) + "\n"
                + "message=" + propertyValue(safe.message) + "\n";
        try (FileOutputStream out = new FileOutputStream(file, false)) {
            out.write(text.getBytes(StandardCharsets.UTF_8));
        } catch (IOException ignored) {
            // Debug evidence must never change product control behavior.
        }
        backend.queryService(context);
    }

    void writeDebugDownloadProbeResult(
            String url, int timeoutMillis, int maxBytes, DebugDownloadProbeResult result) {
        File file = new File(context.getFilesDir(), DEBUG_DOWNLOAD_PROBE_RESULT_PATH);
        File parent = file.getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            return;
        }
        double mbps = (result.bytes * 8.0)
                / Math.max(1.0, result.elapsedMillis / 1000.0) / 1_000_000.0;
        String text = "url=" + propertyValue(url) + "\n"
                + "timeoutMillis=" + timeoutMillis + "\n"
                + "maxBytes=" + maxBytes + "\n"
                + "uid=" + android.os.Process.myUid() + "\n"
                + "result=" + propertyValue(result.result) + "\n"
                + "bytes=" + result.bytes + "\n"
                + "elapsedMs=" + result.elapsedMillis + "\n"
                + "mbps=" + String.format(java.util.Locale.US, "%.2f", mbps) + "\n"
                + "message=" + propertyValue(result.message) + "\n";
        try (FileOutputStream out = new FileOutputStream(file, false)) {
            out.write(text.getBytes(StandardCharsets.UTF_8));
        } catch (IOException ignored) {
            // Debug evidence must never change product control behavior.
        }
    }

    private static String debugTrafficProbeResultCode(String result) {
        if ("tcp_echo_matched".equals(result)
                || (result != null && result.startsWith("Debug traffic probe echo matched"))) {
            return "tcp_echo_matched";
        }
        if ("tcp_echo_mismatch".equals(result)
                || (result != null && result.startsWith("Debug traffic probe echo mismatch"))) {
            return "tcp_echo_mismatch";
        }
        if ("tcp_connect_succeeded".equals(result)
                || (result != null && result.startsWith("Debug traffic probe connected"))) {
            return "tcp_connect_succeeded";
        }
        if ("tcp_connect_failed".equals(result)
                || (result != null && result.startsWith("Debug traffic probe failed"))) {
            return "tcp_connect_failed";
        }
        return "tcp_connect_unknown";
    }

    private static String propertyValue(String value) {
        return value == null ? "" : value.replace("\r", "\\r").replace("\n", "\\n");
    }

}
