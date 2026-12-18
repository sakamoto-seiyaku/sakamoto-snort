package com.sakamoto.snort.androidruntime.debug.probe;

import android.content.Context;
import android.content.Intent;
import android.os.Handler;

import com.sakamoto.snort.androidruntime.RuntimeControlBackend;
import com.sakamoto.snort.androidruntime.debug.probe.ProbeResults.DebugDownloadProbeResult;
import com.sakamoto.snort.androidruntime.debug.probe.ProbeResults.DebugListenerProbeResult;
import com.sakamoto.snort.androidruntime.debug.probe.ProbeResults.DebugTrafficProbeResult;
import com.sakamoto.snort.androidruntime.debug.probe.ProbeResults.DebugUdpTrafficProbeResult;

import java.util.function.Consumer;

public final class TrafficCommands {
    private static final String EXTRA_DEBUG_TRAFFIC = "debugTraffic";
    private static final String EXTRA_DEBUG_TRAFFIC_HOST = "debugTrafficHost";
    private static final String EXTRA_DEBUG_TRAFFIC_PORT = "debugTrafficPort";
    private static final String EXTRA_DEBUG_TRAFFIC_SOURCE_PORT = "debugTrafficSourcePort";
    private static final String EXTRA_DEBUG_TRAFFIC_NONCE = "debugTrafficNonce";
    private static final String EXTRA_DEBUG_TRAFFIC_TIMEOUT_MILLIS =
            "debugTrafficTimeoutMillis";
    // Evidence-only escape hatch; ordinary probes keep the platform default route.
    private static final String EXTRA_DEBUG_TRAFFIC_BIND_TO_VPN = "debugTrafficBindToVpn";
    private static final String EXTRA_DEBUG_UDP_TRAFFIC = "debugUdpTraffic";
    private static final String EXTRA_DEBUG_UDP_TRAFFIC_HOST = "debugUdpHost";
    private static final String EXTRA_DEBUG_UDP_TRAFFIC_PORT = "debugUdpPort";
    private static final String EXTRA_DEBUG_UDP_TRAFFIC_SOURCE_PORT =
            "debugUdpSourcePort";
    private static final String EXTRA_DEBUG_UDP_TRAFFIC_NONCE = "debugUdpNonce";
    private static final String EXTRA_DEBUG_UDP_TRAFFIC_EXPECT_REPLY =
            "debugUdpExpectReply";
    private static final String EXTRA_DEBUG_UDP_TRAFFIC_TIMEOUT_MILLIS =
            "debugUdpTimeoutMillis";
    private static final String EXTRA_DEBUG_DOWNLOAD = "debugDownload";
    private static final String EXTRA_DEBUG_DOWNLOAD_URL = "debugDownloadUrl";
    private static final String EXTRA_DEBUG_DOWNLOAD_TIMEOUT_MILLIS =
            "debugDownloadTimeoutMillis";
    private static final String EXTRA_DEBUG_DOWNLOAD_MAX_BYTES = "debugDownloadMaxBytes";
    private static final String EXTRA_DEBUG_EXPORT_RELEASE_DIAGNOSTICS =
            "debugExportReleaseDiagnostics";
    private static final String EXTRA_DEBUG_LISTEN = "debugListen";
    private static final String EXTRA_DEBUG_LISTEN_HOST = "debugListenHost";
    private static final String EXTRA_DEBUG_LISTEN_PORT = "debugListenPort";
    private static final String EXTRA_DEBUG_LISTEN_NONCE = "debugListenNonce";
    private static final String EXTRA_DEBUG_LISTEN_TIMEOUT_MILLIS =
            "debugListenTimeoutMillis";
    private static final String EXTRA_DEBUG_UDP_LISTEN = "debugUdpListen";
    private static final String EXTRA_DEBUG_UDP_LISTEN_HOST = "debugUdpListenHost";
    private static final String EXTRA_DEBUG_UDP_LISTEN_PORT = "debugUdpListenPort";
    private static final String EXTRA_DEBUG_UDP_LISTEN_NONCE = "debugUdpListenNonce";
    private static final String EXTRA_DEBUG_UDP_LISTEN_TIMEOUT_MILLIS =
            "debugUdpListenTimeoutMillis";
    private static final String DEBUG_TRAFFIC_HOST = "1.1.1.1";
    private static final int DEBUG_TRAFFIC_PORT = 80;
    private static final int DEBUG_TRAFFIC_TIMEOUT_MILLIS = 1000;
    private static final String DEBUG_UDP_TRAFFIC_HOST = "2606:4700:4700::1111";
    private static final int DEBUG_UDP_TRAFFIC_PORT = 53;
    private static final int DEBUG_UDP_TRAFFIC_TIMEOUT_MILLIS = 1200;
    private static final String DEBUG_DOWNLOAD_URL =
            "https://speed.cloudflare.com/__down?bytes=500000";
    private static final int DEBUG_DOWNLOAD_TIMEOUT_MILLIS = 20000;
    private static final int DEBUG_DOWNLOAD_MAX_BYTES = 500000;
    private static final int DEBUG_LISTEN_PORT = 18080;
    private static final int DEBUG_LISTEN_TIMEOUT_MILLIS = 5000;

    private final Handler main;
    private final Consumer<String> action;
    private final TrafficProbes probes;
    private final ProbeResultWriter writer;

    public TrafficCommands(Context context, Handler main, RuntimeControlBackend backend,
                           Consumer<String> action) {
        this.main = main;
        this.action = action;
        probes = new TrafficProbes(context);
        writer = new ProbeResultWriter(context, backend);
    }

    public static boolean hasInteractiveDebugExtras(Intent intent) {
        return intent.getBooleanExtra(EXTRA_DEBUG_TRAFFIC, false)
                || intent.getBooleanExtra(EXTRA_DEBUG_UDP_TRAFFIC, false)
                || intent.getBooleanExtra(EXTRA_DEBUG_DOWNLOAD, false)
                || intent.getBooleanExtra(EXTRA_DEBUG_EXPORT_RELEASE_DIAGNOSTICS, false)
                || intent.getBooleanExtra(EXTRA_DEBUG_LISTEN, false)
                || intent.getBooleanExtra(EXTRA_DEBUG_UDP_LISTEN, false);
    }

    public void dispatch(Intent intent, Runnable exportDiagnostics) {
        if (intent.getBooleanExtra(EXTRA_DEBUG_TRAFFIC, false)) {
            String host = intent.getStringExtra(EXTRA_DEBUG_TRAFFIC_HOST);
            if (host == null || host.isEmpty()) {
                host = DEBUG_TRAFFIC_HOST;
            }
            int port = boundedPort(intent.getIntExtra(
                    EXTRA_DEBUG_TRAFFIC_PORT, DEBUG_TRAFFIC_PORT), DEBUG_TRAFFIC_PORT);
            int sourcePort = boundedOptionalPort(intent.getIntExtra(
                    EXTRA_DEBUG_TRAFFIC_SOURCE_PORT, 0));
            String nonce = boundedNonce(intent.getStringExtra(EXTRA_DEBUG_TRAFFIC_NONCE));
            int timeoutMillis = boundedTimeoutMillis(intent.getIntExtra(
                    EXTRA_DEBUG_TRAFFIC_TIMEOUT_MILLIS, DEBUG_TRAFFIC_TIMEOUT_MILLIS),
                    DEBUG_TRAFFIC_TIMEOUT_MILLIS);
            boolean bindToVpn = intent.getBooleanExtra(EXTRA_DEBUG_TRAFFIC_BIND_TO_VPN, false);
            final String probeHost = host;
            final int probePort = port;
            final int probeSourcePort = sourcePort;
            final String probeNonce = nonce;
            final int probeTimeoutMillis = timeoutMillis;
            final boolean probeBindToVpn = bindToVpn;
            main.post(() -> runDebugTrafficProbe(
                    probeHost, probePort, probeSourcePort, probeTimeoutMillis, probeNonce,
                    probeBindToVpn));
        }
        if (intent.getBooleanExtra(EXTRA_DEBUG_UDP_TRAFFIC, false)) {
            String host = intent.getStringExtra(EXTRA_DEBUG_UDP_TRAFFIC_HOST);
            if (host == null || host.isEmpty()) {
                host = DEBUG_UDP_TRAFFIC_HOST;
            }
            int port = boundedPort(intent.getIntExtra(
                    EXTRA_DEBUG_UDP_TRAFFIC_PORT, DEBUG_UDP_TRAFFIC_PORT),
                    DEBUG_UDP_TRAFFIC_PORT);
            int sourcePort = boundedOptionalPort(intent.getIntExtra(
                    EXTRA_DEBUG_UDP_TRAFFIC_SOURCE_PORT, 0));
            String nonce = boundedNonce(intent.getStringExtra(EXTRA_DEBUG_UDP_TRAFFIC_NONCE));
            boolean expectReply = intent.getBooleanExtra(
                    EXTRA_DEBUG_UDP_TRAFFIC_EXPECT_REPLY, !nonce.isEmpty());
            int timeoutMillis = boundedTimeoutMillis(intent.getIntExtra(
                    EXTRA_DEBUG_UDP_TRAFFIC_TIMEOUT_MILLIS, DEBUG_UDP_TRAFFIC_TIMEOUT_MILLIS),
                    DEBUG_UDP_TRAFFIC_TIMEOUT_MILLIS);
            // UDP evidence probes are VPN-bound by default.  The explicit
            // shared extra still lets a runner record a deliberate unbound
            // debug comparison without changing the production path.
            boolean bindToVpn = intent.getBooleanExtra(EXTRA_DEBUG_TRAFFIC_BIND_TO_VPN, true);
            final String probeHost = host;
            final int probePort = port;
            final int probeSourcePort = sourcePort;
            final String probeNonce = nonce;
            final boolean probeExpectReply = expectReply;
            final int probeTimeoutMillis = timeoutMillis;
            final boolean probeBindToVpn = bindToVpn;
            main.post(() -> runDebugUdpTrafficProbe(
                    probeHost, probePort, probeSourcePort, probeTimeoutMillis,
                    probeNonce, probeExpectReply,
                    probeBindToVpn));
        }
        if (intent.getBooleanExtra(EXTRA_DEBUG_DOWNLOAD, false)) {
            String url = intent.getStringExtra(EXTRA_DEBUG_DOWNLOAD_URL);
            if (url == null || url.isEmpty()) {
                url = DEBUG_DOWNLOAD_URL;
            }
            int timeoutMillis = boundedTimeoutMillis(intent.getIntExtra(
                    EXTRA_DEBUG_DOWNLOAD_TIMEOUT_MILLIS, DEBUG_DOWNLOAD_TIMEOUT_MILLIS),
                    DEBUG_DOWNLOAD_TIMEOUT_MILLIS);
            int maxBytes = boundedDownloadBytes(intent.getIntExtra(
                    EXTRA_DEBUG_DOWNLOAD_MAX_BYTES, DEBUG_DOWNLOAD_MAX_BYTES));
            final String downloadUrl = url;
            final int downloadTimeoutMillis = timeoutMillis;
            final int downloadMaxBytes = maxBytes;
            main.post(() -> runDebugDownloadProbe(
                    downloadUrl, downloadTimeoutMillis, downloadMaxBytes));
        }
        if (intent.getBooleanExtra(EXTRA_DEBUG_LISTEN, false)) {
            String host = intent.getStringExtra(EXTRA_DEBUG_LISTEN_HOST);
            if (host == null || host.isEmpty()) {
                host = "0.0.0.0";
            }
            int port = boundedPort(intent.getIntExtra(
                    EXTRA_DEBUG_LISTEN_PORT, DEBUG_LISTEN_PORT), DEBUG_LISTEN_PORT);
            String nonce = boundedNonce(intent.getStringExtra(EXTRA_DEBUG_LISTEN_NONCE));
            int timeoutMillis = boundedTimeoutMillis(intent.getIntExtra(
                    EXTRA_DEBUG_LISTEN_TIMEOUT_MILLIS, DEBUG_LISTEN_TIMEOUT_MILLIS),
                    DEBUG_LISTEN_TIMEOUT_MILLIS);
            final String listenHost = host;
            final String listenNonce = nonce;
            main.post(() -> runDebugTrafficListener(
                    listenHost, port, timeoutMillis, listenNonce));
        }
        if (intent.getBooleanExtra(EXTRA_DEBUG_UDP_LISTEN, false)) {
            String host = intent.getStringExtra(EXTRA_DEBUG_UDP_LISTEN_HOST);
            if (host == null || host.isEmpty()) {
                host = "0.0.0.0";
            }
            int port = boundedPort(intent.getIntExtra(
                    EXTRA_DEBUG_UDP_LISTEN_PORT, DEBUG_LISTEN_PORT), DEBUG_LISTEN_PORT);
            String nonce = boundedNonce(intent.getStringExtra(EXTRA_DEBUG_UDP_LISTEN_NONCE));
            int timeoutMillis = boundedTimeoutMillis(intent.getIntExtra(
                    EXTRA_DEBUG_UDP_LISTEN_TIMEOUT_MILLIS, DEBUG_LISTEN_TIMEOUT_MILLIS),
                    DEBUG_LISTEN_TIMEOUT_MILLIS);
            final String listenHost = host;
            final String listenNonce = nonce;
            main.post(() -> runDebugUdpTrafficListener(
                    listenHost, port, timeoutMillis, listenNonce));
        }
        if (intent.getBooleanExtra(EXTRA_DEBUG_EXPORT_RELEASE_DIAGNOSTICS, false)) {
            main.post(exportDiagnostics);
        }
    }

    public void runDebugTrafficProbe() {
        runDebugTrafficProbe(DEBUG_TRAFFIC_HOST, DEBUG_TRAFFIC_PORT,
                0, DEBUG_TRAFFIC_TIMEOUT_MILLIS);
    }

    private void runDebugTrafficProbe(
            String host, int port, int sourcePort, int timeoutMillis) {
        runDebugTrafficProbe(host, port, sourcePort, timeoutMillis, "", false);
    }

    private void runDebugTrafficProbe(
            String host, int port, int sourcePort, int timeoutMillis, String nonce,
            boolean bindToVpn) {
        action.accept("Debug traffic probe requested.");
        Thread probe = new Thread(() -> {
            DebugTrafficProbeResult probeResult = probes.runDebugTrafficProbeBlockingWithOptions(
                    host, port, sourcePort, timeoutMillis, true, bindToVpn, nonce);
            writer.writeDebugTrafficProbeResult(
                    host, port, sourcePort, timeoutMillis, bindToVpn, probeResult);
            final String display = probeResult.message;
            main.post(() -> action.accept(display));
        }, "sakamoto-debug-traffic");
        probe.start();
    }

    private void runDebugUdpTrafficProbe(
            String host, int port, int sourcePort, int timeoutMillis, String nonce,
            boolean expectReply, boolean bindToVpn) {
        action.accept("Debug UDP traffic probe requested.");
        Thread probe = new Thread(() -> {
            DebugUdpTrafficProbeResult probeResult = probes.runDebugUdpTrafficProbeBlocking(
                    host, port, sourcePort, timeoutMillis, nonce, expectReply, bindToVpn);
            writer.writeDebugUdpTrafficProbeResult(
                    host, port, sourcePort, timeoutMillis, bindToVpn, probeResult);
            final String display = probeResult.message;
            main.post(() -> action.accept(display));
        }, "sakamoto-debug-udp-traffic");
        probe.start();
    }

    private void runDebugDownloadProbe(String url, int timeoutMillis, int maxBytes) {
        action.accept("Debug download probe requested.");
        Thread probe = new Thread(() -> {
            DebugDownloadProbeResult result =
                    probes.runDebugDownloadProbeBlocking(url, timeoutMillis, maxBytes);
            writer.writeDebugDownloadProbeResult(url, timeoutMillis, maxBytes, result);
            final String display = result.result.equals("download_succeeded")
                    ? "Debug download probe read " + result.bytes + " bytes in "
                    + result.elapsedMillis + " ms."
                    : "Debug download probe failed: " + result.message;
            main.post(() -> action.accept(display));
        }, "sakamoto-debug-download");
        probe.start();
    }

    private void runDebugTrafficListener(
            String host, int port, int timeoutMillis, String expectedNonce) {
        action.accept("Debug traffic listener requested on " + host + ":" + port + ".");
        Thread listener = new Thread(() -> {
            DebugListenerProbeResult result = probes.runDebugTrafficListenerBlocking(
                    host, port, timeoutMillis, expectedNonce);
            writer.writeDebugTcpListenerResult(host, port, timeoutMillis, expectedNonce, result);
            final String display = result.message;
            main.post(() -> action.accept(display));
        }, "sakamoto-debug-listener");
        listener.start();
    }

    private void runDebugUdpTrafficListener(
            String host, int port, int timeoutMillis, String expectedNonce) {
        action.accept("Debug UDP traffic listener requested on " + host + ":" + port + ".");
        Thread listener = new Thread(() -> {
            DebugListenerProbeResult result = probes.runDebugUdpTrafficListenerBlocking(
                    host, port, timeoutMillis, expectedNonce);
            writer.writeDebugUdpListenerResult(host, port, timeoutMillis, expectedNonce, result);
            final String display = result.message;
            main.post(() -> action.accept(display));
        }, "sakamoto-debug-udp-listener");
        listener.start();
    }

    private int boundedDownloadBytes(int candidate) {
        if (candidate < 1024 || candidate > 20_000_000) {
            return DEBUG_DOWNLOAD_MAX_BYTES;
        }
        return candidate;
    }

    private int boundedPort(int candidate, int fallback) {
        if (candidate <= 0 || candidate > 65535) {
            return fallback;
        }
        return candidate;
    }

    private int boundedOptionalPort(int candidate) {
        if (candidate < 0 || candidate > 65535) {
            return 0;
        }
        return candidate;
    }

    private int boundedTimeoutMillis(int candidate, int fallback) {
        if (candidate < 100 || candidate > 30000) {
            return fallback;
        }
        return candidate;
    }

    private String boundedNonce(String candidate) {
        if (candidate == null) {
            return "";
        }
        String value = candidate.replace('\r', '_').replace('\n', '_');
        if (value.length() > 128) {
            return value.substring(0, 128);
        }
        return value;
    }

}
