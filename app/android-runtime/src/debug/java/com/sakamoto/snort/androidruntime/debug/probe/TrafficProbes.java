package com.sakamoto.snort.androidruntime.debug.probe;

import static com.sakamoto.snort.androidruntime.debug.diagnostics.DiagnosticsExporter.boundedError;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;

import com.sakamoto.snort.androidruntime.debug.probe.ProbeResults.DebugDownloadProbeResult;
import com.sakamoto.snort.androidruntime.debug.probe.ProbeResults.DebugListenerProbeResult;
import com.sakamoto.snort.androidruntime.debug.probe.ProbeResults.DebugTrafficProbeBinding;
import com.sakamoto.snort.androidruntime.debug.probe.ProbeResults.DebugTrafficProbeResult;
import com.sakamoto.snort.androidruntime.debug.probe.ProbeResults.DebugUdpTrafficProbeResult;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

final class TrafficProbes {
    private final Context context;

    TrafficProbes(Context context) {
        this.context = context;
    }

    DebugUdpTrafficProbeResult runDebugUdpTrafficProbeBlocking(
            String host, int port, int sourcePort, int timeoutMillis, String nonce,
            boolean expectReply, boolean bindToVpn) {
        DebugTrafficProbeBinding binding = bindToVpn
                ? DebugTrafficProbeBinding.notAttempted()
                : DebugTrafficProbeBinding.notRequested();
        try (DatagramSocket socket = new DatagramSocket(null)) {
            socket.setReuseAddress(true);
            InetAddress address = InetAddress.getByName(host);
            if (address.getAddress().length == 16) {
                socket.bind(new InetSocketAddress(
                        InetAddress.getByName("::"), sourcePort));
            } else {
                socket.bind(new InetSocketAddress(sourcePort));
            }
            if (bindToVpn) {
                binding = bindDebugDatagramSocketToVpn(socket);
                if (!binding.isBound()) {
                    String message = "Debug UDP traffic probe failed before send: VPN "
                            + "Network.bindSocket " + binding.result
                            + (binding.error.isEmpty() ? "" : " (" + binding.error + ")");
                    return new DebugUdpTrafficProbeResult(
                            "udp_bind_failed", message, binding);
                }
            }

            byte[] payload = (nonce == null || nonce.isEmpty()
                    ? "sakamoto-debug-udp" : nonce).getBytes(StandardCharsets.UTF_8);
            DatagramPacket packet = new DatagramPacket(payload, payload.length,
                    address, port);
            socket.send(packet);
            if (expectReply) {
                socket.setSoTimeout(timeoutMillis);
                byte[] response = new byte[Math.max(payload.length, 1)];
                DatagramPacket reply = new DatagramPacket(response, response.length);
                socket.receive(reply);
                boolean matched = reply.getLength() == payload.length
                        && Arrays.equals(payload, Arrays.copyOf(response, reply.getLength()));
                String result = matched ? "udp_echo_matched" : "udp_echo_mismatch";
                String message = matched
                        ? "Debug UDP echo matched."
                        : "Debug UDP echo mismatch.";
                return new DebugUdpTrafficProbeResult(
                        result, message, binding, nonce, payload.length, reply.getLength());
            }
            // Keep the datagram socket alive briefly so the VPN-side owner
            // lookup can observe the just-sent tuple before the fixture closes
            // it.  This is still a send-only probe; no reply is read or
            // required.
            if (timeoutMillis > 0) {
                try {
                    Thread.sleep(Math.min(timeoutMillis, 3000));
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                }
            }
            String message = "Debug UDP datagram sent to " + host + ":" + port
                    + (sourcePort > 0 ? " from source port " + sourcePort : "")
                    + ". No external reply is claimed.";
            return new DebugUdpTrafficProbeResult(
                    "udp_datagram_sent", message, binding, nonce, payload.length, 0);
        } catch (IOException error) {
            String message = "Debug UDP traffic probe failed: "
                    + (error.getMessage() == null
                    ? error.getClass().getSimpleName() : error.getMessage());
            return new DebugUdpTrafficProbeResult(
                    "udp_datagram_failed", message, binding, nonce, 0, 0);
        } catch (RuntimeException error) {
            String message = "Debug UDP traffic probe failed: "
                    + error.getClass().getSimpleName();
            return new DebugUdpTrafficProbeResult(
                    "udp_datagram_failed", message, binding, nonce, 0, 0);
        }
    }

    DebugTrafficProbeResult runDebugTrafficProbeBlockingWithOptions(
            String host, int port, int sourcePort, int timeoutMillis,
            boolean includeEndpoint, boolean bindToVpn, String nonce) {
        DebugTrafficProbeBinding binding = bindToVpn
                ? DebugTrafficProbeBinding.notAttempted()
                : DebugTrafficProbeBinding.notRequested();
        try (Socket socket = new Socket()) {
            if (sourcePort > 0) {
                socket.setReuseAddress(true);
                socket.bind(new InetSocketAddress(sourcePort));
            }
            if (bindToVpn) {
                binding = bindDebugTrafficSocketToVpn(socket);
                if (!binding.isBound()) {
                    String failure = "Debug traffic probe failed before connect: VPN "
                            + "Network.bindSocket " + binding.result
                            + (binding.error.isEmpty() ? "" : " (" + binding.error + ")");
                    return new DebugTrafficProbeResult(
                            includeEndpoint ? failure : "tcp_connect_failed",
                            binding.result, binding.networkHandle, binding.error,
                            nonce, 0, 0);
                }
            }
            socket.connect(new InetSocketAddress(host, port), timeoutMillis);
            if (nonce != null && !nonce.isEmpty()) {
                byte[] request = nonce.getBytes(StandardCharsets.UTF_8);
                byte[] response = new byte[request.length];
                int received = 0;
                socket.setSoTimeout(timeoutMillis);
                OutputStream out = socket.getOutputStream();
                out.write(request);
                out.flush();
                InputStream in = socket.getInputStream();
                while (received < response.length) {
                    int count = in.read(response, received, response.length - received);
                    if (count < 0) {
                        break;
                    }
                    received += count;
                }
                boolean matched = received == request.length
                        && Arrays.equals(request, response);
                return new DebugTrafficProbeResult(
                        matched ? "Debug traffic probe echo matched."
                                : "Debug traffic probe echo mismatch.",
                        binding.result, binding.networkHandle, binding.error,
                        nonce, request.length, received);
            }
            if (includeEndpoint) {
                String message = "Debug traffic probe connected to "
                        + host + ":" + port
                        + (sourcePort > 0 ? " from source port " + sourcePort : "")
                        + ".";
                if (binding.isBound()) {
                    message += " via active VPN Network handle "
                            + binding.networkHandle + ".";
                }
                return new DebugTrafficProbeResult(
                        message, binding.result, binding.networkHandle, binding.error);
            }
            return new DebugTrafficProbeResult(
                    "tcp_connect_succeeded", binding.result,
                    binding.networkHandle, binding.error);
        } catch (IOException error) {
            String message;
            if (includeEndpoint) {
                message = "Debug traffic probe failed: "
                        + (error.getMessage() == null
                        ? error.getClass().getSimpleName()
                        : error.getMessage());
            }
            else {
                message = "tcp_connect_failed";
            }
            return new DebugTrafficProbeResult(
                    message, binding.result, binding.networkHandle, binding.error,
                    nonce, 0, 0);
        } catch (RuntimeException error) {
            String message;
            if (includeEndpoint) {
                message = "Debug traffic probe failed: "
                        + error.getClass().getSimpleName();
            }
            else {
                message = "tcp_connect_failed";
            }
            return new DebugTrafficProbeResult(
                    message, binding.result, binding.networkHandle, binding.error,
                    nonce, 0, 0);
        }
    }

    private DebugTrafficProbeBinding bindDebugTrafficSocketToVpn(Socket socket) {
        DebugVpnNetwork vpnNetwork = findDebugVpnNetwork();
        if (!vpnNetwork.isAvailable()) {
            return vpnNetwork.binding;
        }
        try {
            vpnNetwork.network.bindSocket(socket);
            return DebugTrafficProbeBinding.bound(vpnNetwork.networkHandle);
        } catch (IOException error) {
            return DebugTrafficProbeBinding.failed(
                    "bind_failed", vpnNetwork.networkHandle, boundedError(error));
        } catch (RuntimeException error) {
            return DebugTrafficProbeBinding.failed(
                    "bind_failed", vpnNetwork.networkHandle, boundedError(error));
        }
    }

    private DebugTrafficProbeBinding bindDebugDatagramSocketToVpn(DatagramSocket socket) {
        DebugVpnNetwork vpnNetwork = findDebugVpnNetwork();
        if (!vpnNetwork.isAvailable()) {
            return vpnNetwork.binding;
        }
        try {
            vpnNetwork.network.bindSocket(socket);
            return DebugTrafficProbeBinding.bound(vpnNetwork.networkHandle);
        } catch (IOException error) {
            return DebugTrafficProbeBinding.failed(
                    "bind_failed", vpnNetwork.networkHandle, boundedError(error));
        } catch (RuntimeException error) {
            return DebugTrafficProbeBinding.failed(
                    "bind_failed", vpnNetwork.networkHandle, boundedError(error));
        }
    }

    private DebugVpnNetwork findDebugVpnNetwork() {
        ConnectivityManager connectivityManager = context.getSystemService(ConnectivityManager.class);
        if (connectivityManager == null) {
            return DebugVpnNetwork.unavailable(
                    "connectivity_manager_unavailable", -1L,
                    "ConnectivityManager unavailable");
        }

        final Network[] networks;
        try {
            networks = connectivityManager.getAllNetworks();
        } catch (RuntimeException error) {
            return DebugVpnNetwork.unavailable(
                    "vpn_network_lookup_failed", -1L, boundedError(error));
        }
        if (networks == null || networks.length == 0) {
            return DebugVpnNetwork.unavailable(
                    "no_networks", -1L, "ConnectivityManager returned no networks");
        }
        for (Network network : networks) {
            if (network == null) {
                continue;
            }
            final long networkHandle;
            try {
                networkHandle = network.getNetworkHandle();
            } catch (RuntimeException ignored) {
                continue;
            }
            final NetworkCapabilities capabilities;
            try {
                capabilities = connectivityManager.getNetworkCapabilities(network);
            } catch (RuntimeException ignored) {
                continue;
            }
            if (capabilities != null
                    && capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                return DebugVpnNetwork.available(network, networkHandle);
            }
        }
        return DebugVpnNetwork.unavailable(
                "vpn_network_not_found", -1L,
                "no Network has TRANSPORT_VPN capability");
    }

    DebugDownloadProbeResult runDebugDownloadProbeBlocking(
            String urlText, int timeoutMillis, int maxBytes) {
        long startNanos = System.nanoTime();
        int bytes = 0;
        HttpURLConnection connection = null;
        try {
            URL url = new URL(urlText);
            connection = (HttpURLConnection) url.openConnection();
            connection.setInstanceFollowRedirects(true);
            connection.setConnectTimeout(timeoutMillis);
            connection.setReadTimeout(timeoutMillis);
            connection.setRequestProperty("User-Agent", "sakamoto-debug-download-probe");
            connection.connect();
            byte[] buffer = new byte[8192];
            try (InputStream in = connection.getInputStream()) {
                while (bytes < maxBytes) {
                    int limit = Math.min(buffer.length, maxBytes - bytes);
                    int read = in.read(buffer, 0, limit);
                    if (read < 0) {
                        break;
                    }
                    bytes += read;
                }
            }
            long elapsedMillis = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
            if (bytes <= 0) {
                return new DebugDownloadProbeResult(
                        "download_failed", bytes, elapsedMillis, "no_bytes_read");
            }
            return new DebugDownloadProbeResult(
                    "download_succeeded", bytes, elapsedMillis, "ok");
        } catch (IOException error) {
            long elapsedMillis = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
            return new DebugDownloadProbeResult(
                    "download_failed", bytes, elapsedMillis, boundedError(error));
        } catch (RuntimeException error) {
            long elapsedMillis = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
            return new DebugDownloadProbeResult(
                    "download_failed", bytes, elapsedMillis, error.getClass().getSimpleName());
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    DebugListenerProbeResult runDebugTrafficListenerBlocking(
            String host, int port, int timeoutMillis, String expectedNonce) {
        try (ServerSocket server = new ServerSocket()) {
            server.setReuseAddress(true);
            server.bind(new InetSocketAddress(InetAddress.getByName(host), port), 1);
            server.setSoTimeout(timeoutMillis);
            try (Socket socket = server.accept()) {
                if (expectedNonce == null || expectedNonce.isEmpty()) {
                    return new DebugListenerProbeResult(
                            "tcp_listener_accepted",
                            "Debug traffic listener accepted from "
                                    + socket.getRemoteSocketAddress() + " on port "
                                    + port + ".",
                            "", 0, 0, String.valueOf(socket.getRemoteSocketAddress()));
                }
                socket.setSoTimeout(timeoutMillis);
                byte[] expected = expectedNonce.getBytes(StandardCharsets.UTF_8);
                byte[] request = new byte[expected.length];
                int received = 0;
                InputStream in = socket.getInputStream();
                while (received < request.length) {
                    int count = in.read(request, received, request.length - received);
                    if (count < 0) {
                        break;
                    }
                    received += count;
                }
                OutputStream out = socket.getOutputStream();
                out.write(request, 0, received);
                out.flush();
                boolean matched = received == expected.length
                        && Arrays.equals(expected, request);
                return new DebugListenerProbeResult(
                        matched ? "tcp_echo_matched" : "tcp_echo_mismatch",
                        matched ? "Debug TCP listener echo matched."
                                : "Debug TCP listener echo mismatch.",
                        expectedNonce, received, received,
                        String.valueOf(socket.getRemoteSocketAddress()));
            }
        } catch (IOException error) {
            String message = "Debug traffic listener failed: "
                    + (error.getMessage() == null ? error.getClass().getSimpleName()
                    : error.getMessage());
            return new DebugListenerProbeResult(
                    "tcp_listener_failed", message, expectedNonce, 0, 0, "");
        } catch (RuntimeException error) {
            String message = "Debug traffic listener failed: " + error.getClass().getSimpleName();
            return new DebugListenerProbeResult(
                    "tcp_listener_failed", message, expectedNonce, 0, 0, "");
        }
    }

    DebugListenerProbeResult runDebugUdpTrafficListenerBlocking(
            String host, int port, int timeoutMillis, String expectedNonce) {
        try (DatagramSocket socket = new DatagramSocket(null)) {
            socket.setReuseAddress(true);
            socket.bind(new InetSocketAddress(InetAddress.getByName(host), port));
            socket.setSoTimeout(timeoutMillis);
            int capacity = expectedNonce == null || expectedNonce.isEmpty()
                    ? 512 : Math.max(expectedNonce.getBytes(StandardCharsets.UTF_8).length, 1);
            byte[] request = new byte[capacity];
            DatagramPacket packet = new DatagramPacket(request, request.length);
            socket.receive(packet);
            byte[] response = Arrays.copyOf(packet.getData(), packet.getLength());
            socket.send(new DatagramPacket(response, response.length,
                    packet.getAddress(), packet.getPort()));
            if (expectedNonce == null || expectedNonce.isEmpty()) {
                return new DebugListenerProbeResult(
                        "udp_datagram_received",
                        "Debug UDP listener received and echoed a datagram.",
                        "", packet.getLength(), response.length,
                        packet.getAddress().getHostAddress() + ":" + packet.getPort());
            }
            byte[] expected = expectedNonce.getBytes(StandardCharsets.UTF_8);
            boolean matched = packet.getLength() == expected.length
                    && Arrays.equals(expected, response);
            return new DebugListenerProbeResult(
                    matched ? "udp_echo_matched" : "udp_echo_mismatch",
                    matched ? "Debug UDP listener echo matched."
                            : "Debug UDP listener echo mismatch.",
                    expectedNonce, packet.getLength(), response.length,
                    packet.getAddress().getHostAddress() + ":" + packet.getPort());
        } catch (IOException error) {
            String message = "Debug UDP listener failed: "
                    + (error.getMessage() == null ? error.getClass().getSimpleName()
                    : error.getMessage());
            return new DebugListenerProbeResult(
                    "udp_listener_failed", message, expectedNonce, 0, 0, "");
        } catch (RuntimeException error) {
            String message = "Debug UDP listener failed: " + error.getClass().getSimpleName();
            return new DebugListenerProbeResult(
                    "udp_listener_failed", message, expectedNonce, 0, 0, "");
        }
    }

    private static final class DebugVpnNetwork {
        final Network network;
        final long networkHandle;
        final DebugTrafficProbeBinding binding;

        private DebugVpnNetwork(Network network, long networkHandle,
                                DebugTrafficProbeBinding binding) {
            this.network = network;
            this.networkHandle = networkHandle;
            this.binding = binding;
        }

        static DebugVpnNetwork available(Network network, long networkHandle) {
            return new DebugVpnNetwork(network, networkHandle,
                    DebugTrafficProbeBinding.notAttempted());
        }

        static DebugVpnNetwork unavailable(String result, long networkHandle, String error) {
            return new DebugVpnNetwork(null, networkHandle,
                    DebugTrafficProbeBinding.failed(result, networkHandle, error));
        }

        boolean isAvailable() {
            return network != null;
        }
    }

}
