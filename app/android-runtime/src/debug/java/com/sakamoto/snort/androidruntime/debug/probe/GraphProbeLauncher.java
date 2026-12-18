package com.sakamoto.snort.androidruntime.debug.probe;

import android.content.Context;
import android.content.Intent;

import com.sakamoto.snort.androidruntime.FlowStackConcurrentProbe;
import com.sakamoto.snort.androidruntime.FlowStackTcpProbe;
import com.sakamoto.snort.androidruntime.ProtocolFactsProbe;
import com.sakamoto.snort.androidruntime.VpnTunPlatformSession;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class GraphProbeLauncher {
    private final Context context;

    public GraphProbeLauncher(Context context) {
        this.context = context;
    }

    public boolean launch(Intent intent) {
        boolean handled = false;
        if (intent.hasExtra("s213ProbeNonce")) {
            sendTunGraphProbe(intent.getStringExtra("s213ProbeNonce"),
                    intent.getIntExtra("s213ProbePort", 0));
            handled = true;
        }
        if (intent.hasExtra("s237ProbeNonce")) {
            sendFlowStackProbe(intent.getStringExtra("s237ProbeNonce"),
                    intent.getIntExtra("s237SourcePort", 0), intent.getStringExtra("s237Endpoint"),
                    intent.getIntExtra("s237EndpointPort", 0), intent.getIntExtra("s237Packets", 1));
            handled = true;
        }
        if (intent.hasExtra("s239ProbeNonce")) {
            FlowStackConcurrentProbe.start(context, intent.getStringExtra("s239ProbeNonce"),
                    intent.getStringExtra("s239ProbePlan"));
            handled = true;
        }
        if (intent.hasExtra("t12ProbePlan")) {
            ProtocolFactsProbe.start(context, intent.getStringExtra("t12ProbePlan"));
            handled = true;
        }
        if (intent.hasExtra("s240ProbeNonce")) {
            FlowStackTcpProbe.start(context, intent.getStringExtra("s240ProbeNonce"),
                    intent.getStringExtra("s240ProbePlan"));
            handled = true;
        }
        if (intent.hasExtra("s198ProbeNonce")) {
            sendTunProtocolProbe(intent.getStringExtra("s198ProbeNonce"),
                    intent.getIntExtra("s198ProbePort", 0),
                    intent.getIntExtra("s198ProbeFamily", 0),
                    intent.getIntExtra("s198ProbeProtocol", 0));
            handled = true;
        }
        return handled;
    }

    private final java.util.concurrent.atomic.AtomicBoolean flowStackProbeRunning =
            new java.util.concurrent.atomic.AtomicBoolean();

    private void sendFlowStackProbe(String nonce, int sourcePort, String destination,
                                    int destinationPort, int packets) {
        if (nonce == null || !nonce.matches("[a-zA-Z0-9_-]{1,100}") || destination == null
                || !(destination.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}")
                     || (destination.contains(":") && destination.matches("[0-9a-fA-F:]+")))
                || destination.startsWith("127.") || sourcePort < 1024 || sourcePort > 65535
                || destinationPort < 1 || destinationPort > 65535 || packets < 1 || packets > 8
                || !flowStackProbeRunning.compareAndSet(false, true)) return;
        new Thread(() -> {
            StringBuilder record = new StringBuilder("nonce=" + nonce + "\nsourcePort=" + sourcePort
                    + "\nendpoint=" + destination + ":" + destinationPort + "\nuid="
                    + android.os.Process.myUid() + "\n");
            try (DatagramSocket socket = new DatagramSocket(sourcePort,
                    InetAddress.getByName(destination.contains(":")
                            ? VpnTunPlatformSession.IPV6_ADDRESS : VpnTunPlatformSession.IPV4_ADDRESS))) {
                socket.setSoTimeout(1500);
                InetAddress endpoint = InetAddress.getByName(destination);
                if (endpoint.isLoopbackAddress() || endpoint.isAnyLocalAddress()
                        || endpoint.isLinkLocalAddress() || endpoint.isMulticastAddress())
                    throw new IllegalArgumentException("probe requires a unicast underlay endpoint");
                socket.connect(endpoint, destinationPort);
                for (int index = 0; index < packets; ++index) {
                    byte[] sent = (nonce + ":" + index).getBytes(java.nio.charset.StandardCharsets.UTF_8);
                    socket.send(new DatagramPacket(sent, sent.length));
                    String outcome;
                    try {
                        byte[] received = new byte[256];
                        DatagramPacket reply = new DatagramPacket(received, received.length);
                        socket.receive(reply);
                        outcome = java.util.Arrays.equals(sent,
                                java.util.Arrays.copyOf(received, reply.getLength())) ? "echo" : "wrong_reply";
                    } catch (java.net.SocketTimeoutException timeout) { outcome = "timeout"; }
                    record.append("packet.").append(index).append('=').append(outcome).append('\n');
                }
            } catch (Exception error) {
                record.append("error=").append(error.getClass().getSimpleName()).append('\n');
            } finally {
                java.io.File result = new java.io.File(context.getFilesDir(), "product-state/s237-probe.properties");
                try {
                    result.getParentFile().mkdirs();
                    try (java.io.FileOutputStream stream = new java.io.FileOutputStream(result)) {
                        stream.write(record.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    }
                } catch (java.io.IOException error) {
                    android.util.Log.e("SakamotoFlowStackProbe", "probe record failed", error);
                }
                flowStackProbeRunning.set(false);
            }
        }, "s237-udp-probe").start();
    }

    private void sendTunGraphProbe(String nonce, int sourcePort) {
        if (nonce == null || !nonce.matches("[a-zA-Z0-9_-]{1,120}")
                || sourcePort < 1024 || sourcePort > 65535) return;
        final java.io.File result = new java.io.File(context.getFilesDir(), "product-state/s213-probe.properties");
        new Thread(() -> {
            String outcome;
            try (DatagramSocket socket = new DatagramSocket(sourcePort,
                    InetAddress.getByName(VpnTunPlatformSession.IPV4_ADDRESS))) {
                socket.setSoTimeout(300);
                socket.connect(InetAddress.getByName("198.18.213.1"), 40633);
                byte[] payload = nonce.getBytes(java.nio.charset.StandardCharsets.UTF_8);
                socket.send(new DatagramPacket(payload, payload.length));
                try {
                    socket.receive(new DatagramPacket(new byte[256], 256));
                    outcome = "received";
                } catch (java.net.SocketTimeoutException expected) {
                    outcome = "timeout";
                }
            } catch (Exception error) {
                outcome = "error:" + error.getClass().getSimpleName();
            }
            try {
                result.getParentFile().mkdirs();
                try (java.io.FileOutputStream stream = new java.io.FileOutputStream(result)) {
                    stream.write(("nonce=" + nonce + "\nsourcePort=" + sourcePort
                            + "\nuid=" + android.os.Process.myUid() + "\noutcome=" + outcome + "\n")
                            .getBytes(java.nio.charset.StandardCharsets.UTF_8));
                }
            } catch (java.io.IOException error) {
                android.util.Log.e("SakamotoTunProbe", "probe record failed", error);
            }
        }, "s213-udp-probe").start();
    }

    private void sendTunProtocolProbe(String nonce, int sourcePort, int family, int protocol) {
        if (nonce == null || !nonce.matches("[a-zA-Z0-9_-]{1,120}")
                || sourcePort < 1024 || sourcePort > 65535
                || (family != 4 && family != 6) || (protocol != 6 && protocol != 17)) return;
        final java.io.File result = new java.io.File(context.getFilesDir(), "product-state/s198-probe.properties");
        new Thread(() -> {
            String outcome;
            try {
                InetAddress source = InetAddress.getByName(family == 4
                        ? VpnTunPlatformSession.IPV4_ADDRESS : VpnTunPlatformSession.IPV6_ADDRESS);
                InetAddress destination = InetAddress.getByName(family == 4
                        ? "198.18.198.1" : "fd00:198::1");
                if (protocol == 17) {
                    try (DatagramSocket socket = new DatagramSocket(sourcePort, source)) {
                        socket.setSoTimeout(400);
                        socket.connect(destination, 40634);
                        byte[] payload = nonce.getBytes(java.nio.charset.StandardCharsets.UTF_8);
                        socket.send(new DatagramPacket(payload, payload.length));
                        socket.receive(new DatagramPacket(new byte[256], 256));
                        outcome = "received";
                    }
                } else {
                    try (Socket socket = new Socket()) {
                        socket.setTcpNoDelay(true);
                        socket.bind(new InetSocketAddress(source, sourcePort));
                        socket.connect(new InetSocketAddress(destination, 40634), 400);
                        outcome = "connected";
                    }
                }
            } catch (java.net.SocketTimeoutException expected) {
                outcome = "timeout";
            } catch (Exception error) {
                outcome = "error:" + error.getClass().getSimpleName();
            }
            try {
                result.getParentFile().mkdirs();
                try (java.io.FileOutputStream stream = new java.io.FileOutputStream(result)) {
                    stream.write(("nonce=" + nonce + "\nsourcePort=" + sourcePort
                            + "\nfamily=" + family + "\nprotocol=" + protocol
                            + "\nuid=" + android.os.Process.myUid() + "\noutcome=" + outcome + "\n")
                            .getBytes(java.nio.charset.StandardCharsets.UTF_8));
                }
            } catch (java.io.IOException error) {
                android.util.Log.e("SakamotoTunProbe", "protocol probe record failed", error);
            }
        }, "s198-protocol-probe").start();
    }
}
