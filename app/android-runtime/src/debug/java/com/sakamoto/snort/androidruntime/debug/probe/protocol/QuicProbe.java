package com.sakamoto.snort.androidruntime.debug.probe.protocol;

import static com.sakamoto.snort.androidruntime.debug.probe.protocol.ProbeIo.gate;
import static com.sakamoto.snort.androidruntime.debug.probe.protocol.ProbeIo.hex;
import static com.sakamoto.snort.androidruntime.debug.probe.protocol.ProbeIo.receiveDatagram;
import static com.sakamoto.snort.androidruntime.debug.probe.protocol.ProbeIo.toHex;

import android.content.Context;
import android.os.SystemClock;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.json.JSONArray;
import org.json.JSONObject;

final class QuicProbe {
    private QuicProbe() {}

    static void quicInitial(Context app, JSONObject plan, JSONObject result, String nonce,
            InetAddress endpoint, InetAddress local, int source, int port) throws Exception {
        try (DatagramSocket socket = new DatagramSocket(null)) {
            socket.setReuseAddress(true); socket.bind(new InetSocketAddress(local, source));
            socket.connect(endpoint, port); socket.setSoTimeout(5000);
            result.put("local", socket.getLocalSocketAddress().toString());
            byte[] prelude = hex(plan.getString("preludeHex"));
            byte[] preludeReply = hex(plan.getString("preludeReplyHex"));
            for (int i = 0; i < 2; ++i) {
                socket.send(new DatagramPacket(prelude, prelude.length));
                receiveDatagram(socket, preludeReply);
            }
            if (plan.has("t16Sequence")) {
                org.json.JSONArray sequence = plan.getJSONArray("t16Sequence");
                if (sequence.length() < 1 || sequence.length() > 20)
                    throw new IllegalArgumentException("QUIC sequence count");
                org.json.JSONArray replies = new org.json.JSONArray();
                for (int i = 0; i < sequence.length(); ++i) {
                    byte[] packet = hex(sequence.getString(i));
                    if (packet.length < 1200 || packet.length > 4096)
                        throw new IllegalArgumentException("Initial size");
                    socket.send(new DatagramPacket(packet, packet.length));
                    if (plan.optBoolean("rawInitial")) {
                        socket.setSoTimeout(5000); receiveDatagram(socket, packet);
                    } else {
                        socket.setSoTimeout(50);
                        try {
                            for (int j = 0; j < 8; ++j) {
                                DatagramPacket reply = new DatagramPacket(new byte[4096], 4096);
                                socket.receive(reply);
                                replies.put(toHex(Arrays.copyOf(reply.getData(), reply.getLength())));
                            }
                        } catch (SocketTimeoutException drained) { }
                    }
                }
                result.put("sequenceReplies", replies);
                if (plan.optBoolean("assemblyTimeout")) {
                    long began = android.os.SystemClock.elapsedRealtimeNanos();
                    Thread.sleep(5100);
                    result.put("timeoutWaitNs", android.os.SystemClock.elapsedRealtimeNanos() - began);
                }
            } else {
            byte[] initial = hex(plan.getString("t15InitialHex"));
            socket.send(new DatagramPacket(initial, initial.length));
            boolean initialBlocked = plan.optBoolean("initialBlocked");
            if (initialBlocked) {
                socket.setSoTimeout(1200);
                try { socket.receive(new DatagramPacket(new byte[4096], 4096));
                    throw new IllegalStateException("expected Initial policy timeout"); }
                catch (SocketTimeoutException expected) { result.put("initialTimeout", true); }
            } else if (plan.optBoolean("rawInitial")) {
                receiveDatagram(socket, initial);
                result.put("rawInitialReceived", true);
            } else {
                DatagramPacket reply = new DatagramPacket(new byte[4096], 4096);
                socket.receive(reply);
                if (reply.getLength() < 20 || (reply.getData()[0] & 0xc0) != 0xc0)
                    throw new IllegalStateException("QUIC Initial response");
                result.put("initialReplyHex", toHex(Arrays.copyOf(reply.getData(), reply.getLength())));
                socket.setSoTimeout(250);
                try { for (int i = 0; i < 8; ++i) { reply.setLength(4096); socket.receive(reply); } }
                catch (SocketTimeoutException drained) { }
            }
            }
            gate(app, nonce, result, "quic_ready");
            if (plan.optBoolean("domainChecks")) {
                byte[] changed = ("T15-" + nonce + ":domain-change").getBytes(StandardCharsets.US_ASCII);
                socket.setSoTimeout(5000); socket.send(new DatagramPacket(changed, changed.length));
                receiveDatagram(socket, changed);
                gate(app, nonce, result, "domain_changed");
            }
            if (plan.optBoolean("policyBlocked") && !plan.optBoolean("initialBlocked")) {
                byte[] blocked = ("T15-" + nonce + ":blocked").getBytes(StandardCharsets.US_ASCII);
                socket.setSoTimeout(1200); socket.send(new DatagramPacket(blocked, blocked.length));
                try { socket.receive(new DatagramPacket(new byte[4096], 4096));
                    throw new IllegalStateException("expected QUIC policy timeout"); }
                catch (SocketTimeoutException expected) { result.put("blockedTimeout", true); }
                gate(app, nonce, result, "blocked");
            }
            socket.setSoTimeout(5000);
            for (int i = 0; i < 25; ++i) {
                byte[] message = ("T15-" + nonce + ":" + i).getBytes(StandardCharsets.US_ASCII);
                socket.send(new DatagramPacket(message, message.length));
                receiveDatagram(socket, message);
            }
            result.put("echoes", 25); gate(app, nonce, result, "budget_done");
        }
    }
}
