package com.sakamoto.snort.androidruntime.debug.probe.protocol;

import static com.sakamoto.snort.androidruntime.debug.probe.protocol.ProbeIo.gate;
import static com.sakamoto.snort.androidruntime.debug.probe.protocol.ProbeIo.hex;
import static com.sakamoto.snort.androidruntime.debug.probe.protocol.ProbeIo.receiveDatagram;
import static com.sakamoto.snort.androidruntime.debug.probe.protocol.ProbeIo.report;
import static com.sakamoto.snort.androidruntime.debug.probe.protocol.ProbeIo.toHex;

import android.content.Context;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.json.JSONArray;
import org.json.JSONObject;

final class DatagramProbe {
    private DatagramProbe() {}

    /* UDP datagrams as explicit steps: optional pause, send, then wait for one reply. A refused
     * datagram gets no echo and the step records a timeout; later steps still run. */
    static void udpSteps(Context app, JSONObject plan, JSONObject result, String nonce,
            InetAddress endpoint, InetAddress local, int source, int port) throws Exception {
        JSONArray steps = plan.getJSONArray("udpSteps");
        int timeout = plan.optInt("udpTimeoutMs", 1500);
        if (steps.length() < 1 || steps.length() > 12 || timeout < 200 || timeout > 10000)
            throw new IllegalArgumentException("bounded UDP probe");
        JSONArray replies = new JSONArray();
        result.put("udpReplies", replies);
        try (DatagramSocket socket = new DatagramSocket(null)) {
            socket.setReuseAddress(true);
            socket.bind(new InetSocketAddress(local, source));
            socket.connect(endpoint, port);
            socket.setSoTimeout(timeout);
            result.put("local", socket.getLocalSocketAddress().toString());
            DatagramPacket reply = new DatagramPacket(new byte[4096], 4096);
            for (int i = 0; i < steps.length(); ++i) {
                JSONObject step = steps.getJSONObject(i);
                Thread.sleep(Math.max(0, Math.min(5000, step.optInt("pauseMs", 0))));
                byte[] send = hex(step.getString("send"));
                JSONObject entry = new JSONObject().put("index", i).put("sentBytes", send.length);
                replies.put(entry);
                socket.send(new DatagramPacket(send, send.length));
                try {
                    reply.setLength(4096);
                    socket.receive(reply);
                    entry.put("status", "answered")
                        .put("replyHex", toHex(Arrays.copyOf(reply.getData(), reply.getLength())));
                } catch (SocketTimeoutException timedOut) {
                    entry.put("status", "timeout");
                }
            }
            if (plan.optBoolean("udpGate")) report(app, nonce, result, "udp_done");
            Thread.sleep(Math.max(0, Math.min(10000, plan.optInt("udpAfterMs", 0))));
        }
    }

    static void udp(Context app, JSONObject plan, JSONObject result, String nonce,
            InetAddress endpoint, InetAddress local, int source, int port) throws Exception {
        try (DatagramSocket socket = new DatagramSocket(null)) {
            socket.setReuseAddress(true); socket.bind(new InetSocketAddress(local, source));
            socket.connect(endpoint, port); socket.setSoTimeout(3000);
            result.put("local", socket.getLocalSocketAddress().toString());
            byte[] dns = hex(plan.getString("dnsHex"));
            socket.send(new DatagramPacket(dns, dns.length));
            DatagramPacket reply = new DatagramPacket(new byte[4096], 4096); socket.receive(reply);
            if (reply.getLength() < 12 || reply.getData()[0] != dns[0] || reply.getData()[1] != dns[1]
                    || (reply.getData()[2] & 0x80) == 0) throw new IllegalStateException("DNS response");
            result.put("dnsReplyBytes", reply.getLength());
            // UDP can duplicate a response. Drain the preceding exchange before
            // the gated protocol transition, without treating it as QUIC data.
            socket.setSoTimeout(250);
            try { for (int i = 0; i < 8; ++i) { reply.setLength(4096); socket.receive(reply); } }
            catch (SocketTimeoutException drained) { }
            gate(app, nonce, result, "dns_ready");
            socket.setSoTimeout(3000);
            byte[] initial = hex(plan.getString("quicHex"));
            if (initial.length < 1200) throw new IllegalArgumentException("QUIC Initial datagram");
            socket.send(new DatagramPacket(initial, initial.length));
            reply.setLength(4096); socket.receive(reply);
            if ((reply.getData()[0] & 0xc0) != 0xc0) throw new IllegalStateException("QUIC long-header response");
            result.put("quicReplyBytes", reply.getLength());
            // Drain the rest of the Initial/Handshake flight before the drop probe.
            socket.setSoTimeout(250);
            try { for (int i = 0; i < 8; ++i) { reply.setLength(4096); socket.receive(reply); } }
            catch (SocketTimeoutException drained) { }
            gate(app, nonce, result, "quic_ready");
            byte[] unknown = ("T12-opaque-" + nonce).getBytes(StandardCharsets.US_ASCII);
            socket.setSoTimeout(1200); socket.send(new DatagramPacket(unknown, unknown.length));
            try { reply.setLength(4096); socket.receive(reply); throw new IllegalStateException("expected policy timeout"); }
            catch (SocketTimeoutException expectedTimeout) { result.put("blockedTimeout", true); }
            gate(app, nonce, result, "blocked");
            socket.setSoTimeout(3000);
            for (int i = 0; i < 24; ++i) {
                socket.send(new DatagramPacket(unknown, unknown.length));
                reply.setLength(4096); socket.receive(reply);
                if (reply.getLength() != unknown.length
                        || !Arrays.equals(unknown, Arrays.copyOf(reply.getData(), reply.getLength())))
                    throw new IllegalStateException("UDP echo");
            }
            result.put("echoes", 24); gate(app, nonce, result, "budget_done");
        }
    }

    static void wireguard(Context app, JSONObject plan, JSONObject result, String nonce,
            InetAddress endpoint, InetAddress local, int source, int port) throws Exception {
        JSONObject fixture = plan.getJSONObject("wireguard");
        org.json.JSONArray pairs = fixture.getJSONArray("pairs");
        if (pairs.length() != 26 || !fixture.getString("label").equals(nonce))
            throw new IllegalArgumentException("WireGuard session fixture");
        try (DatagramSocket socket = new DatagramSocket(null)) {
            socket.setReuseAddress(true); socket.bind(new InetSocketAddress(local, source));
            socket.connect(endpoint, port); socket.setSoTimeout(5000);
            result.put("local", socket.getLocalSocketAddress().toString());
            gate(app, nonce, result, "connected_ready");
            byte[] initial = hex(fixture.getString("initial"));
            if (initial.length != 148) throw new IllegalArgumentException("WireGuard initiation");
            socket.send(new DatagramPacket(initial, initial.length));
            receiveDatagram(socket, hex(fixture.getString("response")));
            result.put("handshakeResponse", true);
            byte[] first = hex(pairs.getJSONObject(0).getString("request"));
            socket.send(new DatagramPacket(first, first.length));
            receiveDatagram(socket, hex(pairs.getJSONObject(0).getString("reply")));
            gate(app, nonce, result, "tunnel_ready");
            byte[] blocked = hex(pairs.getJSONObject(1).getString("request"));
            socket.setSoTimeout(1200); socket.send(new DatagramPacket(blocked, blocked.length));
            try { socket.receive(new DatagramPacket(new byte[4096], 4096));
                throw new IllegalStateException("expected WireGuard policy timeout"); }
            catch (SocketTimeoutException expected) { result.put("blockedTimeout", true); }
            gate(app, nonce, result, "blocked");
            socket.setSoTimeout(5000);
            for (int i = 1; i < 26; ++i) {
                byte[] message = hex(pairs.getJSONObject(i).getString("request"));
                socket.send(new DatagramPacket(message, message.length));
                receiveDatagram(socket, hex(pairs.getJSONObject(i).getString("reply")));
                Thread.sleep(30);
            }
            result.put("echoes", 25); gate(app, nonce, result, "budget_done");
        }
    }

    static void realtime(Context app, JSONObject plan, JSONObject result, String nonce,
            InetAddress endpoint, InetAddress local, int source, int port) throws Exception {
        JSONObject fixture = plan.getJSONObject("realtime");
        org.json.JSONArray requests = fixture.getJSONArray("requests");
        org.json.JSONArray replies = fixture.getJSONArray("replies");
        if (requests.length() != 30 || replies.length() != 30)
            throw new IllegalArgumentException("realtime workload size");
        try (DatagramSocket socket = new DatagramSocket(null)) {
            socket.setReuseAddress(true); socket.bind(new InetSocketAddress(local, source));
            socket.connect(endpoint, port); socket.setSoTimeout(5000);
            result.put("local", socket.getLocalSocketAddress().toString());
            byte[] binding = hex(fixture.getString("first"));
            socket.send(new DatagramPacket(binding, binding.length));
            receiveDatagram(socket, hex(fixture.getString("firstReply")));
            result.put("bindingResponse", true);
            gate(app, nonce, result, "connected_ready");
            for (int i = 0; i < 3; ++i) {
                byte[] message = hex(requests.getString(i));
                if (message.length != 172) throw new IllegalArgumentException("RTP PCMU packet");
                socket.send(new DatagramPacket(message, message.length));
                receiveDatagram(socket, hex(replies.getString(i)));
            }
            result.put("mediaResponses", 3);
            gate(app, nonce, result, "realtime_ready");
            byte[] blocked = hex(requests.getString(3));
            socket.setSoTimeout(1200); socket.send(new DatagramPacket(blocked, blocked.length));
            try { socket.receive(new DatagramPacket(new byte[4096], 4096));
                throw new IllegalStateException("expected realtime policy timeout"); }
            catch (SocketTimeoutException expected) { result.put("blockedTimeout", true); }
            gate(app, nonce, result, "blocked");
            socket.setSoTimeout(5000);
            for (int i = 3; i < 28; ++i) {
                byte[] message = hex(requests.getString(i));
                socket.send(new DatagramPacket(message, message.length));
                receiveDatagram(socket, hex(replies.getString(i)));
                Thread.sleep(30);
            }
            result.put("echoes", 25); gate(app, nonce, result, "budget_done");
        }
    }
}
