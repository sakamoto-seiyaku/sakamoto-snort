package com.sakamoto.snort.androidruntime.debug.probe.protocol;

import static com.sakamoto.snort.androidruntime.debug.probe.protocol.ProbeIo.gate;
import static com.sakamoto.snort.androidruntime.debug.probe.protocol.ProbeIo.hex;
import static com.sakamoto.snort.androidruntime.debug.probe.protocol.ProbeIo.read;
import static com.sakamoto.snort.androidruntime.debug.probe.protocol.ProbeIo.report;
import static com.sakamoto.snort.androidruntime.debug.probe.protocol.ProbeIo.toHex;

import android.content.Context;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.json.JSONArray;
import org.json.JSONObject;

final class SocksProbe {
    private SocksProbe() {}

    /* A SOCKS exchange as explicit steps: send bytes, then read exactly the expected reply length.
     * A refused request gets no reply; the read times out and the remaining steps are skipped. */
    static void socksSteps(Context app, JSONObject plan, JSONObject result, String nonce,
            InetAddress endpoint, InetAddress local, int source, int port) throws Exception {
        JSONArray steps = plan.getJSONArray("socksSteps");
        int timeout = plan.optInt("socksTimeoutMs", 2500);
        if (steps.length() < 1 || steps.length() > 8 || timeout < 200 || timeout > 10000)
            throw new IllegalArgumentException("bounded SOCKS probe");
        JSONArray replies = new JSONArray();
        result.put("socksReplies", replies);
        try (Socket socket = new Socket()) {
            socket.setReuseAddress(true); socket.setTcpNoDelay(true);
            socket.bind(new InetSocketAddress(local, source));
            socket.connect(new InetSocketAddress(endpoint, port), 10000);
            socket.setSoTimeout(timeout);
            result.put("local", socket.getLocalSocketAddress().toString());
            Thread.sleep(Math.max(0, Math.min(5000, plan.optInt("socksConnectDelayMs", 0))));
            for (int i = 0; i < steps.length(); ++i) {
                JSONObject step = steps.getJSONObject(i);
                byte[] send = hex(step.getString("send"));
                int expect = step.optInt("expect", 0);
                if (expect < 0 || expect > 4096) throw new IllegalArgumentException("SOCKS expect");
                JSONObject entry = new JSONObject().put("index", i).put("sentBytes", send.length);
                replies.put(entry);
                try {
                    socket.getOutputStream().write(send);
                    socket.getOutputStream().flush();
                    byte[] reply = new byte[expect];
                    for (int got = 0; got < expect;) {
                        int n = socket.getInputStream().read(reply, got, expect - got);
                        if (n < 0) throw new java.io.EOFException("closed");
                        got += n;
                    }
                    entry.put("status", "answered").put("replyHex", toHex(reply));
                } catch (SocketTimeoutException timedOut) {
                    entry.put("status", "timeout");
                    break;
                } catch (java.io.IOException closed) {
                    entry.put("status", "closed").put("error", closed.toString());
                    break;
                }
            }
            Thread.sleep(Math.max(0, Math.min(10000, plan.optInt("socksHoldMs", 0))));
            if (plan.optBoolean("socksGate")) report(app, nonce, result, "socks_done");
            Thread.sleep(Math.max(0, Math.min(10000, plan.optInt("socksAfterMs", 0))));
        }
    }

    static void proxy(Context app, JSONObject plan, JSONObject result, String nonce,
            InetAddress endpoint, InetAddress local, int source, int port) throws Exception {
        try (Socket socket = new Socket()) {
            socket.setReuseAddress(true); socket.setTcpNoDelay(true);
            socket.bind(new InetSocketAddress(local, source));
            socket.connect(new InetSocketAddress(endpoint, port), 10000); socket.setSoTimeout(10000);
            result.put("local", socket.getLocalSocketAddress().toString());
            gate(app, nonce, result, "connected_ready");
            socket.getOutputStream().write(new byte[] {5, 2, 0, (byte) 128});
            if (!Arrays.equals(read(socket.getInputStream(), 2), new byte[] {5, 0}))
                throw new IllegalStateException("SOCKS5 method selection");
            byte[] address = endpoint.getAddress();
            if (address.length != 4) throw new IllegalArgumentException("probe IPv4 target");
            int target = plan.getInt("targetPort");
            if (target < 1 || target > 65535) throw new IllegalArgumentException("proxy target port");
            byte[] request = new byte[] {5, 1, 0, 1, address[0], address[1], address[2], address[3],
                    (byte) (target >>> 8), (byte) target};
            socket.getOutputStream().write(request);
            byte[] response = read(socket.getInputStream(), 10);
            request[1] = 0;
            if (!Arrays.equals(request, response)) throw new IllegalStateException("SOCKS5 CONNECT");
            result.put("proxyConnected", true);
            byte[] first = (nonce + ":0\n").getBytes(StandardCharsets.US_ASCII);
            socket.getOutputStream().write(first);
            if (!Arrays.equals(first, read(socket.getInputStream(), first.length)))
                throw new IllegalStateException("proxy initial delivery");
            gate(app, nonce, result, "tunnel_ready");
            byte[] blocked = (nonce + ":1\n").getBytes(StandardCharsets.US_ASCII);
            socket.setSoTimeout(1200); socket.getOutputStream().write(blocked);
            try { socket.getInputStream().read(); throw new IllegalStateException("expected proxy policy timeout"); }
            catch (SocketTimeoutException expected) { result.put("blockedTimeout", true); }
            gate(app, nonce, result, "blocked");
            socket.setSoTimeout(15000);
            if (!Arrays.equals(blocked, read(socket.getInputStream(), blocked.length)))
                throw new IllegalStateException("proxy recovery delivery");
            for (int i = 2; i < 26; ++i) {
                byte[] message = (nonce + ":" + i + "\n").getBytes(StandardCharsets.US_ASCII);
                socket.getOutputStream().write(message);
                if (!Arrays.equals(message, read(socket.getInputStream(), message.length)))
                    throw new IllegalStateException("proxy relayed delivery");
                Thread.sleep(30);
            }
            result.put("echoes", 25); gate(app, nonce, result, "budget_done");
        }
    }
}
