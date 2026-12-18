package com.sakamoto.snort.androidruntime.debug.probe.protocol;

import static com.sakamoto.snort.androidruntime.debug.probe.protocol.ProbeIo.gate;
import static com.sakamoto.snort.androidruntime.debug.probe.protocol.ProbeIo.hex;
import static com.sakamoto.snort.androidruntime.debug.probe.protocol.ProbeIo.read;
import static com.sakamoto.snort.androidruntime.debug.probe.protocol.ProbeIo.toHex;

import android.content.Context;
import android.os.SystemClock;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import org.json.JSONArray;
import org.json.JSONObject;

public final class DnsProbe {
    private DnsProbe() {}

    public static void dnsQueries(Context app, JSONObject plan, JSONObject result, String nonce,
            InetAddress endpoint, InetAddress local, int source, int port) throws Exception {
        org.json.JSONArray queries = plan.getJSONArray("dnsQueries");
        int timeout = plan.has("dnsProxyTimeoutMs")
                ? plan.getInt("dnsProxyTimeoutMs") : plan.optInt("dnsTimeoutMs", 1000);
        int delay = plan.optInt("dnsQueryDelayMs", 0);
        int initialDelay = plan.optInt("dnsInitialDelayMs", 0);
        boolean gateReads = plan.optBoolean("dnsGateAfterReads");
        int gateSend = plan.optInt("dnsGateAfterSend", -1);
        // 65 complete queries exercise the Product's fixed 64-transaction cap.
        if (queries.length() < 1 || queries.length() > 65 || port != 53
                || timeout < 100 || timeout > (plan.has("dnsProxyTimeoutMs") ? 12000 : 3000)
                || delay < 0 || delay > 1000 || initialDelay < 0 || initialDelay > 3000
                || (plan.optBoolean("dnsPipeline") && delay != 0 && queries.length() > 8)
                || gateSend < -1 || gateSend >= queries.length()
                || ((gateReads || gateSend >= 0) && (queries.length() > 8 || plan.optBoolean("dnsPipeline"))))
            throw new IllegalArgumentException("bounded ordinary DNS probe");
        org.json.JSONArray exchanges = new org.json.JSONArray();
        result.put("dnsExchanges", exchanges);
        try (DatagramSocket socket = new DatagramSocket(null)) {
            socket.bind(new InetSocketAddress(local, source));
            socket.connect(endpoint, port); socket.setSoTimeout(timeout);
            result.put("local", socket.getLocalSocketAddress().toString());
            result.put("resolver", socket.getRemoteSocketAddress().toString());
            // Stage the ordinary UI before the first actual DNS datagram.
            // Product's query deadline starts on that datagram, unchanged.
            if (initialDelay != 0) Thread.sleep(initialDelay);
            byte[] received = new byte[8193];
            if (plan.optBoolean("dnsPipeline")) {
                byte[][] requests = new byte[queries.length()][];
                boolean[] answered = new boolean[queries.length()];
                for (int i = 0; i < requests.length; ++i) {
                    // A short ordinary pipeline can establish a later packet's
                    // UID lookup precondition without waiting for DNS latency.
                    if (i != 0 && delay != 0) Thread.sleep(delay);
                    requests[i] = hex(queries.getString(i));
                    if (requests[i].length < 2 || requests[i].length > 4096)
                        throw new IllegalArgumentException("bounded pipelined DNS identity");
                    for (int j = 0; j < i; ++j)
                        if (requests[i][0] == requests[j][0] && requests[i][1] == requests[j][1])
                            throw new IllegalArgumentException("unique pipelined DNS IDs required");
                    exchanges.put(new JSONObject().put("sentHex", toHex(requests[i])));
                    socket.send(new DatagramPacket(requests[i], requests[i].length));
                }
                // One bounded receive window for the entire ordinary App
                // batch; match real reply IDs instead of assuming arrival order.
                long deadline = SystemClock.elapsedRealtime() + timeout;
                int remaining = requests.length, unmatched = 0;
                while (remaining != 0 && SystemClock.elapsedRealtime() < deadline) {
                    socket.setSoTimeout((int) Math.max(1, deadline - SystemClock.elapsedRealtime()));
                    DatagramPacket reply = new DatagramPacket(received, received.length);
                    try { socket.receive(reply); }
                    catch (SocketTimeoutException finished) { break; }
                    if (reply.getLength() > 8192) throw new IllegalStateException("DNS probe reply size");
                    int index = -1;
                    if (reply.getLength() >= 2)
                        for (int i = 0; i < requests.length; ++i)
                            if (received[0] == requests[i][0] && received[1] == requests[i][1]) index = i;
                    if (index < 0 || answered[index]) {
                        if (++unmatched > 128) throw new IllegalStateException("DNS probe unmatched reply limit");
                        continue;
                    }
                    answered[index] = true; --remaining;
                    exchanges.getJSONObject(index).put("replyHex", toHex(Arrays.copyOf(received, reply.getLength())));
                }
                for (int i = 0; i < requests.length; ++i)
                    if (!answered[i]) exchanges.getJSONObject(i).put("timedOut", true);
                result.put("pipelineReceived", requests.length - remaining).put("pipelineUnmatched", unmatched);
                return;
            }
            for (int i = 0; i < queries.length(); ++i) {
                if (i != 0 && delay != 0) Thread.sleep(delay);
                byte[] request = hex(queries.getString(i));
                if (request.length > 4096) throw new IllegalArgumentException("DNS probe query size");
                JSONObject exchange = new JSONObject().put("sentHex", toHex(request));
                exchanges.put(exchange);
                socket.send(new DatagramPacket(request, request.length));
                if (i == gateSend) gate(app, nonce, result, "dns_udp_sent_" + i);
                DatagramPacket reply = new DatagramPacket(received, received.length);
                try {
                    socket.receive(reply);
                    if (reply.getLength() > 8192) throw new IllegalStateException("DNS probe reply size");
                    exchange.put("replyHex", toHex(Arrays.copyOf(reply.getData(), reply.getLength())));
                } catch (SocketTimeoutException expected) {
                    exchange.put("timedOut", true);
                }
                if (gateReads && i + 1 < queries.length()) gate(app, nonce, result, "dns_udp_read_" + i);
            }
        }
    }

    public static void dnsTcpQueries(Context app, JSONObject plan, JSONObject result, String nonce,
            InetAddress endpoint, InetAddress local, int source, int port) throws Exception {
        org.json.JSONArray queries = plan.getJSONArray("dnsTcpQueries");
        int repeat = plan.optInt("dnsTcpRepeat", 1);
        int timeout = plan.has("dnsProxyTimeoutMs")
                ? plan.getInt("dnsProxyTimeoutMs") : plan.optInt("dnsTimeoutMs", 1000);
        int delay = plan.optInt("dnsQueryDelayMs", 0);
        int writeDelay = plan.optInt("dnsTcpWriteDelayMs", 0);
        int readDelay = plan.optInt("dnsTcpReadDelayMs", 0);
        int receiveBuffer = plan.optInt("dnsTcpReceiveBuffer", 0);
        boolean halfClose = plan.optBoolean("dnsTcpShutdownOutput");
        boolean partialFin = plan.optBoolean("dnsTcpPartialFin");
        boolean reset = plan.optBoolean("dnsTcpResetAfterWrite");
        boolean pipeline = plan.optBoolean("dnsTcpPipeline");
        int gateAfterRead = plan.optInt("dnsTcpGateAfterRead", -1);
        org.json.JSONArray sizes = plan.optJSONArray("dnsTcpWriteSizes");
        if (queries.length() < 1 || queries.length() > 4096 || repeat < 1 || repeat > 4096
                || queries.length() * repeat > 4096 || port != 53
                || timeout < 100 || timeout > (plan.has("dnsProxyTimeoutMs") ? 12000 : 3000)
                || gateAfterRead < -1 || gateAfterRead >= queries.length() * repeat
                || (gateAfterRead >= 0 && pipeline)
                || delay < 0 || delay > 1000 || readDelay < 0 || readDelay > 10000
                || (receiveBuffer != 0 && (receiveBuffer < 1024 || receiveBuffer > 65536))
                || (partialFin && !halfClose) || ((halfClose || reset) && !pipeline)
                || writeDelay < 0 || writeDelay > 1000 || (sizes != null && sizes.length() > 32))
            throw new IllegalArgumentException("bounded ordinary TCP DNS probe");
        byte[][] frames = new byte[queries.length() * repeat][];
        int total = 0;
        org.json.JSONArray exchanges = new org.json.JSONArray();
        result.put("dnsExchanges", exchanges);
        for (int i = 0; i < frames.length; ++i) {
            byte[] request = hex(queries.getString(i % queries.length()));
            if (request.length < 12 || request.length > 4096 || (total += request.length + 2) > 512 * 1024)
                throw new IllegalArgumentException("TCP DNS probe query size");
            frames[i] = new byte[request.length + 2];
            frames[i][0] = (byte) (request.length >>> 8); frames[i][1] = (byte) request.length;
            System.arraycopy(request, 0, frames[i], 2, request.length);
            exchanges.put(new JSONObject().put("sentHex", toHex(request)));
        }
        try (Socket socket = new Socket()) {
            socket.setReuseAddress(true); socket.setTcpNoDelay(true);
            if (receiveBuffer != 0) socket.setReceiveBufferSize(receiveBuffer);
            socket.bind(new InetSocketAddress(local, source));
            socket.connect(new InetSocketAddress(endpoint, port), timeout); socket.setSoTimeout(timeout);
            result.put("local", socket.getLocalSocketAddress().toString());
            result.put("resolver", socket.getRemoteSocketAddress().toString());
            DataInputStream received = new DataInputStream(socket.getInputStream());
            long deadline = SystemClock.elapsedRealtime() + 15000;
            int batches = pipeline ? 1 : frames.length;
            for (int batch = 0; batch < batches; ++batch) {
                if (SystemClock.elapsedRealtime() >= deadline) { result.put("deadlineReached", true); break; }
                if (batch != 0 && delay != 0) Thread.sleep(delay);
                ByteArrayOutputStream pending = new ByteArrayOutputStream();
                int start = pipeline ? 0 : batch, end = pipeline ? frames.length : batch + 1;
                for (int i = start; i < end; ++i) pending.write(frames[i]);
                byte[] bytes = pending.toByteArray();
                for (int at = 0, part = 0; at < bytes.length; ++part) {
                    int count = sizes != null && part < sizes.length() ? sizes.getInt(part) : bytes.length - at;
                    if (count < 1 || count > 512 * 1024) throw new IllegalArgumentException("TCP DNS write size");
                    count = Math.min(count, bytes.length - at);
                    socket.getOutputStream().write(bytes, at, count); socket.getOutputStream().flush(); at += count;
                    if (at < bytes.length && writeDelay != 0) Thread.sleep(writeDelay);
                }
                if (partialFin) socket.getOutputStream().write(0);
                if (halfClose) { socket.shutdownOutput(); result.put("outputShutdown", true); }
                if (plan.optBoolean("dnsTcpGate")) gate(app, nonce, result, "dns_tcp_written");
                if (reset) { socket.setSoLinger(true, 0); result.put("resetAfterWrite", true); return; }
                if (readDelay != 0) Thread.sleep(readDelay);
                for (int i = start; i < end; ++i) {
                    long remaining = deadline - SystemClock.elapsedRealtime();
                    if (remaining <= 0) { result.put("deadlineReached", true); break; }
                    socket.setSoTimeout((int) Math.min(timeout, remaining));
                    try {
                        int length = received.readUnsignedShort();
                        byte[] reply = new byte[length]; received.readFully(reply);
                        exchanges.getJSONObject(i).put("replyHex", toHex(reply));
                    } catch (SocketTimeoutException expected) {
                        exchanges.getJSONObject(i).put("timedOut", true);
                    }
                    if (i == gateAfterRead) {
                        // One explicitly selected read may pause for controller
                        // publication. Its existing gate is bounded by 60s;
                        // the default 15s socket-work budget is unchanged.
                        long paused = SystemClock.elapsedRealtime();
                        result.put("dnsTcpGateReadIndex", i).put("dnsTcpGateReleased", false);
                        try {
                            gate(app, nonce, result, "dns_tcp_read_" + i);
                            result.put("dnsTcpGateReleased", true);
                        } finally {
                            long waited = SystemClock.elapsedRealtime() - paused;
                            result.put("dnsTcpGateWaitMs", waited);
                            deadline += waited;
                        }
                    }
                }
            }
            // Keep this ordinary App socket alive until the external collector
            // freezes its wire and normal observations. Closing can orphan
            // kernel retransmissions outside the debug UID capture scope.
            if (plan.optBoolean("dnsTcpHoldAfterReads"))
                gate(app, nonce, result, "dns_tcp_read_complete");
        }
    }

    public static void systemDns(JSONObject plan, JSONObject result) throws Exception {
        String name = plan.getString("systemDnsName");
        if (!name.matches("[a-zA-Z0-9.-]{1,253}"))
            throw new IllegalArgumentException("bounded system DNS probe name");
        CountDownLatch completed = new CountDownLatch(1);
        android.os.CancellationSignal cancel = new android.os.CancellationSignal();
        final byte[][] answer = new byte[1][];
        final int[] rcode = {-1};
        final String[] error = new String[1];
        try {
            android.net.DnsResolver.getInstance().rawQuery(null, name,
                    android.net.DnsResolver.CLASS_IN, android.net.DnsResolver.TYPE_A,
                    android.net.DnsResolver.FLAG_NO_CACHE_LOOKUP
                            | android.net.DnsResolver.FLAG_NO_CACHE_STORE
                            | android.net.DnsResolver.FLAG_NO_RETRY,
                    Runnable::run, cancel, new android.net.DnsResolver.Callback<byte[]>() {
                        @Override public void onAnswer(byte[] value, int code) {
                            if (value.length <= 65535) answer[0] = value;
                            else error[0] = "system DNS reply size";
                            rcode[0] = code; completed.countDown();
                        }
                        @Override public void onError(android.net.DnsResolver.DnsException failure) {
                            error[0] = failure.toString(); completed.countDown();
                        }
                    });
            if (!completed.await(10, TimeUnit.SECONDS))
                throw new SocketTimeoutException("system DNS probe deadline");
            result.put("systemDnsRcode", rcode[0]);
            if (answer[0] != null) result.put("systemDnsAnswerHex", toHex(answer[0]));
            if (error[0] != null) result.put("systemDnsError", error[0]);
        } finally {
            cancel.cancel();
        }
    }
}
