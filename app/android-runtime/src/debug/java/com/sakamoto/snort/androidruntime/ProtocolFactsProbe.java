package com.sakamoto.snort.androidruntime;

import static com.sakamoto.snort.androidruntime.debug.probe.protocol.ProbeIo.gate;
import static com.sakamoto.snort.androidruntime.debug.probe.protocol.ProbeIo.report;
import static com.sakamoto.snort.androidruntime.debug.probe.protocol.ProbeIo.toHex;

import android.content.Context;

import com.sakamoto.snort.androidruntime.debug.probe.protocol.DnsProbe;
import com.sakamoto.snort.androidruntime.debug.probe.protocol.ProtocolScenarios;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;

import org.json.JSONObject;

/** Debug-only ordinary app sockets for bounded protocol-fact acceptance.
 * No native Flow mutation, packet injection, socket protection or policy API. */
public final class ProtocolFactsProbe {
    private static final AtomicInteger RUNNING = new AtomicInteger();
    private static final int MAX_CONCURRENT_PROBES = 2;

    private static void observation(Context app, JSONObject plan, JSONObject result, String nonce,
            InetAddress endpoint, InetAddress local, int source, int port) throws Exception {
        int flood = plan.optInt("observationFlood", 10000);
        int window = plan.optInt("observationBatch", 1);
        boolean tolerateLoss = plan.optBoolean("observationTolerateLoss", false);
        int maxTimeouts = plan.optInt("observationMaxTimeouts", 0);
        if (flood < 1 || flood > 10000) throw new IllegalArgumentException("observation flood bound");
        if (window < 1 || window > 16) throw new IllegalArgumentException("observation batch bound");
        if (maxTimeouts < 0 || maxTimeouts > 256 || (tolerateLoss && maxTimeouts == 0)
                || (!tolerateLoss && maxTimeouts != 0))
            throw new IllegalArgumentException("observation timeout bound");
        try (DatagramSocket socket = new DatagramSocket(null)) {
            socket.bind(new InetSocketAddress(local, source));
            socket.connect(endpoint, port); socket.setSoTimeout(tolerateLoss ? 750 : 5000);
            result.put("local", socket.getLocalSocketAddress().toString());
            int[] counts = {1, 3, 1, flood, 1};
            int[] sizes = {32, 40, 32, 32, 32};
            String[] phases = {"observation_created", "observation_tail", "observation_reused",
                    "observation_full", "observation_final"};
            int sequence = 0, sent = 0, received = 0, transportTimeouts = 0, lateReplies = 0;
            java.util.HashSet<String> unresolved = new java.util.HashSet<>();
            for (int phase = 0; phase < counts.length; phase++) {
                for (int offset = 0; offset < counts[phase]; offset += window) {
                    java.util.HashSet<String> pending = new java.util.HashSet<>();
                    int batch = Math.min(window, counts[phase] - offset);
                    for (int i = 0; i < batch; i++) {
                        byte[] payload = Arrays.copyOf((String.format(java.util.Locale.ROOT,
                                "%08d:", sequence++) + nonce).getBytes(StandardCharsets.US_ASCII), sizes[phase]);
                        pending.add(toHex(payload));
                        socket.send(new DatagramPacket(payload, payload.length));
                        sent++;
                        result.put("sent", sent);
                    }
                    while (!pending.isEmpty()) {
                        DatagramPacket reply = new DatagramPacket(new byte[128], 128);
                        try {
                            socket.receive(reply);
                        } catch (SocketTimeoutException missing) {
                            if (!tolerateLoss) throw missing;
                            transportTimeouts += pending.size();
                            if (transportTimeouts > maxTimeouts)
                                throw new IllegalStateException("observation timeout budget");
                            unresolved.addAll(pending);
                            pending.clear();
                            break;
                        }
                        String payload = toHex(Arrays.copyOf(reply.getData(), reply.getLength()));
                        if (pending.remove(payload)) {
                            received++;
                        } else if (unresolved.remove(payload)) {
                            received++;
                            lateReplies++;
                        } else {
                            throw new IllegalStateException("unexpected observation echo");
                        }
                        result.put("received", received);
                    }
                }
                result.put("sent", sent).put("received", received).put("payloadBytes", sizes[phase])
                        .put("transportTimeouts", transportTimeouts).put("lateReplies", lateReplies)
                        .put("unresolvedReplies", unresolved.size());
                gate(app, nonce, result, phases[phase]);
            }
        }
    }

    public static void start(Context context, String text) {
        final JSONObject plan;
        final String nonce;
        try {
            plan = new JSONObject(text); nonce = plan.getString("nonce");
            if (!nonce.matches("[a-zA-Z0-9_-]{1,80}")) return;
        } catch (Exception invalid) { return; }
        int active;
        do {
            active = RUNNING.get();
            if (active >= MAX_CONCURRENT_PROBES) {
                try {
                    JSONObject rejected = new JSONObject();
                    rejected.put("nonce", nonce).put("error", "protocol_probe_capacity");
                    report(context.getApplicationContext(), nonce, rejected, "finished");
                } catch (Exception error) {
                    android.util.Log.e("SakamotoProtocolProbe", "capacity result write failed", error);
                }
                return;
            }
        } while (!RUNNING.compareAndSet(active, active + 1));
        Context app = context.getApplicationContext();
        Thread probe = new Thread(() -> {
            JSONObject result = new JSONObject();
            try {
                result.put("nonce", nonce).put("uid", android.os.Process.myUid()).put("plan", plan);
                InetAddress endpoint = InetAddress.getByName(plan.getString("endpoint"));
                if (endpoint.isAnyLocalAddress() || endpoint.isLoopbackAddress()
                        || endpoint.isLinkLocalAddress() || endpoint.isMulticastAddress())
                    throw new IllegalArgumentException("unicast underlay required");
                InetAddress local = plan.optBoolean("bindDefault") ? null : InetAddress.getByName(VpnTunPlatformSession.IPV4_ADDRESS);
                int source = plan.getInt("source"), port = plan.getInt("port");
                if (source < 1024 || source > 65535 || port < 1 || port > 65535) throw new IllegalArgumentException("port");
                if (plan.has("systemDnsName")) DnsProbe.systemDns(plan, result);
                else if (plan.has("dnsQueries")) DnsProbe.dnsQueries(app, plan, result, nonce, endpoint, local, source, port);
                else if (plan.has("dnsTcpQueries")) DnsProbe.dnsTcpQueries(app, plan, result, nonce, endpoint, local, source, port);
                else if (plan.has("observationFlood")) observation(app, plan, result, nonce, endpoint, local, source, port);
                else ProtocolScenarios.run(app, plan, result, nonce, endpoint, local, source, port);
            } catch (Exception error) {
                try { result.put("error", error.toString()); } catch (Exception ignored) { }
            } finally {
                try { report(app, nonce, result, "finished"); } catch (Exception ignored) { }
                RUNNING.decrementAndGet();
            }
        }, "t12-app-protocol");
        try {
            probe.start();
        } catch (RuntimeException error) {
            RUNNING.decrementAndGet();
            throw error;
        }
    }
}
