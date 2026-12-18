package com.sakamoto.snort.androidruntime.debug.probe.protocol;

import android.content.Context;

import java.net.InetAddress;

import org.json.JSONObject;

public final class ProtocolScenarios {
    private ProtocolScenarios() {}

    public static void run(Context app, JSONObject plan, JSONObject result, String nonce,
            InetAddress endpoint, InetAddress local, int source, int port) throws Exception {
        if (plan.has("t15InitialHex") || plan.has("t16Sequence")) QuicProbe.quicInitial(
                    app, plan, result, nonce, endpoint, local, source, port);
        else if (plan.has("udpSteps")) DatagramProbe.udpSteps(
                    app, plan, result, nonce, endpoint, local, source, port);
        else if (plan.has("socksSteps")) SocksProbe.socksSteps(
                    app, plan, result, nonce, endpoint, local, source, port);
        else if (plan.has("httpRequests")) HttpProbe.httpRequests(
                    app, plan, result, nonce, endpoint, local, source, port);
        else if (plan.has("t14WireHex")) TcpProbe.tcpReassembly(
                    app, plan, result, nonce, endpoint, local, source, port);
        else if (plan.has("t13RawHex")) TcpProbe.sniRaw(
                    app, plan, result, nonce, endpoint, local, source, port);
        else if (plan.optString("r4Protocol").equals("rtp_udp")) DatagramProbe.realtime(
                    app, plan, result, nonce, endpoint, local, source, port);
        else if (plan.optString("r3Protocol").equals("socks5")) SocksProbe.proxy(
                    app, plan, result, nonce, endpoint, local, source, port);
        else if (plan.optString("r3Protocol").equals("wireguard")) DatagramProbe.wireguard(
                    app, plan, result, nonce, endpoint, local, source, port);
        else if (plan.getString("mode").equals("tcp")) TcpProbe.tcp(
                    app, plan, result, nonce, endpoint, local, source, port);
        else if (plan.getString("mode").equals("udp")) DatagramProbe.udp(
                    app, plan, result, nonce, endpoint, local, source, port);
        else throw new IllegalArgumentException("mode");
    }
}
