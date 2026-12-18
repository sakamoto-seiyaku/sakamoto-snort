package com.sakamoto.snort.androidruntime.debug.probe.protocol;

import static com.sakamoto.snort.androidruntime.debug.probe.protocol.ProbeIo.gate;
import static com.sakamoto.snort.androidruntime.debug.probe.protocol.ProbeIo.hex;
import static com.sakamoto.snort.androidruntime.debug.probe.protocol.ProbeIo.read;
import static com.sakamoto.snort.androidruntime.debug.probe.protocol.ProbeIo.readLine;

import android.content.Context;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

import org.json.JSONObject;

final class TcpProbe {
    private TcpProbe() {}

    static void tcp(Context app, JSONObject plan, JSONObject result, String nonce,
            InetAddress endpoint, InetAddress local, int source, int port) throws Exception {
        try (Socket socket = new Socket()) {
            socket.setReuseAddress(true); socket.setTcpNoDelay(true);
            socket.bind(new InetSocketAddress(local, source));
            socket.connect(new InetSocketAddress(endpoint, port), 10000); socket.setSoTimeout(10000);
            result.put("local", socket.getLocalSocketAddress().toString());
            boolean ftp = plan.optBoolean("ftp");
            if (plan.optBoolean("t13Direct")) {
                // TLS is the first application message, without upgrade negotiation.
            } else if (ftp) {
                String banner = readLine(socket.getInputStream());
                if (!banner.startsWith("220 ") || !banner.contains(" FTPd "))
                    throw new IllegalStateException("FTP banner");
                result.put("ftpBanner", banner);
                gate(app, nonce, result, "ftp_ready");
                socket.getOutputStream().write("AUTH TLS\r\n".getBytes(StandardCharsets.US_ASCII));
                String response = readLine(socket.getInputStream());
                if (!response.equals("234 Ready for TLS\r\n"))
                    throw new IllegalStateException("FTP AUTH TLS");
                result.put("ftpUpgrade", response);
            } else {
                byte[] request = ("GET /" + nonce + " HTTP/1.1\r\nHost: example.test\r\n"
                        + "Connection: Upgrade\r\nUpgrade: TLS/1.2\r\n\r\n").getBytes(StandardCharsets.US_ASCII);
                socket.getOutputStream().write(request);
                StringBuilder header = new StringBuilder();
                while (header.length() < 1024 && !header.toString().endsWith("\r\n\r\n")) {
                    int value = socket.getInputStream().read();
                    if (value < 0) throw new java.io.EOFException("HTTP response");
                    header.append((char) value);
                }
                if (!header.toString().startsWith("HTTP/1.1 101")) throw new IllegalStateException("HTTP upgrade");
                result.put("httpResponse", header.toString());
                gate(app, nonce, result, "http_ready");
            }
            final byte[] expected = hex(plan.getString("certificateSha256"));
            if (expected.length != 32) throw new IllegalArgumentException("certificate pin");
            X509TrustManager pin = new X509TrustManager() {
                public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
                public void checkClientTrusted(X509Certificate[] chain, String auth) throws CertificateException {
                    throw new CertificateException("client trust unused");
                }
                public void checkServerTrusted(X509Certificate[] chain, String auth) throws CertificateException {
                    try {
                        if (chain.length == 0 || !Arrays.equals(expected,
                                MessageDigest.getInstance("SHA-256").digest(chain[0].getEncoded())))
                            throw new CertificateException("test endpoint certificate pin mismatch");
                    } catch (CertificateException error) { throw error; }
                    catch (Exception error) { throw new CertificateException(error); }
                }
            };
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, new TrustManager[] {pin}, null);
            try (SSLSocket tls = (SSLSocket) context.getSocketFactory().createSocket(socket,
                    plan.optBoolean("t13Absent") ? endpoint.getHostAddress() : "example.test", port, false)) {
                if (plan.optBoolean("t13Absent")) {
                    javax.net.ssl.SSLParameters parameters = tls.getSSLParameters();
                    parameters.setServerNames(java.util.Collections.emptyList());
                    tls.setSSLParameters(parameters);
                }
                tls.setEnabledProtocols(new String[] {"TLSv1.2"}); tls.setSoTimeout(15000); tls.startHandshake();
                result.put("tlsProtocol", tls.getSession().getProtocol()).put("cipher", tls.getSession().getCipherSuite());
                gate(app, nonce, result, "tls_ready");
                if (plan.optBoolean("domainChecks")) {
                    byte[] changed = (nonce + ":domain-change\n").getBytes(StandardCharsets.US_ASCII);
                    tls.getOutputStream().write(changed);
                    if (!Arrays.equals(changed, read(tls.getInputStream(), changed.length)))
                        throw new IllegalStateException("domain update TLS receipt");
                    gate(app, nonce, result, "domain_changed");
                }
                byte[] payload = (ftp ? "NOOP " + nonce + ":blocked\r\n" : nonce + ":blocked\n")
                        .getBytes(StandardCharsets.US_ASCII);
                byte[] expectedReply = (ftp ? "200 " + nonce + ":blocked\r\n" : nonce + ":blocked\n")
                        .getBytes(StandardCharsets.US_ASCII);
                tls.setSoTimeout(1200); tls.getOutputStream().write(payload);
                try { tls.getInputStream().read(); throw new IllegalStateException("expected policy timeout"); }
                catch (SocketTimeoutException expectedTimeout) { result.put("blockedTimeout", true); }
                gate(app, nonce, result, "blocked");
                tls.setSoTimeout(15000);
                if (!Arrays.equals(expectedReply, read(tls.getInputStream(), expectedReply.length)))
                    throw new IllegalStateException("recovered TLS echo");
                for (int i = 0; i < 24; ++i) {
                    byte[] message = (ftp ? "NOOP " + nonce + ":" + i + "\r\n" : nonce + ":" + i + "\n")
                            .getBytes(StandardCharsets.US_ASCII);
                    byte[] wanted = (ftp ? "200 " + nonce + ":" + i + "\r\n" : nonce + ":" + i + "\n")
                            .getBytes(StandardCharsets.US_ASCII);
                    tls.getOutputStream().write(message);
                    if (!Arrays.equals(wanted, read(tls.getInputStream(), wanted.length)))
                        throw new IllegalStateException("TLS echo");
                    Thread.sleep(30);
                }
                result.put("echoes", 25);
                gate(app, nonce, result, "budget_done");
            }
        }
    }

    static void sniRaw(Context app, JSONObject plan, JSONObject result, String nonce,
            InetAddress endpoint, InetAddress local, int source, int port) throws Exception {
        try (Socket socket = new Socket()) {
            socket.setTcpNoDelay(true); socket.bind(new InetSocketAddress(local, source));
            socket.connect(new InetSocketAddress(endpoint, port), 10000); socket.setSoTimeout(10000);
            byte[] hello = hex(plan.getString("t13RawHex"));
            socket.getOutputStream().write(hello);
            if (socket.getInputStream().read() != 65) throw new IllegalStateException("raw endpoint receipt");
            result.put("sentBytes", hello.length).put("endpointReceipt", true);
            gate(app, nonce, result, "raw_ready");
        }
    }

    static void tcpReassembly(Context app, JSONObject plan, JSONObject result, String nonce,
            InetAddress endpoint, InetAddress local, int source, int port) throws Exception {
        byte[] hello = hex(plan.getString("t14WireHex"));
        int count = plan.optInt("t14Count", 1), prefix = plan.optInt("t14Prefix", 20);
        int delay = plan.optInt("t14DelayMs", 80);
        if (count < 1 || count > 48 || hello.length > 4097 || prefix < 1
                || prefix >= hello.length || delay < 0 || delay > 2000)
            throw new IllegalArgumentException("bounded TCP reassembly probe");
        ArrayList<Socket> sockets = new ArrayList<>();
        try {
            for (int i = 0; i < count; ++i) {
                Socket socket = new Socket(); sockets.add(socket);
                socket.setTcpNoDelay(true); socket.bind(new InetSocketAddress(local, source + i));
                socket.connect(new InetSocketAddress(endpoint, port), 10000); socket.setSoTimeout(15000);
            }
            result.put("connections", count);
            gate(app, nonce, result, "connected_ready");
            for (Socket socket : sockets) socket.getOutputStream().write(hello, 0, prefix);
            result.put("prefixBytes", prefix);
            if (plan.optBoolean("t14HoldPrefix", false)) gate(app, nonce, result, "prefix_ready");
            else Thread.sleep(delay);
            for (Socket socket : sockets) socket.getOutputStream().write(hello, prefix, hello.length - prefix);
            for (Socket socket : sockets)
                if (socket.getInputStream().read() != 65) throw new IllegalStateException("TCP endpoint receipt");
            result.put("sentBytesPerConnection", hello.length).put("endpointReceipts", count);
            gate(app, nonce, result, "raw_ready");
        } finally {
            for (Socket socket : sockets) try { socket.close(); } catch (Exception ignored) { }
        }
    }
}
