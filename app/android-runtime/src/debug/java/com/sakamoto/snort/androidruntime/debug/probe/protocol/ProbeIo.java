package com.sakamoto.snort.androidruntime.debug.probe.protocol;

import android.content.Context;
import android.os.SystemClock;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.json.JSONObject;

public final class ProbeIo {
    private ProbeIo() {}

    static byte[] hex(String value) {
        if (value.length() > 65536 || (value.length() & 1) != 0
                || !value.matches("[0-9a-fA-F]*")) throw new IllegalArgumentException("hex payload");
        byte[] bytes = new byte[value.length() / 2];
        for (int i = 0; i < bytes.length; ++i)
            bytes[i] = (byte) Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16);
        return bytes;
    }

    public static String toHex(byte[] bytes) {
        StringBuilder value = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            value.append(Character.forDigit((b & 255) >>> 4, 16));
            value.append(Character.forDigit(b & 15, 16));
        }

        return value.toString();
    }

    public static void report(Context app, String nonce, JSONObject value, String phase) throws Exception {
        value.put("phase", phase).put("phaseMs", SystemClock.elapsedRealtime());
        File destination = new File(app.getFilesDir(), "product-state/t12-" + nonce + ".json");
        destination.getParentFile().mkdirs();
        File pending = new File(destination.getParentFile(), "t12-" + nonce + ".pending");
        try (FileOutputStream output = new FileOutputStream(pending)) {
            output.write(value.toString().getBytes(StandardCharsets.UTF_8));
        }

        if (!pending.renameTo(destination)) throw new java.io.IOException("probe report rename");
    }

    public static void gate(Context app, String nonce, JSONObject value, String phase) throws Exception {
        report(app, nonce, value, phase);
        File release = new File(app.getFilesDir(), "product-state/t12-release-" + nonce + "-" + phase);
        long deadline = SystemClock.elapsedRealtime() + 60000;
        while (!release.exists() && SystemClock.elapsedRealtime() < deadline) Thread.sleep(20);
        if (!release.exists()) throw new IllegalStateException("release deadline " + phase);
    }

    static byte[] read(InputStream input, int length) throws Exception {
        byte[] bytes = new byte[length];
        int at = 0;
        while (at < length) {
            int count = input.read(bytes, at, length - at);
            if (count < 0) throw new java.io.EOFException("short echo");
            at += count;
        }

        return bytes;
    }

    static String readLine(InputStream input) throws Exception {
        StringBuilder line = new StringBuilder();
        while (line.length() < 1024) {
            int value = input.read();
            if (value < 0) throw new java.io.EOFException("protocol response");
            line.append((char) value);
            if (line.toString().endsWith("\r\n")) return line.toString();
        }

        throw new IllegalStateException("protocol response limit");
    }

    static void receiveDatagram(DatagramSocket socket, byte[] expected) throws Exception {
        DatagramPacket response = new DatagramPacket(new byte[4096], 4096);
        socket.receive(response);
        if (!Arrays.equals(expected, Arrays.copyOf(response.getData(), response.getLength())))
            throw new IllegalStateException("protocol peer response mismatch");
    }
}
