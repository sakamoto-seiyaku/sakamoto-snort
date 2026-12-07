package com.sakamoto.snort.androidruntime;

import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.os.SystemClock;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;

/** Control socket JSON-RPC helper used by debug fault hooks. */
public final class RuntimeControlFdClient {
    public static final String CONTROL_SOCKET_NAME = "sucre-snort-control-vnext";
    private static final int CONTROL_SOCKET_TIMEOUT_MILLIS = 2500;
    private static final int CONTROL_MAX_PAYLOAD_BYTES = 1024 * 1024;

    private RuntimeControlFdClient() {}

    public static AttachResult callJson(int id, String command, JSONObject args) {
        LocalSocket socket = null;
        try {
            socket = connectControlSocket();
            OutputStream output = socket.getOutputStream();
            byte[] frame = frameNetstring(requestPayload(
                    id, command, args == null ? new JSONObject() : args));
            output.write(frame);
            output.flush();
            JSONObject response = new JSONObject(
                    new String(readNetstring(socket.getInputStream()), StandardCharsets.UTF_8));
            if (!response.optBoolean("ok", false)) {
                JSONObject error = response.optJSONObject("error");
                return AttachResult.error(
                        error == null ? "RPC_FAILED" : error.optString("code", "RPC_FAILED"),
                        error == null ? "" : error.optString("message", ""));
            }
            JSONObject result = response.optJSONObject("result");
            return AttachResult.accepted(result == null ? new JSONObject() : result);
        } catch (Exception error) {
            return AttachResult.error(command + "_FAILED", messageOf(error));
        } finally {
            if (socket != null) {
                try {
                    socket.close();
                } catch (IOException ignored) {
                    // The call result above is the actionable failure.
                }
            }
        }
    }

    private static LocalSocket connectControlSocket() throws IOException {
        IOException lastError = null;
        long deadline = SystemClock.elapsedRealtime() + CONTROL_SOCKET_TIMEOUT_MILLIS;
        while (true) {
            LocalSocket socket = new LocalSocket();
            try {
                socket.connect(new LocalSocketAddress(
                        CONTROL_SOCKET_NAME, LocalSocketAddress.Namespace.ABSTRACT));
                socket.setSoTimeout(CONTROL_SOCKET_TIMEOUT_MILLIS);
                return socket;
            } catch (IOException error) {
                lastError = error;
                try {
                    socket.close();
                } catch (IOException ignored) {
                    // The connect failure is the actionable error.
                }
            }
            if (SystemClock.elapsedRealtime() >= deadline) {
                throw lastError == null
                        ? new IOException("control socket connect timed out")
                        : lastError;
            }
            try {
                Thread.sleep(50L);
            } catch (InterruptedException error) {
                Thread.currentThread().interrupt();
                IOException interrupted =
                        new IOException("interrupted while connecting control socket");
                interrupted.initCause(error);
                throw interrupted;
            }
        }
    }

    private static byte[] requestPayload(int id, String command, JSONObject args)
            throws JSONException {
        return new JSONObject()
                .put("id", id)
                .put("cmd", command)
                .put("args", args)
                .toString()
                .getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] frameNetstring(byte[] payload) throws IOException {
        ByteArrayOutputStream frame = new ByteArrayOutputStream(payload.length + 16);
        frame.write(Integer.toString(payload.length).getBytes(StandardCharsets.US_ASCII));
        frame.write(':');
        frame.write(payload);
        frame.write(',');
        return frame.toByteArray();
    }

    private static byte[] readNetstring(InputStream input) throws IOException {
        int length = readLength(input);
        byte[] payload = new byte[length];
        int offset = 0;
        while (offset < length) {
            int n = input.read(payload, offset, length - offset);
            if (n < 0) {
                throw new IOException("control socket closed while reading payload");
            }
            offset += n;
        }
        int comma = input.read();
        if (comma != ',') {
            throw new IOException("invalid netstring terminator");
        }
        return payload;
    }

    private static int readLength(InputStream input) throws IOException {
        int value = 0;
        int digits = 0;
        while (true) {
            int ch = input.read();
            if (ch < 0) {
                throw new IOException("control socket closed while reading length");
            }
            if (ch == ':') {
                if (digits == 0) {
                    throw new IOException("empty netstring length");
                }
                return value;
            }
            if (ch < '0' || ch > '9') {
                throw new IOException("invalid netstring length");
            }
            if (digits == 0 && ch == '0') {
                int next = input.read();
                if (next != ':') {
                    throw new IOException("invalid leading zero netstring length");
                }
                return 0;
            }
            value = value * 10 + (ch - '0');
            digits++;
            if (value > CONTROL_MAX_PAYLOAD_BYTES || digits > 8) {
                throw new IOException("netstring payload too large");
            }
        }
    }

    private static String messageOf(Exception error) {
        String message = error == null ? "" : error.getMessage();
        if (message == null || message.trim().isEmpty()) {
            message = error == null ? "unknown error" : error.getClass().getSimpleName();
        }
        return BoundedText.value(message, RuntimeSnapshot.MAX_TEXT_LENGTH);
    }

    public static final class AttachResult {
        public final boolean ok;
        public final String errorCode;
        public final String errorMessage;
        public final String adapter;
        public final boolean fdAttached;
        public final boolean transportFdAttached;
        public final boolean ipv6Enabled;
        public final JSONObject result;

        private AttachResult(boolean ok, String errorCode, String errorMessage, String adapter,
                             boolean fdAttached, boolean transportFdAttached,
                             boolean ipv6Enabled, JSONObject result) {
            this.ok = ok;
            this.errorCode = BoundedText.value(errorCode, RuntimeSnapshot.MAX_TEXT_LENGTH);
            this.errorMessage = BoundedText.value(errorMessage, RuntimeSnapshot.MAX_TEXT_LENGTH);
            this.adapter = BoundedText.value(adapter, RuntimeSnapshot.MAX_TEXT_LENGTH);
            this.fdAttached = fdAttached;
            this.transportFdAttached = transportFdAttached;
            this.ipv6Enabled = ipv6Enabled;
            this.result = result == null ? new JSONObject() : result;
        }

        static AttachResult accepted(JSONObject result) {
            return new AttachResult(true, "", "", result.optString("adapter", ""),
                    result.optBoolean("fdAttached", false),
                    result.optBoolean("transportFdAttached", false),
                    result.optBoolean("ipv6Enabled", false), result);
        }

        static AttachResult error(String code, String message) {
            return new AttachResult(false, code, message, "", false, false, false,
                    new JSONObject());
        }
    }
}
