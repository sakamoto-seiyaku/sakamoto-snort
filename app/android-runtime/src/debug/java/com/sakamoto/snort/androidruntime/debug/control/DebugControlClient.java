package com.sakamoto.snort.androidruntime.debug.control;

import android.content.Context;
import android.content.Intent;
import android.os.Handler;
import android.widget.TextView;

import com.sakamoto.snort.androidruntime.RuntimeControlProtocol;
import com.sakamoto.snort.androidruntime.RuntimeEvidenceFormatter;
import com.sakamoto.snort.androidruntime.RuntimeService;
import com.sakamoto.snort.androidruntime.debug.view.DebugStatusFormatter;
import com.sakamoto.snort.androidruntime.support.RuntimePaths;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.function.Consumer;

import org.json.JSONException;
import org.json.JSONObject;

/** One request per view may be in flight; deliver both results on the UI handler. */
public final class DebugControlClient {
    private final Context context;
    private final Handler main;
    private final java.util.concurrent.atomic.AtomicBoolean dashboardQueryRunning =
            new java.util.concurrent.atomic.AtomicBoolean();
    private final java.util.concurrent.atomic.AtomicBoolean historyQueryRunning =
            new java.util.concurrent.atomic.AtomicBoolean();

    public DebugControlClient(Context context, Handler main) {
        this.context = context;
        this.main = main;
    }

    public void queryDashboard(int cursor, TextView view, Consumer<Integer> cursorChanged) {
        if (view == null || !dashboardQueryRunning.compareAndSet(false, true)) return;
        view.setText("Querying health and current flows…");
        new Thread(() -> {
            String display = "Health query unavailable";
            int next = 0;
            try {
                JSONObject params = new JSONObject();
                params.put("cursor", cursor);
                JSONObject reply = callLocalControl("observations.query", params);
                JSONObject runtimeStatus = null;
                try {
                    runtimeStatus = callLocalControl("status", null);
                } catch (IOException | JSONException ignored) {
                }
                if (reply != null) {
                    display = DebugStatusFormatter.renderDashboard(reply, runtimeStatus);
                    JSONObject flows = reply.optJSONObject("current_flows");
                    if (flows != null && !flows.has("error")) {
                        next = flows.optInt("next_cursor", 0);
                    }
                }
            } catch (IOException | JSONException ignored) {
                display = "Health query unavailable";
            } finally {
                dashboardQueryRunning.set(false);
            }
            final String shown = display;
            final int following = next;
            main.post(() -> {
                cursorChanged.accept(following);
                view.setText(shown);
            });
        }, "dashboard-uds-query").start();
    }

    public void queryHistory(TextView view) {
        if (view == null || !historyQueryRunning.compareAndSet(false, true)) return;
        view.setText("Querying saved and live history…");
        new Thread(() -> {
            String display = "History query unavailable";
            try {
                JSONObject params = new JSONObject();
                params.put("cursor", 0);
                JSONObject reply = callLocalControl("observations.query", params);
                if (reply != null) {
                    display = DebugStatusFormatter.renderHistory(reply);
                }
            } catch (IOException | JSONException ignored) {
                display = "History query unavailable";
            } finally {
                historyQueryRunning.set(false);
            }
            final String shown = display;
            main.post(() -> view.setText(shown));
        }, "history-uds-query").start();
    }

    private JSONObject callLocalControl(String method, JSONObject params)
            throws IOException, JSONException {
        File socketFile = RuntimePaths.controlSocket(context.getFilesDir());
        if (!socketFile.exists()) {
            Intent listen = new Intent(context, RuntimeService.class)
                    .setAction(RuntimeControlProtocol.ACTION_CONTROL_LISTEN)
                    .putExtra(RuntimeControlProtocol.EXTRA_PROTOCOL_VERSION,
                            RuntimeControlProtocol.VERSION);
            try {
                context.startService(listen);
            } catch (RuntimeException ignored) {
            }
            long deadline = System.nanoTime() + 3_000_000_000L;
            while (!socketFile.exists() && System.nanoTime() < deadline) {
                try { Thread.sleep(50); } catch (InterruptedException ignored) { break; }
            }
        }
        JSONObject req = new JSONObject();
        req.put("protocol_version", 1);
        req.put("method", method);
        if (params != null) req.put("params", params);
        byte[] payload = (req.toString() + "\n").getBytes(StandardCharsets.UTF_8);
        try (android.net.LocalSocket sock = new android.net.LocalSocket()) {
            sock.connect(new android.net.LocalSocketAddress(
                    socketFile.getAbsolutePath(),
                    android.net.LocalSocketAddress.Namespace.FILESYSTEM));
            sock.setSoTimeout(5000);
            sock.getOutputStream().write(payload);
            sock.getOutputStream().flush();
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            java.io.InputStream input = sock.getInputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = input.read(buf)) >= 0) {
                for (int i = 0; i < n; i++) {
                    if (buf[i] == '\n') {
                        out.write(buf, 0, i);
                        return parseLocalControlReply(
                                new String(out.toByteArray(), StandardCharsets.UTF_8));
                    }
                }
                out.write(buf, 0, n);
                if (out.size() > 2 * 1024 * 1024) {
                    throw new IOException("control reply too large");
                }
            }
            return parseLocalControlReply(new String(out.toByteArray(), StandardCharsets.UTF_8));
        }
    }

    private static JSONObject parseLocalControlReply(String raw)
            throws IOException, JSONException {
        JSONObject envelope = new JSONObject(RuntimeEvidenceFormatter.queryDisplayDocument(raw));
        if (!"ok".equals(envelope.optString("outcome"))) {
            JSONObject err = envelope.optJSONObject("error");
            throw new IOException(err == null ? "control error" : err.optString("code", "error"));
        }
        JSONObject result = envelope.optJSONObject("result");
        if (result == null) throw new IOException("missing result");
        return result;
    }

}
