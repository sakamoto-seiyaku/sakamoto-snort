package com.sakamoto.snort.androidruntime;

import android.content.Context;
import android.provider.Settings;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.function.Consumer;
import org.json.JSONException;
import org.json.JSONObject;

import static com.sakamoto.snort.androidruntime.RuntimeDebugFaultHooks.ENABLE_TEST_FAULTS;

/** Runs Android management commands and projects their native results into the Android response files. */
final class AndroidManagementCommands {

    private final File files;
    private final Consumer<String> log;

    AndroidManagementCommands(File files, Consumer<String> log) {
        this.files = files;
        this.log = log;
    }

    void manageRuleImport(RuntimeControlNative.Session session, boolean debuggable,
                          String nonce, int operation, long expectedSaved) {
        if (!debuggable
                || nonce == null || !nonce.matches("[a-zA-Z0-9_-]{1,100}")) return;
        final String path = "product-state/rule-import-" + nonce + ".json";
        if (session == null || !session.isConnected()) {
            writeControlResult(path, "{\"stage\":\"transport\",\"error\":\"management_unavailable\"}");
            return;
        }
        try {
            if (operation != 0 && operation != 1) throw new IllegalArgumentException("invalid operation");
            byte[] document = null;
            if (operation == 1) {
                File input = new File(files, "product-import/" + nonce + ".json");
                try (FileInputStream stream = new FileInputStream(input)) {
                    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
                    byte[] buffer = new byte[8192];
                    int count;
                    while ((count = stream.read(buffer)) >= 0) {
                        if (bytes.size() + count > 1024 * 1024) {
                            writeControlResult(path, "{\"stage\":\"prepare\",\"error\":\"input exceeds 1 MiB\"}");
                            return;
                        }
                        bytes.write(buffer, 0, count);
                    }
                    document = bytes.toByteArray();
                }
            }
            writeControlResult(path, session.ruleImport(operation, expectedSaved, document));
        } catch (IOException | IllegalArgumentException error) {
            writeControlResult(path, "{\"stage\":\"prepare\",\"error\":\"invalid or unreadable import input\"}");
        } catch (RuntimeException error) {
            writeControlResult(path, "{\"stage\":\"transport\",\"error\":\"query saved state before retrying\"}");
        }
    }

    void manageCompleteRuleConfiguration(RuntimeControlNative.Session session,
                                         int operation, long expectedSaved, long[] rules) {
        final String path = "product-state/complete-rule-config.properties";
        if (session == null || !session.isConnected()) {
            writeControlResult(path, "error=management_unavailable\n"); return;
        }
        try {
            if (rules == null || (operation != 0 && operation != 2 && operation != 3 && operation != 4))
                throw new IllegalArgumentException("invalid complete request");
            RuleConfiguration.CompleteStatus config = session.completeRuleConfig(operation, expectedSaved, rules);
            RuntimeControlNative.Status packet = session.query();
            writeControlResult(path, config.properties()
                    + "logicalHits=" + packet.policyL4MatchRecords + "\n"
                    + "actualDrops=" + packet.policyDropRecords + "\n"
                    + "effectiveRules=" + packet.policyL4RuleCount + "\n"
                    + "queryElapsedMillis=" + android.os.SystemClock.elapsedRealtime() + "\n"
                    + "winnerVersion=" + Long.toUnsignedString(packet.policyL4LastMatchRuleId) + "\n"
                    + "winnerRevision=" + Long.toUnsignedString(packet.policyL4LastMatchRevision) + "\n"
                    + "winnerAction=" + packet.policyL4LastMatchAction + "\n"
                    + "evaluation=" + packet.policyL4LastEvaluationResult + "\n"
                    + "verdict=" + packet.policyL4LastEvaluationVerdict + "\n");
        } catch (RuntimeException error) {
            writeControlResult(path, "error=complete_rule_configuration_request_failed\n");
        }
    }

    void manageRuleConfiguration(RuntimeControlNative.Session session,
                                 int operation, long expectedSaved, RuleConfiguration.Rule fields) {
        final String path = "product-state/rule-config.properties";
        if (session == null || !session.isConnected()) {
            writeControlResult(path, "error=management_unavailable\n");
            return;
        }
        try {
            if (fields == null || (operation != 0 && operation != 1))
                throw new IllegalArgumentException("invalid rule configuration request");
            RuleConfiguration.Status config = session.ruleConfig(operation, expectedSaved, fields);
            RuntimeControlNative.Status packet = session.query();
            writeControlResult(path, config.properties()
                    + "queryElapsedMillis=" + android.os.SystemClock.elapsedRealtime() + "\n"
                    + "winnerVersion=" + Long.toUnsignedString(packet.policyL4LastMatchRuleId) + "\n"
                    + "winnerRevision=" + Long.toUnsignedString(packet.policyL4LastMatchRevision) + "\n"
                    + "winnerAction=" + packet.policyL4LastMatchAction + "\n"
                    + "evaluation=" + packet.policyL4LastEvaluationResult + "\n"
                    + "verdict=" + packet.policyL4LastEvaluationVerdict + "\n");
        } catch (RuntimeException error) {
            writeControlResult(path, "error=rule_configuration_request_failed\n");
        }
    }

    void setProductNetworkGate(RuntimeControlNative.Session session, ApplicationSubjectId subjectId,
                               NetworkContextId context, boolean blocked) {
        final String path = "product-state/complete-rule-config.properties";
        if (session == null || !session.isConnected()) {
            writeControlResult(path, "error=management_unavailable\n");
            return;
        }
        try {
            RuleConfiguration.CompleteStatus current = session.completeRuleConfig(0, 0L, new long[0]);
            if (current.transportCode != 0) {
                writeControlResult(path, "error=network_disable_query_failed\n");
                return;
            }
            long[] scope = RuleConfiguration.networkDisable(subjectId.uid, context.wireId, blocked);
            manageCompleteRuleConfiguration(session, 3, current.savedRevision, scope);
        } catch (RuntimeException error) {
            writeControlResult(path, "error=network_disable_request_failed\n");
        }
    }

    boolean startObservation(Context context, RuntimeControlNative.Session session, File store) {
        int bootCount = -1;
        try {
            bootCount = Math.max(-1, Settings.Global.getInt(
                    context.getContentResolver(), Settings.Global.BOOT_COUNT, -1));
        } catch (RuntimeException unavailable) {
            // The store reports its guarded clock fallback if the platform
            // cannot provide the ordinary read-only boot epoch.
        }
        return session.startObservation(store.getAbsolutePath(), bootCount) == 0;
    }

    void queryObservation(String nonce, int cursor, int operation, RuntimeControlNative.Session session,
               File store, RuntimeSnapshot current, boolean vpnProductFlowStack,
               UnderlayNetworkTracker tracker) {
        String response = "{\"error\":\"management_unavailable\"}";
        try {
            if (session != null) response = session.observationPageQuery(
                    ENABLE_TEST_FAULTS ? operation : 0, cursor);
            else if (!ENABLE_TEST_FAULTS || operation == 0) response = RuntimeControlNative.savedObservationPageQuery(
                    store.getAbsolutePath());
        } catch (RuntimeException error) { response = "{\"error\":\"query_failed\"}"; }
        try {
            // Validate the native document, then append our own section
            // without parsing and reserializing its 64-bit identities.
            // org.json may round unsigned rule versions above Long.MAX_VALUE.
            new JSONObject(response);
            String nativeReply = response.trim();
            if (!nativeReply.startsWith("{") || !nativeReply.endsWith("}"))
                throw new JSONException("dashboard is not an object");
            JSONObject platform;
            if (current != null) {
                platform = new JSONObject(current.encode());
                platform.put("source", "runtime_service");
                if (vpnProductFlowStack && current.profile == RuntimeProfile.VPN
                        && RuntimeSnapshot.STATE_RUNNING.equals(current.state)) {
                    boolean underlayAvailable = tracker != null
                            && tracker.currentUnderlay() != null;
                    platform.put("underlayAvailable", underlayAvailable);
                    platform.put("egressState", underlayAvailable
                            ? "underlay_selected" : "no_underlay");
                    platform.put("dnsRestartRequired", tracker != null && tracker.vpnDnsRestartRequired());
                }
            } else {
                platform = new JSONObject().put("source", "runtime_service")
                        .put("error", "runtime_snapshot_unavailable");
            }
            response = nativeReply.substring(0, nativeReply.length() - 1)
                    + (nativeReply.substring(1, nativeReply.length() - 1).trim().isEmpty() ? "" : ",")
                    + "\"runtime\":" + platform + "}";
        } catch (JSONException error) {
            response = "{\"error\":\"dashboard_encoding_failed\"}";
        }
        writeControlResult("product-state/observation-" + nonce + ".json", response);
    }

    void writeControlResult(String relativePath, String text) {
        File file = new File(files, relativePath);
        File parent = file.getParentFile();
        if (parent == null || (!parent.isDirectory() && !parent.mkdirs()
                && !parent.isDirectory())) {
            log.accept("runtime_control_result=unavailable path=" + relativePath);
            return;
        }
        try (FileOutputStream output = new FileOutputStream(file, false)) {
            output.write(text.getBytes(StandardCharsets.UTF_8));
            output.getFD().sync();
        } catch (IOException error) {
            log.accept("runtime_control_result=write_failed path=" + relativePath
                    + " error=" + RuntimeService.messageOf(error));
        }
    }
}
