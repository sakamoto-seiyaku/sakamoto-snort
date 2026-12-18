package com.sakamoto.snort.androidruntime.debug.view;

import java.util.ArrayList;

import org.json.JSONArray;
import org.json.JSONObject;

public final class DebugStatusFormatter {
    private DebugStatusFormatter() {}

    public static String renderDashboard(JSONObject reply, JSONObject runtimeStatus) {
        if (reply.has("error")) return "Health query error: " + reply.optString("error");
        StringBuilder text = new StringBuilder("Runtime / VPP / Rust health\n");
        if (runtimeStatus == null) {
            text.append("Runtime: unavailable\n");
        } else {
            text.append("Runtime: ").append(runtimeStatus.optString("profile", "unknown"))
                    .append(" · ").append(runtimeStatus.optString("state", "unknown"))
                    .append(" · protection=").append(runtimeStatus.optBoolean("protection_running"))
                    .append(" · generation=").append(runtimeStatus.optString("generation", "unknown"))
                    .append(" · error=").append(runtimeStatus.isNull("error_code")
                            ? "none" : runtimeStatus.optString("error_code", "none"))
                    .append('\n')
                    .append("Rules: active=").append(queryFact(runtimeStatus, "policy_active_revision"))
                    .append(" · hits=").append(queryFact(runtimeStatus, "logical_hits"))
                    .append(" · actual drops=").append(queryFact(runtimeStatus, "actual_drops"))
                    .append('\n');
        }
        JSONObject health = reply.optJSONObject("health");
        if (health == null || "unavailable".equals(health.optString("state"))) {
            text.append("Export: unavailable ")
                    .append(health == null ? reply.optString("error") : health.optString("reason"))
                    .append('\n');
        } else {
            text.append("Export: connected=").append(health.optInt("connected"))
                    .append(" · mapping bytes=").append(health.optString("mapping_bytes"))
                    .append('\n');
            JSONArray channels = health.optJSONArray("channels");
            if (channels != null) for (int i = 0; i < channels.length(); ++i) {
                JSONObject channel = channels.optJSONObject(i);
                if (channel != null) text.append("Channel ").append(i)
                        .append(": full=").append(channel.optString("full"))
                        .append(" pending=").append(channel.optString("pending"))
                        .append(" consumed=").append(channel.optString("consumed"))
                        .append(" allocation lost=").append(channel.optString("allocation_lost"))
                        .append('\n');
            }
        }
        JSONObject consumer = reply.optJSONObject("consumer");
        if (consumer == null) {
            text.append("Rust consumer: unavailable\n");
        } else {
            text.append("Rust consumer: fresh=").append(consumer.optBoolean("query_fresh"))
                    .append(" · error=").append(consumer.optString("query_error", "none"))
                    .append(" · live=").append(consumer.optBoolean("live"))
                    .append(" · save error=").append(consumer.optString("store_error", "none"))
                    .append('\n');
            JSONObject persisted = consumer.optJSONObject("persistent");
            if (persisted == null) {
                text.append("Rust store: unavailable\n");
            } else {
                JSONObject coverage = persisted.optJSONObject("coverage");
                text.append("Rust store: save error=").append(persisted.optString("save_error", "none"))
                        .append(" · gaps=").append(coverage == null ? "unknown" : coverage.optString("gaps"))
                        .append(" · evicted=").append(coverage == null ? "unknown" : coverage.optString("evicted"))
                        .append('\n');
                JSONObject space = persisted.optJSONObject("storage_space");
                text.append("Store space: ");
                if (space == null) text.append("unavailable");
                else text.append(space.optString("actual_bytes", "unknown"))
                        .append(" / ").append(space.optString("budget_bytes", "unknown"))
                        .append(" bytes · within budget=").append(space.optString("within_budget", "unknown"));
                text.append('\n');
            }
        }
        JSONObject flows = reply.optJSONObject("current_flows");
        if (flows == null || flows.has("error")) {
            text.append("Current flows: unavailable ")
                    .append(flows == null ? "" : flows.optString("error"));
        } else if ("stopped".equals(flows.optString("state"))) {
            text.append("Current flows: stopped\n");
        } else {
            text.append("Current flows: active=").append(flows.optJSONArray("active"))
                    .append(" · capacity=").append(flows.optJSONArray("capacity"))
                    .append(" · misses=").append(flows.optJSONArray("capacity_misses"))
                    .append(" · allocated bytes=").append(flows.optJSONArray("allocated_bytes"))
                    .append(" · source=").append(queryFact(flows, "source"))
                    .append(" · page limit=").append(queryFact(flows, "page_limit"))
                    .append(" · scanned=").append(queryFact(flows, "scanned"))
                    .append('/').append(queryFact(flows, "scan_limit"))
                    .append(" · cross-page snapshot consistent=")
                    .append(queryFact(flows, "snapshot_consistent_across_pages"))
                    .append(" · cursor=").append(flows.optInt("cursor"))
                    .append(" → ").append(flows.optInt("next_cursor"))
                    .append(flows.optBoolean("done") ? " · end" : " · more")
                    .append('\n');
            JSONArray entries = flows.optJSONArray("entries");
            if (entries != null) for (int i = 0; i < entries.length(); ++i) {
                JSONObject flow = entries.optJSONObject(i);
                if (flow == null) continue;
                text.append("Flow ").append(flow.optString("generation", flows.optString("generation")))
                        .append(':').append(flow.optInt("worker")).append(':').append(flow.optInt("slot"))
                        .append(':').append(flow.optString("incarnation"))
                        .append(" · ").append(flow.optString("canonical_a"))
                        .append(':').append(flow.optString("port_a"))
                        .append(" ↔ ").append(flow.optString("canonical_b"))
                        .append(':').append(flow.optString("port_b"))
                        .append(" · UID ").append(flow.optString("uid"))
                        .append(" · network ").append(flow.optString("network"))
                        .append(" · first/last seen monotonic µs ")
                        .append(queryFact(flow, "first_seen_monotonic_us")).append('/')
                        .append(queryFact(flow, "last_seen_monotonic_us"))
                        .append(" · device direction=").append(queryFact(flow, "last_device_direction"))
                        .append(" · Flow direction=").append(queryFact(flow, "last_flow_direction"))
                        .append(" · packets ").append(flow.optJSONArray("packets"))
                        .append(" · bytes ").append(flow.optJSONArray("bytes"))
                        .append(" · L7 ").append(flow.optBoolean("protocols_available")
                                ? flow.optJSONArray("protocol_labels") : "unavailable")
                        .append(" · LPI stop=").append(lpiStopName(flow.optInt("lpi_stop", -1)))
                        .append(" · SNI result=").append(sniResultName(flow.optInt("sni_result", -1)))
                        .append(" stop=").append(sniStopName(flow.optInt("sni_stop", -1)))
                        .append('\n');
                text.append("  Target names: ").append(queryFact(flow, "target_names")).append('\n')
                        .append("  Recognition: ").append(queryFact(flow, "recognition")).append('\n');
                JSONArray attribution = flow.optJSONArray("attribution");
                if (attribution != null) for (int side = 0; side < Math.min(2, attribution.length()); ++side) {
                    JSONObject fact = attribution.optJSONObject(side);
                    text.append(side == 0 ? "  ORIG" : "  REPLY").append(": ");
                    if (fact == null || !fact.optBoolean("available")) text.append("unavailable");
                    else text.append("winner=").append(fact.optString("winner"))
                            .append(" action=").append(fact.optString("actual_action"))
                            .append(" name=").append(fact.optString("name", "unavailable"));
                    text.append('\n');
                }
            }
        }
        return text.toString();
    }

    private static String lpiStopName(int code) {
        switch (code) {
            case 0: return "running";
            case 1: return "packet_budget";
            case 2: return "byte_budget";
            case 3: return "flow_end";
            case 4: return "unsupported";
            default: return "unknown(" + code + ")";
        }
    }

    private static String sniResultName(int code) {
        switch (code) {
            case 0: return "unavailable";
            case 1: return "name";
            case 2: return "absent";
            default: return "unknown(" + code + ")";
        }
    }

    private static String sniStopName(int code) {
        String[] names = {"running", "complete", "malformed", "unsupported", "sequence",
                "byte_budget", "packet_budget", "timeout", "flow_end", "quic_version",
                "quic_auth", "quic_incomplete", "crypto_error"};
        return code >= 0 && code < names.length ? names[code] : "unknown(" + code + ")";
    }

    private static String queryFact(JSONObject object, String key) {
        return object == null || object.isNull(key) ? "unavailable" : object.opt(key).toString();
    }

    private static void appendQueryRecords(StringBuilder text, String label, JSONObject rows,
                                           int displayLimit) {
        text.append(label).append(": ");
        if (rows == null) { text.append("unavailable\n"); return; }
        ArrayList<String> keys = new ArrayList<>();
        for (java.util.Iterator<String> it = rows.keys(); it.hasNext();) keys.add(it.next());
        keys.sort(java.util.Collections.reverseOrder());
        int shown = Math.min(displayLimit, keys.size());
        text.append("showing ").append(shown).append('/').append(keys.size())
                .append(" returned records").append(shown < keys.size() ? " · display truncated" : "")
                .append('\n');
        for (int i = 0; i < shown; ++i) {
            text.append(keys.get(i)).append(" = ").append(rows.opt(keys.get(i))).append('\n');
        }
    }

    public static String renderHistory(JSONObject reply) {
        if (reply.has("error")) return "History query error: " + reply.opt("error");
        JSONObject consumer = reply.optJSONObject("consumer");
        JSONObject history = consumer == null ? null : consumer.optJSONObject("persistent");
        if (history == null) return "History query unavailable: " + queryFact(consumer, "query_error");
        StringBuilder text = new StringBuilder("Recent history · query ");
        text.append(consumer.optBoolean("query_fresh") ? "fresh" : "cached").append('\n');
        if (!consumer.isNull("query_error")) {
            text.append("Query error: ").append(consumer.opt("query_error")).append('\n');
        }
        text.append("Visibility: ").append(queryFact(history, "visibility"))
                .append(" · source ").append(queryFact(history, "history_source"))
                .append(" · persistence ").append(queryFact(history, "persistence"))
                .append(" · save error ").append(history.isNull("save_error") ? "none" : history.opt("save_error")).append('\n')
                .append("Coverage: ").append(queryFact(history, "coverage")).append('\n')
                .append("Retention limits: ").append(queryFact(history, "limits")).append('\n')
                .append("Storage: ").append(queryFact(history, "storage_space")).append('\n')
                .append("Totals: packets ").append(queryFact(history, "packets"))
                .append(" · bytes ").append(queryFact(history, "bytes"))
                .append(" · ended ").append(queryFact(history, "ended"))
                .append(" · blocked ").append(queryFact(history, "blocked")).append('\n')
                .append("Recent Flow / independent Blocked: count ").append(queryFact(history, "recent_count"))
                .append(" · query limit ").append(queryFact(history, "recent_query_limit"))
                .append(" · query truncated ").append(queryFact(history, "recent_query_truncated"))
                .append(" · Target names / Recognition are per record; null = unavailable\n");
        appendQueryRecords(text, "Recent details", history.optJSONObject("recent"), 8);
        JSONObject dns = history.optJSONObject("dns");
        text.append("DNS: ").append(dns == null ? "unavailable" :
                "retained " + queryFact(dns, "retained_count") + " · query limit "
                + queryFact(dns, "query_limit") + " · query truncated " + queryFact(dns, "query_truncated")
                + " · delivery scope " + queryFact(dns, "delivery_scope") + " · evicted "
                + queryFact(dns, "evicted")).append('\n');
        appendQueryRecords(text, "DNS details", dns == null ? null : dns.optJSONObject("recent"), 8);
        String[][] sections = {{"Minute statistics", "minutes", "minute_query_truncated"},
                {"Application statistics", "application_windows", "application_query_truncated"},
                {"Rule statistics", "rule_windows", "rule_query_truncated"},
                {"Protocol statistics", "protocol_windows", "protocol_query_truncated"}};
        for (String[] section : sections) {
            text.append(section[0]).append(" · query truncated ")
                    .append(queryFact(history, section[2])).append('\n');
            appendQueryRecords(text, section[0], history.optJSONObject(section[1]), 8);
        }
        for (String grain : new String[]{"hour", "day"}) {
            JSONObject windows = history.optJSONObject(grain + "_windows");
            text.append(grain).append(" statistics: bucket width ")
                    .append(queryFact(windows, "bucket_width_sec")).append(" · counts ")
                    .append(queryFact(windows, "counts")).append(" · truncated ")
                    .append(queryFact(windows, "truncated"))
                    .append(" · query limit ").append(queryFact(windows, "query_limit")).append('\n');
            for (String section : new String[]{"overall", "application_windows", "rule_windows", "protocol_windows"}) {
                appendQueryRecords(text, grain + " " + section,
                        windows == null ? null : windows.optJSONObject(section), 4);
            }
        }
        text.append("Statistics are aggregates; expired visit details cannot be reconstructed.");
        return text.toString();
    }
}
