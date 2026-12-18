//! Session lifecycle and management requests. Transport lives in control-ipc.
pub(crate) mod activity;
pub use crate::dispatcher::ControlResult;
use crate::rules::DirectRuleInput;
use crate::{
    DirectRule, ProductCore, RuleConfigRequest, Status, observation::saved_observation_page_value,
};
use sakamoto_control_ipc::{
    ControlError, ControlRequest, ControlRuntimeStatus, MAX_FRAME_BYTES, RuntimeProfile,
};
use serde_json::{Value, json};
use std::io;
use std::net::IpAddr;
use std::path::Path;

/// Runs on the session owner, never inside a transport read or write.
pub trait ControlBackend {
    fn status(&mut self) -> Result<ControlRuntimeStatus, ControlError>;
    fn start(
        &mut self,
        profile: Option<RuntimeProfile>,
    ) -> Result<ControlRuntimeStatus, ControlError>;
    fn stop(&mut self) -> Result<ControlRuntimeStatus, ControlError>;
    fn pause(&mut self) -> Result<ControlRuntimeStatus, ControlError>;
    fn resume(&mut self) -> Result<ControlRuntimeStatus, ControlError>;
    fn active_core(&mut self) -> Option<&mut ProductCore>;
    fn observation_store(&self) -> &Path;

    fn management(&mut self, request: ControlRequest) -> ControlResult {
        let store = self.observation_store().to_owned();
        dispatch_management(request, self.active_core(), &store)
    }
}

pub fn status_value(status: ControlRuntimeStatus) -> ControlResult {
    serde_json::to_value(status)
        .map_err(|error| ControlError::new("internal_error", error.to_string()))
}

pub fn update_core_status(target: &mut ControlRuntimeStatus, status: &Status) {
    target.core_ready = status.core_ready;
    target.adapter_available = status.adapter_available;
    target.protection_running = status.protection_running;
    target.policy_active_revision = Some(status.policy_active_revision);
    target.policy_effective_rules = Some(status.policy_l4_rule_count);
    target.logical_hits = Some(status.policy_l4_match_records);
    target.actual_drops = Some(status.policy_drop_records);
}

struct BoundedCountingWriter {
    limit: usize,
    written: usize,
}

impl io::Write for BoundedCountingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let Some(next) = self.written.checked_add(buf.len()) else {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "serialized size exceeds limit",
            ));
        };
        if next > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "serialized size exceeds limit",
            ));
        }
        self.written = next;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn json_fits_within(value: &Value, limit: usize) -> bool {
    let mut writer = BoundedCountingWriter { limit, written: 0 };
    serde_json::to_writer(&mut writer, value).is_ok()
}

// Reserve space for the v1 envelope. History is optional detail; its aggregate
// counters and visibility remain the same even when sections must be omitted.
fn bound_observations(mut page: Value) -> Value {
    const RESULT_LIMIT: usize = MAX_FRAME_BYTES - 256;
    if json_fits_within(&page, RESULT_LIMIT) {
        return page;
    }
    const DETAIL: &[&str] = &[
        "day_windows",
        "hour_windows",
        "protocol_windows",
        "rule_windows",
        "application_windows",
        "attribution_unknown_minutes",
        "minutes",
        "recent",
        "dns",
    ];
    let mut omitted = Vec::new();
    for field in DETAIL {
        let mut changed = false;
        if let Some(history) = page["consumer"]["persistent"].as_object_mut() {
            if let Some(value) = history.get_mut(*field) {
                *value = if *field == "dns" {
                    json!({"query_truncated": true})
                } else {
                    json!({})
                };
                omitted.push(*field);
                changed = true;
            }
        }
        if changed {
            page["history_truncated"] = json!(true);
            page["history_omitted_sections"] = json!(omitted);
            if json_fits_within(&page, RESULT_LIMIT) {
                return page;
            }
        }
    }
    // Preserve the flow page and explicit history state even if future store
    // versions grow additional detail outside the known sections.
    page["consumer"]["persistent"] = Value::Null;
    page["history_truncated"] = json!(true);
    page["history_omitted_sections"] = json!(["persistent"]);
    if json_fits_within(&page, RESULT_LIMIT) {
        return page;
    }
    // The VPP flow page itself is fixed-size (16 entries).
    json!({
        "schema": page["schema"], "capture_state": page["capture_state"],
        "persistent_history": page["persistent_history"],
        "current_flows": page["current_flows"],
        "history_truncated": true, "history_omitted_sections": ["consumer"],
    })
}

pub fn query_saved_observations(store: &Path) -> ControlResult {
    Ok(bound_observations(saved_observation_page_value(store)))
}

pub fn query_saved_activity_page(
    store: &Path,
    params: &sakamoto_control_ipc::ActivityPageParams,
) -> ControlResult {
    match crate::observation_store::ObservationStore::query_saved_activity_page(
        store,
        &activity::query(params),
    ) {
        Ok(page) => serde_json::to_value(activity::response(page))
            .map_err(|error| ControlError::new("internal_error", error.to_string())),
        Err(error) if error == "observation_history_unavailable" => {
            serde_json::to_value(sakamoto_control_ipc::ActivityPageResponse {
                schema: 1,
                source: "unavailable".into(),
                kind: params.kind,
                keyword: params.keyword.as_deref().unwrap_or("").trim().to_owned(),
                offset: params.offset,
                limit: params
                    .limit
                    .clamp(1, sakamoto_control_ipc::MAX_ACTIVITY_PAGE_LIMIT),
                total: 0,
                has_more: false,
                items: Vec::new(),
                error: None,
            })
            .map_err(|err| ControlError::new("internal_error", err.to_string()))
        }
        Err(error) => Err(ControlError::new("observation_query_failed", error)),
    }
}

pub fn dispatch_management(
    request: ControlRequest,
    core: Option<&mut ProductCore>,
    store: &Path,
) -> ControlResult {
    use ControlRequest::*;
    let parse_json = |text: String| {
        serde_json::from_str(&text)
            .map_err(|error| ControlError::new("internal_error", error.to_string()))
    };
    if let Observations(params) = request {
        let cursor = params.cursor;
        return match core {
            Some(core) if cursor != 0 => core
                .query_live_flows(cursor)
                .map(|page| json!({"schema": 1, "current_flows":page.json()}))
                .map_err(|error| {
                    ControlError::new(
                        "observation_query_failed",
                        format!("VPP flow query failed (native code {})", error.code().raw()),
                    )
                }),
            Some(core) => Ok(bound_observations(core.observation_page_value(cursor))),
            None => query_saved_observations(store),
        };
    }
    if let ActivityPage(params) = request {
        if let Some(core) = core {
            if let Some(Ok(page)) = core.activity_page(params.clone()) {
                return serde_json::to_value(page)
                    .map_err(|error| ControlError::new("internal_error", error.to_string()));
            }
        }
        return query_saved_activity_page(store, &params);
    }
    let core = core.ok_or_else(|| {
        ControlError::new(
            "management_unavailable",
            "rules require an active Product Core session",
        )
    })?;
    let mut config = RuleConfigRequest::boxed();
    match request {
        RulesExport => return parse_json(core.rule_import_json(None, 0)),
        RulesImport {
            expected_saved_revision,
            document,
        } => {
            return parse_json(
                core.rule_import_json(Some(&document.to_string()), expected_saved_revision),
            );
        }
        RulesClear {
            expected_saved_revision,
        } => {
            config.operation = sakamoto_control_ipc::RULE_CONFIG_OP_REPLACE_ALL;
            config.expected_saved_revision = expected_saved_revision;
        }
        RulesSetDns {
            expected_saved_revision,
            enabled,
            address,
            port,
        } => {
            config.operation = sakamoto_control_ipc::RULE_CONFIG_OP_DNS_UPSTREAM;
            config.expected_saved_revision = expected_saved_revision;
            let validated = sakamoto_control_ipc::validate_dns_upstream_params(
                enabled,
                address.as_deref(),
                port,
            )
            .map_err(|msg| ControlError::new("invalid_argument", msg))?;
            if let Some(ip_str) = validated.address.as_deref().filter(|_| validated.enabled) {
                let ip: IpAddr = ip_str.parse().map_err(|_| {
                    ControlError::new(
                        "invalid_argument",
                        "enabled DNS requires an IPv4 or IPv6 address",
                    )
                })?;
                config.dns.enabled = 1;
                config.dns.port = u32::from(validated.port);
                match ip {
                    IpAddr::V4(v4) => {
                        config.dns.family = sakamoto_control_ipc::IpFamily::V4.raw();
                        config.dns.address[..4].copy_from_slice(&v4.octets());
                    }
                    IpAddr::V6(v6) => {
                        config.dns.family = sakamoto_control_ipc::IpFamily::V6.raw();
                        config.dns.address = v6.octets();
                    }
                }
            }
        }
        RulesSetNetworkGate {
            expected_saved_revision,
            uid,
            network_context,
            blocked,
        } => {
            let gate =
                sakamoto_control_ipc::DirectRuleFields::network_gate(uid, network_context, blocked)
                    .map_err(|msg| ControlError::new("invalid_argument", msg))?;
            let binary = gate
                .to_binary()
                .map_err(|msg| ControlError::new("invalid_argument", msg))?;
            config.operation = sakamoto_control_ipc::RULE_CONFIG_OP_NETWORK_DISABLE;
            config.expected_saved_revision = expected_saved_revision;
            config.count = 1;
            config.rules[0] = DirectRule::from_binary(binary);
        }
        _ => {
            return Err(ControlError::new(
                "unknown_method",
                "not a management request",
            ));
        }
    }
    let status = core.rule_config_boxed(&config).map_err(|error| {
        ControlError::new(
            "rule_request_failed",
            format!(
                "VPP request failed (native code {}); query saved state before retrying",
                error.code().raw()
            ),
        )
    })?;
    let reply = sakamoto_control_ipc::RulesMutationReply {
        stage: None,
        code: None,
        error: None,
        generation: status.generation,
        saved_revision: status.saved_revision,
        active_revision: status.active_revision,
        result: status.result,
        save_error: status.save_error,
        compile_error: status.compile_error,
        error_index: status.error_index,
        compiler_status: status.compiler_status,
        saved_rule_count: status.count,
        active_rule_count: status.active_count,
        dns: Some(sakamoto_control_ipc::DnsEndpointState::from_vpp_raw(
            status.dns.enabled,
            status.dns.family,
            status.dns.address,
            status.dns.port,
        )),
        active_dns: Some(sakamoto_control_ipc::DnsEndpointState::from_vpp_raw(
            status.active_dns.enabled,
            status.active_dns.family,
            status.active_dns.address,
            status.active_dns.port,
        )),
    };
    serde_json::to_value(reply)
        .map_err(|error| ControlError::new("internal_error", error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_history_leaves_a_decodable_observation_page() {
        let flows = json!({"entries": [], "done": false, "next_cursor": 256});
        let page = json!({
            "schema": 1, "current_flows": flows, "capture_state": "running",
            "consumer": {"query_fresh": true, "persistent": {
                "packets": [7, 2], "hour_windows": {"long": "文".repeat(MAX_FRAME_BYTES / 2)},
                "recent": {"preserved": true}
            }},
        });
        assert!(serde_json::to_vec(&page).unwrap().len() > MAX_FRAME_BYTES);
        let mut wire = Vec::new();
        sakamoto_control_ipc::write_frame(
            &mut wire,
            &sakamoto_control_ipc::ResponseFrame {
                protocol_version: sakamoto_control_ipc::PROTOCOL_VERSION,
                response: Ok(bound_observations(page)).into(),
            },
        )
        .unwrap();
        assert!(wire.len() <= MAX_FRAME_BYTES + 1);
        let reply: Value = serde_json::from_slice(&wire).unwrap();
        let result = &reply["result"];
        assert_eq!(result["current_flows"], flows);
        assert_eq!(result["consumer"]["persistent"]["packets"], json!([7, 2]));
        assert_eq!(
            result["consumer"]["persistent"]["recent"]["preserved"],
            true
        );
        assert_eq!(result["history_truncated"], true);
        assert_eq!(result["history_omitted_sections"], json!(["hour_windows"]));
    }

    #[test]
    fn bounded_counting_writer_matches_to_vec_boundary_and_multibyte_utf8() {
        let value = json!({
            "ascii": "hello",
            "utf8": "日本語🚀测试",
            "nested": [1, 2, 3, {"key": "文".repeat(128)}]
        });
        let exact_len = serde_json::to_vec(&value).unwrap().len();
        assert!(json_fits_within(&value, exact_len));
        assert!(json_fits_within(&value, exact_len + 1));
        assert!(!json_fits_within(&value, exact_len - 1));
        assert!(!json_fits_within(&value, 0));
    }

    #[test]
    fn bound_observations_preserves_omission_order_dns_persistent_and_consumer_fallbacks() {
        // 1. Multi-section omission order through dns (using multi-byte UTF-8).
        let huge = "文".repeat(MAX_FRAME_BYTES / 3);
        let page = json!({
            "schema": 1,
            "capture_state": "running",
            "persistent_history": true,
            "current_flows": {"entries": [], "done": true, "next_cursor": 0},
            "consumer": {
                "persistent": {
                    "day_windows": {"blob": huge},
                    "recent": {"blob": "漢".repeat(MAX_FRAME_BYTES / 3)},
                    "dns": {"blob": "字".repeat(MAX_FRAME_BYTES / 3)},
                    "packets": [9, 4]
                }
            }
        });
        let bounded = bound_observations(page);
        assert_eq!(bounded["history_truncated"], true);
        assert_eq!(
            bounded["history_omitted_sections"],
            json!(["day_windows", "recent", "dns"])
        );
        assert_eq!(bounded["consumer"]["persistent"]["day_windows"], json!({}));
        assert_eq!(bounded["consumer"]["persistent"]["recent"], json!({}));
        assert_eq!(
            bounded["consumer"]["persistent"]["dns"],
            json!({"query_truncated": true})
        );
        assert_eq!(bounded["consumer"]["persistent"]["packets"], json!([9, 4]));
        assert!(serde_json::to_vec(&bounded).unwrap().len() <= MAX_FRAME_BYTES - 256);

        // 2. Unknown huge section inside persistent falls back to persistent = null.
        let unknown_persistent = json!({
            "schema": 1,
            "capture_state": "running",
            "persistent_history": true,
            "current_flows": {"entries": [], "done": true, "next_cursor": 0},
            "consumer": {
                "persistent": {
                    "future_section": "x".repeat(MAX_FRAME_BYTES)
                }
            }
        });
        let bounded_persistent = bound_observations(unknown_persistent);
        assert_eq!(bounded_persistent["consumer"]["persistent"], Value::Null);
        assert_eq!(bounded_persistent["history_truncated"], true);
        assert_eq!(
            bounded_persistent["history_omitted_sections"],
            json!(["persistent"])
        );
        assert!(serde_json::to_vec(&bounded_persistent).unwrap().len() <= MAX_FRAME_BYTES - 256);

        // 3. Huge non-persistent consumer payload falls back to minimal consumer omission.
        let huge_consumer = json!({
            "schema": 1,
            "capture_state": "running",
            "persistent_history": true,
            "current_flows": {"entries": [], "done": true, "next_cursor": 16},
            "consumer": {
                "overview": "y".repeat(MAX_FRAME_BYTES),
                "persistent": null
            }
        });
        let bounded_consumer = bound_observations(huge_consumer);
        assert_eq!(bounded_consumer["history_truncated"], true);
        assert_eq!(
            bounded_consumer["history_omitted_sections"],
            json!(["consumer"])
        );
        assert_eq!(bounded_consumer["current_flows"]["next_cursor"], 16);
        assert!(bounded_consumer.get("consumer").is_none());
    }

    #[test]
    fn dispatch_management_observations_handles_live_nonzero_cursor_and_offline_corrupt_store() {
        let root = std::env::temp_dir().join(format!("sakamoto-ctrl-obs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        // Offline missing store
        let missing = root.join("missing.json");
        let res = dispatch_management(
            ControlRequest::Observations(sakamoto_control_ipc::ObservationsQueryParams {
                cursor: 0,
            }),
            None,
            &missing,
        )
        .expect("offline missing observations");
        let expected: Value =
            serde_json::from_str(&crate::observation::saved_observation_page_json(&missing))
                .unwrap();
        assert_eq!(res, bound_observations(expected));

        // Offline corrupt store
        let corrupt = root.join("corrupt.json");
        std::fs::write(&corrupt, b"corrupt-bytes").unwrap();
        let res = dispatch_management(
            ControlRequest::Observations(sakamoto_control_ipc::ObservationsQueryParams {
                cursor: 0,
            }),
            None,
            &corrupt,
        )
        .expect("offline corrupt observations");
        assert_eq!(res["error"], "history_query_failed");
        assert_eq!(res["consumer"]["query_fresh"], false);

        // Live path with cursor = 0 matches observation_page_json(0)
        let mut core = ProductCore::disconnected_for_test(4);
        let live_page0 = dispatch_management(
            ControlRequest::Observations(sakamoto_control_ipc::ObservationsQueryParams {
                cursor: 0,
            }),
            Some(&mut core),
            &missing,
        )
        .expect("live page 0");
        let expected_page0: Value = serde_json::from_str(&core.observation_page_json(0)).unwrap();
        assert_eq!(live_page0, bound_observations(expected_page0));

        // Live path with non-zero cursor returns observation_query_failed when disconnected
        let err = dispatch_management(
            ControlRequest::Observations(sakamoto_control_ipc::ObservationsQueryParams {
                cursor: 32,
            }),
            Some(&mut core),
            &missing,
        )
        .unwrap_err();
        assert_eq!(err.code, "observation_query_failed");

        let _ = std::fs::remove_dir_all(&root);
    }
}
