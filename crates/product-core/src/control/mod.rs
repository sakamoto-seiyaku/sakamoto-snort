//! Session lifecycle and management requests. Transport lives in control-ipc.
pub(crate) mod activity;
pub mod ct_fastpath;
pub use crate::dispatcher::ControlResult;
use crate::{
    PolicyAuthority, ProductCore, Status, observation::saved_observation_page_value,
};
use sakamoto_control_ipc::{
    AppsCatalogParams, AppsCatalogReply, ControlError, ControlRequest, ControlRuntimeStatus,
    MAX_FRAME_BYTES, RuntimeProfile,
};
use serde_json::{Value, json};
use std::io;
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
    fn policy_authority_and_core(&mut self) -> (&mut PolicyAuthority, Option<&mut ProductCore>);
    fn observation_store(&self) -> &Path;

    fn app_catalog(
        &mut self,
        _params: &AppsCatalogParams,
    ) -> Result<AppsCatalogReply, ControlError> {
        Err(ControlError::new(
            "unsupported",
            "apps.catalog is not supported by this backend",
        ))
    }

    fn management(&mut self, request: ControlRequest) -> ControlResult {
        if let ControlRequest::AppsCatalog(params) = request {
            let reply = self.app_catalog(&params)?;
            return serde_json::to_value(reply)
                .map_err(|error| ControlError::new("internal_error", error.to_string()));
        }
        let store = self.observation_store().to_owned();
        let (policy, core) = self.policy_authority_and_core();
        dispatch_management(request, core, policy, &store)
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
    target.over_budget_fail_closed = Some(status.over_budget_fail_closed);
    target.queue_overflow_observed = Some(status.queue_overflow_observed);
    target.queue_overflow_count = Some(status.queue_overflow_count);
    target.ct_fastpath_degraded = Some(status.ct_fastpath_degraded);
    target.reassembly_fail_closed_drops = Some(status.reassembly_fail_closed_drops);
    // Clear any stale summary before recomputing from the fresh datapath status
    // plus current host-side ct_fastpath and forward_hook_state.
    target.protection_degraded_summary = None;
    let datapath_degraded_hint = status.protection_degraded
        && !status.queue_overflow_observed
        && status.queue_overflow_count == 0
        && !status.ct_fastpath_degraded;
    sakamoto_control_ipc::recompute_protection_degraded(target, datapath_degraded_hint);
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
                schema: 2,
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
    policy: &mut PolicyAuthority,
    store: &Path,
) -> ControlResult {
    dispatch_management_with_ct_fastpath(request, core, policy, store, None)
}

pub fn dispatch_management_with_ct_fastpath(
    request: ControlRequest,
    mut core: Option<&mut ProductCore>,
    policy: &mut PolicyAuthority,
    store: &Path,
    mut ct_fastpath: Option<(
        &mut ct_fastpath::CtFastpathCoordinator,
        &mut dyn FnMut(u32) -> Result<(), String>,
    )>,
) -> ControlResult {
    use ControlRequest::*;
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
            Some(core) => Ok(bound_observations(
                core.observation_page_value_with_policy(cursor, Some(policy)),
            )),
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
    // ADR-0011: All policy queries and edits are owned by the privileged Rust
    // `PolicyAuthority` and work both offline (stopped/paused, active_revision=0)
    // and online (atomic save -> SKIMG002 compile -> live VPP publish).
    // ADR-0012 / ADR-0014: Live policy and DNS config mutations run inside the
    // three-phase zero-escape `ct-fastpath` protocol (freeze/epoch -> publish -> resume).
    let mutating_live_policy = matches!(
        request,
        RulesImport { .. }
            | RulesClear { .. }
            | RulesSetNetworkGate { .. }
            | RulesSetForwardProtection { .. }
            | RulesSetOverBudgetFailClosed { .. }
            | RulesSetDns { .. }
            | RulesSetDnsSpec { .. }
    );
    if mutating_live_policy {
        if let (Some(live_core), Some((coord, apply_epoch))) =
            (core.as_deref_mut(), ct_fastpath.as_mut())
        {
            // Phase C always runs, even if the mutation itself returns an error.
            return coord.with_policy_swap(live_core, *apply_epoch, |live_core| {
                dispatch_policy_request(request, Some(live_core), policy)
            });
        }
    }
    dispatch_policy_request(request, core, policy)
}

fn dispatch_policy_request(
    request: ControlRequest,
    mut core: Option<&mut ProductCore>,
    policy: &mut PolicyAuthority,
) -> ControlResult {
    use ControlRequest::*;
    match request {
        RulesExport => {
            let reply = policy.export_document(core.as_deref_mut());
            serde_json::to_value(reply)
                .map_err(|error| ControlError::new("internal_error", error.to_string()))
        }
        RulesImport {
            expected_saved_revision,
            document,
        } => {
            let reply = policy.import_document(
                &document.to_string(),
                expected_saved_revision,
                core.as_deref_mut(),
            );
            if let Some(live) = core.as_deref() {
                live.register_observation_subjects(
                    policy.known_subject_map().into_iter().collect(),
                    Vec::new(),
                );
            }
            serde_json::to_value(reply)
                .map_err(|error| ControlError::new("internal_error", error.to_string()))
        }
        RulesClear {
            expected_saved_revision,
        } => {
            let reply = policy.clear_rules(expected_saved_revision, core.as_deref_mut());
            serde_json::to_value(reply)
                .map_err(|error| ControlError::new("internal_error", error.to_string()))
        }
        RulesSetDns {
            expected_saved_revision,
            enabled,
            address,
            port,
        } => {
            let reply = policy
                .set_dns_simple(
                    expected_saved_revision,
                    enabled,
                    address.as_deref(),
                    port,
                    core.as_deref_mut(),
                )
                .map_err(|msg| ControlError::new("invalid_argument", msg))?;
            serde_json::to_value(reply)
                .map_err(|error| ControlError::new("internal_error", error.to_string()))
        }
        RulesSetDnsSpec {
            expected_saved_revision,
            spec,
            assoc_enforcement_enabled,
        } => {
            let reply = policy
                .set_dns_spec_with_assoc(
                    expected_saved_revision,
                    spec,
                    assoc_enforcement_enabled,
                    core.as_deref_mut(),
                )
                .map_err(|msg| ControlError::new("invalid_argument", msg))?;
            serde_json::to_value(reply)
                .map_err(|error| ControlError::new("internal_error", error.to_string()))
        }
        RulesSetNetworkGate {
            expected_saved_revision,
            subject,
            uid,
            network_context,
            blocked,
        } => {
            let resolved_subject = if let Some(s) = subject.filter(|s| !s.trim().is_empty()) {
                s
            } else if let Some(u) = uid {
                sakamoto_control_ipc::TargetPlatform::current().uid_subject(u)
            } else {
                return Err(ControlError::new(
                    "invalid_argument",
                    "rules.set_network_gate requires non-empty subject or uid",
                ));
            };
            let reply = policy.set_network_gate_subject(
                expected_saved_revision,
                &resolved_subject,
                network_context,
                blocked,
                core.as_deref_mut(),
            );
            if let Some(live) = core.as_deref() {
                live.register_observation_subjects(
                    policy.known_subject_map().into_iter().collect(),
                    Vec::new(),
                );
            }
            serde_json::to_value(reply)
                .map_err(|error| ControlError::new("internal_error", error.to_string()))
        }
        RulesSetForwardProtection {
            expected_saved_revision,
            enabled,
        } => {
            let reply = policy.set_forward_protection(
                expected_saved_revision,
                enabled,
                core.as_deref_mut(),
            );
            serde_json::to_value(reply)
                .map_err(|error| ControlError::new("internal_error", error.to_string()))
        }
        RulesSetOverBudgetFailClosed {
            expected_saved_revision,
            enabled,
        } => {
            let reply = policy.set_over_budget_fail_closed(
                expected_saved_revision,
                enabled,
                core.as_deref_mut(),
            );
            serde_json::to_value(reply)
                .map_err(|error| ControlError::new("internal_error", error.to_string()))
        }
        _ => Err(ControlError::new(
            "unknown_method",
            "not a management request",
        )),
    }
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
    fn dispatch_management_observations_and_offline_rules_work_without_live_core() {
        let root = std::env::temp_dir().join(format!("sakamoto-ctrl-obs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let mut policy =
            PolicyAuthority::open(root.join("canonical-policy.json"), root.join("skimg2"))
                .unwrap();

        // Offline missing store
        let missing = root.join("missing.json");
        let res = dispatch_management(
            ControlRequest::Observations(sakamoto_control_ipc::ObservationsQueryParams {
                cursor: 0,
            }),
            None,
            &mut policy,
            &missing,
        )
        .expect("offline missing observations");
        let expected: Value =
            serde_json::from_str(&crate::observation::saved_observation_page_json(&missing))
                .unwrap();
        assert_eq!(res, bound_observations(expected));

        // Offline rules export + DNS edit succeed while stopped (active_revision == 0)
        let exported =
            dispatch_management(ControlRequest::RulesExport, None, &mut policy, &missing)
                .expect("offline rules export");
        assert_eq!(exported["saved_revision"], 1);
        assert_eq!(exported["active_revision"], 0);

        let dns_set = dispatch_management(
            ControlRequest::RulesSetDns {
                expected_saved_revision: 1,
                enabled: true,
                address: Some("1.1.1.1".into()),
                port: Some(53),
            },
            None,
            &mut policy,
            &missing,
        )
        .expect("offline dns update");
        assert_eq!(dns_set["result"], 0);
        assert_eq!(dns_set["saved_revision"], 2);
        assert_eq!(dns_set["active_revision"], 0);

        // Offline corrupt store
        let corrupt = root.join("corrupt.json");
        std::fs::write(&corrupt, b"corrupt-bytes").unwrap();
        let res = dispatch_management(
            ControlRequest::Observations(sakamoto_control_ipc::ObservationsQueryParams {
                cursor: 0,
            }),
            None,
            &mut policy,
            &corrupt,
        )
        .expect("offline corrupt observations");
        assert_eq!(res["error"], "history_query_failed");
        assert_eq!(res["consumer"]["query_fresh"], false);

        // Live path with cursor = 0 matches observation_page_value_with_policy(0, Some(&policy))
        let mut core = ProductCore::disconnected_for_test(4);
        let live_page0 = dispatch_management(
            ControlRequest::Observations(sakamoto_control_ipc::ObservationsQueryParams {
                cursor: 0,
            }),
            Some(&mut core),
            &mut policy,
            &missing,
        )
        .expect("live page 0");
        let expected_page0 = core.observation_page_value_with_policy(0, Some(&policy));
        assert_eq!(live_page0, bound_observations(expected_page0));

        // Live path with non-zero cursor returns observation_query_failed when disconnected
        let err = dispatch_management(
            ControlRequest::Observations(sakamoto_control_ipc::ObservationsQueryParams {
                cursor: 32,
            }),
            Some(&mut core),
            &mut policy,
            &missing,
        )
        .unwrap_err();
        assert_eq!(err.code, "observation_query_failed");

        let _ = std::fs::remove_dir_all(&root);
    }
}
