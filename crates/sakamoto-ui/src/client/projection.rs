use super::{DnsUpstreamState, IpcError, IpcErrorKind};
use crate::UiCapabilities;
use sakamoto_control_ipc::{
    is_forward_hook_degraded, ControlRuntimeStatus, DnsConfigSpec, Health, RuleDocument,
    RulesDocumentReply, RulesMutationReply, RuntimeState,
};

/// High-visibility fault alert rendered in Tab 1 when runtime or permissions degrade.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaultAlert {
    pub code: String,
    pub title: String,
    pub guidance: String,
}

/// Decision 2B operator-facing alert when datapath or host protection degrades.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtectionDegradedAlert {
    pub summary_raw: String,
    pub reasons: Vec<String>,
    pub queue_overflow_observed: bool,
    pub queue_overflow_count: u64,
    pub reassembly_fail_closed_drops: u64,
    pub ct_fastpath_degraded: bool,
    pub forward_hook_degraded: bool,
}

impl ProtectionDegradedAlert {
    pub fn compact_summary(&self) -> String {
        self.reasons.join("；")
    }
}

/// Extract a structured, human-readable protection-degraded alert from `ControlRuntimeStatus`.
pub fn extract_protection_degraded_alert(
    status: &ControlRuntimeStatus,
) -> Option<ProtectionDegradedAlert> {
    let queue_overflow_observed = status.queue_overflow_observed.unwrap_or(false);
    let queue_overflow_count = status.queue_overflow_count.unwrap_or(0);
    let reassembly_fail_closed_drops = status.reassembly_fail_closed_drops.unwrap_or(0);
    let ct_fastpath_degraded = status.ct_fastpath_degraded.unwrap_or(false)
        || status
            .ct_fastpath
            .as_ref()
            .is_some_and(|cf| cf.degraded_reason.is_some());
    let forward_hook_degraded = is_forward_hook_degraded(status.forward_hook_state.as_deref());
    let summary_raw = status
        .protection_degraded_summary
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .to_string();

    let is_degraded = status.protection_degraded.unwrap_or(false)
        || queue_overflow_observed
        || queue_overflow_count > 0
        || ct_fastpath_degraded
        || forward_hook_degraded
        || !summary_raw.is_empty();
    if !is_degraded {
        return None;
    }

    let mut reasons = Vec::new();
    let mut saw_queue = false;
    let mut saw_ct = false;
    let mut saw_fwd = false;

    for raw_token in summary_raw.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(rest) = raw_token.strip_prefix("queue_overflow=") {
            saw_queue = true;
            let count = rest.trim().parse::<u64>().unwrap_or(queue_overflow_count);
            reasons.push(format!(
                "数据面队列溢出（累计 {count} 次，高压期间部分报文可能已降级放行）"
            ));
        } else if raw_token == "ct_fastpath_degraded" {
            saw_ct = true;
            if let Some(detail) = status
                .ct_fastpath
                .as_ref()
                .and_then(|cf| cf.degraded_reason.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                reasons.push(format!(
                    "Root CT Fastpath 已降级（{detail}，已自动回退全包检查）"
                ));
            } else {
                reasons.push("Root CT Fastpath 已降级（已自动回退全包检查）".to_string());
            }
        } else if raw_token == "forward_hook_degraded" {
            saw_fwd = true;
            let detail = status
                .forward_hook_state
                .as_deref()
                .and_then(|s| s.strip_prefix("degraded:"))
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(d) = detail {
                reasons.push(format!("热点 / 网关 FORWARD 转发钩子降级（{d}）"));
            } else {
                reasons.push("热点 / 网关 FORWARD 转发钩子降级".to_string());
            }
        } else if raw_token == "datapath_degraded" {
            reasons.push("数据面处于降级状态".to_string());
        } else {
            reasons.push(format!("降级信号: {raw_token}"));
        }
    }

    if !saw_queue && (queue_overflow_observed || queue_overflow_count > 0) {
        reasons.push(format!(
            "数据面队列溢出（累计 {queue_overflow_count} 次，高压期间部分报文可能已降级放行）"
        ));
    }
    if !saw_ct && ct_fastpath_degraded {
        if let Some(detail) = status
            .ct_fastpath
            .as_ref()
            .and_then(|cf| cf.degraded_reason.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            reasons.push(format!(
                "Root CT Fastpath 已降级（{detail}，已自动回退全包检查）"
            ));
        } else {
            reasons.push("Root CT Fastpath 已降级（已自动回退全包检查）".to_string());
        }
    }
    if !saw_fwd && forward_hook_degraded {
        let detail = status
            .forward_hook_state
            .as_deref()
            .and_then(|s| s.strip_prefix("degraded:"))
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(d) = detail {
            reasons.push(format!("热点 / 网关 FORWARD 转发钩子降级（{d}）"));
        } else {
            reasons.push("热点 / 网关 FORWARD 转发钩子降级".to_string());
        }
    }
    if reasons.is_empty() {
        reasons.push("数据面或控制面防护处于降级状态".to_string());
    }

    Some(ProtectionDegradedAlert {
        summary_raw,
        reasons,
        queue_overflow_observed,
        queue_overflow_count,
        reassembly_fail_closed_drops,
        ct_fastpath_degraded,
        forward_hook_degraded,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusSnapshot {
    pub connected: bool,
    pub runtime: Option<ControlRuntimeStatus>,
    pub fault: Option<FaultAlert>,
    pub protection_degraded: Option<ProtectionDegradedAlert>,
    pub last_error: Option<IpcError>,
}

impl StatusSnapshot {
    pub fn from_runtime(status: ControlRuntimeStatus, caps: &UiCapabilities) -> Self {
        let fault = detect_fault(&status, caps);
        let protection_degraded = extract_protection_degraded_alert(&status);
        Self {
            connected: true,
            runtime: Some(status),
            fault,
            protection_degraded,
            last_error: None,
        }
    }

    pub fn from_error(err: IpcError, caps: &UiCapabilities) -> Self {
        let fault = Some(fault_from_error(&err, caps));
        Self {
            connected: false,
            runtime: None,
            fault,
            protection_degraded: None,
            last_error: Some(err),
        }
    }

    /// Record a failed lifecycle control action (start/pause/resume/stop).
    /// Preserves the last known connected runtime snapshot for remote/permission
    /// errors so permission guidance buttons remain actionable without dropping
    /// the UI into a disconnected state.
    pub fn from_action_error(
        prev: Option<&ControlRuntimeStatus>,
        err: IpcError,
        caps: &UiCapabilities,
    ) -> Self {
        if matches!(
            err.kind,
            IpcErrorKind::Unavailable | IpcErrorKind::Transport
        ) {
            return Self::from_error(err, caps);
        }
        let fault = Some(fault_from_error(&err, caps));
        let protection_degraded = prev.and_then(extract_protection_degraded_alert);
        Self {
            connected: prev.is_some(),
            runtime: prev.cloned(),
            fault,
            protection_degraded,
            last_error: Some(err),
        }
    }
}

/// True when the runtime is explicitly paused per `CONTROL_IPC_CONTRACT.md`
/// (`state == stopped` with `health == "paused"`), or legacy `running` without
/// active packet protection.
pub fn is_runtime_paused(status: &ControlRuntimeStatus) -> bool {
    (status.state == RuntimeState::Stopped && status.health.eq_ignore_ascii_case("paused"))
        || (status.state == RuntimeState::Running && !status.protection_running)
}

fn detect_permission_fault(code: &str, msg: &str, caps: &UiCapabilities) -> Option<FaultAlert> {
    let details = format!("{code} {msg}").to_ascii_lowercase();
    caps.permissions
        .iter()
        .find(|p| {
            details.contains(p.code) || p.matches_message.is_some_and(|matches| matches(&details))
        })
        .map(|p| FaultAlert {
            code: p.code.into(),
            title: p.title.into(),
            guidance: p.guidance.into(),
        })
}

fn fault_from_error(err: &IpcError, caps: &UiCapabilities) -> FaultAlert {
    if let Some(alert) = detect_permission_fault(&err.code, &err.message, caps) {
        return alert;
    }
    match err.kind {
        IpcErrorKind::Unavailable => FaultAlert {
            code: err.code.clone(),
            title: "后台服务不可达".to_string(),
            guidance: caps.unavailable_guidance.into(),
        },
        IpcErrorKind::PermissionDenied => FaultAlert {
            code: err.code.clone(),
            title: "权限不足".to_string(),
            guidance: err.message.clone(),
        },
        _ => FaultAlert {
            code: err.code.clone(),
            title: "控制通道异常".to_string(),
            guidance: err.display_text(),
        },
    }
}

/// Canonical `FaultAlert::code` emitted when `status.health == "degraded"`.
pub(crate) const FAULT_CODE_RUNTIME_DEGRADED: &str = "runtime_degraded";

fn detect_fault(status: &ControlRuntimeStatus, caps: &UiCapabilities) -> Option<FaultAlert> {
    let code = status.error_code.as_deref().unwrap_or("");
    let msg = status.error_message.as_deref().unwrap_or("");
    if let Some(alert) = detect_permission_fault(code, msg, caps) {
        return Some(alert);
    }
    let combined = format!("{code} {msg}");
    let health_lower = status.health.to_ascii_lowercase();
    if status.state == RuntimeState::Error
        || health_lower == "faulted"
        || health_lower == "error"
        || health_lower == "unhealthy"
    {
        return Some(FaultAlert {
            code: if code.is_empty() {
                "runtime_error".to_string()
            } else {
                code.to_string()
            },
            title: "运行时处于故障态 (Error / Faulted)".to_string(),
            guidance: if msg.is_empty() && code.is_empty() {
                caps.fault_guidance.into()
            } else {
                format!("故障原因: {}", combined.trim())
            },
        });
    }
    if health_lower == "degraded" {
        return Some(FaultAlert {
            code: FAULT_CODE_RUNTIME_DEGRADED.to_string(),
            title: "运行时处于降级状态 (Degraded)".to_string(),
            guidance: if msg.is_empty() && code.is_empty() {
                "部分保护或观测组件已降级，请刷新或前往设置页运行诊断。".to_string()
            } else {
                format!("降级详情: {}", combined.trim())
            },
        });
    }
    None
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RulesSnapshot {
    pub generation: u64,
    pub saved_revision: u64,
    pub active_revision: u64,
    pub document: RuleDocument,
    pub document_v2: sakamoto_control_ipc::RuleDocumentV2,
    pub raw_json: String,
    pub export_error: Option<String>,
    pub dns: Option<DnsUpstreamState>,
    pub dns_spec: Option<DnsConfigSpec>,
    pub dns_assoc_enforcement_enabled: bool,
    pub dns_spec_applied: bool,
    pub dns_spec_digest: Option<String>,
    pub forward_protection_enabled: bool,
    pub over_budget_fail_closed: bool,
    pub active_dns: Option<DnsUpstreamState>,
}

impl RulesSnapshot {
    /// Rules that belong to the current platform (active candidates).
    pub fn active_rule_count(&self) -> usize {
        self.document_v2
            .rules
            .iter()
            .filter(|r| !r.foreign_platform_inactive && r.enabled)
            .count()
    }

    /// Rules preserved from another platform (inactive on this host).
    pub fn foreign_rule_count(&self) -> usize {
        self.document_v2
            .rules
            .iter()
            .filter(|r| r.foreign_platform_inactive)
            .count()
    }

    /// Active rules configured with a Resource Scope (rate limit / quota / max_conns).
    pub fn resource_scope_rule_count(&self) -> usize {
        self.document_v2
            .rules
            .iter()
            .filter(|r| !r.foreign_platform_inactive && r.enabled && r.resource_scope.is_some())
            .count()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleMutationOutcome {
    pub saved_revision: u64,
    pub active_revision: u64,
    pub dns: Option<DnsUpstreamState>,
    pub active_dns: Option<DnsUpstreamState>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiagnosticsSnapshot {
    pub ping: Option<Health>,
    pub error: Option<IpcError>,
}

pub(super) fn snapshot_from_document_reply(
    reply: RulesDocumentReply,
) -> Result<RulesSnapshot, IpcError> {
    let vpp = reply.check_ok().map_err(IpcError::from)?;
    let document_v2 = vpp
        .configuration
        .clone()
        .unwrap_or_else(sakamoto_control_ipc::RuleDocumentV2::empty);
    let document =
        document_v2.to_v1_compat_for_platform(Some(sakamoto_control_ipc::TargetPlatform::current()));
    let raw_json = serde_json::to_string_pretty(&document_v2).unwrap_or_default();
    let forward_protection_enabled = vpp.forward_protection_enabled;
    let over_budget_fail_closed = vpp.over_budget_fail_closed;
    Ok(RulesSnapshot {
        generation: vpp.generation,
        saved_revision: vpp.saved_revision,
        active_revision: vpp.active_revision,
        document,
        document_v2,
        raw_json,
        export_error: vpp.export_error.clone(),
        dns: vpp.dns.clone(),
        dns_spec: vpp.dns_spec.clone(),
        dns_assoc_enforcement_enabled: vpp.dns_assoc_enforcement_enabled,
        dns_spec_applied: vpp.dns_spec_applied,
        dns_spec_digest: vpp.dns_spec_digest.clone(),
        forward_protection_enabled,
        over_budget_fail_closed,
        active_dns: vpp.active_dns.clone(),
    })
}

pub(super) fn outcome_from_mutation_reply(
    reply: RulesMutationReply,
) -> Result<RuleMutationOutcome, IpcError> {
    reply.check_ok().map_err(IpcError::from)?;
    Ok(RuleMutationOutcome {
        saved_revision: reply.saved_revision,
        active_revision: reply.active_revision,
        dns: reply.dns,
        active_dns: reply.active_dns,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::formatting::runtime_state_label;
    use sakamoto_control_ipc::{ClientError, RuntimeProfile};
    use serde_json::json;

    #[test]
    fn parse_mutation_reply_rejects_transport_and_prepare_stages() {
        let transport_reply: RulesMutationReply = serde_json::from_value(json!({
            "stage": "transport",
            "code": -1,
            "error": "vapi disconnected"
        }))
        .expect("deserialize transport reply");
        let transport_err = outcome_from_mutation_reply(transport_reply)
            .expect_err("transport stage error must not be treated as ok");
        assert_eq!(transport_err.kind, IpcErrorKind::Transport);
        assert_eq!(transport_err.code, "vpp_transport_-1");

        let prepare_reply: RulesMutationReply = serde_json::from_value(json!({
            "stage": "prepare",
            "error": "invalid rule"
        }))
        .expect("deserialize prepare reply");
        let prepare_err = outcome_from_mutation_reply(prepare_reply)
            .expect_err("prepare stage error must be rejected");
        assert_eq!(prepare_err.kind, IpcErrorKind::InvalidInput);
    }

    #[test]
    fn runtime_paused_follows_control_ipc_contract() {
        let paused = ControlRuntimeStatus {
            platform: sakamoto_control_ipc::Platform::Android,
            state: RuntimeState::Stopped,
            profile: RuntimeProfile::Root,
            generation: 5,
            protection_running: false,
            core_ready: false,
            adapter_available: true,
            health: "paused".into(),
            error_code: None,
            error_message: None,
            policy_active_revision: None,
            policy_effective_rules: None,
            logical_hits: None,
            actual_drops: None,
            ct_fastpath: None,
            forward_protection_enabled: None,
            forward_hook_state: None,
            over_budget_fail_closed: None,
            protection_degraded: None,
            protection_degraded_summary: None,
            queue_overflow_observed: None,
            queue_overflow_count: None,
            ct_fastpath_degraded: None,
            reassembly_fail_closed_drops: None,
        };
        assert!(is_runtime_paused(&paused));
        assert_eq!(runtime_state_label(&paused), "paused");

        let stopped = ControlRuntimeStatus {
            health: "stopped".into(),
            ..paused.clone()
        };
        assert!(!is_runtime_paused(&stopped));
        assert_eq!(runtime_state_label(&stopped), "stopped");
    }

    #[test]
    fn action_error_preserves_runtime_and_surfaces_permission_fault() {
        let prev = ControlRuntimeStatus {
            platform: sakamoto_control_ipc::Platform::Android,
            state: RuntimeState::Stopped,
            profile: RuntimeProfile::Vpn,
            generation: 2,
            protection_running: false,
            core_ready: false,
            adapter_available: true,
            health: "stopped".into(),
            error_code: None,
            error_message: None,
            policy_active_revision: None,
            policy_effective_rules: None,
            logical_hits: None,
            actual_drops: None,
            ct_fastpath: None,
            forward_protection_enabled: None,
            forward_hook_state: None,
            over_budget_fail_closed: None,
            protection_degraded: None,
            protection_degraded_summary: None,
            queue_overflow_observed: None,
            queue_overflow_count: None,
            ct_fastpath_degraded: None,
            reassembly_fail_closed_drops: None,
        };
        let err = IpcError::from(ClientError::Remote {
            code: "vpn_permission_required".into(),
            message: "Authorize Android VPN before starting".into(),
        });
        assert_eq!(err.kind, IpcErrorKind::PermissionDenied);

        let caps = UiCapabilities {
            host_name: "test",
            description: "",
            endpoint: String::new(),
            connected_label: "connected",
            unavailable_guidance: "",
            fault_guidance: "",
            health_ping: true,
            selector: None,
            reconnect: None,
            permissions: &[crate::PermissionRequirement {
                code: "vpn_permission_required",
                title: "Permission",
                guidance: "Authorize",
                matches_message: None,
                prompt: None,
            }],
        };
        let snap = StatusSnapshot::from_action_error(Some(&prev), err, &caps);
        assert!(snap.connected);
        assert!(snap.runtime.is_some());
        assert_eq!(
            snap.fault.as_ref().map(|f| f.code.as_str()),
            Some("vpn_permission_required")
        );
    }

    #[test]
    fn parse_rules_reply_extracts_both_saved_and_active_dns() {
        let reply: RulesDocumentReply = serde_json::from_value(json!({
            "result": 0,
            "generation": 1,
            "saved_revision": 4,
            "active_revision": 4,
            "configuration": null,
            "dns": { "enabled": true, "address": "1.1.1.1", "port": 5353 },
            "active_dns": { "enabled": false, "address": null, "port": 53 }
        }))
        .expect("deserialize rules document reply");
        let snap = snapshot_from_document_reply(reply).expect("rules reply should parse");
        assert_eq!(
            snap.dns,
            Some(DnsUpstreamState {
                enabled: true,
                address: Some("1.1.1.1".into()),
                port: 5353,
            })
        );
        assert_eq!(
            snap.active_dns,
            Some(DnsUpstreamState {
                enabled: false,
                address: None,
                port: 53,
            })
        );
        // Default over_budget_fail_closed is true when omitted.
        assert!(snap.over_budget_fail_closed);

        let reply_off: RulesDocumentReply = serde_json::from_value(json!({
            "result": 0,
            "generation": 1,
            "saved_revision": 5,
            "active_revision": 5,
            "over_budget_fail_closed": false,
            "configuration": null
        }))
        .expect("deserialize rules document reply with over_budget_fail_closed=false");
        let snap_off = snapshot_from_document_reply(reply_off).expect("parse ok");
        assert!(!snap_off.over_budget_fail_closed);
    }

    #[test]
    fn extract_protection_degraded_alert_formats_all_2b_signals_and_counters() {
        let mut status = ControlRuntimeStatus::stopped(
            sakamoto_control_ipc::Platform::Linux,
            RuntimeProfile::LinuxHost,
            9,
        );
        status.state = RuntimeState::Running;
        status.health = "healthy".into();
        status.protection_running = true;
        status.over_budget_fail_closed = Some(true);
        status.protection_degraded = Some(false);
        status.queue_overflow_observed = Some(false);
        status.queue_overflow_count = Some(0);
        status.reassembly_fail_closed_drops = Some(0);
        status.ct_fastpath_degraded = Some(false);
        assert!(extract_protection_degraded_alert(&status).is_none());

        status.protection_degraded = Some(true);
        status.queue_overflow_observed = Some(true);
        status.queue_overflow_count = Some(17);
        status.reassembly_fail_closed_drops = Some(4);
        status.ct_fastpath_degraded = Some(true);
        status.ct_fastpath = Some(sakamoto_control_ipc::CtFastpathStatus {
            enabled: false,
            slot_mask: 0,
            epoch: 0,
            max_epoch: 0,
            degraded_reason: Some("slot_exhausted".into()),
        });
        status.forward_hook_state = Some("degraded:nft_apply_failed".into());
        status.protection_degraded_summary = Some(
            "queue_overflow=17; ct_fastpath_degraded; forward_hook_degraded; datapath_degraded"
                .into(),
        );

        let alert = extract_protection_degraded_alert(&status).expect("degraded alert expected");
        assert_eq!(alert.queue_overflow_count, 17);
        assert_eq!(alert.reassembly_fail_closed_drops, 4);
        assert!(alert.queue_overflow_observed);
        assert!(alert.ct_fastpath_degraded);
        assert!(alert.forward_hook_degraded);
        assert_eq!(alert.reasons.len(), 4);
        let joined = alert.compact_summary();
        assert!(joined.contains("17"));
        assert!(joined.contains("slot_exhausted"));
        assert!(joined.contains("nft_apply_failed"));
        assert!(joined.contains("数据面处于降级状态"));
    }
}
