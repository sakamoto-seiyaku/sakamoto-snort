use super::{DnsUpstreamState, IpcError, IpcErrorKind};
use crate::UiCapabilities;
use sakamoto_control_ipc::{
    ControlRuntimeStatus, DnsConfigSpec, Health, RuleDocument, RulesDocumentReply,
    RulesMutationReply, RuntimeState,
};

/// High-visibility fault alert rendered in Tab 1 when runtime or permissions degrade.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaultAlert {
    pub code: String,
    pub title: String,
    pub guidance: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusSnapshot {
    pub connected: bool,
    pub runtime: Option<ControlRuntimeStatus>,
    pub fault: Option<FaultAlert>,
    pub last_error: Option<IpcError>,
}

impl StatusSnapshot {
    pub fn from_runtime(status: ControlRuntimeStatus, caps: &UiCapabilities) -> Self {
        let fault = detect_fault(&status, caps);
        Self {
            connected: true,
            runtime: Some(status),
            fault,
            last_error: None,
        }
    }

    pub fn from_error(err: IpcError, caps: &UiCapabilities) -> Self {
        let fault = Some(fault_from_error(&err, caps));
        Self {
            connected: false,
            runtime: None,
            fault,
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
        Self {
            connected: prev.is_some(),
            runtime: prev.cloned(),
            fault,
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
            code: "runtime_degraded".to_string(),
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
    }
}
