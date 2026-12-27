use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeState {
    Stopped,
    Starting,
    Running,
    Stopping,
    Error,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeProfile {
    Root,
    Vpn,
    LinuxHost,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Linux,
    Android,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkContext {
    Wifi,
    Mobile,
    Vpn,
}

impl NetworkContext {
    pub fn platform_id(self) -> u32 {
        match self {
            Self::Wifi => 1,
            Self::Mobile => 2,
            Self::Vpn => 4,
        }
    }

    pub fn from_platform_id(id: u32) -> Option<Self> {
        match id {
            1 => Some(Self::Wifi),
            2 => Some(Self::Mobile),
            4 => Some(Self::Vpn),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Wifi => "wifi",
            Self::Mobile => "mobile",
            Self::Vpn => "vpn",
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct CtFastpathStatus {
    pub enabled: bool,
    pub slot_mask: u32,
    pub epoch: u32,
    pub max_epoch: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub degraded_reason: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ControlRuntimeStatus {
    pub platform: Platform,
    pub state: RuntimeState,
    pub profile: RuntimeProfile,
    pub generation: u64,
    pub protection_running: bool,
    pub core_ready: bool,
    pub adapter_available: bool,
    pub health: String,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub policy_active_revision: Option<u64>,
    pub policy_effective_rules: Option<u32>,
    pub logical_hits: Option<u64>,
    pub actual_drops: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ct_fastpath: Option<CtFastpathStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_protection_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_hook_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub over_budget_fail_closed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection_degraded: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection_degraded_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_overflow_observed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_overflow_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ct_fastpath_degraded: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reassembly_fail_closed_drops: Option<u64>,
}

/// Returns `true` when `forward_hook_state` reports degradation (`"degraded"` or `"degraded:<detail>"`).
pub fn is_forward_hook_degraded(state: Option<&str>) -> bool {
    state.is_some_and(|s| s == "degraded" || s.starts_with("degraded:"))
}

/// Returns `true` when `protection_degraded_summary` already records `"datapath_degraded"`.
pub fn summary_has_datapath_degraded(summary: Option<&str>) -> bool {
    summary.is_some_and(|s| s.split(';').any(|part| part.trim() == "datapath_degraded"))
}

/// Build a concise operator-facing degradation summary from datapath and host signals.
pub fn build_protection_degraded_summary(
    queue_overflow_observed: bool,
    queue_overflow_count: u64,
    ct_fastpath_degraded: bool,
    forward_hook_degraded: bool,
    extra_reasons: &[&str],
) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    if queue_overflow_observed || queue_overflow_count > 0 {
        parts.push(format!("queue_overflow={queue_overflow_count}"));
    }
    if ct_fastpath_degraded {
        parts.push("ct_fastpath_degraded".into());
    }
    if forward_hook_degraded {
        parts.push("forward_hook_degraded".into());
    }
    for &reason in extra_reasons {
        let trimmed = reason.trim();
        if !trimmed.is_empty() {
            parts.push(trimmed.to_string());
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("; "))
    }
}

/// Recompute `ct_fastpath_degraded`, `protection_degraded`, and `protection_degraded_summary`
/// on `status` while preserving any `"datapath_degraded"` cause and aggregating host-side
/// `ct_fastpath.degraded_reason` and `forward_hook_state` (`"degraded"` / `"degraded:..."`).
pub fn recompute_protection_degraded(
    status: &mut ControlRuntimeStatus,
    datapath_degraded_hint: bool,
) {
    let preserve_datapath = datapath_degraded_hint
        || summary_has_datapath_degraded(status.protection_degraded_summary.as_deref());
    let host_ct_degraded = status
        .ct_fastpath
        .as_ref()
        .is_some_and(|c| c.degraded_reason.is_some());
    let ct_degraded = status.ct_fastpath_degraded.unwrap_or(false) || host_ct_degraded;
    let forward_hook_degraded = is_forward_hook_degraded(status.forward_hook_state.as_deref());
    let queue_overflow_observed = status.queue_overflow_observed.unwrap_or(false);
    let queue_overflow_count = status.queue_overflow_count.unwrap_or(0);
    let degraded = preserve_datapath
        || queue_overflow_observed
        || queue_overflow_count > 0
        || ct_degraded
        || forward_hook_degraded;
    status.ct_fastpath_degraded = Some(ct_degraded);
    status.protection_degraded = Some(degraded);
    let extra: &[&str] = if preserve_datapath {
        &["datapath_degraded"]
    } else {
        &[]
    };
    status.protection_degraded_summary = build_protection_degraded_summary(
        queue_overflow_observed,
        queue_overflow_count,
        ct_degraded,
        forward_hook_degraded,
        extra,
    );
}

impl ControlRuntimeStatus {
    pub fn stopped(platform: Platform, profile: RuntimeProfile, generation: u64) -> Self {
        Self {
            platform,
            profile,
            generation,
            state: RuntimeState::Stopped,
            health: "unknown".into(),
            protection_running: false,
            core_ready: false,
            adapter_available: false,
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
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Health {
    pub protocol_version: u32,
    pub backend: String,
    pub server_pid: u32,
}
