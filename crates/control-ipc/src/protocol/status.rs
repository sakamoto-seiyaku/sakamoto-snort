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
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Health {
    pub protocol_version: u32,
    pub backend: String,
    pub server_pid: u32,
}
