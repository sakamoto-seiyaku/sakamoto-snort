use crate::client::is_runtime_paused;
use sakamoto_control_ipc::{ControlRuntimeStatus, NetworkContext, RuntimeProfile, RuntimeState};

pub fn runtime_state_label(status: &ControlRuntimeStatus) -> &'static str {
    if is_runtime_paused(status) {
        return "paused";
    }
    match status.state {
        RuntimeState::Stopped => "stopped",
        RuntimeState::Starting => "starting",
        RuntimeState::Running => "running",
        RuntimeState::Stopping => "stopping",
        RuntimeState::Error => "error",
    }
}

pub fn runtime_profile_label(profile: RuntimeProfile) -> String {
    // Display the protocol spelling, independent of the host's available modes.
    match serde_json::to_value(profile) {
        Ok(serde_json::Value::String(label)) => label,
        _ => "-".into(),
    }
}

/// Convert `NetworkContext` to Chinese display label.
pub const fn network_context_label(ctx: NetworkContext) -> &'static str {
    match ctx {
        NetworkContext::Wifi => "Wi-Fi",
        NetworkContext::Mobile => "移动数据",
        NetworkContext::Vpn => "VPN",
    }
}
