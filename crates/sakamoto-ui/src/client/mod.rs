mod control;
mod errors;
mod projection;

pub use errors::{IpcError, IpcErrorKind};
pub use projection::{
    extract_protection_degraded_alert, is_runtime_paused, DiagnosticsSnapshot, FaultAlert,
    ProtectionDegradedAlert, RuleMutationOutcome, RulesSnapshot, StatusSnapshot,
};
pub(crate) use projection::FAULT_CODE_RUNTIME_DEGRADED;
pub use sakamoto_control_ipc::DnsEndpointState as DnsUpstreamState;
