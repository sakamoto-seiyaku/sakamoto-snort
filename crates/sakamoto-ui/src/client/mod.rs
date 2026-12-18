mod control;
mod errors;
mod projection;

pub use errors::{IpcError, IpcErrorKind};
pub use projection::{
    is_runtime_paused, DiagnosticsSnapshot, FaultAlert, RuleMutationOutcome, RulesSnapshot,
    StatusSnapshot,
};
pub use sakamoto_control_ipc::DnsEndpointState as DnsUpstreamState;
