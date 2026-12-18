//! Inputs owned by a single mounted app. Only the host interprets action IDs.
use sakamoto_control_ipc::{ControlClient, RuntimeProfile};
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone)]
pub struct UiContext {
    pub client: Arc<ControlClient>,
    pub capabilities: UiCapabilities,
    pub host_actions: Arc<dyn HostActions>,
    pub refresh_interval: Option<Duration>,
}

#[derive(Clone)]
pub struct UiCapabilities {
    pub host_name: &'static str,
    pub description: &'static str,
    pub endpoint: String,
    pub connected_label: &'static str,
    pub unavailable_guidance: &'static str,
    pub fault_guidance: &'static str,
    pub health_ping: bool,
    pub reconnect: Option<HostAction>,
    /// None delegates the mode to the service, including on start.
    pub selector: Option<ProfileSelector>,
    pub permissions: &'static [PermissionRequirement],
}

#[derive(Clone, Copy)]
pub struct ProfileSelector {
    pub title: &'static str,
    pub description: &'static str,
    /// The first option is selected until the first matching status arrives.
    pub options: &'static [ProfileOption],
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ProfileOption {
    pub profile: RuntimeProfile,
    pub label: &'static str,
    pub prepare: Option<HostAction>,
}

#[derive(Clone, Copy)]
pub struct PermissionRequirement {
    pub code: &'static str,
    pub title: &'static str,
    pub guidance: &'static str,
    /// Optional host-specific matching of legacy, unstructured failures.
    pub matches_message: Option<fn(&str) -> bool>,
    pub prompt: Option<(&'static str, HostAction)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostAction(pub &'static str);

#[derive(Debug)]
pub enum HostActionResult {
    Completed,
}

#[derive(Debug)]
pub struct HostActionError(pub String);

impl std::fmt::Display for HostActionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for HostActionError {}

pub trait HostActions: Send + Sync {
    fn execute(&self, action: HostAction) -> Result<HostActionResult, HostActionError>;
}
