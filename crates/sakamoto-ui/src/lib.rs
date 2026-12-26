//! Native four-tab UI. Hosts supply one context per NSH root.
mod app;
mod client;
pub mod context;
mod features {
    pub(crate) mod activity;
    pub(crate) mod rules;
    pub(crate) mod settings;
    pub(crate) mod status;
}
pub mod ipc;
mod navigation;
pub mod rules;
mod shared {
    pub(crate) mod feedback;
    pub(crate) mod formatting;
    pub(crate) mod widgets;
}

pub use app::{app_root, app_root_with_setup, App};
pub use context::*;
use nsh_core::prelude::*;

// Hosts construct the protocol client; they need no UI transport factory.
pub use sakamoto_control_ipc::{ControlClient, RuntimeProfile, Timeouts};

#[native_module("sakamoto/ui")]
pub fn native(registry: &mut Registry) {
    registry.register::<App>();
}
