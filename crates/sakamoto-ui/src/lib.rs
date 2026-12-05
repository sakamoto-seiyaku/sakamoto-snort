//! Sakamoto dual-platform native NSH UI (`sakamoto-ui`).
//!
//! Pure Rust NSH v0.6.1 crate shared by:
//! - Linux GTK4 host (`crates/sakamoto-ui-linux`)
//! - Android JNI native host (`crates/sakamoto-ui-android`)
//! - Headless integration tests (`nsh-testing::Headless`)
//!
//! All control, rule management, DNS configuration, and bounded SQLite activity
//! reads go exclusively through the unified Unix Domain Socket IPC protocol
//! (`sakamoto-control-ipc`). No QuickJS/WebView/direct VPP/direct SQLite access.

pub mod config;
pub mod ipc;
pub mod rules;
pub mod store;
pub mod views;

pub use config::{
    configure, current_config, HostActionCallback, PlatformMode, UiConfig, CONTROL_SOCKET_ENV,
    DEFAULT_LINUX_SOCKET_PATH,
};

use nsh_core::prelude::*;
use store::AppStore;

/// NSH native module registration for embedding hosts (`nsh-platform-android`, `nsh-platform-linux`).
#[native_module("sakamoto/ui")]
pub fn native(registry: &mut Registry) {
    registry.register::<App>();
}

/// Root Sakamoto 4-Tab native application component.
#[component]
pub fn App() -> impl IntoElement {
    let store = AppStore::new();
    views::root_shell(store)
}
