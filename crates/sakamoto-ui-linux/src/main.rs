//! Sakamoto Linux GTK4 native host built on NSH v0.6.1 (pure Rust mode).
//!
//! Connects exclusively to the decoupled Linux daemon over Unix Domain Socket
//! (`SAKAMOTO_CONTROL_SOCKET`, default `/run/sakamoto/control.sock`).

use nsh_platform_linux::{AppOptions, AppSource, Root, run_app};
use sakamoto_ui::config::resolve_linux_socket_path;
use sakamoto_ui::{App, PlatformMode, UiConfig, configure};

fn main() {
    let socket_path = resolve_linux_socket_path();
    configure(UiConfig {
        socket_path,
        platform: PlatformMode::Linux,
        refresh_interval_ms: Some(4_000),
        ipc_timeout_ms: 8_000,
        host_action: None,
    });

    let mut options = AppOptions::default();
    options.app_id = "io.sakamoto.firewall".to_string();
    options.title = "Sakamoto 防火墙".to_string();
    options.size = (1040, 740);

    run_app(AppSource::Rust(Root::of::<App>()), options);
}
