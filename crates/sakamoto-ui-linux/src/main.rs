//! Sakamoto Linux GTK4 native host built on NSH v0.6.1 (pure Rust mode).
//!
//! Connects exclusively to the decoupled Linux daemon over Unix Domain Socket
//! (`SAKAMOTO_CONTROL_SOCKET`, default `/run/sakamoto/control.sock`).
//!
//! Window lifecycle (ADR-0002):
//! - Registers a `StatusNotifierItem` system tray icon with "打开主界面" and
//!   "退出界面（后台防护继续运行）" menu items.
//! - Intercepts the window close (`X`) button: hides the main window to the
//!   tray when an active `org.kde.StatusNotifierWatcher` tray host is present
//!   on the session D-Bus, and safely exits the UI process when no tray host
//!   exists (e.g. vanilla GNOME without AppIndicator, headless sessions).
//! - Keeps `io.sakamoto.firewall` D-Bus single-instance activation enabled so
//!   re-launching from the desktop menu restores and focuses a hidden window.

use sakamoto_ui_linux as endpoint;
use sakamoto_ui_linux::desktop_shell::linux_desktop_shell;

use nsh_platform_linux::{run_app, AppOptions, AppSource};
use sakamoto_ui::{
    ControlClient, HostAction, HostActionError, HostActionResult, HostActions, Timeouts,
    UiCapabilities, UiContext,
};
use std::sync::Arc;
use std::time::Duration;

struct LinuxHost;

impl HostActions for LinuxHost {
    fn execute(&self, action: HostAction) -> Result<HostActionResult, HostActionError> {
        Err(HostActionError(format!(
            "桌面宿主不支持此操作: {}",
            action.0
        )))
    }
}

fn main() {
    let path = endpoint::resolve_linux_socket_path();
    let timeout = Duration::from_secs(8);
    let context = UiContext {
        client: Arc::new(ControlClient::with_timeouts(
            &path,
            Timeouts {
                connect: timeout,
                read: timeout,
                write: timeout,
            },
        )),
        capabilities: UiCapabilities {
            host_name: "Linux 桌面 / 守护服务",
            description: "Linux 通过守护服务控制 Socket 通信，默认 /run/sakamoto/control.sock（可用 SAKAMOTO_CONTROL_SOCKET 覆盖）。",
            endpoint: path.display().to_string(),
            connected_label: "Unix Socket 已连接",
            unavailable_guidance: "Linux 守护服务控制 Socket 不可达。请检查 sakamoto 服务是否已启动以及 Socket 权限。",
            fault_guidance: "请检查守护进程日志与数据面状态后重试。",
            selector: None,
            permissions: &[],
            reconnect: None,
            health_ping: true,
        },
        host_actions: Arc::new(LinuxHost),
        refresh_interval: Some(Duration::from_secs(4)),
    };

    let mut options = AppOptions::default();
    options.app_id = "io.sakamoto.firewall".to_string();
    options.title = "Sakamoto 防火墙".to_string();
    options.size = (1040, 740);
    options.single_instance = true;

    run_app(AppSource::Rust(linux_desktop_shell(context)), options);
}
