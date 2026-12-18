//! Sakamoto Linux GTK4 native host built on NSH v0.6.1 (pure Rust mode).
//!
//! Connects exclusively to the decoupled Linux daemon over Unix Domain Socket
//! (`SAKAMOTO_CONTROL_SOCKET`, default `/run/sakamoto/control.sock`).

use sakamoto_ui_linux as endpoint;

use nsh_platform_linux::{AppOptions, AppSource, run_app};
use sakamoto_ui::{
    ControlClient, HostAction, HostActionError, HostActionResult, HostActions, Timeouts,
    UiCapabilities, UiContext, app_root,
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

    run_app(AppSource::Rust(app_root(context)), options);
}
