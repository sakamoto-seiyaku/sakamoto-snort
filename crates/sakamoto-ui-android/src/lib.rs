//! Sakamoto Android NSH native UI library (`libnsh.so`).
//!
//! Pure Rust mode (`default-features = false`): links zero QuickJS/WebView
//! runtime and exposes the NSH `Native.runRust` entrypoint plus a minimal
//! configuration bridge for `MainActivity` to hand over the Unix Domain Socket
//! path and Android Activity-only OS permission callbacks.

#![cfg(target_os = "android")]

mod host_bridge;
mod jni;

use nsh_core::prelude::*;
use sakamoto_ui::{
    ControlClient, HostAction, PermissionRequirement, ProfileOption, ProfileSelector,
    RuntimeProfile, Timeouts, UiCapabilities, UiContext, app_root,
};
use std::sync::Arc;
use std::time::Duration;

nsh::ui_sets!(vec![nsh_base::registry(), sakamoto_ui::registry()]);
nsh::main!(android_root());

const ENSURE_SERVICE: HostAction = HostAction("ensure_runtime_service");

const MODES: ProfileSelector = ProfileSelector {
    title: "Android 运行模式 (仅移动端)",
    description: "Root 模式使用 KernelSU + NFQUEUE；VPN 模式使用本地 VpnService，免 Root 即可运行。",
    options: &[
        ProfileOption {
            profile: RuntimeProfile::Root,
            label: "Root 模式 (NFQUEUE)",
            prepare: Some(ENSURE_SERVICE),
        },
        ProfileOption {
            profile: RuntimeProfile::Vpn,
            label: "VPN 模式 (免 Root)",
            prepare: Some(HostAction("prepare_vpn")),
        },
    ],
};

const PERMISSIONS: &[PermissionRequirement] = &[
    PermissionRequirement {
        code: "root_authorization_required",
        title: "需要恢复 Root / KernelSU 授权",
        guidance: "卸载或重装 APK 可能重置 KernelSU 超级用户授权。请打开 KernelSU 管理器重新开启本应用超级用户权限，或切换至 VPN 模式。",
        matches_message: Some(|s| s.contains("root") && s.contains("denied")),
        prompt: None,
    },
    PermissionRequirement {
        code: "notification_required",
        title: "需要系统通知权限",
        guidance: "前台保活服务需要通知权限。请授予通知权限后重试启动。",
        matches_message: None,
        prompt: Some((
            "申请通知权限",
            HostAction("request_notification_permission"),
        )),
    },
    PermissionRequirement {
        code: "vpn_permission_required",
        title: "需要系统 VPN 授权",
        guidance: "请在系统弹窗中同意建立本地 VPN 接口后重试启动。",
        matches_message: Some(|s| {
            s.contains("vpn")
                && (s.contains("permission") || s.contains("prepare") || s.contains("denied"))
        }),
        prompt: Some(("申请 VPN 授权", HostAction("request_vpn_permission"))),
    },
];

#[component]
fn ConfigurationError() -> impl IntoElement {
    text("未收到控制端点配置，请重新打开应用。")
}

fn android_root() -> nsh::Root {
    let Some((endpoint, token)) = jni::take_launch() else {
        return nsh::Root::of::<ConfigurationError>();
    };
    let timeout = Duration::from_secs(8);
    app_root(UiContext {
        client: Arc::new(ControlClient::with_timeouts(
            endpoint.as_str(),
            Timeouts {
                connect: timeout,
                read: timeout,
                write: timeout,
            },
        )),
        capabilities: UiCapabilities {
            host_name: "Android 独立后台服务 (:runtime)",
            description: "Android UI 与 :runtime 独立进程解耦；Root 需 KernelSU 授权，VPN 需系统 VpnService 授权。",
            endpoint,
            connected_label: "Unix Socket 已连接",
            unavailable_guidance: "独立后台服务 (:runtime) 尚未就绪或已停止。请点击“重新连接 / 刷新”或启动服务。",
            fault_guidance: "请查看诊断页日志或点击停止后重新启动后台服务。",
            selector: Some(MODES),
            permissions: PERMISSIONS,
            reconnect: Some(ENSURE_SERVICE),
            health_ping: true,
        },
        host_actions: Arc::new(host_bridge::AndroidHost(token)),
        refresh_interval: Some(Duration::from_secs(4)),
    })
}
