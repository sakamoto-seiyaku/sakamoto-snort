//! Non-blocking Unix Socket IPC bridge between NSH UI and Sakamoto backend.
//!
//! All socket I/O executes on the Tokio blocking pool (`nsh_core::prelude::blocking`),
//! ensuring the UI thread never blocks on network/IPC latency or timeouts.

use crate::config::{current_config, PlatformMode};
use crate::rules::{describe_vpp_result, RuleDocument};
use nsh_core::prelude::blocking;
use sakamoto_control_ipc::{
    ActivityPageParams, ActivityPageResponse, ClientError, ControlClient, ControlRuntimeStatus,
    Health, NetworkContext, RuntimeProfile, RuntimeState, Timeouts,
};
use serde_json::Value;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpcErrorKind {
    Unavailable,
    PermissionDenied,
    RevisionConflict,
    VppRejected,
    InvalidInput,
    Transport,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpcError {
    pub kind: IpcErrorKind,
    pub code: String,
    pub message: String,
    pub error_index: Option<u32>,
}

impl IpcError {
    pub fn display_text(&self) -> String {
        match self.error_index {
            Some(idx) if idx != u32::MAX => {
                format!("[{} | index={idx}] {}", self.code, self.message)
            }
            _ => format!("[{}] {}", self.code, self.message),
        }
    }
}

impl From<ClientError> for IpcError {
    fn from(err: ClientError) -> Self {
        match err {
            ClientError::Remote { code, message } => {
                let kind = if matches!(
                    code.as_str(),
                    "root_authorization_required"
                        | "vpn_permission_required"
                        | "notification_required"
                        | "permission_denied"
                        | "unauthorized"
                ) {
                    IpcErrorKind::PermissionDenied
                } else if code.contains("conflict") {
                    IpcErrorKind::RevisionConflict
                } else if code == "invalid_argument" {
                    IpcErrorKind::InvalidInput
                } else if code == "management_unavailable" {
                    IpcErrorKind::Unavailable
                } else {
                    IpcErrorKind::VppRejected
                };
                Self {
                    kind,
                    code,
                    message,
                    error_index: None,
                }
            }
            ClientError::Transport(io) => {
                use std::io::ErrorKind;
                let (kind, code, hint) = match io.kind() {
                    ErrorKind::NotFound | ErrorKind::ConnectionRefused => (
                        IpcErrorKind::Unavailable,
                        "socket_unreachable".to_string(),
                        format!("后台控制 Socket 不可达: {io}"),
                    ),
                    ErrorKind::PermissionDenied => (
                        IpcErrorKind::PermissionDenied,
                        "socket_permission_denied".to_string(),
                        format!("无权访问控制 Socket: {io}"),
                    ),
                    ErrorKind::TimedOut | ErrorKind::WouldBlock => (
                        IpcErrorKind::Transport,
                        "ipc_timeout".to_string(),
                        format!("控制 IPC 请求超时: {io}"),
                    ),
                    _ => (
                        IpcErrorKind::Transport,
                        "ipc_io_error".to_string(),
                        format!("控制 IPC I/O 错误: {io}"),
                    ),
                };
                Self {
                    kind,
                    code,
                    message: hint,
                    error_index: None,
                }
            }
            ClientError::Protocol(msg) => Self {
                kind: IpcErrorKind::Transport,
                code: "ipc_protocol_error".to_string(),
                message: msg,
                error_index: None,
            },
        }
    }
}

/// High-visibility fault alert rendered in Tab 1 when runtime or permissions degrade.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaultAlert {
    pub code: String,
    pub title: String,
    pub guidance: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusSnapshot {
    pub connected: bool,
    pub runtime: Option<ControlRuntimeStatus>,
    pub fault: Option<FaultAlert>,
    pub last_error: Option<IpcError>,
}

impl StatusSnapshot {
    pub fn from_runtime(status: ControlRuntimeStatus, platform: PlatformMode) -> Self {
        let fault = detect_fault(&status, platform);
        Self {
            connected: true,
            runtime: Some(status),
            fault,
            last_error: None,
        }
    }

    pub fn from_error(err: IpcError, platform: PlatformMode) -> Self {
        let fault = Some(fault_from_error(&err, platform));
        Self {
            connected: false,
            runtime: None,
            fault,
            last_error: Some(err),
        }
    }

    /// Record a failed lifecycle control action (start/pause/resume/stop).
    /// Preserves the last known connected runtime snapshot for remote/permission
    /// errors so permission guidance buttons remain actionable without dropping
    /// the UI into a disconnected state.
    pub fn from_action_error(
        prev: Option<&ControlRuntimeStatus>,
        err: IpcError,
        platform: PlatformMode,
    ) -> Self {
        if matches!(err.kind, IpcErrorKind::Unavailable | IpcErrorKind::Transport) {
            return Self::from_error(err, platform);
        }
        let fault = Some(fault_from_error(&err, platform));
        Self {
            connected: prev.is_some(),
            runtime: prev.cloned(),
            fault,
            last_error: Some(err),
        }
    }
}

/// True when the runtime is explicitly paused per `CONTROL_IPC_CONTRACT.md`
/// (`state == stopped` with `health == "paused"`), or legacy `running` without
/// active packet protection.
pub fn is_runtime_paused(status: &ControlRuntimeStatus) -> bool {
    (status.state == RuntimeState::Stopped && status.health.eq_ignore_ascii_case("paused"))
        || (status.state == RuntimeState::Running && !status.protection_running)
}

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

pub fn runtime_profile_label(profile: RuntimeProfile) -> &'static str {
    match profile {
        RuntimeProfile::Root => "root",
        RuntimeProfile::Vpn => "vpn",
        RuntimeProfile::LinuxHost => "linux_host",
    }
}

pub fn parse_runtime_profile(value: &str) -> Option<RuntimeProfile> {
    match value.trim().to_ascii_lowercase().as_str() {
        "root" => Some(RuntimeProfile::Root),
        "vpn" => Some(RuntimeProfile::Vpn),
        "linux_host" | "linux-host" | "linux" => Some(RuntimeProfile::LinuxHost),
        _ => None,
    }
}

fn detect_permission_fault(code: &str, msg: &str) -> Option<FaultAlert> {
    let combined_lower = format!("{code} {msg}").to_ascii_lowercase();
    if combined_lower.contains("root_authorization_required")
        || (combined_lower.contains("root") && combined_lower.contains("denied"))
    {
        return Some(FaultAlert {
            code: "root_authorization_required".to_string(),
            title: "需要恢复 Root / KernelSU 授权".to_string(),
            guidance: "卸载或重装 APK 可能重置 KernelSU 超级用户授权。请打开 KernelSU 管理器重新开启本应用超级用户权限，或切换至 VPN 模式。".to_string(),
        });
    }
    if combined_lower.contains("notification_required") {
        return Some(FaultAlert {
            code: "notification_required".to_string(),
            title: "需要系统通知权限".to_string(),
            guidance: "前台保活服务需要通知权限。请授予通知权限后重试启动。".to_string(),
        });
    }
    if combined_lower.contains("vpn")
        && (combined_lower.contains("permission")
            || combined_lower.contains("prepare")
            || combined_lower.contains("denied"))
    {
        return Some(FaultAlert {
            code: "vpn_permission_required".to_string(),
            title: "需要系统 VPN 授权".to_string(),
            guidance: "请在系统弹窗中同意建立本地 VPN 接口后重试启动。".to_string(),
        });
    }
    None
}

fn fault_from_error(err: &IpcError, platform: PlatformMode) -> FaultAlert {
    if let Some(alert) = detect_permission_fault(&err.code, &err.message) {
        return alert;
    }
    match err.kind {
        IpcErrorKind::Unavailable => FaultAlert {
            code: err.code.clone(),
            title: "后台服务不可达".to_string(),
            guidance: match platform {
                PlatformMode::Android => {
                    "独立后台服务 (:runtime) 尚未就绪或已停止。请点击“重新连接 / 刷新”或启动服务。"
                        .to_string()
                }
                PlatformMode::Linux => {
                    "Linux 守护服务控制 Socket 不可达。请检查 sakamoto 服务是否已启动以及 Socket 权限。"
                        .to_string()
                }
            },
        },
        IpcErrorKind::PermissionDenied => FaultAlert {
            code: err.code.clone(),
            title: "权限不足".to_string(),
            guidance: err.message.clone(),
        },
        _ => FaultAlert {
            code: err.code.clone(),
            title: "控制通道异常".to_string(),
            guidance: err.display_text(),
        },
    }
}

fn detect_fault(status: &ControlRuntimeStatus, platform: PlatformMode) -> Option<FaultAlert> {
    let code = status.error_code.as_deref().unwrap_or("");
    let msg = status.error_message.as_deref().unwrap_or("");
    if let Some(alert) = detect_permission_fault(code, msg) {
        return Some(alert);
    }
    let combined = format!("{code} {msg}");
    let health_lower = status.health.to_ascii_lowercase();
    if status.state == RuntimeState::Error
        || health_lower == "faulted"
        || health_lower == "error"
        || health_lower == "unhealthy"
    {
        return Some(FaultAlert {
            code: if code.is_empty() {
                "runtime_error".to_string()
            } else {
                code.to_string()
            },
            title: "运行时处于故障态 (Error / Faulted)".to_string(),
            guidance: if msg.is_empty() && code.is_empty() {
                match platform {
                    PlatformMode::Android => {
                        "请查看诊断页日志或点击停止后重新启动后台服务。".to_string()
                    }
                    PlatformMode::Linux => "请检查守护进程日志与数据面状态后重试。".to_string(),
                }
            } else {
                format!("故障原因: {}", combined.trim())
            },
        });
    }
    if health_lower == "degraded" {
        return Some(FaultAlert {
            code: "runtime_degraded".to_string(),
            title: "运行时处于降级状态 (Degraded)".to_string(),
            guidance: if msg.is_empty() && code.is_empty() {
                "部分保护或观测组件已降级，请刷新或前往设置页运行诊断。".to_string()
            } else {
                format!("降级详情: {}", combined.trim())
            },
        });
    }
    None
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct DnsUpstreamState {
    pub enabled: bool,
    pub address: Option<String>,
    pub port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RulesSnapshot {
    pub generation: u64,
    pub saved_revision: u64,
    pub active_revision: u64,
    pub document: RuleDocument,
    pub raw_json: String,
    pub export_error: Option<String>,
    pub dns: Option<DnsUpstreamState>,
    pub active_dns: Option<DnsUpstreamState>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleMutationOutcome {
    pub saved_revision: u64,
    pub active_revision: u64,
    pub dns: Option<DnsUpstreamState>,
    pub active_dns: Option<DnsUpstreamState>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiagnosticsSnapshot {
    pub socket_path: String,
    pub platform: PlatformMode,
    pub ping: Option<Health>,
    pub error: Option<IpcError>,
}

fn client_from_config() -> (ControlClient, PathBuf, PlatformMode) {
    let cfg = current_config();
    let timeout = Duration::from_millis(cfg.ipc_timeout_ms);
    let client = ControlClient::with_timeouts(
        &cfg.socket_path,
        Timeouts {
            connect: timeout,
            read: timeout,
            write: timeout,
        },
    );
    (client, cfg.socket_path, cfg.platform)
}

pub async fn fetch_status() -> StatusSnapshot {
    let (client, _path, platform) = client_from_config();
    let res = blocking(move || client.status()).await;
    match res {
        Ok(Ok(status)) => StatusSnapshot::from_runtime(status, platform),
        Ok(Err(err)) => StatusSnapshot::from_error(IpcError::from(err), platform),
        Err(join) => StatusSnapshot::from_error(
            IpcError {
                kind: IpcErrorKind::Transport,
                code: "worker_join_error".to_string(),
                message: format!("后台任务中止: {join}"),
                error_index: None,
            },
            platform,
        ),
    }
}

pub async fn start_runtime(profile: Option<String>) -> Result<ControlRuntimeStatus, IpcError> {
    let (client, _, _) = client_from_config();
    let parsed_profile = profile.as_deref().and_then(parse_runtime_profile);
    blocking(move || client.start(parsed_profile))
        .await
        .map_err(join_err)?
        .map_err(IpcError::from)
}

pub async fn pause_runtime() -> Result<ControlRuntimeStatus, IpcError> {
    let (client, _, _) = client_from_config();
    blocking(move || client.pause())
        .await
        .map_err(join_err)?
        .map_err(IpcError::from)
}

pub async fn resume_runtime() -> Result<ControlRuntimeStatus, IpcError> {
    let (client, _, _) = client_from_config();
    blocking(move || client.resume())
        .await
        .map_err(join_err)?
        .map_err(IpcError::from)
}

pub async fn stop_runtime() -> Result<ControlRuntimeStatus, IpcError> {
    let (client, _, _) = client_from_config();
    blocking(move || client.stop())
        .await
        .map_err(join_err)?
        .map_err(IpcError::from)
}

pub async fn export_rules() -> Result<RulesSnapshot, IpcError> {
    let (client, _, _) = client_from_config();
    let value = blocking(move || client.rules_export())
        .await
        .map_err(join_err)?
        .map_err(IpcError::from)?;
    parse_rules_reply(&value)
}

pub async fn import_rules(
    expected_saved_revision: u64,
    document: RuleDocument,
) -> Result<RulesSnapshot, IpcError> {
    let (client, _, _) = client_from_config();
    let doc_value = serde_json::to_value(&document).map_err(|e| IpcError {
        kind: IpcErrorKind::InvalidInput,
        code: "serialize_failed".to_string(),
        message: format!("序列化配置失败: {e}"),
        error_index: None,
    })?;
    let value = blocking(move || client.rules_import(expected_saved_revision, doc_value))
        .await
        .map_err(join_err)?
        .map_err(IpcError::from)?;
    parse_rules_reply(&value)
}

pub async fn clear_rules(expected_saved_revision: u64) -> Result<RuleMutationOutcome, IpcError> {
    let (client, _, _) = client_from_config();
    let value = blocking(move || client.rules_clear(expected_saved_revision))
        .await
        .map_err(join_err)?
        .map_err(IpcError::from)?;
    parse_mutation_reply(&value)
}

pub async fn set_network_gate(
    expected_saved_revision: u64,
    uid: u32,
    network_context: NetworkContext,
    blocked: bool,
) -> Result<RuleMutationOutcome, IpcError> {
    let (client, _, _) = client_from_config();
    let value = blocking(move || {
        client.rules_set_network_gate(expected_saved_revision, uid, network_context, blocked)
    })
    .await
    .map_err(join_err)?
    .map_err(IpcError::from)?;
    parse_mutation_reply(&value)
}

pub async fn set_dns_config(
    expected_saved_revision: u64,
    enabled: bool,
    address: Option<String>,
    port: Option<u16>,
) -> Result<RuleMutationOutcome, IpcError> {
    let (client, _, _) = client_from_config();
    let value = blocking(move || {
        client.rules_set_dns(expected_saved_revision, enabled, address, port.map(u32::from))
    })
    .await
    .map_err(join_err)?
    .map_err(IpcError::from)?;
    parse_mutation_reply(&value)
}

pub async fn fetch_activity_page(
    params: ActivityPageParams,
) -> Result<ActivityPageResponse, IpcError> {
    let (client, _, _) = client_from_config();
    blocking(move || client.activity_page(params))
        .await
        .map_err(join_err)?
        .map_err(IpcError::from)
}

pub async fn run_diagnostics() -> DiagnosticsSnapshot {
    let (client, path, platform) = client_from_config();
    let socket_path = path.display().to_string();
    match blocking(move || client.ping()).await {
        Ok(Ok(ping)) => DiagnosticsSnapshot {
            socket_path,
            platform,
            ping: Some(ping),
            error: None,
        },
        Ok(Err(err)) => DiagnosticsSnapshot {
            socket_path,
            platform,
            ping: None,
            error: Some(IpcError::from(err)),
        },
        Err(join) => DiagnosticsSnapshot {
            socket_path,
            platform,
            ping: None,
            error: Some(join_err(join)),
        },
    }
}

fn check_vpp_reply_status(value: &Value) -> Result<(), IpcError> {
    let stage = value.get("stage").and_then(Value::as_str).unwrap_or("vpp");
    if stage == "prepare" {
        return Err(IpcError {
            kind: IpcErrorKind::InvalidInput,
            code: "prepare_failed".to_string(),
            message: value
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("规则预处理失败")
                .to_string(),
            error_index: None,
        });
    }
    if stage == "transport" {
        return Err(IpcError {
            kind: IpcErrorKind::Transport,
            code: format!(
                "vpp_transport_{}",
                value.get("code").and_then(Value::as_i64).unwrap_or(-1)
            ),
            message: value
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("VPP 配置传输失败")
                .to_string(),
            error_index: None,
        });
    }
    let result = value.get("result").and_then(Value::as_u64).unwrap_or(0) as u32;
    let save_error = value.get("save_error").and_then(Value::as_u64).unwrap_or(0) as u32;
    let compile_error = value
        .get("compile_error")
        .and_then(Value::as_u64)
        .unwrap_or(0) as u32;
    let error_index = value
        .get("error_index")
        .and_then(Value::as_u64)
        .unwrap_or(u64::from(u32::MAX)) as u32;
    if result != 0 || save_error != 0 || compile_error != 0 {
        return Err(IpcError {
            kind: if result == 2 {
                IpcErrorKind::RevisionConflict
            } else {
                IpcErrorKind::VppRejected
            },
            code: if result == 2 {
                "revision_conflict".to_string()
            } else {
                format!("vpp_rule_error_{result}")
            },
            message: describe_vpp_result(result, save_error, compile_error, error_index),
            error_index: (error_index != u32::MAX).then_some(error_index),
        });
    }
    Ok(())
}

fn parse_dns_state(value: &Value, key: &str) -> Option<DnsUpstreamState> {
    let d = value.get(key)?;
    if d.is_null() {
        return None;
    }
    Some(DnsUpstreamState {
        enabled: d.get("enabled").and_then(Value::as_bool).unwrap_or(false),
        address: d.get("address").and_then(Value::as_str).map(String::from),
        port: d.get("port").and_then(Value::as_u64).unwrap_or(53) as u16,
    })
}

fn parse_rules_reply(value: &Value) -> Result<RulesSnapshot, IpcError> {
    check_vpp_reply_status(value)?;

    let generation = value.get("generation").and_then(Value::as_u64).unwrap_or(0);
    let saved_revision = value
        .get("saved_revision")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let active_revision = value
        .get("active_revision")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let export_error = value
        .get("export_error")
        .and_then(Value::as_str)
        .map(String::from);

    let configuration = value.get("configuration").cloned().unwrap_or(Value::Null);
    let document = if configuration.is_null() {
        RuleDocument::empty()
    } else {
        serde_json::from_value::<RuleDocument>(configuration.clone()).map_err(|e| IpcError {
            kind: IpcErrorKind::Transport,
            code: "invalid_export_document".to_string(),
            message: format!("无法解析 VPP 导出的规则文档: {e}"),
            error_index: None,
        })?
    };
    let raw_json = serde_json::to_string_pretty(&document).unwrap_or_default();
    let dns = parse_dns_state(value, "dns");
    let active_dns = parse_dns_state(value, "active_dns");
    Ok(RulesSnapshot {
        generation,
        saved_revision,
        active_revision,
        document,
        raw_json,
        export_error,
        dns,
        active_dns,
    })
}

fn parse_mutation_reply(value: &Value) -> Result<RuleMutationOutcome, IpcError> {
    check_vpp_reply_status(value)?;
    let saved_revision = value
        .get("saved_revision")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let active_revision = value
        .get("active_revision")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let dns = parse_dns_state(value, "dns");
    let active_dns = parse_dns_state(value, "active_dns");
    Ok(RuleMutationOutcome {
        saved_revision,
        active_revision,
        dns,
        active_dns,
    })
}

fn join_err(err: impl std::fmt::Display) -> IpcError {
    IpcError {
        kind: IpcErrorKind::Transport,
        code: "worker_join_error".to_string(),
        message: format!("后台 IPC 任务失败: {err}"),
        error_index: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_mutation_reply_rejects_transport_and_prepare_stages() {
        let transport_err = parse_mutation_reply(&json!({
            "stage": "transport",
            "code": -1,
            "error": "vapi disconnected"
        }))
        .expect_err("transport stage error must not be treated as ok");
        assert_eq!(transport_err.kind, IpcErrorKind::Transport);
        assert_eq!(transport_err.code, "vpp_transport_-1");

        let prepare_err = parse_mutation_reply(&json!({
            "stage": "prepare",
            "error": "invalid rule"
        }))
        .expect_err("prepare stage error must be rejected");
        assert_eq!(prepare_err.kind, IpcErrorKind::InvalidInput);
    }

    #[test]
    fn runtime_paused_follows_control_ipc_contract() {
        let paused = ControlRuntimeStatus {
            platform: sakamoto_control_ipc::Platform::Android,
            state: RuntimeState::Stopped,
            profile: RuntimeProfile::Root,
            generation: 5,
            protection_running: false,
            core_ready: false,
            adapter_available: true,
            health: "paused".into(),
            error_code: None,
            error_message: None,
            policy_active_revision: None,
            policy_effective_rules: None,
            logical_hits: None,
            actual_drops: None,
        };
        assert!(is_runtime_paused(&paused));
        assert_eq!(runtime_state_label(&paused), "paused");

        let stopped = ControlRuntimeStatus {
            health: "stopped".into(),
            ..paused.clone()
        };
        assert!(!is_runtime_paused(&stopped));
        assert_eq!(runtime_state_label(&stopped), "stopped");
    }

    #[test]
    fn action_error_preserves_runtime_and_surfaces_permission_fault() {
        let prev = ControlRuntimeStatus {
            platform: sakamoto_control_ipc::Platform::Android,
            state: RuntimeState::Stopped,
            profile: RuntimeProfile::Vpn,
            generation: 2,
            protection_running: false,
            core_ready: false,
            adapter_available: true,
            health: "stopped".into(),
            error_code: None,
            error_message: None,
            policy_active_revision: None,
            policy_effective_rules: None,
            logical_hits: None,
            actual_drops: None,
        };
        let err = IpcError::from(ClientError::Remote {
            code: "vpn_permission_required".into(),
            message: "Authorize Android VPN before starting".into(),
        });
        assert_eq!(err.kind, IpcErrorKind::PermissionDenied);

        let snap = StatusSnapshot::from_action_error(Some(&prev), err, PlatformMode::Android);
        assert!(snap.connected);
        assert!(snap.runtime.is_some());
        assert_eq!(
            snap.fault.as_ref().map(|f| f.code.as_str()),
            Some("vpn_permission_required")
        );
    }

    #[test]
    fn parse_rules_reply_extracts_both_saved_and_active_dns() {
        let snap = parse_rules_reply(&json!({
            "result": 0,
            "generation": 1,
            "saved_revision": 4,
            "active_revision": 4,
            "configuration": null,
            "dns": { "enabled": true, "address": "1.1.1.1", "port": 5353 },
            "active_dns": { "enabled": false, "address": null, "port": 53 }
        }))
        .expect("rules reply should parse");
        assert_eq!(
            snap.dns,
            Some(DnsUpstreamState {
                enabled: true,
                address: Some("1.1.1.1".into()),
                port: 5353,
            })
        );
        assert_eq!(
            snap.active_dns,
            Some(DnsUpstreamState {
                enabled: false,
                address: None,
                port: 53,
            })
        );
    }
}
