use sakamoto_control_ipc::{ClientError, RuleOperationError, RuleOperationErrorKind};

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
                        format!("后台控制端点不可达: {io}"),
                    ),
                    ErrorKind::PermissionDenied => (
                        IpcErrorKind::PermissionDenied,
                        "socket_permission_denied".to_string(),
                        format!("无权访问控制端点: {io}"),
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

impl From<RuleOperationError> for IpcError {
    fn from(err: RuleOperationError) -> Self {
        let (kind, code) = match err.kind {
            RuleOperationErrorKind::Prepare => {
                (IpcErrorKind::InvalidInput, "prepare_failed".into())
            }
            RuleOperationErrorKind::Transport => (
                IpcErrorKind::Transport,
                format!("vpp_transport_{}", err.transport_code.unwrap_or(-1)),
            ),
            RuleOperationErrorKind::RevisionConflict => {
                (IpcErrorKind::RevisionConflict, "revision_conflict".into())
            }
            RuleOperationErrorKind::SaveFailed
            | RuleOperationErrorKind::CompileFailed
            | RuleOperationErrorKind::Rejected
            | RuleOperationErrorKind::ExportFailed => (
                IpcErrorKind::VppRejected,
                format!("vpp_rule_error_{}", err.result.raw()),
            ),
        };
        Self {
            kind,
            code,
            message: err.message,
            error_index: (err.error_index != u32::MAX).then_some(err.error_index),
        }
    }
}

pub(super) fn join_err(err: impl std::fmt::Display) -> IpcError {
    IpcError {
        kind: IpcErrorKind::Transport,
        code: "worker_join_error".to_string(),
        message: format!("后台 IPC 任务失败: {err}"),
        error_index: None,
    }
}
