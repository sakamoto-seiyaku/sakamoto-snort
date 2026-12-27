use super::{
    DnsEndpointState, RuleDocumentV2, RULE_CONFIG_COMPILE, RULE_CONFIG_CONFLICT, RULE_CONFIG_CYCLE,
    RULE_CONFIG_DURABILITY_UNCERTAIN, RULE_CONFIG_EXHAUSTED, RULE_CONFIG_INVALID, RULE_CONFIG_IO,
    RULE_CONFIG_LIMIT, RULE_CONFIG_MODE_CONFLICT, RULE_CONFIG_NOT_READY, RULE_CONFIG_OK,
    RULE_CONFIG_PUBLISH, RULE_CONFIG_REFERENCE, RULE_CONFIG_UNSUPPORTED,
};
use serde::de::Error as DeError;
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// Typed VPP rule configuration result/status code (`sakamoto_product_rule_config.h`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum RuleConfigResultCode {
    #[default]
    Ok,
    Invalid,
    Conflict,
    Io,
    Unsupported,
    Compile,
    Publish,
    Exhausted,
    NotReady,
    DurabilityUncertain,
    Reference,
    Cycle,
    Limit,
    ModeConflict,
    Unknown(u32),
}

impl RuleConfigResultCode {
    pub const fn from_raw(raw: u32) -> Self {
        match raw {
            RULE_CONFIG_OK => Self::Ok,
            RULE_CONFIG_INVALID => Self::Invalid,
            RULE_CONFIG_CONFLICT => Self::Conflict,
            RULE_CONFIG_IO => Self::Io,
            RULE_CONFIG_UNSUPPORTED => Self::Unsupported,
            RULE_CONFIG_COMPILE => Self::Compile,
            RULE_CONFIG_PUBLISH => Self::Publish,
            RULE_CONFIG_EXHAUSTED => Self::Exhausted,
            RULE_CONFIG_NOT_READY => Self::NotReady,
            RULE_CONFIG_DURABILITY_UNCERTAIN => Self::DurabilityUncertain,
            RULE_CONFIG_REFERENCE => Self::Reference,
            RULE_CONFIG_CYCLE => Self::Cycle,
            RULE_CONFIG_LIMIT => Self::Limit,
            RULE_CONFIG_MODE_CONFLICT => Self::ModeConflict,
            other => Self::Unknown(other),
        }
    }

    pub const fn raw(self) -> u32 {
        match self {
            Self::Ok => RULE_CONFIG_OK,
            Self::Invalid => RULE_CONFIG_INVALID,
            Self::Conflict => RULE_CONFIG_CONFLICT,
            Self::Io => RULE_CONFIG_IO,
            Self::Unsupported => RULE_CONFIG_UNSUPPORTED,
            Self::Compile => RULE_CONFIG_COMPILE,
            Self::Publish => RULE_CONFIG_PUBLISH,
            Self::Exhausted => RULE_CONFIG_EXHAUSTED,
            Self::NotReady => RULE_CONFIG_NOT_READY,
            Self::DurabilityUncertain => RULE_CONFIG_DURABILITY_UNCERTAIN,
            Self::Reference => RULE_CONFIG_REFERENCE,
            Self::Cycle => RULE_CONFIG_CYCLE,
            Self::Limit => RULE_CONFIG_LIMIT,
            Self::ModeConflict => RULE_CONFIG_MODE_CONFLICT,
            Self::Unknown(other) => other,
        }
    }

    pub const fn is_ok(self) -> bool {
        matches!(self, Self::Ok)
    }

    pub const fn is_conflict(self) -> bool {
        matches!(self, Self::Conflict)
    }

    pub const fn code_name(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Invalid => "INVALID",
            Self::Conflict => "CONFLICT",
            Self::Io => "IO",
            Self::Unsupported => "UNSUPPORTED",
            Self::Compile => "COMPILE",
            Self::Publish => "PUBLISH",
            Self::Exhausted => "EXHAUSTED",
            Self::NotReady => "NOT_READY",
            Self::DurabilityUncertain => "DURABILITY_UNCERTAIN",
            Self::Reference => "REFERENCE",
            Self::Cycle => "CYCLE",
            Self::Limit => "LIMIT",
            Self::ModeConflict => "MODE_CONFLICT",
            Self::Unknown(_) => "UNKNOWN",
        }
    }

    pub const fn describe_zh(self) -> &'static str {
        match self {
            Self::Ok => "成功 (OK)",
            Self::Invalid => "参数或规则语法无效 (INVALID)",
            Self::Conflict => "版本修订冲突 (CONFLICT)：配置已被其他客户端修改，请重新加载后重试",
            Self::Io => "持久化存储 I/O 失败 (IO)",
            Self::Unsupported => "不支持的操作或字段 (UNSUPPORTED)",
            Self::Compile => "规则编译失败 (COMPILE)",
            Self::Publish => "数据面发布失败 (PUBLISH)",
            Self::Exhausted => "规则/版本容量已耗尽 (EXHAUSTED)",
            Self::NotReady => "运行时未就绪 (NOT_READY)",
            Self::DurabilityUncertain => "目录持久化确认不确定 (DURABILITY_UNCERTAIN)",
            Self::Reference => "规则图引用无效 (REFERENCE)",
            Self::Cycle => "规则图存在循环引用 (CYCLE)",
            Self::Limit => "规则图深度或展开规模超限 (LIMIT)",
            Self::ModeConflict => "绑定执行模式冲突 (MODE_CONFLICT)",
            Self::Unknown(_) => "VPP 返回未知错误码",
        }
    }
}

/// Format a human-readable summary of VPP rule configuration status fields.
pub fn describe_vpp_result(
    result: RuleConfigResultCode,
    save_error: RuleConfigResultCode,
    compile_error: RuleConfigResultCode,
    error_index: u32,
) -> String {
    let mut parts = vec![format!(
        "{} [result={}]",
        result.describe_zh(),
        result.raw()
    )];
    if !save_error.is_ok() {
        parts.push(format!(
            "save_error={}({})",
            save_error.raw(),
            save_error.code_name()
        ));
    }
    if !compile_error.is_ok() {
        parts.push(format!(
            "compile_error={}({})",
            compile_error.raw(),
            compile_error.code_name()
        ));
    }
    if error_index != u32::MAX && (!result.is_ok() || !save_error.is_ok() || !compile_error.is_ok())
    {
        parts.push(format!("error_index={error_index}"));
    }
    parts.join(" | ")
}

/// Execution stage of a `rules.export` / `rules.import` reply.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleReplyStage {
    Prepare,
    Transport,
    #[default]
    Vpp,
}

/// Structured error category decoded from a VPP rule IPC reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum RuleOperationErrorKind {
    Prepare,
    Transport,
    RevisionConflict,
    SaveFailed,
    CompileFailed,
    Rejected,
    ExportFailed,
}

/// Structured error extracted from a typed `RulesDocumentReply` or `RulesMutationReply`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleOperationError {
    pub kind: RuleOperationErrorKind,
    pub stage: RuleReplyStage,
    pub result: RuleConfigResultCode,
    pub save_error: RuleConfigResultCode,
    pub compile_error: RuleConfigResultCode,
    pub error_index: u32,
    pub compiler_status: u32,
    pub transport_code: Option<i64>,
    pub message: String,
}

impl RuleOperationError {
    pub const fn is_revision_conflict(&self) -> bool {
        matches!(self.kind, RuleOperationErrorKind::RevisionConflict)
    }

    pub const fn is_compile_failure(&self) -> bool {
        matches!(self.kind, RuleOperationErrorKind::CompileFailed)
    }

    pub const fn is_save_failure(&self) -> bool {
        matches!(self.kind, RuleOperationErrorKind::SaveFailed)
    }
}

impl fmt::Display for RuleOperationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RuleOperationError {}

fn classify_vpp_receipt(
    result_raw: u32,
    save_error_raw: u32,
    compile_error_raw: u32,
    error_index: u32,
    compiler_status: u32,
) -> Result<(), RuleOperationError> {
    let result = RuleConfigResultCode::from_raw(result_raw);
    let save_error = RuleConfigResultCode::from_raw(save_error_raw);
    let compile_error = RuleConfigResultCode::from_raw(compile_error_raw);
    if result.is_ok() && save_error.is_ok() && compile_error.is_ok() {
        return Ok(());
    }
    let kind = if result.is_conflict() || save_error.is_conflict() {
        RuleOperationErrorKind::RevisionConflict
    } else if !save_error.is_ok() {
        RuleOperationErrorKind::SaveFailed
    } else if !compile_error.is_ok() {
        RuleOperationErrorKind::CompileFailed
    } else {
        RuleOperationErrorKind::Rejected
    };
    let primary = if !result.is_ok() {
        result
    } else if !save_error.is_ok() {
        save_error
    } else {
        compile_error
    };
    let message = describe_vpp_result(primary, save_error, compile_error, error_index);
    Err(RuleOperationError {
        kind,
        stage: RuleReplyStage::Vpp,
        result,
        save_error,
        compile_error,
        error_index,
        compiler_status,
        transport_code: None,
        message,
    })
}

/// Strongly typed VPP receipt returned by `rules.export` and `rules.import`
/// when `stage == "vpp"`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RulesVppDocumentReply {
    #[serde(default)]
    pub generation: u64,
    #[serde(default)]
    pub saved_revision: u64,
    #[serde(default)]
    pub active_revision: u64,
    #[serde(default)]
    pub result: u32,
    #[serde(default)]
    pub save_error: u32,
    #[serde(default)]
    pub compile_error: u32,
    #[serde(default = "default_error_index")]
    pub error_index: u32,
    #[serde(default)]
    pub compiler_status: u32,
    #[serde(default)]
    pub active_versions: Vec<String>,
    #[serde(default)]
    pub dns: Option<DnsEndpointState>,
    #[serde(default)]
    pub active_dns: Option<DnsEndpointState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_spec: Option<super::DnsConfigSpec>,
    #[serde(default)]
    pub dns_assoc_enforcement_enabled: bool,
    #[serde(default)]
    pub dns_spec_applied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_spec_digest: Option<String>,
    #[serde(default)]
    pub forward_protection_enabled: bool,
    #[serde(default = "default_true")]
    pub over_budget_fail_closed: bool,
    #[serde(default)]
    pub configuration: Option<RuleDocumentV2>,
    #[serde(default)]
    pub export_error: Option<String>,
}

const fn default_true() -> bool {
    true
}

impl Default for RulesVppDocumentReply {
    fn default() -> Self {
        Self {
            generation: 0,
            saved_revision: 0,
            active_revision: 0,
            result: 0,
            save_error: 0,
            compile_error: 0,
            error_index: 0,
            compiler_status: 0,
            active_versions: Vec::new(),
            dns: None,
            active_dns: None,
            dns_spec: None,
            dns_assoc_enforcement_enabled: false,
            dns_spec_applied: false,
            dns_spec_digest: None,
            forward_protection_enabled: false,
            over_budget_fail_closed: true,
            configuration: None,
            export_error: None,
        }
    }
}

const fn default_error_index() -> u32 {
    u32::MAX
}

impl RulesVppDocumentReply {
    pub const fn result_code(&self) -> RuleConfigResultCode {
        RuleConfigResultCode::from_raw(self.result)
    }

    pub const fn save_error_code(&self) -> RuleConfigResultCode {
        RuleConfigResultCode::from_raw(self.save_error)
    }

    pub const fn compile_error_code(&self) -> RuleConfigResultCode {
        RuleConfigResultCode::from_raw(self.compile_error)
    }

    /// True when VPP succeeded without save/compile errors and active revision caught up to saved.
    pub const fn is_applied(&self) -> bool {
        self.result_code().is_ok()
            && self.save_error_code().is_ok()
            && self.compile_error_code().is_ok()
            && self.saved_revision == self.active_revision
    }

    /// Validate VPP result/save/compile status codes. Does not fail when `export_error`
    /// merely reports that no saved revision exists yet (`saved_revision == 0`).
    pub fn check_vpp_status(&self) -> Result<(), RuleOperationError> {
        classify_vpp_receipt(
            self.result,
            self.save_error,
            self.compile_error,
            self.error_index,
            self.compiler_status,
        )
    }

    /// Validate both VPP status codes and `export_error`.
    pub fn check_export_ok(&self) -> Result<(), RuleOperationError> {
        self.check_vpp_status()?;
        if let Some(err) = self.export_error.as_ref() {
            return Err(RuleOperationError {
                kind: RuleOperationErrorKind::ExportFailed,
                stage: RuleReplyStage::Vpp,
                result: self.result_code(),
                save_error: self.save_error_code(),
                compile_error: self.compile_error_code(),
                error_index: self.error_index,
                compiler_status: self.compiler_status,
                transport_code: None,
                message: err.clone(),
            });
        }
        Ok(())
    }
}

/// Strongly typed reply for `rules.export` and `rules.import`, preserving exact
/// Local Control Endpoint v1 wire JSON (`{"stage": "prepare"|"transport"|"vpp", ...}`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RulesDocumentReply {
    Prepare { error: String },
    Transport { code: i64, error: String },
    Vpp(RulesVppDocumentReply),
}

impl RulesDocumentReply {
    pub const fn stage(&self) -> RuleReplyStage {
        match self {
            Self::Prepare { .. } => RuleReplyStage::Prepare,
            Self::Transport { .. } => RuleReplyStage::Transport,
            Self::Vpp(_) => RuleReplyStage::Vpp,
        }
    }

    pub fn vpp(&self) -> Option<&RulesVppDocumentReply> {
        match self {
            Self::Vpp(vpp) => Some(vpp),
            _ => None,
        }
    }

    /// Validate stage and VPP status codes, returning the typed VPP receipt on success.
    pub fn check_ok(&self) -> Result<&RulesVppDocumentReply, RuleOperationError> {
        match self {
            Self::Prepare { error } => Err(RuleOperationError {
                kind: RuleOperationErrorKind::Prepare,
                stage: RuleReplyStage::Prepare,
                result: RuleConfigResultCode::Invalid,
                save_error: RuleConfigResultCode::Ok,
                compile_error: RuleConfigResultCode::Ok,
                error_index: u32::MAX,
                compiler_status: 0,
                transport_code: None,
                message: error.clone(),
            }),
            Self::Transport { code, error } => Err(RuleOperationError {
                kind: RuleOperationErrorKind::Transport,
                stage: RuleReplyStage::Transport,
                result: RuleConfigResultCode::NotReady,
                save_error: RuleConfigResultCode::Ok,
                compile_error: RuleConfigResultCode::Ok,
                error_index: u32::MAX,
                compiler_status: 0,
                transport_code: Some(*code),
                message: error.clone(),
            }),
            Self::Vpp(vpp) => {
                vpp.check_vpp_status()?;
                Ok(vpp)
            }
        }
    }

    /// CLI rejection predicate matching Local Control Endpoint v1 (`prepare`, `transport`,
    /// non-zero VPP status, or non-null `export_error`).
    pub fn is_rejected(&self) -> bool {
        match self {
            Self::Prepare { .. } | Self::Transport { .. } => true,
            Self::Vpp(vpp) => vpp.check_export_ok().is_err(),
        }
    }
}

impl Serialize for RulesDocumentReply {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Prepare { error } => {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("stage", "prepare")?;
                map.serialize_entry("error", error)?;
                map.end()
            }
            Self::Transport { code, error } => {
                let mut map = serializer.serialize_map(Some(3))?;
                map.serialize_entry("stage", "transport")?;
                map.serialize_entry("code", code)?;
                map.serialize_entry("error", error)?;
                map.end()
            }
            Self::Vpp(vpp) => {
                let len = 16
                    + usize::from(vpp.dns_spec.is_some())
                    + usize::from(vpp.dns_spec_digest.is_some())
                    + usize::from(vpp.dns_assoc_enforcement_enabled)
                    + usize::from(vpp.forward_protection_enabled);
                let mut map = serializer.serialize_map(Some(len))?;
                map.serialize_entry("stage", "vpp")?;
                map.serialize_entry("generation", &vpp.generation)?;
                map.serialize_entry("saved_revision", &vpp.saved_revision)?;
                map.serialize_entry("active_revision", &vpp.active_revision)?;
                map.serialize_entry("result", &vpp.result)?;
                map.serialize_entry("save_error", &vpp.save_error)?;
                map.serialize_entry("compile_error", &vpp.compile_error)?;
                map.serialize_entry("error_index", &vpp.error_index)?;
                map.serialize_entry("compiler_status", &vpp.compiler_status)?;
                map.serialize_entry("active_versions", &vpp.active_versions)?;
                map.serialize_entry("dns", &vpp.dns)?;
                map.serialize_entry("active_dns", &vpp.active_dns)?;
                if let Some(spec) = &vpp.dns_spec {
                    map.serialize_entry("dns_spec", spec)?;
                }
                if vpp.dns_assoc_enforcement_enabled {
                    map.serialize_entry(
                        "dns_assoc_enforcement_enabled",
                        &vpp.dns_assoc_enforcement_enabled,
                    )?;
                }
                map.serialize_entry("dns_spec_applied", &vpp.dns_spec_applied)?;
                if let Some(digest) = &vpp.dns_spec_digest {
                    map.serialize_entry("dns_spec_digest", digest)?;
                }
                if vpp.forward_protection_enabled {
                    map.serialize_entry(
                        "forward_protection_enabled",
                        &vpp.forward_protection_enabled,
                    )?;
                }
                map.serialize_entry("over_budget_fail_closed", &vpp.over_budget_fail_closed)?;
                map.serialize_entry("configuration", &vpp.configuration)?;
                map.serialize_entry("export_error", &vpp.export_error)?;
                map.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for RulesDocumentReply {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut value = serde_json::Value::deserialize(deserializer)?;
        let obj = value
            .as_object_mut()
            .ok_or_else(|| D::Error::custom("expected JSON object for rules document reply"))?;
        let stage = match obj.remove("stage") {
            None | Some(serde_json::Value::Null) => RuleReplyStage::Vpp,
            Some(v) => serde_json::from_value::<RuleReplyStage>(v).map_err(D::Error::custom)?,
        };
        match stage {
            RuleReplyStage::Prepare => {
                let error = obj
                    .get("error")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| D::Error::missing_field("error"))?
                    .to_string();
                Ok(Self::Prepare { error })
            }
            RuleReplyStage::Transport => {
                let code = obj
                    .get("code")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(-1);
                let error = obj
                    .get("error")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| D::Error::missing_field("error"))?
                    .to_string();
                Ok(Self::Transport { code, error })
            }
            RuleReplyStage::Vpp => {
                let vpp = serde_json::from_value::<RulesVppDocumentReply>(value)
                    .map_err(D::Error::custom)?;
                Ok(Self::Vpp(vpp))
            }
        }
    }
}

/// Strongly typed reply for `rules.clear`, `rules.set_dns`, and `rules.set_network_gate`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RulesMutationReply {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<RuleReplyStage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub generation: u64,
    #[serde(default)]
    pub saved_revision: u64,
    #[serde(default)]
    pub active_revision: u64,
    #[serde(default)]
    pub result: u32,
    #[serde(default)]
    pub save_error: u32,
    #[serde(default)]
    pub compile_error: u32,
    #[serde(default = "default_error_index")]
    pub error_index: u32,
    #[serde(default)]
    pub compiler_status: u32,
    #[serde(default)]
    pub saved_rule_count: u32,
    #[serde(default)]
    pub active_rule_count: u32,
    #[serde(default)]
    pub dns: Option<DnsEndpointState>,
    #[serde(default)]
    pub active_dns: Option<DnsEndpointState>,
}

impl RulesMutationReply {
    pub const fn result_code(&self) -> RuleConfigResultCode {
        RuleConfigResultCode::from_raw(self.result)
    }

    pub const fn save_error_code(&self) -> RuleConfigResultCode {
        RuleConfigResultCode::from_raw(self.save_error)
    }

    pub const fn compile_error_code(&self) -> RuleConfigResultCode {
        RuleConfigResultCode::from_raw(self.compile_error)
    }

    pub const fn is_applied(&self) -> bool {
        !matches!(
            self.stage,
            Some(RuleReplyStage::Prepare | RuleReplyStage::Transport)
        ) && self.result_code().is_ok()
            && self.save_error_code().is_ok()
            && self.compile_error_code().is_ok()
            && self.saved_revision == self.active_revision
    }

    pub fn check_ok(&self) -> Result<(), RuleOperationError> {
        match self.stage {
            Some(RuleReplyStage::Prepare) => {
                return Err(RuleOperationError {
                    kind: RuleOperationErrorKind::Prepare,
                    stage: RuleReplyStage::Prepare,
                    result: RuleConfigResultCode::Invalid,
                    save_error: RuleConfigResultCode::Ok,
                    compile_error: RuleConfigResultCode::Ok,
                    error_index: u32::MAX,
                    compiler_status: 0,
                    transport_code: None,
                    message: self
                        .error
                        .clone()
                        .unwrap_or_else(|| "规则预处理失败".to_string()),
                });
            }
            Some(RuleReplyStage::Transport) => {
                return Err(RuleOperationError {
                    kind: RuleOperationErrorKind::Transport,
                    stage: RuleReplyStage::Transport,
                    result: RuleConfigResultCode::NotReady,
                    save_error: RuleConfigResultCode::Ok,
                    compile_error: RuleConfigResultCode::Ok,
                    error_index: u32::MAX,
                    compiler_status: 0,
                    transport_code: Some(self.code.unwrap_or(-1)),
                    message: self
                        .error
                        .clone()
                        .unwrap_or_else(|| "VPP 配置传输失败".to_string()),
                });
            }
            None | Some(RuleReplyStage::Vpp) => {}
        }
        classify_vpp_receipt(
            self.result,
            self.save_error,
            self.compile_error,
            self.error_index,
            self.compiler_status,
        )
    }

    pub fn is_rejected(&self) -> bool {
        self.check_ok().is_err()
    }
}

/// Endpoint-specific reply aliases for `rules.*` IPC methods.
pub type RulesExportReply = RulesDocumentReply;
pub type RulesImportReply = RulesDocumentReply;
pub type RulesClearReply = RulesMutationReply;
pub type RulesSetDnsReply = RulesMutationReply;
pub type RulesSetNetworkGateReply = RulesMutationReply;
pub type RulesSetForwardProtectionReply = RulesMutationReply;
pub type RulesSetOverBudgetFailClosedReply = RulesMutationReply;
