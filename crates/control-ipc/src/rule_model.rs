//! Transient `sakamoto-config-v1` rule configuration document model, capacity
//! constants, 16-field Policy Rule parser/formatter, CIDR/domain/DNS validation
//! helpers, and strongly typed Local Control Endpoint rule IPC reply structures.
//!
//! Per ADR-0003, VPP Packet Runtime remains the sole authoritative persistent
//! rule store and compiler. Every type here is transient wire/request/response
//! state owned by the caller for the duration of a control-plane exchange.

use crate::NetworkContext;
use serde::de::Error as DeError;
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Canonical `sakamoto-config-v1` document format tag.
pub const CONFIG_FORMAT_V1: &str = "sakamoto-config-v1";

/// Schema version mirrored from `SAKAMOTO_RULE_CONFIG_SCHEMA`.
pub const RULE_CONFIG_SCHEMA: u32 = 1;

// Authoritative capacity limits mirrored from
// `src/product/include/sakamoto_product_rule_config.h` (verified by host parity guard).
pub const RULE_CONFIG_MAX_RULES: usize = 256;
pub const RULE_CONFIG_MAX_IDENTITIES: usize = 4096;
pub const RULE_CONFIG_MAX_GROUPS: usize = 64;
pub const RULE_CONFIG_MAX_EDGES: usize = 512;
pub const RULE_CONFIG_MAX_BINDINGS: usize = 128;
pub const RULE_CONFIG_MAX_DEPTH: usize = 8;
pub const RULE_CONFIG_MAX_EXPANSION: usize = 4096;

// Domain list capacity limits mirrored from
// `src/product/include/sakamoto_product_domains.h`.
pub const DOMAIN_MAX_LISTS: usize = 64;
pub const DOMAIN_MAX_ENTRIES: usize = 256;
pub const DOMAIN_NAME_BYTES: usize = 256;
pub const DOMAIN_NAME_MAX_LEN: usize = 253;
pub const DOMAIN_MATCH_EXACT: u32 = 0;
pub const DOMAIN_MATCH_DESCENDANTS: u32 = 1;

// DNS capacity limits mirrored from
// `src/product/include/sakamoto_product_rule_config.h`.
pub const DNS_MAX_ENDPOINTS: usize = 8;
pub const DNS_MAX_ROUTES: usize = 8;
pub const DNS_MAX_EXCEPTIONS: usize = 32;
pub const DNS_DEFAULT_PORT: u16 = 53;
pub const DNS_DOT_DEFAULT_PORT: u16 = 853;
pub const DNS_DOH_DEFAULT_PORT: u16 = 443;

// Fixed-width metadata & expression limits mirrored from C structs.
pub const RULE_EXPRESSION_MAX_BYTES: usize = 64;
pub const RULE_METADATA_NAME_BYTES: usize = 64;
pub const RULE_METADATA_SOURCE_BYTES: usize = 128;
pub const MAX_RULE_IMPORT_BYTES: usize = 1024 * 1024;
pub const MAX_RULE_IMPORT_REPLY_BYTES: usize = 1024 * 1024;

// Rule configuration operations mirrored from `SAKAMOTO_RULE_CONFIG_OP_*`.
pub const RULE_CONFIG_OP_QUERY: u32 = 0;
pub const RULE_CONFIG_OP_REPLACE: u32 = 1;
pub const RULE_CONFIG_OP_REPLACE_ALL: u32 = 2;
pub const RULE_CONFIG_OP_NETWORK_DISABLE: u32 = 3;
pub const RULE_CONFIG_OP_DNS_UPSTREAM: u32 = 4;

// Graph target kinds and binding modes mirrored from `sakamoto_product_rule_config.h`.
pub const RULE_CONFIG_KIND_RULE: u32 = 1;
pub const RULE_CONFIG_KIND_GROUP: u32 = 2;
pub const RULE_CONFIG_MODE_ENFORCE: u32 = 0;
pub const RULE_CONFIG_MODE_OBSERVE: u32 = 1;

// VPP result codes mirrored from `SAKAMOTO_RULE_CONFIG_*`.
pub const RULE_CONFIG_OK: u32 = 0;
pub const RULE_CONFIG_INVALID: u32 = 1;
pub const RULE_CONFIG_CONFLICT: u32 = 2;
pub const RULE_CONFIG_IO: u32 = 3;
pub const RULE_CONFIG_UNSUPPORTED: u32 = 4;
pub const RULE_CONFIG_COMPILE: u32 = 5;
pub const RULE_CONFIG_PUBLISH: u32 = 6;
pub const RULE_CONFIG_EXHAUSTED: u32 = 7;
pub const RULE_CONFIG_NOT_READY: u32 = 8;
pub const RULE_CONFIG_DURABILITY_UNCERTAIN: u32 = 9;
pub const RULE_CONFIG_REFERENCE: u32 = 10;
pub const RULE_CONFIG_CYCLE: u32 = 11;
pub const RULE_CONFIG_LIMIT: u32 = 12;
pub const RULE_CONFIG_MODE_CONFLICT: u32 = 13;

// Direct rule field sentinels and canonical constants.
pub const UID_ANY: u32 = u32::MAX;
pub const NETWORK_ANY: u32 = u32::MAX;
pub const IFINDEX_ANY: u32 = u32::MAX;
pub const PROTOCOL_ANY: u32 = 0;
pub const PROTOCOL_ICMP: u32 = 1;
pub const PROTOCOL_TCP: u32 = 6;
pub const PROTOCOL_UDP: u32 = 17;
pub const PROTOCOL_ICMPV6: u32 = 58;
pub const DIRECTION_ANY: u32 = 0;
pub const DIRECTION_INPUT: u32 = 1;
pub const DIRECTION_OUTPUT: u32 = 3;
pub const ACTION_ALLOW: u32 = 1;
pub const ACTION_DROP: u32 = 2;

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
    let mut parts = vec![format!("{} [result={}]", result.describe_zh(), result.raw())];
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

/// Domain list input syntax declared in `sakamoto-config-v1`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum DomainListSyntax {
    #[default]
    #[serde(rename = "native-v1")]
    Native,
    #[serde(rename = "plain-exact-v1")]
    PlainExact,
    #[serde(rename = "adblock-domain-v1")]
    AdblockDomain,
    #[serde(rename = "clash-domain-v1")]
    ClashDomain,
}

impl DomainListSyntax {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native-v1",
            Self::PlainExact => "plain-exact-v1",
            Self::AdblockDomain => "adblock-domain-v1",
            Self::ClashDomain => "clash-domain-v1",
        }
    }
}

impl fmt::Display for DomainListSyntax {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Domain entry match mode (`exact` vs `descendants`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum DomainMatchMode {
    Exact,
    Descendants,
}

impl DomainMatchMode {
    pub const fn raw(self) -> u32 {
        match self {
            Self::Exact => DOMAIN_MATCH_EXACT,
            Self::Descendants => DOMAIN_MATCH_DESCENDANTS,
        }
    }

    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            DOMAIN_MATCH_EXACT => Some(Self::Exact),
            DOMAIN_MATCH_DESCENDANTS => Some(Self::Descendants),
            _ => None,
        }
    }

    pub const fn keyword(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Descendants => "descendants",
        }
    }

    pub fn parse_keyword(token: &str) -> Option<Self> {
        match token {
            "exact" => Some(Self::Exact),
            "descendants" => Some(Self::Descendants),
            _ => None,
        }
    }
}

/// Transient `sakamoto-config-v1` document exchanged with `rules.export` / `rules.import`.
///
/// Per T19, all six top-level fields are required and unknown fields are rejected.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDocument {
    pub format: String,
    pub rules: Vec<RuleEntry>,
    pub groups: Vec<u32>,
    pub edges: Vec<[u32; 3]>,
    pub bindings: Vec<[u32; 5]>,
    pub lists: Vec<DomainList>,
}

impl Default for RuleDocument {
    fn default() -> Self {
        Self::empty()
    }
}

impl RuleDocument {
    pub fn empty() -> Self {
        Self {
            format: CONFIG_FORMAT_V1.to_string(),
            rules: Vec::new(),
            groups: Vec::new(),
            edges: Vec::new(),
            bindings: Vec::new(),
            lists: Vec::new(),
        }
    }

    pub fn total_domain_entries(&self) -> usize {
        self.lists.iter().map(|list| list.entries.len()).sum()
    }

    /// Parse and validate a `sakamoto-config-v1` JSON document with bounded size.
    pub fn parse_json(text: &str) -> Result<Self, RuleValidationError> {
        if text.len() > MAX_RULE_IMPORT_BYTES {
            return Err(RuleValidationError::new("input exceeds 1 MiB", None));
        }
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(RuleValidationError::new("JSON 内容为空", None));
        }
        let doc: Self = serde_json::from_str(trimmed)
            .map_err(|e| RuleValidationError::new(format!("JSON 解析失败: {e}"), None))?;
        doc.validate()?;
        Ok(doc)
    }

    /// Validate format tag, authoritative VPP capacity bounds, metadata fields,
    /// 16-field rule definitions, and declared domain list entry syntax.
    pub fn validate(&self) -> Result<(), RuleValidationError> {
        if self.format != CONFIG_FORMAT_V1 {
            return Err(RuleValidationError::new(
                format!(
                    "不支持的配置格式 '{}'，仅支持 '{}'",
                    self.format, CONFIG_FORMAT_V1
                ),
                None,
            ));
        }
        if self.rules.len() > RULE_CONFIG_MAX_RULES {
            return Err(RuleValidationError::new(
                format!(
                    "规则数 {} 超过上限 {RULE_CONFIG_MAX_RULES}",
                    self.rules.len()
                ),
                Some(RULE_CONFIG_MAX_RULES),
            ));
        }
        if self.groups.len() > RULE_CONFIG_MAX_GROUPS
            || self.edges.len() > RULE_CONFIG_MAX_EDGES
            || self.bindings.len() > RULE_CONFIG_MAX_BINDINGS
            || self.lists.len() > DOMAIN_MAX_LISTS
        {
            return Err(RuleValidationError::new(
                "分组/边/绑定/域名列表数量超过 VPP 上限",
                None,
            ));
        }
        let total_entries = self.total_domain_entries();
        if total_entries > DOMAIN_MAX_ENTRIES {
            return Err(RuleValidationError::new(
                format!("域名条目总数 {total_entries} 超过上限 {DOMAIN_MAX_ENTRIES}"),
                None,
            ));
        }
        for (idx, rule) in self.rules.iter().enumerate() {
            if let Err(err) = validate_metadata_field(&rule.name, &rule.source) {
                return Err(RuleValidationError::new(
                    format!("第 #{idx} 条规则元数据无效: {err}"),
                    Some(idx),
                ));
            }
            if let Err(err) = DirectRuleFields::parse(&rule.definition) {
                return Err(RuleValidationError::new(
                    format!("第 #{idx} 条规则定义无效: {err}"),
                    Some(idx),
                ));
            }
        }
        for (list_idx, list) in self.lists.iter().enumerate() {
            if let Err(err) = validate_metadata_field(&list.name, &list.source) {
                return Err(RuleValidationError::new(
                    format!("第 #{list_idx} 个域名列表元数据无效: {err}"),
                    None,
                ));
            }
            for (entry_idx, entry) in list.entries.iter().enumerate() {
                let (_, raw_name) = parse_domain_list_entry(list.syntax, entry).map_err(|err| {
                    RuleValidationError::new(
                        format!("list[{list_idx}].entry[{entry_idx}]: {err}"),
                        None,
                    )
                })?;
                if raw_name.is_empty()
                    || raw_name.chars().any(char::is_whitespace)
                    || raw_name.chars().any(char::is_control)
                {
                    return Err(RuleValidationError::new(
                        format!("list[{list_idx}].entry[{entry_idx}]: invalid domain name"),
                        None,
                    ));
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleEntry {
    pub name: String,
    pub source: String,
    pub definition: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainList {
    pub name: String,
    pub source: String,
    pub syntax: DomainListSyntax,
    pub entries: Vec<String>,
}

/// Validation failure returned when parsing or checking a `RuleDocument`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleValidationError {
    pub message: String,
    pub error_index: Option<usize>,
}

impl RuleValidationError {
    pub fn new(message: impl Into<String>, error_index: Option<usize>) -> Self {
        Self {
            message: message.into(),
            error_index,
        }
    }
}

impl fmt::Display for RuleValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.error_index {
            Some(idx) => write!(f, "{} (error_index={idx})", self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for RuleValidationError {}

/// Validate fixed-width VPP source metadata (`name <= 63` UTF-8 bytes,
/// `source <= 127` UTF-8 bytes, no control characters).
pub fn validate_metadata_field(name: &str, source: &str) -> Result<(), &'static str> {
    if name.len() >= RULE_METADATA_NAME_BYTES
        || source.len() >= RULE_METADATA_SOURCE_BYTES
        || name.chars().chain(source.chars()).any(char::is_control)
    {
        return Err(
            "metadata must be UTF-8 without controls, name <=63 bytes and source <=127 bytes",
        );
    }
    Ok(())
}

/// Parse one entry of a declared `DomainListSyntax` into `(mode, raw_domain)`.
/// Does not perform IDNA Punycode conversion; callers handling Unicode hostnames
/// normalize the returned `raw_domain` through strict UTS #46 IDNA, while pure
/// ASCII callers validate via [`validate_ascii_domain`].
pub fn parse_domain_list_entry(
    syntax: DomainListSyntax,
    entry: &str,
) -> Result<(DomainMatchMode, &str), &'static str> {
    match syntax {
        DomainListSyntax::Native => match entry.split_once(' ') {
            Some(("exact", name)) => Ok((DomainMatchMode::Exact, name)),
            Some(("descendants", name)) => Ok((DomainMatchMode::Descendants, name)),
            _ => Err("expected exact or descendants followed by one name"),
        },
        DomainListSyntax::PlainExact => Ok((DomainMatchMode::Exact, entry)),
        DomainListSyntax::AdblockDomain => entry
            .strip_prefix("||")
            .and_then(|s| s.strip_suffix('^'))
            .map(|name| (DomainMatchMode::Descendants, name))
            .ok_or("only a domain-anchored ||name^ entry is supported"),
        DomainListSyntax::ClashDomain => match entry.split_once(',') {
            Some(("DOMAIN", name)) => Ok((DomainMatchMode::Exact, name)),
            Some(("DOMAIN-SUFFIX", name)) => Ok((DomainMatchMode::Descendants, name)),
            _ => Err("only DOMAIN,name or DOMAIN-SUFFIX,name is supported"),
        },
    }
}

/// Validate and normalize an ASCII DNS domain name (A-labels / LDH hostname).
/// Strips at most one trailing dot, lowercases ASCII, enforces 1..=253 total
/// bytes and 1..=63 bytes per label with `[a-z0-9-]` and no leading/trailing `-`.
pub fn validate_ascii_domain(raw: &str) -> Result<String, &'static str> {
    let stripped = raw.strip_suffix('.').unwrap_or(raw);
    if stripped.is_empty()
        || stripped.ends_with('.')
        || stripped.len() > DOMAIN_NAME_MAX_LEN
        || !stripped.is_ascii()
    {
        return Err("invalid ASCII domain name");
    }
    for label in stripped.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("invalid ASCII domain label");
        }
    }
    Ok(stripped.to_ascii_lowercase())
}

/// Validate a DNS hostname (requires at least one valid ASCII label, optional single
/// trailing dot stripped; rejects numeric IP literals unless parsed separately).
pub fn validate_dns_name(raw: &str) -> Result<String, &'static str> {
    validate_ascii_domain(raw)
}

/// Address family encoded in VPP direct-rule and DNS structs.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum IpFamily {
    #[default]
    Any,
    V4,
    V6,
}

impl IpFamily {
    pub const fn raw(self) -> u32 {
        match self {
            Self::Any => 0,
            Self::V4 => 4,
            Self::V6 => 6,
        }
    }

    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Any),
            4 => Some(Self::V4),
            6 => Some(Self::V6),
            _ => None,
        }
    }
}

/// Strictly parse canonical dotted-quad IPv4 (`a.b.c.d`, no shorthand `127.1`,
/// no octal/leading zeros `0127.0.0.1`, no hostnames).
pub fn parse_strict_ipv4(input: &str) -> Result<Ipv4Addr, &'static str> {
    Ipv4Addr::from_str(input).map_err(|_| "invalid IPv4 address")
}

/// Strictly parse numeric IPv6, preserving IPv6 address family even for
/// IPv4-mapped addresses (`::ffff:192.0.2.1` or `::ffff:c000:202`).
pub fn parse_strict_ipv6(input: &str) -> Result<Ipv6Addr, &'static str> {
    Ipv6Addr::from_str(input).map_err(|_| "invalid IPv6 address")
}

/// Strictly parse a numeric IPv4 or IPv6 literal, returning `(IpFamily, [u8; 16])`.
pub fn parse_strict_ip_bytes(input: &str) -> Result<(IpFamily, [u8; 16]), &'static str> {
    let mut bytes = [0u8; 16];
    if let Ok(v4) = parse_strict_ipv4(input) {
        bytes[..4].copy_from_slice(&v4.octets());
        return Ok((IpFamily::V4, bytes));
    }
    if let Ok(v6) = parse_strict_ipv6(input) {
        bytes = v6.octets();
        return Ok((IpFamily::V6, bytes));
    }
    Err("invalid numeric address")
}

/// Parsed CIDR token (`*`, `a.b.c.d/p`, or `ipv6/p`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct IpCidr {
    pub family: IpFamily,
    pub address: [u8; 16],
    pub prefix: u32,
}

impl IpCidr {
    pub const ANY: Self = Self {
        family: IpFamily::Any,
        address: [0; 16],
        prefix: 0,
    };

    /// Parse CIDR token without prefix range clamping (for VPP pass-through wire tests).
    pub fn parse_raw(token: &str) -> Result<Self, &'static str> {
        if token == "*" {
            return Ok(Self::ANY);
        }
        let (ip_str, prefix_str) = token.split_once('/').ok_or("CIDR required")?;
        let (family, address) = parse_strict_ip_bytes(ip_str)?;
        let prefix = prefix_str.parse::<u32>().map_err(|_| "invalid prefix")?;
        Ok(Self {
            family,
            address,
            prefix,
        })
    }

    /// Strictly parse CIDR token and verify prefix bounds (`0..=32` for IPv4, `0..=128` for IPv6).
    pub fn parse(token: &str) -> Result<Self, String> {
        let cidr = Self::parse_raw(token).map_err(|e| format!("CIDR '{token}': {e}"))?;
        match cidr.family {
            IpFamily::Any if cidr.prefix == 0 => Ok(cidr),
            IpFamily::V4 if cidr.prefix <= 32 => Ok(cidr),
            IpFamily::V6 if cidr.prefix <= 128 => Ok(cidr),
            _ => Err(format!("CIDR '{token}' 前缀超出范围")),
        }
    }

    /// Reconstruct from VPP binary representation and validate canonical tail bytes.
    pub fn from_binary(family: u32, address: [u8; 16], prefix: u32) -> Result<Self, &'static str> {
        match IpFamily::from_raw(family) {
            Some(IpFamily::Any) if prefix == 0 && address == [0; 16] => Ok(Self::ANY),
            Some(IpFamily::V4) if prefix <= 32 && address[4..] == [0; 12] => Ok(Self {
                family: IpFamily::V4,
                address,
                prefix,
            }),
            Some(IpFamily::V6) if prefix <= 128 => Ok(Self {
                family: IpFamily::V6,
                address,
                prefix,
            }),
            _ => Err("invalid saved address family/prefix"),
        }
    }

    /// Format back into canonical CIDR text (`*`, `a.b.c.d/p`, or `<ipv6>/p`).
    pub fn format(&self) -> Result<String, &'static str> {
        match self.family {
            IpFamily::Any if self.prefix == 0 && self.address == [0; 16] => Ok("*".into()),
            IpFamily::V4 if self.prefix <= 32 && self.address[4..] == [0; 12] => Ok(format!(
                "{}/{}",
                Ipv4Addr::new(
                    self.address[0],
                    self.address[1],
                    self.address[2],
                    self.address[3],
                ),
                self.prefix
            )),
            IpFamily::V6 if self.prefix <= 128 => {
                Ok(format!("{}/{}", Ipv6Addr::from(self.address), self.prefix))
            }
            _ => Err("invalid saved address family/prefix"),
        }
    }
}

/// Validate a CIDR token and return its family (`IpFamily::Any`, `V4`, or `V6`).
pub fn validate_cidr_token(token: &str) -> Result<IpFamily, String> {
    IpCidr::parse(token).map(|c| c.family)
}

/// Normalize a user-supplied destination IP or CIDR into a VPP-valid `(src_cidr, dst_cidr)` pair
/// whose address families always match.
pub fn normalize_dst_cidr_pair(raw: &str) -> Result<(String, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return Ok(("*".to_string(), "*".to_string()));
    }
    if let Some((ip_str, prefix_str)) = trimmed.split_once('/') {
        let (family, bytes) = parse_strict_ip_bytes(ip_str)
            .map_err(|_| format!("无效目标 IP/CIDR: '{trimmed}'"))?;
        let prefix: u32 = prefix_str
            .parse()
            .map_err(|_| format!("无效 CIDR 前缀: '{trimmed}'"))?;
        match family {
            IpFamily::V4 if prefix <= 32 => {
                let v4 = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
                Ok(("0.0.0.0/0".to_string(), format!("{v4}/{prefix}")))
            }
            IpFamily::V6 if prefix <= 128 => {
                let v6 = Ipv6Addr::from(bytes);
                Ok(("::/0".to_string(), format!("{v6}/{prefix}")))
            }
            _ => Err(format!("CIDR 前缀超范围: '{trimmed}'")),
        }
    } else {
        let (family, bytes) = parse_strict_ip_bytes(trimmed)
            .map_err(|_| format!("无效目标 IP 地址: '{trimmed}'"))?;
        match family {
            IpFamily::V4 => {
                let v4 = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
                Ok(("0.0.0.0/0".to_string(), format!("{v4}/32")))
            }
            IpFamily::V6 => {
                let v6 = Ipv6Addr::from(bytes);
                Ok(("::/0".to_string(), format!("{v6}/128")))
            }
            IpFamily::Any => unreachable!(),
        }
    }
}

/// Parse a user-facing port specification (`*`, `443`, or `80-443`) into `(first, last)`.
pub fn parse_port_spec(raw: &str) -> Result<(u32, u32), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return Ok((0, 65535));
    }
    if let Some((a, b)) = trimmed.split_once('-') {
        let first: u32 = a.trim().parse().map_err(|_| "起始端口无效".to_string())?;
        let last: u32 = b.trim().parse().map_err(|_| "结束端口无效".to_string())?;
        if first > last || last > 65535 {
            return Err("端口范围必须在 0..65535 且起始 <= 结束".into());
        }
        Ok((first, last))
    } else {
        let port: u32 = trimmed
            .parse()
            .map_err(|_| "端口必须为 0..65535 整数或 A-B 范围".to_string())?;
        if port > 65535 {
            return Err("端口不能超过 65535".into());
        }
        Ok((port, port))
    }
}

/// Decode a static expression hex string (`1..=64` bytes, even-length ASCII hex).
pub fn parse_hex_expression(hex: &str) -> Result<Vec<u8>, &'static str> {
    if hex.is_empty()
        || hex.len() > RULE_EXPRESSION_MAX_BYTES * 2
        || hex.len() % 2 != 0
        || !hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("expression must be 1..64 hex bytes");
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for i in 0..(hex.len() / 2) {
        let byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| "invalid expression hex")?;
        out.push(byte);
    }
    Ok(out)
}

/// Encode static expression bytecode (`0..=64` bytes) into lowercase hex.
pub fn format_hex_expression(bytes: &[u8]) -> Result<Option<String>, &'static str> {
    if bytes.len() > RULE_EXPRESSION_MAX_BYTES {
        return Err("expression exceeds 64 bytes");
    }
    if bytes.is_empty() {
        return Ok(None);
    }
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(Some(out))
}

/// Parsed fields of a VPP 16-field (+ optional 17th hex expression) direct rule string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectRuleFields {
    pub version: u64,
    pub base_version: u64,
    pub uid: u32,
    pub network_context: u32,
    pub ifindex: u32,
    pub priority: u32,
    pub order: u32,
    pub protocol: u32,
    pub direction: u32,
    pub action: u32,
    pub src_cidr: String,
    pub dst_cidr: String,
    pub sport_first: u32,
    pub sport_last: u32,
    pub dport_first: u32,
    pub dport_last: u32,
    pub expression_hex: Option<String>,
}

/// Parsed binary wire view produced from [`DirectRuleFields`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectRuleBinary {
    pub version: u64,
    pub base_version: u64,
    pub uid: u32,
    pub network_context: u32,
    pub ifindex: u32,
    pub priority: u32,
    pub order: u32,
    pub protocol: u32,
    pub direction: u32,
    pub action: u32,
    pub family: IpFamily,
    pub src: IpCidr,
    pub dst: IpCidr,
    pub sport_first: u32,
    pub sport_last: u32,
    pub dport_first: u32,
    pub dport_last: u32,
    pub expression: [u8; RULE_EXPRESSION_MAX_BYTES],
    pub expression_length: u32,
}

impl DirectRuleFields {
    /// Parse a 16-field (+ optional hex expression) direct rule string without
    /// semantic range clamping on protocol/direction/action/prefix/ports, suitable
    /// for pass-through wire adapters where VPP owns authoritative rejection.
    pub fn parse_raw(definition: &str) -> Result<Self, &'static str> {
        let fields: Vec<&str> = definition.split_whitespace().collect();
        if fields.len() != 16 && fields.len() != 17 {
            return Err("expected 16 fields and optional expression hex");
        }
        let u32_f = |i: usize| {
            fields[i]
                .parse::<u32>()
                .map_err(|_| "invalid unsigned field")
        };
        let src = IpCidr::parse_raw(fields[10])?;
        let dst = IpCidr::parse_raw(fields[11])?;
        if src.family != dst.family {
            return Err("CIDR families differ");
        }
        let expression_hex = if fields.len() == 17 {
            let bytes = parse_hex_expression(fields[16])?;
            format_hex_expression(&bytes)?
        } else {
            None
        };
        Ok(Self {
            version: fields[0].parse().map_err(|_| "invalid version")?,
            base_version: fields[1].parse().map_err(|_| "invalid base version")?,
            uid: u32_f(2)?,
            network_context: u32_f(3)?,
            ifindex: u32_f(4)?,
            priority: u32_f(5)?,
            order: u32_f(6)?,
            protocol: u32_f(7)?,
            direction: u32_f(8)?,
            action: u32_f(9)?,
            src_cidr: fields[10].to_string(),
            dst_cidr: fields[11].to_string(),
            sport_first: u32_f(12)?,
            sport_last: u32_f(13)?,
            dport_first: u32_f(14)?,
            dport_last: u32_f(15)?,
            expression_hex,
        })
    }

    /// Strictly parse and semantically validate all 16 fields + optional expression.
    pub fn parse(definition: &str) -> Result<Self, String> {
        let parsed = Self::parse_raw(definition).map_err(str::to_string)?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Validate semantic field bounds (CIDR prefixes, protocol, direction, action, ports, hex).
    pub fn validate(&self) -> Result<(), String> {
        let src = IpCidr::parse(&self.src_cidr)?;
        let dst = IpCidr::parse(&self.dst_cidr)?;
        if src.family != dst.family {
            return Err(
                "源 CIDR 与目标 CIDR 地址族必须一致（IPv4 需配 0.0.0.0/0，IPv6 需配 ::/0）".into(),
            );
        }
        if self.protocol > 255 {
            return Err("protocol 必须 <= 255".into());
        }
        if !matches!(
            self.direction,
            DIRECTION_ANY | DIRECTION_INPUT | DIRECTION_OUTPUT
        ) {
            return Err("direction 仅支持 0(全部)/1(入站)/3(出站)".into());
        }
        if !matches!(self.action, ACTION_ALLOW | ACTION_DROP) {
            return Err("action 仅支持 1(ALLOW)/2(DROP)".into());
        }
        if self.sport_first > self.sport_last || self.sport_last > 65535 {
            return Err("源端口范围无效".into());
        }
        if self.dport_first > self.dport_last || self.dport_last > 65535 {
            return Err("目标端口范围无效".into());
        }
        if let Some(hex) = self.expression_hex.as_deref() {
            parse_hex_expression(hex).map_err(|_| "表达式必须为 1..64 字节十六进制串")?;
        }
        Ok(())
    }

    /// Convert parsed fields into their fixed-width binary representation.
    pub fn to_binary(&self) -> Result<DirectRuleBinary, &'static str> {
        let src = IpCidr::parse_raw(&self.src_cidr)?;
        let dst = IpCidr::parse_raw(&self.dst_cidr)?;
        if src.family != dst.family {
            return Err("CIDR families differ");
        }
        let mut expression = [0u8; RULE_EXPRESSION_MAX_BYTES];
        let mut expression_length = 0u32;
        if let Some(hex) = self.expression_hex.as_deref() {
            let bytes = parse_hex_expression(hex)?;
            expression[..bytes.len()].copy_from_slice(&bytes);
            expression_length = bytes.len() as u32;
        }
        Ok(DirectRuleBinary {
            version: self.version,
            base_version: self.base_version,
            uid: self.uid,
            network_context: self.network_context,
            ifindex: self.ifindex,
            priority: self.priority,
            order: self.order,
            protocol: self.protocol,
            direction: self.direction,
            action: self.action,
            family: src.family,
            src,
            dst,
            sport_first: self.sport_first,
            sport_last: self.sport_last,
            dport_first: self.dport_first,
            dport_last: self.dport_last,
            expression,
            expression_length,
        })
    }

    /// Reconstruct canonical 16-field text fields from binary VPP rule fields.
    pub fn from_binary(binary: &DirectRuleBinary) -> Result<Self, &'static str> {
        if binary.expression_length as usize > RULE_EXPRESSION_MAX_BYTES {
            return Err("invalid saved rule fields");
        }
        let src_cidr = binary.src.format()?;
        let dst_cidr = binary.dst.format()?;
        let expression_hex =
            format_hex_expression(&binary.expression[..binary.expression_length as usize])?;
        Ok(Self {
            version: binary.version,
            base_version: binary.base_version,
            uid: binary.uid,
            network_context: binary.network_context,
            ifindex: binary.ifindex,
            priority: binary.priority,
            order: binary.order,
            protocol: binary.protocol,
            direction: binary.direction,
            action: binary.action,
            src_cidr,
            dst_cidr,
            sport_first: binary.sport_first,
            sport_last: binary.sport_last,
            dport_first: binary.dport_first,
            dport_last: binary.dport_last,
            expression_hex,
        })
    }

    /// Build the canonical direct rule representing a per-UID network gate.
    pub fn network_gate(
        uid: u32,
        network_context: NetworkContext,
        blocked: bool,
    ) -> Result<Self, &'static str> {
        if uid == UID_ANY {
            return Err("network gate requires an application UID");
        }
        Ok(Self {
            version: 0,
            base_version: 0,
            uid,
            network_context: network_context.platform_id(),
            ifindex: IFINDEX_ANY,
            priority: 0,
            order: 0,
            protocol: PROTOCOL_ANY,
            direction: DIRECTION_ANY,
            action: if blocked { ACTION_DROP } else { ACTION_ALLOW },
            src_cidr: "*".to_string(),
            dst_cidr: "*".to_string(),
            sport_first: 0,
            sport_last: 65535,
            dport_first: 0,
            dport_last: 65535,
            expression_hex: None,
        })
    }

    /// Check whether this rule matches the canonical network-gate block shape for `(uid, ctx)`.
    pub fn is_blocking_network_gate(&self, uid: u32, network_context: NetworkContext) -> bool {
        self.blocking_network_gate() == Some((uid, network_context))
    }

    /// If this rule matches the canonical app-level blocking Network Gate shape,
    /// return `(uid, network_context)`.
    pub fn blocking_network_gate(&self) -> Option<(u32, NetworkContext)> {
        if self.uid == UID_ANY
            || self.ifindex != IFINDEX_ANY
            || self.protocol != PROTOCOL_ANY
            || self.direction != DIRECTION_ANY
            || self.action != ACTION_DROP
            || self.src_cidr != "*"
            || self.dst_cidr != "*"
            || self.sport_first != 0
            || self.sport_last != 65535
            || self.dport_first != 0
            || self.dport_last != 65535
            || self.expression_hex.is_some()
        {
            return None;
        }
        let ctx = if self.network_context == NetworkContext::Wifi.platform_id() {
            NetworkContext::Wifi
        } else if self.network_context == NetworkContext::Mobile.platform_id() {
            NetworkContext::Mobile
        } else if self.network_context == NetworkContext::Vpn.platform_id() {
            NetworkContext::Vpn
        } else {
            return None;
        };
        Some((self.uid, ctx))
    }

    pub fn format(&self) -> String {
        let mut out = format!(
            "{} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {}",
            self.version,
            self.base_version,
            self.uid,
            self.network_context,
            self.ifindex,
            self.priority,
            self.order,
            self.protocol,
            self.direction,
            self.action,
            self.src_cidr,
            self.dst_cidr,
            self.sport_first,
            self.sport_last,
            self.dport_first,
            self.dport_last
        );
        if let Some(hex) = self.expression_hex.as_deref().filter(|s| !s.is_empty()) {
            out.push(' ');
            out.push_str(hex);
        }
        out
    }

    pub const fn action_label(&self) -> &'static str {
        match self.action {
            ACTION_ALLOW => "ALLOW",
            ACTION_DROP => "DROP",
            _ => "UNKNOWN",
        }
    }

    pub const fn protocol_label(&self) -> &'static str {
        match self.protocol {
            PROTOCOL_ANY => "ANY",
            PROTOCOL_TCP => "TCP",
            PROTOCOL_UDP => "UDP",
            PROTOCOL_ICMP => "ICMP",
            PROTOCOL_ICMPV6 => "ICMPv6",
            _ => "OTHER",
        }
    }

    pub const fn direction_label(&self) -> &'static str {
        match self.direction {
            DIRECTION_ANY => "双向",
            DIRECTION_INPUT => "入站",
            DIRECTION_OUTPUT => "出站",
            _ => "未知",
        }
    }

    pub const fn network_label(&self) -> &'static str {
        match self.network_context {
            NETWORK_ANY => "全部网络",
            1 => "Wi-Fi",
            2 => "移动数据",
            4 => "VPN",
            _ => "指定网络",
        }
    }

    pub fn summary(&self) -> String {
        let uid = if self.uid == UID_ANY {
            "全部UID".to_string()
        } else {
            format!("UID {}", self.uid)
        };
        let port = if self.dport_first == 0 && self.dport_last == 65535 {
            "*".to_string()
        } else if self.dport_first == self.dport_last {
            self.dport_first.to_string()
        } else {
            format!("{}-{}", self.dport_first, self.dport_last)
        };
        let domain_hint = self
            .domain_list_index()
            .map(|idx| format!(" [域名列表#{idx}]"))
            .unwrap_or_default();
        format!(
            "{} | {} | {} | {} | {} -> {}:{} (prio {}){}",
            self.action_label(),
            uid,
            self.network_label(),
            self.protocol_label(),
            self.direction_label(),
            self.dst_cidr,
            port,
            self.priority,
            domain_hint
        )
    }

    /// If the expression is a single `PRODUCT_EXPRESSION_DOMAIN_LIST` (`0x11 <idx>`), return `Some(idx)`.
    pub fn domain_list_index(&self) -> Option<usize> {
        let hex = self.expression_hex.as_deref()?;
        if hex.len() == 4
            && hex.starts_with("11")
            && hex.as_bytes()[2..4].iter().all(u8::is_ascii_hexdigit)
        {
            u8::from_str_radix(&hex[2..4], 16).ok().map(usize::from)
        } else {
            None
        }
    }
}

/// DNS upstream transport kinds mirrored from VPP DNS resolution program.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsTransport {
    Udp,
    Tcp,
    Dot,
    Doh,
}

impl DnsTransport {
    pub const fn wire_id(self) -> u32 {
        match self {
            Self::Udp => 1,
            Self::Tcp => 2,
            Self::Dot => 3,
            Self::Doh => 4,
        }
    }

    pub const fn default_port(self) -> u16 {
        match self {
            Self::Udp | Self::Tcp => DNS_DEFAULT_PORT,
            Self::Dot => DNS_DOT_DEFAULT_PORT,
            Self::Doh => DNS_DOH_DEFAULT_PORT,
        }
    }

    pub fn parse_token(token: &str) -> Option<Self> {
        match token {
            "udp" => Some(Self::Udp),
            "tcp" => Some(Self::Tcp),
            "dot" => Some(Self::Dot),
            "doh" => Some(Self::Doh),
            _ => None,
        }
    }
}

/// Parsed DNS upstream endpoint specification (UDP / TCP / DoT / DoH).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsEndpointSpec {
    pub transport: DnsTransport,
    pub family: IpFamily,
    pub port: u16,
    pub address: [u8; 16],
    /// Wire identity payload (for DoH: `<host>\0<path>`, <= 255 bytes).
    pub identity: Vec<u8>,
}

/// Parsed DNS route candidate ordering (`1..=DNS_MAX_ENDPOINTS`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsRouteSpec {
    pub candidates: Vec<u32>,
}

/// Parsed DNS domain routing exception (`match_mode`, `target`, `route`, `name`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsExceptionSpec {
    pub mode: DomainMatchMode,
    pub target: u32,
    pub route: u32,
    pub name: String,
}

/// Parsed DNS upstream/routing specification (`off`, simple `udp <ip> [port]`,
/// or multi-upstream `upstream`/`route`/`exception` program).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DnsConfigSpec {
    Off,
    SimpleUdp {
        family: IpFamily,
        address: [u8; 16],
        port: u16,
    },
    Program {
        endpoints: Vec<DnsEndpointSpec>,
        routes: Vec<DnsRouteSpec>,
        exceptions: Vec<DnsExceptionSpec>,
    },
}

/// Validate simple `rules.set_dns` IPC parameters (`off` or enabled IPv4/IPv6 + port 1..=65535).
pub fn validate_dns_upstream_params(
    enabled: bool,
    address: Option<&str>,
    port: Option<u32>,
) -> Result<DnsEndpointState, &'static str> {
    if !enabled {
        if address.is_some() || port.is_some() {
            return Err("disabled DNS takes no address or port");
        }
        return Ok(DnsEndpointState {
            enabled: false,
            address: None,
            port: 0,
        });
    }
    let ip: IpAddr = address
        .and_then(|input| input.parse().ok())
        .ok_or("enabled DNS requires an IPv4 or IPv6 address")?;
    let port = port.unwrap_or(u32::from(DNS_DEFAULT_PORT));
    if !(1..=65535).contains(&port) {
        return Err("DNS port must be between 1 and 65535");
    }
    Ok(DnsEndpointState {
        enabled: true,
        address: Some(ip.to_string()),
        port: port as u16,
    })
}

fn parse_nonzero_port(token: &str) -> Result<u16, &'static str> {
    let parsed: u32 = token.parse().map_err(|_| "invalid DNS port")?;
    if !(1..=65535).contains(&parsed) {
        return Err("DNS port must be between 1 and 65535");
    }
    Ok(parsed as u16)
}

/// Parse and validate a DoH `https://` URI with optional bootstrap IP, matching
/// VPP's DoH endpoint contract (rejects non-HTTPS, userinfo, fragments, port 0/65536,
/// empty/invalid hosts, bad bootstrap IPs, and oversized `<host>\0<path>` identities).
pub fn parse_doh_endpoint(
    uri: &str,
    bootstrap: Option<&str>,
) -> Result<DnsEndpointSpec, &'static str> {
    let rest = uri
        .strip_prefix("https://")
        .ok_or("DoH URI must start with https://")?;
    if rest.contains('#') || rest.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("DoH URI contains forbidden fragment or control/whitespace");
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("DoH URI authority must be non-empty without userinfo");
    }
    let (host, port, literal_ip): (String, u16, Option<(IpFamily, [u8; 16])>) =
        if let Some(after_bracket) = authority.strip_prefix('[') {
            let close = after_bracket
                .find(']')
                .ok_or("unterminated IPv6 literal in DoH URI")?;
            let ip_text = &after_bracket[..close];
            let tail = &after_bracket[close + 1..];
            let v6 = parse_strict_ipv6(ip_text)?;
            let port = if tail.is_empty() {
                DNS_DOH_DEFAULT_PORT
            } else if let Some(port_text) = tail.strip_prefix(':') {
                parse_nonzero_port(port_text)?
            } else {
                return Err("invalid trailing characters after IPv6 authority");
            };
            (
                v6.to_string(),
                port,
                Some((IpFamily::V6, v6.octets())),
            )
        } else {
            let (host_raw, port) = match authority.rsplit_once(':') {
                Some((h, p)) => (h, parse_nonzero_port(p)?),
                None => (authority, DNS_DOH_DEFAULT_PORT),
            };
            if host_raw.is_empty() {
                return Err("empty DoH host");
            }
            if let Ok(v4) = parse_strict_ipv4(host_raw) {
                let mut bytes = [0u8; 16];
                bytes[..4].copy_from_slice(&v4.octets());
                (v4.to_string(), port, Some((IpFamily::V4, bytes)))
            } else {
                let normalized = validate_dns_name(host_raw)?;
                (normalized, port, None)
            }
        };

    let (family, address) = match bootstrap {
        None | Some("-") => literal_ip.unwrap_or((IpFamily::Any, [0u8; 16])),
        Some(ip_text) => parse_strict_ip_bytes(ip_text)?,
    };

    let mut identity = Vec::with_capacity(host.len() + 1 + path.len());
    identity.extend_from_slice(host.as_bytes());
    identity.push(0);
    identity.extend_from_slice(path.as_bytes());
    if identity.len() >= DOMAIN_NAME_BYTES {
        return Err("DoH identity exceeds 255 bytes");
    }

    Ok(DnsEndpointSpec {
        transport: DnsTransport::Doh,
        family,
        port,
        address,
        identity,
    })
}

/// Parse a complete DNS text configuration (`off`, simple `udp <ip> [port]`, or
/// multi-line `upstream` / `route` / `exception` program).
pub fn parse_dns_config_spec(spec: &str) -> Result<DnsConfigSpec, &'static str> {
    let lines: Vec<&str> = spec
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return Err("empty DNS specification");
    }
    if lines.len() == 1 {
        let fields: Vec<&str> = lines[0].split_whitespace().collect();
        if fields.as_slice() == ["off"] {
            return Ok(DnsConfigSpec::Off);
        }
        if fields[0] == "udp" && (fields.len() == 2 || fields.len() == 3) {
            let (family, address) = parse_strict_ip_bytes(fields[1])?;
            let port = if fields.len() == 3 {
                parse_nonzero_port(fields[2])?
            } else {
                DNS_DEFAULT_PORT
            };
            return Ok(DnsConfigSpec::SimpleUdp {
                family,
                address,
                port,
            });
        }
    }

    let mut endpoints: Vec<Option<DnsEndpointSpec>> = Vec::new();
    let mut routes: Vec<Option<DnsRouteSpec>> = Vec::new();
    let mut exceptions: Vec<DnsExceptionSpec> = Vec::new();

    for line in lines {
        let fields: Vec<&str> = line.split_whitespace().collect();
        match fields[0] {
            "upstream" => {
                if fields.len() < 4 {
                    return Err("upstream line requires id, transport, and target");
                }
                let id: usize = fields[1].parse().map_err(|_| "invalid upstream id")?;
                if id >= DNS_MAX_ENDPOINTS {
                    return Err("upstream id exceeds DNS_MAX_ENDPOINTS");
                }
                let transport =
                    DnsTransport::parse_token(fields[2]).ok_or("unsupported DNS transport")?;
                let endpoint = match transport {
                    DnsTransport::Udp | DnsTransport::Tcp => {
                        if fields.len() != 5 && fields.len() != 6 {
                            return Err("udp/tcp upstream requires <name> <ip> [port]");
                        }
                        let name = validate_dns_name(fields[3])?;
                        let (family, address) = parse_strict_ip_bytes(fields[4])?;
                        let port = if fields.len() == 6 {
                            parse_nonzero_port(fields[5])?
                        } else {
                            transport.default_port()
                        };
                        DnsEndpointSpec {
                            transport,
                            family,
                            port,
                            address,
                            identity: name.into_bytes(),
                        }
                    }
                    DnsTransport::Dot => {
                        if fields.len() != 5 && fields.len() != 6 {
                            return Err("dot upstream requires <identity> <ip|-> [port]");
                        }
                        let port = if fields.len() == 6 {
                            parse_nonzero_port(fields[5])?
                        } else {
                            DNS_DOT_DEFAULT_PORT
                        };
                        let (identity_text, literal) = match parse_strict_ip_bytes(fields[3]) {
                            Ok((fam, bytes)) => (fields[3].to_ascii_lowercase(), Some((fam, bytes))),
                            Err(_) => (validate_dns_name(fields[3])?, None),
                        };
                        let (family, address) = if fields[4] == "-" {
                            literal.unwrap_or((IpFamily::Any, [0u8; 16]))
                        } else {
                            parse_strict_ip_bytes(fields[4])?
                        };
                        if identity_text.len() >= DOMAIN_NAME_BYTES {
                            return Err("DoT identity exceeds 255 bytes");
                        }
                        DnsEndpointSpec {
                            transport,
                            family,
                            port,
                            address,
                            identity: identity_text.into_bytes(),
                        }
                    }
                    DnsTransport::Doh => {
                        if fields.len() != 4 && fields.len() != 5 {
                            return Err("doh upstream requires <https-uri> [bootstrap-ip|-]");
                        }
                        parse_doh_endpoint(fields[3], fields.get(4).copied())?
                    }
                };
                if endpoints.len() <= id {
                    endpoints.resize(id + 1, None);
                }
                if endpoints[id].is_some() {
                    return Err("duplicate upstream id");
                }
                endpoints[id] = Some(endpoint);
            }
            "route" => {
                if fields.len() < 3 || fields.len() > 2 + DNS_MAX_ENDPOINTS {
                    return Err("route requires id and 1..=DNS_MAX_ENDPOINTS candidates");
                }
                let id: usize = fields[1].parse().map_err(|_| "invalid route id")?;
                if id >= DNS_MAX_ROUTES {
                    return Err("route id exceeds DNS_MAX_ROUTES");
                }
                let mut candidates = Vec::with_capacity(fields.len() - 2);
                let mut seen = BTreeSet::new();
                for token in &fields[2..] {
                    let cand: u32 = token.parse().map_err(|_| "invalid route candidate")?;
                    if cand as usize >= DNS_MAX_ENDPOINTS || !seen.insert(cand) {
                        return Err("invalid or duplicate route candidate");
                    }
                    candidates.push(cand);
                }
                if routes.len() <= id {
                    routes.resize(id + 1, None);
                }
                if routes[id].is_some() {
                    return Err("duplicate route id");
                }
                routes[id] = Some(DnsRouteSpec { candidates });
            }
            "exception" => {
                if fields.len() != 4 && fields.len() != 5 {
                    return Err("invalid exception line");
                }
                if exceptions.len() >= DNS_MAX_EXCEPTIONS {
                    return Err("too many DNS exceptions");
                }
                let mode =
                    DomainMatchMode::parse_keyword(fields[1]).ok_or("invalid exception mode")?;
                let name = validate_ascii_domain(fields[2])?;
                let (target, route) = match fields[3] {
                    "original" if fields.len() == 4 => (0u32, 0u32),
                    "route" if fields.len() == 5 => {
                        let r: u32 = fields[4].parse().map_err(|_| "invalid exception route")?;
                        (1u32, r)
                    }
                    _ => return Err("invalid exception target"),
                };
                exceptions.push(DnsExceptionSpec {
                    mode,
                    target,
                    route,
                    name,
                });
            }
            _ => return Err("unsupported DNS configuration directive"),
        }
    }

    if endpoints.is_empty() || routes.is_empty() {
        return Err("DNS program requires at least one upstream and one route");
    }
    let resolved_endpoints: Vec<DnsEndpointSpec> = endpoints
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or("upstream ids must be contiguous starting at 0")?;
    let resolved_routes: Vec<DnsRouteSpec> = routes
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or("route ids must be contiguous starting at 0")?;
    for route in &resolved_routes {
        for &cand in &route.candidates {
            if cand as usize >= resolved_endpoints.len() {
                return Err("route references undefined upstream");
            }
        }
    }
    for exc in &exceptions {
        if exc.target == 1 && exc.route as usize >= resolved_routes.len() {
            return Err("exception references undefined route");
        }
    }

    Ok(DnsConfigSpec::Program {
        endpoints: resolved_endpoints,
        routes: resolved_routes,
        exceptions,
    })
}

/// Saved or active DNS upstream endpoint projected over Local Control Endpoint v1.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DnsEndpointState {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default = "default_dns_port")]
    pub port: u16,
}

const fn default_dns_port() -> u16 {
    DNS_DEFAULT_PORT
}

impl DnsEndpointState {
    /// Construct from VPP binary DNS fields (`enabled`, `family`, `address`, `port`).
    pub fn from_vpp_raw(enabled: u32, family: u32, address: [u8; 16], port: u32) -> Self {
        let addr_str = match IpFamily::from_raw(family) {
            Some(IpFamily::V4) => Some(
                Ipv4Addr::new(address[0], address[1], address[2], address[3]).to_string(),
            ),
            Some(IpFamily::V6) => Some(Ipv6Addr::from(address).to_string()),
            _ => None,
        };
        Self {
            enabled: enabled != 0,
            address: addr_str,
            port: port.min(u32::from(u16::MAX)) as u16,
        }
    }

    /// Return effective port (`53` when `port == 0`).
    pub const fn effective_port(&self) -> u16 {
        if self.port == 0 {
            DNS_DEFAULT_PORT
        } else {
            self.port
        }
    }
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

    pub fn format_for_operation(&self, operation: &str) -> String {
        match self.kind {
            RuleOperationErrorKind::Prepare => {
                format!("{operation} 预校验失败 (prepare): {}", self.message)
            }
            RuleOperationErrorKind::Transport => match self.transport_code {
                Some(code) => format!(
                    "{operation} 传输失败 (transport code={code}): {}",
                    self.message
                ),
                None => format!("{operation} 传输失败 (transport): {}", self.message),
            },
            RuleOperationErrorKind::ExportFailed => {
                format!("{operation} 导出失败: {}", self.message)
            }
            _ => {
                let mut detail = format!("{operation}: {}", self.message);
                if self.compiler_status != 0 {
                    detail.push_str(&format!(" | compiler_status={}", self.compiler_status));
                }
                detail
            }
        }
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
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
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
    #[serde(default)]
    pub configuration: Option<RuleDocument>,
    #[serde(default)]
    pub export_error: Option<String>,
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
                let mut map = serializer.serialize_map(Some(14))?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn strict_ipv4_and_ipv6_mapped_cidr_parsing_and_normalization() {
        assert_eq!(
            parse_strict_ipv4("127.0.0.1").unwrap(),
            Ipv4Addr::new(127, 0, 0, 1)
        );
        assert_eq!(
            parse_strict_ipv4("192.168.4.22").unwrap(),
            Ipv4Addr::new(192, 168, 4, 22)
        );
        for invalid in ["127.1", "127.0.0.256", "0127.0.0.1", "example.test", ""] {
            assert!(
                parse_strict_ipv4(invalid).is_err(),
                "expected invalid IPv4: {invalid}"
            );
        }

        // IPv4-mapped IPv6 MUST remain IpFamily::V6 with exact 16-byte big-endian octets.
        let mapped_a = IpCidr::parse("::ffff:192.0.2.1/128").unwrap();
        assert_eq!(mapped_a.family, IpFamily::V6);
        assert_eq!(mapped_a.prefix, 128);
        assert_eq!(&mapped_a.address[10..12], &[0xff, 0xff]);
        assert_eq!(&mapped_a.address[12..16], &[192, 0, 2, 1]);

        let mapped_b = IpCidr::parse("::ffff:c000:202/128").unwrap();
        assert_eq!(mapped_b.family, IpFamily::V6);
        assert_eq!(&mapped_b.address[12..16], &[192, 0, 2, 2]);

        let v4_cidr = IpCidr::parse("127.0.0.0/8").unwrap();
        assert_eq!(v4_cidr.family, IpFamily::V4);
        assert_eq!(v4_cidr.prefix, 8);
        assert_eq!(&v4_cidr.address[..4], &[127, 0, 0, 0]);
        assert_eq!(&v4_cidr.address[4..], &[0u8; 12]);
        assert_eq!(v4_cidr.format().unwrap(), "127.0.0.0/8");

        assert_eq!(IpCidr::parse("*").unwrap(), IpCidr::ANY);
        assert_eq!(IpCidr::ANY.format().unwrap(), "*");
        assert!(IpCidr::parse("127.0.0.1/33").is_err());
        assert!(IpCidr::parse("::1/129").is_err());
        assert!(IpCidr::parse("127.0.0.1").is_err());

        // Destination CIDR pair normalization
        assert_eq!(
            normalize_dst_cidr_pair("*").unwrap(),
            ("*".into(), "*".into())
        );
        assert_eq!(
            normalize_dst_cidr_pair("93.184.216.34").unwrap(),
            ("0.0.0.0/0".into(), "93.184.216.34/32".into())
        );
        assert_eq!(
            normalize_dst_cidr_pair("2001:db8::1").unwrap(),
            ("::/0".into(), "2001:db8::1/128".into())
        );
        assert_eq!(
            normalize_dst_cidr_pair("::ffff:192.0.2.1/128").unwrap(),
            ("::/0".into(), "::ffff:192.0.2.1/128".into())
        );
        assert!(normalize_dst_cidr_pair("192.0.2.1/33").is_err());
        assert!(normalize_dst_cidr_pair("not-an-ip").is_err());
    }

    #[test]
    fn direct_rule_16_field_expressions_ipv6_mapped_and_u64_version() {
        let ipv4_rule = DirectRuleFields::parse(
            "0 0 1012632 4294967295 4294967295 0 0 17 3 2 127.0.0.0/8 127.0.0.2/32 0 65535 40000 41000",
        )
        .unwrap();
        let bin4 = ipv4_rule.to_binary().unwrap();
        assert_eq!(bin4.family, IpFamily::V4);
        assert_eq!(&bin4.src.address[..4], &[127, 0, 0, 0]);
        assert_eq!(&bin4.dst.address[..4], &[127, 0, 0, 2]);
        assert_eq!(DirectRuleFields::from_binary(&bin4).unwrap(), ipv4_rule);

        // Full unsigned 64-bit version (> i64::MAX)
        let ipv6_rule = DirectRuleFields::parse(
            "18364758544493051906 0 1012632 4294967295 4294967295 1 0 6 1 1 2001:db8::/32 ::1/128 1 65535 443 443",
        )
        .unwrap();
        assert_eq!(ipv6_rule.version, 0xfedc_ba98_7654_0002);
        assert_eq!(ipv6_rule.to_binary().unwrap().family, IpFamily::V6);

        // IPv4-mapped IPv6 direct rule
        let mapped_rule = DirectRuleFields::parse(
            "0 0 12632 4294967295 4294967295 0 0 6 0 1 ::ffff:192.0.2.1/128 ::ffff:c000:202/128 0 65535 443 443",
        )
        .unwrap();
        let mapped_bin = mapped_rule.to_binary().unwrap();
        assert_eq!(mapped_bin.family, IpFamily::V6);
        assert_eq!(&mapped_bin.src.address[10..16], &[0xff, 0xff, 192, 0, 2, 1]);
        assert_eq!(&mapped_bin.dst.address[10..16], &[0xff, 0xff, 192, 0, 2, 2]);

        // Valid 17th field expression bytecode
        let expr_rule = DirectRuleFields::parse(
            "0 0 1 4294967295 4294967295 0 0 0 0 2 * * 0 65535 0 65535 0701000000030cffffffff02",
        )
        .unwrap();
        let expr_bin = expr_rule.to_binary().unwrap();
        assert_eq!(expr_bin.expression_length, 12);
        assert_eq!(
            &expr_bin.expression[..12],
            &[0x07, 0x01, 0x00, 0x00, 0x00, 0x03, 0x0c, 0xff, 0xff, 0xff, 0xff, 0x02]
        );
        assert_eq!(expr_rule.format(), DirectRuleFields::from_binary(&expr_bin).unwrap().format());

        // Domain list expression `113f` -> list index 63
        let domain_rule = DirectRuleFields::parse(
            "0 0 1 4294967295 4294967295 0 0 6 0 2 * * 0 65535 0 65535 113f",
        )
        .unwrap();
        assert_eq!(domain_rule.domain_list_index(), Some(63));

        // Invalid expressions: odd hex, signed `+`/`-` prefixes, non-hex, >64 bytes, non-ASCII
        let base = "0 0 1 0 0 0 0 0 0 2 * * 0 65535 0 65535";
        for bad_hex in [
            "0".into(),
            "+a".into(),
            "+1+2".into(),
            "-1".into(),
            "gg".into(),
            "aa".repeat(65),
            "éé".into(),
        ] {
            assert!(
                DirectRuleFields::parse(&format!("{base} {bad_hex}")).is_err(),
                "expected invalid hex: {bad_hex}"
            );
        }
        let mut bad_domain_rule = domain_rule.clone();
        bad_domain_rule.expression_hex = Some("11+a".into());
        assert_eq!(bad_domain_rule.domain_list_index(), None);

        // Invalid field counts, mismatched CIDR families, invalid protocol/direction/action/ports
        for bad in [
            "0 0 1",
            "0 0 1 0 0 0 0 6 0 2 127.0.0.1/32 ::1/128 0 65535 0 65535",
            "0 0 1 0 0 0 0 6 0 2 * 127.0.0.1/32 0 65535 0 65535",
            "0 0 1 0 0 0 0 256 0 2 * * 0 65535 0 65535",
            "0 0 1 0 0 0 0 6 2 2 * * 0 65535 0 65535",
            "0 0 1 0 0 0 0 6 0 3 * * 0 65535 0 65535",
            "0 0 1 0 0 0 0 6 0 2 * * 100 50 0 65535",
            "0 0 1 0 0 0 0 6 0 2 * * 0 65535 0 65536",
        ] {
            assert!(
                DirectRuleFields::parse(bad).is_err(),
                "expected invalid direct rule: {bad}"
            );
        }
    }

    #[test]
    fn network_gate_canonical_rule_matches_vpp_contract() {
        let block_wifi =
            DirectRuleFields::network_gate(1012632, NetworkContext::Wifi, true).unwrap();
        assert_eq!(
            block_wifi.format(),
            "0 0 1012632 1 4294967295 0 0 0 0 2 * * 0 65535 0 65535"
        );
        assert!(block_wifi.is_blocking_network_gate(1012632, NetworkContext::Wifi));
        assert!(!block_wifi.is_blocking_network_gate(1012632, NetworkContext::Mobile));
        assert!(!block_wifi.is_blocking_network_gate(1012633, NetworkContext::Wifi));

        let allow_wifi =
            DirectRuleFields::network_gate(1012632, NetworkContext::Wifi, false).unwrap();
        assert_eq!(allow_wifi.action, ACTION_ALLOW);
        assert!(!allow_wifi.is_blocking_network_gate(1012632, NetworkContext::Wifi));

        let block_vpn =
            DirectRuleFields::network_gate(1012632, NetworkContext::Vpn, true).unwrap();
        assert_eq!(block_vpn.network_context, 4);

        assert!(DirectRuleFields::network_gate(UID_ANY, NetworkContext::Wifi, true).is_err());
    }

    #[test]
    fn domain_lists_and_ascii_domain_validation_bounds() {
        assert_eq!(validate_ascii_domain("Example.COM.").unwrap(), "example.com");
        let max_valid = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(max_valid.len(), DOMAIN_NAME_MAX_LEN);
        assert_eq!(validate_ascii_domain(&format!("{max_valid}.")).unwrap(), max_valid);

        for invalid in [
            "",
            ".",
            "example..",
            "-bad.example",
            "bad-.example",
            "a..b",
            "é.example",
            "*.example.com",
            &"x".repeat(255),
            &format!("{}.example", "a".repeat(64)),
        ] {
            assert!(
                validate_ascii_domain(invalid).is_err(),
                "expected invalid domain: {invalid}"
            );
        }

        assert_eq!(
            parse_domain_list_entry(DomainListSyntax::Native, "descendants Example.COM.").unwrap(),
            (DomainMatchMode::Descendants, "Example.COM.")
        );
        assert_eq!(
            parse_domain_list_entry(DomainListSyntax::AdblockDomain, "||example.com^").unwrap(),
            (DomainMatchMode::Descendants, "example.com")
        );
        assert_eq!(
            parse_domain_list_entry(DomainListSyntax::ClashDomain, "DOMAIN,example.com").unwrap(),
            (DomainMatchMode::Exact, "example.com")
        );
        assert_eq!(
            parse_domain_list_entry(DomainListSyntax::ClashDomain, "DOMAIN-SUFFIX,sub.example.com")
                .unwrap(),
            (DomainMatchMode::Descendants, "sub.example.com")
        );
        assert!(parse_domain_list_entry(DomainListSyntax::Native, "glob example.com").is_err());
        assert!(
            parse_domain_list_entry(DomainListSyntax::AdblockDomain, "@@||example.com^").is_err()
        );
        assert!(
            parse_domain_list_entry(DomainListSyntax::ClashDomain, "DOMAIN-KEYWORD,example")
                .is_err()
        );

        // Document validation enforces all 6 required top-level fields & capacity bounds
        assert!(RuleDocument::parse_json(r#"{"format":"sakamoto-config-v1","rules":[]}"#).is_err());
        let mut over_lists = RuleDocument::empty();
        for i in 0..=DOMAIN_MAX_LISTS {
            over_lists.lists.push(DomainList {
                name: format!("l{i}"),
                source: "test".into(),
                syntax: DomainListSyntax::Native,
                entries: vec![],
            });
        }
        assert!(over_lists.validate().is_err());

        let mut over_entries = RuleDocument::empty();
        over_entries.lists.push(DomainList {
            name: "l0".into(),
            source: "test".into(),
            syntax: DomainListSyntax::PlainExact,
            entries: (0..=DOMAIN_MAX_ENTRIES)
                .map(|i| format!("d{i}.example.com"))
                .collect(),
        });
        assert!(over_entries.validate().is_err());
    }

    #[test]
    fn dns_config_udp_dot_doh_and_off_validation_matches_and_exceeds_java_tests() {
        // off
        assert_eq!(parse_dns_config_spec("off").unwrap(), DnsConfigSpec::Off);

        // Simple UDP IPv4 & IPv6
        match parse_dns_config_spec("udp 192.0.2.53").unwrap() {
            DnsConfigSpec::SimpleUdp {
                family,
                address,
                port,
            } => {
                assert_eq!(family, IpFamily::V4);
                assert_eq!(port, 53);
                assert_eq!(&address[..4], &[192, 0, 2, 53]);
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse_dns_config_spec("udp 2001:db8::53 5353").unwrap() {
            DnsConfigSpec::SimpleUdp {
                family,
                address,
                port,
            } => {
                assert_eq!(family, IpFamily::V6);
                assert_eq!(port, 5353);
                assert_eq!(&address[..4], &[0x20, 0x01, 0x0d, 0xb8]);
                assert_eq!(address[15], 0x53);
            }
            other => panic!("unexpected: {other:?}"),
        }
        for invalid in [
            "udp resolver.test",
            "udp 127.1",
            "udp ::1 0",
            "udp ::1 65536",
            "doh https://example.test",
        ] {
            assert!(
                parse_dns_config_spec(invalid).is_err(),
                "expected invalid simple DNS: {invalid}"
            );
        }

        // DoT: explicit bootstrap, omitted bootstrap, literal IP identity
        match parse_dns_config_spec("upstream 0 dot dot.test 192.0.2.53 853\nroute 0 0").unwrap() {
            DnsConfigSpec::Program { endpoints, routes, .. } => {
                assert_eq!(endpoints.len(), 1);
                assert_eq!(endpoints[0].transport, DnsTransport::Dot);
                assert_eq!(endpoints[0].family, IpFamily::V4);
                assert_eq!(endpoints[0].port, 853);
                assert_eq!(&endpoints[0].address[..4], &[192, 0, 2, 53]);
                assert_eq!(routes[0].candidates, vec![0]);
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse_dns_config_spec("upstream 0 dot dot.test - 853\nroute 0 0").unwrap() {
            DnsConfigSpec::Program { endpoints, .. } => {
                assert_eq!(endpoints[0].transport, DnsTransport::Dot);
                assert_eq!(endpoints[0].family, IpFamily::Any);
                assert_eq!(endpoints[0].address, [0u8; 16]);
                assert_eq!(endpoints[0].port, 853);
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse_dns_config_spec("upstream 0 dot 192.0.2.53 - 853\nroute 0 0").unwrap() {
            DnsConfigSpec::Program { endpoints, .. } => {
                assert_eq!(endpoints[0].family, IpFamily::V4);
                assert_eq!(&endpoints[0].address[..4], &[192, 0, 2, 53]);
            }
            other => panic!("unexpected: {other:?}"),
        }

        // DoH: bootstrap IP, custom port+query, root path, IPv6 literal
        match parse_dns_config_spec(
            "upstream 0 doh https://dns.test/dns-query 192.0.2.53\nroute 0 0",
        )
        .unwrap()
        {
            DnsConfigSpec::Program { endpoints, .. } => {
                assert_eq!(endpoints[0].transport, DnsTransport::Doh);
                assert_eq!(endpoints[0].family, IpFamily::V4);
                assert_eq!(endpoints[0].port, 443);
                assert_eq!(&endpoints[0].address[..4], &[192, 0, 2, 53]);
                assert_eq!(endpoints[0].identity, b"dns.test\0/dns-query");
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse_dns_config_spec("upstream 0 doh https://dns.test:8443/q?x=1\nroute 0 0")
            .unwrap()
        {
            DnsConfigSpec::Program { endpoints, .. } => {
                assert_eq!(endpoints[0].family, IpFamily::Any);
                assert_eq!(endpoints[0].port, 8443);
                assert_eq!(endpoints[0].identity, b"dns.test\0/q?x=1");
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse_dns_config_spec("upstream 0 doh https://dns.test -\nroute 0 0").unwrap() {
            DnsConfigSpec::Program { endpoints, .. } => {
                assert_eq!(endpoints[0].family, IpFamily::Any);
                assert_eq!(endpoints[0].port, 443);
                assert_eq!(endpoints[0].identity, b"dns.test\0/");
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse_dns_config_spec(
            "upstream 0 doh https://[2001:DB8::53]/dns-query\nroute 0 0",
        )
        .unwrap()
        {
            DnsConfigSpec::Program { endpoints, .. } => {
                assert_eq!(endpoints[0].transport, DnsTransport::Doh);
                assert_eq!(endpoints[0].family, IpFamily::V6);
                assert_eq!(endpoints[0].port, 443);
                assert_eq!(&endpoints[0].address[..4], &[0x20, 0x01, 0x0d, 0xb8]);
                assert_eq!(endpoints[0].address[15], 0x53);
            }
            other => panic!("unexpected: {other:?}"),
        }

        // Invalid DoH specs (exact parity with RuleConfigurationTest.java)
        let long_path = format!(
            "upstream 0 doh https://dns.test/{}\nroute 0 0",
            "a".repeat(300)
        );
        for invalid in [
            "upstream 0 doh http://dns.test/dns-query\nroute 0 0",
            "upstream 0 doh https://user@dns.test/dns-query\nroute 0 0",
            "upstream 0 doh https://dns.test/dns-query#frag\nroute 0 0",
            "upstream 0 doh https://dns.test:0/dns-query\nroute 0 0",
            "upstream 0 doh https://dns.test:65536/dns-query\nroute 0 0",
            "upstream 0 doh https:///dns-query\nroute 0 0",
            "upstream 0 doh dns.test/dns-query\nroute 0 0",
            "upstream 0 doh https://dns.test/dns-query 192.0.2\nroute 0 0",
            "upstream 0 doh https://Dns..test/dns-query\nroute 0 0",
            &long_path,
        ] {
            assert!(
                parse_dns_config_spec(invalid).is_err(),
                "expected invalid DoH: {invalid}"
            );
        }

        // Ordered multi-upstream route
        match parse_dns_config_spec(
            "upstream 0 udp primary.test 192.0.2.53 53\nupstream 1 udp backup.test 192.0.2.54 53\nroute 0 0 1",
        )
        .unwrap()
        {
            DnsConfigSpec::Program { endpoints, routes, .. } => {
                assert_eq!(endpoints.len(), 2);
                assert_eq!(routes.len(), 1);
                assert_eq!(routes[0].candidates, vec![0, 1]);
            }
            other => panic!("unexpected: {other:?}"),
        }

        // Simple IPC rules.set_dns validator
        assert_eq!(
            validate_dns_upstream_params(false, None, None).unwrap(),
            DnsEndpointState {
                enabled: false,
                address: None,
                port: 0
            }
        );
        assert!(validate_dns_upstream_params(false, Some("1.1.1.1"), None).is_err());
        assert!(validate_dns_upstream_params(false, None, Some(53)).is_err());
        assert_eq!(
            validate_dns_upstream_params(true, Some("1.1.1.1"), None).unwrap(),
            DnsEndpointState {
                enabled: true,
                address: Some("1.1.1.1".into()),
                port: 53
            }
        );
        assert!(validate_dns_upstream_params(true, Some("1.1.1.1"), Some(0)).is_err());
        assert!(validate_dns_upstream_params(true, Some("1.1.1.1"), Some(65536)).is_err());
        assert!(validate_dns_upstream_params(true, Some("dns.google"), Some(53)).is_err());

        // DNS exceptions (`original` and `route <id>`) and undefined route / upstream checks
        let with_exceptions = parse_dns_config_spec(
            "upstream 0 udp cf 1.1.1.1 53\n\
             upstream 1 udp google 8.8.8.8 53\n\
             route 0 0\n\
             route 1 1\n\
             exception exact corp.internal original\n\
             exception descendants example.org route 1\n",
        )
        .unwrap();
        match with_exceptions {
            DnsConfigSpec::Program { exceptions, .. } => {
                assert_eq!(exceptions.len(), 2);
                assert_eq!(exceptions[0].mode, DomainMatchMode::Exact);
                assert_eq!(exceptions[0].target, 0);
                assert_eq!(exceptions[0].name, "corp.internal");
                assert_eq!(exceptions[1].mode, DomainMatchMode::Descendants);
                assert_eq!(exceptions[1].target, 1);
                assert_eq!(exceptions[1].route, 1);
                assert_eq!(exceptions[1].name, "example.org");
            }
            _ => panic!("expected DNS program with exceptions"),
        }
        assert!(parse_dns_config_spec(
            "upstream 0 udp cf 1.1.1.1 53\nroute 0 0\nexception exact a.example route 9\n"
        )
        .is_err());
        assert!(parse_dns_config_spec("upstream 0 udp cf 1.1.1.1 53\nroute 0 3\n").is_err());
    }

    #[test]
    fn typed_ipc_replies_preserve_u64_revisions_and_classify_conflict_save_compile() {
        // Full u64 revision precision through JSON round-trip
        let high_rev = 18_446_744_073_709_551_614u64;
        let reply = RulesDocumentReply::Vpp(RulesVppDocumentReply {
            generation: u64::MAX,
            saved_revision: high_rev,
            active_revision: high_rev,
            result: RULE_CONFIG_OK,
            save_error: RULE_CONFIG_OK,
            compile_error: RULE_CONFIG_OK,
            error_index: u32::MAX,
            compiler_status: 0,
            active_versions: vec!["18364758544493051906".into()],
            dns: Some(DnsEndpointState {
                enabled: true,
                address: Some("1.1.1.1".into()),
                port: 5353,
            }),
            active_dns: Some(DnsEndpointState {
                enabled: false,
                address: None,
                port: 0,
            }),
            configuration: Some(RuleDocument::empty()),
            export_error: None,
        });
        let encoded = serde_json::to_string(&reply).unwrap();
        let raw: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(raw["stage"], "vpp");
        assert_eq!(raw["saved_revision"], json!(high_rev));
        assert_eq!(raw["generation"], json!(u64::MAX));
        let decoded: RulesDocumentReply = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, reply);
        assert!(!decoded.is_rejected());
        assert!(decoded.check_ok().unwrap().is_applied());

        // Revision conflict receipt
        let conflict: RulesDocumentReply = serde_json::from_value(json!({
            "stage": "vpp",
            "generation": 1,
            "saved_revision": 9,
            "active_revision": 9,
            "result": RULE_CONFIG_CONFLICT,
            "save_error": RULE_CONFIG_CONFLICT,
            "compile_error": 0,
            "error_index": u32::MAX,
            "compiler_status": 0,
            "active_versions": [],
            "dns": {"enabled": false, "address": null, "port": 0},
            "active_dns": {"enabled": false, "address": null, "port": 0},
            "configuration": null,
            "export_error": null
        }))
        .unwrap();
        let err = conflict.check_ok().unwrap_err();
        assert_eq!(err.kind, RuleOperationErrorKind::RevisionConflict);
        assert!(err.is_revision_conflict());
        assert_eq!(err.result, RuleConfigResultCode::Conflict);
        assert!(conflict.is_rejected());

        // Compile failure receipt (saved_revision advances, active_revision stays behind!)
        let compile_fail: RulesDocumentReply = serde_json::from_value(json!({
            "stage": "vpp",
            "generation": 1,
            "saved_revision": 3,
            "active_revision": 2,
            "result": RULE_CONFIG_COMPILE,
            "save_error": 0,
            "compile_error": RULE_CONFIG_COMPILE,
            "error_index": 4,
            "compiler_status": 17,
            "active_versions": [],
            "configuration": null,
            "export_error": null
        }))
        .unwrap();
        assert!(!compile_fail.vpp().unwrap().is_applied());
        let cerr = compile_fail.check_ok().unwrap_err();
        assert_eq!(cerr.kind, RuleOperationErrorKind::CompileFailed);
        assert!(cerr.is_compile_failure());
        assert_eq!(cerr.error_index, 4);
        assert_eq!(cerr.compiler_status, 17);

        // Save I/O failure receipt
        let save_fail = RulesMutationReply {
            generation: 1,
            saved_revision: 2,
            active_revision: 2,
            result: RULE_CONFIG_IO,
            save_error: RULE_CONFIG_IO,
            compile_error: RULE_CONFIG_OK,
            error_index: u32::MAX,
            compiler_status: 0,
            saved_rule_count: 1,
            active_rule_count: 1,
            dns: None,
            active_dns: None,
            ..RulesMutationReply::default()
        };
        let serr = save_fail.check_ok().unwrap_err();
        assert_eq!(serr.kind, RuleOperationErrorKind::SaveFailed);
        assert!(serr.is_save_failure());
        assert!(save_fail.is_rejected());

        // Prepare & Transport stages
        let prep = RulesDocumentReply::Prepare {
            error: "bad syntax".into(),
        };
        assert_eq!(
            serde_json::to_value(&prep).unwrap(),
            json!({"stage": "prepare", "error": "bad syntax"})
        );
        assert_eq!(
            prep.check_ok().unwrap_err().kind,
            RuleOperationErrorKind::Prepare
        );
        assert!(prep.is_rejected());

        let trans = RulesDocumentReply::Transport {
            code: 4,
            error: "disconnected".into(),
        };
        assert_eq!(
            serde_json::to_value(&trans).unwrap(),
            json!({"stage": "transport", "code": 4, "error": "disconnected"})
        );
        let terr = trans.check_ok().unwrap_err();
        assert_eq!(terr.kind, RuleOperationErrorKind::Transport);
        assert_eq!(terr.transport_code, Some(4));
        assert!(trans.is_rejected());

        // Missing "stage" defaults to Vpp for backwards compatibility
        let no_stage: RulesDocumentReply = serde_json::from_value(json!({
            "result": 0,
            "generation": 1,
            "saved_revision": 4,
            "active_revision": 4,
            "configuration": null,
            "dns": { "enabled": true, "address": "1.1.1.1", "port": 5353 },
            "active_dns": { "enabled": false, "address": null, "port": 53 }
        }))
        .unwrap();
        assert_eq!(no_stage.stage(), RuleReplyStage::Vpp);
        assert!(no_stage.check_ok().is_ok());

        // Unknown VPP status code round-trips cleanly without panicking
        let unknown = RuleConfigResultCode::from_raw(14);
        assert_eq!(unknown, RuleConfigResultCode::Unknown(14));
        assert_eq!(unknown.raw(), 14);
        assert!(!unknown.is_ok());
        assert!(
            describe_vpp_result(
                unknown,
                RuleConfigResultCode::Ok,
                RuleConfigResultCode::Ok,
                u32::MAX,
            )
            .contains("[result=14]")
        );
    }
}
