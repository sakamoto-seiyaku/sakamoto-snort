use super::{
    parse_domain_list_entry, validate_metadata_field, DirectRuleFields, IpCidr,
    RuleValidationError, CONFIG_FORMAT_V1, DOMAIN_MATCH_DESCENDANTS, DOMAIN_MATCH_EXACT,
    DOMAIN_MAX_ENTRIES, DOMAIN_MAX_LISTS, MAX_RULE_IMPORT_BYTES, RULE_CONFIG_MAX_BINDINGS,
    RULE_CONFIG_MAX_EDGES, RULE_CONFIG_MAX_GROUPS, RULE_CONFIG_MAX_RULES,
};
use serde::{Deserialize, Serialize};
use std::fmt;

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
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_lists: Option<Vec<IpList>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<ScopeEntry>>,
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
            ip_lists: None,
            scopes: None,
        }
    }

    pub fn total_domain_entries(&self) -> usize {
        self.lists.iter().map(|list| list.entries.len()).sum()
    }

    /// Parse and validate a `sakamoto-config-v1` JSON document with bounded size.
    pub fn parse_json(text: &str) -> Result<Self, RuleValidationError> {
        if text.len() > MAX_RULE_IMPORT_BYTES {
            return Err(RuleValidationError::new(
                format!(
                    "input exceeds {} MiB",
                    MAX_RULE_IMPORT_BYTES / (1024 * 1024)
                ),
                None,
            ));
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
        if let Some(ip_lists) = &self.ip_lists {
            if ip_lists.len() > DOMAIN_MAX_LISTS {
                return Err(RuleValidationError::new(
                    format!("IP 列表数量 {} 超过上限 {DOMAIN_MAX_LISTS}", ip_lists.len()),
                    None,
                ));
            }
            let mut total_ip_entries = 0usize;
            for (list_idx, list) in ip_lists.iter().enumerate() {
                if let Err(err) = validate_metadata_field(&list.name, &list.source) {
                    return Err(RuleValidationError::new(
                        format!("第 #{list_idx} 个 IP 列表元数据无效: {err}"),
                        None,
                    ));
                }
                total_ip_entries = total_ip_entries.saturating_add(list.entries.len());
                if total_ip_entries > DOMAIN_MAX_ENTRIES {
                    return Err(RuleValidationError::new(
                        format!(
                            "IP 列表条目总数 {total_ip_entries} 超过上限 {DOMAIN_MAX_ENTRIES}"
                        ),
                        None,
                    ));
                }
                for (entry_idx, entry) in list.entries.iter().enumerate() {
                    let parsed = IpCidr::parse(entry).map_err(|err| {
                        RuleValidationError::new(
                            format!("ip_list[{list_idx}].entry[{entry_idx}]: {err}"),
                            None,
                        )
                    })?;
                    if parsed.family == super::IpFamily::Any {
                        return Err(RuleValidationError::new(
                            format!(
                                "ip_list[{list_idx}].entry[{entry_idx}]: wildcard '*' is not a CIDR"
                            ),
                            None,
                        ));
                    }
                }
            }
        }
        if let Some(scopes) = &self.scopes {
            if scopes.len() > super::RULE_CONFIG_MAX_SCOPES {
                return Err(RuleValidationError::new(
                    format!(
                        "资源作用域数量 {} 超过上限 {}",
                        scopes.len(),
                        super::RULE_CONFIG_MAX_SCOPES
                    ),
                    None,
                ));
            }
            let mut seen_ids = std::collections::HashSet::with_capacity(scopes.len());
            for (scope_idx, scope) in scopes.iter().enumerate() {
                if scope.scope_id == 0 || !seen_ids.insert(scope.scope_id) {
                    return Err(RuleValidationError::new(
                        format!(
                            "scopes[{scope_idx}]: invalid or duplicate scope_id {}",
                            scope.scope_id
                        ),
                        None,
                    ));
                }
                if scope.mode > 1
                    || scope.flags != 0
                    || (scope.rate_bps == 0) != (scope.burst_bytes == 0)
                    || scope.burst_bytes > u64::from(u32::MAX)
                    || (scope.rate_bps == 0 && scope.quota_bytes == 0 && scope.max_conns == 0)
                {
                    return Err(RuleValidationError::new(
                        format!(
                            "scopes[{scope_idx}]: invalid resource scope parameters for scope_id {}",
                            scope.scope_id
                        ),
                        None,
                    ));
                }
            }
        }
        Ok(())
    }
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeEntry {
    pub scope_id: u32,
    #[serde(default)]
    pub mode: u8,
    #[serde(default)]
    pub rate_bps: u64,
    #[serde(default)]
    pub burst_bytes: u64,
    #[serde(default)]
    pub quota_bytes: u64,
    #[serde(default)]
    pub max_conns: u32,
    #[serde(default)]
    pub flags: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleEntry {
    pub name: String,
    pub source: String,
    pub definition: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reject_action: Option<bool>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub network_gate: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub src_ip_lists: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dst_ip_lists: Vec<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured_pred: Option<serde_json::Value>,
}

impl RuleEntry {
    pub fn new(
        name: impl Into<String>,
        source: impl Into<String>,
        definition: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            source: source.into(),
            definition: definition.into(),
            scope_id: None,
            reject_action: None,
            network_gate: false,
            src_ip_lists: Vec::new(),
            dst_ip_lists: Vec::new(),
            structured_pred: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainList {
    pub name: String,
    pub source: String,
    pub syntax: DomainListSyntax,
    pub entries: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpList {
    pub name: String,
    pub source: String,
    pub entries: Vec<String>,
}
