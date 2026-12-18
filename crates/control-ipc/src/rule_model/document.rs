use super::{
    parse_domain_list_entry, validate_metadata_field, DirectRuleFields, RuleValidationError,
    CONFIG_FORMAT_V1, DOMAIN_MATCH_DESCENDANTS, DOMAIN_MATCH_EXACT, DOMAIN_MAX_ENTRIES,
    DOMAIN_MAX_LISTS, MAX_RULE_IMPORT_BYTES, RULE_CONFIG_MAX_BINDINGS, RULE_CONFIG_MAX_EDGES,
    RULE_CONFIG_MAX_GROUPS, RULE_CONFIG_MAX_RULES,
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
