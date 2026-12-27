//! Structured `sakamoto-config-v2` policy document model (`CANONICAL_POLICY_SCHEMA = 4`, ADR-0014).
//!
//! Replaces the 16-field space-separated `sakamoto-config-v1` string syntax with a
//! first-class typed JSON schema supporting:
//! - Cross-platform `Application Subject` (`android.app:*`, `linux.app:*`, `linux.svc:*`,
//!   `device.ip:*`, `subnet:*`, `win.*`, plus `*.uid:*` fallback) with `foreign_platform_inactive`
//! - `Inbound` / `Outbound` / `Forward` directions
//! - Named or inline domain selectors (exact, `*.suffix`, `sni_absent`)
//! - Named or inline IP/CIDR selectors (source and destination)
//! - All 43 SVI L7 protocols + handshake flags (`ech_only`, `quic_v2`, `grpc`)
//! - `Allow` / `Block` / `Reject` actions + `observe` flag
//! - Named or inline `ResourceScope` (`rate_bps`, `burst_bytes`, `quota_bytes`, `max_conns`)
//! - Subject-scoped `network_gates`, subscription toggles, DNS settings (including
//!   `assoc_enforcement_enabled`), and `forward_protection_enabled`
//! - Lossless import/migration from legacy `sakamoto-config-v1` JSON documents.

use super::{
    parse_hex_expression, validate_ascii_domain, validate_metadata_field, DirectRuleFields,
    DnsConfigSpec, DomainList, DomainListSyntax, IpCidr, IpFamily, IpList, RuleDocument, RuleEntry,
    RuleValidationError, ScopeEntry, ACTION_ALLOW, ACTION_DROP, ACTION_REJECT, CONFIG_FORMAT_V1,
    CONFIG_FORMAT_V2, DIRECTION_ANY, DIRECTION_FORWARD, DIRECTION_INPUT, DIRECTION_OUTPUT,
    NETWORK_ANY, PROTOCOL_ANY, PROTOCOL_ICMP, PROTOCOL_ICMPV6, PROTOCOL_TCP, PROTOCOL_UDP,
    RULE_CONFIG_SCHEMA_V2, UID_ANY,
};
use crate::protocol::{NetworkContext, Platform};
use crate::protocol_catalog::{
    l7_protocol_id_from_name, l7_protocol_key_from_id, l7_protocol_or_signal_id_from_name,
    APPLICATION_PROTOCOL_ID_ECH_SEEN, APPLICATION_PROTOCOL_ID_GRPC_SEEN,
    APPLICATION_PROTOCOL_ID_QUIC_V2_SEEN,
};
use crate::subject::{parse_subject, ParsedSubject, TargetPlatform};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const fn default_schema_v2() -> u32 {
    RULE_CONFIG_SCHEMA_V2
}

const fn default_true() -> bool {
    true
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleDirectionV2 {
    #[default]
    Any,
    Inbound,
    Outbound,
    Forward,
}

impl RuleDirectionV2 {
    pub const fn to_raw(self) -> u32 {
        match self {
            Self::Any => DIRECTION_ANY,
            Self::Inbound => DIRECTION_INPUT,
            Self::Outbound => DIRECTION_OUTPUT,
            Self::Forward => DIRECTION_FORWARD,
        }
    }

    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            DIRECTION_ANY => Some(Self::Any),
            DIRECTION_INPUT => Some(Self::Inbound),
            DIRECTION_FORWARD => Some(Self::Forward),
            DIRECTION_OUTPUT => Some(Self::Outbound),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleActionV2 {
    #[default]
    Allow,
    #[serde(alias = "drop")]
    Block,
    Reject,
}

impl RuleActionV2 {
    pub const fn to_raw(self) -> u32 {
        match self {
            Self::Allow => ACTION_ALLOW,
            Self::Block => ACTION_DROP,
            Self::Reject => ACTION_REJECT,
        }
    }

    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            ACTION_ALLOW => Some(Self::Allow),
            ACTION_DROP => Some(Self::Block),
            ACTION_REJECT => Some(Self::Reject),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportProtocolV2 {
    #[default]
    Any,
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
    Raw(u8),
}

impl TransportProtocolV2 {
    pub const fn to_raw(self) -> u8 {
        match self {
            Self::Any => PROTOCOL_ANY as u8,
            Self::Tcp => PROTOCOL_TCP as u8,
            Self::Udp => PROTOCOL_UDP as u8,
            Self::Icmp => PROTOCOL_ICMP as u8,
            Self::Icmpv6 => PROTOCOL_ICMPV6 as u8,
            Self::Raw(v) => v,
        }
    }

    pub const fn from_raw(raw: u32) -> Self {
        match raw {
            PROTOCOL_ANY => Self::Any,
            PROTOCOL_TCP => Self::Tcp,
            PROTOCOL_UDP => Self::Udp,
            PROTOCOL_ICMP => Self::Icmp,
            PROTOCOL_ICMPV6 => Self::Icmpv6,
            other => Self::Raw(other as u8),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub struct PortRangeV2 {
    pub start: u16,
    pub end: u16,
}

impl PortRangeV2 {
    pub const fn single(port: u16) -> Self {
        Self {
            start: port,
            end: port,
        }
    }

    pub const fn range(start: u16, end: u16) -> Self {
        Self { start, end }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub struct DomainSelectorV2 {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub list_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub sni_absent: bool,
}

impl DomainSelectorV2 {
    pub fn is_empty(&self) -> bool {
        self.list_names.is_empty() && self.domains.is_empty() && !self.sni_absent
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub struct IpSelectorV2 {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub list_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cidrs: Vec<String>,
}

impl IpSelectorV2 {
    pub fn is_empty(&self) -> bool {
        self.list_names.is_empty() && self.cidrs.is_empty()
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub struct ResourceScopeSpecV2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<u32>,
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

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum ResourceScopeRefV2 {
    ById { scope_id: u32 },
    Inline(ResourceScopeSpecV2),
}

impl<'de> serde::Deserialize<'de> for ResourceScopeRefV2 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct ByIdOnly {
            scope_id: u32,
        }
        let value = serde_json::Value::deserialize(deserializer)?;
        if let Ok(by_id) = serde_json::from_value::<ByIdOnly>(value.clone()) {
            return Ok(Self::ById {
                scope_id: by_id.scope_id,
            });
        }
        let inline: ResourceScopeSpecV2 =
            serde_json::from_value(value).map_err(serde::de::Error::custom)?;
        Ok(Self::Inline(inline))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct PolicyRuleV2 {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub source: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub priority: u32,
    #[serde(default)]
    pub order: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub foreign_platform_inactive: bool,
    #[serde(default)]
    pub direction: RuleDirectionV2,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<IpFamily>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_context: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ifindex: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<TransportProtocolV2>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub src_ports: Vec<PortRangeV2>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dst_ports: Vec<PortRangeV2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_selector: Option<DomainSelectorV2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip_selector: Option<IpSelectorV2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_ip_selector: Option<IpSelectorV2>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub l7_protocols: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ech_only: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub quic_v2: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub grpc: bool,
    #[serde(default)]
    pub action: RuleActionV2,
    #[serde(default, skip_serializing_if = "is_false")]
    pub observe: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub network_gate: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_scope: Option<ResourceScopeRefV2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_expression_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured_pred: Option<serde_json::Value>,
    /// Legacy v1 rule numeric version preserved for graph edges/bindings compatibility.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_base_version: Option<u64>,
}

impl Default for PolicyRuleV2 {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            source: String::new(),
            enabled: true,
            priority: 100,
            order: 0,
            subject: None,
            foreign_platform_inactive: false,
            direction: RuleDirectionV2::Outbound,
            family: None,
            network_context: None,
            ifindex: None,
            transport: None,
            src_ports: Vec::new(),
            dst_ports: Vec::new(),
            domain_selector: None,
            src_ip_selector: None,
            dst_ip_selector: None,
            l7_protocols: Vec::new(),
            ech_only: false,
            quic_v2: false,
            grpc: false,
            action: RuleActionV2::Block,
            observe: false,
            network_gate: false,
            resource_scope: None,
            legacy_expression_hex: None,
            structured_pred: None,
            legacy_version: None,
            legacy_base_version: None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct NetworkGateV2 {
    pub subject: String,
    pub network_context: NetworkContext,
    pub blocked: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub foreign_platform_inactive: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct SubscriptionToggleV2 {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<RuleActionV2>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub observe: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct DnsSettingsV2 {
    #[serde(flatten)]
    pub spec: DnsConfigSpec,
    #[serde(default, skip_serializing_if = "is_false")]
    pub assoc_enforcement_enabled: bool,
}

impl Default for DnsSettingsV2 {
    fn default() -> Self {
        Self {
            spec: DnsConfigSpec::Off,
            assoc_enforcement_enabled: false,
        }
    }
}

impl PolicyRuleV2 {
    pub fn new(name: impl Into<String>, source: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            source: source.into(),
            ..Self::default()
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct RuleDocumentV2 {
    pub format: String,
    #[serde(default = "default_schema_v2")]
    pub schema: u32,
    #[serde(default)]
    pub rules: Vec<PolicyRuleV2>,
    #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "lists")]
    pub domain_lists: Vec<DomainList>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_lists: Vec<IpList>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<ScopeEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network_gates: Vec<NetworkGateV2>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subscriptions: Vec<SubscriptionToggleV2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsSettingsV2>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub forward_protection_enabled: bool,
    #[serde(default = "default_true")]
    pub over_budget_fail_closed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edges: Vec<[u32; 3]>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bindings: Vec<[u32; 5]>,
}

impl Default for RuleDocumentV2 {
    fn default() -> Self {
        Self::empty()
    }
}

impl RuleDocumentV2 {
    pub fn empty() -> Self {
        Self {
            format: CONFIG_FORMAT_V2.to_string(),
            schema: RULE_CONFIG_SCHEMA_V2,
            rules: Vec::new(),
            domain_lists: Vec::new(),
            ip_lists: Vec::new(),
            scopes: Vec::new(),
            network_gates: Vec::new(),
            subscriptions: Vec::new(),
            dns: None,
            forward_protection_enabled: false,
            over_budget_fail_closed: true,
            groups: Vec::new(),
            edges: Vec::new(),
            bindings: Vec::new(),
        }
    }

    pub fn target_platform_from_control(platform: Platform) -> TargetPlatform {
        match platform {
            Platform::Android => TargetPlatform::Android,
            Platform::Linux => TargetPlatform::Linux,
        }
    }

    pub fn total_domain_entries(&self) -> usize {
        self.domain_lists.iter().map(|l| l.entries.len()).sum()
    }

    /// Recompute `foreign_platform_inactive` on all rules and network gates for `platform`.
    pub fn refresh_foreign_flags(&mut self, platform: TargetPlatform) {
        for rule in &mut self.rules {
            if let Some(subj) = rule.subject.as_deref() {
                if let Ok(parsed) = parse_subject(subj) {
                    rule.subject = Some(parsed.canonical());
                    rule.foreign_platform_inactive = parsed.is_foreign_for(platform);
                }
            } else {
                rule.foreign_platform_inactive = false;
            }
        }
        for gate in &mut self.network_gates {
            if let Ok(parsed) = parse_subject(&gate.subject) {
                gate.subject = parsed.canonical();
                gate.foreign_platform_inactive = parsed.is_foreign_for(platform);
            }
        }
    }

    /// Validate a `sakamoto-config-v2` document syntax & normalize subjects/protocols.
    pub fn validate_and_normalize(
        &mut self,
        platform: TargetPlatform,
    ) -> Result<(), RuleValidationError> {
        if self.format != CONFIG_FORMAT_V2 {
            return Err(RuleValidationError::new(
                format!(
                    "document.format must be '{CONFIG_FORMAT_V2}', got '{}'",
                    self.format
                ),
                None,
            ));
        }
        if self.schema == 0 {
            self.schema = RULE_CONFIG_SCHEMA_V2;
        }
        if self.schema != RULE_CONFIG_SCHEMA_V2 {
            return Err(RuleValidationError::new(
                format!(
                    "document.schema must be {RULE_CONFIG_SCHEMA_V2}, got {}",
                    self.schema
                ),
                None,
            ));
        }
        let mut seen_lists = BTreeSet::new();
        for list in &self.domain_lists {
            if list.name.trim().is_empty() {
                return Err(RuleValidationError::new(
                    "domain_list name must not be empty",
                    None,
                ));
            }
            validate_metadata_field(&list.name, &list.source).map_err(|e| {
                RuleValidationError::new(format!("invalid domain_list '{}': {e}", list.name), None)
            })?;
            if !seen_lists.insert(list.name.clone()) {
                return Err(RuleValidationError::new(
                    format!("duplicate domain_list '{}'", list.name),
                    None,
                ));
            }
        }
        let mut seen_ip_lists = BTreeSet::new();
        for list in &self.ip_lists {
            if list.name.trim().is_empty() {
                return Err(RuleValidationError::new(
                    "ip_list name must not be empty",
                    None,
                ));
            }
            validate_metadata_field(&list.name, &list.source).map_err(|e| {
                RuleValidationError::new(format!("invalid ip_list '{}': {e}", list.name), None)
            })?;
            if !seen_ip_lists.insert(list.name.clone()) {
                return Err(RuleValidationError::new(
                    format!("duplicate ip_list '{}'", list.name),
                    None,
                ));
            }
            for entry in &list.entries {
                let parsed = IpCidr::parse(entry).map_err(|e| {
                    RuleValidationError::new(
                        format!("invalid CIDR '{entry}' in ip_list '{}': {e}", list.name),
                        None,
                    )
                })?;
                if parsed.family == IpFamily::Any {
                    return Err(RuleValidationError::new(
                        format!("wildcard '*' not allowed in ip_list '{}'", list.name),
                        None,
                    ));
                }
            }
        }
        let mut seen_scopes: std::collections::HashMap<u32, (u8, u64, u64, u64, u32, u32)> =
            std::collections::HashMap::new();
        for scope in &self.scopes {
            if scope.scope_id == 0 {
                return Err(RuleValidationError::new(
                    format!("invalid or duplicate scope_id {}", scope.scope_id),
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
                        "invalid resource scope parameters for scope_id {}",
                        scope.scope_id
                    ),
                    None,
                ));
            }
            let params = (
                scope.mode,
                scope.rate_bps,
                scope.burst_bytes,
                scope.quota_bytes,
                scope.max_conns,
                scope.flags,
            );
            if seen_scopes.insert(scope.scope_id, params).is_some() {
                return Err(RuleValidationError::new(
                    format!("invalid or duplicate scope_id {}", scope.scope_id),
                    None,
                ));
            }
        }

        for (idx, rule) in self.rules.iter_mut().enumerate() {
            if rule.id.trim().is_empty() {
                rule.id = format!("rule-{}", idx + 1);
            }
            if rule.name.trim().is_empty() {
                rule.name = rule.id.clone();
            }
            validate_metadata_field(&rule.name, &rule.source).map_err(|e| {
                RuleValidationError::new(format!("rules[{idx}] invalid metadata: {e}"), Some(idx))
            })?;
            if let Some(subj) = rule.subject.as_deref() {
                let trimmed = subj.trim();
                if trimmed.is_empty() {
                    rule.subject = None;
                    rule.foreign_platform_inactive = false;
                } else {
                    let parsed = parse_subject(trimmed).map_err(|e| {
                        RuleValidationError::new(
                            format!("rules[{idx}] invalid subject '{trimmed}': {e}"),
                            Some(idx),
                        )
                    })?;
                    rule.subject = Some(parsed.canonical());
                    rule.foreign_platform_inactive = parsed.is_foreign_for(platform);
                }
            } else {
                rule.foreign_platform_inactive = false;
            }
            for port in &rule.src_ports {
                if port.start > port.end {
                    return Err(RuleValidationError::new(
                        format!(
                            "rules[{idx}] src_ports start {} > end {}",
                            port.start, port.end
                        ),
                        Some(idx),
                    ));
                }
            }
            for port in &rule.dst_ports {
                if port.start > port.end {
                    return Err(RuleValidationError::new(
                        format!(
                            "rules[{idx}] dst_ports start {} > end {}",
                            port.start, port.end
                        ),
                        Some(idx),
                    ));
                }
            }
            if let Some(sel) = rule.domain_selector.as_ref() {
                for name in &sel.list_names {
                    validate_metadata_field(name, "").map_err(|e| {
                        RuleValidationError::new(
                            format!("rules[{idx}] invalid domain list name '{name}': {e}"),
                            Some(idx),
                        )
                    })?;
                }
                for dom in &sel.domains {
                    let trimmed = dom.trim();
                    let stripped = trimmed.strip_prefix("*.").unwrap_or(trimmed);
                    validate_ascii_domain(stripped).map_err(|e| {
                        RuleValidationError::new(
                            format!("rules[{idx}] invalid domain '{dom}': {e}"),
                            Some(idx),
                        )
                    })?;
                }
            }
            if let Some(sel) = rule.src_ip_selector.as_ref() {
                for name in &sel.list_names {
                    validate_metadata_field(name, "").map_err(|e| {
                        RuleValidationError::new(
                            format!("rules[{idx}] invalid src_ip list name '{name}': {e}"),
                            Some(idx),
                        )
                    })?;
                }
                for cidr in &sel.cidrs {
                    IpCidr::parse(cidr).map_err(|e| {
                        RuleValidationError::new(
                            format!("rules[{idx}] invalid src_ip CIDR '{cidr}': {e}"),
                            Some(idx),
                        )
                    })?;
                }
            }
            if let Some(sel) = rule.dst_ip_selector.as_ref() {
                for name in &sel.list_names {
                    validate_metadata_field(name, "").map_err(|e| {
                        RuleValidationError::new(
                            format!("rules[{idx}] invalid dst_ip list name '{name}': {e}"),
                            Some(idx),
                        )
                    })?;
                }
                for cidr in &sel.cidrs {
                    IpCidr::parse(cidr).map_err(|e| {
                        RuleValidationError::new(
                            format!("rules[{idx}] invalid dst_ip CIDR '{cidr}': {e}"),
                            Some(idx),
                        )
                    })?;
                }
            }
            if let Some(hex) = rule.legacy_expression_hex.as_deref() {
                parse_hex_expression(hex).map_err(|e| {
                    RuleValidationError::new(
                        format!("rules[{idx}] invalid legacy_expression_hex: {e}"),
                        Some(idx),
                    )
                })?;
            }
            // Normalize L7 protocol names (accepts legacy `lpi:*` aliases during migration).
            let mut normalized_l7 = Vec::with_capacity(rule.l7_protocols.len());
            for proto in &rule.l7_protocols {
                let lower = proto.trim().to_ascii_lowercase();
                match lower.as_str() {
                    "ech" | "ech_seen" | "ech-seen" => {
                        rule.ech_only = true;
                        continue;
                    }
                    "quic_v2" | "quic-v2" | "quic_v2_seen" | "quic-v2-seen" => {
                        rule.quic_v2 = true;
                        continue;
                    }
                    "grpc" | "grpc_seen" | "grpc-seen" => {
                        rule.grpc = true;
                        continue;
                    }
                    _ => {}
                }
                let id = l7_protocol_id_from_name(&lower).ok_or_else(|| {
                    RuleValidationError::new(
                        format!("rules[{idx}] unknown L7 protocol '{proto}'"),
                        Some(idx),
                    )
                })?;
                if let Some(key) = l7_protocol_key_from_id(id) {
                    let s = key.to_string();
                    if !normalized_l7.contains(&s) {
                        normalized_l7.push(s);
                    }
                }
            }
            rule.l7_protocols = normalized_l7;
            if let Some(scope_ref) = &rule.resource_scope {
                match scope_ref {
                    ResourceScopeRefV2::ById { scope_id } => {
                        if *scope_id == 0 {
                            return Err(RuleValidationError::new(
                                format!("rules[{idx}] invalid scope_id 0"),
                                Some(idx),
                            ));
                        }
                    }
                    ResourceScopeRefV2::Inline(spec) => {
                        if spec.mode > 1
                            || spec.flags != 0
                            || (spec.rate_bps == 0) != (spec.burst_bytes == 0)
                            || spec.burst_bytes > u64::from(u32::MAX)
                            || (spec.rate_bps == 0
                                && spec.quota_bytes == 0
                                && spec.max_conns == 0)
                        {
                            return Err(RuleValidationError::new(
                                format!("rules[{idx}] invalid inline resource_scope parameters"),
                                Some(idx),
                            ));
                        }
                        if let Some(explicit) = spec.scope_id {
                            if explicit == 0 {
                                return Err(RuleValidationError::new(
                                    format!("rules[{idx}] invalid inline scope_id 0"),
                                    Some(idx),
                                ));
                            }
                            let params = (
                                spec.mode,
                                spec.rate_bps,
                                spec.burst_bytes,
                                spec.quota_bytes,
                                spec.max_conns,
                                spec.flags,
                            );
                            if let Some(&existing) = seen_scopes.get(&explicit) {
                                if existing != params {
                                    return Err(RuleValidationError::new(
                                        format!(
                                            "rules[{idx}] inline scope_id {explicit} conflicts with existing scope parameters"
                                        ),
                                        Some(idx),
                                    ));
                                }
                            } else {
                                seen_scopes.insert(explicit, params);
                            }
                        }
                    }
                }
            }
        }

        for (idx, gate) in self.network_gates.iter_mut().enumerate() {
            let parsed = parse_subject(&gate.subject).map_err(|e| {
                RuleValidationError::new(
                    format!("network_gates[{idx}] invalid subject '{}': {e}", gate.subject),
                    Some(idx),
                )
            })?;
            gate.subject = parsed.canonical();
            gate.foreign_platform_inactive = parsed.is_foreign_for(platform);
            if !gate.name.is_empty() {
                validate_metadata_field(&gate.name, "").map_err(|e| {
                    RuleValidationError::new(
                        format!("network_gates[{idx}] invalid name: {e}"),
                        Some(idx),
                    )
                })?;
            }
        }

        Ok(())
    }

    /// Strictly parse a `sakamoto-config-v2` JSON string.
    pub fn parse_json(text: &str) -> Result<Self, RuleValidationError> {
        let mut doc: Self = serde_json::from_str(text).map_err(|e| {
            RuleValidationError::new(format!("invalid sakamoto-config-v2 JSON: {e}"), None)
        })?;
        doc.validate_and_normalize(TargetPlatform::current())?;
        Ok(doc)
    }

    /// Parse either `sakamoto-config-v2` OR legacy `sakamoto-config-v1` JSON, automatically
    /// upgrading `v1` documents losslessly to `sakamoto-config-v2`.
    pub fn parse_json_or_v1(
        text: &str,
        platform: TargetPlatform,
    ) -> Result<Self, RuleValidationError> {
        Self::parse_json_or_v1_with_origin(text, platform).map(|(doc, _)| doc)
    }

    /// Same as [`Self::parse_json_or_v1`], also returning `true` if the source was
    /// legacy `sakamoto-config-v1` (which lacks v2-only top-level toggles such as
    /// `forward_protection_enabled`).
    pub fn parse_json_or_v1_with_origin(
        text: &str,
        platform: TargetPlatform,
    ) -> Result<(Self, bool), RuleValidationError> {
        let raw: serde_json::Value = serde_json::from_str(text).map_err(|e| {
            RuleValidationError::new(format!("invalid rule document JSON: {e}"), None)
        })?;
        let fmt = raw
            .get("format")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                RuleValidationError::new("document.format is missing or not a string", None)
            })?;
        match fmt {
            CONFIG_FORMAT_V2 => {
                let mut doc: Self = serde_json::from_value(raw).map_err(|e| {
                    RuleValidationError::new(format!("invalid sakamoto-config-v2 JSON: {e}"), None)
                })?;
                doc.validate_and_normalize(platform)?;
                Ok((doc, false))
            }
            CONFIG_FORMAT_V1 => {
                let v1 = RuleDocument::parse_json(text)?;
                Self::from_v1(&v1, platform).map(|doc| (doc, true))
            }
            other => Err(RuleValidationError::new(
                format!(
                    "unsupported document.format '{other}' (expected '{CONFIG_FORMAT_V2}' or '{CONFIG_FORMAT_V1}')"
                ),
                None,
            )),
        }
    }

    /// Losslessly convert a legacy `sakamoto-config-v1` `RuleDocument` into `RuleDocumentV2`.
    pub fn from_v1(
        v1: &RuleDocument,
        platform: TargetPlatform,
    ) -> Result<Self, RuleValidationError> {
        let mut rules = Vec::with_capacity(v1.rules.len());
        let mut consumed_bindings = std::collections::HashSet::new();
        let mut standard_present = false;
        let mut standard_action: Option<RuleActionV2> = None;
        let mut standard_observe = false;

        let ip_lists = v1.ip_lists.clone().unwrap_or_default();
        let scopes = v1.scopes.clone().unwrap_or_default();

        for (idx, entry) in v1.rules.iter().enumerate() {
            let fields = DirectRuleFields::parse(&entry.definition).map_err(|e| {
                RuleValidationError::new(
                    format!("v1 rules[{idx}] ('{}') invalid: {e}", entry.name),
                    Some(idx),
                )
            })?;
            let src_cidr = IpCidr::parse(&fields.src_cidr).map_err(|e| {
                RuleValidationError::new(format!("v1 rules[{idx}] src_cidr invalid: {e}"), Some(idx))
            })?;
            let mut subject = if fields.uid == UID_ANY {
                None
            } else {
                Some(platform.uid_subject(fields.uid))
            };
            let mut foreign_platform_inactive = subject
                .as_deref()
                .and_then(|s| parse_subject(s).ok())
                .is_some_and(|p| p.is_foreign_for(platform));
            let direction = RuleDirectionV2::from_raw(fields.direction).ok_or_else(|| {
                RuleValidationError::new(
                    format!("v1 rules[{idx}] unsupported direction {}", fields.direction),
                    Some(idx),
                )
            })?;
            let action = if entry.reject_action.unwrap_or(false) {
                RuleActionV2::Reject
            } else {
                RuleActionV2::from_raw(fields.action).ok_or_else(|| {
                    RuleValidationError::new(
                        format!("v1 rules[{idx}] unsupported action {}", fields.action),
                        Some(idx),
                    )
                })?
            };
            let is_wildcard_src = fields.src_cidr == "*"
                || fields.src_cidr == "0.0.0.0/0"
                || fields.src_cidr == "::/0";
            let is_wildcard_dst = fields.dst_cidr == "*"
                || fields.dst_cidr == "0.0.0.0/0"
                || fields.dst_cidr == "::/0";
            let family = if fields.src_cidr == "*" && fields.dst_cidr == "*" {
                None
            } else if fields.src_cidr == "0.0.0.0/0" && fields.dst_cidr == "0.0.0.0/0" {
                Some(IpFamily::V4)
            } else if fields.src_cidr == "::/0" && fields.dst_cidr == "::/0" {
                Some(IpFamily::V6)
            } else if src_cidr.family != IpFamily::Any {
                Some(src_cidr.family)
            } else {
                IpCidr::parse(&fields.dst_cidr)
                    .ok()
                    .filter(|c| c.family != IpFamily::Any)
                    .map(|c| c.family)
            };
            let transport = if fields.protocol == PROTOCOL_ANY {
                None
            } else {
                Some(TransportProtocolV2::from_raw(fields.protocol))
            };
            let src_ports = if fields.sport_first == 0 && fields.sport_last == 65535 {
                Vec::new()
            } else {
                vec![PortRangeV2::range(
                    fields.sport_first as u16,
                    fields.sport_last as u16,
                )]
            };
            let dst_ports = if fields.dport_first == 0 && fields.dport_last == 65535 {
                Vec::new()
            } else {
                vec![PortRangeV2::range(
                    fields.dport_first as u16,
                    fields.dport_last as u16,
                )]
            };

            let mut src_ip_list_names = Vec::new();
            for &list_idx in &entry.src_ip_lists {
                if let Some(list) = ip_lists.get(list_idx as usize) {
                    src_ip_list_names.push(list.name.clone());
                }
            }
            let mut dst_ip_list_names = Vec::new();
            for &list_idx in &entry.dst_ip_lists {
                if let Some(list) = ip_lists.get(list_idx as usize) {
                    dst_ip_list_names.push(list.name.clone());
                }
            }
            let src_cidrs = if is_wildcard_src {
                Vec::new()
            } else {
                vec![fields.src_cidr.clone()]
            };
            let dst_cidrs = if is_wildcard_dst {
                Vec::new()
            } else {
                vec![fields.dst_cidr.clone()]
            };
            let src_ip_selector = if !src_ip_list_names.is_empty() || !src_cidrs.is_empty() {
                Some(IpSelectorV2 {
                    list_names: src_ip_list_names,
                    cidrs: src_cidrs,
                })
            } else {
                None
            };
            let dst_ip_selector = if !dst_ip_list_names.is_empty() || !dst_cidrs.is_empty() {
                Some(IpSelectorV2 {
                    list_names: dst_ip_list_names,
                    cidrs: dst_cidrs,
                })
            } else {
                None
            };

            // Decode simple v1 hex expressions (domain list / single protocol / sni_absent)
            // when unambiguous, while preserving complex RPN losslessly in `legacy_expression_hex`.
            let mut domain_selector = None;
            let mut l7_protocols = Vec::new();
            let mut ech_only = false;
            let mut quic_v2 = false;
            let mut grpc = false;
            let mut legacy_expression_hex = fields.expression_hex.clone();

            if let Some(hex) = fields.expression_hex.as_deref() {
                if let Ok(bytes) = parse_hex_expression(hex) {
                    // Decode a pure-AND (`0x01`) RPN conjunction of supported single-meaning atoms
                    // without changing semantics:
                    // - at most one L7 protocol (`0x0f`) + any handshake signals (ECH/QUIC_V2/gRPC)
                    // - at most one domain predicate (`0x11`/`0x12` OR `0x10 0x00`, never ANDing
                    //   multiple domain predicates since `DomainSelectorV2` is intra-group OR).
                    // Any other opcode (`OR`/`NOT`/etc.) keeps `legacy_expression_hex` verbatim.
                    let mut pos = 0usize;
                    let mut stack_depth = 0usize;
                    let mut can_flatten = !bytes.is_empty();
                    let mut dec_l7: Vec<String> = Vec::new();
                    let mut dec_ech = false;
                    let mut dec_qv2 = false;
                    let mut dec_grpc = false;
                    let mut dec_domain_list: Option<String> = None;
                    let mut dec_sni_absent = false;
                    while pos < bytes.len() && can_flatten {
                        match bytes[pos] {
                            0x01 => {
                                // RPN_OP_AND
                                if stack_depth < 2 {
                                    can_flatten = false;
                                } else {
                                    stack_depth -= 1;
                                    pos += 1;
                                }
                            }
                            0x11 => {
                                // RPN_OP_DOMAIN_LIST (u8)
                                if pos + 2 > bytes.len()
                                    || dec_domain_list.is_some()
                                    || dec_sni_absent
                                {
                                    can_flatten = false;
                                } else if let Some(list) = v1.lists.get(usize::from(bytes[pos + 1]))
                                {
                                    dec_domain_list = Some(list.name.clone());
                                    stack_depth += 1;
                                    pos += 2;
                                } else {
                                    can_flatten = false;
                                }
                            }
                            0x12 => {
                                // RPN_OP_DOMAIN_LIST_U16 (u16 LE)
                                if pos + 3 > bytes.len()
                                    || dec_domain_list.is_some()
                                    || dec_sni_absent
                                {
                                    can_flatten = false;
                                } else {
                                    let list_idx =
                                        u16::from_le_bytes([bytes[pos + 1], bytes[pos + 2]])
                                            as usize;
                                    if let Some(list) = v1.lists.get(list_idx) {
                                        dec_domain_list = Some(list.name.clone());
                                        stack_depth += 1;
                                        pos += 3;
                                    } else {
                                        can_flatten = false;
                                    }
                                }
                            }
                            0x0f => {
                                // RPN_OP_APP_PROTOCOL (u32 LE)
                                if pos + 5 > bytes.len() {
                                    can_flatten = false;
                                } else {
                                    let id = u32::from_le_bytes([
                                        bytes[pos + 1],
                                        bytes[pos + 2],
                                        bytes[pos + 3],
                                        bytes[pos + 4],
                                    ]);
                                    match id {
                                        APPLICATION_PROTOCOL_ID_ECH_SEEN => dec_ech = true,
                                        APPLICATION_PROTOCOL_ID_QUIC_V2_SEEN => dec_qv2 = true,
                                        APPLICATION_PROTOCOL_ID_GRPC_SEEN => dec_grpc = true,
                                        _ => {
                                            if let Ok(id16) = u16::try_from(id) {
                                                if let Some(key) = l7_protocol_key_from_id(id16) {
                                                    // Multiple L7 protocols in AND cannot be
                                                    // represented by V2's intra-group OR `l7_protocols`.
                                                    if !dec_l7.is_empty()
                                                        && !dec_l7.iter().any(|k| k == key)
                                                    {
                                                        can_flatten = false;
                                                    } else if dec_l7.is_empty() {
                                                        dec_l7.push(key.to_string());
                                                    }
                                                } else {
                                                    can_flatten = false;
                                                }
                                            } else {
                                                can_flatten = false;
                                            }
                                        }
                                    }
                                    stack_depth += 1;
                                    pos += 5;
                                }
                            }
                            0x10 => {
                                // RPN_OP_SNI_ABSENT (u8 flag == 0x00)
                                if pos + 2 > bytes.len()
                                    || bytes[pos + 1] != 0x00
                                    || dec_domain_list.is_some()
                                {
                                    can_flatten = false;
                                } else {
                                    dec_sni_absent = true;
                                    stack_depth += 1;
                                    pos += 2;
                                }
                            }
                            _ => {
                                can_flatten = false;
                            }
                        }
                    }
                    if can_flatten && stack_depth == 1 {
                        l7_protocols = dec_l7;
                        ech_only = dec_ech;
                        quic_v2 = dec_qv2;
                        grpc = dec_grpc;
                        if dec_domain_list.is_some() || dec_sni_absent {
                            domain_selector = Some(DomainSelectorV2 {
                                list_names: dec_domain_list.into_iter().collect(),
                                domains: Vec::new(),
                                sni_absent: dec_sni_absent,
                            });
                        }
                        legacy_expression_hex = None;
                    }
                }
            }

            // Preserve direct OBSERVE/SHADOW bindings from v1 cleanly ONLY when
            // `fields.uid == UID_ANY` and there is no conflicting ENFORCE binding
            // (preserving original V1 `RULE_CONFIG_MODE_CONFLICT` when `fields.uid != UID_ANY`
            // is combined with a `MODE_OBSERVE` binding). When a `UID_ANY` rule has
            // no graph edges, no ENFORCE binding, and exactly one single-UID OBSERVE
            // binding, promote it to a canonical V2 subject-scoped observe rule and
            // consume that redundant binding so UI/V2 edits preserve single-UID scope.
            let observe_bindings: Vec<(usize, u32)> = v1
                .bindings
                .iter()
                .enumerate()
                .filter_map(|(bidx, b)| {
                    (b[2] == super::RULE_CONFIG_KIND_RULE
                        && b[3] == idx as u32
                        && b[4] == super::RULE_CONFIG_MODE_OBSERVE)
                        .then_some((bidx, b[1]))
                })
                .collect();
            let has_observe_binding = !observe_bindings.is_empty();
            let has_enforce_binding = v1.bindings.iter().any(|b| {
                b[2] == super::RULE_CONFIG_KIND_RULE
                    && b[3] == idx as u32
                    && b[4] == super::RULE_CONFIG_MODE_ENFORCE
            });
            let referenced_by_edge = v1
                .edges
                .iter()
                .any(|e| e[1] == super::RULE_CONFIG_KIND_RULE && e[2] == idx as u32);
            let observe = if fields.uid == UID_ANY && has_observe_binding && !has_enforce_binding {
                if !referenced_by_edge
                    && observe_bindings.len() == 1
                    && observe_bindings[0].1 != UID_ANY
                {
                    subject = Some(platform.uid_subject(observe_bindings[0].1));
                    foreign_platform_inactive = false;
                    consumed_bindings.insert(observe_bindings[0].0);
                }
                true
            } else {
                false
            };

            if entry.source == super::STANDARD_PACK_SOURCE
                || entry.source == super::LEGACY_STANDARD_PACK_SOURCE
            {
                standard_present = true;
                standard_action = Some(action);
                standard_observe = has_observe_binding;
            }

            let resource_scope = entry
                .scope_id
                .filter(|&sid| sid != 0)
                .map(|scope_id| ResourceScopeRefV2::ById { scope_id });

            rules.push(PolicyRuleV2 {
                id: format!("rule-{}", idx + 1),
                name: entry.name.clone(),
                source: entry.source.clone(),
                enabled: true,
                priority: fields.priority,
                order: fields.order,
                subject,
                foreign_platform_inactive,
                direction,
                family,
                network_context: (fields.network_context != NETWORK_ANY)
                    .then_some(fields.network_context),
                ifindex: (fields.ifindex != super::IFINDEX_ANY).then_some(fields.ifindex),
                transport,
                src_ports,
                dst_ports,
                domain_selector,
                src_ip_selector,
                dst_ip_selector,
                l7_protocols,
                ech_only,
                quic_v2,
                grpc,
                action,
                observe,
                network_gate: entry.network_gate,
                resource_scope,
                legacy_expression_hex,
                structured_pred: entry.structured_pred.clone(),
                legacy_version: (fields.version != 0).then_some(fields.version),
                legacy_base_version: (fields.base_version != 0).then_some(fields.base_version),
            });
        }

        let mut subscriptions = Vec::new();
        if standard_present {
            subscriptions.push(SubscriptionToggleV2 {
                id: super::STANDARD_PACK_SOURCE.to_string(),
                enabled: true,
                action: standard_action,
                observe: standard_observe,
            });
        }

        let retained_bindings: Vec<[u32; 5]> = v1
            .bindings
            .iter()
            .enumerate()
            .filter_map(|(bidx, &b)| (!consumed_bindings.contains(&bidx)).then_some(b))
            .collect();
        let mut doc = Self {
            format: CONFIG_FORMAT_V2.to_string(),
            schema: RULE_CONFIG_SCHEMA_V2,
            rules,
            domain_lists: v1.lists.clone(),
            ip_lists,
            scopes,
            network_gates: Vec::new(),
            subscriptions,
            dns: None,
            forward_protection_enabled: false,
            over_budget_fail_closed: true,
            groups: v1.groups.clone(),
            edges: v1.edges.clone(),
            bindings: retained_bindings,
        };
        doc.validate_and_normalize(platform)?;
        Ok(doc)
    }

    /// Projects a `RuleDocumentV2` into a legacy `RuleDocument` (v1) view for
    /// transitional rule-form editors. Non-v1 capabilities (named subjects,
    /// `FORWARD`, inline scopes, `network_gates`, `dns`) are preserved on the
    /// authoritative `RuleDocumentV2` via `merge_from_v1_rules`.
    pub fn to_v1_compat(&self) -> RuleDocument {
        self.to_v1_compat_for_platform(None)
    }

    /// Platform-aware variant of [`Self::to_v1_compat`]. When `target_platform`
    /// is supplied, foreign-platform UID subjects (e.g. `linux.uid:*` on Android
    /// or `android.uid:*` on Linux) are omitted even if `validate_and_normalize`
    /// has not been run on `self`.
    pub fn to_v1_compat_for_platform(&self, target_platform: Option<TargetPlatform>) -> RuleDocument {
        let mut lists = self.domain_lists.clone();
        let ip_lists: Vec<IpList> = self
            .ip_lists
            .iter()
            .map(|l| IpList {
                name: l.name.clone(),
                source: l.source.clone(),
                entries: l.entries.clone(),
            })
            .collect();
        let scopes_vec: Vec<ScopeEntry> = self
            .scopes
            .iter()
            .map(|s| ScopeEntry {
                scope_id: s.scope_id,
                mode: s.mode,
                rate_bps: s.rate_bps,
                burst_bytes: s.burst_bytes,
                quota_bytes: s.quota_bytes,
                max_conns: s.max_conns,
                flags: s.flags,
            })
            .collect();
        let mut scopes = scopes_vec;
        // Pre-scan all top-level and explicit inline scope IDs so auto-assigned
        // inline IDs never collide with later explicit IDs or overflow on u32::MAX.
        let mut used_scope_ids: std::collections::BTreeSet<u32> =
            scopes.iter().map(|s| s.scope_id).collect();
        for r in &self.rules {
            if let Some(ResourceScopeRefV2::Inline(spec)) = &r.resource_scope {
                if let Some(id) = spec.scope_id.filter(|&id| id != 0) {
                    used_scope_ids.insert(id);
                }
            }
        }
        let mut next_scope_id: u32 = 1;
        let mut rules = Vec::with_capacity(self.rules.len());
        let mut old_to_new_rule_idx: std::collections::HashMap<u32, u32> =
            std::collections::HashMap::with_capacity(self.rules.len());
        let mut observe_v1_targets: Vec<(u32, u32)> = Vec::new();

        for (idx, r) in self.rules.iter().enumerate() {
            // Never project disabled or foreign-platform-inactive rules into active v1 rules.
            if !r.enabled || r.foreign_platform_inactive {
                continue;
            }
            // Only global (None) or numeric UID subjects matching `target_platform`
            // (when specified) can be represented in v1 without silently widening
            // named app/device/subnet rules to UID_ANY or leaking foreign UIDs.
            let uid = match r.subject.as_deref() {
                None => UID_ANY,
                Some(s) => match parse_subject(s) {
                    Ok(parsed @ (ParsedSubject::AndroidUid(u) | ParsedSubject::LinuxUid(u))) => {
                        if target_platform.is_some_and(|p| parsed.is_foreign_for(p)) {
                            continue;
                        }
                        u
                    }
                    _ => continue,
                },
            };
            // Multi-port rules cannot be represented in v1 without silently dropping port ranges.
            if r.src_ports.len() > 1 || r.dst_ports.len() > 1 {
                continue;
            }
            // Multi-CIDR or combined CIDR+list selectors cannot be represented losslessly in v1
            // without silently dropping CIDRs or inverting OR-vs-AND semantics.
            if let Some(sel) = &r.src_ip_selector {
                if sel.cidrs.len() > 1 || (!sel.cidrs.is_empty() && !sel.list_names.is_empty()) {
                    continue;
                }
                if sel
                    .list_names
                    .iter()
                    .any(|name| !ip_lists.iter().any(|l| l.name == *name))
                {
                    continue;
                }
            }
            if let Some(sel) = &r.dst_ip_selector {
                if sel.cidrs.len() > 1 || (!sel.cidrs.is_empty() && !sel.list_names.is_empty()) {
                    continue;
                }
                if sel
                    .list_names
                    .iter()
                    .any(|name| !ip_lists.iter().any(|l| l.name == *name))
                {
                    continue;
                }
            }
            let has_legacy_expr = r
                .legacy_expression_hex
                .as_deref()
                .is_some_and(|hex| !hex.is_empty() && hex != "-");
            let has_structured_l7_or_domain = r
                .domain_selector
                .as_ref()
                .is_some_and(|d| !d.is_empty())
                || !r.l7_protocols.is_empty()
                || r.ech_only
                || r.quic_v2
                || r.grpc;
            if has_legacy_expr && has_structured_l7_or_domain {
                continue;
            }
            if !has_legacy_expr
                && r.l7_protocols
                    .iter()
                    .any(|name| l7_protocol_or_signal_id_from_name(name).is_none())
            {
                continue;
            }
            if let Some(ds) = &r.domain_selector {
                if ds
                    .list_names
                    .iter()
                    .any(|name| !lists.iter().any(|l| l.name == *name))
                {
                    continue;
                }
                let projected_list_count = lists.len() + usize::from(!ds.domains.is_empty());
                if projected_list_count > (u16::MAX as usize) + 1 {
                    continue;
                }
            }
            let action = match r.action {
                RuleActionV2::Allow => ACTION_ALLOW,
                RuleActionV2::Block | RuleActionV2::Reject => ACTION_DROP,
            };
            let reject_action = (r.action == RuleActionV2::Reject).then_some(true);
            let direction = match r.direction {
                RuleDirectionV2::Any => DIRECTION_ANY,
                RuleDirectionV2::Inbound => DIRECTION_INPUT,
                RuleDirectionV2::Forward => DIRECTION_FORWARD,
                RuleDirectionV2::Outbound => DIRECTION_OUTPUT,
            };
            let protocol = match r.transport {
                None | Some(TransportProtocolV2::Any) => PROTOCOL_ANY,
                Some(TransportProtocolV2::Tcp) => PROTOCOL_TCP,
                Some(TransportProtocolV2::Udp) => PROTOCOL_UDP,
                Some(TransportProtocolV2::Icmp) => PROTOCOL_ICMP,
                Some(TransportProtocolV2::Icmpv6) => PROTOCOL_ICMPV6,
                Some(TransportProtocolV2::Raw(p)) => u32::from(p),
            };
            let (sport_first, sport_last) = r
                .src_ports
                .first()
                .map(|p| (u32::from(p.start), u32::from(p.end)))
                .unwrap_or((0, 65535));
            let (dport_first, dport_last) = r
                .dst_ports
                .first()
                .map(|p| (u32::from(p.start), u32::from(p.end)))
                .unwrap_or((0, 65535));

            let mut domain_list_indices: Vec<usize> = Vec::new();
            let mut sni_absent = false;
            if let Some(ds) = &r.domain_selector {
                sni_absent = ds.sni_absent;
                for name in &ds.list_names {
                    if let Some(pos) = lists.iter().position(|l| l.name == *name) {
                        domain_list_indices.push(pos);
                    }
                }
                if !ds.domains.is_empty() {
                    let synth_name = format!("__inline_dom_{}", idx + 1);
                    let pos = lists.len();
                    lists.push(DomainList {
                        name: synth_name,
                        source: r.source.clone(),
                        syntax: DomainListSyntax::Native,
                        entries: ds
                            .domains
                            .iter()
                            .map(|d| {
                                if let Some(suffix) = d.strip_prefix("*.") {
                                    format!("descendants {suffix}")
                                } else {
                                    format!("exact {d}")
                                }
                            })
                            .collect(),
                    });
                    domain_list_indices.push(pos);
                }
            }
            let expression_hex = if has_legacy_expr {
                r.legacy_expression_hex.clone()
            } else {
                fn encode_app_proto_rpn(id: u32) -> String {
                    let b = id.to_le_bytes();
                    format!("0f{:02x}{:02x}{:02x}{:02x}", b[0], b[1], b[2], b[3])
                }
                fn fold_rpn(items: &[String], op_hex: &str) -> Option<String> {
                    let first = items.first()?;
                    let mut acc = first.clone();
                    for item in &items[1..] {
                        acc.push_str(item);
                        acc.push_str(op_hex);
                    }
                    Some(acc)
                }

                let mut domain_or_parts: Vec<String> = Vec::new();
                for &dom_idx in &domain_list_indices {
                    if dom_idx <= u8::MAX as usize {
                        domain_or_parts.push(format!("11{:02x}", dom_idx));
                    } else if dom_idx <= u16::MAX as usize {
                        let b = (dom_idx as u16).to_le_bytes();
                        domain_or_parts.push(format!("12{:02x}{:02x}", b[0], b[1]));
                    }
                }
                if sni_absent {
                    // RPN_OP_SNI_ABSENT (0x10) + u8 flag (0x00)
                    domain_or_parts.push("1000".to_string());
                }

                let mut l7_or_parts: Vec<String> = Vec::new();
                for name in &r.l7_protocols {
                    if let Some(id) = l7_protocol_or_signal_id_from_name(name) {
                        l7_or_parts.push(encode_app_proto_rpn(u32::from(id)));
                    }
                }

                let mut and_parts: Vec<String> = Vec::new();
                if let Some(dom_expr) = fold_rpn(&domain_or_parts, "02") {
                    and_parts.push(dom_expr);
                }
                if let Some(l7_expr) = fold_rpn(&l7_or_parts, "02") {
                    and_parts.push(l7_expr);
                }
                if r.ech_only {
                    and_parts.push(encode_app_proto_rpn(APPLICATION_PROTOCOL_ID_ECH_SEEN));
                }
                if r.quic_v2 {
                    and_parts.push(encode_app_proto_rpn(APPLICATION_PROTOCOL_ID_QUIC_V2_SEEN));
                }
                if r.grpc {
                    and_parts.push(encode_app_proto_rpn(APPLICATION_PROTOCOL_ID_GRPC_SEEN));
                }
                // RPN_OP_AND (0x01) conjoins independent top-level clauses.
                fold_rpn(&and_parts, "01")
            };

            let default_cidr = match r.family {
                None | Some(IpFamily::Any) => "*".to_string(),
                Some(IpFamily::V4) => "0.0.0.0/0".to_string(),
                Some(IpFamily::V6) => "::/0".to_string(),
            };
            let src_cidr = r
                .src_ip_selector
                .as_ref()
                .and_then(|s| s.cidrs.first().cloned())
                .unwrap_or_else(|| default_cidr.clone());
            let dst_cidr = r
                .dst_ip_selector
                .as_ref()
                .and_then(|s| s.cidrs.first().cloned())
                .unwrap_or(default_cidr);
            let src_ip_lists: Vec<u32> = r
                .src_ip_selector
                .as_ref()
                .map(|s| {
                    s.list_names
                        .iter()
                        .filter_map(|name| {
                            ip_lists
                                .iter()
                                .position(|l| l.name == *name)
                                .and_then(|p| u32::try_from(p).ok())
                        })
                        .collect()
                })
                .unwrap_or_default();
            let dst_ip_lists: Vec<u32> = r
                .dst_ip_selector
                .as_ref()
                .map(|s| {
                    s.list_names
                        .iter()
                        .filter_map(|name| {
                            ip_lists
                                .iter()
                                .position(|l| l.name == *name)
                                .and_then(|p| u32::try_from(p).ok())
                        })
                        .collect()
                })
                .unwrap_or_default();

            let scope_id = match &r.resource_scope {
                None => None,
                Some(ResourceScopeRefV2::ById { scope_id }) => Some(*scope_id),
                Some(ResourceScopeRefV2::Inline(spec)) => {
                    let sid = match spec.scope_id.filter(|&id| id != 0) {
                        Some(explicit) => explicit,
                        None => match allocate_inline_scope_id(&mut used_scope_ids, &mut next_scope_id) {
                            Ok(allocated) => allocated,
                            Err(_) => continue,
                        },
                    };
                    if !scopes.iter().any(|sc| sc.scope_id == sid) {
                        scopes.push(ScopeEntry {
                            scope_id: sid,
                            mode: spec.mode,
                            rate_bps: spec.rate_bps,
                            burst_bytes: spec.burst_bytes,
                            quota_bytes: spec.quota_bytes,
                            max_conns: spec.max_conns,
                            flags: spec.flags,
                        });
                    }
                    Some(sid)
                }
            };

            // Under the V1 contract, observe/shadow rules must set `fields.uid = UID_ANY`
            // and carry the target UID in a `RULE_CONFIG_MODE_OBSERVE` binding; setting
            // both `fields.uid != UID_ANY` and a `MODE_OBSERVE` binding triggers
            // `RULE_CONFIG_MODE_CONFLICT` during compilation.
            let fields_uid = if r.observe { UID_ANY } else { uid };
            let fields = DirectRuleFields {
                uid: fields_uid,
                priority: r.priority,
                order: r.order,
                action,
                protocol,
                direction,
                network_context: r.network_context.unwrap_or(NETWORK_ANY),
                ifindex: r.ifindex.unwrap_or(super::IFINDEX_ANY),
                src_cidr,
                dst_cidr,
                sport_first,
                sport_last,
                dport_first,
                dport_last,
                expression_hex,
                version: r.legacy_version.unwrap_or(0),
                base_version: r.legacy_base_version.unwrap_or(0),
            };
            let v1_idx = rules.len() as u32;
            old_to_new_rule_idx.insert(idx as u32, v1_idx);
            rules.push(RuleEntry {
                name: r.name.clone(),
                source: r.source.clone(),
                definition: fields.format(),
                network_gate: r.network_gate,
                reject_action,
                scope_id,
                src_ip_lists,
                dst_ip_lists,
                structured_pred: r.structured_pred.clone(),
            });

            if r.observe {
                observe_v1_targets.push((v1_idx, uid));
            }
        }

        // Remap graph edges and bindings to surviving v1 rule indices; drop references to
        // rules that were omitted from the v1 projection.
        let edges: Vec<[u32; 3]> = self
            .edges
            .iter()
            .filter_map(|&e| {
                if e[1] == super::RULE_CONFIG_KIND_RULE {
                    old_to_new_rule_idx
                        .get(&e[2])
                        .map(|&new_idx| [e[0], e[1], new_idx])
                } else {
                    Some(e)
                }
            })
            .collect();
        let mut bindings: Vec<[u32; 5]> = self
            .bindings
            .iter()
            .filter_map(|&b| {
                if b[2] == super::RULE_CONFIG_KIND_RULE {
                    old_to_new_rule_idx
                        .get(&b[3])
                        .map(|&new_idx| [b[0], b[1], b[2], new_idx, b[4]])
                } else {
                    Some(b)
                }
            })
            .collect();
        let mut next_binding_id = bindings
            .iter()
            .map(|b| b[0])
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        for (v1_idx, uid) in observe_v1_targets {
            if !bindings.iter().any(|b| {
                b[2] == super::RULE_CONFIG_KIND_RULE
                    && b[3] == v1_idx
                    && b[4] == super::RULE_CONFIG_MODE_OBSERVE
            }) {
                bindings.push([
                    next_binding_id,
                    uid,
                    super::RULE_CONFIG_KIND_RULE,
                    v1_idx,
                    super::RULE_CONFIG_MODE_OBSERVE,
                ]);
                next_binding_id = next_binding_id.saturating_add(1);
            }
        }

        RuleDocument {
            format: CONFIG_FORMAT_V1.to_string(),
            rules,
            groups: self.groups.clone(),
            edges,
            bindings,
            lists,
            ip_lists: (!ip_lists.is_empty()).then_some(ip_lists),
            scopes: (!scopes.is_empty()).then_some(scopes),
        }
    }

    /// Merges edits made through a transitional v1 `RuleDocument` form back into
    /// this `RuleDocumentV2`, preserving v2-only top-level settings (`network_gates`,
    /// `dns`, `forward_protection_enabled`, `subscriptions`).
    pub fn merge_from_v1_rules(
        &self,
        v1: &RuleDocument,
        platform: TargetPlatform,
    ) -> Result<Self, RuleValidationError> {
        let mut next = Self::from_v1(v1, platform)?;
        next.network_gates = self.network_gates.clone();
        next.dns = self.dns.clone();
        next.forward_protection_enabled = self.forward_protection_enabled;
        next.over_budget_fail_closed = self.over_budget_fail_closed;
        if next.subscriptions.is_empty() && !self.subscriptions.is_empty() {
            next.subscriptions = self.subscriptions.clone();
        }
        next.validate_and_normalize(platform)?;
        Ok(next)
    }

    pub fn to_json_string(&self) -> Result<String, RuleValidationError> {
        serde_json::to_string(self).map_err(|e| {
            RuleValidationError::new(format!("serialize sakamoto-config-v2: {e}"), None)
        })
    }

    pub fn to_pretty_json(&self) -> Result<String, RuleValidationError> {
        serde_json::to_string_pretty(self).map_err(|e| {
            RuleValidationError::new(format!("serialize sakamoto-config-v2: {e}"), None)
        })
    }

    /// Convert a domain list into native-v1 entries helper (supports `*.foo.com` and exact `foo.com`).
    pub fn domain_list_from_patterns(
        name: String,
        source: String,
        patterns: &[String],
    ) -> DomainList {
        let entries = patterns
            .iter()
            .filter_map(|p| {
                let t = p.trim();
                if t.is_empty() {
                    return None;
                }
                if let Some(suffix) = t.strip_prefix("*.") {
                    Some(format!("descendants {}", suffix.to_ascii_lowercase()))
                } else {
                    Some(format!("exact {}", t.to_ascii_lowercase()))
                }
            })
            .collect();
        DomainList {
            name,
            source,
            syntax: DomainListSyntax::Native,
            entries,
        }
    }
}

fn allocate_inline_scope_id(
    used_scope_ids: &mut std::collections::BTreeSet<u32>,
    next_scope_id: &mut u32,
) -> Result<u32, &'static str> {
    let mut candidate = *next_scope_id;
    while used_scope_ids.contains(&candidate) {
        candidate = candidate
            .checked_add(1)
            .ok_or("inline scope_id space exhausted")?;
    }
    used_scope_ids.insert(candidate);
    *next_scope_id = candidate.saturating_add(1);
    Ok(candidate)
}

#[cfg(test)]
mod r1_regression_tests {
    use super::*;
    use crate::rule_model::standard::{
        StandardRuleAction, inspect_standard_mode_v2, remove_standard_mode_v2,
    };
    use crate::rule_model::{
        DomainList, DomainListSyntax, RULE_CONFIG_KIND_RULE, RULE_CONFIG_MODE_OBSERVE,
        RuleDocument, RuleEntry, STANDARD_PACK_SOURCE,
    };

    #[test]
    fn v1_rpn_opcodes_and_ipv4_family_preserved_in_from_v1_and_to_v1_compat() {
        // 1. Pure conjunction: APP_PROTOCOL(TLS) AND ECH_SEEN(3001) AND DOMAIN_LIST_U16(0)
        //    with 0.0.0.0/0 (IPv4-only!).
        let tls_id = u32::from(l7_protocol_id_from_name("tls").expect("tls id"));
        let mut rpn1 = Vec::new();
        rpn1.push(0x0f);
        rpn1.extend_from_slice(&tls_id.to_le_bytes()); // TLS
        rpn1.push(0x0f);
        rpn1.extend_from_slice(&3001u32.to_le_bytes()); // ECH_SEEN
        rpn1.push(0x01); // AND
        rpn1.push(0x12);
        rpn1.extend_from_slice(&0u16.to_le_bytes()); // DOMAIN_LIST_U16(0)
        rpn1.push(0x01); // AND
        let rpn1_hex: String = rpn1.iter().map(|b| format!("{b:02x}")).collect();

        // 2. Pure conjunction: APP_PROTOCOL(TLS) AND SNI_ABSENT(0x10 0x00)
        let mut rpn2 = Vec::new();
        rpn2.push(0x0f);
        rpn2.extend_from_slice(&tls_id.to_le_bytes());
        rpn2.push(0x10);
        rpn2.push(0x00);
        rpn2.push(0x01);
        let rpn2_hex: String = rpn2.iter().map(|b| format!("{b:02x}")).collect();

        // 3. Complex RPN with NOT (0x03): must stay verbatim in legacy_expression_hex
        let complex_hex = "110003"; // NOT DOMAIN_LIST(0)

        let mut v1 = RuleDocument::default();
        v1.lists.push(DomainList {
            name: "corp".into(),
            source: "user".into(),
            syntax: DomainListSyntax::Native,
            entries: vec!["exact example.com".into()],
        });
        v1.rules.push(RuleEntry::new(
            "ipv4-rpn",
            "user",
            format!(
                "1 0 1000 4294967295 4294967295 10 0 6 3 2 0.0.0.0/0 0.0.0.0/0 0 65535 443 443 {rpn1_hex}"
            ),
        ));
        v1.rules.push(RuleEntry::new(
            "ipv6-sni-absent",
            "user",
            format!(
                "2 0 1000 4294967295 4294967295 11 1 6 3 2 ::/0 ::/0 0 65535 443 443 {rpn2_hex}"
            ),
        ));
        v1.rules.push(RuleEntry::new(
            "dual-stack-not",
            "user",
            format!(
                "3 0 1000 4294967295 4294967295 12 2 6 3 2 * * 0 65535 443 443 {complex_hex}"
            ),
        ));

        let v2 = RuleDocumentV2::from_v1(&v1, TargetPlatform::Linux).unwrap();
        // Rule 0: IPv4-only + TLS + ECH + corp domain list
        assert_eq!(v2.rules[0].family, Some(IpFamily::V4));
        assert_eq!(v2.rules[0].l7_protocols, vec!["tls".to_string()]);
        assert!(v2.rules[0].ech_only);
        let dsel0 = v2.rules[0]
            .domain_selector
            .as_ref()
            .expect("domain selector extracted");
        assert!(!dsel0.sni_absent);
        assert_eq!(dsel0.list_names, vec!["corp".to_string()]);
        assert!(v2.rules[0].legacy_expression_hex.is_none());

        // Rule 1: IPv6-only + TLS + sni_absent
        assert_eq!(v2.rules[1].family, Some(IpFamily::V6));
        assert_eq!(v2.rules[1].l7_protocols, vec!["tls".to_string()]);
        assert!(v2.rules[1].domain_selector.as_ref().unwrap().sni_absent);

        // Rule 2: dual-stack + complex NOT RPN preserved verbatim
        assert_eq!(v2.rules[2].family, None);
        assert_eq!(
            v2.rules[2].legacy_expression_hex.as_deref(),
            Some(complex_hex)
        );

        // Round-trip back via to_v1_compat: must use AND(0x01), APP_PROTOCOL(0x0f),
        // SNI_ABSENT(0x10), DOMAIN_LIST(0x11) and NEVER emit OR(0x02) for conjunction!
        let back = v2.to_v1_compat();
        let decode = |hex: &str| -> Vec<u8> {
            (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex"))
                .collect()
        };
        let back0_hex = DirectRuleFields::parse(&back.rules[0].definition)
            .unwrap()
            .expression_hex
            .expect("rebuilt rpn0 hex");
        let back0 = decode(&back0_hex);
        assert!(back0.contains(&0x0f), "missing APP_PROTOCOL 0x0f");
        assert!(back0.contains(&0x11), "missing DOMAIN_LIST 0x11");
        assert!(back0.contains(&0x01), "missing AND 0x01");
        assert!(
            !back0.contains(&0x02),
            "must not emit OR 0x02 for conjunction: {back0_hex}"
        );

        let back1_hex = DirectRuleFields::parse(&back.rules[1].definition)
            .unwrap()
            .expression_hex
            .expect("rebuilt rpn1 hex");
        let back1 = decode(&back1_hex);
        assert!(back1.contains(&0x0f), "missing APP_PROTOCOL 0x0f");
        assert!(back1.contains(&0x10), "missing SNI_ABSENT 0x10");
        assert!(back1.contains(&0x01), "missing AND 0x01");
        assert!(
            !back1.contains(&0x02),
            "must not emit OR 0x02 for conjunction: {back1_hex}"
        );
    }

    #[test]
    fn v1_standard_shadow_mode_preserved_and_remove_preserves_non_standard_lists() {
        let mut v1 = RuleDocument::default();
        v1.lists.push(DomainList {
            name: "std-ads".into(),
            source: STANDARD_PACK_SOURCE.into(),
            syntax: DomainListSyntax::Native,
            entries: vec!["exact ads.example".into()],
        });
        v1.lists.push(DomainList {
            name: "user-list".into(),
            source: "user".into(),
            syntax: DomainListSyntax::Native,
            entries: vec!["exact keep.example".into()],
        });
        let std_rule = RuleEntry::new(
            "Standard Ads",
            STANDARD_PACK_SOURCE,
            "1 0 4294967295 4294967295 4294967295 200 0 0 3 2 * * 0 65535 0 65535 1100",
        );
        v1.rules.push(std_rule);
        v1.bindings
            .push([0, 0, RULE_CONFIG_KIND_RULE, 0, RULE_CONFIG_MODE_OBSERVE]);

        let user_rule = RuleEntry::new(
            "Keep Me",
            "user",
            "2 0 1000 4294967295 4294967295 10 1 6 3 1 * * 0 65535 443 443 1101",
        );
        v1.rules.push(user_rule);

        let v2 = RuleDocumentV2::from_v1(&v1, TargetPlatform::Linux).unwrap();
        assert!(v2.rules[0].observe);
        assert_eq!(
            inspect_standard_mode_v2(&v2).installed_action,
            Some(StandardRuleAction::Shadow)
        );

        let cleaned = remove_standard_mode_v2(&v2).unwrap();
        assert_eq!(inspect_standard_mode_v2(&cleaned).installed_action, None);
        assert_eq!(cleaned.rules.len(), 1);
        assert_eq!(cleaned.rules[0].name, "Keep Me");
        assert_eq!(cleaned.domain_lists.len(), 1);
        assert_eq!(cleaned.domain_lists[0].name, "user-list");
    }

    #[test]
    fn inline_resource_scope_validation_rejects_invalid_and_conflicts() {
        // Invalid inline scope (zero rate/burst/quota/max_conns) rejected
        let mut doc = RuleDocumentV2::empty();
        let mut r = PolicyRuleV2::new("bad-scope", "user");
        r.resource_scope = Some(ResourceScopeRefV2::Inline(ResourceScopeSpecV2 {
            scope_id: None,
            mode: 0,
            rate_bps: 0,
            burst_bytes: 0,
            quota_bytes: 0,
            max_conns: 0,
            flags: 0,
        }));
        doc.rules.push(r);
        assert!(doc.validate_and_normalize(TargetPlatform::Linux).is_err());

        // Explicit conflicting scope_id with different params rejected
        let mut doc2 = RuleDocumentV2::empty();
        doc2.scopes.push(ScopeEntry {
            scope_id: 5,
            mode: 0,
            rate_bps: 100_000,
            burst_bytes: 65_536,
            quota_bytes: 0,
            max_conns: 0,
            flags: 0,
        });
        let mut r2 = PolicyRuleV2::new("conflict-scope", "user");
        r2.resource_scope = Some(ResourceScopeRefV2::Inline(ResourceScopeSpecV2 {
            scope_id: Some(5),
            mode: 0,
            rate_bps: 200_000,
            burst_bytes: 65_536,
            quota_bytes: 0,
            max_conns: 0,
            flags: 0,
        }));
        doc2.rules.push(r2);
        assert!(doc2.validate_and_normalize(TargetPlatform::Linux).is_err());
    }

    #[test]
    fn to_v1_compat_observe_binding_and_out_of_order_inline_scope_ids() {
        // 1. Observe binding emits valid RULE_CONFIG_KIND_RULE (1) + RULE_CONFIG_MODE_OBSERVE (1)
        // and round-trips through from_v1 with observe == true.
        let mut doc = RuleDocumentV2::empty();
        let mut obs_rule = PolicyRuleV2::new("obs-tcp", "user");
        obs_rule.subject = Some("linux.uid:1000".into());
        obs_rule.action = RuleActionV2::Block;
        obs_rule.observe = true;
        obs_rule.resource_scope = Some(ResourceScopeRefV2::Inline(ResourceScopeSpecV2 {
            scope_id: None, // Auto-allocated: must skip explicit ID 1 used by rule #2!
            mode: 0,
            rate_bps: 100_000,
            burst_bytes: 32_768,
            quota_bytes: 0,
            max_conns: 4,
            flags: 0,
        }));
        doc.rules.push(obs_rule);

        let mut explicit_one = PolicyRuleV2::new("explicit-scope-1", "user");
        explicit_one.subject = Some("linux.uid:1001".into());
        explicit_one.action = RuleActionV2::Allow;
        explicit_one.resource_scope = Some(ResourceScopeRefV2::Inline(ResourceScopeSpecV2 {
            scope_id: Some(1),
            mode: 0,
            rate_bps: 200_000,
            burst_bytes: 65_536,
            quota_bytes: 0,
            max_conns: 8,
            flags: 0,
        }));
        doc.rules.push(explicit_one);

        let mut explicit_max = PolicyRuleV2::new("explicit-scope-max", "user");
        explicit_max.subject = Some("linux.uid:1002".into());
        explicit_max.action = RuleActionV2::Allow;
        explicit_max.resource_scope = Some(ResourceScopeRefV2::Inline(ResourceScopeSpecV2 {
            scope_id: Some(u32::MAX),
            mode: 0,
            rate_bps: 300_000,
            burst_bytes: 65_536,
            quota_bytes: 0,
            max_conns: 12,
            flags: 0,
        }));
        doc.rules.push(explicit_max);

        let mut auto_after_max = PolicyRuleV2::new("auto-after-max", "user");
        auto_after_max.subject = Some("linux.uid:1003".into());
        auto_after_max.action = RuleActionV2::Allow;
        auto_after_max.resource_scope = Some(ResourceScopeRefV2::Inline(ResourceScopeSpecV2 {
            scope_id: None, // Must pick 3 without overflowing u32::MAX!
            mode: 0,
            rate_bps: 400_000,
            burst_bytes: 65_536,
            quota_bytes: 0,
            max_conns: 16,
            flags: 0,
        }));
        doc.rules.push(auto_after_max);

        doc.validate_and_normalize(TargetPlatform::Linux).unwrap();
        let compat = doc.to_v1_compat();

        // Check observe rule fields.uid == UID_ANY and binding encoding:
        // [id, uid=1000, kind=1(RULE), target=0, mode=1(OBSERVE)]
        let parsed_r0 = DirectRuleFields::parse(&compat.rules[0].definition).unwrap();
        assert_eq!(parsed_r0.uid, UID_ANY);
        assert_eq!(compat.bindings.len(), 1);
        assert_eq!(compat.bindings[0][1], 1000);
        assert_eq!(compat.bindings[0][2], crate::RULE_CONFIG_KIND_RULE);
        assert_eq!(compat.bindings[0][3], 0);
        assert_eq!(compat.bindings[0][4], crate::RULE_CONFIG_MODE_OBSERVE);

        // All 4 distinct inline scopes preserved without collision or overflow
        let scopes = compat.scopes.as_ref().expect("inline scopes emitted");
        assert_eq!(scopes.len(), 4);
        let ids: Vec<u32> = scopes.iter().map(|s| s.scope_id).collect();
        assert!(ids.contains(&1));
        assert!(ids.contains(&2));
        assert!(ids.contains(&3));
        assert!(ids.contains(&u32::MAX));

        // Round-trip back to V2: observe == true AND subject == Some("linux.uid:1000")
        // must be promoted cleanly with the single-UID observe binding consumed.
        let roundtrip = RuleDocumentV2::from_v1(&compat, TargetPlatform::Linux).unwrap();
        assert!(
            roundtrip.rules[0].observe,
            "observe flag must round-trip via to_v1_compat -> from_v1"
        );
        assert_eq!(
            roundtrip.rules[0].subject.as_deref(),
            Some("linux.uid:1000"),
            "single-UID observe binding must promote back to rule.subject"
        );
        assert!(
            roundtrip.bindings.is_empty(),
            "promoted single-UID observe binding must be consumed"
        );
        assert!(!roundtrip.rules[1].observe);
    }

    #[test]
    fn to_v1_compat_omits_disabled_foreign_named_and_non_lossless_rules_without_inversion() {
        let mut doc = RuleDocumentV2::empty();

        // 0: Disabled rule -> MUST NOT be emitted into v1
        let mut disabled = PolicyRuleV2::new("disabled-block", "user");
        disabled.enabled = false;
        disabled.subject = Some("linux.uid:1000".into());
        disabled.action = RuleActionV2::Block;
        doc.rules.push(disabled);

        // 1: Foreign-platform rule -> MUST NOT be emitted into v1
        let mut foreign = PolicyRuleV2::new("foreign-android", "user");
        foreign.subject = Some("android.uid:10123".into());
        foreign.foreign_platform_inactive = true;
        foreign.action = RuleActionV2::Block;
        doc.rules.push(foreign);

        // 2: Named app subject -> MUST NOT widen to UID_ANY
        let mut named_app = PolicyRuleV2::new("firefox-block", "user");
        named_app.subject = Some("linux.app:org.mozilla.firefox".into());
        named_app.action = RuleActionV2::Block;
        doc.rules.push(named_app);

        // 3: Device IP subject -> MUST NOT widen to UID_ANY
        let mut device_rule = PolicyRuleV2::new("device-allow", "user");
        device_rule.subject = Some("device.ip:192.168.1.50".into());
        device_rule.action = RuleActionV2::Allow;
        doc.rules.push(device_rule);

        // 4: Subnet subject -> MUST NOT widen to UID_ANY
        let mut subnet_rule = PolicyRuleV2::new("subnet-block", "user");
        subnet_rule.subject = Some("subnet:192.168.1.0/24".into());
        subnet_rule.action = RuleActionV2::Block;
        doc.rules.push(subnet_rule);

        // 5: Multi-port rule -> MUST NOT silently drop extra port range
        let mut multi_port = PolicyRuleV2::new("multi-port", "user");
        multi_port.subject = Some("linux.uid:1000".into());
        multi_port.dst_ports = vec![PortRangeV2::single(80), PortRangeV2::single(443)];
        doc.rules.push(multi_port);

        // 6: Multi-CIDR rule -> MUST NOT silently drop extra CIDR
        let mut multi_cidr = PolicyRuleV2::new("multi-cidr", "user");
        multi_cidr.subject = Some("linux.uid:1000".into());
        multi_cidr.dst_ip_selector = Some(IpSelectorV2 {
            list_names: Vec::new(),
            cidrs: vec!["10.0.0.0/8".into(), "172.16.0.0/12".into()],
        });
        doc.rules.push(multi_cidr);

        // 7: Valid surviving observe rule -> MUST survive with remapped binding index 0
        let mut survivor = PolicyRuleV2::new("valid-uid-observe", "user");
        survivor.subject = Some("linux.uid:1005".into());
        survivor.action = RuleActionV2::Block;
        survivor.observe = true;
        doc.rules.push(survivor);

        doc.groups.push(1);
        doc.edges.push([1, RULE_CONFIG_KIND_RULE, 0]); // points to skipped rule 0 -> dropped
        doc.edges.push([1, RULE_CONFIG_KIND_RULE, 7]); // points to surviving rule 7 -> remapped to 0

        let compat = doc.to_v1_compat();
        assert_eq!(compat.rules.len(), 1, "only lossless active UID rule may survive");
        assert_eq!(compat.rules[0].name, "valid-uid-observe");
        assert_eq!(compat.edges, vec![[1, RULE_CONFIG_KIND_RULE, 0]]);
        assert_eq!(compat.bindings.len(), 1);
        assert_eq!(compat.bindings[0][1], 1005);
        assert_eq!(compat.bindings[0][3], 0);
        assert_eq!(compat.bindings[0][4], RULE_CONFIG_MODE_OBSERVE);

        // Platform-aware to_v1_compat_for_platform filters foreign UIDs even when
        // validate_and_normalize was bypassed (`foreign_platform_inactive == false`).
        let mut unnormalized = RuleDocumentV2::empty();
        let mut r_linux = PolicyRuleV2::new("linux-uid-raw", "user");
        r_linux.subject = Some("linux.uid:1000".into());
        let mut r_android = PolicyRuleV2::new("android-uid-raw", "user");
        r_android.subject = Some("android.uid:10150".into());
        unnormalized.rules.push(r_linux);
        unnormalized.rules.push(r_android);

        let android_v1 = unnormalized.to_v1_compat_for_platform(Some(TargetPlatform::Android));
        assert_eq!(android_v1.rules.len(), 1);
        assert_eq!(android_v1.rules[0].name, "android-uid-raw");
        assert!(android_v1.rules[0].definition.contains("10150"));

        let linux_v1 = unnormalized.to_v1_compat_for_platform(Some(TargetPlatform::Linux));
        assert_eq!(linux_v1.rules.len(), 1);
        assert_eq!(linux_v1.rules[0].name, "linux-uid-raw");
        assert!(linux_v1.rules[0].definition.contains("1000"));
    }

    #[test]
    fn over_budget_fail_closed_defaults_true_for_legacy_v2_json() {
        let legacy_json = r#"{"format":"sakamoto-config-v2","schema":4,"rules":[]}"#;
        let doc: RuleDocumentV2 = serde_json::from_str(legacy_json).unwrap();
        assert!(doc.over_budget_fail_closed);

        let disabled_json =
            r#"{"format":"sakamoto-config-v2","schema":4,"rules":[],"over_budget_fail_closed":false}"#;
        let doc_off: RuleDocumentV2 = serde_json::from_str(disabled_json).unwrap();
        assert!(!doc_off.over_budget_fail_closed);

        // Exhausted inline scope_id allocator at u32::MAX must return Err instead of silently reusing u32::MAX.
        let mut used = std::collections::BTreeSet::new();
        used.insert(u32::MAX);
        let mut next = u32::MAX;
        assert!(
            allocate_inline_scope_id(&mut used, &mut next).is_err(),
            "must return Err when u32::MAX is already used"
        );
        // When u32::MAX is still free, allocating it once succeeds and a second call fails.
        let mut used2 = std::collections::BTreeSet::new();
        let mut next2 = u32::MAX;
        assert_eq!(allocate_inline_scope_id(&mut used2, &mut next2), Ok(u32::MAX));
        assert!(allocate_inline_scope_id(&mut used2, &mut next2).is_err());
    }
}
