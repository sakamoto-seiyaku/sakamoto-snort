use super::{
    normalize_dst_cidr_pair, DirectRuleFields, RuleDocument, RuleEntry, ACTION_ALLOW, ACTION_DROP,
    CONFIG_FORMAT_V1, DIRECTION_ANY, DIRECTION_INPUT, DIRECTION_OUTPUT, IFINDEX_ANY, MAX_RULES,
    NETWORK_ANY, PROTOCOL_ANY, PROTOCOL_TCP, PROTOCOL_UDP, UID_ANY,
};
use sakamoto_control_ipc::{
    l7_protocol_id_from_name, l7_protocol_key_from_id, parse_port_spec,
    remove_rule_and_remap_indices, remove_rule_v2_and_remap_indices, rule_observe_uid,
    set_rule_observe_binding, subject, validate_ascii_domain, validate_metadata_field,
    ActivityItem, DomainSelectorV2, IpSelectorV2, NetworkContext, PolicyRuleV2, PortRangeV2,
    ResourceScopeRefV2, ResourceScopeSpecV2, RuleActionV2, RuleDirectionV2, RuleDocumentV2,
    TargetPlatform, TransportProtocolV2, CONFIG_FORMAT_V2, RULE_CONFIG_KIND_RULE,
    RULE_CONFIG_MODE_OBSERVE, RULE_CONFIG_SCHEMA_V2, RULE_METADATA_NAME_BYTES,
    RULE_METADATA_SOURCE_BYTES,
};
use std::collections::BTreeMap;
use std::net::IpAddr;

pub const USER_RULE_SOURCE: &str = "sakamoto-ui";

/// Rate unit for inline `ResourceScopeSpecV2` configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RateUnit {
    Kbps,
    Mbps,
}

impl RateUnit {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Kbps => "KB/s",
            Self::Mbps => "Mbps",
        }
    }
}

/// Byte quota unit for inline `ResourceScopeSpecV2` configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuotaUnit {
    Mb,
    Gb,
}

impl QuotaUnit {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Mb => "MB",
            Self::Gb => "GB",
        }
    }
}

/// Prefill payload sent from Tab 2 Activity ("以此创建规则") into the Tab 3 V3
/// structured rule editor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RulePrefill {
    pub name: String,
    pub subject: Option<String>,
    pub direction: RuleDirectionV2,
    pub transport: TransportProtocolV2,
    pub dst_cidr: String,
    pub dst_port: String,
    pub domains: Vec<String>,
    pub l7_protocols: Vec<String>,
    pub ech_only: bool,
    pub quic_v2: bool,
    pub grpc: bool,
}

/// Resolve the canonical `Application Subject` to target when creating a rule
/// from an [`ActivityItem`].
///
/// Strict UID-0 isolation:
/// - Explicit `"unknown"` or sentinel (`4294967295`) subjects ALWAYS return
///   `None` and NEVER fall back to `item.uid` (preventing default/zero UIDs
///   from turning into `root` / `*.uid:0` rules).
/// - Non-UID canonical subjects (`linux.svc:*`, `subnet:*`, `device.ip:*`,
///   `linux.app:*`, `android.app:*`, etc.) are preserved verbatim.
/// - Genuine UID 0 is preserved when `subject` is `linux.uid:0`/`android.uid:0`
///   or when `subject` is empty and `raw_uid == Some(0)`.
pub fn resolve_activity_rule_subject(
    item: &ActivityItem,
    platform: TargetPlatform,
) -> Option<String> {
    let raw_sub = item.subject.trim();
    if !raw_sub.is_empty() {
        if crate::shared::formatting::is_unknown_subject(raw_sub)
            || crate::shared::formatting::is_sentinel_uid_subject(raw_sub)
        {
            return None;
        }
        return match subject::parse_subject(raw_sub) {
            Ok(subject::ParsedSubject::AndroidUid(u) | subject::ParsedSubject::LinuxUid(u))
                if u == UID_ANY =>
            {
                None
            }
            Ok(parsed) => Some(parsed.canonical()),
            Err(_) => None,
        };
    }
    if let Some(raw_uid) = item.raw_uid {
        return (raw_uid != UID_ANY).then(|| platform.uid_subject(raw_uid));
    }
    if item.uid != UID_ANY && item.uid != 0 {
        Some(platform.uid_subject(item.uid))
    } else {
        None
    }
}

impl RulePrefill {
    pub fn from_activity(item: &ActivityItem, platform: TargetPlatform) -> Self {
        let subject = resolve_activity_rule_subject(item, platform);
        let direction = if subject
            .as_deref()
            .is_some_and(|s| s.starts_with("device.ip:") || s.starts_with("subnet:"))
        {
            RuleDirectionV2::Forward
        } else {
            match item.direction {
                1 => RuleDirectionV2::Inbound,
                2 => RuleDirectionV2::Forward,
                3 => RuleDirectionV2::Outbound,
                _ => RuleDirectionV2::Outbound,
            }
        };
        let transport = match item.protocol {
            6 => TransportProtocolV2::Tcp,
            17 => TransportProtocolV2::Udp,
            1 => TransportProtocolV2::Icmp,
            58 => TransportProtocolV2::Icmpv6,
            _ => TransportProtocolV2::Any,
        };
        let domain = item
            .domain
            .as_deref()
            .map(str::trim)
            .filter(|d| !d.is_empty() && !d.chars().any(char::is_whitespace))
            .map(|d| d.trim_end_matches('.').to_ascii_lowercase());
        let domains = domain.clone().into_iter().collect::<Vec<_>>();
        let dst_cidr = if domains.is_empty() && !item.dst_ip.trim().is_empty() && item.dst_ip != "*"
        {
            normalize_single_cidr_token(&item.dst_ip).unwrap_or_else(|_| item.dst_ip.clone())
        } else {
            "*".to_string()
        };
        let dst_port = if item.dst_port > 0 {
            item.dst_port.to_string()
        } else {
            String::new()
        };
        let mut l7_protocols = Vec::new();
        for p in &item.l7_protocols {
            if let Some(id) = l7_protocol_id_from_name(p) {
                if let Some(key) = l7_protocol_key_from_id(id) {
                    if !l7_protocols.iter().any(|existing| existing == key) {
                        l7_protocols.push(key.to_string());
                    }
                }
            }
        }
        let target_label = domain
            .as_deref()
            .or_else(|| {
                (!item.dst_ip.trim().is_empty() && item.dst_ip != "*").then_some(item.dst_ip.as_str())
            })
            .or_else(|| l7_protocols.first().map(String::as_str))
            .unwrap_or("活动流量");
        let name = truncate_utf8(&format!("规则: {target_label}"), 60);
        Self {
            name,
            subject,
            direction,
            transport,
            dst_cidr,
            dst_port,
            domains,
            l7_protocols,
            ech_only: item.ech_seen,
            quic_v2: item.quic_v2_seen,
            grpc: item.grpc_seen,
        }
    }
}

/// Structured V3 rule editor form (also retaining Wave 0 V1 compatibility fields).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleForm {
    pub name: String,
    pub source: String,
    pub enabled: bool,
    /// Canonical subject (e.g. `android.app:...`, `linux.app:...`, `linux.svc:...`,
    /// `device.ip:...`, `subnet:...`), numeric UID, or empty/`*` for all local apps.
    pub uid_text: String,
    pub action: u32,
    pub protocol: u32,
    pub transport_v2: TransportProtocolV2,
    pub direction: u32,
    pub direction_v2: RuleDirectionV2,
    pub network_context: u32,
    pub ifindex: u32,
    /// Preserved explicit IP family (`Some(V4)` / `Some(V6)`) even when no CIDRs are set.
    pub explicit_family: Option<sakamoto_control_ipc::rule_model::IpFamily>,
    pub src_cidr: String,
    pub dst_cidr: String,
    pub src_ip_list_names: Vec<String>,
    pub dst_ip_list_names: Vec<String>,
    pub sport_first: u32,
    pub sport_last: u32,
    pub sport_text: String,
    pub dport_text: String,
    pub priority_text: String,
    pub domains_text: String,
    pub domain_list_names: Vec<String>,
    pub sni_absent: bool,
    pub l7_protocols: Vec<String>,
    pub ech_only: bool,
    pub quic_v2: bool,
    pub grpc: bool,
    pub expression_hex: Option<String>,
    pub scope_id: Option<u32>,
    pub scope_expanded: bool,
    pub scope_enabled: bool,
    pub scope_named_id: Option<u32>,
    pub scope_shared_ref_count: usize,
    pub scope_shared_summary: Option<String>,
    pub scope_mode: u8,
    pub scope_flags: u32,
    pub scope_rate_text: String,
    pub scope_rate_unit: RateUnit,
    pub scope_burst_text: String,
    pub scope_quota_text: String,
    pub scope_quota_unit: QuotaUnit,
    pub scope_max_conns_text: String,
    pub reject_action: bool,
    pub shadow_mode: bool,
    pub network_gate: bool,
    pub src_ip_lists: Vec<u32>,
    pub dst_ip_lists: Vec<u32>,
    pub structured_pred: Option<serde_json::Value>,
    /// Preserved original V2 rule when editing directly inside `RuleDocumentV2`.
    pub original_v2: Option<PolicyRuleV2>,
}

impl Default for RuleForm {
    fn default() -> Self {
        Self {
            name: String::new(),
            source: USER_RULE_SOURCE.to_string(),
            enabled: true,
            uid_text: String::new(),
            action: ACTION_DROP,
            protocol: PROTOCOL_TCP,
            transport_v2: TransportProtocolV2::Tcp,
            direction: DIRECTION_OUTPUT,
            direction_v2: RuleDirectionV2::Outbound,
            network_context: NETWORK_ANY,
            ifindex: IFINDEX_ANY,
            explicit_family: None,
            src_cidr: String::new(),
            dst_cidr: "*".to_string(),
            src_ip_list_names: Vec::new(),
            dst_ip_list_names: Vec::new(),
            sport_first: 0,
            sport_last: 65535,
            sport_text: String::new(),
            dport_text: String::new(),
            priority_text: "100".to_string(),
            domains_text: String::new(),
            domain_list_names: Vec::new(),
            sni_absent: false,
            l7_protocols: Vec::new(),
            ech_only: false,
            quic_v2: false,
            grpc: false,
            expression_hex: None,
            scope_id: None,
            scope_expanded: false,
            scope_enabled: false,
            scope_named_id: None,
            scope_shared_ref_count: 0,
            scope_shared_summary: None,
            scope_mode: 0,
            scope_flags: 0,
            scope_rate_text: String::new(),
            scope_rate_unit: RateUnit::Kbps,
            scope_burst_text: String::new(),
            scope_quota_text: String::new(),
            scope_quota_unit: QuotaUnit::Mb,
            scope_max_conns_text: String::new(),
            reject_action: false,
            shadow_mode: false,
            network_gate: false,
            src_ip_lists: Vec::new(),
            dst_ip_lists: Vec::new(),
            structured_pred: None,
            original_v2: None,
        }
    }
}

impl RuleForm {
    pub fn from_prefill(prefill: &RulePrefill) -> Self {
        let mut form = Self::default();
        form.name = prefill.name.clone();
        form.uid_text = prefill.subject.clone().unwrap_or_default();
        form.set_direction_v2(prefill.direction);
        form.set_transport_v2(prefill.transport);
        form.dst_cidr = if prefill.dst_cidr.trim().is_empty() {
            "*".to_string()
        } else {
            prefill.dst_cidr.clone()
        };
        form.dport_text = prefill.dst_port.clone();
        form.domains_text = prefill.domains.join("\n");
        form.l7_protocols = prefill.l7_protocols.clone();
        form.ech_only = prefill.ech_only;
        form.quic_v2 = prefill.quic_v2;
        form.grpc = prefill.grpc;
        form
    }

    pub fn set_direction_v2(&mut self, dir: RuleDirectionV2) {
        self.direction_v2 = dir;
        self.direction = match dir {
            RuleDirectionV2::Inbound => DIRECTION_INPUT,
            RuleDirectionV2::Outbound => DIRECTION_OUTPUT,
            RuleDirectionV2::Any | RuleDirectionV2::Forward => DIRECTION_ANY,
        };
    }

    pub fn set_transport_v2(&mut self, transport: TransportProtocolV2) {
        self.transport_v2 = transport;
        self.protocol = match transport {
            TransportProtocolV2::Tcp => PROTOCOL_TCP,
            TransportProtocolV2::Udp => PROTOCOL_UDP,
            _ => PROTOCOL_ANY,
        };
    }

    pub fn toggle_l7_protocol(&mut self, key: &str) {
        if let Some(pos) = self.l7_protocols.iter().position(|k| k == key) {
            self.l7_protocols.remove(pos);
        } else {
            self.l7_protocols.push(key.to_string());
        }
    }

    pub fn toggle_domain_list_name(&mut self, name: &str) {
        if let Some(pos) = self.domain_list_names.iter().position(|n| n == name) {
            self.domain_list_names.remove(pos);
        } else {
            self.domain_list_names.push(name.to_string());
        }
    }

    pub fn toggle_src_ip_list_name(&mut self, name: &str) {
        if let Some(pos) = self.src_ip_list_names.iter().position(|n| n == name) {
            self.src_ip_list_names.remove(pos);
        } else {
            self.src_ip_list_names.push(name.to_string());
        }
    }

    pub fn toggle_dst_ip_list_name(&mut self, name: &str) {
        if let Some(pos) = self.dst_ip_list_names.iter().position(|n| n == name) {
            self.dst_ip_list_names.remove(pos);
        } else {
            self.dst_ip_list_names.push(name.to_string());
        }
    }

    /// Detach a shared `ById` resource scope and switch to an independent inline
    /// scope pre-populated with the existing parameters (clearing `scope_id` so
    /// saving never collides with the shared scope table entry).
    pub fn detach_shared_scope_to_inline(&mut self) {
        self.scope_named_id = None;
        self.scope_id = None;
        self.scope_shared_ref_count = 0;
        self.scope_shared_summary = None;
        self.scope_enabled = true;
        self.scope_expanded = true;
    }

    /// Toggle inline resource scope editing; turning it on always clears any
    /// stale `scope_named_id` / `scope_id` to prevent scope parameter collisions.
    pub fn set_scope_enabled(&mut self, enabled: bool) {
        self.scope_enabled = enabled;
        if enabled {
            self.scope_named_id = None;
            self.scope_id = None;
            self.scope_shared_ref_count = 0;
            self.scope_shared_summary = None;
        }
    }

    pub fn from_v2_rule(rule: &PolicyRuleV2) -> Result<Self, String> {
        Self::from_v2_rule_for_platform(rule, TargetPlatform::current())
    }

    /// Load a V2 rule for editing with full document context (`doc.scopes` and
    /// cross-rule reference counts) so persisted `ById` scopes are accurately
    /// backfilled into the editor without causing `scope_id` conflicts on save.
    pub fn from_v2_rule_in_doc(doc: &RuleDocumentV2, index: usize) -> Result<Self, String> {
        Self::from_v2_rule_in_doc_for_platform(doc, index, TargetPlatform::current())
    }

    pub fn from_v2_rule_in_doc_for_platform(
        doc: &RuleDocumentV2,
        index: usize,
        platform: TargetPlatform,
    ) -> Result<Self, String> {
        let rule = doc
            .rules
            .get(index)
            .ok_or_else(|| format!("规则索引 #{index} 不存在"))?;
        Self::from_v2_rule_with_scopes(rule, &doc.scopes, &doc.rules, platform)
    }

    pub fn from_v2_rule_for_platform(
        rule: &PolicyRuleV2,
        platform: TargetPlatform,
    ) -> Result<Self, String> {
        Self::from_v2_rule_with_scopes(rule, &[], &[], platform)
    }

    fn from_v2_rule_with_scopes(
        rule: &PolicyRuleV2,
        doc_scopes: &[sakamoto_control_ipc::ScopeEntry],
        all_rules: &[PolicyRuleV2],
        _platform: TargetPlatform,
    ) -> Result<Self, String> {
        let uid_text = match rule.subject.as_deref() {
            None => String::new(),
            Some(s) => match subject::parse_subject(s) {
                Ok(subject::ParsedSubject::AndroidUid(u) | subject::ParsedSubject::LinuxUid(u))
                    if u == u32::MAX =>
                {
                    String::new()
                }
                _ => s.to_string(),
            },
        };
        let (action, reject_action) = match rule.action {
            RuleActionV2::Allow => (ACTION_ALLOW, false),
            RuleActionV2::Block => (ACTION_DROP, false),
            RuleActionV2::Reject => (ACTION_DROP, true),
        };
        let transport_v2 = rule.transport.unwrap_or(TransportProtocolV2::Any);
        let protocol = match transport_v2 {
            TransportProtocolV2::Tcp => PROTOCOL_TCP,
            TransportProtocolV2::Udp => PROTOCOL_UDP,
            _ => PROTOCOL_ANY,
        };
        let direction_v2 = rule.direction;
        let direction = match direction_v2 {
            RuleDirectionV2::Inbound => DIRECTION_INPUT,
            RuleDirectionV2::Outbound => DIRECTION_OUTPUT,
            RuleDirectionV2::Any | RuleDirectionV2::Forward => DIRECTION_ANY,
        };
        let network_context = rule.network_context.unwrap_or(NETWORK_ANY);

        let (src_cidr, src_ip_list_names) = match &rule.src_ip_selector {
            Some(sel) => (
                if sel.cidrs.is_empty() {
                    "*".to_string()
                } else {
                    sel.cidrs.join(", ")
                },
                sel.list_names.clone(),
            ),
            None => ("*".to_string(), Vec::new()),
        };
        let (dst_cidr, dst_ip_list_names) = match &rule.dst_ip_selector {
            Some(sel) => (
                if sel.cidrs.is_empty() {
                    "*".to_string()
                } else {
                    sel.cidrs.join(", ")
                },
                sel.list_names.clone(),
            ),
            None => ("*".to_string(), Vec::new()),
        };

        let (sport_first, sport_last) = rule
            .src_ports
            .first()
            .map(|p| (u32::from(p.start), u32::from(p.end)))
            .unwrap_or((0, 65535));
        let sport_text = format_port_ranges_v2(&rule.src_ports);
        let dport_text = format_port_ranges_v2(&rule.dst_ports);

        let (domains_text, domain_list_names, sni_absent) = match &rule.domain_selector {
            Some(ds) => (
                ds.domains.join("\n"),
                ds.list_names.clone(),
                ds.sni_absent,
            ),
            None => (String::new(), Vec::new(), false),
        };

        let mut scope_id = None;
        let mut scope_named_id = None;
        let mut scope_shared_ref_count = 0usize;
        let mut scope_shared_summary = None;
        let mut scope_mode = 0u8;
        let mut scope_flags = 0u32;
        let mut scope_enabled = false;
        let mut scope_expanded = false;
        let mut scope_rate_text = String::new();
        let mut scope_rate_unit = RateUnit::Kbps;
        let mut scope_burst_text = String::new();
        let mut scope_quota_text = String::new();
        let mut scope_quota_unit = QuotaUnit::Mb;
        let mut scope_max_conns_text = String::new();

        let populate_scope_fields = |rate_bps: u64,
                                     burst_bytes: u64,
                                     quota_bytes: u64,
                                     max_conns: u32,
                                     mode: u8,
                                     flags: u32,
                                     out_mode: &mut u8,
                                     out_flags: &mut u32,
                                     out_rate_text: &mut String,
                                     out_rate_unit: &mut RateUnit,
                                     out_burst_text: &mut String,
                                     out_quota_text: &mut String,
                                     out_quota_unit: &mut QuotaUnit,
                                     out_max_conns_text: &mut String| {
            *out_mode = mode;
            *out_flags = flags;
            if rate_bps > 0 {
                let bits = rate_bps.saturating_mul(8);
                if bits >= 1_000_000 && bits % 1_000_000 == 0 {
                    *out_rate_unit = RateUnit::Mbps;
                    *out_rate_text = (bits / 1_000_000).to_string();
                } else {
                    *out_rate_unit = RateUnit::Kbps;
                    *out_rate_text = format_scaled_positive_u64(rate_bps, 1024);
                }
                if burst_bytes > 0 {
                    let max_burst_kb = u64::from(u32::MAX) / 1024;
                    *out_burst_text = (burst_bytes.saturating_add(512) / 1024)
                        .clamp(1, max_burst_kb)
                        .to_string();
                }
            }
            if quota_bytes > 0 {
                const GIB: u64 = 1024 * 1024 * 1024;
                const MIB: u64 = 1024 * 1024;
                if quota_bytes >= GIB && quota_bytes % GIB == 0 {
                    *out_quota_unit = QuotaUnit::Gb;
                    *out_quota_text = (quota_bytes / GIB).to_string();
                } else {
                    *out_quota_unit = QuotaUnit::Mb;
                    *out_quota_text = format_scaled_positive_u64(quota_bytes, MIB);
                }
            }
            if max_conns > 0 {
                *out_max_conns_text = max_conns.to_string();
            }
        };

        match &rule.resource_scope {
            Some(ResourceScopeRefV2::ById { scope_id: id }) => {
                scope_expanded = true;
                let ref_count = all_rules
                    .iter()
                    .filter(|r| match &r.resource_scope {
                        Some(ResourceScopeRefV2::ById { scope_id }) => *scope_id == *id,
                        Some(ResourceScopeRefV2::Inline(spec)) => spec.scope_id == Some(*id),
                        None => false,
                    })
                    .count();
                if let Some(entry) = doc_scopes.iter().find(|s| s.scope_id == *id) {
                    populate_scope_fields(
                        entry.rate_bps,
                        entry.burst_bytes,
                        entry.quota_bytes,
                        entry.max_conns,
                        entry.mode,
                        entry.flags,
                        &mut scope_mode,
                        &mut scope_flags,
                        &mut scope_rate_text,
                        &mut scope_rate_unit,
                        &mut scope_burst_text,
                        &mut scope_quota_text,
                        &mut scope_quota_unit,
                        &mut scope_max_conns_text,
                    );
                    if ref_count <= 1 {
                        // Sole owner: present directly as editable inline scope and clear
                        // `scope_id` so saving allocates a clean entry without colliding with
                        // existing `doc.scopes` parameters.
                        scope_enabled = true;
                        scope_named_id = None;
                        scope_id = None;
                    } else {
                        // Shared across >= 2 rules: keep ById intact unless user explicitly
                        // detaches to an independent inline scope.
                        scope_enabled = false;
                        scope_named_id = Some(*id);
                        scope_id = None;
                        scope_shared_ref_count = ref_count;
                        let mut scope_map = BTreeMap::new();
                        scope_map.insert(*id, entry.clone());
                        scope_shared_summary = Some(
                            crate::shared::formatting::format_resource_scope_summary(
                                &ResourceScopeRefV2::ById { scope_id: *id },
                                &scope_map,
                            ),
                        );
                    }
                } else {
                    scope_named_id = Some(*id);
                    scope_id = None;
                    scope_shared_ref_count = ref_count;
                }
            }
            Some(ResourceScopeRefV2::Inline(spec)) => {
                // Never carry a pre-existing `scope_id` into edited Inline specs that could
                // conflict with another entry in `doc.scopes`.
                scope_id = None;
                scope_enabled = true;
                scope_expanded = true;
                populate_scope_fields(
                    spec.rate_bps,
                    spec.burst_bytes,
                    spec.quota_bytes,
                    spec.max_conns,
                    spec.mode,
                    spec.flags,
                    &mut scope_mode,
                    &mut scope_flags,
                    &mut scope_rate_text,
                    &mut scope_rate_unit,
                    &mut scope_burst_text,
                    &mut scope_quota_text,
                    &mut scope_quota_unit,
                    &mut scope_max_conns_text,
                );
            }
            None => {}
        }

        // Only lock `explicit_family` when `rule.family` cannot be inferred from
        // literal CIDRs / single-stack wildcards on this rule (using the exact same
        // inference helper as `upsert_rule_v2` so load and save remain symmetric).
        let src_parsed = parse_cidr_list_v2(&src_cidr).unwrap_or_default();
        let dst_parsed = parse_cidr_list_v2(&dst_cidr).unwrap_or_default();
        let has_named_ip_list = !src_ip_list_names.is_empty() || !dst_ip_list_names.is_empty();
        let implied_family = infer_implied_ip_family(&src_parsed, &dst_parsed, has_named_ip_list);
        let explicit_family = match rule.family {
            Some(sakamoto_control_ipc::rule_model::IpFamily::Any) | None => None,
            other if other == implied_family => None,
            other => other,
        };

        Ok(Self {
            name: rule.name.clone(),
            source: if rule.source.is_empty() {
                USER_RULE_SOURCE.to_string()
            } else {
                rule.source.clone()
            },
            enabled: rule.enabled,
            uid_text,
            action,
            protocol,
            transport_v2,
            direction,
            direction_v2,
            network_context,
            ifindex: rule.ifindex.unwrap_or(IFINDEX_ANY),
            explicit_family,
            src_cidr,
            dst_cidr,
            src_ip_list_names,
            dst_ip_list_names,
            sport_first,
            sport_last,
            sport_text,
            dport_text,
            priority_text: rule.priority.to_string(),
            domains_text,
            domain_list_names,
            sni_absent,
            l7_protocols: rule.l7_protocols.clone(),
            ech_only: rule.ech_only,
            quic_v2: rule.quic_v2,
            grpc: rule.grpc,
            expression_hex: None,
            scope_id,
            scope_expanded,
            scope_enabled,
            scope_named_id,
            scope_shared_ref_count,
            scope_shared_summary,
            scope_mode,
            scope_flags,
            scope_rate_text,
            scope_rate_unit,
            scope_burst_text,
            scope_quota_text,
            scope_quota_unit,
            scope_max_conns_text,
            reject_action,
            shadow_mode: rule.observe,
            network_gate: rule.network_gate,
            src_ip_lists: Vec::new(),
            dst_ip_lists: Vec::new(),
            structured_pred: rule.structured_pred.clone(),
            original_v2: Some(rule.clone()),
        })
    }

    pub fn from_entry(entry: &RuleEntry) -> Result<Self, String> {
        Self::from_entry_with_observe(entry, None)
    }

    pub fn from_entry_in_doc(doc: &RuleDocument, index: usize) -> Result<Self, String> {
        let entry = doc
            .rules
            .get(index)
            .ok_or_else(|| format!("规则索引 #{index} 不存在"))?;
        let observe_uid = rule_observe_uid(doc, index);
        Self::from_entry_with_observe(entry, observe_uid)
    }

    fn from_entry_with_observe(
        entry: &RuleEntry,
        observe_uid: Option<u32>,
    ) -> Result<Self, String> {
        let parsed = DirectRuleFields::parse(&entry.definition)?;
        let dport_text = if parsed.dport_first == 0 && parsed.dport_last == 65535 {
            String::new()
        } else if parsed.dport_first == parsed.dport_last {
            parsed.dport_first.to_string()
        } else {
            format!("{}-{}", parsed.dport_first, parsed.dport_last)
        };
        let sport_text = if parsed.sport_first == 0 && parsed.sport_last == 65535 {
            String::new()
        } else if parsed.sport_first == parsed.sport_last {
            parsed.sport_first.to_string()
        } else {
            format!("{}-{}", parsed.sport_first, parsed.sport_last)
        };
        let effective_uid = observe_uid.unwrap_or(parsed.uid);
        let transport_v2 = match parsed.protocol {
            PROTOCOL_TCP => TransportProtocolV2::Tcp,
            PROTOCOL_UDP => TransportProtocolV2::Udp,
            _ => TransportProtocolV2::Any,
        };
        let direction_v2 = match parsed.direction {
            DIRECTION_INPUT => RuleDirectionV2::Inbound,
            DIRECTION_OUTPUT => RuleDirectionV2::Outbound,
            _ => RuleDirectionV2::Any,
        };
        Ok(Self {
            name: entry.name.clone(),
            source: if entry.source.is_empty() {
                USER_RULE_SOURCE.to_string()
            } else {
                entry.source.clone()
            },
            enabled: true,
            uid_text: if effective_uid == UID_ANY {
                String::new()
            } else {
                effective_uid.to_string()
            },
            action: parsed.action,
            protocol: parsed.protocol,
            transport_v2,
            direction: parsed.direction,
            direction_v2,
            network_context: parsed.network_context,
            ifindex: parsed.ifindex,
            explicit_family: None,
            src_cidr: parsed.src_cidr,
            dst_cidr: parsed.dst_cidr,
            src_ip_list_names: Vec::new(),
            dst_ip_list_names: Vec::new(),
            sport_first: parsed.sport_first,
            sport_last: parsed.sport_last,
            sport_text,
            dport_text,
            priority_text: parsed.priority.to_string(),
            domains_text: String::new(),
            domain_list_names: Vec::new(),
            sni_absent: false,
            l7_protocols: Vec::new(),
            ech_only: false,
            quic_v2: false,
            grpc: false,
            expression_hex: parsed.expression_hex,
            scope_id: None,
            scope_expanded: entry.scope_id.is_some(),
            scope_enabled: false,
            scope_named_id: entry.scope_id,
            scope_shared_ref_count: 0,
            scope_shared_summary: None,
            scope_mode: 0,
            scope_flags: 0,
            scope_rate_text: String::new(),
            scope_rate_unit: RateUnit::Kbps,
            scope_burst_text: String::new(),
            scope_quota_text: String::new(),
            scope_quota_unit: QuotaUnit::Mb,
            scope_max_conns_text: String::new(),
            reject_action: if observe_uid.is_some() {
                false
            } else {
                entry.reject_action.unwrap_or(false)
            },
            shadow_mode: observe_uid.is_some(),
            network_gate: entry.network_gate,
            src_ip_lists: entry.src_ip_lists.clone(),
            dst_ip_lists: entry.dst_ip_lists.clone(),
            structured_pred: entry.structured_pred.clone(),
            original_v2: None,
        })
    }

    pub fn parsed_uid(&self) -> Result<u32, String> {
        if self.uid_text.trim().is_empty() || self.uid_text.trim() == "*" {
            Ok(UID_ANY)
        } else {
            self.uid_text
                .trim()
                .parse::<u32>()
                .map_err(|_| "UID 必须为非负整数或留空表示全部".to_string())
        }
    }

    /// Build a VPP-valid legacy `RuleEntry` (retained for Wave 0 consumers).
    pub fn build_entry(
        &self,
        order: u32,
        previous_version: Option<u64>,
    ) -> Result<RuleEntry, String> {
        let name = self.name.trim();
        let source = self.source.trim();
        let source = if source.is_empty() {
            USER_RULE_SOURCE
        } else {
            source
        };
        if name.is_empty() {
            return Err(format!(
                "规则名称必填，需 <= {} 字节且不含控制字符",
                RULE_METADATA_NAME_BYTES - 1
            ));
        }
        if validate_metadata_field(name, source).is_err() {
            return Err(format!(
                "规则名称需 <= {} 字节、来源需 <= {} 字节且均不含控制字符",
                RULE_METADATA_NAME_BYTES - 1,
                RULE_METADATA_SOURCE_BYTES - 1
            ));
        }
        let target_uid = self.parsed_uid()?;
        let uid = if self.shadow_mode { UID_ANY } else { target_uid };
        let effective_action = if self.shadow_mode {
            ACTION_DROP
        } else {
            self.action
        };
        let priority = parse_priority(&self.priority_text)?;
        let (dport_first, dport_last) = parse_port_spec(&self.dport_text)?;
        let (src_cidr, dst_cidr) =
            normalize_cidr_pair_preserving_src(&self.src_cidr, &self.dst_cidr)?;
        let fields = DirectRuleFields {
            version: 0,
            base_version: previous_version.unwrap_or(0),
            uid,
            network_context: self.network_context,
            ifindex: self.ifindex,
            priority,
            order,
            protocol: self.protocol,
            direction: self.direction,
            action: effective_action,
            src_cidr,
            dst_cidr,
            sport_first: self.sport_first,
            sport_last: self.sport_last,
            dport_first,
            dport_last,
            expression_hex: self.expression_hex.clone(),
        };
        let definition = fields.format();
        DirectRuleFields::parse(&definition)?;
        Ok(RuleEntry {
            name: name.to_string(),
            source: source.to_string(),
            definition,
            scope_id: self.scope_id.or(self.scope_named_id),
            reject_action: if self.shadow_mode {
                Some(false)
            } else if effective_action == ACTION_DROP {
                Some(self.reject_action)
            } else {
                None
            },
            network_gate: self.network_gate,
            src_ip_lists: self.src_ip_lists.clone(),
            dst_ip_lists: self.dst_ip_lists.clone(),
            structured_pred: self.structured_pred.clone(),
        })
    }
}

fn parse_priority(raw: &str) -> Result<u32, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        Ok(100)
    } else {
        trimmed
            .parse::<u32>()
            .map_err(|_| "优先级必须为非负整数".to_string())
    }
}

fn format_port_ranges_v2(ports: &[PortRangeV2]) -> String {
    let parts: Vec<String> = ports
        .iter()
        .filter(|p| !(p.start == 0 && p.end == 65535))
        .map(|p| {
            if p.start == p.end {
                p.start.to_string()
            } else {
                format!("{}-{}", p.start, p.end)
            }
        })
        .collect();
    parts.join(", ")
}

fn parse_port_ranges_v2(raw: &str) -> Result<Vec<PortRangeV2>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for token in trimmed.split([',', ';', '\n']).map(str::trim).filter(|t| !t.is_empty()) {
        let (first, last) = parse_port_spec(token)?;
        if first == 0 && last == 65535 {
            continue;
        }
        out.push(PortRangeV2::range(first as u16, last as u16));
    }
    Ok(out)
}

fn normalize_single_cidr_token(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let (_, normalized) = normalize_dst_cidr_pair(trimmed)?;
    Ok(normalized)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ParsedCidrField {
    cidrs: Vec<String>,
    has_wildcard_v4: bool,
    has_wildcard_v6: bool,
    has_literal_v4: bool,
    has_literal_v6: bool,
}

impl ParsedCidrField {
    fn has_any_v4(&self) -> bool {
        self.has_wildcard_v4 || self.has_literal_v4
    }

    fn has_any_v6(&self) -> bool {
        self.has_wildcard_v6 || self.has_literal_v6
    }

    fn pure_v4(&self) -> bool {
        self.has_any_v4() && !self.has_any_v6()
    }

    fn pure_v6(&self) -> bool {
        self.has_any_v6() && !self.has_any_v4()
    }
}

fn parse_cidr_list_v2(raw: &str) -> Result<ParsedCidrField, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed.eq_ignore_ascii_case("any") {
        return Ok(ParsedCidrField::default());
    }
    let mut parsed = ParsedCidrField::default();
    let mut has_wildcard_any = false;
    for token in trimmed
        .split([',', ';', '\n'])
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        if token == "*" || token.eq_ignore_ascii_case("any") {
            has_wildcard_any = true;
            continue;
        }
        let normalized = normalize_single_cidr_token(token)?;
        if normalized == "0.0.0.0/0" {
            parsed.has_wildcard_v4 = true;
            continue;
        }
        if normalized == "::/0" {
            parsed.has_wildcard_v6 = true;
            continue;
        }
        if normalized != "*" {
            if normalized.contains(':') {
                parsed.has_literal_v6 = true;
            } else {
                parsed.has_literal_v4 = true;
            }
            if !parsed.cidrs.contains(&normalized) {
                parsed.cidrs.push(normalized);
            }
        }
    }
    if has_wildcard_any && (!parsed.cidrs.is_empty() || parsed.has_wildcard_v4 || parsed.has_wildcard_v6)
    {
        return Err("同一地址字段不能将通配符 (* / any) 与具体网段或单栈通配混写".to_string());
    }
    if (parsed.has_wildcard_v4 || parsed.has_wildcard_v6) && !parsed.cidrs.is_empty() {
        return Err("同一地址字段不能将全网通配 (0.0.0.0/0 或 ::/0) 与具体网段混写".to_string());
    }
    Ok(parsed)
}

/// Normalize a LAN device IP or CIDR input into `device.ip:<ip>` or `subnet:<cidr>`
/// and validate via `subject::canonicalize_subject`.
pub fn normalize_lan_subject_input(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("请输入局域网设备 IP（如 192.168.43.10）或子网 CIDR（如 192.168.43.0/24）".into());
    }
    let candidate = if trimmed.starts_with("device.ip:") || trimmed.starts_with("subnet:") {
        trimmed.to_string()
    } else if trimmed.contains('/') {
        format!("subnet:{trimmed}")
    } else if trimmed.parse::<IpAddr>().is_ok() {
        format!("device.ip:{trimmed}")
    } else {
        return Err(
            "局域网设备格式无效：请输入合法 IP（如 192.168.43.10）或 CIDR（如 192.168.43.0/24）"
                .into(),
        );
    };
    subject::canonicalize_subject(&candidate).map_err(|e| format!("局域网主体格式无效: {e}"))
}

/// Parse rule editor subject input:
/// - empty or `*` -> `None` (all local apps)
/// - numeric UID (`!= u32::MAX`) -> `<platform>.uid:<uid>`
/// - bare IP -> `device.ip:<ip>`
/// - bare CIDR -> `subnet:<cidr>`
/// - canonical subject (`android.app:...`, `linux.app:...`, `linux.svc:...`, `device.ip:...`, `subnet:...`, etc.)
pub fn parse_form_subject_v2(raw: &str, platform: TargetPlatform) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return Ok(None);
    }
    if let Ok(uid) = trimmed.parse::<u32>() {
        if uid == UID_ANY {
            return Ok(None);
        }
        return Ok(Some(platform.uid_subject(uid)));
    }
    let has_known_prefix = matches!(
        trimmed.split_once(':').map(|(p, _)| p.to_ascii_lowercase()).as_deref(),
        Some(
            "android.app"
                | "android.uid"
                | "linux.app"
                | "linux.svc"
                | "linux.uid"
                | "device.ip"
                | "subnet"
                | "win.pkg"
                | "win.svc"
                | "win.exe"
                | "win.sys"
        )
    );
    if !has_known_prefix {
        if trimmed.contains('/') {
            return subject::canonicalize_subject(&format!("subnet:{trimmed}"))
                .map(Some)
                .map_err(|e| format!("子网主体格式无效: {e}"));
        }
        if trimmed.parse::<IpAddr>().is_ok() {
            return subject::canonicalize_subject(&format!("device.ip:{trimmed}"))
                .map(Some)
                .map_err(|e| format!("设备 IP 主体格式无效: {e}"));
        }
    }
    subject::canonicalize_subject(trimmed)
        .map(Some)
        .map_err(|e| format!("主体/UID 格式无效: {e}"))
}

/// Parse input in `network_gate_card`: accepts numeric UID (`!= u32::MAX`) or any
/// canonical subject (`android.app:*`, `linux.app:*`, `linux.svc:*`, `android.uid:*`, `linux.uid:*`).
pub fn parse_gate_subject_input(raw: &str, platform: TargetPlatform) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return Err("请输入规范应用主体（如 linux.app:org.mozilla.firefox / linux.svc:sshd）或有效 UID".into());
    }
    if let Ok(uid) = trimmed.parse::<u32>() {
        if uid == UID_ANY {
            return Err("UID 4294967295 为保留通配值，不能用于单应用网络门控".into());
        }
        return Ok(platform.uid_subject(uid));
    }
    let parsed = subject::parse_subject(trimmed).map_err(|e| format!("应用主体格式无效: {e}"))?;
    match parsed {
        subject::ParsedSubject::AndroidUid(u) | subject::ParsedSubject::LinuxUid(u)
            if u == UID_ANY =>
        {
            Err("UID 4294967295 为保留通配值，不能用于单应用网络门控".into())
        }
        subject::ParsedSubject::DeviceIp(_) | subject::ParsedSubject::Subnet { .. } => {
            Err("应用快捷联网门控仅适用于本机应用/服务主体；局域网设备请在上方规则编辑器中配置转发规则".into())
        }
        other => Ok(other.canonical()),
    }
}

fn parse_domains_v2(raw: &str) -> Result<Vec<String>, String> {
    let mut domains = Vec::new();
    for line in raw
        .split([',', ';', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let (is_wildcard, host_raw) = if let Some(rest) = line.strip_prefix("*.") {
            (true, rest.trim())
        } else if let Some(rest) = line.strip_prefix("suffix ") {
            (true, rest.trim())
        } else if let Some(rest) = line.strip_prefix("descendants ") {
            (true, rest.trim())
        } else if let Some(rest) = line.strip_prefix("exact ") {
            (false, rest.trim())
        } else {
            (false, line)
        };
        let valid_host = validate_ascii_domain(host_raw)
            .map_err(|e| format!("域名条目 `{line}` 无效: {e}"))?;
        let normalized = if is_wildcard {
            format!("*.{valid_host}")
        } else {
            valid_host
        };
        if !domains.contains(&normalized) {
            domains.push(normalized);
        }
    }
    Ok(domains)
}

fn parse_positive_scaled_u64(raw: &str, scale: u64, field_label: &str) -> Result<Option<u64>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.starts_with('-') {
        return Err(format!("{field_label} 必须大于 0"));
    }
    let val: f64 = trimmed
        .parse()
        .map_err(|_| format!("{field_label} 必须为有效数字"))?;
    if !val.is_finite() || val <= 0.0 {
        return Err(format!("{field_label} 必须为大于 0 的有限数值"));
    }
    let scaled = val * (scale as f64);
    if !scaled.is_finite() || scaled >= (u64::MAX as f64) {
        return Err(format!("{field_label} 数值过大或溢出"));
    }
    if scaled < 1.0 {
        return Err(format!("{field_label} 数值过小（换算后不足 1 字节）"));
    }
    let rounded = scaled.round();
    if !rounded.is_finite() || rounded >= (u64::MAX as f64) {
        return Err(format!("{field_label} 数值溢出"));
    }
    let bytes = rounded as u64;
    if bytes == 0 {
        return Err(format!("{field_label} 换算后不能为 0"));
    }
    Ok(Some(bytes))
}

/// Format a positive byte/rate value divided by `unit_scale` with adaptive
/// precision so even tiny non-zero values (e.g. `1 B/s` or `1 B` quota) never
/// round down to `"0.00"` and round-trip losslessly through
/// [`parse_positive_scaled_u64`].
fn format_scaled_positive_u64(value: u64, unit_scale: u64) -> String {
    if value % unit_scale == 0 {
        return (value / unit_scale).to_string();
    }
    let ratio = (value as f64) / (unit_scale as f64);
    for prec in [2usize, 4, 6, 9, 12] {
        let candidate = format!("{ratio:.prec$}");
        let trimmed = candidate
            .trim_end_matches('0')
            .trim_end_matches('.')
            .to_string();
        if let Ok(parsed) = trimmed.parse::<f64>() {
            if parsed > 0.0 && (parsed * (unit_scale as f64)).round() as u64 == value {
                return trimmed;
            }
        }
    }
    format!("{ratio:.12}")
        .trim_end_matches('0')
        .trim_end_matches('.')
        .to_string()
}

fn build_resource_scope_v2(form: &RuleForm) -> Result<Option<ResourceScopeRefV2>, String> {
    if !form.scope_enabled {
        return Ok(form
            .scope_named_id
            .map(|scope_id| ResourceScopeRefV2::ById { scope_id }));
    }

    let rate_bps = match form.scope_rate_unit {
        RateUnit::Kbps => parse_positive_scaled_u64(&form.scope_rate_text, 1024, "限速值")?,
        RateUnit::Mbps => parse_positive_scaled_u64(&form.scope_rate_text, 125_000, "限速值")?,
    }
    .unwrap_or(0);

    let burst_bytes = if rate_bps > 0 {
        if form.scope_burst_text.trim().is_empty() {
            // Default burst = 1 second of rate, clamped to [4 KiB, u32::MAX].
            rate_bps.clamp(4096, u64::from(u32::MAX))
        } else {
            let parsed = parse_positive_scaled_u64(&form.scope_burst_text, 1024, "突发窗口 (KB)")?
                .unwrap_or(0);
            if parsed > u64::from(u32::MAX) {
                return Err("突发窗口超出上限（最大约 4194303 KB）".into());
            }
            parsed
        }
    } else if !form.scope_burst_text.trim().is_empty() {
        return Err("配置突发窗口前请先填写限速值".into());
    } else {
        0
    };

    let quota_bytes = match form.scope_quota_unit {
        QuotaUnit::Mb => {
            parse_positive_scaled_u64(&form.scope_quota_text, 1024 * 1024, "流量配额")?
        }
        QuotaUnit::Gb => {
            parse_positive_scaled_u64(&form.scope_quota_text, 1024 * 1024 * 1024, "流量配额")?
        }
    }
    .unwrap_or(0);

    let max_conns = if form.scope_max_conns_text.trim().is_empty() {
        0u32
    } else {
        let v = form
            .scope_max_conns_text
            .trim()
            .parse::<u32>()
            .map_err(|_| "最大并发连接数必须为正整数".to_string())?;
        if v == 0 {
            return Err("最大并发连接数必须大于 0（不限制请留空）".into());
        }
        v
    };

    if rate_bps == 0 && quota_bytes == 0 && max_conns == 0 {
        return Err("已开启限速与配额：请至少填写限速、流量配额或最大并发连接数之一".into());
    }

    let spec = ResourceScopeSpecV2 {
        scope_id: form.scope_id,
        mode: form.scope_mode,
        flags: form.scope_flags,
        rate_bps,
        burst_bytes,
        quota_bytes,
        max_conns,
    };
    Ok(Some(ResourceScopeRefV2::Inline(spec)))
}

pub(super) fn next_rule_order(rules: &[RuleEntry]) -> u32 {
    rules
        .iter()
        .filter_map(|r| DirectRuleFields::parse(&r.definition).ok().map(|f| f.order))
        .max()
        .map_or(0, |m| m.saturating_add(1))
}

fn normalize_cidr_pair_preserving_src(
    existing_src: &str,
    dst_raw: &str,
) -> Result<(String, String), String> {
    let (default_src, normalized_dst) = normalize_dst_cidr_pair(dst_raw)?;
    let src_trimmed = existing_src.trim();
    if src_trimmed.is_empty()
        || src_trimmed == "*"
        || src_trimmed == "0.0.0.0/0"
        || src_trimmed == "::/0"
    {
        return Ok((default_src, normalized_dst));
    }
    let src_is_v6 = src_trimmed.contains(':');
    if normalized_dst == "*" {
        let matching_dst = if src_is_v6 { "::/0" } else { "0.0.0.0/0" };
        return Ok((src_trimmed.to_string(), matching_dst.to_string()));
    }
    let dst_is_v6 = normalized_dst.contains(':');
    if src_is_v6 != dst_is_v6 {
        return Err("修改后的目标 CIDR 地址族与既有源 CIDR 不一致".into());
    }
    Ok((src_trimmed.to_string(), normalized_dst))
}

/// Apply create or edit on a cloned legacy [`RuleDocument`] (Wave 0 compatibility).
pub fn upsert_rule(
    doc: &RuleDocument,
    edit_index: Option<usize>,
    form: &RuleForm,
) -> Result<RuleDocument, String> {
    let mut next = doc.clone();
    next.format = CONFIG_FORMAT_V1.to_string();
    let target_uid = form.parsed_uid()?;
    let rule_idx = match edit_index {
        Some(idx) => {
            let existing = next
                .rules
                .get(idx)
                .ok_or_else(|| format!("规则索引 #{idx} 不存在"))?;
            let prev = DirectRuleFields::parse(&existing.definition)?;
            let updated =
                form.build_entry(prev.order, (prev.version != 0).then_some(prev.version))?;
            next.rules[idx] = updated;
            idx
        }
        None => {
            if next.rules.len() >= MAX_RULES {
                return Err(format!(
                    "规则数量已达 VPP 上限 {MAX_RULES} 条，无法继续新增"
                ));
            }
            let next_order = next_rule_order(&next.rules);
            let added = form.build_entry(next_order, None)?;
            let idx = next.rules.len();
            next.rules.push(added);
            idx
        }
    };
    set_rule_observe_binding(
        &mut next,
        rule_idx,
        if form.shadow_mode {
            Some(target_uid)
        } else {
            None
        },
    )?;
    Ok(next)
}

/// Remove a rule at `index` in a legacy `RuleDocument`.
pub fn delete_rule(doc: &RuleDocument, index: usize) -> Result<RuleDocument, String> {
    if index >= doc.rules.len() {
        return Err(format!("规则索引 #{index} 不存在"));
    }
    let mut next = doc.clone();
    remove_rule_and_remap_indices(&mut next, index);
    Ok(next)
}

fn next_rule_order_v2(rules: &[PolicyRuleV2]) -> u32 {
    rules
        .iter()
        .map(|r| r.order)
        .max()
        .map_or(0, |m| m.saturating_add(1))
}

/// Directly create or update a single V3 rule inside [`RuleDocumentV2`],
/// preserving every other rule (including `foreign_platform_inactive` rules),
/// named `domain_lists`, `ip_lists`, `scopes`, `network_gates`, `dns`, and
/// `forward_protection_enabled`.
pub fn upsert_rule_v2(
    doc: &RuleDocumentV2,
    edit_index: Option<usize>,
    form: &RuleForm,
    platform: TargetPlatform,
) -> Result<RuleDocumentV2, String> {
    let name = form.name.trim();
    let source = form.source.trim();
    let source = if source.is_empty() {
        USER_RULE_SOURCE
    } else {
        source
    };
    if name.is_empty() {
        return Err(format!(
            "规则名称必填，需 <= {} 字节且不含控制字符",
            RULE_METADATA_NAME_BYTES - 1
        ));
    }
    if validate_metadata_field(name, source).is_err() {
        return Err(format!(
            "规则名称需 <= {} 字节、来源需 <= {} 字节且均不含控制字符",
            RULE_METADATA_NAME_BYTES - 1,
            RULE_METADATA_SOURCE_BYTES - 1
        ));
    }
    let subject = parse_form_subject_v2(&form.uid_text, platform)?;
    let priority = parse_priority(&form.priority_text)?;
    let src_ports = parse_port_ranges_v2(&form.sport_text)?;
    let dst_ports = parse_port_ranges_v2(&form.dport_text)?;
    let src_parsed = parse_cidr_list_v2(&form.src_cidr)?;
    let dst_parsed = parse_cidr_list_v2(&form.dst_cidr)?;
    let domains = parse_domains_v2(&form.domains_text)?;
    let resource_scope = build_resource_scope_v2(form)?;

    let mut normalized_l7 = Vec::with_capacity(form.l7_protocols.len());
    for raw in &form.l7_protocols {
        let id = l7_protocol_id_from_name(raw)
            .ok_or_else(|| format!("未知 L7 应用协议: {raw}"))?;
        if let Some(key) = l7_protocol_key_from_id(id) {
            if !normalized_l7.iter().any(|k| k == key) {
                normalized_l7.push(key.to_string());
            }
        }
    }

    let mut next = doc.clone();
    next.format = CONFIG_FORMAT_V2.to_string();
    next.schema = RULE_CONFIG_SCHEMA_V2;

    let base_rule = match edit_index {
        Some(idx) => next
            .rules
            .get(idx)
            .cloned()
            .ok_or_else(|| format!("规则索引 #{idx} 不存在"))?,
        None => {
            if next.rules.len() >= MAX_RULES {
                return Err(format!(
                    "规则数量已达 VPP 上限 {MAX_RULES} 条，无法继续新增"
                ));
            }
            let mut r = PolicyRuleV2::default();
            r.id = generate_stable_ui_rule_id(&next.rules);
            r.order = next_rule_order_v2(&next.rules);
            r
        }
    };
    let prev_observe = base_rule.observe;

    let mut updated = base_rule;
    updated.name = name.to_string();
    updated.source = source.to_string();
    updated.enabled = form.enabled;
    updated.subject = subject.clone();
    updated.foreign_platform_inactive = subject
        .as_deref()
        .is_some_and(|s| subject::parse_subject(s).is_ok_and(|p| p.is_foreign_for(platform)));
    updated.priority = priority;
    updated.observe = form.shadow_mode;
    updated.action = if form.action == ACTION_ALLOW {
        RuleActionV2::Allow
    } else if form.reject_action {
        RuleActionV2::Reject
    } else {
        RuleActionV2::Block
    };

    // Resolve transport: keep compatibility when callers mutate legacy `form.protocol` directly.
    let resolved_transport = if form.transport_v2 == TransportProtocolV2::Tcp
        && form.protocol != PROTOCOL_TCP
    {
        match form.protocol {
            PROTOCOL_UDP => TransportProtocolV2::Udp,
            _ => TransportProtocolV2::Any,
        }
    } else if form.transport_v2 == TransportProtocolV2::Udp && form.protocol != PROTOCOL_UDP {
        match form.protocol {
            PROTOCOL_TCP => TransportProtocolV2::Tcp,
            _ => TransportProtocolV2::Any,
        }
    } else {
        form.transport_v2
    };
    updated.transport = match resolved_transport {
        TransportProtocolV2::Any => None,
        other => Some(other),
    };

    // Resolve direction: preserve explicit `direction_v2` (including Forward) while staying
    // compatible with tests that only mutate legacy `form.direction`.
    updated.direction = if form.direction_v2 == RuleDirectionV2::Outbound
        && form.direction != DIRECTION_OUTPUT
    {
        match form.direction {
            DIRECTION_INPUT => RuleDirectionV2::Inbound,
            _ => RuleDirectionV2::Any,
        }
    } else {
        form.direction_v2
    };

    updated.network_context = (form.network_context != NETWORK_ANY).then_some(form.network_context);
    updated.ifindex = (form.ifindex != IFINDEX_ANY).then_some(form.ifindex);

    // IP selectors (preserve named `ip_lists` references selected in form).
    updated.src_ip_selector = if src_parsed.cidrs.is_empty() && form.src_ip_list_names.is_empty() {
        None
    } else {
        Some(IpSelectorV2 {
            list_names: form.src_ip_list_names.clone(),
            cidrs: src_parsed.cidrs.clone(),
        })
    };
    updated.dst_ip_selector = if dst_parsed.cidrs.is_empty() && form.dst_ip_list_names.is_empty() {
        None
    } else {
        Some(IpSelectorV2 {
            list_names: form.dst_ip_list_names.clone(),
            cidrs: dst_parsed.cidrs.clone(),
        })
    };

    // Reconcile IP family with CIDRs and named IP lists, returning explicit
    // validation errors for contradictory selections and never leaving stale
    // `updated.family` values behind.
    use sakamoto_control_ipc::rule_model::IpFamily;
    let has_named_ip_list = !form.src_ip_list_names.is_empty() || !form.dst_ip_list_names.is_empty();
    let any_v4 = src_parsed.has_any_v4() || dst_parsed.has_any_v4();
    let any_v6 = src_parsed.has_any_v6() || dst_parsed.has_any_v6();

    let explicit_family = match form.explicit_family {
        Some(IpFamily::Any) | None => None,
        other => other,
    };

    let single_wildcard_v4 = (src_parsed.has_wildcard_v4 && !src_parsed.has_wildcard_v6)
        || (dst_parsed.has_wildcard_v4 && !dst_parsed.has_wildcard_v6);
    let single_wildcard_v6 = (src_parsed.has_wildcard_v6 && !src_parsed.has_wildcard_v4)
        || (dst_parsed.has_wildcard_v6 && !dst_parsed.has_wildcard_v4);
    if (single_wildcard_v4 && any_v6) || (single_wildcard_v6 && any_v4) {
        return Err(
            "源地址与目标地址族冲突：单栈全网通配 (0.0.0.0/0 或 ::/0) 不能与包含另一协议族的地址组合"
                .to_string(),
        );
    }
    if (src_parsed.pure_v4() && dst_parsed.pure_v6())
        || (src_parsed.pure_v6() && dst_parsed.pure_v4())
    {
        return Err("源地址与目标地址族冲突：不能同时限定仅 IPv4 与仅 IPv6".to_string());
    }
    if explicit_family == Some(IpFamily::V6) && any_v4 {
        return Err("地址族冲突：已选择仅 IPv6，但存在 IPv4 CIDR 或 0.0.0.0/0".to_string());
    }
    if explicit_family == Some(IpFamily::V4) && any_v6 {
        return Err("地址族冲突：已选择仅 IPv4，但存在 IPv6 CIDR 或 ::/0".to_string());
    }

    updated.family = explicit_family
        .or_else(|| infer_implied_ip_family(&src_parsed, &dst_parsed, has_named_ip_list));

    updated.src_ports = src_ports;
    updated.dst_ports = dst_ports;

    // Domain selector + sni_absent (preserve named `domain_lists` references).
    updated.domain_selector = if domains.is_empty()
        && form.domain_list_names.is_empty()
        && !form.sni_absent
    {
        None
    } else {
        Some(DomainSelectorV2 {
            list_names: form.domain_list_names.clone(),
            domains,
            sni_absent: form.sni_absent,
        })
    };

    // L7 protocols & encrypted handshake signals.
    updated.l7_protocols = normalized_l7;
    updated.ech_only = form.ech_only;
    updated.quic_v2 = form.quic_v2;
    updated.grpc = form.grpc;

    let prev_scope_id = edit_index.and_then(|idx| {
        doc.rules.get(idx).and_then(|r| match &r.resource_scope {
            Some(ResourceScopeRefV2::ById { scope_id }) => Some(*scope_id),
            Some(ResourceScopeRefV2::Inline(spec)) => spec.scope_id,
            None => None,
        })
    });

    // Resource scope (inline or preserved named ById).
    updated.resource_scope = resource_scope;

    let updated_observe = updated.observe;
    let updated_has_subject = updated.subject.is_some();
    let rule_idx = match edit_index {
        Some(idx) => {
            if let Some(prev_ver) = updated.legacy_version.take().filter(|&v| v != 0) {
                updated.legacy_base_version = Some(prev_ver);
            }
            let slot = next
                .rules
                .get_mut(idx)
                .ok_or_else(|| format!("规则索引 #{idx} 不存在"))?;
            *slot = updated;
            idx
        }
        None => {
            let idx = next.rules.len();
            next.rules.push(updated);
            idx
        }
    };

    if let Some(old_scope_id) = prev_scope_id {
        prune_unreferenced_scope(&mut next, old_scope_id);
    }

    if updated_has_subject || prev_observe != updated_observe {
        next.bindings.retain(|b| {
            !(b[2] == RULE_CONFIG_KIND_RULE
                && b[3] == rule_idx as u32
                && b[4] == RULE_CONFIG_MODE_OBSERVE)
        });
    }

    next.validate_and_normalize(platform)
        .map_err(|e| e.message)?;
    Ok(next)
}

fn prune_unreferenced_scope(doc: &mut RuleDocumentV2, scope_id: u32) {
    let still_used = doc.rules.iter().any(|r| match &r.resource_scope {
        Some(ResourceScopeRefV2::ById { scope_id: id }) => *id == scope_id,
        Some(ResourceScopeRefV2::Inline(spec)) => spec.scope_id == Some(scope_id),
        None => false,
    });
    if !still_used {
        doc.scopes.retain(|s| s.scope_id != scope_id);
    }
}

/// Remove a rule at `index` directly inside [`RuleDocumentV2`], remapping
/// graph edges/bindings and preserving every other V2 rule untouched.
pub fn delete_rule_v2(doc: &RuleDocumentV2, index: usize) -> Result<RuleDocumentV2, String> {
    if index >= doc.rules.len() {
        return Err(format!("规则索引 #{index} 不存在"));
    }
    let prev_scope_id = match &doc.rules[index].resource_scope {
        Some(ResourceScopeRefV2::ById { scope_id }) => Some(*scope_id),
        Some(ResourceScopeRefV2::Inline(spec)) => spec.scope_id,
        None => None,
    };
    let mut next = doc.clone();
    remove_rule_v2_and_remap_indices(&mut next, index);
    if let Some(old_scope_id) = prev_scope_id {
        prune_unreferenced_scope(&mut next, old_scope_id);
    }
    Ok(next)
}

/// Active app-level Network Gate extracted from legacy V1 VPP rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkGateSummary {
    pub uid: u32,
    pub wifi_blocked: bool,
    pub mobile_blocked: bool,
    pub vpn_blocked: bool,
}

/// Active canonical-subject Network Gate extracted from `RuleDocumentV2`.
/// Supports any canonical subject (`android.app:*`, `linux.app:*`, `linux.svc:*`,
/// `android.uid:*`, `linux.uid:*`), including foreign-platform preserved gates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubjectNetworkGateSummary {
    pub subject: String,
    pub wifi_blocked: bool,
    pub mobile_blocked: bool,
    pub vpn_blocked: bool,
    pub foreign_platform_inactive: bool,
}

pub fn extract_subject_network_gates(doc: &RuleDocumentV2) -> Vec<SubjectNetworkGateSummary> {
    let mut map = BTreeMap::<String, SubjectNetworkGateSummary>::new();
    for g in &doc.network_gates {
        if !g.blocked {
            continue;
        }
        let key = g.subject.trim().to_string();
        if key.is_empty() {
            continue;
        }
        let entry = map
            .entry(key.clone())
            .or_insert_with(|| SubjectNetworkGateSummary {
                subject: key,
                wifi_blocked: false,
                mobile_blocked: false,
                vpn_blocked: false,
                foreign_platform_inactive: g.foreign_platform_inactive,
            });
        entry.foreign_platform_inactive |= g.foreign_platform_inactive;
        match g.network_context {
            NetworkContext::Wifi => entry.wifi_blocked = true,
            NetworkContext::Mobile => entry.mobile_blocked = true,
            NetworkContext::Vpn => entry.vpn_blocked = true,
        }
    }
    // Also surface any blocking network_gate rules if `network_gates` summary list was omitted.
    if map.is_empty() {
        let current_platform = TargetPlatform::current();
        for rule in &doc.rules {
            if !rule.network_gate || rule.action == RuleActionV2::Allow || rule.observe {
                continue;
            }
            let Some(subj) = rule.subject.as_deref().map(str::trim).filter(|s| !s.is_empty())
            else {
                continue;
            };
            let Some(ctx) = rule.network_context.and_then(|id| match id {
                1 => Some(NetworkContext::Wifi),
                2 => Some(NetworkContext::Mobile),
                4 => Some(NetworkContext::Vpn),
                _ => None,
            }) else {
                continue;
            };
            let foreign = rule.foreign_platform_inactive
                || subject::parse_subject(subj)
                    .is_ok_and(|p| p.is_foreign_for(current_platform));
            let entry = map
                .entry(subj.to_string())
                .or_insert_with(|| SubjectNetworkGateSummary {
                    subject: subj.to_string(),
                    wifi_blocked: false,
                    mobile_blocked: false,
                    vpn_blocked: false,
                    foreign_platform_inactive: foreign,
                });
            match ctx {
                NetworkContext::Wifi => entry.wifi_blocked = true,
                NetworkContext::Mobile => entry.mobile_blocked = true,
                NetworkContext::Vpn => entry.vpn_blocked = true,
            }
        }
    }
    map.into_values().collect()
}

/// Scan the legacy V1 rule document for app-level Network Gate rules.
pub fn extract_network_gates(doc: &RuleDocument) -> Vec<NetworkGateSummary> {
    let mut map = BTreeMap::<u32, (bool, bool, bool)>::new();
    for entry in &doc.rules {
        let Ok(f) = DirectRuleFields::parse(&entry.definition) else {
            continue;
        };
        let Some((uid, ctx)) = f.blocking_network_gate() else {
            continue;
        };
        let state = map.entry(uid).or_insert((false, false, false));
        match ctx {
            NetworkContext::Wifi => state.0 = true,
            NetworkContext::Mobile => state.1 = true,
            NetworkContext::Vpn => state.2 = true,
        }
    }
    map.into_iter()
        .map(
            |(uid, (wifi_blocked, mobile_blocked, vpn_blocked))| NetworkGateSummary {
                uid,
                wifi_blocked,
                mobile_blocked,
                vpn_blocked,
            },
        )
        .collect()
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in input.chars() {
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

/// Generate a document-unique, non-positional rule ID for newly created UI rules
/// (`ui-rule-<epoch_ms_hex>-<seq>`) so CAS conflict resync can reliably relocate
/// edited rules even when external edits insert/delete rules at earlier indices
/// (avoiding collisions with backend-synthesized positional `rule-<idx+1>` IDs).
pub(crate) fn generate_stable_ui_rule_id(existing: &[PolicyRuleV2]) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static NEXT_UI_RULE_SEQ: AtomicU64 = AtomicU64::new(1);
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    loop {
        let seq = NEXT_UI_RULE_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = format!("ui-rule-{ts_ms:x}-{seq}");
        if !existing.iter().any(|r| r.id == candidate) {
            return candidate;
        }
    }
}

/// Infer the implicit single-stack IP family from parsed source/destination CIDR
/// inputs and whether named IP lists are selected. Shared symmetrically between
/// `RuleForm::from_v2_rule_with_scopes` and `upsert_rule_v2` so single-stack
/// wildcards (`0.0.0.0/0` / `::/0`) combined with named IP lists never drift or
/// spuriously lock `explicit_family` across edit roundtrips.
fn infer_implied_ip_family(
    src_parsed: &ParsedCidrField,
    dst_parsed: &ParsedCidrField,
    has_named_ip_list: bool,
) -> Option<sakamoto_control_ipc::rule_model::IpFamily> {
    use sakamoto_control_ipc::rule_model::IpFamily;
    let any_v4 = src_parsed.has_any_v4() || dst_parsed.has_any_v4();
    let any_v6 = src_parsed.has_any_v6() || dst_parsed.has_any_v6();
    let any_wildcard_v4 = src_parsed.has_wildcard_v4 || dst_parsed.has_wildcard_v4;
    let any_wildcard_v6 = src_parsed.has_wildcard_v6 || dst_parsed.has_wildcard_v6;
    if any_wildcard_v4 && !any_v6 {
        Some(IpFamily::V4)
    } else if any_wildcard_v6 && !any_v4 {
        Some(IpFamily::V6)
    } else if !has_named_ip_list && any_v4 && !any_v6 {
        Some(IpFamily::V4)
    } else if !has_named_ip_list && any_v6 && !any_v4 {
        Some(IpFamily::V6)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::features::rules::ACTION_ALLOW;
    use sakamoto_control_ipc::{
        active_l7_protocol_entries, ActivityKind, DomainList, DomainListSyntax, IpList,
        NetworkGateV2, ScopeEntry, SubscriptionToggleV2,
    };

    #[test]
    fn edit_rule_form_preserves_extended_entry_attributes() {
        let mut entry = RuleEntry::new(
            "reject-corp",
            "sakamoto-ui",
            "65537 0 10050 4294967295 4294967295 10 0 6 3 2 * * 0 65535 443 443",
        );
        entry.scope_id = Some(7);
        entry.reject_action = Some(true);
        entry.src_ip_lists = vec![1];
        entry.dst_ip_lists = vec![2];
        entry.structured_pred = Some(serde_json::json!({"sni_absent": true}));

        let mut form = RuleForm::from_entry(&entry).unwrap();
        form.priority_text = "20".to_string();
        let rebuilt = form.build_entry(0, Some(65537)).unwrap();
        assert_eq!(rebuilt.scope_id, Some(7));
        assert_eq!(rebuilt.reject_action, Some(true));
        assert_eq!(rebuilt.src_ip_lists, vec![1]);
        assert_eq!(rebuilt.dst_ip_lists, vec![2]);
        assert_eq!(rebuilt.structured_pred, entry.structured_pred);

        form.reject_action = false;
        let rebuilt_drop = form.build_entry(0, Some(65537)).unwrap();
        assert_eq!(rebuilt_drop.reject_action, Some(false));

        form.action = ACTION_ALLOW;
        let rebuilt_allow = form.build_entry(0, Some(65537)).unwrap();
        assert_eq!(rebuilt_allow.reject_action, None);
    }

    #[test]
    fn v3_full_form_roundtrip_all_subjects_domains_l7_ech_and_resource_scope() {
        let mut doc = RuleDocumentV2::empty();
        doc.forward_protection_enabled = true;
        doc.domain_lists.push(DomainList {
            name: "corp-domains".into(),
            source: "admin".into(),
            syntax: DomainListSyntax::Native,
            entries: vec!["exact corp.internal".into()],
        });
        doc.ip_lists.push(IpList {
            name: "corp-cidrs".into(),
            source: "admin".into(),
            entries: vec!["10.99.0.0/16".into()],
        });
        doc.scopes.push(ScopeEntry {
            scope_id: 9,
            mode: 0,
            flags: 0,
            rate_bps: 512 * 1024,
            burst_bytes: 512 * 1024,
            quota_bytes: 0,
            max_conns: 16,
        });

        // Add foreign Android rule that must survive edits untouched.
        let mut foreign = PolicyRuleV2::new("android-keep", "user");
        foreign.subject = Some("android.app:com.example.browser".into());
        foreign.foreign_platform_inactive = true;
        foreign.order = 0;
        doc.rules.push(foreign.clone());

        // Create a rich V3 Forward rule targeting a LAN device with domains, sni_absent,
        // named lists, all 43 L7 protocols, ech_only, quic_v2, grpc, and inline ResourceScope.
        let mut form = RuleForm::default();
        form.name = "lan-v3-full".into();
        form.uid_text = normalize_lan_subject_input("192.168.43.10").unwrap();
        assert_eq!(form.uid_text, "device.ip:192.168.43.10");
        form.set_direction_v2(RuleDirectionV2::Forward);
        form.set_transport_v2(TransportProtocolV2::Any);
        form.dst_cidr = "93.184.216.34/32, 1.1.1.1".into();
        form.dst_ip_list_names = vec!["corp-cidrs".into()];
        form.dport_text = "443, 8443-8445".into();
        form.domains_text = "example.com\n*.tracker.net".into();
        form.domain_list_names = vec!["corp-domains".into()];
        form.sni_absent = true;
        form.l7_protocols = active_l7_protocol_entries()
            .map(|e| e.key.to_string())
            .collect();
        assert_eq!(form.l7_protocols.len(), 43);
        form.ech_only = true;
        form.quic_v2 = true;
        form.grpc = true;
        form.action = ACTION_DROP;
        form.reject_action = true;
        form.scope_enabled = true;
        form.scope_rate_unit = RateUnit::Mbps;
        form.scope_rate_text = "10".into(); // 10 Mbps = 1_250_000 B/s
        form.scope_quota_unit = QuotaUnit::Gb;
        form.scope_quota_text = "2".into(); // 2 GiB
        form.scope_max_conns_text = "64".into();

        let next = upsert_rule_v2(&doc, None, &form, TargetPlatform::Linux).unwrap();
        assert_eq!(next.rules.len(), 2);
        // Foreign rule & named lists/scopes preserved verbatim.
        assert_eq!(next.rules[0].name, "android-keep");
        assert!(next.rules[0].foreign_platform_inactive);
        assert_eq!(next.domain_lists.len(), 1);
        assert_eq!(next.ip_lists.len(), 1);
        assert_eq!(next.scopes.len(), 1);
        assert!(next.forward_protection_enabled);

        let r = &next.rules[1];
        assert_eq!(r.subject.as_deref(), Some("device.ip:192.168.43.10"));
        assert_eq!(r.direction, RuleDirectionV2::Forward);
        assert_eq!(r.action, RuleActionV2::Reject);
        assert!(!r.observe);
        assert_eq!(r.l7_protocols.len(), 43);
        assert!(r.ech_only && r.quic_v2 && r.grpc);
        assert_eq!(r.dst_ports.len(), 2);
        let ds = r.domain_selector.as_ref().unwrap();
        assert!(ds.sni_absent);
        assert_eq!(ds.list_names, vec!["corp-domains"]);
        assert_eq!(ds.domains.len(), 2);
        let dst_ip = r.dst_ip_selector.as_ref().unwrap();
        assert_eq!(dst_ip.list_names, vec!["corp-cidrs"]);
        assert_eq!(dst_ip.cidrs, vec!["93.184.216.34/32", "1.1.1.1/32"]);
        match &r.resource_scope {
            Some(ResourceScopeRefV2::Inline(spec)) => {
                assert_eq!(spec.rate_bps, 1_250_000);
                assert_eq!(spec.burst_bytes, 1_250_000);
                assert_eq!(spec.quota_bytes, 2 * 1024 * 1024 * 1024);
                assert_eq!(spec.max_conns, 64);
            }
            other => panic!("expected inline scope, got {other:?}"),
        }

        // Round-trip back into RuleForm and re-save.
        let reloaded = RuleForm::from_v2_rule_for_platform(r, TargetPlatform::Linux).unwrap();
        assert_eq!(reloaded.direction_v2, RuleDirectionV2::Forward);
        assert_eq!(reloaded.l7_protocols.len(), 43);
        assert!(reloaded.ech_only && reloaded.quic_v2 && reloaded.grpc);
        assert!(reloaded.sni_absent);
        assert_eq!(reloaded.domain_list_names, vec!["corp-domains"]);
        assert_eq!(reloaded.dst_ip_list_names, vec!["corp-cidrs"]);
        assert!(reloaded.scope_enabled);
        assert_eq!(reloaded.scope_rate_unit, RateUnit::Mbps);
        assert_eq!(reloaded.scope_rate_text, "10");
        assert_eq!(reloaded.scope_quota_unit, QuotaUnit::Gb);
        assert_eq!(reloaded.scope_quota_text, "2");
        assert_eq!(reloaded.scope_max_conns_text, "64");

        // Switch to Observe + subnet subject and verify preservation of named lists.
        let mut edited = reloaded;
        edited.uid_text = normalize_lan_subject_input("192.168.43.0/24").unwrap();
        edited.shadow_mode = true;
        let next2 = upsert_rule_v2(&next, Some(1), &edited, TargetPlatform::Linux).unwrap();
        assert_eq!(next2.rules[1].subject.as_deref(), Some("subnet:192.168.43.0/24"));
        assert!(next2.rules[1].observe);
        assert_eq!(next2.rules[0].name, "android-keep");
    }

    #[test]
    fn resource_scope_validation_and_named_scope_preservation() {
        // Named ById scope must be preserved when inline toggle is off.
        let mut doc = RuleDocumentV2::empty();
        doc.scopes.push(ScopeEntry {
            scope_id: 7,
            mode: 0,
            flags: 0,
            rate_bps: 100 * 1024,
            burst_bytes: 100 * 1024,
            quota_bytes: 0,
            max_conns: 0,
        });
        let mut rule = PolicyRuleV2::new("named-scope-rule", "user");
        rule.resource_scope = Some(ResourceScopeRefV2::ById { scope_id: 7 });
        doc.rules.push(rule);

        let mut form = RuleForm::from_v2_rule(&doc.rules[0]).unwrap();
        assert_eq!(form.scope_named_id, Some(7));
        assert!(!form.scope_enabled);
        form.priority_text = "55".into();
        let saved = upsert_rule_v2(&doc, Some(0), &form, TargetPlatform::Linux).unwrap();
        assert_eq!(
            saved.rules[0].resource_scope,
            Some(ResourceScopeRefV2::ById { scope_id: 7 })
        );

        // Enabling inline scope with all fields empty must fail validation.
        let mut bad = RuleForm::default();
        bad.name = "bad-scope".into();
        bad.scope_enabled = true;
        assert!(upsert_rule_v2(&doc, None, &bad, TargetPlatform::Linux).is_err());

        // Burst without rate must fail validation.
        bad.scope_burst_text = "64".into();
        assert!(upsert_rule_v2(&doc, None, &bad, TargetPlatform::Linux).is_err());

        // Overflow rate must fail validation.
        bad.scope_burst_text.clear();
        bad.scope_rate_text = "999999999999999999999".into();
        assert!(upsert_rule_v2(&doc, None, &bad, TargetPlatform::Linux).is_err());
    }

    #[test]
    fn network_gate_subject_extraction_and_parsing_supports_non_uid_subjects() {
        let mut doc = RuleDocumentV2::empty();
        doc.network_gates = vec![
            NetworkGateV2 {
                subject: "linux.app:org.mozilla.firefox".into(),
                network_context: NetworkContext::Wifi,
                blocked: true,
                name: String::new(),
                foreign_platform_inactive: false,
            },
            NetworkGateV2 {
                subject: "linux.svc:sshd".into(),
                network_context: NetworkContext::Vpn,
                blocked: true,
                name: String::new(),
                foreign_platform_inactive: false,
            },
            NetworkGateV2 {
                subject: "android.app:com.example.mail".into(),
                network_context: NetworkContext::Mobile,
                blocked: true,
                name: String::new(),
                foreign_platform_inactive: true,
            },
        ];
        let gates = extract_subject_network_gates(&doc);
        assert_eq!(gates.len(), 3);
        assert!(gates
            .iter()
            .any(|g| g.subject == "linux.app:org.mozilla.firefox" && g.wifi_blocked));
        assert!(gates
            .iter()
            .any(|g| g.subject == "linux.svc:sshd" && g.vpn_blocked));
        assert!(gates.iter().any(|g| {
            g.subject == "android.app:com.example.mail"
                && g.mobile_blocked
                && g.foreign_platform_inactive
        }));

        assert_eq!(
            parse_gate_subject_input("linux.svc:sshd", TargetPlatform::Linux).unwrap(),
            "linux.svc:sshd"
        );
        assert_eq!(
            parse_gate_subject_input("10123", TargetPlatform::Android).unwrap(),
            "android.uid:10123"
        );
        assert!(parse_gate_subject_input("4294967295", TargetPlatform::Linux).is_err());
        assert!(parse_gate_subject_input("device.ip:192.168.43.10", TargetPlatform::Linux).is_err());
    }

    #[test]
    fn prefill_from_activity_captures_subject_forward_domain_l7_and_ech() {
        let item = ActivityItem {
            id: "a1".into(),
            kind: ActivityKind::Connections,
            timestamp_us: 100,
            uid: u32::MAX,
            subject: "device.ip:192.168.43.10".into(),
            subject_id: 42,
            raw_uid: None,
            network: 1,
            family: 4,
            protocol: 6,
            direction: 2,
            src_ip: "192.168.43.10".into(),
            src_port: 51234,
            dst_ip: "93.184.216.34".into(),
            dst_port: 443,
            domain: Some("cdn.example.org".into()),
            qtype: None,
            rcode: None,
            action: "allow".into(),
            rule_name: None,
            packets: [2, 2],
            bytes: [200, 200],
            ct_fastpath: false,
            l7_protocols: vec!["tls".into(), "http2".into()],
            ech_seen: true,
            quic_v2_seen: false,
            grpc_seen: true,
            scope_id: None,
            scope_drop_reason: None,
        };
        let prefill = RulePrefill::from_activity(&item, TargetPlatform::Linux);
        let form = RuleForm::from_prefill(&prefill);
        assert_eq!(form.uid_text, "device.ip:192.168.43.10");
        assert_eq!(form.direction_v2, RuleDirectionV2::Forward);
        assert_eq!(form.domains_text, "cdn.example.org");
        assert_eq!(form.l7_protocols, vec!["tls", "http2"]);
        assert!(form.ech_only);
        assert!(form.grpc);
        assert!(!form.uid_text.contains("4294967295"));
    }

    #[test]
    fn r1_v2_direct_upsert_delete_and_quick_rule_preserve_unrelated_v2_rules_and_settings() {
        use crate::features::rules::quick_rule::{
            merge_quick_rule_from_activity_action_v2, QuickRuleAction,
        };

        let mut doc = RuleDocumentV2::empty();
        doc.forward_protection_enabled = true;
        doc.subscriptions.push(SubscriptionToggleV2 {
            id: "sakamoto-standard".into(),
            enabled: true,
            action: Some(RuleActionV2::Reject),
            observe: false,
        });

        let mut foreign = PolicyRuleV2::new("android-browser-block", "user");
        foreign.subject = Some("android.app:com.example.browser".into());
        foreign.foreign_platform_inactive = true;
        foreign.l7_protocols = vec!["tls".into(), "quic".into()];
        foreign.ech_only = true;
        foreign.order = 0;
        doc.rules.push(foreign.clone());

        let mut scoped = PolicyRuleV2::new("lan-quota", "user");
        scoped.subject = Some("device.ip:192.168.43.10".into());
        scoped.direction = RuleDirectionV2::Forward;
        scoped.resource_scope = Some(ResourceScopeRefV2::Inline(ResourceScopeSpecV2 {
            scope_id: None,
            mode: 0,
            flags: 0,
            rate_bps: 1024 * 1024,
            burst_bytes: 256 * 1024,
            quota_bytes: 0,
            max_conns: 100,
        }));
        scoped.order = 1;
        doc.rules.push(scoped.clone());

        let mut form = RuleForm::default();
        form.name = "ui-allow-https".into();
        form.action = ACTION_ALLOW;
        form.dport_text = "443".into();
        let after_add = upsert_rule_v2(&doc, None, &form, TargetPlatform::Linux).unwrap();
        assert_eq!(after_add.rules.len(), 3);
        assert!(after_add.forward_protection_enabled);
        assert_eq!(after_add.rules[0].name, "android-browser-block");
        assert!(after_add.rules[0].ech_only);
        assert_eq!(after_add.rules[1].direction, RuleDirectionV2::Forward);
        assert!(after_add.rules[1].resource_scope.is_some());

        let item = ActivityItem {
            id: "act-1".into(),
            kind: ActivityKind::Connections,
            timestamp_us: 1,
            uid: 1000,
            subject: "linux.uid:1000".into(),
            subject_id: 0,
            raw_uid: Some(1000),
            network: 1,
            family: 4,
            protocol: 6,
            direction: 3,
            src_ip: "10.0.0.2".into(),
            src_port: 40000,
            dst_ip: "93.184.216.34".into(),
            dst_port: 8443,
            domain: None,
            qtype: None,
            rcode: None,
            action: "allow".into(),
            rule_name: None,
            packets: [1, 1],
            bytes: [64, 64],
            ct_fastpath: false,
            l7_protocols: Vec::new(),
            ech_seen: false,
            quic_v2_seen: false,
            grpc_seen: false,
            scope_id: None,
            scope_drop_reason: None,
        };
        let (after_quick, _) = merge_quick_rule_from_activity_action_v2(
            &after_add,
            &item,
            QuickRuleAction::Drop,
            TargetPlatform::Linux,
        )
        .unwrap();
        assert_eq!(after_quick.rules.len(), 4);
        assert!(after_quick.rules[0].foreign_platform_inactive);
        assert!(after_quick.rules[1].resource_scope.is_some());

        let after_del = delete_rule_v2(&after_quick, 2).unwrap();
        assert_eq!(after_del.rules.len(), 3);
        assert_eq!(after_del.rules[0].name, "android-browser-block");
        assert_eq!(after_del.rules[1].name, "lan-quota");
    }

    #[test]
    fn persisted_by_id_scope_sole_owner_and_shared_detach_without_conflict() {
        use sakamoto_control_ipc::ScopeEntry;

        // 1. Sole-owner ById scope: backfills inline fields, clears scope_id,
        //    editing rate succeeds and prunes orphaned old scope_id.
        let mut doc = RuleDocumentV2::empty();
        doc.scopes.push(ScopeEntry {
            scope_id: 7,
            mode: 1,
            flags: 0,
            rate_bps: 512 * 1024,
            burst_bytes: 128 * 1024,
            quota_bytes: 50 * 1024 * 1024,
            max_conns: 48,
        });
        let mut r = PolicyRuleV2::new("sole-scoped", "user");
        r.resource_scope = Some(ResourceScopeRefV2::ById { scope_id: 7 });
        doc.rules.push(r);

        let mut form =
            RuleForm::from_v2_rule_in_doc_for_platform(&doc, 0, TargetPlatform::Linux).unwrap();
        assert!(form.scope_enabled, "sole owner ById must open inline");
        assert_eq!(form.scope_id, None, "must clear scope_id to avoid conflicts");
        assert_eq!(form.scope_named_id, None);
        assert_eq!(form.scope_mode, 1, "must preserve scope mode");
        assert_eq!(form.scope_rate_text, "512");
        assert_eq!(form.scope_burst_text, "128");
        assert_eq!(form.scope_quota_text, "50");
        assert_eq!(form.scope_max_conns_text, "48");

        // Modify rate and save -> no conflict, old orphaned scope_id 7 pruned.
        form.scope_rate_text = "1024".into();
        let saved = upsert_rule_v2(&doc, Some(0), &form, TargetPlatform::Linux).unwrap();
        assert!(
            saved.scopes.is_empty(),
            "orphaned old scope_id 7 must be pruned after switching to new inline spec"
        );
        match saved.rules[0].resource_scope.as_ref().unwrap() {
            ResourceScopeRefV2::Inline(spec) => {
                assert_eq!(spec.scope_id, None);
                assert_eq!(spec.mode, 1);
                assert_eq!(spec.rate_bps, 1024 * 1024);
                assert_eq!(spec.max_conns, 48);
            }
            other => panic!("expected Inline spec, got {other:?}"),
        }

        // Disable scope completely -> saved with resource_scope = None & scopes empty.
        form.set_scope_enabled(false);
        let disabled = upsert_rule_v2(&doc, Some(0), &form, TargetPlatform::Linux).unwrap();
        assert!(disabled.rules[0].resource_scope.is_none());
        assert!(disabled.scopes.is_empty());

        // 2. Shared ById scope (>= 2 rules): shows summary + ref count; detaching
        //    clears scope_named_id/scope_id while preserving shared scope for rule #1.
        let mut shared_doc = RuleDocumentV2::empty();
        shared_doc.scopes.push(ScopeEntry {
            scope_id: 9,
            mode: 0,
            flags: 0,
            rate_bps: 256 * 1024,
            burst_bytes: 64 * 1024,
            quota_bytes: 10 * 1024 * 1024,
            max_conns: 16,
        });
        let mut r0 = PolicyRuleV2::new("shared-a", "user");
        r0.resource_scope = Some(ResourceScopeRefV2::ById { scope_id: 9 });
        let mut r1 = PolicyRuleV2::new("shared-b", "user");
        r1.resource_scope = Some(ResourceScopeRefV2::ById { scope_id: 9 });
        shared_doc.rules.push(r0);
        shared_doc.rules.push(r1);

        let mut shared_form =
            RuleForm::from_v2_rule_in_doc_for_platform(&shared_doc, 0, TargetPlatform::Linux)
                .unwrap();
        assert!(!shared_form.scope_enabled);
        assert_eq!(shared_form.scope_named_id, Some(9));
        assert_eq!(shared_form.scope_id, None);
        assert_eq!(shared_form.scope_shared_ref_count, 2);
        assert!(shared_form
            .scope_shared_summary
            .as_deref()
            .is_some_and(|s| s.contains("256 KB/s") && s.contains("10 MB")));
        // Pre-filled values ready for detaching:
        assert_eq!(shared_form.scope_rate_text, "256");

        shared_form.detach_shared_scope_to_inline();
        shared_form.scope_rate_text = "512".into();
        let after_detach =
            upsert_rule_v2(&shared_doc, Some(0), &shared_form, TargetPlatform::Linux).unwrap();
        // Rule #1 still references scope_id 9 -> scope 9 MUST be preserved!
        assert_eq!(after_detach.scopes.len(), 1);
        assert_eq!(after_detach.scopes[0].scope_id, 9);
        assert!(matches!(
            after_detach.rules[0].resource_scope,
            Some(ResourceScopeRefV2::Inline(ref s)) if s.scope_id.is_none() && s.rate_bps == 512 * 1024
        ));
        assert!(matches!(
            after_detach.rules[1].resource_scope,
            Some(ResourceScopeRefV2::ById { scope_id: 9 })
        ));
    }

    #[test]
    fn lossless_family_observe_action_tiny_scope_and_overflow_guards() {
        use sakamoto_control_ipc::rule_model::IpFamily;

        // 1. No-CIDR IPv6-only rule + Observe + Reject action round-trip losslessly.
        let mut doc = RuleDocumentV2::empty();
        let mut rule = PolicyRuleV2::new("observe-reject-ipv6", "user");
        rule.family = Some(IpFamily::V6);
        rule.action = RuleActionV2::Reject;
        rule.observe = true;
        rule.resource_scope = Some(ResourceScopeRefV2::Inline(ResourceScopeSpecV2 {
            scope_id: None,
            mode: 1,
            flags: 0,
            rate_bps: 1, // tiny non-zero rate (1 B/s)
            burst_bytes: 4096,
            quota_bytes: 1, // tiny non-zero quota (1 B)
            max_conns: 2,
        }));
        doc.rules.push(rule);

        let form =
            RuleForm::from_v2_rule_in_doc_for_platform(&doc, 0, TargetPlatform::Linux).unwrap();
        assert_eq!(form.explicit_family, Some(IpFamily::V6));
        assert!(form.shadow_mode);
        assert!(form.reject_action);
        assert_ne!(form.scope_rate_text, "0.00");
        assert_ne!(form.scope_quota_text, "0.00");

        let saved = upsert_rule_v2(&doc, Some(0), &form, TargetPlatform::Linux).unwrap();
        assert_eq!(saved.rules[0].family, Some(IpFamily::V6));
        assert!(saved.rules[0].observe);
        assert_eq!(saved.rules[0].action, RuleActionV2::Reject);
        match saved.rules[0].resource_scope.as_ref().unwrap() {
            ResourceScopeRefV2::Inline(spec) => {
                assert_eq!(spec.rate_bps, 1);
                assert_eq!(spec.quota_bytes, 1);
                assert_eq!(spec.mode, 1);
            }
            other => panic!("expected Inline spec, got {other:?}"),
        }

        // 2. u64::MAX / 2^64 IEEE-754 overflow must be cleanly rejected.
        assert!(parse_positive_scaled_u64("18446744073709551616", 1, "配额").is_err());
        assert!(parse_positive_scaled_u64("18014398509481984", 1024, "限速").is_err());

        // 3. burst_bytes = u64::MAX must never panic on saturating_add.
        let mut huge_burst_rule = PolicyRuleV2::new("huge-burst", "user");
        huge_burst_rule.resource_scope = Some(ResourceScopeRefV2::Inline(ResourceScopeSpecV2 {
            scope_id: None,
            mode: 0,
            flags: 0,
            rate_bps: 4096,
            burst_bytes: u64::MAX,
            quota_bytes: 0,
            max_conns: 0,
        }));
        let huge_form =
            RuleForm::from_v2_rule_for_platform(&huge_burst_rule, TargetPlatform::Linux).unwrap();
        assert!(!huge_form.scope_burst_text.is_empty());

        // 4. RulePrefill with domain AND dst_port preserves dst_port.
        let act = ActivityItem {
            id: "act-dom-port".into(),
            kind: ActivityKind::Connections,
            timestamp_us: 1,
            uid: 1000,
            subject: "linux.uid:1000".into(),
            subject_id: 0,
            raw_uid: Some(1000),
            network: 1,
            family: 4,
            protocol: 6,
            direction: 3,
            src_ip: "10.0.0.2".into(),
            src_port: 50000,
            dst_ip: "1.1.1.1".into(),
            dst_port: 8443,
            domain: Some("api.example.org".into()),
            qtype: None,
            rcode: None,
            action: "allow".into(),
            rule_name: None,
            packets: [1, 1],
            bytes: [64, 64],
            ct_fastpath: false,
            l7_protocols: vec!["tls".into()],
            ech_seen: false,
            quic_v2_seen: false,
            grpc_seen: false,
            scope_id: None,
            scope_drop_reason: None,
        };
        let prefill = RulePrefill::from_activity(&act, TargetPlatform::Linux);
        assert_eq!(prefill.domains, vec!["api.example.org".to_string()]);
        assert_eq!(prefill.dst_port, "8443");

        // 5. Sentinel u32::MAX subject in activity must be filtered to None.
        let mut sentinel_act = act;
        sentinel_act.uid = u32::MAX;
        sentinel_act.subject = "android.uid:4294967295".into();
        assert_eq!(
            RulePrefill::from_activity(&sentinel_act, TargetPlatform::Android).subject,
            None
        );

        // 6. burst_bytes == u32::MAX clamps to 4_194_303 KB so re-saving does not overflow u32::MAX.
        let mut max_burst_doc = RuleDocumentV2::empty();
        let mut max_burst_rule = PolicyRuleV2::new("max-burst", "user");
        max_burst_rule.resource_scope = Some(ResourceScopeRefV2::Inline(ResourceScopeSpecV2 {
            scope_id: None,
            mode: 0,
            flags: 0,
            rate_bps: 4096,
            burst_bytes: u64::from(u32::MAX),
            quota_bytes: 0,
            max_conns: 0,
        }));
        max_burst_doc.rules.push(max_burst_rule);
        let max_burst_form = RuleForm::from_v2_rule_in_doc_for_platform(
            &max_burst_doc,
            0,
            TargetPlatform::Linux,
        )
        .unwrap();
        assert_eq!(max_burst_form.scope_burst_text, "4194303");
        let max_burst_saved =
            upsert_rule_v2(&max_burst_doc, Some(0), &max_burst_form, TargetPlatform::Linux)
                .expect("clamped u32::MAX burst must re-save without overflow error");
        assert!(matches!(
            max_burst_saved.rules[0].resource_scope,
            Some(ResourceScopeRefV2::Inline(ref s)) if s.burst_bytes <= u64::from(u32::MAX)
        ));
    }

    #[test]
    fn explicit_family_named_ip_list_sync_and_conflict_validation() {
        use sakamoto_control_ipc::rule_model::IpFamily;

        let mut doc = RuleDocumentV2::empty();
        doc.ip_lists.push(IpList {
            name: "corp-ips".into(),
            source: "user".into(),
            entries: vec!["10.0.0.0/8".into(), "2001:db8::/32".into()],
        });

        // 1. Named IP list + explicit V6 -> persists Some(V6); switching back to None -> persists None.
        let mut form = RuleForm::default();
        form.name = "named-ip-family".into();
        form.dst_ip_list_names = vec!["corp-ips".into()];
        form.explicit_family = Some(IpFamily::V6);
        let saved_v6 = upsert_rule_v2(&doc, None, &form, TargetPlatform::Linux).unwrap();
        assert_eq!(saved_v6.rules[0].family, Some(IpFamily::V6));

        let mut edit_back =
            RuleForm::from_v2_rule_in_doc_for_platform(&saved_v6, 0, TargetPlatform::Linux).unwrap();
        assert_eq!(edit_back.explicit_family, Some(IpFamily::V6));
        edit_back.explicit_family = None;
        let saved_any = upsert_rule_v2(&saved_v6, Some(0), &edit_back, TargetPlatform::Linux)
            .unwrap();
        assert_eq!(
            saved_any.rules[0].family, None,
            "clearing explicit_family on named IP list rule must not leave stale Some(V6)"
        );

        // 2. Explicit V6 + IPv4 literal CIDR -> rejected cleanly.
        let mut conflict_v6_v4 = RuleForm::default();
        conflict_v6_v4.name = "bad-v6-v4".into();
        conflict_v6_v4.explicit_family = Some(IpFamily::V6);
        conflict_v6_v4.dst_cidr = "1.2.3.4/32".into();
        assert!(upsert_rule_v2(&doc, None, &conflict_v6_v4, TargetPlatform::Linux)
            .unwrap_err()
            .contains("地址族冲突"));

        // 3. src=0.0.0.0/0 + dst=::/0 -> rejected cleanly.
        let mut conflict_src_dst = RuleForm::default();
        conflict_src_dst.name = "bad-src-dst".into();
        conflict_src_dst.src_cidr = "0.0.0.0/0".into();
        conflict_src_dst.dst_cidr = "::/0".into();
        assert!(upsert_rule_v2(&doc, None, &conflict_src_dst, TargetPlatform::Linux)
            .unwrap_err()
            .contains("地址族冲突"));

        // 4. src=0.0.0.0/0 + dst_ip_list_names=["corp-ips"] -> MUST keep Some(V4) (not swallowed).
        let mut wc_with_list = RuleForm::default();
        wc_with_list.name = "wc-v4-with-list".into();
        wc_with_list.src_cidr = "0.0.0.0/0".into();
        wc_with_list.dst_ip_list_names = vec!["corp-ips".into()];
        let saved_wc_list = upsert_rule_v2(&doc, None, &wc_with_list, TargetPlatform::Linux).unwrap();
        assert_eq!(saved_wc_list.rules[0].family, Some(IpFamily::V4));

        // 5. Dual wildcard "0.0.0.0/0, ::/0" + explicit V6 -> rejected cleanly (no overwrite!).
        let mut dual_wc_v6 = RuleForm::default();
        dual_wc_v6.name = "dual-wc-v6".into();
        dual_wc_v6.explicit_family = Some(IpFamily::V6);
        dual_wc_v6.dst_cidr = "0.0.0.0/0, ::/0".into();
        assert!(upsert_rule_v2(&doc, None, &dual_wc_v6, TargetPlatform::Linux)
            .unwrap_err()
            .contains("地址族冲突"));

        // 6. Alternate IPv6 zero form "0::/0" recognized as IPv6 wildcard.
        let mut alt_v6 = RuleForm::default();
        alt_v6.name = "alt-v6-wc".into();
        alt_v6.dst_cidr = "0::/0".into();
        let saved_alt_v6 = upsert_rule_v2(&doc, None, &alt_v6, TargetPlatform::Linux).unwrap();
        assert_eq!(saved_alt_v6.rules[0].family, Some(IpFamily::V6));
        assert!(saved_alt_v6.rules[0].dst_ip_selector.is_none());

        // 7. Mixing wildcard + concrete CIDR in the same field -> rejected cleanly.
        let mut mixed_wc_lit = RuleForm::default();
        mixed_wc_lit.name = "mixed-wc-lit".into();
        mixed_wc_lit.dst_cidr = "0.0.0.0/0, 10.0.0.0/8".into();
        assert!(upsert_rule_v2(&doc, None, &mixed_wc_lit, TargetPlatform::Linux)
            .unwrap_err()
            .contains("混写"));

        // 8. Imported rule with `family: Some(IpFamily::Any)` normalizes to `explicit_family: None`.
        let mut any_fam_doc = RuleDocumentV2::empty();
        let mut any_rule = PolicyRuleV2::new("any-family", "user");
        any_rule.family = Some(IpFamily::Any);
        any_fam_doc.rules.push(any_rule);
        let any_form = RuleForm::from_v2_rule_in_doc_for_platform(
            &any_fam_doc,
            0,
            TargetPlatform::Linux,
        )
        .unwrap();
        assert_eq!(any_form.explicit_family, None);

        // 9. Mixing "*" / "any" with concrete CIDR or single-stack wildcard -> rejected cleanly.
        let mut mixed_star_cidr = RuleForm::default();
        mixed_star_cidr.name = "mixed-star-cidr".into();
        mixed_star_cidr.dst_cidr = "*, 10.0.0.0/8".into();
        assert!(upsert_rule_v2(&doc, None, &mixed_star_cidr, TargetPlatform::Linux)
            .unwrap_err()
            .contains("混写"));

        let mut mixed_star_v4 = RuleForm::default();
        mixed_star_v4.name = "mixed-star-v4".into();
        mixed_star_v4.dst_cidr = "any, 0.0.0.0/0".into();
        assert!(upsert_rule_v2(&doc, None, &mixed_star_v4, TargetPlatform::Linux)
            .unwrap_err()
            .contains("混写"));

        // 10. Cross-side single-stack wildcard + opposite-family dual-stack literal -> rejected!
        let mut cross_wc_dual = RuleForm::default();
        cross_wc_dual.name = "cross-wc-dual".into();
        cross_wc_dual.src_cidr = "0.0.0.0/0".into();
        cross_wc_dual.dst_cidr = "10.0.0.0/8, 2001:db8::/32".into();
        assert!(upsert_rule_v2(&doc, None, &cross_wc_dual, TargetPlatform::Linux)
            .unwrap_err()
            .contains("单栈全网通配"));

        // 11. Tiny non-zero rate/quota (< 1 byte after scaling) gives dedicated "过小" error.
        let tiny_err = parse_positive_scaled_u64("0.0001", 1024, "限速").unwrap_err();
        assert!(tiny_err.contains("过小"), "unexpected error: {tiny_err}");

        // 12. Bare IPv6 CIDR in subject input auto-completes to canonical `subnet:fd00::/64`.
        assert_eq!(
            parse_form_subject_v2("fd00::/64", TargetPlatform::Linux).unwrap(),
            Some("subnet:fd00::/64".to_string())
        );

        // 13. All Windows canonical subject prefixes (including `win.exe:` containing `/`)
        //     must round-trip cleanly without being misparsed as `subnet:`.
        assert_eq!(
            parse_form_subject_v2("win.exe:C:/Windows/System32/svchost.exe", TargetPlatform::Linux)
                .unwrap(),
            Some("win.exe:C:/Windows/System32/svchost.exe".to_string())
        );
        assert_eq!(
            parse_form_subject_v2("win.pkg:Microsoft.WindowsStore_8wekyb3d8bbwe", TargetPlatform::Linux)
                .unwrap(),
            Some("win.pkg:Microsoft.WindowsStore_8wekyb3d8bbwe".to_string())
        );
        assert_eq!(
            parse_form_subject_v2("win.sys:system", TargetPlatform::Linux).unwrap(),
            Some("win.sys:system".to_string())
        );
    }

    #[test]
    fn single_stack_cidr_does_not_lock_explicit_family_across_v4_v6_edits() {
        use sakamoto_control_ipc::rule_model::IpFamily;

        let doc = RuleDocumentV2::empty();
        // 1. Create an IPv4 single-stack CIDR rule -> normalized family is Some(V4).
        let mut form = RuleForm::default();
        form.name = "switch-family".into();
        form.dst_cidr = "93.184.216.34/32".into();
        let saved_v4 = upsert_rule_v2(&doc, None, &form, TargetPlatform::Linux).unwrap();
        assert_eq!(saved_v4.rules[0].family, Some(IpFamily::V4));

        // 2. Reload for edit: explicit_family must NOT be locked because V4 is implied by CIDR.
        let mut edit =
            RuleForm::from_v2_rule_in_doc_for_platform(&saved_v4, 0, TargetPlatform::Linux)
                .unwrap();
        assert_eq!(edit.explicit_family, None);

        // 3. Edit CIDR from IPv4 to IPv6 -> succeeds and derives Some(V6).
        edit.dst_cidr = "2001:db8::/32".into();
        let saved_v6 = upsert_rule_v2(&saved_v4, Some(0), &edit, TargetPlatform::Linux).unwrap();
        assert_eq!(saved_v6.rules[0].family, Some(IpFamily::V6));

        // 4. Reload IPv6 rule and edit back to IPv4 -> succeeds and derives Some(V4).
        let mut edit_back =
            RuleForm::from_v2_rule_in_doc_for_platform(&saved_v6, 0, TargetPlatform::Linux)
                .unwrap();
        assert_eq!(edit_back.explicit_family, None);
        edit_back.dst_cidr = "10.0.0.0/8".into();
        let saved_v4_again =
            upsert_rule_v2(&saved_v6, Some(0), &edit_back, TargetPlatform::Linux).unwrap();
        assert_eq!(saved_v4_again.rules[0].family, Some(IpFamily::V4));

        // 5. Clear CIDR to "*" -> family clears to None (no stale V4 drift).
        let mut edit_any =
            RuleForm::from_v2_rule_in_doc_for_platform(&saved_v4_again, 0, TargetPlatform::Linux)
                .unwrap();
        edit_any.dst_cidr = "*".into();
        let saved_any =
            upsert_rule_v2(&saved_v4_again, Some(0), &edit_any, TargetPlatform::Linux).unwrap();
        assert_eq!(saved_any.rules[0].family, None);
    }

    #[test]
    fn activity_prefill_never_turns_unknown_or_non_uid_zero_into_root() {
        let mut base = ActivityItem {
            id: "u0".into(),
            kind: ActivityKind::Connections,
            timestamp_us: 1,
            uid: 0,
            subject: "unknown".into(),
            subject_id: 0,
            raw_uid: None,
            network: 1,
            family: 4,
            protocol: 6,
            direction: 3,
            src_ip: "10.0.0.2".into(),
            src_port: 40000,
            dst_ip: "1.1.1.1".into(),
            dst_port: 443,
            domain: None,
            qtype: None,
            rcode: None,
            action: "allow".into(),
            rule_name: None,
            packets: [1, 1],
            bytes: [64, 64],
            ct_fastpath: false,
            l7_protocols: Vec::new(),
            ech_seen: false,
            quic_v2_seen: false,
            grpc_seen: false,
            scope_id: None,
            scope_drop_reason: None,
        };
        assert_eq!(
            RulePrefill::from_activity(&base, TargetPlatform::Linux).subject,
            None,
            "unknown with uid==0 must never become linux.uid:0"
        );

        // Empty subject + uid==0 + raw_uid==None must also NOT assume root.
        base.subject = String::new();
        assert_eq!(
            RulePrefill::from_activity(&base, TargetPlatform::Linux).subject,
            None
        );

        // Non-UID subject with uid==0 preserves non-UID subject.
        base.subject = "linux.svc:nginx.service".into();
        base.raw_uid = Some(0);
        assert_eq!(
            RulePrefill::from_activity(&base, TargetPlatform::Linux).subject.as_deref(),
            Some("linux.svc:nginx.service")
        );

        // Genuine root (`linux.uid:0` or empty subject with `raw_uid: Some(0)`) is preserved.
        base.subject = "linux.uid:0".into();
        assert_eq!(
            RulePrefill::from_activity(&base, TargetPlatform::Linux).subject.as_deref(),
            Some("linux.uid:0")
        );
        base.subject = String::new();
        base.raw_uid = Some(0);
        assert_eq!(
            RulePrefill::from_activity(&base, TargetPlatform::Linux).subject.as_deref(),
            Some("linux.uid:0")
        );
    }

    #[test]
    fn single_stack_wildcard_with_named_ip_list_is_symmetric_across_load_and_save() {
        use sakamoto_control_ipc::rule_model::{IpFamily, IpSelectorV2, PolicyRuleV2, RuleDocumentV2};

        let mut doc = RuleDocumentV2::empty();
        let mut rule = PolicyRuleV2::new("v4-wildcard-plus-list", "user");
        rule.family = Some(IpFamily::V4);
        rule.dst_ip_selector = Some(IpSelectorV2 {
            list_names: vec!["corp_ips".to_string()],
            cidrs: vec!["0.0.0.0/0".to_string()],
        });
        doc.rules.push(rule.clone());

        // Loading a rule with `0.0.0.0/0` + named IP list must recognize `V4` as implied
        // (matching `upsert_rule_v2`), so `explicit_family` is NOT spuriously locked.
        let mut form = RuleForm::from_v2_rule_with_scopes(
            &rule,
            &doc.scopes,
            &doc.rules,
            TargetPlatform::Linux,
        )
        .expect("load wildcard+list");
        assert_eq!(
            form.explicit_family, None,
            "single-stack wildcard with named IP list implies V4 and must not lock explicit_family"
        );

        // User switches the wildcard from IPv4 (`0.0.0.0/0`) to IPv6 (`::/0`) and saves.
        form.dst_cidr = "::/0".to_string();
        let updated =
            upsert_rule_v2(&doc, Some(0), &form, TargetPlatform::Linux).expect("switch wildcard v4 -> v6");
        assert_eq!(updated.rules[0].family, Some(IpFamily::V6));
        assert_eq!(
            updated.rules[0]
                .dst_ip_selector
                .as_ref()
                .map(|s| s.list_names.clone()),
            Some(vec!["corp_ips".to_string()])
        );
    }
}
