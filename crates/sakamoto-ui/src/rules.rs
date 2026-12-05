//! Authoritative VPP `sakamoto-config-v1` rule model, editor helpers,
//! `sakamoto-standard-v1` preset pack safe merge, and quick-rule builders.
//!
//! VPP owns persistence, compilation, and revision increments (ADR-0003).
//! This module strictly shapes, validates, and merges caller-owned documents
//! before submission over Unix Socket IPC.

use sakamoto_control_ipc::{ActivityItem, ActivityKind, NetworkContext};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Authoritative VPP capacity limits (`sakamoto-config-v1`).
pub const CONFIG_FORMAT_V1: &str = "sakamoto-config-v1";
pub const MAX_RULES: usize = 256;
pub const MAX_GROUPS: usize = 64;
pub const MAX_EDGES: usize = 512;
pub const MAX_BINDINGS: usize = 128;
pub const MAX_LISTS: usize = 64;
pub const MAX_DOMAIN_ENTRIES: usize = 256;
pub const PRESET_PACK_SOURCE: &str = "sakamoto-standard-v1";
pub const QUICK_RULE_SOURCE: &str = "sakamoto-ui-quick";
pub const USER_RULE_SOURCE: &str = "sakamoto-ui";

pub const UID_ANY: u32 = u32::MAX;
pub const NETWORK_ANY: u32 = u32::MAX;
pub const IFINDEX_ANY: u32 = u32::MAX;

pub const PROTOCOL_ANY: u32 = 0;
pub const PROTOCOL_TCP: u32 = 6;
pub const PROTOCOL_UDP: u32 = 17;

pub const DIRECTION_ANY: u32 = 0;
pub const DIRECTION_INPUT: u32 = 1;
pub const DIRECTION_OUTPUT: u32 = 3;

pub const ACTION_ALLOW: u32 = 1;
pub const ACTION_DROP: u32 = 2;

/// VPP `sakamoto-config-v1` document exchanged with `rules.export` / `rules.import`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDocument {
    pub format: String,
    pub rules: Vec<RuleEntry>,
    #[serde(default)]
    pub groups: Vec<u32>,
    #[serde(default)]
    pub edges: Vec<[u32; 3]>,
    #[serde(default)]
    pub bindings: Vec<[u32; 5]>,
    #[serde(default)]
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
    pub syntax: String,
    pub entries: Vec<String>,
}

/// Parsed fields of a VPP 16-field (+ optional hex expression) direct rule string.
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

impl DirectRuleFields {
    pub fn parse(definition: &str) -> Result<Self, String> {
        let fields: Vec<&str> = definition.split_whitespace().collect();
        if fields.len() != 16 && fields.len() != 17 {
            return Err("规则定义必须包含 16 个字段和可选表达式十六进制串".into());
        }
        let u64_f = |i: usize, label: &str| {
            fields[i]
                .parse::<u64>()
                .map_err(|_| format!("字段 {label} 不是有效无符号整数"))
        };
        let u32_f = |i: usize, label: &str| {
            fields[i]
                .parse::<u32>()
                .map_err(|_| format!("字段 {label} 不是有效无符号整数"))
        };
        let src_family = validate_cidr_token(fields[10])?;
        let dst_family = validate_cidr_token(fields[11])?;
        if src_family != dst_family {
            return Err("源 CIDR 与目标 CIDR 地址族必须一致（IPv4 需配 0.0.0.0/0，IPv6 需配 ::/0）".into());
        }
        let protocol = u32_f(7, "protocol")?;
        if protocol > 255 {
            return Err("protocol 必须 <= 255".into());
        }
        let direction = u32_f(8, "direction")?;
        if !matches!(direction, DIRECTION_ANY | DIRECTION_INPUT | DIRECTION_OUTPUT) {
            return Err("direction 仅支持 0(全部)/1(入站)/3(出站)".into());
        }
        let action = u32_f(9, "action")?;
        if !matches!(action, ACTION_ALLOW | ACTION_DROP) {
            return Err("action 仅支持 1(ALLOW)/2(DROP)".into());
        }
        let sport_first = u32_f(12, "sport_first")?;
        let sport_last = u32_f(13, "sport_last")?;
        let dport_first = u32_f(14, "dport_first")?;
        let dport_last = u32_f(15, "dport_last")?;
        if sport_first > sport_last || sport_last > 65535 {
            return Err("源端口范围无效".into());
        }
        if dport_first > dport_last || dport_last > 65535 {
            return Err("目标端口范围无效".into());
        }
        let expression_hex = if fields.len() == 17 {
            let hex = fields[16];
            if hex.is_empty()
                || hex.len() > 128
                || hex.len() % 2 != 0
                || !hex.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err("表达式必须为 1..64 字节十六进制串".into());
            }
            Some(hex.to_ascii_lowercase())
        } else {
            None
        };
        Ok(Self {
            version: u64_f(0, "version")?,
            base_version: u64_f(1, "base_version")?,
            uid: u32_f(2, "uid")?,
            network_context: u32_f(3, "network_context")?,
            ifindex: u32_f(4, "ifindex")?,
            priority: u32_f(5, "priority")?,
            order: u32_f(6, "order")?,
            protocol,
            direction,
            action,
            src_cidr: fields[10].to_string(),
            dst_cidr: fields[11].to_string(),
            sport_first,
            sport_last,
            dport_first,
            dport_last,
            expression_hex,
        })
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

    pub fn action_label(&self) -> &'static str {
        match self.action {
            ACTION_ALLOW => "ALLOW",
            ACTION_DROP => "DROP",
            _ => "UNKNOWN",
        }
    }

    pub fn protocol_label(&self) -> &'static str {
        match self.protocol {
            PROTOCOL_ANY => "ANY",
            PROTOCOL_TCP => "TCP",
            PROTOCOL_UDP => "UDP",
            1 => "ICMP",
            _ => "OTHER",
        }
    }

    pub fn direction_label(&self) -> &'static str {
        match self.direction {
            DIRECTION_ANY => "双向",
            DIRECTION_INPUT => "入站",
            DIRECTION_OUTPUT => "出站",
            _ => "未知",
        }
    }

    pub fn network_label(&self) -> &'static str {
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
        if hex.len() == 4 && hex.starts_with("11") {
            u8::from_str_radix(&hex[2..4], 16).ok().map(usize::from)
        } else {
            None
        }
    }
}

/// Human-friendly rule form used in Tab 2 Create / Edit.
/// Carries pass-through fields (`ifindex`, `src_cidr`, `sport_first`, `sport_last`)
/// so editing a rule in the simplified form never silently discards existing criteria.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleForm {
    pub name: String,
    pub source: String,
    pub uid_text: String,
    pub action: u32,
    pub protocol: u32,
    pub direction: u32,
    pub network_context: u32,
    pub ifindex: u32,
    pub src_cidr: String,
    pub dst_cidr: String,
    pub sport_first: u32,
    pub sport_last: u32,
    pub dport_text: String,
    pub priority_text: String,
    pub expression_hex: Option<String>,
}

impl Default for RuleForm {
    fn default() -> Self {
        Self {
            name: String::new(),
            source: USER_RULE_SOURCE.to_string(),
            uid_text: String::new(),
            action: ACTION_DROP,
            protocol: PROTOCOL_TCP,
            direction: DIRECTION_OUTPUT,
            network_context: NETWORK_ANY,
            ifindex: IFINDEX_ANY,
            src_cidr: "*".to_string(),
            dst_cidr: "*".to_string(),
            sport_first: 0,
            sport_last: 65535,
            dport_text: String::new(),
            priority_text: "100".to_string(),
            expression_hex: None,
        }
    }
}

impl RuleForm {
    pub fn from_entry(entry: &RuleEntry) -> Result<Self, String> {
        let parsed = DirectRuleFields::parse(&entry.definition)?;
        let dport_text = if parsed.dport_first == 0 && parsed.dport_last == 65535 {
            String::new()
        } else if parsed.dport_first == parsed.dport_last {
            parsed.dport_first.to_string()
        } else {
            format!("{}-{}", parsed.dport_first, parsed.dport_last)
        };
        Ok(Self {
            name: entry.name.clone(),
            source: if entry.source.is_empty() {
                USER_RULE_SOURCE.to_string()
            } else {
                entry.source.clone()
            },
            uid_text: if parsed.uid == UID_ANY {
                String::new()
            } else {
                parsed.uid.to_string()
            },
            action: parsed.action,
            protocol: parsed.protocol,
            direction: parsed.direction,
            network_context: parsed.network_context,
            ifindex: parsed.ifindex,
            src_cidr: parsed.src_cidr,
            dst_cidr: parsed.dst_cidr,
            sport_first: parsed.sport_first,
            sport_last: parsed.sport_last,
            dport_text,
            priority_text: parsed.priority.to_string(),
            expression_hex: parsed.expression_hex,
        })
    }

    /// Build a VPP-valid `RuleEntry`. When editing an existing rule, pass its
    /// `previous_version` so VPP receives `version = 0, base_version = previous_version`.
    pub fn build_entry(
        &self,
        order: u32,
        previous_version: Option<u64>,
    ) -> Result<RuleEntry, String> {
        let name = self.name.trim();
        if name.is_empty() || name.len() >= 64 || name.chars().any(char::is_control) {
            return Err("规则名称必填，需 <= 63 字节且不含控制字符".into());
        }
        let source = self.source.trim();
        let source = if source.is_empty() {
            USER_RULE_SOURCE
        } else {
            source
        };
        if source.len() >= 128 || source.chars().any(char::is_control) {
            return Err("规则来源需 <= 127 字节且不含控制字符".into());
        }
        let uid = if self.uid_text.trim().is_empty() || self.uid_text.trim() == "*" {
            UID_ANY
        } else {
            self.uid_text
                .trim()
                .parse::<u32>()
                .map_err(|_| "UID 必须为非负整数或留空表示全部".to_string())?
        };
        let priority = if self.priority_text.trim().is_empty() {
            100
        } else {
            self.priority_text
                .trim()
                .parse::<u32>()
                .map_err(|_| "优先级必须为非负整数".to_string())?
        };
        let (dport_first, dport_last) = parse_port_spec(&self.dport_text)?;
        let (src_cidr, dst_cidr) = normalize_cidr_pair_preserving_src(&self.src_cidr, &self.dst_cidr)?;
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
            action: self.action,
            src_cidr,
            dst_cidr,
            sport_first: self.sport_first,
            sport_last: self.sport_last,
            dport_first,
            dport_last,
            expression_hex: self.expression_hex.clone(),
        };
        let definition = fields.format();
        // Self-validate with exact parser
        DirectRuleFields::parse(&definition)?;
        Ok(RuleEntry {
            name: name.to_string(),
            source: source.to_string(),
            definition,
        })
    }
}

fn next_rule_order(rules: &[RuleEntry]) -> u32 {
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

/// Apply create or edit on a cloned [`RuleDocument`], preserving all other rules
/// and honoring the 256-rule capacity limit.
pub fn upsert_rule(
    doc: &RuleDocument,
    edit_index: Option<usize>,
    form: &RuleForm,
) -> Result<RuleDocument, String> {
    let mut next = doc.clone();
    next.format = CONFIG_FORMAT_V1.to_string();
    match edit_index {
        Some(idx) => {
            let existing = next
                .rules
                .get(idx)
                .ok_or_else(|| format!("规则索引 #{idx} 不存在"))?;
            let prev = DirectRuleFields::parse(&existing.definition)?;
            let updated = form.build_entry(prev.order, (prev.version != 0).then_some(prev.version))?;
            next.rules[idx] = updated;
        }
        None => {
            if next.rules.len() >= MAX_RULES {
                return Err(format!("规则数量已达 VPP 上限 {MAX_RULES} 条，无法继续新增"));
            }
            let next_order = next_rule_order(&next.rules);
            let added = form.build_entry(next_order, None)?;
            next.rules.push(added);
        }
    }
    Ok(next)
}

/// Remove a rule at `index`, updating graph/binding indices if needed.
pub fn delete_rule(doc: &RuleDocument, index: usize) -> Result<RuleDocument, String> {
    if index >= doc.rules.len() {
        return Err(format!("规则索引 #{index} 不存在"));
    }
    let mut next = doc.clone();
    next.rules.remove(index);
    // Clean up any edge/binding targeting the removed rule and shift higher indices.
    let idx_u32 = index as u32;
    next.edges.retain(|e| !(e[1] == 1 && e[2] == idx_u32));
    for e in &mut next.edges {
        if e[1] == 1 && e[2] > idx_u32 {
            e[2] -= 1;
        }
    }
    next.bindings.retain(|b| !(b[2] == 1 && b[3] == idx_u32));
    for b in &mut next.bindings {
        if b[2] == 1 && b[3] > idx_u32 {
            b[3] -= 1;
        }
    }
    Ok(next)
}

/// Active app-level Network Gate extracted from VPP rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkGateSummary {
    pub uid: u32,
    pub wifi_blocked: bool,
    pub mobile_blocked: bool,
    pub vpn_blocked: bool,
}

/// Scan the authoritative rule document for app-level Network Gate rules
/// (`action == DROP`, `uid != UID_ANY`, `network_context in {1,2,4}`, wildcard ports/CIDR).
pub fn extract_network_gates(doc: &RuleDocument) -> Vec<NetworkGateSummary> {
    let mut map = std::collections::BTreeMap::<u32, (bool, bool, bool)>::new();
    for entry in &doc.rules {
        let Ok(f) = DirectRuleFields::parse(&entry.definition) else {
            continue;
        };
        if f.uid == UID_ANY
            || f.action != ACTION_DROP
            || f.src_cidr != "*"
            || f.dst_cidr != "*"
            || f.protocol != PROTOCOL_ANY
            || f.direction != DIRECTION_ANY
            || f.sport_first != 0
            || f.sport_last != 65535
            || f.dport_first != 0
            || f.dport_last != 65535
            || f.expression_hex.is_some()
        {
            continue;
        }
        let state = map.entry(f.uid).or_insert((false, false, false));
        match f.network_context {
            1 => state.0 = true,
            2 => state.1 = true,
            4 => state.2 = true,
            _ => {}
        }
    }
    map.into_iter()
        .map(|(uid, (wifi_blocked, mobile_blocked, vpn_blocked))| NetworkGateSummary {
            uid,
            wifi_blocked,
            mobile_blocked,
            vpn_blocked,
        })
        .collect()
}

/// Curated low-false-positive standard privacy/ad/telemetry preset pack (`sakamoto-standard-v1`).
/// Strictly bounded well within VPP's 256-rule and 256-domain-entry caps.
pub fn standard_preset_pack() -> RuleDocument {
    let ad_domains = vec![
        "descendants doubleclick.net",
        "descendants googlesyndication.com",
        "descendants googleadservices.com",
        "descendants adservice.google.com",
        "descendants pagead2.googlesyndication.com",
        "descendants adnxs.com",
        "descendants ads.pubmatic.com",
        "descendants taboola.com",
        "descendants outbrain.com",
        "descendants rubiconproject.com",
    ];
    let tracker_domains = vec![
        "descendants google-analytics.com",
        "descendants app-measurement.com",
        "descendants crashlytics.com",
        "descendants firebaselogging-pa.googleapis.com",
        "descendants scorecardresearch.com",
        "descendants mixpanel.com",
        "descendants segment.io",
        "descendants amplitude.com",
        "descendants appsflyer.com",
        "descendants adjust.com",
    ];
    RuleDocument {
        format: CONFIG_FORMAT_V1.to_string(),
        rules: vec![
            RuleEntry {
                name: "标准拦截：常见广告域名".to_string(),
                source: PRESET_PACK_SOURCE.to_string(),
                definition: format!(
                    "0 0 {UID_ANY} {NETWORK_ANY} {IFINDEX_ANY} 50 0 {PROTOCOL_ANY} {DIRECTION_OUTPUT} {ACTION_DROP} * * 0 65535 0 65535 1100"
                ),
            },
            RuleEntry {
                name: "标准拦截：遥测与追踪域名".to_string(),
                source: PRESET_PACK_SOURCE.to_string(),
                definition: format!(
                    "0 0 {UID_ANY} {NETWORK_ANY} {IFINDEX_ANY} 51 1 {PROTOCOL_ANY} {DIRECTION_OUTPUT} {ACTION_DROP} * * 0 65535 0 65535 1101"
                ),
            },
        ],
        groups: Vec::new(),
        edges: Vec::new(),
        bindings: Vec::new(),
        lists: vec![
            DomainList {
                name: "sakamoto-ads-v1".to_string(),
                source: PRESET_PACK_SOURCE.to_string(),
                syntax: "native-v1".to_string(),
                entries: ad_domains.into_iter().map(String::from).collect(),
            },
            DomainList {
                name: "sakamoto-trackers-v1".to_string(),
                source: PRESET_PACK_SOURCE.to_string(),
                syntax: "native-v1".to_string(),
                entries: tracker_domains.into_iter().map(String::from).collect(),
            },
        ],
    }
}

/// Safely merge `sakamoto-standard-v1` into an existing VPP configuration:
/// - Preserves ALL existing user rules and domain lists.
/// - Updates/deduplicates existing `sakamoto-standard-v1` lists and rules cleanly.
/// - Re-indexes preset rule domain-list references (`11XX`) to match their final list indices.
/// - Rejects with an explicit reason if the merged result exceeds VPP's 256-rule / 64-list / 256-domain-entry limits.
pub fn merge_standard_preset(existing: &RuleDocument) -> Result<(RuleDocument, usize, usize), String> {
    let preset = standard_preset_pack();
    let mut next = existing.clone();
    next.format = CONFIG_FORMAT_V1.to_string();

    // Merge domain lists and record index mapping from preset list index -> merged list index.
    let mut list_index_map = Vec::with_capacity(preset.lists.len());
    let mut added_lists = 0usize;
    for plist in &preset.lists {
        if let Some(pos) = next
            .lists
            .iter()
            .position(|l| l.source == PRESET_PACK_SOURCE && l.name == plist.name)
        {
            next.lists[pos] = plist.clone();
            list_index_map.push(pos);
        } else {
            let pos = next.lists.len();
            next.lists.push(plist.clone());
            list_index_map.push(pos);
            added_lists += 1;
        }
    }

    if next.lists.len() > MAX_LISTS {
        return Err(format!(
            "合并后域名列表数 ({}) 超过 VPP 上限 {MAX_LISTS}，未应用标准规则包",
            next.lists.len()
        ));
    }
    let total_entries = next.total_domain_entries();
    if total_entries > MAX_DOMAIN_ENTRIES {
        return Err(format!(
            "合并后域名条目数 ({total_entries}) 超过 VPP 上限 {MAX_DOMAIN_ENTRIES}，未应用标准规则包"
        ));
    }

    // Merge preset rules, re-indexing their `11XX` domain list references.
    let mut added_rules = 0usize;
    for prule in &preset.rules {
        let mut fields = DirectRuleFields::parse(&prule.definition)?;
        if let Some(orig_list_idx) = fields.domain_list_index() {
            let mapped = *list_index_map
                .get(orig_list_idx)
                .ok_or_else(|| "标准规则包域名列表索引映射失败".to_string())?;
            fields.expression_hex = Some(format!("11{mapped:02x}"));
        }

        if let Some(pos) = next
            .rules
            .iter()
            .position(|r| r.source == PRESET_PACK_SOURCE && r.name == prule.name)
        {
            let existing_fields = DirectRuleFields::parse(&next.rules[pos].definition)?;
            fields.order = existing_fields.order;
            if existing_fields.version != 0 {
                // Keep exact version if unchanged, otherwise set base_version for VPP edit.
                let mut check = fields.clone();
                check.version = existing_fields.version;
                check.base_version = 0;
                if check.format() == next.rules[pos].definition {
                    fields.version = existing_fields.version;
                    fields.base_version = 0;
                } else {
                    fields.version = 0;
                    fields.base_version = existing_fields.version;
                }
            }
            next.rules[pos] = RuleEntry {
                name: prule.name.clone(),
                source: PRESET_PACK_SOURCE.to_string(),
                definition: fields.format(),
            };
        } else {
            fields.order = next_rule_order(&next.rules);
            next.rules.push(RuleEntry {
                name: prule.name.clone(),
                source: PRESET_PACK_SOURCE.to_string(),
                definition: fields.format(),
            });
            added_rules += 1;
        }
    }

    if next.rules.len() > MAX_RULES {
        return Err(format!(
            "合并后规则总数 ({}) 超过 VPP 上限 {MAX_RULES} 条，未应用标准规则包",
            next.rules.len()
        ));
    }

    Ok((next, added_rules, added_lists))
}

/// Build and merge a one-click ALLOW or DROP unified VPP rule from an Activity item
/// (Connection or DNS) into the existing authoritative document.
pub fn merge_quick_rule_from_activity(
    existing: &RuleDocument,
    item: &ActivityItem,
    allow: bool,
) -> Result<(RuleDocument, String), String> {
    let mut next = existing.clone();
    next.format = CONFIG_FORMAT_V1.to_string();
    if next.rules.len() >= MAX_RULES {
        return Err(format!("规则数量已达上限 {MAX_RULES} 条，无法创建快捷规则"));
    }

    let action = if allow { ACTION_ALLOW } else { ACTION_DROP };
    let action_tag = if allow { "允许" } else { "拦截" };
    let uid = if item.uid == UID_ANY { UID_ANY } else { item.uid };

    // Prefer domain-list rule for DNS records (or connections with an observed domain)
    if let Some(domain) = item
        .domain
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty() && d.len() <= 240 && !d.chars().any(char::is_whitespace))
    {
        let normalized_domain = domain.trim_end_matches('.').to_ascii_lowercase();
        if !normalized_domain.is_empty() && normalized_domain.is_ascii() {
            let list_name = quick_domain_list_name(allow, &normalized_domain);
            let entry_text = format!("descendants {normalized_domain}");
            let list_idx = if let Some(pos) = next
                .lists
                .iter()
                .position(|l| l.source == QUICK_RULE_SOURCE && l.name == list_name)
            {
                if !next.lists[pos].entries.contains(&entry_text) {
                    if next.total_domain_entries() >= MAX_DOMAIN_ENTRIES {
                        return Err(format!("域名条目总数已达上限 {MAX_DOMAIN_ENTRIES}"));
                    }
                    next.lists[pos].entries.push(entry_text);
                }
                pos
            } else {
                if next.lists.len() >= MAX_LISTS {
                    return Err(format!("域名列表数已达上限 {MAX_LISTS}"));
                }
                if next.total_domain_entries() >= MAX_DOMAIN_ENTRIES {
                    return Err(format!("域名条目总数已达上限 {MAX_DOMAIN_ENTRIES}"));
                }
                let pos = next.lists.len();
                next.lists.push(DomainList {
                    name: list_name,
                    source: QUICK_RULE_SOURCE.to_string(),
                    syntax: "native-v1".to_string(),
                    entries: vec![entry_text],
                });
                pos
            };

            let rule_name = truncate_utf8(
                &format!("快捷{action_tag}: {normalized_domain}"),
                62,
            );
            let expr_hex = Some(format!("11{list_idx:02x}"));
            if next.rules.iter().any(|r| {
                r.source == QUICK_RULE_SOURCE
                    && DirectRuleFields::parse(&r.definition).ok().is_some_and(|f| {
                        f.uid == uid
                            && f.action == action
                            && f.expression_hex == expr_hex
                    })
            }) {
                return Ok((next, rule_name));
            }
            let fields = DirectRuleFields {
                version: 0,
                base_version: 0,
                uid,
                network_context: NETWORK_ANY,
                ifindex: IFINDEX_ANY,
                priority: if allow { 10 } else { 20 },
                order: next_rule_order(&next.rules),
                protocol: PROTOCOL_ANY,
                direction: DIRECTION_OUTPUT,
                action,
                src_cidr: "*".to_string(),
                dst_cidr: "*".to_string(),
                sport_first: 0,
                sport_last: 65535,
                dport_first: 0,
                dport_last: 65535,
                expression_hex: expr_hex,
            };
            let def = fields.format();
            DirectRuleFields::parse(&def)?;
            next.rules.push(RuleEntry {
                name: rule_name.clone(),
                source: QUICK_RULE_SOURCE.to_string(),
                definition: def,
            });
            return Ok((next, rule_name));
        }
    }

    // Otherwise create an IP/port/protocol rule
    let (src_cidr, dst_cidr) = if !item.dst_ip.is_empty() && item.dst_ip != "*" {
        normalize_dst_cidr_pair(&item.dst_ip)?
    } else {
        ("*".to_string(), "*".to_string())
    };
    let protocol = match item.protocol {
        6 => PROTOCOL_TCP,
        17 => PROTOCOL_UDP,
        _ => PROTOCOL_ANY,
    };
    let (dport_first, dport_last) = if item.dst_port > 0 {
        (u32::from(item.dst_port), u32::from(item.dst_port))
    } else {
        (0, 65535)
    };
    let label_target = if item.kind == ActivityKind::Dns {
        format!("DNS {}", item.dst_ip)
    } else if item.dst_port > 0 {
        format!("{}:{}", item.dst_ip, item.dst_port)
    } else {
        item.dst_ip.clone()
    };
    let rule_name = truncate_utf8(&format!("快捷{action_tag}: {label_target}"), 62);
    if next.rules.iter().any(|r| {
        r.source == QUICK_RULE_SOURCE
            && DirectRuleFields::parse(&r.definition).ok().is_some_and(|f| {
                f.uid == uid
                    && f.action == action
                    && f.protocol == protocol
                    && f.dst_cidr == dst_cidr
                    && f.dport_first == dport_first
                    && f.dport_last == dport_last
                    && f.expression_hex.is_none()
            })
    }) {
        return Ok((next, rule_name));
    }
    let fields = DirectRuleFields {
        version: 0,
        base_version: 0,
        uid,
        network_context: NETWORK_ANY,
        ifindex: IFINDEX_ANY,
        priority: if allow { 10 } else { 20 },
        order: next_rule_order(&next.rules),
        protocol,
        direction: DIRECTION_OUTPUT,
        action,
        src_cidr,
        dst_cidr,
        sport_first: 0,
        sport_last: 65535,
        dport_first,
        dport_last,
        expression_hex: None,
    };
    let def = fields.format();
    DirectRuleFields::parse(&def)?;
    next.rules.push(RuleEntry {
        name: rule_name.clone(),
        source: QUICK_RULE_SOURCE.to_string(),
        definition: def,
    });
    Ok((next, rule_name))
}

/// Validation failure returned before submitting raw `sakamoto-config-v1` JSON.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportValidationError {
    pub message: String,
    pub error_index: Option<usize>,
}

/// Parse and validate a caller-pasted `sakamoto-config-v1` JSON document.
pub fn validate_import_json(text: &str) -> Result<RuleDocument, ImportValidationError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(ImportValidationError {
            message: "JSON 内容为空".into(),
            error_index: None,
        });
    }
    let doc: RuleDocument = serde_json::from_str(trimmed).map_err(|e| ImportValidationError {
        message: format!("JSON 解析失败: {e}"),
        error_index: None,
    })?;
    if doc.format != CONFIG_FORMAT_V1 {
        return Err(ImportValidationError {
            message: format!("不支持的配置格式 '{}'，仅支持 '{}'", doc.format, CONFIG_FORMAT_V1),
            error_index: None,
        });
    }
    if doc.rules.len() > MAX_RULES {
        return Err(ImportValidationError {
            message: format!("规则数 {} 超过上限 {MAX_RULES}", doc.rules.len()),
            error_index: Some(MAX_RULES),
        });
    }
    if doc.groups.len() > MAX_GROUPS
        || doc.edges.len() > MAX_EDGES
        || doc.bindings.len() > MAX_BINDINGS
        || doc.lists.len() > MAX_LISTS
    {
        return Err(ImportValidationError {
            message: "分组/边/绑定/域名列表数量超过 VPP 上限".into(),
            error_index: None,
        });
    }
    if doc.total_domain_entries() > MAX_DOMAIN_ENTRIES {
        return Err(ImportValidationError {
            message: format!(
                "域名条目总数 {} 超过上限 {MAX_DOMAIN_ENTRIES}",
                doc.total_domain_entries()
            ),
            error_index: None,
        });
    }
    for (idx, rule) in doc.rules.iter().enumerate() {
        if rule.name.len() >= 64 || rule.source.len() >= 128 {
            return Err(ImportValidationError {
                message: format!("第 #{idx} 条规则的 name/source 超长"),
                error_index: Some(idx),
            });
        }
        if let Err(err) = DirectRuleFields::parse(&rule.definition) {
            return Err(ImportValidationError {
                message: format!("第 #{idx} 条规则定义无效: {err}"),
                error_index: Some(idx),
            });
        }
    }
    Ok(doc)
}

/// Decode VPP `rule_config` status codes (`sakamoto_product_rule_config.h`).
pub fn describe_vpp_result(result: u32, save_error: u32, compile_error: u32, error_index: u32) -> String {
    let base = match result {
        0 => "成功 (OK)",
        1 => "参数或规则语法无效 (INVALID)",
        2 => "版本修订冲突 (CONFLICT)：配置已被其他客户端修改，请重新加载后重试",
        3 => "持久化存储 I/O 失败 (IO)",
        4 => "不支持的操作或字段 (UNSUPPORTED)",
        5 => "规则编译失败 (COMPILE)",
        6 => "数据面发布失败 (PUBLISH)",
        7 => "规则/版本容量已耗尽 (EXHAUSTED)",
        8 => "运行时未就绪 (NOT_READY)",
        9 => "目录持久化确认不确定 (DURABILITY_UNCERTAIN)",
        _ => "VPP 返回未知错误码",
    };
    let mut parts = vec![format!("{base} [result={result}]")];
    if save_error != 0 {
        parts.push(format!("save_error={save_error}"));
    }
    if compile_error != 0 {
        parts.push(format!("compile_error={compile_error}"));
    }
    if error_index != u32::MAX && result != 0 {
        parts.push(format!("error_index={error_index}"));
    }
    parts.join(" | ")
}

/// Convert `NetworkContext` to Chinese display label.
pub const fn network_context_label(ctx: NetworkContext) -> &'static str {
    match ctx {
        NetworkContext::Wifi => "Wi-Fi",
        NetworkContext::Mobile => "移动数据",
        NetworkContext::Vpn => "VPN",
    }
}

fn validate_cidr_token(token: &str) -> Result<u8, String> {
    if token == "*" {
        return Ok(0);
    }
    let (ip_str, prefix_str) = token
        .split_once('/')
        .ok_or_else(|| format!("CIDR '{token}' 缺少前缀长度"))?;
    let ip: IpAddr = ip_str
        .parse()
        .map_err(|_| format!("CIDR '{token}' 包含无效 IP 地址"))?;
    let prefix: u32 = prefix_str
        .parse()
        .map_err(|_| format!("CIDR '{token}' 包含无效前缀长度"))?;
    match ip {
        IpAddr::V4(_) if prefix <= 32 => Ok(4),
        IpAddr::V6(_) if prefix <= 128 => Ok(6),
        _ => Err(format!("CIDR '{token}' 前缀超出范围")),
    }
}

/// Normalize a user-supplied destination IP or CIDR into a VPP-valid `(src_cidr, dst_cidr)` pair
/// whose address families always match (required by `DirectRule::parse`).
pub fn normalize_dst_cidr_pair(raw: &str) -> Result<(String, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return Ok(("*".to_string(), "*".to_string()));
    }
    if let Some((ip_str, prefix_str)) = trimmed.split_once('/') {
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| format!("无效目标 IP/CIDR: '{trimmed}'"))?;
        let prefix: u32 = prefix_str
            .parse()
            .map_err(|_| format!("无效 CIDR 前缀: '{trimmed}'"))?;
        match ip {
            IpAddr::V4(v4) if prefix <= 32 => {
                Ok(("0.0.0.0/0".to_string(), format!("{v4}/{prefix}")))
            }
            IpAddr::V6(v6) if prefix <= 128 => Ok(("::/0".to_string(), format!("{v6}/{prefix}"))),
            _ => Err(format!("CIDR 前缀超范围: '{trimmed}'")),
        }
    } else {
        let ip: IpAddr = trimmed
            .parse()
            .map_err(|_| format!("无效目标 IP 地址: '{trimmed}'"))?;
        match ip {
            IpAddr::V4(v4) => Ok(("0.0.0.0/0".to_string(), format!("{v4}/32"))),
            IpAddr::V6(v6) => Ok(("::/0".to_string(), format!("{v6}/128"))),
        }
    }
}

fn parse_port_spec(raw: &str) -> Result<(u32, u32), String> {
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

fn sanitize_short_name(input: &str, max_len: usize) -> String {
    input
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .take(max_len)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preset_pack_safe_merge_preserves_user_rules_and_rejects_overflow() {
        let mut user_doc = RuleDocument::empty();
        user_doc.rules.push(RuleEntry {
            name: "user-allow".into(),
            source: USER_RULE_SOURCE.into(),
            definition: format!(
                "65537 0 10042 {NETWORK_ANY} {IFINDEX_ANY} 10 0 6 3 1 0.0.0.0/0 93.184.216.34/32 0 65535 443 443"
            ),
        });
        user_doc.lists.push(DomainList {
            name: "user-list".into(),
            source: USER_RULE_SOURCE.into(),
            syntax: "native-v1".into(),
            entries: vec!["exact example.org".into()],
        });

        let (merged, added_rules, added_lists) = merge_standard_preset(&user_doc).unwrap();
        assert_eq!(added_rules, 2);
        assert_eq!(added_lists, 2);
        assert_eq!(merged.rules.len(), 3);
        assert_eq!(merged.rules[0].name, "user-allow");
        // Preset domain lists were placed at indices 1 and 2, so preset rules must point to 1101 and 1102!
        assert_eq!(
            DirectRuleFields::parse(&merged.rules[1].definition)
                .unwrap()
                .domain_list_index(),
            Some(1)
        );
        assert_eq!(
            DirectRuleFields::parse(&merged.rules[2].definition)
                .unwrap()
                .domain_list_index(),
            Some(2)
        );

        // Idempotent second merge
        let (merged2, added_rules2, added_lists2) = merge_standard_preset(&merged).unwrap();
        assert_eq!(added_rules2, 0);
        assert_eq!(added_lists2, 0);
        assert_eq!(merged2.rules.len(), 3);

        // Overflow rejection when existing already has 255 rules
        let mut full = RuleDocument::empty();
        for i in 0..255 {
            full.rules.push(RuleEntry {
                name: format!("r{i}"),
                source: USER_RULE_SOURCE.into(),
                definition: format!(
                    "0 0 {UID_ANY} {NETWORK_ANY} {IFINDEX_ANY} 100 {i} 6 3 2 * * 0 65535 80 80"
                ),
            });
        }
        let err = merge_standard_preset(&full).unwrap_err();
        assert!(err.contains("256"), "unexpected error: {err}");
    }

    #[test]
    fn quick_rule_builds_valid_domain_and_ip_rules() {
        let base = RuleDocument::empty();
        let dns_item = ActivityItem {
            id: "1".into(),
            kind: ActivityKind::Dns,
            timestamp_us: 100,
            uid: 10088,
            network: 1,
            family: 2,
            protocol: 17,
            direction: 3,
            src_ip: "10.0.0.2".into(),
            src_port: 51234,
            dst_ip: "1.1.1.1".into(),
            dst_port: 53,
            domain: Some("ads.example.com".into()),
            qtype: Some(1),
            rcode: Some(0),
            action: "allow".into(),
            rule_name: None,
            packets: [1, 0],
            bytes: [64, 0],
        };
        let (doc1, name1) = merge_quick_rule_from_activity(&base, &dns_item, false).unwrap();
        assert!(name1.contains("ads.example.com"));
        assert_eq!(doc1.rules.len(), 1);
        assert_eq!(doc1.lists.len(), 1);
        assert_eq!(
            DirectRuleFields::parse(&doc1.rules[0].definition)
                .unwrap()
                .domain_list_index(),
            Some(0)
        );

        let ip_item = ActivityItem {
            domain: None,
            qtype: None,
            rcode: None,
            kind: ActivityKind::Connections,
            protocol: 6,
            dst_ip: "93.184.216.34".into(),
            dst_port: 443,
            ..dns_item
        };
        let (doc2, _) = merge_quick_rule_from_activity(&doc1, &ip_item, true).unwrap();
        assert_eq!(doc2.rules.len(), 2);
        let parsed = DirectRuleFields::parse(&doc2.rules[1].definition).unwrap();
        assert_eq!(parsed.src_cidr, "0.0.0.0/0");
        assert_eq!(parsed.dst_cidr, "93.184.216.34/32");
        assert_eq!(parsed.dport_first, 443);
        assert_eq!(parsed.action, ACTION_ALLOW);
    }

    #[test]
    fn validate_import_json_reports_error_index() {
        let bad = serde_json::json!({
            "format": "sakamoto-config-v1",
            "rules": [
                {
                    "name": "ok",
                    "source": "test",
                    "definition": "0 0 4294967295 4294967295 4294967295 10 0 6 3 2 * * 0 65535 443 443"
                },
                {
                    "name": "bad",
                    "source": "test",
                    "definition": "not-enough-fields"
                }
            ],
            "groups": [],
            "edges": [],
            "bindings": [],
            "lists": []
        })
        .to_string();
        let err = validate_import_json(&bad).unwrap_err();
        assert_eq!(err.error_index, Some(1));
    }

    #[test]
    fn rule_form_roundtrip_preserves_unexposed_fields() {
        let entry = RuleEntry {
            name: "preserve-criteria".into(),
            source: "user".into(),
            definition: "7 0 10042 1 5 50 3 6 3 2 10.20.0.0/16 93.184.216.34/32 1024 2048 443 443"
                .into(),
        };
        let mut form = RuleForm::from_entry(&entry).expect("parse entry");
        form.priority_text = "40".into();
        let rebuilt = form
            .build_entry(3, Some(7))
            .expect("rebuild preserving fields");
        let parsed = DirectRuleFields::parse(&rebuilt.definition).unwrap();
        assert_eq!(parsed.ifindex, 5);
        assert_eq!(parsed.src_cidr, "10.20.0.0/16");
        assert_eq!(parsed.dst_cidr, "93.184.216.34/32");
        assert_eq!(parsed.sport_first, 1024);
        assert_eq!(parsed.sport_last, 2048);
        assert_eq!(parsed.priority, 40);
        assert_eq!(parsed.base_version, 7);
    }

    #[test]
    fn upsert_after_delete_assigns_strictly_increasing_order() {
        let mut doc = RuleDocument::empty();
        for i in 0..3 {
            let mut form = RuleForm::default();
            form.name = format!("r-{i}");
            doc = upsert_rule(&doc, None, &form).unwrap();
        }
        doc = delete_rule(&doc, 1).unwrap();
        let mut form = RuleForm::default();
        form.name = "r-new".into();
        doc = upsert_rule(&doc, None, &form).unwrap();
        let orders: Vec<u32> = doc
            .rules
            .iter()
            .map(|r| DirectRuleFields::parse(&r.definition).unwrap().order)
            .collect();
        assert_eq!(orders, vec![0, 2, 3]);
    }

    #[test]
    fn quick_domain_rules_with_shared_40_char_prefix_do_not_collide() {
        let prefix = "a123456789b123456789c123456789d123456789";
        let item_a = ActivityItem {
            id: "1".into(),
            kind: ActivityKind::Dns,
            uid: 10001,
            family: 4,
            protocol: 17,
            direction: 3,
            src_ip: "10.0.0.2".into(),
            src_port: 50000,
            dst_ip: "1.1.1.1".into(),
            dst_port: 53,
            domain: Some(format!("{prefix}-alpha.example.com")),
            qtype: Some(1),
            rcode: Some(0),
            action: "allow".into(),
            rule_name: None,
            packets: [1, 1],
            bytes: [64, 64],
            timestamp_us: 1,
            network: 1,
        };
        let item_b = ActivityItem {
            domain: Some(format!("{prefix}-beta.example.com")),
            ..item_a.clone()
        };
        let doc0 = RuleDocument::empty();
        let (doc1, _) = merge_quick_rule_from_activity(&doc0, &item_a, false).unwrap();
        let (doc2, _) = merge_quick_rule_from_activity(&doc1, &item_b, false).unwrap();
        assert_eq!(doc2.lists.len(), 2);
        assert_ne!(doc2.lists[0].name, doc2.lists[1].name);
        // Repeating the same item_a should be idempotent (deduplicated)
        let (doc3, _) = merge_quick_rule_from_activity(&doc2, &item_a, false).unwrap();
        assert_eq!(doc3.rules.len(), doc2.rules.len());
    }
}

fn quick_domain_list_name(allow: bool, normalized_domain: &str) -> String {
    let tag = if allow { "allow" } else { "drop" };
    let sanitized = sanitize_short_name(normalized_domain, 30);
    // FNV-1a 64-bit hash prevents collisions when two long domains share a prefix.
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in normalized_domain.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("quick-{tag}-{sanitized}-{:08x}", (hash & 0xffff_ffff) as u32)
}
