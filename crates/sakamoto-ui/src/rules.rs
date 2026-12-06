//! Authoritative VPP `sakamoto-config-v1` rule model, editor helpers,
//! `sakamoto-standard-v1` preset pack safe merge, and quick-rule builders.
//!
//! VPP owns persistence, compilation, and revision increments (ADR-0003).
//! This module strictly shapes, validates, and merges caller-owned documents
//! before submission over Unix Socket IPC.

use sakamoto_control_ipc::{
    parse_port_spec, validate_metadata_field, ActivityItem, ActivityKind, NetworkContext,
    DOMAIN_MAX_ENTRIES, DOMAIN_MAX_LISTS, RULE_CONFIG_KIND_RULE, RULE_CONFIG_MAX_BINDINGS,
    RULE_CONFIG_MAX_EDGES, RULE_CONFIG_MAX_GROUPS, RULE_CONFIG_MAX_RULES,
    RULE_METADATA_NAME_BYTES, RULE_METADATA_SOURCE_BYTES,
};

pub use sakamoto_control_ipc::{
    describe_vpp_result, normalize_dst_cidr_pair, DirectRuleFields, DomainList, DomainListSyntax,
    RuleDocument, RuleEntry, ACTION_ALLOW, ACTION_DROP, CONFIG_FORMAT_V1, DIRECTION_ANY,
    DIRECTION_INPUT, DIRECTION_OUTPUT, IFINDEX_ANY, NETWORK_ANY, PROTOCOL_ANY, PROTOCOL_TCP,
    PROTOCOL_UDP, UID_ANY,
};

/// Authoritative VPP capacity limits re-exported from `sakamoto-control-ipc`.
pub const MAX_RULES: usize = RULE_CONFIG_MAX_RULES;
pub const MAX_GROUPS: usize = RULE_CONFIG_MAX_GROUPS;
pub const MAX_EDGES: usize = RULE_CONFIG_MAX_EDGES;
pub const MAX_BINDINGS: usize = RULE_CONFIG_MAX_BINDINGS;
pub const MAX_LISTS: usize = DOMAIN_MAX_LISTS;
pub const MAX_DOMAIN_ENTRIES: usize = DOMAIN_MAX_ENTRIES;
pub const PRESET_PACK_SOURCE: &str = "sakamoto-standard-v1";
pub const QUICK_RULE_SOURCE: &str = "sakamoto-ui-quick";
pub const USER_RULE_SOURCE: &str = "sakamoto-ui";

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
    next.edges
        .retain(|e| !(e[1] == RULE_CONFIG_KIND_RULE && e[2] == idx_u32));
    for e in &mut next.edges {
        if e[1] == RULE_CONFIG_KIND_RULE && e[2] > idx_u32 {
            e[2] -= 1;
        }
    }
    next.bindings
        .retain(|b| !(b[2] == RULE_CONFIG_KIND_RULE && b[3] == idx_u32));
    for b in &mut next.bindings {
        if b[2] == RULE_CONFIG_KIND_RULE && b[3] > idx_u32 {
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
                syntax: DomainListSyntax::Native,
                entries: ad_domains.into_iter().map(String::from).collect(),
            },
            DomainList {
                name: "sakamoto-trackers-v1".to_string(),
                source: PRESET_PACK_SOURCE.to_string(),
                syntax: DomainListSyntax::Native,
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
                    syntax: DomainListSyntax::Native,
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
    RuleDocument::parse_json(text).map_err(|err| ImportValidationError {
        message: err.message,
        error_index: err.error_index,
    })
}

/// Convert `NetworkContext` to Chinese display label.
pub const fn network_context_label(ctx: NetworkContext) -> &'static str {
    match ctx {
        NetworkContext::Wifi => "Wi-Fi",
        NetworkContext::Mobile => "移动数据",
        NetworkContext::Vpn => "VPN",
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
            syntax: DomainListSyntax::Native,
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
