use super::form::{next_rule_order, resolve_activity_rule_subject};
use super::{
    normalize_dst_cidr_pair, DirectRuleFields, DomainList, DomainListSyntax, RuleDocument,
    RuleEntry, ACTION_ALLOW, ACTION_DROP, CONFIG_FORMAT_V1, DIRECTION_OUTPUT, IFINDEX_ANY,
    MAX_DOMAIN_ENTRIES, MAX_LISTS, MAX_RULES, NETWORK_ANY, PROTOCOL_ANY, PROTOCOL_TCP,
    PROTOCOL_UDP, UID_ANY,
};
use crate::{
    client::{IpcErrorKind, RulesSnapshot},
    UiContext,
};
use sakamoto_control_ipc::{
    rule_observe_uid, set_rule_observe_binding, ActivityItem, ActivityKind, DomainSelectorV2,
    IpSelectorV2, PolicyRuleV2, PortRangeV2, RuleActionV2, RuleDirectionV2, RuleDocumentV2,
    TargetPlatform, TransportProtocolV2, CONFIG_FORMAT_V2, RULE_CONFIG_SCHEMA_V2,
};

pub use crate::app::QuickRuleAction;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QuickRuleSubmitError {
    pub message: String,
    pub is_conflict: bool,
}

pub(crate) async fn submit_quick_rule_action(
    ctx: &UiContext,
    item: ActivityItem,
    action: QuickRuleAction,
) -> Result<(RulesSnapshot, String), QuickRuleSubmitError> {
    let snap = ctx.export_rules().await.map_err(|e| QuickRuleSubmitError {
        message: format!("读取当前规则失败: {}", e.display_text()),
        is_conflict: e.kind == IpcErrorKind::RevisionConflict,
    })?;
    let (merged, name) = merge_quick_rule_from_activity_action_v2(
        &snap.document_v2,
        &item,
        action,
        TargetPlatform::current(),
    )
    .map_err(|e| QuickRuleSubmitError {
        message: format!("生成快捷规则失败: {e}"),
        is_conflict: false,
    })?;
    let updated = ctx
        .import_rules_v2(snap.saved_revision, merged)
        .await
        .map_err(|e| QuickRuleSubmitError {
            message: format!("提交快捷规则失败: {}", e.display_text()),
            is_conflict: e.kind == IpcErrorKind::RevisionConflict,
        })?;
    Ok((updated, name))
}

/// Build and merge a one-click ALLOW / REJECT / DROP / SHADOW rule directly
/// into the authoritative [`RuleDocumentV2`], preserving every other V2 rule,
/// subject, selector, scope, and setting verbatim.
pub fn merge_quick_rule_from_activity_action_v2(
    existing: &RuleDocumentV2,
    item: &ActivityItem,
    quick_action: QuickRuleAction,
    platform: TargetPlatform,
) -> Result<(RuleDocumentV2, String), String> {
    let mut next = existing.clone();
    next.format = CONFIG_FORMAT_V2.to_string();
    next.schema = RULE_CONFIG_SCHEMA_V2;
    if next.rules.len() >= MAX_RULES {
        return Err(format!("规则数量已达上限 {MAX_RULES} 条，无法创建快捷规则"));
    }

    let action = match quick_action {
        QuickRuleAction::Allow => RuleActionV2::Allow,
        QuickRuleAction::Reject => RuleActionV2::Reject,
        QuickRuleAction::Drop | QuickRuleAction::Shadow => RuleActionV2::Block,
    };
    let want_shadow = matches!(quick_action, QuickRuleAction::Shadow);
    let action_tag = quick_action.tag();
    let target_subject = resolve_activity_rule_subject(item, platform);
    let priority = if matches!(quick_action, QuickRuleAction::Allow) {
        10
    } else {
        20
    };
    let next_order = next
        .rules
        .iter()
        .map(|r| r.order)
        .max()
        .map_or(0, |m| m.saturating_add(1));

    if let Some(domain) = item
        .domain
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty() && d.len() <= 240 && !d.chars().any(char::is_whitespace))
    {
        let normalized_domain = domain.trim_end_matches('.').to_ascii_lowercase();
        if !normalized_domain.is_empty() && normalized_domain.is_ascii() {
            let base_list_name = quick_domain_list_name(quick_action, &normalized_domain);
            let mut list_name = base_list_name.clone();
            let mut suffix = 1u32;
            while next
                .domain_lists
                .iter()
                .any(|l| l.name == list_name && l.source != QUICK_RULE_SOURCE)
            {
                let tag = format!("-q{suffix}");
                let max_prefix = 63usize.saturating_sub(tag.len());
                let prefix = truncate_utf8(&base_list_name, max_prefix);
                list_name = format!("{prefix}{tag}");
                suffix = suffix.saturating_add(1);
            }
            let entry_text = format!("descendants {normalized_domain}");
            if let Some(pos) = next
                .domain_lists
                .iter()
                .position(|l| l.source == QUICK_RULE_SOURCE && l.name == list_name)
            {
                if !next.domain_lists[pos].entries.contains(&entry_text) {
                    if next.total_domain_entries() >= MAX_DOMAIN_ENTRIES {
                        return Err(format!("域名条目总数已达上限 {MAX_DOMAIN_ENTRIES}"));
                    }
                    next.domain_lists[pos].entries.push(entry_text);
                }
            } else {
                if next.domain_lists.len() >= MAX_LISTS {
                    return Err(format!("域名列表数已达上限 {MAX_LISTS}"));
                }
                if next.total_domain_entries() >= MAX_DOMAIN_ENTRIES {
                    return Err(format!("域名条目总数已达上限 {MAX_DOMAIN_ENTRIES}"));
                }
                next.domain_lists.push(DomainList {
                    name: list_name.clone(),
                    source: QUICK_RULE_SOURCE.to_string(),
                    syntax: DomainListSyntax::Native,
                    entries: vec![entry_text],
                });
            }

            let rule_name = truncate_utf8(&format!("快捷{action_tag}: {normalized_domain}"), 62);
            let direction = if target_subject
                .as_deref()
                .is_some_and(|s| s.starts_with("device.ip:") || s.starts_with("subnet:"))
            {
                RuleDirectionV2::Forward
            } else {
                match item.direction {
                    1 => RuleDirectionV2::Inbound,
                    2 => RuleDirectionV2::Forward,
                    _ => RuleDirectionV2::Outbound,
                }
            };
            let target_sel = Some(DomainSelectorV2 {
                list_names: vec![list_name],
                domains: Vec::new(),
                sni_absent: false,
            });
            if next.rules.iter().any(|r| {
                r.source == QUICK_RULE_SOURCE
                    && r.subject == target_subject
                    && r.direction == direction
                    && r.action == action
                    && r.observe == want_shadow
                    && r.domain_selector == target_sel
            }) {
                return Ok((next, rule_name));
            }
            let mut rule = PolicyRuleV2::default();
            rule.id = super::form::generate_stable_ui_rule_id(&next.rules);
            rule.name = rule_name.clone();
            rule.source = QUICK_RULE_SOURCE.to_string();
            rule.subject = target_subject;
            rule.direction = direction;
            rule.transport = None;
            rule.priority = priority;
            rule.order = next_order;
            rule.action = action;
            rule.observe = want_shadow;
            rule.domain_selector = target_sel;
            next.rules.push(rule);
            next.validate_and_normalize(platform)
                .map_err(|e| e.message)?;
            return Ok((next, rule_name));
        }
    }

    let (_, dst_cidr) = if !item.dst_ip.is_empty() && item.dst_ip != "*" {
        normalize_dst_cidr_pair(&item.dst_ip)?
    } else {
        ("*".to_string(), "*".to_string())
    };
    let dst_ip_selector = if dst_cidr == "*" {
        None
    } else {
        Some(IpSelectorV2 {
            list_names: Vec::new(),
            cidrs: vec![dst_cidr],
        })
    };
    let transport = match item.protocol {
        6 => Some(TransportProtocolV2::Tcp),
        17 => Some(TransportProtocolV2::Udp),
        _ => None,
    };
    let dst_ports = if item.dst_port > 0 {
        vec![PortRangeV2::single(item.dst_port)]
    } else {
        Vec::new()
    };
    let label_target = if item.kind == ActivityKind::Dns {
        format!("DNS {}", item.dst_ip)
    } else if item.dst_port > 0 {
        format!("{}:{}", item.dst_ip, item.dst_port)
    } else {
        item.dst_ip.clone()
    };
    let rule_name = truncate_utf8(&format!("快捷{action_tag}: {label_target}"), 62);
    let direction = if target_subject
        .as_deref()
        .is_some_and(|s| s.starts_with("device.ip:") || s.starts_with("subnet:"))
    {
        RuleDirectionV2::Forward
    } else {
        match item.direction {
            1 => RuleDirectionV2::Inbound,
            2 => RuleDirectionV2::Forward,
            _ => RuleDirectionV2::Outbound,
        }
    };
    if next.rules.iter().any(|r| {
        r.source == QUICK_RULE_SOURCE
            && r.subject == target_subject
            && r.direction == direction
            && r.action == action
            && r.observe == want_shadow
            && r.transport == transport
            && r.dst_ip_selector == dst_ip_selector
            && r.dst_ports == dst_ports
            && r.domain_selector.is_none()
    }) {
        return Ok((next, rule_name));
    }
    let mut rule = PolicyRuleV2::default();
    rule.id = super::form::generate_stable_ui_rule_id(&next.rules);
    rule.name = rule_name.clone();
    rule.source = QUICK_RULE_SOURCE.to_string();
    rule.subject = target_subject;
    rule.direction = direction;
    rule.transport = transport;
    rule.priority = priority;
    rule.order = next_order;
    rule.action = action;
    rule.observe = want_shadow;
    rule.dst_ip_selector = dst_ip_selector;
    rule.dst_ports = dst_ports;
    next.rules.push(rule);
    next.validate_and_normalize(platform)
        .map_err(|e| e.message)?;
    Ok((next, rule_name))
}

pub const QUICK_RULE_SOURCE: &str = "sakamoto-ui-quick";

/// Backward-compatible 2-action wrapper (ALLOW / DROP).
pub fn merge_quick_rule_from_activity(
    existing: &RuleDocument,
    item: &ActivityItem,
    allow: bool,
) -> Result<(RuleDocument, String), String> {
    merge_quick_rule_from_activity_action(
        existing,
        item,
        if allow {
            QuickRuleAction::Allow
        } else {
            QuickRuleAction::Drop
        },
    )
}

/// Build and merge a one-click ALLOW / REJECT / DROP / SHADOW unified VPP rule from
/// an Activity item (Connection or DNS) into the existing authoritative document.
pub fn merge_quick_rule_from_activity_action(
    existing: &RuleDocument,
    item: &ActivityItem,
    quick_action: QuickRuleAction,
) -> Result<(RuleDocument, String), String> {
    let mut next = existing.clone();
    next.format = CONFIG_FORMAT_V1.to_string();
    if next.rules.len() >= MAX_RULES {
        return Err(format!("规则数量已达上限 {MAX_RULES} 条，无法创建快捷规则"));
    }

    let action = match quick_action {
        QuickRuleAction::Allow => ACTION_ALLOW,
        QuickRuleAction::Reject | QuickRuleAction::Drop | QuickRuleAction::Shadow => ACTION_DROP,
    };
    let want_reject = matches!(quick_action, QuickRuleAction::Reject);
    let want_shadow = matches!(quick_action, QuickRuleAction::Shadow);
    let action_tag = quick_action.tag();
    let target_uid = {
        let raw_sub = item.subject.trim();
        if !raw_sub.is_empty() {
            crate::shared::formatting::subject_explicit_uid(raw_sub).unwrap_or(UID_ANY)
        } else if let Some(raw_uid) = item.raw_uid {
            raw_uid
        } else if item.uid != UID_ANY && item.uid != 0 {
            item.uid
        } else {
            UID_ANY
        }
    };
    let rule_uid = if want_shadow { UID_ANY } else { target_uid };
    let priority = if matches!(quick_action, QuickRuleAction::Allow) {
        10
    } else {
        20
    };

    // Prefer domain-list rule for DNS records (or connections with an observed domain)
    if let Some(domain) = item
        .domain
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty() && d.len() <= 240 && !d.chars().any(char::is_whitespace))
    {
        let normalized_domain = domain.trim_end_matches('.').to_ascii_lowercase();
        if !normalized_domain.is_empty() && normalized_domain.is_ascii() {
            let base_list_name = quick_domain_list_name(quick_action, &normalized_domain);
            let mut list_name = base_list_name.clone();
            let mut suffix = 1u32;
            while next
                .lists
                .iter()
                .any(|l| l.name == list_name && l.source != QUICK_RULE_SOURCE)
            {
                let tag = format!("-q{suffix}");
                let max_prefix = 63usize.saturating_sub(tag.len());
                let prefix = truncate_utf8(&base_list_name, max_prefix);
                list_name = format!("{prefix}{tag}");
                suffix = suffix.saturating_add(1);
            }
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

            let rule_name = truncate_utf8(&format!("快捷{action_tag}: {normalized_domain}"), 62);
            let expr_hex = Some(
                DirectRuleFields::encode_domain_list_expr(list_idx)
                    .ok_or_else(|| format!("域名列表索引 {list_idx} 超出编码上限"))?,
            );
            if next.rules.iter().enumerate().any(|(idx, r)| {
                r.source == QUICK_RULE_SOURCE
                    && r.reject_action.unwrap_or(false) == want_reject
                    && rule_observe_uid(&next, idx) == want_shadow.then_some(target_uid)
                    && DirectRuleFields::parse(&r.definition)
                        .ok()
                        .is_some_and(|f| {
                            f.uid == rule_uid
                                && f.action == action
                                && f.expression_hex == expr_hex
                        })
            }) {
                return Ok((next, rule_name));
            }
            let fields = DirectRuleFields {
                version: 0,
                base_version: 0,
                uid: rule_uid,
                network_context: NETWORK_ANY,
                ifindex: IFINDEX_ANY,
                priority,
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
            let mut entry = RuleEntry::new(rule_name.clone(), QUICK_RULE_SOURCE, def);
            if action == ACTION_DROP {
                entry.reject_action = Some(want_reject);
            }
            let pos = next.rules.len();
            next.rules.push(entry);
            if want_shadow {
                set_rule_observe_binding(&mut next, pos, Some(target_uid))?;
            }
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
    if next.rules.iter().enumerate().any(|(idx, r)| {
        r.source == QUICK_RULE_SOURCE
            && r.reject_action.unwrap_or(false) == want_reject
            && rule_observe_uid(&next, idx) == want_shadow.then_some(target_uid)
            && DirectRuleFields::parse(&r.definition)
                .ok()
                .is_some_and(|f| {
                    f.uid == rule_uid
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
        uid: rule_uid,
        network_context: NETWORK_ANY,
        ifindex: IFINDEX_ANY,
        priority,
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
    let mut entry = RuleEntry::new(rule_name.clone(), QUICK_RULE_SOURCE, def);
    if action == ACTION_DROP {
        entry.reject_action = Some(want_reject);
    }
    let pos = next.rules.len();
    next.rules.push(entry);
    if want_shadow {
        set_rule_observe_binding(&mut next, pos, Some(target_uid))?;
    }
    Ok((next, rule_name))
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

fn quick_domain_list_name(action: QuickRuleAction, normalized_domain: &str) -> String {
    let tag = action.slug();
    let sanitized = sanitize_short_name(normalized_domain, 28);
    // FNV-1a 64-bit hash prevents collisions when two long domains share a prefix.
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in normalized_domain.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!(
        "quick-{tag}-{sanitized}-{:08x}",
        (hash & 0xffff_ffff) as u32
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_item(subject: &str, uid: u32, raw_uid: Option<u32>) -> ActivityItem {
        ActivityItem {
            id: "q1".into(),
            kind: ActivityKind::Connections,
            timestamp_us: 1,
            uid,
            subject: subject.into(),
            subject_id: 0,
            raw_uid,
            network: 1,
            family: 4,
            protocol: 6,
            direction: 3,
            src_ip: "10.0.0.2".into(),
            src_port: 40000,
            dst_ip: "93.184.216.34".into(),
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
        }
    }

    #[test]
    fn quick_rule_v2_and_v1_never_map_unknown_or_non_uid_zero_to_root() {
        let empty_v2 = RuleDocumentV2::empty();
        let unknown_zero = sample_item("unknown", 0, None);
        let (doc_v2, _) = merge_quick_rule_from_activity_action_v2(
            &empty_v2,
            &unknown_zero,
            QuickRuleAction::Drop,
            TargetPlatform::Linux,
        )
        .unwrap();
        assert_eq!(doc_v2.rules[0].subject, None);

        let sentinel = sample_item("android.uid:4294967295", 0, None);
        let (doc_sentinel, _) = merge_quick_rule_from_activity_action_v2(
            &empty_v2,
            &sentinel,
            QuickRuleAction::Drop,
            TargetPlatform::Android,
        )
        .unwrap();
        assert_eq!(doc_sentinel.rules[0].subject, None);

        let svc_zero = sample_item("linux.svc:nginx.service", 0, Some(0));
        let (doc_svc, _) = merge_quick_rule_from_activity_action_v2(
            &empty_v2,
            &svc_zero,
            QuickRuleAction::Drop,
            TargetPlatform::Linux,
        )
        .unwrap();
        assert_eq!(
            doc_svc.rules[0].subject.as_deref(),
            Some("linux.svc:nginx.service")
        );

        let genuine_root = sample_item("linux.uid:0", 0, Some(0));
        let (doc_root, _) = merge_quick_rule_from_activity_action_v2(
            &empty_v2,
            &genuine_root,
            QuickRuleAction::Allow,
            TargetPlatform::Linux,
        )
        .unwrap();
        assert_eq!(doc_root.rules[0].subject.as_deref(), Some("linux.uid:0"));

        // Legacy V1 wrapper also guards unknown+uid=0 -> UID_ANY.
        let empty_v1 = RuleDocument::empty();
        let (doc_v1, _) = merge_quick_rule_from_activity_action(
            &empty_v1,
            &unknown_zero,
            QuickRuleAction::Drop,
        )
        .unwrap();
        let parsed = DirectRuleFields::parse(&doc_v1.rules[0].definition).unwrap();
        assert_eq!(parsed.uid, UID_ANY);
    }

    #[test]
    fn quick_rule_v2_assigns_unique_stable_ui_rule_ids_for_domain_and_ip_rules() {
        let mut domain_item = sample_item("linux.uid:1000", 1000, Some(1000));
        domain_item.domain = Some("ads.example.com".into());
        let (doc1, _) = merge_quick_rule_from_activity_action_v2(
            &RuleDocumentV2::empty(),
            &domain_item,
            QuickRuleAction::Drop,
            TargetPlatform::Linux,
        )
        .unwrap();
        assert_eq!(doc1.rules.len(), 1);
        assert!(
            doc1.rules[0].id.starts_with("ui-rule-"),
            "domain quick rule id must use non-positional ui-rule- prefix, got {}",
            doc1.rules[0].id
        );

        let ip_item = sample_item("linux.uid:1000", 1000, Some(1000));
        let (doc2, _) = merge_quick_rule_from_activity_action_v2(
            &doc1,
            &ip_item,
            QuickRuleAction::Allow,
            TargetPlatform::Linux,
        )
        .unwrap();
        assert_eq!(doc2.rules.len(), 2);
        assert!(
            doc2.rules[1].id.starts_with("ui-rule-"),
            "IP quick rule id must use non-positional ui-rule- prefix, got {}",
            doc2.rules[1].id
        );
        assert_ne!(
            doc2.rules[0].id, doc2.rules[1].id,
            "quick rules in the same document must have distinct stable IDs"
        );
    }
}
