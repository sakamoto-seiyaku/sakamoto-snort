use super::form::next_rule_order;
use super::{
    DirectRuleFields, DomainList, DomainListSyntax, RuleDocument, RuleEntry, ACTION_DROP,
    CONFIG_FORMAT_V1, DIRECTION_OUTPUT, IFINDEX_ANY, MAX_DOMAIN_ENTRIES, MAX_LISTS, MAX_RULES,
    NETWORK_ANY, PROTOCOL_ANY, UID_ANY,
};
pub const PRESET_PACK_SOURCE: &str = "sakamoto-standard-v1";

/// Curated low-false-positive standard privacy/ad/telemetry preset pack (`sakamoto-standard-v1`).
/// Strictly bounded well within canonical `MAX_RULES` and `MAX_DOMAIN_ENTRIES` limits.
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
            RuleEntry::new(
                "标准拦截：常见广告域名",
                PRESET_PACK_SOURCE,
                format!(
                    "0 0 {UID_ANY} {NETWORK_ANY} {IFINDEX_ANY} 50 0 {PROTOCOL_ANY} {DIRECTION_OUTPUT} {ACTION_DROP} * * 0 65535 0 65535 1100"
                ),
            ),
            RuleEntry::new(
                "标准拦截：遥测与追踪域名",
                PRESET_PACK_SOURCE,
                format!(
                    "0 0 {UID_ANY} {NETWORK_ANY} {IFINDEX_ANY} 51 1 {PROTOCOL_ANY} {DIRECTION_OUTPUT} {ACTION_DROP} * * 0 65535 0 65535 1101"
                ),
            ),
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
        ip_lists: None,
        scopes: None,
    }
}

/// Safely merge `sakamoto-standard-v1` into an existing VPP configuration:
/// - Preserves ALL existing user rules and domain lists.
/// - Updates/deduplicates existing `sakamoto-standard-v1` lists and rules cleanly.
/// - Re-indexes preset rule domain-list references (`11XX` / `12XXXX`) to match their final list indices.
/// - Rejects with an explicit reason if the merged result exceeds `MAX_RULES` / `MAX_LISTS` / `MAX_DOMAIN_ENTRIES`.
pub fn merge_standard_preset(
    existing: &RuleDocument,
) -> Result<(RuleDocument, usize, usize), String> {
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
            fields.expression_hex = Some(
                DirectRuleFields::encode_domain_list_expr(mapped)
                    .ok_or_else(|| format!("标准规则包域名列表索引 {mapped} 超出编码上限"))?,
            );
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
            next.rules[pos] = RuleEntry::new(
                prule.name.clone(),
                PRESET_PACK_SOURCE,
                fields.format(),
            );
        } else {
            fields.order = next_rule_order(&next.rules);
            next.rules.push(RuleEntry::new(
                prule.name.clone(),
                PRESET_PACK_SOURCE,
                fields.format(),
            ));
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
