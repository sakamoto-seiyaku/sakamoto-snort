use std::collections::BTreeSet;
use std::sync::OnceLock;

use super::{
    DirectRuleFields, DomainList, DomainListSyntax, RuleDocument, RuleEntry, ACTION_DROP,
    CONFIG_FORMAT_V1, DIRECTION_OUTPUT, DOMAIN_MAX_ENTRIES, DOMAIN_MAX_LISTS, IFINDEX_ANY,
    NETWORK_ANY, PROTOCOL_ANY, RULE_CONFIG_KIND_RULE, RULE_CONFIG_MAX_BINDINGS,
    RULE_CONFIG_MAX_RULES, RULE_CONFIG_MODE_OBSERVE, UID_ANY,
};

pub const STANDARD_PACK_SOURCE: &str = "sakamoto-standard";
pub const LEGACY_STANDARD_PACK_SOURCE: &str = "sakamoto-standard-v1";
pub const STANDARD_PACK_VERSION: &str = "2026.12";

const STANDARD_PACK_TSV: &str = include_str!("../../assets/standard/sakamoto-standard-2026.12.tsv");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandardCategory {
    Ads,
    Telemetry,
    Tracking,
}

impl StandardCategory {
    pub const ALL: [Self; 3] = [Self::Ads, Self::Telemetry, Self::Tracking];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ads => "ads",
            Self::Telemetry => "telemetry",
            Self::Tracking => "tracking",
        }
    }

    pub const fn list_name(self) -> &'static str {
        match self {
            Self::Ads => "std-ads-v2026.12",
            Self::Telemetry => "std-telemetry-v2026.12",
            Self::Tracking => "std-tracking-v2026.12",
        }
    }

    pub const fn rule_name(self) -> &'static str {
        match self {
            Self::Ads => "标准规则：广告网络",
            Self::Telemetry => "标准规则：遥测与上报",
            Self::Tracking => "标准规则：跨站追踪与归因",
        }
    }

    pub const fn priority(self) -> u32 {
        match self {
            Self::Ads => 50,
            Self::Telemetry => 51,
            Self::Tracking => 52,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandardRuleAction {
    /// Local REJECT (TCP RST / ICMP Port Unreachable / DNS REFUSED) — recommended default.
    Reject,
    /// Silent DROP.
    Drop,
    /// Shadow / Observe mode (matches & logs without blocking).
    Shadow,
}

impl StandardRuleAction {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Reject => "拒绝 (REJECT)",
            Self::Drop => "丢弃 (DROP)",
            Self::Shadow => "仅观察 (SHADOW)",
        }
    }
}

#[derive(Debug, Clone)]
pub struct StandardPackData {
    pub version: &'static str,
    pub ads: Vec<String>,
    pub telemetry: Vec<String>,
    pub tracking: Vec<String>,
}

impl StandardPackData {
    pub fn total_domains(&self) -> usize {
        self.ads.len() + self.telemetry.len() + self.tracking.len()
    }

    pub fn entries_for(&self, category: StandardCategory) -> &[String] {
        match category {
            StandardCategory::Ads => &self.ads,
            StandardCategory::Telemetry => &self.telemetry,
            StandardCategory::Tracking => &self.tracking,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandardPackSummary {
    pub enabled: bool,
    pub pack_version: &'static str,
    pub installed_action: Option<StandardRuleAction>,
    pub installed_rules: usize,
    pub installed_domains: usize,
    pub catalog_total_domains: usize,
    pub catalog_ads: usize,
    pub catalog_telemetry: usize,
    pub catalog_tracking: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandardMergeOutcome {
    pub document: RuleDocument,
    pub action: StandardRuleAction,
    pub added_rules: usize,
    pub updated_rules: usize,
    pub added_lists: usize,
    pub total_standard_domains: usize,
}

pub fn is_standard_source(source: &str) -> bool {
    source == STANDARD_PACK_SOURCE
        || source == LEGACY_STANDARD_PACK_SOURCE
        || source.starts_with("sakamoto-standard-")
}

pub fn load_standard_pack() -> &'static StandardPackData {
    static CACHE: OnceLock<StandardPackData> = OnceLock::new();
    CACHE.get_or_init(|| {
        let mut ads = Vec::new();
        let mut telemetry = Vec::new();
        let mut tracking = Vec::new();
        for (line_no, raw) in STANDARD_PACK_TSV.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split('\t');
            let cat = parts.next().unwrap_or("");
            let match_kind = parts.next().unwrap_or("");
            let domain = parts.next().unwrap_or("");
            let _confidence = parts.next().unwrap_or("");
            assert!(
                parts.next().is_none(),
                "standard pack TSV line {} has extra columns",
                line_no + 1
            );
            let entry = match match_kind {
                "exact" => format!("exact {domain}"),
                "descendants" => format!("descendants {domain}"),
                other => panic!(
                    "standard pack TSV line {} invalid match kind: {other}",
                    line_no + 1
                ),
            };
            match cat {
                "ads" => ads.push(entry),
                "telemetry" => telemetry.push(entry),
                "tracking" => tracking.push(entry),
                other => panic!(
                    "standard pack TSV line {} invalid category: {other}",
                    line_no + 1
                ),
            }
        }
        StandardPackData {
            version: STANDARD_PACK_VERSION,
            ads,
            telemetry,
            tracking,
        }
    })
}

/// Remove a rule at `remove_idx` while keeping all `edges` and `bindings`
/// referencing remaining rules consistent (dropping references to `remove_idx`
/// and decrementing targets above `remove_idx`).
pub fn remove_rule_and_remap_indices(doc: &mut RuleDocument, remove_idx: usize) {
    if remove_idx >= doc.rules.len() {
        return;
    }
    doc.rules.remove(remove_idx);
    let target_u32 = remove_idx as u32;
    doc.edges.retain_mut(|edge| {
        if edge[1] == RULE_CONFIG_KIND_RULE {
            if edge[2] == target_u32 {
                return false;
            }
            if edge[2] > target_u32 {
                edge[2] -= 1;
            }
        }
        true
    });
    doc.bindings.retain_mut(|binding| {
        if binding[2] == RULE_CONFIG_KIND_RULE {
            if binding[3] == target_u32 {
                return false;
            }
            if binding[3] > target_u32 {
                binding[3] -= 1;
            }
        }
        true
    });
}

/// Return the bound UID if `rule_idx` has a direct `RULE_CONFIG_MODE_OBSERVE` binding.
pub fn rule_observe_uid(doc: &RuleDocument, rule_idx: usize) -> Option<u32> {
    let target = rule_idx as u32;
    doc.bindings.iter().find_map(|b| {
        if b[2] == RULE_CONFIG_KIND_RULE && b[3] == target && b[4] == RULE_CONFIG_MODE_OBSERVE {
            Some(b[1])
        } else {
            None
        }
    })
}

/// Attach or remove the direct `RULE_CONFIG_MODE_OBSERVE` binding on `rule_idx`.
/// When `observe_uid` is `Some(uid)`, all existing direct rule bindings on `rule_idx`
/// are replaced by `[bid, uid, RULE_CONFIG_KIND_RULE, rule_idx, RULE_CONFIG_MODE_OBSERVE]`.
/// When `observe_uid` is `None`, any direct `OBSERVE` bindings on `rule_idx` are removed.
pub fn set_rule_observe_binding(
    doc: &mut RuleDocument,
    rule_idx: usize,
    observe_uid: Option<u32>,
) -> Result<(), String> {
    let target = rule_idx as u32;
    if let Some(uid) = observe_uid {
        if let Some(existing) = doc
            .bindings
            .iter_mut()
            .find(|b| b[2] == RULE_CONFIG_KIND_RULE && b[3] == target && b[4] == RULE_CONFIG_MODE_OBSERVE)
        {
            existing[1] = uid;
            // Remove any duplicate direct bindings on the same rule.
            let kept_bid = existing[0];
            doc.bindings.retain(|b| {
                !(b[2] == RULE_CONFIG_KIND_RULE && b[3] == target && b[0] != kept_bid)
            });
            return Ok(());
        }
        // Drop any conflicting direct bindings targeting this rule first.
        doc.bindings
            .retain(|b| !(b[2] == RULE_CONFIG_KIND_RULE && b[3] == target));
        if doc.bindings.len() >= RULE_CONFIG_MAX_BINDINGS {
            return Err(format!(
                "规则绑定总数已达上限 {RULE_CONFIG_MAX_BINDINGS}，无法设置观察模式"
            ));
        }
        let bid = next_binding_id(&doc.bindings)?;
        doc.bindings
            .push([bid, uid, RULE_CONFIG_KIND_RULE, target, RULE_CONFIG_MODE_OBSERVE]);
    } else {
        doc.bindings.retain(|b| {
            !(b[2] == RULE_CONFIG_KIND_RULE && b[3] == target && b[4] == RULE_CONFIG_MODE_OBSERVE)
        });
    }
    Ok(())
}

fn next_binding_id(bindings: &[[u32; 5]]) -> Result<u32, String> {
    let used: BTreeSet<u32> = bindings.iter().map(|b| b[0]).collect();
    for candidate in 1u32..=u32::MAX {
        if !used.contains(&candidate) {
            return Ok(candidate);
        }
    }
    Err("规则绑定 ID 已耗尽".to_string())
}

fn next_rule_order(rules: &[RuleEntry]) -> u32 {
    rules
        .iter()
        .filter_map(|r| DirectRuleFields::parse(&r.definition).ok())
        .map(|f| f.order)
        .max()
        .map_or(0, |max| max.saturating_add(1))
}

/// Inspect whether `sakamoto-standard` is currently enabled in `doc`.
pub fn inspect_standard_mode(doc: &RuleDocument) -> StandardPackSummary {
    let pack = load_standard_pack();
    let mut installed_rules = 0usize;
    let mut reject_count = 0usize;
    let mut shadow_count = 0usize;
    let mut drop_count = 0usize;
    let mut referenced_lists = BTreeSet::new();

    for (idx, rule) in doc.rules.iter().enumerate() {
        if !is_standard_source(&rule.source) {
            continue;
        }
        installed_rules += 1;
        if rule_observe_uid(doc, idx).is_some() {
            shadow_count += 1;
        } else if rule.reject_action.unwrap_or(false) {
            reject_count += 1;
        } else {
            drop_count += 1;
        }
        if let Ok(fields) = DirectRuleFields::parse(&rule.definition) {
            if let Some(list_idx) = fields.domain_list_index() {
                referenced_lists.insert(list_idx);
            }
        }
    }

    let installed_domains = referenced_lists
        .into_iter()
        .filter_map(|idx| doc.lists.get(idx))
        .map(|list| list.entries.len())
        .sum();

    let installed_action = if installed_rules == 0 {
        None
    } else if shadow_count == installed_rules {
        Some(StandardRuleAction::Shadow)
    } else if reject_count >= drop_count && reject_count > 0 {
        Some(StandardRuleAction::Reject)
    } else {
        Some(StandardRuleAction::Drop)
    };

    StandardPackSummary {
        enabled: installed_rules > 0,
        pack_version: pack.version,
        installed_action,
        installed_rules,
        installed_domains,
        catalog_total_domains: pack.total_domains(),
        catalog_ads: pack.ads.len(),
        catalog_telemetry: pack.telemetry.len(),
        catalog_tracking: pack.tracking.len(),
    }
}

/// Pure, idempotent merge of the built-in `sakamoto-standard` rule pack into `existing`.
///
/// Guarantees:
/// - Preserves 100% of non-standard user rules, lists, groups, edges, bindings, IP lists, scopes.
/// - Never deletes or reorders existing `doc.lists` slots (zero list-index drift for user rules).
/// - Cleanly retires legacy `sakamoto-standard-v1` rules while remapping all remaining indices.
/// - Standard rules use priority `50..=52` so user ALLOW/DROP/REJECT quick rules (priority `10..20`)
///   always take precedence.
pub fn merge_standard_pack(
    existing: &RuleDocument,
    action: StandardRuleAction,
) -> Result<StandardMergeOutcome, String> {
    let pack = load_standard_pack();
    let mut next = existing.clone();
    next.format = CONFIG_FORMAT_V1.to_string();

    // 1. Allocate/reuse standard domain-list slots IN PLACE (never shift user list indices).
    let mut claimed_slots = BTreeSet::new();
    let mut list_indices = [0usize; 3];
    let mut added_lists = 0usize;

    for (cat_pos, category) in StandardCategory::ALL.into_iter().enumerate() {
        let target_name = category.list_name();
        let target_list = DomainList {
            name: target_name.to_string(),
            source: STANDARD_PACK_SOURCE.to_string(),
            syntax: DomainListSyntax::Native,
            entries: pack.entries_for(category).to_vec(),
        };

        // First prefer exact name match on a standard-owned slot, then reuse any unclaimed standard slot.
        let slot = next
            .lists
            .iter()
            .enumerate()
            .find(|(idx, l)| {
                !claimed_slots.contains(idx) && is_standard_source(&l.source) && l.name == target_name
            })
            .or_else(|| {
                next.lists
                    .iter()
                    .enumerate()
                    .find(|(idx, l)| !claimed_slots.contains(idx) && is_standard_source(&l.source))
            })
            .map(|(idx, _)| idx);

        if let Some(pos) = slot {
            next.lists[pos] = target_list;
            claimed_slots.insert(pos);
            list_indices[cat_pos] = pos;
        } else {
            let pos = next.lists.len();
            next.lists.push(target_list);
            claimed_slots.insert(pos);
            list_indices[cat_pos] = pos;
            added_lists += 1;
        }
    }

    // Empty any leftover retired standard list slots in-place (keeps indices stable).
    for (idx, list) in next.lists.iter_mut().enumerate() {
        if !claimed_slots.contains(&idx) && is_standard_source(&list.source) {
            list.entries.clear();
        }
    }

    if next.lists.len() > DOMAIN_MAX_LISTS {
        return Err(format!(
            "合并后域名列表数 ({}) 超过上限 {DOMAIN_MAX_LISTS}，未应用标准规则包",
            next.lists.len()
        ));
    }
    let total_entries = next.total_domain_entries();
    if total_entries > DOMAIN_MAX_ENTRIES {
        return Err(format!(
            "合并后域名条目数 ({total_entries}) 超过上限 {DOMAIN_MAX_ENTRIES}，未应用标准规则包"
        ));
    }

    // 2. Remove retired standard rules whose names are not part of the current 3 categories,
    //    remapping all remaining edges/bindings accurately.
    let current_names: BTreeSet<&str> = StandardCategory::ALL
        .into_iter()
        .map(StandardCategory::rule_name)
        .collect();
    let mut idx = 0usize;
    while idx < next.rules.len() {
        let is_retired_standard = is_standard_source(&next.rules[idx].source)
            && !current_names.contains(next.rules[idx].name.as_str());
        if is_retired_standard {
            remove_rule_and_remap_indices(&mut next, idx);
        } else {
            idx += 1;
        }
    }

    // 3. Upsert the 3 standard category rules + OBSERVE bindings if Shadow mode.
    let mut added_rules = 0usize;
    let mut updated_rules = 0usize;
    let want_reject = matches!(action, StandardRuleAction::Reject);
    let want_observe = matches!(action, StandardRuleAction::Shadow);

    for (cat_pos, category) in StandardCategory::ALL.into_iter().enumerate() {
        let list_idx = list_indices[cat_pos];
        let expr = DirectRuleFields::encode_domain_list_expr(list_idx)
            .ok_or_else(|| format!("标准规则包域名列表索引 {list_idx} 超出编码上限"))?;
        let mut fields = DirectRuleFields {
            version: 0,
            base_version: 0,
            uid: UID_ANY,
            network_context: NETWORK_ANY,
            ifindex: IFINDEX_ANY,
            priority: category.priority(),
            order: 0,
            protocol: PROTOCOL_ANY,
            direction: DIRECTION_OUTPUT,
            action: ACTION_DROP,
            src_cidr: "*".to_string(),
            dst_cidr: "*".to_string(),
            sport_first: 0,
            sport_last: 65535,
            dport_first: 0,
            dport_last: 65535,
            expression_hex: Some(expr),
        };

        let rule_pos = if let Some(pos) = next
            .rules
            .iter()
            .position(|r| is_standard_source(&r.source) && r.name == category.rule_name())
        {
            let existing_fields = DirectRuleFields::parse(&next.rules[pos].definition)?;
            fields.order = existing_fields.order;
            let reject_changed = next.rules[pos].reject_action.unwrap_or(false) != want_reject;
            if existing_fields.version != 0 {
                let mut check = fields.clone();
                check.version = existing_fields.version;
                check.base_version = 0;
                if check.format() == next.rules[pos].definition && !reject_changed {
                    fields.version = existing_fields.version;
                    fields.base_version = 0;
                } else {
                    fields.version = 0;
                    fields.base_version = existing_fields.version;
                }
            }
            let mut entry = RuleEntry::new(
                category.rule_name(),
                STANDARD_PACK_SOURCE,
                fields.format(),
            );
            entry.reject_action = Some(want_reject);
            next.rules[pos] = entry;
            updated_rules += 1;
            pos
        } else {
            fields.order = next_rule_order(&next.rules);
            let pos = next.rules.len();
            let mut entry = RuleEntry::new(
                category.rule_name(),
                STANDARD_PACK_SOURCE,
                fields.format(),
            );
            entry.reject_action = Some(want_reject);
            next.rules.push(entry);
            added_rules += 1;
            pos
        };

        set_rule_observe_binding(
            &mut next,
            rule_pos,
            if want_observe { Some(UID_ANY) } else { None },
        )?;
    }

    if next.rules.len() > RULE_CONFIG_MAX_RULES {
        return Err(format!(
            "合并后规则总数 ({}) 超过上限 {RULE_CONFIG_MAX_RULES} 条，未应用标准规则包",
            next.rules.len()
        ));
    }

    Ok(StandardMergeOutcome {
        document: next,
        action,
        added_rules,
        updated_rules,
        added_lists,
        total_standard_domains: pack.total_domains(),
    })
}

/// Disable `sakamoto-standard`: removes all standard-owned rules (remapping remaining
/// edges & bindings cleanly) and empties standard-owned domain lists in-place (preserving
/// indices of all user domain lists).
pub fn disable_standard_pack(existing: &RuleDocument) -> Result<RuleDocument, String> {
    let mut next = existing.clone();
    next.format = CONFIG_FORMAT_V1.to_string();

    let mut idx = 0usize;
    while idx < next.rules.len() {
        if is_standard_source(&next.rules[idx].source) {
            remove_rule_and_remap_indices(&mut next, idx);
        } else {
            idx += 1;
        }
    }

    for list in &mut next.lists {
        if is_standard_source(&list.source) {
            list.entries.clear();
        }
    }

    Ok(next)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandardMergeOutcomeV2 {
    pub document: super::RuleDocumentV2,
    pub action: StandardRuleAction,
    pub added_rules: usize,
    pub updated_rules: usize,
    pub added_lists: usize,
    pub updated_lists: usize,
    pub total_standard_domains: usize,
}

/// Inspect whether `sakamoto-standard` is currently enabled in a `sakamoto-config-v2` document.
pub fn inspect_standard_mode_v2(doc: &super::RuleDocumentV2) -> StandardPackSummary {
    let pack = load_standard_pack();
    let mut installed_rules = 0usize;
    let mut reject_count = 0usize;
    let mut shadow_count = 0usize;
    let mut drop_count = 0usize;
    let mut referenced_lists = BTreeSet::new();

    for (idx, rule) in doc.rules.iter().enumerate() {
        if !is_standard_source(&rule.source) || !rule.enabled {
            continue;
        }
        installed_rules += 1;
        let has_observe_binding = doc.bindings.iter().any(|b| {
            b[2] == RULE_CONFIG_KIND_RULE
                && b[3] == idx as u32
                && b[4] == RULE_CONFIG_MODE_OBSERVE
        });
        if rule.observe || has_observe_binding {
            shadow_count += 1;
        } else if rule.action == super::RuleActionV2::Reject {
            reject_count += 1;
        } else {
            drop_count += 1;
        }
        if let Some(sel) = rule.domain_selector.as_ref() {
            for name in &sel.list_names {
                referenced_lists.insert(name.clone());
            }
        }
    }

    let installed_domains = doc
        .domain_lists
        .iter()
        .filter(|list| referenced_lists.contains(&list.name))
        .map(|list| list.entries.len())
        .sum();

    let installed_action = if installed_rules == 0 {
        None
    } else if shadow_count == installed_rules {
        Some(StandardRuleAction::Shadow)
    } else if reject_count == installed_rules {
        Some(StandardRuleAction::Reject)
    } else if drop_count == installed_rules {
        Some(StandardRuleAction::Drop)
    } else {
        Some(StandardRuleAction::Reject)
    };

    StandardPackSummary {
        enabled: installed_rules >= StandardCategory::ALL.len() && installed_domains > 0,
        pack_version: pack.version,
        installed_action,
        installed_rules,
        installed_domains,
        catalog_total_domains: pack.total_domains(),
        catalog_ads: pack.ads.len(),
        catalog_telemetry: pack.telemetry.len(),
        catalog_tracking: pack.tracking.len(),
    }
}

/// Idempotently merge `sakamoto-standard` into a `sakamoto-config-v2` document.
pub fn merge_standard_mode_v2(
    existing: &super::RuleDocumentV2,
    action: StandardRuleAction,
) -> Result<StandardMergeOutcomeV2, String> {
    let pack = load_standard_pack();
    let mut next = existing.clone();
    next.format = super::CONFIG_FORMAT_V2.to_string();
    next.schema = super::RULE_CONFIG_SCHEMA_V2;

    let mut added_lists = 0usize;
    let mut updated_lists = 0usize;
    let mut added_rules = 0usize;
    let mut updated_rules = 0usize;

    let (rule_action, want_observe) = match action {
        StandardRuleAction::Reject => (super::RuleActionV2::Reject, false),
        StandardRuleAction::Drop => (super::RuleActionV2::Block, false),
        StandardRuleAction::Shadow => (super::RuleActionV2::Block, true),
    };

    for category in StandardCategory::ALL {
        let entries: Vec<String> = pack.entries_for(category).to_vec();
        let list_name = category.list_name().to_string();
        if let Some(pos) = next.domain_lists.iter().position(|l| l.name == list_name) {
            next.domain_lists[pos] = DomainList {
                name: list_name.clone(),
                source: STANDARD_PACK_SOURCE.to_string(),
                syntax: DomainListSyntax::Native,
                entries,
            };
            updated_lists += 1;
        } else {
            next.domain_lists.push(DomainList {
                name: list_name.clone(),
                source: STANDARD_PACK_SOURCE.to_string(),
                syntax: DomainListSyntax::Native,
                entries,
            });
            added_lists += 1;
        }

        let rule_name = category.rule_name().to_string();
        let new_rule = super::PolicyRuleV2 {
            id: format!("std-{}", category.as_str()),
            name: rule_name.clone(),
            source: STANDARD_PACK_SOURCE.to_string(),
            enabled: true,
            priority: category.priority(),
            order: 0,
            subject: None,
            foreign_platform_inactive: false,
            direction: super::RuleDirectionV2::Outbound,
            family: None,
            network_context: None,
            ifindex: None,
            transport: None,
            src_ports: Vec::new(),
            dst_ports: Vec::new(),
            domain_selector: Some(super::DomainSelectorV2 {
                list_names: vec![list_name],
                domains: Vec::new(),
                sni_absent: false,
            }),
            src_ip_selector: None,
            dst_ip_selector: None,
            l7_protocols: Vec::new(),
            ech_only: false,
            quic_v2: false,
            grpc: false,
            action: rule_action,
            observe: want_observe,
            network_gate: false,
            resource_scope: None,
            legacy_expression_hex: None,
            structured_pred: None,
            legacy_version: None,
            legacy_base_version: None,
        };
        if let Some(pos) = next
            .rules
            .iter()
            .position(|r| is_standard_source(&r.source) && r.name == rule_name)
        {
            next.rules[pos] = new_rule;
            // Clear any legacy direct bindings targeting this standard rule so switching
            // Shadow <-> Reject/Drop never leaves conflicting v1 bindings behind.
            next.bindings
                .retain(|b| !(b[2] == RULE_CONFIG_KIND_RULE && b[3] == pos as u32));
            updated_rules += 1;
        } else {
            next.rules.push(new_rule);
            added_rules += 1;
        }
    }

    next.subscriptions
        .retain(|s| !is_standard_source(&s.id));
    next.subscriptions.push(super::SubscriptionToggleV2 {
        id: STANDARD_PACK_SOURCE.to_string(),
        enabled: true,
        action: Some(rule_action),
        observe: want_observe,
    });

    if next.rules.len() > RULE_CONFIG_MAX_RULES {
        return Err(format!("规则总数超过上限 {RULE_CONFIG_MAX_RULES}"));
    }
    if next.domain_lists.len() > DOMAIN_MAX_LISTS {
        return Err(format!("域名列表总数超过上限 {DOMAIN_MAX_LISTS}"));
    }
    if next.total_domain_entries() > DOMAIN_MAX_ENTRIES {
        return Err(format!("域名条目总数超过上限 {DOMAIN_MAX_ENTRIES}"));
    }

    Ok(StandardMergeOutcomeV2 {
        document: next,
        action,
        added_rules,
        updated_rules,
        added_lists,
        updated_lists,
        total_standard_domains: pack.total_domains(),
    })
}

/// Remove `sakamoto-standard` rules & safely clean its domain lists in a
/// `sakamoto-config-v2` document while remapping remaining rule graph indices
/// and preserving any non-standard references.
pub fn remove_standard_mode_v2(
    existing: &super::RuleDocumentV2,
) -> Result<super::RuleDocumentV2, String> {
    let mut next = existing.clone();
    next.format = super::CONFIG_FORMAT_V2.to_string();
    next.schema = super::RULE_CONFIG_SCHEMA_V2;

    let mut idx = 0usize;
    while idx < next.rules.len() {
        if is_standard_source(&next.rules[idx].source) {
            remove_rule_v2_and_remap_indices(&mut next, idx);
        } else {
            idx += 1;
        }
    }

    let mut referenced_list_names: BTreeSet<String> = BTreeSet::new();
    let mut has_raw_index_pred = false;
    for rule in &next.rules {
        if let Some(sel) = rule.domain_selector.as_ref() {
            for name in &sel.list_names {
                referenced_list_names.insert(name.clone());
            }
        }
        if rule
            .legacy_expression_hex
            .as_deref()
            .is_some_and(|h| !h.is_empty() && h != "-")
            || rule.structured_pred.is_some()
        {
            has_raw_index_pred = true;
        }
    }

    if has_raw_index_pred {
        // Preserve slot indices for remaining raw-index predicates by emptying
        // unreferenced standard lists in place rather than shifting indices.
        for list in &mut next.domain_lists {
            if is_standard_source(&list.source) && !referenced_list_names.contains(&list.name) {
                list.entries.clear();
            }
        }
    } else {
        next.domain_lists
            .retain(|l| !is_standard_source(&l.source) || referenced_list_names.contains(&l.name));
    }

    next.subscriptions.retain(|s| !is_standard_source(&s.id));
    Ok(next)
}

/// Remove rule at `index` from a `RuleDocumentV2` and remap all `edges` and `bindings`
/// targeting rule indices `> index`.
pub fn remove_rule_v2_and_remap_indices(doc: &mut super::RuleDocumentV2, index: usize) {
    if index >= doc.rules.len() {
        return;
    }
    doc.rules.remove(index);
    let target_u32 = index as u32;
    doc.edges.retain_mut(|edge| {
        if edge[1] == RULE_CONFIG_KIND_RULE {
            if edge[2] == target_u32 {
                return false;
            }
            if edge[2] > target_u32 {
                edge[2] -= 1;
            }
        }
        true
    });
    doc.bindings.retain_mut(|binding| {
        if binding[2] == RULE_CONFIG_KIND_RULE {
            if binding[3] == target_u32 {
                return false;
            }
            if binding[3] > target_u32 {
                binding[3] -= 1;
            }
        }
        true
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rule_model::{ACTION_ALLOW, RULE_CONFIG_MODE_ENFORCE};

    const PROTECTED_ALLOWLIST: &[&str] = &[
        "google.com", "www.google.com", "accounts.google.com", "mail.google.com",
        "drive.google.com", "docs.google.com", "maps.google.com", "play.google.com",
        "googleapis.com", "fcm.googleapis.com", "gstatic.com", "googleusercontent.com",
        "android.clients.google.com", "mtalk.google.com", "dns.google",
        "youtube.com", "youtu.be", "googlevideo.com", "ytimg.com",
        "apple.com", "icloud.com", "appleid.apple.com", "itunes.apple.com",
        "push.apple.com", "mesu.apple.com", "mzstatic.com",
        "microsoft.com", "login.microsoftonline.com", "windowsupdate.com",
        "update.microsoft.com", "bing.com", "office.com", "azure.com",
        "github.com", "api.github.com", "raw.githubusercontent.com", "gitlab.com",
        "cloudflare.com", "cdnjs.cloudflare.com", "cloudflare-dns.com", "one.one.one.one",
        "dns.quad9.net", "dns.adguard-dns.com",
        "amazonaws.com", "cloudfront.net", "akamaized.net", "fastly.net",
        "jsdelivr.net", "unpkg.com", "amazon.com",
        "whatsapp.com", "telegram.org", "signal.org", "discord.com", "slack.com", "zoom.us",
        "netflix.com", "spotify.com", "twitch.tv", "reddit.com", "x.com", "twitter.com",
        "facebook.com", "instagram.com", "linkedin.com", "wikipedia.org",
        "stackoverflow.com", "npmjs.org", "crates.io", "pypi.org",
        "debian.org", "ubuntu.com", "archlinux.org", "kernel.org", "mozilla.org",
        "qq.com", "weixin.qq.com", "wx.qq.com", "alipay.com", "taobao.com", "tmall.com",
        "aliyun.com", "aliyuncs.com", "jd.com", "baidu.com", "map.baidu.com",
        "bilibili.com", "zhihu.com", "douyin.com", "weibo.com", "meituan.com", "amap.com",
        "xiaomi.com", "mi.com", "huawei.com", "hicloud.com", "grs.hicloud.com",
        "oppo.com", "oneplus.com", "samsung.com",
        "stripe.com", "paypal.com", "visa.com", "mastercard.com", "unionpay.com",
        "dropbox.com", "openai.com", "anthropic.com", "steampowered.com", "nvidia.com",
    ];

    fn entry_matches(domain: &str, entry: &str) -> bool {
        if let Some(pat) = entry.strip_prefix("exact ") {
            domain == pat
        } else if let Some(pat) = entry.strip_prefix("descendants ") {
            domain == pat || domain.ends_with(&format!(".{pat}"))
        } else {
            false
        }
    }

    #[test]
    fn standard_pack_has_over_10k_domains_and_zero_allowlist_hits() {
        let pack = load_standard_pack();
        assert!(
            pack.total_domains() >= 10_000,
            "expected >= 10,000 standard domains, got {}",
            pack.total_domains()
        );
        assert!(pack.ads.len() >= 1_000);
        assert!(pack.telemetry.len() >= 1_000);
        assert!(pack.tracking.len() >= 1_000);

        for cat in StandardCategory::ALL {
            for entry in pack.entries_for(cat) {
                for &safe in PROTECTED_ALLOWLIST {
                    assert!(
                        !entry_matches(safe, entry),
                        "false positive: standard entry '{entry}' matched protected '{safe}'"
                    );
                }
            }
        }
    }

    #[test]
    fn merge_is_idempotent_preserves_user_list_indices_and_remaps_bindings() {
        let mut base = RuleDocument::empty();
        // User list at index 0, legacy standard list at index 1, user list at index 2!
        base.lists.push(DomainList {
            name: "user-allow".into(),
            source: "sakamoto-ui".into(),
            syntax: DomainListSyntax::Native,
            entries: vec!["descendants example.org".into()],
        });
        base.lists.push(DomainList {
            name: "sakamoto-ads-v1".into(),
            source: LEGACY_STANDARD_PACK_SOURCE.into(),
            syntax: DomainListSyntax::Native,
            entries: vec!["descendants doubleclick.net".into()],
        });
        base.lists.push(DomainList {
            name: "user-block".into(),
            source: "sakamoto-ui".into(),
            syntax: DomainListSyntax::Native,
            entries: vec!["exact evil.example".into()],
        });
        // Legacy standard rule at index 0, user rule referencing list index 2 at index 1!
        base.rules.push(RuleEntry::new(
            "标准拦截：常见广告域名",
            LEGACY_STANDARD_PACK_SOURCE,
            format!(
                "1 0 {UID_ANY} {NETWORK_ANY} {IFINDEX_ANY} 50 0 {PROTOCOL_ANY} {DIRECTION_OUTPUT} {ACTION_DROP} * * 0 65535 0 65535 1101"
            ),
        ));
        base.rules.push(RuleEntry::new(
            "user-custom",
            "sakamoto-ui",
            format!(
                "2 0 {UID_ANY} {NETWORK_ANY} {IFINDEX_ANY} 10 1 {PROTOCOL_ANY} {DIRECTION_OUTPUT} {ACTION_ALLOW} * * 0 65535 0 65535 1102"
            ),
        ));
        // User binding pointing to user rule at index 1!
        base.bindings
            .push([7, 1000, RULE_CONFIG_KIND_RULE, 1, RULE_CONFIG_MODE_ENFORCE]);

        let first = merge_standard_pack(&base, StandardRuleAction::Reject).unwrap();
        assert_eq!(first.added_rules, 3);
        // User lists at 0 and 2 must be untouched!
        assert_eq!(first.document.lists[0].name, "user-allow");
        assert_eq!(first.document.lists[2].name, "user-block");
        // User rule shifted from index 1 -> index 0 after legacy standard rule was removed; binding must follow!
        assert_eq!(first.document.rules[0].name, "user-custom");
        assert_eq!(first.document.bindings, vec![[7, 1000, RULE_CONFIG_KIND_RULE, 0, RULE_CONFIG_MODE_ENFORCE]]);
        // All 3 standard rules have reject_action = Some(true)
        assert_eq!(first.document.rules.len(), 4);
        assert!(first.document.rules[1..].iter().all(|r| r.reject_action == Some(true)));

        let summary = inspect_standard_mode(&first.document);
        assert!(summary.enabled);
        assert_eq!(summary.installed_action, Some(StandardRuleAction::Reject));
        assert_eq!(summary.installed_rules, 3);
        assert_eq!(summary.installed_domains, load_standard_pack().total_domains());

        // Idempotence!
        let second = merge_standard_pack(&first.document, StandardRuleAction::Reject).unwrap();
        assert_eq!(second.document, first.document);

        // Switch to Shadow mode -> 3 OBSERVE bindings added, reject_action = Some(false).
        let shadow = merge_standard_pack(&first.document, StandardRuleAction::Shadow).unwrap();
        let shadow_summary = inspect_standard_mode(&shadow.document);
        assert_eq!(shadow_summary.installed_action, Some(StandardRuleAction::Shadow));
        assert_eq!(shadow.document.bindings.len(), 4); // 1 user + 3 standard OBSERVE

        // Disable standard mode -> user rule & user binding & user list indices 0, 2 preserved!
        let disabled = disable_standard_pack(&shadow.document).unwrap();
        assert!(!inspect_standard_mode(&disabled).enabled);
        assert_eq!(disabled.rules.len(), 1);
        assert_eq!(disabled.rules[0].name, "user-custom");
        assert_eq!(disabled.bindings, vec![[7, 1000, RULE_CONFIG_KIND_RULE, 0, RULE_CONFIG_MODE_ENFORCE]]);
        assert_eq!(disabled.lists[0].name, "user-allow");
        assert_eq!(disabled.lists[2].name, "user-block");
    }
}
