use super::{
    normalize_dst_cidr_pair, DirectRuleFields, RuleDocument, RuleEntry, ACTION_DROP,
    CONFIG_FORMAT_V1, DIRECTION_OUTPUT, IFINDEX_ANY, MAX_RULES, NETWORK_ANY, PROTOCOL_TCP, UID_ANY,
};
use sakamoto_control_ipc::{
    parse_port_spec, remove_rule_and_remap_indices, rule_observe_uid, set_rule_observe_binding,
    validate_metadata_field, NetworkContext, RULE_METADATA_NAME_BYTES, RULE_METADATA_SOURCE_BYTES,
};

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
    pub scope_id: Option<u32>,
    pub reject_action: bool,
    pub shadow_mode: bool,
    pub network_gate: bool,
    pub src_ip_lists: Vec<u32>,
    pub dst_ip_lists: Vec<u32>,
    pub structured_pred: Option<serde_json::Value>,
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
            scope_id: None,
            reject_action: false,
            shadow_mode: false,
            network_gate: false,
            src_ip_lists: Vec::new(),
            dst_ip_lists: Vec::new(),
            structured_pred: None,
        }
    }
}

impl RuleForm {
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
        let effective_uid = observe_uid.unwrap_or(parsed.uid);
        Ok(Self {
            name: entry.name.clone(),
            source: if entry.source.is_empty() {
                USER_RULE_SOURCE.to_string()
            } else {
                entry.source.clone()
            },
            uid_text: if effective_uid == UID_ANY {
                String::new()
            } else {
                effective_uid.to_string()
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
            scope_id: entry.scope_id,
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
        let target_uid = self.parsed_uid()?;
        // In SHADOW/OBSERVE mode, `compile.rs` requires direct rule uid == UID_ANY
        // with the target UID carried on the `RULE_CONFIG_MODE_OBSERVE` binding to
        // avoid `RULE_CONFIG_MODE_CONFLICT`.
        let uid = if self.shadow_mode { UID_ANY } else { target_uid };
        let effective_action = if self.shadow_mode {
            ACTION_DROP
        } else {
            self.action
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
        // Self-validate with exact parser
        DirectRuleFields::parse(&definition)?;
        Ok(RuleEntry {
            name: name.to_string(),
            source: source.to_string(),
            definition,
            scope_id: self.scope_id,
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

/// Apply create or edit on a cloned [`RuleDocument`], preserving all other rules
/// and honoring the canonical rule capacity limit (`MAX_RULES`).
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

/// Remove a rule at `index`, updating graph/binding indices if needed.
pub fn delete_rule(doc: &RuleDocument, index: usize) -> Result<RuleDocument, String> {
    if index >= doc.rules.len() {
        return Err(format!("规则索引 #{index} 不存在"));
    }
    let mut next = doc.clone();
    remove_rule_and_remap_indices(&mut next, index);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::features::rules::ACTION_ALLOW;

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

        // Switching Reject -> Drop must emit `Some(false)` so PolicyAuthority
        // explicitly clears the previous Reject action instead of preserving it.
        form.reject_action = false;
        let rebuilt_drop = form.build_entry(0, Some(65537)).unwrap();
        assert_eq!(rebuilt_drop.reject_action, Some(false));

        // Switching action from Drop/Reject -> Allow clears reject_action.
        form.action = ACTION_ALLOW;
        let rebuilt_allow = form.build_entry(0, Some(65537)).unwrap();
        assert_eq!(rebuilt_allow.reject_action, None);
        assert_eq!(rebuilt_allow.scope_id, Some(7));
        assert_eq!(rebuilt_allow.dst_ip_lists, vec![2]);
    }
}
