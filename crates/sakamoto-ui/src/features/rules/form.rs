use super::{
    normalize_dst_cidr_pair, DirectRuleFields, RuleDocument, RuleEntry, ACTION_ALLOW, ACTION_DROP,
    CONFIG_FORMAT_V1, DIRECTION_ANY, DIRECTION_INPUT, DIRECTION_OUTPUT, IFINDEX_ANY, MAX_RULES,
    NETWORK_ANY, PROTOCOL_ANY, PROTOCOL_TCP, PROTOCOL_UDP, UID_ANY,
};
use sakamoto_control_ipc::{
    parse_port_spec, remove_rule_and_remap_indices, remove_rule_v2_and_remap_indices,
    rule_observe_uid, set_rule_observe_binding, subject, validate_metadata_field, IpSelectorV2,
    NetworkContext, PolicyRuleV2, PortRangeV2, ResourceScopeRefV2, RuleActionV2, RuleDirectionV2,
    RuleDocumentV2, TargetPlatform, TransportProtocolV2, CONFIG_FORMAT_V2, RULE_CONFIG_KIND_RULE,
    RULE_CONFIG_MODE_OBSERVE, RULE_CONFIG_SCHEMA_V2, RULE_METADATA_NAME_BYTES,
    RULE_METADATA_SOURCE_BYTES,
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
    /// Preserved original V2 rule when editing directly inside `RuleDocumentV2`,
    /// so V2-only fields (L7 protocols, handshake signals, domain/IP selectors,
    /// inline resource scope, foreign_platform_inactive, etc.) are never lost.
    pub original_v2: Option<PolicyRuleV2>,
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
            original_v2: None,
        }
    }
}

impl RuleForm {
    pub fn from_v2_rule(rule: &PolicyRuleV2) -> Result<Self, String> {
        Self::from_v2_rule_for_platform(rule, TargetPlatform::current())
    }

    pub fn from_v2_rule_for_platform(
        rule: &PolicyRuleV2,
        platform: TargetPlatform,
    ) -> Result<Self, String> {
        let uid_text = match rule.subject.as_deref() {
            None => String::new(),
            Some(s) => match (platform, subject::parse_subject(s)) {
                (TargetPlatform::Android, Ok(subject::ParsedSubject::AndroidUid(u)))
                | (TargetPlatform::Linux, Ok(subject::ParsedSubject::LinuxUid(u))) => u.to_string(),
                _ => s.to_string(),
            },
        };
        let (action, reject_action) = match rule.action {
            RuleActionV2::Allow => (ACTION_ALLOW, false),
            RuleActionV2::Block => (ACTION_DROP, false),
            RuleActionV2::Reject => (ACTION_DROP, true),
        };
        let protocol = match rule.transport.unwrap_or(TransportProtocolV2::Any) {
            TransportProtocolV2::Tcp => PROTOCOL_TCP,
            TransportProtocolV2::Udp => PROTOCOL_UDP,
            TransportProtocolV2::Any
            | TransportProtocolV2::Icmp
            | TransportProtocolV2::Icmpv6
            | TransportProtocolV2::Raw(_) => PROTOCOL_ANY,
        };
        let direction = match rule.direction {
            RuleDirectionV2::Inbound => DIRECTION_INPUT,
            RuleDirectionV2::Outbound => DIRECTION_OUTPUT,
            RuleDirectionV2::Any | RuleDirectionV2::Forward => DIRECTION_ANY,
        };
        let network_context = rule.network_context.unwrap_or(NETWORK_ANY);
        let src_cidr = rule
            .src_ip_selector
            .as_ref()
            .and_then(|s| s.cidrs.first().cloned())
            .unwrap_or_else(|| "*".to_string());
        let dst_cidr = rule
            .dst_ip_selector
            .as_ref()
            .and_then(|s| s.cidrs.first().cloned())
            .unwrap_or_else(|| "*".to_string());
        let (sport_first, sport_last) = rule
            .src_ports
            .first()
            .map(|p| (u32::from(p.start), u32::from(p.end)))
            .unwrap_or((0, 65535));
        let dport_text = match rule.dst_ports.first() {
            None => String::new(),
            Some(p) if p.start == 0 && p.end == 65535 => String::new(),
            Some(p) if p.start == p.end => p.start.to_string(),
            Some(p) => format!("{}-{}", p.start, p.end),
        };
        let scope_id = match &rule.resource_scope {
            Some(ResourceScopeRefV2::ById { scope_id }) => Some(*scope_id),
            Some(ResourceScopeRefV2::Inline(spec)) => spec.scope_id,
            None => None,
        };
        Ok(Self {
            name: rule.name.clone(),
            source: if rule.source.is_empty() {
                USER_RULE_SOURCE.to_string()
            } else {
                rule.source.clone()
            },
            uid_text,
            action,
            protocol,
            direction,
            network_context,
            ifindex: rule.ifindex.unwrap_or(IFINDEX_ANY),
            src_cidr,
            dst_cidr,
            sport_first,
            sport_last,
            dport_text,
            priority_text: rule.priority.to_string(),
            expression_hex: None,
            scope_id,
            reject_action: if rule.observe { false } else { reject_action },
            shadow_mode: rule.observe,
            network_gate: false,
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

fn next_rule_order_v2(rules: &[PolicyRuleV2]) -> u32 {
    rules
        .iter()
        .map(|r| r.order)
        .max()
        .map_or(0, |m| m.saturating_add(1))
}

fn parse_form_subject_v2(raw: &str, platform: TargetPlatform) -> Result<Option<String>, String> {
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
    subject::canonicalize_subject(trimmed)
        .map(Some)
        .map_err(|e| format!("主体/UID 格式无效: {e}"))
}

/// Directly create or update a single rule inside [`RuleDocumentV2`] without
/// touching or round-tripping any other V2 rules, scopes, selectors, or settings.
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
    let priority = if form.priority_text.trim().is_empty() {
        100
    } else {
        form.priority_text
            .trim()
            .parse::<u32>()
            .map_err(|_| "优先级必须为非负整数".to_string())?
    };
    let (dport_first, dport_last) = parse_port_spec(&form.dport_text)?;
    let (src_cidr, dst_cidr) =
        normalize_cidr_pair_preserving_src(&form.src_cidr, &form.dst_cidr)?;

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
            r.order = next_rule_order_v2(&next.rules);
            r
        }
    };
    let prev_observe = base_rule.observe;

    let mut updated = base_rule;
    updated.name = name.to_string();
    updated.source = source.to_string();
    updated.subject = subject.clone();
    updated.foreign_platform_inactive = subject
        .as_deref()
        .is_some_and(|s| subject::parse_subject(s).is_ok_and(|p| p.is_foreign_for(platform)));
    updated.priority = priority;
    updated.observe = form.shadow_mode;
    updated.action = if form.shadow_mode {
        RuleActionV2::Block
    } else if form.action == ACTION_ALLOW {
        RuleActionV2::Allow
    } else if form.reject_action {
        RuleActionV2::Reject
    } else {
        RuleActionV2::Block
    };
    // Preserve ICMP/ICMPv6/Raw if the existing V2 rule used them and the simplified
    // form left protocol at ANY.
    updated.transport = match form.protocol {
        PROTOCOL_TCP => Some(TransportProtocolV2::Tcp),
        PROTOCOL_UDP => Some(TransportProtocolV2::Udp),
        _ if matches!(
            updated.transport,
            Some(
                TransportProtocolV2::Icmp
                    | TransportProtocolV2::Icmpv6
                    | TransportProtocolV2::Raw(_)
            )
        ) =>
        {
            updated.transport
        }
        _ => None,
    };
    // Preserve Forward direction if the existing V2 rule used it and the
    // simplified form left direction at ANY.
    updated.direction = match form.direction {
        DIRECTION_INPUT => RuleDirectionV2::Inbound,
        DIRECTION_OUTPUT => RuleDirectionV2::Outbound,
        _ if updated.direction == RuleDirectionV2::Forward => RuleDirectionV2::Forward,
        _ => RuleDirectionV2::Any,
    };
    updated.network_context = (form.network_context != NETWORK_ANY).then_some(form.network_context);
    updated.ifindex = (form.ifindex != IFINDEX_ANY).then_some(form.ifindex);

    // Update first CIDR while preserving any named IP lists or extra CIDRs on the V2 rule.
    let update_ip_selector = |existing: Option<IpSelectorV2>, cidr: &str| -> Option<IpSelectorV2> {
        let is_wildcard = cidr == "*" || cidr == "0.0.0.0/0" || cidr == "::/0";
        let mut sel = existing.unwrap_or_default();
        if is_wildcard {
            if sel.cidrs.len() <= 1 {
                sel.cidrs.clear();
            }
        } else if sel.cidrs.is_empty() {
            sel.cidrs.push(cidr.to_string());
        } else {
            sel.cidrs[0] = cidr.to_string();
        }
        if sel.list_names.is_empty() && sel.cidrs.is_empty() {
            None
        } else {
            Some(sel)
        }
    };
    updated.src_ip_selector = update_ip_selector(updated.src_ip_selector.take(), &src_cidr);
    updated.dst_ip_selector = update_ip_selector(updated.dst_ip_selector.take(), &dst_cidr);
    // Reconcile explicit `family` with all remaining CIDRs and named IP lists
    // so switching between IPv4/IPv6/wildcard clears stale mismatched families
    // without locking a dual-stack named `ip_list` to a single IP family.
    let has_named_ip_list = updated
        .src_ip_selector
        .as_ref()
        .is_some_and(|s| !s.list_names.is_empty())
        || updated
            .dst_ip_selector
            .as_ref()
            .is_some_and(|s| !s.list_names.is_empty());
    let mut has_v4 = false;
    let mut has_v6 = false;
    for sel in [&updated.src_ip_selector, &updated.dst_ip_selector]
        .into_iter()
        .flatten()
    {
        for cidr in &sel.cidrs {
            if cidr.contains(':') {
                has_v6 = true;
            } else {
                has_v4 = true;
            }
        }
    }
    if (src_cidr == "0.0.0.0/0" || dst_cidr == "0.0.0.0/0") && !has_v6 && !has_named_ip_list {
        updated.family = Some(sakamoto_control_ipc::rule_model::IpFamily::V4);
    } else if (src_cidr == "::/0" || dst_cidr == "::/0") && !has_v4 && !has_named_ip_list {
        updated.family = Some(sakamoto_control_ipc::rule_model::IpFamily::V6);
    } else {
        match (has_v4, has_v6) {
            (true, false)
                if updated.family == Some(sakamoto_control_ipc::rule_model::IpFamily::V6) =>
            {
                updated.family = None;
            }
            (false, true)
                if updated.family == Some(sakamoto_control_ipc::rule_model::IpFamily::V4) =>
            {
                updated.family = None;
            }
            (true, true) => {
                updated.family = None;
            }
            (false, false) if src_cidr == "*" && dst_cidr == "*" => {
                if updated.src_ip_selector.is_none() && updated.dst_ip_selector.is_none() {
                    updated.family = None;
                }
            }
            _ => {}
        }
    }

    if dport_first == 0 && dport_last == 65535 {
        if updated.dst_ports.len() <= 1 {
            updated.dst_ports.clear();
        }
    } else {
        let range = PortRangeV2::range(dport_first as u16, dport_last as u16);
        if updated.dst_ports.is_empty() {
            updated.dst_ports.push(range);
        } else {
            updated.dst_ports[0] = range;
        }
    }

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

    // Only clear legacy `RULE_CONFIG_MODE_OBSERVE` bindings for this rule index
    // when the rule now carries a direct subject (which would conflict or supersede)
    // or when `observe` toggled; preserve legacy multi-UID observe bindings otherwise.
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

/// Remove a rule at `index` directly inside [`RuleDocumentV2`], remapping
/// graph edges/bindings and preserving every other V2 rule untouched.
pub fn delete_rule_v2(doc: &RuleDocumentV2, index: usize) -> Result<RuleDocumentV2, String> {
    if index >= doc.rules.len() {
        return Err(format!("规则索引 #{index} 不存在"));
    }
    let mut next = doc.clone();
    remove_rule_v2_and_remap_indices(&mut next, index);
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

    #[test]
    fn r1_v2_direct_upsert_delete_and_quick_rule_preserve_unrelated_v2_rules_and_settings() {
        use crate::features::rules::quick_rule::{
            QuickRuleAction, merge_quick_rule_from_activity_action_v2,
        };
        use sakamoto_control_ipc::{
            ActivityItem, ActivityKind, PolicyRuleV2, ResourceScopeRefV2, ResourceScopeSpecV2,
            RuleActionV2, RuleDirectionV2, RuleDocumentV2, SubscriptionToggleV2, TargetPlatform,
        };

        let mut doc = RuleDocumentV2::empty();
        doc.forward_protection_enabled = true;
        doc.subscriptions.push(SubscriptionToggleV2 {
            id: "sakamoto-standard".into(),
            enabled: true,
            action: Some(RuleActionV2::Reject),
            observe: false,
        });

        // Foreign Android rule (foreign_platform_inactive=true on Linux)
        let mut foreign = PolicyRuleV2::new("android-browser-block", "user");
        foreign.subject = Some("android.app:com.example.browser".into());
        foreign.l7_protocols = vec!["tls".into(), "quic".into()];
        foreign.ech_only = true;
        foreign.action = RuleActionV2::Block;
        doc.rules.push(foreign);

        // FORWARD device.ip rule with inline ResourceScope
        let mut fwd = PolicyRuleV2::new("lan-iot-limit", "user");
        fwd.subject = Some("device.ip:192.168.1.50".into());
        fwd.direction = RuleDirectionV2::Forward;
        fwd.action = RuleActionV2::Allow;
        fwd.resource_scope = Some(ResourceScopeRefV2::Inline(ResourceScopeSpecV2 {
            scope_id: None,
            mode: 0,
            rate_bps: 500_000,
            burst_bytes: 65_536,
            quota_bytes: 10_000_000,
            max_conns: 8,
            flags: 0,
        }));
        doc.rules.push(fwd);

        doc.validate_and_normalize(TargetPlatform::Linux).unwrap();
        assert!(doc.rules[0].foreign_platform_inactive);

        // 1. Add a new rule via UI form directly on V2
        let mut form = RuleForm::default();
        form.name = "ui-new-rule".into();
        form.uid_text = "1000".into();
        form.dport_text = "443".into();
        let after_add = upsert_rule_v2(&doc, None, &form, TargetPlatform::Linux).unwrap();
        assert_eq!(after_add.rules.len(), 3);
        assert!(after_add.forward_protection_enabled);
        assert_eq!(after_add.subscriptions.len(), 1);
        assert_eq!(
            after_add.rules[0].subject.as_deref(),
            Some("android.app:com.example.browser")
        );
        assert!(after_add.rules[0].foreign_platform_inactive);
        assert_eq!(after_add.rules[0].l7_protocols, vec!["tls", "quic"]);
        assert!(after_add.rules[0].ech_only);
        assert_eq!(
            after_add.rules[1].subject.as_deref(),
            Some("device.ip:192.168.1.50")
        );
        assert!(after_add.rules[1].resource_scope.is_some());

        // 2. Quick-rule from ActivityItem directly on V2 preserves all prior V2 rules & settings
        let item = ActivityItem {
            id: "a1".into(),
            kind: ActivityKind::Connections,
            timestamp_us: 1,
            uid: 1000,
            subject: "linux.app:org.mozilla.firefox".into(),
            subject_id: 0x27f94506ad33e711,
            raw_uid: Some(1000),
            network: 1,
            family: 4,
            direction: 3,
            src_ip: "10.0.0.2".into(),
            src_port: 51000,
            domain: Some("ads.example.com".into()),
            dst_ip: "198.51.100.10".into(),
            dst_port: 443,
            protocol: 6,
            action: "ALLOW".into(),
            rule_name: None,
            bytes: [0, 0],
            packets: [0, 0],
            qtype: None,
            rcode: None,
            ct_fastpath: false,
            l7_protocols: vec![],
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
        assert_eq!(
            after_quick.rules[3].subject.as_deref(),
            Some("linux.app:org.mozilla.firefox")
        );
        assert_eq!(
            after_quick.rules[0].subject.as_deref(),
            Some("android.app:com.example.browser")
        );
        assert!(after_quick.rules[1].resource_scope.is_some());

        // 3. Delete rule #2 directly on V2 preserves foreign rule, FORWARD scope rule, and quick rule
        let after_del = delete_rule_v2(&after_quick, 2).unwrap();
        assert_eq!(after_del.rules.len(), 3);
        assert_eq!(
            after_del.rules[0].subject.as_deref(),
            Some("android.app:com.example.browser")
        );
        assert!(after_del.rules[1].resource_scope.is_some());
        assert_eq!(
            after_del.rules[2].subject.as_deref(),
            Some("linux.app:org.mozilla.firefox")
        );

        // 4. Quick-rule direction mapping: direction 1 => Inbound, direction 2 / device.ip => Forward
        let mut inbound_item = item.clone();
        inbound_item.direction = 1;
        inbound_item.domain = None;
        let (after_in, _) = merge_quick_rule_from_activity_action_v2(
            &after_del,
            &inbound_item,
            QuickRuleAction::Drop,
            TargetPlatform::Linux,
        )
        .unwrap();
        assert_eq!(after_in.rules.last().unwrap().direction, RuleDirectionV2::Inbound);

        let mut fwd_item = item.clone();
        fwd_item.direction = 2;
        fwd_item.subject = "device.ip:192.168.1.99".into();
        fwd_item.domain = None;
        let (after_fwd, _) = merge_quick_rule_from_activity_action_v2(
            &after_in,
            &fwd_item,
            QuickRuleAction::Drop,
            TargetPlatform::Linux,
        )
        .unwrap();
        assert_eq!(after_fwd.rules.last().unwrap().direction, RuleDirectionV2::Forward);

        // 5. Editing CIDR from IPv6 to IPv4 clears stale IpFamily::V6
        let mut v6_doc = RuleDocumentV2::empty();
        let mut v6_rule = PolicyRuleV2::new("v6-rule", "user");
        v6_rule.family = Some(sakamoto_control_ipc::rule_model::IpFamily::V6);
        v6_rule.dst_ip_selector = Some(IpSelectorV2 {
            list_names: vec![],
            cidrs: vec!["2001:db8::/32".into()],
        });
        v6_doc.rules.push(v6_rule);

        let mut edit_form = RuleForm::default();
        edit_form.name = "v6-rule".into();
        edit_form.src_cidr = "*".into();
        edit_form.dst_cidr = "10.0.0.0/8".into();
        let edited = upsert_rule_v2(&v6_doc, Some(0), &edit_form, TargetPlatform::Linux).unwrap();
        assert_eq!(
            edited.rules[0].family,
            Some(sakamoto_control_ipc::rule_model::IpFamily::V4),
            "switching from IPv6 to IPv4 CIDR must reconcile stale IpFamily::V6 to V4"
        );
        assert_eq!(
            edited.rules[0].dst_ip_selector.as_ref().unwrap().cidrs,
            vec!["10.0.0.0/8".to_string()]
        );

        let mut wildcard_form = RuleForm::default();
        wildcard_form.name = "v6-rule".into();
        wildcard_form.src_cidr = "*".into();
        wildcard_form.dst_cidr = "*".into();
        let cleared = upsert_rule_v2(&v6_doc, Some(0), &wildcard_form, TargetPlatform::Linux).unwrap();
        assert_eq!(
            cleared.rules[0].family, None,
            "switching from IPv6 to wildcard (*/*) must clear stale IpFamily::V6"
        );
    }

    #[test]
    fn r3_v1_single_uid_shadow_edit_preserves_scope_and_dual_stack_ip_list_family() {
        // 1) Legacy V1 single-UID shadow rule (fields.uid = UID_ANY + 1 OBSERVE binding on 1000)
        // migrated to V2 -> opened in RuleForm -> renamed -> saved must keep `linux.uid:1000`.
        let v1_json = serde_json::json!({
            "format": "sakamoto-config-v1",
            "rules": [{
                "name": "legacy-shadow",
                "source": "user",
                "definition": "0 0 4294967295 4294967295 4294967295 10 0 6 2 2 * * 0 65535 443 443"
            }],
            "groups": [],
            "edges": [],
            "bindings": [[1, 1000, RULE_CONFIG_KIND_RULE, 0, RULE_CONFIG_MODE_OBSERVE]],
            "lists": []
        })
        .to_string();
        let migrated =
            RuleDocumentV2::parse_json_or_v1(&v1_json, TargetPlatform::Linux).unwrap();
        assert_eq!(migrated.rules[0].subject.as_deref(), Some("linux.uid:1000"));
        assert!(migrated.rules[0].observe);
        assert!(migrated.bindings.is_empty());

        let mut form = RuleForm::from_v2_rule(&migrated.rules[0]).unwrap();
        assert_eq!(form.uid_text, "1000");
        assert!(form.shadow_mode);
        form.name = "renamed-shadow".into();
        let saved = upsert_rule_v2(&migrated, Some(0), &form, TargetPlatform::Linux).unwrap();
        assert_eq!(
            saved.rules[0].subject.as_deref(),
            Some("linux.uid:1000"),
            "editing a migrated single-UID shadow rule must preserve single-UID scope"
        );
        assert!(saved.rules[0].observe);

        // 2) Dual-stack named ip_list + IPv4 CIDR must NOT force `family = Some(IpFamily::V4)`.
        let mut ds_doc = RuleDocumentV2::empty();
        ds_doc.ip_lists.push(sakamoto_control_ipc::IpList {
            name: "corp-dual".into(),
            source: "user".into(),
            entries: vec!["10.0.0.0/8".into(), "2001:db8::/32".into()],
        });
        let mut ds_rule = PolicyRuleV2::new("dual-rule", "user");
        ds_rule.dst_ip_selector = Some(IpSelectorV2 {
            list_names: vec!["corp-dual".into()],
            cidrs: vec!["10.1.0.0/16".into()],
        });
        ds_doc.rules.push(ds_rule);

        let mut ds_form = RuleForm::from_v2_rule(&ds_doc.rules[0]).unwrap();
        ds_form.name = "dual-rule-edited".into();
        let ds_saved = upsert_rule_v2(&ds_doc, Some(0), &ds_form, TargetPlatform::Linux).unwrap();
        assert_eq!(
            ds_saved.rules[0].family, None,
            "rule referencing a dual-stack named ip_list must not be locked to IpFamily::V4"
        );
    }

    #[test]
    fn r4_edit_index_out_of_bounds_returns_err_and_foreign_uid_prefix_preserved() {
        // 1) Stale out-of-bounds edit_index (even when form.original_v2 is Some) must
        // return Err cleanly and never panic.
        let mut short_doc = RuleDocumentV2::empty();
        short_doc.rules.push(PolicyRuleV2::new("only-rule", "user"));
        let stale_form = RuleForm::from_v2_rule(&short_doc.rules[0]).unwrap();
        assert!(stale_form.original_v2.is_some());
        let oob_err = upsert_rule_v2(&short_doc, Some(5), &stale_form, TargetPlatform::Linux)
            .expect_err("out-of-bounds edit_index must return Err instead of panicking");
        assert!(oob_err.contains("#5"), "unexpected error: {oob_err}");

        // 2) Linux host editing an imported `android.uid:10050` rule keeps the foreign
        // prefix and `foreign_platform_inactive == true` (never flipped to linux.uid:10050).
        let mut linux_doc = RuleDocumentV2::empty();
        let mut android_uid_rule = PolicyRuleV2::new("imported-android", "user");
        android_uid_rule.subject = Some("android.uid:10050".into());
        android_uid_rule.foreign_platform_inactive = true;
        linux_doc.rules.push(android_uid_rule);

        let mut form_on_linux =
            RuleForm::from_v2_rule_for_platform(&linux_doc.rules[0], TargetPlatform::Linux)
                .unwrap();
        assert_eq!(form_on_linux.uid_text, "android.uid:10050");
        form_on_linux.name = "imported-android-renamed".into();
        let saved_on_linux =
            upsert_rule_v2(&linux_doc, Some(0), &form_on_linux, TargetPlatform::Linux).unwrap();
        assert_eq!(
            saved_on_linux.rules[0].subject.as_deref(),
            Some("android.uid:10050")
        );
        assert!(saved_on_linux.rules[0].foreign_platform_inactive);

        // 3) Android host editing an imported `linux.uid:1000` rule keeps `linux.uid:1000`
        // and `foreign_platform_inactive == true` (never activated as Android system_server).
        let mut android_doc = RuleDocumentV2::empty();
        let mut linux_uid_rule = PolicyRuleV2::new("imported-linux", "user");
        linux_uid_rule.subject = Some("linux.uid:1000".into());
        linux_uid_rule.foreign_platform_inactive = true;
        android_doc.rules.push(linux_uid_rule);

        let mut form_on_android =
            RuleForm::from_v2_rule_for_platform(&android_doc.rules[0], TargetPlatform::Android)
                .unwrap();
        assert_eq!(form_on_android.uid_text, "linux.uid:1000");
        form_on_android.name = "imported-linux-renamed".into();
        let saved_on_android =
            upsert_rule_v2(&android_doc, Some(0), &form_on_android, TargetPlatform::Android)
                .unwrap();
        assert_eq!(
            saved_on_android.rules[0].subject.as_deref(),
            Some("linux.uid:1000")
        );
        assert!(saved_on_android.rules[0].foreign_platform_inactive);

        // 4) Editing metadata on a rule with legacy multi-UID OBSERVE bindings preserves
        // those bindings when subject stays None and observe does not toggle.
        let mut multi_doc = RuleDocumentV2::empty();
        let mut multi_rule = PolicyRuleV2::new("multi-uid-obs", "user");
        multi_rule.subject = None;
        multi_rule.observe = false;
        multi_doc.rules.push(multi_rule);
        multi_doc.bindings.push([1, 1000, RULE_CONFIG_KIND_RULE, 0, RULE_CONFIG_MODE_OBSERVE]);
        multi_doc.bindings.push([2, 1001, RULE_CONFIG_KIND_RULE, 0, RULE_CONFIG_MODE_OBSERVE]);

        let mut multi_form =
            RuleForm::from_v2_rule_for_platform(&multi_doc.rules[0], TargetPlatform::Linux)
                .unwrap();
        multi_form.name = "multi-uid-obs-renamed".into();
        let multi_saved =
            upsert_rule_v2(&multi_doc, Some(0), &multi_form, TargetPlatform::Linux).unwrap();
        assert_eq!(multi_saved.bindings.len(), 2);
    }
}
