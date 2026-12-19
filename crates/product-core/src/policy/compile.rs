// SPDX-License-Identifier: AGPL-3.0-only
//! CanonicalPolicyConfig -> immutable read-only `SKIMG002` streaming compiler (`ADR-0011`).

use super::model::{
    CanonicalCidr, CanonicalPolicyConfig, CanonicalPredExpr, CanonicalResourceScope,
    CanonicalRuleAction, CanonicalRuleSpec, IP_MAX_ENTRIES, IP_MAX_LISTS,
};
use sakamoto_control_ipc::{
    parse_domain_list_entry, DOMAIN_MATCH_EXACT, DOMAIN_MAX_ENTRIES, DOMAIN_NAME_MAX_LEN,
    PROTOCOL_TCP, PROTOCOL_UDP, RULE_CONFIG_COMPILE, RULE_CONFIG_CONFLICT, RULE_CONFIG_CYCLE,
    RULE_CONFIG_INVALID, RULE_CONFIG_KIND_GROUP, RULE_CONFIG_KIND_RULE, RULE_CONFIG_LIMIT,
    RULE_CONFIG_MAX_BINDINGS, RULE_CONFIG_MAX_DEPTH, RULE_CONFIG_MAX_EDGES,
    RULE_CONFIG_MAX_EXPANSION, RULE_CONFIG_MAX_GROUPS, RULE_CONFIG_MODE_CONFLICT,
    RULE_CONFIG_MODE_ENFORCE, RULE_CONFIG_MODE_OBSERVE, RULE_CONFIG_REFERENCE,
    RULE_CONFIG_UNSUPPORTED, UID_ANY,
};
use skimg::v2::{
    ActionSpec, DomainEntrySpec, IpEntrySpec, Pred, RuleSpec, Skimg2ExternalCompiler, SubjectKey,
    ACCESS_ALLOW, ACCESS_DROP, ACCESS_REJECT, DOMAIN_FLAG_EXACT, MODE_ENFORCE, MODE_SHADOW,
    POS_POST, POS_PRE, SUBJECT_ANY, SUBJECT_UID,
};
use skimg::ResourceScope;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

#[derive(Clone, Debug)]
pub struct CompileFailure {
    pub code: u32,
    pub error_index: u32,
    pub message: String,
}

impl CompileFailure {
    fn new(code: u32, error_index: Option<usize>, message: impl Into<String>) -> Self {
        Self {
            code,
            error_index: error_index.map(|i| i as u32).unwrap_or(u32::MAX),
            message: message.into(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct CompileSummary {
    pub image_bytes: u64,
    pub rule_count: u32,
    pub domain_count: u32,
    pub scope_count: u32,
}

fn app_protocol_catalog_bit(catalog_id: u32) -> Option<u16> {
    if (1001..=1020).contains(&catalog_id) {
        Some((catalog_id - 1001) as u16)
    } else {
        None
    }
}

struct CompiledExpr {
    pred: Pred,
    is_post: bool,
    domain_list_refs: Vec<u32>,
    ip_list_refs: Vec<u32>,
}

const MAX_SKIMG_BRANCH: usize = 16;

fn fold_nary(preds: Vec<Pred>, is_and: bool) -> Result<Pred, String> {
    if preds.is_empty() {
        return Err(if is_and {
            "empty AND expression".into()
        } else {
            "empty OR expression".into()
        });
    }
    let mut flat = Vec::with_capacity(preds.len());
    for p in preds {
        match (is_and, p) {
            (true, Pred::And(children)) => flat.extend(children),
            (false, Pred::Or(children)) => flat.extend(children),
            (_, other) => flat.push(other),
        }
    }
    let mut preds = flat;
    while preds.len() > MAX_SKIMG_BRANCH {
        let mut next = Vec::with_capacity(preds.len().div_ceil(MAX_SKIMG_BRANCH));
        let mut iter = preds.into_iter();
        loop {
            let mut chunk = Vec::with_capacity(MAX_SKIMG_BRANCH);
            for _ in 0..MAX_SKIMG_BRANCH {
                if let Some(p) = iter.next() {
                    chunk.push(p);
                } else {
                    break;
                }
            }
            if chunk.is_empty() {
                break;
            }
            if chunk.len() == 1 {
                next.push(chunk.pop().unwrap());
            } else if is_and {
                next.push(Pred::And(chunk));
            } else {
                next.push(Pred::Or(chunk));
            }
        }
        preds = next;
    }
    if preds.len() == 1 {
        Ok(preds.pop().unwrap())
    } else if is_and {
        Ok(Pred::And(preds))
    } else {
        Ok(Pred::Or(preds))
    }
}

fn pred_depth(pred: &Pred) -> usize {
    match pred {
        Pred::Not(child) => 1 + pred_depth(child),
        Pred::And(items) | Pred::Or(items) => {
            1 + items.iter().map(pred_depth).max().unwrap_or(0)
        }
        _ => 0,
    }
}

fn compile_pred_expr(
    expr: &CanonicalPredExpr,
    depth: usize,
    is_post: &mut bool,
    domain_refs: &mut Vec<u32>,
    ip_refs: &mut Vec<u32>,
) -> Result<Pred, String> {
    if depth > super::model::MAX_EXPR_DEPTH {
        return Err("expression exceeds max nesting depth".into());
    }
    match expr {
        CanonicalPredExpr::True => Ok(Pred::True),
        CanonicalPredExpr::And { items } => {
            if items.is_empty() {
                return Err("empty AND expression".into());
            }
            let mut out = Vec::with_capacity(items.len());
            for it in items {
                out.push(compile_pred_expr(
                    it,
                    depth + 1,
                    is_post,
                    domain_refs,
                    ip_refs,
                )?);
            }
            fold_nary(out, true)
        }
        CanonicalPredExpr::Or { items } => {
            if items.is_empty() {
                return Err("empty OR expression".into());
            }
            let mut out = Vec::with_capacity(items.len());
            for it in items {
                out.push(compile_pred_expr(
                    it,
                    depth + 1,
                    is_post,
                    domain_refs,
                    ip_refs,
                )?);
            }
            fold_nary(out, false)
        }
        CanonicalPredExpr::Not { item } => {
            let child = compile_pred_expr(item, depth + 1, is_post, domain_refs, ip_refs)?;
            Ok(Pred::Not(Box::new(child)))
        }
        CanonicalPredExpr::Family { family } => {
            if *family != 4 && *family != 6 {
                return Err("invalid FAMILY operand".into());
            }
            Ok(Pred::Family(*family))
        }
        CanonicalPredExpr::Protocol { protocol } => {
            if *protocol != PROTOCOL_TCP as u8 && *protocol != PROTOCOL_UDP as u8 {
                return Err("unsupported PROTOCOL operand".into());
            }
            Ok(Pred::Protocol(*protocol))
        }
        CanonicalPredExpr::Direction { direction } => {
            if *direction != 1 && *direction != 3 {
                return Err("invalid DIRECTION operand".into());
            }
            Ok(Pred::Direction(*direction))
        }
        CanonicalPredExpr::NetworkContext { id } => Ok(Pred::NetworkCtx(*id)),
        CanonicalPredExpr::Ifindex { id } => Ok(Pred::Ifindex(*id)),
        CanonicalPredExpr::SrcCidr { cidr } => {
            cidr.validate()?;
            Ok(match *cidr {
                CanonicalCidr::V4 { addr, prefix } => Pred::SrcCidr4(addr.octets(), prefix),
                CanonicalCidr::V6 { addr, prefix } => Pred::SrcCidr6(addr.octets(), prefix),
            })
        }
        CanonicalPredExpr::DstCidr { cidr } => {
            cidr.validate()?;
            Ok(match *cidr {
                CanonicalCidr::V4 { addr, prefix } => Pred::DstCidr4(addr.octets(), prefix),
                CanonicalCidr::V6 { addr, prefix } => Pred::DstCidr6(addr.octets(), prefix),
            })
        }
        CanonicalPredExpr::SrcPort { range } => {
            range.validate()?;
            Ok(Pred::SrcPortRange(range.first, range.last))
        }
        CanonicalPredExpr::DstPort { range } => {
            range.validate()?;
            Ok(Pred::DstPortRange(range.first, range.last))
        }
        CanonicalPredExpr::CtState { state } => {
            if !(1..=3).contains(state) {
                return Err("invalid CT_STATE operand".into());
            }
            *is_post = true;
            Ok(Pred::CtState(*state))
        }
        CanonicalPredExpr::FlowDirection { direction } => {
            if *direction != 1 && *direction != 2 {
                return Err("invalid FLOW_DIRECTION operand".into());
            }
            *is_post = true;
            Ok(Pred::FlowDirection(*direction))
        }
        CanonicalPredExpr::AppProtocol { catalog_id } => {
            let bit = app_protocol_catalog_bit(u32::from(*catalog_id))
                .ok_or("unknown application protocol catalog id")?;
            *is_post = true;
            Ok(Pred::AppProtocol(bit))
        }
        CanonicalPredExpr::SniAbsent => {
            *is_post = true;
            Ok(Pred::SniAbsent)
        }
        CanonicalPredExpr::DomainList { id } => {
            *is_post = true;
            domain_refs.push(*id);
            Ok(Pred::DomainSet(*id))
        }
        CanonicalPredExpr::SrcIpList { id } => {
            ip_refs.push(*id);
            Ok(Pred::SrcIpSet(*id))
        }
        CanonicalPredExpr::DstIpList { id } => {
            ip_refs.push(*id);
            Ok(Pred::DstIpSet(*id))
        }
    }
}

pub(crate) fn rule_spec_pred_compiles(spec: &CanonicalRuleSpec) -> bool {
    compile_rule_spec_pred(spec).is_ok()
}

fn compile_rule_spec_pred(spec: &CanonicalRuleSpec) -> Result<CompiledExpr, String> {
    let mut terms: Vec<Pred> = Vec::new();
    let mut is_post = false;
    let mut domain_list_refs = Vec::new();
    let mut ip_list_refs = Vec::new();

    if let Some(f) = spec.family {
        if f != 4 && f != 6 {
            return Err(format!("invalid family {f}"));
        }
        terms.push(Pred::Family(f));
    }
    if let Some(c) = &spec.src_cidr {
        c.validate()?;
        match *c {
            CanonicalCidr::V4 { addr, prefix } => {
                if prefix > 0 {
                    terms.push(Pred::SrcCidr4(addr.octets(), prefix));
                }
            }
            CanonicalCidr::V6 { addr, prefix } => {
                if prefix > 0 {
                    terms.push(Pred::SrcCidr6(addr.octets(), prefix));
                }
            }
        }
    }
    if let Some(c) = &spec.dst_cidr {
        c.validate()?;
        match *c {
            CanonicalCidr::V4 { addr, prefix } => {
                if prefix > 0 {
                    terms.push(Pred::DstCidr4(addr.octets(), prefix));
                }
            }
            CanonicalCidr::V6 { addr, prefix } => {
                if prefix > 0 {
                    terms.push(Pred::DstCidr6(addr.octets(), prefix));
                }
            }
        }
    }
    if let Some(p) = spec.protocol {
        terms.push(Pred::Protocol(p));
    }
    if let Some(d) = spec.direction {
        terms.push(Pred::Direction(d));
    }
    if let Some(nc) = spec.network_context {
        terms.push(Pred::NetworkCtx(nc));
    }
    if let Some(idx) = spec.ifindex {
        terms.push(Pred::Ifindex(idx));
    }
    if let Some(r) = &spec.src_ports {
        r.validate()?;
        if r.first != 0 || r.last != 65535 {
            terms.push(Pred::SrcPortRange(r.first, r.last));
        }
    }
    if let Some(r) = &spec.dst_ports {
        r.validate()?;
        if r.first != 0 || r.last != 65535 {
            terms.push(Pred::DstPortRange(r.first, r.last));
        }
    }
    for &cid in &spec.app_protocols {
        let bit = app_protocol_catalog_bit(u32::from(cid))
            .ok_or("unknown application protocol catalog id")?;
        is_post = true;
        terms.push(Pred::AppProtocol(bit));
    }
    for &lid in &spec.domain_lists {
        is_post = true;
        domain_list_refs.push(lid);
        terms.push(Pred::DomainSet(lid));
    }
    for &lid in &spec.src_ip_lists {
        ip_list_refs.push(lid);
        terms.push(Pred::SrcIpSet(lid));
    }
    for &lid in &spec.dst_ip_lists {
        ip_list_refs.push(lid);
        terms.push(Pred::DstIpSet(lid));
    }
    if spec.sni_absent {
        is_post = true;
        terms.push(Pred::SniAbsent);
    }
    if let Some(st) = spec.ct_state {
        if !(1..=3).contains(&st) {
            return Err("invalid ct_state".into());
        }
        is_post = true;
        terms.push(Pred::CtState(st));
    }
    if let Some(fd) = spec.flow_direction {
        if fd != 1 && fd != 2 {
            return Err("invalid flow_direction".into());
        }
        is_post = true;
        terms.push(Pred::FlowDirection(fd));
    }
    if let Some(ex) = &spec.expr {
        let compiled = compile_pred_expr(
            ex,
            1,
            &mut is_post,
            &mut domain_list_refs,
            &mut ip_list_refs,
        )?;
        if !matches!(compiled, Pred::True) {
            terms.push(compiled);
        }
    }
    let pred = if terms.is_empty() {
        Pred::True
    } else {
        fold_nary(terms, true)?
    };
    if pred_depth(&pred) > skimg::v2::MAX_PRED_DEPTH {
        return Err("predicate exceeds SKIMG002 max depth".into());
    }
    Ok(CompiledExpr {
        pred,
        is_post,
        domain_list_refs,
        ip_list_refs,
    })
}

fn normalize_domain_name(input: &str) -> Result<String, String> {
    let name = input.strip_suffix('.').unwrap_or(input);
    if name.is_empty() || name.ends_with('.') || name.chars().any(char::is_whitespace) {
        return Err("invalid domain name".into());
    }
    let ascii = idna::domain_to_ascii_strict(name).map_err(|_| "invalid IDNA domain name")?;
    if ascii.is_empty() || ascii.len() > DOMAIN_NAME_MAX_LEN || ascii.ends_with('.') {
        return Err("invalid domain name length/tail".into());
    }
    Ok(ascii.to_ascii_lowercase())
}

fn expand_members(
    rule_count: usize,
    groups: &HashSet<u32>,
    edges_by_group: &HashMap<u32, Vec<(u32, u32)>>,
    kind: u32,
    target: u32,
    stack: &mut Vec<u32>,
    steps: &mut usize,
    selected: &mut Vec<usize>,
    seen_rules: &mut HashSet<usize>,
) -> Result<(), u32> {
    *steps += 1;
    if *steps > RULE_CONFIG_MAX_EXPANSION {
        return Err(RULE_CONFIG_LIMIT);
    }
    if kind == RULE_CONFIG_KIND_RULE {
        let idx = target as usize;
        if idx >= rule_count {
            return Err(RULE_CONFIG_REFERENCE);
        }
        if seen_rules.insert(idx) {
            selected.push(idx);
        }
        return Ok(());
    }
    if kind != RULE_CONFIG_KIND_GROUP || !groups.contains(&target) {
        return Err(RULE_CONFIG_REFERENCE);
    }
    if stack.contains(&target) {
        return Err(RULE_CONFIG_CYCLE);
    }
    if stack.len() >= RULE_CONFIG_MAX_DEPTH {
        return Err(RULE_CONFIG_LIMIT);
    }
    stack.push(target);
    if let Some(children) = edges_by_group.get(&target) {
        for &(child_kind, child_target) in children {
            expand_members(
                rule_count,
                groups,
                edges_by_group,
                child_kind,
                child_target,
                stack,
                steps,
                selected,
                seen_rules,
            )?;
        }
    }
    stack.pop();
    Ok(())
}

#[derive(Clone)]
struct ParsedSourceRule {
    version: u64,
    uid: u32,
    priority: u32,
    order: u32,
    reason_id: u32,
    action: u8,
    scope_id: Option<u32>,
    pred: Option<Pred>,
    base_is_post: bool,
    name: String,
}

fn to_skimg_scope(s: &CanonicalResourceScope) -> ResourceScope {
    ResourceScope {
        scope_id: s.scope_id,
        mode: s.mode,
        rate_bps: s.rate_bps,
        burst_bytes: s.burst_bytes,
        quota_bytes: s.quota_bytes,
        max_conns: s.max_conns,
        flags: s.flags,
    }
}

/// Compile `CanonicalPolicyConfig` via bounded-RAM external merge-sort into an
/// immutable `0o444` `SKIMG002` file at `output_path` (`<= 20 MiB`).
pub fn compile_canonical_to_skimg2(
    config: &CanonicalPolicyConfig,
    scratch_parent: &Path,
    output_path: &Path,
) -> Result<CompileSummary, CompileFailure> {
    if config.groups.len() > RULE_CONFIG_MAX_GROUPS
        || config.edges.len() > RULE_CONFIG_MAX_EDGES
        || config.bindings.len() > RULE_CONFIG_MAX_BINDINGS
    {
        return Err(CompileFailure::new(
            RULE_CONFIG_LIMIT,
            None,
            "graph exceeds group/edge/binding limit",
        ));
    }

    let mut compiler = Skimg2ExternalCompiler::new(
        scratch_parent,
        0, // generation-independent canonical image; valid across VPP restarts
        config.saved_revision,
        1024 * 1024, // 1 MiB run buffer for external merge sort
    )
    .map_err(|e| CompileFailure::new(RULE_CONFIG_COMPILE, None, format!("compiler init: {e}")))?;

    let default_action_idx = compiler
        .add_action(ActionSpec {
            access: ACCESS_ALLOW,
            ..ActionSpec::default()
        })
        .map_err(|e| CompileFailure::new(RULE_CONFIG_COMPILE, None, format!("default action: {e:?}")))?;
    compiler.default_action_idx = default_action_idx;

    // 1. Validate and register resource scopes (with quota_bytes).
    let mut scope_ids = HashSet::new();
    for s in &config.scopes {
        if s.scope_id == 0 || !scope_ids.insert(s.scope_id) {
            return Err(CompileFailure::new(
                RULE_CONFIG_INVALID,
                None,
                format!("invalid or duplicate scope_id {}", s.scope_id),
            ));
        }
        compiler.add_scope(to_skimg_scope(s)).map_err(|e| {
            CompileFailure::new(
                RULE_CONFIG_INVALID,
                None,
                format!("invalid resource scope {}: {e:?}", s.scope_id),
            )
        })?;
    }

    // 2. Parse, normalize, and stream domain entries (supports >= 10,000 domains).
    let mut domain_count = 0u32;
    let mut dedup: HashSet<(u32, u16, String)> = HashSet::new();
    for (list_idx, list) in config.lists.iter().enumerate() {
        for (entry_idx, raw_entry) in list.entries.iter().enumerate() {
            let (mode, raw_name) = parse_domain_list_entry(list.syntax, raw_entry).map_err(|e| {
                CompileFailure::new(
                    RULE_CONFIG_INVALID,
                    None,
                    format!("list[{list_idx}].entry[{entry_idx}]: {e}"),
                )
            })?;
            let normalized = normalize_domain_name(raw_name).map_err(|e| {
                CompileFailure::new(
                    RULE_CONFIG_INVALID,
                    None,
                    format!("list[{list_idx}].entry[{entry_idx}]: {e}"),
                )
            })?;
            let flags = if mode.raw() == DOMAIN_MATCH_EXACT {
                DOMAIN_FLAG_EXACT
            } else {
                0
            };
            if !dedup.insert((list_idx as u32, flags, normalized.clone())) {
                continue;
            }
            if domain_count as usize >= DOMAIN_MAX_ENTRIES {
                return Err(CompileFailure::new(
                    RULE_CONFIG_LIMIT,
                    None,
                    format!("domain entries exceed limit {DOMAIN_MAX_ENTRIES}"),
                ));
            }
            compiler
                .add_domain(
                    &normalized,
                    DomainEntrySpec {
                        flags,
                        service_id: 0,
                        set_ids: vec![list_idx as u32],
                    },
                )
                .map_err(|e| {
                    CompileFailure::new(
                        RULE_CONFIG_INVALID,
                        None,
                        format!("list[{list_idx}].entry[{entry_idx}]: {e}"),
                    )
                })?;
            domain_count += 1;
        }
    }

    // 2b. Validate and stream independent IP lists into SKIMG2 SEC_IP4 / SEC_IP6.
    if config.ip_lists.len() > IP_MAX_LISTS {
        return Err(CompileFailure::new(
            RULE_CONFIG_LIMIT,
            None,
            format!("ip_lists exceed limit {IP_MAX_LISTS}"),
        ));
    }
    let mut ip_count = 0usize;
    let mut ip_dedup: HashSet<(u32, CanonicalCidr)> = HashSet::new();
    for (list_idx, list) in config.ip_lists.iter().enumerate() {
        for (entry_idx, raw_cidr) in list.entries.iter().enumerate() {
            let cidr = (*raw_cidr).normalized().map_err(|e| {
                CompileFailure::new(
                    RULE_CONFIG_INVALID,
                    None,
                    format!("ip_list[{list_idx}].entry[{entry_idx}]: {e}"),
                )
            })?;
            if !ip_dedup.insert((list_idx as u32, cidr)) {
                continue;
            }
            if ip_count >= IP_MAX_ENTRIES {
                return Err(CompileFailure::new(
                    RULE_CONFIG_LIMIT,
                    None,
                    format!("ip list entries exceed limit {IP_MAX_ENTRIES}"),
                ));
            }
            let entry_spec = IpEntrySpec {
                flags: 0,
                geo_or_tag: 0,
                set_ids: vec![list_idx as u32],
            };
            match cidr {
                CanonicalCidr::V4 { addr, prefix } => {
                    compiler
                        .add_ipv4(addr, prefix, entry_spec)
                        .map_err(|e| {
                            CompileFailure::new(
                                RULE_CONFIG_INVALID,
                                None,
                                format!("ip_list[{list_idx}].entry[{entry_idx}]: {e}"),
                            )
                        })?;
                }
                CanonicalCidr::V6 { addr, prefix } => {
                    compiler
                        .add_ipv6(addr, prefix, entry_spec)
                        .map_err(|e| {
                            CompileFailure::new(
                                RULE_CONFIG_INVALID,
                                None,
                                format!("ip_list[{list_idx}].entry[{entry_idx}]: {e}"),
                            )
                        })?;
                }
            }
            ip_count += 1;
        }
    }

    // 3. Compile structured CanonicalRule specs directly into SKIMG2 Pred AST.
    let mut parsed_rules: Vec<ParsedSourceRule> = Vec::with_capacity(config.rules.len());
    for (idx, r) in config.rules.iter().enumerate() {
        r.spec.validate().map_err(|e| {
            CompileFailure::new(RULE_CONFIG_INVALID, Some(idx), format!("rule[{idx}]: {e}"))
        })?;
        if let Some(proto) = r.spec.protocol {
            if u32::from(proto) != PROTOCOL_TCP && u32::from(proto) != PROTOCOL_UDP {
                return Err(CompileFailure::new(
                    RULE_CONFIG_UNSUPPORTED,
                    Some(idx),
                    format!("rule[{idx}]: unsupported protocol {proto}"),
                ));
            }
        }
        let compiled = compile_rule_spec_pred(&r.spec).map_err(|e| {
            CompileFailure::new(RULE_CONFIG_COMPILE, Some(idx), format!("rule[{idx}]: {e}"))
        })?;
        for &list_ref in &compiled.domain_list_refs {
            if list_ref as usize >= config.lists.len() {
                return Err(CompileFailure::new(
                    RULE_CONFIG_REFERENCE,
                    Some(idx),
                    format!(
                        "rule[{idx}]: references domain list {list_ref} out of {}",
                        config.lists.len()
                    ),
                ));
            }
        }
        for &ip_ref in &compiled.ip_list_refs {
            if ip_ref as usize >= config.ip_lists.len() {
                return Err(CompileFailure::new(
                    RULE_CONFIG_REFERENCE,
                    Some(idx),
                    format!(
                        "rule[{idx}]: references ip list {ip_ref} out of {}",
                        config.ip_lists.len()
                    ),
                ));
            }
        }
        if let Some(sid) = r.scope_id {
            if !scope_ids.contains(&sid) {
                return Err(CompileFailure::new(
                    RULE_CONFIG_REFERENCE,
                    Some(idx),
                    format!("rule[{idx}]: references unknown scope_id {sid}"),
                ));
            }
        }
        let access = match r.spec.action {
            CanonicalRuleAction::Allow => ACCESS_ALLOW,
            CanonicalRuleAction::Drop => ACCESS_DROP,
            CanonicalRuleAction::Reject => ACCESS_REJECT,
        };
        let pred = if matches!(compiled.pred, Pred::True) {
            None
        } else {
            Some(compiled.pred)
        };
        parsed_rules.push(ParsedSourceRule {
            version: r.version,
            uid: r.spec.uid,
            priority: r.spec.priority,
            order: r.spec.order,
            reason_id: r.spec.reason_id,
            action: access,
            scope_id: r.scope_id,
            pred,
            base_is_post: compiled.is_post,
            name: r.name.clone(),
        });
    }

    // 4. Validate group DAG & explicit bindings (ENFORCE / OBSERVE->SHADOW).
    let mut group_set = HashSet::new();
    for &gid in &config.groups {
        if gid == 0 {
            return Err(CompileFailure::new(
                RULE_CONFIG_INVALID,
                None,
                "group id 0 is invalid",
            ));
        }
        if !group_set.insert(gid) {
            return Err(CompileFailure::new(
                RULE_CONFIG_CONFLICT,
                None,
                format!("duplicate group id {gid}"),
            ));
        }
    }
    let mut edges_by_group: HashMap<u32, Vec<(u32, u32)>> = HashMap::new();
    for &[gid, kind, target] in &config.edges {
        if !group_set.contains(&gid) {
            return Err(CompileFailure::new(
                RULE_CONFIG_REFERENCE,
                None,
                format!("edge references unknown group {gid}"),
            ));
        }
        edges_by_group.entry(gid).or_default().push((kind, target));
    }
    for &gid in &config.groups {
        let mut stack = Vec::new();
        let mut steps = 0usize;
        let mut selected = Vec::new();
        let mut seen = HashSet::new();
        expand_members(
            parsed_rules.len(),
            &group_set,
            &edges_by_group,
            RULE_CONFIG_KIND_GROUP,
            gid,
            &mut stack,
            &mut steps,
            &mut selected,
            &mut seen,
        )
        .map_err(|code| CompileFailure::new(code, None, format!("invalid group DAG at {gid}")))?;
    }

    let mut subject_rule_modes: BTreeMap<(SubjectKey, usize), u8> = BTreeMap::new();
    let mut rule_explicitly_bound = vec![false; parsed_rules.len()];
    let mut seen_binding_ids = HashSet::new();

    for &[bid, buid, bkind, btarget, bmode] in &config.bindings {
        if bid == 0 || (bmode != RULE_CONFIG_MODE_ENFORCE && bmode != RULE_CONFIG_MODE_OBSERVE) {
            return Err(CompileFailure::new(
                RULE_CONFIG_INVALID,
                None,
                format!("invalid binding id/mode ({bid}, {bmode})"),
            ));
        }
        if !seen_binding_ids.insert(bid) {
            return Err(CompileFailure::new(
                RULE_CONFIG_CONFLICT,
                None,
                format!("duplicate binding id {bid}"),
            ));
        }
        let mut stack = Vec::new();
        let mut steps = 0usize;
        let mut selected = Vec::new();
        let mut seen = HashSet::new();
        expand_members(
            parsed_rules.len(),
            &group_set,
            &edges_by_group,
            bkind,
            btarget,
            &mut stack,
            &mut steps,
            &mut selected,
            &mut seen,
        )
        .map_err(|code| CompileFailure::new(code, None, format!("invalid binding {bid}")))?;

        let subject = if buid == UID_ANY {
            SubjectKey {
                kind: SUBJECT_ANY,
                id: 0,
            }
        } else {
            SubjectKey {
                kind: SUBJECT_UID,
                id: u64::from(buid),
            }
        };
        let sk_mode = if bmode == RULE_CONFIG_MODE_OBSERVE {
            MODE_SHADOW
        } else {
            MODE_ENFORCE
        };

        for ridx in selected {
            rule_explicitly_bound[ridx] = true;
            if sk_mode == MODE_SHADOW && buid != UID_ANY && parsed_rules[ridx].uid == buid {
                return Err(CompileFailure::new(
                    RULE_CONFIG_MODE_CONFLICT,
                    Some(ridx),
                    format!(
                        "rule[{ridx}] has both direct ENFORCE and OBSERVE binding for uid {buid}"
                    ),
                ));
            }
            if let Some(&prev_mode) = subject_rule_modes.get(&(subject, ridx)) {
                if prev_mode != sk_mode {
                    return Err(CompileFailure::new(
                        RULE_CONFIG_MODE_CONFLICT,
                        Some(ridx),
                        format!("rule[{ridx}] bound in conflicting modes on {subject:?}"),
                    ));
                }
            } else {
                subject_rule_modes.insert((subject, ridx), sk_mode);
            }
        }
    }

    for (ridx, r) in parsed_rules.iter().enumerate() {
        if r.uid != UID_ANY {
            let subject = SubjectKey {
                kind: SUBJECT_UID,
                id: u64::from(r.uid),
            };
            if let Some(&prev_mode) = subject_rule_modes.get(&(subject, ridx)) {
                if prev_mode != MODE_ENFORCE {
                    return Err(CompileFailure::new(
                        RULE_CONFIG_MODE_CONFLICT,
                        Some(ridx),
                        format!("rule[{ridx}] mode conflict with direct uid {}", r.uid),
                    ));
                }
            } else {
                subject_rule_modes.insert((subject, ridx), MODE_ENFORCE);
            }
        } else if !rule_explicitly_bound[ridx] {
            let subject = SubjectKey {
                kind: SUBJECT_ANY,
                id: 0,
            };
            subject_rule_modes
                .entry((subject, ridx))
                .or_insert(MODE_ENFORCE);
        }
    }

    // 5. Merge general rules + first-class network_gates into a single total order.
    struct EmittedRule {
        sort_key: (u32, u32, u64, u8),
        rule_id: u64,
        reason_id: u32,
        mode: u8,
        action: u8,
        scope_id: Option<u32>,
        pred: Option<Pred>,
        base_is_post: bool,
        name: String,
        subjects: BTreeSet<SubjectKey>,
    }

    let mut emitted_map: BTreeMap<(u8, usize, u8), EmittedRule> = BTreeMap::new();
    for (&(subject, ridx), &mode) in &subject_rule_modes {
        let r = &parsed_rules[ridx];
        emitted_map
            .entry((0, ridx, mode))
            .or_insert_with(|| EmittedRule {
                sort_key: (r.priority, r.order, r.version, mode),
                rule_id: r.version,
                reason_id: r.reason_id,
                mode,
                action: r.action,
                scope_id: r.scope_id,
                pred: r.pred.clone(),
                base_is_post: r.base_is_post,
                name: r.name.clone(),
                subjects: BTreeSet::new(),
            })
            .subjects
            .insert(subject);
    }

    for (gidx, gate) in config.network_gates.iter().enumerate() {
        if !gate.blocked {
            continue;
        }
        let mut subjects = BTreeSet::new();
        subjects.insert(SubjectKey {
            kind: SUBJECT_UID,
            id: u64::from(gate.uid),
        });
        emitted_map.insert(
            (1, gidx, MODE_ENFORCE),
            EmittedRule {
                sort_key: (0, 0, gate.version, MODE_ENFORCE),
                rule_id: gate.version,
                reason_id: 1,
                mode: MODE_ENFORCE,
                action: ACCESS_DROP,
                scope_id: None,
                pred: Some(Pred::NetworkCtx(gate.network_context)),
                base_is_post: false,
                name: gate.name.clone(),
                subjects,
            },
        );
    }

    let mut emitted: Vec<EmittedRule> = emitted_map.into_values().collect();
    emitted.sort_by_key(|e| e.sort_key);

    // Deduplicate ActionSpec table by (access, scope_id).
    let mut action_cache: HashMap<(u8, u32), u32> = HashMap::new();
    action_cache.insert((ACCESS_ALLOW, 0), default_action_idx);

    let mut subject_saw_post: BTreeSet<SubjectKey> = BTreeSet::new();
    let mut any_saw_post = false;
    let rule_count = emitted.len() as u32;

    for (rank_idx, e) in emitted.into_iter().enumerate() {
        // Monotonic POS_POST closure across intersecting subjects:
        // packets carry both SUBJECT_ANY and SUBJECT_UID(uid), so ANY->UID,
        // UID->UID, ANY->ANY, and UID->ANY all intersect and must promote
        // lower-priority rules to POS_POST once an intersecting higher-priority
        // rule requires POST evaluation.
        let binds_any = e.subjects.iter().any(|s| s.kind == SUBJECT_ANY);
        let mut is_post = e.base_is_post
            || any_saw_post
            || (binds_any && !subject_saw_post.is_empty());
        if !is_post {
            for &s in &e.subjects {
                if subject_saw_post.contains(&s) {
                    is_post = true;
                    break;
                }
            }
        }
        if is_post {
            for &s in &e.subjects {
                if s.kind == SUBJECT_ANY {
                    any_saw_post = true;
                }
                subject_saw_post.insert(s);
            }
        }
        let position = if is_post { POS_POST } else { POS_PRE };
        let winner_rank = (rank_idx as u32).saturating_add(1);
        let sid = e.scope_id.unwrap_or(0);
        let action_idx = match action_cache.get(&(e.action, sid)) {
            Some(&idx) => idx,
            None => {
                let idx = compiler
                    .add_action(ActionSpec {
                        access: e.action,
                        scope_id: sid,
                        ..ActionSpec::default()
                    })
                    .map_err(|err| {
                        CompileFailure::new(
                            RULE_CONFIG_COMPILE,
                            None,
                            format!("add_action failed: {err:?}"),
                        )
                    })?;
                action_cache.insert((e.action, sid), idx);
                idx
            }
        };
        compiler
            .add_rule(RuleSpec {
                rule_id: e.rule_id,
                winner_rank,
                action_idx,
                position,
                mode: e.mode,
                reason_id: e.reason_id,
                flags: 0,
                name: e.name,
                subjects: e.subjects.into_iter().collect(),
                pred: e.pred,
            })
            .map_err(|err| {
                CompileFailure::new(
                    RULE_CONFIG_COMPILE,
                    None,
                    format!("add_rule failed: {err:?}"),
                )
            })?;
    }

    let image_bytes = compiler.finish_to_path(output_path).map_err(|io_err| {
        let is_oversized = io_err
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<skimg::Error>())
            .is_some_and(|e| matches!(e, skimg::Error::Oversized));
        CompileFailure::new(
            if is_oversized {
                RULE_CONFIG_LIMIT
            } else {
                RULE_CONFIG_COMPILE
            },
            None,
            format!("SKIMG002 finish failed: {io_err}"),
        )
    })?;

    Ok(CompileSummary {
        image_bytes,
        rule_count,
        domain_count,
        scope_count: config.scopes.len() as u32,
    })
}
