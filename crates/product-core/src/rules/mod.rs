//! Adapt transient protocol rules to the native configuration layout.
use crate::rule_config::*;
use sakamoto_control_ipc::{DirectRuleBinary, DirectRuleFields, DomainMatchMode};

pub(crate) trait DirectRuleInput: Sized {
    fn from_binary(binary: DirectRuleBinary) -> Self;
    fn parse(line: &str) -> Result<Self, &'static str>;
}

impl DirectRuleInput for DirectRule {
    /// Convert a validated/parsed binary rule from `sakamoto-control-ipc` into the C FFI struct.
    fn from_binary(binary: DirectRuleBinary) -> Self {
        Self {
            version: binary.version,
            base_version: binary.base_version,
            uid: binary.uid,
            network_context: binary.network_context,
            ifindex: binary.ifindex,
            priority: binary.priority,
            order: binary.order,
            family: binary.family.raw(),
            protocol: binary.protocol,
            direction: binary.direction,
            action: binary.action,
            source_prefix: binary.src.prefix,
            destination_prefix: binary.dst.prefix,
            source_port_first: binary.sport_first,
            source_port_last: binary.sport_last,
            destination_port_first: binary.dport_first,
            destination_port_last: binary.dport_last,
            reserved: 0,
            source_address: binary.src.address,
            destination_address: binary.dst.address,
            expression_length: binary.expression_length,
            expression: binary.expression,
        }
    }

    /// A transient request text, not a Rust-owned saved configuration.
    fn parse(line: &str) -> Result<Self, &'static str> {
        let fields = DirectRuleFields::parse_raw(line)?;
        let binary = fields.to_binary()?;
        Ok(Self::from_binary(binary))
    }
}

pub trait RuleConfigInput {
    fn push_line(&mut self, line: &str) -> Result<(), &'static str>;
}

impl RuleConfigInput for RuleConfigRequest {
    /// Append one transient diagnostic input line; VPP validates graph semantics.
    fn push_line(&mut self, line: &str) -> Result<(), &'static str> {
        let f: Vec<_> = line.split_whitespace().collect();
        if f.is_empty() {
            return Ok(());
        }
        let n = |i: usize| {
            f[i].parse::<u32>()
                .map_err(|_| "invalid unsigned graph field")
        };
        match f[0] {
            "lists" => {
                if f.len() != 2 || self.domains.list_count != 0 {
                    return Err("invalid list declaration");
                }
                let count = n(1)?;
                if count as usize > DOMAIN_MAX_LISTS {
                    return Err("too many domain lists");
                }
                self.domains.list_count = count;
            }
            "domain" => {
                if f.len() != 4 || self.domains.entry_count as usize >= DOMAIN_MAX_ENTRIES {
                    return Err("invalid domain fields/count");
                }
                let list = n(1)?;
                let mode = DomainMatchMode::parse_keyword(f[2])
                    .ok_or("invalid domain mode")?
                    .raw();
                let name = f[3].as_bytes();
                if list >= self.domains.list_count
                    || name.is_empty()
                    || name.len() > DOMAIN_NAME_BYTES - 2
                    || !name.is_ascii()
                {
                    return Err("invalid domain list/name; use ASCII A-labels");
                }
                let mut entry = DomainEntry {
                    list,
                    mode,
                    length: name.len() as u32,
                    ..Default::default()
                };
                entry.name[..name.len()].copy_from_slice(name);
                self.domains.entries[self.domains.entry_count as usize] = entry;
                self.domains.entry_count += 1;
            }
            "group" => {
                if f.len() != 2 || self.graph.group_count as usize == RULE_CONFIG_MAX_GROUPS {
                    return Err("invalid group count/fields");
                }
                self.graph.groups[self.graph.group_count as usize] = n(1)?;
                self.graph.group_count += 1;
            }
            "edge" => {
                if f.len() != 4 || self.graph.edge_count as usize == RULE_CONFIG_MAX_EDGES {
                    return Err("invalid edge count/fields");
                }
                self.graph.edges[self.graph.edge_count as usize] = GroupEdge {
                    group: n(1)?,
                    kind: n(2)?,
                    target: n(3)?,
                };
                self.graph.edge_count += 1;
            }
            "bind" => {
                if f.len() != 6 || self.graph.binding_count as usize == RULE_CONFIG_MAX_BINDINGS {
                    return Err("invalid binding count/fields");
                }
                self.graph.bindings[self.graph.binding_count as usize] = RuleBinding {
                    id: n(1)?,
                    uid: n(2)?,
                    kind: n(3)?,
                    target: n(4)?,
                    mode: n(5)?,
                };
                self.graph.binding_count += 1;
            }
            _ => {
                if self.count as usize == MAX_CONFIG_RULES {
                    return Err("too many source rules");
                }
                self.rules[self.count as usize] = DirectRule::parse(line)?;
                self.count += 1;
            }
        }
        Ok(())
    }
}
