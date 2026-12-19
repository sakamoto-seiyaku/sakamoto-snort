// SPDX-License-Identifier: AGPL-3.0-only
//! Canonical Rust-owned persistent policy model (`ADR-0011`).

use crate::rule_config::{
    DnsConfig, DnsEndpoint, DnsException, DnsRoute, DNS_MAX_ENDPOINTS, DNS_MAX_EXCEPTIONS,
    DNS_MAX_ROUTES, DOMAIN_NAME_BYTES,
};
use sakamoto_control_ipc::{
    format_hex_expression, parse_dns_config_spec, validate_metadata_field, DirectRuleFields,
    DnsConfigSpec, DnsEndpointSpec, DnsEndpointState, DnsExceptionSpec, DnsRouteSpec, DnsTransport,
    DomainList, DomainListSyntax, DomainMatchMode, IpCidr, IpFamily, IpList, NetworkContext,
    RuleDocument, RuleEntry, ScopeEntry, ACTION_ALLOW, ACTION_DROP, CONFIG_FORMAT_V1,
    DIRECTION_ANY, DNS_DEFAULT_PORT, DOMAIN_MAX_ENTRIES, DOMAIN_MAX_LISTS, IFINDEX_ANY,
    NETWORK_ANY, PROTOCOL_ANY, PROTOCOL_TCP, PROTOCOL_UDP, RULE_CONFIG_CONFLICT,
    RULE_CONFIG_EXHAUSTED, RULE_CONFIG_INVALID, RULE_CONFIG_KIND_RULE, RULE_CONFIG_MAX_BINDINGS,
    RULE_CONFIG_MAX_EDGES, RULE_CONFIG_MAX_GROUPS, RULE_CONFIG_MAX_RULES, RULE_CONFIG_MAX_SCOPES,
    RULE_CONFIG_OK, RULE_EXPRESSION_MAX_BYTES, UID_ANY,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const CANONICAL_POLICY_SCHEMA: u32 = 3;
pub const IP_MAX_LISTS: usize = DOMAIN_MAX_LISTS;
pub const IP_MAX_ENTRIES: usize = DOMAIN_MAX_ENTRIES;
pub const MAX_EXPR_DEPTH: usize = 16;

pub const RPN_OP_AND: u8 = 1;
pub const RPN_OP_OR: u8 = 2;
pub const RPN_OP_NOT: u8 = 3;
pub const RPN_OP_FAMILY: u8 = 4;
pub const RPN_OP_PROTOCOL: u8 = 5;
pub const RPN_OP_DIRECTION: u8 = 6;
pub const RPN_OP_NETWORK: u8 = 7;
pub const RPN_OP_INTERFACE: u8 = 8;
pub const RPN_OP_SRC_CIDR: u8 = 9;
pub const RPN_OP_DST_CIDR: u8 = 10;
pub const RPN_OP_SRC_PORT: u8 = 11;
pub const RPN_OP_DST_PORT: u8 = 12;
pub const RPN_OP_CT_STATE: u8 = 13;
pub const RPN_OP_FLOW_DIRECTION: u8 = 14;
pub const RPN_OP_APP_PROTOCOL: u8 = 15;
pub const RPN_OP_SNI_ABSENT: u8 = 16;
pub const RPN_OP_DOMAIN_LIST: u8 = 17;
pub const RPN_OP_DOMAIN_LIST_U16: u8 = 18;

fn default_reason_id() -> u32 {
    1
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalResourceScope {
    pub scope_id: u32,
    pub mode: u8,
    pub rate_bps: u64,
    pub burst_bytes: u64,
    #[serde(default)]
    pub quota_bytes: u64,
    pub max_conns: u32,
    #[serde(default)]
    pub flags: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanonicalRuleAction {
    Allow,
    Drop,
    Reject,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "family", rename_all = "snake_case")]
pub enum CanonicalCidr {
    V4 { addr: Ipv4Addr, prefix: u8 },
    V6 { addr: Ipv6Addr, prefix: u8 },
}

impl CanonicalCidr {
    pub fn normalized(self) -> Result<Self, String> {
        match self {
            Self::V4 { addr, prefix } => {
                if prefix > 32 {
                    return Err(format!("invalid IPv4 prefix length {prefix}"));
                }
                let mask = if prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix)
                };
                Ok(Self::V4 {
                    addr: Ipv4Addr::from(u32::from(addr) & mask),
                    prefix,
                })
            }
            Self::V6 { addr, prefix } => {
                if prefix > 128 {
                    return Err(format!("invalid IPv6 prefix length {prefix}"));
                }
                let mask = if prefix == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix)
                };
                Ok(Self::V6 {
                    addr: Ipv6Addr::from(u128::from(addr) & mask),
                    prefix,
                })
            }
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        let norm = (*self).normalized()?;
        if norm != *self {
            return Err("CIDR has non-zero host bits".into());
        }
        Ok(())
    }

    pub const fn family(&self) -> u8 {
        match self {
            Self::V4 { .. } => 4,
            Self::V6 { .. } => 6,
        }
    }

    pub fn format_cidr(&self) -> String {
        match self {
            Self::V4 { addr, prefix } => format!("{addr}/{prefix}"),
            Self::V6 { addr, prefix } => format!("{addr}/{prefix}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalPortRange {
    pub first: u16,
    pub last: u16,
}

impl CanonicalPortRange {
    pub fn validate(&self) -> Result<(), String> {
        if self.first > self.last {
            return Err(format!("invalid port range {}..={}", self.first, self.last));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum CanonicalPredExpr {
    True,
    And { items: Vec<CanonicalPredExpr> },
    Or { items: Vec<CanonicalPredExpr> },
    Not { item: Box<CanonicalPredExpr> },
    Family { family: u8 },
    Protocol { protocol: u8 },
    Direction { direction: u8 },
    NetworkContext { id: u32 },
    Ifindex { id: u32 },
    SrcCidr { cidr: CanonicalCidr },
    DstCidr { cidr: CanonicalCidr },
    SrcPort { range: CanonicalPortRange },
    DstPort { range: CanonicalPortRange },
    CtState { state: u8 },
    FlowDirection { direction: u8 },
    AppProtocol { catalog_id: u16 },
    SniAbsent,
    DomainList { id: u32 },
    SrcIpList { id: u32 },
    DstIpList { id: u32 },
}

impl CanonicalPredExpr {
    pub fn decode_rpn(bytes: &[u8]) -> Result<Self, String> {
        if bytes.is_empty() {
            return Ok(Self::True);
        }
        let mut stack: Vec<(Self, usize)> = Vec::new();
        let mut at = 0usize;
        while at < bytes.len() {
            let op = bytes[at];
            at += 1;
            match op {
                RPN_OP_AND | RPN_OP_OR => {
                    let (right, rd) = stack.pop().ok_or("expression stack underflow")?;
                    let (left, ld) = stack.pop().ok_or("expression stack underflow")?;
                    let mut items = Vec::new();
                    let mut max_child_depth = 0usize;
                    let is_and = op == RPN_OP_AND;
                    match (is_and, left) {
                        (true, Self::And { items: litems })
                        | (false, Self::Or { items: litems }) => {
                            max_child_depth = max_child_depth.max(ld.saturating_sub(1));
                            items.extend(litems);
                        }
                        (_, other) => {
                            max_child_depth = max_child_depth.max(ld);
                            items.push(other);
                        }
                    }
                    match (is_and, right) {
                        (true, Self::And { items: ritems })
                        | (false, Self::Or { items: ritems }) => {
                            max_child_depth = max_child_depth.max(rd.saturating_sub(1));
                            items.extend(ritems);
                        }
                        (_, other) => {
                            max_child_depth = max_child_depth.max(rd);
                            items.push(other);
                        }
                    }
                    let depth = max_child_depth + 1;
                    if depth > MAX_EXPR_DEPTH {
                        return Err("expression exceeds max nesting depth".into());
                    }
                    let node = if is_and {
                        Self::And { items }
                    } else {
                        Self::Or { items }
                    };
                    stack.push((node, depth));
                }
                RPN_OP_NOT => {
                    let (child, cd) = stack.pop().ok_or("expression stack underflow")?;
                    let depth = cd + 1;
                    if depth > MAX_EXPR_DEPTH {
                        return Err("expression exceeds max nesting depth".into());
                    }
                    stack.push((
                        Self::Not {
                            item: Box::new(child),
                        },
                        depth,
                    ));
                }
                RPN_OP_FAMILY => {
                    if at >= bytes.len() {
                        return Err("truncated FAMILY operand".into());
                    }
                    let family = bytes[at];
                    at += 1;
                    if family != 4 && family != 6 {
                        return Err("invalid FAMILY operand".into());
                    }
                    stack.push((Self::Family { family }, 1));
                }
                RPN_OP_PROTOCOL => {
                    if at >= bytes.len() {
                        return Err("truncated PROTOCOL operand".into());
                    }
                    let protocol = bytes[at];
                    at += 1;
                    if protocol != PROTOCOL_TCP as u8 && protocol != PROTOCOL_UDP as u8 {
                        return Err("unsupported PROTOCOL operand".into());
                    }
                    stack.push((Self::Protocol { protocol }, 1));
                }
                RPN_OP_DIRECTION => {
                    if at >= bytes.len() {
                        return Err("truncated DIRECTION operand".into());
                    }
                    let direction = bytes[at];
                    at += 1;
                    if direction != 1 && direction != 3 {
                        return Err("invalid DIRECTION operand".into());
                    }
                    stack.push((Self::Direction { direction }, 1));
                }
                RPN_OP_NETWORK | RPN_OP_INTERFACE => {
                    if at + 4 > bytes.len() {
                        return Err("truncated u32 operand".into());
                    }
                    let id = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
                    at += 4;
                    let node = if op == RPN_OP_NETWORK {
                        Self::NetworkContext { id }
                    } else {
                        Self::Ifindex { id }
                    };
                    stack.push((node, 1));
                }
                RPN_OP_SRC_CIDR | RPN_OP_DST_CIDR => {
                    if at + 18 > bytes.len() {
                        return Err("truncated CIDR operand".into());
                    }
                    let family = bytes[at];
                    let prefix = bytes[at + 1];
                    let addr = &bytes[at + 2..at + 18];
                    at += 18;
                    let cidr = match family {
                        4 => {
                            if prefix > 32 || addr[4..].iter().any(|&b| b != 0) {
                                return Err("invalid IPv4 CIDR operand".into());
                            }
                            let ip: [u8; 4] = addr[..4].try_into().unwrap();
                            CanonicalCidr::V4 {
                                addr: Ipv4Addr::from(ip),
                                prefix,
                            }
                            .normalized()?
                        }
                        6 => {
                            if prefix > 128 {
                                return Err("invalid IPv6 CIDR operand".into());
                            }
                            let ip: [u8; 16] = addr.try_into().unwrap();
                            CanonicalCidr::V6 {
                                addr: Ipv6Addr::from(ip),
                                prefix,
                            }
                            .normalized()?
                        }
                        _ => return Err("invalid CIDR family operand".into()),
                    };
                    let node = if op == RPN_OP_SRC_CIDR {
                        Self::SrcCidr { cidr }
                    } else {
                        Self::DstCidr { cidr }
                    };
                    stack.push((node, 1));
                }
                RPN_OP_SRC_PORT | RPN_OP_DST_PORT => {
                    if at + 4 > bytes.len() {
                        return Err("truncated port range operand".into());
                    }
                    let first = u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap());
                    let last = u16::from_le_bytes(bytes[at + 2..at + 4].try_into().unwrap());
                    at += 4;
                    let range = CanonicalPortRange { first, last };
                    range.validate()?;
                    let node = if op == RPN_OP_SRC_PORT {
                        Self::SrcPort { range }
                    } else {
                        Self::DstPort { range }
                    };
                    stack.push((node, 1));
                }
                RPN_OP_CT_STATE => {
                    if at >= bytes.len() {
                        return Err("truncated CT_STATE operand".into());
                    }
                    let state = bytes[at];
                    at += 1;
                    if !(1..=3).contains(&state) {
                        return Err("invalid CT_STATE operand".into());
                    }
                    stack.push((Self::CtState { state }, 1));
                }
                RPN_OP_FLOW_DIRECTION => {
                    if at >= bytes.len() {
                        return Err("truncated FLOW_DIRECTION operand".into());
                    }
                    let direction = bytes[at];
                    at += 1;
                    if direction != 1 && direction != 2 {
                        return Err("invalid FLOW_DIRECTION operand".into());
                    }
                    stack.push((Self::FlowDirection { direction }, 1));
                }
                RPN_OP_APP_PROTOCOL => {
                    if at + 4 > bytes.len() {
                        return Err("truncated APP_PROTOCOL operand".into());
                    }
                    let id = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
                    at += 4;
                    if !(1001..=1020).contains(&id) {
                        return Err("unknown application protocol catalog id".into());
                    }
                    stack.push((
                        Self::AppProtocol {
                            catalog_id: id as u16,
                        },
                        1,
                    ));
                }
                RPN_OP_SNI_ABSENT => {
                    if at >= bytes.len() {
                        return Err("truncated SNI_ABSENT operand".into());
                    }
                    let flag = bytes[at];
                    at += 1;
                    if flag != 0 {
                        return Err("invalid SNI_ABSENT operand".into());
                    }
                    stack.push((Self::SniAbsent, 1));
                }
                RPN_OP_DOMAIN_LIST => {
                    if at >= bytes.len() {
                        return Err("truncated DOMAIN_LIST operand".into());
                    }
                    let id = u32::from(bytes[at]);
                    at += 1;
                    stack.push((Self::DomainList { id }, 1));
                }
                RPN_OP_DOMAIN_LIST_U16 => {
                    if at + 2 > bytes.len() {
                        return Err("truncated DOMAIN_LIST_U16 operand".into());
                    }
                    let id = u32::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]));
                    at += 2;
                    stack.push((Self::DomainList { id }, 1));
                }
                _ => return Err(format!("unknown expression opcode 0x{op:02x}")),
            }
        }
        if stack.len() != 1 {
            return Err("expression did not reduce to a single boolean predicate".into());
        }
        Ok(stack.pop().unwrap().0)
    }

    pub fn encode_rpn(&self, out: &mut Vec<u8>) -> Result<(), &'static str> {
        self.encode_rpn_inner(out, 1, false)
    }

    fn encode_rpn_inner(
        &self,
        out: &mut Vec<u8>,
        depth: usize,
        nested: bool,
    ) -> Result<(), &'static str> {
        if depth > MAX_EXPR_DEPTH {
            return Err("expression exceeds max nesting depth");
        }
        match self {
            Self::True => {
                if nested {
                    Err("nested True has no RPN opcode")
                } else {
                    Ok(())
                }
            }
            Self::And { items } | Self::Or { items } => {
                if items.is_empty() {
                    return Err("empty boolean combinator");
                }
                let op = if matches!(self, Self::And { .. }) {
                    RPN_OP_AND
                } else {
                    RPN_OP_OR
                };
                items[0].encode_rpn_inner(out, depth + 1, true)?;
                for item in &items[1..] {
                    item.encode_rpn_inner(out, depth + 1, true)?;
                    out.push(op);
                }
                Ok(())
            }
            Self::Not { item } => {
                item.encode_rpn_inner(out, depth + 1, true)?;
                out.push(RPN_OP_NOT);
                Ok(())
            }
            Self::Family { family } => {
                out.push(RPN_OP_FAMILY);
                out.push(*family);
                Ok(())
            }
            Self::Protocol { protocol } => {
                out.push(RPN_OP_PROTOCOL);
                out.push(*protocol);
                Ok(())
            }
            Self::Direction { direction } => {
                out.push(RPN_OP_DIRECTION);
                out.push(*direction);
                Ok(())
            }
            Self::NetworkContext { id } => {
                out.push(RPN_OP_NETWORK);
                out.extend_from_slice(&id.to_le_bytes());
                Ok(())
            }
            Self::Ifindex { id } => {
                out.push(RPN_OP_INTERFACE);
                out.extend_from_slice(&id.to_le_bytes());
                Ok(())
            }
            Self::SrcCidr { cidr } | Self::DstCidr { cidr } => {
                out.push(if matches!(self, Self::SrcCidr { .. }) {
                    RPN_OP_SRC_CIDR
                } else {
                    RPN_OP_DST_CIDR
                });
                match cidr {
                    CanonicalCidr::V4 { addr, prefix } => {
                        out.push(4);
                        out.push(*prefix);
                        out.extend_from_slice(&addr.octets());
                        out.extend_from_slice(&[0u8; 12]);
                    }
                    CanonicalCidr::V6 { addr, prefix } => {
                        out.push(6);
                        out.push(*prefix);
                        out.extend_from_slice(&addr.octets());
                    }
                }
                Ok(())
            }
            Self::SrcPort { range } | Self::DstPort { range } => {
                out.push(if matches!(self, Self::SrcPort { .. }) {
                    RPN_OP_SRC_PORT
                } else {
                    RPN_OP_DST_PORT
                });
                out.extend_from_slice(&range.first.to_le_bytes());
                out.extend_from_slice(&range.last.to_le_bytes());
                Ok(())
            }
            Self::CtState { state } => {
                out.push(RPN_OP_CT_STATE);
                out.push(*state);
                Ok(())
            }
            Self::FlowDirection { direction } => {
                out.push(RPN_OP_FLOW_DIRECTION);
                out.push(*direction);
                Ok(())
            }
            Self::AppProtocol { catalog_id } => {
                out.push(RPN_OP_APP_PROTOCOL);
                out.extend_from_slice(&u32::from(*catalog_id).to_le_bytes());
                Ok(())
            }
            Self::SniAbsent => {
                out.push(RPN_OP_SNI_ABSENT);
                out.push(0);
                Ok(())
            }
            Self::DomainList { id } => {
                if *id <= u32::from(u8::MAX) {
                    out.push(RPN_OP_DOMAIN_LIST);
                    out.push(*id as u8);
                } else if (*id as usize) < DOMAIN_MAX_LISTS {
                    out.push(RPN_OP_DOMAIN_LIST_U16);
                    out.extend_from_slice(&(*id as u16).to_le_bytes());
                } else {
                    return Err("domain list index out of range");
                }
                Ok(())
            }
            Self::SrcIpList { .. } | Self::DstIpList { .. } => {
                Err("IP list expressions have no legacy RPN encoding")
            }
        }
    }

    pub fn validate(&self, depth: usize) -> Result<(), String> {
        if depth > MAX_EXPR_DEPTH {
            return Err("predicate expression exceeds max nesting depth".into());
        }
        match self {
            Self::True | Self::SniAbsent => Ok(()),
            Self::And { items } | Self::Or { items } => {
                if items.is_empty() {
                    return Err("boolean combinator requires at least one item".into());
                }
                for it in items {
                    it.validate(depth + 1)?;
                }
                Ok(())
            }
            Self::Not { item } => item.validate(depth + 1),
            Self::Family { family } => {
                if *family != 4 && *family != 6 {
                    Err(format!("invalid family {family}"))
                } else {
                    Ok(())
                }
            }
            Self::Protocol { protocol } => {
                if *protocol != PROTOCOL_TCP as u8 && *protocol != PROTOCOL_UDP as u8 {
                    Err(format!("unsupported protocol {protocol}"))
                } else {
                    Ok(())
                }
            }
            Self::Direction { direction } => {
                if *direction != 1 && *direction != 3 {
                    Err(format!("invalid direction {direction}"))
                } else {
                    Ok(())
                }
            }
            Self::NetworkContext { .. } | Self::Ifindex { .. } => Ok(()),
            Self::SrcCidr { cidr } | Self::DstCidr { cidr } => cidr.validate(),
            Self::SrcPort { range } | Self::DstPort { range } => range.validate(),
            Self::CtState { state } => {
                if !(1..=3).contains(state) {
                    Err(format!("invalid ct_state {state}"))
                } else {
                    Ok(())
                }
            }
            Self::FlowDirection { direction } => {
                if *direction != 1 && *direction != 2 {
                    Err(format!("invalid flow_direction {direction}"))
                } else {
                    Ok(())
                }
            }
            Self::AppProtocol { catalog_id } => {
                if !(1001..=1020).contains(catalog_id) {
                    Err(format!("unknown app protocol catalog id {catalog_id}"))
                } else {
                    Ok(())
                }
            }
            Self::DomainList { id } => {
                if (*id as usize) >= DOMAIN_MAX_LISTS {
                    Err(format!("domain list id {id} out of range"))
                } else {
                    Ok(())
                }
            }
            Self::SrcIpList { id } | Self::DstIpList { id } => {
                if (*id as usize) >= IP_MAX_LISTS {
                    Err(format!("ip list id {id} out of range"))
                } else {
                    Ok(())
                }
            }
        }
    }

    pub fn collect_ip_list_refs(&self, out: &mut Vec<u32>, depth: usize) -> Result<(), String> {
        if depth > MAX_EXPR_DEPTH {
            return Err("predicate expression exceeds max nesting depth".into());
        }
        match self {
            Self::And { items } | Self::Or { items } => {
                for it in items {
                    it.collect_ip_list_refs(out, depth + 1)?;
                }
            }
            Self::Not { item } => item.collect_ip_list_refs(out, depth + 1)?,
            Self::SrcIpList { id } | Self::DstIpList { id } => out.push(*id),
            _ => {}
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StructuredPredExtension {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub app_protocols: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain_lists: Vec<u32>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub sni_absent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ct_state: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow_direction: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expr: Option<CanonicalPredExpr>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalIpList {
    pub name: String,
    pub source: String,
    pub entries: Vec<CanonicalCidr>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalRuleSpec {
    pub uid: u32,
    pub priority: u32,
    #[serde(default)]
    pub order: u32,
    #[serde(default = "default_reason_id")]
    pub reason_id: u32,
    pub action: CanonicalRuleAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_context: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ifindex: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_cidr: Option<CanonicalCidr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_cidr: Option<CanonicalCidr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ports: Option<CanonicalPortRange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_ports: Option<CanonicalPortRange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub app_protocols: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain_lists: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub src_ip_lists: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dst_ip_lists: Vec<u32>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub sni_absent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ct_state: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow_direction: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expr: Option<CanonicalPredExpr>,
}

impl CanonicalRuleSpec {
    pub fn from_direct_fields(
        fields: &DirectRuleFields,
        reject_action: bool,
    ) -> Result<Self, String> {
        let bin = fields.to_binary()?;
        let action = if bin.action == ACTION_ALLOW {
            CanonicalRuleAction::Allow
        } else if bin.action == ACTION_DROP {
            if reject_action {
                CanonicalRuleAction::Reject
            } else {
                CanonicalRuleAction::Drop
            }
        } else {
            return Err(format!("invalid rule action {}", bin.action));
        };
        let (family, src_cidr, dst_cidr) = match bin.family {
            IpFamily::Any => (None, None, None),
            IpFamily::V4 => {
                let s = if bin.src.prefix > 0 {
                    let ip: [u8; 4] = bin.src.address[..4].try_into().unwrap();
                    Some(
                        CanonicalCidr::V4 {
                            addr: Ipv4Addr::from(ip),
                            prefix: bin.src.prefix as u8,
                        }
                        .normalized()?,
                    )
                } else {
                    None
                };
                let d = if bin.dst.prefix > 0 {
                    let ip: [u8; 4] = bin.dst.address[..4].try_into().unwrap();
                    Some(
                        CanonicalCidr::V4 {
                            addr: Ipv4Addr::from(ip),
                            prefix: bin.dst.prefix as u8,
                        }
                        .normalized()?,
                    )
                } else {
                    None
                };
                (Some(4), s, d)
            }
            IpFamily::V6 => {
                let s = if bin.src.prefix > 0 {
                    Some(
                        CanonicalCidr::V6 {
                            addr: Ipv6Addr::from(bin.src.address),
                            prefix: bin.src.prefix as u8,
                        }
                        .normalized()?,
                    )
                } else {
                    None
                };
                let d = if bin.dst.prefix > 0 {
                    Some(
                        CanonicalCidr::V6 {
                            addr: Ipv6Addr::from(bin.dst.address),
                            prefix: bin.dst.prefix as u8,
                        }
                        .normalized()?,
                    )
                } else {
                    None
                };
                (Some(6), s, d)
            }
        };
        let protocol = if bin.protocol == PROTOCOL_ANY {
            None
        } else {
            Some(bin.protocol as u8)
        };
        let direction = if bin.direction == DIRECTION_ANY {
            None
        } else {
            Some(bin.direction as u8)
        };
        let network_context = if bin.network_context == NETWORK_ANY {
            None
        } else {
            Some(bin.network_context)
        };
        let ifindex = if bin.ifindex == IFINDEX_ANY {
            None
        } else {
            Some(bin.ifindex)
        };
        let src_ports = if bin.sport_first == 0 && bin.sport_last == 65535 {
            None
        } else {
            Some(CanonicalPortRange {
                first: bin.sport_first as u16,
                last: bin.sport_last as u16,
            })
        };
        let dst_ports = if bin.dport_first == 0 && bin.dport_last == 65535 {
            None
        } else {
            Some(CanonicalPortRange {
                first: bin.dport_first as u16,
                last: bin.dport_last as u16,
            })
        };

        let mut app_protocols = Vec::new();
        let mut domain_lists = Vec::new();
        let mut sni_absent = false;
        let mut ct_state = None;
        let mut flow_direction = None;
        let mut expr = None;
        let raw_expr = &bin.expression[..bin.expression_length as usize];
        if !raw_expr.is_empty() {
            match CanonicalPredExpr::decode_rpn(raw_expr)? {
                CanonicalPredExpr::True => {}
                CanonicalPredExpr::DomainList { id } => domain_lists.push(id),
                CanonicalPredExpr::AppProtocol { catalog_id } => app_protocols.push(catalog_id),
                CanonicalPredExpr::SniAbsent => sni_absent = true,
                CanonicalPredExpr::CtState { state } => ct_state = Some(state),
                CanonicalPredExpr::FlowDirection { direction } => flow_direction = Some(direction),
                other => expr = Some(other),
            }
        }
        Ok(Self {
            uid: bin.uid,
            priority: bin.priority,
            order: bin.order,
            reason_id: 1,
            action,
            family,
            protocol,
            direction,
            network_context,
            ifindex,
            src_cidr,
            dst_cidr,
            src_ports,
            dst_ports,
            app_protocols,
            domain_lists,
            src_ip_lists: Vec::new(),
            dst_ip_lists: Vec::new(),
            sni_absent,
            ct_state,
            flow_direction,
            expr,
        })
    }

    fn rpn_terms(&self) -> Vec<CanonicalPredExpr> {
        let mut rpn_terms: Vec<CanonicalPredExpr> = Vec::new();
        for &cid in &self.app_protocols {
            rpn_terms.push(CanonicalPredExpr::AppProtocol { catalog_id: cid });
        }
        for &lid in &self.domain_lists {
            rpn_terms.push(CanonicalPredExpr::DomainList { id: lid });
        }
        if self.sni_absent {
            rpn_terms.push(CanonicalPredExpr::SniAbsent);
        }
        if let Some(st) = self.ct_state {
            rpn_terms.push(CanonicalPredExpr::CtState { state: st });
        }
        if let Some(fd) = self.flow_direction {
            rpn_terms.push(CanonicalPredExpr::FlowDirection { direction: fd });
        }
        if let Some(ex) = &self.expr {
            if !matches!(ex, CanonicalPredExpr::True) {
                rpn_terms.push(ex.clone());
            }
        }
        rpn_terms
    }

    pub fn needs_structured_pred_extension(&self) -> bool {
        let mut rpn_terms = self.rpn_terms();
        if rpn_terms.is_empty() {
            return false;
        }
        let combined = if rpn_terms.len() == 1 {
            rpn_terms.pop().unwrap()
        } else {
            CanonicalPredExpr::And { items: rpn_terms }
        };
        let mut bytes = Vec::new();
        if combined.encode_rpn(&mut bytes).is_err() || bytes.len() > RULE_EXPRESSION_MAX_BYTES {
            return true;
        }
        let Ok(decoded) = CanonicalPredExpr::decode_rpn(&bytes) else {
            return true;
        };
        if decoded.validate(1).is_err() {
            return true;
        }
        let direct = self.to_direct_fields(0);
        let Ok(mut rebuilt) =
            Self::from_direct_fields(&direct, self.action == CanonicalRuleAction::Reject)
        else {
            return true;
        };
        rebuilt.src_ip_lists = self.src_ip_lists.clone();
        rebuilt.dst_ip_lists = self.dst_ip_lists.clone();
        !super::compile::rule_spec_pred_compiles(&rebuilt)
    }

    pub fn to_structured_pred_extension(&self) -> StructuredPredExtension {
        StructuredPredExtension {
            app_protocols: self.app_protocols.clone(),
            domain_lists: self.domain_lists.clone(),
            sni_absent: self.sni_absent,
            ct_state: self.ct_state,
            flow_direction: self.flow_direction,
            expr: self.expr.clone(),
        }
    }

    pub fn to_direct_fields(&self, version: u64) -> DirectRuleFields {
        let (src_cidr, dst_cidr) = match self.family {
            None => ("*".to_string(), "*".to_string()),
            Some(4) => (
                self.src_cidr
                    .map(|c| c.format_cidr())
                    .unwrap_or_else(|| "0.0.0.0/0".to_string()),
                self.dst_cidr
                    .map(|c| c.format_cidr())
                    .unwrap_or_else(|| "0.0.0.0/0".to_string()),
            ),
            Some(6) => (
                self.src_cidr
                    .map(|c| c.format_cidr())
                    .unwrap_or_else(|| "::/0".to_string()),
                self.dst_cidr
                    .map(|c| c.format_cidr())
                    .unwrap_or_else(|| "::/0".to_string()),
            ),
            Some(_) => ("*".to_string(), "*".to_string()),
        };
        let mut rpn_terms = self.rpn_terms();
        let expression_hex = if rpn_terms.is_empty() {
            None
        } else {
            let combined = if rpn_terms.len() == 1 {
                rpn_terms.pop().unwrap()
            } else {
                CanonicalPredExpr::And { items: rpn_terms }
            };
            let mut bytes = Vec::new();
            if combined.encode_rpn(&mut bytes).is_ok() && bytes.len() <= RULE_EXPRESSION_MAX_BYTES {
                format_hex_expression(&bytes).ok().flatten()
            } else {
                None
            }
        };
        DirectRuleFields {
            version,
            base_version: 0,
            uid: self.uid,
            network_context: self.network_context.unwrap_or(NETWORK_ANY),
            ifindex: self.ifindex.unwrap_or(IFINDEX_ANY),
            priority: self.priority,
            order: self.order,
            protocol: self.protocol.map(u32::from).unwrap_or(PROTOCOL_ANY),
            direction: self.direction.map(u32::from).unwrap_or(DIRECTION_ANY),
            action: match self.action {
                CanonicalRuleAction::Allow => ACTION_ALLOW,
                CanonicalRuleAction::Drop | CanonicalRuleAction::Reject => ACTION_DROP,
            },
            src_cidr,
            dst_cidr,
            sport_first: self.src_ports.map(|r| u32::from(r.first)).unwrap_or(0),
            sport_last: self.src_ports.map(|r| u32::from(r.last)).unwrap_or(65535),
            dport_first: self.dst_ports.map(|r| u32::from(r.first)).unwrap_or(0),
            dport_last: self.dst_ports.map(|r| u32::from(r.last)).unwrap_or(65535),
            expression_hex,
        }
    }

    pub fn is_blocking_network_gate(&self, uid: u32, network_context: NetworkContext) -> bool {
        self.uid == uid
            && self.network_context == Some(network_context.platform_id())
            && self.ifindex.is_none()
            && self.protocol.is_none()
            && self.direction.is_none()
            && self.action == CanonicalRuleAction::Drop
            && self.family.is_none()
            && self.src_cidr.is_none()
            && self.dst_cidr.is_none()
            && self.src_ports.is_none()
            && self.dst_ports.is_none()
            && self.app_protocols.is_empty()
            && self.domain_lists.is_empty()
            && self.src_ip_lists.is_empty()
            && self.dst_ip_lists.is_empty()
            && !self.sni_absent
            && self.ct_state.is_none()
            && self.flow_direction.is_none()
            && self.expr.is_none()
    }

    pub fn validate(&self) -> Result<(), String> {
        if let Some(f) = self.family {
            if f != 4 && f != 6 {
                return Err(format!("invalid rule family {f}"));
            }
        }
        if let Some(c) = &self.src_cidr {
            c.validate()?;
            if self.family != Some(c.family()) {
                return Err("src_cidr family mismatch with rule family".into());
            }
        }
        if let Some(c) = &self.dst_cidr {
            c.validate()?;
            if self.family != Some(c.family()) {
                return Err("dst_cidr family mismatch with rule family".into());
            }
        }
        if let Some(p) = self.protocol {
            if p != PROTOCOL_TCP as u8 && p != PROTOCOL_UDP as u8 && p != 1 && p != 58 {
                return Err(format!("invalid rule protocol {p}"));
            }
        }
        if let Some(d) = self.direction {
            if d != 1 && d != 3 {
                return Err(format!("invalid rule direction {d}"));
            }
        }
        if let Some(r) = &self.src_ports {
            r.validate()?;
        }
        if let Some(r) = &self.dst_ports {
            r.validate()?;
        }
        for &cid in &self.app_protocols {
            if !(1001..=1020).contains(&cid) {
                return Err(format!("unknown app protocol catalog id {cid}"));
            }
        }
        for &lid in &self.domain_lists {
            if (lid as usize) >= DOMAIN_MAX_LISTS {
                return Err(format!("domain list id {lid} out of range"));
            }
        }
        for &lid in self.src_ip_lists.iter().chain(self.dst_ip_lists.iter()) {
            if (lid as usize) >= IP_MAX_LISTS {
                return Err(format!("ip list id {lid} out of range"));
            }
        }
        if let Some(st) = self.ct_state {
            if !(1..=3).contains(&st) {
                return Err(format!("invalid ct_state {st}"));
            }
        }
        if let Some(fd) = self.flow_direction {
            if fd != 1 && fd != 2 {
                return Err(format!("invalid flow_direction {fd}"));
            }
        }
        if let Some(ex) = &self.expr {
            ex.validate(1)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalRule {
    pub version: u64,
    pub name: String,
    pub source: String,
    pub spec: CanonicalRuleSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<u32>,
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalNetworkGate {
    pub version: u64,
    pub uid: u32,
    pub network_context: u32,
    pub blocked: bool,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub source: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalDomainList {
    pub name: String,
    pub source: String,
    pub syntax: DomainListSyntax,
    pub entries: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalDnsEndpoint {
    pub transport: DnsTransport,
    pub family: u32,
    pub port: u16,
    pub address: [u8; 16],
    pub identity: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalDnsRoute {
    pub candidates: Vec<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalDnsException {
    pub match_mode: u32,
    pub target: u32,
    pub route: u32,
    pub name: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CanonicalDnsConfig {
    #[default]
    Off,
    SimpleUdp {
        family: u32,
        address: [u8; 16],
        port: u16,
    },
    Program {
        endpoints: Vec<CanonicalDnsEndpoint>,
        routes: Vec<CanonicalDnsRoute>,
        exceptions: Vec<CanonicalDnsException>,
    },
}

impl CanonicalDnsConfig {
    pub fn from_spec(spec: DnsConfigSpec) -> Self {
        match spec {
            DnsConfigSpec::Off => Self::Off,
            DnsConfigSpec::SimpleUdp {
                family,
                address,
                port,
            } => Self::SimpleUdp {
                family: family.raw(),
                address,
                port,
            },
            DnsConfigSpec::Program {
                endpoints,
                routes,
                exceptions,
            } => Self::Program {
                endpoints: endpoints
                    .into_iter()
                    .map(|e: DnsEndpointSpec| CanonicalDnsEndpoint {
                        transport: e.transport,
                        family: e.family.raw(),
                        port: e.port,
                        address: e.address,
                        identity: e.identity,
                    })
                    .collect(),
                routes: routes
                    .into_iter()
                    .map(|r: DnsRouteSpec| CanonicalDnsRoute {
                        candidates: r.candidates,
                    })
                    .collect(),
                exceptions: exceptions
                    .into_iter()
                    .map(|x: DnsExceptionSpec| CanonicalDnsException {
                        match_mode: x.mode.raw(),
                        target: x.target,
                        route: x.route,
                        name: x.name,
                    })
                    .collect(),
            },
        }
    }

    pub fn parse_text(spec: &str) -> Result<Self, &'static str> {
        parse_dns_config_spec(spec).map(Self::from_spec)
    }

    pub fn from_simple_ip(enabled: bool, address: Option<&str>, port: Option<u32>) -> Result<Self, &'static str> {
        let validated = sakamoto_control_ipc::validate_dns_upstream_params(enabled, address, port)?;
        if !validated.enabled {
            return Ok(Self::Off);
        }
        let ip: IpAddr = validated
            .address
            .as_deref()
            .and_then(|s| s.parse().ok())
            .ok_or("enabled DNS requires an IPv4 or IPv6 address")?;
        let mut bytes = [0u8; 16];
        let family = match ip {
            IpAddr::V4(v4) => {
                bytes[..4].copy_from_slice(&v4.octets());
                IpFamily::V4.raw()
            }
            IpAddr::V6(v6) => {
                bytes = v6.octets();
                IpFamily::V6.raw()
            }
        };
        Ok(Self::SimpleUdp {
            family,
            address: bytes,
            port: validated.port,
        })
    }

    pub fn to_endpoint_state(&self) -> DnsEndpointState {
        match self {
            Self::Off => DnsEndpointState::default(),
            Self::SimpleUdp {
                family,
                address,
                port,
            } => DnsEndpointState::from_vpp_raw(1, *family, *address, u32::from(*port)),
            Self::Program {
                endpoints, routes, ..
            } => {
                let first = routes
                    .first()
                    .and_then(|r| r.candidates.first())
                    .and_then(|&idx| endpoints.get(idx as usize))
                    .or_else(|| endpoints.first());
                if let Some(first) = first {
                    DnsEndpointState::from_vpp_raw(
                        1,
                        first.family,
                        first.address,
                        u32::from(first.port),
                    )
                } else {
                    DnsEndpointState::default()
                }
            }
        }
    }

    pub fn to_c_dns_config(&self) -> Result<DnsConfig, &'static str> {
        let mut out = DnsConfig::default();
        match self {
            Self::Off => Ok(out),
            Self::SimpleUdp {
                family,
                address,
                port,
            } => {
                if *port == 0 || (*family != IpFamily::V4.raw() && *family != IpFamily::V6.raw()) {
                    return Err("invalid simple UDP DNS upstream");
                }
                out.enabled = 1;
                out.family = *family;
                out.port = u32::from(*port);
                out.address = *address;
                if !sakamoto_product_native_sys::dns_config_valid(&out) {
                    return Err("simple UDP DNS upstream rejected by C route validator");
                }
                Ok(out)
            }
            Self::Program {
                endpoints,
                routes,
                exceptions,
            } => {
                if endpoints.is_empty()
                    || routes.is_empty()
                    || endpoints.len() > DNS_MAX_ENDPOINTS
                    || routes.len() > DNS_MAX_ROUTES
                    || exceptions.len() > DNS_MAX_EXCEPTIONS
                {
                    return Err("DNS routing program exceeds VPP limits");
                }
                out.enabled = 1;
                out.endpoint_count = endpoints.len() as u32;
                out.route_count = routes.len() as u32;
                out.exception_count = exceptions.len() as u32;
                for (dst, src) in out.endpoints.iter_mut().zip(endpoints) {
                    if src.identity.len() >= DOMAIN_NAME_BYTES || src.port == 0 {
                        return Err("invalid DNS endpoint identity or port");
                    }
                    *dst = DnsEndpoint {
                        transport: src.transport.wire_id(),
                        family: src.family,
                        port: u32::from(src.port),
                        reserved: 0,
                        address: src.address,
                        identity: [0; DOMAIN_NAME_BYTES],
                    };
                    dst.identity[..src.identity.len()].copy_from_slice(&src.identity);
                }
                for (dst, src) in out.routes.iter_mut().zip(routes) {
                    if src.candidates.is_empty() || src.candidates.len() > DNS_MAX_ENDPOINTS {
                        return Err("invalid DNS route candidates");
                    }
                    let mut r = DnsRoute {
                        count: src.candidates.len() as u32,
                        reserved: 0,
                        candidates: [0; DNS_MAX_ENDPOINTS],
                    };
                    for (slot, &cand) in r.candidates.iter_mut().zip(&src.candidates) {
                        *slot = cand;
                    }
                    *dst = r;
                }
                for (dst, src) in out.exceptions.iter_mut().zip(exceptions) {
                    if src.name.is_empty() || src.name.len() >= DOMAIN_NAME_BYTES {
                        return Err("invalid DNS exception name");
                    }
                    let mut e = DnsException {
                        match_kind: src.match_mode,
                        target: src.target,
                        route: src.route,
                        length: src.name.len() as u32,
                        name: [0; DOMAIN_NAME_BYTES],
                    };
                    e.name[..src.name.len()].copy_from_slice(src.name.as_bytes());
                    *dst = e;
                }
                let first_idx = routes[0].candidates[0] as usize;
                let Some(first) = endpoints.get(first_idx) else {
                    return Err("DNS route candidate index out of range");
                };
                out.family = first.family;
                out.port = u32::from(first.port);
                out.address = first.address;
                if !sakamoto_product_native_sys::dns_config_valid(&out) {
                    return Err("DNS routing program rejected by C route validator");
                }
                Ok(out)
            }
        }
    }

    pub fn to_spec(&self) -> DnsConfigSpec {
        match self {
            Self::Off => DnsConfigSpec::Off,
            Self::SimpleUdp {
                family,
                address,
                port,
            } => DnsConfigSpec::SimpleUdp {
                family: IpFamily::from_raw(*family).unwrap_or(IpFamily::V4),
                address: *address,
                port: *port,
            },
            Self::Program {
                endpoints,
                routes,
                exceptions,
            } => DnsConfigSpec::Program {
                endpoints: endpoints
                    .iter()
                    .map(|e| sakamoto_control_ipc::DnsEndpointSpec {
                        transport: e.transport,
                        family: IpFamily::from_raw(e.family).unwrap_or(IpFamily::V4),
                        port: e.port,
                        address: e.address,
                        identity: e.identity.clone(),
                    })
                    .collect(),
                routes: routes
                    .iter()
                    .map(|r| sakamoto_control_ipc::DnsRouteSpec {
                        candidates: r.candidates.clone(),
                    })
                    .collect(),
                exceptions: exceptions
                    .iter()
                    .map(|x| sakamoto_control_ipc::DnsExceptionSpec {
                        mode: DomainMatchMode::from_raw(x.match_mode)
                            .unwrap_or(DomainMatchMode::Exact),
                        target: x.target,
                        route: x.route,
                        name: x.name.clone(),
                    })
                    .collect(),
            },
        }
    }

    pub fn from_c_dns_config(cfg: &DnsConfig) -> Self {
        if cfg.enabled == 0 {
            return Self::Off;
        }
        if cfg.endpoint_count == 0 {
            return Self::SimpleUdp {
                family: cfg.family,
                address: cfg.address,
                port: cfg.port.min(u32::from(u16::MAX)) as u16,
            };
        }
        let mut endpoints = Vec::new();
        for e in cfg.endpoints.iter().take((cfg.endpoint_count as usize).min(DNS_MAX_ENDPOINTS)) {
            let transport = match e.transport {
                2 => DnsTransport::Tcp,
                3 => DnsTransport::Dot,
                4 => DnsTransport::Doh,
                _ => DnsTransport::Udp,
            };
            let len = if matches!(transport, DnsTransport::Doh) {
                let host_end = e
                    .identity
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(DOMAIN_NAME_BYTES);
                if host_end + 1 < DOMAIN_NAME_BYTES && e.identity[host_end + 1] != 0 {
                    e.identity[host_end + 1..]
                        .iter()
                        .position(|&b| b == 0)
                        .map(|rel| host_end + 1 + rel)
                        .unwrap_or(DOMAIN_NAME_BYTES)
                } else {
                    host_end
                }
            } else {
                e.identity
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(DOMAIN_NAME_BYTES)
            };
            endpoints.push(CanonicalDnsEndpoint {
                transport,
                family: e.family,
                port: e.port.min(u32::from(u16::MAX)) as u16,
                address: e.address,
                identity: e.identity[..len].to_vec(),
            });
        }
        let mut routes = Vec::new();
        for r in cfg.routes.iter().take((cfg.route_count as usize).min(DNS_MAX_ROUTES)) {
            let count = (r.count as usize).min(DNS_MAX_ENDPOINTS);
            routes.push(CanonicalDnsRoute {
                candidates: r.candidates[..count].to_vec(),
            });
        }
        let mut exceptions = Vec::new();
        for x in cfg.exceptions.iter().take((cfg.exception_count as usize).min(DNS_MAX_EXCEPTIONS)) {
            let len = (x.length as usize).min(DOMAIN_NAME_BYTES - 1);
            let name = String::from_utf8_lossy(&x.name[..len]).to_string();
            exceptions.push(CanonicalDnsException {
                match_mode: x.match_kind,
                target: x.target,
                route: x.route,
                name,
            });
        }
        Self::Program {
            endpoints,
            routes,
            exceptions,
        }
    }

    pub fn endpoint_state_from_c(cfg: &DnsConfig) -> DnsEndpointState {
        if cfg.enabled == 0 {
            return DnsEndpointState::default();
        }
        if cfg.family == IpFamily::V4.raw() || cfg.family == IpFamily::V6.raw() {
            return DnsEndpointState::from_vpp_raw(1, cfg.family, cfg.address, cfg.port);
        }
        if cfg.endpoint_count > 0 {
            let e = &cfg.endpoints[0];
            return DnsEndpointState::from_vpp_raw(1, e.family, e.address, e.port);
        }
        DnsEndpointState {
            enabled: true,
            address: None,
            port: DNS_DEFAULT_PORT,
        }
    }
}

/// Canonical persistent policy configuration owned by the privileged Rust
/// control plane (`ADR-0011`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalPolicyConfig {
    pub schema: u32,
    pub saved_revision: u64,
    /// Monotonic 48-bit slot counter for the 64-bit rule version ledger
    /// (`version = (slot << 16) | edit_counter`).
    pub version_high_watermark: u64,
    /// Historical maximum version seen per 48-bit rule slot (`slot -> version`),
    /// preventing stale version reuse or silent downgrade.
    #[serde(default)]
    pub retained_versions: BTreeMap<u64, u64>,
    #[serde(default)]
    pub rules: Vec<CanonicalRule>,
    #[serde(default)]
    pub groups: Vec<u32>,
    #[serde(default)]
    pub edges: Vec<[u32; 3]>,
    #[serde(default)]
    pub bindings: Vec<[u32; 5]>,
    #[serde(default)]
    pub network_gates: Vec<CanonicalNetworkGate>,
    #[serde(default)]
    pub lists: Vec<CanonicalDomainList>,
    #[serde(default)]
    pub ip_lists: Vec<CanonicalIpList>,
    #[serde(default)]
    pub scopes: Vec<CanonicalResourceScope>,
    #[serde(default)]
    pub dns: CanonicalDnsConfig,
}

impl Default for CanonicalPolicyConfig {
    fn default() -> Self {
        Self::initial()
    }
}

impl CanonicalPolicyConfig {
    /// Clean initial configuration created on first boot when no config file exists.
    pub fn initial() -> Self {
        Self {
            schema: CANONICAL_POLICY_SCHEMA,
            saved_revision: 1,
            version_high_watermark: 0,
            retained_versions: BTreeMap::new(),
            rules: Vec::new(),
            groups: Vec::new(),
            edges: Vec::new(),
            bindings: Vec::new(),
            network_gates: Vec::new(),
            lists: Vec::new(),
            ip_lists: Vec::new(),
            scopes: Vec::new(),
            dns: CanonicalDnsConfig::Off,
        }
    }

    pub fn validate_stored(&self) -> Result<(), String> {
        if self.schema != CANONICAL_POLICY_SCHEMA {
            return Err(format!(
                "unsupported canonical policy schema {} (expected {CANONICAL_POLICY_SCHEMA})",
                self.schema
            ));
        }
        if self.saved_revision == 0 {
            return Err("saved_revision must be nonzero".into());
        }
        if self.rules.len() > RULE_CONFIG_MAX_RULES
            || self.groups.len() > RULE_CONFIG_MAX_GROUPS
            || self.edges.len() > RULE_CONFIG_MAX_EDGES
            || self.bindings.len() > RULE_CONFIG_MAX_BINDINGS
            || self.lists.len() > DOMAIN_MAX_LISTS
            || self.ip_lists.len() > IP_MAX_LISTS
        {
            return Err("stored policy exceeds configured capacity".into());
        }
        let valid_scopes: HashSet<u32> = self.scopes.iter().map(|s| s.scope_id).collect();
        for (i, r) in self.rules.iter().enumerate() {
            validate_metadata_field(&r.name, &r.source)
                .map_err(|e| format!("rule[{i}] metadata: {e}"))?;
            if r.version == 0 || !is_valid_rule_version(r.version) {
                return Err(format!(
                    "rule[{i}] has invalid 64-bit rule version {}",
                    r.version
                ));
            }
            r.spec
                .validate()
                .map_err(|e| format!("rule[{i}] spec: {e}"))?;
            if let Some(sid) = r.scope_id {
                if !valid_scopes.contains(&sid) {
                    return Err(format!("rule[{i}] references unknown scope_id {sid}"));
                }
            }
        }
        for (i, gate) in self.network_gates.iter().enumerate() {
            if gate.uid == UID_ANY || gate.version == 0 || !is_valid_rule_version(gate.version) {
                return Err(format!("network_gate[{i}] invalid uid/version"));
            }
            if NetworkContext::from_platform_id(gate.network_context).is_none() {
                return Err(format!(
                    "network_gate[{i}] invalid network_context {}",
                    gate.network_context
                ));
            }
            if !gate.name.is_empty() || !gate.source.is_empty() {
                validate_metadata_field(&gate.name, &gate.source)
                    .map_err(|e| format!("network_gate[{i}] metadata: {e}"))?;
            }
        }
        for (i, l) in self.lists.iter().enumerate() {
            validate_metadata_field(&l.name, &l.source)
                .map_err(|e| format!("list[{i}] metadata: {e}"))?;
        }
        let mut total_ip_entries = 0usize;
        for (i, l) in self.ip_lists.iter().enumerate() {
            validate_metadata_field(&l.name, &l.source)
                .map_err(|e| format!("ip_list[{i}] metadata: {e}"))?;
            total_ip_entries = total_ip_entries.saturating_add(l.entries.len());
            if total_ip_entries > IP_MAX_ENTRIES {
                return Err("stored ip_lists exceed configured entry capacity".into());
            }
            for (j, cidr) in l.entries.iter().enumerate() {
                cidr.validate()
                    .map_err(|e| format!("ip_list[{i}].entry[{j}]: {e}"))?;
            }
        }
        self.dns.to_c_dns_config().map_err(|e| format!("dns: {e}"))?;
        Ok(())
    }

    pub fn saved_rule_count(&self) -> usize {
        self.rules.len() + self.network_gates.iter().filter(|g| g.blocked).count()
    }

    /// Summary 64-bit version of the most recently allocated/edited rule in the ledger.
    pub fn saved_rule_version(&self) -> u64 {
        self.rules
            .iter()
            .map(|r| r.version)
            .chain(self.network_gates.iter().filter(|g| g.blocked).map(|g| g.version))
            .max()
            .unwrap_or(0)
    }

    /// All live rule versions (general rules followed by active network gates).
    pub fn active_versions(&self) -> Vec<u64> {
        let mut versions: Vec<u64> = self.rules.iter().map(|r| r.version).collect();
        for g in &self.network_gates {
            if g.blocked {
                versions.push(g.version);
            }
        }
        versions
    }

    /// Project canonical state into the transient `sakamoto-config-v1` document
    /// exchanged with `rules.export` / `sakamoto-ui` / CLI.
    pub fn to_rule_document(&self) -> RuleDocument {
        let mut rules: Vec<RuleEntry> = self
            .rules
            .iter()
            .map(|r| {
                let structured_pred = if r.spec.needs_structured_pred_extension() {
                    serde_json::to_value(r.spec.to_structured_pred_extension()).ok()
                } else {
                    None
                };
                RuleEntry {
                    name: r.name.clone(),
                    source: r.source.clone(),
                    definition: r.spec.to_direct_fields(r.version).format(),
                    scope_id: r.scope_id,
                    reject_action: (r.spec.action == CanonicalRuleAction::Reject).then_some(true),
                    network_gate: false,
                    src_ip_lists: r.spec.src_ip_lists.clone(),
                    dst_ip_lists: r.spec.dst_ip_lists.clone(),
                    structured_pred,
                }
            })
            .collect();
        for gate in &self.network_gates {
            if !gate.blocked {
                continue;
            }
            if let Some(ctx) = NetworkContext::from_platform_id(gate.network_context) {
                if let Ok(mut fields) = DirectRuleFields::network_gate(gate.uid, ctx, true) {
                    fields.version = gate.version;
                    fields.base_version = 0;
                    rules.push(RuleEntry {
                        name: gate.name.clone(),
                        source: gate.source.clone(),
                        definition: fields.format(),
                        scope_id: None,
                        reject_action: None,
                        network_gate: true,
                        src_ip_lists: Vec::new(),
                        dst_ip_lists: Vec::new(),
                        structured_pred: None,
                    });
                }
            }
        }
        let ip_lists = if self.ip_lists.is_empty() {
            None
        } else {
            Some(
                self.ip_lists
                    .iter()
                    .map(|l| IpList {
                        name: l.name.clone(),
                        source: l.source.clone(),
                        entries: l.entries.iter().map(|c| c.format_cidr()).collect(),
                    })
                    .collect(),
            )
        };
        let scopes = if self.scopes.is_empty() {
            None
        } else {
            Some(
                self.scopes
                    .iter()
                    .map(|s| ScopeEntry {
                        scope_id: s.scope_id,
                        mode: s.mode,
                        rate_bps: s.rate_bps,
                        burst_bytes: s.burst_bytes,
                        quota_bytes: s.quota_bytes,
                        max_conns: s.max_conns,
                        flags: s.flags,
                    })
                    .collect(),
            )
        };
        RuleDocument {
            format: CONFIG_FORMAT_V1.to_string(),
            rules,
            groups: self.groups.clone(),
            edges: self.edges.clone(),
            bindings: self.bindings.clone(),
            lists: self
                .lists
                .iter()
                .map(|l| DomainList {
                    name: l.name.clone(),
                    source: l.source.clone(),
                    syntax: l.syntax,
                    entries: l.entries.clone(),
                })
                .collect(),
            ip_lists,
            scopes,
        }
    }

    /// Allocate a brand new 64-bit rule version `(next_slot << 16) | 1`.
    pub fn allocate_new_version(&mut self) -> Result<u64, u32> {
        let next_slot = self.version_high_watermark.checked_add(1).ok_or(RULE_CONFIG_EXHAUSTED)?;
        if next_slot == 0 || next_slot > 0x0000_ffff_ffff_ffff {
            return Err(RULE_CONFIG_EXHAUSTED);
        }
        self.version_high_watermark = next_slot;
        let version = (next_slot << 16) | 1;
        self.retained_versions.insert(next_slot, version);
        Ok(version)
    }

    /// Assign a 64-bit rule version following the monotonic rule version ledger:
    /// - `version == 0 && base_version == 0`: brand new rule -> `(++watermark << 16) | 1`
    /// - `base_version != 0`: editing existing rule at `base_version` ->
    ///   verify `base_version` matches current live rule; if content is identical,
    ///   keep `base_version`; otherwise increment low 16 bits (allocating new watermark
    ///   if low 16 bits == 0xFFFF).
    /// - `version != 0 && base_version == 0`: explicit version preservation / bump ->
    ///   verify `version` is valid and >= retained version for its slot; if equal to
    ///   existing live rule with identical content, keep it; if content differs,
    ///   bump edit counter or fail with `RULE_CONFIG_CONFLICT` if stale.
    pub fn assign_rule_version(
        &mut self,
        incoming: &DirectRuleFields,
        incoming_name: &str,
        incoming_source: &str,
        prior_by_version: &HashMap<u64, (DirectRuleFields, String, String)>,
    ) -> Result<u64, u32> {
        let mut normalized_in = incoming.clone();
        normalized_in.version = 0;
        normalized_in.base_version = 0;

        if incoming.base_version != 0 {
            if !is_valid_rule_version(incoming.base_version) {
                return Err(RULE_CONFIG_INVALID);
            }
            let slot = incoming.base_version >> 16;
            let retained = self.retained_versions.get(&slot).copied();
            if retained != Some(incoming.base_version) {
                return Err(RULE_CONFIG_CONFLICT);
            }
            if let Some((prior_fields, prior_name, prior_source)) =
                prior_by_version.get(&incoming.base_version)
            {
                let mut normalized_prior = prior_fields.clone();
                normalized_prior.version = 0;
                normalized_prior.base_version = 0;
                if normalized_prior == normalized_in
                    && prior_name == incoming_name
                    && prior_source == incoming_source
                {
                    return Ok(incoming.base_version);
                }
            }
            let edit = incoming.base_version & 0xffff;
            if edit < 0xffff {
                let bumped = (slot << 16) | (edit + 1);
                self.retained_versions.insert(slot, bumped);
                return Ok(bumped);
            }
            return self.allocate_new_version();
        }

        if incoming.version != 0 {
            if !is_valid_rule_version(incoming.version) {
                return Err(RULE_CONFIG_INVALID);
            }
            let slot = incoming.version >> 16;
            if let Some(&retained) = self.retained_versions.get(&slot) {
                if incoming.version < retained {
                    return Err(RULE_CONFIG_CONFLICT);
                }
                if incoming.version == retained {
                    if let Some((prior_fields, prior_name, prior_source)) =
                        prior_by_version.get(&incoming.version)
                    {
                        let mut normalized_prior = prior_fields.clone();
                        normalized_prior.version = 0;
                        normalized_prior.base_version = 0;
                        if normalized_prior == normalized_in
                            && prior_name == incoming_name
                            && prior_source == incoming_source
                        {
                            return Ok(incoming.version);
                        }
                    }
                    // Caller supplied existing version with modified content: bump edit counter.
                    let edit = incoming.version & 0xffff;
                    if edit < 0xffff {
                        let bumped = (slot << 16) | (edit + 1);
                        self.retained_versions.insert(slot, bumped);
                        return Ok(bumped);
                    }
                    return self.allocate_new_version();
                }
            }
            if slot > self.version_high_watermark {
                self.version_high_watermark = slot;
            }
            self.retained_versions.insert(slot, incoming.version);
            return Ok(incoming.version);
        }

        self.allocate_new_version()
    }

    /// Replace rules/graph/lists from a validated `RuleDocument`, updating the
    /// 64-bit rule version ledger and losslessly preserving first-class
    /// `network_gates`, `scope_id`, `Reject` action, `ip_lists`, `scopes`, and `dns`.
    pub fn apply_rule_document(&mut self, doc: &RuleDocument) -> Result<(), (u32, Option<usize>)> {
        let mut prior_by_version: HashMap<u64, (DirectRuleFields, String, String)> = HashMap::new();
        let mut prior_rules_by_version: HashMap<u64, &CanonicalRule> = HashMap::new();
        let mut prior_gates_by_version: HashMap<u64, &CanonicalNetworkGate> = HashMap::new();
        for r in &self.rules {
            prior_by_version.insert(
                r.version,
                (
                    r.spec.to_direct_fields(r.version),
                    r.name.clone(),
                    r.source.clone(),
                ),
            );
            prior_rules_by_version.insert(r.version, r);
        }
        for g in &self.network_gates {
            if g.blocked {
                if let Some(ctx) = NetworkContext::from_platform_id(g.network_context) {
                    if let Ok(mut f) = DirectRuleFields::network_gate(g.uid, ctx, true) {
                        f.version = g.version;
                        prior_by_version.insert(g.version, (f, g.name.clone(), g.source.clone()));
                        prior_gates_by_version.insert(g.version, g);
                    }
                }
            }
        }

        let mut referenced_rule_indices: HashSet<usize> = HashSet::new();
        for edge in &doc.edges {
            if edge[1] == RULE_CONFIG_KIND_RULE {
                referenced_rule_indices.insert(edge[2] as usize);
            }
        }
        for binding in &doc.bindings {
            if binding[2] == RULE_CONFIG_KIND_RULE {
                referenced_rule_indices.insert(binding[3] as usize);
            }
        }
        let mut next = self.clone();
        next.rules.clear();
        next.network_gates.clear();

        if let Some(scopes) = &doc.scopes {
            if scopes.len() > RULE_CONFIG_MAX_SCOPES {
                return Err((RULE_CONFIG_INVALID, None));
            }
            let mut seen_scope_ids = HashSet::with_capacity(scopes.len());
            let mut parsed_scopes = Vec::with_capacity(scopes.len());
            for s in scopes {
                if s.scope_id == 0
                    || !seen_scope_ids.insert(s.scope_id)
                    || s.mode > 1
                    || s.flags != 0
                    || (s.rate_bps == 0) != (s.burst_bytes == 0)
                    || s.burst_bytes > u64::from(u32::MAX)
                    || (s.rate_bps == 0 && s.quota_bytes == 0 && s.max_conns == 0)
                {
                    return Err((RULE_CONFIG_INVALID, None));
                }
                parsed_scopes.push(CanonicalResourceScope {
                    scope_id: s.scope_id,
                    mode: s.mode,
                    rate_bps: s.rate_bps,
                    burst_bytes: s.burst_bytes,
                    quota_bytes: s.quota_bytes,
                    max_conns: s.max_conns,
                    flags: s.flags,
                });
            }
            next.scopes = parsed_scopes;
        }
        let valid_scopes: HashSet<u32> = next.scopes.iter().map(|s| s.scope_id).collect();

        if let Some(ip_lists) = &doc.ip_lists {
            if ip_lists.len() > IP_MAX_LISTS {
                return Err((RULE_CONFIG_INVALID, None));
            }
            let mut total_ip_entries = 0usize;
            let mut parsed_ip_lists = Vec::with_capacity(ip_lists.len());
            for list in ip_lists {
                if validate_metadata_field(&list.name, &list.source).is_err() {
                    return Err((RULE_CONFIG_INVALID, None));
                }
                total_ip_entries = total_ip_entries.saturating_add(list.entries.len());
                if total_ip_entries > IP_MAX_ENTRIES {
                    return Err((RULE_CONFIG_INVALID, None));
                }
                let mut entries = Vec::with_capacity(list.entries.len());
                for raw in &list.entries {
                    let parsed = IpCidr::parse(raw).map_err(|_| (RULE_CONFIG_INVALID, None))?;
                    let cidr = match parsed.family {
                        IpFamily::V4 => {
                            let ip: [u8; 4] = parsed.address[..4].try_into().unwrap();
                            CanonicalCidr::V4 {
                                addr: Ipv4Addr::from(ip),
                                prefix: parsed.prefix as u8,
                            }
                            .normalized()
                            .map_err(|_| (RULE_CONFIG_INVALID, None))?
                        }
                        IpFamily::V6 => CanonicalCidr::V6 {
                            addr: Ipv6Addr::from(parsed.address),
                            prefix: parsed.prefix as u8,
                        }
                        .normalized()
                        .map_err(|_| (RULE_CONFIG_INVALID, None))?,
                        IpFamily::Any => return Err((RULE_CONFIG_INVALID, None)),
                    };
                    entries.push(cidr);
                }
                parsed_ip_lists.push(CanonicalIpList {
                    name: list.name.clone(),
                    source: list.source.clone(),
                    entries,
                });
            }
            next.ip_lists = parsed_ip_lists;
        }
        let ip_list_len = next.ip_lists.len();

        let mut seen_versions = HashSet::new();
        let mut remap: Vec<Option<u32>> = Vec::with_capacity(doc.rules.len());
        for (idx, entry) in doc.rules.iter().enumerate() {
            let mut parsed = DirectRuleFields::parse(&entry.definition)
                .map_err(|_| (RULE_CONFIG_INVALID, Some(idx)))?;
            let prior_key = if parsed.base_version != 0 {
                Some(parsed.base_version)
            } else if parsed.version != 0 {
                Some(parsed.version)
            } else {
                None
            };
            let prior_rule = prior_key.and_then(|k| prior_rules_by_version.get(&k).copied());

            // Determine whether this unreferenced rule entry represents a first-class
            // network gate (either explicitly tagged or matching a prior/control gate).
            let gate_match = if !referenced_rule_indices.contains(&idx) {
                parsed.blocking_network_gate().filter(|_| {
                    entry.network_gate
                        || entry.source == "control-network-gate"
                        || prior_key.is_some_and(|k| prior_gates_by_version.contains_key(&k))
                })
            } else {
                None
            };

            let mut assigned = next
                .assign_rule_version(&parsed, &entry.name, &entry.source, &prior_by_version)
                .map_err(|code| (code, Some(idx)))?;

            if let Some((g_uid, g_ctx)) = gate_match {
                if !seen_versions.insert(assigned) {
                    return Err((RULE_CONFIG_CONFLICT, Some(idx)));
                }
                let ctx_id = g_ctx.platform_id();
                if !next
                    .network_gates
                    .iter()
                    .any(|g| g.uid == g_uid && g.network_context == ctx_id)
                {
                    next.network_gates.push(CanonicalNetworkGate {
                        version: assigned,
                        uid: g_uid,
                        network_context: ctx_id,
                        blocked: true,
                        name: entry.name.clone(),
                        source: entry.source.clone(),
                    });
                }
                remap.push(None);
                continue;
            }

            let scope_id = if let Some(sid) = entry.scope_id {
                if !valid_scopes.contains(&sid) {
                    return Err((RULE_CONFIG_INVALID, Some(idx)));
                }
                Some(sid)
            } else if let Some(pr) = prior_rule {
                pr.scope_id.filter(|sid| valid_scopes.contains(sid))
            } else {
                None
            };

            let base_fields_unchanged = prior_rule.is_some_and(|pr| {
                let mut a = pr.spec.to_direct_fields(0);
                a.version = 0;
                a.base_version = 0;
                let mut b = parsed.clone();
                b.version = 0;
                b.base_version = 0;
                a == b
            });

            let reject_action = if parsed.action == ACTION_ALLOW {
                false
            } else {
                match entry.reject_action {
                    Some(flag) => flag,
                    None => prior_rule
                        .is_some_and(|pr| pr.spec.action == CanonicalRuleAction::Reject),
                }
            };

            let structured_ext: Option<StructuredPredExtension> = match &entry.structured_pred {
                Some(val) => Some(
                    serde_json::from_value::<StructuredPredExtension>(val.clone())
                        .map_err(|_| (RULE_CONFIG_INVALID, Some(idx)))?,
                ),
                None => None,
            };

            let spec = if base_fields_unchanged && structured_ext.is_none() {
                let pr = prior_rule.unwrap();
                let mut cloned = pr.spec.clone();
                cloned.action = if parsed.action == ACTION_ALLOW {
                    CanonicalRuleAction::Allow
                } else if reject_action {
                    CanonicalRuleAction::Reject
                } else {
                    CanonicalRuleAction::Drop
                };
                if !entry.src_ip_lists.is_empty() {
                    cloned.src_ip_lists = entry.src_ip_lists.clone();
                }
                if !entry.dst_ip_lists.is_empty() {
                    cloned.dst_ip_lists = entry.dst_ip_lists.clone();
                }
                cloned
            } else {
                let mut built = CanonicalRuleSpec::from_direct_fields(&parsed, reject_action)
                    .map_err(|_| (RULE_CONFIG_INVALID, Some(idx)))?;
                if let Some(ext) = structured_ext {
                    built.app_protocols = ext.app_protocols;
                    built.domain_lists = ext.domain_lists;
                    built.sni_absent = ext.sni_absent;
                    built.ct_state = ext.ct_state;
                    built.flow_direction = ext.flow_direction;
                    built.expr = ext.expr;
                } else if let Some(pr) = prior_rule {
                    if parsed.expression_hex.is_none() && pr.spec.needs_structured_pred_extension()
                    {
                        built.app_protocols = pr.spec.app_protocols.clone();
                        built.domain_lists = pr.spec.domain_lists.clone();
                        built.sni_absent = pr.spec.sni_absent;
                        built.ct_state = pr.spec.ct_state;
                        built.flow_direction = pr.spec.flow_direction;
                        built.expr = pr.spec.expr.clone();
                    }
                }
                if !entry.src_ip_lists.is_empty() {
                    built.src_ip_lists = entry.src_ip_lists.clone();
                } else if let Some(pr) = prior_rule {
                    built.src_ip_lists = pr.spec.src_ip_lists.clone();
                }
                if !entry.dst_ip_lists.is_empty() {
                    built.dst_ip_lists = entry.dst_ip_lists.clone();
                } else if let Some(pr) = prior_rule {
                    built.dst_ip_lists = pr.spec.dst_ip_lists.clone();
                }
                if let Some(pr) = prior_rule {
                    built.reason_id = pr.spec.reason_id;
                }
                built
            };

            spec.validate()
                .map_err(|_| (RULE_CONFIG_INVALID, Some(idx)))?;
            let mut referenced_ip_lists = Vec::new();
            referenced_ip_lists.extend_from_slice(&spec.src_ip_lists);
            referenced_ip_lists.extend_from_slice(&spec.dst_ip_lists);
            if let Some(ex) = &spec.expr {
                ex.collect_ip_list_refs(&mut referenced_ip_lists, 1)
                    .map_err(|_| (RULE_CONFIG_INVALID, Some(idx)))?;
            }
            if referenced_ip_lists
                .iter()
                .any(|&id| (id as usize) >= ip_list_len)
            {
                return Err((RULE_CONFIG_INVALID, Some(idx)));
            }

            // If canonical-only attributes (`scope_id`, `reject_action`, `src_ip_lists`,
            // `dst_ip_lists`, `structured_pred`) changed on an existing version whose direct
            // fields were identical, advance the version ledger.
            if let Some(pr) = prior_rule {
                let canonical_attr_changed = pr.scope_id != scope_id || pr.spec != spec;
                if canonical_attr_changed && assigned == pr.version {
                    let slot = assigned >> 16;
                    let edit = assigned & 0xffff;
                    assigned = if edit < 0xffff {
                        let bumped = (slot << 16) | (edit + 1);
                        next.retained_versions.insert(slot, bumped);
                        bumped
                    } else {
                        next.allocate_new_version().map_err(|code| (code, Some(idx)))?
                    };
                }
            }

            if !seen_versions.insert(assigned) {
                return Err((RULE_CONFIG_CONFLICT, Some(idx)));
            }
            parsed.version = assigned;
            parsed.base_version = 0;

            let new_idx = next.rules.len() as u32;
            remap.push(Some(new_idx));
            next.rules.push(CanonicalRule {
                version: assigned,
                name: entry.name.clone(),
                source: entry.source.clone(),
                spec,
                scope_id,
            });
        }

        next.groups = doc.groups.clone();
        next.edges = doc
            .edges
            .iter()
            .copied()
            .map(|mut edge| {
                if edge[1] == RULE_CONFIG_KIND_RULE {
                    if let Some(Some(new_idx)) = remap.get(edge[2] as usize).copied() {
                        edge[2] = new_idx;
                    }
                }
                edge
            })
            .collect();
        next.bindings = doc
            .bindings
            .iter()
            .copied()
            .map(|mut binding| {
                if binding[2] == RULE_CONFIG_KIND_RULE {
                    if let Some(Some(new_idx)) = remap.get(binding[3] as usize).copied() {
                        binding[3] = new_idx;
                    }
                }
                binding
            })
            .collect();
        next.lists = doc
            .lists
            .iter()
            .map(|l| CanonicalDomainList {
                name: l.name.clone(),
                source: l.source.clone(),
                syntax: l.syntax,
                entries: l.entries.clone(),
            })
            .collect();
        next.saved_revision = next
            .saved_revision
            .checked_add(1)
            .ok_or((RULE_CONFIG_EXHAUSTED, None))?;
        *self = next;
        Ok(())
    }

    /// Toggle a first-class per-UID network gate `(uid, network_context, blocked)`.
    pub fn set_network_gate(
        &mut self,
        uid: u32,
        network_context: NetworkContext,
        blocked: bool,
    ) -> Result<u32, u32> {
        if uid == UID_ANY {
            return Err(RULE_CONFIG_INVALID);
        }
        let ctx_id = network_context.platform_id();
        // Remove any legacy inline rule representing this exact network gate so
        // there is never a stale duplicate, and remap all graph edge/binding
        // 0-based rule indices so group graphs never drift or dangle.
        let mut remap: Vec<Option<u32>> = Vec::with_capacity(self.rules.len());
        let mut kept_rules = Vec::with_capacity(self.rules.len());
        for r in self.rules.drain(..) {
            if r.spec.is_blocking_network_gate(uid, network_context) {
                remap.push(None);
            } else {
                let new_idx = kept_rules.len() as u32;
                remap.push(Some(new_idx));
                kept_rules.push(r);
            }
        }
        self.rules = kept_rules;
        self.edges.retain_mut(|edge| {
            // [parent_group, child_kind, child_index]
            if edge[1] == RULE_CONFIG_KIND_RULE {
                match remap.get(edge[2] as usize).copied().flatten() {
                    Some(new_idx) => {
                        edge[2] = new_idx;
                        true
                    }
                    None => false,
                }
            } else {
                true
            }
        });
        self.bindings.retain_mut(|binding| {
            // [binding_id, uid, target_kind, target_index, mode]
            if binding[2] == RULE_CONFIG_KIND_RULE {
                match remap.get(binding[3] as usize).copied().flatten() {
                    Some(new_idx) => {
                        binding[3] = new_idx;
                        true
                    }
                    None => false,
                }
            } else {
                true
            }
        });
        if blocked {
            if let Some(existing) = self
                .network_gates
                .iter_mut()
                .find(|g| g.uid == uid && g.network_context == ctx_id)
            {
                existing.blocked = true;
            } else {
                let version = self.allocate_new_version()?;
                self.network_gates.push(CanonicalNetworkGate {
                    version,
                    uid,
                    network_context: ctx_id,
                    blocked: true,
                    name: format!("network-gate-{uid}-{}", network_context.as_str()),
                    source: "control-network-gate".into(),
                });
            }
        } else {
            self.network_gates
                .retain(|g| !(g.uid == uid && g.network_context == ctx_id));
        }
        self.saved_revision = self
            .saved_revision
            .checked_add(1)
            .ok_or(RULE_CONFIG_EXHAUSTED)?;
        Ok(RULE_CONFIG_OK)
    }

    /// Clear all rules, graph, domain lists, IP lists, scopes, and network gates
    /// while preserving the persisted DNS routing configuration.
    pub fn clear_rules(&mut self) -> Result<(), u32> {
        self.rules.clear();
        self.groups.clear();
        self.edges.clear();
        self.bindings.clear();
        self.network_gates.clear();
        self.lists.clear();
        self.ip_lists.clear();
        self.scopes.clear();
        self.saved_revision = self
            .saved_revision
            .checked_add(1)
            .ok_or(RULE_CONFIG_EXHAUSTED)?;
        Ok(())
    }
}

pub const fn is_valid_rule_version(version: u64) -> bool {
    (version >> 16) != 0 && (version & 0xffff) != 0
}

pub fn format_ipv4_or_v6(family: u32, address: [u8; 16]) -> Option<String> {
    if family == IpFamily::V4.raw() {
        Some(Ipv4Addr::new(address[0], address[1], address[2], address[3]).to_string())
    } else if family == IpFamily::V6.raw() {
        Some(Ipv6Addr::from(address).to_string())
    } else {
        None
    }
}

pub fn parse_domain_match_mode(raw: u32) -> Option<DomainMatchMode> {
    DomainMatchMode::from_raw(raw)
}
