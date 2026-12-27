// SPDX-License-Identifier: AGPL-3.0-only
//! Canonical Rust-owned persistent policy model (`ADR-0011`).

use crate::rule_config::{
    DnsConfig, DnsEndpoint, DnsException, DnsRoute, DNS_MAX_ENDPOINTS, DNS_MAX_EXCEPTIONS,
    DNS_MAX_ROUTES, DOMAIN_NAME_BYTES,
};
use sakamoto_control_ipc::{
    l7_protocol_catalog_bit, l7_protocol_key_from_id, l7_protocol_or_signal_id_from_name, parse_dns_config_spec, parse_subject,
    validate_metadata_field, DirectRuleFields, DnsConfigSpec, DnsEndpointSpec, DnsEndpointState,
    DnsExceptionSpec, DnsRouteSpec, DnsSettingsV2, DnsTransport, DomainList, DomainListSyntax,
    DomainMatchMode, DomainSelectorV2, IpCidr, IpFamily, IpList, IpSelectorV2, NetworkContext,
    NetworkGateV2, PolicyRuleV2, PortRangeV2, ResourceScopeRefV2, RuleActionV2, RuleDirectionV2,
    RuleDocument, RuleDocumentV2, ScopeEntry, SubscriptionToggleV2, TargetPlatform,
    TransportProtocolV2, ACTION_ALLOW, ACTION_DROP, ACTION_REJECT, CONFIG_FORMAT_V2,
    DIRECTION_ANY, DIRECTION_FORWARD, DIRECTION_INPUT, DIRECTION_OUTPUT, DNS_DEFAULT_PORT,
    DOMAIN_MAX_ENTRIES, DOMAIN_MAX_LISTS, IFINDEX_ANY, NETWORK_ANY, PROTOCOL_ANY, PROTOCOL_ICMP,
    PROTOCOL_ICMPV6, PROTOCOL_ID_ECH_SEEN, PROTOCOL_ID_GRPC_SEEN, PROTOCOL_ID_QUIC_V2_SEEN,
    PROTOCOL_TCP, PROTOCOL_UDP, RULE_CONFIG_CONFLICT, RULE_CONFIG_EXHAUSTED, RULE_CONFIG_INVALID,
    RULE_CONFIG_KIND_RULE, RULE_CONFIG_LIMIT, RULE_CONFIG_MAX_BINDINGS, RULE_CONFIG_MAX_EDGES,
    RULE_CONFIG_MAX_GROUPS, RULE_CONFIG_MAX_RULES, RULE_CONFIG_MAX_SCOPES, RULE_CONFIG_OK,
    RULE_CONFIG_SCHEMA_V2, UID_ANY,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const CANONICAL_POLICY_SCHEMA: u32 = RULE_CONFIG_SCHEMA_V2;
pub const CANONICAL_POLICY_SCHEMA_V3: u32 = 3;
pub const IP_MAX_LISTS: usize = DOMAIN_MAX_LISTS;
pub const IP_MAX_ENTRIES: usize = DOMAIN_MAX_ENTRIES;
pub const MAX_EXPR_DEPTH: usize = 16;

fn default_true() -> bool {
    true
}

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
                    if protocol != PROTOCOL_TCP as u8
                        && protocol != PROTOCOL_UDP as u8
                        && protocol != PROTOCOL_ICMP as u8
                        && protocol != PROTOCOL_ICMPV6 as u8
                    {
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
                    if direction != DIRECTION_INPUT as u8
                        && direction != DIRECTION_FORWARD as u8
                        && direction != DIRECTION_OUTPUT as u8
                    {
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
                    let Ok(cid) = u16::try_from(id) else {
                        return Err("unknown application protocol catalog id".into());
                    };
                    if l7_protocol_catalog_bit(cid).is_none() {
                        return Err("unknown application protocol catalog id".into());
                    }
                    stack.push((Self::AppProtocol { catalog_id: cid }, 1));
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
                if *protocol != PROTOCOL_TCP as u8
                    && *protocol != PROTOCOL_UDP as u8
                    && *protocol != PROTOCOL_ICMP as u8
                    && *protocol != PROTOCOL_ICMPV6 as u8
                {
                    Err(format!("unsupported protocol {protocol}"))
                } else {
                    Ok(())
                }
            }
            Self::Direction { direction } => {
                if *direction != DIRECTION_INPUT as u8
                    && *direction != DIRECTION_FORWARD as u8
                    && *direction != DIRECTION_OUTPUT as u8
                {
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
                if l7_protocol_catalog_bit(*catalog_id).is_none() {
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub foreign_platform_inactive: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub observe: bool,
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
    pub extra_src_ports: Vec<CanonicalPortRange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_dst_ports: Vec<CanonicalPortRange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub app_protocols: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain_lists: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inline_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub src_ip_lists: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dst_ip_lists: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inline_src_ips: Vec<CanonicalCidr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inline_dst_ips: Vec<CanonicalCidr>,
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
        platform: TargetPlatform,
    ) -> Result<Self, String> {
        let bin = fields.to_binary()?;
        let action = if bin.action == ACTION_ALLOW {
            CanonicalRuleAction::Allow
        } else if bin.action == ACTION_REJECT {
            CanonicalRuleAction::Reject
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
        let subject = if bin.uid == UID_ANY {
            None
        } else {
            Some(platform.uid_subject(bin.uid))
        };
        Ok(Self {
            subject,
            foreign_platform_inactive: false,
            enabled: true,
            observe: false,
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
            extra_src_ports: Vec::new(),
            extra_dst_ports: Vec::new(),
            app_protocols,
            domain_lists,
            inline_domains: Vec::new(),
            src_ip_lists: Vec::new(),
            dst_ip_lists: Vec::new(),
            inline_src_ips: Vec::new(),
            inline_dst_ips: Vec::new(),
            sni_absent,
            ct_state,
            flow_direction,
            expr,
        })
    }

    pub fn to_structured_pred_extension(&self) -> StructuredPredExtension {
        // Export ONLY predicates that cannot be represented directly in top-level
        // `PolicyRuleV2` fields (`ct_state`, `flow_direction`, `expr`). Top-level
        // `l7_protocols`, `domain_selector`, and `sni_absent` stay authoritative so
        // editing them in V2 JSON cannot be resurrected by stale `structured_pred`.
        StructuredPredExtension {
            app_protocols: Vec::new(),
            domain_lists: Vec::new(),
            sni_absent: false,
            ct_state: self.ct_state,
            flow_direction: self.flow_direction,
            expr: self.expr.clone(),
        }
    }

    pub fn has_structured_pred_extension(&self) -> bool {
        self.ct_state.is_some() || self.flow_direction.is_some() || self.expr.is_some()
    }

    pub fn is_blocking_network_gate_subject(
        &self,
        subject: &str,
        network_context: NetworkContext,
    ) -> bool {
        self.subject.as_deref() == Some(subject)
            && self.enabled
            && !self.observe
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
            && self.extra_src_ports.is_empty()
            && self.extra_dst_ports.is_empty()
            && self.app_protocols.is_empty()
            && self.domain_lists.is_empty()
            && self.inline_domains.is_empty()
            && self.src_ip_lists.is_empty()
            && self.dst_ip_lists.is_empty()
            && self.inline_src_ips.is_empty()
            && self.inline_dst_ips.is_empty()
            && !self.sni_absent
            && self.ct_state.is_none()
            && self.flow_direction.is_none()
            && self.expr.is_none()
    }

    pub fn validate(&self) -> Result<(), String> {
        if let Some(subj) = self.subject.as_deref() {
            parse_subject(subj).map_err(|e| format!("invalid rule subject '{subj}': {e}"))?;
        }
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
            if p != PROTOCOL_TCP as u8
                && p != PROTOCOL_UDP as u8
                && p != PROTOCOL_ICMP as u8
                && p != PROTOCOL_ICMPV6 as u8
            {
                return Err(format!("invalid rule protocol {p}"));
            }
        }
        if let Some(d) = self.direction {
            if d != DIRECTION_INPUT as u8
                && d != DIRECTION_FORWARD as u8
                && d != DIRECTION_OUTPUT as u8
            {
                return Err(format!("invalid rule direction {d}"));
            }
        }
        if let Some(r) = &self.src_ports {
            r.validate()?;
        }
        if let Some(r) = &self.dst_ports {
            r.validate()?;
        }
        for r in self.extra_src_ports.iter().chain(self.extra_dst_ports.iter()) {
            r.validate()?;
        }
        for c in self.inline_src_ips.iter().chain(self.inline_dst_ips.iter()) {
            c.validate()?;
        }
        for &cid in &self.app_protocols {
            if l7_protocol_catalog_bit(cid).is_none() {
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
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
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
    pub subject: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub foreign_platform_inactive: bool,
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
        self.to_c_dns_config_with_flags(false)
    }

    pub fn to_c_dns_config_with_flags(
        &self,
        assoc_enforcement_enabled: bool,
    ) -> Result<DnsConfig, &'static str> {
        let mut out = DnsConfig::default();
        if assoc_enforcement_enabled {
            out.reserved2 |= sakamoto_product_native_sys::DNS_CONFIG_FLAG_ASSOC_ENFORCEMENT;
        }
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

/// Legacy schema=3 (`sakamoto-config-v1`) on-disk structures kept strictly for
/// lossless automatic startup migration to `CANONICAL_POLICY_SCHEMA = 4`.
#[derive(Clone, Debug, Deserialize)]
struct LegacyCanonicalRuleSpecV3 {
    uid: u32,
    priority: u32,
    #[serde(default)]
    order: u32,
    #[serde(default = "default_reason_id")]
    reason_id: u32,
    action: CanonicalRuleAction,
    #[serde(default)]
    family: Option<u8>,
    #[serde(default)]
    protocol: Option<u8>,
    #[serde(default)]
    direction: Option<u8>,
    #[serde(default)]
    network_context: Option<u32>,
    #[serde(default)]
    ifindex: Option<u32>,
    #[serde(default)]
    src_cidr: Option<CanonicalCidr>,
    #[serde(default)]
    dst_cidr: Option<CanonicalCidr>,
    #[serde(default)]
    src_ports: Option<CanonicalPortRange>,
    #[serde(default)]
    dst_ports: Option<CanonicalPortRange>,
    #[serde(default)]
    app_protocols: Vec<u16>,
    #[serde(default)]
    domain_lists: Vec<u32>,
    #[serde(default)]
    src_ip_lists: Vec<u32>,
    #[serde(default)]
    dst_ip_lists: Vec<u32>,
    #[serde(default)]
    sni_absent: bool,
    #[serde(default)]
    ct_state: Option<u8>,
    #[serde(default)]
    flow_direction: Option<u8>,
    #[serde(default)]
    expr: Option<CanonicalPredExpr>,
}

#[derive(Clone, Debug, Deserialize)]
struct LegacyCanonicalRuleV3 {
    version: u64,
    name: String,
    source: String,
    spec: LegacyCanonicalRuleSpecV3,
    #[serde(default)]
    scope_id: Option<u32>,
}

#[derive(Clone, Debug, Deserialize)]
struct LegacyCanonicalNetworkGateV3 {
    version: u64,
    uid: u32,
    network_context: u32,
    blocked: bool,
    #[serde(default)]
    name: String,
    #[serde(default)]
    source: String,
}

#[derive(Clone, Debug, Deserialize)]
struct LegacyCanonicalPolicyConfigV3 {
    schema: u32,
    saved_revision: u64,
    version_high_watermark: u64,
    #[serde(default)]
    retained_versions: BTreeMap<u64, u64>,
    #[serde(default)]
    rules: Vec<LegacyCanonicalRuleV3>,
    #[serde(default)]
    groups: Vec<u32>,
    #[serde(default)]
    edges: Vec<[u32; 3]>,
    #[serde(default)]
    bindings: Vec<[u32; 5]>,
    #[serde(default)]
    network_gates: Vec<LegacyCanonicalNetworkGateV3>,
    #[serde(default)]
    lists: Vec<CanonicalDomainList>,
    #[serde(default)]
    ip_lists: Vec<CanonicalIpList>,
    #[serde(default)]
    scopes: Vec<CanonicalResourceScope>,
    #[serde(default)]
    dns: CanonicalDnsConfig,
}

fn parse_canonical_cidr(raw: &str) -> Result<CanonicalCidr, String> {
    let parsed = IpCidr::parse(raw).map_err(|_| format!("invalid CIDR '{raw}'"))?;
    match parsed.family {
        IpFamily::V4 => {
            let ip: [u8; 4] = parsed.address[..4].try_into().unwrap();
            CanonicalCidr::V4 {
                addr: Ipv4Addr::from(ip),
                prefix: parsed.prefix as u8,
            }
            .normalized()
        }
        IpFamily::V6 => CanonicalCidr::V6 {
            addr: Ipv6Addr::from(parsed.address),
            prefix: parsed.prefix as u8,
        }
        .normalized(),
        IpFamily::Any => Err(format!("invalid wildcard CIDR '{raw}'")),
    }
}

/// Maximum number of per-subject network gates allowed in canonical policy.
pub const NETWORK_GATES_MAX_ENTRIES: usize = 4096;

/// Canonical persistent policy configuration owned by the privileged Rust
/// control plane (`ADR-0011` / `ADR-0014`, `CANONICAL_POLICY_SCHEMA = 4`).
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
    pub subscriptions: Vec<SubscriptionToggleV2>,
    #[serde(default)]
    pub dns: CanonicalDnsConfig,
    #[serde(default, skip_serializing_if = "is_false")]
    pub dns_assoc_enforcement_enabled: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub forward_protection_enabled: bool,
    #[serde(default = "default_true")]
    pub over_budget_fail_closed: bool,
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
            subscriptions: Vec::new(),
            dns: CanonicalDnsConfig::Off,
            dns_assoc_enforcement_enabled: false,
            forward_protection_enabled: false,
            over_budget_fail_closed: true,
        }
    }

    /// Parse stored canonical JSON, automatically and losslessly migrating
    /// `schema = 3` (`sakamoto-config-v1`) to `CANONICAL_POLICY_SCHEMA = 4`.
    /// Returns `(config, migrated)`.
    pub fn parse_or_migrate(text: &str, platform: TargetPlatform) -> Result<(Self, bool), String> {
        let value: serde_json::Value =
            serde_json::from_str(text).map_err(|e| format!("parse json: {e}"))?;
        let Some(schema) = value.get("schema").and_then(|v| v.as_u64()) else {
            return Err("canonical policy missing integer 'schema' field".into());
        };
        if schema == u64::from(CANONICAL_POLICY_SCHEMA) {
            let mut parsed: Self =
                serde_json::from_value(value).map_err(|e| format!("parse schema 4: {e}"))?;
            parsed.refresh_foreign_flags(platform);
            parsed.validate_stored()?;
            return Ok((parsed, false));
        }
        if schema == u64::from(CANONICAL_POLICY_SCHEMA_V3) {
            let legacy: LegacyCanonicalPolicyConfigV3 =
                serde_json::from_value(value).map_err(|e| format!("parse schema 3: {e}"))?;
            if legacy.schema != CANONICAL_POLICY_SCHEMA_V3 {
                return Err("schema mismatch in legacy v3 policy".into());
            }
            let migrated = Self::from_legacy_v3(legacy, platform)?;
            migrated.validate_stored()?;
            return Ok((migrated, true));
        }
        Err(format!(
            "unsupported canonical policy schema {schema} (expected {CANONICAL_POLICY_SCHEMA} or {CANONICAL_POLICY_SCHEMA_V3})"
        ))
    }

    fn from_legacy_v3(
        legacy: LegacyCanonicalPolicyConfigV3,
        platform: TargetPlatform,
    ) -> Result<Self, String> {
        let mut rules = Vec::with_capacity(legacy.rules.len());
        let mut consumed_bindings = HashSet::new();
        let mut standard_present = false;
        let mut standard_action: Option<RuleActionV2> = None;
        let mut standard_observe = false;
        for (idx, r) in legacy.rules.into_iter().enumerate() {
            let mut subject = if r.spec.uid == UID_ANY {
                None
            } else {
                Some(platform.uid_subject(r.spec.uid))
            };
            let observe_bindings: Vec<(usize, u32)> = legacy
                .bindings
                .iter()
                .enumerate()
                .filter_map(|(bidx, b)| {
                    (b[2] == RULE_CONFIG_KIND_RULE
                        && b[3] == idx as u32
                        && b[4] == sakamoto_control_ipc::RULE_CONFIG_MODE_OBSERVE)
                        .then_some((bidx, b[1]))
                })
                .collect();
            let has_observe_binding = !observe_bindings.is_empty();
            let has_enforce_binding = legacy.bindings.iter().any(|b| {
                b[2] == RULE_CONFIG_KIND_RULE
                    && b[3] == idx as u32
                    && b[4] == sakamoto_control_ipc::RULE_CONFIG_MODE_ENFORCE
            });
            let referenced_by_edge = legacy
                .edges
                .iter()
                .any(|e| e[1] == RULE_CONFIG_KIND_RULE && e[2] == idx as u32);
            let observe = if r.spec.uid == UID_ANY && has_observe_binding && !has_enforce_binding {
                if !referenced_by_edge
                    && observe_bindings.len() == 1
                    && observe_bindings[0].1 != UID_ANY
                {
                    subject = Some(platform.uid_subject(observe_bindings[0].1));
                    consumed_bindings.insert(observe_bindings[0].0);
                }
                true
            } else {
                false
            };
            if r.source == sakamoto_control_ipc::STANDARD_PACK_SOURCE
                || r.source == sakamoto_control_ipc::LEGACY_STANDARD_PACK_SOURCE
            {
                standard_present = true;
                standard_action = Some(match r.spec.action {
                    CanonicalRuleAction::Allow => RuleActionV2::Allow,
                    CanonicalRuleAction::Drop => RuleActionV2::Block,
                    CanonicalRuleAction::Reject => RuleActionV2::Reject,
                });
                standard_observe = has_observe_binding;
            }
            rules.push(CanonicalRule {
                id: format!("r-{}", idx + 1),
                version: r.version,
                name: r.name,
                source: r.source,
                spec: CanonicalRuleSpec {
                    subject,
                    foreign_platform_inactive: false,
                    enabled: true,
                    observe,
                    priority: r.spec.priority,
                    order: r.spec.order,
                    reason_id: r.spec.reason_id,
                    action: r.spec.action,
                    family: r.spec.family,
                    protocol: r.spec.protocol,
                    direction: r.spec.direction,
                    network_context: r.spec.network_context,
                    ifindex: r.spec.ifindex,
                    src_cidr: r.spec.src_cidr,
                    dst_cidr: r.spec.dst_cidr,
                    src_ports: r.spec.src_ports,
                    dst_ports: r.spec.dst_ports,
                    extra_src_ports: Vec::new(),
                    extra_dst_ports: Vec::new(),
                    app_protocols: r.spec.app_protocols,
                    domain_lists: r.spec.domain_lists,
                    inline_domains: Vec::new(),
                    src_ip_lists: r.spec.src_ip_lists,
                    dst_ip_lists: r.spec.dst_ip_lists,
                    inline_src_ips: Vec::new(),
                    inline_dst_ips: Vec::new(),
                    sni_absent: r.spec.sni_absent,
                    ct_state: r.spec.ct_state,
                    flow_direction: r.spec.flow_direction,
                    expr: r.spec.expr,
                },
                scope_id: r.scope_id,
            });
        }
        let mut network_gates = Vec::with_capacity(legacy.network_gates.len());
        for g in legacy.network_gates {
            if g.uid == UID_ANY {
                return Err("legacy network gate has UID_ANY".into());
            }
            network_gates.push(CanonicalNetworkGate {
                version: g.version,
                subject: platform.uid_subject(g.uid),
                foreign_platform_inactive: false,
                network_context: g.network_context,
                blocked: g.blocked,
                name: g.name,
                source: g.source,
            });
        }
        let mut subscriptions = Vec::new();
        if standard_present {
            subscriptions.push(SubscriptionToggleV2 {
                id: sakamoto_control_ipc::STANDARD_PACK_SOURCE.to_string(),
                enabled: true,
                action: standard_action,
                observe: standard_observe,
            });
        }
        let bindings = legacy
            .bindings
            .into_iter()
            .enumerate()
            .filter_map(|(bidx, b)| (!consumed_bindings.contains(&bidx)).then_some(b))
            .collect();
        Ok(Self {
            schema: CANONICAL_POLICY_SCHEMA,
            saved_revision: legacy.saved_revision,
            version_high_watermark: legacy.version_high_watermark,
            retained_versions: legacy.retained_versions,
            rules,
            groups: legacy.groups,
            edges: legacy.edges,
            bindings,
            network_gates,
            lists: legacy.lists,
            ip_lists: legacy.ip_lists,
            scopes: legacy.scopes,
            subscriptions,
            dns: legacy.dns,
            dns_assoc_enforcement_enabled: false,
            forward_protection_enabled: false,
            over_budget_fail_closed: true,
        })
    }

    pub fn refresh_foreign_flags(&mut self, platform: TargetPlatform) {
        for r in &mut self.rules {
            r.spec.foreign_platform_inactive = r
                .spec
                .subject
                .as_deref()
                .and_then(|s| parse_subject(s).ok())
                .is_some_and(|p| p.is_foreign_for(platform));
        }
        for g in &mut self.network_gates {
            g.foreign_platform_inactive = parse_subject(&g.subject)
                .ok()
                .is_some_and(|p| p.is_foreign_for(platform));
        }
    }

    pub fn to_c_dns_config(&self) -> Result<DnsConfig, &'static str> {
        self.dns
            .to_c_dns_config_with_flags(self.dns_assoc_enforcement_enabled)
    }

    /// Return known `subject_id -> canonical subject` mappings referenced by rules
    /// and network gates (used by ObservationStore reverse attribution).
    pub fn known_subject_map(&self) -> HashMap<u64, String> {
        let mut out = HashMap::new();
        for r in &self.rules {
            if let Some(s) = r.spec.subject.as_deref() {
                if let Ok(parsed) = parse_subject(s) {
                    out.entry(parsed.subject_id())
                        .or_insert_with(|| parsed.canonical());
                }
            }
        }
        for g in &self.network_gates {
            if let Ok(parsed) = parse_subject(&g.subject) {
                out.entry(parsed.subject_id())
                    .or_insert_with(|| parsed.canonical());
            }
        }
        out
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
            || self.network_gates.len() > NETWORK_GATES_MAX_ENTRIES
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
            if gate.version == 0 || !is_valid_rule_version(gate.version) {
                return Err(format!("network_gate[{i}] invalid version"));
            }
            parse_subject(&gate.subject)
                .map_err(|e| format!("network_gate[{i}] invalid subject '{}': {e}", gate.subject))?;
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
        self.to_c_dns_config().map_err(|e| format!("dns: {e}"))?;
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
            .chain(
                self.network_gates
                    .iter()
                    .filter(|g| g.blocked)
                    .map(|g| g.version),
            )
            .max()
            .unwrap_or(0)
    }

    /// All live rule versions (general rules followed by active network gates).
    pub fn active_versions(&self) -> Vec<u64> {
        let mut versions: Vec<u64> = self
            .rules
            .iter()
            .filter(|r| r.spec.enabled && !r.spec.foreign_platform_inactive)
            .map(|r| r.version)
            .collect();
        for g in &self.network_gates {
            if g.blocked && !g.foreign_platform_inactive {
                versions.push(g.version);
            }
        }
        versions
    }

    /// Project canonical state into the single-track structured `sakamoto-config-v2`
    /// document (`CANONICAL_POLICY_SCHEMA = 4`) exchanged with `rules.export`, UI, and CLI.
    pub fn to_rule_document(&self) -> RuleDocumentV2 {
        let mut rules = Vec::with_capacity(self.rules.len());
        for (idx, r) in self.rules.iter().enumerate() {
            let direction = match r.spec.direction.map(u32::from) {
                Some(DIRECTION_INPUT) => RuleDirectionV2::Inbound,
                Some(DIRECTION_FORWARD) => RuleDirectionV2::Forward,
                Some(DIRECTION_OUTPUT) => RuleDirectionV2::Outbound,
                _ => RuleDirectionV2::Any,
            };
            let transport = match r.spec.protocol.map(u32::from) {
                Some(PROTOCOL_TCP) => Some(TransportProtocolV2::Tcp),
                Some(PROTOCOL_UDP) => Some(TransportProtocolV2::Udp),
                Some(PROTOCOL_ICMP) => Some(TransportProtocolV2::Icmp),
                Some(PROTOCOL_ICMPV6) => Some(TransportProtocolV2::Icmpv6),
                _ => None,
            };
            let mut src_ports = Vec::new();
            if let Some(p) = r.spec.src_ports {
                src_ports.push(PortRangeV2 {
                    start: p.first,
                    end: p.last,
                });
            }
            for p in &r.spec.extra_src_ports {
                src_ports.push(PortRangeV2 {
                    start: p.first,
                    end: p.last,
                });
            }
            let mut dst_ports = Vec::new();
            if let Some(p) = r.spec.dst_ports {
                dst_ports.push(PortRangeV2 {
                    start: p.first,
                    end: p.last,
                });
            }
            for p in &r.spec.extra_dst_ports {
                dst_ports.push(PortRangeV2 {
                    start: p.first,
                    end: p.last,
                });
            }
            let domain_list_names: Vec<String> = r
                .spec
                .domain_lists
                .iter()
                .filter_map(|&lid| self.lists.get(lid as usize).map(|l| l.name.clone()))
                .collect();
            let domain_selector = if !domain_list_names.is_empty()
                || !r.spec.inline_domains.is_empty()
                || r.spec.sni_absent
            {
                Some(DomainSelectorV2 {
                    list_names: domain_list_names,
                    domains: r.spec.inline_domains.clone(),
                    sni_absent: r.spec.sni_absent,
                })
            } else {
                None
            };
            let mut src_cidrs: Vec<String> = r
                .spec
                .src_cidr
                .iter()
                .map(|c| c.format_cidr())
                .chain(r.spec.inline_src_ips.iter().map(|c| c.format_cidr()))
                .collect();
            src_cidrs.dedup();
            let src_list_names: Vec<String> = r
                .spec
                .src_ip_lists
                .iter()
                .filter_map(|&lid| self.ip_lists.get(lid as usize).map(|l| l.name.clone()))
                .collect();
            let src_ip_selector = if !src_list_names.is_empty() || !src_cidrs.is_empty() {
                Some(IpSelectorV2 {
                    list_names: src_list_names,
                    cidrs: src_cidrs,
                })
            } else {
                None
            };
            let mut dst_cidrs: Vec<String> = r
                .spec
                .dst_cidr
                .iter()
                .map(|c| c.format_cidr())
                .chain(r.spec.inline_dst_ips.iter().map(|c| c.format_cidr()))
                .collect();
            dst_cidrs.dedup();
            let dst_list_names: Vec<String> = r
                .spec
                .dst_ip_lists
                .iter()
                .filter_map(|&lid| self.ip_lists.get(lid as usize).map(|l| l.name.clone()))
                .collect();
            let dst_ip_selector = if !dst_list_names.is_empty() || !dst_cidrs.is_empty() {
                Some(IpSelectorV2 {
                    list_names: dst_list_names,
                    cidrs: dst_cidrs,
                })
            } else {
                None
            };

            let mut l7_protocols = Vec::new();
            let mut ech_only = false;
            let mut quic_v2 = false;
            let mut grpc = false;
            for &cid in &r.spec.app_protocols {
                match cid {
                    PROTOCOL_ID_ECH_SEEN => ech_only = true,
                    PROTOCOL_ID_QUIC_V2_SEEN => quic_v2 = true,
                    PROTOCOL_ID_GRPC_SEEN => grpc = true,
                    other => {
                        if let Some(key) = l7_protocol_key_from_id(other) {
                            l7_protocols.push(key.to_string());
                        }
                    }
                }
            }

            let action = match r.spec.action {
                CanonicalRuleAction::Allow => RuleActionV2::Allow,
                CanonicalRuleAction::Drop => RuleActionV2::Block,
                CanonicalRuleAction::Reject => RuleActionV2::Reject,
            };

            let structured_pred = if r.spec.has_structured_pred_extension() {
                serde_json::to_value(r.spec.to_structured_pred_extension()).ok()
            } else {
                None
            };

            rules.push(PolicyRuleV2 {
                id: if r.id.is_empty() {
                    format!("r-{}", idx + 1)
                } else {
                    r.id.clone()
                },
                name: r.name.clone(),
                source: r.source.clone(),
                enabled: r.spec.enabled,
                priority: r.spec.priority,
                order: r.spec.order,
                subject: r.spec.subject.clone(),
                foreign_platform_inactive: r.spec.foreign_platform_inactive,
                direction,
                family: r.spec.family.and_then(|f| match f {
                    4 => Some(IpFamily::V4),
                    6 => Some(IpFamily::V6),
                    _ => None,
                }),
                network_context: r.spec.network_context,
                ifindex: r.spec.ifindex,
                transport,
                src_ports,
                dst_ports,
                domain_selector,
                src_ip_selector,
                dst_ip_selector,
                l7_protocols,
                ech_only,
                quic_v2,
                grpc,
                action,
                observe: r.spec.observe,
                network_gate: false,
                resource_scope: r
                    .scope_id
                    .map(|scope_id| ResourceScopeRefV2::ById { scope_id }),
                legacy_expression_hex: None,
                structured_pred,
                legacy_version: Some(r.version),
                legacy_base_version: None,
            });
        }

        let network_gates: Vec<NetworkGateV2> = self
            .network_gates
            .iter()
            .filter_map(|g| {
                NetworkContext::from_platform_id(g.network_context).map(|ctx| NetworkGateV2 {
                    subject: g.subject.clone(),
                    network_context: ctx,
                    blocked: g.blocked,
                    name: g.name.clone(),
                    foreign_platform_inactive: g.foreign_platform_inactive,
                })
            })
            .collect();

        RuleDocumentV2 {
            format: CONFIG_FORMAT_V2.to_string(),
            schema: CANONICAL_POLICY_SCHEMA,
            rules,
            domain_lists: self
                .lists
                .iter()
                .map(|l| DomainList {
                    name: l.name.clone(),
                    source: l.source.clone(),
                    syntax: l.syntax,
                    entries: l.entries.clone(),
                })
                .collect(),
            ip_lists: self
                .ip_lists
                .iter()
                .map(|l| IpList {
                    name: l.name.clone(),
                    source: l.source.clone(),
                    entries: l.entries.iter().map(|c| c.format_cidr()).collect(),
                })
                .collect(),
            scopes: self
                .scopes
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
            network_gates,
            subscriptions: self.subscriptions.clone(),
            dns: Some(DnsSettingsV2 {
                spec: self.dns.to_spec(),
                assoc_enforcement_enabled: self.dns_assoc_enforcement_enabled,
            }),
            forward_protection_enabled: self.forward_protection_enabled,
            over_budget_fail_closed: self.over_budget_fail_closed,
            groups: self.groups.clone(),
            edges: self.edges.clone(),
            bindings: self.bindings.clone(),
        }
    }

    /// Allocate a brand new 64-bit rule version `(next_slot << 16) | 1`.
    pub fn allocate_new_version(&mut self) -> Result<u64, u32> {
        let next_slot = self
            .version_high_watermark
            .checked_add(1)
            .ok_or(RULE_CONFIG_EXHAUSTED)?;
        if next_slot == 0 || next_slot > 0x0000_ffff_ffff_ffff {
            return Err(RULE_CONFIG_EXHAUSTED);
        }
        self.version_high_watermark = next_slot;
        let version = (next_slot << 16) | 1;
        self.retained_versions.insert(next_slot, version);
        Ok(version)
    }

    fn assign_canonical_version(
        &mut self,
        incoming_version: u64,
        incoming_base_version: u64,
        unchanged_match: bool,
    ) -> Result<u64, u32> {
        if incoming_base_version != 0 {
            if !is_valid_rule_version(incoming_base_version) {
                return Err(RULE_CONFIG_INVALID);
            }
            let slot = incoming_base_version >> 16;
            let retained = self.retained_versions.get(&slot).copied();
            if retained != Some(incoming_base_version) {
                return Err(RULE_CONFIG_CONFLICT);
            }
            if unchanged_match {
                return Ok(incoming_base_version);
            }
            let edit = incoming_base_version & 0xffff;
            if edit < 0xffff {
                let bumped = (slot << 16) | (edit + 1);
                self.retained_versions.insert(slot, bumped);
                return Ok(bumped);
            }
            return self.allocate_new_version();
        }
        if incoming_version != 0 {
            if !is_valid_rule_version(incoming_version) {
                return Err(RULE_CONFIG_INVALID);
            }
            let slot = incoming_version >> 16;
            if let Some(&retained) = self.retained_versions.get(&slot) {
                if incoming_version < retained {
                    return Err(RULE_CONFIG_CONFLICT);
                }
                if incoming_version == retained {
                    if unchanged_match {
                        return Ok(incoming_version);
                    }
                    let edit = incoming_version & 0xffff;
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
            self.retained_versions.insert(slot, incoming_version);
            return Ok(incoming_version);
        }
        self.allocate_new_version()
    }

    /// Compatibility wrapper converting a v1 `RuleDocument` into `RuleDocumentV2`
    /// and applying it for the current host platform.
    pub fn apply_rule_document(&mut self, doc: &RuleDocument) -> Result<(), (u32, Option<usize>)> {
        let platform = TargetPlatform::current();
        let v2 = RuleDocumentV2::from_v1(doc, platform).map_err(|_| (RULE_CONFIG_INVALID, None))?;
        self.apply_rule_document_v2(&v2, platform)
    }

    /// Replace canonical state from a validated `RuleDocumentV2`, updating the
    /// 64-bit rule version ledger, normalizing subjects, computing
    /// `foreign_platform_inactive`, materializing inline scopes, and updating
    /// DNS/forward-protection settings when present.
    pub fn apply_rule_document_v2(
        &mut self,
        doc: &RuleDocumentV2,
        platform: TargetPlatform,
    ) -> Result<(), (u32, Option<usize>)> {
        let mut normalized_doc = doc.clone();
        normalized_doc
            .validate_and_normalize(platform)
            .map_err(|_| (RULE_CONFIG_INVALID, None))?;

        let mut prior_rules_by_version: HashMap<u64, &CanonicalRule> = HashMap::new();
        let mut prior_rules_by_id: HashMap<&str, &CanonicalRule> = HashMap::new();
        for r in &self.rules {
            prior_rules_by_version.insert(r.version, r);
            if !r.id.is_empty() {
                prior_rules_by_id.insert(r.id.as_str(), r);
            }
        }
        let mut prior_gates_by_key: HashMap<(String, u32), &CanonicalNetworkGate> = HashMap::new();
        let mut prior_gates_by_version: HashMap<u64, &CanonicalNetworkGate> = HashMap::new();
        for g in &self.network_gates {
            prior_gates_by_key.insert((g.subject.clone(), g.network_context), g);
            prior_gates_by_version.insert(g.version, g);
        }

        let mut referenced_rule_indices: HashSet<usize> = HashSet::new();
        for edge in &normalized_doc.edges {
            if edge[1] == RULE_CONFIG_KIND_RULE {
                referenced_rule_indices.insert(edge[2] as usize);
            }
        }
        for binding in &normalized_doc.bindings {
            if binding[2] == RULE_CONFIG_KIND_RULE {
                referenced_rule_indices.insert(binding[3] as usize);
            }
        }

        let mut next = self.clone();
        next.schema = CANONICAL_POLICY_SCHEMA;
        next.rules.clear();
        next.network_gates.clear();
        let mut seen_network_gates: HashSet<(String, u32)> = HashSet::new();

        // 1. Named scopes + pre-scanned explicit inline scope IDs.
        let mut seen_scopes: HashMap<u32, CanonicalResourceScope> = HashMap::new();
        let mut next_scopes: Vec<CanonicalResourceScope> =
            Vec::with_capacity(normalized_doc.scopes.len());
        let mut used_scope_ids: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
        for s in &normalized_doc.scopes {
            if s.scope_id == 0
                || s.mode > 1
                || s.flags != 0
                || (s.rate_bps == 0) != (s.burst_bytes == 0)
                || s.burst_bytes > u64::from(u32::MAX)
                || (s.rate_bps == 0 && s.quota_bytes == 0 && s.max_conns == 0)
            {
                return Err((RULE_CONFIG_INVALID, None));
            }
            let scope = CanonicalResourceScope {
                scope_id: s.scope_id,
                mode: s.mode,
                rate_bps: s.rate_bps,
                burst_bytes: s.burst_bytes,
                quota_bytes: s.quota_bytes,
                max_conns: s.max_conns,
                flags: s.flags,
            };
            if seen_scopes.insert(s.scope_id, scope.clone()).is_some() {
                return Err((RULE_CONFIG_INVALID, None));
            }
            used_scope_ids.insert(s.scope_id);
            next_scopes.push(scope);
        }
        // Pre-scan explicit inline scope IDs across all rules so earlier
        // auto-assigned inline scopes never collide with later explicit IDs
        // or overflow when an explicit scope uses u32::MAX.
        for r in &normalized_doc.rules {
            if let Some(ResourceScopeRefV2::Inline(spec)) = &r.resource_scope {
                if let Some(explicit) = spec.scope_id.filter(|&id| id != 0) {
                    used_scope_ids.insert(explicit);
                }
            }
        }
        let mut next_auto_scope_id: u32 = 1;

        // 2. Domain lists (name -> index map).
        let mut domain_list_name_to_idx: HashMap<String, u32> = HashMap::new();
        next.lists = Vec::with_capacity(normalized_doc.domain_lists.len());
        for (i, l) in normalized_doc.domain_lists.iter().enumerate() {
            domain_list_name_to_idx.insert(l.name.clone(), i as u32);
            next.lists.push(CanonicalDomainList {
                name: l.name.clone(),
                source: l.source.clone(),
                syntax: l.syntax,
                entries: l.entries.clone(),
            });
        }

        // 3. IP lists (name -> index map).
        let mut ip_list_name_to_idx: HashMap<String, u32> = HashMap::new();
        next.ip_lists = Vec::with_capacity(normalized_doc.ip_lists.len());
        let mut total_ip_entries = 0usize;
        for (i, l) in normalized_doc.ip_lists.iter().enumerate() {
            total_ip_entries = total_ip_entries.saturating_add(l.entries.len());
            if total_ip_entries > IP_MAX_ENTRIES {
                return Err((RULE_CONFIG_INVALID, None));
            }
            let mut entries = Vec::with_capacity(l.entries.len());
            for raw in &l.entries {
                entries.push(parse_canonical_cidr(raw).map_err(|_| (RULE_CONFIG_INVALID, None))?);
            }
            ip_list_name_to_idx.insert(l.name.clone(), i as u32);
            next.ip_lists.push(CanonicalIpList {
                name: l.name.clone(),
                source: l.source.clone(),
                entries,
            });
        }
        let ip_list_len = next.ip_lists.len();

        // 4. Rules (including converting unreferenced legacy `network_gate: true` rules).
        let mut seen_versions = HashSet::new();
        let mut remap: Vec<Option<u32>> = Vec::with_capacity(normalized_doc.rules.len());
        for (idx, r) in normalized_doc.rules.iter().enumerate() {
            let prior_key = r
                .legacy_base_version
                .filter(|&v| v != 0)
                .or_else(|| r.legacy_version.filter(|&v| v != 0));
            let prior_rule = prior_key
                .and_then(|k| prior_rules_by_version.get(&k).copied())
                .or_else(|| prior_rules_by_id.get(r.id.as_str()).copied());

            // Resolve scope_id (named or inline).
            let scope_id = match &r.resource_scope {
                None => None,
                Some(ResourceScopeRefV2::ById { scope_id: sid }) => {
                    if !seen_scopes.contains_key(sid) {
                        return Err((RULE_CONFIG_INVALID, Some(idx)));
                    }
                    Some(*sid)
                }
                Some(ResourceScopeRefV2::Inline(spec)) => {
                    if spec.mode > 1
                        || spec.flags != 0
                        || (spec.rate_bps == 0) != (spec.burst_bytes == 0)
                        || spec.burst_bytes > u64::from(u32::MAX)
                        || (spec.rate_bps == 0 && spec.quota_bytes == 0 && spec.max_conns == 0)
                    {
                        return Err((RULE_CONFIG_INVALID, Some(idx)));
                    }
                    let sid = if let Some(explicit) = spec.scope_id {
                        if explicit == 0 {
                            return Err((RULE_CONFIG_INVALID, Some(idx)));
                        }
                        let candidate = CanonicalResourceScope {
                            scope_id: explicit,
                            mode: spec.mode,
                            rate_bps: spec.rate_bps,
                            burst_bytes: spec.burst_bytes,
                            quota_bytes: spec.quota_bytes,
                            max_conns: spec.max_conns,
                            flags: spec.flags,
                        };
                        if let Some(existing) = seen_scopes.get(&explicit) {
                            if existing != &candidate {
                                return Err((RULE_CONFIG_INVALID, Some(idx)));
                            }
                        } else {
                            if next_scopes.len() >= RULE_CONFIG_MAX_SCOPES {
                                return Err((RULE_CONFIG_LIMIT, Some(idx)));
                            }
                            seen_scopes.insert(explicit, candidate.clone());
                            used_scope_ids.insert(explicit);
                            next_scopes.push(candidate);
                        }
                        explicit
                    } else {
                        if next_scopes.len() >= RULE_CONFIG_MAX_SCOPES {
                            return Err((RULE_CONFIG_LIMIT, Some(idx)));
                        }
                        let mut cand = next_auto_scope_id;
                        while used_scope_ids.contains(&cand) {
                            cand = cand
                                .checked_add(1)
                                .ok_or((RULE_CONFIG_LIMIT, Some(idx)))?;
                        }
                        let allocated = cand;
                        used_scope_ids.insert(allocated);
                        next_auto_scope_id = allocated.saturating_add(1);
                        let candidate = CanonicalResourceScope {
                            scope_id: allocated,
                            mode: spec.mode,
                            rate_bps: spec.rate_bps,
                            burst_bytes: spec.burst_bytes,
                            quota_bytes: spec.quota_bytes,
                            max_conns: spec.max_conns,
                            flags: spec.flags,
                        };
                        seen_scopes.insert(allocated, candidate.clone());
                        next_scopes.push(candidate);
                        allocated
                    };
                    Some(sid)
                }
            };

            let action = match r.action {
                RuleActionV2::Allow => CanonicalRuleAction::Allow,
                RuleActionV2::Block => CanonicalRuleAction::Drop,
                RuleActionV2::Reject => CanonicalRuleAction::Reject,
            };
            let protocol = r.transport.and_then(|t| match t {
                TransportProtocolV2::Any => None,
                TransportProtocolV2::Tcp => Some(PROTOCOL_TCP as u8),
                TransportProtocolV2::Udp => Some(PROTOCOL_UDP as u8),
                TransportProtocolV2::Icmp => Some(PROTOCOL_ICMP as u8),
                TransportProtocolV2::Icmpv6 => Some(PROTOCOL_ICMPV6 as u8),
                TransportProtocolV2::Raw(p) if p != 0 => Some(p),
                TransportProtocolV2::Raw(_) => None,
            });
            let direction = match r.direction {
                RuleDirectionV2::Any => None,
                RuleDirectionV2::Inbound => Some(DIRECTION_INPUT as u8),
                RuleDirectionV2::Forward => Some(DIRECTION_FORWARD as u8),
                RuleDirectionV2::Outbound => Some(DIRECTION_OUTPUT as u8),
            };

            let mut src_ports_iter = r.src_ports.iter().map(|p| CanonicalPortRange {
                first: p.start,
                last: p.end,
            });
            let src_ports = src_ports_iter.next();
            let extra_src_ports: Vec<CanonicalPortRange> = src_ports_iter.collect();

            let mut dst_ports_iter = r.dst_ports.iter().map(|p| CanonicalPortRange {
                first: p.start,
                last: p.end,
            });
            let dst_ports = dst_ports_iter.next();
            let extra_dst_ports: Vec<CanonicalPortRange> = dst_ports_iter.collect();

            let mut domain_lists = Vec::new();
            let mut inline_domains = Vec::new();
            let mut sni_absent = false;
            if let Some(sel) = &r.domain_selector {
                sni_absent = sel.sni_absent;
                inline_domains = sel.domains.clone();
                for name in &sel.list_names {
                    let lid = if let Some(&id) = domain_list_name_to_idx.get(name) {
                        id
                    } else if let Some(rest) = name.strip_prefix('#') {
                        rest.parse::<u32>()
                            .map_err(|_| (RULE_CONFIG_INVALID, Some(idx)))?
                    } else {
                        return Err((RULE_CONFIG_INVALID, Some(idx)));
                    };
                    domain_lists.push(lid);
                }
            }

            let mut src_ip_lists = Vec::new();
            let mut src_cidrs = Vec::new();
            if let Some(sel) = &r.src_ip_selector {
                for name in &sel.list_names {
                    let lid = if let Some(&id) = ip_list_name_to_idx.get(name) {
                        id
                    } else if let Some(rest) = name.strip_prefix('#') {
                        rest.parse::<u32>()
                            .map_err(|_| (RULE_CONFIG_INVALID, Some(idx)))?
                    } else {
                        return Err((RULE_CONFIG_INVALID, Some(idx)));
                    };
                    src_ip_lists.push(lid);
                }
                for raw in &sel.cidrs {
                    src_cidrs.push(
                        parse_canonical_cidr(raw).map_err(|_| (RULE_CONFIG_INVALID, Some(idx)))?,
                    );
                }
            }

            let mut dst_ip_lists = Vec::new();
            let mut dst_cidrs = Vec::new();
            if let Some(sel) = &r.dst_ip_selector {
                for name in &sel.list_names {
                    let lid = if let Some(&id) = ip_list_name_to_idx.get(name) {
                        id
                    } else if let Some(rest) = name.strip_prefix('#') {
                        rest.parse::<u32>()
                            .map_err(|_| (RULE_CONFIG_INVALID, Some(idx)))?
                    } else {
                        return Err((RULE_CONFIG_INVALID, Some(idx)));
                    };
                    dst_ip_lists.push(lid);
                }
                for raw in &sel.cidrs {
                    dst_cidrs.push(
                        parse_canonical_cidr(raw).map_err(|_| (RULE_CONFIG_INVALID, Some(idx)))?,
                    );
                }
            }

            let family: Option<u8> = r.family.and_then(|f| match f {
                IpFamily::V4 => Some(4),
                IpFamily::V6 => Some(6),
                IpFamily::Any => None,
            });
            // Never lock a dual-stack (`family == None`) rule to IPv4/IPv6 just because
            // a single inline CIDR is present, otherwise dual-stack `ip_lists` entries
            // of the opposite family would be silently filtered out.
            let (src_cidr, inline_src_ips) = if src_cidrs.len() == 1
                && src_ip_lists.is_empty()
                && family == Some(src_cidrs[0].family())
            {
                (Some(src_cidrs[0]), Vec::new())
            } else {
                (None, src_cidrs)
            };
            let (dst_cidr, inline_dst_ips) = if dst_cidrs.len() == 1
                && dst_ip_lists.is_empty()
                && family == Some(dst_cidrs[0].family())
            {
                (Some(dst_cidrs[0]), Vec::new())
            } else {
                (None, dst_cidrs)
            };

            let mut app_protocols = Vec::new();
            for proto_name in &r.l7_protocols {
                let id = l7_protocol_or_signal_id_from_name(proto_name)
                    .ok_or((RULE_CONFIG_INVALID, Some(idx)))?;
                if !app_protocols.contains(&id) {
                    app_protocols.push(id);
                }
            }
            if r.ech_only && !app_protocols.contains(&PROTOCOL_ID_ECH_SEEN) {
                app_protocols.push(PROTOCOL_ID_ECH_SEEN);
            }
            if r.quic_v2 && !app_protocols.contains(&PROTOCOL_ID_QUIC_V2_SEEN) {
                app_protocols.push(PROTOCOL_ID_QUIC_V2_SEEN);
            }
            if r.grpc && !app_protocols.contains(&PROTOCOL_ID_GRPC_SEEN) {
                app_protocols.push(PROTOCOL_ID_GRPC_SEEN);
            }

            let mut ct_state = None;
            let mut flow_direction = None;
            let mut expr = None;

            if let Some(hex) = r.legacy_expression_hex.as_deref() {
                let bytes = sakamoto_control_ipc::parse_hex_expression(hex)
                    .map_err(|_| (RULE_CONFIG_INVALID, Some(idx)))?;
                if !bytes.is_empty() {
                    match CanonicalPredExpr::decode_rpn(&bytes)
                        .map_err(|_| (RULE_CONFIG_INVALID, Some(idx)))?
                    {
                        CanonicalPredExpr::True => {}
                        CanonicalPredExpr::DomainList { id } => {
                            if !domain_lists.contains(&id) {
                                domain_lists.push(id);
                            }
                        }
                        CanonicalPredExpr::AppProtocol { catalog_id } => {
                            if !app_protocols.contains(&catalog_id) {
                                app_protocols.push(catalog_id);
                            }
                        }
                        CanonicalPredExpr::SniAbsent => sni_absent = true,
                        CanonicalPredExpr::CtState { state } => ct_state = Some(state),
                        CanonicalPredExpr::FlowDirection { direction } => {
                            flow_direction = Some(direction);
                        }
                        other => expr = Some(other),
                    }
                }
            }
            if let Some(val) = &r.structured_pred {
                let ext: StructuredPredExtension = serde_json::from_value(val.clone())
                    .map_err(|_| (RULE_CONFIG_INVALID, Some(idx)))?;
                for cid in ext.app_protocols {
                    if !app_protocols.contains(&cid) {
                        app_protocols.push(cid);
                    }
                }
                for lid in ext.domain_lists {
                    if !domain_lists.contains(&lid) {
                        domain_lists.push(lid);
                    }
                }
                if ext.sni_absent {
                    sni_absent = true;
                }
                if ext.ct_state.is_some() {
                    ct_state = ext.ct_state;
                }
                if ext.flow_direction.is_some() {
                    flow_direction = ext.flow_direction;
                }
                if ext.expr.is_some() {
                    expr = ext.expr;
                }
            }

            let spec = CanonicalRuleSpec {
                subject: r.subject.clone(),
                foreign_platform_inactive: r.foreign_platform_inactive,
                enabled: r.enabled,
                observe: r.observe,
                priority: r.priority,
                order: r.order,
                reason_id: prior_rule.map(|pr| pr.spec.reason_id).unwrap_or(1),
                action,
                family,
                protocol,
                direction,
                network_context: r.network_context,
                ifindex: r.ifindex,
                src_cidr,
                dst_cidr,
                src_ports,
                dst_ports,
                extra_src_ports,
                extra_dst_ports,
                app_protocols,
                domain_lists,
                inline_domains,
                src_ip_lists,
                dst_ip_lists,
                inline_src_ips,
                inline_dst_ips,
                sni_absent,
                ct_state,
                flow_direction,
                expr,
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

            // Detect unreferenced legacy network gate rule and fold into first-class network_gates.
            let is_legacy_gate = !referenced_rule_indices.contains(&idx)
                && (r.network_gate
                    || r.source == "control-network-gate"
                    || prior_key.is_some_and(|k| prior_gates_by_version.contains_key(&k)))
                && spec.subject.is_some()
                && spec
                    .network_context
                    .and_then(NetworkContext::from_platform_id)
                    .is_some_and(|ctx| {
                        spec.is_blocking_network_gate_subject(spec.subject.as_deref().unwrap(), ctx)
                    });

            if is_legacy_gate {
                let subj = spec.subject.clone().unwrap();
                let ctx_id = spec.network_context.unwrap();
                let prior_gate = prior_key
                    .and_then(|k| prior_gates_by_version.get(&k).copied())
                    .or_else(|| prior_gates_by_key.get(&(subj.clone(), ctx_id)).copied());
                let unchanged = prior_gate.is_some_and(|pg| {
                    pg.subject == subj
                        && pg.network_context == ctx_id
                        && pg.blocked
                        && pg.name == r.name
                        && pg.source == r.source
                });
                let assigned = next
                    .assign_canonical_version(
                        r.legacy_version.unwrap_or(0),
                        r.legacy_base_version.unwrap_or(0),
                        unchanged,
                    )
                    .map_err(|code| (code, Some(idx)))?;
                if !seen_versions.insert(assigned) {
                    return Err((RULE_CONFIG_CONFLICT, Some(idx)));
                }
                if seen_network_gates.insert((subj.clone(), ctx_id)) {
                    if next.network_gates.len() >= NETWORK_GATES_MAX_ENTRIES {
                        return Err((RULE_CONFIG_LIMIT, Some(idx)));
                    }
                    next.network_gates.push(CanonicalNetworkGate {
                        version: assigned,
                        subject: subj,
                        foreign_platform_inactive: spec.foreign_platform_inactive,
                        network_context: ctx_id,
                        blocked: true,
                        name: r.name.clone(),
                        source: r.source.clone(),
                    });
                }
                remap.push(None);
                continue;
            }

            let unchanged = prior_rule.is_some_and(|pr| {
                pr.name == r.name
                    && pr.source == r.source
                    && pr.scope_id == scope_id
                    && pr.spec == spec
            });
            let assigned = next
                .assign_canonical_version(
                    r.legacy_version
                        .or_else(|| prior_rule.map(|pr| pr.version))
                        .unwrap_or(0),
                    r.legacy_base_version.unwrap_or(0),
                    unchanged,
                )
                .map_err(|code| (code, Some(idx)))?;
            if !seen_versions.insert(assigned) {
                return Err((RULE_CONFIG_CONFLICT, Some(idx)));
            }

            let new_idx = next.rules.len() as u32;
            remap.push(Some(new_idx));
            next.rules.push(CanonicalRule {
                id: r.id.clone(),
                version: assigned,
                name: r.name.clone(),
                source: r.source.clone(),
                spec,
                scope_id,
            });
        }

        // 5. Explicit v2 first-class network_gates.
        for g in &normalized_doc.network_gates {
            let ctx_id = g.network_context.platform_id();
            if !seen_network_gates.insert((g.subject.clone(), ctx_id)) {
                continue;
            }
            if next.network_gates.len() >= NETWORK_GATES_MAX_ENTRIES {
                return Err((RULE_CONFIG_LIMIT, None));
            }
            let prior_gate = prior_gates_by_key.get(&(g.subject.clone(), ctx_id)).copied();
            let unchanged = prior_gate.is_some_and(|pg| {
                pg.subject == g.subject
                    && pg.network_context == ctx_id
                    && pg.blocked == g.blocked
            });
            let assigned = next
                .assign_canonical_version(
                    prior_gate.map(|pg| pg.version).unwrap_or(0),
                    0,
                    unchanged,
                )
                .map_err(|code| (code, None))?;
            if !seen_versions.insert(assigned) {
                return Err((RULE_CONFIG_CONFLICT, None));
            }
            next.network_gates.push(CanonicalNetworkGate {
                version: assigned,
                subject: g.subject.clone(),
                foreign_platform_inactive: g.foreign_platform_inactive,
                network_context: ctx_id,
                blocked: g.blocked,
                name: if !g.name.trim().is_empty() {
                    g.name.clone()
                } else {
                    prior_gate
                        .map(|pg| pg.name.clone())
                        .filter(|s| !s.is_empty() && validate_metadata_field(s, "").is_ok())
                        .unwrap_or_else(|| {
                            default_network_gate_name(&g.subject, g.network_context)
                        })
                },
                source: prior_gate
                    .map(|pg| pg.source.clone())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "control-network-gate".into()),
            });
        }

        next.scopes = next_scopes;
        next.subscriptions = normalized_doc.subscriptions;
        next.forward_protection_enabled = normalized_doc.forward_protection_enabled;
        next.over_budget_fail_closed = normalized_doc.over_budget_fail_closed;
        if let Some(dns_settings) = normalized_doc.dns {
            next.dns = CanonicalDnsConfig::from_spec(dns_settings.spec);
            next.dns_assoc_enforcement_enabled = dns_settings.assoc_enforcement_enabled;
        }
        next.groups = normalized_doc.groups;
        next.edges = normalized_doc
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
        next.bindings = normalized_doc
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
        next.saved_revision = next
            .saved_revision
            .checked_add(1)
            .ok_or((RULE_CONFIG_EXHAUSTED, None))?;
        *self = next;
        Ok(())
    }

    /// Toggle a first-class per-subject network gate `(subject, network_context, blocked)`.
    pub fn set_network_gate_subject(
        &mut self,
        subject: &str,
        network_context: NetworkContext,
        blocked: bool,
        platform: TargetPlatform,
    ) -> Result<u32, u32> {
        let parsed = parse_subject(subject).map_err(|_| RULE_CONFIG_INVALID)?;
        let canonical = parsed.canonical();
        let foreign = parsed.is_foreign_for(platform);
        let ctx_id = network_context.platform_id();

        let mut remap: Vec<Option<u32>> = Vec::with_capacity(self.rules.len());
        let mut kept_rules = Vec::with_capacity(self.rules.len());
        for r in self.rules.drain(..) {
            if r.spec
                .is_blocking_network_gate_subject(&canonical, network_context)
            {
                remap.push(None);
            } else {
                let new_idx = kept_rules.len() as u32;
                remap.push(Some(new_idx));
                kept_rules.push(r);
            }
        }
        self.rules = kept_rules;
        self.edges.retain_mut(|edge| {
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
                .find(|g| g.subject == canonical && g.network_context == ctx_id)
            {
                existing.blocked = true;
                existing.foreign_platform_inactive = foreign;
            } else {
                if self.network_gates.len() >= NETWORK_GATES_MAX_ENTRIES {
                    return Err(RULE_CONFIG_LIMIT);
                }
                let version = self.allocate_new_version()?;
                self.network_gates.push(CanonicalNetworkGate {
                    version,
                    subject: canonical.clone(),
                    foreign_platform_inactive: foreign,
                    network_context: ctx_id,
                    blocked: true,
                    name: default_network_gate_name(&canonical, network_context),
                    source: "control-network-gate".into(),
                });
            }
        } else {
            self.network_gates
                .retain(|g| !(g.subject == canonical && g.network_context == ctx_id));
        }
        self.saved_revision = self
            .saved_revision
            .checked_add(1)
            .ok_or(RULE_CONFIG_EXHAUSTED)?;
        Ok(RULE_CONFIG_OK)
    }

    /// Backwards-compatible per-UID network gate helper (maps `uid` to `<platform>.uid:<uid>`).
    pub fn set_network_gate(
        &mut self,
        uid: u32,
        network_context: NetworkContext,
        blocked: bool,
    ) -> Result<u32, u32> {
        if uid == UID_ANY {
            return Err(RULE_CONFIG_INVALID);
        }
        let platform = TargetPlatform::current();
        let subj = platform.uid_subject(uid);
        self.set_network_gate_subject(&subj, network_context, blocked, platform)
    }

    /// Clear all rules, graph, domain lists, IP lists, scopes, subscriptions, and network gates
    /// while preserving the persisted DNS routing and forward protection settings.
    pub fn clear_rules(&mut self) -> Result<(), u32> {
        self.rules.clear();
        self.groups.clear();
        self.edges.clear();
        self.bindings.clear();
        self.network_gates.clear();
        self.lists.clear();
        self.ip_lists.clear();
        self.scopes.clear();
        self.subscriptions.clear();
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

/// Synthesize a deterministic default `NetworkGate` metadata name strictly within
/// `validate_metadata_field`'s 63-byte UTF-8 ceiling for any valid `<= 160B` subject.
pub fn default_network_gate_name(canonical_subject: &str, ctx: NetworkContext) -> String {
    const MAX_META_BYTES: usize = 63;
    let ctx_str = ctx.as_str();
    let full = format!("network-gate-{canonical_subject}-{ctx_str}");
    if full.len() <= MAX_META_BYTES {
        return full;
    }
    let hash32 = (sakamoto_control_ipc::subject_id(canonical_subject) & 0xffff_ffff) as u32;
    let prefix = "network-gate-";
    let suffix = format!("#{hash32:08x}-{ctx_str}");
    let budget = MAX_META_BYTES.saturating_sub(prefix.len() + suffix.len());
    let mut end = canonical_subject.len().min(budget);
    while end > 0 && !canonical_subject.is_char_boundary(end) {
        end -= 1;
    }
    format!("{prefix}{}{suffix}", &canonical_subject[..end])
}
