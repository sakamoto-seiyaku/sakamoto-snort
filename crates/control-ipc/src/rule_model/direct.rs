use super::{
    IpCidr, IpFamily, ACTION_ALLOW, ACTION_DROP, ACTION_REJECT, DIRECTION_ANY, DIRECTION_FORWARD,
    DIRECTION_INPUT, DIRECTION_OUTPUT, IFINDEX_ANY, NETWORK_ANY, PROTOCOL_ANY, PROTOCOL_ICMP,
    PROTOCOL_ICMPV6, PROTOCOL_TCP, PROTOCOL_UDP, RULE_EXPRESSION_MAX_BYTES, UID_ANY,
};
use crate::protocol::NetworkContext;

/// Decode a static expression hex string (`1..=64` bytes, even-length ASCII hex).
pub fn parse_hex_expression(hex: &str) -> Result<Vec<u8>, &'static str> {
    if hex.is_empty()
        || hex.len() > RULE_EXPRESSION_MAX_BYTES * 2
        || hex.len() % 2 != 0
        || !hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("expression must be 1..64 hex bytes");
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for i in 0..(hex.len() / 2) {
        let byte =
            u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| "invalid expression hex")?;
        out.push(byte);
    }
    Ok(out)
}

/// Encode static expression bytecode (`0..=64` bytes) into lowercase hex.
pub fn format_hex_expression(bytes: &[u8]) -> Result<Option<String>, &'static str> {
    if bytes.len() > RULE_EXPRESSION_MAX_BYTES {
        return Err("expression exceeds 64 bytes");
    }
    if bytes.is_empty() {
        return Ok(None);
    }
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(Some(out))
}

/// Parsed fields of a VPP 16-field (+ optional 17th hex expression) direct rule string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectRuleFields {
    pub version: u64,
    pub base_version: u64,
    pub uid: u32,
    pub network_context: u32,
    pub ifindex: u32,
    pub priority: u32,
    pub order: u32,
    pub protocol: u32,
    pub direction: u32,
    pub action: u32,
    pub src_cidr: String,
    pub dst_cidr: String,
    pub sport_first: u32,
    pub sport_last: u32,
    pub dport_first: u32,
    pub dport_last: u32,
    pub expression_hex: Option<String>,
}

/// Parsed binary wire view produced from [`DirectRuleFields`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectRuleBinary {
    pub version: u64,
    pub base_version: u64,
    pub uid: u32,
    pub network_context: u32,
    pub ifindex: u32,
    pub priority: u32,
    pub order: u32,
    pub protocol: u32,
    pub direction: u32,
    pub action: u32,
    pub family: IpFamily,
    pub src: IpCidr,
    pub dst: IpCidr,
    pub sport_first: u32,
    pub sport_last: u32,
    pub dport_first: u32,
    pub dport_last: u32,
    pub expression: [u8; RULE_EXPRESSION_MAX_BYTES],
    pub expression_length: u32,
}

impl DirectRuleFields {
    /// Parse a 16-field (+ optional hex expression) direct rule string without
    /// semantic range clamping on protocol/direction/action/prefix/ports, suitable
    /// for pass-through wire adapters where VPP owns authoritative rejection.
    pub fn parse_raw(definition: &str) -> Result<Self, &'static str> {
        let fields: Vec<&str> = definition.split_whitespace().collect();
        if fields.len() != 16 && fields.len() != 17 {
            return Err("expected 16 fields and optional expression hex");
        }
        let u32_f = |i: usize| {
            fields[i]
                .parse::<u32>()
                .map_err(|_| "invalid unsigned field")
        };
        let src = IpCidr::parse_raw(fields[10])?;
        let dst = IpCidr::parse_raw(fields[11])?;
        if src.family != dst.family {
            return Err("CIDR families differ");
        }
        let expression_hex = if fields.len() == 17 {
            let bytes = parse_hex_expression(fields[16])?;
            format_hex_expression(&bytes)?
        } else {
            None
        };
        Ok(Self {
            version: fields[0].parse().map_err(|_| "invalid version")?,
            base_version: fields[1].parse().map_err(|_| "invalid base version")?,
            uid: u32_f(2)?,
            network_context: u32_f(3)?,
            ifindex: u32_f(4)?,
            priority: u32_f(5)?,
            order: u32_f(6)?,
            protocol: u32_f(7)?,
            direction: u32_f(8)?,
            action: u32_f(9)?,
            src_cidr: fields[10].to_string(),
            dst_cidr: fields[11].to_string(),
            sport_first: u32_f(12)?,
            sport_last: u32_f(13)?,
            dport_first: u32_f(14)?,
            dport_last: u32_f(15)?,
            expression_hex,
        })
    }

    /// Strictly parse and semantically validate all 16 fields + optional expression.
    pub fn parse(definition: &str) -> Result<Self, String> {
        let parsed = Self::parse_raw(definition).map_err(str::to_string)?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Validate semantic field bounds (CIDR prefixes, protocol, direction, action, ports, hex).
    pub fn validate(&self) -> Result<(), String> {
        let src = IpCidr::parse(&self.src_cidr)?;
        let dst = IpCidr::parse(&self.dst_cidr)?;
        if src.family != dst.family {
            return Err(
                "源 CIDR 与目标 CIDR 地址族必须一致（IPv4 需配 0.0.0.0/0，IPv6 需配 ::/0）".into(),
            );
        }
        if self.protocol > 255 {
            return Err("protocol 必须 <= 255".into());
        }
        if !matches!(
            self.direction,
            DIRECTION_ANY | DIRECTION_INPUT | DIRECTION_FORWARD | DIRECTION_OUTPUT
        ) {
            return Err("direction 仅支持 0(全部)/1(入站)/2(转发)/3(出站)".into());
        }
        if !matches!(self.action, ACTION_ALLOW | ACTION_DROP | ACTION_REJECT) {
            return Err("action 仅支持 1(ALLOW)/2(DROP)/3(REJECT)".into());
        }
        if self.sport_first > self.sport_last || self.sport_last > 65535 {
            return Err("源端口范围无效".into());
        }
        if self.dport_first > self.dport_last || self.dport_last > 65535 {
            return Err("目标端口范围无效".into());
        }
        if let Some(hex) = self.expression_hex.as_deref() {
            parse_hex_expression(hex).map_err(|_| "表达式必须为 1..64 字节十六进制串")?;
        }
        Ok(())
    }

    /// Convert parsed fields into their fixed-width binary representation.
    pub fn to_binary(&self) -> Result<DirectRuleBinary, &'static str> {
        let src = IpCidr::parse_raw(&self.src_cidr)?;
        let dst = IpCidr::parse_raw(&self.dst_cidr)?;
        if src.family != dst.family {
            return Err("CIDR families differ");
        }
        let mut expression = [0u8; RULE_EXPRESSION_MAX_BYTES];
        let mut expression_length = 0u32;
        if let Some(hex) = self.expression_hex.as_deref() {
            let bytes = parse_hex_expression(hex)?;
            expression[..bytes.len()].copy_from_slice(&bytes);
            expression_length = bytes.len() as u32;
        }
        Ok(DirectRuleBinary {
            version: self.version,
            base_version: self.base_version,
            uid: self.uid,
            network_context: self.network_context,
            ifindex: self.ifindex,
            priority: self.priority,
            order: self.order,
            protocol: self.protocol,
            direction: self.direction,
            action: self.action,
            family: src.family,
            src,
            dst,
            sport_first: self.sport_first,
            sport_last: self.sport_last,
            dport_first: self.dport_first,
            dport_last: self.dport_last,
            expression,
            expression_length,
        })
    }

    /// Reconstruct canonical 16-field text fields from binary VPP rule fields.
    pub fn from_binary(binary: &DirectRuleBinary) -> Result<Self, &'static str> {
        if binary.expression_length as usize > RULE_EXPRESSION_MAX_BYTES {
            return Err("invalid saved rule fields");
        }
        let src_cidr = binary.src.format()?;
        let dst_cidr = binary.dst.format()?;
        let expression_hex =
            format_hex_expression(&binary.expression[..binary.expression_length as usize])?;
        Ok(Self {
            version: binary.version,
            base_version: binary.base_version,
            uid: binary.uid,
            network_context: binary.network_context,
            ifindex: binary.ifindex,
            priority: binary.priority,
            order: binary.order,
            protocol: binary.protocol,
            direction: binary.direction,
            action: binary.action,
            src_cidr,
            dst_cidr,
            sport_first: binary.sport_first,
            sport_last: binary.sport_last,
            dport_first: binary.dport_first,
            dport_last: binary.dport_last,
            expression_hex,
        })
    }

    /// Build the canonical direct rule representing a per-UID network gate.
    pub fn network_gate(
        uid: u32,
        network_context: NetworkContext,
        blocked: bool,
    ) -> Result<Self, &'static str> {
        if uid == UID_ANY {
            return Err("network gate requires an application UID");
        }
        Ok(Self {
            version: 0,
            base_version: 0,
            uid,
            network_context: network_context.platform_id(),
            ifindex: IFINDEX_ANY,
            priority: 0,
            order: 0,
            protocol: PROTOCOL_ANY,
            direction: DIRECTION_ANY,
            action: if blocked { ACTION_DROP } else { ACTION_ALLOW },
            src_cidr: "*".to_string(),
            dst_cidr: "*".to_string(),
            sport_first: 0,
            sport_last: 65535,
            dport_first: 0,
            dport_last: 65535,
            expression_hex: None,
        })
    }

    /// Check whether this rule matches the canonical network-gate block shape for `(uid, ctx)`.
    pub fn is_blocking_network_gate(&self, uid: u32, network_context: NetworkContext) -> bool {
        self.blocking_network_gate() == Some((uid, network_context))
    }

    /// If this rule matches the canonical app-level blocking Network Gate shape,
    /// return `(uid, network_context)`.
    pub fn blocking_network_gate(&self) -> Option<(u32, NetworkContext)> {
        if self.uid == UID_ANY
            || self.ifindex != IFINDEX_ANY
            || self.protocol != PROTOCOL_ANY
            || self.direction != DIRECTION_ANY
            || self.action != ACTION_DROP
            || self.src_cidr != "*"
            || self.dst_cidr != "*"
            || self.sport_first != 0
            || self.sport_last != 65535
            || self.dport_first != 0
            || self.dport_last != 65535
            || self.expression_hex.is_some()
        {
            return None;
        }
        let ctx = if self.network_context == NetworkContext::Wifi.platform_id() {
            NetworkContext::Wifi
        } else if self.network_context == NetworkContext::Mobile.platform_id() {
            NetworkContext::Mobile
        } else if self.network_context == NetworkContext::Vpn.platform_id() {
            NetworkContext::Vpn
        } else {
            return None;
        };
        Some((self.uid, ctx))
    }

    pub fn format(&self) -> String {
        let mut out = format!(
            "{} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {}",
            self.version,
            self.base_version,
            self.uid,
            self.network_context,
            self.ifindex,
            self.priority,
            self.order,
            self.protocol,
            self.direction,
            self.action,
            self.src_cidr,
            self.dst_cidr,
            self.sport_first,
            self.sport_last,
            self.dport_first,
            self.dport_last
        );
        if let Some(hex) = self.expression_hex.as_deref().filter(|s| !s.is_empty()) {
            out.push(' ');
            out.push_str(hex);
        }
        out
    }

    pub const fn action_label(&self) -> &'static str {
        match self.action {
            ACTION_ALLOW => "ALLOW",
            ACTION_DROP => "DROP",
            _ => "UNKNOWN",
        }
    }

    pub const fn protocol_label(&self) -> &'static str {
        match self.protocol {
            PROTOCOL_ANY => "ANY",
            PROTOCOL_TCP => "TCP",
            PROTOCOL_UDP => "UDP",
            PROTOCOL_ICMP => "ICMP",
            PROTOCOL_ICMPV6 => "ICMPv6",
            _ => "OTHER",
        }
    }

    pub const fn direction_label(&self) -> &'static str {
        match self.direction {
            DIRECTION_ANY => "双向",
            DIRECTION_INPUT => "入站",
            DIRECTION_OUTPUT => "出站",
            _ => "未知",
        }
    }

    pub const fn network_label(&self) -> &'static str {
        match self.network_context {
            NETWORK_ANY => "全部网络",
            1 => "Wi-Fi",
            2 => "移动数据",
            4 => "VPN",
            _ => "指定网络",
        }
    }

    pub fn summary(&self) -> String {
        self.summary_with_reject(false)
    }

    pub fn summary_with_reject(&self, reject_action: bool) -> String {
        let uid = if self.uid == UID_ANY {
            "全部UID".to_string()
        } else {
            format!("UID {}", self.uid)
        };
        let port = if self.dport_first == 0 && self.dport_last == 65535 {
            "*".to_string()
        } else if self.dport_first == self.dport_last {
            self.dport_first.to_string()
        } else {
            format!("{}-{}", self.dport_first, self.dport_last)
        };
        let domain_hint = self
            .domain_list_index()
            .map(|idx| format!(" [域名列表#{idx}]"))
            .unwrap_or_default();
        let action_label = if self.action == ACTION_DROP && reject_action {
            "REJECT"
        } else {
            self.action_label()
        };
        format!(
            "{} | {} | {} | {} | {} -> {}:{} (prio {}){}",
            action_label,
            uid,
            self.network_label(),
            self.protocol_label(),
            self.direction_label(),
            self.dst_cidr,
            port,
            self.priority,
            domain_hint
        )
    }

    /// If the expression is a single domain list reference (`0x11 <u8>` or
    /// `0x12 <u16-le>`), return `Some(idx)`.
    pub fn domain_list_index(&self) -> Option<usize> {
        let hex = self.expression_hex.as_deref()?;
        if hex.len() == 4
            && hex.starts_with("11")
            && hex.as_bytes()[2..4].iter().all(u8::is_ascii_hexdigit)
        {
            u8::from_str_radix(&hex[2..4], 16).ok().map(usize::from)
        } else if hex.len() == 6
            && hex.starts_with("12")
            && hex.as_bytes()[2..6].iter().all(u8::is_ascii_hexdigit)
        {
            let lo = u8::from_str_radix(&hex[2..4], 16).ok()?;
            let hi = u8::from_str_radix(&hex[4..6], 16).ok()?;
            Some(usize::from(u16::from_le_bytes([lo, hi])))
        } else {
            None
        }
    }

    /// Encode a single domain list expression for `0..DOMAIN_MAX_LISTS`.
    pub fn encode_domain_list_expr(index: usize) -> Option<String> {
        if index <= usize::from(u8::MAX) {
            Some(format!("11{index:02x}"))
        } else if index < super::DOMAIN_MAX_LISTS {
            let [lo, hi] = (index as u16).to_le_bytes();
            Some(format!("12{lo:02x}{hi:02x}"))
        } else {
            None
        }
    }
}
