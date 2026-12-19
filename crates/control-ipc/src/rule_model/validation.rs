use super::{
    DomainListSyntax, DomainMatchMode, DOMAIN_NAME_MAX_LEN, RULE_METADATA_NAME_BYTES,
    RULE_METADATA_SOURCE_BYTES,
};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Validation failure returned when parsing or checking a `RuleDocument`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleValidationError {
    pub message: String,
    pub error_index: Option<usize>,
}

impl RuleValidationError {
    pub fn new(message: impl Into<String>, error_index: Option<usize>) -> Self {
        Self {
            message: message.into(),
            error_index,
        }
    }
}

impl fmt::Display for RuleValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.error_index {
            Some(idx) => write!(f, "{} (error_index={idx})", self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for RuleValidationError {}

/// Validate fixed-width VPP source metadata (`name <= 63` UTF-8 bytes,
/// `source <= 127` UTF-8 bytes, no control characters).
pub fn validate_metadata_field(name: &str, source: &str) -> Result<(), &'static str> {
    if name.len() >= RULE_METADATA_NAME_BYTES
        || source.len() >= RULE_METADATA_SOURCE_BYTES
        || name.chars().chain(source.chars()).any(char::is_control)
    {
        return Err(
            "metadata must be UTF-8 without controls, name <=63 bytes and source <=127 bytes",
        );
    }
    Ok(())
}

/// Parse one entry of a declared `DomainListSyntax` into `(mode, raw_domain)`.
/// Does not perform IDNA Punycode conversion; callers handling Unicode hostnames
/// normalize the returned `raw_domain` through strict UTS #46 IDNA, while pure
/// ASCII callers validate via [`validate_ascii_domain`].
pub fn parse_domain_list_entry(
    syntax: DomainListSyntax,
    entry: &str,
) -> Result<(DomainMatchMode, &str), &'static str> {
    match syntax {
        DomainListSyntax::Native => match entry.split_once(' ') {
            Some(("exact", name)) => Ok((DomainMatchMode::Exact, name)),
            Some(("descendants", name)) => Ok((DomainMatchMode::Descendants, name)),
            _ => Err("expected exact or descendants followed by one name"),
        },
        DomainListSyntax::PlainExact => Ok((DomainMatchMode::Exact, entry)),
        DomainListSyntax::AdblockDomain => entry
            .strip_prefix("||")
            .and_then(|s| s.strip_suffix('^'))
            .map(|name| (DomainMatchMode::Descendants, name))
            .ok_or("only a domain-anchored ||name^ entry is supported"),
        DomainListSyntax::ClashDomain => match entry.split_once(',') {
            Some(("DOMAIN", name)) => Ok((DomainMatchMode::Exact, name)),
            Some(("DOMAIN-SUFFIX", name)) => Ok((DomainMatchMode::Descendants, name)),
            _ => Err("only DOMAIN,name or DOMAIN-SUFFIX,name is supported"),
        },
    }
}

/// Validate and normalize an ASCII DNS domain name (A-labels / LDH hostname).
/// Strips at most one trailing dot, lowercases ASCII, enforces 1..=253 total
/// bytes and 1..=63 bytes per label with `[a-z0-9-]` and no leading/trailing `-`.
pub fn validate_ascii_domain(raw: &str) -> Result<String, &'static str> {
    let stripped = raw.strip_suffix('.').unwrap_or(raw);
    if stripped.is_empty()
        || stripped.ends_with('.')
        || stripped.len() > DOMAIN_NAME_MAX_LEN
        || !stripped.is_ascii()
    {
        return Err("invalid ASCII domain name");
    }
    for label in stripped.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("invalid ASCII domain label");
        }
    }
    Ok(stripped.to_ascii_lowercase())
}

/// Validate a DNS hostname (requires at least one valid ASCII label, optional single
/// trailing dot stripped; rejects numeric IP literals unless parsed separately).
pub fn validate_dns_name(raw: &str) -> Result<String, &'static str> {
    validate_ascii_domain(raw)
}

/// Address family encoded in VPP direct-rule and DNS structs.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpFamily {
    #[default]
    Any,
    V4,
    V6,
}

impl IpFamily {
    pub const fn raw(self) -> u32 {
        match self {
            Self::Any => 0,
            Self::V4 => 4,
            Self::V6 => 6,
        }
    }

    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Any),
            4 => Some(Self::V4),
            6 => Some(Self::V6),
            _ => None,
        }
    }
}

/// Strictly parse canonical dotted-quad IPv4 (`a.b.c.d`, no shorthand `127.1`,
/// no octal/leading zeros `0127.0.0.1`, no hostnames).
pub fn parse_strict_ipv4(input: &str) -> Result<Ipv4Addr, &'static str> {
    Ipv4Addr::from_str(input).map_err(|_| "invalid IPv4 address")
}

/// Strictly parse numeric IPv6, preserving IPv6 address family even for
/// IPv4-mapped addresses (`::ffff:192.0.2.1` or `::ffff:c000:202`).
pub fn parse_strict_ipv6(input: &str) -> Result<Ipv6Addr, &'static str> {
    Ipv6Addr::from_str(input).map_err(|_| "invalid IPv6 address")
}

/// Strictly parse a numeric IPv4 or IPv6 literal, returning `(IpFamily, [u8; 16])`.
pub fn parse_strict_ip_bytes(input: &str) -> Result<(IpFamily, [u8; 16]), &'static str> {
    let mut bytes = [0u8; 16];
    if let Ok(v4) = parse_strict_ipv4(input) {
        bytes[..4].copy_from_slice(&v4.octets());
        return Ok((IpFamily::V4, bytes));
    }
    if let Ok(v6) = parse_strict_ipv6(input) {
        bytes = v6.octets();
        return Ok((IpFamily::V6, bytes));
    }
    Err("invalid numeric address")
}

/// Parsed CIDR token (`*`, `a.b.c.d/p`, or `ipv6/p`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct IpCidr {
    pub family: IpFamily,
    pub address: [u8; 16],
    pub prefix: u32,
}

impl IpCidr {
    pub const ANY: Self = Self {
        family: IpFamily::Any,
        address: [0; 16],
        prefix: 0,
    };

    /// Parse CIDR token without prefix range clamping (for VPP pass-through wire tests).
    pub fn parse_raw(token: &str) -> Result<Self, &'static str> {
        if token == "*" {
            return Ok(Self::ANY);
        }
        let (ip_str, prefix_str) = token.split_once('/').ok_or("CIDR required")?;
        let (family, address) = parse_strict_ip_bytes(ip_str)?;
        let prefix = prefix_str.parse::<u32>().map_err(|_| "invalid prefix")?;
        Ok(Self {
            family,
            address,
            prefix,
        })
    }

    /// Strictly parse CIDR token and verify prefix bounds (`0..=32` for IPv4, `0..=128` for IPv6).
    pub fn parse(token: &str) -> Result<Self, String> {
        let cidr = Self::parse_raw(token).map_err(|e| format!("CIDR '{token}': {e}"))?;
        match cidr.family {
            IpFamily::Any if cidr.prefix == 0 => Ok(cidr),
            IpFamily::V4 if cidr.prefix <= 32 => Ok(cidr),
            IpFamily::V6 if cidr.prefix <= 128 => Ok(cidr),
            _ => Err(format!("CIDR '{token}' 前缀超出范围")),
        }
    }

    /// Reconstruct from VPP binary representation and validate canonical tail bytes.
    pub fn from_binary(family: u32, address: [u8; 16], prefix: u32) -> Result<Self, &'static str> {
        match IpFamily::from_raw(family) {
            Some(IpFamily::Any) if prefix == 0 && address == [0; 16] => Ok(Self::ANY),
            Some(IpFamily::V4) if prefix <= 32 && address[4..] == [0; 12] => Ok(Self {
                family: IpFamily::V4,
                address,
                prefix,
            }),
            Some(IpFamily::V6) if prefix <= 128 => Ok(Self {
                family: IpFamily::V6,
                address,
                prefix,
            }),
            _ => Err("invalid saved address family/prefix"),
        }
    }

    /// Format back into canonical CIDR text (`*`, `a.b.c.d/p`, or `<ipv6>/p`).
    pub fn format(&self) -> Result<String, &'static str> {
        match self.family {
            IpFamily::Any if self.prefix == 0 && self.address == [0; 16] => Ok("*".into()),
            IpFamily::V4 if self.prefix <= 32 && self.address[4..] == [0; 12] => Ok(format!(
                "{}/{}",
                Ipv4Addr::new(
                    self.address[0],
                    self.address[1],
                    self.address[2],
                    self.address[3],
                ),
                self.prefix
            )),
            IpFamily::V6 if self.prefix <= 128 => {
                Ok(format!("{}/{}", Ipv6Addr::from(self.address), self.prefix))
            }
            _ => Err("invalid saved address family/prefix"),
        }
    }
}

/// Validate a CIDR token and return its family (`IpFamily::Any`, `V4`, or `V6`).
pub fn validate_cidr_token(token: &str) -> Result<IpFamily, String> {
    IpCidr::parse(token).map(|c| c.family)
}

/// Normalize a user-supplied destination IP or CIDR into a VPP-valid `(src_cidr, dst_cidr)` pair
/// whose address families always match.
pub fn normalize_dst_cidr_pair(raw: &str) -> Result<(String, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return Ok(("*".to_string(), "*".to_string()));
    }
    if let Some((ip_str, prefix_str)) = trimmed.split_once('/') {
        let (family, bytes) =
            parse_strict_ip_bytes(ip_str).map_err(|_| format!("无效目标 IP/CIDR: '{trimmed}'"))?;
        let prefix: u32 = prefix_str
            .parse()
            .map_err(|_| format!("无效 CIDR 前缀: '{trimmed}'"))?;
        match family {
            IpFamily::V4 if prefix <= 32 => {
                let v4 = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
                Ok(("0.0.0.0/0".to_string(), format!("{v4}/{prefix}")))
            }
            IpFamily::V6 if prefix <= 128 => {
                let v6 = Ipv6Addr::from(bytes);
                Ok(("::/0".to_string(), format!("{v6}/{prefix}")))
            }
            _ => Err(format!("CIDR 前缀超范围: '{trimmed}'")),
        }
    } else {
        let (family, bytes) =
            parse_strict_ip_bytes(trimmed).map_err(|_| format!("无效目标 IP 地址: '{trimmed}'"))?;
        match family {
            IpFamily::V4 => {
                let v4 = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
                Ok(("0.0.0.0/0".to_string(), format!("{v4}/32")))
            }
            IpFamily::V6 => {
                let v6 = Ipv6Addr::from(bytes);
                Ok(("::/0".to_string(), format!("{v6}/128")))
            }
            IpFamily::Any => unreachable!(),
        }
    }
}

/// Parse a user-facing port specification (`*`, `443`, or `80-443`) into `(first, last)`.
pub fn parse_port_spec(raw: &str) -> Result<(u32, u32), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return Ok((0, 65535));
    }
    if let Some((a, b)) = trimmed.split_once('-') {
        let first: u32 = a.trim().parse().map_err(|_| "起始端口无效".to_string())?;
        let last: u32 = b.trim().parse().map_err(|_| "结束端口无效".to_string())?;
        if first > last || last > 65535 {
            return Err("端口范围必须在 0..65535 且起始 <= 结束".into());
        }
        Ok((first, last))
    } else {
        let port: u32 = trimmed
            .parse()
            .map_err(|_| "端口必须为 0..65535 整数或 A-B 范围".to_string())?;
        if port > 65535 {
            return Err("端口不能超过 65535".into());
        }
        Ok((port, port))
    }
}
