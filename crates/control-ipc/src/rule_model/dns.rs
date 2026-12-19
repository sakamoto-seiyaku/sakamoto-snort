use super::{
    parse_strict_ip_bytes, parse_strict_ipv4, parse_strict_ipv6, validate_ascii_domain,
    validate_dns_name, DomainMatchMode, IpFamily, DNS_DEFAULT_PORT, DNS_DOH_DEFAULT_PORT,
    DNS_DOT_DEFAULT_PORT, DNS_MAX_ENDPOINTS, DNS_MAX_EXCEPTIONS, DNS_MAX_ROUTES, DOMAIN_NAME_BYTES,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// DNS upstream transport kinds mirrored from VPP DNS resolution program.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsTransport {
    Udp,
    Tcp,
    Dot,
    Doh,
}

impl DnsTransport {
    pub const fn wire_id(self) -> u32 {
        match self {
            Self::Udp => 1,
            Self::Tcp => 2,
            Self::Dot => 3,
            Self::Doh => 4,
        }
    }

    pub const fn default_port(self) -> u16 {
        match self {
            Self::Udp | Self::Tcp => DNS_DEFAULT_PORT,
            Self::Dot => DNS_DOT_DEFAULT_PORT,
            Self::Doh => DNS_DOH_DEFAULT_PORT,
        }
    }

    pub fn parse_token(token: &str) -> Option<Self> {
        match token {
            "udp" => Some(Self::Udp),
            "tcp" => Some(Self::Tcp),
            "dot" => Some(Self::Dot),
            "doh" => Some(Self::Doh),
            _ => None,
        }
    }
}

/// Parsed DNS upstream endpoint specification (UDP / TCP / DoT / DoH).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DnsEndpointSpec {
    pub transport: DnsTransport,
    pub family: IpFamily,
    pub port: u16,
    pub address: [u8; 16],
    /// Wire identity payload (for DoH: `<host>\0<path>`, <= 255 bytes).
    #[serde(default)]
    pub identity: Vec<u8>,
}

/// Parsed DNS route candidate ordering (`1..=DNS_MAX_ENDPOINTS`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DnsRouteSpec {
    pub candidates: Vec<u32>,
}

/// Parsed DNS domain routing exception (`match_mode`, `target`, `route`, `name`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DnsExceptionSpec {
    pub mode: DomainMatchMode,
    pub target: u32,
    pub route: u32,
    pub name: String,
}

/// Parsed DNS upstream/routing specification (`off`, simple `udp <ip> [port]`,
/// or multi-upstream `upstream`/`route`/`exception` program).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DnsConfigSpec {
    Off,
    SimpleUdp {
        family: IpFamily,
        address: [u8; 16],
        port: u16,
    },
    Program {
        endpoints: Vec<DnsEndpointSpec>,
        routes: Vec<DnsRouteSpec>,
        exceptions: Vec<DnsExceptionSpec>,
    },
}

/// Validate simple `rules.set_dns` IPC parameters (`off` or enabled IPv4/IPv6 + port 1..=65535).
pub fn validate_dns_upstream_params(
    enabled: bool,
    address: Option<&str>,
    port: Option<u32>,
) -> Result<DnsEndpointState, &'static str> {
    if !enabled {
        if address.is_some() || port.is_some() {
            return Err("disabled DNS takes no address or port");
        }
        return Ok(DnsEndpointState {
            enabled: false,
            address: None,
            port: 0,
        });
    }
    let ip: IpAddr = address
        .and_then(|input| input.parse().ok())
        .ok_or("enabled DNS requires an IPv4 or IPv6 address")?;
    let port = port.unwrap_or(u32::from(DNS_DEFAULT_PORT));
    if !(1..=65535).contains(&port) {
        return Err("DNS port must be between 1 and 65535");
    }
    Ok(DnsEndpointState {
        enabled: true,
        address: Some(ip.to_string()),
        port: port as u16,
    })
}

fn parse_nonzero_port(token: &str) -> Result<u16, &'static str> {
    let parsed: u32 = token.parse().map_err(|_| "invalid DNS port")?;
    if !(1..=65535).contains(&parsed) {
        return Err("DNS port must be between 1 and 65535");
    }
    Ok(parsed as u16)
}

/// Parse and validate a DoH `https://` URI with optional bootstrap IP, matching
/// VPP's DoH endpoint contract (rejects non-HTTPS, userinfo, fragments, port 0/65536,
/// empty/invalid hosts, bad bootstrap IPs, and oversized `<host>\0<path>` identities).
pub fn parse_doh_endpoint(
    uri: &str,
    bootstrap: Option<&str>,
) -> Result<DnsEndpointSpec, &'static str> {
    let rest = uri
        .strip_prefix("https://")
        .ok_or("DoH URI must start with https://")?;
    if rest.contains('#') || rest.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("DoH URI contains forbidden fragment or control/whitespace");
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("DoH URI authority must be non-empty without userinfo");
    }
    let (host, port, literal_ip): (String, u16, Option<(IpFamily, [u8; 16])>) =
        if let Some(after_bracket) = authority.strip_prefix('[') {
            let close = after_bracket
                .find(']')
                .ok_or("unterminated IPv6 literal in DoH URI")?;
            let ip_text = &after_bracket[..close];
            let tail = &after_bracket[close + 1..];
            let v6 = parse_strict_ipv6(ip_text)?;
            let port = if tail.is_empty() {
                DNS_DOH_DEFAULT_PORT
            } else if let Some(port_text) = tail.strip_prefix(':') {
                parse_nonzero_port(port_text)?
            } else {
                return Err("invalid trailing characters after IPv6 authority");
            };
            (v6.to_string(), port, Some((IpFamily::V6, v6.octets())))
        } else {
            let (host_raw, port) = match authority.rsplit_once(':') {
                Some((h, p)) => (h, parse_nonzero_port(p)?),
                None => (authority, DNS_DOH_DEFAULT_PORT),
            };
            if host_raw.is_empty() {
                return Err("empty DoH host");
            }
            if let Ok(v4) = parse_strict_ipv4(host_raw) {
                let mut bytes = [0u8; 16];
                bytes[..4].copy_from_slice(&v4.octets());
                (v4.to_string(), port, Some((IpFamily::V4, bytes)))
            } else {
                let normalized = validate_dns_name(host_raw)?;
                (normalized, port, None)
            }
        };

    let (family, address) = match bootstrap {
        None | Some("-") => literal_ip.unwrap_or((IpFamily::Any, [0u8; 16])),
        Some(ip_text) => parse_strict_ip_bytes(ip_text)?,
    };

    let mut identity = Vec::with_capacity(host.len() + 1 + path.len());
    identity.extend_from_slice(host.as_bytes());
    identity.push(0);
    identity.extend_from_slice(path.as_bytes());
    if identity.len() >= DOMAIN_NAME_BYTES {
        return Err("DoH identity exceeds 255 bytes");
    }

    Ok(DnsEndpointSpec {
        transport: DnsTransport::Doh,
        family,
        port,
        address,
        identity,
    })
}

/// Parse a complete DNS text configuration (`off`, simple `udp <ip> [port]`, or
/// multi-line `upstream` / `route` / `exception` program).
pub fn parse_dns_config_spec(spec: &str) -> Result<DnsConfigSpec, &'static str> {
    let lines: Vec<&str> = spec
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return Err("empty DNS specification");
    }
    if lines.len() == 1 {
        let fields: Vec<&str> = lines[0].split_whitespace().collect();
        if fields.as_slice() == ["off"] {
            return Ok(DnsConfigSpec::Off);
        }
        if fields[0] == "udp" && (fields.len() == 2 || fields.len() == 3) {
            let (family, address) = parse_strict_ip_bytes(fields[1])?;
            let port = if fields.len() == 3 {
                parse_nonzero_port(fields[2])?
            } else {
                DNS_DEFAULT_PORT
            };
            return Ok(DnsConfigSpec::SimpleUdp {
                family,
                address,
                port,
            });
        }
    }

    let mut endpoints: Vec<Option<DnsEndpointSpec>> = Vec::new();
    let mut routes: Vec<Option<DnsRouteSpec>> = Vec::new();
    let mut exceptions: Vec<DnsExceptionSpec> = Vec::new();

    for line in lines {
        let fields: Vec<&str> = line.split_whitespace().collect();
        match fields[0] {
            "upstream" => {
                if fields.len() < 4 {
                    return Err("upstream line requires id, transport, and target");
                }
                let id: usize = fields[1].parse().map_err(|_| "invalid upstream id")?;
                if id >= DNS_MAX_ENDPOINTS {
                    return Err("upstream id exceeds DNS_MAX_ENDPOINTS");
                }
                let transport =
                    DnsTransport::parse_token(fields[2]).ok_or("unsupported DNS transport")?;
                let endpoint = match transport {
                    DnsTransport::Udp | DnsTransport::Tcp => {
                        if fields.len() != 5 && fields.len() != 6 {
                            return Err("udp/tcp upstream requires <name> <ip> [port]");
                        }
                        let name = validate_dns_name(fields[3])?;
                        let (family, address) = parse_strict_ip_bytes(fields[4])?;
                        let port = if fields.len() == 6 {
                            parse_nonzero_port(fields[5])?
                        } else {
                            transport.default_port()
                        };
                        DnsEndpointSpec {
                            transport,
                            family,
                            port,
                            address,
                            identity: name.into_bytes(),
                        }
                    }
                    DnsTransport::Dot => {
                        if fields.len() != 5 && fields.len() != 6 {
                            return Err("dot upstream requires <identity> <ip|-> [port]");
                        }
                        let port = if fields.len() == 6 {
                            parse_nonzero_port(fields[5])?
                        } else {
                            DNS_DOT_DEFAULT_PORT
                        };
                        let (identity_text, literal) = match parse_strict_ip_bytes(fields[3]) {
                            Ok((fam, bytes)) => {
                                (fields[3].to_ascii_lowercase(), Some((fam, bytes)))
                            }
                            Err(_) => (validate_dns_name(fields[3])?, None),
                        };
                        let (family, address) = if fields[4] == "-" {
                            literal.unwrap_or((IpFamily::Any, [0u8; 16]))
                        } else {
                            parse_strict_ip_bytes(fields[4])?
                        };
                        if identity_text.len() >= DOMAIN_NAME_BYTES {
                            return Err("DoT identity exceeds 255 bytes");
                        }
                        DnsEndpointSpec {
                            transport,
                            family,
                            port,
                            address,
                            identity: identity_text.into_bytes(),
                        }
                    }
                    DnsTransport::Doh => {
                        if fields.len() != 4 && fields.len() != 5 {
                            return Err("doh upstream requires <https-uri> [bootstrap-ip|-]");
                        }
                        parse_doh_endpoint(fields[3], fields.get(4).copied())?
                    }
                };
                if endpoints.len() <= id {
                    endpoints.resize(id + 1, None);
                }
                if endpoints[id].is_some() {
                    return Err("duplicate upstream id");
                }
                endpoints[id] = Some(endpoint);
            }
            "route" => {
                if fields.len() < 3 || fields.len() > 2 + DNS_MAX_ENDPOINTS {
                    return Err("route requires id and 1..=DNS_MAX_ENDPOINTS candidates");
                }
                let id: usize = fields[1].parse().map_err(|_| "invalid route id")?;
                if id >= DNS_MAX_ROUTES {
                    return Err("route id exceeds DNS_MAX_ROUTES");
                }
                let mut candidates = Vec::with_capacity(fields.len() - 2);
                let mut seen = BTreeSet::new();
                for token in &fields[2..] {
                    let cand: u32 = token.parse().map_err(|_| "invalid route candidate")?;
                    if cand as usize >= DNS_MAX_ENDPOINTS || !seen.insert(cand) {
                        return Err("invalid or duplicate route candidate");
                    }
                    candidates.push(cand);
                }
                if routes.len() <= id {
                    routes.resize(id + 1, None);
                }
                if routes[id].is_some() {
                    return Err("duplicate route id");
                }
                routes[id] = Some(DnsRouteSpec { candidates });
            }
            "exception" => {
                if fields.len() != 4 && fields.len() != 5 {
                    return Err("invalid exception line");
                }
                if exceptions.len() >= DNS_MAX_EXCEPTIONS {
                    return Err("too many DNS exceptions");
                }
                let mode =
                    DomainMatchMode::parse_keyword(fields[1]).ok_or("invalid exception mode")?;
                let name = validate_ascii_domain(fields[2])?;
                let (target, route) = match fields[3] {
                    "original" if fields.len() == 4 => (0u32, 0u32),
                    "route" if fields.len() == 5 => {
                        let r: u32 = fields[4].parse().map_err(|_| "invalid exception route")?;
                        (1u32, r)
                    }
                    _ => return Err("invalid exception target"),
                };
                exceptions.push(DnsExceptionSpec {
                    mode,
                    target,
                    route,
                    name,
                });
            }
            _ => return Err("unsupported DNS configuration directive"),
        }
    }

    if endpoints.is_empty() || routes.is_empty() {
        return Err("DNS program requires at least one upstream and one route");
    }
    let resolved_endpoints: Vec<DnsEndpointSpec> = endpoints
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or("upstream ids must be contiguous starting at 0")?;
    let resolved_routes: Vec<DnsRouteSpec> = routes
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or("route ids must be contiguous starting at 0")?;
    for route in &resolved_routes {
        for &cand in &route.candidates {
            if cand as usize >= resolved_endpoints.len() {
                return Err("route references undefined upstream");
            }
        }
    }
    for exc in &exceptions {
        if exc.target == 1 && exc.route as usize >= resolved_routes.len() {
            return Err("exception references undefined route");
        }
    }

    Ok(DnsConfigSpec::Program {
        endpoints: resolved_endpoints,
        routes: resolved_routes,
        exceptions,
    })
}

/// Saved or active DNS upstream endpoint projected over Local Control Endpoint v1.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DnsEndpointState {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default = "default_dns_port")]
    pub port: u16,
}

const fn default_dns_port() -> u16 {
    DNS_DEFAULT_PORT
}

impl DnsEndpointState {
    /// Construct from VPP binary DNS fields (`enabled`, `family`, `address`, `port`).
    pub fn from_vpp_raw(enabled: u32, family: u32, address: [u8; 16], port: u32) -> Self {
        let addr_str = match IpFamily::from_raw(family) {
            Some(IpFamily::V4) => {
                Some(Ipv4Addr::new(address[0], address[1], address[2], address[3]).to_string())
            }
            Some(IpFamily::V6) => Some(Ipv6Addr::from(address).to_string()),
            _ => None,
        };
        Self {
            enabled: enabled != 0,
            address: addr_str,
            port: port.min(u32::from(u16::MAX)) as u16,
        }
    }

    /// Return effective port (`53` when `port == 0`).
    pub const fn effective_port(&self) -> u16 {
        if self.port == 0 {
            DNS_DEFAULT_PORT
        } else {
            self.port
        }
    }
}
