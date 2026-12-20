//! Built-in encrypted DNS (DoT / DoH) presets and canonical text formatter for
//! `DnsConfigSpec`.
//!
//! Per ADR-0007 and PRODUCT_CONSTRAINTS principles 6/7, Sakamoto defaults to
//! following the system resolver; presets are applied ONLY after explicit user
//! confirmation.

use super::{
    parse_dns_config_spec, DnsConfigSpec, DnsEndpointSpec, DnsRouteSpec, DnsTransport,
    DomainMatchMode, IpFamily, DNS_DOH_DEFAULT_PORT, DNS_DOT_DEFAULT_PORT,
};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsPresetMode {
    /// DNS-over-TLS primary + secondary endpoints.
    Dot,
    /// DNS-over-HTTPS primary + secondary endpoints.
    Doh,
    /// DNS-over-HTTPS primary with DNS-over-TLS fallback in the same route.
    DohWithDotFallback,
}

impl DnsPresetMode {
    pub const ALL: [Self; 3] = [Self::Dot, Self::Doh, Self::DohWithDotFallback];

    pub const fn id(self) -> &'static str {
        match self {
            Self::Dot => "dot",
            Self::Doh => "doh",
            Self::DohWithDotFallback => "doh_with_dot_fallback",
        }
    }

    pub const fn label_zh(self) -> &'static str {
        match self {
            Self::Dot => "DoT (TLS 853)",
            Self::Doh => "DoH (HTTPS 443)",
            Self::DohWithDotFallback => "DoH 优先 + DoT 回退",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DnsPresetInfo {
    pub id: &'static str,
    pub label: &'static str,
    pub summary: &'static str,
    pub dot_host: &'static str,
    pub doh_uri: &'static str,
    pub bootstrap_ips: &'static [&'static str],
}

pub const BUILTIN_DNS_PRESETS: &[DnsPresetInfo] = &[
    DnsPresetInfo {
        id: "cloudflare",
        label: "Cloudflare DNS",
        summary: "1.1.1.1 / 1.0.0.1（低延迟公共加密解析）",
        dot_host: "cloudflare-dns.com",
        doh_uri: "https://cloudflare-dns.com/dns-query",
        bootstrap_ips: &["1.1.1.1", "1.0.0.1"],
    },
    DnsPresetInfo {
        id: "google",
        label: "Google Public DNS",
        summary: "8.8.8.8 / 8.8.4.4（全球高可用公共解析）",
        dot_host: "dns.google",
        doh_uri: "https://dns.google/dns-query",
        bootstrap_ips: &["8.8.8.8", "8.8.4.4"],
    },
    DnsPresetInfo {
        id: "quad9",
        label: "Quad9 Security",
        summary: "9.9.9.9 / 149.112.112.112（内置恶意域名拦截）",
        dot_host: "dns.quad9.net",
        doh_uri: "https://dns.quad9.net/dns-query",
        bootstrap_ips: &["9.9.9.9", "149.112.112.112"],
    },
    DnsPresetInfo {
        id: "adguard",
        label: "AdGuard DNS",
        summary: "94.140.14.14 / 94.140.15.15（加密解析 + 广告过滤）",
        dot_host: "dns.adguard-dns.com",
        doh_uri: "https://dns.adguard-dns.com/dns-query",
        bootstrap_ips: &["94.140.14.14", "94.140.15.15"],
    },
];

pub fn dns_presets() -> &'static [DnsPresetInfo] {
    BUILTIN_DNS_PRESETS
}

pub fn find_dns_preset(id: &str) -> Option<&'static DnsPresetInfo> {
    BUILTIN_DNS_PRESETS.iter().find(|p| p.id == id)
}

/// Build a validated `DnsConfigSpec::Program` for a built-in encrypted DNS
/// preset with explicit bootstrap IPs so resolution never deadlocks.
pub fn build_dns_preset(id: &str, mode: DnsPresetMode) -> Result<DnsConfigSpec, &'static str> {
    let preset = find_dns_preset(id).ok_or("unknown DNS preset id")?;
    let mut text = String::new();
    let mut next_id = 0usize;
    let mut candidates = Vec::new();
    match mode {
        DnsPresetMode::Dot => {
            for ip in preset.bootstrap_ips {
                let _ = writeln!(
                    text,
                    "upstream {next_id} dot {} {ip} {DNS_DOT_DEFAULT_PORT}",
                    preset.dot_host
                );
                candidates.push(next_id);
                next_id += 1;
            }
        }
        DnsPresetMode::Doh => {
            for ip in preset.bootstrap_ips {
                let _ = writeln!(text, "upstream {next_id} doh {} {ip}", preset.doh_uri);
                candidates.push(next_id);
                next_id += 1;
            }
        }
        DnsPresetMode::DohWithDotFallback => {
            for ip in preset.bootstrap_ips {
                let _ = writeln!(text, "upstream {next_id} doh {} {ip}", preset.doh_uri);
                candidates.push(next_id);
                next_id += 1;
            }
            for ip in preset.bootstrap_ips {
                let _ = writeln!(
                    text,
                    "upstream {next_id} dot {} {ip} {DNS_DOT_DEFAULT_PORT}",
                    preset.dot_host
                );
                candidates.push(next_id);
                next_id += 1;
            }
        }
    }
    let route_line: String = candidates
        .iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join(" ");
    let _ = writeln!(text, "route 0 {route_line}");
    parse_dns_config_spec(&text)
}

/// Detect whether a saved `DnsConfigSpec` exactly matches one of the built-in presets.
pub fn detect_dns_preset(spec: &DnsConfigSpec) -> Option<(&'static str, DnsPresetMode)> {
    for preset in BUILTIN_DNS_PRESETS {
        for mode in DnsPresetMode::ALL {
            if let Ok(built) = build_dns_preset(preset.id, mode) {
                if &built == spec {
                    return Some((preset.id, mode));
                }
            }
        }
    }
    None
}

fn format_ip_bytes(family: IpFamily, address: [u8; 16]) -> Option<String> {
    match family {
        IpFamily::V4 => Some(
            Ipv4Addr::new(address[0], address[1], address[2], address[3]).to_string(),
        ),
        IpFamily::V6 => Some(Ipv6Addr::from(address).to_string()),
        IpFamily::Any => None,
    }
}

fn format_endpoint_line(id: usize, ep: &DnsEndpointSpec) -> String {
    let ip_opt = format_ip_bytes(ep.family, ep.address);
    match ep.transport {
        DnsTransport::Udp => {
            let name = String::from_utf8_lossy(&ep.identity);
            let name = if name.is_empty() { "dns.local" } else { &name };
            let ip = ip_opt.as_deref().unwrap_or("0.0.0.0");
            format!("upstream {id} udp {name} {ip} {}", ep.port)
        }
        DnsTransport::Tcp => {
            let name = String::from_utf8_lossy(&ep.identity);
            let name = if name.is_empty() { "dns.local" } else { &name };
            let ip = ip_opt.as_deref().unwrap_or("0.0.0.0");
            format!("upstream {id} tcp {name} {ip} {}", ep.port)
        }
        DnsTransport::Dot => {
            let identity = String::from_utf8_lossy(&ep.identity);
            let ip = ip_opt.as_deref().unwrap_or("-");
            format!("upstream {id} dot {identity} {ip} {}", ep.port)
        }
        DnsTransport::Doh => {
            let (host, path) = match ep.identity.iter().position(|&b| b == 0) {
                Some(idx) => (
                    String::from_utf8_lossy(&ep.identity[..idx]).into_owned(),
                    String::from_utf8_lossy(&ep.identity[idx + 1..]).into_owned(),
                ),
                None => (
                    String::from_utf8_lossy(&ep.identity).into_owned(),
                    "/dns-query".to_string(),
                ),
            };
            let host_authority = if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]")
            } else {
                host
            };
            let uri = if ep.port == DNS_DOH_DEFAULT_PORT {
                format!("https://{host_authority}{path}")
            } else {
                format!("https://{host_authority}:{}{path}", ep.port)
            };
            match ip_opt {
                Some(ip) => format!("upstream {id} doh {uri} {ip}"),
                None => format!("upstream {id} doh {uri}"),
            }
        }
    }
}

/// Format any `DnsConfigSpec` into canonical `parse_dns_config_spec`-compatible text.
pub fn format_dns_config_spec(spec: &DnsConfigSpec) -> String {
    match spec {
        DnsConfigSpec::Off => "off".to_string(),
        DnsConfigSpec::SimpleUdp {
            family,
            address,
            port,
        } => {
            let ip = format_ip_bytes(*family, *address).unwrap_or_else(|| "1.1.1.1".to_string());
            format!("udp {ip} {port}")
        }
        DnsConfigSpec::Program {
            endpoints,
            routes,
            exceptions,
        } => {
            let mut out = String::new();
            for (idx, ep) in endpoints.iter().enumerate() {
                let _ = writeln!(out, "{}", format_endpoint_line(idx, ep));
            }
            for (idx, DnsRouteSpec { candidates }) in routes.iter().enumerate() {
                let list: String = candidates
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(" ");
                let _ = writeln!(out, "route {idx} {list}");
            }
            for exc in exceptions {
                let mode = match exc.mode {
                    DomainMatchMode::Exact => "exact",
                    DomainMatchMode::Descendants => "descendants",
                };
                if exc.target == 0 {
                    let _ = writeln!(out, "exception {mode} {} original", exc.name);
                } else {
                    let _ = writeln!(out, "exception {mode} {} route {}", exc.name, exc.route);
                }
            }
            out.trim_end().to_string()
        }
    }
}

/// Concise human-readable summary of a `DnsConfigSpec` for UI cards.
pub fn summarize_dns_config_spec(spec: &DnsConfigSpec) -> String {
    if let Some((id, mode)) = detect_dns_preset(spec) {
        if let Some(info) = find_dns_preset(id) {
            return format!("{} · {}", info.label, mode.label_zh());
        }
    }
    match spec {
        DnsConfigSpec::Off => "跟随系统默认解析器".to_string(),
        DnsConfigSpec::SimpleUdp {
            family,
            address,
            port,
        } => {
            let ip = format_ip_bytes(*family, *address).unwrap_or_else(|| "?".to_string());
            format!("自定义 UDP {ip}:{port}")
        }
        DnsConfigSpec::Program {
            endpoints,
            routes,
            exceptions,
        } => {
            let dot_n = endpoints
                .iter()
                .filter(|e| e.transport == DnsTransport::Dot)
                .count();
            let doh_n = endpoints
                .iter()
                .filter(|e| e.transport == DnsTransport::Doh)
                .count();
            format!(
                "自定义 DNS 程序（{} 上游：{} DoT / {} DoH，{} 路由，{} 例外）",
                endpoints.len(),
                dot_n,
                doh_n,
                routes.len(),
                exceptions.len()
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DNS_MAX_ENDPOINTS;

    #[test]
    fn all_builtin_presets_validate_and_roundtrip_all_modes() {
        assert_eq!(dns_presets().len(), 4);
        for preset in dns_presets() {
            for mode in DnsPresetMode::ALL {
                let spec = build_dns_preset(preset.id, mode).expect("valid preset");
                let DnsConfigSpec::Program {
                    endpoints, routes, ..
                } = &spec
                else {
                    panic!("preset must produce Program spec");
                };
                assert!(!endpoints.is_empty() && endpoints.len() <= DNS_MAX_ENDPOINTS);
                assert_eq!(routes.len(), 1);
                if mode == DnsPresetMode::DohWithDotFallback {
                    assert_eq!(endpoints[0].transport, DnsTransport::Doh);
                    assert_eq!(endpoints.last().unwrap().transport, DnsTransport::Dot);
                    assert_eq!(routes[0].candidates[0], 0);
                }
                let text = format_dns_config_spec(&spec);
                let reparsed = parse_dns_config_spec(&text).expect("roundtrip parse");
                assert_eq!(reparsed, spec, "roundtrip mismatch for {} {:?}", preset.id, mode);
                assert_eq!(detect_dns_preset(&spec), Some((preset.id, mode)));
            }
        }
    }

    #[test]
    fn format_roundtrip_off_simple_and_exceptions() {
        let off = DnsConfigSpec::Off;
        assert_eq!(parse_dns_config_spec(&format_dns_config_spec(&off)), Ok(off));

        let udp = parse_dns_config_spec("udp 9.9.9.9 5353").unwrap();
        assert_eq!(parse_dns_config_spec(&format_dns_config_spec(&udp)), Ok(udp));

        let prog = parse_dns_config_spec(
            "upstream 0 dot dns.quad9.net 9.9.9.9 853\n\
             upstream 1 doh https://dns.quad9.net/dns-query 9.9.9.9\n\
             route 0 0 1\n\
             exception descendants corp.internal original\n\
             exception exact api.example.com route 0",
        )
        .unwrap();
        assert_eq!(parse_dns_config_spec(&format_dns_config_spec(&prog)), Ok(prog));
    }
}
