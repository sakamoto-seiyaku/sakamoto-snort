use crate::client::is_runtime_paused;
use sakamoto_control_ipc::{
    parse_subject, AppCatalogItem, AppsCatalogReply, ControlRuntimeStatus, NetworkContext,
    ParsedSubject, ResourceScopeRefV2, ResourceScopeSpecV2, RuleDirectionV2, RuntimeProfile,
    RuntimeState, ScopeEntry, TargetPlatform,
};

pub fn runtime_state_label(status: &ControlRuntimeStatus) -> &'static str {
    if is_runtime_paused(status) {
        return "paused";
    }
    match status.state {
        RuntimeState::Stopped => "stopped",
        RuntimeState::Starting => "starting",
        RuntimeState::Running => "running",
        RuntimeState::Stopping => "stopping",
        RuntimeState::Error => "error",
    }
}

pub fn runtime_profile_label(profile: RuntimeProfile) -> String {
    // Display the protocol spelling, independent of the host's available modes.
    match serde_json::to_value(profile) {
        Ok(serde_json::Value::String(label)) => label,
        _ => "-".into(),
    }
}

/// Convert `NetworkContext` to Chinese display label.
pub const fn network_context_label(ctx: NetworkContext) -> &'static str {
    match ctx {
        NetworkContext::Wifi => "Wi-Fi",
        NetworkContext::Mobile => "移动数据",
        NetworkContext::Vpn => "VPN",
    }
}

pub const fn direction_v2_label(dir: RuleDirectionV2) -> &'static str {
    match dir {
        RuleDirectionV2::Any => "不限方向",
        RuleDirectionV2::Inbound => "入站",
        RuleDirectionV2::Outbound => "出站",
        RuleDirectionV2::Forward => "转发",
    }
}

/// Filter sentinel `u32::MAX` (`4294967295`) out of any raw UID before display.
pub const fn valid_uid(raw_uid: Option<u32>) -> Option<u32> {
    match raw_uid {
        Some(uid) if uid != u32::MAX => Some(uid),
        _ => None,
    }
}

/// True when the raw subject string represents an unresolved/unknown owner.
pub fn is_unknown_subject(subj: &str) -> bool {
    subj.trim().eq_ignore_ascii_case("unknown")
}

/// True when the raw subject string represents the sentinel wildcard UID (`4294967295`).
pub fn is_sentinel_uid_subject(subj: &str) -> bool {
    let s = subj.trim();
    s == "4294967295"
        || s.eq_ignore_ascii_case("android.uid:4294967295")
        || s.eq_ignore_ascii_case("linux.uid:4294967295")
}

/// Extract an explicit numeric UID ONLY when the canonical subject itself is a
/// UID subject (`android.uid:<n>` or `linux.uid:<n>`) with a valid non-sentinel UID.
/// Non-UID subjects (`linux.svc:*`, `subnet:*`, `device.ip:*`, `linux.app:*`,
/// `android.app:*`, `unknown`) return `None` so UID 0 is never confused with them.
pub fn subject_explicit_uid(subj: &str) -> Option<u32> {
    match parse_subject(subj.trim()).ok()? {
        ParsedSubject::AndroidUid(u) | ParsedSubject::LinuxUid(u) => valid_uid(Some(u)),
        _ => None,
    }
}

fn is_redundant_uid_label(label: &str, uid: u32) -> bool {
    let trimmed = label.trim();
    trimmed.eq_ignore_ascii_case(&format!("uid {uid}"))
        || trimmed.eq_ignore_ascii_case(&format!("uid:{uid}"))
        || trimmed == uid.to_string()
}

fn find_catalog_by_uid<'a>(
    items: &'a [AppCatalogItem],
    uid: u32,
) -> Option<&'a AppCatalogItem> {
    use sakamoto_control_ipc::AppCatalogKind;
    // Prefer an exact `*.uid:<uid>` entry, then non-service entries with matching valid UID.
    let linux_key = format!("linux.uid:{uid}");
    let android_key = format!("android.uid:{uid}");
    items
        .iter()
        .find(|item| {
            item.subject.eq_ignore_ascii_case(&linux_key)
                || item.subject.eq_ignore_ascii_case(&android_key)
        })
        .or_else(|| {
            items.iter().find(|item| {
                valid_uid(Some(item.uid)) == Some(uid) && item.kind != AppCatalogKind::Service
            })
        })
}

fn find_catalog_match<'a>(
    catalog: Option<&'a AppsCatalogReply>,
    subject: Option<&str>,
    raw_uid: Option<u32>,
) -> Option<&'a AppCatalogItem> {
    let reply = catalog?;
    if let Some(subj) = subject.map(str::trim).filter(|s| !s.is_empty()) {
        // Never match unknown or sentinel subjects against raw_uid (e.g. uid==0 -> root).
        if is_unknown_subject(subj) || is_sentinel_uid_subject(subj) {
            return None;
        }
        if let Some(item) = reply
            .items
            .iter()
            .find(|item| item.subject.eq_ignore_ascii_case(subj))
        {
            return Some(item);
        }
        // Only fall back to UID lookup when the subject itself is a canonical UID subject.
        // Explicit non-UID subjects (`linux.svc:*`, `subnet:*`, `device.ip:*`, `linux.app:*`,
        // `android.app:*`, etc.) must NEVER fall back to `raw_uid` and match `root` (UID 0).
        if let Some(uid) = subject_explicit_uid(subj) {
            return find_catalog_by_uid(&reply.items, uid);
        }
        return None;
    }
    if let Some(uid) = valid_uid(raw_uid) {
        return find_catalog_by_uid(&reply.items, uid);
    }
    None
}

/// Format an `Application Subject` (and optional legacy `raw_uid`) into
/// `(primary_label, optional_subtitle)` with zero `u32::MAX` (`4294967295`)
/// leakage and zero redundant `UID <n> · UID <n>` duplication.
pub fn format_subject_parts(
    subject: Option<&str>,
    raw_uid: Option<u32>,
    catalog: Option<&AppsCatalogReply>,
) -> (String, Option<String>) {
    let clean_subject = subject.map(str::trim).filter(|s| !s.is_empty());
    let clean_uid = valid_uid(raw_uid);

    if let Some(item) = find_catalog_match(catalog, clean_subject, clean_uid) {
        let name = item.label.trim();
        let pkg = item.package.as_deref().map(str::trim).unwrap_or("");
        let item_uid = valid_uid(Some(item.uid));
        let canonical = clean_subject.unwrap_or(item.subject.as_str());
        let primary = if !name.is_empty() && !item_uid.is_some_and(|u| is_redundant_uid_label(name, u)) {
            name.to_string()
        } else if !pkg.is_empty() {
            pkg.to_string()
        } else if let Some(u) = item_uid {
            format!("UID {u}")
        } else {
            canonical.to_string()
        };
        let subtitle = if primary == canonical {
            None
        } else {
            Some(canonical.to_string())
        };
        return (primary, subtitle);
    }

    if let Some(subj) = clean_subject {
        if is_unknown_subject(subj) {
            return ("未知主体".to_string(), None);
        }
        if is_sentinel_uid_subject(subj) {
            return ("全部本机应用".to_string(), None);
        }
        if let Ok(parsed) = parse_subject(subj) {
            return match parsed {
                ParsedSubject::DeviceIp(ip) => (format!("局域网设备 {ip}"), Some(subj.to_string())),
                ParsedSubject::Subnet {
                    network,
                    prefix_len,
                } => (
                    format!("局域网段 {network}/{prefix_len}"),
                    Some(subj.to_string()),
                ),
                ParsedSubject::LinuxSvc(name) => {
                    (format!("系统服务 {name}"), Some(subj.to_string()))
                }
                ParsedSubject::AndroidApp(pkg) | ParsedSubject::LinuxApp(pkg) => {
                    (pkg, Some(subj.to_string()))
                }
                ParsedSubject::AndroidUid(u) | ParsedSubject::LinuxUid(u) => {
                    if u == u32::MAX {
                        ("全部本机应用".to_string(), None)
                    } else {
                        (format!("UID {u}"), Some(subj.to_string()))
                    }
                }
                ParsedSubject::WinPkg(id)
                | ParsedSubject::WinSvc(id)
                | ParsedSubject::WinExe(id) => (id, Some(subj.to_string())),
                ParsedSubject::WinSys => ("Windows 系统".to_string(), Some(subj.to_string())),
            };
        }
        return (subj.to_string(), None);
    }

    if let Some(uid) = clean_uid {
        return (format!("UID {uid}"), None);
    }

    ("全部本机应用".to_string(), None)
}

/// Single-line display string for `Application Subject` in activity/rule rows.
pub fn format_subject_inline(
    subject: Option<&str>,
    raw_uid: Option<u32>,
    catalog: Option<&AppsCatalogReply>,
) -> String {
    let (primary, subtitle) = format_subject_parts(subject, raw_uid, catalog);
    match subtitle {
        Some(sub) if !sub.is_empty() && sub != primary => format!("{primary} ({sub})"),
        _ => primary,
    }
}

/// Display label for `network_gate_card` rows: shows human-friendly app name,
/// optional `(UID n)` only when a valid distinct UID exists and isn't already
/// repeated, plus the canonical subject identifier when non-redundant.
pub fn format_network_gate_subject_label(
    subject: &str,
    catalog: Option<&AppsCatalogReply>,
) -> String {
    let trimmed = subject.trim();
    if let Some(item) = find_catalog_match(catalog, Some(trimmed), None) {
        let name = item.label.trim();
        let pkg = item.package.as_deref().map(str::trim).unwrap_or("");
        let uid = valid_uid(Some(item.uid));
        let base = if !name.is_empty() {
            name
        } else if !pkg.is_empty() {
            pkg
        } else {
            trimmed
        };
        if let Some(u) = uid {
            if is_redundant_uid_label(base, u) {
                return format!("UID {u}");
            }
            if trimmed.eq_ignore_ascii_case(&format!("android.uid:{u}"))
                || trimmed.eq_ignore_ascii_case(&format!("linux.uid:{u}"))
            {
                return format!("{base} (UID {u})");
            }
            return format!("{base} (UID {u}) · {trimmed}");
        }
        if base == trimmed {
            return base.to_string();
        }
        return format!("{base} ({trimmed})");
    }

    let (primary, subtitle) = format_subject_parts(Some(trimmed), None, None);
    match subtitle {
        Some(sub) if sub != primary => format!("{primary} · {sub}"),
        _ => primary,
    }
}

/// True when a subject belongs to a different platform than the current host.
pub fn is_subject_foreign_for_current_platform(subject: Option<&str>) -> bool {
    let Some(raw) = subject.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    parse_subject(raw)
        .map(|parsed| parsed.is_foreign_for(TargetPlatform::current()))
        .unwrap_or(false)
}

/// Human-readable status summary for Hotspot / Gateway Forward Protection.
pub fn format_forward_hook_state(
    enabled: bool,
    hook_state: Option<&str>,
    profile: Option<RuntimeProfile>,
) -> String {
    if matches!(profile, Some(RuntimeProfile::Vpn)) {
        return "VPN 模式不适用（仅 Root / 系统级模式支持热点转发接管）".to_string();
    }
    match hook_state.map(str::trim).filter(|s| !s.is_empty()) {
        Some("active") => "已开启（FORWARD 钩子活跃）".to_string(),
        Some("not_applicable_in_vpn_mode") => {
            "VPN 模式不适用（仅 Root / 系统级模式支持热点转发接管）".to_string()
        }
        Some("degraded") => "钩子降级告警".to_string(),
        Some(raw) if raw.starts_with("degraded:") => {
            let detail = raw.trim_start_matches("degraded:").trim();
            if detail.is_empty() {
                "钩子降级告警".to_string()
            } else {
                format!("钩子降级告警: {detail}")
            }
        }
        Some("disabled") => "未开启".to_string(),
        Some("inactive") => {
            if enabled {
                "已开启（待防护启动后挂载 FORWARD 链）".to_string()
            } else {
                "未开启（服务未运行）".to_string()
            }
        }
        Some(other) => {
            if enabled {
                format!("已开启 ({other})")
            } else {
                format!("未开启 ({other})")
            }
        }
        None => {
            if enabled {
                "已开启".to_string()
            } else {
                "未开启".to_string()
            }
        }
    }
}

/// Human-readable label for a Resource Scope drop reason in activity records.
pub fn format_scope_drop_reason(reason: &str) -> String {
    let lower = reason.trim().to_ascii_lowercase();
    match lower.as_str() {
        "" => String::new(),
        "rate" | "rate_limit" | "rate_limited" | "ratelimit" | "tb" => {
            "限速丢包 (Rate Limit)".to_string()
        }
        "quota" | "quota_exceeded" | "byte_quota" => "超流量配额 (Quota)".to_string(),
        "conns" | "max_conns" | "conn_limit" | "concurrency" => "超最大并发连接 (Max Conns)".to_string(),
        _ => format!("限流/配额拦截 ({})", reason.trim()),
    }
}

/// Format bytes-per-second rate into readable KB/s or Mbps.
pub fn format_rate_bps(rate_bps: u64) -> String {
    if rate_bps == 0 {
        return "不限速".to_string();
    }
    let bits_per_sec = rate_bps.saturating_mul(8);
    if bits_per_sec >= 1_000_000 && bits_per_sec % 1_000_000 == 0 {
        format!("{} Mbps", bits_per_sec / 1_000_000)
    } else if rate_bps >= 1_000_000 {
        format!("{:.1} Mbps", (bits_per_sec as f64) / 1_000_000.0)
    } else if rate_bps >= 1024 {
        format!("{} KB/s", (rate_bps + 512) / 1024)
    } else {
        format!("{rate_bps} B/s")
    }
}

/// Format byte quota or burst window into readable KB / MB / GB.
pub fn format_bytes_human(bytes: u64) -> String {
    const GIB: u64 = 1024 * 1024 * 1024;
    const MIB: u64 = 1024 * 1024;
    const KIB: u64 = 1024;
    if bytes == 0 {
        return "不限".to_string();
    }
    if bytes >= GIB && bytes % GIB == 0 {
        format!("{} GB", bytes / GIB)
    } else if bytes >= GIB {
        format!("{:.2} GB", (bytes as f64) / (GIB as f64))
    } else if bytes >= MIB && bytes % MIB == 0 {
        format!("{} MB", bytes / MIB)
    } else if bytes >= MIB {
        format!("{:.1} MB", (bytes as f64) / (MIB as f64))
    } else if bytes >= KIB {
        format!("{} KB", (bytes + 512) / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Compact summary of a rule's `ResourceScopeRefV2`.
pub fn format_resource_scope_summary(
    scope_ref: &ResourceScopeRefV2,
    named_scopes: &std::collections::BTreeMap<u32, ScopeEntry>,
) -> String {
    match scope_ref {
        ResourceScopeRefV2::ById { scope_id } => {
            if let Some(entry) = named_scopes.get(scope_id) {
                let spec = ResourceScopeSpecV2 {
                    scope_id: Some(entry.scope_id),
                    mode: entry.mode,
                    rate_bps: entry.rate_bps,
                    burst_bytes: entry.burst_bytes,
                    quota_bytes: entry.quota_bytes,
                    max_conns: entry.max_conns,
                    flags: entry.flags,
                };
                format!("配额组 #{scope_id} ({})", format_scope_spec_summary(&spec))
            } else {
                format!("配额组 #{scope_id}")
            }
        }
        ResourceScopeRefV2::Inline(spec) => format_scope_spec_summary(spec),
    }
}

pub fn format_scope_spec_summary(spec: &ResourceScopeSpecV2) -> String {
    let mut parts = Vec::new();
    if spec.rate_bps > 0 {
        parts.push(format!("限速 {}", format_rate_bps(spec.rate_bps)));
    }
    if spec.quota_bytes > 0 {
        parts.push(format!("配额 {}", format_bytes_human(spec.quota_bytes)));
    }
    if spec.max_conns > 0 {
        parts.push(format!("并发 ≤{}", spec.max_conns));
    }
    if parts.is_empty() {
        "已配置限额".to_string()
    } else {
        parts.join(" · ")
    }
}

/// Format an L7 protocol key (e.g. `"tls"`, `"wireguard"`, `"postgresql"`) into a
/// clean badge label covering all 43 active SVI catalog protocols + 3 signal bits.
pub fn format_l7_protocol_badge(key: &str) -> String {
    match key.trim().to_ascii_lowercase().as_str() {
        "dns" => "DNS".into(),
        "http" => "HTTP".into(),
        "http2" => "HTTP/2".into(),
        "tls" | "ssl" => "TLS".into(),
        "quic" => "QUIC".into(),
        "ssh" => "SSH".into(),
        "mdns" => "mDNS".into(),
        "smtp" => "SMTP".into(),
        "imap" => "IMAP".into(),
        "pop3" => "POP3".into(),
        "ftp" => "FTP".into(),
        "ftp-control" | "ftp_control" => "FTP Control".into(),
        "ftp-data" | "ftp_data" => "FTP Data".into(),
        "ftps" => "FTPS".into(),
        "smb" => "SMB".into(),
        "ntp" => "NTP".into(),
        "wireguard" => "WireGuard".into(),
        "openvpn" => "OpenVPN".into(),
        "socks4" => "SOCKS4".into(),
        "socks5" => "SOCKS5".into(),
        "stun" => "STUN".into(),
        "rtp" => "RTP".into(),
        "rtcp" => "RTCP".into(),
        "sip" => "SIP".into(),
        "dtls" => "DTLS".into(),
        "mqtt" => "MQTT".into(),
        "redis" => "Redis".into(),
        "postgresql" | "postgres" => "PostgreSQL".into(),
        "mysql" => "MySQL".into(),
        "ldap" => "LDAP".into(),
        "kerberos" => "Kerberos".into(),
        "snmp" => "SNMP".into(),
        "syslog" => "Syslog".into(),
        "bgp" => "BGP".into(),
        "rdp" => "RDP".into(),
        "rtsp" => "RTSP".into(),
        "websocket" => "WebSocket".into(),
        "irc" => "IRC".into(),
        "amqp" => "AMQP".into(),
        "memcached" => "Memcached".into(),
        "tftp" => "TFTP".into(),
        "dhcp" => "DHCP".into(),
        "modbus" => "Modbus".into(),
        "bittorrent" => "BitTorrent".into(),
        "ech" | "ech-seen" | "ech_seen" => "ECH".into(),
        "quic_v2" | "quic-v2" | "quic-v2-seen" | "quic_v2_seen" => "QUIC v2".into(),
        "grpc" | "grpc-seen" | "grpc_seen" => "gRPC".into(),
        other => other.to_ascii_uppercase(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sakamoto_control_ipc::{AppCatalogKind, AppCatalogSource, Platform};

    fn sample_catalog() -> AppsCatalogReply {
        AppsCatalogReply {
            platform: Platform::Linux,
            revision: 1,
            generated_at_us: 1,
            source: AppCatalogSource::Passwd,
            stale: false,
            truncated: false,
            total: 3,
            items: vec![
                AppCatalogItem {
                    uid: 1000,
                    subject: "linux.app:org.mozilla.firefox".into(),
                    subject_id: 1,
                    package: Some("org.mozilla.firefox".into()),
                    label: "Firefox".into(),
                    kind: AppCatalogKind::App,
                    user_id: None,
                    profile: None,
                    available: true,
                },
                AppCatalogItem {
                    uid: 10123,
                    subject: "android.app:com.example.mail".into(),
                    subject_id: 2,
                    package: Some("com.example.mail".into()),
                    label: "示例邮件".into(),
                    kind: AppCatalogKind::App,
                    user_id: Some(0),
                    profile: Some("personal".into()),
                    available: true,
                },
                AppCatalogItem {
                    uid: 10999,
                    subject: "android.uid:10999".into(),
                    subject_id: 3,
                    package: None,
                    label: "UID 10999".into(),
                    kind: AppCatalogKind::User,
                    user_id: Some(0),
                    profile: None,
                    available: true,
                },
            ],
        }
    }

    #[test]
    fn never_leaks_u32_max_or_redundant_uid_suffix() {
        let cat = sample_catalog();
        let (p, s) = format_subject_parts(None, Some(u32::MAX), Some(&cat));
        assert_eq!(p, "全部本机应用");
        assert_eq!(s, None);
        assert!(!p.contains("4294967295"));

        let inline_max = format_subject_inline(Some("android.uid:4294967295"), Some(u32::MAX), Some(&cat));
        assert!(!inline_max.contains("4294967295"));
        assert_eq!(inline_max, "全部本机应用");

        // Fallback label that is already "UID 10999" must not repeat "· UID 10999".
        let gate_uid_only = format_network_gate_subject_label("android.uid:10999", Some(&cat));
        assert_eq!(gate_uid_only, "UID 10999");
        assert!(!gate_uid_only.contains("· UID 10999"));
        assert!(!gate_uid_only.contains("(UID 10999)"));
    }

    #[test]
    fn formats_friendly_subjects_across_platforms_and_lan_devices() {
        let cat = sample_catalog();
        assert_eq!(
            format_subject_inline(Some("linux.app:org.mozilla.firefox"), Some(1000), Some(&cat)),
            "Firefox (linux.app:org.mozilla.firefox)"
        );
        assert_eq!(
            format_subject_inline(Some("device.ip:192.168.43.10"), Some(u32::MAX), Some(&cat)),
            "局域网设备 192.168.43.10 (device.ip:192.168.43.10)"
        );
        assert_eq!(
            format_subject_inline(Some("subnet:192.168.43.0/24"), None, Some(&cat)),
            "局域网段 192.168.43.0/24 (subnet:192.168.43.0/24)"
        );
        assert_eq!(
            format_subject_inline(Some("linux.svc:sshd"), None, Some(&cat)),
            "系统服务 sshd (linux.svc:sshd)"
        );
        // Gate label retains friendly app name + (UID n) for E2E & clarity.
        let mail_gate = format_network_gate_subject_label("android.app:com.example.mail", Some(&cat));
        assert!(mail_gate.contains("示例邮件 (UID 10123)"));
        assert!(mail_gate.contains("android.app:com.example.mail"));
    }

    #[test]
    fn formats_forward_hook_and_scope_drop_reasons() {
        assert!(format_forward_hook_state(false, Some("disabled"), Some(RuntimeProfile::LinuxHost))
            .contains("未开启"));
        assert!(format_forward_hook_state(true, Some("active"), Some(RuntimeProfile::LinuxHost))
            .contains("已开启"));
        assert!(
            format_forward_hook_state(true, Some("not_applicable_in_vpn_mode"), Some(RuntimeProfile::Vpn))
                .contains("VPN 模式不适用")
        );
        assert!(
            format_forward_hook_state(true, Some("degraded:nft_failed"), Some(RuntimeProfile::LinuxHost))
                .contains("降级告警: nft_failed")
        );
        assert!(format_scope_drop_reason("rate_limit").contains("限速"));
        assert!(format_scope_drop_reason("quota").contains("配额"));
        assert!(format_scope_drop_reason("max_conns").contains("并发"));
    }

    #[test]
    fn formats_all_43_svi_catalog_protocols_and_3_signals() {
        let mut count = 0usize;
        for entry in sakamoto_control_ipc::active_l7_protocol_entries() {
            let label = format_l7_protocol_badge(entry.key);
            assert!(
                !label.is_empty(),
                "badge for catalog key '{}' must be non-empty",
                entry.key
            );
            count += 1;
        }
        assert_eq!(count, 43);
        assert_eq!(format_l7_protocol_badge("postgresql"), "PostgreSQL");
        assert_eq!(format_l7_protocol_badge("postgres"), "PostgreSQL");
        assert_eq!(format_l7_protocol_badge("ftp-control"), "FTP Control");
        assert_eq!(format_l7_protocol_badge("ftp-data"), "FTP Data");
        assert_eq!(format_l7_protocol_badge("ftps"), "FTPS");
        assert_eq!(format_l7_protocol_badge("socks4"), "SOCKS4");
        assert_eq!(format_l7_protocol_badge("mdns"), "mDNS");
        assert_eq!(format_l7_protocol_badge("dtls"), "DTLS");
        assert_eq!(format_l7_protocol_badge("rtp"), "RTP");
        assert_eq!(format_l7_protocol_badge("rtcp"), "RTCP");
        assert_eq!(format_l7_protocol_badge("syslog"), "Syslog");
        assert_eq!(format_l7_protocol_badge("ech"), "ECH");
        assert_eq!(format_l7_protocol_badge("quic_v2"), "QUIC v2");
        assert_eq!(format_l7_protocol_badge("grpc"), "gRPC");
    }

    #[test]
    fn uid_zero_root_is_never_confused_with_unknown_or_non_uid_subjects() {
        let mut cat = sample_catalog();
        cat.items.push(AppCatalogItem {
            uid: 0,
            subject: "linux.uid:0".into(),
            subject_id: 100,
            package: None,
            label: "root".into(),
            kind: AppCatalogKind::System,
            user_id: None,
            profile: None,
            available: true,
        });
        cat.items.push(AppCatalogItem {
            uid: u32::MAX,
            subject: "linux.svc:sshd.service".into(),
            subject_id: 101,
            package: Some("sshd.service".into()),
            label: "OpenSSH".into(),
            kind: AppCatalogKind::Service,
            user_id: None,
            profile: None,
            available: true,
        });

        // Unknown subject with raw_uid=Some(0) must NEVER render as root.
        assert_eq!(
            format_subject_inline(Some("unknown"), Some(0), Some(&cat)),
            "未知主体"
        );
        assert_eq!(
            format_subject_inline(Some("UNKNOWN"), Some(0), Some(&cat)),
            "未知主体"
        );

        // Non-UID subjects with raw_uid=Some(0) must NEVER fall back to root.
        let svc = format_subject_inline(Some("linux.svc:nginx.service"), Some(0), Some(&cat));
        assert_eq!(svc, "系统服务 nginx.service (linux.svc:nginx.service)");
        assert!(!svc.contains("root"));

        let subnet = format_subject_inline(Some("subnet:192.168.43.0/24"), Some(0), Some(&cat));
        assert_eq!(subnet, "局域网段 192.168.43.0/24 (subnet:192.168.43.0/24)");
        assert!(!subnet.contains("root"));

        let dev = format_subject_inline(Some("device.ip:192.168.43.10"), Some(0), Some(&cat));
        assert_eq!(dev, "局域网设备 192.168.43.10 (device.ip:192.168.43.10)");
        assert!(!dev.contains("root"));

        // Sentinel subject with raw_uid=Some(0) must NEVER render as root.
        assert_eq!(
            format_subject_inline(Some("linux.uid:4294967295"), Some(0), Some(&cat)),
            "全部本机应用"
        );

        // Genuine UID 0 subject or raw_uid=Some(0) without non-UID subject still renders root.
        assert_eq!(
            format_subject_inline(Some("linux.uid:0"), Some(0), Some(&cat)),
            "root (linux.uid:0)"
        );
        assert_eq!(
            format_subject_inline(None, Some(0), Some(&cat)),
            "root (linux.uid:0)"
        );
        assert_eq!(
            format_subject_inline(Some("linux.uid:0"), Some(0), None),
            "UID 0 (linux.uid:0)"
        );
    }

    #[test]
    fn format_forward_hook_state_handles_bare_and_suffixed_degraded() {
        assert_eq!(
            format_forward_hook_state(true, Some("degraded"), None),
            "钩子降级告警"
        );
        assert_eq!(
            format_forward_hook_state(true, Some("degraded:"), None),
            "钩子降级告警"
        );
        assert_eq!(
            format_forward_hook_state(true, Some("degraded:forward_chain_missing"), None),
            "钩子降级告警: forward_chain_missing"
        );
    }
}
