use super::*;

impl ObservationStore {
    pub fn query_activity_page(
        &self,
        params: &sakamoto_product_observation::activity::ActivityPageParams,
        source: &str,
    ) -> sakamoto_product_observation::activity::ActivityPageResponse {
        use sakamoto_product_observation::activity::{
            ActivityItem, ActivityKind, ActivityPageResponse, MAX_ACTIVITY_PAGE_LIMIT,
        };
        let limit = params.limit.clamp(1, MAX_ACTIVITY_PAGE_LIMIT);
        let keyword_raw = params.keyword.as_deref().unwrap_or("").trim();
        let keyword = keyword_raw.to_ascii_lowercase();
        let subject_filter = params
            .subject
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let l7_filter = params
            .l7_protocol
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let now = self.state.meta.retention_watermark_us;

        let (total, end, items): (usize, usize, Vec<ActivityItem>) = match params.kind {
            ActivityKind::Connections => {
                let mut rows: Vec<(u64, std::cmp::Reverse<&str>, &Baseline)> =
                    if keyword.is_empty() && subject_filter.is_none() && l7_filter.is_none() {
                        let mut all = Vec::with_capacity(self.state.recent.len());
                        for (key, row) in &self.state.recent {
                            let age = self.detail_age(
                                row.first_end_us.unwrap_or(now),
                                row.first_end_clock.as_ref(),
                                now,
                            );
                            all.push((age, std::cmp::Reverse(key.as_str()), row));
                        }
                        all
                    } else {
                        self.state
                            .recent
                            .iter()
                            .filter(|(_, row)| {
                                (keyword.is_empty() || self.flow_matches_keyword(row, &keyword))
                                    && subject_filter
                                        .as_deref()
                                        .is_none_or(|sf| self.flow_matches_subject(row, sf))
                                    && l7_filter
                                        .as_deref()
                                        .is_none_or(|lf| flow_matches_l7(row, lf))
                            })
                            .map(|(key, row)| {
                                let age = self.detail_age(
                                    row.first_end_us.unwrap_or(now),
                                    row.first_end_clock.as_ref(),
                                    now,
                                );
                                (age, std::cmp::Reverse(key.as_str()), row)
                            })
                            .collect()
                    };
                let (total, start, end) = select_activity_page(&mut rows, params.offset, limit);
                let items = rows[start..end]
                    .iter()
                    .map(|(_, std::cmp::Reverse(key), baseline)| {
                        self.flow_activity_item(key, baseline)
                    })
                    .collect();
                (total, end, items)
            }
            ActivityKind::Dns => {
                let mut rows: Vec<(u64, std::cmp::Reverse<&str>, &DnsStored)> =
                    if keyword.is_empty() && subject_filter.is_none() && l7_filter.is_none() {
                        let mut all = Vec::with_capacity(self.state.dns.len());
                        for (key, row) in &self.state.dns {
                            let age = self.detail_age(
                                row.received_us,
                                row.received_clock.as_ref(),
                                now,
                            );
                            all.push((age, std::cmp::Reverse(key.as_str()), row));
                        }
                        all
                    } else {
                        self.state
                            .dns
                            .iter()
                            .filter(|(_, row)| {
                                (keyword.is_empty() || self.dns_matches_keyword(row, &keyword))
                                    && subject_filter
                                        .as_deref()
                                        .is_none_or(|sf| self.dns_matches_subject(row, sf))
                                    && l7_filter.as_deref().is_none_or(|lf| lf == "dns")
                            })
                            .map(|(key, row)| {
                                let age = self.detail_age(
                                    row.received_us,
                                    row.received_clock.as_ref(),
                                    now,
                                );
                                (age, std::cmp::Reverse(key.as_str()), row)
                            })
                            .collect()
                    };
                let (total, start, end) = select_activity_page(&mut rows, params.offset, limit);
                let items = rows[start..end]
                    .iter()
                    .map(|(_, std::cmp::Reverse(key), stored)| self.dns_activity_item(key, stored))
                    .collect();
                (total, end, items)
            }
        };
        ActivityPageResponse {
            schema: self.state.meta.schema,
            source: source.to_owned(),
            kind: params.kind,
            keyword: keyword_raw.to_owned(),
            offset: params.offset,
            limit,
            total,
            has_more: end < total,
            items,
            error: None,
        }
    }

    fn flow_rule_name<'a>(&'a self, rec: &'a FlowRecord) -> Option<&'a str> {
        flow_primary_attribution(rec)
            .and_then(|a| {
                if !a.name.is_empty() {
                    Some(a.name.as_str())
                } else if a.winner != 0 {
                    self.state.rule_names.get(&a.winner).and_then(Option::as_deref)
                } else {
                    None
                }
            })
            .or_else(|| {
                rec.target_names
                    .as_ref()
                    .filter(|tn| tn.denied_rule.valid && !tn.denied_rule.name.is_empty())
                    .map(|tn| tn.denied_rule.name.as_str())
            })
    }

    fn baseline_subject_info(&self, baseline: &Baseline) -> (String, u64, Option<u32>) {
        if let Some(subj) = baseline.subject.as_deref().filter(|s| !s.is_empty()) {
            let sid = if subj == "unknown" {
                0
            } else if let Some(hex) = subj.strip_prefix("subject:") {
                u64::from_str_radix(hex, 16).unwrap_or(baseline.record.subject_id)
            } else {
                fnv1a64_subject_id(subj)
            };
            let raw_uid = (baseline.record.uid != u32::MAX
                && baseline.record.subject_kind != SUBJECT_KIND_DEVICE)
                .then_some(baseline.record.uid);
            return (subj.to_string(), sid, raw_uid);
        }
        self.resolve_record_subject(&baseline.record, None)
    }

    fn dns_subject_info(&self, stored: &DnsStored) -> (String, u64, Option<u32>) {
        let raw_uid = (stored.record.uid != u32::MAX).then_some(stored.record.uid);
        if let Some(subj) = stored.subject.as_deref().filter(|s| !s.is_empty()) {
            let sid = if subj == "unknown" {
                0
            } else {
                fnv1a64_subject_id(subj)
            };
            return (subj.to_string(), sid, raw_uid);
        }
        if let Some(uid) = raw_uid {
            if let Some(known) = self.uid_directory.get(&uid) {
                return (known.clone(), fnv1a64_subject_id(known), Some(uid));
            }
            let fallback = default_uid_subject(uid);
            let sid = fnv1a64_subject_id(&fallback);
            return (fallback, sid, Some(uid));
        }
        ("unknown".to_string(), 0, None)
    }

    fn flow_matches_subject(&self, baseline: &Baseline, filter_lower: &str) -> bool {
        let (subj, _, raw_uid) = self.baseline_subject_info(baseline);
        let filter_uid = effective_filter_uid(&subj, raw_uid);
        contains_ascii_lower(&subj, filter_lower)
            || filter_uid.is_some_and(|u| u32_contains(u, filter_lower))
    }

    fn dns_matches_subject(&self, stored: &DnsStored, filter_lower: &str) -> bool {
        let (subj, _, raw_uid) = self.dns_subject_info(stored);
        let filter_uid = effective_filter_uid(&subj, raw_uid);
        contains_ascii_lower(&subj, filter_lower)
            || filter_uid.is_some_and(|u| u32_contains(u, filter_lower))
    }

    fn flow_matches_keyword(&self, baseline: &Baseline, keyword: &str) -> bool {
        let rec = &baseline.record;
        let (subj, _, raw_uid) = self.baseline_subject_info(baseline);
        if contains_ascii_lower(&subj, keyword) {
            return true;
        }
        let proto = protocol_keyword(rec.protocol);
        if !proto.is_empty() && proto.contains(keyword) {
            return true;
        }
        if action_label_lower(flow_action_code(rec)).contains(keyword) {
            return true;
        }
        if flow_target_name(rec).is_some_and(|d| contains_ascii_lower(d, keyword)) {
            return true;
        }
        if self
            .flow_rule_name(rec)
            .is_some_and(|r| contains_ascii_lower(r, keyword))
        {
            return true;
        }
        let bitmap = flow_protocol_bitmap(rec);
        if bitmap != 0 {
            let (l7s, ech, qv2, grpc) = decode_protocol_bitmap_labels(bitmap);
            if l7s.iter().any(|l| contains_ascii_lower(l, keyword))
                || (ech && ("ech-seen".contains(keyword) || "ech".contains(keyword)))
                || (qv2 && ("quic-v2-seen".contains(keyword) || "quic_v2".contains(keyword)))
                || (grpc && ("grpc-seen".contains(keyword) || "grpc".contains(keyword)))
            {
                return true;
            }
        }
        if let Some(reason) = flow_scope_drop_reason(rec) {
            if contains_ascii_lower(reason, keyword) {
                return true;
            }
        }
        let keyword_uid = effective_filter_uid(&subj, raw_uid);
        if u32_contains(u32::from(rec.ports[0]), keyword)
            || u32_contains(u32::from(rec.ports[1]), keyword)
            || keyword_uid.is_some_and(|uid| u32_contains(uid, keyword))
        {
            return true;
        }
        flow_endpoints_match(rec.family, &rec.addresses, keyword)
    }

    fn dns_matches_keyword(&self, stored: &DnsStored, keyword: &str) -> bool {
        let (subj, _, raw_uid) = self.dns_subject_info(stored);
        if contains_ascii_lower(&subj, keyword) {
            return true;
        }
        let keyword_uid = effective_filter_uid(&subj, raw_uid);
        dns_matches_keyword_with_uid(stored, keyword, keyword_uid)
    }

    pub(super) fn flow_activity_item(
        &self,
        key: &str,
        baseline: &Baseline,
    ) -> sakamoto_product_observation::activity::ActivityItem {
        let rec = &baseline.record;
        let (subject, subject_id, raw_uid) = self.baseline_subject_info(baseline);
        let (src_ip, dst_ip) = format_flow_endpoints(rec.family, &rec.addresses);
        let domain = flow_target_name(rec).map(str::to_owned);
        let action_code = flow_action_code(rec);
        let rule_name = self.flow_rule_name(rec).map(str::to_owned);
        let (l7_protocols, ech_seen, quic_v2_seen, grpc_seen) =
            decode_protocol_bitmap_labels(flow_protocol_bitmap(rec));
        let scope_id = flow_scope_id(rec);
        let scope_drop_reason = flow_scope_drop_reason(rec).map(str::to_owned);
        sakamoto_product_observation::activity::ActivityItem {
            id: key.to_owned(),
            kind: sakamoto_product_observation::activity::ActivityKind::Connections,
            timestamp_us: baseline.first_end_us.unwrap_or(rec.activity_utc_us),
            uid: rec.uid,
            subject,
            subject_id,
            raw_uid,
            network: rec.network,
            family: rec.family,
            protocol: rec.protocol,
            direction: rec.origin_device_direction,
            src_ip,
            src_port: rec.ports[0],
            dst_ip,
            dst_port: rec.ports[1],
            domain,
            qtype: None,
            rcode: None,
            action: action_label(action_code).to_owned(),
            rule_name,
            l7_protocols,
            ech_seen,
            quic_v2_seen,
            grpc_seen,
            scope_id,
            scope_drop_reason,
            packets: rec.packets,
            bytes: rec.bytes,
            ct_fastpath: rec.ct_fastpath,
        }
    }

    pub(super) fn dns_activity_item(
        &self,
        key: &str,
        stored: &DnsStored,
    ) -> sakamoto_product_observation::activity::ActivityItem {
        let mut item = dns_activity_item(key, stored);
        let (subject, subject_id, raw_uid) = self.dns_subject_info(stored);
        item.subject = subject;
        item.subject_id = subject_id;
        item.raw_uid = raw_uid;
        item
    }
}

fn flow_protocol_bitmap(rec: &FlowRecord) -> u64 {
    let mut bitmap = 0u64;
    for a in &rec.attribution {
        if a.valid && a.protocols_available {
            bitmap |= a.protocol_set;
        }
    }
    bitmap
}

fn flow_scope_id(rec: &FlowRecord) -> Option<u32> {
    for a in &rec.attribution {
        if a.valid && a.scope_id != 0 {
            return Some(a.scope_id);
        }
    }
    None
}

fn flow_scope_drop_reason(rec: &FlowRecord) -> Option<&'static str> {
    for a in &rec.attribution {
        if a.valid {
            if let Some(label) = scope_drop_reason_label(a.scope_drop_reason) {
                return Some(label);
            }
        }
    }
    None
}

fn flow_matches_l7(baseline: &Baseline, filter_lower: &str) -> bool {
    let bitmap = flow_protocol_bitmap(&baseline.record);
    if bitmap == 0 {
        return false;
    }
    let trimmed = filter_lower.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    let canonical = match lower.as_str() {
        "pg" | "pgsql" => "postgresql",
        "http/2" | "h2" => "http2",
        "ws" | "wss" => "websocket",
        "wg" => "wireguard",
        other => sakamoto_product_observation::canonical_protocol_key_from_name(other)
            .unwrap_or(other),
    };
    let (l7s, ech, qv2, grpc) = decode_protocol_bitmap_labels(bitmap);
    if l7s.iter().any(|l| {
        l.eq_ignore_ascii_case(canonical)
            || l.eq_ignore_ascii_case(&lower)
            || (lower == "ftp"
                && matches!(l.as_str(), "ftp-control" | "ftp-data" | "ftps"))
    }) {
        return true;
    }
    (ech && matches!(canonical, "ech" | "ech-seen" | "ech_seen"))
        || (qv2 && matches!(canonical, "quic-v2" | "quic_v2" | "quic-v2-seen" | "quic_v2_seen"))
        || (grpc && matches!(canonical, "grpc" | "grpc-seen" | "grpc_seen"))
}

fn select_activity_page<'a, T>(
    rows: &mut [(u64, std::cmp::Reverse<&'a str>, &'a T)],
    offset: usize,
    limit: usize,
) -> (usize, usize, usize) {
    let total = rows.len();
    let start = offset.min(total);
    let end = start.saturating_add(limit).min(total);
    if start < end {
        let cmp = |a: &(u64, std::cmp::Reverse<&str>, &T),
                   b: &(u64, std::cmp::Reverse<&str>, &T)| (a.0, a.1).cmp(&(b.0, b.1));
        if end < total {
            rows.select_nth_unstable_by(end, cmp);
        }
        let window = &mut rows[..end];
        if start > 0 {
            window.select_nth_unstable_by(start, cmp);
        }
        window[start..].sort_unstable_by(cmp);
    }
    (total, start, end)
}

fn flow_primary_attribution(rec: &FlowRecord) -> Option<&Attribution> {
    if rec.attribution[0].valid {
        Some(&rec.attribution[0])
    } else if rec.attribution[1].valid {
        Some(&rec.attribution[1])
    } else {
        None
    }
}

fn flow_target_name(rec: &FlowRecord) -> Option<&str> {
    rec.target_names.as_ref().and_then(|tn| {
        tn.denied
            .name
            .as_deref()
            .or(tn.sni.name.as_deref())
            .or(tn.request.name.as_deref())
            .filter(|name| !name.is_empty())
    })
}

fn flow_action_code(rec: &FlowRecord) -> u8 {
    if rec.blocked {
        flow_primary_attribution(rec)
            .map(|a| a.actual_action)
            .filter(|&a| matches!(a, 2 | 3))
            .unwrap_or(2)
    } else {
        flow_primary_attribution(rec).map_or(0, |a| a.actual_action)
    }
}

struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackBuf<N> {
    fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl<const N: usize> std::fmt::Write for StackBuf<N> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let bytes = s.as_bytes();
        if self.len + bytes.len() > N {
            return Err(std::fmt::Error);
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

fn contains_ascii_lower(haystack: &str, needle_lower: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() {
        return true;
    }
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| {
        w.iter()
            .zip(n.iter())
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
    })
}

fn u32_contains(value: u32, needle: &str) -> bool {
    use std::fmt::Write;
    let mut buf = StackBuf::<16>::new();
    let _ = write!(&mut buf, "{value}");
    buf.as_str().contains(needle)
}

fn ipv4_contains(octets: [u8; 4], needle: &str) -> bool {
    use std::fmt::Write;
    let mut buf = StackBuf::<16>::new();
    let _ = write!(
        &mut buf,
        "{}",
        std::net::Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3])
    );
    buf.as_str().contains(needle)
}

fn ipv6_contains(octets: [u8; 16], needle_lower: &str) -> bool {
    use std::fmt::Write;
    let mut buf = StackBuf::<64>::new();
    let _ = write!(&mut buf, "{}", std::net::Ipv6Addr::from(octets));
    contains_ascii_lower(buf.as_str(), needle_lower)
}

fn flow_endpoints_match(family: u8, addresses: &[u8], keyword: &str) -> bool {
    match family {
        4 if addresses.len() >= 8 => {
            ipv4_contains([addresses[0], addresses[1], addresses[2], addresses[3]], keyword)
                || ipv4_contains([addresses[4], addresses[5], addresses[6], addresses[7]], keyword)
        }
        6 if addresses.len() >= 32 => {
            let (Ok(src), Ok(dst)) = (
                <[u8; 16]>::try_from(&addresses[0..16]),
                <[u8; 16]>::try_from(&addresses[16..32]),
            ) else {
                return false;
            };
            ipv6_contains(src, keyword) || ipv6_contains(dst, keyword)
        }
        _ => false,
    }
}

fn dns_ip_matches(family: u8, addr: &[u8; 16], keyword: &str) -> bool {
    match family {
        4 => ipv4_contains([addr[0], addr[1], addr[2], addr[3]], keyword),
        6 => ipv6_contains(*addr, keyword),
        _ => false,
    }
}

fn protocol_keyword(protocol: u8) -> &'static str {
    match protocol {
        6 => "tcp",
        17 => "udp",
        1 => "icmp",
        58 => "icmpv6",
        _ => "",
    }
}

fn action_label_lower(action: u8) -> &'static str {
    match action {
        1 => "allow",
        2 => "drop",
        3 => "reject",
        _ => "observe",
    }
}

/// Returns the effective numeric UID eligible for keyword and subject filter matching.
/// Excludes sentinel `u32::MAX` (`4294967295`) and prevents `unknown` or non-UID
/// subjects (`linux.svc:*`, `subnet:*`, `device.ip:*`) with placeholder `uid == 0`
/// from spuriously matching `"0"` as root, while preserving genuine UID 0 (`*.uid:0`).
fn effective_filter_uid(subject: &str, raw_uid: Option<u32>) -> Option<u32> {
    let uid = raw_uid.filter(|&u| u != u32::MAX)?;
    let trimmed = subject.trim();
    if trimmed.eq_ignore_ascii_case("unknown")
        || trimmed.starts_with("linux.svc:")
        || trimmed.starts_with("subnet:")
        || trimmed.starts_with("device.ip:")
    {
        return None;
    }
    if uid == 0
        && !trimmed.is_empty()
        && !trimmed.ends_with(".uid:0")
        && !trimmed.eq_ignore_ascii_case("root")
    {
        return None;
    }
    Some(uid)
}

fn dns_matches_keyword_with_uid(
    stored: &DnsStored,
    keyword: &str,
    keyword_uid: Option<u32>,
) -> bool {
    let rec = &stored.record;
    let proto = protocol_keyword(rec.protocol);
    if !proto.is_empty() && proto.contains(keyword) {
        return true;
    }
    if action_label_lower(rec.actual_action).contains(keyword) {
        return true;
    }
    if !rec.name.is_empty() && contains_ascii_lower(&rec.name, keyword) {
        return true;
    }
    if !rec.rule_name.is_empty() && contains_ascii_lower(&rec.rule_name, keyword) {
        return true;
    }
    if u32_contains(u32::from(rec.source_port), keyword)
        || u32_contains(u32::from(rec.resolver_port), keyword)
        || keyword_uid.is_some_and(|uid| u32_contains(uid, keyword))
    {
        return true;
    }
    dns_ip_matches(rec.family, &rec.source_address, keyword)
        || dns_ip_matches(rec.family, &rec.resolver_address, keyword)
}

fn format_flow_endpoints(family: u8, addresses: &[u8]) -> (String, String) {
    match family {
        4 if addresses.len() >= 8 => (
            std::net::Ipv4Addr::new(addresses[0], addresses[1], addresses[2], addresses[3]).to_string(),
            std::net::Ipv4Addr::new(addresses[4], addresses[5], addresses[6], addresses[7]).to_string(),
        ),
        6 if addresses.len() >= 32 => {
            let src: [u8; 16] = addresses[0..16].try_into().unwrap();
            let dst: [u8; 16] = addresses[16..32].try_into().unwrap();
            (
                std::net::Ipv6Addr::from(src).to_string(),
                std::net::Ipv6Addr::from(dst).to_string(),
            )
        }
        _ => (String::new(), String::new()),
    }
}

fn format_dns_ip(family: u8, addr: &[u8; 16]) -> String {
    match family {
        4 => std::net::Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]).to_string(),
        6 => std::net::Ipv6Addr::from(*addr).to_string(),
        _ => String::new(),
    }
}

fn action_label(action: u8) -> &'static str {
    match action {
        1 => "ALLOW",
        2 => "DROP",
        3 => "REJECT",
        _ => "OBSERVE",
    }
}

pub(super) fn dns_activity_item(key: &str, stored: &DnsStored) -> sakamoto_product_observation::activity::ActivityItem {
    let rec = &stored.record;
    let rcode = if rec.reply_rcode != 0 {
        Some(rec.reply_rcode)
    } else if rec.stage >= 2 || rec.rcode != 0 {
        Some(rec.rcode)
    } else {
        None
    };
    let subject = default_uid_subject(rec.uid);
    let subject_id = fnv1a64_subject_id(&subject);
    let raw_uid = (rec.uid != u32::MAX).then_some(rec.uid);
    sakamoto_product_observation::activity::ActivityItem {
        id: key.to_owned(),
        kind: sakamoto_product_observation::activity::ActivityKind::Dns,
        timestamp_us: rec.activity_utc_us.max(stored.received_us),
        uid: rec.uid,
        subject,
        subject_id,
        raw_uid,
        network: rec.network,
        family: rec.family,
        protocol: rec.protocol,
        direction: rec.direction,
        src_ip: format_dns_ip(rec.family, &rec.source_address),
        src_port: rec.source_port,
        dst_ip: format_dns_ip(rec.family, &rec.resolver_address),
        dst_port: rec.resolver_port,
        domain: (!rec.name.is_empty()).then(|| rec.name.clone()),
        qtype: (rec.qtype != 0).then_some(rec.qtype),
        rcode,
        action: action_label(rec.actual_action).to_owned(),
        rule_name: (!rec.rule_name.is_empty()).then(|| rec.rule_name.clone()),
        l7_protocols: vec!["dns".to_string()],
        ech_seen: false,
        quic_v2_seen: false,
        grpc_seen: false,
        scope_id: None,
        scope_drop_reason: None,
        packets: [0, 0],
        bytes: [0, 0],
        ct_fastpath: false,
    }
}

#[cfg(test)]
pub(super) fn activity_matches(item: &sakamoto_product_observation::activity::ActivityItem, keyword: &str) -> bool {
    if keyword.is_empty() {
        return true;
    }
    let proto = match item.protocol {
        6 => "tcp",
        17 => "udp",
        1 => "icmp",
        58 => "icmpv6",
        _ => "",
    };
    item.src_ip.to_ascii_lowercase().contains(keyword)
        || item.dst_ip.to_ascii_lowercase().contains(keyword)
        || item.src_port.to_string().contains(keyword)
        || item.dst_port.to_string().contains(keyword)
        || item.uid.to_string().contains(keyword)
        || item.subject.to_ascii_lowercase().contains(keyword)
        || item.action.to_ascii_lowercase().contains(keyword)
        || (!proto.is_empty() && proto.contains(keyword))
        || item
            .l7_protocols
            .iter()
            .any(|l| l.to_ascii_lowercase().contains(keyword))
        || item
            .scope_drop_reason
            .as_deref()
            .is_some_and(|r| r.to_ascii_lowercase().contains(keyword))
        || item
            .domain
            .as_deref()
            .is_some_and(|d| d.to_ascii_lowercase().contains(keyword))
        || item
            .rule_name
            .as_deref()
            .is_some_and(|r| r.to_ascii_lowercase().contains(keyword))
}

#[cfg(test)]
mod l7_filter_tests {
    use super::*;

    #[test]
    fn flow_matches_l7_normalizes_postgres_and_ftp_aliases() {
        let pg_bit = sakamoto_product_observation::protocol_bit_from_name("postgresql").unwrap();
        let ftp_bit = sakamoto_product_observation::protocol_bit_from_name("ftp-control").unwrap();

        let make_baseline = |bitmap: u64| {
            let mut rec = FlowRecord::default();
            rec.attribution[0] = Attribution {
                valid: true,
                protocols_available: true,
                protocol_set: bitmap,
                ..Attribution::default()
            };
            Baseline {
                record: rec,
                subject: None,
                first_end_us: Some(1),
                first_end_clock: None,
            }
        };

        let pg_flow = make_baseline(1u64 << pg_bit);
        assert!(flow_matches_l7(&pg_flow, "postgresql"));
        assert!(flow_matches_l7(&pg_flow, "postgres"));
        assert!(flow_matches_l7(&pg_flow, "pg"));
        assert!(flow_matches_l7(&pg_flow, "PG"));
        assert!(!flow_matches_l7(&pg_flow, "mysql"));

        let ftp_flow = make_baseline(1u64 << ftp_bit);
        assert!(flow_matches_l7(&ftp_flow, "ftp-control"));
        assert!(flow_matches_l7(&ftp_flow, "ftp_control"));
        assert!(flow_matches_l7(&ftp_flow, "ftp"));
        assert!(flow_matches_l7(&ftp_flow, "FTP"));
        assert!(!flow_matches_l7(&ftp_flow, "ssh"));

        let redis_bit = sakamoto_product_observation::protocol_bit_from_name("redis").unwrap();
        let redis_flow = make_baseline(1u64 << redis_bit);
        assert!(flow_matches_l7(&redis_flow, "redis"));
        assert!(flow_matches_l7(&redis_flow, "resp"));
        assert!(flow_matches_l7(&redis_flow, "RESP"));
        assert!(!flow_matches_l7(&redis_flow, "memcached"));

        let http2_bit = sakamoto_product_observation::protocol_bit_from_name("http2").unwrap();
        let http2_flow = make_baseline(1u64 << http2_bit);
        assert!(flow_matches_l7(&http2_flow, "HTTP/2"));
        assert!(flow_matches_l7(&http2_flow, "H2"));
        assert!(!flow_matches_l7(&http2_flow, "http"));

        let quic_bit = sakamoto_product_observation::protocol_bit_from_name("quic").unwrap();
        let quic_flow = make_baseline(1u64 << quic_bit);
        assert!(flow_matches_l7(&quic_flow, "quic"));
        assert!(flow_matches_l7(&quic_flow, "http3"));
        assert!(!flow_matches_l7(&quic_flow, "http2"));
    }

    #[test]
    fn keyword_and_subject_filters_exclude_sentinel_u32_max_and_unknown_or_non_uid_zero() {
        let tmp = std::env::temp_dir().join(format!(
            "sakamoto-store-kw-test-{}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);
        let mut store = ObservationStore::open(&tmp).expect("open temp ObservationStore");

        // 1. Flow with sentinel UID (u32::MAX = 4294967295) must NOT match "4294967295".
        let mut sentinel_rec = FlowRecord::default();
        sentinel_rec.uid = u32::MAX;
        sentinel_rec.ports = [443, 55555];
        sentinel_rec.family = 4;
        sentinel_rec.addresses = vec![1, 1, 1, 1, 2, 2, 2, 2];
        let sentinel_flow = Baseline {
            record: sentinel_rec,
            subject: Some("unknown".into()),
            first_end_us: Some(1),
            first_end_clock: None,
        };
        assert!(!store.flow_matches_keyword(&sentinel_flow, "4294967295"));
        assert!(!store.flow_matches_subject(&sentinel_flow, "4294967295"));

        // 2. Flow with subject="unknown" and placeholder uid=0 must NOT match "0".
        let mut unknown_zero_rec = FlowRecord::default();
        unknown_zero_rec.uid = 0;
        unknown_zero_rec.ports = [443, 55555];
        unknown_zero_rec.family = 4;
        unknown_zero_rec.addresses = vec![1, 1, 1, 1, 2, 2, 2, 2];
        let unknown_zero_flow = Baseline {
            record: unknown_zero_rec.clone(),
            subject: Some("unknown".into()),
            first_end_us: Some(2),
            first_end_clock: None,
        };
        assert!(!store.flow_matches_keyword(&unknown_zero_flow, "0"));
        assert!(!store.flow_matches_subject(&unknown_zero_flow, "0"));

        // 3. Non-UID subjects (`linux.svc:*`, `subnet:*`, `device.ip:*`) with uid=0 must NOT match "0".
        let svc_zero_flow = Baseline {
            record: unknown_zero_rec.clone(),
            subject: Some("linux.svc:nginx.service".into()),
            first_end_us: Some(3),
            first_end_clock: None,
        };
        let subnet_zero_flow = Baseline {
            record: unknown_zero_rec.clone(),
            subject: Some("subnet:192.168.1.1/24".into()),
            first_end_us: Some(4),
            first_end_clock: None,
        };
        let device_ip_zero_flow = Baseline {
            record: unknown_zero_rec.clone(),
            subject: Some("device.ip:192.168.1.2".into()),
            first_end_us: Some(5),
            first_end_clock: None,
        };
        for flow in [&svc_zero_flow, &subnet_zero_flow, &device_ip_zero_flow] {
            assert!(!store.flow_matches_keyword(flow, "0"));
            assert!(!store.flow_matches_subject(flow, "0"));
        }

        // 4. Genuine UID 0 (`linux.uid:0`) MUST still match "0" on both keyword and subject filters.
        let genuine_root_flow = Baseline {
            record: unknown_zero_rec,
            subject: Some("linux.uid:0".into()),
            first_end_us: Some(6),
            first_end_clock: None,
        };
        assert!(store.flow_matches_keyword(&genuine_root_flow, "0"));
        assert!(store.flow_matches_subject(&genuine_root_flow, "0"));

        // 5. DNS records: sentinel u32::MAX must NOT match "4294967295";
        //    `unknown` / non-UID subjects with uid=0 must NOT match "0"; `linux.uid:0` MUST match.
        let mut dns_rec = DnsRecord::default();
        dns_rec.uid = u32::MAX;
        dns_rec.source_port = 5353;
        dns_rec.resolver_port = 53;
        dns_rec.family = 4;
        dns_rec.source_address[0..4].copy_from_slice(&[1, 1, 1, 1]);
        dns_rec.resolver_address[0..4].copy_from_slice(&[8, 8, 8, 8]);
        dns_rec.name = "example.com".into();
        let sentinel_dns = DnsStored {
            record: dns_rec.clone(),
            received_us: 1,
            received_clock: None,
            subject: Some("unknown".into()),
        };
        assert!(!store.dns_matches_keyword(&sentinel_dns, "4294967295"));
        assert!(!store.dns_matches_subject(&sentinel_dns, "4294967295"));

        dns_rec.uid = 0;
        let unknown_zero_dns = DnsStored {
            record: dns_rec.clone(),
            received_us: 2,
            received_clock: None,
            subject: Some("unknown".into()),
        };
        let svc_zero_dns = DnsStored {
            record: dns_rec.clone(),
            received_us: 3,
            received_clock: None,
            subject: Some("linux.svc:systemd-resolved.service".into()),
        };
        let subnet_zero_dns = DnsStored {
            record: dns_rec.clone(),
            received_us: 4,
            received_clock: None,
            subject: Some("subnet:192.168.1.1/24".into()),
        };
        let device_ip_zero_dns = DnsStored {
            record: dns_rec.clone(),
            received_us: 5,
            received_clock: None,
            subject: Some("device.ip:192.168.1.2".into()),
        };
        for dns in [
            &unknown_zero_dns,
            &svc_zero_dns,
            &subnet_zero_dns,
            &device_ip_zero_dns,
        ] {
            assert!(!store.dns_matches_keyword(dns, "0"));
            assert!(!store.dns_matches_subject(dns, "0"));
        }

        let root_dns = DnsStored {
            record: dns_rec,
            received_us: 6,
            received_clock: None,
            subject: Some("linux.uid:0".into()),
        };
        assert!(store.dns_matches_keyword(&root_dns, "0"));
        assert!(store.dns_matches_subject(&root_dns, "0"));

        // 6. End-to-end `query_activity_page` with `subject: Some("0")` on both Connections and DNS:
        //    must return ONLY genuine `linux.uid:0` entries and exclude all non-UID / `unknown` zero records.
        store.state.recent.insert("f-unknown".into(), unknown_zero_flow);
        store.state.recent.insert("f-svc".into(), svc_zero_flow);
        store.state.recent.insert("f-subnet".into(), subnet_zero_flow);
        store.state.recent.insert("f-device".into(), device_ip_zero_flow);
        store.state.recent.insert("f-root".into(), genuine_root_flow);

        store.state.dns.insert("d-unknown".into(), unknown_zero_dns);
        store.state.dns.insert("d-svc".into(), svc_zero_dns);
        store.state.dns.insert("d-subnet".into(), subnet_zero_dns);
        store.state.dns.insert("d-device".into(), device_ip_zero_dns);
        store.state.dns.insert("d-root".into(), root_dns);

        let conn_page = store.query_activity_page(
            &sakamoto_product_observation::activity::ActivityPageParams {
                kind: sakamoto_product_observation::activity::ActivityKind::Connections,
                offset: 0,
                limit: 20,
                keyword: None,
                subject: Some("0".into()),
                l7_protocol: None,
            },
            "test",
        );
        assert_eq!(conn_page.total, 1);
        assert_eq!(conn_page.items.len(), 1);
        assert_eq!(conn_page.items[0].subject, "linux.uid:0");

        let dns_page = store.query_activity_page(
            &sakamoto_product_observation::activity::ActivityPageParams {
                kind: sakamoto_product_observation::activity::ActivityKind::Dns,
                offset: 0,
                limit: 20,
                keyword: None,
                subject: Some("0".into()),
                l7_protocol: None,
            },
            "test",
        );
        assert_eq!(dns_page.total, 1);
        assert_eq!(dns_page.items.len(), 1);
        assert_eq!(dns_page.items[0].subject, "linux.uid:0");

        drop(store);
        let _ = std::fs::remove_file(&tmp);
    }
}
