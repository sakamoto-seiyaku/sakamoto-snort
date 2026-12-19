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
        let now = self.state.meta.retention_watermark_us;

        let (total, end, items): (usize, usize, Vec<ActivityItem>) = match params.kind {
            ActivityKind::Connections => {
                let mut rows: Vec<(u64, std::cmp::Reverse<&str>, &Baseline)> = if keyword.is_empty()
                {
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
                        .filter(|(_, row)| self.flow_matches_keyword(row, &keyword))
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
                    if keyword.is_empty() {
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
                            .filter(|(_, row)| dns_matches_keyword(row, &keyword))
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
                    .map(|(_, std::cmp::Reverse(key), stored)| dns_activity_item(key, stored))
                    .collect();
                (total, end, items)
            }
        };
        ActivityPageResponse {
            schema: 1,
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

    fn flow_matches_keyword(&self, baseline: &Baseline, keyword: &str) -> bool {
        let rec = &baseline.record;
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
        if u32_contains(u32::from(rec.ports[0]), keyword)
            || u32_contains(u32::from(rec.ports[1]), keyword)
            || u32_contains(rec.uid, keyword)
        {
            return true;
        }
        flow_endpoints_match(rec.family, &rec.addresses, keyword)
    }

    pub(super) fn flow_activity_item(
        &self,
        key: &str,
        baseline: &Baseline,
    ) -> sakamoto_product_observation::activity::ActivityItem {
        let rec = &baseline.record;
        let (src_ip, dst_ip) = format_flow_endpoints(rec.family, &rec.addresses);
        let domain = flow_target_name(rec).map(str::to_owned);
        let action_code = flow_action_code(rec);
        let rule_name = self.flow_rule_name(rec).map(str::to_owned);
        sakamoto_product_observation::activity::ActivityItem {
            id: key.to_owned(),
            kind: sakamoto_product_observation::activity::ActivityKind::Connections,
            timestamp_us: baseline.first_end_us.unwrap_or(rec.activity_utc_us),
            uid: rec.uid,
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
            packets: rec.packets,
            bytes: rec.bytes,
            ct_fastpath: rec.ct_fastpath,
        }
    }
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

fn dns_matches_keyword(stored: &DnsStored, keyword: &str) -> bool {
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
        || u32_contains(rec.uid, keyword)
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
    sakamoto_product_observation::activity::ActivityItem {
        id: key.to_owned(),
        kind: sakamoto_product_observation::activity::ActivityKind::Dns,
        timestamp_us: rec.activity_utc_us.max(stored.received_us),
        uid: rec.uid,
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
        || item.action.to_ascii_lowercase().contains(keyword)
        || (!proto.is_empty() && proto.contains(keyword))
        || item
            .domain
            .as_deref()
            .is_some_and(|d| d.to_ascii_lowercase().contains(keyword))
        || item
            .rule_name
            .as_deref()
            .is_some_and(|r| r.to_ascii_lowercase().contains(keyword))
}
