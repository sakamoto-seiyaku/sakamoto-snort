// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

#[inline]
pub(super) fn verify(p: Packet, id: u16) -> Verdict {
    let b = p.b;
    match id {
        1001 | 1006 => dns(p, id),
        1002 | 2023 if !p.udp => http(b, id),
        1003 | 1010 if !p.udp => secure::tls(p, id),
        1004 if p.udp => secure::quic(b),
        1005 if !p.udp => {
            let rest = b
                .strip_prefix(b"SSH-2.0-")
                .or_else(|| b.strip_prefix(b"SSH-1.99-"))?;
            let software = line(rest, 255 - (b.len() - rest.len()))?;
            require(byte(software, 0)? > 32)?;
            hit(id, 2, 0)
        }
        1007 | 1008 if !p.udp => mail(p, id),
        1009 if !p.udp && p.port(20) => hit(id, 1, 0),
        1011 => secure::openvpn(p),
        1012 if p.udp => secure::wireguard(b),
        1013 | 1014 if !p.udp => socks(b, id),
        1015 => rdp(p),
        1016 => stun(p),
        1017 | 1018 => media(framed(b, p.udp)?, id),
        1019 => sip(b),
        1020 if p.udp => secure::dtls(b),
        _ => None,
    }
}

// RFC 1035/6762: compression targets must be previously seen label
// boundaries, not arbitrary bytes in TYPE, CLASS, label data or RDATA.
#[inline]
fn dns(p: Packet, id: u16) -> Verdict {
    let mdns = p.udp && p.port(5353);
    require(if mdns {
        id == 1006
    } else {
        id == 1001 && p.port(53)
    })?;
    let b = framed(p.b, p.udp)?;
    let header = b.first_chunk::<12>()?;
    require(b.len() <= 4096 && (be(header, 2)? & if mdns { 0x780f } else { 0x7840 }) == 0)?;
    let q = be(header, 4)?;
    let count = q + be(header, 6)? + be(header, 8)? + be(header, 10)?;
    require((1..=64).contains(&count))?;
    // The first name cannot refer to an earlier name. A pointer to its
    // own prefix would loop. Single-record queries need no 4K-bit map.
    if count == 1 {
        dns_records::<0>(b, q, 1)?;
    } else {
        dns_records::<512>(b, q, count)?;
    }
    hit(id, 2, 0)
}

#[inline]
fn dns_records<const MAP_BYTES: usize>(b: &[u8], q: usize, count: usize) -> Option<()> {
    let mut labels = [0u8; MAP_BYTES];
    let mut cursor = 12;
    let mut budget = 4096usize;
    for i in 0..count {
        let mut at = cursor;
        let mut resume = None;
        let mut jumps = 0;
        let mut expanded = 1;
        loop {
            budget = budget.checked_sub(1)?;
            let size = byte(b, at)? as usize;
            if MAP_BYTES != 0 {
                *labels.get_mut(at / 8)? |= 1 << (at % 8);
            }
            if size == 0 {
                cursor = resume.unwrap_or(at + 1);
                break;
            }
            if size >= 192 {
                require(MAP_BYTES != 0)?;
                let target = be(b, at)? & 0x3fff;
                jumps += 1;
                require(
                    jumps <= 16
                        && target < at
                        && labels.get(target / 8)? & (1 << (target % 8)) != 0,
                )?;
                resume.get_or_insert(at + 2);
                at = target;
            } else {
                expanded += size + 1;
                require(size <= 63 && expanded <= 255)?;
                at += size + 1;
            }
        }
        require(be(b, cursor)? != 0 && be(b, cursor + 2)? & 0x7fff != 0)?;
        cursor += if i < q { 4 } else { 10 + be(b, cursor + 8)? };
    }
    require(cursor == b.len())
}

#[inline]
fn http(b: &[u8], id: u16) -> Verdict {
    let s = line(b, 8192)?;
    let upgrade = if s.starts_with(b"HTTP/1.1 ") || s.starts_with(b"HTTP/1.0 ") {
        let code = status_code(s.get(9..)?)?;
        require(s.len() == 12 || byte(s, 12)? == 32)?;
        code == 101
    } else {
        let mut fields = s.splitn(3, |&v| v == 32);
        let method = fields.next()?;
        require(
            matches!(
                method,
                b"GET"
                    | b"POST"
                    | b"PUT"
                    | b"DELETE"
                    | b"PATCH"
                    | b"HEAD"
                    | b"OPTIONS"
                    | b"CONNECT"
                    | b"TRACE"
            ) && !fields.next()?.is_empty()
                && matches!(fields.next()?, b"HTTP/1.1" | b"HTTP/1.0"),
        )?;
        method == b"GET"
    };
    if id == 2023 {
        require(upgrade)?;
        let mut headers = b.get(s.len() + 2..)?;
        let mut ws = false;
        let mut connection = false;
        for _ in 0..64 {
            let field = line(headers, 2048)?;
            if field.is_empty() {
                require(ws && connection)?;
                return hit(id, 3, 0);
            }
            let mut kv = field.splitn(2, |&v| v == b':');
            let name = kv.next()?;
            let value = kv.next()?.trim_ascii();
            ws |= name.eq_ignore_ascii_case(b"Upgrade") && value.eq_ignore_ascii_case(b"websocket");
            connection |= name.eq_ignore_ascii_case(b"Connection")
                && value
                    .split(|&v| v == b',')
                    .any(|s| s.trim_ascii().eq_ignore_ascii_case(b"Upgrade"));
            headers = headers.get(field.len() + 2..)?;
        }
        return None;
    }
    hit(id, 2, 0)
}

#[inline]
fn mail(p: Packet, id: u16) -> Verdict {
    let s = line(p.b, 512)?;
    if matches!(s, [b'2', b'2', b'0', b' ' | b'-', ..]) {
        let mut smtp = false;
        let mut ftp = false;
        for word in s.get(4..)?.split(|&v| v == 32) {
            smtp |= one_of(word, &[b"SMTP", b"ESMTP"]);
            ftp |= one_of(word, &[b"FTP", b"FTPD"]);
        }
        require(smtp != ftp && smtp == (id == 1007))?;
        return hit(id, 2, 0);
    }
    let mut parts = s.splitn(2, |&v| v == 32);
    let command = parts.next()?;
    let arg = parts.next().is_some_and(|v| !v.is_empty());
    if id == 1007 {
        if arg && one_of(command, &[b"EHLO", b"HELO"]) {
            return pending(id, 0);
        }
        // Numeric replies share an envelope with FTP. Only a pending
        // opposite request can determine which protocol, if any, to publish.
        let code = status_code(s)?;
        require(code < 600 && matches!(byte(s, 3)?, 32 | 45))?;
        return pending(
            id,
            RESPONSE | (code << 16) | if byte(s, 3)? == 45 { CONTINUATION } else { 0 },
        );
    }
    let ftp = p.ftp || p.port(21);
    if ftp && s.eq_ignore_ascii_case(b"AUTH TLS") {
        return pending(id, AUTH_TLS);
    }
    require(!(p.port(25) || p.port(110) || p.port(587)))?;
    require(
        one_of(s, &[b"SYST", b"FEAT", b"PASV", b"EPSV"])
            || (arg
                && (one_of(command, &[b"RETR", b"STOR"])
                    || (ftp && one_of(command, &[b"USER", b"PASS"])))),
    )?;
    pending(id, 0)
}

#[inline]
fn socks(b: &[u8], id: u16) -> Verdict {
    match (id, b) {
        (1013, [0, 90..=93, _, _, _, _, _, _]) | (1014, [5, _]) => return pending(id, RESPONSE),
        (1013, [4, 1 | 2, ..]) => {
            require(b.len() <= 512 && be(b, 2)? != 0)?;
            let mut fields = b.get(8..)?.split(|&x| x == 0);
            fields.next()?;
            if matches!(b.get(4..)?, [0, 0, 0, 1..=255, ..]) {
                let name = fields.next()?;
                require(!name.is_empty() && name.iter().all(u8::is_ascii_graphic))?;
            }
            require(fields.next()?.is_empty() && fields.next().is_none())?;
        }
        (1014, [5, n @ 1..=32, methods @ ..]) => {
            require(methods.len() == *n as usize && methods.iter().all(|&v| v != 255))?
        }
        _ => return None,
    }
    pending(id, 0)
}

#[inline]
fn rdp(p: Packet) -> Verdict {
    let b = p.b;
    if p.udp {
        require(
            b.len() == 16
                && (256..=1600).contains(&be(b, 12)?)
                && (256..=1600).contains(&be(b, 14)?),
        )?;
        return match be(b, 6)? {
            1 if p.dport == 3389 && net32(b, 0)? == u32::MAX => pending(1015, 0),
            3 if p.sport == 3389 => pending(1015, RESPONSE),
            _ => None,
        };
    }
    require(
        b.starts_with(&[3, 0])
            && be(b, 2)? == b.len()
            && byte(b, 4)? as usize + 5 == b.len()
            && byte(b, 10)? == 0,
    )?;
    let kind = byte(b, 5)?;
    let mut negotiation = b.get(11..)?;
    if kind == 0xe0 && negotiation.len() > 8 {
        let cookie = line(negotiation, 260)?;
        require(cookie.starts_with(b"Cookie: "))?;
        negotiation = negotiation.get(cookie.len() + 2..)?;
    }
    match (kind, negotiation) {
        (0xe0, [1, 0..=3, 8, 0, value, 0, 0, 0]) if value & !0x0b == 0 => pending(1015, 0),
        (0xd0, [2, _, 8, 0, 0 | 1 | 2 | 8, 0, 0, 0] | [3, 0, 8, 0, 1..=6, 0, 0, 0]) => {
            pending(1015, RESPONSE)
        }
        _ => None,
    }
}

#[inline]
fn stun(p: Packet) -> Verdict {
    let b = framed(p.b, p.udp).unwrap_or(p.b);
    let t = be(b, 0)?;
    let method = (t & 15) | ((t >> 1) & 0x70) | ((t >> 2) & 0xf80);
    require(t < 0x4000 && matches!(method, 1 | 3 | 4 | 6..=11) && net32(b, 4)? == 0x2112a442)?;
    let mut attrs = b.get(20..)?;
    require(attrs.len() == be(b, 2)?)?;
    while !attrs.is_empty() {
        let n = be(take(&mut attrs, 4)?, 2)?;
        take(&mut attrs, (n + 3) & !3)?;
    }
    hit(1016, 3, 0)
}

#[inline]
fn media(b: &[u8], id: u16) -> Verdict {
    let h = byte(b, 0)?;
    let pt = byte(b, 1)?;
    if id == 1018 {
        require(
            h & 0xe0 == 0x80
                && matches!(pt, 200 | 201)
                && (be(b, 2)? + 1) * 4 == b.len()
                && b.len() == (if pt == 200 { 28 } else { 8 }) + 24 * (h & 31) as usize,
        )?;
    } else {
        require(h & 0xc0 == 0x80 && !(35..96).contains(&(pt & 127)))?;
        let mut at = 12 + 4 * (h & 15) as usize;
        if h & 16 != 0 {
            at += 4 + 4 * be(b, at + 2)?;
        }
        if h & 32 != 0 {
            let pad = *b.last()? as usize;
            require(pad != 0)?;
            at += pad;
        }
        require(at < b.len())?;
    }
    pending(id, 0)
}

#[inline]
fn sip(b: &[u8]) -> Verdict {
    require(b.len() >= 30)?;
    let s = line(b, 513)?;
    if let Some(reply) = s.strip_prefix(b"SIP/2.0 ") {
        status_code(reply)?;
        require(byte(reply, 3)? == 32)?;
    } else {
        let mut fields = s.strip_suffix(b" SIP/2.0")?.split(|&x| x == 32);
        require(one_of(
            fields.next()?,
            &[
                b"ACK",
                b"BYE",
                b"CANCEL",
                b"INVITE",
                b"INFO",
                b"MESSAGE",
                b"NOTIFY",
                b"OPTIONS",
                b"PUBLISH",
                b"PRACK",
                b"REGISTER",
                b"REFER",
                b"SUBSCRIBE",
                b"UPDATE",
            ],
        ))?;
        let uri = fields.next()?;
        require(
            fields.next().is_none()
                && [b"sip:".as_slice(), b"sips:", b"tel:"]
                    .iter()
                    .any(|&scheme| uri.starts_with(scheme) && uri.len() > scheme.len()),
        )?;
    }
    hit(1019, 2, 0)
}
