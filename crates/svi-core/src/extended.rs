// SPDX-License-Identifier: AGPL-3.0-only
//! Wire-level extensions. These IDs never occupy catalog bits.
use super::*;

#[inline]
pub(super) fn verify(p: Packet, id: u16) -> Verdict {
    let b = p.b;
    if p.udp && !matches!(id, 2007 | 2012 | 2013 | 2019..=2021) {
        return None;
    }
    match id {
        2001 => mqtt(b)?,
        2002 => {
            let rest = b.strip_prefix(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
            let grpc = grpc_headers(rest.unwrap_or(b)).is_some();
            require(rest.is_some() || grpc)?;
            return hit(id, 3, if grpc { GRPC } else { 0 });
        }
        2003 => redis(b)?,
        2004 => mysql(b)?,
        2005 => {
            require(net32(b, 0)? as usize == b.len())?;
            match net32(b, 4)? {
                80877103 | 80877104 => require(b.len() == 8)?,
                196608 => {
                    let params = b.get(8..)?.strip_suffix(&[0, 0])?;
                    let mut pairs = params.split(|&v| v == 0);
                    let mut user = false;
                    while let Some(k) = pairs.next() {
                        require(!k.is_empty())?;
                        let value = pairs.next()?;
                        user |= k == b"user" && !value.is_empty();
                    }
                    require(user)?;
                }
                _ => return None,
            }
        }
        2006 => {
            let smb = if byte(b, 0)? == 0 {
                require(u24(b, 1)? + 4 == b.len())?;
                b.get(4..)?
            } else {
                b
            };
            require(
                (smb.starts_with(b"\xfeSMB\x40\x00") && smb.len() >= 64)
                    || (smb.starts_with(b"\xffSMB") && smb.len() >= 32),
            )?;
        }
        2007 if p.udp => {
            let h = byte(b, 0)?;
            require(
                b.len() >= 48
                    && b.len().is_multiple_of(4)
                    && matches!((h >> 3) & 7, 3 | 4)
                    && matches!(h & 7, 1..=5)
                    && byte(b, 1)? <= 16
                    && (p.port(123) || b.len() == 48),
            )?;
        }
        2008 => {
            require(b.starts_with(&[255; 16]) && be(b, 16)? == b.len())?;
            let n = b.len();
            require(match byte(b, 18)? {
                1 => n >= 29 && byte(b, 19)? == 4 && byte(b, 28)? as usize + 29 == n,
                2 => n >= 23 && be(b, 19)? + 23 <= n,
                3 => n >= 21,
                4 => n == 19,
                5 => n == 23,
                _ => false,
            })?;
        }
        2009 => {
            let n = be(b, 4)?;
            require(be(b, 2)? == 0 && (2..=254).contains(&n) && n + 6 == b.len())?;
            require(matches!(byte(b, 7)? & 127, 1..=8 | 11 | 12 | 15..=17 | 20..=24 | 43))?;
        }
        2010 => require(b.len() >= 68 && b.starts_with(b"\x13BitTorrent protocol"))?,
        2011 | 2012 => management(b, id)?,
        2013 => syslog(b)?,
        2014 => {
            let s = line(b, 512)?;
            let mut fields = s.split(|&v| v == 32);
            match fields.next()? {
                b"get" | b"gets" | b"delete" => require(!fields.next()?.is_empty())?,
                b"stats" | b"version" => require(p.port(11211) && fields.next().is_none())?,
                b"set" | b"add" | b"replace" => {
                    require(!fields.next()?.is_empty())?;
                    number(fields.next()?)?;
                    number(fields.next()?)?;
                    let n = number(fields.next()?)?;
                    require(b.get(s.len() + 2..)?.get(n..)?.starts_with(b"\r\n"))?;
                }
                _ => return None,
            }
        }
        2015 => require(matches!(
            b,
            [b'A', b'M', b'Q', b'P', 0, 0, 9, 1, ..]
                | [b'A', b'M', b'Q', b'P', 0 | 2 | 3, 1, 0, 0, ..]
        ))?,
        2016 => {
            let s = line(b, 512)?;
            let cmd = if let Some(tag) = s.strip_prefix(b":") {
                tag.splitn(2, |&v| v == 32).nth(1)?
            } else {
                s
            };
            let mut parts = cmd.splitn(2, |&v| v == 32);
            let name = parts.next()?;
            let arg = parts.next()?;
            require(
                !arg.is_empty()
                    && (one_of(name, &[b"NICK", b"PRIVMSG", b"NOTICE", b"JOIN"])
                        || (one_of(name, &[b"PING", b"PONG"]) && arg.starts_with(b":"))),
            )?;
        }
        2017 => {
            let s = line(b, 1024)?;
            let mut fields = s.split(|&v| v == 32);
            let tag = fields.next()?;
            let cmd = fields.next()?;
            let arg1 = fields.next();
            let arg2 = fields.next();
            let tagged_ok = !tag.is_empty()
                && tag.iter().all(u8::is_ascii_alphanumeric)
                && ((one_of(cmd, &[b"CAPABILITY", b"LOGOUT", b"STARTTLS"])
                        && arg1.is_none())
                    || (one_of(cmd, &[b"SELECT", b"EXAMINE"])
                        && arg1.is_some_and(|a| !a.is_empty()))
                    || (one_of(cmd, &[b"LOGIN"])
                        && arg1.is_some_and(|a| !a.is_empty())
                        && arg2.is_some_and(|a| !a.is_empty())));
            require((tag == b"*" && one_of(cmd, &[b"OK", b"PREAUTH", b"BYE"])) || tagged_ok)?;
        }
        2018 => {
            let s = line(b, 512)?;
            require(
                (p.port(110) || s.windows(4).any(|x| x.eq_ignore_ascii_case(b"POP3")))
                    && (s.starts_with(b"+OK ")
                        || s.starts_with(b"-ERR ")
                        || one_of(s, &[b"CAPA", b"STAT", b"UIDL", b"APOP"])),
            )?;
        }
        2019 => {
            let body = if p.udp {
                b
            } else {
                require(net32(b, 0)? as usize + 4 == b.len())?;
                b.get(4..)?
            };
            let tag = byte(body, 0)?;
            require(matches!(tag, 0x6a..=0x6f | 0x7e))?;
            let mut seq = sequence(sequence(body, tag)?, 0x30)?;
            let offset = if matches!(tag, 0x6a | 0x6c) { 1 } else { 0 };
            require(
                tlv(&mut seq, 0xa0 + offset)? == [2, 1, 5]
                    && tlv(&mut seq, 0xa1 + offset)? == [2, 1, tag & 31]
                    && !seq.is_empty(),
            )?;
        }
        2020 if p.udp => match be(b, 0)? {
            1 | 2 => {
                let mut f = b.get(2..)?.split(|&v| v == 0);
                require(
                    !f.next()?.is_empty()
                        && one_of(f.next()?, &[b"octet", b"netascii", b"mail"])
                        && b.last() == Some(&0),
                )?;
            }
            3 if p.port(69) => require((5..=516).contains(&b.len()))?,
            4 if p.port(69) => require(b.len() == 4)?,
            _ => return None,
        },
        2021 if p.udp => {
            require(matches!(b, [1 | 2, 1, 6, ..]) && net32(b, 236)? == 0x63825363)?;
            let mut options = b.get(240..)?;
            loop {
                match byte(take(&mut options, 1)?, 0)? {
                    0 => continue,
                    255 => return None,
                    53 => {
                        require(matches!(vector(&mut options, false)?, [1..=8]))?;
                        break;
                    }
                    _ => {
                        vector(&mut options, false)?;
                    }
                }
            }
        }
        2022 => {
            let s = line(b, 2048)?;
            if let Some(reply) = s.strip_prefix(b"RTSP/1.0 ") {
                status_code(reply)?;
                require(byte(reply, 3)? == 32)?;
            } else {
                let mut fields = s.strip_suffix(b" RTSP/1.0")?.split(|&x| x == 32);
                require(one_of(
                    fields.next()?,
                    &[
                        b"OPTIONS",
                        b"DESCRIBE",
                        b"SETUP",
                        b"PLAY",
                        b"PAUSE",
                        b"TEARDOWN",
                        b"ANNOUNCE",
                        b"RECORD",
                        b"GET_PARAMETER",
                        b"SET_PARAMETER",
                    ],
                ))?;
                let uri = fields.next()?;
                require((uri == b"*" || uri.starts_with(b"rtsp://")) && fields.next().is_none())?;
            }
        }
        _ => return None,
    }
    hit(
        id,
        if matches!(id, 2004 | 2005 | 2010 | 2015 | 2019 | 2021) {
            3
        } else {
            2
        },
        0,
    )
}

// A complete, unpadded HTTP/2 HEADERS frame. Follow only static indexed
// fields and short literals (RFC 7541 Appendix A: content-type is 31).
// Unknown dynamic state, Huffman strings and CONTINUATION require more
// context: do not infer gRPC from a preface or substring alone.
#[inline]
fn grpc_headers(mut b: &[u8]) -> Option<()> {
    let header = take(&mut b, 9)?;
    require(
        byte(header, 3)? == 1
            && byte(header, 4)? & 0x2c == 4
            && net32(header, 5)? & 0x7fff_ffff != 0,
    )?;
    let mut block = take(&mut b, u24(header, 0)?)?;
    let mut grpc = false;
    for _ in 0..64 {
        let tag = byte(take(&mut block, 1)?, 0)?;
        let content_type = match tag {
            0x81..=0xbd => {
                if block.is_empty() {
                    return require(grpc);
                }
                continue;
            }
            0x5f => true,
            0x0f | 0x1f => {
                let extra = byte(take(&mut block, 1)?, 0)?;
                require(extra <= 46)?;
                extra == 16
            }
            0x40 | 0x00 | 0x10 => {
                require(byte(block, 0)? < 128)?;
                vector(&mut block, false)? == b"content-type"
            }
            0x41..=0x7d | 0x01..=0x0e | 0x11..=0x1e => false,
            _ => return None,
        };
        require(byte(block, 0)? < 128)?;
        let value = vector(&mut block, false)?;
        grpc |= content_type
            && matches!(
                value,
                b"application/grpc" | b"application/grpc+proto" | b"application/grpc+json"
            );
        if block.is_empty() {
            return require(grpc);
        }
    }
    None
}

#[inline]
fn mqtt(mut b: &[u8]) -> Option<()> {
    let h = byte(take(&mut b, 1)?, 0)?;
    let mut size = 0usize;
    for shift in [0, 7, 14, 21] {
        let d = byte(take(&mut b, 1)?, 0)?;
        size |= ((d & 127) as usize) << shift;
        if d & 128 == 0 {
            require(size == b.len() && (shift == 0 || d != 0))?;
            match h {
                0x10 => {
                    require(
                        vector(&mut b, true)? == b"MQTT"
                            && matches!(b, [4 | 5, _, _, _, ..])
                            && byte(b, 1)? & 1 == 0,
                    )?;
                    let level = byte(take(&mut b, 4)?, 0)?;
                    if level == 5 {
                        let n = byte(take(&mut b, 1)?, 0)?;
                        require(n < 128)?;
                        take(&mut b, n as usize)?;
                    }
                    vector(&mut b, true)?;
                }
                0x30..=0x3f => {
                    let qos = h >> 1 & 3;
                    let topic = vector(&mut b, true)?;
                    require(
                        qos != 3
                            && !topic.is_empty()
                            && !topic.iter().any(|&v| matches!(v, 0 | b'+' | b'#')),
                    )?;
                    if qos != 0 {
                        require(be(b, 0)? != 0)?;
                    }
                }
                _ => return None,
            }
            return Some(());
        }
    }
    None
}

#[inline]
fn number(s: &[u8]) -> Option<usize> {
    require(!s.is_empty() && s.len() <= 5)?;
    s.iter().try_fold(0usize, |a, &v| {
        v.is_ascii_digit().then(|| a * 10 + usize::from(v - b'0'))
    })
}
#[inline]
fn redis(mut b: &[u8]) -> Option<()> {
    let s = line(b, 10)?;
    let count = number(s.strip_prefix(b"*")?)?;
    require((1..=128).contains(&count))?;
    take(&mut b, s.len() + 2)?;
    for i in 0..count {
        let header = line(b, 10)?;
        let n = number(header.strip_prefix(b"$")?)?;
        take(&mut b, header.len() + 2)?;
        let data = take(&mut b, n)?;
        require(
            (i != 0 || (!data.is_empty() && data.iter().all(u8::is_ascii_graphic)))
                && take(&mut b, 2)? == b"\r\n",
        )?;
    }
    require(b.is_empty())
}
#[inline]
fn mysql(b: &[u8]) -> Option<()> {
    let &[a, c, d, 0, 10] = b.first_chunk()? else {
        return None;
    };
    require(u32::from_le_bytes([a, c, d, 0]) as usize + 4 == b.len())?;
    let mut fields = b.get(5..)?.splitn(2, |&v| v == 0);
    let version = fields.next()?;
    require(
        !version.is_empty()
            && version.len() <= 128
            && version.iter().all(|v| (32..=126).contains(v)),
    )?;
    let rest = fields.next()?;
    require(rest.len() >= 15 && byte(rest, 12)? == 0)
}

#[inline]
fn tlv<'a>(b: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    require(byte(take(b, 1)?, 0)? == tag)?;
    let len = match byte(take(b, 1)?, 0)? {
        0x81 => byte(take(b, 1)?, 0)? as usize,
        0x82 => be(take(b, 2)?, 0)?,
        v @ 0..=127 => v as usize,
        _ => return None,
    };
    take(b, len)
}
#[inline]
fn sequence(mut b: &[u8], tag: u8) -> Option<&[u8]> {
    let s = tlv(&mut b, tag)?;
    require(b.is_empty())?;
    Some(s)
}
#[inline]
fn management(b: &[u8], id: u16) -> Option<()> {
    let mut message = sequence(b, 0x30)?;
    let v = tlv(&mut message, 2)?;
    if id == 2011 {
        require((1..=4).contains(&v.len()))?;
        let op = byte(message, 0)?;
        require(matches!(op, 0x60..=0x6f | 0x77 | 0x78 | 0x42 | 0x50))?;
        tlv(&mut message, op)?;
    } else {
        require(matches!(v, [0 | 1]))?;
        tlv(&mut message, 4)?;
        let op = byte(message, 0)?;
        require((0xa0..=0xa8).contains(&op))?;
        let mut pdu = tlv(&mut message, op)?;
        for _ in 0..3 {
            require((1..=4).contains(&tlv(&mut pdu, 2)?.len()))?;
        }
        sequence(pdu, 0x30)?;
    }
    require(message.is_empty())
}
#[inline]
fn syslog(b: &[u8]) -> Option<()> {
    let mut fields = b.strip_prefix(b"<")?.splitn(2, |&x| x == b'>');
    let pri = fields.next()?;
    require(pri.len() <= 3 && number(pri)? <= 191)?;
    let body = fields.next()?;
    if let Some(s) = body.strip_prefix(b"1 ") {
        let mut f = s.split(|&v| v == 32);
        for _ in 0..6 {
            require(!f.next()?.is_empty())?;
        }
    } else {
        require(
            one_of(
                body.get(..3)?,
                &[
                    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct",
                    b"Nov", b"Dec",
                ],
            ) && byte(body, 3)? == 32
                && byte(body, 9)? == 58
                && byte(body, 12)? == 58
                && body.len() >= 17,
        )?;
    }
    Some(())
}
