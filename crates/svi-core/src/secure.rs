// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

// RFC 8446. Walk exactly the Hello's extension vector. An ECH codepoint
// reports presence on the wire, not acceptance, decryption or an inner SNI.
#[inline]
fn hello(mut body: &[u8], client: bool) -> Option<u32> {
    require(matches!(take(&mut body, 34)?, [3, 0..=3, ..]))?;
    require(vector(&mut body, false)?.len() <= 32)?;
    if client {
        let suites = vector(&mut body, true)?;
        require(!suites.is_empty() && suites.len() % 2 == 0)?;
        require(!vector(&mut body, false)?.is_empty())?;
    } else {
        take(&mut body, 3)?;
    }
    if body.is_empty() {
        return Some(0);
    }
    let mut extensions = vector(&mut body, true)?;
    require(body.is_empty())?;
    let mut flags = 0;
    while !extensions.is_empty() {
        let kind = be(take(&mut extensions, 2)?, 0)?;
        vector(&mut extensions, true)?;
        if kind == 0xfe0d {
            flags |= ECH;
        }
    }
    Some(flags)
}

#[inline]
pub(super) fn tls(p: Packet, id: u16) -> Verdict {
    let [22, 3, 0..=3, hi, lo, kind, a, b, c, rest @ ..] = p.b else {
        return None;
    };
    let len = u16::from_be_bytes([*hi, *lo]) as usize;
    require((4..=18432).contains(&len))?;
    let record = rest.get(..len - 4)?;
    let size = u32::from_be_bytes([0, *a, *b, *c]) as usize;
    let kind = *kind;
    // A bare HelloRequest is only a hint; require both sides at the owner.
    if kind == 0 && size == 0 && id == 1003 {
        return Some(SkVerifyResult {
            protocol_id: id,
            evidence_tier: 1,
            status: PENDING,
            detail_flags: 0,
        });
    }
    require(matches!(kind, 1 | 2))?;
    let body = record.get(..size);
    let parsed = body.and_then(|s| hello(s, kind == 1));
    let flags = parsed.unwrap_or_default()
        | if size == 0 {
            EMPTY_HELLO | COMPLETE_HELLO
        } else if body.is_some() {
            COMPLETE_HELLO
        } else {
            0
        };
    let tier = if parsed.is_some() {
        3
    } else if body.is_some() {
        2
    } else {
        1
    };
    if id == 1010 {
        require(p.port(990) && body.is_some())?;
    }
    hit(id, tier, flags)
}

#[inline]
fn varint(b: &mut &[u8]) -> Option<usize> {
    let (&first, tail) = b.split_first()?;
    *b = tail;
    if first < 64 {
        return Some(first as usize);
    }
    let rest = take(b, (1usize << (first >> 6)) - 1)?;
    Some(
        rest.iter()
            .fold((first & 63) as usize, |a, &x| (a << 8) | x as usize),
    )
}

// RFC 9000 / 9369 Initial only. CRYPTO and authenticity stay with the
// independent QUIC producer. Allow a coalesced packet after this Initial.
#[inline]
pub(super) fn quic(mut b: &[u8]) -> Verdict {
    require(b.len() >= 1200)?;
    let flags = match (byte(b, 0)? & 0xf0, net32(b, 1)?) {
        (0xc0, 1) => 0,
        (0xd0, 0x6b3343cf) => QUIC_V2,
        _ => return None,
    };
    take(&mut b, 5)?;
    for _ in 0..2 {
        require(vector(&mut b, false)?.len() <= 20)?;
    }
    let token = varint(&mut b)?;
    take(&mut b, token)?;
    let packet = varint(&mut b)?;
    require(packet >= 20 && packet <= b.len())?;
    hit(1004, 2, flags)
}

#[inline]
pub(super) fn dtls(mut b: &[u8]) -> Verdict {
    for _ in 0..8 {
        let h = take(&mut b, 13)?;
        require(matches!(h, [20..=23, 0xfe, 0xff | 0xfd, ..]))?;
        let body = take(&mut b, be(h, 11)?)?;
        require(!body.is_empty())?;
        if be(h, 3)? == 0 {
            match byte(h, 0)? {
                20 => require(body == [1])?,
                21 => require(matches!(body, [1 | 2, _]))?,
                22 => {
                    let kind = byte(body, 0)?;
                    require(matches!(kind, 1..=3 | 11..=16 | 20))?;
                    let total = u24(body, 1)?;
                    let offset = u24(body, 6)?;
                    let fragment = u24(body, 9)?;
                    require(
                        body.get(12..)?.len() == fragment
                            && offset + fragment <= total
                            && (if total == 0 {
                                kind == 14
                            } else {
                                fragment != 0
                            }),
                    )?;
                }
                _ => return None,
            }
        }
        if b.is_empty() {
            return hit(1020, 2, 0);
        }
    }
    None
}

#[inline]
pub(super) fn openvpn(p: Packet) -> Verdict {
    let mut b = framed(p.b, p.udp)?;
    require((14..1200).contains(&b.len()) && net32(b, 4)? != 0x2112a442)?;
    let op = byte(take(&mut b, 1)?, 0)?;
    require(matches!(op, 8 | 16 | 32 | 40 | 56 | 64))?;
    require(take(&mut b, 8)?.iter().any(|&v| v != 0))?;
    let acks = byte(take(&mut b, 1)?, 0)? as usize;
    require(acks <= 8)?;
    if acks != 0 {
        take(&mut b, 4 * acks + 8)?;
    }
    if op != 40 {
        let seq = net32(take(&mut b, 4)?, 0)?;
        require(op == 32 || seq == 0)?;
    }
    require(op == 32 || b.is_empty())?;
    pending(1011, 0)
}

#[inline]
pub(super) fn wireguard(b: &[u8]) -> Verdict {
    require(
        matches!(
            (b, b.len()),
            ([1, 0, 0, 0, ..], 148) | ([2, 0, 0, 0, ..], 92) | ([3, 0, 0, 0, ..], 64)
        ) || (b.starts_with(&[4, 0, 0, 0]) && b.len() >= 32 && b.len().is_multiple_of(16)),
    )?;
    pending(1012, 0)
}
