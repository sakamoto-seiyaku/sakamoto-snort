// SPDX-License-Identifier: AGPL-3.0-only
#![no_std]
#![forbid(unsafe_code)]

//! Stateless packet predicates. Pending results describe validated frames,
//! not policy facts. Only the owner of the flow may correlate directions.
//! Keep the predicate call graph available to the FFI codegen unit with
//! `#[inline]`. Opaque cross-crate calls otherwise need unwind landing pads
//! inside `extern "C"`, even when the callee is itself panic-free.
#[cfg(test)]
extern crate std;

mod catalog;
mod extended;
mod secure;
#[cfg(test)]
mod tests;

pub const PROTOCOL_COUNT: u32 = 20 + 23;
pub const UDP: u16 = 0x8000;
pub const FTP_CONTROL: u16 = 0x4000;
pub const MATCH: u8 = 1;
pub const PENDING: u8 = 2;
pub const ECH: u32 = 1;
pub const COMPLETE_HELLO: u32 = 2;
pub const QUIC_V2: u32 = 4;
pub const AUTH_TLS: u32 = 8;
pub const RESPONSE: u32 = 16;
pub const CONTINUATION: u32 = 32;
pub const GRPC: u32 = 64;
pub const EMPTY_HELLO: u32 = 128;

#[repr(C)]
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq)]
pub struct SkVerifyResult {
    pub protocol_id: u16,
    pub evidence_tier: u8,
    pub status: u8,
    pub detail_flags: u32,
}

type Verdict = Option<SkVerifyResult>;
#[inline]
fn hit(id: u16, tier: u8, detail_flags: u32) -> Verdict {
    Some(SkVerifyResult {
        protocol_id: id,
        evidence_tier: tier,
        status: MATCH,
        detail_flags,
    })
}
#[inline]
fn pending(id: u16, flags: u32) -> Verdict {
    Some(SkVerifyResult {
        protocol_id: id,
        evidence_tier: 2,
        status: PENDING,
        detail_flags: flags,
    })
}
#[inline]
fn require(valid: bool) -> Option<()> {
    valid.then_some(())
}
#[inline]
fn byte(b: &[u8], at: usize) -> Option<u8> {
    b.get(at).copied()
}
#[inline]
fn be(b: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_be_bytes(*b.get(at..)?.first_chunk()?) as usize)
}
#[inline]
fn u24(b: &[u8], at: usize) -> Option<usize> {
    let &[a, c, d] = b.get(at..)?.first_chunk()?;
    Some(u32::from_be_bytes([0, a, c, d]) as usize)
}
#[inline]
fn net32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*b.get(at..)?.first_chunk()?))
}
#[inline]
fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (value, rest) = b.split_at_checked(n)?;
    *b = rest;
    Some(value)
}
#[inline]
fn vector<'a>(b: &mut &'a [u8], wide: bool) -> Option<&'a [u8]> {
    let n = if wide {
        let (size, rest) = b.split_first_chunk::<2>()?;
        *b = rest;
        u16::from_be_bytes(*size) as usize
    } else {
        let (&size, rest) = b.split_first()?;
        *b = rest;
        size as usize
    };
    take(b, n)
}
#[inline]
fn framed(b: &[u8], udp: bool) -> Option<&[u8]> {
    if udp {
        return Some(b);
    }
    let body = b.get(2..)?;
    require(be(b, 0)? == body.len())?;
    Some(body)
}
#[inline]
fn line(b: &[u8], max: usize) -> Option<&[u8]> {
    let s = b.get(..b.len().min(max))?;
    let n = s.iter().position(|&x| !(32..=126).contains(&x))?;
    require(s.get(n..)?.starts_with(b"\r\n"))?;
    s.get(..n)
}
#[inline]
fn one_of(s: &[u8], words: &[&[u8]]) -> bool {
    words.iter().any(|w| s.eq_ignore_ascii_case(w))
}
#[inline]
fn status_code(s: &[u8]) -> Option<u32> {
    let &[a, b, c] = s.first_chunk()?;
    require((b'1'..=b'6').contains(&a) && b.is_ascii_digit() && c.is_ascii_digit())?;
    Some(u32::from(a - b'0') * 100 + u32::from(b - b'0') * 10 + u32::from(c - b'0'))
}

#[derive(Copy, Clone)]
struct Packet<'a> {
    b: &'a [u8],
    udp: bool,
    ftp: bool,
    sport: u16,
    dport: u16,
}
impl Packet<'_> {
    fn port(self, n: u16) -> bool {
        self.sport == n || self.dport == n
    }
}

/// The low 12 bits are a stable protocol ID; flags live outside that range.
/// A zero result is always a miss, including for unsupported transports/IDs.
#[inline(always)]
pub fn verify(b: &[u8], candidate: u16, sport: u16, dport: u16) -> SkVerifyResult {
    if b.is_empty() || b.len() > u16::MAX as usize {
        return SkVerifyResult::default();
    }
    let id = candidate & !(UDP | FTP_CONTROL);
    let p = Packet {
        b,
        udp: candidate & UDP != 0,
        ftp: candidate & FTP_CONTROL != 0,
        sport,
        dport,
    };
    let result = match id {
        1001..=1020 | 2023 => catalog::verify(p, id),
        2001..=2022 => extended::verify(p, id),
        _ => None,
    };
    result.unwrap_or_default()
}
