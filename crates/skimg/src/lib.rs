// SPDX-License-Identifier: AGPL-3.0-only
//! SKIMG001 compiler and borrowed reader. Integers are little-endian except
//! address octets, which are always in network order. See product_skimg.h.
#![forbid(unsafe_code)]

use std::collections::{btree_map::Entry, BTreeMap};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

mod verify;
pub mod v2;
pub use verify::{verify_skimg, Skimg};
#[cfg(test)]
mod tests;

const HEADER: usize = 64;
const DESC: usize = 32;
const MAGIC: &[u8; 8] = b"SKIMG001";
const VERSION: u32 = 1;
const DOMAIN: usize = 1;
const IPV4: usize = 2;
const IPV6: usize = 3;
const PROTOCOL: usize = 4;
const SCOPE: usize = 5;
const PLAN: usize = 6;
const STRIDES: [usize; PLAN] = [0, 16, 16, 24, 8, 40];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Magic,
    Version,
    HeaderCrc,
    PayloadCrc,
    Truncated,
    Oversized,
    Directory,
    Bounds,
    Alignment,
    Overlap,
    Kind,
    Stride,
    Reserved,
    Domain,
    Prefix,
    Order,
    Conflict,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "skimg: {self:?}")
    }
}
impl std::error::Error for Error {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainRule {
    pub flags: u16,
    pub rule_action: u32,
    pub service_id: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpRule {
    pub flags: u8,
    pub action: u16,
    pub scope_or_geo: u32,
    pub tag: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolService {
    pub protocol_id: u16,
    pub service_id: u16,
    pub flags: u16,
    pub default_tier: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceScope {
    pub scope_id: u32,
    pub mode: u8,
    pub rate_bps: u64,
    pub burst_bytes: u64,
    pub quota_bytes: u64,
    pub max_conns: u32,
    pub flags: u32,
}

fn valid_domain(name: &[u8]) -> bool {
    name.len() <= 253
        && name.split(|&c| c == b'.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with(b"-")
                && !label.ends_with(b"-")
                && label
                    .iter()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        })
}

fn domain_key(name: &str) -> Result<String, Error> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.len() > 253 {
        return Err(Error::Domain);
    }
    let mut key = String::with_capacity(name.len());
    for (i, label) in name.rsplit('.').enumerate() {
        if i != 0 {
            key.push('.');
        }
        key.push_str(label);
    }
    key.make_ascii_lowercase();
    if !valid_domain(key.as_bytes()) {
        return Err(Error::Domain);
    }
    Ok(key)
}

fn network<const N: usize>(mut addr: [u8; N], prefix: u8) -> Result<[u8; N], Error> {
    let bits = prefix as usize;
    if bits > N * 8 {
        return Err(Error::Prefix);
    }
    if bits < N * 8 {
        addr[bits / 8] &= !(0xff >> (bits % 8));
        addr[bits / 8 + 1..].fill(0);
    }
    Ok(addr)
}

fn insert<K: Ord, V: Eq>(map: &mut BTreeMap<K, V>, key: K, value: V) -> Result<(), Error> {
    match map.entry(key) {
        Entry::Vacant(slot) => {
            slot.insert(value);
            Ok(())
        }
        Entry::Occupied(slot) if slot.get() == &value => Ok(()),
        _ => Err(Error::Conflict),
    }
}

/// Identical rows coalesce. A different value for the same normalized key
/// is an error, never an implicit priority based on insertion order.
#[derive(Default)]
pub struct SkimgBuilder {
    generation: u64,
    revision: u64,
    pub flags: u32,
    domains: BTreeMap<String, DomainRule>,
    v4: BTreeMap<(u8, [u8; 4]), IpRule>,
    v6: BTreeMap<(u8, [u8; 16]), IpRule>,
    protocols: BTreeMap<u16, ProtocolService>,
    scopes: BTreeMap<u32, ResourceScope>,
}

impl SkimgBuilder {
    pub fn new(generation: u64, revision: u64) -> Self {
        Self {
            generation,
            revision,
            ..Self::default()
        }
    }

    pub fn add_domain(&mut self, name: &str, rule: DomainRule) -> Result<(), Error> {
        insert(&mut self.domains, domain_key(name)?, rule)
    }

    pub fn add_ipv4(&mut self, addr: Ipv4Addr, prefix: u8, rule: IpRule) -> Result<(), Error> {
        insert(
            &mut self.v4,
            (prefix, network(addr.octets(), prefix)?),
            rule,
        )
    }

    pub fn add_ipv6(&mut self, addr: Ipv6Addr, prefix: u8, rule: IpRule) -> Result<(), Error> {
        insert(
            &mut self.v6,
            (prefix, network(addr.octets(), prefix)?),
            rule,
        )
    }

    pub fn add_protocol(&mut self, row: ProtocolService) -> Result<(), Error> {
        insert(&mut self.protocols, row.protocol_id, row)
    }

    pub fn add_scope(&mut self, row: ResourceScope) -> Result<(), Error> {
        insert(&mut self.scopes, row.scope_id, row)
    }

    pub fn build(&self) -> Result<Vec<u8>, Error> {
        let counts = [
            self.domains.len(),
            self.v4.len(),
            self.v6.len(),
            self.protocols.len(),
            self.scopes.len(),
        ];
        let mut size = HEADER + DESC * counts.len();
        let mut directory = Vec::new();
        for (i, count) in counts.into_iter().enumerate() {
            let kind = i + 1;
            let stride = STRIDES[kind];
            let mut length = count.checked_mul(stride).ok_or(Error::Oversized)?;
            if kind == DOMAIN {
                length += self.domains.keys().map(String::len).sum::<usize>();
            } else if kind == IPV6 {
                // A parallel tag column keeps the fixed lookup stride at 24.
                length += count * 4;
            }
            size = (size + 7) & !7;
            let offset = size;
            size = size.checked_add(length).ok_or(Error::Oversized)?;
            if size > u32::MAX as usize {
                return Err(Error::Oversized);
            }
            directory.push((kind, offset, length, count, stride));
        }
        let mut bytes = Vec::with_capacity(size);
        bytes.extend_from_slice(MAGIC);
        bytes.extend(VERSION.to_le_bytes());
        bytes.extend(self.flags.to_le_bytes());
        bytes.extend(self.generation.to_le_bytes());
        bytes.extend(self.revision.to_le_bytes());
        bytes.extend((size as u64).to_le_bytes());
        bytes.extend((directory.len() as u32).to_le_bytes());
        bytes.resize(HEADER, 0);
        for &(kind, offset, length, count, stride) in &directory {
            bytes.extend((kind as u32).to_le_bytes());
            bytes.extend(0u32.to_le_bytes());
            bytes.extend((offset as u64).to_le_bytes());
            bytes.extend((length as u64).to_le_bytes());
            bytes.extend((count as u32).to_le_bytes());
            bytes.extend((stride as u32).to_le_bytes());
        }
        for (kind, offset, length, count, stride) in directory {
            bytes.resize(offset, 0);
            match kind {
                DOMAIN => {
                    let mut pos = count * stride;
                    for (key, rule) in &self.domains {
                        bytes.extend((pos as u32).to_le_bytes());
                        bytes.extend((key.len() as u16).to_le_bytes());
                        bytes.extend(rule.flags.to_le_bytes());
                        bytes.extend(rule.rule_action.to_le_bytes());
                        bytes.extend(rule.service_id.to_le_bytes());
                        pos += key.len();
                    }
                    for key in self.domains.keys() {
                        bytes.extend_from_slice(key.as_bytes());
                    }
                }
                IPV4 => encode_ip(&mut bytes, &self.v4),
                IPV6 => encode_ip(&mut bytes, &self.v6),
                PROTOCOL => {
                    for row in self.protocols.values() {
                        bytes.extend(row.protocol_id.to_le_bytes());
                        bytes.extend(row.service_id.to_le_bytes());
                        bytes.extend(row.flags.to_le_bytes());
                        bytes.extend([row.default_tier, 0]);
                    }
                }
                SCOPE => {
                    for row in self.scopes.values() {
                        bytes.extend(row.scope_id.to_le_bytes());
                        bytes.extend([row.mode, 0, 0, 0]);
                        bytes.extend(row.rate_bps.to_le_bytes());
                        bytes.extend(row.burst_bytes.to_le_bytes());
                        bytes.extend(row.quota_bytes.to_le_bytes());
                        bytes.extend(row.max_conns.to_le_bytes());
                        bytes.extend(row.flags.to_le_bytes());
                    }
                }
                _ => unreachable!(),
            }
            debug_assert_eq!(bytes.len(), offset + length);
        }
        seal(&mut bytes);
        Ok(bytes)
    }
}

fn encode_ip<const N: usize>(bytes: &mut Vec<u8>, rows: &BTreeMap<(u8, [u8; N]), IpRule>) {
    for (&(prefix, addr), rule) in rows {
        bytes.extend(addr);
        bytes.extend([prefix, rule.flags]);
        bytes.extend(rule.action.to_le_bytes());
        bytes.extend(rule.scope_or_geo.to_le_bytes());
        if N == 4 {
            bytes.extend(rule.tag.to_le_bytes());
        }
    }
    if N == 16 {
        for rule in rows.values() {
            bytes.extend(rule.tag.to_le_bytes());
        }
    }
}

fn crc32c(bytes: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0; 256];
        let mut i = 0;
        while i < 256 {
            let mut x = i as u32;
            let mut j = 0;
            while j < 8 {
                x = (x >> 1) ^ if x & 1 == 1 { 0x82f63b78 } else { 0 };
                j += 1;
            }
            table[i] = x;
            i += 1;
        }
        table
    };
    !bytes.iter().fold(!0u32, |crc, &b| {
        (crc >> 8) ^ TABLE[(crc as u8 ^ b) as usize]
    })
}

fn seal(bytes: &mut [u8]) {
    bytes[44..48].fill(0);
    let payload = crc32c(&bytes[HEADER..]);
    bytes[48..52].copy_from_slice(&payload.to_le_bytes());
    let header = crc32c(&bytes[..HEADER]);
    bytes[44..48].copy_from_slice(&header.to_le_bytes());
}

/// Publish in a trusted directory. Never reopen the published inode for
/// writing: an old reader may still map it after a subsequent replacement.
pub fn publish_skimg_atomic(dir: impl AsRef<Path>, filename: &str, bytes: &[u8]) -> io::Result<()> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = dir.as_ref();
    if Path::new(filename).file_name() != Some(filename.as_ref()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a file name",
        ));
    }
    verify_skimg(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let target = dir.join(filename);
    let (tmp, mut file) = loop {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!(".skimg-{}-{seq}.tmp", std::process::id()));
        if tmp == target {
            continue;
        }
        match OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)
        {
            Ok(f) => break (tmp, f),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, target)
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}
