// SPDX-License-Identifier: AGPL-3.0-only
//! SKIMG002 executable policy image compiler, external merge-sort writer,
//! strict verifier, and scalar reference oracle.
//!
//! Wire invariants (shared byte-for-byte with C `product_skimg2.{h,c}`):
//! - Little-endian scalars; IPv4/IPv6 network octets in network byte order.
//! - Parent-child monotonic packing so VPP can verify every table using at
//!   most two 256 KiB sequential `pread` windows (<= 1 MiB scratch, 0 seeks):
//!   * `STRINGS` packed strictly in `DOMAIN` row order (`name_off == running`).
//!   * `PRED_BYTES` packed strictly in `RULE` row order (`pred_off == running`).
//!   * `RULE_NAMES` packed strictly in `RULE` row order (`name_off == running`).
//!   * `SET_IDS` packed strictly in `SET_VEC` row order (`first_id == running`).
//! - `RULE` rows are sorted strictly ascending by `winner_rank`; therefore each
//!   `BIND`'s `RULE_REF` slice is strictly ascending in `rule_idx` iff it is
//!   strictly ascending in `winner_rank`.

use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BinaryHeap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

static SCRATCH_INSTANCE_SEQ: AtomicU64 = AtomicU64::new(1);
const MERGE_MAX_FANIN: usize = 32;
const MERGE_READER_CAP: usize = 16 * 1024;

fn create_private_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(path)
}

use crate::{crc32c, Error, ResourceScope, DESC, HEADER};

pub const MAGIC_V2: &[u8; 8] = b"SKIMG002";
pub const VERSION_V2: u32 = 2;
pub const DEFAULT_MAX_BYTES: u64 = 20 * 1024 * 1024;
pub const MAX_PRED_DEPTH: usize = 8;
pub const MAX_PRED_BYTES: usize = 512;
pub const MAX_SUBJECTS: usize = 8;
pub const MAX_ACCUM_SETS: usize = 64;
pub const MAX_SCOPES: usize = 1024;

pub const SEC_BIND: usize = 1;
pub const SEC_RULE_REF: usize = 2;
pub const SEC_RULE: usize = 3;
pub const SEC_ACTION: usize = 4;
pub const SEC_PRED_BYTES: usize = 5;
pub const SEC_DOMAIN: usize = 6;
pub const SEC_STRINGS: usize = 7;
pub const SEC_IP4: usize = 8;
pub const SEC_IP6: usize = 9;
pub const SEC_SET_VEC: usize = 10;
pub const SEC_SET_IDS: usize = 11;
pub const SEC_SCOPE: usize = 12;
pub const SEC_RULE_NAMES: usize = 13;
pub const MAX_SEC_V2: usize = SEC_RULE_NAMES;

pub const STRIDES_V2: [usize; MAX_SEC_V2 + 1] = [
    0,  // unused
    24, // BIND
    4,  // RULE_REF
    40, // RULE
    24, // ACTION
    1,  // PRED_BYTES
    16, // DOMAIN
    1,  // STRINGS
    12, // IP4
    24, // IP6
    8,  // SET_VEC
    4,  // SET_IDS
    40, // SCOPE
    1,  // RULE_NAMES
];

pub const SUBJECT_ANY: u32 = 0;
pub const SUBJECT_UID: u32 = 1;
pub const SUBJECT_APP: u32 = SUBJECT_UID;
pub const SUBJECT_GROUP: u32 = 2;
pub const SUBJECT_DEVICE: u32 = 3;
pub const SUBJECT_SUBNET: u32 = 4;

pub const POS_ALL: u8 = 0;
pub const POS_PRE: u8 = 1;
pub const POS_POST: u8 = 2;

pub const MODE_ENFORCE: u8 = 0;
pub const MODE_SHADOW: u8 = 1;

pub const ACCESS_NONE: u8 = 0;
pub const ACCESS_ALLOW: u8 = 1;
pub const ACCESS_DROP: u8 = 2;
pub const ACCESS_REJECT: u8 = 3;

pub const DOMAIN_FLAG_EXACT: u16 = 1 << 0;

pub const NO_SET_VEC: u32 = u32::MAX;
pub const NO_DEFAULT_ACTION: u32 = u32::MAX;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    True = 0,
    And = 1,
    Or = 2,
    Not = 3,
    Family = 4,
    Protocol = 5,
    Direction = 6,
    NetworkCtx = 7,
    Ifindex = 8,
    SrcCidr4 = 9,
    DstCidr4 = 10,
    SrcCidr6 = 11,
    DstCidr6 = 12,
    SrcPortRange = 13,
    DstPortRange = 14,
    CtState = 15,
    FlowDirection = 16,
    AppProtocol = 17,
    SniAbsent = 18,
    DomainSet = 19,
    SrcIpSet = 20,
    DstIpSet = 21,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pred {
    True,
    And(Vec<Pred>),
    Or(Vec<Pred>),
    Not(Box<Pred>),
    Family(u8),
    Protocol(u8),
    Direction(u8),
    NetworkCtx(u32),
    Ifindex(u32),
    SrcCidr4([u8; 4], u8),
    DstCidr4([u8; 4], u8),
    SrcCidr6([u8; 16], u8),
    DstCidr6([u8; 16], u8),
    SrcPortRange(u16, u16),
    DstPortRange(u16, u16),
    CtState(u8),
    FlowDirection(u8),
    AppProtocol(u16),
    SniAbsent,
    DomainSet(u32),
    SrcIpSet(u32),
    DstIpSet(u32),
}

impl Pred {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        self.encode_into(&mut out, 0)?;
        if out.len() > MAX_PRED_BYTES {
            return Err(Error::Oversized);
        }
        Ok(out)
    }

    fn encode_into(&self, out: &mut Vec<u8>, depth: usize) -> Result<(), Error> {
        if depth > MAX_PRED_DEPTH {
            return Err(Error::Stride);
        }
        match self {
            Pred::True => out.push(Op::True as u8),
            Pred::And(children) => {
                if children.is_empty() || children.len() > 16 {
                    return Err(Error::Stride);
                }
                out.push(Op::And as u8);
                out.push(children.len() as u8);
                for c in children {
                    c.encode_into(out, depth + 1)?;
                }
            }
            Pred::Or(children) => {
                if children.is_empty() || children.len() > 16 {
                    return Err(Error::Stride);
                }
                out.push(Op::Or as u8);
                out.push(children.len() as u8);
                for c in children {
                    c.encode_into(out, depth + 1)?;
                }
            }
            Pred::Not(child) => {
                out.push(Op::Not as u8);
                child.encode_into(out, depth + 1)?;
            }
            Pred::Family(f) => {
                if *f != 4 && *f != 6 {
                    return Err(Error::Stride);
                }
                out.extend_from_slice(&[Op::Family as u8, *f]);
            }
            Pred::Protocol(p) => out.extend_from_slice(&[Op::Protocol as u8, *p]),
            Pred::Direction(d) => {
                if *d < 1 || *d > 3 {
                    return Err(Error::Stride);
                }
                out.extend_from_slice(&[Op::Direction as u8, *d]);
            }
            Pred::NetworkCtx(v) => {
                out.push(Op::NetworkCtx as u8);
                out.extend_from_slice(&v.to_le_bytes());
            }
            Pred::Ifindex(v) => {
                out.push(Op::Ifindex as u8);
                out.extend_from_slice(&v.to_le_bytes());
            }
            Pred::SrcCidr4(net, pfx) => {
                let m = mask_ip(*net, *pfx)?;
                out.push(Op::SrcCidr4 as u8);
                out.extend_from_slice(&m);
                out.push(*pfx);
            }
            Pred::DstCidr4(net, pfx) => {
                let m = mask_ip(*net, *pfx)?;
                out.push(Op::DstCidr4 as u8);
                out.extend_from_slice(&m);
                out.push(*pfx);
            }
            Pred::SrcCidr6(net, pfx) => {
                let m = mask_ip(*net, *pfx)?;
                out.push(Op::SrcCidr6 as u8);
                out.extend_from_slice(&m);
                out.push(*pfx);
            }
            Pred::DstCidr6(net, pfx) => {
                let m = mask_ip(*net, *pfx)?;
                out.push(Op::DstCidr6 as u8);
                out.extend_from_slice(&m);
                out.push(*pfx);
            }
            Pred::SrcPortRange(lo, hi) => {
                if lo > hi {
                    return Err(Error::Order);
                }
                out.push(Op::SrcPortRange as u8);
                out.extend_from_slice(&lo.to_le_bytes());
                out.extend_from_slice(&hi.to_le_bytes());
            }
            Pred::DstPortRange(lo, hi) => {
                if lo > hi {
                    return Err(Error::Order);
                }
                out.push(Op::DstPortRange as u8);
                out.extend_from_slice(&lo.to_le_bytes());
                out.extend_from_slice(&hi.to_le_bytes());
            }
            Pred::CtState(s) => {
                if *s < 1 || *s > 3 {
                    return Err(Error::Stride);
                }
                out.extend_from_slice(&[Op::CtState as u8, *s]);
            }
            Pred::FlowDirection(d) => {
                if *d < 1 || *d > 2 {
                    return Err(Error::Stride);
                }
                out.extend_from_slice(&[Op::FlowDirection as u8, *d]);
            }
            Pred::AppProtocol(id) => {
                out.push(Op::AppProtocol as u8);
                out.extend_from_slice(&id.to_le_bytes());
            }
            Pred::SniAbsent => out.push(Op::SniAbsent as u8),
            Pred::DomainSet(id) => {
                out.push(Op::DomainSet as u8);
                out.extend_from_slice(&id.to_le_bytes());
            }
            Pred::SrcIpSet(id) => {
                out.push(Op::SrcIpSet as u8);
                out.extend_from_slice(&id.to_le_bytes());
            }
            Pred::DstIpSet(id) => {
                out.push(Op::DstIpSet as u8);
                out.extend_from_slice(&id.to_le_bytes());
            }
        }
        Ok(())
    }
}

/// Unified DNS QName / SNI domain label validation (matches C `valid_domain_v2`):
/// - Total length 1..=253
/// - Labels 1..=63
/// - Allowed ASCII lowercase bytes: `[a-z0-9_-]` (`_` allowed for `_dns.resolver.arpa` / SRV)
/// - Leading or trailing `-` forbidden in a label.
pub fn valid_domain_v2(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split(|&c| c == b'.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with(b"-")
                && !label.ends_with(b"-")
                && label.iter().all(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'_'
                })
        })
}

pub fn domain_key_v2(name: &str) -> Result<String, Error> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > 253 {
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
    if !valid_domain_v2(key.as_bytes()) {
        return Err(Error::Domain);
    }
    Ok(key)
}

pub fn mask_ip<const N: usize>(mut addr: [u8; N], prefix: u8) -> Result<[u8; N], Error> {
    let bits = prefix as usize;
    if bits > N * 8 {
        return Err(Error::Prefix);
    }
    if bits < N * 8 {
        addr[bits / 8] &= !(0xffu8 >> (bits % 8));
        addr[bits / 8 + 1..].fill(0);
    }
    Ok(addr)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SubjectKey {
    pub kind: u32,
    pub id: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionSpec {
    pub access: u8,
    pub inspect_tier: u8,
    pub flags: u16,
    pub observe_tags: u32,
    pub scope_id: u32,
    pub route_or_reject: u32,
    pub visibility_mask: u32,
}

impl Default for ActionSpec {
    fn default() -> Self {
        Self {
            access: ACCESS_ALLOW,
            inspect_tier: 0,
            flags: 0,
            observe_tags: 0,
            scope_id: 0,
            route_or_reject: 0,
            visibility_mask: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSpec {
    pub rule_id: u64,
    pub winner_rank: u32,
    pub action_idx: u32,
    pub position: u8,
    pub mode: u8,
    pub reason_id: u32,
    pub flags: u16,
    pub name: String,
    pub subjects: Vec<SubjectKey>,
    pub pred: Option<Pred>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainEntrySpec {
    pub flags: u16,
    pub service_id: u32,
    pub set_ids: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpEntrySpec {
    pub flags: u8,
    pub geo_or_tag: u16,
    pub set_ids: Vec<u32>,
}

struct StreamingCrc32c {
    crc: u32,
}

const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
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

impl StreamingCrc32c {
    fn new() -> Self {
        Self { crc: !0u32 }
    }
    fn update(&mut self, bytes: &[u8]) {
        let mut crc = self.crc;
        for &b in bytes {
            crc = (crc >> 8) ^ CRC32C_TABLE[(crc as u8 ^ b) as usize];
        }
        self.crc = crc;
    }
    fn finalize(self) -> u32 {
        !self.crc
    }
}

fn validate_scope_spec(scope: &ResourceScope) -> Result<(), Error> {
    if scope.scope_id == 0 {
        return Err(Error::Bounds);
    }
    if scope.mode > 1 {
        return Err(Error::Stride);
    }
    if (scope.rate_bps == 0) != (scope.burst_bytes == 0) {
        return Err(Error::Stride);
    }
    if scope.rate_bps == 0 && scope.burst_bytes == 0 && scope.quota_bytes == 0 && scope.max_conns == 0 {
        return Err(Error::Stride);
    }
    if scope.burst_bytes > u32::MAX as u64 {
        return Err(Error::Oversized);
    }
    Ok(())
}

fn canonicalize_sets(ids: &mut Vec<u32>) {
    ids.sort_unstable();
    ids.dedup();
}

/// Deduplicated set-vector pool (in sorted set_ids order, assigned sequential indices).
#[derive(Default)]
struct SetPool {
    index: BTreeMap<Vec<u32>, u32>,
    vecs: Vec<(u32, u32)>,
    ids: Vec<u32>,
}

impl SetPool {
    fn intern(&mut self, mut set_ids: Vec<u32>) -> u32 {
        canonicalize_sets(&mut set_ids);
        if set_ids.is_empty() {
            return NO_SET_VEC;
        }
        if let Some(&idx) = self.index.get(&set_ids) {
            return idx;
        }
        let idx = self.vecs.len() as u32;
        let first = self.ids.len() as u32;
        let count = set_ids.len() as u32;
        self.ids.extend_from_slice(&set_ids);
        self.vecs.push((first, count));
        self.index.insert(set_ids, idx);
        idx
    }

    fn get(&self, idx: u32) -> &[u32] {
        if idx == NO_SET_VEC {
            return &[];
        }
        let (first, count) = self.vecs[idx as usize];
        &self.ids[first as usize..(first + count) as usize]
    }

    fn validate_set_limit(&self) -> Result<(), Error> {
        for &(_, count) in &self.vecs {
            if (count as usize) > MAX_ACCUM_SETS {
                return Err(Error::Bounds);
            }
        }
        Ok(())
    }

    fn union(&mut self, a: u32, b: u32) -> u32 {
        if a == b || b == NO_SET_VEC {
            return a;
        }
        if a == NO_SET_VEC {
            return b;
        }
        let mut merged = Vec::with_capacity(self.get(a).len() + self.get(b).len());
        merged.extend_from_slice(self.get(a));
        merged.extend_from_slice(self.get(b));
        self.intern(merged)
    }
}

/// Ergonomic in-memory SKIMG002 builder (for unit tests and small-to-medium snapshots).
pub struct Skimg2Builder {
    pub generation: u64,
    pub revision: u64,
    pub flags: u32,
    pub default_action_idx: u32,
    pub default_visibility_mask: u32,
    actions: Vec<ActionSpec>,
    rules: BTreeMap<u32, RuleSpec>,
    domains: BTreeMap<(String, u16), (u16, u32, Vec<u32>)>,
    v4: BTreeMap<(u8, [u8; 4]), (u8, u16, Vec<u32>)>,
    v6: BTreeMap<(u8, [u8; 16]), (u8, u16, Vec<u32>)>,
    scopes: BTreeMap<u32, ResourceScope>,
}

impl Skimg2Builder {
    pub fn new(generation: u64, revision: u64) -> Self {
        Self {
            generation,
            revision,
            flags: 0,
            default_action_idx: NO_DEFAULT_ACTION,
            default_visibility_mask: 0,
            actions: Vec::new(),
            rules: BTreeMap::new(),
            domains: BTreeMap::new(),
            v4: BTreeMap::new(),
            v6: BTreeMap::new(),
            scopes: BTreeMap::new(),
        }
    }

    pub fn add_action(&mut self, action: ActionSpec) -> Result<u32, Error> {
        if action.access > ACCESS_REJECT || action.inspect_tier > 3 {
            return Err(Error::Stride);
        }
        let idx = self.actions.len() as u32;
        self.actions.push(action);
        Ok(idx)
    }

    pub fn add_rule(&mut self, rule: RuleSpec) -> Result<(), Error> {
        if rule.position != POS_PRE && rule.position != POS_POST {
            return Err(Error::Stride);
        }
        if rule.mode != MODE_ENFORCE && rule.mode != MODE_SHADOW {
            return Err(Error::Stride);
        }
        if rule.name.len() > 255 || rule.subjects.is_empty() {
            return Err(Error::Stride);
        }
        if self.rules.contains_key(&rule.winner_rank) {
            return Err(Error::Conflict);
        }
        self.rules.insert(rule.winner_rank, rule);
        Ok(())
    }

    pub fn add_domain(&mut self, name: &str, entry: DomainEntrySpec) -> Result<(), Error> {
        if (entry.flags & !DOMAIN_FLAG_EXACT) != 0 {
            return Err(Error::Reserved);
        }
        let key = domain_key_v2(name)?;
        let exact_flag = entry.flags & DOMAIN_FLAG_EXACT;
        match self.domains.get_mut(&(key.clone(), exact_flag)) {
            Some((flags, svc, sets)) => {
                *flags |= entry.flags;
                if *svc == 0 {
                    *svc = entry.service_id;
                }
                sets.extend(entry.set_ids);
                canonicalize_sets(sets);
            }
            None => {
                let mut sets = entry.set_ids;
                canonicalize_sets(&mut sets);
                self.domains
                    .insert((key, exact_flag), (entry.flags, entry.service_id, sets));
            }
        }
        Ok(())
    }

    pub fn add_ipv4(&mut self, addr: Ipv4Addr, prefix: u8, entry: IpEntrySpec) -> Result<(), Error> {
        let net = mask_ip(addr.octets(), prefix)?;
        match self.v4.get_mut(&(prefix, net)) {
            Some((flags, tag, sets)) => {
                *flags |= entry.flags;
                if *tag == 0 {
                    *tag = entry.geo_or_tag;
                }
                sets.extend(entry.set_ids);
                canonicalize_sets(sets);
            }
            None => {
                let mut sets = entry.set_ids;
                canonicalize_sets(&mut sets);
                self.v4.insert((prefix, net), (entry.flags, entry.geo_or_tag, sets));
            }
        }
        Ok(())
    }

    pub fn add_ipv6(&mut self, addr: Ipv6Addr, prefix: u8, entry: IpEntrySpec) -> Result<(), Error> {
        let net = mask_ip(addr.octets(), prefix)?;
        match self.v6.get_mut(&(prefix, net)) {
            Some((flags, tag, sets)) => {
                *flags |= entry.flags;
                if *tag == 0 {
                    *tag = entry.geo_or_tag;
                }
                sets.extend(entry.set_ids);
                canonicalize_sets(sets);
            }
            None => {
                let mut sets = entry.set_ids;
                canonicalize_sets(&mut sets);
                self.v6.insert((prefix, net), (entry.flags, entry.geo_or_tag, sets));
            }
        }
        Ok(())
    }

    pub fn add_scope(&mut self, scope: ResourceScope) -> Result<(), Error> {
        validate_scope_spec(&scope)?;
        if self.scopes.len() >= MAX_SCOPES {
            return Err(Error::Oversized);
        }
        if self.scopes.insert(scope.scope_id, scope).is_some() {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    pub fn build(&self) -> Result<Vec<u8>, Error> {
        if self.default_action_idx != NO_DEFAULT_ACTION
            && (self.default_action_idx as usize) >= self.actions.len()
        {
            return Err(Error::Bounds);
        }
        for a in &self.actions {
            if a.scope_id != 0 && !self.scopes.contains_key(&a.scope_id) {
                return Err(Error::Bounds);
            }
        }

        let mut set_pool = SetPool::default();

        // Compile rules + bindings
        let mut rule_rows = Vec::with_capacity(self.rules.len() * STRIDES_V2[SEC_RULE]);
        let mut pred_bytes = Vec::new();
        let mut rule_names = Vec::new();
        let mut binds_map: BTreeMap<SubjectKey, Vec<u32>> = BTreeMap::new();

        for (rule_idx, rule) in self.rules.values().enumerate() {
            if (rule.action_idx as usize) >= self.actions.len() {
                return Err(Error::Bounds);
            }
            let pred_off = pred_bytes.len() as u32;
            let encoded = match &rule.pred {
                Some(p) => p.encode()?,
                None => Vec::new(),
            };
            let pred_len = encoded.len() as u16;
            pred_bytes.extend_from_slice(&encoded);

            let name_off = rule_names.len() as u32;
            let name_len = rule.name.len() as u16;
            rule_names.extend_from_slice(rule.name.as_bytes());

            rule_rows.extend_from_slice(&rule.rule_id.to_le_bytes());
            rule_rows.extend_from_slice(&rule.winner_rank.to_le_bytes());
            rule_rows.extend_from_slice(&rule.action_idx.to_le_bytes());
            rule_rows.extend_from_slice(&pred_off.to_le_bytes());
            rule_rows.extend_from_slice(&pred_len.to_le_bytes());
            rule_rows.push(rule.position);
            rule_rows.push(rule.mode);
            rule_rows.extend_from_slice(&rule.reason_id.to_le_bytes());
            rule_rows.extend_from_slice(&rule.flags.to_le_bytes());
            rule_rows.extend_from_slice(&name_len.to_le_bytes());
            rule_rows.extend_from_slice(&name_off.to_le_bytes());
            rule_rows.extend_from_slice(&0u32.to_le_bytes());

            let mut dedup_subs = rule.subjects.clone();
            dedup_subs.sort();
            dedup_subs.dedup();
            for s in dedup_subs {
                binds_map.entry(s).or_default().push(rule_idx as u32);
            }
        }

        let mut bind_rows = Vec::with_capacity(binds_map.len() * STRIDES_V2[SEC_BIND]);
        let mut rule_ref_rows = Vec::new();
        for (sub, refs) in &binds_map {
            let first = (rule_ref_rows.len() / 4) as u32;
            let count = refs.len() as u32;
            bind_rows.extend_from_slice(&sub.kind.to_le_bytes());
            bind_rows.extend_from_slice(&0u32.to_le_bytes());
            bind_rows.extend_from_slice(&sub.id.to_le_bytes());
            bind_rows.extend_from_slice(&first.to_le_bytes());
            bind_rows.extend_from_slice(&count.to_le_bytes());
            for &ridx in refs {
                rule_ref_rows.extend_from_slice(&ridx.to_le_bytes());
            }
        }

        let mut action_rows = Vec::with_capacity(self.actions.len() * STRIDES_V2[SEC_ACTION]);
        for a in &self.actions {
            action_rows.push(a.access);
            action_rows.push(a.inspect_tier);
            action_rows.extend_from_slice(&a.flags.to_le_bytes());
            action_rows.extend_from_slice(&a.observe_tags.to_le_bytes());
            action_rows.extend_from_slice(&a.scope_id.to_le_bytes());
            action_rows.extend_from_slice(&a.route_or_reject.to_le_bytes());
            action_rows.extend_from_slice(&a.visibility_mask.to_le_bytes());
            action_rows.extend_from_slice(&0u32.to_le_bytes());
        }

        let mut domain_rows = Vec::with_capacity(self.domains.len() * STRIDES_V2[SEC_DOMAIN]);
        let mut string_bytes = Vec::new();
        for ((key, _exact), (flags, svc, sets)) in &self.domains {
            let off = string_bytes.len() as u32;
            let len = key.len() as u16;
            string_bytes.extend_from_slice(key.as_bytes());
            let vec_idx = set_pool.intern(sets.clone());
            domain_rows.extend_from_slice(&off.to_le_bytes());
            domain_rows.extend_from_slice(&len.to_le_bytes());
            domain_rows.extend_from_slice(&flags.to_le_bytes());
            domain_rows.extend_from_slice(&vec_idx.to_le_bytes());
            domain_rows.extend_from_slice(&svc.to_le_bytes());
        }

        let mut ip4_rows = Vec::with_capacity(self.v4.len() * STRIDES_V2[SEC_IP4]);
        for (&(pfx, net), (flags, tag, sets)) in &self.v4 {
            let vec_idx = set_pool.intern(sets.clone());
            ip4_rows.extend_from_slice(&net);
            ip4_rows.push(pfx);
            ip4_rows.push(*flags);
            ip4_rows.extend_from_slice(&tag.to_le_bytes());
            ip4_rows.extend_from_slice(&vec_idx.to_le_bytes());
        }

        let mut ip6_rows = Vec::with_capacity(self.v6.len() * STRIDES_V2[SEC_IP6]);
        for (&(pfx, net), (flags, tag, sets)) in &self.v6 {
            let vec_idx = set_pool.intern(sets.clone());
            ip6_rows.extend_from_slice(&net);
            ip6_rows.push(pfx);
            ip6_rows.push(*flags);
            ip6_rows.extend_from_slice(&tag.to_le_bytes());
            ip6_rows.extend_from_slice(&vec_idx.to_le_bytes());
        }

        set_pool.validate_set_limit()?;
        let mut set_vec_rows = Vec::with_capacity(set_pool.vecs.len() * STRIDES_V2[SEC_SET_VEC]);
        for &(first, count) in &set_pool.vecs {
            set_vec_rows.extend_from_slice(&first.to_le_bytes());
            set_vec_rows.extend_from_slice(&count.to_le_bytes());
        }

        let mut set_id_rows = Vec::with_capacity(set_pool.ids.len() * STRIDES_V2[SEC_SET_IDS]);
        for &id in &set_pool.ids {
            set_id_rows.extend_from_slice(&id.to_le_bytes());
        }

        let mut scope_rows = Vec::with_capacity(self.scopes.len() * STRIDES_V2[SEC_SCOPE]);
        for s in self.scopes.values() {
            scope_rows.extend_from_slice(&s.scope_id.to_le_bytes());
            scope_rows.extend_from_slice(&[s.mode, 0, 0, 0]);
            scope_rows.extend_from_slice(&s.rate_bps.to_le_bytes());
            scope_rows.extend_from_slice(&s.burst_bytes.to_le_bytes());
            scope_rows.extend_from_slice(&s.quota_bytes.to_le_bytes());
            scope_rows.extend_from_slice(&s.max_conns.to_le_bytes());
            scope_rows.extend_from_slice(&s.flags.to_le_bytes());
        }

        let sections: [(usize, Vec<u8>); MAX_SEC_V2] = [
            (SEC_BIND, bind_rows),
            (SEC_RULE_REF, rule_ref_rows),
            (SEC_RULE, rule_rows),
            (SEC_ACTION, action_rows),
            (SEC_PRED_BYTES, pred_bytes),
            (SEC_DOMAIN, domain_rows),
            (SEC_STRINGS, string_bytes),
            (SEC_IP4, ip4_rows),
            (SEC_IP6, ip6_rows),
            (SEC_SET_VEC, set_vec_rows),
            (SEC_SET_IDS, set_id_rows),
            (SEC_SCOPE, scope_rows),
            (SEC_RULE_NAMES, rule_names),
        ];

        pack_sections_v2(
            self.generation,
            self.revision,
            self.flags,
            self.default_action_idx,
            self.default_visibility_mask,
            &sections,
        )
    }
}

fn pack_sections_v2(
    generation: u64,
    revision: u64,
    flags: u32,
    default_action_idx: u32,
    default_visibility_mask: u32,
    sections: &[(usize, Vec<u8>)],
) -> Result<Vec<u8>, Error> {
    let mut size = HEADER + DESC * sections.len();
    let mut dir = Vec::with_capacity(sections.len());
    for (kind, data) in sections {
        size = (size + 7) & !7;
        let offset = size;
        let stride = STRIDES_V2[*kind];
        let count = data.len() / stride;
        size = size.checked_add(data.len()).ok_or(Error::Oversized)?;
        if size as u64 > DEFAULT_MAX_BYTES {
            return Err(Error::Oversized);
        }
        dir.push((*kind, offset, data.len(), count, stride));
    }

    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(MAGIC_V2);
    out.extend_from_slice(&VERSION_V2.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&generation.to_le_bytes());
    out.extend_from_slice(&revision.to_le_bytes());
    out.extend_from_slice(&(size as u64).to_le_bytes());
    out.extend_from_slice(&(dir.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // header_crc32c placeholder
    out.extend_from_slice(&0u32.to_le_bytes()); // payload_crc32c placeholder
    out.extend_from_slice(&default_action_idx.to_le_bytes());
    out.extend_from_slice(&default_visibility_mask.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved
    debug_assert_eq!(out.len(), HEADER);

    for &(kind, offset, length, count, stride) in &dir {
        out.extend_from_slice(&(kind as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(offset as u64).to_le_bytes());
        out.extend_from_slice(&(length as u64).to_le_bytes());
        out.extend_from_slice(&(count as u32).to_le_bytes());
        out.extend_from_slice(&(stride as u32).to_le_bytes());
    }

    for ((_, data), &(_, offset, _, _, _)) in sections.iter().zip(dir.iter()) {
        out.resize(offset, 0);
        out.extend_from_slice(data);
    }
    debug_assert_eq!(out.len(), size);

    let payload_crc = crc32c(&out[HEADER..]);
    out[48..52].copy_from_slice(&payload_crc.to_le_bytes());
    let header_crc = crc32c(&out[..HEADER]);
    out[44..48].copy_from_slice(&header_crc.to_le_bytes());
    Ok(out)
}

// ============================================================================
// Bounded-RAM External Merge-Sort Streaming Compiler (<= 8 MiB control-plane RAM)
// ============================================================================

#[derive(Clone, Eq, PartialEq)]
struct DomainRec {
    key: String,
    flags: u16,
    service_id: u32,
    set_vec_idx: u32,
}

impl Ord for DomainRec {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.key.as_bytes(), self.flags & DOMAIN_FLAG_EXACT)
            .cmp(&(other.key.as_bytes(), other.flags & DOMAIN_FLAG_EXACT))
    }
}
impl PartialOrd for DomainRec {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Ip4Rec {
    prefix: u8,
    net: [u8; 4],
    flags: u8,
    geo_or_tag: u16,
    set_vec_idx: u32,
}

impl Ord for Ip4Rec {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.prefix, self.net).cmp(&(other.prefix, other.net))
    }
}
impl PartialOrd for Ip4Rec {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Ip6Rec {
    prefix: u8,
    net: [u8; 16],
    flags: u8,
    geo_or_tag: u16,
    set_vec_idx: u32,
}

impl Ord for Ip6Rec {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.prefix, self.net).cmp(&(other.prefix, other.net))
    }
}
impl PartialOrd for Ip6Rec {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Streaming external merge-sort compiler keeping peak control-plane RAM <= 8 MiB
/// even when compiling 300,000+ domains and 100,000+ CIDRs.
pub struct Skimg2ExternalCompiler {
    scratch_dir: PathBuf,
    run_budget_bytes: usize,
    pub generation: u64,
    pub revision: u64,
    pub flags: u32,
    pub default_action_idx: u32,
    pub default_visibility_mask: u32,
    actions: Vec<ActionSpec>,
    rules: BTreeMap<u32, RuleSpec>,
    scopes: BTreeMap<u32, ResourceScope>,
    set_pool: SetPool,
    dom_buf: Vec<DomainRec>,
    dom_buf_bytes: usize,
    dom_runs: Vec<PathBuf>,
    v4_buf: Vec<Ip4Rec>,
    v4_runs: Vec<PathBuf>,
    v6_buf: Vec<Ip6Rec>,
    v6_runs: Vec<PathBuf>,
    next_run_id: u32,
}

impl Drop for Skimg2ExternalCompiler {
    fn drop(&mut self) {
        for p in self
            .dom_runs
            .iter()
            .chain(self.v4_runs.iter())
            .chain(self.v6_runs.iter())
        {
            let _ = fs::remove_file(p);
        }
        let _ = fs::remove_dir_all(&self.scratch_dir);
    }
}

impl Skimg2ExternalCompiler {
    pub fn new(
        scratch_dir: impl AsRef<Path>,
        generation: u64,
        revision: u64,
        run_budget_bytes: usize,
    ) -> io::Result<Self> {
        let base = scratch_dir.as_ref();
        fs::create_dir_all(base)?;
        let seq = SCRATCH_INSTANCE_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        let dir = base.join(format!(".skimg2-work-{}-{}", std::process::id(), seq));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        Ok(Self {
            scratch_dir: dir,
            run_budget_bytes: run_budget_bytes.max(64 * 1024),
            generation,
            revision,
            flags: 0,
            default_action_idx: NO_DEFAULT_ACTION,
            default_visibility_mask: 0,
            actions: Vec::new(),
            rules: BTreeMap::new(),
            scopes: BTreeMap::new(),
            set_pool: SetPool::default(),
            dom_buf: Vec::new(),
            dom_buf_bytes: 0,
            dom_runs: Vec::new(),
            v4_buf: Vec::new(),
            v4_runs: Vec::new(),
            v6_buf: Vec::new(),
            v6_runs: Vec::new(),
            next_run_id: 0,
        })
    }

    pub fn add_action(&mut self, action: ActionSpec) -> Result<u32, Error> {
        if action.access > ACCESS_REJECT || action.inspect_tier > 3 {
            return Err(Error::Stride);
        }
        let idx = self.actions.len() as u32;
        self.actions.push(action);
        Ok(idx)
    }

    pub fn add_rule(&mut self, rule: RuleSpec) -> Result<(), Error> {
        if rule.position != POS_PRE && rule.position != POS_POST {
            return Err(Error::Stride);
        }
        if rule.mode != MODE_ENFORCE && rule.mode != MODE_SHADOW {
            return Err(Error::Stride);
        }
        if rule.name.len() > 255 || rule.subjects.is_empty() {
            return Err(Error::Stride);
        }
        if self.rules.contains_key(&rule.winner_rank) {
            return Err(Error::Conflict);
        }
        self.rules.insert(rule.winner_rank, rule);
        Ok(())
    }

    pub fn add_scope(&mut self, scope: ResourceScope) -> Result<(), Error> {
        validate_scope_spec(&scope)?;
        if self.scopes.len() >= MAX_SCOPES {
            return Err(Error::Oversized);
        }
        if self.scopes.insert(scope.scope_id, scope).is_some() {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    pub fn add_domain(&mut self, name: &str, entry: DomainEntrySpec) -> io::Result<()> {
        if (entry.flags & !DOMAIN_FLAG_EXACT) != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, Error::Reserved));
        }
        let key = domain_key_v2(name).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let set_vec_idx = self.set_pool.intern(entry.set_ids);
        self.dom_buf_bytes += key.len() + 40;
        self.dom_buf.push(DomainRec {
            key,
            flags: entry.flags,
            service_id: entry.service_id,
            set_vec_idx,
        });
        if self.dom_buf_bytes >= self.run_budget_bytes {
            self.flush_dom_run()?;
        }
        Ok(())
    }

    pub fn add_ipv4(&mut self, addr: Ipv4Addr, prefix: u8, entry: IpEntrySpec) -> io::Result<()> {
        let net =
            mask_ip(addr.octets(), prefix).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let set_vec_idx = self.set_pool.intern(entry.set_ids);
        self.v4_buf.push(Ip4Rec {
            prefix,
            net,
            flags: entry.flags,
            geo_or_tag: entry.geo_or_tag,
            set_vec_idx,
        });
        if self.v4_buf.len() * std::mem::size_of::<Ip4Rec>() >= self.run_budget_bytes {
            self.flush_v4_run()?;
        }
        Ok(())
    }

    pub fn add_ipv6(&mut self, addr: Ipv6Addr, prefix: u8, entry: IpEntrySpec) -> io::Result<()> {
        let net =
            mask_ip(addr.octets(), prefix).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let set_vec_idx = self.set_pool.intern(entry.set_ids);
        self.v6_buf.push(Ip6Rec {
            prefix,
            net,
            flags: entry.flags,
            geo_or_tag: entry.geo_or_tag,
            set_vec_idx,
        });
        if self.v6_buf.len() * std::mem::size_of::<Ip6Rec>() >= self.run_budget_bytes {
            self.flush_v6_run()?;
        }
        Ok(())
    }

    fn run_path(&mut self, tag: &str) -> PathBuf {
        let id = self.next_run_id;
        self.next_run_id += 1;
        self.scratch_dir
            .join(format!(".skimg2-{}-{}-{}.run", tag, std::process::id(), id))
    }

    fn flush_dom_run(&mut self) -> io::Result<()> {
        if self.dom_buf.is_empty() {
            return Ok(());
        }
        self.dom_buf.sort();
        let path = self.run_path("dom");
        let mut w = BufWriter::with_capacity(64 * 1024, create_private_file(&path)?);
        let mut pending: Option<DomainRec> = None;
        for rec in self.dom_buf.drain(..) {
            match &mut pending {
                Some(p)
                    if p.key == rec.key
                        && (p.flags & DOMAIN_FLAG_EXACT) == (rec.flags & DOMAIN_FLAG_EXACT) =>
                {
                    p.flags |= rec.flags;
                    if p.service_id == 0 {
                        p.service_id = rec.service_id;
                    }
                    p.set_vec_idx = self.set_pool.union(p.set_vec_idx, rec.set_vec_idx);
                }
                Some(p) => {
                    w.write_all(&(p.key.len() as u16).to_le_bytes())?;
                    w.write_all(&p.flags.to_le_bytes())?;
                    w.write_all(&p.service_id.to_le_bytes())?;
                    w.write_all(&p.set_vec_idx.to_le_bytes())?;
                    w.write_all(p.key.as_bytes())?;
                    *p = rec;
                }
                None => pending = Some(rec),
            }
        }
        if let Some(p) = pending {
            w.write_all(&(p.key.len() as u16).to_le_bytes())?;
            w.write_all(&p.flags.to_le_bytes())?;
            w.write_all(&p.service_id.to_le_bytes())?;
            w.write_all(&p.set_vec_idx.to_le_bytes())?;
            w.write_all(p.key.as_bytes())?;
        }
        w.flush()?;
        self.dom_buf.shrink_to_fit();
        self.dom_buf_bytes = 0;
        self.dom_runs.push(path);
        Ok(())
    }

    fn flush_v4_run(&mut self) -> io::Result<()> {
        if self.v4_buf.is_empty() {
            return Ok(());
        }
        self.v4_buf.sort();
        let path = self.run_path("v4");
        let mut w = BufWriter::with_capacity(64 * 1024, create_private_file(&path)?);
        let mut pending: Option<Ip4Rec> = None;
        for r in self.v4_buf.drain(..) {
            match &mut pending {
                Some(p) if p.prefix == r.prefix && p.net == r.net => {
                    p.flags |= r.flags;
                    if p.geo_or_tag == 0 {
                        p.geo_or_tag = r.geo_or_tag;
                    }
                    p.set_vec_idx = self.set_pool.union(p.set_vec_idx, r.set_vec_idx);
                }
                Some(p) => {
                    w.write_all(&p.net)?;
                    w.write_all(&[p.prefix, p.flags])?;
                    w.write_all(&p.geo_or_tag.to_le_bytes())?;
                    w.write_all(&p.set_vec_idx.to_le_bytes())?;
                    *p = r;
                }
                None => pending = Some(r),
            }
        }
        if let Some(p) = pending {
            w.write_all(&p.net)?;
            w.write_all(&[p.prefix, p.flags])?;
            w.write_all(&p.geo_or_tag.to_le_bytes())?;
            w.write_all(&p.set_vec_idx.to_le_bytes())?;
        }
        w.flush()?;
        self.v4_buf.shrink_to_fit();
        self.v4_runs.push(path);
        Ok(())
    }

    fn flush_v6_run(&mut self) -> io::Result<()> {
        if self.v6_buf.is_empty() {
            return Ok(());
        }
        self.v6_buf.sort();
        let path = self.run_path("v6");
        let mut w = BufWriter::with_capacity(64 * 1024, create_private_file(&path)?);
        let mut pending: Option<Ip6Rec> = None;
        for r in self.v6_buf.drain(..) {
            match &mut pending {
                Some(p) if p.prefix == r.prefix && p.net == r.net => {
                    p.flags |= r.flags;
                    if p.geo_or_tag == 0 {
                        p.geo_or_tag = r.geo_or_tag;
                    }
                    p.set_vec_idx = self.set_pool.union(p.set_vec_idx, r.set_vec_idx);
                }
                Some(p) => {
                    w.write_all(&p.net)?;
                    w.write_all(&[p.prefix, p.flags])?;
                    w.write_all(&p.geo_or_tag.to_le_bytes())?;
                    w.write_all(&p.set_vec_idx.to_le_bytes())?;
                    *p = r;
                }
                None => pending = Some(r),
            }
        }
        if let Some(p) = pending {
            w.write_all(&p.net)?;
            w.write_all(&[p.prefix, p.flags])?;
            w.write_all(&p.geo_or_tag.to_le_bytes())?;
            w.write_all(&p.set_vec_idx.to_le_bytes())?;
        }
        w.flush()?;
        self.v6_buf.shrink_to_fit();
        self.v6_runs.push(path);
        Ok(())
    }

    /// Finalize into `dest_path` atomically (0o444 RO inode), keeping peak RAM bounded.
    /// Consumes `self` so a failed compile can never be retried in a partial state.
    pub fn finish_to_path(mut self, dest_path: impl AsRef<Path>) -> io::Result<u64> {
        if self.default_action_idx != NO_DEFAULT_ACTION
            && (self.default_action_idx as usize) >= self.actions.len()
        {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, Error::Bounds));
        }
        self.flush_dom_run()?;
        self.flush_v4_run()?;
        self.flush_v6_run()?;

        // Multi-pass bounded fan-in (<= 32 open runs x 16 KiB = 512 KiB) + final-only SetPool compaction
        let mut final_sets = SetPool::default();
        let dom_runs = std::mem::take(&mut self.dom_runs);
        let dom_collapsed = reduce_domain_runs(
            dom_runs,
            &self.scratch_dir,
            &mut self.next_run_id,
            &mut self.set_pool,
        )?;
        let dom_rows_path = self.run_path("sec-dom");
        let dom_str_path = self.run_path("sec-str");
        let (dom_count, str_bytes) = merge_domain_runs_final(
            &dom_collapsed,
            &dom_rows_path,
            &dom_str_path,
            &self.set_pool,
            &mut final_sets,
        )?;
        for p in dom_collapsed {
            let _ = fs::remove_file(p);
        }
        self.dom_runs.push(dom_rows_path.clone());
        self.dom_runs.push(dom_str_path.clone());

        let v4_runs = std::mem::take(&mut self.v4_runs);
        let v4_collapsed = reduce_fixed_ip_runs::<12, 4>(
            v4_runs,
            &self.scratch_dir,
            &mut self.next_run_id,
            &mut self.set_pool,
        )?;
        let ip4_sec_path = self.run_path("sec-ip4");
        let v4_count = merge_fixed_ip_runs_final::<12, 4>(
            &v4_collapsed,
            &ip4_sec_path,
            &self.set_pool,
            &mut final_sets,
        )?;
        for p in v4_collapsed {
            let _ = fs::remove_file(p);
        }
        self.v4_runs.push(ip4_sec_path.clone());

        let v6_runs = std::mem::take(&mut self.v6_runs);
        let v6_collapsed = reduce_fixed_ip_runs::<24, 16>(
            v6_runs,
            &self.scratch_dir,
            &mut self.next_run_id,
            &mut self.set_pool,
        )?;
        let ip6_sec_path = self.run_path("sec-ip6");
        let v6_count = merge_fixed_ip_runs_final::<24, 16>(
            &v6_collapsed,
            &ip6_sec_path,
            &self.set_pool,
            &mut final_sets,
        )?;
        for p in v6_collapsed {
            let _ = fs::remove_file(p);
        }
        self.v6_runs.push(ip6_sec_path.clone());

        // Drop intermediate SetPool immediately; final_sets contains ONLY live final rows
        final_sets.validate_set_limit().map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        self.set_pool = final_sets;

        // Compile small in-memory control sections (rules/binds/actions/sets/scopes)
        let mut rule_rows = Vec::with_capacity(self.rules.len() * STRIDES_V2[SEC_RULE]);
        let mut pred_bytes = Vec::new();
        let mut rule_names = Vec::new();
        let mut binds_map: BTreeMap<SubjectKey, Vec<u32>> = BTreeMap::new();
        for (rule_idx, rule) in self.rules.values().enumerate() {
            if (rule.action_idx as usize) >= self.actions.len() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "action_idx out of range"));
            }
            let pred_off = pred_bytes.len() as u32;
            let encoded = match &rule.pred {
                Some(p) => p.encode().map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
                None => Vec::new(),
            };
            let pred_len = encoded.len() as u16;
            pred_bytes.extend_from_slice(&encoded);
            let name_off = rule_names.len() as u32;
            let name_len = rule.name.len() as u16;
            rule_names.extend_from_slice(rule.name.as_bytes());
            rule_rows.extend_from_slice(&rule.rule_id.to_le_bytes());
            rule_rows.extend_from_slice(&rule.winner_rank.to_le_bytes());
            rule_rows.extend_from_slice(&rule.action_idx.to_le_bytes());
            rule_rows.extend_from_slice(&pred_off.to_le_bytes());
            rule_rows.extend_from_slice(&pred_len.to_le_bytes());
            rule_rows.push(rule.position);
            rule_rows.push(rule.mode);
            rule_rows.extend_from_slice(&rule.reason_id.to_le_bytes());
            rule_rows.extend_from_slice(&rule.flags.to_le_bytes());
            rule_rows.extend_from_slice(&name_len.to_le_bytes());
            rule_rows.extend_from_slice(&name_off.to_le_bytes());
            rule_rows.extend_from_slice(&0u32.to_le_bytes());
            let mut subs = rule.subjects.clone();
            subs.sort();
            subs.dedup();
            for s in subs {
                binds_map.entry(s).or_default().push(rule_idx as u32);
            }
        }
        let mut bind_rows = Vec::with_capacity(binds_map.len() * STRIDES_V2[SEC_BIND]);
        let mut rule_ref_rows = Vec::new();
        for (sub, refs) in &binds_map {
            let first = (rule_ref_rows.len() / 4) as u32;
            bind_rows.extend_from_slice(&sub.kind.to_le_bytes());
            bind_rows.extend_from_slice(&0u32.to_le_bytes());
            bind_rows.extend_from_slice(&sub.id.to_le_bytes());
            bind_rows.extend_from_slice(&first.to_le_bytes());
            bind_rows.extend_from_slice(&(refs.len() as u32).to_le_bytes());
            for &ridx in refs {
                rule_ref_rows.extend_from_slice(&ridx.to_le_bytes());
            }
        }
        let mut action_rows = Vec::with_capacity(self.actions.len() * STRIDES_V2[SEC_ACTION]);
        for a in &self.actions {
            if a.scope_id != 0 && !self.scopes.contains_key(&a.scope_id) {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, Error::Bounds));
            }
            action_rows.push(a.access);
            action_rows.push(a.inspect_tier);
            action_rows.extend_from_slice(&a.flags.to_le_bytes());
            action_rows.extend_from_slice(&a.observe_tags.to_le_bytes());
            action_rows.extend_from_slice(&a.scope_id.to_le_bytes());
            action_rows.extend_from_slice(&a.route_or_reject.to_le_bytes());
            action_rows.extend_from_slice(&a.visibility_mask.to_le_bytes());
            action_rows.extend_from_slice(&0u32.to_le_bytes());
        }
        let mut set_vec_rows = Vec::with_capacity(self.set_pool.vecs.len() * 8);
        for &(first, count) in &self.set_pool.vecs {
            set_vec_rows.extend_from_slice(&first.to_le_bytes());
            set_vec_rows.extend_from_slice(&count.to_le_bytes());
        }
        let mut set_id_rows = Vec::with_capacity(self.set_pool.ids.len() * 4);
        for &id in &self.set_pool.ids {
            set_id_rows.extend_from_slice(&id.to_le_bytes());
        }
        let mut scope_rows = Vec::with_capacity(self.scopes.len() * STRIDES_V2[SEC_SCOPE]);
        for s in self.scopes.values() {
            scope_rows.extend_from_slice(&s.scope_id.to_le_bytes());
            scope_rows.extend_from_slice(&[s.mode, 0, 0, 0]);
            scope_rows.extend_from_slice(&s.rate_bps.to_le_bytes());
            scope_rows.extend_from_slice(&s.burst_bytes.to_le_bytes());
            scope_rows.extend_from_slice(&s.quota_bytes.to_le_bytes());
            scope_rows.extend_from_slice(&s.max_conns.to_le_bytes());
            scope_rows.extend_from_slice(&s.flags.to_le_bytes());
        }

        enum SecSrc<'a> {
            Mem(&'a [u8]),
            Disk(&'a Path, usize),
        }
        let sources: [(usize, SecSrc<'_>); MAX_SEC_V2] = [
            (SEC_BIND, SecSrc::Mem(&bind_rows)),
            (SEC_RULE_REF, SecSrc::Mem(&rule_ref_rows)),
            (SEC_RULE, SecSrc::Mem(&rule_rows)),
            (SEC_ACTION, SecSrc::Mem(&action_rows)),
            (SEC_PRED_BYTES, SecSrc::Mem(&pred_bytes)),
            (SEC_DOMAIN, SecSrc::Disk(&dom_rows_path, dom_count * 16)),
            (SEC_STRINGS, SecSrc::Disk(&dom_str_path, str_bytes)),
            (SEC_IP4, SecSrc::Disk(&ip4_sec_path, v4_count * 12)),
            (SEC_IP6, SecSrc::Disk(&ip6_sec_path, v6_count * 24)),
            (SEC_SET_VEC, SecSrc::Mem(&set_vec_rows)),
            (SEC_SET_IDS, SecSrc::Mem(&set_id_rows)),
            (SEC_SCOPE, SecSrc::Mem(&scope_rows)),
            (SEC_RULE_NAMES, SecSrc::Mem(&rule_names)),
        ];

        let mut size = HEADER + DESC * MAX_SEC_V2;
        let mut dir = Vec::with_capacity(MAX_SEC_V2);
        for (kind, src) in &sources {
            size = (size + 7) & !7;
            let len = match src {
                SecSrc::Mem(b) => b.len(),
                SecSrc::Disk(_, l) => *l,
            };
            let stride = STRIDES_V2[*kind];
            dir.push((*kind, size, len, len / stride, stride));
            size += len;
        }
        if size as u64 > DEFAULT_MAX_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, Error::Oversized));
        }

        let dest = dest_path.as_ref();
        let parent = dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        static SKIMG2_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let tmp_seq = SKIMG2_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = parent.join(format!(
            ".skimg2-out-{}-{}-{tmp_seq}.tmp",
            std::process::id(),
            self.next_run_id
        ));
        let mut file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o444)
            .open(&tmp)?;

        let write_res: io::Result<()> = (|| {
            let mut w = BufWriter::with_capacity(64 * 1024, &mut file);
            let mut hdr = [0u8; HEADER];
            hdr[0..8].copy_from_slice(MAGIC_V2);
            hdr[8..12].copy_from_slice(&VERSION_V2.to_le_bytes());
            hdr[12..16].copy_from_slice(&self.flags.to_le_bytes());
            hdr[16..24].copy_from_slice(&self.generation.to_le_bytes());
            hdr[24..32].copy_from_slice(&self.revision.to_le_bytes());
            hdr[32..40].copy_from_slice(&(size as u64).to_le_bytes());
            hdr[40..44].copy_from_slice(&(MAX_SEC_V2 as u32).to_le_bytes());
            hdr[52..56].copy_from_slice(&self.default_action_idx.to_le_bytes());
            hdr[56..60].copy_from_slice(&self.default_visibility_mask.to_le_bytes());
            w.write_all(&hdr)?;

            let mut payload_crc = StreamingCrc32c::new();
            let mut cursor = HEADER;
            let mut desc_buf = [0u8; DESC];
            for &(kind, offset, length, count, stride) in &dir {
                desc_buf[0..4].copy_from_slice(&(kind as u32).to_le_bytes());
                desc_buf[4..8].copy_from_slice(&0u32.to_le_bytes());
                desc_buf[8..16].copy_from_slice(&(offset as u64).to_le_bytes());
                desc_buf[16..24].copy_from_slice(&(length as u64).to_le_bytes());
                desc_buf[24..28].copy_from_slice(&(count as u32).to_le_bytes());
                desc_buf[28..32].copy_from_slice(&(stride as u32).to_le_bytes());
                w.write_all(&desc_buf)?;
                payload_crc.update(&desc_buf);
                cursor += DESC;
            }

            let mut copy_buf = vec![0u8; 64 * 1024];
            let zeros = [0u8; 8];
            for ((_, src), &(_, offset, _, _, _)) in sources.iter().zip(dir.iter()) {
                if offset > cursor {
                    let pad = offset - cursor;
                    w.write_all(&zeros[..pad])?;
                    payload_crc.update(&zeros[..pad]);
                    cursor = offset;
                }
                match src {
                    SecSrc::Mem(b) => {
                        w.write_all(b)?;
                        payload_crc.update(b);
                        cursor += b.len();
                    }
                    SecSrc::Disk(path, expected_len) => {
                        let mut r = File::open(path)?;
                        let mut copied = 0usize;
                        loop {
                            let n = r.read(&mut copy_buf)?;
                            if n == 0 {
                                break;
                            }
                            w.write_all(&copy_buf[..n])?;
                            payload_crc.update(&copy_buf[..n]);
                            copied += n;
                        }
                        if copied != *expected_len {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "temporary section length mismatch",
                            ));
                        }
                        cursor += copied;
                    }
                }
            }
            if cursor != size {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "final image size mismatch",
                ));
            }
            w.flush()?;
            drop(w);

            let pcrc = payload_crc.finalize();
            hdr[48..52].copy_from_slice(&pcrc.to_le_bytes());
            let hcrc = crc32c(&hdr);
            hdr[44..48].copy_from_slice(&hcrc.to_le_bytes());
            file.seek(SeekFrom::Start(0))?;
            file.write_all(&hdr)?;
            file.set_permissions(fs::Permissions::from_mode(0o444))?;
            file.sync_all()?;
            Ok(())
        })();

        drop(file);
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        if let Err(e) = fs::rename(&tmp, dest) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        File::open(parent)?.sync_all()?;
        Ok(size as u64)
    }
}

fn read_dom_rec(r: &mut BufReader<File>) -> io::Result<Option<DomainRec>> {
    let mut first = [0u8; 1];
    match r.read(&mut first)? {
        0 => return Ok(None),
        1 => {}
        _ => unreachable!(),
    }
    let mut rest = [0u8; 11];
    r.read_exact(&mut rest)?;
    let mut hdr = [0u8; 12];
    hdr[0] = first[0];
    hdr[1..12].copy_from_slice(&rest);
    let len = u16::from_le_bytes(hdr[0..2].try_into().unwrap()) as usize;
    let flags = u16::from_le_bytes(hdr[2..4].try_into().unwrap());
    let service_id = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
    let set_vec_idx = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
    let mut key_bytes = vec![0u8; len];
    r.read_exact(&mut key_bytes)?;
    let key = String::from_utf8(key_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid utf8 in run"))?;
    Ok(Some(DomainRec {
        key,
        flags,
        service_id,
        set_vec_idx,
    }))
}

fn reduce_domain_runs(
    mut runs: Vec<PathBuf>,
    scratch_dir: &Path,
    next_id: &mut u32,
    set_pool: &mut SetPool,
) -> io::Result<Vec<PathBuf>> {
    while runs.len() > MERGE_MAX_FANIN {
        let mut next_level = Vec::new();
        for chunk in runs.chunks(MERGE_MAX_FANIN) {
            let out_path = scratch_dir.join(format!(".skimg2-dom-r-{}-{}.run", std::process::id(), *next_id));
            *next_id += 1;
            let mut readers: Vec<BufReader<File>> = Vec::with_capacity(chunk.len());
            let mut heap: BinaryHeap<Reverse<(DomainRec, usize)>> = BinaryHeap::new();
            for (i, p) in chunk.iter().enumerate() {
                let mut r = BufReader::with_capacity(MERGE_READER_CAP, File::open(p)?);
                if let Some(rec) = read_dom_rec(&mut r)? {
                    heap.push(Reverse((rec, i)));
                }
                readers.push(r);
            }
            let mut w = BufWriter::with_capacity(64 * 1024, create_private_file(&out_path)?);
            let mut pending: Option<DomainRec> = None;
            while let Some(Reverse((rec, idx))) = heap.pop() {
                if let Some(next) = read_dom_rec(&mut readers[idx])? {
                    heap.push(Reverse((next, idx)));
                }
                match &mut pending {
                    Some(p)
                        if p.key == rec.key
                            && (p.flags & DOMAIN_FLAG_EXACT) == (rec.flags & DOMAIN_FLAG_EXACT) =>
                    {
                        p.flags |= rec.flags;
                        if p.service_id == 0 {
                            p.service_id = rec.service_id;
                        }
                        p.set_vec_idx = set_pool.union(p.set_vec_idx, rec.set_vec_idx);
                    }
                    Some(p) => {
                        w.write_all(&(p.key.len() as u16).to_le_bytes())?;
                        w.write_all(&p.flags.to_le_bytes())?;
                        w.write_all(&p.service_id.to_le_bytes())?;
                        w.write_all(&p.set_vec_idx.to_le_bytes())?;
                        w.write_all(p.key.as_bytes())?;
                        *p = rec;
                    }
                    None => pending = Some(rec),
                }
            }
            if let Some(p) = pending {
                w.write_all(&(p.key.len() as u16).to_le_bytes())?;
                w.write_all(&p.flags.to_le_bytes())?;
                w.write_all(&p.service_id.to_le_bytes())?;
                w.write_all(&p.set_vec_idx.to_le_bytes())?;
                w.write_all(p.key.as_bytes())?;
            }
            w.flush()?;
            drop(readers);
            for p in chunk {
                let _ = fs::remove_file(p);
            }
            next_level.push(out_path);
        }
        runs = next_level;
    }
    Ok(runs)
}

fn merge_domain_runs_final(
    runs: &[PathBuf],
    rows_out: &Path,
    str_out: &Path,
    src_pool: &SetPool,
    dst_pool: &mut SetPool,
) -> io::Result<(usize, usize)> {
    let mut readers: Vec<BufReader<File>> = Vec::with_capacity(runs.len());
    let mut heap: BinaryHeap<Reverse<(DomainRec, usize)>> = BinaryHeap::new();
    for (i, p) in runs.iter().enumerate() {
        let mut r = BufReader::with_capacity(MERGE_READER_CAP, File::open(p)?);
        if let Some(rec) = read_dom_rec(&mut r)? {
            heap.push(Reverse((rec, i)));
        }
        readers.push(r);
    }
    let mut w_rows = BufWriter::with_capacity(64 * 1024, create_private_file(rows_out)?);
    let mut w_str = BufWriter::with_capacity(64 * 1024, create_private_file(str_out)?);
    let mut count = 0usize;
    let mut str_off = 0usize;
    let mut pending: Option<(String, u16, u32, Vec<u32>)> = None;

    while let Some(Reverse((rec, idx))) = heap.pop() {
        if let Some(next) = read_dom_rec(&mut readers[idx])? {
            heap.push(Reverse((next, idx)));
        }
        let rec_ids = src_pool.get(rec.set_vec_idx);
        match &mut pending {
            Some((pkey, pflags, psvc, psets))
                if *pkey == rec.key
                    && (*pflags & DOMAIN_FLAG_EXACT) == (rec.flags & DOMAIN_FLAG_EXACT) =>
            {
                *pflags |= rec.flags;
                if *psvc == 0 {
                    *psvc = rec.service_id;
                }
                psets.extend_from_slice(rec_ids);
            }
            Some((pkey, pflags, psvc, psets)) => {
                let sv_idx = dst_pool.intern(std::mem::take(psets));
                w_rows.write_all(&(str_off as u32).to_le_bytes())?;
                w_rows.write_all(&(pkey.len() as u16).to_le_bytes())?;
                w_rows.write_all(&pflags.to_le_bytes())?;
                w_rows.write_all(&sv_idx.to_le_bytes())?;
                w_rows.write_all(&psvc.to_le_bytes())?;
                w_str.write_all(pkey.as_bytes())?;
                str_off += pkey.len();
                count += 1;
                *pkey = rec.key;
                *pflags = rec.flags;
                *psvc = rec.service_id;
                *psets = rec_ids.to_vec();
            }
            None => pending = Some((rec.key, rec.flags, rec.service_id, rec_ids.to_vec())),
        }
    }
    if let Some((pkey, pflags, psvc, psets)) = pending {
        let sv_idx = dst_pool.intern(psets);
        w_rows.write_all(&(str_off as u32).to_le_bytes())?;
        w_rows.write_all(&(pkey.len() as u16).to_le_bytes())?;
        w_rows.write_all(&pflags.to_le_bytes())?;
        w_rows.write_all(&sv_idx.to_le_bytes())?;
        w_rows.write_all(&psvc.to_le_bytes())?;
        w_str.write_all(pkey.as_bytes())?;
        str_off += pkey.len();
        count += 1;
    }
    w_rows.flush()?;
    w_str.flush()?;
    Ok((count, str_off))
}

fn read_fixed_row<const S: usize>(r: &mut BufReader<File>) -> io::Result<Option<[u8; S]>> {
    let mut first = [0u8; 1];
    match r.read(&mut first)? {
        0 => return Ok(None),
        1 => {}
        _ => unreachable!(),
    }
    let mut buf = [0u8; S];
    buf[0] = first[0];
    r.read_exact(&mut buf[1..])?;
    Ok(Some(buf))
}

#[derive(Eq, PartialEq)]
struct IpMergeItem<const S: usize, const W: usize>([u8; S], usize);
impl<const S: usize, const W: usize> Ord for IpMergeItem<S, W> {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.0[W], &self.0[..W], self.1).cmp(&(other.0[W], &other.0[..W], other.1))
    }
}
impl<const S: usize, const W: usize> PartialOrd for IpMergeItem<S, W> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn reduce_fixed_ip_runs<const S: usize, const W: usize>(
    mut runs: Vec<PathBuf>,
    scratch_dir: &Path,
    next_id: &mut u32,
    set_pool: &mut SetPool,
) -> io::Result<Vec<PathBuf>> {
    while runs.len() > MERGE_MAX_FANIN {
        let mut next_level = Vec::new();
        for chunk in runs.chunks(MERGE_MAX_FANIN) {
            let out_path = scratch_dir.join(format!(".skimg2-ip-r-{}-{}.run", std::process::id(), *next_id));
            *next_id += 1;
            let mut readers: Vec<BufReader<File>> = Vec::with_capacity(chunk.len());
            let mut heap: BinaryHeap<Reverse<IpMergeItem<S, W>>> = BinaryHeap::new();
            for (i, p) in chunk.iter().enumerate() {
                let mut r = BufReader::with_capacity(MERGE_READER_CAP, File::open(p)?);
                if let Some(row) = read_fixed_row::<S>(&mut r)? {
                    heap.push(Reverse(IpMergeItem(row, i)));
                }
                readers.push(r);
            }
            let mut w = BufWriter::with_capacity(64 * 1024, create_private_file(&out_path)?);
            let mut pending: Option<[u8; S]> = None;
            while let Some(Reverse(IpMergeItem(row, idx))) = heap.pop() {
                if let Some(next) = read_fixed_row::<S>(&mut readers[idx])? {
                    heap.push(Reverse(IpMergeItem(next, idx)));
                }
                match &mut pending {
                    Some(p) if p[W] == row[W] && p[..W] == row[..W] => {
                        p[W + 1] |= row[W + 1];
                        if p[W + 2] == 0 && p[W + 3] == 0 {
                            p[W + 2] = row[W + 2];
                            p[W + 3] = row[W + 3];
                        }
                        let va = u32::from_le_bytes(p[W + 4..W + 8].try_into().unwrap());
                        let vb = u32::from_le_bytes(row[W + 4..W + 8].try_into().unwrap());
                        let merged = set_pool.union(va, vb);
                        p[W + 4..W + 8].copy_from_slice(&merged.to_le_bytes());
                    }
                    Some(p) => {
                        w.write_all(p)?;
                        *p = row;
                    }
                    None => pending = Some(row),
                }
            }
            if let Some(p) = pending {
                w.write_all(&p)?;
            }
            w.flush()?;
            drop(readers);
            for p in chunk {
                let _ = fs::remove_file(p);
            }
            next_level.push(out_path);
        }
        runs = next_level;
    }
    Ok(runs)
}

fn merge_fixed_ip_runs_final<const S: usize, const W: usize>(
    runs: &[PathBuf],
    out_path: &Path,
    src_pool: &SetPool,
    dst_pool: &mut SetPool,
) -> io::Result<usize> {
    let mut readers: Vec<BufReader<File>> = Vec::with_capacity(runs.len());
    let mut heap: BinaryHeap<Reverse<IpMergeItem<S, W>>> = BinaryHeap::new();
    for (i, p) in runs.iter().enumerate() {
        let mut r = BufReader::with_capacity(MERGE_READER_CAP, File::open(p)?);
        if let Some(row) = read_fixed_row::<S>(&mut r)? {
            heap.push(Reverse(IpMergeItem(row, i)));
        }
        readers.push(r);
    }
    let mut w = BufWriter::with_capacity(64 * 1024, create_private_file(out_path)?);
    let mut count = 0usize;
    let mut pending: Option<([u8; S], Vec<u32>)> = None;
    while let Some(Reverse(IpMergeItem(row, idx))) = heap.pop() {
        if let Some(next) = read_fixed_row::<S>(&mut readers[idx])? {
            heap.push(Reverse(IpMergeItem(next, idx)));
        }
        let va = u32::from_le_bytes(row[W + 4..W + 8].try_into().unwrap());
        let row_ids = src_pool.get(va);
        match &mut pending {
            Some((p, psets)) if p[W] == row[W] && p[..W] == row[..W] => {
                p[W + 1] |= row[W + 1];
                if p[W + 2] == 0 && p[W + 3] == 0 {
                    p[W + 2] = row[W + 2];
                    p[W + 3] = row[W + 3];
                }
                psets.extend_from_slice(row_ids);
            }
            Some((p, psets)) => {
                let sv_idx = dst_pool.intern(std::mem::take(psets));
                p[W + 4..W + 8].copy_from_slice(&sv_idx.to_le_bytes());
                w.write_all(p)?;
                count += 1;
                *p = row;
                *psets = row_ids.to_vec();
            }
            None => pending = Some((row, row_ids.to_vec())),
        }
    }
    if let Some((mut p, psets)) = pending {
        let sv_idx = dst_pool.intern(psets);
        p[W + 4..W + 8].copy_from_slice(&sv_idx.to_le_bytes());
        w.write_all(&p)?;
        count += 1;
    }
    w.flush()?;
    Ok(count)
}

// ============================================================================
// Verifier & Scalar Reference Oracle (borrowed &[u8], #![forbid(unsafe_code)])
// ============================================================================

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes(b[i..i + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tri {
    False,
    True,
    Unknown,
}

#[derive(Debug, Clone, Default)]
pub struct EvalPacket<'a> {
    pub subjects: Vec<SubjectKey>,
    pub family: u8,
    pub protocol: u8,
    pub direction: u8,
    pub network_ctx: u32,
    pub network_ctx_known: bool,
    pub ifindex: u32,
    pub ifindex_known: bool,
    pub src_port: u16,
    pub dst_port: u16,
    pub ports_available: bool,
    pub src_addr: [u8; 16],
    pub dst_addr: [u8; 16],
    pub ct_state: u8,
    pub ct_state_known: bool,
    pub flow_direction: u8,
    pub flow_direction_known: bool,
    pub protocol_set: u64,
    pub protocol_set_known: bool,
    pub sni_result: u8,
    pub domain: Option<&'a str>,
    pub position: u8, // POS_ALL / POS_PRE / POS_POST
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvalResult {
    pub matched: bool,
    pub deferred_to_post: bool,
    pub rule_id: u64,
    pub rule_idx: u32,
    pub winner_rank: u32,
    pub reason_id: u32,
    pub action: ActionSpec,
    pub shadow_count: u32,
    pub shadow_rule_id: u64,
    pub shadow_rule_idx: u32,
    pub shadow_winner_rank: u32,
    pub shadow_reason_id: u32,
    pub shadow_observe_tags: u32,
    pub shadow_declared_action: u8,
    pub service_id: u32,
    pub src_geo_or_tag: u16,
    pub dst_geo_or_tag: u16,
}

#[derive(Debug)]
pub struct Skimg2<'a> {
    pub generation: u64,
    pub revision: u64,
    pub flags: u32,
    pub default_action_idx: u32,
    pub default_visibility_mask: u32,
    secs: [&'a [u8]; MAX_SEC_V2 + 1],
    v4_starts: Vec<usize>,
    v6_starts: Vec<usize>,
}

fn validate_pred_bytes(bytes: &[u8]) -> Result<(), Error> {
    if bytes.is_empty() {
        return Ok(());
    }
    if bytes.len() > MAX_PRED_BYTES {
        return Err(Error::Oversized);
    }
    fn walk(b: &[u8], pos: &mut usize, depth: usize) -> Result<(), Error> {
        if depth > MAX_PRED_DEPTH || *pos >= b.len() {
            return Err(Error::Stride);
        }
        let op = b[*pos];
        *pos += 1;
        match op {
            0 | 18 => Ok(()),
            1 | 2 => {
                if *pos >= b.len() {
                    return Err(Error::Truncated);
                }
                let n = b[*pos] as usize;
                *pos += 1;
                if n == 0 || n > 16 {
                    return Err(Error::Stride);
                }
                for _ in 0..n {
                    walk(b, pos, depth + 1)?;
                }
                Ok(())
            }
            3 => walk(b, pos, depth + 1),
            4 => {
                if *pos >= b.len() || (b[*pos] != 4 && b[*pos] != 6) {
                    return Err(Error::Stride);
                }
                *pos += 1;
                Ok(())
            }
            5 => {
                if *pos >= b.len() {
                    return Err(Error::Truncated);
                }
                *pos += 1;
                Ok(())
            }
            6 => {
                if *pos >= b.len() || b[*pos] < 1 || b[*pos] > 3 {
                    return Err(Error::Stride);
                }
                *pos += 1;
                Ok(())
            }
            7 | 8 | 19 | 20 | 21 => {
                if *pos + 4 > b.len() {
                    return Err(Error::Truncated);
                }
                *pos += 4;
                Ok(())
            }
            9 | 10 => {
                if *pos + 5 > b.len() {
                    return Err(Error::Truncated);
                }
                let net: [u8; 4] = b[*pos..*pos + 4].try_into().unwrap();
                let pfx = b[*pos + 4];
                if mask_ip(net, pfx)? != net {
                    return Err(Error::Prefix);
                }
                *pos += 5;
                Ok(())
            }
            11 | 12 => {
                if *pos + 17 > b.len() {
                    return Err(Error::Truncated);
                }
                let net: [u8; 16] = b[*pos..*pos + 16].try_into().unwrap();
                let pfx = b[*pos + 16];
                if mask_ip(net, pfx)? != net {
                    return Err(Error::Prefix);
                }
                *pos += 17;
                Ok(())
            }
            13 | 14 => {
                if *pos + 4 > b.len() {
                    return Err(Error::Truncated);
                }
                let lo = u16_at(b, *pos);
                let hi = u16_at(b, *pos + 2);
                if lo > hi {
                    return Err(Error::Order);
                }
                *pos += 4;
                Ok(())
            }
            15 => {
                if *pos >= b.len() || b[*pos] < 1 || b[*pos] > 3 {
                    return Err(Error::Stride);
                }
                *pos += 1;
                Ok(())
            }
            16 => {
                if *pos >= b.len() || b[*pos] < 1 || b[*pos] > 2 {
                    return Err(Error::Stride);
                }
                *pos += 1;
                Ok(())
            }
            17 => {
                if *pos + 2 > b.len() {
                    return Err(Error::Truncated);
                }
                *pos += 2;
                Ok(())
            }
            _ => Err(Error::Kind),
        }
    }
    let mut pos = 0;
    walk(bytes, &mut pos, 0)?;
    if pos != bytes.len() {
        return Err(Error::Bounds);
    }
    Ok(())
}

pub fn verify_skimg2(bytes: &[u8]) -> Result<Skimg2<'_>, Error> {
    verify_skimg2_with_limit(bytes, DEFAULT_MAX_BYTES)
}

pub fn verify_skimg2_with_limit(bytes: &[u8], max_bytes: u64) -> Result<Skimg2<'_>, Error> {
    if bytes.len() < HEADER {
        return Err(Error::Truncated);
    }
    if (bytes.len() as u64) > max_bytes {
        return Err(Error::Oversized);
    }
    if &bytes[..8] != MAGIC_V2 {
        return Err(Error::Magic);
    }
    if u32_at(bytes, 8) != VERSION_V2 {
        return Err(Error::Version);
    }
    let size = u64_at(bytes, 32);
    if size > max_bytes || size < bytes.len() as u64 {
        return Err(Error::Oversized);
    }
    if size > bytes.len() as u64 {
        return Err(Error::Truncated);
    }
    if u32_at(bytes, 60) != 0 {
        return Err(Error::Reserved);
    }
    let mut hdr = [0u8; HEADER];
    hdr.copy_from_slice(&bytes[..HEADER]);
    hdr[44..48].fill(0);
    if crc32c(&hdr) != u32_at(bytes, 44) {
        return Err(Error::HeaderCrc);
    }
    if crc32c(&bytes[HEADER..]) != u32_at(bytes, 48) {
        return Err(Error::PayloadCrc);
    }

    let sec_count = u32_at(bytes, 40) as usize;
    if sec_count > MAX_SEC_V2 || HEADER + sec_count * DESC > bytes.len() {
        return Err(Error::Directory);
    }
    let dir_end = HEADER + sec_count * DESC;
    let mut secs: [&[u8]; MAX_SEC_V2 + 1] = [&[]; MAX_SEC_V2 + 1];
    let mut ranges: [Option<(u64, u64)>; MAX_SEC_V2 + 1] = [None; MAX_SEC_V2 + 1];
    for d in bytes[HEADER..dir_end].chunks_exact(DESC) {
        let kind = u32_at(d, 0) as usize;
        if !(1..=MAX_SEC_V2).contains(&kind) || ranges[kind].is_some() {
            return Err(Error::Kind);
        }
        let offset = u64_at(d, 8);
        let len = u64_at(d, 16);
        if offset < dir_end as u64 || offset > size || len > size - offset {
            return Err(Error::Bounds);
        }
        if offset % 8 != 0 {
            return Err(Error::Alignment);
        }
        let stop = offset + len;
        for &(a, b) in ranges.iter().flatten() {
            if len != 0 && a != b && offset < b && a < stop {
                return Err(Error::Overlap);
            }
        }
        ranges[kind] = Some((offset, stop));
        let n = u32_at(d, 24) as u64;
        let stride = u32_at(d, 28) as u64;
        if stride != STRIDES_V2[kind] as u64 || n.checked_mul(stride) != Some(len) {
            return Err(Error::Stride);
        }
        secs[kind] = &bytes[offset as usize..stop as usize];
    }

    let action_count = secs[SEC_ACTION].len() / STRIDES_V2[SEC_ACTION];
    let rule_count = secs[SEC_RULE].len() / STRIDES_V2[SEC_RULE];
    let ref_count = secs[SEC_RULE_REF].len() / STRIDES_V2[SEC_RULE_REF];
    let set_vec_count = secs[SEC_SET_VEC].len() / STRIDES_V2[SEC_SET_VEC];
    let set_id_count = secs[SEC_SET_IDS].len() / STRIDES_V2[SEC_SET_IDS];

    let default_action_idx = u32_at(bytes, 52);
    if default_action_idx != NO_DEFAULT_ACTION && (default_action_idx as usize) >= action_count {
        return Err(Error::Bounds);
    }

    // Validate ACTION
    for row in secs[SEC_ACTION].chunks_exact(STRIDES_V2[SEC_ACTION]) {
        if row[0] > ACCESS_REJECT || row[1] > 3 || u32_at(row, 20) != 0 {
            return Err(Error::Reserved);
        }
    }

    // Validate RULE + monotonic PRED_BYTES + monotonic RULE_NAMES
    let mut prev_rank: Option<u32> = None;
    let mut pred_cursor = 0usize;
    let mut name_cursor = 0usize;
    for row in secs[SEC_RULE].chunks_exact(STRIDES_V2[SEC_RULE]) {
        let rank = u32_at(row, 8);
        let action_idx = u32_at(row, 12) as usize;
        let pred_off = u32_at(row, 16) as usize;
        let pred_len = u16_at(row, 20) as usize;
        let pos = row[22];
        let mode = row[23];
        let name_len = u16_at(row, 30) as usize;
        let name_off = u32_at(row, 32) as usize;
        if u32_at(row, 36) != 0 {
            return Err(Error::Reserved);
        }
        if prev_rank.is_some_and(|p| p >= rank) {
            return Err(Error::Order);
        }
        prev_rank = Some(rank);
        if action_idx >= action_count || (pos != POS_PRE && pos != POS_POST) || (mode != MODE_ENFORCE && mode != MODE_SHADOW) {
            return Err(Error::Bounds);
        }
        if pred_off != pred_cursor || pred_len > secs[SEC_PRED_BYTES].len() - pred_cursor {
            return Err(Error::Order);
        }
        validate_pred_bytes(&secs[SEC_PRED_BYTES][pred_off..pred_off + pred_len])?;
        pred_cursor += pred_len;
        if name_off != name_cursor || name_len > secs[SEC_RULE_NAMES].len() - name_cursor {
            return Err(Error::Order);
        }
        name_cursor += name_len;
    }
    if pred_cursor != secs[SEC_PRED_BYTES].len() || name_cursor != secs[SEC_RULE_NAMES].len() {
        return Err(Error::Bounds);
    }

    // Validate BIND + monotonic RULE_REF
    let mut prev_sub: Option<(u32, u64)> = None;
    let mut ref_cursor = 0usize;
    for row in secs[SEC_BIND].chunks_exact(STRIDES_V2[SEC_BIND]) {
        let skind = u32_at(row, 0);
        if skind > SUBJECT_SUBNET {
            return Err(Error::Kind);
        }
        let sid = u64_at(row, 8);
        let first = u32_at(row, 16) as usize;
        let count = u32_at(row, 20) as usize;
        if prev_sub.is_some_and(|p| p >= (skind, sid)) {
            return Err(Error::Order);
        }
        prev_sub = Some((skind, sid));
        if first != ref_cursor || count > ref_count - ref_cursor {
            return Err(Error::Bounds);
        }
        let mut prev_ridx: Option<u32> = None;
        for i in first..first + count {
            let ridx = u32_at(secs[SEC_RULE_REF], i * 4);
            if (ridx as usize) >= rule_count {
                return Err(Error::Bounds);
            }
            if prev_ridx.is_some_and(|p| p >= ridx) {
                return Err(Error::Order);
            }
            prev_ridx = Some(ridx);
        }
        ref_cursor += count;
    }
    if ref_cursor != ref_count {
        return Err(Error::Bounds);
    }

    // Validate SET_VEC + monotonic SET_IDS
    let mut set_cursor = 0usize;
    for row in secs[SEC_SET_VEC].chunks_exact(STRIDES_V2[SEC_SET_VEC]) {
        let first = u32_at(row, 0) as usize;
        let count = u32_at(row, 4) as usize;
        if first != set_cursor || count == 0 || count > MAX_ACCUM_SETS || count > set_id_count - set_cursor {
            return Err(Error::Order);
        }
        let mut prev_id: Option<u32> = None;
        for i in first..first + count {
            let id = u32_at(secs[SEC_SET_IDS], i * 4);
            if prev_id.is_some_and(|p| p >= id) {
                return Err(Error::Order);
            }
            prev_id = Some(id);
        }
        set_cursor += count;
    }
    if set_cursor != set_id_count {
        return Err(Error::Bounds);
    }

    // Validate DOMAIN + monotonic STRINGS (ordered by (key, flags & DOMAIN_FLAG_EXACT))
    let mut str_cursor = 0usize;
    let mut prev_dom: Option<(&[u8], u16)> = None;
    for row in secs[SEC_DOMAIN].chunks_exact(STRIDES_V2[SEC_DOMAIN]) {
        let off = u32_at(row, 0) as usize;
        let len = u16_at(row, 4) as usize;
        let flags = u16_at(row, 6);
        let vec_idx = u32_at(row, 8);
        if (flags & !DOMAIN_FLAG_EXACT) != 0 {
            return Err(Error::Reserved);
        }
        if off != str_cursor || len == 0 || len > secs[SEC_STRINGS].len() - str_cursor {
            return Err(Error::Domain);
        }
        let key = &secs[SEC_STRINGS][off..off + len];
        if !valid_domain_v2(key) {
            return Err(Error::Domain);
        }
        let cur_exact = flags & DOMAIN_FLAG_EXACT;
        if prev_dom.is_some_and(|(p, pe)| (p, pe) >= (key, cur_exact)) {
            return Err(Error::Order);
        }
        if vec_idx != NO_SET_VEC && (vec_idx as usize) >= set_vec_count {
            return Err(Error::Bounds);
        }
        prev_dom = Some((key, cur_exact));
        str_cursor += len;
    }
    if str_cursor != secs[SEC_STRINGS].len() {
        return Err(Error::Bounds);
    }

    // Validate IP4 & IP6 + build prefix group starts
    let v4_starts = validate_ip_sec::<4, 12>(secs[SEC_IP4], set_vec_count)?;
    let v6_starts = validate_ip_sec::<16, 24>(secs[SEC_IP6], set_vec_count)?;

    // Validate SCOPE + referential integrity from ACTION.scope_id
    let scope_count = secs[SEC_SCOPE].len() / STRIDES_V2[SEC_SCOPE];
    if scope_count > MAX_SCOPES {
        return Err(Error::Oversized);
    }
    let mut scope_ids = Vec::with_capacity(scope_count);
    let mut prev_scope: Option<u32> = None;
    for row in secs[SEC_SCOPE].chunks_exact(STRIDES_V2[SEC_SCOPE]) {
        if row[5..8] != [0; 3] {
            return Err(Error::Reserved);
        }
        let scope = ResourceScope {
            scope_id: u32_at(row, 0),
            mode: row[4],
            rate_bps: u64_at(row, 8),
            burst_bytes: u64_at(row, 16),
            quota_bytes: u64_at(row, 24),
            max_conns: u32_at(row, 32),
            flags: u32_at(row, 36),
        };
        validate_scope_spec(&scope)?;
        if prev_scope.is_some_and(|p| p >= scope.scope_id) {
            return Err(Error::Order);
        }
        prev_scope = Some(scope.scope_id);
        scope_ids.push(scope.scope_id);
    }
    for row in secs[SEC_ACTION].chunks_exact(STRIDES_V2[SEC_ACTION]) {
        let sid = u32_at(row, 8);
        if sid != 0 && scope_ids.binary_search(&sid).is_err() {
            return Err(Error::Bounds);
        }
    }

    Ok(Skimg2 {
        generation: u64_at(bytes, 16),
        revision: u64_at(bytes, 24),
        flags: u32_at(bytes, 12),
        default_action_idx,
        default_visibility_mask: u32_at(bytes, 56),
        secs,
        v4_starts,
        v6_starts,
    })
}

fn validate_ip_sec<const W: usize, const S: usize>(
    sec: &[u8],
    set_vec_count: usize,
) -> Result<Vec<usize>, Error> {
    let mut starts = Vec::new();
    let mut prev: Option<(u8, &[u8])> = None;
    for (idx, row) in sec.chunks_exact(S).enumerate() {
        let pfx = row[W];
        let mut net = [0u8; W];
        net.copy_from_slice(&row[..W]);
        if mask_ip(net, pfx)? != net {
            return Err(Error::Prefix);
        }
        let vec_idx = u32_at(row, W + 4);
        if vec_idx != NO_SET_VEC && (vec_idx as usize) >= set_vec_count {
            return Err(Error::Bounds);
        }
        if let Some((pp, pn)) = prev {
            if (pp, pn) >= (pfx, &row[..W]) {
                return Err(Error::Order);
            }
            if pp != pfx {
                starts.push(idx);
            }
        } else {
            starts.push(idx);
        }
        prev = Some((pfx, &row[..W]));
    }
    Ok(starts)
}

fn push_set_unique(dst: &mut Vec<u32>, overflow: &mut bool, id: u32) {
    if let Err(pos) = dst.binary_search(&id) {
        if dst.len() < MAX_ACCUM_SETS {
            dst.insert(pos, id);
        } else {
            *overflow = true;
        }
    }
}

impl Skimg2<'_> {
    pub fn rule_count(&self) -> usize {
        self.secs[SEC_RULE].len() / STRIDES_V2[SEC_RULE]
    }
    pub fn bind_count(&self) -> usize {
        self.secs[SEC_BIND].len() / STRIDES_V2[SEC_BIND]
    }
    pub fn domain_count(&self) -> usize {
        self.secs[SEC_DOMAIN].len() / STRIDES_V2[SEC_DOMAIN]
    }
    pub fn ip4_count(&self) -> usize {
        self.secs[SEC_IP4].len() / STRIDES_V2[SEC_IP4]
    }
    pub fn ip6_count(&self) -> usize {
        self.secs[SEC_IP6].len() / STRIDES_V2[SEC_IP6]
    }

    fn action_at(&self, idx: u32) -> ActionSpec {
        let off = idx as usize * STRIDES_V2[SEC_ACTION];
        let r = &self.secs[SEC_ACTION][off..off + STRIDES_V2[SEC_ACTION]];
        ActionSpec {
            access: r[0],
            inspect_tier: r[1],
            flags: u16_at(r, 2),
            observe_tags: u32_at(r, 4),
            scope_id: u32_at(r, 8),
            route_or_reject: u32_at(r, 12),
            visibility_mask: u32_at(r, 16),
        }
    }

    fn append_set_vec(&self, vec_idx: u32, dst: &mut Vec<u32>, overflow: &mut bool) {
        if vec_idx == NO_SET_VEC {
            return;
        }
        let off = vec_idx as usize * 8;
        let first = u32_at(self.secs[SEC_SET_VEC], off) as usize;
        let count = u32_at(self.secs[SEC_SET_VEC], off + 4) as usize;
        for i in first..first + count {
            push_set_unique(dst, overflow, u32_at(self.secs[SEC_SET_IDS], i * 4));
        }
    }

    pub fn collect_domain_sets(&self, name: &str) -> (Vec<u32>, u32) {
        let (sets, service_id, _) = self.collect_domain_sets_checked(name);
        (sets, service_id)
    }

    fn collect_domain_sets_checked(&self, name: &str) -> (Vec<u32>, u32, bool) {
        let mut sets = Vec::new();
        let mut overflow = false;
        let mut service_id = 0u32;
        let Ok(key) = domain_key_v2(name) else {
            return (sets, 0, false);
        };
        let full_len = key.len();
        let mut suffix = key.as_bytes();
        let dom = self.secs[SEC_DOMAIN];
        let strs = self.secs[SEC_STRINGS];
        let n_rows = dom.len() / 16;
        loop {
            let mut lo = 0usize;
            let mut hi = n_rows;
            while lo < hi {
                let mid = (lo + hi) / 2;
                let r = &dom[mid * 16..(mid + 1) * 16];
                let off = u32_at(r, 0) as usize;
                let len = u16_at(r, 4) as usize;
                match strs[off..off + len].cmp(suffix) {
                    Ordering::Less => lo = mid + 1,
                    Ordering::Greater => hi = mid,
                    Ordering::Equal => {
                        let mut start = mid;
                        if start > 0 {
                            let pr = &dom[(start - 1) * 16..start * 16];
                            let poff = u32_at(pr, 0) as usize;
                            let plen = u16_at(pr, 4) as usize;
                            if &strs[poff..poff + plen] == suffix {
                                start -= 1;
                            }
                        }
                        for j in start..(start + 2).min(n_rows) {
                            let jr = &dom[j * 16..(j + 1) * 16];
                            if j != mid {
                                let joff = u32_at(jr, 0) as usize;
                                let jlen = u16_at(jr, 4) as usize;
                                if &strs[joff..joff + jlen] != suffix {
                                    break;
                                }
                            }
                            let flags = u16_at(jr, 6);
                            if (flags & DOMAIN_FLAG_EXACT) == 0 || suffix.len() == full_len {
                                self.append_set_vec(u32_at(jr, 8), &mut sets, &mut overflow);
                                if service_id == 0 {
                                    service_id = u32_at(jr, 12);
                                }
                            }
                        }
                        break;
                    }
                }
            }
            match suffix.iter().rposition(|&b| b == b'.') {
                Some(dot) => suffix = &suffix[..dot],
                None => break,
            }
        }
        (sets, service_id, overflow)
    }

    pub fn collect_ip4_sets(&self, addr: [u8; 4]) -> (Vec<u32>, u16) {
        let (sets, geo, _) = self.collect_ip_sets::<4, 12>(self.secs[SEC_IP4], &self.v4_starts, addr);
        (sets, geo)
    }

    pub fn collect_ip6_sets(&self, addr: [u8; 16]) -> (Vec<u32>, u16) {
        let (sets, geo, _) = self.collect_ip_sets::<16, 24>(self.secs[SEC_IP6], &self.v6_starts, addr);
        (sets, geo)
    }

    fn collect_ip_sets<const W: usize, const S: usize>(
        &self,
        sec: &[u8],
        starts: &[usize],
        addr: [u8; W],
    ) -> (Vec<u32>, u16, bool) {
        let mut sets = Vec::new();
        let mut overflow = false;
        let mut geo = 0u16;
        let mut end = sec.len() / S;
        for &start in starts.iter().rev() {
            let mut lo = start;
            let mut hi = end;
            end = start;
            let pfx = sec[lo * S + W];
            let masked = mask_ip(addr, pfx).unwrap();
            while lo < hi {
                let mid = (lo + hi) / 2;
                let row = &sec[mid * S..(mid + 1) * S];
                match row[..W].cmp(&masked[..]) {
                    Ordering::Less => lo = mid + 1,
                    Ordering::Greater => hi = mid,
                    Ordering::Equal => {
                        self.append_set_vec(u32_at(row, W + 4), &mut sets, &mut overflow);
                        if geo == 0 {
                            geo = u16_at(row, W + 2);
                        }
                        break;
                    }
                }
            }
        }
        (sets, geo, overflow)
    }

    fn find_bind(&self, sub: SubjectKey) -> Option<(usize, usize)> {
        let sec = self.secs[SEC_BIND];
        let mut lo = 0usize;
        let mut hi = sec.len() / 24;
        while lo < hi {
            let mid = (lo + hi) / 2;
            let row = &sec[mid * 24..(mid + 1) * 24];
            let k = (u32_at(row, 0), u64_at(row, 8));
            match k.cmp(&(sub.kind, sub.id)) {
                Ordering::Less => lo = mid + 1,
                Ordering::Greater => hi = mid,
                Ordering::Equal => {
                    let first = u32_at(row, 16) as usize;
                    let count = u32_at(row, 20) as usize;
                    return Some((first, first + count));
                }
            }
        }
        None
    }

    fn eval_pred(
        &self,
        bytes: &[u8],
        pkt: &EvalPacket<'_>,
        dom_sets: (&[u32], bool),
        src_sets: (&[u32], bool),
        dst_sets: (&[u32], bool),
    ) -> Tri {
        if bytes.is_empty() {
            return Tri::True;
        }
        fn step(
            b: &[u8],
            pos: &mut usize,
            pkt: &EvalPacket<'_>,
            dom_sets: (&[u32], bool),
            src_sets: (&[u32], bool),
            dst_sets: (&[u32], bool),
        ) -> Tri {
            let op = b[*pos];
            *pos += 1;
            match op {
                0 => Tri::True,
                1 => {
                    let n = b[*pos] as usize;
                    *pos += 1;
                    let mut acc = Tri::True;
                    for _ in 0..n {
                        let v = step(b, pos, pkt, dom_sets, src_sets, dst_sets);
                        acc = match (acc, v) {
                            (Tri::False, _) | (_, Tri::False) => Tri::False,
                            (Tri::True, Tri::True) => Tri::True,
                            _ => Tri::Unknown,
                        };
                    }
                    acc
                }
                2 => {
                    let n = b[*pos] as usize;
                    *pos += 1;
                    let mut acc = Tri::False;
                    for _ in 0..n {
                        let v = step(b, pos, pkt, dom_sets, src_sets, dst_sets);
                        acc = match (acc, v) {
                            (Tri::True, _) | (_, Tri::True) => Tri::True,
                            (Tri::False, Tri::False) => Tri::False,
                            _ => Tri::Unknown,
                        };
                    }
                    acc
                }
                3 => match step(b, pos, pkt, dom_sets, src_sets, dst_sets) {
                    Tri::True => Tri::False,
                    Tri::False => Tri::True,
                    Tri::Unknown => Tri::Unknown,
                },
                4 => {
                    let f = b[*pos];
                    *pos += 1;
                    if pkt.family == 0 { Tri::Unknown } else if pkt.family == f { Tri::True } else { Tri::False }
                }
                5 => {
                    let p = b[*pos];
                    *pos += 1;
                    if pkt.protocol == 0 { Tri::Unknown } else if pkt.protocol == p { Tri::True } else { Tri::False }
                }
                6 => {
                    let d = b[*pos];
                    *pos += 1;
                    if pkt.direction == 0 { Tri::Unknown } else if pkt.direction == d { Tri::True } else { Tri::False }
                }
                7 => {
                    let v = u32_at(b, *pos);
                    *pos += 4;
                    if !pkt.network_ctx_known { Tri::Unknown } else if pkt.network_ctx == v { Tri::True } else { Tri::False }
                }
                8 => {
                    let v = u32_at(b, *pos);
                    *pos += 4;
                    if !pkt.ifindex_known { Tri::Unknown } else if pkt.ifindex == v { Tri::True } else { Tri::False }
                }
                9 => {
                    let net: [u8; 4] = b[*pos..*pos + 4].try_into().unwrap();
                    let pfx = b[*pos + 4];
                    *pos += 5;
                    if pkt.family == 0 {
                        Tri::Unknown
                    } else if pkt.family != 4 {
                        Tri::False
                    } else if mask_ip(pkt.src_addr[..4].try_into().unwrap(), pfx).unwrap() == net {
                        Tri::True
                    } else {
                        Tri::False
                    }
                }
                10 => {
                    let net: [u8; 4] = b[*pos..*pos + 4].try_into().unwrap();
                    let pfx = b[*pos + 4];
                    *pos += 5;
                    if pkt.family == 0 {
                        Tri::Unknown
                    } else if pkt.family != 4 {
                        Tri::False
                    } else if mask_ip(pkt.dst_addr[..4].try_into().unwrap(), pfx).unwrap() == net {
                        Tri::True
                    } else {
                        Tri::False
                    }
                }
                11 => {
                    let net: [u8; 16] = b[*pos..*pos + 16].try_into().unwrap();
                    let pfx = b[*pos + 16];
                    *pos += 17;
                    if pkt.family == 0 {
                        Tri::Unknown
                    } else if pkt.family != 6 {
                        Tri::False
                    } else if mask_ip(pkt.src_addr, pfx).unwrap() == net {
                        Tri::True
                    } else {
                        Tri::False
                    }
                }
                12 => {
                    let net: [u8; 16] = b[*pos..*pos + 16].try_into().unwrap();
                    let pfx = b[*pos + 16];
                    *pos += 17;
                    if pkt.family == 0 {
                        Tri::Unknown
                    } else if pkt.family != 6 {
                        Tri::False
                    } else if mask_ip(pkt.dst_addr, pfx).unwrap() == net {
                        Tri::True
                    } else {
                        Tri::False
                    }
                }
                13 => {
                    let lo = u16_at(b, *pos);
                    let hi = u16_at(b, *pos + 2);
                    *pos += 4;
                    if !pkt.ports_available { Tri::Unknown } else if pkt.src_port >= lo && pkt.src_port <= hi { Tri::True } else { Tri::False }
                }
                14 => {
                    let lo = u16_at(b, *pos);
                    let hi = u16_at(b, *pos + 2);
                    *pos += 4;
                    if !pkt.ports_available { Tri::Unknown } else if pkt.dst_port >= lo && pkt.dst_port <= hi { Tri::True } else { Tri::False }
                }
                15 => {
                    let s = b[*pos];
                    *pos += 1;
                    if !pkt.ct_state_known { Tri::Unknown } else if pkt.ct_state == s { Tri::True } else { Tri::False }
                }
                16 => {
                    let d = b[*pos];
                    *pos += 1;
                    if !pkt.flow_direction_known { Tri::Unknown } else if pkt.flow_direction == d { Tri::True } else { Tri::False }
                }
                17 => {
                    let id = u16_at(b, *pos);
                    *pos += 2;
                    if !pkt.protocol_set_known {
                        Tri::Unknown
                    } else if id < 64 && ((pkt.protocol_set >> id) & 1) != 0 {
                        Tri::True
                    } else {
                        Tri::False
                    }
                }
                18 => {
                    if pkt.sni_result == 0 {
                        Tri::Unknown
                    } else if pkt.sni_result == 2 {
                        Tri::True
                    } else {
                        Tri::False
                    }
                }
                19 => {
                    let id = u32_at(b, *pos);
                    *pos += 4;
                    if pkt.domain.is_none() {
                        Tri::Unknown
                    } else if dom_sets.0.binary_search(&id).is_ok() {
                        Tri::True
                    } else if dom_sets.1 {
                        Tri::Unknown
                    } else {
                        Tri::False
                    }
                }
                20 => {
                    let id = u32_at(b, *pos);
                    *pos += 4;
                    if pkt.family != 4 && pkt.family != 6 {
                        Tri::Unknown
                    } else if src_sets.0.binary_search(&id).is_ok() {
                        Tri::True
                    } else if src_sets.1 {
                        Tri::Unknown
                    } else {
                        Tri::False
                    }
                }
                21 => {
                    let id = u32_at(b, *pos);
                    *pos += 4;
                    if pkt.family != 4 && pkt.family != 6 {
                        Tri::Unknown
                    } else if dst_sets.0.binary_search(&id).is_ok() {
                        Tri::True
                    } else if dst_sets.1 {
                        Tri::Unknown
                    } else {
                        Tri::False
                    }
                }
                _ => Tri::False,
            }
        }
        let mut pos = 0;
        step(bytes, &mut pos, pkt, dom_sets, src_sets, dst_sets)
    }

    /// Reference scalar evaluator: multi-subject k-way merge in global winner_rank order.
    pub fn eval(&self, pkt: &EvalPacket<'_>) -> EvalResult {
        let (dom_sets, service_id, dom_ov) = match pkt.domain {
            Some(d) => self.collect_domain_sets_checked(d),
            None => (Vec::new(), 0, false),
        };
        let (src_sets, src_geo, src_ov) = match pkt.family {
            4 => self.collect_ip_sets::<4, 12>(
                self.secs[SEC_IP4],
                &self.v4_starts,
                pkt.src_addr[..4].try_into().unwrap(),
            ),
            6 => self.collect_ip_sets::<16, 24>(self.secs[SEC_IP6], &self.v6_starts, pkt.src_addr),
            _ => (Vec::new(), 0, false),
        };
        let (dst_sets, dst_geo, dst_ov) = match pkt.family {
            4 => self.collect_ip_sets::<4, 12>(
                self.secs[SEC_IP4],
                &self.v4_starts,
                pkt.dst_addr[..4].try_into().unwrap(),
            ),
            6 => self.collect_ip_sets::<16, 24>(self.secs[SEC_IP6], &self.v6_starts, pkt.dst_addr),
            _ => (Vec::new(), 0, false),
        };

        let mut cursors: Vec<(usize, usize)> = Vec::new();
        for &sub in pkt.subjects.iter().take(MAX_SUBJECTS) {
            if let Some(range) = self.find_bind(sub) {
                if range.0 < range.1 {
                    cursors.push(range);
                }
            }
        }

        let refs = self.secs[SEC_RULE_REF];
        let rules = self.secs[SEC_RULE];
        let preds = self.secs[SEC_PRED_BYTES];

        let mut shadow_count = 0u32;
        let mut shadow_rule_id = 0u64;
        let mut shadow_rule_idx = 0u32;
        let mut shadow_winner_rank = 0u32;
        let mut shadow_reason_id = 0u32;
        let mut shadow_observe_tags = 0u32;
        let mut shadow_declared_action = 0u8;
        let mut saw_higher_post = false;

        loop {
            let mut min_ridx = u32::MAX;
            for &(cur, end) in &cursors {
                if cur < end {
                    let ridx = u32_at(refs, cur * 4);
                    if ridx < min_ridx {
                        min_ridx = ridx;
                    }
                }
            }
            if min_ridx == u32::MAX {
                break;
            }
            for (cur, end) in &mut cursors {
                if *cur < *end && u32_at(refs, *cur * 4) == min_ridx {
                    *cur += 1;
                }
            }

            let row = &rules[min_ridx as usize * 40..(min_ridx as usize + 1) * 40];
            let rule_pos = row[22];
            let mode = row[23];
            if pkt.position == POS_PRE && rule_pos == POS_POST {
                if mode == MODE_ENFORCE {
                    saw_higher_post = true;
                }
                continue;
            }
            if pkt.position == POS_POST && rule_pos == POS_PRE {
                continue;
            }

            let pred_off = u32_at(row, 16) as usize;
            let pred_len = u16_at(row, 20) as usize;
            let tri = self.eval_pred(
                &preds[pred_off..pred_off + pred_len],
                pkt,
                (&dom_sets, dom_ov),
                (&src_sets, src_ov),
                (&dst_sets, dst_ov),
            );
            if tri == Tri::Unknown {
                if pkt.position == POS_PRE && mode == MODE_ENFORCE {
                    saw_higher_post = true;
                }
                continue;
            }
            if tri != Tri::True {
                continue;
            }

            let rule_id = u64_at(row, 0);
            let winner_rank = u32_at(row, 8);
            let action_idx = u32_at(row, 12);
            let reason_id = u32_at(row, 24);
            let action = self.action_at(action_idx);

            if mode == MODE_SHADOW {
                if shadow_count == 0 {
                    shadow_rule_id = rule_id;
                    shadow_rule_idx = min_ridx;
                    shadow_winner_rank = winner_rank;
                    shadow_reason_id = reason_id;
                    shadow_observe_tags = action.observe_tags;
                    shadow_declared_action = action.access;
                }
                shadow_count = shadow_count.saturating_add(1);
                continue;
            }

            // ENFORCE winner! If we're in PRE and saw a higher-rank POST rule, defer to POST!
            if pkt.position == POS_PRE && saw_higher_post {
                return EvalResult {
                    matched: false,
                    deferred_to_post: true,
                    rule_id: 0,
                    rule_idx: 0,
                    winner_rank: 0,
                    reason_id: 0,
                    action: self.default_action(),
                    shadow_count,
                    shadow_rule_id,
                    shadow_rule_idx,
                    shadow_winner_rank,
                    shadow_reason_id,
                    shadow_observe_tags,
                    shadow_declared_action,
                    service_id,
                    src_geo_or_tag: src_geo,
                    dst_geo_or_tag: dst_geo,
                };
            }

            return EvalResult {
                matched: true,
                deferred_to_post: false,
                rule_id,
                rule_idx: min_ridx,
                winner_rank,
                reason_id,
                action,
                shadow_count,
                shadow_rule_id,
                shadow_rule_idx,
                shadow_winner_rank,
                shadow_reason_id,
                shadow_observe_tags,
                shadow_declared_action,
                service_id,
                src_geo_or_tag: src_geo,
                dst_geo_or_tag: dst_geo,
            };
        }

        EvalResult {
            matched: false,
            deferred_to_post: pkt.position == POS_PRE && saw_higher_post,
            rule_id: 0,
            rule_idx: 0,
            winner_rank: 0,
            reason_id: 0,
            action: self.default_action(),
            shadow_count,
            shadow_rule_id,
            shadow_rule_idx,
            shadow_winner_rank,
            shadow_reason_id,
            shadow_observe_tags,
            shadow_declared_action,
            service_id,
            src_geo_or_tag: src_geo,
            dst_geo_or_tag: dst_geo,
        }
    }

    fn default_action(&self) -> ActionSpec {
        if self.default_action_idx != NO_DEFAULT_ACTION {
            let mut a = self.action_at(self.default_action_idx);
            a.visibility_mask |= self.default_visibility_mask;
            a
        } else {
            ActionSpec {
                access: ACCESS_ALLOW,
                visibility_mask: self.default_visibility_mask,
                ..ActionSpec::default()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v2_roundtrip_multi_subject_shadow_and_sets() {
        let mut b = Skimg2Builder::new(7, 1);
        b.default_visibility_mask = 0x1f;
        let a_allow = b.add_action(ActionSpec { access: ACCESS_ALLOW, observe_tags: 0x01, ..Default::default() }).unwrap();
        let a_drop = b.add_action(ActionSpec { access: ACCESS_DROP, observe_tags: 0x02, ..Default::default() }).unwrap();
        let a_shadow = b.add_action(ActionSpec { access: ACCESS_DROP, observe_tags: 0xaa, ..Default::default() }).unwrap();
        b.default_action_idx = a_allow;

        // Shadow rule at rank 1 (global ANY)
        b.add_rule(RuleSpec {
            rule_id: 100,
            winner_rank: 1,
            action_idx: a_shadow,
            position: POS_PRE,
            mode: MODE_SHADOW,
            reason_id: 10,
            flags: 0,
            name: "shadow-tcp".into(),
            subjects: vec![SubjectKey { kind: SUBJECT_ANY, id: 0 }],
            pred: Some(Pred::Protocol(6)),
        }).unwrap();

        // Enforce DROP at rank 2 (UID 1000 + dst_ip_set 42 + domain_set 7)
        b.add_rule(RuleSpec {
            rule_id: 200,
            winner_rank: 2,
            action_idx: a_drop,
            position: POS_POST,
            mode: MODE_ENFORCE,
            reason_id: 20,
            flags: 0,
            name: "drop-bad-domain-ip".into(),
            subjects: vec![
                SubjectKey { kind: SUBJECT_UID, id: 1000 },
                SubjectKey { kind: SUBJECT_GROUP, id: 5 },
            ],
            pred: Some(Pred::And(vec![
                Pred::DstIpSet(42),
                Pred::DomainSet(7),
            ])),
        }).unwrap();

        // Multi-membership domains + DNS underscore QName
        b.add_domain("example.com", DomainEntrySpec { flags: 0, service_id: 10, set_ids: vec![7] }).unwrap();
        b.add_domain("sub.example.com", DomainEntrySpec { flags: 0, service_id: 20, set_ids: vec![8] }).unwrap();
        b.add_domain("_dns.resolver.arpa", DomainEntrySpec { flags: DOMAIN_FLAG_EXACT, service_id: 53, set_ids: vec![9] }).unwrap();

        // Multi-membership IPv4 prefixes (/16 and /24 both accumulate)
        b.add_ipv4(Ipv4Addr::new(10, 252, 0, 0), 16, IpEntrySpec { flags: 0, geo_or_tag: 1, set_ids: vec![41] }).unwrap();
        b.add_ipv4(Ipv4Addr::new(10, 252, 0, 128), 25, IpEntrySpec { flags: 0, geo_or_tag: 2, set_ids: vec![42] }).unwrap();

        let bytes = b.build().unwrap();
        let img = verify_skimg2(&bytes).unwrap();

        // Check underscore exact domain
        let (ds, svc) = img.collect_domain_sets("_dns.resolver.arpa.");
        assert_eq!(ds, vec![9]);
        assert_eq!(svc, 53);
        let (ds2, _) = img.collect_domain_sets("x._dns.resolver.arpa");
        assert!(ds2.is_empty());

        // Check multi-membership domain suffix + IP prefix
        let mut pkt = EvalPacket {
            subjects: vec![
                SubjectKey { kind: SUBJECT_ANY, id: 0 },
                SubjectKey { kind: SUBJECT_UID, id: 1000 },
                SubjectKey { kind: SUBJECT_GROUP, id: 5 },
            ],
            family: 4,
            protocol: 6,
            direction: 3,
            dst_addr: [10, 252, 0, 137, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            domain: Some("a.sub.example.com"),
            position: POS_ALL,
            ..Default::default()
        };
        let res = img.eval(&pkt);
        assert!(res.matched);
        assert_eq!(res.rule_id, 200);
        assert_eq!(res.action.access, ACCESS_DROP);
        assert_eq!(res.shadow_count, 1);
        assert_eq!(res.shadow_rule_id, 100);
        assert_eq!(res.shadow_observe_tags, 0xaa);
        assert_eq!(res.service_id, 20);
        assert_eq!(res.dst_geo_or_tag, 2);

        // Without domain, DomainSet(7) is UNKNOWN -> rule 200 does not match -> falls to default ALLOW
        pkt.domain = None;
        let res2 = img.eval(&pkt);
        assert!(!res2.matched);
        assert_eq!(res2.action.access, ACCESS_ALLOW);
        assert_eq!(res2.action.visibility_mask, 0x1f);
        assert_eq!(res2.shadow_count, 1);
    }

    #[test]
    fn v2_external_compiler_matches_in_memory_bit_for_bit() {
        let dir = std::env::temp_dir().join(format!("skimg2-ext-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut mem = Skimg2Builder::new(11, 2);
        let mut ext = Skimg2ExternalCompiler::new(&dir, 11, 2, 64 * 1024).unwrap();
        let act = ActionSpec { access: ACCESS_DROP, inspect_tier: 1, observe_tags: 7, ..Default::default() };
        let a_m = mem.add_action(act).unwrap();
        let a_e = ext.add_action(act).unwrap();
        assert_eq!(a_m, a_e);

        for i in (0..500u32).rev() {
            let d = format!("host{}.sub{}.example.com", i, i % 17);
            let spec = DomainEntrySpec { flags: 0, service_id: i, set_ids: vec![i % 31 + 1] };
            mem.add_domain(&d, spec.clone()).unwrap();
            ext.add_domain(&d, spec).unwrap();
            let ip = Ipv4Addr::new(10, (i >> 8) as u8, (i & 0xff) as u8, 0);
            let ispec = IpEntrySpec { flags: 0, geo_or_tag: (i % 100) as u16, set_ids: vec![i % 19 + 1] };
            mem.add_ipv4(ip, 24, ispec.clone()).unwrap();
            ext.add_ipv4(ip, 24, ispec).unwrap();
        }
        let rule = RuleSpec {
            rule_id: 99,
            winner_rank: 1,
            action_idx: 0,
            position: POS_PRE,
            mode: MODE_ENFORCE,
            reason_id: 1,
            flags: 0,
            name: "r1".into(),
            subjects: vec![SubjectKey { kind: SUBJECT_ANY, id: 0 }],
            pred: Some(Pred::DstIpSet(1)),
        };
        mem.add_rule(rule.clone()).unwrap();
        ext.add_rule(rule).unwrap();

        let out_path = dir.join("out.skimg2");
        ext.finish_to_path(&out_path).unwrap();
        let ext_bytes = fs::read(&out_path).unwrap();
        let mem_bytes = mem.build().unwrap();
        let img_ext = verify_skimg2(&ext_bytes).unwrap();
        let img_mem = verify_skimg2(&mem_bytes).unwrap();
        assert_eq!(img_ext.domain_count(), img_mem.domain_count());
        assert_eq!(img_ext.ip4_count(), img_mem.ip4_count());
        assert_eq!(img_ext.rule_count(), img_mem.rule_count());
        for i in 0..500u32 {
            let d = format!("host{}.sub{}.example.com", i, i % 17);
            assert_eq!(img_ext.collect_domain_sets(&d), img_mem.collect_domain_sets(&d));
            let ip = [10, (i >> 8) as u8, (i & 0xff) as u8, 42];
            assert_eq!(img_ext.collect_ip4_sets(ip), img_mem.collect_ip4_sets(ip));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v2_kleene_three_valued_and_pre_post_deferral() {
        let mut b = Skimg2Builder::new(2, 1);
        let a_allow = b.add_action(ActionSpec { access: ACCESS_ALLOW, ..Default::default() }).unwrap();
        let a_drop = b.add_action(ActionSpec { access: ACCESS_DROP, ..Default::default() }).unwrap();

        // Rank 1: POST rule matching domain set 10 -> DROP
        b.add_rule(RuleSpec {
            rule_id: 1,
            winner_rank: 1,
            action_idx: a_drop,
            position: POS_POST,
            mode: MODE_ENFORCE,
            reason_id: 1,
            flags: 0,
            name: "post-high".into(),
            subjects: vec![SubjectKey { kind: SUBJECT_UID, id: 500 }],
            pred: Some(Pred::Or(vec![
                Pred::DomainSet(10),
                Pred::And(vec![Pred::Protocol(17), Pred::DomainSet(99)]),
            ])),
        }).unwrap();
        // Rank 2: PRE rule matching TCP -> ALLOW
        b.add_rule(RuleSpec {
            rule_id: 2,
            winner_rank: 2,
            action_idx: a_allow,
            position: POS_PRE,
            mode: MODE_ENFORCE,
            reason_id: 2,
            flags: 0,
            name: "pre-low".into(),
            subjects: vec![SubjectKey { kind: SUBJECT_UID, id: 500 }],
            pred: Some(Pred::Not(Box::new(Pred::Protocol(17)))),
        }).unwrap();
        b.add_domain("evil.test", DomainEntrySpec { flags: 0, service_id: 1, set_ids: vec![10] }).unwrap();

        let bytes = b.build().unwrap();
        let img = verify_skimg2(&bytes).unwrap();

        // PRE sees higher-rank POST rule -> must defer rather than finalizing lower-rank PRE ALLOW
        let mut pkt = EvalPacket {
            subjects: vec![SubjectKey { kind: SUBJECT_UID, id: 500 }],
            family: 4,
            protocol: 6,
            direction: 3,
            domain: None,
            position: POS_PRE,
            ..Default::default()
        };
        let pre = img.eval(&pkt);
        assert!(!pre.matched);
        assert!(pre.deferred_to_post);

        // Once domain is known in POS_ALL, Rank 1 POST DROP wins
        pkt.domain = Some("evil.test");
        pkt.position = POS_ALL;
        let all_evil = img.eval(&pkt);
        assert!(all_evil.matched);
        assert_eq!(all_evil.rule_id, 1);
        assert_eq!(all_evil.action.access, ACCESS_DROP);

        // With benign domain, Rank 1 is FALSE (since DomainSet(10)=FALSE and Protocol(17)&UNKNOWN=FALSE in Kleene!), Rank 2 ALLOW wins!
        pkt.domain = Some("ok.test");
        let all_ok = img.eval(&pkt);
        assert!(all_ok.matched);
        assert_eq!(all_ok.rule_id, 2);
        assert_eq!(all_ok.action.access, ACCESS_ALLOW);
    }

    #[test]
    fn v2_kleene_unknown_family_and_shadow_no_defer_and_exact_conflict() {
        // 1. Exact and Suffix entries on the same domain coexist cleanly across sets
        let mut bc = Skimg2Builder::new(4, 1);
        let _a0 = bc.add_action(ActionSpec { access: ACCESS_ALLOW, ..Default::default() }).unwrap();
        bc.add_domain("dup.test", DomainEntrySpec { flags: 0, service_id: 1, set_ids: vec![1] }).unwrap();
        bc.add_domain("dup.test", DomainEntrySpec { flags: DOMAIN_FLAG_EXACT, service_id: 2, set_ids: vec![2] }).unwrap();
        let bytes_c = bc.build().unwrap();
        let img_c = verify_skimg2(&bytes_c).unwrap();
        let (mut sets_apex, _) = img_c.collect_domain_sets("dup.test");
        sets_apex.sort_unstable();
        assert_eq!(sets_apex, vec![1, 2]);
        let (sets_sub, _) = img_c.collect_domain_sets("sub.dup.test");
        assert_eq!(sets_sub, vec![1]);

        let scratch_co = std::env::temp_dir().join(format!("skimg2-coexist-scratch-{}", std::process::id()));
        let _ = fs::create_dir_all(&scratch_co);
        let tmp_co = scratch_co.join("out.skimg");
        let mut ec = Skimg2ExternalCompiler::new(&scratch_co, 4, 1, 1024).unwrap();
        let _ea0 = ec.add_action(ActionSpec { access: ACCESS_ALLOW, ..Default::default() }).unwrap();
        ec.add_domain("dup.test", DomainEntrySpec { flags: DOMAIN_FLAG_EXACT, service_id: 2, set_ids: vec![2] }).unwrap();
        ec.add_domain("dup.test", DomainEntrySpec { flags: 0, service_id: 1, set_ids: vec![1] }).unwrap();
        ec.finish_to_path(&tmp_co).unwrap();
        let bytes_ext = fs::read(&tmp_co).unwrap();
        let _ = fs::remove_dir_all(&scratch_co);
        assert_eq!(bytes_ext, bytes_c);

        // 2. family==0 makes NOT(SrcCidr4) Unknown (never falsely True); POST Shadow does NOT defer PRE
        let mut b = Skimg2Builder::new(4, 2);
        let a_allow = b.add_action(ActionSpec { access: ACCESS_ALLOW, ..Default::default() }).unwrap();
        let a_drop = b.add_action(ActionSpec { access: ACCESS_DROP, observe_tags: 9, ..Default::default() }).unwrap();
        b.add_rule(RuleSpec {
            rule_id: 10,
            winner_rank: 1,
            action_idx: a_drop,
            position: POS_POST,
            mode: MODE_SHADOW,
            reason_id: 10,
            flags: 0,
            name: "post-shadow".into(),
            subjects: vec![SubjectKey { kind: SUBJECT_ANY, id: 0 }],
            pred: None,
        }).unwrap();
        b.add_rule(RuleSpec {
            rule_id: 11,
            winner_rank: 2,
            action_idx: a_drop,
            position: POS_PRE,
            mode: MODE_ENFORCE,
            reason_id: 11,
            flags: 0,
            name: "not-cidr4".into(),
            subjects: vec![SubjectKey { kind: SUBJECT_ANY, id: 0 }],
            pred: Some(Pred::Not(Box::new(Pred::SrcCidr4([10, 0, 0, 0], 8)))),
        }).unwrap();
        b.add_rule(RuleSpec {
            rule_id: 12,
            winner_rank: 3,
            action_idx: a_allow,
            position: POS_PRE,
            mode: MODE_ENFORCE,
            reason_id: 12,
            flags: 0,
            name: "fallback-allow".into(),
            subjects: vec![SubjectKey { kind: SUBJECT_ANY, id: 0 }],
            pred: None,
        }).unwrap();
        let bytes = b.build().unwrap();
        let img = verify_skimg2(&bytes).unwrap();

        // Unknown family (0): rule 11 is Unknown -> defers PRE, does NOT match rule 11 or bypass to rule 12!
        let mut pkt = EvalPacket {
            subjects: vec![SubjectKey { kind: SUBJECT_ANY, id: 0 }],
            family: 0,
            position: POS_PRE,
            ..Default::default()
        };
        let r0 = img.eval(&pkt);
        assert!(!r0.matched);
        assert!(r0.deferred_to_post);

        // Known IPv4 10.1.2.3: rule 10 is POST Shadow (does NOT defer!), rule 11 is False, rule 12 ALLOW wins!
        pkt.family = 4;
        pkt.src_addr[..4].copy_from_slice(&[10, 1, 2, 3]);
        let r4 = img.eval(&pkt);
        assert!(r4.matched);
        assert!(!r4.deferred_to_post);
        assert_eq!(r4.rule_id, 12);
    }

    #[test]
    fn v2_external_cross_run_multi_pass_exact_equivalence() {
        // Force > 32 runs (budget 8 KiB + 4,000 domains + second pass cross-run duplicates)
        let dir = std::env::temp_dir().join(format!("skimg2-multipass-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut mem = Skimg2Builder::new(9, 1);
        let mut ext = Skimg2ExternalCompiler::new(&dir, 9, 1, 8 * 1024).unwrap();
        ext.run_budget_bytes = 4 * 1024; /* exercise >32-run multi-pass reduction in unit test */
        let act = ActionSpec { access: ACCESS_ALLOW, ..Default::default() };
        let a_m = mem.add_action(act).unwrap();
        let a_e = ext.add_action(act).unwrap();
        mem.default_action_idx = a_m;
        ext.default_action_idx = a_e;
        for i in 0..4000u32 {
            let d = format!("node{:04}.sub{:02}.zone.example.com", i, i % 37);
            let s1 = DomainEntrySpec { flags: 0, service_id: (i % 9) + 1, set_ids: vec![(i % 13) + 1] };
            mem.add_domain(&d, s1.clone()).unwrap();
            ext.add_domain(&d, s1).unwrap();
            let ip = Ipv4Addr::new(10, (i >> 8) as u8, (i & 0xff) as u8, 0);
            let e1 = IpEntrySpec { flags: 0, geo_or_tag: (i % 20) as u16 + 1, set_ids: vec![(i % 11) + 1] };
            mem.add_ipv4(ip, 24, e1.clone()).unwrap();
            ext.add_ipv4(ip, 24, e1).unwrap();
        }
        // Second pass guarantees true cross-run duplicates across > 32 domain runs!
        for i in (0..4000u32).step_by(5) {
            let d = format!("node{:04}.sub{:02}.zone.example.com", i, i % 37);
            let s2 = DomainEntrySpec { flags: 0, service_id: 99, set_ids: vec![50 + (i % 7)] };
            mem.add_domain(&d, s2.clone()).unwrap();
            ext.add_domain(&d, s2).unwrap();
        }
        for i in (0..4000u32).step_by(7) {
            let ip = Ipv4Addr::new(10, (i >> 8) as u8, (i & 0xff) as u8, 0);
            let e2 = IpEntrySpec { flags: 0, geo_or_tag: 777, set_ids: vec![80] };
            mem.add_ipv4(ip, 24, e2.clone()).unwrap();
            ext.add_ipv4(ip, 24, e2).unwrap();
        }
        assert!(ext.dom_runs.len() > 32, "expected >32 runs, got {}", ext.dom_runs.len());
        let mem_bytes = mem.build().unwrap();
        let out_path = dir.join("mp.skimg2");
        ext.finish_to_path(&out_path).unwrap();
        let ext_bytes = fs::read(&out_path).unwrap();
        let img_m = verify_skimg2(&mem_bytes).unwrap();
        let img_e = verify_skimg2(&ext_bytes).unwrap();
        assert_eq!(img_e.domain_count(), img_m.domain_count());
        assert_eq!(img_e.ip4_count(), img_m.ip4_count());
        // Verify zero-bloat SetPool compaction & exact duplicate geo_or_tag stability
        for i in (0..4000u32).step_by(5) {
            let d = format!("node{:04}.sub{:02}.zone.example.com", i, i % 37);
            assert_eq!(img_e.collect_domain_sets(&d), img_m.collect_domain_sets(&d));
        }
        for i in (0..4000u32).step_by(7) {
            let ip = [10, (i >> 8) as u8, (i & 0xff) as u8, 1];
            assert_eq!(img_e.collect_ip4_sets(ip), img_m.collect_ip4_sets(ip));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v2_rejects_over_64_sets_and_overflow_returns_unknown() {
        let mut b = Skimg2Builder::new(1, 1);
        b.add_domain(
            "overflow.example.com",
            DomainEntrySpec { flags: 0, service_id: 1, set_ids: (1..=65).collect() },
        )
        .unwrap();
        assert_eq!(b.build().unwrap_err(), Error::Bounds);

        // 2 suffixes x 33 distinct sets = 66 accumulated -> overflow -> Not(DomainSet(999)) = Unknown!
        let mut b2 = Skimg2Builder::new(1, 1);
        let a = b2.add_action(ActionSpec { access: ACCESS_DROP, ..Default::default() }).unwrap();
        b2.add_domain(
            "example.com",
            DomainEntrySpec { flags: 0, service_id: 1, set_ids: (1..=33).collect() },
        )
        .unwrap();
        b2.add_domain(
            "sub.example.com",
            DomainEntrySpec { flags: 0, service_id: 2, set_ids: (34..=66).collect() },
        )
        .unwrap();
        b2.add_rule(RuleSpec {
            rule_id: 500,
            winner_rank: 1,
            action_idx: a,
            position: POS_POST,
            mode: MODE_ENFORCE,
            reason_id: 500,
            flags: 0,
            name: "neg-ov".into(),
            subjects: vec![SubjectKey { kind: SUBJECT_ANY, id: 0 }],
            pred: Some(Pred::Not(Box::new(Pred::DomainSet(999)))),
        })
        .unwrap();
        let bytes = b2.build().unwrap();
        let img = verify_skimg2(&bytes).unwrap();
        let mut pkt = EvalPacket::default();
        pkt.subjects = vec![SubjectKey { kind: SUBJECT_ANY, id: 0 }];
        pkt.position = POS_ALL;
        pkt.domain = Some("sub.example.com");
        let r = img.eval(&pkt);
        assert!(!r.matched); // Not(Unknown) == Unknown -> does NOT falsely match!
    }

    #[test]
    fn v2_rejects_bad_monotonic_layout_and_invalid_domains() {
        assert!(!valid_domain_v2(b"-bad.com"));
        assert!(!valid_domain_v2(b"bad-.com"));
        assert!(valid_domain_v2(b"arpa.resolver._dns"));
        assert!(valid_domain_v2(b"com.example._https._tcp"));

        let mut b = Skimg2Builder::new(3, 1);
        let a = b.add_action(ActionSpec::default()).unwrap();
        b.add_rule(RuleSpec {
            rule_id: 1,
            winner_rank: 1,
            action_idx: a,
            position: POS_PRE,
            mode: MODE_ENFORCE,
            reason_id: 1,
            flags: 0,
            name: "r".into(),
            subjects: vec![SubjectKey { kind: SUBJECT_ANY, id: 0 }],
            pred: Some(Pred::Protocol(6)),
        }).unwrap();
        let mut bytes = b.build().unwrap();
        // Flip a payload byte -> must fail PayloadCrc
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        assert_eq!(verify_skimg2(&bytes).unwrap_err(), Error::PayloadCrc);
    }

    #[test]
    fn v2_scope_validation_and_referential_integrity() {
        let mut b = Skimg2Builder::new(9, 1);
        assert_eq!(
            b.add_scope(ResourceScope {
                scope_id: 0, mode: 0, rate_bps: 1000, burst_bytes: 1000, quota_bytes: 0, max_conns: 0, flags: 0,
            }),
            Err(Error::Bounds)
        );
        assert_eq!(
            b.add_scope(ResourceScope {
                scope_id: 1, mode: 2, rate_bps: 1000, burst_bytes: 1000, quota_bytes: 0, max_conns: 0, flags: 0,
            }),
            Err(Error::Stride)
        );
        assert_eq!(
            b.add_scope(ResourceScope {
                scope_id: 1, mode: 0, rate_bps: 1000, burst_bytes: 0, quota_bytes: 0, max_conns: 0, flags: 0,
            }),
            Err(Error::Stride)
        );
        assert_eq!(
            b.add_scope(ResourceScope {
                scope_id: 1, mode: 0, rate_bps: 0, burst_bytes: 0, quota_bytes: 0, max_conns: 0, flags: 0,
            }),
            Err(Error::Stride)
        );
        assert_eq!(
            b.add_scope(ResourceScope {
                scope_id: 1, mode: 0, rate_bps: 1000, burst_bytes: u32::MAX as u64 + 1, quota_bytes: 0, max_conns: 0, flags: 0,
            }),
            Err(Error::Oversized)
        );
        // Dangling action.scope_id must fail build()
        let a_bad = b.add_action(ActionSpec {
            access: ACCESS_ALLOW, scope_id: 77, ..Default::default()
        }).unwrap();
        b.default_action_idx = a_bad;
        assert_eq!(b.build().unwrap_err(), Error::Bounds);

        // Adding scope 77 (with quota_bytes) + pure-quota scope 78 makes build() + verify_skimg2() succeed!
        b.add_scope(ResourceScope {
            scope_id: 77, mode: 1, rate_bps: 5_000_000, burst_bytes: u32::MAX as u64, quota_bytes: 1_000_000_000, max_conns: 8, flags: 0,
        }).unwrap();
        b.add_scope(ResourceScope {
            scope_id: 78, mode: 0, rate_bps: 0, burst_bytes: 0, quota_bytes: 64 * 1024, max_conns: 0, flags: 0,
        }).unwrap();
        let bytes = b.build().unwrap();
        let img = verify_skimg2(&bytes).unwrap();
        assert_eq!(img.generation, 9);
        assert_eq!(DEFAULT_MAX_BYTES, 20 * 1024 * 1024);

        // Raw wire corruption tests directly against verify_skimg2():
        // Helper to reseal header+payload CRC32C after mutating raw wire bytes
        let reseal = |buf: &mut Vec<u8>| {
            buf[44..52].fill(0);
            let pcrc = crc32c(&buf[64..]);
            buf[48..52].copy_from_slice(&pcrc.to_le_bytes());
            let hcrc = crc32c(&buf[..64]);
            buf[44..48].copy_from_slice(&hcrc.to_le_bytes());
        };
        let find_sec_off = |buf: &[u8], kind: u32| -> usize {
            let n = u32_at(buf, 40) as usize;
            for i in 0..n {
                let d = &buf[64 + i * 32..64 + (i + 1) * 32];
                if u32_at(d, 0) == kind {
                    return u64_at(d, 8) as usize;
                }
            }
            panic!("missing section {kind}");
        };
        let act_off = find_sec_off(&bytes, SEC_ACTION as u32);
        let scp_off = find_sec_off(&bytes, SEC_SCOPE as u32);

        // 1) Non-zero reserved byte in SCOPE row -> Error::Reserved
        let mut c1 = bytes.clone();
        c1[scp_off + 5] = 1;
        reseal(&mut c1);
        assert_eq!(verify_skimg2(&c1).unwrap_err(), Error::Reserved);

        // 2) Non-empty SCOPE table + ACTION pointing to missing scope_id (88) -> Error::Bounds
        let mut c2 = bytes.clone();
        c2[act_off + 8..act_off + 12].copy_from_slice(&88u32.to_le_bytes());
        reseal(&mut c2);
        assert_eq!(verify_skimg2(&c2).unwrap_err(), Error::Bounds);

        // 3) burst_bytes = u32::MAX + 1 on wire -> Error::Oversized
        let mut c3 = bytes.clone();
        c3[scp_off + 16..scp_off + 24].copy_from_slice(&(u32::MAX as u64 + 1).to_le_bytes());
        reseal(&mut c3);
        assert_eq!(verify_skimg2(&c3).unwrap_err(), Error::Oversized);

        // 4) Two-scope image: out-of-order / duplicate scope_id on wire -> Error::Order
        let mut b2 = Skimg2Builder::new(10, 1);
        b2.add_scope(ResourceScope {
            scope_id: 10, mode: 0, rate_bps: 1000, burst_bytes: 1000, quota_bytes: 0, max_conns: 1, flags: 0,
        }).unwrap();
        b2.add_scope(ResourceScope {
            scope_id: 20, mode: 1, rate_bps: 2000, burst_bytes: 2000, quota_bytes: 0, max_conns: 2, flags: 0,
        }).unwrap();
        let mut b2_bytes = b2.build().unwrap();
        let s2_off = find_sec_off(&b2_bytes, SEC_SCOPE as u32);
        // Duplicate scope_id (10, 10)
        b2_bytes[s2_off + 40..s2_off + 44].copy_from_slice(&10u32.to_le_bytes());
        reseal(&mut b2_bytes);
        assert_eq!(verify_skimg2(&b2_bytes).unwrap_err(), Error::Order);
        // Reversed scope_id (20, 10)
        b2_bytes[s2_off..s2_off + 4].copy_from_slice(&20u32.to_le_bytes());
        reseal(&mut b2_bytes);
        assert_eq!(verify_skimg2(&b2_bytes).unwrap_err(), Error::Order);

        // 5) Exact MAX_SCOPES=1024 OK, 1025th rejected as Oversized
        let mut bmax = Skimg2Builder::new(11, 1);
        for id in 1..=(MAX_SCOPES as u32) {
            bmax.add_scope(ResourceScope {
                scope_id: id, mode: 0, rate_bps: 0, burst_bytes: 0, quota_bytes: 0, max_conns: 1, flags: 0,
            }).unwrap();
        }
        assert_eq!(
            bmax.add_scope(ResourceScope {
                scope_id: (MAX_SCOPES as u32) + 1, mode: 0, rate_bps: 0, burst_bytes: 0, quota_bytes: 0, max_conns: 1, flags: 0,
            }),
            Err(Error::Oversized)
        );
        let max_bytes = bmax.build().unwrap();
        assert!(verify_skimg2(&max_bytes).is_ok());

        // 6) Raw wire 1025-scope image directly rejected by verify_skimg2() as Error::Oversized
        let mut wire_1025 = max_bytes.clone();
        let mut extra_row = Vec::with_capacity(40);
        extra_row.extend_from_slice(&((MAX_SCOPES as u32) + 1).to_le_bytes());
        extra_row.extend_from_slice(&[0u8; 4]);
        extra_row.extend_from_slice(&0u64.to_le_bytes());
        extra_row.extend_from_slice(&0u64.to_le_bytes());
        extra_row.extend_from_slice(&0u64.to_le_bytes());
        extra_row.extend_from_slice(&1u32.to_le_bytes());
        extra_row.extend_from_slice(&0u32.to_le_bytes());
        wire_1025.extend_from_slice(&extra_row);
        let new_total = wire_1025.len() as u64;
        wire_1025[32..40].copy_from_slice(&new_total.to_le_bytes());
        let sec_n = u32_at(&wire_1025, 40) as usize;
        for i in 0..sec_n {
            let off = 64 + i * 32;
            if u32_at(&wire_1025, off) == SEC_SCOPE as u32 {
                let new_cnt = (MAX_SCOPES as u32) + 1;
                let new_len = (new_cnt as u64) * 40;
                wire_1025[off + 16..off + 24].copy_from_slice(&new_len.to_le_bytes());
                wire_1025[off + 24..off + 28].copy_from_slice(&new_cnt.to_le_bytes());
            }
        }
        reseal(&mut wire_1025);
        assert_eq!(verify_skimg2(&wire_1025).unwrap_err(), Error::Oversized);
    }
}
