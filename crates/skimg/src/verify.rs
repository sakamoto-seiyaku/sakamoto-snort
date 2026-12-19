// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes(b[i..i + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}

#[derive(Clone, Copy, Default, Debug)]
struct Table<'a> {
    rows: &'a [u8],
    data: &'a [u8],
}

impl<'a> Table<'a> {
    fn key(self, row: &[u8]) -> &'a [u8] {
        let start = u32_at(row, 0) as usize;
        &self.data[start..start + u16_at(row, 4) as usize]
    }

    fn search(
        self,
        stride: usize,
        cmp: impl Fn(&[u8]) -> std::cmp::Ordering,
    ) -> Option<(usize, &'a [u8])> {
        let mut lo = 0;
        let mut hi = self.rows.len() / stride;
        while lo < hi {
            let mid = (lo + hi) / 2;
            let row = &self.rows[mid * stride..(mid + 1) * stride];
            match cmp(row) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some((mid, row)),
            }
        }
        None
    }
}

#[derive(Debug)]
pub struct Skimg<'a> {
    pub generation: u64,
    pub revision: u64,
    pub flags: u32,
    tables: [Table<'a>; PLAN + 1],
}

impl Skimg<'_> {
    pub fn lookup_domain(&self, name: &str) -> Option<DomainRule> {
        let t = self.tables[DOMAIN];
        let key = domain_key(name).ok()?;
        let mut suffix = key.as_bytes();
        loop {
            if let Some((_, row)) = t.search(STRIDES[DOMAIN], |row| t.key(row).cmp(suffix)) {
                return Some(DomainRule {
                    flags: u16_at(row, 6),
                    rule_action: u32_at(row, 8),
                    service_id: u32_at(row, 12),
                });
            }
            suffix = &suffix[..suffix.iter().rposition(|&b| b == b'.')?];
        }
    }

    pub fn lookup_ipv4(&self, addr: Ipv4Addr) -> Option<(u8, IpRule)> {
        self.lookup_ip(IPV4, addr.octets())
    }

    pub fn lookup_ipv6(&self, addr: Ipv6Addr) -> Option<(u8, IpRule)> {
        self.lookup_ip(IPV6, addr.octets())
    }

    fn lookup_ip<const N: usize>(&self, kind: usize, addr: [u8; N]) -> Option<(u8, IpRule)> {
        let t = self.tables[kind];
        for prefix in (0..=(N * 8) as u8).rev() {
            let net = network(addr, prefix).ok()?;
            if let Some((i, row)) =
                t.search(STRIDES[kind], |r| (r[N], &r[..N]).cmp(&(prefix, &net[..])))
            {
                let tag = if N == 4 {
                    u32_at(row, 12)
                } else {
                    u32_at(t.data, t.rows.len() + i * 4)
                };
                return Some((
                    prefix,
                    IpRule {
                        flags: row[N + 1],
                        action: u16_at(row, N + 2),
                        scope_or_geo: u32_at(row, N + 4),
                        tag,
                    },
                ));
            }
        }
        None
    }

    pub fn lookup_protocol(&self, id: u16) -> Option<ProtocolService> {
        let (_, row) =
            self.tables[PROTOCOL].search(STRIDES[PROTOCOL], |r| u16_at(r, 0).cmp(&id))?;
        Some(ProtocolService {
            protocol_id: id,
            service_id: u16_at(row, 2),
            flags: u16_at(row, 4),
            default_tier: row[6],
        })
    }

    pub fn lookup_scope(&self, id: u32) -> Option<ResourceScope> {
        let (_, row) = self.tables[SCOPE].search(STRIDES[SCOPE], |r| u32_at(r, 0).cmp(&id))?;
        Some(ResourceScope {
            scope_id: id,
            mode: row[4],
            rate_bps: u64_at(row, 8),
            burst_bytes: u64_at(row, 16),
            quota_bytes: u64_at(row, 24),
            max_conns: u32_at(row, 32),
            flags: u32_at(row, 36),
        })
    }
}

/// Validate before exposing any table. v1 caps the file at u32::MAX bytes.
/// Rule-plan rows are opaque fixed-width records; v1 defines no plan opcodes.
pub fn verify_skimg(bytes: &[u8]) -> Result<Skimg<'_>, Error> {
    if bytes.len() < HEADER {
        return Err(Error::Truncated);
    }
    if bytes.len() > u32::MAX as usize {
        return Err(Error::Oversized);
    }
    if &bytes[..8] != MAGIC {
        return Err(Error::Magic);
    }
    if u32_at(bytes, 8) != VERSION {
        return Err(Error::Version);
    }
    let size = u64_at(bytes, 32);
    if size > u32::MAX as u64 || size < bytes.len() as u64 {
        return Err(Error::Oversized);
    }
    if size > bytes.len() as u64 {
        return Err(Error::Truncated);
    }
    let mut header = [0; HEADER];
    header.copy_from_slice(&bytes[..HEADER]);
    header[44..48].fill(0);
    if crc32c(&header) != u32_at(bytes, 44) {
        return Err(Error::HeaderCrc);
    }
    if crc32c(&bytes[HEADER..]) != u32_at(bytes, 48) {
        return Err(Error::PayloadCrc);
    }
    if bytes[52..HEADER] != [0; 12] {
        return Err(Error::Reserved);
    }

    let count = u32_at(bytes, 40) as usize;
    if count > PLAN || HEADER + count * DESC > bytes.len() {
        return Err(Error::Directory);
    }
    let end = HEADER + count * DESC;
    let mut tables = [Table::default(); PLAN + 1];
    let mut ranges = [None; PLAN + 1];
    for d in bytes[HEADER..end].as_chunks::<DESC>().0 {
        let kind = u32_at(d, 0) as usize;
        if !(DOMAIN..=PLAN).contains(&kind) || ranges[kind].is_some() {
            return Err(Error::Kind);
        }
        let offset = u64_at(d, 8);
        let len = u64_at(d, 16);
        if offset < end as u64 || offset > size || len > size - offset {
            return Err(Error::Bounds);
        }
        if !offset.is_multiple_of(8) {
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
        if stride == 0 || (kind != PLAN && stride != STRIDES[kind] as u64) {
            return Err(Error::Stride);
        }
        let rows = n * stride;
        if rows > len || (kind != DOMAIN && len != rows + if kind == IPV6 { n * 4 } else { 0 }) {
            return Err(Error::Stride);
        }
        let data = &bytes[offset as usize..stop as usize];
        tables[kind] = Table {
            data,
            rows: &data[..rows as usize],
        };
    }
    for (kind, &table) in tables[..PLAN].iter().enumerate().skip(DOMAIN) {
        validate_rows(kind, table)?;
    }
    Ok(Skimg {
        generation: u64_at(bytes, 16),
        revision: u64_at(bytes, 24),
        flags: u32_at(bytes, 12),
        tables,
    })
}

fn validate_rows(kind: usize, table: Table<'_>) -> Result<(), Error> {
    let mut previous: Option<&[u8]> = None;
    for row in table.rows.chunks_exact(STRIDES[kind]) {
        let ordered = match kind {
            DOMAIN => {
                let start = u32_at(row, 0) as usize;
                let len = u16_at(row, 4) as usize;
                if start < table.rows.len()
                    || start > table.data.len()
                    || len > table.data.len() - start
                    || !valid_domain(table.key(row))
                {
                    return Err(Error::Domain);
                }
                previous.is_none_or(|p| table.key(p) < table.key(row))
            }
            IPV4 => valid_ip::<4>(previous, row)?,
            IPV6 => valid_ip::<16>(previous, row)?,
            PROTOCOL => {
                if row[7] != 0 {
                    return Err(Error::Reserved);
                }
                previous.is_none_or(|p| u16_at(p, 0) < u16_at(row, 0))
            }
            SCOPE => {
                if row[5..8] != [0; 3] {
                    return Err(Error::Reserved);
                }
                previous.is_none_or(|p| u32_at(p, 0) < u32_at(row, 0))
            }
            _ => unreachable!(),
        };
        if !ordered {
            return Err(Error::Order);
        }
        previous = Some(row);
    }
    Ok(())
}

fn valid_ip<const N: usize>(prev: Option<&[u8]>, row: &[u8]) -> Result<bool, Error> {
    if network::<N>(row[..N].try_into().unwrap(), row[N])? != row[..N] {
        return Err(Error::Prefix);
    }
    Ok(prev.is_none_or(|p| (p[N], &p[..N]) < (row[N], &row[..N])))
}
