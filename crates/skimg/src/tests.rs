// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

const DOMAIN_RULE: DomainRule = DomainRule {
    flags: 7,
    rule_action: 0x12345678,
    service_id: 0x55667788,
};
const IP_RULE: IpRule = IpRule {
    flags: 2,
    action: 0xabcd,
    scope_or_geo: 0x10203040,
    tag: 0xabcdef01,
};
const PROTO: ProtocolService = ProtocolService {
    protocol_id: 443,
    service_id: 600,
    flags: 9,
    default_tier: 3,
};
const CONFIG: ResourceScope = ResourceScope {
    scope_id: 40000,
    mode: 1,
    rate_bps: 1 << 40,
    burst_bytes: 1 << 33,
    quota_bytes: 1 << 34,
    max_conns: 12,
    flags: 17,
};

fn fixture() -> Vec<u8> {
    let mut b = SkimgBuilder::new(0x1020304050607080, 0x100000002);
    b.flags = 0x01020304;
    b.add_domain("Example.COM.", DOMAIN_RULE).unwrap();
    b.add_domain(
        "cdn.example.com",
        DomainRule {
            rule_action: 3,
            ..DOMAIN_RULE
        },
    )
    .unwrap();
    b.add_ipv4("192.0.2.9".parse().unwrap(), 24, IP_RULE)
        .unwrap();
    b.add_ipv4(
        "192.0.2.128".parse().unwrap(),
        25,
        IpRule { tag: 9, ..IP_RULE },
    )
    .unwrap();
    b.add_ipv6("2001:db8::1".parse().unwrap(), 32, IP_RULE)
        .unwrap();
    b.add_ipv6(
        "2001:db8:0:1:8000::".parse().unwrap(),
        65,
        IpRule {
            tag: 0xfedcba98,
            ..IP_RULE
        },
    )
    .unwrap();
    b.add_protocol(PROTO).unwrap();
    b.add_scope(CONFIG).unwrap();
    b.build().unwrap()
}

fn offset(bytes: &[u8], kind: usize) -> usize {
    let i = HEADER + DESC * (kind - 1) + 8;
    u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap()) as usize
}

#[test]
fn round_trip_and_layout() {
    assert_eq!(crc32c(b"123456789"), 0xe3069283);
    let bytes = fixture();
    let v = verify_skimg(&bytes).unwrap();
    assert_eq!(v.generation, 0x1020304050607080);
    assert_eq!(v.revision, 0x100000002);
    assert_eq!(v.flags, 0x01020304);
    assert_eq!(v.lookup_protocol(443), Some(PROTO));
    assert_eq!(v.lookup_scope(40000), Some(CONFIG));
    assert_eq!(v.lookup_protocol(1), None);
    assert_eq!(v.lookup_scope(0), None);
    assert_eq!(&bytes[12..16], &[4, 3, 2, 1]);
    let first = offset(&bytes, DOMAIN);
    assert_eq!(first, 64 + 5 * 32);
    assert_eq!(&bytes[first + 32..first + 43], b"com.example");
    let ip = offset(&bytes, IPV4);
    assert_eq!(&bytes[ip..ip + 8], &[192, 0, 2, 0, 24, 2, 0xcd, 0xab]);
    let v6 = offset(&bytes, IPV6);
    assert_eq!(
        &bytes[v6 + 48..v6 + 56],
        &[1, 0xef, 0xcd, 0xab, 0x98, 0xba, 0xdc, 0xfe]
    );
    for kind in DOMAIN..=SCOPE {
        assert_eq!(offset(&bytes, kind) % 8, 0);
    }
}

#[test]
fn empty_snapshot() {
    let b = SkimgBuilder::new(1, 2).build().unwrap();
    let v = verify_skimg(&b).unwrap();
    assert_eq!(v.lookup_domain("org"), None);
    assert_eq!(v.lookup_ipv4(Ipv4Addr::LOCALHOST), None);
    assert_eq!(v.lookup_ipv6(Ipv6Addr::LOCALHOST), None);
}

#[test]
fn deterministic_canonical_keys() {
    let mut a = SkimgBuilder::new(1, 2);
    let mut b = SkimgBuilder::new(1, 2);
    for name in ["B.com", "A.com.", "b.com"] {
        a.add_domain(name, DOMAIN_RULE).unwrap();
    }
    for name in ["a.com", "b.com"] {
        b.add_domain(name, DOMAIN_RULE).unwrap();
    }
    for last in [1, 255, 0] {
        a.add_ipv4(Ipv4Addr::new(1, 2, 3, last), 24, IP_RULE)
            .unwrap();
    }
    b.add_ipv4(Ipv4Addr::new(1, 2, 3, 0), 24, IP_RULE).unwrap();
    assert_eq!(a.build(), b.build());
    assert_eq!(
        a.add_domain(
            "A.com",
            DomainRule {
                flags: 6,
                ..DOMAIN_RULE
            }
        ),
        Err(Error::Conflict)
    );
    assert_eq!(
        a.add_ipv4(Ipv4Addr::LOCALHOST, 33, IP_RULE),
        Err(Error::Prefix)
    );
    assert_eq!(
        a.add_ipv6(Ipv6Addr::LOCALHOST, 129, IP_RULE),
        Err(Error::Prefix)
    );
}

#[test]
fn domain_suffix_walk() {
    let b = fixture();
    let v = verify_skimg(&b).unwrap();
    assert_eq!(v.lookup_domain("x.Example.COM."), Some(DOMAIN_RULE));
    assert_eq!(v.lookup_domain("example.com"), Some(DOMAIN_RULE));
    assert_eq!(v.lookup_domain("x.cdn.example.com").unwrap().rule_action, 3);
    for name in ["notexample.com", "example.com.net", "com"] {
        assert_eq!(v.lookup_domain(name), None);
    }
    let mut builder = SkimgBuilder::new(1, 1);
    for name in [
        "",
        ".",
        "..example.com",
        "example.com..",
        "x-.example.com",
        "-abc",
        "é",
        "a\0b",
        &"a".repeat(64),
    ] {
        assert_eq!(builder.add_domain(name, DOMAIN_RULE), Err(Error::Domain));
        assert_eq!(v.lookup_domain(name), None);
    }
}

#[test]
fn ipv4_longest_prefix() {
    let b = fixture();
    let v = verify_skimg(&b).unwrap();
    assert_eq!(
        v.lookup_ipv4(Ipv4Addr::new(192, 0, 2, 0)),
        Some((24, IP_RULE))
    );
    assert_eq!(
        v.lookup_ipv4(Ipv4Addr::new(192, 0, 2, 255)),
        Some((25, IpRule { tag: 9, ..IP_RULE }))
    );
    assert_eq!(v.lookup_ipv4(Ipv4Addr::new(192, 0, 3, 0)), None);
}

#[test]
fn ipv6_longest_prefix() {
    let b = fixture();
    let v = verify_skimg(&b).unwrap();
    assert_eq!(
        v.lookup_ipv6("2001:db8:0:1:7fff::1".parse().unwrap()),
        Some((32, IP_RULE))
    );
    assert_eq!(
        v.lookup_ipv6("2001:db8:0:1:8000::1".parse().unwrap()),
        Some((
            65,
            IpRule {
                tag: 0xfedcba98,
                ..IP_RULE
            }
        ))
    );
    assert_eq!(v.lookup_ipv6("2001:db9::1".parse().unwrap()), None);
}

#[test]
fn default_routes_and_hosts() {
    let mut b = SkimgBuilder::new(3, 4);
    for p in [32, 0] {
        b.add_ipv4(Ipv4Addr::LOCALHOST, p, IP_RULE).unwrap();
    }
    for p in [128, 0] {
        b.add_ipv6(Ipv6Addr::LOCALHOST, p, IP_RULE).unwrap();
    }
    let bytes = b.build().unwrap();
    let v = verify_skimg(&bytes).unwrap();
    assert_eq!(v.lookup_ipv4(Ipv4Addr::LOCALHOST), Some((32, IP_RULE)));
    assert_eq!(v.lookup_ipv6(Ipv6Addr::LOCALHOST), Some((128, IP_RULE)));
    assert_eq!(v.lookup_ipv4(Ipv4Addr::BROADCAST), Some((0, IP_RULE)));
    assert_eq!(v.lookup_ipv6(Ipv6Addr::UNSPECIFIED), Some((0, IP_RULE)));
}

fn reject(error: Error, change: impl FnOnce(&mut Vec<u8>)) {
    let mut b = fixture();
    change(&mut b);
    if !matches!(
        error,
        Error::HeaderCrc | Error::PayloadCrc | Error::Truncated
    ) {
        seal(&mut b);
    }
    assert_eq!(verify_skimg(&b).unwrap_err(), error);
}

#[test]
fn bad_magic() {
    reject(Error::Magic, |b| b[0] ^= 1);
}
#[test]
fn bad_version() {
    reject(Error::Version, |b| b[8] = 2);
}
#[test]
fn bad_header_crc() {
    reject(Error::HeaderCrc, |b| b[44] ^= 1);
}
#[test]
fn bad_payload_crc() {
    reject(Error::PayloadCrc, |b| b[HEADER] ^= 1);
}
#[test]
fn truncated() {
    reject(Error::Truncated, |b| {
        b.pop();
    });
    reject(Error::Truncated, |b| b.truncate(63));
}
#[test]
fn section_overflow() {
    reject(Error::Bounds, |b| b[80..88].fill(255));
}
#[test]
fn unaligned() {
    reject(Error::Alignment, |b| b[72] += 1);
}
#[test]
fn overlap() {
    reject(Error::Overlap, |b| b.copy_within(72..80, 104));
}
#[test]
fn unknown_or_bad_stride() {
    reject(Error::Kind, |b| b[64] = 7);
    reject(Error::Kind, |b| b[96] = 1);
    reject(Error::Stride, |b| b[92] = 0);
    reject(Error::Stride, |b| b[92] = 8);
    reject(Error::Stride, |b| b[88..92].fill(255));
}
#[test]
fn oversized() {
    reject(Error::Oversized, |b| b[32..40].fill(255));
}

#[test]
fn reject_corrupt_index_and_rows_with_valid_crc() {
    reject(Error::Reserved, |b| b[63] = 1);
    reject(Error::Domain, |b| b[224..228].fill(255));
    reject(Error::Domain, |b| b[256] = b'A');
    reject(Error::Order, |b| b.copy_within(224..240, 240));
    for (kind, pos, reason) in [
        (IPV4, 3, Error::Prefix),
        (IPV6, 16, Error::Prefix),
        (PROTOCOL, 7, Error::Reserved),
        (SCOPE, 5, Error::Reserved),
    ] {
        reject(reason, |b| {
            let at = offset(b, kind) + pos;
            b[at] = 255;
        });
    }
}

#[test]
fn publish_replaces_inode_and_preserves_last_good() {
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("skimg-test-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("active.skimg");
    let a = fixture();
    publish_skimg_atomic(&dir, "active.skimg", &a).unwrap();
    let mut old = fs::File::open(&path).unwrap();
    assert_eq!(old.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    let b = SkimgBuilder::new(11, 3).build().unwrap();
    publish_skimg_atomic(&dir, "active.skimg", &b).unwrap();
    assert!(publish_skimg_atomic(&dir, "active.skimg", b"bad").is_err());
    assert!(publish_skimg_atomic(&dir, "../escape", &a).is_err());
    let mut old_bytes = Vec::new();
    old.read_to_end(&mut old_bytes).unwrap();
    assert_eq!(old_bytes, a);
    assert_eq!(fs::read(&path).unwrap(), b);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    fs::remove_file(path).unwrap();
    fs::remove_dir(dir).unwrap();
}
