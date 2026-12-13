// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{vec, vec::Vec};

fn resized(b: &[u8], n: usize) -> Vec<u8> {
    let mut v = b.to_vec();
    v.resize(n, 0);
    v
}

fn hello(client: bool, kind: u16) -> Vec<u8> {
    let mut b = resized(
        &[22, 3, 3, 0, 0, if client { 1 } else { 2 }, 0, 0, 0, 3, 3],
        44,
    );
    if client {
        b.extend([0, 2, 0x13, 1, 1, 0]);
    } else {
        b.extend([0x13, 1, 0]);
    }
    b.extend([0, 5]);
    b.extend(kind.to_be_bytes());
    b.extend([0, 1, 1]);
    b[4] = (b.len() - 5) as u8;
    b[8] = (b.len() - 9) as u8;
    b
}

fn initial(v2: bool) -> Vec<u8> {
    let mut b = if v2 {
        vec![0xd0, 0x6b, 0x33, 0x43, 0xcf]
    } else {
        vec![0xc0, 0, 0, 0, 1]
    };
    b.extend([8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0x44, 0x9e]);
    b.resize(1200, 0);
    b
}

fn dhcp() -> Vec<u8> {
    let mut b = resized(&[1, 1, 6], 236);
    b.extend([99, 130, 83, 99, 53, 1, 1, 255]);
    b
}

// Keep each wire example independent of the production rule definitions.
// The same cases can be driven through the C discovery and batch ABI.
macro_rules! example {
    ($name:ident,$id:expr,$port:expr,$payload:expr,$status:expr,$tier:expr) => {
        #[test]
        fn $name() {
            let bytes = &$payload;
            let b: &[u8] = bytes.as_ref();
            let id = $id;
            for (sport, dport) in [(42001, $port), ($port, 42001)] {
                let r = verify(b, id, sport, dport);
                assert_eq!(
                    (r.protocol_id, r.status, r.evidence_tier),
                    (id & 0x0fff, $status, $tier)
                );
            }
            for cut in 0..b.len() {
                let r = verify(&b[..cut], id, 42001, $port);
                // Line protocols can finish before the entire payload,
                // a 2-byte SOCKS5 prefix can itself be a selection, and
                // DHCP classification finishes at the message-type option.
                if cut == 0 || !matches!(id & 0x0fff, 1002 | 1009 | 1014 | 1019 | 2013 | 2021) {
                    assert_eq!(r, SkVerifyResult::default());
                } else {
                    assert!(r.evidence_tier <= $tier);
                }
            }
        }
    };
}

const DNS: &[u8] = &[
    0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1,
];
example!(dns, 1001 | UDP, 53, DNS, MATCH, 2);
example!(
    http,
    1002,
    8088,
    b"GET / HTTP/1.1\r\nHost: test\r\n\r\n",
    MATCH,
    2
);
example!(tls, 1003, 443, hello(true, 0xfe0d), MATCH, 3);
example!(quic, 1004 | UDP, 443, initial(false), MATCH, 2);
example!(ssh, 1005, 2222, b"SSH-2.0-OpenSSH_9.0\r\n", MATCH, 2);
example!(mdns, 1006 | UDP, 5353, DNS, MATCH, 2);
example!(smtp, 1007, 2525, b"220 mx ESMTP ready\r\n", MATCH, 2);
example!(
    ftp_control,
    1008,
    2121,
    b"220 FTP server ready\r\n",
    MATCH,
    2
);
example!(ftp_data, 1009, 20, b"file bytes", MATCH, 1);
example!(ftps, 1010, 990, hello(false, 0x002b), MATCH, 3);
example!(
    openvpn,
    1011 | UDP,
    1194,
    [56, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0],
    PENDING,
    2
);
example!(
    wireguard,
    1012 | UDP,
    51820,
    resized(&[1, 0, 0, 0, 1], 148),
    PENDING,
    2
);
example!(
    socks4,
    1013,
    1080,
    [4, 1, 0, 80, 127, 0, 0, 1, 0],
    PENDING,
    2
);
example!(socks5, 1014, 1080, [5, 2, 0, 2], PENDING, 2);
example!(
    rdp,
    1015,
    3389,
    [3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 1, 0, 0, 0],
    PENDING,
    2
);
example!(
    stun,
    1016 | UDP,
    3478,
    resized(&[0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42], 20),
    MATCH,
    3
);
example!(
    rtp,
    1017 | UDP,
    5004,
    [0x80, 96, 0, 1, 0, 0, 0, 1, 1, 2, 3, 4, 7],
    PENDING,
    2
);
example!(
    rtcp,
    1018 | UDP,
    5005,
    [0x80, 201, 0, 1, 1, 2, 3, 4],
    PENDING,
    2
);
example!(
    sip,
    1019 | UDP,
    5060,
    b"INVITE sip:user@example.com SIP/2.0\r\n\r\n",
    MATCH,
    2
);
example!(
    dtls,
    1020 | UDP,
    443,
    [23, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 1, 0, 2, 0, 1],
    MATCH,
    2
);

example!(mqtt, 2001, 1883, b"\x30\x06\x00\x03foo!", MATCH, 2);
example!(
    http2,
    2002,
    8000,
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
    MATCH,
    3
);
example!(redis, 2003, 6379, b"*1\r\n$4\r\nPING\r\n", MATCH, 2);
example!(
    mysql,
    2004,
    3306,
    resized(b"\x16\x00\x00\x00\x0a8.0.0\x00", 26),
    MATCH,
    3
);
example!(
    postgresql,
    2005,
    5432,
    [0, 0, 0, 8, 4, 210, 22, 47],
    MATCH,
    3
);
example!(smb, 2006, 445, resized(b"\xfeSMB\x40\x00", 64), MATCH, 2);
example!(ntp, 2007 | UDP, 123, resized(&[0x23], 48), MATCH, 2);
example!(
    bgp,
    2008,
    179,
    [&[255; 16][..], &[0, 19, 4]].concat(),
    MATCH,
    2
);
example!(
    modbus,
    2009,
    502,
    [0, 1, 0, 0, 0, 6, 1, 3, 0, 0, 0, 1],
    MATCH,
    2
);
example!(
    bittorrent,
    2010,
    6881,
    resized(b"\x13BitTorrent protocol", 68),
    MATCH,
    3
);
example!(
    ldap,
    2011,
    389,
    [48, 12, 2, 1, 1, 96, 7, 2, 1, 3, 4, 0, 128, 0],
    MATCH,
    2
);
example!(
    snmp,
    2012 | UDP,
    161,
    [
        48, 24, 2, 1, 1, 4, 6, 112, 117, 98, 108, 105, 99, 160, 11, 2, 1, 1, 2, 1, 0, 2, 1, 0, 48,
        0
    ],
    MATCH,
    2
);
example!(
    syslog,
    2013 | UDP,
    514,
    b"<34>1 2026-01-01T00:00:00Z host app - - - message",
    MATCH,
    2
);
example!(memcached, 2014, 11211, b"get key\r\n", MATCH, 2);
example!(amqp, 2015, 5672, b"AMQP\x00\x00\x09\x01", MATCH, 3);
example!(irc, 2016, 6667, b"NICK guest\r\n", MATCH, 2);
example!(imap, 2017, 143, b"a001 CAPABILITY\r\n", MATCH, 2);
example!(pop3, 2018, 110, b"+OK POP3 ready\r\n", MATCH, 2);
example!(
    kerberos,
    2019 | UDP,
    88,
    [0x6a, 16, 48, 14, 161, 3, 2, 1, 5, 162, 3, 2, 1, 10, 164, 2, 48, 0],
    MATCH,
    3
);
example!(tftp, 2020 | UDP, 69, b"\x00\x01file\x00octet\x00", MATCH, 2);
example!(dhcp_discover, 2021 | UDP, 67, dhcp(), MATCH, 3);
example!(
    rtsp,
    2022,
    554,
    b"OPTIONS rtsp://host/ RTSP/1.0\r\n",
    MATCH,
    2
);
example!(
    websocket,
    2023,
    80,
    b"GET /chat HTTP/1.1\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n",
    MATCH,
    3
);

#[test]
fn dns_compression_requires_a_prior_name() {
    let mut reply = DNS.to_vec();
    reply[2] = 0x81;
    reply[7] = 1;
    reply.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
    assert_eq!(verify(&reply, UDP | 1001, 53, 40000).status, MATCH);
    reply[DNS.len() + 1] = 13;
    assert_eq!(verify(&reply, UDP | 1001, 53, 40000).status, 0);

    let mut cycle = DNS.to_vec();
    cycle.splice(14..15, [0xc0, 12]);
    assert_eq!(verify(&cycle, UDP | 1001, 40000, 53).status, 0);
}

#[test]
fn hot_slot_boundaries() {
    let mut ssh = resized(b"SSH-1.99-a", 253);
    ssh[10..].fill(b'x');
    ssh.extend(b"\r\n");
    assert_eq!(verify(&ssh, 1005, 1, 22).status, MATCH);
    ssh.insert(10, b'x');
    assert_eq!(verify(&ssh, 1005, 1, 22).status, 0);
    assert_eq!(verify(b"GET / HTTP/1.1 extra\r\n", 1002, 1, 80).status, 0);

    let mut tls = hello(true, 0xfe0d);
    tls[4] = 4; // The following bytes are outside this record.
    let r = verify(&tls, 1003, 1, 443);
    assert_eq!((r.status, r.evidence_tier, r.detail_flags), (MATCH, 1, 0));
    assert_eq!(verify(&tls, 1010, 1, 990).status, 0);
}

#[test]
fn grpc_requires_content_type() {
    let mut headers = b"\0\0\x13\x01\x04\0\0\0\x01\x83\x5f\x10application/grpc".to_vec();
    assert_eq!(verify(&headers, 2002, 1234, 80).detail_flags, GRPC);
    for n in 0..headers.len() {
        assert_eq!(verify(&headers[..n], 2002, 1234, 80).status, 0);
    }
    headers[10] = 0x5e;
    assert_eq!(verify(&headers, 2002, 1234, 80).status, 0);
}

#[test]
fn ech_only_at_extension_boundary() {
    for client in [true, false] {
        let b = hello(client, 0xfe0d);
        let r = verify(&b, 1003, 12345, 443);
        assert_eq!(r.detail_flags, ECH | COMPLETE_HELLO);
        for n in 0..b.len() {
            assert_eq!(verify(&b[..n], 1003, 12345, 443).detail_flags & ECH, 0);
        }
        let mut b = hello(client, 0x002b);
        b[13] = 0xfe;
        b[14] = 0x0d;
        assert_eq!(verify(&b, 1003, 12345, 443).detail_flags, COMPLETE_HELLO);
        let mut b = hello(client, 0xfe0d);
        let n = b.len();
        b[n - 2] = 2;
        assert_eq!(verify(&b, 1003, 12345, 443).detail_flags & ECH, 0);
    }
}

#[test]
fn quic_versions_and_truncation() {
    for v2 in [true, false] {
        let mut b = initial(v2);
        let r = verify(&b, 1004 | UDP, 1, 2);
        assert_eq!(r.protocol_id, 1004);
        assert_eq!(r.detail_flags, if v2 { QUIC_V2 } else { 0 });
        for n in 0..1200 {
            assert_eq!(verify(&b[..n], 1004 | UDP, 1, 2).status, 0);
        }
        b[0] ^= 0x10;
        assert_eq!(verify(&b, 1004 | UDP, 1, 2).status, 0);
    }
}

#[test]
fn malformed() {
    for (id, b) in [
        (
            1001 | UDP,
            &[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 192, 12, 0, 1, 0, 1][..],
        ),
        (1002, b"GEX / HTTP/1.1\r\n"),
        (1005, b"SSH-2.0-\r\n"),
        (1012 | UDP, &[4; 33]),
        (1014, &[5, 1, 255]),
        (1017 | UDP, &[0xa0, 96, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
        (2001, b"\x30\x83\x00\x00\x01a"),
        (2003, b"*1\r\n$5\r\nPING\r\n"),
        (2009, &[0, 0, 0, 1, 0, 2, 1, 3]),
        (2011, &[48, 128, 2, 1, 1, 66, 0]),
        (2023, b"GET / HTTP/1.1\r\nX-Upgrade: websocket\r\n\r\n"),
        (0, b"unknown"),
        (1000, b"reserved"),
        (65535, b"invalid"),
    ] {
        assert_eq!(verify(b, id, 53, 443), SkVerifyResult::default(), "{id}");
    }
}

#[test]
fn arbitrary_unaligned_inputs() {
    let mut seed = 0x1374_ab12u32;
    let mut buf = [0u8; 516];
    for run in 0..2048 {
        for v in &mut buf {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            *v = (seed >> 24) as u8;
        }
        let b = &buf[1..=1 + run % 514];
        for id in (1001..=1020).chain(2001..=2023) {
            let r = verify(b, id | if run & 1 == 1 { UDP } else { 0 }, 53, 5353);
            assert!(r.protocol_id == 0 || r.protocol_id == id);
            assert!(r.evidence_tier <= 3 && r.status <= PENDING);
        }
    }
}
