use super::*;
use crate::protocol::NetworkContext;
use serde_json::json;
use std::net::Ipv4Addr;

#[test]
fn strict_ipv4_and_ipv6_mapped_cidr_parsing_and_normalization() {
    assert_eq!(
        parse_strict_ipv4("127.0.0.1").unwrap(),
        Ipv4Addr::new(127, 0, 0, 1)
    );
    assert_eq!(
        parse_strict_ipv4("192.168.4.22").unwrap(),
        Ipv4Addr::new(192, 168, 4, 22)
    );
    for invalid in ["127.1", "127.0.0.256", "0127.0.0.1", "example.test", ""] {
        assert!(
            parse_strict_ipv4(invalid).is_err(),
            "expected invalid IPv4: {invalid}"
        );
    }

    // IPv4-mapped IPv6 MUST remain IpFamily::V6 with exact 16-byte big-endian octets.
    let mapped_a = IpCidr::parse("::ffff:192.0.2.1/128").unwrap();
    assert_eq!(mapped_a.family, IpFamily::V6);
    assert_eq!(mapped_a.prefix, 128);
    assert_eq!(&mapped_a.address[10..12], &[0xff, 0xff]);
    assert_eq!(&mapped_a.address[12..16], &[192, 0, 2, 1]);

    let mapped_b = IpCidr::parse("::ffff:c000:202/128").unwrap();
    assert_eq!(mapped_b.family, IpFamily::V6);
    assert_eq!(&mapped_b.address[12..16], &[192, 0, 2, 2]);

    let v4_cidr = IpCidr::parse("127.0.0.0/8").unwrap();
    assert_eq!(v4_cidr.family, IpFamily::V4);
    assert_eq!(v4_cidr.prefix, 8);
    assert_eq!(&v4_cidr.address[..4], &[127, 0, 0, 0]);
    assert_eq!(&v4_cidr.address[4..], &[0u8; 12]);
    assert_eq!(v4_cidr.format().unwrap(), "127.0.0.0/8");

    assert_eq!(IpCidr::parse("*").unwrap(), IpCidr::ANY);
    assert_eq!(IpCidr::ANY.format().unwrap(), "*");
    assert!(IpCidr::parse("127.0.0.1/33").is_err());
    assert!(IpCidr::parse("::1/129").is_err());
    assert!(IpCidr::parse("127.0.0.1").is_err());

    // Destination CIDR pair normalization
    assert_eq!(
        normalize_dst_cidr_pair("*").unwrap(),
        ("*".into(), "*".into())
    );
    assert_eq!(
        normalize_dst_cidr_pair("93.184.216.34").unwrap(),
        ("0.0.0.0/0".into(), "93.184.216.34/32".into())
    );
    assert_eq!(
        normalize_dst_cidr_pair("2001:db8::1").unwrap(),
        ("::/0".into(), "2001:db8::1/128".into())
    );
    assert_eq!(
        normalize_dst_cidr_pair("::ffff:192.0.2.1/128").unwrap(),
        ("::/0".into(), "::ffff:192.0.2.1/128".into())
    );
    assert!(normalize_dst_cidr_pair("192.0.2.1/33").is_err());
    assert!(normalize_dst_cidr_pair("not-an-ip").is_err());
}

#[test]
fn direct_rule_16_field_expressions_ipv6_mapped_and_u64_version() {
    let ipv4_rule = DirectRuleFields::parse(
        "0 0 1012632 4294967295 4294967295 0 0 17 3 2 127.0.0.0/8 127.0.0.2/32 0 65535 40000 41000",
    )
    .unwrap();
    let bin4 = ipv4_rule.to_binary().unwrap();
    assert_eq!(bin4.family, IpFamily::V4);
    assert_eq!(&bin4.src.address[..4], &[127, 0, 0, 0]);
    assert_eq!(&bin4.dst.address[..4], &[127, 0, 0, 2]);
    assert_eq!(DirectRuleFields::from_binary(&bin4).unwrap(), ipv4_rule);

    // Full unsigned 64-bit version (> i64::MAX)
    let ipv6_rule = DirectRuleFields::parse(
        "18364758544493051906 0 1012632 4294967295 4294967295 1 0 6 1 1 2001:db8::/32 ::1/128 1 65535 443 443",
    )
    .unwrap();
    assert_eq!(ipv6_rule.version, 0xfedc_ba98_7654_0002);
    assert_eq!(ipv6_rule.to_binary().unwrap().family, IpFamily::V6);

    // IPv4-mapped IPv6 direct rule
    let mapped_rule = DirectRuleFields::parse(
        "0 0 12632 4294967295 4294967295 0 0 6 0 1 ::ffff:192.0.2.1/128 ::ffff:c000:202/128 0 65535 443 443",
    )
    .unwrap();
    let mapped_bin = mapped_rule.to_binary().unwrap();
    assert_eq!(mapped_bin.family, IpFamily::V6);
    assert_eq!(&mapped_bin.src.address[10..16], &[0xff, 0xff, 192, 0, 2, 1]);
    assert_eq!(&mapped_bin.dst.address[10..16], &[0xff, 0xff, 192, 0, 2, 2]);

    // Valid 17th field expression bytecode
    let expr_rule = DirectRuleFields::parse(
        "0 0 1 4294967295 4294967295 0 0 0 0 2 * * 0 65535 0 65535 0701000000030cffffffff02",
    )
    .unwrap();
    let expr_bin = expr_rule.to_binary().unwrap();
    assert_eq!(expr_bin.expression_length, 12);
    assert_eq!(
        &expr_bin.expression[..12],
        &[0x07, 0x01, 0x00, 0x00, 0x00, 0x03, 0x0c, 0xff, 0xff, 0xff, 0xff, 0x02]
    );
    assert_eq!(
        expr_rule.format(),
        DirectRuleFields::from_binary(&expr_bin).unwrap().format()
    );

    // Domain list expression `113f` -> list index 63
    let domain_rule =
        DirectRuleFields::parse("0 0 1 4294967295 4294967295 0 0 6 0 2 * * 0 65535 0 65535 113f")
            .unwrap();
    assert_eq!(domain_rule.domain_list_index(), Some(63));

    // Invalid expressions: odd hex, signed `+`/`-` prefixes, non-hex, >64 bytes, non-ASCII
    let base = "0 0 1 0 0 0 0 0 0 2 * * 0 65535 0 65535";
    for bad_hex in [
        "0".into(),
        "+a".into(),
        "+1+2".into(),
        "-1".into(),
        "gg".into(),
        "aa".repeat(65),
        "éé".into(),
    ] {
        assert!(
            DirectRuleFields::parse(&format!("{base} {bad_hex}")).is_err(),
            "expected invalid hex: {bad_hex}"
        );
    }
    let mut bad_domain_rule = domain_rule.clone();
    bad_domain_rule.expression_hex = Some("11+a".into());
    assert_eq!(bad_domain_rule.domain_list_index(), None);

    // Forward direction (2) and Reject action (3) are valid in V3 / ADR-0014.
    assert!(DirectRuleFields::parse("0 0 1 0 0 0 0 6 2 2 * * 0 65535 0 65535").is_ok());
    assert!(DirectRuleFields::parse("0 0 1 0 0 0 0 6 0 3 * * 0 65535 0 65535").is_ok());

    // Invalid field counts, mismatched CIDR families, invalid protocol/direction/action/ports
    for bad in [
        "0 0 1",
        "0 0 1 0 0 0 0 6 0 2 127.0.0.1/32 ::1/128 0 65535 0 65535",
        "0 0 1 0 0 0 0 6 0 2 * 127.0.0.1/32 0 65535 0 65535",
        "0 0 1 0 0 0 0 256 0 2 * * 0 65535 0 65535",
        "0 0 1 0 0 0 0 6 4 2 * * 0 65535 0 65535",
        "0 0 1 0 0 0 0 6 0 4 * * 0 65535 0 65535",
        "0 0 1 0 0 0 0 6 0 2 * * 100 50 0 65535",
        "0 0 1 0 0 0 0 6 0 2 * * 0 65535 0 65536",
    ] {
        assert!(
            DirectRuleFields::parse(bad).is_err(),
            "expected invalid direct rule: {bad}"
        );
    }
}

#[test]
fn network_gate_canonical_rule_matches_vpp_contract() {
    let block_wifi = DirectRuleFields::network_gate(1012632, NetworkContext::Wifi, true).unwrap();
    assert_eq!(
        block_wifi.format(),
        "0 0 1012632 1 4294967295 0 0 0 0 2 * * 0 65535 0 65535"
    );
    assert!(block_wifi.is_blocking_network_gate(1012632, NetworkContext::Wifi));
    assert!(!block_wifi.is_blocking_network_gate(1012632, NetworkContext::Mobile));
    assert!(!block_wifi.is_blocking_network_gate(1012633, NetworkContext::Wifi));

    let allow_wifi = DirectRuleFields::network_gate(1012632, NetworkContext::Wifi, false).unwrap();
    assert_eq!(allow_wifi.action, ACTION_ALLOW);
    assert!(!allow_wifi.is_blocking_network_gate(1012632, NetworkContext::Wifi));

    let block_vpn = DirectRuleFields::network_gate(1012632, NetworkContext::Vpn, true).unwrap();
    assert_eq!(block_vpn.network_context, 4);

    assert!(DirectRuleFields::network_gate(UID_ANY, NetworkContext::Wifi, true).is_err());
}

#[test]
fn domain_lists_and_ascii_domain_validation_bounds() {
    assert_eq!(
        validate_ascii_domain("Example.COM.").unwrap(),
        "example.com"
    );
    let max_valid = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(max_valid.len(), DOMAIN_NAME_MAX_LEN);
    assert_eq!(
        validate_ascii_domain(&format!("{max_valid}.")).unwrap(),
        max_valid
    );

    for invalid in [
        "",
        ".",
        "example..",
        "-bad.example",
        "bad-.example",
        "a..b",
        "é.example",
        "*.example.com",
        &"x".repeat(255),
        &format!("{}.example", "a".repeat(64)),
    ] {
        assert!(
            validate_ascii_domain(invalid).is_err(),
            "expected invalid domain: {invalid}"
        );
    }

    assert_eq!(
        parse_domain_list_entry(DomainListSyntax::Native, "descendants Example.COM.").unwrap(),
        (DomainMatchMode::Descendants, "Example.COM.")
    );
    assert_eq!(
        parse_domain_list_entry(DomainListSyntax::AdblockDomain, "||example.com^").unwrap(),
        (DomainMatchMode::Descendants, "example.com")
    );
    assert_eq!(
        parse_domain_list_entry(DomainListSyntax::ClashDomain, "DOMAIN,example.com").unwrap(),
        (DomainMatchMode::Exact, "example.com")
    );
    assert_eq!(
        parse_domain_list_entry(
            DomainListSyntax::ClashDomain,
            "DOMAIN-SUFFIX,sub.example.com"
        )
        .unwrap(),
        (DomainMatchMode::Descendants, "sub.example.com")
    );
    assert!(parse_domain_list_entry(DomainListSyntax::Native, "glob example.com").is_err());
    assert!(parse_domain_list_entry(DomainListSyntax::AdblockDomain, "@@||example.com^").is_err());
    assert!(
        parse_domain_list_entry(DomainListSyntax::ClashDomain, "DOMAIN-KEYWORD,example").is_err()
    );

    // Document validation enforces all 6 required top-level fields & capacity bounds
    assert!(RuleDocument::parse_json(r#"{"format":"sakamoto-config-v1","rules":[]}"#).is_err());
    let mut over_lists = RuleDocument::empty();
    for i in 0..=DOMAIN_MAX_LISTS {
        over_lists.lists.push(DomainList {
            name: format!("l{i}"),
            source: "test".into(),
            syntax: DomainListSyntax::Native,
            entries: vec![],
        });
    }
    assert!(over_lists.validate().is_err());

    let mut over_entries = RuleDocument::empty();
    over_entries.lists.push(DomainList {
        name: "l0".into(),
        source: "test".into(),
        syntax: DomainListSyntax::PlainExact,
        entries: (0..=DOMAIN_MAX_ENTRIES)
            .map(|i| format!("d{i}.example.com"))
            .collect(),
    });
    assert!(over_entries.validate().is_err());
}

#[test]
fn dns_config_udp_dot_doh_and_off_validation_matches_and_exceeds_java_tests() {
    // off
    assert_eq!(parse_dns_config_spec("off").unwrap(), DnsConfigSpec::Off);

    // Simple UDP IPv4 & IPv6
    match parse_dns_config_spec("udp 192.0.2.53").unwrap() {
        DnsConfigSpec::SimpleUdp {
            family,
            address,
            port,
        } => {
            assert_eq!(family, IpFamily::V4);
            assert_eq!(port, 53);
            assert_eq!(&address[..4], &[192, 0, 2, 53]);
        }
        other => panic!("unexpected: {other:?}"),
    }
    match parse_dns_config_spec("udp 2001:db8::53 5353").unwrap() {
        DnsConfigSpec::SimpleUdp {
            family,
            address,
            port,
        } => {
            assert_eq!(family, IpFamily::V6);
            assert_eq!(port, 5353);
            assert_eq!(&address[..4], &[0x20, 0x01, 0x0d, 0xb8]);
            assert_eq!(address[15], 0x53);
        }
        other => panic!("unexpected: {other:?}"),
    }
    for invalid in [
        "udp resolver.test",
        "udp 127.1",
        "udp ::1 0",
        "udp ::1 65536",
        "doh https://example.test",
    ] {
        assert!(
            parse_dns_config_spec(invalid).is_err(),
            "expected invalid simple DNS: {invalid}"
        );
    }

    // DoT: explicit bootstrap, omitted bootstrap, literal IP identity
    match parse_dns_config_spec("upstream 0 dot dot.test 192.0.2.53 853\nroute 0 0").unwrap() {
        DnsConfigSpec::Program {
            endpoints, routes, ..
        } => {
            assert_eq!(endpoints.len(), 1);
            assert_eq!(endpoints[0].transport, DnsTransport::Dot);
            assert_eq!(endpoints[0].family, IpFamily::V4);
            assert_eq!(endpoints[0].port, 853);
            assert_eq!(&endpoints[0].address[..4], &[192, 0, 2, 53]);
            assert_eq!(routes[0].candidates, vec![0]);
        }
        other => panic!("unexpected: {other:?}"),
    }
    match parse_dns_config_spec("upstream 0 dot dot.test - 853\nroute 0 0").unwrap() {
        DnsConfigSpec::Program { endpoints, .. } => {
            assert_eq!(endpoints[0].transport, DnsTransport::Dot);
            assert_eq!(endpoints[0].family, IpFamily::Any);
            assert_eq!(endpoints[0].address, [0u8; 16]);
            assert_eq!(endpoints[0].port, 853);
        }
        other => panic!("unexpected: {other:?}"),
    }
    match parse_dns_config_spec("upstream 0 dot 192.0.2.53 - 853\nroute 0 0").unwrap() {
        DnsConfigSpec::Program { endpoints, .. } => {
            assert_eq!(endpoints[0].family, IpFamily::V4);
            assert_eq!(&endpoints[0].address[..4], &[192, 0, 2, 53]);
        }
        other => panic!("unexpected: {other:?}"),
    }

    // DoH: bootstrap IP, custom port+query, root path, IPv6 literal
    match parse_dns_config_spec("upstream 0 doh https://dns.test/dns-query 192.0.2.53\nroute 0 0")
        .unwrap()
    {
        DnsConfigSpec::Program { endpoints, .. } => {
            assert_eq!(endpoints[0].transport, DnsTransport::Doh);
            assert_eq!(endpoints[0].family, IpFamily::V4);
            assert_eq!(endpoints[0].port, 443);
            assert_eq!(&endpoints[0].address[..4], &[192, 0, 2, 53]);
            assert_eq!(endpoints[0].identity, b"dns.test\0/dns-query");
        }
        other => panic!("unexpected: {other:?}"),
    }
    match parse_dns_config_spec("upstream 0 doh https://dns.test:8443/q?x=1\nroute 0 0").unwrap() {
        DnsConfigSpec::Program { endpoints, .. } => {
            assert_eq!(endpoints[0].family, IpFamily::Any);
            assert_eq!(endpoints[0].port, 8443);
            assert_eq!(endpoints[0].identity, b"dns.test\0/q?x=1");
        }
        other => panic!("unexpected: {other:?}"),
    }
    match parse_dns_config_spec("upstream 0 doh https://dns.test -\nroute 0 0").unwrap() {
        DnsConfigSpec::Program { endpoints, .. } => {
            assert_eq!(endpoints[0].family, IpFamily::Any);
            assert_eq!(endpoints[0].port, 443);
            assert_eq!(endpoints[0].identity, b"dns.test\0/");
        }
        other => panic!("unexpected: {other:?}"),
    }
    match parse_dns_config_spec("upstream 0 doh https://[2001:DB8::53]/dns-query\nroute 0 0")
        .unwrap()
    {
        DnsConfigSpec::Program { endpoints, .. } => {
            assert_eq!(endpoints[0].transport, DnsTransport::Doh);
            assert_eq!(endpoints[0].family, IpFamily::V6);
            assert_eq!(endpoints[0].port, 443);
            assert_eq!(&endpoints[0].address[..4], &[0x20, 0x01, 0x0d, 0xb8]);
            assert_eq!(endpoints[0].address[15], 0x53);
        }
        other => panic!("unexpected: {other:?}"),
    }

    // Invalid DoH specs (exact parity with RuleConfigurationTest.java)
    let long_path = format!(
        "upstream 0 doh https://dns.test/{}\nroute 0 0",
        "a".repeat(300)
    );
    for invalid in [
        "upstream 0 doh http://dns.test/dns-query\nroute 0 0",
        "upstream 0 doh https://user@dns.test/dns-query\nroute 0 0",
        "upstream 0 doh https://dns.test/dns-query#frag\nroute 0 0",
        "upstream 0 doh https://dns.test:0/dns-query\nroute 0 0",
        "upstream 0 doh https://dns.test:65536/dns-query\nroute 0 0",
        "upstream 0 doh https:///dns-query\nroute 0 0",
        "upstream 0 doh dns.test/dns-query\nroute 0 0",
        "upstream 0 doh https://dns.test/dns-query 192.0.2\nroute 0 0",
        "upstream 0 doh https://Dns..test/dns-query\nroute 0 0",
        &long_path,
    ] {
        assert!(
            parse_dns_config_spec(invalid).is_err(),
            "expected invalid DoH: {invalid}"
        );
    }

    // Ordered multi-upstream route
    match parse_dns_config_spec(
        "upstream 0 udp primary.test 192.0.2.53 53\nupstream 1 udp backup.test 192.0.2.54 53\nroute 0 0 1",
    )
    .unwrap()
    {
        DnsConfigSpec::Program { endpoints, routes, .. } => {
            assert_eq!(endpoints.len(), 2);
            assert_eq!(routes.len(), 1);
            assert_eq!(routes[0].candidates, vec![0, 1]);
        }
        other => panic!("unexpected: {other:?}"),
    }

    // Simple IPC rules.set_dns validator
    assert_eq!(
        validate_dns_upstream_params(false, None, None).unwrap(),
        DnsEndpointState {
            enabled: false,
            address: None,
            port: 0
        }
    );
    assert!(validate_dns_upstream_params(false, Some("1.1.1.1"), None).is_err());
    assert!(validate_dns_upstream_params(false, None, Some(53)).is_err());
    assert_eq!(
        validate_dns_upstream_params(true, Some("1.1.1.1"), None).unwrap(),
        DnsEndpointState {
            enabled: true,
            address: Some("1.1.1.1".into()),
            port: 53
        }
    );
    assert!(validate_dns_upstream_params(true, Some("1.1.1.1"), Some(0)).is_err());
    assert!(validate_dns_upstream_params(true, Some("1.1.1.1"), Some(65536)).is_err());
    assert!(validate_dns_upstream_params(true, Some("dns.google"), Some(53)).is_err());

    // DNS exceptions (`original` and `route <id>`) and undefined route / upstream checks
    let with_exceptions = parse_dns_config_spec(
        "upstream 0 udp cf 1.1.1.1 53\n\
         upstream 1 udp google 8.8.8.8 53\n\
         route 0 0\n\
         route 1 1\n\
         exception exact corp.internal original\n\
         exception descendants example.org route 1\n",
    )
    .unwrap();
    match with_exceptions {
        DnsConfigSpec::Program { exceptions, .. } => {
            assert_eq!(exceptions.len(), 2);
            assert_eq!(exceptions[0].mode, DomainMatchMode::Exact);
            assert_eq!(exceptions[0].target, 0);
            assert_eq!(exceptions[0].name, "corp.internal");
            assert_eq!(exceptions[1].mode, DomainMatchMode::Descendants);
            assert_eq!(exceptions[1].target, 1);
            assert_eq!(exceptions[1].route, 1);
            assert_eq!(exceptions[1].name, "example.org");
        }
        _ => panic!("expected DNS program with exceptions"),
    }
    assert!(parse_dns_config_spec(
        "upstream 0 udp cf 1.1.1.1 53\nroute 0 0\nexception exact a.example route 9\n"
    )
    .is_err());
    assert!(parse_dns_config_spec("upstream 0 udp cf 1.1.1.1 53\nroute 0 3\n").is_err());
}

#[test]
fn typed_ipc_replies_preserve_u64_revisions_and_classify_conflict_save_compile() {
    // Full u64 revision precision through JSON round-trip
    let high_rev = 18_446_744_073_709_551_614u64;
    let reply = RulesDocumentReply::Vpp(RulesVppDocumentReply {
        generation: u64::MAX,
        saved_revision: high_rev,
        active_revision: high_rev,
        result: RULE_CONFIG_OK,
        save_error: RULE_CONFIG_OK,
        compile_error: RULE_CONFIG_OK,
        error_index: u32::MAX,
        compiler_status: 0,
        active_versions: vec!["18364758544493051906".into()],
        dns: Some(DnsEndpointState {
            enabled: true,
            address: Some("1.1.1.1".into()),
            port: 5353,
        }),
        dns_spec: None,
        dns_assoc_enforcement_enabled: false,
        dns_spec_applied: false,
        dns_spec_digest: None,
        forward_protection_enabled: false,
        over_budget_fail_closed: true,
        active_dns: Some(DnsEndpointState {
            enabled: false,
            address: None,
            port: 0,
        }),
        configuration: Some(RuleDocumentV2::empty()),
        export_error: None,
    });
    let encoded = serde_json::to_string(&reply).unwrap();
    let raw: serde_json::Value = serde_json::from_str(&encoded).unwrap();
    assert_eq!(raw["stage"], "vpp");
    assert_eq!(raw["saved_revision"], json!(high_rev));
    assert_eq!(raw["generation"], json!(u64::MAX));
    let decoded: RulesDocumentReply = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded, reply);
    assert!(!decoded.is_rejected());
    assert!(decoded.check_ok().unwrap().is_applied());

    // Revision conflict receipt
    let conflict: RulesDocumentReply = serde_json::from_value(json!({
        "stage": "vpp",
        "generation": 1,
        "saved_revision": 9,
        "active_revision": 9,
        "result": RULE_CONFIG_CONFLICT,
        "save_error": RULE_CONFIG_CONFLICT,
        "compile_error": 0,
        "error_index": u32::MAX,
        "compiler_status": 0,
        "active_versions": [],
        "dns": {"enabled": false, "address": null, "port": 0},
        "active_dns": {"enabled": false, "address": null, "port": 0},
        "configuration": null,
        "export_error": null
    }))
    .unwrap();
    let err = conflict.check_ok().unwrap_err();
    assert_eq!(err.kind, RuleOperationErrorKind::RevisionConflict);
    assert!(err.is_revision_conflict());
    assert_eq!(err.result, RuleConfigResultCode::Conflict);
    assert!(conflict.is_rejected());

    // Compile failure receipt (saved_revision advances, active_revision stays behind!)
    let compile_fail: RulesDocumentReply = serde_json::from_value(json!({
        "stage": "vpp",
        "generation": 1,
        "saved_revision": 3,
        "active_revision": 2,
        "result": RULE_CONFIG_COMPILE,
        "save_error": 0,
        "compile_error": RULE_CONFIG_COMPILE,
        "error_index": 4,
        "compiler_status": 17,
        "active_versions": [],
        "configuration": null,
        "export_error": null
    }))
    .unwrap();
    assert!(!compile_fail.vpp().unwrap().is_applied());
    let cerr = compile_fail.check_ok().unwrap_err();
    assert_eq!(cerr.kind, RuleOperationErrorKind::CompileFailed);
    assert!(cerr.is_compile_failure());
    assert_eq!(cerr.error_index, 4);
    assert_eq!(cerr.compiler_status, 17);

    // Save I/O failure receipt
    let save_fail = RulesMutationReply {
        generation: 1,
        saved_revision: 2,
        active_revision: 2,
        result: RULE_CONFIG_IO,
        save_error: RULE_CONFIG_IO,
        compile_error: RULE_CONFIG_OK,
        error_index: u32::MAX,
        compiler_status: 0,
        saved_rule_count: 1,
        active_rule_count: 1,
        dns: None,
        active_dns: None,
        ..RulesMutationReply::default()
    };
    let serr = save_fail.check_ok().unwrap_err();
    assert_eq!(serr.kind, RuleOperationErrorKind::SaveFailed);
    assert!(serr.is_save_failure());
    assert!(save_fail.is_rejected());

    // Prepare & Transport stages
    let prep = RulesDocumentReply::Prepare {
        error: "bad syntax".into(),
    };
    assert_eq!(
        serde_json::to_value(&prep).unwrap(),
        json!({"stage": "prepare", "error": "bad syntax"})
    );
    assert_eq!(
        prep.check_ok().unwrap_err().kind,
        RuleOperationErrorKind::Prepare
    );
    assert!(prep.is_rejected());

    let trans = RulesDocumentReply::Transport {
        code: 4,
        error: "disconnected".into(),
    };
    assert_eq!(
        serde_json::to_value(&trans).unwrap(),
        json!({"stage": "transport", "code": 4, "error": "disconnected"})
    );
    let terr = trans.check_ok().unwrap_err();
    assert_eq!(terr.kind, RuleOperationErrorKind::Transport);
    assert_eq!(terr.transport_code, Some(4));
    assert!(trans.is_rejected());

    // Missing "stage" defaults to Vpp for backwards compatibility
    let no_stage: RulesDocumentReply = serde_json::from_value(json!({
        "result": 0,
        "generation": 1,
        "saved_revision": 4,
        "active_revision": 4,
        "configuration": null,
        "dns": { "enabled": true, "address": "1.1.1.1", "port": 5353 },
        "active_dns": { "enabled": false, "address": null, "port": 53 }
    }))
    .unwrap();
    assert_eq!(no_stage.stage(), RuleReplyStage::Vpp);
    assert!(no_stage.check_ok().is_ok());

    // RulesDocumentReply::Vpp JSON wire round-trip with and without dns_spec
    let wire_spec = parse_dns_config_spec(
        "upstream 0 doh https://dns.test/dns-query 1.1.1.1\nroute 0 0",
    )
    .unwrap();
    let vpp_with_spec = RulesDocumentReply::Vpp(RulesVppDocumentReply {
        generation: 9,
        saved_revision: 3,
        active_revision: 3,
        result: 0,
        save_error: 0,
        compile_error: 0,
        error_index: u32::MAX,
        compiler_status: 0,
        active_versions: Vec::new(),
        dns: Some(DnsEndpointState {
            enabled: true,
            address: Some("1.1.1.1".into()),
            port: 443,
        }),
        active_dns: Some(DnsEndpointState {
            enabled: true,
            address: Some("1.1.1.1".into()),
            port: 443,
        }),
        dns_spec: Some(wire_spec.clone()),
        dns_assoc_enforcement_enabled: false,
        dns_spec_applied: true,
        dns_spec_digest: Some("0123456789abcdef".into()),
        forward_protection_enabled: false,
        over_budget_fail_closed: true,
        configuration: None,
        export_error: None,
    });
    let wire_json = serde_json::to_string(&vpp_with_spec).unwrap();
    let wire_val: serde_json::Value = serde_json::from_str(&wire_json).unwrap();
    assert!(wire_val.get("dns_spec").is_some());
    let wire_back: RulesDocumentReply = serde_json::from_str(&wire_json).unwrap();
    assert_eq!(wire_back, vpp_with_spec);

    let vpp_without_spec = RulesDocumentReply::Vpp(RulesVppDocumentReply {
        generation: 9,
        saved_revision: 3,
        active_revision: 3,
        result: 0,
        save_error: 0,
        compile_error: 0,
        error_index: u32::MAX,
        compiler_status: 0,
        active_versions: Vec::new(),
        dns: None,
        active_dns: None,
        dns_spec: None,
        dns_assoc_enforcement_enabled: false,
        dns_spec_applied: false,
        dns_spec_digest: None,
        forward_protection_enabled: false,
        over_budget_fail_closed: true,
        configuration: None,
        export_error: None,
    });
    let wire_no_spec_val = serde_json::to_value(&vpp_without_spec).unwrap();
    assert!(wire_no_spec_val.get("dns_spec").is_none());
    assert_eq!(wire_no_spec_val.as_object().unwrap().len(), 16);
    assert_eq!(
        serde_json::from_value::<RulesDocumentReply>(wire_no_spec_val).unwrap(),
        vpp_without_spec
    );

    // Unknown VPP status code round-trips cleanly without panicking
    let unknown = RuleConfigResultCode::from_raw(14);
    assert_eq!(unknown, RuleConfigResultCode::Unknown(14));
    assert_eq!(unknown.raw(), 14);
    assert!(!unknown.is_ok());
    assert!(describe_vpp_result(
        unknown,
        RuleConfigResultCode::Ok,
        RuleConfigResultCode::Ok,
        u32::MAX,
    )
    .contains("[result=14]"));
}
