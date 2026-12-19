// SPDX-License-Identifier: AGPL-3.0-only
//! CLI compiler & benchmark generator for SKIMG002 policy images.
//! Uses bounded-RAM external merge sort (<= 8 MiB control-plane working set).
#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use skimg::v2::{
    verify_skimg2, ActionSpec, DomainEntrySpec, EvalPacket, IpEntrySpec, Pred, RuleSpec,
    Skimg2ExternalCompiler, SubjectKey, ACCESS_ALLOW, ACCESS_DROP, MODE_ENFORCE, MODE_SHADOW,
    POS_ALL, POS_POST, POS_PRE, SUBJECT_ANY, SUBJECT_GROUP, SUBJECT_UID,
};
use skimg::ResourceScope;

fn read_vm_hwm_kib() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

fn gen_heavy(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut out_path = PathBuf::new();
    let mut oracle_path: Option<PathBuf> = None;
    let mut generation = 1u64;
    let mut revision = 1u64;
    let mut rules_n = 5000u32;
    let mut domains_n = 300_000u32;
    let mut ip4_n = 80_000u32;
    let mut ip6_n = 20_000u32;
    let mut target_uid = 1000u32;
    let mut target_port = 40001u16;
    let mut drop_target = false;
    let mut include_group_subject = false;
    let mut scope_rate_bps = 0u64;
    let mut scope_burst_bytes = 0u64;
    let mut scope_quota_bytes = 0u64;
    let mut scope_max_conns = 0u32;
    let mut run_budget = 1024 * 1024usize; // 1 MiB run chunks -> <8 MiB total RAM

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => { i += 1; out_path = PathBuf::from(&args[i]); }
            "--oracle" => { i += 1; oracle_path = Some(PathBuf::from(&args[i])); }
            "--generation" => { i += 1; generation = args[i].parse()?; }
            "--revision" => { i += 1; revision = args[i].parse()?; }
            "--rules" => { i += 1; rules_n = args[i].parse()?; }
            "--domains" => { i += 1; domains_n = args[i].parse()?; }
            "--ip4" => { i += 1; ip4_n = args[i].parse()?; }
            "--ip6" => { i += 1; ip6_n = args[i].parse()?; }
            "--uid" => { i += 1; target_uid = args[i].parse()?; }
            "--port" => { i += 1; target_port = args[i].parse()?; }
            "--drop-target" => { drop_target = true; }
            "--include-group-subject" => { include_group_subject = true; }
            "--scope-rate-bps" => { i += 1; scope_rate_bps = args[i].parse()?; }
            "--scope-burst-bytes" => { i += 1; scope_burst_bytes = args[i].parse()?; }
            "--scope-quota-bytes" => { i += 1; scope_quota_bytes = args[i].parse()?; }
            "--scope-max-conns" => { i += 1; scope_max_conns = args[i].parse()?; }
            "--run-budget" => { i += 1; run_budget = args[i].parse()?; }
            other => return Err(format!("unknown arg: {other}").into()),
        }
        i += 1;
    }
    if out_path.as_os_str().is_empty() {
        return Err("--out required".into());
    }

    let scratch = out_path.parent().unwrap_or_else(|| std::path::Path::new("/tmp")).join(".skimg2-scratch");
    let mut comp = Skimg2ExternalCompiler::new(&scratch, generation, revision, run_budget)?;
    comp.default_visibility_mask = 0x0f;

    let a_allow = comp.add_action(ActionSpec {
        access: ACCESS_ALLOW,
        inspect_tier: 1,
        observe_tags: 0x01,
        visibility_mask: 0x0f,
        ..Default::default()
    })?;
    let a_drop = comp.add_action(ActionSpec {
        access: ACCESS_DROP,
        inspect_tier: 1,
        observe_tags: 0x02,
        visibility_mask: 0x0f,
        ..Default::default()
    })?;
    let a_shadow = comp.add_action(ActionSpec {
        access: ACCESS_DROP,
        inspect_tier: 1,
        observe_tags: 0x80,
        visibility_mask: 0x0f,
        ..Default::default()
    })?;
    let has_scope = scope_rate_bps != 0 || scope_quota_bytes != 0 || scope_max_conns != 0;
    let a_allow_scoped = if has_scope {
        comp.add_scope(ResourceScope {
            scope_id: 1,
            mode: 0, /* CAS exact policing */
            rate_bps: scope_rate_bps,
            burst_bytes: scope_burst_bytes,
            quota_bytes: scope_quota_bytes,
            max_conns: scope_max_conns,
            flags: 0,
        })?;
        comp.add_action(ActionSpec {
            access: ACCESS_ALLOW,
            inspect_tier: 1,
            observe_tags: 0x04,
            scope_id: 1,
            visibility_mask: 0x0f,
            ..Default::default()
        })?
    } else {
        a_allow
    };
    comp.default_action_idx = a_allow;

    // 1. Add 300,000 realistic multi-level domains (including _dns QName and multi-set suffix)
    comp.add_domain("_dns.resolver.arpa", DomainEntrySpec { flags: 1, service_id: 53, set_ids: vec![1] })?;
    comp.add_domain("blocked.example.test", DomainEntrySpec { flags: 0, service_id: 9001, set_ids: vec![77, 78] })?;
    comp.add_domain("sub.blocked.example.test", DomainEntrySpec { flags: 0, service_id: 9002, set_ids: vec![79] })?;
    for idx in 3..domains_n {
        let tld = match idx & 3 {
            0 => "com",
            1 => "net",
            2 => "org",
            _ => "io",
        };
        let dom = format!("h{}.b{}.cat{}.{}", idx, idx % 1024, idx % 64, tld);
        let set_id = (idx % 64) + 1;
        comp.add_domain(&dom, DomainEntrySpec { flags: 0, service_id: (idx % 500) + 1, set_ids: vec![set_id] })?;
    }

    // 2. Add 80,000 IPv4 CIDRs + 20,000 IPv6 CIDRs (including live gate subnet 10.252.0.128/25 -> set 500, target 10.252.0.137/32 -> set 501)
    comp.add_ipv4(Ipv4Addr::new(10, 252, 0, 0), 16, IpEntrySpec { flags: 0, geo_or_tag: 10, set_ids: vec![499] })?;
    comp.add_ipv4(Ipv4Addr::new(10, 252, 0, 128), 25, IpEntrySpec { flags: 0, geo_or_tag: 11, set_ids: vec![500] })?;
    comp.add_ipv4(Ipv4Addr::new(10, 252, 0, 137), 32, IpEntrySpec { flags: 0, geo_or_tag: 12, set_ids: vec![501] })?;
    for idx in 3..ip4_n {
        let (a, b, c, pfx) = if idx < 10_002 {
            // 10,000 unique /16 CIDRs: 11..50.0..255.0.0/16
            let k = idx - 2;
            (11 + (k / 256) as u8, (k % 256) as u8, 0u8, 16u8)
        } else {
            // 70,000 unique /24 CIDRs: 60..61.0..255.0..255.0/24
            let k = idx - 10_002;
            (60 + ((k >> 16) as u8), ((k >> 8) & 0xff) as u8, (k & 0xff) as u8, 24u8)
        };
        let set_id = (idx % 64) + 100;
        comp.add_ipv4(Ipv4Addr::new(a, b, c, 0), pfx, IpEntrySpec { flags: 0, geo_or_tag: (idx % 250) as u16 + 1, set_ids: vec![set_id] })?;
    }
    for idx in 0..ip6_n {
        let mut addr = [0u8; 16];
        addr[0] = 0x20;
        addr[1] = 0x01;
        addr[2] = 0x0d;
        addr[3] = 0xb8;
        let pfx = if idx < 4_000 {
            addr[4] = ((idx >> 8) & 0xff) as u8;
            addr[5] = (idx & 0xff) as u8;
            48u8
        } else {
            let k = idx - 4_000;
            addr[4] = 0x80 | ((k >> 16) as u8);
            addr[5] = ((k >> 8) & 0xff) as u8;
            addr[6] = (k & 0xff) as u8;
            64u8
        };
        let set_id = (idx % 64) + 200;
        comp.add_ipv6(Ipv6Addr::from(addr), pfx, IpEntrySpec { flags: 0, geo_or_tag: (idx % 250) as u16 + 1, set_ids: vec![set_id] })?;
    }

    // 3. Add rules (supports --rules 0 cleanly for zero-rule image tests!)
    if rules_n >= 1 {
        comp.add_rule(RuleSpec {
            rule_id: 1,
            winner_rank: 1,
            action_idx: a_shadow,
            position: POS_PRE,
            mode: MODE_SHADOW,
            reason_id: 1,
            flags: 0,
            name: "shadow-probe".into(),
            subjects: vec![SubjectKey { kind: SUBJECT_ANY, id: 0 }],
            pred: Some(Pred::And(vec![Pred::Protocol(17), Pred::DstPortRange(44444, 44444)])),
        })?;
    }

    if rules_n >= 3 {
        let bulk_end = rules_n - 2;
        for rank in 2..=bulk_end {
            let uid = 10_000 + (rank % 256);
            let action_idx = if (rank & 3) == 0 { a_drop } else { a_allow };
            let mode = if (rank % 31) == 0 { MODE_SHADOW } else { MODE_ENFORCE };
            let pos = if (rank % 5) == 0 { POS_POST } else { POS_PRE };
            let pred = match rank % 4 {
                0 => Pred::And(vec![
                    Pred::Family(4),
                    Pred::Protocol(6),
                    Pred::DstIpSet((rank % 64) + 100),
                    Pred::DstPortRange(8000 + (rank % 1000) as u16, 8000 + (rank % 1000) as u16),
                ]),
                1 => Pred::And(vec![
                    Pred::Family(4),
                    Pred::Protocol(17),
                    Pred::DstPortRange(10000 + (rank % 2000) as u16, 10010 + (rank % 2000) as u16),
                ]),
                2 => Pred::And(vec![
                    Pred::Family(6),
                    Pred::DstIpSet((rank % 64) + 200),
                ]),
                _ => Pred::And(vec![
                    Pred::Protocol(6),
                    Pred::DomainSet((rank % 64) + 1),
                ]),
            };
            let mut subjects = vec![SubjectKey { kind: SUBJECT_UID, id: uid as u64 }];
            if include_group_subject && (rank % 16) == 0 {
                subjects.push(SubjectKey { kind: SUBJECT_GROUP, id: (rank % 8) as u64 });
            }
            if rank <= 13 {
                subjects.push(SubjectKey { kind: SUBJECT_UID, id: target_uid as u64 });
            }
            comp.add_rule(RuleSpec {
                rule_id: rank as u64,
                winner_rank: rank,
                action_idx,
                position: pos,
                mode,
                reason_id: rank,
                flags: 0,
                name: format!("rule-{rank}"),
                subjects,
                pred: Some(pred),
            })?;
        }

        // Target live-gate TCP/UDP rule for target_uid hitting 10.252.0.128/25 (set 500)
        // or exact target 10.252.0.137/32 (set 501) when drop_target or scoped!
        let live_rank = bulk_end + 1;
        comp.add_rule(RuleSpec {
            rule_id: 900_001,
            winner_rank: live_rank,
            action_idx: if drop_target { a_drop } else if has_scope { a_allow_scoped } else { a_allow },
            position: POS_PRE,
            mode: MODE_ENFORCE,
            reason_id: 900_001,
            flags: 0,
            name: if drop_target {
                "gate-revoke-drop".into()
            } else if has_scope {
                "gate-scoped-allow".into()
            } else {
                "gate-allow".into()
            },
            subjects: vec![SubjectKey { kind: SUBJECT_UID, id: target_uid as u64 }],
            pred: Some(Pred::And(vec![
                Pred::Family(4),
                Pred::Direction(3),
                Pred::DstIpSet(if drop_target || has_scope { 501 } else { 500 }),
                Pred::Or(vec![
                    Pred::And(vec![Pred::Protocol(6), Pred::DstPortRange(target_port, target_port)]),
                    Pred::And(vec![Pred::Protocol(17), Pred::DstPortRange(target_port, target_port)]),
                ]),
            ])),
        })?;

        let post_rank = live_rank + 1;
        comp.add_rule(RuleSpec {
            rule_id: 900_002,
            winner_rank: post_rank,
            action_idx: a_drop,
            position: POS_POST,
            mode: MODE_ENFORCE,
            reason_id: 900_002,
            flags: 0,
            name: "post-domain-block".into(),
            subjects: vec![SubjectKey { kind: SUBJECT_UID, id: target_uid as u64 }],
            pred: Some(Pred::DomainSet(77)),
        })?;
    }

    let total_bytes = comp.finish_to_path(&out_path)?;
    let hwm = read_vm_hwm_kib().unwrap_or(0);
    println!(
        "compiled path={} bytes={} rules={} domains={} ip4={} ip6={} vm_hwm_kib={}",
        out_path.display(),
        total_bytes,
        rules_n,
        domains_n,
        ip4_n,
        ip6_n,
        hwm
    );

    if let Some(opath) = oracle_path {
        let raw = fs::read(&out_path)?;
        let img = verify_skimg2(&raw)?;
        let mut out = fs::File::create(&opath)?;
        // Emit deterministic oracle cases (TSV) for C differential check
        let cases: Vec<(u32, u8, u8, u8, [u8; 4], u16, Option<&str>)> = vec![
            (target_uid, 4, 6, 3, [10, 252, 0, 137], target_port, None),
            (target_uid, 4, 17, 3, [10, 252, 0, 137], 40001, None),
            (target_uid, 4, 17, 3, [10, 252, 0, 137], 44444, None),
            (target_uid, 4, 6, 3, [10, 252, 0, 137], 443, Some("leaf.sub.blocked.example.test")),
            (target_uid, 4, 6, 3, [10, 252, 0, 137], 443, Some("clean.example.com")),
            (10_004, 4, 6, 3, [11, 0, 4, 1], 8004, None),
            (10_005, 4, 17, 3, [11, 0, 5, 1], 10005, None),
            (target_uid, 4, 17, 3, [1, 1, 1, 1], 53, Some("_dns.resolver.arpa")),
        ];
        for (uid, fam, proto, dir, dst4, dport, dom) in cases {
            let mut dst = [0u8; 16];
            dst[..4].copy_from_slice(&dst4);
            let pkt = EvalPacket {
                subjects: vec![
                    SubjectKey { kind: SUBJECT_ANY, id: 0 },
                    SubjectKey { kind: SUBJECT_UID, id: uid as u64 },
                ],
                family: fam,
                protocol: proto,
                direction: dir,
                dst_port: dport,
                ports_available: true,
                dst_addr: dst,
                domain: dom,
                position: POS_ALL,
                ..Default::default()
            };
            let r = img.eval(&pkt);
            writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}.{}.{}.{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                uid,
                fam,
                proto,
                dir,
                dst4[0], dst4[1], dst4[2], dst4[3],
                dport,
                dom.unwrap_or("-"),
                u8::from(r.matched),
                r.rule_id,
                r.action.access,
                r.shadow_count,
                r.shadow_rule_id,
                r.service_id
            )?;
        }
    }
    Ok(())
}

fn verify_cmd(path: &str) -> Result<(), Box<dyn std::error::Error>> {
    let raw = fs::read(path)?;
    let img = verify_skimg2(&raw)?;
    println!(
        "verified path={} bytes={} gen={} rev={} rules={} binds={} domains={} ip4={} ip6={}",
        path,
        raw.len(),
        img.generation,
        img.revision,
        img.rule_count(),
        img.bind_count(),
        img.domain_count(),
        img.ip4_count(),
        img.ip6_count()
    );
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("gen-heavy") => gen_heavy(&args[1..]),
        Some("verify") if args.len() == 2 => verify_cmd(&args[1]),
        _ => {
            writeln!(
                io::stderr(),
                "usage: skimg2_tool gen-heavy --out FILE [--oracle FILE] [--generation N] [--revision N] [--rules N] [--domains N] [--ip4 N] [--ip6 N] [--uid N] [--drop-target]\n       skimg2_tool verify FILE"
            )?;
            std::process::exit(2);
        }
    }
}
