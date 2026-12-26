mod actions;
mod editor_view;
mod form;
mod gate_view;
mod preset;
pub(crate) mod protocols;
mod quick_rule;
mod state;
mod view;

pub(crate) use state::Store;
pub(crate) use view::rules_tab;

pub use form::{
    delete_rule, delete_rule_v2, extract_network_gates, upsert_rule, upsert_rule_v2,
    NetworkGateSummary, QuotaUnit, RateUnit, RuleForm, RulePrefill, USER_RULE_SOURCE,
};
pub use preset::{
    disable_standard_pack, inspect_standard_mode, merge_standard_pack, merge_standard_preset,
    standard_preset_pack, StandardRuleAction, PRESET_PACK_SOURCE, STANDARD_PACK_VERSION,
};
pub(crate) use quick_rule::submit_quick_rule_action;
pub use quick_rule::{
    merge_quick_rule_from_activity, merge_quick_rule_from_activity_action, QuickRuleAction,
    QUICK_RULE_SOURCE,
};
#[allow(unused_imports)]
pub use quick_rule::merge_quick_rule_from_activity_action_v2;

pub use sakamoto_control_ipc::{
    describe_vpp_result, normalize_dst_cidr_pair, DirectRuleFields, DomainList, DomainListSyntax,
    RuleDocument, RuleEntry, ACTION_ALLOW, ACTION_DROP, CONFIG_FORMAT_V1, DIRECTION_ANY,
    DIRECTION_INPUT, DIRECTION_OUTPUT, IFINDEX_ANY, NETWORK_ANY, PROTOCOL_ANY, PROTOCOL_TCP,
    PROTOCOL_UDP, UID_ANY,
};
pub use sakamoto_control_ipc::{
    DOMAIN_MAX_ENTRIES as MAX_DOMAIN_ENTRIES, DOMAIN_MAX_LISTS as MAX_LISTS,
    RULE_CONFIG_MAX_BINDINGS as MAX_BINDINGS, RULE_CONFIG_MAX_EDGES as MAX_EDGES,
    RULE_CONFIG_MAX_GROUPS as MAX_GROUPS, RULE_CONFIG_MAX_RULES as MAX_RULES,
};

#[cfg(test)]
mod tests {
    use super::*;
    use sakamoto_control_ipc::{ActivityItem, ActivityKind};

    #[test]
    fn preset_pack_safe_merge_preserves_user_rules_and_rejects_overflow() {
        let mut user_doc = RuleDocument::empty();
        user_doc.rules.push(RuleEntry::new(
            "user-allow",
            USER_RULE_SOURCE,
            format!(
                "65537 0 10042 {NETWORK_ANY} {IFINDEX_ANY} 10 0 6 3 1 0.0.0.0/0 93.184.216.34/32 0 65535 443 443"
            ),
        ));
        user_doc.lists.push(DomainList {
            name: "user-list".into(),
            source: USER_RULE_SOURCE.into(),
            syntax: DomainListSyntax::Native,
            entries: vec!["exact example.org".into()],
        });

        let (merged, added_rules, added_lists) = merge_standard_preset(&user_doc).unwrap();
        assert_eq!(added_rules, 3);
        assert_eq!(added_lists, 3);
        assert_eq!(merged.rules.len(), 4);
        assert_eq!(merged.rules[0].name, "user-allow");
        // Preset domain lists were placed at indices 1, 2, 3!
        assert_eq!(
            DirectRuleFields::parse(&merged.rules[1].definition)
                .unwrap()
                .domain_list_index(),
            Some(1)
        );
        assert_eq!(
            DirectRuleFields::parse(&merged.rules[2].definition)
                .unwrap()
                .domain_list_index(),
            Some(2)
        );
        assert_eq!(
            DirectRuleFields::parse(&merged.rules[3].definition)
                .unwrap()
                .domain_list_index(),
            Some(3)
        );

        // Idempotent second merge
        let (merged2, added_rules2, added_lists2) = merge_standard_preset(&merged).unwrap();
        assert_eq!(added_rules2, 0);
        assert_eq!(added_lists2, 0);
        assert_eq!(merged2.rules.len(), 4);

        // Overflow rejection when existing already has MAX_RULES - 2 rules
        let mut full = RuleDocument::empty();
        for i in 0..(MAX_RULES - 2) {
            full.rules.push(RuleEntry::new(
                format!("r{i}"),
                USER_RULE_SOURCE,
                format!(
                    "0 0 {UID_ANY} {NETWORK_ANY} {IFINDEX_ANY} 100 {i} 6 3 2 * * 0 65535 80 80"
                ),
            ));
        }
        let err = merge_standard_preset(&full).unwrap_err();
        assert!(err.contains(&MAX_RULES.to_string()), "unexpected error: {err}");
    }

    #[test]
    fn quick_rule_builds_valid_domain_and_ip_rules() {
        let base = RuleDocument::empty();
        let dns_item = ActivityItem {
            id: "1".into(),
            kind: ActivityKind::Dns,
            timestamp_us: 100,
            uid: 10088,
            subject: "linux.uid:10088".into(),
            subject_id: 0,
            raw_uid: Some(10088),
            network: 1,
            family: 2,
            protocol: 17,
            direction: 3,
            src_ip: "10.0.0.2".into(),
            src_port: 51234,
            dst_ip: "1.1.1.1".into(),
            dst_port: 53,
            domain: Some("ads.example.com".into()),
            qtype: Some(1),
            rcode: Some(0),
            action: "allow".into(),
            rule_name: None,
            packets: [1, 0],
            bytes: [64, 0],
            ct_fastpath: false,
            l7_protocols: Vec::new(),
            ech_seen: false,
            quic_v2_seen: false,
            grpc_seen: false,
            scope_id: None,
            scope_drop_reason: None,
        };
        let (doc1, name1) = merge_quick_rule_from_activity(&base, &dns_item, false).unwrap();
        assert!(name1.contains("ads.example.com"));
        assert_eq!(doc1.rules.len(), 1);
        assert_eq!(doc1.lists.len(), 1);
        assert_eq!(
            DirectRuleFields::parse(&doc1.rules[0].definition)
                .unwrap()
                .domain_list_index(),
            Some(0)
        );

        // list_idx >= 256 (e.g., 300) MUST encode via `12<u16-le>` in both quick_rule & preset
        // and pass `RuleDocument::validate()`.
        let mut many_lists = RuleDocument::empty();
        for idx in 0..300usize {
            many_lists.lists.push(DomainList {
                name: format!("existing-{idx}"),
                source: USER_RULE_SOURCE.into(),
                syntax: DomainListSyntax::Native,
                entries: vec![format!("exact d{idx}.example")],
            });
        }
        let (doc_quick_300, _) =
            merge_quick_rule_from_activity(&many_lists, &dns_item, false).unwrap();
        doc_quick_300.validate().unwrap();
        let qf = DirectRuleFields::parse(&doc_quick_300.rules[0].definition).unwrap();
        assert_eq!(qf.domain_list_index(), Some(300));
        assert_eq!(qf.expression_hex.as_deref(), Some("122c01"));

        let (doc_preset_300, _, _) = merge_standard_preset(&many_lists).unwrap();
        doc_preset_300.validate().unwrap();
        let pf0 = DirectRuleFields::parse(&doc_preset_300.rules[0].definition).unwrap();
        let pf1 = DirectRuleFields::parse(&doc_preset_300.rules[1].definition).unwrap();
        assert_eq!(pf0.domain_list_index(), Some(300));
        assert_eq!(pf0.expression_hex.as_deref(), Some("122c01"));
        assert_eq!(pf1.domain_list_index(), Some(301));
        assert_eq!(pf1.expression_hex.as_deref(), Some("122d01"));

        let ip_item = ActivityItem {
            domain: None,
            qtype: None,
            rcode: None,
            kind: ActivityKind::Connections,
            protocol: 6,
            dst_ip: "93.184.216.34".into(),
            dst_port: 443,
            ..dns_item
        };
        let (doc2, _) = merge_quick_rule_from_activity(&doc1, &ip_item, true).unwrap();
        assert_eq!(doc2.rules.len(), 2);
        let parsed = DirectRuleFields::parse(&doc2.rules[1].definition).unwrap();
        assert_eq!(parsed.src_cidr, "0.0.0.0/0");
        assert_eq!(parsed.dst_cidr, "93.184.216.34/32");
        assert_eq!(parsed.dport_first, 443);
        assert_eq!(parsed.action, ACTION_ALLOW);
    }

    #[test]
    fn rule_form_roundtrip_preserves_unexposed_fields() {
        let entry = RuleEntry::new(
            "preserve-criteria",
            "user",
            "7 0 10042 1 5 50 3 6 3 2 10.20.0.0/16 93.184.216.34/32 1024 2048 443 443",
        );
        let mut form = RuleForm::from_entry(&entry).expect("parse entry");
        form.priority_text = "40".into();
        let rebuilt = form
            .build_entry(3, Some(7))
            .expect("rebuild preserving fields");
        let parsed = DirectRuleFields::parse(&rebuilt.definition).unwrap();
        assert_eq!(parsed.ifindex, 5);
        assert_eq!(parsed.src_cidr, "10.20.0.0/16");
        assert_eq!(parsed.dst_cidr, "93.184.216.34/32");
        assert_eq!(parsed.sport_first, 1024);
        assert_eq!(parsed.sport_last, 2048);
        assert_eq!(parsed.priority, 40);
        assert_eq!(parsed.base_version, 7);
    }

    #[test]
    fn upsert_after_delete_assigns_strictly_increasing_order() {
        let mut doc = RuleDocument::empty();
        for i in 0..3 {
            let mut form = RuleForm::default();
            form.name = format!("r-{i}");
            doc = upsert_rule(&doc, None, &form).unwrap();
        }
        doc = delete_rule(&doc, 1).unwrap();
        let mut form = RuleForm::default();
        form.name = "r-new".into();
        doc = upsert_rule(&doc, None, &form).unwrap();
        let orders: Vec<u32> = doc
            .rules
            .iter()
            .map(|r| DirectRuleFields::parse(&r.definition).unwrap().order)
            .collect();
        assert_eq!(orders, vec![0, 2, 3]);
    }

    #[test]
    fn quick_domain_rules_with_shared_40_char_prefix_do_not_collide() {
        let prefix = "a123456789b123456789c123456789d123456789";
        let item_a = ActivityItem {
            id: "1".into(),
            kind: ActivityKind::Dns,
            uid: 10001,
            subject: "linux.uid:10001".into(),
            subject_id: 0,
            raw_uid: Some(10001),
            family: 4,
            protocol: 17,
            direction: 3,
            src_ip: "10.0.0.2".into(),
            src_port: 50000,
            dst_ip: "1.1.1.1".into(),
            dst_port: 53,
            domain: Some(format!("{prefix}-alpha.example.com")),
            qtype: Some(1),
            rcode: Some(0),
            action: "allow".into(),
            rule_name: None,
            packets: [1, 1],
            bytes: [64, 64],
            timestamp_us: 1,
            network: 1,
            ct_fastpath: false,
            l7_protocols: Vec::new(),
            ech_seen: false,
            quic_v2_seen: false,
            grpc_seen: false,
            scope_id: None,
            scope_drop_reason: None,
        };
        let item_b = ActivityItem {
            domain: Some(format!("{prefix}-beta.example.com")),
            ..item_a.clone()
        };
        let doc0 = RuleDocument::empty();
        let (doc1, _) = merge_quick_rule_from_activity(&doc0, &item_a, false).unwrap();
        let (doc2, _) = merge_quick_rule_from_activity(&doc1, &item_b, false).unwrap();
        assert_eq!(doc2.lists.len(), 2);
        assert_ne!(doc2.lists[0].name, doc2.lists[1].name);
        // Repeating the same item_a should be idempotent (deduplicated)
        let (doc3, _) = merge_quick_rule_from_activity(&doc2, &item_a, false).unwrap();
        assert_eq!(doc3.rules.len(), doc2.rules.len());
    }

    #[test]
    fn rule_form_shadow_mode_roundtrip_and_quick_rule_four_actions() {
        let mut form = RuleForm::default();
        form.name = "shadow-app-443".into();
        form.shadow_mode = true;
        form.uid_text = "10088".into();
        form.dport_text = "443".into();

        let doc = upsert_rule(&RuleDocument::empty(), None, &form).unwrap();
        assert_eq!(doc.rules.len(), 1);
        assert_eq!(
            sakamoto_control_ipc::rule_observe_uid(&doc, 0),
            Some(10088)
        );
        let parsed_fields = DirectRuleFields::parse(&doc.rules[0].definition).unwrap();
        // Direct rule UID must be UID_ANY when app-scoped SHADOW binding carries target UID.
        assert_eq!(parsed_fields.uid, UID_ANY);

        let roundtrip = RuleForm::from_entry_in_doc(&doc, 0).unwrap();
        assert!(roundtrip.shadow_mode);
        assert_eq!(roundtrip.uid_text, "10088");

        // Switching SHADOW -> REJECT clears the observe binding and restores direct UID.
        let mut edited = roundtrip;
        edited.shadow_mode = false;
        edited.reject_action = true;
        let doc2 = upsert_rule(&doc, Some(0), &edited).unwrap();
        assert_eq!(sakamoto_control_ipc::rule_observe_uid(&doc2, 0), None);
        assert_eq!(doc2.rules[0].reject_action, Some(true));
        assert_eq!(
            DirectRuleFields::parse(&doc2.rules[0].definition)
                .unwrap()
                .uid,
            10088
        );

        // 4-action quick rule from activity: Reject & Shadow
        let item = ActivityItem {
            id: "q1".into(),
            kind: ActivityKind::Connections,
            uid: 10099,
            subject: "linux.uid:10099".into(),
            subject_id: 0,
            raw_uid: Some(10099),
            family: 4,
            protocol: 6,
            direction: 3,
            src_ip: "10.0.0.2".into(),
            src_port: 50001,
            dst_ip: "93.184.216.34".into(),
            dst_port: 443,
            domain: None,
            qtype: None,
            rcode: None,
            action: "allow".into(),
            rule_name: None,
            packets: [1, 1],
            bytes: [64, 64],
            timestamp_us: 1,
            network: 1,
            ct_fastpath: false,
            l7_protocols: Vec::new(),
            ech_seen: false,
            quic_v2_seen: false,
            grpc_seen: false,
            scope_id: None,
            scope_drop_reason: None,
        };
        let (doc_rej, _) =
            merge_quick_rule_from_activity_action(&RuleDocument::empty(), &item, QuickRuleAction::Reject)
                .unwrap();
        assert_eq!(doc_rej.rules[0].reject_action, Some(true));

        let (doc_shd, _) =
            merge_quick_rule_from_activity_action(&RuleDocument::empty(), &item, QuickRuleAction::Shadow)
                .unwrap();
        assert_eq!(
            sakamoto_control_ipc::rule_observe_uid(&doc_shd, 0),
            Some(10099)
        );
    }
}
