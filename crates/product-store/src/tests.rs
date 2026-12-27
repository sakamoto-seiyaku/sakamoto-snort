use super::*;
use super::activity::{activity_matches, dns_activity_item};

#[test]
fn full_reclaim_can_free_ended_detail_during_partial_rollup() {
    let root = std::env::temp_dir().join(format!("t27-partial-full-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("overall.json");
    let at = 200 * DAY_US + MINUTE_US + 1_000_000;
    let mut store = ObservationStore::open(&path).unwrap();
    let record = FlowRecord {
        generation: 5, slot: 1, incarnation: 1, sequence: 1,
        activity_utc_us: at, first_seen: 1, last_seen: 1,
        packets: [2, 0], bytes: [128, 0], ended: true,
        attribution: [Attribution {
            valid: true, segment: 1, activity_utc_us: at,
            policy_generation: 5, policy_revision: 1, policy_hash: 9,
            uid: 42, winner: 65537, name: "old".into(),
            declared_action: 1, actual_action: 1,
            protocols_available: true, protocol_set: 1,
            ..Default::default()
        }, Attribution::default()],
        ..Default::default()
    };
    store.consume(&[record.clone()], at).unwrap();
    store.flush().unwrap();
    let minute = at / MINUTE_US * 60;
    assert!(store.rollup_step(3, 9, minute, 3600).unwrap());
    assert!(store.state.meta.transition.is_some());
    assert!(store.reclaim_pressure().unwrap());
    assert!(store.state.meta.transition.is_some());
    assert_eq!(store.state.recent.len(), 0);
    assert_eq!(store.state.end_markers.len(), 1);
    store.flush().unwrap();
    assert_eq!(store.query()["packets"], serde_json::json!([2, 0]));
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
#[ignore = "explicit high-cardinality partial-transition cost probe"]
fn partial_transition_query_is_bounded_at_high_cardinality() {
    let root = std::env::temp_dir().join(format!("t27-query-cost-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("overall.json");
    let at = 200 * DAY_US + 61_000_000;
    let mut store = ObservationStore::open(&path).unwrap();
    for slot in 0..5000u32 {
        let a = Attribution {
            valid: true, segment: 1, activity_utc_us: at,
            policy_generation: 5, policy_revision: 1, policy_hash: 9,
            uid: slot + 100, winner: 65537, name: "many".into(),
            declared_action: 1, actual_action: 1,
            protocols_available: true, protocol_set: 1,
            ..Default::default()
        };
        let record = FlowRecord {
            generation: 5, slot, incarnation: 1, sequence: 1,
            activity_utc_us: at, first_seen: 1, last_seen: 1,
            protocol: 17, packets: [1, 0], bytes: [64, 0],
            attribution: [a, Attribution::default()],
            ..Default::default()
        };
        store.consume(&[record], at).unwrap();
    }
    store.flush().unwrap();
    let minute = at / MINUTE_US * 60;
    store.rollup_step(3, 9, minute, 3600).unwrap();
    let before = Instant::now();
    let query = store.query();
    let elapsed_ms = before.elapsed().as_millis();
    let reply_bytes = serde_json::to_vec(&query).unwrap().len();
    println!("t27_partial_query rows=5000 elapsed_ms={elapsed_ms} reply_bytes={reply_bytes}");
    assert_eq!(query["stored_minute_count"], 0);
    assert_eq!(query["hour_windows"]["counts"]["applications"], 5000);
    assert_eq!(query["hour_windows"]["counts"]["rules"], 5000);
    assert_eq!(query["hour_windows"]["overall"].as_object().unwrap().values()
        .next().unwrap()["packets"], serde_json::json!([5000, 0]));
    assert!(elapsed_ms < 2000);
    assert!(reply_bytes < 4 * 1024 * 1024);
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn committed_partial_rollup_and_day_eviction_query_as_one_logical_tier() {
    let root = std::env::temp_dir().join(format!("t27-partial-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("overall.json");
    let at = 200 * DAY_US + 61_000_000;
    let attribution = Attribution {
        valid: true, segment: 1, activity_utc_us: at,
        policy_generation: 5, policy_revision: 1, policy_hash: 9,
        uid: 42, winner: 65537, name: "old".into(),
        declared_action: 1, actual_action: 1,
        protocols_available: true, protocol_set: 1,
        ..Default::default()
    };
    let record = FlowRecord {
        generation: 5, slot: 1, incarnation: 1, sequence: 1,
        activity_utc_us: at, first_seen: 1, last_seen: 1,
        protocol: 17, packets: [2, 0], bytes: [128, 0],
        attribution: [attribution, Attribution::default()],
        ..Default::default()
    };
    let mut store = ObservationStore::open(&path).unwrap();
    store.consume(&[record], at).unwrap();
    store.flush().unwrap();
    let minute = at / MINUTE_US * 60;
    assert!(store.rollup_step(3, 9, minute, 3600).unwrap());
    let query = store.query();
    assert_eq!(query["stored_minute_count"], 0);
    assert_eq!(query["hour_windows"]["overall"].as_object().unwrap().values()
        .next().unwrap()["packets"], serde_json::json!([2, 0]));
    assert_eq!(query["hour_windows"]["counts"]["applications"], 1);
    assert_eq!(query["hour_windows"]["counts"]["rules"], 1);
    assert_eq!(query["hour_windows"]["counts"]["protocols"], 2);
    store.write_dirty().unwrap();
    store.checkpoint().unwrap();
    drop(store);
    let mut store = ObservationStore::open(&path).unwrap();
    assert_eq!(store.query()["hour_windows"]["counts"]["rules"], 1);
    store.consume(&[], at + 48 * HOUR_US + MINUTE_US).unwrap();
    store.flush().unwrap();
    store.consume(&[], at + 30 * DAY_US + HOUR_US).unwrap();
    store.flush().unwrap();
    assert_eq!(store.query()["day_windows"]["counts"]["overall"], 1);
    let day = minute / 86400 * 86400;
    assert!(store.discard_day_step(day).unwrap());
    let query = store.query();
    assert_eq!(query["packets"], serde_json::json!([2, 0]));
    assert_eq!(query["day_windows"]["counts"]["overall"], 0);
    assert_eq!(query["coverage"]["evicted"]["packets"], serde_json::json!([2, 0]));
    store.write_dirty().unwrap();
    store.checkpoint().unwrap();
    drop(store);
    let mut store = ObservationStore::open(&path).unwrap();
    assert_eq!(store.query()["coverage"]["evicted"]["packets"], serde_json::json!([2, 0]));
    store.consume(&[], at + 180 * DAY_US + 2 * DAY_US).unwrap();
    store.flush().unwrap();
    drop(store);
    let reopened = ObservationStore::open(&path).unwrap();
    assert_eq!(reopened.query()["packets"], serde_json::json!([2, 0]));
    assert_eq!(reopened.query()["coverage"]["evicted"]["packets"], serde_json::json!([2, 0]));
    drop(reopened);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn partial_rollup_query_keeps_each_protocol_denominator_in_its_own_window() {
    // Public seam: query while persisted minute-to-hour and hour-to-day
    // transitions are incomplete.  An old unique UID makes the prior
    // panic observable; the same UID/action on two different windows
    // ensures a future non-panicking implementation cannot silently use
    // the newer denominator for the older protocol row.
    let root = std::env::temp_dir().join(format!("t27-partial-denominator-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("overall.json");
    let old_at = 200 * DAY_US + MINUTE_US + 1_000_000;
    let new_at = old_at + DAY_US;
    let old_minute = old_at / MINUTE_US * 60;
    let new_minute = new_at / MINUTE_US * 60;
    let prior_at = new_at - MINUTE_US;
    let prior_minute = prior_at / MINUTE_US * 60;
    let old_hour = old_minute / 3600 * 3600;
    let new_hour = new_minute / 3600 * 3600;
    let old_day = old_minute / 86400 * 86400;
    let new_day = new_minute / 86400 * 86400;
    let old = FlowRecord {
        generation: 5, slot: 1, incarnation: 1, sequence: 1,
        activity_utc_us: old_at, first_seen: 1, last_seen: 1,
        protocol: 17, packets: [2, 0], bytes: [128, 0],
        attribution: [Attribution {
            valid: true, segment: 1, activity_utc_us: old_at,
            policy_generation: 5, policy_revision: 1, policy_hash: 9,
            uid: 42, winner: 65537, name: "old".into(),
            declared_action: 1, actual_action: 1,
            protocols_available: true, protocol_set: 1,
            ..Default::default()
        }, Attribution::default()],
        ..Default::default()
    };
    let mut old_unique = old.clone();
    old_unique.slot = 2;
    old_unique.attribution[0].uid = 7;
    old_unique.attribution[0].name = "old unique".into();
    old_unique.packets = [3, 0];
    old_unique.bytes = [192, 0];
    let mut current = old.clone();
    current.slot = 4;
    current.activity_utc_us = new_at;
    current.attribution[0].activity_utc_us = new_at;
    current.attribution[0].name = "new".into();
    current.packets = [4, 0];
    current.bytes = [512, 0];
    let mut current_prior = current.clone();
    current_prior.slot = 3;
    current_prior.activity_utc_us = prior_at;
    current_prior.attribution[0].activity_utc_us = prior_at;
    current_prior.attribution[0].name = "new prior".into();
    current_prior.packets = [6, 0];
    current_prior.bytes = [384, 0];
    let mut current_unique = current.clone();
    current_unique.slot = 5;
    current_unique.attribution[0].uid = 99;
    current_unique.attribution[0].name = "new unique".into();
    current_unique.packets = [5, 0];
    current_unique.bytes = [320, 0];
    let assert_l4 = |query: &serde_json::Value, tier: &str, minute: u64,
        uid: u32, packets: u64, bytes: u64| {
        let row = query[tier]["protocol_windows"].as_object().unwrap().values()
            .find(|row| row["minute"] == minute && row["uid"] == uid
                && row["actual_action"] == 1 && row["layer"] == "l4")
            .unwrap_or_else(|| panic!("missing {tier} protocol row {minute}/{uid}: {query}"));
        assert_eq!(row["counts"]["packets"], serde_json::json!([packets, 0]));
        assert_eq!(row["counts"]["bytes"], serde_json::json!([bytes, 0]));
        assert_eq!(row["denominator"]["packets"], serde_json::json!([packets, 0]));
        assert_eq!(row["denominator"]["bytes"], serde_json::json!([bytes, 0]));
        assert_eq!(row["share"]["packets"], serde_json::json!([1.0, null]));
        assert_eq!(row["share"]["bytes"], serde_json::json!([1.0, null]));
    };
    let mut store = ObservationStore::open(&path).unwrap();
    store.consume(&[old, old_unique], old_at).unwrap();
    while store.state.minutes.contains_key(&old_minute) {
        assert!(store.rollup_step(3, 9, old_minute, 3600).unwrap());
    }
    store.consume(&[current_prior], prior_at).unwrap();
    while store.state.minutes.contains_key(&prior_minute) {
        assert!(store.rollup_step(3, 9, prior_minute, 3600).unwrap());
    }
    store.consume(&[current, current_unique], new_at).unwrap();
    assert!(store.rollup_step(3, 9, new_minute, 3600).unwrap());
    assert!(store.state.meta.transition.is_some());

    let query = store.query();
    assert_l4(&query, "hour_windows", old_hour, 42, 2, 128);
    assert_l4(&query, "hour_windows", new_hour, 42, 10, 896);
    while store.state.minutes.contains_key(&new_minute) {
        assert!(store.rollup_step(3, 9, new_minute, 3600).unwrap());
    }
    store.write_dirty().unwrap();
    store.checkpoint().unwrap();
    drop(store);

    let mut store = ObservationStore::open(&path).unwrap();
    let query = store.query();
    assert_l4(&query, "hour_windows", old_hour, 42, 2, 128);
    assert_l4(&query, "hour_windows", new_hour, 42, 10, 896);
    while store.state.hours.totals.contains_key(&old_hour) {
        assert!(store.rollup_step(9, 14, old_hour, 86400).unwrap());
    }
    assert!(store.rollup_step(9, 14, new_hour, 86400).unwrap());
    assert!(store.state.meta.transition.is_some());
    let query = store.query();
    assert_l4(&query, "day_windows", old_day, 42, 2, 128);
    assert_l4(&query, "day_windows", new_day, 42, 10, 896);
    while store.state.hours.totals.contains_key(&new_hour) {
        assert!(store.rollup_step(9, 14, new_hour, 86400).unwrap());
    }
    store.write_dirty().unwrap();
    store.checkpoint().unwrap();
    drop(store);

    let reopened = ObservationStore::open(&path).unwrap();
    let query = reopened.query();
    assert_l4(&query, "day_windows", old_day, 42, 2, 128);
    assert_l4(&query, "day_windows", new_day, 42, 10, 896);
    drop(reopened);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn sqlite_full_preserves_committed_counts_and_bounded_live_tail() {
    let root = std::env::temp_dir().join(format!("e02-full-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("overall.json");
    let mut store = ObservationStore::open(&path).unwrap();
    // Inject the real SQLite capacity failure at the database boundary;
    // assertions use only the public store/query/reopen behavior.
    let pages: i64 = store
        .db
        .query_row("PRAGMA page_count", [], |r| r.get(0))
        .unwrap();
    store
        .db
        .pragma_update(None, "max_page_count", pages)
        .unwrap();
    let records: Vec<_> = (0..64)
        .map(|slot| FlowRecord {
            generation: 1,
            slot,
            incarnation: 1,
            sequence: 1,
            activity_utc_us: 61_000_000,
            packets: [1, 1],
            bytes: [60, 60],
            ..Default::default()
        })
        .collect();
    store.consume(&records, 62_000_000).unwrap();
    assert!(store.flush().unwrap_err().contains("full"));
    assert!(store.query()["coverage"]["incomplete"].as_bool().unwrap());
    assert!(store.query()["coverage"]["gaps"].as_u64().unwrap() > 0);
    assert!(store.query()["persistence"]["error"].as_str().unwrap().contains("full"));
    assert_eq!(store.query()["packets"], serde_json::json!([64, 64]));
    assert_eq!(
        store.query()["persistence"]["packets"],
        serde_json::json!([0, 0])
    );
    store
        .db
        .pragma_update(None, "max_page_count", 16384)
        .unwrap();
    store.flush().unwrap();
    store.close().unwrap();
    drop(store);
    let mut store = ObservationStore::open(&path).unwrap();
    store.consume(&records, 63_000_000).unwrap();
    assert_eq!(store.query()["packets"], serde_json::json!([64, 64]));
    assert_eq!(store.query()["coverage"]["incomplete"], true);
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn activity_page_paginates_filters_and_bounds_frame_size() {
    use sakamoto_product_observation::activity::{ActivityKind, ActivityPageParams};
    let root = std::env::temp_dir().join(format!("s346-activity-page-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("observation.json");
    let base_us = 200 * DAY_US + MINUTE_US;
    let mut store = ObservationStore::open(&path).unwrap();
    store.begin_generation(7).unwrap();

    let flows: Vec<FlowRecord> = (0..180u32)
        .map(|i| {
            let mut tn = sakamoto_product_observation::TargetNames::default();
            tn.available = true;
            tn.sni.name = Some(if i % 3 == 0 {
                format!("ads-{i}.tracker.example")
            } else {
                format!("api-{i}.service.example")
            });
            FlowRecord {
                generation: 7,
                slot: i,
                incarnation: 1,
                sequence: 1,
                activity_utc_us: base_us + u64::from(i) * 1000,
                first_seen: 1,
                last_seen: 2,
                packets: [4, 2],
                bytes: [400, 200],
                ended: true,
                blocked: i % 5 == 0,
                end_reason: if i % 5 == 0 { 2 } else { 1 },
                uid: 10000 + (i % 4),
                network: 1,
                family: 4,
                protocol: 6,
                origin_device_direction: 3,
                ports: [40000 + (i as u16), 443],
                addresses: vec![10, 0, 0, 2, 93, 184, 216, (i % 200) as u8],
                attribution: [
                    Attribution {
                        valid: true,
                        segment: 1,
                        activity_utc_us: base_us + u64::from(i) * 1000,
                        policy_generation: 7,
                        policy_revision: 3,
                        policy_hash: 11,
                        uid: 10000 + (i % 4),
                        winner: 65537 + u64::from(i % 2),
                        name: if i % 5 == 0 {
                            "drop_tracker".into()
                        } else {
                            "allow_https".into()
                        },
                        declared_action: if i % 5 == 0 { 2 } else { 1 },
                        actual_action: if i % 5 == 0 { 2 } else { 1 },
                        ..Default::default()
                    },
                    Attribution::default(),
                ],
                target_names: Some(tn),
                ..Default::default()
            }
        })
        .collect();
    store.consume(&flows, base_us + 200_000).unwrap();

    let dns_rows: Vec<DnsRecord> = (0..60u32)
        .map(|i| DnsRecord {
            generation: 7,
            owner: 0,
            token: u64::from(i) + 1,
            incarnation: 0,
            activity_utc_us: base_us + u64::from(i) * 1000,
            uid: 10001,
            network: 1,
            slot: u32::MAX,
            id: 100 + i as u16,
            query_flags: 0x0100,
            qtype: 1,
            qclass: 1,
            source_port: 50000 + i as u16,
            resolver_port: 53,
            family: 4,
            protocol: 17,
            direction: 3,
            availability: 9,
            caller: 1,
            coverage: 1,
            declared_action: if i % 4 == 0 { 2 } else { 1 },
            actual_action: if i % 4 == 0 { 2 } else { 1 },
            domain_available: true,
            stage: 1,
            source_address: [10, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            resolver_address: [1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            rule_name: if i % 4 == 0 { "dns_drop".into() } else { "dns_allow".into() },
            name: if i % 2 == 0 {
                format!("telemetry-{i}.ads.example")
            } else {
                format!("cdn-{i}.safe.example")
            },
            ..Default::default()
        })
        .collect();
    store.consume_dns(&dns_rows, base_us + 250_000).unwrap();
    store.flush().unwrap();
    store.close().unwrap();
    drop(store);

    // Page 1 of connections (clamped limit)
    let page1 = ObservationStore::query_saved_activity_page(
        &path,
        &ActivityPageParams {
            kind: ActivityKind::Connections,
            keyword: None,
            subject: None,
            l7_protocol: None,
            offset: 0,
            limit: 500,
        },
    )
    .unwrap();
    assert_eq!(page1.total, 180);
    assert_eq!(page1.limit, 100);
    assert_eq!(page1.items.len(), 100);
    assert!(page1.has_more);
    let serialized = serde_json::to_vec(&page1).unwrap();
    assert!(serialized.len() < sakamoto_product_observation::activity::ACTIVITY_PAGE_TEST_BUDGET);

    // Page 2 of connections
    let page2 = ObservationStore::query_saved_activity_page(
        &path,
        &ActivityPageParams {
            kind: ActivityKind::Connections,
            keyword: None,
            subject: None,
            l7_protocol: None,
            offset: 100,
            limit: 100,
        },
    )
    .unwrap();
    assert_eq!(page2.total, 180);
    assert_eq!(page2.items.len(), 80);
    assert!(!page2.has_more);

    // Keyword filter on connections
    let filtered = ObservationStore::query_saved_activity_page(
        &path,
        &ActivityPageParams {
            kind: ActivityKind::Connections,
            keyword: Some("tracker.example".into()),
            subject: None,
            l7_protocol: None,
            offset: 0,
            limit: 25,
        },
    )
    .unwrap();
    assert_eq!(filtered.total, 60);
    assert_eq!(filtered.items.len(), 25);
    assert!(filtered.has_more);
    assert!(filtered
        .items
        .iter()
        .all(|item| item.domain.as_deref().unwrap_or("").contains("tracker.example")));

    // DNS pagination + keyword
    let dns_page = ObservationStore::query_saved_activity_page(
        &path,
        &ActivityPageParams {
            kind: ActivityKind::Dns,
            keyword: Some("ads.example".into()),
            subject: None,
            l7_protocol: None,
            offset: 10,
            limit: 15,
        },
    )
    .unwrap();
    assert_eq!(dns_page.total, 30);
    assert_eq!(dns_page.items.len(), 15);
    assert!(dns_page.has_more);
    assert!(dns_page
        .items
        .iter()
        .all(|item| item.kind == ActivityKind::Dns && item.dst_ip == "1.1.1.1"));

    // The store reports missing history; the control layer chooses the response.
    let missing = root.join("does-not-exist.json");
    assert_eq!(
        ObservationStore::query_saved_activity_page(&missing, &ActivityPageParams::default())
            .unwrap_err(),
        "observation_history_unavailable"
    );

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn open_mode_rejects_bad_schema_and_over_capacity_rows_early() {
    let root = std::env::temp_dir().join(format!(
        "sakamoto-obs-open-bounds-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    // 1. Bad schema version in meta row rejected immediately.
    let bad_schema = root.join("bad-schema.json");
    {
        let mut store = ObservationStore::open(&bad_schema).unwrap();
        store.flush().unwrap();
        store.close().unwrap();
    }
    {
        let db = rusqlite::Connection::open(bad_schema.with_extension("sqlite3")).unwrap();
        let mut meta = State::default().meta;
        meta.schema = 99;
        let updated = db
            .execute(
                "UPDATE observation SET value=?1 WHERE kind=0 AND key=''",
                rusqlite::params![serde_json::to_vec(&meta).unwrap()],
            )
            .unwrap();
        assert_eq!(updated, 1);
    }
    let err = ObservationStore::open_mode(&bad_schema, None, true, None)
        .err()
        .expect("bad schema must fail");
    assert_eq!(err, "observation_store_schema");

    // 2. Over-capacity DNS container rejected early during row loading.
    let over_cap = root.join("over-cap.json");
    {
        let mut store = ObservationStore::open(&over_cap).unwrap();
        store.flush().unwrap();
        store.close().unwrap();
    }
    {
        let mut db = rusqlite::Connection::open(over_cap.with_extension("sqlite3")).unwrap();
        let tx = db.transaction().unwrap();
        let mut stmt = tx
            .prepare("INSERT INTO observation(kind,key,value) VALUES (20, ?1, ?2)")
            .unwrap();
        let encoded = serde_json::to_vec(&DnsStored {
            record: DnsRecord::default(),
            received_us: 1_700_000_000_000_000,
            received_clock: None,
            subject: None,
        })
        .unwrap();
        for i in 0..=MAX_DNS_RECENT {
            stmt.execute(rusqlite::params![format!("dns-{i:05}"), &encoded])
                .unwrap();
        }
        drop(stmt);
        tx.commit().unwrap();
    }
    let err = ObservationStore::open_mode(&over_cap, None, true, None)
        .err()
        .expect("over-capacity DNS table must fail");
    assert_eq!(err, "observation_state_capacity");

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn query_activity_page_tie_breaking_rule_fallback_keywords_and_high_cardinality() {
    use sakamoto_product_observation::TargetNames;
    use sakamoto_product_observation::activity::{ActivityItem, ActivityKind, ActivityPageParams};

    let root = std::env::temp_dir().join(format!(
        "sakamoto-obs-activity-fastpath-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("overall.json");
    let base_us = 1_700_200_000_000_000u64;

    let mut store = ObservationStore::open(&path).unwrap();
    store
        .state
        .rule_names
        .insert(70001, Some("CatalogLookupRule".into()));
    store.dirty.rule_names.insert(70001);

    // Seed 1: same-timestamp tie-breaking + rule_name fallback + IPv6 + UTF-8 + protocols
    let mut special_flows = Vec::new();
    for i in 0..12u32 {
        let mut tn = TargetNames {
            available: true,
            ..Default::default()
        };
        match i % 3 {
            0 => {
                tn.denied.name = Some(format!("DenyHost-{i}.Example"));
                tn.sni.name = Some("ignored-sni.example".into());
            }
            1 => {
                tn.sni.name = Some(format!("SniHost-{i}.Example"));
            }
            _ => {
                tn.request.name = Some(format!("ReqHost-{i}.测试.Example"));
            }
        }
        if i == 2 {
            tn.denied_rule.valid = true;
            tn.denied_rule.name = "DeniedTargetFallback".into();
        }
        let (family, addresses) = if i % 2 == 0 {
            (
                6u8,
                vec![
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (i + 1) as u8,
                    0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, (i + 1) as u8,
                ],
            )
        } else {
            (4u8, vec![10, 20, 30, (i + 1) as u8, 198, 51, 100, (i + 1) as u8])
        };
        let protocol = match i % 4 {
            0 => 6,
            1 => 17,
            2 => 1,
            _ => 58,
        };
        let attr = match i {
            0 => Attribution {
                valid: true,
                segment: 1,
                activity_utc_us: base_us,
                policy_generation: 9,
                policy_revision: 1,
                policy_hash: 7,
                uid: 20000 + i,
                winner: 70001,
                name: String::new(), // triggers state.rule_names lookup
                declared_action: 1,
                actual_action: 1,
                ..Default::default()
            },
            2 => Attribution::default(), // triggers target_names.denied_rule fallback
            _ => Attribution {
                valid: true,
                segment: 1,
                activity_utc_us: base_us,
                policy_generation: 9,
                policy_revision: 1,
                policy_hash: 7,
                uid: 20000 + i,
                winner: 80000 + u64::from(i),
                name: format!("DirectRule-{i}"),
                declared_action: if i % 3 == 0 { 2 } else { 1 },
                actual_action: if i % 3 == 0 { 2 } else { 1 },
                ..Default::default()
            },
        };
        special_flows.push(FlowRecord {
            generation: 9,
            owner: 0,
            slot: i + 1,
            incarnation: 1,
            sequence: u64::from(i) + 1,
            first_seen: 10,
            last_seen: 20,
            activity_utc_us: base_us, // identical timestamp for tie-breaking!
            ended: true,
            blocked: i == 2,
            uid: 20000 + i,
            network: 1,
            family,
            protocol,
            ports: [31000 + i as u16, 8443 + i as u16],
            addresses,
            attribution: [attr, Attribution::default()],
            target_names: Some(tn),
            ..Default::default()
        });
    }
    store.consume(&special_flows, base_us).unwrap();

    // Seed 2: high-cardinality connections (2,200) and DNS (600) with shared timestamps
    let bulk_flows: Vec<FlowRecord> = (0..2200u32)
        .map(|i| {
            let mut tn = TargetNames {
                available: true,
                ..Default::default()
            };
            tn.sni.name = Some(if i % 11 == 0 {
                format!("needle-{i}.bulk.example")
            } else {
                format!("bulk-{i}.service.example")
            });
            FlowRecord {
                generation: 9,
                owner: 1,
                slot: 100 + i,
                incarnation: 2,
                sequence: 1000 + u64::from(i),
                first_seen: 1,
                last_seen: 2,
                activity_utc_us: base_us - u64::from(i / 8) * 1000,
                ended: true,
                uid: 30000 + (i % 50),
                network: 1,
                family: 4,
                protocol: if i % 2 == 0 { 6 } else { 17 },
                ports: [41000 + (i % 5000) as u16, 443],
                addresses: vec![10, 1, (i / 256) as u8, (i % 256) as u8, 93, 184, 216, 34],
                attribution: [
                    Attribution {
                        valid: true,
                        segment: 1,
                        activity_utc_us: base_us - u64::from(i / 8) * 1000,
                        policy_generation: 9,
                        policy_revision: 1,
                        policy_hash: 7,
                        uid: 30000 + (i % 50),
                        winner: 90000 + u64::from(i % 7),
                        name: format!("BulkRule-{}", i % 7),
                        declared_action: if i % 9 == 0 { 2 } else { 1 },
                        actual_action: if i % 9 == 0 { 2 } else { 1 },
                        ..Default::default()
                    },
                    Attribution::default(),
                ],
                target_names: Some(tn),
                ..Default::default()
            }
        })
        .collect();
    store.consume(&bulk_flows, base_us + 10_000).unwrap();

    let bulk_dns: Vec<DnsRecord> = (0..600u32)
        .map(|i| DnsRecord {
            generation: 9,
            owner: 0,
            token: u64::from(i) + 1,
            activity_utc_us: base_us - u64::from(i / 5) * 1000,
            uid: 40000 + (i % 10),
            network: 1,
            slot: u32::MAX,
            id: i as u16,
            qtype: 28,
            qclass: 1,
            source_port: 51000 + i as u16,
            resolver_port: 53,
            family: if i % 3 == 0 { 6 } else { 4 },
            protocol: 17,
            direction: 3,
            actual_action: if i % 5 == 0 { 2 } else { 1 },
            domain_available: true,
            stage: 1,
            source_address: if i % 3 == 0 {
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]
            } else {
                [10, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            },
            resolver_address: if i % 3 == 0 {
                [0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11]
            } else {
                [8, 8, 8, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            },
            rule_name: if i % 5 == 0 {
                "DnsBlockMixed".into()
            } else {
                "DnsAllowRule".into()
            },
            name: format!("q-{i}.{}", if i % 4 == 0 { "Alpha.Example" } else { "Beta.Example" }),
            ..Default::default()
        })
        .collect();
    store.consume_dns(&bulk_dns, base_us + 10_000).unwrap();

    // Brute-force oracle using the original sort + activity_matches semantics.
    let oracle = |store: &ObservationStore,
                  kind: ActivityKind,
                  keyword: Option<&str>,
                  offset: usize,
                  limit: usize|
     -> (usize, Vec<ActivityItem>) {
        let kw = keyword.unwrap_or("").trim().to_ascii_lowercase();
        let now = store.state.meta.retention_watermark_us;
        let mut items: Vec<ActivityItem> = match kind {
            ActivityKind::Connections => {
                let mut rows: Vec<_> = store.state.recent.iter().collect();
                rows.sort_unstable_by_key(|(key, row)| {
                    (
                        store.detail_age(
                            row.first_end_us.unwrap_or(now),
                            row.first_end_clock.as_ref(),
                            now,
                        ),
                        std::cmp::Reverse(*key),
                    )
                });
                rows.into_iter()
                    .map(|(k, b)| store.flow_activity_item(k, b))
                    .filter(|item| activity_matches(item, &kw))
                    .collect()
            }
            ActivityKind::Dns => {
                let mut rows: Vec<_> = store.state.dns.iter().collect();
                rows.sort_unstable_by_key(|(key, row)| {
                    (
                        store.detail_age(row.received_us, row.received_clock.as_ref(), now),
                        std::cmp::Reverse(*key),
                    )
                });
                rows.into_iter()
                    .map(|(k, s)| dns_activity_item(k, s))
                    .filter(|item| activity_matches(item, &kw))
                    .collect()
            }
        };
        let total = items.len();
        let start = offset.min(total);
        let end = start.saturating_add(limit).min(total);
        let slice = items.drain(start..end).collect();
        (total, slice)
    };

    // Check empty-keyword pagination across first/middle/last/OOB pages + tie-breaking
    for (offset, limit) in [
        (0, 5),
        (5, 7),
        (0, 50),
        (1000, 100),
        (2180, 100),
        (2212, 25),
        (5000, 25),
    ] {
        let page = store.query_activity_page(
            &ActivityPageParams {
                kind: ActivityKind::Connections,
                keyword: None,
                subject: None,
                l7_protocol: None,
                offset,
                limit,
            },
            "live_store",
        );
        let (expected_total, expected_items) =
            oracle(&store, ActivityKind::Connections, None, offset, limit);
        assert_eq!(page.total, expected_total, "offset={offset}");
        assert_eq!(page.items, expected_items, "offset={offset}");
        assert_eq!(page.has_more, offset.saturating_add(page.items.len()) < expected_total);
    }

    // Check every keyword search dimension against brute-force oracle
    for kw in [
        "CatalogLookupRule",
        "deniedtargetfallback",
        "2001:db8::1",
        "198.51.100.2",
        "8445",
        "20004",
        "icmpv6",
        "DROP",
        "测试",
        "NEEDLE-",
        "nonexistent-term",
    ] {
        for (offset, limit) in [(0, 10), (15, 20), (500, 10)] {
            let page = store.query_activity_page(
                &ActivityPageParams {
                    kind: ActivityKind::Connections,
                    keyword: Some(kw.into()),
                    subject: None,
                    l7_protocol: None,
                    offset,
                    limit,
                },
                "live_store",
            );
            let (expected_total, expected_items) =
                oracle(&store, ActivityKind::Connections, Some(kw), offset, limit);
            assert_eq!(page.total, expected_total, "kw={kw} offset={offset}");
            assert_eq!(page.items, expected_items, "kw={kw} offset={offset}");
        }
    }

    // Check DNS empty-keyword, keyword, IPv6, rule_name, OOB, tie-breaking
    for kw in [None, Some("ALPHA.EXAMPLE"), Some("dnsblockmixed"), Some("2606:4700::1111"), Some("40003")] {
        for (offset, limit) in [(0, 25), (40, 30), (600, 10)] {
            let page = store.query_activity_page(
                &ActivityPageParams {
                    kind: ActivityKind::Dns,
                    keyword: kw.map(str::to_owned),
                    subject: None,
                    l7_protocol: None,
                    offset,
                    limit,
                },
                "live_store",
            );
            let (expected_total, expected_items) =
                oracle(&store, ActivityKind::Dns, kw, offset, limit);
            assert_eq!(page.total, expected_total, "dns kw={kw:?} offset={offset}");
            assert_eq!(page.items, expected_items, "dns kw={kw:?} offset={offset}");
        }
    }

    // Verify live vs stopped (saved) consistency
    let live_conn = store.query_activity_page(
        &ActivityPageParams {
            kind: ActivityKind::Connections,
            keyword: Some("CatalogLookupRule".into()),
            subject: None,
            l7_protocol: None,
            offset: 0,
            limit: 25,
        },
        "live_store",
    );
    assert_eq!(live_conn.total, 1);
    assert_eq!(
        live_conn.items[0].rule_name.as_deref(),
        Some("CatalogLookupRule")
    );
    let live_dns = store.query_activity_page(
        &ActivityPageParams {
            kind: ActivityKind::Dns,
            keyword: Some("alpha.example".into()),
            subject: None,
            l7_protocol: None,
            offset: 10,
            limit: 25,
        },
        "live_store",
    );

    store.flush().unwrap();
    store.close().unwrap();
    drop(store);

    let saved_conn = ObservationStore::query_saved_activity_page(
        &path,
        &ActivityPageParams {
            kind: ActivityKind::Connections,
            keyword: Some("CatalogLookupRule".into()),
            subject: None,
            l7_protocol: None,
            offset: 0,
            limit: 25,
        },
    )
    .unwrap();
    assert_eq!(saved_conn.total, live_conn.total);
    assert_eq!(saved_conn.items, live_conn.items);
    assert_eq!(saved_conn.source, "saved_store");

    let saved_dns = ObservationStore::query_saved_activity_page(
        &path,
        &ActivityPageParams {
            kind: ActivityKind::Dns,
            keyword: Some("alpha.example".into()),
            subject: None,
            l7_protocol: None,
            offset: 10,
            limit: 25,
        },
    )
    .unwrap();
    assert_eq!(saved_dns.total, live_dns.total);
    assert_eq!(saved_dns.items, live_dns.items);

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn schema_v1_migrates_losslessly_to_v2_and_supports_subject_46bit_and_scope_queries() {
    use sakamoto_product_observation::activity::{ActivityKind, ActivityPageParams};
    use sakamoto_product_observation::{
        fnv1a64_subject_id, Attribution, FlowRecord, SUBJECT_KIND_APP, SUBJECT_KIND_DEVICE,
    };

    let root = std::env::temp_dir().join(format!(
        "sakamoto-obs-v1-to-v2-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("obs.json");

    // 1. Seed a genuine schema=1 SQLite database with legacy uid-keyed rows.
    let minute = 1_700_000_040u64;
    {
        let db = rusqlite::Connection::open(path.with_extension("sqlite3")).unwrap();
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE observation (kind INTEGER NOT NULL, key TEXT NOT NULL, value BLOB NOT NULL, PRIMARY KEY (kind, key)) WITHOUT ROWID;",
        )
        .unwrap();
        let counts = Counts { packets: [5, 3], bytes: [500, 300] };
        let mut meta = State::default().meta;
        meta.schema = 1;
        meta.totals = counts;
        meta.retention_watermark_us = (minute + 60) * 1_000_000;
        db.execute(
            "INSERT INTO observation(kind, key, value) VALUES (0, '', ?1)",
            rusqlite::params![serde_json::to_vec(&meta).unwrap()],
        )
        .unwrap();
        db.execute(
            "INSERT INTO observation(kind, key, value) VALUES (3, ?1, ?2)",
            rusqlite::params![format!("{minute:020}"), serde_json::to_vec(&counts).unwrap()],
        )
        .unwrap();
        // Legacy v1 ApplicationWindow without subject/subject_id fields
        let legacy_app = serde_json::json!({
            "minute": minute,
            "uid": 10150u32,
            "actual_action": 1u8,
            "counts": counts,
        });
        db.execute(
            "INSERT INTO observation(kind, key, value) VALUES (4, ?1, ?2)",
            rusqlite::params![
                format!("{minute:020}:10150:1"),
                serde_json::to_vec(&legacy_app).unwrap()
            ],
        )
        .unwrap();
        let legacy_proto = serde_json::json!({
            "minute": minute,
            "uid": 10150u32,
            "actual_action": 1u8,
            "layer": "l4",
            "protocol_id": 6u32,
            "key": "tcp",
            "counts": counts,
        });
        db.execute(
            "INSERT INTO observation(kind, key, value) VALUES (7, ?1, ?2)",
            rusqlite::params![
                format!("{minute:020}:10150:1:l4:6"),
                serde_json::to_vec(&legacy_proto).unwrap()
            ],
        )
        .unwrap();
        let legacy_l7 = serde_json::json!({
            "minute": minute,
            "uid": 10150u32,
            "actual_action": 1u8,
            "layer": "l7_none",
            "protocol_id": 0u32,
            "key": "",
            "counts": counts,
        });
        db.execute(
            "INSERT INTO observation(kind, key, value) VALUES (7, ?1, ?2)",
            rusqlite::params![
                format!("{minute:020}:10150:1:l7_none:0"),
                serde_json::to_vec(&legacy_l7).unwrap()
            ],
        )
        .unwrap();
    }

    // 2. Open with uid->subject map: must auto-migrate schema 1 -> 2 losslessly.
    let mut uid_map = HashMap::new();
    uid_map.insert(10150u32, "android.app:com.example.browser".to_string());
    let mut store = ObservationStore::open_with_subjects(&path, None, &uid_map).unwrap();
    let expected_sid = fnv1a64_subject_id("android.app:com.example.browser");
    let expected_key = format!("{minute:020}:android.app:com.example.browser:1");
    assert_eq!(store.state.meta.schema, OBSERVATION_STORE_SCHEMA);
    let migrated_app = store
        .state
        .applications
        .get(&expected_key)
        .expect("migrated application window key");
    assert_eq!(migrated_app.subject, "android.app:com.example.browser");
    assert_eq!(migrated_app.subject_id, expected_sid);
    assert_eq!(migrated_app.raw_uid, Some(10150));
    assert_eq!(migrated_app.counts.packets, [5, 3]);
    assert_eq!(migrated_app.counts.bytes, [500, 300]);

    // 3. Ingest a flow carrying 46-bit L7 protocol (tls=bit2, wireguard=bit11, websocket=bit42)
    //    + ECH (bit43) + QUICv2 (bit44) + gRPC (bit45) + scope drop reason,
    //    plus a FORWARD flow attributed to device.ip:192.168.1.50.
    let bitmap_46 = (1u64 << 2) | (1u64 << 11) | (1u64 << 42) | (1u64 << 43) | (1u64 << 44) | (1u64 << 45);
    let flow_ts = (minute + 65) * 1_000_000;
    store.begin_generation(7).unwrap();
    let mut tn = sakamoto_product_observation::TargetNames::default();
    tn.available = true;
    tn.sni.name = Some("api.example.com".into());
    let app_rec = FlowRecord {
        generation: 7,
        slot: 1,
        sequence: 1,
        uid: 10150,
        subject_id: expected_sid,
        subject_kind: SUBJECT_KIND_APP,
        network: 1,
        family: 4,
        protocol: 6,
        origin_device_direction: 3,
        ended: true,
        incarnation: 101,
        packets: [10, 8],
        bytes: [1000, 800],
        activity_utc_us: flow_ts,
        ports: [51000, 443],
        addresses: vec![10, 0, 0, 2, 93, 184, 216, 34],
        attribution: [
            Attribution {
                valid: true,
                segment: 1,
                activity_utc_us: flow_ts,
                policy_generation: 7,
                policy_revision: 1,
                policy_hash: 11,
                winner: 65537,
                uid: 10150,
                subject_kind: SUBJECT_KIND_APP,
                network: 1,
                declared_action: 1,
                actual_action: 2,
                mode: 0,
                scope_id: 7,
                protocol_set: bitmap_46,
                protocols_available: true,
                scope_drop_reason: 1,
                name: "limit-wireguard-ech".into(),
                ..Default::default()
            },
            Attribution::default(),
        ],
        target_names: Some(tn),
        ..Default::default()
    };

    let fwd_ts = (minute + 66) * 1_000_000;
    let fwd_subject = "device.ip:192.168.1.50";
    let fwd_rec = FlowRecord {
        generation: 7,
        slot: 2,
        sequence: 1,
        uid: u32::MAX,
        subject_id: fnv1a64_subject_id(fwd_subject),
        subject_kind: SUBJECT_KIND_DEVICE,
        network: 1,
        family: 4,
        protocol: 17,
        origin_device_direction: 2,
        ended: true,
        incarnation: 102,
        packets: [4, 0],
        bytes: [400, 0],
        activity_utc_us: fwd_ts,
        ports: [55000, 443],
        addresses: vec![192, 168, 1, 50, 1, 1, 1, 1],
        attribution: [
            Attribution {
                valid: true,
                segment: 1,
                activity_utc_us: fwd_ts,
                policy_generation: 7,
                policy_revision: 1,
                policy_hash: 11,
                uid: u32::MAX,
                subject_kind: SUBJECT_KIND_DEVICE,
                network: 1,
                declared_action: 1,
                actual_action: 1,
                mode: 0,
                protocol_set: 1u64 << 11,
                protocols_available: true,
                ..Default::default()
            },
            Attribution::default(),
        ],
        ..Default::default()
    };
    store.consume(&[app_rec, fwd_rec], fwd_ts).unwrap();
    store.flush().unwrap();

    // Filter by subject and by L7 protocol / ECH signal
    let by_subject = store.query_activity_page(
        &ActivityPageParams {
            kind: ActivityKind::Connections,
            keyword: None,
            subject: Some("android.app:com.example.browser".into()),
            l7_protocol: Some("ech".into()),
            offset: 0,
            limit: 10,
        },
        "live_store",
    );
    assert_eq!(by_subject.schema, OBSERVATION_STORE_SCHEMA);
    assert_eq!(by_subject.total, 1);
    let item = &by_subject.items[0];
    assert_eq!(item.subject, "android.app:com.example.browser");
    assert_eq!(item.subject_id, expected_sid);
    assert_eq!(item.raw_uid, Some(10150));
    assert!(item.l7_protocols.contains(&"tls".to_string()));
    assert!(item.l7_protocols.contains(&"wireguard".to_string()));
    assert!(item.l7_protocols.contains(&"websocket".to_string()));
    assert!(item.ech_seen);
    assert!(item.quic_v2_seen);
    assert!(item.grpc_seen);
    assert_eq!(item.scope_id, Some(7));
    assert_eq!(item.scope_drop_reason.as_deref(), Some("rate_limited"));

    let by_device = store.query_activity_page(
        &ActivityPageParams {
            kind: ActivityKind::Connections,
            keyword: None,
            subject: Some("device.ip:192.168.1.50".into()),
            l7_protocol: Some("wireguard".into()),
            offset: 0,
            limit: 10,
        },
        "live_store",
    );
    assert_eq!(by_device.total, 1);
    assert_eq!(by_device.items[0].subject, "device.ip:192.168.1.50");
    assert_eq!(by_device.items[0].raw_uid, None);

    // Reopen from disk and verify schema=2 persisted cleanly
    store.close().unwrap();
    drop(store);
    let saved = ObservationStore::query_saved(&path).unwrap();
    assert_eq!(saved["schema"].as_u64(), Some(2));
    assert!(saved["application_windows"]
        .as_object()
        .unwrap()
        .contains_key(&expected_key));

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn r1_forward_two_lan_devices_same_rule_keep_distinct_rule_windows_and_override_consistent() {
    let root = std::env::temp_dir().join(format!("r1-fwd-rule-windows-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("store.sqlite");
    let mut store = ObservationStore::open(&path).unwrap();

    let ts = 1_700_000_000_000_000u64;
    let make_fwd = |lan_ip: [u8; 4], slot: u32| {
        let subj = format!(
            "device.ip:{}.{}.{}.{}",
            lan_ip[0], lan_ip[1], lan_ip[2], lan_ip[3]
        );
        FlowRecord {
            generation: 1,
            slot,
            sequence: 1,
            incarnation: u64::from(slot),
            family: 4,
            protocol: 6,
            origin_device_direction: 4, // FORWARD
            uid: u32::MAX,
            subject_id: fnv1a64_subject_id(&subj),
            subject_kind: SUBJECT_KIND_DEVICE,
            addresses: vec![lan_ip[0], lan_ip[1], lan_ip[2], lan_ip[3], 1, 1, 1, 1],
            ports: [51000, 443],
            packets: [2, 0],
            bytes: [200, 0],
            ended: true,
            activity_utc_us: ts,
            attribution: [
                Attribution {
                    valid: true,
                    segment: 1,
                    activity_utc_us: ts,
                    policy_generation: 1,
                    policy_revision: 1,
                    policy_hash: 42,
                    winner: 100,
                    uid: u32::MAX,
                    declared_action: 2,
                    actual_action: 2,
                    subject_kind: SUBJECT_KIND_DEVICE,
                    name: "shared-lan-rule".into(),
                    ..Default::default()
                },
                Attribution::default(),
            ],
            ..Default::default()
        }
    };

    store
        .consume(
            &[
                make_fwd([192, 168, 1, 10], 101),
                make_fwd([192, 168, 1, 11], 102),
            ],
            ts,
        )
        .unwrap();
    store.flush().unwrap();

    // Two LAN devices hitting the exact same rule MUST have 2 distinct RuleWindow entries
    assert_eq!(store.state.rules.len(), 2);
    let subjects: std::collections::BTreeSet<String> = store
        .state
        .rules
        .values()
        .map(|w| w.attribution.subject.clone())
        .collect();
    assert!(subjects.contains("device.ip:192.168.1.10"));
    assert!(subjects.contains("device.ip:192.168.1.11"));

    // Verify resolve_record_subject honors uid_override != record.uid and returns matching fnv1a64
    let mut rec = FlowRecord::default();
    rec.uid = 1000;
    rec.subject_id = fnv1a64_subject_id("linux.app:org.example.orig");
    rec.subject_kind = 1; // SUBJECT_KIND_APP
    let (over_subj, over_sid, over_raw) = store.resolve_record_subject(&rec, Some(2000));
    let expected_subj = default_uid_subject(2000);
    assert_eq!(over_subj, expected_subj);
    assert_eq!(over_sid, fnv1a64_subject_id(&expected_subj));
    assert_eq!(over_raw, Some(2000));

    // Verify validate_state rejects malformed short/non-numeric window keys without panicking
    let mut bad_state = store.state.clone();
    let sample_app = store.state.applications.values().next().cloned().unwrap();
    bad_state.applications.insert("short".into(), sample_app);
    assert!(ObservationStore::validate_state(&bad_state).is_err());

    let mut bad_rule_state = store.state.clone();
    let sample_rule = store.state.rules.values().next().cloned().unwrap();
    bad_rule_state
        .rules
        .insert("0000000000000000000x:bad".into(), sample_rule);
    assert!(ObservationStore::validate_state(&bad_rule_state).is_err());

    store.close().unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn same_subject_across_distinct_uids_ingests_rolls_up_and_projects_without_panic() {
    let root = std::env::temp_dir().join(format!("r2-cross-uid-same-subject-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("store.sqlite");
    let mut store = ObservationStore::open(&path).unwrap();

    let canonical = "android.app:com.example.multiuser".to_string();
    let sid = fnv1a64_subject_id(&canonical);
    store.register_subjects([(sid, canonical.clone())]);

    let ts = 1_700_000_040_000_000u64; // aligned cleanly inside an hour
    let make_record = |uid: u32, slot: u32, ts_us: u64| FlowRecord {
        generation: 1,
        slot,
        sequence: 1,
        incarnation: u64::from(slot),
        uid,
        subject_id: sid,
        subject_kind: 1,
        network: 1,
        family: 4,
        protocol: 6,
        origin_device_direction: 3,
        addresses: vec![10, 0, 0, 2, 1, 1, 1, 1],
        ports: [50000 + (slot as u16), 443],
        packets: [3, 2],
        bytes: [300, 200],
        ended: true,
        activity_utc_us: ts_us,
        attribution: [
            Attribution {
                valid: true,
                segment: 1,
                activity_utc_us: ts_us,
                policy_generation: 1,
                policy_revision: 1,
                policy_hash: 77,
                winner: 42,
                uid,
                declared_action: 2,
                actual_action: 2,
                subject_kind: 1,
                name: "multiuser-rule".into(),
                ..Default::default()
            },
            Attribution::default(),
        ],
        ..Default::default()
    };

    // 1. Two distinct UIDs resolving to the same canonical subject in the same minute
    //    AND in a second minute within the same hour:
    store
        .consume(
            &[
                make_record(10150, 1, ts),
                make_record(1010150, 2, ts),
                make_record(10150, 3, ts + 60_000_000),
            ],
            ts + 60_000_000,
        )
        .unwrap();
    store.flush().unwrap();

    // First minute has 2 cross-UID flows -> harmonized uid == u32::MAX;
    // Second minute has 1 flow from uid 10150 -> keeps uid == 10150.
    assert_eq!(store.state.rules.len(), 2);
    let min0 = (ts / 1_000_000 / 60) * 60;
    let min1 = ((ts + 60_000_000) / 1_000_000 / 60) * 60;
    let r0 = store
        .state
        .rules
        .values()
        .find(|w| w.minute == min0)
        .unwrap();
    assert_eq!(r0.attribution.subject, canonical);
    assert_eq!(r0.attribution.subject_id, sid);
    assert_eq!(r0.attribution.uid, u32::MAX);
    assert_eq!(r0.counts.packets, [6, 0]);

    // 2. Simulate an in-progress minutes->hours rollup where hours already holds a RuleWindow
    //    with uid == 1010150 and minutes holds min1 with uid == 10150 for the SAME canonical subject.
    //    query() invokes projected_tier_query -> WindowSet::merge -> MUST NOT panic!
    let hour0 = (min0 / 3600) * 3600;
    let mut existing_hour_rule = store
        .state
        .rules
        .values()
        .find(|w| w.minute == min1)
        .unwrap()
        .clone();
    existing_hour_rule.minute = hour0;
    existing_hour_rule.attribution.uid = 1010150;
    let hkey = rule_window_key(
        hour0,
        &existing_hour_rule.attribution.subject,
        existing_hour_rule.attribution.subject_id,
        existing_hour_rule.attribution.network,
        existing_hour_rule.attribution.policy_generation,
        existing_hour_rule.attribution.policy_revision,
        existing_hour_rule.attribution.policy_hash,
        existing_hour_rule.attribution.winner,
        existing_hour_rule.attribution.mode,
        existing_hour_rule.attribution.declared_action,
        existing_hour_rule.attribution.actual_action,
    );
    store.state.hours.rules.insert(hkey, existing_hour_rule);
    store.state.meta.transition = Some(RetentionTransition::Rollup {
        from: 3,
        to: 9,
        start: min1,
    });

    let q = store.query();
    let hours_rules = q["hour_windows"]["rule_windows"]
        .as_object()
        .expect("hour_windows rule_windows object");
    assert_eq!(hours_rules.len(), 1);
    let rolled = hours_rules.values().next().unwrap();
    assert_eq!(rolled["attribution"]["subject"], canonical);
    assert_eq!(rolled["attribution"]["uid"], u32::MAX);

    // Also test direct WindowSet::merge across distinct UIDs
    let mut dst_ws = WindowSet::default();
    let mut src_a = WindowSet::default();
    let mut src_b = WindowSet::default();
    let mut win_a = store.state.rules.values().find(|w| w.minute == min1).unwrap().clone();
    win_a.attribution.uid = 10150;
    let mut win_b = win_a.clone();
    win_b.attribution.uid = 1010150;
    src_a.rules.insert("k".into(), win_a);
    src_b.rules.insert("k".into(), win_b);
    dst_ws.merge(&src_a, hour0).unwrap();
    dst_ws.merge(&src_b, hour0).unwrap();
    assert_eq!(dst_ws.rules.len(), 1);
    assert_eq!(dst_ws.rules.values().next().unwrap().attribution.uid, u32::MAX);

    // Clear synthetic transition, flush & reopen to verify validate_state passes
    store.state.meta.transition = None;
    store.state.hours.rules.clear();
    store.close().unwrap();
    drop(store);
    let mut reopened = ObservationStore::open(&path).unwrap();
    assert_eq!(reopened.state.rules.len(), 2);
    reopened.close().unwrap();
    drop(reopened);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn max_length_subject_with_extreme_numeric_fields_stays_within_192b_sqlite_limit() {
    let root = std::env::temp_dir().join(format!("r2-192b-key-bound-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("store.sqlite");
    let mut store = ObservationStore::open(&path).unwrap();

    // 160-byte canonical subject (MAX_SUBJECT_LEN)
    let long_subject = format!("android.app:{}", "a".repeat(160 - "android.app:".len()));
    assert_eq!(long_subject.len(), 160);
    let sid = fnv1a64_subject_id(&long_subject);
    store.register_subjects([(sid, long_subject.clone())]);

    // Verify key length invariants at u64::MAX / u32::MAX extremes
    let max_app_key = app_window_key(u64::MAX, &long_subject, sid, u8::MAX);
    let max_proto_key = protocol_window_key(
        u64::MAX,
        &long_subject,
        sid,
        u8::MAX,
        ProtocolLayer::L7Unavailable,
        u32::MAX,
    );
    let max_rule_key = rule_window_key(
        u64::MAX,
        &long_subject,
        sid,
        u32::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        1,
        3,
        3,
    );
    assert!(
        max_app_key.len() <= 192,
        "app_window_key exceeded 192B: {}",
        max_app_key.len()
    );
    assert!(
        max_proto_key.len() <= 192,
        "protocol_window_key exceeded 192B: {}",
        max_proto_key.len()
    );
    assert!(
        max_rule_key.len() <= 192,
        "rule_window_key exceeded 192B: {}",
        max_rule_key.len()
    );

    // Full SQLite persistence + reopen round-trip with 160B subject and u64::MAX hash/gen/rev
    let ts = 1_700_000_000_000_000u64;
    let rec = FlowRecord {
        generation: 1,
        slot: 99,
        sequence: 1,
        incarnation: 99,
        uid: 10150,
        subject_id: sid,
        subject_kind: 1,
        network: u32::MAX,
        family: 4,
        protocol: 6,
        origin_device_direction: 3,
        addresses: vec![10, 0, 0, 2, 1, 1, 1, 1],
        ports: [51000, 443],
        packets: [1, 0],
        bytes: [120, 0],
        ended: false,
        activity_utc_us: ts,
        attribution: [
            Attribution {
                valid: true,
                segment: 1,
                activity_utc_us: ts,
                policy_generation: u64::MAX,
                policy_revision: u64::MAX,
                policy_hash: u64::MAX,
                winner: u64::MAX,
                uid: 10150,
                declared_action: 2,
                actual_action: 2,
                subject_kind: 1,
                name: "extreme-long-subject-rule".into(),
                ..Default::default()
            },
            Attribution::default(),
        ],
        ..Default::default()
    };
    store.consume(&[rec], ts).unwrap();
    store.flush().unwrap();
    assert_eq!(store.state.rules.len(), 1);
    let stored_rule_key = store.state.rules.keys().next().unwrap();
    assert!(stored_rule_key.len() <= 192);

    store.close().unwrap();
    drop(store);
    let mut reopened = ObservationStore::open(&path).unwrap();
    assert_eq!(reopened.state.rules.len(), 1);
    assert_eq!(
        reopened
            .state
            .rules
            .values()
            .next()
            .unwrap()
            .attribution
            .subject,
        long_subject
    );
    reopened.close().unwrap();
    drop(reopened);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn forward_wan_to_lan_reply_block_attributes_lan_device_ip_and_validate_state_checks_exact_keys() {
    let root = std::env::temp_dir().join(format!("r2-forward-reply-and-validate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("store.sqlite");
    let mut store = ObservationStore::open(&path).unwrap();
    let ts = 1_700_000_000_000_000u64;

    // FORWARD WAN->LAN reply packet: src_ip = 1.1.1.1 (WAN), dst_ip = 192.168.1.50 (LAN)
    // C dataplane sets subject_kind = SUBJECT_KIND_DEVICE (3) and subject_id = fnv1a64("device.ip:192.168.1.50").
    let lan_subject = "device.ip:192.168.1.50";
    let lan_sid = fnv1a64_subject_id(lan_subject);
    let rec = FlowRecord {
        generation: 1,
        slot: 501,
        sequence: 1,
        incarnation: 501,
        uid: u32::MAX,
        subject_id: lan_sid,
        subject_kind: SUBJECT_KIND_DEVICE,
        network: 1,
        family: 4,
        protocol: 6,
        origin_device_direction: 4, // FORWARD
        addresses: vec![1, 1, 1, 1, 192, 168, 1, 50],
        ports: [443, 52000],
        packets: [1, 0],
        bytes: [80, 0],
        ended: true,
        activity_utc_us: ts,
        attribution: [
            Attribution {
                valid: true,
                segment: 1,
                activity_utc_us: ts,
                policy_generation: 1,
                policy_revision: 1,
                policy_hash: 11,
                winner: 55,
                uid: u32::MAX,
                declared_action: 2,
                actual_action: 2,
                subject_kind: SUBJECT_KIND_DEVICE,
                name: "fwd-reply-block".into(),
                ..Default::default()
            },
            Attribution::default(),
        ],
        ..Default::default()
    };

    let (resolved_subj, resolved_sid, resolved_raw) = store.resolve_record_subject(&rec, None);
    assert_eq!(
        resolved_subj, lan_subject,
        "WAN->LAN FORWARD reply must attribute to LAN dst_ip, not WAN src_ip"
    );
    assert_eq!(resolved_sid, lan_sid);
    assert_eq!(resolved_raw, None);

    store.consume(&[rec], ts).unwrap();
    store.flush().unwrap();
    let app_win = store.state.applications.values().next().unwrap();
    assert_eq!(app_win.subject, lan_subject);
    assert_eq!(app_win.subject_id, lan_sid);

    // Exact key validation checks for applications & rules
    let mut mismatched_app_key = store.state.clone();
    let (_, win) = mismatched_app_key.applications.pop_first().unwrap();
    let wrong_key = app_window_key(
        win.minute,
        "linux.uid:99999",
        fnv1a64_subject_id("linux.uid:99999"),
        win.actual_action,
    );
    mismatched_app_key.applications.insert(wrong_key, win);
    assert!(ObservationStore::validate_state(&mismatched_app_key).is_err());

    let mut invalid_rule_action = store.state.clone();
    let (_, mut rwin) = invalid_rule_action.rules.pop_first().unwrap();
    rwin.attribution.actual_action = 9;
    let rkey = rule_window_key(
        rwin.minute,
        &rwin.attribution.subject,
        rwin.attribution.subject_id,
        rwin.attribution.network,
        rwin.attribution.policy_generation,
        rwin.attribution.policy_revision,
        rwin.attribution.policy_hash,
        rwin.attribution.winner,
        rwin.attribution.mode,
        rwin.attribution.declared_action,
        rwin.attribution.actual_action,
    );
    invalid_rule_action.rules.insert(rkey, rwin);
    assert!(ObservationStore::validate_state(&invalid_rule_action).is_err());

    let mut invalid_rule_mode = store.state.clone();
    let (_, mut rwin2) = invalid_rule_mode.rules.pop_first().unwrap();
    rwin2.attribution.mode = 2;
    let rkey2 = rule_window_key(
        rwin2.minute,
        &rwin2.attribution.subject,
        rwin2.attribution.subject_id,
        rwin2.attribution.network,
        rwin2.attribution.policy_generation,
        rwin2.attribution.policy_revision,
        rwin2.attribution.policy_hash,
        rwin2.attribution.winner,
        rwin2.attribution.mode,
        rwin2.attribution.declared_action,
        rwin2.attribution.actual_action,
    );
    invalid_rule_mode.rules.insert(rkey2, rwin2);
    assert!(ObservationStore::validate_state(&invalid_rule_mode).is_err());

    store.close().unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn resource_scope_drops_accepted_and_batch_isolates_invalid_records() {
    let root = std::env::temp_dir().join(format!("skm35-scope-batch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("overall.json");
    let mut store = ObservationStore::open(&path).unwrap();
    let ts = 1_700_000_120_000_000u64;

    // 1. Real Resource Scope drops for all scope_drop_reason in 1..=5
    //    (declared_action = 1 ALLOW, actual_action = 2 DROP, mode = 0).
    let mut scope_batch = Vec::new();
    for reason in 1u8..=5 {
        scope_batch.push(FlowRecord {
            generation: 1,
            slot: 100 + u32::from(reason),
            sequence: 1,
            incarnation: 100 + u64::from(reason),
            uid: 1000,
            network: 1,
            family: 4,
            protocol: 6,
            addresses: vec![10, 0, 0, 2, 1, 1, 1, 1],
            ports: [40000 + u16::from(reason), 443],
            packets: [2, 0],
            bytes: [160, 0],
            ended: true,
            blocked: true,
            end_reason: 2,
            activity_utc_us: ts,
            attribution: [
                Attribution {
                    valid: true,
                    segment: 1,
                    activity_utc_us: ts,
                    policy_generation: 1,
                    policy_revision: 1,
                    policy_hash: 99,
                    winner: if reason == 1 { 0 } else { 65537 },
                    uid: 1000,
                    declared_action: 1, // ALLOW
                    actual_action: 2,   // DROP by resource scope
                    mode: 0,
                    scope_id: 7,
                    scope_drop_reason: reason,
                    name: if reason == 1 { String::new() } else { "allow-with-scope".into() },
                    ..Default::default()
                },
                Attribution::default(),
            ],
            ..Default::default()
        });
    }
    store.consume(&scope_batch, ts).unwrap();
    assert_eq!(store.state.meta.rejected, 0);
    assert_eq!(store.state.meta.totals.packets, [10, 0]);

    // 1b. OBSERVE mode (mode == 1) with Resource Scope drop (declared_action == 2,
    //     actual_action == 2, scope_drop_reason in 1..=5) MUST be accepted to match C datapath.
    let mut observe_scope_drop = FlowRecord {
        generation: 1,
        slot: 199,
        sequence: 1,
        incarnation: 199,
        uid: 1000,
        network: 1,
        family: 4,
        protocol: 6,
        addresses: vec![10, 0, 0, 2, 1, 1, 1, 1],
        ports: [51199, 443],
        packets: [2, 0],
        bytes: [160, 0],
        ended: true,
        activity_utc_us: ts + 500,
        attribution: [
            Attribution {
                valid: true,
                segment: 1,
                activity_utc_us: ts + 500,
                policy_generation: 1,
                policy_revision: 1,
                policy_hash: 99,
                winner: 65540,
                uid: 1000,
                declared_action: 2,
                actual_action: 2,
                mode: 1,
                scope_id: 7,
                scope_drop_reason: 3,
                name: "observe-scope-drop".into(),
                ..Default::default()
            },
            Attribution::default(),
        ],
        ..Default::default()
    };
    store.consume(&[observe_scope_drop.clone()], ts + 500).unwrap();
    assert_eq!(store.state.meta.rejected, 0);
    assert_eq!(store.state.meta.totals.packets, [12, 0]);

    // 1c. scope_drop_reason == 5 (INVALID) with scope_id == 0 (ALLOW -> DROP) MUST be accepted.
    let mut invalid_scope_drop = observe_scope_drop.clone();
    invalid_scope_drop.slot = 198;
    invalid_scope_drop.incarnation = 198;
    invalid_scope_drop.packets = [2, 0];
    invalid_scope_drop.bytes = [200, 0];
    invalid_scope_drop.attribution[0].mode = 0;
    invalid_scope_drop.attribution[0].declared_action = 1;
    invalid_scope_drop.attribution[0].actual_action = 2;
    invalid_scope_drop.attribution[0].scope_id = 0;
    invalid_scope_drop.attribution[0].scope_drop_reason = 5;
    invalid_scope_drop.attribution[0].winner = 65541;
    invalid_scope_drop.attribution[0].name = "invalid-scope-drop".into();
    store.consume(&[invalid_scope_drop], ts + 600).unwrap();
    assert_eq!(store.state.meta.rejected, 0);
    assert_eq!(store.state.meta.totals.packets, [14, 0]);

    // 2. Mixed batch:
    //    [good_before, bad_action_no_scope, bad_scope_allow_malformed,
    //     bad_enforce_drop_with_scope, bad_scope_reason1_zero_id,
    //     bad_start_packets, bad_rule_ref_conflict, good_after]
    //    Bad records (including observation_rule_reference_conflict) must be rejected
    //    individually without dropping good_before or good_after!
    let make_good = |slot: u32| FlowRecord {
        generation: 1,
        slot,
        sequence: 1,
        incarnation: u64::from(slot),
        uid: 1000,
        network: 1,
        family: 4,
        protocol: 6,
        addresses: vec![10, 0, 0, 2, 8, 8, 8, 8],
        ports: [50000 + slot as u16, 443],
        packets: [3, 0],
        bytes: [240, 0],
        ended: true,
        activity_utc_us: ts + 1000,
        attribution: [
            Attribution {
                valid: true,
                segment: 1,
                activity_utc_us: ts + 1000,
                policy_generation: 1,
                policy_revision: 1,
                policy_hash: 99,
                winner: 65538,
                uid: 1000,
                declared_action: 1,
                actual_action: 1,
                mode: 0,
                name: "allow-ok".into(),
                ..Default::default()
            },
            Attribution::default(),
        ],
        ..Default::default()
    };

    let mut bad_no_scope = make_good(202);
    bad_no_scope.attribution[0].actual_action = 2; // declared=1, actual=2, scope_drop_reason=0 -> illegal!

    // Malformed: scope_drop_reason != 0 with actual_action == 1 (ALLOW) -> MUST be rejected!
    let mut bad_scope_allow = make_good(203);
    bad_scope_allow.attribution[0].scope_id = 7;
    bad_scope_allow.attribution[0].scope_drop_reason = 2;
    bad_scope_allow.attribution[0].actual_action = 1;

    // Malformed: ENFORCE (mode==0) declared_action==2 (DROP) never runs enforce_scope_set -> MUST reject!
    let mut bad_enforce_drop_scope = make_good(207);
    bad_enforce_drop_scope.attribution[0].mode = 0;
    bad_enforce_drop_scope.attribution[0].declared_action = 2;
    bad_enforce_drop_scope.attribution[0].actual_action = 2;
    bad_enforce_drop_scope.attribution[0].scope_id = 7;
    bad_enforce_drop_scope.attribution[0].scope_drop_reason = 1;

    // Malformed: scope_drop_reason in 1..=4 requires non-zero scope_id -> MUST reject!
    let mut bad_scope_zero_id = make_good(208);
    bad_scope_zero_id.attribution[0].mode = 0;
    bad_scope_zero_id.attribution[0].declared_action = 1;
    bad_scope_zero_id.attribution[0].actual_action = 2;
    bad_scope_zero_id.attribution[0].scope_id = 0;
    bad_scope_zero_id.attribution[0].scope_drop_reason = 1;

    let mut bad_start_packets = make_good(204);
    bad_start_packets.attribution[0].start_packets = 99; // exceeds record.packets[0]=3!

    // Rule reference conflict: same winner/key in same minute as make_good(201), conflicting name!
    let mut bad_rule_conflict = make_good(206);
    bad_rule_conflict.attribution[0].name = "conflicting-rule-name".into();

    // Silence unused-mut lint on observe_scope_drop
    observe_scope_drop.slot = 199;

    let mixed = vec![
        make_good(201),
        bad_no_scope,
        bad_scope_allow,
        bad_enforce_drop_scope,
        bad_scope_zero_id,
        bad_start_packets,
        bad_rule_conflict,
        make_good(205),
    ];
    let gaps_before = store.state.meta.gaps;
    store.consume(&mixed, ts + 2000).unwrap();
    assert_eq!(store.state.meta.rejected, 6, "all 6 invalid/conflicting records rejected");
    assert_eq!(store.state.meta.gaps, gaps_before + 6);
    assert_eq!(
        store.state.meta.totals.packets,
        [20, 0],
        "both good_before (3) and good_after (3) must be persisted alongside scope drops (14)"
    );
    assert!(store.save_error.is_none(), "bad records must not poison save_error");
    store.flush().unwrap();
    store.close().unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn dns_persists_subject_and_readonly_query_never_creates_lock_and_byte_bounds_enforced() {
    use sakamoto_product_observation::activity::{ActivityKind, ActivityPageParams};
    use sakamoto_product_observation::dns_observation::DnsRecord;
    use std::os::unix::fs::PermissionsExt;

    let root = std::env::temp_dir().join(format!("skm35-store-p1-11-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("overall.json");
    let ts = 1_700_000_240_000_000u64;

    let mut uid_map = HashMap::new();
    uid_map.insert(1000u32, "linux.app:org.mozilla.firefox".to_string());
    let mut store = ObservationStore::open_with_boot_count_and_subjects(&path, None, &uid_map).unwrap();
    store.begin_generation(1).unwrap();

    // 1. Persist DNS record with resolved subject from uid_directory.
    let dns = DnsRecord {
        generation: 1,
        owner: 0,
        token: 42,
        incarnation: 0,
        activity_utc_us: ts,
        uid: 1000,
        network: 1,
        slot: u32::MAX,
        id: 101,
        query_flags: 0x0100,
        qtype: 1,
        qclass: 1,
        source_port: 54321,
        resolver_port: 53,
        family: 4,
        protocol: 17,
        direction: 3,
        availability: 9,
        caller: 1,
        coverage: 1,
        declared_action: 1,
        actual_action: 1,
        domain_available: true,
        stage: 1,
        source_address: [10, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        resolver_address: [1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        rule_name: "dns_allow".into(),
        name: "example.com".into(),
        ..Default::default()
    };
    store.consume_dns(&[dns], ts).unwrap();

    // 2. Persist a large Baseline row (> 4096 bytes, <= 8192 bytes) and ensure flush + reopen succeed.
    let big_flow = FlowRecord {
        generation: 1,
        slot: 777,
        sequence: 1,
        incarnation: 777,
        uid: 1000,
        network: 1,
        family: 4,
        protocol: 6,
        addresses: vec![10, 0, 0, 2, 93, 184, 216, 34],
        ports: [51111, 443],
        packets: [10, 10],
        bytes: [1000, 1000],
        ended: false,
        activity_utc_us: ts,
        attribution: [
            Attribution {
                valid: true,
                segment: 1,
                activity_utc_us: ts,
                policy_generation: 1,
                policy_revision: 1,
                policy_hash: 77,
                winner: 65537,
                uid: 1000,
                declared_action: 1,
                actual_action: 1,
                name: "a".repeat(63),
                ..Default::default()
            },
            Attribution {
                valid: true,
                segment: 1,
                activity_utc_us: ts,
                policy_generation: 1,
                policy_revision: 1,
                policy_hash: 77,
                winner: 65538,
                uid: 1000,
                declared_action: 1,
                actual_action: 1,
                name: "b".repeat(63),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    store.consume(&[big_flow], ts).unwrap();
    store.flush().unwrap();
    store.close().unwrap();
    drop(store);

    // Manually insert a valid 5000-byte baseline payload (between 4096 and 8192) to verify 8192B bound.
    let db_path = path.with_extension("sqlite3");
    {
        let db = rusqlite::Connection::open(&db_path).unwrap();
        let existing: Vec<u8> = db
            .query_row("SELECT value FROM observation WHERE kind=1 LIMIT 1", [], |r| r.get(0))
            .unwrap();
        let mut padded = existing.clone();
        // Pad trailing JSON whitespace to ~5000 bytes (valid JSON, > 4096B, < 8192B)
        padded.resize(5000, b' ');
        db.execute(
            "UPDATE observation SET value=?1 WHERE kind=1",
            rusqlite::params![padded],
        )
        .unwrap();
    }

    // 3. Remove `.lock` file: `query_saved_activity_page` MUST succeed without creating `.lock`,
    //    AND MUST read back the persisted DNS subject even with empty uid_directory!
    let lock_path = path.with_extension("lock");
    let _ = std::fs::remove_file(&lock_path);
    let page = ObservationStore::query_saved_activity_page(
        &path,
        &ActivityPageParams {
            kind: ActivityKind::Dns,
            ..Default::default()
        },
    )
    .expect("read-only query must succeed without .lock and with >4096B baseline");
    assert!(!lock_path.exists(), "read-only query MUST NOT create .lock file");
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].subject, "linux.app:org.mozilla.firefox");

    // Also verify read-only directory (0o500) works when SQLite does not need WAL -shm creation.
    {
        let db = rusqlite::Connection::open(&db_path).unwrap();
        db.execute_batch("PRAGMA journal_mode=DELETE;").unwrap();
    }
    let _ = std::fs::remove_file(&lock_path);
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o500)).unwrap();
    let page_ro = ObservationStore::query_saved_activity_page(
        &path,
        &ActivityPageParams {
            kind: ActivityKind::Dns,
            ..Default::default()
        },
    )
    .expect("read-only query must succeed on 0500 read-only dir");
    assert!(!lock_path.exists(), "read-only query on 0500 dir MUST NOT create .lock");
    assert_eq!(page_ro.items[0].subject, "linux.app:org.mozilla.firefox");

    // Restore write permission for negative byte-length check tests.
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

    // 4. Multi-byte UTF-8 key: 70 chars of 3-byte UTF-8 = 210 bytes (> 192B, < 192 chars).
    //    SQLite byte-length check MUST reject with observation_store_bounds!
    {
        let db = rusqlite::Connection::open(&db_path).unwrap();
        let utf8_key = "中".repeat(70);
        assert!(utf8_key.chars().count() < 192 && utf8_key.len() > 192);
        db.execute(
            "INSERT INTO observation(kind, key, value) VALUES(4, ?1, X'7B7D')",
            rusqlite::params![utf8_key],
        )
        .unwrap();
    }
    assert_eq!(
        ObservationStore::query_saved(&path).unwrap_err(),
        "observation_store_bounds"
    );

    // Clean up bad UTF-8 key and verify >8192B baseline is also rejected.
    {
        let db = rusqlite::Connection::open(&db_path).unwrap();
        db.execute("DELETE FROM observation WHERE kind=4", []).unwrap();
        let over_8192 = vec![b' '; 8193];
        db.execute(
            "UPDATE observation SET value=?1 WHERE kind=1",
            rusqlite::params![over_8192],
        )
        .unwrap();
    }
    assert_eq!(
        ObservationStore::query_saved(&path).unwrap_err(),
        "observation_store_bounds"
    );

    std::fs::remove_dir_all(root).unwrap();
}
