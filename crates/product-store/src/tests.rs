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
    let err = ObservationStore::open_mode(&bad_schema, None, true)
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
        })
        .unwrap();
        for i in 0..=MAX_DNS_RECENT {
            stmt.execute(rusqlite::params![format!("dns-{i:05}"), &encoded])
                .unwrap();
        }
        drop(stmt);
        tx.commit().unwrap();
    }
    let err = ObservationStore::open_mode(&over_cap, None, true)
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
            offset: 10,
            limit: 25,
        },
    )
    .unwrap();
    assert_eq!(saved_dns.total, live_dns.total);
    assert_eq!(saved_dns.items, live_dns.items);

    std::fs::remove_dir_all(root).unwrap();
}
