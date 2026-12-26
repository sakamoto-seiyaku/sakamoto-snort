use super::*;

impl ObservationStore {
    fn projected_tier_query(&self, from: i32, to: i32, start: u64,
        target_start: u64) -> serde_json::Value {
        let target = if to == 9 { &self.state.hours } else { &self.state.days };
        let width = if to == 9 { 3600 } else { 86400 };
        let (source_totals, source_unknown, source_apps, source_rules, source_protocols) =
            self.state.views(from);
        let limit = if width == 3600 { MAX_QUERY_HOURS } else { MAX_QUERY_DAYS };
        let mut projected = WindowSet {
            totals: target.totals.iter().rev().take(limit).map(|(key, row)| (*key, *row)).collect(),
            unknown: target.unknown.iter().rev().take(limit).map(|(key, row)| (*key, *row)).collect(),
            applications: target.applications.iter().rev().take(limit)
                .map(|(key, row)| (key.clone(), row.clone())).collect(),
            rules: target.rules.iter().rev().take(limit)
                .map(|(key, row)| (key.clone(), row.clone())).collect(),
            protocols: target.protocols.iter().rev().take(limit)
                .map(|(key, row)| (key.clone(), row.clone())).collect(),
        };
        let source = WindowSet {
            totals: source_totals.get(&start).map(|counts|
                [(start, *counts)].into()).unwrap_or_default(),
            unknown: source_unknown.get(&start).map(|counts|
                [(start, *counts)].into()).unwrap_or_default(),
            applications: latest_rows_at(source_apps, start, limit),
            rules: latest_rows_at(source_rules, start, limit),
            protocols: latest_rows_at(source_protocols, start, limit),
        };
        projected.merge(&source, target_start).expect("validated rollup projection");
        // A visible protocol can have an application denominator that falls
        // outside the separately bounded application projection. Reconstruct
        // each denominator from the full physical tiers: a transition-target
        // row combines its source bucket with the target bucket exactly once;
        // every older visible row keeps its own target-window denominator.
        let denominator_keys: BTreeSet<_> = projected.protocols.values().map(|row|
            (row.minute, row.subject.clone(), row.subject_id, row.actual_action)).collect();
        for (minute, subject, subject_id, action) in denominator_keys {
            let app_key = app_window_key(minute, &subject, subject_id, action);
            let complete = if minute == target_start {
                let source_key = app_window_key(start, &subject, subject_id, action);
                match source_apps.get(&source_key) {
                    Some(source_app) => merged_application(
                        target.applications.get(&app_key), source_app, target_start)
                        .expect("validated protocol denominator"),
                    None => target.applications.get(&app_key).cloned()
                        .expect("validated protocol denominator"),
                }
            } else {
                target.applications.get(&app_key).cloned()
                    .expect("validated protocol denominator")
            };
            projected.applications.insert(app_key, complete);
        }
        let overall_count = target.totals.len() + usize::from(source_totals.contains_key(&start))
            - usize::from(source_totals.contains_key(&start) && target.totals.contains_key(&target_start));
        let unknown_count = target.unknown.len() + usize::from(source_unknown.contains_key(&start))
            - usize::from(source_unknown.contains_key(&start) && target.unknown.contains_key(&target_start));
        let application_count = target.applications.len() + count_rows_at(source_apps, start)
            - overlapping_rows(source_apps, &target.applications, start, target_start);
        let rule_count = target.rules.len() + count_rows_at(source_rules, start)
            - overlapping_rows(source_rules, &target.rules, start, target_start);
        let protocol_count = target.protocols.len() + count_rows_at(source_protocols, start)
            - overlapping_rows(source_protocols, &target.protocols, start, target_start);
        let mut response = projected.query(&self.state.rule_names, width, None);
        response["counts"] = serde_json::json!({"overall":overall_count,
            "attribution_unknown":unknown_count,"applications":application_count,
            "rules":rule_count,"protocols":protocol_count});
        response["truncated"] = (overall_count > limit || unknown_count > limit
            || application_count > limit || rule_count > limit || protocol_count > limit).into();
        response
    }
    pub fn query(&self) -> serde_json::Value {
        // Fixed bounded response from maintained counters, never a raw-record
        // rescan. A sparse query can span more than 48 hours; report its bounds.
        let hidden_start = match self.state.meta.transition {
            Some(RetentionTransition::Rollup { from: 3, to: 9, start }) => Some(start),
            _ => None,
        };
        let hidden_hour = match self.state.meta.transition {
            Some(RetentionTransition::Rollup { from: 9, to: 14, start }) => Some(start),
            _ => None,
        };
        let hidden_day = match self.state.meta.transition {
            Some(RetentionTransition::EvictDay { start }) => Some(start),
            _ => None,
        };
        let hidden_prefix = hidden_start.map(|start| format!("{start:020}:"));
        let minutes: BTreeMap<_, _> = self
            .state
            .minutes
            .iter()
            .rev()
            .filter(|(key, _)| Some(**key) != hidden_start)
            .take(MAX_QUERY_MINUTES)
            .collect();
        let unknown_minutes: BTreeMap<_, _> = self
            .state
            .unknown_minutes
            .iter()
            .rev()
            .filter(|(key, _)| Some(**key) != hidden_start)
            .take(MAX_QUERY_MINUTES)
            .collect();
        let applications: BTreeMap<_, _> = self
            .state
            .applications
            .iter()
            .rev()
            .filter(|(key, _)| hidden_prefix.as_ref().is_none_or(|prefix| !key.starts_with(prefix)))
            .take(MAX_QUERY_MINUTES)
            .collect();
        let rules: BTreeMap<_, _> = self.state.rules.iter().rev()
            .filter(|(key, _)| hidden_prefix.as_ref().is_none_or(|prefix| !key.starts_with(prefix)))
            .take(MAX_QUERY_MINUTES)
            .map(|(key, window)| {
                let mut row = serde_json::to_value(window).expect("stored rule window");
                row["interpretation"] = rule_interpretation(
                    window.attribution.winner, &window.attribution.name,
                    &self.state.rule_names, window.attribution.actual_action, true);
                (key, row)
            }).collect();
        let protocols: BTreeMap<_, _> = self.state.protocols.iter().rev()
            .filter(|(key, _)| hidden_prefix.as_ref().is_none_or(|prefix| !key.starts_with(prefix)))
            .take(MAX_QUERY_MINUTES)
            .map(|(key, window)| {
                let app_key = app_window_key(window.minute, &window.subject, window.subject_id, window.actual_action);
                let denominator = &self.state.applications[&app_key].counts;
                (key, serde_json::json!({
                    "minute": window.minute, "uid": window.uid,
                    "subject": window.subject, "subject_id": window.subject_id,
                    "actual_action": window.actual_action, "layer": window.layer,
                    "protocol_id": window.protocol_id, "key": window.key,
                    "counts": window.counts, "denominator": denominator,
                    "share": protocol_share(&window.counts, denominator),
                }))
            }).collect();
        let now = self.state.meta.retention_watermark_us;
        let mut recent_rows: Vec<_> = self.state.recent.iter().collect();
        recent_rows.sort_unstable_by_key(|(key, row)| (
            self.detail_age(row.first_end_us.unwrap_or(now), row.first_end_clock.as_ref(), now),
            std::cmp::Reverse(*key)));
        let recent: BTreeMap<_, _> = recent_rows.into_iter().take(128)
            .map(|(key, baseline)| {
                let mut row = serde_json::to_value(baseline).expect("stored recent observation");
                for side in 0..2 {
                    let a = &baseline.record.attribution[side];
                    let mut interpretation = rule_interpretation(
                        a.winner, &a.name, &self.state.rule_names, a.actual_action, a.valid);
                    interpretation["scope"] = "last_directional_segment".into();
                    interpretation["segment_counts"] = if a.valid {
                        serde_json::json!({
                            "packets": baseline.record.packets[side].saturating_sub(a.start_packets),
                            "bytes": baseline.record.bytes[side].saturating_sub(a.start_bytes),
                        })
                    } else {
                        serde_json::Value::Null
                    };
                    row["record"]["attribution"][side]["interpretation"] = interpretation;
                }
                (key, row)
            }).collect();
        let mut response = serde_json::json!({ "schema": self.state.meta.schema, "storage": "sqlite", "visibility": "live_including_pending",
            "persistence": { "packets": self.committed.totals.packets, "bytes": self.committed.totals.bytes,
                "accepted": self.committed.accepted, "pending_rows": self.dirty.len(), "pending": self.dirty.meta || self.dirty.len() != 0,
                "maintenance_pending": self.maintenance_pending,
                "commits": self.commits, "checkpoints": self.checkpoints, "error": self.save_error,
                "wal_peak_bytes": self.wal_peak_bytes },
            "limits": { "dirty_rows": MAX_DIRTY, "baselines": MAX_BASELINES, "recent": MAX_RECENT,
                "minutes": MAX_MINUTES, "database_bytes": DATABASE_LIMIT, "budget_bytes": STORAGE_BUDGET },
            "packets": self.state.meta.totals.packets, "bytes": self.state.meta.totals.bytes,
            "application_windows": applications, "rule_windows": rules,
            "attribution_unknown": self.state.meta.attribution_unknown,
            "attribution_unknown_minutes": unknown_minutes,
            "legacy_unattributed": self.state.meta.legacy_unattributed,
            "unknown_minute_count": self.state.unknown_minutes.len(),
            "unknown_query_truncated": self.state.unknown_minutes.len() > MAX_QUERY_MINUTES,
            "application_window_count": self.state.applications.len(), "rule_window_count": self.state.rules.len(),
            "effect_query_limit": MAX_QUERY_MINUTES, "effect_window_limit": MAX_EFFECT_WINDOWS,
            "application_query_truncated": self.state.applications.len() > MAX_QUERY_MINUTES,
            "rule_query_truncated": self.state.rules.len() > MAX_QUERY_MINUTES,
            "minutes": minutes, "ended": self.state.meta.ended, "recent": recent,
            "recent_count": self.state.recent.len(), "recent_query_limit": 128,
            "minute_query_limit": MAX_QUERY_MINUTES,
            "minute_query_truncated": self.state.minutes.len() > MAX_QUERY_MINUTES,
            "stored_minute_count": self.state.minutes.len(),
            "baselines": self.state.baselines.len(), "accepted": self.state.meta.accepted,
            "rejected": self.state.meta.rejected, "save_error": self.save_error,
            "coverage": { "scope": "observed_flows", "incomplete": self.state.meta.gaps != 0 || self.uncertain,
                "attribution_incomplete": self.state.meta.attribution_unknown.packets != [0; 2] || self.state.meta.attribution_unknown.bytes != [0; 2],
                "gaps": self.state.meta.gaps, "recoveries": self.state.meta.recoveries,
                "clock_changes": self.state.meta.clock_changes,
                "first_activity_us": self.state.meta.first_activity_us,
                "last_activity_us": self.state.meta.last_activity_us },
            "open_session": self.state.meta.open_session, "legacy_input_limit_bytes": MAX_SNAPSHOT });
        response["recent_query_truncated"] = (self.state.recent.len() > 128).into();
        // Root packet tokens advance independently per lane. Their numeric
        // order cannot select the newest decisions across owners/lanes.
        let mut dns_recent: Vec<_> = self.state.dns.iter().collect();
        let now = self.state.meta.retention_watermark_us;
        dns_recent.sort_unstable_by_key(|(key, row)|
            (self.detail_age(row.received_us, row.received_clock.as_ref(), now), std::cmp::Reverse(*key)));
        let dns_recent: BTreeMap<_, _> = dns_recent.into_iter().take(128).collect();
        response["dns"] = serde_json::json!({
            "scope": "root_vpn_dns_query_response_and_proxy_delivery", "recent": dns_recent,
            "accepted": self.state.meta.dns_accepted, "rejected": self.state.meta.dns_rejected,
            "unknown_caller": self.state.meta.dns_unknown_caller,
            "incomplete_message": self.state.meta.dns_incomplete,
            "evicted": self.state.meta.dns_evicted,
            "retained_count": self.state.dns.len(), "retained_limit": MAX_DNS_RECENT,
            "query_limit": 128, "query_truncated": self.state.dns.len() > 128,
            "detail_age_us": self.limits.end_age_us,
            "delivery_scope": "policy_intent_only",
        });
        response["persistence"]["dns_accepted"] = self.committed.dns_accepted.into();
        response["limits"]["dns_recent"] = MAX_DNS_RECENT.into();
        response["protocol_windows"] = serde_json::json!(protocols);
        response["limits"]["minute_age_us"] = self.limits.minute_age_us.into();
        response["limits"]["hour_age_us"] = self.limits.hour_age_us.into();
        response["limits"]["day_age_us"] = self.limits.day_age_us.into();
        response["limits"]["end_age_us"] = self.limits.end_age_us.into();
        response["limits"]["scaled_test"] = self.scaled_test.into();
        response["limits"]["clock_offset_us"] = self.limits.clock_offset_us.into();
        response["limits"]["budget_bytes"] = self.limits.budget_bytes.into();
        response["limits"]["flush_rows"] = self.flush_rows().into();
        response["coverage"]["evicted"] = serde_json::json!(self.state.meta.evicted);
        response["coverage"]["retention_watermark_us"] = self.state.meta.retention_watermark_us.into();
        response["coverage"]["retention_clock_held"] = self.clock_held.into();
        response["coverage"]["detail_age_clock"] = serde_json::json!({
            "scope": "same_boot_elapsed_realtime_with_guarded_legacy_fallback",
            "monotonic_available": self.receipt_now.is_some(),
            "dns_fallback_rows": self.state.dns.values().filter(|row|
                !self.comparable_receipt(row.received_clock.as_ref())).count(),
            "ended_fallback_rows": self.state.recent.values().filter(|row|
                !self.comparable_receipt(row.first_end_clock.as_ref())).count(),
        });
        response["coverage"]["incomplete"] = (self.state.meta.gaps != 0 || self.uncertain
            || self.state.meta.evicted.packets != [0; 2] || self.state.meta.evicted.bytes != [0; 2]).into();
        response["hour_windows"] = match self.state.meta.transition {
            Some(RetentionTransition::Rollup { from: 3, to: 9, start }) =>
                self.projected_tier_query(3, 9, start, start / 3600 * 3600),
            _ => self.state.hours.query(&self.state.rule_names, 3600, hidden_hour),
        };
        response["day_windows"] = match self.state.meta.transition {
            Some(RetentionTransition::Rollup { from: 9, to: 14, start }) =>
                self.projected_tier_query(9, 14, start, start / 86400 * 86400),
            _ => self.state.days.query(&self.state.rule_names, 86400, hidden_day),
        };
        response["retention_transition"] = serde_json::json!(self.state.meta.transition);
        response["protocol_window_count"] = self.state.protocols.len().into();
        response["protocol_query_truncated"] =
            (self.state.protocols.len() > MAX_QUERY_MINUTES).into();
        if let Some(hidden) = hidden_start {
            let visible = self.state.minutes.len() - usize::from(self.state.minutes.contains_key(&hidden));
            let unknown = self.state.unknown_minutes.len()
                - usize::from(self.state.unknown_minutes.contains_key(&hidden));
            let applications = self.state.applications.len() - count_rows_at(&self.state.applications, hidden);
            let rules = self.state.rules.len() - count_rows_at(&self.state.rules, hidden);
            let protocols = self.state.protocols.len() - count_rows_at(&self.state.protocols, hidden);
            response["stored_minute_count"] = visible.into();
            response["minute_query_truncated"] = (visible > MAX_QUERY_MINUTES).into();
            response["unknown_minute_count"] = unknown.into();
            response["unknown_query_truncated"] = (unknown > MAX_QUERY_MINUTES).into();
            response["application_window_count"] = applications.into();
            response["application_query_truncated"] = (applications > MAX_QUERY_MINUTES).into();
            response["rule_window_count"] = rules.into();
            response["rule_query_truncated"] = (rules > MAX_QUERY_MINUTES).into();
            response["protocol_window_count"] = protocols.into();
            response["protocol_query_truncated"] = (protocols > MAX_QUERY_MINUTES).into();
        }
        response["storage_space"] = self.storage_space();
        let mut retained_first = [self.state.minutes.keys().find(|key| Some(**key) != hidden_start).copied(),
            self.state.hours.totals.keys().find(|key| Some(**key) != hidden_hour).copied(),
            self.state.days.totals.keys().find(|key| Some(**key) != hidden_day).copied()];
        let mut retained_last = [self.state.minutes.keys().rev().find(|key| Some(**key) != hidden_start).copied(),
            self.state.hours.totals.keys().rev().find(|key| Some(**key) != hidden_hour).copied(),
            self.state.days.totals.keys().rev().find(|key| Some(**key) != hidden_day).copied()];
        if let Some(RetentionTransition::Rollup { from: 3, start, .. }) = self.state.meta.transition {
            retained_first[1] = Some(retained_first[1].map_or(start / 3600 * 3600,
                |old| old.min(start / 3600 * 3600)));
            retained_last[1] = Some(retained_last[1].map_or(start / 3600 * 3600,
                |old| old.max(start / 3600 * 3600)));
        }
        if let Some(RetentionTransition::Rollup { from: 9, start, .. }) = self.state.meta.transition {
            retained_first[2] = Some(retained_first[2].map_or(start / 86400 * 86400,
                |old| old.min(start / 86400 * 86400)));
            retained_last[2] = Some(retained_last[2].map_or(start / 86400 * 86400,
                |old| old.max(start / 86400 * 86400)));
        }
        let first = retained_first
            .into_iter().flatten().min();
        let last = retained_last
            .into_iter().flatten().max();
        response["coverage"]["retained_first_bucket_utc_sec"] = serde_json::json!(first);
        response["coverage"]["retained_last_bucket_utc_sec"] = serde_json::json!(last);
        response["end_marker_count"] = serde_json::json!(self.state.end_markers.len());
        response["rule_metadata_count"] = serde_json::json!(self.state.rule_names.len());
        response["rule_metadata_conflicts"] = serde_json::json!(
            self.state.rule_names.values().filter(|name| name.is_none()).count());
        response["rule_metadata_association_misses"] =
            serde_json::json!(self.state.meta.rule_metadata_association_misses);
        response["coverage"]["rule_metadata_incomplete"] = serde_json::json!(
            self.state.meta.rule_metadata_association_misses != 0
                || self.state.rule_names.values().any(|name| name.is_none()));
        response["l4_unknown"] = serde_json::json!(self.state.meta.l4_unknown);
        response["l7_unknown"] = serde_json::json!(self.state.meta.l7_unknown);
        response["legacy_protocol_unavailable"] =
            serde_json::json!(self.state.meta.legacy_protocol_unavailable);
        response["coverage"]["protocol_incomplete"] = serde_json::json!(
            self.state.meta.l4_unknown.packets != [0; 2]
                || self.state.meta.l4_unknown.bytes != [0; 2]
                || self.state.meta.l7_unknown.packets != [0; 2]
                || self.state.meta.l7_unknown.bytes != [0; 2]
        );
        response["blocked"] = serde_json::json!({
            "packets": self.state.meta.blocked_totals.packets,
            "bytes": self.state.meta.blocked_totals.bytes,
            "ended": self.state.meta.blocked_ended,
        });
        response
    }

}
