use super::*;

impl ObservationStore {
    fn oldest_dns(&self) -> Option<(&String, &DnsStored)> {
        let now = self.state.meta.retention_watermark_us;
        self.state.dns.iter().max_by_key(|(key, row)|
            (self.detail_age(row.received_us, row.received_clock.as_ref(), now), std::cmp::Reverse(*key)))
    }

    pub(super) fn oldest_recent(&self) -> Option<(&String, &Baseline)> {
        let now = self.state.meta.retention_watermark_us;
        self.state.recent.iter().max_by_key(|(key, row)|
            (self.detail_age(row.first_end_us.unwrap_or(now), row.first_end_clock.as_ref(), now), std::cmp::Reverse(*key)))
    }

    pub(super) fn detail_age(&self, received_us: u64, receipt: Option<&ReceiptClock>, now: u64) -> u64 {
        if let (Some(current), Some(receipt)) = (&self.receipt_now, receipt) {
            if current.boot_id == receipt.boot_id && current.uptime_us >= receipt.uptime_us {
                return current.uptime_us - receipt.uptime_us;
            }
        }
        // Legacy rows, unavailable clocks and a different boot retain the
        // guarded historical time mapping. Query reports this weaker boundary.
        now.saturating_sub(received_us)
    }

    pub(super) fn comparable_receipt(&self, receipt: Option<&ReceiptClock>) -> bool {
        matches!((&self.receipt_now, receipt), (Some(current), Some(receipt))
            if current.boot_id == receipt.boot_id && current.uptime_us >= receipt.uptime_us)
    }

    pub(super) fn expire_oldest_dns(&mut self) {
        if let Some((key, _)) = self.oldest_dns() {
            let key = key.clone();
            self.state.dns.remove(&key);
            self.dirty.dns.insert(key);
            self.state.meta.dns_evicted = self.state.meta.dns_evicted.saturating_add(1);
            self.dirty.meta = true;
        }
    }
    pub(super) fn next_tier_step_dirty_bound(&self, base: i32, start: u64, eviction: bool) -> usize {
        let (_, _, apps, _, protocols) = self.state.views(base);
        if let Some((_, app)) = first_at(apps, start) {
            let prefix = format!(
                "{start:020}:{}:{}:",
                subject_key_part(&app.subject, app.subject_id),
                app.actual_action
            );
            let protocols = protocols.range(prefix.clone()..)
                .take_while(|(key, _)| key.starts_with(&prefix))
                .filter(|(_, row)| row.subject == app.subject && row.actual_action == app.actual_action)
                .take(MAX_PROTOCOLS_PER_APP_BUCKET + 1).count();
            (1 + protocols) * if eviction { 1 } else { 2 }
        } else if eviction { 1 } else { 2 }
    }

    pub(super) fn dirty_room_for(&self, additional: usize) -> bool {
        self.dirty.len().saturating_add(additional) <= MAX_DIRTY
    }
    pub(super) fn discard_day_step(&mut self, start: u64) -> Result<bool, String> {
        let transition = RetentionTransition::EvictDay { start };
        if self.state.meta.transition.is_some_and(|current| current != transition) {
            return Err("observation_retention_transition_busy".into());
        }
        if self.state.meta.transition.is_none() {
            let total = *self.state.days.totals.get(&start)
                .ok_or("observation_eviction_missing_total")?;
            let unknown = self.state.days.unknown.get(&start).copied().unwrap_or_default();
            let attributed = total.difference(&unknown)?;
            self.state.meta.evicted.add(&total)?;
            self.state.meta.evicted_unknown.add(&unknown)?;
            self.state.meta.evicted_attributed.add(&attributed)?;
            self.state.meta.transition = Some(transition);
            self.dirty.meta = true;
        }
        let (_, _, apps, rules, protocols) = self.state.views(14);
        if let Some((key, app)) = first_at(apps, start) {
            let prefix = format!(
                "{start:020}:{}:{}:",
                subject_key_part(&app.subject, app.subject_id),
                app.actual_action
            );
            let protocol_rows: Vec<_> = protocols.range(prefix.clone()..)
                .take_while(|(key, _)| key.starts_with(&prefix))
                .filter(|(_, row)| row.subject == app.subject && row.actual_action == app.actual_action)
                .take(MAX_PROTOCOLS_PER_APP_BUCKET + 1)
                .map(|(key, row)| (key.clone(), row.clone())).collect();
            if protocol_rows.len() > MAX_PROTOCOLS_PER_APP_BUCKET {
                return Err("observation_rollup_protocol_group_capacity".into());
            }
            let mut l4 = self.state.meta.evicted_l4;
            for (_, row) in &protocol_rows {
                if row.layer == ProtocolLayer::L4 { l4.add(&row.counts)?; }
            }
            {
                let (_, _, apps, _, protocols) = self.state.views_mut(14);
                apps.remove(&key);
                for (key, _) in &protocol_rows { protocols.remove(key); }
            }
            self.state.meta.evicted_l4 = l4;
            self.dirty.mark(15, &key);
            for (key, _) in protocol_rows { self.dirty.mark(18, &key); }
            return Ok(true);
        }
        if first_at(protocols, start).is_some() {
            return Err("observation_rollup_orphan_protocol".into());
        }
        if let Some((key, _)) = first_at(rules, start) {
            self.state.views_mut(14).3.remove(&key);
            self.dirty.mark(16, &key);
            return Ok(true);
        }
        let (totals, unknown, _, _, _) = self.state.views(14);
        if unknown.contains_key(&start) {
            self.state.views_mut(14).1.remove(&start);
            self.dirty.mark(17, &start.to_string());
            return Ok(true);
        }
        if totals.contains_key(&start) {
            self.state.views_mut(14).0.remove(&start);
            self.dirty.mark(14, &start.to_string());
            self.state.meta.transition = None;
            return Ok(true);
        }
        Ok(false)
    }
    pub(super) fn rollup_step(&mut self, from: i32, to: i32, start: u64,
        divisor: u64) -> Result<bool, String> {
        let transition = RetentionTransition::Rollup { from, to, start };
        if self.state.meta.transition.is_some_and(|current| current != transition) {
            return Err("observation_retention_transition_busy".into());
        }
        if self.state.meta.transition.is_none() {
            self.state.meta.transition = Some(transition);
            self.dirty.meta = true;
        }
        let target_start = start / divisor * divisor;
        let (_, _, source_apps, source_rules, source_protocols) = self.state.views(from);
        if let Some((key, app)) = first_at(source_apps, start) {
            let source_prefix = format!(
                "{start:020}:{}:{}:",
                subject_key_part(&app.subject, app.subject_id),
                app.actual_action
            );
            let protocol_rows: Vec<_> = source_protocols.range(source_prefix.clone()..)
                .take_while(|(key, _)| key.starts_with(&source_prefix))
                .filter(|(_, row)| row.subject == app.subject && row.actual_action == app.actual_action)
                .take(MAX_PROTOCOLS_PER_APP_BUCKET + 1)
                .map(|(key, row)| (key.clone(), row.clone())).collect();
            if protocol_rows.len() > MAX_PROTOCOLS_PER_APP_BUCKET {
                return Err("observation_rollup_protocol_group_capacity".into());
            }
            let target_key = rekey(target_start, &key);
            let (_, _, target_apps, _, target_protocols) = self.state.views(to);
            if target_apps.len() >= MAX_EFFECT_WINDOWS && !target_apps.contains_key(&target_key) {
                return Err("observation_rollup_target_capacity".into());
            }
            let target_app = merged_application(target_apps.get(&target_key), &app, target_start)?;
            let mut target_protocol_rows = Vec::with_capacity(protocol_rows.len());
            let mut added = 0;
            for (source_key, row) in &protocol_rows {
                let target_key = rekey(target_start, source_key);
                if !target_protocols.contains_key(&target_key) { added += 1; }
                let target_row = merged_protocol(target_protocols.get(&target_key), row, target_start)?;
                target_protocol_rows.push((source_key.clone(), target_key, target_row));
            }
            if target_protocols.len() + added > MAX_PROTOCOL_WINDOWS {
                return Err("observation_rollup_target_capacity".into());
            }
            {
                let (_, _, apps, _, protocols) = self.state.views_mut(to);
                apps.insert(target_key.clone(), target_app);
                for (_, key, row) in &target_protocol_rows { protocols.insert(key.clone(), row.clone()); }
            }
            self.dirty.mark(to + 1, &target_key);
            for (_, key, _) in &target_protocol_rows { self.dirty.mark(to + 4, key); }
            {
                let (_, _, apps, _, protocols) = self.state.views_mut(from);
                apps.remove(&key);
                for (key, _, _) in &target_protocol_rows { protocols.remove(key); }
            }
            self.dirty.mark(from + 1, &key);
            for (key, _, _) in target_protocol_rows { self.dirty.mark(from + 4, &key); }
            return Ok(true);
        }
        if first_at(source_protocols, start).is_some() {
            return Err("observation_rollup_orphan_protocol".into());
        }
        if let Some((key, rule)) = first_at(source_rules, start) {
            let target_key = rekey(target_start, &key);
            let (_, _, _, target_rules, _) = self.state.views(to);
            if target_rules.len() >= MAX_EFFECT_WINDOWS && !target_rules.contains_key(&target_key) {
                return Err("observation_rollup_target_capacity".into());
            }
            let target_row = merged_rule(target_rules.get(&target_key), &rule, target_start)?;
            self.state.views_mut(to).3.insert(target_key.clone(), target_row);
            self.state.views_mut(from).3.remove(&key);
            self.dirty.mark(to + 2, &target_key);
            self.dirty.mark(from + 2, &key);
            return Ok(true);
        }
        let (source_totals, source_unknown, _, _, _) = self.state.views(from);
        if let Some(&counts) = source_unknown.get(&start) {
            let (target_totals, target_unknown, _, _, _) = self.state.views(to);
            let _ = target_totals;
            if target_unknown.len() >= MAX_MINUTES && !target_unknown.contains_key(&target_start) {
                return Err("observation_rollup_target_capacity".into());
            }
            let mut target = target_unknown.get(&target_start).copied().unwrap_or_default();
            target.add(&counts)?;
            self.state.views_mut(to).1.insert(target_start, target);
            self.state.views_mut(from).1.remove(&start);
            self.dirty.mark(to + 3, &target_start.to_string());
            self.dirty.mark(from + 3, &start.to_string());
            return Ok(true);
        }
        if let Some(&counts) = source_totals.get(&start) {
            let (target_totals, _, _, _, _) = self.state.views(to);
            if target_totals.len() >= MAX_MINUTES && !target_totals.contains_key(&target_start) {
                return Err("observation_rollup_target_capacity".into());
            }
            let mut target = target_totals.get(&target_start).copied().unwrap_or_default();
            target.add(&counts)?;
            self.state.views_mut(to).0.insert(target_start, target);
            self.state.views_mut(from).0.remove(&start);
            self.dirty.mark(to, &target_start.to_string());
            self.dirty.mark(from, &start.to_string());
            self.state.meta.transition = None;
            return Ok(true);
        }
        Ok(false)
    }
    pub(super) fn retire_old_generation_rows(&mut self, limit: usize) -> usize {
        let generation = self.state.meta.current_generation;
        if generation == 0 { self.stale_generations_pending = false; return 0; }
        let old_baselines: Vec<_> = self.state.baselines.iter()
            .filter(|(_, row)| row.record.generation != generation)
            .take(limit).map(|(key, _)| key.clone()).collect();
        let remaining = limit.saturating_sub(old_baselines.len());
        let old_markers: Vec<_> = self.state.end_markers.keys()
            .filter(|key| key_generation(key) != Some(generation))
            .take(remaining).cloned().collect();
        let count = old_baselines.len() + old_markers.len();
        for key in old_baselines {
            self.state.baselines.remove(&key);
            self.dirty.baselines.insert(key);
        }
        for key in old_markers {
            self.state.end_markers.remove(&key);
            self.dirty.end_markers.insert(key);
        }
        self.stale_generations_pending = self.state.baselines.values()
            .any(|row| row.record.generation != generation)
            || self.state.end_markers.keys().any(|key| key_generation(key) != Some(generation));
        if count != 0 { self.dirty.meta = true; }
        count
    }

    pub(super) fn expire_recent(&mut self, key: String) {
        if let Some(ended) = self.state.recent.remove(&key) {
            self.dirty.recent.insert(key);
            let id = identity_key(&ended.record);
            if self.state.baselines.get(&id).is_some_and(|baseline|
                baseline.record.ended && baseline.record.incarnation == ended.record.incarnation) {
                self.state.baselines.remove(&id);
                self.dirty.baselines.insert(id.clone());
                self.state.end_markers.insert(id.clone(), EndMarker {
                    incarnation: ended.record.incarnation,
                });
                self.dirty.end_markers.insert(id);
            }
            self.dirty.meta = true;
        }
    }

    pub(super) fn retention_due(&self) -> bool {
        let now = self.state.meta.retention_watermark_us;
        self.stale_generations_pending || self.state.meta.transition.is_some()
            || self.state.dns.values().any(|row|
                self.detail_age(row.received_us, row.received_clock.as_ref(), now) >= self.limits.end_age_us)
            || self.state.recent.values().any(|row| row.first_end_us.is_some_and(|at|
                self.detail_age(at, row.first_end_clock.as_ref(), now) >= self.limits.end_age_us))
            || self.state.minutes.first_key_value().is_some_and(|(&at, _)|
                bucket_expired(now, at, 60, self.limits.minute_age_us))
            || self.state.hours.totals.first_key_value().is_some_and(|(&at, _)|
                bucket_expired(now, at, 3600, self.limits.hour_age_us))
            || self.state.days.totals.first_key_value().is_some_and(|(&at, _)|
                bucket_expired(now, at, 86400, self.limits.day_age_us))
    }

    pub(super) fn advance_retention(&mut self, received_us: u64) -> Result<(), String> {
        let now = self.state.meta.retention_watermark_us.max(received_us);
        if now != self.state.meta.retention_watermark_us {
            self.state.meta.retention_watermark_us = now;
            self.dirty.meta = true;
        }
        if self.stale_generations_pending && self.dirty.len() < MAX_DIRTY / 2 {
            self.retire_old_generation_rows(RETENTION_ROWS_PER_BATCH);
        }
        // Select each bounded expiry batch once. Mixed legacy/monotonic rows
        // need not have the same order as their historical UTC keys, and a
        // fresh head row must not hide an expired row behind it.
        let mut dns_due: Vec<_> = self.state.dns.iter().filter_map(|(key, row)| {
            let age = self.detail_age(row.received_us, row.received_clock.as_ref(), now);
            (age >= self.limits.end_age_us).then_some((std::cmp::Reverse(age), key))
        }).collect();
        dns_due.sort_unstable();
        let mut dns_due = dns_due.into_iter().take(RETENTION_ROWS_PER_BATCH)
            .map(|(_, key)| key.clone()).collect::<Vec<_>>().into_iter();
        let mut recent_due: Vec<_> = self.state.recent.iter().filter_map(|(key, row)| {
            let age = self.detail_age(row.first_end_us?, row.first_end_clock.as_ref(), now);
            (age >= self.limits.end_age_us).then_some((std::cmp::Reverse(age), key))
        }).collect();
        recent_due.sort_unstable();
        let mut recent_due = recent_due.into_iter().take(RETENTION_ROWS_PER_BATCH)
            .map(|(_, key)| key.clone()).collect::<Vec<_>>().into_iter();
        let mut work = 0;
        let mut dropped_day = false;
        while work < RETENTION_ROWS_PER_BATCH && self.dirty.len() < MAX_DIRTY / 2 {
            if let Some(key) = dns_due.next() {
                self.state.dns.remove(&key);
                self.dirty.dns.insert(key);
                self.state.meta.dns_evicted = self.state.meta.dns_evicted.saturating_add(1);
                self.dirty.meta = true;
            } else if let Some(transition) = self.state.meta.transition {
                match transition {
                    RetentionTransition::Rollup { from, to, start } => {
                        self.rollup_step(from, to, start, if to == 9 { 3600 } else { 86400 })?;
                    }
                    RetentionTransition::EvictDay { start } => {
                        self.discard_day_step(start)?;
                        dropped_day = true;
                    }
                }
            } else if let Some(key) = recent_due.next() {
                self.expire_recent(key);
            } else if let Some((&start, _)) = self.state.minutes.first_key_value().filter(|&(&at, _)|
                bucket_expired(now, at, 60, self.limits.minute_age_us)) {
                self.rollup_step(3, 9, start, 3600)?;
            } else if let Some((&start, _)) = self.state.hours.totals.first_key_value().filter(|&(&at, _)|
                bucket_expired(now, at, 3600, self.limits.hour_age_us)) {
                self.rollup_step(9, 14, start, 86400)?;
            } else if let Some((&start, _)) = self.state.days.totals.first_key_value().filter(|&(&at, _)|
                bucket_expired(now, at, 86400, self.limits.day_age_us)) {
                self.discard_day_step(start)?;
                dropped_day = true;
            } else {
                break;
            }
            work += 1;
        }
        if dropped_day { self.retire_unused_names(); }
        if work != 0 { self.retention_work_pending = true; }
        self.maintenance_pending = self.retention_due();
        Ok(())
    }

}
