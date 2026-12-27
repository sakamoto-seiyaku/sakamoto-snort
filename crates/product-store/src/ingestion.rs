use super::*;

impl ObservationStore {
    /// DNS detail uses the same SQLite transaction, dirty-row limit, retention
    /// clock and pressure recovery as Flow/Blocked observations. It contributes
    /// no synthetic Flow packets and never claims Adapter delivery.
    pub fn consume_dns(&mut self, records: &[DnsRecord], received_us: u64) -> Result<(), String> {
        self.receipt_now = None;
        self.consume_dns_at(records, received_us)
    }

    fn consume_dns_at(&mut self, records: &[DnsRecord], received_us: u64) -> Result<(), String> {
        let received_us = received_us.saturating_add(self.limits.clock_offset_us);
        self.advance_retention(received_us)?;
        for record in records {
            if self.dirty.len() >= self.flush_rows() && self.save_error.is_none() {
                self.flush()?;
            }
            if self.dirty.len() + 2 > MAX_DIRTY {
                self.record_save_error("observation_dirty_capacity");
                return Err("observation_dirty_capacity".into());
            }
            self.dirty.meta = true;
            if !record.valid() || record.generation != self.state.meta.current_generation {
                self.state.meta.dns_rejected = self.state.meta.dns_rejected.saturating_add(1);
                self.mark_gap();
                continue;
            }
            let key = record.key();
            let legacy_key = record.legacy_proxy_key();
            let previous = self.state.dns.get(&key).or_else(|| {
                legacy_key.as_ref().and_then(|legacy| self.state.dns.get(legacy))
                    .filter(|previous| previous.record.key() == key)
            });
            // Preserve legacy rows and their original receipt clocks. A
            // legacy numeric-key collision in a different actual scope must
            // not reject a new request, while exact replay and true conflicts
            // in the same scope retain the existing immutable-row behavior.
            if let Some(previous) = previous {
                if previous.record != *record {
                    self.state.meta.dns_rejected = self.state.meta.dns_rejected.saturating_add(1);
                    self.mark_gap();
                }
                continue;
            }
            if self.state.dns.len() == MAX_DNS_RECENT {
                self.expire_oldest_dns();
            }
            let subject = if record.uid != u32::MAX {
                self.uid_directory
                    .get(&record.uid)
                    .cloned()
                    .or_else(|| Some(default_uid_subject(record.uid)))
            } else {
                None
            };
            self.state.dns.insert(key.clone(), DnsStored {
                record: record.clone(),
                received_us,
                received_clock: self.receipt_now.clone(),
                subject,
            });
            self.dirty.dns.insert(key);
            self.state.meta.dns_accepted = self.state.meta.dns_accepted.saturating_add(1);
            self.state.meta.dns_unknown_caller = self.state.meta.dns_unknown_caller
                .saturating_add(u64::from(record.caller == 0));
            self.state.meta.dns_incomplete = self.state.meta.dns_incomplete
                .saturating_add(u64::from(record.coverage != 1));
        }
        self.advance_retention(received_us)?;
        if self.dirty.len() >= self.flush_rows() && self.save_error.is_none() { self.flush()?; }
        Ok(())
    }

    pub fn consume_dns_real(&mut self, records: &[DnsRecord], wall_now_us: u64) -> Result<(), String> {
        let safe_now = self.safe_real_time(wall_now_us);
        self.record_clock_anchor();
        self.consume_dns_at(records, safe_now)
    }

    pub fn begin_generation(&mut self, generation: u64) -> Result<(), String> {
        if generation == 0 || generation < self.state.meta.current_generation {
            return Err("observation_generation_regression".into());
        }
        if generation == self.state.meta.current_generation { return Ok(()); }
        self.state.meta.current_generation = generation;
        self.dirty.meta = true;
        self.retire_old_generation_rows(RETENTION_ROWS_PER_BATCH);
        self.flush()
    }

    pub(super) fn boot_clock(boot_count: Option<u32>) -> Option<ReceiptClock> {
        let clock = ReceiptClock {
            boot_id: platform::clock_id(boot_count)?,
            uptime_us: platform::uptime_us()?,
        };
        clock.valid().then_some(clock)
    }

    pub(super) fn wall_now_us() -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_micros() as u64).unwrap_or(0)
    }

    fn safe_real_time(&mut self, wall_now_us: u64) -> u64 {
        if self.scaled_test { return wall_now_us; }
        let elapsed = self.clock_started.elapsed().as_micros() as u64;
        let authorized = self.clock_origin_us.saturating_add(elapsed);
        if wall_now_us > authorized.saturating_add(1_000_000) {
            self.clock_held = true;
            let stable = self.clock_candidate.as_ref().is_some_and(|(first_wall, first_at)| {
                first_at.elapsed() >= self.clock_reconcile
                    && wall_now_us.abs_diff(first_wall.saturating_add(first_at.elapsed().as_micros() as u64))
                        <= 1_000_000
            });
            if stable {
                self.clock_origin_us = wall_now_us.saturating_sub(elapsed);
                self.clock_candidate = None;
                self.clock_held = false;
                return wall_now_us;
            }
            let reset = self.clock_candidate.as_ref().is_none_or(|(first_wall, first_at)|
                wall_now_us.abs_diff(first_wall.saturating_add(first_at.elapsed().as_micros() as u64))
                    > 1_000_000);
            if reset { self.clock_candidate = Some((wall_now_us, Instant::now())); }
            return authorized;
        }
        self.clock_candidate = None;
        self.clock_held = authorized > wall_now_us.saturating_add(1_000_000);
        wall_now_us
    }

    fn record_clock_anchor(&mut self) {
        if self.scaled_test { return; }
        self.receipt_now = platform::uptime_us().filter(|_| !self.boot_id.is_empty())
            .map(|uptime_us| ReceiptClock { boot_id: self.boot_id.clone(), uptime_us });
        self.state.meta.retention_boot_id = self.boot_id.clone();
        self.state.meta.retention_uptime_us = self.receipt_now.as_ref()
            .map_or(0, |clock| clock.uptime_us);
        self.dirty.meta = true;
    }

    pub fn consume_real(&mut self, records: &[FlowRecord], wall_now_us: u64) -> Result<(), String> {
        let safe_now = self.safe_real_time(wall_now_us);
        self.record_clock_anchor();
        self.consume_at(records, safe_now)
    }

    pub fn tick_real(&mut self, wall_now_us: u64) -> Result<(), String> {
        let safe_now = self.safe_real_time(wall_now_us);
        if !self.scaled_test {
            self.receipt_now = platform::uptime_us().filter(|_| !self.boot_id.is_empty())
                .map(|uptime_us| ReceiptClock { boot_id: self.boot_id.clone(), uptime_us });
        }
        if safe_now >= self.state.meta.retention_watermark_us.saturating_add(MINUTE_US)
            || self.maintenance_pending {
            self.record_clock_anchor();
        }
        self.tick_at(safe_now)
    }
    fn valid_attribution(a: &Attribution, packets: u64, bytes: u64) -> bool {
        if !a.valid {
            return true;
        }
        let scope_drop = (1..=5).contains(&a.scope_drop_reason)
            && (a.scope_drop_reason == 5 || a.scope_id != 0)
            && a.actual_action == 2
            && (a.mode == 1 || a.declared_action == 1);
        let normal_action_ok = a.scope_drop_reason == 0
            && a.scope_id == 0
            && a.actual_action == if a.mode == 1 { 1 } else { a.declared_action };
        let action_and_scope_ok = scope_drop || normal_action_ok;
        a.segment != 0
            && a.activity_utc_us != 0
            && a.policy_generation != 0
            && a.policy_revision != 0
            && a.policy_hash != 0
            && a.start_packets <= packets
            && a.start_bytes <= bytes
            && a.name.len() <= 63
            && !a.name.as_bytes().contains(&0)
            && (1..=3).contains(&a.declared_action)
            && (1..=3).contains(&a.actual_action)
            && a.mode <= 1
            && action_and_scope_ok
            && (a.winner != 0 || (a.name.is_empty() && a.mode == 0 && a.declared_action == 1))
    }

    fn is_record_validation_error(error: &str) -> bool {
        matches!(
            error,
            "observation_invalid_segment"
                | "observation_inconsistent_segment"
                | "observation_invalid_protocol"
                | "observation_rule_reference_conflict"
        )
    }

    pub(super) fn validate_segments(record: &FlowRecord, previous: Option<&FlowRecord>) -> Result<(), String> {
        for side in 0..2 {
            let a = &record.attribution[side];
            if !Self::valid_attribution(a, record.packets[side], record.bytes[side]) {
                return Err("observation_invalid_segment".into());
            }
            if let Some(old) = previous.filter(|p| p.incarnation == record.incarnation) {
                let b = &old.attribution[side];
                if a.valid
                    && b.valid
                    && (a.segment < b.segment
                        || (a.segment == b.segment
                            && (a.start_packets != b.start_packets
                                || a.start_bytes != b.start_bytes
                                || !RuleReference::from(a).same_core(&RuleReference::from(b))
                                || a.protocol_set != b.protocol_set
                                || a.protocols_available != b.protocols_available))
                        || (a.segment > b.segment
                            && (a.start_packets < old.packets[side]
                                || a.start_bytes < old.bytes[side])))
                {
                    return Err("observation_inconsistent_segment".into());
                }
            }
        }
        Ok(())
    }

    pub(super) fn valid_record(record: &FlowRecord) -> bool {
        record.generation != 0
            && record.incarnation != 0
            && record.sequence != 0
            && record.owner < 62
            && record.slot < 65536
            && record.kind_attribution_valid()
            && record.attribution.iter().all(|a| (a.protocols_available || a.protocol_set == 0)
                && (!record.blocked || (!a.protocols_available && a.protocol_set == 0)))
            && record.last_seen >= record.first_seen
            && record.activity_utc_us != 0
            && record.addresses.len() <= 32
            && record
                .attribution
                .iter()
                .all(|a| a.name.len() <= 63 && !a.name.as_bytes().contains(&0))
    }

    fn valid_current_record(record: &FlowRecord) -> bool {
        Self::valid_record(record)
            && record.attribution.iter().all(|a| a.protocol_set & !protocol_mask() == 0)
    }

    pub fn consume(&mut self, records: &[FlowRecord], received_us: u64) -> Result<(), String> {
        self.receipt_now = None;
        self.consume_at(records, received_us)
    }

    fn consume_at(&mut self, records: &[FlowRecord], received_us: u64) -> Result<(), String> {
        let received_us = received_us.saturating_add(self.limits.clock_offset_us);
        if let Err(error) = self.advance_retention(received_us) {
            self.record_save_error(&error);
            return Err(error);
        }
        if self.state.rule_names.len() == MAX_RULE_NAMES {
            self.retire_unused_names();
        }
        // A failed flush does not stop the live merge while dirty capacity is
        // still available. Retry at most once per interval, never per packet.
        let mut flush_error = if self.last_flush.elapsed() >= FLUSH_INTERVAL {
            self.flush().err()
        } else {
            None
        };
        for record in records {
            if self.state.applications.len() >= MAX_EFFECT_WINDOWS
                || self.state.rules.len() >= MAX_EFFECT_WINDOWS
                || self.state.protocols.len() >= MAX_PROTOCOL_WINDOWS
                || self.state.minutes.len() >= MAX_MINUTES {
                for _ in 0..64 {
                    let reclaimed = match self.reclaim_pressure() {
                        Ok(reclaimed) => reclaimed,
                        Err(error) => {
                            self.record_save_error(&error);
                            return Err(error);
                        }
                    };
                    if !reclaimed { break; }
                    if self.state.applications.len() < MAX_EFFECT_WINDOWS
                        && self.state.rules.len() < MAX_EFFECT_WINDOWS
                        && self.state.protocols.len() < MAX_PROTOCOL_WINDOWS
                        && self.state.minutes.len() < MAX_MINUTES { break; }
                }
            }
            // Multi-view records can dirty more rows than overall-only ones.
            // Commit between records before the next bounded drain can exceed
            // capacity. A failed attempt still leaves room for live merging.
            if self.dirty.len() >= self.flush_rows() && self.save_error.is_none() {
                if let Err(error) = self.flush() {
                    flush_error = Some(error);
                }
            }
            // One record may touch every active L7 label (up to 46) in both
            // directions, plus its L4, application, rule and baseline rows.
            if self.dirty.len() + 128 > MAX_DIRTY {
                self.mark_gap();
                self.save_error = Some("observation_dirty_capacity".into());
                return Err("observation_dirty_capacity".into());
            }
            if let Err(error) = self.consume_one(record, received_us) {
                if Self::is_record_validation_error(&error) {
                    self.dirty.meta = true;
                    self.state.meta.rejected = self.state.meta.rejected.saturating_add(1);
                    self.mark_gap();
                    continue;
                }
                self.save_error = Some(error.clone());
                self.mark_gap();
                return Err(error);
            }
        }
        if let Err(error) = self.advance_retention(received_us) {
            self.record_save_error(&error);
            return Err(error);
        }
        if self.dirty.len() >= self.flush_rows() && self.save_error.is_none() {
            self.flush()?;
        }
        if let Some(error) = flush_error {
            return Err(error);
        }
        Ok(())
    }

    fn consume_one(&mut self, record: &FlowRecord, received_us: u64) -> Result<(), String> {
        self.dirty.meta = true;
        if !Self::valid_current_record(record) {
            self.state.meta.rejected = self.state.meta.rejected.saturating_add(1);
            self.state.meta.gaps = self.state.meta.gaps.saturating_add(1);
            return Ok(());
        }
        // The Blocked namespace cannot collide with a simultaneous Flow slot.
        let key = identity_key(record);
        if self.stale_generations_pending && self.state.baselines.len() >= MAX_BASELINES {
            self.retire_old_generation_rows(RETENTION_ROWS_PER_BATCH);
        }
        if self.state.meta.current_generation != 0
            && record.generation != self.state.meta.current_generation {
            self.state.meta.rejected = self.state.meta.rejected.saturating_add(1);
            return Ok(());
        }
        if !self.state.baselines.contains_key(&key)
            && self.state.end_markers.get(&key).is_some_and(|marker|
                record.incarnation <= marker.incarnation) {
            self.state.meta.rejected = self.state.meta.rejected.saturating_add(1);
            return Ok(());
        }
        // Validate before capacity can retire the duplicate's own END baseline.
        if let Some(old) = self.state.baselines.get(&key) {
            let previous = &old.record;
            if record.incarnation < previous.incarnation
                || (record.incarnation == previous.incarnation
                    && (previous.ended || record.sequence <= previous.sequence
                        || record.last_seen < previous.last_seen
                        || (0..2).any(|i| record.packets[i] < previous.packets[i]
                            || record.bytes[i] < previous.bytes[i]))) {
                self.state.meta.rejected = self.state.meta.rejected.saturating_add(1);
                return Ok(());
            }
        }
        Self::validate_segments(record, self.state.baselines.get(&key).map(|row| &row.record))?;
        let mut delta = Counts {
            packets: record.packets,
            bytes: record.bytes,
        };
        while (!self.state.baselines.contains_key(&key) && self.state.baselines.len() >= MAX_BASELINES)
            || (record.ended && self.state.recent.len() >= MAX_RECENT) {
            let Some((oldest, _)) = self.oldest_recent() else { break; };
            self.expire_recent(oldest.clone());
        }
        if !self.state.baselines.contains_key(&key) && self.state.baselines.len() >= MAX_BASELINES {
            return Err("observation_baseline_capacity".into());
        }
        if record.ended && self.state.recent.len() >= MAX_RECENT {
            return Err("observation_recent_capacity".into());
        }
        let old = self.state.baselines.get(&key);
        if let Some(old) = old {
            let previous = &old.record;
            if record.incarnation == previous.incarnation {
                if record.sequence - previous.sequence != 1 {
                    self.state.meta.gaps = self.state.meta.gaps.saturating_add(1);
                }
                for i in 0..2 {
                    delta.packets[i] -= previous.packets[i];
                    delta.bytes[i] -= previous.bytes[i];
                }
            } else if !previous.ended {
                self.state.meta.gaps = self.state.meta.gaps.saturating_add(1);
            }
        }
        if old.map_or(true, |b| b.record.incarnation != record.incarnation) && record.sequence != 1
        {
            self.state.meta.gaps = self.state.meta.gaps.saturating_add(1);
        }
        if record.clock_changed
            && old.map_or(true, |b| {
                b.record.incarnation != record.incarnation || !b.record.clock_changed
            })
        {
            self.state.meta.clock_changes = self.state.meta.clock_changes.saturating_add(1);
        }
        // Stage all affected rows before mutating the live aggregate. One
        // record can touch two application and two rule rows, never history.
        let mut applications = BTreeMap::<String, ApplicationWindow>::new();
        let mut rules = BTreeMap::<String, RuleWindow>::new();
        let mut protocols = BTreeMap::<String, ProtocolWindow>::new();
        let mut rule_names = BTreeMap::<u64, Option<String>>::new();
        let mut unknown = self.state.meta.attribution_unknown;
        let mut l4_unknown = self.state.meta.l4_unknown;
        let mut l7_unknown = self.state.meta.l7_unknown;
        let mut unattributed = Counts::default();
        let mut minutes = BTreeMap::<u64, Counts>::new();
        let mut activity_times = [0; 3];
        let (record_subject, record_subject_id, _record_raw_uid) =
            self.resolve_record_subject(record, None);
        for side in 0..2 {
            let a = &record.attribution[side];
            if a.valid && a.winner >> 16 != 0 && a.winner & 65535 != 0 && !a.name.is_empty() {
                let prior = rule_names.get(&a.winner)
                    .or_else(|| self.state.rule_names.get(&a.winner));
                let next = match prior {
                    None => Some(a.name.clone()),
                    Some(Some(name)) if name == &a.name => Some(name.clone()),
                    Some(_) => None, // Reused/conflicting version cannot name missing records.
                };
                rule_names.insert(a.winner, next);
            }
            let mut contribution = Counts::default();
            if a.valid && a.segment != 0 && a.activity_utc_us != 0 {
                let start_packets = record.packets[side]
                    .checked_sub(a.start_packets)
                    .ok_or("observation_invalid_segment")?;
                let start_bytes = record.bytes[side]
                    .checked_sub(a.start_bytes)
                    .ok_or("observation_invalid_segment")?;
                contribution.packets[side] = delta.packets[side].min(start_packets);
                contribution.bytes[side] = delta.bytes[side].min(start_bytes);
            }
            unattributed.packets[side] = delta.packets[side] - contribution.packets[side];
            unattributed.bytes[side] = delta.bytes[side] - contribution.bytes[side];
            let mut unclassified = Counts::default();
            unclassified.packets[side] = unattributed.packets[side];
            unclassified.bytes[side] = unattributed.bytes[side];
            l4_unknown.add(&unclassified)?;
            l7_unknown.add(&unclassified)?;
            if contribution.packets[side] == 0 && contribution.bytes[side] == 0 {
                continue;
            }
            activity_times[side] = a.activity_utc_us;
            let minute = a.activity_utc_us / 60_000_000 * 60;
            minutes
                .entry(minute)
                .or_insert_with(|| self.state.minutes.get(&minute).copied().unwrap_or_default())
                .add(&contribution)?;
            let (side_subject, side_subject_id, side_raw_uid) =
                if a.uid == record.uid || record.subject_kind == SUBJECT_KIND_DEVICE || record.origin_device_direction == 2 {
                    (
                        record_subject.clone(),
                        record_subject_id,
                        (a.uid != u32::MAX && record.subject_kind != SUBJECT_KIND_DEVICE).then_some(a.uid),
                    )
                } else {
                    self.resolve_record_subject(record, Some(a.uid))
                };
            let app_key = app_window_key(minute, &side_subject, side_subject_id, a.actual_action);
            let window = applications.entry(app_key.clone()).or_insert_with(|| {
                self.state
                    .applications
                    .get(&app_key)
                    .cloned()
                    .unwrap_or(ApplicationWindow {
                        minute,
                        uid: a.uid,
                        subject: side_subject.clone(),
                        subject_id: side_subject_id,
                        raw_uid: side_raw_uid,
                        actual_action: a.actual_action,
                        counts: Counts::default(),
                    })
            });
            window.counts.add(&contribution)?;
            if let Some(key) = l4_key(record.protocol as u32) {
                stage_protocol_window(
                    &self.state.protocols,
                    &mut protocols,
                    minute,
                    a,
                    &side_subject,
                    side_subject_id,
                    ProtocolLayer::L4,
                    record.protocol as u32,
                    key,
                    &contribution,
                )?;
            } else {
                l4_unknown.add(&contribution)?;
            }
            if a.protocols_available {
                if a.protocol_set == 0 {
                    stage_protocol_window(
                        &self.state.protocols,
                        &mut protocols,
                        minute,
                        a,
                        &side_subject,
                        side_subject_id,
                        ProtocolLayer::L7None,
                        0,
                        "",
                        &contribution,
                    )?;
                } else {
                    let mut remaining = a.protocol_set;
                    while remaining != 0 {
                        let bit = remaining.trailing_zeros();
                        let (id, key) = protocol_label(bit).ok_or("observation_invalid_protocol")?;
                        stage_protocol_window(
                            &self.state.protocols,
                            &mut protocols,
                            minute,
                            a,
                            &side_subject,
                            side_subject_id,
                            ProtocolLayer::L7,
                            id,
                            key,
                            &contribution,
                        )?;
                        remaining &= remaining - 1;
                    }
                }
            } else {
                l7_unknown.add(&contribution)?;
                stage_protocol_window(
                    &self.state.protocols,
                    &mut protocols,
                    minute,
                    a,
                    &side_subject,
                    side_subject_id,
                    ProtocolLayer::L7Unavailable,
                    0,
                    "",
                    &contribution,
                )?;
            }
            if a.winner != 0 {
                let rule_key = rule_window_key(
                    minute,
                    &side_subject,
                    side_subject_id,
                    a.network,
                    a.policy_generation,
                    a.policy_revision,
                    a.policy_hash,
                    a.winner,
                    a.mode,
                    a.declared_action,
                    a.actual_action,
                );
                let window = rules.entry(rule_key.clone()).or_insert_with(|| {
                    self.state
                        .rules
                        .get(&rule_key)
                        .cloned()
                        .unwrap_or(RuleWindow {
                            minute,
                            attribution: RuleReference::with_subject(
                                a,
                                side_subject.clone(),
                                side_subject_id,
                            ),
                            counts: Counts::default(),
                        })
                });
                let incoming =
                    RuleReference::with_subject(a, side_subject.clone(), side_subject_id);
                if !window.attribution.same_core(&incoming) {
                    return Err("observation_rule_reference_conflict".into());
                }
                window.attribution.harmonize_uid(incoming.uid);
                if !window.attribution.name.is_empty() && !a.name.is_empty()
                    && window.attribution.name != a.name {
                    return Err("observation_rule_reference_conflict".into());
                }
                if window.attribution.name.is_empty() {
                    if !a.name.is_empty() {
                        window.attribution.name = a.name.clone();
                    } else if let Some(Some(name)) = rule_names.get(&a.winner)
                        .or_else(|| self.state.rule_names.get(&a.winner)) {
                        window.attribution.name = name.clone();
                    }
                }
                window.counts.add(&contribution)?;
            }
        }
        if self.state.applications.len()
            + applications
                .keys()
                .filter(|k| !self.state.applications.contains_key(*k))
                .count()
            > MAX_EFFECT_WINDOWS
            || self.state.rules.len()
                + rules
                    .keys()
                    .filter(|k| !self.state.rules.contains_key(*k))
                .count()
                > MAX_EFFECT_WINDOWS
            || self.state.protocols.len()
                + protocols.keys().filter(|k| !self.state.protocols.contains_key(*k)).count()
                > MAX_PROTOCOL_WINDOWS
        {
            return Err("observation_effect_window_capacity".into());
        }
        // A full association table must not discard packet counts. The actual
        // record/window still retains its supplied name; only future blank-name
        // records may lose this optional cross-record link.
        let mut spare = MAX_RULE_NAMES.saturating_sub(self.state.rule_names.len());
        let staged_names = rule_names.len();
        rule_names.retain(|version, _| {
            if self.state.rule_names.contains_key(version) { true }
            else if spare != 0 { spare -= 1; true }
            else { false }
        });
        let association_misses = (staged_names - rule_names.len()) as u64;
        unknown.add(&unattributed)?;
        let unknown_minute = record.activity_utc_us / 60_000_000 * 60;
        let has_unknown = unattributed.packets != [0; 2] || unattributed.bytes != [0; 2];
        let mut unknown_count = self
            .state
            .unknown_minutes
            .get(&unknown_minute)
            .copied()
            .unwrap_or_default();
        if has_unknown {
            activity_times[2] = record.activity_utc_us;
            unknown_count.add(&unattributed)?;
            minutes
                .entry(unknown_minute)
                .or_insert_with(|| {
                    self.state
                        .minutes
                        .get(&unknown_minute)
                        .copied()
                        .unwrap_or_default()
                })
                .add(&unattributed)?;
        }
        if self.state.minutes.len()
            + minutes
                .keys()
                .filter(|k| !self.state.minutes.contains_key(*k))
                .count()
            > MAX_MINUTES
            || (has_unknown
                && !self.state.unknown_minutes.contains_key(&unknown_minute)
                && self.state.unknown_minutes.len() >= MAX_MINUTES)
        {
            return Err("observation_minute_capacity".into());
        }
        let mut totals = self.state.meta.totals;
        totals.add(&delta)?;
        let mut blocked_totals = self.state.meta.blocked_totals;
        if record.blocked { blocked_totals.add(&delta)?; }
        // All checked arithmetic and capacity admission has completed. Apply
        // baseline, lifecycle and every view together to the one live state.
        for (minute, count) in minutes {
            self.state.minutes.insert(minute, count);
            self.dirty.minutes.insert(minute);
        }
        if has_unknown {
            self.state
                .unknown_minutes
                .insert(unknown_minute, unknown_count);
            self.dirty.unknown_minutes.insert(unknown_minute);
        }
        self.state.meta.totals = totals;
        self.state.meta.blocked_totals = blocked_totals;
        // Coverage describes the timestamps actually used by retained
        // contributions, including independent directions and unknown growth.
        // A zero-delta direction or state-only update cannot widen it.
        if let Some(first) = activity_times.iter().copied().filter(|t| *t != 0).min() {
            let last = activity_times.iter().copied().max().unwrap();
            self.state.meta.first_activity_us = Some(
                self.state
                    .meta
                    .first_activity_us
                    .map_or(first, |v| v.min(first)),
            );
            self.state.meta.last_activity_us = Some(
                self.state
                    .meta
                    .last_activity_us
                    .map_or(last, |v| v.max(last)),
            );
        }
        self.state.meta.attribution_unknown = unknown;
        self.state.meta.l4_unknown = l4_unknown;
        self.state.meta.l7_unknown = l7_unknown;
        self.state.meta.rule_metadata_association_misses = self.state.meta
            .rule_metadata_association_misses.saturating_add(association_misses);
        for (key, window) in applications {
            self.dirty.applications.insert(key.clone());
            self.state.applications.insert(key, window);
        }
        for (key, window) in rules {
            self.dirty.rules.insert(key.clone());
            self.state.rules.insert(key, window);
        }
        for (key, window) in protocols {
            self.dirty.protocols.insert(key.clone());
            self.state.protocols.insert(key, window);
        }
        for (version, name) in rule_names {
            if self.state.rule_names.get(&version) != Some(&name) {
                self.dirty.rule_names.insert(version);
                self.state.rule_names.insert(version, name);
            }
        }
        let mut stored_record = record.clone();
        if let Some(prev) = old.filter(|b| b.record.incarnation == record.incarnation) {
            stored_record.ct_fastpath |= prev.record.ct_fastpath;
        }
        let baseline = Baseline {
            record: stored_record,
            subject: Some(record_subject),
            first_end_us: record.ended.then_some(received_us),
            first_end_clock: record.ended.then(|| self.receipt_now.clone()).flatten(),
        };
        if record.ended {
            self.state.meta.ended = self.state.meta.ended.saturating_add(1);
            if record.blocked {
                self.state.meta.blocked_ended = self.state.meta.blocked_ended.saturating_add(1);
            }
            let recent_key = format!("{received_us:020}:{key}:{}", record.incarnation);
            self.dirty.recent.insert(recent_key.clone());
            self.state.recent.insert(recent_key, baseline.clone());
        }
        self.dirty.baselines.insert(key.clone());
        if self.state.end_markers.remove(&key).is_some() {
            self.dirty.end_markers.insert(key.clone());
        }
        self.state.baselines.insert(key, baseline);
        self.state.meta.accepted = self.state.meta.accepted.saturating_add(1);
        Ok(())
    }

    pub fn mark_gap(&mut self) {
        self.state.meta.gaps = self.state.meta.gaps.saturating_add(1);
        self.dirty.meta = true;
    }

}
