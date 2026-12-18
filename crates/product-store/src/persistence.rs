use super::*;

impl ObservationStore {
    fn has_row(&self, kind: i32, key: &str) -> bool {
        match kind {
            20 => self.state.dns.contains_key(key),
            1 => self.state.baselines.contains_key(key),
            2 => self.state.recent.contains_key(key),
            3 => key.parse::<u64>().ok().is_some_and(|key| self.state.minutes.contains_key(&key)),
            4 => self.state.applications.contains_key(key),
            5 => self.state.rules.contains_key(key),
            6 => key.parse::<u64>().ok().is_some_and(|key| self.state.unknown_minutes.contains_key(&key)),
            7 => self.state.protocols.contains_key(key),
            8 => key.parse::<u64>().ok().is_some_and(|key| self.state.rule_names.contains_key(&key)),
            19 => self.state.end_markers.contains_key(key),
            9..=18 => {
                let (set, base) = if kind < 14 { (&self.state.hours, 9) }
                    else { (&self.state.days, 14) };
                match kind - base {
                    0 => key.parse::<u64>().ok().is_some_and(|key| set.totals.contains_key(&key)),
                    1 => set.applications.contains_key(key),
                    2 => set.rules.contains_key(key),
                    3 => key.parse::<u64>().ok().is_some_and(|key| set.unknown.contains_key(&key)),
                    4 => set.protocols.contains_key(key),
                    _ => false,
                }
            }
            _ => false,
        }
    }

    fn deletion_rows(&self) -> Vec<(i32, String)> {
        let mut candidates = Vec::with_capacity(self.dirty.len());
        for key in &self.dirty.baselines { candidates.push((1, key.clone())); }
        for key in &self.dirty.recent { candidates.push((2, key.clone())); }
        for key in &self.dirty.minutes { candidates.push((3, key.to_string())); }
        for key in &self.dirty.applications { candidates.push((4, key.clone())); }
        for key in &self.dirty.rules { candidates.push((5, key.clone())); }
        for key in &self.dirty.unknown_minutes { candidates.push((6, key.to_string())); }
        for key in &self.dirty.protocols { candidates.push((7, key.clone())); }
        for key in &self.dirty.rule_names { candidates.push((8, key.to_string())); }
        candidates.extend(self.dirty.retained.iter().cloned());
        for key in &self.dirty.end_markers { candidates.push((19, key.clone())); }
        for key in &self.dirty.dns { candidates.push((20, key.clone())); }
        candidates.retain(|(kind, key)| !self.has_row(*kind, key));
        candidates
    }
    pub(super) fn flush_rows(&self) -> usize {
        FLUSH_ROWS.min((self.limits.database_limit() / 4096) as usize).max(64)
    }
    pub fn has_pending(&self) -> bool {
        self.dirty.meta || self.dirty.len() != 0 || self.maintenance_pending
    }

    pub fn wait_timeout_ms(&self) -> i32 {
        if !self.has_pending() {
            return (MINUTE_US / 1000) as i32;
        }
        FLUSH_INTERVAL
            .saturating_sub(self.last_flush.elapsed())
            .as_millis()
            .max(1) as i32
    }

    pub fn tick(&mut self, now_us: u64) -> Result<(), String> {
        self.receipt_now = None;
        self.tick_at(now_us)
    }

    pub(super) fn tick_at(&mut self, now_us: u64) -> Result<(), String> {
        let now = now_us.saturating_add(self.limits.clock_offset_us);
        if now >= self.state.meta.retention_watermark_us.saturating_add(MINUTE_US)
            || self.maintenance_pending || self.retention_due() {
            if let Err(error) = self.advance_retention(now) {
                self.record_save_error(&error);
                return Err(error);
            }
        }
        if self.has_pending() && self.last_flush.elapsed() >= FLUSH_INTERVAL {
            self.flush()?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> Result<(), String> {
        self.last_flush = Instant::now();
        let result = self.flush_inner();
        match &result {
            Ok(()) => {
                self.save_error = None;
                self.uncertain = false;
            }
            Err(error) => self.record_save_error(error),
        }
        result
    }

    fn flush_inner(&mut self) -> Result<(), String> {
        self.advance_retention(self.state.meta.retention_watermark_us)?;
        let pressured = self.space_pressure()?;
        if pressured && !self.retention_work_pending {
            let reclaimed = self.reclaim_pressure()?;
            // Finish the one bucket already selected for promotion. A fresh
            // pressure decision follows this commit and checkpoint, when
            // auto-vacuum has made the actual freed pages measurable.
            for _ in 0..RETENTION_ROWS_PER_BATCH {
                let Some(transition) = self.state.meta.transition else { break; };
                let bound = match transition {
                    RetentionTransition::Rollup { from, start, .. } =>
                        self.next_tier_step_dirty_bound(from, start, false),
                    RetentionTransition::EvictDay { start } =>
                        self.next_tier_step_dirty_bound(14, start, true),
                };
                if !self.dirty_room_for(bound) { break; }
                match transition {
                    RetentionTransition::Rollup { from, to, start } => {
                        self.rollup_step(from, to, start, if to == 9 { 3600 } else { 86400 })?;
                    }
                    RetentionTransition::EvictDay { start } => {
                        self.discard_day_step(start)?;
                    }
                }
            }
            if !reclaimed && self.dirty.len() == 0 {
                return Err("observation_storage_budget_exhausted".into());
            }
        }
        if !self.has_pending() {
            return Ok(());
        }
        let result = if !self.dirty.meta && self.dirty.len() == 0 {
            self.checkpoint()
        } else {
            let mut write = self.write_dirty();
            for _ in 0..FULL_RECLAIM_ATTEMPTS {
                if !matches!(&write, Err(error) if error.contains("full")) { break; }
                // A failed expiry write cannot be measured after commit yet.
                // Make bounded space in this same transaction, with the
                // already staged age work still preceding pressure work.
                let mut reclaimed = false;
                for _ in 0..8 {
                    if !self.reclaim_pressure()? { break; }
                    reclaimed = true;
                }
                if !reclaimed { break; }
                write = self.write_dirty();
            }
            write.and_then(|()| {
                // FULL synchronous COMMIT already succeeded. A later checkpoint
                // failure must not report these contributions as uncommitted.
                self.record_wal_size();
                self.committed = self.state.meta.clone();
                self.dirty = Dirty::default();
                self.retention_work_pending = false;
                self.commits += 1;
                self.checkpoint()
            })
        };
        result
    }

    pub(super) fn write_dirty(&mut self) -> Result<(), String> {
        if std::fs::metadata(format!("{}-wal", self.path.display())).map_or(0, |m| m.len())
            >= WAL_LIMIT
        {
            self.checkpoint()?;
        }
        let deletes = self.deletion_rows();
        let tx = self.db.transaction().map_err(|e| e.to_string())?;
        for (kind, key) in deletes {
            tx.execute("DELETE FROM observation WHERE kind=?1 AND key=?2", params![kind, key])
                .map_err(|e| e.to_string())?;
        }
        {
            let mut put = tx.prepare_cached(UPSERT_ROW).map_err(|e| e.to_string())?;
            for key in &self.dirty.baselines {
                put_or_delete(&tx, &mut put, 1, key, self.state.baselines.get(key))?;
            }
            for key in &self.dirty.recent {
                if let Some(value) = self.state.recent.get(key) {
                    put_row(&mut put, 2, key, value)?;
                } else {
                    tx.execute("DELETE FROM observation WHERE kind=2 AND key=?1", [key])
                        .map_err(|e| e.to_string())?;
                }
            }
            for key in &self.dirty.minutes {
                put_or_delete(&tx, &mut put, 3, &key.to_string(), self.state.minutes.get(key))?;
            }
            for key in &self.dirty.applications {
                put_or_delete(&tx, &mut put, 4, key, self.state.applications.get(key))?;
            }
            for key in &self.dirty.rules {
                put_or_delete(&tx, &mut put, 5, key, self.state.rules.get(key))?;
            }
            for key in &self.dirty.unknown_minutes {
                put_or_delete(&tx, &mut put, 6, &key.to_string(), self.state.unknown_minutes.get(key))?;
            }
            for key in &self.dirty.protocols {
                put_or_delete(&tx, &mut put, 7, key, self.state.protocols.get(key))?;
            }
            for key in &self.dirty.rule_names {
                put_or_delete(&tx, &mut put, 8, &key.to_string(), self.state.rule_names.get(key))?;
            }
            for (kind, key) in &self.dirty.retained {
                let (set, base) = if *kind < 14 { (&self.state.hours, 9) }
                    else { (&self.state.days, 14) };
                match *kind - base {
                    0 => put_or_delete(&tx, &mut put, *kind, key,
                        set.totals.get(&key.parse::<u64>().map_err(|e| e.to_string())?))?,
                    1 => put_or_delete(&tx, &mut put, *kind, key, set.applications.get(key))?,
                    2 => put_or_delete(&tx, &mut put, *kind, key, set.rules.get(key))?,
                    3 => put_or_delete(&tx, &mut put, *kind, key,
                        set.unknown.get(&key.parse::<u64>().map_err(|e| e.to_string())?))?,
                    4 => put_or_delete(&tx, &mut put, *kind, key, set.protocols.get(key))?,
                    _ => return Err("observation_store_schema".into()),
                }
            }
            for key in &self.dirty.end_markers {
                put_or_delete(&tx, &mut put, 19, key, self.state.end_markers.get(key))?;
            }
            for key in &self.dirty.dns {
                put_or_delete(&tx, &mut put, 20, key, self.state.dns.get(key))?;
            }
            put_row(&mut put, 0, "", &self.state.meta)?;
        }
        tx.commit().map_err(|e| e.to_string())
    }

    fn record_wal_size(&mut self) {
        let bytes = std::fs::metadata(format!("{}-wal", self.path.display()))
            .map_or(0, |metadata| metadata.len());
        self.wal_peak_bytes = self.wal_peak_bytes.max(bytes);
    }

    pub(super) fn checkpoint(&mut self) -> Result<(), String> {
        self.maintenance_pending = true;
        let busy: i32 = self
            .db
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        if busy != 0 {
            return Err("observation_checkpoint_busy".into());
        }
        self.checkpoints += 1;
        self.maintenance_pending = self.retention_due() || self.space_pressure()?;
        Ok(())
    }

    pub fn close(&mut self) -> Result<(), String> {
        self.state.meta.open_session = false;
        self.dirty.meta = true;
        self.flush()
    }

}
