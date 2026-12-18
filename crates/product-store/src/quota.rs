use super::*;

impl ObservationStore {
    pub(super) fn record_save_error(&mut self, error: &str) {
        self.save_error = Some(error.to_owned());
        if !self.uncertain { self.mark_gap(); }
        self.uncertain = true;
    }
    pub(super) fn space_pressure(&self) -> Result<bool, String> {
        let (_, actual) = self.owned_files()?;
        let pages: i64 = self.db.query_row("PRAGMA page_count", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        let free: i64 = self.db.query_row("PRAGMA freelist_count", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        let max_pages = (self.limits.database_limit() / 4096) as i64;
        let warning_pages = max_pages - (max_pages / 10).max(1);
        let headroom = (64 * 1024).min(self.limits.budget_bytes / 16);
        Ok(actual.saturating_add(self.limits.working_reserve_bytes)
            > self.limits.budget_bytes.saturating_sub(headroom)
            || (pages >= warning_pages && free < 8))
    }

    pub(super) fn retire_unused_names(&mut self) -> bool {
        let available = MAX_DIRTY.saturating_sub(self.dirty.len()).min(64);
        if available == 0 { return false; }
        let mut referenced = BTreeSet::new();
        for row in self.state.rules.values().chain(self.state.hours.rules.values())
            .chain(self.state.days.rules.values()) {
            referenced.insert(row.attribution.winner);
        }
        for row in self.state.baselines.values().filter(|row| !row.record.ended)
            .chain(self.state.recent.values()) {
            for a in &row.record.attribution {
                if a.valid && a.winner != 0 { referenced.insert(a.winner); }
            }
        }
        let candidates: Vec<_> = self.state.rule_names.keys()
            .filter(|version| !referenced.contains(version)).take(available).copied().collect();
        for version in &candidates {
            self.state.rule_names.remove(version);
            self.dirty.rule_names.insert(*version);
        }
        !candidates.is_empty()
    }

    pub(super) fn reclaim_pressure(&mut self) -> Result<bool, String> {
        // Callers advance ordinary expiry first. Each pressure call then
        // changes only one bounded unit before the next write attempt.
        if self.stale_generations_pending && self.dirty.len() < MAX_DIRTY / 2 {
            self.retire_old_generation_rows(RETENTION_ROWS_PER_BATCH);
            return Ok(true);
        }
        // END detail can be reclaimed while a large tier transition is
        // partially staged. This gives a FULL retry space to commit the
        // transition without starting another tier transition.
        if !self.state.dns.is_empty() {
            if !self.dirty_room_for(1) { return Ok(false); }
            self.expire_oldest_dns();
            return Ok(true);
        }
        if let Some((key, _)) = self.oldest_recent() {
            if !self.dirty_room_for(3) { return Ok(false); }
            self.expire_recent(key.clone());
            return Ok(true);
        }
        if self.retire_unused_names() { return Ok(true); }
        if let Some(transition) = self.state.meta.transition {
            let bound = match transition {
                RetentionTransition::Rollup { from, start, .. } =>
                    self.next_tier_step_dirty_bound(from, start, false),
                RetentionTransition::EvictDay { start } =>
                    self.next_tier_step_dirty_bound(14, start, true),
            };
            if !self.dirty_room_for(bound) { return Ok(false); }
            return match transition {
                RetentionTransition::Rollup { from, to, start } =>
                    self.rollup_step(from, to, start, if to == 9 { 3600 } else { 86400 }),
                RetentionTransition::EvictDay { start } => self.discard_day_step(start),
            };
        }
        if let Some((&start, _)) = self.state.minutes.first_key_value() {
            if !self.dirty_room_for(self.next_tier_step_dirty_bound(3, start, false)) {
                return Ok(false);
            }
            return self.rollup_step(3, 9, start, 3600);
        }
        if let Some((&start, _)) = self.state.hours.totals.first_key_value() {
            if !self.dirty_room_for(self.next_tier_step_dirty_bound(9, start, false)) {
                return Ok(false);
            }
            return self.rollup_step(9, 14, start, 86400);
        }
        if let Some((&start, _)) = self.state.days.totals.first_key_value() {
            if !self.dirty_room_for(self.next_tier_step_dirty_bound(14, start, true)) {
                return Ok(false);
            }
            return self.discard_day_step(start);
        }
        Ok(false)
    }
    fn owned_files(&self) -> Result<(BTreeMap<String, u64>, u64), String> {
        let parent = self.path.parent().ok_or("observation_store_parent")?;
        let stem = self.path.file_name().unwrap().to_string_lossy().into_owned();
        let predecessor = self.path.with_extension("json").file_name().unwrap()
            .to_string_lossy().into_owned();
        let lock = self.path.with_extension("lock").file_name().unwrap()
            .to_string_lossy().into_owned();
        #[cfg(any(test, feature = "test-fault-hooks"))]
        let test_config = RetentionLimits::test_config_path(&self.path).file_name().unwrap()
            .to_string_lossy().into_owned();
        let mut files = BTreeMap::<String, u64>::new();
        let mut total = 0u64;
        let entries = std::fs::read_dir(parent).map_err(|e| e.to_string())?;
        for entry in entries {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name().to_string_lossy().into_owned();
            #[cfg(any(test, feature = "test-fault-hooks"))]
            let is_test_config = name == test_config;
            #[cfg(not(any(test, feature = "test-fault-hooks")))]
            let is_test_config = false;
            if name != predecessor && name != lock && !is_test_config
                && !name.starts_with(&stem) { continue; }
            let metadata = entry.metadata().map_err(|e| e.to_string())?;
            if metadata.is_file() {
                total = total.saturating_add(metadata.len());
                files.insert(name, metadata.len());
            }
        }
        Ok((files, total))
    }

    pub(super) fn storage_space(&self) -> serde_json::Value {
        let Ok((files, total)) = self.owned_files() else {
            return serde_json::json!({"error": "directory_unreadable"});
        };
        serde_json::json!({"files": files, "actual_bytes": total,
            "working_reserve_bytes": self.limits.working_reserve_bytes,
            "budget_bytes": self.limits.budget_bytes,
            "within_budget": total.saturating_add(self.limits.working_reserve_bytes)
                <= self.limits.budget_bytes})
    }

}
