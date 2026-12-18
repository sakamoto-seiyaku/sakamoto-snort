use super::*;

impl ObservationStore {
    pub(super) fn migrate(&mut self) -> Result<(), String> {
        // The import transaction walks the bounded live state directly. It
        // does not expand the normal 4096-key dirty set to all historical rows.
        let tx = self.db.transaction().map_err(|e| e.to_string())?;
        {
            let mut put = tx.prepare_cached(UPSERT_ROW).map_err(|e| e.to_string())?;
            for (key, value) in &self.state.baselines {
                put_row(&mut put, 1, key, value)?;
            }
            for (key, value) in &self.state.recent {
                put_row(&mut put, 2, key, value)?;
            }
            for (key, value) in &self.state.minutes {
                put_row(&mut put, 3, &key.to_string(), value)?;
            }
            for (key, value) in &self.state.applications {
                put_row(&mut put, 4, key, value)?;
            }
            for (key, value) in &self.state.rules {
                put_row(&mut put, 5, key, value)?;
            }
            for (key, value) in &self.state.unknown_minutes {
                put_row(&mut put, 6, &key.to_string(), value)?;
            }
            for (key, value) in &self.state.protocols {
                put_row(&mut put, 7, key, value)?;
            }
            for (key, value) in &self.state.rule_names {
                put_row(&mut put, 8, &key.to_string(), value)?;
            }
            for (base, set) in [(9, &self.state.hours), (14, &self.state.days)] {
                for (key, value) in &set.totals { put_row(&mut put, base, &key.to_string(), value)?; }
                for (key, value) in &set.applications { put_row(&mut put, base + 1, key, value)?; }
                for (key, value) in &set.rules { put_row(&mut put, base + 2, key, value)?; }
                for (key, value) in &set.unknown { put_row(&mut put, base + 3, &key.to_string(), value)?; }
                for (key, value) in &set.protocols { put_row(&mut put, base + 4, key, value)?; }
            }
            for (key, value) in &self.state.end_markers {
                put_row(&mut put, 19, key, value)?;
            }
            for (key, value) in &self.state.dns {
                put_row(&mut put, 20, key, value)?;
            }
            put_row(&mut put, 0, "", &self.state.meta)?;
        }
        let count: i64 = tx
            .query_row("SELECT count(*) FROM observation", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        let meta: Vec<u8> = tx
            .query_row(
                "SELECT value FROM observation WHERE kind=0 AND key=''",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        let integrity: String = tx
            .query_row("PRAGMA quick_check", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        if count as usize
            != 1 + self.state.baselines.len()
                + self.state.recent.len()
                + self.state.minutes.len()
                + self.state.applications.len()
                + self.state.rules.len()
                + self.state.unknown_minutes.len()
                + self.state.protocols.len()
                + self.state.rule_names.len()
                + [&self.state.hours, &self.state.days].iter().map(|set|
                    set.totals.len() + set.applications.len() + set.rules.len()
                        + set.unknown.len() + set.protocols.len()).sum::<usize>()
                + self.state.end_markers.len()
                + self.state.dns.len()
            || meta != serde_json::to_vec(&self.state.meta).map_err(|e| e.to_string())?
            || integrity != "ok"
        {
            return Err("observation_migration_verification".into());
        }
        tx.commit().map_err(|e| e.to_string())?;
        self.committed = self.state.meta.clone();
        self.commits += 1;
        Ok(())
    }

}
