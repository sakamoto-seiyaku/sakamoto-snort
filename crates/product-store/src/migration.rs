use super::*;

fn resolve_v1_uid_subject(uid: u32, uid_map: Option<&HashMap<u32, String>>) -> (String, u64, Option<u32>) {
    let raw_uid = (uid != u32::MAX).then_some(uid);
    if let Some(u) = raw_uid {
        if let Some(mapped) = uid_map.and_then(|m| m.get(&u)).filter(|s| !s.is_empty()) {
            let sid = fnv1a64_subject_id(mapped);
            return (mapped.clone(), sid, Some(u));
        }
        let subj = default_uid_subject(u);
        let sid = fnv1a64_subject_id(&subj);
        return (subj, sid, Some(u));
    }
    ("unknown".to_string(), 0, None)
}

fn upgrade_window_maps(
    applications: &mut BTreeMap<String, ApplicationWindow>,
    rules: &mut BTreeMap<String, RuleWindow>,
    protocols: &mut BTreeMap<String, ProtocolWindow>,
    uid_map: Option<&HashMap<u32, String>>,
) -> Result<(), String> {
    let old_apps = std::mem::take(applications);
    for (_, mut win) in old_apps {
        let (subj, sid, raw_uid) = if win.subject.is_empty() {
            resolve_v1_uid_subject(win.uid, uid_map)
        } else {
            let sid = if win.subject_id != 0 {
                win.subject_id
            } else {
                fnv1a64_subject_id(&win.subject)
            };
            (win.subject.clone(), sid, win.raw_uid.or((win.uid != u32::MAX).then_some(win.uid)))
        };
        win.subject = subj;
        win.subject_id = sid;
        win.raw_uid = raw_uid;
        let new_key = app_window_key(win.minute, &win.subject, win.subject_id, win.actual_action);
        if let Some(existing) = applications.get_mut(&new_key) {
            existing.counts.add(&win.counts)?;
        } else {
            applications.insert(new_key, win);
        }
    }

    let old_rules = std::mem::take(rules);
    for (_, mut win) in old_rules {
        if win.attribution.subject.is_empty() {
            let (subj, sid, _) = resolve_v1_uid_subject(win.attribution.uid, uid_map);
            win.attribution.subject = subj;
            win.attribution.subject_id = sid;
        } else if win.attribution.subject_id == 0 && win.attribution.subject != "unknown" {
            win.attribution.subject_id = fnv1a64_subject_id(&win.attribution.subject);
        }
        let new_key = rule_window_key(
            win.minute,
            &win.attribution.subject,
            win.attribution.subject_id,
            win.attribution.network,
            win.attribution.policy_generation,
            win.attribution.policy_revision,
            win.attribution.policy_hash,
            win.attribution.winner,
            win.attribution.mode,
            win.attribution.declared_action,
            win.attribution.actual_action,
        );
        if let Some(existing) = rules.get_mut(&new_key) {
            existing.attribution.harmonize_uid(win.attribution.uid);
            if !existing.attribution.name.is_empty()
                && !win.attribution.name.is_empty()
                && existing.attribution.name != win.attribution.name
            {
                existing.attribution.name.clear();
            } else if existing.attribution.name.is_empty() && !win.attribution.name.is_empty() {
                existing.attribution.name = win.attribution.name.clone();
            }
            existing.counts.add(&win.counts)?;
        } else {
            rules.insert(new_key, win);
        }
    }

    let old_protos = std::mem::take(protocols);
    for (_, mut win) in old_protos {
        let (subj, sid, _) = if win.subject.is_empty() {
            resolve_v1_uid_subject(win.uid, uid_map)
        } else {
            let sid = if win.subject_id != 0 {
                win.subject_id
            } else {
                fnv1a64_subject_id(&win.subject)
            };
            (win.subject.clone(), sid, None)
        };
        win.subject = subj;
        win.subject_id = sid;
        let new_key = protocol_window_key(
            win.minute,
            &win.subject,
            win.subject_id,
            win.actual_action,
            win.layer,
            win.protocol_id,
        );
        if let Some(existing) = protocols.get_mut(&new_key) {
            existing.counts.add(&win.counts)?;
        } else {
            protocols.insert(new_key, win);
        }
    }
    Ok(())
}

/// Lossless upgrade of a `schema = 1` in-memory `State` to `schema = 2`:
/// re-keys minute/hour/day application and protocol windows by canonical
/// `subject` (`"{minute:020}:{subject}:{actual_action}"`) and populates
/// `subject` / `subject_id` on baselines, recent flows, and rule windows.
pub(super) fn upgrade_state_v1_to_v2(
    state: &mut State,
    uid_map: Option<&HashMap<u32, String>>,
) -> Result<(), String> {
    upgrade_window_maps(
        &mut state.applications,
        &mut state.rules,
        &mut state.protocols,
        uid_map,
    )?;
    upgrade_window_maps(
        &mut state.hours.applications,
        &mut state.hours.rules,
        &mut state.hours.protocols,
        uid_map,
    )?;
    upgrade_window_maps(
        &mut state.days.applications,
        &mut state.days.rules,
        &mut state.days.protocols,
        uid_map,
    )?;
    for baseline in state.baselines.values_mut().chain(state.recent.values_mut()) {
        if baseline.subject.is_none() {
            let (subj, sid, _) = resolve_v1_uid_subject(baseline.record.uid, uid_map);
            baseline.subject = Some(subj);
            if baseline.record.subject_id == 0 {
                baseline.record.subject_id = sid;
            }
        }
    }
    for dns in state.dns.values_mut() {
        if dns.subject.is_none() && dns.record.uid != u32::MAX {
            let (subj, _, _) = resolve_v1_uid_subject(dns.record.uid, uid_map);
            dns.subject = Some(subj);
        }
    }
    state.meta.schema = OBSERVATION_STORE_SCHEMA;
    Ok(())
}

impl ObservationStore {
    pub(super) fn migrate(&mut self, replace_existing: bool) -> Result<(), String> {
        // The import/upgrade transaction walks the bounded live state directly.
        // It does not expand the normal 4096-key dirty set to all historical rows.
        let tx = self.db.transaction().map_err(|e| e.to_string())?;
        if replace_existing {
            tx.execute("DELETE FROM observation", [])
                .map_err(|e| e.to_string())?;
        }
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
