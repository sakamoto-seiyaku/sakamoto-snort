use super::*;
use crate::migration::upgrade_state_v1_to_v2;

impl ObservationStore {
    pub fn open(path: &Path) -> Result<Self, String> {
        Self::open_with_boot_count(path, None)
    }

    pub fn open_with_boot_count(path: &Path, boot_count: Option<u32>) -> Result<Self, String> {
        Self::open_mode(path, boot_count, false, None)
    }

    pub fn open_with_subjects(
        path: &Path,
        boot_count: Option<u32>,
        uid_map: &HashMap<u32, String>,
    ) -> Result<Self, String> {
        Self::open_mode(path, boot_count, false, Some(uid_map))
    }

    pub fn open_with_boot_count_and_subjects(
        path: &Path,
        boot_count: Option<u32>,
        uid_map: &HashMap<u32, String>,
    ) -> Result<Self, String> {
        Self::open_with_subjects(path, boot_count, uid_map)
    }

    #[cfg(feature = "test-fault-hooks")]
    pub fn open_with_clock_reconcile_for_test(
        path: &Path,
        clock_reconcile: Duration,
    ) -> Result<Self, String> {
        let mut store = Self::open_mode(path, None, false, None)?;
        store.clock_reconcile = clock_reconcile;
        Ok(store)
    }

    /// Read committed history without creating a store or changing its session.
    /// The shared store lock excludes the live writer; running callers must use
    /// its normal snapshot so already received pending increments stay visible.
    pub fn query_saved(path: &Path) -> Result<serde_json::Value, String> {
        let store = Self::open_mode(path, None, true, None)?;
        let mut reply = store.query();
        if store.db.path() == Some("") {
            reply["storage"] = "legacy_json".into();
        }
        reply["visibility"] = "saved_committed".into();
        Ok(reply)
    }

    pub fn query_saved_activity_page(
        path: &Path,
        params: &sakamoto_product_observation::activity::ActivityPageParams,
    ) -> Result<sakamoto_product_observation::activity::ActivityPageResponse, String> {
        let store = Self::open_mode(path, None, true, None)?;
        Ok(store.query_activity_page(params, "saved_store"))
    }

    pub(super) fn open_mode(
        path: &Path,
        boot_count: Option<u32>,
        saved: bool,
        uid_map: Option<&HashMap<u32, String>>,
    ) -> Result<Self, String> {
        #[cfg(any(test, feature = "test-fault-hooks"))]
        let (limits, scaled_test) = RetentionLimits::load(path)?;
        #[cfg(not(any(test, feature = "test-fault-hooks")))]
        let (limits, scaled_test) = (RetentionLimits::default(), false);
        if !saved {
            platform::prepare_directory(path).map_err(|e| e.to_string())?;
        }
        let database = path.with_extension("sqlite3");
        let database_exists = database.try_exists().map_err(|e| e.to_string())?;
        if saved && !database_exists
            && !path.try_exists().map_err(|e| e.to_string())? {
            return Err("observation_history_unavailable".into());
        }
        let lock = platform::lock_store(&path.with_extension("lock"), saved)?;
        // Keep the legacy input path stable at the ABI boundary. SQLite is a
        // sibling file; a committed metadata row is the migration marker.
        if !saved {
            platform::create_database(&database).map_err(|e| e.to_string())?;
        }
        if database.exists() && std::fs::metadata(&database)
            .map_err(|e| e.to_string())?
            .len()
            > limits.database_limit()
        {
            return Err("observation_database_capacity".into());
        }
        let db = if saved && !database_exists {
            Connection::open_in_memory()
        } else if saved {
            Connection::open_with_flags(&database, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        } else { Connection::open(&database) }.map_err(|e| e.to_string())?;
        // Read-only views allow a brief busy timeout to absorb concurrent writer
        // migration/checkpoint locks; live writers remain strictly non-blocking.
        let busy_wait = if saved {
            Duration::from_millis(100)
        } else {
            Duration::ZERO
        };
        db.busy_timeout(busy_wait).map_err(|e| e.to_string())?;
        if !saved || !database_exists { db.execute_batch(
            "PRAGMA page_size=4096; PRAGMA cache_size=-2048; PRAGMA mmap_size=0;
            PRAGMA synchronous=FULL; PRAGMA auto_vacuum=FULL; PRAGMA cache_spill=OFF;
            CREATE TABLE IF NOT EXISTS observation (kind INTEGER NOT NULL, key TEXT NOT NULL,
              value BLOB NOT NULL, PRIMARY KEY(kind,key)) WITHOUT ROWID;",
        )
        .map_err(|e| e.to_string())?;
        let max_pages = (limits.database_limit() / 4096) as i64;
        db.pragma_update(None, "max_page_count", max_pages).map_err(|e| e.to_string())?; }
        let page_size: i64 = db
            .query_row("PRAGMA page_size", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        let oversized: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM observation WHERE length(CAST(key AS BLOB))>192 OR (kind IN (1, 2) AND length(CAST(value AS BLOB))>8192) OR (kind NOT IN (1, 2) AND length(CAST(value AS BLOB))>4096))",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        if page_size != 4096 || oversized {
            return Err("observation_store_bounds".into());
        }
        let meta: Option<Vec<u8>> = db
            .query_row(
                "SELECT value FROM observation WHERE kind=0 AND key=''",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let mut state = if let Some(ref meta) = meta {
            let mut state = State {
                meta: serde_json::from_slice(&meta).map_err(|e| e.to_string())?,
                ..State::default()
            };
            if state.meta.schema != OBSERVATION_STORE_SCHEMA_V1
                && state.meta.schema != OBSERVATION_STORE_SCHEMA
            {
                return Err("observation_store_schema".into());
            }
            let check_capacity = |len: usize, limit: usize| -> Result<(), String> {
                if len > limit {
                    return Err("observation_state_capacity".into());
                }
                Ok(())
            };
            let mut statement = db
                .prepare("SELECT kind,key,value FROM observation WHERE kind<>0")
                .map_err(|e| e.to_string())?;
            let mut rows = statement.query([]).map_err(|e| e.to_string())?;
            while let Some(row) = rows.next().map_err(|e| e.to_string())? {
                let kind: i32 = row.get(0).map_err(|e| e.to_string())?;
                let key: String = row.get(1).map_err(|e| e.to_string())?;
                let bytes: Vec<u8> = row.get(2).map_err(|e| e.to_string())?;
                match kind {
                    1 => {
                        state.baselines.insert(
                            key,
                            serde_json::from_slice(&bytes).map_err(|e| e.to_string())?,
                        );
                        check_capacity(state.baselines.len(), MAX_BASELINES)?;
                    }
                    2 => {
                        state.recent.insert(
                            key,
                            serde_json::from_slice(&bytes).map_err(|e| e.to_string())?,
                        );
                        check_capacity(state.recent.len(), MAX_RECENT)?;
                    }
                    3 => {
                        state.minutes.insert(
                            key.parse::<u64>().map_err(|e| e.to_string())?,
                            serde_json::from_slice(&bytes).map_err(|e| e.to_string())?,
                        );
                        check_capacity(state.minutes.len(), MAX_MINUTES)?;
                    }
                    4 => {
                        state.applications.insert(
                            key,
                            serde_json::from_slice(&bytes).map_err(|e| e.to_string())?,
                        );
                        check_capacity(state.applications.len(), MAX_EFFECT_WINDOWS)?;
                    }
                    5 => {
                        state.rules.insert(
                            key,
                            serde_json::from_slice(&bytes).map_err(|e| e.to_string())?,
                        );
                        check_capacity(state.rules.len(), MAX_EFFECT_WINDOWS)?;
                    }
                    6 => {
                        state.unknown_minutes.insert(
                            key.parse::<u64>().map_err(|e| e.to_string())?,
                            serde_json::from_slice(&bytes).map_err(|e| e.to_string())?,
                        );
                        check_capacity(state.unknown_minutes.len(), MAX_MINUTES)?;
                    }
                    7 => {
                        state.protocols.insert(
                            key,
                            serde_json::from_slice(&bytes).map_err(|e| e.to_string())?,
                        );
                        check_capacity(state.protocols.len(), MAX_PROTOCOL_WINDOWS)?;
                    }
                    8 => {
                        state.rule_names.insert(
                            key.parse::<u64>().map_err(|e| e.to_string())?,
                            serde_json::from_slice(&bytes).map_err(|e| e.to_string())?,
                        );
                        check_capacity(state.rule_names.len(), MAX_RULE_NAMES)?;
                    }
                    9 | 14 => {
                        let target = if kind == 9 { &mut state.hours } else { &mut state.days };
                        target.totals.insert(key.parse::<u64>().map_err(|e| e.to_string())?,
                            serde_json::from_slice(&bytes).map_err(|e| e.to_string())?);
                        check_capacity(target.totals.len(), MAX_MINUTES)?;
                    }
                    10 | 15 => {
                        let target = if kind == 10 { &mut state.hours } else { &mut state.days };
                        target.applications.insert(key,
                            serde_json::from_slice(&bytes).map_err(|e| e.to_string())?);
                        check_capacity(target.applications.len(), MAX_EFFECT_WINDOWS)?;
                    }
                    11 | 16 => {
                        let target = if kind == 11 { &mut state.hours } else { &mut state.days };
                        target.rules.insert(key,
                            serde_json::from_slice(&bytes).map_err(|e| e.to_string())?);
                        check_capacity(target.rules.len(), MAX_EFFECT_WINDOWS)?;
                    }
                    12 | 17 => {
                        let target = if kind == 12 { &mut state.hours } else { &mut state.days };
                        target.unknown.insert(key.parse::<u64>().map_err(|e| e.to_string())?,
                            serde_json::from_slice(&bytes).map_err(|e| e.to_string())?);
                        check_capacity(target.unknown.len(), MAX_MINUTES)?;
                    }
                    13 | 18 => {
                        let target = if kind == 13 { &mut state.hours } else { &mut state.days };
                        target.protocols.insert(key,
                            serde_json::from_slice(&bytes).map_err(|e| e.to_string())?);
                        check_capacity(target.protocols.len(), MAX_PROTOCOL_WINDOWS)?;
                    }
                    19 => {
                        state.end_markers.insert(key,
                            serde_json::from_slice(&bytes).map_err(|e| e.to_string())?);
                        check_capacity(state.end_markers.len(), MAX_END_MARKERS)?;
                    }
                    20 => {
                        state.dns.insert(key,
                            serde_json::from_slice(&bytes).map_err(|e| e.to_string())?);
                        check_capacity(state.dns.len(), MAX_DNS_RECENT)?;
                    }
                    _ => return Err("observation_store_schema".into()),
                }
            }
            state
        } else {
            let existing: i64 = db
                .query_row("SELECT count(*) FROM observation", [], |r| r.get(0))
                .map_err(|e| e.to_string())?;
            if existing != 0 {
                return Err("observation_missing_metadata".into());
            }
            match File::open(path) {
                Ok(file) => {
                    if file.metadata().map_err(|e| e.to_string())?.len() > MAX_SNAPSHOT {
                        return Err("observation_snapshot_too_large".into());
                    }
                    let mut bytes = Vec::new();
                    file.take(MAX_SNAPSHOT + 1)
                        .read_to_end(&mut bytes)
                        .map_err(|e| e.to_string())?;
                    if bytes.len() as u64 > MAX_SNAPSHOT {
                        return Err("observation_snapshot_too_large".into());
                    }
                    serde_json::from_slice(&bytes)
                        .map_err(|e| format!("observation_store_corrupt:{e}"))?
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::default(),
                Err(e) => return Err(e.to_string()),
            }
        };
        let migrated_from_v1 = if state.meta.schema == OBSERVATION_STORE_SCHEMA_V1 {
            upgrade_state_v1_to_v2(&mut state, uid_map)?;
            true
        } else if state.meta.schema == OBSERVATION_STORE_SCHEMA {
            false
        } else {
            return Err("observation_store_schema".into());
        };
        if state.meta.evicted_attributed.packets == [0; 2]
            && state.meta.evicted_attributed.bytes == [0; 2]
            && (state.meta.evicted.packets != [0; 2] || state.meta.evicted.bytes != [0; 2]) {
            state.meta.evicted_attributed = state.meta.evicted.difference(&state.meta.evicted_unknown)?;
        }
        Self::validate_state(&state)?;
        if state.meta.attribution_schema == 0 {
            // Earlier committed history has no directional provenance. Preserve
            // every total without guessing from its latest winner or config.
            state.meta.attribution_unknown = state.meta.totals;
            state.meta.legacy_unattributed = state.meta.totals;
            state.meta.attribution_schema = 1;
        }
        if state.meta.protocol_schema == 0 {
            // V4 and earlier records cannot prove which labels covered their
            // historical increments. Preserve totals and mark that boundary.
            state.meta.legacy_protocol_unavailable = state.meta.totals;
            state.meta.l4_unknown = state.meta.totals;
            state.meta.l7_unknown = state.meta.totals;
            state.meta.protocol_schema = 1;
        }
        let receipt_now = (!scaled_test).then(|| Self::boot_clock(boot_count)).flatten();
        let (boot_id, uptime_at_open_us) = receipt_now.as_ref()
            .map_or_else(|| (String::new(), 0), |clock| (clock.boot_id.clone(), clock.uptime_us));
        let clock_origin_us = if state.meta.retention_watermark_us != 0 {
            let downtime = if !boot_id.is_empty()
                && state.meta.retention_boot_id == boot_id
                && uptime_at_open_us >= state.meta.retention_uptime_us {
                uptime_at_open_us - state.meta.retention_uptime_us
            } else { 0 };
            state.meta.retention_watermark_us.saturating_add(downtime)
        } else {
            state.meta.last_activity_us.unwrap_or_else(Self::wall_now_us)
        };
        let stale_generations_pending = state.meta.current_generation != 0
            && (state.baselines.values().any(|row|
                row.record.generation != state.meta.current_generation)
                || state.end_markers.keys().any(|key|
                    key_generation(key) != Some(state.meta.current_generation)));
        let mut subject_directory = HashMap::new();
        let mut uid_directory = HashMap::new();
        if let Some(map) = uid_map {
            for (&uid, subj) in map {
                if !subj.is_empty() {
                    subject_directory.insert(fnv1a64_subject_id(subj), subj.clone());
                    uid_directory.insert(uid, subj.clone());
                }
            }
        }
        let mut store = Self {
            path: database,
            _lock: lock,
            db,
            committed: state.meta.clone(),
            state,
            dirty: Dirty::default(),
            last_flush: Instant::now(),
            save_error: None,
            uncertain: false,
            commits: 0,
            checkpoints: 0,
            wal_peak_bytes: 0,
            maintenance_pending: false,
            retention_work_pending: false,
            limits,
            scaled_test,
            boot_id,
            clock_origin_us,
            clock_started: Instant::now(),
            clock_held: false,
            clock_candidate: None,
            clock_reconcile: CLOCK_RECONCILE,
            stale_generations_pending,
            receipt_now,
            subject_directory,
            uid_directory,
        };
        if saved {
            // An interrupted writer is evidence of a possible missing tail,
            // but reading alone must neither recover nor start a new session.
            store.uncertain = store.state.meta.open_session;
            return Ok(store);
        }
        if meta.is_none() || migrated_from_v1 {
            store.migrate(migrated_from_v1)?;
        }
        let vacuum_mode: i64 = store.db.query_row("PRAGMA auto_vacuum", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        if vacuum_mode != 1 {
            store.db.execute_batch("PRAGMA auto_vacuum=FULL; VACUUM;")
                .map_err(|e| e.to_string())?;
        }
        store.db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; PRAGMA journal_size_limit=0;")
            .map_err(|e| e.to_string())?;
        platform::sync_parent(path).map_err(|e| e.to_string())?;
        if store.state.meta.open_session {
            store.state.meta.recoveries = store.state.meta.recoveries.saturating_add(1);
            store.state.meta.gaps = store.state.meta.gaps.saturating_add(1);
        }
        store.state.meta.open_session = true;
        store.dirty.meta = true;
        store.flush()?;
        Ok(store)
    }

}
