//! Transactional observation windows and bounded recent DNS decisions.
use sakamoto_product_observation::{
    decode_protocol_bitmap_labels, default_uid_subject, fnv1a64_subject_id,
    historical_protocol_label, protocol_label, protocol_mask, scope_drop_reason_label,
    Attribution, FlowRecord, SUBJECT_KIND_DEVICE,
};
use sakamoto_product_observation::dns_observation::DnsRecord;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

mod dns_keys;
use dns_keys::StoredDnsKey;
mod platform;
mod schema;
mod migration;
mod ingestion;
mod retention;
mod quota;
mod persistence;
mod query;
mod activity;

#[cfg(test)]
mod tests;

pub const OBSERVATION_STORE_SCHEMA: u32 = 2;
const OBSERVATION_STORE_SCHEMA_V1: u32 = 1;
const MAX_SNAPSHOT: u64 = 64 * 1024 * 1024;
const MAX_BASELINES: usize = 131072;
const MAX_END_MARKERS: usize = 262144;
const MAX_RECENT: usize = 32768;
const MAX_DNS_RECENT: usize = 4096;
const MAX_MINUTES: usize = 262144;
const MAX_DIRTY: usize = 4096;
const MAX_EFFECT_WINDOWS: usize = 65536;
const MAX_PROTOCOL_WINDOWS: usize = 65536;
const MAX_RULE_NAMES: usize = 65536;
const FLUSH_ROWS: usize = 2048;
const FLUSH_INTERVAL: Duration = Duration::from_secs(1);
// The 256 MiB owner budget includes the retained <=64 MiB predecessor,
// <=64 MiB database (indexes included), bounded WAL and bookkeeping. With
// cache spilling disabled, one bounded transaction writes each database page
// at most once at commit. Checkpoint before another transaction at 16 MiB.
const DATABASE_LIMIT: u64 = 64 * 1024 * 1024;
const WAL_LIMIT: u64 = 16 * 1024 * 1024;
const MAX_QUERY_MINUTES: usize = 2880;
const MAX_QUERY_HOURS: usize = 720;
const MAX_QUERY_DAYS: usize = 180;
const RECENT_US: u64 = 24 * 60 * 60 * 1_000_000;
const MINUTE_US: u64 = 60 * 1_000_000;
const HOUR_US: u64 = 60 * MINUTE_US;
const DAY_US: u64 = 24 * HOUR_US;
const MINUTE_AGE_US: u64 = 48 * HOUR_US;
const HOUR_AGE_US: u64 = 30 * DAY_US;
const DAY_AGE_US: u64 = 180 * DAY_US;
const RETENTION_ROWS_PER_BATCH: usize = 256;
const FULL_RECLAIM_ATTEMPTS: usize = 32;
const MAX_PROTOCOLS_PER_APP_BUCKET: usize = 128;
const STORAGE_BUDGET: u64 = 256 * 1024 * 1024;
// Includes a further 4 MiB for bounded DNS details, keys and pending writes.
const WORKING_RESERVE: u64 = 52 * 1024 * 1024;
const CLOCK_RECONCILE: Duration = Duration::from_secs(60);
#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "test-fault-hooks"), derive(Deserialize))]
#[cfg_attr(any(test, feature = "test-fault-hooks"), serde(deny_unknown_fields))]
struct RetentionLimits {
    minute_age_us: u64,
    hour_age_us: u64,
    day_age_us: u64,
    end_age_us: u64,
    budget_bytes: u64,
    working_reserve_bytes: u64,
    #[cfg_attr(any(test, feature = "test-fault-hooks"), serde(default))]
    clock_offset_us: u64,
}
impl Default for RetentionLimits {
    fn default() -> Self {
        Self { minute_age_us: MINUTE_AGE_US, hour_age_us: HOUR_AGE_US,
            day_age_us: DAY_AGE_US, end_age_us: RECENT_US,
            budget_bytes: STORAGE_BUDGET, working_reserve_bytes: WORKING_RESERVE,
            clock_offset_us: 0 }
    }
}
impl RetentionLimits {
    fn database_limit(self) -> u64 {
        DATABASE_LIMIT.min((self.budget_bytes - self.working_reserve_bytes) / 3)
            / 4096 * 4096
    }
    #[cfg(any(test, feature = "test-fault-hooks"))]
    fn test_config_path(path: &Path) -> PathBuf {
        path.with_extension("retention-test.json")
    }

    #[cfg(any(test, feature = "test-fault-hooks"))]
    fn load(path: &Path) -> Result<(Self, bool), String> {
        let config_path = Self::test_config_path(path);
        let bytes = match std::fs::read(config_path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((Self::default(), false)),
            Err(e) => return Err(e.to_string()),
        };
        if bytes.len() > 4096 { return Err("observation_retention_config_size".into()); }
        let limits: Self = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        if limits.minute_age_us < MINUTE_US || limits.hour_age_us < limits.minute_age_us
            || limits.day_age_us < limits.hour_age_us || limits.end_age_us == 0
            || limits.budget_bytes < 64 * 1024 || limits.budget_bytes > STORAGE_BUDGET
            || limits.working_reserve_bytes > limits.budget_bytes / 2
            || limits.clock_offset_us > 365 * DAY_US {
            return Err("observation_retention_config_bounds".into());
        }
        Ok((limits, true))
    }
}

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
struct Counts {
    packets: [u64; 2],
    bytes: [u64; 2],
}
impl Counts {
    fn add(&mut self, delta: &Self) -> Result<(), String> {
        for i in 0..2 {
            self.packets[i] = self.packets[i]
                .checked_add(delta.packets[i])
                .ok_or("packet_overflow")?;
            self.bytes[i] = self.bytes[i]
                .checked_add(delta.bytes[i])
                .ok_or("byte_overflow")?;
        }
        Ok(())
    }
    fn difference(&self, smaller: &Self) -> Result<Self, String> {
        let mut result = Self::default();
        for side in 0..2 {
            result.packets[side] = self.packets[side]
                .checked_sub(smaller.packets[side]).ok_or("observation_count_underflow")?;
            result.bytes[side] = self.bytes[side]
                .checked_sub(smaller.bytes[side]).ok_or("observation_count_underflow")?;
        }
        Ok(result)
    }
}
/// Bounded subject segment for SQLite window keys (`<= 64` bytes).
/// Guarantees `app_window_key`, `protocol_window_key`, and `rule_window_key`
/// stay strictly `<= 192` bytes even with `MAX_SUBJECT_LEN = 160` and all
/// numeric fields at `u64::MAX` / `u32::MAX` (`122 + 64 = 186 <= 192`).
pub(crate) fn subject_key_part(subject: &str, subject_id: u64) -> String {
    if subject.len() <= 64 {
        return subject.to_string();
    }
    let mut end = 47.min(subject.len());
    while end > 0 && !subject.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}#{subject_id:016x}", &subject[..end])
}

pub(crate) fn app_window_key(minute: u64, subject: &str, subject_id: u64, actual_action: u8) -> String {
    format!("{minute:020}:{}:{actual_action}", subject_key_part(subject, subject_id))
}

pub(crate) fn protocol_window_key(
    minute: u64,
    subject: &str,
    subject_id: u64,
    actual_action: u8,
    layer: ProtocolLayer,
    protocol_id: u32,
) -> String {
    format!(
        "{minute:020}:{}:{actual_action}:{}:{protocol_id}",
        subject_key_part(subject, subject_id),
        layer.key()
    )
}

pub(crate) fn flow_src_ip_string(family: u8, addresses: &[u8]) -> Option<String> {
    match family {
        4 if addresses.len() >= 4 => Some(
            std::net::Ipv4Addr::new(addresses[0], addresses[1], addresses[2], addresses[3])
                .to_string(),
        ),
        6 if addresses.len() >= 16 => {
            let src: [u8; 16] = addresses[0..16].try_into().ok()?;
            Some(std::net::Ipv6Addr::from(src).to_string())
        }
        _ => None,
    }
}

pub(crate) fn flow_dst_ip_string(family: u8, addresses: &[u8]) -> Option<String> {
    match family {
        4 if addresses.len() >= 8 => Some(
            std::net::Ipv4Addr::new(addresses[4], addresses[5], addresses[6], addresses[7])
                .to_string(),
        ),
        6 if addresses.len() >= 32 => {
            let dst: [u8; 16] = addresses[16..32].try_into().ok()?;
            Some(std::net::Ipv6Addr::from(dst).to_string())
        }
        _ => None,
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct ApplicationWindow {
    minute: u64,
    #[serde(default)]
    uid: u32,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    subject_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    raw_uid: Option<u32>,
    actual_action: u8,
    counts: Counts,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RuleReference {
    policy_generation: u64,
    policy_revision: u64,
    policy_hash: u64,
    winner: u64,
    uid: u32,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    subject_id: u64,
    network: u32,
    declared_action: u8,
    actual_action: u8,
    mode: u8,
    name: String,
}
impl From<&Attribution> for RuleReference {
    fn from(a: &Attribution) -> Self {
        Self {
            policy_generation: a.policy_generation,
            policy_revision: a.policy_revision,
            policy_hash: a.policy_hash,
            winner: a.winner,
            uid: a.uid,
            subject: String::new(),
            subject_id: 0,
            network: a.network,
            declared_action: a.declared_action,
            actual_action: a.actual_action,
            mode: a.mode,
            name: a.name.clone(),
        }
    }
}
impl RuleReference {
    fn with_subject(a: &Attribution, subject: String, subject_id: u64) -> Self {
        let mut out = Self::from(a);
        out.subject = subject;
        out.subject_id = subject_id;
        out
    }
    fn same_core(&self, other: &Self) -> bool {
        self.policy_generation == other.policy_generation
            && self.policy_revision == other.policy_revision
            && self.policy_hash == other.policy_hash
            && self.winner == other.winner
            && self.subject == other.subject
            && self.network == other.network
            && self.declared_action == other.declared_action
            && self.actual_action == other.actual_action
            && self.mode == other.mode
    }
    fn harmonize_uid(&mut self, incoming_uid: u32) {
        if self.uid != incoming_uid {
            self.uid = u32::MAX;
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct RuleWindow {
    minute: u64,
    attribution: RuleReference,
    counts: Counts,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum ProtocolLayer {
    #[serde(rename = "l4")]
    L4,
    #[serde(rename = "l7")]
    L7,
    #[serde(rename = "l7_none")]
    L7None,
    #[serde(rename = "l7_unavailable")]
    L7Unavailable,
}
impl ProtocolLayer {
    fn key(self) -> &'static str {
        match self {
            Self::L4 => "l4",
            Self::L7 => "l7",
            Self::L7None => "l7_none",
            Self::L7Unavailable => "l7_unavailable",
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct ProtocolWindow {
    minute: u64,
    #[serde(default)]
    uid: u32,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    subject_id: u64,
    actual_action: u8,
    layer: ProtocolLayer,
    protocol_id: u32,
    key: String,
    counts: Counts,
}

#[derive(Clone, Serialize, Deserialize)]
struct Baseline {
    record: FlowRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    subject: Option<String>,
    first_end_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    first_end_clock: Option<ReceiptClock>,
}
// A UTC correction must not add elapsed age to an observation just consumed.
// Only compare uptime within the same platform clock identity.
#[derive(Clone, Serialize, Deserialize)]
struct ReceiptClock {
    boot_id: String,
    uptime_us: u64,
}
impl ReceiptClock {
    fn valid(&self) -> bool {
        platform::valid_clock_id(&self.boot_id)
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct EndMarker {
    incarnation: u64,
}
#[derive(Clone, Default, Serialize, Deserialize)]
struct WindowSet {
    totals: BTreeMap<u64, Counts>,
    unknown: BTreeMap<u64, Counts>,
    applications: BTreeMap<String, ApplicationWindow>,
    rules: BTreeMap<String, RuleWindow>,
    protocols: BTreeMap<String, ProtocolWindow>,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum RetentionTransition {
    Rollup { from: i32, to: i32, start: u64 },
    EvictDay { start: u64 },
}
fn first_at<T: Clone>(rows: &BTreeMap<String, T>, start: u64) -> Option<(String, T)> {
    let prefix = format!("{start:020}:");
    rows.range(prefix.clone()..).next()
        .filter(|(key, _)| key.starts_with(&prefix))
        .map(|(key, row)| (key.clone(), row.clone()))
}

fn latest_rows_at<T: Clone>(rows: &BTreeMap<String, T>, start: u64,
    limit: usize) -> BTreeMap<String, T> {
    let lower = format!("{start:020}:");
    let upper = format!("{start:020};");
    rows.range(lower..upper).rev().take(limit)
        .map(|(key, row)| (key.clone(), row.clone())).collect()
}

fn count_rows_at<T>(rows: &BTreeMap<String, T>, start: u64) -> usize {
    let lower = format!("{start:020}:");
    let upper = format!("{start:020};");
    rows.range(lower..upper).count()
}

fn overlapping_rows<T, U>(source: &BTreeMap<String, T>, target: &BTreeMap<String, U>,
    start: u64, target_start: u64) -> usize {
    let lower = format!("{start:020}:");
    let upper = format!("{start:020};");
    source.range(lower..upper)
        .filter(|(key, _)| target.contains_key(&rekey(target_start, key)))
        .count()
}

fn has_valid_window_key_prefix(key: &str) -> bool {
    let bytes = key.as_bytes();
    bytes.len() >= 21
        && key.is_char_boundary(20)
        && bytes[..20].iter().all(|b| b.is_ascii_digit())
        && bytes[20] == b':'
}

pub(crate) fn rule_window_key(
    minute: u64,
    subject: &str,
    subject_id: u64,
    network: u32,
    policy_generation: u64,
    policy_revision: u64,
    policy_hash: u64,
    winner: u64,
    mode: u8,
    declared_action: u8,
    actual_action: u8,
) -> String {
    format!(
        "{minute:020}:{}:{}:{}:{}:{}:{}:{}:{}:{}",
        subject_key_part(subject, subject_id),
        network,
        policy_generation,
        policy_revision,
        policy_hash,
        winner,
        mode,
        declared_action,
        actual_action
    )
}

fn rekey(start: u64, key: &str) -> String {
    if key.len() >= 20 && key.is_char_boundary(20) {
        format!("{start:020}{}", &key[20..])
    } else {
        format!("{start:020}:{key}")
    }
}

fn merged_application(old: Option<&ApplicationWindow>, source: &ApplicationWindow,
    start: u64) -> Result<ApplicationWindow, String> {
    let mut row = old.cloned().unwrap_or_else(|| {
        let mut row = source.clone(); row.minute = start; row.counts = Counts::default(); row
    });
    if row.minute != start || row.subject != source.subject || row.actual_action != source.actual_action {
        return Err("observation_rollup_application_conflict".into());
    }
    row.counts.add(&source.counts)?;
    Ok(row)
}

fn merged_rule(old: Option<&RuleWindow>, source: &RuleWindow,
    start: u64) -> Result<RuleWindow, String> {
    let mut row = old.cloned().unwrap_or_else(|| {
        let mut row = source.clone(); row.minute = start; row.counts = Counts::default(); row
    });
    if row.minute != start || !row.attribution.same_core(&source.attribution) {
        return Err("observation_rollup_rule_conflict".into());
    }
    if old.is_some() {
        row.attribution.harmonize_uid(source.attribution.uid);
    }
    if !row.attribution.name.is_empty() && !source.attribution.name.is_empty()
        && row.attribution.name != source.attribution.name {
        row.attribution.name.clear();
    }
    if row.attribution.name.is_empty() && !source.attribution.name.is_empty()
        && row.counts.packets == [0; 2] && row.counts.bytes == [0; 2] {
        row.attribution.name = source.attribution.name.clone();
    }
    row.counts.add(&source.counts)?;
    Ok(row)
}

fn merged_protocol(old: Option<&ProtocolWindow>, source: &ProtocolWindow,
    start: u64) -> Result<ProtocolWindow, String> {
    let mut row = old.cloned().unwrap_or_else(|| {
        let mut row = source.clone(); row.minute = start; row.counts = Counts::default(); row
    });
    if row.minute != start || row.layer != source.layer || row.protocol_id != source.protocol_id
        || row.key != source.key || row.subject != source.subject
        || row.actual_action != source.actual_action {
        return Err("observation_rollup_protocol_conflict".into());
    }
    row.counts.add(&source.counts)?;
    Ok(row)
}

fn bucket_expired(now_us: u64, start_sec: u64, width_sec: u64, age_us: u64) -> bool {
    now_us.saturating_sub(start_sec.saturating_add(width_sec).saturating_mul(1_000_000))
        >= age_us
}

impl WindowSet {
    fn merge(&mut self, incoming: &Self, start: u64) -> Result<(), String> {
        for counts in incoming.totals.values() {
            self.totals.entry(start).or_default().add(counts)?;
        }
        for counts in incoming.unknown.values() {
            self.unknown.entry(start).or_default().add(counts)?;
        }
        for (key, row) in &incoming.applications {
            let mut next = row.clone(); next.minute = start;
            let target = self.applications.entry(rekey(start, key)).or_insert_with(|| {
                next.counts = Counts::default(); next.clone()
            });
            target.counts.add(&row.counts)?;
        }
        for (key, row) in &incoming.rules {
            let mut next = row.clone(); next.minute = start;
            let rekeyed = rekey(start, key);
            let existed = self.rules.contains_key(&rekeyed);
            let target = self.rules.entry(rekeyed).or_insert_with(|| {
                next.counts = Counts::default(); next.clone()
            });
            if !target.attribution.same_core(&row.attribution) {
                return Err("observation_rollup_rule_conflict".into());
            }
            if existed {
                target.attribution.harmonize_uid(row.attribution.uid);
            }
            if !target.attribution.name.is_empty() && !row.attribution.name.is_empty()
                && target.attribution.name != row.attribution.name {
                target.attribution.name.clear();
            }
            if target.attribution.name.is_empty() && !row.attribution.name.is_empty()
                && target.counts.packets == [0; 2] && target.counts.bytes == [0; 2] {
                target.attribution.name = row.attribution.name.clone();
            }
            target.counts.add(&row.counts)?;
        }
        for (key, row) in &incoming.protocols {
            let mut next = row.clone(); next.minute = start;
            let target = self.protocols.entry(rekey(start, key)).or_insert_with(|| {
                next.counts = Counts::default(); next.clone()
            });
            if target.layer != row.layer || target.protocol_id != row.protocol_id
                || target.key != row.key || target.subject != row.subject
                || target.actual_action != row.actual_action {
                return Err("observation_rollup_protocol_conflict".into());
            }
            target.counts.add(&row.counts)?;
        }
        Ok(())
    }

    fn query(&self, names: &BTreeMap<u64, Option<String>>, width_sec: u64,
        hidden: Option<u64>) -> serde_json::Value {
        let limit = if width_sec == 3600 { MAX_QUERY_HOURS } else { MAX_QUERY_DAYS };
        let hidden_prefix = hidden.map(|start| format!("{start:020}:"));
        let visible = |key: &str| hidden_prefix.as_ref().is_none_or(|prefix| !key.starts_with(prefix));
        let rules: BTreeMap<_, _> = self.rules.iter().rev()
            .filter(|(key, _)| visible(key)).take(limit).map(|(key, window)| {
            let mut row = serde_json::to_value(window).expect("stored rule window");
            row["interpretation"] = rule_interpretation(window.attribution.winner,
                &window.attribution.name, names, window.attribution.actual_action, true);
            (key, row)
        }).collect();
        let protocols: BTreeMap<_, _> = self.protocols.iter().rev()
            .filter(|(key, _)| visible(key)).take(limit).map(|(key, window)| {
            let app_key = app_window_key(window.minute, &window.subject, window.subject_id, window.actual_action);
            let denominator = &self.applications[&app_key].counts;
            (key, serde_json::json!({
                "minute": window.minute, "uid": window.uid,
                "subject": window.subject, "subject_id": window.subject_id,
                "actual_action": window.actual_action, "layer": window.layer,
                "protocol_id": window.protocol_id, "key": window.key,
                "counts": window.counts, "denominator": denominator,
                "share": protocol_share(&window.counts, denominator),
            }))
        }).collect();
        let totals_count = self.totals.len() - usize::from(hidden.is_some_and(|start| self.totals.contains_key(&start)));
        let unknown_count = self.unknown.len() - usize::from(hidden.is_some_and(|start| self.unknown.contains_key(&start)));
        let apps_count = self.applications.len() - hidden.map_or(0, |start| count_rows_at(&self.applications, start));
        let rules_count = self.rules.len() - hidden.map_or(0, |start| count_rows_at(&self.rules, start));
        let protocols_count = self.protocols.len() - hidden.map_or(0, |start| count_rows_at(&self.protocols, start));
        serde_json::json!({
            "bucket_width_sec": width_sec,
            "overall": self.totals.iter().rev().filter(|(key, _)| Some(**key) != hidden)
                .take(limit).collect::<BTreeMap<_,_>>(),
            "attribution_unknown": self.unknown.iter().rev().filter(|(key, _)| Some(**key) != hidden)
                .take(limit).collect::<BTreeMap<_,_>>(),
            "application_windows": self.applications.iter().rev().filter(|(key, _)| visible(key))
                .take(limit).collect::<BTreeMap<_,_>>(),
            "rule_windows": rules, "protocol_windows": protocols,
            "counts": {"overall": totals_count, "attribution_unknown": unknown_count,
                "applications": apps_count, "rules": rules_count,
                "protocols": protocols_count},
            "query_limit": limit,
            "truncated": totals_count > limit || unknown_count > limit
                || apps_count > limit || rules_count > limit || protocols_count > limit,
        })
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    dns: BTreeMap<String, DnsStored>,
    baselines: BTreeMap<String, Baseline>,
    recent: BTreeMap<String, Baseline>,
    minutes: BTreeMap<u64, Counts>,
    #[serde(default)]
    unknown_minutes: BTreeMap<u64, Counts>,
    #[serde(default)]
    applications: BTreeMap<String, ApplicationWindow>,
    #[serde(default)]
    rules: BTreeMap<String, RuleWindow>,
    #[serde(default)]
    protocols: BTreeMap<String, ProtocolWindow>,
    #[serde(default)]
    rule_names: BTreeMap<u64, Option<String>>,
    #[serde(default)]
    hours: WindowSet,
    #[serde(default)]
    days: WindowSet,
    #[serde(default)]
    end_markers: BTreeMap<String, EndMarker>,
    #[serde(flatten)]
    meta: Metadata,
}
#[derive(Clone, Serialize, Deserialize)]
struct Metadata {
    #[serde(default)]
    dns_accepted: u64,
    #[serde(default)]
    dns_rejected: u64,
    #[serde(default)]
    dns_evicted: u64,
    #[serde(default)]
    dns_unknown_caller: u64,
    #[serde(default)]
    dns_incomplete: u64,
    schema: u32,
    #[serde(default)]
    attribution_schema: u32,
    #[serde(default)]
    attribution_unknown: Counts,
    #[serde(default)]
    legacy_unattributed: Counts,
    #[serde(default)]
    protocol_schema: u32,
    #[serde(default)]
    legacy_protocol_unavailable: Counts,
    #[serde(default)]
    l4_unknown: Counts,
    #[serde(default)]
    l7_unknown: Counts,
    #[serde(default)]
    rule_metadata_association_misses: u64,
    totals: Counts,
    #[serde(default)]
    blocked_totals: Counts,
    #[serde(default)]
    blocked_ended: u64,
    ended: u64,
    accepted: u64,
    rejected: u64,
    gaps: u64,
    clock_changes: u64,
    open_session: bool,
    recoveries: u64,
    first_activity_us: Option<u64>,
    last_activity_us: Option<u64>,
    #[serde(default)]
    retention_watermark_us: u64,
    #[serde(default)]
    evicted: Counts,
    #[serde(default)]
    evicted_unknown: Counts,
    #[serde(default)]
    evicted_l4: Counts,
    #[serde(default)]
    evicted_attributed: Counts,
    #[serde(default)]
    retention_boot_id: String,
    #[serde(default)]
    retention_uptime_us: u64,
    #[serde(default)]
    current_generation: u64,
    #[serde(default)]
    transition: Option<RetentionTransition>,
}
impl Default for Metadata {
    fn default() -> Self {
        Self {
            dns_accepted: 0, dns_rejected: 0, dns_evicted: 0,
            dns_unknown_caller: 0, dns_incomplete: 0,
            schema: OBSERVATION_STORE_SCHEMA,
            attribution_schema: 1,
            attribution_unknown: Counts::default(),
            legacy_unattributed: Counts::default(),
            protocol_schema: 1,
            legacy_protocol_unavailable: Counts::default(),
            l4_unknown: Counts::default(),
            l7_unknown: Counts::default(),
            rule_metadata_association_misses: 0,
            totals: Counts::default(),
            blocked_totals: Counts::default(),
            blocked_ended: 0,
            ended: 0,
            accepted: 0,
            rejected: 0,
            gaps: 0,
            clock_changes: 0,
            open_session: false,
            recoveries: 0,
            first_activity_us: None,
            last_activity_us: None,
            retention_watermark_us: 0,
            evicted: Counts::default(),
            evicted_unknown: Counts::default(),
            evicted_l4: Counts::default(),
            evicted_attributed: Counts::default(),
            retention_boot_id: String::new(),
            retention_uptime_us: 0,
            current_generation: 0,
            transition: None,
        }
    }
}
impl Default for State {
    fn default() -> Self {
        Self {
            dns: BTreeMap::new(),
            baselines: BTreeMap::new(),
            recent: BTreeMap::new(),
            minutes: BTreeMap::new(),
            unknown_minutes: BTreeMap::new(),
            applications: BTreeMap::new(),
            rules: BTreeMap::new(),
            protocols: BTreeMap::new(),
            rule_names: BTreeMap::new(),
            hours: WindowSet::default(),
            days: WindowSet::default(),
            end_markers: BTreeMap::new(),
            meta: Metadata::default(),
        }
    }
}
impl State {
    fn views(&self, base: i32) -> (&BTreeMap<u64, Counts>, &BTreeMap<u64, Counts>,
        &BTreeMap<String, ApplicationWindow>, &BTreeMap<String, RuleWindow>,
        &BTreeMap<String, ProtocolWindow>) {
        if base == 3 {
            (&self.minutes, &self.unknown_minutes, &self.applications, &self.rules, &self.protocols)
        } else {
            let set = if base == 9 { &self.hours } else { &self.days };
            (&set.totals, &set.unknown, &set.applications, &set.rules, &set.protocols)
        }
    }

    fn views_mut(&mut self, base: i32) -> (&mut BTreeMap<u64, Counts>, &mut BTreeMap<u64, Counts>,
        &mut BTreeMap<String, ApplicationWindow>, &mut BTreeMap<String, RuleWindow>,
        &mut BTreeMap<String, ProtocolWindow>) {
        if base == 3 {
            (&mut self.minutes, &mut self.unknown_minutes, &mut self.applications,
                &mut self.rules, &mut self.protocols)
        } else {
            let set = if base == 9 { &mut self.hours } else { &mut self.days };
            (&mut set.totals, &mut set.unknown, &mut set.applications,
                &mut set.rules, &mut set.protocols)
        }
    }
}
#[derive(Default)]
struct Dirty {
    dns: BTreeSet<String>,
    baselines: BTreeSet<String>,
    recent: BTreeSet<String>,
    minutes: BTreeSet<u64>,
    unknown_minutes: BTreeSet<u64>,
    applications: BTreeSet<String>,
    rules: BTreeSet<String>,
    protocols: BTreeSet<String>,
    rule_names: BTreeSet<u64>,
    meta: bool,
    retained: BTreeSet<(i32, String)>,
    end_markers: BTreeSet<String>,
}
impl Dirty {
    fn mark(&mut self, kind: i32, key: &str) {
        match kind {
            3 => { self.minutes.insert(key.parse().expect("minute key")); }
            4 => { self.applications.insert(key.to_owned()); }
            5 => { self.rules.insert(key.to_owned()); }
            6 => { self.unknown_minutes.insert(key.parse().expect("unknown minute key")); }
            7 => { self.protocols.insert(key.to_owned()); }
            9..=18 => { self.retained.insert((kind, key.to_owned())); }
            _ => unreachable!("observation tier kind"),
        }
        self.meta = true;
    }
    fn len(&self) -> usize {
        self.dns.len() + self.baselines.len()
            + self.recent.len()
            + self.minutes.len()
            + self.applications.len()
            + self.rules.len()
            + self.protocols.len()
            + self.rule_names.len()
            + self.unknown_minutes.len()
            + self.retained.len()
            + self.end_markers.len()
    }
}

const UPSERT_ROW: &str = "INSERT INTO observation(kind,key,value) VALUES(?1,?2,?3)
    ON CONFLICT(kind,key) DO UPDATE SET value=excluded.value";

#[derive(Clone, Serialize, Deserialize)]
struct DnsStored {
    record: DnsRecord,
    received_us: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    received_clock: Option<ReceiptClock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    subject: Option<String>,
}

fn identity_key(record: &FlowRecord) -> String {
    // Existing Flow keys remain byte-for-byte stable across the upgrade.
    if record.blocked {
        format!("B:{}:{}:{}", record.generation, record.owner, record.slot)
    } else {
        format!("{}:{}:{}", record.generation, record.owner, record.slot)
    }
}

fn key_generation(key: &str) -> Option<u64> {
    let mut parts = key.split(':');
    let first = parts.next()?;
    (if first == "B" { parts.next()? } else { first }).parse().ok()
}

fn l4_key(id: u32) -> Option<&'static str> {
    match id {
        1 => Some("icmp"),
        6 => Some("tcp"),
        17 => Some("udp"),
        58 => Some("icmpv6"),
        _ => None,
    }
}

fn stage_protocol_window(
    existing: &BTreeMap<String, ProtocolWindow>,
    staged: &mut BTreeMap<String, ProtocolWindow>,
    minute: u64,
    attribution: &Attribution,
    subject: &str,
    subject_id: u64,
    layer: ProtocolLayer,
    protocol_id: u32,
    key: &str,
    contribution: &Counts,
) -> Result<(), String> {
    let window_key = protocol_window_key(
        minute,
        subject,
        subject_id,
        attribution.actual_action,
        layer,
        protocol_id,
    );
    let window = staged.entry(window_key.clone()).or_insert_with(|| {
        existing.get(&window_key).cloned().unwrap_or(ProtocolWindow {
            minute,
            uid: attribution.uid,
            subject: subject.to_string(),
            subject_id,
            actual_action: attribution.actual_action,
            layer,
            protocol_id,
            key: key.into(),
            counts: Counts::default(),
        })
    });
    if window.layer != layer || window.protocol_id != protocol_id || window.key != key
        || window.minute != minute || window.subject != subject
        || window.actual_action != attribution.actual_action {
        return Err("observation_protocol_reference_conflict".into());
    }
    window.counts.add(contribution)
}

fn protocol_share(counts: &Counts, denominator: &Counts) -> serde_json::Value {
    let ratio = |numerator: u64, total: u64| (total != 0).then(|| numerator as f64 / total as f64);
    serde_json::json!({
        "packets": [ratio(counts.packets[0], denominator.packets[0]),
                    ratio(counts.packets[1], denominator.packets[1])],
        "bytes": [ratio(counts.bytes[0], denominator.bytes[0]),
                  ratio(counts.bytes[1], denominator.bytes[1])],
    })
}

fn rule_interpretation(
    winner: u64,
    recorded_name: &str,
    names: &BTreeMap<u64, Option<String>>,
    actual_action: u8,
    proven: bool,
) -> serde_json::Value {
    if !proven {
        return serde_json::json!({"version": null, "name": null,
            "name_status": "unavailable", "actual_action": null,
            "conditions": {"status": "unavailable", "reason": "attribution_unavailable"}});
    }
    if winner == 0 {
        return serde_json::json!({"version": null, "name": null,
            "name_status": "not_applicable", "actual_action": actual_action,
            "conditions": {"status": "not_applicable"}});
    }
    let linked = names.get(&winner);
    let (name, status) = if !recorded_name.is_empty() {
        (Some(recorded_name), "recorded")
    } else if let Some(Some(name)) = linked {
        (Some(name.as_str()), "linked")
    } else if linked.is_some() {
        (None, "conflict")
    } else {
        (None, "unavailable")
    };
    serde_json::json!({"version": winner.to_string(),
        "logical_identity": format!("{:012x}", winner >> 16),
        "revision": winner & 65535, "name": name, "name_status": status,
        "actual_action": actual_action,
        "conditions": {"status": "unavailable", "reason": "matching_source_unavailable"}})
}

const MAX_KEY_BYTES: usize = 192;
const MAX_ROW_VALUE_BYTES: usize = 4096;
const MAX_BASELINE_ROW_VALUE_BYTES: usize = 8192;

fn put_row(
    statement: &mut rusqlite::Statement<'_>,
    kind: i32,
    key: &str,
    value: &impl Serialize,
) -> Result<(), String> {
    let bytes = if matches!(kind, 1 | 2) {
        // Flow detail / baseline rows use an 8192-byte ceiling (expanded from 4096B
        // to accommodate rich target_names, recognition sequences, and long subjects).
        let mut row = serde_json::to_value(value).map_err(|e| e.to_string())?;
        if let Some(sequence) = row.pointer_mut("/record/recognition/sequence")
            .and_then(serde_json::Value::as_array_mut) {
            for result in sequence {
                *result = serde_json::json!([result["id"], result["payload_packet"], result["flow_direction"]]);
            }
        }
        serde_json::to_vec(&row).map_err(|e| e.to_string())?
    } else {
        serde_json::to_vec(value).map_err(|e| e.to_string())?
    };
    let value_limit = if matches!(kind, 1 | 2) {
        MAX_BASELINE_ROW_VALUE_BYTES
    } else {
        MAX_ROW_VALUE_BYTES
    };
    if key.len() > MAX_KEY_BYTES || bytes.len() > value_limit {
        return Err("observation_row_capacity".into());
    }
    statement
        .execute(params![kind, key, bytes])
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn put_or_delete<T: Serialize>(
    tx: &rusqlite::Transaction<'_>,
    statement: &mut rusqlite::Statement<'_>,
    kind: i32,
    key: &str,
    value: Option<&T>,
) -> Result<(), String> {
    if let Some(value) = value {
        put_row(statement, kind, key, value)
    } else {
        tx.execute("DELETE FROM observation WHERE kind=?1 AND key=?2", params![kind, key])
            .map_err(|e| e.to_string())?;
        Ok(())
    }
}

pub struct ObservationStore {
    path: PathBuf,
    _lock: Option<File>,
    db: Connection,
    state: State,
    committed: Metadata,
    dirty: Dirty,
    last_flush: Instant,
    save_error: Option<String>,
    uncertain: bool,
    commits: u64,
    checkpoints: u64,
    wal_peak_bytes: u64,
    maintenance_pending: bool,
    retention_work_pending: bool,
    limits: RetentionLimits,
    scaled_test: bool,
    boot_id: String,
    clock_origin_us: u64,
    clock_started: Instant,
    clock_held: bool,
    clock_candidate: Option<(u64, Instant)>,
    clock_reconcile: Duration,
    stale_generations_pending: bool,
    receipt_now: Option<ReceiptClock>,
    subject_directory: HashMap<u64, String>,
    uid_directory: HashMap<u32, String>,
}

impl ObservationStore {
    /// Register `subject_id -> canonical subject` reverse-lookup entries from
    /// active app catalogs and policy documents.
    pub fn register_subjects<I>(&mut self, entries: I)
    where
        I: IntoIterator<Item = (u64, String)>,
    {
        for (id, subject) in entries {
            if id != 0 && !subject.is_empty() {
                self.subject_directory.insert(id, subject);
            }
        }
    }

    /// Register `uid -> canonical subject` mappings (also registers their FNV-1a `subject_id`).
    pub fn register_uid_subjects<I>(&mut self, entries: I)
    where
        I: IntoIterator<Item = (u32, String)>,
    {
        for (uid, subject) in entries {
            if !subject.is_empty() {
                let id = fnv1a64_subject_id(&subject);
                self.subject_directory.insert(id, subject.clone());
                self.uid_directory.insert(uid, subject);
            }
        }
    }

    pub(crate) fn resolve_record_subject(
        &self,
        record: &FlowRecord,
        uid_override: Option<u32>,
    ) -> (String, u64, Option<u32>) {
        let uid = uid_override.unwrap_or(record.uid);
        let raw_uid = (uid != u32::MAX).then_some(uid);
        let override_differs = uid_override.is_some_and(|u| u != record.uid);
        if !override_differs && record.subject_id != 0 {
            if let Some(known) = self.subject_directory.get(&record.subject_id) {
                return (known.clone(), record.subject_id, raw_uid);
            }
        }
        if !override_differs
            && (record.subject_kind == SUBJECT_KIND_DEVICE || record.origin_device_direction == 2)
        {
            let src_cand = flow_src_ip_string(record.family, &record.addresses).map(|ip| {
                let s = format!("device.ip:{ip}");
                let id = fnv1a64_subject_id(&s);
                (s, id)
            });
            let dst_cand = flow_dst_ip_string(record.family, &record.addresses).map(|ip| {
                let s = format!("device.ip:{ip}");
                let id = fnv1a64_subject_id(&s);
                (s, id)
            });
            if record.subject_id != 0 {
                if let Some((s, id)) = src_cand.as_ref().filter(|(_, id)| *id == record.subject_id) {
                    return (s.clone(), *id, None);
                }
                if let Some((s, id)) = dst_cand.as_ref().filter(|(_, id)| *id == record.subject_id) {
                    return (s.clone(), *id, None);
                }
            }
            if let Some((s, id)) = src_cand.or(dst_cand) {
                return (s, id, None);
            }
        }
        if let Some(u) = raw_uid {
            if let Some(known) = self.uid_directory.get(&u) {
                let sid = fnv1a64_subject_id(known);
                return (known.clone(), sid, Some(u));
            }
            let fallback = default_uid_subject(u);
            let sid = fnv1a64_subject_id(&fallback);
            return (fallback, sid, Some(u));
        }
        if !override_differs && record.subject_id != 0 {
            return (
                format!("subject:{:016x}", record.subject_id),
                record.subject_id,
                None,
            );
        }
        ("unknown".to_string(), 0, None)
    }

    fn validate_bounds(state: &State) -> Result<(), String> {
        if state.meta.schema != OBSERVATION_STORE_SCHEMA {
            return Err("observation_store_schema".into());
        }
        if state.baselines.len() > MAX_BASELINES
            || state.recent.len() > MAX_RECENT
            || state.dns.len() > MAX_DNS_RECENT
            || state.minutes.len() > MAX_MINUTES
            || state.unknown_minutes.len() > MAX_MINUTES
            || state.applications.len() > MAX_EFFECT_WINDOWS
            || state.rules.len() > MAX_EFFECT_WINDOWS
            || state.protocols.len() > MAX_PROTOCOL_WINDOWS
            || state.rule_names.len() > MAX_RULE_NAMES
            || state.end_markers.len() > MAX_END_MARKERS
            || [&state.hours, &state.days].iter().any(|set|
                set.totals.len() > MAX_MINUTES || set.unknown.len() > MAX_MINUTES
                    || set.applications.len() > MAX_EFFECT_WINDOWS
                    || set.rules.len() > MAX_EFFECT_WINDOWS
                    || set.protocols.len() > MAX_PROTOCOL_WINDOWS)
        {
            return Err("observation_state_capacity".into());
        }
        Ok(())
    }

    fn validate_state(state: &State) -> Result<(), String> {
        Self::validate_bounds(state)?;
        if state.dns.iter().any(|(key, row)| !row.record.valid() || !row.record.storage_key_matches(key)
            || row.received_clock.as_ref().is_some_and(|clock| !clock.valid())) {
            return Err("observation_dns_record".into());
        }
        let hidden_day = match state.meta.transition {
            Some(RetentionTransition::EvictDay { start }) => Some(start),
            _ => None,
        };
        let mut totals = Counts::default();
        for (minute, counts) in &state.minutes {
            if minute % 60 != 0 {
                return Err("observation_invalid_minute".into());
            }
            totals.add(counts)?;
        }
        for (set, width) in [(&state.hours, 3600), (&state.days, 86400)] {
            for (start, counts) in &set.totals {
                if start % width != 0 { return Err("observation_invalid_rollup_time".into()); }
                if width == 86400 && hidden_day == Some(*start) { continue; }
                totals.add(counts)?;
            }
        }
        totals.add(&state.meta.evicted)?;
        if totals.packets != state.meta.totals.packets || totals.bytes != state.meta.totals.bytes {
            return Err("observation_inconsistent_totals".into());
        }
        if state.meta.blocked_ended > state.meta.ended
            || (0..2).any(|side| {
                state.meta.blocked_totals.packets[side] > totals.packets[side]
                    || state.meta.blocked_totals.bytes[side] > totals.bytes[side]
            })
        {
            return Err("observation_inconsistent_blocked_totals".into());
        }
        if state.meta.attribution_schema > 1 {
            return Err("observation_attribution_schema".into());
        }
        for (&version, name) in &state.rule_names {
            if version >> 16 == 0 || version & 65535 == 0
                || name.as_ref().is_some_and(|n| n.is_empty() || n.len() > 63 || n.as_bytes().contains(&0))
            {
                return Err("observation_invalid_rule_metadata".into());
            }
        }
        if state.meta.attribution_schema == 1 {
            let mut attributed = state.meta.attribution_unknown;
            for (key, window) in &state.applications {
                if !has_valid_window_key_prefix(key)
                    || window.subject.is_empty()
                    || window.minute % 60 != 0
                    || !(1..=3).contains(&window.actual_action)
                    || key
                        != &app_window_key(
                            window.minute,
                            &window.subject,
                            window.subject_id,
                            window.actual_action,
                        )
                {
                    return Err("observation_invalid_application_window".into());
                }
                attributed.add(&window.counts)?;
            }
            for (set, width) in [(&state.hours, 3600), (&state.days, 86400)] {
                for (key, window) in &set.applications {
                    if !has_valid_window_key_prefix(key)
                        || window.subject.is_empty()
                        || window.minute % width != 0
                        || !(1..=3).contains(&window.actual_action)
                        || key
                            != &app_window_key(
                                window.minute,
                                &window.subject,
                                window.subject_id,
                                window.actual_action,
                            )
                    {
                        return Err("observation_invalid_application_window".into());
                    }
                    if width != 86400 || hidden_day != Some(window.minute) {
                        attributed.add(&window.counts)?;
                    }
                }
            }
            attributed.add(&state.meta.evicted_attributed)?;
            if attributed.packets != totals.packets || attributed.bytes != totals.bytes {
                return Err("observation_inconsistent_attribution".into());
            }
            let mut unknown = state.meta.legacy_unattributed;
            for (minute, counts) in &state.unknown_minutes {
                if minute % 60 != 0 {
                    return Err("observation_invalid_minute".into());
                }
                unknown.add(counts)?;
            }
            for (set, width) in [(&state.hours, 3600), (&state.days, 86400)] {
                for (start, counts) in &set.unknown {
                    if width != 86400 || hidden_day != Some(*start) { unknown.add(counts)?; }
                }
            }
            unknown.add(&state.meta.evicted_unknown)?;
            if unknown.packets != state.meta.attribution_unknown.packets
                || unknown.bytes != state.meta.attribution_unknown.bytes
            {
                return Err("observation_inconsistent_unknown".into());
            }
            for (key, window) in &state.rules {
                if !has_valid_window_key_prefix(key)
                    || window.attribution.subject.is_empty()
                    || window.minute % 60 != 0
                    || window.attribution.winner == 0
                    || window.attribution.mode > 1
                    || !(1..=3).contains(&window.attribution.declared_action)
                    || !(1..=3).contains(&window.attribution.actual_action)
                    || window.attribution.name.len() > 63
                    || key
                        != &rule_window_key(
                            window.minute,
                            &window.attribution.subject,
                            window.attribution.subject_id,
                            window.attribution.network,
                            window.attribution.policy_generation,
                            window.attribution.policy_revision,
                            window.attribution.policy_hash,
                            window.attribution.winner,
                            window.attribution.mode,
                            window.attribution.declared_action,
                            window.attribution.actual_action,
                        )
                {
                    return Err("observation_invalid_rule_window".into());
                }
            }
            for (set, width) in [(&state.hours, 3600), (&state.days, 86400)] {
                for (key, window) in &set.rules {
                    if !has_valid_window_key_prefix(key)
                        || window.attribution.subject.is_empty()
                        || window.minute % width != 0
                        || window.attribution.winner == 0
                        || window.attribution.mode > 1
                        || !(1..=3).contains(&window.attribution.declared_action)
                        || !(1..=3).contains(&window.attribution.actual_action)
                        || window.attribution.name.len() > 63
                        || key
                            != &rule_window_key(
                                window.minute,
                                &window.attribution.subject,
                                window.attribution.subject_id,
                                window.attribution.network,
                                window.attribution.policy_generation,
                                window.attribution.policy_revision,
                                window.attribution.policy_hash,
                                window.attribution.winner,
                                window.attribution.mode,
                                window.attribution.declared_action,
                                window.attribution.actual_action,
                            )
                    {
                        return Err("observation_invalid_rule_window".into());
                    }
                }
            }
        } else if !state.applications.is_empty()
            || !state.rules.is_empty()
            || !state.unknown_minutes.is_empty()
        {
            return Err("observation_attribution_schema".into());
        }
        if state.meta.protocol_schema > 1 {
            return Err("observation_protocol_schema".into());
        }
        if state.meta.protocol_schema == 0 {
            if !state.protocols.is_empty() {
                return Err("observation_protocol_schema".into());
            }
        } else {
            let mut l4 = state.meta.l4_unknown;
            for (row_key, window) in &state.protocols {
                if window.minute % 60 != 0 || !(1..=3).contains(&window.actual_action) {
                    return Err("observation_invalid_protocol_window".into());
                }
                if row_key != &protocol_window_key(
                    window.minute,
                    &window.subject,
                    window.subject_id,
                    window.actual_action,
                    window.layer,
                    window.protocol_id,
                ) {
                    return Err("observation_invalid_protocol_window".into());
                }
                let app_key = app_window_key(
                    window.minute,
                    &window.subject,
                    window.subject_id,
                    window.actual_action,
                );
                let Some(app) = state.applications.get(&app_key) else {
                    return Err("observation_protocol_without_application".into());
                };
                if (0..2).any(|side| window.counts.packets[side] > app.counts.packets[side]
                    || window.counts.bytes[side] > app.counts.bytes[side]) {
                    return Err("observation_protocol_exceeds_application".into());
                }
                match window.layer {
                    ProtocolLayer::L4 if l4_key(window.protocol_id) == Some(window.key.as_str()) => {
                        l4.add(&window.counts)?;
                    }
                    ProtocolLayer::L7 if historical_protocol_label(window.protocol_id)
                        == Some(window.key.as_str()) => {}
                    ProtocolLayer::L7None | ProtocolLayer::L7Unavailable
                        if window.protocol_id == 0 && window.key.is_empty() => {}
                    _ => return Err("observation_invalid_protocol_window".into()),
                }
            }
            for (set, width) in [(&state.hours, 3600), (&state.days, 86400)] {
                for (row_key, window) in &set.protocols {
                    if window.minute % width != 0 || !(1..=3).contains(&window.actual_action)
                        || row_key != &protocol_window_key(
                            window.minute,
                            &window.subject,
                            window.subject_id,
                            window.actual_action,
                            window.layer,
                            window.protocol_id,
                        ) {
                        return Err("observation_invalid_protocol_window".into());
                    }
                    let app_key = app_window_key(
                        window.minute,
                        &window.subject,
                        window.subject_id,
                        window.actual_action,
                    );
                    let Some(app) = set.applications.get(&app_key) else {
                        return Err("observation_protocol_without_application".into());
                    };
                    if (0..2).any(|side| window.counts.packets[side] > app.counts.packets[side]
                        || window.counts.bytes[side] > app.counts.bytes[side]) {
                        return Err("observation_protocol_exceeds_application".into());
                    }
                    if width == 86400 && hidden_day == Some(window.minute) { continue; }
                    match window.layer {
                        ProtocolLayer::L4 if l4_key(window.protocol_id) == Some(window.key.as_str()) => l4.add(&window.counts)?,
                        ProtocolLayer::L7 if historical_protocol_label(window.protocol_id) == Some(window.key.as_str()) => {},
                        ProtocolLayer::L7None | ProtocolLayer::L7Unavailable
                            if window.protocol_id == 0 && window.key.is_empty() => {},
                        _ => return Err("observation_invalid_protocol_window".into()),
                    }
                }
            }
            l4.add(&state.meta.evicted_l4)?;
            if (hidden_day.is_none() && (l4.packets != totals.packets || l4.bytes != totals.bytes))
                || (0..2).any(|side| state.meta.l7_unknown.packets[side] > totals.packets[side]
                    || state.meta.l7_unknown.bytes[side] > totals.bytes[side]) {
                return Err("observation_inconsistent_protocol".into());
            }
        }
        for (key, baseline) in &state.baselines {
            let r = &baseline.record;
            if key != &identity_key(r)
                || !Self::valid_record(r)
                || Self::validate_segments(r, None).is_err()
                || baseline.first_end_us.is_some() != r.ended
                || baseline.first_end_clock.as_ref().is_some_and(|clock| !r.ended || !clock.valid())
            {
                return Err("observation_invalid_baseline".into());
            }
        }
        for (key, baseline) in &state.recent {
            let r = &baseline.record;
            let Some(first) = baseline.first_end_us else {
                return Err("observation_invalid_lifecycle".into());
            };
            if !r.ended
                || !Self::valid_record(r)
                || key != &format!("{first:020}:{}:{}", identity_key(r), r.incarnation)
                || baseline.first_end_clock.as_ref().is_some_and(|clock| !clock.valid())
            {
                return Err("observation_invalid_lifecycle".into());
            }
        }
        for (key, marker) in &state.end_markers {
            if marker.incarnation == 0 || state.baselines.contains_key(key) {
                return Err("observation_invalid_end_marker".into());
            }
        }
        Ok(())
    }

}
