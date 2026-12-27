//! Bounded current overview. This is not a persistent history store.
pub mod dns_observation;
pub mod activity;

use serde::{Deserialize, Serialize};

#[path = "../../../generated/rust/application_protocol_catalog.rs"]
#[allow(dead_code)] // This module shares the generated catalog with other languages.
mod protocol_catalog;

pub fn protocol_label(bit: u32) -> Option<(u32, &'static str)> {
    match bit {
        protocol_catalog::APPLICATION_PROTOCOL_BIT_ECH_SEEN => {
            Some((protocol_catalog::APPLICATION_PROTOCOL_ID_ECH_SEEN, "ech-seen"))
        }
        protocol_catalog::APPLICATION_PROTOCOL_BIT_QUIC_V2_SEEN => {
            Some((protocol_catalog::APPLICATION_PROTOCOL_ID_QUIC_V2_SEEN, "quic-v2-seen"))
        }
        protocol_catalog::APPLICATION_PROTOCOL_BIT_GRPC_SEEN => {
            Some((protocol_catalog::APPLICATION_PROTOCOL_ID_GRPC_SEEN, "grpc-seen"))
        }
        _ => protocol_catalog::APPLICATION_PROTOCOL_CATALOG
            .iter()
            .filter(|entry| entry.status == "active")
            .nth(bit as usize)
            .map(|entry| (entry.id, entry.key)),
    }
}

/// Stored windows retain released identities even after a later catalog
/// marks an ID reserved. Live bit positions still use active entries only.
pub fn historical_protocol_label(id: u32) -> Option<&'static str> {
    match id {
        protocol_catalog::APPLICATION_PROTOCOL_ID_ECH_SEEN => Some("ech-seen"),
        protocol_catalog::APPLICATION_PROTOCOL_ID_QUIC_V2_SEEN => Some("quic-v2-seen"),
        protocol_catalog::APPLICATION_PROTOCOL_ID_GRPC_SEEN => Some("grpc-seen"),
        _ => protocol_catalog::APPLICATION_PROTOCOL_CATALOG
            .iter()
            .find(|entry| entry.id == id)
            .map(|entry| entry.key),
    }
}

/// Normalize a user-supplied L7 protocol name, generated `catalog.tsv` migration
/// alias, or common shorthand alias to its canonical active catalog key.
pub fn canonical_protocol_key_from_name(name: &str) -> Option<&'static str> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = trimmed.to_ascii_lowercase().replace('_', "-");
    let alias = match normalized.as_str() {
        "pg" | "pgsql" => "postgresql",
        "ws" | "wss" => "websocket",
        "http1" | "http-1" | "http1.1" => "http",
        "http2" | "http-2" | "h2" => "http2",
        "http-3" | "h3" => "quic",
        "smb2" | "smb3" => "smb",
        "wire-guard" | "wg" => "wireguard",
        "open-vpn" => "openvpn",
        other => other,
    };
    protocol_catalog::APPLICATION_PROTOCOL_CATALOG
        .iter()
        .filter(|entry| entry.status == "active")
        .find(|entry| {
            entry.key.eq_ignore_ascii_case(alias)
                || entry
                    .migration_aliases
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case(alias))
        })
        .map(|entry| entry.key)
}

/// Resolve an active L7 protocol name or alias to its 0-based bit position in
/// `Attribution::protocol_set`.
pub fn protocol_bit_from_name(name: &str) -> Option<u32> {
    let key = canonical_protocol_key_from_name(name)?;
    protocol_catalog::APPLICATION_PROTOCOL_CATALOG
        .iter()
        .filter(|entry| entry.status == "active")
        .enumerate()
        .find(|(_, entry)| entry.key == key)
        .map(|(idx, _)| idx as u32)
}

pub const SUBJECT_ID_UNRESOLVED: u64 = 0;
pub const SUBJECT_KIND_ANY: u8 = 0;
pub const SUBJECT_KIND_APP: u8 = 1;
pub const SUBJECT_KIND_GROUP: u8 = 2;
pub const SUBJECT_KIND_DEVICE: u8 = 3;
pub const SUBJECT_KIND_SUBNET: u8 = 4;

const FNV1A64_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A64_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Cross-language deterministic 64-bit FNV-1a `subject_id` (`0` folded to `1`).
pub fn fnv1a64_subject_id(canonical: &str) -> u64 {
    if canonical.is_empty() {
        return SUBJECT_ID_UNRESOLVED;
    }
    let mut hash = FNV1A64_OFFSET_BASIS;
    for &b in canonical.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV1A64_PRIME);
    }
    if hash == 0 {
        1
    } else {
        hash
    }
}

/// Platform fallback subject string for a raw numeric UID (`u32::MAX` -> `"unknown"`).
pub fn default_uid_subject(uid: u32) -> String {
    if uid == u32::MAX {
        return "unknown".to_string();
    }
    if cfg!(target_os = "android") {
        format!("android.uid:{uid}")
    } else {
        format!("linux.uid:{uid}")
    }
}

/// Decode a 46-bit SVI protocol + handshake feature bitmap into
/// `(l7_protocols, ech_seen, quic_v2_seen, grpc_seen)`.
pub fn decode_protocol_bitmap_labels(bitmap: u64) -> (Vec<String>, bool, bool, bool) {
    let mut l7_protocols = Vec::new();
    let ech_seen = (bitmap & (1u64 << protocol_catalog::APPLICATION_PROTOCOL_BIT_ECH_SEEN)) != 0;
    let quic_v2_seen =
        (bitmap & (1u64 << protocol_catalog::APPLICATION_PROTOCOL_BIT_QUIC_V2_SEEN)) != 0;
    let grpc_seen = (bitmap & (1u64 << protocol_catalog::APPLICATION_PROTOCOL_BIT_GRPC_SEEN)) != 0;
    let mut rem = bitmap
        & !((1u64 << protocol_catalog::APPLICATION_PROTOCOL_BIT_ECH_SEEN)
            | (1u64 << protocol_catalog::APPLICATION_PROTOCOL_BIT_QUIC_V2_SEEN)
            | (1u64 << protocol_catalog::APPLICATION_PROTOCOL_BIT_GRPC_SEEN));
    while rem != 0 {
        let bit = rem.trailing_zeros();
        if let Some((_, key)) = protocol_label(bit) {
            l7_protocols.push(key.to_string());
        }
        rem &= rem - 1;
    }
    (l7_protocols, ech_seen, quic_v2_seen, grpc_seen)
}

/// Human-readable label for a `product_scope_drop_reason_t` code.
pub fn scope_drop_reason_label(code: u8) -> Option<&'static str> {
    match code {
        0 => None,
        1 => Some("rate_limited"),
        2 => Some("quota_exceeded"),
        3 => Some("max_conns"),
        4 => Some("retired"),
        5 => Some("invalid"),
        _ => Some("scope_limit"),
    }
}

pub fn protocol_mask() -> u64 {
    let count = protocol_catalog::APPLICATION_PROTOCOL_CATALOG
        .iter()
        .filter(|entry| entry.status == "active")
        .count();
    let catalog_mask = if count >= 64 { u64::MAX } else { (1u64 << count) - 1 };
    catalog_mask
        | (1u64 << protocol_catalog::APPLICATION_PROTOCOL_BIT_ECH_SEEN)
        | (1u64 << protocol_catalog::APPLICATION_PROTOCOL_BIT_QUIC_V2_SEEN)
        | (1u64 << protocol_catalog::APPLICATION_PROTOCOL_BIT_GRPC_SEEN)
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct ChannelHealth {
    pub attempted: u64,
    pub published: u64,
    pub full: u64,
    pub oversize: u64,
    pub consumed: u64,
    pub notify_errors: u64,
    pub allocation_lost: u64,
    pub pending: u64,
    pub notifications: u64,
    pub basic_packets: [u64; 3],
    pub basic_bytes: [u64; 3],
    pub occupancy: u32,
    pub capacity: u32,
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ObservationHealth {
    pub generation: u64,
    pub mapping_bytes: u64,
    pub version: u32,
    pub owners: u32,
    pub flow_capacity: u32,
    pub connected: u32,
    pub blocked_capacity: u32,
    pub blocked_active: [u32; 62],
    pub blocked_capacity_misses: [u64; 62],
    pub blocked_retired: [u64; 62],
    pub channels: [ChannelHealth; 124],
}

impl Default for ObservationHealth {
    fn default() -> Self {
        Self { generation: 0, mapping_bytes: 0, version: 0, owners: 0,
            flow_capacity: 0, connected: 0, blocked_capacity: 0,
            blocked_active: [0; 62], blocked_capacity_misses: [0; 62],
            blocked_retired: [0; 62], channels: [ChannelHealth::default(); 124] }
    }
}

impl Serialize for ObservationHealth {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let owners = (self.owners as usize).min(62);
        let mut out = serializer.serialize_struct("ObservationHealth", 11)?;
        out.serialize_field("generation", &self.generation)?;
        out.serialize_field("mapping_bytes", &self.mapping_bytes)?;
        out.serialize_field("version", &self.version)?;
        out.serialize_field("owners", &self.owners)?;
        out.serialize_field("flow_capacity", &self.flow_capacity)?;
        out.serialize_field("connected", &self.connected)?;
        out.serialize_field("blocked_capacity", &self.blocked_capacity)?;
        out.serialize_field("blocked_active", &&self.blocked_active[..owners])?;
        out.serialize_field("blocked_capacity_misses", &&self.blocked_capacity_misses[..owners])?;
        out.serialize_field("blocked_retired", &&self.blocked_retired[..owners])?;
        out.serialize_field("channels", &&self.channels[..owners * 2])?;
        out.end()
    }
}

/// Native target facts are the same local little-endian block as observation v12.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NativeFlowNames(pub [u8; 1032]);
impl Default for NativeFlowNames {
    fn default() -> Self { Self([0; 1032]) }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NativeRecognition(pub [u8; 176]);
impl Default for NativeRecognition {
    fn default() -> Self { Self([0; 176]) }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct LiveFlowEntry {
    pub incarnation: u64,
    pub first_seen: u64,
    pub last_seen: u64,
    pub packets: [u64; 2],
    pub bytes: [u64; 2],
    pub policy_generation: u64,
    pub policy_revision: u64,
    pub policy_hash: u64,
    pub winner: u64,
    pub protocols: u64,
    pub worker: u32,
    pub slot: u32,
    pub uid: u32,
    pub network: u32,
    pub query_class: u32,
    pub sni_result: u32,
    pub sni_stop: u32,
    pub lpi_stop: u32,
    pub ports: [u16; 2],
    pub family: u8,
    pub protocol: u8,
    pub kind: u8,
    pub origin_is_a: u8,
    pub flow_origin_direction: u8,
    pub last_device_direction: u8,
    pub last_flow_direction: u8,
    pub protocols_available: u8,
    pub addresses: [u8; 32],
    pub attribution: [LiveFlowAttribution; 2],
    pub target_names: NativeFlowNames,
    pub recognition: NativeRecognition,
    pub subject_id: u64,
    pub subject_kind: u8,
    pub subject_reserved: [u8; 7],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LiveFlowAttribution {
    pub segment: u64,
    pub start_packets: u64,
    pub start_bytes: u64,
    pub activity_utc_us: u64,
    pub policy_generation: u64,
    pub policy_revision: u64,
    pub policy_hash: u64,
    pub winner: u64,
    pub uid: u32,
    pub network: u32,
    pub declared_action: u8,
    pub actual_action: u8,
    pub mode: u8,
    pub valid: u8,
    pub name: [u8; 64],
    pub scope_id: u32,
    pub protocol_set: u64,
    pub protocols_available: u8,
    pub scope_drop_reason: u8,
    pub subject_kind: u8,
    pub protocol_padding: [u8; 5],
}

impl Default for LiveFlowAttribution {
    fn default() -> Self { Self {
        segment:0,start_packets:0,start_bytes:0,activity_utc_us:0,
        policy_generation:0,policy_revision:0,policy_hash:0,winner:0,
        uid:0,network:0,declared_action:0,actual_action:0,mode:0,valid:0,
        name:[0;64],scope_id:0,protocol_set:0,protocols_available:0,
        scope_drop_reason:0,subject_kind:0,protocol_padding:[0;5],
    }}
}

fn published_labels(mask: u64) -> Vec<serde_json::Value> {
    (0..64)
        .filter(|bit| mask & (1u64 << bit) != 0)
        .filter_map(|bit| protocol_label(bit).map(|(id, key)| serde_json::json!({"id":id,"key":key})))
        .collect()
}

impl LiveFlowAttribution {
    fn json(&self) -> serde_json::Value {
        if self.valid == 0 { return serde_json::json!({"available":false}); }
        let end = self.name.iter().position(|byte| *byte == 0).unwrap_or(self.name.len());
        let name = std::str::from_utf8(&self.name[..end]).ok();
        serde_json::json!({
            "available":true,"segment":self.segment.to_string(),
            "start_packets":self.start_packets,"start_bytes":self.start_bytes,
            "activity_utc_us":self.activity_utc_us,
            "policy_generation":self.policy_generation.to_string(),
            "policy_revision":self.policy_revision.to_string(),"policy_hash":self.policy_hash.to_string(),
            "winner":self.winner.to_string(),"uid":self.uid,"network":self.network,
            "declared_action":self.declared_action,"actual_action":self.actual_action,
            "mode":self.mode,"name":name,
            "protocols_available":self.protocols_available != 0,
            "protocol_set":self.protocol_set.to_string(),
            "protocol_labels":published_labels(self.protocol_set),
            "scope_id":self.scope_id,
            "scope_drop_reason":self.scope_drop_reason,
            "subject_kind":self.subject_kind,
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LiveFlowPage {
    pub generation: u64,
    pub allocated_bytes: [u64; 62],
    pub capacity_misses: [u64; 62],
    pub capacity: [u32; 62],
    pub active: [u32; 62],
    pub high_watermark: [u32; 62],
    pub owner_count: u32,
    pub cursor: u32,
    pub next_cursor: u32,
    pub scanned: u32,
    pub count: u32,
    pub done: u32,
    pub entries: [LiveFlowEntry; 16],
}

impl Default for LiveFlowPage {
    fn default() -> Self {
        Self { generation: 0, allocated_bytes: [0; 62], capacity_misses: [0; 62],
            capacity: [0; 62], active: [0; 62], high_watermark: [0; 62],
            owner_count: 0, cursor: 0, next_cursor: 0, scanned: 0, count: 0,
            done: 0, entries: [LiveFlowEntry::default(); 16] }
    }
}

impl LiveFlowEntry {
    fn endpoint(&self, side: usize) -> String {
        let bytes = &self.addresses[side * 16..side * 16 + 16];
        match self.family {
            4 => std::net::Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[12..16]).unwrap()).to_string(),
            6 => std::net::Ipv6Addr::from(<[u8; 16]>::try_from(bytes).unwrap()).to_string(),
            _ => "unknown".into(),
        }
    }

    pub fn json(&self) -> serde_json::Value {
        let labels = published_labels(self.protocols);
        serde_json::json!({
            "worker":self.worker,"slot":self.slot,"incarnation":self.incarnation.to_string(),
            "canonical_a":self.endpoint(0),"canonical_b":self.endpoint(1),
            "port_a":self.ports[0],"port_b":self.ports[1],
            "origin_is_a":self.origin_is_a != 0,"family":self.family,
            "protocol":self.protocol,"kind":self.kind,"query_class":self.query_class,
            "uid":self.uid,"network":self.network,
            "subject_id":self.subject_id.to_string(),"subject_kind":self.subject_kind,
            "first_seen_monotonic_us":self.first_seen,
            "last_seen_monotonic_us":self.last_seen,
            "packets":self.packets,"bytes":self.bytes,
            "flow_origin_device_direction":self.flow_origin_direction,
            "last_device_direction":self.last_device_direction,
            "last_flow_direction":self.last_flow_direction,
            "protocols_available":self.protocols_available != 0,
            "protocol_set":self.protocols.to_string(),"protocol_labels":labels,
            "lpi_stop":self.lpi_stop,"sni_result":self.sni_result,"sni_stop":self.sni_stop,
            "target_names":TargetNames::decode(&self.target_names.0),
            "recognition":Recognition::decode(&self.recognition.0),
            "policy_generation":self.policy_generation.to_string(),"policy_revision":self.policy_revision.to_string(),
            "policy_hash":self.policy_hash.to_string(),"winner":self.winner.to_string(),
            "attribution":[self.attribution[0].json(),self.attribution[1].json()]
        })
    }
}

impl LiveFlowPage {
    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "source":"vpp","generation":self.generation,
            "owner_count":self.owner_count,
            "cursor":self.cursor,"next_cursor":self.next_cursor,
            "scanned":self.scanned,"count":self.count,"done":self.done != 0,
            "page_limit":16,"scan_limit":256,
            "snapshot_consistent_across_pages":false,
            "capacity":&self.capacity[..self.owner_count as usize],
            "active":&self.active[..self.owner_count as usize],
            "high_watermark":&self.high_watermark[..self.owner_count as usize],
            "allocated_bytes":&self.allocated_bytes[..self.owner_count as usize],
            "capacity_misses":&self.capacity_misses[..self.owner_count as usize],
            "entries":self.entries[..self.count as usize].iter().map(LiveFlowEntry::json).collect::<Vec<_>>()
        })
    }
}

/// Direction-local segment provenance. Start counters delimit only this segment;
/// a lost predecessor is never inferred from the latest context.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Attribution {
    pub segment: u64,
    pub start_packets: u64,
    pub start_bytes: u64,
    pub activity_utc_us: u64,
    pub policy_generation: u64,
    pub policy_revision: u64,
    pub policy_hash: u64,
    pub winner: u64,
    pub uid: u32,
    pub network: u32,
    pub declared_action: u8,
    pub actual_action: u8,
    pub mode: u8,
    pub valid: bool,
    pub name: String,
    #[serde(default)]
    pub protocol_set: u64,
    #[serde(default)]
    pub protocols_available: bool,
    #[serde(default)]
    pub scope_id: u32,
    #[serde(default)]
    pub scope_drop_reason: u8,
    #[serde(default)]
    pub subject_kind: u8,
}

/// A retained latest fact, not a complete request history or delivery assertion.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TargetValue {
    pub index: u64,
    pub kind: u8,
    pub reason: u8,
    pub via_host_field: bool,
    pub connect: bool,
    pub port: u16,
    pub address: Vec<u8>,
    pub name: Option<String>,
    pub source: u8,
}
/// Only contemporaneous rule facts: no packet segment or invented App identity.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TargetRule {
    #[serde(deserialize_with = "target_rule_identity")]
    pub policy_generation: String,
    #[serde(deserialize_with = "target_rule_identity")]
    pub policy_revision: String,
    #[serde(deserialize_with = "target_rule_identity")]
    pub policy_hash: String,
    #[serde(deserialize_with = "target_rule_identity")]
    pub winner: String,
    pub name: String,
    pub declared_action: u8,
    pub actual_action: u8,
    pub mode: u8,
    pub valid: bool,
}
fn target_rule_identity<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Identity { Number(u64), Text(String) }
    match Identity::deserialize(d)? {
        Identity::Number(value) => Ok(value.to_string()),
        Identity::Text(value) => value.parse::<u64>().map(|v| v.to_string()).map_err(serde::de::Error::custom),
    }
}
impl From<Attribution> for TargetRule {
    fn from(a: Attribution) -> Self {
        Self { policy_generation: a.policy_generation.to_string(),
            policy_revision: a.policy_revision.to_string(), policy_hash: a.policy_hash.to_string(),
            winner: a.winner.to_string(), name: a.name, declared_action: a.declared_action,
            actual_action: a.actual_action, mode: a.mode, valid: a.valid }
    }
}
impl Default for TargetRule {
    fn default() -> Self { Attribution::default().into() }
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TargetNames {
    pub available: bool,
    pub sni: TargetValue,
    pub request: TargetValue,
    pub denied: TargetValue,
    pub denied_rule: TargetRule,
    pub request_available: bool,
    pub request_mode: u8,
    pub request_stop: u8,
    pub request_reason: u8,
    pub sni_result: u8,
    pub sni_stop: u8,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecognitionResult {
    pub id: u32,
    pub payload_packet: u8,
    pub flow_direction: u8,
}

/// Submitted payload counters use Flow ORIG/REPLY, independent of endpoint order.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Recognition {
    pub state: String,
    pub payload_packets: [u32; 2],
    pub stop_reason: u8,
    pub sequence: Vec<RecognitionResult>,
}
impl Recognition {
    fn decode(data: &[u8]) -> Option<Self> {
        if data.len() != 176 || data[10] != 1 || data[8] > 20 || data[9] > 4
            || data[11..16] != [0; 5] { return None; }
        let payload_packets = [u32::from_le_bytes(data[0..4].try_into().unwrap()),
            u32::from_le_bytes(data[4..8].try_into().unwrap())];
        let submitted = u64::from(payload_packets[0]) + u64::from(payload_packets[1]);
        if submitted > 20 { return None; }
        let mut sequence: Vec<RecognitionResult> = Vec::new();
        for i in 0..usize::from(data[8]) {
            let at = 16 + i * 8;
            let id = u32::from_le_bytes(data[at..at+4].try_into().unwrap());
            let payload_packet = data[at+4];
            let flow_direction = data[at+5];
            if !(0..64).any(|bit| protocol_label(bit).is_some_and(|(known, _)| known == id))
                || sequence.iter().any(|r| r.id == id || r.payload_packet > payload_packet)
                || u64::from(payload_packet) > submitted || !(1..=2).contains(&flow_direction)
                || data[at+6..at+8] != [0; 2] { return None; }
            sequence.push(RecognitionResult { id, payload_packet, flow_direction });
        }
        Some(Self { state: if !sequence.is_empty() { "identified" } else if data[9] == 0 {
            "detecting" } else { "unidentified" }.into(), payload_packets,
            stop_reason: data[9], sequence })
    }
}

fn decode_attribution(data: &[u8], offset: usize) -> Option<Attribution> {
    let u32_at = |n| u32::from_le_bytes(data[n..n + 4].try_into().unwrap());
    let u64_at = |n| u64::from_le_bytes(data[n..n + 8].try_into().unwrap());
    let name = &data[offset + 76..offset + 140];
    let end = name.iter().position(|b| *b == 0)?;
    let scope_id = u32_at(offset + 140);
    let scope_drop_reason = data[offset + 153];
    let subject_kind = data[offset + 154];
    if name[end..].iter().any(|b| *b != 0)
        || scope_drop_reason > 5
        || (scope_drop_reason == 0 && scope_id != 0)
        || data[offset + 152] > 1
        || subject_kind > 4
        || data[offset + 155..offset + 160] != [0; 5]
        || data[offset + 75] > 1 { return None; }
    Some(Attribution {
        segment: u64_at(offset), start_packets: u64_at(offset + 8),
        start_bytes: u64_at(offset + 16), activity_utc_us: u64_at(offset + 24),
        policy_generation: u64_at(offset + 32), policy_revision: u64_at(offset + 40),
        policy_hash: u64_at(offset + 48), winner: u64_at(offset + 56),
        uid: u32_at(offset + 64), network: u32_at(offset + 68),
        declared_action: data[offset + 72], actual_action: data[offset + 73],
        mode: data[offset + 74], valid: data[offset + 75] != 0,
        name: std::str::from_utf8(&name[..end]).ok()?.into(),
        protocol_set: u64_at(offset + 144), protocols_available: data[offset + 152] != 0,
        scope_id, scope_drop_reason, subject_kind,
    })
}
impl TargetNames {
    fn decode(data: &[u8]) -> Option<Self> {
        if data.len() != 1032 || data[1024] != 1 || data[1025] > 1
            || data[1031] != 0 { return None; }
        let target = |offset: usize| -> Option<TargetValue> {
            let d = &data[offset..offset + 288];
            let length = u16::from_le_bytes(d[14..16].try_into().unwrap()) as usize;
            if length > 253 || d[8] > 3 || d[286] > 8 || d[287] != 0
                || d[10] > 1 || d[11] > 1 || d[32 + length] != 0 { return None; }
            Some(TargetValue {
                index: u64::from_le_bytes(d[..8].try_into().unwrap()),
                kind: d[8], reason: d[9], via_host_field: d[10] != 0, connect: d[11] != 0,
                port: u16::from_le_bytes(d[12..14].try_into().unwrap()),
                address: match d[8] { 2 => d[16..20].to_vec(), 3 => d[16..32].to_vec(), _ => vec![] },
                name: if d[8] == 1 { Some(std::str::from_utf8(&d[32..32+length]).ok()?.into()) } else { None },
                source: d[286],
            })
        };
        Some(Self { available: true, sni: target(0)?, request: target(288)?, denied: target(576)?,
            denied_rule: decode_attribution(data, 864)?.into(), request_available: data[1025] != 0,
            request_mode: data[1026], request_stop: data[1027], request_reason: data[1030], sni_result: data[1028], sni_stop: data[1029] })
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FlowRecord {
    #[serde(default)]
    pub blocked: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ct_fastpath: bool,
    pub generation: u64,
    pub owner: u16,
    pub slot: u32,
    pub incarnation: u64,
    pub sequence: u64,
    pub first_seen: u64,
    pub last_seen: u64,
    pub activity_utc_us: u64,
    pub clock_changed: bool,
    pub packets: [u64; 2],
    pub bytes: [u64; 2],
    pub ended: bool,
    pub uid: u32,
    pub network: u32,
    pub family: u8,
    pub protocol: u8,
    pub origin_device_direction: u8,
    pub last_device_direction: u8,
    pub last_flow_direction: u8,
    pub end_reason: u8,
    pub ports: [u16; 2],
    pub addresses: Vec<u8>,
    pub policy_revision: u64,
    pub winner: u64,
    #[serde(default)]
    pub attribution: [Attribution; 2],
    #[serde(default)]
    pub target_names: Option<TargetNames>,
    #[serde(default)]
    pub recognition: Option<Recognition>,
    #[serde(default)]
    pub subject_id: u64,
    #[serde(default)]
    pub subject_kind: u8,
}

impl FlowRecord {
    pub fn kind_attribution_valid(&self) -> bool {
        !self.blocked
            || ((if self.ended { self.end_reason == 2 } else { self.end_reason == 0 })
                && self
                    .attribution
                    .iter()
                    .all(|a| !a.valid || (matches!(a.actual_action, 2 | 3) && (a.winner != 0 || a.scope_drop_reason != 0))))
    }

    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() < 456 {
            return None;
        }
        let u16_at = |n| u16::from_le_bytes([data[n], data[n + 1]]);
        let u32_at = |n| u32::from_le_bytes(data[n..n + 4].try_into().unwrap());
        let u64_at = |n| u64::from_le_bytes(data[n..n + 8].try_into().unwrap());
        let length = u16_at(0) as usize;
        let address_bytes = match data[112] {
            4 => 8,
            6 => 32,
            _ => return None,
        };
        let version = data[2];
        let expected_length = match version {
            14 => 1704,
            13 => 1688,
            12 => 1512,
            15 => 448 + address_bytes + 8,
            _ => 448 + address_bytes,
        };
        let header_subject_kind = data[118];
        if length != expected_length
            || data.len() < length
            || !matches!(version, 5 | 6 | 7 | 8 | 12 | 13 | 14 | 15)
            || data[3] & !(15 | 32) != 0
            || data[6..8] != [0, 0]
            || data[119] != 0
            || (matches!(version, 14 | 15) && header_subject_kind > 4)
            || (!matches!(version, 14 | 15) && header_subject_kind != 0)
        {
            return None;
        }
        let (subject_id, subject_kind) = match version {
            14 => {
                if data[1696] > 4 || data[1697..1704] != [0; 7] {
                    return None;
                }
                (u64_at(1688), data[1696])
            }
            15 => (u64_at(448 + address_bytes), header_subject_kind),
            _ => (0, 0),
        };
        let record = Self {
            blocked: data[3] & 8 != 0,
            ct_fastpath: data[3] & 32 != 0,
            generation: u64_at(16),
            owner: u16_at(4),
            slot: u32_at(8),
            incarnation: u64_at(24),
            sequence: u64_at(32),
            first_seen: u64_at(40),
            last_seen: u64_at(48),
            activity_utc_us: u64_at(120),
            clock_changed: data[3] & 4 != 0,
            packets: [u64_at(56), u64_at(64)],
            bytes: [u64_at(72), u64_at(80)],
            ended: data[3] & 1 != 0,
            uid: u32_at(12),
            network: u32_at(104),
            family: data[112],
            protocol: data[113],
            origin_device_direction: data[114],
            last_device_direction: data[115],
            last_flow_direction: data[116],
            end_reason: data[117],
            ports: [u16_at(108), u16_at(110)],
            addresses: data[448..448 + address_bytes].to_vec(),
            policy_revision: u64_at(88),
            winner: u64_at(96),
            attribution: [decode_attribution(data, 128)?, decode_attribution(data, 288)?],
            target_names: if matches!(version, 12 | 13 | 14) { Some(TargetNames::decode(&data[480..1512])?) } else { None },
            recognition: if matches!(version, 13 | 14) { Some(Recognition::decode(&data[1512..1688])?) } else { None },
            subject_id,
            subject_kind,
        };
        (record.kind_attribution_valid()
            && record.attribution.iter().all(|a| {
                a.protocol_set & !protocol_mask() == 0
                    && (a.protocols_available || a.protocol_set == 0)
                    && (!record.blocked || (!a.protocols_available && a.protocol_set == 0))
            }))
        .then_some(record)
    }
}

#[derive(Debug, Serialize)]
pub struct Overview {
    pub generation: u64,
    pub packets: [u64; 2],
    pub bytes: [u64; 2],
    pub active: u64,
    pub ended: u64,
    pub accepted: u64,
    pub rejected: u64,
    pub incomplete: bool,
    pub records: Vec<Option<Box<FlowRecord>>>,
    pub blocked_records: Vec<Option<Box<FlowRecord>>>,
    pub blocked_packets: [u64; 2],
    pub blocked_bytes: [u64; 2],
    pub blocked_active: u64,
    pub blocked_ended: u64,
    capacity: usize,
    blocked_capacity: usize,
}

impl Overview {
    pub fn new(generation: u64, owners: usize, capacity: usize) -> Self {
        Self {
            generation,
            packets: [0; 2],
            bytes: [0; 2],
            active: 0,
            ended: 0,
            accepted: 0,
            rejected: 0,
            incomplete: false,
            records: vec![None; owners * capacity],
            blocked_records: vec![None; owners * capacity.min(1024)],
            blocked_packets: [0; 2],
            blocked_bytes: [0; 2],
            blocked_active: 0,
            blocked_ended: 0,
            capacity,
            blocked_capacity: capacity.min(1024),
        }
    }

    /// Each slot retains its greatest incarnation, including its END tombstone.
    /// Replacing a still-active instance denotes a missing END, not a new delta
    /// from the old instance. Cumulative rollback rejects the entire update.
    pub fn consume(&mut self, record: FlowRecord) -> bool {
        let capacity = if record.blocked { self.blocked_capacity } else { self.capacity };
        let index = record.owner as usize * capacity + record.slot as usize;
        let records = if record.blocked {
            &mut self.blocked_records
        } else {
            &mut self.records
        };
        if record.generation != self.generation
            || record.incarnation == 0
            || record.sequence == 0
            || record.slot as usize >= capacity
            || index >= records.len()
            || record.last_seen < record.first_seen
            || !record.kind_attribution_valid()
        {
            self.rejected += 1;
            return false;
        }
        let mut packets = record.packets;
        let mut bytes = record.bytes;
        if let Some(old) = &records[index] {
            if record.incarnation < old.incarnation
                || (record.incarnation == old.incarnation
                    && (old.ended
                        || record.sequence <= old.sequence
                        || record.last_seen < old.last_seen
                        || (0..2).any(|i| {
                            record.packets[i] < old.packets[i] || record.bytes[i] < old.bytes[i]
                        })))
            {
                self.rejected += 1;
                return false;
            }
            if record.incarnation == old.incarnation {
                if record.sequence != old.sequence + 1 {
                    self.incomplete = true;
                }
                for i in 0..2 {
                    packets[i] -= old.packets[i];
                    bytes[i] -= old.bytes[i];
                }
            } else {
                if !old.ended {
                    self.active -= 1;
                    if record.blocked { self.blocked_active -= 1; }
                    self.incomplete = true;
                }
                self.active += 1;
                if record.blocked { self.blocked_active += 1; }
            }
        } else {
            self.active += 1;
            if record.blocked { self.blocked_active += 1; }
            if record.sequence != 1 {
                self.incomplete = true;
            }
        }
        for i in 0..2 {
            self.packets[i] = self.packets[i].saturating_add(packets[i]);
            self.bytes[i] = self.bytes[i].saturating_add(bytes[i]);
            if record.blocked {
                self.blocked_packets[i] = self.blocked_packets[i].saturating_add(packets[i]);
                self.blocked_bytes[i] = self.blocked_bytes[i].saturating_add(bytes[i]);
            }
        }
        if record.ended {
            self.active -= 1;
            self.ended += 1;
            if record.blocked {
                self.blocked_active -= 1;
                self.blocked_ended += 1;
            }
        }
        records[index] = Some(Box::new(record));
        self.accepted += 1;
        true
    }
}

#[cfg(test)]
mod protocol_alias_tests {
    use super::*;

    #[test]
    fn canonical_protocol_key_accepts_all_catalog_migration_aliases() {
        let mut checked = 0usize;
        for entry in protocol_catalog::APPLICATION_PROTOCOL_CATALOG
            .iter()
            .filter(|e| e.status == "active")
        {
            assert_eq!(canonical_protocol_key_from_name(entry.key), Some(entry.key));
            let bit = protocol_bit_from_name(entry.key).expect("active key must map to a valid bitmap bit");
            assert!(bit < 64, "active key {} bit {bit} must fit in u64 bitmap", entry.key);
            for &alias in entry.migration_aliases {
                assert_eq!(
                    canonical_protocol_key_from_name(alias),
                    Some(entry.key),
                    "alias {alias} must resolve to {}",
                    entry.key
                );
                assert_eq!(
                    canonical_protocol_key_from_name(&alias.to_ascii_uppercase()),
                    Some(entry.key),
                    "uppercase alias {alias} must resolve to {}",
                    entry.key
                );
                assert_eq!(
                    protocol_bit_from_name(alias),
                    protocol_bit_from_name(entry.key)
                );
                checked += 1;
            }
        }
        assert!(checked >= 9, "expected all catalog.tsv migration aliases");
        assert!(protocol_bit_from_name("resp").is_some());
    }
}
