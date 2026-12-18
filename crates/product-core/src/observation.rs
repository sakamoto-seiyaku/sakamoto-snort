//! Bounded current overview. This is not a persistent history store.
use crate::{ffi, ErrorCode, ProductCore, ProductError, Status};
use serde::{Deserialize, Serialize};

#[path = "../../../generated/rust/application_protocol_catalog.rs"]
#[allow(dead_code)] // This module shares the generated catalog with other languages.
mod protocol_catalog;

pub fn protocol_label(bit: u32) -> Option<(u32, &'static str)> {
    protocol_catalog::APPLICATION_PROTOCOL_CATALOG
        .iter()
        .filter(|entry| entry.status == "active")
        .nth(bit as usize)
        .map(|entry| (entry.id, entry.key))
}

/// Stored windows retain released identities even after a later catalog
/// marks an ID reserved. Live bit positions still use active entries only.
pub fn historical_protocol_label(id: u32) -> Option<&'static str> {
    protocol_catalog::APPLICATION_PROTOCOL_CATALOG
        .iter()
        .find(|entry| entry.id == id)
        .map(|entry| entry.key)
}

pub fn protocol_mask() -> u64 {
    let count = protocol_catalog::APPLICATION_PROTOCOL_CATALOG
        .iter()
        .filter(|entry| entry.status == "active")
        .count();
    if count == 64 { u64::MAX } else { (1u64 << count) - 1 }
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
    pub padding: [u8; 4],
    pub protocol_set: u64,
    pub protocols_available: u8,
    pub protocol_padding: [u8; 7],
}

impl Default for LiveFlowAttribution {
    fn default() -> Self { Self {
        segment:0,start_packets:0,start_bytes:0,activity_utc_us:0,
        policy_generation:0,policy_revision:0,policy_hash:0,winner:0,
        uid:0,network:0,declared_action:0,actual_action:0,mode:0,valid:0,
        name:[0;64],padding:[0;4],protocol_set:0,protocols_available:0,
        protocol_padding:[0;7],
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

    fn json(&self) -> serde_json::Value {
        let labels = published_labels(self.protocols);
        serde_json::json!({
            "worker":self.worker,"slot":self.slot,"incarnation":self.incarnation.to_string(),
            "canonical_a":self.endpoint(0),"canonical_b":self.endpoint(1),
            "port_a":self.ports[0],"port_b":self.ports[1],
            "origin_is_a":self.origin_is_a != 0,"family":self.family,
            "protocol":self.protocol,"kind":self.kind,"query_class":self.query_class,
            "uid":self.uid,"network":self.network,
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
    pub(crate) fn json(&self) -> serde_json::Value {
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
    if name[end..].iter().any(|b| *b != 0)
        || data[offset + 140..offset + 144] != [0; 4]
        || data[offset + 152] > 1
        || data[offset + 153..offset + 160] != [0; 7]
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
}

impl FlowRecord {
    pub fn kind_attribution_valid(&self) -> bool {
        !self.blocked
            || ((if self.ended { self.end_reason == 2 } else { self.end_reason == 0 })
                && self
                    .attribution
                    .iter()
                    .all(|a| !a.valid || (a.actual_action == 2 && a.winner != 0)))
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
        if length != (match data[2] { 13 => 1688, 12 => 1512, _ => 448 + address_bytes })
            || data.len() < length
            || !matches!(data[2], 5 | 6 | 7 | 8 | 12 | 13)
            || data[3] & !15 != 0
            || data[6..8] != [0, 0]
            || data[118..120] != [0, 0]
        {
            return None;
        }
        let record = Self {
            blocked: data[3] & 8 != 0,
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
            target_names: if matches!(data[2], 12 | 13) { Some(TargetNames::decode(&data[480..1512])?) } else { None },
            recognition: if data[2] == 13 { Some(Recognition::decode(&data[1512..1688])?) } else { None },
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

/// Saved-history branch of the shared activity query. It has no native session
/// and cannot start capture or an observation consumer.
pub fn saved_observation_page_value(path: &std::path::Path) -> serde_json::Value {
    let mut reply = serde_json::json!({
        "schema": 1, "capture_state": "stopped", "persistent_history": true,
        "current_flows": {"source":"vpp", "state":"stopped", "entries":[],
            "done":true, "next_cursor":0},
        "health": {"source":"vpp", "state":"unavailable", "reason":"capture_stopped"},
        "vpp": {"source":"vpp", "state":"stopped", "protection_running":false},
        "policy_source": {"source":"vpp", "state":"unavailable", "reason":"capture_stopped"},
        "fact_availability": unavailable_activity_facts(),
    });
    match crate::observation_store::ObservationStore::query_saved(path) {
        Ok(persistent) => {
            reply["consumer"] = serde_json::json!({"source":"rust_saved_store", "live":false,
                "query_fresh":true, "query_error":null, "store_error":null, "persistent":persistent});
            crate::history::annotate(&mut reply["consumer"], Err("capture_stopped"));
        }
        Err(error) => {
            reply["error"] = if error == "observation_history_unavailable" {
                "history_unavailable".into()
            } else { "history_query_failed".into() };
            reply["consumer"] = serde_json::json!({"source":"rust_saved_store", "live":false,
                "query_fresh":false, "query_error":error, "persistent":null});
        }
    }
    reply
}

/// Saved-history branch of the shared activity query rendered as JSON text for
/// CLI and C FFI text boundaries.
pub fn saved_observation_page_json(path: &std::path::Path) -> String {
    saved_observation_page_value(path).to_string()
}

fn unavailable_activity_facts() -> serde_json::Value {
    serde_json::json!({"target_names":"per_record", "recognition_sequence":"per_record",
        "recognition_payload_packets":"per_record"})
}

impl ProductCore {
    pub fn query_live_flows(&mut self, cursor: u32) -> Result<LiveFlowPage, ProductError> {
        let session = self.session.ok_or(ProductError::Native {
            code: ErrorCode::Disconnected,
            status: Status::empty(self.generation),
        })?;
        let mut page = LiveFlowPage::default();
        let code = unsafe { ffi::sakamoto_product_session_flow_query(
            session.as_ptr(), self.generation, cursor, &mut page) };
        if code != 0 {
            return Err(ProductError::Native {
                code: ErrorCode::from_raw(code),
                status: Status::empty(self.generation),
            });
        }
        Ok(page)
    }

    pub fn observation_page_value(&mut self, cursor: u32) -> serde_json::Value {
        let mut reply = self.observation_value();
        reply["fact_availability"] = unavailable_activity_facts();
        reply["current_flows"] = match self.query_live_flows(cursor) {
            Ok(page) => page.json(),
            Err(error) => serde_json::json!({"source":"vpp","error":format!("{error:?}")}),
        };
        let runtime = self.query();
        let diagnostics = if runtime.is_ok() {
            self.query_diagnostics().ok()
        } else {
            None
        };
        reply["capture_state"] = match &runtime {
            Ok(status) if status.protection_running => "running",
            Ok(_) => "not_running",
            Err(_) => "unavailable",
        }.into();
        reply["vpp"] = match runtime {
            Ok(status) => {
                let d = diagnostics.as_ref();
                serde_json::json!({
                    "source":"vpp","generation":status.generation,
                    "core_ready":status.core_ready,
                    "adapter_available":status.adapter_available,
                    "protection_running":status.protection_running,
                    "graph_enabled":status.product_graph_enabled,
                    "graph_accepting":status.product_graph_accepting,
                    "policy_requested_revision":status.policy_requested_revision.to_string(),
                    "policy_active_revision":status.policy_active_revision.to_string(),
                    "policy_generation":status.policy_generation.to_string(),
                    "policy_snapshot_hash":status.policy_snapshot_hash.to_string(),
                    "policy_last_apply_status_code":status.policy_last_apply_status_code,
                    "policy_rule_count":status.policy_l4_rule_count,
                    "logical_hits":status.policy_l4_match_records,
                    "policy_drops":status.policy_drop_records,
                    "root_input_packets":d.map_or(0, |x| x.root_nfqueue_input_packets),
                    "root_output_packets":d.map_or(0, |x| x.root_nfqueue_output_packets),
                    "root_verdict_attempts":d.map_or(0, |x| x.root_nfqueue_verdict_attempts),
                    "root_verdict_failed_definite":d.map_or(0, |x| x.root_nfqueue_verdict_failed_definite),
                    "root_verdict_outcome_unknown":d.map_or(0, |x| x.root_nfqueue_verdict_outcome_unknown),
                    "root_graph_submit_fail_opens":d.map_or(0, |x| x.root_nfqueue_graph_submit_fail_opens),
                    "vpn_tun_ingress_packets":d.map_or(0, |x| x.vpn_tun_ingress_packets),
                    "vpn_tun_write_completions":d.map_or(0, |x| x.vpn_tun_write_completions),
                    "vpn_infrastructure_faults":d.map_or(0, |x| x.vpn_infrastructure_faults),
                    "error_detail":status.error_detail,
                })
            }
            Err(error) => serde_json::json!({"source":"vpp","error":format!("{error:?}")}),
        };
        let source = crate::RuleConfigRequest { schema: 1, ..Default::default() };
        reply["policy_source"] = match self.rule_config_boxed(&source) {
            Ok(status) => serde_json::json!({
                "source":"vpp","generation":status.generation,
                "saved_revision":status.saved_revision.to_string(),"active_revision":status.active_revision.to_string(),
                "saved_rule_version":status.saved_rule_version.to_string(),
                "active_rule_version":status.active_rule_version.to_string(),
                "result":status.result,"save_error":status.save_error,
                "compile_error":status.compile_error,"compiler_status":status.compiler_status,
                "error_index":status.error_index,"saved_rule_count":status.count,
                "active_rule_count":status.active_count,
            }),
            Err(error) => serde_json::json!({"source":"vpp","error":format!("{error:?}")}),
        };
        reply
    }

    pub fn observation_page_json(&mut self, cursor: u32) -> String {
        self.observation_page_value(cursor).to_string()
    }

    pub fn query_observation_health(&mut self) -> Result<ObservationHealth, ProductError> {
        let session = self.session.ok_or(ProductError::Native {
            code: ErrorCode::Disconnected,
            status: Status::empty(self.generation),
        })?;
        let mut health = ObservationHealth::default();
        let code = unsafe {
            ffi::sakamoto_product_session_observation_query(
                session.as_ptr(),
                self.generation,
                &mut health,
            )
        };
        if code != 0 {
            return Err(ProductError::Native {
                code: ErrorCode::from_raw(code),
                status: Status::empty(self.generation),
            });
        }
        Ok(health)
    }

    pub fn start_observation(&mut self) -> Result<(), String> {
        let path = self.api_path.with_file_name("observation.json");
        self.start_observation_at(&path)
    }

    pub fn start_observation_at(&mut self, path: &std::path::Path) -> Result<(), String> {
        self.start_observation_at_with_boot_count(path, None)
    }

    pub fn start_observation_at_with_boot_count(&mut self, path: &std::path::Path,
        boot_count: Option<u32>) -> Result<(), String> {
        if self.observation.is_none() {
            let owners = self.query().map_err(|error| format!("{error:?}"))?
                .product_graph_worker_count;
            self.observation = Some(crate::observation_service::ObservationService::start_for_owners_with_boot_count(
                &self.api_path,
                self.generation,
                path,
                owners,
                boot_count,
            )?);
        }
        Ok(())
    }

    pub fn observation_value(&mut self) -> serde_json::Value {
        let health = self.query_observation_health();
        let mut overview = self.observation.as_ref().map(|s| s.snapshot());
        if let Some(ref mut snapshot) = overview {
            let source = if crate::history::needs_source(snapshot) {
                crate::history::live_source(self)
            } else {
                Err("no_historical_rule_reference")
            };
            crate::history::annotate(snapshot, source);
        }
        match health {
            Ok(health) => serde_json::json!({ "schema": 1, "health": health,
                "consumer": overview, "persistent_history": true }),
            Err(error) => serde_json::json!({ "schema": 1, "error": format!("{error:?}"),
                "consumer": overview, "persistent_history": true }),
        }
    }

    pub fn observation_json(&mut self) -> String {
        self.observation_value().to_string()
    }

    /// Controlled ingestion pause for bounded-loss validation. The packet
    /// producer and normal health query remain live; this creates no replay.
    pub fn pause_observation(&mut self, pause: bool) -> Result<(), String> {
        self.observation
            .as_ref()
            .ok_or("consumer_not_started")?
            .pause(pause);
        Ok(())
    }

    pub fn activity_page(
        &mut self,
        params: sakamoto_control_ipc::ActivityPageParams,
    ) -> Option<Result<sakamoto_control_ipc::ActivityPageResponse, String>> {
        self.observation.as_ref().map(|s| s.activity_page(params))
    }
}

#[cfg(test)]
mod live_flow_query_tests {
    use super::*;

    #[test]
    fn ordered_recognition_reaches_saved_query_without_inventing_legacy_facts() {
        let mut wire = vec![0u8; 1688];
        wire[..2].copy_from_slice(&1688u16.to_le_bytes());
        wire[2] = 13; wire[3] = 1;
        wire[16..24].copy_from_slice(&61u64.to_le_bytes());
        wire[24..32].copy_from_slice(&9u64.to_le_bytes());
        wire[32..40].copy_from_slice(&1u64.to_le_bytes());
        wire[56..64].copy_from_slice(&12u64.to_le_bytes());
        wire[64..72].copy_from_slice(&7u64.to_le_bytes());
        wire[112] = 4;
        wire[120..128].copy_from_slice(&1_000_000u64.to_le_bytes());
        wire[480+1024] = 1;
        // Three real submissions (ORIG=1, REPLY=2) among nineteen total packets.
        // FTP precedes HTTP even though its catalog bit is greater.
        wire[1512..1516].copy_from_slice(&1u32.to_le_bytes());
        wire[1516..1520].copy_from_slice(&2u32.to_le_bytes());
        wire[1520] = 2; wire[1521] = 3; wire[1522] = 1;
        wire[1528..1532].copy_from_slice(&1008u32.to_le_bytes());
        wire[1532] = 1; wire[1533] = 2;
        wire[1536..1540].copy_from_slice(&1002u32.to_le_bytes());
        wire[1540] = 3; wire[1541] = 1;
        let record = FlowRecord::decode(&wire).expect("normal v13 recognition facts");
        let mut page = LiveFlowPage { generation: 61, owner_count: 1, count: 1, ..Default::default() };
        page.entries[0].recognition.0.copy_from_slice(&wire[1512..]);
        assert_eq!(page.json()["entries"][0]["recognition"], serde_json::to_value(&record.recognition).unwrap());
        let mut old_json = serde_json::to_value(&record).unwrap();
        old_json.as_object_mut().unwrap().remove("recognition");
        assert!(serde_json::from_value::<FlowRecord>(old_json).unwrap().recognition.is_none());
        let root = std::env::temp_dir().join(format!("s61-query-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("overall.json");
        let mut store = crate::observation_store::ObservationStore::open(&path).unwrap();
        store.begin_generation(61).unwrap();
        store.consume(&[record], 1_000_000).unwrap();
        store.close().unwrap(); drop(store);
        let reply: serde_json::Value = serde_json::from_str(&saved_observation_page_json(&path)).unwrap();
        let rows = reply["consumer"]["persistent"]["recent"].as_object().unwrap();
        let fact = &rows.values().next().unwrap()["record"]["recognition"];
        assert_eq!(fact["state"], "identified");
        assert_eq!(fact["payload_packets"], serde_json::json!([1, 2]));
        assert_eq!(fact["sequence"], serde_json::json!([
            {"id":1008,"payload_packet":1,"flow_direction":2},
            {"id":1002,"payload_packet":3,"flow_direction":1}
        ]));
        assert_eq!(fact["stop_reason"], 3);
        let mut legacy = wire[..1512].to_vec();
        legacy[..2].copy_from_slice(&1512u16.to_le_bytes()); legacy[2] = 12;
        assert_eq!(serde_json::to_value(FlowRecord::decode(&legacy).unwrap()).unwrap()["recognition"], serde_json::Value::Null);
        // Missing live schema is unavailable, and is never projected as unidentified.
        assert!(LiveFlowEntry::default().json()["recognition"].is_null());
        wire[1520] = 0; wire[1521] = 0;
        assert_eq!(FlowRecord::decode(&wire).unwrap().recognition.unwrap().state, "detecting");
        wire[1521] = 1;
        assert_eq!(FlowRecord::decode(&wire).unwrap().recognition.unwrap().state, "unidentified");
        // A mapped result remains identified while recognition continues.
        wire[1520] = 1; wire[1521] = 0;
        assert_eq!(FlowRecord::decode(&wire).unwrap().recognition.unwrap().state, "identified");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn target_names_survive_normal_decode_commit_and_saved_query() {
        let mut wire = vec![0u8; 1512];
        wire[..2].copy_from_slice(&1512u16.to_le_bytes());
        wire[2] = 12; wire[3] = 1; wire[16..24].copy_from_slice(&33u64.to_le_bytes());
        wire[24..32].copy_from_slice(&7u64.to_le_bytes());
        wire[32..40].copy_from_slice(&1u64.to_le_bytes());
        wire[56..64].copy_from_slice(&2u64.to_le_bytes()); wire[112] = 4;
        wire[120..128].copy_from_slice(&1_000_000u64.to_le_bytes());
        // Existing producer target layout: request index, kind, reason, Host, CONNECT,
        // port, name length, address, name; source occupies the former tail padding.
        let request = 480 + 288;
        wire[request..request+8].copy_from_slice(&4u64.to_le_bytes());
        wire[request+8] = 1;
        wire[request+14..request+16].copy_from_slice(&12u16.to_le_bytes());
        wire[request+32..request+44].copy_from_slice(b"allowed.test");
        wire[request+286] = 4;
        let denied = 480 + 576;
        wire[denied+8] = 1;
        wire[denied+14..denied+16].copy_from_slice(&12u16.to_le_bytes());
        wire[denied+32..denied+44].copy_from_slice(b"blocked.test");
        wire[denied+286] = 5;
        let rule = 480 + 864;
        wire[rule+32..rule+40].copy_from_slice(&33u64.to_le_bytes());
        wire[rule+40..rule+48].copy_from_slice(&91u64.to_le_bytes());
        wire[rule+56..rule+64].copy_from_slice(&u64::MAX.to_le_bytes());
        wire[rule+73] = 2; wire[rule+75] = 1;
        wire[rule+76..rule+85].copy_from_slice(b"deny rule");
        wire[480+1024] = 1; // new fact schema present
        wire[480+1025] = 0; // a later unavailable request invalidated current eligibility
        let record = FlowRecord::decode(&wire).expect("new normal observation version");
        let mut numeric_names = serde_json::to_value(&record.target_names).unwrap();
        numeric_names["denied_rule"]["winner"] = serde_json::json!(u64::MAX);
        assert_eq!(serde_json::from_value::<TargetNames>(numeric_names).unwrap().denied_rule.winner,
            "18446744073709551615");
        let mut page = LiveFlowPage { generation: 33, owner_count: 1, count: 1,
            ..Default::default() };
        page.entries[0].target_names.0.copy_from_slice(&wire[480..1512]);
        assert_eq!(page.json()["entries"][0]["target_names"], serde_json::to_value(&record.target_names).unwrap());
        let mut legacy = wire[..456].to_vec();
        legacy[..2].copy_from_slice(&456u16.to_le_bytes()); legacy[2] = 8;
        assert!(FlowRecord::decode(&legacy).unwrap().target_names.is_none());
        let mut old_json = serde_json::to_value(&record).unwrap();
        old_json.as_object_mut().unwrap().remove("target_names");
        assert!(serde_json::from_value::<FlowRecord>(old_json).unwrap().target_names.is_none());

        let root = std::env::temp_dir().join(format!("s331-names-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("overall.json");
        let mut store = crate::observation_store::ObservationStore::open(&path).unwrap();
        store.begin_generation(33).unwrap(); store.consume(&[record], 1_000_000).unwrap();
        store.close().unwrap(); drop(store);
        let reply: serde_json::Value = serde_json::from_str(&saved_observation_page_json(&path)).unwrap();
        let recent = reply["consumer"]["persistent"]["recent"].as_object().unwrap();
        let names = &recent.values().next().unwrap()["record"]["target_names"];
        assert_eq!(names["request"]["name"], "allowed.test");
        assert_eq!(names["request"]["source"], 4);
        assert_eq!(names["request"]["index"], 4);
        assert_eq!(names["request_available"], false);
        assert_eq!(names["denied"]["name"], "blocked.test");
        assert_eq!(names["denied_rule"]["winner"], "18446744073709551615");
        assert_eq!(names["denied_rule"]["policy_revision"], "91");
        assert_eq!(names["denied_rule"]["name"], "deny rule");
        assert!(names["denied_rule"].get("uid").is_none());
        let mut store = crate::observation_store::ObservationStore::open(&path).unwrap();
        store.begin_generation(34).unwrap();
        let mut record = FlowRecord::decode(&wire).unwrap();
        record.generation = 34;
        // Maximum producer names and rule metadata must still commit under the
        // existing per-row and database budgets. No new domain aggregate is made.
        let n = record.target_names.as_mut().unwrap();
        let maximum_name = format!("{}.{}.{}.{}", "a".repeat(63), "b".repeat(63),
            "c".repeat(63), "d".repeat(61));
        for target in [&mut n.sni, &mut n.request, &mut n.denied] {
            target.kind = 1; target.name = Some(maximum_name.clone());
        }
        n.denied_rule.name = "r".repeat(63);
        n.denied_rule.policy_generation = "34".into();
        n.denied_rule.policy_revision = u64::MAX.to_string();
        n.denied_rule.policy_hash = u64::MAX.to_string();
        n.denied_rule.declared_action = 2;
        record.packets = [10, 10];
        record.recognition = Some(Recognition { state: "identified".into(), payload_packets: [10, 10],
            stop_reason: 1, sequence: (0..20).map(|i| RecognitionResult {
                id: 1001 + i, payload_packet: (i + 1) as u8, flow_direction: (i % 2 + 1) as u8,
            }).collect() });
        record.bytes = [1000, 1000]; record.family = 6; record.protocol = 6; record.addresses = vec![255; 32];
        record.policy_revision = u64::MAX; record.winner = u64::MAX;
        record.attribution = std::array::from_fn(|_| Attribution {
            segment: 1, activity_utc_us: 1_000_000, policy_generation: 34, policy_revision: u64::MAX,
            policy_hash: u64::MAX, winner: u64::MAX, name: "r".repeat(63),
            uid: u32::MAX, network: u32::MAX, declared_action: 1, actual_action: 1,
            valid: true, protocols_available: true, protocol_set: protocol_mask(),
            ..Default::default()
        });
        println!("maximum named recognition record JSON bytes={}", serde_json::to_vec(&record).unwrap().len());
        let expected = serde_json::to_value(&record).unwrap();
        store.consume(&[record], 2_000_000).unwrap(); store.close().unwrap(); drop(store);
        let reply: serde_json::Value = serde_json::from_str(&saved_observation_page_json(&path)).unwrap();
        assert_eq!(reply["consumer"]["persistent"]["recent_count"], 2);
        assert_eq!(reply["consumer"]["persistent"]["packets"], serde_json::json!([12,10]));
        let recent = reply["consumer"]["persistent"]["recent"].as_object().unwrap();
        let maximum = recent.values().find(|r| r["record"]["generation"] == 34).unwrap();
        assert_eq!(maximum["record"]["recognition"], expected["recognition"]);
        assert_eq!(maximum["record"]["target_names"], expected["target_names"]);
        let old = recent.values().find(|r| r["record"]["generation"] == 33).unwrap();
        assert!(old["record"]["recognition"].is_null());
        assert_eq!(old["record"]["target_names"]["request"]["name"], "allowed.test");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn saved_query_reads_committed_history_without_starting_a_generation() {
        let root = std::env::temp_dir().join(format!("s330-saved-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("overall.json");
        let mut store = crate::observation_store::ObservationStore::open(&path).unwrap();
        store.begin_generation(17).unwrap();
        store.consume(&[FlowRecord {
            generation: 17, slot: 0, incarnation: 3, sequence: 1,
            first_seen: 100, last_seen: 200, activity_utc_us: 1_000_000,
            packets: [2, 1], bytes: [120, 60], ended: true,
            ..Default::default()
        }, FlowRecord {
            generation: 17, slot: 0, incarnation: 3, sequence: 1,
            first_seen: 100, last_seen: 200, activity_utc_us: 1_000_000,
            blocked: true, packets: [1, 0], bytes: [60, 0], ended: true, end_reason: 2,
            attribution: [Attribution {
                segment: 1, activity_utc_us: 1_000_000, policy_generation: 17,
                policy_revision: 1, policy_hash: 1, uid: 42, winner: 65537,
                declared_action: 2, actual_action: 2, valid: true,
                ..Default::default()
            }, Attribution::default()],
            ..Default::default()
        }], 1_000_000).unwrap();
        store.consume_dns(&[crate::dns_observation::DnsRecord {
            generation: 17, token: 1, mono_us: 100, activity_utc_us: 1_000_000,
            policy_generation: 17, policy_revision: 1, policy_hash: 1,
            uid: 42, network: u32::MAX, slot: u32::MAX,
            id: 1, query_flags: 0x0100, qtype: 1, qclass: 1,
            source_port: 40000, resolver_port: 53, family: 4, protocol: 17,
            direction: 3, availability: 1, coverage: 1,
            declared_action: 1, actual_action: 1, stage: 1,
            source_address: [192,168,1,2,0,0,0,0,0,0,0,0,0,0,0,0],
            resolver_address: [192,168,1,53,0,0,0,0,0,0,0,0,0,0,0,0],
            name: "example.com".into(), ..Default::default()
        }], 1_000_000).unwrap();
        store.close().unwrap();
        let before = store.query();
        drop(store);
        let bytes = std::fs::read(path.with_extension("sqlite3")).unwrap();
        for _ in 0..2 {
            let reply: serde_json::Value = serde_json::from_str(&saved_observation_page_json(&path)).unwrap();
            assert_eq!(reply["capture_state"], "stopped");
            assert_eq!(reply["current_flows"]["state"], "stopped");
            assert_eq!(reply["consumer"]["persistent"]["packets"], serde_json::json!([3, 1]));
            assert_eq!(reply["consumer"]["persistent"]["blocked"]["packets"], serde_json::json!([1, 0]));
            assert_eq!(reply["consumer"]["persistent"]["dns"]["retained_count"], 1);
            let recent = reply["consumer"]["persistent"]["recent"].as_object().unwrap();
            assert_eq!(recent.len(), 2);
            for (key, baseline) in before["recent"].as_object().unwrap() {
                let saved = &recent[key]["record"];
                for field in ["generation", "owner", "slot", "incarnation", "sequence",
                    "first_seen", "last_seen", "packets", "bytes", "blocked", "ended"] {
                    assert_eq!(saved[field], baseline["record"][field], "{key}:{field}");
                }
            }
            let blocked = recent.values().find(|row| row["record"]["blocked"] == true).unwrap();
            assert_eq!(blocked["record"]["attribution"][0]["winner"], 65537);
            assert_eq!(blocked["record"]["attribution"][0]["interpretation"]["conditions"]["status"], "unavailable");
            assert_eq!(reply["consumer"]["persistent"]["coverage"]["recoveries"], before["coverage"]["recoveries"]);
            assert_eq!(reply["consumer"]["persistent"]["open_session"], false);
            assert_eq!(reply["fact_availability"]["target_names"], "per_record");
            assert_eq!(std::fs::read(path.with_extension("sqlite3")).unwrap(), bytes);
        }
        let mut restarted = crate::observation_store::ObservationStore::open(&path).unwrap();
        restarted.begin_generation(18).unwrap();
        restarted.consume(&[FlowRecord {
            generation: 18, slot: 0, incarnation: 3, sequence: 1,
            first_seen: 1, last_seen: 2, activity_utc_us: 2_000_000,
            packets: [1, 0], bytes: [60, 0], ended: true,
            ..Default::default()
        }], 2_000_000).unwrap();
        restarted.close().unwrap();
        drop(restarted);
        let reply: serde_json::Value = serde_json::from_str(&saved_observation_page_json(&path)).unwrap();
        let history = &reply["consumer"]["persistent"];
        assert_eq!(history["packets"], serde_json::json!([4, 1]));
        assert_eq!(history["dns"], before["dns"]);
        let rows = history["recent"].as_object().unwrap();
        assert_eq!(rows.len(), 3);
        let generations: std::collections::BTreeSet<_> = rows.values()
            .map(|row| row["record"]["generation"].as_u64().unwrap()).collect();
        assert_eq!(generations, [17, 18].into_iter().collect());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn saved_query_reports_interrupted_coverage_without_recovering_the_store() {
        let root = std::env::temp_dir().join(format!("s330-interrupted-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("overall.json");
        let mut store = crate::observation_store::ObservationStore::open(&path).unwrap();
        store.begin_generation(19).unwrap();
        store.flush().unwrap();
        let recoveries = store.query()["coverage"]["recoveries"].clone();
        drop(store); // No close: the committed session remains open.
        let bytes = std::fs::read(path.with_extension("sqlite3")).unwrap();
        let reply: serde_json::Value = serde_json::from_str(&saved_observation_page_json(&path)).unwrap();
        let persistent = &reply["consumer"]["persistent"];
        assert_eq!(persistent["open_session"], true);
        assert_eq!(persistent["coverage"]["incomplete"], true);
        assert_eq!(persistent["coverage"]["recoveries"], recoveries);
        assert_eq!(persistent["visibility"], "saved_committed");
        assert_eq!(std::fs::read(path.with_extension("sqlite3")).unwrap(), bytes);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn saved_query_distinguishes_missing_empty_busy_and_corrupt_history() {
        let root = std::env::temp_dir().join(format!("s330-errors-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("overall.json");
        let query = || serde_json::from_str::<serde_json::Value>(&saved_observation_page_json(&path)).unwrap();
        assert_eq!(query()["error"], "history_unavailable");
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        let mut store = crate::observation_store::ObservationStore::open(&path).unwrap();
        assert_eq!(query()["consumer"]["query_error"], "observation_store_busy");
        store.close().unwrap();
        drop(store);
        let empty = query();
        assert!(empty.get("error").is_none());
        assert_eq!(empty["consumer"]["persistent"]["recent_count"], 0);
        assert_eq!(empty["consumer"]["persistent"]["packets"], serde_json::json!([0, 0]));
        std::fs::write(path.with_extension("sqlite3"), b"broken SQLite history").unwrap();
        assert_eq!(query()["error"], "history_query_failed");
        assert_eq!(std::fs::read(path.with_extension("sqlite3")).unwrap(), b"broken SQLite history");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn saved_legacy_history_does_not_create_a_database() {
        let root = std::env::temp_dir().join(format!("s330-legacy-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("overall.json");
        let legacy = br#"{"schema":1,"baselines":{},"recent":{},"minutes":{},
            "totals":{"packets":[0,0],"bytes":[0,0]},"ended":0,"accepted":0,
            "rejected":0,"gaps":0,"clock_changes":0,"open_session":false,
            "recoveries":0,"first_activity_us":null,"last_activity_us":null}"#;
        std::fs::write(&path, legacy).unwrap();
        let reply: serde_json::Value = serde_json::from_str(&saved_observation_page_json(&path)).unwrap();
        assert!(reply.get("error").is_none(), "{reply}");
        assert_eq!(reply["consumer"]["persistent"]["packets"], serde_json::json!([0, 0]));
        assert_eq!(reply["consumer"]["persistent"]["storage"], "legacy_json");
        assert!(!path.with_extension("sqlite3").exists());
        assert_eq!(std::fs::read(&path).unwrap(), legacy);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn native_page_layout_and_published_facts_keep_their_identity() {
        assert_eq!(std::mem::size_of::<LiveFlowAttribution>(), 160);
        assert_eq!(std::mem::size_of::<LiveFlowEntry>(), 1704);
        assert_eq!(std::mem::size_of::<LiveFlowPage>(), 29032);
        let mut page = LiveFlowPage { generation: 19, owner_count: 2,
            count: 1, scanned: 2, next_cursor: 2,
            ..LiveFlowPage::default() };
        page.capacity[..2].copy_from_slice(&[1024, 1024]);
        page.active[0] = 1;
        page.entries[0] = LiveFlowEntry {
            incarnation: 7, worker: 0, slot: 1, family: 4, protocol: 17,
            ports: [44000, 53], protocols: 1, protocols_available: 1,
            packets: [2, 1], bytes: [200, 100], ..LiveFlowEntry::default()
        };
        page.entries[0].addresses[12..16].copy_from_slice(&[10, 1, 2, 3]);
        page.entries[0].addresses[28..32].copy_from_slice(&[10, 4, 5, 6]);
        page.entries[0].winner = u64::MAX;
        page.entries[0].attribution[0].valid = 1;
        page.entries[0].attribution[0].winner = u64::MAX;
        let view = page.json();
        assert_eq!(view["generation"], 19);
        assert_eq!(view["next_cursor"], 2);
        assert_eq!(view["entries"][0]["canonical_a"], "10.1.2.3");
        assert_eq!(view["entries"][0]["canonical_b"], "10.4.5.6");
        assert_eq!(view["entries"][0]["packets"], serde_json::json!([2, 1]));
        assert_eq!(view["entries"][0]["winner"], u64::MAX.to_string());
        assert_eq!(view["entries"][0]["attribution"][0]["winner"], u64::MAX.to_string());
        let (id, key) = protocol_label(0).unwrap();
        assert_eq!(view["entries"][0]["protocol_labels"][0]["id"], id);
        assert_eq!(view["entries"][0]["protocol_labels"][0]["key"], key);
        page.entries[0].protocols = 0;
        page.entries[0].protocols_available = 0;
        let unknown = page.json();
        assert_eq!(unknown["entries"][0]["protocols_available"], false);
        assert!(unknown["entries"][0]["protocol_labels"].as_array().unwrap().is_empty());
    }

    #[test]
    fn third_owner_is_visible_in_flow_and_observation_status() {
        let mut page = LiveFlowPage { generation: 7, owner_count: 3,
            count: 1, scanned: 1, ..LiveFlowPage::default() };
        page.capacity[..3].copy_from_slice(&[1024, 1024, 1024]);
        page.active[2] = 1;
        page.entries[0].worker = 2;
        let visible = page.json();
        assert_eq!(visible["owner_count"], 3);
        assert_eq!(visible["active"], serde_json::json!([0, 0, 1]));
        assert_eq!(visible["entries"][0]["worker"], 2);

        let mut health = ObservationHealth { owners: 3, ..ObservationHealth::default() };
        health.blocked_active[2] = 1;
        health.channels[4].attempted = 9;
        let status = serde_json::to_value(health).unwrap();
        assert_eq!(status["blocked_active"], serde_json::json!([0, 0, 1]));
        assert_eq!(status["channels"].as_array().unwrap().len(), 6);
        assert_eq!(status["channels"][4]["attempted"], 9);
    }

    #[test]
    fn observation_value_and_json_wrappers_are_identical_for_live_and_saved_paths() {
        let root = std::env::temp_dir().join(format!(
            "sakamoto-obs-value-eq-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        // 1. Missing store
        let missing = root.join("missing.json");
        let missing_val = saved_observation_page_value(&missing);
        let missing_json: serde_json::Value =
            serde_json::from_str(&saved_observation_page_json(&missing)).unwrap();
        assert_eq!(missing_val, missing_json);
        assert_eq!(missing_val["error"], "history_unavailable");

        // 2. Valid saved store
        let valid = root.join("valid.json");
        {
            let mut db = crate::observation_store::ObservationStore::open(&valid).unwrap();
            db.consume(
                &[FlowRecord {
                    generation: 3,
                    slot: 1,
                    incarnation: 1,
                    sequence: 1,
                    activity_utc_us: 1_700_000_000_000_000,
                    first_seen: 1,
                    last_seen: 1,
                    packets: [4, 2],
                    bytes: [512, 256],
                    ended: true,
                    ..Default::default()
                }],
                1_700_000_000_000_000,
            )
            .unwrap();
            db.flush().unwrap();
        }
        let valid_val = saved_observation_page_value(&valid);
        let valid_json: serde_json::Value =
            serde_json::from_str(&saved_observation_page_json(&valid)).unwrap();
        assert_eq!(valid_val, valid_json);
        assert_eq!(valid_val["capture_state"], "stopped");
        assert_eq!(valid_val["consumer"]["persistent"]["packets"], serde_json::json!([4, 2]));

        // 3. Corrupt store
        let corrupt = root.join("corrupt.json");
        std::fs::write(&corrupt, b"not-sqlite-or-json").unwrap();
        let corrupt_val = saved_observation_page_value(&corrupt);
        let corrupt_json: serde_json::Value =
            serde_json::from_str(&saved_observation_page_json(&corrupt)).unwrap();
        assert_eq!(corrupt_val, corrupt_json);
        assert_eq!(corrupt_val["error"], "history_query_failed");

        // 4. Disconnected ProductCore value vs json equivalence (page 0 & non-zero cursor)
        let mut core = crate::ProductCore::disconnected_for_test(9);
        assert_eq!(
            core.observation_value(),
            serde_json::from_str::<serde_json::Value>(&core.observation_json()).unwrap()
        );
        for cursor in [0u32, 256u32] {
            let page_val = core.observation_page_value(cursor);
            let page_json: serde_json::Value =
                serde_json::from_str(&core.observation_page_json(cursor)).unwrap();
            assert_eq!(page_val, page_json);
            assert_eq!(page_val["capture_state"], "unavailable");
        }

        let _ = std::fs::remove_dir_all(&root);
    }
}
