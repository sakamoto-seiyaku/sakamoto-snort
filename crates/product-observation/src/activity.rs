//! Bounded activity queries over the observation history.
use serde::Serialize;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityKind {
    #[default]
    Connections,
    Dns,
}

pub const DEFAULT_ACTIVITY_PAGE_LIMIT: usize = 25;
pub const MAX_ACTIVITY_PAGE_LIMIT: usize = 100;
/// Serialization budget for the full-page regression fixture.
pub const ACTIVITY_PAGE_TEST_BUDGET: usize = 128 * 1024;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ActivityPageParams {
    pub kind: ActivityKind,
    pub keyword: Option<String>,
    pub subject: Option<String>,
    pub l7_protocol: Option<String>,
    pub offset: usize,
    pub limit: usize,
}

impl Default for ActivityPageParams {
    fn default() -> Self {
        Self {
            kind: ActivityKind::Connections,
            keyword: None,
            subject: None,
            l7_protocol: None,
            offset: 0,
            limit: DEFAULT_ACTIVITY_PAGE_LIMIT,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct ActivityItem {
    pub id: String,
    pub kind: ActivityKind,
    pub timestamp_us: u64,
    pub uid: u32,
    pub subject: String,
    pub subject_id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_uid: Option<u32>,
    pub network: u32,
    pub family: u8,
    pub protocol: u8,
    pub direction: u8,
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qtype: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rcode: Option<u16>,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub l7_protocols: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ech_seen: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub quic_v2_seen: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub grpc_seen: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope_drop_reason: Option<String>,
    pub packets: [u64; 2],
    pub bytes: [u64; 2],
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub ct_fastpath: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ActivityPageResponse {
    pub schema: u32,
    pub source: String,
    pub kind: ActivityKind,
    pub keyword: String,
    pub offset: usize,
    pub limit: usize,
    pub total: usize,
    pub has_more: bool,
    pub items: Vec<ActivityItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}
