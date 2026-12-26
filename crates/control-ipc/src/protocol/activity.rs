use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityKind {
    #[default]
    Connections,
    Dns,
}

pub const DEFAULT_ACTIVITY_PAGE_LIMIT: usize = 25;
pub const MAX_ACTIVITY_PAGE_LIMIT: usize = 100;

fn default_activity_page_limit() -> usize {
    DEFAULT_ACTIVITY_PAGE_LIMIT
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActivityPageParams {
    #[serde(default)]
    pub kind: ActivityKind,
    #[serde(default)]
    pub keyword: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l7_protocol: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_activity_page_limit")]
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

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ActivityItem {
    pub id: String,
    pub kind: ActivityKind,
    pub timestamp_us: u64,
    pub uid: u32,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub subject_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_uid: Option<u32>,
    pub network: u32,
    pub family: u8,
    pub protocol: u8,
    pub direction: u8,
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qtype: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rcode: Option<u16>,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub l7_protocols: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ech_seen: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub quic_v2_seen: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub grpc_seen: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_drop_reason: Option<String>,
    #[serde(default)]
    pub packets: [u64; 2],
    #[serde(default)]
    pub bytes: [u64; 2],
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ct_fastpath: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}
