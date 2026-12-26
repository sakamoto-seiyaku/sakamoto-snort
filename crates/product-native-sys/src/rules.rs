// SPDX-License-Identifier: AGPL-3.0-only
//! Lightweight native ABI structs for SKIMG002 publication and independent DNS
//! route configuration (`sakamoto_product_dns_config.h` + `sakamoto_product_abi.h`).

pub const DNS_MAX_ENDPOINTS: usize = 8;
pub const DNS_MAX_ROUTES: usize = 8;
pub const DNS_MAX_EXCEPTIONS: usize = 32;
pub const DOMAIN_NAME_BYTES: usize = 256;

pub const DNS_CONFIG_OP_QUERY: u32 = 0;
pub const DNS_CONFIG_OP_APPLY: u32 = 1;

pub const DNS_CONFIG_FLAG_ASSOC_ENFORCEMENT: u32 = 1;

pub const SUBJECT_MAP_MAX_IDS_PER_UID: usize = 6;
pub const SUBJECT_MAP_FLAG_BEGIN: u32 = 1;
pub const SUBJECT_MAP_FLAG_COMMIT: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SubjectMapEntry {
    pub uid: u32,
    pub subject_count: u8,
    pub reserved: [u8; 3],
    pub subject_ids: [u64; SUBJECT_MAP_MAX_IDS_PER_UID],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DnsEndpoint {
    pub transport: u32,
    pub family: u32,
    pub port: u32,
    pub reserved: u32,
    pub address: [u8; 16],
    pub identity: [u8; DOMAIN_NAME_BYTES],
}

impl Default for DnsEndpoint {
    fn default() -> Self {
        Self {
            transport: 0,
            family: 0,
            port: 0,
            reserved: 0,
            address: [0; 16],
            identity: [0; DOMAIN_NAME_BYTES],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DnsRoute {
    pub count: u32,
    pub reserved: u32,
    pub candidates: [u32; DNS_MAX_ENDPOINTS],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DnsException {
    pub match_kind: u32,
    pub target: u32,
    pub route: u32,
    pub length: u32,
    pub name: [u8; DOMAIN_NAME_BYTES],
}

impl Default for DnsException {
    fn default() -> Self {
        Self {
            match_kind: 0,
            target: 0,
            route: 0,
            length: 0,
            name: [0; DOMAIN_NAME_BYTES],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DnsConfig {
    pub enabled: u32,
    pub family: u32,
    pub port: u32,
    pub reserved: u32,
    pub address: [u8; 16],
    pub endpoint_count: u32,
    pub route_count: u32,
    pub exception_count: u32,
    pub reserved2: u32,
    pub endpoints: [DnsEndpoint; DNS_MAX_ENDPOINTS],
    pub routes: [DnsRoute; DNS_MAX_ROUTES],
    pub exceptions: [DnsException; DNS_MAX_EXCEPTIONS],
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enabled: 0,
            family: 0,
            port: 0,
            reserved: 0,
            address: [0; 16],
            endpoint_count: 0,
            route_count: 0,
            exception_count: 0,
            reserved2: 0,
            endpoints: [DnsEndpoint::default(); DNS_MAX_ENDPOINTS],
            routes: [DnsRoute::default(); DNS_MAX_ROUTES],
            exceptions: [DnsException::default(); DNS_MAX_EXCEPTIONS],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DnsConfigRequest {
    pub generation: u64,
    pub revision: u64,
    pub op: u32,
    pub reserved: u32,
    pub dns: DnsConfig,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DnsConfigStatus {
    pub generation: u64,
    pub active_revision: u64,
    pub error_code: u32,
    pub reserved: u32,
    pub dns: DnsConfig,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Skimg2PublishResult {
    pub generation: u64,
    pub active_revision: u64,
    pub epoch: u64,
    pub snapshot_hash: u64,
    pub error_code: u32,
    pub rule_count: u32,
    pub domain_count: u32,
    pub scope_count: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_and_skimg2_abi_sizes_match_c_headers() {
        assert_eq!(std::mem::size_of::<DnsEndpoint>(), 288);
        assert_eq!(std::mem::size_of::<DnsRoute>(), 40);
        assert_eq!(std::mem::size_of::<DnsException>(), 272);
        assert_eq!(std::mem::size_of::<DnsConfig>(), 11376);
        assert_eq!(std::mem::size_of::<DnsConfigRequest>(), 24 + 11376);
        assert_eq!(std::mem::size_of::<DnsConfigStatus>(), 24 + 11376);
        assert_eq!(std::mem::size_of::<Skimg2PublishResult>(), 48);
        assert_eq!(std::mem::size_of::<SubjectMapEntry>(), 56);
    }
}
