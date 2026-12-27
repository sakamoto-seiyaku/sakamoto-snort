//! Product ABI v8: fixed layouts and linked native entry points.
#![deny(unsafe_op_in_unsafe_fn)]

pub mod rules;
#[cfg(product_vapi)]
pub mod transport;

pub use rules::{
    DnsConfig, DnsConfigRequest, DnsConfigStatus, DnsEndpoint, DnsException, DnsRoute,
    Skimg2PublishResult, SubjectMapEntry, DNS_CONFIG_FLAG_ASSOC_ENFORCEMENT,
    SUBJECT_MAP_FLAG_BEGIN, SUBJECT_MAP_FLAG_COMMIT, SUBJECT_MAP_MAX_IDS_PER_UID,
};
use std::os::raw::c_uint;

pub const SUBJECT_PLATFORM_LINUX: u8 = 0;
pub const SUBJECT_PLATFORM_ANDROID: u8 = 1;
pub const VAPI_ENABLED: bool = cfg!(product_vapi);

/* 2B runtime health degradation flags carried in ProductStatus.reserved_flags
 * and ProductDiagnostics.reserved; saturated queue overflow count in reserved_tail;
 * saturated reassembly fail-closed drop count in ProductStatus.reserved. */
pub const SAKAMOTO_PRODUCT_STATUS_FLAG_PROTECTION_DEGRADED: u32 = 1 << 0;
pub const SAKAMOTO_PRODUCT_STATUS_FLAG_QUEUE_OVERFLOW_OBSERVED: u32 = 1 << 1;
pub const SAKAMOTO_PRODUCT_STATUS_FLAG_OVER_BUDGET_FAIL_CLOSED: u32 = 1 << 2;
pub const SAKAMOTO_PRODUCT_STATUS_FLAG_CT_FASTPATH_DEGRADED: u32 = 1 << 3;

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProductBytes {
    pub data: *const u8,
    pub length: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProductStatus {
    pub abi_version: u32,
    pub api_version: u32,
    pub status_code: u32,
    pub reserved: u32,
    pub generation: u64,
    pub core_ready: u32,
    pub adapter_available: u32,
    pub protection_running: u32,
    pub plugin_loaded: u32,
    pub vapi_handle_live: u32,
    pub generation_live: u32,
    pub reserved_flags: u32,
    pub artifact_id: [u8; 96],
    pub api_identity: [u8; 96],
    pub vpp_revision: [u8; 48],
    pub error_detail: [u8; 128],
    pub policy_snapshot_identity: [u8; 96],
    pub product_graph_enabled: u32,
    pub vpn_tun_fd_attached: u64,
    pub product_graph_accepting: u32,
    pub product_graph_worker_count: u32,
    pub product_graph_vpp_worker_count: u32,
    pub product_graph_vpp_main_core: u32,
    pub product_graph_vpp_worker0_core: u32,
    pub product_graph_vpp_worker1_thread_index: u32,
    pub product_graph_vpp_worker1_core: u32,
    pub product_graph_tun_io_worker_index: u32,
    pub product_graph_worker_layout_ready: u32,
    pub policy_mixed_revision: u32,
    pub policy_requested_revision: u64,
    pub policy_active_revision: u64,
    pub policy_generation: u64,
    pub policy_snapshot_hash: u64,
    pub policy_worker0_revision: u64,
    pub policy_worker1_revision: u64,
    pub policy_drop_records: u64,
    pub policy_l4_match_records: u64,
    pub policy_snapshot_empty: u32,
    pub policy_default_pass: u32,
    pub policy_gate_claim_count: u32,
    pub policy_l4_rule_count: u32,
    pub policy_last_apply_status_code: u32,
    pub policy_artifact_match: u32,
    pub policy_generation_match: u32,
    pub reserved_tail: u32,
    pub product_graph_vpp_owner_thread_index: [u32; 62],
    pub product_graph_vpp_owner_core: [u32; 62],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProductDiagnostics {
    pub abi_version: u32,
    pub api_version: u32,
    pub status_code: u32,
    pub reserved: u32,
    pub generation: u64,
    pub error_detail: [u8; 128],
    pub root_nfqueue_generation: u64,
    pub root_nfqueue_verdict_attempts: u64,
    pub root_nfqueue_internal_settlements: u64,
    pub root_nfqueue_buffer_returns: u64,
    pub root_nfqueue_origin_local_completions: u64,
    pub root_nfqueue_origin_remote_completions: u64,
    pub root_nfqueue_lane0_verdict_attempts: u64,
    pub root_nfqueue_lane1_verdict_attempts: u64,
    pub root_nfqueue_input_packets: u64,
    pub root_nfqueue_output_packets: u64,
    pub root_nfqueue_ipv4_packets: u64,
    pub root_nfqueue_ipv6_packets: u64,
    pub root_nfqueue_tcp_packets: u64,
    pub root_nfqueue_udp_packets: u64,
    pub root_nfqueue_uid_known_packets: u64,
    pub root_nfqueue_uid_unknown_packets: u64,
    pub root_nfqueue_verdict_succeeded: u64,
    pub root_nfqueue_verdict_failed_definite: u64,
    pub root_nfqueue_verdict_outcome_unknown: u64,
    pub root_nfqueue_ingress_identity_missing: u64,
    pub root_nfqueue_graph_submit_fail_opens: u64,
    pub root_nfqueue_non_owner_bypasses: u64,
    pub root_nfqueue_duplicate_completion_drops: u64,
    pub root_nfqueue_stale_completion_drops: u64,
    pub vpn_direct_udp4_socket_attached: u64,
    pub vpn_direct_udp4_protect_succeeded: u64,
    pub vpn_direct_udp4_bind_succeeded: u64,
    pub vpn_tun_ingress_packets: u64,
    pub vpn_tun_udp4_tun_origin_packets: u64,
    pub vpn_flow_stack_admissions: u64,
    pub vpn_direct_udp4_send_succeeded: u64,
    pub vpn_direct_udp4_transport_failed: u64,
    pub vpn_flow_stack_return_packets: u64,
    pub vpn_flow_stack_return_provenance_packets: u64,
    pub vpn_tun_write_completions: u64,
    pub vpn_infrastructure_faults: u64,
    pub vpn_duplicate_or_stale_drops: u64,
    pub product_graph_hash_seed: u64,
    pub product_graph_obligation_debt: u64,
    pub product_graph_buffer_debt: u64,
    pub product_graph_handoff_debt: u64,
    pub policy_gate_rule_id: u64,
    pub policy_last_drop_revision: u64,
    pub policy_last_drop_rule_id: u64,
    pub policy_last_drop_completion_attempts: u64,
    pub policy_l4_active_revision: u64,
    pub policy_l4_rule_id: u64,
    pub policy_l4_no_match_records: u64,
    pub policy_l4_last_match_revision: u64,
    pub policy_l4_last_match_rule_id: u64,
    pub policy_l4_typed_match_policy_key: u64,
    pub policy_l4_typed_match_probe_key: u64,
    pub policy_l4_last_evaluation_probe_key: u64,
    pub root_nfqueue_queue_id: u32,
    pub root_nfqueue_queue_last: u32,
    pub root_nfqueue_lane_count: u32,
    pub root_nfqueue_ready_lane_mask: u32,
    pub root_nfqueue_last_ip_family: u32,
    pub root_nfqueue_last_protocol: u32,
    pub root_nfqueue_last_hook: u32,
    pub root_nfqueue_last_uid_known: u32,
    pub root_nfqueue_last_uid: u32,
    pub root_nfqueue_last_queue_id: u32,
    pub root_nfqueue_last_packet_id: u32,
    pub product_graph_handoff_credits: u32,
    pub product_graph_vpp_worker0_thread_index: u32,
    pub policy_gate_subject_uid: u32,
    pub policy_gate_network_context: u32,
    pub policy_gate_blocked: u32,
    pub policy_gate_reason_id: u32,
    pub policy_last_drop_uid: u32,
    pub policy_last_drop_network_context: u32,
    pub policy_last_drop_reason_id: u32,
    pub policy_last_drop_verdict: u32,
    pub policy_last_drop_winner: u32,
    pub policy_last_drop_uid_known: u32,
    pub policy_last_drop_device_direction: u32,
    pub policy_l4_subject_uid: u32,
    pub policy_l4_network_context: u32,
    pub policy_l4_ip_family: u32,
    pub policy_l4_ip_protocol: u32,
    pub policy_l4_direction: u32,
    pub policy_l4_action: u32,
    pub policy_l4_priority: u32,
    pub policy_l4_order: u32,
    pub policy_l4_reason_id: u32,
    pub policy_l4_last_match_uid: u32,
    pub policy_l4_last_match_network_context: u32,
    pub policy_l4_last_match_reason_id: u32,
    pub policy_l4_last_match_verdict: u32,
    pub policy_l4_last_match_winner: u32,
    pub policy_l4_last_match_uid_known: u32,
    pub policy_l4_last_match_device_direction: u32,
    pub policy_l4_last_match_action: u32,
    pub policy_l4_last_evaluation_result: u32,
    pub policy_l4_last_evaluation_verdict: u32,
    pub policy_l4_last_evaluation_device_direction: u32,
    pub policy_l4_view_active: u32,
    pub policy_l4_view_rule_count: u32,
    pub policy_l4_view_max_probes: u32,
    pub policy_l4_view_last_match_winner_rank: u32,
    pub policy_l4_view_last_match_probes: u32,
    pub policy_l4_view_last_match_candidate_count: u32,
    pub policy_l4_view_last_no_match_reason: u32,
    pub reserved_tail: u32,
}

pub const ABI_VERSION: u32 = 8;

#[repr(C)]
pub struct ProductNetworkDns {
    pub family: u32,
    pub address: [u8; 16],
}

#[repr(C)]
pub struct ProductNetworkSnapshot {
    pub revision: u64,
    pub event_elapsed_ns: u64,
    pub count: u32,
    pub reserved: u32,
    pub entries: [[u32; 2]; 32],
    pub dns_count: u32,
    pub dns_ifindex: u32,
    pub dns: [ProductNetworkDns; 4],
}
const _: () = assert!(std::mem::size_of::<ProductNetworkSnapshot>() == 368);

pub const API_VERSION: u32 = 1;

impl ProductStatus {
    pub fn zeroed() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

impl ProductDiagnostics {
    pub fn zeroed() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SniStatus {
    pub generation: u64,
    pub incarnation: u64,
    pub protocols: u64,
    pub worker: u32,
    pub slot: u32,
    pub result: u32,
    pub stop: u32,
    pub attempts: u32,
    pub bytes: u32,
    pub work: u32,
    pub cache_bytes: u32,
    pub name_length: u32,
    pub protocols_available: u32,
    pub name: [u8; 254],
}
impl Default for SniStatus {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
pub struct ProductSession {
    _private: [u8; 0],
}

unsafe extern "C" {
    pub fn sakamoto_product_session_flow_query(
        session: *mut ProductSession,
        generation: u64,
        cursor: u32,
        out: *mut sakamoto_product_observation::LiveFlowPage,
    ) -> c_uint;
    pub fn sakamoto_product_session_observation_query(
        session: *mut ProductSession,
        generation: u64,
        out: *mut sakamoto_product_observation::ObservationHealth,
    ) -> c_uint;
    pub fn sakamoto_product_session_sni_query(
        session: *mut ProductSession,
        generation: u64,
        worker: u32,
        slot: u32,
        incarnation: u64,
        out: *mut crate::SniStatus,
    ) -> c_uint;
    pub fn sakamoto_product_session_skimg2_publish(
        session: *mut ProductSession,
        expected_generation: u64,
        path: *const std::os::raw::c_char,
        max_bytes: u64,
        out_result: *mut crate::Skimg2PublishResult,
    ) -> c_uint;
    pub fn sakamoto_product_session_skimg2_clear(
        session: *mut ProductSession,
        expected_generation: u64,
        out_epoch: *mut u64,
    ) -> c_uint;
    pub fn sakamoto_product_session_dns_config(
        session: *mut ProductSession,
        expected_generation: u64,
        request: *const crate::DnsConfigRequest,
        out_status: *mut crate::DnsConfigStatus,
    ) -> c_uint;
    pub fn sakamoto_product_dns_config_valid(config: *const crate::DnsConfig) -> c_uint;
    pub fn sakamoto_product_session_stop_root(
        session: *mut ProductSession,
        expected_generation: u64,
        out_stopped: *mut u32,
    ) -> c_uint;
    pub fn sakamoto_product_session_ct_fastpath_config(
        session: *mut ProductSession,
        expected_generation: u64,
        enable: u8,
        flush_slot_mask: u32,
        out_active_enabled: *mut u8,
        out_flushed_entries: *mut u32,
    ) -> c_uint;
    pub fn sakamoto_product_session_fail_closed_config(
        session: *mut ProductSession,
        expected_generation: u64,
        enable: u8,
        out_active_enabled: *mut u8,
    ) -> c_uint;
    pub fn sakamoto_product_session_publish_subject_map(
        session: *mut ProductSession,
        expected_generation: u64,
        revision: u64,
        platform: u8,
        entries: *const crate::SubjectMapEntry,
        count: u32,
        out_active_revision: *mut u64,
        out_entry_count: *mut u32,
    ) -> c_uint;
    pub fn sakamoto_product_session_publish_network(
        session: *mut ProductSession,
        expected_generation: u64,
        snapshot: *const ProductNetworkSnapshot,
    ) -> c_uint;
    pub fn sakamoto_product_abi_version() -> c_uint;
    pub fn sakamoto_product_api_version() -> c_uint;
    pub fn sakamoto_product_session_connect(
        api_socket: ProductBytes,
        expected_generation: u64,
        out_session: *mut *mut ProductSession,
        out_status: *mut ProductStatus,
    ) -> c_uint;
    pub fn sakamoto_product_session_query(
        session: *mut ProductSession,
        expected_generation: u64,
        out_status: *mut ProductStatus,
    ) -> c_uint;
    pub fn sakamoto_product_session_query_diagnostics(
        session: *mut ProductSession,
        expected_generation: u64,
        out_diagnostics: *mut ProductDiagnostics,
    ) -> c_uint;
    pub fn sakamoto_product_session_disconnect(session: *mut ProductSession) -> c_uint;
    pub fn sakamoto_product_session_destroy(session: *mut ProductSession) -> c_uint;
}

pub fn dns_config_valid(config: &DnsConfig) -> bool {
    unsafe { sakamoto_product_dns_config_valid(config) != 0 }
}

pub fn abi_version() -> u32 {
    unsafe { sakamoto_product_abi_version() }
}

pub fn api_version() -> u32 {
    unsafe { sakamoto_product_api_version() }
}
