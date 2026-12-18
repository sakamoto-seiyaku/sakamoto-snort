use product_core::{
    Diagnostics, ErrorCode, ProductDiagnostics, ProductError, ProductStatus, Status,
};

fn copy_status_text(destination: &mut [u8], value: &str) {
    let bytes = value.as_bytes();
    let count = bytes.len().min(destination.len().saturating_sub(1));
    if count != 0 {
        destination[..count].copy_from_slice(&bytes[..count]);
    }
    if !destination.is_empty() {
        destination[count] = 0;
    }
}

pub(super) fn status_to_ffi(status: &Status) -> ProductStatus {
    let mut value = ProductStatus::zeroed();
    value.abi_version = status.abi_version;
    value.api_version = status.api_version;
    value.status_code = status.code.raw();
    value.generation = status.generation;
    value.core_ready = u32::from(status.core_ready);
    value.adapter_available = u32::from(status.adapter_available);
    value.protection_running = u32::from(status.protection_running);
    value.plugin_loaded = u32::from(status.plugin_loaded);
    value.vapi_handle_live = u32::from(status.vapi_handle_live);
    value.generation_live = u32::from(status.generation_live);
    copy_status_text(&mut value.artifact_id, &status.artifact_id);
    copy_status_text(&mut value.api_identity, &status.api_identity);
    copy_status_text(&mut value.vpp_revision, &status.vpp_revision);
    copy_status_text(&mut value.error_detail, &status.error_detail);
    value.vpn_tun_fd_attached = status.vpn_tun_fd_attached;
    value.product_graph_worker_count = status.product_graph_worker_count;
    value.product_graph_vpp_worker_count = status.product_graph_vpp_worker_count;
    value.product_graph_tun_io_worker_index = status.product_graph_tun_io_worker_index;
    value.product_graph_vpp_main_core = status.product_graph_vpp_main_core;
    value.product_graph_vpp_worker0_core = status.product_graph_vpp_worker0_core;
    value.product_graph_vpp_worker1_thread_index = status.product_graph_vpp_worker1_thread_index;
    value.product_graph_vpp_worker1_core = status.product_graph_vpp_worker1_core;
    value.product_graph_vpp_owner_thread_index = status.product_graph_vpp_owner_thread_index;
    value.product_graph_vpp_owner_core = status.product_graph_vpp_owner_core;
    value.product_graph_enabled = status.product_graph_enabled;
    value.product_graph_accepting = status.product_graph_accepting;
    value.product_graph_worker_layout_ready = status.product_graph_worker_layout_ready;
    value.policy_requested_revision = status.policy_requested_revision;
    value.policy_active_revision = status.policy_active_revision;
    value.policy_generation = status.policy_generation;
    value.policy_snapshot_hash = status.policy_snapshot_hash;
    value.policy_worker0_revision = status.policy_worker0_revision;
    value.policy_worker1_revision = status.policy_worker1_revision;
    value.policy_snapshot_empty = u32::from(status.policy_snapshot_empty);
    value.policy_default_pass = u32::from(status.policy_default_pass);
    value.policy_gate_claim_count = status.policy_gate_claim_count;
    value.policy_l4_rule_count = status.policy_l4_rule_count;
    value.policy_last_apply_status_code = status.policy_last_apply_status_code;
    value.policy_mixed_revision = u32::from(status.policy_mixed_revision);
    value.policy_artifact_match = u32::from(status.policy_artifact_match);
    value.policy_generation_match = u32::from(status.policy_generation_match);
    copy_status_text(
        &mut value.policy_snapshot_identity,
        &status.policy_snapshot_identity,
    );
    value.policy_drop_records = status.policy_drop_records;
    value.policy_l4_match_records = status.policy_l4_match_records;
    value
}

pub(super) fn diagnostics_to_ffi(diagnostics: &Diagnostics) -> ProductDiagnostics {
    let mut value = ProductDiagnostics::zeroed();
    value.abi_version = diagnostics.abi_version;
    value.api_version = diagnostics.api_version;
    value.status_code = diagnostics.code.raw();
    value.generation = diagnostics.generation;
    copy_status_text(&mut value.error_detail, &diagnostics.error_detail);
    value.root_nfqueue_queue_id = diagnostics.root_nfqueue_queue_id;
    value.root_nfqueue_queue_last = diagnostics.root_nfqueue_queue_last;
    value.root_nfqueue_lane_count = diagnostics.root_nfqueue_lane_count;
    value.root_nfqueue_ready_lane_mask = diagnostics.root_nfqueue_ready_lane_mask;
    value.root_nfqueue_generation = diagnostics.root_nfqueue_generation;
    value.root_nfqueue_verdict_attempts = diagnostics.root_nfqueue_verdict_attempts;
    value.root_nfqueue_internal_settlements = diagnostics.root_nfqueue_internal_settlements;
    value.root_nfqueue_buffer_returns = diagnostics.root_nfqueue_buffer_returns;
    value.root_nfqueue_origin_local_completions = diagnostics.root_nfqueue_origin_local_completions;
    value.root_nfqueue_origin_remote_completions =
        diagnostics.root_nfqueue_origin_remote_completions;
    value.root_nfqueue_lane0_verdict_attempts = diagnostics.root_nfqueue_lane0_verdict_attempts;
    value.root_nfqueue_lane1_verdict_attempts = diagnostics.root_nfqueue_lane1_verdict_attempts;
    value.root_nfqueue_input_packets = diagnostics.root_nfqueue_input_packets;
    value.root_nfqueue_output_packets = diagnostics.root_nfqueue_output_packets;
    value.root_nfqueue_ipv4_packets = diagnostics.root_nfqueue_ipv4_packets;
    value.root_nfqueue_ipv6_packets = diagnostics.root_nfqueue_ipv6_packets;
    value.root_nfqueue_tcp_packets = diagnostics.root_nfqueue_tcp_packets;
    value.root_nfqueue_udp_packets = diagnostics.root_nfqueue_udp_packets;
    value.root_nfqueue_uid_known_packets = diagnostics.root_nfqueue_uid_known_packets;
    value.root_nfqueue_uid_unknown_packets = diagnostics.root_nfqueue_uid_unknown_packets;
    value.root_nfqueue_last_ip_family = diagnostics.root_nfqueue_last_ip_family;
    value.root_nfqueue_last_protocol = diagnostics.root_nfqueue_last_protocol;
    value.root_nfqueue_last_hook = diagnostics.root_nfqueue_last_hook;
    value.root_nfqueue_last_uid_known = diagnostics.root_nfqueue_last_uid_known;
    value.root_nfqueue_last_uid = diagnostics.root_nfqueue_last_uid;
    value.root_nfqueue_last_queue_id = diagnostics.root_nfqueue_last_queue_id;
    value.root_nfqueue_last_packet_id = diagnostics.root_nfqueue_last_packet_id;
    value.root_nfqueue_verdict_succeeded = diagnostics.root_nfqueue_verdict_succeeded;
    value.root_nfqueue_verdict_failed_definite = diagnostics.root_nfqueue_verdict_failed_definite;
    value.root_nfqueue_verdict_outcome_unknown = diagnostics.root_nfqueue_verdict_outcome_unknown;
    value.root_nfqueue_ingress_identity_missing = diagnostics.root_nfqueue_ingress_identity_missing;
    value.root_nfqueue_graph_submit_fail_opens = diagnostics.root_nfqueue_graph_submit_fail_opens;
    value.root_nfqueue_non_owner_bypasses = diagnostics.root_nfqueue_non_owner_bypasses;
    value.root_nfqueue_duplicate_completion_drops =
        diagnostics.root_nfqueue_duplicate_completion_drops;
    value.root_nfqueue_stale_completion_drops = diagnostics.root_nfqueue_stale_completion_drops;
    value.vpn_direct_udp4_socket_attached = diagnostics.vpn_direct_udp4_socket_attached;
    value.vpn_direct_udp4_protect_succeeded = diagnostics.vpn_direct_udp4_protect_succeeded;
    value.vpn_direct_udp4_bind_succeeded = diagnostics.vpn_direct_udp4_bind_succeeded;
    value.vpn_tun_ingress_packets = diagnostics.vpn_tun_ingress_packets;
    value.vpn_tun_udp4_tun_origin_packets = diagnostics.vpn_tun_udp4_tun_origin_packets;
    value.vpn_flow_stack_admissions = diagnostics.vpn_flow_stack_admissions;
    value.vpn_direct_udp4_send_succeeded = diagnostics.vpn_direct_udp4_send_succeeded;
    value.vpn_direct_udp4_transport_failed = diagnostics.vpn_direct_udp4_transport_failed;
    value.vpn_flow_stack_return_packets = diagnostics.vpn_flow_stack_return_packets;
    value.vpn_flow_stack_return_provenance_packets =
        diagnostics.vpn_flow_stack_return_provenance_packets;
    value.vpn_tun_write_completions = diagnostics.vpn_tun_write_completions;
    value.vpn_infrastructure_faults = diagnostics.vpn_infrastructure_faults;
    value.vpn_duplicate_or_stale_drops = diagnostics.vpn_duplicate_or_stale_drops;
    value.product_graph_hash_seed = diagnostics.product_graph_hash_seed;
    value.product_graph_handoff_credits = diagnostics.product_graph_handoff_credits;
    value.product_graph_vpp_worker0_thread_index =
        diagnostics.product_graph_vpp_worker0_thread_index;
    value.product_graph_obligation_debt = diagnostics.product_graph_obligation_debt;
    value.product_graph_buffer_debt = diagnostics.product_graph_buffer_debt;
    value.product_graph_handoff_debt = diagnostics.product_graph_handoff_debt;
    value.policy_gate_subject_uid = diagnostics.policy_gate_subject_uid;
    value.policy_gate_network_context = diagnostics.policy_gate_network_context;
    value.policy_gate_blocked = u32::from(diagnostics.policy_gate_blocked);
    value.policy_gate_reason_id = diagnostics.policy_gate_reason_id;
    value.policy_gate_rule_id = diagnostics.policy_gate_rule_id;
    value.policy_last_drop_revision = diagnostics.policy_last_drop_revision;
    value.policy_last_drop_rule_id = diagnostics.policy_last_drop_rule_id;
    value.policy_last_drop_completion_attempts = diagnostics.policy_last_drop_completion_attempts;
    value.policy_last_drop_uid = diagnostics.policy_last_drop_uid;
    value.policy_last_drop_network_context = diagnostics.policy_last_drop_network_context;
    value.policy_last_drop_reason_id = diagnostics.policy_last_drop_reason_id;
    value.policy_last_drop_verdict = diagnostics.policy_last_drop_verdict;
    value.policy_last_drop_winner = diagnostics.policy_last_drop_winner;
    value.policy_last_drop_uid_known = u32::from(diagnostics.policy_last_drop_uid_known);
    value.policy_last_drop_device_direction = diagnostics.policy_last_drop_device_direction;
    value.policy_l4_active_revision = diagnostics.policy_l4_active_revision;
    value.policy_l4_rule_id = diagnostics.policy_l4_rule_id;
    value.policy_l4_no_match_records = diagnostics.policy_l4_no_match_records;
    value.policy_l4_last_match_revision = diagnostics.policy_l4_last_match_revision;
    value.policy_l4_last_match_rule_id = diagnostics.policy_l4_last_match_rule_id;
    value.policy_l4_subject_uid = diagnostics.policy_l4_subject_uid;
    value.policy_l4_network_context = diagnostics.policy_l4_network_context;
    value.policy_l4_ip_family = diagnostics.policy_l4_ip_family;
    value.policy_l4_ip_protocol = diagnostics.policy_l4_ip_protocol;
    value.policy_l4_direction = diagnostics.policy_l4_direction;
    value.policy_l4_action = diagnostics.policy_l4_action;
    value.policy_l4_priority = diagnostics.policy_l4_priority;
    value.policy_l4_order = diagnostics.policy_l4_order;
    value.policy_l4_reason_id = diagnostics.policy_l4_reason_id;
    value.policy_l4_last_match_uid = diagnostics.policy_l4_last_match_uid;
    value.policy_l4_last_match_network_context = diagnostics.policy_l4_last_match_network_context;
    value.policy_l4_last_match_reason_id = diagnostics.policy_l4_last_match_reason_id;
    value.policy_l4_last_match_verdict = diagnostics.policy_l4_last_match_verdict;
    value.policy_l4_last_match_winner = diagnostics.policy_l4_last_match_winner;
    value.policy_l4_last_match_uid_known = diagnostics.policy_l4_last_match_uid_known;
    value.policy_l4_last_match_device_direction = diagnostics.policy_l4_last_match_device_direction;
    value.policy_l4_last_match_action = diagnostics.policy_l4_last_match_action;
    value.policy_l4_last_evaluation_result = diagnostics.policy_l4_last_evaluation_result;
    value.policy_l4_last_evaluation_verdict = diagnostics.policy_l4_last_evaluation_verdict;
    value.policy_l4_last_evaluation_device_direction =
        diagnostics.policy_l4_last_evaluation_device_direction;
    value.policy_l4_view_active = diagnostics.policy_l4_view_active;
    value.policy_l4_view_rule_count = diagnostics.policy_l4_view_rule_count;
    value.policy_l4_view_max_probes = diagnostics.policy_l4_view_max_probes;
    value.policy_l4_view_last_match_winner_rank = diagnostics.policy_l4_view_last_match_winner_rank;
    value.policy_l4_view_last_match_probes = diagnostics.policy_l4_view_last_match_probes;
    value.policy_l4_view_last_match_candidate_count =
        diagnostics.policy_l4_view_last_match_candidate_count;
    value.policy_l4_view_last_no_match_reason = diagnostics.policy_l4_view_last_no_match_reason;
    value.policy_l4_typed_match_policy_key = diagnostics.policy_l4_typed_match_policy_key;
    value.policy_l4_typed_match_probe_key = diagnostics.policy_l4_typed_match_probe_key;
    value.policy_l4_last_evaluation_probe_key = diagnostics.policy_l4_last_evaluation_probe_key;
    value
}

pub(super) fn error_diagnostics(error: &ProductError, generation: u64) -> ProductDiagnostics {
    let status = error_status(error, generation);
    let mut diag = Diagnostics::empty(status.generation);
    diag.abi_version = status.abi_version;
    diag.api_version = status.api_version;
    diag.code = ErrorCode::from_raw(status.status_code);
    diag.error_detail = product_core::bounded_string(&status.error_detail);
    diagnostics_to_ffi(&diag)
}

pub(super) fn invalid_diagnostics(generation: u64, detail: &str) -> ProductDiagnostics {
    let mut diag = Diagnostics::empty(generation);
    diag.code = ErrorCode::InvalidArgument;
    diag.error_detail = detail.to_owned();
    diagnostics_to_ffi(&diag)
}

pub(super) fn panic_diagnostics(generation: u64) -> ProductDiagnostics {
    let mut diag = Diagnostics::empty(generation);
    diag.code = ErrorCode::InternalError;
    diag.error_detail = "Product Core facade panicked".to_owned();
    diagnostics_to_ffi(&diag)
}

pub(super) fn error_status(error: &ProductError, generation: u64) -> ProductStatus {
    match error {
        ProductError::Native { status, .. } => status_to_ffi(status),
        ProductError::AbiVersion { actual, .. } => {
            let mut status = Status::empty(generation);
            status.abi_version = *actual;
            status.code = ErrorCode::ProtocolMismatch;
            status.error_detail = "Product Core ABI version mismatch".to_owned();
            status_to_ffi(&status)
        }
        ProductError::ApiVersion { actual, .. } => {
            let mut status = Status::empty(generation);
            status.api_version = *actual;
            status.code = ErrorCode::ProtocolMismatch;
            status.error_detail = "Product Core API version mismatch".to_owned();
            status_to_ffi(&status)
        }
        ProductError::PathContainsNul => {
            let mut status = Status::empty(generation);
            status.code = ErrorCode::InvalidArgument;
            status.error_detail = "API socket path is invalid".to_owned();
            status_to_ffi(&status)
        }
        ProductError::GenerationActive { generation: active } => {
            let mut status = Status::empty(generation);
            status.code = ErrorCode::StaleHandle;
            status.generation = *active;
            status.error_detail = "another Product Core generation is active".to_owned();
            status_to_ffi(&status)
        }
        ProductError::GenerationRetired {
            generation: retired,
        } => {
            let mut status = Status::empty(generation);
            status.code = ErrorCode::StaleHandle;
            status.generation = *retired;
            status.error_detail = "Product Core generation has been retired".to_owned();
            status_to_ffi(&status)
        }
    }
}

pub(super) fn invalid_status(generation: u64, detail: &str) -> ProductStatus {
    let mut status = Status::empty(generation);
    status.code = ErrorCode::InvalidArgument;
    status.error_detail = detail.to_owned();
    status_to_ffi(&status)
}

pub(super) fn panic_status(generation: u64) -> ProductStatus {
    let mut status = Status::empty(generation);
    status.code = ErrorCode::InternalError;
    status.error_detail = "Product Core facade panicked".to_owned();
    status_to_ffi(&status)
}
