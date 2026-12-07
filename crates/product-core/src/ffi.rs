//! Non-unwinding C facade and native session bindings.

use crate::{
    Diagnostics, ErrorCode, ProductBytes, ProductCore, ProductDiagnostics, ProductError,
    ProductNetworkSnapshot, ProductStatus, Status,
};
use std::os::raw::c_uint;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

#[repr(C)]
pub(super) struct ProductSession {
    _private: [u8; 0],
}

unsafe extern "C" {
    pub(super) fn sakamoto_product_session_flow_query(
        session: *mut ProductSession,
        generation: u64,
        cursor: u32,
        out: *mut crate::observation::LiveFlowPage,
    ) -> c_uint;
    pub(super) fn sakamoto_product_session_observation_query(
        session: *mut ProductSession,
        generation: u64,
        out: *mut crate::observation::ObservationHealth,
    ) -> c_uint;
    pub(super) fn sakamoto_product_session_sni_query(
        session: *mut ProductSession,
        generation: u64,
        worker: u32,
        slot: u32,
        incarnation: u64,
        out: *mut crate::SniStatus,
    ) -> c_uint;
    pub(super) fn sakamoto_product_session_rule_config(
        session: *mut ProductSession,
        expected_generation: u64,
        request: *const crate::RuleConfigRequest,
        out_status: *mut crate::RuleConfigStatus,
    ) -> c_uint;
    pub(super) fn sakamoto_product_session_stop_root(
        session: *mut ProductSession,
        expected_generation: u64,
        out_stopped: *mut u32,
    ) -> c_uint;
    pub(super) fn sakamoto_product_session_publish_network(
        session: *mut ProductSession,
        expected_generation: u64,
        snapshot: *const ProductNetworkSnapshot,
    ) -> c_uint;
    pub(super) fn sakamoto_product_abi_version() -> c_uint;
    pub(super) fn sakamoto_product_api_version() -> c_uint;
    pub(super) fn sakamoto_product_session_connect(
        api_socket: ProductBytes,
        expected_generation: u64,
        out_session: *mut *mut ProductSession,
        out_status: *mut ProductStatus,
    ) -> c_uint;
    pub(super) fn sakamoto_product_session_query(
        session: *mut ProductSession,
        expected_generation: u64,
        out_status: *mut ProductStatus,
    ) -> c_uint;
    pub(super) fn sakamoto_product_session_query_diagnostics(
        session: *mut ProductSession,
        expected_generation: u64,
        out_diagnostics: *mut ProductDiagnostics,
    ) -> c_uint;
    pub(super) fn sakamoto_product_session_disconnect(session: *mut ProductSession) -> c_uint;
    pub(super) fn sakamoto_product_session_destroy(session: *mut ProductSession) -> c_uint;
}

#[no_mangle]
pub unsafe extern "C" fn sakamoto_product_core_observation_start(
    handle: *mut ProductCoreHandle,
    generation: u64,
) -> c_uint {
    if handle.is_null() || generation == 0 {
        return ErrorCode::InvalidArgument.raw();
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let mut core = match unsafe { (*handle).lock_for_generation(generation) } {
            Ok(core) => core,
            Err(code) => return code.raw(),
        };
        match core.start_observation() {
            Ok(()) => 0,
            Err(_) => ErrorCode::ApiUnavailable.raw(),
        }
    })) {
        Ok(code) => code,
        Err(_) => ErrorCode::InternalError.raw(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn sakamoto_product_core_observation_start_at(
    handle: *mut ProductCoreHandle,
    generation: u64,
    store_path: ProductBytes,
) -> c_uint {
    unsafe { sakamoto_product_core_observation_start_at_boot(handle, generation, store_path, -1) }
}

#[no_mangle]
pub unsafe extern "C" fn sakamoto_product_core_observation_start_at_boot(
    handle: *mut ProductCoreHandle,
    generation: u64,
    store_path: ProductBytes,
    boot_count: i64,
) -> c_uint {
    if handle.is_null() || generation == 0 || !(-1..=i32::MAX as i64).contains(&boot_count) {
        return ErrorCode::InvalidArgument.raw();
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let path = match socket_path(store_path) {
            Ok(path) => path,
            Err(_) => return ErrorCode::InvalidArgument.raw(),
        };
        let mut core = match unsafe { (*handle).lock_for_generation(generation) } {
            Ok(core) => core,
            Err(code) => return code.raw(),
        };
        match core.start_observation_at_with_boot_count(
            std::path::Path::new(&path),
            (boot_count >= 0).then_some(boot_count as u32),
        ) {
            Ok(()) => 0,
            Err(_) => ErrorCode::ApiUnavailable.raw(),
        }
    })) {
        Ok(code) => code,
        Err(_) => ErrorCode::InternalError.raw(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn sakamoto_product_core_observation_query(
    handle: *mut ProductCoreHandle,
    generation: u64,
    operation: u32,
    reply: *mut u8,
    reply_capacity: u32,
    out_length: *mut u32,
) -> c_uint {
    if handle.is_null()
        || generation == 0
        || operation > 2
        || reply.is_null()
        || out_length.is_null()
        || reply_capacity == 0
    {
        return ErrorCode::InvalidArgument.raw();
    }
    unsafe {
        *out_length = 0;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let mut core = match unsafe { (*handle).lock_for_generation(generation) } {
            Ok(core) => core,
            Err(code) => return code.raw(),
        };
        if operation != 0 && core.pause_observation(operation == 1).is_err() {
            return ErrorCode::ApiUnavailable.raw();
        }
        let response = core.observation_json();
        if response.len() > reply_capacity as usize {
            return ErrorCode::AllocationFailed.raw();
        }
        unsafe {
            std::ptr::copy_nonoverlapping(response.as_ptr(), reply, response.len());
            *out_length = response.len() as u32;
        }
        0
    })) {
        Ok(code) => code,
        Err(_) => ErrorCode::InternalError.raw(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn sakamoto_product_core_observation_saved_query(
    store_path: ProductBytes,
    reply: *mut u8,
    reply_capacity: u32,
    out_length: *mut u32,
) -> c_uint {
    if reply.is_null() || out_length.is_null() || reply_capacity == 0 {
        return ErrorCode::InvalidArgument.raw();
    }
    unsafe { *out_length = 0; }
    match catch_unwind(AssertUnwindSafe(|| {
        let path = match socket_path(store_path) {
            Ok(path) => path,
            Err(_) => return ErrorCode::InvalidArgument.raw(),
        };
        let response = crate::observation::saved_observation_page_json(Path::new(&path));
        if response.len() > reply_capacity as usize {
            return ErrorCode::AllocationFailed.raw();
        }
        unsafe {
            std::ptr::copy_nonoverlapping(response.as_ptr(), reply, response.len());
            *out_length = response.len() as u32;
        }
        0
    })) {
        Ok(code) => code,
        Err(_) => ErrorCode::InternalError.raw(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn sakamoto_product_core_observation_page_query(
    handle: *mut ProductCoreHandle,
    generation: u64,
    operation: u32,
    cursor: u32,
    reply: *mut u8,
    reply_capacity: u32,
    out_length: *mut u32,
) -> c_uint {
    if handle.is_null() || generation == 0 || operation > 2 || reply.is_null()
        || out_length.is_null() || reply_capacity == 0 {
        return ErrorCode::InvalidArgument.raw();
    }
    unsafe { *out_length = 0; }
    match catch_unwind(AssertUnwindSafe(|| {
        let mut core = match unsafe { (*handle).lock_for_generation(generation) } {
            Ok(core) => core,
            Err(code) => return code.raw(),
        };
        if operation != 0 && core.pause_observation(operation == 1).is_err() {
            return ErrorCode::ApiUnavailable.raw();
        }
        let response = core.observation_page_json(cursor);
        if response.len() > reply_capacity as usize {
            return ErrorCode::AllocationFailed.raw();
        }
        unsafe {
            std::ptr::copy_nonoverlapping(response.as_ptr(), reply, response.len());
            *out_length = response.len() as u32;
        }
        0
    })) {
        Ok(code) => code,
        Err(_) => ErrorCode::InternalError.raw(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn sakamoto_product_core_rule_import(
    handle: *mut ProductCoreHandle,
    generation: u64,
    operation: u32,
    expected_revision: u64,
    input: ProductBytes,
    reply: *mut u8,
    reply_capacity: u32,
    out_length: *mut u32,
) -> c_uint {
    if handle.is_null()
        || generation == 0
        || operation > 1
        || reply.is_null()
        || out_length.is_null()
        || reply_capacity < crate::rule_import::MAX_IMPORT_REPLY_BYTES as u32
        || (input.length != 0 && input.data.is_null())
        || (operation == 0 && input.length != 0)
    {
        return ErrorCode::InvalidArgument.raw();
    }
    unsafe {
        *out_length = 0;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let mut core = match unsafe { (*handle).lock_for_generation(generation) } {
            Ok(core) => core,
            Err(code) => return code.raw(),
        };
        let bytes = if input.length == 0 {
            &[][..]
        } else if input.length as usize > crate::rule_import::MAX_IMPORT_BYTES {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(input.data, input.length as usize) }
        };
        let response = if input.length as usize > crate::rule_import::MAX_IMPORT_BYTES {
            serde_json::json!({"stage":"prepare","error":"input exceeds 1 MiB"}).to_string()
        } else {
            match std::str::from_utf8(bytes) {
                Ok(text) => core.rule_import_json(
                    if operation == 1 { Some(text) } else { None },
                    expected_revision,
                ),
                Err(_) => {
                    serde_json::json!({"stage":"prepare","error":"input is not UTF-8"}).to_string()
                }
            }
        };
        if response.len() > reply_capacity as usize {
            return ErrorCode::InternalError.raw();
        }
        unsafe {
            std::ptr::copy_nonoverlapping(response.as_ptr(), reply, response.len());
            *out_length = response.len() as u32;
        }
        0
    })) {
        Ok(code) => code,
        Err(_) => ErrorCode::InternalError.raw(),
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProductPolicyStartupState {
    pub generation: u64,
    pub active_revision: u64,
    pub save_error: u32,
    pub compile_error: u32,
}

#[no_mangle]
pub unsafe extern "C" fn sakamoto_product_core_policy_startup_state(
    handle: *mut ProductCoreHandle,
    generation: u64,
    out_state: *mut ProductPolicyStartupState,
) -> c_uint {
    if out_state.is_null() {
        return ErrorCode::InvalidArgument.raw();
    }
    unsafe {
        *out_state = ProductPolicyStartupState::default();
    }
    if handle.is_null() || generation == 0 {
        return ErrorCode::InvalidArgument.raw();
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let mut core = match unsafe { (*handle).lock_for_generation(generation) } {
            Ok(core) => core,
            Err(code) => return code.raw(),
        };
        match core.query_rule_config() {
            Ok(status) => {
                unsafe {
                    *out_state = ProductPolicyStartupState {
                        generation: status.generation,
                        active_revision: status.active_revision,
                        save_error: status.save_error,
                        compile_error: status.compile_error,
                    };
                }
                0
            }
            Err(ProductError::Native { code, .. }) => code.raw(),
            Err(_) => ErrorCode::InternalError.raw(),
        }
    })) {
        Ok(code) => code,
        Err(_) => ErrorCode::InternalError.raw(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn sakamoto_product_core_rule_config(
    handle: *mut ProductCoreHandle,
    generation: u64,
    request: *const crate::RuleConfigRequest,
    out_status: *mut crate::RuleConfigStatus,
) -> c_uint {
    if handle.is_null() || request.is_null() || out_status.is_null() || generation == 0 {
        return ErrorCode::InvalidArgument.raw();
    }
    unsafe {
        out_status.write_bytes(0, 1);
        (*out_status).error_index = u32::MAX;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let mut core = match unsafe { (*handle).lock_for_generation(generation) } {
            Ok(core) => core,
            Err(code) => return code.raw(),
        };
        match core.rule_config_boxed(unsafe { &*request }) {
            Ok(status) => {
                unsafe { out_status.copy_from_nonoverlapping(&*status, 1) };
                0
            }
            Err(ProductError::Native { code, .. }) => code.raw(),
            Err(_) => ErrorCode::InternalError.raw(),
        }
    })) {
        Ok(code) => code,
        Err(_) => ErrorCode::InternalError.raw(),
    }
}

/// Publish control-plane platform facts on the existing serialized session.
#[no_mangle]
pub unsafe extern "C" fn sakamoto_product_core_publish_network(
    handle: *mut ProductCoreHandle,
    generation: u64,
    snapshot: *const ProductNetworkSnapshot,
) -> c_uint {
    if handle.is_null() || snapshot.is_null() || generation == 0 {
        return ErrorCode::InvalidArgument.raw();
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let core = match unsafe { (*handle).lock_for_generation(generation) } {
            Ok(core) => core,
            Err(code) => return code.raw(),
        };
        match core.session {
            Some(session) => unsafe {
                sakamoto_product_session_publish_network(session.as_ptr(), generation, snapshot)
            },
            None => ErrorCode::StaleHandle.raw(),
        }
    })) {
        Ok(code) => code,
        Err(_) => ErrorCode::InternalError.raw(),
    }
}
/// One supervisor-owned Root stop step; no packet or buffer crosses this FFI.
#[no_mangle]
pub unsafe extern "C" fn sakamoto_product_core_stop_root(
    handle: *mut ProductCoreHandle,
    generation: u64,
    out_stopped: *mut u32,
) -> c_uint {
    if !out_stopped.is_null() {
        unsafe { *out_stopped = 0 };
    }
    if handle.is_null() || out_stopped.is_null() || generation == 0 {
        return ErrorCode::InvalidArgument.raw();
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let core = match unsafe { (*handle).lock_for_generation(generation) } {
            Ok(core) => core,
            Err(code) => return code.raw(),
        };
        match core.session {
            Some(session) => unsafe {
                sakamoto_product_session_stop_root(session.as_ptr(), generation, out_stopped)
            },
            None => ErrorCode::StaleHandle.raw(),
        }
    })) {
        Ok(code) => code,
        Err(_) => ErrorCode::InternalError.raw(),
    }
}

pub fn abi_version() -> u32 {
    unsafe { sakamoto_product_abi_version() }
}

pub fn api_version() -> u32 {
    unsafe { sakamoto_product_api_version() }
}

/// Opaque owner exposed by the small C facade below.
///
/// The pointer is deliberately the only thing crossing the native boundary;
/// ProductCore and its generated-VAPI session remain Rust-owned behind
/// `Arc<Mutex<ProductCore>>` so the Android control server can share access
/// through its lock-protected active session slot with zero raw-pointer sharing.
#[repr(C)]
pub struct ProductCoreHandle {
    core: Arc<Mutex<ProductCore>>,
    generation: u64,
}

impl ProductCoreHandle {
    fn lock_for_generation(&self, generation: u64) -> Result<MutexGuard<'_, ProductCore>, ErrorCode> {
        if self.generation != generation {
            return Err(ErrorCode::StaleHandle);
        }
        let guard = self.core.lock().map_err(|_| ErrorCode::InternalError)?;
        if guard.generation() != generation {
            return Err(ErrorCode::StaleHandle);
        }
        Ok(guard)
    }
}

pub(super) fn copy_status_text(destination: &mut [u8], value: &str) {
    let bytes = value.as_bytes();
    let count = bytes.len().min(destination.len().saturating_sub(1));
    if count != 0 {
        destination[..count].copy_from_slice(&bytes[..count]);
    }
    if !destination.is_empty() {
        destination[count] = 0;
    }
}

fn status_to_ffi(status: &Status) -> ProductStatus {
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

fn diagnostics_to_ffi(diagnostics: &Diagnostics) -> ProductDiagnostics {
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

fn error_diagnostics(error: &ProductError, generation: u64) -> ProductDiagnostics {
    let status = error_status(error, generation);
    let mut diag = Diagnostics::empty(status.generation);
    diag.abi_version = status.abi_version;
    diag.api_version = status.api_version;
    diag.code = ErrorCode::from_raw(status.status_code);
    diag.error_detail = crate::bounded_string(&status.error_detail);
    diagnostics_to_ffi(&diag)
}

fn invalid_diagnostics(generation: u64, detail: &str) -> ProductDiagnostics {
    let mut diag = Diagnostics::empty(generation);
    diag.code = ErrorCode::InvalidArgument;
    diag.error_detail = detail.to_owned();
    diagnostics_to_ffi(&diag)
}

fn panic_diagnostics(generation: u64) -> ProductDiagnostics {
    let mut diag = Diagnostics::empty(generation);
    diag.code = ErrorCode::InternalError;
    diag.error_detail = "Product Core facade panicked".to_owned();
    diagnostics_to_ffi(&diag)
}

fn error_status(error: &ProductError, generation: u64) -> ProductStatus {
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

fn invalid_status(generation: u64, detail: &str) -> ProductStatus {
    let mut status = Status::empty(generation);
    status.code = ErrorCode::InvalidArgument;
    status.error_detail = detail.to_owned();
    status_to_ffi(&status)
}

fn panic_status(generation: u64) -> ProductStatus {
    let mut status = Status::empty(generation);
    status.code = ErrorCode::InternalError;
    status.error_detail = "Product Core facade panicked".to_owned();
    status_to_ffi(&status)
}

fn socket_path(bytes: ProductBytes) -> Result<String, ProductError> {
    if bytes.data.is_null() || bytes.length == 0 {
        return Err(ProductError::PathContainsNul);
    }
    let bytes = unsafe { std::slice::from_raw_parts(bytes.data, bytes.length as usize) };
    if bytes.contains(&0) {
        return Err(ProductError::PathContainsNul);
    }
    let value = std::str::from_utf8(bytes).map_err(|_| ProductError::PathContainsNul)?;
    Ok(value.to_owned())
}

/// Connect a Rust-owned ProductCore and return its first status.
///
/// The function catches Rust panics so no unwinding crosses JNI/C. The caller
/// must pass valid writable output pointers and must later destroy a returned
/// handle exactly once.
#[no_mangle]
pub unsafe extern "C" fn sakamoto_product_core_connect(
    api_socket: ProductBytes,
    generation: u64,
    out_handle: *mut *mut ProductCoreHandle,
    out_status: *mut ProductStatus,
) -> c_uint {
    if out_handle.is_null() || out_status.is_null() {
        return ErrorCode::InvalidArgument.raw();
    }
    unsafe {
        *out_handle = std::ptr::null_mut();
        *out_status = invalid_status(generation, "invalid Product Core connect arguments");
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let path = match socket_path(api_socket) {
            Ok(path) => path,
            Err(error) => {
                let status = error_status(&error, generation);
                unsafe { *out_status = status };
                return Err(error);
            }
        };
        match ProductCore::connect(Path::new(&path), generation) {
            Ok((core, status)) => {
                let handle = ProductCoreHandle {
                    generation: core.generation(),
                    core: Arc::new(Mutex::new(core)),
                };
                unsafe {
                    *out_status = status_to_ffi(&status);
                    *out_handle = Box::into_raw(Box::new(handle));
                }
                Ok(())
            }
            Err(error) => {
                unsafe { *out_status = error_status(&error, generation) };
                Err(error)
            }
        }
    }));
    match result {
        Ok(Ok(())) => ErrorCode::Ok.raw(),
        Ok(Err(error)) => error_status(&error, generation).status_code,
        Err(_) => {
            unsafe { *out_status = panic_status(generation) };
            ErrorCode::InternalError.raw()
        }
    }
}

/// Query the same Rust-owned ProductCore session for a generation.
#[no_mangle]
pub unsafe extern "C" fn sakamoto_product_core_query(
    handle: *mut ProductCoreHandle,
    generation: u64,
    out_status: *mut ProductStatus,
) -> c_uint {
    if out_status.is_null() {
        return ErrorCode::InvalidArgument.raw();
    }
    unsafe { *out_status = invalid_status(generation, "invalid Product Core query arguments") };
    if handle.is_null() {
        return ErrorCode::InvalidArgument.raw();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let handle = unsafe { &*handle };
        let mut core = match handle.lock_for_generation(generation) {
            Ok(core) => core,
            Err(code) => {
                let mut status = Status::empty(generation);
                status.code = code;
                status.error_detail = if code == ErrorCode::StaleHandle {
                    "Product Core generation does not match the handle".to_owned()
                } else {
                    "Product Core session lock poisoned".to_owned()
                };
                unsafe { *out_status = status_to_ffi(&status) };
                return Err(code);
            }
        };
        match core.query() {
            Ok(status) => {
                unsafe { *out_status = status_to_ffi(&status) };
                Ok(())
            }
            Err(error) => {
                unsafe { *out_status = error_status(&error, generation) };
                Err(error.code())
            }
        }
    }));
    match result {
        Ok(Ok(())) => ErrorCode::Ok.raw(),
        Ok(Err(code)) => code.raw(),
        Err(_) => {
            unsafe { *out_status = panic_status(generation) };
            ErrorCode::InternalError.raw()
        }
    }
}

/// Query on-demand Packet Diagnostics for a generation (excluded from Android hot path).
#[no_mangle]
pub unsafe extern "C" fn sakamoto_product_core_query_diagnostics(
    handle: *mut ProductCoreHandle,
    generation: u64,
    out_diagnostics: *mut ProductDiagnostics,
) -> c_uint {
    if out_diagnostics.is_null() {
        return ErrorCode::InvalidArgument.raw();
    }
    unsafe {
        *out_diagnostics =
            invalid_diagnostics(generation, "invalid Product Core diagnostics arguments");
    }
    if handle.is_null() {
        return ErrorCode::InvalidArgument.raw();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let handle = unsafe { &*handle };
        let mut core = match handle.lock_for_generation(generation) {
            Ok(core) => core,
            Err(code) => {
                let mut diag = Diagnostics::empty(generation);
                diag.code = code;
                diag.error_detail = if code == ErrorCode::StaleHandle {
                    "Product Core generation does not match the handle".to_owned()
                } else {
                    "Product Core session lock poisoned".to_owned()
                };
                unsafe { *out_diagnostics = diagnostics_to_ffi(&diag) };
                return Err(code);
            }
        };
        match core.query_diagnostics() {
            Ok(diagnostics) => {
                unsafe { *out_diagnostics = diagnostics_to_ffi(&diagnostics) };
                Ok(())
            }
            Err(error) => {
                unsafe { *out_diagnostics = error_diagnostics(&error, generation) };
                Err(error.code())
            }
        }
    }));
    match result {
        Ok(Ok(())) => ErrorCode::Ok.raw(),
        Ok(Err(code)) => code.raw(),
        Err(_) => {
            unsafe { *out_diagnostics = panic_diagnostics(generation) };
            ErrorCode::InternalError.raw()
        }
    }
}

/// Disconnect a ProductCore session while retaining its tombstone handle.
#[no_mangle]
pub unsafe extern "C" fn sakamoto_product_core_disconnect(
    handle: *mut ProductCoreHandle,
) -> c_uint {
    if handle.is_null() {
        return ErrorCode::InvalidArgument.raw();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let handle = unsafe { &*handle };
        let mut core = handle.core.lock().unwrap_or_else(|e| e.into_inner());
        core.disconnect().map_err(|error| error.code())
    }));
    match result {
        Ok(Ok(())) => ErrorCode::Ok.raw(),
        Ok(Err(code)) => code.raw(),
        Err(_) => ErrorCode::InternalError.raw(),
    }
}

/// Destroy a handle after disconnecting it. Drop remains the final safety net.
#[no_mangle]
pub unsafe extern "C" fn sakamoto_product_core_destroy(handle: *mut ProductCoreHandle) -> c_uint {
    if handle.is_null() {
        return ErrorCode::InvalidArgument.raw();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let handle = unsafe { Box::from_raw(handle) };
        let code = {
            let mut core = handle.core.lock().unwrap_or_else(|e| e.into_inner());
            core.disconnect().map_err(|error| error.code())
        };
        drop(handle);
        code
    }));
    match result {
        Ok(Ok(())) => ErrorCode::Ok.raw(),
        Ok(Err(code)) => code.raw(),
        Err(_) => ErrorCode::InternalError.raw(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn sakamoto_product_core_sni_query(
    handle: *mut ProductCoreHandle,
    generation: u64,
    worker: u32,
    slot: u32,
    incarnation: u64,
    out: *mut crate::SniStatus,
) -> c_uint {
    if handle.is_null() || out.is_null() || generation == 0 || incarnation == 0 {
        return ErrorCode::InvalidArgument.raw();
    }
    unsafe {
        *out = crate::SniStatus::default();
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let mut core = match unsafe { (*handle).lock_for_generation(generation) } {
            Ok(core) => core,
            Err(code) => return code.raw(),
        };
        match core.query_sni(worker, slot, incarnation) {
            Ok(status) => {
                unsafe { *out = status };
                0
            }
            Err(ProductError::Native { code, .. }) => code.raw(),
            Err(_) => ErrorCode::InternalError.raw(),
        }
    })) {
        Ok(code) => code,
        Err(_) => ErrorCode::InternalError.raw(),
    }
}

// Control IPC keeps this callback owner for lifecycle/status calls only
// (`status`, `runtime.start`, `runtime.stop`, `runtime.pause`, `runtime.resume`).
// All management requests (`rules.*`, `observations.*`, `health.ping`) execute
// directly on the Rust control-server worker thread via `ActiveSessionSlot`.
type ControlReplySink = unsafe extern "C" fn(*mut std::ffi::c_void, ProductBytes);
type ControlCall = unsafe extern "C" fn(
    *mut std::ffi::c_void, u32, u32, ProductBytes, ControlReplySink, *mut std::ffi::c_void,
);

struct ActiveSession<T> {
    core: Arc<Mutex<T>>,
    generation: u64,
}

struct SlotState<T> {
    active: Option<ActiveSession<T>>,
    in_flight: usize,
    observation_store: PathBuf,
}

struct ActiveSessionSlot<T = ProductCore> {
    state: Mutex<SlotState<T>>,
    drained: Condvar,
}

struct SessionLease<T> {
    slot: Arc<ActiveSessionSlot<T>>,
    session: Option<ActiveSession<T>>,
    observation_store: PathBuf,
}

impl<T> ActiveSessionSlot<T> {
    fn new(observation_store: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(SlotState {
                active: None,
                in_flight: 0,
                observation_store,
            }),
            drained: Condvar::new(),
        })
    }

    fn attach(&self, core: Arc<Mutex<T>>, generation: u64, observation_store: Option<PathBuf>) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // Atomically stop any new callers from entering the prior generation and
        // drain in-flight calls before publishing the new active session.
        state.active = None;
        state = self
            .drained
            .wait_while(state, |s| s.in_flight > 0)
            .unwrap_or_else(|e| e.into_inner());
        if let Some(store) = observation_store {
            state.observation_store = store;
        }
        state.active = Some(ActiveSession { core, generation });
    }

    fn detach(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.active = None;
        let _guard = self
            .drained
            .wait_while(state, |s| s.in_flight > 0)
            .unwrap_or_else(|e| e.into_inner());
    }

    fn acquire(self: &Arc<Self>) -> SessionLease<T> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let observation_store = state.observation_store.clone();
        let session = state.active.as_ref().map(|active| ActiveSession {
            core: Arc::clone(&active.core),
            generation: active.generation,
        });
        if session.is_some() {
            state.in_flight += 1;
        }
        SessionLease {
            slot: Arc::clone(self),
            session,
            observation_store,
        }
    }
}

impl<T> SessionLease<T> {
    fn observation_store(&self) -> &Path {
        &self.observation_store
    }

    fn generation(&self) -> Option<u64> {
        self.session.as_ref().map(|s| s.generation)
    }

    fn core(&self) -> Option<&Arc<Mutex<T>>> {
        self.session.as_ref().map(|s| &s.core)
    }
}

impl<T> Drop for SessionLease<T> {
    fn drop(&mut self) {
        // Drop the Arc<Mutex<T>> clone BEFORE decrementing in_flight and notifying
        // detach waiters, guaranteeing strong_count returns to 1 before detach returns.
        if self.session.take().is_some() {
            let mut state = self.slot.state.lock().unwrap_or_else(|e| e.into_inner());
            state.in_flight -= 1;
            if state.in_flight == 0 {
                self.slot.drained.notify_all();
            }
        }
    }
}

pub struct ProductControlServer {
    server: crate::control_server::ControlServer,
    slot: Arc<ActiveSessionSlot<ProductCore>>,
}

struct ForeignControl {
    owner: *mut std::ffi::c_void,
    call: ControlCall,
    slot: Arc<ActiveSessionSlot<ProductCore>>,
}

// The host guarantees concurrent callback safety. The host owns the context
// until shutdown has joined all socket workers.
unsafe impl Send for ForeignControl {}
unsafe impl Sync for ForeignControl {}

unsafe fn control_bytes<'a>(bytes: ProductBytes) -> Option<&'a [u8]> {
    if bytes.length == 0 {
        return Some(&[]);
    }
    if bytes.data.is_null() || bytes.length as usize > sakamoto_control_ipc::MAX_FRAME_BYTES {
        return None;
    }
    // Callers of the C ABI retain the buffers through the synchronous call.
    Some(unsafe { std::slice::from_raw_parts(bytes.data, bytes.length as usize) })
}

fn control_argument(message: impl Into<String>) -> sakamoto_control_ipc::ControlError {
    sakamoto_control_ipc::ControlError::new("invalid_argument", message)
}

#[derive(serde::Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
enum ControlReplyRef<'a, T: serde::Serialize> {
    Ok { result: &'a T },
    Error { error: &'a sakamoto_control_ipc::ControlError },
}

#[derive(serde::Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
enum StatusControlReply {
    Ok { result: sakamoto_control_ipc::ControlRuntimeStatus },
    Error { error: sakamoto_control_ipc::ControlError },
}

enum DecodedAndroidReply {
    Status(sakamoto_control_ipc::ControlRuntimeStatus),
    Raw(serde_json::Value),
    Error(sakamoto_control_ipc::ControlError),
}

fn clear_android_status_core_fields(status: &mut sakamoto_control_ipc::ControlRuntimeStatus) {
    status.core_ready = false;
    status.adapter_available = false;
    status.protection_running = false;
    status.policy_active_revision = None;
    status.policy_effective_rules = None;
    status.logical_hits = None;
    status.actual_drops = None;
}

fn enrich_android_status_with_slot(
    status: &mut sakamoto_control_ipc::ControlRuntimeStatus,
    slot: &Arc<ActiveSessionSlot<ProductCore>>,
) {
    use crate::control_server::update_core_status;
    use sakamoto_control_ipc::RuntimeState;
    if status.state != RuntimeState::Running || status.generation == 0 {
        return;
    }
    let lease = slot.acquire();
    if lease.generation() != Some(status.generation) {
        return;
    }
    let Some(core) = lease.core() else {
        return;
    };
    let mut guard = match core.lock() {
        Ok(guard) => guard,
        Err(_) => {
            clear_android_status_core_fields(status);
            status.error_code = Some("internal_error".into());
            status.error_message = Some("Product Core session lock poisoned".into());
            return;
        }
    };
    match guard.query() {
        Ok(live) => update_core_status(status, &live),
        Err(_) => {
            clear_android_status_core_fields(status);
            status.error_code = Some("product_core_query_failed".into());
            status.error_message = Some("Product Core health query failed".into());
        }
    }
    drop(guard);
    drop(lease);
}

impl ForeignControl {
    fn dispatch(
        &self,
        request: sakamoto_control_ipc::ControlRequest,
    ) -> crate::control_server::ControlResult {
        use crate::control_server::dispatch_management;
        use sakamoto_control_ipc::{ControlError, ControlRequest, ControlResponse, RuntimeProfile};
        let (action, profile) = match &request {
            ControlRequest::Status => (1u32, 0u32),
            ControlRequest::Start(params) => {
                let profile = match params.profile {
                    None => 0,
                    Some(RuntimeProfile::Root) => 1,
                    Some(RuntimeProfile::Vpn) => 2,
                    Some(RuntimeProfile::LinuxHost) => {
                        return Err(ControlError::new(
                            "unsupported",
                            "Android supports only root and vpn",
                        ));
                    }
                };
                (2u32, profile)
            }
            ControlRequest::Stop => (3u32, 0u32),
            ControlRequest::Pause => (4u32, 0u32),
            ControlRequest::Resume => (5u32, 0u32),
            // All management methods execute directly on the Rust control-server
            // worker thread via the lock-protected active session slot (never crossing
            // into Java or the Android lifecycle queue).
            _ => {
                let lease = self.slot.acquire();
                let store = lease.observation_store().to_path_buf();
                return match lease.core() {
                    Some(core) => {
                        let mut guard = core.lock().map_err(|_| {
                            ControlError::new("internal_error", "Product Core session lock poisoned")
                        })?;
                        dispatch_management(request, Some(&mut guard), &store)
                    }
                    None => dispatch_management(request, None, &store),
                };
            }
        };

        if matches!(action, 1 | 2 | 5) {
            unsafe extern "C" fn receive_status(out: *mut std::ffi::c_void, bytes: ProductBytes) {
                let _ = catch_unwind(AssertUnwindSafe(|| {
                    let out = unsafe { &mut *out.cast::<Option<DecodedAndroidReply>>() };
                    *out = unsafe { control_bytes(bytes) }.and_then(|bytes| {
                        if let Ok(typed) = serde_json::from_slice::<StatusControlReply>(bytes) {
                            Some(match typed {
                                StatusControlReply::Ok { result } => {
                                    DecodedAndroidReply::Status(result)
                                }
                                StatusControlReply::Error { error } => {
                                    DecodedAndroidReply::Error(error)
                                }
                            })
                        } else {
                            serde_json::from_slice::<ControlResponse>(bytes).ok().map(
                                |response| match response {
                                    ControlResponse::Ok { result } => {
                                        DecodedAndroidReply::Raw(result)
                                    }
                                    ControlResponse::Error { error } => {
                                        DecodedAndroidReply::Error(error)
                                    }
                                },
                            )
                        }
                    });
                }));
            }
            let mut reply: Option<DecodedAndroidReply> = None;
            unsafe {
                (self.call)(
                    self.owner,
                    action,
                    profile,
                    ProductBytes {
                        data: std::ptr::null(),
                        length: 0,
                    },
                    receive_status,
                    (&mut reply as *mut Option<DecodedAndroidReply>).cast(),
                );
            }
            return match reply {
                Some(DecodedAndroidReply::Status(mut status)) => {
                    enrich_android_status_with_slot(&mut status, &self.slot);
                    crate::control_server::status_value(status)
                }
                Some(DecodedAndroidReply::Raw(result)) => Ok(result),
                Some(DecodedAndroidReply::Error(error)) => Err(error),
                None => Err(ControlError::new(
                    "android_dispatch_failed",
                    "RuntimeService returned no valid control result",
                )),
            };
        }

        unsafe extern "C" fn receive(out: *mut std::ffi::c_void, bytes: ProductBytes) {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                let out = unsafe { &mut *out.cast::<Option<ControlResponse>>() };
                *out = unsafe { control_bytes(bytes) }
                    .and_then(|bytes| serde_json::from_slice(bytes).ok());
            }));
        }
        let mut reply: Option<ControlResponse> = None;
        unsafe {
            (self.call)(
                self.owner,
                action,
                profile,
                ProductBytes {
                    data: std::ptr::null(),
                    length: 0,
                },
                receive,
                (&mut reply as *mut Option<ControlResponse>).cast(),
            );
        }
        match reply {
            Some(ControlResponse::Ok { result }) => Ok(result),
            Some(ControlResponse::Error { error }) => Err(error),
            None => Err(ControlError::new(
                "android_dispatch_failed",
                "RuntimeService returned no valid control result",
            )),
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn sakamoto_product_control_start(
    path: ProductBytes,
    observation_store: ProductBytes,
    owner: *mut std::ffi::c_void,
    call: ControlCall,
) -> *mut ProductControlServer {
    match catch_unwind(AssertUnwindSafe(move || {
        let path = socket_path(path).ok()?;
        let store = socket_path(observation_store).ok()?;
        let slot = ActiveSessionSlot::new(PathBuf::from(store));
        let foreign = ForeignControl {
            owner,
            call,
            slot: Arc::clone(&slot),
        };
        match crate::control_server::ControlServer::bind(
            Path::new(&path),
            "android",
            &[],
            move |request| foreign.dispatch(request),
        ) {
            Ok(server) => Some(Box::into_raw(Box::new(ProductControlServer { server, slot }))),
            Err(error) => {
                eprintln!("control IPC: cannot listen at {path}: {error}");
                None
            }
        }
    })) {
        Ok(Some(server)) => server,
        _ => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn sakamoto_product_control_server_attach_session(
    server: *mut ProductControlServer,
    handle: *mut ProductCoreHandle,
    generation: u64,
    observation_store: ProductBytes,
) -> c_uint {
    if server.is_null() || handle.is_null() || generation == 0 {
        return ErrorCode::InvalidArgument.raw();
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let server = unsafe { &*server };
        let handle = unsafe { &*handle };
        if handle.generation != generation {
            return ErrorCode::StaleHandle.raw();
        }
        let store = if observation_store.length == 0 {
            None
        } else {
            match socket_path(observation_store) {
                Ok(path) => Some(PathBuf::from(path)),
                Err(_) => return ErrorCode::InvalidArgument.raw(),
            }
        };
        server
            .slot
            .attach(Arc::clone(&handle.core), generation, store);
        ErrorCode::Ok.raw()
    })) {
        Ok(code) => code,
        Err(_) => ErrorCode::InternalError.raw(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn sakamoto_product_control_server_detach_session(
    server: *mut ProductControlServer,
) {
    if server.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let server = unsafe { &*server };
        server.slot.detach();
    }));
}

#[no_mangle]
pub unsafe extern "C" fn sakamoto_product_control_shutdown(server: *mut ProductControlServer) {
    if server.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let mut server = unsafe { Box::from_raw(server) };
        server.slot.detach();
        if !server.server.shutdown() {
            eprintln!("control IPC: listener panicked; all callback workers joined");
        }
    }));
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProductControlStatusMeta {
    pub profile: ProductBytes,
    pub state: ProductBytes,
    pub generation: u64,
    pub health: ProductBytes,
    pub protection_running: u8,
    pub reserved: [u8; 7],
    pub error_code: ProductBytes,
    pub error_message: ProductBytes,
}

fn parse_control_utf8(bytes: ProductBytes, field: &str) -> Result<String, sakamoto_control_ipc::ControlError> {
    let slice = unsafe { control_bytes(bytes) }
        .ok_or_else(|| control_argument(format!("invalid {field} bytes")))?;
    std::str::from_utf8(slice)
        .map(str::to_owned)
        .map_err(|_| control_argument(format!("{field} is not UTF-8")))
}

fn parse_control_optional_utf8(
    bytes: ProductBytes,
    field: &str,
) -> Result<Option<String>, sakamoto_control_ipc::ControlError> {
    let text = parse_control_utf8(bytes, field)?;
    Ok((!text.is_empty()).then_some(text))
}

fn project_android_status(
    profile: &str,
    state: &str,
    generation: u64,
    health: String,
    protection_running: bool,
    error_code: Option<String>,
    error_message: Option<String>,
    core_status: Option<&Status>,
) -> Result<sakamoto_control_ipc::ControlRuntimeStatus, sakamoto_control_ipc::ControlError> {
    use sakamoto_control_ipc::{ControlRuntimeStatus, Platform, RuntimeProfile, RuntimeState};
    let profile = match profile {
        "root" => RuntimeProfile::Root,
        "vpn" => RuntimeProfile::Vpn,
        "linux_host" => RuntimeProfile::LinuxHost,
        other => return Err(control_argument(format!("unknown profile: {other}"))),
    };
    let state = match state {
        "stopped" => RuntimeState::Stopped,
        "starting" => RuntimeState::Starting,
        "running" => RuntimeState::Running,
        "stopping" => RuntimeState::Stopping,
        "error" => RuntimeState::Error,
        other => return Err(control_argument(format!("unknown state: {other}"))),
    };
    let mut target = ControlRuntimeStatus {
        platform: Platform::Android,
        state,
        profile,
        generation,
        protection_running,
        core_ready: false,
        adapter_available: false,
        health,
        error_code,
        error_message,
        policy_active_revision: None,
        policy_effective_rules: None,
        logical_hits: None,
        actual_drops: None,
    };
    if let Some(live) = core_status {
        crate::control_server::update_core_status(&mut target, live);
    }
    Ok(target)
}

fn emit_control_reply(
    encoded: std::thread::Result<Result<Vec<u8>, serde_json::Error>>,
    sink: ControlReplySink,
    sink_context: *mut std::ffi::c_void,
) {
    use sakamoto_control_ipc::MAX_FRAME_BYTES;
    let reply: &[u8] = match &encoded {
        Ok(Ok(reply)) if reply.len() <= MAX_FRAME_BYTES => reply,
        Ok(Ok(_)) => br#"{"outcome":"error","error":{"code":"frame_too_large","message":"control reply exceeds the frame limit"}}"#,
        _ => br#"{"outcome":"error","error":{"code":"internal_error","message":"Product Core dispatch failed"}}"#,
    };
    unsafe { sink(sink_context, ProductBytes { data: reply.as_ptr(), length: reply.len() as u32 }) };
}

#[no_mangle]
pub unsafe extern "C" fn sakamoto_product_control_status(
    handle: *mut ProductCoreHandle,
    generation: u64,
    meta: *const ProductControlStatusMeta,
    sink: ControlReplySink,
    sink_context: *mut std::ffi::c_void,
) {
    use sakamoto_control_ipc::ControlError;
    let encoded = catch_unwind(AssertUnwindSafe(|| {
        let project = || -> Result<sakamoto_control_ipc::ControlRuntimeStatus, ControlError> {
            if meta.is_null() {
                return Err(control_argument("missing status metadata"));
            }
            let meta = unsafe { &*meta };
            let profile = parse_control_utf8(meta.profile, "profile")?;
            let state = parse_control_utf8(meta.state, "state")?;
            let health = parse_control_utf8(meta.health, "health")?;
            let error_code = parse_control_optional_utf8(meta.error_code, "error_code")?;
            let error_message = parse_control_optional_utf8(meta.error_message, "error_message")?;
            let core_status = if handle.is_null() {
                None
            } else {
                let mut core = match unsafe { (*handle).lock_for_generation(generation) } {
                    Ok(core) => core,
                    Err(ErrorCode::StaleHandle) => {
                        return Err(ControlError::new(
                            "stale_session",
                            "Product Core generation changed",
                        ));
                    }
                    Err(_) => {
                        return Err(ControlError::new(
                            "internal_error",
                            "Product Core session lock poisoned",
                        ));
                    }
                };
                core.query().ok()
            };
            project_android_status(
                &profile,
                &state,
                meta.generation,
                health,
                meta.protection_running != 0,
                error_code,
                error_message,
                core_status.as_ref(),
            )
        };
        match project() {
            Ok(status) => serde_json::to_vec(&ControlReplyRef::Ok { result: &status }),
            Err(error) => serde_json::to_vec(&ControlReplyRef::<()>::Error { error: &error }),
        }
    }));
    emit_control_reply(encoded, sink, sink_context);
}

#[cfg(test)]
mod control_status_tests {
    use super::*;
    use sakamoto_control_ipc::{ControlResponse, ControlRuntimeStatus, Platform, RuntimeProfile, RuntimeState};

    #[test]
    fn android_status_projection_uses_shared_update_core_status() {
        let mut live = Status::empty(42);
        live.code = ErrorCode::Ok;
        live.core_ready = true;
        live.adapter_available = true;
        live.protection_running = true;
        live.policy_active_revision = 9;
        live.policy_l4_rule_count = 12;
        live.policy_l4_match_records = 345;
        live.policy_drop_records = 67;

        let projected = project_android_status(
            "root",
            "running",
            42,
            "running".into(),
            false,
            None,
            None,
            Some(&live),
        )
        .expect("live android status");
        assert_eq!(projected.platform, Platform::Android);
        assert_eq!(projected.profile, RuntimeProfile::Root);
        assert_eq!(projected.state, RuntimeState::Running);
        assert_eq!(projected.generation, 42);
        assert!(projected.core_ready);
        assert!(projected.adapter_available);
        assert!(projected.protection_running);
        assert_eq!(projected.policy_active_revision, Some(9));
        assert_eq!(projected.policy_effective_rules, Some(12));
        assert_eq!(projected.logical_hits, Some(345));
        assert_eq!(projected.actual_drops, Some(67));

        let offline = project_android_status(
            "vpn",
            "stopped",
            42,
            "paused".into(),
            false,
            Some("runtime_paused".into()),
            Some("paused by user".into()),
            None,
        )
        .expect("offline android status");
        assert_eq!(offline.platform, Platform::Android);
        assert_eq!(offline.profile, RuntimeProfile::Vpn);
        assert_eq!(offline.state, RuntimeState::Stopped);
        assert_eq!(offline.health, "paused");
        assert!(!offline.core_ready);
        assert!(!offline.adapter_available);
        assert!(!offline.protection_running);
        assert_eq!(offline.error_code.as_deref(), Some("runtime_paused"));
        assert_eq!(offline.error_message.as_deref(), Some("paused by user"));
        assert_eq!(offline.policy_active_revision, None);
        assert_eq!(offline.policy_effective_rules, None);
        assert_eq!(offline.logical_hits, None);
        assert_eq!(offline.actual_drops, None);
    }

    #[test]
    fn control_status_ffi_emits_v1_wire_response_for_offline_metadata() {
        unsafe extern "C" fn capture(out: *mut std::ffi::c_void, bytes: ProductBytes) {
            let slot = unsafe { &mut *out.cast::<Vec<u8>>() };
            let slice = unsafe { std::slice::from_raw_parts(bytes.data, bytes.length as usize) };
            slot.extend_from_slice(slice);
        }
        let pb = |s: &str| ProductBytes {
            data: s.as_ptr(),
            length: s.len() as u32,
        };
        let meta = ProductControlStatusMeta {
            profile: pb("vpn"),
            state: pb("stopped"),
            generation: 7,
            health: pb("unknown"),
            protection_running: 0,
            reserved: [0; 7],
            error_code: pb(""),
            error_message: pb(""),
        };
        let mut raw = Vec::new();
        unsafe {
            sakamoto_product_control_status(
                std::ptr::null_mut(),
                0,
                &meta,
                capture,
                (&mut raw as *mut Vec<u8>).cast(),
            );
        }
        let response: ControlResponse =
            serde_json::from_slice(&raw).expect("valid v1 ControlResponse JSON");
        let ControlResponse::Ok { result } = response else {
            panic!("expected ok response, got {response:?}");
        };
        let decoded: ControlRuntimeStatus =
            serde_json::from_value(result).expect("v1 ControlRuntimeStatus wire shape");
        assert_eq!(decoded.platform, Platform::Android);
        assert_eq!(decoded.profile, RuntimeProfile::Vpn);
        assert_eq!(decoded.state, RuntimeState::Stopped);
        assert_eq!(decoded.generation, 7);
        assert_eq!(decoded.error_code, None);
        assert_eq!(decoded.error_message, None);
        assert_eq!(decoded.policy_active_revision, None);
    }

    #[test]
    fn active_session_slot_detach_blocks_new_calls_and_drains_in_flight() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        struct MockSession {
            generation: u64,
            destroyed: Arc<AtomicBool>,
        }

        let slot = ActiveSessionSlot::<MockSession>::new(PathBuf::from("/tmp/unused.json"));
        let destroyed = Arc::new(AtomicBool::new(false));
        let session = Arc::new(Mutex::new(MockSession {
            generation: 11,
            destroyed: Arc::clone(&destroyed),
        }));
        slot.attach(Arc::clone(&session), 11, None);

        let entered = Arc::new(AtomicBool::new(false));
        let release = Arc::new((Mutex::new(false), Condvar::new()));

        let worker = {
            let slot = Arc::clone(&slot);
            let entered = Arc::clone(&entered);
            let release = Arc::clone(&release);
            std::thread::spawn(move || {
                let lease = slot.acquire();
                assert_eq!(lease.generation(), Some(11));
                let core = lease.core().expect("attached session");
                {
                    let guard = core.lock().unwrap();
                    assert_eq!(guard.generation, 11);
                    assert!(!guard.destroyed.load(Ordering::Acquire));
                }
                entered.store(true, Ordering::Release);
                let (lock, cv) = &*release;
                let mut ready = lock.lock().unwrap();
                while !*ready {
                    ready = cv.wait(ready).unwrap();
                }
                // Still safe to access while holding the lease before drop!
                let guard = core.lock().unwrap();
                assert!(!guard.destroyed.load(Ordering::Acquire));
                guard.generation
            })
        };

        while !entered.load(Ordering::Acquire) {
            std::thread::yield_now();
        }

        let detach_done = Arc::new(AtomicBool::new(false));
        let detacher = {
            let slot = Arc::clone(&slot);
            let detach_done = Arc::clone(&detach_done);
            std::thread::spawn(move || {
                slot.detach();
                detach_done.store(true, Ordering::Release);
            })
        };

        // Wait until detach has cleared the active slot so new callers see None.
        let mut saw_detached = false;
        for _ in 0..200 {
            let probe = slot.acquire();
            if probe.core().is_none() {
                saw_detached = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(saw_detached, "detach must atomically clear active session");
        assert!(
            !detach_done.load(Ordering::Acquire),
            "detach must wait for in-flight call to drain"
        );

        {
            let (lock, cv) = &*release;
            *lock.lock().unwrap() = true;
            cv.notify_all();
        }
        assert_eq!(worker.join().unwrap(), 11);
        detacher.join().unwrap();
        assert!(detach_done.load(Ordering::Acquire));
        assert_eq!(
            Arc::strong_count(&session),
            1,
            "every lease Arc clone must be dropped before detach returns"
        );
        destroyed.store(true, Ordering::Release);
        drop(session);
    }

    #[test]
    fn active_session_slot_high_concurrency_attach_detach_reattach_destroy_race() {
        use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

        struct MockSession {
            generation: u64,
            alive: Arc<AtomicBool>,
            calls: u64,
        }

        impl Drop for MockSession {
            fn drop(&mut self) {
                self.alive.store(false, Ordering::Release);
            }
        }

        let slot = ActiveSessionSlot::<MockSession>::new(PathBuf::from("/tmp/obs.json"));
        let stop = Arc::new(AtomicBool::new(false));
        let attached_hits = Arc::new(AtomicUsize::new(0));
        let detached_hits = Arc::new(AtomicUsize::new(0));
        let max_seen_gen = Arc::new(AtomicU64::new(0));

        let mut workers = Vec::new();
        for _ in 0..12 {
            let slot = Arc::clone(&slot);
            let stop = Arc::clone(&stop);
            let attached_hits = Arc::clone(&attached_hits);
            let detached_hits = Arc::clone(&detached_hits);
            let max_seen_gen = Arc::clone(&max_seen_gen);
            workers.push(std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let lease = slot.acquire();
                    if let (Some(gen), Some(core)) = (lease.generation(), lease.core()) {
                        let mut guard = core.lock().unwrap();
                        // Never see a destroyed session or mismatched generation.
                        assert!(guard.alive.load(Ordering::Acquire));
                        assert_eq!(guard.generation, gen);
                        guard.calls += 1;
                        attached_hits.fetch_add(1, Ordering::Relaxed);
                        max_seen_gen.fetch_max(gen, Ordering::Relaxed);
                    } else {
                        detached_hits.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }));
        }

        for gen in 1..=200u64 {
            let alive = Arc::new(AtomicBool::new(true));
            let session = Arc::new(Mutex::new(MockSession {
                generation: gen,
                alive: Arc::clone(&alive),
                calls: 0,
            }));
            slot.attach(
                Arc::clone(&session),
                gen,
                Some(PathBuf::from(format!("/tmp/obs-{gen}.json"))),
            );
            std::thread::yield_now();
            if gen % 3 == 0 {
                // Also exercise direct reattach draining the prior generation before detach.
                let next_alive = Arc::new(AtomicBool::new(true));
                let next = Arc::new(Mutex::new(MockSession {
                    generation: gen + 10_000,
                    alive: Arc::clone(&next_alive),
                    calls: 0,
                }));
                slot.attach(Arc::clone(&next), gen + 10_000, None);
                assert_eq!(Arc::strong_count(&session), 1);
                drop(session);
                assert!(!alive.load(Ordering::Acquire));
                slot.detach();
                assert_eq!(Arc::strong_count(&next), 1);
                drop(next);
                assert!(!next_alive.load(Ordering::Acquire));
            } else {
                slot.detach();
                assert_eq!(Arc::strong_count(&session), 1);
                drop(session);
                assert!(!alive.load(Ordering::Acquire));
            }
        }

        stop.store(true, Ordering::Release);
        for worker in workers {
            worker.join().unwrap();
        }
        assert!(attached_hits.load(Ordering::Relaxed) > 0);
        assert!(detached_hits.load(Ordering::Relaxed) > 0);
        assert!(max_seen_gen.load(Ordering::Relaxed) > 0);
    }

    #[test]
    fn android_control_server_dispatches_management_directly_in_rust_when_detached() {
        use sakamoto_control_ipc::{ActivityPageParams, ClientError, ControlClient};
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = std::env::temp_dir().join(format!("s374-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock = dir.join("control.sock");
        let store = dir.join("overall.json");
        {
            use crate::observation::{Attribution, FlowRecord};
            use crate::observation_store::ObservationStore;
            use std::time::{SystemTime, UNIX_EPOCH};
            let at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_micros() as u64;
            let mut db = ObservationStore::open(&store).expect("open sqlite store");
            db.consume(
                &[FlowRecord {
                    generation: 5,
                    slot: 1,
                    incarnation: 1,
                    sequence: 1,
                    activity_utc_us: at,
                    first_seen: 1,
                    last_seen: 1,
                    packets: [2, 0],
                    bytes: [128, 0],
                    ended: true,
                    attribution: [
                        Attribution {
                            valid: true,
                            segment: 1,
                            activity_utc_us: at,
                            policy_generation: 5,
                            policy_revision: 1,
                            policy_hash: 9,
                            uid: 10123,
                            winner: 65537,
                            name: "s374-offline".into(),
                            declared_action: 1,
                            actual_action: 1,
                            ..Default::default()
                        },
                        Attribution::default(),
                    ],
                    ..Default::default()
                }],
                at,
            )
            .expect("consume flow");
            db.flush().expect("flush sqlite");
        }
        let calls = Box::into_raw(Box::new(AtomicUsize::new(0)));

        unsafe extern "C" fn lifecycle_cb(
            owner: *mut std::ffi::c_void,
            action: u32,
            _profile: u32,
            _request: ProductBytes,
            sink: ControlReplySink,
            sink_ctx: *mut std::ffi::c_void,
        ) {
            let counter = unsafe { &*owner.cast::<AtomicUsize>() };
            counter.fetch_add(1, Ordering::SeqCst);
            let pb = |s: &str| ProductBytes {
                data: s.as_ptr(),
                length: s.len() as u32,
            };
            assert_eq!(action, 1, "only status/lifecycle should invoke Java callback");
            let meta = ProductControlStatusMeta {
                profile: pb("root"),
                state: pb("stopped"),
                generation: 0,
                health: pb("stopped"),
                protection_running: 0,
                reserved: [0; 7],
                error_code: pb(""),
                error_message: pb(""),
            };
            unsafe {
                sakamoto_product_control_status(
                    std::ptr::null_mut(),
                    0,
                    &meta,
                    sink,
                    sink_ctx,
                );
            }
        }

        let sock_str = sock.to_str().unwrap();
        let store_str = store.to_str().unwrap();
        let server = unsafe {
            sakamoto_product_control_start(
                ProductBytes {
                    data: sock_str.as_ptr(),
                    length: sock_str.len() as u32,
                },
                ProductBytes {
                    data: store_str.as_ptr(),
                    length: store_str.len() as u32,
                },
                calls.cast(),
                lifecycle_cb,
            )
        };
        assert!(!server.is_null(), "control server should bind");

        let client = ControlClient::new(&sock);
        // 1. health.ping runs in Rust without calling Java callback.
        let ping = client.ping().expect("ping succeeds detached");
        assert_eq!(ping.backend, "android");
        assert_eq!(unsafe { (*calls).load(Ordering::SeqCst) }, 0);

        // 2. observations.query & observations.activity_page run directly in Rust offline.
        let obs = client.observations(0).expect("offline observations succeeds");
        assert_eq!(obs["capture_state"], "stopped");
        assert_eq!(obs["consumer"]["persistent"]["storage"], "sqlite");
        assert_eq!(obs["consumer"]["persistent"]["packets"], serde_json::json!([2, 0]));
        let page = client
            .activity_page(ActivityPageParams::default())
            .expect("offline activity_page succeeds");
        assert!(page.total >= 1);
        assert!(!page.items.is_empty());
        assert_eq!(unsafe { (*calls).load(Ordering::SeqCst) }, 0);

        // 3. rules.export fails cleanly with management_unavailable directly in Rust (0 Java calls!).
        let err = client.rules_export().unwrap_err();
        assert!(
            matches!(err, ClientError::Remote { ref code, .. } if code == "management_unavailable"),
            "unexpected detached rules.export error: {err:?}"
        );
        assert_eq!(unsafe { (*calls).load(Ordering::SeqCst) }, 0);

        // 4. status crosses into the lifecycle callback exactly once.
        let status = client.status().expect("status succeeds");
        assert_eq!(status.platform, Platform::Android);
        assert_eq!(status.state, RuntimeState::Stopped);
        assert_eq!(unsafe { (*calls).load(Ordering::SeqCst) }, 1);

        unsafe {
            sakamoto_product_control_server_detach_session(server);
            sakamoto_product_control_shutdown(server);
            drop(Box::from_raw(calls));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn enrich_android_status_with_slot_handles_edge_cases_in_place() {
        let base_running = |generation: u64| ControlRuntimeStatus {
            platform: Platform::Android,
            profile: RuntimeProfile::Root,
            state: RuntimeState::Running,
            generation,
            health: "running".into(),
            core_ready: true,
            adapter_available: true,
            protection_running: true,
            policy_active_revision: Some(5),
            policy_effective_rules: Some(8),
            logical_hits: Some(10),
            actual_drops: Some(2),
            error_code: None,
            error_message: None,
        };

        let slot = ActiveSessionSlot::<ProductCore>::new(PathBuf::from("/tmp/unused.json"));

        // 1. Detached slot leaves running status untouched.
        let mut s = base_running(7);
        enrich_android_status_with_slot(&mut s, &slot);
        assert_eq!(s, base_running(7));

        // 2. Non-running state or generation == 0 skips slot lookup.
        let core = Arc::new(Mutex::new(ProductCore::disconnected_for_test(7)));
        slot.attach(Arc::clone(&core), 7, None);

        let mut stopped = base_running(7);
        stopped.state = RuntimeState::Stopped;
        let expected_stopped = stopped.clone();
        enrich_android_status_with_slot(&mut stopped, &slot);
        assert_eq!(stopped, expected_stopped);

        let mut zero_gen = base_running(0);
        let expected_zero = zero_gen.clone();
        enrich_android_status_with_slot(&mut zero_gen, &slot);
        assert_eq!(zero_gen, expected_zero);

        // 3. Cross-generation mismatch leaves status untouched.
        let mut stale = base_running(8);
        enrich_android_status_with_slot(&mut stale, &slot);
        assert_eq!(stale, base_running(8));

        // 4. Matching generation with failing live query clears core fields & sets product_core_query_failed.
        let mut live_err = base_running(7);
        enrich_android_status_with_slot(&mut live_err, &slot);
        assert!(!live_err.core_ready);
        assert!(!live_err.adapter_available);
        assert!(!live_err.protection_running);
        assert_eq!(live_err.policy_active_revision, None);
        assert_eq!(live_err.policy_effective_rules, None);
        assert_eq!(live_err.logical_hits, None);
        assert_eq!(live_err.actual_drops, None);
        assert_eq!(live_err.error_code.as_deref(), Some("product_core_query_failed"));

        // 5. Poisoned session lock clears core fields & sets internal_error.
        let poisoned = Arc::new(Mutex::new(ProductCore::disconnected_for_test(9)));
        let poisoned_clone = Arc::clone(&poisoned);
        let _ = std::thread::spawn(move || {
            let _guard = poisoned_clone.lock().unwrap();
            panic!("poison test mutex");
        })
        .join();
        slot.attach(poisoned, 9, None);

        let mut poisoned_status = base_running(9);
        enrich_android_status_with_slot(&mut poisoned_status, &slot);
        assert!(!poisoned_status.core_ready);
        assert!(!poisoned_status.protection_running);
        assert_eq!(poisoned_status.policy_active_revision, None);
        assert_eq!(poisoned_status.error_code.as_deref(), Some("internal_error"));

        slot.detach();
    }

    #[test]
    fn control_status_ffi_and_foreign_dispatch_preserve_wire_format_and_raw_fallback() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        unsafe extern "C" fn capture(out: *mut std::ffi::c_void, bytes: ProductBytes) {
            let slot = unsafe { &mut *out.cast::<Vec<u8>>() };
            let slice = unsafe { std::slice::from_raw_parts(bytes.data, bytes.length as usize) };
            slot.extend_from_slice(slice);
        }

        // 1. Direct error serialization via ControlReplyRef when meta is null.
        let mut raw = Vec::new();
        unsafe {
            sakamoto_product_control_status(
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
                capture,
                (&mut raw as *mut Vec<u8>).cast(),
            );
        }
        let resp: ControlResponse = serde_json::from_slice(&raw).expect("valid error reply");
        assert!(matches!(resp, ControlResponse::Error { ref error } if error.code == "invalid_argument"));

        // 2. ForeignControl::dispatch handles typed status enrichment AND raw non-status JSON fallback.
        struct MockState {
            calls: AtomicUsize,
            payload: String,
        }

        unsafe extern "C" fn mock_cb(
            owner: *mut std::ffi::c_void,
            _action: u32,
            _profile: u32,
            _request: ProductBytes,
            sink: ControlReplySink,
            sink_ctx: *mut std::ffi::c_void,
        ) {
            let state = unsafe { &*owner.cast::<MockState>() };
            state.calls.fetch_add(1, Ordering::SeqCst);
            let bytes = state.payload.as_bytes();
            unsafe {
                sink(
                    sink_ctx,
                    ProductBytes {
                        data: bytes.as_ptr(),
                        length: bytes.len() as u32,
                    },
                );
            }
        }

        let slot = ActiveSessionSlot::<ProductCore>::new(PathBuf::from("/tmp/unused.json"));
        slot.attach(Arc::new(Mutex::new(ProductCore::disconnected_for_test(12))), 12, None);

        // Typed status reply -> enriched in place (live query fails on disconnected core)
        let running_status = ControlRuntimeStatus {
            platform: Platform::Android,
            profile: RuntimeProfile::Root,
            state: RuntimeState::Running,
            generation: 12,
            health: "running".into(),
            core_ready: true,
            adapter_available: true,
            protection_running: true,
            policy_active_revision: Some(3),
            policy_effective_rules: Some(4),
            logical_hits: Some(5),
            actual_drops: Some(1),
            error_code: None,
            error_message: None,
        };
        let typed_state = Box::new(MockState {
            calls: AtomicUsize::new(0),
            payload: serde_json::to_string(&ControlReplyRef::Ok {
                result: &running_status,
            })
            .unwrap(),
        });
        let foreign = ForeignControl {
            owner: (&*typed_state as *const MockState as *mut MockState).cast(),
            call: mock_cb,
            slot: Arc::clone(&slot),
        };
        let enriched = foreign
            .dispatch(sakamoto_control_ipc::ControlRequest::Status)
            .expect("status dispatch succeeds");
        assert_eq!(typed_state.calls.load(Ordering::SeqCst), 1);
        assert_eq!(enriched["error_code"], "product_core_query_failed");
        assert_eq!(enriched["core_ready"], false);

        // Non-status raw JSON payload on action=1 falls back to Value cleanly
        let raw_state = Box::new(MockState {
            calls: AtomicUsize::new(0),
            payload: r#"{"outcome":"ok","result":{"custom":"passthrough"}}"#.into(),
        });
        let foreign_raw = ForeignControl {
            owner: (&*raw_state as *const MockState as *mut MockState).cast(),
            call: mock_cb,
            slot: Arc::clone(&slot),
        };
        let passthrough = foreign_raw
            .dispatch(sakamoto_control_ipc::ControlRequest::Status)
            .expect("raw fallback succeeds");
        assert_eq!(raw_state.calls.load(Ordering::SeqCst), 1);
        assert_eq!(passthrough, serde_json::json!({"custom": "passthrough"}));

        slot.detach();
    }
}
