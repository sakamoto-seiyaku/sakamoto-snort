//! Product sessions, observation coordination and control dispatch.
#![deny(unsafe_op_in_unsafe_fn)]

pub mod control;
pub mod dispatcher;
mod error;
mod history;
pub mod observation;
pub mod policy;
mod rule_config;
mod runtime;
mod session;
mod status;
pub mod vapi;

pub use dispatcher::{ControlResult, RequestDispatcher};
pub use error::{ErrorCode, ProductError};
pub use policy::{
    CanonicalCidr, CanonicalDnsConfig, CanonicalDomainList, CanonicalIpList, CanonicalNetworkGate,
    CanonicalPolicyConfig, CanonicalPortRange, CanonicalPredExpr, CanonicalResourceScope,
    CanonicalRule, CanonicalRuleAction, CanonicalRuleSpec, CompileFailure, CompileSummary,
    PolicyAuthority, PolicyAuthorityError, PolicySyncResult,
};
pub use rule_config::{
    DnsConfig, DnsConfigRequest, DnsConfigStatus, DnsEndpoint, DnsException, DnsRoute,
    Skimg2PublishResult,
};
use runtime::observation_service;
pub use sakamoto_control_ipc as ipc;
pub use sakamoto_product_native_sys::{
    ABI_VERSION, API_VERSION, ProductBytes, ProductDiagnostics, ProductNetworkDns,
    ProductNetworkSnapshot, ProductStatus, SniStatus, abi_version, api_version,
};
pub use sakamoto_product_observation::dns_observation;
pub use sakamoto_product_store as observation_store;
pub use session::ProductCore;
pub use status::{Diagnostics, Status, bounded_string};
use status::{validate_diagnostics_identity, validate_status_identity};

const _: () = assert!(cfg!(product_vapi) == sakamoto_product_native_sys::VAPI_ENABLED);

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, size_of};

    #[test]
    fn abi_layout_is_explicit_and_stable() {
        assert_eq!(size_of::<ProductBytes>(), 16);
        assert_eq!(align_of::<ProductBytes>(), 8);
        assert_eq!(size_of::<ProductStatus>(), 1160);
        assert_eq!(align_of::<ProductStatus>(), 8);
        assert_eq!(size_of::<ProductDiagnostics>(), 784);
        assert_eq!(align_of::<ProductDiagnostics>(), 8);
    }

    #[test]
    fn unknown_integer_tags_are_not_accepted_as_known_errors() {
        assert_eq!(
            ErrorCode::from_raw(0xfeed_beef),
            ErrorCode::Unknown(0xfeed_beef)
        );
        assert_eq!(ErrorCode::Unknown(0xfeed_beef).raw(), 0xfeed_beef);
        assert_eq!(ErrorCode::PolicyStoreFailed.raw(), 12);
        assert_eq!(ErrorCode::PolicyApplyFailed.raw(), 13);
        assert_eq!(ErrorCode::PolicyOutcomeUnknown.raw(), 14);
        assert_eq!(ErrorCode::PolicyMutationFenced.raw(), 15);
        assert_eq!(ErrorCode::from_raw(14), ErrorCode::PolicyOutcomeUnknown);
        assert_eq!(ErrorCode::from_raw(15), ErrorCode::PolicyMutationFenced);
    }

    #[test]
    fn status_identity_versions_are_checked_at_the_typed_boundary() {
        let mut status = Status::empty(9);
        status.abi_version = ABI_VERSION + 1;
        assert!(matches!(
            validate_status_identity(&status),
            Err(ProductError::AbiVersion {
                expected: ABI_VERSION,
                actual
            }) if actual == ABI_VERSION + 1
        ));
        status.abi_version = ABI_VERSION;
        status.api_version = API_VERSION + 1;
        assert!(matches!(
            validate_status_identity(&status),
            Err(ProductError::ApiVersion {
                expected: API_VERSION,
                actual: 2
            })
        ));

        let mut diag = Diagnostics::empty(9);
        diag.abi_version = ABI_VERSION + 1;
        assert!(matches!(
            validate_diagnostics_identity(&diag),
            Err(ProductError::AbiVersion {
                expected: ABI_VERSION,
                actual
            }) if actual == ABI_VERSION + 1
        ));
        diag.abi_version = ABI_VERSION;
        diag.api_version = API_VERSION + 1;
        assert!(matches!(
            validate_diagnostics_identity(&diag),
            Err(ProductError::ApiVersion {
                expected: API_VERSION,
                actual: 2
            })
        ));
    }

    #[test]
    fn status_and_control_runtime_decode_degradation_flags_and_overflow_count() {
        let mut raw = ProductStatus::zeroed();
        raw.abi_version = ABI_VERSION;
        raw.api_version = API_VERSION;
        raw.reserved = 9;
        raw.reserved_flags = sakamoto_product_native_sys::SAKAMOTO_PRODUCT_STATUS_FLAG_PROTECTION_DEGRADED
            | sakamoto_product_native_sys::SAKAMOTO_PRODUCT_STATUS_FLAG_QUEUE_OVERFLOW_OBSERVED
            | sakamoto_product_native_sys::SAKAMOTO_PRODUCT_STATUS_FLAG_OVER_BUDGET_FAIL_CLOSED
            | sakamoto_product_native_sys::SAKAMOTO_PRODUCT_STATUS_FLAG_CT_FASTPATH_DEGRADED;
        raw.reserved_tail = 42;
        let status = Status::from_ffi(raw);
        assert!(status.protection_degraded);
        assert!(status.queue_overflow_observed);
        assert!(status.over_budget_fail_closed);
        assert!(status.ct_fastpath_degraded);
        assert_eq!(status.queue_overflow_count, 42);
        assert_eq!(status.reassembly_fail_closed_drops, 9);

        let mut rt = sakamoto_control_ipc::ControlRuntimeStatus::stopped(
            sakamoto_control_ipc::Platform::Linux,
            sakamoto_control_ipc::RuntimeProfile::Root,
            1,
        );
        control::update_core_status(&mut rt, &status);
        assert_eq!(rt.over_budget_fail_closed, Some(true));
        assert_eq!(rt.protection_degraded, Some(true));
        assert_eq!(rt.queue_overflow_observed, Some(true));
        assert_eq!(rt.queue_overflow_count, Some(42));
        assert_eq!(rt.ct_fastpath_degraded, Some(true));
        assert_eq!(rt.reassembly_fail_closed_drops, Some(9));
        let summary = rt.protection_degraded_summary.as_deref().unwrap_or("");
        assert!(summary.contains("42"));
        assert!(summary.contains("ct_fastpath_degraded"));
    }

    #[test]
    fn update_core_status_preserves_datapath_degraded_and_aggregates_host_signals() {
        // Case 1: datapath reports protection_degraded (unknown cause) while forward_hook_state
        // carries a "degraded:<detail>" reason -> BOTH reasons must appear in summary.
        let mut raw = ProductStatus::zeroed();
        raw.abi_version = ABI_VERSION;
        raw.api_version = API_VERSION;
        raw.reserved_flags =
            sakamoto_product_native_sys::SAKAMOTO_PRODUCT_STATUS_FLAG_PROTECTION_DEGRADED;
        let status = Status::from_ffi(raw);

        let mut rt = sakamoto_control_ipc::ControlRuntimeStatus::stopped(
            sakamoto_control_ipc::Platform::Linux,
            sakamoto_control_ipc::RuntimeProfile::LinuxHost,
            1,
        );
        rt.forward_hook_state = Some("degraded:hook_failed".into());
        control::update_core_status(&mut rt, &status);
        assert_eq!(rt.protection_degraded, Some(true));
        let summary = rt.protection_degraded_summary.as_deref().unwrap_or("");
        assert!(
            summary.contains("datapath_degraded") && summary.contains("forward_hook_degraded"),
            "expected both datapath_degraded and forward_hook_degraded in summary, got: {summary}"
        );

        // Case 2: healthy datapath status, but host-side CtFastpathStatus has degraded_reason ->
        // must aggregate into ct_fastpath_degraded + protection_degraded + summary.
        let mut raw_ok = ProductStatus::zeroed();
        raw_ok.abi_version = ABI_VERSION;
        raw_ok.api_version = API_VERSION;
        let status_ok = Status::from_ffi(raw_ok);
        let mut rt_ct = sakamoto_control_ipc::ControlRuntimeStatus::stopped(
            sakamoto_control_ipc::Platform::Linux,
            sakamoto_control_ipc::RuntimeProfile::LinuxHost,
            2,
        );
        rt_ct.ct_fastpath = Some(sakamoto_control_ipc::CtFastpathStatus {
            enabled: false,
            slot_mask: 0,
            epoch: 0,
            max_epoch: 0,
            degraded_reason: Some("slot_exhausted".into()),
        });
        control::update_core_status(&mut rt_ct, &status_ok);
        assert_eq!(rt_ct.ct_fastpath_degraded, Some(true));
        assert_eq!(rt_ct.protection_degraded, Some(true));
        assert!(rt_ct
            .protection_degraded_summary
            .as_deref()
            .is_some_and(|s| s.contains("ct_fastpath_degraded")));
    }
}
