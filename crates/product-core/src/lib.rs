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
}
