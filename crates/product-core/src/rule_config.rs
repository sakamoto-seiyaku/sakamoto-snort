//! Coordinate native configuration calls and check protocol/ABI capacity parity.
use crate::{ErrorCode, ProductCore, ProductError, Status, vapi as ffi};
pub use sakamoto_product_native_sys::rules::*;

const _: () = {
    assert!(sakamoto_control_ipc::DNS_MAX_ENDPOINTS == DNS_MAX_ENDPOINTS);
    assert!(sakamoto_control_ipc::DNS_MAX_EXCEPTIONS == DNS_MAX_EXCEPTIONS);
    assert!(sakamoto_control_ipc::DNS_MAX_ROUTES == DNS_MAX_ROUTES);
    assert!(sakamoto_control_ipc::DOMAIN_MAX_ENTRIES == DOMAIN_MAX_ENTRIES);
    assert!(sakamoto_control_ipc::DOMAIN_MAX_LISTS == DOMAIN_MAX_LISTS);
    assert!(sakamoto_control_ipc::DOMAIN_NAME_BYTES == DOMAIN_NAME_BYTES);
    assert!(sakamoto_control_ipc::RULE_CONFIG_MAX_BINDINGS == RULE_CONFIG_MAX_BINDINGS);
    assert!(sakamoto_control_ipc::RULE_CONFIG_MAX_EDGES == RULE_CONFIG_MAX_EDGES);
    assert!(sakamoto_control_ipc::RULE_CONFIG_MAX_GROUPS == RULE_CONFIG_MAX_GROUPS);
    assert!(sakamoto_control_ipc::RULE_CONFIG_MAX_RULES == RULE_CONFIG_MAX_RULES);
    assert!(sakamoto_control_ipc::RULE_CONFIG_SCHEMA == RULE_CONFIG_SCHEMA);
    assert!(sakamoto_control_ipc::RULE_EXPRESSION_MAX_BYTES == RULE_EXPRESSION_MAX_BYTES);
    assert!(sakamoto_control_ipc::RULE_METADATA_NAME_BYTES == RULE_METADATA_NAME_BYTES);
    assert!(sakamoto_control_ipc::RULE_METADATA_SOURCE_BYTES == RULE_METADATA_SOURCE_BYTES);
};

impl ProductCore {
    pub fn rule_config(
        &mut self,
        request: &RuleConfigRequest,
    ) -> Result<RuleConfigStatus, ProductError> {
        self.rule_config_boxed(request).map(|status| *status)
    }

    pub fn rule_config_boxed(
        &mut self,
        request: &RuleConfigRequest,
    ) -> Result<Box<RuleConfigStatus>, ProductError> {
        let session = self.session.ok_or(ProductError::Native {
            code: ErrorCode::Disconnected,
            status: Status::empty(self.generation),
        })?;
        let mut status = RuleConfigStatus::boxed();
        let code = unsafe {
            ffi::sakamoto_product_session_rule_config(
                session.as_ptr(),
                self.generation,
                request,
                &mut *status,
            )
        };
        if code != 0 {
            return Err(ProductError::Native {
                code: ErrorCode::from_raw(code),
                status: Status {
                    code: ErrorCode::from_raw(code),
                    error_detail:
                        "online VPP rule configuration request failed; query before retrying".into(),
                    ..Status::empty(self.generation)
                },
            });
        }
        Ok(status)
    }

    pub fn query_rule_config(&mut self) -> Result<RuleConfigStatus, ProductError> {
        self.rule_config(&RuleConfigRequest {
            schema: RULE_CONFIG_SCHEMA,
            ..Default::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{DirectRuleInput, RuleConfigInput};
    #[test]
    fn complete_domain_source_survives_the_request_adapter() {
        let mut request = RuleConfigRequest::default();
        request.push_line("lists 64").unwrap();
        request
            .push_line("domain 63 descendants Example.COM.")
            .unwrap();
        assert_eq!(request.domains.list_count, 64);
        assert_eq!(request.domains.entry_count, 1);
        let entry = request.domains.entries[0];
        assert_eq!((entry.list, entry.mode, entry.length), (63, 1, 12));
        assert_eq!(&entry.name[..12], b"Example.COM.");
        assert!(entry.name[12..].iter().all(|b| *b == 0));
        assert_eq!(std::mem::size_of::<DomainEntry>(), 268);
        assert_eq!(std::mem::size_of::<Domains>(), 68616);
        for bad in [
            "domain 64 exact a.example",
            "domain 0 glob a.example",
            "domain 0 exact é.example",
        ] {
            assert!(request.push_line(bad).is_err());
        }
    }
    #[test]
    fn expression_bytes_survive_the_request_adapter() {
        let line = "0 0 17 4294967295 4294967295 1 0 0 0 2 * * 0 65535 0 65535";
        let r = DirectRule::parse(&format!("{line} 0701000000030cffffffff02")).unwrap();
        assert_eq!(r.expression_length, 12);
        assert_eq!(
            &r.expression[..12],
            &[7, 1, 0, 0, 0, 3, 12, 255, 255, 255, 255, 2]
        );
        assert!(r.expression[12..].iter().all(|b| *b == 0));
        for hex in ["0".into(), "gg".into(), "aa".repeat(65), "éé".into()] {
            assert!(DirectRule::parse(&format!("{line} {hex}")).is_err());
        }
    }
    #[test]
    fn fixed_width_online_contract_retains_full_unsigned_rule_version() {
        assert_eq!(std::mem::size_of::<ConfigRule>(), 40);
        assert_eq!(std::mem::size_of::<DnsEndpoint>(), 288);
        assert_eq!(std::mem::size_of::<DnsRoute>(), 40);
        assert_eq!(std::mem::size_of::<DnsException>(), 272);
        assert_eq!(std::mem::size_of::<DnsConfig>(), 11376);
        assert_eq!(
            std::mem::size_of::<RuleConfigRequest>(),
            64 + 184 * MAX_CONFIG_RULES + 8976 + 68616 + 61440 + 11376
        );
        assert_eq!(
            std::mem::size_of::<RuleConfigStatus>(),
            112 + 192 * MAX_CONFIG_RULES + 8976 + 68616 + 61440 + 2 * 11376
        );
        let status = RuleConfigStatus {
            saved_rule_version: 0xfedc_ba98_7654_0001,
            ..Default::default()
        };
        assert_eq!(status.saved_rule_version >> 16, 0xfedc_ba98_7654);
        assert_eq!(status.saved_rule_version & 65535, 1);
    }
}
