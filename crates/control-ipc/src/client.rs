//! Typed control operations over an injected frame transport.
use crate::protocol::{
    ActivityPageParams, ActivityPageResponse, AppsCatalogParams, AppsCatalogReply, ControlError,
    ControlRequest, ControlResponse, ControlRuntimeStatus, Health, NetworkContext,
    ObservationsQueryParams, RequestFrame, RuntimeProfile, StartParams, PROTOCOL_VERSION,
};
use crate::rule_model::{
    RulesClearReply, RulesExportReply, RulesImportReply, RulesSetDnsReply,
    RulesSetForwardProtectionReply, RulesSetNetworkGateReply, RulesSetOverBudgetFailClosedReply,
};
use crate::transport::{ClientError, ControlTransport, Timeouts};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::fmt;
use std::sync::Arc;

#[derive(Clone)]
pub struct ControlClient {
    transport: Arc<dyn ControlTransport>,
    timeouts: Timeouts,
}

impl fmt::Debug for ControlClient {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("ControlClient")
            .field("timeouts", &self.timeouts)
            .finish_non_exhaustive()
    }
}

impl ControlClient {
    pub fn with_transport(transport: Arc<dyn ControlTransport>) -> Self {
        Self::with_transport_and_timeouts(transport, Timeouts::default())
    }

    pub fn with_transport_and_timeouts(
        transport: Arc<dyn ControlTransport>,
        timeouts: Timeouts,
    ) -> Self {
        Self {
            transport,
            timeouts,
        }
    }

    fn call<T: DeserializeOwned>(&self, request: ControlRequest) -> Result<T, ClientError> {
        let frame = self.transport.exchange(
            &RequestFrame {
                protocol_version: PROTOCOL_VERSION,
                request,
            },
            self.timeouts,
        )?;
        if frame.protocol_version != PROTOCOL_VERSION {
            return Err(ClientError::Protocol(format!(
                "unsupported reply version {}",
                frame.protocol_version
            )));
        }
        match frame.response {
            ControlResponse::Ok { result } => serde_json::from_value(result)
                .map_err(|error| ClientError::Protocol(error.to_string())),
            ControlResponse::Error {
                error: ControlError { code, message },
            } => Err(ClientError::Remote { code, message }),
        }
    }

    pub fn ping(&self) -> Result<Health, ClientError> {
        self.call(ControlRequest::Ping)
    }
    pub fn status(&self) -> Result<ControlRuntimeStatus, ClientError> {
        self.call(ControlRequest::Status)
    }
    pub fn start(
        &self,
        profile: Option<RuntimeProfile>,
    ) -> Result<ControlRuntimeStatus, ClientError> {
        self.call(ControlRequest::Start(StartParams { profile }))
    }
    pub fn stop(&self) -> Result<ControlRuntimeStatus, ClientError> {
        self.call(ControlRequest::Stop)
    }
    pub fn pause(&self) -> Result<ControlRuntimeStatus, ClientError> {
        self.call(ControlRequest::Pause)
    }
    pub fn resume(&self) -> Result<ControlRuntimeStatus, ClientError> {
        self.call(ControlRequest::Resume)
    }
    pub fn rules_export(&self) -> Result<Value, ClientError> {
        self.call(ControlRequest::RulesExport)
    }
    pub fn rules_export_reply(&self) -> Result<RulesExportReply, ClientError> {
        self.call(ControlRequest::RulesExport)
    }
    pub fn rules_import_reply<D: serde::Serialize>(
        &self,
        expected_saved_revision: u64,
        document: &D,
    ) -> Result<RulesImportReply, ClientError> {
        let value = serde_json::to_value(document)
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        self.rules_import_value_reply(expected_saved_revision, value)
    }
    pub fn rules_import_value_reply(
        &self,
        expected_saved_revision: u64,
        document: Value,
    ) -> Result<RulesImportReply, ClientError> {
        self.call(ControlRequest::RulesImport {
            expected_saved_revision,
            document,
        })
    }
    pub fn rules_clear_reply(
        &self,
        expected_saved_revision: u64,
    ) -> Result<RulesClearReply, ClientError> {
        self.call(ControlRequest::RulesClear {
            expected_saved_revision,
        })
    }
    pub fn rules_set_dns_reply(
        &self,
        expected_saved_revision: u64,
        enabled: bool,
        address: Option<String>,
        port: Option<u32>,
    ) -> Result<RulesSetDnsReply, ClientError> {
        self.call(ControlRequest::RulesSetDns {
            expected_saved_revision,
            enabled,
            address,
            port,
        })
    }
    pub fn rules_set_dns_spec_reply(
        &self,
        expected_saved_revision: u64,
        spec: crate::DnsConfigSpec,
    ) -> Result<RulesSetDnsReply, ClientError> {
        self.rules_set_dns_spec_with_assoc_reply(expected_saved_revision, spec, None)
    }
    pub fn rules_set_dns_spec_with_assoc_reply(
        &self,
        expected_saved_revision: u64,
        spec: crate::DnsConfigSpec,
        assoc_enforcement_enabled: Option<bool>,
    ) -> Result<RulesSetDnsReply, ClientError> {
        self.call(ControlRequest::RulesSetDnsSpec {
            expected_saved_revision,
            spec,
            assoc_enforcement_enabled,
        })
    }
    pub fn rules_set_network_gate_reply(
        &self,
        expected_saved_revision: u64,
        subject: impl Into<String>,
        network_context: NetworkContext,
        blocked: bool,
    ) -> Result<RulesSetNetworkGateReply, ClientError> {
        self.call(ControlRequest::RulesSetNetworkGate {
            expected_saved_revision,
            subject: Some(subject.into()),
            uid: None,
            network_context,
            blocked,
        })
    }
    pub fn rules_set_forward_protection_reply(
        &self,
        expected_saved_revision: u64,
        enabled: bool,
    ) -> Result<RulesSetForwardProtectionReply, ClientError> {
        self.call(ControlRequest::RulesSetForwardProtection {
            expected_saved_revision,
            enabled,
        })
    }
    pub fn rules_set_over_budget_fail_closed_reply(
        &self,
        expected_saved_revision: u64,
        enabled: bool,
    ) -> Result<RulesSetOverBudgetFailClosedReply, ClientError> {
        self.call(ControlRequest::RulesSetOverBudgetFailClosed {
            expected_saved_revision,
            enabled,
        })
    }
    pub fn observations(&self, cursor: u32) -> Result<Value, ClientError> {
        self.call(ControlRequest::Observations(ObservationsQueryParams {
            cursor,
        }))
    }
    pub fn activity_page(
        &self,
        params: ActivityPageParams,
    ) -> Result<ActivityPageResponse, ClientError> {
        self.call(ControlRequest::ActivityPage(params))
    }
    pub fn apps_catalog(
        &self,
        params: AppsCatalogParams,
    ) -> Result<AppsCatalogReply, ClientError> {
        self.call(ControlRequest::AppsCatalog(params))
    }
}
