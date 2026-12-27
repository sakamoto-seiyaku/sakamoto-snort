use super::{
    ActivityPageParams, AppsCatalogParams, ControlError, NetworkContext, RequestFrame,
    RuntimeProfile, PROTOCOL_VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum ControlRequest {
    #[serde(rename = "health.ping")]
    Ping,
    Status,
    #[serde(rename = "runtime.start")]
    Start(#[serde(default)] StartParams),
    #[serde(rename = "runtime.stop")]
    Stop,
    #[serde(rename = "runtime.pause")]
    Pause,
    #[serde(rename = "runtime.resume")]
    Resume,
    #[serde(rename = "rules.export")]
    RulesExport,
    #[serde(rename = "rules.import")]
    RulesImport {
        expected_saved_revision: u64,
        document: Value,
    },
    #[serde(rename = "rules.clear")]
    RulesClear {
        expected_saved_revision: u64,
    },
    #[serde(rename = "rules.set_dns")]
    RulesSetDns {
        expected_saved_revision: u64,
        enabled: bool,
        address: Option<String>,
        port: Option<u32>,
    },
    #[serde(rename = "rules.set_dns_spec")]
    RulesSetDnsSpec {
        expected_saved_revision: u64,
        spec: crate::DnsConfigSpec,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        assoc_enforcement_enabled: Option<bool>,
    },
    #[serde(rename = "rules.set_network_gate")]
    RulesSetNetworkGate {
        expected_saved_revision: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subject: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uid: Option<u32>,
        network_context: NetworkContext,
        blocked: bool,
    },
    #[serde(rename = "rules.set_forward_protection")]
    RulesSetForwardProtection {
        expected_saved_revision: u64,
        enabled: bool,
    },
    #[serde(rename = "rules.set_over_budget_fail_closed")]
    RulesSetOverBudgetFailClosed {
        expected_saved_revision: u64,
        enabled: bool,
    },
    #[serde(rename = "observations.query")]
    Observations(#[serde(default)] ObservationsQueryParams),
    #[serde(rename = "observations.activity_page")]
    ActivityPage(#[serde(default)] ActivityPageParams),
    #[serde(rename = "apps.catalog")]
    AppsCatalog(#[serde(default)] AppsCatalogParams),
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StartParams {
    pub profile: Option<RuntimeProfile>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
pub struct ObservationsQueryParams {
    #[serde(default)]
    pub cursor: u32,
}

pub fn decode_request(bytes: &[u8]) -> Result<ControlRequest, ControlError> {
    // Check the version before interpreting any v1 method or parameters.
    #[derive(Deserialize)]
    struct Header {
        protocol_version: u32,
        method: String,
        #[serde(default)]
        params: Option<serde::de::IgnoredAny>,
    }
    let invalid = |e: serde_json::Error| ControlError::new("invalid_request", e.to_string());
    let header: Header = serde_json::from_slice(bytes).map_err(invalid)?;
    if header.protocol_version != PROTOCOL_VERSION {
        return Err(ControlError::new(
            "unsupported_version",
            "expected control protocol version 1",
        ));
    }
    // A unit decode of the method tag distinguishes an unknown method from
    // invalid known parameters without duplicating the list of method names.
    let tag = serde_json::json!({"method": header.method});
    if matches!(
        serde_json::from_value::<ControlRequest>(tag),
        Ok(ControlRequest::Unknown)
    ) {
        return Err(ControlError::new(
            "unknown_method",
            "unknown control method",
        ));
    }
    if header.method == "runtime.start" && header.params.is_none() {
        return Ok(ControlRequest::Start(StartParams::default()));
    }
    if header.method == "observations.query" && header.params.is_none() {
        return Ok(ControlRequest::Observations(
            ObservationsQueryParams::default(),
        ));
    }
    if header.method == "observations.activity_page" && header.params.is_none() {
        return Ok(ControlRequest::ActivityPage(ActivityPageParams::default()));
    }
    if header.method == "apps.catalog" && header.params.is_none() {
        return Ok(ControlRequest::AppsCatalog(AppsCatalogParams::default()));
    }
    let frame: RequestFrame = serde_json::from_slice(bytes).map_err(invalid)?;
    Ok(frame.request)
}
