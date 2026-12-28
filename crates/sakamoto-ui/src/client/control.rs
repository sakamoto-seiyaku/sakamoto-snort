//! Run all synchronous client requests off the UI thread.
use super::errors::join_err;
use super::projection::{outcome_from_mutation_reply, snapshot_from_document_reply};
use super::{DiagnosticsSnapshot, IpcError, RuleMutationOutcome, RulesSnapshot, StatusSnapshot};
use crate::UiContext;
use nsh_core::prelude::blocking;
use sakamoto_control_ipc::{
    ActivityPageParams, ActivityPageResponse, AppsCatalogParams, AppsCatalogReply,
    ControlRuntimeStatus, DnsConfigSpec, NetworkContext, RuleDocument, RuleDocumentV2,
    RuntimeProfile,
};

impl UiContext {
    pub(crate) async fn fetch_status(&self) -> StatusSnapshot {
        let client = self.client.clone();
        match blocking(move || client.status()).await {
            Ok(Ok(status)) => StatusSnapshot::from_runtime(status, &self.capabilities),
            Ok(Err(err)) => StatusSnapshot::from_error(err.into(), &self.capabilities),
            Err(join) => StatusSnapshot::from_error(join_err(join), &self.capabilities),
        }
    }

    pub(crate) async fn start_runtime(
        &self,
        profile: Option<RuntimeProfile>,
    ) -> Result<ControlRuntimeStatus, IpcError> {
        let client = self.client.clone();
        blocking(move || client.start(profile))
            .await
            .map_err(join_err)?
            .map_err(IpcError::from)
    }

    pub(crate) async fn pause_runtime(&self) -> Result<ControlRuntimeStatus, IpcError> {
        let client = self.client.clone();
        blocking(move || client.pause())
            .await
            .map_err(join_err)?
            .map_err(IpcError::from)
    }

    pub(crate) async fn resume_runtime(&self) -> Result<ControlRuntimeStatus, IpcError> {
        let client = self.client.clone();
        blocking(move || client.resume())
            .await
            .map_err(join_err)?
            .map_err(IpcError::from)
    }

    pub(crate) async fn stop_runtime(&self) -> Result<ControlRuntimeStatus, IpcError> {
        let client = self.client.clone();
        blocking(move || client.stop())
            .await
            .map_err(join_err)?
            .map_err(IpcError::from)
    }

    pub(crate) async fn export_rules(&self) -> Result<RulesSnapshot, IpcError> {
        let client = self.client.clone();
        let reply = blocking(move || client.rules_export_reply())
            .await
            .map_err(join_err)?
            .map_err(IpcError::from)?;
        snapshot_from_document_reply(reply)
    }

    #[allow(dead_code)]
    pub(crate) async fn import_rules(
        &self,
        expected_saved_revision: u64,
        document: RuleDocument,
    ) -> Result<RulesSnapshot, IpcError> {
        let client = self.client.clone();
        let reply = blocking(move || client.rules_import_reply(expected_saved_revision, &document))
            .await
            .map_err(join_err)?
            .map_err(IpcError::from)?;
        snapshot_from_document_reply(reply)
    }

    pub(crate) async fn import_rules_v2(
        &self,
        expected_saved_revision: u64,
        document: RuleDocumentV2,
    ) -> Result<RulesSnapshot, IpcError> {
        let client = self.client.clone();
        let reply = blocking(move || client.rules_import_reply(expected_saved_revision, &document))
            .await
            .map_err(join_err)?
            .map_err(IpcError::from)?;
        snapshot_from_document_reply(reply)
    }

    pub(crate) async fn clear_rules(
        &self,
        expected_saved_revision: u64,
    ) -> Result<RuleMutationOutcome, IpcError> {
        let client = self.client.clone();
        let reply = blocking(move || client.rules_clear_reply(expected_saved_revision))
            .await
            .map_err(join_err)?
            .map_err(IpcError::from)?;
        outcome_from_mutation_reply(reply)
    }

    pub(crate) async fn set_network_gate_subject(
        &self,
        expected_saved_revision: u64,
        subject: String,
        network_context: NetworkContext,
        blocked: bool,
    ) -> Result<RuleMutationOutcome, IpcError> {
        let client = self.client.clone();
        let reply = blocking(move || {
            client.rules_set_network_gate_reply(
                expected_saved_revision,
                subject,
                network_context,
                blocked,
            )
        })
        .await
        .map_err(join_err)?
        .map_err(IpcError::from)?;
        outcome_from_mutation_reply(reply)
    }

    pub(crate) async fn set_dns_config(
        &self,
        expected_saved_revision: u64,
        enabled: bool,
        address: Option<String>,
        port: Option<u16>,
    ) -> Result<RuleMutationOutcome, IpcError> {
        let client = self.client.clone();
        let reply = blocking(move || {
            client.rules_set_dns_reply(
                expected_saved_revision,
                enabled,
                address,
                port.map(u32::from),
            )
        })
        .await
        .map_err(join_err)?
        .map_err(IpcError::from)?;
        outcome_from_mutation_reply(reply)
    }

    pub(crate) async fn set_dns_config_spec_with_assoc(
        &self,
        expected_saved_revision: u64,
        spec: DnsConfigSpec,
        assoc_enforcement_enabled: Option<bool>,
    ) -> Result<RuleMutationOutcome, IpcError> {
        let client = self.client.clone();
        let reply = blocking(move || {
            client.rules_set_dns_spec_with_assoc_reply(
                expected_saved_revision,
                spec,
                assoc_enforcement_enabled,
            )
        })
        .await
        .map_err(join_err)?
        .map_err(IpcError::from)?;
        outcome_from_mutation_reply(reply)
    }

    pub(crate) async fn set_forward_protection(
        &self,
        expected_saved_revision: u64,
        enabled: bool,
    ) -> Result<RuleMutationOutcome, IpcError> {
        let client = self.client.clone();
        let reply = blocking(move || {
            client.rules_set_forward_protection_reply(expected_saved_revision, enabled)
        })
        .await
        .map_err(join_err)?
        .map_err(IpcError::from)?;
        outcome_from_mutation_reply(reply)
    }

    pub(crate) async fn set_over_budget_fail_closed(
        &self,
        expected_saved_revision: u64,
        enabled: bool,
    ) -> Result<RuleMutationOutcome, IpcError> {
        let client = self.client.clone();
        let reply = blocking(move || {
            client.rules_set_over_budget_fail_closed_reply(expected_saved_revision, enabled)
        })
        .await
        .map_err(join_err)?
        .map_err(IpcError::from)?;
        outcome_from_mutation_reply(reply)
    }

    pub(crate) async fn fetch_apps_catalog(
        &self,
        params: AppsCatalogParams,
    ) -> Result<AppsCatalogReply, IpcError> {
        let client = self.client.clone();
        blocking(move || client.apps_catalog(params))
            .await
            .map_err(join_err)?
            .map_err(IpcError::from)
    }

    pub(crate) async fn fetch_activity_page(
        &self,
        params: ActivityPageParams,
    ) -> Result<ActivityPageResponse, IpcError> {
        let client = self.client.clone();
        blocking(move || client.activity_page(params))
            .await
            .map_err(join_err)?
            .map_err(IpcError::from)
    }

    pub(crate) async fn run_diagnostics(&self) -> DiagnosticsSnapshot {
        let client = self.client.clone();
        let result = blocking(move || client.ping())
            .await
            .map_err(join_err)
            .and_then(|reply| reply.map_err(IpcError::from));
        match result {
            Ok(ping) => DiagnosticsSnapshot {
                ping: Some(ping),
                error: None,
            },
            Err(error) => DiagnosticsSnapshot {
                ping: None,
                error: Some(error),
            },
        }
    }
}
