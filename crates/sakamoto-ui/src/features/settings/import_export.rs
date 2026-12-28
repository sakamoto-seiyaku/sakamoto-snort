use super::Store;
use crate::app::Coordinator;
use crate::client::IpcErrorKind;
use sakamoto_control_ipc::{RuleDocumentV2, TargetPlatform};

/// Validation failure returned before submitting raw `sakamoto-config-v2` (or legacy `v1`) JSON.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportValidationError {
    pub message: String,
    pub error_index: Option<usize>,
}

/// Parse and validate a caller-pasted `sakamoto-config-v2` or `sakamoto-config-v1` JSON document.
pub fn validate_import_json(text: &str) -> Result<RuleDocumentV2, ImportValidationError> {
    validate_import_json_preserving(text, false)
}

/// Parse and validate a caller-pasted `sakamoto-config-v2` or `sakamoto-config-v1` JSON document,
/// preserving the current authoritative `forward_protection_enabled` flag when importing legacy v1.
pub fn validate_import_json_preserving(
    text: &str,
    current_forward_protection: bool,
) -> Result<RuleDocumentV2, ImportValidationError> {
    validate_import_json_preserving_settings(text, current_forward_protection, true)
}

/// Parse and validate a caller-pasted `sakamoto-config-v2` or `sakamoto-config-v1` JSON document,
/// preserving current authoritative `forward_protection_enabled` and `over_budget_fail_closed`
/// settings when upgrading legacy v1 documents.
pub fn validate_import_json_preserving_settings(
    text: &str,
    current_forward_protection: bool,
    current_over_budget_fail_closed: bool,
) -> Result<RuleDocumentV2, ImportValidationError> {
    let (mut doc, from_v1) =
        RuleDocumentV2::parse_json_or_v1_with_origin(text, TargetPlatform::current()).map_err(
            |err| ImportValidationError {
                message: err.message,
                error_index: err.error_index,
            },
        )?;
    if from_v1 {
        doc.forward_protection_enabled = current_forward_protection;
        doc.over_budget_fail_closed = current_over_budget_fail_closed;
    }
    Ok(doc)
}

/// Format a `RuleDocumentV2` as pretty-printed readable `sakamoto-config-v2` JSON.
pub(crate) fn format_v2_export_json(doc: &RuleDocumentV2) -> String {
    serde_json::to_string_pretty(doc).unwrap_or_else(|_| "{}".to_string())
}

impl Store {
    pub(super) fn export_json_config(self, app: Coordinator) {
        if !app.begin_rules() {
            return;
        }
        self.json_error.set(None);
        self.json_feedback.set(Some("正在从 VPP 导出配置…".into()));
        app.spawn_task(async move {
            match app.context().export_rules().await {
                Ok(snap) => {
                    let count = snap.document_v2.rules.len();
                    let foreign = snap.foreign_rule_count();
                    let rev = snap.saved_revision;
                    let pretty = format_v2_export_json(&snap.document_v2);
                    app.apply_rules_snapshot(snap, false);
                    self.json_buffer.set(pretty);
                    self.json_dirty.set(false);
                    let foreign_note = if foreign > 0 {
                        format!("，含 {foreign} 条非当前平台保留规则")
                    } else {
                        String::new()
                    };
                    self.json_feedback.set(Some(format!(
                        "已导出 sakamoto-config-v2（{count} 条规则{foreign_note}，saved_revision={rev}）"
                    )));
                }
                Err(err) => {
                    self.json_error.set(Some(err.display_text()));
                    self.json_feedback.set(None);
                }
            }
            app.finish_rules();
        });
    }

    pub(super) fn import_json_config(self, app: Coordinator) {
        if app.rules_busy() {
            return;
        }
        let Some(expected_rev) = app.saved_revision() else {
            self.json_error.set(Some(
                "权威规则快照尚未加载，请先点击“导出 JSON”后再导入".into(),
            ));
            self.json_feedback.set(None);
            return;
        };
        let raw = self.json_buffer.get_untracked();
        let (current_forward_protection, current_over_budget_fail_closed) = app
            .rules_snapshot()
            .map(|snap| (snap.forward_protection_enabled, snap.over_budget_fail_closed))
            .unwrap_or((false, true));
        let doc = match validate_import_json_preserving_settings(
            &raw,
            current_forward_protection,
            current_over_budget_fail_closed,
        ) {
            Ok(doc) => doc,
            Err(err) => {
                let msg = match err.error_index {
                    Some(idx) => format!("[error_index={idx}] {}", err.message),
                    None => err.message,
                };
                self.json_error.set(Some(msg));
                self.json_conflict.set(false);
                self.json_feedback.set(None);
                return;
            }
        };
        if !app.begin_rules() {
            return;
        }
        self.json_error.set(None);
        self.json_conflict.set(false);
        self.json_feedback
            .set(Some("正在校验并导入配置至 VPP…".into()));
        app.spawn_task(async move {
            match app.context().import_rules_v2(expected_rev, doc).await {
                Ok(updated) => {
                    let count = updated.document_v2.rules.len();
                    let foreign = updated.foreign_rule_count();
                    let rev = updated.saved_revision;
                    let pretty = format_v2_export_json(&updated.document_v2);
                    app.apply_rules_snapshot(updated, true);
                    self.json_buffer.set(pretty);
                    self.json_dirty.set(false);
                    self.json_error.set(None);
                    self.json_conflict.set(false);
                    let foreign_note = if foreign > 0 {
                        format!("（其中 {foreign} 条非当前平台规则已完整保留且未激活）")
                    } else {
                        String::new()
                    };
                    self.json_feedback.set(Some(format!(
                        "导入成功（{count} 条规则，saved_revision={rev}）{foreign_note}"
                    )));
                    app.refresh_status();
                }
                Err(err) => {
                    self.json_conflict
                        .set(err.kind == IpcErrorKind::RevisionConflict);
                    self.json_error.set(Some(err.display_text()));
                    self.json_feedback.set(None);
                }
            }
            app.finish_rules();
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sakamoto_control_ipc::{PolicyRuleV2, CONFIG_FORMAT_V2};

    #[test]
    fn validate_import_json_reports_error_index() {
        let bad = serde_json::json!({
            "format": "sakamoto-config-v1",
            "rules": [
                {
                    "name": "ok",
                    "source": "test",
                    "definition": "0 0 4294967295 4294967295 4294967295 10 0 6 3 2 * * 0 65535 443 443"
                },
                {
                    "name": "bad",
                    "source": "test",
                    "definition": "not-enough-fields"
                }
            ],
            "groups": [],
            "edges": [],
            "bindings": [],
            "lists": []
        })
        .to_string();
        let err = validate_import_json(&bad).unwrap_err();
        assert_eq!(err.error_index, Some(1));
    }

    #[test]
    fn validate_import_json_preserving_keeps_forward_protection_for_v1_only() {
        let v1 = serde_json::json!({
            "format": "sakamoto-config-v1",
            "rules": [],
            "groups": [],
            "edges": [],
            "bindings": [],
            "lists": []
        })
        .to_string();
        let upgraded = validate_import_json_preserving(&v1, true).unwrap();
        assert!(
            upgraded.forward_protection_enabled,
            "legacy v1 import must preserve current authoritative forward_protection_enabled"
        );

        let mut v2 = RuleDocumentV2::empty();
        v2.forward_protection_enabled = false;
        let v2_json = serde_json::to_string(&v2).unwrap();
        let imported_v2 = validate_import_json_preserving(&v2_json, true).unwrap();
        assert!(
            !imported_v2.forward_protection_enabled,
            "explicit v2 import must honor its own forward_protection_enabled"
        );
    }

    #[test]
    fn v2_export_is_pretty_and_import_preserves_foreign_platform_rules() {
        let mut doc = RuleDocumentV2::empty();
        let mut r = PolicyRuleV2::new("cross-platform-keep", "user");
        r.subject = Some(match TargetPlatform::current() {
            TargetPlatform::Linux => "android.app:com.example.mail".into(),
            TargetPlatform::Android => "linux.app:org.mozilla.firefox".into(),
        });
        doc.rules.push(r);

        let pretty = format_v2_export_json(&doc);
        assert!(pretty.contains('\n'), "exported JSON should be pretty-printed");
        assert!(pretty.contains(CONFIG_FORMAT_V2));

        let imported = validate_import_json(&pretty).unwrap();
        assert_eq!(imported.rules.len(), 1);
        assert!(imported.rules[0].foreign_platform_inactive);
    }
}
