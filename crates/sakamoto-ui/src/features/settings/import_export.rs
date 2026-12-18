use super::Store;
use crate::app::Coordinator;
use sakamoto_control_ipc::RuleDocument;

/// Validation failure returned before submitting raw `sakamoto-config-v1` JSON.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportValidationError {
    pub message: String,
    pub error_index: Option<usize>,
}

/// Parse and validate a caller-pasted `sakamoto-config-v1` JSON document.
pub fn validate_import_json(text: &str) -> Result<RuleDocument, ImportValidationError> {
    RuleDocument::parse_json(text).map_err(|err| ImportValidationError {
        message: err.message,
        error_index: err.error_index,
    })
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
                    let count = snap.document.rules.len();
                    let rev = snap.saved_revision;
                    app.apply_rules_snapshot(snap, true);
                    self.json_feedback.set(Some(format!(
                        "已导出 sakamoto-config-v1（{count} 条规则，saved_revision={rev}）"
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
                "权威规则快照尚未加载，请先点击“从 VPP 导出当前配置”后再导入".into(),
            ));
            self.json_feedback.set(None);
            return;
        };
        let raw = self.json_buffer.get_untracked();
        let doc = match validate_import_json(&raw) {
            Ok(doc) => doc,
            Err(err) => {
                let msg = match err.error_index {
                    Some(idx) => format!("[error_index={idx}] {}", err.message),
                    None => err.message,
                };
                self.json_error.set(Some(msg));
                self.json_feedback.set(None);
                return;
            }
        };
        if !app.begin_rules() {
            return;
        }
        self.json_error.set(None);
        self.json_feedback
            .set(Some("正在校验并导入配置至 VPP…".into()));
        app.spawn_task(async move {
            match app.context().import_rules(expected_rev, doc).await {
                Ok(updated) => {
                    let count = updated.document.rules.len();
                    let rev = updated.saved_revision;
                    app.apply_rules_snapshot(updated, true);
                    self.json_error.set(None);
                    self.json_feedback.set(Some(format!(
                        "导入成功（{count} 条规则，saved_revision={rev}）"
                    )));
                    app.refresh_status();
                }
                Err(err) => {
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
}
