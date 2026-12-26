use super::Store;
use super::{
    delete_rule_v2, upsert_rule_v2, RuleForm, StandardRuleAction, STANDARD_PACK_VERSION,
};
use crate::app::Coordinator;
use crate::client::{IpcError, IpcErrorKind};
use sakamoto_control_ipc::{
    merge_standard_mode_v2, remove_standard_mode_v2, NetworkContext, TargetPlatform,
};

impl Store {
    pub(crate) fn ensure_loaded(self, app: Coordinator) {
        if self.rules.with_untracked(Option::is_none) {
            self.refresh_rules(app);
        }
    }

    pub(crate) fn refresh_rules(self, app: Coordinator) {
        if self.rules_busy.get_untracked() {
            return;
        }
        self.rules_busy.set(true);
        self.rules_error.set(None);
        app.spawn_task(async move {
            match app.context().export_rules().await {
                Ok(snap) => {
                    app.apply_rules_snapshot(snap, false);
                    self.rules_error.set(None);
                }
                Err(err) => {
                    self.rules_feedback.set(None);
                    self.rules_error.set(Some(err));
                }
            }
            self.rules_busy.set(false);
        });
    }

    pub(super) fn open_new_rule_editor(self) {
        self.editor_index.set(None);
        self.form.set(RuleForm::default());
        self.editor_open.set(true);
        self.rules_feedback.set(None);
    }

    pub(super) fn open_edit_rule_editor(self, index: usize) {
        let Some(snap) = self.rules.get_untracked() else {
            return;
        };
        let res = snap
            .document_v2
            .rules
            .get(index)
            .ok_or_else(|| format!("规则索引 #{index} 不存在"))
            .and_then(RuleForm::from_v2_rule);
        match res {
            Ok(form) => {
                self.editor_index.set(Some(index));
                self.form.set(form);
                self.editor_open.set(true);
                self.rules_error.set(None);
            }
            Err(err) => {
                self.rules_feedback
                    .set(Some(format!("无法编辑该规则: {err}")));
            }
        }
    }

    pub(super) fn close_rule_editor(self) {
        self.editor_open.set(false);
        self.editor_index.set(None);
    }

    pub(super) fn submit_rule_editor(self, app: Coordinator) {
        if self.rules_busy.get_untracked() {
            return;
        }
        let Some(snap) = self.rules.get_untracked() else {
            self.rules_error.set(Some(IpcError {
                kind: IpcErrorKind::Unavailable,
                code: "rules_not_loaded".into(),
                message: "权威规则快照尚未加载，请先刷新规则后再提交".into(),
                error_index: None,
            }));
            return;
        };
        let (expected_rev, current_v2) = (snap.saved_revision, snap.document_v2);
        let edit_index = self.editor_index.get_untracked();
        let form = self.form.get_untracked();
        let next_doc =
            match upsert_rule_v2(&current_v2, edit_index, &form, TargetPlatform::current()) {
                Ok(doc) => doc,
                Err(msg) => {
                    self.rules_error.set(Some(IpcError {
                        kind: IpcErrorKind::InvalidInput,
                        code: "rule_form_invalid".into(),
                        message: msg,
                        error_index: None,
                    }));
                    return;
                }
            };

        self.rules_busy.set(true);
        self.rules_error.set(None);
        self.rules_feedback.set(Some("正在提交规则至 VPP…".into()));
        app.spawn_task(async move {
            match app.context().import_rules_v2(expected_rev, next_doc).await {
                Ok(updated) => {
                    let rev = updated.saved_revision;
                    app.apply_rules_snapshot(updated, false);
                    self.editor_open.set(false);
                    self.editor_index.set(None);
                    self.rules_feedback
                        .set(Some(format!("规则已保存并编译 (saved_revision={rev})")));
                    app.refresh_status();
                }
                Err(err) => {
                    self.rules_error.set(Some(err));
                    self.rules_feedback.set(None);
                }
            }
            self.rules_busy.set(false);
        });
    }

    pub(super) fn delete_rule_at(self, app: Coordinator, index: usize) {
        if self.rules_busy.get_untracked() {
            return;
        }
        let Some(snap) = self.rules.get_untracked() else {
            return;
        };
        let next_doc = match delete_rule_v2(&snap.document_v2, index) {
            Ok(doc) => doc,
            Err(msg) => {
                self.rules_feedback.set(Some(msg));
                return;
            }
        };
        let expected_rev = snap.saved_revision;
        self.rules_busy.set(true);
        self.rules_error.set(None);
        app.spawn_task(async move {
            match app.context().import_rules_v2(expected_rev, next_doc).await {
                Ok(updated) => {
                    let rev = updated.saved_revision;
                    self.close_rule_editor();
                    app.apply_rules_snapshot(updated, false);
                    self.rules_feedback
                        .set(Some(format!("已删除规则 (saved_revision={rev})")));
                    app.refresh_status();
                }
                Err(err) => {
                    self.rules_feedback.set(None);
                    self.rules_error.set(Some(err));
                }
            }
            self.rules_busy.set(false);
        });
    }

    pub(super) fn clear_all_rules(self, app: Coordinator) {
        if self.rules_busy.get_untracked() {
            return;
        }
        let Some(snap) = self.rules.get_untracked() else {
            self.rules_error.set(Some(IpcError {
                kind: IpcErrorKind::Unavailable,
                code: "rules_not_loaded".into(),
                message: "权威规则快照尚未加载，请先刷新规则后再清空".into(),
                error_index: None,
            }));
            return;
        };
        let expected_rev = snap.saved_revision;
        self.rules_busy.set(true);
        self.rules_error.set(None);
        self.rules_feedback.set(Some("正在清空 VPP 规则…".into()));
        app.spawn_task(async move {
            match app.context().clear_rules(expected_rev).await {
                Ok(outcome) => {
                    self.close_rule_editor();
                    self.rules_feedback.set(Some(format!(
                        "已清空全部规则 (saved_revision={})",
                        outcome.saved_revision
                    )));
                    // Re-export authoritative state after clear
                    match app.context().export_rules().await {
                        Ok(snap) => {
                            app.apply_rules_snapshot(snap, false);
                        }
                        Err(err) => self.rules_error.set(Some(err)),
                    }
                    app.refresh_status();
                }
                Err(err) => {
                    self.rules_error.set(Some(err));
                    self.rules_feedback.set(None);
                }
            }
            self.rules_busy.set(false);
        });
    }

    pub(crate) fn apply_standard_mode(self, app: Coordinator, action: StandardRuleAction) {
        if self.rules_busy.get_untracked() {
            return;
        }
        self.standard_action.set(action);
        self.rules_busy.set(true);
        self.rules_error.set(None);
        self.rules_feedback.set(Some(format!(
            "正在安全合并标准规则包 sakamoto-standard v{STANDARD_PACK_VERSION}（{}）…",
            action.label()
        )));
        app.spawn_task(async move {
            let snap = match self.rules.get_untracked() {
                Some(s) => s,
                None => match app.context().export_rules().await {
                    Ok(s) => {
                        app.apply_rules_snapshot(s.clone(), false);
                        s
                    }
                    Err(err) => {
                        self.rules_error.set(Some(err));
                        self.rules_feedback.set(None);
                        self.rules_busy.set(false);
                        return;
                    }
                },
            };
            let outcome = match merge_standard_mode_v2(&snap.document_v2, action) {
                Ok(v) => v,
                Err(reason) => {
                    self.rules_error.set(Some(IpcError {
                        kind: IpcErrorKind::InvalidInput,
                        code: "preset_capacity_exceeded".into(),
                        message: reason,
                        error_index: None,
                    }));
                    self.rules_feedback.set(None);
                    self.rules_busy.set(false);
                    return;
                }
            };
            match app
                .context()
                .import_rules_v2(snap.saved_revision, outcome.document)
                .await
            {
                Ok(updated) => {
                    let rev = updated.saved_revision;
                    self.close_rule_editor();
                    app.apply_rules_snapshot(updated, false);
                    self.rules_feedback.set(Some(format!(
                        "标准规则模式已启用（v{STANDARD_PACK_VERSION} · {} · {} 条域名，saved_revision={rev}）",
                        action.label(),
                        outcome.total_standard_domains,
                    )));
                    app.refresh_status();
                }
                Err(err) => {
                    self.rules_error.set(Some(err));
                    self.rules_feedback.set(None);
                }
            }
            self.rules_busy.set(false);
        });
    }

    pub(crate) fn disable_standard_mode(self, app: Coordinator) {
        if self.rules_busy.get_untracked() {
            return;
        }
        self.rules_busy.set(true);
        self.rules_error.set(None);
        self.rules_feedback
            .set(Some("正在关闭标准规则模式（保留全部自定义规则）…".into()));
        app.spawn_task(async move {
            let snap = match self.rules.get_untracked() {
                Some(s) => s,
                None => match app.context().export_rules().await {
                    Ok(s) => {
                        app.apply_rules_snapshot(s.clone(), false);
                        s
                    }
                    Err(err) => {
                        self.rules_error.set(Some(err));
                        self.rules_feedback.set(None);
                        self.rules_busy.set(false);
                        return;
                    }
                },
            };
            let next_doc = match remove_standard_mode_v2(&snap.document_v2) {
                Ok(d) => d,
                Err(reason) => {
                    self.rules_error.set(Some(IpcError {
                        kind: IpcErrorKind::InvalidInput,
                        code: "standard_disable_failed".into(),
                        message: reason,
                        error_index: None,
                    }));
                    self.rules_feedback.set(None);
                    self.rules_busy.set(false);
                    return;
                }
            };
            match app
                .context()
                .import_rules_v2(snap.saved_revision, next_doc)
                .await
            {
                Ok(updated) => {
                    let rev = updated.saved_revision;
                    self.close_rule_editor();
                    app.apply_rules_snapshot(updated, false);
                    self.rules_feedback.set(Some(format!(
                        "已关闭标准规则模式，自定义规则与域名列表完整保留 (saved_revision={rev})"
                    )));
                    app.refresh_status();
                }
                Err(err) => {
                    self.rules_error.set(Some(err));
                    self.rules_feedback.set(None);
                }
            }
            self.rules_busy.set(false);
        });
    }

    pub(super) fn apply_network_gate(
        self,
        app: Coordinator,
        uid_raw: String,
        ctx: NetworkContext,
        blocked: bool,
    ) {
        if self.rules_busy.get_untracked() {
            return;
        }
        let uid = match uid_raw.trim().parse::<u32>() {
            Ok(u) if u != u32::MAX => u,
            _ => {
                self.gate_feedback
                    .set(Some("请输入有效的应用 UID（非负整数）".into()));
                return;
            }
        };
        let Some(snap) = self.rules.get_untracked() else {
            let err = IpcError {
                kind: IpcErrorKind::Unavailable,
                code: "rules_not_loaded".into(),
                message: "权威规则快照尚未加载，请先刷新规则后再修改网络门控".into(),
                error_index: None,
            };
            self.gate_feedback.set(Some(err.display_text()));
            self.rules_error.set(Some(err));
            return;
        };
        let expected_rev = snap.saved_revision;
        self.rules_busy.set(true);
        self.rules_error.set(None);
        self.gate_feedback
            .set(Some("正在更新应用级网络门控…".into()));
        app.spawn_task(async move {
            match app
                .context()
                .set_network_gate(expected_rev, uid, ctx, blocked)
                .await
            {
                Ok(outcome) => {
                    let verb = if blocked { "已阻止" } else { "已放行" };
                    self.gate_feedback.set(Some(format!(
                        "UID {uid} {} {} (saved_revision={})",
                        crate::shared::formatting::network_context_label(ctx),
                        verb,
                        outcome.saved_revision
                    )));
                    match app.context().export_rules().await {
                        Ok(snap) => app.apply_rules_snapshot(snap, false),
                        Err(err) => {
                            self.gate_feedback.set(Some(format!(
                                "门控已提交但刷新规则快照失败: {}",
                                err.display_text()
                            )));
                            self.rules_error.set(Some(err));
                        }
                    }
                    app.refresh_status();
                }
                Err(err) => {
                    self.gate_feedback.set(Some(err.display_text()));
                    self.rules_error.set(Some(err));
                }
            }
            self.rules_busy.set(false);
        });
    }
}
