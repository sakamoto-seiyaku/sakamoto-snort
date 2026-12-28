use super::form::{parse_gate_subject_input, RulePrefill};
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
            self.pending_refresh.set(true);
            return;
        }
        self.pending_refresh.set(false);
        self.rules_busy.set(true);
        self.rules_error.set(None);
        app.spawn_task(async move {
            match app.context().export_rules().await {
                Ok(snap) => {
                    let rev = snap.saved_revision;
                    let was_resync = self.preserve_editor_on_resync.get_untracked();
                    app.apply_rules_snapshot(snap, false);
                    self.rules_error.set(None);
                    self.gate_conflict.set(false);
                    if was_resync {
                        if self.resync_editor_detached.get_untracked() {
                            self.resync_editor_detached.set(false);
                            self.rules_feedback.set(Some(format!(
                                "已重新同步最新规则修订号 (saved_revision={rev})；原编辑规则已被外部移除或变更，当前表单已切为新建草稿（输入已保留）。"
                            )));
                        } else {
                            self.rules_feedback.set(Some(format!(
                                "已重新同步最新规则修订号 (saved_revision={rev})，当前表单输入已保留。"
                            )));
                        }
                    }
                }
                Err(err) => {
                    self.preserve_editor_on_resync.set(false);
                    self.rules_feedback.set(None);
                    self.rules_error.set(Some(err));
                }
            }
            self.finish_and_drain(app);
        });
    }

    pub(super) fn open_new_rule_editor(self) {
        if self.rules_busy.get_untracked() {
            return;
        }
        self.bump_editor_session();
        self.editor_index.set(None);
        self.form.set(RuleForm::default());
        self.editor_lan_draft.set(String::new());
        self.editor_l7_filter.set(String::new());
        self.editor_open.set(true);
        self.rules_feedback.set(None);
        self.rules_error.set(None);
    }

    pub(crate) fn open_prefilled_rule_editor(self, prefill: RulePrefill) {
        self.bump_editor_session();
        self.editor_index.set(None);
        self.form.set(RuleForm::from_prefill(&prefill));
        self.editor_lan_draft.set(String::new());
        self.editor_l7_filter.set(String::new());
        self.editor_open.set(true);
        self.rules_error.set(None);
        self.rules_feedback
            .set(Some("已从活动记录预填规则条件，可调整后点击“保存规则”。".into()));
    }

    pub(super) fn open_edit_rule_editor(self, index: usize) {
        if self.rules_busy.get_untracked() {
            return;
        }
        let Some(snap) = self.rules.get_untracked() else {
            return;
        };
        let res = RuleForm::from_v2_rule_in_doc(&snap.document_v2, index);
        match res {
            Ok(form) => {
                self.bump_editor_session();
                self.editor_index.set(Some(index));
                self.form.set(form);
                self.editor_lan_draft.set(String::new());
                self.editor_l7_filter.set(String::new());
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
        self.bump_editor_session();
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

        let editor_seq = self.editor_session_seq.get_untracked();
        self.rules_busy.set(true);
        self.rules_error.set(None);
        self.rules_feedback.set(Some("正在提交规则至 VPP…".into()));
        app.spawn_task(async move {
            match app.context().import_rules_v2(expected_rev, next_doc).await {
                Ok(updated) => {
                    let rev = updated.saved_revision;
                    app.apply_rules_snapshot(updated, false);
                    self.close_editor_if_session(editor_seq);
                    self.rules_feedback
                        .set(Some(format!("规则已保存并编译 (saved_revision={rev})")));
                    app.refresh_status();
                }
                Err(err) => {
                    self.rules_error.set(Some(err));
                    self.rules_feedback.set(None);
                }
            }
            self.finish_and_drain(app);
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
        let editor_seq = self.editor_session_seq.get_untracked();
        self.rules_busy.set(true);
        self.rules_error.set(None);
        app.spawn_task(async move {
            match app.context().import_rules_v2(expected_rev, next_doc).await {
                Ok(updated) => {
                    let rev = updated.saved_revision;
                    self.close_editor_if_session(editor_seq);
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
            self.finish_and_drain(app);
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
        let editor_seq = self.editor_session_seq.get_untracked();
        self.rules_busy.set(true);
        self.rules_error.set(None);
        self.rules_feedback.set(Some("正在清空 VPP 规则…".into()));
        app.spawn_task(async move {
            match app.context().clear_rules(expected_rev).await {
                Ok(outcome) => {
                    self.close_editor_if_session(editor_seq);
                    match app.context().export_rules().await {
                        Ok(snap) => {
                            app.apply_rules_snapshot(snap, false);
                            self.rules_feedback.set(Some(format!(
                                "已清空全部规则 (saved_revision={})",
                                outcome.saved_revision
                            )));
                        }
                        Err(err) => {
                            self.rules_error.set(Some(err));
                            self.rules_feedback.set(Some(format!(
                                "已清空全部规则 (saved_revision={})",
                                outcome.saved_revision
                            )));
                        }
                    }
                    app.refresh_status();
                }
                Err(err) => {
                    self.rules_error.set(Some(err));
                    self.rules_feedback.set(None);
                }
            }
            self.finish_and_drain(app);
        });
    }

    pub(crate) fn apply_standard_mode(self, app: Coordinator, action: StandardRuleAction) {
        if self.rules_busy.get_untracked() {
            return;
        }
        let editor_seq = self.editor_session_seq.get_untracked();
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
                        self.finish_and_drain(app);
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
                    self.finish_and_drain(app);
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
                    self.close_editor_if_session(editor_seq);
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
            self.finish_and_drain(app);
        });
    }

    pub(crate) fn disable_standard_mode(self, app: Coordinator) {
        if self.rules_busy.get_untracked() {
            return;
        }
        let editor_seq = self.editor_session_seq.get_untracked();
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
                        self.finish_and_drain(app);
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
                    self.finish_and_drain(app);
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
                    self.close_editor_if_session(editor_seq);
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
            self.finish_and_drain(app);
        });
    }

    pub(super) fn apply_network_gate(
        self,
        app: Coordinator,
        subject_raw: String,
        ctx: NetworkContext,
        blocked: bool,
    ) {
        if self.rules_busy.get_untracked() {
            return;
        }
        let canonical = match parse_gate_subject_input(&subject_raw, TargetPlatform::current()) {
            Ok(s) => s,
            Err(msg) => {
                self.gate_feedback.set(Some(msg));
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
        self.gate_conflict.set(false);
        self.gate_feedback
            .set(Some("正在更新应用级网络门控…".into()));
        let display_label = app.subject_gate_label(&canonical);
        app.spawn_task(async move {
            match app
                .context()
                .set_network_gate_subject(expected_rev, canonical, ctx, blocked)
                .await
            {
                Ok(outcome) => {
                    let verb = if blocked { "已阻止" } else { "已放行" };
                    let success_msg = format!(
                        "{display_label} {} {} (saved_revision={})",
                        crate::shared::formatting::network_context_label(ctx),
                        verb,
                        outcome.saved_revision
                    );
                    match app.context().export_rules().await {
                        Ok(snap) => {
                            app.apply_rules_snapshot(snap, false);
                            self.gate_feedback.set(Some(success_msg));
                        }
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
                    self.gate_conflict
                        .set(err.kind == IpcErrorKind::RevisionConflict);
                    self.gate_feedback.set(Some(err.display_text()));
                    self.rules_error.set(Some(err));
                }
            }
            self.finish_and_drain(app);
        });
    }
}
