//! Decision 2B: Datapath over-budget fail-closed toggle (fragment / TLS ClientHello).
//! Default is ON (`true`) to prevent fragmentation or oversized handshake bypass.

use super::Store;
use crate::app::Coordinator;
use crate::client::IpcErrorKind;
#[cfg(test)]
use sakamoto_control_ipc::ControlRequest;

/// Build the exact `RulesSetOverBudgetFailClosed` control request with CAS revision.
#[cfg(test)]
pub(crate) fn build_over_budget_fail_closed_request(
    expected_saved_revision: u64,
    enabled: bool,
) -> ControlRequest {
    ControlRequest::RulesSetOverBudgetFailClosed {
        expected_saved_revision,
        enabled,
    }
}

impl Store {
    pub(super) fn toggle_over_budget_fail_closed(self, app: Coordinator, desired: bool) {
        if app.rules_busy() || !app.begin_rules() {
            return;
        }
        let previous = self.over_budget_fail_closed.get_untracked();
        self.over_budget_fail_closed.set(desired);
        self.over_budget_error.set(None);
        self.over_budget_conflict.set(false);
        self.over_budget_feedback.set(Some(if desired {
            "正在开启超预算防绕过严格拦截 (Fail-Closed)…".into()
        } else {
            "正在关闭超预算严格拦截（超预算流量将放行但绝不晋升 Fastpath）…".into()
        }));

        app.spawn_task(async move {
            let (expected_rev, authoritative_prev) = match app.rules_snapshot() {
                Some(snap) => (snap.saved_revision, snap.over_budget_fail_closed),
                None => match app.context().export_rules().await {
                    Ok(snap) => {
                        let rev = snap.saved_revision;
                        let auth_enabled = snap.over_budget_fail_closed;
                        app.apply_rules_snapshot(snap, false);
                        self.over_budget_fail_closed.set(desired);
                        (rev, auth_enabled)
                    }
                    Err(err) => {
                        self.over_budget_fail_closed.set(previous);
                        self.over_budget_feedback.set(None);
                        self.over_budget_conflict
                            .set(err.kind == IpcErrorKind::RevisionConflict);
                        self.over_budget_error.set(Some(format!(
                            "读取权威规则版本失败，已恢复开关状态: {}",
                            err.display_text()
                        )));
                        app.finish_rules();
                        return;
                    }
                },
            };

            match app
                .context()
                .set_over_budget_fail_closed(expected_rev, desired)
                .await
            {
                Ok(outcome) => {
                    match app.context().export_rules().await {
                        Ok(snap) => app.apply_rules_snapshot(snap, false),
                        Err(_) => {
                            self.over_budget_fail_closed.set(desired);
                        }
                    }
                    let state_text = if desired {
                        "已开启（严格阻断超预算分片 / ClientHello）"
                    } else {
                        "已关闭（放行但绝不晋升 Fastpath）"
                    };
                    self.over_budget_error.set(None);
                    self.over_budget_conflict.set(false);
                    self.over_budget_feedback.set(Some(format!(
                        "超预算防绕过策略{state_text} (saved_revision={})",
                        outcome.saved_revision
                    )));
                    app.refresh_status();
                }
                Err(err) => {
                    self.over_budget_fail_closed.set(authoritative_prev);
                    self.over_budget_feedback.set(None);
                    self.over_budget_conflict
                        .set(err.kind == IpcErrorKind::RevisionConflict);
                    self.over_budget_error.set(Some(format!(
                        "切换超预算防绕过策略失败，已恢复原开关状态: {}",
                        err.display_text()
                    )));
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
    fn over_budget_request_carries_cas_revision_and_enabled_flag() {
        let req_on = build_over_budget_fail_closed_request(12, true);
        match req_on {
            ControlRequest::RulesSetOverBudgetFailClosed {
                expected_saved_revision,
                enabled,
            } => {
                assert_eq!(expected_saved_revision, 12);
                assert!(enabled);
            }
            other => panic!("unexpected request: {other:?}"),
        }

        let req_off = build_over_budget_fail_closed_request(13, false);
        match req_off {
            ControlRequest::RulesSetOverBudgetFailClosed {
                expected_saved_revision,
                enabled,
            } => {
                assert_eq!(expected_saved_revision, 13);
                assert!(!enabled);
            }
            other => panic!("unexpected request: {other:?}"),
        }
    }
}
