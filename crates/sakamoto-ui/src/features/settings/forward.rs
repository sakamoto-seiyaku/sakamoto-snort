//! Hotspot / Gateway Forward Protection toggle action and status helpers.

use super::Store;
use crate::app::Coordinator;
use crate::client::IpcErrorKind;
use sakamoto_control_ipc::RuntimeProfile;
#[cfg(test)]
use sakamoto_control_ipc::ControlRequest;

/// Build the exact `RulesSetForwardProtection` control request with CAS revision.
#[cfg(test)]
pub(crate) fn build_forward_protection_request(
    expected_saved_revision: u64,
    enabled: bool,
) -> ControlRequest {
    ControlRequest::RulesSetForwardProtection {
        expected_saved_revision,
        enabled,
    }
}

/// Whether the current runtime is in Android VPN mode where hotspot forward
/// capture is not applicable.
pub(crate) fn is_vpn_mode_forward_unavailable(
    profile: Option<RuntimeProfile>,
    hook_state: Option<&str>,
) -> bool {
    matches!(profile, Some(RuntimeProfile::Vpn))
        || hook_state
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("not_applicable_in_vpn_mode"))
}

impl Store {
    pub(super) fn toggle_forward_protection(self, app: Coordinator, desired: bool) {
        if app.rules_busy() || !app.begin_rules() {
            return;
        }
        let previous = self.forward_protection_enabled.get_untracked();
        self.forward_protection_enabled.set(desired);
        self.forward_error.set(None);
        self.forward_conflict.set(false);
        self.forward_feedback.set(Some(if desired {
            "正在开启热点 / 网关转发防护…".into()
        } else {
            "正在关闭热点 / 网关转发防护…".into()
        }));

        app.spawn_task(async move {
            let (expected_rev, authoritative_prev) = match app.rules_snapshot() {
                Some(snap) => (snap.saved_revision, snap.forward_protection_enabled),
                None => match app.context().export_rules().await {
                    Ok(snap) => {
                        let rev = snap.saved_revision;
                        let auth_enabled = snap.forward_protection_enabled;
                        app.apply_rules_snapshot(snap, false);
                        self.forward_protection_enabled.set(desired);
                        (rev, auth_enabled)
                    }
                    Err(err) => {
                        self.forward_protection_enabled.set(previous);
                        self.forward_feedback.set(None);
                        self.forward_conflict
                            .set(err.kind == IpcErrorKind::RevisionConflict);
                        self.forward_error.set(Some(format!(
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
                .set_forward_protection(expected_rev, desired)
                .await
            {
                Ok(outcome) => {
                    match app.context().export_rules().await {
                        Ok(snap) => app.apply_rules_snapshot(snap, false),
                        Err(_) => {
                            self.forward_protection_enabled.set(desired);
                        }
                    }
                    let state_text = if desired { "已开启" } else { "已关闭" };
                    self.forward_error.set(None);
                    self.forward_conflict.set(false);
                    self.forward_feedback.set(Some(format!(
                        "热点 / 网关转发防护{state_text} (saved_revision={})",
                        outcome.saved_revision
                    )));
                    app.refresh_status();
                }
                Err(err) => {
                    self.forward_protection_enabled.set(authoritative_prev);
                    self.forward_feedback.set(None);
                    self.forward_conflict
                        .set(err.kind == IpcErrorKind::RevisionConflict);
                    self.forward_error.set(Some(format!(
                        "切换热点 / 网关转发防护失败，已恢复原开关状态: {}",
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
    fn forward_protection_request_and_vpn_mode_detection() {
        let req = build_forward_protection_request(19, true);
        match req {
            ControlRequest::RulesSetForwardProtection {
                expected_saved_revision,
                enabled,
            } => {
                assert_eq!(expected_saved_revision, 19);
                assert!(enabled);
            }
            other => panic!("unexpected request: {other:?}"),
        }

        assert!(is_vpn_mode_forward_unavailable(
            Some(RuntimeProfile::Vpn),
            None
        ));
        assert!(is_vpn_mode_forward_unavailable(
            None,
            Some("not_applicable_in_vpn_mode")
        ));
        assert!(!is_vpn_mode_forward_unavailable(
            Some(RuntimeProfile::LinuxHost),
            Some("active")
        ));
    }
}
