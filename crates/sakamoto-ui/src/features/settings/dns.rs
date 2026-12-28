use super::Store;
use crate::app::Coordinator;
use crate::client::IpcErrorKind;
use sakamoto_control_ipc::{
    build_dns_preset, format_dns_config_spec, parse_dns_config_spec, summarize_dns_config_spec,
    DnsConfigSpec,
};
#[cfg(test)]
use sakamoto_control_ipc::ControlRequest;

/// Build the exact `RulesSetDnsSpec` control request used when flipping the
/// `DNS-IP 关联执法` toggle while preserving the current DNS spec.
#[cfg(test)]
pub(crate) fn build_dns_assoc_toggle_request(
    expected_saved_revision: u64,
    current_spec: Option<DnsConfigSpec>,
    assoc_enforcement_enabled: bool,
) -> ControlRequest {
    ControlRequest::RulesSetDnsSpec {
        expected_saved_revision,
        spec: current_spec.unwrap_or(DnsConfigSpec::Off),
        assoc_enforcement_enabled: Some(assoc_enforcement_enabled),
    }
}

impl Store {
    pub(super) fn apply_dns_preset(self, app: Coordinator) {
        let preset_id = self.dns_preset_id.get_untracked();
        let mode = self.dns_preset_mode.get_untracked();
        let spec = match build_dns_preset(&preset_id, mode) {
            Ok(s) => s,
            Err(err) => {
                self.dns_feedback
                    .set(Some(format!("内置加密 DNS 预设构造失败: {err}")));
                return;
            }
        };
        let label = summarize_dns_config_spec(&spec);
        self.submit_dns_spec(app, spec, format!("已应用加密 DNS 预设: {label}"));
    }

    pub(super) fn reset_dns_to_system_default(self, app: Coordinator) {
        self.submit_dns_spec(
            app,
            DnsConfigSpec::Off,
            "已恢复系统默认 DNS 解析器".to_string(),
        );
    }

    pub(super) fn save_dns_spec_text(self, app: Coordinator) {
        let raw = self.dns_spec_text.get_untracked();
        let spec = match parse_dns_config_spec(raw.trim()) {
            Ok(s) => s,
            Err(err) => {
                self.dns_feedback
                    .set(Some(format!("DNS 规则表达式校验失败: {err}")));
                return;
            }
        };
        let label = summarize_dns_config_spec(&spec);
        self.submit_dns_spec(app, spec, format!("已保存高级 DNS 策略: {label}"));
    }

    pub(super) fn toggle_dns_assoc_enforcement(self, app: Coordinator, desired: bool) {
        if app.rules_busy() || !app.begin_rules() {
            return;
        }
        let previous = self.dns_assoc_enforcement.get_untracked();
        self.dns_assoc_enforcement.set(desired);
        self.dns_conflict.set(false);
        self.dns_feedback.set(Some(if desired {
            "正在开启 DNS-IP 关联执法…".into()
        } else {
            "正在关闭 DNS-IP 关联执法…".into()
        }));

        app.spawn_task(async move {
            let (expected_rev, current_spec, authoritative_prev) = match app.rules_snapshot() {
                Some(snap) => (
                    snap.saved_revision,
                    snap.dns_spec.clone().unwrap_or(DnsConfigSpec::Off),
                    snap.dns_assoc_enforcement_enabled,
                ),
                None => match app.context().export_rules().await {
                    Ok(snap) => {
                        let rev = snap.saved_revision;
                        let spec = snap.dns_spec.clone().unwrap_or(DnsConfigSpec::Off);
                        let auth_assoc = snap.dns_assoc_enforcement_enabled;
                        app.apply_rules_snapshot(snap, false);
                        // Preserve optimistic toggle state while request is in flight.
                        self.dns_assoc_enforcement.set(desired);
                        (rev, spec, auth_assoc)
                    }
                    Err(err) => {
                        self.dns_assoc_enforcement.set(previous);
                        self.dns_conflict
                            .set(err.kind == IpcErrorKind::RevisionConflict);
                        self.dns_feedback.set(Some(format!(
                            "读取权威规则版本失败，已恢复原开关状态: {}",
                            err.display_text()
                        )));
                        app.finish_rules();
                        return;
                    }
                },
            };

            match app
                .context()
                .set_dns_config_spec_with_assoc(expected_rev, current_spec, Some(desired))
                .await
            {
                Ok(outcome) => {
                    match app.context().export_rules().await {
                        Ok(snap) => app.apply_rules_snapshot(snap, false),
                        Err(_) => {
                            self.dns_assoc_enforcement.set(desired);
                        }
                    }
                    let state_text = if desired { "已开启" } else { "已关闭" };
                    self.dns_conflict.set(false);
                    self.dns_feedback.set(Some(format!(
                        "DNS-IP 关联执法{state_text} (saved_revision={})",
                        outcome.saved_revision
                    )));
                    app.refresh_status();
                }
                Err(err) => {
                    self.dns_assoc_enforcement.set(authoritative_prev);
                    self.dns_conflict
                        .set(err.kind == IpcErrorKind::RevisionConflict);
                    self.dns_feedback.set(Some(format!(
                        "更新 DNS-IP 关联执法失败，已恢复原开关状态: {}",
                        err.display_text()
                    )));
                }
            }
            app.finish_rules();
        });
    }

    fn submit_dns_spec(self, app: Coordinator, spec: DnsConfigSpec, success_prefix: String) {
        if app.rules_busy() || !app.begin_rules() {
            return;
        }
        self.dns_conflict.set(false);
        self.dns_feedback.set(Some("正在提交加密 DNS 策略…".into()));
        app.spawn_task(async move {
            let (expected_rev, assoc_enforcement) = match app.rules_snapshot() {
                Some(s) => (s.saved_revision, s.dns_assoc_enforcement_enabled),
                None => match app.context().export_rules().await {
                    Ok(s) => {
                        let rev = s.saved_revision;
                        let assoc = s.dns_assoc_enforcement_enabled;
                        app.apply_rules_snapshot(s, false);
                        (rev, assoc)
                    }
                    Err(err) => {
                        self.dns_conflict
                            .set(err.kind == IpcErrorKind::RevisionConflict);
                        self.dns_feedback.set(Some(format!(
                            "读取权威规则版本失败，已中止 DNS 保存: {}",
                            err.display_text()
                        )));
                        app.finish_rules();
                        return;
                    }
                },
            };
            match app
                .context()
                .set_dns_config_spec_with_assoc(expected_rev, spec.clone(), Some(assoc_enforcement))
                .await
            {
                Ok(outcome) => {
                    if let Some(dns) = outcome.dns.clone() {
                        self.dns_saved.set(dns);
                    }
                    if let Some(active_dns) = outcome.active_dns.clone() {
                        self.dns_active.set(active_dns);
                    } else if let Some(dns) = outcome.dns.clone() {
                        self.dns_active.set(dns);
                    }
                    self.dns_dirty.set(false);
                    self.dns_spec_dirty.set(false);
                    self.dns_conflict.set(false);
                    let applied_hint = match app.context().export_rules().await {
                        Ok(snap) => {
                            let hint = if snap.dns_spec_applied {
                                " · 运行态已生效".to_string()
                            } else {
                                " · 已保存（启动防护后即时生效）".to_string()
                            };
                            app.apply_rules_snapshot(snap, false);
                            hint
                        }
                        Err(err) => {
                            self.dns_saved_spec.set(Some(spec.clone()));
                            if !self.dns_spec_dirty.get_untracked() {
                                self.dns_spec_text.set(format_dns_config_spec(&spec));
                            }
                            if !self.dns_dirty.get_untracked() {
                                self.dns_enabled
                                    .set(matches!(spec, DnsConfigSpec::SimpleUdp { .. }));
                            }
                            self.dns_spec_applied.set(false);
                            self.dns_spec_digest.set(None);
                            format!(
                                " · 已保存（刷新运行态状态失败: {}）",
                                err.display_text()
                            )
                        }
                    };
                    self.dns_feedback.set(Some(format!(
                        "{success_prefix}{applied_hint} (saved_revision={})",
                        outcome.saved_revision
                    )));
                    app.refresh_status();
                }
                Err(err) => {
                    self.dns_conflict
                        .set(err.kind == IpcErrorKind::RevisionConflict);
                    self.dns_feedback
                        .set(Some(format!("DNS 策略保存失败: {}", err.display_text())));
                }
            }
            app.finish_rules();
        });
    }

    pub(super) fn save_dns_settings(self, app: Coordinator) {
        if app.rules_busy() {
            return;
        }
        let enabled = self.dns_enabled.get_untracked();
        let addr_raw = self.dns_address.get_untracked();
        let port_raw = self.dns_port.get_untracked();

        let (address, port) = if enabled {
            let trimmed = addr_raw.trim();
            if trimmed.parse::<std::net::IpAddr>().is_err() {
                self.dns_feedback.set(Some(
                    "自定义 DNS 代理必须填写有效的 IPv4 或 IPv6 地址".into(),
                ));
                return;
            }
            let parsed_port = match port_raw.trim() {
                "" => 53u16,
                s => match s.parse::<u16>() {
                    Ok(p) if p >= 1 => p,
                    _ => {
                        self.dns_feedback
                            .set(Some("DNS 端口必须在 1..65535 之间".into()));
                        return;
                    }
                },
            };
            (Some(trimmed.to_string()), Some(parsed_port))
        } else {
            (None, None)
        };

        if !app.begin_rules() {
            return;
        }
        self.dns_conflict.set(false);
        self.dns_feedback.set(Some("正在提交 DNS 配置…".into()));
        app.spawn_task(async move {
            let expected_rev = match app.saved_revision() {
                Some(rev) => rev,
                None => match app.context().export_rules().await {
                    Ok(s) => {
                        let rev = s.saved_revision;
                        app.apply_rules_snapshot(s, false);
                        rev
                    }
                    Err(err) => {
                        self.dns_conflict
                            .set(err.kind == IpcErrorKind::RevisionConflict);
                        self.dns_feedback.set(Some(format!(
                            "读取权威规则版本失败，已中止 DNS 保存: {}",
                            err.display_text()
                        )));
                        app.finish_rules();
                        return;
                    }
                },
            };
            let submitted_spec = if enabled {
                match (address.as_deref(), port) {
                    (Some(addr), Some(p)) => parse_dns_config_spec(&format!("udp {addr} {p}")).ok(),
                    _ => None,
                }
            } else {
                Some(DnsConfigSpec::Off)
            };
            match app
                .context()
                .set_dns_config(expected_rev, enabled, address, port)
                .await
            {
                Ok(outcome) => {
                    if let Some(dns) = outcome.dns.clone() {
                        self.dns_saved.set(dns);
                    }
                    if let Some(active_dns) = outcome.active_dns.clone() {
                        self.dns_active.set(active_dns);
                    } else if let Some(dns) = outcome.dns.clone() {
                        self.dns_active.set(dns);
                    }
                    self.dns_dirty.set(false);
                    self.dns_conflict.set(false);
                    let mode_desc = if enabled {
                        "已启用可选自定义 UDP DNS 代理"
                    } else {
                        "已恢复系统默认 DNS 解析器"
                    };
                    let sync_hint = match app.context().export_rules().await {
                        Ok(snap) => {
                            app.apply_rules_snapshot(snap, false);
                            String::new()
                        }
                        Err(err) => {
                            if let Some(spec) = submitted_spec {
                                if !self.dns_spec_dirty.get_untracked() {
                                    self.dns_spec_text.set(format_dns_config_spec(&spec));
                                }
                                self.dns_saved_spec.set(Some(spec));
                            } else {
                                self.dns_saved_spec.set(None);
                            }
                            self.dns_spec_applied.set(false);
                            self.dns_spec_digest.set(None);
                            format!(" · 刷新运行态状态失败: {}", err.display_text())
                        }
                    };
                    self.dns_feedback.set(Some(format!(
                        "{mode_desc}{sync_hint} (saved_revision={})",
                        outcome.saved_revision
                    )));
                    app.refresh_status();
                }
                Err(err) => {
                    self.dns_conflict
                        .set(err.kind == IpcErrorKind::RevisionConflict);
                    self.dns_feedback
                        .set(Some(format!("DNS 保存失败: {}", err.display_text())));
                }
            }
            app.finish_rules();
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sakamoto_control_ipc::{build_dns_preset, DnsPresetMode};

    #[test]
    fn dns_assoc_toggle_request_preserves_existing_spec_and_cas_revision() {
        let spec = build_dns_preset("cloudflare", DnsPresetMode::Dot).unwrap();
        let req = build_dns_assoc_toggle_request(42, Some(spec.clone()), true);
        match req {
            ControlRequest::RulesSetDnsSpec {
                expected_saved_revision,
                spec: s,
                assoc_enforcement_enabled,
            } => {
                assert_eq!(expected_saved_revision, 42);
                assert_eq!(s, spec);
                assert_eq!(assoc_enforcement_enabled, Some(true));
            }
            other => panic!("unexpected request: {other:?}"),
        }

        let off_req = build_dns_assoc_toggle_request(7, None, false);
        match off_req {
            ControlRequest::RulesSetDnsSpec {
                expected_saved_revision,
                spec: s,
                assoc_enforcement_enabled,
            } => {
                assert_eq!(expected_saved_revision, 7);
                assert_eq!(s, DnsConfigSpec::Off);
                assert_eq!(assoc_enforcement_enabled, Some(false));
            }
            other => panic!("unexpected request: {other:?}"),
        }
    }
}
