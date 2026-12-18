use super::Store;
use crate::app::Coordinator;

impl Store {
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
        self.dns_feedback.set(Some("正在提交 DNS 配置…".into()));
        app.spawn_task(async move {
            let expected_rev = match app.context().export_rules().await {
                Ok(s) => {
                    let rev = s.saved_revision;
                    app.apply_rules_snapshot(s, false);
                    rev
                }
                Err(err) => {
                    self.dns_feedback.set(Some(format!(
                        "读取权威规则版本失败，已中止 DNS 保存: {}",
                        err.display_text()
                    )));
                    app.finish_rules();
                    return;
                }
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
                    let mode_desc = if enabled {
                        "已启用可选自定义 DNS 代理"
                    } else {
                        "已恢复系统默认 DNS 解析器"
                    };
                    self.dns_feedback.set(Some(format!(
                        "{mode_desc} (saved_revision={})",
                        outcome.saved_revision
                    )));
                    if let Ok(snap) = app.context().export_rules().await {
                        app.apply_rules_snapshot(snap, true);
                    }
                    app.refresh_status();
                }
                Err(err) => {
                    self.dns_feedback
                        .set(Some(format!("DNS 保存失败: {}", err.display_text())));
                }
            }
            app.finish_rules();
        });
    }
}
