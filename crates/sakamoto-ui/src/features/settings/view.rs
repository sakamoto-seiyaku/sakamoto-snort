//! Tab 4 (`设置`): ADR-0007 DNS configuration (system default + optional proxy),
//! `sakamoto-config-v1` JSON export / paste-validate-import with `error_index`,
//! and `health.ping` + endpoint diagnostics.

use super::Store;
use crate::app::Coordinator;
use crate::client::DnsUpstreamState;
use crate::shared::widgets::{
    card, diag_block, info_row, primary_button, secondary_button, styled_input,
};
use nsh_base::{switch, theme};
use nsh_core::prelude::*;

pub fn settings_tab(store: Store, app: Coordinator) -> impl IntoElement {
    scroll().flex_1().child(
        view()
            .p_4()
            .gap_3()
            .child(dns_settings_card(store, app))
            .child(config_import_export_card(store, app))
            .child(diagnostics_card(store, app)),
    )
}

fn format_dns_state(state: &DnsUpstreamState) -> String {
    if state.enabled {
        let addr = state.address.as_deref().unwrap_or("-");
        let port = if state.port == 0 { 53 } else { state.port };
        format!("代理 {addr}:{port}")
    } else {
        "系统默认解析器".to_string()
    }
}

fn dns_settings_card(store: Store, app: Coordinator) -> impl IntoElement {
    card()
        .child(
            text("DNS 策略配置 (ADR-0007)")
                .text_base()
                .font_weight(FontWeight::BOLD)
                .text_color(move || theme().foreground),
        )
        .child(
            text("默认遵循系统解析器（直连放行）；仅在显式开启时将 DNS 查询代理至指定的上游 IP:端口。")
                .text_xs()
                .text_color(move || theme().muted_foreground),
        )
        .child(info_row("已保存 DNS", move || {
            store.dns_saved.with(format_dns_state)
        }))
        .child(info_row("已生效 DNS", move || {
            store.dns_active.with(format_dns_state)
        }))
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    text(move || {
                        if store.dns_enabled.get() {
                            "编辑模式：可选自定义 DNS 代理（已启用）"
                        } else {
                            "编辑模式：系统默认解析器（默认）"
                        }
                    })
                    .text_sm()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(move || theme().foreground),
                )
                .child(
                    switch()
                        .checked(move || store.dns_enabled.get())
                        .on_change(move |val: &bool| {
                            store.dns_dirty.set(true);
                            store.dns_enabled.set(*val);
                        })
                        .accessibility_label("启用自定义 DNS 代理")
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .track_class("w-10 h-6 rounded-full bg-input checked:bg-primary p-0.5")
                        .thumb_class("w-5 h-5 rounded-full bg-background checked:translate-x-4"),
                ),
        )
        .child(when(
            move || store.dns_enabled.get(),
            move || {
                view()
                    .gap_2()
                    .child(styled_input(
                        move || store.dns_address.get(),
                        "上游 DNS IP（IPv4/IPv6，如 1.1.1.1 或 9.9.9.9）",
                        move |v: &str| {
                            store.dns_dirty.set(true);
                            store.dns_address.set(v.to_owned());
                        },
                    ))
                    .child(styled_input(
                        move || store.dns_port.get(),
                        "上游 DNS 端口（1..65535，默认 53）",
                        move |v: &str| {
                            store.dns_dirty.set(true);
                            store.dns_port.set(v.to_owned());
                        },
                    ))
            },
        ))
        .child(
            view().flex_row().gap_2().child(primary_button(
                "保存 DNS 配置",
                move || app.rules_busy(),
                move || store.save_dns_settings(app),
            )),
        )
        .child(crate::shared::feedback::feedback(store.dns_feedback))
}

fn config_import_export_card(store: Store, app: Coordinator) -> impl IntoElement {
    card()
        .child(
            text("配置导入 / 导出 (sakamoto-config-v1)")
                .text_base()
                .font_weight(FontWeight::BOLD)
                .text_color(move || theme().foreground),
        )
        .child(
            text(
                "从 VPP 导出权威配置 JSON，或粘贴修改后的 sakamoto-config-v1 JSON 进行校验并导入。",
            )
            .text_xs()
            .text_color(move || theme().muted_foreground),
        )
        .child(
            styled_input(
                move || store.json_buffer.get(),
                "在此查看导出的 JSON，或粘贴待导入的 sakamoto-config-v1 JSON",
                move |v: &str| {
                    store.json_dirty.set(true);
                    store.json_buffer.set(v.to_owned());
                },
            )
            .multiline(true)
            .min_h(px(140.0)),
        )
        .child(
            view()
                .flex_row()
                .gap_2()
                .child(secondary_button(
                    "导出 JSON",
                    move || app.rules_busy(),
                    move || store.export_json_config(app),
                ))
                .child(primary_button(
                    "校验并导入 JSON",
                    move || app.rules_busy(),
                    move || store.import_json_config(app),
                )),
        )
        .child(crate::shared::feedback::feedback(store.json_feedback))
        .child(when(
            move || store.json_error.with(Option::is_some),
            move || {
                text(move || {
                    format!(
                        "配置校验 / 导入失败: {}",
                        store.json_error.get().unwrap_or_default()
                    )
                })
                .text_xs()
                .text_color(move || theme().destructive)
            },
        ))
}

fn diagnostics_card(store: Store, app: Coordinator) -> impl IntoElement {
    card()
        .child(
            text("控制通道与平台诊断")
                .text_base()
                .font_weight(FontWeight::BOLD)
                .text_color(move || theme().foreground),
        )
        .child(diag_block("控制端点", move || {
            app.context().capabilities.endpoint.clone()
        }))
        .child(when(
            move || app.context().capabilities.health_ping,
            move || {
                diag_block("health.ping 状态", move || {
                    store.diagnostics.with(|d| match d {
                        Some(diag) => match &diag.ping {
                            Some(ping) => format!(
                                "正常 (backend={}, protocol=v{}, server_pid={})",
                                ping.backend, ping.protocol_version, ping.server_pid
                            ),
                            None => diag
                                .error
                                .as_ref()
                                .map(|e| format!("失败: {}", e.display_text()))
                                .unwrap_or_else(|| "不可达".to_string()),
                        },
                        None => "尚未检测".to_string(),
                    })
                })
            },
        ))
        .child(diag_block("平台权限与服务状态", move || {
            let live_summary = match app.status_snapshot() {
                Some(snap) if snap.connected => match &snap.fault {
                    Some(fault) => format!("告警: {} ({})", fault.title, fault.code),
                    None => match &snap.runtime {
                        Some(rt) => format!(
                            "已连接 ({} / {}, profile={}, adapter={})",
                            crate::shared::formatting::runtime_state_label(rt),
                            rt.health,
                            crate::shared::formatting::runtime_profile_label(rt.profile),
                            rt.adapter_available
                        ),
                        None => "已连接".to_string(),
                    },
                },
                Some(snap) => snap
                    .fault
                    .as_ref()
                    .map(|f| format!("未连接: {} ({})", f.title, f.code))
                    .unwrap_or_else(|| "未连接".to_string()),
                None => "初始化中".to_string(),
            };
            format!("{live_summary}｜{}", app.context().capabilities.description)
        }))
        .child(
            view()
                .flex_row()
                .gap_2()
                .child(when(
                    move || app.context().capabilities.health_ping,
                    move || {
                        secondary_button(
                            "运行健康检查 (health.ping)",
                            move || false,
                            move || app.run_diagnostics(),
                        )
                    },
                ))
                .child(secondary_button(
                    "重连并刷新状态",
                    move || app.status_busy(),
                    move || app.reconnect_service(),
                )),
        )
}
