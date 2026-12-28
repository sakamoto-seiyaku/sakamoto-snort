//! Tab 4 (`设置`): ADR-0007 encrypted DNS + DNS-IP association enforcement toggle,
//! Hotspot/Gateway Forward Protection toggle, `sakamoto-config-v2` (and legacy v1)
//! JSON export/import, and `health.ping` + endpoint diagnostics.

use super::forward::is_vpn_mode_forward_unavailable;
use super::Store;
use crate::app::Coordinator;
use crate::client::DnsUpstreamState;
use crate::shared::formatting::format_forward_hook_state;
use crate::shared::widgets::{
    badge, card, chip_button, diag_block, info_row, primary_button, secondary_button, styled_input,
    BadgeTone,
};
use nsh_base::{switch, theme};
use nsh_core::prelude::*;
use sakamoto_control_ipc::{summarize_dns_config_spec, DnsPresetMode, BUILTIN_DNS_PRESETS};

pub fn settings_tab(store: Store, app: Coordinator) -> impl IntoElement {
    scroll().flex_1().child(
        view()
            .p_4()
            .gap_3()
            .child(dns_settings_card(store, app))
            .child(over_budget_fail_closed_card(store, app))
            .child(forward_protection_card(store, app))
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
    let mut preset_chips = view().flex_row().flex_wrap().gap_2();
    for preset in BUILTIN_DNS_PRESETS {
        let pid = preset.id;
        let label = preset.label;
        preset_chips = preset_chips.child(chip_button(
            label,
            move || store.dns_preset_id.with(|id| id == pid),
            move || store.dns_preset_id.set(pid.to_string()),
        ));
    }

    card()
        .child(
            text("加密 DNS 与解析策略 (DoT / DoH / ADR-0007)")
                .text_base()
                .font_weight(FontWeight::BOLD)
                .text_color(move || theme().foreground),
        )
        .child(
            text("默认遵循系统解析器；支持一键切换 Cloudflare / Google / Quad9 / AdGuard 的 DoT、DoH 与 DoH+DoT 回退，并核验运行态摘要。")
                .text_xs()
                .text_color(move || theme().muted_foreground),
        )
        .child(info_row("已保存 DNS 策略", move || {
            store.dns_saved_spec.with(|spec| match spec {
                Some(s) => summarize_dns_config_spec(s),
                None => store.dns_saved.with(format_dns_state),
            })
        }))
        .child(info_row("运行态核验", move || {
            let applied = store.dns_spec_applied.get();
            let digest = store.dns_spec_digest.get();
            let active_fallback = store.dns_active.with(format_dns_state);
            match (applied, digest) {
                (true, Some(d)) => format!("已生效 · digest={d}"),
                (true, None) => format!("已生效 ({active_fallback})"),
                (false, Some(d)) => format!("已保存待同步 · digest={d}"),
                (false, None) => format!("未激活 ({active_fallback})"),
            }
        }))
        // DNS-IP association enforcement toggle (default OFF)
        .child(
            view()
                .p_3()
                .gap_1()
                .rounded(move || theme().radius)
                .border_1()
                .border_color(move || theme().border)
                .bg(move || theme().background)
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            text("DNS-IP 关联执法（实验性增强）")
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(move || theme().foreground),
                        )
                        .child(
                            switch()
                                .checked(move || store.dns_assoc_enforcement.get())
                                .disabled(move || app.rules_busy())
                                .on_change(move |val: &bool| {
                                    store.toggle_dns_assoc_enforcement(app, *val);
                                })
                                .accessibility_label("DNS-IP 关联执法")
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .track_class(
                                    "w-10 h-6 rounded-full bg-input checked:bg-primary p-0.5",
                                )
                                .thumb_class(
                                    "w-5 h-5 rounded-full bg-background checked:translate-x-4",
                                ),
                        ),
                )
                .child(
                    text("对无明文 SNI 的直连流量，按本机 DNS 代理近期唯一解析记录执行域名规则（默认关闭）。")
                        .text_xs()
                        .text_color(move || theme().muted_foreground),
                ),
        )
        .child(
            text("一键加密 DNS 预设")
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || theme().foreground),
        )
        .child(preset_chips)
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(chip_button(
                    "DoT (853)",
                    move || store.dns_preset_mode.get() == DnsPresetMode::Dot,
                    move || store.dns_preset_mode.set(DnsPresetMode::Dot),
                ))
                .child(chip_button(
                    "DoH (443)",
                    move || store.dns_preset_mode.get() == DnsPresetMode::Doh,
                    move || store.dns_preset_mode.set(DnsPresetMode::Doh),
                ))
                .child(chip_button(
                    "DoH + DoT 回退",
                    move || store.dns_preset_mode.get() == DnsPresetMode::DohWithDotFallback,
                    move || store.dns_preset_mode.set(DnsPresetMode::DohWithDotFallback),
                )),
        )
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(primary_button(
                    "应用所选加密 DNS 预设",
                    move || app.rules_busy(),
                    move || store.apply_dns_preset(app),
                ))
                .child(secondary_button(
                    "恢复系统默认解析器",
                    move || app.rules_busy(),
                    move || store.reset_dns_to_system_default(app),
                )),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    text(move || {
                        if store.dns_enabled.get() {
                            "自定义 UDP 代理（已启用）"
                        } else {
                            "自定义 UDP 代理（关闭）"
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
        .child(when(
            move || store.dns_enabled.get() || store.dns_dirty.get(),
            move || {
                view().flex_row().gap_2().child(secondary_button(
                    "保存 DNS 配置",
                    move || app.rules_busy(),
                    move || store.save_dns_settings(app),
                ))
            },
        ))
        .child(
            text("高级 DNS 策略表达式 (config_spec)")
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || theme().foreground),
        )
        .child(
            styled_input(
                move || store.dns_spec_text.get(),
                "例如 off 或\nupstream 0 dot cloudflare-dns.com 1.1.1.1 853\nroute 0 0",
                move |v: &str| {
                    store.dns_spec_dirty.set(true);
                    store.dns_spec_text.set(v.to_owned());
                },
            )
            .multiline(true)
            .min_h(px(64.0)),
        )
        .child(view().flex_row().gap_2().child(secondary_button(
            "校验并保存高级 DNS 策略",
            move || app.rules_busy(),
            move || store.save_dns_spec_text(app),
        )))
        .child(crate::shared::feedback::feedback(store.dns_feedback))
        .child(crate::shared::feedback::conflict_resync_action(
            move || store.dns_conflict.get(),
            move || app.rules_busy(),
            move || app.resync_after_conflict(),
        ))
}

fn over_budget_fail_closed_card(store: Store, app: Coordinator) -> impl IntoElement {
    let runtime_over_budget_info = computed(move || {
        app.status_snapshot()
            .and_then(|snap| snap.runtime)
            .map(|rt| {
                (
                    rt.over_budget_fail_closed,
                    rt.reassembly_fail_closed_drops.unwrap_or(0),
                )
            })
            .unwrap_or((None, 0))
    });

    card()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    text("超预算防绕过严格拦截 (Fail-Closed)")
                        .text_base()
                        .font_weight(FontWeight::BOLD)
                        .text_color(move || theme().foreground),
                )
                .child(
                    switch()
                        .checked(move || store.over_budget_fail_closed.get())
                        .disabled(move || app.rules_busy())
                        .on_change(move |val: &bool| {
                            store.toggle_over_budget_fail_closed(app, *val);
                        })
                        .accessibility_label("超预算防绕过严格拦截")
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .track_class("w-10 h-6 rounded-full bg-input checked:bg-primary p-0.5")
                        .thumb_class("w-5 h-5 rounded-full bg-background checked:translate-x-4"),
                ),
        )
        .child(
            text("控制分片重组或 TLS ClientHello 跨包探测超出预算上限时的处置策略：\n• 开启（默认，推荐）：直接丢弃超预算异常报文，防止利用极端分片或超长握手绕过规则检测。\n• 关闭：放行超预算流量以兼容特殊网络环境，但绝不晋升至 CT Fastpath，仍持续受后续控制面审计。")
                .text_xs()
                .text_color(move || theme().muted_foreground),
        )
        .child(info_row("当前策略状态", move || {
            let (rt_enabled, drops) = runtime_over_budget_info.get();
            let enabled = rt_enabled.unwrap_or_else(|| store.over_budget_fail_closed.get());
            let mode = if enabled {
                "已开启（默认：超预算 Fail-Closed 阻断）"
            } else {
                "已关闭（超预算放行且不晋升 Fastpath）"
            };
            format!("{mode} · 累计重组 Fail-Closed 拦截 {drops} 次")
        }))
        .child(crate::shared::feedback::feedback(store.over_budget_feedback))
        .child(when(
            move || store.over_budget_error.with(Option::is_some),
            move || {
                text(move || store.over_budget_error.get().unwrap_or_default())
                    .text_xs()
                    .text_color(move || theme().destructive)
            },
        ))
        .child(crate::shared::feedback::conflict_resync_action(
            move || store.over_budget_conflict.get(),
            move || app.rules_busy(),
            move || app.resync_after_conflict(),
        ))
}

fn forward_protection_card(store: Store, app: Coordinator) -> impl IntoElement {
    let runtime_forward_info = computed(move || {
        app.status_snapshot()
            .and_then(|snap| snap.runtime)
            .map(|rt| {
                (
                    Some(rt.profile),
                    rt.forward_protection_enabled,
                    rt.forward_hook_state,
                )
            })
            .unwrap_or((None, None, None))
    });

    card()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    text("热点 / 网关转发防护")
                        .text_base()
                        .font_weight(FontWeight::BOLD)
                        .text_color(move || theme().foreground),
                )
                .child(
                    switch()
                        .checked(move || store.forward_protection_enabled.get())
                        .disabled(move || app.rules_busy())
                        .on_change(move |val: &bool| {
                            store.toggle_forward_protection(app, *val);
                        })
                        .accessibility_label("热点 / 网关转发防护")
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .track_class("w-10 h-6 rounded-full bg-input checked:bg-primary p-0.5")
                        .thumb_class("w-5 h-5 rounded-full bg-background checked:translate-x-4"),
                ),
        )
        .child(
            text("接管经本机热点或网关转发的下游设备流量；Linux 开启后将挂载 FORWARD 转发链（默认关闭以免影响 Docker/虚拟机网桥）。")
                .text_xs()
                .text_color(move || theme().muted_foreground),
        )
        .child(info_row("实时转发钩子状态", move || {
            let (profile, rt_enabled, hook_state) = runtime_forward_info.get();
            let enabled = rt_enabled.unwrap_or_else(|| store.forward_protection_enabled.get());
            format_forward_hook_state(enabled, hook_state.as_deref(), profile)
        }))
        .child(when(
            move || {
                let (profile, _, hook_state) = runtime_forward_info.get();
                is_vpn_mode_forward_unavailable(profile, hook_state.as_deref())
            },
            move || {
                badge(
                    "仅 Root / 系统级模式支持热点转发接管（当前为 VPN 模式）",
                    BadgeTone::Warning,
                )
            },
        ))
        .child(crate::shared::feedback::feedback(store.forward_feedback))
        .child(when(
            move || store.forward_error.with(Option::is_some),
            move || {
                text(move || store.forward_error.get().unwrap_or_default())
                    .text_xs()
                    .text_color(move || theme().destructive)
            },
        ))
        .child(crate::shared::feedback::conflict_resync_action(
            move || store.forward_conflict.get(),
            move || app.rules_busy(),
            move || app.resync_after_conflict(),
        ))
}

fn config_import_export_card(store: Store, app: Coordinator) -> impl IntoElement {
    card()
        .child(
            text("配置导入 / 导出 (sakamoto-config-v2)")
                .text_base()
                .font_weight(FontWeight::BOLD)
                .text_color(move || theme().foreground),
        )
        .child(
            text(
                "默认导出格式化可读的 sakamoto-config-v2 JSON；导入无缝兼容 sakamoto-config-v2 与旧版 sakamoto-config-v1（自动保留非本机平台规则）。",
            )
            .text_xs()
            .text_color(move || theme().muted_foreground),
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
        .child(crate::shared::feedback::conflict_resync_action(
            move || store.json_conflict.get(),
            move || app.rules_busy(),
            move || app.resync_after_conflict(),
        ))
        .child(
            styled_input(
                move || store.json_buffer.get(),
                "在此查看导出的 JSON，或粘贴待导入的 sakamoto-config-v2 JSON",
                move |v: &str| {
                    store.json_dirty.set(true);
                    store.json_buffer.set(v.to_owned());
                },
            )
            .multiline(true)
            .h(px(180.0)),
        )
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
