use super::{actions::Lifecycle, Store};
use crate::shared::widgets::{
    card, chip_button, danger_button, info_row, primary_button, secondary_button,
};
use crate::{app::Coordinator, ProfileSelector};
use nsh_base::{switch, theme};
use nsh_core::prelude::*;
use sakamoto_control_ipc::{
    inspect_standard_mode_v2, summarize_dns_config_spec, DnsConfigSpec, RuleDocumentV2,
    RuntimeState, StandardRuleAction, STANDARD_PACK_VERSION,
};

pub fn status_tab(store: Store, app: Coordinator) -> impl IntoElement {
    let mut body = view()
        .p_4()
        .gap_3()
        .child(fault_alert_banner(store, app))
        .child(runtime_health_card(store, app))
        .child(lifecycle_controls_card(store, app))
        .child(standard_mode_quick_card(app));
    if let Some(selector) = app.context().capabilities.selector {
        body = body.child(profile_card(store, selector));
    }
    scroll()
        .flex_1()
        .child(body.child(refresh_controls_card(store, app)))
}

fn permission_controls(store: Store, app: Coordinator) -> impl IntoElement {
    let mut controls = view()
        .flex_row()
        .flex_wrap()
        .gap_2()
        .child(secondary_button(
            "重新连接 / 刷新",
            move || store.busy(),
            move || app.reconnect_service(),
        ));
    for requirement in app.context().capabilities.permissions {
        if let Some((label, action)) = requirement.prompt {
            controls = controls.child(when(
                move || {
                    store.status.with(|s| {
                        s.as_ref()
                            .and_then(|snap| snap.fault.as_ref())
                            .is_some_and(|fault| fault.code == requirement.code)
                    })
                },
                move || {
                    primary_button(
                        label,
                        move || false,
                        move || store.request_permission(app, action),
                    )
                },
            ));
        }
    }
    controls
}

fn fault_alert_banner(store: Store, app: Coordinator) -> impl IntoElement {
    when(
        move || {
            store
                .status
                .with(|s| s.as_ref().and_then(|snap| snap.fault.as_ref()).is_some())
        },
        move || {
            view()
                .p_3()
                .gap_2()
                .rounded(move || theme().radius)
                .border_1()
                .border_color(move || theme().destructive)
                .bg(move || theme().card)
                .child(
                    text(move || {
                        store.status.with(|s| {
                            s.as_ref()
                                .and_then(|snap| snap.fault.as_ref())
                                .map(|f| format!("告警: {} ({})", f.title, f.code))
                                .unwrap_or_default()
                        })
                    })
                    .text_sm()
                    .font_weight(FontWeight::BOLD)
                    .text_color(move || theme().destructive),
                )
                .child(
                    text(move || {
                        store.status.with(|s| {
                            s.as_ref()
                                .and_then(|snap| snap.fault.as_ref())
                                .map(|f| f.guidance.clone())
                                .unwrap_or_default()
                        })
                    })
                    .text_xs()
                    .text_color(move || theme().foreground),
                )
                .child(permission_controls(store, app))
        },
    )
}

fn runtime_health_card(store: Store, app: Coordinator) -> impl IntoElement {
    card()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    text("运行状态与健康")
                        .text_base()
                        .font_weight(FontWeight::BOLD)
                        .text_color(move || theme().foreground),
                )
                .child(
                    text(move || match store.status.get() {
                        Some(snap) if snap.connected => match snap.runtime {
                            Some(rt) => format!(
                                "{} / {}",
                                crate::shared::formatting::runtime_state_label(&rt),
                                rt.health
                            ),
                            None => "已连接".to_string(),
                        },
                        Some(_) => "服务不可达".to_string(),
                        None => "读取中…".to_string(),
                    })
                    .text_sm()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(move || theme().primary),
                ),
        )
        .child(info_row("连接状态", move || match store.status.get() {
            Some(snap) if snap.connected => app.context().capabilities.connected_label.to_string(),
            Some(_) => "未连接".to_string(),
            None => "初始化中".to_string(),
        }))
        .child(info_row("运行模式 / Profile", move || {
            store.status.with(|s| {
                s.as_ref()
                    .and_then(|snap| snap.runtime.as_ref())
                    .map(|rt| crate::shared::formatting::runtime_profile_label(rt.profile))
                    .unwrap_or_else(|| "-".to_string())
            })
        }))
        .child(info_row("会话代次 (Generation)", move || {
            store.status.with(|s| {
                s.as_ref()
                    .and_then(|snap| snap.runtime.as_ref())
                    .map(|rt| rt.generation.to_string())
                    .unwrap_or_else(|| "-".to_string())
            })
        }))
        .child(info_row("权威策略修订 (Policy Rev)", move || {
            store.status.with(|s| {
                s.as_ref()
                    .and_then(|snap| snap.runtime.as_ref())
                    .map(|rt| {
                        format!(
                            "{} (生效规则 {} 条)",
                            rt.policy_active_revision.unwrap_or(0),
                            rt.policy_effective_rules.unwrap_or(0)
                        )
                    })
                    .unwrap_or_else(|| "-".to_string())
            })
        }))
        .child(info_row("数据面状态", move || {
            store.status.with(|s| {
                s.as_ref()
                    .and_then(|snap| snap.runtime.as_ref())
                    .map(|rt| {
                        format!(
                            "protecting={} · core_ready={} · adapter={}",
                            rt.protection_running, rt.core_ready, rt.adapter_available
                        )
                    })
                    .unwrap_or_else(|| "-".to_string())
            })
        }))
        .child(info_row("策略命中 / 实际丢弃", move || {
            store.status.with(|s| {
                s.as_ref()
                    .and_then(|snap| snap.runtime.as_ref())
                    .map(|rt| {
                        format!(
                            "logical_hits={} · actual_drops={}",
                            rt.logical_hits.unwrap_or(0),
                            rt.actual_drops.unwrap_or(0)
                        )
                    })
                    .unwrap_or_else(|| "-".to_string())
            })
        }))
        .child(info_row("Root CT Fastpath", move || {
            store.status.with(|s| {
                s.as_ref()
                    .and_then(|snap| snap.runtime.as_ref())
                    .and_then(|rt| rt.ct_fastpath.as_ref())
                    .map(|cf| {
                        if cf.enabled {
                            format!(
                                "active · slot=0x{:08x} · epoch={}/{}",
                                cf.slot_mask, cf.epoch, cf.max_epoch
                            )
                        } else if let Some(reason) = cf.degraded_reason.as_deref() {
                            format!("disabled ({reason})")
                        } else {
                            "disabled".to_string()
                        }
                    })
                    .unwrap_or_else(|| "-".to_string())
            })
        }))
        .child(info_row("加密 DNS 状态", move || {
            match app.rules_snapshot() {
                Some(snap) => {
                    let summary = snap
                        .dns_spec
                        .as_ref()
                        .map(summarize_dns_config_spec)
                        .unwrap_or_else(|| summarize_dns_config_spec(&DnsConfigSpec::Off));
                    let applied = if snap.dns_spec_applied {
                        "已生效"
                    } else {
                        "已保存/待启动"
                    };
                    format!("{summary} ({applied})")
                }
                None => "-".to_string(),
            }
        }))
}

fn standard_mode_quick_card(app: Coordinator) -> impl IntoElement {
    let summary = computed(move || match app.rules_snapshot() {
        Some(snap) => inspect_standard_mode_v2(&snap.document_v2),
        None => inspect_standard_mode_v2(&RuleDocumentV2::empty()),
    });

    card()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    text(format!("标准规则模式 (v{STANDARD_PACK_VERSION})"))
                        .text_base()
                        .font_weight(FontWeight::BOLD)
                        .text_color(move || theme().foreground),
                )
                .child(
                    text(move || {
                        let s = summary.get();
                        if s.enabled {
                            format!(
                                "已启用 · {} · {} 域名",
                                s.installed_action
                                    .map(StandardRuleAction::label)
                                    .unwrap_or("已启用"),
                                s.installed_domains
                            )
                        } else {
                            format!("未启用 ({} 条内置低误报域名)", s.catalog_total_domains)
                        }
                    })
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(move || theme().primary),
                ),
        )
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(chip_button(
                    "拒绝 REJECT",
                    move || app.standard_action() == StandardRuleAction::Reject,
                    move || app.set_standard_action(StandardRuleAction::Reject),
                ))
                .child(chip_button(
                    "丢弃 DROP",
                    move || app.standard_action() == StandardRuleAction::Drop,
                    move || app.set_standard_action(StandardRuleAction::Drop),
                ))
                .child(chip_button(
                    "仅观察 SHADOW",
                    move || app.standard_action() == StandardRuleAction::Shadow,
                    move || app.set_standard_action(StandardRuleAction::Shadow),
                )),
        )
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(primary_button(
                    "一键启用 / 更新标准规则",
                    move || app.rules_busy(),
                    move || app.apply_standard_mode(app.standard_action()),
                ))
                .child(when(
                    move || summary.get().enabled,
                    move || {
                        secondary_button(
                            "关闭标准规则",
                            move || app.rules_busy(),
                            move || app.disable_standard_mode(),
                        )
                    },
                )),
        )
        .child(when(
            move || app.rules_feedback().is_some(),
            move || {
                text(move || app.rules_feedback().unwrap_or_default())
                    .text_xs()
                    .text_color(move || theme().muted_foreground)
            },
        ))
        .child(when(
            move || app.rules_error().is_some(),
            move || {
                text(move || {
                    app.rules_error()
                        .map(|e| e.display_text())
                        .unwrap_or_default()
                })
                .text_xs()
                .text_color(move || theme().destructive)
            },
        ))
}

fn lifecycle_controls_card(store: Store, app: Coordinator) -> impl IntoElement {
    let runtime_state = move || {
        store.status.with(|s| {
            s.as_ref()
                .and_then(|snap| snap.runtime.as_ref())
                .map(|rt| rt.state)
        })
    };

    card()
        .child(
            text("生命周期控制")
                .text_base()
                .font_weight(FontWeight::BOLD)
                .text_color(move || theme().foreground),
        )
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(primary_button(
                    "启动防护",
                    move || {
                        store.status_busy.get()
                            || matches!(
                                runtime_state(),
                                Some(RuntimeState::Running | RuntimeState::Starting)
                            )
                    },
                    move || store.run(app, Lifecycle::Start),
                ))
                .child(secondary_button(
                    "暂停拦截",
                    move || {
                        store.status_busy.get()
                            || !store.status.with(|s| {
                                s.as_ref()
                                    .and_then(|snap| snap.runtime.as_ref())
                                    .is_some_and(|rt| {
                                        rt.state == RuntimeState::Running && rt.protection_running
                                    })
                            })
                    },
                    move || store.run(app, Lifecycle::Pause),
                ))
                .child(secondary_button(
                    "恢复拦截",
                    move || {
                        store.status_busy.get()
                            || !store.status.with(|s| {
                                s.as_ref()
                                    .and_then(|snap| snap.runtime.as_ref())
                                    .is_some_and(crate::client::is_runtime_paused)
                            })
                    },
                    move || store.run(app, Lifecycle::Resume),
                ))
                .child(danger_button(
                    "停止防护",
                    move || {
                        store.status_busy.get()
                            || !store.status.with(|s| {
                                s.as_ref()
                                    .and_then(|snap| snap.runtime.as_ref())
                                    .is_some_and(|rt| {
                                        !matches!(rt.state, RuntimeState::Stopping)
                                            && (rt.state != RuntimeState::Stopped
                                                || crate::client::is_runtime_paused(rt))
                                    })
                            })
                    },
                    move || store.run(app, Lifecycle::Stop),
                )),
        )
        .child(when(
            move || store.status_feedback.with(Option::is_some),
            move || {
                text(move || store.status_feedback.get().unwrap_or_default())
                    .text_xs()
                    .text_color(move || theme().muted_foreground)
            },
        ))
}

fn profile_card(store: Store, selector: ProfileSelector) -> impl IntoElement {
    let mut choices = view().flex_row().flex_wrap().gap_2();
    for &option in selector.options {
        choices = choices.child(chip_button(
            option.label,
            move || store.profile.get() == Some(option),
            move || store.select_profile(option),
        ));
    }
    card()
        .child(
            text(selector.title)
                .text_base()
                .font_weight(FontWeight::BOLD)
                .text_color(move || theme().foreground),
        )
        .child(
            text(selector.description)
                .text_xs()
                .text_color(move || theme().muted_foreground),
        )
        .child(choices)
}
fn refresh_controls_card(store: Store, app: Coordinator) -> impl IntoElement {
    card()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    text("状态刷新")
                        .text_base()
                        .font_weight(FontWeight::BOLD)
                        .text_color(move || theme().foreground),
                )
                .child(secondary_button(
                    "立即刷新",
                    move || store.status_busy.get(),
                    move || app.refresh_status(),
                )),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    text(match app.context().refresh_interval {
                        Some(interval) => {
                            format!("定时自动刷新（有界 {}s 轮询）", interval.as_secs().max(1))
                        }
                        None => "定时自动刷新（已关闭）".to_string(),
                    })
                    .text_xs()
                    .text_color(move || theme().muted_foreground),
                )
                .child(
                    switch()
                        .checked(move || store.auto_refresh.get())
                        .on_change(move |val: &bool| store.auto_refresh.set(*val))
                        .accessibility_label("定时自动刷新")
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .track_class("w-10 h-6 rounded-full bg-input checked:bg-primary p-0.5")
                        .thumb_class("w-5 h-5 rounded-full bg-background checked:translate-x-4"),
                ),
        )
}
