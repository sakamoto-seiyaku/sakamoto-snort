//! Tab 1 (`状态开关`): Runtime health, fault alerts, start/pause/resume/stop,
//! Android-only Root/VPN profile switcher, manual & bounded periodic refresh.

use crate::store::{AndroidProfile, AppStore};
use crate::views::{card, chip_button, danger_button, info_row, primary_button, secondary_button};
use nsh_base::{switch, theme};
use nsh_core::prelude::*;
use sakamoto_control_ipc::RuntimeState;

pub fn status_tab(store: AppStore) -> impl IntoElement {
    scroll().flex_1().child(
        view()
            .p_4()
            .gap_3()
            .child(fault_alert_banner(store))
            .child(runtime_health_card(store))
            .child(lifecycle_controls_card(store))
            .child(when(
                move || store.platform.is_android(),
                move || android_profile_card(store),
            ))
            .child(refresh_controls_card(store)),
    )
}

fn fault_alert_banner(store: AppStore) -> impl IntoElement {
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
                .child(
                    view()
                        .flex_row()
                        .flex_wrap()
                        .gap_2()
                        .child(secondary_button(
                            "重新连接 / 刷新",
                            move || store.status_busy.get(),
                            move || store.reconnect_service(),
                        ))
                        .child(when(
                            move || {
                                store.platform.is_android()
                                    && store.status.with(|s| {
                                        s.as_ref()
                                            .and_then(|snap| snap.fault.as_ref())
                                            .is_some_and(|f| f.code == "notification_required")
                                    })
                            },
                            move || {
                                primary_button(
                                    "申请通知权限",
                                    move || false,
                                    move || {
                                        let _ = crate::config::request_host_action(
                                            "request_notification_permission",
                                        );
                                    },
                                )
                            },
                        ))
                        .child(when(
                            move || {
                                store.platform.is_android()
                                    && store.status.with(|s| {
                                        s.as_ref()
                                            .and_then(|snap| snap.fault.as_ref())
                                            .is_some_and(|f| f.code == "vpn_permission_required")
                                    })
                            },
                            move || {
                                primary_button(
                                    "申请 VPN 授权",
                                    move || false,
                                    move || {
                                        let _ = crate::config::request_host_action(
                                            "request_vpn_permission",
                                        );
                                    },
                                )
                            },
                        )),
                )
        },
    )
}

fn runtime_health_card(store: AppStore) -> impl IntoElement {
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
                                crate::ipc::runtime_state_label(&rt),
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
            Some(snap) if snap.connected => "Unix Socket 已连接".to_string(),
            Some(_) => "未连接".to_string(),
            None => "初始化中".to_string(),
        }))
        .child(info_row("运行模式 / Profile", move || {
            store.status.with(|s| {
                s.as_ref()
                    .and_then(|snap| snap.runtime.as_ref())
                    .map(|rt| crate::ipc::runtime_profile_label(rt.profile).to_string())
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
}

fn lifecycle_controls_card(store: AppStore) -> impl IntoElement {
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
                    move || store.trigger_start(),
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
                    move || store.trigger_pause(),
                ))
                .child(secondary_button(
                    "恢复拦截",
                    move || {
                        store.status_busy.get()
                            || !store.status.with(|s| {
                                s.as_ref()
                                    .and_then(|snap| snap.runtime.as_ref())
                                    .is_some_and(crate::ipc::is_runtime_paused)
                            })
                    },
                    move || store.trigger_resume(),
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
                                                || crate::ipc::is_runtime_paused(rt))
                                    })
                            })
                    },
                    move || store.trigger_stop(),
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

fn android_profile_card(store: AppStore) -> impl IntoElement {
    card()
        .child(
            text("Android 运行模式 (仅移动端)")
                .text_base()
                .font_weight(FontWeight::BOLD)
                .text_color(move || theme().foreground),
        )
        .child(
            text("Root 模式使用 KernelSU + NFQUEUE；VPN 模式使用本地 VpnService，免 Root 即可运行。")
                .text_xs()
                .text_color(move || theme().muted_foreground),
        )
        .child(
            view()
                .flex_row()
                .gap_2()
                .child(chip_button(
                    AndroidProfile::Root.label(),
                    move || store.android_profile.get() == AndroidProfile::Root,
                    move || store.set_android_profile(AndroidProfile::Root),
                ))
                .child(chip_button(
                    AndroidProfile::Vpn.label(),
                    move || store.android_profile.get() == AndroidProfile::Vpn,
                    move || store.set_android_profile(AndroidProfile::Vpn),
                )),
        )
}

fn refresh_controls_card(store: AppStore) -> impl IntoElement {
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
                    move || store.refresh_status(),
                )),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    text(match store.refresh_interval_ms {
                        Some(ms) => format!("定时自动刷新（有界 {}s 轮询）", (ms / 1000).max(1)),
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
