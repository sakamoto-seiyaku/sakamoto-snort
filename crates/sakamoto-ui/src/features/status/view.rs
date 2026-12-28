use super::{actions::Lifecycle, Store};
use crate::client::IpcErrorKind;
use crate::navigation::AppTab;
use crate::shared::formatting::format_forward_hook_state;
use crate::shared::widgets::{
    badge, card, chip_button, danger_button, info_row, primary_button, secondary_button, BadgeTone,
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
        .child(protection_degraded_banner(store, app))
        .child(fault_alert_banner(store, app))
        .child(runtime_health_card(store, app))
        .child(v3_posture_overview_card(store, app))
        .child(lifecycle_controls_card(store, app))
        .child(standard_mode_quick_card(app));
    if let Some(selector) = app.context().capabilities.selector {
        body = body.child(profile_card(store, selector));
    }
    scroll()
        .flex_1()
        .child(body.child(refresh_controls_card(store, app)))
}

fn protection_degraded_banner(store: Store, app: Coordinator) -> impl IntoElement {
    let alert_sig = computed(move || {
        store
            .status
            .with(|s| s.as_ref().and_then(|snap| snap.protection_degraded.clone()))
    });

    when(
        move || alert_sig.with(Option::is_some),
        move || {
            view()
                .p_3()
                .gap_2()
                .rounded(move || theme().radius)
                .border_1()
                .border_color(move || theme().destructive)
                .bg(move || theme().card)
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .flex_wrap()
                        .gap_2()
                        .child(
                            text("防护已降级 (Protection Degraded)")
                                .text_sm()
                                .font_weight(FontWeight::BOLD)
                                .text_color(move || theme().destructive),
                        )
                        .child(badge("需关注", BadgeTone::Danger)),
                )
                .child(
                    text(move || {
                        alert_sig
                            .get()
                            .map(|a| a.reasons.join("\n• "))
                            .map(|s| format!("• {s}"))
                            .unwrap_or_default()
                    })
                    .text_xs()
                    .text_color(move || theme().foreground),
                )
                .child(
                    text(move || {
                        alert_sig
                            .get()
                            .map(|a| {
                                format!(
                                    "队列溢出累计: {} 次 · 重组超预算 Fail-Closed 拦截: {} 次",
                                    a.queue_overflow_count, a.reassembly_fail_closed_drops
                                )
                            })
                            .unwrap_or_default()
                    })
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(move || theme().muted_foreground),
                )
                .child(
                    view()
                        .flex_row()
                        .flex_wrap()
                        .gap_2()
                        .child(secondary_button(
                            "立即刷新状态",
                            move || store.busy(),
                            move || app.refresh_status(),
                        ))
                        .child(secondary_button(
                            "前往设置与诊断",
                            move || false,
                            move || app.select_tab(AppTab::Settings),
                        )),
                )
        },
    )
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

/// Suppress the generic `health == "degraded"` (`runtime_degraded`) fault banner
/// whenever the richer Decision 2B `protection_degraded_banner` is already active,
/// while keeping unrelated faults (missing permissions, daemon offline, etc.) visible.
pub(crate) fn should_show_fault_alert_banner(snap: &crate::client::StatusSnapshot) -> bool {
    match snap.fault.as_ref() {
        None => false,
        Some(fault) => !(snap.protection_degraded.is_some()
            && matches!(
                fault.code.as_str(),
                crate::client::FAULT_CODE_RUNTIME_DEGRADED | "degraded"
            )),
    }
}

fn fault_alert_banner(store: Store, app: Coordinator) -> impl IntoElement {
    when(
        move || {
            store
                .status
                .with(|s| s.as_ref().is_some_and(should_show_fault_alert_banner))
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
        .child(info_row("队列溢出 / 重组 Fail-Closed 拦截", move || {
            store.status.with(|s| {
                s.as_ref()
                    .and_then(|snap| snap.runtime.as_ref())
                    .map(|rt| {
                        let overflow = rt.queue_overflow_count.unwrap_or(0);
                        let overflow_obs = rt.queue_overflow_observed.unwrap_or(false);
                        let reassembly = rt.reassembly_fail_closed_drops.unwrap_or(0);
                        let overflow_label = if overflow > 0 || overflow_obs {
                            format!("queue_overflow={overflow} [告警]")
                        } else {
                            "queue_overflow=0".to_string()
                        };
                        let reassembly_label = if reassembly > 0 {
                            format!("reassembly_fail_closed_drops={reassembly} [已拦截]")
                        } else {
                            "reassembly_fail_closed_drops=0".to_string()
                        };
                        format!("{overflow_label} · {reassembly_label}")
                    })
                    .unwrap_or_else(|| "-".to_string())
            })
        }))
        .child(when(
            move || {
                store.status.with(|s| {
                    s.as_ref().and_then(|snap| snap.runtime.as_ref()).is_some_and(|rt| {
                        rt.queue_overflow_observed.unwrap_or(false)
                            || rt.queue_overflow_count.unwrap_or(0) > 0
                            || rt.reassembly_fail_closed_drops.unwrap_or(0) > 0
                    })
                })
            },
            move || {
                view()
                    .flex_row()
                    .flex_wrap()
                    .gap_2()
                    .child(when(
                        move || {
                            store.status.with(|s| {
                                s.as_ref().and_then(|snap| snap.runtime.as_ref()).is_some_and(|rt| {
                                    rt.queue_overflow_observed.unwrap_or(false)
                                        || rt.queue_overflow_count.unwrap_or(0) > 0
                                })
                            })
                        },
                        move || {
                            badge(
                                move || {
                                    let count = store.status.with(|s| {
                                        s.as_ref()
                                            .and_then(|snap| snap.runtime.as_ref())
                                            .and_then(|rt| rt.queue_overflow_count)
                                            .unwrap_or(0)
                                    });
                                    format!("数据面队列溢出 {count} 次")
                                },
                                BadgeTone::Danger,
                            )
                        },
                    ))
                    .child(when(
                        move || {
                            store.status.with(|s| {
                                s.as_ref()
                                    .and_then(|snap| snap.runtime.as_ref())
                                    .is_some_and(|rt| rt.reassembly_fail_closed_drops.unwrap_or(0) > 0)
                            })
                        },
                        move || {
                            badge(
                                move || {
                                    let count = store.status.with(|s| {
                                        s.as_ref()
                                            .and_then(|snap| snap.runtime.as_ref())
                                            .and_then(|rt| rt.reassembly_fail_closed_drops)
                                            .unwrap_or(0)
                                    });
                                    format!("重组/SNI 超预算 Fail-Closed 拦截 {count} 次")
                                },
                                BadgeTone::Warning,
                            )
                        },
                    ))
            },
        ))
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
        .child(info_row("加密 DNS 状态", move || match app.rules_snapshot() {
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
        }))
}

fn v3_posture_overview_card(store: Store, app: Coordinator) -> impl IntoElement {
    card()
        .child(
            text("V3 运行态势概览")
                .text_base()
                .font_weight(FontWeight::BOLD)
                .text_color(move || theme().foreground),
        )
        .child(info_row("活跃规则与标准防护包", move || {
            match app.rules_snapshot() {
                Some(snap) => {
                    let active = snap.active_rule_count();
                    let foreign = snap.foreign_rule_count();
                    let std_summary = inspect_standard_mode_v2(&snap.document_v2);
                    let std_text = if std_summary.enabled {
                        format!(
                            "标准包已启用（{} · {} 条域名）",
                            std_summary
                                .installed_action
                                .map(StandardRuleAction::label)
                                .unwrap_or("已启用"),
                            std_summary.installed_domains
                        )
                    } else {
                        "标准包未启用".to_string()
                    };
                    if foreign > 0 {
                        format!("活跃 {active} 条（异平台保留 {foreign} 条）· {std_text}")
                    } else {
                        format!("活跃 {active} 条 · {std_text}")
                    }
                }
                None => "等待规则快照…".to_string(),
            }
        }))
        .child(info_row("加密 DNS 连接复用 / 关联执法", move || {
            match app.rules_snapshot() {
                Some(snap) => {
                    let transport_summary = match snap.dns_spec.as_ref() {
                        Some(DnsConfigSpec::Program { endpoints, .. }) => {
                            let has_encrypted = endpoints.iter().any(|e| {
                                matches!(
                                    e.transport,
                                    sakamoto_control_ipc::DnsTransport::Dot
                                        | sakamoto_control_ipc::DnsTransport::Doh
                                )
                            });
                            match (has_encrypted, snap.dns_spec_applied) {
                                (true, true) => "DoT/DoH 长连接复用已激活",
                                (true, false) => "DoT/DoH 已配置（待启动生效）",
                                (false, true) => "自定义多上游 DNS 代理已激活",
                                (false, false) => "自定义多上游 DNS 已配置（待启动生效）",
                            }
                        }
                        Some(DnsConfigSpec::SimpleUdp { .. }) => {
                            if snap.dns_spec_applied {
                                "自定义 UDP DNS 代理已激活"
                            } else {
                                "自定义 UDP DNS 已配置（待启动）"
                            }
                        }
                        Some(DnsConfigSpec::Off) | None => "系统默认解析器",
                    };
                    let assoc = if snap.dns_assoc_enforcement_enabled {
                        "DNS-IP 关联执法：已开启"
                    } else {
                        "DNS-IP 关联执法：默认关闭"
                    };
                    format!("{transport_summary} · {assoc}")
                }
                None => "-".to_string(),
            }
        }))
        .child(info_row("热点 / 网关转发防护", move || {
            let (profile, rt_enabled, hook_state) = store.status.with(|s| {
                s.as_ref()
                    .and_then(|snap| snap.runtime.as_ref())
                    .map(|rt| {
                        (
                            Some(rt.profile),
                            rt.forward_protection_enabled,
                            rt.forward_hook_state.clone(),
                        )
                    })
                    .unwrap_or((None, None, None))
            });
            let enabled = rt_enabled
                .or_else(|| app.rules_snapshot().map(|s| s.forward_protection_enabled))
                .unwrap_or(false);
            format_forward_hook_state(enabled, hook_state.as_deref(), profile)
        }))
        .child(info_row("超预算防绕过 (Fail-Closed)", move || {
            let enabled = store
                .status
                .with(|s| {
                    s.as_ref()
                        .and_then(|snap| snap.runtime.as_ref())
                        .and_then(|rt| rt.over_budget_fail_closed)
                })
                .or_else(|| app.rules_snapshot().map(|s| s.over_budget_fail_closed))
                .unwrap_or(true);
            if enabled {
                "已开启（默认：严格拦截超预算分片 / TLS ClientHello）".to_string()
            } else {
                "已关闭（放行超预算流量但绝不晋升 Fastpath）".to_string()
            }
        }))
        .child(info_row("Resource Scope 限速与配额", move || {
            let scope_rules = app
                .rules_snapshot()
                .map(|s| s.resource_scope_rule_count())
                .unwrap_or(0);
            let drops = store.status.with(|s| {
                s.as_ref()
                    .and_then(|snap| snap.runtime.as_ref())
                    .and_then(|rt| rt.actual_drops)
                    .unwrap_or(0)
            });
            format!("活跃限流规则 {scope_rules} 条 · 运行期累计拦截 {drops} 次")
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
        .child(crate::shared::feedback::conflict_resync_action(
            move || {
                app.rules_error()
                    .is_some_and(|e| e.kind == IpcErrorKind::RevisionConflict)
            },
            move || app.rules_busy(),
            move || app.resync_after_conflict(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{StatusSnapshot, FAULT_CODE_RUNTIME_DEGRADED};
    use crate::{PermissionRequirement, UiCapabilities};

    fn test_caps() -> UiCapabilities {
        static PERMS: [PermissionRequirement; 1] = [PermissionRequirement {
            code: "root_authorization_required",
            title: "缺少 Root 授权",
            guidance: "请在 KernelSU 中授予超级用户权限。",
            matches_message: None,
            prompt: None,
        }];
        UiCapabilities {
            host_name: "Linux",
            description: "test",
            endpoint: "/run/sakamoto/control.sock".into(),
            connected_label: "connected",
            unavailable_guidance: "unavailable",
            fault_guidance: "fault",
            health_ping: true,
            reconnect: None,
            selector: None,
            permissions: &PERMS,
        }
    }

    #[test]
    fn fault_alert_banner_suppresses_duplicate_degraded_when_2b_banner_active() {
        let caps = test_caps();

        // 1. Production projection: health="degraded" + protection_degraded=Some(true)
        //    emits fault.code == "runtime_degraded"; duplicate generic fault banner MUST be suppressed.
        let mut status = sakamoto_control_ipc::ControlRuntimeStatus::stopped(
            sakamoto_control_ipc::Platform::Linux,
            sakamoto_control_ipc::RuntimeProfile::LinuxHost,
            1,
        );
        status.state = RuntimeState::Running;
        status.health = "degraded".into();
        status.protection_degraded = Some(true);
        status.protection_degraded_summary = Some("queue_overflow=3".into());
        status.queue_overflow_observed = Some(true);
        status.queue_overflow_count = Some(3);
        let snap = StatusSnapshot::from_runtime(status.clone(), &caps);
        assert_eq!(
            snap.fault.as_ref().map(|f| f.code.as_str()),
            Some(FAULT_CODE_RUNTIME_DEGRADED)
        );
        assert!(snap.protection_degraded.is_some());
        assert!(
            !should_show_fault_alert_banner(&snap),
            "duplicate runtime_degraded banner must be suppressed while 2B banner is active"
        );

        // 2. health="degraded" WITHOUT 2B protection_degraded banner: generic degraded banner MUST show.
        let mut non_2b_degraded = status.clone();
        non_2b_degraded.protection_degraded = Some(false);
        non_2b_degraded.protection_degraded_summary = None;
        non_2b_degraded.queue_overflow_observed = Some(false);
        non_2b_degraded.queue_overflow_count = Some(0);
        let snap_non_2b = StatusSnapshot::from_runtime(non_2b_degraded, &caps);
        assert!(snap_non_2b.protection_degraded.is_none());
        assert_eq!(
            snap_non_2b.fault.as_ref().map(|f| f.code.as_str()),
            Some(FAULT_CODE_RUNTIME_DEGRADED)
        );
        assert!(should_show_fault_alert_banner(&snap_non_2b));

        // 3. Non-degraded critical fault (e.g., missing root permission) stays visible even when 2B banner is active.
        let mut perm_fault = status;
        perm_fault.error_code = Some("root_authorization_required".into());
        let snap_perm = StatusSnapshot::from_runtime(perm_fault, &caps);
        assert!(snap_perm.protection_degraded.is_some());
        assert_eq!(
            snap_perm.fault.as_ref().map(|f| f.code.as_str()),
            Some("root_authorization_required")
        );
        assert!(should_show_fault_alert_banner(&snap_perm));
    }
}
