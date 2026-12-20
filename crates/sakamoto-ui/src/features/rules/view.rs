//! Tab 2 (`规则管理`): VPP authoritative rules CRUD (ALLOW/DROP/REJECT/SHADOW),
//! curated `sakamoto-standard` rule mode card, App Directory UID picker,
//! explicit AlertDialog clear confirmation, and App-level Network Gate.

use super::Store;
use super::{
    extract_network_gates, inspect_standard_mode, DirectRuleFields, StandardRuleAction,
    ACTION_ALLOW, ACTION_DROP, DIRECTION_ANY, DIRECTION_INPUT, DIRECTION_OUTPUT,
    MAX_DOMAIN_ENTRIES, MAX_RULES, NETWORK_ANY, PROTOCOL_ANY, PROTOCOL_TCP, PROTOCOL_UDP,
    STANDARD_PACK_VERSION, UID_ANY,
};
use crate::app::Coordinator;
use crate::client::IpcErrorKind;
use crate::shared::widgets::{
    card, chip_button, danger_button, primary_button, secondary_button, styled_input,
};
use nsh_base::{alert_dialog, theme};
use nsh_core::prelude::*;
use sakamoto_control_ipc::{rule_observe_uid, NetworkContext};

pub fn rules_tab(store: Store, app: Coordinator) -> impl IntoElement {
    scroll().flex_1().child(
        view()
            .p_4()
            .gap_3()
            .child(revision_and_actions_card(store, app))
            .child(standard_mode_card(store, app))
            .child(rules_error_banner(store, app))
            .child(when(
                move || store.editor_open.get(),
                move || rule_editor_card(store, app),
            ))
            .child(rule_list_card(store, app))
            .child(network_gate_card(store, app)),
    )
}

fn revision_and_actions_card(store: Store, app: Coordinator) -> impl IntoElement {
    card()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    text("权威规则集 (SKIMG002)")
                        .text_base()
                        .font_weight(FontWeight::BOLD)
                        .text_color(move || theme().foreground),
                )
                .child(
                    text(move || {
                        store.rules.with(|r| match r {
                            Some(snap) => format!(
                                "{}/{MAX_RULES} 条 · 域名 {}/{MAX_DOMAIN_ENTRIES}",
                                snap.document.rules.len(),
                                snap.document.total_domain_entries()
                            ),
                            None => "未加载".to_string(),
                        })
                    })
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(move || theme().primary),
                ),
        )
        .child(
            text(move || {
                store.rules.with(|r| match r {
                    Some(snap) => format!(
                        "saved_revision={} · active_revision={} · generation={}",
                        snap.saved_revision, snap.active_revision, snap.generation
                    ),
                    None => "请点击“刷新规则”读取权威规则".to_string(),
                })
            })
            .text_xs()
            .text_color(move || theme().muted_foreground),
        )
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(primary_button(
                    "新增规则",
                    move || store.rules_busy.get(),
                    move || store.open_new_rule_editor(),
                ))
                .child(secondary_button(
                    "刷新规则",
                    move || store.rules_busy.get(),
                    move || store.refresh_rules(app),
                ))
                .child(secondary_button(
                    "刷新应用目录",
                    move || app.apps_busy(),
                    move || app.refresh_apps_catalog(true),
                ))
                .child(danger_button(
                    "清空全部规则",
                    move || store.rules_busy.get(),
                    move || {
                        let dialog = alert_dialog()
                            .title("确认清空全部规则？")
                            .description(
                                "此操作将调用 rules.clear 清空保存的全部自定义规则与标准规则包（保留 DNS 配置），且不可撤销。",
                            )
                            .cancel("cancel", "取消")
                            .destructive("clear", "确认清空")
                            .show();
                        app.spawn_task(async move {
                            if dialog
                                .await
                                .is_ok_and(|res| res.action.as_deref() == Some("clear"))
                            {
                                store.clear_all_rules(app);
                            }
                        });
                    },
                )),
        )
        .child(crate::shared::feedback::feedback(store.rules_feedback))
}

fn standard_mode_card(store: Store, app: Coordinator) -> impl IntoElement {
    let summary = computed(move || {
        store.rules.with(|r| match r {
            Some(snap) => inspect_standard_mode(&snap.document),
            None => inspect_standard_mode(&super::RuleDocument::empty()),
        })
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
                            let act = s
                                .installed_action
                                .map(StandardRuleAction::label)
                                .unwrap_or("已启用");
                            format!("已启用 · {act}")
                        } else {
                            "未启用".to_string()
                        }
                    })
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(move || theme().primary),
                ),
        )
        .child(
            text(move || {
                let s = summary.get();
                format!(
                    "内置低误报规则包：广告 {} · 遥测 {} · 追踪 {}（共 {} 条域名，不触碰主流登录/支付/系统更新/DNS 域名，且用户放行规则优先级更高）。",
                    s.catalog_ads, s.catalog_telemetry, s.catalog_tracking, s.catalog_total_domains
                )
            })
            .text_xs()
            .text_color(move || theme().muted_foreground),
        )
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(chip_button(
                    "拒绝 REJECT（推荐）",
                    move || store.standard_action.get() == StandardRuleAction::Reject,
                    move || store.standard_action.set(StandardRuleAction::Reject),
                ))
                .child(chip_button(
                    "丢弃 DROP",
                    move || store.standard_action.get() == StandardRuleAction::Drop,
                    move || store.standard_action.set(StandardRuleAction::Drop),
                ))
                .child(chip_button(
                    "仅观察 SHADOW",
                    move || store.standard_action.get() == StandardRuleAction::Shadow,
                    move || store.standard_action.set(StandardRuleAction::Shadow),
                )),
        )
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(primary_button(
                    "应用标准规则包",
                    move || store.rules_busy.get(),
                    move || store.apply_standard_mode(app, store.standard_action.get_untracked()),
                ))
                .child(when(
                    move || summary.get().enabled,
                    move || {
                        secondary_button(
                            "关闭标准规则",
                            move || store.rules_busy.get(),
                            move || store.disable_standard_mode(app),
                        )
                    },
                )),
        )
}

fn rules_error_banner(store: Store, app: Coordinator) -> impl IntoElement {
    when(
        move || store.rules_error.with(Option::is_some),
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
                        store.rules_error.with(|e| {
                            e.as_ref()
                                .map(|err| {
                                    if err.kind == IpcErrorKind::RevisionConflict {
                                        format!("版本修订冲突: {}", err.display_text())
                                    } else {
                                        format!("规则操作错误: {}", err.display_text())
                                    }
                                })
                                .unwrap_or_default()
                        })
                    })
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(move || theme().destructive),
                )
                .child(view().flex_row().gap_2().child(secondary_button(
                    "重新加载规则",
                    move || store.rules_busy.get(),
                    move || store.refresh_rules(app),
                )))
        },
    )
}

fn app_picker_chips(
    app: Coordinator,
    filter_sig: Signal<String>,
    selected_uid_fn: impl Fn() -> String + Copy + 'static,
    on_select: impl Fn(u32) + Copy + 'static,
) -> impl IntoElement {
    let matches = computed(move || {
        let q = filter_sig.get();
        app.matching_apps(&q, 12)
    });

    view()
        .gap_2()
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .child(
                    styled_input(
                        move || filter_sig.get(),
                        "搜索应用名 / 包名 / 用户名 / UID 快捷填入",
                        move |v: &str| filter_sig.set(v.to_owned()),
                    )
                    .flex_1(),
                )
                .child(
                    text(move || format!("已索引 {} 项", app.apps_total_count()))
                        .text_xs()
                        .text_color(move || theme().muted_foreground),
                ),
        )
        .child(when(
            move || app.apps_error().is_some(),
            move || {
                text(move || {
                    format!(
                        "应用目录暂不可用（可手动输入 UID）: {}",
                        app.apps_error().unwrap_or_default()
                    )
                })
                .text_xs()
                .text_color(move || theme().muted_foreground)
            },
        ))
        .child(
            view().flex_row().flex_wrap().gap_2().child(each(
                move || matches.get(),
                |item| {
                    format!(
                        "{}:{}:{}",
                        item.uid,
                        item.package.as_deref().unwrap_or(item.subject.as_str()),
                        item.label
                    )
                },
                move |item_sig, _| {
                    let item = item_sig.get_untracked();
                    let uid = item.uid;
                    let fallback = item.package.as_deref().unwrap_or(item.subject.as_str());
                    let chip_label = if !item.label.is_empty() && item.label != fallback {
                        format!("{} ({uid})", item.label)
                    } else {
                        format!("{fallback} ({uid})")
                    };
                    chip_button(
                        chip_label,
                        move || selected_uid_fn().trim().parse::<u32>().ok() == Some(uid),
                        move || on_select(uid),
                    )
                },
            )),
        )
}

fn rule_editor_card(store: Store, app: Coordinator) -> impl IntoElement {
    card()
        .child(
            text(move || match store.editor_index.get() {
                Some(idx) => format!("编辑规则 #{idx}"),
                None => "新增规则".to_string(),
            })
            .text_base()
            .font_weight(FontWeight::BOLD)
            .text_color(move || theme().foreground),
        )
        .child(styled_input(
            move || store.form.with(|f| f.name.clone()),
            "规则名称（必填，如 拦截广告端口）",
            move |v: &str| {
                store.form.update(|f| f.name = v.to_owned());
            },
        ))
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(chip_button(
                    "拒绝 (REJECT)",
                    move || {
                        store
                            .form
                            .with(|f| !f.shadow_mode && f.action == ACTION_DROP && f.reject_action)
                    },
                    move || {
                        store.form.update(|f| {
                            f.shadow_mode = false;
                            f.action = ACTION_DROP;
                            f.reject_action = true;
                        });
                    },
                ))
                .child(chip_button(
                    "拦截 (DROP)",
                    move || {
                        store
                            .form
                            .with(|f| !f.shadow_mode && f.action == ACTION_DROP && !f.reject_action)
                    },
                    move || {
                        store.form.update(|f| {
                            f.shadow_mode = false;
                            f.action = ACTION_DROP;
                            f.reject_action = false;
                        });
                    },
                ))
                .child(chip_button(
                    "允许 (ALLOW)",
                    move || store.form.with(|f| !f.shadow_mode && f.action == ACTION_ALLOW),
                    move || {
                        store.form.update(|f| {
                            f.shadow_mode = false;
                            f.action = ACTION_ALLOW;
                            f.reject_action = false;
                        });
                    },
                ))
                .child(chip_button(
                    "仅观察 (SHADOW)",
                    move || store.form.with(|f| f.shadow_mode),
                    move || {
                        store.form.update(|f| {
                            f.shadow_mode = true;
                            f.action = ACTION_DROP;
                            f.reject_action = false;
                        });
                    },
                )),
        )
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(chip_button(
                    "TCP",
                    move || store.form.with(|f| f.protocol == PROTOCOL_TCP),
                    move || store.form.update(|f| f.protocol = PROTOCOL_TCP),
                ))
                .child(chip_button(
                    "UDP",
                    move || store.form.with(|f| f.protocol == PROTOCOL_UDP),
                    move || store.form.update(|f| f.protocol = PROTOCOL_UDP),
                ))
                .child(chip_button(
                    "任意协议",
                    move || store.form.with(|f| f.protocol == PROTOCOL_ANY),
                    move || store.form.update(|f| f.protocol = PROTOCOL_ANY),
                ))
                .child(chip_button(
                    "出站",
                    move || store.form.with(|f| f.direction == DIRECTION_OUTPUT),
                    move || store.form.update(|f| f.direction = DIRECTION_OUTPUT),
                ))
                .child(chip_button(
                    "入站",
                    move || store.form.with(|f| f.direction == DIRECTION_INPUT),
                    move || store.form.update(|f| f.direction = DIRECTION_INPUT),
                ))
                .child(chip_button(
                    "双向",
                    move || store.form.with(|f| f.direction == DIRECTION_ANY),
                    move || store.form.update(|f| f.direction = DIRECTION_ANY),
                )),
        )
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(chip_button(
                    "全部网络",
                    move || store.form.with(|f| f.network_context == NETWORK_ANY),
                    move || store.form.update(|f| f.network_context = NETWORK_ANY),
                ))
                .child(chip_button(
                    "Wi-Fi",
                    move || store.form.with(|f| f.network_context == 1),
                    move || store.form.update(|f| f.network_context = 1),
                ))
                .child(chip_button(
                    "移动数据",
                    move || store.form.with(|f| f.network_context == 2),
                    move || store.form.update(|f| f.network_context = 2),
                ))
                .child(chip_button(
                    "VPN",
                    move || store.form.with(|f| f.network_context == 4),
                    move || store.form.update(|f| f.network_context = 4),
                )),
        )
        .child(app_picker_chips(
            app,
            store.editor_app_filter,
            move || store.form.with(|f| f.uid_text.clone()),
            move |uid| store.form.update(|f| f.uid_text = uid.to_string()),
        ))
        .child(styled_input(
            move || store.form.with(|f| f.uid_text.clone()),
            "应用 UID（留空表示全部应用）",
            move |v: &str| {
                store.form.update(|f| f.uid_text = v.to_owned());
            },
        ))
        .child(styled_input(
            move || store.form.with(|f| f.dst_cidr.clone()),
            "目标 IP 或 CIDR（如 * 或 93.184.216.34/32）",
            move |v: &str| {
                store.form.update(|f| f.dst_cidr = v.to_owned());
            },
        ))
        .child(
            view()
                .flex_row()
                .gap_2()
                .child(
                    styled_input(
                        move || store.form.with(|f| f.dport_text.clone()),
                        "目标端口（如 443 或 80-443）",
                        move |v: &str| {
                            store.form.update(|f| f.dport_text = v.to_owned());
                        },
                    )
                    .flex_1(),
                )
                .child(
                    styled_input(
                        move || store.form.with(|f| f.priority_text.clone()),
                        "优先级（默认 100，越小越优先）",
                        move |v: &str| {
                            store.form.update(|f| f.priority_text = v.to_owned());
                        },
                    )
                    .flex_1(),
                ),
        )
        .child(
            view()
                .flex_row()
                .gap_2()
                .child(primary_button(
                    "保存规则",
                    move || store.rules_busy.get(),
                    move || store.submit_rule_editor(app),
                ))
                .child(secondary_button(
                    "取消编辑",
                    move || false,
                    move || store.close_rule_editor(),
                )),
        )
}

fn rule_list_card(store: Store, app: Coordinator) -> impl IntoElement {
    let rows = computed(move || {
        store.rules.with(|r| match r {
            Some(snap) => snap
                .document
                .rules
                .iter()
                .enumerate()
                .map(|(idx, entry)| {
                    let observe_uid = rule_observe_uid(&snap.document, idx);
                    let summary = DirectRuleFields::parse(&entry.definition)
                        .map(|f| {
                            let base = f.summary_with_reject(entry.reject_action == Some(true));
                            let target_uid = observe_uid.unwrap_or(f.uid);
                            let app_tag = if target_uid == UID_ANY {
                                String::new()
                            } else {
                                format!(" · {}", app.uid_display_label(target_uid))
                            };
                            if let Some(obs) = observe_uid {
                                let scope = if obs == UID_ANY {
                                    "全部应用".to_string()
                                } else {
                                    app.uid_display_label(obs)
                                };
                                // Strip underlying `DROP | 全部UID | ` prefix so SHADOW rules never display as DROP.
                                let tail = base
                                    .split_once(" | ")
                                    .and_then(|(_, rest)| rest.split_once(" | "))
                                    .map(|(_, rest)| rest)
                                    .unwrap_or(base.as_str());
                                format!("SHADOW | {scope} | {tail}")
                            } else {
                                format!("{base}{app_tag}")
                            }
                        })
                        .unwrap_or_else(|_| entry.definition.clone());
                    (
                        format!(
                            "{idx}:{}:{}:{}:{:?}:{:?}:{}",
                            entry.name,
                            entry.source,
                            entry.definition,
                            entry.reject_action,
                            observe_uid,
                            summary
                        ),
                        idx,
                        entry.name.clone(),
                        entry.source.clone(),
                        summary,
                    )
                })
                .collect::<Vec<_>>(),
            None => Vec::new(),
        })
    });

    card()
        .child(
            text("当前规则列表")
                .text_base()
                .font_weight(FontWeight::BOLD)
                .text_color(move || theme().foreground),
        )
        .child(when(
            move || rows.with(Vec::is_empty),
            move || {
                text("当前无规则。可点击“新增规则”或一键启用“标准规则模式”。")
                    .text_xs()
                    .text_color(move || theme().muted_foreground)
            },
        ))
        .child(each(
            move || rows.get(),
            |item| item.0.clone(),
            move |item, _| {
                let (_, idx, name, source, summary) = item.get_untracked();
                view()
                    .p_3()
                    .gap_2()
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
                                text(format!("#{idx} {name}"))
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(move || theme().foreground),
                            )
                            .child(
                                text(source)
                                    .text_xs()
                                    .text_color(move || theme().muted_foreground),
                            ),
                    )
                    .child(
                        text(summary)
                            .text_xs()
                            .text_color(move || theme().muted_foreground),
                    )
                    .child(
                        view()
                            .flex_row()
                            .gap_2()
                            .child(secondary_button(
                                format!("编辑 #{idx}"),
                                move || store.rules_busy.get(),
                                move || store.open_edit_rule_editor(idx),
                            ))
                            .child(danger_button(
                                format!("删除 #{idx}"),
                                move || store.rules_busy.get(),
                                move || store.delete_rule_at(app, idx),
                            )),
                    )
            },
        ))
}

fn network_gate_card(store: Store, app: Coordinator) -> impl IntoElement {
    let gates = computed(move || {
        store.rules.with(|r| match r {
            Some(snap) => extract_network_gates(&snap.document),
            None => Vec::new(),
        })
    });

    card()
        .child(
            text("应用级网络门控 (Network Gate)")
                .text_base()
                .font_weight(FontWeight::BOLD)
                .text_color(move || theme().foreground),
        )
        .child(
            text("从应用目录选择或直接输入 UID，按 Wi-Fi / 移动数据 / VPN 控制应用联网权限。")
                .text_xs()
                .text_color(move || theme().muted_foreground),
        )
        .child(app_picker_chips(
            app,
            store.gate_app_filter,
            move || store.gate_uid.get(),
            move |uid| store.gate_uid.set(uid.to_string()),
        ))
        .child(styled_input(
            move || store.gate_uid.get(),
            "目标应用 UID（例如 10042）",
            move |v: &str| store.gate_uid.set(v.to_owned()),
        ))
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(danger_button(
                    "阻止 Wi-Fi",
                    move || store.rules_busy.get(),
                    move || {
                        store.apply_network_gate(
                            app,
                            store.gate_uid.get_untracked(),
                            NetworkContext::Wifi,
                            true,
                        )
                    },
                ))
                .child(secondary_button(
                    "放行 Wi-Fi",
                    move || store.rules_busy.get(),
                    move || {
                        store.apply_network_gate(
                            app,
                            store.gate_uid.get_untracked(),
                            NetworkContext::Wifi,
                            false,
                        )
                    },
                ))
                .child(danger_button(
                    "阻止移动数据",
                    move || store.rules_busy.get(),
                    move || {
                        store.apply_network_gate(
                            app,
                            store.gate_uid.get_untracked(),
                            NetworkContext::Mobile,
                            true,
                        )
                    },
                ))
                .child(secondary_button(
                    "放行移动数据",
                    move || store.rules_busy.get(),
                    move || {
                        store.apply_network_gate(
                            app,
                            store.gate_uid.get_untracked(),
                            NetworkContext::Mobile,
                            false,
                        )
                    },
                ))
                .child(danger_button(
                    "阻止 VPN",
                    move || store.rules_busy.get(),
                    move || {
                        store.apply_network_gate(
                            app,
                            store.gate_uid.get_untracked(),
                            NetworkContext::Vpn,
                            true,
                        )
                    },
                ))
                .child(secondary_button(
                    "放行 VPN",
                    move || store.rules_busy.get(),
                    move || {
                        store.apply_network_gate(
                            app,
                            store.gate_uid.get_untracked(),
                            NetworkContext::Vpn,
                            false,
                        )
                    },
                )),
        )
        .child(crate::shared::feedback::feedback(store.gate_feedback))
        .child(each(
            move || gates.get(),
            |g| g.uid,
            move |g, _| {
                view()
                    .p_2()
                    .rounded(move || theme().radius)
                    .bg(move || theme().background)
                    .child(
                        text(move || {
                            let gate = g.get();
                            format!(
                                "{} — Wi-Fi:{} · 移动数据:{} · VPN:{}",
                                app.uid_display_label(gate.uid),
                                if gate.wifi_blocked { "已阻止" } else { "放行" },
                                if gate.mobile_blocked { "已阻止" } else { "放行" },
                                if gate.vpn_blocked { "已阻止" } else { "放行" },
                            )
                        })
                        .text_xs()
                        .text_color(move || theme().foreground),
                    )
            },
        ))
}
