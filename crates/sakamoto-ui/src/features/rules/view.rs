//! Tab 2 (`规则管理`): VPP authoritative rules CRUD, revision & 256 limit,
//! explicit AlertDialog clear confirmation, App-level Network Gate, and
//! `sakamoto-standard-v1` preset pack safe merge.

use super::Store;
use super::{
    extract_network_gates, DirectRuleFields, ACTION_ALLOW, ACTION_DROP, DIRECTION_ANY,
    DIRECTION_INPUT, DIRECTION_OUTPUT, MAX_DOMAIN_ENTRIES, MAX_RULES, NETWORK_ANY, PROTOCOL_ANY,
    PROTOCOL_TCP, PROTOCOL_UDP,
};
use crate::app::Coordinator;
use crate::client::IpcErrorKind;
use crate::shared::widgets::{
    card, chip_button, danger_button, primary_button, secondary_button, styled_input,
};
use nsh_base::{alert_dialog, theme};
use nsh_core::prelude::*;
use sakamoto_control_ipc::NetworkContext;

pub fn rules_tab(store: Store, app: Coordinator) -> impl IntoElement {
    scroll().flex_1().child(
        view()
            .p_4()
            .gap_3()
            .child(revision_and_actions_card(store, app))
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
                    text("权威规则集 (VPP)")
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
                    None => "请点击“刷新规则”读取 VPP 权威规则".to_string(),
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
                    "应用标准规则包",
                    move || store.rules_busy.get(),
                    move || store.apply_standard_preset(app),
                ))
                .child(secondary_button(
                    "刷新规则",
                    move || store.rules_busy.get(),
                    move || store.refresh_rules(app),
                ))
                .child(danger_button(
                    "清空全部规则",
                    move || store.rules_busy.get(),
                    move || {
                        let dialog = alert_dialog()
                            .title("确认清空全部规则？")
                            .description(
                                "此操作将调用 rules.clear 清空 VPP 中保存的全部自定义规则与标准包（保留 DNS 配置），且不可撤销。",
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
                    "拦截 (DROP)",
                    move || store.form.with(|f| f.action == ACTION_DROP && !f.reject_action),
                    move || {
                        store.form.update(|f| {
                            f.action = ACTION_DROP;
                            f.reject_action = false;
                        });
                    },
                ))
                .child(chip_button(
                    "拒绝 (REJECT)",
                    move || store.form.with(|f| f.action == ACTION_DROP && f.reject_action),
                    move || {
                        store.form.update(|f| {
                            f.action = ACTION_DROP;
                            f.reject_action = true;
                        });
                    },
                ))
                .child(chip_button(
                    "允许 (ALLOW)",
                    move || store.form.with(|f| f.action == ACTION_ALLOW),
                    move || {
                        store.form.update(|f| {
                            f.action = ACTION_ALLOW;
                            f.reject_action = false;
                        });
                    },
                ))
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
                )),
        )
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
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
                ))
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
        .child(styled_input(
            move || store.form.with(|f| f.uid_text.clone()),
            "应用 UID（留空表示全部）",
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
                        "优先级（默认 100）",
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
                    let summary = DirectRuleFields::parse(&entry.definition)
                        .map(|f| f.summary_with_reject(entry.reject_action == Some(true)))
                        .unwrap_or_else(|_| entry.definition.clone());
                    (
                        format!(
                            "{idx}:{}:{}:{}:{:?}",
                            entry.name, entry.source, entry.definition, entry.reject_action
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
                text("当前无规则。可点击“新增规则”或“应用标准规则包”创建规则。")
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
            text("按应用 UID 控制 Wi-Fi / 移动数据 / VPN 联网权限，直接提交 rules.set_network_gate。")
                .text_xs()
                .text_color(move || theme().muted_foreground),
        )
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
                                "UID {} — Wi-Fi:{} · 移动数据:{} · VPN:{}",
                                gate.uid,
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
