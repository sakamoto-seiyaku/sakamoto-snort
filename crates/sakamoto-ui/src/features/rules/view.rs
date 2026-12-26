//! Tab 2 (`规则管理`): VPP authoritative rules CRUD (ALLOW/DROP/REJECT/SHADOW),
//! curated `sakamoto-standard` rule mode card, App Directory UID picker,
//! explicit AlertDialog clear confirmation, and App-level Network Gate.

use super::Store;
use super::{
    extract_network_gates, StandardRuleAction, ACTION_ALLOW, ACTION_DROP, DIRECTION_ANY,
    DIRECTION_INPUT, DIRECTION_OUTPUT, MAX_DOMAIN_ENTRIES, MAX_RULES, NETWORK_ANY, PROTOCOL_ANY,
    PROTOCOL_TCP, PROTOCOL_UDP, STANDARD_PACK_VERSION,
};
use crate::app::Coordinator;
use crate::client::IpcErrorKind;
use crate::shared::widgets::{
    card, chip_button, danger_button, primary_button, secondary_button, styled_input,
};
use nsh_base::{alert_dialog, theme};
use nsh_core::prelude::*;
use sakamoto_control_ipc::{
    inspect_standard_mode_v2, NetworkContext, RuleActionV2, RuleDirectionV2, RuleDocumentV2,
    TransportProtocolV2,
};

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
                                snap.document_v2.rules.len(),
                                snap.document_v2.total_domain_entries()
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
            Some(snap) => inspect_standard_mode_v2(&snap.document_v2),
            None => inspect_standard_mode_v2(&RuleDocumentV2::empty()),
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
                .document_v2
                .rules
                .iter()
                .enumerate()
                .map(|(idx, rule)| {
                    let action_str = if rule.observe {
                        "SHADOW"
                    } else {
                        match rule.action {
                            RuleActionV2::Allow => "ALLOW",
                            RuleActionV2::Block => "DROP",
                            RuleActionV2::Reject => "REJECT",
                        }
                    };
                    let current_platform = sakamoto_control_ipc::TargetPlatform::current();
                    let subject_str = match rule.subject.as_deref() {
                        None => "全部主体".to_string(),
                        Some(s) => {
                            let label = match (
                                current_platform,
                                sakamoto_control_ipc::subject::parse_subject(s),
                            ) {
                                (
                                    sakamoto_control_ipc::TargetPlatform::Android,
                                    Ok(sakamoto_control_ipc::subject::ParsedSubject::AndroidUid(u)),
                                )
                                | (
                                    sakamoto_control_ipc::TargetPlatform::Linux,
                                    Ok(sakamoto_control_ipc::subject::ParsedSubject::LinuxUid(u)),
                                ) => app.uid_display_label(u),
                                _ => s.to_string(),
                            };
                            if rule.foreign_platform_inactive {
                                format!("{label} [异构未激活]")
                            } else {
                                label
                            }
                        }
                    };
                    let proto_str = match rule.transport.unwrap_or(TransportProtocolV2::Any) {
                        TransportProtocolV2::Any => "ANY",
                        TransportProtocolV2::Tcp => "TCP",
                        TransportProtocolV2::Udp => "UDP",
                        TransportProtocolV2::Icmp => "ICMP",
                        TransportProtocolV2::Icmpv6 => "ICMPv6",
                        TransportProtocolV2::Raw(_) => "RAW",
                    };
                    let dir_str = match rule.direction {
                        RuleDirectionV2::Any => "双向",
                        RuleDirectionV2::Inbound => "入站",
                        RuleDirectionV2::Outbound => "出站",
                        RuleDirectionV2::Forward => "转发",
                    };
                    let dst_str = rule
                        .dst_ip_selector
                        .as_ref()
                        .and_then(|s| s.cidrs.first().or_else(|| s.list_names.first()))
                        .map(String::as_str)
                        .unwrap_or("*");
                    let port_str = rule
                        .dst_ports
                        .first()
                        .map(|p| {
                            if p.start == p.end {
                                format!(":{}", p.start)
                            } else {
                                format!(":{}-{}", p.start, p.end)
                            }
                        })
                        .unwrap_or_default();
                    let mut extras = Vec::new();
                    if !rule.l7_protocols.is_empty() {
                        extras.push(format!("L7={}", rule.l7_protocols.join("|")));
                    }
                    if let Some(ds) = &rule.domain_selector {
                        if !ds.list_names.is_empty() {
                            extras.push(format!("域名表={}", ds.list_names.join(",")));
                        }
                        if !ds.domains.is_empty() {
                            extras.push(format!("域名={}条", ds.domains.len()));
                        }
                        if ds.sni_absent {
                            extras.push("无SNI".to_string());
                        }
                    }
                    let extra_suffix = if extras.is_empty() {
                        String::new()
                    } else {
                        format!(" · {}", extras.join(" · "))
                    };
                    let summary = format!(
                        "{action_str} | {subject_str} | {proto_str} {dir_str} {dst_str}{port_str} | prio={}{extra_suffix}",
                        rule.priority
                    );
                    (
                        format!(
                            "{idx}:{}:{}:{:?}:{}:{}",
                            rule.name,
                            rule.source,
                            rule.subject,
                            rule.observe,
                            summary
                        ),
                        idx,
                        rule.name.clone(),
                        rule.source.clone(),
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
            Some(snap) => {
                if !snap.document_v2.network_gates.is_empty() {
                    let mut by_uid: std::collections::BTreeMap<u32, crate::features::rules::NetworkGateSummary> =
                        std::collections::BTreeMap::new();
                    let current_platform = sakamoto_control_ipc::TargetPlatform::current();
                    for g in &snap.document_v2.network_gates {
                        if !g.blocked || g.foreign_platform_inactive {
                            continue;
                        }
                        let uid = match (
                            current_platform,
                            sakamoto_control_ipc::subject::parse_subject(&g.subject),
                        ) {
                            (
                                sakamoto_control_ipc::TargetPlatform::Android,
                                Ok(sakamoto_control_ipc::subject::ParsedSubject::AndroidUid(u)),
                            )
                            | (
                                sakamoto_control_ipc::TargetPlatform::Linux,
                                Ok(sakamoto_control_ipc::subject::ParsedSubject::LinuxUid(u)),
                            ) => u,
                            _ => continue,
                        };
                        let entry = by_uid.entry(uid).or_insert_with(|| crate::features::rules::NetworkGateSummary {
                            uid,
                            wifi_blocked: false,
                            mobile_blocked: false,
                            vpn_blocked: false,
                        });
                        match g.network_context {
                            sakamoto_control_ipc::NetworkContext::Wifi => entry.wifi_blocked = true,
                            sakamoto_control_ipc::NetworkContext::Mobile => entry.mobile_blocked = true,
                            sakamoto_control_ipc::NetworkContext::Vpn => entry.vpn_blocked = true,
                        }
                    }
                    by_uid.into_values().collect()
                } else {
                    extract_network_gates(&snap.document)
                }
            }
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
