//! Tab 3 (`规则管理`): V3 structured rule builder (`RuleDocumentV2` / `PolicyRuleV2`),
//! curated `sakamoto-standard` rule mode card, canonical subject Network Gate,
//! foreign-platform preservation indicators, and explicit clear confirmation.

use super::editor_view::rule_editor_card;
use super::gate_view::network_gate_card;
use super::Store;
use super::{StandardRuleAction, MAX_DOMAIN_ENTRIES, MAX_RULES, STANDARD_PACK_VERSION};
use crate::app::Coordinator;
use crate::client::IpcErrorKind;
use crate::shared::formatting::{
    direction_v2_label, format_l7_protocol_badge, format_resource_scope_summary,
    is_subject_foreign_for_current_platform,
};
use crate::shared::widgets::{
    badge, card, chip_button, danger_button, primary_button, secondary_button, BadgeTone,
};
use nsh_base::{alert_dialog, theme};
use nsh_core::prelude::*;
use sakamoto_control_ipc::{
    inspect_standard_mode_v2, RuleActionV2, RuleDocumentV2, TransportProtocolV2,
};
use std::collections::BTreeMap;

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
                .flex_wrap()
                .gap_2()
                .child(
                    text("权威规则集 (SKIMG002)")
                        .text_base()
                        .font_weight(FontWeight::BOLD)
                        .text_color(move || theme().foreground),
                )
                .child(
                    text(move || {
                        store.rules.with(|r| match r {
                            Some(snap) => {
                                let foreign = snap.foreign_rule_count();
                                let foreign_note = if foreign > 0 {
                                    format!(" · 异平台保留 {foreign}")
                                } else {
                                    String::new()
                                };
                                format!(
                                    "{}/{MAX_RULES} 条 · 域名 {}/{MAX_DOMAIN_ENTRIES}{foreign_note}",
                                    snap.document_v2.rules.len(),
                                    snap.document_v2.total_domain_entries()
                                )
                            }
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
    let is_conflict = move || {
        store.rules_error.with(|e| {
            e.as_ref()
                .is_some_and(|err| err.kind == IpcErrorKind::RevisionConflict)
        })
    };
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
                                        format!(
                                            "版本修订冲突（点击“重新同步 / Resync”刷新修订号并保留当前表单输入）: {}",
                                            err.display_text()
                                        )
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
                .child(
                    view()
                        .flex_row()
                        .flex_wrap()
                        .gap_2()
                        .child(when(is_conflict, move || {
                            primary_button(
                                "重新同步 / Resync",
                                move || store.rules_busy.get(),
                                move || app.resync_after_conflict(),
                            )
                        }))
                        .child(when(
                            move || !is_conflict(),
                            move || {
                                secondary_button(
                                    "重新加载规则",
                                    move || store.rules_busy.get(),
                                    move || store.refresh_rules(app),
                                )
                            },
                        )),
                )
        },
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RuleRowModel {
    key: String,
    idx: usize,
    name: String,
    source: String,
    enabled: bool,
    foreign: bool,
    action_label: String,
    action_tone: BadgeTone,
    direction_label: String,
    subject_primary: String,
    subject_subtitle: Option<String>,
    match_summary: String,
    l7_badges: Vec<String>,
    signal_badges: Vec<String>,
    scope_summary: Option<String>,
}

fn rule_list_card(store: Store, app: Coordinator) -> impl IntoElement {
    let rows = computed(move || {
        let catalog = app.apps_catalog_snapshot();
        store.rules.with(|r| match r {
            Some(snap) => {
                let named_scopes: BTreeMap<u32, sakamoto_control_ipc::ScopeEntry> = snap
                    .document_v2
                    .scopes
                    .iter()
                    .map(|s| (s.scope_id, s.clone()))
                    .collect();
                snap.document_v2
                    .rules
                    .iter()
                    .enumerate()
                    .map(|(idx, rule)| {
                        let (action_label, action_tone) = if rule.observe {
                            ("仅观察 (Observe)".to_string(), BadgeTone::Warning)
                        } else {
                            match rule.action {
                                RuleActionV2::Allow => ("允许 (ALLOW)".to_string(), BadgeTone::Accent),
                                RuleActionV2::Block => ("阻断 (DROP)".to_string(), BadgeTone::Danger),
                                RuleActionV2::Reject => ("拒绝 (REJECT)".to_string(), BadgeTone::Danger),
                            }
                        };
                        let foreign = rule.foreign_platform_inactive
                            || is_subject_foreign_for_current_platform(rule.subject.as_deref());
                        let (subject_primary, subject_subtitle) =
                            crate::shared::formatting::format_subject_parts(
                                rule.subject.as_deref(),
                                None,
                                catalog.as_ref(),
                            );
                        let proto_str = match rule.transport.unwrap_or(TransportProtocolV2::Any) {
                            TransportProtocolV2::Any => "任意协议",
                            TransportProtocolV2::Tcp => "TCP",
                            TransportProtocolV2::Udp => "UDP",
                            TransportProtocolV2::Icmp => "ICMP",
                            TransportProtocolV2::Icmpv6 => "ICMPv6",
                            TransportProtocolV2::Raw(_) => "RAW",
                        };
                        let mut parts = vec![format!("prio={}", rule.priority), proto_str.to_string()];
                        if let Some(dst) = &rule.dst_ip_selector {
                            let mut dst_bits = dst.cidrs.clone();
                            for ln in &dst.list_names {
                                dst_bits.push(format!("@{ln}"));
                            }
                            if !dst_bits.is_empty() {
                                parts.push(format!("目标 {}", dst_bits.join(",")));
                            }
                        }
                        if let Some(src) = &rule.src_ip_selector {
                            let mut src_bits = src.cidrs.clone();
                            for ln in &src.list_names {
                                src_bits.push(format!("@{ln}"));
                            }
                            if !src_bits.is_empty() {
                                parts.push(format!("源 {}", src_bits.join(",")));
                            }
                        }
                        if !rule.dst_ports.is_empty() {
                            let ports: Vec<String> = rule
                                .dst_ports
                                .iter()
                                .map(|p| {
                                    if p.start == p.end {
                                        p.start.to_string()
                                    } else {
                                        format!("{}-{}", p.start, p.end)
                                    }
                                })
                                .collect();
                            parts.push(format!("端口 {}", ports.join(",")));
                        }
                        if let Some(ds) = &rule.domain_selector {
                            if !ds.list_names.is_empty() {
                                parts.push(format!("域名表 {}", ds.list_names.join(",")));
                            }
                            if !ds.domains.is_empty() {
                                if ds.domains.len() <= 2 {
                                    parts.push(format!("域名 {}", ds.domains.join(",")));
                                } else {
                                    parts.push(format!(
                                        "域名 {} 等 {} 项",
                                        ds.domains[0],
                                        ds.domains.len()
                                    ));
                                }
                            }
                        }
                        let match_summary = parts.join(" · ");
                        let l7_badges: Vec<String> = rule
                            .l7_protocols
                            .iter()
                            .map(|k| format_l7_protocol_badge(k))
                            .collect();
                        let mut signal_badges = Vec::new();
                        if rule.ech_only {
                            signal_badges.push("ECH 握手".to_string());
                        }
                        if rule.quic_v2 {
                            signal_badges.push("QUIC v2".to_string());
                        }
                        if rule.grpc {
                            signal_badges.push("gRPC".to_string());
                        }
                        if rule.domain_selector.as_ref().is_some_and(|ds| ds.sni_absent) {
                            signal_badges.push("无 SNI / 直连 IP".to_string());
                        }
                        let scope_summary = rule
                            .resource_scope
                            .as_ref()
                            .map(|sr| format_resource_scope_summary(sr, &named_scopes));
                        let direction_label = direction_v2_label(rule.direction).to_string();
                        let key = format!(
                            "{idx}:{}:{}:{}:{}:{}:{}:{}:{:?}:{}:{}:{:?}:{:?}",
                            rule.name,
                            rule.source,
                            rule.enabled,
                            foreign,
                            action_label,
                            direction_label,
                            subject_primary,
                            subject_subtitle,
                            match_summary,
                            l7_badges.join(","),
                            signal_badges,
                            scope_summary
                        );
                        RuleRowModel {
                            key,
                            idx,
                            name: rule.name.clone(),
                            source: rule.source.clone(),
                            enabled: rule.enabled,
                            foreign,
                            action_label,
                            action_tone,
                            direction_label,
                            subject_primary,
                            subject_subtitle,
                            match_summary,
                            l7_badges,
                            signal_badges,
                            scope_summary,
                        }
                    })
                    .collect::<Vec<_>>()
            }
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
            |item| item.key.clone(),
            move |item, _| {
                let row = item.get_untracked();
                let idx = row.idx;
                let has_badges = !row.l7_badges.is_empty()
                    || !row.signal_badges.is_empty()
                    || row.scope_summary.is_some();
                view()
                    .p_3()
                    .gap_2()
                    .rounded(move || theme().radius)
                    .border_1()
                    .border_color(move || theme().border)
                    .bg(move || theme().background)
                    // Title + source
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .flex_wrap()
                            .gap_2()
                            .child(
                                text(format!("#{idx} {}", row.name))
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(move || theme().foreground),
                            )
                            .child(
                                text(row.source)
                                    .text_xs()
                                    .text_color(move || theme().muted_foreground),
                            ),
                    )
                    // Core badges row: Action + Direction + Disabled + Foreign platform
                    .child(
                        view()
                            .flex_row()
                            .flex_wrap()
                            .gap_1()
                            .child(badge(row.action_label, row.action_tone))
                            .child(badge(row.direction_label, BadgeTone::Neutral))
                            .child(when(
                                move || !row.enabled,
                                move || badge("已禁用", BadgeTone::Warning),
                            ))
                            .child(when(
                                move || row.foreign,
                                move || badge("非当前平台（已保留未激活）", BadgeTone::Warning),
                            )),
                    )
                    // Subject primary + subtitle + match criteria summary
                    .child(
                        text(match row.subject_subtitle {
                            Some(sub) => {
                                format!("主体：{} ({sub}) · {}", row.subject_primary, row.match_summary)
                            }
                            None => format!("主体：{} · {}", row.subject_primary, row.match_summary),
                        })
                        .text_xs()
                        .text_color(move || theme().muted_foreground),
                    )
                    // L7 protocol chips, ECH/SNI signals, Resource Scope summary
                    .child(when(
                        move || has_badges,
                        move || {
                            view()
                                .flex_row()
                                .flex_wrap()
                                .gap_1()
                                .children(
                                    row.l7_badges
                                        .iter()
                                        .cloned()
                                        .map(|lbl| badge(lbl, BadgeTone::Accent)),
                                )
                                .children(
                                    row.signal_badges
                                        .iter()
                                        .cloned()
                                        .map(|lbl| badge(lbl, BadgeTone::Warning)),
                                )
                                .children(
                                    row.scope_summary
                                        .clone()
                                        .into_iter()
                                        .map(|lbl| badge(lbl, BadgeTone::Neutral)),
                                )
                        },
                    ))
                    // Actions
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
