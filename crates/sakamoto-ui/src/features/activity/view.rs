//! Tab 3 (`活动记录`): Bounded SQLite paginated Connections/DNS view via
//! `observations.activity_page`, keyword filter, prev/next pagination, refresh,
//! and one-click ALLOW / DROP quick rule creation.

use super::Store;
use crate::app::{Coordinator, QuickRuleAction};
use crate::shared::widgets::{
    card, chip_button, danger_button, primary_button, secondary_button, styled_input,
};
use nsh_base::theme;
use nsh_core::prelude::*;
use sakamoto_control_ipc::ActivityKind;

pub fn activity_tab(store: Store, app: Coordinator) -> impl IntoElement {
    scroll().flex_1().child(
        view()
            .p_4()
            .gap_3()
            .child(filter_and_pagination_card(store, app))
            .child(activity_list_card(store, app)),
    )
}

fn filter_and_pagination_card(store: Store, app: Coordinator) -> impl IntoElement {
    card()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    text("活动记录 (SQLite 分页)")
                        .text_base()
                        .font_weight(FontWeight::BOLD)
                        .text_color(move || theme().foreground),
                )
                .child(
                    text(move || {
                        store.activity_page.with(|p| match p {
                            Some(page) => {
                                let total_pages = page.total.div_ceil(page.limit.max(1)).max(1);
                                let current_page = (page.offset / page.limit.max(1)) + 1;
                                format!(
                                    "第 {current_page}/{total_pages} 页 · 共 {} 条 ({})",
                                    page.total, page.source
                                )
                            }
                            None => "未加载".to_string(),
                        })
                    })
                    .text_xs()
                    .text_color(move || theme().muted_foreground),
                ),
        )
        .child(
            view()
                .flex_row()
                .gap_2()
                .child(chip_button(
                    "连接记录 (Connections)",
                    move || store.activity_kind.get() == ActivityKind::Connections,
                    move || store.set_activity_kind(app, ActivityKind::Connections),
                ))
                .child(chip_button(
                    "DNS 查询 (DNS)",
                    move || store.activity_kind.get() == ActivityKind::Dns,
                    move || store.set_activity_kind(app, ActivityKind::Dns),
                )),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .child(
                    styled_input(
                        move || store.activity_keyword.get(),
                        "按域名 / IP / 端口 / UID / 规则过滤",
                        move |v: &str| store.activity_keyword.set(v.to_owned()),
                    )
                    .on_submit(move |_: &str| store.apply_activity_search(app))
                    .flex_1(),
                )
                .child(primary_button(
                    "筛选",
                    move || store.activity_busy.get(),
                    move || store.apply_activity_search(app),
                ))
                .child(secondary_button(
                    "重置",
                    move || store.activity_busy.get(),
                    move || store.clear_activity_search(app),
                )),
        )
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(secondary_button(
                    "上一页",
                    move || store.activity_busy.get() || store.activity_offset.get() == 0,
                    move || store.prev_activity_page(app),
                ))
                .child(secondary_button(
                    "下一页",
                    move || {
                        store.activity_busy.get()
                            || !store
                                .activity_page
                                .with(|p| p.as_ref().is_some_and(|pg| pg.has_more))
                    },
                    move || store.next_activity_page(app),
                ))
                .child(secondary_button(
                    "刷新活动",
                    move || store.activity_busy.get(),
                    move || store.refresh_activity(app),
                )),
        )
        .child(crate::shared::feedback::feedback(store.activity_feedback))
        .child(when(
            move || store.activity_error.with(Option::is_some),
            move || {
                text(move || {
                    store.activity_error.with(|e| {
                        e.as_ref()
                            .map(|err| format!("查询活动失败: {}", err.display_text()))
                            .unwrap_or_default()
                    })
                })
                .text_xs()
                .text_color(move || theme().destructive)
            },
        ))
}

fn activity_list_card(store: Store, app: Coordinator) -> impl IntoElement {
    let items = computed(move || {
        store
            .activity_page
            .with(|p| p.as_ref().map(|pg| pg.items.clone()).unwrap_or_default())
    });

    card()
        .child(when(
            move || items.with(Vec::is_empty),
            move || {
                text("当前筛选条件下暂无活动记录。")
                    .text_xs()
                    .text_color(move || theme().muted_foreground)
            },
        ))
        .child(each(
            move || items.get(),
            |item| item.id.clone(),
            move |item_sig, _| {
                view()
                    .p_3()
                    .gap_2()
                    .rounded(move || theme().radius)
                    .border_1()
                    .border_color(move || theme().border)
                    .bg(move || theme().background)
                    .child(
                        text(move || {
                            let item = item_sig.get();
                            match item.domain.as_deref().filter(|d| !d.is_empty()) {
                                Some(domain) => {
                                    format!("{domain} ({}:{})", item.dst_ip, item.dst_port)
                                }
                                None => format!(
                                    "{}:{} -> {}:{}",
                                    item.src_ip, item.src_port, item.dst_ip, item.dst_port
                                ),
                            }
                        })
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || theme().foreground),
                    )
                    .child(
                        text(move || {
                            let item = item_sig.get();
                            let uid_text = app.uid_display_label(item.uid);
                            let rule_text = item
                                .rule_name
                                .as_deref()
                                .filter(|s| !s.is_empty())
                                .unwrap_or("默认策略");
                            let action_upper = item.action.to_ascii_uppercase();
                            let proto_label = match item.protocol {
                                6 => "TCP".to_string(),
                                17 => "UDP".to_string(),
                                1 => "ICMP".to_string(),
                                58 => "ICMPv6".to_string(),
                                0 => "ANY".to_string(),
                                other => format!("PROTO({other})"),
                            };
                            let dir_label = match item.direction {
                                1 => "IN",
                                3 => "OUT",
                                _ => "ANY",
                            };
                            let total_packets = item.packets[0].saturating_add(item.packets[1]);
                            let total_bytes = item.bytes[0].saturating_add(item.bytes[1]);
                            let fastpath_tag = if item.ct_fastpath {
                                " | CT Fastpath (晋升前采样)"
                            } else {
                                ""
                            };
                            format!(
                                "{} | {} | {} | 动作:{} | 规则:{} | {} pkts / {} B{}",
                                proto_label,
                                uid_text,
                                dir_label,
                                action_upper,
                                rule_text,
                                total_packets,
                                total_bytes,
                                fastpath_tag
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
                            .child(secondary_button(
                                "允许 (ALLOW)",
                                move || app.rules_busy(),
                                move || {
                                    app.create_quick_rule_action(
                                        item_sig.get_untracked(),
                                        QuickRuleAction::Allow,
                                    )
                                },
                            ))
                            .child(danger_button(
                                "拒绝 (REJECT)",
                                move || app.rules_busy(),
                                move || {
                                    app.create_quick_rule_action(
                                        item_sig.get_untracked(),
                                        QuickRuleAction::Reject,
                                    )
                                },
                            ))
                            .child(danger_button(
                                "丢弃 (DROP)",
                                move || app.rules_busy(),
                                move || {
                                    app.create_quick_rule_action(
                                        item_sig.get_untracked(),
                                        QuickRuleAction::Drop,
                                    )
                                },
                            ))
                            .child(secondary_button(
                                "观察 (SHADOW)",
                                move || app.rules_busy(),
                                move || {
                                    app.create_quick_rule_action(
                                        item_sig.get_untracked(),
                                        QuickRuleAction::Shadow,
                                    )
                                },
                            )),
                    )
            },
        ))
}
