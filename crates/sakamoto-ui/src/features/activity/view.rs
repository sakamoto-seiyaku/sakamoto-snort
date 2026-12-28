//! Tab 3 (`活动记录`): Bounded SQLite paginated Connections/DNS view via
//! `observations.activity_page`, canonical Application Subject rendering,
//! L7 SVI protocol + ECH + Resource Scope drop reason badges, L7 protocol
//! filtering, quick rule actions, and one-click "以此创建规则" prefill into Tab 3.

use super::Store;
use crate::app::{Coordinator, QuickRuleAction};
use crate::shared::formatting::{
    format_bytes_human, format_l7_protocol_badge, format_scope_drop_reason, format_subject_inline,
    subject_explicit_uid, valid_uid,
};
use crate::shared::widgets::{
    badge, card, chip_button, danger_button, primary_button, secondary_button, styled_input,
    BadgeTone,
};
use nsh_base::theme;
use nsh_core::prelude::*;
use sakamoto_control_ipc::{ActivityItem, ActivityKind, AppsCatalogReply};

const ACTIVITY_QUICK_L7_CHIPS: &[(&str, &str)] = &[
    ("", "全部协议"),
    ("tls", "TLS"),
    ("quic", "QUIC"),
    ("http", "HTTP"),
    ("http2", "HTTP/2"),
    ("dns", "DNS"),
    ("ech", "ECH"),
    ("wireguard", "WireGuard"),
    ("ssh", "SSH"),
    ("websocket", "WebSocket"),
    ("bittorrent", "BitTorrent"),
];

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
    let mut l7_chips = view().flex_row().flex_wrap().gap_1();
    for &(key, label) in ACTIVITY_QUICK_L7_CHIPS {
        l7_chips = l7_chips.child(chip_button(
            label,
            move || store.activity_l7_filter.with(|cur| cur.trim().eq_ignore_ascii_case(key)),
            move || store.set_l7_filter(app, key),
        ));
    }

    card()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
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
                .flex_wrap()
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
        // L7 protocol filter row (chips + custom SVI protocol input)
        .child(
            view()
                .gap_1()
                .child(
                    text("按 L7 协议筛选")
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || theme().muted_foreground),
                )
                .child(l7_chips)
                .child(
                    styled_input(
                        move || store.activity_l7_filter.get(),
                        "自定义 L7 协议名（如 postgres / mqtt / ech / grpc，回车筛选）",
                        move |v: &str| store.activity_l7_filter.set(v.to_owned()),
                    )
                    .on_submit(move |_: &str| store.apply_activity_search(app)),
                ),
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
        .child(crate::shared::feedback::conflict_resync_action(
            move || store.quick_rule_conflict.get(),
            move || app.rules_busy(),
            move || app.resync_after_conflict(),
        ))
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

pub(crate) fn format_activity_action_badge(action: &str) -> (String, BadgeTone) {
    match action.trim().to_ascii_lowercase().as_str() {
        "allow" | "pass" | "permit" => ("放行 ALLOW".to_string(), BadgeTone::Accent),
        "reject" => ("本地拒绝 REJECT".to_string(), BadgeTone::Danger),
        "drop" | "block" | "deny" => ("阻断 DROP".to_string(), BadgeTone::Danger),
        "observe" | "shadow" => ("观察命中 OBSERVE".to_string(), BadgeTone::Warning),
        other if !other.is_empty() => (other.to_ascii_uppercase(), BadgeTone::Neutral),
        _ => ("默认".to_string(), BadgeTone::Neutral),
    }
}

pub(crate) fn format_activity_subject_with_catalog(
    item: &ActivityItem,
    catalog: Option<&AppsCatalogReply>,
) -> String {
    let clean_sub = item.subject.trim();
    if !clean_sub.is_empty() {
        let uid_opt = subject_explicit_uid(clean_sub);
        return format_subject_inline(Some(clean_sub), uid_opt, catalog);
    }
    let clean_uid = if let Some(raw_uid) = item.raw_uid {
        valid_uid(Some(raw_uid))
    } else if item.uid != 0 && item.uid != u32::MAX {
        Some(item.uid)
    } else {
        None
    };
    match clean_uid {
        Some(uid) => format_subject_inline(None, Some(uid), catalog),
        None => "未知主体".to_string(),
    }
}

pub(crate) fn format_activity_subject(item: &ActivityItem, app: Coordinator) -> String {
    let catalog = app.apps_catalog_snapshot();
    format_activity_subject_with_catalog(item, catalog.as_ref())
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
            |item| {
                format!(
                    "{}:{}:{}:{}:{}:{}:{:?}",
                    item.id,
                    item.action,
                    item.l7_protocols.join(","),
                    item.ech_seen,
                    item.quic_v2_seen,
                    item.grpc_seen,
                    item.scope_drop_reason
                )
            },
            move |item_sig, _| {
                let snapshot = item_sig.get_untracked();
                let (action_label, action_tone) = format_activity_action_badge(&snapshot.action);
                let l7_badges: Vec<String> = snapshot
                    .l7_protocols
                    .iter()
                    .map(|k| format_l7_protocol_badge(k))
                    .collect();
                let ech_seen = snapshot.ech_seen;
                let quic_v2_seen = snapshot.quic_v2_seen;
                let grpc_seen = snapshot.grpc_seen;
                let scope_drop_badge = snapshot
                    .scope_drop_reason
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(format_scope_drop_reason);

                view()
                    .p_3()
                    .gap_2()
                    .rounded(move || theme().radius)
                    .border_1()
                    .border_color(move || theme().border)
                    .bg(move || theme().background)
                    // Primary endpoint / domain header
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
                    // Badges: action, L7 protocols, ECH / QUIC v2 / gRPC, Resource Scope drop reason
                    .child(
                        view()
                            .flex_row()
                            .flex_wrap()
                            .gap_1()
                            .child(badge(action_label, action_tone))
                            .children(
                                l7_badges
                                    .iter()
                                    .cloned()
                                    .map(|lbl| badge(lbl, BadgeTone::Accent)),
                            )
                            .child(when(
                                move || ech_seen,
                                move || badge("ECH 加密握手", BadgeTone::Warning),
                            ))
                            .child(when(
                                move || quic_v2_seen,
                                move || badge("QUIC v2", BadgeTone::Accent),
                            ))
                            .child(when(
                                move || grpc_seen,
                                move || badge("gRPC", BadgeTone::Accent),
                            ))
                            .children(
                                scope_drop_badge
                                    .clone()
                                    .into_iter()
                                    .map(|reason| badge(reason, BadgeTone::Danger)),
                            ),
                    )
                    // Subject + flow details (never leaks UID 4294967295)
                    .child(
                        text(move || {
                            let item = item_sig.get();
                            let subject_text = format_activity_subject(&item, app);
                            let rule_text = item
                                .rule_name
                                .as_deref()
                                .filter(|s| !s.is_empty())
                                .unwrap_or("默认策略");
                            let proto_label = match item.protocol {
                                6 => "TCP".to_string(),
                                17 => "UDP".to_string(),
                                1 => "ICMP".to_string(),
                                58 => "ICMPv6".to_string(),
                                0 => "ANY".to_string(),
                                other => format!("PROTO({other})"),
                            };
                            let dir_label = match item.direction {
                                1 => "IN (入站)",
                                2 => "FWD (转发)",
                                3 => "OUT (出站)",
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
                                "{proto_label} | {subject_text} | {dir_label} | 规则:{rule_text} | {total_packets} pkts / {}{fastpath_tag}",
                                format_bytes_human(total_bytes),
                            )
                        })
                        .text_xs()
                        .text_color(move || theme().muted_foreground),
                    )
                    // Action buttons: one-click prefill into Tab 3 V3 rule builder + quick actions
                    .child(
                        view()
                            .flex_row()
                            .flex_wrap()
                            .gap_2()
                            .child(primary_button(
                                "以此创建规则",
                                move || app.rules_busy(),
                                move || {
                                    store.open_rule_builder_from_item(app, item_sig.get_untracked())
                                },
                            ))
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

#[cfg(test)]
mod tests {
    use super::*;
    use sakamoto_control_ipc::{AppCatalogItem, AppCatalogKind, AppCatalogSource, Platform};

    fn catalog_with_root() -> AppsCatalogReply {
        AppsCatalogReply {
            platform: Platform::Linux,
            revision: 1,
            generated_at_us: 1,
            source: AppCatalogSource::Passwd,
            stale: false,
            truncated: false,
            total: 1,
            items: vec![AppCatalogItem {
                uid: 0,
                subject: "linux.uid:0".into(),
                subject_id: 1,
                package: None,
                label: "root".into(),
                kind: AppCatalogKind::System,
                user_id: None,
                profile: None,
                available: true,
            }],
        }
    }

    #[test]
    fn activity_subject_never_confuses_unknown_or_non_uid_zero_with_root() {
        let cat = catalog_with_root();
        let mut item = ActivityItem {
            id: "a1".into(),
            kind: ActivityKind::Connections,
            timestamp_us: 1,
            uid: 0,
            subject: "unknown".into(),
            subject_id: 0,
            raw_uid: None,
            network: 1,
            family: 4,
            protocol: 6,
            direction: 3,
            src_ip: "10.0.0.2".into(),
            src_port: 40000,
            dst_ip: "1.1.1.1".into(),
            dst_port: 443,
            ..ActivityItem::default()
        };
        assert_eq!(format_activity_subject_with_catalog(&item, Some(&cat)), "未知主体");

        item.subject = String::new();
        assert_eq!(format_activity_subject_with_catalog(&item, Some(&cat)), "未知主体");

        item.subject = "linux.svc:nginx.service".into();
        item.raw_uid = Some(0);
        let svc = format_activity_subject_with_catalog(&item, Some(&cat));
        assert!(svc.contains("nginx.service") && !svc.contains("root"));

        item.subject = "subnet:192.168.43.0/24".into();
        let sub = format_activity_subject_with_catalog(&item, Some(&cat));
        assert!(sub.contains("192.168.43.0/24") && !sub.contains("root"));

        // Genuine root is displayed accurately.
        item.subject = "linux.uid:0".into();
        assert_eq!(
            format_activity_subject_with_catalog(&item, Some(&cat)),
            "root (linux.uid:0)"
        );
        item.subject = String::new();
        item.raw_uid = Some(0);
        assert_eq!(
            format_activity_subject_with_catalog(&item, Some(&cat)),
            "root (linux.uid:0)"
        );
    }
}
