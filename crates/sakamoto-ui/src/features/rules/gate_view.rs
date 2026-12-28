//! App-level Network Gate card supporting any canonical Application Subject
//! (`android.app:*`, `linux.app:*`, `linux.svc:*`, `android.uid:*`, `linux.uid:*`).

use super::editor_view::app_subject_picker_chips;
use super::form::extract_subject_network_gates;
use super::Store;
use crate::app::Coordinator;
use crate::shared::widgets::{
    badge, card, danger_button, secondary_button, styled_input, BadgeTone,
};
use nsh_base::theme;
use nsh_core::prelude::*;
use sakamoto_control_ipc::NetworkContext;

pub(super) fn network_gate_card(store: Store, app: Coordinator) -> impl IntoElement {
    let gates = computed(move || {
        store.rules.with(|r| match r {
            Some(snap) => extract_subject_network_gates(&snap.document_v2),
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
            text("从应用目录选择或直接输入规范应用主体（android.app:* / linux.app:* / linux.svc:* / UID），按 Wi-Fi / 移动数据 / VPN 快速控制联网权限。")
                .text_xs()
                .text_color(move || theme().muted_foreground),
        )
        .child(app_subject_picker_chips(
            app,
            store.gate_app_filter,
            move || store.gate_subject.get(),
            move |subj| store.gate_subject.set(subj),
        ))
        .child(styled_input(
            move || store.gate_subject.get(),
            "目标应用主体或 UID（如 linux.app:org.mozilla.firefox / linux.svc:sshd / 10042）",
            move |v: &str| store.gate_subject.set(v.to_owned()),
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
                            store.gate_subject.get_untracked(),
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
                            store.gate_subject.get_untracked(),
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
                            store.gate_subject.get_untracked(),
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
                            store.gate_subject.get_untracked(),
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
                            store.gate_subject.get_untracked(),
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
                            store.gate_subject.get_untracked(),
                            NetworkContext::Vpn,
                            false,
                        )
                    },
                )),
        )
        .child(crate::shared::feedback::feedback(store.gate_feedback))
        .child(crate::shared::feedback::conflict_resync_action(
            move || store.gate_conflict.get(),
            move || store.rules_busy.get(),
            move || app.resync_after_conflict(),
        ))
        .child(each(
            move || gates.get(),
            |g| format!("{}:{}", g.subject, g.foreign_platform_inactive),
            move |g, _| {
                view()
                    .p_2()
                    .gap_1()
                    .rounded(move || theme().radius)
                    .bg(move || theme().background)
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .flex_wrap()
                            .gap_2()
                            .child(
                                text(move || {
                                    let gate = g.get();
                                    format!(
                                        "{} — Wi-Fi:{} · 移动数据:{} · VPN:{}",
                                        app.subject_gate_label(&gate.subject),
                                        if gate.wifi_blocked { "已阻止" } else { "放行" },
                                        if gate.mobile_blocked { "已阻止" } else { "放行" },
                                        if gate.vpn_blocked { "已阻止" } else { "放行" },
                                    )
                                })
                                .text_xs()
                                .text_color(move || theme().foreground),
                            )
                            .child(when(
                                move || g.get().foreign_platform_inactive,
                                move || badge("非当前平台（已保留未激活）", BadgeTone::Warning),
                            )),
                    )
            },
        ))
}
