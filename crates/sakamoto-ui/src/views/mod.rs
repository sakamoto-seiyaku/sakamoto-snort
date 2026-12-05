//! NSH pure-Rust 4-Tab UI views (`状态开关` / `规则管理` / `活动记录` / `设置`).

pub mod activity_tab;
pub mod rules_tab;
pub mod settings_tab;
pub mod status_tab;

use crate::store::{AppStore, AppTab};
use nsh_base::{button, tab, tabs, theme};
use nsh_core::prelude::*;

/// Top-level 4-Tab shell shared identically by Linux GTK4 and Android native hosts.
pub fn root_shell(store: AppStore) -> impl IntoElement {
    view()
        .flex_1()
        .bg(move || theme().background)
        .pt_safe_area_plus(px(10.0))
        .pb_safe_area_plus(px(8.0))
        .child(header_bar(store))
        .child(
            view()
                .flex_1()
                .child(when(
                    move || store.active_tab.get() == AppTab::Status,
                    move || status_tab::status_tab(store),
                ))
                .child(when(
                    move || store.active_tab.get() == AppTab::Rules,
                    move || rules_tab::rules_tab(store),
                ))
                .child(when(
                    move || store.active_tab.get() == AppTab::Activity,
                    move || activity_tab::activity_tab(store),
                ))
                .child(when(
                    move || store.active_tab.get() == AppTab::Settings,
                    move || settings_tab::settings_tab(store),
                )),
        )
        .child(tab_bar(store))
}

fn header_bar(store: AppStore) -> impl IntoElement {
    view()
        .flex_row()
        .items_center()
        .justify_between()
        .px_4()
        .py_2()
        .border_b_1()
        .border_color(move || theme().border)
        .child(
            view()
                .gap_1()
                .child(
                    text("Sakamoto 防火墙")
                        .text_lg()
                        .font_weight(FontWeight::BOLD)
                        .text_color(move || theme().foreground),
                )
                .child(
                    text(store.platform.label())
                        .text_xs()
                        .text_color(move || theme().muted_foreground),
                ),
        )
        .child(
            view()
                .px_2()
                .py_1()
                .rounded(move || theme().radius)
                .bg(move || theme().secondary)
                .child(
                    text(move || match store.status.get() {
                        Some(snap) if snap.connected => match snap.runtime {
                            Some(rt) => format!(
                                "{} · {}",
                                crate::ipc::runtime_state_label(&rt),
                                rt.health
                            ),
                            None => "已连接".to_string(),
                        },
                        Some(_) => "未连接".to_string(),
                        None => "连接中…".to_string(),
                    })
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(move || theme().secondary_foreground),
                ),
        )
}

fn tab_bar(store: AppStore) -> impl IntoElement {
    let mut bar = tabs()
        .flex_row()
        .items_center()
        .justify_around()
        .px_2()
        .py_2()
        .border_t_1()
        .border_color(move || theme().border)
        .bg(move || theme().card);

    for item in AppTab::ALL {
        bar = bar.child(
            tab()
                .selected(move || store.active_tab.get() == item)
                .on_press(move || store.select_tab(item))
                .px_3()
                .py_2()
                .rounded(move || theme().radius)
                .selected_style(|s| s.bg(move || theme().primary))
                .child(
                    text(item.label())
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || {
                            if store.active_tab.get() == item {
                                theme().primary_foreground
                            } else {
                                theme().muted_foreground
                            }
                        }),
                ),
        );
    }
    bar
}

/// Reusable card container.
pub fn card() -> nsh_core::element::View {
    view()
        .p_4()
        .gap_3()
        .rounded(move || theme().radius)
        .border_1()
        .border_color(move || theme().border)
        .bg(move || theme().card)
}

/// Primary solid action button.
pub fn primary_button(
    label: impl Into<SharedString>,
    disabled: impl Fn() -> bool + 'static,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    let label = label.into();
    button()
        .disabled(disabled)
        .on_press(on_press)
        .px_3()
        .py_2()
        .rounded(move || theme().radius)
        .bg(move || theme().primary)
        .active(|s| s.opacity(0.75))
        .disabled_style(|s| s.opacity(0.45))
        .child(
            text(label)
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || theme().primary_foreground),
        )
}

/// Secondary outlined button.
pub fn secondary_button(
    label: impl Into<SharedString>,
    disabled: impl Fn() -> bool + 'static,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    let label = label.into();
    button()
        .disabled(disabled)
        .on_press(on_press)
        .px_3()
        .py_2()
        .rounded(move || theme().radius)
        .border_1()
        .border_color(move || theme().border)
        .bg(move || theme().secondary)
        .active(|s| s.opacity(0.75))
        .disabled_style(|s| s.opacity(0.45))
        .child(
            text(label)
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || theme().secondary_foreground),
        )
}

/// Destructive button (stop, delete, clear).
pub fn danger_button(
    label: impl Into<SharedString>,
    disabled: impl Fn() -> bool + 'static,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    let label = label.into();
    button()
        .disabled(disabled)
        .on_press(on_press)
        .px_3()
        .py_2()
        .rounded(move || theme().radius)
        .bg(move || theme().destructive)
        .active(|s| s.opacity(0.75))
        .disabled_style(|s| s.opacity(0.45))
        .child(
            text(label)
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || theme().primary_foreground),
        )
}

/// Selectable chip button used for segmented toggles (profile, action, protocol, kind).
pub fn chip_button(
    label: impl Into<SharedString>,
    selected: impl Fn() -> bool + Copy + 'static,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    let label = label.into();
    button()
        .selected(selected)
        .on_press(on_press)
        .px_3()
        .py_1()
        .rounded(move || theme().radius)
        .border_1()
        .border_color(move || theme().border)
        .bg(move || {
            if selected() {
                theme().primary
            } else {
                theme().secondary
            }
        })
        .child(
            text(label)
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || {
                    if selected() {
                        theme().primary_foreground
                    } else {
                        theme().secondary_foreground
                    }
                }),
        )
}

/// Styled single-line or multi-line input field with clear light/dark contrast.
pub fn styled_input(
    value: impl Fn() -> String + 'static,
    placeholder: &'static str,
    on_change: impl Fn(&str) + 'static,
) -> nsh_core::element::Input {
    nsh_base::input()
        .value(value)
        .placeholder(placeholder)
        .on_change(on_change)
        .px_3()
        .py_2()
        .border_1()
        .border_color(move || theme().muted_foreground)
        .rounded(move || theme().radius)
        .bg(move || theme().secondary)
        .text_color(move || theme().foreground)
}

/// Key-value metadata row (for short single-line values).
pub fn info_row(label: &'static str, value: impl Fn() -> String + 'static) -> impl IntoElement {
    view()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_2()
        .child(
            text(label)
                .text_xs()
                .text_color(move || theme().muted_foreground),
        )
        .child(
            text(value)
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || theme().foreground),
        )
}

/// Vertical key-value diagnostic block that wraps long paths/messages without right-edge clipping.
pub fn diag_block(label: &'static str, value: impl Fn() -> String + 'static) -> impl IntoElement {
    view()
        .gap_1()
        .p_2()
        .rounded(move || theme().radius)
        .bg(move || theme().background)
        .child(
            text(label)
                .text_xs()
                .text_color(move || theme().muted_foreground),
        )
        .child(
            text(value)
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || theme().foreground),
        )
}
