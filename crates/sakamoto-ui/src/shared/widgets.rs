use nsh_base::{button, theme};
use nsh_core::prelude::*;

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

/// Compact pill badge used for L7 protocol tags, ECH/SNI flags, directions, and status pills.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BadgeTone {
    Neutral,
    Accent,
    Warning,
    Danger,
}

pub fn badge(label: impl IntoReactive<SharedString>, tone: BadgeTone) -> impl IntoElement {
    view()
        .px_2()
        .py_0p5()
        .rounded(move || theme().radius)
        .border_1()
        .border_color(move || match tone {
            BadgeTone::Neutral => theme().border,
            BadgeTone::Accent => theme().primary,
            BadgeTone::Warning => theme().muted_foreground,
            BadgeTone::Danger => theme().destructive,
        })
        .bg(move || match tone {
            BadgeTone::Neutral => theme().secondary,
            BadgeTone::Accent => theme().primary,
            BadgeTone::Warning => theme().background,
            BadgeTone::Danger => theme().destructive,
        })
        .child(
            text(label)
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || match tone {
                    BadgeTone::Neutral => theme().secondary_foreground,
                    BadgeTone::Accent => theme().primary_foreground,
                    BadgeTone::Warning => theme().foreground,
                    BadgeTone::Danger => theme().primary_foreground,
                }),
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
