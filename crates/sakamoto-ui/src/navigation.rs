use crate::app::Coordinator;
use nsh_base::{tab, tabs, theme};
use nsh_core::prelude::*;

/// Active top-level navigation tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppTab {
    Status,
    Rules,
    Activity,
    Settings,
}

impl AppTab {
    pub const ALL: [AppTab; 4] = [
        AppTab::Status,
        AppTab::Rules,
        AppTab::Activity,
        AppTab::Settings,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            AppTab::Status => "状态开关",
            AppTab::Rules => "规则管理",
            AppTab::Activity => "活动记录",
            AppTab::Settings => "设置",
        }
    }
}
pub(crate) fn tab_bar(store: Coordinator) -> impl IntoElement {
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
                .selected(move || store.active_tab() == item)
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
                            if store.active_tab() == item {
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
