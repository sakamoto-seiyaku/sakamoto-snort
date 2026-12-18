use nsh_base::theme;
use nsh_core::prelude::*;

pub(crate) fn feedback(message: Signal<Option<String>>) -> impl IntoElement {
    when(
        move || message.with(Option::is_some),
        move || {
            text(move || message.get().unwrap_or_default())
                .text_xs()
                .text_color(move || theme().primary)
        },
    )
}
