use crate::{client::StatusSnapshot, ProfileOption, UiContext};
use nsh_core::prelude::*;

#[derive(Clone, Copy)]
pub(crate) struct Store {
    pub(super) status: Signal<Option<StatusSnapshot>>,
    pub(super) status_busy: Signal<bool>,
    pub(super) pending_refresh: Signal<bool>,
    pub(super) status_feedback: Signal<Option<String>>,
    pub(super) profile: Signal<Option<ProfileOption>>,
    pub(super) user_selected: Signal<bool>,
    pub(super) auto_refresh: Signal<bool>,
}

impl Store {
    pub(crate) fn new(ctx: &UiContext) -> Self {
        Self {
            status: signal(None),
            status_busy: signal(false),
            pending_refresh: signal(false),
            status_feedback: signal(None),
            profile: signal(
                ctx.capabilities
                    .selector
                    .and_then(|s| s.options.first().copied()),
            ),
            user_selected: signal(false),
            auto_refresh: signal(ctx.refresh_interval.is_some()),
        }
    }

    pub(crate) fn busy(self) -> bool {
        self.status_busy.get()
    }
    pub(crate) fn snapshot(self) -> Option<StatusSnapshot> {
        self.status.get()
    }
    pub(crate) fn report(self, message: String) {
        self.status_feedback.set(Some(message));
    }
}
