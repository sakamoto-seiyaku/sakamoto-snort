use crate::client::IpcError;
use nsh_core::prelude::*;
use sakamoto_control_ipc::{ActivityKind, ActivityPageResponse};

#[derive(Clone, Copy)]
pub(crate) struct Store {
    pub(super) activity_kind: Signal<ActivityKind>,
    pub(super) activity_keyword: Signal<String>,
    pub(super) activity_l7_filter: Signal<String>,
    pub(super) activity_offset: Signal<usize>,
    pub(super) activity_limit: Signal<usize>,
    pub(super) activity_page: Signal<Option<ActivityPageResponse>>,
    pub(super) activity_busy: Signal<bool>,
    pub(super) activity_feedback: Signal<Option<String>>,
    pub(super) activity_error: Signal<Option<IpcError>>,
}

impl Store {
    pub(crate) fn new() -> Self {
        Self {
            activity_kind: signal(ActivityKind::Connections),
            activity_keyword: signal(String::new()),
            activity_l7_filter: signal(String::new()),
            activity_offset: signal(0),
            activity_limit: signal(20),
            activity_page: signal(None),
            activity_busy: signal(false),
            activity_feedback: signal(None),
            activity_error: signal(None),
        }
    }

    pub(crate) fn busy(self) -> bool {
        self.activity_busy.get_untracked()
    }
    pub(crate) fn report(self, message: String) {
        self.activity_feedback.set(Some(message));
    }
    pub(crate) fn clear_feedback(self) {
        self.activity_feedback.set(None);
    }
}
