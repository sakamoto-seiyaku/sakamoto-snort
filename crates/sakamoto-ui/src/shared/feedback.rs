use crate::shared::widgets::secondary_button;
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

/// One-click CAS revision conflict resynchronization action row.
/// Clicking reloads authoritative `rules.export` + `status` without clobbering
/// unsaved local form drafts.
pub(crate) fn conflict_resync_action(
    show: impl Fn() -> bool + Copy + 'static,
    disabled: impl Fn() -> bool + Copy + 'static,
    on_resync: impl Fn() + Copy + 'static,
) -> impl IntoElement {
    when(show, move || {
        view()
            .flex_row()
            .items_center()
            .flex_wrap()
            .gap_2()
            .child(
                text("检测到规则修订号冲突（后台策略已被其他操作更新），点击重新同步获取最新修订号，不会清空当前编辑输入。")
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(move || theme().destructive),
            )
            .child(secondary_button("重新同步 / Resync", disabled, on_resync))
    })
}

/// Bounded busy + pending_refresh state machine used by status/rules/activity
/// async refresh loops so triggers arriving while a request is in-flight are
/// coalesced into exactly one trailing refresh rather than silently dropped.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct RefreshQueueState {
    pub busy: bool,
    pub pending_refresh: bool,
}

#[cfg(test)]
impl RefreshQueueState {
    /// Request a refresh. Returns `true` if the caller should start the request
    /// immediately, or `false` if already busy (recording `pending_refresh`).
    pub(crate) fn request_refresh(&mut self) -> bool {
        if self.busy {
            self.pending_refresh = true;
            false
        } else {
            self.busy = true;
            self.pending_refresh = false;
            true
        }
    }

    /// Begin a non-refresh exclusive operation (e.g. rule save / lifecycle action).
    pub(crate) fn begin_exclusive(&mut self) -> bool {
        if self.busy {
            false
        } else {
            self.busy = true;
            true
        }
    }

    /// Complete the in-flight operation. Returns `true` if a coalesced trailing
    /// refresh should be dispatched immediately.
    pub(crate) fn finish_and_take_pending(&mut self) -> bool {
        self.busy = false;
        if self.pending_refresh {
            self.pending_refresh = false;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_queue_coalesces_busy_triggers_without_dropping_or_storming() {
        let mut q = RefreshQueueState::default();
        // Idle -> dispatches immediately.
        assert!(q.request_refresh());
        assert!(q.busy && !q.pending_refresh);

        // Multiple triggers while busy -> coalesced into a single pending flag.
        assert!(!q.request_refresh());
        assert!(!q.request_refresh());
        assert!(!q.request_refresh());
        assert!(q.busy && q.pending_refresh);

        // First completion drains exactly one trailing refresh.
        assert!(q.finish_and_take_pending());
        assert!(!q.busy && !q.pending_refresh);

        // Dispatch trailing refresh, finish with no further triggers -> idle.
        assert!(q.request_refresh());
        assert!(!q.finish_and_take_pending());
        assert!(!q.busy && !q.pending_refresh);
    }

    #[test]
    fn refresh_requested_during_exclusive_write_drains_on_write_finish() {
        let mut q = RefreshQueueState::default();
        assert!(q.begin_exclusive());
        assert!(!q.begin_exclusive());

        // Tab switch or poll requests refresh while write is in-flight.
        assert!(!q.request_refresh());
        assert!(q.pending_refresh);

        // Write finishes -> signals caller to run one trailing refresh.
        assert!(q.finish_and_take_pending());
        assert!(!q.busy && !q.pending_refresh);
    }
}
