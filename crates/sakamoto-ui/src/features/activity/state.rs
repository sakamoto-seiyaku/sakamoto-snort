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
    pub(super) pending_refresh: Signal<bool>,
    pub(super) activity_feedback: Signal<Option<String>>,
    pub(super) activity_error: Signal<Option<IpcError>>,
    pub(super) quick_rule_conflict: Signal<bool>,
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
            pending_refresh: signal(false),
            activity_feedback: signal(None),
            activity_error: signal(None),
            quick_rule_conflict: signal(false),
        }
    }

    pub(crate) fn busy(self) -> bool {
        self.activity_busy.get_untracked()
    }
    pub(crate) fn report(self, message: String) {
        self.activity_feedback.set(Some(message));
    }
    pub(crate) fn set_quick_rule_conflict(self, conflict: bool) {
        self.quick_rule_conflict.set(conflict);
    }
    pub(crate) fn clear_conflict_state(self) {
        let mut snap = ActivityConflictSnapshot {
            quick_rule_conflict: self.quick_rule_conflict.get_untracked(),
            activity_feedback: self.activity_feedback.get_untracked(),
        };
        snap.clear_conflicted();
        self.quick_rule_conflict.set(snap.quick_rule_conflict);
        self.activity_feedback.set(snap.activity_feedback);
    }
    pub(crate) fn clear_feedback(self) {
        self.activity_feedback.set(None);
        self.quick_rule_conflict.set(false);
    }
}

/// Pure production state-transition snapshot executed by `Store::clear_conflict_state`
/// so unit tests exercise the exact conflict-only clearing transition directly.
struct ActivityConflictSnapshot {
    quick_rule_conflict: bool,
    activity_feedback: Option<String>,
}

impl ActivityConflictSnapshot {
    fn clear_conflicted(&mut self) {
        if self.quick_rule_conflict {
            self.activity_feedback = None;
            self.quick_rule_conflict = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clear_conflict_state_clears_stale_conflict_feedback_only_when_conflicted() {
        let mut conflicted = ActivityConflictSnapshot {
            quick_rule_conflict: true,
            activity_feedback: Some("修订号冲突，请重新同步".to_string()),
        };
        conflicted.clear_conflicted();
        assert!(!conflicted.quick_rule_conflict);
        assert!(conflicted.activity_feedback.is_none());

        // Non-conflict feedback is preserved when no quick-rule conflict was active.
        let mut non_conflicted = ActivityConflictSnapshot {
            quick_rule_conflict: false,
            activity_feedback: Some("已创建快捷规则".to_string()),
        };
        non_conflicted.clear_conflicted();
        assert!(!non_conflicted.quick_rule_conflict);
        assert_eq!(
            non_conflicted.activity_feedback.as_deref(),
            Some("已创建快捷规则")
        );
    }
}
