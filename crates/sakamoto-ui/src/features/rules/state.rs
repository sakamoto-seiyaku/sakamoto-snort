use super::form::RuleForm;
use crate::client::{IpcError, RulesSnapshot};
use nsh_core::prelude::*;

#[derive(Clone, Copy)]
pub(crate) struct Store {
    pub(super) rules: Signal<Option<RulesSnapshot>>,
    pub(super) rules_busy: Signal<bool>,
    pub(super) rules_feedback: Signal<Option<String>>,
    pub(super) rules_error: Signal<Option<IpcError>>,
    pub(super) editor_open: Signal<bool>,
    pub(super) editor_index: Signal<Option<usize>>,
    pub(super) form: Signal<RuleForm>,
    pub(super) gate_uid: Signal<String>,
    pub(super) gate_feedback: Signal<Option<String>>,
}

impl Store {
    pub(crate) fn new() -> Self {
        Self {
            rules: signal(None),
            rules_busy: signal(false),
            rules_feedback: signal(None),
            rules_error: signal(None),
            editor_open: signal(false),
            editor_index: signal(None),
            form: signal(RuleForm::default()),
            gate_uid: signal(String::new()),
            gate_feedback: signal(None),
        }
    }

    pub(crate) fn busy(self) -> bool {
        self.rules_busy.get()
    }
    pub(crate) fn begin(self) -> bool {
        if self.rules_busy.get_untracked() {
            return false;
        }
        self.rules_busy.set(true);
        true
    }
    pub(crate) fn finish(self) {
        self.rules_busy.set(false);
    }
    pub(crate) fn saved_revision(self) -> Option<u64> {
        self.rules
            .with_untracked(|s| s.as_ref().map(|snap| snap.saved_revision))
    }
    pub(crate) fn replace(self, snapshot: RulesSnapshot) {
        self.rules.set(Some(snapshot));
    }
    pub(crate) fn report(self, message: String) {
        self.rules_feedback.set(Some(message));
    }
}
