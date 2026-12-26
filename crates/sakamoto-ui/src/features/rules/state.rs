use super::form::RuleForm;
use super::protocols::L7ProtocolGroup;
use super::StandardRuleAction;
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
    pub(super) editor_session_seq: Signal<u64>,
    pub(super) form: Signal<RuleForm>,
    pub(super) standard_action: Signal<StandardRuleAction>,
    pub(super) editor_app_filter: Signal<String>,
    pub(super) editor_lan_draft: Signal<String>,
    pub(super) editor_l7_filter: Signal<String>,
    pub(super) editor_l7_group: Signal<L7ProtocolGroup>,
    pub(super) gate_app_filter: Signal<String>,
    pub(super) gate_subject: Signal<String>,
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
            editor_session_seq: signal(0),
            form: signal(RuleForm::default()),
            standard_action: signal(StandardRuleAction::Reject),
            editor_app_filter: signal(String::new()),
            editor_lan_draft: signal(String::new()),
            editor_l7_filter: signal(String::new()),
            editor_l7_group: signal(L7ProtocolGroup::WebTransport),
            gate_app_filter: signal(String::new()),
            gate_subject: signal(String::new()),
            gate_feedback: signal(None),
        }
    }

    pub(crate) fn busy(self) -> bool {
        self.rules_busy.get()
    }
    pub(crate) fn snapshot(self) -> Option<RulesSnapshot> {
        self.rules.get()
    }
    pub(crate) fn feedback(self) -> Option<String> {
        self.rules_feedback.get()
    }
    pub(crate) fn error(self) -> Option<IpcError> {
        self.rules_error.get()
    }
    pub(crate) fn standard_action(self) -> StandardRuleAction {
        self.standard_action.get()
    }
    pub(crate) fn set_standard_action(self, action: StandardRuleAction) {
        self.standard_action.set(action);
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

    /// Replace the authoritative rules snapshot and safely reset any stale
    /// editor state whenever external mutations (network gate toggle, JSON
    /// import, clear, standard pack, or refresh after remote edit) changed the
    /// rule list.
    pub(crate) fn replace(self, snapshot: RulesSnapshot) {
        let summary = sakamoto_control_ipc::inspect_standard_mode_v2(&snapshot.document_v2);
        if let Some(action) = summary.installed_action {
            self.standard_action.set(action);
        }
        let doc_changed = self.rules.with_untracked(|prev| {
            prev.as_ref().is_some_and(|old| {
                old.document_v2.rules != snapshot.document_v2.rules
                    || old.document_v2.scopes != snapshot.document_v2.scopes
                    || old.document_v2.domain_lists != snapshot.document_v2.domain_lists
                    || old.document_v2.ip_lists != snapshot.document_v2.ip_lists
            })
        });
        if self.editor_open.get_untracked() {
            let edit_idx = self.editor_index.get_untracked();
            // Only reset when editing an existing indexed rule whose snapshot
            // changed or became out of bounds; never discard an in-progress
            // new/prefilled create editor (`editor_index == None`).
            if let Some(idx) = edit_idx {
                if idx >= snapshot.document_v2.rules.len() || doc_changed {
                    self.editor_open.set(false);
                    self.editor_index.set(None);
                }
            }
        }
        self.rules.set(Some(snapshot));
    }

    pub(super) fn bump_editor_session(self) -> u64 {
        let next = self.editor_session_seq.get_untracked().wrapping_add(1);
        self.editor_session_seq.set(next);
        next
    }

    pub(super) fn close_editor_if_session(self, expected_seq: u64) {
        if self.editor_session_seq.get_untracked() == expected_seq {
            self.editor_open.set(false);
            self.editor_index.set(None);
        }
    }

    pub(crate) fn report(self, message: String) {
        self.rules_feedback.set(Some(message));
    }
}

/// Pure helper used by unit tests to verify stale-editor reset semantics without
/// requiring a full NSH reactive runtime.
#[cfg(test)]
pub(super) fn should_reset_editor_on_replace(
    editor_open: bool,
    editor_index: Option<usize>,
    prev_rules: Option<&[sakamoto_control_ipc::PolicyRuleV2]>,
    next_rules: &[sakamoto_control_ipc::PolicyRuleV2],
) -> bool {
    if !editor_open {
        return false;
    }
    let Some(idx) = editor_index else {
        return false;
    };
    let out_of_bounds = idx >= next_rules.len();
    let rule_list_changed = prev_rules.is_some_and(|old| old != next_rules);
    out_of_bounds || rule_list_changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use sakamoto_control_ipc::PolicyRuleV2;

    #[test]
    fn store_replace_resets_stale_editor_on_external_rule_list_mutation() {
        let r0 = PolicyRuleV2::new("r0", "user");
        let r1 = PolicyRuleV2::new("r1", "user");
        let r_other = PolicyRuleV2::new("gate-rule", "gate");

        // First load while a prefilled "create" editor is already open: do not close.
        assert!(!should_reset_editor_on_replace(
            true,
            None,
            None,
            std::slice::from_ref(&r0)
        ));

        // Background rule mutation while a new/prefilled create editor (`None`) is open:
        // must NOT discard the user's in-progress new rule form!
        assert!(!should_reset_editor_on_replace(
            true,
            None,
            Some(std::slice::from_ref(&r0)),
            &[r0.clone(), r1.clone()]
        ));

        // Identical rule list refresh while editing #0: keep open.
        assert!(!should_reset_editor_on_replace(
            true,
            Some(0),
            Some(std::slice::from_ref(&r0)),
            std::slice::from_ref(&r0)
        ));

        // External mutation replaced rule #0 (same length, different rule): MUST reset!
        assert!(should_reset_editor_on_replace(
            true,
            Some(0),
            Some(&[r0.clone(), r1.clone()]),
            &[r_other.clone(), r1.clone()]
        ));

        // External mutation prepended a rule shifting indices: MUST reset!
        assert!(should_reset_editor_on_replace(
            true,
            Some(0),
            Some(std::slice::from_ref(&r0)),
            &[r_other, r0.clone()]
        ));

        // External clear while editing #0: MUST reset!
        assert!(should_reset_editor_on_replace(
            true,
            Some(0),
            Some(std::slice::from_ref(&r0)),
            &[]
        ));
    }
}
