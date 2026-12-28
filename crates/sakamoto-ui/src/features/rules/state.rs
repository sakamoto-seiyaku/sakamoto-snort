use super::form::RuleForm;
use super::protocols::L7ProtocolGroup;
use super::StandardRuleAction;
use crate::client::{IpcError, RulesSnapshot};
use nsh_core::prelude::*;

#[derive(Clone, Copy)]
pub(crate) struct Store {
    pub(super) rules: Signal<Option<RulesSnapshot>>,
    pub(super) rules_busy: Signal<bool>,
    pub(super) pending_refresh: Signal<bool>,
    pub(super) preserve_editor_on_resync: Signal<bool>,
    pub(super) resync_editor_detached: Signal<bool>,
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
    pub(super) gate_conflict: Signal<bool>,
}

impl Store {
    pub(crate) fn new() -> Self {
        Self {
            rules: signal(None),
            rules_busy: signal(false),
            pending_refresh: signal(false),
            preserve_editor_on_resync: signal(false),
            resync_editor_detached: signal(false),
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
            gate_conflict: signal(false),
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
    pub(crate) fn finish_and_drain(self, app: crate::app::Coordinator) {
        self.rules_busy.set(false);
        if self.pending_refresh.get_untracked() {
            self.pending_refresh.set(false);
            self.refresh_rules(app);
        }
    }
    pub(crate) fn clear_conflict_state(self) {
        let mut snap = RulesConflictSnapshot {
            rules_error_is_conflict: self.rules_error.with_untracked(|e| {
                e.as_ref()
                    .is_some_and(|err| err.kind == crate::client::IpcErrorKind::RevisionConflict)
            }),
            gate_conflict: self.gate_conflict.get_untracked(),
            gate_feedback: self.gate_feedback.get_untracked(),
        };
        let clear_rules_error = snap.clear_conflicted();
        if clear_rules_error {
            self.rules_error.set(None);
        }
        self.gate_conflict.set(snap.gate_conflict);
        self.gate_feedback.set(snap.gate_feedback);
    }
    pub(crate) fn mark_preserve_editor_on_resync(self) {
        self.preserve_editor_on_resync.set(true);
    }
    pub(crate) fn saved_revision(self) -> Option<u64> {
        self.rules
            .with_untracked(|s| s.as_ref().map(|snap| snap.saved_revision))
    }

    /// Replace the authoritative rules snapshot and safely reset any stale
    /// editor state whenever external mutations (network gate toggle, JSON
    /// import, clear, standard pack, or refresh after remote edit) changed the
    /// rule list. During an explicit CAS conflict resync, keep the user's open
    /// editor form intact so unsaved inputs are never silently discarded.
    pub(crate) fn replace(self, snapshot: RulesSnapshot) {
        let summary = sakamoto_control_ipc::inspect_standard_mode_v2(&snapshot.document_v2);
        if let Some(action) = summary.installed_action {
            self.standard_action.set(action);
        }
        let old_edited_rule = self.editor_index.get_untracked().and_then(|idx| {
            self.rules
                .with_untracked(|prev| prev.as_ref().and_then(|old| old.document_v2.rules.get(idx).cloned()))
        });
        let doc_changed = self.rules.with_untracked(|prev| {
            prev.as_ref().is_some_and(|old| {
                old.document_v2.rules != snapshot.document_v2.rules
                    || old.document_v2.scopes != snapshot.document_v2.scopes
                    || old.document_v2.domain_lists != snapshot.document_v2.domain_lists
                    || old.document_v2.ip_lists != snapshot.document_v2.ip_lists
            })
        });
        let preserve_on_resync = self.preserve_editor_on_resync.get_untracked();
        if preserve_on_resync {
            self.preserve_editor_on_resync.set(false);
        }
        self.resync_editor_detached.set(false);
        if self.editor_open.get_untracked() {
            let edit_idx = self.editor_index.get_untracked();
            if let Some(idx) = edit_idx {
                if preserve_on_resync {
                    // Relocate the edited rule by stable identity so external inserts/deletes
                    // never cause a subsequent Save to silently overwrite an adjacent rule.
                    match old_edited_rule.as_ref().and_then(|old_rule| {
                        relocate_edited_rule_index(old_rule, &snapshot.document_v2.rules)
                    }) {
                        Some(new_idx) => {
                            if new_idx != idx {
                                self.editor_index.set(Some(new_idx));
                            }
                        }
                        None => {
                            self.editor_index.set(None);
                            self.resync_editor_detached.set(true);
                        }
                    }
                } else if idx >= snapshot.document_v2.rules.len() || doc_changed {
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

/// Pure production state-transition snapshot executed by `Store::clear_conflict_state`
/// so unit tests exercise the exact conflict-clearing logic for both Rules and Gate cards.
struct RulesConflictSnapshot {
    rules_error_is_conflict: bool,
    gate_conflict: bool,
    gate_feedback: Option<String>,
}

impl RulesConflictSnapshot {
    /// Clears only conflict-originated errors/feedback; returns `true` if `rules_error`
    /// should be cleared because it was a `RevisionConflict`.
    fn clear_conflicted(&mut self) -> bool {
        let clear_rules_error = self.rules_error_is_conflict;
        self.rules_error_is_conflict = false;
        if self.gate_conflict {
            self.gate_feedback = None;
            self.gate_conflict = false;
        }
        clear_rules_error
    }
}

/// Returns true for backend-synthesized positional rule IDs (`rule-1`, `rule-2`, ...)
/// assigned by `RuleDocumentV2` normalization when an imported rule had an empty `id`.
/// Positional IDs collide when an external edit deletes rule B and inserts a different
/// rule C at the same index, so CAS resync must NOT blindly trust them as stable identity.
fn is_positional_rule_id(id: &str) -> bool {
    id.strip_prefix("rule-")
        .is_some_and(|suffix| !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()))
}

fn rule_matches_ignoring_id(
    a: &sakamoto_control_ipc::PolicyRuleV2,
    b: &sakamoto_control_ipc::PolicyRuleV2,
) -> bool {
    let mut lhs = a.clone();
    let mut rhs = b.clone();
    lhs.id.clear();
    rhs.id.clear();
    lhs == rhs
}

/// Relocate an edited rule inside a newly synced rule list by stable rule
/// identity so external inserts/deletes never cause a subsequent Save after CAS
/// conflict resync to silently overwrite an adjacent or unrelated rule.
///
/// Matching order:
/// 1. Non-empty, non-positional `PolicyRuleV2::id`:
///    - If uniquely matched in `next_rules`, return that index (even if renamed/shifted).
///    - If absent (0 matches), the stable rule was externally deleted -> return `None`.
///    - If duplicated (>1 matches), fall through to semantic matching below.
/// 2. Empty, positional (`rule-<n>`), or duplicated ID:
///    - First try unique exact match ignoring `id` (handles positional ID shift/collision
///      caused by preceding insert/delete while the rule itself is untouched).
///    - Otherwise, when `name` is non-empty, try unique match on `(order, name, source)`
///      with consistent `subject` (handles in-place non-identifying updates without ever
///      confusing a deleted rule B with a newly inserted different rule C at the same slot).
///
/// Returns `None` when the original rule was deleted, replaced, or cannot be
/// uniquely identified (caller then switches `editor_index` to `None` to create
/// a new draft without losing the user's unsaved inputs).
pub(super) fn relocate_edited_rule_index(
    old_rule: &sakamoto_control_ipc::PolicyRuleV2,
    next_rules: &[sakamoto_control_ipc::PolicyRuleV2],
) -> Option<usize> {
    let old_id = old_rule.id.trim();
    if !old_id.is_empty() && !is_positional_rule_id(old_id) {
        let mut id_matches = next_rules
            .iter()
            .enumerate()
            .filter(|(_, r)| r.id.trim() == old_id)
            .map(|(i, _)| i);
        match (id_matches.next(), id_matches.next()) {
            (Some(first), None) => return Some(first),
            (None, _) => return None,
            (Some(_), Some(_)) => {
                // Unexpected duplicate ID: fall back to semantic matching below.
            }
        }
    }

    // 1. Exact semantic match ignoring synthesized positional / duplicated ID.
    let mut exact_matches = next_rules
        .iter()
        .enumerate()
        .filter(|(_, r)| rule_matches_ignoring_id(old_rule, r))
        .map(|(i, _)| i);
    if let (Some(first), None) = (exact_matches.next(), exact_matches.next()) {
        return Some(first);
    }

    // 2. Strict metadata match for named rules (never match empty-named placeholders).
    if !old_rule.name.trim().is_empty() {
        let mut meta_matches = next_rules
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                r.order == old_rule.order
                    && r.name == old_rule.name
                    && r.source == old_rule.source
                    && r.subject == old_rule.subject
            })
            .map(|(i, _)| i);
        if let (Some(first), None) = (meta_matches.next(), meta_matches.next()) {
            return Some(first);
        }
    }

    None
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
    use crate::features::rules::{upsert_rule_v2, RuleForm};
    use sakamoto_control_ipc::{PolicyRuleV2, RuleDocumentV2, TargetPlatform};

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

    #[test]
    fn cas_resync_relocates_stable_non_positional_id_across_shifts_and_renames() {
        // (a) Newly created UI rule gets a stable non-positional ID via upsert_rule_v2.
        let mut form = RuleForm::default();
        form.name = "ui-created".into();
        let doc = upsert_rule_v2(&RuleDocumentV2::empty(), None, &form, TargetPlatform::Linux)
            .expect("create UI rule");
        let created = doc.rules[0].clone();
        assert!(!created.id.is_empty());
        assert!(
            !is_positional_rule_id(&created.id),
            "UI-created rule ID '{}' must not be positional rule-<n>",
            created.id
        );

        let mut prepended = PolicyRuleV2::new("gate-top", "gate");
        prepended.id = "ui-rule-gate-top".into();
        prepended.order = 1;

        // External prepend + rename of the same stable-ID rule still relocates cleanly.
        let mut renamed = created.clone();
        renamed.name = "ui-created-renamed-remotely".into();
        assert_eq!(
            relocate_edited_rule_index(&created, &[prepended.clone(), renamed]),
            Some(1)
        );

        // External deletion of stable-ID rule detaches to create mode (None).
        assert_eq!(relocate_edited_rule_index(&created, &[prepended]), None);
    }

    #[test]
    fn cas_resync_detaches_when_positional_rule_id_is_reused_by_replacement_rule() {
        // (b) Positional ID "rule-2" deleted externally and replaced at same index by a
        // different rule C that backend normalization also names "rule-2".
        let mut r1 = PolicyRuleV2::new("rule-alpha", "user");
        r1.id = "rule-1".into();
        r1.order = 10;

        let mut r2_old = PolicyRuleV2::new("rule-beta", "user");
        r2_old.id = "rule-2".into();
        r2_old.order = 20;
        r2_old.subject = Some("linux.uid:1000".into());

        let mut r2_replacement = PolicyRuleV2::new("rule-gamma", "user");
        r2_replacement.id = "rule-2".into();
        r2_replacement.order = 20;
        r2_replacement.subject = Some("linux.uid:2000".into());

        assert!(is_positional_rule_id(&r2_old.id));
        assert_eq!(
            relocate_edited_rule_index(&r2_old, &[r1, r2_replacement]),
            None,
            "reused positional rule-2 belonging to a different rule MUST detach to create mode"
        );
    }

    #[test]
    fn cas_resync_relocates_shifted_rule_even_when_duplicate_positional_id_appears() {
        // (c) External edit deletes rule A (idx 0) so rule B (id="rule-2") shifts to idx 0,
        // and appends a new rule C at idx 1 that normalizes to a duplicate id="rule-2".
        let mut rule_b = PolicyRuleV2::new("rule-beta", "user");
        rule_b.id = "rule-2".into();
        rule_b.order = 20;
        rule_b.subject = Some("linux.uid:1000".into());

        let mut rule_c = PolicyRuleV2::new("rule-gamma", "user");
        rule_c.id = "rule-2".into();
        rule_c.order = 30;
        rule_c.subject = Some("linux.uid:2000".into());

        assert_eq!(
            relocate_edited_rule_index(&rule_b, &[rule_b.clone(), rule_c]),
            Some(0),
            "shifted rule B must still relocate to index 0 despite duplicate positional rule-2"
        );
    }

    #[test]
    fn clear_conflict_state_clears_gate_feedback_only_when_gate_conflicted() {
        let mut conflicted = RulesConflictSnapshot {
            rules_error_is_conflict: true,
            gate_conflict: true,
            gate_feedback: Some("修订号冲突，请重新同步".into()),
        };
        assert!(conflicted.clear_conflicted());
        assert!(!conflicted.gate_conflict);
        assert!(conflicted.gate_feedback.is_none());

        // Non-conflict gate feedback and non-conflict rules error are preserved.
        let mut non_conflicted = RulesConflictSnapshot {
            rules_error_is_conflict: false,
            gate_conflict: false,
            gate_feedback: Some("已更新 Network Gate".into()),
        };
        assert!(!non_conflicted.clear_conflicted());
        assert!(!non_conflicted.gate_conflict);
        assert_eq!(
            non_conflicted.gate_feedback.as_deref(),
            Some("已更新 Network Gate")
        );
    }
}
