use super::RuleDocument;
pub use sakamoto_control_ipc::{
    disable_standard_pack, inspect_standard_mode, merge_standard_pack, StandardRuleAction,
    STANDARD_PACK_SOURCE as PRESET_PACK_SOURCE, STANDARD_PACK_VERSION,
};

/// Build the full curated `sakamoto-standard` rule pack (default REJECT action).
pub fn standard_preset_pack() -> RuleDocument {
    merge_standard_pack(&RuleDocument::empty(), StandardRuleAction::Reject)
        .expect("built-in sakamoto-standard pack must always merge into empty document")
        .document
}

/// Safely merge `sakamoto-standard` (default REJECT action) into an existing VPP configuration.
pub fn merge_standard_preset(
    existing: &RuleDocument,
) -> Result<(RuleDocument, usize, usize), String> {
    let outcome = merge_standard_pack(existing, StandardRuleAction::Reject)?;
    Ok((outcome.document, outcome.added_rules, outcome.added_lists))
}
