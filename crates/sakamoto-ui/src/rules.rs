//! Public editor helpers and protocol limits retained for Wave 0 consumers.
pub use crate::features::rules::{
    delete_rule, delete_rule_v2, disable_standard_pack, extract_network_gates,
    inspect_standard_mode, merge_quick_rule_from_activity,
    merge_quick_rule_from_activity_action, merge_standard_pack, merge_standard_preset,
    standard_preset_pack, upsert_rule, upsert_rule_v2, NetworkGateSummary, QuickRuleAction,
    QuotaUnit, RateUnit, RuleForm, StandardRuleAction, PRESET_PACK_SOURCE, QUICK_RULE_SOURCE,
    STANDARD_PACK_VERSION, USER_RULE_SOURCE,
};
pub use crate::features::rules::{
    describe_vpp_result, normalize_dst_cidr_pair, DirectRuleFields, DomainList, DomainListSyntax,
    RuleDocument, RuleEntry, ACTION_ALLOW, ACTION_DROP, CONFIG_FORMAT_V1, DIRECTION_ANY,
    DIRECTION_INPUT, DIRECTION_OUTPUT, IFINDEX_ANY, MAX_BINDINGS, MAX_DOMAIN_ENTRIES, MAX_EDGES,
    MAX_GROUPS, MAX_LISTS, MAX_RULES, NETWORK_ANY, PROTOCOL_ANY, PROTOCOL_TCP, PROTOCOL_UDP,
    UID_ANY,
};
pub use crate::features::settings::{validate_import_json, ImportValidationError};
pub use crate::shared::formatting::network_context_label;
