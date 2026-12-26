//! Transient `sakamoto-config-v1` rule configuration document model, capacity
//! constants, 16-field Policy Rule parser/formatter, CIDR/domain/DNS validation
//! helpers, and strongly typed Local Control Endpoint rule IPC reply structures.
//!
//! Per ADR-0011, the privileged Rust control plane owns the canonical persistent
//! policy source and offline/online `SKIMG002` compiler; VPP executes only the
//! immutable read-only `.skimg` snapshot and independent DNS route snapshot.

mod direct;
mod dns;
mod dns_presets;
mod document;
mod receipt;
mod standard;
#[cfg(test)]
mod tests;
mod v2;
mod validation;

pub use direct::*;
pub use dns::*;
pub use dns_presets::*;
pub use document::*;
pub use receipt::*;
pub use standard::*;
pub use v2::*;
pub use validation::*;

/// Legacy `sakamoto-config-v1` document format tag (supported on import for migration).
pub const CONFIG_FORMAT_V1: &str = "sakamoto-config-v1";

/// Canonical `sakamoto-config-v2` document format tag (ADR-0014).
pub const CONFIG_FORMAT_V2: &str = "sakamoto-config-v2";

/// Schema version mirrored from `SAKAMOTO_RULE_CONFIG_SCHEMA`.
pub const RULE_CONFIG_SCHEMA: u32 = 1;

/// Canonical `sakamoto-config-v2` schema version (`CANONICAL_POLICY_SCHEMA = 4`).
pub const RULE_CONFIG_SCHEMA_V2: u32 = 4;

// Canonical Rust control-plane capacity bounds (ADR-0011; SKIMG002 <= 20 MiB).
pub const RULE_CONFIG_MAX_RULES: usize = 65_536;
pub const RULE_CONFIG_MAX_IDENTITIES: usize = 65_536;
pub const RULE_CONFIG_MAX_GROUPS: usize = 4_096;
pub const RULE_CONFIG_MAX_EDGES: usize = 16_384;
pub const RULE_CONFIG_MAX_BINDINGS: usize = 4_096;
pub const RULE_CONFIG_MAX_DEPTH: usize = 8;
pub const RULE_CONFIG_MAX_EXPANSION: usize = 65_536;
pub const RULE_CONFIG_MAX_SCOPES: usize = 1_024;

// Domain list capacity limits (supports >= 10,000 domains compiled into SKIMG002).
pub const DOMAIN_MAX_LISTS: usize = 1_024;
pub const DOMAIN_MAX_ENTRIES: usize = 262_144;
pub const DOMAIN_NAME_BYTES: usize = 256;
pub const DOMAIN_NAME_MAX_LEN: usize = 253;
pub const DOMAIN_MATCH_EXACT: u32 = 0;
pub const DOMAIN_MATCH_DESCENDANTS: u32 = 1;

// DNS capacity limits mirrored from
// `src/product/include/sakamoto/product/sakamoto_product_dns_config.h`.
pub const DNS_MAX_ENDPOINTS: usize = 8;
pub const DNS_MAX_ROUTES: usize = 8;
pub const DNS_MAX_EXCEPTIONS: usize = 32;
pub const DNS_DEFAULT_PORT: u16 = 53;
pub const DNS_DOT_DEFAULT_PORT: u16 = 853;
pub const DNS_DOH_DEFAULT_PORT: u16 = 443;

// Metadata, static expression, and rule import/export frame bounds.
pub const RULE_EXPRESSION_MAX_BYTES: usize = 64;
pub const RULE_METADATA_NAME_BYTES: usize = 64;
pub const RULE_METADATA_SOURCE_BYTES: usize = 128;
pub const MAX_RULE_IMPORT_BYTES: usize = 6_291_456;
pub const MAX_RULE_IMPORT_REPLY_BYTES: usize = 6_291_456;

// Rule configuration operations mirrored from `SAKAMOTO_RULE_CONFIG_OP_*`.
pub const RULE_CONFIG_OP_QUERY: u32 = 0;
pub const RULE_CONFIG_OP_REPLACE: u32 = 1;
pub const RULE_CONFIG_OP_REPLACE_ALL: u32 = 2;
pub const RULE_CONFIG_OP_NETWORK_DISABLE: u32 = 3;
pub const RULE_CONFIG_OP_DNS_UPSTREAM: u32 = 4;

// Graph target kinds and binding modes mirrored from `sakamoto_product_rule_config.h`.
pub const RULE_CONFIG_KIND_RULE: u32 = 1;
pub const RULE_CONFIG_KIND_GROUP: u32 = 2;
pub const RULE_CONFIG_MODE_ENFORCE: u32 = 0;
pub const RULE_CONFIG_MODE_OBSERVE: u32 = 1;

// VPP result codes mirrored from `SAKAMOTO_RULE_CONFIG_*`.
pub const RULE_CONFIG_OK: u32 = 0;
pub const RULE_CONFIG_INVALID: u32 = 1;
pub const RULE_CONFIG_CONFLICT: u32 = 2;
pub const RULE_CONFIG_IO: u32 = 3;
pub const RULE_CONFIG_UNSUPPORTED: u32 = 4;
pub const RULE_CONFIG_COMPILE: u32 = 5;
pub const RULE_CONFIG_PUBLISH: u32 = 6;
pub const RULE_CONFIG_EXHAUSTED: u32 = 7;
pub const RULE_CONFIG_NOT_READY: u32 = 8;
pub const RULE_CONFIG_DURABILITY_UNCERTAIN: u32 = 9;
pub const RULE_CONFIG_REFERENCE: u32 = 10;
pub const RULE_CONFIG_CYCLE: u32 = 11;
pub const RULE_CONFIG_LIMIT: u32 = 12;
pub const RULE_CONFIG_MODE_CONFLICT: u32 = 13;

// Direct rule field sentinels and canonical constants.
pub const UID_ANY: u32 = u32::MAX;
pub const NETWORK_ANY: u32 = u32::MAX;
pub const IFINDEX_ANY: u32 = u32::MAX;
pub const PROTOCOL_ANY: u32 = 0;
pub const PROTOCOL_ICMP: u32 = 1;
pub const PROTOCOL_TCP: u32 = 6;
pub const PROTOCOL_UDP: u32 = 17;
pub const PROTOCOL_ICMPV6: u32 = 58;
pub const DIRECTION_ANY: u32 = 0;
pub const DIRECTION_INPUT: u32 = 1;
pub const DIRECTION_FORWARD: u32 = 2;
pub const DIRECTION_OUTPUT: u32 = 3;
pub const ACTION_ALLOW: u32 = 1;
pub const ACTION_DROP: u32 = 2;
pub const ACTION_REJECT: u32 = 3;
