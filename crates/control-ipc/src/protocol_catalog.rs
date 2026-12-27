//! Generated 43-protocol SVI catalog plus 3 handshake-signal bits (46-bit total).
//!
//! Includes `generated/rust/application_protocol_catalog.rs` generated from
//! `resources/application-protocol-catalog/catalog.tsv`. Legacy `lpi:*` aliases
//! are accepted solely for lossless `sakamoto-config-v1` migration.

include!("../../../generated/rust/application_protocol_catalog.rs");

pub const PROTOCOL_ID_ECH_SEEN: u16 = 3001;
pub const PROTOCOL_ID_QUIC_V2_SEEN: u16 = 3002;
pub const PROTOCOL_ID_GRPC_SEEN: u16 = 3003;

/// Map a 46-bit catalog / handshake-signal ID to its bitmap bit (`0..46`).
///
/// - `1001..=1020` -> bits `0..=19`
/// - `2001..=2023` -> bits `20..=42`
/// - `3001` (`ECH_SEEN`) -> bit `43`
/// - `3002` (`QUIC_V2_SEEN`) -> bit `44`
/// - `3003` (`GRPC_SEEN`) -> bit `45`
pub const fn l7_protocol_catalog_bit(catalog_id: u16) -> Option<u32> {
    match catalog_id {
        1001..=1020 => Some((catalog_id - 1001) as u32),
        2001..=2023 => Some(20 + (catalog_id - 2001) as u32),
        3001 => Some(APPLICATION_PROTOCOL_BIT_ECH_SEEN),
        3002 => Some(APPLICATION_PROTOCOL_BIT_QUIC_V2_SEEN),
        3003 => Some(APPLICATION_PROTOCOL_BIT_GRPC_SEEN),
        _ => None,
    }
}

/// Canonical string key for an active SVI L7 protocol ID (`1001..=1020`, `2001..=2023`)
/// or handshake signal ID (`3001..=3003`).
pub fn l7_protocol_key_from_id(catalog_id: u16) -> Option<&'static str> {
    match catalog_id {
        3001 => return Some("ech-seen"),
        3002 => return Some("quic-v2-seen"),
        3003 => return Some("grpc-seen"),
        _ => {}
    }
    let id = u32::from(catalog_id);
    APPLICATION_PROTOCOL_CATALOG
        .iter()
        .find(|entry| entry.id == id && entry.status == "active")
        .map(|entry| entry.key)
}

/// Resolve a canonical L7 protocol name (case-insensitive), generated `catalog.tsv`
/// `migration_aliases`, or legacy `lpi:*` migration alias to its catalog ID
/// (`1001..=1020`, `2001..=2023`). Does not accept handshake signals.
pub fn l7_protocol_id_from_name(raw: &str) -> Option<u16> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return None;
    }
    // Legacy v1 provider aliases kept strictly for migration normalization.
    let canonical = match normalized.as_str() {
        "lpi:dns" => "dns",
        "lpi:http" => "http",
        "lpi:ssl" | "lpi:tls" => "tls",
        "lpi:quic" => "quic",
        "lpi:ssh" => "ssh",
        "ftp_control" => "ftp-control",
        "ftp_data" => "ftp-data",
        other => other,
    };
    APPLICATION_PROTOCOL_CATALOG
        .iter()
        .find(|entry| {
            entry.status == "active"
                && (entry.key == canonical
                    || entry
                        .migration_aliases
                        .iter()
                        .any(|&alias| alias == canonical))
        })
        .and_then(|entry| u16::try_from(entry.id).ok())
}

/// Resolve either an active SVI protocol name OR a handshake signal token
/// (`ech`, `ech_seen`, `ech-seen`, `quic_v2`, `quic_v2_seen`, `quic-v2-seen`,
/// `grpc`, `grpc_seen`, `grpc-seen`) to its catalog/signal ID.
pub fn l7_protocol_or_signal_id_from_name(raw: &str) -> Option<u16> {
    let normalized = raw.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "ech" | "ech_seen" | "ech-seen" => Some(APPLICATION_PROTOCOL_ID_ECH_SEEN as u16),
        "quic_v2" | "quic-v2" | "quic_v2_seen" | "quic-v2-seen" => {
            Some(APPLICATION_PROTOCOL_ID_QUIC_V2_SEEN as u16)
        }
        "grpc" | "grpc_seen" | "grpc-seen" => Some(APPLICATION_PROTOCOL_ID_GRPC_SEEN as u16),
        _ => l7_protocol_id_from_name(&normalized),
    }
}

/// Decode a 46-bit `protocol_set` bitmap into `(l7_protocols, ech_seen, quic_v2_seen, grpc_seen)`.
pub fn decode_l7_protocol_bitmap(bitmap: u64) -> (Vec<String>, bool, bool, bool) {
    let mut protocols = Vec::new();
    for entry in APPLICATION_PROTOCOL_CATALOG {
        if entry.status != "active" {
            continue;
        }
        if let Some(bit) = l7_protocol_catalog_bit(entry.id as u16) {
            if (bitmap & (1u64 << bit)) != 0 {
                protocols.push(entry.key.to_string());
            }
        }
    }
    let ech_seen = (bitmap & (1u64 << APPLICATION_PROTOCOL_BIT_ECH_SEEN)) != 0;
    let quic_v2_seen = (bitmap & (1u64 << APPLICATION_PROTOCOL_BIT_QUIC_V2_SEEN)) != 0;
    let grpc_seen = (bitmap & (1u64 << APPLICATION_PROTOCOL_BIT_GRPC_SEEN)) != 0;
    (protocols, ech_seen, quic_v2_seen, grpc_seen)
}

/// Return all 43 active SVI protocol entries.
pub fn active_l7_protocol_entries() -> impl Iterator<Item = &'static ApplicationProtocolEntry> {
    APPLICATION_PROTOCOL_CATALOG
        .iter()
        .filter(|entry| entry.status == "active")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_generated_migration_aliases_resolve_to_canonical_protocol_id() {
        let mut checked = 0usize;
        for entry in active_l7_protocol_entries() {
            assert_eq!(l7_protocol_id_from_name(entry.key), Some(entry.id as u16));
            for &alias in entry.migration_aliases {
                assert_eq!(
                    l7_protocol_id_from_name(alias),
                    Some(entry.id as u16),
                    "alias {alias} must resolve to {} ({})",
                    entry.key,
                    entry.id
                );
                assert_eq!(
                    l7_protocol_id_from_name(&alias.to_ascii_uppercase()),
                    Some(entry.id as u16),
                    "uppercase alias {alias} must resolve case-insensitively"
                );
                checked += 1;
            }
        }
        assert!(checked >= 9, "expected all catalog.tsv migration aliases");
        assert_eq!(l7_protocol_id_from_name("http3"), Some(APPLICATION_PROTOCOL_ID_QUIC as u16));
        assert_eq!(l7_protocol_id_from_name("ftp"), Some(APPLICATION_PROTOCOL_ID_FTP_CONTROL as u16));
        assert_eq!(l7_protocol_id_from_name("resp"), Some(APPLICATION_PROTOCOL_ID_REDIS as u16));
        assert_eq!(l7_protocol_id_from_name("postgres"), Some(APPLICATION_PROTOCOL_ID_POSTGRESQL as u16));
    }

    #[test]
    fn rule_document_v2_normalizes_catalog_migration_aliases() {
        let mut doc: crate::RuleDocumentV2 = serde_json::from_value(serde_json::json!({
            "format": "sakamoto-config-v2",
            "schema": 4,
            "rules": [{
                "name": "alias-test",
                "action": "drop",
                "l7_protocols": ["http3", "ftp", "resp", "postgres"]
            }]
        }))
        .expect("parse v2 doc");
        doc.validate_and_normalize(crate::TargetPlatform::Linux)
            .expect("catalog migration aliases must validate cleanly");
        assert_eq!(
            doc.rules[0].l7_protocols,
            vec!["quic", "ftp-control", "redis", "postgresql"]
        );
    }
}
