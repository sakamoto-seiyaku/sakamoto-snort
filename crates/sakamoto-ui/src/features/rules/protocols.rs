//! Complete 43-protocol SVI L7 catalog grouping and search helpers for the V3
//! structured rule builder and Tab 2 activity filter.

use crate::shared::formatting::format_l7_protocol_badge;
use sakamoto_control_ipc::{active_l7_protocol_entries, ApplicationProtocolEntry};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum L7ProtocolGroup {
    All,
    WebTransport,
    MessagingRemote,
    DatabaseCache,
    InfraFileP2p,
}

impl L7ProtocolGroup {
    pub const ALL_TABS: &'static [L7ProtocolGroup] = &[
        Self::All,
        Self::WebTransport,
        Self::MessagingRemote,
        Self::DatabaseCache,
        Self::InfraFileP2p,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "全部 (43)",
            Self::WebTransport => "Web / 传输",
            Self::MessagingRemote => "通讯 / 远程 / VPN",
            Self::DatabaseCache => "数据库 / 缓存",
            Self::InfraFileP2p => "基础 / 文件 / P2P",
        }
    }

    pub fn matches_category(self, category: &str) -> bool {
        match self {
            Self::All => true,
            Self::WebTransport => matches!(category, "web" | "web-extended" | "realtime" | "proxy"),
            Self::MessagingRemote => {
                matches!(category, "messaging" | "mail" | "remote-access" | "vpn")
            }
            Self::DatabaseCache => category == "database",
            Self::InfraFileP2p => !matches!(
                category,
                "web" | "web-extended" | "realtime" | "proxy" | "messaging" | "mail" | "remote-access" | "vpn" | "database"
            ),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct L7ProtocolOption {
    pub id: u16,
    pub key: &'static str,
    pub label: String,
    pub category: &'static str,
}

impl From<&'static ApplicationProtocolEntry> for L7ProtocolOption {
    fn from(entry: &'static ApplicationProtocolEntry) -> Self {
        Self {
            id: entry.id as u16,
            key: entry.key,
            label: format_l7_protocol_badge(entry.key),
            category: entry.category,
        }
    }
}

/// Return all active SVI L7 protocols matching `group` and optional `search` query.
pub fn filter_l7_protocols(group: L7ProtocolGroup, search: &str) -> Vec<L7ProtocolOption> {
    let needle = search.trim().to_ascii_lowercase();
    active_l7_protocol_entries()
        .filter(|entry| {
            if !needle.is_empty() {
                let badge = format_l7_protocol_badge(entry.key).to_ascii_lowercase();
                entry.key.contains(&needle)
                    || badge.contains(&needle)
                    || entry.category.contains(&needle)
                    || entry.id.to_string().contains(&needle)
            } else {
                group.matches_category(entry.category)
            }
        })
        .map(L7ProtocolOption::from)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn groups_partition_all_43_svi_protocols_without_gaps_or_duplicates() {
        let all = filter_l7_protocols(L7ProtocolGroup::All, "");
        assert_eq!(all.len(), 43, "must expose all 43 active SVI L7 protocols");

        let mut seen = BTreeSet::new();
        for group in [
            L7ProtocolGroup::WebTransport,
            L7ProtocolGroup::MessagingRemote,
            L7ProtocolGroup::DatabaseCache,
            L7ProtocolGroup::InfraFileP2p,
        ] {
            let items = filter_l7_protocols(group, "");
            assert!(!items.is_empty(), "group {group:?} must be non-empty");
            for opt in items {
                assert!(
                    seen.insert(opt.key),
                    "protocol {} appeared in multiple groups",
                    opt.key
                );
            }
        }
        assert_eq!(seen.len(), 43);

        // Search across groups finds specific entries by key, label, or id.
        let wg = filter_l7_protocols(L7ProtocolGroup::DatabaseCache, "wireguard");
        assert_eq!(wg.len(), 1);
        assert_eq!(wg[0].key, "wireguard");
        assert_eq!(wg[0].id, 1012);
    }
}
