//! Compatibility with committed keys from before scoped proxy identities.
use sakamoto_product_observation::dns_observation::DnsRecord;

pub(super) trait StoredDnsKey {
    fn legacy_proxy_key(&self) -> Option<String>;
    fn storage_key_matches(&self, key: &str) -> bool;
}

impl StoredDnsKey for DnsRecord {
    fn legacy_proxy_key(&self) -> Option<String> {
        (self.proxy_flags & 1 != 0 && self.stage != 5).then(|| {
            format!(
                "{:020}:{:020}:{:04}:proxy:{:020}:{}:{:02}:{:020}",
                self.generation,
                self.token,
                self.owner,
                self.request_attempt,
                self.stage,
                self.name_index,
                self.return_token
            )
        })
    }

    fn storage_key_matches(&self, key: &str) -> bool {
        self.key() == key || self.legacy_proxy_key().is_some_and(|legacy| legacy == key)
    }
}
