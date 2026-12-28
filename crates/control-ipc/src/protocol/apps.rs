use super::{ControlError, Platform};
use serde::{Deserialize, Serialize};

pub const DEFAULT_APPS_CATALOG_LIMIT: u32 = 500;
pub const MAX_APPS_CATALOG_LIMIT: u32 = 2_048;
pub const MAX_APPS_CATALOG_KEYWORD_BYTES: usize = 64;

const fn default_apps_catalog_limit() -> u32 {
    DEFAULT_APPS_CATALOG_LIMIT
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AppsCatalogParams {
    #[serde(default)]
    pub refresh: bool,
    #[serde(default)]
    pub keyword: Option<String>,
    #[serde(default)]
    pub offset: u32,
    #[serde(default = "default_apps_catalog_limit")]
    pub limit: u32,
}

impl Default for AppsCatalogParams {
    fn default() -> Self {
        Self {
            refresh: false,
            keyword: None,
            offset: 0,
            limit: DEFAULT_APPS_CATALOG_LIMIT,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AppCatalogKind {
    App,
    System,
    Service,
    User,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AppCatalogSource {
    PackageManager,
    Passwd,
    Cache,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct AppCatalogItem {
    pub uid: u32,
    pub subject: String,
    #[serde(default)]
    pub subject_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    pub label: String,
    pub kind: AppCatalogKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default = "default_true")]
    pub available: bool,
}

const fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct AppsCatalogReply {
    pub platform: Platform,
    pub revision: u64,
    pub generated_at_us: u64,
    pub source: AppCatalogSource,
    #[serde(default)]
    pub stale: bool,
    #[serde(default)]
    pub truncated: bool,
    pub total: u32,
    #[serde(default)]
    pub items: Vec<AppCatalogItem>,
}

/// Validate `AppsCatalogParams` and apply case-insensitive keyword filter plus
/// bounded `offset`/`limit` paging onto a full platform snapshot.
pub fn filter_and_page_catalog(
    snapshot: AppsCatalogReply,
    params: &AppsCatalogParams,
) -> Result<AppsCatalogReply, ControlError> {
    let keyword_trimmed = params.keyword.as_deref().unwrap_or("").trim();
    if keyword_trimmed.len() > MAX_APPS_CATALOG_KEYWORD_BYTES {
        return Err(ControlError::new(
            "invalid_request",
            format!(
                "apps.catalog keyword exceeds {} bytes",
                MAX_APPS_CATALOG_KEYWORD_BYTES
            ),
        ));
    }
    let needle = keyword_trimmed.to_ascii_lowercase();
    let filtered: Vec<AppCatalogItem> = if needle.is_empty() {
        snapshot.items
    } else {
        snapshot
            .items
            .into_iter()
            .filter(|item| {
                item.label.to_ascii_lowercase().contains(&needle)
                    || item
                        .package
                        .as_deref()
                        .is_some_and(|p| p.to_ascii_lowercase().contains(&needle))
                    || item.subject.to_ascii_lowercase().contains(&needle)
                    || (item.uid != u32::MAX && item.uid.to_string().contains(&needle))
            })
            .collect()
    };
    let total = u32::try_from(filtered.len()).unwrap_or(u32::MAX);
    let offset = usize::try_from(params.offset).unwrap_or(usize::MAX);
    let limit = params.limit.clamp(1, MAX_APPS_CATALOG_LIMIT) as usize;
    let items: Vec<AppCatalogItem> = filtered.into_iter().skip(offset).take(limit).collect();
    let page_truncated = snapshot.truncated || offset.saturating_add(items.len()) < total as usize;
    Ok(AppsCatalogReply {
        platform: snapshot.platform,
        revision: snapshot.revision,
        generated_at_us: snapshot.generated_at_us,
        source: snapshot.source,
        stale: snapshot.stale,
        truncated: page_truncated,
        total,
        items,
    })
}

/// Deterministic FNV-1a 64-bit content revision hash for catalog items.
pub fn compute_catalog_revision(items: &[AppCatalogItem]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |bytes: &[u8]| {
        for &b in bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    };
    for item in items {
        mix(&item.uid.to_be_bytes());
        mix(item.subject.as_bytes());
        if let Some(pkg) = item.package.as_deref() {
            mix(pkg.as_bytes());
        }
        mix(item.label.as_bytes());
        mix(&[item.available as u8]);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_and_page_catalog_ignores_sentinel_uid_4294967295() {
        let catalog = AppsCatalogReply {
            platform: Platform::Linux,
            revision: 1,
            generated_at_us: 1,
            source: AppCatalogSource::Passwd,
            stale: false,
            truncated: false,
            total: 2,
            items: vec![
                AppCatalogItem {
                    uid: u32::MAX,
                    subject: "linux.svc:nginx.service".into(),
                    subject_id: 11,
                    package: Some("nginx.service".into()),
                    label: "Nginx".into(),
                    kind: AppCatalogKind::System,
                    user_id: None,
                    profile: Some("systemd".into()),
                    available: true,
                },
                AppCatalogItem {
                    uid: 0,
                    subject: "linux.uid:0".into(),
                    subject_id: 12,
                    package: None,
                    label: "root".into(),
                    kind: AppCatalogKind::System,
                    user_id: None,
                    profile: None,
                    available: true,
                },
            ],
        };

        let sentinel = filter_and_page_catalog(
            catalog.clone(),
            &AppsCatalogParams {
                keyword: Some("4294967295".into()),
                ..AppsCatalogParams::default()
            },
        )
        .expect("filter sentinel");
        assert_eq!(sentinel.total, 0);
        assert!(sentinel.items.is_empty());

        let zero = filter_and_page_catalog(
            catalog,
            &AppsCatalogParams {
                keyword: Some("0".into()),
                ..AppsCatalogParams::default()
            },
        )
        .expect("filter uid 0");
        assert_eq!(zero.total, 1);
        assert_eq!(zero.items[0].subject, "linux.uid:0");
    }
}
