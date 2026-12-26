//! Non-blocking Linux `/etc/passwd` application/account catalog provider for
//! `apps.catalog`. Reads `/etc/passwd` directly with strict size/line bounds and
//! never invokes `getpwuid`/NSS (avoiding LDAP/sssd stalls on control threads).

use sakamoto_control_ipc::{
    compute_catalog_revision, filter_and_page_catalog, AppCatalogItem, AppCatalogKind,
    AppCatalogSource, AppsCatalogParams, AppsCatalogReply, ControlError, Platform,
};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_PASSWD_BYTES: u64 = 1_048_576; // 1 MiB
const MAX_LINE_BYTES: usize = 4_096;
const MAX_LABEL_CHARS: usize = 128;
const MAX_CATALOG_ITEMS: usize = 4_096;
const CACHE_TTL: Duration = Duration::from_secs(30);

struct CachedCatalog {
    reply: AppsCatalogReply,
    fetched_at: Instant,
    file_sig: Option<(SystemTime, u64)>,
}

pub struct LinuxAppCatalog {
    passwd_path: PathBuf,
    cache: Option<CachedCatalog>,
}

impl Default for LinuxAppCatalog {
    fn default() -> Self {
        Self::with_path("/etc/passwd")
    }
}

impl LinuxAppCatalog {
    pub fn with_path(path: impl Into<PathBuf>) -> Self {
        Self {
            passwd_path: path.into(),
            cache: None,
        }
    }

    pub fn all_items(&mut self) -> Vec<AppCatalogItem> {
        let params = AppsCatalogParams {
            keyword: None,
            offset: 0,
            limit: u32::try_from(MAX_CATALOG_ITEMS).unwrap_or(u32::MAX),
            refresh: false,
        };
        self.query(&params).map(|r| r.items).unwrap_or_default()
    }

    pub fn query(&mut self, params: &AppsCatalogParams) -> Result<AppsCatalogReply, ControlError> {
        if let Some(kw) = params.keyword.as_deref() {
            if kw.trim().len() > sakamoto_control_ipc::MAX_APPS_CATALOG_KEYWORD_BYTES {
                return Err(ControlError::new(
                    "invalid_request",
                    format!(
                        "apps.catalog keyword exceeds {} bytes",
                        sakamoto_control_ipc::MAX_APPS_CATALOG_KEYWORD_BYTES
                    ),
                ));
            }
        }
        let now = Instant::now();
        let disk_sig = file_signature(&self.passwd_path);
        if !params.refresh {
            if let Some(cached) = &self.cache {
                let fresh_ttl = now.duration_since(cached.fetched_at) < CACHE_TTL;
                let unchanged = disk_sig.is_some() && cached.file_sig == disk_sig;
                if fresh_ttl && unchanged {
                    let mut snap = cached.reply.clone();
                    snap.source = AppCatalogSource::Cache;
                    snap.stale = false;
                    return filter_and_page_catalog(snap, params);
                }
            }
        }

        match parse_passwd_file(&self.passwd_path) {
            Ok((items, truncated, opened_sig)) => {
                let revision = compute_catalog_revision(&items);
                let total = u32::try_from(items.len()).unwrap_or(u32::MAX);
                let snap = AppsCatalogReply {
                    platform: Platform::Linux,
                    revision,
                    generated_at_us: now_unix_us(),
                    source: AppCatalogSource::Passwd,
                    stale: false,
                    truncated,
                    total,
                    items,
                };
                self.cache = Some(CachedCatalog {
                    reply: snap.clone(),
                    fetched_at: now,
                    file_sig: opened_sig,
                });
                filter_and_page_catalog(snap, params)
            }
            Err(err) => {
                if let Some(cached) = &self.cache {
                    let mut stale_snap = cached.reply.clone();
                    stale_snap.source = AppCatalogSource::Cache;
                    stale_snap.stale = true;
                    return filter_and_page_catalog(stale_snap, params);
                }
                Err(ControlError::new(
                    "catalog_unavailable",
                    format!("failed to read {}: {err}", self.passwd_path.display()),
                ))
            }
        }
    }
}

fn file_signature(path: &Path) -> Option<(SystemTime, u64)> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let modified = meta.modified().ok()?;
    Some((modified, meta.len()))
}

fn now_unix_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn is_nologin_shell(shell: &str) -> bool {
    shell.ends_with("/nologin") || shell.ends_with("/false") || shell == "nologin"
}

/// Read one newline-terminated line while bounding buffer memory to `max_line_bytes`.
/// Returns `Ok(None)` at EOF, `Ok(Some(true))` for a normal line in `line_buf`,
/// or `Ok(Some(false))` when the line exceeded `max_line_bytes` and was drained.
fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    line_buf: &mut Vec<u8>,
    max_line_bytes: usize,
    total_bytes: &mut u64,
) -> Result<Option<bool>, String> {
    line_buf.clear();
    let mut saw_any = false;
    let mut oversized = false;
    loop {
        let avail = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.to_string()),
        };
        if avail.is_empty() {
            return Ok(if saw_any { Some(!oversized) } else { None });
        }
        saw_any = true;
        let (consume, found_nl) = match avail.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos + 1, true),
            None => (avail.len(), false),
        };
        *total_bytes = total_bytes.saturating_add(consume as u64);
        if *total_bytes > MAX_PASSWD_BYTES {
            return Err(format!(
                "passwd stream exceeded limit {}",
                MAX_PASSWD_BYTES
            ));
        }
        if !oversized {
            if line_buf.len().saturating_add(consume) > max_line_bytes {
                oversized = true;
                line_buf.clear();
            } else {
                line_buf.extend_from_slice(&avail[..consume]);
            }
        }
        reader.consume(consume);
        if found_nl {
            return Ok(Some(!oversized));
        }
    }
}

fn parse_passwd_file(
    path: &Path,
) -> Result<(Vec<AppCatalogItem>, bool, Option<(SystemTime, u64)>), String> {
    // Open with O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC and verify fstat is a
    // regular file to prevent symlink/FIFO blocking on the control event loop.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("passwd path is not a regular file".to_string());
    }
    if meta.len() > MAX_PASSWD_BYTES {
        return Err(format!(
            "passwd file size {} exceeds limit {}",
            meta.len(),
            MAX_PASSWD_BYTES
        ));
    }
    let opened_sig = meta.modified().ok().map(|m| (m, meta.len()));
    let mut reader = BufReader::new(file.take(MAX_PASSWD_BYTES + 1));
    let mut items = Vec::new();
    let mut truncated = false;
    let mut total_bytes: u64 = 0;
    let mut line_buf = Vec::with_capacity(256);

    loop {
        match read_bounded_line(&mut reader, &mut line_buf, MAX_LINE_BYTES, &mut total_bytes)? {
            None => break,
            Some(false) => continue,
            Some(true) => {}
        }
        let Ok(line) = std::str::from_utf8(&line_buf) else {
            continue;
        };
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 7 {
            continue;
        }
        let username = fields[0].trim();
        if username.is_empty() || username.len() > MAX_LABEL_CHARS {
            continue;
        }
        let Ok(uid) = fields[2].trim().parse::<u32>() else {
            continue;
        };
        let gecos_name = fields[4].split(',').next().unwrap_or("").trim();
        let shell = fields[6].trim();
        let label_raw = if !gecos_name.is_empty() {
            gecos_name
        } else {
            username
        };
        let label = truncate_chars(label_raw, MAX_LABEL_CHARS);
        let kind = if uid == 0 || (uid < 1000 && !is_nologin_shell(shell)) {
            AppCatalogKind::System
        } else if is_nologin_shell(shell) || uid < 1000 {
            AppCatalogKind::Service
        } else {
            AppCatalogKind::User
        };
        if items.len() >= MAX_CATALOG_ITEMS {
            truncated = true;
            break;
        }
        let subject = format!("linux.uid:{uid}");
        let subject_id = sakamoto_control_ipc::subject::subject_id(&subject);
        items.push(AppCatalogItem {
            uid,
            subject,
            subject_id,
            package: Some(username.to_string()),
            label,
            kind,
            user_id: None,
            profile: None,
            available: true,
        });
    }
    items.sort_by(|a, b| a.uid.cmp(&b.uid).then_with(|| a.package.cmp(&b.package)));
    Ok((items, truncated, opened_sig))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_passwd(contents: &[u8]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sakamoto-passwd-test-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("passwd");
        let mut f = File::create(&path).unwrap();
        f.write_all(contents).unwrap();
        path
    }

    #[test]
    fn parses_passwd_skips_malformed_and_filters() {
        let content = concat!(
            "# comment line\n",
            "root:x:0:0:System Root:/root:/bin/bash\n",
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
            "broken:line:missing:fields\n",
            "baduid:x:notanumber:100::/:/bin/sh\n",
            "alice:x:1000:1000:Alice Wang,,,:/home/alice:/bin/zsh\n",
            "bob:x:1001:1001::/home/bob:/bin/bash\n",
        );
        let path = temp_passwd(content.as_bytes());
        let mut cat = LinuxAppCatalog::with_path(&path);
        let reply = cat.query(&AppsCatalogParams::default()).unwrap();
        assert_eq!(reply.source, AppCatalogSource::Passwd);
        assert!(!reply.stale);
        assert_eq!(reply.total, 4);
        assert_eq!(reply.items[0].uid, 0);
        assert_eq!(reply.items[0].kind, AppCatalogKind::System);
        assert_eq!(reply.items[0].label, "System Root");
        assert_eq!(reply.items[1].uid, 1);
        assert_eq!(reply.items[1].kind, AppCatalogKind::Service);
        assert_eq!(reply.items[2].uid, 1000);
        assert_eq!(reply.items[2].kind, AppCatalogKind::User);
        assert_eq!(reply.items[2].label, "Alice Wang");
        assert_eq!(reply.items[3].label, "bob");

        // Second query uses cache and filters by keyword.
        let filtered = cat
            .query(&AppsCatalogParams {
                keyword: Some("alice".into()),
                ..AppsCatalogParams::default()
            })
            .unwrap();
        assert_eq!(filtered.source, AppCatalogSource::Cache);
        assert_eq!(filtered.total, 1);
        assert_eq!(filtered.items[0].uid, 1000);

        // Removing the file falls back to stale cache rather than failing.
        fs::remove_file(&path).unwrap();
        let stale = cat
            .query(&AppsCatalogParams {
                refresh: true,
                ..AppsCatalogParams::default()
            })
            .unwrap();
        assert!(stale.stale);
        assert_eq!(stale.source, AppCatalogSource::Cache);
        assert_eq!(stale.total, 4);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn rejects_oversized_passwd_on_cold_start() {
        let oversized = vec![b'a'; (MAX_PASSWD_BYTES as usize) + 16];
        let path = temp_passwd(&oversized);
        let mut cat = LinuxAppCatalog::with_path(&path);
        let err = cat.query(&AppsCatalogParams::default()).unwrap_err();
        assert_eq!(err.code, "catalog_unavailable");
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn rejects_symlink_and_skips_overlong_lines() {
        let real = temp_passwd(b"root:x:0:0:root:/root:/bin/bash\n");
        let link = real.parent().unwrap().join("passwd-link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let mut sym_cat = LinuxAppCatalog::with_path(&link);
        let err = sym_cat.query(&AppsCatalogParams::default()).unwrap_err();
        assert_eq!(err.code, "catalog_unavailable");
        let _ = fs::remove_dir_all(real.parent().unwrap());

        let mut content = b"root:x:0:0:root:/root:/bin/bash\n".to_vec();
        content.extend(vec![b'x'; MAX_LINE_BYTES + 128]);
        content.push(b'\n');
        content.extend_from_slice(b"alice:x:1000:1000:Alice:/home/alice:/bin/bash\n");
        let path = temp_passwd(&content);
        let mut cat = LinuxAppCatalog::with_path(&path);
        let reply = cat.query(&AppsCatalogParams::default()).unwrap();
        assert_eq!(reply.total, 2);
        assert_eq!(reply.items[0].uid, 0);
        assert_eq!(reply.items[1].uid, 1000);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
