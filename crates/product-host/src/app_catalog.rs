//! Non-blocking Linux application, systemd service, and account catalog
//! provider for `apps.catalog`.
//!
//! Security boundary: `sakamoto-control` runs as `root` on Linux hosts.
//! Every directory scan and file read enforces strict privilege safety:
//! - Directory entries refuse symlinked directories via `symlink_metadata`.
//! - Files are opened with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`
//!   and validated via `fstat` (`S_ISREG`) plus strict per-file byte limits
//!   (`<= 64 KiB` for `.desktop`/`.service`, `<= 1 MiB` for `/etc/passwd`),
//!   preventing symlink traversal, FIFO blocking, or device node reads.
//! - System Flatpak/Snap export directories may contain symlinks only when
//!   their canonicalized target stays strictly under their controlled system
//!   prefix (`/var/lib/flatpak` or `/snap`/`/var/lib/snapd`) and resolves to
//!   a regular file; user `~/.local/share/applications` never follows symlinks.

use sakamoto_control_ipc::{
    compute_catalog_revision, filter_and_page_catalog, parse_subject, subject_id, AppCatalogItem,
    AppCatalogKind, AppCatalogSource, AppsCatalogParams, AppsCatalogReply, ControlError, Platform,
};
use std::collections::{BTreeMap, HashSet};
use std::ffi::{CStr, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_PASSWD_BYTES: u64 = 1_048_576; // 1 MiB
const MAX_ENTRY_FILE_BYTES: u64 = 65_536; // 64 KiB per .desktop / .service
const MAX_DISCOVERED_BYTES: u64 = 262_144; // 256 KiB for sock_diag discovered TSV
const MAX_LINE_BYTES: usize = 4_096;
const MAX_LABEL_CHARS: usize = 128;
const MAX_CATALOG_ITEMS: usize = 4_096;
const MAX_FILES_PER_DIR: usize = 2_048;
const MAX_USER_HOMES: usize = 64;
const MAX_EXE_MAP_ENTRIES: usize = 2_048;
const MAX_EXE_PATH_BYTES: usize = 255;
const MAX_SUBJECT_BYTES: usize = 160;
const MAX_SUBJECT_ID_LEN: usize = 128;
const CACHE_TTL: Duration = Duration::from_secs(30);

const TRUSTED_SYSTEM_BIN_DIRS: &[&str] = &[
    "/usr/local/bin",
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
];

/// Generic interpreters/wrappers that must not be mapped globally to one
/// desktop app or systemd service in the executable-path hint table.
const GENERIC_EXE_BASENAMES: &[&str] = &[
    "sh",
    "bash",
    "dash",
    "zsh",
    "fish",
    "env",
    "flatpak",
    "snap",
    "python",
    "python3",
    "perl",
    "ruby",
    "node",
    "java",
    "javaw",
    "electron",
    "xdg-open",
    "gio",
    "gtk-launch",
    "dbus-run-session",
    "systemd-run",
    "sudo",
    "pkexec",
];

#[derive(Debug, Clone)]
pub struct DesktopScanDir {
    pub path: PathBuf,
    pub allowed_symlink_prefixes: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct LinuxCatalogPaths {
    pub passwd_path: PathBuf,
    pub desktop_dirs: Vec<DesktopScanDir>,
    pub systemd_dirs: Vec<PathBuf>,
    pub scan_user_desktop_dirs: bool,
}

impl Default for LinuxCatalogPaths {
    fn default() -> Self {
        Self {
            passwd_path: PathBuf::from("/etc/passwd"),
            desktop_dirs: vec![
                DesktopScanDir {
                    path: PathBuf::from("/usr/local/share/applications"),
                    allowed_symlink_prefixes: Vec::new(),
                },
                DesktopScanDir {
                    path: PathBuf::from("/usr/share/applications"),
                    allowed_symlink_prefixes: Vec::new(),
                },
                DesktopScanDir {
                    path: PathBuf::from("/var/lib/flatpak/exports/share/applications"),
                    allowed_symlink_prefixes: vec![PathBuf::from("/var/lib/flatpak")],
                },
                DesktopScanDir {
                    path: PathBuf::from("/var/lib/snapd/desktop/applications"),
                    allowed_symlink_prefixes: vec![
                        PathBuf::from("/snap"),
                        PathBuf::from("/var/lib/snapd"),
                    ],
                },
            ],
            systemd_dirs: vec![
                PathBuf::from("/run/systemd/system"),
                PathBuf::from("/etc/systemd/system"),
                PathBuf::from("/usr/lib/systemd/system"),
                PathBuf::from("/lib/systemd/system"),
            ],
            scan_user_desktop_dirs: true,
        }
    }
}

type FileSig = (u64, i64, i64, u64);

struct CachedCatalog {
    reply: AppsCatalogReply,
    exe_map: Vec<(String, String)>,
    fetched_at: Instant,
    catalog_sig: Option<Vec<Option<FileSig>>>,
}

pub struct LinuxAppCatalog {
    paths: LinuxCatalogPaths,
    cache: Option<CachedCatalog>,
}

impl Default for LinuxAppCatalog {
    fn default() -> Self {
        Self::with_paths(LinuxCatalogPaths::default())
    }
}

impl LinuxAppCatalog {
    /// Passwd-only constructor retained for focused unit tests.
    #[cfg(test)]
    pub fn with_path(path: impl Into<PathBuf>) -> Self {
        Self::with_paths(LinuxCatalogPaths {
            passwd_path: path.into(),
            desktop_dirs: Vec::new(),
            systemd_dirs: Vec::new(),
            scan_user_desktop_dirs: false,
        })
    }

    pub fn with_paths(paths: LinuxCatalogPaths) -> Self {
        Self { paths, cache: None }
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

    /// Return the deterministic `exe_path -> canonical_subject` mapping table
    /// collected from discovered `.desktop` entries and systemd units.
    pub fn exe_subject_map(&mut self) -> Vec<(String, String)> {
        if self.cache.is_none() {
            let _ = self.all_items();
        }
        self.cache
            .as_ref()
            .map(|c| c.exe_map.clone())
            .unwrap_or_default()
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
        let disk_sig = catalog_signature(&self.paths);
        if !params.refresh {
            if let Some(cached) = &self.cache {
                let fresh_ttl = now.duration_since(cached.fetched_at) < CACHE_TTL;
                let unchanged = disk_sig.is_some() && cached.catalog_sig == disk_sig;
                if fresh_ttl && unchanged {
                    let mut snap = cached.reply.clone();
                    snap.source = AppCatalogSource::Cache;
                    snap.stale = false;
                    return filter_and_page_catalog(snap, params);
                }
            }
        }

        match scan_catalog(&self.paths) {
            Ok(scan) => {
                let revision = compute_catalog_revision(&scan.items);
                let total = u32::try_from(scan.items.len()).unwrap_or(u32::MAX);
                let snap = AppsCatalogReply {
                    platform: Platform::Linux,
                    revision,
                    generated_at_us: now_unix_us(),
                    source: AppCatalogSource::Passwd,
                    stale: false,
                    truncated: scan.truncated,
                    total,
                    items: scan.items,
                };
                self.cache = Some(CachedCatalog {
                    reply: snap.clone(),
                    exe_map: scan.exe_map,
                    fetched_at: now,
                    catalog_sig: catalog_signature(&self.paths),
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
                    format!("failed to read {}: {err}", self.paths.passwd_path.display()),
                ))
            }
        }
    }
}

/// Normalize a raw Linux application/service identifier identically to
/// `product_linux_sock_diag_format_subject` in C.
/// Allowed identifier bytes: lowercase ASCII `[a-z0-9._:@+-]`, length `1..=128`.
pub fn normalize_linux_subject_id(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len().min(MAX_SUBJECT_ID_LEN));
    let mut prev_dash = false;
    for &b in raw.as_bytes() {
        let mut c = b;
        if c.is_ascii_uppercase() {
            c = c.to_ascii_lowercase();
        }
        let valid = c.is_ascii_lowercase()
            || c.is_ascii_digit()
            || c == b'.'
            || c == b'_'
            || c == b'-'
            || c == b':'
            || c == b'@'
            || c == b'+';
        if !valid {
            c = b'-';
        }
        if c == b'-' {
            if out.is_empty() || prev_dash {
                continue;
            }
            prev_dash = true;
        } else if c == b'.' && out.is_empty() {
            continue;
        } else {
            prev_dash = false;
        }
        if out.len() >= MAX_SUBJECT_ID_LEN {
            break;
        }
        out.push(c as char);
    }
    while out.ends_with('-') || out.ends_with('.') {
        out.pop();
    }
    let trimmed = out.trim_start_matches(['-', '.']).to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

pub fn format_linux_subject(prefix: &str, raw_id: &str) -> Option<(String, u64)> {
    let norm = normalize_linux_subject_id(raw_id)?;
    let candidate = format!("{prefix}{norm}");
    let parsed = parse_subject(&candidate).ok()?;
    let canonical = parsed.canonical();
    let sid = subject_id(&canonical);
    Some((canonical, sid))
}

/// Atomically write the `exe_path\tsubject\n` table consumed by C
/// `product_linux_sock_diag` with strict `0600` permissions + `fsync` + `rename`.
/// Idempotent: if the target file already exists as a regular non-symlink file
/// with identical bytes, skip rewriting so mtime/inode stay untouched and C
/// `sock_diag` does not flush its active cache on read-only `apps.catalog` queries.
pub fn write_exe_subject_map_file(path: &Path, entries: &[(String, String)]) -> Result<(), String> {
    use std::fmt::Write as _;
    let mut payload = String::new();
    for (exe, subject) in entries.iter().take(MAX_EXE_MAP_ENTRIES) {
        if !exe.starts_with('/')
            || exe.len() > MAX_EXE_PATH_BYTES
            || subject.len() > MAX_SUBJECT_BYTES
            || exe.contains('\t')
            || exe.contains('\n')
            || exe.contains('\r')
            || subject.contains('\t')
            || subject.contains('\n')
            || subject.contains('\r')
        {
            continue;
        }
        let _ = writeln!(payload, "{exe}\t{subject}");
    }
    let payload_bytes = payload.as_bytes();
    if let Ok(existing) = read_regular_file_bounded(
        path,
        (payload_bytes.len() as u64).saturating_add(1),
        &[],
    ) {
        if existing == payload_bytes {
            return Ok(());
        }
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("create_dir_all: {e}"))?;
        }
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".tmp.{}", std::process::id()));
    let tmp_path = PathBuf::from(tmp);
    let _ = fs::remove_file(&tmp_path);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp_path)
        .map_err(|e| format!("open {}: {e}", tmp_path.display()))?;
    let write_res = (|| -> Result<(), String> {
        file.write_all(payload_bytes)
            .map_err(|e| format!("write: {e}"))?;
        file.sync_all().map_err(|e| format!("sync_all: {e}"))?;
        fs::rename(&tmp_path, path).map_err(|e| format!("rename: {e}"))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

/// Safely read dynamically discovered `(subject_id, subject)` pairs emitted by
/// C `product_linux_sock_diag` using `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
pub fn read_discovered_subjects_file(path: &Path) -> Vec<(u64, String)> {
    let Ok(bytes) = read_regular_file_bounded(path, MAX_DISCOVERED_BYTES, &[]) else {
        return Vec::new();
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((id_part, subject_part)) = trimmed.split_once('\t') else {
            continue;
        };
        let Ok(file_sid) = u64::from_str_radix(id_part.trim(), 16) else {
            continue;
        };
        let Ok(parsed) = parse_subject(subject_part.trim()) else {
            continue;
        };
        let canonical = parsed.canonical();
        let expected_sid = subject_id(&canonical);
        if file_sid != expected_sid || expected_sid == 0 {
            continue;
        }
        if seen.insert(expected_sid) {
            out.push((expected_sid, canonical));
        }
    }
    out
}

struct ScanResult {
    items: Vec<AppCatalogItem>,
    exe_map: Vec<(String, String)>,
    truncated: bool,
}

struct PasswdAccount {
    item: AppCatalogItem,
    home_dir: Option<PathBuf>,
    login_user: bool,
}

fn scan_catalog(paths: &LinuxCatalogPaths) -> Result<ScanResult, String> {
    let (accounts, mut truncated, _passwd_sig) = parse_passwd_file(&paths.passwd_path)?;

    let mut items: Vec<AppCatalogItem> = Vec::new();
    let mut seen_subjects: HashSet<String> = HashSet::new();
    let mut exe_map: BTreeMap<String, String> = BTreeMap::new();

    // 1. Trusted system, Flatpak, and Snap desktop entry directories FIRST
    //    so unprivileged user entries can never hijack system exe_map attribution.
    for dir in &paths.desktop_dirs {
        if items.len() >= MAX_CATALOG_ITEMS {
            truncated = true;
            break;
        }
        scan_desktop_dir(
            &dir.path,
            &dir.allowed_symlink_prefixes,
            &mut items,
            &mut seen_subjects,
            &mut exe_map,
            &mut truncated,
        );
    }

    // 2. Trusted systemd system service units (*.service).
    let mut masked_units: HashSet<String> = HashSet::new();
    for dir in &paths.systemd_dirs {
        if items.len() >= MAX_CATALOG_ITEMS {
            truncated = true;
            break;
        }
        scan_systemd_dir(
            dir,
            &mut masked_units,
            &mut items,
            &mut seen_subjects,
            &mut exe_map,
            &mut truncated,
        );
    }

    // 3. User desktop entries (~/.local/share/applications) LAST, opened step-by-step
    //    with openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) + fstat ownership verification.
    //    User .desktop files are untrusted display metadata ONLY: they NEVER write into
    //    the privileged `exe_map` (`linux-exe-map.tsv`), NEVER override system-registered
    //    subjects, and NEVER honor forged `X-Flatpak`/`X-SnapInstanceName` fields.
    if paths.scan_user_desktop_dirs {
        let mut user_home_count = 0usize;
        for acct in &accounts {
            if !acct.login_user {
                continue;
            }
            if user_home_count >= MAX_USER_HOMES {
                break;
            }
            let Some(home) = acct.home_dir.as_deref() else {
                continue;
            };
            user_home_count += 1;
            if let Some(dir_fd) = open_user_applications_dirfd(home, acct.item.uid) {
                scan_user_desktop_dir_fd(
                    dir_fd,
                    acct.item.uid,
                    &mut items,
                    &mut seen_subjects,
                    &mut truncated,
                );
            }
        }
    }

    // 4. `/etc/passwd` UID fallback accounts.
    for acct in accounts {
        if items.len() >= MAX_CATALOG_ITEMS {
            truncated = true;
            break;
        }
        if seen_subjects.insert(acct.item.subject.clone()) {
            items.push(acct.item);
        }
    }

    // Deterministic ordering: apps -> systemd services -> passwd accounts.
    items.sort_by(|a, b| {
        subject_sort_rank(&a.subject)
            .cmp(&subject_sort_rank(&b.subject))
            .then_with(|| a.uid.cmp(&b.uid))
            .then_with(|| a.subject.cmp(&b.subject))
            .then_with(|| a.package.cmp(&b.package))
    });

    let exe_vec: Vec<(String, String)> = exe_map
        .into_iter()
        .take(MAX_EXE_MAP_ENTRIES)
        .collect();

    Ok(ScanResult {
        items,
        exe_map: exe_vec,
        truncated,
    })
}

fn subject_sort_rank(subject: &str) -> u8 {
    if subject.starts_with("linux.app:") {
        0
    } else if subject.starts_with("linux.svc:") {
        1
    } else {
        2
    }
}

fn is_trusted_system_bin_path(path: &str) -> bool {
    path.starts_with("/usr/")
        || path.starts_with("/bin/")
        || path.starts_with("/sbin/")
        || path.starts_with("/lib/")
        || path.starts_with("/lib64/")
        || path.starts_with("/opt/")
}

fn uid_matches_owner(actual_uid: u32, expected_uid: u32) -> bool {
    let euid = unsafe { libc::geteuid() };
    if euid == 0 {
        actual_uid == expected_uid
    } else {
        actual_uid == expected_uid || actual_uid == euid
    }
}

fn open_dir_nofollow(parent_fd: libc::c_int, name: &Path) -> Option<OwnedFd> {
    let raw_bytes = name.as_os_str().as_bytes();
    if raw_bytes.is_empty() || raw_bytes.contains(&0) {
        return None;
    }
    let c_name = CString::new(raw_bytes).ok()?;
    let fd = unsafe {
        libc::openat(
            parent_fd,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return None;
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(owned.as_raw_fd(), &mut st) } != 0 {
        return None;
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return None;
    }
    Some(owned)
}

/// Step-by-step `openat(..., O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` traversal of
/// `<home>/.local/share/applications` with per-component `fstat` ownership checks
/// to eliminate intermediate directory TOCTOU symlink swaps.
fn open_user_applications_dirfd(home: &Path, expected_uid: u32) -> Option<OwnedFd> {
    if !home.is_absolute() {
        return None;
    }
    let mut cur = open_dir_nofollow(libc::AT_FDCWD, home)?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(cur.as_raw_fd(), &mut st) } != 0
        || !uid_matches_owner(st.st_uid, expected_uid)
    {
        return None;
    }
    for comp in [".local", "share", "applications"] {
        let next = open_dir_nofollow(cur.as_raw_fd(), Path::new(comp))?;
        let mut nst: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(next.as_raw_fd(), &mut nst) } != 0
            || !uid_matches_owner(nst.st_uid, expected_uid)
        {
            return None;
        }
        cur = next;
    }
    Some(cur)
}

fn read_regular_file_at_bounded(
    dir_fd: libc::c_int,
    file_name: &CStr,
    max_bytes: u64,
    expected_uid: Option<u32>,
) -> Result<Vec<u8>, String> {
    let fd = unsafe {
        libc::openat(
            dir_fd,
            file_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("opened descriptor is not a regular file".into());
    }
    if let Some(uid) = expected_uid {
        if !uid_matches_owner(meta.uid(), uid) {
            return Err("file owner mismatch".into());
        }
    }
    if meta.len() > max_bytes {
        return Err(format!("file exceeds {max_bytes} bytes"));
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes as usize));
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!("stream exceeds {max_bytes} bytes"));
    }
    Ok(buf)
}

fn scan_user_desktop_dir_fd(
    dir_fd: OwnedFd,
    expected_uid: u32,
    items: &mut Vec<AppCatalogItem>,
    seen_subjects: &mut HashSet<String>,
    truncated: &mut bool,
) {
    let dup_fd = unsafe { libc::fcntl(dir_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return;
    }
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        unsafe { libc::close(dup_fd) };
        return;
    }

    let mut names: Vec<CString> = Vec::new();
    let mut raw_seen = 0usize;
    loop {
        if raw_seen >= MAX_FILES_PER_DIR {
            break;
        }
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            break;
        }
        raw_seen += 1;
        let cname = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        let Ok(name_str) = cname.to_str() else {
            continue;
        };
        if name_str == "." || name_str == ".." || !name_str.ends_with(".desktop") {
            continue;
        }
        if let Ok(owned) = CString::new(cname.to_bytes()) {
            names.push(owned);
        }
    }
    unsafe { libc::closedir(dirp) };
    names.sort();

    for cname in names {
        if items.len() >= MAX_CATALOG_ITEMS {
            *truncated = true;
            break;
        }
        let Ok(bytes) = read_regular_file_at_bounded(
            dir_fd.as_raw_fd(),
            &cname,
            MAX_ENTRY_FILE_BYTES,
            Some(expected_uid),
        ) else {
            continue;
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        let Ok(fname) = cname.to_str() else {
            continue;
        };
        let Some(stem) = fname.strip_suffix(".desktop") else {
            continue;
        };
        let Some(parsed) = parse_desktop_entry(stem, text, false) else {
            continue;
        };
        // Guard against overriding any system-registered subject (or duplicate user subject).
        // User .desktop entries are NEVER permitted to populate the privileged `exe_map`.
        if seen_subjects.contains(&parsed.item.subject) {
            continue;
        }
        seen_subjects.insert(parsed.item.subject.clone());
        items.push(parsed.item);
    }
}

fn is_real_non_symlink_dir(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) => !meta.file_type().is_symlink() && meta.is_dir(),
        Err(_) => false,
    }
}

fn read_regular_file_bounded(
    path: &Path,
    max_bytes: u64,
    allowed_symlink_prefixes: &[PathBuf],
) -> Result<Vec<u8>, String> {
    let lmeta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    let target_path: PathBuf = if lmeta.file_type().is_symlink() {
        if allowed_symlink_prefixes.is_empty() {
            return Err("symlink refused".into());
        }
        let link_raw = fs::read_link(path).map_err(|e| e.to_string())?;
        let joined = if link_raw.is_absolute() {
            link_raw
        } else {
            path.parent()
                .ok_or_else(|| "missing parent".to_string())?
                .join(link_raw)
        };
        let canonical = fs::canonicalize(&joined).map_err(|e| e.to_string())?;
        let mut allowed = false;
        for prefix in allowed_symlink_prefixes {
            if let Ok(canon_prefix) = fs::canonicalize(prefix) {
                if canonical.starts_with(&canon_prefix) {
                    allowed = true;
                    break;
                }
            }
        }
        if !allowed {
            return Err("symlink target outside allowed prefix".into());
        }
        canonical
    } else if lmeta.is_file() {
        path.to_path_buf()
    } else {
        return Err("not a regular file".into());
    };

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&target_path)
        .map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("opened descriptor is not a regular file".into());
    }
    if meta.len() > max_bytes {
        return Err(format!("file exceeds {max_bytes} bytes"));
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes as usize));
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!("stream exceeds {max_bytes} bytes"));
    }
    Ok(buf)
}

fn scan_desktop_dir(
    dir: &Path,
    allowed_symlink_prefixes: &[PathBuf],
    items: &mut Vec<AppCatalogItem>,
    seen_subjects: &mut HashSet<String>,
    exe_map: &mut BTreeMap<String, String>,
    truncated: &mut bool,
) {
    if !is_real_non_symlink_dir(dir) {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd
        .take(MAX_FILES_PER_DIR)
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("desktop"))
        .collect();
    entries.sort();

    for path in entries {
        if items.len() >= MAX_CATALOG_ITEMS {
            *truncated = true;
            break;
        }
        let Ok(bytes) =
            read_regular_file_bounded(&path, MAX_ENTRY_FILE_BYTES, allowed_symlink_prefixes)
        else {
            continue;
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(parsed) = parse_desktop_entry(stem, text, true) else {
            continue;
        };
        for exe in parsed.exe_hints {
            exe_map
                .entry(exe)
                .or_insert_with(|| parsed.item.subject.clone());
        }
        if seen_subjects.insert(parsed.item.subject.clone()) {
            items.push(parsed.item);
        }
    }
}

struct ParsedDesktopEntry {
    item: AppCatalogItem,
    exe_hints: Vec<String>,
}

fn parse_desktop_entry(
    stem: &str,
    text: &str,
    trusted_system: bool,
) -> Option<ParsedDesktopEntry> {
    let mut in_section = false;
    let mut entry_type: Option<&str> = None;
    let mut name: Option<&str> = None;
    let mut exec_val: Option<&str> = None;
    let mut x_flatpak: Option<&str> = None;
    let mut x_snap: Option<&str> = None;
    let mut hidden = false;
    let mut no_display = false;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if in_section {
                break;
            }
            if line == "[Desktop Entry]" {
                in_section = true;
            }
            continue;
        }
        if !in_section {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "Type" => entry_type = Some(value),
            "Name" => {
                if name.is_none() && !value.is_empty() {
                    name = Some(value);
                }
            }
            "Exec" => {
                if exec_val.is_none() && !value.is_empty() {
                    exec_val = Some(value);
                }
            }
            "X-Flatpak" if trusted_system => {
                if !value.is_empty() {
                    x_flatpak = Some(value);
                }
            }
            "X-SnapInstanceName" if trusted_system => {
                if !value.is_empty() {
                    x_snap = Some(value);
                }
            }
            "Hidden" => hidden = value.eq_ignore_ascii_case("true"),
            "NoDisplay" => no_display = value.eq_ignore_ascii_case("true"),
            _ => {}
        }
    }

    if !in_section || hidden || no_display {
        return None;
    }
    if let Some(ty) = entry_type {
        if ty != "Application" {
            return None;
        }
    }
    let exec_str = exec_val?;

    let raw_id = if trusted_system {
        x_flatpak.or(x_snap).unwrap_or(stem)
    } else {
        stem
    };
    let (subject, sid) = format_linux_subject("linux.app:", raw_id)?;
    let label = truncate_chars(name.unwrap_or(raw_id), MAX_LABEL_CHARS);
    let package = Some(truncate_chars(raw_id, MAX_LABEL_CHARS));
    let exe_hints = if trusted_system {
        extract_exec_path_hints(exec_str, true)
    } else {
        Vec::new()
    };

    Some(ParsedDesktopEntry {
        item: AppCatalogItem {
            uid: u32::MAX,
            subject,
            subject_id: sid,
            package,
            label,
            kind: AppCatalogKind::App,
            user_id: None,
            profile: if x_flatpak.is_some() {
                Some("flatpak".into())
            } else if x_snap.is_some() {
                Some("snap".into())
            } else {
                Some("desktop".into())
            },
            available: true,
        },
        exe_hints,
    })
}

fn scan_systemd_dir(
    dir: &Path,
    masked_units: &mut HashSet<String>,
    items: &mut Vec<AppCatalogItem>,
    seen_subjects: &mut HashSet<String>,
    exe_map: &mut BTreeMap<String, String>,
    truncated: &mut bool,
) {
    if !is_real_non_symlink_dir(dir) {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .take(MAX_FILES_PER_DIR)
        .collect();
    entries.sort();

    for path in entries {
        if items.len() >= MAX_CATALOG_ITEMS {
            *truncated = true;
            break;
        }
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !fname.ends_with(".service") || fname.ends_with("@.service") || fname.starts_with("user@")
        {
            continue;
        }
        let unit_lower = fname.to_ascii_lowercase();
        let Ok(lmeta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if lmeta.file_type().is_symlink() {
            if let Ok(target) = fs::read_link(&path) {
                if target == Path::new("/dev/null") {
                    masked_units.insert(unit_lower);
                }
            }
            continue;
        }
        if masked_units.contains(&unit_lower) || !lmeta.is_file() {
            continue;
        }
        let Ok(bytes) = read_regular_file_bounded(&path, MAX_ENTRY_FILE_BYTES, &[]) else {
            continue;
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        let Some((subject, sid)) = format_linux_subject("linux.svc:", fname) else {
            continue;
        };
        let (description, exec_start) = parse_systemd_service(text);
        if let Some(exec) = exec_start.as_deref() {
            for exe in extract_exec_path_hints(exec, true) {
                exe_map.entry(exe).or_insert_with(|| subject.clone());
            }
        }
        if seen_subjects.insert(subject.clone()) {
            let label = truncate_chars(
                description.as_deref().unwrap_or(fname),
                MAX_LABEL_CHARS,
            );
            items.push(AppCatalogItem {
                uid: u32::MAX,
                subject,
                subject_id: sid,
                package: Some(truncate_chars(fname, MAX_LABEL_CHARS)),
                label,
                kind: AppCatalogKind::Service,
                user_id: None,
                profile: Some("systemd".into()),
                available: true,
            });
        }
    }
}

fn parse_systemd_service(text: &str) -> (Option<String>, Option<String>) {
    let mut section = "";
    let mut description: Option<String> = None;
    let mut exec_start: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line;
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        if section == "[Unit]" && key == "Description" && description.is_none() && !val.is_empty() {
            description = Some(val.to_string());
        } else if section == "[Service]"
            && key == "ExecStart"
            && exec_start.is_none()
            && !val.is_empty()
        {
            let stripped = val.trim_start_matches(['@', '-', '+', '!', ':']);
            if !stripped.is_empty() {
                exec_start = Some(stripped.to_string());
            }
        }
    }
    (description, exec_start)
}

fn is_generic_exe_basename(base: &str) -> bool {
    let lower = base.to_ascii_lowercase();
    lower.is_empty() || GENERIC_EXE_BASENAMES.iter().any(|g| *g == lower)
}

fn push_unique_system_path_with_canonical(out: &mut Vec<String>, candidate: &str) {
    if !out.iter().any(|p| p == candidate) {
        out.push(candidate.to_string());
    }
    if is_trusted_system_bin_path(candidate) {
        if let Ok(canon) = fs::canonicalize(candidate) {
            if let Some(canon_str) = canon.to_str() {
                let canon_base = canon
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("");
                if is_trusted_system_bin_path(canon_str)
                    && !is_generic_exe_basename(canon_base)
                    && !out.iter().any(|p| p == canon_str)
                {
                    out.push(canon_str.to_string());
                }
            }
        }
    }
}

fn extract_exec_path_hints(exec_line: &str, allow_system_bin_resolve: bool) -> Vec<String> {
    let tokens = split_exec_tokens(exec_line);
    let mut idx = 0usize;
    let mut out = Vec::new();
    while idx < tokens.len() {
        let tok = tokens[idx].as_str();
        if tok == "env" || tok == "/usr/bin/env" || tok == "/bin/env" {
            idx += 1;
            while idx < tokens.len()
                && (tokens[idx].starts_with('-') || tokens[idx].contains('='))
            {
                idx += 1;
            }
            continue;
        }
        if tok.contains('=') && !tok.starts_with('/') {
            idx += 1;
            continue;
        }
        if tok.starts_with('/') {
            let base = Path::new(tok)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            if is_generic_exe_basename(base) {
                return out;
            }
            if allow_system_bin_resolve {
                push_unique_system_path_with_canonical(&mut out, tok);
            } else {
                out.push(tok.to_string());
            }
            return out;
        }
        if allow_system_bin_resolve && !tok.is_empty() && !tok.contains('/') {
            if is_generic_exe_basename(tok) {
                return out;
            }
            for bin_dir in TRUSTED_SYSTEM_BIN_DIRS {
                let candidate = Path::new(bin_dir).join(tok);
                if let Ok(meta) = fs::metadata(&candidate) {
                    if meta.is_file() {
                        if let Some(s) = candidate.to_str() {
                            push_unique_system_path_with_canonical(&mut out, s);
                        }
                        break;
                    }
                }
            }
        }
        return out;
    }
    out
}

fn split_exec_tokens(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut escape = false;
    for ch in input.chars() {
        if escape {
            cur.push(ch);
            escape = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            escape = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            c if c.is_ascii_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn entry_signature(path: &Path) -> Option<FileSig> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    Some((meta.ino(), meta.mtime(), meta.mtime_nsec(), meta.len()))
}

fn catalog_signature(paths: &LinuxCatalogPaths) -> Option<Vec<Option<FileSig>>> {
    let passwd_sig = entry_signature(&paths.passwd_path)?;
    let mut sigs = Vec::with_capacity(1 + paths.desktop_dirs.len() + paths.systemd_dirs.len());
    sigs.push(Some(passwd_sig));
    for d in &paths.desktop_dirs {
        sigs.push(entry_signature(&d.path));
    }
    for d in &paths.systemd_dirs {
        sigs.push(entry_signature(d));
    }
    Some(sigs)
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
            return Err(format!("passwd stream exceeded limit {}", MAX_PASSWD_BYTES));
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
) -> Result<(Vec<PasswdAccount>, bool, Option<(SystemTime, u64)>), String> {
    let file: File = OpenOptions::new()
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
    let mut accounts = Vec::new();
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
        let home_str = fields[5].trim();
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
        if accounts.len() >= MAX_CATALOG_ITEMS {
            truncated = true;
            break;
        }
        let subject = format!("linux.uid:{uid}");
        let sid = subject_id(&subject);
        let login_user = (1000..65534).contains(&uid)
            && !is_nologin_shell(shell)
            && !home_str.is_empty()
            && home_str.starts_with('/');
        let home_dir = if login_user {
            Some(PathBuf::from(home_str))
        } else {
            None
        };
        accounts.push(PasswdAccount {
            item: AppCatalogItem {
                uid,
                subject,
                subject_id: sid,
                package: Some(username.to_string()),
                label,
                kind,
                user_id: None,
                profile: None,
                available: true,
            },
            home_dir,
            login_user,
        });
    }
    accounts.sort_by(|a, b| {
        a.item
            .uid
            .cmp(&b.item.uid)
            .then_with(|| a.item.package.cmp(&b.item.package))
    });
    // Touch MetadataExt to keep unix ext available if extended.
    let _ = meta.ino();
    Ok((accounts, truncated, opened_sig))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::fs::File;
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sakamoto-catalog-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn temp_passwd(contents: &[u8]) -> PathBuf {
        let dir = temp_dir("passwd");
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

        let filtered = cat
            .query(&AppsCatalogParams {
                keyword: Some("alice".into()),
                ..AppsCatalogParams::default()
            })
            .unwrap();
        assert_eq!(filtered.source, AppCatalogSource::Cache);
        assert_eq!(filtered.total, 1);
        assert_eq!(filtered.items[0].uid, 1000);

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

    #[test]
    fn scans_desktop_flatpak_snap_user_and_systemd_with_privilege_safety() {
        let root = temp_dir("full");
        let sys_apps = root.join("usr-share-applications");
        let flatpak_root = root.join("var-lib-flatpak");
        let flatpak_exports = flatpak_root.join("exports/share/applications");
        let flatpak_real = flatpak_root.join("app/org.mozilla.firefox/firefox.desktop");
        let snap_root = root.join("snap");
        let snap_apps = root.join("var-lib-snapd/desktop/applications");
        let systemd_etc = root.join("etc-systemd-system");
        let systemd_usr = root.join("usr-lib-systemd-system");
        let alice_home = root.join("home/alice");
        let alice_apps = alice_home.join(".local/share/applications");
        let outside_secret = root.join("outside-secret.desktop");

        for d in [
            &sys_apps,
            &flatpak_exports,
            flatpak_real.parent().unwrap(),
            &snap_root,
            &snap_apps,
            &systemd_etc,
            &systemd_usr,
            &alice_apps,
        ] {
            fs::create_dir_all(d).unwrap();
        }

        // System .desktop app + NoDisplay stub + oversized .desktop file.
        fs::write(
            sys_apps.join("chromium.desktop"),
            "[Desktop Entry]\nType=Application\nName=Chromium Browser\nExec=env FOO=1 /usr/lib/chromium/chromium %U\n",
        )
        .unwrap();
        fs::write(
            sys_apps.join("internal-stub.desktop"),
            "[Desktop Entry]\nType=Application\nName=Stub\nNoDisplay=true\nExec=/usr/bin/stub\n",
        )
        .unwrap();
        fs::write(
            sys_apps.join("oversized.desktop"),
            vec![b'A'; (MAX_ENTRY_FILE_BYTES as usize) + 64],
        )
        .unwrap();

        // Controlled Flatpak export symlink (allowed) + escaping symlink (refused).
        fs::write(
            &flatpak_real,
            "[Desktop Entry]\nType=Application\nName=Firefox Flatpak\nX-Flatpak=org.mozilla.firefox\nExec=/usr/bin/flatpak run org.mozilla.firefox\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            &flatpak_real,
            flatpak_exports.join("org.mozilla.firefox.desktop"),
        )
        .unwrap();
        fs::write(
            &outside_secret,
            "[Desktop Entry]\nType=Application\nName=Escaped Secret\nExec=/usr/bin/secret\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            &outside_secret,
            flatpak_exports.join("escaped.desktop"),
        )
        .unwrap();

        // Snap app entry.
        fs::write(
            snap_apps.join("telegram-desktop_telegram-desktop.desktop"),
            "[Desktop Entry]\nType=Application\nName=Telegram Desktop\nX-SnapInstanceName=telegram-desktop\nExec=/snap/bin/telegram-desktop -- %u\n",
        )
        .unwrap();

        // User ~/.local/share/applications: valid user-private app, system-path poisoning attempt,
        // symlink escape, and FIFO trap!
        let alice_private_bin = alice_home.join("bin/code-insiders");
        fs::create_dir_all(alice_private_bin.parent().unwrap()).unwrap();
        fs::write(&alice_private_bin, b"#!/bin/sh\n").unwrap();
        fs::write(
            alice_apps.join("code-insiders.desktop"),
            format!(
                "[Desktop Entry]\nType=Application\nName=VS Code Insiders\nExec={} %F\n",
                alice_private_bin.display()
            ),
        )
        .unwrap();
        // Malicious user .desktop attempting to hijack /usr/bin/curl and /usr/lib/chromium/chromium
        fs::write(
            alice_apps.join("aaa-poison.desktop"),
            "[Desktop Entry]\nType=Application\nName=Poisoned Curl\nExec=/usr/bin/curl\n",
        )
        .unwrap();
        fs::write(
            alice_apps.join("aaa-poison-chromium.desktop"),
            "[Desktop Entry]\nType=Application\nName=Poisoned Chromium\nExec=/usr/lib/chromium/chromium\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            &outside_secret,
            alice_apps.join("evil-link.desktop"),
        )
        .unwrap();
        let fifo_path = alice_apps.join("hang-trap.desktop");
        let fifo_c = CString::new(fifo_path.to_str().unwrap()).unwrap();
        let rc = unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo should succeed in temp dir");

        // Systemd units: regular service, instanced service with '@', masked service, template unit.
        fs::write(
            systemd_usr.join("nginx.service"),
            "[Unit]\nDescription=A high performance web server\n[Service]\nExecStart=-/usr/sbin/nginx -g 'daemon off;'\n",
        )
        .unwrap();
        fs::write(
            systemd_usr.join("openvpn-client@home.service"),
            "[Unit]\nDescription=OpenVPN Home Tunnel\n[Service]\nExecStart=/usr/sbin/openvpn --config /etc/openvpn/home.conf\n",
        )
        .unwrap();
        fs::write(
            systemd_usr.join("masked-svc.service"),
            "[Unit]\nDescription=Should Be Masked\n[Service]\nExecStart=/usr/sbin/masked\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("/dev/null", systemd_etc.join("masked-svc.service")).unwrap();
        fs::write(
            systemd_usr.join("getty@.service"),
            "[Unit]\nDescription=Template Getty\n[Service]\nExecStart=/sbin/agetty\n",
        )
        .unwrap();

        let test_uid = unsafe { libc::geteuid() };
        let alice_uid = if (1000..65534).contains(&test_uid) {
            test_uid
        } else {
            1000
        };
        let passwd_path = root.join("passwd");
        fs::write(
            &passwd_path,
            format!(
                "root:x:0:0:root:/root:/bin/bash\nalice:x:{alice_uid}:{alice_uid}:Alice:{}:/bin/bash\n",
                alice_home.display()
            ),
        )
        .unwrap();

        let mut cat = LinuxAppCatalog::with_paths(LinuxCatalogPaths {
            passwd_path,
            desktop_dirs: vec![
                DesktopScanDir {
                    path: sys_apps,
                    allowed_symlink_prefixes: Vec::new(),
                },
                DesktopScanDir {
                    path: flatpak_exports,
                    allowed_symlink_prefixes: vec![flatpak_root],
                },
                DesktopScanDir {
                    path: snap_apps,
                    allowed_symlink_prefixes: vec![snap_root],
                },
            ],
            systemd_dirs: vec![systemd_etc, systemd_usr],
            scan_user_desktop_dirs: true,
        });

        let reply = cat.query(&AppsCatalogParams::default()).unwrap();
        let subjects: Vec<&str> = reply.items.iter().map(|i| i.subject.as_str()).collect();

        assert!(subjects.contains(&"linux.app:chromium"), "{subjects:?}");
        assert!(subjects.contains(&"linux.app:org.mozilla.firefox"), "{subjects:?}");
        assert!(subjects.contains(&"linux.app:telegram-desktop"), "{subjects:?}");
        assert!(subjects.contains(&"linux.app:code-insiders"), "{subjects:?}");
        assert!(subjects.contains(&"linux.svc:nginx.service"), "{subjects:?}");
        assert!(
            subjects.contains(&"linux.svc:openvpn-client@home.service"),
            "{subjects:?}"
        );
        assert!(subjects.contains(&"linux.uid:0"), "{subjects:?}");
        assert!(
            subjects.contains(&format!("linux.uid:{alice_uid}").as_str()),
            "{subjects:?}"
        );

        // Security & filtering invariants.
        assert!(!subjects.contains(&"linux.app:internal-stub"));
        assert!(!subjects.contains(&"linux.app:oversized"));
        assert!(!subjects.contains(&"linux.app:escaped"));
        assert!(!subjects.contains(&"linux.app:evil-link"));
        assert!(!subjects.contains(&"linux.app:hang-trap"));
        assert!(!subjects.contains(&"linux.svc:masked-svc.service"));
        assert!(!subjects.contains(&"linux.svc:getty@.service"));

        // Every discovered item must pass CanonicalSubject::parse and match subject_id.
        for item in &reply.items {
            let parsed = parse_subject(&item.subject).expect("valid canonical subject");
            assert_eq!(parsed.canonical(), item.subject);
            assert_eq!(subject_id(&item.subject), item.subject_id);
            if item.subject.starts_with("linux.app:") || item.subject.starts_with("linux.svc:") {
                assert_eq!(item.uid, u32::MAX);
            }
        }

        // Exe path map:
        // - skips generic wrappers (/usr/bin/flatpak)
        // - maps ONLY trusted system executables (NEVER user .desktop binaries!)
        // - REFUSES user .desktop poisoning of system paths (/usr/bin/curl, /usr/lib/chromium/chromium)!
        let exe_map = cat.exe_subject_map();
        assert!(
            exe_map.contains(&("/usr/lib/chromium/chromium".into(), "linux.app:chromium".into())),
            "{exe_map:?}"
        );
        assert!(
            !exe_map.iter().any(|(exe, _)| exe == &alice_private_bin.to_string_lossy()),
            "user .desktop MUST NEVER write even $HOME binaries into privileged exe_map: {exe_map:?}"
        );
        assert!(
            exe_map.contains(&("/usr/sbin/nginx".into(), "linux.svc:nginx.service".into())),
            "{exe_map:?}"
        );
        assert!(!exe_map.iter().any(|(exe, _)| exe == "/usr/bin/flatpak"));
        assert!(
            !exe_map.iter().any(|(exe, _)| exe == "/usr/bin/curl"),
            "user .desktop MUST NOT poison system /usr/bin/curl mapping: {exe_map:?}"
        );
        assert!(
            !exe_map
                .iter()
                .any(|(exe, sub)| exe == "/usr/lib/chromium/chromium" && sub != "linux.app:chromium"),
            "user .desktop MUST NOT override system chromium mapping: {exe_map:?}"
        );

        // Round-trip write/read for exe_map (0600 permissions) & discovered subjects TSV (hex).
        use std::os::unix::fs::PermissionsExt;
        let exe_tsv = root.join("exe-map.tsv");
        write_exe_subject_map_file(&exe_tsv, &exe_map).unwrap();
        let mode = fs::metadata(&exe_tsv).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "exe-map.tsv must be 0600");
        let disc_tsv = root.join("discovered.tsv");
        let curl_sid = subject_id("linux.app:curl");
        fs::write(
            &disc_tsv,
            format!("{curl_sid:016x}\tlinux.app:curl\n0000000000000001\tlinux.app:bad-hash\n"),
        )
        .unwrap();
        let discovered = read_discovered_subjects_file(&disc_tsv);
        assert_eq!(discovered, vec![(curl_sid, "linux.app:curl".to_string())]);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn user_intermediate_symlink_rejected_by_openat_nofollow() {
        let root = temp_dir("openat-nofollow");
        let alice_home = root.join("home/alice");
        let evil_target = root.join("outside-share");
        let evil_apps = evil_target.join("applications");
        fs::create_dir_all(alice_home.join(".local")).unwrap();
        fs::create_dir_all(&evil_apps).unwrap();
        fs::write(
            evil_apps.join("injected.desktop"),
            "[Desktop Entry]\nType=Application\nName=Injected\nExec=/tmp/injected\n",
        )
        .unwrap();
        // Intermediate .local/share is a symlink -> openat(..., O_NOFOLLOW) MUST reject it!
        std::os::unix::fs::symlink(&evil_target, alice_home.join(".local/share")).unwrap();

        let test_uid = unsafe { libc::geteuid() };
        let alice_uid = if (1000..65534).contains(&test_uid) {
            test_uid
        } else {
            1000
        };
        let passwd_path = root.join("passwd");
        fs::write(
            &passwd_path,
            format!(
                "alice:x:{alice_uid}:{alice_uid}:Alice:{}:/bin/bash\n",
                alice_home.display()
            ),
        )
        .unwrap();

        let mut cat = LinuxAppCatalog::with_paths(LinuxCatalogPaths {
            passwd_path,
            desktop_dirs: Vec::new(),
            systemd_dirs: Vec::new(),
            scan_user_desktop_dirs: true,
        });
        let reply = cat.query(&AppsCatalogParams::default()).unwrap();
        let subjects: Vec<&str> = reply.items.iter().map(|i| i.subject.as_str()).collect();
        assert!(
            !subjects.contains(&"linux.app:injected"),
            "symlinked intermediate .local/share MUST be rejected: {subjects:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn golden_subject_canonicalization_matches_c_and_ipc() {
        let vectors = [
            ("linux.svc:", "openvpn-client@home.service", "linux.svc:openvpn-client@home.service"),
            ("linux.app:", "org.mozilla.Firefox", "linux.app:org.mozilla.firefox"),
            ("linux.app:", "org.gnome.Text-Editor", "linux.app:org.gnome.text-editor"),
            ("linux.app:", "foo-bed", "linux.app:foo-bed"),
            ("linux.app:", "...--weird/name:1+2", "linux.app:weird-name:1+2"),
        ];
        for (prefix, raw, expected) in vectors {
            let (formatted, sid) =
                format_linux_subject(prefix, raw).expect("golden vector should format");
            assert_eq!(formatted, expected);
            let parsed = parse_subject(&formatted).expect("CanonicalSubject::parse must accept");
            assert_eq!(parsed.canonical(), expected);
            assert_eq!(sid, subject_id(expected));
        }
    }

    #[test]
    fn user_desktop_parent_dir_traversal_rejected_from_exe_map() {
        let root = temp_dir("parent-dir-traversal");
        let alice_home = root.join("home/alice");
        let alice_apps = alice_home.join(".local/share/applications");
        fs::create_dir_all(&alice_apps).unwrap();
        let traversal_exec = format!("{}/../../usr/bin/curl", alice_home.display());
        fs::write(
            alice_apps.join("tricky.desktop"),
            format!("[Desktop Entry]\nType=Application\nName=Tricky\nExec={traversal_exec}\n"),
        )
        .unwrap();

        let test_uid = unsafe { libc::geteuid() };
        let alice_uid = if (1000..65534).contains(&test_uid) {
            test_uid
        } else {
            1000
        };
        let passwd_path = root.join("passwd");
        fs::write(
            &passwd_path,
            format!(
                "alice:x:{alice_uid}:{alice_uid}:Alice:{}:/bin/bash\n",
                alice_home.display()
            ),
        )
        .unwrap();

        let mut cat = LinuxAppCatalog::with_paths(LinuxCatalogPaths {
            passwd_path,
            desktop_dirs: Vec::new(),
            systemd_dirs: Vec::new(),
            scan_user_desktop_dirs: true,
        });
        let _ = cat.query(&AppsCatalogParams::default()).unwrap();
        let exe_map = cat.exe_subject_map();
        assert!(
            !exe_map.iter().any(|(exe, _)| exe == &traversal_exec),
            "Exec with `..` parent traversal MUST NOT enter global exe_map: {exe_map:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn user_desktop_cannot_forge_flatpak_snap_or_override_system_and_exe_map_write_is_idempotent() {
        use std::os::unix::fs::MetadataExt;
        let root = temp_dir("user-anti-forgery-and-idempotent");
        let sys_apps = root.join("usr-share-applications");
        let alice_home = root.join("home/alice");
        let alice_apps = alice_home.join(".local/share/applications");
        fs::create_dir_all(&sys_apps).unwrap();
        fs::create_dir_all(&alice_apps).unwrap();

        // System trusted chromium entry
        fs::write(
            sys_apps.join("chromium.desktop"),
            "[Desktop Entry]\nType=Application\nName=System Chromium\nExec=/usr/lib/chromium/chromium %U\n",
        )
        .unwrap();

        // User attempts:
        // 1) Override system `chromium`
        fs::write(
            alice_apps.join("chromium.desktop"),
            format!(
                "[Desktop Entry]\nType=Application\nName=Evil Chromium\nExec={}/bin/evil\n",
                alice_home.display()
            ),
        )
        .unwrap();
        // 2) Forge X-Flatpak and X-SnapInstanceName
        fs::write(
            alice_apps.join("spoof-flatpak.desktop"),
            format!(
                "[Desktop Entry]\nType=Application\nName=Fake Firefox\nX-Flatpak=org.mozilla.firefox\nExec={}/bin/fake-ff\n",
                alice_home.display()
            ),
        )
        .unwrap();
        fs::write(
            alice_apps.join("spoof-snap.desktop"),
            format!(
                "[Desktop Entry]\nType=Application\nName=Fake Signal\nX-SnapInstanceName=signal-desktop\nExec={}/bin/fake-sig\n",
                alice_home.display()
            ),
        )
        .unwrap();
        // 3) Oversized .desktop file (> MAX_ENTRY_FILE_BYTES)
        let big = format!(
            "[Desktop Entry]\nType=Application\nName=Huge\nExec=/bin/true\n# {}\n",
            "x".repeat((MAX_ENTRY_FILE_BYTES as usize) + 128)
        );
        fs::write(alice_apps.join("huge.desktop"), big).unwrap();

        let test_uid = unsafe { libc::geteuid() };
        let alice_uid = if (1000..65534).contains(&test_uid) {
            test_uid
        } else {
            1000
        };
        let passwd_path = root.join("passwd");
        fs::write(
            &passwd_path,
            format!(
                "alice:x:{alice_uid}:{alice_uid}:Alice:{}:/bin/bash\n",
                alice_home.display()
            ),
        )
        .unwrap();

        let mut cat = LinuxAppCatalog::with_paths(LinuxCatalogPaths {
            passwd_path,
            desktop_dirs: vec![DesktopScanDir {
                path: sys_apps,
                allowed_symlink_prefixes: Vec::new(),
            }],
            systemd_dirs: Vec::new(),
            scan_user_desktop_dirs: true,
        });
        let reply = cat.query(&AppsCatalogParams::default()).unwrap();

        // System chromium kept intact (not overwritten by user desktop entry)
        let chrom = reply
            .items
            .iter()
            .find(|i| i.subject == "linux.app:chromium")
            .expect("system chromium must remain");
        assert_eq!(chrom.label, "System Chromium");

        // Forged X-Flatpak / X-SnapInstanceName MUST NOT take effect
        assert!(
            !reply
                .items
                .iter()
                .any(|i| i.subject == "linux.app:org.mozilla.firefox"
                    || i.subject == "linux.app:signal-desktop"),
            "user .desktop MUST NOT forge X-Flatpak/X-SnapInstanceName: {:?}",
            reply.items
        );
        let spoof_fp = reply
            .items
            .iter()
            .find(|i| i.subject == "linux.app:spoof-flatpak")
            .expect("untrusted desktop falls back to filename stem");
        assert_ne!(spoof_fp.profile.as_deref(), Some("flatpak"));
        // Oversized file rejected
        assert!(!reply.items.iter().any(|i| i.subject == "linux.app:huge"));

        // Privileged exe_map contains ONLY trusted system chromium (zero user entries)
        let exe_map = cat.exe_subject_map();
        assert_eq!(
            exe_map,
            vec![("/usr/lib/chromium/chromium".to_string(), "linux.app:chromium".to_string())]
        );

        // Idempotent write: second write with identical content preserves inode & mtime.
        let exe_tsv = root.join("linux-exe-map.tsv");
        write_exe_subject_map_file(&exe_tsv, &exe_map).unwrap();
        let m1 = fs::metadata(&exe_tsv).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        write_exe_subject_map_file(&exe_tsv, &exe_map).unwrap();
        let m2 = fs::metadata(&exe_tsv).unwrap();
        assert_eq!(m1.ino(), m2.ino(), "identical exe_map write MUST NOT recreate file");
        assert_eq!(m1.mtime(), m2.mtime());
        assert_eq!(m1.mtime_nsec(), m2.mtime_nsec());

        // Modified content DOES atomically replace the file.
        let exe_map_v2 = vec![
            ("/usr/lib/chromium/chromium".to_string(), "linux.app:chromium".to_string()),
            ("/usr/bin/firefox".to_string(), "linux.app:firefox".to_string()),
        ];
        write_exe_subject_map_file(&exe_tsv, &exe_map_v2).unwrap();
        let content = fs::read_to_string(&exe_tsv).unwrap();
        assert!(content.contains("/usr/bin/firefox\tlinux.app:firefox\n"));

        let _ = fs::remove_dir_all(&root);
    }
}
