// SPDX-License-Identifier: AGPL-3.0-only
//! Privileged Rust `PolicyAuthority`: canonical persistent policy storage,
//! offline/online `SKIMG002` compilation, atomic VPP publication, and old
//! `.skimg` garbage collection (`ADR-0011`).

pub mod compile;
pub mod model;

pub use compile::{
    compile_canonical_to_skimg2, compile_canonical_to_skimg2_for_platform, CompileFailure,
    CompileSummary,
};
pub use model::{
    CanonicalCidr, CanonicalDnsConfig, CanonicalDomainList, CanonicalIpList, CanonicalNetworkGate,
    CanonicalPolicyConfig, CanonicalPortRange, CanonicalPredExpr, CanonicalResourceScope,
    CanonicalRule, CanonicalRuleAction, CanonicalRuleSpec, CANONICAL_POLICY_SCHEMA,
    CANONICAL_POLICY_SCHEMA_V3,
};

use crate::ProductCore;
use sakamoto_control_ipc::{
    DnsConfigSpec, DnsEndpointState, NetworkContext, RuleDocumentV2, RulesDocumentReply,
    RulesMutationReply, RulesVppDocumentReply, TargetPlatform, MAX_RULE_IMPORT_BYTES,
    RULE_CONFIG_COMPILE, RULE_CONFIG_CONFLICT, RULE_CONFIG_EXHAUSTED, RULE_CONFIG_INVALID,
    RULE_CONFIG_IO, RULE_CONFIG_OK, RULE_CONFIG_PUBLISH,
};
use skimg::v2::DEFAULT_MAX_BYTES;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Default)]
struct RollbackReport {
    disk_errors: Vec<String>,
    live_errors: Vec<String>,
}

impl RollbackReport {
    fn has_disk_errors(&self) -> bool {
        !self.disk_errors.is_empty()
    }

    fn effective_active_dns(
        &self,
        dns_applied_live: bool,
        restored_saved_dns: &CanonicalDnsConfig,
        current_active_dns: DnsEndpointState,
    ) -> DnsEndpointState {
        if dns_applied_live && self.live_errors.is_empty() {
            restored_saved_dns.to_endpoint_state()
        } else {
            current_active_dns
        }
    }

    fn format_detail(&self) -> String {
        let mut parts = Vec::new();
        if !self.disk_errors.is_empty() {
            parts.push(format!(
                "disk rollback failed: {}",
                self.disk_errors.join("; ")
            ));
        }
        if !self.live_errors.is_empty() {
            parts.push(format!(
                "live rollback failed: {}",
                self.live_errors.join("; ")
            ));
        }
        if parts.is_empty() {
            String::new()
        } else {
            format!("; {}", parts.join("; "))
        }
    }
}

pub const DNS_BOOT_FILENAME: &str = "current.dns";
pub const MAX_POLICY_JSON_BYTES: u64 = 16 * 1024 * 1024;

fn crc32c_bytes(data: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82f6_3b78 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

fn encode_dns_config_native_bytes(cfg: &sakamoto_product_native_sys::DnsConfig) -> Vec<u8> {
    let mut out = Vec::with_capacity(std::mem::size_of::<sakamoto_product_native_sys::DnsConfig>());
    out.extend_from_slice(&cfg.enabled.to_ne_bytes());
    out.extend_from_slice(&cfg.family.to_ne_bytes());
    out.extend_from_slice(&cfg.port.to_ne_bytes());
    out.extend_from_slice(&cfg.reserved.to_ne_bytes());
    out.extend_from_slice(&cfg.address);
    out.extend_from_slice(&cfg.endpoint_count.to_ne_bytes());
    out.extend_from_slice(&cfg.route_count.to_ne_bytes());
    out.extend_from_slice(&cfg.exception_count.to_ne_bytes());
    out.extend_from_slice(&cfg.reserved2.to_ne_bytes());
    for e in &cfg.endpoints {
        out.extend_from_slice(&e.transport.to_ne_bytes());
        out.extend_from_slice(&e.family.to_ne_bytes());
        out.extend_from_slice(&e.port.to_ne_bytes());
        out.extend_from_slice(&e.reserved.to_ne_bytes());
        out.extend_from_slice(&e.address);
        out.extend_from_slice(&e.identity);
    }
    for r in &cfg.routes {
        out.extend_from_slice(&r.count.to_ne_bytes());
        out.extend_from_slice(&r.reserved.to_ne_bytes());
        for c in &r.candidates {
            out.extend_from_slice(&c.to_ne_bytes());
        }
    }
    for x in &cfg.exceptions {
        out.extend_from_slice(&x.match_kind.to_ne_bytes());
        out.extend_from_slice(&x.target.to_ne_bytes());
        out.extend_from_slice(&x.route.to_ne_bytes());
        out.extend_from_slice(&x.length.to_ne_bytes());
        out.extend_from_slice(&x.name);
    }
    debug_assert_eq!(
        out.len(),
        std::mem::size_of::<sakamoto_product_native_sys::DnsConfig>()
    );
    out
}

fn write_dns_boot_snapshot(
    skimg2_dir: &Path,
    revision: u64,
    dns: &CanonicalDnsConfig,
    assoc_enforcement_enabled: bool,
) -> Result<(), String> {
    let c_dns = dns
        .to_c_dns_config_with_flags(assoc_enforcement_enabled)
        .map_err(str::to_string)?;
    let payload = encode_dns_config_native_bytes(&c_dns);
    let mut buf = Vec::with_capacity(32 + payload.len());
    buf.extend_from_slice(b"SKDNS001");
    buf.extend_from_slice(&1u32.to_ne_bytes());
    buf.extend_from_slice(&(payload.len() as u32).to_ne_bytes());
    buf.extend_from_slice(&revision.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes()); // crc32c placeholder
    buf.extend_from_slice(&0u32.to_ne_bytes()); // reserved
    buf.extend_from_slice(&payload);
    let crc = crc32c_bytes(&buf);
    buf[24..28].copy_from_slice(&crc.to_ne_bytes());

    let seq = ATOMIC_TMP_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    let tmp = skimg2_dir.join(format!(".dns-{}-{seq}.tmp", std::process::id()));
    let dest = skimg2_dir.join(DNS_BOOT_FILENAME);
    let write_res: Result<(), String> = (|| {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("open {}: {e}", tmp.display()))?;
        f.write_all(&buf)
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        f.set_permissions(fs::Permissions::from_mode(0o444))
            .map_err(|e| format!("chmod 0444 {}: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("sync {}: {e}", tmp.display()))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    fs::rename(&tmp, &dest).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename {} -> {}: {e}", tmp.display(), dest.display())
    })?;
    let dir = File::open(skimg2_dir)
        .map_err(|e| format!("open dir {}: {e}", skimg2_dir.display()))?;
    dir.sync_all()
        .map_err(|e| format!("sync dir {}: {e}", skimg2_dir.display()))?;
    Ok(())
}

#[derive(Debug)]
pub enum PolicyAuthorityError {
    Io(String),
    CorruptedConfig(String),
    Compile(String),
}

impl std::fmt::Display for PolicyAuthorityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(m) => write!(f, "policy I/O error: {m}"),
            Self::CorruptedConfig(m) => write!(f, "corrupted canonical policy config: {m}"),
            Self::Compile(m) => write!(f, "policy compile error: {m}"),
        }
    }
}

impl std::error::Error for PolicyAuthorityError {}

#[derive(Clone, Debug)]
pub struct PolicySyncResult {
    pub active_revision: u64,
    pub dns_synced: bool,
    pub rule_count: u32,
}

/// Authoritative policy store & SKIMG002 compiler owned by the privileged Rust
/// control plane (`sakamoto-control.service` on Linux, `RuntimeService` Rust
/// control server on Android).
pub struct PolicyAuthority {
    policy_path: PathBuf,
    skimg2_dir: PathBuf,
    config: CanonicalPolicyConfig,
    current_skimg_filename: String,
    previous_skimg_filename: Option<String>,
    last_summary: CompileSummary,
    last_compile_error: u32,
    read_only: bool,
}

fn read_regular_file_nofollow(
    path: &Path,
    max_bytes: u64,
) -> std::io::Result<(fs::Metadata, Vec<u8>)> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "symbolic link is not permitted",
        ));
    }
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let fmeta = file.metadata()?;
    if !fmeta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "opened descriptor is not a regular file",
        ));
    }
    if fmeta.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("file exceeds maximum size of {max_bytes} bytes"),
        ));
    }
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if (bytes.len() as u64) > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("file exceeds maximum size of {max_bytes} bytes"),
        ));
    }
    Ok((fmeta, bytes))
}

fn ensure_trusted_dir(dir: &Path) -> Result<(), PolicyAuthorityError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(PolicyAuthorityError::Io(format!(
                    "{} must not be a symbolic link",
                    dir.display()
                )));
            }
            if !meta.is_dir() {
                return Err(PolicyAuthorityError::Io(format!(
                    "{} is not a directory",
                    dir.display()
                )));
            }
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o022) != 0 {
                let tightened = mode & !0o022;
                fs::set_permissions(dir, fs::Permissions::from_mode(tightened)).map_err(|e| {
                    PolicyAuthorityError::Io(format!("chmod {}: {e}", dir.display()))
                })?;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o750)
                .create(dir)
                .map_err(|err| {
                    PolicyAuthorityError::Io(format!("create {}: {err}", dir.display()))
                })?;
            let meta = fs::symlink_metadata(dir).map_err(|err| {
                PolicyAuthorityError::Io(format!("lstat {}: {err}", dir.display()))
            })?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(PolicyAuthorityError::Io(format!(
                    "{} is not a real directory",
                    dir.display()
                )));
            }
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o022) != 0 {
                fs::set_permissions(dir, fs::Permissions::from_mode(mode & !0o022)).map_err(
                    |err| PolicyAuthorityError::Io(format!("chmod {}: {err}", dir.display())),
                )?;
            }
        }
        Err(e) => {
            return Err(PolicyAuthorityError::Io(format!(
                "lstat {}: {e}",
                dir.display()
            )));
        }
    }
    Ok(())
}

fn atomic_write_json(path: &Path, config: &CanonicalPolicyConfig) -> Result<(), String> {
    config
        .validate_stored()
        .map_err(|e| format!("validate policy before persist: {e}"))?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    let bytes = serde_json::to_vec_pretty(config).map_err(|e| format!("serialize policy: {e}"))?;
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    let tmp = parent.join(format!(
        ".policy-{}-{}-{seq}.tmp",
        std::process::id(),
        config.saved_revision
    ));
    let write_res: Result<(), String> = (|| {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("open {}: {e}", tmp.display()))?;
        f.write_all(&bytes)
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("sync {}: {e}", tmp.display()))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename {} -> {}: {e}", tmp.display(), path.display())
    })?;
    let dir = File::open(parent).map_err(|e| format!("open dir {}: {e}", parent.display()))?;
    dir.sync_all()
        .map_err(|e| format!("sync dir {}: {e}", parent.display()))?;
    Ok(())
}

fn skimg_filename_for(revision: u64, seq: u64) -> String {
    if seq == 0 {
        format!("rev-{revision:016x}.skimg")
    } else {
        format!("rev-{revision:016x}-{seq}.skimg")
    }
}

impl PolicyAuthority {
    /// Open or initialize the canonical policy store at `policy_path` and
    /// trusted read-only image directory at `skimg2_dir`.
    ///
    /// - Missing `policy_path` -> creates clean initial default config
    ///   (`saved_revision = 1`, default ALLOW, DNS off), saves atomically, and
    ///   precompiles its `.skimg`.
    /// - Existing but corrupted/non-canonical `policy_path` -> **Fail-Closed**
    ///   error (never overwrites or silently resets).
    pub fn open(policy_path: PathBuf, skimg2_dir: PathBuf) -> Result<Self, PolicyAuthorityError> {
        ensure_trusted_dir(&skimg2_dir)?;
        let skimg2_dir = fs::canonicalize(&skimg2_dir).unwrap_or(skimg2_dir);
        if let Some(parent) = policy_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    PolicyAuthorityError::Io(format!("create {}: {e}", parent.display()))
                })?;
            }
        }

        let (config, migrated) = match fs::symlink_metadata(&policy_path) {
            Ok(_) => {
                let (_meta, raw_bytes) =
                    read_regular_file_nofollow(&policy_path, MAX_POLICY_JSON_BYTES).map_err(|e| {
                        PolicyAuthorityError::CorruptedConfig(format!(
                            "read {}: {e}",
                            policy_path.display()
                        ))
                    })?;
                let text = String::from_utf8(raw_bytes).map_err(|e| {
                    PolicyAuthorityError::CorruptedConfig(format!(
                        "utf8 {}: {e}",
                        policy_path.display()
                    ))
                })?;
                let (parsed, migrated) =
                    CanonicalPolicyConfig::parse_or_migrate(&text, TargetPlatform::current())
                        .map_err(|e| {
                        PolicyAuthorityError::CorruptedConfig(format!(
                            "parse {}: {e}",
                            policy_path.display()
                        ))
                    })?;
                // ADR-0011 transactional compile-before-commit: do NOT overwrite the
                // legacy schema=3 file until `.skimg` compilation and `current.dns`
                // snapshot staging both succeed below.
                (parsed, migrated)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let initial = CanonicalPolicyConfig::initial();
                atomic_write_json(&policy_path, &initial).map_err(PolicyAuthorityError::Io)?;
                (initial, false)
            }
            Err(e) => {
                return Err(PolicyAuthorityError::CorruptedConfig(format!(
                    "lstat {}: {e}",
                    policy_path.display()
                )));
            }
        };

        let filename = skimg_filename_for(config.saved_revision, 0);
        let full_path = skimg2_dir.join(&filename);
        let reused_summary = if migrated {
            None
        } else {
            match read_regular_file_nofollow(&full_path, DEFAULT_MAX_BYTES) {
                Ok((m, bytes))
                    if (m.permissions().mode() & 0o222) == 0
                        && m.len() >= 64
                        && m.len() <= DEFAULT_MAX_BYTES =>
                {
                    skimg::v2::verify_skimg2(&bytes).ok().and_then(|img| {
                        if img.revision != config.saved_revision {
                            return None;
                        }
                        Some(CompileSummary {
                            image_bytes: bytes.len() as u64,
                            rule_count: img.rule_count() as u32,
                            domain_count: img.domain_count() as u32,
                            scope_count: config.scopes.len() as u32,
                        })
                    })
                }
                _ => None,
            }
        };

        let (current_skimg_filename, summary, last_compile_error) = match reused_summary {
            Some(s) => (filename, s, RULE_CONFIG_OK),
            None => match compile_canonical_to_skimg2(&config, &skimg2_dir, &full_path) {
                Ok(s) => (filename, s, RULE_CONFIG_OK),
                Err(failure) => {
                    // Never lock out the control plane on restart: expose the
                    // persisted config for inspection/repair (`rules.import`/`rules.clear`)
                    // while blocking live activation until recompiled cleanly.
                    (String::new(), CompileSummary::default(), failure.code)
                }
            },
        };
        if !migrated || last_compile_error == RULE_CONFIG_OK {
            write_dns_boot_snapshot(
                &skimg2_dir,
                config.saved_revision,
                &config.dns,
                config.dns_assoc_enforcement_enabled,
            )
            .map_err(PolicyAuthorityError::Io)?;
            if migrated {
                atomic_write_json(&policy_path, &config).map_err(PolicyAuthorityError::Io)?;
            }
        }

        let mut authority = Self {
            policy_path,
            skimg2_dir,
            config,
            current_skimg_filename,
            previous_skimg_filename: None,
            last_summary: summary,
            last_compile_error,
            read_only: false,
        };
        if authority.last_compile_error == RULE_CONFIG_OK
            && !authority.current_skimg_filename.is_empty()
        {
            authority.gc_old_images();
        }
        Ok(authority)
    }

    /// Open the canonical policy source strictly read-only without touching
    /// `skimg2_dir`, writing `current.dns`, compiling `.skimg`, or running GC.
    ///
    /// Safe for concurrent read-only CLI tools (`observation-query`,
    /// `dashboard-query`, `rule-export`, `rule-query`) running alongside a live
    /// control daemon.
    pub fn open_read_only(policy_path: PathBuf) -> Result<Self, PolicyAuthorityError> {
        let config = match fs::symlink_metadata(&policy_path) {
            Ok(_) => {
                let (_meta, raw_bytes) =
                    read_regular_file_nofollow(&policy_path, MAX_POLICY_JSON_BYTES).map_err(|e| {
                        PolicyAuthorityError::CorruptedConfig(format!(
                            "read {}: {e}",
                            policy_path.display()
                        ))
                    })?;
                let text = String::from_utf8(raw_bytes).map_err(|e| {
                    PolicyAuthorityError::CorruptedConfig(format!(
                        "utf8 {}: {e}",
                        policy_path.display()
                    ))
                })?;
                let (parsed, _migrated) =
                    CanonicalPolicyConfig::parse_or_migrate(&text, TargetPlatform::current())
                        .map_err(|e| {
                        PolicyAuthorityError::CorruptedConfig(format!(
                            "parse {}: {e}",
                            policy_path.display()
                        ))
                    })?;
                parsed
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => CanonicalPolicyConfig::initial(),
            Err(e) => {
                return Err(PolicyAuthorityError::CorruptedConfig(format!(
                    "lstat {}: {e}",
                    policy_path.display()
                )));
            }
        };
        Ok(Self {
            policy_path,
            skimg2_dir: PathBuf::new(),
            config,
            current_skimg_filename: String::new(),
            previous_skimg_filename: None,
            last_summary: CompileSummary::default(),
            last_compile_error: RULE_CONFIG_OK,
            read_only: true,
        })
    }

    /// Derive default `(policy_path, skimg2_dir)` sibling to an observation store path.
    pub fn default_paths_near_store(observation_store: &Path) -> (PathBuf, PathBuf) {
        let base = observation_store
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let policy_dir = base.join("rule-configuration");
        (
            policy_dir.join("canonical-policy.json"),
            policy_dir.join("skimg2"),
        )
    }

    pub fn policy_path(&self) -> &Path {
        &self.policy_path
    }

    pub fn skimg2_dir(&self) -> &Path {
        &self.skimg2_dir
    }

    pub fn current_skimg_filename(&self) -> &str {
        &self.current_skimg_filename
    }

    pub fn current_skimg_path(&self) -> Option<PathBuf> {
        (!self.current_skimg_filename.is_empty())
            .then(|| self.skimg2_dir.join(&self.current_skimg_filename))
    }

    pub fn saved_revision(&self) -> u64 {
        self.config.saved_revision
    }

    pub fn config(&self) -> &CanonicalPolicyConfig {
        &self.config
    }

    pub fn known_subject_map(&self) -> std::collections::HashMap<u64, String> {
        self.config.known_subject_map()
    }

    pub fn last_summary(&self) -> &CompileSummary {
        &self.last_summary
    }

    pub fn last_compile_error(&self) -> u32 {
        self.last_compile_error
    }

    /// Remove historical `.skimg` files older than the current active image and
    /// the single immediately-retired previous image. Never mutates existing inodes.
    fn gc_old_images(&mut self) {
        let Ok(entries) = fs::read_dir(&self.skimg2_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if !name_str.ends_with(".skimg") {
                continue;
            }
            if name_str == self.current_skimg_filename {
                continue;
            }
            if self.previous_skimg_filename.as_deref() == Some(name_str) {
                continue;
            }
            let _ = fs::remove_file(entry.path());
        }
    }

    fn compile_fresh_image(
        &mut self,
        candidate: &CanonicalPolicyConfig,
    ) -> Result<(String, CompileSummary), CompileFailure> {
        let mut seq = 0u64;
        loop {
            let name = skimg_filename_for(candidate.saved_revision, seq);
            let path = self.skimg2_dir.join(&name);
            if !path.exists() {
                let summary = compile_canonical_to_skimg2(candidate, &self.skimg2_dir, &path)?;
                return Ok((name, summary));
            }
            seq += 1;
        }
    }

    fn commit_compiled_image(&mut self, filename: String, summary: CompileSummary) {
        let old = std::mem::replace(&mut self.current_skimg_filename, filename);
        self.previous_skimg_filename = Some(old);
        self.last_summary = summary;
        self.last_compile_error = RULE_CONFIG_OK;
        self.gc_old_images();
    }

    fn dns_config_digest(dns: &crate::rule_config::DnsConfig) -> u64 {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        let mut mix = |bytes: &[u8]| {
            for &b in bytes {
                hash ^= u64::from(b);
                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
            }
        };
        mix(&dns.enabled.to_le_bytes());
        mix(&dns.family.to_le_bytes());
        mix(&dns.port.to_le_bytes());
        mix(&dns.reserved2.to_le_bytes());
        mix(&dns.address);
        let ep_count = (dns.endpoint_count as usize).min(crate::rule_config::DNS_MAX_ENDPOINTS);
        let rt_count = (dns.route_count as usize).min(crate::rule_config::DNS_MAX_ROUTES);
        let ex_count = (dns.exception_count as usize).min(crate::rule_config::DNS_MAX_EXCEPTIONS);
        mix(&(ep_count as u32).to_le_bytes());
        mix(&(rt_count as u32).to_le_bytes());
        mix(&(ex_count as u32).to_le_bytes());
        for ep in &dns.endpoints[..ep_count] {
            mix(&ep.transport.to_le_bytes());
            mix(&ep.family.to_le_bytes());
            mix(&ep.port.to_le_bytes());
            mix(&ep.address);
            mix(&ep.identity);
        }
        for rt in &dns.routes[..rt_count] {
            let c_count = (rt.count as usize).min(crate::rule_config::DNS_MAX_ENDPOINTS);
            mix(&(c_count as u32).to_le_bytes());
            for cand in &rt.candidates[..c_count] {
                mix(&cand.to_le_bytes());
            }
        }
        for ex in &dns.exceptions[..ex_count] {
            mix(&ex.match_kind.to_le_bytes());
            mix(&ex.target.to_le_bytes());
            mix(&ex.route.to_le_bytes());
            let name_len = (ex.length as usize).min(crate::rule_config::DOMAIN_NAME_BYTES);
            mix(&(name_len as u32).to_le_bytes());
            mix(&ex.name[..name_len]);
        }
        hash
    }

    fn query_live_state(
        core: Option<&mut ProductCore>,
    ) -> (u64, u64, u32, Option<DnsEndpointState>, Option<u64>, Option<bool>) {
        let Some(core) = core else {
            return (0, 0, 0, None, None, None);
        };
        let (generation, active_rev, active_rules, live_fail_closed) = match core.query() {
            Ok(st) => (
                st.generation,
                st.policy_active_revision,
                st.policy_l4_rule_count,
                Some(st.over_budget_fail_closed),
            ),
            Err(_) => (core.generation(), 0, 0, None),
        };
        let (active_dns, live_dns_digest) = match core.query_dns_config() {
            Ok(st) => (
                Some(CanonicalDnsConfig::endpoint_state_from_c(&st.dns)),
                Some(Self::dns_config_digest(&st.dns)),
            ),
            Err(_) => (None, None),
        };
        (
            generation,
            active_rev,
            active_rules,
            active_dns,
            live_dns_digest,
            live_fail_closed,
        )
    }

    fn rollback_failed_live_publish(
        &mut self,
        prev_config: CanonicalPolicyConfig,
        prev_dns_c: Option<&crate::rule_config::DnsConfig>,
        staged_filename: &str,
        dns_applied_live: bool,
        fail_closed_applied_live: bool,
        core: &mut ProductCore,
    ) -> RollbackReport {
        let mut live_errors: Vec<String> = Vec::new();
        let mut disk_errors: Vec<String> = Vec::new();
        if dns_applied_live {
            if let Some(prev_dns) = prev_dns_c {
                match core.apply_dns_config(prev_config.saved_revision, prev_dns) {
                    Ok(status) if status.error_code == RULE_CONFIG_OK => {}
                    Ok(status) => {
                        let msg = format!(
                            "live DNS rollback rejected by VPP (error_code={})",
                            status.error_code
                        );
                        eprintln!("policy authority: {msg}");
                        live_errors.push(msg);
                    }
                    Err(err) => {
                        let msg = format!("live DNS rollback failed: {err:?}");
                        eprintln!("policy authority: {msg}");
                        live_errors.push(msg);
                    }
                }
            }
        }
        if fail_closed_applied_live {
            if let Err(err) = core.fail_closed_config(prev_config.over_budget_fail_closed) {
                let msg = format!("live fail_closed rollback failed: {err:?}");
                eprintln!("policy authority: {msg}");
                live_errors.push(msg);
            }
        }
        self.config = prev_config;
        let staged_path = self.skimg2_dir.join(staged_filename);
        if let Err(err) = fs::remove_file(&staged_path) {
            if err.kind() != std::io::ErrorKind::NotFound {
                let msg = format!(
                    "remove staged skimg {} failed: {err}",
                    staged_path.display()
                );
                eprintln!("policy authority: {msg}");
                disk_errors.push(msg);
            }
        }
        if let Err(err) = write_dns_boot_snapshot(
            &self.skimg2_dir,
            self.config.saved_revision,
            &self.config.dns,
            self.config.dns_assoc_enforcement_enabled,
        ) {
            let msg = format!("restore DNS boot snapshot failed: {err}");
            eprintln!("policy authority: {msg}");
            disk_errors.push(msg);
        }
        if let Err(err) = atomic_write_json(&self.policy_path, &self.config) {
            let msg = format!(
                "restore canonical policy {} failed: {err}",
                self.policy_path.display()
            );
            eprintln!("policy authority: {msg}");
            disk_errors.push(msg);
        }
        RollbackReport {
            disk_errors,
            live_errors,
        }
    }

    /// Synchronize the latest compiled `.skimg` and canonical `dns_config` to a
    /// newly connected VPP generation.
    pub fn sync_to_live(&mut self, core: &mut ProductCore) -> Result<PolicySyncResult, String> {
        if self.read_only {
            return Err("cannot sync policy from a read-only PolicyAuthority".to_string());
        }
        if self.last_compile_error != RULE_CONFIG_OK || self.current_skimg_filename.is_empty() {
            return Err(format!(
                "cannot activate policy with pending compile error ({})",
                self.last_compile_error
            ));
        }
        let status = core
            .query()
            .map_err(|e| format!("query VPP before policy sync failed: {e:?}"))?;
        let mut active_rev = status.policy_active_revision;
        let mut rule_count = status.policy_l4_rule_count;

        if active_rev != self.config.saved_revision {
            let pub_res = core
                .skimg2_publish(&self.current_skimg_filename, DEFAULT_MAX_BYTES)
                .map_err(|e| format!("publish SKIMG002 on connect failed: {e:?}"))?;
            active_rev = pub_res.active_revision;
            rule_count = pub_res.rule_count;
        }

        let dns_c = self
            .config
            .to_c_dns_config()
            .map_err(|e| format!("invalid canonical DNS config: {e}"))?;
        let dns_res = core
            .apply_dns_config(self.config.saved_revision, &dns_c)
            .map_err(|e| format!("publish DNS config on connect failed: {e:?}"))?;
        if dns_res.error_code != RULE_CONFIG_OK {
            return Err(format!(
                "VPP rejected DNS config on connect (result={})",
                dns_res.error_code
            ));
        }

        core.fail_closed_config(self.config.over_budget_fail_closed)
            .map_err(|e| format!("publish over_budget_fail_closed on connect failed: {e:?}"))?;

        Ok(PolicySyncResult {
            active_revision: active_rev,
            dns_synced: true,
            rule_count,
        })
    }

    /// Export canonical saved configuration (works both offline when VPP is
    /// stopped and online when VPP is running).
    pub fn export_document(&self, core: Option<&mut ProductCore>) -> RulesDocumentReply {
        let (generation, active_revision, _active_count, active_dns, live_dns_digest, _) =
            Self::query_live_state(core);
        let doc = self.config.to_rule_document();
        let active_versions = if active_revision == self.config.saved_revision {
            self.config
                .active_versions()
                .into_iter()
                .map(|v| v.to_string())
                .collect()
        } else {
            Vec::new()
        };
        self.doc_vpp_reply(
            generation,
            active_revision,
            RULE_CONFIG_OK,
            RULE_CONFIG_OK,
            self.last_compile_error,
            u32::MAX,
            0,
            active_versions,
            active_dns,
            live_dns_digest,
            Some(doc),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn doc_vpp_reply(
        &self,
        generation: u64,
        active_revision: u64,
        result: u32,
        save_error: u32,
        compile_error: u32,
        error_index: u32,
        compiler_status: u32,
        active_versions: Vec<String>,
        active_dns: Option<DnsEndpointState>,
        live_dns_digest: Option<u64>,
        configuration: Option<RuleDocumentV2>,
    ) -> RulesDocumentReply {
        let saved_digest = self
            .config
            .to_c_dns_config()
            .ok()
            .map(|c| Self::dns_config_digest(&c));
        let dns_spec_applied = match (saved_digest, live_dns_digest) {
            (Some(s), Some(l)) => s == l,
            _ => false,
        };
        RulesDocumentReply::Vpp(RulesVppDocumentReply {
            generation,
            saved_revision: self.config.saved_revision,
            active_revision,
            result,
            save_error,
            compile_error,
            error_index,
            compiler_status,
            active_versions,
            dns: Some(self.config.dns.to_endpoint_state()),
            active_dns: active_dns.or_else(|| Some(DnsEndpointState::default())),
            dns_spec: Some(self.config.dns.to_spec()),
            dns_spec_applied,
            dns_spec_digest: saved_digest.map(|d| format!("{d:016x}")),
            dns_assoc_enforcement_enabled: self.config.dns_assoc_enforcement_enabled,
            forward_protection_enabled: self.config.forward_protection_enabled,
            over_budget_fail_closed: self.config.over_budget_fail_closed,
            configuration,
            export_error: None,
        })
    }

    /// Import a complete `sakamoto-config-v2` (or legacy `sakamoto-config-v1`) JSON document.
    ///
    /// Order of operations (ADR-0011):
    /// 1. Parse & syntax-validate JSON (failure -> `RulesDocumentReply::Prepare`).
    /// 2. Check CAS `expected_saved_revision` (mismatch -> `RULE_CONFIG_CONFLICT`).
    /// 3. Build candidate in memory and compile immutable `0o444` `SKIMG002` (`<= 20 MiB`)
    ///    BEFORE committing canonical JSON so invalid graphs/references never
    ///    pollute disk state or overwrite the previous valid `.skimg`.
    /// 4. Atomically persist `current.dns` + `canonical-policy.json` and commit in memory.
    /// 5. If `core` is `Some`, hot-publish `.skimg` (and updated DNS config if changed)
    ///    to live VPP generation; if `core` is `None` (stopped/paused), return `active_revision = 0`.
    pub fn import_document(
        &mut self,
        text: &str,
        expected_saved_revision: u64,
        mut core: Option<&mut ProductCore>,
    ) -> RulesDocumentReply {
        if self.read_only {
            return RulesDocumentReply::Prepare {
                error: "policy authority is opened read-only".to_string(),
            };
        }
        if text.len() > MAX_RULE_IMPORT_BYTES {
            return RulesDocumentReply::Prepare {
                error: format!(
                    "input exceeds {} MiB",
                    MAX_RULE_IMPORT_BYTES / (1024 * 1024)
                ),
            };
        }
        let (mut doc, is_legacy_v1) =
            match RuleDocumentV2::parse_json_or_v1_with_origin(text, TargetPlatform::current()) {
                Ok(pair) => pair,
                Err(err) => {
                    return RulesDocumentReply::Prepare { error: err.message };
                }
            };
        if is_legacy_v1 {
            // Legacy v1 documents have no `forward_protection_enabled` or
            // `over_budget_fail_closed` fields; preserve the persisted v2 toggles.
            doc.forward_protection_enabled = self.config.forward_protection_enabled;
            doc.over_budget_fail_closed = self.config.over_budget_fail_closed;
        }

        let (
            live_gen,
            live_active_rev,
            _live_active_count,
            mut live_active_dns,
            mut live_dns_digest,
            live_fail_closed,
        ) = Self::query_live_state(core.as_deref_mut());

        if expected_saved_revision != self.config.saved_revision {
            return self.doc_vpp_reply(
                live_gen,
                live_active_rev,
                RULE_CONFIG_CONFLICT,
                RULE_CONFIG_CONFLICT,
                self.last_compile_error,
                u32::MAX,
                0,
                Vec::new(),
                live_active_dns,
                live_dns_digest,
                Some(self.config.to_rule_document()),
            );
        }

        let prev_dns_c = self.config.to_c_dns_config().ok();
        let mut candidate = self.config.clone();
        if let Err((code, err_idx)) =
            candidate.apply_rule_document_v2(&doc, TargetPlatform::current())
        {
            return self.doc_vpp_reply(
                live_gen,
                live_active_rev,
                code,
                code,
                self.last_compile_error,
                err_idx.map(|i| i as u32).unwrap_or(u32::MAX),
                0,
                Vec::new(),
                live_active_dns,
                live_dns_digest,
                None,
            );
        }

        // Single-commit-point transactional persistence:
        // 1) Validate DNS config & compile immutable `.skimg` first.
        // 2) Stage `current.dns` (`SKDNS001`) before committing JSON.
        // 3) Commit `canonical-policy.json` atomically as the single final commit point.
        if candidate.validate_stored().is_err() {
            return self.doc_vpp_reply(
                live_gen,
                live_active_rev,
                RULE_CONFIG_INVALID,
                RULE_CONFIG_INVALID,
                self.last_compile_error,
                u32::MAX,
                0,
                Vec::new(),
                live_active_dns,
                live_dns_digest,
                None,
            );
        }
        let candidate_dns_c = match candidate.to_c_dns_config() {
            Ok(c) => c,
            Err(_) => {
                return self.doc_vpp_reply(
                    live_gen,
                    live_active_rev,
                    RULE_CONFIG_INVALID,
                    RULE_CONFIG_INVALID,
                    self.last_compile_error,
                    u32::MAX,
                    0,
                    Vec::new(),
                    live_active_dns,
                    live_dns_digest,
                    None,
                );
            }
        };
        let new_dns_digest = Some(Self::dns_config_digest(&candidate_dns_c));
        // Always compare against the real live VPP DNS digest (not merely the
        // previous on-disk digest) so drift between disk and VPP is healed.
        let dns_changed = live_dns_digest.map_or(true, |live| Some(live) != new_dns_digest);
        let fail_closed_changed =
            live_fail_closed.map_or(true, |live| live != candidate.over_budget_fail_closed);

        let (filename, summary) = match self.compile_fresh_image(&candidate) {
            Ok(pair) => pair,
            Err(failure) => {
                return self.doc_vpp_reply(
                    live_gen,
                    live_active_rev,
                    failure.code,
                    RULE_CONFIG_OK,
                    failure.code,
                    failure.error_index,
                    failure.code,
                    Vec::new(),
                    live_active_dns,
                    live_dns_digest,
                    None,
                );
            }
        };

        if write_dns_boot_snapshot(
            &self.skimg2_dir,
            candidate.saved_revision,
            &candidate.dns,
            candidate.dns_assoc_enforcement_enabled,
        )
        .is_err()
        {
            let _ = fs::remove_file(self.skimg2_dir.join(&filename));
            return self.doc_vpp_reply(
                live_gen,
                live_active_rev,
                RULE_CONFIG_IO,
                RULE_CONFIG_IO,
                self.last_compile_error,
                u32::MAX,
                0,
                Vec::new(),
                live_active_dns,
                live_dns_digest,
                None,
            );
        }
        if atomic_write_json(&self.policy_path, &candidate).is_err() {
            let _ = fs::remove_file(self.skimg2_dir.join(&filename));
            let _ = write_dns_boot_snapshot(
                &self.skimg2_dir,
                self.config.saved_revision,
                &self.config.dns,
                self.config.dns_assoc_enforcement_enabled,
            );
            return self.doc_vpp_reply(
                live_gen,
                live_active_rev,
                RULE_CONFIG_IO,
                RULE_CONFIG_IO,
                self.last_compile_error,
                u32::MAX,
                0,
                Vec::new(),
                live_active_dns,
                live_dns_digest,
                None,
            );
        }
        let prev_config = std::mem::replace(&mut self.config, candidate);

        let (generation, active_revision, result, active_versions) =
            if let Some(core) = core {
                let mut dns_applied_live = false;
                let mut fail_closed_applied_live = false;
                if dns_changed {
                    match core.apply_dns_config(self.config.saved_revision, &candidate_dns_c) {
                        Ok(dns_status) if dns_status.error_code == RULE_CONFIG_OK => {
                            dns_applied_live = true;
                            live_active_dns =
                                Some(CanonicalDnsConfig::endpoint_state_from_c(&dns_status.dns));
                            live_dns_digest = Some(Self::dns_config_digest(&dns_status.dns));
                        }
                        Ok(dns_status) => {
                            let rb = self.rollback_failed_live_publish(
                                prev_config,
                                prev_dns_c.as_ref(),
                                &filename,
                                false,
                                false,
                                core,
                            );
                            let save_err = if rb.has_disk_errors() {
                                RULE_CONFIG_IO
                            } else {
                                RULE_CONFIG_OK
                            };
                            return self.doc_vpp_reply(
                                dns_status.generation,
                                live_active_rev,
                                dns_status.error_code,
                                save_err,
                                RULE_CONFIG_OK,
                                u32::MAX,
                                0,
                                Vec::new(),
                                Some(CanonicalDnsConfig::endpoint_state_from_c(&dns_status.dns)),
                                Some(Self::dns_config_digest(&dns_status.dns)),
                                Some(self.config.to_rule_document()),
                            );
                        }
                        Err(err) => {
                            let rb_detail = self
                                .rollback_failed_live_publish(
                                    prev_config,
                                    prev_dns_c.as_ref(),
                                    &filename,
                                    false,
                                    false,
                                    core,
                                )
                                .format_detail();
                            return RulesDocumentReply::Transport {
                                code: i64::from(err.code().raw()),
                                error: format!("{err:?}{rb_detail}"),
                            };
                        }
                    }
                }
                if fail_closed_changed {
                    if let Err(err) = core.fail_closed_config(self.config.over_budget_fail_closed) {
                        let rb_detail = self
                            .rollback_failed_live_publish(
                                prev_config,
                                prev_dns_c.as_ref(),
                                &filename,
                                dns_applied_live,
                                false,
                                core,
                            )
                            .format_detail();
                        return RulesDocumentReply::Transport {
                            code: i64::from(err.raw()),
                            error: format!("fail_closed_config failed: {err:?}{rb_detail}"),
                        };
                    }
                    fail_closed_applied_live = true;
                }
                match core.skimg2_publish(&filename, DEFAULT_MAX_BYTES) {
                    Ok(pub_res) => {
                        self.commit_compiled_image(filename, summary);
                        (
                            pub_res.generation,
                            pub_res.active_revision,
                            RULE_CONFIG_OK,
                            self.config
                                .active_versions()
                                .into_iter()
                                .map(|v| v.to_string())
                                .collect(),
                        )
                    }
                    Err(err) => {
                        let rb_detail = self
                            .rollback_failed_live_publish(
                                prev_config,
                                prev_dns_c.as_ref(),
                                &filename,
                                dns_applied_live,
                                fail_closed_applied_live,
                                core,
                            )
                            .format_detail();
                        return RulesDocumentReply::Transport {
                            code: i64::from(err.code().raw()),
                            error: format!("{err:?}{rb_detail}"),
                        };
                    }
                }
            } else {
                self.commit_compiled_image(filename, summary);
                (0, 0, RULE_CONFIG_OK, Vec::new())
            };

        self.doc_vpp_reply(
            generation,
            active_revision,
            result,
            RULE_CONFIG_OK,
            RULE_CONFIG_OK,
            u32::MAX,
            0,
            active_versions,
            live_active_dns,
            live_dns_digest,
            Some(self.config.to_rule_document()),
        )
    }

    /// Clear all rules/graph/lists/scopes/network gates (preserves DNS config).
    pub fn clear_rules(
        &mut self,
        expected_saved_revision: u64,
        mut core: Option<&mut ProductCore>,
    ) -> RulesMutationReply {
        if self.read_only {
            return self.mutation_error_reply(
                0,
                0,
                0,
                None,
                RULE_CONFIG_IO,
                RULE_CONFIG_IO,
                self.last_compile_error,
            );
        }
        let (live_gen, live_active_rev, live_active_count, live_active_dns, _, _) =
            Self::query_live_state(core.as_deref_mut());
        if expected_saved_revision != self.config.saved_revision {
            return self.mutation_error_reply(
                live_gen,
                live_active_rev,
                live_active_count,
                live_active_dns,
                RULE_CONFIG_CONFLICT,
                RULE_CONFIG_CONFLICT,
                self.last_compile_error,
            );
        }
        let mut candidate = self.config.clone();
        if let Err(code) = candidate.clear_rules() {
            return self.mutation_error_reply(
                live_gen,
                live_active_rev,
                live_active_count,
                live_active_dns,
                code,
                code,
                self.last_compile_error,
            );
        }
        self.persist_compile_and_publish_mutation(candidate, core, live_gen, live_active_rev, live_active_count, live_active_dns, false, false)
    }

    /// Toggle a first-class per-subject network gate `(subject, network_context, blocked)`.
    pub fn set_network_gate_subject(
        &mut self,
        expected_saved_revision: u64,
        subject: &str,
        network_context: NetworkContext,
        blocked: bool,
        mut core: Option<&mut ProductCore>,
    ) -> RulesMutationReply {
        if self.read_only {
            return self.mutation_error_reply(
                0,
                0,
                0,
                None,
                RULE_CONFIG_IO,
                RULE_CONFIG_IO,
                self.last_compile_error,
            );
        }
        let (live_gen, live_active_rev, live_active_count, live_active_dns, _, _) =
            Self::query_live_state(core.as_deref_mut());
        if expected_saved_revision != self.config.saved_revision {
            return self.mutation_error_reply(
                live_gen,
                live_active_rev,
                live_active_count,
                live_active_dns,
                RULE_CONFIG_CONFLICT,
                RULE_CONFIG_CONFLICT,
                self.last_compile_error,
            );
        }
        let mut candidate = self.config.clone();
        if let Err(code) = candidate.set_network_gate_subject(
            subject,
            network_context,
            blocked,
            TargetPlatform::current(),
        ) {
            return self.mutation_error_reply(
                live_gen,
                live_active_rev,
                live_active_count,
                live_active_dns,
                code,
                code,
                self.last_compile_error,
            );
        }
        self.persist_compile_and_publish_mutation(candidate, core, live_gen, live_active_rev, live_active_count, live_active_dns, false, false)
    }

    /// Legacy UID convenience wrapper for `set_network_gate_subject`.
    pub fn set_network_gate(
        &mut self,
        expected_saved_revision: u64,
        uid: u32,
        network_context: NetworkContext,
        blocked: bool,
        core: Option<&mut ProductCore>,
    ) -> RulesMutationReply {
        let subject = TargetPlatform::current().uid_subject(uid);
        self.set_network_gate_subject(expected_saved_revision, &subject, network_context, blocked, core)
    }

    /// Return the authoritative persisted hotspot/gateway `FORWARD` protection flag.
    pub fn forward_protection_enabled(&self) -> bool {
        self.config.forward_protection_enabled
    }

    /// Return the authoritative persisted 2B `over_budget_fail_closed` flag (default `true`).
    pub fn over_budget_fail_closed(&self) -> bool {
        self.config.over_budget_fail_closed
    }

    /// Toggle opt-in hotspot/gateway `FORWARD` protection (`default = false`)
    /// offline or online, atomically persisting `canonical-policy.json` and
    /// recompiling/publishing the live snapshot when online.
    pub fn set_forward_protection(
        &mut self,
        expected_saved_revision: u64,
        enabled: bool,
        mut core: Option<&mut ProductCore>,
    ) -> RulesMutationReply {
        if self.read_only {
            return self.mutation_error_reply(
                0,
                0,
                0,
                None,
                RULE_CONFIG_IO,
                RULE_CONFIG_IO,
                self.last_compile_error,
            );
        }
        let (live_gen, live_active_rev, live_active_count, live_active_dns, _, _) =
            Self::query_live_state(core.as_deref_mut());
        if expected_saved_revision != self.config.saved_revision {
            return self.mutation_error_reply(
                live_gen,
                live_active_rev,
                live_active_count,
                live_active_dns,
                RULE_CONFIG_CONFLICT,
                RULE_CONFIG_CONFLICT,
                self.last_compile_error,
            );
        }
        let mut candidate = self.config.clone();
        candidate.forward_protection_enabled = enabled;
        let Some(next_rev) = candidate.saved_revision.checked_add(1) else {
            return self.mutation_error_reply(
                live_gen,
                live_active_rev,
                live_active_count,
                live_active_dns,
                RULE_CONFIG_INVALID,
                RULE_CONFIG_INVALID,
                self.last_compile_error,
            );
        };
        candidate.saved_revision = next_rev;
        self.persist_compile_and_publish_mutation(
            candidate,
            core,
            live_gen,
            live_active_rev,
            live_active_count,
            live_active_dns,
            false,
            false,
        )
    }

    /// Toggle 2B `over_budget_fail_closed` (`default = true`) offline or online,
    /// persisting `canonical-policy.json` and pushing the setting to VPP when online.
    pub fn set_over_budget_fail_closed(
        &mut self,
        expected_saved_revision: u64,
        enabled: bool,
        mut core: Option<&mut ProductCore>,
    ) -> RulesMutationReply {
        if self.read_only {
            return self.mutation_error_reply(
                0,
                0,
                0,
                None,
                RULE_CONFIG_IO,
                RULE_CONFIG_IO,
                self.last_compile_error,
            );
        }
        let (live_gen, live_active_rev, live_active_count, live_active_dns, _, _) =
            Self::query_live_state(core.as_deref_mut());
        if expected_saved_revision != self.config.saved_revision {
            return self.mutation_error_reply(
                live_gen,
                live_active_rev,
                live_active_count,
                live_active_dns,
                RULE_CONFIG_CONFLICT,
                RULE_CONFIG_CONFLICT,
                self.last_compile_error,
            );
        }
        let mut candidate = self.config.clone();
        candidate.over_budget_fail_closed = enabled;
        let Some(next_rev) = candidate.saved_revision.checked_add(1) else {
            return self.mutation_error_reply(
                live_gen,
                live_active_rev,
                live_active_count,
                live_active_dns,
                RULE_CONFIG_INVALID,
                RULE_CONFIG_INVALID,
                self.last_compile_error,
            );
        };
        candidate.saved_revision = next_rev;
        self.persist_compile_and_publish_mutation(
            candidate,
            core,
            live_gen,
            live_active_rev,
            live_active_count,
            live_active_dns,
            false,
            true,
        )
    }

    /// Update simple DNS upstream (`off` or UDP `<ip> [port]`) offline or online.
    pub fn set_dns_simple(
        &mut self,
        expected_saved_revision: u64,
        enabled: bool,
        address: Option<&str>,
        port: Option<u32>,
        core: Option<&mut ProductCore>,
    ) -> Result<RulesMutationReply, String> {
        let dns = CanonicalDnsConfig::from_simple_ip(enabled, address, port)
            .map_err(str::to_string)?;
        Ok(self.set_dns_canonical(expected_saved_revision, dns, None, core))
    }

    /// Update full DNS routing program (`Off | SimpleUdp | Program { DoT/DoH/routes/exceptions }`)
    /// and optionally toggle DNS association enforcement (`assoc_enforcement_enabled`).
    pub fn set_dns_spec(
        &mut self,
        expected_saved_revision: u64,
        spec: DnsConfigSpec,
        core: Option<&mut ProductCore>,
    ) -> Result<RulesMutationReply, String> {
        self.set_dns_spec_with_assoc(expected_saved_revision, spec, None, core)
    }

    pub fn set_dns_spec_with_assoc(
        &mut self,
        expected_saved_revision: u64,
        spec: DnsConfigSpec,
        assoc_enforcement_enabled: Option<bool>,
        core: Option<&mut ProductCore>,
    ) -> Result<RulesMutationReply, String> {
        let dns = CanonicalDnsConfig::from_spec(spec);
        let assoc = assoc_enforcement_enabled.unwrap_or(self.config.dns_assoc_enforcement_enabled);
        dns.to_c_dns_config_with_flags(assoc)
            .map_err(str::to_string)?;
        Ok(self.set_dns_canonical(expected_saved_revision, dns, assoc_enforcement_enabled, core))
    }

    pub fn set_dns_canonical(
        &mut self,
        expected_saved_revision: u64,
        dns: CanonicalDnsConfig,
        assoc_enforcement_enabled: Option<bool>,
        mut core: Option<&mut ProductCore>,
    ) -> RulesMutationReply {
        if self.read_only {
            return self.mutation_error_reply(
                0,
                0,
                0,
                None,
                RULE_CONFIG_IO,
                RULE_CONFIG_IO,
                self.last_compile_error,
            );
        }
        let (live_gen, live_active_rev, live_active_count, live_active_dns, _, _) =
            Self::query_live_state(core.as_deref_mut());
        if expected_saved_revision != self.config.saved_revision {
            return self.mutation_error_reply(
                live_gen,
                live_active_rev,
                live_active_count,
                live_active_dns,
                RULE_CONFIG_CONFLICT,
                RULE_CONFIG_CONFLICT,
                self.last_compile_error,
            );
        }
        let next_assoc =
            assoc_enforcement_enabled.unwrap_or(self.config.dns_assoc_enforcement_enabled);
        if dns.to_c_dns_config_with_flags(next_assoc).is_err() {
            return self.mutation_error_reply(
                live_gen,
                live_active_rev,
                live_active_count,
                live_active_dns,
                RULE_CONFIG_INVALID,
                RULE_CONFIG_INVALID,
                self.last_compile_error,
            );
        }
        let mut candidate = self.config.clone();
        candidate.dns = dns;
        candidate.dns_assoc_enforcement_enabled = next_assoc;
        let Some(next_rev) = candidate.saved_revision.checked_add(1) else {
            return self.mutation_error_reply(
                live_gen,
                live_active_rev,
                live_active_count,
                live_active_dns,
                RULE_CONFIG_EXHAUSTED,
                RULE_CONFIG_EXHAUSTED,
                self.last_compile_error,
            );
        };
        candidate.saved_revision = next_rev;
        self.persist_compile_and_publish_mutation(candidate, core, live_gen, live_active_rev, live_active_count, live_active_dns, true, false)
    }

    #[allow(clippy::too_many_arguments)]
    fn persist_compile_and_publish_mutation(
        &mut self,
        candidate: CanonicalPolicyConfig,
        core: Option<&mut ProductCore>,
        live_gen: u64,
        live_active_rev: u64,
        live_active_count: u32,
        live_active_dns: Option<DnsEndpointState>,
        publish_dns: bool,
        publish_fail_closed: bool,
    ) -> RulesMutationReply {
        if self.read_only {
            return self.mutation_error_reply(
                live_gen,
                live_active_rev,
                live_active_count,
                live_active_dns,
                RULE_CONFIG_IO,
                RULE_CONFIG_IO,
                self.last_compile_error,
            );
        }
        // Single-commit-point transactional persistence:
        // 1) Validate DNS config & compile immutable `.skimg` first.
        // 2) Stage `current.dns` (`SKDNS001`) before committing JSON.
        // 3) Commit `canonical-policy.json` atomically as the single final commit point.
        if candidate.validate_stored().is_err() || candidate.to_c_dns_config().is_err() {
            return self.mutation_error_reply(
                live_gen,
                live_active_rev,
                live_active_count,
                live_active_dns,
                RULE_CONFIG_INVALID,
                RULE_CONFIG_INVALID,
                self.last_compile_error,
            );
        }
        let (filename, summary) = match self.compile_fresh_image(&candidate) {
            Ok(pair) => pair,
            Err(failure) => {
                return RulesMutationReply {
                    stage: None,
                    code: None,
                    error: None,
                    generation: live_gen,
                    saved_revision: self.config.saved_revision,
                    active_revision: live_active_rev,
                    result: failure.code,
                    save_error: RULE_CONFIG_OK,
                    compile_error: failure.code,
                    error_index: failure.error_index,
                    compiler_status: failure.code,
                    saved_rule_count: self.config.saved_rule_count() as u32,
                    active_rule_count: live_active_count,
                    dns: Some(self.config.dns.to_endpoint_state()),
                    active_dns: live_active_dns.or_else(|| Some(DnsEndpointState::default())),
                };
            }
        };

        if write_dns_boot_snapshot(
            &self.skimg2_dir,
            candidate.saved_revision,
            &candidate.dns,
            candidate.dns_assoc_enforcement_enabled,
        )
        .is_err()
        {
            let _ = fs::remove_file(self.skimg2_dir.join(&filename));
            return self.mutation_error_reply(
                live_gen,
                live_active_rev,
                live_active_count,
                live_active_dns,
                RULE_CONFIG_IO,
                RULE_CONFIG_IO,
                self.last_compile_error,
            );
        }
        if atomic_write_json(&self.policy_path, &candidate).is_err() {
            let _ = fs::remove_file(self.skimg2_dir.join(&filename));
            let _ = write_dns_boot_snapshot(
                &self.skimg2_dir,
                self.config.saved_revision,
                &self.config.dns,
                self.config.dns_assoc_enforcement_enabled,
            );
            return self.mutation_error_reply(
                live_gen,
                live_active_rev,
                live_active_count,
                live_active_dns,
                RULE_CONFIG_IO,
                RULE_CONFIG_IO,
                self.last_compile_error,
            );
        }
        let prev_dns_c = self.config.to_c_dns_config().ok();
        let prev_config = std::mem::replace(&mut self.config, candidate);

        let Some(core) = core else {
            self.commit_compiled_image(filename, summary);
            return RulesMutationReply {
                stage: None,
                code: None,
                error: None,
                generation: 0,
                saved_revision: self.config.saved_revision,
                active_revision: 0,
                result: RULE_CONFIG_OK,
                save_error: RULE_CONFIG_OK,
                compile_error: RULE_CONFIG_OK,
                error_index: u32::MAX,
                compiler_status: 0,
                saved_rule_count: self.config.saved_rule_count() as u32,
                active_rule_count: 0,
                dns: Some(self.config.dns.to_endpoint_state()),
                active_dns: Some(DnsEndpointState::default()),
            };
        };

        let mut active_dns_state = live_active_dns.unwrap_or_default();
        let mut dns_applied_live = false;
        let mut fail_closed_applied_live = false;
        if publish_dns {
            let Ok(dns_c) = self.config.to_c_dns_config() else {
                let save_err = if self
                    .rollback_failed_live_publish(
                        prev_config,
                        prev_dns_c.as_ref(),
                        &filename,
                        false,
                        false,
                        core,
                    )
                    .has_disk_errors()
                {
                    RULE_CONFIG_IO
                } else {
                    RULE_CONFIG_OK
                };
                return self.mutation_error_reply(
                    live_gen,
                    live_active_rev,
                    live_active_count,
                    Some(active_dns_state),
                    RULE_CONFIG_INVALID,
                    save_err,
                    RULE_CONFIG_COMPILE,
                );
            };
            match core.apply_dns_config(self.config.saved_revision, &dns_c) {
                Ok(dns_status) => {
                    if dns_status.error_code != RULE_CONFIG_OK {
                        let save_err = if self
                            .rollback_failed_live_publish(
                                prev_config,
                                prev_dns_c.as_ref(),
                                &filename,
                                false,
                                false,
                                core,
                            )
                            .has_disk_errors()
                        {
                            RULE_CONFIG_IO
                        } else {
                            RULE_CONFIG_OK
                        };
                        return self.mutation_error_reply(
                            dns_status.generation,
                            live_active_rev,
                            live_active_count,
                            Some(CanonicalDnsConfig::endpoint_state_from_c(&dns_status.dns)),
                            dns_status.error_code,
                            save_err,
                            RULE_CONFIG_OK,
                        );
                    }
                    dns_applied_live = true;
                    active_dns_state = CanonicalDnsConfig::endpoint_state_from_c(&dns_status.dns);
                }
                Err(err) => {
                    let rb = self.rollback_failed_live_publish(
                        prev_config,
                        prev_dns_c.as_ref(),
                        &filename,
                        false,
                        false,
                        core,
                    );
                    let save_err = if rb.has_disk_errors() {
                        RULE_CONFIG_IO
                    } else {
                        RULE_CONFIG_OK
                    };
                    let rb_detail = rb.format_detail();
                    return RulesMutationReply {
                        stage: Some(sakamoto_control_ipc::RuleReplyStage::Transport),
                        code: Some(i64::from(err.code().raw())),
                        error: Some(format!("{err:?}{rb_detail}")),
                        generation: live_gen,
                        saved_revision: self.config.saved_revision,
                        active_revision: live_active_rev,
                        result: RULE_CONFIG_PUBLISH,
                        save_error: save_err,
                        compile_error: RULE_CONFIG_OK,
                        error_index: u32::MAX,
                        compiler_status: 0,
                        saved_rule_count: self.config.saved_rule_count() as u32,
                        active_rule_count: live_active_count,
                        dns: Some(self.config.dns.to_endpoint_state()),
                        active_dns: Some(active_dns_state),
                    };
                }
            }
        }

        if publish_fail_closed {
            if let Err(err) = core.fail_closed_config(self.config.over_budget_fail_closed) {
                let rb = self.rollback_failed_live_publish(
                    prev_config,
                    prev_dns_c.as_ref(),
                    &filename,
                    dns_applied_live,
                    false,
                    core,
                );
                let save_err = if rb.has_disk_errors() {
                    RULE_CONFIG_IO
                } else {
                    RULE_CONFIG_OK
                };
                let rb_detail = rb.format_detail();
                let effective_active_dns = rb.effective_active_dns(
                    dns_applied_live,
                    &self.config.dns,
                    active_dns_state,
                );
                return RulesMutationReply {
                    stage: Some(sakamoto_control_ipc::RuleReplyStage::Transport),
                    code: Some(i64::from(err.raw())),
                    error: Some(format!("fail_closed_config failed: {err:?}{rb_detail}")),
                    generation: live_gen,
                    saved_revision: self.config.saved_revision,
                    active_revision: live_active_rev,
                    result: RULE_CONFIG_PUBLISH,
                    save_error: save_err,
                    compile_error: RULE_CONFIG_OK,
                    error_index: u32::MAX,
                    compiler_status: 0,
                    saved_rule_count: self.config.saved_rule_count() as u32,
                    active_rule_count: live_active_count,
                    dns: Some(self.config.dns.to_endpoint_state()),
                    active_dns: Some(effective_active_dns),
                };
            }
            fail_closed_applied_live = true;
        }

        match core.skimg2_publish(&filename, DEFAULT_MAX_BYTES) {
            Ok(pub_res) => {
                self.commit_compiled_image(filename, summary);
                RulesMutationReply {
                    stage: None,
                    code: None,
                    error: None,
                    generation: pub_res.generation,
                    saved_revision: self.config.saved_revision,
                    active_revision: pub_res.active_revision,
                    result: RULE_CONFIG_OK,
                    save_error: RULE_CONFIG_OK,
                    compile_error: RULE_CONFIG_OK,
                    error_index: u32::MAX,
                    compiler_status: 0,
                    saved_rule_count: self.config.saved_rule_count() as u32,
                    active_rule_count: pub_res.rule_count,
                    dns: Some(self.config.dns.to_endpoint_state()),
                    active_dns: Some(active_dns_state),
                }
            }
            Err(err) => {
                let rb = self.rollback_failed_live_publish(
                    prev_config,
                    prev_dns_c.as_ref(),
                    &filename,
                    dns_applied_live,
                    fail_closed_applied_live,
                    core,
                );
                let save_err = if rb.has_disk_errors() {
                    RULE_CONFIG_IO
                } else {
                    RULE_CONFIG_OK
                };
                let rb_detail = rb.format_detail();
                let effective_active_dns = rb.effective_active_dns(
                    dns_applied_live,
                    &self.config.dns,
                    active_dns_state,
                );
                RulesMutationReply {
                    stage: Some(sakamoto_control_ipc::RuleReplyStage::Transport),
                    code: Some(i64::from(err.code().raw())),
                    error: Some(format!("{err:?}{rb_detail}")),
                    generation: live_gen,
                    saved_revision: self.config.saved_revision,
                    active_revision: live_active_rev,
                    result: RULE_CONFIG_PUBLISH,
                    save_error: save_err,
                    compile_error: RULE_CONFIG_OK,
                    error_index: u32::MAX,
                    compiler_status: 0,
                    saved_rule_count: self.config.saved_rule_count() as u32,
                    active_rule_count: live_active_count,
                    dns: Some(self.config.dns.to_endpoint_state()),
                    active_dns: Some(effective_active_dns),
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn mutation_error_reply(
        &self,
        generation: u64,
        active_revision: u64,
        active_rule_count: u32,
        active_dns: Option<DnsEndpointState>,
        result: u32,
        save_error: u32,
        compile_error: u32,
    ) -> RulesMutationReply {
        RulesMutationReply {
            stage: None,
            code: None,
            error: None,
            generation,
            saved_revision: self.config.saved_revision,
            active_revision,
            result,
            save_error,
            compile_error,
            error_index: u32::MAX,
            compiler_status: 0,
            saved_rule_count: self.config.saved_rule_count() as u32,
            active_rule_count,
            dns: Some(self.config.dns.to_endpoint_state()),
            active_dns: active_dns.or_else(|| Some(DnsEndpointState::default())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sakamoto_control_ipc::{
        subject_id, DomainList, DomainListSyntax, DomainSelectorV2, IpSelectorV2, PolicyRuleV2,
        PortRangeV2, ResourceScopeRefV2, RuleActionV2, RuleDirectionV2, RuleDocument, RuleEntry,
        TransportProtocolV2, CONFIG_FORMAT_V1, CONFIG_FORMAT_V2, RULE_CONFIG_CYCLE,
        RULE_CONFIG_MODE_CONFLICT, RULE_CONFIG_REFERENCE,
    };

    fn uid_subject_id(uid: u32) -> u64 {
        subject_id(&TargetPlatform::current().uid_subject(uid))
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sakamoto-policy-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn offline_init_edit_precompile_and_reload_persists_cleanly() {
        let root = temp_dir("offline");
        let policy_path = root.join("canonical-policy.json");
        let skimg_dir = root.join("skimg2");

        let mut auth = PolicyAuthority::open(policy_path.clone(), skimg_dir.clone()).unwrap();
        assert_eq!(auth.saved_revision(), 1);
        assert!(auth.current_skimg_path().unwrap().is_file());
        let mode = fs::metadata(auth.current_skimg_path().unwrap())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o222, 0, "compiled .skimg must be read-only");

        // Export while offline (core = None)
        let exported = auth.export_document(None);
        let RulesDocumentReply::Vpp(vpp) = exported else {
            panic!("expected Vpp document reply");
        };
        assert_eq!(vpp.saved_revision, 1);
        assert_eq!(vpp.active_revision, 0);
        assert_eq!(vpp.configuration.as_ref().unwrap().rules.len(), 0);

        // Offline import with observe (SHADOW) binding + enforce rule + DNS config
        let doc = RuleDocument {
            format: CONFIG_FORMAT_V1.into(),
            rules: vec![
                RuleEntry::new(
                    "block-ads",
                    "test",
                    "0 0 10001 4294967295 4294967295 10 0 6 3 2 * * 0 65535 443 443 1100",
                ),
                RuleEntry::new(
                    "observe-tracker",
                    "test",
                    "0 0 4294967295 4294967295 4294967295 5 0 6 3 2 * * 0 65535 80 80",
                ),
            ],
            groups: vec![],
            edges: vec![],
            bindings: vec![[1, 10001, 1, 1, 1]], // bind rule 1 as OBSERVE (SHADOW) for uid 10001
            lists: vec![DomainList {
                name: "ads".into(),
                source: "test".into(),
                syntax: DomainListSyntax::Native,
                entries: vec!["descendants ads.example".into()],
            }],
            ip_lists: None,
            scopes: None,
        };
        let reply = auth.import_document(&serde_json::to_string(&doc).unwrap(), 1, None);
        let RulesDocumentReply::Vpp(vpp) = reply else {
            panic!("expected Vpp reply, got {reply:?}");
        };
        assert_eq!(vpp.result, RULE_CONFIG_OK);
        assert_eq!(vpp.saved_revision, 2);
        assert_eq!(vpp.active_revision, 0);
        assert_eq!(auth.config().saved_rule_count(), 2);
        assert_ne!(auth.config().saved_rule_version(), 0);

        // Verify compiled SKIMG002 contains BOTH enforce and SHADOW rules + RULE_NAMES
        let img_bytes = fs::read(auth.current_skimg_path().unwrap()).unwrap();
        let parsed = skimg::v2::verify_skimg2(&img_bytes).unwrap();
        assert_eq!(parsed.rule_count(), 2);
        assert_eq!(parsed.domain_count(), 1);

        // Set DNS offline
        let dns_reply = auth
            .set_dns_simple(2, true, Some("1.1.1.1"), Some(53), None)
            .unwrap();
        assert_eq!(dns_reply.result, RULE_CONFIG_OK);
        assert_eq!(dns_reply.saved_revision, 3);
        assert_eq!(dns_reply.active_revision, 0);
        assert_eq!(dns_reply.dns.as_ref().unwrap().enabled, true);

        // Reopen from disk and confirm persistence + CAS conflict rejection
        let mut reloaded = PolicyAuthority::open(policy_path, skimg_dir).unwrap();
        assert_eq!(reloaded.saved_revision(), 3);
        assert_eq!(reloaded.config().rules.len(), 2);
        let stale = reloaded.clear_rules(2, None);
        assert_eq!(stale.result, RULE_CONFIG_CONFLICT);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn fail_closed_on_corrupted_canonical_policy_file() {
        let root = temp_dir("corrupt");
        let policy_path = root.join("canonical-policy.json");
        let skimg_dir = root.join("skimg2");
        fs::write(&policy_path, b"SKRULE08\x00\x01corrupt").unwrap();
        let err = PolicyAuthority::open(policy_path.clone(), skimg_dir).err().unwrap();
        assert!(matches!(err, PolicyAuthorityError::CorruptedConfig(_)));
        // Original corrupted bytes must NOT be overwritten.
        assert_eq!(fs::read(&policy_path).unwrap(), b"SKRULE08\x00\x01corrupt");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ten_thousand_domains_compile_cleanly_under_20_mib() {
        let root = temp_dir("10k-domains");
        let policy_path = root.join("canonical-policy.json");
        let skimg_dir = root.join("skimg2");
        let mut auth = PolicyAuthority::open(policy_path, skimg_dir).unwrap();

        let entries: Vec<String> = (0..10_500)
            .map(|i| format!("descendants d{i:05}.bulk-test.example"))
            .collect();
        let doc = RuleDocument {
            format: CONFIG_FORMAT_V1.into(),
            rules: vec![RuleEntry::new(
                "bulk-10k-drop",
                "stress",
                "0 0 4294967295 4294967295 4294967295 10 0 0 3 2 * * 0 65535 0 65535 1100",
            )],
            groups: vec![],
            edges: vec![],
            bindings: vec![],
            lists: vec![DomainList {
                name: "bulk10k".into(),
                source: "stress".into(),
                syntax: DomainListSyntax::Native,
                entries,
            }],
            ip_lists: None,
            scopes: None,
        };
        let reply = auth.import_document(&serde_json::to_string(&doc).unwrap(), 1, None);
        let RulesDocumentReply::Vpp(vpp) = reply else {
            panic!("expected Vpp reply, got {reply:?}");
        };
        assert_eq!(vpp.result, RULE_CONFIG_OK);
        assert_eq!(vpp.saved_revision, 2);
        let img_bytes = fs::read(auth.current_skimg_path().unwrap()).unwrap();
        assert!(
            (img_bytes.len() as u64) <= DEFAULT_MAX_BYTES,
            "10k domain SKIMG002 exceeded 20 MiB: {}",
            img_bytes.len()
        );
        let parsed = skimg::v2::verify_skimg2(&img_bytes).unwrap();
        assert_eq!(parsed.domain_count(), 10_500);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn graph_cycle_reference_and_mode_conflict_rejected_preserving_old_skimg() {
        let root = temp_dir("graph-errors");
        let policy_path = root.join("canonical-policy.json");
        let skimg_dir = root.join("skimg2");
        let mut auth = PolicyAuthority::open(policy_path, skimg_dir).unwrap();
        let original_skimg = auth.current_skimg_path();

        // Cycle: group 1 -> group 2 -> group 1
        let cycle_doc = RuleDocument {
            format: CONFIG_FORMAT_V1.into(),
            rules: vec![],
            groups: vec![1, 2],
            edges: vec![[1, 2, 2], [2, 2, 1]],
            bindings: vec![],
            lists: vec![],
            ip_lists: None,
            scopes: None,
        };
        let RulesDocumentReply::Vpp(r) =
            auth.import_document(&serde_json::to_string(&cycle_doc).unwrap(), 1, None)
        else {
            panic!("expected Vpp reply");
        };
        assert_eq!(r.compile_error, RULE_CONFIG_CYCLE);
        assert_eq!(r.saved_revision, 1);
        assert_eq!(auth.saved_revision(), 1);
        assert_eq!(auth.current_skimg_path(), original_skimg);

        // Missing domain list ref (saved_revision stays 1 because compile failed before commit)
        let bad_ref = RuleDocument {
            format: CONFIG_FORMAT_V1.into(),
            rules: vec![RuleEntry::new(
                "bad-ref",
                "t",
                "0 0 10001 4294967295 4294967295 1 0 6 3 2 * * 0 65535 443 443 1105",
            )],
            groups: vec![],
            edges: vec![],
            bindings: vec![],
            lists: vec![],
            ip_lists: None,
            scopes: None,
        };
        let RulesDocumentReply::Vpp(r2) =
            auth.import_document(&serde_json::to_string(&bad_ref).unwrap(), 1, None)
        else {
            panic!("expected Vpp reply");
        };
        assert_eq!(r2.compile_error, RULE_CONFIG_REFERENCE);
        assert_eq!(r2.saved_revision, 1);
        assert_eq!(auth.current_skimg_path(), original_skimg);

        // Mode conflict: direct uid 10001 ENFORCE + explicit binding uid 10001 OBSERVE
        let conflict_doc = RuleDocument {
            format: CONFIG_FORMAT_V1.into(),
            rules: vec![RuleEntry::new(
                "conflict",
                "t",
                "0 0 10001 4294967295 4294967295 1 0 6 3 2 * * 0 65535 443 443",
            )],
            groups: vec![],
            edges: vec![],
            bindings: vec![[1, 10001, 1, 0, 1]],
            lists: vec![],
            ip_lists: None,
            scopes: None,
        };
        let RulesDocumentReply::Vpp(r3) =
            auth.import_document(&serde_json::to_string(&conflict_doc).unwrap(), 1, None)
        else {
            panic!("expected Vpp reply");
        };
        assert_eq!(r3.compile_error, RULE_CONFIG_MODE_CONFLICT);
        assert_eq!(r3.saved_revision, 1);
        assert_eq!(auth.current_skimg_path(), original_skimg);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn quota_bytes_scope_compiles_and_verifies_in_skimg2() {
        let root = temp_dir("scope-quota");
        let policy_path = root.join("canonical-policy.json");
        let skimg_dir = root.join("skimg2");
        let mut cfg = CanonicalPolicyConfig::initial();
        cfg.scopes.push(CanonicalResourceScope {
            scope_id: 42,
            mode: 0,
            rate_bps: 0,
            burst_bytes: 0,
            quota_bytes: 1_048_576,
            max_conns: 0,
            flags: 0,
        });
        let ver = cfg.allocate_new_version().unwrap();
        let fields = sakamoto_control_ipc::DirectRuleFields::parse(&format!(
            "{ver} 0 10001 4294967295 4294967295 1 0 6 3 1 * * 0 65535 443 443"
        ))
        .unwrap();
        cfg.rules.push(CanonicalRule {
            id: "r-quota".into(),
            version: ver,
            name: "quota-only".into(),
            source: "test".into(),
            spec: CanonicalRuleSpec::from_direct_fields(&fields, false, TargetPlatform::current())
                .unwrap(),
            scope_id: Some(42),
        });
        fs::create_dir_all(&skimg_dir).unwrap();
        let out = skimg_dir.join("quota.skimg");
        let summary = compile_canonical_to_skimg2(&cfg, &skimg_dir, &out).unwrap();
        assert_eq!(summary.scope_count, 1);
        let bytes = fs::read(&out).unwrap();
        let img = skimg::v2::verify_skimg2(&bytes).unwrap();
        assert_eq!(img.rule_count(), 1);
        let _ = fs::remove_dir_all(&root);
        let _ = policy_path;
    }

    #[test]
    fn compile_before_commit_leaves_disk_json_clean_and_open_never_locks_out() {
        let root = temp_dir("compile-before-commit");
        let policy_path = root.join("canonical-policy.json");
        let skimg_dir = root.join("skimg2");
        let mut auth = PolicyAuthority::open(policy_path.clone(), skimg_dir.clone()).unwrap();
        let disk_before = fs::read_to_string(&policy_path).unwrap();

        // Cycle import fails compilation BEFORE touching canonical-policy.json on disk.
        let cycle_doc = RuleDocument {
            format: sakamoto_control_ipc::CONFIG_FORMAT_V1.into(),
            rules: vec![],
            groups: vec![1, 2],
            edges: vec![[1, 2, 2], [2, 2, 1]],
            bindings: vec![[1, 10001, 2, 1, 0]],
            lists: vec![],
            ip_lists: None,
            scopes: None,
        };
        let RulesDocumentReply::Vpp(r) =
            auth.import_document(&serde_json::to_string(&cycle_doc).unwrap(), 1, None)
        else {
            panic!("expected Vpp reply");
        };
        assert_eq!(r.compile_error, RULE_CONFIG_CYCLE);
        assert_eq!(r.saved_revision, 1);
        assert_eq!(fs::read_to_string(&policy_path).unwrap(), disk_before);

        // Simulate corrupted/uncompilable canonical-policy.json missing .skimg on disk:
        // PolicyAuthority::open MUST NOT fail/lock out the control service, and clear_rules recovers!
        let mut bad_cfg = CanonicalPolicyConfig::initial();
        bad_cfg.saved_revision = 9;
        bad_cfg.groups = vec![1, 2];
        bad_cfg.edges = vec![[1, 2, 2], [2, 2, 1]];
        bad_cfg.bindings = vec![[1, 10001, 2, 1, 0]];
        fs::write(&policy_path, serde_json::to_string(&bad_cfg).unwrap()).unwrap();
        drop(auth);

        let mut recovered = PolicyAuthority::open(policy_path.clone(), skimg_dir.clone())
            .expect("open must not lock out control plane on compile error");
        assert_eq!(recovered.saved_revision(), 9);
        assert_eq!(recovered.last_compile_error(), RULE_CONFIG_CYCLE);
        assert!(recovered.current_skimg_path().is_none());
        let cleared = recovered.clear_rules(9, None);
        assert_eq!(cleared.result, RULE_CONFIG_OK);
        assert_eq!(recovered.last_compile_error(), RULE_CONFIG_OK);
        assert!(recovered.current_skimg_path().unwrap().is_file());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn network_gate_removal_remaps_graph_edges_and_bindings_without_drift() {
        let root = temp_dir("gate-remap");
        let policy_path = root.join("canonical-policy.json");
        let skimg_dir = root.join("skimg2");
        let mut auth = PolicyAuthority::open(policy_path.clone(), skimg_dir.clone()).unwrap();

        // Rule 0 is an inline network gate (UID 10001, wifi=1); Rule 1 is normal TCP 443 rule.
        // Group 0 edge and UID 10002 binding point to rule index 1.
        let doc = RuleDocument {
            format: sakamoto_control_ipc::CONFIG_FORMAT_V1.into(),
            rules: vec![
                sakamoto_control_ipc::RuleEntry::new(
                    "inline-gate",
                    "net-gate",
                    "0 0 10001 1 4294967295 0 0 0 0 2 * * 0 65535 0 65535",
                ),
                sakamoto_control_ipc::RuleEntry::new(
                    "app-443",
                    "user",
                    "0 0 10002 4294967295 4294967295 1 0 6 3 2 * * 0 65535 443 443",
                ),
            ],
            groups: vec![1],
            edges: vec![[1, 1, 1]],
            bindings: vec![[1, 10004, 2, 1, 0], [2, 10003, 1, 1, 1]],
            lists: vec![],
            ip_lists: None,
            scopes: None,
        };
        let RulesDocumentReply::Vpp(imp) =
            auth.import_document(&serde_json::to_string(&doc).unwrap(), 1, None)
        else {
            panic!("expected Vpp");
        };
        assert_eq!(imp.result, RULE_CONFIG_OK);

        // Removing the inline gate shifts Rule 1 -> Rule 0; edges & bindings MUST remap to 0!
        let m = auth
            .set_network_gate(imp.saved_revision, 10001, NetworkContext::Wifi, false, None);
        assert_eq!(m.result, RULE_CONFIG_OK);
        assert_eq!(auth.config().rules.len(), 1);
        assert_eq!(auth.config().edges, vec![[1, 1, 0]]);
        assert_eq!(
            auth.config().bindings,
            vec![[1, 10004, 2, 1, 0], [2, 10003, 1, 0, 1]]
        );
        let bytes = fs::read(auth.current_skimg_path().unwrap()).unwrap();
        let img = skimg::v2::verify_skimg2(&bytes).unwrap();
        // Rule 0 compiles into 2 SKIMG002 rows: ENFORCE (UID 10002 + group 1 -> UID 10004) + SHADOW (UID 10003).
        assert_eq!(img.rule_count(), 2);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn op_domain_list_u16_above_255_and_exact_suffix_coexist_in_skimg2() {
        let root = temp_dir("list-u16-coex");
        let policy_path = root.join("canonical-policy.json");
        let skimg_dir = root.join("skimg2");
        let mut auth = PolicyAuthority::open(policy_path.clone(), skimg_dir.clone()).unwrap();

        let mut lists = Vec::new();
        for i in 0..302usize {
            let entries = if i == 300 {
                vec!["descendants coex.test".into()]
            } else if i == 301 {
                vec!["exact coex.test".into()]
            } else {
                vec![]
            };
            lists.push(sakamoto_control_ipc::DomainList {
                name: format!("l{i}"),
                source: "test".into(),
                syntax: sakamoto_control_ipc::DomainListSyntax::Native,
                entries,
            });
        }
        // OP_DOMAIN_LIST_U16 = 0x12, little-endian u16: 300 = 0x012c -> "122c01", 301 = 0x012d -> "122d01"
        let doc = RuleDocument {
            format: sakamoto_control_ipc::CONFIG_FORMAT_V1.into(),
            rules: vec![
                sakamoto_control_ipc::RuleEntry::new(
                    "exact-301",
                    "test",
                    "0 0 10001 4294967295 4294967295 1 0 17 3 2 * * 0 65535 53 53 122d01",
                ),
                sakamoto_control_ipc::RuleEntry::new(
                    "suffix-300",
                    "test",
                    "0 0 10001 4294967295 4294967295 2 0 17 3 1 * * 0 65535 53 53 122c01",
                ),
            ],
            groups: vec![],
            edges: vec![],
            bindings: vec![],
            lists,
            ip_lists: None,
            scopes: None,
        };
        let RulesDocumentReply::Vpp(imp) =
            auth.import_document(&serde_json::to_string(&doc).unwrap(), 1, None)
        else {
            panic!("expected Vpp");
        };
        assert_eq!(imp.result, RULE_CONFIG_OK);
        let bytes = fs::read(auth.current_skimg_path().unwrap()).unwrap();
        let img = skimg::v2::verify_skimg2(&bytes).unwrap();
        let mut pkt = skimg::v2::EvalPacket::default();
        pkt.subjects = vec![skimg::v2::SubjectKey {
            kind: skimg::v2::SUBJECT_APP,
            id: uid_subject_id(10001),
        }];
        pkt.protocol = 17;
        pkt.direction = 3;
        pkt.dst_port = 53;
        pkt.ports_available = true;
        pkt.domain = Some("coex.test");
        let r_apex = img.eval(&pkt);
        assert!(r_apex.matched && r_apex.action.access == skimg::v2::ACCESS_DROP);
        pkt.domain = Some("sub.coex.test");
        let r_sub = img.eval(&pkt);
        assert!(r_sub.matched && r_sub.action.access == skimg::v2::ACCESS_ALLOW);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn full_dns_spec_doh_nul_path_and_skdns001_boot_snapshot_round_trip() {
        let root = temp_dir("dns-spec-boot");
        let policy_path = root.join("canonical-policy.json");
        let skimg_dir = root.join("skimg2");
        let mut auth = PolicyAuthority::open(policy_path.clone(), skimg_dir.clone()).unwrap();

        let mut addr = [0u8; 16];
        addr[..4].copy_from_slice(&[1, 1, 1, 1]);
        let doh_identity = b"cloudflare-dns.com\0/dns-query".to_vec();
        let spec = sakamoto_control_ipc::DnsConfigSpec::Program {
            endpoints: vec![
                sakamoto_control_ipc::DnsEndpointSpec {
                    transport: sakamoto_control_ipc::DnsTransport::Udp,
                    family: sakamoto_control_ipc::IpFamily::V4,
                    port: 53,
                    address: addr,
                    identity: b"1.1.1.1".to_vec(),
                },
                sakamoto_control_ipc::DnsEndpointSpec {
                    transport: sakamoto_control_ipc::DnsTransport::Doh,
                    family: sakamoto_control_ipc::IpFamily::V4,
                    port: 443,
                    address: addr,
                    identity: doh_identity.clone(),
                },
            ],
            routes: vec![sakamoto_control_ipc::DnsRouteSpec {
                candidates: vec![1, 0],
            }],
            exceptions: vec![sakamoto_control_ipc::DnsExceptionSpec {
                mode: sakamoto_control_ipc::DomainMatchMode::Descendants,
                target: 1,
                route: 0,
                name: "corp.internal".into(),
            }],
        };
        let m = auth.set_dns_spec(1, spec.clone(), None).unwrap();
        assert_eq!(m.result, RULE_CONFIG_OK);

        // Verify SKDNS001 boot snapshot exists and is read-only.
        let dns_boot = skimg_dir.join(DNS_BOOT_FILENAME);
        assert!(dns_boot.is_file());
        let raw_boot = fs::read(&dns_boot).unwrap();
        assert_eq!(&raw_boot[0..8], b"SKDNS001");
        assert_eq!(fs::metadata(&dns_boot).unwrap().permissions().mode() & 0o222, 0);

        // Verify C DnsConfig round-trip preserves DoH host\0/path AND top-level
        // endpoint matches endpoints[routes[0].candidates[0]] (endpoint 1, port 443)!
        let c_dns = auth.config().dns.to_c_dns_config().unwrap();
        assert_eq!(c_dns.port, 443);
        assert!(sakamoto_product_native_sys::dns_config_valid(&c_dns));
        let back = CanonicalDnsConfig::from_c_dns_config(&c_dns);
        let sakamoto_control_ipc::DnsConfigSpec::Program { endpoints, .. } = back.to_spec() else {
            panic!("expected Program");
        };
        assert_eq!(endpoints.len(), 2);
        assert_eq!(endpoints[1].identity, doh_identity);

        // Verify RulesDocumentReply exposes dns_spec BOTH in-memory AND across JSON wire round-trip!
        let exported = auth.export_document(None);
        let wire_json = serde_json::to_string(&exported).unwrap();
        let decoded: RulesDocumentReply = serde_json::from_str(&wire_json).unwrap();
        let RulesDocumentReply::Vpp(doc_reply) = decoded else {
            panic!("expected Vpp");
        };
        assert_eq!(doc_reply.dns_spec, Some(spec));

        // Negative: invalid DNS route spec (candidate index out of bounds / duplicate / bad exception)
        // MUST be rejected by the shared C validator without mutating canonical-policy.json or current.dns!
        let disk_json_before = fs::read_to_string(&policy_path).unwrap();
        let disk_dns_before = fs::read(&dns_boot).unwrap();
        let bad_spec = sakamoto_control_ipc::DnsConfigSpec::Program {
            endpoints: vec![sakamoto_control_ipc::DnsEndpointSpec {
                transport: sakamoto_control_ipc::DnsTransport::Udp,
                family: sakamoto_control_ipc::IpFamily::V4,
                port: 53,
                address: addr,
                identity: Vec::new(),
            }],
            routes: vec![sakamoto_control_ipc::DnsRouteSpec {
                candidates: vec![2], // out of bounds for 1 endpoint
            }],
            exceptions: vec![],
        };
        assert!(auth.set_dns_spec(2, bad_spec, None).is_err());
        assert_eq!(auth.saved_revision(), 2);
        assert_eq!(fs::read_to_string(&policy_path).unwrap(), disk_json_before);
        assert_eq!(fs::read(&dns_boot).unwrap(), disk_dns_before);

        // Negative: symbolic link canonical-policy.json MUST fail closed on open!
        let sym_root = temp_dir("symlink-reject");
        let target_json = sym_root.join("real.json");
        fs::write(&target_json, &disk_json_before).unwrap();
        let sym_policy = sym_root.join("canonical-policy.json");
        std::os::unix::fs::symlink(&target_json, &sym_policy).unwrap();
        assert!(PolicyAuthority::open(sym_policy, sym_root.join("skimg2")).is_err());

        let _ = fs::remove_dir_all(&sym_root);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn open_read_only_has_zero_side_effects_and_enforces_size_limit() {
        let root = temp_dir("read-only-safe");
        let missing_policy = root.join("never-created/canonical-policy.json");
        let ro_missing = PolicyAuthority::open_read_only(missing_policy.clone()).unwrap();
        assert_eq!(ro_missing.saved_revision(), 1);
        assert!(!missing_policy.exists());
        assert!(!root.join("never-created").exists());

        // Populate a real authority + extra sentinel file in skimg2_dir to prove
        // open_read_only neither rewrites current.dns nor runs GC.
        let policy_path = root.join("canonical-policy.json");
        let skimg_dir = root.join("skimg2");
        let auth = PolicyAuthority::open(policy_path.clone(), skimg_dir.clone()).unwrap();
        let sentinel = skimg_dir.join("rev-0000000000000099.skimg");
        fs::write(&sentinel, b"sentinel").unwrap();
        let dns_boot = skimg_dir.join(DNS_BOOT_FILENAME);
        let dns_before = fs::read(&dns_boot).unwrap();
        drop(auth);

        let mut ro_existing = PolicyAuthority::open_read_only(policy_path.clone()).unwrap();
        assert_eq!(ro_existing.saved_revision(), 1);
        assert!(sentinel.exists(), "open_read_only must not GC skimg2_dir");
        assert_eq!(fs::read(&dns_boot).unwrap(), dns_before);
        let ro_clear = ro_existing.clear_rules(1, None);
        assert_eq!(ro_clear.result, RULE_CONFIG_IO);
        assert!(matches!(
            ro_existing.import_document("{}", 1, None),
            RulesDocumentReply::Prepare { .. }
        ));

        // Oversized policy file (> MAX_POLICY_JSON_BYTES) must fail closed.
        let big_path = root.join("oversized-policy.json");
        let big = File::create(&big_path).unwrap();
        big.set_len(MAX_POLICY_JSON_BYTES + 1).unwrap();
        drop(big);
        assert!(PolicyAuthority::open_read_only(big_path).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cross_subject_uid_post_promotes_lower_any_shadow_to_post() {
        let root = temp_dir("cross-subject-post");
        let skimg_dir = root.join("skimg2");
        fs::create_dir_all(&skimg_dir).unwrap();
        let mut cfg = CanonicalPolicyConfig::initial();

        // High-priority (prio 1) UID=10042 POST ENFORCE ALLOW (AppProtocol HTTP=1002 -> bit 1)
        let v_uid = cfg.allocate_new_version().unwrap();
        cfg.rules.push(CanonicalRule {
            id: "r-uid-http".into(),
            version: v_uid,
            name: "uid-http-allow".into(),
            source: "test".into(),
            spec: CanonicalRuleSpec {
                subject: Some(TargetPlatform::current().uid_subject(10042)),
                foreign_platform_inactive: false,
                enabled: true,
                observe: false,
                priority: 1,
                order: 0,
                reason_id: 11,
                action: CanonicalRuleAction::Allow,
                family: None,
                protocol: Some(6),
                direction: Some(3),
                network_context: None,
                ifindex: None,
                src_cidr: None,
                dst_cidr: None,
                src_ports: None,
                dst_ports: None,
                extra_src_ports: vec![],
                extra_dst_ports: vec![],
                app_protocols: vec![1002],
                domain_lists: vec![],
                inline_domains: vec![],
                src_ip_lists: vec![],
                dst_ip_lists: vec![],
                inline_src_ips: vec![],
                inline_dst_ips: vec![],
                sni_absent: false,
                ct_state: None,
                flow_direction: None,
                expr: None,
            },
            scope_id: None,
        });

        // Low-priority (prio 10) UID_ANY L4 (PRE predicate) SHADOW DROP via binding
        let v_any = cfg.allocate_new_version().unwrap();
        cfg.rules.push(CanonicalRule {
            id: "r-any-l4".into(),
            version: v_any,
            name: "any-l4-shadow".into(),
            source: "test".into(),
            spec: CanonicalRuleSpec {
                subject: None,
                foreign_platform_inactive: false,
                enabled: true,
                observe: false,
                priority: 10,
                order: 1,
                reason_id: 22,
                action: CanonicalRuleAction::Drop,
                family: None,
                protocol: Some(6),
                direction: Some(3),
                network_context: None,
                ifindex: None,
                src_cidr: None,
                dst_cidr: None,
                src_ports: None,
                dst_ports: None,
                extra_src_ports: vec![],
                extra_dst_ports: vec![],
                app_protocols: vec![],
                domain_lists: vec![],
                inline_domains: vec![],
                src_ip_lists: vec![],
                dst_ip_lists: vec![],
                inline_src_ips: vec![],
                inline_dst_ips: vec![],
                sni_absent: false,
                ct_state: None,
                flow_direction: None,
                expr: None,
            },
            scope_id: None,
        });
        cfg.bindings
            .push([1, sakamoto_control_ipc::UID_ANY, 1, 1, 1]); // OBSERVE (SHADOW) on ANY

        let out = skimg_dir.join("cross.skimg");
        compile_canonical_to_skimg2(&cfg, &skimg_dir, &out).unwrap();
        let bytes = fs::read(&out).unwrap();
        let img = skimg::v2::verify_skimg2(&bytes).unwrap();

        // Packet for UID=10042 with HTTP recognized:
        // 1) POS_PRE MUST defer to POST with shadow_count == 0 (no phantom PRE shadow!)
        let mut pkt_10042 = skimg::v2::EvalPacket::default();
        pkt_10042.subjects = vec![
            skimg::v2::SubjectKey {
                kind: skimg::v2::SUBJECT_ANY,
                id: 0,
            },
            skimg::v2::SubjectKey {
                kind: skimg::v2::SUBJECT_APP,
                id: uid_subject_id(10042),
            },
        ];
        pkt_10042.protocol = 6;
        pkt_10042.direction = 3;
        pkt_10042.position = skimg::v2::POS_PRE;
        let pre_res = img.eval(&pkt_10042);
        assert!(pre_res.deferred_to_post);
        assert_eq!(pre_res.shadow_count, 0);

        // 2) POS_ALL hits high-priority UID=10042 ENFORCE ALLOW and stops before ANY SHADOW (shadow_count == 0)
        pkt_10042.position = skimg::v2::POS_ALL;
        pkt_10042.protocol_set_known = true;
        pkt_10042.protocol_set = 1u64 << 1; // catalog 1002 -> bit 1
        let all_res = img.eval(&pkt_10042);
        assert!(all_res.matched);
        assert_eq!(all_res.rule_id, v_uid);
        assert_eq!(all_res.action.access, skimg::v2::ACCESS_ALLOW);
        assert_eq!(all_res.shadow_count, 0);

        // 3) Packet for unrelated UID=10099 evaluates POS_ALL and accurately hits ANY SHADOW (shadow_count == 1)
        let mut pkt_10099 = skimg::v2::EvalPacket::default();
        pkt_10099.subjects = vec![
            skimg::v2::SubjectKey {
                kind: skimg::v2::SUBJECT_ANY,
                id: 0,
            },
            skimg::v2::SubjectKey {
                kind: skimg::v2::SUBJECT_APP,
                id: uid_subject_id(10099),
            },
        ];
        pkt_10099.protocol = 6;
        pkt_10099.direction = 3;
        pkt_10099.position = skimg::v2::POS_ALL;
        let other_res = img.eval(&pkt_10099);
        assert!(!other_res.matched);
        assert_eq!(other_res.shadow_count, 1);
        assert_eq!(other_res.shadow_rule_id, v_any);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn structured_schema_v3_ip_lists_and_lossless_export_import_roundtrip() {
        let root = temp_dir("schema-v3-roundtrip");
        let policy_path = root.join("canonical-policy.json");
        let skimg_dir = root.join("skimg2");
        fs::create_dir_all(&skimg_dir).unwrap();

        let mut cfg = CanonicalPolicyConfig::initial();
        cfg.scopes.push(CanonicalResourceScope {
            scope_id: 7,
            mode: 0,
            rate_bps: 1_000_000,
            burst_bytes: 65_536,
            quota_bytes: 5_000_000,
            max_conns: 16,
            flags: 0,
        });
        cfg.ip_lists.push(CanonicalIpList {
            name: "corp-cidrs".into(),
            source: "test".into(),
            entries: vec![
                CanonicalCidr::V4 {
                    addr: std::net::Ipv4Addr::new(198, 51, 100, 0),
                    prefix: 24,
                },
                CanonicalCidr::V6 {
                    addr: "2001:db8:cafe::".parse().unwrap(),
                    prefix: 48,
                },
            ],
        });
        let v_reject = cfg.allocate_new_version().unwrap();
        cfg.rules.push(CanonicalRule {
            id: "r-reject-corp".into(),
            version: v_reject,
            name: "reject-corp-ipset".into(),
            source: "test".into(),
            spec: CanonicalRuleSpec {
                subject: Some(TargetPlatform::current().uid_subject(10050)),
                foreign_platform_inactive: false,
                enabled: true,
                observe: false,
                priority: 5,
                order: 0,
                reason_id: 77,
                action: CanonicalRuleAction::Reject,
                family: None,
                protocol: Some(6),
                direction: Some(3),
                network_context: None,
                ifindex: None,
                src_cidr: None,
                dst_cidr: None,
                src_ports: None,
                dst_ports: Some(CanonicalPortRange {
                    first: 443,
                    last: 443,
                }),
                extra_src_ports: vec![],
                extra_dst_ports: vec![],
                app_protocols: vec![],
                domain_lists: vec![],
                inline_domains: vec![],
                src_ip_lists: vec![],
                dst_ip_lists: vec![0],
                inline_src_ips: vec![],
                inline_dst_ips: vec![],
                sni_absent: false,
                ct_state: None,
                flow_direction: None,
                expr: None,
            },
            scope_id: Some(7),
        });
        cfg.set_network_gate(10050, NetworkContext::Wifi, true)
            .unwrap();
        let v_gate = cfg.network_gates[0].version;

        // 1) Verify on-disk canonical-policy.json uses schema=4 structured spec & ip_lists (zero legacy "definition" field!)
        let disk_json = serde_json::to_string_pretty(&cfg).unwrap();
        let disk_val: serde_json::Value = serde_json::from_str(&disk_json).unwrap();
        assert_eq!(disk_val["schema"], CANONICAL_POLICY_SCHEMA);
        assert!(disk_val["rules"][0].get("definition").is_none());
        assert!(disk_val["rules"][0].get("spec").is_some());
        assert_eq!(disk_val["rules"][0]["spec"]["action"], "reject");
        assert_eq!(disk_val["rules"][0]["spec"]["dst_ip_lists"][0], 0);
        assert_eq!(disk_val["ip_lists"][0]["name"], "corp-cidrs");
        fs::write(&policy_path, &disk_json).unwrap();

        let mut auth = PolicyAuthority::open(policy_path.clone(), skimg_dir.clone()).unwrap();

        // 2) Verify ip_lists compiled into SKIMG002 and match via DstIpSet(0) on both IPv4 & IPv6!
        let bytes = fs::read(auth.current_skimg_path().unwrap()).unwrap();
        let img = skimg::v2::verify_skimg2(&bytes).unwrap();
        let mut pkt = skimg::v2::EvalPacket::default();
        pkt.subjects = vec![skimg::v2::SubjectKey {
            kind: skimg::v2::SUBJECT_APP,
            id: uid_subject_id(10050),
        }];
        pkt.family = 4;
        pkt.protocol = 6;
        pkt.direction = 3;
        pkt.dst_addr[..4].copy_from_slice(&[198, 51, 100, 42]);
        pkt.dst_port = 443;
        pkt.ports_available = true;
        pkt.position = skimg::v2::POS_ALL;
        let r_hit = img.eval(&pkt);
        assert!(r_hit.matched);
        assert_eq!(r_hit.rule_id, v_reject);
        assert_eq!(r_hit.action.access, skimg::v2::ACCESS_REJECT);
        assert_eq!(r_hit.action.scope_id, 7);

        pkt.dst_addr[..4].copy_from_slice(&[203, 0, 113, 9]);
        let r_miss = img.eval(&pkt);
        assert!(!r_miss.matched);

        // Also verify IPv6 DstIpSet(0) match!
        pkt.family = 6;
        let v6_hit: std::net::Ipv6Addr = "2001:db8:cafe::1".parse().unwrap();
        pkt.dst_addr = v6_hit.octets();
        let r_v6_hit = img.eval(&pkt);
        assert!(r_v6_hit.matched);
        assert_eq!(r_v6_hit.rule_id, v_reject);
        assert_eq!(r_v6_hit.action.access, skimg::v2::ACCESS_REJECT);

        // 3) Full rules.export (sakamoto-config-v2) -> JSON -> rules.import round-trip MUST preserve
        //    first-class network_gates, scope_id=7, Reject action, dst_ip_lists, ip_lists, scopes!
        let RulesDocumentReply::Vpp(exported) = auth.export_document(None) else {
            panic!("expected Vpp export");
        };
        let doc = exported.configuration.unwrap();
        assert_eq!(doc.format, CONFIG_FORMAT_V2);
        assert_eq!(doc.schema, CANONICAL_POLICY_SCHEMA);
        assert_eq!(doc.rules.len(), 1);
        assert_eq!(doc.network_gates.len(), 1);
        assert_eq!(
            doc.rules[0].resource_scope,
            Some(ResourceScopeRefV2::ById { scope_id: 7 })
        );
        assert_eq!(doc.rules[0].action, RuleActionV2::Reject);
        assert_eq!(
            doc.network_gates[0].subject,
            TargetPlatform::current().uid_subject(10050)
        );

        let rev = auth.saved_revision();
        let RulesDocumentReply::Vpp(reimp) =
            auth.import_document(&serde_json::to_string(&doc).unwrap(), rev, None)
        else {
            panic!("expected Vpp reimport");
        };
        assert_eq!(reimp.result, RULE_CONFIG_OK);
        assert_eq!(auth.config().rules.len(), 1);
        assert_eq!(auth.config().network_gates.len(), 1);
        assert_eq!(auth.config().network_gates[0].version, v_gate);
        assert_eq!(auth.config().rules[0].version, v_reject);
        assert_eq!(auth.config().rules[0].scope_id, Some(7));
        assert_eq!(auth.config().rules[0].spec.action, CanonicalRuleAction::Reject);
        assert_eq!(auth.config().rules[0].spec.dst_ip_lists, vec![0]);
        assert_eq!(auth.config().ip_lists.len(), 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn structured_pred_non_rpn_and_ip_lists_lossless_across_edits_legacy_and_fresh_import() {
        let root = temp_dir("r7-structured-pred-lossless");
        let policy_path = root.join("canonical-policy.json");
        let skimg_dir = root.join("skimg2");
        fs::create_dir_all(&skimg_dir).unwrap();

        let mut cfg = CanonicalPolicyConfig::initial();
        cfg.scopes.push(CanonicalResourceScope {
            scope_id: 7,
            mode: 0,
            rate_bps: 500_000,
            burst_bytes: 32_768,
            quota_bytes: 0,
            max_conns: 8,
            flags: 0,
        });
        cfg.lists.push(CanonicalDomainList {
            name: "api-hosts".into(),
            source: "test".into(),
            syntax: DomainListSyntax::Native,
            entries: vec!["exact api.corp.example".into()],
        });
        cfg.ip_lists.push(CanonicalIpList {
            name: "corp-net".into(),
            source: "test".into(),
            entries: vec![CanonicalCidr::V4 {
                addr: std::net::Ipv4Addr::new(198, 51, 100, 0),
                prefix: 24,
            }],
        });
        let complex_expr = CanonicalPredExpr::Or {
            items: vec![
                CanonicalPredExpr::SrcIpList { id: 0 },
                CanonicalPredExpr::DstIpList { id: 0 },
            ],
        };
        let v_rule = cfg.allocate_new_version().unwrap();
        let orig_spec = CanonicalRuleSpec {
            subject: Some(TargetPlatform::current().uid_subject(10077)),
            foreign_platform_inactive: false,
            enabled: true,
            observe: false,
            priority: 10,
            order: 0,
            reason_id: 99,
            action: CanonicalRuleAction::Reject,
            family: None,
            protocol: Some(6),
            direction: Some(3),
            network_context: None,
            ifindex: None,
            src_cidr: None,
            dst_cidr: None,
            src_ports: None,
            dst_ports: Some(CanonicalPortRange {
                first: 443,
                last: 443,
            }),
            extra_src_ports: vec![],
            extra_dst_ports: vec![],
            app_protocols: vec![1002],
            domain_lists: vec![0],
            inline_domains: vec![],
            src_ip_lists: vec![],
            dst_ip_lists: vec![0],
            inline_src_ips: vec![],
            inline_dst_ips: vec![],
            sni_absent: false,
            ct_state: Some(2),
            flow_direction: Some(1),
            expr: Some(complex_expr.clone()),
        };
        assert!(orig_spec.has_structured_pred_extension());
        cfg.rules.push(CanonicalRule {
            id: "r-complex".into(),
            version: v_rule,
            name: "complex-ip-or-rule".into(),
            source: "test".into(),
            spec: orig_spec.clone(),
            scope_id: Some(7),
        });
        fs::write(&policy_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();

        let mut auth = PolicyAuthority::open(policy_path.clone(), skimg_dir.clone()).unwrap();

        // (a1) Full export -> import round-trip preserves 100% of structured_pred & ip_lists
        let RulesDocumentReply::Vpp(exported) = auth.export_document(None) else {
            panic!("expected Vpp export");
        };
        let doc = exported.configuration.unwrap();
        assert_eq!(doc.ip_lists.len(), 1);
        assert_eq!(
            doc.rules[0]
                .dst_ip_selector
                .as_ref()
                .unwrap()
                .list_names,
            vec!["corp-net".to_string()]
        );
        assert!(doc.rules[0].structured_pred.is_some());
        assert_eq!(doc.rules[0].action, RuleActionV2::Reject);

        let rev = auth.saved_revision();
        let RulesDocumentReply::Vpp(r1) =
            auth.import_document(&serde_json::to_string(&doc).unwrap(), rev, None)
        else {
            panic!("expected Vpp");
        };
        assert_eq!(r1.result, RULE_CONFIG_OK);
        assert_eq!(auth.config().rules[0].spec, orig_spec);

        // (b) Editing priority (10 -> 25) and dst_port (443 -> 8443) in v2 preserves structured_pred & Reject!
        let mut edited_doc = doc.clone();
        edited_doc.rules[0].priority = 25;
        edited_doc.rules[0].dst_ports = vec![PortRangeV2 {
            start: 8443,
            end: 8443,
        }];
        let rev = auth.saved_revision();
        let RulesDocumentReply::Vpp(r3) =
            auth.import_document(&serde_json::to_string(&edited_doc).unwrap(), rev, None)
        else {
            panic!("expected Vpp");
        };
        assert_eq!(r3.result, RULE_CONFIG_OK);
        assert_eq!(auth.config().rules[0].spec.priority, 25);
        assert_eq!(
            auth.config().rules[0].spec.dst_ports,
            Some(CanonicalPortRange {
                first: 8443,
                last: 8443
            })
        );
        assert_eq!(auth.config().rules[0].spec.action, CanonicalRuleAction::Reject);
        assert_eq!(auth.config().rules[0].spec.dst_ip_lists, vec![0]);
        assert_eq!(auth.config().rules[0].spec.domain_lists, vec![0]);
        assert_eq!(auth.config().rules[0].spec.app_protocols, vec![1002]);
        assert_eq!(auth.config().rules[0].spec.expr, Some(complex_expr.clone()));

        // Explicitly changing action to Block converts Reject -> Drop.
        let mut downgrade_doc = auth.config().to_rule_document();
        downgrade_doc.rules[0].action = RuleActionV2::Block;
        let rev = auth.saved_revision();
        let RulesDocumentReply::Vpp(r_down) =
            auth.import_document(&serde_json::to_string(&downgrade_doc).unwrap(), rev, None)
        else {
            panic!("expected Vpp");
        };
        assert_eq!(r_down.result, RULE_CONFIG_OK);
        assert_eq!(auth.config().rules[0].spec.action, CanonicalRuleAction::Drop);

        // (c) Cross-instance import into brand-new TRULY EMPTY PolicyAuthority (NO pre-seeded scopes!)
        //     restores scopes + scope_id + Reject + ip_lists + structured_pred in one step!
        let fresh_root = temp_dir("r7-fresh-import");
        let fresh_policy = fresh_root.join("canonical-policy.json");
        let fresh_skimg = fresh_root.join("skimg2");
        let mut fresh_auth =
            PolicyAuthority::open(fresh_policy.clone(), fresh_skimg.clone()).unwrap();
        assert!(fresh_auth.config().scopes.is_empty());
        assert_eq!(doc.scopes.len(), 1);
        assert_eq!(doc.scopes[0].scope_id, 7);
        let RulesDocumentReply::Vpp(r_fresh) =
            fresh_auth.import_document(&serde_json::to_string(&doc).unwrap(), 1, None)
        else {
            panic!("expected Vpp fresh import");
        };
        assert_eq!(r_fresh.result, RULE_CONFIG_OK);
        assert_eq!(fresh_auth.config().scopes.len(), 1);
        assert_eq!(fresh_auth.config().scopes[0].scope_id, 7);
        assert_eq!(fresh_auth.config().scopes[0].rate_bps, 500_000);
        assert_eq!(fresh_auth.config().scopes[0].burst_bytes, 32_768);
        assert_eq!(fresh_auth.config().ip_lists.len(), 1);
        assert_eq!(fresh_auth.config().rules[0].scope_id, Some(7));
        assert_eq!(fresh_auth.config().rules[0].spec.action, CanonicalRuleAction::Reject);
        assert_eq!(fresh_auth.config().rules[0].spec.dst_ip_lists, vec![0]);
        assert_eq!(fresh_auth.config().rules[0].spec.domain_lists, vec![0]);
        assert_eq!(fresh_auth.config().rules[0].spec.app_protocols, vec![1002]);
        assert_eq!(fresh_auth.config().rules[0].spec.ct_state, Some(2));
        assert_eq!(fresh_auth.config().rules[0].spec.flow_direction, Some(1));
        assert_eq!(
            fresh_auth.config().rules[0].spec.expr,
            Some(complex_expr.clone())
        );

        // Verify compiled SKIMG002 on fresh instance matches ONLY matching IP+domain+proto+ct_state (never match-all!)
        let bytes = fs::read(fresh_auth.current_skimg_path().unwrap()).unwrap();
        let img = skimg::v2::verify_skimg2(&bytes).unwrap();
        let mut pkt = skimg::v2::EvalPacket::default();
        pkt.subjects = vec![skimg::v2::SubjectKey {
            kind: skimg::v2::SUBJECT_APP,
            id: uid_subject_id(10077),
        }];
        pkt.family = 4;
        pkt.protocol = 6;
        pkt.direction = 3;
        pkt.dst_addr[..4].copy_from_slice(&[198, 51, 100, 9]);
        pkt.dst_port = 443;
        pkt.ports_available = true;
        pkt.domain = Some("api.corp.example");
        pkt.protocol_set_known = true;
        pkt.protocol_set = 1u64 << 1; // catalog 1002 -> bit 1
        pkt.ct_state_known = true;
        pkt.ct_state = 2;
        pkt.flow_direction_known = true;
        pkt.flow_direction = 1;
        pkt.position = skimg::v2::POS_ALL;
        let hit = img.eval(&pkt);
        assert!(hit.matched && hit.action.access == skimg::v2::ACCESS_REJECT);
        pkt.dst_addr[..4].copy_from_slice(&[203, 0, 113, 9]);
        assert!(!img.eval(&pkt).matched);

        // (d) Malformed structured_pred & unknown src_ip_lists MUST fail with RULE_CONFIG_INVALID
        let mut bad_doc = doc.clone();
        bad_doc.rules[0].structured_pred = Some(serde_json::json!({"unknown_field": 123}));
        let RulesDocumentReply::Vpp(bad_r) = fresh_auth.import_document(
            &serde_json::to_string(&bad_doc).unwrap(),
            fresh_auth.saved_revision(),
            None,
        ) else {
            panic!("expected Vpp");
        };
        assert_eq!(bad_r.result, RULE_CONFIG_INVALID);

        let mut oob_doc = doc.clone();
        oob_doc.rules[0].src_ip_selector = Some(IpSelectorV2 {
            list_names: vec!["does-not-exist".into()],
            cidrs: vec![],
        });
        let RulesDocumentReply::Vpp(oob_r) = fresh_auth.import_document(
            &serde_json::to_string(&oob_doc).unwrap(),
            fresh_auth.saved_revision(),
            None,
        ) else {
            panic!("expected Vpp");
        };
        assert_eq!(oob_r.result, RULE_CONFIG_INVALID);

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&fresh_root);
    }

    #[test]
    fn ct_state_bounds_nested_true_and_twenty_domain_lists_balanced_fold() {
        let root = temp_dir("r7-pred-bounds-fold");
        let skimg_dir = root.join("skimg2");
        fs::create_dir_all(&skimg_dir).unwrap();

        // 1) ct_state = 0 and ct_state = 4 rejected; 1..=3 accepted
        assert!(CanonicalPredExpr::decode_rpn(&[0x0d, 0]).is_err());
        assert!(CanonicalPredExpr::decode_rpn(&[0x0d, 4]).is_err());
        for st in 1..=3u8 {
            assert_eq!(
                CanonicalPredExpr::decode_rpn(&[0x0d, st]).unwrap(),
                CanonicalPredExpr::CtState { state: st }
            );
            assert!(CanonicalPredExpr::CtState { state: st }.validate(1).is_ok());
        }
        assert!(CanonicalPredExpr::CtState { state: 0 }.validate(1).is_err());
        assert!(CanonicalPredExpr::CtState { state: 4 }.validate(1).is_err());

        // 2) Nested True MUST fail encode_rpn (never produce malformed RPN)
        let nested_true = CanonicalPredExpr::And {
            items: vec![
                CanonicalPredExpr::True,
                CanonicalPredExpr::Family { family: 4 },
            ],
        };
        let mut rpn_buf = Vec::new();
        assert!(nested_true.encode_rpn(&mut rpn_buf).is_err());

        // 3) Single rule referencing 20 domain_lists (> 16 SKIMG002 n-ary branch cap)
        //    MUST fold via balanced 16-way tree and evaluate accurately!
        let mut cfg = CanonicalPolicyConfig::initial();
        for i in 0..20usize {
            cfg.lists.push(CanonicalDomainList {
                name: format!("dl{i}"),
                source: "test".into(),
                syntax: DomainListSyntax::Native,
                entries: vec!["exact shared20.example".into()],
            });
        }
        let ver = cfg.allocate_new_version().unwrap();
        cfg.rules.push(CanonicalRule {
            id: "r-twenty".into(),
            version: ver,
            name: "twenty-lists".into(),
            source: "test".into(),
            spec: CanonicalRuleSpec {
                subject: Some(TargetPlatform::current().uid_subject(10088)),
                foreign_platform_inactive: false,
                enabled: true,
                observe: false,
                priority: 1,
                order: 0,
                reason_id: 1,
                action: CanonicalRuleAction::Drop,
                family: None,
                protocol: Some(17),
                direction: Some(3),
                network_context: None,
                ifindex: None,
                src_cidr: None,
                dst_cidr: None,
                src_ports: None,
                dst_ports: None,
                extra_src_ports: vec![],
                extra_dst_ports: vec![],
                app_protocols: vec![],
                domain_lists: (0..20u32).collect(),
                inline_domains: vec![],
                src_ip_lists: vec![],
                dst_ip_lists: vec![],
                inline_src_ips: vec![],
                inline_dst_ips: vec![],
                sni_absent: false,
                ct_state: None,
                flow_direction: None,
                expr: None,
            },
            scope_id: None,
        });
        let out = skimg_dir.join("fold20.skimg");
        compile_canonical_to_skimg2(&cfg, &skimg_dir, &out)
            .expect("20 domain_lists must compile cleanly via balanced 16-way fold");
        let bytes = fs::read(&out).unwrap();
        let img = skimg::v2::verify_skimg2(&bytes).unwrap();
        let mut pkt = skimg::v2::EvalPacket::default();
        pkt.subjects = vec![skimg::v2::SubjectKey {
            kind: skimg::v2::SUBJECT_APP,
            id: uid_subject_id(10088),
        }];
        pkt.protocol = 17;
        pkt.direction = 3;
        pkt.domain = Some("shared20.example");
        pkt.position = skimg::v2::POS_ALL;
        assert!(img.eval(&pkt).matched);
        pkt.domain = Some("other.example");
        assert!(!img.eval(&pkt).matched);

        // (d) R8: 10-list AND 20-list rules exported via `to_rule_document()` -> edited (priority/dport)
        //     -> `apply_rule_document_v2()` AND imported into a brand-new empty PolicyAuthority MUST
        //     compile to SKIMG002 cleanly!
        for list_count in [10u32, 20u32] {
            let mut mcfg = CanonicalPolicyConfig::initial();
            for i in 0..list_count {
                mcfg.lists.push(CanonicalDomainList {
                    name: format!("r8-dl-{i}"),
                    source: "test".into(),
                    syntax: DomainListSyntax::Native,
                    entries: vec!["exact shared-r8.example".into()],
                });
            }
            let v = mcfg.allocate_new_version().unwrap();
            mcfg.rules.push(CanonicalRule {
                id: format!("r-and-{list_count}"),
                version: v,
                name: format!("and-{list_count}"),
                source: "test".into(),
                spec: CanonicalRuleSpec {
                    subject: Some(TargetPlatform::current().uid_subject(10091)),
                    foreign_platform_inactive: false,
                    enabled: true,
                    observe: false,
                    priority: 5,
                    order: 0,
                    reason_id: 1,
                    action: CanonicalRuleAction::Drop,
                    family: None,
                    protocol: Some(17),
                    direction: Some(3),
                    network_context: None,
                    ifindex: None,
                    src_cidr: None,
                    dst_cidr: None,
                    src_ports: None,
                    dst_ports: Some(CanonicalPortRange { first: 53, last: 53 }),
                    extra_src_ports: vec![],
                    extra_dst_ports: vec![],
                    app_protocols: vec![],
                    domain_lists: (0..list_count).collect(),
                    inline_domains: vec![],
                    src_ip_lists: vec![],
                    dst_ip_lists: vec![],
                    inline_src_ips: vec![],
                    inline_dst_ips: vec![],
                    sni_absent: false,
                    ct_state: None,
                    flow_direction: None,
                    expr: None,
                },
                scope_id: None,
            });
            let exported_doc = mcfg.to_rule_document();
            assert!(exported_doc.rules[0].structured_pred.is_none());

            // Edit base fields (priority 5 -> 9, dport 53 -> 5353) and apply to same config:
            let mut edited = exported_doc.clone();
            edited.rules[0].priority = 9;
            edited.rules[0].dst_ports = vec![PortRangeV2 {
                start: 5353,
                end: 5353,
            }];

            let r8_dir = temp_dir(&format!("r8-rpn-flatten-{list_count}"));
            let r8_policy = r8_dir.join("canonical-policy.json");
            let r8_skimg = r8_dir.join("skimg2");
            fs::create_dir_all(&r8_skimg).unwrap();
            fs::write(&r8_policy, serde_json::to_string(&mcfg).unwrap()).unwrap();
            let mut r8_auth = PolicyAuthority::open(r8_policy, r8_skimg).unwrap();
            let rev = r8_auth.saved_revision();
            let RulesDocumentReply::Vpp(rep_edit) =
                r8_auth.import_document(&serde_json::to_string(&edited).unwrap(), rev, None)
            else {
                panic!("expected Vpp");
            };
            assert_eq!(rep_edit.result, RULE_CONFIG_OK, "list_count={list_count} edit failed: {rep_edit:?}");

            // Fresh empty PolicyAuthority import:
            let mut fresh_doc = edited.clone();
            fresh_doc.rules[0].legacy_version = None;
            fresh_doc.rules[0].legacy_base_version = None;
            let fresh_dir = temp_dir(&format!("r8-rpn-fresh-{list_count}"));
            let mut fresh_auth = PolicyAuthority::open(
                fresh_dir.join("canonical-policy.json"),
                fresh_dir.join("skimg2"),
            )
            .unwrap();
            let RulesDocumentReply::Vpp(rep_fresh) =
                fresh_auth.import_document(&serde_json::to_string(&fresh_doc).unwrap(), 1, None)
            else {
                panic!("expected Vpp");
            };
            assert_eq!(rep_fresh.result, RULE_CONFIG_OK, "list_count={list_count} fresh import failed: {rep_fresh:?}");
            let b = fs::read(fresh_auth.current_skimg_path().unwrap()).unwrap();
            let img = skimg::v2::verify_skimg2(&b).unwrap();
            let mut ep = skimg::v2::EvalPacket::default();
            ep.subjects = vec![skimg::v2::SubjectKey {
                kind: skimg::v2::SUBJECT_APP,
                id: uid_subject_id(10091),
            }];
            ep.protocol = 17;
            ep.direction = 3;
            ep.dst_port = 5353;
            ep.ports_available = true;
            ep.domain = Some("shared-r8.example");
            ep.position = skimg::v2::POS_ALL;
            assert!(img.eval(&ep).matched, "list_count={list_count} should match");
            ep.domain = Some("miss.example");
            assert!(!img.eval(&ep).matched, "list_count={list_count} should miss");
            let _ = fs::remove_dir_all(&r8_dir);
            let _ = fs::remove_dir_all(&fresh_dir);
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn standard_pack_compiles_to_skimg2_in_reject_and_shadow_modes_with_user_allow_override() {
        use sakamoto_control_ipc::{
            inspect_standard_mode_v2, merge_standard_mode_v2, remove_standard_mode_v2,
            StandardRuleAction,
        };

        let root = temp_dir("standard-pack-skimg2");
        let mut auth = PolicyAuthority::open(
            root.join("canonical-policy.json"),
            root.join("skimg2"),
        )
        .unwrap();

        // 1. Merge 18k+ standard pack in REJECT mode and verify SKIMG002 binary & evaluation.
        let merged =
            merge_standard_mode_v2(&RuleDocumentV2::empty(), StandardRuleAction::Reject).unwrap();
        assert!(merged.total_standard_domains >= 10_000);
        let json = serde_json::to_string(&merged.document).unwrap();
        let RulesDocumentReply::Vpp(rep) = auth.import_document(&json, 1, None) else {
            panic!("expected Vpp");
        };
        assert_eq!(rep.result, RULE_CONFIG_OK, "standard pack import failed: {rep:?}");
        let bytes = fs::read(auth.current_skimg_path().unwrap()).unwrap();
        assert!(
            bytes.len() < 4 * 1024 * 1024,
            "18k standard pack SKIMG002 unexpectedly huge: {} bytes",
            bytes.len()
        );
        let img = skimg::v2::verify_skimg2(&bytes).unwrap();

        let mut pkt = skimg::v2::EvalPacket::default();
        pkt.subjects = vec![skimg::v2::SubjectKey {
            kind: skimg::v2::SUBJECT_ANY,
            id: 0,
        }];
        pkt.protocol = 6;
        pkt.direction = 3;
        pkt.dst_port = 443;
        pkt.ports_available = true;
        pkt.position = skimg::v2::POS_ALL;

        pkt.domain = Some("stats.g.doubleclick.net");
        let res = img.eval(&pkt);
        assert!(res.matched && res.action.access == skimg::v2::ACCESS_REJECT);

        pkt.domain = Some("www.google.com");
        assert!(!img.eval(&pkt).matched);

        // 1b. User ALLOW rule (priority 10) overrides standard REJECT rule (priority 50)!
        let mut with_allow = rep.configuration.clone().expect("exported config");
        with_allow.domain_lists.push(sakamoto_control_ipc::DomainList {
            name: "user-allow".into(),
            source: "sakamoto-ui".into(),
            syntax: sakamoto_control_ipc::DomainListSyntax::Native,
            entries: vec!["exact stats.g.doubleclick.net".into()],
        });
        let mut allow_rule = PolicyRuleV2::new("放行 stats.g.doubleclick.net", "sakamoto-ui-quick");
        allow_rule.priority = 10;
        allow_rule.order = 99;
        allow_rule.direction = RuleDirectionV2::Outbound;
        allow_rule.action = RuleActionV2::Allow;
        allow_rule.domain_selector = Some(DomainSelectorV2 {
            list_names: vec!["user-allow".into()],
            domains: vec![],
            sni_absent: false,
        });
        with_allow.rules.push(allow_rule);
        let RulesDocumentReply::Vpp(rep_allow) = auth.import_document(
            &serde_json::to_string(&with_allow).unwrap(),
            rep.saved_revision,
            None,
        ) else {
            panic!("expected Vpp");
        };
        assert_eq!(rep_allow.result, RULE_CONFIG_OK, "user allow override import failed: {rep_allow:?}");
        let allow_bytes = fs::read(auth.current_skimg_path().unwrap()).unwrap();
        let allow_img = skimg::v2::verify_skimg2(&allow_bytes).unwrap();
        pkt.domain = Some("stats.g.doubleclick.net");
        let ares = allow_img.eval(&pkt);
        assert!(ares.matched && ares.action.access == skimg::v2::ACCESS_ALLOW);

        // 2. Switch to SHADOW mode and verify SKIMG002 produces shadow match without blocking.
        let exported = rep_allow.configuration.expect("exported config");
        assert!(inspect_standard_mode_v2(&exported).enabled);
        let shadow = merge_standard_mode_v2(&exported, StandardRuleAction::Shadow).unwrap();
        let RulesDocumentReply::Vpp(rep_shadow) = auth.import_document(
            &serde_json::to_string(&shadow.document).unwrap(),
            rep_allow.saved_revision,
            None,
        ) else {
            panic!("expected Vpp");
        };
        assert_eq!(rep_shadow.result, RULE_CONFIG_OK, "shadow switch failed: {rep_shadow:?}");
        let shadow_bytes = fs::read(auth.current_skimg_path().unwrap()).unwrap();
        let shadow_img = skimg::v2::verify_skimg2(&shadow_bytes).unwrap();
        pkt.domain = Some("ad.doubleclick.net");
        let sres = shadow_img.eval(&pkt);
        assert!(!sres.matched, "shadow rule must not enforce block");
        assert!(sres.shadow_count > 0 && sres.shadow_rule_id != 0, "shadow rule must record shadow hit");

        // 3. Disable standard mode cleanly.
        let disabled = remove_standard_mode_v2(&rep_shadow.configuration.unwrap()).unwrap();
        let RulesDocumentReply::Vpp(rep_off) = auth.import_document(
            &serde_json::to_string(&disabled).unwrap(),
            rep_shadow.saved_revision,
            None,
        ) else {
            panic!("expected Vpp");
        };
        assert_eq!(rep_off.result, RULE_CONFIG_OK);
        assert!(!inspect_standard_mode_v2(&rep_off.configuration.unwrap()).enabled);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn phase_b_schema_v3_auto_migration_v1_import_foreign_subjects_46bit_forward_and_dns_assoc() {
        let root = temp_dir("phase-b-end-to-end");
        let policy_path = root.join("canonical-policy.json");
        let skimg_dir = root.join("skimg2");
        fs::create_dir_all(&skimg_dir).unwrap();

        // 1. Seed legacy schema = 3 canonical-policy.json on disk and verify startup auto-migration to schema = 4
        let v3_json = serde_json::json!({
            "schema": 3,
            "saved_revision": 4,
            "version_high_watermark": 5,
            "retained_versions": { "1": 65537, "2": 131073 },
            "rules": [{
                "version": 65537,
                "name": "legacy-uid-tls",
                "source": "legacy",
                "spec": {
                    "uid": 1000,
                    "priority": 5,
                    "order": 0,
                    "reason_id": 11,
                    "action": "drop",
                    "protocol": 6,
                    "direction": 3,
                    "app_protocols": [1003],
                    "domain_lists": [],
                    "src_ip_lists": [],
                    "dst_ip_lists": [],
                    "sni_absent": false
                },
                "scope_id": null
            }],
            "groups": [],
            "edges": [],
            "bindings": [],
            "network_gates": [{
                "version": 131073,
                "uid": 1000,
                "network_context": 1,
                "blocked": true,
                "name": "gate-1000-wifi",
                "source": "control-network-gate"
            }],
            "lists": [],
            "ip_lists": [],
            "scopes": [],
            "dns": { "kind": "off" }
        });
        fs::write(&policy_path, serde_json::to_string_pretty(&v3_json).unwrap()).unwrap();

        let mut auth = PolicyAuthority::open(policy_path.clone(), skimg_dir.clone()).unwrap();
        assert_eq!(auth.config().schema, CANONICAL_POLICY_SCHEMA);
        assert_eq!(auth.config().saved_revision, 4);
        assert_eq!(
            auth.config().rules[0].spec.subject.as_deref(),
            Some(TargetPlatform::current().uid_subject(1000).as_str())
        );
        assert_eq!(
            auth.config().network_gates[0].subject,
            TargetPlatform::current().uid_subject(1000)
        );
        // Verify upgraded schema = 4 persisted atomically on disk
        let upgraded_disk: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&policy_path).unwrap()).unwrap();
        assert_eq!(upgraded_disk["schema"], CANONICAL_POLICY_SCHEMA);

        // 2. Build a full sakamoto-config-v2 document exercising:
        //    - Foreign platform subjects (android.app:* & win.exe:*) preserved with foreign_platform_inactive=true & skipped in .skimg
        //    - All 43 SVI L7 protocols (sampling 1001..1020 and 2001..2023) + ech_only + quic_v2 + grpc (bits 43/44/45)
        //    - sni_absent + Inline ResourceScopeSpec (rate_bps/quota_bytes/max_conns)
        //    - FORWARD device.ip:<ip> & subnet:<cidr>
        //    - dns.assoc_enforcement_enabled = true & forward_protection_enabled = true
        let mut doc = RuleDocumentV2::empty();
        doc.forward_protection_enabled = true;
        let mut dns_addr = [0u8; 16];
        dns_addr[..4].copy_from_slice(&[1, 1, 1, 1]);
        doc.dns = Some(sakamoto_control_ipc::DnsSettingsV2 {
            spec: DnsConfigSpec::SimpleUdp {
                family: sakamoto_control_ipc::IpFamily::V4,
                address: dns_addr,
                port: 53,
            },
            assoc_enforcement_enabled: true,
        });

        // Foreign Android rule (when running on Linux) + Windows rule (foreign on both Linux & Android)
        let mut win_rule = PolicyRuleV2::new("win-svchost", "cross-platform");
        win_rule.subject = Some("win.exe:C:/Windows/System32/svchost.exe".into());
        win_rule.direction = RuleDirectionV2::Outbound;
        win_rule.action = RuleActionV2::Block;
        doc.rules.push(win_rule);

        let foreign_mobile_subj = match TargetPlatform::current() {
            TargetPlatform::Linux => "android.app:com.example.browser",
            TargetPlatform::Android => "linux.app:org.mozilla.firefox",
        };
        let mut foreign_rule = PolicyRuleV2::new("foreign-app", "cross-platform");
        foreign_rule.subject = Some(foreign_mobile_subj.into());
        foreign_rule.direction = RuleDirectionV2::Outbound;
        foreign_rule.action = RuleActionV2::Block;
        doc.rules.push(foreign_rule);

        // 46-bit L7 rule: wireguard (1012 -> bit 11) + websocket (2023 -> bit 42) + ech_only (bit 43) + quic_v2 (bit 44) + grpc (bit 45)
        // + sni_absent + inline resource scope
        let mut l7_rule = PolicyRuleV2::new("block-wg-ech-sni-absent", "v2");
        l7_rule.priority = 10;
        l7_rule.subject = Some(match TargetPlatform::current() {
            TargetPlatform::Linux => "linux.app:org.mozilla.firefox".into(),
            TargetPlatform::Android => "android.app:com.example.browser".into(),
        });
        l7_rule.direction = RuleDirectionV2::Outbound;
        l7_rule.transport = Some(TransportProtocolV2::Udp);
        l7_rule.l7_protocols = vec!["wireguard".into(), "websocket".into()];
        l7_rule.ech_only = true;
        l7_rule.quic_v2 = true;
        l7_rule.grpc = true;
        l7_rule.domain_selector = Some(DomainSelectorV2 {
            list_names: vec![],
            domains: vec![],
            sni_absent: true,
        });
        l7_rule.action = RuleActionV2::Reject;
        l7_rule.resource_scope = Some(ResourceScopeRefV2::Inline(
            sakamoto_control_ipc::ResourceScopeSpecV2 {
                scope_id: Some(77),
                mode: 0,
                rate_bps: 2_000_000,
                burst_bytes: 131_072,
                quota_bytes: 10_000_000,
                max_conns: 32,
                flags: 0,
            },
        ));
        doc.rules.push(l7_rule);

        // FORWARD device.ip rule
        let mut dev_rule = PolicyRuleV2::new("lan-tv-block", "v2");
        dev_rule.priority = 20;
        dev_rule.subject = Some("device.ip:192.168.1.50".into());
        dev_rule.direction = RuleDirectionV2::Forward;
        dev_rule.transport = Some(TransportProtocolV2::Tcp);
        dev_rule.dst_ports = vec![PortRangeV2 {
            start: 443,
            end: 443,
        }];
        dev_rule.action = RuleActionV2::Block;
        doc.rules.push(dev_rule);

        // FORWARD subnet rule
        let mut subnet_rule = PolicyRuleV2::new("lan-iot-subnet", "v2");
        subnet_rule.priority = 30;
        subnet_rule.subject = Some("subnet:10.42.0.0/24".into());
        subnet_rule.direction = RuleDirectionV2::Forward;
        subnet_rule.action = RuleActionV2::Reject;
        doc.rules.push(subnet_rule);

        let RulesDocumentReply::Vpp(imp) = auth.import_document(
            &serde_json::to_string(&doc).unwrap(),
            auth.saved_revision(),
            None,
        ) else {
            panic!("expected Vpp");
        };
        assert_eq!(imp.result, RULE_CONFIG_OK, "v2 import failed: {imp:?}");
        assert!(imp.dns_assoc_enforcement_enabled);
        assert!(imp.forward_protection_enabled);

        // Exported document MUST retain all 5 rules with foreign_platform_inactive accurately set
        let exported_doc = imp.configuration.expect("exported v2 doc");
        assert_eq!(exported_doc.rules.len(), 5);
        assert!(exported_doc.rules[0].foreign_platform_inactive);
        assert!(exported_doc.rules[1].foreign_platform_inactive);
        assert!(!exported_doc.rules[2].foreign_platform_inactive);
        assert!(!exported_doc.rules[3].foreign_platform_inactive);
        assert!(!exported_doc.rules[4].foreign_platform_inactive);
        assert!(exported_doc.forward_protection_enabled);
        assert!(exported_doc.dns.as_ref().unwrap().assoc_enforcement_enabled);

        // Verify SKDNS001 boot snapshot carries reserved2 bit 0 (assoc_enforcement_enabled = true)!
        let dns_boot = skimg_dir.join(DNS_BOOT_FILENAME);
        let raw_boot = fs::read(&dns_boot).unwrap();
        assert_eq!(&raw_boot[0..8], b"SKDNS001");
        let c_dns = auth.config().to_c_dns_config().unwrap();
        assert_eq!(
            c_dns.reserved2 & sakamoto_product_native_sys::DNS_CONFIG_FLAG_ASSOC_ENFORCEMENT,
            sakamoto_product_native_sys::DNS_CONFIG_FLAG_ASSOC_ENFORCEMENT
        );
        // Verify raw file contains exact reserved2 at offset 32 (SKDNS001 header) + 44 (reserved2 offset in DnsConfig)
        let reserved2_on_disk = u32::from_ne_bytes(raw_boot[32 + 44..32 + 48].try_into().unwrap());
        assert_eq!(
            reserved2_on_disk & sakamoto_product_native_sys::DNS_CONFIG_FLAG_ASSOC_ENFORCEMENT,
            sakamoto_product_native_sys::DNS_CONFIG_FLAG_ASSOC_ENFORCEMENT
        );

        // Verify compiled SKIMG002:
        // - Contains ONLY the 3 active rules (foreign win/mobile rules skipped!)
        let skimg_bytes = fs::read(auth.current_skimg_path().unwrap()).unwrap();
        let img = skimg::v2::verify_skimg2(&skimg_bytes).unwrap();
        assert_eq!(img.rule_count(), 3);

        // (a) Test 46-bit L7 + ECH + QUIC_V2 + gRPC + SniAbsent + Scope(77)
        let active_app_subj = match TargetPlatform::current() {
            TargetPlatform::Linux => "linux.app:org.mozilla.firefox",
            TargetPlatform::Android => "android.app:com.example.browser",
        };
        let mut p_app = skimg::v2::EvalPacket::default();
        p_app.subjects = vec![skimg::v2::SubjectKey {
            kind: skimg::v2::SUBJECT_APP,
            id: subject_id(active_app_subj),
        }];
        p_app.protocol = 17;
        p_app.direction = 3;
        p_app.sni_result = 2; // SNI absent
        p_app.protocol_set_known = true;
        // wireguard (1012 -> bit 11), websocket (2023 -> bit 42), ech (43), quic_v2 (44), grpc (45)
        p_app.protocol_set =
            (1u64 << 11) | (1u64 << 42) | (1u64 << 43) | (1u64 << 44) | (1u64 << 45);
        p_app.position = skimg::v2::POS_ALL;
        let res_app = img.eval(&p_app);
        assert!(res_app.matched);
        assert_eq!(res_app.action.access, skimg::v2::ACCESS_REJECT);
        assert_eq!(res_app.action.scope_id, 77);
        // Removing ECH bit must miss!
        p_app.protocol_set &= !(1u64 << 43);
        assert!(!img.eval(&p_app).matched);

        // (b) Test FORWARD device.ip:192.168.1.50
        let mut p_dev = skimg::v2::EvalPacket::default();
        p_dev.subjects = vec![skimg::v2::SubjectKey {
            kind: skimg::v2::SUBJECT_DEVICE,
            id: subject_id("device.ip:192.168.1.50"),
        }];
        p_dev.family = 4;
        p_dev.protocol = 6;
        p_dev.direction = 2; // FORWARD
        p_dev.dst_port = 443;
        p_dev.ports_available = true;
        p_dev.position = skimg::v2::POS_ALL;
        let res_dev = img.eval(&p_dev);
        assert!(res_dev.matched);
        assert_eq!(res_dev.action.access, skimg::v2::ACCESS_DROP);

        // (c) Test FORWARD subnet:10.42.0.0/24 (both origin LAN->WAN and reply WAN->LAN)
        let mut p_sub = skimg::v2::EvalPacket::default();
        p_sub.subjects = vec![skimg::v2::SubjectKey {
            kind: skimg::v2::SUBJECT_SUBNET,
            id: 0,
        }];
        p_sub.family = 4;
        p_sub.protocol = 6;
        p_sub.direction = 2; // FORWARD
        p_sub.src_addr[..4].copy_from_slice(&[10, 42, 0, 88]);
        p_sub.dst_addr[..4].copy_from_slice(&[93, 184, 216, 34]);
        p_sub.flow_direction_known = true;
        p_sub.flow_direction = 1; // ORIGIN
        p_sub.position = skimg::v2::POS_ALL;
        let res_sub_orig = img.eval(&p_sub);
        assert!(res_sub_orig.matched);
        assert_eq!(res_sub_orig.action.access, skimg::v2::ACCESS_REJECT);

        // Reply direction: src=WAN, dst=10.42.0.88
        p_sub.src_addr[..4].copy_from_slice(&[93, 184, 216, 34]);
        p_sub.dst_addr[..4].copy_from_slice(&[10, 42, 0, 88]);
        p_sub.flow_direction = 2; // REPLY
        let res_sub_reply = img.eval(&p_sub);
        assert!(res_sub_reply.matched);
        assert_eq!(res_sub_reply.action.access, skimg::v2::ACCESS_REJECT);

        // Non-reply WAN -> LAN (origin from WAN) must NOT match subnet rule
        p_sub.flow_direction = 1;
        assert!(!img.eval(&p_sub).matched);

        // (d) Verify ALL 43 active SVI protocol catalog IDs compile cleanly into 46-bit protocol_mask
        let mut all_proto_doc = RuleDocumentV2::empty();
        for entry in sakamoto_control_ipc::active_l7_protocol_entries() {
            let mut r = PolicyRuleV2::new(format!("proto-{}", entry.key), "catalog-test");
            r.l7_protocols = vec![entry.key.to_string()];
            r.action = RuleActionV2::Block;
            all_proto_doc.rules.push(r);
        }
        assert_eq!(all_proto_doc.rules.len(), 43);
        let RulesDocumentReply::Vpp(rep_all) = auth.import_document(
            &serde_json::to_string(&all_proto_doc).unwrap(),
            auth.saved_revision(),
            None,
        ) else {
            panic!("expected Vpp");
        };
        assert_eq!(rep_all.result, RULE_CONFIG_OK);
        let all_bytes = fs::read(auth.current_skimg_path().unwrap()).unwrap();
        let all_img = skimg::v2::verify_skimg2(&all_bytes).unwrap();
        assert_eq!(all_img.rule_count(), 43);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn phase_b_full_46bit_sni_absent_scope_forward_rust_to_c_skimg2_eval() {
        use sakamoto_control_ipc::{
            DomainSelectorV2, PolicyRuleV2, ResourceScopeRefV2, ResourceScopeSpecV2,
            RuleActionV2, RuleDirectionV2, RuleDocumentV2, TransportProtocolV2,
        };

        let root = temp_dir("phase-b-rust-to-c-skimg2");
        let mut auth = PolicyAuthority::open(root.join("canonical-policy.json"), root.join("skimg2"))
            .expect("open authority");
        let mut doc = RuleDocumentV2::empty();

        // 1. All 43 active SVI L7 protocols bound to linux.app:org.mozilla.firefox
        for (idx, entry) in sakamoto_control_ipc::active_l7_protocol_entries()
            .into_iter()
            .enumerate()
        {
            let mut r = PolicyRuleV2::new(format!("l7-{}", entry.key), "phase-b-e2e");
            r.priority = 100 + idx as u32;
            r.subject = Some("linux.app:org.mozilla.firefox".into());
            r.direction = RuleDirectionV2::Outbound;
            r.l7_protocols = vec![entry.key.to_string()];
            r.action = RuleActionV2::Block;
            doc.rules.push(r);
        }

        // 2. Handshake signal rules (bits 43, 44, 45)
        let mut r_ech = PolicyRuleV2::new("sig-ech", "phase-b-e2e");
        r_ech.priority = 200;
        r_ech.subject = Some("linux.app:org.mozilla.firefox".into());
        r_ech.direction = RuleDirectionV2::Outbound;
        r_ech.ech_only = true;
        r_ech.action = RuleActionV2::Block;
        doc.rules.push(r_ech);

        let mut r_qv2 = PolicyRuleV2::new("sig-quic-v2", "phase-b-e2e");
        r_qv2.priority = 201;
        r_qv2.subject = Some("linux.app:org.mozilla.firefox".into());
        r_qv2.direction = RuleDirectionV2::Outbound;
        r_qv2.quic_v2 = true;
        r_qv2.action = RuleActionV2::Block;
        doc.rules.push(r_qv2);

        let mut r_grpc = PolicyRuleV2::new("sig-grpc", "phase-b-e2e");
        r_grpc.priority = 202;
        r_grpc.subject = Some("linux.app:org.mozilla.firefox".into());
        r_grpc.direction = RuleDirectionV2::Outbound;
        r_grpc.grpc = true;
        r_grpc.action = RuleActionV2::Block;
        doc.rules.push(r_grpc);

        // 3. SniAbsent rule on linux.uid:1000
        let mut r_sni = PolicyRuleV2::new("sni-absent", "phase-b-e2e");
        r_sni.priority = 300;
        r_sni.subject = Some("linux.uid:1000".into());
        r_sni.direction = RuleDirectionV2::Outbound;
        r_sni.domain_selector = Some(DomainSelectorV2 {
            list_names: vec![],
            domains: vec![],
            sni_absent: true,
        });
        r_sni.action = RuleActionV2::Reject;
        doc.rules.push(r_sni);

        // 4. ResourceScope rule on linux.svc:systemd-resolved.service
        let mut r_scope = PolicyRuleV2::new("svc-scope", "phase-b-e2e");
        r_scope.priority = 400;
        r_scope.subject = Some("linux.svc:systemd-resolved.service".into());
        r_scope.direction = RuleDirectionV2::Outbound;
        r_scope.transport = Some(TransportProtocolV2::Udp);
        r_scope.action = RuleActionV2::Allow;
        r_scope.resource_scope = Some(ResourceScopeRefV2::Inline(ResourceScopeSpecV2 {
            scope_id: Some(7),
            mode: 0,
            rate_bps: 1_000_000,
            burst_bytes: 65_536,
            quota_bytes: 10_000_000,
            max_conns: 16,
            flags: 0,
        }));
        doc.rules.push(r_scope);

        // 5. FORWARD device.ip:192.168.1.50 & subnet:10.42.0.0/24
        let mut r_dev = PolicyRuleV2::new("fwd-device", "phase-b-e2e");
        r_dev.priority = 500;
        r_dev.subject = Some("device.ip:192.168.1.50".into());
        r_dev.direction = RuleDirectionV2::Forward;
        r_dev.action = RuleActionV2::Block;
        doc.rules.push(r_dev);

        let mut r_sub = PolicyRuleV2::new("fwd-subnet", "phase-b-e2e");
        r_sub.priority = 501;
        r_sub.subject = Some("subnet:10.42.0.0/24".into());
        r_sub.direction = RuleDirectionV2::Forward;
        r_sub.action = RuleActionV2::Reject;
        doc.rules.push(r_sub);

        // 6. Foreign-platform rules (retained in doc, skipped in compiled .skimg)
        let mut r_f1 = PolicyRuleV2::new("foreign-android", "phase-b-e2e");
        r_f1.priority = 600;
        r_f1.subject = Some("android.app:com.example.browser".into());
        r_f1.action = RuleActionV2::Block;
        doc.rules.push(r_f1);

        let mut r_f2 = PolicyRuleV2::new("foreign-win", "phase-b-e2e");
        r_f2.priority = 601;
        r_f2.subject = Some("win.exe:C:/Windows/System32/svchost.exe".into());
        r_f2.action = RuleActionV2::Block;
        doc.rules.push(r_f2);

        let RulesDocumentReply::Vpp(imp) = auth.import_document(
            &serde_json::to_string(&doc).unwrap(),
            auth.saved_revision(),
            None,
        ) else {
            panic!("expected Vpp");
        };
        assert_eq!(imp.result, RULE_CONFIG_OK, "import failed: {imp:?}");
        let exported = imp.configuration.as_ref().expect("exported v2 doc");
        assert_eq!(exported.rules.len(), 52);
        assert_eq!(
            exported
                .rules
                .iter()
                .filter(|r| r.foreign_platform_inactive)
                .count(),
            2
        );

        let skimg_path = auth.current_skimg_path().expect("compiled skimg");
        let bytes = fs::read(&skimg_path).unwrap();
        let verified = skimg::v2::verify_skimg2(&bytes).unwrap();
        assert_eq!(verified.rule_count(), 50); // 43 + 3 + 1 + 1 + 1 + 1 (2 foreign skipped)

        // Cross-language Rust -> C product_skimg2 evaluator verification
        let c_eval_bin = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../build-output/host-tests/sakamoto-product-subject-datapath-test");
        if c_eval_bin.is_file() {
            let status = std::process::Command::new(&c_eval_bin)
                .arg("--eval-phase-b")
                .arg(&skimg_path)
                .status()
                .expect("run C product_skimg2 evaluator");
            assert!(
                status.success(),
                "C product_skimg2 evaluation failed on Rust-compiled SKIMG002"
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn r1_schema3_migration_compile_failure_leaves_v3_file_untouched() {
        let root = std::env::temp_dir().join(format!(
            "sakamoto-r1-tx-open-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let policy_path = root.join("canonical-policy.json");
        let bad_v3 = serde_json::json!({
            "schema": 3,
            "saved_revision": 7,
            "next_rule_id": 2,
            "rules": [{
                "rule_id": 1,
                "version": 65537,
                "name": "bad-pred",
                "source": "user",
                "spec": {
                    "action": "drop",
                    "direction": 1,
                    "protocol": 6,
                    "uid": 1000,
                    "network": 0,
                    "priority": 10,
                    "order": 0,
                    "src_cidr": "*",
                    "dst_cidr": "*",
                    "src_port_first": 0,
                    "src_port_last": 65535,
                    "dst_port_first": 443,
                    "dst_port_last": 443,
                    "app_protocols": [99999]
                }
            }],
            "bindings": [],
            "domain_lists": [],
            "ip_lists": [],
            "scopes": [],
            "network_gates": []
        });
        let raw_v3 = serde_json::to_string_pretty(&bad_v3).unwrap();
        fs::write(&policy_path, &raw_v3).unwrap();

        let opened = PolicyAuthority::open(policy_path.clone(), root.join("skimg2"));
        assert!(opened.is_err(), "uncompilable schema=3 migration must fail");
        let after = fs::read_to_string(&policy_path).unwrap();
        assert_eq!(
            after, raw_v3,
            "compile-before-commit violated: legacy schema=3 file was modified on compile failure"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn r1_multi_l7_or_with_ech_and_domain_ip_or_and_dual_stack_and_structured_pred_clean() {
        use sakamoto_control_ipc::subject::subject_id;
        use skimg::v2::{ACCESS_DROP, EvalPacket, POS_POST, SUBJECT_ANY, SUBJECT_APP, SubjectKey};

        let root = std::env::temp_dir().join(format!(
            "sakamoto-r1-selectors-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut auth =
            PolicyAuthority::open(root.join("canonical-policy.json"), root.join("skimg2"))
                .unwrap();

        let mut doc = RuleDocumentV2::empty();
        doc.ip_lists.push(sakamoto_control_ipc::IpList {
            name: "dual-cdn".into(),
            source: "user".into(),
            entries: vec!["203.0.113.0/24".into(), "2001:db8::/32".into()],
        });
        doc.domain_lists.push(sakamoto_control_ipc::DomainList {
            name: "list-a".into(),
            source: "user".into(),
            syntax: sakamoto_control_ipc::DomainListSyntax::Native,
            entries: vec!["exact a.example.com".into()],
        });

        // 1. Multi-l7_protocols ["tls", "quic"] (intra-group OR) AND ech_only=true
        let mut r_l7 = PolicyRuleV2::new("tls-or-quic-ech", "user");
        r_l7.priority = 10;
        r_l7.subject = Some("linux.uid:1000".into());
        r_l7.l7_protocols = vec!["tls".into(), "quic".into()];
        r_l7.ech_only = true;
        r_l7.action = RuleActionV2::Block;
        doc.rules.push(r_l7);

        // 2. Dual-stack rule (family=None) with BOTH an IPv4 inline CIDR and dual-stack ip_list
        //    + domain_selector combining list_names + inline domains + sni_absent
        let mut r_dual = PolicyRuleV2::new("dual-or-sel", "user");
        r_dual.priority = 20;
        r_dual.subject = Some("linux.uid:1000".into());
        r_dual.family = None;
        r_dual.dst_ip_selector = Some(sakamoto_control_ipc::IpSelectorV2 {
            list_names: vec!["dual-cdn".into()],
            cidrs: vec!["198.51.100.1/32".into()],
        });
        r_dual.domain_selector = Some(sakamoto_control_ipc::DomainSelectorV2 {
            list_names: vec!["list-a".into()],
            domains: vec!["b.example.com".into()],
            sni_absent: true,
        });
        r_dual.action = RuleActionV2::Block;
        doc.rules.push(r_dual);

        // 3. NetworkGate with custom name + blocked=false (must not trip history.rs)
        doc.network_gates.push(sakamoto_control_ipc::NetworkGateV2 {
            subject: "linux.uid:1000".into(),
            network_context: sakamoto_control_ipc::NetworkContext::Wifi,
            blocked: false,
            name: "custom-wifi-allow-gate".into(),
            foreign_platform_inactive: false,
        });
        doc.network_gates.push(sakamoto_control_ipc::NetworkGateV2 {
            subject: "linux.uid:1001".into(),
            network_context: sakamoto_control_ipc::NetworkContext::Mobile,
            blocked: true,
            name: "custom-cell-block-gate".into(),
            foreign_platform_inactive: false,
        });

        let RulesDocumentReply::Vpp(imp) = auth.import_document(
            &serde_json::to_string(&doc).unwrap(),
            auth.saved_revision(),
            None,
        ) else {
            panic!("expected Vpp");
        };
        assert_eq!(imp.result, RULE_CONFIG_OK, "import failed: {imp:?}");
        let exported = imp.configuration.clone().unwrap();

        // NetworkGate custom names preserved and history::build_rule_source succeeds
        assert_eq!(exported.network_gates[0].name, "custom-wifi-allow-gate");
        assert_eq!(exported.network_gates[1].name, "custom-cell-block-gate");
        let val = serde_json::to_value(&exported).unwrap();
        let hist_src =
            crate::history::build_rule_source(auth.saved_revision(), 1, auth.config(), val);
        assert!(
            hist_src.is_ok(),
            "history::build_rule_source failed: {:?}",
            hist_src.err()
        );

        // Evaluate compiled SKIMG002 directly to verify OR/AND semantics & dual-stack preservation
        let bytes = fs::read(auth.current_skimg_path().unwrap()).unwrap();
        let img = skimg::v2::verify_skimg2(&bytes).unwrap();
        let uid1000_sid = subject_id("linux.uid:1000");
        let base_pkt = |family: u8, dst: [u8; 16], proto_set: u64, sni_res: u8, dom: Option<&'static str>| {
            EvalPacket {
                subjects: vec![
                    SubjectKey { kind: SUBJECT_ANY, id: 0 },
                    SubjectKey { kind: SUBJECT_APP, id: uid1000_sid },
                ],
                family,
                protocol: 6,
                direction: 3, // OUTPUT
                network_ctx: 0,
                network_ctx_known: false,
                ifindex: 0,
                ifindex_known: false,
                src_port: 50000,
                dst_port: 443,
                ports_available: true,
                src_addr: [0; 16],
                dst_addr: dst,
                ct_state: 0,
                ct_state_known: false,
                flow_direction: 1,
                flow_direction_known: true,
                protocol_set: proto_set,
                protocol_set_known: true,
                sni_result: sni_res,
                domain: dom,
                position: POS_POST,
            }
        };
        let bit_for = |key: &str| -> u64 {
            let id = sakamoto_control_ipc::l7_protocol_id_from_name(key)
                .expect("known L7 protocol key");
            1u64 << sakamoto_control_ipc::l7_protocol_catalog_bit(id).expect("known L7 bit")
        };
        let tls_bit = bit_for("tls");
        let quic_bit = bit_for("quic");
        let http_bit = bit_for("http");
        let ech_bit = 1u64 << 43;
        let other_v4 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 93, 184, 216, 34];

        // TLS + ECH -> MATCH DROP
        let r1 = img.eval(&base_pkt(4, other_v4, tls_bit | ech_bit, 1, Some("x.test")));
        assert!(r1.matched && r1.action.access == ACCESS_DROP);
        // QUIC + ECH -> MATCH DROP (proves ["tls", "quic"] is intra-group OR!)
        let r2 = img.eval(&base_pkt(4, other_v4, quic_bit | ech_bit, 1, Some("x.test")));
        assert!(r2.matched && r2.action.access == ACCESS_DROP);
        // TLS without ECH -> NO MATCH (proves ech_only is ANDed with l7_protocols!)
        let r3 = img.eval(&base_pkt(4, other_v4, tls_bit, 1, Some("x.test")));
        assert!(!r3.matched);
        // HTTP + ECH -> NO MATCH
        let r4 = img.eval(&base_pkt(4, other_v4, http_bit | ech_bit, 1, Some("x.test")));
        assert!(!r4.matched);

        // Dual-stack IPv6 from ip_list + inline domain b.example.com -> MATCH DROP!
        let v6_cdn: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let r5 = img.eval(&base_pkt(6, v6_cdn, 0, 1, Some("b.example.com")));
        assert!(r5.matched && r5.action.access == ACCESS_DROP, "IPv6 ip_list + inline domain OR must match");
        // Inline IPv4 CIDR + sni_absent -> MATCH DROP!
        let v4_inline = [198, 51, 100, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let r6 = img.eval(&base_pkt(4, v4_inline, 0, 2, None));
        assert!(r6.matched && r6.action.access == ACCESS_DROP, "inline IPv4 + sni_absent OR must match");

        // structured_pred must NOT mirror l7_protocols/domain_selector (no ghost resurrection!)
        assert!(exported.rules[0].structured_pred.is_none());
        assert!(exported.rules[1].structured_pred.is_none());
        assert_eq!(exported.rules[1].family, None);

        // Removing l7_protocols and ech_only on re-import must actually clear the protocol constraint
        let mut edited = exported.clone();
        edited.rules[0].l7_protocols.clear();
        edited.rules[0].ech_only = false;
        let RulesDocumentReply::Vpp(imp2) = auth.import_document(
            &serde_json::to_string(&edited).unwrap(),
            auth.saved_revision(),
            None,
        ) else {
            panic!("expected Vpp");
        };
        assert_eq!(imp2.result, RULE_CONFIG_OK, "re-import failed: {imp2:?}");
        let re_exported = imp2.configuration.unwrap();
        assert!(re_exported.rules[0].l7_protocols.is_empty());
        assert!(!re_exported.rules[0].ech_only);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn r1_forward_device_and_lower_priority_any_allow_both_compile_to_post() {
        use sakamoto_control_ipc::subject::subject_id;
        use skimg::v2::{
            ACCESS_ALLOW, ACCESS_DROP, EvalPacket, POS_POST, POS_PRE, SUBJECT_ANY, SUBJECT_DEVICE,
            SUBJECT_SUBNET, SubjectKey,
        };

        let root = std::env::temp_dir().join(format!(
            "sakamoto-r1-fwd-post-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut auth =
            PolicyAuthority::open(root.join("canonical-policy.json"), root.join("skimg2"))
                .unwrap();
        let mut doc = RuleDocumentV2::empty();

        // Higher-priority FORWARD device DROP
        let mut r_dev = PolicyRuleV2::new("lan-drop", "user");
        r_dev.priority = 10;
        r_dev.subject = Some("device.ip:192.168.1.50".into());
        r_dev.direction = RuleDirectionV2::Forward;
        r_dev.action = RuleActionV2::Block;
        doc.rules.push(r_dev);

        // Lower-priority FORWARD ANY ALLOW — must ALSO be pushed to POS_POST
        let mut r_any = PolicyRuleV2::new("fwd-allow-all", "user");
        r_any.priority = 100;
        r_any.subject = None;
        r_any.direction = RuleDirectionV2::Forward;
        r_any.action = RuleActionV2::Allow;
        doc.rules.push(r_any);

        let RulesDocumentReply::Vpp(imp) = auth.import_document(
            &serde_json::to_string(&doc).unwrap(),
            auth.saved_revision(),
            None,
        ) else {
            panic!("expected Vpp");
        };
        assert_eq!(imp.result, RULE_CONFIG_OK);
        let bytes = fs::read(auth.current_skimg_path().unwrap()).unwrap();
        let img = skimg::v2::verify_skimg2(&bytes).unwrap();
        assert_eq!(img.rule_count(), 2);

        let wan = [1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let lan_hit = [192, 168, 1, 50, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let lan_other = [192, 168, 1, 99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

        // PRE with WAN src (unknown flow_direction): must NOT finalize ALLOW!
        let pre_pkt = EvalPacket {
            subjects: vec![
                SubjectKey { kind: SUBJECT_ANY, id: 0 },
                SubjectKey { kind: SUBJECT_DEVICE, id: subject_id("device.ip:1.1.1.1") },
                SubjectKey { kind: SUBJECT_SUBNET, id: 0 },
            ],
            family: 4,
            protocol: 6,
            direction: 2, // FORWARD
            network_ctx: 0,
            network_ctx_known: false,
            ifindex: 0,
            ifindex_known: false,
            src_port: 443,
            dst_port: 50000,
            ports_available: true,
            src_addr: wan,
            dst_addr: lan_hit,
            ct_state: 0,
            ct_state_known: false,
            flow_direction: 0,
            flow_direction_known: false,
            protocol_set: 0,
            protocol_set_known: false,
            sni_result: 0,
            domain: None,
            position: POS_PRE,
        };
        let pre_res = img.eval(&pre_pkt);
        assert!(!pre_res.matched, "PRE must NOT bypass device.ip DROP via lower-priority ANY ALLOW");

        // POST with known reply direction -> client IP resolved to 192.168.1.50 -> DROP
        let mut post_hit = pre_pkt.clone();
        post_hit.position = POS_POST;
        post_hit.flow_direction = 2;
        post_hit.flow_direction_known = true;
        post_hit.subjects[1] = SubjectKey {
            kind: SUBJECT_DEVICE,
            id: subject_id("device.ip:192.168.1.50"),
        };
        let hit_res = img.eval(&post_hit);
        assert!(hit_res.matched && hit_res.action.access == ACCESS_DROP);

        // POST for other LAN client -> ALLOW
        let mut post_other = post_hit;
        post_other.dst_addr = lan_other;
        post_other.subjects[1] = SubjectKey {
            kind: SUBJECT_DEVICE,
            id: subject_id("device.ip:192.168.1.99"),
        };
        let other_res = img.eval(&post_other);
        assert!(other_res.matched && other_res.action.access == ACCESS_ALLOW);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn r1_subject_map_builder_prioritizes_policy_subjects_under_shared_uid_and_capacity_limits() {
        use sakamoto_control_ipc::AppCatalogItem;
        use sakamoto_control_ipc::subject::subject_id;
        use std::collections::HashSet;

        let mut items = Vec::new();
        for name in [
            "a.pkg", "b.pkg", "c.pkg", "d.pkg", "e.pkg", "f.pkg", "g.pkg", "z.critical",
        ] {
            let subj = format!("android.app:{name}");
            items.push(AppCatalogItem {
                uid: 10150,
                subject: subj.clone(),
                subject_id: subject_id(&subj),
                label: name.into(),
                package: Some(name.into()),
                kind: sakamoto_control_ipc::AppCatalogKind::App,
                user_id: Some(0),
                profile: None,
                available: true,
            });
        }
        let mut prioritized = HashSet::new();
        let z_id = subject_id("android.app:z.critical");
        prioritized.insert(z_id);
        let (entries, _subj_map, _uid_map, _digest) =
            crate::vapi::build_subject_map_entries(&items, &prioritized);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].uid, 10150);
        assert_eq!(entries[0].subject_count as usize, 6);
        assert_eq!(
            entries[0].subject_ids[0], z_id,
            "policy-referenced sharedUserId package must be prioritized into slot 0"
        );

        let mut many = Vec::with_capacity(4110);
        for uid in 1000..5105u32 {
            let subj = format!("linux.uid:{uid}");
            many.push(AppCatalogItem {
                uid,
                subject: subj.clone(),
                subject_id: subject_id(&subj),
                label: subj,
                package: None,
                kind: sakamoto_control_ipc::AppCatalogKind::System,
                user_id: None,
                profile: None,
                available: true,
            });
        }
        let hi_subj = "linux.app:org.example.critical".to_string();
        let hi_id = subject_id(&hi_subj);
        many.push(AppCatalogItem {
            uid: 90000,
            subject: hi_subj,
            subject_id: hi_id,
            label: "critical".into(),
            package: None,
            kind: sakamoto_control_ipc::AppCatalogKind::App,
            user_id: None,
            profile: None,
            available: true,
        });
        let mut prio2 = HashSet::new();
        prio2.insert(hi_id);
        let (capped, _, _, _) = crate::vapi::build_subject_map_entries(&many, &prio2);
        assert_eq!(capped.len(), crate::vapi::SUBJECT_MAP_MAX_ENTRIES);
        assert!(
            capped.iter().any(|e| e.uid == 90000 && e.subject_ids[0] == hi_id),
            "policy-referenced UID 90000 must be kept under 4096-entry capacity cap"
        );
    }

    #[test]
    fn inline_scope_auto_allocation_avoids_later_explicit_and_u32_max_overflow() {
        use sakamoto_control_ipc::rule_model::ResourceScopeSpecV2;

        let root = std::env::temp_dir().join(format!(
            "r2-inline-scope-prescan-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let mut auth = PolicyAuthority::open(
            root.join("canonical-policy.json"),
            root.join("skimg2"),
        )
        .unwrap();

        let mut doc = RuleDocumentV2::empty();
        let mut r0 = PolicyRuleV2::new("auto-first", "user");
        r0.subject = Some("linux.uid:1000".into());
        r0.action = RuleActionV2::Allow;
        r0.resource_scope = Some(ResourceScopeRefV2::Inline(ResourceScopeSpecV2 {
            scope_id: None,
            mode: 0,
            rate_bps: 100_000,
            burst_bytes: 32_768,
            quota_bytes: 0,
            max_conns: 4,
            flags: 0,
        }));
        doc.rules.push(r0);

        let mut r1 = PolicyRuleV2::new("explicit-1", "user");
        r1.subject = Some("linux.uid:1001".into());
        r1.action = RuleActionV2::Allow;
        r1.resource_scope = Some(ResourceScopeRefV2::Inline(ResourceScopeSpecV2 {
            scope_id: Some(1),
            mode: 0,
            rate_bps: 200_000,
            burst_bytes: 65_536,
            quota_bytes: 0,
            max_conns: 8,
            flags: 0,
        }));
        doc.rules.push(r1);

        let mut r2 = PolicyRuleV2::new("explicit-max", "user");
        r2.subject = Some("linux.uid:1002".into());
        r2.action = RuleActionV2::Allow;
        r2.resource_scope = Some(ResourceScopeRefV2::Inline(ResourceScopeSpecV2 {
            scope_id: Some(u32::MAX),
            mode: 0,
            rate_bps: 300_000,
            burst_bytes: 65_536,
            quota_bytes: 0,
            max_conns: 12,
            flags: 0,
        }));
        doc.rules.push(r2);

        let mut r3 = PolicyRuleV2::new("auto-after-max", "user");
        r3.subject = Some("linux.uid:1003".into());
        r3.action = RuleActionV2::Allow;
        r3.resource_scope = Some(ResourceScopeRefV2::Inline(ResourceScopeSpecV2 {
            scope_id: None,
            mode: 0,
            rate_bps: 400_000,
            burst_bytes: 65_536,
            quota_bytes: 0,
            max_conns: 16,
            flags: 0,
        }));
        doc.rules.push(r3);

        let RulesDocumentReply::Vpp(imp) = auth.import_document(
            &serde_json::to_string(&doc).unwrap(),
            auth.saved_revision(),
            None,
        ) else {
            panic!("expected Vpp reply");
        };
        assert_eq!(imp.result, RULE_CONFIG_OK, "import failed: {imp:?}");
        let exported = imp.configuration.as_ref().unwrap();
        assert_eq!(exported.scopes.len(), 4);
        let ids: std::collections::BTreeSet<u32> =
            exported.scopes.iter().map(|s| s.scope_id).collect();
        assert!(ids.contains(&1));
        assert!(ids.contains(&2));
        assert!(ids.contains(&3));
        assert!(ids.contains(&u32::MAX));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn r3_long_subject_network_gate_v1_observe_roundtrip_and_migration_failure_preservation() {
        let root = temp_dir("r3-polish");
        let policy_path = root.join("canonical-policy.json");
        let skimg_dir = root.join("skimg2");

        // 1) Long subjects (>43B common Android package and max 160B canonical subject)
        // must synthesize <=63B network-gate names and reopen cleanly without CorruptedConfig.
        let mut auth = PolicyAuthority::open(policy_path.clone(), skimg_dir.clone()).unwrap();
        let pkg_45 = "android.app:com.google.android.apps.messaging";
        let pkg_160 = format!("android.app:com.{}", "a".repeat(144));
        assert_eq!(pkg_160.len(), 160);

        for subj in [pkg_45, pkg_160.as_str()] {
            let reply = auth.set_network_gate_subject(
                auth.saved_revision(),
                subj,
                NetworkContext::Mobile,
                true,
                None,
            );
            assert_eq!(reply.result, RULE_CONFIG_OK, "gate failed for {subj}: {reply:?}");
        }
        assert!(auth
            .config()
            .network_gates
            .iter()
            .all(|g| g.name.len() <= 63));
        drop(auth);

        // Reopen must succeed cleanly via validate_stored().
        let mut reopened = PolicyAuthority::open(policy_path.clone(), skimg_dir.clone())
            .expect("reopen after long-subject network gates must succeed");
        assert_eq!(reopened.config().network_gates.len(), 2);

        // Explicit >63B gate.name in RuleDocumentV2 must be rejected cleanly.
        let mut bad_gate_doc = RuleDocumentV2::empty();
        bad_gate_doc.network_gates.push(
            sakamoto_control_ipc::rule_model::NetworkGateV2 {
                subject: "linux.uid:1000".into(),
                foreign_platform_inactive: false,
                network_context: NetworkContext::Wifi,
                blocked: true,
                name: "x".repeat(64),
            },
        );
        let bad_reply = reopened.import_document(
            &serde_json::to_string(&bad_gate_doc).unwrap(),
            reopened.saved_revision(),
            None,
        );
        match bad_reply {
            RulesDocumentReply::Prepare { error } => {
                assert!(
                    error.contains("network_gates[0] invalid name"),
                    "unexpected prepare error: {error}"
                );
            }
            other => panic!("expected Prepare error for >63B gate.name, got {other:?}"),
        }

        // 2) Single-UID observe V2 rule -> to_v1_compat() -> import_document compiles cleanly
        // (no RULE_CONFIG_MODE_CONFLICT), whereas a conflicting V1 (fields.uid=1000 + MODE_OBSERVE)
        // still fails with RULE_CONFIG_MODE_CONFLICT.
        let mut obs_doc = RuleDocumentV2::empty();
        let mut obs_rule = PolicyRuleV2::new("uid-shadow", "user");
        obs_rule.subject = Some("linux.uid:1000".into());
        obs_rule.action = RuleActionV2::Block;
        obs_rule.observe = true;
        obs_doc.rules.push(obs_rule);
        let compat_v1 = obs_doc.to_v1_compat();
        let RulesDocumentReply::Vpp(obs_imp) = reopened.import_document(
            &serde_json::to_string(&compat_v1).unwrap(),
            reopened.saved_revision(),
            None,
        ) else {
            panic!("expected Vpp reply");
        };
        assert_eq!(
            obs_imp.result, RULE_CONFIG_OK,
            "to_v1_compat single-UID observe rule must compile cleanly: {obs_imp:?}"
        );
        let exported_obs = obs_imp.configuration.as_ref().unwrap();
        assert_eq!(exported_obs.rules.len(), 1);
        assert!(exported_obs.rules[0].observe);
        assert_eq!(
            exported_obs.rules[0].subject.as_deref(),
            Some("linux.uid:1000")
        );
        assert!(exported_obs.bindings.is_empty());

        // Deliberate V1 conflict (fields.uid=1000 AND MODE_OBSERVE binding on 1000) must still fail.
        let conflict_v1 = serde_json::json!({
            "format": "sakamoto-config-v1",
            "rules": [{
                "name": "conflict",
                "source": "user",
                "definition": "0 0 1000 4294967295 4294967295 10 0 6 2 2 * * 0 65535 443 443"
            }],
            "groups": [],
            "edges": [],
            "bindings": [[1, 1000, sakamoto_control_ipc::RULE_CONFIG_KIND_RULE, 0, sakamoto_control_ipc::RULE_CONFIG_MODE_OBSERVE]],
            "lists": []
        })
        .to_string();
        let RulesDocumentReply::Vpp(conf_imp) = reopened.import_document(
            &conflict_v1,
            reopened.saved_revision(),
            None,
        ) else {
            panic!("expected Vpp reply");
        };
        assert_eq!(conf_imp.result, sakamoto_control_ipc::RULE_CONFIG_MODE_CONFLICT);
        drop(reopened);

        // 3) PolicyAuthority::open migrating a schema=3 policy with compile-time error
        // (group cycle) must preserve original schema=3 JSON AND existing valid .skimg.
        let root_mig = temp_dir("r3-mig-preserve");
        let mig_policy = root_mig.join("canonical-policy.json");
        let mig_skimg_dir = root_mig.join("skimg2");
        fs::create_dir_all(&mig_skimg_dir).unwrap();
        let existing_skimg = mig_skimg_dir.join("policy-rev-0000000000000007.skimg");
        fs::write(&existing_skimg, b"KEEP-EXISTING-SKIMG").unwrap();
        let legacy_cycle = serde_json::json!({
            "schema": 3,
            "saved_revision": 7,
            "version_high_watermark": 1,
            "retained_versions": {},
            "rules": [],
            "groups": [1],
            "edges": [[1, sakamoto_control_ipc::RULE_CONFIG_KIND_GROUP, 1]],
            "bindings": [],
            "network_gates": [],
            "lists": [],
            "ip_lists": [],
            "scopes": [],
            "dns": CanonicalDnsConfig::default()
        });
        let raw_legacy = serde_json::to_string_pretty(&legacy_cycle).unwrap();
        fs::write(&mig_policy, &raw_legacy).unwrap();

        let opened = PolicyAuthority::open(mig_policy.clone(), mig_skimg_dir.clone())
            .expect("compile failure during migration must not lock out control plane");
        assert_eq!(
            opened.last_compile_error(),
            sakamoto_control_ipc::RULE_CONFIG_CYCLE
        );
        assert_eq!(
            fs::read_to_string(&mig_policy).unwrap(),
            raw_legacy,
            "original schema=3 JSON must remain untouched when migration compile fails"
        );
        assert!(
            existing_skimg.exists(),
            "pre-existing .skimg must not be deleted when migration compile fails"
        );
        assert_eq!(fs::read(&existing_skimg).unwrap(), b"KEEP-EXISTING-SKIMG");

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&root_mig);
    }

    #[test]
    fn over_budget_fail_closed_defaults_true_and_network_gates_respect_capacity_and_dedup() {
        let root = std::env::temp_dir().join(format!(
            "skm35-fail-closed-and-gates-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let policy_path = root.join("canonical-policy.json");
        let skimg_dir = root.join("skimg2");

        // 1. Default policy starts with over_budget_fail_closed = true.
        let mut auth = PolicyAuthority::open(policy_path.clone(), skimg_dir.clone()).unwrap();
        assert!(auth.over_budget_fail_closed());

        // 2. Toggle offline via set_over_budget_fail_closed and verify persistence across reopen.
        let rev = auth.saved_revision();
        let reply = auth.set_over_budget_fail_closed(rev, false, None);
        assert_eq!(reply.result, RULE_CONFIG_OK);
        assert!(!auth.over_budget_fail_closed());
        let reopened = PolicyAuthority::open(policy_path.clone(), skimg_dir.clone()).unwrap();
        assert!(!reopened.over_budget_fail_closed());
        if let RulesDocumentReply::Vpp(vpp) = reopened.export_document(None) {
            assert!(!vpp.over_budget_fail_closed);
            assert!(!vpp.configuration.unwrap().over_budget_fail_closed);
        } else {
            panic!("expected Vpp export reply");
        }

        // 3. Legacy schema=4 JSON without over_budget_fail_closed defaults to true.
        let mut raw: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&policy_path).unwrap()).unwrap();
        raw.as_object_mut().unwrap().remove("over_budget_fail_closed");
        fs::write(&policy_path, serde_json::to_string_pretty(&raw).unwrap()).unwrap();
        let legacy_reopened = PolicyAuthority::open(policy_path.clone(), skimg_dir.clone()).unwrap();
        assert!(legacy_reopened.over_budget_fail_closed());

        // 4. network_gates O(1) dedup + NETWORK_GATES_MAX_ENTRIES cap.
        let mut cfg = CanonicalPolicyConfig::initial();
        let mut doc = RuleDocumentV2::empty();
        // Duplicate entries collapse to 1.
        for _ in 0..5 {
            doc.network_gates.push(sakamoto_control_ipc::NetworkGateV2 {
                subject: "linux.uid:1000".into(),
                network_context: NetworkContext::Wifi,
                blocked: true,
                name: "dup".into(),
                foreign_platform_inactive: false,
            });
        }
        cfg.apply_rule_document_v2(&doc, TargetPlatform::Linux)
            .unwrap();
        assert_eq!(cfg.network_gates.len(), 1);

        // Exceeding NETWORK_GATES_MAX_ENTRIES returns RULE_CONFIG_LIMIT.
        let mut over = RuleDocumentV2::empty();
        for uid in 0..=(crate::policy::model::NETWORK_GATES_MAX_ENTRIES as u32) {
            over.network_gates.push(sakamoto_control_ipc::NetworkGateV2 {
                subject: format!("linux.uid:{uid}"),
                network_context: NetworkContext::Wifi,
                blocked: true,
                name: format!("g-{uid}"),
                foreign_platform_inactive: false,
            });
        }
        assert_eq!(
            cfg.apply_rule_document_v2(&over, TargetPlatform::Linux)
                .unwrap_err()
                .0,
            sakamoto_control_ipc::RULE_CONFIG_LIMIT
        );

        // 5. RollbackReport surfaces live rollback failures without swallowing them
        //    and keeps save_error = RULE_CONFIG_OK when disk rollback succeeded.
        let mut live_only_rb = RollbackReport::default();
        live_only_rb
            .live_errors
            .push("live DNS rollback rejected by VPP (error_code=5)".into());
        assert!(!live_only_rb.has_disk_errors());
        let detail = live_only_rb.format_detail();
        assert!(detail.contains("live rollback failed:"), "{detail}");
        assert!(!detail.contains("disk rollback failed:"), "{detail}");

        // End-to-end rollback_failed_live_publish against a disconnected ProductCore:
        // disk rollback succeeds (has_disk_errors() == false) while live DNS + fail_closed
        // rollbacks fail and are both reported in live_errors / format_detail().
        let mut fake_core = ProductCore::disconnected_for_test(1);
        let prev_cfg = auth.config.clone();
        let prev_dns = prev_cfg.to_c_dns_config().unwrap();
        let rb = auth.rollback_failed_live_publish(
            prev_cfg,
            Some(&prev_dns),
            "nonexistent-staged.skimg",
            true,
            true,
            &mut fake_core,
        );
        assert!(
            !rb.has_disk_errors(),
            "disk rollback should succeed: {:?}",
            rb.disk_errors
        );
        assert_eq!(
            rb.live_errors.len(),
            2,
            "both live DNS and fail_closed rollback failures must be captured: {:?}",
            rb.live_errors
        );
        let full_detail = rb.format_detail();
        assert!(full_detail.contains("live rollback failed:"), "{full_detail}");
        assert!(full_detail.contains("live DNS rollback failed"), "{full_detail}");
        assert!(
            full_detail.contains("live fail_closed rollback failed"),
            "{full_detail}"
        );

        // When live DNS rollback succeeded (live_errors empty), effective_active_dns
        // returns the restored saved DNS state; when live rollback failed (live_errors
        // non-empty), it preserves the candidate active_dns_state honestly.
        let candidate_active = DnsEndpointState {
            enabled: true,
            address: Some("1.1.1.1".into()),
            port: 53,
        };
        let clean_rb = RollbackReport::default();
        assert_eq!(
            clean_rb.effective_active_dns(true, &auth.config.dns, candidate_active.clone()),
            auth.config.dns.to_endpoint_state(),
            "successful live DNS rollback must restore active_dns in error receipt"
        );
        assert_eq!(
            rb.effective_active_dns(true, &auth.config.dns, candidate_active.clone()),
            candidate_active,
            "failed live DNS rollback must keep candidate active_dns in error receipt"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
