// SPDX-License-Identifier: AGPL-3.0-only
//! Privileged Rust `PolicyAuthority`: canonical persistent policy storage,
//! offline/online `SKIMG002` compilation, atomic VPP publication, and old
//! `.skimg` garbage collection (`ADR-0011`).

pub mod compile;
pub mod model;

pub use compile::{compile_canonical_to_skimg2, CompileFailure, CompileSummary};
pub use model::{
    CanonicalCidr, CanonicalDnsConfig, CanonicalDomainList, CanonicalIpList, CanonicalNetworkGate,
    CanonicalPolicyConfig, CanonicalPortRange, CanonicalPredExpr, CanonicalResourceScope,
    CanonicalRule, CanonicalRuleAction, CanonicalRuleSpec, CANONICAL_POLICY_SCHEMA,
};

use crate::ProductCore;
use sakamoto_control_ipc::{
    DnsConfigSpec, DnsEndpointState, NetworkContext, RuleDocument, RulesDocumentReply,
    RulesMutationReply, RulesVppDocumentReply, MAX_RULE_IMPORT_BYTES, RULE_CONFIG_COMPILE,
    RULE_CONFIG_CONFLICT, RULE_CONFIG_EXHAUSTED, RULE_CONFIG_INVALID, RULE_CONFIG_IO,
    RULE_CONFIG_OK, RULE_CONFIG_PUBLISH,
};
use skimg::v2::DEFAULT_MAX_BYTES;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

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
) -> Result<(), String> {
    let c_dns = dns.to_c_dns_config().map_err(str::to_string)?;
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
                let parsed: CanonicalPolicyConfig = serde_json::from_str(&text).map_err(|e| {
                    PolicyAuthorityError::CorruptedConfig(format!(
                        "parse {}: {e}",
                        policy_path.display()
                    ))
                })?;
                parsed
                    .validate_stored()
                    .map_err(PolicyAuthorityError::CorruptedConfig)?;
                parsed
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let initial = CanonicalPolicyConfig::initial();
                atomic_write_json(&policy_path, &initial).map_err(PolicyAuthorityError::Io)?;
                initial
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
        let reused_summary = match read_regular_file_nofollow(&full_path, DEFAULT_MAX_BYTES) {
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
        };

        let (current_skimg_filename, summary, last_compile_error) = match reused_summary {
            Some(s) => (filename, s, RULE_CONFIG_OK),
            None => {
                let _ = fs::remove_file(&full_path);
                match compile_canonical_to_skimg2(&config, &skimg2_dir, &full_path) {
                    Ok(s) => (filename, s, RULE_CONFIG_OK),
                    Err(failure) => {
                        // Never lock out the control plane on restart: expose the
                        // persisted config for inspection/repair (`rules.import`/`rules.clear`)
                        // while blocking live activation until recompiled cleanly.
                        (String::new(), CompileSummary::default(), failure.code)
                    }
                }
            }
        };
        write_dns_boot_snapshot(&skimg2_dir, config.saved_revision, &config.dns)
            .map_err(PolicyAuthorityError::Io)?;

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
        authority.gc_old_images();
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
                let parsed: CanonicalPolicyConfig = serde_json::from_str(&text).map_err(|e| {
                    PolicyAuthorityError::CorruptedConfig(format!(
                        "parse {}: {e}",
                        policy_path.display()
                    ))
                })?;
                parsed
                    .validate_stored()
                    .map_err(PolicyAuthorityError::CorruptedConfig)?;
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
    ) -> (u64, u64, u32, Option<DnsEndpointState>, Option<u64>) {
        let Some(core) = core else {
            return (0, 0, 0, None, None);
        };
        let (generation, active_rev, active_rules) = match core.query() {
            Ok(st) => (
                st.generation,
                st.policy_active_revision,
                st.policy_l4_rule_count,
            ),
            Err(_) => (core.generation(), 0, 0),
        };
        let (active_dns, live_dns_digest) = match core.query_dns_config() {
            Ok(st) => (
                Some(CanonicalDnsConfig::endpoint_state_from_c(&st.dns)),
                Some(Self::dns_config_digest(&st.dns)),
            ),
            Err(_) => (None, None),
        };
        (generation, active_rev, active_rules, active_dns, live_dns_digest)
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
            .dns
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

        Ok(PolicySyncResult {
            active_revision: active_rev,
            dns_synced: true,
            rule_count,
        })
    }

    /// Export canonical saved configuration (works both offline when VPP is
    /// stopped and online when VPP is running).
    pub fn export_document(&self, core: Option<&mut ProductCore>) -> RulesDocumentReply {
        let (generation, active_revision, _active_count, active_dns, live_dns_digest) =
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
        configuration: Option<RuleDocument>,
    ) -> RulesDocumentReply {
        let saved_digest = self
            .config
            .dns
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
            configuration,
            export_error: None,
        })
    }

    /// Import a complete `sakamoto-config-v1` JSON document.
    ///
    /// Order of operations (ADR-0011):
    /// 1. Parse & syntax-validate JSON (failure -> `RulesDocumentReply::Prepare`).
    /// 2. Check CAS `expected_saved_revision` (mismatch -> `RULE_CONFIG_CONFLICT`).
    /// 3. Build candidate in memory and compile immutable `0o444` `SKIMG002` (`<= 20 MiB`)
    ///    BEFORE committing canonical JSON so invalid graphs/references never
    ///    pollute disk state or overwrite the previous valid `.skimg`.
    /// 4. Atomically persist `current.dns` + `canonical-policy.json` and commit in memory.
    /// 5. If `core` is `Some`, hot-publish `.skimg` to live VPP generation;
    ///    if `core` is `None` (stopped/paused), return `active_revision = 0`.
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
        let doc = match RuleDocument::parse_json(text) {
            Ok(doc) => doc,
            Err(err) => {
                return RulesDocumentReply::Prepare { error: err.message };
            }
        };

        let (live_gen, live_active_rev, _live_active_count, live_active_dns, live_dns_digest) =
            Self::query_live_state(core.as_deref_mut());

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

        let mut candidate = self.config.clone();
        if let Err((code, err_idx)) = candidate.apply_rule_document(&doc) {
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
        if candidate.dns.to_c_dns_config().is_err() {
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

        if write_dns_boot_snapshot(&self.skimg2_dir, candidate.saved_revision, &candidate.dns)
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
        self.config = candidate;
        self.commit_compiled_image(filename, summary);

        let (generation, active_revision, result, active_versions) =
            if let Some(core) = core {
                match core.skimg2_publish(&self.current_skimg_filename, DEFAULT_MAX_BYTES) {
                    Ok(pub_res) => (
                        pub_res.generation,
                        pub_res.active_revision,
                        RULE_CONFIG_OK,
                        self.config
                            .active_versions()
                            .into_iter()
                            .map(|v| v.to_string())
                            .collect(),
                    ),
                    Err(err) => {
                        return RulesDocumentReply::Transport {
                            code: i64::from(err.code().raw()),
                            error: format!("{err:?}"),
                        };
                    }
                }
            } else {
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
        let (live_gen, live_active_rev, live_active_count, live_active_dns, _) =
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
        self.persist_compile_and_publish_mutation(candidate, core, live_gen, live_active_rev, live_active_count, live_active_dns, false)
    }

    /// Toggle a first-class per-UID network gate `(uid, network_context, blocked)`.
    pub fn set_network_gate(
        &mut self,
        expected_saved_revision: u64,
        uid: u32,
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
        let (live_gen, live_active_rev, live_active_count, live_active_dns, _) =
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
        if let Err(code) = candidate.set_network_gate(uid, network_context, blocked) {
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
        self.persist_compile_and_publish_mutation(candidate, core, live_gen, live_active_rev, live_active_count, live_active_dns, false)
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
        Ok(self.set_dns_canonical(expected_saved_revision, dns, core))
    }

    /// Update full DNS routing program (`Off | SimpleUdp | Program { DoT/DoH/routes/exceptions }`).
    pub fn set_dns_spec(
        &mut self,
        expected_saved_revision: u64,
        spec: DnsConfigSpec,
        core: Option<&mut ProductCore>,
    ) -> Result<RulesMutationReply, String> {
        let dns = CanonicalDnsConfig::from_spec(spec);
        dns.to_c_dns_config().map_err(str::to_string)?;
        Ok(self.set_dns_canonical(expected_saved_revision, dns, core))
    }

    pub fn set_dns_canonical(
        &mut self,
        expected_saved_revision: u64,
        dns: CanonicalDnsConfig,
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
        let (live_gen, live_active_rev, live_active_count, live_active_dns, _) =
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
        if dns.to_c_dns_config().is_err() {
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
        self.persist_compile_and_publish_mutation(candidate, core, live_gen, live_active_rev, live_active_count, live_active_dns, true)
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
        if candidate.dns.to_c_dns_config().is_err() {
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

        if write_dns_boot_snapshot(&self.skimg2_dir, candidate.saved_revision, &candidate.dns)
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
        self.config = candidate;
        self.commit_compiled_image(filename, summary);

        let Some(core) = core else {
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
        if publish_dns {
            let Ok(dns_c) = self.config.dns.to_c_dns_config() else {
                return self.mutation_error_reply(
                    live_gen,
                    live_active_rev,
                    live_active_count,
                    Some(active_dns_state),
                    RULE_CONFIG_INVALID,
                    RULE_CONFIG_OK,
                    RULE_CONFIG_COMPILE,
                );
            };
            match core.apply_dns_config(self.config.saved_revision, &dns_c) {
                Ok(dns_status) => {
                    if dns_status.error_code != RULE_CONFIG_OK {
                        return self.mutation_error_reply(
                            dns_status.generation,
                            live_active_rev,
                            live_active_count,
                            Some(CanonicalDnsConfig::endpoint_state_from_c(&dns_status.dns)),
                            dns_status.error_code,
                            RULE_CONFIG_OK,
                            RULE_CONFIG_OK,
                        );
                    }
                    active_dns_state = CanonicalDnsConfig::endpoint_state_from_c(&dns_status.dns);
                }
                Err(err) => {
                    return RulesMutationReply {
                        stage: Some(sakamoto_control_ipc::RuleReplyStage::Transport),
                        code: Some(i64::from(err.code().raw())),
                        error: Some(format!("{err:?}")),
                        generation: live_gen,
                        saved_revision: self.config.saved_revision,
                        active_revision: live_active_rev,
                        result: RULE_CONFIG_PUBLISH,
                        save_error: RULE_CONFIG_OK,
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

        match core.skimg2_publish(&self.current_skimg_filename, DEFAULT_MAX_BYTES) {
            Ok(pub_res) => RulesMutationReply {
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
            },
            Err(err) => RulesMutationReply {
                stage: Some(sakamoto_control_ipc::RuleReplyStage::Transport),
                code: Some(i64::from(err.code().raw())),
                error: Some(format!("{err:?}")),
                generation: live_gen,
                saved_revision: self.config.saved_revision,
                active_revision: live_active_rev,
                result: RULE_CONFIG_PUBLISH,
                save_error: RULE_CONFIG_OK,
                compile_error: RULE_CONFIG_OK,
                error_index: u32::MAX,
                compiler_status: 0,
                saved_rule_count: self.config.saved_rule_count() as u32,
                active_rule_count: live_active_count,
                dns: Some(self.config.dns.to_endpoint_state()),
                active_dns: Some(active_dns_state),
            },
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
        DomainList, DomainListSyntax, RuleEntry, CONFIG_FORMAT_V1, RULE_CONFIG_CYCLE,
        RULE_CONFIG_MODE_CONFLICT, RULE_CONFIG_REFERENCE,
    };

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
            version: ver,
            name: "quota-only".into(),
            source: "test".into(),
            spec: CanonicalRuleSpec::from_direct_fields(&fields, false).unwrap(),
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
            kind: skimg::v2::SUBJECT_UID,
            id: 10001,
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
            version: v_uid,
            name: "uid-http-allow".into(),
            source: "test".into(),
            spec: CanonicalRuleSpec {
                uid: 10042,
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
                app_protocols: vec![1002],
                domain_lists: vec![],
                src_ip_lists: vec![],
                dst_ip_lists: vec![],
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
            version: v_any,
            name: "any-l4-shadow".into(),
            source: "test".into(),
            spec: CanonicalRuleSpec {
                uid: sakamoto_control_ipc::UID_ANY,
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
                app_protocols: vec![],
                domain_lists: vec![],
                src_ip_lists: vec![],
                dst_ip_lists: vec![],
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
                kind: skimg::v2::SUBJECT_UID,
                id: 10042,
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
                kind: skimg::v2::SUBJECT_UID,
                id: 10099,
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
            version: v_reject,
            name: "reject-corp-ipset".into(),
            source: "test".into(),
            spec: CanonicalRuleSpec {
                uid: 10050,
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
                app_protocols: vec![],
                domain_lists: vec![],
                src_ip_lists: vec![],
                dst_ip_lists: vec![0],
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

        // 1) Verify on-disk canonical-policy.json uses schema=3 structured spec & ip_lists (zero legacy "definition" field!)
        let disk_json = serde_json::to_string_pretty(&cfg).unwrap();
        let disk_val: serde_json::Value = serde_json::from_str(&disk_json).unwrap();
        assert_eq!(disk_val["schema"], 3);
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
            kind: skimg::v2::SUBJECT_UID,
            id: 10050,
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

        // 3) Full rules.export -> JSON -> rules.import round-trip MUST preserve first-class
        //    network_gates, scope_id=7, Reject action, dst_ip_lists=[0], ip_lists, scopes!
        let RulesDocumentReply::Vpp(exported) = auth.export_document(None) else {
            panic!("expected Vpp export");
        };
        let doc = exported.configuration.unwrap();
        assert_eq!(doc.rules.len(), 2);
        assert_eq!(doc.rules[0].scope_id, Some(7));
        assert_eq!(doc.rules[0].reject_action, Some(true));
        assert!(!doc.rules[0].network_gate);
        assert!(doc.rules[1].network_gate);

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

        // 4) Legacy client round-trip (stripping optional scope_id/reject_action/network_gate JSON fields)
        //    MUST STILL preserve network_gates, scope_id, Reject, and dst_ip_lists!
        let mut legacy_val = serde_json::to_value(&doc).unwrap();
        for item in legacy_val["rules"].as_array_mut().unwrap() {
            let obj = item.as_object_mut().unwrap();
            obj.remove("scope_id");
            obj.remove("reject_action");
            obj.remove("network_gate");
        }
        let rev2 = auth.saved_revision();
        let RulesDocumentReply::Vpp(reimp2) =
            auth.import_document(&serde_json::to_string(&legacy_val).unwrap(), rev2, None)
        else {
            panic!("expected Vpp legacy reimport");
        };
        assert_eq!(reimp2.result, RULE_CONFIG_OK);
        assert_eq!(auth.config().rules.len(), 1);
        assert_eq!(auth.config().network_gates.len(), 1);
        assert_eq!(auth.config().network_gates[0].version, v_gate);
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
            uid: 10077,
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
            app_protocols: vec![1002],
            domain_lists: vec![0],
            src_ip_lists: vec![],
            dst_ip_lists: vec![0],
            sni_absent: false,
            ct_state: Some(2),
            flow_direction: Some(1),
            expr: Some(complex_expr.clone()),
        };
        assert!(orig_spec.needs_structured_pred_extension());
        cfg.rules.push(CanonicalRule {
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
        assert!(doc.ip_lists.is_some());
        assert_eq!(doc.rules[0].dst_ip_lists, vec![0]);
        assert!(doc.rules[0].structured_pred.is_some());
        assert_eq!(doc.rules[0].reject_action, Some(true));

        let rev = auth.saved_revision();
        let RulesDocumentReply::Vpp(r1) =
            auth.import_document(&serde_json::to_string(&doc).unwrap(), rev, None)
        else {
            panic!("expected Vpp");
        };
        assert_eq!(r1.result, RULE_CONFIG_OK);
        assert_eq!(auth.config().rules[0].spec, orig_spec);

        // (a2) Legacy client stripping ALL optional fields (structured_pred/src_ip_lists/dst_ip_lists/ip_lists/reject_action/scope_id)
        //      MUST NOT degrade to match-all Pred::True!
        let mut legacy_val = serde_json::to_value(&doc).unwrap();
        legacy_val.as_object_mut().unwrap().remove("ip_lists");
        let obj = legacy_val["rules"][0].as_object_mut().unwrap();
        obj.remove("structured_pred");
        obj.remove("src_ip_lists");
        obj.remove("dst_ip_lists");
        obj.remove("scope_id");
        obj.remove("reject_action");
        let rev = auth.saved_revision();
        let RulesDocumentReply::Vpp(r2) =
            auth.import_document(&serde_json::to_string(&legacy_val).unwrap(), rev, None)
        else {
            panic!("expected Vpp");
        };
        assert_eq!(r2.result, RULE_CONFIG_OK);
        assert_eq!(auth.config().rules[0].spec, orig_spec);
        assert_eq!(auth.config().rules[0].scope_id, Some(7));

        // (b) Editing priority (10 -> 25) and dst_port (443 -> 8443) — even when a legacy client
        //     strips `reject_action` — preserves structured_pred, dst_ip_lists & Reject!
        let mut edited_doc = doc.clone();
        let mut f = sakamoto_control_ipc::DirectRuleFields::parse(&edited_doc.rules[0].definition)
            .unwrap();
        f.base_version = f.version;
        f.version = 0;
        f.priority = 25;
        f.dport_first = 8443;
        f.dport_last = 8443;
        edited_doc.rules[0].definition = f.format();
        edited_doc.rules[0].reject_action = None; // simulate legacy client stripping optional field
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

        // Explicitly passing `reject_action: Some(false)` converts Reject -> Drop.
        let mut downgrade_doc = auth.config().to_rule_document();
        let mut fd = sakamoto_control_ipc::DirectRuleFields::parse(&downgrade_doc.rules[0].definition)
            .unwrap();
        fd.base_version = fd.version;
        fd.version = 0;
        downgrade_doc.rules[0].definition = fd.format();
        downgrade_doc.rules[0].reject_action = Some(false);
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
        assert!(doc.scopes.as_ref().is_some_and(|s| s.len() == 1 && s[0].scope_id == 7));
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
            kind: skimg::v2::SUBJECT_UID,
            id: 10077,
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

        // (d) Malformed structured_pred & out-of-bounds src_ip_lists MUST fail with RULE_CONFIG_INVALID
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
        oob_doc.rules[0].src_ip_lists = vec![9];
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
            version: ver,
            name: "twenty-lists".into(),
            source: "test".into(),
            spec: CanonicalRuleSpec {
                uid: 10088,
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
                app_protocols: vec![],
                domain_lists: (0..20u32).collect(),
                src_ip_lists: vec![],
                dst_ip_lists: vec![],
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
            kind: skimg::v2::SUBJECT_UID,
            id: 10088,
        }];
        pkt.protocol = 17;
        pkt.direction = 3;
        pkt.domain = Some("shared20.example");
        pkt.position = skimg::v2::POS_ALL;
        assert!(img.eval(&pkt).matched);
        pkt.domain = Some("other.example");
        assert!(!img.eval(&pkt).matched);

        // (d) R8: 10-list AND 20-list rules exported via `to_rule_document()` -> edited (priority/dport)
        //     -> `apply_rule_document()` AND imported into a brand-new empty PolicyAuthority MUST
        //     flatten left-deep RPN chains and compile to SKIMG002 cleanly!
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
                version: v,
                name: format!("and-{list_count}"),
                source: "test".into(),
                spec: CanonicalRuleSpec {
                    uid: 10091,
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
                    app_protocols: vec![],
                    domain_lists: (0..list_count).collect(),
                    src_ip_lists: vec![],
                    dst_ip_lists: vec![],
                    sni_absent: false,
                    ct_state: None,
                    flow_direction: None,
                    expr: None,
                },
                scope_id: None,
            });
            let exported_doc = mcfg.to_rule_document();
            // 10-list & 20-list fit in <= 64B RPN (10*2+9=29B, 20*2+19=59B), so decode_rpn flattening
            // handles them directly without even needing structured_pred!
            assert!(exported_doc.rules[0].structured_pred.is_none());

            // Edit base fields (priority 5 -> 9, dport 53 -> 5353) and apply to same config:
            let mut edited = exported_doc.clone();
            let mut df =
                sakamoto_control_ipc::DirectRuleFields::parse(&edited.rules[0].definition).unwrap();
            df.base_version = df.version;
            df.version = 0;
            df.priority = 9;
            df.dport_first = 5353;
            df.dport_last = 5353;
            edited.rules[0].definition = df.format();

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

            // Fresh empty PolicyAuthority import (as brand-new rule with base_version=0):
            let mut fresh_doc = edited.clone();
            let mut ff =
                sakamoto_control_ipc::DirectRuleFields::parse(&fresh_doc.rules[0].definition)
                    .unwrap();
            ff.base_version = 0;
            ff.version = 0;
            fresh_doc.rules[0].definition = ff.format();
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
                kind: skimg::v2::SUBJECT_UID,
                id: 10091,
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
            disable_standard_pack, inspect_standard_mode, merge_standard_pack, RuleDocument,
            StandardRuleAction,
        };

        let root = temp_dir("standard-pack-skimg2");
        let mut auth = PolicyAuthority::open(
            root.join("canonical-policy.json"),
            root.join("skimg2"),
        )
        .unwrap();

        // 1. Merge 18k+ standard pack in REJECT mode and verify SKIMG002 binary & evaluation.
        let merged = merge_standard_pack(&RuleDocument::empty(), StandardRuleAction::Reject).unwrap();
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
        let allow_list_idx = with_allow.lists.len();
        with_allow.lists.push(sakamoto_control_ipc::DomainList {
            name: "user-allow".into(),
            source: "sakamoto-ui".into(),
            syntax: sakamoto_control_ipc::DomainListSyntax::Native,
            entries: vec!["exact stats.g.doubleclick.net".into()],
        });
        let allow_expr = sakamoto_control_ipc::DirectRuleFields::encode_domain_list_expr(allow_list_idx).unwrap();
        with_allow.rules.push(sakamoto_control_ipc::RuleEntry::new(
            "放行 stats.g.doubleclick.net",
            "sakamoto-ui-quick",
            format!(
                "0 0 {} {} {} 10 99 {} {} {} * * 0 65535 0 65535 {allow_expr}",
                sakamoto_control_ipc::UID_ANY,
                sakamoto_control_ipc::NETWORK_ANY,
                sakamoto_control_ipc::IFINDEX_ANY,
                sakamoto_control_ipc::PROTOCOL_ANY,
                sakamoto_control_ipc::DIRECTION_OUTPUT,
                sakamoto_control_ipc::ACTION_ALLOW,
            ),
        ));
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
        assert!(inspect_standard_mode(&exported).enabled);
        let shadow = merge_standard_pack(&exported, StandardRuleAction::Shadow).unwrap();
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
        let disabled = disable_standard_pack(&rep_shadow.configuration.unwrap()).unwrap();
        let RulesDocumentReply::Vpp(rep_off) = auth.import_document(
            &serde_json::to_string(&disabled).unwrap(),
            rep_shadow.saved_revision,
            None,
        ) else {
            panic!("expected Vpp");
        };
        assert_eq!(rep_off.result, RULE_CONFIG_OK);
        assert!(!inspect_standard_mode(&rep_off.configuration.unwrap()).enabled);

        let _ = fs::remove_dir_all(&root);
    }
}
