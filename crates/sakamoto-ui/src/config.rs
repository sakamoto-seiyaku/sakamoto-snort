//! Runtime configuration for the Sakamoto NSH UI.
//!
//! Host embedders (Linux GTK4 host, Android `MainActivity`, or headless tests)
//! configure the Unix domain socket path, platform capability mode, and
//! refresh policy before launching [`crate::App`].

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

/// Host-side platform action callback (used by Android `MainActivity` for
/// `VpnService.prepare()`, notification permission, and ensuring `:runtime` is up).
pub type HostActionCallback = Arc<dyn Fn(&str) -> Result<String, String> + Send + Sync>;

/// Default Linux daemon control socket path.
pub const DEFAULT_LINUX_SOCKET_PATH: &str = "/run/sakamoto/control.sock";

/// Environment variable overriding the control socket path.
pub const CONTROL_SOCKET_ENV: &str = "SAKAMOTO_CONTROL_SOCKET";

/// Default periodic status refresh interval (bounded to avoid IPC polling storms).
pub const DEFAULT_REFRESH_INTERVAL_MS: u64 = 5_000;

/// Platform surface mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlatformMode {
    Linux,
    Android,
}

impl PlatformMode {
    pub const fn native_default() -> Self {
        #[cfg(target_os = "android")]
        {
            Self::Android
        }
        #[cfg(not(target_os = "android"))]
        {
            Self::Linux
        }
    }

    pub const fn is_android(self) -> bool {
        matches!(self, Self::Android)
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Linux => "Linux 桌面 / 守护服务",
            Self::Android => "Android 独立后台服务 (:runtime)",
        }
    }
}

/// Configuration injected by the host or resolved from environment defaults.
#[derive(Clone)]
pub struct UiConfig {
    pub socket_path: PathBuf,
    pub platform: PlatformMode,
    /// Periodic status refresh interval in milliseconds. `None` disables timer
    /// polling (manual refresh still works; useful for deterministic tests).
    pub refresh_interval_ms: Option<u64>,
    /// IPC request timeout in milliseconds.
    pub ipc_timeout_ms: u64,
    /// Optional host platform action hook (e.g. `"prepare_vpn"`, `"ensure_runtime_service"`).
    pub host_action: Option<HostActionCallback>,
}

impl fmt::Debug for UiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UiConfig")
            .field("socket_path", &self.socket_path)
            .field("platform", &self.platform)
            .field("refresh_interval_ms", &self.refresh_interval_ms)
            .field("ipc_timeout_ms", &self.ipc_timeout_ms)
            .field("has_host_action", &self.host_action.is_some())
            .finish()
    }
}

/// Construct the per-UID Unix socket endpoint published by a root Linux
/// `ControlServer` (`<base>.uid-<uid>`).
pub fn linux_uid_socket_path(base: &Path, uid: u32) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".uid-{uid}"));
    PathBuf::from(os)
}

#[cfg(unix)]
fn current_euid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() }
}

#[cfg(not(unix))]
fn current_euid() -> u32 {
    0
}

fn resolve_linux_socket_path_with(
    env_override: Option<&str>,
    default_path: &Path,
    euid: u32,
) -> PathBuf {
    if let Some(raw) = env_override {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && Path::new(trimmed) != default_path {
            return PathBuf::from(trimmed);
        }
    }
    if euid != 0 {
        let per_uid = linux_uid_socket_path(default_path, euid);
        // Never follow a planted symlink at the per-UID socket path.
        // If the endpoint does not exist yet (UI started before the systemd
        // daemon), still target the per-UID endpoint so subsequent reconnect
        // attempts succeed automatically once the root daemon publishes it.
        match std::fs::symlink_metadata(&per_uid) {
            Ok(meta) if meta.file_type().is_symlink() => return default_path.to_path_buf(),
            Ok(_) | Err(_) => return per_uid,
        }
    }
    default_path.to_path_buf()
}

/// Resolve the Linux control socket path from `SAKAMOTO_CONTROL_SOCKET`,
/// falling back to [`DEFAULT_LINUX_SOCKET_PATH`].
///
/// When running as a non-root Linux desktop user (`geteuid() != 0`) without a
/// custom `SAKAMOTO_CONTROL_SOCKET` override (or when pointing at the default
/// `/run/sakamoto/control.sock`), target `<default>.uid-<euid>` (rejecting any
/// symlink at that path) so the UI connects seamlessly whether started before
/// or after the root `sakamoto-control` daemon.
pub fn resolve_linux_socket_path() -> PathBuf {
    let env_val = std::env::var(CONTROL_SOCKET_ENV).ok();
    resolve_linux_socket_path_with(
        env_val.as_deref(),
        Path::new(DEFAULT_LINUX_SOCKET_PATH),
        current_euid(),
    )
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            socket_path: resolve_linux_socket_path(),
            platform: PlatformMode::native_default(),
            refresh_interval_ms: Some(DEFAULT_REFRESH_INTERVAL_MS),
            ipc_timeout_ms: 8_000,
            host_action: None,
        }
    }
}

static CONFIG: RwLock<Option<UiConfig>> = RwLock::new(None);

/// Override the active UI configuration before mounting [`crate::App`].
pub fn configure(config: UiConfig) {
    if let Ok(mut guard) = CONFIG.write() {
        *guard = Some(config);
    }
}

/// Read the active UI configuration (falling back to environment/platform defaults).
pub fn current_config() -> UiConfig {
    if let Ok(guard) = CONFIG.read() {
        if let Some(cfg) = guard.as_ref() {
            return cfg.clone();
        }
    }
    UiConfig::default()
}

/// Invoke the optional host platform action callback if configured.
pub fn request_host_action(action: &str) -> Result<String, String> {
    if let Some(cb) = current_config().host_action {
        cb(action)
    } else {
        Ok(String::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "sakamoto-ui-config-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn non_root_prefers_existing_per_uid_socket() {
        let dir = unique_temp_dir("per-uid");
        let base = dir.join("control.sock");
        let per_uid = linux_uid_socket_path(&base, 1000);
        fs::write(&per_uid, b"").expect("create placeholder per-uid endpoint");

        let resolved = resolve_linux_socket_path_with(None, &base, 1000);
        assert_eq!(resolved, per_uid);

        // Explicit default path also resolves to per-uid endpoint for non-root.
        let resolved_explicit_default =
            resolve_linux_socket_path_with(Some(base.to_str().unwrap()), &base, 1000);
        assert_eq!(resolved_explicit_default, per_uid);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_root_targets_per_uid_socket_even_before_daemon_starts() {
        let dir = unique_temp_dir("missing-uid");
        let base = dir.join("control.sock");
        let expected = linux_uid_socket_path(&base, 1000);

        let resolved = resolve_linux_socket_path_with(None, &base, 1000);
        assert_eq!(resolved, expected);

        // Empty / whitespace env override behaves like unset.
        let resolved_blank = resolve_linux_socket_path_with(Some("   "), &base, 1000);
        assert_eq!(resolved_blank, expected);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn non_root_rejects_symlink_at_per_uid_socket_path() {
        use std::os::unix::fs::symlink;

        let dir = unique_temp_dir("symlink-uid");
        let base = dir.join("control.sock");
        let target = dir.join("other.sock");
        fs::write(&target, b"").expect("create symlink target");
        let per_uid = linux_uid_socket_path(&base, 1000);
        symlink(&target, &per_uid).expect("create symlink at per-uid path");

        let resolved = resolve_linux_socket_path_with(None, &base, 1000);
        assert_eq!(resolved, base);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn explicit_custom_env_override_takes_precedence() {
        let dir = unique_temp_dir("custom-env");
        let base = dir.join("control.sock");
        let per_uid = linux_uid_socket_path(&base, 1000);
        fs::write(&per_uid, b"").expect("create placeholder per-uid endpoint");

        let custom = dir.join("custom.sock");
        let resolved =
            resolve_linux_socket_path_with(Some(custom.to_str().unwrap()), &base, 1000);
        assert_eq!(resolved, custom);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn root_keeps_default_socket_even_if_uid_zero_endpoint_exists() {
        let dir = unique_temp_dir("root-default");
        let base = dir.join("control.sock");
        let per_uid_zero = linux_uid_socket_path(&base, 0);
        fs::write(&per_uid_zero, b"").expect("create placeholder uid-0 endpoint");

        let resolved = resolve_linux_socket_path_with(None, &base, 0);
        assert_eq!(resolved, base);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn linux_uid_socket_path_appends_suffix_cleanly() {
        let base = Path::new("/run/sakamoto/control.sock");
        assert_eq!(
            linux_uid_socket_path(base, 1001),
            PathBuf::from("/run/sakamoto/control.sock.uid-1001")
        );
    }
}
