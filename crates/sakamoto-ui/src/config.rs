//! Runtime configuration for the Sakamoto NSH UI.
//!
//! Host embedders (Linux GTK4 host, Android `MainActivity`, or headless tests)
//! configure the Unix domain socket path, platform capability mode, and
//! refresh policy before launching [`crate::App`].

use std::fmt;
use std::path::PathBuf;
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

/// Resolve the Linux control socket path from `SAKAMOTO_CONTROL_SOCKET`,
/// falling back to [`DEFAULT_LINUX_SOCKET_PATH`].
pub fn resolve_linux_socket_path() -> PathBuf {
    match std::env::var(CONTROL_SOCKET_ENV) {
        Ok(val) if !val.trim().is_empty() => PathBuf::from(val.trim()),
        _ => PathBuf::from(DEFAULT_LINUX_SOCKET_PATH),
    }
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
