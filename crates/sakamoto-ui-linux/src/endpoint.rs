#[cfg(feature = "tray-shell")]
pub mod desktop_shell;
pub mod tray_policy;

use std::path::{Path, PathBuf};

/// Default Linux daemon control socket path.
pub const DEFAULT_LINUX_SOCKET_PATH: &str = "/run/sakamoto/control.sock";

/// Environment variable overriding the control socket path.
pub const CONTROL_SOCKET_ENV: &str = "SAKAMOTO_CONTROL_SOCKET";

/// Construct the per-UID Unix socket endpoint published by a root Linux
/// `ControlServer` (`<base>.uid-<uid>`).
pub fn linux_uid_socket_path(base: &Path, uid: u32) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".uid-{uid}"));
    PathBuf::from(os)
}

fn current_euid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() }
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
        let resolved = resolve_linux_socket_path_with(Some(custom.to_str().unwrap()), &base, 1000);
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
