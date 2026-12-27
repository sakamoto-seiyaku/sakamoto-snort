use sakamoto_control_ipc::transport::unix::ControlServer;
use sakamoto_product_core_lib::RequestDispatcher;
use sakamoto_control_ipc::{
    AppsCatalogParams, AppsCatalogReply, ControlError, ControlRequest, ControlRuntimeStatus,
    Platform, RuntimeProfile, RuntimeState,
};
use sakamoto_product_core_lib::control::{
    ct_fastpath::CtFastpathCoordinator, dispatch_management,
    dispatch_management_with_ct_fastpath, query_saved_observations, update_core_status,
    ControlBackend, ControlResult,
};
use sakamoto_product_core_lib::{PolicyAuthority, ProductCore};
use std::ffi::c_int;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::time::{Duration, Instant};

pub const USAGE: &str = "serve-control --socket PATH --observation-store SQLITE \
[--policy-config PATH] [--skimg2-dir PATH] \
[--vpp-socket PATH] [--generation N] [--start-command SHELL] [--stop-command SHELL] \
[--allowed-uid UID]... [--ready-file PATH]";

const WAKE: Duration = Duration::from_millis(50);
const START_LIMIT: Duration = Duration::from_secs(8);
const SIGINT: c_int = 2;
const SIGTERM: c_int = 15;
const SIGKILL: c_int = 9;
static TERMINATE: AtomicBool = AtomicBool::new(false);

unsafe extern "C" {
    fn signal(sig: c_int, handler: extern "C" fn(c_int)) -> usize;
    fn kill(pid: c_int, signal: c_int) -> c_int;
}

extern "C" fn request_shutdown(_: c_int) {
    TERMINATE.store(true, Ordering::Relaxed);
}

#[derive(Default)]
struct Options {
    socket: PathBuf,
    store: PathBuf,
    policy_config: Option<PathBuf>,
    skimg2_dir: Option<PathBuf>,
    vpp: Option<PathBuf>,
    generation: Option<u64>,
    start: Option<String>,
    stop: Option<String>,
    ready: Option<PathBuf>,
    uids: Vec<u32>,
}

impl Options {
    fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut options = Self::default();
        let mut args = args.into_iter();
        while let Some(flag) = args.next() {
            let value = args
                .next()
                .ok_or_else(|| format!("{flag} requires a value"))?;
            match flag.as_str() {
                "--socket" if options.socket.as_os_str().is_empty() => {
                    options.socket = value.into()
                }
                "--observation-store" if options.store.as_os_str().is_empty() => {
                    options.store = value.into()
                }
                "--policy-config" if options.policy_config.is_none() => {
                    options.policy_config = Some(value.into())
                }
                "--skimg2-dir" if options.skimg2_dir.is_none() => {
                    options.skimg2_dir = Some(value.into())
                }
                "--vpp-socket" if options.vpp.is_none() => options.vpp = Some(value.into()),
                "--generation" if options.generation.is_none() => {
                    let generation = value.parse::<u64>().map_err(|_| "invalid generation")?;
                    if generation == 0 {
                        return Err("generation must be nonzero".into());
                    }
                    options.generation = Some(generation);
                }
                "--start-command" if options.start.is_none() => options.start = Some(value),
                "--stop-command" if options.stop.is_none() => options.stop = Some(value),
                "--ready-file" if options.ready.is_none() => options.ready = Some(value.into()),
                "--allowed-uid" => options.uids.push(value.parse().map_err(|_| "invalid UID")?),
                _ => return Err(format!("unknown or repeated option {flag}")),
            }
        }
        if options.socket.as_os_str().is_empty() || options.store.as_os_str().is_empty() {
            return Err("--socket and --observation-store are required".into());
        }
        if options.vpp.is_none()
            && (options.start.is_some() || options.stop.is_some() || options.generation.is_some())
        {
            return Err("VPP hooks and generations require --vpp-socket".into());
        }
        if options.start.is_some() && options.stop.is_none() {
            return Err("--start-command requires --stop-command for rollback and shutdown".into());
        }
        Ok(options)
    }
}

struct LinuxBackend {
    vpp: Option<PathBuf>,
    store: PathBuf,
    policy: PolicyAuthority,
    core: Option<ProductCore>,
    state: ControlRuntimeStatus,
    next_generation: Option<u64>,
    start_command: Option<String>,
    stop_command: Option<String>,
    managed_start: bool,
    pending_hooks: PendingHooks,
    ct_fastpath: Option<CtFastpathCoordinator>,
    ct_fastpath_state_path: PathBuf,
    nfqueue_hooks_bin: PathBuf,
    sock_diag_exe_map_path: PathBuf,
    sock_diag_discovered_path: PathBuf,
    sock_diag_discovered_sig: Option<(u64, i64, i64, u64)>,
    forward_hook_state: String,
    #[cfg(test)]
    forward_hook_override: Option<Box<dyn FnMut(bool) -> Result<(), String>>>,
    app_catalog: crate::app_catalog::LinuxAppCatalog,
}

/// Apply live `FORWARD` hook state through `sakamoto-nfqueue-hooks set-forward on|off`
/// inside an isolated process group with a bounded deadline.
fn hooks_set_forward(
    hooks_bin: &Path,
    state_path: &Path,
    enabled: bool,
    pending: &mut PendingHooks,
) -> Result<(), String> {
    pending.reap();
    let mode = if enabled { "on" } else { "off" };
    let mut cmd = Command::new(hooks_bin);
    cmd.arg("set-forward")
        .arg(mode)
        .env("SAKAMOTO_CT_FASTPATH_STATE_FILE", state_path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .process_group(0);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", hooks_bin.display()))?;
    let stderr_handle = child.stderr.take().map(|pipe| {
        std::thread::spawn(move || {
            let mut limited = io::Read::take(pipe, 64 * 1024);
            let mut buf = String::new();
            let _ = io::Read::read_to_string(&mut limited, &mut buf);
            buf
        })
    });
    let deadline = Instant::now() + START_LIMIT;
    let status = loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|e| format!("wait set-forward {mode}: {e}"))?
        {
            break status;
        }
        let timed_out = Instant::now() >= deadline;
        if timed_out || (enabled && TERMINATE.load(Ordering::Relaxed)) {
            let reason = if timed_out {
                format!("set-forward {mode} timed out after 8s")
            } else {
                format!("control daemon began shutdown during set-forward {mode}")
            };
            let _ = unsafe { kill(-(child.id() as c_int), SIGKILL) };
            let reap_deadline = Instant::now() + Duration::from_millis(500);
            while Instant::now() < reap_deadline {
                if matches!(child.try_wait(), Ok(Some(_))) {
                    break;
                }
                std::thread::sleep(WAKE);
            }
            if !matches!(child.try_wait(), Ok(Some(_))) {
                pending.0.push(child);
            }
            drop(stderr_handle);
            return Err(reason);
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let stderr = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "set-forward {mode} exited {:?}: {}",
            status.code(),
            stderr.trim()
        ))
    }
}

/// Apply a kernel `ct-fastpath` epoch through `sakamoto-nfqueue-hooks set-epoch N`
/// inside an isolated process group with a bounded deadline so a stuck netfilter
/// lock cannot wedge the control server or leave an orphan grandchild writing a
/// stale epoch after a Fail-Closed revoke.
fn hooks_set_epoch(
    hooks_bin: &Path,
    state_path: &Path,
    epoch: u32,
    pending: &mut PendingHooks,
) -> Result<(), String> {
    pending.reap();
    let mut cmd = Command::new(hooks_bin);
    cmd.arg("set-epoch")
        .arg(epoch.to_string())
        .env("SAKAMOTO_CT_FASTPATH_STATE_FILE", state_path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .process_group(0);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", hooks_bin.display()))?;
    let stderr_handle = child.stderr.take().map(|pipe| {
        std::thread::spawn(move || {
            let mut limited = io::Read::take(pipe, 64 * 1024);
            let mut buf = String::new();
            let _ = io::Read::read_to_string(&mut limited, &mut buf);
            buf
        })
    });
    let deadline = Instant::now() + START_LIMIT;
    let status = loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|e| format!("wait set-epoch {epoch}: {e}"))?
        {
            break status;
        }
        // Never abort an epoch=0 Fail-Closed revoke on daemon shutdown; only
        // interrupt non-zero arming or a deadline overrun.
        let timed_out = Instant::now() >= deadline;
        if timed_out || (epoch > 0 && TERMINATE.load(Ordering::Relaxed)) {
            let reason = if timed_out {
                format!("set-epoch {epoch} timed out after 8s")
            } else {
                format!("control daemon began shutdown during set-epoch {epoch}")
            };
            // Kill the entire process group created for this invocation so no
            // grandchild (e.g., `iptables -w` or `nft`) can outlive the timeout
            // and later install a stale fastpath rule.
            let signal_error = if unsafe { kill(-(child.id() as c_int), SIGKILL) } == 0 {
                None
            } else {
                Some(io::Error::last_os_error())
            };
            let reap_deadline = Instant::now() + Duration::from_millis(500);
            let detail = loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        break match &signal_error {
                            Some(error) => format!(
                                "hook exited with {status} before its group could be signaled: {error}"
                            ),
                            None => format!("hook group sent SIGKILL; child reaped with {status}"),
                        };
                    }
                    Ok(None) if Instant::now() >= reap_deadline => {
                        pending.0.push(child);
                        break match &signal_error {
                            Some(error) => format!(
                                "could not signal hook group: {error}; child still running"
                            ),
                            None => {
                                "hook group sent SIGKILL; child not reaped within 500 ms".into()
                            }
                        };
                    }
                    Err(error) => {
                        pending.0.push(child);
                        break format!("reap failed after SIGKILL: {error}");
                    }
                    Ok(None) => std::thread::sleep(WAKE),
                }
            };
            drop(stderr_handle);
            return Err(format!("{reason}; {detail}"));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let stderr = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "set-epoch {epoch} exited {:?}: {}",
            status.code(),
            stderr.trim()
        ))
    }
}

impl LinuxBackend {
    fn new(options: &Options) -> Result<Self, String> {
        let (default_policy, default_skimg2) =
            PolicyAuthority::default_paths_near_store(&options.store);
        let policy_path = options
            .policy_config
            .clone()
            .or_else(|| {
                std::env::var_os("SAKAMOTO_POLICY_CONFIG_PATH")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or(default_policy);
        let skimg2_dir = options
            .skimg2_dir
            .clone()
            .or_else(|| {
                std::env::var_os("SAKAMOTO_PRODUCT_SKIMG2_DIR")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or(default_skimg2);
        let policy = PolicyAuthority::open(policy_path, skimg2_dir)
            .map_err(|err| err.to_string())?;
        let ct_fastpath_state_path = std::env::var_os("SAKAMOTO_CT_FASTPATH_STATE_FILE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("SAKAMOTO_VPP_RUNTIME_DIR")
                    .filter(|v| !v.is_empty())
                    .map(|dir| PathBuf::from(dir).join("ct-fastpath.state"))
            })
            .or_else(|| {
                options
                    .vpp
                    .as_deref()
                    .and_then(Path::parent)
                    .map(|dir| dir.join("ct-fastpath.state"))
            })
            .unwrap_or_else(|| PathBuf::from("/run/sakamoto/vpp/ct-fastpath.state"));
        let nfqueue_hooks_bin = std::env::var_os("SAKAMOTO_NFQUEUE_HOOKS_HELPER")
            .filter(|v| !v.is_empty())
            .or_else(|| {
                std::env::var_os("SAKAMOTO_NFQUEUE_HOOKS_BIN").filter(|v| !v.is_empty())
            })
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/usr/libexec/sakamoto/sakamoto-nfqueue-hooks"));
        let runtime_dir = ct_fastpath_state_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("/run/sakamoto/vpp"));
        let sock_diag_exe_map_path = std::env::var_os("SAKAMOTO_LINUX_SOCK_DIAG_EXE_MAP")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| runtime_dir.join("sock-diag-exe-map.tsv"));
        let sock_diag_discovered_path = std::env::var_os("SAKAMOTO_LINUX_SOCK_DIAG_DISCOVERED")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| runtime_dir.join("sock-diag-discovered.tsv"));
        let forward_enabled = policy.forward_protection_enabled();
        let mut state = ControlRuntimeStatus::stopped(Platform::Linux, RuntimeProfile::LinuxHost, 0);
        state.forward_protection_enabled = Some(forward_enabled);
        state.forward_hook_state = Some("inactive".into());
        Ok(Self {
            vpp: options.vpp.clone(),
            store: options.store.clone(),
            policy,
            core: None,
            state,
            next_generation: options.generation.or(options.start.as_ref().map(|_| 1)),
            start_command: options.start.clone(),
            stop_command: options.stop.clone(),
            managed_start: false,
            pending_hooks: PendingHooks::default(),
            ct_fastpath: None,
            ct_fastpath_state_path,
            nfqueue_hooks_bin,
            sock_diag_exe_map_path,
            sock_diag_discovered_path,
            sock_diag_discovered_sig: None,
            forward_hook_state: "inactive".into(),
            #[cfg(test)]
            forward_hook_override: None,
            app_catalog: crate::app_catalog::LinuxAppCatalog::default(),
        })
    }

    fn refresh_forward_status_fields(&mut self) {
        self.state.forward_protection_enabled = Some(self.policy.forward_protection_enabled());
        self.state.forward_hook_state = Some(if self.core.is_some() {
            self.forward_hook_state.clone()
        } else {
            "inactive".into()
        });
        if self.core.is_none() {
            self.state.over_budget_fail_closed = Some(self.policy.over_budget_fail_closed());
        } else {
            sakamoto_control_ipc::recompute_protection_degraded(&mut self.state, false);
        }
    }

    fn publish_exe_subject_map_file(&mut self) {
        let exe_map = self.app_catalog.exe_subject_map();
        if let Err(err) =
            crate::app_catalog::write_exe_subject_map_file(&self.sock_diag_exe_map_path, &exe_map)
        {
            eprintln!(
                "linux control: failed to write sock_diag exe map {}: {err}",
                self.sock_diag_exe_map_path.display()
            );
        }
    }

    fn sync_discovered_subjects_into_core(&mut self, force: bool) {
        let sig = fs::symlink_metadata(&self.sock_diag_discovered_path)
            .ok()
            .filter(|m| m.is_file())
            .map(|m| (m.ino(), m.mtime(), m.mtime_nsec(), m.len()));
        if !force && (sig.is_none() || sig == self.sock_diag_discovered_sig) {
            return;
        }
        let discovered =
            crate::app_catalog::read_discovered_subjects_file(&self.sock_diag_discovered_path);
        self.sock_diag_discovered_sig = sig;
        if discovered.is_empty() {
            return;
        }
        if let Some(core) = self.core.as_ref() {
            core.register_observation_subjects(discovered, Vec::new());
        }
    }

    fn sync_forward_hook(&mut self) -> Result<(), String> {
        let enabled = self.policy.forward_protection_enabled();
        #[cfg(test)]
        if let Some(callback) = self.forward_hook_override.as_mut() {
            let outcome = callback(enabled);
            match &outcome {
                Ok(()) => {
                    self.forward_hook_state =
                        if enabled { "active" } else { "disabled" }.into();
                }
                Err(err) => {
                    self.forward_hook_state = format!("degraded:{err}");
                }
            }
            self.refresh_forward_status_fields();
            return outcome;
        }
        let has_active_hooks =
            self.ct_fastpath.is_some() || self.ct_fastpath_state_path.exists();
        if !has_active_hooks {
            self.forward_hook_state = if enabled {
                "unattached".into()
            } else {
                "disabled".into()
            };
            self.refresh_forward_status_fields();
            return Ok(());
        }
        let hooks_bin = self.nfqueue_hooks_bin.clone();
        let state_path = self.ct_fastpath_state_path.clone();
        let outcome =
            hooks_set_forward(&hooks_bin, &state_path, enabled, &mut self.pending_hooks);
        match &outcome {
            Ok(()) => {
                self.forward_hook_state = if enabled { "active" } else { "disabled" }.into();
            }
            Err(err) => {
                eprintln!("linux control: forward hook sync (enabled={enabled}) failed: {err}");
                self.forward_hook_state = format!("degraded:{err}");
            }
        }
        self.refresh_forward_status_fields();
        outcome
    }

    fn fail(&mut self, error: ControlError) -> ControlError {
        self.state.state = RuntimeState::Error;
        self.state.health = "error".into();
        self.state.error_code = Some(error.code.clone());
        self.state.error_message = Some(error.message.clone());
        error
    }

    fn retire_failed_session(&mut self, error: sakamoto_product_core_lib::ProductError) {
        // Dropping stops the observation consumer and releases its SQLite
        // writer before any read of committed history.
        self.core.take();
        self.ct_fastpath = None;
        self.forward_hook_state = "inactive".into();
        self.state = ControlRuntimeStatus::stopped(
            Platform::Linux, RuntimeProfile::LinuxHost, self.state.generation,
        );
        self.refresh_forward_status_fields();
        self.fail(ControlError::new(
            "product_core_query_failed",
            format!("VPP query failed (native code {})", error.code().raw()),
        ));
    }

    fn connect(&mut self, launch: bool) -> Result<(), ControlError> {
        let vpp = self
            .vpp
            .clone()
            .ok_or_else(|| ControlError::new("unsupported", "no VPP socket configured"))?;
        let generation = self.next_generation.ok_or_else(|| {
            ControlError::new(
                "unsupported",
                "attaching to an existing VPP requires its explicit --generation",
            )
        })?;
        if launch && self.start_command.is_some() {
            // Reserve this generation even if the command fails partway through.
            self.next_generation = generation.checked_add(1);
            self.state.generation = generation;
            self.managed_start = true;
            self.publish_exe_subject_map_file();
            if let Some(command) = &self.start_command {
                run_hook(
                    command,
                    vpp.as_path(),
                    generation,
                    false,
                    Some((
                        self.policy.skimg2_dir(),
                        self.policy.current_skimg_filename(),
                    )),
                    self.policy.forward_protection_enabled(),
                    self.policy.over_budget_fail_closed(),
                    Some((
                        self.sock_diag_exe_map_path.as_path(),
                        self.sock_diag_discovered_path.as_path(),
                    )),
                    &mut self.pending_hooks,
                )?;
            }
        }
        let deadline = Instant::now() + START_LIMIT;
        loop {
            if TERMINATE.load(Ordering::Relaxed) {
                return Err(ControlError::new(
                    "server_stopping",
                    "control daemon is stopping",
                ));
            }
            match ProductCore::connect(&vpp, generation) {
                Ok((mut core, status)) => {
                    self.next_generation = generation.checked_add(1);
                    self.state.generation = generation;
                    if !status.core_ready {
                        return Err(ControlError::new(
                            "vpp_not_ready",
                            "VPP did not report core readiness",
                        ));
                    }
                    // Synchronize canonical SKIMG002 and DNS route config immediately
                    // on connect so offline edits take effect at generation start.
                    self.policy
                        .sync_to_live(&mut core)
                        .map_err(|error| ControlError::new("policy_sync_failed", error))?;
                    let catalog_items = self.app_catalog.all_items();
                    self.publish_exe_subject_map_file();
                    let policy_known = self.policy.known_subject_map();
                    let prioritized: std::collections::HashSet<u64> =
                        policy_known.keys().copied().collect();
                    if let Err(err) = core.publish_subject_map_from_catalog_with_priority(
                        &catalog_items,
                        &prioritized,
                    ) {
                        eprintln!(
                            "linux control: initial subject_map publish failed: {err:?}"
                        );
                    }
                    let mut known_subjects: Vec<(u64, String)> =
                        policy_known.into_iter().collect();
                    let mut known_uids = Vec::new();
                    for item in &catalog_items {
                        if item.subject_id != 0 && !item.subject.is_empty() {
                            known_subjects.push((item.subject_id, item.subject.clone()));
                        }
                        if item.uid != u32::MAX && !item.subject.is_empty() {
                            known_uids.push((item.uid, item.subject.clone()));
                        }
                    }
                    known_subjects.extend(
                        crate::app_catalog::read_discovered_subjects_file(
                            &self.sock_diag_discovered_path,
                        ),
                    );
                    let mut ct_fastpath = fs::read_to_string(&self.ct_fastpath_state_path)
                        .ok()
                        .map(|text| CtFastpathCoordinator::from_state_text(&text));
                    if let Some(coord) = ct_fastpath.as_mut() {
                        // The hook installs at epoch 0 (no CT RETURN rule); only after
                        // the native conntrack slot clear + VPP readiness does the kernel
                        // epoch rise to 1. Any failure leaves/returns the kernel at 0.
                        let hooks_bin = self.nfqueue_hooks_bin.clone();
                        let state_path = self.ct_fastpath_state_path.clone();
                        let pending_hooks = &mut self.pending_hooks;
                        let mut apply_epoch = |epoch: u32| {
                            hooks_set_epoch(&hooks_bin, &state_path, epoch, pending_hooks)
                        };
                        coord.activate_after_sync(&mut core, &mut apply_epoch);
                    } else {
                        let _ = core.ct_fastpath_config(false, 0);
                    }
                    // A failed re-query means the VPP session was retired during
                    // activation; surface it instead of masking it with the stale
                    // pre-sync status.
                    let live_status = core
                        .query()
                        .map_err(|error| ControlError::new("vpp_status_failed", format!("{error:?}")))?;
                    // Seed the observation subject directory BEFORE opening the
                    // consumer thread so early flows resolve synchronously.
                    core.register_observation_subjects(known_subjects, known_uids);
                    // A control-only Host VPP instance has no adapter graph
                    // and deliberately does not publish an observation socket.
                    if live_status.product_graph_enabled != 0 {
                        core.start_observation_at(&self.store)
                            .map_err(|error| ControlError::new("observation_start_failed", error))?;
                    }
                    self.core = Some(core);
                    self.ct_fastpath = ct_fastpath;
                    self.state.state = RuntimeState::Running;
                    self.state.health = "ok".into();
                    self.state.error_code = None;
                    self.state.error_message = None;
                    self.state.ct_fastpath = self.ct_fastpath.as_ref().map(|c| c.status());
                    update_core_status(&mut self.state, &live_status);
                    let _ = self.sync_forward_hook();
                    return Ok(());
                }
                Err(error)
                    if !launch || self.start_command.is_none() || Instant::now() >= deadline =>
                {
                    return Err(ControlError::new(
                        "vpp_connect_failed",
                        format!(
                            "VPP generation {generation} is unavailable (native code {})",
                            error.code().raw()
                        ),
                    ))
                }
                Err(_) => std::thread::sleep(WAKE),
            }
        }
    }

    fn stop_capture(&mut self, shutdown: bool) -> Result<(), ControlError> {
        if self.core.is_none() && !self.managed_start {
            return Ok(());
        }
        let Some(command) = self.stop_command.as_ref() else {
            return Err(ControlError::new(
                "unsupported",
                "stopping an externally supervised VPP requires --stop-command",
            ));
        };
        let Some(vpp) = self.vpp.as_deref() else {
            return Err(ControlError::new("unsupported", "no VPP socket configured"));
        };
        run_hook(
            command,
            vpp,
            self.state.generation,
            shutdown,
            None,
            false,
            self.policy.over_budget_fail_closed(),
            Some((
                self.sock_diag_exe_map_path.as_path(),
                self.sock_diag_discovered_path.as_path(),
            )),
            &mut self.pending_hooks,
        )?;
        self.managed_start = false;
        self.core.take();
        self.ct_fastpath = None;
        self.forward_hook_state = "inactive".into();
        self.state = ControlRuntimeStatus::stopped(
            Platform::Linux,
            RuntimeProfile::LinuxHost,
            self.state.generation,
        );
        self.refresh_forward_status_fields();
        Ok(())
    }

    fn start_failed(&mut self, error: ControlError) -> ControlError {
        if self.managed_start {
            if let Err(rollback) = self.stop_capture(true) {
                return self.fail(ControlError::new(
                    "vpp_rollback_failed",
                    format!("{error}; {rollback}"),
                ));
            }
        }
        self.fail(error)
    }
}

impl ControlBackend for LinuxBackend {
    fn status(&mut self) -> Result<ControlRuntimeStatus, ControlError> {
        if let Some(core) = &mut self.core {
            match core.query() {
                Ok(status) => {
                    update_core_status(&mut self.state, &status);
                    if !status.core_ready && self.state.state == RuntimeState::Running {
                        self.fail(ControlError::new(
                            "vpp_not_ready",
                            "VPP did not report core readiness",
                        ));
                    }
                }
                Err(error) => self.retire_failed_session(error),
            }
        }
        self.refresh_forward_status_fields();
        Ok(self.state.clone())
    }

    fn start(
        &mut self,
        profile: Option<RuntimeProfile>,
    ) -> Result<ControlRuntimeStatus, ControlError> {
        if profile.is_some_and(|profile| profile != RuntimeProfile::LinuxHost) {
            return Err(ControlError::new(
                "unsupported",
                "Linux supports only the linux_host profile",
            ));
        }
        if self.core.is_some() {
            let status = self.status()?;
            return if status.state == RuntimeState::Running {
                Ok(status)
            } else {
                Err(ControlError::new(
                    "runtime_not_ready",
                    "stop the failed VPP session before starting again",
                ))
            };
        }
        if self.managed_start {
            return Err(ControlError::new(
                "runtime_not_ready",
                "stop the failed managed runtime before starting again",
            ));
        }
        if self.vpp.is_none() || self.next_generation.is_none() {
            return Err(ControlError::new(
                "unsupported",
                "configure a VPP socket and generation or a managed start hook",
            ));
        }
        self.connect(true)
            .map_err(|error| self.start_failed(error))?;
        self.status()
    }

    fn stop(&mut self) -> Result<ControlRuntimeStatus, ControlError> {
        if let Err(error) = self.stop_capture(false) {
            if error.code == "unsupported" {
                return Err(error);
            }
            return Err(self.fail(error));
        }
        self.state = ControlRuntimeStatus::stopped(
            Platform::Linux,
            RuntimeProfile::LinuxHost,
            self.state.generation,
        );
        self.forward_hook_state = "inactive".into();
        self.refresh_forward_status_fields();
        self.status()
    }

    fn pause(&mut self) -> Result<ControlRuntimeStatus, ControlError> {
        self.stop()?;
        self.state.health = "paused".into();
        self.status()
    }

    fn resume(&mut self) -> Result<ControlRuntimeStatus, ControlError> {
        self.start(None)
    }

    fn app_catalog(
        &mut self,
        params: &AppsCatalogParams,
    ) -> Result<AppsCatalogReply, ControlError> {
        self.app_catalog.query(params)
    }

    fn management(&mut self, request: ControlRequest) -> ControlResult {
        if let ControlRequest::AppsCatalog(params) = request {
            let reply = self.app_catalog(&params)?;
            let all_items = self.app_catalog.all_items();
            self.publish_exe_subject_map_file();
            let prioritized: std::collections::HashSet<u64> =
                self.policy.known_subject_map().into_keys().collect();
            let (entries, mut subjects, uid_subjects, digest) =
                sakamoto_product_core_lib::vapi::build_subject_map_entries(&all_items, &prioritized);
            subjects.extend(
                crate::app_catalog::read_discovered_subjects_file(
                    &self.sock_diag_discovered_path,
                ),
            );
            if let Some(core) = self.core.as_mut() {
                core.register_observation_subjects(subjects, uid_subjects);
                if core.subject_map_digest_changed(digest) {
                    let res = if let Some(coord) = self.ct_fastpath.as_mut() {
                        let hooks_bin = self.nfqueue_hooks_bin.clone();
                        let state_path = self.ct_fastpath_state_path.clone();
                        let pending_hooks = &mut self.pending_hooks;
                        let mut apply_epoch = |epoch: u32| {
                            hooks_set_epoch(&hooks_bin, &state_path, epoch, pending_hooks)
                        };
                        coord.with_policy_swap(core, &mut apply_epoch, |vpp| {
                            vpp.publish_subject_map_entries(&entries, digest)
                        })
                    } else {
                        core.publish_subject_map_entries(&entries, digest)
                    };
                    self.state.ct_fastpath = self.ct_fastpath.as_ref().map(|c| c.status());
                    if let Err(err) = res {
                        eprintln!("linux control: AppsCatalog subject_map publish failed: {err:?}");
                    }
                }
            }
            return serde_json::to_value(reply)
                .map_err(|error| ControlError::new("internal_error", error.to_string()));
        }
        if matches!(request, ControlRequest::ActivityPage(_)) {
            self.sync_discovered_subjects_into_core(false);
            return dispatch_management(request, self.core.as_mut(), &mut self.policy, &self.store);
        }
        let observation = matches!(request, ControlRequest::Observations(_));
        if observation {
            self.sync_discovered_subjects_into_core(false);
        }
        let prev_forward_enabled = self.policy.forward_protection_enabled();
        let policy_mutating = matches!(
            request,
            ControlRequest::RulesImport { .. }
                | ControlRequest::RulesClear { .. }
                | ControlRequest::RulesSetNetworkGate { .. }
                | ControlRequest::RulesSetForwardProtection { .. }
                | ControlRequest::RulesSetOverBudgetFailClosed { .. }
        );
        let is_explicit_forward_toggle =
            matches!(request, ControlRequest::RulesSetForwardProtection { .. });
        let prev_saved_revision = self.policy.saved_revision();
        let hooks_bin = self.nfqueue_hooks_bin.clone();
        let state_path = self.ct_fastpath_state_path.clone();
        let pending_hooks = &mut self.pending_hooks;
        let mut apply_epoch =
            |epoch: u32| hooks_set_epoch(&hooks_bin, &state_path, epoch, pending_hooks);
        let result = dispatch_management_with_ct_fastpath(
            request,
            self.core.as_mut(),
            &mut self.policy,
            &self.store,
            self.ct_fastpath.as_mut().map(|c| {
                (
                    c,
                    &mut apply_epoch as &mut dyn FnMut(u32) -> Result<(), String>,
                )
            }),
        );
        let mutation_committed = match &result {
            Ok(value) => {
                !matches!(
                    value.get("stage").and_then(|v| v.as_str()),
                    Some("prepare" | "transport")
                ) && value.get("result").and_then(|v| v.as_i64()) == Some(0)
                    && value
                        .get("save_error")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0)
                        == 0
                    && value
                        .get("compile_error")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0)
                        == 0
                    && self.policy.saved_revision() != prev_saved_revision
            }
            Err(_) => false,
        };
        if policy_mutating && mutation_committed {
            if let Some(core) = self.core.as_mut() {
                let policy_known = self.policy.known_subject_map();
                let prioritized: std::collections::HashSet<u64> =
                    policy_known.keys().copied().collect();
                let all_items = self.app_catalog.all_items();
                let (entries, mut subjects, uid_subjects, digest) =
                    sakamoto_product_core_lib::vapi::build_subject_map_entries(
                        &all_items,
                        &prioritized,
                    );
                subjects.extend(policy_known);
                core.register_observation_subjects(subjects, uid_subjects);
                if core.subject_map_digest_changed(digest) {
                    let res = if let Some(coord) = self.ct_fastpath.as_mut() {
                        coord.with_policy_swap(core, &mut apply_epoch, |vpp| {
                            vpp.publish_subject_map_entries(&entries, digest)
                        })
                    } else {
                        core.publish_subject_map_entries(&entries, digest)
                    };
                    if let Err(err) = res {
                        eprintln!(
                            "linux control: policy-mutation subject_map republish failed: {err:?}"
                        );
                    }
                }
            }
        }
        self.state.ct_fastpath = self.ct_fastpath.as_ref().map(|c| c.status());
        let new_forward_enabled = self.policy.forward_protection_enabled();
        let expected_hook_state = if new_forward_enabled {
            "active"
        } else {
            "disabled"
        };
        let hook_needs_sync = new_forward_enabled != prev_forward_enabled
            || is_explicit_forward_toggle
            || (policy_mutating && self.forward_hook_state != expected_hook_state);
        if mutation_committed && hook_needs_sync {
            let live_hooks = {
                #[cfg(test)]
                {
                    self.core.is_some()
                        || (self.state.state == RuntimeState::Running
                            && self.forward_hook_override.is_some())
                }
                #[cfg(not(test))]
                {
                    self.core.is_some()
                }
            };
            if live_hooks {
                if let Err(err) = self.sync_forward_hook() {
                    if is_explicit_forward_toggle {
                        if new_forward_enabled != prev_forward_enabled {
                            let rollback_rev = self.policy.saved_revision();
                            let rb = match (self.core.as_mut(), self.ct_fastpath.as_mut()) {
                                (Some(core), Some(coord)) => {
                                    let hooks_bin = self.nfqueue_hooks_bin.clone();
                                    let state_path = self.ct_fastpath_state_path.clone();
                                    let pending_hooks = &mut self.pending_hooks;
                                    let mut rb_apply_epoch = |epoch: u32| {
                                        hooks_set_epoch(
                                            &hooks_bin,
                                            &state_path,
                                            epoch,
                                            pending_hooks,
                                        )
                                    };
                                    coord.with_policy_swap(core, &mut rb_apply_epoch, |vpp| {
                                        self.policy.set_forward_protection(
                                            rollback_rev,
                                            prev_forward_enabled,
                                            Some(vpp),
                                        )
                                    })
                                }
                                (core, _) => self.policy.set_forward_protection(
                                    rollback_rev,
                                    prev_forward_enabled,
                                    core,
                                ),
                            };
                            if rb.result != 0 {
                                eprintln!(
                                    "linux control: failed to roll back forward_protection_enabled: result={}",
                                    rb.result
                                );
                            }
                            self.state.ct_fastpath = self.ct_fastpath.as_ref().map(|c| c.status());
                        }
                        self.refresh_forward_status_fields();
                        return Err(ControlError::new(
                            "forward_hook_update_failed",
                            format!("failed to update Linux FORWARD hook: {err}"),
                        ));
                    }
                }
            } else {
                self.refresh_forward_status_fields();
            }
        } else {
            self.refresh_forward_status_fields();
        }
        let probe = match &result {
            Ok(value) if observation => value["vpp"].get("error").is_some()
                || value["current_flows"].get("error").is_some()
                || value["policy_source"].get("error").is_some(),
            Ok(value) => value["stage"] == "transport",
            Err(error) => matches!(error.code.as_str(), "rule_request_failed" | "observation_query_failed"),
        };
        if probe {
            if let Some(core) = &mut self.core {
                if let Err(error) = core.query() {
                    self.retire_failed_session(error);
                    if observation {
                        return query_saved_observations(&self.store);
                    }
                }
            }
        }
        // Never replay a mutation with an unknown outcome.
        result
    }

    fn active_core(&mut self) -> Option<&mut ProductCore> {
        self.core.as_mut()
    }

    fn policy_authority_and_core(&mut self) -> (&mut PolicyAuthority, Option<&mut ProductCore>) {
        (&mut self.policy, self.core.as_mut())
    }

    fn observation_store(&self) -> &Path {
        &self.store
    }
}

#[derive(Default)]
struct PendingHooks(Vec<Child>);

impl PendingHooks {
    fn reap(&mut self) {
        self.0.retain_mut(|child| match child.try_wait() {
            Ok(Some(_)) => false,
            Err(error) if error.raw_os_error() == Some(libc::ECHILD) => false,
            _ => true,
        });
    }
}

impl Drop for PendingHooks {
    fn drop(&mut self) {
        self.reap();
    }
}

/// Hooks are trusted supervisor configuration, never supplied by a client.
/// They must finish within the deadline; VPP itself must outlive the start hook.
#[allow(clippy::too_many_arguments)]
fn run_hook(
    command: &str,
    path: &Path,
    generation: u64,
    shutdown: bool,
    boot_policy: Option<(&Path, &str)>,
    forward_protection_enabled: bool,
    over_budget_fail_closed: bool,
    sock_diag_paths: Option<(&Path, &Path)>,
    pending: &mut PendingHooks,
) -> Result<(), ControlError> {
    let report = |e: io::Error| ControlError::new("vpp_hook_failed", e.to_string());
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c")
        .arg(command)
        .env("SAKAMOTO_VPP_SOCKET", path)
        .env("SAKAMOTO_GENERATION", generation.to_string())
        .env(
            "SAKAMOTO_FORWARD_PROTECTION",
            if forward_protection_enabled { "1" } else { "0" },
        )
        .env(
            "SAKAMOTO_PRODUCT_OVER_BUDGET_FAIL_CLOSED",
            if over_budget_fail_closed { "1" } else { "0" },
        );
    if let Some((skimg2_dir, boot_name)) = boot_policy {
        cmd.env("SAKAMOTO_PRODUCT_SKIMG2_DIR", skimg2_dir)
            .env("SAKAMOTO_PRODUCT_SKIMG2_BOOT_PATH", boot_name)
            .env(
                "SAKAMOTO_PRODUCT_DNS_BOOT_PATH",
                sakamoto_product_core_lib::policy::DNS_BOOT_FILENAME,
            );
    }
    if let Some((exe_map, discovered)) = sock_diag_paths {
        cmd.env("SAKAMOTO_LINUX_SOCK_DIAG_EXE_MAP", exe_map)
            .env("SAKAMOTO_LINUX_SOCK_DIAG_DISCOVERED", discovered);
    }
    let mut child = cmd.process_group(0).spawn().map_err(report)?;
    let deadline = Instant::now() + START_LIMIT;
    loop {
        if let Some(status) = child.try_wait().map_err(report)? {
            return if status.success() {
                Ok(())
            } else {
                Err(ControlError::new(
                    "vpp_hook_failed",
                    format!("supervisor hook exited with {status}"),
                ))
            };
        }
        if Instant::now() >= deadline || (!shutdown && TERMINATE.load(Ordering::Relaxed)) {
            // This process group was created for this invocation; never
            // signal a PID inferred from an arbitrary VPP socket path.
            let reason = if Instant::now() >= deadline {
                "supervisor hook exceeded its 8-second deadline"
            } else {
                "control daemon began shutdown while supervisor hook was running"
            };
            let signal_error = if unsafe { kill(-(child.id() as c_int), SIGKILL) } == 0 {
                None
            } else {
                Some(io::Error::last_os_error())
            };
            let reap_deadline = Instant::now() + Duration::from_millis(500);
            loop {
                let status = match child.try_wait() {
                    Ok(status) => status,
                    Err(error) => {
                        pending.0.push(child);
                        return Err(report(error));
                    }
                };
                if let Some(status) = status {
                    let detail = match &signal_error {
                        Some(error) => format!("hook exited with {status} before its group could be signaled: {error}"),
                        None => format!("hook group sent SIGKILL; child reaped with {status}"),
                    };
                    return Err(ControlError::new("vpp_hook_interrupted", format!("{reason}; {detail}")));
                }
                if Instant::now() >= reap_deadline {
                    pending.0.push(child);
                    let detail = match &signal_error {
                        Some(error) => format!("could not signal hook group: {error}; child still running"),
                        None => "hook group sent SIGKILL; child not reaped within 500 ms".into(),
                    };
                    return Err(ControlError::new("vpp_hook_interrupted", format!("{reason}; {detail}")));
                }
                std::thread::sleep(WAKE);
            }
        }
        std::thread::sleep(WAKE);
    }
}

fn write_ready(path: &Path) -> io::Result<()> {
    let mut temp = path.as_os_str().to_owned();
    temp.push(format!(".{}", std::process::id()));
    let temp = PathBuf::from(temp);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    let result = (|| {
        writeln!(file, "{}", std::process::id())?;
        file.sync_all()?;
        fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

fn panic_payload_message(payload: Box<dyn std::any::Any + Send>) -> String {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("unknown panic payload")
        .to_owned()
}

fn dispatch_catching_panic<F>(
    request: ControlRequest,
    dispatch_fn: F,
) -> Result<ControlResult, String>
where
    F: FnOnce(ControlRequest) -> ControlResult,
{
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| dispatch_fn(request)))
        .map_err(panic_payload_message)
}

fn serve_dispatch_loop<S, T, F>(
    state: &mut S,
    receive: &mpsc::Receiver<(ControlRequest, SyncSender<ControlResult>)>,
    mut on_tick: T,
    mut dispatch_fn: F,
) -> Result<(), String>
where
    T: FnMut(&mut S),
    F: FnMut(&mut S, ControlRequest) -> ControlResult,
{
    while !TERMINATE.load(Ordering::Relaxed) {
        if let Err(payload) =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| on_tick(state)))
        {
            let msg = panic_payload_message(payload);
            eprintln!(
                "serve-control: caught fatal panic during background tick; failing closed and exiting for supervisor restart: {msg}"
            );
            return Err(msg);
        }
        if let Ok((request, reply)) = receive.recv_timeout(WAKE) {
            if TERMINATE.load(Ordering::Relaxed) {
                break;
            }
            match dispatch_catching_panic(request, |req| dispatch_fn(state, req)) {
                Ok(response) => {
                    let _ = reply.send(response);
                }
                Err(msg) => {
                    eprintln!(
                        "serve-control: caught fatal panic during request dispatch; failing closed and exiting for supervisor restart: {msg}"
                    );
                    let _ = reply.send(Err(ControlError::new(
                        "internal_error",
                        "control request panicked; daemon exiting fail-closed",
                    )));
                    return Err(msg);
                }
            }
        }
    }
    Ok(())
}

fn serve(options: Options) -> Result<(), Box<dyn std::error::Error>> {
    for sig in [SIGINT, SIGTERM] {
        if unsafe { signal(sig, request_shutdown) } == usize::MAX {
            return Err(io::Error::last_os_error().into());
        }
    }
    let mut backend = LinuxBackend::new(&options).map_err(io::Error::other)?;
    if options.vpp.as_ref().is_some_and(|path| path.exists()) && options.generation.is_some() {
        if let Err(error) = backend.connect(false) {
            eprintln!("serve-control: initial VPP attachment failed: {error}");
            backend.fail(error);
        }
    }
    type Call = (ControlRequest, SyncSender<ControlResult>);
    let (send, receive) = mpsc::sync_channel::<Call>(16);
    let mut server = ControlServer::bind(
        &options.socket,
        "linux_host",
        &options.uids,
        move |request| {
            let (reply, result) = mpsc::sync_channel(1);
            send.try_send((request, reply))
                .map_err(|error| match error {
                    TrySendError::Full(_) => {
                        ControlError::new("server_busy", "the runtime queue is full")
                    }
                    TrySendError::Disconnected(_) => {
                        ControlError::new("server_stopping", "control daemon is stopping")
                    }
                })?;
            result
                .recv()
                .map_err(|_| ControlError::new("server_stopping", "control daemon is stopping"))?
        },
    )?;
    if let Some(path) = &options.ready {
        if let Err(error) = write_ready(path) {
            drop(receive);
            return Err(error.into());
        }
    }
    let loop_result = serve_dispatch_loop(
        &mut backend,
        &receive,
        |b| {
            b.pending_hooks.reap();
            b.sync_discovered_subjects_into_core(false);
        },
        |b, request| b.dispatch(request),
    );
    drop(receive);
    server.shutdown();
    if let Err(panic_msg) = loop_result {
        // Best-effort fail-closed teardown before exiting non-zero so systemd
        // Restart=on-failure restarts the control daemon with clean state.
        // Each step runs in its own catch_unwind so a secondary panic cannot
        // prevent the remaining fail-closed teardown steps from executing.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if backend.ct_fastpath.is_some() {
                let _ = hooks_set_epoch(
                    &backend.nfqueue_hooks_bin,
                    &backend.ct_fastpath_state_path,
                    0,
                    &mut backend.pending_hooks,
                );
            }
        }));
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(core) = backend.core.as_mut() {
                let _ = core.ct_fastpath_config(false, 0);
            }
        }));
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if backend.managed_start {
                let _ = backend.stop_capture(true);
            }
        }));
        return Err(format!("control request panicked (fail-closed exit): {panic_msg}").into());
    }
    if backend.managed_start {
        backend.stop_capture(true)?;
    }
    Ok(())
}

pub fn run(args: impl IntoIterator<Item = String>) -> i32 {
    let options = match Options::parse(args) {
        Ok(options) => options,
        Err(error) => {
            eprintln!("{error}\n{USAGE}");
            return 2;
        }
    };
    match serve(options) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("serve-control: {error}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sakamoto_product_core_lib::observation::FlowRecord;
    use sakamoto_product_core_lib::observation_store::ObservationStore;

    fn test_options(store: PathBuf) -> Options {
        Options {
            socket: store.with_extension("sock"),
            policy_config: None,
            skimg2_dir: None,
            vpp: None,
            generation: Some(1),
            store,
            uids: vec![],
            ready: None,
            start: None,
            stop: None,
        }
    }

    fn seed_saved_store(path: &Path) {
        let mut db = ObservationStore::open(path).expect("open store");
        db.consume(
            &[FlowRecord {
                generation: 11,
                slot: 2,
                incarnation: 1,
                sequence: 1,
                activity_utc_us: 1_700_000_000_000_000,
                first_seen: 1,
                last_seen: 1,
                packets: [5, 3],
                bytes: [640, 320],
                ended: true,
                ..Default::default()
            }],
            1_700_000_000_000_000,
        )
        .expect("consume flow");
        db.flush().expect("flush store");
    }

    #[test]
    fn linux_backend_offline_observations_reads_saved_store() {
        let root = std::env::temp_dir().join(format!(
            "sakamoto-linux-ctrl-offline-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let store = root.join("overall.json");
        seed_saved_store(&store);

        let mut backend = LinuxBackend::new(&test_options(store)).expect("init backend");
        let reply = backend
            .management(ControlRequest::Observations(
                sakamoto_control_ipc::ObservationsQueryParams { cursor: 0 },
            ))
            .expect("offline observations");
        assert_eq!(reply["capture_state"], "stopped");
        assert_eq!(reply["consumer"]["persistent"]["packets"], serde_json::json!([5, 3]));

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(feature = "test-fault-hooks")]
    #[test]
    fn linux_backend_disconnect_falls_back_to_saved_observations_for_zero_and_nonzero_cursor() {
        let root = std::env::temp_dir().join(format!(
            "sakamoto-linux-ctrl-fallback-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let store = root.join("overall.json");
        seed_saved_store(&store);

        for cursor in [0u32, 64u32] {
            let mut backend = LinuxBackend::new(&test_options(store.clone())).expect("init backend");
            backend.state.state = RuntimeState::Running;
            backend.core = Some(ProductCore::disconnected_for_test(11));

            let reply = backend
                .management(ControlRequest::Observations(
                    sakamoto_control_ipc::ObservationsQueryParams { cursor },
                ))
                .expect("disconnect fallback returns saved observations");
            assert_eq!(reply["capture_state"], "stopped");
            assert_eq!(
                reply["consumer"]["persistent"]["packets"],
                serde_json::json!([5, 3])
            );
            assert!(backend.core.is_none(), "failed session must be retired");
            assert_eq!(backend.state.state, RuntimeState::Error);
            assert_eq!(
                backend.state.error_code.as_deref(),
                Some("product_core_query_failed")
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn linux_backend_forward_protection_default_off_and_toggle_syncs_hook() {
        let root = std::env::temp_dir().join(format!(
            "sakamoto-linux-ctrl-forward-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let store = root.join("overall.json");

        let mut backend = LinuxBackend::new(&test_options(store)).expect("init backend");
        let calls: std::sync::Arc<std::sync::Mutex<Vec<bool>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let calls_ref = std::sync::Arc::clone(&calls);
        backend.forward_hook_override = Some(Box::new(move |enabled| {
            calls_ref.lock().unwrap().push(enabled);
            Ok(())
        }));

        // Default must be false (opt-in only).
        let st0 = backend.status().expect("status");
        assert_eq!(st0.forward_protection_enabled, Some(false));
        assert_eq!(st0.forward_hook_state.as_deref(), Some("inactive"));

        // Offline toggle false -> true -> false persists cleanly via PolicyAuthority.
        let export0 = backend
            .management(ControlRequest::RulesExport)
            .expect("export 0");
        assert_eq!(
            export0["document_v2"]["forward_protection_enabled"]
                .as_bool()
                .unwrap_or(false),
            false
        );
        let rev0 = export0["saved_revision"].as_u64().unwrap();

        let rep1 = backend
            .management(ControlRequest::RulesSetForwardProtection {
                expected_saved_revision: rev0,
                enabled: true,
            })
            .expect("enable forward");
        assert_eq!(rep1["result"], 0);
        let rev1 = rep1["saved_revision"].as_u64().unwrap();
        assert_eq!(backend.status().unwrap().forward_protection_enabled, Some(true));
        // Offline session must not call live kernel hook.
        assert!(calls.lock().unwrap().is_empty());

        // Simulate live session hook sync on enable and disable.
        backend.sync_forward_hook().expect("sync enable");
        assert_eq!(*calls.lock().unwrap(), vec![true]);
        assert_eq!(backend.forward_hook_state, "active");

        let rep2 = backend
            .management(ControlRequest::RulesSetForwardProtection {
                expected_saved_revision: rev1,
                enabled: false,
            })
            .expect("disable forward");
        assert_eq!(rep2["result"], 0);
        backend.sync_forward_hook().expect("sync disable");
        assert_eq!(*calls.lock().unwrap(), vec![true, false]);
        assert_eq!(backend.forward_hook_state, "disabled");
        assert_eq!(backend.status().unwrap().forward_protection_enabled, Some(false));

        let export2 = backend
            .management(ControlRequest::RulesExport)
            .expect("export 2");
        assert_eq!(
            export2["document_v2"]["forward_protection_enabled"]
                .as_bool()
                .unwrap_or(false),
            false
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn linux_backend_forward_hook_failure_rolls_back_and_recovers_on_retry() {
        let root = std::env::temp_dir().join(format!(
            "sakamoto-linux-ctrl-forward-rollback-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let store = root.join("overall.json");

        let mut backend = LinuxBackend::new(&test_options(store)).expect("init backend");
        let fail_next = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let calls: std::sync::Arc<std::sync::Mutex<Vec<bool>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let fail_ref = std::sync::Arc::clone(&fail_next);
        let calls_ref = std::sync::Arc::clone(&calls);
        backend.forward_hook_override = Some(Box::new(move |enabled| {
            calls_ref.lock().unwrap().push(enabled);
            if fail_ref.load(std::sync::atomic::Ordering::SeqCst) {
                Err("simulated_ip6tables_failure".into())
            } else {
                Ok(())
            }
        }));

        // Simulate active live session where kernel hooks are mounted.
        backend.state.state = RuntimeState::Running;
        backend.forward_hook_state = "disabled".to_string();

        let rev0 = backend.policy.saved_revision();
        let err = backend
            .management(ControlRequest::RulesSetForwardProtection {
                expected_saved_revision: rev0,
                enabled: true,
            })
            .expect_err("hook failure must fail explicit toggle");
        assert_eq!(err.code, "forward_hook_update_failed");
        // Persisted policy MUST have been rolled back to false (zero split-brain!).
        assert_eq!(backend.policy.forward_protection_enabled(), false);
        assert_eq!(backend.status().unwrap().forward_protection_enabled, Some(false));
        assert!(
            backend.forward_hook_state.starts_with("degraded:"),
            "state={}",
            backend.forward_hook_state
        );
        assert_eq!(*calls.lock().unwrap(), vec![true]);

        // Retry with hook now succeeding: even though persisted value is false, retrying
        // explicit false from degraded state MUST re-sync hook and recover!
        fail_next.store(false, std::sync::atomic::Ordering::SeqCst);
        let rev_after_rollback = backend.policy.saved_revision();
        let ok_recover = backend
            .management(ControlRequest::RulesSetForwardProtection {
                expected_saved_revision: rev_after_rollback,
                enabled: false,
            })
            .expect("retry from degraded state must recover");
        assert_eq!(ok_recover["result"], 0);
        assert_eq!(backend.forward_hook_state, "disabled");
        assert_eq!(*calls.lock().unwrap(), vec![true, false]);

        // Now enabling succeeds cleanly.
        let rev_ok = ok_recover["saved_revision"].as_u64().unwrap();
        let ok_enable = backend
            .management(ControlRequest::RulesSetForwardProtection {
                expected_saved_revision: rev_ok,
                enabled: true,
            })
            .expect("enable succeeds after recovery");
        assert_eq!(ok_enable["result"], 0);
        assert_eq!(backend.forward_hook_state, "active");
        assert_eq!(backend.policy.forward_protection_enabled(), true);
        assert_eq!(*calls.lock().unwrap(), vec![true, false, true]);

        // Stale expected_saved_revision conflict MUST return conflict receipt (result != 0)
        // without touching the kernel hook callback or clobbering forward_hook_state!
        let stale_rev = ok_enable["saved_revision"].as_u64().unwrap() + 99;
        let conflict = backend
            .management(ControlRequest::RulesSetForwardProtection {
                expected_saved_revision: stale_rev,
                enabled: false,
            })
            .expect("conflict returns Ok receipt with non-zero result");
        assert_ne!(conflict["result"], 0, "stale revision must return non-zero conflict code");
        assert_eq!(backend.policy.forward_protection_enabled(), true);
        assert_eq!(backend.forward_hook_state, "active");
        assert_eq!(
            *calls.lock().unwrap(),
            vec![true, false, true],
            "stale revision conflict MUST NOT invoke forward_hook callback"
        );

        // Malformed RulesImport (Prepare stage failure, no `result` field) while degraded
        // MUST NOT be treated as committed or invoke forward_hook callback!
        backend.forward_hook_state = "degraded:simulated".to_string();
        let bad_import = backend
            .management(ControlRequest::RulesImport {
                expected_saved_revision: ok_enable["saved_revision"].as_u64().unwrap(),
                document: serde_json::json!({"schema_version": 999, "invalid": true}),
            })
            .expect("invalid import returns Prepare failure receipt");
        assert_eq!(bad_import["stage"], "prepare");
        assert_eq!(
            *calls.lock().unwrap(),
            vec![true, false, true],
            "Prepare-stage failure MUST NOT invoke forward_hook callback"
        );
        assert_eq!(backend.forward_hook_state, "degraded:simulated");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn discovered_subjects_sync_resolves_in_observation_store() {
        let root = std::env::temp_dir().join(format!(
            "sakamoto-linux-ctrl-discovered-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let store_path = root.join("overall.json");
        let disc_path = root.join("sock-diag-discovered.tsv");

        let curl_sid = sakamoto_control_ipc::subject_id("linux.app:curl");
        fs::write(&disc_path, format!("{curl_sid:016x}\tlinux.app:curl\n")).unwrap();
        let pairs = crate::app_catalog::read_discovered_subjects_file(&disc_path);
        assert_eq!(pairs, vec![(curl_sid, "linux.app:curl".to_string())]);

        let mut db = ObservationStore::open(&store_path).expect("open store");
        db.register_subjects(pairs);
        db.consume(
            &[FlowRecord {
                generation: 1,
                slot: 1,
                incarnation: 1,
                sequence: 1,
                uid: 1000,
                subject_id: curl_sid,
                activity_utc_us: 1_700_000_000_000_000,
                first_seen: 1,
                last_seen: 1,
                packets: [2, 2],
                bytes: [128, 256],
                ended: true,
                ..Default::default()
            }],
            1_700_000_000_000_000,
        )
        .expect("consume flow");
        db.flush().expect("flush");

        let page = db.query_activity_page(
            &sakamoto_product_core_lib::observation::activity::ActivityPageParams {
                limit: 10,
                ..Default::default()
            },
            "test",
        );
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].subject, "linux.app:curl");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn serve_dispatch_loop_replies_error_and_exits_fail_closed_on_panic() {
        let (send, receive) = mpsc::sync_channel::<(ControlRequest, SyncSender<ControlResult>)>(4);
        let (reply1_tx, reply1_rx) = mpsc::sync_channel(1);
        let (reply2_tx, reply2_rx) = mpsc::sync_channel(1);
        send.send((ControlRequest::Status, reply1_tx)).unwrap();
        send.send((ControlRequest::Status, reply2_tx)).unwrap();

        let mut dispatch_count = 0usize;
        let err = serve_dispatch_loop(&mut dispatch_count, &receive, |_| {}, |cnt, _req| {
            *cnt += 1;
            panic!("simulated backend corruption");
        })
        .expect_err("panic in dispatch must terminate loop fail-closed");
        assert!(err.contains("simulated backend corruption"), "{err}");
        assert_eq!(
            dispatch_count, 1,
            "loop must NOT continue serving requests after catching a backend panic"
        );
        let first_reply = reply1_rx.recv().expect("triggering client receives error");
        let ctrl_err = first_reply.expect_err("reply must be ControlError");
        assert_eq!(ctrl_err.code, "internal_error");
        // Second queued request was never executed; sender dropped when receive dropped.
        drop(receive);
        assert!(reply2_rx.try_recv().is_err());

        // Background on_tick panic must also fail closed and exit the loop.
        let (_send_tick, receive_tick) =
            mpsc::sync_channel::<(ControlRequest, SyncSender<ControlResult>)>(1);
        let mut tick_state = 0usize;
        let tick_err = serve_dispatch_loop(
            &mut tick_state,
            &receive_tick,
            |_| panic!("simulated tick panic"),
            |_, _| unreachable!("dispatch must not run after tick panic"),
        )
        .expect_err("panic in on_tick must terminate loop fail-closed");
        assert!(tick_err.contains("simulated tick panic"), "{tick_err}");
    }

    #[test]
    fn app_catalog_and_control_ipc_subject_vectors_match_c_golden_ids() {
        let vectors = [
            (
                "linux.app:",
                "Org.Mozilla.Firefox",
                "linux.app:org.mozilla.firefox",
                0x27f9_4506_ad33_e711u64,
            ),
            (
                "linux.svc:",
                "Systemd-Resolved.Service",
                "linux.svc:systemd-resolved.service",
                0xb0a5_62f4_2a35_e202u64,
            ),
            (
                "linux.app:",
                "com.ValveSoftware.Steam",
                "linux.app:com.valvesoftware.steam",
                sakamoto_control_ipc::subject_id("linux.app:com.valvesoftware.steam"),
            ),
            (
                "linux.app:",
                "...--weird/name:1+2",
                "linux.app:weird-name:1+2",
                sakamoto_control_ipc::subject_id("linux.app:weird-name:1+2"),
            ),
        ];
        for (prefix, raw, expected_canon, expected_sid) in vectors {
            let (canon, sid) = crate::app_catalog::format_linux_subject(prefix, raw)
                .expect("format_linux_subject should succeed");
            assert_eq!(canon, expected_canon);
            assert_eq!(sid, expected_sid);
            let parsed = sakamoto_control_ipc::parse_subject(&canon)
                .expect("control-ipc parse_subject must accept app_catalog output");
            assert_eq!(parsed.canonical(), expected_canon);
            assert_eq!(parsed.subject_id(), expected_sid);
        }
        assert!(crate::app_catalog::format_linux_subject("linux.app:", "...---///").is_none());
    }
}
