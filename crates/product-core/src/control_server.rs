//! Unix control transport and the platform-neutral Product Core dispatcher.
use crate::{
    observation::saved_observation_page_value, DirectRule, ProductCore, RuleConfigRequest, Status,
};
use sakamoto_control_ipc::{
    connect_socket, decode_request, write_socket_frame, ControlError, ControlRequest,
    ControlRuntimeStatus, FrameError, Health, ResponseFrame, RuntimeProfile, SocketFrameReader,
    MAX_FRAME_BYTES, PROTOCOL_VERSION,
};
use serde_json::{json, Value};
use std::ffi::{c_int, CStr, CString, OsStr};
use std::fs::{File, Metadata};
use std::io;
use std::net::{IpAddr, Shutdown};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub type ControlResult = Result<Value, ControlError>;

/// Runs on the host's session owner, not on a socket worker. The session stays
/// !Send, and no transport read/write can take place inside a session borrow.
pub trait ControlBackend {
    fn status(&mut self) -> Result<ControlRuntimeStatus, ControlError>;
    fn start(
        &mut self,
        profile: Option<RuntimeProfile>,
    ) -> Result<ControlRuntimeStatus, ControlError>;
    fn stop(&mut self) -> Result<ControlRuntimeStatus, ControlError>;
    fn pause(&mut self) -> Result<ControlRuntimeStatus, ControlError>;
    fn resume(&mut self) -> Result<ControlRuntimeStatus, ControlError>;
    fn active_core(&mut self) -> Option<&mut ProductCore>;
    fn observation_store(&self) -> &Path;

    fn management(&mut self, request: ControlRequest) -> ControlResult {
        let store = self.observation_store().to_owned();
        dispatch_management(request, self.active_core(), &store)
    }

    fn dispatch(&mut self, request: ControlRequest) -> ControlResult {
        match request {
            ControlRequest::Status => status_value(self.status()?),
            ControlRequest::Start(params) => status_value(self.start(params.profile)?),
            ControlRequest::Stop => status_value(self.stop()?),
            ControlRequest::Pause => status_value(self.pause()?),
            ControlRequest::Resume => status_value(self.resume()?),
            request => self.management(request),
        }
    }
}

pub(crate) fn status_value(status: ControlRuntimeStatus) -> ControlResult {
    serde_json::to_value(status)
        .map_err(|error| ControlError::new("internal_error", error.to_string()))
}

pub fn update_core_status(target: &mut ControlRuntimeStatus, status: &Status) {
    target.core_ready = status.core_ready;
    target.adapter_available = status.adapter_available;
    target.protection_running = status.protection_running;
    target.policy_active_revision = Some(status.policy_active_revision);
    target.policy_effective_rules = Some(status.policy_l4_rule_count);
    target.logical_hits = Some(status.policy_l4_match_records);
    target.actual_drops = Some(status.policy_drop_records);
}

struct BoundedCountingWriter {
    limit: usize,
    written: usize,
}

impl io::Write for BoundedCountingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let Some(next) = self.written.checked_add(buf.len()) else {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "serialized size exceeds limit",
            ));
        };
        if next > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "serialized size exceeds limit",
            ));
        }
        self.written = next;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn json_fits_within(value: &Value, limit: usize) -> bool {
    let mut writer = BoundedCountingWriter { limit, written: 0 };
    serde_json::to_writer(&mut writer, value).is_ok()
}

// Reserve space for the v1 envelope. History is optional detail; its aggregate
// counters and visibility remain the same even when sections must be omitted.
fn bound_observations(mut page: Value) -> Value {
    const RESULT_LIMIT: usize = MAX_FRAME_BYTES - 256;
    if json_fits_within(&page, RESULT_LIMIT) {
        return page;
    }
    const DETAIL: &[&str] = &[
        "day_windows", "hour_windows", "protocol_windows", "rule_windows",
        "application_windows", "attribution_unknown_minutes", "minutes", "recent", "dns",
    ];
    let mut omitted = Vec::new();
    for field in DETAIL {
        let mut changed = false;
        if let Some(history) = page["consumer"]["persistent"].as_object_mut() {
            if let Some(value) = history.get_mut(*field) {
                *value = if *field == "dns" { json!({"query_truncated": true}) } else { json!({}) };
                omitted.push(*field);
                changed = true;
            }
        }
        if changed {
            page["history_truncated"] = json!(true);
            page["history_omitted_sections"] = json!(omitted);
            if json_fits_within(&page, RESULT_LIMIT) {
                return page;
            }
        }
    }
    // Preserve the flow page and explicit history state even if future store
    // versions grow additional detail outside the known sections.
    page["consumer"]["persistent"] = Value::Null;
    page["history_truncated"] = json!(true);
    page["history_omitted_sections"] = json!(["persistent"]);
    if json_fits_within(&page, RESULT_LIMIT) {
        return page;
    }
    // The VPP flow page itself is fixed-size (16 entries).
    json!({
        "schema": page["schema"], "capture_state": page["capture_state"],
        "persistent_history": page["persistent_history"],
        "current_flows": page["current_flows"],
        "history_truncated": true, "history_omitted_sections": ["consumer"],
    })
}

pub fn query_saved_observations(store: &Path) -> ControlResult {
    Ok(bound_observations(saved_observation_page_value(store)))
}

pub fn query_saved_activity_page(
    store: &Path,
    params: &sakamoto_control_ipc::ActivityPageParams,
) -> ControlResult {
    match crate::observation_store::ObservationStore::query_saved_activity_page(store, params) {
        Ok(page) => serde_json::to_value(page)
            .map_err(|error| ControlError::new("internal_error", error.to_string())),
        Err(error) if error == "observation_history_unavailable" => serde_json::to_value(
            sakamoto_control_ipc::ActivityPageResponse {
                schema: 1,
                source: "unavailable".into(),
                kind: params.kind,
                keyword: params.keyword.as_deref().unwrap_or("").trim().to_owned(),
                offset: params.offset,
                limit: params
                    .limit
                    .clamp(1, sakamoto_control_ipc::MAX_ACTIVITY_PAGE_LIMIT),
                total: 0,
                has_more: false,
                items: Vec::new(),
                error: None,
            },
        )
        .map_err(|err| ControlError::new("internal_error", err.to_string())),
        Err(error) => Err(ControlError::new("observation_query_failed", error)),
    }
}

pub fn dispatch_management(
    request: ControlRequest,
    core: Option<&mut ProductCore>,
    store: &Path,
) -> ControlResult {
    use ControlRequest::*;
    let parse_json = |text: String| {
        serde_json::from_str(&text)
            .map_err(|error| ControlError::new("internal_error", error.to_string()))
    };
    if let Observations(params) = request {
        let cursor = params.cursor;
        return match core {
            Some(core) if cursor != 0 => core.query_live_flows(cursor)
                .map(|page| json!({"schema": 1, "current_flows":page.json()}))
                .map_err(|error| ControlError::new("observation_query_failed",
                    format!("VPP flow query failed (native code {})", error.code().raw()))),
            Some(core) => Ok(bound_observations(core.observation_page_value(cursor))),
            None => query_saved_observations(store),
        };
    }
    if let ActivityPage(params) = request {
        if let Some(core) = core {
            if let Some(Ok(page)) = core.activity_page(params.clone()) {
                return serde_json::to_value(page)
                    .map_err(|error| ControlError::new("internal_error", error.to_string()));
            }
        }
        return query_saved_activity_page(store, &params);
    }
    let core = core.ok_or_else(|| {
        ControlError::new(
            "management_unavailable",
            "rules require an active Product Core session",
        )
    })?;
    let mut config = RuleConfigRequest::boxed();
    match request {
        RulesExport => return parse_json(core.rule_import_json(None, 0)),
        RulesImport {
            expected_saved_revision,
            document,
        } => {
            return parse_json(
                core.rule_import_json(Some(&document.to_string()), expected_saved_revision),
            )
        }
        RulesClear {
            expected_saved_revision,
        } => {
            config.operation = sakamoto_control_ipc::RULE_CONFIG_OP_REPLACE_ALL;
            config.expected_saved_revision = expected_saved_revision;
        }
        RulesSetDns {
            expected_saved_revision,
            enabled,
            address,
            port,
        } => {
            config.operation = sakamoto_control_ipc::RULE_CONFIG_OP_DNS_UPSTREAM;
            config.expected_saved_revision = expected_saved_revision;
            let validated = sakamoto_control_ipc::validate_dns_upstream_params(
                enabled,
                address.as_deref(),
                port,
            )
            .map_err(|msg| ControlError::new("invalid_argument", msg))?;
            if let Some(ip_str) = validated.address.as_deref().filter(|_| validated.enabled) {
                let ip: IpAddr = ip_str.parse().map_err(|_| {
                    ControlError::new(
                        "invalid_argument",
                        "enabled DNS requires an IPv4 or IPv6 address",
                    )
                })?;
                config.dns.enabled = 1;
                config.dns.port = u32::from(validated.port);
                match ip {
                    IpAddr::V4(v4) => {
                        config.dns.family = sakamoto_control_ipc::IpFamily::V4.raw();
                        config.dns.address[..4].copy_from_slice(&v4.octets());
                    }
                    IpAddr::V6(v6) => {
                        config.dns.family = sakamoto_control_ipc::IpFamily::V6.raw();
                        config.dns.address = v6.octets();
                    }
                }
            }
        }
        RulesSetNetworkGate {
            expected_saved_revision,
            uid,
            network_context,
            blocked,
        } => {
            let gate = sakamoto_control_ipc::DirectRuleFields::network_gate(
                uid,
                network_context,
                blocked,
            )
            .map_err(|msg| ControlError::new("invalid_argument", msg))?;
            let binary = gate
                .to_binary()
                .map_err(|msg| ControlError::new("invalid_argument", msg))?;
            config.operation = sakamoto_control_ipc::RULE_CONFIG_OP_NETWORK_DISABLE;
            config.expected_saved_revision = expected_saved_revision;
            config.count = 1;
            config.rules[0] = DirectRule::from_binary(binary);
        }
        _ => {
            return Err(ControlError::new(
                "unknown_method",
                "not a management request",
            ))
        }
    }
    let status = core.rule_config_boxed(&config).map_err(|error| {
        ControlError::new(
            "rule_request_failed",
            format!(
                "VPP request failed (native code {}); query saved state before retrying",
                error.code().raw()
            ),
        )
    })?;
    let reply = sakamoto_control_ipc::RulesMutationReply {
        stage: None,
        code: None,
        error: None,
        generation: status.generation,
        saved_revision: status.saved_revision,
        active_revision: status.active_revision,
        result: status.result,
        save_error: status.save_error,
        compile_error: status.compile_error,
        error_index: status.error_index,
        compiler_status: status.compiler_status,
        saved_rule_count: status.count,
        active_rule_count: status.active_count,
        dns: Some(sakamoto_control_ipc::DnsEndpointState::from_vpp_raw(
            status.dns.enabled,
            status.dns.family,
            status.dns.address,
            status.dns.port,
        )),
        active_dns: Some(sakamoto_control_ipc::DnsEndpointState::from_vpp_raw(
            status.active_dns.enabled,
            status.active_dns.family,
            status.active_dns.address,
            status.active_dns.port,
        )),
    };
    serde_json::to_value(reply)
        .map_err(|error| ControlError::new("internal_error", error.to_string()))
}

const MAX_CLIENTS: usize = 16;
const POLL: Duration = Duration::from_millis(20);
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const DRAIN_LIMIT: Duration = Duration::from_secs(2);

#[repr(C)]
struct PeerCredentials {
    pid: c_int,
    uid: u32,
    gid: u32,
}

unsafe extern "C" {
    fn geteuid() -> u32;
    fn getsockopt(
        fd: c_int,
        level: c_int,
        option: c_int,
        out: *mut PeerCredentials,
        len: *mut u32,
    ) -> c_int;
}

fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    const SOL_SOCKET: c_int = 1;
    const SO_PEERCRED: c_int = 17;
    let mut peer = PeerCredentials {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let expected_len = size_of::<PeerCredentials>() as u32;
    let mut len = expected_len;
    if unsafe {
        getsockopt(
            stream.as_raw_fd(),
            SOL_SOCKET,
            SO_PEERCRED,
            &mut peer,
            &mut len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if len != expected_len || peer.pid <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SO_PEERCRED reply",
        ));
    }
    Ok(peer.uid)
}

#[derive(Clone)]
struct Directory(Arc<File>);

fn syscall(result: c_int) -> io::Result<c_int> {
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) }
}

impl Directory {
    const FLAGS: c_int = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    const SEARCH_FLAGS: c_int = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

    fn fd(&self) -> c_int {
        self.0.as_raw_fd()
    }

    fn open_at(&self, name: &CStr, flags: c_int) -> io::Result<File> {
        let fd = syscall(unsafe { libc::openat(self.fd(), name.as_ptr(), flags, 0o600) })?;
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn mkdir(&self, name: &CStr) -> io::Result<()> {
        syscall(unsafe { libc::mkdirat(self.fd(), name.as_ptr(), 0o700) }).map(|_| ())
    }

    fn unlink(&self, name: &CStr, flags: c_int) -> io::Result<()> {
        syscall(unsafe { libc::unlinkat(self.fd(), name.as_ptr(), flags) }).map(|_| ())
    }

    fn metadata_at(&self, name: &CStr) -> io::Result<Metadata> {
        self.open_at(name, libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW)?.metadata()
    }

    // bind(2) and connect(2) have no *at variant. Use the pinned directory.
    fn socket_path(&self, name: &CStr) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.fd()))
            .join(OsStr::from_bytes(name.to_bytes()))
    }

    fn open_parent(path: &Path, owner: u32) -> io::Result<Self> {
        // Android app domains may search / but cannot open it for reading.
        let root = syscall(unsafe { libc::open(c"/".as_ptr(), Self::SEARCH_FLAGS) })?;
        let mut directory = Self(Arc::new(unsafe { File::from_raw_fd(root) }));
        let mut components = path.components().peekable();
        if components.next() != Some(Component::RootDir) || components.peek().is_none() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput,
                "control socket requires a dedicated parent directory"));
        }
        let mut traversed = PathBuf::from("/");
        while let Some(component) = components.next() {
            let final_parent = components.peek().is_none();
            let flags = if final_parent { Self::FLAGS } else { Self::SEARCH_FLAGS };
            let Component::Normal(component) = component else {
                return Err(io::Error::from(io::ErrorKind::InvalidInput));
            };
            traversed.push(component);
            let name = CString::new(component.as_bytes())?;
            let child = match directory.open_at(&name, flags) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    match directory.mkdir(&name) {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                        Err(error) => return Err(error),
                    }
                    directory.open_at(&name, flags)?
                }
                result => result?,
            };
            let metadata = child.metadata()?;
            let mode = metadata.mode();
            // The root-owned sticky /tmp protects entries from other UIDs.
            let sticky_tmp = traversed == Path::new("/tmp")
                && metadata.uid() == 0 && mode & libc::S_ISVTX != 0;
            // Android's per-UID data groups and the system:system data
            // ancestors can be group-writable without granting other UIDs
            // write access. Never allow other-write or an arbitrary group.
            let android_data = cfg!(target_os = "android")
                && traversed.starts_with("/data") && mode & 0o002 == 0
                && ((metadata.uid() == 1000 && metadata.gid() == 1000)
                    || (owner >= 10_000 && metadata.uid() == owner && metadata.gid() == owner));
            let trusted = if final_parent {
                metadata.uid() == owner && mode & 0o026 == 0
            } else {
                sticky_tmp || android_data
                    || (metadata.uid() == 0 || metadata.uid() == owner) && mode & 0o022 == 0
            };
            if !trusted {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied,
                    format!("untrusted control socket directory: {}", traversed.display())));
            }
            directory = Self(Arc::new(child));
        }
        Ok(directory)
    }

    fn remove_socket(&self, name: &CStr, expected: (u64, u64)) {
        if let Ok(metadata) = self.metadata_at(name) {
            if metadata.file_type().is_socket() && identity(&metadata) == expected {
                if let Err(error) = self.unlink(name, 0) {
                    eprintln!("control IPC: cannot remove {name:?}: {error}");
                }
            }
        }
    }
}

struct BoundSocket {
    listener: UnixListener,
    path: PathBuf,
    parent: Directory,
    name: CString,
    identity: (u64, u64),
    peer: u32,
    _lock: File,
}

fn identity(metadata: &Metadata) -> (u64, u64) {
    (metadata.dev(), metadata.ino())
}

impl Drop for BoundSocket {
    fn drop(&mut self) {
        self.parent.remove_socket(&self.name, self.identity);
    }
}

struct PrivateStage {
    parent: Directory,
    name: CString,
    directory: Directory,
}

impl Drop for PrivateStage {
    fn drop(&mut self) {
        let _ = self.directory.unlink(c"s", 0);
        let _ = self.parent.unlink(&self.name, libc::AT_REMOVEDIR);
    }
}

impl BoundSocket {
    fn bind(parent: Directory, path: PathBuf, uid: u32) -> io::Result<Self> {
        if path.as_os_str().as_bytes().len() >= 108 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput, "Unix control socket path is too long",
            ));
        }
        static NEXT_STAGE: AtomicU32 = AtomicU32::new(0);
        let name = path.file_name().ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        let mut lock_name = name.to_os_string();
        lock_name.push(".lock");
        let lock = parent.open_at(&CString::new(lock_name.as_bytes())?,
            libc::O_WRONLY | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)?;
        if !lock.metadata()?.is_file() {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        lock.try_lock().map_err(io::Error::from)?;
        let name = CString::new(name.as_bytes())?;
        match parent.metadata_at(&name) {
            Ok(meta) if meta.file_type().is_socket() && meta.uid() == uid => {
                match connect_socket(&parent.socket_path(&name), POLL) {
                    Err(error) if error.kind() == io::ErrorKind::ConnectionRefused =>
                        parent.remove_socket(&name, identity(&meta)),
                    _ => return Err(io::Error::new(io::ErrorKind::AddrInUse,
                            "control socket is live or cannot be probed")),
                }
            }
            Ok(_) => return Err(io::Error::new(io::ErrorKind::AlreadyExists,
                    "control socket path is occupied by a different file or owner")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let stage = loop {
            let n = NEXT_STAGE.fetch_add(1, Ordering::Relaxed);
            let name = CString::new(format!(".{:x}.{n:x}", std::process::id())).unwrap();
            match parent.mkdir(&name) {
                Ok(()) => {
                    let directory = Directory(Arc::new(parent.open_at(&name, Directory::FLAGS)?));
                    break PrivateStage { parent: parent.clone(), name, directory };
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        };
        let listener = UnixListener::bind(stage.directory.socket_path(c"s"))?;
        listener.set_nonblocking(true)?;
        syscall(unsafe { libc::fchmodat(stage.directory.fd(), c"s".as_ptr(), 0o600, 0) })?;
        if uid != unsafe { geteuid() } {
            syscall(unsafe { libc::fchownat(stage.directory.fd(), c"s".as_ptr(), uid, !0, 0) })?;
        }
        let inode = identity(&stage.directory.metadata_at(c"s")?);
        syscall(unsafe {
            libc::renameat2(stage.directory.fd(), c"s".as_ptr(), parent.fd(), name.as_ptr(),
                libc::RENAME_NOREPLACE as _)
        })?;
        Ok(Self { listener, path, parent, name, identity: inode, peer: uid, _lock: lock })
    }
}

/// Additional Linux UIDs use separate owner-only endpoints; Unix DAC cannot
/// grant multiple unprivileged UIDs access to a single mode-0600 socket.
pub fn uid_socket_path(path: &Path, uid: u32) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".uid-{uid}"));
    PathBuf::from(name)
}

pub struct ControlServer {
    stopping: Arc<AtomicBool>,
    accept: Option<JoinHandle<bool>>,
}

type Dispatcher = dyn Fn(ControlRequest) -> ControlResult + Send + Sync;

impl ControlServer {
    pub fn bind(
        path: &Path,
        backend: &str,
        allowed_uids: &[u32],
        dispatch: impl Fn(ControlRequest) -> ControlResult + Send + Sync + 'static,
    ) -> io::Result<Self> {
        let owner = unsafe { geteuid() };
        let path = std::path::absolute(path)?;
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        let mut extra: Vec<_> = allowed_uids
            .iter()
            .copied()
            .filter(|uid| *uid != owner)
            .collect();
        extra.sort_unstable();
        extra.dedup();
        if owner != 0 {
            extra.clear();
        }
        let directory = Directory::open_parent(parent, owner)?;
        let mut listeners = vec![BoundSocket::bind(directory.clone(), path.clone(), owner)?];
        for uid in extra.iter().copied() {
            listeners.push(BoundSocket::bind(directory.clone(), uid_socket_path(&path, uid), uid)?);
        }
        if !extra.is_empty() {
            syscall(unsafe { libc::fchmod(directory.fd(), 0o711) })?;
        }
        let allowed = if allowed_uids.is_empty() { vec![owner] } else { allowed_uids.to_vec() };
        let stopping = Arc::new(AtomicBool::new(false));
        let health = Health {
            protocol_version: PROTOCOL_VERSION,
            backend: backend.into(),
            server_pid: std::process::id(),
        };
        let accept = {
            let stopping = stopping.clone();
            let dispatch: Arc<Dispatcher> = Arc::new(dispatch);
            thread::Builder::new()
                .name("control-accept".into())
                .spawn(move || accept_loop(listeners, owner, allowed, stopping, health, dispatch))?
        };
        Ok(Self {
            stopping,
            accept: Some(accept),
        })
    }

    /// Stop admission and join every worker before returning. Hosts must
    /// unblock pending dispatches before calling this (Linux closes the
    /// queue, Android marks the service stopping or superseded).
    pub fn shutdown(&mut self) -> bool {
        self.stopping.store(true, Ordering::SeqCst);
        if let Some(accept) = self.accept.take() {
            accept.thread().unpark();
            return accept.join().unwrap_or(false);
        }
        true
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn permits_peer(peer_uid: u32, owner_uid: u32, endpoint_uid: u32, allowed: &[u32]) -> bool {
    allowed.contains(&peer_uid) && (peer_uid == owner_uid || peer_uid == endpoint_uid)
}

fn accept_loop(
    listeners: Vec<BoundSocket>,
    owner: u32,
    allowed: Vec<u32>,
    stopping: Arc<AtomicBool>,
    health: Health,
    dispatch: Arc<Dispatcher>,
) -> bool {
    let mut workers = Workers::new(stopping.clone());
    while !stopping.load(Ordering::Acquire) {
        workers.reap();
        let mut admitted = false;
        for socket in &listeners {
            let stream = match socket.listener.accept() {
                Ok((stream, _)) => stream,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue
                }
                Err(error) => {
                    eprintln!("control IPC: accept {}: {error}", socket.path.display());
                    continue;
                }
            };
            admitted = true;
            let authorized = match peer_uid(&stream) {
                Ok(uid) if permits_peer(uid, owner, socket.peer, &allowed) => true,
                Ok(uid) => {
                    eprintln!(
                        "control IPC: rejected peer UID {uid} on {}",
                        socket.path.display()
                    );
                    false
                }
                Err(error) => {
                    eprintln!("control IPC: rejected peer without credentials: {error}");
                    continue;
                }
            };
            if workers.handles.len() == MAX_CLIENTS || stopping.load(Ordering::Acquire) {
                continue;
            }
            let watch = match stream.try_clone() {
                Ok(clone) => clone,
                Err(error) => {
                    eprintln!("control IPC: clone stream: {error}");
                    continue;
                }
            };
            let dispatch = dispatch.clone();
            let health = health.clone();
            let stopping = stopping.clone();
            let active = Arc::new(AtomicBool::new(false));
            let dispatch_active = active.clone();
            match thread::Builder::new()
                .name("control-client".into())
                .spawn(move || {
                    serve_client(stream, authorized, &stopping, &dispatch_active, &health, &*dispatch)
                }) {
                Ok(handle) => workers.handles.push(Worker {
                    stream: watch,
                    handle,
                    active,
                }),
                Err(error) => eprintln!("control IPC: spawn worker: {error}"),
            }
        }
        if !admitted {
            thread::park_timeout(POLL);
        }
    }
    // Drop workers before releasing the bound sockets.
    drop(workers);
    drop(listeners);
    true
}

struct Worker {
    stream: UnixStream,
    handle: JoinHandle<()>,
    active: Arc<AtomicBool>,
}

// A worker can be borrowing an Android JNI owner. Dropping its JoinHandle
// would detach it, even if the accept thread itself is unwinding.
struct Workers {
    stopping: Arc<AtomicBool>,
    handles: Vec<Worker>,
}

impl Workers {
    fn new(stopping: Arc<AtomicBool>) -> Self {
        Self { stopping, handles: Vec::with_capacity(MAX_CLIENTS) }
    }

    fn reap(&mut self) {
        let mut n = 0;
        while n < self.handles.len() {
            if self.handles[n].handle.is_finished() {
                let worker = self.handles.swap_remove(n);
                if worker.handle.join().is_err() {
                    eprintln!("control IPC: worker failed");
                }
            } else {
                n += 1;
            }
        }
    }
}

impl Drop for Workers {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::SeqCst);
        for worker in &self.handles {
            if !worker.active.load(Ordering::SeqCst) {
                let _ = worker.stream.shutdown(Shutdown::Both);
            }
        }
        let deadline = Instant::now() + DRAIN_LIMIT;
        while !self.handles.is_empty() {
            self.reap();
            let remaining = deadline.saturating_duration_since(Instant::now());
            if self.handles.is_empty() || remaining.is_zero() {
                break;
            }
            thread::park_timeout(remaining.min(POLL));
        }
        // Close all remaining transports before blocking on any callback.
        for worker in &self.handles {
            let _ = worker.stream.shutdown(Shutdown::Both);
        }
        for worker in self.handles.drain(..) {
            let _ = worker.handle.join();
        }
    }
}

fn envelope(result: ControlResult) -> ResponseFrame {
    ResponseFrame {
        protocol_version: PROTOCOL_VERSION,
        response: result.into(),
    }
}

fn serve_client(
    stream: UnixStream,
    authorized: bool,
    stopping: &AtomicBool,
    active: &AtomicBool,
    health: &Health,
    dispatch: &Dispatcher,
) {
    let Ok(input) = stream.try_clone() else {
        return;
    };
    let mut reader = SocketFrameReader::new(input);
    if !authorized {
        // Consume one bounded frame without decoding it. This lets a standard
        // client read the rejection without racing a close on unread data.
        if matches!(reader.read(IO_TIMEOUT), Ok(Some(_))) {
            let error = ControlError::new("unauthorized", "peer UID is not allowed");
            let _ = write_socket_frame(&stream, IO_TIMEOUT, &envelope(Err(error)));
        }
        return;
    }
    while !stopping.load(Ordering::Acquire) {
        let input = match reader.read(IO_TIMEOUT) {
            Ok(Some(input)) => input,
            Ok(None) | Err(FrameError::Io(_)) => return,
            Err(error) => {
                let code = if matches!(error, FrameError::TooLarge) {
                    "frame_too_large"
                } else {
                    "invalid_frame"
                };
                let _ = write_socket_frame(
                    &stream,
                    IO_TIMEOUT,
                    &envelope(Err(ControlError::new(code, error.to_string()))),
                );
                return;
            }
        };
        // Publish the in-flight marker before the final admission check.
        // Shutdown either closes an idle stream or gives this reply time to finish.
        active.store(true, Ordering::SeqCst);
        if stopping.load(Ordering::SeqCst) {
            return;
        }
        let result = decode_request(&input).and_then(|request| match request {
            ControlRequest::Ping => Ok(json!(health)),
            request => std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| dispatch(request)))
                .unwrap_or_else(|_| {
                    Err(ControlError::new(
                        "internal_error",
                        "control backend failed",
                    ))
                }),
        });
        match write_socket_frame(&stream, IO_TIMEOUT, &envelope(result)) {
            Ok(()) => active.store(false, Ordering::SeqCst),
            Err(FrameError::TooLarge) => {
                let error =
                    ControlError::new("frame_too_large", "control reply exceeds the frame limit");
                let _ = write_socket_frame(&stream, IO_TIMEOUT, &envelope(Err(error)));
                return;
            }
            Err(_) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actual_kernel_credentials_are_matched_to_this_endpoint() {
        let (client, server) = UnixStream::pair().unwrap();
        let credential = peer_uid(&server).unwrap();
        let owner = unsafe { geteuid() };
        assert_eq!(credential, owner);
        assert!(permits_peer(credential, owner, owner, &[owner]));
        assert!(!permits_peer(credential, owner, owner, &[owner.wrapping_add(1)]));
        assert!(!permits_peer(credential, owner.wrapping_add(1), owner.wrapping_add(2), &[owner]));
        drop(client);
    }

    #[test]
    fn accept_unwind_joins_worker_before_shutdown_returns() {
        use std::{io::Read, sync::mpsc};

        let stopping = Arc::new(AtomicBool::new(false));
        let (mut client, stream) = UnixStream::pair().unwrap();
        client.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
        let (release, blocked) = mpsc::channel();
        let exited = Arc::new(AtomicBool::new(false));
        let worker_exited = exited.clone();
        let mut accept_side = Workers::new(stopping.clone());
        accept_side.handles.push(Worker {
            stream,
            active: Arc::new(AtomicBool::new(true)),
            handle: thread::spawn(move || {
                let _ = blocked.recv();
                worker_exited.store(true, Ordering::SeqCst);
            }),
        });
        let accept = thread::spawn(move || -> bool {
            let _workers = accept_side;
            panic!("test accept unwind");
        });
        let mut server = ControlServer { stopping, accept: Some(accept) };
        let (done, shutdown) = mpsc::channel();
        let join = thread::spawn(move || done.send(server.shutdown()).unwrap());
        // When the drain expires, Drop closes the transport but still waits
        // for the active callback to release its owner.
        let mut buf = [0];
        let closed = client.read(&mut buf);
        let completed_early = shutdown.try_recv();
        release.send(()).unwrap();
        assert_eq!(closed.unwrap(), 0);
        assert_eq!(completed_early, Err(mpsc::TryRecvError::Empty));
        assert!(!shutdown.recv_timeout(IO_TIMEOUT).unwrap());
        join.join().unwrap();
        assert!(exited.load(Ordering::SeqCst));
    }

    #[test]
    fn oversized_history_leaves_a_decodable_observation_page() {
        let flows = json!({"entries": [], "done": false, "next_cursor": 256});
        let page = json!({
            "schema": 1, "current_flows": flows, "capture_state": "running",
            "consumer": {"query_fresh": true, "persistent": {
                "packets": [7, 2], "hour_windows": {"long": "文".repeat(MAX_FRAME_BYTES / 2)},
                "recent": {"preserved": true}
            }},
        });
        assert!(serde_json::to_vec(&page).unwrap().len() > MAX_FRAME_BYTES);
        let mut wire = Vec::new();
        sakamoto_control_ipc::write_frame(&mut wire, &envelope(Ok(bound_observations(page))))
            .unwrap();
        assert!(wire.len() <= MAX_FRAME_BYTES + 1);
        let reply: Value = serde_json::from_slice(&wire).unwrap();
        let result = &reply["result"];
        assert_eq!(result["current_flows"], flows);
        assert_eq!(result["consumer"]["persistent"]["packets"], json!([7, 2]));
        assert_eq!(result["consumer"]["persistent"]["recent"]["preserved"], true);
        assert_eq!(result["history_truncated"], true);
        assert_eq!(result["history_omitted_sections"], json!(["hour_windows"]));
    }

    #[test]
    fn bounded_counting_writer_matches_to_vec_boundary_and_multibyte_utf8() {
        let value = json!({
            "ascii": "hello",
            "utf8": "日本語🚀测试",
            "nested": [1, 2, 3, {"key": "文".repeat(128)}]
        });
        let exact_len = serde_json::to_vec(&value).unwrap().len();
        assert!(json_fits_within(&value, exact_len));
        assert!(json_fits_within(&value, exact_len + 1));
        assert!(!json_fits_within(&value, exact_len - 1));
        assert!(!json_fits_within(&value, 0));
    }

    #[test]
    fn bound_observations_preserves_omission_order_dns_persistent_and_consumer_fallbacks() {
        // 1. Multi-section omission order through dns (using multi-byte UTF-8).
        let huge = "文".repeat(MAX_FRAME_BYTES / 3);
        let page = json!({
            "schema": 1,
            "capture_state": "running",
            "persistent_history": true,
            "current_flows": {"entries": [], "done": true, "next_cursor": 0},
            "consumer": {
                "persistent": {
                    "day_windows": {"blob": huge},
                    "recent": {"blob": "漢".repeat(MAX_FRAME_BYTES / 3)},
                    "dns": {"blob": "字".repeat(MAX_FRAME_BYTES / 3)},
                    "packets": [9, 4]
                }
            }
        });
        let bounded = bound_observations(page);
        assert_eq!(bounded["history_truncated"], true);
        assert_eq!(
            bounded["history_omitted_sections"],
            json!(["day_windows", "recent", "dns"])
        );
        assert_eq!(bounded["consumer"]["persistent"]["day_windows"], json!({}));
        assert_eq!(bounded["consumer"]["persistent"]["recent"], json!({}));
        assert_eq!(
            bounded["consumer"]["persistent"]["dns"],
            json!({"query_truncated": true})
        );
        assert_eq!(bounded["consumer"]["persistent"]["packets"], json!([9, 4]));
        assert!(serde_json::to_vec(&bounded).unwrap().len() <= MAX_FRAME_BYTES - 256);

        // 2. Unknown huge section inside persistent falls back to persistent = null.
        let unknown_persistent = json!({
            "schema": 1,
            "capture_state": "running",
            "persistent_history": true,
            "current_flows": {"entries": [], "done": true, "next_cursor": 0},
            "consumer": {
                "persistent": {
                    "future_section": "x".repeat(MAX_FRAME_BYTES)
                }
            }
        });
        let bounded_persistent = bound_observations(unknown_persistent);
        assert_eq!(bounded_persistent["consumer"]["persistent"], Value::Null);
        assert_eq!(bounded_persistent["history_truncated"], true);
        assert_eq!(
            bounded_persistent["history_omitted_sections"],
            json!(["persistent"])
        );
        assert!(serde_json::to_vec(&bounded_persistent).unwrap().len() <= MAX_FRAME_BYTES - 256);

        // 3. Huge non-persistent consumer payload falls back to minimal consumer omission.
        let huge_consumer = json!({
            "schema": 1,
            "capture_state": "running",
            "persistent_history": true,
            "current_flows": {"entries": [], "done": true, "next_cursor": 16},
            "consumer": {
                "overview": "y".repeat(MAX_FRAME_BYTES),
                "persistent": null
            }
        });
        let bounded_consumer = bound_observations(huge_consumer);
        assert_eq!(bounded_consumer["history_truncated"], true);
        assert_eq!(
            bounded_consumer["history_omitted_sections"],
            json!(["consumer"])
        );
        assert_eq!(bounded_consumer["current_flows"]["next_cursor"], 16);
        assert!(bounded_consumer.get("consumer").is_none());
    }

    #[test]
    fn dispatch_management_observations_handles_live_nonzero_cursor_and_offline_corrupt_store() {
        let root = std::env::temp_dir().join(format!(
            "sakamoto-ctrl-obs-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        // Offline missing store
        let missing = root.join("missing.json");
        let res = dispatch_management(
            ControlRequest::Observations(sakamoto_control_ipc::ObservationsQueryParams {
                cursor: 0,
            }),
            None,
            &missing,
        )
        .expect("offline missing observations");
        let expected: Value =
            serde_json::from_str(&crate::observation::saved_observation_page_json(&missing))
                .unwrap();
        assert_eq!(res, bound_observations(expected));

        // Offline corrupt store
        let corrupt = root.join("corrupt.json");
        std::fs::write(&corrupt, b"corrupt-bytes").unwrap();
        let res = dispatch_management(
            ControlRequest::Observations(sakamoto_control_ipc::ObservationsQueryParams {
                cursor: 0,
            }),
            None,
            &corrupt,
        )
        .expect("offline corrupt observations");
        assert_eq!(res["error"], "history_query_failed");
        assert_eq!(res["consumer"]["query_fresh"], false);

        // Live path with cursor = 0 matches observation_page_json(0)
        let mut core = ProductCore::disconnected_for_test(4);
        let live_page0 = dispatch_management(
            ControlRequest::Observations(sakamoto_control_ipc::ObservationsQueryParams {
                cursor: 0,
            }),
            Some(&mut core),
            &missing,
        )
        .expect("live page 0");
        let expected_page0: Value = serde_json::from_str(&core.observation_page_json(0)).unwrap();
        assert_eq!(live_page0, bound_observations(expected_page0));

        // Live path with non-zero cursor returns observation_query_failed when disconnected
        let err = dispatch_management(
            ControlRequest::Observations(sakamoto_control_ipc::ObservationsQueryParams {
                cursor: 32,
            }),
            Some(&mut core),
            &missing,
        )
        .unwrap_err();
        assert_eq!(err.code, "observation_query_failed");

        let _ = std::fs::remove_dir_all(&root);
    }
}
