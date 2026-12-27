//! Trusted local endpoint lifecycle and bounded request workers.
use super::{SocketFrameReader, connect_socket, write_socket_frame};
use crate::{
    ControlError, ControlRequest, FrameError, Health, PROTOCOL_VERSION, ResponseFrame,
    decode_request,
};
use serde_json::{Value, json};
use std::ffi::{CStr, CString, OsStr, c_int};
use std::fs::{File, Metadata};
use std::io;
use std::net::Shutdown;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

type ControlResult = Result<Value, ControlError>;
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
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

impl Directory {
    const FLAGS: c_int = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    const SEARCH_FLAGS: c_int =
        libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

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
        self.open_at(name, libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW)?
            .metadata()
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
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "control socket requires a dedicated parent directory",
            ));
        }
        let mut traversed = PathBuf::from("/");
        while let Some(component) = components.next() {
            let final_parent = components.peek().is_none();
            let flags = if final_parent {
                Self::FLAGS
            } else {
                Self::SEARCH_FLAGS
            };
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
            let sticky_tmp =
                traversed == Path::new("/tmp") && metadata.uid() == 0 && mode & libc::S_ISVTX != 0;
            // Android's per-UID data groups and the system:system data
            // ancestors can be group-writable without granting other UIDs
            // write access. Never allow other-write or an arbitrary group.
            let android_data = cfg!(target_os = "android")
                && traversed.starts_with("/data")
                && mode & 0o002 == 0
                && ((metadata.uid() == 1000 && metadata.gid() == 1000)
                    || (owner >= 10_000 && metadata.uid() == owner && metadata.gid() == owner));
            let trusted = if final_parent {
                metadata.uid() == owner && mode & 0o026 == 0
            } else {
                sticky_tmp
                    || android_data
                    || (metadata.uid() == 0 || metadata.uid() == owner) && mode & 0o022 == 0
            };
            if !trusted {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "untrusted control socket directory: {}",
                        traversed.display()
                    ),
                ));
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
                io::ErrorKind::InvalidInput,
                "Unix control socket path is too long",
            ));
        }
        static NEXT_STAGE: AtomicU32 = AtomicU32::new(0);
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        let mut lock_name = name.to_os_string();
        lock_name.push(".lock");
        let lock = parent.open_at(
            &CString::new(lock_name.as_bytes())?,
            libc::O_WRONLY | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )?;
        if !lock.metadata()?.is_file() {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        lock.try_lock().map_err(io::Error::from)?;
        let name = CString::new(name.as_bytes())?;
        match parent.metadata_at(&name) {
            Ok(meta) if meta.file_type().is_socket() && meta.uid() == uid => {
                match connect_socket(&parent.socket_path(&name), POLL) {
                    Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                        parent.remove_socket(&name, identity(&meta))
                    }
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::AddrInUse,
                            "control socket is live or cannot be probed",
                        ));
                    }
                }
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "control socket path is occupied by a different file or owner",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let stage = loop {
            let n = NEXT_STAGE.fetch_add(1, Ordering::Relaxed);
            let name = CString::new(format!(".{:x}.{n:x}", std::process::id())).unwrap();
            match parent.mkdir(&name) {
                Ok(()) => {
                    let directory = Directory(Arc::new(parent.open_at(&name, Directory::FLAGS)?));
                    break PrivateStage {
                        parent: parent.clone(),
                        name,
                        directory,
                    };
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
            libc::renameat2(
                stage.directory.fd(),
                c"s".as_ptr(),
                parent.fd(),
                name.as_ptr(),
                libc::RENAME_NOREPLACE as _,
            )
        })?;
        Ok(Self {
            listener,
            path,
            parent,
            name,
            identity: inode,
            peer: uid,
            _lock: lock,
        })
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
            listeners.push(BoundSocket::bind(
                directory.clone(),
                uid_socket_path(&path, uid),
                uid,
            )?);
        }
        if !extra.is_empty() {
            syscall(unsafe { libc::fchmod(directory.fd(), 0o711) })?;
        }
        let allowed = if allowed_uids.is_empty() {
            vec![owner]
        } else {
            allowed_uids.to_vec()
        };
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

fn encode_static_rejection_frame(code: &str, message: &str) -> Vec<u8> {
    let mut framed = Vec::new();
    let _ = crate::protocol::write_frame(
        &mut framed,
        &envelope(Err(ControlError::new(code, message))),
    );
    framed
}

fn try_write_rejection_nonblocking(mut stream: UnixStream, framed: &[u8]) {
    if stream.set_nonblocking(true).is_ok() {
        let _ = io::Write::write(&mut stream, framed);
    }
    let _ = stream.shutdown(Shutdown::Write);
}

fn accept_loop(
    listeners: Vec<BoundSocket>,
    owner: u32,
    allowed: Vec<u32>,
    stopping: Arc<AtomicBool>,
    health: Health,
    dispatch: Arc<Dispatcher>,
) -> bool {
    let stopping_frame = encode_static_rejection_frame(
        "server_stopping",
        "control server is stopping",
    );
    let busy_frame = encode_static_rejection_frame(
        "server_busy",
        "control server at maximum concurrent clients",
    );
    let unauthorized_frame = encode_static_rejection_frame(
        "unauthorized",
        "peer UID is not allowed",
    );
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
                    continue;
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
            workers.reap();
            if stopping.load(Ordering::Acquire) {
                try_write_rejection_nonblocking(stream, &stopping_frame);
                continue;
            }
            if workers.handles.len() >= MAX_CLIENTS {
                // Gracefully reject with a single non-blocking write of a pre-serialized
                // frame so a slow/stalled peer can never block accept_loop.
                let frame = if authorized {
                    &busy_frame
                } else {
                    &unauthorized_frame
                };
                try_write_rejection_nonblocking(stream, frame);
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
                    serve_client(
                        stream,
                        authorized,
                        &stopping,
                        &dispatch_active,
                        &health,
                        &*dispatch,
                    )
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
        Self {
            stopping,
            handles: Vec::with_capacity(MAX_CLIENTS),
        }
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
        assert!(!permits_peer(
            credential,
            owner,
            owner,
            &[owner.wrapping_add(1)]
        ));
        assert!(!permits_peer(
            credential,
            owner.wrapping_add(1),
            owner.wrapping_add(2),
            &[owner]
        ));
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
        let mut server = ControlServer {
            stopping,
            accept: Some(accept),
        };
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
    fn max_clients_gracefully_rejects_with_server_busy_and_recovers() {
        use crate::transport::ClientError;
        use crate::ControlClient;
        use std::sync::Barrier;

        let dir = std::env::temp_dir().join(format!("skm-busy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock = dir.join("c.sock");

        let entered = Arc::new(Barrier::new(MAX_CLIENTS + 1));
        let release = Arc::new(Barrier::new(MAX_CLIENTS + 1));
        let entered_cb = entered.clone();
        let release_cb = release.clone();
        let gate_active = Arc::new(AtomicBool::new(true));
        let gate_cb = gate_active.clone();

        let owner = unsafe { geteuid() };
        let mut server = ControlServer::bind(
            &sock,
            "test-busy",
            &[owner],
            move |req| match req {
                ControlRequest::RulesExport => {
                    if gate_cb.load(Ordering::Acquire) {
                        entered_cb.wait();
                        release_cb.wait();
                    }
                    Ok(serde_json::json!({"ok": true}))
                }
                _ => Ok(serde_json::json!({"ok": true})),
            },
        )
        .unwrap();

        let mut holders = Vec::with_capacity(MAX_CLIENTS);
        for _ in 0..MAX_CLIENTS {
            let path = sock.clone();
            holders.push(thread::spawn(move || {
                let client = ControlClient::new(&path);
                let _ = client.rules_export();
            }));
        }
        // Wait until all MAX_CLIENTS worker slots are actively occupied.
        entered.wait();

        // Next client must receive an explicit remote `server_busy` error, not EOF.
        let overflow_client = ControlClient::new(&sock);
        let busy_err = overflow_client.ping().expect_err("expected server_busy");
        match busy_err {
            ClientError::Remote { code, .. } => assert_eq!(code, "server_busy"),
            other => panic!("expected ClientError::Remote(server_busy), got {other:?}"),
        }

        // Release all blocked workers and verify subsequent clients succeed.
        gate_active.store(false, Ordering::Release);
        release.wait();
        for h in holders {
            h.join().unwrap();
        }
        let health = overflow_client.ping().expect("server recovers after slots free");
        assert_eq!(health.backend, "test-busy");

        assert!(server.shutdown());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
