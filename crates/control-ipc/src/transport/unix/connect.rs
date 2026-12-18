//! Linux/Android nonblocking admission. std's UnixStream::connect can block
//! indefinitely on a full listen queue, so create the socket with the OS flags
//! and hand the connected descriptor straight back to std.
use std::ffi::c_int;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::{ffi::OsStrExt, net::UnixStream};
use std::path::Path;
use std::time::{Duration, Instant};

#[repr(C)]
struct UnixAddress {
    family: u16,
    path: [u8; 108],
}

unsafe extern "C" {
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn connect(fd: c_int, address: *const UnixAddress, len: u32) -> c_int;
}

pub(super) fn unix_connect(path: &Path, timeout: Duration) -> io::Result<UnixStream> {
    const AF_UNIX: c_int = 1;
    const SOCK_STREAM: c_int = 1;
    const SOCK_NONBLOCK: c_int = 0o4000;
    const SOCK_CLOEXEC: c_int = 0o2000000;
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.len() >= 108 || bytes.contains(&0) || timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid socket path or connect timeout",
        ));
    }
    let mut addr = UnixAddress {
        family: AF_UNIX as u16,
        path: [0; 108],
    };
    addr.path[..bytes.len()].copy_from_slice(bytes);
    let len = (size_of::<u16>() + bytes.len() + 1) as u32;
    let fd = unsafe { socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let start = Instant::now();
    loop {
        if unsafe { connect(fd.as_raw_fd(), &addr, len) } == 0 {
            let stream = UnixStream::from(fd);
            stream.set_nonblocking(false)?;
            return Ok(stream);
        }
        let error = io::Error::last_os_error();
        // Linux AF_UNIX returns EAGAIN for a full listen queue, without
        // initiating a connection; retry admission until the caller's deadline.
        if !matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        ) {
            return Err(error);
        }
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Unix socket admission timed out",
            ));
        }
        std::thread::sleep(remaining.min(Duration::from_millis(5)));
    }
}
