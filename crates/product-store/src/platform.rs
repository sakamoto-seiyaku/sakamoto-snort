//! Store filesystem and elapsed-time semantics, independent of SQLite's schema.
use std::fs::{DirBuilder, File, OpenOptions};
use std::io;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

pub(super) fn prepare_directory(path: &Path) -> io::Result<()> {
    let directory = parent(path);
    let mut builder = DirBuilder::new();
    builder.recursive(false);
    #[cfg(unix)]
    builder.mode(0o700);
    match builder.create(directory) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && directory.is_dir() => {}
        Err(e) => return Err(e),
    }
    sync_parent(directory)
}

#[cfg(unix)]
pub(super) fn sync_parent(path: &Path) -> io::Result<()> {
    File::open(parent(path))?.sync_all()
}

#[cfg(not(unix))]
pub(super) fn sync_parent(path: &Path) -> io::Result<()> {
    // No portable directory fsync. Validate the directory and rely on SQLite
    // for file durability and the application directory's inherited ACLs.
    if parent(path).metadata()?.is_dir() {
        Ok(())
    } else {
        Err(io::ErrorKind::NotADirectory.into())
    }
}

fn private_file() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    options.mode(0o600);
    options
}

pub(super) fn create_database(path: &Path) -> io::Result<()> {
    private_file().open(path).map(drop)
}

pub(super) fn lock_store(path: &Path, shared: bool) -> Result<Option<File>, String> {
    if shared {
        // Read-only views must never create or open `.lock` with O_CREAT|O_RDWR.
        let file = match OpenOptions::new().read(true).open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        file.try_lock_shared()
            .map_err(|_| "observation_store_busy")?;
        return Ok(Some(file));
    }
    let file = private_file()
        .read(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    // Nonblocking flock on Linux/Android. The store holds this handle until drop.
    file.try_lock().map_err(|_| "observation_store_busy")?;
    Ok(Some(file))
}

pub(super) use clock::{clock_id, uptime_us};

#[cfg(any(target_os = "linux", target_os = "android"))]
mod clock {
    #[repr(C)]
    struct BootTime {
        seconds: std::ffi::c_long,
        nanoseconds: std::ffi::c_long,
    }

    unsafe extern "C" {
        fn clock_gettime(clock: i32, time: *mut BootTime) -> i32;
    }

    pub(crate) fn clock_id(boot_count: Option<u32>) -> Option<String> {
        match boot_count {
            Some(count) => Some(format!("android-boot-count:{count}")),
            None => {
                let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
                Some(format!("linux-boot-id:{}", id.trim()))
            }
        }
    }

    pub(crate) fn uptime_us() -> Option<u64> {
        // Includes suspend, independent of UTC adjustments.
        const CLOCK_BOOTTIME: i32 = 7;
        let mut time = BootTime {
            seconds: 0,
            nanoseconds: 0,
        };
        // SAFETY: time is writable and has the platform timespec layout.
        if unsafe { clock_gettime(CLOCK_BOOTTIME, &mut time) } != 0
            || time.seconds < 0
            || !(0..1_000_000_000).contains(&time.nanoseconds)
        {
            return None;
        }
        (time.seconds as u64)
            .checked_mul(1_000_000)?
            .checked_add(time.nanoseconds as u64 / 1000)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod clock {
    use std::sync::LazyLock;
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    // Instant has no cross-process epoch. Reopens in this process share one
    // origin; after restart retention uses its guarded historical mapping.
    static ORIGIN: LazyLock<(Instant, SystemTime)> =
        LazyLock::new(|| (Instant::now(), SystemTime::now()));

    pub(crate) fn clock_id(boot_count: Option<u32>) -> Option<String> {
        let epoch = ORIGIN.1.duration_since(UNIX_EPOCH).ok()?.as_nanos();
        let pid = std::process::id();
        Some(match boot_count {
            Some(count) => format!("process:{pid}:{epoch}:{count}"),
            None => format!("process:{pid}:{epoch}"),
        })
    }

    pub(crate) fn uptime_us() -> Option<u64> {
        ORIGIN.0.elapsed().as_micros().try_into().ok()
    }
}

// Persisted identities must remain readable even when the clock changes.
pub(super) fn valid_clock_id(id: &str) -> bool {
    let count_valid = |s: &str| s.parse::<u32>().is_ok_and(|value| value.to_string() == s);
    if let Some(count) = id.strip_prefix("android-boot-count:") {
        return count_valid(count);
    }
    if let Some(process) = id.strip_prefix("process:") {
        let mut parts = process.split(':');
        return parts.next().is_some_and(count_valid)
            && parts
                .next()
                .is_some_and(|s| s.parse::<u128>().is_ok_and(|n| n.to_string() == s))
            && parts.next().is_none_or(count_valid)
            && parts.next().is_none();
    }
    let Some(uuid) = id.strip_prefix("linux-boot-id:") else {
        return false;
    };
    uuid.len() == 36
        && uuid.bytes().enumerate().all(|(at, byte)| {
            if [8, 13, 18, 23].contains(&at) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}
