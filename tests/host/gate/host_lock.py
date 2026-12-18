"""Own the shared Host lock and private scratch space for one regression run."""
from contextlib import contextmanager, ExitStack
import fcntl
import math
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import time

euid = os.geteuid()
max_base_len = 107 - 73  # Reserve the longest session socket suffix.

def ancestors_trusted(path: Path) -> bool:
    cur = path
    while True:
        try:
            st = os.lstat(cur)
        except OSError:
            return False
        if not stat.S_ISDIR(st.st_mode):
            return False
        mode = stat.S_IMODE(st.st_mode)
        sticky_tmp = str(cur) == "/tmp" and st.st_uid == 0 and (mode & stat.S_ISVTX) != 0
        trusted = sticky_tmp or (st.st_uid in (0, euid) and (mode & 0o022) == 0)
        if not trusted:
            return False
        if cur.parent == cur:
            return True
        cur = cur.parent

def private_tmpdir(host_build):
    candidates = []
    for env_key in ("XDG_RUNTIME_DIR", "TMPDIR", "XDG_CACHE_HOME"):
        val = os.environ.get(env_key, "").strip()
        if val:
            candidates.append(Path(val))
    home = os.environ.get("HOME", "").strip()
    if home:
        candidates.append(Path(home) / ".cache")
    candidates.append(Path("/tmp"))
    candidates.append(host_build)
    for candidate in candidates:
        try:
            base = candidate.resolve(strict=True)
            if len(os.fsencode(base)) + 12 <= max_base_len and ancestors_trusted(base):
                return tempfile.TemporaryDirectory(prefix="sk-", dir=base)
        except OSError:
            continue
    raise RuntimeError("no short trusted writable TMPDIR for Host sockets")


DEFAULT_LOCK_TIMEOUT = 600.0


def _validate_timeout(value, source="timeout"):
    if isinstance(value, bool):
        raise ValueError(f"invalid {source}={value!r}: must be a finite positive number")
    try:
        num = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid {source}={value!r}: must be a finite positive number") from exc
    if not math.isfinite(num) or num <= 0:
        raise ValueError(f"invalid {source}={value!r}: must be a finite positive number")
    return num


def _lock_timeout():
    raw = os.environ.get("SAKAMOTO_HOST_LOCK_TIMEOUT", "").strip()
    if not raw:
        return DEFAULT_LOCK_TIMEOUT
    return _validate_timeout(raw, "SAKAMOTO_HOST_LOCK_TIMEOUT")


def _acquire_flock_bounded(fd, path, timeout):
    limit = _validate_timeout(timeout, "timeout")
    deadline = time.monotonic() + limit
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"timed out after {limit:.1f}s waiting for Host lock: {path}"
                ) from None
            time.sleep(min(0.05, remaining))


@contextmanager
def host_lock(root, *, timeout=None):
    # Open each component relative to the verified parent. Recheck identity
    # after acquiring flock so a replaced lock cannot split the lock domain.
    wait_limit = _lock_timeout() if timeout is None else _validate_timeout(timeout, "timeout")
    with ExitStack() as stack:
        def owned(path, flags, parent, kind):
            fd = os.open(path, flags | os.O_NOFOLLOW, 0o600, dir_fd=parent)
            stack.callback(os.close, fd)
            info = os.fstat(fd)
            if not kind(info.st_mode) or info.st_uid != euid:
                raise ValueError(f"unsafe Host path: {path}")
            return fd

        flags = os.O_DIRECTORY | os.O_RDONLY
        output = root/"build-output"
        output.mkdir(exist_ok=True)
        base = owned(output, flags, None, stat.S_ISDIR)
        trees = {}
        for name in ("host-tests", "host-hev-tests"):
            try:
                os.mkdir(name, dir_fd=base)
            except FileExistsError:
                pass
            trees[name] = owned(name, flags, base, stat.S_ISDIR)
        path = output/"host-tests/.core-regression.lock"
        fd = owned(path.name, os.O_CREAT | os.O_RDWR | os.O_NONBLOCK, trees["host-tests"], stat.S_ISREG)
        if os.fstat(fd).st_nlink != 1:
            raise ValueError(f"unsafe Host lock: {path}")
        _acquire_flock_bounded(fd, path, wait_limit)
        for directory, handle in trees.items():
            if not os.path.samestat((output/directory).lstat(), os.fstat(handle)):
                raise ValueError(f"replaced Host directory: {directory}")
        if (not os.path.samestat(output.lstat(), os.fstat(base))
                or not os.path.samestat(path.lstat(), os.fstat(fd))):
            raise ValueError("Host tree or lock changed while waiting")
        yield output/"host-tests"


def supervise(command, tmp):
    interrupted = 0

    def stop(signum, frame):
        nonlocal interrupted
        interrupted = signum

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, stop)
    proc = subprocess.Popen(command, start_new_session=True, close_fds=True,
                            env=dict(os.environ, TMPDIR=tmp))
    deadline = None
    try:
        while os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None:
            if interrupted and deadline is None:
                os.killpg(proc.pid, interrupted)
                deadline = time.monotonic() + 10
            if deadline is not None and time.monotonic() >= deadline:
                break
            time.sleep(0.05)
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        code = proc.wait()
    return 128 + interrupted if interrupted else (code if code >= 0 else 128 - code)


if __name__ == "__main__":
    try:
        with host_lock(Path.cwd()) as tree, private_tmpdir(tree) as tmp:
            sys.exit(supervise(sys.argv[1:], tmp))
    except (OSError, ValueError, RuntimeError) as exc:
        sys.exit(f"Core regression: {exc}")
