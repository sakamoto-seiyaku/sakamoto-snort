"""Shared fail-closed regular-file and no-symlink directory IO for host fixture generators."""
import errno
import os
from pathlib import Path
import stat


def check_no_symlink_chain(path: Path) -> None:
    """Reject symlinks on target or any ancestor component before touching the filesystem."""
    cur = path
    while True:
        if cur.is_symlink():
            raise OSError(errno.ELOOP, f"refusing symlink path component: {cur}")
        if cur.parent == cur:
            break
        cur = cur.parent


def open_dir_chain_nofollow(directory: Path) -> int:
    """Open `directory` component-by-component with O_DIRECTORY|O_NOFOLLOW, creating missing subdirs safely."""
    parts = directory.parts
    if not parts:
        raise OSError(f"invalid empty directory: {directory}")
    if directory.is_absolute():
        anchor = parts[0]
        rel_parts = parts[1:]
    else:
        anchor = "."
        rel_parts = parts
    cur_fd = os.open(anchor, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in rel_parts:
            if part in ("", "."):
                continue
            if part == "..":
                raise OSError(f"refusing parent traversal component in output path: {directory}")
            try:
                nxt_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
            except FileNotFoundError:
                try:
                    os.mkdir(part, 0o755, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                # Re-open with O_DIRECTORY|O_NOFOLLOW so concurrent creation still validates non-symlink dir.
                nxt_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt_fd
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _require_single_link_regular(st: os.stat_result, full_path: Path) -> None:
    if stat.S_ISLNK(st.st_mode):
        raise OSError(errno.ELOOP, f"refusing symlink: {full_path}")
    if not stat.S_ISREG(st.st_mode):
        raise OSError(f"refusing non-regular file: {full_path}")
    if st.st_nlink != 1:
        raise OSError(
            errno.EMLINK,
            f"refusing multi-hardlink file (nlink={st.st_nlink}): {full_path}",
        )


def check_existing_regular_nofollow(dir_fd: int, name: str, full_path: Path) -> bool:
    """Verify via lstat(dir_fd) that an existing entry is a single-link regular file (never symlink/FIFO/dir/hardlink)."""
    try:
        st = os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        return False
    _require_single_link_regular(st, full_path)
    return True


def read_regular_nofollow(dir_fd: int, name: str, full_path: Path) -> bytes | None:
    """Read an existing single-link regular file without following symlinks or blocking on FIFOs."""
    if not check_existing_regular_nofollow(dir_fd, name, full_path):
        return None
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    try:
        _require_single_link_regular(os.fstat(fd), full_path)
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            return handle.read()
    finally:
        if fd >= 0:
            os.close(fd)


def write_regular_nofollow(dir_fd: int, name: str, full_path: Path, data: bytes) -> None:
    """Write a single-link regular file without following symlinks, blocking on FIFOs, or truncating before fstat."""
    check_existing_regular_nofollow(dir_fd, name, full_path)
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o644, dir_fd=dir_fd)
    try:
        _require_single_link_regular(os.fstat(fd), full_path)
        os.ftruncate(fd, 0)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
    finally:
        if fd >= 0:
            os.close(fd)


def write_if_changed_nofollow(path: Path, data: bytes) -> bool:
    """Write `data` to `path` only when content differs, validating all path components and file types."""
    path = Path(path)
    check_no_symlink_chain(path)
    dir_fd = open_dir_chain_nofollow(path.parent)
    try:
        existing = read_regular_nofollow(dir_fd, path.name, path)
        if existing is not None and existing == data:
            return False
        write_regular_nofollow(dir_fd, path.name, path, data)
        return True
    finally:
        os.close(dir_fd)
