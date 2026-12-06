#!/usr/bin/env python3
"""Host-shared cross-worktree physical Android device lease locks."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import errno
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Mapping


ROOT = Path(__file__).resolve().parents[3]
SERIAL_SANITIZE_RE = re.compile(r"[^A-Za-z0-9._-]+")
LOCK_ENV_VAR = "SAKAMOTO_DEVICE_LOCK_DIR"
INHERITED_FD_ENV_VAR = "SAKAMOTO_CORE_DEVICE_LOCK_FD"


class DeviceLockError(RuntimeError):
    """Raised when a device lock cannot be safely resolved or acquired."""


class DeviceLease:
    __slots__ = ("serial", "sanitized_serial", "path", "metadata")

    def __init__(self, serial: str, sanitized_serial: str, path: Path, metadata: dict[str, object]):
        self.serial = serial
        self.sanitized_serial = sanitized_serial
        self.path = path
        self.metadata = metadata


def sanitize_serial(serial: str) -> str:
    if not isinstance(serial, str):
        raise DeviceLockError(f"invalid device serial type: {type(serial).__name__}")
    trimmed = serial.strip()
    if (
        not trimmed
        or trimmed != serial
        or trimmed in (".", "..")
        or trimmed.startswith(".")
        or "/" in trimmed
        or "\\" in trimmed
        or "\x00" in trimmed
    ):
        raise DeviceLockError(f"invalid device serial: {serial!r}")
    sanitized = SERIAL_SANITIZE_RE.sub("_", trimmed)
    if not sanitized or sanitized in (".", "..") or sanitized.startswith("."):
        raise DeviceLockError(f"invalid device serial after sanitization: {serial!r}")
    return sanitized


def _is_writable_dir(path: Path) -> bool:
    try:
        st = os.stat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and os.access(path, os.W_OK | os.X_OK)


def resolve_lock_dir(env: Mapping[str, str] | None = None) -> Path:
    environ = os.environ if env is None else env

    explicit = (environ.get(LOCK_ENV_VAR) or "").strip()
    if explicit:
        return Path(explicit).expanduser()

    xdg_runtime = (environ.get("XDG_RUNTIME_DIR") or "").strip()
    if xdg_runtime:
        runtime_path = Path(xdg_runtime).expanduser()
        if _is_writable_dir(runtime_path):
            return runtime_path / "sakamoto-device-locks"

    xdg_cache = (environ.get("XDG_CACHE_HOME") or "").strip()
    if xdg_cache:
        cache_root = Path(xdg_cache).expanduser()
    else:
        home = (environ.get("HOME") or "").strip()
        cache_root = (Path(home) if home else Path.home()) / ".cache"
    return cache_root / "sakamoto" / "device-locks"


def _validate_existing_dir(lock_dir: Path) -> None:
    open_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        dir_fd = os.open(lock_dir, open_flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise DeviceLockError(f"refusing symlinked device lock directory: {lock_dir}") from exc
        if exc.errno == errno.ENOTDIR:
            raise DeviceLockError(f"device lock path is not a directory: {lock_dir}") from exc
        raise DeviceLockError(f"cannot open device lock directory {lock_dir}: {exc}") from exc
    try:
        st = os.fstat(dir_fd)
        if not stat.S_ISDIR(st.st_mode):
            raise DeviceLockError(f"device lock path is not a directory: {lock_dir}")
        euid = os.geteuid()
        if st.st_uid != euid:
            raise DeviceLockError(
                f"device lock directory {lock_dir} is owned by uid {st.st_uid}, expected {euid}"
            )
        if stat.S_IMODE(st.st_mode) != 0o700:
            try:
                os.fchmod(dir_fd, 0o700)
            except OSError as exc:
                raise DeviceLockError(f"cannot enforce 0700 mode on {lock_dir}: {exc}") from exc
            st = os.fstat(dir_fd)
            if not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o700:
                raise DeviceLockError(f"failed to verify 0700 mode on {lock_dir}")
    finally:
        os.close(dir_fd)


def ensure_lock_dir(env: Mapping[str, str] | None = None) -> Path:
    lock_dir = resolve_lock_dir(env)
    if not os.path.lexists(lock_dir):
        if lock_dir.parent and not os.path.lexists(lock_dir.parent):
            try:
                lock_dir.parent.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise DeviceLockError(f"cannot create parent for lock directory {lock_dir}: {exc}") from exc
        try:
            os.mkdir(lock_dir, 0o700)
        except FileExistsError:
            pass
        except OSError as exc:
            raise DeviceLockError(f"cannot create device lock directory {lock_dir}: {exc}") from exc
    _validate_existing_dir(lock_dir)
    return lock_dir


def resolve_lock_path(serial: str, env: Mapping[str, str] | None = None) -> tuple[str, Path]:
    sanitized = sanitize_serial(serial)
    lock_dir = ensure_lock_dir(env)
    lock_path = lock_dir / f"device-{sanitized}.lock"
    if os.path.lexists(lock_path):
        st = os.lstat(lock_path)
        if stat.S_ISLNK(st.st_mode):
            raise DeviceLockError(f"refusing symlinked device lock file: {lock_path}")
        if not stat.S_ISREG(st.st_mode):
            raise DeviceLockError(f"device lock path is not a regular file: {lock_path}")
        if st.st_uid != os.geteuid():
            raise DeviceLockError(
                f"device lock file {lock_path} is owned by uid {st.st_uid}, expected {os.geteuid()}"
            )
    return sanitized, lock_path


def _read_owner_metadata(fd: int) -> str:
    try:
        raw = os.pread(fd, 4096, 0).decode("utf-8", errors="replace").strip()
    except OSError:
        return ""
    return raw


def _format_metadata(
    *,
    serial: str,
    owner: str,
    checkout: str | Path,
    pid: int | None = None,
) -> dict[str, object]:
    return {
        "pid": os.getpid() if pid is None else int(pid),
        "checkout": str(Path(checkout).resolve()),
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "serial": serial,
        "owner": owner,
    }


def _write_metadata_fd(fd: int, metadata: dict[str, object]) -> None:
    payload = (json.dumps(metadata, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
    os.lseek(fd, 0, os.SEEK_SET)
    os.ftruncate(fd, 0)
    os.write(fd, payload)
    try:
        os.fsync(fd)
    except OSError:
        pass


def _validate_lock_fd(fd: int, lock_path: Path, *, mismatch_msg: str) -> None:
    try:
        fst = os.fstat(fd)
        lst = os.lstat(lock_path)
    except OSError as exc:
        raise DeviceLockError(f"cannot stat lock descriptor {fd} for {lock_path}: {exc}") from exc
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(fst.st_mode) or not os.path.samestat(fst, lst):
        raise DeviceLockError(mismatch_msg)
    if fst.st_uid != os.geteuid():
        raise DeviceLockError(
            f"device lock file {lock_path} is owned by uid {fst.st_uid}, expected {os.geteuid()}"
        )
    if stat.S_IMODE(fst.st_mode) & 0o077:
        os.fchmod(fd, 0o600)


def _open_lock_fd(lock_path: Path, inherited_fd: int | None) -> tuple[int, bool]:
    if inherited_fd is not None:
        _validate_lock_fd(
            inherited_fd,
            lock_path,
            mismatch_msg=f"incorrect lock descriptor for {lock_path}",
        )
        return inherited_fd, False

    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise DeviceLockError(f"refusing symlinked device lock file: {lock_path}") from exc
        raise DeviceLockError(f"cannot open device lock file {lock_path}: {exc}") from exc

    try:
        _validate_lock_fd(
            fd,
            lock_path,
            mismatch_msg=f"unsafe device lock file: {lock_path}",
        )
    except BaseException:
        os.close(fd)
        raise
    return fd, True


@contextmanager
def device_lock(
    serial: str,
    *,
    owner: str = "device-runner",
    checkout: str | Path | None = None,
    env: Mapping[str, str] | None = None,
    inherited_fd_env: str | None = INHERITED_FD_ENV_VAR,
):
    environ = os.environ if env is None else env
    sanitized, lock_path = resolve_lock_path(serial, env=environ)
    inherited_fd: int | None = None
    if inherited_fd_env:
        raw_fd = (environ.get(inherited_fd_env) or "").strip()
        if raw_fd:
            try:
                inherited_fd = int(raw_fd)
            except ValueError as exc:
                raise DeviceLockError(f"invalid {inherited_fd_env}={raw_fd!r}") from exc

    fd, owns_fd = _open_lock_fd(lock_path, inherited_fd)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            holder_raw = _read_owner_metadata(fd)
            detail = f"; held by {holder_raw}" if holder_raw else ""
            raise DeviceLockError(
                f"device {serial} is locked by another run ({lock_path}{detail})"
            ) from None

        metadata = _format_metadata(
            serial=serial,
            owner=owner,
            checkout=ROOT if checkout is None else checkout,
        )
        _write_metadata_fd(fd, metadata)
        yield DeviceLease(
            serial=serial,
            sanitized_serial=sanitized,
            path=lock_path,
            metadata=metadata,
        )
    finally:
        if owns_fd:
            os.close(fd)


def _cli() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_resolve = sub.add_parser("resolve", help="ensure lock dir and print lock file path")
    p_resolve.add_argument("--serial", required=True)

    p_meta = sub.add_parser("write-metadata", help="write owner metadata to an already-locked fd")
    p_meta.add_argument("--fd", type=int, required=True)
    p_meta.add_argument("--serial", required=True)
    p_meta.add_argument("--owner", required=True)
    p_meta.add_argument("--checkout", default=str(ROOT))
    p_meta.add_argument("--pid", type=int, default=None)

    args = parser.parse_args()
    try:
        if args.cmd == "resolve":
            _, lock_path = resolve_lock_path(args.serial)
            print(lock_path)
            return 0
        if args.cmd == "write-metadata":
            _, lock_path = resolve_lock_path(args.serial)
            fd, _ = _open_lock_fd(lock_path, args.fd)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                holder_raw = _read_owner_metadata(fd)
                detail = f"; held by {holder_raw}" if holder_raw else ""
                raise DeviceLockError(
                    f"refusing to write metadata without holding lock on {lock_path}{detail}"
                ) from None
            metadata = _format_metadata(
                serial=args.serial,
                owner=args.owner,
                checkout=args.checkout,
                pid=args.pid,
            )
            _write_metadata_fd(fd, metadata)
            return 0
    except DeviceLockError as exc:
        print(f"device_lock: {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(_cli())
