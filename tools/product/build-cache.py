#!/usr/bin/env python3
"""Two-tier Build Cache v2 manager (sakamoto-product-build-cache/v2).

Manages bounded named per-checkout build slots under
`<repo_root>/build-output/.cache-v2/` with exclusive locking and a single
`flavor-manifest.json` per named slot. Flag changes reconfigure in place
instead of spawning unbounded hash-keyed build trees.
"""
import argparse
from contextlib import contextmanager
import errno
import fcntl
import json
import os
from pathlib import Path
import stat
import sys
import tempfile

CACHE_SCHEMA = "sakamoto-product-build-cache/v2"
CACHE_MARKER_NAME = ".sakamoto-product-build-cache"
INIT_LOCK_NAME = ".cache-v2-init.lock"
MANIFEST_NAME = "flavor-manifest.json"
LEGACY_CACHE_DIR_NAME = "product-build-cache"

ALLOWED_SLOTS = frozenset({
    "host/vpp-native",
    "android/arm64-production",
    "android/arm64-debug-fault-hooks",
    "android/vpp-stage",
    "apk/bytecode",
    "cargo/host",
    "cargo/android-arm64",
    "cargo/deb-debian13",
    "cargo/deb-ubuntu2604",
})


def fail(message: str) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(2)


def reject_symlinks_under(base: Path, target: Path) -> None:
    cur = base
    try:
        rel = target.relative_to(base)
    except ValueError:
        return
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            fail(f"refusing symlink in build cache path: {cur}")


def resolve_repo_root(raw: str) -> Path:
    path = Path(raw)
    if ".." in path.parts:
        fail(f"refusing '..' component in repo_root: {raw}")
    if not path.is_absolute():
        path = Path.cwd() / path
    if path.is_symlink():
        fail(f"refusing symlink in repo_root: {path}")
    return path.resolve()


def resolve_non_symlink_path(raw: str, label: str, repo_root: Path | None = None) -> Path:
    path = Path(raw)
    if ".." in path.parts:
        fail(f"refusing '..' component in {label}: {raw}")
    if not path.is_absolute():
        path = (repo_root if repo_root is not None else Path.cwd()) / path
    if path.is_symlink():
        fail(f"refusing symlink in {label}: {path}")
    if repo_root is not None:
        try:
            rel = path.relative_to(repo_root)
        except ValueError:
            # Outside repo_root; check leaf and immediate parents without failing on mount symlinks above repo_root.
            probe = Path(path.anchor)
            for part in path.parts[1:]:
                probe = probe / part
                if probe.is_symlink():
                    fail(f"refusing symlink in {label}: {probe}")
            return path
        cur = repo_root
        for part in rel.parts:
            cur = cur / part
            if cur.is_symlink():
                fail(f"refusing symlink in {label}: {cur}")
        return path
    probe = Path(path.anchor)
    for part in path.parts[1:]:
        probe = probe / part
        if probe.is_symlink():
            fail(f"refusing symlink in {label}: {probe}")
    return path


def open_secure_lock_fd(lock_path: Path, label: str) -> int:
    if lock_path.is_symlink():
        fail(f"refusing symlink {label}: {lock_path}")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            fail(f"refusing symlink {label}: {lock_path}")
        fail(f"cannot open {label} {lock_path}: {exc}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            fail(f"refusing non-regular {label}: {lock_path}")
        if st.st_uid != os.getuid():
            fail(f"refusing {label} owned by uid {st.st_uid} (expected {os.getuid()}): {lock_path}")
    except BaseException:
        os.close(fd)
        raise
    return fd


@contextmanager
def hold_secure_flock(lock_path: Path, label: str):
    fd = open_secure_lock_fd(lock_path, label)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield fd
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def paths_overlap(a: Path, b: Path) -> bool:
    try:
        a.relative_to(b)
        return True
    except ValueError:
        pass
    try:
        b.relative_to(a)
        return True
    except ValueError:
        return False


def parse_inputs(pairs: list[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in pairs:
        if "=" not in item:
            fail(f"invalid --input (expected KEY=VALUE): {item}")
        key, value = item.split("=", 1)
        if not key:
            fail(f"empty --input key: {item}")
        parsed[key] = value
    return dict(sorted(parsed.items()))


def ensure_cache_root(repo_root: Path, cache_root: Path, dest: Path | None) -> None:
    build_output = repo_root / "build-output"
    try:
        rel_to_bo = cache_root.relative_to(build_output)
    except ValueError:
        fail(
            f"build cache v2 root must stay inside {build_output}: {cache_root}"
        )
    if not rel_to_bo.parts:
        fail(f"build cache v2 root must be a subdirectory of {build_output}: {cache_root}")

    legacy_root = build_output / LEGACY_CACHE_DIR_NAME
    if paths_overlap(cache_root, legacy_root):
        fail(
            f"build cache v2 root must not overlap legacy v1 cache directory: "
            f"{cache_root} vs {legacy_root}"
        )
    if dest is not None and paths_overlap(cache_root, dest):
        fail(f"build cache root overlaps destination: {cache_root} vs {dest}")
    if cache_root == repo_root:
        fail(f"build cache root must not be repository root: {cache_root}")

    build_output.mkdir(parents=True, exist_ok=True)
    reject_symlinks_under(repo_root, build_output)
    init_lock_path = build_output / INIT_LOCK_NAME
    with hold_secure_flock(init_lock_path, "build cache init lock"):
        reject_symlinks_under(build_output, cache_root)
        if cache_root.exists():
            if cache_root.is_symlink() or not cache_root.is_dir():
                fail(f"build cache root is not a real directory: {cache_root}")
            marker = cache_root / CACHE_MARKER_NAME
            if not marker.exists():
                if any(cache_root.iterdir()):
                    fail(
                        f"refusing unowned non-empty build cache directory (missing {CACHE_MARKER_NAME}): "
                        f"{cache_root}"
                    )
            else:
                if marker.is_symlink() or not marker.is_file():
                    fail(f"invalid build cache marker: {marker}")
                content = marker.read_text(encoding="utf-8").strip()
                if content != CACHE_SCHEMA:
                    fail(
                        f"unsupported build cache schema in {marker}: "
                        f"found '{content}', expected '{CACHE_SCHEMA}'"
                    )
        else:
            cache_root.mkdir(parents=True, exist_ok=True)

        marker = cache_root / CACHE_MARKER_NAME
        if not marker.exists():
            tmp = cache_root / f"{CACHE_MARKER_NAME}.tmp.{os.getpid()}"
            tmp.write_text(f"{CACHE_SCHEMA}\n", encoding="utf-8")
            os.replace(tmp, marker)


def lock_file_for_slot(cache_root: Path, slot: str) -> Path:
    parent_rel, leaf = slot.split("/", 1)
    parent_dir = cache_root / parent_rel
    parent_dir.mkdir(parents=True, exist_ok=True)
    reject_symlinks_under(cache_root, parent_dir)
    lock_path = parent_dir / f".{leaf}.lock"
    fd = open_secure_lock_fd(lock_path, "build cache slot lock")
    os.close(fd)
    return lock_path


def prepare_slot(
    repo_root: Path,
    cache_root: Path,
    slot: str,
    dest: Path | None,
    inputs: dict[str, str],
    *,
    lock_held: bool,
    init_lock_only: bool,
) -> dict[str, object]:
    if slot not in ALLOWED_SLOTS:
        fail(
            f"unknown build cache v2 slot '{slot}'; allowed slots: "
            + ", ".join(sorted(ALLOWED_SLOTS))
        )

    ensure_cache_root(repo_root, cache_root, dest)
    lock_path = lock_file_for_slot(cache_root, slot)
    slot_dir = cache_root / slot
    if dest is not None and paths_overlap(slot_dir, dest):
        fail(f"build cache slot overlaps destination: {slot_dir} vs {dest}")

    if init_lock_only:
        return {
            "schema": CACHE_SCHEMA,
            "cache_root": str(cache_root),
            "slot": slot,
            "build_dir": str(slot_dir),
            "lock_file": str(lock_path),
        }

    def _do_prepare() -> dict[str, object]:
        if slot_dir.is_symlink():
            fail(f"refusing symlink build cache slot: {slot_dir}")
        slot_dir.mkdir(parents=True, exist_ok=True)
        reject_symlinks_under(cache_root, slot_dir)

        manifest_path = slot_dir / MANIFEST_NAME
        if manifest_path.is_symlink():
            fail(f"refusing symlink manifest: {manifest_path}")

        state = "cold"
        if manifest_path.is_file():
            try:
                existing = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                existing = None
            if (
                isinstance(existing, dict)
                and existing.get("schema") == CACHE_SCHEMA
                and existing.get("slot") == slot
                and existing.get("inputs") == inputs
            ):
                state = "hot"
            else:
                state = "reconfigure"

        if state != "hot":
            payload = {
                "schema": CACHE_SCHEMA,
                "slot": slot,
                "inputs": inputs,
            }
            fd, tmp_name = tempfile.mkstemp(
                prefix=f".{MANIFEST_NAME}.tmp.",
                dir=str(slot_dir),
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    json.dump(payload, handle, indent=2, sort_keys=True)
                    handle.write("\n")
                os.replace(tmp_name, manifest_path)
            except Exception:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise

        return {
            "schema": CACHE_SCHEMA,
            "cache_root": str(cache_root),
            "slot": slot,
            "build_dir": str(slot_dir),
            "lock_file": str(lock_path),
            "manifest": str(manifest_path),
            "state": state,
        }

    if lock_held:
        return _do_prepare()

    with hold_secure_flock(lock_path, "build cache slot lock"):
        return _do_prepare()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", required=True)
    parser.add_argument("--slot", required=True)
    parser.add_argument("--cache-root", default=None)
    parser.add_argument("--dest", default=None)
    parser.add_argument("--input", action="append", default=[])
    parser.add_argument("--lock-held", action="store_true")
    parser.add_argument("--init-lock-only", action="store_true")
    args = parser.parse_args()

    repo_root = resolve_repo_root(args.repo_root)
    if not repo_root.is_dir():
        fail(f"repo-root does not exist: {repo_root}")

    if args.cache_root:
        cache_root = resolve_non_symlink_path(args.cache_root, "cache-root", repo_root)
    else:
        cache_root = repo_root / "build-output" / ".cache-v2"

    dest = resolve_non_symlink_path(args.dest, "dest", repo_root) if args.dest else None
    inputs = parse_inputs(args.input)
    result = prepare_slot(
        repo_root,
        cache_root,
        args.slot,
        dest,
        inputs,
        lock_held=args.lock_held,
        init_lock_only=args.init_lock_only,
    )
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
