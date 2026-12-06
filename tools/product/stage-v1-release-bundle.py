#!/usr/bin/env python3
"""Stage and fail-closed verify the Sakamoto v1 direct-download release bundle."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sys
import tempfile
from urllib.parse import unquote, urlsplit


SCHEMA_VERSION = "sakamoto-release-bundle-v1"
DEFAULT_VERSION = "0.1.0-preview"
REPO_ROOT = Path(__file__).resolve().parents[2]
SHA256_LINE_RE = re.compile(r"^([0-9a-f]{64})  (.+)$")
FENCED_CODE_RE = re.compile(r"```.*?```", flags=re.S)
MARKDOWN_LINK_RE = re.compile(r"\[([^\]\n]+)\]\(([^)\s]+)\)")
_VERSION_IDENT = r"[0-9A-Za-z]+(?:-[0-9A-Za-z]+)*"
_PRERELEASE_IDENT = r"[0-9A-Za-z]+(?:[-~][0-9A-Za-z]+)*"
VERSION_RE = re.compile(
    rf"^(?P<core>[0-9]+\.[0-9]+\.[0-9]+)"
    rf"(?:(?P<pre_sep>[-~])(?P<pre>{_PRERELEASE_IDENT}(?:\.{_PRERELEASE_IDENT})*))?"
    rf"(?:\+(?P<build>{_VERSION_IDENT}(?:\.{_VERSION_IDENT})*))?$"
)

REQUIRED_INSTALLER_IDS = frozenset(
    {
        "android_rc_apk",
        "linux_debian13_deb",
        "linux_ubuntu2604_deb",
    }
)
ALLOWED_INSTALLER_IDS = REQUIRED_INSTALLER_IDS | frozenset({"android_final_apk"})
CONTROL_METADATA_FILES = frozenset({"SHA256SUMS", "release-manifest.json"})
OWNERSHIP_MARKER_FILENAME = ".sakamoto-release-bundle-root"
OWNERSHIP_MARKER_CONTENT = f"{SCHEMA_VERSION}\n"
ALLOWED_SUBDIRS = frozenset({"docs"})


class BundleError(RuntimeError):
    """Fail-closed validation or staging error."""


@dataclass(frozen=True)
class InstallerSpec:
    installer_id: str
    platform: str
    arch: str
    channel: str
    target_filename: str
    source_path: Path


def required_doc_filenames(version: str) -> tuple[str, ...]:
    return (
        "README.md",
        "INSTALL_AND_QUICKSTART.zh-CN.md",
        "INSTALL_AND_QUICKSTART.en.md",
        f"RELEASE_NOTES_v{version}.md",
        "FEEDBACK_AND_DIAGNOSTICS.md",
    )


def normalize_release_version(version: str) -> str:
    normalized = version[1:] if version.startswith("v") else version
    if not VERSION_RE.match(normalized):
        raise BundleError(f"invalid --version format: {version!r}")
    return normalized


def base_deb_version(version: str) -> str:
    normalized = normalize_release_version(version)
    match = VERSION_RE.match(normalized)
    assert match is not None
    core = match.group("core")
    pre = match.group("pre")
    if not pre:
        return core
    return f"{core}~{pre.replace('-', '.')}"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def validate_nonempty_regular_file(
    path: Path, label: str, *, reject_symlink: bool = False
) -> int:
    if reject_symlink and path.is_symlink():
        raise BundleError(f"symlink not allowed for {label}: {path}")
    if not os.path.lexists(path):
        raise BundleError(f"missing {label}: {path}")
    if not path.is_file():
        raise BundleError(f"{label} is not a regular file: {path}")
    size = path.stat().st_size
    if size <= 0:
        raise BundleError(f"{label} is empty (0 bytes): {path}")
    return size


def ensure_safe_relative_posix(rel: str, root: Path, label: str) -> Path:
    if not rel or rel.startswith("/") or "\\" in rel:
        raise BundleError(f"unsafe relative path for {label}: {rel!r}")
    pure = PurePosixPath(rel)
    if any(part in ("", ".", "..") for part in pure.parts):
        raise BundleError(f"path traversal detected for {label}: {rel!r}")

    root_resolved = root.resolve()
    cursor = root_resolved
    for part in pure.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            raise BundleError(f"symlink not allowed for {label}: {cursor}")

    resolved = cursor.resolve()
    if not resolved.is_relative_to(root_resolved):
        raise BundleError(f"path escapes bundle root for {label}: {rel!r}")
    return cursor


def _verify_manifest_file_entry(
    entry: object,
    root: Path,
    *,
    label: str,
    expected_rel_prefix: str,
    manifest_files: dict[str, tuple[int, str]],
) -> tuple[str, str]:
    if not isinstance(entry, dict):
        raise BundleError(f"{label} entry must be a JSON object")

    filename = entry.get("filename")
    rel = entry.get("path")
    expected_size = entry.get("size_bytes")
    expected_sha = entry.get("sha256")
    if (
        not isinstance(filename, str)
        or not isinstance(rel, str)
        or not isinstance(expected_size, int)
        or isinstance(expected_size, bool)
        or not isinstance(expected_sha, str)
    ):
        raise BundleError(f"malformed {label} entry in manifest")

    expected_rel = f"{expected_rel_prefix}{filename}"
    if rel != expected_rel:
        raise BundleError(
            f"{label} path mismatch: filename={filename!r}, path={rel!r}, expected={expected_rel!r}"
        )
    if rel in manifest_files:
        raise BundleError(f"duplicate manifest path: {rel}")

    target = ensure_safe_relative_posix(rel, root, f"{label} {filename}")
    actual_size = validate_nonempty_regular_file(
        target, f"staged {label} {rel}", reject_symlink=True
    )
    if actual_size != expected_size:
        raise BundleError(
            f"size mismatch for {rel}: manifest={expected_size}, actual={actual_size}"
        )
    actual_sha = sha256_file(target)
    if actual_sha != expected_sha:
        raise BundleError(
            f"SHA-256 mismatch for {rel}: manifest={expected_sha}, actual={actual_sha}"
        )
    manifest_files[rel] = (actual_size, actual_sha)
    return filename, rel


def validate_ownership_marker(output_dir: Path) -> None:
    marker = output_dir / OWNERSHIP_MARKER_FILENAME
    if marker.is_symlink():
        raise BundleError(
            f"refusing to stage into {output_dir}: ownership marker "
            f"{OWNERSHIP_MARKER_FILENAME} must not be a symlink"
        )
    if not os.path.lexists(marker):
        raise BundleError(
            f"refusing to stage into non-empty unowned directory {output_dir}: "
            f"missing ownership marker {OWNERSHIP_MARKER_FILENAME}"
        )
    if not marker.is_file():
        raise BundleError(
            f"refusing to stage into {output_dir}: ownership marker "
            f"{OWNERSHIP_MARKER_FILENAME} is not a regular file"
        )
    try:
        content = marker.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise BundleError(
            f"refusing to stage into {output_dir}: unreadable ownership marker "
            f"{OWNERSHIP_MARKER_FILENAME}: {exc}"
        ) from exc
    if content.strip() != SCHEMA_VERSION:
        raise BundleError(
            f"refusing to stage into {output_dir}: invalid ownership marker "
            f"{OWNERSHIP_MARKER_FILENAME} (expected {SCHEMA_VERSION!r})"
        )


def prepare_owned_output_dir(output_dir: Path) -> Path:
    if output_dir.is_symlink():
        raise BundleError(f"symlink not allowed for bundle output directory: {output_dir}")
    if os.path.lexists(output_dir):
        if not output_dir.is_dir():
            raise BundleError(f"bundle output path is not a directory: {output_dir}")
        with os.scandir(output_dir) as it:
            has_entries = next(it, None) is not None
        if has_entries:
            validate_ownership_marker(output_dir)
    else:
        output_dir.mkdir(parents=True, exist_ok=True)
    resolved = output_dir.resolve()
    atomic_write_text(resolved / OWNERSHIP_MARKER_FILENAME, OWNERSHIP_MARKER_CONTENT)
    return resolved


def _verify_bundle_tree_exact(root: Path, expected_rel_paths: set[str]) -> None:
    root_resolved = root.resolve()
    actual_files: set[str] = set()

    def walk_dir(current: Path, rel_prefix: str) -> None:
        with os.scandir(current) as it:
            for entry in it:
                rel = f"{rel_prefix}{entry.name}"
                if entry.is_symlink():
                    raise BundleError(f"symlink not allowed in bundle: {rel}")
                if entry.is_dir(follow_symlinks=False):
                    if rel not in ALLOWED_SUBDIRS:
                        raise BundleError(f"unexpected subdirectory in bundle: {rel}")
                    walk_dir(Path(entry.path), f"{rel}/")
                elif entry.is_file(follow_symlinks=False):
                    actual_files.add(rel)
                else:
                    raise BundleError(f"unsupported non-regular entry in bundle: {rel}")

    walk_dir(root_resolved, "")

    marker_path = root_resolved / OWNERSHIP_MARKER_FILENAME
    if os.path.lexists(marker_path):
        validate_ownership_marker(root_resolved)

    required_files = expected_rel_paths | set(CONTROL_METADATA_FILES)
    allowed_files = required_files | {OWNERSHIP_MARKER_FILENAME}
    extra = sorted(actual_files - allowed_files)
    missing = sorted(required_files - actual_files)
    if extra:
        raise BundleError(f"untracked files in bundle: {extra}")
    if missing:
        raise BundleError(f"missing expected files in bundle: {missing}")


def atomic_copy_file(src: Path, dst: Path) -> tuple[int, str]:
    dst.parent.mkdir(parents=True, exist_ok=True)
    src_digest = sha256_file(src)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dst.name}.", suffix=".tmp", dir=dst.parent)
    tmp_path = Path(tmp_name)
    try:
        with open(fd, "wb") as out_handle, src.open("rb") as in_handle:
            shutil.copyfileobj(in_handle, out_handle, length=1024 * 1024)
            out_handle.flush()
        tmp_path.chmod(0o644)
        dst_digest = sha256_file(tmp_path)
        if dst_digest != src_digest:
            raise BundleError(f"post-copy digest mismatch for {dst.name}")
        size = tmp_path.stat().st_size
        if size <= 0:
            raise BundleError(f"staged file became empty: {dst.name}")
        tmp_path.replace(dst)
        return size, dst_digest
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise


def atomic_write_text(dst: Path, text: str) -> str:
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dst.name}.", suffix=".tmp", dir=dst.parent)
    tmp_path = Path(tmp_name)
    try:
        with open(fd, "w", encoding="utf-8", newline="\n") as out_handle:
            out_handle.write(text)
            out_handle.flush()
        tmp_path.chmod(0o644)
        digest = sha256_file(tmp_path)
        tmp_path.replace(dst)
        return digest
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise


def _is_valid_bundled_doc_link(raw_target: str, bundled_doc_names: set[str]) -> bool:
    parsed = urlsplit(raw_target)
    if parsed.scheme or parsed.netloc or not parsed.path:
        return True
    rel_path = unquote(parsed.path)
    if rel_path.startswith("/") or "\\" in rel_path:
        return False
    pure = PurePosixPath(rel_path)
    if ".." in pure.parts:
        return False
    parts = [part for part in pure.parts if part not in ("", ".")]
    return len(parts) == 1 and parts[0] in bundled_doc_names


def _format_source_tree_reference(label: str, raw_target: str, source_doc: Path) -> str:
    parsed = urlsplit(raw_target)
    rel_path = unquote(parsed.path)
    repo_root_resolved = REPO_ROOT.resolve()
    display_path = ""
    try:
        resolved = (source_doc.parent / rel_path).resolve()
        if resolved.is_relative_to(repo_root_resolved):
            display_path = resolved.relative_to(repo_root_resolved).as_posix()
    except OSError:
        display_path = ""

    if not display_path:
        stripped = [part for part in PurePosixPath(rel_path).parts if part not in ("", ".", "..")]
        display_path = "/".join(stripped) if stripped else rel_path

    if parsed.fragment:
        display_path = f"{display_path}#{parsed.fragment}"

    if label.strip("`") == display_path:
        return f"`{display_path}`"
    return f"{label} (`{display_path}`)"


def rewrite_doc_for_bundle(text: str, source_doc: Path, bundled_doc_names: set[str]) -> str:
    def rewrite_segment(segment: str) -> str:
        def replace_link(match: re.Match[str]) -> str:
            label, raw_target = match.group(1), match.group(2)
            if _is_valid_bundled_doc_link(raw_target, bundled_doc_names):
                return match.group(0)
            return _format_source_tree_reference(label, raw_target, source_doc)

        return MARKDOWN_LINK_RE.sub(replace_link, segment)

    out_chunks: list[str] = []
    cursor = 0
    for code_match in FENCED_CODE_RE.finditer(text):
        out_chunks.append(rewrite_segment(text[cursor : code_match.start()]))
        out_chunks.append(code_match.group(0))
        cursor = code_match.end()
    out_chunks.append(rewrite_segment(text[cursor:]))
    return "".join(out_chunks)


def verify_staged_docs_self_contained(root: Path, staged_doc_names: set[str]) -> None:
    docs_root = (root / "docs").resolve()
    for name in sorted(staged_doc_names):
        doc_path = docs_root / name
        text = FENCED_CODE_RE.sub("", doc_path.read_text(encoding="utf-8"))
        for match in MARKDOWN_LINK_RE.finditer(text):
            raw_target = match.group(2)
            parsed = urlsplit(raw_target)
            if parsed.scheme or parsed.netloc or not parsed.path:
                continue
            rel_target = unquote(parsed.path)
            if rel_target.startswith("/") or "\\" in rel_target or ".." in PurePosixPath(rel_target).parts:
                raise BundleError(
                    f"staged doc docs/{name} contains escaping relative link: {raw_target!r}"
                )
            resolved = (doc_path.parent / rel_target).resolve()
            if not resolved.is_relative_to(docs_root):
                raise BundleError(
                    f"staged doc docs/{name} contains escaping relative link: {raw_target!r}"
                )
            if not resolved.is_file() or resolved.name not in staged_doc_names:
                raise BundleError(
                    f"staged doc docs/{name} contains broken relative link: {raw_target!r}"
                )


def stage_bundle(args: argparse.Namespace) -> dict:
    version = normalize_release_version(args.version)
    deb_ver = base_deb_version(version)

    missing_flags = [
        flag
        for flag, val in (
            ("--android-rc-apk", args.android_rc_apk),
            ("--debian13-deb", args.debian13_deb),
            ("--ubuntu2604-deb", args.ubuntu2604_deb),
        )
        if not val
    ]
    if missing_flags:
        raise BundleError(f"missing required staging arguments: {', '.join(missing_flags)}")

    docs_dir = Path(args.docs_dir).resolve()
    if not docs_dir.is_dir():
        raise BundleError(f"missing docs directory: {docs_dir}")

    raw_output_dir = Path(args.output_dir)

    installer_specs: list[InstallerSpec] = [
        InstallerSpec(
            installer_id="android_rc_apk",
            platform="android",
            arch="arm64-v8a",
            channel="release-candidate",
            target_filename=f"sakamoto-firewall_{version}_android_arm64-rc.apk",
            source_path=Path(args.android_rc_apk).resolve(),
        ),
        InstallerSpec(
            installer_id="linux_debian13_deb",
            platform="linux-debian13",
            arch="amd64",
            channel="preview",
            target_filename=f"sakamoto-firewall_{deb_ver}+debian13_amd64.deb",
            source_path=Path(args.debian13_deb).resolve(),
        ),
        InstallerSpec(
            installer_id="linux_ubuntu2604_deb",
            platform="linux-ubuntu2604",
            arch="amd64",
            channel="preview",
            target_filename=f"sakamoto-firewall_{deb_ver}+ubuntu2604_amd64.deb",
            source_path=Path(args.ubuntu2604_deb).resolve(),
        ),
    ]
    if args.android_final_apk:
        installer_specs.append(
            InstallerSpec(
                installer_id="android_final_apk",
                platform="android",
                arch="arm64-v8a",
                channel="final-release",
                target_filename=f"sakamoto-firewall_{version}_android_arm64-release.apk",
                source_path=Path(args.android_final_apk).resolve(),
            )
        )

    # Validate all inputs before touching output_dir (fail closed).
    for spec in installer_specs:
        validate_nonempty_regular_file(spec.source_path, f"installer {spec.installer_id}")

    doc_names = required_doc_filenames(version)
    doc_sources: list[tuple[str, Path]] = []
    for name in doc_names:
        src = docs_dir / name
        validate_nonempty_regular_file(src, f"release doc {name}")
        doc_sources.append((name, src))

    output_dir = prepare_owned_output_dir(raw_output_dir)
    staged_docs_dir = output_dir / "docs"
    if staged_docs_dir.is_symlink():
        raise BundleError(f"symlink not allowed for docs directory: {staged_docs_dir}")
    staged_docs_dir.mkdir(parents=True, exist_ok=True)

    # Remove stale files/symlinks from prior staging runs in output_dir and docs/.
    expected_root_names = (
        {spec.target_filename for spec in installer_specs}
        | set(CONTROL_METADATA_FILES)
        | {OWNERSHIP_MARKER_FILENAME}
        | set(ALLOWED_SUBDIRS)
    )
    for existing in output_dir.iterdir():
        if existing.name in expected_root_names:
            continue
        if existing.is_symlink() or existing.is_file():
            existing.unlink()

    expected_doc_names = set(doc_names)
    for existing_doc in staged_docs_dir.iterdir():
        if existing_doc.name in expected_doc_names:
            continue
        if existing_doc.is_symlink() or existing_doc.is_file():
            existing_doc.unlink()

    manifest_installers: list[dict] = []
    checksum_entries: dict[str, str] = {}

    for spec in installer_specs:
        dst = output_dir / spec.target_filename
        size, digest = atomic_copy_file(spec.source_path, dst)
        rel_path = spec.target_filename
        checksum_entries[rel_path] = digest
        manifest_installers.append(
            {
                "id": spec.installer_id,
                "platform": spec.platform,
                "arch": spec.arch,
                "channel": spec.channel,
                "filename": spec.target_filename,
                "path": rel_path,
                "size_bytes": size,
                "sha256": digest,
                "source_filename": spec.source_path.name,
            }
        )

    manifest_docs: list[dict] = []
    for name, src in doc_sources:
        dst = staged_docs_dir / name
        staged_text = rewrite_doc_for_bundle(
            src.read_text(encoding="utf-8"), src, expected_doc_names
        )
        digest = atomic_write_text(dst, staged_text)
        size = dst.stat().st_size
        if size <= 0:
            raise BundleError(f"staged doc became empty: {name}")
        rel_path = f"docs/{name}"
        checksum_entries[rel_path] = digest
        manifest_docs.append(
            {
                "filename": name,
                "path": rel_path,
                "size_bytes": size,
                "sha256": digest,
            }
        )

    checksums_lines = [
        f"{checksum_entries[rel]}  {rel}" for rel in sorted(checksum_entries.keys())
    ]
    checksums_text = "\n".join(checksums_lines) + "\n"
    checksums_sha256 = atomic_write_text(output_dir / "SHA256SUMS", checksums_text)

    manifest = {
        "schema": SCHEMA_VERSION,
        "version": version,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "checksums_file": "SHA256SUMS",
        "checksums_sha256": checksums_sha256,
        "installers": manifest_installers,
        "docs": manifest_docs,
    }
    atomic_write_text(
        output_dir / "release-manifest.json",
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
    )

    return verify_bundle(output_dir)


def verify_bundle(output_dir: Path) -> dict:
    if not output_dir.exists() or not output_dir.is_dir():
        raise BundleError(f"bundle output directory does not exist: {output_dir}")
    root = output_dir.resolve()

    manifest_path = ensure_safe_relative_posix(
        "release-manifest.json", root, "release-manifest.json"
    )
    checksums_path = ensure_safe_relative_posix("SHA256SUMS", root, "SHA256SUMS")
    validate_nonempty_regular_file(
        manifest_path, "release-manifest.json", reject_symlink=True
    )
    validate_nonempty_regular_file(checksums_path, "SHA256SUMS", reject_symlink=True)

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise BundleError(f"invalid release-manifest.json: {exc}") from exc

    if not isinstance(manifest, dict):
        raise BundleError("release-manifest.json root must be a JSON object")
    if manifest.get("schema") != SCHEMA_VERSION:
        raise BundleError(
            f"unexpected manifest schema: {manifest.get('schema')!r} (expected {SCHEMA_VERSION!r})"
        )

    version = manifest.get("version")
    if not isinstance(version, str) or not VERSION_RE.match(version):
        raise BundleError(f"invalid manifest version: {version!r}")

    if manifest.get("checksums_file") != "SHA256SUMS":
        raise BundleError(f"unexpected checksums_file: {manifest.get('checksums_file')!r}")

    actual_checksums_sha = sha256_file(checksums_path)
    if manifest.get("checksums_sha256") != actual_checksums_sha:
        raise BundleError(
            f"SHA256SUMS digest mismatch: manifest={manifest.get('checksums_sha256')!r}, "
            f"actual={actual_checksums_sha!r}"
        )

    installers = manifest.get("installers")
    docs = manifest.get("docs")
    if not isinstance(installers, list) or not isinstance(docs, list):
        raise BundleError("manifest 'installers' and 'docs' must be arrays")

    seen_installer_ids: set[str] = set()
    manifest_files: dict[str, tuple[int, str]] = {}

    for entry in installers:
        if not isinstance(entry, dict):
            raise BundleError("installer entry must be a JSON object")
        installer_id = entry.get("id")
        if not isinstance(installer_id, str) or installer_id not in ALLOWED_INSTALLER_IDS:
            raise BundleError(f"unknown installer id: {installer_id!r}")
        if installer_id in seen_installer_ids:
            raise BundleError(f"duplicate installer id: {installer_id!r}")
        seen_installer_ids.add(installer_id)

        _verify_manifest_file_entry(
            entry,
            root,
            label="installer",
            expected_rel_prefix="",
            manifest_files=manifest_files,
        )

    missing_ids = REQUIRED_INSTALLER_IDS - seen_installer_ids
    if missing_ids:
        raise BundleError(f"missing required installers in manifest: {sorted(missing_ids)}")

    seen_docs: set[str] = set()
    for entry in docs:
        filename, _ = _verify_manifest_file_entry(
            entry,
            root,
            label="doc",
            expected_rel_prefix="docs/",
            manifest_files=manifest_files,
        )
        seen_docs.add(filename)

    required_docs = set(required_doc_filenames(version))
    missing_docs = required_docs - seen_docs
    if missing_docs:
        raise BundleError(f"missing required docs in manifest: {sorted(missing_docs)}")

    # Cross-verify SHA256SUMS line-by-line against manifest and live disk bytes.
    checksum_map: dict[str, str] = {}
    raw_lines = checksums_path.read_text(encoding="utf-8").splitlines()
    if not raw_lines:
        raise BundleError("SHA256SUMS has no entries")
    for idx, line in enumerate(raw_lines, start=1):
        match = SHA256_LINE_RE.match(line)
        if not match:
            raise BundleError(f"invalid SHA256SUMS format at line {idx}: {line!r}")
        digest, rel = match.group(1), match.group(2)
        if rel in checksum_map:
            raise BundleError(f"duplicate path in SHA256SUMS: {rel}")
        ensure_safe_relative_posix(rel, root, f"SHA256SUMS line {idx}")
        checksum_map[rel] = digest

    manifest_paths = set(manifest_files.keys())
    checksum_paths = set(checksum_map.keys())
    if checksum_paths != manifest_paths:
        extra = sorted(checksum_paths - manifest_paths)
        missing = sorted(manifest_paths - checksum_paths)
        raise BundleError(
            f"SHA256SUMS path set mismatch (extra={extra}, missing={missing})"
        )

    for rel, expected_sha in checksum_map.items():
        actual_sha = manifest_files[rel][1]
        if expected_sha != actual_sha:
            raise BundleError(
                f"SHA256SUMS mismatch for {rel}: checksums={expected_sha}, actual={actual_sha}"
            )

    # Walk the entire bundle tree recursively: reject symlinks, extra subdirs, or untracked files.
    _verify_bundle_tree_exact(root, manifest_paths)
    verify_staged_docs_self_contained(root, seen_docs)

    return manifest


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Stage and fail-closed verify the Sakamoto v1 direct-download release bundle."
    )
    parser.add_argument("--android-rc-apk", help="Path to Android release-candidate APK")
    parser.add_argument("--android-final-apk", help="Optional path to production-signed Android APK")
    parser.add_argument("--debian13-deb", help="Path to Debian 13 amd64 .deb package")
    parser.add_argument("--ubuntu2604-deb", help="Path to Ubuntu 26.04 LTS amd64 .deb package")
    parser.add_argument(
        "--docs-dir",
        default=str(REPO_ROOT / "docs" / "release"),
        help="Path to release docs directory (default: docs/release)",
    )
    parser.add_argument("--output-dir", required=True, help="Target bundle directory")
    parser.add_argument(
        "--version",
        default=DEFAULT_VERSION,
        help=f"Release bundle version string (default: {DEFAULT_VERSION})",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Fail-closed verify an existing bundle directory without modifying it",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        if args.verify_only:
            manifest = verify_bundle(Path(args.output_dir))
            action = "VERIFIED"
        else:
            manifest = stage_bundle(args)
            action = "STAGED_AND_VERIFIED"
    except BundleError as exc:
        print(f"stage-v1-release-bundle: ERROR: {exc}", file=sys.stderr)
        return 1

    print(
        f"stage-v1-release-bundle: {action} version={manifest['version']} "
        f"installers={len(manifest['installers'])} docs={len(manifest['docs'])} "
        f"output_dir={Path(args.output_dir).resolve()}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
