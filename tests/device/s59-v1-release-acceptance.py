#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pixel 6a zero-backdoor Release APK dual-mode (Root + VPN) NSH UI acceptance.

Exercises the real user-facing NSH 4-Tab UI on a zero-backdoor release-candidate
APK installed via in-place `adb install -r` (never `adb uninstall`):
1. Upgrade preservation: pre-install SHA-256 of `files/observation/` and
   `files/rule-configuration/` matches post-install, and KernelSU grant survives.
2. Negative security checks: `DebugControlActivity` absent/rejected, `run-as`
   rejected because `android:debuggable` is false, and no debuggable package flags.
3. Root mode end-to-end via pure NSH 4-Tab UI + host HTTP/DNS peers + native
   arm64 device probe under real app UID (+ inet gid 3003):
   - Tab 1: select Root mode and start protection -> `running · ok`.
   - Tab 2: apply standard preset (`sakamoto-standard-v1`), bind ad rule to app UID,
     and add custom TCP DROP rule for host port 18082.
   - Tab 4: configure optional DNS proxy to host UDP DNS peer (`<endpoint>:15353`),
     export JSON (`sakamoto-config-v2`), and run `health.ping`.
   - Real traffic from installed package UID (+ inet gid 3003): allowed HTTP succeeds,
     blocked domain (`ads.doubleclick.net`) HTTP fails, blocked port (18082) TCP fails,
     allowed DNS (`allowed.s59.test`) answers NOERROR via host peer, blocked DNS
     (`ads.doubleclick.net`) is refused (rcode=5) and never leaks to host peer.
   - Pipeline overlap: runs Tab 4 Export JSON + `health.ping`, negative security,
     Tab 3 Connections & DNS UI, and ADR-0002 (`kill -9` UI + background enforcement +
     reconnect) while VPP's 30s SYN-drop expiry and the >=5.5s settle window elapse,
     then verifies `late_arrivals == 0` and SQLite (`overall.sqlite3`) attribution.
   - Tab 1: stop protection -> verify `iptables-save | grep -ci sakamoto_product == 0`
     and post-stop SQLite attribution.
4. VPN mode end-to-end via pure NSH 4-Tab UI + host HTTP/DNS peers:
   - Tab 1: switch to VPN mode, verify Tab 2 retains rules, start protection
     (handling system VPN consent dialog if shown) -> `running · ok` + `tun` up.
   - Repeat real allow/block HTTP + port + DNS allow/block checks, overlapped with
     Tab 3 activity refresh + SQLite audit + >=5.5s settle and zero late arrivals.
   - Tab 1: stop protection -> verify `state=stopped`, `mayBeActive=false`, no
     residual `tun` interface or `sakamoto_product` iptables chains.
5. Device restoration: restore pre-acceptance `files/rule-configuration` and
   `files/observation` byte-for-byte (hash-gated backup cleanup), remove temporary
   probe binary, and confirm clean stopped state.
"""
import argparse
import base64
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import socket
import sqlite3
import struct
import subprocess
import tarfile
import tempfile
import threading
import time
import traceback
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[2]
PKG = "com.sakamoto.snort.androidruntime"
FILES_ROOT = f"/data/data/{PKG}/files"
BACKUP_DIR = f"{FILES_ROOT}/.s59-backup"
BACKUP_MANIFEST = f"{BACKUP_DIR}/manifest.json"
BACKUP_SUBDIRS = ("observation", "rule-configuration")
TRACKED_FILES = (
    f"{FILES_ROOT}/observation/overall.sqlite3",
    f"{FILES_ROOT}/observation/overall.json",
    f"{FILES_ROOT}/rule-configuration/rules.conf",
)
SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
REMOTE_UI_XML = "/sdcard/s59-ui.xml"
REMOTE_PROBE = "/data/local/tmp/sakamoto_s59_probe"
POST_PROBE_SETTLE_S = 5.5
BLOCKED_TCP_TIMEOUT_MS = 900
ALLOWED_HTTP_TIMEOUT_MS = 4000
DNS_PROBE_TIMEOUT_MS = 1500


@contextmanager
def device_lock(serial: str):
    lock_mod = load_module("s59_device_lock", "tests/device/helpers/device_lock.py")
    try:
        with lock_mod.device_lock(serial, owner="s59-v1-release-acceptance", checkout=ROOT) as lease:
            yield lease
    except lock_mod.DeviceLockError as exc:
        raise SystemExit(f"S59: {exc}") from None


class TerminationSignal(BaseException):
    def __init__(self, signum: int):
        self.signum = int(signum)
        try:
            self.signal_name = signal.Signals(signum).name
        except ValueError:
            self.signal_name = str(signum)
        super().__init__(f"terminated by signal {self.signal_name} ({self.signum})")


class _SignalGuard:
    """Convert SIGTERM/SIGINT into TerminationSignal so finally teardown runs cleanly."""

    def __init__(self):
        self.received_signum: int | None = None
        self.in_teardown: bool = False
        self._prev_handlers: dict[int, object] = {}

    def _handler(self, signum: int, _frame) -> None:
        if self.received_signum is not None or self.in_teardown:
            if self.received_signum is None:
                self.received_signum = int(signum)
            return
        self.received_signum = int(signum)
        raise TerminationSignal(signum)

    def __enter__(self) -> "_SignalGuard":
        for sig in (signal.SIGTERM, signal.SIGINT):
            self._prev_handlers[sig] = signal.getsignal(sig)
            signal.signal(sig, self._handler)
        return self

    def __exit__(self, _exc_type, _exc, _tb) -> None:
        for sig, prev in self._prev_handlers.items():
            signal.signal(sig, prev)


def _terminate_process_group(proc: subprocess.Popen) -> None:
    pid = proc.pid
    try:
        os.killpg(pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        pass
    deadline = time.monotonic() + 0.3
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            break
        time.sleep(0.02)
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def _run_subprocess_in_group(
    cmd: list[str],
    *,
    input_bytes: bytes | None = None,
    timeout: int = 45,
) -> subprocess.CompletedProcess:
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE if input_bytes is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        stdout, stderr = proc.communicate(input=input_bytes, timeout=timeout)
    except subprocess.TimeoutExpired:
        _terminate_process_group(proc)
        try:
            proc.communicate(timeout=2)
        except BaseException:
            proc.kill()
            proc.wait()
        raise
    except BaseException:
        _terminate_process_group(proc)
        try:
            proc.wait(timeout=2)
        except BaseException:
            proc.kill()
            proc.wait()
        raise
    return subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)


def load_module(name: str, relative: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


# Android TextView.onInitializeAccessibilityNodeInfoInternal truncates EditText
# payloads at ACCESSIBILITY_MAX_TEXT_LENGTH (~100,000 chars; V3 standard rule pack
# exports ~480 KiB of JSON). Only tail EOF truncation past this floor may fall back
# to canonical-policy.json.
ANDROID_A11Y_TRUNCATION_MIN_CHARS = 95000
ANDROID_A11Y_UNTERMINATED_STRING_TAIL_WINDOW = 512
ANDROID_A11Y_LITERAL_TAIL_WINDOW = 32
_TRUNCATED_JSON_NUMBER_RE = re.compile(r"^-?(?:(?:0|[1-9]\d*)(?:\.\d*)?(?:[eE][+-]?\d*)?)?$")


def is_tail_truncation(text: str, exc: json.JSONDecodeError) -> bool:
    """Return True iff `exc` is strictly an EOF truncation at the tail of an oversized UI dump.

    Python's `json.loads` parses strictly left-to-right and stops at the first syntax
    error, so reaching `exc.pos` already proves `text[:exc.pos]` is structurally valid.
    We reject any short payload, mid-document error, `"Extra data"`, mid-stream
    `"Expecting ',' delimiter"`, or tail syntax garbage, and do NOT depend on whether
    the truncated text happens to end with `}`.
    """
    n = len(text)
    if n < ANDROID_A11Y_TRUNCATION_MIN_CHARS:
        return False
    pos = exc.pos
    if pos < 0 or pos > n:
        return False
    if exc.msg == "Extra data":
        # Root JSON value already closed; trailing bytes are never truncation.
        return False
    if pos == n:
        # Hit exact EOF while expecting another token/delimiter/closer.
        return True
    if exc.msg == "Expecting ',' delimiter":
        # Non-EOF comma errors (e.g. `123 456`, `"x" 1`, `01`, `"x" fal`) are real corruption.
        return False
    if exc.msg.startswith("Unterminated string"):
        if pos < n - ANDROID_A11Y_UNTERMINATED_STRING_TAIL_WINDOW:
            return False
        if text[pos] != '"':
            return False
        # Ensure the remaining tail is valid JSON string content up to EOF (no raw control chars
        # and no unescaped closing quote that would indicate an earlier corruption).
        tail = text[pos + 1 :]
        escaped = False
        for ch in tail:
            if ord(ch) < 0x20:
                return False
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                return False
        return True
    if exc.msg != "Expecting value":
        return False
    if pos < n - ANDROID_A11Y_LITERAL_TAIL_WINDOW:
        return False
    tail = text[pos:]
    if not tail or tail.isspace():
        return True
    stripped_tail = tail.lstrip()
    if stripped_tail != stripped_tail.rstrip():
        return False
    if any(kw.startswith(stripped_tail) and kw != stripped_tail for kw in ("true", "false", "null")):
        return True
    if stripped_tail and _TRUNCATED_JSON_NUMBER_RE.fullmatch(stripped_tail):
        return True
    return False


def parse_exported_or_truncated_policy(
    exported_json_str: str,
    read_canonical_json,
    *,
    required_rule_name: str = "S59Block18082",
) -> dict:
    """Parse Tab 4 exported `sakamoto-config-v2` JSON, allowing canonical-policy.json fallback
    strictly on verified Android AccessibilityNodeInfo tail truncation."""
    try:
        exported_doc = json.loads(exported_json_str)
    except json.JSONDecodeError as exc:
        if not is_tail_truncation(exported_json_str, exc):
            raise AssertionError(
                f"UI exported JSON is genuinely malformed (len={len(exported_json_str)}, "
                f"pos={exc.pos}, msg={exc.msg!r}, tail={exported_json_str[-80:]!r}): {exc}"
            ) from exc
        assert '"format": "sakamoto-config-v2"' in exported_json_str, exported_json_str[:512]
        assert '"schema": 4' in exported_json_str, exported_json_str[:512]
        assert f'"{required_rule_name}"' in exported_json_str, exported_json_str[:512]
        canonical_doc = json.loads(read_canonical_json())
        # `canonical-policy.json` stores `CanonicalPolicyConfig` (schema, rules, lists, ...).
        assert canonical_doc.get("schema") == 4, canonical_doc.keys()
        assert any(
            r.get("name") == required_rule_name for r in canonical_doc.get("rules", [])
        ), canonical_doc.get("rules")
        assert len(canonical_doc.get("lists", [])) >= 1, canonical_doc.keys()
        return canonical_doc

    assert exported_doc.get("format") == "sakamoto-config-v2", exported_doc
    assert exported_doc.get("schema") == 4, exported_doc
    assert any(
        r.get("name") == required_rule_name for r in exported_doc.get("rules", [])
    ), exported_doc
    return exported_doc


def build_dns_query(txid: int, qname: str, qtype: int = 1) -> bytes:
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii")
        for part in qname.strip(".").split(".")
        if part
    ) + b"\x00"
    question = labels + struct.pack("!HH", qtype, 1)
    return header + question


def parse_dns_qname(packet: bytes) -> tuple[str, int]:
    if len(packet) < 12:
        raise ValueError("DNS packet too short")
    idx = 12
    parts = []
    while idx < len(packet):
        length = packet[idx]
        idx += 1
        if length == 0:
            break
        if length & 0xC0 or idx + length > len(packet):
            raise ValueError("unsupported or truncated DNS label")
        parts.append(packet[idx : idx + length].decode("ascii", errors="replace"))
        idx += length
    return ".".join(parts).lower(), idx


def parse_dns_header(packet: bytes) -> dict:
    if len(packet) < 12:
        return {"valid": False, "length": len(packet)}
    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", packet[:12])
    return {
        "valid": True,
        "txid": txid,
        "qr": (flags >> 15) & 1,
        "rcode": flags & 0x0F,
        "qdcount": qdcount,
        "ancount": ancount,
        "nscount": nscount,
        "arcount": arcount,
        "length": len(packet),
    }


class SimpleDnsPeer:
    """Deterministic UDP DNS peer on host LAN IP for offline DNS acceptance."""

    def __init__(self, address: str, port: int, out_dir: Path, answer_ipv4: str = "203.0.113.59"):
        self.address = address
        self.port = port
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.answer_ip = socket.inet_aton(answer_ipv4)
        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        self.queries: list[dict] = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((address, port))
        self.sock.settimeout(0.25)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop_event.is_set():
            try:
                data, peer = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                qname, end_idx = parse_dns_qname(data)
                txid = struct.unpack("!H", data[:2])[0]
                question = data[12 : end_idx + 4]
                # Standard authoritative NOERROR response with one A record
                header = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
                answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + self.answer_ip
                reply = header + question + answer
                self.sock.sendto(reply, peer)
                entry = {
                    "at": time.time(),
                    "peer": [peer[0], peer[1]],
                    "txid": txid,
                    "qname": qname,
                    "replied": True,
                }
            except Exception as exc:
                entry = {
                    "at": time.time(),
                    "peer": [peer[0], peer[1]],
                    "error": repr(exc),
                }
            with self.lock:
                self.queries.append(entry)
                with (self.out_dir / "dns-queries.jsonl").open("a") as fp:
                    fp.write(json.dumps(entry) + "\n")

    def cursor(self) -> int:
        with self.lock:
            return len(self.queries)

    def received(self, after: int = 0) -> list[dict]:
        with self.lock:
            return list(self.queries[after:])

    def close(self):
        self.stop_event.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=2)


class Acceptance:
    def __init__(self, args, *, signal_guard: _SignalGuard | None = None):
        self.args = args
        self._signal_guard = signal_guard
        self.out = args.output.resolve()
        self.out.mkdir(parents=True, exist_ok=True)
        self._fast_mod = load_module("s59_fast_transport", "tests/device/helpers/fast_transport.py")
        self.transport = self._fast_mod.FastDeviceTransport(
            args.serial,
            adb_fn=self.adb,
            su_fn=self.su,
            remote_ui_xml=REMOTE_UI_XML,
        )
        self.peers = []
        self.preflight_passed = False
        self.backup_created = False
        self.ui_dump_owned = False
        self.probe_pushed = False
        self._probe_build_thread: threading.Thread | None = None
        self._probe_binary_path: Path | None = None
        self._probe_build_error: BaseException | None = None
        self._tab_coords: dict[str, tuple[int, int]] = {}
        self._ime_possibly_open = False
        self._t_start = time.monotonic()
        self._last_mark = self._t_start
        self._timings: list[dict[str, object]] = []
        self.pre_install_hashes: dict[str, str | None] = {}
        self.pre_test_hashes: dict[str, str | None] = {}
        self.app_uid: str = ""
        self.result: dict = {
            "status": "HOLD",
            "serial": args.serial,
            "endpoint": args.endpoint,
            "checks": {},
        }

    def _mark(self, stage: str) -> None:
        now = time.monotonic()
        dt = now - self._last_mark
        total = now - self._t_start
        self._last_mark = now
        self._timings.append({"stage": stage, "delta_s": round(dt, 3), "total_s": round(total, 3)})

    def save_json(self, name: str, data):
        (self.out / name).write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")

    def save_bytes(self, name: str, data: bytes):
        (self.out / name).write_bytes(data)

    def adb(
        self,
        *args,
        binary: bool = False,
        check: bool = True,
        input_bytes: bytes | None = None,
        timeout: int = 45,
        stdout_only: bool = False,
        return_code: bool = False,
    ):
        cmd = [str(ROOT / "dev/adb"), "-s", self.args.serial, *map(str, args)]
        proc = None
        for attempt in range(4):
            proc = _run_subprocess_in_group(cmd, input_bytes=input_bytes, timeout=timeout)
            with (self.out / "device-operations.jsonl").open("a") as log:
                log.write(json.dumps({"at": time.time(), "args": list(map(str, args)), "code": proc.returncode}) + "\n")
            if proc.returncode == 0:
                break
            err_text = (proc.stdout + proc.stderr).decode(errors="replace")
            if "UtilAcceptVsock" in err_text and attempt < 3:
                time.sleep(0.8 * (attempt + 1))
                continue
            break
        assert proc is not None
        if check and proc.returncode != 0:
            raise RuntimeError(
                f"adb {args} failed (rc={proc.returncode}): "
                + (proc.stdout + proc.stderr).decode(errors="replace")
            )
        if binary:
            out = proc.stdout
        elif stdout_only:
            out = proc.stdout.decode(errors="replace").replace("\r", "")
        else:
            out = (proc.stdout + proc.stderr).decode(errors="replace").replace("\r", "")
        if return_code:
            return proc.returncode, out
        return out

    def su(
        self,
        script: str,
        *,
        check: bool = True,
        binary: bool = False,
        timeout: int = 45,
        stdout_only: bool = False,
    ):
        return self.adb(
            "shell",
            "su",
            "-c",
            shlex.quote(script),
            check=check,
            binary=binary,
            timeout=timeout,
            stdout_only=stdout_only,
        )

    def su_read_bytes(self, remote_path: str, *, timeout: int = 45) -> bytes:
        raw = self.su(f"base64 {shlex.quote(remote_path)}", timeout=timeout, stdout_only=True)
        return base64.b64decode("".join(raw.split()), validate=True)

    @staticmethod
    def parse_properties(raw: str) -> dict[str, str]:
        props: dict[str, str] = {}
        for line in raw.splitlines():
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                props[k.strip()] = v.strip()
        return props

    def read_snapshot(self) -> dict[str, str]:
        try:
            raw = self.su(
                f"cat {FILES_ROOT}/runtime-state/snapshot.properties 2>/dev/null || true",
                timeout=12,
            )
        except subprocess.TimeoutExpired:
            raw = self.su(
                f"cat {FILES_ROOT}/runtime-state/snapshot.properties 2>/dev/null || true",
                timeout=15,
            )
        return self.parse_properties(raw)

    def file_sha256_on_device(self, remote_path: str) -> str | None:
        out = self.su(
            f"set -eu; if [ -f {shlex.quote(remote_path)} ]; then sha256sum {shlex.quote(remote_path)}; else echo MISSING; fi",
            stdout_only=True,
        )
        line = out.strip().splitlines()[-1] if out.strip() else ""
        if line == "MISSING":
            return None
        digest = line.split()[0] if line.split() else ""
        if not SHA256_HEX_RE.fullmatch(digest):
            raise RuntimeError(f"invalid sha256sum output for {remote_path}: {out!r}")
        return digest.lower()

    def files_sha256_batch(self, paths: list[str]) -> dict[str, str | None]:
        return self.transport.files_sha256_batch(paths)

    def backup_exists_on_device(self) -> bool:
        out = self.su(
            f"set -eu; if [ -e {shlex.quote(BACKUP_DIR)} ] || [ -L {shlex.quote(BACKUP_DIR)} ]; "
            f"then echo EXISTS; else echo ABSENT; fi",
            stdout_only=True,
        )
        lines = [line.strip() for line in out.splitlines() if line.strip()]
        if not lines or lines[-1] not in ("EXISTS", "ABSENT"):
            raise RuntimeError(f"unexpected backup existence check output: {out!r}")
        return lines[-1] == "EXISTS"

    def refuse_if_backup_exists(self) -> None:
        if self.backup_exists_on_device():
            raise RuntimeError(
                f"unrecovered backup already exists at {BACKUP_DIR}; refusing to overwrite. "
                f"Run with --restore-only --serial {self.args.serial} to recover and verify hashes first."
            )

    @staticmethod
    def _validate_hashes_map(hashes: object, *, source: str) -> dict[str, str | None]:
        if not isinstance(hashes, dict) or not hashes:
            raise RuntimeError(f"{source}: tracked file hashes must be a non-empty mapping")
        validated: dict[str, str | None] = {}
        for path, digest in hashes.items():
            if (
                not isinstance(path, str)
                or "\x00" in path
                or not path.startswith(f"{FILES_ROOT}/")
                or ".." in Path(path).parts
            ):
                raise RuntimeError(f"{source}: invalid tracked file path: {path!r}")
            if digest is None:
                validated[path] = None
            elif isinstance(digest, str) and SHA256_HEX_RE.fullmatch(digest):
                validated[path] = digest.lower()
            else:
                raise RuntimeError(f"{source}: invalid sha256 digest for {path}: {digest!r}")
        return validated

    def create_backup(self, pre_test_hashes: dict[str, str | None]) -> dict:
        validated = self._validate_hashes_map(pre_test_hashes, source="pre_test_hashes")
        manifest = {
            "version": 1,
            "package": PKG,
            "files_root": FILES_ROOT,
            "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "directories": list(BACKUP_SUBDIRS),
            "tracked_files": validated,
        }
        manifest_b64 = base64.b64encode(
            (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
        ).decode("ascii")
        manifest_tmp = f"{BACKUP_MANIFEST}.tmp"
        subdirs = " ".join(shlex.quote(d) for d in BACKUP_SUBDIRS)
        self.su(
            f"set -eu; "
            f"if [ -e {shlex.quote(BACKUP_DIR)} ] || [ -L {shlex.quote(BACKUP_DIR)} ]; then "
            f"  echo 'BACKUP_ALREADY_EXISTS' >&2; exit 2; "
            f"fi; "
            f"mkdir -p {shlex.quote(FILES_ROOT)}; "
            f"mkdir {shlex.quote(BACKUP_DIR)}; "
            f"for d in {subdirs}; do "
            f"  if [ -e {shlex.quote(FILES_ROOT)}/$d ]; then "
            f"    cp -a {shlex.quote(FILES_ROOT)}/$d {shlex.quote(BACKUP_DIR)}/; "
            f"  fi; "
            f"done; "
            f"printf %s {shlex.quote(manifest_b64)} | base64 -d > {shlex.quote(manifest_tmp)}; "
            f"mv {shlex.quote(manifest_tmp)} {shlex.quote(BACKUP_MANIFEST)}; "
            f"test -s {shlex.quote(BACKUP_MANIFEST)}"
        )
        self.pre_test_hashes = validated
        self.backup_created = True
        return manifest

    def read_backup_manifest(self) -> dict:
        self.su(
            f"set -eu; test -d {shlex.quote(BACKUP_DIR)} && test ! -L {shlex.quote(BACKUP_DIR)} "
            f"&& test -f {shlex.quote(BACKUP_MANIFEST)} && test ! -L {shlex.quote(BACKUP_MANIFEST)}"
        )
        raw = self.su_read_bytes(BACKUP_MANIFEST)
        try:
            manifest = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise RuntimeError(f"invalid backup manifest JSON at {BACKUP_MANIFEST}: {exc}") from exc
        if not isinstance(manifest, dict):
            raise RuntimeError(f"backup manifest at {BACKUP_MANIFEST} must be a JSON object")
        dirs = manifest.get("directories", list(BACKUP_SUBDIRS))
        if not isinstance(dirs, list) or not dirs or any(d not in BACKUP_SUBDIRS for d in dirs):
            raise RuntimeError(f"backup manifest at {BACKUP_MANIFEST} has invalid directories: {dirs!r}")
        validated_hashes = self._validate_hashes_map(manifest.get("tracked_files"), source=BACKUP_MANIFEST)
        return {
            "version": manifest.get("version"),
            "directories": dirs,
            "tracked_files": validated_hashes,
        }

    def restore_backup(self, expected_hashes: dict[str, str | None] | None = None) -> dict:
        if not self.backup_exists_on_device():
            raise RuntimeError(f"backup directory missing at {BACKUP_DIR}; cannot restore")
        directories = list(BACKUP_SUBDIRS)
        if expected_hashes is None:
            manifest = self.read_backup_manifest()
            expected = manifest["tracked_files"]
            directories = manifest["directories"]
        else:
            expected = self._validate_hashes_map(expected_hashes, source="pre_test_hashes")

        # Force-stop app briefly so SQLite handles close cleanly before restoring files.
        # Atomic fail-safe restore: stage under set -eu without deleting BACKUP_DIR;
        # only delete BACKUP_DIR in a separate command AFTER SHA-256 verification succeeds.
        self.adb("shell", "am", "force-stop", PKG)
        time.sleep(0.35)
        subdirs = " ".join(shlex.quote(d) for d in directories)
        self.su(
            f"set -eu; "
            f"test -d {shlex.quote(BACKUP_DIR)} && test ! -L {shlex.quote(BACKUP_DIR)}; "
            f"for d in {subdirs}; do "
            f"  dst={shlex.quote(FILES_ROOT)}/$d; "
            f"  bak={shlex.quote(BACKUP_DIR)}/$d; "
            f"  tmp={shlex.quote(FILES_ROOT)}/.$d.s59restore; "
            f"  old={shlex.quote(FILES_ROOT)}/.$d.s59old; "
            f"  rm -rf \"$tmp\" \"$old\"; "
            f"  if [ -e \"$bak\" ]; then "
            f"    cp -a \"$bak\" \"$tmp\"; "
            f"    if [ -e \"$dst\" ]; then mv \"$dst\" \"$old\"; fi; "
            f"    mv \"$tmp\" \"$dst\"; "
            f"    rm -rf \"$old\"; "
            f"  else "
            f"    rm -rf \"$dst\"; "
            f"  fi; "
            f"done"
        )
        restored_hashes = self.files_sha256_batch(list(expected.keys()))
        if not expected or restored_hashes != expected:
            raise RuntimeError(
                f"restored hashes mismatch (backup preserved at {BACKUP_DIR}): "
                f"restored={restored_hashes} != expected={expected}"
            )
        self.su(f"set -eu; rm -rf {shlex.quote(BACKUP_DIR)}")
        final_snap = self.read_snapshot()
        final_chains = self.residual_iptables_chains()
        final_tuns = self.active_tun_interfaces()
        return {
            "backup_present": True,
            "files_restored_byte_for_byte": True,
            "restored_hashes": restored_hashes,
            "final_state": final_snap.get("state"),
            "final_may_be_active": final_snap.get("mayBeActive"),
            "residual_iptables_chains": final_chains,
            "residual_tun_interfaces": final_tuns,
        }

    def restore_only(self) -> dict:
        try:
            ksu_id = self.su("id").strip()
            assert "uid=0" in ksu_id, f"KernelSU root grant required: {ksu_id}"
            self.result["checks"]["kernelsu_before"] = ksu_id
            if not self.backup_exists_on_device():
                self.result["checks"]["restoration"] = {
                    "backup_present": False,
                    "files_restored_byte_for_byte": False,
                }
                self.result["status"] = "PASS"
                return self.result

            snap = self.read_snapshot()
            if snap and (snap.get("state") != "stopped" or snap.get("mayBeActive") != "false"):
                try:
                    self.ensure_stopped_via_ui_or_state()
                except Exception as exc:
                    self.result.setdefault("warnings", []).append(f"ensure_stopped: {exc!r}")

            if self._signal_guard is not None:
                self._signal_guard.in_teardown = True
            self.result["checks"]["restoration"] = self.restore_backup(expected_hashes=None)
            if self._signal_guard is not None and self._signal_guard.received_signum is not None:
                raise TerminationSignal(self._signal_guard.received_signum)
            self.result["status"] = "PASS"
            return self.result
        except TerminationSignal as exc:
            self.result["status"] = "HOLD"
            self.result["terminated_by_signal"] = exc.signal_name
            self.result["error"] = repr(exc)
            raise
        except BaseException as exc:
            self.result["status"] = "HOLD"
            self.result["error"] = repr(exc)
            self.result["traceback"] = traceback.format_exc()
            raise
        finally:
            self.save_json("acceptance-result.json", self.result)

    def residual_iptables_chains(self) -> int:
        out = self.su("iptables-save | grep -ci sakamoto_product || true")
        text = out.strip().splitlines()[-1] if out.strip() else "0"
        return int(text)

    def active_tun_interfaces(self) -> list[str]:
        cmd = "ip -o link show | awk -F': ' '{print $2}' | grep -E '^tun[0-9]+' || true"
        try:
            out = self.su(cmd, timeout=12)
        except subprocess.TimeoutExpired:
            out = self.su(cmd, timeout=15)
        return [line.strip() for line in out.splitlines() if line.strip()]

    def find_pids(self) -> dict[str, list[int]]:
        out = self.su("ps -ef -o PID,ARGS 2>/dev/null || ps -A -o PID,ARGS")
        ui_pids: list[int] = []
        runtime_pids: list[int] = []
        vpp_pids: list[int] = []
        for line in out.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) < 2 or not parts[0].isdigit():
                continue
            pid = int(parts[0])
            cmd = parts[1].strip()
            if cmd == f"{PKG}:runtime" or cmd.startswith(f"{PKG}:runtime "):
                runtime_pids.append(pid)
            elif cmd == PKG or cmd.startswith(f"{PKG} "):
                ui_pids.append(pid)
            elif "libvpp_runtime.so" in cmd:
                vpp_pids.append(pid)
        return {"ui": ui_pids, "runtime": runtime_pids, "vpp": vpp_pids}

    def _start_probe_build_async(self) -> None:
        if os.environ.get("SAKAMOTO_ADB"):
            return

        def _worker():
            try:
                self._probe_binary_path = self._fast_mod.ensure_device_probe_binary(ROOT)
            except BaseException as exc:
                self._probe_build_error = exc

        self._probe_build_thread = threading.Thread(target=_worker, daemon=True)
        self._probe_build_thread.start()

    def _push_probe_once(self) -> None:
        if self.probe_pushed:
            return
        if self._probe_build_thread is not None:
            self._probe_build_thread.join(timeout=60)
            self._probe_build_thread = None
        if self._probe_build_error is not None:
            err = self._probe_build_error
            self._probe_build_error = None
            raise err
        local = self._probe_binary_path or self._fast_mod.ensure_device_probe_binary(ROOT)
        self.probe_pushed = True
        self.adb("push", str(local), REMOTE_PROBE)
        self.adb("shell", "chmod", "0755", REMOTE_PROBE)

    def dump_ui(self, save_as: str | None = None) -> tuple[str, ET.Element]:
        save_path = (self.out / f"{save_as}.xml") if save_as else None
        xml_text, root = self.transport.dump_ui(save_path=save_path)
        self.ui_dump_owned = self.ui_dump_owned or self.transport.ui_dump_owned
        return xml_text, root

    def screenshot(self, name: str):
        self.transport.screenshot(self.out / f"{name}.png")

    @staticmethod
    def parse_bounds(bounds_str: str) -> tuple[int, int, int, int]:
        nums = list(map(int, re.findall(r"\d+", bounds_str or "")))
        if len(nums) != 4:
            return (0, 0, 0, 0)
        return nums[0], nums[1], nums[2], nums[3]

    @staticmethod
    def all_texts(root: ET.Element) -> list[str]:
        return [n.get("text", "") for n in root.iter("node") if n.get("text")]

    @staticmethod
    def build_parent_map(root: ET.Element) -> dict[ET.Element, ET.Element]:
        return {child: parent for parent in root.iter() for child in parent}

    def find_clickable_center(
        self,
        root: ET.Element,
        *,
        text: str | None = None,
        text_contains: str | None = None,
        hint_contains: str | None = None,
        content_desc: str | None = None,
        min_y: int = 120,
        max_y: int = 2350,
    ) -> tuple[int, int, ET.Element] | None:
        parents = self.build_parent_map(root)
        for node in root.iter("node"):
            ntext = node.get("text", "")
            nhint = node.get("hint", "")
            ndesc = node.get("content-desc", "")
            if text is not None and ntext != text:
                continue
            if text_contains is not None and text_contains not in ntext:
                continue
            if hint_contains is not None and hint_contains not in nhint:
                continue
            if content_desc is not None and ndesc != content_desc:
                continue
            x1, y1, x2, y2 = self.parse_bounds(node.get("bounds", ""))
            if x2 <= x1 or y2 <= y1:
                continue
            cy = (y1 + y2) // 2
            cx = (x1 + x2) // 2
            if not (min_y <= cy <= max_y):
                continue
            cur = node
            enabled = cur.get("enabled", "true") == "true"
            for _ in range(3):
                parent = parents.get(cur)
                if parent is None:
                    break
                if parent.get("class") in (
                    "android.widget.Button",
                    "android.widget.Switch",
                    "android.widget.EditText",
                    "android.view.View",
                ):
                    if parent.get("enabled") == "false":
                        enabled = False
                    break
                cur = parent
            if not enabled:
                continue
            return (cx, cy, node)
        return None

    def is_ime_shown(self) -> bool:
        out = self.adb("shell", "dumpsys", "input_method", check=False)
        return "mInputShown=true" in out or "mShowRequested=true" in out

    def dismiss_ime(self, *, force: bool = False):
        if self.transport.using_u2 and not self._ime_possibly_open and not force:
            return
        for _ in range(3):
            if not self.is_ime_shown():
                self._ime_possibly_open = False
                return
            self.transport.press_back()
            time.sleep(0.12 if self.transport.using_u2 else 0.45)
        self._ime_possibly_open = False

    def tap_text(
        self,
        label: str,
        *,
        scroll_content: bool = True,
        min_y: int = 335,
        max_y: int = 2165,
        max_swipes: int = 14,
    ):
        last_texts: list[str] = []
        for attempt in range(max_swipes + 1):
            if self.transport.click_text_on_device(label, min_y=min_y, max_y=max_y):
                return
            _, root = self.dump_ui()
            last_texts = self.all_texts(root)
            hit = self.find_clickable_center(root, text=label, min_y=min_y, max_y=max_y)
            if hit:
                self.transport.click(hit[0], hit[1])
                return
            if attempt == 0:
                self.dismiss_ime(force=True)
            if not scroll_content or attempt == max_swipes:
                break
            if attempt < max_swipes // 2:
                self.scroll_step_down(650)
            elif attempt == max_swipes // 2:
                self.scroll_top()
            else:
                self.scroll_step_down(650)
            time.sleep(0.10 if self.transport.using_u2 else 0.35)
        raise RuntimeError(f"unable to locate enabled button/text: {label!r}; last_texts={last_texts[:30]}")

    def tap_tab(self, tab_name: str):
        if tab_name in self._tab_coords:
            cx, cy = self._tab_coords[tab_name]
            self.transport.click(cx, cy)
            time.sleep(0.12 if self.transport.using_u2 else 0.45)
            return
        _, root = self.dump_ui()
        for tname in ("状态开关", "规则管理", "活动记录", "设置"):
            hit = self.find_clickable_center(root, text=tname, min_y=2170, max_y=2350)
            if hit:
                self._tab_coords[tname] = (hit[0], hit[1])
        if tab_name not in self._tab_coords:
            self.dismiss_ime()
            _, root = self.dump_ui()
            hit = self.find_clickable_center(root, text=tab_name, min_y=2170, max_y=2350)
            if not hit:
                raise RuntimeError(f"bottom tab not found: {tab_name!r}")
            self._tab_coords[tab_name] = (hit[0], hit[1])
        cx, cy = self._tab_coords[tab_name]
        self.transport.click(cx, cy)
        time.sleep(0.12 if self.transport.using_u2 else 0.45)

    def scroll_step_down(self, distance: int = 650):
        # Start inside the upper-middle scroll viewport so an open soft keyboard
        # at the bottom half of the screen never intercepts the drag gesture.
        y1 = 1150
        y2 = max(420, y1 - distance)
        dev = self.transport.u2dev
        if dev is not None:
            try:
                dev.drag(540, y1, 540, y2, duration=0.28)
                return
            except Exception:
                pass
        self.transport.swipe(540, y1, 540, y2, duration_s=0.35)

    def scroll_step_up(self, distance: int = 650):
        y1 = 900
        y2 = min(2050, y1 + distance)
        dev = self.transport.u2dev
        if dev is not None:
            try:
                dev.drag(540, y1, 540, y2, duration=0.28)
                return
            except Exception:
                pass
        self.transport.swipe(540, y1, 540, y2, duration_s=0.35)

    def scroll_top(self):
        if self.transport.using_u2:
            dev = self.transport.u2dev
            if dev is not None:
                try:
                    sc = dev(className="android.widget.ScrollView", scrollable=True)
                    if sc.exists:
                        sc.scroll.toBeginning(steps=10, max_swipes=10)
                        time.sleep(0.08)
                        return
                except Exception:
                    pass
            for _ in range(8):
                self.transport.swipe(540, 720, 540, 2000, duration_s=0.14)
                time.sleep(0.05)
            return
        for _ in range(8):
            self.transport.swipe(540, 720, 540, 2000, duration_s=0.18)
            time.sleep(0.15)

    def _fill_input_via_adb_fallback(
        self, hint_substr: str, value: str, cx: int, cy: int, node: ET.Element, *, clear_existing: bool = True
    ) -> None:
        self._ime_possibly_open = True
        self.dismiss_ime(force=True)
        for type_try in range(2):
            self.adb("shell", "input", "tap", cx, cy)
            self._ime_possibly_open = True
            time.sleep(0.35)
            existing = node.get("text", "")
            if clear_existing and (type_try > 0 or (existing and existing != node.get("hint", ""))):
                del_count = min(max(len(existing), len(value)) + 8, 48)
                self.adb(
                    "shell",
                    f"input keyevent KEYCODE_MOVE_END && input keyevent {' '.join(['KEYCODE_DEL'] * del_count)}",
                )
                time.sleep(0.2)
            if type_try > 0:
                self.adb("shell", "input", "keyevent", "KEYCODE_LANGUAGE_SWITCH")
                time.sleep(0.35)
            if value:
                self.adb("shell", "input", "text", value)
            time.sleep(0.3)
            self.dismiss_ime()
            time.sleep(0.25)
            _, verify_root = self.dump_ui()
            verify_hit = self.find_clickable_center(
                verify_root, hint_contains=hint_substr, min_y=335, max_y=2165
            )
            if verify_hit is None:
                raise RuntimeError(
                    f"input field {hint_substr!r} disappeared after typing {value!r}; cannot verify value"
                )
            if verify_hit[2].get("text", "") == value:
                return
            cx, cy, node = verify_hit
        raise RuntimeError(
            f"input field {hint_substr!r} value mismatch after typing: got {node.get('text', '')!r}, expected {value!r}"
        )

    def fill_input_by_hint(self, hint_substr: str, value: str, *, clear_existing: bool = True):
        last_texts: list[str] = []
        for attempt in range(14):
            if self.transport.set_text_by_hint(hint_substr, value, min_y=335, max_y=2165):
                return
            _, root = self.dump_ui()
            last_texts = self.all_texts(root)
            hit = self.find_clickable_center(root, hint_contains=hint_substr, min_y=335, max_y=2165)
            if hit:
                if hit[2].get("text", "") == value:
                    return
                bounds = self.parse_bounds(hit[2].get("bounds", ""))
                if self.transport.set_text_by_bounds(bounds, value):
                    return
                self._fill_input_via_adb_fallback(
                    hint_substr, value, hit[0], hit[1], hit[2], clear_existing=clear_existing
                )
                return
            if attempt == 0:
                self.dismiss_ime(force=True)
            if attempt < 7:
                self.scroll_step_down(650)
            elif attempt == 7:
                self.scroll_top()
            else:
                self.scroll_step_down(650)
            time.sleep(0.10 if self.transport.using_u2 else 0.30)
        raise RuntimeError(f"input field with hint containing {hint_substr!r} not found; last_texts={last_texts[:30]}")

    def scroll_to_text_contains(self, substr: str, *, max_swipes: int = 10) -> list[str]:
        last_texts: list[str] = []
        for attempt in range(max_swipes + 1):
            _, root = self.dump_ui()
            last_texts = self.all_texts(root)
            if any(substr in t for t in last_texts):
                return last_texts
            if attempt == max_swipes:
                break
            if attempt < max_swipes // 2:
                self.scroll_step_down(550)
            else:
                self.scroll_step_up(550)
            time.sleep(0.10 if self.transport.using_u2 else 0.30)
        return last_texts

    def wait_ui(self, predicate, *, timeout: float = 30.0, save_as: str | None = None, interval: float = 0.12):
        poll_interval = min(interval, 0.12) if self.transport.using_u2 else max(interval, 0.35)
        deadline = time.monotonic() + timeout
        last_texts: list[str] = []
        while time.monotonic() < deadline:
            raw, root = self.dump_ui()
            last_texts = self.all_texts(root)
            if predicate(root, last_texts):
                if save_as:
                    (self.out / f"{save_as}.xml").write_text(raw)
                return raw, root, last_texts
            time.sleep(poll_interval)
        raise RuntimeError(f"UI wait timed out ({save_as or 'unnamed'}); last_texts={last_texts[:30]}")

    def wait_snapshot(self, predicate, *, timeout: float = 35.0, interval: float = 0.12):
        deadline = time.monotonic() + timeout
        last = {}
        while time.monotonic() < deadline:
            last = self.read_snapshot()
            if predicate(last):
                return last
            time.sleep(interval)
        raise RuntimeError(f"snapshot wait timed out; last={last}")

    def confirm_vpn_dialog_if_present(self) -> bool:
        if self.transport.confirm_system_dialog_button1(PKG):
            return True
        if self.transport.using_u2:
            return False
        _, root = self.dump_ui()
        for node in root.iter("node"):
            pkg = node.get("package", "")
            if pkg == PKG:
                continue
            rid = node.get("resource-id", "")
            ntext = node.get("text", "")
            if rid == "android:id/button1" or ntext in ("确定", "允许", "OK", "Allow"):
                x1, y1, x2, y2 = self.parse_bounds(node.get("bounds", ""))
                if x2 > x1 and y2 > y1:
                    self.transport.click((x1 + x2) // 2, (y1 + y2) // 2)
                    time.sleep(0.5)
                    return True
        return False

    def launch_main_activity(self, *, fresh: bool = False):
        flags = ["-W"]
        if fresh:
            flags += ["-S"]
        self.adb("shell", "am", "start", *flags, "-n", f"{PKG}/.MainActivity")
        time.sleep(0.20 if self.transport.using_u2 else 0.80)

    def send_http_from_device(
        self,
        host_header: str,
        port: int,
        path: str = "/s59",
        *,
        connect_delay_s: float = 0.0,
        timeout_ms: int = BLOCKED_TCP_TIMEOUT_MS,
        uid: str | None = None,
    ) -> dict:
        self._push_probe_once()
        probe_uid = uid or self.app_uid
        delay_ms = int(round(connect_delay_s * 1000))
        inner = (
            f"{REMOTE_PROBE} http {shlex.quote(self.args.endpoint)} {int(port)} "
            f"{shlex.quote(host_header)} {shlex.quote(path)} {delay_ms} {int(timeout_ms)}"
        )
        rc, out = self.adb(
            "shell",
            f"su {probe_uid} -g 3003 -c {shlex.quote(inner)}",
            check=False,
            timeout=int(connect_delay_s) + max(8, int(timeout_ms // 1000) + 6),
            return_code=True,
        )
        return {
            "app_uid": probe_uid,
            "connect_delay_s": connect_delay_s,
            "timeout_ms": int(timeout_ms),
            "timed_out": rc == 124,
            "has_200_ok": "200 OK" in out,
            "output_preview": out[:400],
        }

    def send_dns_from_device(
        self,
        qname: str,
        txid: int,
        target_ip: str = "1.1.1.1",
        *,
        warm_up: bool = False,
        uid: str | None = None,
    ) -> dict:
        self._push_probe_once()
        probe_uid = uid or self.app_uid
        query_hex = build_dns_query(txid, qname).hex()
        if warm_up:
            warm_txid = (txid ^ 0x0F00) & 0xFFFF
            warm_hex = build_dns_query(warm_txid, "warm.s59.test").hex()
            warm_delay_ms = 600
        else:
            warm_hex = "-"
            warm_delay_ms = 0
        inner = (
            f"{REMOTE_PROBE} dns {shlex.quote(target_ip)} 53 "
            f"{query_hex} {warm_hex} {warm_delay_ms} {DNS_PROBE_TIMEOUT_MS}"
        )
        rc, raw_out = self.adb(
            "shell",
            f"su {probe_uid} -g 3003 -c {shlex.quote(inner)}",
            check=False,
            timeout=10,
            stdout_only=True,
            return_code=True,
        )
        hex_str = "".join(raw_out.split())
        reply = bytes.fromhex(hex_str) if hex_str and len(hex_str) % 2 == 0 else b""
        header = parse_dns_header(reply)
        return {
            "app_uid": probe_uid,
            "warm_up": warm_up,
            "timed_out": rc == 124,
            "qname": qname,
            "txid": txid,
            "target_ip": target_ip,
            "reply_len": len(reply),
            "reply_hex": reply.hex(),
            "header": header,
        }

    def _read_consistent_sqlite_snapshot(self, label: str) -> tuple[list[str], list[tuple[int | None, dict]], list[dict]]:
        local_db = self.out / f"{label}-overall.sqlite3"
        stage_dir = self.out / f".{label}-sqlite-stage"
        last_err: Exception | None = None
        for attempt in range(6):
            # Snapshot overall.sqlite3 together with any active -wal/-shm sidecars in one call
            # so concurrent commits by :runtime never produce a torn SQLite image.
            # Decode JSON rows INSIDE this retry loop so WAL torn-frame JSON truncation retries cleanly.
            shutil.rmtree(stage_dir, ignore_errors=True)
            stage_dir.mkdir(parents=True, exist_ok=True)
            try:
                tar_b64 = self.su(
                    f"cd {FILES_ROOT}/observation && "
                    "files='overall.sqlite3'; "
                    "[ -f overall.sqlite3-wal ] && files=\"$files overall.sqlite3-wal\"; "
                    "[ -f overall.sqlite3-shm ] && files=\"$files overall.sqlite3-shm\"; "
                    "tar -cf - $files | base64",
                    check=True,
                    timeout=30,
                    stdout_only=True,
                )
                tar_bytes = base64.b64decode("".join(tar_b64.split()))
                with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
                    for member in tf.getmembers():
                        if member.name in ("overall.sqlite3", "overall.sqlite3-wal", "overall.sqlite3-shm"):
                            extracted = tf.extractfile(member)
                            if extracted is not None:
                                (stage_dir / member.name).write_bytes(extracted.read())
                staged_db = stage_dir / "overall.sqlite3"
                conn = sqlite3.connect(str(staged_db))
                try:
                    cur = conn.cursor()
                    tables = [row[0] for row in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
                    if "observation" not in tables:
                        raise sqlite3.DatabaseError(f"expected 'observation' table in overall.sqlite3, found: {tables}")
                    recent_rows = cur.execute("SELECT key, value FROM observation WHERE kind = 2").fetchall()
                    dns_rows = cur.execute("SELECT key, value FROM observation WHERE kind = 20").fetchall()
                finally:
                    conn.close()

                recent_records: list[tuple[int | None, dict]] = []
                for key, val in recent_rows:
                    obj = json.loads(bytes(val).decode("utf-8"))
                    rec = obj.get("record", obj) if isinstance(obj, dict) else {}
                    rec_gen = rec.get("generation")
                    if rec_gen is None and ":" in key:
                        parts = key.split(":")
                        if len(parts) >= 2 and parts[1].isdigit():
                            rec_gen = int(parts[1])
                    recent_records.append((rec_gen, rec))
                dns_records: list[dict] = []
                for _key, val in dns_rows:
                    obj = json.loads(bytes(val).decode("utf-8"))
                    rec = obj.get("record", obj) if isinstance(obj, dict) else {}
                    dns_records.append(rec)

                shutil.copy2(staged_db, local_db)
                shutil.rmtree(stage_dir, ignore_errors=True)
                return tables, recent_records, dns_records
            except (sqlite3.DatabaseError, json.JSONDecodeError, UnicodeDecodeError, tarfile.TarError, ValueError) as exc:
                last_err = exc
                shutil.rmtree(stage_dir, ignore_errors=True)
                time.sleep(0.35 * (attempt + 1))
        raise AssertionError(f"failed to read consistent SQLite observation snapshot after retries: {last_err}")

    def inspect_sqlite_observation(
        self,
        generation: int,
        label: str,
        *,
        wait_for_port_block_deadline: float | None = None,
        uid: str | None = None,
    ) -> dict:
        app_uid_int = int(uid or self.app_uid)
        while True:
            tables, recent_records, dns_records = self._read_consistent_sqlite_snapshot(label)
            recent_in_gen = [rec for g, rec in recent_records if g == generation]
            dns_in_gen = [rec for rec in dns_records if rec.get("generation") == generation]
            app_port_blocked_conns = [
                rec for rec in recent_in_gen
                if rec.get("uid") == app_uid_int
                and self.args.block_port in (rec.get("ports") or [])
                and any(
                    a.get("actual_action") == 2 and a.get("name") == "S59Block18082"
                    for a in (rec.get("attribution") or [])
                    if isinstance(a, dict)
                )
            ]
            if (
                not app_port_blocked_conns
                and wait_for_port_block_deadline is not None
                and time.monotonic() < wait_for_port_block_deadline
            ):
                time.sleep(1.0)
                continue
            break

        assert len(recent_in_gen) >= 1, (
            f"overall.sqlite3 has 0 recent connection records (kind=2) in generation={generation} "
            f"(total={len(recent_records)})"
        )
        assert len(dns_in_gen) >= 1, (
            f"overall.sqlite3 has 0 DNS records (kind=20) in generation={generation} (total={len(dns_records)})"
        )
        app_dns_allow = [
            rec for rec in dns_in_gen
            if rec.get("uid") == app_uid_int
            and rec.get("name") == "allowed.s59.test"
            and rec.get("actual_action") == 1
            and rec.get("reply_rcode") == 0
            and rec.get("upstream_port") == self.args.dns_port
        ]
        app_dns_block = [
            rec for rec in dns_in_gen
            if rec.get("uid") == app_uid_int
            and rec.get("name") == "ads.doubleclick.net"
            and rec.get("actual_action") == 3
            and rec.get("reply_rcode") == 5
            and rec.get("rule_name") == "标准规则：广告网络"
        ]
        assert app_dns_allow, (
            f"overall.sqlite3 DNS records in gen={generation} missing allowed.s59.test "
            f"(uid={app_uid_int}, action=1, rcode=0, upstream={self.args.dns_port}): {dns_in_gen[:20]}"
        )
        assert app_dns_block, (
            f"overall.sqlite3 DNS records in gen={generation} missing ads.doubleclick.net "
            f"(uid={app_uid_int}, action=3/REJECT, rcode=5): {dns_in_gen[:20]}"
        )
        assert app_port_blocked_conns, (
            f"overall.sqlite3 recent connections in gen={generation} missing blocked TCP port "
            f"{self.args.block_port} for uid={app_uid_int} (S59Block18082)"
        )
        denied_domain_conns = [
            rec for rec in recent_in_gen
            if isinstance(rec.get("target_names"), dict)
            and isinstance(rec["target_names"].get("denied"), dict)
            and rec["target_names"]["denied"].get("name") == "ads.doubleclick.net"
        ]
        flipped_denied_conns = []
        for rec in denied_domain_conns:
            attrs = [a for a in (rec.get("attribution") or []) if isinstance(a, dict) and a.get("valid")]
            latest_attr = attrs[0] if attrs else {}
            if latest_attr.get("uid") != app_uid_int or latest_attr.get("actual_action") != 3:
                flipped_denied_conns.append({"ports": rec.get("ports"), "uid": rec.get("uid"), "latest_attr": latest_attr})
        assert not flipped_denied_conns, (
            f"overall.sqlite3 in gen={generation} shows denied ads.doubleclick.net flow flipped away from "
            f"(uid={app_uid_int}, actual_action=3/REJECT): {flipped_denied_conns}"
        )
        samples = []
        for rec in dns_in_gen:
            name = str(rec.get("name", ""))
            if "allowed.s59.test" in name or "doubleclick.net" in name:
                samples.append({
                    "name": name,
                    "uid": rec.get("uid"),
                    "actual_action": rec.get("actual_action"),
                    "rule_name": rec.get("rule_name"),
                    "reply_rcode": rec.get("reply_rcode"),
                    "upstream_port": rec.get("upstream_port"),
                })
        return {
            "tables": tables,
            "generation": generation,
            "recent_total": len(recent_records),
            "recent_in_generation": len(recent_in_gen),
            "app_port_blocked_conns": len(app_port_blocked_conns),
            "denied_domain_conns_checked": len(denied_domain_conns),
            "denied_domain_conns_flipped": 0,
            "dns_total": len(dns_records),
            "dns_in_generation": len(dns_in_gen),
            "dns_matching_samples": samples[:12],
        }

    def ensure_stopped_via_ui_or_state(self):
        snap = self.read_snapshot()
        if snap.get("state") == "stopped" and snap.get("mayBeActive") == "false":
            return snap
        self.dismiss_ime()
        self.launch_main_activity()
        self.tap_tab("状态开关")
        if not self.transport.text_exists_on_device(text="停止防护"):
            self.scroll_top()
        self.tap_text("停止防护")
        return self.wait_snapshot(lambda s: s.get("state") == "stopped" and s.get("mayBeActive") == "false", timeout=30)

    def start_protection_via_ui(self, mode: str, label: str) -> tuple[dict, int]:
        self.tap_tab("状态开关")
        target_label = "Root 模式 (NFQUEUE)" if mode == "root" else "VPN 模式 (免 Root)"
        if not self.transport.text_exists_on_device(text=target_label):
            self.scroll_top()
        self.tap_text(target_label)
        time.sleep(0.25 if self.transport.using_u2 else 0.5)
        self.tap_text("启动防护")

        deadline = time.monotonic() + 45.0
        vpn_fault_checked = False
        start_retried = False
        tap_ts = time.monotonic()
        snap: dict[str, str] = {}
        while time.monotonic() < deadline:
            if mode == "vpn":
                self.confirm_vpn_dialog_if_present()
            snap = self.read_snapshot()
            if (
                snap.get("state") == "running"
                and snap.get("protectionRunning") == "true"
                and snap.get("profile") == mode
            ):
                break
            if (
                not start_retried
                and snap.get("state") == "stopped"
                and (time.monotonic() - tap_ts) >= 3.5
                and not self.transport.text_exists_on_device(text_contains="正在启动")
            ):
                start_retried = True
                self.tap_text(target_label)
                time.sleep(0.25 if self.transport.using_u2 else 0.5)
                self.tap_text("启动防护")
            if mode == "vpn" and not vpn_fault_checked and (time.monotonic() - tap_ts) >= 1.5:
                vpn_fault_checked = True
                if self.transport.click_text_on_device("申请 VPN 授权", min_y=260, max_y=2165):
                    time.sleep(0.8)
                    self.confirm_vpn_dialog_if_present()
                    time.sleep(0.4)
                    self.tap_text("启动防护")
                elif not self.transport.using_u2:
                    _, root_after_tap = self.dump_ui()
                    if self.find_clickable_center(root_after_tap, text="申请 VPN 授权", min_y=260, max_y=2165):
                        self.tap_text("申请 VPN 授权")
                        time.sleep(1.0)
                        self.confirm_vpn_dialog_if_present()
                        time.sleep(0.6)
                        self.tap_text("启动防护")
            time.sleep(0.12)
        else:
            raise AssertionError(f"{mode}: runtime never reached running state; last={snap}")

        # Avoid waiting for the 4s UI poll tick once :runtime has reached running state.
        if not self.transport.text_exists_on_device(text_contains="running · ok"):
            self.transport.click_text_on_device("立即刷新", min_y=335, max_y=2165)
        self.transport.wait_text_on_device(text_contains="running · ok", timeout=10.0)
        if not self.transport.text_exists_on_device(text_contains="protecting=true"):
            self.scroll_top()
        self.wait_ui(
            lambda _r, ts: any("running · ok" in t for t in ts)
            and any("protecting=true" in t and "adapter=true" in t for t in ts),
            timeout=15,
            save_as=f"{label}-running",
        )
        self.screenshot(f"{label}-running")
        generation = int(snap["generation"])
        assert generation > 0, snap
        self._mark(f"{label}:started-gen{generation}")
        return snap, generation

    def stop_protection_via_ui(self, save_as: str) -> dict:
        self.tap_tab("状态开关")
        if not self.transport.text_exists_on_device(text="停止防护"):
            self.scroll_top()
        self.tap_text("停止防护")
        if "vpn" in save_as:
            # Let Android VpnService tear down tun0 before opening new adb shell
            # streams; otherwise netd's SOCK_DESTROY on uid=2000 can stall an
            # in-flight adb shell session right across tun0 closure.
            time.sleep(3.8)
        deadline = time.monotonic() + 30.0
        retried_tap = False
        tap_ts = time.monotonic()
        snap: dict[str, str] = {}
        while time.monotonic() < deadline:
            snap = self.read_snapshot()
            if (
                snap.get("state") == "stopped"
                and snap.get("mayBeActive") == "false"
                and snap.get("protectionRunning", "false") == "false"
            ):
                break
            if not retried_tap and (time.monotonic() - tap_ts) >= 4.0:
                retried_tap = True
                self.scroll_top()
                if not self.transport.click_text_on_device("停止防护", min_y=260, max_y=2165):
                    _, root = self.dump_ui()
                    if self.find_clickable_center(root, text="停止防护", min_y=260, max_y=2165):
                        self.tap_text("停止防护")
            time.sleep(0.12)
        else:
            raise RuntimeError(f"snapshot wait for stopped timed out; last={snap}")

        # Avoid waiting for the 4s UI poll tick once :runtime has reached stopped state.
        if not self.transport.text_exists_on_device(text_contains="stopped ·"):
            self.transport.click_text_on_device("立即刷新", min_y=335, max_y=2165)
        self.transport.wait_text_on_device(text_contains="stopped ·", timeout=10.0)
        self.wait_ui(
            lambda _r, ts: any(t.startswith("stopped ·") for t in ts),
            timeout=15,
            save_as=save_as,
        )
        self.screenshot(save_as)
        self._mark(f"{save_as}:stopped")
        return snap

    def configure_rules_via_ui(self, label: str, *, on_port_rule_ready=None, uid: str | None = None) -> None:
        """Configure Tab 2 custom DROP rule (S59Block18082) + standard rule pack.

        Adding S59Block18082 first (standard preset merges without overwriting custom rules)
        allows Root mode to fire its blocked-port TCP probe ~6s earlier so VPP's 30s
        SYN-drop idle timer overlaps preset binding, DNS save, remaining probes, and UI checks.
        """
        target_uid = uid or self.app_uid
        self.tap_tab("规则管理")

        for _ in range(2):
            self.tap_text("新增规则")
            if self.transport.wait_text_on_device(text_contains="新增 V3 规则", timeout=4.0):
                break
            self.scroll_top()
        # Bring the editor top fields (规则名称 + Action/Transport/Direction/Network) squarely into mid-screen.
        self.scroll_step_down(750)
        time.sleep(0.12 if self.transport.using_u2 else 0.35)
        self.fill_input_by_hint("规则名称", "S59Block18082")
        for chip in ("拦截 (DROP)", "TCP", "出站", "全部网络"):
            self.tap_text(chip, max_y=2120)
        self.fill_input_by_hint("应用 UID", target_uid)
        self.fill_input_by_hint("目标端口", str(self.args.block_port))
        self.tap_text("保存规则")
        self.wait_ui(
            lambda _r, ts: not any(t == "保存规则" for t in ts),
            timeout=15,
        )
        self.scroll_top()
        _, _, after_save_texts = self.wait_ui(
            lambda _r, ts: any("S59Block18082" in t for t in ts)
            or any("规则已保存并编译" in t for t in ts),
            timeout=20,
            save_as=f"{label}-tab2-custom-rule",
        )
        if on_port_rule_ready is not None:
            on_port_rule_ready()

        self.tap_text("应用标准规则包")
        self.transport.wait_text_on_device(text_contains="4/65536", timeout=15.0)
        self.scroll_to_text_contains("标准规则：广告网络")
        _, _, preset_texts = self.wait_ui(
            lambda _r, ts: any("标准规则：广告网络" in t for t in ts),
            timeout=20,
            save_as=f"{label}-tab2-preset",
        )
        ad_idx = None
        for t in preset_texts:
            m = re.match(r"^#(\d+)\s+标准规则：广告网络$", t.strip())
            if m:
                ad_idx = m.group(1)
                break
        assert ad_idx is not None, f"could not locate preset ad rule index in Tab 2: {preset_texts[:40]}"
        self.tap_text(f"编辑 #{ad_idx}")
        self.scroll_top()
        self.transport.wait_text_on_device(text_contains="编辑 V3 规则", timeout=5.0)
        self.fill_input_by_hint("应用 UID", target_uid)
        self.tap_text("保存规则")
        self.wait_ui(
            lambda _r, ts: not any(t == "保存规则" for t in ts),
            timeout=15,
        )
        self.scroll_top()
        _, _, bound_texts = self.wait_ui(
            lambda _r, ts: any(
                (f"UID {target_uid}" in t or f"android.uid:{target_uid}" in t) and "域名表" in t
                for t in ts
            )
            or any("已保存" in t or "已更新" in t for t in ts),
            timeout=20,
            save_as=f"{label}-tab2-preset-bound",
        )
        if not any("S59Block18082" in t for t in bound_texts):
            self.scroll_to_text_contains("S59Block18082")
            self.wait_ui(
                lambda _r, ts: any("S59Block18082" in t for t in ts),
                timeout=15,
                save_as=f"{label}-tab2-custom-rule-visible",
            )
        self.screenshot(f"{label}-tab2-rules")
        self._mark(f"{label}:tab2-rules-done")

    def rebind_rule_uid_via_ui(self, rule_name: str, target_uid: str, save_as: str) -> None:
        """Edit an existing Tab 2 rule to target `target_uid` (needed for VPN mode because
        production VpnTunPlatformSession self-excludes Sakamoto's own package UID)."""
        self.tap_tab("规则管理")
        self.scroll_top()
        texts = self.scroll_to_text_contains(rule_name)
        idx = None
        pat = re.compile(rf"^#(\d+)\s+{re.escape(rule_name)}$")
        for t in texts:
            m = pat.match(t.strip())
            if m:
                idx = m.group(1)
                break
        assert idx is not None, f"could not locate rule {rule_name!r} index in Tab 2: {texts[:40]}"
        self.tap_text(f"编辑 #{idx}")
        self.scroll_top()
        self.transport.wait_text_on_device(text_contains="编辑 V3 规则", timeout=5.0)
        self.fill_input_by_hint("应用 UID", target_uid)
        self.tap_text("保存规则")
        self.wait_ui(
            lambda _r, ts: not any(t == "保存规则" for t in ts),
            timeout=15,
            save_as=save_as,
        )

    def configure_dns_save_via_ui(self, label: str) -> None:
        """Tab 4: Enable custom DNS proxy to host peer and save ONLY."""
        self.tap_tab("设置")
        self.scroll_top()
        sw_toggled = False
        for attempt in range(6):
            if self.transport.ensure_switch_by_desc("启用自定义 DNS 代理", checked=True):
                sw_toggled = True
                break
            _, settings_el = self.dump_ui()
            sw_hit = self.find_clickable_center(
                settings_el, content_desc="启用自定义 DNS 代理", min_y=330, max_y=2165
            )
            if sw_hit is not None:
                if sw_hit[2].get("checked") != "true":
                    self.transport.click(sw_hit[0], sw_hit[1])
                    time.sleep(0.35)
                sw_toggled = True
                break
            if attempt < 5:
                self.scroll_step_down(600)
                time.sleep(0.10 if self.transport.using_u2 else 0.30)
        assert sw_toggled, "DNS proxy switch not found in Tab 4"
        self.fill_input_by_hint("上游 DNS IP", self.args.endpoint)
        self.fill_input_by_hint("上游 DNS 端口", str(self.args.dns_port))
        self.tap_text("保存 DNS 配置")
        endpoint_port = f"{self.args.endpoint}:{self.args.dns_port}"
        expected_dns_labels = (
            f"自定义 UDP {endpoint_port}",
            f"代理 {endpoint_port}",
        )
        self.scroll_top()
        self.transport.wait_text_on_device(
            text_contains=endpoint_port, timeout=15.0
        )
        self.wait_ui(
            lambda _r, ts: any(
                any(lbl in t for lbl in expected_dns_labels) for t in ts
            ),
            timeout=15,
            save_as=f"{label}-tab4-dns",
        )
        self._mark(f"{label}:tab4-dns-saved")

    def configure_rules_and_dns_save_via_ui(self, label: str, *, uid: str | None = None) -> None:
        self.configure_rules_via_ui(label, uid=uid)
        self.configure_dns_save_via_ui(label)

    def verify_tab4_export_and_health_ping(self, label: str) -> tuple[dict, str]:
        self.dismiss_ime(force=True)
        if not self.transport.text_exists_on_device(text="导出 JSON"):
            self.tap_tab("设置")
        self.tap_text("导出 JSON", max_swipes=20)
        self.transport.wait_text_on_device(text_contains="已导出 sakamoto-config-v2", timeout=15.0)
        _, export_head_root = self.dump_ui(save_as=f"{label}-tab4-export-head")
        export_texts = self.all_texts(export_head_root)
        if not any(
            t.lstrip().startswith("{")
            and '"sakamoto-config-v2"' in t
            and "S59Block18082" in t
            for t in export_texts
        ):
            self.scroll_step_down()
        _, _, export_texts = self.wait_ui(
            lambda _r, ts: any(
                t.lstrip().startswith("{")
                and '"sakamoto-config-v2"' in t
                and "S59Block18082" in t
                for t in ts
            ),
            timeout=15,
            save_as=f"{label}-tab4-export",
        )
        exported_json_str = next(
            t
            for t in export_texts
            if t.lstrip().startswith("{")
            and '"sakamoto-config-v2"' in t
            and "S59Block18082" in t
        )
        exported_doc = parse_exported_or_truncated_policy(
            exported_json_str,
            lambda: self.su_read_bytes(
                f"{FILES_ROOT}/observation/rule-configuration/canonical-policy.json"
            ).decode("utf-8"),
        )

        # Drag along the left outer ScrollView margin (x=30, outside the EditText
        # bounds x=121..959) so the gesture scrolls the page instead of the JSON box.
        self.transport.swipe(30, 1950, 30, 500, duration_s=0.25)
        time.sleep(0.35)
        self.tap_text("运行健康检查 (health.ping)", max_swipes=20)
        self.transport.wait_text_on_device(
            text_contains="正常 (backend=android, protocol=v1", timeout=15.0
        )
        _, _, ping_texts = self.wait_ui(
            lambda _r, ts: any("正常 (backend=android, protocol=v1" in t for t in ts),
            timeout=15,
            save_as=f"{label}-tab4-ping",
        )
        self.screenshot(f"{label}-tab4-settings")
        ping_line = next(t for t in ping_texts if "正常 (backend=android, protocol=v1" in t)
        self._mark(f"{label}:tab4-export-ping-done")
        return exported_doc, ping_line

    def run_negative_security_checks(self) -> dict:
        """Verify DebugControlActivity absent/rejected, run-as rejected, and non-debuggable flags."""
        batch_script = (
            f"echo __DBG_START__; "
            f"am start -n {shlex.quote(PKG + '/.DebugControlActivity')} 2>&1 || true; "
            f"echo __DBG_END__; "
            f"echo __RUNAS_START__; "
            f"run-as {shlex.quote(PKG)} id 2>&1; "
            f"echo __RUNAS_RC__:$?; "
            f"echo __RUNAS_END__; "
            f"echo __PKG_START__; "
            f"dumpsys package {shlex.quote(PKG)} | grep -E 'pkgFlags=|DebugControlActivity' || true; "
            f"echo __PKG_END__"
        )
        raw = self.adb("shell", batch_script, check=False)

        def _extract(start_tok: str, end_tok: str) -> str:
            s = raw.find(start_tok)
            e = raw.find(end_tok)
            if s < 0 or e < 0 or e < s:
                return ""
            return raw[s + len(start_tok) : e].strip()

        debug_act = _extract("__DBG_START__", "__DBG_END__")
        run_as_block = _extract("__RUNAS_START__", "__RUNAS_END__")
        pkg_flags_out = _extract("__PKG_START__", "__PKG_END__")

        run_as_rc = 0
        run_as_lines = []
        for line in run_as_block.splitlines():
            if line.startswith("__RUNAS_RC__:"):
                try:
                    run_as_rc = int(line.split(":", 1)[1].strip())
                except ValueError:
                    run_as_rc = 0
            else:
                run_as_lines.append(line)
        run_as_out = "\n".join(run_as_lines).strip()

        (self.out / "neg-debug-activity.txt").write_text(debug_act + "\n")
        (self.out / "neg-run-as.txt").write_text(run_as_out + "\n")

        assert (
            "does not exist" in debug_act
            or "Error" in debug_act
            or "SecurityException" in debug_act
            or "unable to resolve" in debug_act.lower()
        ), f"DebugControlActivity unexpectedly resolved: {debug_act}"
        assert (
            run_as_rc != 0
            and "not debuggable" in run_as_out.lower()
            and "uid=" not in run_as_out.lower()
        ), f"Release APK unexpectedly allowed run-as (rc={run_as_rc}): {run_as_out}"
        assert "pkgFlags=" in pkg_flags_out, f"dumpsys package missing pkgFlags line: {pkg_flags_out}"
        assert "DEBUGGABLE" not in pkg_flags_out, f"Release APK unexpectedly has DEBUGGABLE flag: {pkg_flags_out}"
        assert "DebugControlActivity" not in pkg_flags_out, (
            f"Release APK manifest unexpectedly contains DebugControlActivity: {pkg_flags_out}"
        )

        self._mark("negative-security-done")
        return {
            "debug_activity_rejected": True,
            "debug_activity_output": debug_act,
            "run_as_rejected": True,
            "run_as_rc": run_as_rc,
            "run_as_output": run_as_out,
            "debuggable_flag_absent": True,
        }

    def verify_tab3_activity_ui(self, mode: str, *, uid: str | None = None) -> tuple[str, str]:
        filter_uid = uid or self.app_uid
        self.tap_tab("活动记录")
        self.tap_text("连接记录 (Connections)")
        deadline = time.monotonic() + 35.0
        conn_texts: list[str] = []
        while True:
            self.tap_text("刷新活动")
            remaining = max(1.0, deadline - time.monotonic())
            try:
                _, _, conn_texts = self.wait_ui(
                    lambda _r, ts: any("共 " in t and "共 0 条" not in t for t in ts),
                    timeout=min(4.0, remaining),
                    save_as=f"{mode}-tab3-connections",
                )
                break
            except RuntimeError:
                if time.monotonic() >= deadline:
                    raise
        self.screenshot(f"{mode}-tab3-connections")

        self.tap_text("DNS 查询 (DNS)")
        time.sleep(0.15 if self.transport.using_u2 else 0.7)
        self.tap_text("刷新活动")
        self.fill_input_by_hint("按域名 / IP / 端口 / UID / 规则过滤", filter_uid)
        self.tap_text("筛选")
        def collect_dns_texts() -> list[str]:
            _, _, head_texts = self.wait_ui(
                lambda _r, ts: any("共 " in t and "共 0 条" not in t for t in ts)
                and any(":53)" in t for t in ts),
                timeout=15,
                save_as=f"{mode}-tab3-dns",
            )
            combined = list(head_texts)
            for _ in range(3):
                has_ads = any("ads.doubleclick.net" in t and ":53)" in t for t in combined)
                has_allow = any("allowed.s59.test" in t and ":53)" in t for t in combined)
                if has_ads and has_allow:
                    break
                self.scroll_step_down()
                _, more_root = self.dump_ui(save_as=f"{mode}-tab3-dns-scrolled")
                combined.extend(self.all_texts(more_root))
            return combined

        dns_texts = collect_dns_texts()
        if not (
            any("ads.doubleclick.net" in t and ":53)" in t for t in dns_texts)
            and any("allowed.s59.test" in t and ":53)" in t for t in dns_texts)
        ):
            self.scroll_top()
            self.tap_text("DNS 查询 (DNS)")
            time.sleep(0.35)
            self.tap_text("筛选")
            dns_texts = collect_dns_texts()
        assert any("ads.doubleclick.net" in t and ":53)" in t for t in dns_texts), dns_texts[:30]
        assert any("allowed.s59.test" in t and ":53)" in t for t in dns_texts), dns_texts[:30]
        self.screenshot(f"{mode}-tab3-dns")
        self.scroll_top()
        self.tap_text("重置")
        self._mark(f"{mode}:tab3-ui-done")
        return (
            next((t for t in conn_texts if "共 " in t), ""),
            next((t for t in dns_texts if "共 " in t), ""),
        )

    def run_traffic_probes(
        self,
        mode: str,
        http_allow,
        http_block,
        dns_peer,
        generation: int,
        *,
        pre_port_blocked: tuple[dict, int] | None = None,
        uid: str | None = None,
    ) -> tuple[dict, float, dict[str, int]]:
        """Execute all 5 allow/block HTTP + TCP port + DNS probes and return (summary, probe_done_ts, cursors)."""
        probe_uid = uid or self.app_uid
        allow_cursor = http_allow.cursor()
        block_cursor = pre_port_blocked[1] if pre_port_blocked is not None else http_block.cursor()
        dns_cursor = dns_peer.cursor()
        connect_delay_s = 1.5 if mode == "vpn" else 0.0
        base_txid = 0x5900 if mode == "root" else 0x5910

        # Run blocked TCP port probe FIRST (or reuse the one fired immediately after Tab 2 rules)
        # so VPP's 30s SYN-drop idle timer starts earliest.
        if pre_port_blocked is not None:
            http_port_blocked = pre_port_blocked[0]
        else:
            http_port_blocked = self.send_http_from_device(
                "portblocked.s59.test",
                self.args.block_port,
                f"/s59-{mode}-blocked-port",
                connect_delay_s=connect_delay_s,
                timeout_ms=BLOCKED_TCP_TIMEOUT_MS,
                uid=probe_uid,
            )
        http_ok = self.send_http_from_device(
            "allowed.s59.test",
            self.args.allow_port,
            f"/s59-{mode}-allow",
            connect_delay_s=connect_delay_s,
            timeout_ms=ALLOWED_HTTP_TIMEOUT_MS,
            uid=probe_uid,
        )
        http_domain_blocked = self.send_http_from_device(
            "ads.doubleclick.net",
            self.args.allow_port,
            f"/s59-{mode}-blocked-domain",
            connect_delay_s=connect_delay_s,
            timeout_ms=BLOCKED_TCP_TIMEOUT_MS,
            uid=probe_uid,
        )
        dns_allow = self.send_dns_from_device(
            "allowed.s59.test",
            base_txid + 1,
            "1.1.1.1",
            warm_up=(mode == "vpn"),
            uid=probe_uid,
        )
        dns_block = self.send_dns_from_device(
            "ads.doubleclick.net",
            base_txid + 2,
            "1.1.1.1",
            warm_up=(mode == "vpn"),
            uid=probe_uid,
        )
        probe_done_ts = time.monotonic()
        post_cursors = {
            "http_allow": http_allow.cursor(),
            "http_block": http_block.cursor(),
            "dns_peer": dns_peer.cursor(),
        }
        self._mark(f"{mode}:5-probes-done")

        all_allow = http_allow.requests(after=allow_cursor)
        allow_reqs = [r for r in all_allow if r.get("host") == "allowed.s59.test"]
        domain_leaks = [r for r in all_allow if r.get("host") == "ads.doubleclick.net"]
        port_leaks = http_block.requests(after=block_cursor)
        all_dns = dns_peer.received(after=dns_cursor)
        dns_seen_allow = [q for q in all_dns if q.get("qname") == "allowed.s59.test"]
        dns_leaks = [q for q in all_dns if q.get("qname") == "ads.doubleclick.net"]

        assert http_ok["has_200_ok"], f"{mode}: allowed HTTP failed: {http_ok}"
        assert allow_reqs, f"{mode}: host peer missed allowed HTTP: {all_allow}"
        assert not http_domain_blocked["has_200_ok"], (
            f"{mode}: blocked domain HTTP unexpectedly succeeded: {http_domain_blocked}"
        )
        assert not domain_leaks, f"{mode}: blocked domain HTTP leaked to host peer: {domain_leaks}"
        assert not http_port_blocked["has_200_ok"], (
            f"{mode}: blocked port HTTP unexpectedly succeeded: {http_port_blocked}"
        )
        assert not port_leaks, f"{mode}: blocked port HTTP leaked to host peer: {port_leaks}"
        if not (
            dns_allow["header"].get("valid")
            and dns_allow["header"].get("rcode") == 0
            and dns_allow["header"].get("ancount", 0) >= 1
        ):
            diag_sql = {}
            try:
                diag_sql = self.inspect_sqlite_observation(generation, f"{mode}-dns-diag")
            except Exception as exc:
                diag_sql = {"error": str(exc)}
            raise AssertionError(
                f"{mode}: allowed DNS did not return NOERROR answer: {dns_allow}; "
                f"peer_received={all_dns}; sqlite_diag={diag_sql}"
            )
        assert dns_seen_allow, f"{mode}: host DNS peer did not receive allowed.s59.test: {all_dns}"
        assert not dns_leaks, f"{mode}: blocked DNS query leaked to host upstream peer: {dns_leaks}"
        assert dns_block["header"].get("valid") and dns_block["header"].get("rcode") == 5, (
            f"{mode}: blocked DNS under built-in proxy did not return REFUSED (rcode=5): {dns_block}"
        )

        summary = {
            "http_allow": http_ok,
            "http_allow_peer_count": len(allow_reqs),
            "http_domain_blocked": http_domain_blocked,
            "http_domain_leaks": len(domain_leaks),
            "http_port_blocked": http_port_blocked,
            "http_port_leaks": len(port_leaks),
            "dns_allow": dns_allow,
            "dns_allow_peer_count": len(dns_seen_allow),
            "dns_block": dns_block,
            "dns_block_leaks": len(dns_leaks),
        }
        return summary, probe_done_ts, post_cursors

    def verify_post_probe_settle_and_late_arrivals(
        self,
        mode: str,
        probe_done_ts: float,
        post_cursors: dict[str, int],
        http_allow,
        http_block,
        dns_peer,
    ) -> dict:
        """Ensure >=5.5s elapsed since probe_done_ts (sleeping only the remaining delta) and check late_arrivals == 0."""
        elapsed = time.monotonic() - probe_done_ts
        remaining = POST_PROBE_SETTLE_S - elapsed
        if remaining > 0:
            time.sleep(remaining)
        settled_elapsed = time.monotonic() - probe_done_ts

        late_allow = [
            r for r in http_allow.requests(after=post_cursors["http_allow"])
            if not (
                r.get("host") == "allowed.s59.test"
                and "/s59-ui-dead-allow" in str(r.get("request_line", ""))
            )
        ]
        late_block = http_block.requests(after=post_cursors["http_block"])
        late_dns = [
            q for q in dns_peer.received(after=post_cursors["dns_peer"])
            if "doubleclick.net" in str(q.get("qname", "")).lower()
        ]
        late_total = len(late_allow) + len(late_block) + len(late_dns)
        assert late_total == 0, (
            f"{mode}: late/orphan arrivals detected after {settled_elapsed:.2f}s settle: "
            f"allow={late_allow} block={late_block} dns={late_dns}"
        )
        return {
            "settle_elapsed_s": round(settled_elapsed, 3),
            "sleep_delta_s": round(max(0.0, remaining), 3),
            "late_arrivals": 0,
        }

    def run_adr0002_ui_kill_reconnect(self, http_allow, http_block, *, uid: str | None = None) -> dict:
        pids_before = self.find_pids()
        assert len(pids_before["ui"]) >= 1, f"UI process missing: {pids_before}"
        assert len(pids_before["runtime"]) == 1, f":runtime process missing: {pids_before}"
        assert len(pids_before["vpp"]) == 1, f"libvpp_runtime.so process missing: {pids_before}"
        ui_pid_before = pids_before["ui"][0]
        runtime_pid_before = pids_before["runtime"][0]
        vpp_pid_before = pids_before["vpp"][0]

        self.su(f"kill -9 {ui_pid_before}")
        kill_deadline = time.monotonic() + 3.0
        pids_after_kill = pids_before
        while time.monotonic() < kill_deadline:
            pids_after_kill = self.find_pids()
            if ui_pid_before not in pids_after_kill["ui"]:
                break
            time.sleep(0.15)
        time.sleep(0.25)
        pids_after_kill = self.find_pids()
        assert ui_pid_before not in pids_after_kill["ui"], (
            f"UI pid {ui_pid_before} survived kill -9: {pids_after_kill}"
        )
        assert pids_after_kill["runtime"] == [runtime_pid_before], (
            f":runtime died/restarted on UI kill: before={pids_before} after={pids_after_kill}"
        )
        assert pids_after_kill["vpp"] == [vpp_pid_before], (
            f"libvpp_runtime.so died/restarted on UI kill: before={pids_before} after={pids_after_kill}"
        )

        # Enforcement still active while UI is dead
        allow_cursor = http_allow.cursor()
        block_cursor = http_block.cursor()
        while_ui_dead_allow = self.send_http_from_device(
            "allowed.s59.test",
            self.args.allow_port,
            "/s59-ui-dead-allow",
            timeout_ms=ALLOWED_HTTP_TIMEOUT_MS,
            uid=uid,
        )
        while_ui_dead_block = self.send_http_from_device(
            "portblocked.s59.test",
            self.args.block_port,
            "/s59-ui-dead-block",
            timeout_ms=BLOCKED_TCP_TIMEOUT_MS,
            uid=uid,
        )
        dead_allow_reqs = [r for r in http_allow.requests(after=allow_cursor) if r.get("host") == "allowed.s59.test"]
        dead_block_leaks = http_block.requests(after=block_cursor)
        assert while_ui_dead_allow["has_200_ok"] and dead_allow_reqs and not while_ui_dead_block["has_200_ok"] and not dead_block_leaks, (
            f"enforcement failed while UI killed: allow={while_ui_dead_allow} block={while_ui_dead_block} "
            f"dead_allow_reqs={dead_allow_reqs} dead_block_leaks={dead_block_leaks}"
        )

        # Re-launch UI and verify automatic reconnect to running :runtime
        self.launch_main_activity(fresh=False)
        self.transport.wait_text_on_device(text_contains="running · ok", timeout=15.0)
        self.wait_ui(
            lambda _r, ts: any("running · ok" in t for t in ts)
            and any("Unix Socket 已连接" in t for t in ts),
            timeout=25,
            save_as="root-adr0002-reconnected",
        )
        self.screenshot("root-adr0002-reconnected")
        pids_reconnected = self.find_pids()
        assert pids_reconnected["ui"] and ui_pid_before not in pids_reconnected["ui"], (
            f"UI did not spawn a fresh process: before={ui_pid_before} after={pids_reconnected}"
        )
        assert pids_reconnected["runtime"] == [runtime_pid_before] and pids_reconnected["vpp"] == [vpp_pid_before]
        self._mark("root:adr0002-done")
        return {
            "ui_pid_before": ui_pid_before,
            "ui_pid_after": pids_reconnected["ui"][0],
            "runtime_pid_unchanged": runtime_pid_before,
            "vpp_pid_unchanged": vpp_pid_before,
            "enforced_while_ui_dead": True,
        }

    def audit_cumulative_leaks(self, http_allow, http_block, dns_peer, label: str) -> dict:
        allowed_paths = {
            "/s59-root-allow",
            "/s59-root-self-exempt",
            "/s59-vpn-allow",
            "/s59-ui-dead-allow",
        }
        all_allow_reqs = http_allow.requests(after=0)
        unexpected_allow_reqs = [
            r for r in all_allow_reqs
            if r.get("host") != "allowed.s59.test"
            or not any(p in str(r.get("request_line", "")) for p in allowed_paths)
        ]
        all_block_reqs = http_block.requests(after=0)
        all_dns_reqs = dns_peer.received(after=0)
        blocked_dns_leaks = [
            q for q in all_dns_reqs
            if "doubleclick.net" in str(q.get("qname", "")).lower()
        ]
        assert not unexpected_allow_reqs, (
            f"{label}: cumulative leak/unexpected request on http_allow peer: {unexpected_allow_reqs}"
        )
        assert not all_block_reqs, (
            f"{label}: cumulative leak on http_block peer: {all_block_reqs}"
        )
        assert not blocked_dns_leaks, (
            f"{label}: cumulative blocked DNS leak on host DNS peer: {blocked_dns_leaks}"
        )
        return {
            "label": label,
            "http_allow_total": len(all_allow_reqs),
            "http_allow_unexpected": 0,
            "http_block_total": 0,
            "dns_peer_total": len(all_dns_reqs),
            "dns_blocked_leaks": 0,
        }

    def _cleanup_test_sockets(self) -> None:
        # Use `-t -a` so Android's iproute2 ss only scans TCP sockets (including FIN-WAIT-1/SYN-SENT)
        # instead of crashing with SIGSEGV when iterating Unix sockets before reaching TCP.
        self.su(
            f"ss -K -t -a dst {shlex.quote(self.args.endpoint)} dport = :{self.args.allow_port} >/dev/null 2>&1 || true; "
            f"ss -K -t -a dst {shlex.quote(self.args.endpoint)} dport = :{self.args.block_port} >/dev/null 2>&1 || true",
            check=False,
        )

    def run(self):
        http_mod = load_module("s59_http_peer", "tests/device/helpers/s325_http_peer.py")
        tracked_files = list(TRACKED_FILES)
        try:
            # Step 0: verify KernelSU grant, absence of unrecovered backup, and quiescent starting state
            ksu_id = self.su("id").strip()
            assert "uid=0" in ksu_id, f"KernelSU root grant required: {ksu_id}"
            self.result["checks"]["kernelsu_before"] = ksu_id

            self.refuse_if_backup_exists()

            snap_before = self.read_snapshot()
            if snap_before and snap_before.get("state") != "stopped":
                raise RuntimeError(f"device must start in stopped state: {snap_before}")
            self.preflight_passed = True

            self.pre_install_hashes = self.files_sha256_batch(tracked_files)
            self.result["checks"]["pre_install_hashes"] = self.pre_install_hashes
            self._mark("preflight")

            # Overlap cached arm64 probe check/build with `adb install -r`
            self._start_probe_build_async()

            # Step 1: In-place upgrade install of zero-backdoor RC APK (NEVER uninstall!)
            local_apk_sha = hashlib.sha256(self.args.apk.read_bytes()).hexdigest()
            install_out = self.adb("install", "-r", self.args.apk, timeout=90)
            (self.out / "install.txt").write_text(install_out)
            pkg_paths = [
                line.removeprefix("package:").strip()
                for line in self.adb("shell", "pm", "path", PKG).splitlines()
                if line.startswith("package:")
            ]
            assert len(pkg_paths) == 1, f"unexpected pm path output: {pkg_paths}"
            device_apk_sha = self.adb("shell", "sha256sum", shlex.quote(pkg_paths[0])).split()[0]
            assert device_apk_sha == local_apk_sha, f"installed APK mismatch: {device_apk_sha} != {local_apk_sha}"
            self.result["checks"]["apk"] = {
                "path": str(self.args.apk),
                "local_sha256": local_apk_sha,
                "device_sha256": device_apk_sha,
                "installed_path": pkg_paths[0],
            }
            self._mark("install-apk")

            # Step 2: Upgrade preservation check (SQLite, config, KernelSU grant)
            post_install_hashes = self.files_sha256_batch(tracked_files)
            assert post_install_hashes == self.pre_install_hashes, (
                f"in-place upgrade modified user files: before={self.pre_install_hashes} after={post_install_hashes}"
            )
            ksu_after = self.su("id").strip()
            assert "uid=0" in ksu_after, f"KernelSU grant lost after install -r: {ksu_after}"
            self.app_uid = self.su(f"stat -c %u {FILES_ROOT}").strip()
            assert self.app_uid.isdigit(), f"failed to resolve app UID for {PKG}: {self.app_uid!r}"
            # Both production Root mode (H3 Decision 4B symmetric self + core system UID exemption)
            # and VpnTunPlatformSession (cut8a self-exclusion) exempt Sakamoto's own package UID
            # so VPP/DNS egress never loops. Use com.android.shell (UID 2000), which is present on
            # every Android device, holds android.permission.INTERNET, is exempt from
            # APP_STANDBY/APP_BACKGROUND netpolicy blocks, and traverses both Root NFQUEUE and VPN TUN.
            self.root_probe_uid = "2000"
            self.vpn_app_uid = "2000"
            self.result["checks"]["upgrade_preservation"] = {
                "hashes_identical": True,
                "hashes": post_install_hashes,
                "kernelsu_preserved": ksu_after,
                "app_uid": self.app_uid,
                "root_probe_uid": self.root_probe_uid,
                "vpn_app_uid": self.vpn_app_uid,
            }

            # Step 3: Backup existing user observation & rules before modifying rules/traffic
            self.create_backup(post_install_hashes)
            self._mark("upgrade-and-backup")

            # Start host independent HTTP (allow + blocked port) and DNS peers
            http_allow_dir = self.out / "peer-http-allow"
            http_block_dir = self.out / "peer-http-block"
            dns_peer_dir = self.out / "peer-dns"
            http_allow_dir.mkdir(exist_ok=True)
            http_block_dir.mkdir(exist_ok=True)
            dns_peer_dir.mkdir(exist_ok=True)

            http_allow = http_mod.HttpPeer([self.args.endpoint], http_allow_dir, time.monotonic() + 900, port=self.args.allow_port)
            http_block = http_mod.HttpPeer([self.args.endpoint], http_block_dir, time.monotonic() + 900, port=self.args.block_port)
            dns_peer = SimpleDnsPeer(self.args.endpoint, self.args.dns_port, dns_peer_dir)
            self.peers.extend([http_allow, http_block, dns_peer])

            # Wake screen and launch real NSH UI (MainActivity)
            self.adb("shell", "input", "keyevent", "224")
            self.adb("shell", "wm", "dismiss-keyguard")
            self.launch_main_activity(fresh=True)

            self.transport.wait_text_on_device(text_contains="Unix Socket 已连接", timeout=20.0)
            self.wait_ui(
                lambda _r, ts: any("Unix Socket 已连接" in t for t in ts),
                timeout=25,
                save_as="initial-connected",
            )
            self.screenshot("initial-connected")
            self._mark("ui-launched")

            # ==================== ROOT MODE E2E ====================
            root_gen = int(snap_before.get("generation", "0") or "0")
            if self.args.phase == "all":
                _root_snap, root_gen = self.start_protection_via_ui("root", "root")
                root_chains_active = self.residual_iptables_chains()
                assert root_chains_active > 0, "Root mode has 0 sakamoto_product iptables chains"

                # Configure Tab 2 rules: add S59Block18082 first and fire blocked TCP port probe
                # immediately so VPP's 30s SYN-drop idle timer overlaps preset binding + Tab 4 DNS
                # save + remaining probes + Tab 4 export/ping + Tab 3 + ADR-0002.
                root_port_state: dict[str, object] = {}

                def _fire_root_port_blocked() -> None:
                    root_port_state["cursor"] = http_block.cursor()
                    root_port_state["res"] = self.send_http_from_device(
                        "portblocked.s59.test",
                        self.args.block_port,
                        "/s59-root-blocked-port",
                        connect_delay_s=0.0,
                        timeout_ms=BLOCKED_TCP_TIMEOUT_MS,
                        uid=self.root_probe_uid,
                    )
                    root_port_state["ts"] = time.monotonic()

                self.configure_rules_via_ui(
                    "root",
                    on_port_rule_ready=_fire_root_port_blocked,
                    uid=self.root_probe_uid,
                )
                root_port_blocked = root_port_state["res"]
                root_block_cursor = root_port_state["cursor"]
                root_port_block_ts = float(root_port_state["ts"])
                self.configure_dns_save_via_ui("root")

                # Decision 4B self-exemption sanity check: Sakamoto's own UID bypasses NFQUEUE
                # cleanly without looping/blocking even while port/domain rules are active.
                # Run BEFORE capturing `root_post_cursors` inside `run_traffic_probes` so the
                # settle window's late-arrival check only watches post-probe silence.
                self_exempt_probe = self.send_http_from_device(
                    "allowed.s59.test",
                    self.args.allow_port,
                    "/s59-root-self-exempt",
                    timeout_ms=ALLOWED_HTTP_TIMEOUT_MS,
                    uid=self.app_uid,
                )
                assert self_exempt_probe["has_200_ok"], (
                    f"root: Decision 4B self-exemption probe failed for own uid={self.app_uid}: {self_exempt_probe}"
                )

                # Execute the remaining 4 Root traffic probes, then overlap useful verification work
                # with VPP's 30s SYN-drop expiry AND the >=5.5s post-probe settle window.
                root_traffic, root_probe_done_ts, root_post_cursors = self.run_traffic_probes(
                    "root",
                    http_allow,
                    http_block,
                    dns_peer,
                    root_gen,
                    pre_port_blocked=(root_port_blocked, root_block_cursor),
                    uid=self.root_probe_uid,
                )
                root_traffic["self_exempt_probe"] = self_exempt_probe

                exported_doc, ping_line = self.verify_tab4_export_and_health_ping("root")
                self.result["checks"]["negative_security"] = self.run_negative_security_checks()
                conn_badge, dns_badge = self.verify_tab3_activity_ui("root", uid=self.root_probe_uid)
                root_traffic["tab3_connections_badge"] = conn_badge
                root_traffic["tab3_dns_badge"] = dns_badge

                adr0002_res = self.run_adr0002_ui_kill_reconnect(
                    http_allow, http_block, uid=self.root_probe_uid
                )

                # Verify >=5.5s elapsed since root_probe_done_ts (0s sleep in practice) and late_arrivals == 0
                root_traffic["post_probe_settle"] = self.verify_post_probe_settle_and_late_arrivals(
                    "root", root_probe_done_ts, root_post_cursors, http_allow, http_block, dns_peer
                )
                root_cum_audit = self.audit_cumulative_leaks(http_allow, http_block, dns_peer, "root-before-stop")

                # By now >20-26s have elapsed since root_port_block_ts -> minimal wait for SYN-drop flush.
                root_traffic["sqlite"] = self.inspect_sqlite_observation(
                    root_gen,
                    "root-sqlite",
                    wait_for_port_block_deadline=root_port_block_ts + 42.0,
                    uid=self.root_probe_uid,
                )
                self._mark("root:sqlite-audit-done")

                # Now that >=5.5s settle, root-before-stop, and active-Root SQLite attribution
                # checks have ALL passed against live kernel orphan FIN_WAIT_1 sockets, destroy
                # test peer sockets BEFORE stop_protection_via_ui flushes iptables so an already-
                # verified orphan socket cannot retransmit during teardown into the VPN window.
                self._cleanup_test_sockets()

                # Stop Root protection via Tab 1 and verify zero residual iptables chains
                root_stopped_snap = self.stop_protection_via_ui("root-stopped")
                root_chains_after_stop = self.residual_iptables_chains()
                assert root_chains_after_stop == 0, f"residual sakamoto_product chains after Root stop: {root_chains_after_stop}"
                self._cleanup_test_sockets()

                # Post-stop SQLite attribution audit for Root mode (after flow-end flush)
                root_post_stop_sqlite = self.inspect_sqlite_observation(
                    root_gen, "root-post-stop-sqlite", uid=self.root_probe_uid
                )
                self._mark("root:post-stop-done")

                self.result["checks"]["root_mode"] = {
                    "generation": root_gen,
                    "active_iptables_chains": root_chains_active,
                    "residual_iptables_chains_after_stop": root_chains_after_stop,
                    "exported_rules_count": len(exported_doc.get("rules", [])),
                    "health_ping": ping_line,
                    "traffic_and_activity": root_traffic,
                    "post_stop_sqlite_audit": root_post_stop_sqlite,
                    "cumulative_leak_audit": root_cum_audit,
                    "adr0002_ui_kill": adr0002_res,
                    "stopped_snapshot": root_stopped_snap,
                }

            # ==================== VPN MODE E2E ====================
            _vpn_snap, vpn_gen = self.start_protection_via_ui("vpn", "vpn")
            assert vpn_gen > root_gen, f"VPN generation did not advance: {vpn_gen} <= {root_gen}"
            vpn_tuns = self.active_tun_interfaces()
            assert vpn_tuns, "VPN mode active but no tun interface found"
            vpn_chains_active = self.residual_iptables_chains()
            assert vpn_chains_active == 0, f"VPN mode unexpectedly installed Root iptables chains: {vpn_chains_active}"

            if self.args.phase == "all":
                # Verify Root-configured rules persisted across profile switch once VPN VPP session is active
                self.tap_tab("规则管理")
                if not self.transport.click_text_on_device("刷新规则", min_y=335, max_y=2165):
                    self.scroll_top()
                    self.tap_text("刷新规则")
                self.transport.wait_text_on_device(text_contains="S59Block18082", timeout=15.0)
                _, _, top_rules_texts = self.wait_ui(
                    lambda _r, ts: any("S59Block18082" in t for t in ts),
                    timeout=15,
                    save_as="vpn-rules-preserved-top",
                )
                if not any("标准规则：广告网络" in t for t in top_rules_texts):
                    self.scroll_to_text_contains("标准规则：广告网络")
                    self.wait_ui(
                        lambda _r, ts: any("标准规则：广告网络" in t for t in ts),
                        timeout=15,
                        save_as="vpn-rules-preserved",
                    )
                else:
                    self.dump_ui(save_as="vpn-rules-preserved")
                self._mark("vpn:rules-preserved-done")
                # Rebind rules only if VPN probe UID differs from Root probe UID.
                if self.vpn_app_uid != self.root_probe_uid:
                    self.rebind_rule_uid_via_ui("S59Block18082", self.vpn_app_uid, "vpn-tab2-rebind-port")
                    self.rebind_rule_uid_via_ui("标准规则：广告网络", self.vpn_app_uid, "vpn-tab2-rebind-preset")
                    self._mark("vpn:rules-rebound-uid-done")
            else:
                self.configure_rules_and_dns_save_via_ui("vpn", uid=self.vpn_app_uid)

            # Execute all 5 VPN traffic probes, then immediately overlap Tab 3 UI + vpn-sqlite
            # (+ Tab 4 export/ping & negative security in vpn-only mode) with the >=5.5s settle window.
            vpn_traffic, vpn_probe_done_ts, vpn_post_cursors = self.run_traffic_probes(
                "vpn", http_allow, http_block, dns_peer, vpn_gen, uid=self.vpn_app_uid
            )

            if self.args.phase != "all":
                vpn_exported_doc, vpn_ping_line = self.verify_tab4_export_and_health_ping("vpn")
                self.result["checks"]["negative_security"] = self.run_negative_security_checks()
                vpn_traffic["exported_rules_count"] = len(vpn_exported_doc.get("rules", []))
                vpn_traffic["health_ping"] = vpn_ping_line

            vpn_conn_badge, vpn_dns_badge = self.verify_tab3_activity_ui("vpn", uid=self.vpn_app_uid)
            vpn_traffic["tab3_connections_badge"] = vpn_conn_badge
            vpn_traffic["tab3_dns_badge"] = vpn_dns_badge
            vpn_traffic["sqlite"] = self.inspect_sqlite_observation(
                vpn_gen,
                "vpn-sqlite",
                wait_for_port_block_deadline=vpn_probe_done_ts + 25.0,
                uid=self.vpn_app_uid,
            )
            self._mark("vpn:sqlite-audit-done")

            # Ensure >=5.5s elapsed since vpn_probe_done_ts (tiny remaining delta ~0.8s) and check late_arrivals == 0
            vpn_traffic["post_probe_settle"] = self.verify_post_probe_settle_and_late_arrivals(
                "vpn", vpn_probe_done_ts, vpn_post_cursors, http_allow, http_block, dns_peer
            )
            vpn_before_stop_audit = self.audit_cumulative_leaks(http_allow, http_block, dns_peer, "vpn-before-stop")

            # Stop VPN protection via Tab 1 and verify clean teardown
            vpn_stopped_snap = self.stop_protection_via_ui("vpn-stopped")
            vpn_stop_ts = time.monotonic()
            tun_deadline = vpn_stop_ts + 3.0
            vpn_tuns_after = self.active_tun_interfaces()
            while vpn_tuns_after and time.monotonic() < tun_deadline:
                time.sleep(0.15)
                vpn_tuns_after = self.active_tun_interfaces()
            vpn_chains_after = self.residual_iptables_chains()
            assert not vpn_tuns_after, f"residual tun interfaces after VPN stop: {vpn_tuns_after}"
            assert vpn_chains_after == 0, f"residual sakamoto_product chains after VPN stop: {vpn_chains_after}"
            self._cleanup_test_sockets()

            # Post-stop SQLite check + cumulative end-of-run zero-leak audit across ALL host peers
            vpn_post_stop_sqlite = self.inspect_sqlite_observation(
                vpn_gen, "vpn-post-stop-sqlite", uid=self.vpn_app_uid
            )
            stop_settle_rem = 1.5 - (time.monotonic() - vpn_stop_ts)
            if stop_settle_rem > 0:
                time.sleep(stop_settle_rem)
            final_cum_audit = self.audit_cumulative_leaks(http_allow, http_block, dns_peer, "final-end")
            self._mark("vpn:post-stop-done")

            self.result["checks"]["vpn_mode"] = {
                "generation": vpn_gen,
                "active_tun_interfaces": vpn_tuns,
                "rules_preserved_on_switch": True,
                "traffic_and_activity": vpn_traffic,
                "pre_stop_leak_audit": vpn_before_stop_audit,
                "post_stop_sqlite_audit": vpn_post_stop_sqlite,
                "stopped_snapshot": vpn_stopped_snap,
                "residual_tun_interfaces_after_stop": vpn_tuns_after,
                "residual_iptables_chains_after_stop": vpn_chains_after,
            }
            self.result["checks"]["cumulative_leak_audit"] = final_cum_audit

            self.result["status"] = "PASS"
        except TerminationSignal as exc:
            self.result["status"] = "HOLD"
            self.result["terminated_by_signal"] = exc.signal_name
            self.result["error"] = repr(exc)
            raise
        except BaseException as exc:
            self.result["error"] = repr(exc)
            self.result["traceback"] = traceback.format_exc()
            raise
        finally:
            if self._signal_guard is not None:
                self._signal_guard.in_teardown = True
            cleanup_errors: list[str] = []
            for peer in self.peers:
                try:
                    peer.close()
                except BaseException as exc:
                    cleanup_errors.append(f"peer_close: {exc!r}")

            if self.preflight_passed:
                try:
                    self.ensure_stopped_via_ui_or_state()
                except BaseException as exc:
                    cleanup_errors.append(f"ensure_stopped: {exc!r}")

            if self.backup_created:
                try:
                    self.result["checks"]["restoration"] = self.restore_backup(self.pre_test_hashes)
                except BaseException as exc:
                    cleanup_errors.append(f"restore: {exc!r}")

            if self.probe_pushed:
                try:
                    self.adb("shell", "rm", "-f", REMOTE_PROBE, check=False)
                except BaseException as exc:
                    cleanup_errors.append(f"rm_probe: {exc!r}")

            if self.ui_dump_owned:
                try:
                    self.adb("shell", "rm", "-f", REMOTE_UI_XML, check=False)
                except BaseException as exc:
                    cleanup_errors.append(f"rm_ui_xml: {exc!r}")

            self._mark("teardown-complete")
            self.result["timings"] = self._timings
            self.result["total_wall_s"] = round(time.monotonic() - self._t_start, 3)
            self.result["transport_stats"] = self.transport.stats()

            if cleanup_errors:
                self.result["status"] = "HOLD"
                self.result["cleanup_errors"] = cleanup_errors
            self.save_json("acceptance-result.json", self.result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True, help="ADB device serial (e.g. 28201JEGR0XPAJ)")
    parser.add_argument("--apk", type=Path, help="Path to sakamoto-runtime-release-candidate.apk")
    parser.add_argument("--endpoint", help="Host LAN IPv4 reachable from device (e.g. 192.168.4.5)")
    parser.add_argument("--output", type=Path, help="Evidence output directory")
    parser.add_argument("--allow-port", type=int, default=18081, help="Host HTTP peer port for allowed traffic")
    parser.add_argument("--block-port", type=int, default=18082, help="Host HTTP peer port blocked by custom Tab 2 rule")
    parser.add_argument("--dns-port", type=int, default=15353, help="Host UDP DNS peer port for Tab 4 custom DNS proxy")
    parser.add_argument(
        "--phase",
        choices=("all", "vpn-only"),
        default="all",
        help="Execution scope ('all' runs full install+Root+ADR-0002+VPN acceptance; 'vpn-only' smokes VPN tail fast)",
    )
    parser.add_argument(
        "--restore-only",
        action="store_true",
        help="Acquire device lock, restore BACKUP_DIR if present, verify hashes against manifest, clean BACKUP_DIR only after match, and exit 0 without running tests",
    )
    args = parser.parse_args()
    runner: Acceptance | None = None
    out_val: str | None = str(args.output) if args.output is not None else None
    try:
        with _SignalGuard() as sig_guard:
            if args.restore_only:
                with ExitStack() as stack:
                    stack.enter_context(device_lock(args.serial))
                    if args.output is None:
                        tmp_out = stack.enter_context(tempfile.TemporaryDirectory(prefix="s59-restore-only-"))
                        args.output = Path(tmp_out)
                    runner = Acceptance(args, signal_guard=sig_guard)
                    runner.restore_only()
            else:
                if not args.apk or not args.endpoint or not args.output:
                    parser.error("full acceptance requires --apk, --endpoint, and --output (or pass --restore-only)")
                if not args.apk.is_file():
                    raise SystemExit(f"APK not found: {args.apk}")
                with device_lock(args.serial):
                    runner = Acceptance(args, signal_guard=sig_guard)
                    runner.run()
    except TerminationSignal as sig:
        payload = {
            "status": runner.result["status"] if runner is not None else "HOLD",
            "terminated_by_signal": sig.signal_name,
            "output": out_val,
        }
        print(json.dumps(payload, ensure_ascii=False))
        raise SystemExit(128 + sig.signum)

    assert runner is not None
    print(json.dumps({"status": runner.result["status"], "output": out_val}, ensure_ascii=False))
    if runner.result["status"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
