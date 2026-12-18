#!/usr/bin/env python3
"""Audit direct, PATH and nested exec/spawn invocations: check_runtime_compilation.py -- COMMAND [ARG ...]."""
import argparse
import errno
import os
from pathlib import Path
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time


TOOLS = ("cc", "gcc", "clang", "g++", "c++", "clang++", "rustc", "cargo", "cmake",
         "ar", "llvm-ar", "gcc-ar", "ranlib", "ld", "lld", "ld.lld", "ninja", "javac", "d8", "aapt2", "gcc-ranlib", "llvm-ranlib")
TOOL_PATTERN = (r"(?:[a-z0-9_+-]+-)?(?:" + "|".join(map(re.escape, TOOLS))
                + r")(?:-[0-9]+(?:\.[0-9]+)*)?")
TOOL = re.compile(TOOL_PATTERN)
DENIED = 125
VERSIONED_PROBE = "/usr/bin/g++-12"
ARCHIVE_PROBE = ["/bin/sh", "-c",
                 'for tool in "$CC" "$CXX" "$AR" "$RANLIB" "$1"; do '
                 'resolved=$(command -v "$tool"); case "$resolved" in */host-runtime-*/*) "$resolved" || : ;; esac; done', "_", "ar"]


def intercept(shim):
    # Record process ancestry, not arbitrary parent arguments or environment.
    stack = [f"{shim.name}[{os.getpid()}]"]
    pid = os.getppid()
    while pid > 1 and str(pid) != os.environ.get("SAKAMOTO_AUDIT_PID"):
        try:
            stat = Path(f"/proc/{pid}/stat").read_text(errors="replace")
            name, _, fields = stat.partition("(")[2].rpartition(")")
            stack.append(f"{name}[{pid}]")
            pid = int(fields.split()[1])
        except (OSError, IndexError, ValueError):
            stack.append(f"pid={pid}")
            break
    message = "Forbidden runtime tool: " + " <- ".join(stack) + "\n"
    try:
        with (shim.parent / "violations").open("a") as log:
            log.write(message)
    except OSError:
        pass
    sock_path = os.environ.get("SAKAMOTO_EXEC_AUDIT_SOCK")
    if sock_path:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as client:
                client.sendto(message.encode("utf-8", errors="replace"), sock_path)
        except OSError:
            pass
    return DENIED


def drain_socket(server, hits):
    while True:
        try:
            chunk = server.recv(65536)
        except BlockingIOError:
            return
        if not chunk:
            return
        hits.extend(chunk)


def run_with_audit_socket(command, env):
    hits = bytearray()
    with tempfile.TemporaryDirectory(prefix="sk-aud-", dir="/tmp") as sock_dir:
        os.chmod(sock_dir, 0o700)
        sock_path = os.path.join(sock_dir, "a.sock")
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as server:
            server.bind(sock_path)
            os.chmod(sock_path, 0o600)
            server.setblocking(False)
            env.pop("SAKAMOTO_EXEC_AUDIT_FD", None)
            env["SAKAMOTO_EXEC_AUDIT_SOCK"] = sock_path
            poll = select.poll()
            poll.register(server.fileno(), select.POLLIN)
            with subprocess.Popen(command, env=env) as child:
                while True:
                    finished = child.poll() is not None
                    drain_socket(server, hits)
                    if finished:
                        break
                    poll.poll(50)
                code = child.wait()
            drain_socket(server, hits)
            return code, bytes(hits)


def discover_path_tools(exec_path=None):
    """Discover compiler-like basenames in PATH.

    Returns (names, cacheable). `cacheable` is True only when every PATH entry is
    an absolute directory (cwd-independent) and every directory scan completes
    without any error.
    """
    entries = list(os.get_exec_path() if exec_path is None else exec_path)
    cacheable = bool(entries) and all(bool(entry) and os.path.isabs(entry) for entry in entries)
    names = set(TOOLS)
    for entry in set(entries):
        for attempt in range(3):
            try:
                names.update(name for name in os.listdir(entry or ".") if TOOL.fullmatch(name))
                break
            except (FileNotFoundError, NotADirectoryError, PermissionError):
                cacheable = False
                break
            except OSError as exc:
                if exc.errno == errno.ENOMEM and attempt < 2:
                    time.sleep(0.05)
                    continue
                if exc.errno == errno.ENOMEM:
                    # WSL2 9P (/mnt/*) can return transient ENOMEM under parallel load;
                    # mark non-cacheable so truncated scans are never reused, while
                    # LD_PRELOAD runtime_exec_audit.so still intercepts every exec.
                    cacheable = False
                    break
                raise
    return names, cacheable


def parse_audit_stream(sock_hits, fixtures_root):
    """Separate typed fixture exec/dlopen telemetry from forbidden-tool violations."""
    violations = []
    observed = set()
    for line in sock_hits.decode(errors="replace").splitlines():
        if not line:
            continue
        if line.startswith("FIXTURE_EXEC\t"):
            kind, raw_path = "exec", line.split("\t", 1)[1]
        elif line.startswith("FIXTURE_DLOPEN\t"):
            kind, raw_path = "dlopen", line.split("\t", 1)[1]
        else:
            violations.append(line + "\n")
            continue
        try:
            resolved = Path(raw_path).resolve(strict=True)
        except OSError:
            continue
        if resolved.parent == fixtures_root and resolved.is_file():
            observed.add((kind, resolved.name))
    return "".join(violations).encode("utf-8"), observed


def audit(command, *, allow_javac=False, audit_log=None, fixtures_out=None):
    # Absolute CTest commands do not consult PATH. Reject them before launch.
    executable = Path(command[0])
    resolved = Path(os.path.realpath(shutil.which(command[0]) or executable))
    if TOOL.fullmatch(executable.name) or TOOL.fullmatch(resolved.name):
        return DENIED, f"Forbidden runtime tool: {executable}\n"
    with tempfile.TemporaryDirectory(prefix="host-runtime-") as tmp:
        directory = Path(tmp)
        path_value = os.environ.get("PATH", "")
        path_entries = path_value.split(os.pathsep) if path_value else []
        all_abs = bool(path_entries) and all(bool(e) and os.path.isabs(e) for e in path_entries)
        cached = os.environ.get("SAKAMOTO_AUDIT_PATH_TOOLS")
        cached_key = os.environ.get("SAKAMOTO_AUDIT_PATH_KEY")
        if cached is not None and all_abs and cached_key == path_value:
            names = set(TOOLS) | {n for n in cached.split(os.pathsep) if TOOL.fullmatch(n)}
        else:
            names, _ = discover_path_tools()
        if allow_javac:
            names.remove("javac")
        for tool in names:
            (directory / tool).symlink_to(Path(__file__).resolve())
        env = dict(os.environ, PATH=tmp + os.pathsep + os.environ.get("PATH", os.defpath),
                   SAKAMOTO_AUDIT_PID=str(os.getpid()))
        env.update(CC=str(directory/"cc"), CXX=str(directory/"c++"),
                   AR=str(directory/"ar"), RANLIB=str(directory/"ranlib"))
        log = directory / "violations"
        default = Path(__file__).resolve().parents[3] / "build-output/host-tests/fixtures"
        fixtures_root = Path(env.get("SAKAMOTO_HOST_FIXTURES_DIR", default)).resolve()
        library = fixtures_root / "libruntime_exec_audit.so"
        env.pop("SAKAMOTO_AUDIT_ALLOW_JAVAC", None)
        exec_log = Path(audit_log) if audit_log else log
        prior_preload = env.get("LD_PRELOAD")
        env["LD_PRELOAD"] = os.pathsep.join(filter(None, [str(library), prior_preload]))
        if library.is_file():
            env["SAKAMOTO_EXEC_AUDIT_LOG"] = str(exec_log)
            if allow_javac:
                env["SAKAMOTO_AUDIT_ALLOW_JAVAC"] = "1"
        elif env.get("SAKAMOTO_REQUIRE_EXEC_AUDIT") == "1":
            return DENIED, f"Missing required runtime audit library: {library}\n"
        elif prior_preload is None:
            env.pop("LD_PRELOAD", None)
        else:
            env["LD_PRELOAD"] = prior_preload
        offset = exec_log.stat().st_size if exec_log.is_file() else 0
        code, sock_hits = run_with_audit_socket(command, env)
        sock_violations, observed_fixtures = parse_audit_stream(sock_hits, fixtures_root)
        if fixtures_out and observed_fixtures:
            Path(fixtures_out).write_text(
                "\n".join(f"{kind}\t{name}" for kind, name in sorted(observed_fixtures)) + "\n"
            )
        # A child may suppress stderr or ignore a failed compiler invocation.
        file_hits = log.read_bytes() if log.is_file() else b""
        if exec_log != log and exec_log.is_file() and exec_log.stat().st_size > offset:
            return DENIED, sock_violations.decode(errors="replace") or f"Forbidden runtime tool recorded in {exec_log}\n"
        if file_hits or sock_violations:
            report = file_hits if file_hits == sock_violations else file_hits + sock_violations
            return DENIED, report.decode(errors="replace")
        return code, ""


def self_test():
    if audit(["/bin/true"]) != (0, ""):
        raise SystemExit("FAIL runtime binary")
    print("PASS runtime binary")
    if audit([VERSIONED_PROBE])[0] != DENIED or audit(ARCHIVE_PROBE)[0] != DENIED:
        raise SystemExit("FAIL versioned compiler or archiver interception")
    for tool in TOOLS:
        if audit([f"/usr/bin/{tool}"])[0] != DENIED:
            raise SystemExit(f"FAIL absolute tool interception: {tool}")
    code, report = audit(["/bin/sh", "-c", "cc --version >/dev/null 2>&1 || :"])
    if code != DENIED or not ("cc[" in report and " <- " in report or "/cc [pid=" in report):
        raise SystemExit("FAIL compiler interception")
    print("PASS compiler interception:", report.strip())


def main():
    shim = Path(sys.argv[0])
    if TOOL.fullmatch(shim.name):
        return intercept(shim)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allow-javac", action="store_true")
    parser.add_argument("--audit-log")
    parser.add_argument("--fixtures-out")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command
    if command[:1] == ["--"]:
        command = command[1:]
    if args.self_test and not command:
        self_test()
        return 0
    if not command or args.self_test:
        parser.error("expected --self-test or -- COMMAND [ARG ...]")
    code, report = audit(command, allow_javac=args.allow_javac, audit_log=args.audit_log,
                         fixtures_out=args.fixtures_out)
    if report:
        sys.stderr.write(report)
    return code if code >= 0 else 128 - code


if __name__ == "__main__":
    sys.exit(main())
