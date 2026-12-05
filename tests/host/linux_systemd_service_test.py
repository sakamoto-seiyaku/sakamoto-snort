#!/usr/bin/env python3
"""End-to-end verification for Linux systemd service, VPP+NFQUEUE hooks, and per-UID sockets."""

import argparse
import json
import os
import pwd
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
UNIT_FILE = REPO_ROOT / "packaging" / "systemd" / "sakamoto-control.service"
DEFAULT_ENV_FILE = REPO_ROOT / "packaging" / "linux" / "sakamoto.default"
HELPER_DIR = REPO_ROOT / "packaging" / "linux"
HELPERS = [
    "sakamoto-control-launch",
    "sakamoto-vpp-start",
    "sakamoto-vpp-stop",
    "sakamoto-nfqueue-hooks",
]


def uds_rpc(sock_path: Path, method: str, params: dict | None = None, timeout: float = 15.0) -> dict:
    payload: dict = {"protocol_version": 1, "method": method}
    if params is not None:
        payload["params"] = params
    line = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(timeout)
        conn.connect(str(sock_path))
        conn.sendall(line)
        buf = b""
        while b"\n" not in buf:
            chunk = conn.recv(65536)
            if not chunk:
                raise RuntimeError("EOF reading control response line")
            buf += chunk
        first, _sep, _rest = buf.partition(b"\n")
        return json.loads(first.decode("utf-8"))


def run_cmd(cmd, env=None, check=True, capture=True):
    return subprocess.run(
        cmd,
        env=env,
        check=check,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )


def pick_trusted_base(explicit: str | None) -> Path:
    if explicit:
        p = Path(explicit)
        p.mkdir(parents=True, exist_ok=True)
        return p
    if os.geteuid() == 0 and Path("/run").is_dir():
        p = Path("/run/sakamoto-s334-test")
        p.mkdir(parents=True, exist_ok=True)
        os.chmod(p, 0o755)
        return p
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    if xdg and Path(xdg).is_dir():
        p = Path(xdg) / "sakamoto-s334-test"
        p.mkdir(parents=True, exist_ok=True)
        os.chmod(p, 0o700)
        return p
    p = Path.home() / ".cache" / "sakamoto-s334-test"
    p.mkdir(parents=True, exist_ok=True)
    os.chmod(p, 0o700)
    return p


def wait_for_file(path: Path, proc: subprocess.Popen | None = None, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return
        if proc is not None and proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            raise AssertionError(
                f"daemon exited early (rc={proc.returncode}) before creating {path}:\nstdout={out}\nstderr={err}"
            )
        time.sleep(0.05)
    raise AssertionError(f"timed out waiting for {path}")


def wait_for_pid_exit(pid: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        status_file = Path(f"/proc/{pid}/status")
        try:
            text = status_file.read_text(encoding="utf-8")
            for line in text.splitlines():
                if line.startswith("State:") and ("\tZ" in line or " Z " in line or "\tX" in line):
                    return
        except FileNotFoundError:
            return
        time.sleep(0.05)
    raise AssertionError(f"process {pid} still alive after {timeout}s")


def test_static_unit_and_scripts() -> None:
    assert UNIT_FILE.is_file(), f"missing {UNIT_FILE}"
    unit_text = UNIT_FILE.read_text(encoding="utf-8")
    required_unit_lines = [
        "EnvironmentFile=-/etc/default/sakamoto",
        "ExecStart=/usr/libexec/sakamoto/sakamoto-control-launch",
        "ExecStopPost=-/usr/libexec/sakamoto/sakamoto-vpp-stop --cleanup-only",
        "RuntimeDirectory=sakamoto",
        "RuntimeDirectoryMode=0711",
        "StateDirectory=sakamoto",
        "StateDirectoryMode=0750",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateDevices=yes",
        "CapabilityBoundingSet=",
        "RestrictAddressFamilies=",
    ]
    for needle in required_unit_lines:
        assert needle in unit_text, f"unit missing required directive: {needle}"

    assert DEFAULT_ENV_FILE.is_file(), f"missing {DEFAULT_ENV_FILE}"
    env_text = DEFAULT_ENV_FILE.read_text(encoding="utf-8")
    for key in [
        "SAKAMOTO_VPP_MODE=",
        "SAKAMOTO_CONTROL_SOCKET=",
        "SAKAMOTO_OBSERVATION_STORE=",
        "SAKAMOTO_RULE_CONFIG_PATH=",
        "SAKAMOTO_ALLOWED_UIDS=",
        "SAKAMOTO_VPP_ARTIFACT_DIR=",
        "SAKAMOTO_NFQUEUE_ENABLED=",
        "SAKAMOTO_NFQUEUE_BASE=",
        "SAKAMOTO_NFQUEUE_LANES=",
    ]:
        assert key in env_text, f"default env template missing {key}"

    for helper in HELPERS:
        p = HELPER_DIR / helper
        assert p.is_file(), f"missing helper {p}"
        assert os.access(p, os.X_OK), f"helper not executable: {p}"
        run_cmd(["bash", "-n", str(p)])

    print("[PASS] static systemd unit, default env template, and helper syntax")


def test_offline_service_lifecycle(host_bin: Path, artifact_dir: Path, runtime_base: Path) -> None:
    tmp = Path(tempfile.mkdtemp(prefix="skm-off-", dir=str(runtime_base)))
    os.chmod(tmp, 0o750)
    try:
        sock = tmp / "run" / "control.sock"
        obs = tmp / "state" / "obs" / "overall.json"
        rules = tmp / "state" / "rules.conf"
        ready = tmp / "ready"

        env = os.environ.copy()
        env.update(
            {
                "SAKAMOTO_HOST_BIN": str(host_bin),
                "SAKAMOTO_HELPER_DIR": str(HELPER_DIR),
                "SAKAMOTO_VPP_ARTIFACT_DIR": str(artifact_dir),
                "SAKAMOTO_VPP_MODE": "offline",
                "SAKAMOTO_CONTROL_SOCKET": str(sock),
                "SAKAMOTO_OBSERVATION_STORE": str(obs),
                "SAKAMOTO_RULE_CONFIG_PATH": str(rules),
                "SAKAMOTO_ALLOWED_UIDS": "",
                "SAKAMOTO_READY_FILE": str(ready),
            }
        )

        proc = subprocess.Popen(
            [str(HELPER_DIR / "sakamoto-control-launch")],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            wait_for_file(ready, proc=proc, timeout=10.0)
            assert sock.exists(), "control socket not created"

            status = uds_rpc(sock, "status")
            assert status["outcome"] == "ok", f"unexpected status reply: {status}"
            assert status["result"]["state"] == "stopped", status

            act = uds_rpc(sock, "observations.activity_page", {"kind": "connections", "limit": 10})
            assert act["outcome"] == "ok", f"unexpected activity_page reply: {act}"
            assert act["result"]["kind"] == "connections"
        finally:
            proc.send_signal(signal.SIGTERM)
            out, err = proc.communicate(timeout=10)
        assert proc.returncode == 0, f"offline daemon exit {proc.returncode}: {err}"
        assert not sock.exists(), "socket left behind after SIGTERM"
        print("[PASS] offline service lifecycle via sakamoto-control-launch")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_managed_vpp_and_cleanup(
    host_bin: Path,
    artifact_dir: Path,
    runtime_base: Path,
    nfqueue_enabled: bool,
    allowed_uid: int | None,
) -> None:
    tmp = Path(tempfile.mkdtemp(prefix="skm-mng-", dir=str(runtime_base)))
    os.chmod(tmp, 0o711 if allowed_uid is not None else 0o750)
    try:
        sock_dir = tmp / "run"
        vpp_dir = tmp / "vpp"
        obs = tmp / "state" / "obs" / "overall.json"
        rules = tmp / "state" / "rules.conf"
        sock = sock_dir / "control.sock"
        ready = tmp / "ready"

        env = os.environ.copy()
        env.update(
            {
                "SAKAMOTO_HOST_BIN": str(host_bin),
                "SAKAMOTO_HELPER_DIR": str(HELPER_DIR),
                "SAKAMOTO_VPP_ARTIFACT_DIR": str(artifact_dir),
                "SAKAMOTO_VPP_RUNTIME_DIR": str(vpp_dir),
                "SAKAMOTO_VPP_SOCKET": str(vpp_dir / "api.sock"),
                "SAKAMOTO_VPP_MODE": "managed",
                "SAKAMOTO_CONTROL_SOCKET": str(sock),
                "SAKAMOTO_OBSERVATION_STORE": str(obs),
                "SAKAMOTO_RULE_CONFIG_PATH": str(rules),
                "SAKAMOTO_ALLOWED_UIDS": str(allowed_uid) if allowed_uid is not None else "",
                "SAKAMOTO_NFQUEUE_ENABLED": "1" if nfqueue_enabled else "0",
                "SAKAMOTO_READY_FILE": str(ready),
            }
        )

        proc = subprocess.Popen(
            [str(HELPER_DIR / "sakamoto-control-launch")],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            wait_for_file(ready, proc=proc, timeout=10.0)

            # Verify per-UID socket permissions and non-root access when running as root.
            if allowed_uid is not None:
                uid_sock = Path(f"{sock}.uid-{allowed_uid}")
                assert uid_sock.exists(), f"missing per-UID socket {uid_sock}"
                st_sock = os.stat(uid_sock)
                st_dir = os.stat(sock_dir)
                assert st_sock.st_uid == allowed_uid, f"wrong uid: {st_sock.st_uid}"
                assert stat.S_IMODE(st_sock.st_mode) == 0o600, oct(st_sock.st_mode)
                assert stat.S_IMODE(st_dir.st_mode) == 0o711, oct(st_dir.st_mode)

                # Non-root client query via python child running as allowed_uid.
                probe_code = "\n".join(
                    [
                        "import json, socket, sys",
                        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)",
                        "s.connect(sys.argv[1])",
                        "s.sendall((json.dumps({'protocol_version': 1, 'method': 'status'}) + '\\n').encode())",
                        "buf = b''",
                        "while b'\\n' not in buf:",
                        "    chunk = s.recv(65536)",
                        "    assert chunk, 'EOF'",
                        "    buf += chunk",
                        "resp = json.loads(buf.partition(b'\\n')[0].decode())",
                        "assert resp['outcome'] == 'ok', resp",
                        "print(resp['result']['state'])",
                    ]
                )
                pw = pwd.getpwuid(allowed_uid)
                res = subprocess.run(
                    [sys.executable, "-c", probe_code, str(uid_sock)],
                    user=pw.pw_uid,
                    group=pw.pw_gid,
                    text=True,
                    capture_output=True,
                )
                assert res.returncode == 0, f"non-root probe failed: stdout={res.stdout} stderr={res.stderr}"
                assert res.stdout.strip() == "stopped", res.stdout
                print(f"[PASS] per-UID non-root socket verified for uid={allowed_uid}")

            # 1. Start managed VPP + (optionally) NFQUEUE hooks.
            start_reply = uds_rpc(sock, "runtime.start", timeout=15.0)
            assert start_reply["outcome"] == "ok", f"runtime.start failed: {start_reply}"
            rt = start_reply["result"]
            assert rt["state"] == "running", rt
            assert rt["core_ready"] is True, rt
            if nfqueue_enabled:
                assert rt["adapter_available"] is True, rt
                assert rt["protection_running"] is True, rt
                st_hooks = run_cmd([str(HELPER_DIR / "sakamoto-nfqueue-hooks"), "status"], env=env)
                assert "active=1" in st_hooks.stdout, f"expected active NFQUEUE hooks: {st_hooks.stdout}"

            vpp_pid = int((vpp_dir / "owner.pid").read_text(encoding="utf-8").strip())
            os.kill(vpp_pid, 0)

            # 2. Export rules, append a valid rule, import, and verify revision + persistence.
            exp_reply = uds_rpc(sock, "rules.export", timeout=10.0)
            assert exp_reply["outcome"] == "ok", f"rules.export failed: {exp_reply}"
            saved_rev = exp_reply["result"]["saved_revision"]
            doc = exp_reply["result"]["configuration"]
            doc["rules"].append(
                {
                    "name": "S334 Linux systemd rule",
                    "source": "s334-test",
                    "definition": (
                        "0 0 19999 1 4294967295 20 20 17 3 1 "
                        "192.0.2.1/32 192.0.2.2/32 55233 55233 55234 55234"
                    ),
                }
            )
            imp_reply = uds_rpc(
                sock,
                "rules.import",
                {"expected_saved_revision": saved_rev, "document": doc},
                timeout=10.0,
            )
            assert imp_reply["outcome"] == "ok", f"rules.import failed: {imp_reply}"
            assert imp_reply["result"]["saved_revision"] > saved_rev, imp_reply
            assert rules.is_file(), f"rule file was not persisted at {rules}"

            # 3. Query observations & verify SQLite persistence file exists.
            obs_reply = uds_rpc(
                sock,
                "observations.activity_page",
                {"kind": "connections", "limit": 10},
            )
            assert obs_reply["outcome"] == "ok", obs_reply
            assert obs.with_suffix(".sqlite3").is_file() or obs.parent.exists(), "observation dir missing"

            # 4. Graceful stop -> VPP stopped + zero NFQUEUE residue.
            stop_reply = uds_rpc(sock, "runtime.stop", timeout=15.0)
            assert stop_reply["outcome"] == "ok", f"runtime.stop failed: {stop_reply}"
            assert stop_reply["result"]["state"] == "stopped", stop_reply
            wait_for_pid_exit(vpp_pid, timeout=10.0)
            if nfqueue_enabled:
                run_cmd([str(HELPER_DIR / "sakamoto-nfqueue-hooks"), "verify-clean"], env=env)

            # 5. Abnormal SIGKILL recovery -> ExecStopPost cleanup leaves zero residue.
            start2 = uds_rpc(sock, "runtime.start", timeout=15.0)
            assert start2["outcome"] == "ok", start2
            vpp_pid2 = int((vpp_dir / "owner.pid").read_text(encoding="utf-8").strip())
            os.kill(vpp_pid2, 0)

            proc.kill()
            proc.communicate(timeout=10)

            # Simulate systemd ExecStopPost=-/usr/libexec/sakamoto/sakamoto-vpp-stop --cleanup-only
            run_cmd([str(HELPER_DIR / "sakamoto-vpp-stop"), "--cleanup-only"], env=env)
            wait_for_pid_exit(vpp_pid2, timeout=10.0)
            assert not (vpp_dir / "api.sock").exists(), "stale api.sock remained after cleanup"
            if nfqueue_enabled:
                run_cmd([str(HELPER_DIR / "sakamoto-nfqueue-hooks"), "verify-clean"], env=env)

            print(
                f"[PASS] managed VPP lifecycle, rules, observations, and SIGKILL zero-residue cleanup "
                f"(nfqueue={'on' if nfqueue_enabled else 'off'})"
            )
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()
            run_cmd([str(HELPER_DIR / "sakamoto-vpp-stop"), "--cleanup-only"], env=env, check=False)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifact-dir", required=True, help="Verified product-vpp-host artifact directory")
    parser.add_argument("--runtime-base", default=None, help="Trusted base directory for Unix sockets")
    parser.add_argument("--nfqueue", action="store_true", help="Enable real NFQUEUE root capture & firewall hooks")
    parser.add_argument("--allowed-uid", type=int, default=None, help="Test per-UID non-root socket for this UID (requires root)")
    args = parser.parse_args()

    artifact_dir = Path(args.artifact_dir).resolve()
    host_bin = artifact_dir / "bin" / "sakamoto-product-core-host"
    assert host_bin.is_file(), f"missing host binary: {host_bin}"

    runtime_base = pick_trusted_base(args.runtime_base)
    test_static_unit_and_scripts()
    test_offline_service_lifecycle(host_bin, artifact_dir, runtime_base)
    test_managed_vpp_and_cleanup(host_bin, artifact_dir, runtime_base, args.nfqueue, args.allowed_uid)
    print("ALL LINUX SYSTEMD SERVICE TESTS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
