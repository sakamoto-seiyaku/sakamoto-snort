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


def uds_rpc_as_uid(
    sock_path: Path,
    uid: int,
    method: str,
    params: dict | None = None,
    timeout: float = 15.0,
) -> dict:
    payload: dict = {"protocol_version": 1, "method": method}
    if params is not None:
        payload["params"] = params
    req_json = json.dumps(payload, separators=(",", ":"))
    probe_code = "\n".join(
        [
            "import socket, sys",
            "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)",
            "s.settimeout(float(sys.argv[3]))",
            "s.connect(sys.argv[1])",
            "s.sendall((sys.argv[2] + '\\n').encode('utf-8'))",
            "buf = b''",
            "while b'\\n' not in buf:",
            "    chunk = s.recv(65536)",
            "    assert chunk, 'EOF'",
            "    buf += chunk",
            "sys.stdout.write(buf.partition(b'\\n')[0].decode('utf-8'))",
        ]
    )
    try:
        pw = pwd.getpwuid(uid)
        run_uid, run_gid = pw.pw_uid, pw.pw_gid
    except KeyError:
        run_uid, run_gid = uid, uid
    res = subprocess.run(
        [sys.executable, "-c", probe_code, str(sock_path), req_json, str(timeout)],
        user=run_uid,
        group=run_gid,
        extra_groups=[],
        text=True,
        capture_output=True,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"uds_rpc_as_uid(uid={uid}, sock={sock_path}, method={method}) failed: "
            f"rc={res.returncode} stdout={res.stdout!r} stderr={res.stderr!r}"
        )
    return json.loads(res.stdout)


def assert_unauthorized_uid_rejected(sock_path: Path, unauth_uid: int) -> None:
    probe_code = "\n".join(
        [
            "import errno, socket, sys",
            "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)",
            "s.settimeout(5.0)",
            "try:",
            "    s.connect(sys.argv[1])",
            "except PermissionError:",
            "    sys.exit(0)",
            "except OSError as exc:",
            "    if exc.errno in (errno.EACCES, errno.EPERM):",
            "        sys.exit(0)",
            "    raise",
            "sys.stderr.write('unexpectedly connected to forbidden socket\\n')",
            "sys.exit(1)",
        ]
    )
    try:
        pw = pwd.getpwuid(unauth_uid)
        run_uid, run_gid = pw.pw_uid, pw.pw_gid
    except KeyError:
        run_uid, run_gid = unauth_uid, unauth_uid
    res = subprocess.run(
        [sys.executable, "-c", probe_code, str(sock_path)],
        user=run_uid,
        group=run_gid,
        extra_groups=[],
        text=True,
        capture_output=True,
    )
    assert res.returncode == 0, (
        f"unauthorized uid={unauth_uid} was NOT rejected on {sock_path}: "
        f"stdout={res.stdout!r} stderr={res.stderr!r}"
    )


class IsolatedVethPeer:
    """Isolated veth pair with peer in a disposable netns for real NFQUEUE traffic."""

    HOST_IP = "10.253.99.1"
    PEER_IP = "10.253.99.2"
    PEER_PORT = 55234

    def __init__(self, tmp_dir: Path) -> None:
        suffix = str(os.getpid())
        self.netns = f"skm-peer-{suffix}"
        self.host_if = f"skmh{suffix[-6:]}"
        self.peer_if = f"skmp{suffix[-6:]}"
        self.log_file = tmp_dir / "peer-echo.log"
        self.server: subprocess.Popen | None = None

    def __enter__(self) -> "IsolatedVethPeer":
        run_cmd(["ip", "netns", "add", self.netns])
        run_cmd(["ip", "link", "add", self.host_if, "type", "veth", "peer", "name", self.peer_if])
        run_cmd(["ip", "link", "set", self.peer_if, "netns", self.netns])
        run_cmd(["ip", "addr", "add", f"{self.HOST_IP}/30", "dev", self.host_if])
        run_cmd(["ip", "link", "set", self.host_if, "up"])
        run_cmd(["ip", "netns", "exec", self.netns, "ip", "link", "set", "lo", "up"])
        run_cmd(["ip", "netns", "exec", self.netns, "ip", "addr", "add", f"{self.PEER_IP}/30", "dev", self.peer_if])
        run_cmd(["ip", "netns", "exec", self.netns, "ip", "link", "set", self.peer_if, "up"])

        echo_code = "\n".join(
            [
                "import select, socket, sys",
                "ip, port, log_path = sys.argv[1], int(sys.argv[2]), sys.argv[3]",
                "usock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)",
                "usock.bind((ip, port))",
                "tsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)",
                "tsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)",
                "tsock.bind((ip, port))",
                "tsock.listen(8)",
                "with open(log_path, 'a', buffering=1, encoding='utf-8') as log:",
                "    log.write('READY\\n')",
                "    while True:",
                "        r, _, _ = select.select([usock, tsock], [], [])",
                "        if usock in r:",
                "            data, addr = usock.recvfrom(4096)",
                "            log.write(f'RECV {data.decode(\"utf-8\", \"replace\")}\\n')",
                "            usock.sendto(b'echo:' + data, addr)",
                "        if tsock in r:",
                "            conn, _addr = tsock.accept()",
                "            with conn:",
                "                data = conn.recv(4096)",
                "                if data:",
                "                    log.write(f'RECV {data.decode(\"utf-8\", \"replace\")}\\n')",
                "                    conn.sendall(b'echo:' + data)",
            ]
        )
        self.server = subprocess.Popen(
            ["ip", "netns", "exec", self.netns, sys.executable, "-c", echo_code, self.PEER_IP, str(self.PEER_PORT), str(self.log_file)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if self.log_file.is_file() and "READY" in self.log_file.read_text(encoding="utf-8"):
                return self
            assert self.server.poll() is None, f"echo server exited: {self.server.stderr.read()}"
            time.sleep(0.05)
        raise TimeoutError("timed out waiting for isolated peer echo server")

    def udp_probe(self, payload: bytes, timeout: float = 0.6) -> bytes | None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.bind((self.HOST_IP, 0))
            s.sendto(payload, (self.PEER_IP, self.PEER_PORT))
            try:
                data, _addr = s.recvfrom(4096)
                return data
            except socket.timeout:
                return None

    def tcp_probe(self, payload: bytes, timeout: float = 1.0) -> bytes | None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.bind((self.HOST_IP, 0))
            try:
                s.connect((self.PEER_IP, self.PEER_PORT))
                s.sendall(payload)
                s.shutdown(socket.SHUT_WR)
                data = s.recv(4096)
                return data
            except (socket.timeout, OSError):
                return None

    def received_lines(self) -> list[str]:
        if not self.log_file.is_file():
            return []
        return [
            line for line in self.log_file.read_text(encoding="utf-8").splitlines()
            if line.startswith("RECV ")
        ]

    def __exit__(self, *_exc) -> None:
        if self.server is not None and self.server.poll() is None:
            self.server.terminate()
            try:
                self.server.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                self.server.kill()
                self.server.communicate()
        run_cmd(["ip", "link", "del", self.host_if], check=False)
        run_cmd(["ip", "netns", "del", self.netns], check=False)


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
        "ProtectHome=read-only",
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
        "SAKAMOTO_ALLOWED_UIDS=0",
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
    netns_traffic: bool = False,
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

            client_sock = sock
            def rpc(method: str, params: dict | None = None, timeout: float = 15.0) -> dict:
                if allowed_uid is not None:
                    return uds_rpc_as_uid(client_sock, allowed_uid, method, params, timeout=timeout)
                return uds_rpc(client_sock, method, params, timeout=timeout)

            # Verify per-UID socket permissions, positive non-root access, and negative unauthorized UID rejection.
            if allowed_uid is not None:
                uid_sock = Path(f"{sock}.uid-{allowed_uid}")
                assert uid_sock.exists(), f"missing per-UID socket {uid_sock}"
                st_sock = os.stat(uid_sock)
                st_dir = os.stat(sock_dir)
                assert st_sock.st_uid == allowed_uid, f"wrong uid: {st_sock.st_uid}"
                assert stat.S_IMODE(st_sock.st_mode) == 0o600, oct(st_sock.st_mode)
                assert stat.S_IMODE(st_dir.st_mode) == 0o711, oct(st_dir.st_mode)
                client_sock = uid_sock

                st_nonroot = rpc("status")
                assert st_nonroot["outcome"] == "ok" and st_nonroot["result"]["state"] == "stopped", st_nonroot

                # Negative auth: unauthorized non-root UID (nobody=65534) is rejected on both endpoints.
                unauth_uid = 65534 if allowed_uid != 65534 else 1
                assert_unauthorized_uid_rejected(sock, unauth_uid)
                assert_unauthorized_uid_rejected(uid_sock, unauth_uid)
                print(
                    f"[PASS] per-UID non-root socket verified for uid={allowed_uid} "
                    f"(unauthorized uid={unauth_uid} rejected)"
                )

            # 1. Start managed VPP + (optionally) NFQUEUE hooks.
            start_reply = rpc("runtime.start", timeout=15.0)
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

            # 2. Verify sakamoto-vpp-stop fails closed on generation mismatch.
            bad_gen_env = env.copy()
            bad_gen_env["SAKAMOTO_GENERATION"] = "99999"
            bad_stop = run_cmd([str(HELPER_DIR / "sakamoto-vpp-stop")], env=bad_gen_env, check=False)
            assert bad_stop.returncode != 0, f"expected generation mismatch failure, got rc=0"
            os.kill(vpp_pid, 0)
            if nfqueue_enabled:
                st_hooks_still = run_cmd([str(HELPER_DIR / "sakamoto-nfqueue-hooks"), "status"], env=env)
                assert "active=1" in st_hooks_still.stdout, "generation mismatch unexpectedly removed hooks"
            print("[PASS] sakamoto-vpp-stop fail-closed generation verification passed")

            # 3. Verify rules.set_dns round-trip persistence.
            exp0 = rpc("rules.export", timeout=10.0)
            assert exp0["outcome"] == "ok", f"rules.export failed: {exp0}"
            rev0 = exp0["result"]["saved_revision"]
            dns_reply = rpc(
                "rules.set_dns",
                {
                    "expected_saved_revision": rev0,
                    "enabled": True,
                    "address": "1.1.1.1",
                    "port": 53,
                },
                timeout=10.0,
            )
            assert dns_reply["outcome"] == "ok", f"rules.set_dns failed: {dns_reply}"
            assert dns_reply["result"]["saved_revision"] > rev0, dns_reply

            # 4. Real VPP+NFQUEUE allow -> deny traffic + SQLite persistence (when netns_traffic enabled),
            #    or rule import + export check when running without netns.
            if netns_traffic:
                assert nfqueue_enabled, "--netns-traffic requires --nfqueue"
                with IsolatedVethPeer(tmp) as peer:
                    # 4a. Default allow: 3 real UDP datagrams traverse veth -> NFQUEUE -> VPP -> peer -> echo.
                    for idx in range(3):
                        payload = f"allow-{idx}".encode("utf-8")
                        reply = peer.udp_probe(payload, timeout=1.0)
                        assert reply == b"echo:" + payload, (
                            f"default-allow UDP probe {idx} failed (got {reply!r}, peer={peer.received_lines()})"
                        )
                    tcp_reply = peer.tcp_probe(b"allow-tcp-0", timeout=1.5)
                    assert tcp_reply == b"echo:allow-tcp-0", (
                        f"default-allow TCP probe failed (got {tcp_reply!r}, peer={peer.received_lines()})"
                    )
                    print("[PASS] VPP+NFQUEUE real traffic default-allow verified (3/3 UDP + 1/1 TCP echoed)")

                    # 4b. Import DROP rule for OUTPUT UDP -> 10.253.99.2:55234 via control socket.
                    # product_rule_config requires an explicit UID (or binding) for a direct rule
                    # to compile into the active L4 policy matcher.
                    exp_reply = rpc("rules.export", timeout=10.0)
                    assert exp_reply["outcome"] == "ok", exp_reply
                    saved_rev = exp_reply["result"]["saved_revision"]
                    doc = exp_reply["result"]["configuration"]
                    sender_uid = os.geteuid()
                    doc["rules"].append(
                        {
                            "name": "S334 deny isolated peer UDP",
                            "source": "s334-test",
                            "definition": (
                                f"0 0 {sender_uid} 4294967295 4294967295 20 20 17 3 2 "
                                f"0.0.0.0/0 {peer.PEER_IP}/32 0 65535 {peer.PEER_PORT} {peer.PEER_PORT}"
                            ),
                        }
                    )
                    imp_reply = rpc(
                        "rules.import",
                        {"expected_saved_revision": saved_rev, "document": doc},
                        timeout=10.0,
                    )
                    assert imp_reply["outcome"] == "ok", f"rules.import failed: {imp_reply}"
                    assert imp_reply["result"]["saved_revision"] > saved_rev, imp_reply
                    assert rules.is_file(), f"rule file was not persisted at {rules}"
                    st_import = rpc("status", timeout=10.0)
                    assert st_import["outcome"] == "ok", st_import
                    assert int(st_import["result"].get("policy_effective_rules") or 0) >= 1, (
                        f"expected policy_effective_rules >= 1 after UID-scoped rule import, "
                        f"got {st_import['result']}"
                    )

                    # 4c. Re-send 3 UDP datagrams: all 3 must be dropped by VPP+NFQUEUE.
                    for idx in range(3):
                        payload = f"deny-{idx}".encode("utf-8")
                        reply = peer.udp_probe(payload, timeout=0.5)
                        assert reply is None, f"expected DROP for deny-{idx}, but received {reply!r}"

                    received = peer.received_lines()
                    assert not any("deny-" in line for line in received), (
                        f"peer unexpectedly received blocked packets: {received}"
                    )

                    # Verify VPP counters report logical_hits >= 1 and actual_drops >= 1.
                    st_after = rpc("status", timeout=10.0)
                    assert st_after["outcome"] == "ok", st_after
                    hits = int(st_after["result"].get("logical_hits") or 0)
                    drops = int(st_after["result"].get("actual_drops") or 0)
                    assert hits >= 1 and drops >= 1, (
                        f"expected logical_hits>=1 and actual_drops>=1 after blocked probes, got {st_after['result']}"
                    )
                    print(
                        f"[PASS] VPP+NFQUEUE real traffic deny verified "
                        f"(0/3 leaked, logical_hits={hits}, actual_drops={drops})"
                    )

                    # Wait briefly for asynchronous observation ingestion to flush to SQLite.
                    sqlite_path = obs.with_suffix(".sqlite3")
                    live_accepted = 0
                    live_blocked_pkts = 0
                    persisted_accepted = 0
                    persisted_packets = 0
                    deadline = time.monotonic() + 8.0
                    while time.monotonic() < deadline:
                        q_live = rpc("observations.query", {"cursor": 0})
                        assert q_live["outcome"] == "ok", q_live
                        res_live = q_live["result"]
                        consumer = res_live.get("consumer") or {}
                        overview = consumer.get("overview") or {}
                        persistent = consumer.get("persistent") or {}
                        live_accepted = int(overview.get("accepted") or 0)
                        live_blocked_pkts = sum(int(x) for x in (overview.get("blocked_packets") or [0, 0]))
                        persisted_accepted = int(persistent.get("accepted") or 0)
                        persisted_packets = sum(int(x) for x in (persistent.get("packets") or [0, 0]))
                        if (
                            sqlite_path.is_file()
                            and live_accepted >= 1
                            and live_blocked_pkts >= 1
                            and persisted_accepted >= 1
                            and persisted_packets >= 1
                        ):
                            break
                        time.sleep(0.2)
                    assert sqlite_path.is_file(), f"SQLite observation store not created at {sqlite_path}"
                    assert (
                        live_accepted >= 1
                        and live_blocked_pkts >= 1
                        and persisted_accepted >= 1
                        and persisted_packets >= 1
                    ), (
                        f"expected live VPP->SQLite observation ingestion, got "
                        f"live_accepted={live_accepted} live_blocked_pkts={live_blocked_pkts} "
                        f"persisted_accepted={persisted_accepted} persisted_packets={persisted_packets}"
                    )
                    act_live = rpc("observations.activity_page", {"kind": "connections", "limit": 20})
                    assert act_live["outcome"] == "ok" and act_live["result"].get("source") == "live_store", act_live
            else:
                exp_reply = rpc("rules.export", timeout=10.0)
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
                imp_reply = rpc(
                    "rules.import",
                    {"expected_saved_revision": saved_rev, "document": doc},
                    timeout=10.0,
                )
                assert imp_reply["outcome"] == "ok", f"rules.import failed: {imp_reply}"
                assert imp_reply["result"]["saved_revision"] > saved_rev, imp_reply
                assert rules.is_file(), f"rule file was not persisted at {rules}"

                obs_reply = rpc(
                    "observations.activity_page",
                    {"kind": "connections", "limit": 10},
                )
                assert obs_reply["outcome"] == "ok", obs_reply

            # 5. Graceful stop -> VPP stopped + zero NFQUEUE residue.
            stop_reply = rpc("runtime.stop", timeout=15.0)
            assert stop_reply["outcome"] == "ok", f"runtime.stop failed: {stop_reply}"
            assert stop_reply["result"]["state"] == "stopped", stop_reply
            wait_for_pid_exit(vpp_pid, timeout=10.0)
            if nfqueue_enabled:
                run_cmd([str(HELPER_DIR / "sakamoto-nfqueue-hooks"), "verify-clean"], env=env)

            # 5b. Verify persisted SQLite observations remain readable AFTER runtime.stop!
            if netns_traffic:
                sqlite_path = obs.with_suffix(".sqlite3")
                assert sqlite_path.is_file(), f"missing SQLite file after stop: {sqlite_path}"
                post_stop_q = rpc("observations.query", {"cursor": 0})
                assert post_stop_q["outcome"] == "ok", post_stop_q
                q_res = post_stop_q["result"]
                persistent = (q_res.get("consumer") or {}).get("persistent") or {}
                assert persistent.get("storage") == "sqlite", q_res
                assert persistent.get("visibility") == "saved_committed", persistent
                saved_accepted = int(persistent.get("accepted") or 0)
                saved_packets = sum(int(x) for x in (persistent.get("packets") or [0, 0]))
                saved_blocked = sum(int(x) for x in ((persistent.get("blocked") or {}).get("packets") or [0, 0]))
                rule_windows = persistent.get("rule_windows") or {}
                matched_deny_rule = any(
                    (w.get("attribution") or {}).get("name") == "S334 deny isolated peer UDP"
                    and sum(int(x) for x in ((w.get("counts") or {}).get("packets") or [0, 0])) >= 3
                    for w in rule_windows.values()
                )
                assert saved_accepted >= 1 and saved_packets >= 1 and saved_blocked >= 3 and matched_deny_rule, (
                    f"expected persisted SQLite observations with deny rule attribution after runtime.stop, "
                    f"got accepted={saved_accepted} packets={saved_packets} blocked={saved_blocked} "
                    f"rule_windows={rule_windows}"
                )
                post_stop_act = rpc(
                    "observations.activity_page",
                    {"kind": "connections", "limit": 20},
                )
                assert post_stop_act["outcome"] == "ok" and post_stop_act["result"].get("source") == "saved_store", (
                    post_stop_act
                )
                print(
                    f"[PASS] SQLite observation persistence verified after runtime.stop "
                    f"(file={sqlite_path.name}, accepted={saved_accepted}, packets={saved_packets}, "
                    f"blocked_packets={saved_blocked}, deny_rule_attributed=True)"
                )

            # 6. Abnormal SIGKILL recovery -> ExecStopPost cleanup leaves zero residue.
            start2 = rpc("runtime.start", timeout=15.0)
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
                f"(nfqueue={'on' if nfqueue_enabled else 'off'}, netns_traffic={'on' if netns_traffic else 'off'})"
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
    parser.add_argument(
        "--netns-traffic",
        action="store_true",
        help="Create isolated veth+netns peer and verify real VPP+NFQUEUE allow/block + SQLite persistence",
    )
    parser.add_argument("--allowed-uid", type=int, default=None, help="Test per-UID non-root socket for this UID (requires root)")
    args = parser.parse_args()

    artifact_dir = Path(args.artifact_dir).resolve()
    host_bin = artifact_dir / "bin" / "sakamoto-product-core-host"
    assert host_bin.is_file(), f"missing host binary: {host_bin}"

    runtime_base = pick_trusted_base(args.runtime_base)
    test_static_unit_and_scripts()
    test_offline_service_lifecycle(host_bin, artifact_dir, runtime_base)
    test_managed_vpp_and_cleanup(
        host_bin,
        artifact_dir,
        runtime_base,
        args.nfqueue,
        args.allowed_uid,
        netns_traffic=args.netns_traffic,
    )
    print("ALL LINUX SYSTEMD SERVICE TESTS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
