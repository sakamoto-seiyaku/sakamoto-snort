#!/usr/bin/env python3
"""Phase 2 Live NFQUEUE verification in unshare -Urn network namespace.

Verifies:
1. Dynamic ct-fastpath slot selection & Fail-Closed on Linux (nft backend).
2. Live VPP Root NFQUEUE + ct-fastpath promotion + zero-escape policy hot-swap.
3. Live epoch wrap (1 -> 2 -> 3 -> WRAP via native NETLINK_NETFILTER -> 1)
   while preserving external non-slot ct mark bits (0x00000042).
4. Live local REJECT: TCP < 50ms ECONNREFUSED vs DROP timeout, UDP ICMP Admin Prohibited,
   and zero NFQUEUE loop.
"""

from __future__ import annotations

import errno
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
HOOKS_BIN = REPO_ROOT / "packaging/linux/sakamoto-nfqueue-hooks"
VPP_START_BIN = REPO_ROOT / "packaging/linux/sakamoto-vpp-start"
VPP_STOP_BIN = REPO_ROOT / "packaging/linux/sakamoto-vpp-stop"
HOST_BIN = REPO_ROOT / "build-output/product-vpp-host/bin/sakamoto-product-core-host"
VPP_BIN = (
    REPO_ROOT
    / "build-output/v3-vpp2610-host-stage/source/build-root/install-vpp-native/vpp/bin/vpp"
)
VPP_LIB_DIR = (
    REPO_ROOT
    / "build-output/v3-vpp2610-host-stage/source/build-root/install-vpp-native/vpp/lib/x86_64-linux-gnu"
)
VPP_PLUGIN_DIR = REPO_ROOT / "build-output/product-vpp-host/lib/vpp_plugins"

# Netlink conntrack constants for inspecting kernel ct marks without external `conntrack` binary
AF_NETLINK = 16
NETLINK_NETFILTER = 12
NLM_F_REQUEST = 0x01
NLM_F_DUMP = 0x300
NLMSG_DONE = 3
NLMSG_ERROR = 2
NFNL_SUBSYS_CTNETLINK = 1
IPCTNL_MSG_CT_GET = 1
CTA_TUPLE_ORIG = 1
CTA_MARK = 8
CTA_TUPLE_IP = 1
CTA_TUPLE_PROTO = 2
CTA_IP_V4_SRC = 1
CTA_IP_V4_DST = 2
CTA_PROTO_NUM = 1
CTA_PROTO_SRC_PORT = 2
CTA_PROTO_DST_PORT = 3


def run(cmd: list[str], env: dict[str, str] | None = None, check: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, env=env, text=True, capture_output=True)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc


def read_state_file(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def parse_nlattrs(buf: bytes) -> list[tuple[int, bytes]]:
    attrs: list[tuple[int, bytes]] = []
    off = 0
    while off + 4 <= len(buf):
        nla_len, nla_type = struct.unpack_from("=HH", buf, off)
        if nla_len < 4 or off + nla_len > len(buf):
            break
        attrs.append((nla_type & 0x3FFF, buf[off + 4 : off + nla_len]))
        off += (nla_len + 3) & ~3
    return attrs


def dump_conntrack_v4() -> list[dict[str, object]]:
    """Dump IPv4 conntrack entries using pure Python AF_NETLINK/NETLINK_NETFILTER."""
    s = socket.socket(AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
    s.settimeout(2.0)
    try:
        s.bind((0, 0))
        msg_type = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET
        nfgen = struct.pack("=BBH", socket.AF_INET, 0, 0)
        hdr = struct.pack("=IHHII", 16 + len(nfgen), msg_type, NLM_F_REQUEST | NLM_F_DUMP, 1, 0)
        s.send(hdr + nfgen)
        entries: list[dict[str, object]] = []
        while True:
            data = s.recv(65536)
            off = 0
            done = False
            while off + 16 <= len(data):
                nl_len, nl_type, nl_flags, nl_seq, nl_pid = struct.unpack_from("=IHHII", data, off)
                if nl_len < 16 or off + nl_len > len(data):
                    break
                payload = data[off + 16 : off + nl_len]
                if nl_type == NLMSG_DONE:
                    done = True
                    break
                if nl_type == NLMSG_ERROR:
                    err = struct.unpack_from("=i", payload, 0)[0]
                    if err != 0:
                        raise OSError(-err, os.strerror(-err))
                    done = True
                    break
                if len(payload) >= 4:
                    entry: dict[str, object] = {"mark": 0}
                    for atype, aval in parse_nlattrs(payload[4:]):
                        if atype == CTA_MARK and len(aval) == 4:
                            entry["mark"] = struct.unpack("!I", aval)[0]
                        elif atype == CTA_TUPLE_ORIG:
                            for ttype, tval in parse_nlattrs(aval):
                                if ttype == CTA_TUPLE_IP:
                                    for itype, ival in parse_nlattrs(tval):
                                        if itype == CTA_IP_V4_SRC and len(ival) == 4:
                                            entry["src"] = socket.inet_ntoa(ival)
                                        elif itype == CTA_IP_V4_DST and len(ival) == 4:
                                            entry["dst"] = socket.inet_ntoa(ival)
                                elif ttype == CTA_TUPLE_PROTO:
                                    for ptype, pval in parse_nlattrs(tval):
                                        if ptype == CTA_PROTO_NUM and len(pval) == 1:
                                            entry["proto"] = pval[0]
                                        elif ptype == CTA_PROTO_SRC_PORT and len(pval) == 2:
                                            entry["sport"] = struct.unpack("!H", pval)[0]
                                        elif ptype == CTA_PROTO_DST_PORT and len(pval) == 2:
                                            entry["dport"] = struct.unpack("!H", pval)[0]
                    entries.append(entry)
                off += (nl_len + 3) & ~3
            if done:
                break
        return entries
    finally:
        s.close()


def uds_rpc(sock_path: Path, method: str, params: dict | None = None, req_id: int = 1) -> dict:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(15.0)
    try:
        s.connect(str(sock_path))
        req = {"protocol_version": 1, "id": req_id, "method": method}
        if params is not None:
            req["params"] = params
        s.sendall((json.dumps(req) + "\n").encode("utf-8"))
        buf = b""
        while b"\n" not in buf:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
        line = buf.split(b"\n", 1)[0].decode("utf-8")
        return json.loads(line)
    finally:
        s.close()


def test_part1_dynamic_slot_selection(work: Path) -> None:
    print("[Part 1] Dynamic slot selection & Fail-Closed (sakamoto-nfqueue-hooks)...")
    state_file = work / "part1-ct-fastpath.state"
    base_env = os.environ.copy()
    base_env.update(
        {
            "SAKAMOTO_FIREWALL_BACKEND": "nft",
            "SAKAMOTO_CT_FASTPATH_ENABLED": "1",
            "SAKAMOTO_CT_FASTPATH_STATE_FILE": str(state_file),
            "SAKAMOTO_VPP_WORKERS": "1",
            "SAKAMOTO_VPP_UID": "0",
        }
    )

    # 1a: Clean namespace -> 0xf0000000 (4-bit, max_epoch=15); install starts at epoch=0
    #     (Fail-Closed: no CT RETURN rule until the control plane flushes stale slot bits
    #     and arms epoch=1 via `set-epoch 1`)
    run([str(HOOKS_BIN), "install"], env=base_env)
    st = read_state_file(state_file)
    assert st["enabled"] == "1", f"expected enabled=1, got {st}"
    assert st["slot_mask"] == "0xf0000000", f"expected 0xf0000000, got {st}"
    assert st["slot_shift"] == "28" and st["slot_width"] == "4", st
    assert st["max_epoch"] == "15" and st["epoch"] == "0", st
    assert st["degraded_reason"] == "", st
    run([str(HOOKS_BIN), "remove"], env=base_env)
    run([str(HOOKS_BIN), "verify-clean"], env=base_env)
    print("  1a PASS: clean namespace selected 0xf0000000 (4-bit, max_epoch=15)")

    # 1b: External rule occupies 0xc0000000 -> dynamically selects 0x3c000000 (4-bit, max_epoch=15);
    #     adding 0x0fffffff leaves only 2 bits 0x30000000 (max_epoch=3)
    run(["nft", "add", "table", "inet", "ext_ct_test"])
    run(["nft", "add", "chain", "inet", "ext_ct_test", "out", "{ type filter hook output priority -200; policy accept; }"])
    run(["nft", "add", "rule", "inet", "ext_ct_test", "out", "ct", "mark", "&", "0xc0000000", "==", "0x40000000", "counter"])
    try:
        run([str(HOOKS_BIN), "install"], env=base_env)
        st = read_state_file(state_file)
        assert st["enabled"] == "1" and st["slot_mask"] == "0x3c000000" and st["slot_width"] == "4", st
        run([str(HOOKS_BIN), "remove"], env=base_env)
        run(["nft", "add", "rule", "inet", "ext_ct_test", "out", "ct", "mark", "&", "0x0fffffff", "==", "0x00000001", "counter"])
        run([str(HOOKS_BIN), "install"], env=base_env)
        st = read_state_file(state_file)
        assert st["enabled"] == "1", f"expected enabled=1, got {st}"
        assert st["slot_mask"] == "0x30000000", f"expected 0x30000000, got {st}"
        assert st["slot_shift"] == "28" and st["slot_width"] == "2" and st["max_epoch"] == "3", st
        run([str(HOOKS_BIN), "remove"], env=base_env)
        run([str(HOOKS_BIN), "verify-clean"], env=base_env)
        print("  1b PASS: external 0xc0000000 -> 0x3c000000 (4-bit); 0xcfffffff -> 0x30000000 (2-bit, max_epoch=3)")
    finally:
        run(["nft", "delete", "table", "inet", "ext_ct_test"], check=False)

    # 1c/1d: External skb->mark on the handshake bit 0x10000000 or the REJECT handoff bit
    #        0x20000000 -> Fail-Closed disabled, NFQUEUE+REJECT still active
    for tag, bit in (("1c", "0x10000000"), ("1d", "0x20000000")):
        run(["nft", "add", "table", "inet", "ext_skb_test"])
        run(["nft", "add", "chain", "inet", "ext_skb_test", "out", "{ type filter hook output priority -200; policy accept; }"])
        run(["nft", "add", "rule", "inet", "ext_skb_test", "out", "meta", "mark", "&", bit, "==", bit, "counter"])
        try:
            run([str(HOOKS_BIN), "install"], env=base_env)
            st = read_state_file(state_file)
            assert st["enabled"] == "0", f"expected enabled=0, got {st}"
            assert st["degraded_reason"] == "external_skb_mark_conflict", st
            ruleset = run(["nft", "list", "table", "inet", "sakamoto_fw"]).stdout
            assert "queue " in ruleset and "reject with tcp reset" in ruleset, ruleset
            run([str(HOOKS_BIN), "remove"], env=base_env)
            run([str(HOOKS_BIN), "verify-clean"], env=base_env)
            print(f"  {tag} PASS: external skb->mark {bit} triggered Fail-Closed while NFQUEUE+REJECT installed")
        finally:
            run(["nft", "delete", "table", "inet", "ext_skb_test"], check=False)

    # 1e: iptables backend: persistent REJECT chain is installed once and never rewritten by
    #     epoch switches (no non-atomic REJECT window); epoch 0 installs no CT RETURN rule.
    ipt_env = dict(base_env, SAKAMOTO_FIREWALL_BACKEND="iptables")
    if shutil.which("iptables"):
        def ipt(*args: str) -> str:
            return run(["iptables", "-w", *args]).stdout

        run([str(HOOKS_BIN), "install"], env=ipt_env)
        try:
            st = read_state_file(state_file)
            assert st["enabled"] == "1" and st["epoch"] == "0", st
            reject_before = ipt("-t", "filter", "-S", "SAKAMOTO_REJECT_LATCH")
            assert "-j DROP" in reject_before and "0x20000000" in reject_before, reject_before
            assert "CONNMARK" not in ipt("-t", "filter", "-S", "SAKAMOTO_CT_LATCH"), "epoch 0 must not latch"
            assert "connmark" not in ipt("-t", "mangle", "-S", "SAKAMOTO_OUTPUT"), "epoch 0 must not RETURN"
            for epoch in ("1", "2", "1", "0"):
                run([str(HOOKS_BIN), "set-epoch", epoch], env=ipt_env)
                assert ipt("-t", "filter", "-S", "SAKAMOTO_REJECT_LATCH") == reject_before, epoch
                latch = ipt("-t", "filter", "-S", "SAKAMOTO_CT_LATCH")
                assert ("CONNMARK" in latch) == (epoch != "0"), (epoch, latch)
                assert latch.count("CONNMARK") <= 1 and "--set-xmark 0x0/0x10000000" in latch, latch
                assert read_state_file(state_file)["epoch"] == epoch
            # 1f: simulated iptables -S and -D failures during set-epoch must fail loudly (non-zero)
            run([str(HOOKS_BIN), "set-epoch", "1"], env=ipt_env)
            real_ipt = shutil.which("iptables")
            assert real_ipt, "iptables missing"
            for fail_flag in ("-S", "-D"):
                fail_bin = work / f"ipt_fail_{fail_flag.lstrip('-')}"
                fail_bin.mkdir(exist_ok=True)
                wrapper = fail_bin / "iptables"
                wrapper.write_text(
                    f"#!/usr/bin/env bash\n"
                    f"for a in \"$@\"; do [[ \"$a\" == \"{fail_flag}\" ]] && exit 4; done\n"
                    f"exec {real_ipt} \"$@\"\n",
                    encoding="utf-8",
                )
                wrapper.chmod(0o755)
                fail_env = dict(ipt_env)
                fail_env["PATH"] = f"{fail_bin}:{ipt_env['PATH']}"
                cp = run([str(HOOKS_BIN), "set-epoch", "0"], env=fail_env, check=False)
                assert cp.returncode != 0, f"set-epoch 0 silently swallowed iptables {fail_flag} failure!"
            run([str(HOOKS_BIN), "set-epoch", "0"], env=ipt_env)
        finally:
            run([str(HOOKS_BIN), "remove"], env=ipt_env, check=False)
        run([str(HOOKS_BIN), "verify-clean"], env=ipt_env)
        print("  1e/1f PASS: iptables epoch 0->1->2->1->0 left SAKAMOTO_REJECT_LATCH byte-identical; -S/-D failures fail loudly; chains cleaned")


def start_peer_server(work: Path) -> tuple[subprocess.Popen, Path]:
    """Start peer netns holding veth1 (10.200.0.2/24) with TCP/UDP test servers."""
    ready_file = work / "peer.ready"
    log_file = work / "peer_rx.log"
    peer_script = work / "peer_server.py"
    peer_script.write_text(
        f"""
import os, socket, threading, time
from pathlib import Path

log_path = Path({str(log_file)!r})
lock = threading.Lock()

def log_rx(port, data):
    with lock:
        with log_path.open("ab") as f:
            f.write(f"TCP:{{port}}:{{len(data)}}:".encode() + data + b"\\n")

def tcp_worker(conn, port):
    try:
        while True:
            data = conn.recv(4096)
            if not data:
                break
            log_rx(port, data)
            conn.sendall(data)
    except Exception:
        pass
    finally:
        conn.close()

def tcp_server(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(32)
    while True:
        c, _ = s.accept()
        threading.Thread(target=tcp_worker, args=(c, port), daemon=True).start()

def udp_server(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", port))
    while True:
        data, addr = s.recvfrom(4096)
        s.sendto(data, addr)

# Wait until veth1 is moved into our netns
while True:
    try:
        socket.if_nametoindex("veth1")
        break
    except OSError:
        time.sleep(0.02)

os.system("ip link set lo up")
os.system("ip addr add 10.200.0.2/24 dev veth1")
os.system("ip link set veth1 up")
os.system("ip route add default via 10.200.0.1")

for p in (9000, 9001, 9003):
    threading.Thread(target=tcp_server, args=(p,), daemon=True).start()
threading.Thread(target=udp_server, args=(9002,), daemon=True).start()

Path({str(ready_file)!r}).write_text("ready\\n")
while True:
    time.sleep(1.0)
""",
        encoding="utf-8",
    )

    run(["ip", "link", "set", "lo", "up"])
    # Mirror Android: generated RST / ICMP errors inherit the REJECT mark and re-traverse the latch.
    for key in ("net.ipv4.fwmark_reflect", "net.ipv6.fwmark_reflect"):
        run(["sysctl", "-w", f"{key}=1"])
    run(["ip", "link", "add", "veth0", "type", "veth", "peer", "name", "veth1"])
    run(["ip", "addr", "add", "10.200.0.1/24", "dev", "veth0"])
    run(["ip", "link", "set", "veth0", "up"])

    peer = subprocess.Popen(["unshare", "-n", sys.executable, "-B", str(peer_script)])
    # Wait briefly for unshare -n to enter its new netns
    time.sleep(0.15)
    run(["ip", "link", "set", "veth1", "netns", str(peer.pid)])
    deadline = time.monotonic() + 5.0
    while not ready_file.exists():
        if time.monotonic() > deadline:
            peer.kill()
            raise RuntimeError("peer netns server did not become ready")
        time.sleep(0.05)
    return peer, log_file


def make_rule_doc(rules: list[dict]) -> dict:
    return {
        "format": "sakamoto-config-v1",
        "rules": rules,
        "groups": [],
        "edges": [],
        "bindings": [],
        "lists": [],
    }


def make_rule_entry(
    rule_id: str,
    name: str,
    action: str,
    protocol: str,
    dst_ip: str,
    dst_port: int,
    priority: int = 10,
    reject_action: bool | None = None,
) -> dict:
    """Build a canonical sakamoto-config-v1 RuleEntry (16-field direct definition)."""
    proto = {"TCP": 6, "UDP": 17}[protocol]
    act = {"ALLOW": 1, "DROP": 2}[action]
    definition = (
        f"0 0 4294967295 4294967295 4294967295 {priority} 0 {proto} 3 {act} "
        f"0.0.0.0/0 {dst_ip}/32 0 65535 {dst_port} {dst_port}"
    )
    entry: dict[str, object] = {"name": name, "source": "phase2-live", "definition": definition}
    if reject_action is not None:
        entry["reject_action"] = reject_action
    return entry


def test_part2_live_vpp_nfqueue(work: Path) -> None:
    print("[Part 2] Live VPP Root NFQUEUE + ct-fastpath + netlink wrap + local REJECT...")
    peer, peer_log = start_peer_server(work)
    server_proc: subprocess.Popen | None = None
    runtime_dir = Path("/run/sakamoto")
    state_dir = Path("/run/sakamoto/state")
    run(["mount", "-t", "tmpfs", "-o", "mode=0755", "tmpfs", "/run"])
    runtime_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    state_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    ct_state_file = runtime_dir / "ct-fastpath.state"
    control_sock = runtime_dir / "control.sock"
    vpp_sock = runtime_dir / "vpp-api.sock"

    hooks_env = os.environ.copy()
    hooks_env.update(
        {
            "SAKAMOTO_FIREWALL_BACKEND": "nft",
            "SAKAMOTO_CT_FASTPATH_ENABLED": "1",
            "SAKAMOTO_CT_FASTPATH_STATE_FILE": str(ct_state_file),
            "SAKAMOTO_VPP_WORKERS": "0",
            "SAKAMOTO_VPP_UID": "0",
            "SAKAMOTO_NFQUEUE_HOOKS_BIN": str(HOOKS_BIN),
        }
    )

    try:
        # Install external table occupying 0xc0000000 (forces 2-bit slot 0x30000000, max_epoch=3)
        # AND tagging traffic to 10.200.0.2 with external vendor mark 0x00000042!
        run(["nft", "add", "table", "inet", "ext_vendor"])
        run(
            [
                "nft",
                "add",
                "chain",
                "inet",
                "ext_vendor",
                "out_mark",
                "{ type filter hook output priority -200; policy accept; }",
            ]
        )
        run(
            [
                "nft",
                "add",
                "rule",
                "inet",
                "ext_vendor",
                "out_mark",
                "ct",
                "mark",
                "&",
                "0xc0000000",
                "==",
                "0x40000000",
                "counter",
            ]
        )
        run(
            [
                "nft",
                "add",
                "rule",
                "inet",
                "ext_vendor",
                "out_mark",
                "ct",
                "mark",
                "&",
                "0x0fffffff",
                "==",
                "0x00000001",
                "counter",
            ]
        )
        run(
            [
                "nft",
                "add",
                "rule",
                "inet",
                "ext_vendor",
                "out_mark",
                "ip",
                "daddr",
                "10.200.0.2",
                "ct",
                "mark",
                "set",
                "ct",
                "mark",
                "|",
                "0x42",
                "counter",
            ]
        )

        # Wrapper scripts for start/stop so VPP uses repo binaries in this netns
        start_wrapper = work / "start_vpp.sh"
        stop_wrapper = work / "stop_vpp.sh"
        start_wrapper.write_text(
            f"""#!/usr/bin/env bash
set -euo pipefail
export SAKAMOTO_VPP_ARTIFACT_DIR={str(REPO_ROOT / 'build-output/product-vpp-host')!r}
export SAKAMOTO_VPP_RUNTIME_DIR={str(runtime_dir / 'vpp')!r}
export SAKAMOTO_VPP_SOCKET={str(vpp_sock)!r}
export SAKAMOTO_VPP_WORKERS=1
export SAKAMOTO_NFQUEUE_LANES=4
export SAKAMOTO_NFQUEUE_UID=0
export SAKAMOTO_FIREWALL_BACKEND=nft
export SAKAMOTO_CT_FASTPATH_ENABLED=1
export SAKAMOTO_CT_FASTPATH_STATE_FILE={str(ct_state_file)!r}
export SAKAMOTO_NFQUEUE_HOOKS_HELPER={str(HOOKS_BIN)!r}
export SAKAMOTO_VPP_STOP_HELPER={str(VPP_STOP_BIN)!r}
exec bash {str(VPP_START_BIN)!r}
""",
            encoding="utf-8",
        )
        stop_wrapper.write_text(
            f"""#!/usr/bin/env bash
set -euo pipefail
export SAKAMOTO_VPP_ARTIFACT_DIR={str(REPO_ROOT / 'build-output/product-vpp-host')!r}
export SAKAMOTO_VPP_RUNTIME_DIR={str(runtime_dir / 'vpp')!r}
export SAKAMOTO_VPP_SOCKET={str(vpp_sock)!r}
export SAKAMOTO_FIREWALL_BACKEND=nft
export SAKAMOTO_CT_FASTPATH_STATE_FILE={str(ct_state_file)!r}
export SAKAMOTO_NFQUEUE_HOOKS_HELPER={str(HOOKS_BIN)!r}
exec bash {str(VPP_STOP_BIN)!r}
""",
            encoding="utf-8",
        )
        start_wrapper.chmod(0o755)
        stop_wrapper.chmod(0o755)

        srv_env = hooks_env.copy()
        srv_env["LD_LIBRARY_PATH"] = f"{VPP_LIB_DIR}:{os.environ.get('LD_LIBRARY_PATH', '')}"
        server_log = work / "serve_control.log"
        server_log_fh = server_log.open("wb")
        server_proc = subprocess.Popen(
            [
                str(HOST_BIN),
                "serve-control",
                "--socket",
                str(control_sock),
                "--observation-store",
                str(state_dir / "observations.sqlite"),
                "--policy-config",
                str(state_dir / "canonical-policy.json"),
                "--skimg2-dir",
                str(state_dir / "skimg2"),
                "--vpp-socket",
                str(vpp_sock),
                "--start-command",
                str(start_wrapper),
                "--stop-command",
                str(stop_wrapper),
            ],
            env=srv_env,
            stdout=server_log_fh,
            stderr=subprocess.STDOUT,
        )

        # Wait for control socket
        deadline = time.monotonic() + 10.0
        while not control_sock.exists():
            if server_proc.poll() is not None:
                raise RuntimeError(
                    f"serve-control exited early ({server_proc.returncode}):\n{server_log.read_text(errors='replace')}"
                )
            if time.monotonic() > deadline:
                raise RuntimeError("control socket did not appear")
            time.sleep(0.05)

        # Start protection
        resp = uds_rpc(control_sock, "runtime.start", req_id=1)
        vpp_log_file = runtime_dir / "vpp" / "vpp.stdout.log"
        vpp_log = vpp_log_file.read_text(errors="replace") if vpp_log_file.exists() else "<no vpp.stdout.log>"
        assert resp.get("outcome") == "ok", (
            f"runtime.start failed: {resp}\nserver_log:\n{server_log.read_text(errors='replace')}\nvpp_stdout:\n{vpp_log}"
        )
        st = resp["result"]
        ct_st = st.get("ct_fastpath")
        assert ct_st is not None and ct_st["enabled"] is True, f"expected ct_fastpath enabled, got {st}"
        assert ct_st["slot_mask"] == 0x30000000 and ct_st["max_epoch"] == 3 and ct_st["epoch"] == 1, ct_st
        print(f"  2.0 PASS: VPP running with dynamic ct_fastpath={ct_st}")

        def get_saved_revision() -> int:
            exp = uds_rpc(control_sock, "rules.export", req_id=10)
            assert exp.get("outcome") == "ok", exp
            return int(exp["result"]["saved_revision"])

        def import_rules(rules: list[dict], req_id: int) -> dict:
            rev = get_saved_revision()
            r = uds_rpc(
                control_sock,
                "rules.import",
                {"expected_saved_revision": rev, "document": make_rule_doc(rules)},
                req_id=req_id,
            )
            assert r.get("outcome") == "ok", f"rules.import failed: {r}"
            res = r["result"]
            assert res.get("stage") == "vpp" and res.get("result") == 0 and res.get("save_error") == 0 and res.get("compile_error") == 0, res
            return r["result"]

        # Root NFQUEUE keeps a bounded wire trace for the first 256 graph packets;
        # packets inside that window are never promoted.  Burn past it with a
        # throw-away allowed flow so the measured flow below is in steady state.
        warm = socket.create_connection(("10.200.0.2", 9000), timeout=3.0)
        warm.settimeout(2.0)
        for _ in range(200):
            warm.sendall(b"warmup")
            assert warm.recv(6) == b"warmup"
        warm.close()

        # ---- Scenario 2a: ct-fastpath promotion + zero-escape policy cutover ----
        c1 = socket.create_connection(("10.200.0.2", 9000), timeout=3.0)
        c1.settimeout(2.0)
        c1_port = c1.getsockname()[1]
        # Send 20 non-HTTP binary messages to reach identify_done and promote to ct-fastpath
        payload = bytes(range(64))
        for i in range(20):
            c1.sendall(payload)
            echoed = c1.recv(len(payload))
            assert echoed == payload, f"echo mismatch on packet {i}"
        time.sleep(0.1)

        ruleset_before = run(["nft", "list", "table", "inet", "sakamoto_fw"]).stdout
        hits = [int(h) for h in re.findall(r"ct mark & 0x30000000 == 0x10000000 [^\n]*?counter packets (\d+)", ruleset_before)]
        assert hits and sum(hits) > 0, f"expected ct-fastpath epoch-1 hits > 0:\n{ruleset_before}"
        epoch1_hits = sum(hits)

        ct_entries = dump_conntrack_v4()
        c1_entries = [e for e in ct_entries if e.get("dst") == "10.200.0.2" and e.get("dport") == 9000 and e.get("sport") == c1_port]
        assert len(c1_entries) == 1, f"expected 1 ct entry for c1, got {c1_entries}"
        c1_mark = int(c1_entries[0]["mark"])
        assert (c1_mark & 0x30000000) == 0x10000000, f"expected epoch 1 in ct mark, got 0x{c1_mark:08x}"
        assert (c1_mark & 0x00000042) == 0x00000042, f"expected external mark 0x42 preserved, got 0x{c1_mark:08x}"
        print(f"  2a.1 PASS: c1 promoted to ct-fastpath (epoch-1 hits={epoch1_hits}, ct_mark=0x{c1_mark:08x})")

        # Hot-swap to DROP 10.200.0.2:9000
        import_rules(
            [make_rule_entry("r-drop-9000", "drop-9000", "DROP", "TCP", "10.200.0.2", 9000)],
            req_id=20,
        )
        st2 = uds_rpc(control_sock, "status", req_id=21)["result"]
        assert st2["ct_fastpath"]["epoch"] == 2, f"expected epoch=2 after hot-swap, got {st2['ct_fastpath']}"

        log_size_before = peer_log.stat().st_size if peer_log.exists() else 0
        c1.sendall(b"ZERO_ESCAPE_CHECK_EPOCH2")
        time.sleep(0.25)
        log_size_after = peer_log.stat().st_size if peer_log.exists() else 0
        assert log_size_after == log_size_before, (
            f"ESCAPE DETECTED after hot-swap! peer log grew from {log_size_before} to {log_size_after}"
        )
        print("  2a.2 PASS: hot-swap to DROP advanced epoch 1->2 with ZERO bytes escaped on live socket!")

        # ---- Scenario 2b: Epoch wrap (2 -> 3 -> WRAP via NETLINK_NETFILTER -> 1) preserving 0x42 ----
        # Swap back to ALLOW (epoch 2 -> 3)
        import_rules(
            [make_rule_entry("r-allow-9000", "allow-9000", "ALLOW", "TCP", "10.200.0.2", 9000)],
            req_id=30,
        )
        st3 = uds_rpc(control_sock, "status", req_id=31)["result"]
        assert st3["ct_fastpath"]["epoch"] == 3, f"expected epoch=3, got {st3['ct_fastpath']}"

        c2 = socket.create_connection(("10.200.0.2", 9000), timeout=3.0)
        c2.settimeout(2.0)
        c2_port = c2.getsockname()[1]
        for _ in range(20):
            c2.sendall(payload)
            assert c2.recv(len(payload)) == payload
        time.sleep(0.1)

        ct_entries = dump_conntrack_v4()
        c2_entries = [e for e in ct_entries if e.get("dst") == "10.200.0.2" and e.get("dport") == 9000 and e.get("sport") == c2_port]
        assert len(c2_entries) == 1 and (int(c2_entries[0]["mark"]) & 0x30000000) == 0x30000000, c2_entries
        assert (int(c2_entries[0]["mark"]) & 0x00000042) == 0x00000042, c2_entries
        print(f"  2b.1 PASS: c2 promoted at max_epoch=3 (ct_mark=0x{int(c2_entries[0]['mark']):08x})")

        # Next hot-swap triggers EPOCH WRAP (3 -> netlink flush 0x30000000 -> 1) with DROP 9000!
        import_rules(
            [make_rule_entry("r-drop-wrap", "drop-after-wrap", "DROP", "TCP", "10.200.0.2", 9000)],
            req_id=32,
        )
        st_wrap = uds_rpc(control_sock, "status", req_id=33)["result"]
        assert st_wrap["ct_fastpath"]["enabled"] is True, f"ct_fastpath degraded on wrap: {st_wrap['ct_fastpath']}"
        assert st_wrap["ct_fastpath"]["epoch"] == 1, f"expected wrapped epoch=1, got {st_wrap['ct_fastpath']}"
        assert st_wrap["ct_fastpath"].get("degraded_reason") is None, st_wrap["ct_fastpath"]

        ct_after_wrap = dump_conntrack_v4()
        c2_after = [e for e in ct_after_wrap if e.get("dst") == "10.200.0.2" and e.get("dport") == 9000 and e.get("sport") == c2_port]
        assert len(c2_after) == 1, f"c2 conntrack entry disappeared unexpectedly: {ct_after_wrap}"
        c2_mark_after = int(c2_after[0]["mark"])
        assert (c2_mark_after & 0x30000000) == 0, f"slot_mask NOT cleared by netlink flush! ct_mark=0x{c2_mark_after:08x}"
        assert (c2_mark_after & 0x00000042) == 0x00000042, f"external mark 0x42 clobbered! ct_mark=0x{c2_mark_after:08x}"

        log_size_before = peer_log.stat().st_size if peer_log.exists() else 0
        c2.sendall(b"ZERO_ESCAPE_CHECK_WRAP")
        time.sleep(0.25)
        log_size_after = peer_log.stat().st_size if peer_log.exists() else 0
        assert log_size_after == log_size_before, (
            f"ESCAPE DETECTED after epoch wrap! peer log grew from {log_size_before} to {log_size_after}"
        )
        c1.close()
        c2.close()
        print(
            f"  2b.2 PASS: epoch wrapped 3->1 via native NETLINK_NETFILTER (ct_mark 0x30000042 -> 0x{c2_mark_after:08x}, 0x42 preserved, 0 bytes escaped!)"
        )

        # ---- Scenario 2c: Local REJECT (TCP < 50ms ECONNREFUSED vs DROP timeout + UDP ICMP Admin Prohibited) ----
        import_rules(
            [
                make_rule_entry("r-rej-tcp", "reject-tcp-9001", "DROP", "TCP", "10.200.0.2", 9001, priority=10, reject_action=True),
                make_rule_entry("r-rej-udp", "reject-udp-9002", "DROP", "UDP", "10.200.0.2", 9002, priority=11, reject_action=True),
                make_rule_entry("r-drp-tcp", "drop-tcp-9003", "DROP", "TCP", "10.200.0.2", 9003, priority=12, reject_action=False),
            ],
            req_id=40,
        )

        # TCP REJECT -> ECONNREFUSED in < 50ms
        t0 = time.monotonic()
        tcp_err = None
        s_rej = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s_rej.settimeout(1.0)
        try:
            s_rej.connect(("10.200.0.2", 9001))
        except OSError as exc:
            tcp_err = exc.errno
        finally:
            s_rej.close()
        tcp_ms = (time.monotonic() - t0) * 1000.0
        assert tcp_err == errno.ECONNREFUSED, f"expected ECONNREFUSED on TCP REJECT, got errno={tcp_err} ({tcp_ms:.1f}ms)"
        assert tcp_ms < 50.0, f"TCP REJECT too slow: {tcp_ms:.1f}ms >= 50ms"

        # TCP DROP -> silent timeout (250ms)
        t0 = time.monotonic()
        drop_timed_out = False
        s_drp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s_drp.settimeout(0.25)
        try:
            s_drp.connect(("10.200.0.2", 9003))
        except socket.timeout:
            drop_timed_out = True
        finally:
            s_drp.close()
        drop_ms = (time.monotonic() - t0) * 1000.0
        assert drop_timed_out, f"expected TCP DROP to time out, elapsed={drop_ms:.1f}ms"

        # UDP REJECT -> immediate ICMP error (EHOSTUNREACH / ECONNREFUSED / EACCES) in < 50ms
        t0 = time.monotonic()
        udp_err = None
        s_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s_udp.settimeout(0.25)
        try:
            s_udp.connect(("10.200.0.2", 9002))
            s_udp.send(b"hello-udp-reject")
            try:
                s_udp.recv(1024)
            except OSError as exc:
                udp_err = exc.errno
        except OSError as exc:
            udp_err = exc.errno
        finally:
            s_udp.close()
        udp_ms = (time.monotonic() - t0) * 1000.0
        assert udp_err in (errno.ECONNREFUSED, errno.EHOSTUNREACH, errno.EACCES, errno.EPERM), (
            f"expected ICMP reject error on UDP REJECT, got errno={udp_err} ({udp_ms:.1f}ms)"
        )
        assert udp_ms < 50.0, f"UDP REJECT too slow: {udp_ms:.1f}ms >= 50ms"

        ruleset_after = run(["nft", "list", "table", "inet", "sakamoto_fw"]).stdout
        m_tcp_rej = re.search(r"reject with tcp reset", ruleset_after)
        m_icmp_rej = re.search(r"reject with icmpx (?:type )?admin-prohibited", ruleset_after)
        assert m_tcp_rej and m_icmp_rej, ruleset_after
        # The latch chains exist for both input and output hooks; locally generated
        # traffic is rejected in output_ct_latch, so sum all chains.
        tcp_cnt = sum(int(v) for v in re.findall(r"meta l4proto tcp counter packets (\d+) bytes \d+ reject with tcp reset", ruleset_after))
        icmp_cnt = sum(int(v) for v in re.findall(r"counter packets (\d+) bytes \d+ reject with icmpx (?:type )?admin-prohibited", ruleset_after))
        assert tcp_cnt >= 1, ruleset_after
        assert icmp_cnt >= 1, ruleset_after
        print(
            f"  2c PASS: TCP REJECT ECONNREFUSED in {tcp_ms:.2f}ms (vs DROP timeout {drop_ms:.1f}ms), "
            f"UDP REJECT errno={udp_err} in {udp_ms:.2f}ms, nft reject counters tcp={tcp_cnt} icmp={icmp_cnt}"
        )

        # Verify live observation store records both sticky ct_fastpath=true and REJECT (actual_action=3)
        time.sleep(0.3)
        obs_resp = uds_rpc(control_sock, "observations.query", params={"cursor": 0}, req_id=45)
        assert obs_resp.get("outcome") == "ok", obs_resp
        ov = ((obs_resp.get("result") or {}).get("consumer") or {}).get("overview") or {}
        all_recs = [r for r in (ov.get("records") or []) + (ov.get("blocked_records") or []) if isinstance(r, dict)]
        ct_fp_recs = [r for r in all_recs if r.get("ct_fastpath") is True]
        rej_recs = [
            r for r in all_recs
            if any(
                isinstance(a, dict) and a.get("valid") and a.get("actual_action") == 3 and a.get("declared_action") == 3
                for a in (r.get("attribution") or [])
            )
        ]
        assert ov.get("rejected", 0) == 0, f"observation store rejected records: {ov}"
        assert ct_fp_recs, f"observations.query missing sticky ct_fastpath=true record: {ov}"
        assert rej_recs, f"observations.query missing REJECT (actual_action=3) record: {ov}"
        act_resp = uds_rpc(
            control_sock,
            "observations.activity_page",
            params={"kind": "connections", "limit": 50},
            req_id=46,
        )
        assert act_resp.get("outcome") == "ok", act_resp
        print(
            f"  2d PASS: observations verified sticky ct_fastpath={len(ct_fp_recs)} "
            f"REJECT={len(rej_recs)} store_rejected=0"
        )

        # Clean stop
        stop_resp = uds_rpc(control_sock, "runtime.stop", req_id=50)
        assert stop_resp.get("outcome") == "ok", stop_resp
        run([str(HOOKS_BIN), "verify-clean"], env=hooks_env)
        print("  2e PASS: runtime.stop + sakamoto-nfqueue-hooks verify-clean OK!")

    finally:
        if server_proc is not None:
            server_proc.terminate()
            try:
                server_proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                server_proc.kill()
        run([str(HOOKS_BIN), "remove"], env=hooks_env, check=False)
        run(["nft", "delete", "table", "inet", "ext_vendor"], check=False)
        peer.terminate()
        try:
            peer.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            peer.kill()


def _work_root() -> str:
    root = REPO_ROOT / "build-output/phase2-verify"
    root.mkdir(parents=True, exist_ok=True)
    return str(root)


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="phase2-live-nfq-", dir=_work_root()))
    try:
        test_part1_dynamic_slot_selection(work)
        test_part2_live_vpp_nfqueue(work)
        print("ALL LIVE NFQUEUE PHASE 2 VERIFICATIONS PASSED!")
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
