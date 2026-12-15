#!/usr/bin/env python3
"""Cut 1a end-to-end real-traffic SKIMG002 gate (5,000 rules / 300k domains / 100k CIDRs).

Zero-sudo Linux unshare -Urn real VPP v26.10 NFQUEUE GSO verification covering:
  1. Standalone SKIMG002 with ZERO legacy rules (proves non-zero policy hash / no INVALID_REVISION drop).
  2. Bounded-RAM Rust external compiler (<= 8 MiB VmHWM, <= 20 MiB RO image, exact 80k IPv4 + 20k IPv6).
  3. Exact-reason negative rejections: tampered CRC, 0600 writable inode, outside trusted dir,
     unsupported GROUP subject, stale rev rollback, AND post-clear monotonic rollback.
  4. Real HTTP Host + TLS 1.3 ClientHello SNI domain evaluation against the 300,000-domain table
     (sub.blocked.example.test DROPPED vs allowed.example.test ALLOWED on the exact same IP/port/UID).
  5. Real UDP echo traffic + 16-flow sustained TCP bulk WITH concurrent mid-stream lock-free
     hot-swap (is_mp_safe=1, rev=1 -> rev=2 while flows are actively transferring) + zero-leak revocation.
  6. Explicit NFQ completeness & PSS delta assertions.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import secrets
import select
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from contextlib import ExitStack, contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from linux_nfq_netns_gate import link  # noqa: E402
from linux_nfq_matrix_gate import (  # noqa: E402
    BASE,
    MatrixProduct,
    PAIRS,
    PORT,
    command,
    load_sockets,
    require,
    rows,
)

HTTP_PORT = 18080
TLS_PORT = 18443
DNS_PORT = 53


def require_isolated_netns(ready_fd: int, ack_fd: int) -> None:
    """Refuse to run --inside unless a live launcher completes a two-way FIFO handshake."""
    nonce = os.environ.get("SAKAMOTO_SKIMG2_GATE_NONCE", "")
    require(
        len(nonce) == 32
        and all(c in "0123456789abcdef" for c in nonce)
        and ready_fd >= 0
        and ack_fd >= 0,
        "refusing direct --inside invocation outside launcher unshare -Urn",
    )
    require(
        stat.S_ISFIFO(os.fstat(ready_fd).st_mode) and stat.S_ISFIFO(os.fstat(ack_fd).st_mode),
        "handshake descriptors must be private pipes created by launcher",
    )
    NS_GET_USERNS = 0xB701
    net_fd = os.open("/proc/self/ns/net", os.O_RDONLY)
    owner_fd = -1
    try:
        owner_fd = fcntl.ioctl(net_fd, NS_GET_USERNS)
        st_owner = os.fstat(owner_fd)
    finally:
        if owner_fd >= 0:
            os.close(owner_fd)
        os.close(net_fd)
    st_user = os.stat("/proc/self/ns/user")
    uid_lines = [line.split() for line in Path("/proc/self/uid_map").read_text().splitlines() if line.strip()]
    mapped_unpriv = any(
        len(parts) == 3 and parts[0] == "0" and parts[1].isdigit() and int(parts[1]) != 0
        for parts in uid_lines
    )
    ifaces = sorted(name for _, name in socket.if_nameindex())
    require(
        os.environ.get("SAKAMOTO_SKIMG2_GATE_ISOLATED") == "1"
        and (st_owner.st_dev, st_owner.st_ino) == (st_user.st_dev, st_user.st_ino)
        and mapped_unpriv
        and ifaces == ["lo"],
        f"refusing to run --inside outside fresh unshare -Urn "
        f"(owner={(st_owner.st_dev, st_owner.st_ino)} user={(st_user.st_dev, st_user.st_ino)} "
        f"uid_map={uid_lines!r} ifaces={ifaces!r})",
    )
    # Two-way handshake: send fresh challenge to launcher and wait for exact SHA-256(nonce:challenge)
    challenge = secrets.token_hex(16)
    expected_ack = hashlib.sha256(f"{nonce}:{challenge}".encode("ascii")).hexdigest()
    os.write(ready_fd, challenge.encode("ascii"))
    os.close(ready_fd)
    rlist, _, _ = select.select([ack_fd], [], [], 5.0)
    require(bool(rlist), "timed out waiting for launcher handshake ack")
    got_ack = b""
    while len(got_ack) < 64:
        chunk = os.read(ack_fd, 64 - len(got_ack))
        if not chunk:
            break
        got_ack += chunk
    os.close(ack_fd)
    require(got_ack.decode("ascii", errors="replace") == expected_ack,
            "launcher handshake ack mismatch; refusing to proceed")


def build_dns_query(domain: str, qid: int = 0x1234) -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!HH", 1, 1)


def build_dns_reply(query: bytes) -> bytes:
    qid = struct.unpack("!H", query[:2])[0]
    qsec = query[12:]
    # Pointer to offset 12 (0xc00c), Type A, Class IN, TTL 60, RDLEN 4, 198.51.100.7
    ans = struct.pack("!HHHLH4s", 0xC00C, 1, 1, 60, 4, socket.inet_aton("198.51.100.7"))
    return struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0) + qsec + ans


def parse_kv(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in re.finditer(r"([A-Za-z0-9_.-]+)=([^\s]+)", text):
        out[m.group(1)] = m.group(2)
    return out


def read_smaps_rollup_kib(pid: int) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].endswith(":"):
            try:
                out[parts[0][:-1]] = int(parts[1])
            except ValueError:
                pass
    return out


def vppctl(product: MatrixProduct, *args: str) -> tuple[int, str]:
    p = subprocess.run(
        [str(product.ctl), "-s", str(product.runtime / "cli.sock"), *args],
        env=product.env,
        text=True,
        capture_output=True,
        timeout=15,
    )
    return p.returncode, (p.stdout + p.stderr).strip()


def build_tls_client_hello(sni: str) -> bytes:
    """Build a minimal standards-compliant TLS ClientHello carrying SNI."""
    host = sni.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(host)) + host
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    ext_vers = struct.pack("!HHBBB", 0x002B, 3, 2, 0x03, 0x04)
    exts = ext_sni + ext_vers
    body = (
        struct.pack("!H", 0x0303)
        + b"\x11" * 32
        + b"\x00"  # session id len
        + struct.pack("!HH", 2, 0x1301)  # cipher suites
        + struct.pack("!BB", 1, 0)  # compression methods
        + struct.pack("!H", len(exts))
        + exts
    )
    hs = struct.pack("!B", 1) + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 22, 0x0301, len(hs)) + hs


class StandaloneSkimg2Product(MatrixProduct):
    """MatrixProduct configured with ZERO legacy rules and a 0700 trusted SKIMG002 dir."""

    def __init__(self, args, runtime, uid, trusted_dir: Path):
        super().__init__(args, runtime, uid)
        self.env["SAKAMOTO_PRODUCT_SKIMG2_DIR"] = str(trusted_dir)
        self.env["SAKAMOTO_PRODUCT_DEFER_LEGACY_BOOT_POLICY"] = "1"

    def policy(self, drop):
        # Intentionally DO NOT publish any legacy policy snapshot at startup!
        # The legacy bank stays at generation=0, revision=0, snapshot_hash=0 so
        # SKIMG002 MUST supply its own non-zero snapshot_hash (otherwise FlowEntry
        # rejects every packet with INVALID_REVISION).
        return

    def install_hooks(self):
        rules = (
            ["add table ip matrix"]
            if self.nft
            else ["*filter", ":INPUT ACCEPT [0:0]", ":FORWARD ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]"]
        )
        tcp_ports_nft = f"{{ {PORT}, {HTTP_PORT}, {TLS_PORT}, {DNS_PORT} }}"
        udp_ports_nft = f"{{ {PORT}, {DNS_PORT} }}"
        for chain, interface, port_dir, first, second in (
            ("output", "o", "d", "s", "d"),
            ("input", "i", "s", "d", "s"),
        ):
            if self.nft:
                rules.append(f"add chain ip matrix {chain} {{ type filter hook {chain} priority 0; }}")
            for proto, seed in (("tcp", 6), ("udp", 17)):
                if self.nft:
                    pset = tcp_ports_nft if proto == "tcp" else udp_ports_nft
                    rules.append(
                        f'add rule ip matrix {chain} {interface}ifname "veth0" '
                        f"{proto} {port_dir}port {pset} counter queue to jhash "
                        f"ip {first}addr . ip {second}addr mod {self.width} seed {seed} offset {BASE}"
                    )
                else:
                    plist = (PORT, HTTP_PORT, TLS_PORT, DNS_PORT) if proto == "tcp" else (PORT, DNS_PORT)
                    for i, (local_ip, remote_ip) in enumerate(PAIRS):
                        bucket = i % 4 if proto == "tcp" else i // 4
                        queue = BASE + bucket * self.width // 4
                        for pnum in plist:
                            rules.append(
                                f"-A {chain.upper()} -{interface} veth0 -{first} {local_ip} -{second} {remote_ip} "
                                f"-p {proto} --{port_dir}port {pnum} -j NFQUEUE --queue-num {queue}"
                            )
        if not self.nft:
            rules.append("COMMIT")
        path = self.out / ("hooks.nft" if self.nft else "hooks.iptables")
        path.write_text("\n".join(rules) + "\n")
        if self.nft:
            command("nft", "-f", path)
        else:
            command("iptables-restore", path)

    def hooks(self):
        if self.nft:
            return super().hooks()
        table = command("iptables-save", "-c", "-t", "filter")
        matches = re.findall(r"^\[(\d+):\d+\] -A (OUTPUT|INPUT) .* -j NFQUEUE ", table, re.M)
        expected = 2 * len(PAIRS) * (4 + 2)
        require(len(matches) == expected, f"iptables hook counts {len(matches)} != {expected}")
        totals = {"output": 0, "input": 0}
        for n, chain in matches:
            totals[chain.lower()] += int(n)
        return list(totals.items())


@contextmanager
def gate_endpoints():
    hold = 'import sys; print("ready", flush=True); sys.stdin.read()'
    with subprocess.Popen(
        ["unshare", "-n", sys.executable, "-c", hold],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    ) as peer, ExitStack() as stack:
        stack.callback(peer.stdin.close)
        require(peer.stdout.readline() == b"ready\n", "peer netns unavailable")
        command("ip", "link", "add", "veth0", "type", "veth", "peer", "name", "veth1")
        command("ip", "link", "set", "veth1", "netns", str(peer.pid))
        link("veth0", PAIRS[0][0])
        for local, _ in PAIRS[1:]:
            command("ip", "addr", "add", local + "/32", "dev", "veth0")
        listeners = []
        with open("/proc/self/ns/net", "rb") as home, open(f"/proc/{peer.pid}/ns/net", "rb") as away:
            os.setns(away.fileno(), os.CLONE_NEWNET)
            try:
                link("veth1", PAIRS[0][1])
                for i, (_, remote) in enumerate(PAIRS):
                    if i:
                        command("ip", "addr", "add", remote + "/32", "dev", "veth1")
                    tcp, udp = (
                        stack.enter_context(socket.socket(socket.AF_INET, kind))
                        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM)
                    )
                    tcp.bind((remote, PORT))
                    tcp.listen(16)
                    udp.bind((remote, PORT))
                    listeners.append((tcp, udp))
                http_srv = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
                http_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                http_srv.bind((PAIRS[1][1], HTTP_PORT))
                http_srv.listen(8)
                tls_srv = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
                tls_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                tls_srv.bind((PAIRS[1][1], TLS_PORT))
                tls_srv.listen(8)
                dns_udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                dns_udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                dns_udp.bind((PAIRS[1][1], DNS_PORT))
                dns_tcp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
                dns_tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                dns_tcp.bind((PAIRS[1][1], DNS_PORT))
                dns_tcp.listen(8)
            finally:
                os.setns(home.fileno(), os.CLONE_NEWNET)
        yield listeners, http_srv, tls_srv, dns_udp, dns_tcp


def run_udp_dns_probe(
    srv: socket.socket, local_ip: str, remote_ip: str, domain: str, expect_allow: bool
) -> dict:
    srv.settimeout(0.5 if not expect_allow else 1.5)
    cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    cli.bind((local_ip, 0))
    cli.settimeout(0.5 if not expect_allow else 1.5)
    q = build_dns_query(domain, 0x2233 if expect_allow else 0x2244)
    got_server = 0
    got_client = 0
    try:
        cli.sendto(q, (remote_ip, DNS_PORT))
        try:
            data, peer = srv.recvfrom(2048)
            got_server = len(data)
            srv.sendto(build_dns_reply(data), peer)
        except socket.timeout:
            got_server = 0
        if expect_allow:
            rep, _ = cli.recvfrom(2048)
            got_client = len(rep)
    finally:
        cli.close()
    if expect_allow:
        require(got_server == len(q) and got_client > len(q),
                f"UDP DNS ALLOW failed for {domain}: srv={got_server} cli={got_client}")
    else:
        require(got_server == 0, f"UDP DNS DROP LEAK for {domain}: {got_server} bytes reached resolver")
    return {"domain": domain, "expect_allow": expect_allow, "server_bytes": got_server}


def run_tcp_dns_probe(
    srv: socket.socket, local_ip: str, remote_ip: str, domain: str, expect_allow: bool
) -> dict:
    srv.settimeout(2.0)
    cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    cli.bind((local_ip, 0))
    local_port = cli.getsockname()[1]
    cli.settimeout(1.5)
    q = build_dns_query(domain, 0x3344 if expect_allow else 0x3355)
    framed = struct.pack("!H", len(q)) + q
    got_server = 0
    got_client = 0
    try:
        cli.connect((remote_ip, DNS_PORT))
        conn, _ = srv.accept()
        conn.settimeout(0.6 if not expect_allow else 1.5)
        try:
            cli.sendall(framed)
            try:
                data = conn.recv(4096)
                got_server = len(data)
                if data:
                    rep = build_dns_reply(data[2:])
                    conn.sendall(struct.pack("!H", len(rep)) + rep)
            except socket.timeout:
                got_server = 0
            if expect_allow:
                rep_data = cli.recv(4096)
                got_client = len(rep_data)
        finally:
            conn.close()
    finally:
        cli.close()
    if expect_allow:
        require(got_server == len(framed) and got_client > len(framed),
                f"TCP DNS ALLOW failed for {domain}: srv={got_server} cli={got_client}")
    else:
        require(got_server == 0, f"TCP DNS DROP LEAK for {domain}: {got_server} bytes reached resolver")
    return {"domain": domain, "expect_allow": expect_allow, "server_bytes": got_server}


def run_domain_probe(
    srv: socket.socket, local_ip: str, remote_ip: str, port: int, payload: bytes, expect_allow: bool
) -> dict:
    srv.settimeout(2.0)
    cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    cli.bind((local_ip, 0))
    local_port = cli.getsockname()[1]
    cli.settimeout(1.5)
    got_on_server = 0
    reply_on_client = b""
    try:
        cli.connect((remote_ip, port))
        conn, _ = srv.accept()
        conn.settimeout(0.5 if not expect_allow else 1.5)
        try:
            cli.sendall(payload)
            try:
                data = conn.recv(4096)
                got_on_server = len(data)
                if data:
                    conn.sendall(b"OK_DOMAIN")
            except socket.timeout:
                got_on_server = 0
            if expect_allow:
                reply_on_client = cli.recv(64)
        finally:
            conn.close()
    finally:
        cli.close()

    if expect_allow:
        require(got_on_server == len(payload) and reply_on_client == b"OK_DOMAIN",
                f"expected ALLOW on port {port}, got server={got_on_server} reply={reply_on_client!r}")
    else:
        require(got_on_server == 0,
                f"DOMAIN DROP LEAK on port {port}: {got_on_server} bytes reached server")
    return {"local_port": local_port, "port": port, "expect_allow": expect_allow, "server_bytes": got_on_server}


def run_udp_probe(srv: socket.socket, local_ip: str, remote_ip: str, port: int, count: int = 32) -> dict:
    srv.settimeout(1.0)
    cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    cli.bind((local_ip, 0))
    cli.settimeout(1.0)
    ok = 0
    try:
        for i in range(count):
            msg = f"udp-skimg2-{i:04d}".encode()
            cli.sendto(msg, (remote_ip, port))
            data, peer = srv.recvfrom(2048)
            require(data == msg, f"udp mismatch: {data!r} != {msg!r}")
            srv.sendto(data, peer)
            echo, _ = cli.recvfrom(2048)
            require(echo == msg, f"udp echo mismatch: {echo!r} != {msg!r}")
            ok += 1
    finally:
        cli.close()
    return {"sent": count, "echoed": ok}


def run_inside_ns(args: argparse.Namespace) -> dict:
    require_isolated_netns(args.ready_fd, args.ack_fd)
    run_id = args.run_id
    require(bool(run_id), "missing --run-id")
    git_p = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
        text=True, capture_output=True, check=False,
    )
    require(git_p.returncode == 0 and len(git_p.stdout.strip()) == 40,
            f"failed to resolve git HEAD: rc={git_p.returncode} err={git_p.stderr}")
    git_head_full = git_p.stdout.strip()
    plugin_path = (Path(args.artifact) / "lib/vpp_plugins/product_core_plugin.so").resolve()
    require(plugin_path.is_file(), f"missing plugin binary: {plugin_path}")
    plugin_st_before = plugin_path.stat()
    plugin_sha256 = hashlib.sha256(plugin_path.read_bytes()).hexdigest()
    props_path = Path(args.artifact) / "product-vpp-artifact.properties"
    require(props_path.is_file(), f"missing required artifact manifest: {props_path}")
    props_map: dict[str, str] = {}
    for ln in props_path.read_text().splitlines():
        if "=" in ln and not ln.lstrip().startswith("#"):
            k, v = ln.split("=", 1)
            require(k not in props_map, f"duplicate manifest key in {props_path}: {k!r}")
            props_map[k] = v
    require(
        props_map.get("product.plugin.sha256") == plugin_sha256,
        f"manifest product.plugin.sha256={props_map.get('product.plugin.sha256')!r} != {plugin_sha256}",
    )
    uid = args.uid
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    trusted_dir = out_dir / "trusted-skimg2"
    if trusted_dir.exists():
        shutil.rmtree(trusted_dir)
    trusted_dir.mkdir(mode=0o700, parents=True)
    os.chmod(trusted_dir, 0o700)

    untrusted_dir = out_dir / "untrusted-skimg2"
    untrusted_dir.mkdir(parents=True, exist_ok=True)

    img_allow = trusted_dir / "heavy-allow-r1.skimg2"
    img_deny = trusted_dir / "heavy-deny-r2.skimg2"
    img_group = trusted_dir / "heavy-group-r3.skimg2"
    img_scoped = trusted_dir / "heavy-scoped-r4.skimg2"
    img_scoped_swap = trusted_dir / "heavy-scoped-r5.skimg2"
    img_scoped_shrink = trusted_dir / "heavy-scoped-r6-shrink.skimg2"
    img_bad = trusted_dir / "tampered.skimg2"
    img_rw = trusted_dir / "writable.skimg2"
    img_outside = untrusted_dir / "outside.skimg2"

    # 1. Compile 5,000 rules / 300,000 domains / 80,000 IPv4 + 20,000 IPv6 = 100,000 CIDRs
    tool = Path(args.tool)
    require(tool.exists(), f"missing skimg2_tool: {tool}")
    t0 = time.monotonic()
    out_allow = command(
        tool, "gen-heavy",
        "--out", img_allow,
        "--generation", "8001", "--revision", "1",
        "--rules", str(args.rules), "--domains", str(args.domains),
        "--ip4", str(args.ip4), "--ip6", str(args.ip6),
        "--uid", str(uid), "--port", str(PORT),
    )
    compile_allow_s = time.monotonic() - t0
    t1 = time.monotonic()
    out_deny = command(
        tool, "gen-heavy",
        "--out", img_deny,
        "--generation", "8001", "--revision", "2",
        "--rules", str(args.rules), "--domains", str(args.domains),
        "--ip4", str(args.ip4), "--ip6", str(args.ip6),
        "--uid", str(uid), "--port", str(PORT), "--drop-target",
    )
    compile_deny_s = time.monotonic() - t1
    command(
        tool, "gen-heavy",
        "--out", img_group,
        "--generation", "8001", "--revision", "3",
        "--rules", "64", "--domains", "16", "--ip4", "8", "--ip6", "4",
        "--uid", str(uid), "--port", str(PORT), "--include-group-subject",
    )
    out_scoped = command(
        tool, "gen-heavy",
        "--out", img_scoped,
        "--generation", "8001", "--revision", "4",
        "--rules", str(args.rules), "--domains", str(args.domains),
        "--ip4", str(args.ip4), "--ip6", str(args.ip6),
        "--uid", str(uid), "--port", str(PORT),
        "--scope-rate-bps", "10000000",
        "--scope-burst-bytes", "262144",
        "--scope-max-conns", "2",
    )
    command(
        tool, "gen-heavy",
        "--out", img_scoped_swap,
        "--generation", "8001", "--revision", "5",
        "--rules", str(args.rules), "--domains", str(args.domains),
        "--ip4", str(args.ip4), "--ip6", str(args.ip6),
        "--uid", str(uid), "--port", str(PORT),
        "--scope-rate-bps", "10000000",
        "--scope-burst-bytes", "262144",
        "--scope-max-conns", "2",
    )
    command(
        tool, "gen-heavy",
        "--out", img_scoped_shrink,
        "--generation", "8001", "--revision", "6",
        "--rules", str(args.rules), "--domains", str(args.domains),
        "--ip4", str(args.ip4), "--ip6", str(args.ip6),
        "--uid", str(uid), "--port", str(PORT),
        "--scope-rate-bps", "10000000",
        "--scope-burst-bytes", "262144",
        "--scope-max-conns", "1",
    )
    os.chmod(img_allow, 0o444)
    os.chmod(img_deny, 0o444)
    os.chmod(img_group, 0o444)
    os.chmod(img_scoped, 0o444)
    os.chmod(img_scoped_swap, 0o444)
    os.chmod(img_scoped_shrink, 0o444)
    scoped_hwm_kib = int(parse_kv(out_scoped)["vm_hwm_kib"])
    require(scoped_hwm_kib <= 8192, f"scoped compiler VmHWM > 8 MiB: {scoped_hwm_kib} KiB")

    allow_kv = parse_kv(out_allow)
    deny_kv = parse_kv(out_deny)
    allow_bytes = int(allow_kv["bytes"])
    allow_hwm_kib = int(allow_kv["vm_hwm_kib"])
    deny_hwm_kib = int(deny_kv["vm_hwm_kib"])
    require(allow_bytes <= 20 * 1024 * 1024, f"image > 20 MiB: {allow_bytes}")
    require(allow_hwm_kib <= 8192 and deny_hwm_kib <= 8192,
            f"compiler VmHWM > 8 MiB: allow={allow_hwm_kib} KiB deny={deny_hwm_kib} KiB")

    raw_bad = bytearray(img_allow.read_bytes())
    raw_bad[-1] ^= 0xFF
    img_bad.write_bytes(raw_bad)
    os.chmod(img_bad, 0o444)

    shutil.copyfile(img_allow, img_rw)
    os.chmod(img_rw, 0o600)

    shutil.copyfile(img_allow, img_outside)
    os.chmod(img_outside, 0o444)

    # 2. Boot real VPP v26.10 with 2 owners, 4 NFQUEUE GSO lanes, ZERO legacy rules
    with tempfile.TemporaryDirectory(prefix="skimg2-rt-") as rt_str:
        runtime = Path(rt_str)
        ns_args = argparse.Namespace(
            case="gso1-2",
            stage=Path(args.stage),
            artifact=Path(args.artifact),
            out_dir=out_dir / "vpp",
            gso=1,
            mode=1,
        )
        ns_args.out_dir.mkdir(parents=True, exist_ok=True)
        product = StandaloneSkimg2Product(ns_args, runtime, uid, trusted_dir)

        with gate_endpoints() as (listeners, http_srv, tls_srv, dns_udp, dns_tcp), product.running():
            # Verify VPP process mapped exact product_core_plugin.so by parsed (dev, inode, pathname)!
            expected_dev = f"{os.major(plugin_st_before.st_dev):02x}:{os.minor(plugin_st_before.st_dev):02x}"
            expected_ino = str(plugin_st_before.st_ino)
            expected_path = str(plugin_path)
            plugin_maps_lines: list[str] = []
            for ln in Path(f"/proc/{product.pid}/maps").read_text().splitlines():
                parts = ln.split(None, 5)
                if (
                    len(parts) == 6
                    and parts[3] == expected_dev
                    and parts[4] == expected_ino
                    and parts[5] == expected_path
                ):
                    plugin_maps_lines.append(ln)
            require(
                bool(plugin_maps_lines),
                f"VPP pid={product.pid} did not map expected plugin {expected_path} "
                f"(dev={expected_dev} ino={expected_ino})",
            )
            smaps_before = read_smaps_rollup_kib(product.pid)
            require("Pss_Anon" in smaps_before and "Pss_File" in smaps_before, f"incomplete smaps: {smaps_before}")
            # Confirm boot-time legacy bank is TRULY UNPUBLISHED:
            # generation=8001, revision=0, snapshot_hash=0, publications=0, readers0=0, readers1=0!
            _, flows0 = vppctl(product, "show", "product", "flows")
            snap_lines = [ln for ln in flows0.splitlines() if ln.strip().startswith("policy.snapshot ")]
            require(len(snap_lines) == 1, f"missing policy.snapshot line in show product flows: {flows0}")
            snap0 = parse_kv(snap_lines[0])
            require(
                snap0.get("generation") == "8001"
                and snap0.get("revision") == "0"
                and snap0.get("snapshot_hash") == "0"
                and snap0.get("publications") == "0"
                and snap0.get("readers0") == "0"
                and snap0.get("readers1") == "0",
                f"expected truly unpublished zero-hash legacy bank at boot: {snap_lines[0]}",
            )

            # Check 1: Exact-reason negative rejections (product_skimg_error_t: PAYLOAD_CRC=4, NOT_READ_ONLY=19)
            rc_bad, out_bad = vppctl(product, "product", "skimg2", "publish", str(img_bad))
            require("err=4" in out_bad, f"tampered CRC must fail with err=4 (PAYLOAD_CRC): rc={rc_bad} out={out_bad}")
            rc_rw, out_rw = vppctl(product, "product", "skimg2", "publish", str(img_rw))
            require("err=19" in out_rw, f"0600 writable file must fail with err=19 (NOT_READ_ONLY): rc={rc_rw} out={out_rw}")
            rc_out, out_out = vppctl(product, "product", "skimg2", "publish", str(img_outside))
            require("err=19" in out_out, f"outside trusted dir must fail with err=19 (NOT_READ_ONLY): rc={rc_out} out={out_out}")
            rc_grp, out_grp = vppctl(product, "product", "skimg2", "publish", str(img_group))
            require("unsupported subject" in out_grp, f"GROUP subject must be rejected: rc={rc_grp} out={out_grp}")
            _, show0 = vppctl(product, "show", "product", "skimg2")
            kv0 = parse_kv(show0)
            require(kv0.get("active") == "0", f"expected active=0 after bad publishes: {show0}")

            # Check 2: Cold publish of standalone 5k/300k/100k rev=1 ALLOW
            t_pub1 = time.monotonic()
            rc_p1, out_p1 = vppctl(product, "product", "skimg2", "publish", str(img_allow))
            pub1_ms = (time.monotonic() - t_pub1) * 1000.0
            require(rc_p1 == 0 and "status=ok" in out_p1, f"publish rev=1 failed: {out_p1}")
            kv_p1 = parse_kv(out_p1)
            require(
                kv_p1.get("rules") == str(args.rules)
                and kv_p1.get("domains") == str(args.domains)
                and kv_p1.get("ip4") == str(args.ip4)
                and kv_p1.get("ip6") == str(args.ip6),
                f"unexpected rev=1 counts: {out_p1}",
            )
            smaps_rev1 = read_smaps_rollup_kib(product.pid)

            # Check 3: Real HTTP Host + TLS SNI domain enforcement against 300,000-domain table!
            target_l, target_r = PAIRS[0]
            peer_l, peer_r = PAIRS[1]
            _, show_pre_dom = vppctl(product, "show", "product", "skimg2")
            kv_rev1 = parse_kv(show_pre_dom)
            rev1_hash = kv_rev1["snapshot_hash"]
            require(rev1_hash != "0", f"rev=1 SKIMG002 snapshot_hash must be non-zero: {show_pre_dom}")
            drops_pre_dom = int(kv_rev1["drops"])

            http_allow = run_domain_probe(
                http_srv, peer_l, peer_r, HTTP_PORT,
                b"GET / HTTP/1.1\r\nHost: allowed.example.test\r\nConnection: close\r\n\r\n",
                expect_allow=True,
            )
            http_block = run_domain_probe(
                http_srv, peer_l, peer_r, HTTP_PORT,
                b"GET / HTTP/1.1\r\nHost: sub.blocked.example.test\r\nConnection: close\r\n\r\n",
                expect_allow=False,
            )
            _, show_mid_dom = vppctl(product, "show", "product", "skimg2")
            drops_after_http = int(parse_kv(show_mid_dom)["drops"])
            require(drops_after_http > drops_pre_dom,
                    f"HTTP domain DROP did not increment skimg2 drops: {drops_pre_dom} -> {drops_after_http}")

            tls_allow = run_domain_probe(
                tls_srv, peer_l, peer_r, TLS_PORT,
                build_tls_client_hello("allowed.example.test"),
                expect_allow=True,
            )
            tls_block = run_domain_probe(
                tls_srv, peer_l, peer_r, TLS_PORT,
                build_tls_client_hello("sub.blocked.example.test"),
                expect_allow=False,
            )
            _, show_post_dom = vppctl(product, "show", "product", "skimg2")
            drops_after_tls = int(parse_kv(show_post_dom)["drops"])
            require(drops_after_tls > drops_after_http,
                    f"TLS SNI domain DROP did not increment skimg2 drops: {drops_after_http} -> {drops_after_tls}")

            # Check 3b: On non-Android Linux Root NFQUEUE, arbitrary UIDs must NOT be falsely
            # promoted to PRODUCT_PLATFORM_DNS_APP_RELIABLE on EITHER UDP or TCP DNS:53.
            # Full reliable-caller DNS query/response/TCP-retransmit SKIMG002 coverage is verified
            # in product_dns_tcp_test and product_policy_batch_test.
            udp_dns_allow = run_udp_dns_probe(dns_udp, peer_l, peer_r, "allowed.example.test", expect_allow=True)
            udp_dns_unknown_caller = run_udp_dns_probe(dns_udp, peer_l, peer_r, "sub.blocked.example.test", expect_allow=True)
            tcp_dns_allow = run_tcp_dns_probe(dns_tcp, peer_l, peer_r, "allowed.example.test", expect_allow=True)
            tcp_dns_unknown_caller = run_tcp_dns_probe(dns_tcp, peer_l, peer_r, "sub.blocked.example.test", expect_allow=True)

            # Verify exact 5-tuple (key_a, key_b, proto=6, sport, dport) + incarnation + rev=1 snapshot_hash!
            _, flows_dom = vppctl(product, "show", "product", "flows")
            (out_dir / "flows_dom.txt").write_text(
                f"# run_id={run_id} git_head={git_head_full} plugin_sha256={plugin_sha256} rev1_snapshot_hash={rev1_hash}\n"
                + flows_dom + "\n"
            )
            peer_l_hex = "00" * 12 + socket.inet_aton(peer_l).hex()
            peer_r_hex = "00" * 12 + socket.inet_aton(peer_r).hex()
            all_lines = flows_dom.splitlines()
            flow_kvs = [parse_kv(ln) for ln in all_lines if ln.strip().startswith("flow.entry ")]
            http_kvs = [parse_kv(ln) for ln in all_lines if ln.strip().startswith("flow.http ")]
            sni_kvs = [parse_kv(ln) for ln in all_lines if ln.strip().startswith("flow.sni ")]
            http_drop_flows = [
                kv for kv in flow_kvs
                if kv.get("protocol") == "6"
                and kv.get("key_a") == peer_l_hex
                and kv.get("key_b") == peer_r_hex
                and kv.get("port_a") == str(http_block["local_port"])
                and kv.get("port_b") == str(HTTP_PORT)
                and kv.get("decision") == "2"
                and kv.get("rule") == "900002"
                and kv.get("snapshot_hash") == rev1_hash
            ]
            tls_drop_flows = [
                kv for kv in flow_kvs
                if kv.get("protocol") == "6"
                and kv.get("key_a") == peer_l_hex
                and kv.get("key_b") == peer_r_hex
                and kv.get("port_a") == str(tls_block["local_port"])
                and kv.get("port_b") == str(TLS_PORT)
                and kv.get("decision") == "2"
                and kv.get("rule") == "900002"
                and kv.get("snapshot_hash") == rev1_hash
            ]
            require(len(http_drop_flows) == 1,
                    f"expected exact 1 HTTP drop flow (sport={http_block['local_port']} dport={HTTP_PORT} hash={rev1_hash}): {flows_dom}")
            require(len(tls_drop_flows) == 1,
                    f"expected exact 1 TLS drop flow (sport={tls_block['local_port']} dport={TLS_PORT} hash={rev1_hash}): {flows_dom}")
            hkv = http_drop_flows[0]
            tkv = tls_drop_flows[0]
            require(
                any(
                    kv.get("worker") == hkv["worker"]
                    and kv.get("slot") == hkv["slot"]
                    and kv.get("incarnation") == hkv["incarnation"]
                    and kv.get("denied_valid") == "1"
                    and kv.get("denied") == "sub.blocked.example.test"
                    for kv in http_kvs
                ),
                f"missing exact paired flow.http record for {hkv}",
            )
            require(
                any(
                    kv.get("worker") == tkv["worker"]
                    and kv.get("slot") == tkv["slot"]
                    and kv.get("incarnation") == tkv["incarnation"]
                    and kv.get("name") == "sub.blocked.example.test"
                    for kv in sni_kvs
                ),
                f"missing exact paired flow.sni record for {tkv}",
            )

            # Check 4: Real UDP probe through standalone SKIMG002
            udp_res = run_udp_probe(listeners[0][1], target_l, target_r, PORT, count=32)

            # Check 5: Target & peer TCP streams + SHA-256 verification (proves standalone FlowEntry OK!)
            c_target = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            c_peer = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            c_target.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 131072)
            c_peer.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 131072)
            c_target.bind((target_l, 0))
            c_peer.bind((peer_l, 0))
            c_target.settimeout(2.0)
            c_peer.settimeout(2.0)
            c_target.connect((target_r, PORT))
            c_peer.connect((peer_r, PORT))
            require(bool(select.select([listeners[0][0]], [], [], 4.0)[0]), "target accept timeout")
            require(bool(select.select([listeners[1][0]], [], [], 4.0)[0]), "peer accept timeout")
            s_target, _ = listeners[0][0].accept()
            s_peer, _ = listeners[1][0].accept()
            s_target.settimeout(4.0)
            s_peer.settimeout(4.0)

            payload_chunk = os.urandom(65536)
            expected_hash = hashlib.sha256()
            recv_hash = hashlib.sha256()
            t_xfer = time.monotonic()
            for _ in range(64):
                c_target.sendall(payload_chunk)
                expected_hash.update(payload_chunk)
                got = 0
                while got < len(payload_chunk):
                    data = s_target.recv(len(payload_chunk) - got)
                    require(bool(data), "unexpected EOF on target stream before revocation")
                    recv_hash.update(data)
                    got += len(data)
            target_mbps = (64 * len(payload_chunk) * 8.0) / (max(time.monotonic() - t_xfer, 1e-6) * 1e6)
            require(recv_hash.digest() == expected_hash.digest(), "SHA-256 mismatch on rev=1 ALLOW stream")

            # Check 6: Sustained 16-flow bulk + CONCURRENT mid-stream lock-free hot-swap rev=1 -> rev=2!
            # Use pairs 1..7 (14 flows) for concurrent bulk while rev=2 drops pair 0 (10.252.0.137),
            # so active VPP workers are pinning frames at peak speed DURING product skimg2 publish!
            load_bin = out_dir / "linux_nfq_load"
            if not load_bin.exists():
                command("cc", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
                        str(Path(__file__).resolve().parent / "linux_nfq_load.c"),
                        "-o", str(load_bin))

            # 6a) Full 16-flow bulk under rev=1 ALLOW
            with load_sockets(listeners, "bulk") as socks:
                fds = [s.fileno() for s in socks]
                cpu_before = product.cpu()
                p_load = subprocess.run(
                    [str(load_bin), "bulk", *map(str, fds)],
                    pass_fds=fds, text=True, capture_output=True, timeout=16,
                )
                cpu_after = product.cpu()
                require(p_load.returncode == 0, f"bulk load failed: {p_load.stderr}")
                bulk_json = json.loads(p_load.stdout)
                bulk_bytes = bulk_json["tx"] + bulk_json["rx"]
                bulk_mbps = bulk_bytes * 8.0 / bulk_json["seconds"] / 1e6
                bulk_cpu_s = (cpu_after[0] - cpu_before[0]) + (cpu_after[1] - cpu_before[1])
                bulk_cpu_s_gib = bulk_cpu_s * (1024**3) / max(bulk_bytes, 1)

            # 6b) Concurrent mid-stream hot-swap rev=1 -> rev=2 while 16 unaffected flows transfer!
            swap_result: dict = {}
            def do_midstream_swap():
                time.sleep(0.5)
                _, s_pre = vppctl(product, "show", "product", "skimg2")
                kv_pre = parse_kv(s_pre)
                swap_result["evals_before"] = int(kv_pre["evals"])
                swap_result["plan_hits_before"] = int(kv_pre.get("plan_hits", 0))
                swap_result["t_start"] = time.monotonic()
                rc_s, out_s = vppctl(product, "product", "skimg2", "publish", str(img_deny))
                swap_result["t_end"] = time.monotonic()
                _, s_post = vppctl(product, "show", "product", "skimg2")
                kv_post = parse_kv(s_post)
                swap_result["evals_after"] = int(kv_post["evals"])
                swap_result["plan_hits_after"] = int(kv_post.get("plan_hits", 0))
                swap_result["ms"] = (swap_result["t_end"] - swap_result["t_start"]) * 1000.0
                swap_result["rc"] = rc_s
                swap_result["out"] = out_s

            with ExitStack() as swap_stack:
                swap_pairs = [(PAIRS[1], listeners[1][0])] + [
                    (PAIRS[i], listeners[i][0]) for i in range(1, len(PAIRS))
                ]
                swap_socks = []
                for (loc, rem), lst in swap_pairs:
                    c = swap_stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
                    c.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16384)
                    c.bind((loc, 0))
                    c.settimeout(4.0)
                    c.connect((rem, PORT))
                    require(bool(select.select([lst], [], [], 4.0)[0]), "swap accept timeout")
                    s = swap_stack.enter_context(lst.accept()[0])
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
                    swap_socks.extend((c, s))
                swap_fds = [s.fileno() for s in swap_socks]
                # Sample evals & plan_hits AFTER all 16 sockets are established and right BEFORE bulk load
                _, show_pre_swap_load = vppctl(product, "show", "product", "skimg2")
                kv_pre_swap_load = parse_kv(show_pre_swap_load)
                evals_pre_swap_load = int(kv_pre_swap_load["evals"])
                plan_hits_pre_swap_load = int(kv_pre_swap_load.get("plan_hits", 0))
                th = threading.Thread(target=do_midstream_swap)
                t_load_start = time.monotonic()
                th.start()
                p_swap_load = subprocess.run(
                    [str(load_bin), "bulk", *map(str, swap_fds)],
                    pass_fds=swap_fds, text=True, capture_output=True, timeout=16,
                )
                t_load_end = time.monotonic()
                # Sample evals & plan_hits BEFORE closing sockets so teardown FINs are excluded!
                _, show_after_swap_load = vppctl(product, "show", "product", "skimg2")
                kv_after_swap_load = parse_kv(show_after_swap_load)
                evals_after_swap_load = int(kv_after_swap_load["evals"])
                plan_hits_after_swap_load = int(kv_after_swap_load.get("plan_hits", 0))
                th.join(timeout=10)
                require(p_swap_load.returncode == 0, f"concurrent swap load failed: {p_swap_load.stderr}")
                swap_bulk_json = json.loads(p_swap_load.stdout)
                swap_bulk_mbps = (swap_bulk_json["tx"] + swap_bulk_json["rx"]) * 8.0 / swap_bulk_json["seconds"] / 1e6

            require(swap_result.get("rc") == 0 and "status=ok" in swap_result.get("out", ""),
                    f"concurrent mid-stream hot-swap failed: {swap_result}")
            evals_before_delta = swap_result["evals_before"] - evals_pre_swap_load
            evals_after_delta = evals_after_swap_load - swap_result["evals_after"]
            evals_since_swap_start = evals_after_swap_load - swap_result["evals_before"]
            plan_hits_before_delta = swap_result["plan_hits_before"] - plan_hits_pre_swap_load
            plan_hits_after_delta = plan_hits_after_swap_load - swap_result["plan_hits_after"]
            decisions_before_delta = evals_before_delta + plan_hits_before_delta
            decisions_after_delta = evals_after_delta + plan_hits_after_delta
            (out_dir / "swap_window.json").write_text(json.dumps({
                "run_id": run_id,
                "git_head": git_head_full,
                "plugin_sha256": plugin_sha256,
                "t_load_start": t_load_start, "t_swap_start": swap_result["t_start"],
                "t_swap_end": swap_result["t_end"], "t_load_end": t_load_end,
                "evals_pre_load": evals_pre_swap_load, "evals_before_swap": swap_result["evals_before"],
                "evals_after_swap": swap_result["evals_after"], "evals_after_load": evals_after_swap_load,
                "evals_before_delta": evals_before_delta, "evals_after_delta": evals_after_delta,
                "evals_since_swap_start": evals_since_swap_start,
                "plan_hits_before_delta": plan_hits_before_delta, "plan_hits_after_delta": plan_hits_after_delta,
                "decisions_before_delta": decisions_before_delta, "decisions_after_delta": decisions_after_delta,
                "bulk_tx": swap_bulk_json["tx"], "bulk_rx": swap_bulk_json["rx"],
                "bulk_seconds": swap_bulk_json["seconds"],
            }, indent=2) + "\n")
            require(
                t_load_start < swap_result["t_start"] < swap_result["t_end"] < t_load_end
                and decisions_before_delta >= 1000
                and decisions_after_delta >= 1000
                and evals_since_swap_start > 0,
                f"hot-swap did not have >=1000 bulk decisions both before & after swap (with fresh post-swap evals): "
                f"load=[{t_load_start:.3f},{t_load_end:.3f}] swap=[{swap_result['t_start']:.3f},{swap_result['t_end']:.3f}] "
                f"decisions_before={decisions_before_delta} decisions_after={decisions_after_delta} "
                f"evals_before={evals_before_delta} evals_after={evals_after_delta} evals_since_swap_start={evals_since_swap_start}",
            )
            pub2_ms = swap_result["ms"]
            time.sleep(0.05)
            _, show2 = vppctl(product, "show", "product", "skimg2")
            kv2 = parse_kv(show2)
            require(
                kv2.get("generation") == "8001"
                and kv2.get("revision") == "2"
                and kv2.get("retired") == "0",
                f"hot-swap state invalid: {show2}",
            )
            smaps_rev2 = read_smaps_rollup_kib(product.pid)

            # Check 7: Zero-leak revocation on ALREADY-OPEN target stream + exact drop delta!
            drops_before_rev = int(kv2["drops"])
            s_target.setblocking(False)
            c_target.sendall(b"R" * 8192)
            deadline = time.monotonic() + 0.6
            leaked = 0
            while time.monotonic() < deadline:
                rlist, _, _ = select.select([s_target], [], [], 0.1)
                if rlist:
                    d = s_target.recv(4096)
                    leaked += len(d)
            require(leaked == 0, f"REVOCATION LEAK: {leaked} bytes reached server after rev=2 DROP")
            _, show_after_rev = vppctl(product, "show", "product", "skimg2")
            drops_after_rev = int(parse_kv(show_after_rev)["drops"])
            require(drops_after_rev > drops_before_rev,
                    f"revocation did not increment skimg2 drops: {drops_before_rev} -> {drops_after_rev}")

            # Brand-new connection to 10.252.0.137:40001 must time out & increment skimg2 drops
            drops_before_new = drops_after_rev
            c_new = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            c_new.bind((target_l, 0))
            c_new.settimeout(0.4)
            new_timed_out = False
            try:
                c_new.connect((target_r, PORT))
            except socket.timeout:
                new_timed_out = True
            finally:
                c_new.close()
            require(new_timed_out, "new connection to revoked target did not time out on DROP")
            _, show_after_new = vppctl(product, "show", "product", "skimg2")
            drops_after_new = int(parse_kv(show_after_new)["drops"])
            require(drops_after_new > drops_before_new,
                    f"new blocked SYN did not increment skimg2 drops: {drops_before_new} -> {drops_after_new}")

            # Unaffected peer stream MUST remain alive
            c_peer.sendall(b"PEER_ALIVE_OK")
            require(s_peer.recv(64) == b"PEER_ALIVE_OK", "unaffected peer stream broken by revocation")

            s_target.close()
            s_peer.close()
            c_target.close()
            c_peer.close()

            # Check 7b: Live SCOPE enforcement (rev=4: 5k/300k/100k with max_conns=2 & rate_bps=10MB/s=80Mbps on target)
            rc_sc, out_sc = vppctl(product, "product", "skimg2", "publish", str(img_scoped))
            require(rc_sc == 0 and "status=ok" in out_sc and "scopes=1" in out_sc,
                    f"scoped rev=4 publish failed: rc={rc_sc} out={out_sc}")
            time.sleep(0.05)
            _, show_sc0 = vppctl(product, "show", "product", "skimg2")
            kv_sc0 = parse_kv(show_sc0)
            require(kv_sc0.get("revision") == "4" and kv_sc0.get("scopes") == "1",
                    f"scoped show invalid: {show_sc0}")
            conn_lim_before = int(kv_sc0["conn_limited"])
            rate_lim_before = int(kv_sc0["rate_limited"])

            # 7b-1) max_connections = 2: 2 concurrent flows succeed, 3rd blocked, close 1 -> 4th succeeds!
            def open_scoped_pair(tag: bytes):
                c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                c.bind((target_l, 0))
                c.settimeout(2.0)
                c.connect((target_r, PORT))
                require(bool(select.select([listeners[0][0]], [], [], 2.0)[0]), f"scoped accept timeout {tag!r}")
                s, _ = listeners[0][0].accept()
                s.settimeout(2.0)
                c.sendall(tag)
                require(s.recv(len(tag)) == tag, f"scoped echo mismatch {tag!r}")
                return c, s

            sc1, ss1 = open_scoped_pair(b"SC1")
            sc2, ss2 = open_scoped_pair(b"SC2")
            sc3 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sc3.bind((target_l, 0))
            sc3.settimeout(0.4)
            sc3_blocked = False
            try:
                sc3.connect((target_r, PORT))
            except socket.timeout:
                sc3_blocked = True
            finally:
                sc3.close()
            require(sc3_blocked, "3rd concurrent connection was NOT blocked by max_conns=2 scope")
            _, show_sc1 = vppctl(product, "show", "product", "skimg2")
            conn_lim_after = int(parse_kv(show_sc1)["conn_limited"])
            require(conn_lim_after > conn_lim_before,
                    f"max_conns=2 rejection did not increment conn_limited: {conn_lim_before} -> {conn_lim_after}")

            # 7b-1b) Scoped hot-swap rev=4 -> rev=5 while sc1 & sc2 remain IDLE and OPEN:
            #        live flow reconciliation MUST carry both idle flows into rev=5's ledger so
            #        a 3rd connection is STILL rejected (hard cap preserved across hot-swap)!
            rc_sc5, out_sc5 = vppctl(product, "product", "skimg2", "publish", str(img_scoped_swap))
            require(rc_sc5 == 0 and "status=ok" in out_sc5 and "scopes=1" in out_sc5,
                    f"scoped rev=5 hot-swap publish failed: rc={rc_sc5} out={out_sc5}")
            time.sleep(0.05)
            _, show_sc5_pre = vppctl(product, "show", "product", "skimg2")
            kv_sc5_pre = parse_kv(show_sc5_pre)
            require(kv_sc5_pre.get("revision") == "5" and kv_sc5_pre.get("scopes") == "1",
                    f"scoped rev=5 show invalid: {show_sc5_pre}")
            conn_lim_swap_before = int(kv_sc5_pre["conn_limited"])
            sc3_swap = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sc3_swap.bind((target_l, 0))
            sc3_swap.settimeout(0.4)
            sc3_swap_blocked = False
            try:
                sc3_swap.connect((target_r, PORT))
            except socket.timeout:
                sc3_swap_blocked = True
            finally:
                sc3_swap.close()
            require(sc3_swap_blocked, "3rd connection bypassed max_conns=2 after scoped rev=4->rev=5 hot-swap!")
            _, show_sc5_post = vppctl(product, "show", "product", "skimg2")
            conn_lim_swap_after = int(parse_kv(show_sc5_post)["conn_limited"])
            require(conn_lim_swap_after > conn_lim_swap_before,
                    f"post-hotswap max_conns=2 rejection did not increment conn_limited: {conn_lim_swap_before} -> {conn_lim_swap_after}")

            # Close sc1 cleanly (RST via SO_LINGER={1,0}) -> 4th connection MUST succeed on rev=5!
            sc1.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            sc1.close()
            ss1.close()
            time.sleep(0.15)
            sc4, ss4 = open_scoped_pair(b"SC4")

            # 7b-1c) Cap shrink hot-swap rev=5 (max_conns=2) -> rev=6 (max_conns=1) while sc2 & sc4
            #        are BOTH open & active: exactly 1 survivor keeps bidirectional traffic, and the
            #        1 evicted excess flow MUST fail even unscoped reverse (server->client) traffic!
            rc_sc6, out_sc6 = vppctl(product, "product", "skimg2", "publish", str(img_scoped_shrink))
            require(rc_sc6 == 0 and "status=ok" in out_sc6 and "scopes=1" in out_sc6,
                    f"scoped rev=6 shrink publish failed: rc={rc_sc6} out={out_sc6}")
            time.sleep(0.05)
            _, show_sc6_pre = vppctl(product, "show", "product", "skimg2")
            kv_sc6_pre = parse_kv(show_sc6_pre)
            require(kv_sc6_pre.get("revision") == "6" and kv_sc6_pre.get("scopes") == "1",
                    f"scoped rev=6 show invalid: {show_sc6_pre}")
            conn_lim_shrink_before = int(kv_sc6_pre["conn_limited"])

            # Sol P2-4: Exact full-marker & zero-byte-delivery bidirectional probes with strictly
            # isolated per-flow, per-direction conn_limited attribution!
            def recv_exact(sock: socket.socket, n: int, timeout_s: float = 0.45) -> bytes:
                deadline = time.monotonic() + timeout_s
                chunks = bytearray()
                while len(chunks) < n:
                    rem_t = deadline - time.monotonic()
                    if rem_t <= 0:
                        break
                    sock.settimeout(rem_t)
                    try:
                        part = sock.recv(n - len(chunks))
                    except socket.timeout:
                        break
                    if not part:
                        break
                    chunks.extend(part)
                return bytes(chunks)

            def probe_dir(tx_sock: socket.socket, rx_sock: socket.socket, tag: bytes) -> tuple[bool, int]:
                tx_sock.sendall(tag)
                got = recv_exact(rx_sock, len(tag), 0.45)
                return (got == tag), len(got)

            # 1) Probe sc2 first in isolation (both reverse & forward) BEFORE sending any traffic on sc4:
            #    Identify which socket survived vs evicted, and verify survivor adds ZERO conn_limited!
            _, show_sc6_c0 = vppctl(product, "show", "product", "skimg2")
            c0 = int(parse_kv(show_sc6_c0)["conn_limited"])
            sc2_rev_ok, sc2_rev_bytes = probe_dir(ss2, sc2, b"REV2_OK!")
            _, show_sc6_c1 = vppctl(product, "show", "product", "skimg2")
            c1 = int(parse_kv(show_sc6_c1)["conn_limited"])
            sc2_rev_conn_delta = c1 - c0

            sc2_fwd_ok, sc2_fwd_bytes = probe_dir(sc2, ss2, b"FWD2_OK!")
            _, show_sc6_c2 = vppctl(product, "show", "product", "skimg2")
            c2 = int(parse_kv(show_sc6_c2)["conn_limited"])
            sc2_fwd_conn_delta = c2 - c1

            # 2) Now probe sc4 in isolation (reverse, then forward), reading conn_limited around EACH!
            sc4_rev_ok, sc4_rev_bytes = probe_dir(ss4, sc4, b"REV4_OK!")
            _, show_sc6_c3 = vppctl(product, "show", "product", "skimg2")
            c3 = int(parse_kv(show_sc6_c3)["conn_limited"])
            sc4_rev_conn_delta = c3 - c2

            sc4_fwd_ok, sc4_fwd_bytes = probe_dir(sc4, ss4, b"FWD4_OK!")
            _, show_sc6_c4 = vppctl(product, "show", "product", "skimg2")
            c4 = int(parse_kv(show_sc6_c4)["conn_limited"])
            sc4_fwd_conn_delta = c4 - c3

            require((1 if sc2_rev_ok else 0) + (1 if sc4_rev_ok else 0) == 1,
                    f"cap shrink 2->1 expected exactly 1 reverse-alive survivor, got sc2={sc2_rev_ok} sc4={sc4_rev_ok}")
            require(sc2_fwd_ok == sc2_rev_ok and sc4_fwd_ok == sc4_rev_ok,
                    f"bidirectional mismatch after shrink 2->1: rev=({sc2_rev_ok},{sc4_rev_ok}) fwd=({sc2_fwd_ok},{sc4_fwd_ok})")
            # Strictly require ZERO bytes delivered on the evicted flow (never treat a short read as blocked!)
            # and ZERO conn_limited increments on the surviving flow!
            if sc2_rev_ok:
                require(sc2_rev_conn_delta == 0 and sc2_fwd_conn_delta == 0,
                        f"surviving sc2 unexpectedly incremented conn_limited: rev={sc2_rev_conn_delta} fwd={sc2_fwd_conn_delta}")
                require(sc4_rev_bytes == 0 and sc4_fwd_bytes == 0,
                        f"evicted sc4 leaked partial bytes: rev={sc4_rev_bytes} fwd={sc4_fwd_bytes}")
                require(sc4_rev_conn_delta > 0 and sc4_fwd_conn_delta > 0,
                        f"evicted sc4 did not increment conn_limited in both directions: rev={sc4_rev_conn_delta} fwd={sc4_fwd_conn_delta}")
                rev_evict_conn_delta = sc4_rev_conn_delta
                fwd_evict_conn_delta = sc4_fwd_conn_delta
                # Reset evicted sc4 immediately so its TCP retransmissions cannot contaminate the new-SYN window!
                for sx in (sc4, ss4):
                    sx.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    sx.close()
            else:
                require(sc4_rev_conn_delta == 0 and sc4_fwd_conn_delta == 0,
                        f"surviving sc4 unexpectedly incremented conn_limited: rev={sc4_rev_conn_delta} fwd={sc4_fwd_conn_delta}")
                require(sc2_rev_bytes == 0 and sc2_fwd_bytes == 0,
                        f"evicted sc2 leaked partial bytes: rev={sc2_rev_bytes} fwd={sc2_fwd_bytes}")
                require(sc2_rev_conn_delta > 0 and sc2_fwd_conn_delta > 0,
                        f"evicted sc2 did not increment conn_limited in both directions: rev={sc2_rev_conn_delta} fwd={sc2_fwd_conn_delta}")
                rev_evict_conn_delta = sc2_rev_conn_delta
                fwd_evict_conn_delta = sc2_fwd_conn_delta
                for sx in (sc2, ss2):
                    sx.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    sx.close()
            time.sleep(0.05)
            _, show_sc6_pre_syn = vppctl(product, "show", "product", "skimg2")
            conn_before_syn = int(parse_kv(show_sc6_pre_syn)["conn_limited"])

            # Brand-new connection under rev=6 (max_conns=1, 1 survivor occupying sole slot) MUST be blocked!
            sc5 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sc5.bind((target_l, 0))
            sc5.settimeout(0.4)
            sc5_blocked = False
            try:
                sc5.connect((target_r, PORT))
            except socket.timeout:
                sc5_blocked = True
            finally:
                sc5.close()
            require(sc5_blocked, "new connection bypassed rev=6 shrunk max_conns=1 cap!")
            _, show_sc6_post = vppctl(product, "show", "product", "skimg2")
            conn_lim_shrink_after = int(parse_kv(show_sc6_post)["conn_limited"])
            syn_blocked_conn_delta = conn_lim_shrink_after - conn_before_syn
            require(syn_blocked_conn_delta > 0,
                    f"new SYN under rev=6 did not independently increment conn_limited: {conn_before_syn} -> {conn_lim_shrink_after}")

            for sock_x in ((sc2, ss2) if sc2_rev_ok else (sc4, ss4)):
                sock_x.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                sock_x.close()
            time.sleep(0.15)

            # 7b-2a) End-to-end TCP stream smoke check (6 MiB SHA-256 integrity under 80 Mbps CAS policing)
            #        Runs BEFORE the UDP envelope probe so TCP's SO_LINGER RST releases rev=6's max_conns=1 slot
            #        immediately (whereas a live UDP flow legitimately holds the sole slot for its idle timeout).
            time.sleep(0.06)
            _, show_tcp_pre = vppctl(product, "show", "product", "skimg2")
            rate_lim_before = int(parse_kv(show_tcp_pre)["rate_limited"])
            sr_c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sr_c.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 131072)
            sr_c.bind((target_l, 0))
            sr_c.settimeout(4.0)
            sr_c.connect((target_r, PORT))
            require(bool(select.select([listeners[0][0]], [], [], 4.0)[0]), "rate accept timeout")
            sr_s, _ = listeners[0][0].accept()
            sr_s.settimeout(4.0)
            sr_chunk = os.urandom(65536)
            sr_exp_hash = hashlib.sha256()
            sr_got_hash = hashlib.sha256()
            sr_chunks = 96  # 6 MiB
            sr_err: list[Exception] = []
            def sr_receiver():
                try:
                    rem = sr_chunks * len(sr_chunk)
                    while rem > 0:
                        d = sr_s.recv(min(65536, rem))
                        if not d:
                            raise RuntimeError(f"scoped rate stream EOF with {rem} B left")
                        sr_got_hash.update(d)
                        rem -= len(d)
                except Exception as exc:
                    sr_err.append(exc)
            t_sr_th = threading.Thread(target=sr_receiver)
            t_sr_th.start()
            t_sr0 = time.monotonic()
            for _ in range(sr_chunks):
                sr_c.sendall(sr_chunk)
                sr_exp_hash.update(sr_chunk)
            t_sr_th.join(timeout=15.0)
            sr_elapsed = max(time.monotonic() - t_sr0, 1e-6)
            require(not t_sr_th.is_alive() and not sr_err, f"scoped rate stream failed: {sr_err}")
            require(sr_got_hash.digest() == sr_exp_hash.digest(), "SHA-256 mismatch on scoped rate stream")
            scoped_rate_mbps = (sr_chunks * len(sr_chunk) * 8.0) / (sr_elapsed * 1e6)
            sr_c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            sr_c.close()
            sr_s.close()
            time.sleep(0.15)

            _, show_tcp_post = vppctl(product, "show", "product", "skimg2")
            kv_tcp_post = parse_kv(show_tcp_post)
            rate_lim_after = int(kv_tcp_post["rate_limited"])
            require(rate_lim_after > rate_lim_before,
                    f"80 Mbps scope did not trigger TCP rate_limited: {rate_lim_before} -> {rate_lim_after}")
            require(scoped_rate_mbps <= 95.0,
                    f"80 Mbps TCP smoke exceeded physical ceiling: {scoped_rate_mbps:.2f} Mbps")

            # 7b-2b) Fixed-IP-length paced UDP byte-envelope probe (unscoped control vs scoped target):
            #        Measures exact accepted IP bytes against burst (262,144 B) + rate (10,000,000 B/s) * elapsed.
            def run_udp_envelope(rx: socket.socket, src_ip: str, dst_ip: str,
                                 pkt_count: int = 5000, payload_len: int = 1200,
                                 target_rate_bps: float = 25_000_000.0):
                ip_len = payload_len + 28  # IPv4(20) + UDP(8)
                rx.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
                rx.setblocking(False)
                tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                tx.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
                tx.bind((src_ip, 0))
                rx_pkts = 0
                first_rx_t = 0.0
                last_rx_t = 0.0
                def drain_rx():
                    nonlocal rx_pkts, first_rx_t, last_rx_t
                    while True:
                        try:
                            data, _ = rx.recvfrom(4096)
                        except BlockingIOError:
                            break
                        if len(data) == payload_len:
                            now_r = time.monotonic()
                            if first_rx_t == 0.0:
                                first_rx_t = now_r
                            last_rx_t = now_r
                            rx_pkts += 1
                payload = b"U" * payload_len
                t0 = time.monotonic()
                try:
                    # Interleave small-batch sends with non-blocking rx drains in one thread
                    # and cap catch-up burst rate after host scheduling stalls so unprivileged
                    # rmem_max (212 KiB) never overflows on UDP receive.
                    batch = 4
                    min_batch_dt = 0.5 * (batch * ip_len / target_rate_bps)
                    for idx in range(0, pkt_count, batch):
                        batch_t0 = time.monotonic()
                        n = min(batch, pkt_count - idx)
                        for _ in range(n):
                            tx.sendto(payload, (dst_ip, PORT))
                        drain_rx()
                        sent_bytes = (idx + n) * ip_len
                        want_t = max(t0 + (sent_bytes / target_rate_bps), batch_t0 + min_batch_dt)
                        while True:
                            now = time.monotonic()
                            if now >= want_t:
                                break
                            drain_rx()
                            rem = want_t - time.monotonic()
                            if rem > 0.0002:
                                time.sleep(min(rem, 0.0005))
                    t1 = time.monotonic()
                    elapsed = max(t1 - t0, 1e-6)
                    drain_deadline = time.monotonic() + 0.15
                    while time.monotonic() < drain_deadline:
                        drain_rx()
                        time.sleep(0.002)
                finally:
                    rx.settimeout(0.25)
                    tx.close()
                rx_span = max(last_rx_t - first_rx_t, 1e-6) if first_rx_t > 0.0 else 0.0
                return rx_pkts, rx_pkts * ip_len, elapsed, pkt_count * ip_len, t0, t1, first_rx_t, last_rx_t, rx_span

            # Wait 0.06s so rev=6's token bucket refills to full 262,144 B burst after TCP smoke.
            time.sleep(0.06)
            unscoped_rx_pkts, unscoped_ip_bytes, unscoped_elapsed, unscoped_offered, _, _, _, _, unscoped_rx_span = run_udp_envelope(listeners[1][1], peer_l, peer_r)
            require(unscoped_rx_pkts == 5000,
                    f"unscoped UDP control lost datagrams: {unscoped_rx_pkts}/5000 in {unscoped_elapsed:.6f}s")

            _, show_udp_pre = vppctl(product, "show", "product", "skimg2")
            udp_rl_before = int(parse_kv(show_udp_pre)["rate_limited"])
            scoped_rx_pkts, scoped_ip_bytes, scoped_elapsed, scoped_offered, udp_t0, udp_t1, udp_rx_first, udp_rx_last, scoped_rx_span = run_udp_envelope(listeners[0][1], target_l, target_r)
            _, show_udp_post = vppctl(product, "show", "product", "skimg2")
            kv_udp_post = parse_kv(show_udp_post)
            udp_rl_after = int(kv_udp_post["rate_limited"])
            udp_rl_delta = udp_rl_after - udp_rl_before
            # Causal physical bound on the VPP policer interval using shared kernel CLOCK_MONOTONIC:
            #   udp_t0 <= t_policer(first_accepted) <= t_policer(last_accepted) <= udp_rx_last
            # Therefore (udp_rx_last - udp_t0) is a STRICT mathematical upper bound on the policer window,
            # giving a hard 1.00x upper bound (+ 1 datagram IP-length quantization) with ZERO arbitrary 3% slack!
            policer_span_max = max(udp_rx_last - udp_t0, 0.0)
            policer_span_min = max(min(udp_t1, udp_rx_last) - udp_rx_first, 0.0)
            expected_max_ip_bytes = 262_144.0 + 10_000_000.0 * policer_span_max
            expected_min_ip_bytes = 262_144.0 + 10_000_000.0 * policer_span_min
            require(udp_rx_first >= udp_t0 and udp_rx_last >= udp_rx_first and policer_span_min <= policer_span_max,
                    f"non-causal UDP monotonic timestamps: t0={udp_t0} rx_first={udp_rx_first} rx_last={udp_rx_last} "
                    f"span_min={policer_span_min:.6f}s span_max={policer_span_max:.6f}s")
            require(abs(scoped_elapsed - scoped_rx_span) < 0.03,
                    f"UDP tx_elapsed ({scoped_elapsed:.6f}s) diverged from rx_span ({scoped_rx_span:.6f}s)")
            require(udp_rl_delta > 0,
                    f"paced scoped UDP probe did not trigger rate_limited: {udp_rl_before} -> {udp_rl_after}")
            require(scoped_rx_pkts + udp_rl_delta == 5000,
                    f"scoped UDP datagram conservation mismatch: rx={scoped_rx_pkts} + rate_limited={udp_rl_delta} != 5000")
            require(int(0.85 * expected_min_ip_bytes) <= scoped_ip_bytes <= int(expected_max_ip_bytes) + 1228,
                    f"scoped UDP accepted bytes outside causal [0.85*min, 1.00*max+1pkt] bound: "
                    f"got={scoped_ip_bytes} B min_ref={expected_min_ip_bytes:.1f} B hard_max={expected_max_ip_bytes:.1f} B "
                    f"span_min={policer_span_min:.6f}s span_max={policer_span_max:.6f}s")
            require(scoped_ip_bytes < int(unscoped_ip_bytes * 0.60),
                    f"scoped UDP not throttled relative to unscoped control: scoped={scoped_ip_bytes} vs unscoped={unscoped_ip_bytes}")

            # Bonus cross-protocol cap check: the active scoped UDP flow MUST hold rev=6's sole max_conns=1 slot!
            udp_slot_conn_before = int(kv_udp_post["conn_limited"])
            sc_udp_cap = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sc_udp_cap.bind((target_l, 0))
            sc_udp_cap.settimeout(0.4)
            udp_slot_blocked = False
            try:
                sc_udp_cap.connect((target_r, PORT))
            except socket.timeout:
                udp_slot_blocked = True
            finally:
                sc_udp_cap.close()
            require(udp_slot_blocked, "active scoped UDP flow failed to hold rev=6 max_conns=1 slot!")
            _, show_sc2 = vppctl(product, "show", "product", "skimg2")
            kv_sc2 = parse_kv(show_sc2)
            udp_slot_conn_after = int(kv_sc2["conn_limited"])
            require(udp_slot_conn_after > udp_slot_conn_before,
                    f"UDP-occupied max_conns=1 rejection did not increment conn_limited: {udp_slot_conn_before} -> {udp_slot_conn_after}")
            scope_errors_total = int(kv_sc2.get("scope_errors", "0"))
            require(scope_errors_total == 0, f"unexpected scope_errors during steady-state run: {scope_errors_total}")

            # Save raw rev=4 / rev=5 / rev=6 scoped swap, TCP smoke, and UDP envelope snapshots for auditability
            (out_dir / "scoped_swap_trace.json").write_text(json.dumps({
                "run_id": run_id,
                "git_head": git_head_full,
                "plugin_sha256": plugin_sha256,
                "rev4_show": show_sc0.strip(),
                "rev4_after_cap_show": show_sc1.strip(),
                "rev5_pre_show": show_sc5_pre.strip(),
                "rev5_post_show": show_sc5_post.strip(),
                "rev6_shrink_pre_show": show_sc6_pre.strip(),
                "rev6_shrink_post_show": show_sc6_post.strip(),
                "shrink_reverse_alive": {"sc2": sc2_rev_ok, "sc4": sc4_rev_ok},
                "shrink_forward_alive": {"sc2": sc2_fwd_ok, "sc4": sc4_fwd_ok},
                "shrink_bytes_received": {
                    "sc2_rev": sc2_rev_bytes, "sc2_fwd": sc2_fwd_bytes,
                    "sc4_rev": sc4_rev_bytes, "sc4_fwd": sc4_fwd_bytes,
                },
                "shrink_conn_deltas": {
                    "sc2_rev": sc2_rev_conn_delta, "sc2_fwd": sc2_fwd_conn_delta,
                    "sc4_rev": sc4_rev_conn_delta, "sc4_fwd": sc4_fwd_conn_delta,
                    "evicted_reverse": rev_evict_conn_delta,
                    "evicted_forward": fwd_evict_conn_delta,
                    "new_syn": syn_blocked_conn_delta,
                },
                "udp_rx_span_s": round(scoped_rx_span, 6),
                "udp_rx_first": udp_rx_first,
                "udp_rx_last": udp_rx_last,
                "udp_causal_policer_span_min_s": round(policer_span_min, 6),
                "udp_causal_policer_span_max_s": round(policer_span_max, 6),
                "tcp_pre_show": show_tcp_pre.strip(),
                "tcp_post_show": show_tcp_post.strip(),
                "udp_pre_show": show_udp_pre.strip(),
                "udp_post_show": show_udp_post.strip(),
                "udp_slot_post_show": show_sc2.strip(),
                "udp_t0": udp_t0,
                "udp_t1": udp_t1,
                "udp_elapsed_exact_s": scoped_elapsed,
                "udp_expected_max_ip_bytes": expected_max_ip_bytes,
                "udp_rx_pkts": scoped_rx_pkts,
                "udp_rate_limited_delta": udp_rl_delta,
                "udp_holds_max_conns_1_delta": udp_slot_conn_after - udp_slot_conn_before,
            }, indent=2) + "\n")

            # Unscoped peer stream still works cleanly during rev=4 scoped policy
            up_c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            up_c.bind((peer_l, 0))
            up_c.settimeout(2.0)
            up_c.connect((peer_r, PORT))
            require(bool(select.select([listeners[1][0]], [], [], 2.0)[0]), "unscoped peer accept timeout")
            up_s, _ = listeners[1][0].accept()
            up_s.settimeout(2.0)
            up_c.sendall(b"UNSCOPED_PEER_OK")
            require(up_s.recv(64) == b"UNSCOPED_PEER_OK", "unscoped peer broken under rev=4")
            up_c.close()
            up_s.close()

            # Check 8: Stale rev=1 rejected (rc=21 STALE), clear works, AND post-clear rollback of rev=4 rejected (rc=21)!
            rc_stale, out_stale = vppctl(product, "product", "skimg2", "publish", str(img_allow))
            require("rc=21" in out_stale, f"stale rev=1 must fail with rc=21 (STALE): rc={rc_stale} out={out_stale}")
            rc_clr, out_clr = vppctl(product, "product", "skimg2", "clear")
            require(rc_clr == 0 and "status=ok" in out_clr, f"clear failed: {out_clr}")
            time.sleep(0.05)
            _, show3 = vppctl(product, "show", "product", "skimg2")
            kv3 = parse_kv(show3)
            require(kv3.get("active") == "0" and kv3.get("retired") == "0", f"clear state invalid: {show3}")
            rc_rb, out_rb = vppctl(product, "product", "skimg2", "publish", str(img_scoped_shrink))
            require("rc=21" in out_rb,
                    f"post-clear rollback of rev=6 must fail with rc=21 (STALE): rc={rc_rb} out={out_rb}")
            # Prove ZERO leaked legacy bank readers by swapping BOTH legacy banks
            # (non-empty -> empty) after multiple SKIMG002 publishes (a leaked reader
            # deadlocks waiting for the retired bank to drain!).
            _, flows_pre_leg = vppctl(product, "show", "product", "flows")
            require("readers0=0 readers1=0" in flows_pre_leg,
                    f"leaked legacy bank reader before post-clear publish: {flows_pre_leg}")
            for leg_i in range(2):
                init_leg = product.rules("export")
                leg_doc = init_leg["configuration"]
                leg_doc["rules"] = (
                    [{"name": "PostClearProbe", "source": "skimg2-gate",
                      "definition": f"0 0 {uid} 4294967295 4294967295 20 6 6 3 1 "
                                    f"10.252.0.0/25 10.252.0.128/25 0 65535 {PORT} {PORT}"}]
                    if leg_i == 0 else []
                )
                leg_path = product.out / f"post-clear-legacy-{leg_i}.json"
                leg_path.write_text(json.dumps(leg_doc, indent=2))
                app_leg = product.rules("import", str(init_leg["saved_revision"]), leg_path)
                require(app_leg["saved_revision"] != init_leg["saved_revision"]
                        and app_leg["active_revision"] == app_leg["saved_revision"],
                        f"legacy publish {leg_i} failed after skimg2 clear: {app_leg}")
            smaps_after_clear = read_smaps_rollup_kib(product.pid)
            require("Pss_Anon" in smaps_rev2 and "Pss_File" in smaps_rev2
                    and "Pss_Anon" in smaps_after_clear and "Pss_File" in smaps_after_clear,
                    "missing required smaps_rollup keys")

            # Check 9: Strict NFQ health + hook vs capture accounting (zero silent defaults!)
            nfq_snap = product.snapshot()
            for req_key in (
                "recv_enobufs",
                "overruns",
                "graph_submit_fail_opens",
                "capacity_bypasses",
                "ingress_envelope_rejected",
                "identity_losses",
                "reserve_losses",
                "id_gaps",
                "settlement_errors",
                "malformed",
                "captured",
                "local",
                "remote",
                "output",
                "input",
            ):
                require(req_key in nfq_snap, f"missing required NFQ metric key: {req_key}")
            for fault_key in (
                "recv_enobufs",
                "overruns",
                "graph_submit_fail_opens",
                "capacity_bypasses",
                "ingress_envelope_rejected",
                "identity_losses",
                "reserve_losses",
                "id_gaps",
                "settlement_errors",
                "malformed",
                "remote",
            ):
                require(nfq_snap[fault_key] == 0, f"NFQ fault {fault_key}={nfq_snap[fault_key]}")
            hook_gap = nfq_snap["output"] + nfq_snap["input"] - nfq_snap["captured"]
            require(hook_gap == 0, f"NFQ hook_gap={hook_gap} (out={nfq_snap['output']} in={nfq_snap['input']} cap={nfq_snap['captured']})")
            enobufs = nfq_snap["recv_enobufs"]
            fail_open = nfq_snap["graph_submit_fail_opens"]

            # Check 10: Explicit PSS delta assertions (RO file-backed mmap must not bloat anon RAM!)
            anon_delta_kib = smaps_rev2["Pss_Anon"] - smaps_before["Pss_Anon"]
            file_delta_kib = smaps_rev2["Pss_File"] - smaps_before["Pss_File"]
            require(anon_delta_kib <= 4096, f"SKIMG002 anon PSS bloat too high: +{anon_delta_kib} KiB")
            require(file_delta_kib <= 20480, f"SKIMG002 file PSS exceeds 20 MiB cap: +{file_delta_kib} KiB")

    # Confirm plugin binary did not change on disk during measurement
    plugin_st_after = plugin_path.stat()
    require(
        (plugin_st_after.st_dev, plugin_st_after.st_ino) == (plugin_st_before.st_dev, plugin_st_before.st_ino)
        and hashlib.sha256(plugin_path.read_bytes()).hexdigest() == plugin_sha256,
        f"plugin binary mutated during run: {plugin_path}",
    )

    return {
        "verdict": "PASS",
        "run_id": run_id,
        "kernel_release": os.uname().release,
        "git_head": git_head_full,
        "plugin_path": str(plugin_path),
        "plugin_sha256": plugin_sha256,
        "plugin_maps": plugin_maps_lines,
        "standalone_unpublished_legacy_bank": True,
        "boot_legacy_publications": 0,
        "rules": args.rules,
        "domains": args.domains,
        "ip4": args.ip4,
        "ip6": args.ip6,
        "image_bytes": allow_bytes,
        "rev1_snapshot_hash": rev1_hash,
        "compiler_allow_s": round(compile_allow_s, 3),
        "compiler_deny_s": round(compile_deny_s, 3),
        "compiler_vm_hwm_kib": max(allow_hwm_kib, deny_hwm_kib),
        "publish_cold_ms": round(pub1_ms, 2),
        "publish_concurrent_hotswap_ms": round(pub2_ms, 2),
        "domain_probes": {
            "http_allow": http_allow,
            "http_block": http_block,
            "http_drop_delta": drops_after_http - drops_pre_dom,
            "http_drop_flow_count": len(http_drop_flows),
            "tls_sni_allow": tls_allow,
            "tls_sni_block": tls_block,
            "tls_sni_drop_delta": drops_after_tls - drops_after_http,
            "tls_drop_flow_count": len(tls_drop_flows),
            "udp_dns_allow": udp_dns_allow,
            "udp_dns_linux_unknown_caller_safe": udp_dns_unknown_caller,
            "tcp_dns_allow": tcp_dns_allow,
            "tcp_dns_linux_unknown_caller_safe": tcp_dns_unknown_caller,
        },
        "concurrent_swap_overlap_verified": True,
        "concurrent_swap_evals_before": evals_before_delta,
        "concurrent_swap_evals_after": evals_after_delta,
        "concurrent_swap_plan_hits_before": plan_hits_before_delta,
        "concurrent_swap_plan_hits_after": plan_hits_after_delta,
        "concurrent_swap_decisions_before": decisions_before_delta,
        "concurrent_swap_decisions_after": decisions_after_delta,
        "post_clear_legacy_publish_no_reader_leak": True,
        "nfq_hook_gap": hook_gap,
        "udp_probe": udp_res,
        "target_4mib_mbps": round(target_mbps, 2),
        "bulk_16flow_mbps": round(bulk_mbps, 2),
        "bulk_16flow_cpu_s_per_gib": round(bulk_cpu_s_gib, 3),
        "concurrent_swap_16flow_mbps": round(swap_bulk_mbps, 2),
        "revocation_leaked_bytes": leaked,
        "revocation_open_stream_drop_delta": drops_after_rev - drops_before_rev,
        "revocation_new_syn_drop_delta": drops_after_new - drops_before_new,
        "skimg2_evals": int(kv3["evals"]),
        "skimg2_plan_hits": int(kv3.get("plan_hits", 0)),
        "skimg2_matches": int(kv3["matches"]),
        "skimg2_drops": int(kv3["drops"]),
        "skimg2_shadows": int(kv3["shadows"]),
        "scope_enforcement": {
            "max_conns": 2,
            "conn_limited_delta": conn_lim_after - conn_lim_before,
            "hotswap_conn_limited_delta": conn_lim_swap_after - conn_lim_swap_before,
            "shrink_cap_2_to_1": {
                "sc2_reverse_alive": sc2_rev_ok,
                "sc4_reverse_alive": sc4_rev_ok,
                "shrink_conn_limited_delta": conn_lim_shrink_after - conn_lim_shrink_before,
            },
            "rate_bps": 10_000_000,
            "burst_bytes": 262_144,
            "udp_envelope": {
                "unscoped_rx_pkts": unscoped_rx_pkts,
                "unscoped_ip_bytes": unscoped_ip_bytes,
                "unscoped_offered_ip_bytes": unscoped_offered,
                "unscoped_elapsed_s": unscoped_elapsed,
                "scoped_rx_pkts": scoped_rx_pkts,
                "scoped_ip_bytes": scoped_ip_bytes,
                "scoped_offered_ip_bytes": scoped_offered,
                "scoped_elapsed_s": scoped_elapsed,
                "expected_max_ip_bytes": expected_max_ip_bytes,
                "udp_rate_limited_delta": udp_rl_delta,
                "datagram_conservation_exact": (scoped_rx_pkts + udp_rl_delta == 5000),
                "udp_holds_max_conns_1_delta": udp_slot_conn_after - udp_slot_conn_before,
            },
            "tcp_smoke_mbps": round(scoped_rate_mbps, 2),
            "tcp_rate_limited_delta": rate_lim_after - rate_lim_before,
            "scope_errors": scope_errors_total,
        },
        "enobufs": enobufs,
        "fail_open": fail_open,
        "nfq_captured": nfq_snap["captured"],
        "nfq_local": nfq_snap["local"],
        "nfq_remote": nfq_snap["remote"],
        "pss_delta_kib": {"anon": anon_delta_kib, "file": file_delta_kib},
        "smaps_kib": {
            "before": smaps_before,
            "rev1": smaps_rev1,
            "rev2": smaps_rev2,
            "after_clear": smaps_after_clear,
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--inside", action="store_true")
    ap.add_argument("--ready-fd", type=int, default=-1)
    ap.add_argument("--ack-fd", type=int, default=-1)
    ap.add_argument("--run-id", default="")
    ap.add_argument("--stage", default=str(ROOT / "build-output/vpp-host-stage"))
    ap.add_argument("--artifact", default=str(ROOT / "build-output/product-vpp-host"))
    ap.add_argument("--tool", default=str(ROOT / "build-output/.cache-v2/cargo/host/release/skimg2_tool"))
    ap.add_argument("--out-dir", default=str(ROOT.parent / "v3-perfmax/cut1a-heavy-gate"))
    ap.add_argument("--uid", type=int, default=os.getuid())
    ap.add_argument("--rules", type=int, default=5000)
    ap.add_argument("--domains", type=int, default=300000)
    ap.add_argument("--ip4", type=int, default=80000)
    ap.add_argument("--ip6", type=int, default=20000)
    args = ap.parse_args()

    if not args.inside:
        # Remove stale evidence files so a failed run never leaves old PASS artifacts behind!
        out_root = Path(args.out_dir)
        for stale in ("summary.json", "flows_dom.txt", "swap_window.json", "scoped_swap_trace.json"):
            (out_root / stale).unlink(missing_ok=True)
        run_id = uuid.uuid4().hex
        nonce = secrets.token_hex(16)
        c2p_r, c2p_w = os.pipe()
        p2c_r, p2c_w = os.pipe()
        os.set_inheritable(c2p_w, True)
        os.set_inheritable(p2c_r, True)
        env = dict(os.environ)
        env["SAKAMOTO_SKIMG2_GATE_ISOLATED"] = "1"
        env["SAKAMOTO_SKIMG2_GATE_NONCE"] = nonce
        cmd = [
            "unshare", "-Urn", "--",
            sys.executable, str(Path(__file__).resolve()),
            "--inside",
            "--ready-fd", str(c2p_w),
            "--ack-fd", str(p2c_r),
            "--run-id", run_id,
            "--stage", args.stage,
            "--artifact", args.artifact,
            "--tool", args.tool,
            "--out-dir", args.out_dir,
            "--uid", str(args.uid),
            "--rules", str(args.rules),
            "--domains", str(args.domains),
            "--ip4", str(args.ip4),
            "--ip6", str(args.ip6),
        ]
        p = subprocess.Popen(cmd, env=env, pass_fds=(c2p_w, p2c_r))
        os.close(c2p_w)
        os.close(p2c_r)
        challenge = b""
        while len(challenge) < 32:
            chunk = os.read(c2p_r, 32 - len(challenge))
            if not chunk:
                break
            challenge += chunk
        os.close(c2p_r)
        if len(challenge) == 32:
            ack_str = hashlib.sha256(
                f"{nonce}:{challenge.decode('ascii', errors='replace')}".encode("ascii")
            ).hexdigest()
            os.write(p2c_w, ack_str.encode("ascii"))
        os.close(p2c_w)
        return p.wait()

    summary = run_inside_ns(args)
    out_path = Path(args.out_dir) / "summary.json"
    out_path.write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))
    print("CUT1A_SKIMG2_HEAVY_GATE_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
