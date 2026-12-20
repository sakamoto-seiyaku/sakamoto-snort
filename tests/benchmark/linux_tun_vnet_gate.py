#!/usr/bin/env python3
"""Rootless Product Linux TUN gate (Python 3.12+, cc, iproute2, util-linux).

VPP_HOST_STAGE_DIR=... python3 -B tests/benchmark/linux_tun_vnet_gate.py --out-dir DIR
Use a matching Product host artifact. The plugin's MTU and buffer profile come
from its manifest. Each arm gets fresh namespaces, rules, queues and VPP.
"""
import argparse
import array
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback

from linux_nfq_netns_gate import GEN, PORT, ROOT, Product, command, require, rows

ARMS = {"direct": (0, False), "tun-raw-1q": (1, False), "tun-vnet-1q": (1, True),
        "tun-mq-2q": (2, False), "tun-mq-vnet-2q": (2, True),
        "tun-mq-4q": (4, False), "tun-mq-vnet-4q": (4, True)}
GENERATION = int(GEN)
TUNSETIFF, TUNSETVNETHDRSZ, TUNSETOFFLOAD = 0x400454ca, 0x400454d8, 0x400454d0
IFF_TUN, IFF_NO_PI, IFF_VNET_HDR, IFF_MULTI_QUEUE = 1, 0x1000, 0x4000, 0x100
CSUM_TSO46_USO46 = 1 | 2 | 4 | 0x20 | 0x40
MARK = 73
IFACE = "max10"
ADDRESSES = {4: ("10.252.0.1", "10.252.0.2", "10.253.0.1"),
             6: ("fd25:2::1", "fd25:2::2", "fd25:3::1")}


@contextmanager
def endpoints(family):
    """Retain peer sockets, not mounts, when switching back to the client."""
    local, remote, _ = ADDRESSES[family]
    af = socket.AF_INET if family == 4 else socket.AF_INET6
    prefix = "/24" if family == 4 else "/64"
    extra = [] if family == 4 else ["nodad"]

    def link(interface, address):
        command("ip", "link", "set", "lo", "up")
        command("ip", "addr", "add", address + prefix, "dev", interface, *extra)
        command("ip", "link", "set", interface, "mtu", "1500", "up")

    hold = 'import sys; print("ready", flush=True); sys.stdin.read()'
    with subprocess.Popen(["unshare", "-n", sys.executable, "-c", hold],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as peer, ExitStack() as stack:
        stack.callback(peer.stdin.close)
        require(peer.stdout.readline() == b"ready\n", "peer netns unavailable")
        command("ip", "link", "add", "veth0", "type", "veth", "peer", "name", "veth1")
        command("ip", "link", "set", "veth1", "netns", str(peer.pid))
        link("veth0", local)
        with open("/proc/self/ns/net", "rb") as home, open(f"/proc/{peer.pid}/ns/net", "rb") as away:
            os.setns(away.fileno(), os.CLONE_NEWNET)
            try:
                link("veth1", remote)
                tcp, udp = (stack.enter_context(socket.socket(af, kind))
                            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM))
                for sock in (tcp, udp):
                    sock.settimeout(4)
                    sock.bind((remote, PORT))
                tcp.listen(64)
            finally:
                os.setns(home.fileno(), os.CLONE_NEWNET)
        yield tcp, udp


def control(runtime, operation, owner=0, fds=(), retain=False):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        sock.settimeout(4)
        sock.connect(str(runtime / "tun-control.sock"))
        msg = struct.pack("!IIQI", 0x53323133, operation, GENERATION, owner)
        sock.sendmsg([msg], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds))] if fds else [])
        status, = struct.unpack("!I", sock.recv(4))
        if retain:
            require(status == 0, f"broker {operation}/{owner}: {status}")
            return sock.detach()
        return status
    finally:
        sock.close()


class Brokers:
    """One real pre-connect authorization and identity channel per owner."""
    def __init__(self, runtime, queues, mapped_uid):
        self.runtime, self.queues, self.uid = runtime, queues, mapped_uid
        self.clients = {}
        self.lock = threading.Lock()
        self.closed = threading.Event()
        self.bound = self.known = self.unknown = 0

    @contextmanager
    def client(self, sock):
        # Register before connect (the SYN itself can trigger a UID request).
        key = (sock.family, sock.type, *sock.getsockname()[:2])
        with self.lock:
            self.clients[key] = sock
        try:
            yield
        finally:
            with self.lock:
                del self.clients[key]

    def identify(self, msg):
        require(len(msg) >= 16 + 48 and len(msg) <= 16 + 16 * 48, "UID v2 batch length")
        magic, kind, count, gen = struct.unpack_from("!IHHQ", msg, 0)
        require((magic, kind, gen) == (0x53323930, 3, GENERATION), "UID v2 protocol")
        require(1 <= count <= 16 and len(msg) == 16 + count * 48, "UID v2 batch count")
        out = bytearray(struct.pack("!IHHQ", magic, 4, count, gen))
        for i in range(count):
            req, family, proto, sport, dport, pad, src, dst = struct.unpack_from(
                "!QBBHHH16s16s", msg, 16 + i * 48)
            require(pad == 0 and family in ADDRESSES and proto in (6, 17), "UID v2 tuple")
            af = socket.AF_INET if family == 4 else socket.AF_INET6
            skind = socket.SOCK_STREAM if proto == 6 else socket.SOCK_DGRAM
            width = 4 if family == 4 else 16
            key = (af, skind, socket.inet_ntop(af, src[-width:]), sport)
            uid = 0xffffffff
            with self.lock:
                sock = self.clients.get(key)
                if sock is not None:
                    # SYN queries can precede connect completion. Wait on this
                    # exact socket rather than guessing identity from the port.
                    select.select([], [sock], [], .25)
                    try:
                        peer = sock.getpeername()[:2]
                    except OSError:
                        peer = None
                    if peer == (socket.inet_ntop(af, dst[-width:]), dport):
                        # Only namespace uid 0 is mapped; return its host UID.
                        require(os.fstat(sock.fileno()).st_uid == 0, "unmapped socket owner")
                        uid = self.uid
                self.known += uid != 0xffffffff
                self.unknown += uid == 0xffffffff
            out.extend(struct.pack("!QI", req, uid))
        return bytes(out)

    def serve(self, channel, op, owner):
        while not self.closed.is_set():
            if not select.select([channel], [], [], .1)[0]:
                continue
            if op == 5:
                msg = channel.recv(16 + 16 * 48 + 1)
                if not msg:
                    return
                reply = self.identify(msg)
            else:
                msg, handles, flags, _ = socket.recv_fds(channel, 33, 1)
                if not msg:
                    return
                require(len(handles) == 1 and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC),
                        "malformed socket placement request")
                with socket.socket(fileno=handles[0]) as upstream:
                    magic, kind, gen, session, worker, diagnostic = struct.unpack("!IIQQII", msg)
                    require((magic, kind, gen, worker, diagnostic) ==
                            (0x53323337, 1, GENERATION, owner, 0) and session, "broker protocol")
                    upstream.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"veth0\0")
                    upstream.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, MARK)
                    with self.lock:
                        self.bound += 1
                reply = struct.pack("!IIQQIIQII", magic, 2, gen, session, owner, 0, 1, 0, 3)
            channel.sendall(reply)

    @contextmanager
    def running(self):
        with ExitStack() as stack, ThreadPoolExecutor(2*self.queues) as pool:
            jobs = []
            try:
                for i in range(self.queues):
                    for op in (3, 5):
                        fd = control(self.runtime, op, i, retain=True)
                        channel = stack.enter_context(socket.socket(fileno=fd))
                        jobs.append(pool.submit(self.serve, channel, op, i))
                yield
            finally:
                self.closed.set()
                for job in jobs:
                    job.result(timeout=3)


class TunProduct(Product):
    def __init__(self, args, runtime, uid):
        self.queues, self.vnet = ARMS[args.case]
        self.family, self.out, self.runtime = args.family, args.out_dir, runtime
        self.uid, self.artifact = uid, args.artifact
        self.brokers = Brokers(runtime, self.queues, uid)
        self.ctl = args.stage / "source/build-root/install-vpp-native/vpp/bin/vppctl"
        props = dict(line.split("=", 1) for line in
                     (args.artifact / "product-vpp-artifact.properties").read_text().splitlines()
                     if "=" in line and not line.startswith("#"))
        pin = (ROOT / "src/product/vpp/pinned-vpp-revision.txt").read_text().strip()
        require(props["vpp.revision"] == pin, "wrong VPP revision")
        self.mtu = int(props["experiment.vpn.tun.mtu"])
        self.buffer = int(props["experiment.vpn.buffer.data.bytes"])
        self.tcp_profile = {name: int(props[key]) for name, key in (
            ("tcp_rcv_wnd_bytes", "experiment.vpn.tcp.rcv.wnd.bytes"),
            ("tcp_commit_mss", "experiment.vpn.tcp.commit.mss")) if key in props}
        self.env = dict(os.environ, LD_LIBRARY_PATH=str(self.artifact / "lib"),
                        SAKAMOTO_PRODUCT_GENERATION=GEN, SAKAMOTO_RUNTIME_PROFILE="vpn",
                        SAKAMOTO_PRODUCT_VPN_PRODUCT="1", SAKAMOTO_PRODUCT_VPN_HEV="1",
                        SAKAMOTO_PRODUCT_OWNER_COUNT=str(self.queues),
                        SAKAMOTO_PRODUCT_OWNER_WEIGHTS=",".join(["1"]*self.queues),
                        SAKAMOTO_PRODUCT_LINUX_TUN_MULTI_QUEUE=str(int(self.queues > 1)),
                        SAKAMOTO_RULE_CONFIG_PATH=str(runtime / "rules.conf"),
                        SAKAMOTO_VPP_RUNTIME_DIR=str(runtime), SAKAMOTO_LINUX_NETWORK_SOURCE="external")

    def policy(self, drop):
        initial = self.rules("export")
        doc = initial["configuration"]
        doc["rules"] = [
            {"name": f"TUN {proto}", "source": "linux-tun-gate",
             "definition": f"0 0 {self.uid} 4294967295 4294967295 20 {proto} {proto} 0 "
                           f"{2 if drop else 1} * * 0 65535 0 65535"}
            for proto in (6, 17)]
        path = self.out / ("drop.json" if drop else "allow.json")
        path.write_text(json.dumps(doc, indent=2))
        applied = self.rules("import", str(initial["saved_revision"]), path)
        active = self.rules("export")
        require(active["active_revision"] == applied["saved_revision"] == active["saved_revision"]
                and active["active_revision"] != initial["saved_revision"]
                and len(active["active_versions"]) == 2, f"inactive policy: {active}")
        return active["active_revision"]

    def attach(self):
        flags = IFF_TUN | IFF_NO_PI | (IFF_MULTI_QUEUE if self.queues > 1 else 0)
        if self.vnet:
            flags |= IFF_VNET_HDR
        with ExitStack() as stack:
            fds = []
            for _ in range(self.queues):
                fd = os.open("/dev/net/tun", os.O_RDWR | os.O_CLOEXEC)
                stack.callback(os.close, fd)
                fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH22x", IFACE.encode(), flags))
                if self.vnet:
                    fcntl.ioctl(fd, TUNSETVNETHDRSZ, struct.pack("i", 10))
                    fcntl.ioctl(fd, TUNSETOFFLOAD, CSUM_TSO46_USO46)
                fds.append(fd)
            if self.vnet:
                require(control(self.runtime, 4, fds=fds) == 2, "VNET accepted as raw")
            if self.queues > 1:
                require(control(self.runtime, 6 if self.vnet else 4, fds=[fds[0]]*self.queues) == 2,
                        "duplicate queue accepted")
            require(control(self.runtime, 6 if self.vnet else 4, fds=fds) == 0, "TUN attach rejected")
        local, peer, inner = ADDRESSES[self.family]
        ip = ("ip", f"-{self.family}")
        command(*ip, "addr", "add", inner + ("/32" if self.family == 4 else "/128"),
                "dev", IFACE, *([] if self.family == 4 else ["nodad"]))
        command("ip", "link", "set", IFACE, "mtu", str(self.mtu), "up")
        command(*ip, "route", "add", peer, "dev", IFACE, "src", inner, "table", "173")
        command(*ip, "rule", "add", "pref", "100", "fwmark", str(MARK), "lookup", "main")
        command(*ip, "rule", "add", "pref", "110", "to", peer, "lookup", "173")
        require(f"dev {IFACE}" in command(*ip, "route", "get", peer), "client bypass")
        route = command(*ip, "route", "get", peer, "mark", str(MARK))
        require("dev veth0" in route and local in route, route)

    @contextmanager
    def running(self):
        cpus = sorted(os.sched_getaffinity(0))
        n = self.queues + (self.queues == 1)
        require(len(cpus) > n, f"need {n+1} VPP CPUs")
        if self.queues == 1:
            self.env["SAKAMOTO_PRODUCT_TUN_IO_CPU_ID"] = str(cpus[n])
        workers = ",".join(map(str, cpus[1:n+1]))
        config = self.out / "startup.conf"
        config.write_text(f"""cpu {{ main-core {cpus[0]} workers {n} ordered-workers {workers} }}
unix {{ nodaemon cli-no-pager poll-sleep-usec 0 runtime-dir {self.runtime} cli-listen {self.runtime}/cli.sock }}
socksvr {{ socket-name {self.runtime}/api.sock }}
buffers {{ virtual-only buffers-per-numa 2048 default data-size {self.buffer} }}
plugins {{ path {self.artifact}/lib/vpp_plugins plugin default {{ disable }} plugin product_core_plugin.so {{ enable }} }}
""")
        log = self.out / "vpp.log"
        with log.open("w") as stream, subprocess.Popen(
                [self.artifact / "bin/vpp", "-c", config], cwd=self.runtime, env=self.env,
                stdout=stream, stderr=subprocess.STDOUT) as proc:
            try:
                self.pid = proc.pid
                deadline = time.monotonic() + 10
                while not all((self.runtime / name).exists() for name in
                              ("cli.sock", "api.sock", "tun-control.sock")):
                    require(proc.poll() is None and time.monotonic() < deadline, f"startup: {log}")
                    time.sleep(.025)
                self.policy(False)
                with self.brokers.running():
                    self.attach()
                    try:
                        yield self
                    finally:
                        self.stop()
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=4)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                        raise RuntimeError(f"VPP shutdown timeout: {log}")

    def snapshot(self):
        deadline = time.monotonic() + 3
        while True:
            text = self.cli("tun")
            status = rows(text, "tun.status ", 1)[0]
            credits = rows(text, "tun.return ", self.queues)
            queues = rows(text, "tun.queue ", self.queues)
            if not any(q["staged"] for q in queues) and not any(status[k] for k in ("pending", "buffers", "frames", "obligations")) and not any(
                    r["in_use"] for r in credits):
                break
            require(time.monotonic() < deadline, text)
        with (self.out / "counters.txt").open("a") as log:
            log.write(text)
        vnet = rows(text, "tun.vnet ", 1)[0]
        mq = rows(text, "tun.mq ", 1)[0]
        stack = rows(text, "tun.flow_stack ", 1)[0]
        require(vnet["enabled"] == self.vnet and mq["queues"] == self.queues, text)
        require(status["completed"] == status["submitted"] + stack["return_submitted"]
                and status["submitted"] == status["captured"]
                and mq["local_captures"] + mq["remote_handoffs"] == status["captured"], text)
        require(not (status["errors"] or status["rejected"] or stack["write_failed"] or
                     status["runtime_drops"] or stack["rejected_originals"] or
                     vnet["rx_malformed"] or status["pregraph_returns"]), text)
        if self.vnet:
            require(vnet["rx_segments_out"] == status["captured"] and
                    vnet["tx_single_writes"] + vnet["tx_gso_segments"] == stack["write_attempts"], text)
        if self.queues > 1:
            require(mq["local_returns"] == stack["return_submitted"], text)
        return dict(status, **mq, **stack, **{k: v for k, v in vnet.items() if k != "enabled"})

    def stop(self):
        deadline = time.monotonic() + 5
        while True:
            result = control(self.runtime, 2)
            if not result:
                break
            require(result == 1 and time.monotonic() < deadline, "TUN drain failed")
            time.sleep(.01)
        closed = self.snapshot()
        require(not closed["attached"] and not closed["ready"], "TUN still attached")
        (self.out / "stopped.json").write_text(json.dumps(closed, indent=2))
        require(IFACE not in command("ip", "link", "show"), "TUN fd leak")
        for pref in ("110", "100"):
            command("ip", f"-{self.family}", "rule", "del", "pref", pref)


@contextmanager
def connection(listener, family, product, udp=False, mss=None):
    local, remote, inner = ADDRESSES[family]
    with ExitStack() as stack:
        client = stack.enter_context(socket.socket(listener.family,
                                     socket.SOCK_DGRAM if udp else socket.SOCK_STREAM))
        if mss:
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, mss)
        client.bind((inner if product else local, 0))
        client.settimeout(4)
        if product:
            stack.enter_context(product.brokers.client(client))
        client.connect((remote, PORT))
        if udp:
            yield client, listener
        else:
            client.sendall(b"T")
            server = stack.enter_context(listener.accept()[0])
            require(server.getpeername()[0] == local, "wrong upstream interface")
            server.settimeout(5)
            require(server.recv(1) == b"T", "TCP warmup")
            yield client, server


def integrity(sender, receiver, seed):
    data = hashlib.shake_256(seed).digest(256*1024)
    sender.settimeout(5)
    receiver.settimeout(5)
    received, size = hashlib.sha256(), 0
    with ThreadPoolExecutor(1) as pool:
        sent = pool.submit(sender.sendall, data)
        while size < len(data):
            part = receiver.recv(len(data) - size)
            require(part, "early TCP EOF")
            received.update(part)
            size += len(part)
        sent.result()
    require(received.digest() == hashlib.sha256(data).digest(), "TCP corruption")
    return received.hexdigest()


def udp_trial(udp, family, product):
    digest = hashlib.sha256()
    start = time.monotonic()
    with connection(udp, family, product, True) as (client, peer):
        for n in range(129):
            payload = hashlib.shake_256(struct.pack("!I", n)).digest(128 if n else 7*900 + 123)
            if n:
                client.sendall(payload)
            elif product and not product.vnet:
                # Raw TUN offers no partial checksum capability; Linux rejects
                # UDP_SEGMENT with EIO. Send the identical logical datagrams.
                for offset in range(0, len(payload), 900):
                    client.sendall(payload[offset:offset+900])
            else:
                # SOL_UDP / UDP_SEGMENT: exercise USO with a shorter final datagram.
                require(client.sendmsg([payload], [(17, 103, struct.pack("H", 900))]) == len(payload),
                        "short UDP_SEGMENT")
            for offset in range(0, len(payload), 900):
                expected = payload[offset:offset+900]
                data, source = peer.recvfrom(65536)
                require(data == expected and source[0] == ADDRESSES[family][0], "UDP upstream")
                peer.sendto(data, source)
                echoed = client.recv(65536)
                require(echoed == expected, "UDP return")
                digest.update(echoed)
        require(not select.select([client, peer], [], [], .01)[0], "extra UDP datagram")
    return {"datagrams": 136, "sha256": digest.hexdigest(), "seconds": time.monotonic()-start,
            "udp_segment": not product or product.vnet}


def delta(before, after):
    return {k: after[k]-before[k] for k in before if k in (
        "captured", "completed", "accepted_originals", "rejected_originals", "return_submitted",
        "policy_drops", "runtime_drops", "tun_writes", "rx_envelopes", "rx_gso_tcp", "rx_gso_udp",
        "rx_segments_out", "rx_csum_normalized", "tx_gso_calls", "tx_gso_segments", "tx_gso_bytes",
        "tx_single_writes", "local_captures", "remote_handoffs", "local_returns")}


def timed(load, workload, pairs, workers):
    fds = []
    for pair in pairs:
        for sock in pair:
            sock.setblocking(True)
            fds.append(sock.fileno())
    proc = subprocess.run([load, workload, "--workers", str(workers), *map(str, fds)], pass_fds=fds, text=True,
                          capture_output=True, timeout=16)
    require(not proc.returncode, proc.stderr)
    report = json.loads(proc.stdout)
    report["load_workers"] = workers
    require(report["tx"] > 0 and bool(report["rx"]) == (workload == "duplex"), report)
    report["gbps"] = (report["tx"] + report["rx"]) * 8 / report["seconds"] / 1e9
    return report


def revoke(product, listener, family):
    # A fresh established connection avoids cache eviction by another stream.
    with connection(listener, family, product) as (client, server):
        deadline = time.monotonic() + 3
        port = client.getsockname()[1]
        while True:
            client.sendall(b"W")
            require(server.recv(1) == b"W", "pre-revocation upload")
            server.sendall(b"R")
            require(client.recv(1) == b"R", "pre-revocation download")
            flows = product.cli("flows")
            entries = [line for line in flows.splitlines() if "flow.entry " in line and
                       (f"port_a={port} " in line or f"port_b={port} " in line)]
            if len(entries) == 1 and f"uid={product.uid} " in entries[0]:
                break
            require(time.monotonic() < deadline, f"UID not resolved for {port}: {entries}")
            time.sleep(.025)
        (product.out / "flows.txt").write_text(flows)
        for pool in rows(flows, "flow.pool ", product.queues):
            require(not (pool["wrong_owner"] or pool["capacity_drops"] or pool["revision_mismatches"]), pool)
        for policy in rows(flows, "policy.worker ", product.queues):
            require(policy["acquired"] == policy["released"] and not policy["mismatches"], policy)
        require("flow.lpi " in flows and "flow.http " in flows, "missing DPI observations")
        revision = product.policy(True)
        before = product.snapshot()
        for i, sock in enumerate((server, client)):
            sock.sendall(bytes([i+1]) * 32768)
        readable = select.select([client, server], [], [], .75)[0]
        counters = delta(before, product.snapshot())
        readable = select.select([client, server], [], [], 0)[0] or readable
        leaks = sum(len(s.recv(65536, socket.MSG_PEEK)) for s in readable)
        report = dict(counters, leaked_bytes=leaks, revision=revision)
        (product.out / "revocation.json").write_text(json.dumps(report, indent=2))
        require(not readable and not leaks and counters["policy_drops"] >= 2
                and counters["policy_drops"] == counters["captured"] + counters["return_submitted"]
                and counters["captured"] and counters["return_submitted"]
                and not counters["accepted_originals"] and not counters["tun_writes"], report)
        return report


def exercise(args, result):
    mapping = Path("/proc/self/uid_map").read_text().split()
    require(len(mapping) == 3 and mapping[0] == "0" and mapping[1] != "0" and mapping[2] == "1"
            and os.readlink("/proc/self/ns/net") != os.environ["TUN_PARENT_NETNS"],
            "requires a fresh unshare -Urn namespace")
    os.environ["PATH"] += ":/usr/sbin:/sbin"
    with ExitStack() as stack:
        listener, udp = stack.enter_context(endpoints(args.family))
        product = None
        if args.case != "direct":
            runtime = stack.enter_context(tempfile.TemporaryDirectory(prefix="vnet-"))
            product = stack.enter_context(TunProduct(args, Path(runtime), int(mapping[1])).running())
            result.update(mtu=product.mtu, uid=product.uid, queues=product.queues, vnet=product.vnet,
                          **product.tcp_profile)
            initial = product.snapshot()
        result["udp"] = udp_trial(udp, args.family, product)
        if product:
            counters = delta(initial, product.snapshot())
            result["udp"].update(counters)
            require(counters["accepted_originals"] == counters["tun_writes"] == 136
                    and bool(counters["rx_gso_udp"]) == product.vnet, counters)
            flows = product.cli("flows")
            udp_flow = rows(flows, "flow.entry ", 1)[0]
            logical_bytes = 6423 + 128*128 + 136*(28 if args.family == 4 else 48)
            require(udp_flow["protocol"] == 17 and udp_flow["uid"] == product.uid and
                    udp_flow["orig_packets"] == udp_flow["reply_packets"] == 136 and
                    udp_flow["orig_bytes"] == udp_flow["reply_bytes"] == logical_bytes, udp_flow)
            result["udp"]["observation"] = udp_flow
        # Keep the explicit offload witness independent of the jumbo profile.
        if product:
            before = product.snapshot()
        with connection(listener, args.family, product, mss=1360) as (client, server):
            result["tcp_small_mss"] = dict(upload=integrity(client, server, b"upload"),
                                          download=integrity(server, client, b"download"))
            if product:
                counters = delta(before, product.snapshot())
                result["tcp_small_mss"].update(counters)
                require(bool(counters["rx_gso_tcp"]) == product.vnet and
                        bool(counters["tx_gso_calls"]) == product.vnet, counters)
        with ExitStack() as streams:
            pairs = [streams.enter_context(connection(listener, args.family, product)) for _ in range(16)]
            result["sha256"] = []
            for workload in ("bulk", "duplex"):
                if product:
                    before, start_cpu = product.snapshot(), product.cpu()
                report = timed(args.out_dir.parent / "load", workload, pairs, args.load_workers)
                result[workload] = report
                if product:
                    report["vpp_cpu_s"] = product.cpu() - start_cpu
                    report.update(delta(before, product.snapshot()))
                    require(report["captured"] and report["tun_writes"] and
                            not report["policy_drops"] and not report["runtime_drops"] and
                            not report["rejected_originals"], report)
                # Independent per-stream, nonuniform integrity probes on the
                # same sockets, excluded from the native timed interval.
                for i, (client, server) in enumerate(pairs):
                    seed = f"{workload}/{i}".encode()
                    result["sha256"].append(integrity(client, server, b"U" + seed))
                    if workload == "duplex":
                        result["sha256"].append(integrity(server, client, b"D" + seed))
        if product:
            primary = product.cli("primary")
            (args.out_dir / "primary.txt").write_text(primary)
            health = rows(primary, "primary.status ", 1)[0]
            require(not any(health[k] for k in ("owner_failures", "rejected", "handoff_debt",
                                                 "pending_returns")), primary)
            result["revocation"] = revoke(product, listener, args.family)
            result["generation"] = product.snapshot()
            stats = json.loads(command("ip", "-j", "-s", "link", "show", IFACE))[0]["stats64"]
            result["kernel"] = stats
            require(not any(stats[d][k] for d in ("tx", "rx") for k in ("errors", "dropped")), stats)
            result["broker"] = dict(bound=product.brokers.bound, known=product.brokers.known,
                                    unknown=product.brokers.unknown)
            require(product.brokers.known and product.brokers.bound >= 19, result["broker"])
    result["status"] = "PASS"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--artifact", type=Path, default=os.getenv("PRODUCT_ARTIFACT_DIR",
                        ROOT / "build-output/product-vpp-host"))
    parser.add_argument("--stage", type=Path, default=os.getenv("VPP_HOST_STAGE_DIR"))
    parser.add_argument("--family", type=int, choices=ADDRESSES, default=4)
    parser.add_argument("--load-workers", type=int, choices=(1, 2, 4, 8, 16), default=4,
                        help="divide 16 TCP pairs across bulk/duplex workers (default: 4)")
    parser.add_argument("--arms", nargs="+", choices=ARMS, default=list(ARMS))
    parser.add_argument("--case", choices=ARMS, help=argparse.SUPPRESS)
    args = parser.parse_args()
    require(args.stage or args.arms == ["direct"], "supply --stage or VPP_HOST_STAGE_DIR")
    args.stage = (args.stage or ROOT).resolve()
    args.artifact, args.out_dir = args.artifact.resolve(), args.out_dir.resolve()
    out = args.out_dir
    if args.case:
        result = {"status": "FAIL", "family": args.family}
        try:
            exercise(args, result)
        except Exception as exc:
            result["error"] = str(exc)
            traceback.print_exc()
        (out / "result.json").write_text(json.dumps(result, indent=2) + "\n")
        return int(result["status"] != "PASS")
    require(os.geteuid() != 0 and hasattr(os, "setns"), "ordinary user, Python 3.12+ required")
    out.mkdir(parents=True, exist_ok=True)
    require(not any(out.iterdir()), "use a fresh output directory")
    subprocess.run([os.environ.get("CC", "cc"), "-O3", "-Wall", "-Wextra", "-Werror", "-pthread",
                    "-DVERIFY_STREAM_BYTES", Path(__file__).with_name("linux_nfq_load.c"), "-o", out / "load"], check=True)
    data = {"kernel": os.uname().release, "family": args.family, "runs": {}}
    for arm in args.arms:
        path = out / arm
        path.mkdir()
        proc = subprocess.run(["unshare", "-Urn", sys.executable, "-B", str(Path(__file__).resolve()),
                               "--case", arm, "--artifact", args.artifact, "--stage", args.stage,
                               "--family", str(args.family), "--load-workers", str(args.load_workers),
                               "--out-dir", path],
                              env=dict(os.environ, TUN_PARENT_NETNS=os.readlink("/proc/self/ns/net")))
        result = path / "result.json"
        run = json.loads(result.read_text()) if result.exists() else {
            "status": "FAIL", "error": f"namespace runner exited {proc.returncode}"}
        if proc.returncode:
            run["status"] = "FAIL"
        data["runs"][arm] = run
        print(arm, run["status"], *(f"{w}={run[w]['gbps']:.3f} Gbps" for w in
                                    ("bulk", "duplex") if w in run), flush=True)
    data["status"] = "PASS" if all(r["status"] == "PASS" for r in data["runs"].values()) else "FAIL"
    (out / "comparison.json").write_text(json.dumps(data, indent=2) + "\n")
    return int(data["status"] != "PASS")


if __name__ == "__main__":
    sys.exit(main())
