#!/usr/bin/env python3
"""Rootless NFQUEUE matrix: Python 3.12+, cc, iproute2, unshare, nft or iptables.

Run as an ordinary user with --out-dir DIR and the same --stage and --artifact
as linux_nfq_netns_gate.py. Each case owns fresh user and network namespaces.
"""
import argparse
from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

from linux_nfq_netns_gate import GIB, PORT, ROOT, Product, command, link, require, rows

CASES = {"direct": (0, 0), "gso0-1": (0, 1), "gso1-1": (1, 1),
         "gso1-2": (1, 2), "gso1-4": (1, 4)}
# One pair per (TCP bucket, UDP bucket) in the 4x4 cross product. For pair i,
# jhash(client . server, seed=protocol) >> 30 is i%4 (TCP), i//4 (UDP).
# Thus both protocols cover every worker, even with deterministic source IPs.
PEERS = (137, 154, 149, 155, 133, 135, 130, 129, 151, 150, 144, 132, 153, 233, 170, 142)
PAIRS = [(f"10.252.0.{i+1}", f"10.252.0.{p}") for i, p in enumerate(PEERS)]
BASE = 176


@contextmanager
def endpoints():
    hold = 'import sys; print("ready", flush=True); sys.stdin.read()'
    with subprocess.Popen(["unshare", "-n", sys.executable, "-c", hold],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as peer, ExitStack() as stack:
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
                    tcp, udp = (stack.enter_context(socket.socket(socket.AF_INET, kind))
                                for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM))
                    tcp.bind((remote, PORT))
                    tcp.listen(16)
                    udp.bind((remote, PORT))
                    listeners.append((tcp, udp))
            finally:
                os.setns(home.fileno(), os.CLONE_NEWNET)
        yield listeners


@contextmanager
def load_sockets(listeners, workload):
    with ExitStack() as stack:
        sockets = []
        for (local, remote), (listener, udp) in zip(PAIRS, listeners, strict=True):
            mixed = workload == "mixed"
            client = stack.enter_context(socket.socket(
                socket.AF_INET, socket.SOCK_DGRAM if mixed else socket.SOCK_STREAM))
            if not mixed:
                # Unprivileged unshare -Urn caps Netlink SO_RCVBUF at 2*rmem_max (~416 KiB).
                # Bound per-flow TCP window (half in duplex where 32 senders share the cap)
                # so concurrent GSO bursts never trigger kernel ENOBUFS/FAIL_OPEN.
                sockbuf = 8192 if workload == "duplex" else 16384
                client.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, sockbuf)
                client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, sockbuf)
            client.bind((local, 0))
            client.settimeout(4)
            client.connect((remote, PORT))
            client.setblocking(True)
            if mixed:
                sockets.extend((listener, udp, client))
            else:
                require(select.select([listener], [], [], 4)[0], "accept timeout")
                server = stack.enter_context(listener.accept()[0])
                server.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, sockbuf)
                server.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, sockbuf)
                sockets.extend((client, server))
        yield sockets


class MatrixProduct(Product):
    def __init__(self, args, runtime, uid):
        args.mode, self.owners = CASES[args.case]
        super().__init__(args, runtime, uid)
        self.width = max(2, self.owners)
        self.lanes = 2 * self.width
        self.env.update(SAKAMOTO_PRODUCT_OWNER_COUNT=str(self.owners),
                        SAKAMOTO_PRODUCT_OWNER_WEIGHTS=",".join(["1"] * self.owners),
                        SAKAMOTO_PRODUCT_ROOT_NFQUEUE_LANES=str(self.lanes),
                        SAKAMOTO_PRODUCT_ROOT_NFQUEUE_QUEUES_PER_FAMILY=str(self.width),
                        SAKAMOTO_PRODUCT_ROOT_NFQUEUE_OWNER_ALIGN=str(int(self.owners > 1)))
        self.nft = bool(shutil.which("nft"))

    @contextmanager
    def running(self):
        cpus = sorted(os.sched_getaffinity(0))
        require(len(cpus) > self.owners, f"need {self.owners+1} VPP CPUs")
        workers = ",".join(map(str, cpus[1:self.owners+1]))
        config = self.out / "startup.conf"
        config.write_text(f"""cpu {{ main-core {cpus[0]} workers {self.owners} ordered-workers {workers} }}
unix {{ nodaemon cli-no-pager poll-sleep-usec 0 runtime-dir {self.runtime} cli-listen {self.runtime}/cli.sock }}
socksvr {{ socket-name {self.runtime}/api.sock }}
buffers {{ default data-size 2048 }}
plugins {{ path {self.artifact}/lib/vpp_plugins plugin default {{ disable }} plugin product_core_plugin.so {{ enable }} }}
""")
        log = self.out / "vpp.log"
        last = self.lanes - 1
        with log.open("w") as stream, subprocess.Popen(
                [self.artifact / "bin/vpp", "-c", config], cwd=self.runtime, env=self.env,
                stdout=stream, stderr=subprocess.STDOUT) as proc:
            try:
                self.pid = proc.pid
                deadline = time.monotonic() + 10
                while not ((self.runtime / "cli.sock").exists() and (self.runtime / "api.sock").exists()
                           and f"lane={last} family=6 queue={BASE+last} flags=" in log.read_text(errors="replace")):
                    require(proc.poll() is None and time.monotonic() < deadline, f"startup: {log}")
                    time.sleep(.025)
                self.policy(False)
                self.install_hooks()
                yield self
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

    def stop(self):
        deadline = time.monotonic() + 3
        while True:
            status = command(self.ctl, "-s", self.runtime / "cli.sock", "product root stop", env=self.env)
            if "root.stop=ok" in status:
                break
            require("root.stop=draining" in status and time.monotonic() < deadline, status)
        closed = self.cli("root receive")
        require(all(not r["allocated"] and not r["loans"] for r in rows(closed, "root.receive ", self.lanes))
                and all(not r["gso_enabled"] for r in rows(closed, "root.gso ", self.lanes)), closed)

    def policy(self, drop):
        initial = self.rules("export")
        doc = initial["configuration"]
        doc["rules"] = [
            {"name": f"Matrix {proto}", "source": "linux-nfq-matrix",
             "definition": f"0 0 {self.uid} 4294967295 4294967295 20 {proto} {proto} 3 {2 if drop else 1} "
                           f"10.252.0.0/25 10.252.0.128/25 0 65535 {PORT} {PORT}"}
            for proto in ([6] if drop else [6, 17])]
        path = self.out / ("drop.json" if drop else "allow.json")
        path.write_text(json.dumps(doc, indent=2))
        applied = self.rules("import", str(initial["saved_revision"]), path)
        active = self.rules("export")
        require(active["active_revision"] == applied["saved_revision"] == active["saved_revision"]
                and active["active_revision"] != initial["saved_revision"]
                and len(active["active_versions"]) == len(doc["rules"]), f"inactive policy: {active}")

    def install_hooks(self):
        # Every local IP sorts before every remote IP. Reverse the INPUT
        # operands, not the hash seed. No skb marks or conntrack dependencies.
        rules = (["add table ip matrix"] if self.nft else
                 ["*filter", ":INPUT ACCEPT [0:0]", ":FORWARD ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]"])
        for chain, interface, port, first, second in (
                ("output", "o", "d", "s", "d"), ("input", "i", "s", "d", "s")):
            if self.nft:
                rules.append(f"add chain ip matrix {chain} {{ type filter hook {chain} priority 0; }}")
            for proto, seed in (("tcp", 6), ("udp", 17)):
                if self.nft:
                    rules.append(f'add rule ip matrix {chain} {interface}ifname "veth0" '
                                 f'{proto} {port}port {PORT} counter queue to jhash '
                                 f'ip {first}addr . ip {second}addr mod {self.width} seed {seed} offset {BASE}')
                else:
                    # Compile the same 16-pair mapping for iptables-only hosts.
                    for i, (local, remote) in enumerate(PAIRS):
                        bucket = i % 4 if proto == "tcp" else i // 4
                        queue = BASE + bucket * self.width // 4
                        rules.append(f"-A {chain.upper()} -{interface} veth0 -{first} {local} -{second} {remote} "
                                     f"-p {proto} --{port}port {PORT} -j NFQUEUE --queue-num {queue}")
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
            rules = json.loads(command("nft", "-j", "list", "table", "ip", "matrix"))["nftables"]
            counts = [(r["rule"]["chain"], expr["counter"]["packets"])
                      for r in rules if "rule" in r for expr in r["rule"]["expr"] if "counter" in expr]
        else:
            table = command("iptables-save", "-c", "-t", "filter")
            counts = [(chain.lower(), int(n)) for n, chain in re.findall(
                r"^\[(\d+):\d+\] -A (INPUT|OUTPUT) .* -j NFQUEUE ", table, re.MULTILINE)]
        require(len(counts) == (4 if self.nft else 4*len(PAIRS)), f"missing hook counters: {counts}")
        return {name: sum(n for chain, n in counts if chain == name) for name in ("input", "output")}

    def cpu(self):
        fields = Path(f"/proc/{self.pid}/stat").read_text().rsplit(")", 1)[1].split()
        return [int(value) / os.sysconf("SC_CLK_TCK") for value in fields[11:13]]

    def snapshot(self):
        deadline = time.monotonic() + 3
        while True:
            start = self.hooks()
            receive, lanes, batch = self.cli("root receive"), self.cli("root lanes"), self.cli("batch")
            hooks = self.hooks()
            queues = rows(lanes, "root.lane ", self.lanes)
            pools = rows(receive, "root.receive ", self.lanes)
            if start == hooks and not any(q["pending"] for q in queues) and not any(p["loans"] for p in pools):
                break
            require(time.monotonic() < deadline, "queues did not drain")
        with (self.out / "counters.txt").open("a") as log:
            log.write(receive + lanes + batch + json.dumps(hooks) + "\n")
        gso = rows(receive, "root.gso ", self.lanes)
        loans = rows(receive, "root.loans ", self.lanes)
        counts = dict(hooks, id_gaps=0, settlement_errors=0)
        for i, (q, p, g, loan) in enumerate(zip(queues, pools, gso, loans, strict=True)):
            worker = i % self.width % self.owners
            require(q["queue"] == BASE+i and q["ready"] and not q["draining"]
                    and q["worker"] == worker and q["family"] == (4 if i < self.width else 6)
                    and g["gso_enabled"] == self.mode, q)
            if q["captured"]:
                require(q["callback_thread"] == q["callback_tls"] == q["thread"], q)
            counts[f"q{i}"] = q["captured"]
            counts["id_gaps"] += abs(g["last_packet_id"] - q["captured"])
            counts["settlement_errors"] += int(not (
                q["captured"] == q["submitted"] == q["verdicts"] == q["succeeded"] ==
                q["returns"] == q["local"] + q["remote"] and
                p["returns"] == loan["prepares"] == p["datagrams"] + loan["unused"]))
        for group, keys in (
                (queues, "captured local remote failed duplicate"),
                (pools, "returns reserve_losses identity_losses ingress_normal ingress_graph ingress_completion"),
                (loans, "prepares unused overruns"),
                (gso, "graph_submit_fail_opens capacity_bypasses ingress_envelope_rejected runtime_drops "
                      "policy_drops skb_gso_packets gso_bounded_prefix"),
                (rows(lanes, "root.control ", self.lanes), "errors malformed"),
                (rows(receive, "root.io ", self.lanes), "recv_enobufs")):
            for key in keys.split():
                counts[key] = sum(row[key] for row in group)
        for size in range(1, 17):
            counts[f"batch_{size}"] = 0
        for size, n in re.findall(r"root\.batch lane=\d+ size=(\d+) count=(\d+)", receive):
            counts[f"batch_{size}"] += int(n)
        threads = rows(batch, "batch.thread=", self.owners+1)
        counts["payload"] = sum(r["root_output_tcp_payload_bytes"] for r in threads)
        counts["reverse_payload"] = sum(r["root_input_tcp_payload_bytes"] for r in threads)
        qualified, = rows(batch, "batch.qualification=", 1)
        for action in ("allow", "drop"):
            counts[action] = qualified[f"policy_qualified_matched_{action}_succeeded"]
        return counts


def counters(product, before):
    after = product.snapshot()
    d = {key: value - before[key] for key, value in after.items()}
    hist = {size: d.pop(f"batch_{size}") for size in range(1, 17)}
    reads = sum(hist.values())
    datagrams = sum(size*n for size, n in hist.items())
    d.update(batch_avg=datagrams / max(1, reads),
             batch_max=max((size for size, n in hist.items() if n), default=0),
             loan_return_ratio=d["returns"] / max(1, d["prepares"]),
             unused_ratio=d["unused"] / max(1, d["prepares"]),
             prepares_per_datagram=d["prepares"] / max(1, datagrams),
             local_ratio=d["local"] / max(1, d["local"]+d["remote"]),
             hook_gap=d["output"] + d["input"] - d["captured"])
    # Off: the kernel can segment one hook skb into many queue messages.
    # Never present a negative hook delta as evidence of lost messages.
    if not product.mode:
        d["hook_gap"] = max(0, d["hook_gap"])
    faults = ("overruns recv_enobufs id_gaps hook_gap graph_submit_fail_opens capacity_bypasses "
              "ingress_envelope_rejected runtime_drops identity_losses reserve_losses "
              "ingress_normal ingress_graph ingress_completion failed duplicate settlement_errors "
              "errors malformed remote")
    d["faults"] = [key for key in faults.split() if d[key]]
    if not (reads and datagrams == d["prepares"] - d["unused"] and d["captured"] == d["local"]+d["remote"]):
        d["faults"].append("accounting")
    return d


def revoke(product, sockets):
    clients, servers = sockets[::2], sockets[1::2]
    product.policy(True)
    before = product.snapshot()
    # The timed duplex run drained every byte without a FIN. Only now write
    # fresh markers to the same established sockets, including a large skb.
    sent = 0
    for i, client in enumerate(clients):
        client.settimeout(2)
        client.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 131072)
        client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        data = bytes([i+1]) * (8192 if not i else 128)
        client.sendall(data)
        sent += len(data)
    readable = select.select(servers, [], [], .6)[0]
    d = counters(product, before)
    readable = select.select(servers, [], [], 0)[0] or readable
    d["leaked_bytes"] = sum(len(s.recv(65536, socket.MSG_PEEK)) for s in readable)
    if (readable or d["drop"] != d["policy_drops"] or d["drop"] != d["captured"]
            or d["drop"] < len(clients) or d["payload"] < sent or d["input"]
            or (product.mode and not d["gso_bounded_prefix"])):
        d["faults"].append("live_revocation")
    return d


def measure(product, sockets, workload, load):
    fds = [s.fileno() for s in sockets]
    if product:
        before, cpu = product.snapshot(), product.cpu()
    proc = subprocess.run([load, workload, *map(str, fds)], pass_fds=fds, text=True,
                          capture_output=True, timeout=16)
    if product:
        user, system = [a-b for a, b in zip(product.cpu(), cpu)]
    require(proc.returncode == 0, f"{workload}: {proc.stderr}")
    result = json.loads(proc.stdout)
    if workload == "mixed":
        size = (result["tcp"] + 2*result["udp"]) * 128
    else:
        size = result["tx"] + result["rx"]
    result.update(mbps=size*8/result["seconds"]/1e6, faults=[])
    if product:
        result.update(counters(product, before), user_s=user, sys_s=system,
                      cpu_s_gib=(user+system)*GIB/size)
        if not (result["allow"] and not result["policy_drops"] and result["input"] and result["output"]
                and all(result[f"q{i}"] for i in range(product.width))):
            result["faults"].append("policy_or_lane_coverage")
        if workload == "mixed":
            if (result["allow"] < result["tcp"] + result["udp"] or
                    result["payload"] < result["tcp"]*128):
                result["faults"].append("small_transfer_coverage")
        elif (result["payload"] < result["tx"] or result["reverse_payload"] < result["rx"]
              or bool(result["skb_gso_packets"]) != bool(product.mode)
              or bool(result["gso_bounded_prefix"]) != bool(product.mode)):
            result["faults"].append("tcp_graph_coverage")
    return result


def exercise(args, result):
    mapping = Path("/proc/self/uid_map").read_text().split()
    require(len(mapping) == 3 and mapping[0] == "0" and mapping[1] != "0" and mapping[2] == "1"
            and os.readlink("/proc/self/ns/net") != os.environ["MATRIX_PARENT_NETNS"],
            "requires a fresh unshare -Urn namespace")
    os.environ["PATH"] += ":/usr/sbin:/sbin"
    with ExitStack() as stack:
        listeners = stack.enter_context(endpoints())
        product = None
        if args.case != "direct":
            runtime = stack.enter_context(tempfile.TemporaryDirectory(prefix="nfqm-"))
            product = stack.enter_context(MatrixProduct(args, Path(runtime), mapping[1]).running())
            result["steering"] = "nft jhash" if product.nft else "iptables fixed jhash buckets"
            initial = product.snapshot()
        for workload in ("bulk", "mixed", "duplex"):
            with load_sockets(listeners, workload) as sockets:
                result[workload] = measure(product, sockets, workload, args.out_dir.parent / "load")
                if workload == "duplex" and product:
                    result["drop"] = revoke(product, sockets)
        if product:
            # Also audit SYNs, FINs and policy transitions outside timed windows.
            result["generation"] = counters(product, initial)
        failed = any(r["faults"] for r in result.values() if isinstance(r, dict))
        result["status"] = "FAIL" if failed else "PASS"


def summary(data):
    lines = [f"# Linux {data['kernel']} NFQUEUE matrix · {data['status']}", "",
             "16 IP pairs, MTU 1500. Mixed: 128-byte UDP round trips concurrent with new TCP transfers. "
             "Duplex Mbps includes both directions. CPU is VPP process time only.", "",
             "| Case | Load | Mbps | UDP rps | TCP CPS | User/sys s | CPU s/GiB | Batch avg/max | "
             "Loans prepared/returned | Unused % | Local/remote | ENOBUFS | Fail-open/bypass | ID/hook gaps | Faults |",
             "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|"]
    notes = []
    for case, run in data["runs"].items():
        if "error" in run:
            notes.append(f"- {case}: {run['error']}")
        for name in ("bulk", "mixed", "duplex"):
            if name not in run:
                continue
            r = run[name]
            rates = f"{r['udp_rps']:.0f} | {r['cps']:.0f}" if name == "mixed" else "— | —"
            line = f"| {case} | {name} | {r['mbps']:.1f} | {rates} |"
            if case == "direct":
                lines.append(line + " — |" * 10)
                continue
            lines.append(line + f" {r['user_s']:.2f}/{r['sys_s']:.2f} | {r['cpu_s_gib']:.2f} | "
                         f"{r['batch_avg']:.2f}/{r['batch_max']} | {r['prepares']}/{r['returns']} | "
                         f"{r['unused_ratio']:.2%} | {r['local']}/{r['remote']} | {r['overruns']} | "
                         f"{r['graph_submit_fail_opens']}/{r['capacity_bypasses']} | "
                         f"{r['id_gaps']}/{r['hook_gap']} | {', '.join(r['faults']) or '—'} |")
        if "generation" in run:
            g = run["generation"]
            notes.append(f"- {case}, including setup and close: {g['local']}/{g['remote']} local/remote "
                         f"({g['local_ratio']:.2%} local). {', '.join(g['faults'])}")
        if "drop" in run:
            r = run["drop"]
            notes.append(f"- {case} ({run['steering']}): {r['drop']} matched DROP verdicts, "
                         f"{r['leaked_bytes']} bytes leaked. {', '.join(r['faults'])}")
    return "\n".join(lines + ["", "## Live revocation and failures", "", *notes, "",
        "ENOBUFS includes socket and receive indications. Fail-open/bypass counts are adapter accepts "
        "and processing capacity bypasses. Hook deficits and ID gaps are independent loss indicators; "
        "with GSO off, segmentation can mask pre-ID loss. See per-case counters.txt and result.json."]) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--artifact", type=Path, default=os.getenv("PRODUCT_ARTIFACT_DIR",
                        ROOT / "build-output/product-vpp-host"))
    parser.add_argument("--stage", type=Path, default=os.getenv("VPP_HOST_STAGE_DIR",
                        ROOT / "build-output/s220-20260913/host-stage-b"))
    parser.add_argument("--case", choices=CASES, help=argparse.SUPPRESS)
    args = parser.parse_args()
    args.artifact, args.stage, args.out_dir = (p.resolve() for p in (args.artifact, args.stage, args.out_dir))
    out = args.out_dir
    if args.case:
        result = {"status": "FAIL"}
        try:
            exercise(args, result)
        except Exception as exc:
            result.update(status="FAIL", error=str(exc))
        (out / "result.json").write_text(json.dumps(result, indent=2) + "\n")
        return int(result["status"] != "PASS")
    require(os.geteuid() != 0 and hasattr(os, "setns"), "ordinary user, Python 3.12+ required")
    out.mkdir(parents=True, exist_ok=True)
    require(not any(out.iterdir()), "use a fresh output directory")
    subprocess.run([os.environ.get("CC", "cc"), "-O3", "-Wall", "-Wextra", "-Werror", "-pthread",
                    Path(__file__).with_name("linux_nfq_load.c"), "-o", out / "load"], check=True)
    data = {"status": "FAIL", "kernel": os.uname().release, "runs": {}}
    for case in CASES:
        path = out / case
        path.mkdir()
        proc = subprocess.run(["unshare", "-Urn", sys.executable, "-B", str(Path(__file__).resolve()),
                               "--case", case, "--artifact", args.artifact, "--stage", args.stage,
                               "--out-dir", path], env=dict(os.environ, MATRIX_PARENT_NETNS=os.readlink("/proc/self/ns/net")))
        result = path / "result.json"
        data["runs"][case] = (json.loads(result.read_text()) if result.exists()
                              else {"status": "FAIL", "error": f"namespace runner exited {proc.returncode}"})
        print(case, data["runs"][case]["status"], flush=True)
    if all(r["status"] == "PASS" for r in data["runs"].values()):
        data["status"] = "PASS"
    (out / "comparison.json").write_text(json.dumps(data, indent=2) + "\n")
    (out / "comparison.md").write_text(summary(data))
    print(out / "comparison.md", data["status"])
    return int(data["status"] != "PASS")


if __name__ == "__main__":
    sys.exit(main())
