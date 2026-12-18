#!/usr/bin/env python3
"""Rootless Linux NFQUEUE A/B gate (Python 3.12+, iproute2, iptables, util-linux).

Use a verified Host artifact and its matching VPP_HOST_STAGE_DIR. Each run
has fresh user/network namespaces, sockets, rule source and VPP process.
The GSO switch is sampled at Root startup (unset = 1). No host hooks.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import select
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
LOCAL, PEER = "10.252.0.1", "10.252.0.2"
PORT = 19001
GEN = "8001"
GIB = 1024**3


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def command(*args, env=None):
    run = subprocess.run(args, text=True, capture_output=True, timeout=6, env=env)
    require(not run.returncode, f"{args}: {run.stderr} {run.stdout}")
    return run.stdout


def link(name, address):
    command("ip", "link", "set", "lo", "up")
    command("ip", "addr", "add", address + "/24", "dev", name)
    command("ip", "link", "set", name, "mtu", "1500", "up")


@contextmanager
def endpoints():
    # Keep the second namespace alive without named mounts or /run/netns.
    # Sockets stay in their creation namespace after returning to the sender.
    hold = 'import sys; print("ready", flush=True); sys.stdin.read()'
    with subprocess.Popen(["unshare", "-n", sys.executable, "-c", hold],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as peer:
        try:
            require(peer.stdout.readline() == b"ready\n", "peer namespace unavailable")
            command("ip", "link", "add", "veth0", "type", "veth", "peer", "name", "veth1")
            command("ip", "link", "set", "veth1", "netns", str(peer.pid))
            link("veth0", LOCAL)
            with ExitStack() as stack:
                with open("/proc/self/ns/net", "rb") as home, open(f"/proc/{peer.pid}/ns/net", "rb") as away:
                    os.setns(away.fileno(), os.CLONE_NEWNET)
                    try:
                        link("veth1", PEER)
                        listener, udp = (stack.enter_context(socket.socket(socket.AF_INET, kind))
                                         for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM))
                        for sock in (listener, udp):
                            sock.settimeout(3)
                            sock.bind((PEER, PORT))
                        listener.listen(16)
                    finally:
                        os.setns(home.fileno(), os.CLONE_NEWNET)
                yield listener, udp
        finally:
            peer.stdin.close()


def rows(text, prefix, count):
    found = [dict((k, int(v)) for k, v in re.findall(r"(\w+)=(\d+)\b", line))
             for line in text.splitlines() if line.lstrip().startswith(prefix)]
    require(len(found) == count, f"expected {count} {prefix} records: {text}")
    return found


class Product:
    def __init__(self, args, runtime, uid):
        self.artifact = args.artifact
        self.out = args.out_dir
        self.runtime = runtime
        self.ctl = args.stage / "source/build-root/install-vpp-native/vpp/bin/vppctl"
        self.mode = args.mode
        self.uid = uid
        self.env = dict(os.environ, LD_LIBRARY_PATH=str(self.artifact / "lib"),
                        SAKAMOTO_PRODUCT_GENERATION=GEN, SAKAMOTO_RUNTIME_PROFILE="root",
                        SAKAMOTO_PRODUCT_OWNER_COUNT="1", SAKAMOTO_PRODUCT_TRACE_LIMIT="0",
                        SAKAMOTO_PRODUCT_ROOT_NFQUEUE_QUEUE="176", SAKAMOTO_PRODUCT_ROOT_NFQUEUE_LANES="4",
                        SAKAMOTO_PRODUCT_ROOT_NFQUEUE_UID="0", SAKAMOTO_PRODUCT_ROOT_NFQUEUE_GSO=str(self.mode),
                        SAKAMOTO_RULE_CONFIG_PATH=str(runtime / "rules.conf"),
                        SAKAMOTO_LINUX_NETWORK_SOURCE="external")

    def cli(self, name):
        return command(self.ctl, "-s", self.runtime / "cli.sock", "show product " + name, env=self.env)

    @contextmanager
    def running(self):
        cpus = sorted(os.sched_getaffinity(0))
        require(len(cpus) >= 2, "need two VPP CPUs")
        config = self.out / "startup.conf"
        config.write_text(f"""cpu {{ main-core {cpus[0]} workers 1 ordered-workers {cpus[1]} }}
unix {{ nodaemon cli-no-pager poll-sleep-usec 0 runtime-dir {self.runtime} cli-listen {self.runtime}/cli.sock }}
socksvr {{ socket-name {self.runtime}/api.sock }}
buffers {{ default data-size 2048 }}
plugins {{ path {self.artifact}/lib/vpp_plugins plugin default {{ disable }} plugin product_core_plugin.so {{ enable }} }}
""")
        log = self.out / "vpp.log"
        with log.open("w") as stream, subprocess.Popen(
                [self.artifact / "bin/vpp", "-c", config], env=self.env, cwd=self.runtime,
                stdout=stream, stderr=subprocess.STDOUT) as proc:
            try:
                deadline = time.monotonic() + 8
                while not ((self.runtime / "cli.sock").exists() and
                           (self.runtime / "api.sock").exists() and
                           "lane=3 family=6 queue=179 flags=" in log.read_text(errors="replace")):
                    require(proc.poll() is None and time.monotonic() < deadline, f"VPP startup: see {log}")
                    time.sleep(.025)
                self.pid = proc.pid
                yield
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                        raise RuntimeError(f"VPP shutdown timeout: {log}")

    def rules(self, op, *args):
        reply = command(self.artifact / "bin/sakamoto-product-core-host", "rule-" + op,
                        self.runtime / "api.sock", GEN, *args, env=self.env)
        return json.loads(reply.split("import.response=", 1)[1])

    def policy(self, drop):
        initial = self.rules("export")
        doc = initial["configuration"]
        action = 2 if drop else 1
        doc["rules"] = [
            {"name": f"Route A {proto}", "source": "linux-nfq-gate",
             "definition": f"0 0 {self.uid} 4294967295 4294967295 20 {proto} {proto} 3 {action} "
                           f"{LOCAL}/32 {PEER}/32 0 65535 {PORT} {PORT}"}
            for proto in ([6] if drop else [6, 17])]
        path = self.out / ("drop.json" if drop else "allow.json")
        path.write_text(json.dumps(doc, indent=2))
        applied = self.rules("import", str(initial["saved_revision"]), path)
        active = self.rules("export")
        require(active["active_revision"] == applied["saved_revision"] == active["saved_revision"]
                and active["active_revision"] != initial["saved_revision"]
                and len(active["active_versions"]) == len(doc["rules"]), f"inactive policy: {active}")

    def stop(self):
        deadline = time.monotonic() + 2
        while True:
            status = command(self.ctl, "-s", self.runtime / "cli.sock", "product root stop", env=self.env)
            if "root.stop=ok" in status:
                break
            require("root.stop=draining" in status and time.monotonic() < deadline, status)
        closed = self.cli("root receive")
        require(all(not r["allocated"] and not r["loans"] for r in rows(closed, "root.receive ", 4))
                and all(not r["gso_enabled"] for r in rows(closed, "root.gso ", 4)), closed)

    def cpu(self):
        # Aggregate utime+stime of the VPP thread group, excluding the peer,
        # hashing, CLI clients and orchestration. Read only at traffic edges.
        fields = Path(f"/proc/{self.pid}/stat").read_text().rsplit(")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")

    def hooks(self):
        # /proc/net/netfilter/nfnetlink_queue is root-only even under -Urn.
        # Read the independent pre-segmentation counts in our private table.
        table = command("iptables-save", "-c", "-t", "filter")
        matches = re.findall(r"^\[(\d+):\d+\] -A (INPUT|OUTPUT) .* -j NFQUEUE --queue-num (\d+)",
                             table, re.MULTILINE)
        require(sorted((chain, q) for _, chain, q in matches) ==
                [("INPUT", "177"), ("OUTPUT", "176"), ("OUTPUT", "176")], table)
        return {q: sum(int(n) for n, _, queue in matches if queue == q) for q in ("176", "177")}

    def snapshot(self):
        deadline = time.monotonic() + 2
        while True:
            start = self.hooks()
            receive = self.cli("root receive")
            lanes = self.cli("root lanes")
            batch = self.cli("batch")
            hooks = self.hooks()
            if hooks == start and not any(l["pending"] for l in rows(lanes, "root.lane ", 4)):
                break
            require(time.monotonic() < deadline, "NFQUEUE did not drain between samples")
        with (self.out / "counters.txt").open("a") as log:
            log.write(receive + lanes + batch + json.dumps(hooks) + "\n")
        gso = rows(receive, "root.gso ", 4)
        counts = {}
        for prefix, text, faults in (
            ("root.gso ", receive, "graph_submit_fail_opens ingress_envelope_rejected capacity_bypasses runtime_drops"),
            ("root.receive ", receive, "loans reserve_losses identity_losses ingress_normal ingress_completion ingress_graph"),
            ("root.io ", receive, "recv_enobufs"),
            ("root.control ", lanes, "errors malformed"),
            ("root.lane ", lanes, "failed pending duplicate draining"),
        ):
            for i, row in enumerate(rows(text, prefix, 4)):
                require(row["lane"] == i and not any(row[k] for k in faults.split()), f"{prefix}{row}")
        for i, row in enumerate(rows(lanes, "root.lane ", 4)):
            require(row["queue"] == 176 + i and row["ready"] and
                    gso[i]["last_packet_id"] == row["captured"] == row["submitted"] ==
                    row["succeeded"] == row["verdicts"] == row["returns"],
                    f"kernel ID / graph settlement gap: {gso[i]} {row}")
            require(gso[i]["gso_enabled"] == self.mode, gso[i])
            counts[f"queue_{176+i}"] = row["captured"]
        # Off: one OUTPUT skb can generate many queue IDs. The payload
        # comparison below covers this case without guessing MSS/segments.
        require(counts["queue_177"] == hooks["177"] and counts["queue_176"] >= hooks["176"]
                and (not self.mode or counts["queue_176"] == hooks["176"]),
                f"hook / queue gap: {hooks}, {counts}")
        counts["output_hooks"] = hooks["176"]
        for key in ("gso_packets", "skb_gso_packets", "gso_bytes", "gso_bounded_prefix",
                    "csum_not_ready", "graph_submit_fail_opens", "ingress_envelope_rejected",
                    "capacity_bypasses", "policy_drops"):
            counts[key] = sum(row[key] for row in gso)
        counts["root_output_tcp_payload_bytes"] = sum(
            r["root_output_tcp_payload_bytes"] for r in rows(batch, "batch.thread=", 2))
        qualified, = rows(batch, "batch.qualification=", 1)
        for action in ("allow", "drop"):
            counts[action] = qualified[f"policy_qualified_matched_{action}_succeeded"]
        counts["gso_max_payload"] = max(r["gso_max_payload"] for r in gso)
        return counts


@contextmanager
def connection(listener):
    with socket.socket() as client:
        client.settimeout(4)
        # Bound in-flight bytes even on hosts with a small SO_RCVBUF cap.
        client.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
        client.connect((PEER, PORT))
        server, _ = listener.accept()
        with server:
            server.settimeout(4)
            yield client, server


def digest(server):
    sha = hashlib.sha256()
    size = 0
    while data := server.recv(262144):
        size += len(data)
        sha.update(data)
    return size, sha.hexdigest()


def bulk(listener):
    with connection(listener) as (client, server), ThreadPoolExecutor(1) as pool:
        result = pool.submit(digest, server)
        sha = hashlib.sha256()
        sent = 0
        block = bytearray(65536)
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            struct.pack_into("!Q", block, 0, sent)
            client.sendall(block)
            sha.update(block)
            sent += len(block)
        client.shutdown(socket.SHUT_WR)
        received, actual = result.result(timeout=5)
        require(sent == received and sha.hexdigest() == actual, "TCP integrity mismatch")
        return {"bytes": received, "sha256": actual, "integrity": 1.0}


def small(listener, udp, tcp):
    samples = []
    count = 192 if tcp else 4096
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        for trial in range(3):
            start = time.monotonic()
            for n in range(count):
                message = struct.pack("!II120x", trial, n)
                if tcp:
                    with connection(listener) as (client, server):
                        client.sendall(message)
                        client.shutdown(socket.SHUT_WR)
                        with server.makefile("rb") as data:
                            require(data.read() == message, "TCP short-flow mismatch")
                else:
                    sender.sendto(message, (PEER, PORT))
                    require(udp.recv(2048) == message, "UDP delivery mismatch")
            samples.append(count / (time.monotonic() - start))
    return {"completed": count * 3, "ops_per_s": statistics.median(samples), "samples": samples}


def blocked(product, listener):
    # Admit a real handshake before publishing DROP, so the policy must
    # actually reject large data, not just a small SYN.
    with connection(listener) as (client, server):
        product.policy(True)
        before = product.snapshot()
        client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        client.sendall(bytes(60000))
        require(not select.select([server], [], [], .45)[0], "DROP leaked data or closed the peer")
        after = product.snapshot()
        drops = delta(before, after)
        require(drops["drop"] == drops["queue_176"] == drops["policy_drops"] > 0
                and drops["root_output_tcp_payload_bytes"] > 0, f"no qualified data DROP: {drops}")
        if product.mode:
            require(drops["skb_gso_packets"] and drops["gso_bounded_prefix"], "no GSO data DROP")
    before_syn = product.snapshot()
    with socket.socket() as probe:
        probe.settimeout(.45)
        try:
            probe.connect((PEER, PORT))
        except TimeoutError:
            pass
        else:
            raise RuntimeError("DROP allowed a new connection")
    require(not select.select([listener], [], [], 0)[0], "DROP reached accept queue")
    final = product.snapshot()
    require(final["drop"] > before_syn["drop"], "no additional DROP verdict")
    return dict(drops, leaked_bytes=0, syn_blocked=True)


def delta(before, after):
    return {k: v - before[k] for k, v in after.items() if k != "gso_max_payload"}


def exercise(args):
    mapping = Path("/proc/self/uid_map").read_text().split()
    require(len(mapping) == 3 and mapping[0] == "0" and mapping[1] != "0" and mapping[2] == "1"
            and os.readlink("/proc/self/ns/net") != os.environ["ROUTE_A_PARENT_NETNS"],
            "requires a fresh unshare -Urn namespace")
    os.environ["PATH"] += ":/usr/sbin:/sbin"
    with endpoints() as (listener, udp), tempfile.TemporaryDirectory(prefix="nfq-") as tmp:
        product = Product(args, Path(tmp), mapping[1])
        with product.running():
            product.policy(False)
            for proto in ("udp", "tcp"):
                command("iptables", "-t", "filter", "-A", "OUTPUT", "-o", "veth0", "-p", proto,
                        "--dport", str(PORT), "-j", "NFQUEUE", "--queue-num", "176")
            command("iptables", "-t", "filter", "-A", "INPUT", "-i", "veth0", "-p", "tcp",
                    "--sport", str(PORT), "-j", "NFQUEUE", "--queue-num", "177")
            report = {"gso_enabled": args.mode, "uid": int(mapping[1])}
            for name, run in (("tcp-bulk", lambda: bulk(listener)),
                              ("udp-small", lambda: small(listener, udp, False)),
                              ("tcp-new", lambda: small(listener, udp, True))):
                before = product.snapshot()
                start_cpu, start = product.cpu(), time.monotonic()
                result = run()
                elapsed, cpu = time.monotonic() - start, product.cpu() - start_cpu
                after = product.snapshot()
                counters = delta(before, after)
                require(counters["allow"] > 0 and not counters["policy_drops"], f"{name}: {counters}")
                if name == "tcp-bulk":
                    size = result["bytes"]
                    seen = counters["root_output_tcp_payload_bytes"]
                    require(size <= seen <= size + max(65536, size // 200),
                            f"TCP graph coverage: {counters}, {size}")
                    require(bool(counters["skb_gso_packets"]) == bool(args.mode)
                            and bool(counters["gso_bounded_prefix"]) == bool(args.mode), counters)
                    result.update(gso_max_payload=after["gso_max_payload"], mbps=size * 8 / elapsed / 1e6,
                                  nfqueue_msgs_per_gib=(counters["queue_176"] + counters["queue_177"]) * GIB / size,
                                  output_msgs_per_gib=counters["queue_176"] * GIB / size,
                                  vpp_cpu_s_per_gib=cpu * GIB / size)
                else:
                    expected = result["completed"]
                    require(not counters["gso_packets"] and counters["allow"] >= expected, counters)
                    if name == "udp-small":
                        require(counters["queue_176"] == expected, counters)
                    else:
                        require(counters["root_output_tcp_payload_bytes"] == 128 * expected, counters)
                report[name] = dict(result, **counters, seconds=elapsed)
            report["policy-drop"] = blocked(product, listener)
            product.stop()
            return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--artifact", type=Path, default=os.getenv("PRODUCT_ARTIFACT_DIR",
                        ROOT / "build-output/product-vpp-host"))
    parser.add_argument("--stage", type=Path, default=os.getenv("VPP_HOST_STAGE_DIR",
                        ROOT / "build-output/s220-20260913/host-stage-b"))
    parser.add_argument("--mode", type=int, choices=(0, 1), help=argparse.SUPPRESS)
    args = parser.parse_args()
    args.artifact, args.stage, args.out_dir = (p.resolve() for p in (args.artifact, args.stage, args.out_dir))
    if args.mode is not None:
        try:
            result = exercise(args)
        except Exception as exc:
            (args.out_dir / "failure.txt").write_text(str(exc) + "\n")
            raise
        (args.out_dir / "result.json").write_text(json.dumps(result, indent=2) + "\n")
        return
    require(os.geteuid() != 0, "run as an ordinary user, not sudo")
    require(hasattr(os, "setns"), "Python 3.12+ required")
    out = args.out_dir
    out.mkdir(parents=True, exist_ok=True)
    data = {"status": "FAIL", "runs": []}
    lines = ["# Linux Root NFQUEUE · MTU 1500", ""]
    try:
        for mode in (0, 1):
            case = out / f"gso-{mode}"
            case.mkdir()
            subprocess.run(["unshare", "-Urn", sys.executable, "-B", str(Path(__file__).resolve()),
                            "--mode", str(mode), "--artifact", args.artifact, "--stage", args.stage,
                            "--out-dir", case], check=True,
                           env=dict(os.environ, ROUTE_A_PARENT_NETNS=os.readlink("/proc/self/ns/net")))
            data["runs"].append(json.loads((case / "result.json").read_text()))
        off, on = data["runs"]
        a, b = off["tcp-bulk"], on["tcp-bulk"]
        reduction = a["nfqueue_msgs_per_gib"] / b["nfqueue_msgs_per_gib"]
        data["messages_reduction"] = reduction
        data["output_messages_reduction"] = a["output_msgs_per_gib"] / b["output_msgs_per_gib"]
        data["speedup"] = b["mbps"] / a["mbps"]
        lines += ["| Metric | GSO off | GSO on |", "|---|---:|---:|"]
        for scenario, key, label in (
                ("tcp-bulk", "mbps", "TCP goodput (Mbps)"),
                ("tcp-bulk", "nfqueue_msgs_per_gib", "NFQUEUE messages/GiB, both directions"),
                ("tcp-bulk", "output_msgs_per_gib", "OUTPUT messages/GiB"),
                ("tcp-bulk", "vpp_cpu_s_per_gib", "VPP CPU seconds/GiB"),
                ("tcp-bulk", "gso_packets", "GSO or oversized skbs"),
                ("tcp-bulk", "skb_gso_packets", "Kernel-flagged GSO skbs"),
                ("tcp-bulk", "gso_bytes", "GSO bytes"),
                ("tcp-bulk", "gso_max_payload", "Largest GSO IP packet (bytes)"),
                ("tcp-bulk", "gso_bounded_prefix", "Staged beyond native prefix"),
                ("tcp-bulk", "graph_submit_fail_opens", "Graph submit fail-opens"),
                ("tcp-bulk", "ingress_envelope_rejected", "Rejected envelopes"),
                ("tcp-bulk", "capacity_bypasses", "Capacity bypasses"),
                ("udp-small", "ops_per_s", "128-byte UDP datagrams/s"),
                ("tcp-new", "ops_per_s", "New TCP transfers/s"),
                ("policy-drop", "drop", "Matched data DROP verdicts"),
                ("policy-drop", "leaked_bytes", "Leaked bytes")):
            fmt = ",.2f" if isinstance(off[scenario][key], float) else ",d"
            lines.append(f"| {label} | {off[scenario][key]:{fmt}} | {on[scenario][key]:{fmt}} |")
        lines += ["", f"Throughput: {data['speedup']:.2f}×. Messages/GiB (off ÷ on): "
                  f"{reduction:.2f}× total, {data['output_messages_reduction']:.2f}× OUTPUT.",
                  "", "Both modes: 100% TCP byte and SHA-256 integrity, complete graph payload "
                  "coverage, no small-transfer loss, and new connections blocked after DROP."]
        require(data["output_messages_reduction"] >= 4, "less than 4× fewer OUTPUT messages/GiB")
        require(data["speedup"] > 1, "bulk throughput did not improve")
        for name in ("udp-small", "tcp-new"):
            require(on[name]["ops_per_s"] >= .85 * off[name]["ops_per_s"],
                    f"{name}: median rate regressed by more than 15%")
        data["status"] = "PASS"
    except Exception as exc:
        error = out / f"gso-{len(data['runs'])}" / "failure.txt"
        data["error"] = error.read_text().strip() if error.exists() else str(exc)
        lines.append(data["error"])
        raise
    finally:
        lines.insert(1, f"\n**{data['status']}**")
        (out / "comparison.json").write_text(json.dumps(data, indent=2) + "\n")
        (out / "comparison.md").write_text("\n".join(lines) + "\n")
        print(out / "comparison.md", data["status"])


if __name__ == "__main__":
    main()
