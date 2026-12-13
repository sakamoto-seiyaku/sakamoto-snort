#!/usr/bin/env python3
"""Serialized MAX4 Root measurements on an already prepared, stopped Pixel 6a.

Use a root_batch manifest with frozen applicable rules, an instrumented APK
and matching socket-load binaries. The default peer is externally managed.
--isolated-peer owns a temporary on-device 10.251.99.2 peer instead. Run once
per installed artifact; reverse the cell order on alternate runs. No retries.
"""
import argparse
from contextlib import contextmanager, nullcontext
import json
from pathlib import Path
import re
import selectors
import shlex
import signal
import subprocess
import time

import root_batch as root

PLACEMENTS = {"w1": [4], "w2": [4, 5], "little": [1]}
QUICK = ("w1-udp24", "w2-udp24", "w2-tcp200", "w1-burst", "w2-burst")
RATES = (16, 24, 32, 48, 64, 96)
FULL = QUICK + tuple(f"{name}-{case}" for name in PLACEMENTS
                     for case in [*(f"udp{rate}" for rate in RATES), "tcp-fixed", "tcp-sustained"]
                     if f"{name}-{case}" not in QUICK)
PRESSURE = tuple(f"{name}-{size}k" for name in PLACEMENTS for size in (4, 8))
CELLS = (*FULL, *PRESSURE, "little-burst")


def selection(value):
    names = []
    groups = {"quick": QUICK, "full": FULL, "pressure": PRESSURE, "little": ("little-udp24",)}
    for item in value.split(","):
        for name in groups.get(item, (item,)):
            if name not in CELLS or name in names:
                raise argparse.ArgumentTypeError("unknown or repeated cell: " + name)
            names.append(name)
    return names


def workload(name):
    placement, kind = name.split("-", 1)
    cell = dict(worker_cpu_ids=PLACEMENTS[placement], read_budget=16, cell_ms=3000,
                threads=4, flows_per_thread=16, warmup_ms=500, case_id=3)
    if kind == "burst":
        return "udp-burst", dict(cell, threads=1, cell_ms=1200, udp_fixed_source_port_base=24000)
    if kind == "tcp-fixed":
        return kind, dict(cell, cell_ms=10000)
    if kind in ("tcp200", "tcp-sustained"):
        return "tcp-new", dict(cell, offered_rate=200, cell_ms=3000 if kind == "tcp200" else 15000)
    cell.update(udp_fixed_source_port_base=24000, udp_fixed_source_port_stride=1, udp_burst_size=8)
    if kind in ("4k", "8k"):
        return "udp-fixed", dict(cell, offered_rate=24000, flows_per_thread=int(kind[0]) * 256,
                                 warmup_ms=100, cell_ms=10000)
    return "udp-fixed", dict(cell, offered_rate=int(kind[3:]) * 1000)


def arguments(parser, quick=False):
    parser.add_argument("--manifest", type=Path, required=True, help="frozen Root qualification manifest")
    parser.add_argument("--out-dir", type=Path, required=True, help="new directory for this artifact")
    parser.add_argument("--label", required=True, help="artifact name, e.g. MAX3")
    parser.set_defaults(quick=quick)
    parser.add_argument("--cells", type=selection, default="quick" if quick else "full",
                        help="comma-separated groups quick, little, full, pressure or cells: " + ", ".join(CELLS))
    parser.add_argument("--reverse", action="store_true", help="reverse selected order for the paired run")
    parser.add_argument("--expect-batch", choices=("on", "off"), default="off")
    parser.add_argument("--isolated-peer", action="store_true", help="own a private veth and peer at 10.251.99.2")


@contextmanager
def isolated_peer(manifest, output):
    """The device shell owns the route/link and reaps only its own child.
    Closing stdin also tears down the namespace on host-side exceptions.
    """
    if manifest["peer_host"] != "10.251.99.2":
        raise ValueError("--isolated-peer requires peer_host=10.251.99.2")
    device = root.quick.Device(manifest["serial"], output)
    helper = manifest["remote"] + "/socket-load"
    initial = device.state()
    if (initial.get("state") != "stopped" or initial.get("mayBeActive") != "false"
            or root.quick.digest(root.quick.SOURCE) != manifest["source_sha256"]
            or device.root("sha256sum " + shlex.quote(helper)).split()[0] != manifest["android_sha256"]):
        raise RuntimeError("stopped runtime and matching prepared helper required")
    server = shlex.join([helper, "server", manifest["peer_host"], str(manifest["peer_port"])])
    child = """set -e
        while ! ip link show mx4peer >/dev/null 2>&1; do sleep .05; done
        ip link set lo up
        ip addr add 10.251.99.2/30 dev mx4peer
        ip link set mx4peer up
        exec """ + server
    script = """set -e
        ! ip link show mx4host >/dev/null 2>&1 || exit 1
        ! ip link show mx4peer >/dev/null 2>&1 || exit 1
        ! ip rule show | grep -q 'to 10.251.99.2' || exit 1
        ! ip route show | grep -q '10.251.99.0/30' || exit 1
        rule=no; link=no; pid=
        cleanup() {
            set +e
            if [ "$rule" = yes ]; then ip rule del pref 100 to 10.251.99.2/32 lookup main; fi
            if [ "$link" = yes ]; then ip link del mx4host; fi
            if [ -n "$pid" ]; then
                if grep -q "^PPid:[[:space:]]*$$"'$' "/proc/$pid/status"; then kill -TERM "$pid"; fi
                wait "$pid"
            fi
        }
        trap cleanup EXIT
        trap 'exit 1' HUP INT TERM
        unshare -n sh -c """ + shlex.quote(child) + """ </dev/null &
        pid=$!
        echo "pid=$pid"
        current=$(readlink /proc/self/ns/net)
        attempts=0
        while [ "$(readlink /proc/$pid/ns/net)" = "$current" ]; do
            attempts=$((attempts+1))
            test "$attempts" -lt 100
            sleep .02
        done
        private=$(readlink /proc/$pid/ns/net)
        test "$private" != "$current"
        ip link add mx4host type veth peer name mx4peer
        link=yes
        ip link set mx4peer netns "$pid"
        ip addr add 10.251.99.1/30 dev mx4host
        ip link set mx4host up
        ip rule add pref 100 to 10.251.99.2/32 lookup main
        rule=yes
        read -r done || :
    """
    command = device.prefix + ["shell", "-T", "su", "-c", shlex.quote(script)]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, bufsize=0) as proc:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)

                def line():
                    if not selector.select(6):
                        raise TimeoutError("isolated peer startup timeout")
                    return proc.stdout.readline().decode().strip()

                match = re.fullmatch(r"pid=([1-9][0-9]*)", line())
                if not match or json.loads(line()).get("ready") is not True:
                    raise RuntimeError("isolated peer failed to bind")
            def query(config, identity, op="Q"):
                if proc.poll() is not None:
                    raise RuntimeError("isolated namespace exited")
                cmd = ["nsenter", "-t", match[1], "-n", "--", helper, "query", config["peer_host"],
                       str(config["peer_port"]), str(identity), op]
                return json.loads(device.root(shlex.join(cmd)))
            yield query
        finally:
            try:
                log, _ = proc.communicate(timeout=6)
            except subprocess.TimeoutExpired:
                proc.terminate()
                proc.wait(timeout=3)
                raise
            root.save(output, "peer-cleanup.txt", log.decode(errors="replace"))
            audit = device.root("ip link show && ip rule show", cleanup=True)
            if proc.returncode or re.search(r"mx4host|mx4peer|to 10\.251\.99\.2\b", audit):
                raise RuntimeError("isolated peer cleanup failed")


def run(args):
    def terminate(signum, frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, terminate)
    manifest = json.loads(args.manifest.read_text())
    root.manifest_check(manifest)
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", args.label):
        raise ValueError("use a simple artifact label")
    if "resource_identity" in manifest:
        raise ValueError("a single frozen resource_identity cannot describe the placement sweep")
    # Keep artifact/rule identity, but never inherit another workload's pacing.
    for key in ("offered_rate", "udp_fixed_source_port_base", "udp_fixed_source_port_stride", "udp_burst_size"):
        manifest.pop(key, None)
    if args.isolated_peer:
        manifest["transport"] = "max4-netns"
        for key in ("peer_control_host", "peer_control_port"):
            manifest.pop(key, None)
    cells = args.cells[::-1] if args.reverse else args.cells
    output = args.out_dir.resolve()
    output.mkdir(parents=True, exist_ok=False)
    start = time.monotonic()
    index = dict(schema="max4-v1", label=args.label, cells=cells, completed=[], status="INCOMPLETE",
                 apk_sha256=manifest["apk_sha256"], peer_cleanup=False)
    root.save(output, "campaign.json", index)
    peer = isolated_peer(manifest, output) if args.isolated_peer else nullcontext(root.query_peer)
    try:
        with peer as control:
            for name in cells:
                case, options = workload(name)
                path = output / (name + ".json")
                root.save(output, path.name, {**manifest, **options})
                print(f"{args.label}: {name}", flush=True)
                cell = argparse.Namespace(output=output / name, manifest=path, case=case, inspect=False,
                                          expect_batch=args.expect_batch, cell_ms=None)
                if root.run(cell, control):
                    # An overload in the extended sweep is itself evidence.
                    # Never proceed past a failed stop, identity or restoration.
                    result = json.loads((cell.output / "result.json").read_text())
                    if (args.quick or not result.get("placement_restored") or not result.get("rules_unchanged")
                            or not result.get("cleanup_stop_audit")
                            or result.get("final_runtime", {}).get("state") != "stopped"
                            or result["final_runtime"].get("mayBeActive") != "false"):
                        break
                    continue
                index["completed"].append(name)
                root.save(output, "campaign.json", index)
        index["peer_cleanup"] = True
        if index["completed"] == cells:
            index["status"] = "COMPLETE"
    finally:
        index["elapsed_seconds"] = time.monotonic() - start
        root.save(output, "campaign.json", index)
    return int(index["status"] != "COMPLETE")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    arguments(parser)
    raise SystemExit(run(parser.parse_args()))
