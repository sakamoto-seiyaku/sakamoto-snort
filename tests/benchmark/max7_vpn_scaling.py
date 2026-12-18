#!/usr/bin/env python3
"""One installed arm, paired with a stopped-VPN DIRECT control per placement."""
import argparse
from pathlib import Path
import signal
import time

import max6_vpn_campaign as campaign
import max6_vpn_report as report
from max5_vpn_report import require
from root_batch import save

CORE = ("1:2", "4:5", "1,2:4", "4,5:2", "1,2,3,4:5")
EXTENDED = ("1:4", "1:5", "4:2", "1,2,3:4", "1,2,3:5")
CAUSAL = [["F0-tcp1"], ["F1-tcp64", "F1-tcp1"], ["F2-tcp64", "F2-tcp1"]]
MODES = ("quick", "full", "tcp1-causal")


def predicted_owner(source, destination, n):
    """Select ports only. The actual owner must still be witnessed by CT.
    product_owner_assign: Pixel tun 10.111.0.2 < veth peer 10.251.99.2."""
    key = (bytes((2, 4, 6)) + bytes.fromhex("0a6f0002").rjust(16, b"\0")
           + bytes.fromhex(report.old.PEER_KEY) + source.to_bytes(2, "big")
           + destination.to_bytes(2, "big"))
    mask = (1 << 64) - 1
    h = 14695981039346656037 ^ 0x6f776e65722d3137
    for byte in key:
        h = ((h ^ byte) * 1099511628211) & mask
    for multiplier in (0xff51afd7ed558ccd, 0xc4ceb9fe1a85ec53):
        h = ((h ^ (h >> 33)) * multiplier) & mask
    return (h ^ (h >> 33)) % n


def schedule(mode, physical, bursts):
    require(mode in MODES and type(bursts) is int and bursts >= 1, "invalid schedule")
    if mode == "tcp1-causal":
        return CAUSAL
    groups = [["tcp1"], ["tcp64", "seq-tcp1", "seq-tcp64", "seq-tcp-new", "seq-udp-12k"],
              ["tcp-new"], ["tcp-new-multi"], ["udp-12k"], ["udp-24k"], ["udp-unpaced"]]
    if mode == "full":
        groups += [[name] for name in ("tcp-new-100", "tcp-new-200", "tcp-new-eof",
                                      "udp-8k", "udp-16k", "udp-32k", "udp-48k", "udp-64k",
                                      "churn-60", "churn-180")]
    if not physical:
        groups.append(["idle"])
    for repeat in range(bursts):
        for ms in ((1000, 3000, 10000, 30000) if mode == "full" else (1000,)):
            # The bidirectional UDP CT timeout is 30 s; HEV expires 5 s
            # earlier. A second 30 s sample cannot be a warm session.
            kinds = ("idle",) if ms == 30000 else ("idle", "warm")
            groups.append([f"{kind}-burst-{ms}.{repeat}" for kind in kinds])
    return groups


def canonical(name):
    if name.startswith(("F0-", "F1-", "F2-")):
        return name[3:]
    return name.split(".")[0]


def plan(mode, placement, base, physical=False, client_port=23000, owner=0, bursts=1):
    cpus, _ = report.placement(placement)
    require(0 <= owner < len(cpus) and 1024 <= client_port <= 65534, "invalid TCP1 owner/source")
    groups = schedule(mode, physical, bursts)
    specs = {}
    for group in groups:
        for name in group:
            case = canonical(name)
            spec = report.workload("tcp-new" if case == "tcp-new-multi" else case,
                                   "full" if mode == "full" else "quick")
            if case.endswith("tcp1"):
                spec["fixed_source_port_base"] = client_port
            if spec["case"] == "tcp-new":
                spec["dst_port_span"] = 8 if case == "tcp-new-multi" or case.startswith("churn-") else 1
            specs[name] = spec

    causal_ports = {}
    if mode == "tcp1-causal" and not physical:
        # Leave one fresh TCP64 destination between TCP1 phases. Constrain
        # the small probe separately so it can't move load across cores.
        candidates = [[] for _ in cpus]
        for port in range(base + 1, base + 64):
            if predicted_owner(client_port, port, len(cpus)) != owner:
                continue
            bucket = candidates[predicted_owner(client_port + 1, port, len(cpus))]
            if not bucket or port >= bucket[-1] + 2:
                bucket.append(port)
            if len(bucket) == 3:
                causal_ports = dict(zip(("F0-tcp1", "F1-tcp1", "F2-tcp1"), bucket))
                break
        require(causal_ports, "no matching owner/probe triple; change --port-base or --client-port")

    def choose(name, port):
        if name in causal_ports:
            return causal_ports[name]
        if not name.endswith("tcp1") or physical:
            return port
        while port < base + 64 and predicted_owner(client_port, port, len(cpus)) != owner:
            port += 1
        return port

    ports = report.port_plan(groups, base, specs=specs, select_tcp=choose)
    tcp, udp = 1, 64
    for name, spec in specs.items():
        offset = ports[name] - base
        if spec["case"].startswith("udp-"):
            udp = max(udp, offset + 64)
        else:
            tcp = max(tcp, offset + spec.get("dst_port_span", 1))
    require(tcp <= 64 and udp <= 1024, "peer listener capacity")
    return dict(groups=groups, specs=specs, ports=ports, tcp_ports=tcp, udp_ports=udp,
                owner=owner, client_port=client_port, bursts=bursts)


def drained(raw, n, generation):
    report.closing(raw, n, generation)
    fields = {"flow_stack.tcp_state": ("tcp_connecting", "tcp_established", "tcp_half_closed",
                                       "tcp_closing", *report.STATES),
              "flow_stack.pcb": ("tcp_pcb_live",), "flow_stack.work": ("closing_sessions",)}
    return all(report.number(row, key) == 0 for prefix, keys in fields.items()
               for row in report.indexed(raw, prefix, n) for key in keys)


def before_window(device, folder, index, runtime):
    generation, pid, _ = runtime
    if not pid or folder.name != "F2-tcp1":
        return
    n = len(report.placement(index["placement"])[0])
    start = time.monotonic()
    with (folder / "drain-history.txt").open("w") as out:
        while True:
            raw = campaign.retry_read(lambda: device.cli("vpn", ("show product flow-stack",)))
            elapsed = time.monotonic() - start
            out.write(f"\nelapsed_seconds={elapsed}\n{raw}\n")
            if drained(raw, n, generation):
                save(folder, "drained.txt", raw)
                return
            if elapsed >= 180:
                index["errors"][folder.name] = "transport did not drain in 180 s"
                return False
            time.sleep(1)


def run(args, profiler=None):
    places = args.cpu_placement or list(CORE + (EXTENDED if args.extended else ()))
    require(len(set(places)) == len(places), "duplicate topology")
    jobs = []
    for i, placement in enumerate(places):
        for physical in (True, False):
            base = args.port_base + (2 * i + int(not physical)) * 1024
            frozen = plan(args.mode, placement, base, physical, args.client_port, args.owner,
                          args.burst_samples)
            jobs.append((placement, physical, base, frozen))
    output = args.out_dir.resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema="max7-round-v1", label=args.label, placements=places, mode=args.mode,
                  profiled=profiler is not None, started_ns=time.time_ns(), arms=[], complete=False)
    save(output, "round.json", result)
    failed = False
    for placement, physical, base, frozen in jobs:
        path = placement.replace(":", "_") + ("/direct" if physical else "/vpn")
        arm = argparse.Namespace(manifest=args.manifest, out_dir=output / path, physical=physical,
                                 broker_timing=args.broker_timing,
                                 mode=args.mode, port_base=base, label=args.label, cpu_placement=placement)
        failed |= bool(campaign.run(arm, frozen, before_window, None if physical else profiler))
        result["arms"].append(path)
        save(output, "round.json", result)
    result.update(complete=True, finished_ns=time.time_ns())
    save(output, "round.json", result)
    return int(failed)


def arguments(parser):
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--label", required=True)
    parser.add_argument("--mode", choices=MODES, default="quick")
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--cpu-placement", action="append", help="repeat to select individual placements")
    selection.add_argument("--extended", action="store_true", help="add the five diagnostic placements")
    parser.add_argument("--owner", type=int, default=0, help="target download owner index")
    parser.add_argument("--client-port", type=int, default=23000, help="TCP1 source; probe uses the next port")
    parser.add_argument("--port-base", type=int, required=True, help="reserve 2048 ports per placement")
    parser.add_argument("--burst-samples", type=int, default=1, help="fresh generations per silence per arm")
    parser.add_argument("--broker-timing", action="store_true", help="temporarily enable Broker histograms")


def stop(signum, frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    arguments(parser)
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, stop)
    raise SystemExit(run(parser.parse_args()))
