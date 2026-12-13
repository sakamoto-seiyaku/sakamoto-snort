#!/usr/bin/env python3
"""Collect diagnostic MAX7 rounds or symbolize and compare them to an unprofiled control."""
import argparse
from collections import Counter, defaultdict
from contextlib import contextmanager
import json
from pathlib import Path
import re
import shlex
import signal
import subprocess
import sys

from max5_vpn_campaign import retry_read
from max5_vpn_report import read, require
import max7_vpn_limits as limits
import max7_vpn_scaling as scaling
from root_batch import save
from s308_profile import SDK, classify, kernel_group


@contextmanager
def record(device, remote, folder, index, runtime):
    """Bounded device jobs survive a lost adb reply. Only result reads retry."""
    _, pid, service = runtime
    duration = index["plan"]["specs"][folder.name]["requested_ms"] / 1000 + 2
    available = save(folder, "events.txt", device.inspect("/system/bin/simpleperf list", timeout=8))
    events = ["cpu-cycles", "instructions"]
    if re.search(r"(?m)^\s*cache-misses\b", available):
        events.append("cache-misses")
    jobs = {"vpp": (pid, ["-e", ",".join(events), "-f", "199", "--call-graph", "fp"]),
            "runtime": (service, ["-e", ",".join(events), "-f", "199", "--call-graph", "fp"]),
            "scheduler": (pid, ["-e", "cpu-clock", "-f", "199", "--trace-offcpu", "--call-graph", "fp"])}
    if "raw_syscalls:sys_enter" in available:
        jobs["syscalls"] = (pid, ["-e", "raw_syscalls:sys_enter", "-c", "127"])
    commands = []
    for key, (target, options) in jobs.items():
        cmd = shlex.join(["/system/bin/simpleperf", "record", "-p", str(target), "--duration",
                          str(duration), "--clockid", "monotonic", *options, "-o", key + ".data"])
        # The result descriptor is owned before the job starts. Even on
        # interruption no delayed shell can recreate a removed status file.
        commands.append(f"( {cmd}; echo $? >&3 ) 3>{key}.rc >{key}.log 2>&1 </dev/null &")
    save(folder, "profile.json", dict(events=events, jobs=jobs, duration=duration))
    files = " ".join(f"{key}.{suffix}" for key in jobs for suffix in ("data", "rc", "log"))
    try:
        device.root(f"cd {remote} || exit 1\n" + "\n".join(commands) + "\nsleep .35")
        yield
        for key in jobs:
            ready = device.inspect(f"""cd {remote} || exit 1
                n=0
                until [ -s {key}.rc ]; do
                  n=$((n+1)); test "$n" -lt 200 || exit 1; sleep .1
                done
                cat {key}.rc""", timeout=25)
            log = save(folder, key + ".log", device.read_file(f"{remote}/{key}.log"))
            require(ready.strip() == "0", f"{key} profiler failed: {log}")
            device.root(f"chmod 644 {remote}/{key}.data")
            retry_read(lambda: device.command("pull", f"{remote}/{key}.data", folder, timeout=120))
            require((folder / (key + ".data")).stat().st_size, "empty record: " + key)
    finally:
        device.root(f"cd {remote} && rm -f {files}", cleanup=True)


def symbols(executable, objects, addresses):
    """Only explicit recorded DSO paths are mapped; no basename guessing."""
    result = {}
    for dso, obj in objects.items():
        targets = sorted(addresses.get(dso, ()))
        if not targets:
            continue
        command = [str(executable), "--output-style=JSON", "--obj=" + str(obj)]
        output = subprocess.run(command, input="".join(f"{pc:#x}\n" for pc in targets),
                                capture_output=True, check=True, text=True)
        records = output.stdout.splitlines()
        require(len(records) == len(targets), "incomplete llvm-symbolizer output")
        for pc, line in zip(targets, records):
            item = json.loads(line)
            require(int(item["Address"], 0) == pc and "Error" not in item, "symbol address mismatch")
            result[dso, pc] = item["Symbol"]
    return result


def normalized(events, row, offcpu_ns, wakeups):
    cycles = events.get("cpu-cycles")
    delivered = row["delivered_bytes"]
    tcp = "completed" not in row and "delivered_packets" not in row
    segs = delivered / limits.report.MSS if tcp else None
    packets = row.get("delivered_packets")
    tracked = row["completed"] if row.get("tracked_cps") is not None else None
    units = segs or packets or tracked
    d = row["delta"]
    progress = d["flow_stack.tcp_receive.commits"] if tcp else units
    return dict(cycles_per_delivered_byte=limits.ratio(cycles, delivered),
                cycles_per_effective_tcp_segment=limits.ratio(cycles, segs),
                cycles_per_delivered_udp_datagram=limits.ratio(cycles, packets),
                cycles_per_tracked_connection=limits.ratio(cycles, tracked),
                syscalls_per_delivered_unit=limits.ratio(events.get("raw_syscalls:sys_enter"), units),
                copy_bytes_per_delivered_byte=(d["copy_bytes"] + d["flow_stack.copies.bytes"]) / delivered,
                wakeups_per_delivered_unit=limits.ratio(wakeups, units),
                off_cpu_ns_per_progress_event=limits.ratio(offcpu_ns, progress))


def events_with_ipc(values):
    return dict(values, ipc=limits.ratio(values.get("instructions"), values.get("cpu-cycles")))


def analyze(folder, row, control, factory, executable, objects, n):
    begin, end = row["start_ns"], row["end_ns"]
    cpu = row["cpu_seconds"]
    ticks = {t["tid"]: (name, t) for name, t in cpu["ticks"].items()}
    config = read(folder / "profile.json")
    meta = read(folder / "window.json")
    aggregate = defaultdict(Counter)
    dsos, leaves, threads = defaultdict(Counter), defaultdict(Counter), defaultdict(Counter)
    addresses, phase_cycles, off = defaultdict(set), Counter(), Counter()
    metadata = {}
    jobs = dict(config["jobs"], clock=config["jobs"]["scheduler"])
    phase_ns = Counter()
    for key, (pid, _) in jobs.items():
        require(pid == meta["service" if key == "runtime" else "pid"], "wrong profile PID")
        lib = factory()
        try:
            lib.SetRecordFile(str(folder / (("scheduler" if key == "clock" else key) + ".data")))
            info = lib.MetaInfo()
            metadata[key] = info.get("record_stat")
            require(not re.search(r"\blost\w*=[1-9]", metadata[key] or ""), "lost perf samples")
            if key in ("scheduler", "clock"):
                require(info.get("trace_offcpu") == "true", "missing scheduler trace")
                lib.SetTraceOffCpuMode("off-cpu" if key == "scheduler" else "on-cpu")
            while (s := lib.GetNextSample()) is not None:
                if s.pid != pid:
                    continue
                if key == "scheduler":
                    if s.tid in ticks:
                        off[s.tid] += max(0, min(end, s.time + s.period) - max(begin, s.time))
                    continue
                if not begin <= s.time < end:
                    continue
                event = lib.GetEventOfCurrentSample().name
                period = int(s.period)
                require(period > 0, "invalid sample period")
                if key == "runtime":
                    role = "runtime"
                else:
                    require(s.tid in ticks, "unknown VPP sample TID")
                    name = ticks[s.tid][0]
                    role = "io" if name == f"vpp_wk_{n}" else name.replace("vpp_wk_", "owner")
                process = "runtime" if key == "runtime" else "vpp"
                mode = "kernel" if s.in_kernel else "user"
                aggregate[process][event] += period
                threads[role, s.tid, s.thread_comm, mode][event] += period
                leaf = lib.GetSymbolOfCurrentSample()
                dso, pc, symbol = leaf.dso_name, int(leaf.vaddr_in_file), leaf.symbol_name
                dsos[process, mode, dso][event] += period
                leaves[role, s.tid, mode, dso, pc, symbol][event] += period
                if dso in objects:
                    addresses[dso].add(pc)
                if event in ("cpu-cycles", "cpu-clock") and process == "vpp":
                    chain = lib.GetCallChainOfCurrentSample()
                    frames = [(dso, symbol)] + [(chain.entries[i].symbol.dso_name,
                                                chain.entries[i].symbol.symbol_name) for i in range(chain.nr)]
                    bucket = phase_cycles if event == "cpu-cycles" else phase_ns
                    bucket[kernel_group(frames) or classify(frames)[0]] += period
        finally:
            lib.Close()
    require(all(v <= end - begin for v in off.values()), "overlapping scheduler samples")
    resolved = symbols(executable, objects, addresses)
    cross = {}
    for tid, (name, t) in ticks.items():
        values = {mode: sum(v["cpu-clock"] for (_, thread, _, domain), v in threads.items()
                            if domain == mode and thread == tid) for mode in ("kernel", "user")}
        cross[name] = dict(tid=tid, proc=t, proc_system_share=limits.ratio(t["stime"], t["utime"]+t["stime"]),
                           sampled_kernel_time_share=limits.ratio(values["kernel"], sum(values.values())),
                           off_cpu_ns=off.get(tid))
    wake = [v.get("se.statistics.nr_wakeups", v.get("nr_wakeups"))
            for v in row["scheduler"]["threads"].values()]
    costs = normalized(aggregate["vpp"], row, sum(off.values()) if off else None,
                       sum(wake) if None not in wake else None)
    d = row["delta"]
    tun = {}
    for direction, phase, packets, size in (("read", "tun_read", "captured", "tun.capture_io.read_bytes"),
                                           ("write", "tun_write_return", "tun.flow_stack.write_succeeded",
                                            "tun.write_size.bytes")):
        ns = phase_ns.get(phase)
        tun[direction] = dict(sampled_kernel_cpu_ns=ns, ns_per_packet=limits.ratio(ns, d.get(packets)),
                              ns_per_byte=limits.ratio(ns, d.get(size)))
    coverage = dict(vpp_pmu=all(aggregate["vpp"].get(e) for e in ("cpu-cycles", "instructions")) or None,
                    runtime_cycles=bool(aggregate["runtime"].get("cpu-cycles")) or None,
                    vpp_cpu_clock=bool(aggregate["vpp"].get("cpu-clock")) or None,
                    scheduler=bool(off) or None)
    return dict(validity="VALID", status=limits.verdict(coverage), coverage=coverage,
                scope="sample period estimates clipped to client CLOCK_MONOTONIC; /proc brackets",
                record_stats=metadata, processes={p: events_with_ipc(v) for p, v in aggregate.items()},
                runtime_proc=cpu["runtime_ticks"], cross_check=cross, costs=costs,
                scheduler=row["scheduler"], cpu_khz=row["cpu_khz"], phase_cycles=phase_cycles,
                phase_cpu_ns=phase_ns, tun=tun,
                profiled_over_control=limits.ratio(limits.rate(row), limits.rate(control)),
                threads=[dict(role=r, tid=t, comm=c, mode=m, events=events_with_ipc(v))
                         for (r, t, c, m), v in threads.items()],
                dsos=[dict(process=p, mode=m, dso=d, events=events_with_ipc(v))
                      for (p, m, d), v in dsos.items()],
                hotspots=[dict(role=r, tid=t, mode=m, dso=d, vaddr=pc, symbol=sym,
                               frames=resolved.get((d, pc)), events=v)
                          for (r, t, m, d, pc, sym), v in sorted(leaves.items(),
                              key=lambda item: -item[1]["cpu-cycles"])])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    scaling.arguments(sub.add_parser("capture"))
    replay = sub.add_parser("report")
    for arg in ("round", "control", "out-dir"):
        replay.add_argument("--" + arg, type=Path, required=True)
    replay.add_argument("--sdk", type=Path, default=SDK)
    replay.add_argument("--symbolizer", type=Path, default=Path("llvm-symbolizer"))
    replay.add_argument("--object", action="append", default=[], metavar="RECORDED_DSO=LOCAL_ELF")
    args = parser.parse_args()
    if args.action == "capture":
        for sig in (signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, scaling.stop)
        return scaling.run(args, record)
    sys.path.insert(0, str(args.sdk))
    from simpleperf_report_lib import ReportLib
    objects = dict(item.rsplit("=", 1) for item in args.object)
    args.out_dir.mkdir(parents=True, exist_ok=False)
    invalid = incomplete = False
    for placement in read(args.round / "round.json")["placements"]:
        run, control = [limits.load_pair(path, placement) for path in (args.round, args.control)]
        idx = run["index"]
        require(idx["profiled"] and not control["index"]["profiled"], "need unprofiled control")
        for k in ("apk_sha256", "serial", "build", "mode", "rules_sha256", "android_sha256", "mtu",
                  "broker_timing_property", "broker_parallel_property"):
            require(idx[k] == control["index"][k], "control mismatch: " + k)
        require(idx["plan"]["specs"] == control["index"]["plan"]["specs"]
                and idx["plan"]["owner"] == control["index"]["plan"]["owner"], "different workload")
        n = len(scaling.report.placement(placement)[0])
        for name, row in run["data"].items():
            if name == "idle":
                continue
            if name in run["errors"] or name in control["errors"]:
                invalid = True
                save(args.out_dir, placement.replace(":", "_") + "-" + name + ".json",
                     dict(validity="INVALID", sampled=run["errors"].get(name), control=control["errors"].get(name)))
                continue
            try:
                result = analyze(Path(run["path"]) / name, row, control["data"][name],
                                 ReportLib, args.symbolizer, objects, n)
                incomplete |= result["status"] == "OPEN"
            except limits.ERRORS as error:
                result = dict(validity="INVALID", status="FAIL", reason=str(error))
                invalid = True
            save(args.out_dir, placement.replace(":", "_") + "-" + name + ".json", result)
    return 1 if invalid else 2 if incomplete else 0


if __name__ == "__main__":
    raise SystemExit(main())
