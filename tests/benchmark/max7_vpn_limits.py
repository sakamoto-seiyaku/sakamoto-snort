#!/usr/bin/env python3
"""Replay MAX7 raw evidence. An absent observation is never a measured zero."""
import argparse
from collections import defaultdict
import json
import math
from pathlib import Path
import re
from statistics import median

import max6_vpn_report as report
import max7_vpn_scaling as scaling
from max5_vpn_report import count, number, read, require, p99
from pixel_quick import fields, rows

ERRORS = (ValueError, KeyError, RuntimeError, TypeError, ArithmeticError, OSError, IndexError)
ZERO = ("no_stamp", "no_buffer", "write_failed", "flow.runtime.capacity_misses",
        "tun.return_pressure.return_credit_sequence_exhausted", "tun.capture_pause.pause_next_slot_busy",
        "primary.status.owner_failures", "flow_stack.status.broker_rejected", "tun.status.errors")
FAULTS = ("SESSION_CAPACITY", "PCB_CAPACITY", "SOCKET_CAPACITY", "BROKER_SUBMIT",
          "BROKER_TIMEOUT", "PROTECT", "BIND", "AUTHORIZATION")


def verdict(checks):
    return "FAIL" if False in checks.values() else "OPEN" if None in checks.values() else "PASS"


def ratio(a, b):
    return a / b if a is not None and b else None


def scheduler(text):
    lines = text.splitlines()
    require(lines and lines.pop() == "END", "truncated scheduler read")
    tasks, residency = {}, {}
    current = policy = None
    it = iter(lines)
    for line in it:
        if line.startswith("tid="):
            tid = int(line[4:])
            require(tid not in tasks, "duplicate scheduler task")
            values = next(it, "").split()
            require(len(values) == 3, "missing schedstat")
            current = tasks[tid] = dict(zip(("run_ns", "runqueue_ns", "slices"), map(int, values)))
        elif line.startswith("freq="):
            policy = line[5:]
        elif ":" in line:
            key, value = map(str.strip, line.split(":", 1))
            require(current is not None and key not in current, "invalid scheduler field")
            current[key] = value if key == "Cpus_allowed_list" else int(value)
        else:
            khz, ticks = line.split()
            require(policy and khz.isdecimal(), "invalid frequency counter")
            residency[policy + ":" + khz] = int(ticks)
    return tasks, residency


def differences(a, b):
    require(a.keys() == b.keys(), "changed counter coverage")
    result = {k: b[k] - a[k] for k in a}
    require(all(v >= 0 for v in result.values()), "counter reset")
    return result


def scheduler_delta(before, after, ticks):
    (a, f0), (b, f1) = map(scheduler, (before, after))
    require(a.keys() == b.keys() == {r["tid"] for r in ticks.values()}, "scheduler TID mismatch")
    threads = {}
    for tid, start in a.items():
        affinity = start.pop("Cpus_allowed_list")
        require(affinity == b[tid].pop("Cpus_allowed_list"), "affinity changed")
        threads[str(tid)] = dict(differences(start, b[tid]), affinity=affinity)
    return dict(threads=threads, frequency_residency_ticks=differences(f0, f1) or None)


def broker_summary(text, generation, n):
    """Stop summaries describe a generation, not individual sequential cells."""
    result = {}
    for line in text.splitlines():
        match = re.search(r"s237 broker_(summary|timing|batches) (.*)", line)
        if not match:
            continue
        kind, data = match.groups()
        row = fields(data)
        if number(row, "generation") != generation:
            continue  # logcat may still hold an older process with the same PID
        owner = number(row, "owner")
        require(owner < n, "unexpected broker owner")
        target = result.setdefault(str(owner), {})
        if kind == "summary":
            target["java"] = {k: int(v) for k, v in row.items() if v.isdecimal()}
            for stage, body in re.findall(r"(\w+Ns)=\{([^}]+)\}", data):
                stats = fields(body.replace(",", " "))
                target[stage] = {k: number(stats, k) for k in
                                 ("count", "total", "p50", "p95", "p99", "max", "maxSession")}
        else:
            name = row.get("stage", kind)
            target[name] = {k: int(v) for k, v in row.items() if v.isdecimal()}
    return result


def tcp1_owners(cli, port, source, owner_count):
    found = {}
    for row in rows(cli, "flow.entry "):
        if row["protocol"] != "6":
            continue
        src, dst = ("a", "b") if row["origin_is_a"] == "1" else ("b", "a")
        if row["key_" + dst] != report.old.PEER_KEY or number(row, "port_" + dst) != port:
            continue
        local = number(row, "port_" + src)
        if local not in (source, source + 1):
            continue
        owner = number(row, "worker")
        require(local not in found and owner < owner_count and number(row, "reply_bytes") > 0
                and number(row, "uid") == report.old.UID, "ambiguous TCP1 tuple or UID")
        found[local] = owner
    require(len(found) == 2, "missing TCP1 download or latency probe")
    return found[source], found[source + 1]


def udp_chain(client, peer, d, cpu):
    """Endpoint counts exclude probes. Intermediate totals are global unless
    the producer supplies a payload-specific ledger. Keep signed differences."""
    sent, received = count(client, "packets"), count(peer, "udp_received_packets")
    offered = count(client, "offered_packets")
    unique = received - count(peer, "udp_duplicates")
    require(0 < unique <= sent <= offered and count(peer, "underlay_unique_tuples")
            == count(client, "input_unique_udp_tuples") == (16 if client["case"] == "udp-burst" else 64),
            "invalid UDP tuple/delivery ledger")
    admitted = d.get("primary.status.published")
    policy = d.get("tun.status.policy_accepted")
    if policy is None and admitted is not None:
        # Only a bound: unsupported paths and non-policy drops may intervene.
        policy = admitted - d["policy_drops"]
        require(policy >= 0, "policy drop count exceeds publications")
    stages = dict(offered=offered, client_syscall=sent, tun_captured=d["captured"],
                  primary_admitted=admitted, policy_accepted=policy,
                  hev_accepted=d["accepted_originals"], sent=d["flow_stack.udp_send.datagrams"],
                  peer_received=received, unique_delivered=unique)
    result, previous = {}, None
    for stage, value in stages.items():
        gap = previous - value if previous is not None and value is not None else None
        result[stage] = dict(count=value, gap=gap, cpu_us=ratio(cpu * 1e6, value))
        previous = value
    return dict(stages=result, scope="payload endpoints; mixed traffic TUN through UDP send",
                primary_rejected={k: d.get("primary.rejection." + k) for k in ("credit", "enqueue")},
                hev_rejected=d.get("rejected_originals"), packet_credit=d.get("failures", {}).get("PACKET_CREDIT"),
                policy_upper_bound="tun.status.policy_accepted" not in d,
                probes_sent=client.get("udp_probes_sent"), probes_received=peer.get("udp_probes_received"),
                exact_attribution="OPEN", pacing_missed=client.get("pacing_missed"))


def layers(row, direct):
    d = row["delta"]
    def direction(count_key, ns_key, bytes_key):
        packets, ns = d.get(count_key), d.get(ns_key)
        return dict(pps=ratio(packets, row["seconds"]), ns_per_packet=ratio(ns, packets),
                    ns_per_byte=ratio(ns, d.get(bytes_key)))
    def subset(prefixes):
        return {k: v for k, v in d.items() if k.startswith(prefixes)}
    return dict(P0_direct=direct,
                P1_tun=dict(read=direction("captured", "tun.capture_io.read_ns", "tun.capture_io.read_bytes"),
                            write=direction("tun.flow_stack.write_succeeded", "tun.write_size.write_ns",
                                            "tun.write_size.bytes"),
                            capture_callback_ns=d["tun.capture_io.callback_ns"]),
                P2_graph=subset(("primary.", "flow.", "tun.status.", "batch.")),
                P3_transport=subset(("flow_stack.tcp", "flow_stack.udp", "flow_stack.step",
                                     "flow_stack.turn", "flow_stack.driver")),
                P4_socket=dict(counters=subset(("flow_stack.status.", "flow_stack.broker")),
                               phases={k: v for k, v in row.items() if k.startswith(("tcp_connect", "tcp_echo"))},
                               eof=row.get("eof"), states=row.get("ct_states"), closing=row.get("closing")),
                P5_product={k: row[k] for k in ("mbps", "pps", "tracked_cps", "delivery", "p50_upper_us",
                                                "p99_upper_us", "vpp_s_gib") if k in row})


def gates(name, row):
    d = row["delta"]
    checks = {k: d[k] == 0 if k in d else None for k in ZERO}
    checks.update({k: d["failures"][k] == 0 if k in d["failures"] else None for k in FAULTS})
    for key in ("stale_accepted", "policy_bypass", "ct_bypass", "svi_bypass"):
        values = [v for k, v in d.items() if k.endswith("." + key)]
        checks[key] = not any(values) if values else None
    case = scaling.canonical(name).removeprefix("seq-")
    if case == "idle":
        checks.update(idle_cpu=row["idle_cpu_pct"] <= .2, duration=True if row["cpu_interval_s"] >= 60 else None)
        return checks
    checks["payload"] = row["payload_corruption"] == 0 and not row.get("duplicates", 0)
    if "miss_rate" in row:
        checks["pacing"] = row["miss_rate"] <= .01
    if case.startswith("tcp") or case.startswith("churn"):
        checks["errors"] = row["errors"] == 0
        for key, limit in (("p50_upper_us", None if case == "tcp1" else 20000 if case == "tcp64" else 30000),
                           ("p99_upper_us", 8000 if case == "tcp1" else 300000 if case == "tcp64" else 150000)):
            if limit:
                checks[key] = row[key] is not None and row[key] <= limit
        if case in ("tcp1", "tcp64"):
            checks["timeouts"] = row["timeouts"] == 0
            checks["credit"] = (d["no_credit"] == 0 if case == "tcp1" else
                                row["credit_rate"] is not None and row["credit_rate"] < .001)
            checks["drops"] = d["runtime_drops"] == 0 if case == "tcp1" else row["drop_rate"] <= .01
        else:
            checks.update(tracked=row["tracked_cps"] is not None, closing_excess=row["closing_excess"] == 0,
                          timeout_rate=row["timeout_rate"] <= .01)
            cancelled = row["cancelled_at_deadline"]
            checks["deadline_tail"] = (False if (row["max_cancel_age_ns"] or 0) > 150000000
                                       else None if cancelled else True)
            if case == "tcp-new-eof":
                checks["eof"] = (row["attempts"] == row["completed"] == row["eof"]["seen"] == 1000
                                 and row["ct_states"] == {"9/9": 1000}
                                 and not any(o["tcp_last_ack"] for o in row["closing"]["drain"]))
            if case.startswith("churn-"):
                history = [sum(o["tcp_detached"] + o["tcp_last_ack"] for o in owners)
                           for owners in row["closing"].values()]
                checks["retirement"] = False if all(x < y for x, y in zip(history, history[1:-1])) else (
                    True if history[-1] <= history[0] else None)
    elif "burst" in case:
        checks["burst"] = row["latency_samples"] == row["delivered_packets"] == 16 and not row["errors"]
        requests = d["flow_stack.status.broker_requests"]
        checks["authorization"] = requests == 0 if case.startswith("warm") else requests >= 16
    elif case in ("udp-12k", "udp-24k"):
        checks["delivery"] = row["delivery"] >= (.995 if case == "udp-12k" else .99)
        checks["packet_credit"] = d["failures"].get("PACKET_CREDIT") == 0
    return checks


def rate(row):
    if "completed" in row:
        return row.get("tracked_cps", row["cps"])
    return row.get("pps", row.get("mbps"))


def enrich(folder, idx, row, direct):
    name = folder.name
    def pair(key):
        return [(folder / f"{side}-{key}.txt").read_text(errors="replace") for side in ("before", "after")]
    spec = idx["plan"]["specs"][name]
    meta = read(folder / "window.json")
    cpus, io = report.placement(idx["placement"])
    ticks = row["cpu_seconds"]["ticks"]
    sched = scheduler_delta(*pair("scheduler"), ticks)
    for i, cpu in enumerate([*cpus, io]):
        tid = ticks[f"vpp_wk_{i}"]["tid"]
        require(sched["threads"][str(tid)]["affinity"] == str(cpu), "worker affinity")
    d = row["delta"]
    row.update(scheduler=sched, generation=meta["generation"], service_memory=list(map(report.old.memory,
               pair("runtime-smaps"))), checks=gates(name, row))
    if name == "idle":
        values = [t.get("se.statistics.nr_wakeups", t.get("nr_wakeups")) for t in sched["threads"].values()]
        row["wakeups_per_s"] = None if None in values else sum(values) / row["cpu_interval_s"]
        row["idle_power_mw"] = None
        a, b = row["battery"]
        if (row["cpu_interval_s"] >= 60 and a.get("status") == b.get("status") == "Discharging"
                and "energy_now" in a and "energy_now" in b):
            # power_supply energy_now is in µWh. Charging or an unresolved
            # counter step cannot establish idle consumption.
            consumed = int(a["energy_now"]) - int(b["energy_now"])
            duration = float(b["energy_uptime"]) - float(a["energy_uptime"])
            if consumed > 0 and duration >= 60:
                row["idle_power_mw"] = consumed * 3.6 / duration
        return
    client, peer = [read(folder / f"{k}.json") for k in ("client", "peer")]
    row.update(start_ns=client["start_monotonic_ns"], end_ns=client["end_monotonic_ns"])
    row["layers"] = layers(row, dict(rate=rate(direct), seconds=direct["seconds"],
                                     ratio=ratio(rate(row), rate(direct)), peer_cpu_s=direct["peer_s"],
                                     generator_cpu_s=direct["generator_s"], cpu_khz=direct["cpu_khz"]))
    if name.endswith("tcp1"):
        before, after = pair("cli")
        source = spec["fixed_source_port_base"]
        owner, probe = tcp1_owners(after, meta["port"], source, len(cpus))
        require(owner == idx["plan"]["owner"], "download moved to another owner")
        values = d["owners"][owner]
        require(values["flow_stack.tcp_receive.bytes"] >= row["delivered_bytes"], "missing download commits")
        series = client["timeseries_100ms"]
        require(len(series) == math.ceil(spec["requested_ms"] / 100) and sum(series) == row["delivered_bytes"]
                and all(type(v) is int and v >= 0 for v in series), "invalid TCP1 series")
        require(client["zero_progress_ms_per_second"] == [
            100 * series[i:i+10].count(0) for i in range(0, len(series), 10)]
            and 0 <= client["max_stall_ms"] <= spec["requested_ms"], "invalid TCP1 stall ledger")
        if name == "F2-tcp1":
            require(all(scaling.drained(text, len(cpus), meta["generation"]) for text in
                        ((folder / "drained.txt").read_text(), before)), "F2 transport not empty")
        row["tcp1"] = dict(owner=owner, core=cpus[owner], probe_owner=probe, probe_core=cpus[probe],
                           source=source, series_bytes=series, max_stall_ms=client["max_stall_ms"],
                           zero_ms=client["zero_progress_ms_per_second"], inner=client["tcp_info"],
                           outer_sender=peer["tcp_info"], owner_delta=values,
                           residual=d["gauges"]["flow_stack.tcp_state"])
        row["tcp1"]["owner_scheduler"] = sched["threads"][str(ticks[f"vpp_wk_{owner}"]["tid"])]
    elif spec["case"].startswith("udp-"):
        row["loss"] = udp_chain(client, peer, d, row["cpu_seconds"]["vpp"])


def load_arm(path):
    idx = read(path / "campaign.json")
    frozen = idx["plan"]
    plan = scaling.plan(idx["mode"], idx["placement"], idx["base"], idx["physical"],
                        frozen["client_port"], frozen["owner"], frozen["bursts"])
    return report.collect(path, plan)


def load_pair(path, placement):
    report.placement(placement)
    base = path / placement.replace(":", "_")
    direct, vpn = [load_arm(base / k) for k in ("direct", "vpn")]
    a, b = direct["index"], vpn["index"]
    require(a["physical"] and not b["physical"] and a["placement"] == b["placement"] == placement
            and a["finished_ns"] <= b["started_ns"] and b["base"] == a["base"] + 1024,
            "unpaired physical reference")
    for key in ("label", "build", "serial", "boot_id", "apk_sha256", "android_sha256", "rules_sha256",
                "mode", "clock_ticks", "mtu"):
        require(a[key] and a[key] == b[key], "DIRECT mismatch: " + key)
    require(a["plan"]["specs"] == {k: v for k, v in b["plan"]["specs"].items() if k != "idle"}
            and not a["profiled"], "DIRECT workload mismatch")
    vpn["direct_path"] = direct["path"]
    vpn["broker_by_generation"] = {}
    for group in b["plan"]["groups"]:
        first = base / "vpn" / group[0]
        gen = int(read(first / "runtime.json")["generation"])
        logs = "\n".join((first / f).read_text(errors="replace") for f in ("broker-stop.txt", "native-stop.txt"))
        broker = broker_summary(logs, gen, len(report.placement(placement)[0]))
        vpn["broker_by_generation"][gen] = broker
        for name in group:
            try:
                require(name not in vpn["errors"], vpn["errors"].get(name, "invalid window"))
                row = vpn["data"][name]
                if name != "idle":
                    require(name not in direct["errors"], direct["errors"].get(name, "invalid DIRECT"))
                    reference = direct["data"][name]
                    require(reference["payload_corruption"] == 0 and not reference.get("duplicates", 0),
                            "corrupt DIRECT reference")
                    scheduler_delta(*[(base / "direct" / name / (side + "-scheduler.txt")).read_text()
                                      for side in ("before", "after")], {"peer": reference["peer_ticks"]})
                enrich(base / "vpn" / name, b, row, direct["data"].get(name))
                if b.get("broker_timing_property") == "D":
                    row["checks"]["broker_timing"] = True if (
                        len(broker) == len(report.placement(placement)[0]) and
                        all({"protectNs", "bindSocketNs", "enqueueNs", "receiveBatchNs", "roundTripNs"}
                            <= v.keys() for v in broker.values())) else None
                if any(r.get("java", {}).get("rejected") for r in broker.values()):
                    row["checks"]["broker_generation"] = False
                row.update(validity="VALID", status=verdict(row["checks"]))
            except ERRORS as error:
                vpn["errors"][name] = str(error)
                vpn["data"][name] = dict(validity="INVALID", status="FAIL", reason=str(error))
    return vpn


def paired(left, right):
    """Distribution-free paired median interval; show attained coverage,
    including the sub-95% envelope possible with only five observations."""
    if not left or len(left) != len(right) or None in left + right:
        return None
    diff = sorted(y - x for x, y in zip(left, right))
    n = len(diff)
    result = dict(median_delta=median(diff), pairs=n, confidence_interval=None)
    if all(x > 0 for x in left):
        result["median_fraction"] = median(y / x - 1 for x, y in zip(left, right))
    if n >= 2:
        tail, k = 1, 0
        while k + 1 < n // 2 and 40 * (tail + math.comb(n, k + 1)) <= 2 ** n:
            k += 1
            tail += math.comb(n, k)
        result["confidence_interval"] = dict(low=diff[k], high=diff[-k-1],
                                             coverage=1 - 2 * tail / (2 ** n))
    return result


def compare_window(name, left, right):
    invalid = [r["reason"] for r in left + right if r["validity"] != "VALID"]
    if invalid:
        return dict(validity="INVALID", status="FAIL", errors=invalid)
    checks = {}
    for key in set().union(*(r["checks"] for r in right)):
        values = [r["checks"].get(key) for r in right]
        checks[key] = False if False in values else None if None in values else True
    metrics = {}
    case = scaling.canonical(name).removeprefix("seq-")
    for key, getter in (("throughput", rate), ("service_cost_s_gib", lambda r: r.get("vpp_s_gib")),
                        ("delivery", lambda r: r.get("delivery", r.get("completion"))),
                        ("latency_us", lambda r: r.get("p99_upper_us"))):
        a, b = [list(map(getter, side)) for side in (left, right)]
        metrics[key] = None if None in b else dict(median=median(b), worst=(min if key in
            ("throughput", "delivery") else max)(b), paired=paired(a, b))

    def relative(key, factor=1.05, slack=0):
        if not left or any(r.get(key) is None for r in left + right):
            return None
        return all(y[key] <= x[key] * factor + slack for x, y in zip(left, right))

    if case == "idle":
        checks.update(rss=relative("rss_mib", 1, 2), pss=relative("pss_mib", 1, 2),
                      wakeups=relative("wakeups_per_s"), idle_energy=relative("idle_power_mw"))
    if case == "churn-180":
        floors = [r["rss_floor_mib_per_15s"] for r in right]
        checks["memory_drift"] = (False if any(len(v) >= 8 and all(x < y for x, y in zip(v, v[1:]))
                                               for v in floors) else None)
    if left and all("battery" in r for r in left + right):
        readings = [b for r in left + right for b in r["battery"]]
        if all("temperature" in b for b in readings):
            metrics["battery_temperature_delta_tenths_c"] = paired(
                [int(r["battery"][0]["temperature"]) for r in left],
                [int(r["battery"][0]["temperature"]) for r in right])
        checks["thermal_status"] = (True if all(b.get("Thermal Status") == "0" for b in readings)
                                    else None)
    if case == "tcp64":
        checks["memory"] = relative("sampled_peak_mib")
    if case in ("tcp1", "tcp64"):
        checks["probe_coverage"] = True if left and all(
            sum(r["latency_samples"] for r in side) >= 1000 for side in (left, right)) else None
    if "miss_rate" in right[0]:
        checks["paced_cost"] = relative("vpp_s_gib", 1.03)
        if any(r["miss_rate"] > .01 for r in left):
            checks["baseline_pacing"] = False
    if case == "udp-unpaced":
        credits = [[r["delta"]["failures"].get("PACKET_CREDIT") for r in side] for side in (left, right)]
        change = paired(*credits)
        metrics["packet_credit"] = change
        interval = change and change["confidence_interval"]
        checks["credit_reduction"] = (True if all(v == 0 for v in credits[1]) else
            None if not interval or interval["coverage"] < .90 else interval["high"] < 0)
        # A lower rejection count alone can simply mean less work offered.
        for key in ("throughput", "delivery", "service_cost_s_gib"):
            change = metrics[key] and metrics[key]["paired"]
            checks["no_regression_" + key] = (None if not change else
                change["median_delta"] <= 0 if key == "service_cost_s_gib" else change["median_delta"] >= 0)
    if "burst" in case:
        checks["burst_samples"] = True if min(len(left), len(right)) >= 100 else None
        for key in ("first_us", "last_us"):
            x, y = [p99([r[key] for r in side]) if side else None for side in (left, right)]
            metrics["burst_p99_" + key] = dict(baseline=x, candidate=y, samples=len(right))
            checks["burst_p99_" + key] = y <= 1.05 * x if checks["burst_samples"] else None
    pressure = [{k: d[k] for k in ("failures", "no_credit", "runtime_drops",
                 "tun.capture_pause.pause_next_slot_busy", "primary.rejection.credit",
                 "primary.rejection.enqueue") if k in d} for d in (r["delta"] for r in right)]
    return dict(validity="VALID", status=verdict(checks), checks=checks, metrics=metrics,
                bottleneck_thread=[r.get("cost", {}).get("busiest") for r in right],
                resource_pressure=pressure)


def causal(run):
    data = run["data"]
    if any(data[k]["validity"] != "VALID" for group in scaling.CAUSAL for k in group):
        return dict(validity="INVALID", status="FAIL")
    cold, immediate, drained = [data[f"F{i}-tcp1"] for i in range(3)]
    def gap(i):
        pre, post = data[f"F{i}-tcp64"], data[f"F{i}-tcp1"]
        require(pre["generation"] == post["generation"] and post["start_ns"] > pre["end_ns"],
                "causal generation/order")
        return (post["start_ns"] - pre["end_ns"]) / 1e6
    probes = [r["tcp1"]["probe_owner"] for r in (cold, immediate, drained)]
    require(len(set(probes)) == 1, "causal probe owner changed")
    residual = sum(o["tcp_half_closed"] for o in immediate["tcp1"]["residual"][0])
    pressure = [r["delta"]["no_credit"] + r["delta"]["tun.capture_pause.pause_next_slot_busy"]
                + r["delta"]["tun.capture_pause.pause_pending_full"] for r in (cold, immediate, drained)]
    return dict(validity="VALID", status="FAIL" if any(r["status"] == "FAIL" for r in
                (cold, immediate, drained)) else "OPEN", previous_to_start_ms=[gap(1), gap(2)],
                f1_half_closed=residual, probe_owners=probes, pressure_events=pressure,
                pending_or_credit_explains_f1="EXCLUDED" if pressure[1] == 0 else "OPEN",
                residual_pattern=(residual > 0 and immediate["mbps"] < min(cold["mbps"], drained["mbps"])),
                f1_minus_f0_mbps=immediate["mbps"]-cold["mbps"],
                f2_minus_f1_mbps=drained["mbps"]-immediate["mbps"])


def causal_contrast(runs):
    """Test the direction of both changes, not a single best window.
    Residual association is not a causal claim about an individual PCB."""
    observations = [causal(run) for run in runs]
    if any(r["validity"] != "VALID" for r in observations):
        return dict(validity="INVALID", status="FAIL", observations=observations)
    contrasts = {}
    for metric, direction in (("f1_minus_f0_mbps", -1), ("f2_minus_f1_mbps", 1)):
        values = [r[metric] for r in observations]
        contrasts[metric] = paired([0] * len(values), values)
        interval = contrasts[metric]["confidence_interval"]
        supported = None
        if interval and interval["coverage"] >= .90:
            low, high = sorted([direction * interval[k] for k in ("low", "high")])
            supported = True if low > 0 else False if high <= 0 else None
        contrasts[metric]["direction"] = supported
    checks = {k: v["direction"] for k, v in contrasts.items()}
    checks["half_closed_present"] = all(r["f1_half_closed"] > 0 for r in observations)
    checks["capacity_excluded"] = True if all(not r["pressure_events"][1] for r in observations) else None
    return dict(validity="VALID", status=verdict(checks), hypothesis="F1 slower, F2 recovers with drain",
                checks=checks, contrasts=contrasts, observations=observations)


def compare(baselines, candidates):
    require(candidates and (not baselines or len(baselines) == len(candidates)), "unpaired round")
    paths = baselines + candidates
    rounds = [read(path / "round.json") for path in paths]
    first = rounds[0]
    require(first["placements"] and len(set(first["placements"])) == len(first["placements"]), "topology coverage")
    for r in rounds:
        require(r["schema"] == "max7-round-v1" and r["complete"] and r["placements"] == first["placements"]
                and r["mode"] == first["mode"] and not r["profiled"], "mixed or incomplete rounds")
        require(r["arms"] == [p.replace(":", "_") + "/" + arm for p in r["placements"]
                              for arm in ("direct", "vpn")], "round missing a paired arm")
        for placement in r["placements"]:
            report.placement(placement)
    split = len(baselines)
    order = sorted((r["started_ns"], r["finished_ns"], "A" if i < split else "B")
                   for i, r in enumerate(rounds))
    require(all(x[1] < y[0] for x, y in zip(order, order[1:])), "overlapping or reused rounds")
    tags = "".join(t[2] for t in order)
    checks = dict(alternating=True if split >= 5 and tags in
                  [(s * split)[:len(tags)] for s in ("ABBA", "BAAB")] else None,
                  full=True if first["mode"] == "full" and set(scaling.CORE) <= set(first["placements"]) else None,
                  thermal_parity=None, extended_idle_energy=None, long_memory_drift=None)
    result = dict(order=tags, pairs=split, checks=checks, placements={})
    for placement in first["placements"]:
        runs = [load_pair(path, placement) for path in paths]
        indices = [run["index"] for run in runs]
        for idx, manifest in zip(indices, rounds):
            require(idx["mode"] == manifest["mode"] and idx["label"] == manifest["label"]
                    and manifest["started_ns"] <= idx["started_ns"] < idx["finished_ns"] <= manifest["finished_ns"]
                    and not idx["profiled"], "round identity mismatch")
            for key in ("serial", "build", "rules_sha256", "android_sha256", "clock_ticks", "mtu",
                        "broker_timing_property"):
                require(idx[key] == indices[0][key], "unmatched " + key)
            for key in ("groups", "specs", "owner"):
                require(idx["plan"][key] == indices[0]["plan"][key], "unmatched " + key)
        for side in (indices[:split], indices[split:]):
            require([r["started_ns"] for r in side] == sorted(r["started_ns"] for r in side)
                    and len({r["apk_sha256"] for r in side}) <= 1, "arm order or APK changed")
        if split:
            require(indices[0]["apk_sha256"] != indices[-1]["apk_sha256"], "identical arms")
            require(all(abs(a["base"]-b["base"]) >= 2048 for a, b in zip(indices, indices[split:])),
                    "reused A/B destinations")
        cells = defaultdict(list)
        for name in indices[0]["windows"]:
            cells[name.split(".")[0]].append(name)
        windows = {}
        for case, names in cells.items():
            sides = [[run["data"][k] for run in side for k in names]
                     for side in (runs[:split], runs[split:])]
            windows[case] = compare_window(case, *sides)
            window = windows[case]
            if "burst" in case and window["validity"] == "VALID":
                reference = split and indices[0]["label"].lower().startswith("max5v2")
                if not reference:
                    window["checks"]["matched_max5v2"] = None
                    window["status"] = verdict(window["checks"])
                if case.endswith("-1000"):
                    first_us, last_us = (7820, 15520) if case.startswith("warm") else (23020, 67790)
                    window["reference_us"] = dict(first=first_us, last=last_us)
        entry = dict(windows=windows, runs=runs)
        if first["mode"] == "tcp1-causal":
            entry["causal"] = {"candidate": causal_contrast(runs[split:])}
            if split:
                entry["causal"]["baseline"] = causal_contrast(runs[:split])
        result["placements"][placement] = entry
    states = [w["status"] for entry in result["placements"].values() for w in entry["windows"].values()]
    result["validity"] = "INVALID" if any(r["errors"] for p in result["placements"].values()
                                            for r in p["runs"]) else "VALID"
    result["status"] = ("FAIL" if "FAIL" in states or result["validity"] == "INVALID"
                        else "OPEN" if "OPEN" in states else verdict(checks))
    return result


def summary(result):
    lines = ["# MAX7 · " + result["status"], "", "Order: " + result["order"],
             "", "|Placement|Window|Evidence|Gates|Median|Worst|Paired Δ|", "|---|---|---|---|---:|---:|---:|"]
    for placement, entry in result["placements"].items():
        for name, row in entry["windows"].items():
            stats = row.get("metrics", {}).get("throughput") or {}
            change = stats.get("paired") or {}
            lines.append("|" + "|".join(map(report.fmt, (placement, name, row["validity"], row["status"],
                         stats.get("median"), stats.get("worst"), change.get("median_delta")))) + "|")
    lines += ["", "TCP Mbps · UDP unique datagrams/s · TCP-new tracked echoes/s. Δ = B − A.",
              "DIRECT is a different physical path. Projections are not measured rates.",
              "", "Raw input paths and all gates: limits.json.",
              "", "## Track D · tests/benchmark", "",
              "Modified: socket_load.c, max6_vpn_campaign.py, max6_vpn_report.py, test_max6_vpn_report.py, README.md.",
              "Added: max7_vpn_scaling.py, max7_vpn_profile.py, max7_vpn_limits.py, test_max7_vpn_limits.py.",
              "", "```sh",
              "rtk proxy python3 -B tests/benchmark/max7_vpn_scaling.py --manifest MANIFEST --label ARM "
              "--port-base 8000 --mode quick --out-dir ROUND",
              "rtk proxy python3 -B tests/benchmark/max7_vpn_scaling.py --manifest MANIFEST --label ARM "
              "--port-base 19000 --mode tcp1-causal --cpu-placement 4:5 --out-dir CAUSAL",
              "rtk proxy python3 -B tests/benchmark/max7_vpn_profile.py capture --manifest MANIFEST "
              "--label ARM --port-base 32000 --out-dir PROFILE",
              "rtk proxy python3 -B tests/benchmark/max7_vpn_profile.py report --round PROFILE "
              "--control ROUND --out-dir HOTSPOTS",
              "rtk proxy python3 -B tests/benchmark/max7_vpn_limits.py --candidate ROUND --out-dir NEW",
              "```"]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, action="append", default=[])
    parser.add_argument("--candidate", type=Path, action="append", required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = compare(args.baseline, args.candidate)
    except ERRORS as error:
        result = dict(validity="INVALID", status="FAIL", error=str(error), placements={}, order="")
    args.out_dir.mkdir(parents=True, exist_ok=False)
    (args.out_dir / "limits.json").write_text(json.dumps(result, indent=2, allow_nan=False) + "\n")
    (args.out_dir / "summary.md").write_text(summary(result) + result.get("error", ""))
    print(result["status"], args.out_dir)
    return {"PASS": 0, "FAIL": 1, "OPEN": 2}[result["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
