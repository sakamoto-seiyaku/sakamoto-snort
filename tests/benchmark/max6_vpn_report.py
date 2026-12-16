#!/usr/bin/env python3
"""Recompute MAX6 windows. Supply --candidate B [--baseline A] [--physical direct]."""
import argparse
from collections import Counter
import json
import math
from pathlib import Path
import re
from statistics import median

import max5_vpn_report as old
from max5_vpn_report import count, delta, number, read, require, verify_rules
import pixel_quick as quick

COLD = ("tcp64", "tcp1", "tcp-new", "udp-12k", "udp-24k", "udp-unpaced")
CLOSE = ("tcp-new-100", "tcp-new-eof")
MSS = 9940


def placement(value):
    require(re.fullmatch(r"[1-5](?:,[1-5])*:[1-5]", value), "reserve CPUs 0/6/7 for main/client/peer")
    owners, io = value.split(":")
    cpus = list(map(int, owners.split(",")))
    require(len(set(cpus + [int(io)])) == len(cpus) + 1, "overlapping placement")
    return cpus, int(io)


def groups(mode, physical=False):
    require(mode in ("quick", "full", "close"), "unknown mode")
    if mode == "close":
        return [(name,) for name in CLOSE]
    if physical:
        return [(name,) for name in COLD]
    if mode == "full":
        return old.groups(mode) + [("tcp-new-eof",), ("churn-60",), ("churn-180",)]
    return [(name,) for name in COLD] + [old.SEQUENCE, ("idle",), ("idle-burst", "warm-burst")]


def workload(name, mode):
    case = name.removeprefix("seq-")
    if case.startswith("churn-"):
        spec = old.workload("tcp-new", "full")
        spec["requested_ms"] = int(case.split("-")[1]) * 1000
    elif case == "tcp-new-eof":
        spec = old.workload("tcp-new-100", mode)
    else:
        spec = old.workload(name, mode)
    if mode == "quick" and case in COLD:
        spec["requested_ms"] = 4000
    elif case == "tcp-new":
        # At 1500 CPS, even five seconds nearly fills 8192 tracked entries.
        # Sustained pressure is a different cell, never a bypass denominator.
        spec["requested_ms"] = 5000
    if spec["case"] == "tcp-new":
        spec["tcp_wait_eof"] = case == "tcp-new-eof"
    return spec


def port_plan(schedule, base, *, specs=None, select_tcp=None):
    require(type(base) is int and 1024 <= base <= 65472, "invalid destination block")
    ports, next_tcp, udp = {}, base, {}
    for group in schedule:
        for name in group:
            case = name.removeprefix("seq-")
            spec = specs[name] if specs else {}
            case = spec.get("case", case)
            require(name not in ports, "duplicate window")
            if case.startswith(("tcp", "churn-")):
                next_tcp += 1
                if select_tcp:
                    selected = select_tcp(name, next_tcp)
                    require(selected >= next_tcp, "reused TCP port")
                    next_tcp = selected
                ports[name] = next_tcp
                next_tcp += spec.get("dst_port_span", 1) - 1
            elif specs and case.startswith("udp-"):
                # Only a cold/warm pair (and repetitions of that same
                # silence in fresh generations) deliberately reuses tuples.
                cell = spec.get("silence_ms", name)
                ports[name] = udp.setdefault(cell, base + 64 * len(udp))
                require(ports[name] <= 65472, "UDP block overflows")
            else:
                ports[name] = base
    require(next_tcp < base + 64, "too many TCP destinations")
    return ports


def verify_direct(text):
    require(not re.search(r"lookup tun\d+\b", text) and
            re.findall(r"^(\d+):\s+.*?\bto 10\.251\.99\.2(?:/32)?\s+lookup main\b", text, re.M)
            == ["14000"], "direct route not isolated")


# Only monotonic fields are subtracted. Preserve both endpoint readings of
# gauges, configuration, high-water marks and TCP states for each owner.
OPTIONAL_ROWS = {
    "tun.return_watermarks": "",
    "primary.admission": "published rejected_credit rejected_enqueue",
    "primary.pressure": "",
    "flow_stack.tcp_close": "",
    "flow_stack.turn_timing": "queue_ns broker_ns hev_step_ns local_tcp_ns return_flush_ns sparse_turns broker_budget_hits",
    "flow_stack.step_activity": "udp_drain_step_ns tcp_progress_step_ns mixed_step_ns other_step_ns",
    "primary.status": "published received rejected owner_checks owner_failures returns deferred retries",
    "tun.return": "packets submitted",
    "tun.return_batch": "batches packets",
    "tun.write_size": "bytes large_packets",
    "tun.write_result": "short eagain error",
    "tun.capture_batch": "calls packets",
    "flow_stack.feedback": "broker_drains credit_wakes",
    "tun.capture_alloc": "calls buffers unused",
    "flow_stack.scheduler_io": "polls events",
    "flow_stack.direct_auth": "hits fallbacks",
}
FIELDS = {
    **old.TUN, **old.LIVE,
    **{k: v for k, v in old.OPTIONAL.items() if k not in OPTIONAL_ROWS},
    "tun.status": "captured submitted completed policy_drops runtime_drops errors rejected tun_writes",
    "tun.flow_stack": old.TUN["tun.flow_stack"] + " write_attempts write_succeeded",
    "tun.transport": "unsupported unavailable",
    "flow_stack.copies": "calls bytes",
    "tun.capture_io": "callbacks budget_exits callback_ns",
    "tun.return_detail": "no_credit no_stamp no_buffer bytes large_packets",
    "flow_stack.driver": old.LIVE["flow_stack.driver"] + " nodes timer_arms ready_samples ready_delay_ns ready_over_1ms",
    "flow_stack.step_timing": "ns over_1ms",
    "flow_stack.tcp_progress": old.LIVE["flow_stack.tcp_progress"] +
                               " idle_rounds ring_full sndbuf_full window_full cwnd_full pending_rounds",
    "flow_stack.tcp_receive": "rounds read_calls read_blocked commits bytes write_blocked output_calls eagain eintr eof",
    "flow_stack.tcp_state": "",
    "flow_stack.memory": "",
    "flow_stack.pcb": "",
    "flow.pool": "allocations capacity_drops",
    "flow.protocol": "creates hits capacity_misses invalid_packets closed",
}
STATES = "tcp_detached tcp_last_ack tcp_time_wait tcp_fin_unsent tcp_fin_unacked".split()
EXTRA = set("""
    tcp_credit_waits tcp_credit_wakes tcp_wait_sndbuf_zero_ns tcp_wait_ring_full_ns
    tcp_retransmissions inner_ack_gap_ns udp_fast_sparse_drains udp_fast_bulk_drains
    udp_fast_sparse udp_bulk_drains policy_accepted primary_admitted broker_auth_errors
    stale_accepted policy_bypass ct_bypass svi_bypass read_ns write_ns read_bytes
    read_calls write_calls syscalls wakeups admissions output_rejected outputs
    sent received rejected alloc_attempts pregraph_returns transport_unavailable local remote
""".split())


def diagnostics(raw, n, totals):
    """Dimensioned series cannot be keyed by owner alone. Keep distributions
    and occupancy as two snapshots, never as differences of percentiles."""
    def parse(text):
        result = {}
        for line in text.splitlines():
            prefix, _, values = line.partition(" ")
            row = quick.fields(values)
            if "generation" in row:
                require(number(row, "generation") == totals["generation"], prefix + " generation")
            if prefix == "flow_stack.failure":
                continue
            keys = set(row) & (EXTRA | {"session_stage_live", "session_stage_highwater"})
            if prefix == "flow_stack.tcp_wait":
                keys.update(("yields", "wait_ns", "ready_ns"))
            if prefix == "flow_stack.tcp_wake":
                keys.update(("rounds", "idle"))
            if prefix == "tun.copies" and "calls" in row:
                keys.add("calls")
            if prefix.startswith(("broker.", "flow_stack.broker_", "flow_stack.session_stage",
                                  "flow_stack.tcp_credit", "flow_stack.udp_fast",
                                  "flow_stack.tcp_wait_", "tun.capture_feedback")):
                keys.update(k for k, v in row.items() if v.isdecimal())
            keys -= set(FIELDS.get(prefix, "").split()) | set(OPTIONAL_ROWS.get(prefix, "").split())
            keys -= {"owner", "worker", "generation", "session"}
            if not keys:
                continue
            owner = number(row, "owner") if "owner" in row else None
            require(owner is None or owner < n, "diagnostic owner")
            dims = ".".join(row[k] for k in ("reason", "origin", "stage", "phase", "session") if k in row)
            for key in keys:
                field = ".".join(filter(None, (prefix, dims, key)))
                require((owner, field) not in result, "duplicate diagnostic " + field)
                gauge = (re.search(r"(?:^|_)(?:peak|high_?water(?:mark)?|live|p\d+|max|min|pending|last|pressure|limit|capacity)(?:_|$)", key)
                         or key in ("stage", "active", "current", "udp_fast_ready"))
                result[owner, field] = number(row, key), bool(gauge)
        return result
    a, b = map(parse, raw)
    require(a.keys() == b.keys(), "diagnostic coverage changed")
    coverage = {}
    for (owner, field), (start, gauge) in a.items():
        if owner is not None:
            coverage.setdefault(field, set()).add(owner)
        end = b[owner, field][0]
        if gauge:
            totals["gauges"].setdefault(field, {})[str(owner)] = [start, end]
            continue
        require(end >= start, "counter reset: " + field)
        totals[field] = totals.get(field, 0) + end - start
        if owner is not None:
            totals["owners"][owner][field] = end - start
    require(all(v == set(range(n)) for v in coverage.values()), "incomplete diagnostic owner coverage")


def graph_delta(before, after, n):
    """Batch policy counts include both directions. Keep per-thread and total."""
    def parse(text):
        threads = {}
        for line in text.splitlines():
            if line.startswith("batch.thread="):
                row = quick.fields(line)
                tid = number(row, "batch.thread")
                require(tid not in threads, "duplicate batch thread")
                threads[tid] = row
        return threads
    a, b = map(parse, (before, after))
    require(a.keys() == b.keys() and (not a or set(a) == set(range(n + 2))), "batch thread coverage")
    result = {}
    for i, row in a.items():
        require(row.keys() == b[i].keys(), "changed batch vocabulary")
        for key in row:
            if key in ("batch.thread", "policy_hold_max_ns"):
                continue
            value = delta(row, b[i], key)
            result[f"batch.thread{i}.{key}"] = value
            name = "batch." + key
            result[name] = result.get(name, 0) + value
    return result


def indexed(raw, prefix, n):
    rows = quick.rows(raw, prefix + " ")
    if prefix == "flow.protocol":
        rows = [r for r in rows if r["protocol"] == "tcp"]
    key = ("worker" if prefix.startswith("flow.") else
           "owner" if prefix.startswith(("flow_stack.", "tun.return", "primary.admission")) else None)
    if key is None:
        require(len(rows) == 1, "missing or duplicate " + prefix)
        return [rows[0]]
    by_owner = {number(row, key): row for row in rows}
    require(len(rows) == n and set(by_owner) == set(range(n)), "owner coverage: " + prefix)
    return [by_owner[i] for i in range(n)]


def closing(raw, n, generation):
    rows = indexed(raw, "flow_stack.tcp_state", n)
    status = indexed(raw, "flow_stack.status", n)
    require(all(number(r, "generation") == generation and r["ready"] == "1" for r in status),
            "owner generation or readiness changed")
    return [{k: number(row, k) for k in STATES} for row in rows]


def counter_delta(before, after, n=1):
    raw = ["\n".join(line for line in text.splitlines() if line.startswith(
        ("tun.", "primary.", "flow.runtime ", "flow.pool ", "flow.protocol ", "flow_stack.", "broker.")))
           for text in (before, after)]
    generation = number(old.one(raw[0], "tun.status"), "generation")
    require(generation > 0, "missing generation")
    quick.validate_vpn_window(generation, {}, *raw, n)
    totals = {"generation": generation, "owners": [{} for _ in range(n)], "gauges": {}}
    fields_by_row = dict(FIELDS)
    for prefix, keys in OPTIONAL_ROWS.items():
        if any(prefix + " " in text for text in raw):
            fields_by_row[prefix] = keys
    for prefix, fields in fields_by_row.items():
        a, b = [indexed(text, prefix, n) for text in raw]
        keys = fields.split()
        for i, (start, end) in enumerate(zip(a, b)):
            for row in (start, end):
                if prefix in ("flow.runtime", "primary.rejection", "flow_stack.status", "tun.status"):
                    require(number(row, "generation") == generation, "generation changed")
                if prefix == "flow.runtime":
                    require(number(row, "capacity") == 8192 and number(row, "high_watermark") <= 8192,
                            "unexpected FlowRuntime capacity")
                if prefix == "flow.pool":
                    require(number(row, "entries") <= 8192, "invalid tracked occupancy")
            if prefix == "flow_stack.tcp_state":
                for key in STATES:
                    number(start, key)
                    number(end, key)
            for key in keys:
                field = prefix + "." + key
                value = delta(start, end, key)
                totals[field] = totals.get(field, 0) + value
                if "owner" in start or "worker" in start:
                    totals["owners"][i][field] = value
        totals["gauges"][prefix] = [
            [{k: int(v) for k, v in row.items() if k not in keys and k not in EXTRA and v.isdecimal()}
             for row in rows]
            for rows in (a, b)]
    diagnostics(raw, n, totals)
    totals.update(graph_delta(before, after, n))
    for protocol in ("udp", "icmp_query"):
        def protocol_rows(text):
            entries = [r for r in quick.rows(text, "flow.protocol ") if r["protocol"] == protocol]
            by_worker = {number(r, "worker"): r for r in entries}
            require(not entries or (len(entries) == n and set(by_worker) == set(range(n))),
                    "protocol coverage: " + protocol)
            return by_worker
        a, b = map(protocol_rows, raw)
        require(a.keys() == b.keys(), "changed protocol coverage")
        for i, start in a.items():
            for key in FIELDS["flow.protocol"].split():
                field = f"flow.{protocol}.{key}"
                value = delta(start, b[i], key)
                totals["owners"][i][field] = value
                totals[field] = totals.get(field, 0) + value
    # Preserve the MAX5 gate vocabulary; never mix same-named counters.
    for prefix, names in old.TUN.items():
        for key in names.split():
            totals["copy_bytes" if prefix == "tun.copies" else key] = totals[prefix + "." + key]

    def faults(text):
        rows = quick.rows(text, "flow_stack.failure ")
        values = {(number(r, "owner"), r["reason"]): r for r in rows}
        reasons = {k[1] for k in values}
        require({"SESSION_CAPACITY", "PCB_CAPACITY", "OUTPUT_CAPACITY"} <= reasons
                and len(values) == len(rows) and set(values) ==
                {(i, reason) for i in range(n) for reason in reasons}, "failure ledger coverage")
        return values

    a, b = map(faults, raw)
    require(a.keys() == b.keys(), "failure vocabulary changed")
    failures = Counter()
    for (i, reason), row in a.items():
        value = delta(row, b[i, reason], "count")
        totals["owners"][i]["flow_stack.failure." + reason] = value
        failures[reason] += value
    totals["failures"] = dict(failures)
    return totals


def task_ticks(line):
    name, identity, _ = old.stat(line)
    fields = line.rsplit(") ", 1)[1].split()
    return name, (identity, int(fields[11]), int(fields[12]))


def cpu_seconds(before, after, hz, n=1):
    def tasks(text):
        rows = [task_ticks(line) for line in text.splitlines()]
        by_name = dict(rows)
        require(len(rows) == len(by_name) and {"vpp_main", *(f"vpp_wk_{i}" for i in range(n + 1))}
                <= by_name.keys(), "missing or duplicate worker")
        return by_name
    a, b = tasks(before), tasks(after)
    require(hz > 0 and a.keys() == b.keys(), "task set changed")
    seconds, split = {}, {}
    for key, (identity, user, system) in b.items():
        user -= a[key][1]
        system -= a[key][2]
        require(a[key][0] == identity and min(user, system) >= 0, "thread restarted or ticks reset")
        split[key] = dict(tid=identity[0], start_ticks=identity[1], utime=user, stime=system)
        seconds[key] = (user + system) / hz
    return dict(threads=seconds, ticks=split, vpp=sum(seconds.values()), io=seconds[f"vpp_wk_{n}"],
                owner=sum(seconds[f"vpp_wk_{i}"] for i in range(n)))


def cost(row, n):
    cpu = row["cpu_seconds"]
    if "completed" in row:
        unit, units, rate, scale = "conn", row["completed"], row["cps"], 1
    elif "delivered_packets" in row:
        unit, units, rate, scale = "pkt", row["delivered_packets"], row["pps"], 1
    else:
        unit, units, rate, scale = "seg", row["delivered_bytes"] / MSS, row["mbps"], 8 * MSS / 1e6
    workers = [cpu["threads"][f"vpp_wk_{i}"] for i in range(n)] + [cpu["io"]]
    hot = max(workers)
    require(units > 0 and hot > 0, "no delivered work or CPU ticks")
    result = {k + "_us": cpu[k] * 1e6 / units for k in ("vpp", "owner", "io")}
    result.update(unit=unit, delivered_units=units, rate=rate,
                  busiest="io" if hot == cpu["io"] else f"owner{workers.index(hot)}",
                  projected=units * scale / hot, headroom=units * scale / hot / rate,
                  worker_us=[s * 1e6 / units for s in workers])
    if unit == "seg":
        commits = row["delta"]["flow_stack.tcp_receive.commits"]
        if commits:
            result["vpp_us_per_commit"] = cpu["vpp"] * 1e6 / commits
    return result


def flow_progress(before, after, client, port):
    tcp = client["case"].startswith("tcp")
    def ledger(text):
        entries = {}
        for row in quick.rows(text, "flow.entry "):
            if row["protocol"] != ("6" if tcp else "17"):
                continue
            src, dst = ("a", "b") if row["origin_is_a"] == "1" else ("b", "a")
            remote = number(row, "port_" + dst)
            span = client.get("dst_port_span", 1) if tcp else 64
            if row["key_" + dst] != old.PEER_KEY or not port <= remote < port + span:
                continue
            local = number(row, "port_" + src)
            base = client["fixed_source_port_base"]
            if base and local != (base if client["case"] == "udp-burst" else base + remote - port):
                continue
            key = row["worker"], row["slot"], row["incarnation"]
            require(key not in entries, "duplicate CT slot")
            entries[key] = number(row, "orig_packets"), row["uid"]
        return entries
    a, b = ledger(before), ledger(after)
    require(all(b[key][0] >= a[key][0] for key in a.keys() & b.keys()), "CT original counter reset")
    active = {key for key, (packets, _) in b.items() if packets > a.get(key, (0, None))[0]}
    # A short-lived socket may already be gone when UID resolution runs.
    # Require positive UID evidence independently of destination-wide CT.
    known = sum(b[key][1] == str(old.UID) for key in active)
    states = Counter()
    if client["case"] == "tcp-new":
        for row in quick.rows(after, "flow.tcp "):
            if (row["worker"], row["slot"], row["incarnation"]) in active:
                states[row["orig_state"] + "/" + row["reply_state"]] += 1
    return known, dict(states)


def samples(folder, client, identity, duration):
    rows = [json.loads(line) for line in (folder / "monitor.jsonl").read_text().splitlines()]
    if client:
        rows = [s for s in rows if client["start_monotonic_ns"] <= s["monotonic_ns"]
                <= s["read_end_ns"] <= client["end_monotonic_ns"]]
    require(len(rows) >= 4 * duration, "incomplete monitor")
    for a, b in zip(rows, rows[1:]):
        require(a["read_end_ns"] <= b["monotonic_ns"] and b["utime"] >= a["utime"]
                and b["stime"] >= a["stime"], "nonmonotonic monitor")
        start = {t["tid"]: t for t in a["threads"]}
        require(len(start) == len(a["threads"]) == len(b["threads"])
                and start.keys() == {t["tid"] for t in b["threads"]}, "monitor task set changed")
        for t in b["threads"]:
            prior = start[t["tid"]]
            require(t["start_ticks"] == prior["start_ticks"] and t["utime"] >= prior["utime"]
                    and t["stime"] >= prior["stime"], "monitor task restarted or ticks reset")
    require(all((s["pid"], s["start_ticks"]) == identity and len(s["cpu_khz"]) == 8
                and min(s["cpu_khz"]) > 0 and s["threads"][0]["tid"] == s["pid"] for s in rows),
            "monitor identity/frequency mismatch")
    rss = [s["threads"][0]["rss_pages"] * s["page_size"] / (1 << 20) for s in rows]
    start = client["start_monotonic_ns"] if client else rows[0]["monotonic_ns"]
    floors = {}
    for sample, value in zip(rows, rss):
        interval = (sample["monotonic_ns"] - start) // 15000000000
        floors[interval] = min(floors.get(interval, value), value)
    return dict(sampled_peak_mib=max(rss), rss_floor_mib_per_15s=list(floors.values()),
                cpu_khz=[dict(min=min(v), median=median(v), max=max(v))
                         for v in zip(*(s["cpu_khz"] for s in rows))])


def check_listener(peer, port):
    base = count(peer, "port")
    require(peer.get("ready") is True and peer.get("bind") == old.HOST
            and base <= port and (port - base) % 64 == 0
            and port + 63 < base + count(peer, "udp_ports") <= 65536,
            "UDP destination block outside peer listeners or offset from base")


def window_spec(index, name):
    return index["plan"]["specs"][name] if "plan" in index else workload(name, index["mode"])


def measure(folder, index):
    name = folder.name
    owners, io = placement(index["placement"])
    n = len(owners)
    spec = window_spec(index, name)
    meta = read(folder / "window.json")
    port, generation = count(meta, "port"), count(meta, "generation")
    require(meta["spec"] == spec and port == index["ports"][name], "wrong workload or port")
    direct = index["physical"]
    require((generation == 0) == direct, "wrong control type")

    def pair(suffix):
        return [(folder / f"{side}-{suffix}.txt").read_text(errors="replace")
                for side in ("before", "after")]

    rules = pair("rules")
    env = pair("environment")
    row = {"port": port, "battery": [dict(re.findall(
        r"(temperature|charge_counter|current_now|voltage_now|energy_now|energy_uptime|status|Thermal Status)[:=]\s*(\S+)",
        text)) for text in env]}
    for text in rules:
        (verify_direct if direct else verify_rules)(text)
    client = {}
    if name != "idle":
        client, peer, reset = (read(folder / f"{key}.json") for key in ("client", "peer", "reset"))
        case_id = count(meta, "case_id")
        require(count(client, "destination_port") == port, "wrong client destination")
        require(all(type(client.get(k)) is type(v) and client[k] == v for k, v in spec.items()),
                "client did not execute frozen workload")
        require(count(reset, "case_id") == case_id and count(reset, "tcp_control_requests") == 1
                and count(peer, "tcp_control_requests") == 2 and not any(count(reset, k) for k in
                ("udp_received_packets", "tcp_offered_bytes", "tcp_requests")), "missing peer reset")
        row.update(old.endpoint(client, peer, case_id))
        if "plan" in index or "payload_corruption" in client:
            row["payload_corruption"] = sum(count(x, "payload_corruption") for x in (client, peer))
        require(spec["requested_ms"] / 1000 <= row["seconds"] <= spec["requested_ms"] / 1000 + .5,
                "client missed its duration")
        row["generator_s"] = client["generator_cpu_seconds"]
        row["peer_s"] = peer["peer_cpu_seconds"] - reset["peer_cpu_seconds"]
        require(all(math.isfinite(v) and v >= 0 for v in (row["generator_s"], row["peer_s"])),
                "invalid endpoint CPU")
        if "delivered_packets" in row:
            check_listener(read(folder.parent / "peer.json"), port)
            if spec["case"] == "udp-fixed":
                require(row["tuples"] == client["input_unique_udp_tuples"] == 64,
                        "UDP requires 64 actual input and peer tuples")
            row["pps"] = row["delivered_packets"] / row["seconds"]
        else:
            a, b = [read(folder / f"{side}-port.json") for side in ("before", "after")]
            require(a.get("span", 1) == b.get("span", 1) == spec.get("dst_port_span", 1)
                    and a["port"] == b["port"] == port and a["ephemeral_range"] == b["ephemeral_range"]
                    and count(a, "sockets") == count(a, "time_wait") == count(a, "underlay_time_wait") == 0
                    and count(b, "sockets") >= count(b, "time_wait") >= count(b, "underlay_time_wait"),
                    "TCP destination was not cold or ephemeral range changed")
            row["port_state"] = [a, b]
        if spec["case"] == "tcp-new":
            if "plan" in index:
                bins = client["tcp_attempts_per_port"]
                require(len(bins) == spec["dst_port_span"] and all(type(x) is int and x > 0 for x in bins)
                        and sum(bins) == row["attempts"], "incomplete TCP destination span")
                row["attempts_per_port"] = bins
                count(client, "tcp_max_cancel_age_ns")
            row["max_cancel_age_ns"] = client.get("tcp_max_cancel_age_ns")
            row["timeout_upper_rate"] = (row["timeouts"] + row["cancelled_at_deadline"]) / row["attempts"]
            row["connect_errno"] = client["tcp_connect_errno"]
            require(isinstance(row["connect_errno"], dict) and
                    all(k.isdigit() and type(v) is int and v > 0 for k, v in row["connect_errno"].items())
                    and sum(row["connect_errno"].values()) <= row["errors"], "invalid connect errno ledger")
            row["eof"] = {k: count(client, "tcp_eof_" + k)
                          for k in ("seen", "timeouts", "cancelled", "errors", "ns")}
            require(sum(v for k, v in row["eof"].items() if k != "ns") ==
                    (row["completed"] if spec["tcp_wait_eof"] else 0), "EOF accounting mismatch")
    if direct:
        peer_pid = count(read(folder.parent / "peer.json"), "pid")
        first = json.loads((folder / "monitor.jsonl").read_text().splitlines()[0])
        if "plan" in index:
            (_, start), (_, end) = map(task_ticks, pair("stat"))
            require(start[0] == end[0] == (peer_pid, first["start_ticks"])
                    and end[1] >= start[1] and end[2] >= start[2], "DIRECT process changed")
            row.update(memory_before=old.memory(pair("smaps_rollup")[0]),
                       memory_after=old.memory(pair("smaps_rollup")[1]),
                       peer_ticks=dict(tid=peer_pid, start_ticks=start[0][1],
                                       utime=end[1]-start[1], stime=end[2]-start[2]))
        row.update(samples(folder, client, (peer_pid, first["start_ticks"]), row["seconds"]))
        return row

    before, after = pair("cli")
    for cli, environment in zip((before, after), env):
        require("show product tun\n" in cli and "\nBENCHCLI_DONE\n" in cli and "unknown input" not in cli
                and any(line.startswith("default-numa-") and line.split()[4:6] == ["10240", "2048"]
                        for line in cli.splitlines()), "incomplete CLI or wrong buffer pool")
        layout = quick.thread_rows(cli)
        quick.validate_vpn_layout(layout, owners, io, cli)
        actual = dict(re.findall(r"Name:\s+(\S+)\s+Cpus_allowed_list:\s+(\S+)", environment))
        require(all(actual.get(t["name"]) == str(t["lcore"]) for t in layout), "CPU affinity mismatch")
    quick.validate_vpn_window(generation, client, before, after, n)
    d = counter_delta(before, after, n)
    ticks = count(index, "clock_ticks")
    tasks = pair("stat")
    cpu = cpu_seconds(*tasks, ticks, n)
    (name0, a), (name1, b) = map(task_ticks, pair("runtime-stat"))
    require(name0 == name1 and a[0] == b[0] and b[1] >= a[1] and b[2] >= a[2],
            "RuntimeService process changed or ticks reset")
    cpu["runtime_ticks"] = dict(tid=a[0][0], start_ticks=a[0][1], utime=b[1]-a[1], stime=b[2]-a[2])
    cpu["runtime"] = (b[1] - a[1] + b[2] - a[2]) / ticks
    if "plan" in index:
        require(meta["pid"] == cpu["ticks"]["vpp_main"]["tid"] and meta["service"] == a[0][0],
                "window PID mismatch")
        for cli in (before, after):
            require(all(cmd + "\n" in cli for cmd in ("show threads", "show runtime",
                    "show product primary", "show product tun", "show product flow-stack",
                    "show product flows")), "incomplete scaling CLI")
            require(all(cpu["ticks"][t["name"]]["tid"] == t["tid"] for t in quick.thread_rows(cli)),
                    "CLI TID mismatch")
        require("primary.status.published" in d, "missing primary status")
    t0, t1 = (float(t.split()[0]) for t in pair("uptime"))
    require(math.isfinite(t1 - t0) and t1 - t0 >= spec["requested_ms"] / 1000 - .01, "short CPU interval")
    start, end = map(old.memory, pair("smaps_rollup"))
    row.update(delta=d, cpu_seconds=cpu, cpu_interval_s=t1 - t0, memory_before=start, **end)
    main = next(old.stat(line)[1] for line in tasks[0].splitlines() if old.stat(line)[0] == "vpp_main")
    row.update(samples(folder, client, main, spec["requested_ms"] / 1000))
    if name == "idle":
        row["idle_cpu_pct"] = cpu["vpp"] * 100 / (t1 - t0)
        return row

    flows, states = flow_progress(before, after, client, port)
    require(flows > 0 and d["captured"] > 0 and d["accepted_originals"] > 0,
            "no matching UID/peer flow, TUN capture or HEV admission")
    if spec["case"].startswith("udp-"):
        require(d["flow_stack.udp_send.datagrams"] >= row["delivered_packets"],
                "peer UDP delivery exceeds HEV sends")
    if name.startswith("idle-burst"):
        cold_auths = d["flow_stack.status.broker_requests"] + d.get("flow_stack.direct_auth.hits", 0)
        require(cold_auths >= 16, "missing cold authorizations")
    if name.startswith("warm-"):
        cold_auths = d["flow_stack.status.broker_requests"] + d.get("flow_stack.direct_auth.hits", 0)
        require(cold_auths == 0, "warm burst opened a new socket")
    row.update(matching_flows=flows, drop_rate=d["runtime_drops"] / d["captured"],
               credit_rate=d["no_credit"] / d["return_packets"] if d["return_packets"] else None,
               vpp_s_gib=cpu["vpp"] * (1 << 30) / row["delivered_bytes"])
    if spec["case"] == "tcp-new":
        tracked = not d["flow.runtime.capacity_misses"] and d["flow.protocol.creates"] >= row["completed"]
        if "plan" in index:
            tracked = (tracked and not d["flow.protocol.capacity_misses"]
                       and (name.startswith("churn-") or sum(states.values()) >= row["completed"]))
        row.update(tracked_cps=row["cps"] if tracked else None, ct_states=states,
                   ct_9_9=states.get("9/9", 0),
                   capture_minus_unsupported_and_copies=d["captured"] - d["tun.transport.unsupported"]
                   - d["flow_stack.copies.calls"])
        series = {"before": closing(before, n, generation)}
        if name.startswith("churn-"):
            for seconds in range(15, spec["requested_ms"] // 1000, 15):
                series[str(seconds)] = closing((folder / f"closing-{seconds}.txt").read_text(), n, generation)
        series["after"] = closing(after, n, generation)
        if "plan" in index or not name.startswith("seq-"):
            series["drain"] = closing((folder / "drain.txt").read_text(), n, generation)
            row["last_ack"] = sum(o["tcp_last_ack"] for o in series["drain"])
            row["closing_excess"] = sum(max(0, y[key] - x[key]) for x, y in
                zip(series["before"], series["drain"]) for key in ("tcp_detached", "tcp_last_ack",
                                                                    "tcp_fin_unsent", "tcp_fin_unacked"))
        row["closing"] = series
    if "burst" not in name:
        row["cost"] = cost(row, n)
    return row


def collect(folder, plan=None):
    folder = Path(folder)
    idx = read(folder / "campaign.json")
    require(idx["schema"] == ("max7-vpn-v1" if plan else "max6-vpn-v1") and idx["cleanup"] is True
            and idx["status"] in ("COMPLETE", "INVALID") and type(idx["physical"]) is bool,
            "unfinished campaign")
    n = len(placement(idx["placement"])[0])
    schedule = plan["groups"] if plan else groups(idx["mode"], idx["physical"])
    if plan:
        peer = read(folder / "peer.json")
        require(plan == idx["plan"] and peer["tcp_ports"] == plan["tcp_ports"]
                and peer["udp_ports"] == plan["udp_ports"] and peer["port"] == idx["base"],
                "changed scaling plan or listener coverage")
    require(idx["ports"] == (plan["ports"] if plan else port_plan(schedule, idx["base"])) and idx["windows"] ==
            [name for group in schedule for name in group], "incomplete schedule or reused destination")
    generations, data, errors = set(), {}, dict(idx["errors"])
    for group in schedule:
        generation = 0
        if not idx["physical"]:
            first = folder / group[0]
            state, stopped = read(first / "runtime.json"), read(first / "stopped.json")
            generation = int(state["generation"])
            require(state["profile"] == "vpn" and state["protectionRunning"] == "true"
                    and stopped["state"] == "stopped" and stopped["mayBeActive"] == "false"
                    and generation not in generations, "invalid VPN lifetime")
            generations.add(generation)
            quick.validate_vpn_stop((first / "native-stop.txt").read_text(), generation, n)
        for case_id, name in enumerate(group, start=1):
            if name in errors and not (folder / name / "window.json").exists():
                continue
            try:
                meta = read(folder / name / "window.json")
                require(meta["generation"] == generation and meta["case_id"] == case_id,
                        "case or sequence generation mismatch")
                data[name] = measure(folder / name, idx)
                errors.pop(name, None)
            except (ValueError, RuntimeError, OSError, KeyError, TypeError, ArithmeticError, IndexError) as error:
                errors.setdefault(name, str(error))
    return dict(path=str(folder), index=idx, data=data, errors=errors)


def gates_for(name, pairs):
    """Retain MAX5 latency, efficiency, burst and continuity requirements."""
    a, b = zip(*pairs)
    paired = all(r is not None for r in a)
    require(paired or all(r is None for r in a), "partial pairing")
    short = name.removeprefix("seq-")
    kind = "tcp-new" if name.startswith("churn-") else name
    # Carry the absolute limits into a single-arm screening run. Relative
    # checks have no denominator there and must remain OPEN.
    rows = old.gates_for(kind, pairs if paired else list(zip(b, b)))
    for r in rows:
        r["window"] = name
        if not paired:
            r["baseline"] = None
            if "×" in r["limit"] or "A +" in r["limit"]:
                r.pop("paired_ratio", None)
                r["status"] = "OPEN"
    rows = [r for r in rows if not (r["metric"] == "mbps" or
            (short == "udp-24k" and r["metric"] == "delivery") or
            (not paired and r["metric"] == "baseline pacing"))]

    def bound(key, threshold, minimum=False, strict=False):
        def worst(side):
            if key.startswith("eof_"):
                values = [r["eof"][key[4:]] for r in side]
            else:
                values = [r.get(key, r["delta"].get(key, r["delta"]["failures"].get(key))) for r in side]
            return None if None in values else (min if minimum else max)(values)
        value = worst(b)
        ok = value is not None and (value >= threshold if minimum else
                                  value < threshold if strict else value <= threshold)
        rows.append(dict(window=name, metric=key, baseline=worst(a) if paired else None,
                         candidate=value, limit=("≥ " if minimum else "< " if strict else "≤ ") + str(threshold),
                         status="PASS" if ok else "FAIL"))

    seen = {r["metric"] for r in rows}
    for key in ("write_failed", "SESSION_CAPACITY", "PCB_CAPACITY", "SOCKET_CAPACITY",
                "no_stamp", "no_buffer", "tun.return_pressure.return_credit_sequence_exhausted",
                "tun.capture_pause.pause_next_slot_busy", "flow.runtime.capacity_misses"):
        if key not in seen:
            bound(key, 0)
    if short in ("tcp64", "tcp1"):
        bound("mbps", 1500 if short == "tcp64" else 1200, True)
        if short == "tcp64":
            rows = [r for r in rows if r["metric"] != "credit_rate"]
            bound("credit_rate", .001, strict=True)
        else:
            bound("no_credit", 0)
    elif name == "idle":
        rows = [r for r in rows if r["metric"] != "idle_cpu_pct"]
        bound("idle_cpu_pct", .2)
    elif short == "udp-unpaced":
        bound("pps", 35000, True)
        bound("mbps", 336, True)
    elif short == "udp-24k":
        bound("delivery", .99, True)
    elif short.startswith("tcp-new") or name.startswith("churn-"):
        bound("errors", 0)
        if "p50_upper_us" not in seen:
            bound("p50_upper_us", 30000)
        if "timeout_rate" not in seen:
            bound("timeout_rate", .01)
            bound("p99_upper_us", 150000)
        if name == "tcp-new" or name.startswith("churn-"):
            rows = [r for r in rows if r["metric"] != "tracked_cps"]
            bound("tracked_cps", 1000, True)
        if not name.startswith("seq-"):
            bound("closing_excess", 0)
        if name == "tcp-new-eof":
            for key in ("errors", "timeouts"):
                bound("eof_" + key, 0)
            bound("eof_seen", 1000, True)
            bound("eof_cancelled", 0)
            bound("ct_9_9", 1000, True)
            bound("last_ack", 0)
        if any(r.get("cancelled_at_deadline", 0) for r in b):
            rows.append(dict(window=name, metric="deadline tail", limit="≤ 150 ms",
                             status="FAIL" if any((r.get("max_cancel_age_ns") or 0) > 150000000
                                                  for r in b) else "OPEN"))
    if short in ("udp-12k", "udp-24k"):
        bound("PACKET_CREDIT", 0)
    if "burst" in name:
        for gate in rows:
            if gate["metric"].startswith("p99_") and len(pairs) < 100:
                gate["status"] = "OPEN"
    if name != "idle":
        if all("payload_corruption" in r for r in b):
            bound("payload_corruption", 0)
        else:
            rows.append(dict(window=name, metric="payload_corruption", limit="0", status="OPEN"))
    return rows


def compare(baselines, candidates, physical=()):
    require(candidates and (not baselines or len(baselines) == len(candidates)), "unpaired campaign")
    a, b, controls = [[collect(p) for p in paths] for paths in (baselines, candidates, physical)]
    runs = a + b + controls
    first = b[0]["index"]
    require(not any(r["index"]["physical"] for r in a + b) and
            all(r["index"]["physical"] for r in controls), "wrong control arm")
    for r in runs:
        idx = r["index"]
        for key in ("serial", "mode", "android_sha256", "clock_ticks", "rules_sha256"):
            require(idx[key] == first[key], "unmatched " + key)
        if not idx["physical"]:
            require(idx["placement"] == first["placement"], "unmatched placement")
    for control in controls:
        for run in a + b:
            require(abs(control["index"]["base"] - run["index"]["base"]) >= 64,
                    "overlapping physical and VPN destination ports")
    for side in (a, b):
        times = [r["index"]["started_ns"] for r in side]
        require(times == sorted(times) and len({r["index"]["apk_sha256"] for r in side}) <= 1,
                "mixed artifacts or wrong acquisition order")
    for left, right in zip(a, b):
        require(abs(left["index"]["base"] - right["index"]["base"]) >= 64,
                "reused A/B TCP destination")
    if a:
        require(a[0]["index"]["apk_sha256"] != first["apk_sha256"], "identical APKs")
    order = sorted((r["index"]["started_ns"], tag) for tag, side in (("A", a), ("B", b)) for r in side)
    require(len({t for t, _ in order}) == len(order), "duplicate campaign")
    order = "".join(tag for _, tag in order)
    rows = []
    for group in groups(first["mode"]):
        for name in group:
            if not all(name in r["data"] for r in a + b):
                rows.append(dict(window=name, metric="complete evidence", status="FAIL", limit="all"))
                continue
            rows += gates_for(name, [(a[i]["data"][name] if a else None, r["data"][name])
                                     for i, r in enumerate(b)])
            if controls and all(name in r["data"] for r in controls):
                key = "cps" if name.startswith("tcp-new") else "pps" if name.startswith("udp") else "mbps"
                direct = median(r["data"][name][key] for r in controls)
                for r in a + b:
                    value = r["data"][name]["cost"]
                    value.update(direct=direct, direct_ratio=direct / value["rate"],
                                 projection_gap=direct / value["projected"])
    gates = {"valid captures": "FAIL" if any(r["errors"] for r in runs) else "PASS",
             "direct control": "PASS" if controls else "OPEN",
             "full ≥5 alternating pairs": "PASS" if first["mode"] == "full" and len(a) >= 5
             and order in tuple((s * len(a))[:len(order)] for s in ("ABBA", "BAAB")) else "OPEN",
             "scheduler wakeups, idle power and thermal parity": "OPEN"}
    if first["mode"] != "close":
        for name in ("tcp64", "tcp1"):
            gates[name + " ≥1000 probes per arm"] = "PASS" if a and all(
                sum(r["data"].get(name, {}).get("latency_samples", 0) for r in side) >= 1000
                for side in (a, b)) else "OPEN"
    def status(values):
        return "FAIL" if "FAIL" in values else "OPEN" if "OPEN" in values else "PASS"
    measured = status([r["status"] for r in rows] + [gates["valid captures"]])
    return dict(order=order, pairs=len(a), measured=measured, status=status([measured, *gates.values()]),
                gates=gates, rows=rows, runs=runs)


def fmt(x):
    if x is None:
        return "—"
    return f"{x:.5g}" if isinstance(x, float) else str(x).replace("|", "/")


def summary(result):
    closing_rows = []
    for run in result["runs"]:
        idx = run["index"]
        label = fmt(idx["label"]) + " / " + idx["placement"]
        for name, row in run["data"].items():
            if "closing" in row:
                def trace(key):
                    return " → ".join(str(sum(r[key] for r in rows)) for phase, rows in row["closing"].items()
                                      if phase in ("before", "after", "drain"))
                closing_rows.append("|" + "|".join(map(fmt, (
                    label, name, row["port"], row["completed"], row["tracked_cps"],
                    row["port_state"][1]["underlay_time_wait"], row["eof"]["seen"],
                    row["capture_minus_unsupported_and_copies"],
                    trace("tcp_last_ack"), trace("tcp_fin_unacked"), row["ct_states"].get("9/7", 0)))) + "|")
    lines = ["## TCP-new 收尾", "",
              "|臂|窗口|端口|echo|跟踪 CPS|外层 TIME_WAIT|等到 EOF|读入差额|LAST_ACK 前→后→排空|未确认 FIN|CT 9/7|",
              "|---|---|---:|---:|---:|---:|---:|---:|---|---|---:|", *closing_rows, "",
              "读入差额 = TUN 捕获 − unsupported − HEV copy，按整个窗口计。连续场景不插入排空等待。tcp-new-eof 是与 tcp-new-100 同速的半关闭诊断，不替代默认成绩。",
              "", "### c9dbfe90 的 3417/3417 断点", "",
              "原版 socket_load.c:322–340 校验 24 B echo 后直接 close，未设 SO_LINGER；"
              "服务端 :152–155 发完回到 EPOLLIN，:132–134,170–171 在 EOF/挂断时关闭。"
              "完成数没有验证 FIN；普通 close 本身不能证明内核漏 ACK。",
              "vpn-45/tcp-new-runtime.txt:52–66 的 EOF、detached、LAST_ACK、未确认 FIN 均为 3417。"
              "hev-owner.c:1038–1040,1100–1116,834–840 退役 transport，保留 tuple；"
              "lwIP core/tcp_in.c:1065–1071 需 ACK=snd_nxt 且 unsent 为空才能置 TF_CLOSED，"
              "之后 hev-owner.c:843–864 才释放记录。",
              "独立 MAX5v2-udpbatch/tcp-new 有 4316 条发往端口 40720 的流停在 CT 9/7，"
              "且 TUN 18394 次返回提交全部写成功。21647 次捕获 = 21646 次 HEV copy + 1 次 unsupported，"
              "没有成批的捕获后缺口。product_flow_tcp.c:195–200 的正常 ACK 应将对向 7 推至 9。"
              "优先验证 product_vpn_tun_adapter.c:555–562 写 FIN 到 :700 读最终 ACK 之间。"
              "原始 3417 窗口没有逐包轨迹，无法断言内核未发或 TUN 未捕获。"
              "若等 EOF 后 CT 仍为 9/7，需核对同一四元组的 ACK 出口；若变为 9/9 但 LAST_ACK 未清，"
              "再查 product_vpn_flow_stack.c:421、hev-owner.c:702–715,1215–1265 和 lwIP ACK 序号。", ""]
    return "\n".join(lines)


def markdown(result):
    lines = [f"# MAX6 · {result['status']}", "",
             f"窗口：{result['measured']} · 顺序 {result['order']} · {result['pairs']} 对", ""]
    lines += [f"- {k}: {v}" for k, v in result["gates"].items()]
    lines += ["", "## 有效交付与满核投影", "",
              "TCP 按客户端交付字节折算 9940 B 等效段（非实测线段），UDP 按对端去重包，建连按校验通过的 echo。"
              "速率分别为 Mbps、pkt/s、conn/s。CPU 为各 owner 总和、TUN I/O 和 VPP 全线程的 µs/单位。",
              "投影 = 有效交付量 ÷ 最忙数据线程 CPU 秒，保持工作分布和频率不变。"
              "直连是不同路径的参照；投影与直连都不是普通 TUN 的硬件上限。", "",
              "|臂 / placement|窗口|单位|实测|owner / I/O / VPP|最忙|投影|直连/实测|直连/投影|RSS 峰 / PSS 末 MiB|",
              "|---|---|---|---:|---|---|---:|---:|---:|---|"]
    for run in result["runs"]:
        idx = run["index"]
        if idx["physical"]:
            continue
        label = fmt(idx["label"]) + " / " + idx["placement"]
        for name, row in run["data"].items():
            if "cost" not in row:
                continue
            c = row["cost"]
            cpu = " / ".join(fmt(c[key + "_us"]) for key in ("owner", "io", "vpp"))
            lines.append("|" + "|".join(map(fmt, (label, name, c["unit"], c["rate"], cpu,
                c["busiest"], c["projected"], c.get("direct_ratio"), c.get("projection_gap"),
                fmt(row["sampled_peak_mib"]) + " / " + fmt(row["pss_mib"])))) + "|")
    lines += ["", summary(result),
              "## 门禁", "", "|窗口|指标|A|B|B/A|要求|判定|", "|---|---|---:|---:|---:|---|---|"]
    for row in result["rows"]:
        lines.append("|" + "|".join(fmt(row.get(k)) for k in
            ("window", "metric", "baseline", "candidate", "paired_ratio", "limit", "status")) + "|")
    for run in result["runs"]:
        lines.append(f"\n- {run['index']['label']}: {run['path']}")
        lines.extend(f"  - {key}: {value}" for key, value in run["errors"].items())
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, action="append", default=[])
    parser.add_argument("--candidate", type=Path, action="append", required=True)
    parser.add_argument("--physical", type=Path, action="append", default=[])
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()
    result = compare(args.baseline, args.candidate, args.physical)
    args.out_dir.mkdir(parents=True, exist_ok=False)
    (args.out_dir / "report.json").write_text(json.dumps(result, indent=2, allow_nan=False) + "\n")
    (args.out_dir / "report.md").write_text(markdown(result))
    (args.out_dir / "summary.md").write_text(summary(result))
    print(result["status"], args.out_dir)
    return {"PASS": 0, "FAIL": 1, "OPEN": 2}[result["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
