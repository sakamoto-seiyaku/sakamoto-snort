#!/usr/bin/env python3
"""Recompute paired ordinary-VPN windows from the raw MAX5 capture directories."""
import argparse
import json
import math
from pathlib import Path
import re
import socket
from statistics import median

import pixel_quick as quick

HOST, PORT, UID = "10.251.99.2", 40720, 2000
PEER_KEY = "0" * 24 + socket.inet_aton(HOST).hex()
SEQUENCE = ("seq-tcp64", "seq-tcp-new", "seq-udp-12k")
PLACEMENTS = ("1,2", "4,2", "1,4", "4,5")


def groups(mode):
    """Each tuple is one fresh VPN lifetime. No unrelated load between seq phases."""
    cold = ["tcp64", "tcp1", "tcp-new", "udp-12k", "udp-unpaced"]
    if mode == "full":
        cold += ["tcp-new-100", "tcp-new-200", "udp-8k", "udp-16k", "udp-24k",
                 "udp-32k", "udp-48k", "udp-64k"]
    bursts = [("idle-burst", "warm-burst")]
    if mode == "full":
        bursts += [("idle-burst-3000", "warm-burst-3000"),
                   ("idle-burst-10000", "warm-burst-10000"), ("idle-burst-30000",)]
    return [(name,) for name in cold] + [SEQUENCE, ("idle",), *bursts]


def workload(name, mode):
    case = name.removeprefix("seq-")
    ms = 20000 if mode == "full" else 6000
    threads, flows, base, rate, silence = 4, 16, 0, 0, None
    if case == "idle":
        return dict(case="idle", requested_ms=60000 if mode == "full" else 5000)
    if case in ("tcp64", "tcp1"):
        if case == "tcp1":
            threads = flows = 1
        kind = "tcp-fixed"
    elif case.startswith("tcp-new"):
        kind = "tcp-new"
        if case != kind:
            rate = int(case.split("-")[-1])
            ms = 10000
    elif case.startswith("udp-"):
        kind, base = "udp-fixed", 25000
        if case != "udp-unpaced":
            rate = int(case[4:-1]) * 1000
            if rate >= 32000:
                ms = 10000
    else:
        kind, threads, base = "udp-burst", 1, 24000
        silence = int(case.split("-")[2]) if case.count("-") == 2 else 1000
        ms = silence + 1600
    return dict(case=kind, requested_ms=ms, threads=threads, flows_per_thread=flows,
                fixed_source_port_base=base, fixed_source_port_stride=1, offered_rate=rate,
                burst_size=16 if silence is not None else 1, tcp_latency_probes=kind == "tcp-fixed",
                **({"silence_ms": silence} if silence is not None else {}))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read(path):
    raw = path.read_text()
    require(raw.strip(), f"empty JSON: {path}")
    data = json.loads(raw)
    require(isinstance(data, dict) and data, f"expected nonempty JSON object: {path}")
    return data


def count(row, key):
    value = row.get(key)
    require(type(value) is int and value >= 0, f"invalid or missing {key}")
    return value


def elapsed(client):
    ns = count(client, "end_monotonic_ns") - count(client, "start_monotonic_ns")
    require(ns > 0, "nonpositive elapsed time")
    return ns / 1e9


def endpoint(client, peer, case_id):
    """A peer is mandatory even for TCP. Never derive delivery from UDP sends."""
    require(client and peer and type(case_id) is int and count(client, "case_id") == count(peer, "case_id") == case_id
            and 0 <= case_id < 16, "missing peer or mismatched case_id")
    seconds = elapsed(client)
    require(count(client, "uid") == UID, "client is not Android shell")
    result = {key: count(client, key) for key in
              ("errors", "timeouts", "cancelled_at_deadline", "latency_samples",
               "latency_overflow_samples", "pacing_missed", "probe_requests")}
    samples = result["latency_samples"]
    overflow = result["latency_overflow_samples"]
    require(overflow <= samples, "impossible histogram overflow")
    previous = 0
    for rank in (50, 95, 99):
        key = f"p{rank}_upper_us"
        value = client[key]
        if not samples or (samples * rank + 99) // 100 > samples - overflow:
            require(value is None, "latency without finite samples")
        else:
            require(type(value) is int and max(previous, 1) <= value <= 1000000,
                    "invalid percentile " + key)
            previous = value
        result[key] = value
    require(not any(count(peer, k) for k in ("tuple_capacity_overflow_packets",
            "sequence_overflow_packets", "malformed", "send_errors")), "peer accounting failure")
    kind = client["case"]
    if kind == "tcp-fixed":
        streams = count(client, "threads") * count(client, "flows_per_thread")
        require(client["tcp_latency_probes"] is True and
                count(client, "tcp_probe_connections") == count(peer, "tcp_echo_connections")
                == client["threads"] and count(peer, "tcp_requests") >= samples > 0
                and count(client, "tcp_download_streams_with_data")
                == count(client, "tcp_download_connections")
                == count(peer, "tcp_download_connections") == streams, "missing download or probe")
        delivered = count(client, "bytes")
        require(0 < delivered <= count(peer, "tcp_offered_bytes"), "no witnessed TCP delivery")
    elif kind == "tcp-new":
        attempts, completed = count(client, "attempts"), count(client, "completed")
        settled = attempts - result["cancelled_at_deadline"]
        require(0 < completed == samples <= count(peer, "tcp_requests") <= attempts and
                settled == completed + result["errors"] + result["timeouts"], "TCP-new accounting")
        delivered = count(client, "bytes")
        require(delivered == completed * 24, "not a 24-byte echo")
        for phase in ("connect", "send", "echo"):
            key = f"tcp_{phase}_timeouts"
            result[key] = count(client, key)
        require(sum(result[f"tcp_{p}_timeouts"] for p in ("connect", "send", "echo"))
                == result["timeouts"], "timeout attribution mismatch")
        require(count(client, "tcp_inflight_at_deadline") == result["cancelled_at_deadline"],
                "deadline cancellations changed")
        for key in ("attempts", "completed"):
            bins = client[f"tcp_{key}_per_interval"]
            require(isinstance(bins, list) and len(bins) == (count(client, "requested_ms") + 999) // 1000
                    and all(type(v) is int and v >= 0 for v in bins) and sum(bins) == client[key],
                    "bad TCP interval ledger")
        for phase in ("connect", "echo"):
            prefix = "tcp_" + phase
            n = count(client, prefix + "_samples")
            lost = count(client, prefix + "_overflow_samples")
            require(completed <= n <= attempts and lost <= n and (phase != "echo" or n == completed),
                    "invalid TCP phase samples")
            for rank in (50, 95, 99):
                key = f"{prefix}_p{rank}_upper_us"
                if (n * rank + 99) // 100 > n - lost:
                    require(client[key] is None, "unbounded phase percentile")
                else:
                    require(0 < count(client, key) <= 1000000, "bad phase percentile")
                result[key] = client[key]
        result.update(completed=completed, attempts=attempts, cps=completed / seconds,
                      timeout_rate=result["timeouts"] / settled, completion=completed / attempts)
    else:
        require(kind in ("udp-burst", "udp-fixed"), "unexpected workload")
        packets, offered = count(client, "packets"), count(client, "offered_packets")
        received, duplicates = count(peer, "udp_received_packets"), count(peer, "udp_duplicates")
        unique = received - duplicates
        tuples = count(peer, "underlay_unique_tuples")
        require(count(peer, "udp_received_bytes") == received * 1200
                and 0 < unique <= packets <= offered and 0 < tuples <= unique
                and tuples <= count(client, "input_unique_udp_tuples")
                and packets + count(client, "udp_send_errors") == offered,
                "zero or inconsistent peer UDP delivery")
        delivered = unique * 1200
        result.update(delivery=unique / offered, delivered_packets=unique, tuples=tuples,
                      duplicates=duplicates, offered=offered, sent=packets, received=received)
        if kind == "udp-fixed":
            require(result["probe_requests"] > 0 and samples + result["timeouts"] +
                    result["cancelled_at_deadline"] <= result["probe_requests"], "UDP probe accounting")
        if kind == "udp-burst":
            burst = count(client, "burst_ns")
            first, last = count(client, "first_reply_ns"), count(client, "last_reply_ns")
            require(samples == unique == tuples == packets == offered == 16 and
                    burst - client["start_monotonic_ns"] >= count(client, "silence_ms") * 1000000
                    and burst < first <= last <= client["end_monotonic_ns"], "invalid burst replies")
            result.update(first_us=(first - burst) / 1000, last_us=(last - burst) / 1000)
    if count(client, "offered_rate"):
        scheduled = count(client, "pacing_scheduled")
        offered = result["attempts" if kind == "tcp-new" else "offered"]
        require(scheduled > 0 and scheduled == (client["offered_rate"] * client["requested_ms"] + 999) // 1000
                and offered + result["pacing_missed"] == scheduled, "invalid pacing ledger")
        result["miss_rate"] = result["pacing_missed"] / scheduled
        if kind == "tcp-new":
            result["completion"] = completed / scheduled
    result.update(seconds=seconds, delivered_bytes=delivered, mbps=delivered * 8 / seconds / 1e6)
    return result


# Explicit allowlists: gauges, peaks, high watermarks and lifetime max never enter a delta.
TUN = {
    "tun.status": "captured runtime_drops policy_drops",
    "tun.flow_stack": "accepted_originals rejected_originals return_packets return_submitted write_failed",
    "tun.return_detail": "no_credit no_stamp no_buffer",
    "tun.copies": "bytes",
    "tun.capture_capacity": "alloc_failures read_pauses read_resumes",
}
LIVE = {
    "primary.rejection": "credit enqueue",
    "flow.runtime": "capacity_misses",
    "flow_stack.status": "broker_requests broker_replies broker_stale broker_rejected sockets_created sockets_closed",
    "flow_stack.resources": "pcb_allocations pcb_frees",
    "flow_stack.udp_send": "calls requested datagrams partial blocked",
    "flow_stack.tcp_progress": "interest_changes read_pauses read_resumes",
    "flow_stack.driver": "schedules ready_wakes timer_wakes empty_steps",
}
OPTIONAL = {
    "flow_stack.lifecycle": "sessions_created sessions_closed",
    "flow_stack.direct_auth": "hits fallbacks",
    "flow_stack.admission": "session_reject_tcp session_reject_udp pcb_reject_tcp pcb_reject_udp",
    "flow_stack.broker_wait_histogram": "lt1_ms lt5_ms lt20_ms lt100_ms lt500_ms ge500_ms",
    "flow_stack.work": "step_session_visits step_local_visits step_closing_visits tcp_return_deferrals",
    "tun.capture_pause": "pause_pending_full pause_next_slot_busy pause_native_buffer pause_primary_pressure",
    "tun.capture_resume": "resume_original_freed resume_return_freed resume_buffer_retry resume_credit_available resume_without_progress",
    "tun.return_pressure": "return_credit_empty_transitions return_credit_recoveries return_credit_sequence_exhausted",
}


def one(raw, prefix):
    rows = quick.rows(raw, prefix + " ")
    require(len(rows) == 1, f"expected one {prefix} row")
    return rows[0]


def number(row, key):
    value = row.get(key, "")
    require(re.fullmatch("[0-9]+", value), "missing or invalid CLI field: " + key)
    return int(value)


def delta(old, new, field):
    diff = number(new, field) - number(old, field)
    require(diff >= 0, "counter reset: " + field)
    return diff


def counter_delta(before, after, *, live=False):
    generation = number(one(before, "tun.status"), "generation")
    require(generation > 0, "missing generation")
    counters = dict(TUN)
    if live:
        counters.update(LIVE)
        counters.update({k: v for k, v in OPTIONAL.items() if k + " " in before or k + " " in after})
    result = {"generation": generation}
    for prefix, keys in counters.items():
        old, new = one(before, prefix), one(after, prefix)
        for row in (old, new):
            if prefix in ("tun.status", "flow.runtime", "primary.rejection", "flow_stack.status"):
                require(number(row, "generation") == generation, "generation changed")
            if prefix == "tun.status":
                require(row.get("enabled") == row.get("attached") == "1", "TUN not attached")
            if "owner" in row or "worker" in row:
                require(row.get("owner", row.get("worker")) == "0", "unexpected N1 identity")
        for key in keys.split():
            name = "copy_bytes" if prefix == "tun.copies" else key
            if prefix in LIVE or prefix in OPTIONAL:
                name = prefix + "." + key
            result[name] = delta(old, new, key)
    if live:
        def failures(raw):
            rows = quick.rows(raw, "flow_stack.failure ")
            by_reason = {r["reason"]: r for r in rows if r["owner"] == "0"}
            require(len(rows) == len(by_reason) and {"SESSION_CAPACITY", "PCB_CAPACITY"} <= by_reason.keys(),
                    "missing or duplicate owner failures")
            return by_reason
        old, new = failures(before), failures(after)
        require(old.keys() == new.keys(), "failure vocabulary changed within generation")
        result["failures"] = {k: delta(old[k], new[k], "count") for k in old}
    return result


def stat(raw):
    tid, rest = raw.split(" (", 1)
    name, fields = rest.rsplit(") ", 1)
    values = fields.split()  # Starts at field 3 (state), not at PID.
    return name, (int(tid), int(values[19])), int(values[11]) + int(values[12])


def cpu_seconds(before, after, hz):
    require(hz > 0, "invalid CLK_TCK")
    def tasks(text):
        parsed = [stat(line) for line in text.splitlines()]
        result = {identity: (name, ticks) for name, identity, ticks in parsed}
        require(len(parsed) == len(result) and
                {"vpp_main", "vpp_wk_0", "vpp_wk_1"} <= {name for name, _ in result.values()},
                "missing or duplicate VPP task")
        return result
    old, new = tasks(before), tasks(after)
    require(old.keys() == new.keys(), "VPP task identity changed")
    seconds = {"vpp": 0.0}
    for key, (name, ticks) in new.items():
        require(name == old[key][0] and ticks >= old[key][1], "VPP task reset")
        value = (ticks - old[key][1]) / hz
        seconds["vpp"] += value
        if name in ("vpp_wk_0", "vpp_wk_1"):
            seconds["owner" if name == "vpp_wk_0" else "io"] = value
    return seconds


def memory(raw):
    values = {}
    for field in ("Rss", "Pss"):
        matches = re.findall(rf"^{field}:\s+(\d+) kB\s*$", raw, re.M)
        require(len(matches) == 1, "missing smaps_rollup " + field)
        values[field.lower() + "_mib"] = int(matches[0]) / 1024
    return values


def flow_progress(before, after, client):
    """Require new original activity for this UID/peer, not an old seq flow."""
    tcp = client["case"].startswith("tcp")
    def records(raw):
        result = {}
        for row in quick.rows(raw, "flow.entry "):
            if row.get("uid") != str(UID) or row["protocol"] != ("6" if tcp else "17"):
                continue
            src, dst = ("a", "b") if row["origin_is_a"] == "1" else ("b", "a")
            port = int(row["port_" + dst])
            if row["key_" + dst] != PEER_KEY or not PORT <= port < PORT + (1 if tcp else 64):
                continue
            local = int(row["port_" + src])
            base = client["fixed_source_port_base"]
            if base and local != (base if client["case"] == "udp-burst" else base + port - PORT):
                continue
            identity = (row["incarnation"], row["key_" + src], local, port)
            result[identity] = number(row, "orig_packets")
        return result
    old = records(before)
    return sum(n > old.get(k, 0) for k, n in records(after).items())


def verify_rules(text):
    # Android splits the UID set around excluded apps. Require a 13000 VPN
    # range covering this exact shell before our one destination-specific rule.
    routes = re.findall(r"^13000:\s+.*?uidrange (\d+)-(\d+).*?lookup tun\d+\b", text, re.M)
    require(any(int(lo) <= UID <= int(hi) for lo, hi in routes),
            "UID 2000 has no priority-13000 Android VPN rule")
    matches = re.findall(r"^(\d+):\s+.*?\bto 10\.251\.99\.2(?:/32)?\s+lookup main\b", text, re.M)
    require(matches == ["14000"], "ambiguous or missing priority-14000 peer rule")


def measure(folder, index):
    name = folder.name
    meta = read(folder / "window.json")
    spec = workload(name, index["mode"])
    require(meta["spec"] == spec, "wrong workload")
    generation = count(meta, "generation")
    owner, io = map(int, index["placement"].split(","))

    def pair(suffix):
        return [(folder / f"{side}-{suffix}.txt").read_text(errors="replace")
                for side in ("before", "after")]

    before, after = pair("cli")
    for cli, environment, rules in zip((before, after), pair("environment"), pair("rules")):
        verify_rules(rules)
        layout = quick.thread_rows(cli)
        quick.validate_vpn_layout(layout, [owner], io, cli)
        actual = dict(re.findall(r"Name:\s+(\S+)\s+Cpus_allowed_list:\s+(\S+)", environment))
        require(all(actual.get(t["name"]) == str(t["lcore"]) for t in layout), "CPU affinity mismatch")
        require("\nBENCHCLI_DONE\n" in cli and "unknown input" not in cli
                and "Thread 2 vpp_wk_1" in cli and any(
                    line.startswith("default-numa-") and line.split()[4:6] == ["10240", "2048"]
                    for line in cli.splitlines()), "incomplete CLI or wrong buffer pool")
    # Filter bulky per-flow rows before walking the scalar counters.
    compact = ["\n".join(line for line in raw.splitlines() if line.startswith(
        ("tun.", "primary.", "flow.runtime ", "flow_stack."))) for raw in (before, after)]
    counters = counter_delta(*compact, live=True)
    require(counters["generation"] == generation, "generation mismatch")
    ticks = count(index, "clock_ticks")
    cpu = cpu_seconds(*pair("stat"), ticks)
    a, b = map(stat, pair("runtime-stat"))
    require(a[:2] == b[:2] and b[2] >= a[2], "RuntimeService process changed")
    cpu["runtime"] = (b[2] - a[2]) / ticks
    t0, t1 = (float(t.split()[0]) for t in pair("uptime"))
    require(t1 > t0 and math.isfinite(t1 - t0), "invalid CPU interval")
    start, end = map(memory, pair("smaps_rollup"))
    result = dict(delta=counters, cpu_seconds=cpu, cpu_interval_s=t1 - t0,
                  memory_before=start, **end)
    if name == "idle":
        quick.validate_vpn_window(generation, {}, before, after, 1)
        require(t1 - t0 >= spec["requested_ms"] / 1000 - .01, "short idle interval")
        result["idle_cpu_pct"] = cpu["vpp"] * 100 / (t1 - t0)
        return result

    client, peer, reset = (read(folder / f"{key}.json") for key in ("client", "peer", "reset"))
    require(all(type(client.get(k)) is type(v) and client[k] == v for k, v in spec.items()),
            "client did not execute frozen workload")
    case_id = count(meta, "case_id")
    require(count(reset, "case_id") == case_id and count(reset, "tcp_control_requests") == 1
            and count(peer, "tcp_control_requests") == 2 and not any(count(reset, k) for k in
                ("udp_received_packets", "tcp_offered_bytes", "tcp_requests")), "missing peer reset")
    quick.validate_vpn_window(generation, client, before, after, 1)
    result.update(endpoint(client, peer, case_id))
    require(spec["requested_ms"] / 1000 <= result["seconds"] <= spec["requested_ms"] / 1000 + .5,
            "client missed its duration")
    flows = flow_progress(before, after, client)
    require(flows > 0 and counters["captured"] > 0 and counters["accepted_originals"] > 0,
            "no matching UID/peer flow, TUN capture or HEV admission")
    if spec["case"].startswith("udp-"):
        require(counters["flow_stack.udp_send.datagrams"] >= result["delivered_packets"],
                "peer UDP delivery exceeds HEV sends")
    cold_auth = (counters["flow_stack.status.broker_requests"]
                 + counters.get("flow_stack.direct_auth.hits", 0))
    if name.startswith("idle-burst"):
        require(cold_auth >= 16, "missing cold authorizations")
    if name.startswith("warm-"):
        require(cold_auth == 0, "warm burst opened a new socket")
    cpu["generator"] = client["generator_cpu_seconds"]
    cpu["peer"] = peer["peer_cpu_seconds"] - reset["peer_cpu_seconds"]
    require(all(math.isfinite(v) and v >= 0 for v in cpu.values()), "invalid CPU delta")
    result.update(matching_flows=flows, drop_rate=counters["runtime_drops"] / counters["captured"],
                  credit_rate=counters["no_credit"] / counters["return_packets"]
                  if counters["return_packets"] else None)
    for task, seconds in cpu.items():
        result[task + "_s_gib"] = seconds * (1 << 30) / result["delivered_bytes"]
    if spec["case"] == "tcp-new":
        def tcp_creates(text):
            tcp = [row for row in quick.rows(text, "flow.protocol ") if row["protocol"] == "tcp"]
            require(len(tcp) == 1, "missing TCP creation ledger")
            return number(tcp[0], "creates")
        created = tcp_creates(after) - tcp_creates(before)
        result["tcp_creates"] = created
        tracked = not counters["flow.runtime.capacity_misses"] and created >= result["completed"]
        result["tracked_cps"] = result["cps"] if tracked else None
        result["us_per_connection"] = cpu["vpp"] * 1e6 / result["completed"]
    if spec["case"] == "udp-fixed":
        result["us_per_packet"] = cpu["vpp"] * 1e6 / result["delivered_packets"]
    if name == "tcp64":
        samples = [json.loads(line) for line in (folder / "rss.jsonl").read_text().splitlines()]
        samples = [s for s in samples if client["start_monotonic_ns"] <= s["monotonic_ns"]
                   <= s["read_end_ns"] <= client["end_monotonic_ns"]]
        main = next(stat(line)[1] for line in pair("stat")[0].splitlines()
                    if stat(line)[0] == "vpp_main")
        require(len(samples) >= 4 * result["seconds"] and all(
            (s["pid"], s["start_ticks"]) == main and s["threads"][0]["tid"] == s["pid"]
            for s in samples), "incomplete TCP64 RSS samples")
        result["sampled_peak_mib"] = max(s["threads"][0]["rss_pages"] * s["page_size"]
                                         for s in samples) / (1 << 20)
    return result


def collect(folder):
    index = read(folder / "campaign.json")
    require(index["schema"] == "max5-vpn-v1" and index["cleanup"] is True
            and index["status"] in ("COMPLETE", "INVALID") and index["mode"] in ("quick", "full")
            and index["placement"] in PLACEMENTS, "unfinished campaign or invalid placement")
    schedule = groups(index["mode"])
    require(index["windows"] == [name for group in schedule for name in group], "incomplete schedule")
    generations, data = set(), {}
    errors = dict(index["errors"])
    for group in schedule:
        first = folder / group[0]
        state = read(first / "runtime.json")
        stopped = read(first / "stopped.json")
        generation = int(state["generation"])
        require(state["profile"] == "vpn" and state["protectionRunning"] == "true"
                and stopped["state"] == "stopped" and stopped["mayBeActive"] == "false"
                and generation not in generations, "invalid VPN lifetime")
        generations.add(generation)
        quick.validate_vpn_stop((first / "native-stop.txt").read_text(), generation, 1)
        for case_id, name in enumerate(group, start=1):
            try:
                path = folder / name
                meta = read(path / "window.json")
                require(meta["generation"] == generation and meta["case_id"] == case_id,
                        "case or sequence generation mismatch")
                metrics = measure(path, index)
                errors.pop(name, None)
                data[name] = metrics
            except (ValueError, RuntimeError, OSError, KeyError, TypeError, ArithmeticError) as error:
                errors[name] = str(error)
    return dict(path=str(folder), index=index, data=data, errors=errors)


def p99(values):
    return sorted(values)[math.ceil(.99 * len(values)) - 1]


def gates_for(name, pairs):
    """Ratios use paired observations. Hard per-window limits use the worst window."""
    rows = []
    a, b = zip(*pairs)

    def gate(label, left, right, limit, ok):
        rows.append(dict(window=name, metric=label, baseline=left, candidate=right,
                         limit=limit, status="OPEN" if ok is None else "PASS" if ok else "FAIL"))

    def values(side, key):
        return [x[key] if key in x else x["delta"][key] for x in side]

    def bound(key, limit, minimum=False):
        def worst(side):
            v = values(side, key)
            return None if None in v else (min if minimum else max)(v)
        left, right = worst(a), worst(b)
        gate(key, left, right, ("≥ " if minimum else "≤ ") + str(limit),
             right is not None and (right >= limit if minimum else right <= limit))

    def ratio(key, target, minimum=True):
        old, new = values(a, key), values(b, key)
        valid = all(v is not None and v > 0 for v in old + new)
        change = median(y / x for x, y in zip(old, new)) if valid else None
        gate(key, median(old) if None not in old else None, median(new) if None not in new else None,
             ("≥ " if minimum else "≤ ") + str(target) + "×",
             (change >= target if minimum else change <= target) if valid else None)
        rows[-1]["paired_ratio"] = change

    if name == "idle":
        for key in ("rss_mib", "pss_mib"):
            old, new = values(a, key), values(b, key)
            gate(key, median(old), median(new), "≤ A + 2 MiB", all(y <= x + 2 for x, y in zip(old, new)))
        bound("idle_cpu_pct", 1)
        return rows

    bound("write_failed", 0)
    if "burst" in name:
        bound("latency_samples", 16, True)
        bound("errors", 0)
        bound("timeouts", 0)
        bound("duplicates", 0)
        bound("last_us", 900000)
        for key in ("first_us", "last_us"):
            x, y = p99(values(a, key)), p99(values(b, key))
            gate("p99_" + key, x, y, "≤ 1.05×", y <= 1.05 * x)
        return rows

    short = name.removeprefix("seq-")
    if short in ("tcp64", "tcp1"):
        ratio("mbps", 1.15 if short == "tcp64" else 1.10)
        bound("p99_upper_us", 300000 if short == "tcp64" else 8000)
        bound("timeouts", 0)
        bound("errors", 0)
        if short == "tcp64":
            bound("p50_upper_us", 20000)
            bound("drop_rate", .01)
            bound("credit_rate", .05)
            if name == "tcp64":
                ratio("sampled_peak_mib", 1.05, False)
        else:
            bound("runtime_drops", 0)
    elif short.startswith("tcp-new"):
        bound("flow.runtime.capacity_misses", 0)
        bound("tracked_cps", 0, True)
        if short == "tcp-new":
            if name.startswith("seq-"):
                bound("cps", 200, True)
            else:
                ratio("cps", 1)
            bound("timeout_rate", .01)
            bound("p50_upper_us", 30000)
            bound("p99_upper_us", 150000)
        else:
            bound("completion", .99 if short.endswith("100") else .98, True)
    else:
        bound("duplicates", 0)
        bound("tuples", 64, True)
        thresholds = {"udp-8k": .999, "udp-12k": .995, "udp-16k": .99, "udp-24k": .98}
        if short == "udp-unpaced":
            ratio("mbps", 1.20)
        if short in thresholds:
            bound("delivery", thresholds[short], True)
            bound("latency_samples", 1, True)
            for fault in ("SESSION_CAPACITY", "PCB_CAPACITY"):
                x, y = [max(row["delta"]["failures"][fault] for row in side) for side in (a, b)]
                gate(fault, x, y, "0", y == 0)
    if "miss_rate" in b[0]:
        bound("miss_rate", .01)
        if any(row["miss_rate"] > .01 for row in a):
            gate("baseline pacing", max(values(a, "miss_rate")), None, "≤ 0.01", False)
    ratio("vpp_s_gib", 1.03, False)
    return rows


def compare(baselines, candidates):
    require(len(baselines) == len(candidates) > 0, "supply one candidate per baseline")
    runs = [collect(Path(folder)) for folder in (*baselines, *candidates)]
    indices = [r["index"] for r in runs]
    n = len(baselines)
    for key in ("serial", "rules_sha256", "android_sha256", "placement", "mode", "clock_ticks"):
        require(len({idx[key] for idx in indices}) == 1, "unmatched " + key)
    for side in (indices[:n], indices[n:]):
        require([idx["started_ns"] for idx in side] == sorted(idx["started_ns"] for idx in side),
                "pair each arm in acquisition order")
        require(len({idx["apk_sha256"] for idx in side}) == 1
                and all(idx["switches"] == side[0]["switches"] for idx in side), "mixed artifacts")
    require(indices[0]["apk_sha256"] != indices[n]["apk_sha256"], "identical APKs")
    require(len({idx["started_ns"] for idx in indices}) == 2 * n, "repeated campaign")
    order = "".join(side for _, side in sorted((idx["started_ns"], "A" if i < n else "B")
                                               for i, idx in enumerate(indices)))
    rows = []
    for group in groups(indices[0]["mode"]):
        for name in group:
            pairs = [(a["data"][name], b["data"][name]) for a, b in zip(runs[:n], runs[n:])
                     if name in a["data"] and name in b["data"]]
            if len(pairs) == n:
                rows.extend(gates_for(name, pairs))
            else:
                rows.append(dict(window=name, metric="paired evidence", baseline=None, candidate=None,
                                 limit=f"{n} pairs", status="FAIL"))
    # A starvation reproduction (zero delivery) is never a denominator.
    # Show B's recovery independently even when that invalidates the A pair.
    def recovered(run):
        data = run["data"]
        if not all(key in data for key in SEQUENCE):
            return False
        tcp, udp = data["seq-tcp-new"], data["seq-udp-12k"]
        return (tcp["tracked_cps"] is not None and tcp["tracked_cps"] >= 200
                and tcp["timeout_rate"] <= .01 and udp["delivery"] >= .995
                and udp["tuples"] == 64 and not udp["duplicates"] and udp["latency_samples"] > 0
                and udp["miss_rate"] <= .01)

    gates = {"candidate sequence recovery": "PASS" if all(map(recovered, runs[n:])) else "FAIL",
             "full ABBA + BAAB": "PASS" if indices[0]["mode"] == "full"
             and order.startswith("ABBABAAB") else "OPEN"}
    gates["healthy scalar reference"] = "PASS" if (
        all(v == "OFF" for v in indices[0]["switches"].values())
        and all("udp-unpaced" in r["data"] and "tcp-new" in r["data"]
                and r["data"]["tcp-new"]["tracked_cps"] is not None
                and r["data"]["tcp-new"]["timeout_rate"] <= .01
                and r["data"]["udp-unpaced"]["tuples"] == 64
                and not r["data"]["udp-unpaced"]["duplicates"] for r in runs[:n])) else "OPEN"
    for name in ("tcp1", "tcp64"):
        enough = all(sum(run["data"].get(name, {}).get("latency_samples", 0) for run in side)
                     >= 1000 for side in (runs[:n], runs[n:]))
        gates[name + " ≥1000 probes/arm"] = "PASS" if enough else "OPEN"
    for key in ("scheduler wakeups ≤1.05×", "measured idle power ≤1.05×",
                "thermal parity and long-run resource recovery"):
        gates[key] = "OPEN"
    statuses = list(gates.values()) + [r["status"] for r in rows]
    measured = "FAIL" if any(row["status"] == "FAIL" for row in rows) else (
        "OPEN" if any(row["status"] == "OPEN" for row in rows) else "PASS")
    return dict(measured=measured, status="FAIL" if "FAIL" in statuses else "OPEN" if "OPEN" in statuses else "PASS",
                order=order, pairs=n, gates=gates, rows=rows, runs=runs)


def markdown(report):
    def fmt(value):
        if value is None:
            return "—"
        return f"{value:.6g}" if isinstance(value, float) else str(value)
    lines = [f"# MAX4v2 → MAX5 · {report['status']}", "",
             f"Measured windows: {report['measured']}. Order: {report['order']}. {report['pairs']} paired run(s). "
             "Ratios: median of B/A pairs. Absolute limits: worst window. Rates are fractions.",
             "", "| Window | Metric | A | B | B/A | Limit | Gate |",
             "|---|---|---:|---:|---:|---|---|"]
    for row in report["rows"]:
        lines.append("| " + " | ".join(fmt(row.get(k)) for k in
                     ("window", "metric", "baseline", "candidate", "paired_ratio", "limit", "status")) + " |")
    lines += ["", *[f"- {key}: {value}" for key, value in report["gates"].items()],
              "", "## Per-window accounting", "",
              "CPU: owner / I/O / VPP / RuntimeService seconds per delivered GiB. "
              "UDP rates use distinct peer receipts. Missing or unbounded latency is —.", "",
              "| Arm | Window | Mbps | CPS / tracked | p50 / p95 / p99 µs | Samples | "
              "Timeouts (connect/send/echo) | Errors / cancelled / missed | CPU | "
              "TUN / accepted / rejected | UDP unique / offered |",
              "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for run in report["runs"]:
        idx = run["index"]
        for name, result in run["data"].items():
            def show(*keys):
                return " / ".join(fmt(result.get(k)) for k in keys)
            d = result["delta"]
            lines.append(f"| {idx['label']} | {name} | {show('mbps')} | {show('cps', 'tracked_cps')} | "
                         f"{show('p50_upper_us', 'p95_upper_us', 'p99_upper_us')} | {show('latency_samples')} | "
                         f"{show('timeouts')} ({show('tcp_connect_timeouts', 'tcp_send_timeouts', 'tcp_echo_timeouts')}) | "
                         f"{show('errors', 'cancelled_at_deadline', 'pacing_missed')} | "
                         f"{show('owner_s_gib', 'io_s_gib', 'vpp_s_gib', 'runtime_s_gib')} | "
                         f"{d['captured']} / {d['accepted_originals']} / {d['rejected_originals']} | "
                         f"{show('delivered_packets', 'offered')} |")
    lines += ["", "## Evidence"]
    for run in report["runs"]:
        idx = run["index"]
        lines.append(f"- {idx['label']} · {idx['placement']} · {idx['switches']} · {run['path']}")
        lines.extend(f"  - {key}: {error}" for key, error in run["errors"].items())
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, action="append", required=True)
    parser.add_argument("--candidate", type=Path, action="append", required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()
    result = compare(args.baseline, args.candidate)
    args.out_dir.mkdir(parents=True, exist_ok=False)
    (args.out_dir / "report.json").write_text(json.dumps(result, indent=2, allow_nan=False) + "\n")
    (args.out_dir / "report.md").write_text(markdown(result))
    print(result["status"], args.out_dir)
    return {"PASS": 0, "FAIL": 1, "OPEN": 2}[result["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
