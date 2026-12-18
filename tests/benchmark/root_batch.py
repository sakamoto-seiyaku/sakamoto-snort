#!/usr/bin/env python3
"""One ordinary Root cell: frozen applicable rules, VPP CPU / qualified SUCCEEDED.

Reuse a pixel_quick prepare manifest, adding rules_count, rules_revision and
applicable_rule_versions. This collector never edits rules or installs artifacts.
--inspect reads current identity/diagnostics without starting or stopping runtime.
Optional peer_control_host/peer_control_port route host queries separately from
the device traffic peer_host/peer_port (for example an adb-forwarded local peer).
worker_cpu_ids selects one or two ordered Root owners for this cell only; omit
it to use saved W2 placement. read_budget (1..64) tunes all four Root lanes.
"""
import argparse
import base64
import concurrent.futures
import hashlib
import json
from pathlib import Path
import re
import shlex
import signal
import socket
import struct
import time
import xml.etree.ElementTree as ET

import pixel_quick as quick

COMMANDS = ["show threads", "show runtime", "show product topology", "show product batch", "show product primary",
            "show product completion", "show product root receive",
            "show product root lanes", "show product flows",
            "show product policy-index", "show product rule-budget"]
SCOPE = "root_ordinary_subject_l4_succeeded"
LANES = range(4)
PLACEMENT = "shared_prefs/worker-placement.xml"
ZERO_FIELDS = ("ready_mask", "graph_enabled", "graph_accepting", "pending",
               "buffers", "obligations", "handoffs", "completion_frames")


def save(output, name, value):
    (output / name).write_text(value if isinstance(value, str)
                               else json.dumps(value, indent=2) + "\n")
    return value


def query_peer(manifest, case_id, operation="Q"):
    return quick.peer_query(manifest.get("peer_control_host", manifest["peer_host"]),
                            manifest.get("peer_control_port", manifest["peer_port"]),
                            case_id, operation)


def marker_rows(raw, marker):
    """The identifier in batch.thread=1 is part of the row, not a prefix."""
    return [quick.fields(line[line.index(marker):]) for line in raw.splitlines()
            if marker in line and (not line.index(marker) or line[line.index(marker)-1].isspace())]


def counter(row, key):
    value = row.get(key)
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,20}", value) or int(value) >= 1 << 64:
        raise RuntimeError("missing or invalid diagnostic counter: " + key)
    return int(value)


def integer(row, key):
    value = row.get(key)
    if type(value) is not int or value < 0:
        raise RuntimeError("missing or invalid measurement counter: " + key)
    return value


def one_row(raw, prefix):
    values = quick.rows(raw, prefix)
    if len(values) != 1:
        raise RuntimeError("missing or ambiguous diagnostic: " + prefix)
    return values[0]


def owner_count(worker_cpu_ids):
    return 2 if worker_cpu_ids is None else len(worker_cpu_ids)


def indexed_rows(raw, prefix, key, count):
    rows = quick.rows(raw, prefix)
    if sorted(row.get(key, "") for row in rows) != [str(i) for i in range(count)]:
        raise RuntimeError(f"missing, duplicate or unexpected {prefix}{key}")
    return sorted(rows, key=lambda row: int(row[key]))


def batch(raw, expected, worker_cpu_ids=None):
    enabled, qualification = marker_rows(raw, "batch.enabled="), marker_rows(raw, "batch.qualification=")
    if len(enabled) != 1 or enabled[0]["batch.enabled"] != str(int(expected == "on")):
        raise RuntimeError("batch backend differs from --expect-batch")
    if (len(qualification) != 1 or qualification[0]["batch.qualification"] != "1"
            or qualification[0].get("scope") != SCOPE):
        raise RuntimeError("Policy-Qualified SUCCEEDED instrumentation is OFF or has the wrong scope")
    qualified = counter(qualification[0], "policy_qualified_succeeded")
    if "cpu_ns" not in qualification[0]:
        raise RuntimeError("missing same-barrier VPP process CPU counter")
    cpu_ns = counter(qualification[0], "cpu_ns")
    matched_fields = ("policy_qualified_matched_allow_succeeded",
                      "policy_qualified_matched_drop_succeeded")
    if any(key not in qualification[0] for key in matched_fields):
        raise RuntimeError("missing matched verdict success counters")
    matched_allow, matched_drop = (counter(qualification[0], key) for key in matched_fields)
    if matched_allow + matched_drop > qualified:
        raise RuntimeError("matched successful verdicts exceed qualified packets")
    threads = sorted(marker_rows(raw, "batch.thread="), key=lambda row: int(row["batch.thread"]))
    count = owner_count(worker_cpu_ids)
    ids = list(range(count + 1)) if expected == "on" else []
    if [int(row["batch.thread"]) for row in threads] != ids:
        raise RuntimeError(f"unexpected main + W{count} batch counters for backend {expected}")
    return {"config": enabled[0], "qualified_succeeded": qualified, "cpu_ns": cpu_ns,
            "matched_allow_succeeded": matched_allow, "matched_drop_succeeded": matched_drop,
            "threads": threads}


SCHED_FIELDS = ("loops", "epolls", "sleeps", "fd_wakeups", "wake_requests", "wakeups")


def thread_layout(raw, worker_cpu_ids=None):
    values = quick.thread_rows(raw)
    count = owner_count(worker_cpu_ids)
    roles = [(0, "vpp_main")] + [(i + 1, f"vpp_wk_{i}") for i in range(count)]
    if ([(row["id"], row["name"]) for row in values] != roles
            or len({row["tid"] for row in values}) != count + 1):
        raise RuntimeError(f"ordinary Root requires VPP main + W{count}")
    cpus = [row["lcore"] for row in values[1:]]
    if (values[0]["lcore"] != 0 or any(not 1 <= cpu < 1024 for cpu in cpus)
            or worker_cpu_ids is not None and cpus != list(worker_cpu_ids)):
        raise RuntimeError("VPP thread CPU placement mismatch")
    return values


def schedule(raw, layout):
    # 26.10's show runtime reports rates, not cumulative scheduler counts.
    # Join its per-worker policy vectors to the actual show threads counters.
    threads, current, runtime = {}, None, {}
    for line in quick.thread_lines(raw):
        match = quick.THREAD.fullmatch(line)
        if match:
            index, name, tid, cpu, tail = match.groups()
            values = tail.split()
            if (name in threads or len(values) != len(SCHED_FIELDS)
                    or dict(id=int(index), name=name, tid=int(tid), lcore=int(cpu)) not in layout):
                raise RuntimeError("invalid scheduler thread identity or columns")
            fields = dict(zip(SCHED_FIELDS, values))
            threads[name] = {key: counter(fields, key) for key in SCHED_FIELDS}
        header = re.fullmatch(r"Thread (\d+) (vpp_\S+) \(lcore (\d+)\)\s*", line.strip())
        if header:
            current = header[2]
            if current in runtime or not any((t["id"], t["name"], t["lcore"]) ==
                    (int(header[1]), current, int(header[3])) for t in layout):
                raise RuntimeError("show runtime thread mismatch")
            runtime[current] = {}
        if current and "loops/sec" in line:
            rate = re.search(r"loops/sec\s+([0-9]+(?:\.[0-9]+)?)\s*$", line)
            if not rate or "loops_per_second" in runtime[current]:
                raise RuntimeError("invalid runtime loop rate")
            runtime[current]["loops_per_second"] = float(rate[1])
        if current and line.strip().startswith("product-packet-policy "):
            parts = line.split()
            if len(parts) < 7 or "policy_vectors" in runtime[current]:
                raise RuntimeError("invalid runtime policy vectors")
            runtime[current]["policy_vectors"] = counter({"vectors": parts[-4]}, "vectors")
    if set(threads) != {t["name"] for t in layout} or set(runtime) != set(threads):
        raise RuntimeError("missing thread scheduler/runtime counters")
    for name in threads:
        if "loops_per_second" not in runtime[name]:
            raise RuntimeError("missing runtime loop rate")
        threads[name].update(runtime[name])
    return threads


def schedule_delta(before, after, layout):
    old, new = schedule(before, layout), schedule(after, layout)
    result = {}
    for name, row in new.items():
        fields = list(SCHED_FIELDS)
        if "policy_vectors" in old[name] or "policy_vectors" in row:
            # show runtime omits inactive nodes until their first call.
            fields.append("policy_vectors")
        delta = {key: row.get(key, 0) - old[name].get(key, 0) for key in fields}
        if min(delta.values()) < 0:
            raise RuntimeError("scheduler counter moved backwards: " + name)
        result[name] = delta
    return result


MEM_FIELDS = ("Rss", "Pss", "Private_Dirty")
BUFFER_MAP = "/memfd:buffers-numa-0"


def smaps_values(text):
    values = {}
    for line in text.splitlines():
        key = line.partition(":")[0]
        if key in MEM_FIELDS:
            m = re.fullmatch(r"\w+:\s+([0-9]+)\s+kB\s*", line)
            if not m or key in values:
                raise RuntimeError("malformed smaps field: " + key)
            values[key] = int(m[1])
    if set(values) != set(MEM_FIELDS):
        raise RuntimeError("missing smaps field")
    return values


def parse_smaps(raw):
    groups = {name: dict.fromkeys(MEM_FIELDS, 0)
              for name in ("anonymous", BUFFER_MAP, "native .so", "other")}
    blocks = re.split(r"(?m)^[0-9a-fA-F]+-[0-9a-fA-F]+\s+[-rwxps]{4}\s+[0-9a-fA-F]+"
                      r"\s+[\da-fA-F]+:[\da-fA-F]+\s+\d+[ \t]*(.*)$", raw)
    if len(blocks) < 3 or blocks[0].strip():
        raise RuntimeError("missing smaps mapping header")
    for name, text in zip(blocks[1::2], blocks[2::2]):
        name = name.strip().removesuffix(" (deleted)")
        if name == BUFFER_MAP:
            group = BUFFER_MAP
        elif not name or name.startswith(("[anon:", "[anon_shmem:", "[heap]", "[stack")):
            group = "anonymous"
        elif re.search(r"\.so(?:\.\d+)*$", name):
            group = "native .so"
        else:
            group = "other"
        for field, value in smaps_values(text).items():
            groups[group][field] += value
    return groups


def buffer_pool(raw):
    rows = [line.split()[1:] for line in raw.splitlines()
            if line.split()[:1] == ["default-numa-0"]]
    keys = ("index", "numa", "size", "data_size", "total", "available", "cached", "used")
    if len(rows) != 1 or len(rows[0]) != len(keys):
        raise RuntimeError("missing or ambiguous show buffers pool")
    values = dict(zip(keys, rows[0]))
    pool = {key: counter(values, key) for key in keys}
    if (not pool["total"] or not pool["data_size"] or pool["numa"] != 0
            or pool["total"] != pool["available"] + pool["cached"] + pool["used"]):
        raise RuntimeError("show buffers pool accounting mismatch")
    return pool


def capture_memory(device, output, pid):
    cli = save(output, "memory-cli.txt", device.cli("root", ["show buffers", "show memory"]))
    if not re.search(r"total: .+, used: .+, free: ", cli):
        raise RuntimeError("missing show memory response")
    rollup = save(output, "smaps_rollup.txt", device.root(f"cat /proc/{pid}/smaps_rollup"))
    mappings = save(output, "smaps.txt", device.root(f"cat /proc/{pid}/smaps", timeout=10))
    return {"rollup_kib": smaps_values(rollup), "mappings_kib": parse_smaps(mappings),
            "buffer_pool": buffer_pool(cli)}


def check_topology(raw, layout):
    # show product topology reports actual singleton sched_getaffinity masks.
    profiles = marker_rows(raw, "topology.profile=")
    count = len(layout) - 1
    if (len(profiles) != 1 or profiles[0].get("topology.profile") != "root"
            or profiles[0].get("ready") != "1"
            or any(profiles[0].get(key) != str(count) for key in
                   ("owner_count", "vpp_worker_count", "actual_vpp_workers"))):
        raise RuntimeError("Root topology owner count or readiness mismatch")
    main = one_row(raw, "topology.main ")
    owners = marker_rows(raw, "topology.owner=")
    actual = sorted((row["topology.owner"], row.get("thread_index", ""), row.get("actual_core", ""))
                    for row in owners)
    if (main.get("thread_index") != "0" or main.get("actual_core") != "0"
            or actual != [(str(i), str(i + 1), str(row["lcore"]))
                          for i, row in enumerate(layout[1:])]):
        raise RuntimeError("Root topology owner CPU affinity mismatch")


def resource_identity(raw, worker_cpu_ids=None):
    """Freeze capacity and placement, independently of memory cost/occupancy."""
    layout = thread_layout(raw, worker_cpu_ids)
    check_topology(raw, layout)
    count = owner_count(worker_cpu_ids)
    indexed_rows(raw, "flow.runtime ", "worker", count)
    indexed_rows(raw, "policy.worker ", "worker", count)
    pools = indexed_rows(raw, "flow.pool ", "worker", count)
    owners = [str(i) for i in range(count)]
    if (sorted(row["primary.owner"] for row in marker_rows(raw, "primary.owner=")) != owners
            or one_row(raw, "primary.status ").get("owner_failures") != "0"
            or any(row.get("wrong_owner") != "0" for row in pools)
            or any(row.get("worker") not in owners for row in quick.rows(raw, "flow.entry "))):
        raise RuntimeError("Root primary or flow ownership mismatch")
    receives = indexed_rows(raw, "root.receive ", "lane", len(LANES))
    lanes = indexed_rows(raw, "root.lane ", "lane", len(LANES))
    for i, lane in enumerate(lanes):
        family_lane = i % 2
        worker = family_lane % count
        thread = str(worker + 1)
        if (lane.get("family") != ("4" if i < 2 else "6")
                or lane.get("family_lane") != str(family_lane)
                or lane.get("worker") != str(worker) or lane.get("thread") != thread
                or any(lane.get(key) != receives[i].get(key) for key in ("family", "queue"))):
            raise RuntimeError(f"Root lane {i} owner mapping mismatch")
        # Idle lanes have no callback yet; getcpu is only sampled with tracing.
        callback = (lane.get("callback_thread"), lane.get("callback_tls"))
        if ((counter(lane, "captured") and callback != (thread, thread))
                or lane.get("cpu") not in ("4294967295", str(layout[worker + 1]["lcore"]))):
            raise RuntimeError(f"Root lane {i} callback placement mismatch")
    fields = {"root.receive ": ("lane", "family", "queue", "flags", "maxlen", "allocated"),
              "root.lane ": ("lane", "family", "family_lane", "worker", "thread", "queue"),
              "flow.runtime ": ("worker", "capacity")}
    result = {prefix.strip(): sorted([{key: row[key] for key in keys}
                                      for row in quick.rows(raw, prefix)], key=lambda row: json.dumps(row, sort_keys=True))
              for prefix, keys in fields.items()}
    capacity = one_row(raw, "capacity.status ")
    result["capacity.status"] = {key: capacity[key]
                                 for key in ("credits", "primary_slots", "completion_slots")}
    result["threads"] = [{key: row[key] for key in ("id", "name", "lcore")}
                         for row in layout]
    return result


def memory_footprint(raw):
    """Observe allocator cost without turning it into an A/B capacity gate."""
    flows = sorted([{key: int(row[key]) for key in ("worker", "allocated_bytes", "entry_bytes")}
                    for row in quick.rows(raw, "flow.runtime ")], key=lambda row: row["worker"])
    return {"flow_workers": flows,
            "flow_allocated_bytes_total": sum(row["allocated_bytes"] for row in flows)}


def rule_source(device, manifest, output, label, strict=True):
    encoded = device.root("base64 " + shlex.quote(manifest["rules_path"]), cleanup=True)
    payload = base64.b64decode("".join(encoded.split()), validate=True)
    (output / (label + "-rules.conf")).write_bytes(payload)
    if hashlib.sha256(payload).hexdigest() != manifest["rules_sha256"]:
        raise RuntimeError("frozen rule-source SHA-256 changed")
    # Decode identities only. VPP remains the sole compiler/evaluator.
    if len(payload) < 24 or not re.fullmatch(rb"SKRULE0[2-8]", payload[:8]):
        raise RuntimeError("unsupported or truncated rule-source identity header")
    revision, count, retained = struct.unpack_from("<QII", payload, 8)
    if not revision or count > 256 or retained > 4096 or count > retained:
        raise RuntimeError("invalid rule-source identity header")
    # product_rule_config.c decode(): SKRULE04+ adds 68 expression bytes.
    # SKRULE07/08 DNS sections follow the rule table, not individual rows.
    stride = 180 if payload[:8] >= b"SKRULE04" else 112
    offset = 24 + retained * 8
    if len(payload) < offset + count * stride:
        raise RuntimeError("truncated rule-source identities")
    retained_versions = struct.unpack_from(f"<{retained}Q", payload, 24)
    if (any((version >> 16) == 0 or (version & 0xffff) == 0 for version in retained_versions)
            or len({version >> 16 for version in retained_versions}) != retained):
        raise RuntimeError("invalid retained rule identity")
    available = set(retained_versions)
    versions = []
    for i in range(count):
        version, base = struct.unpack_from("<QQ", payload, offset + i * stride)
        if base or version not in available:
            raise RuntimeError("invalid, duplicate or unretained rule version")
        versions.append(version)
        available.remove(version)
    identity = {"revision": revision, "count": count, "versions": versions}
    save(output, label + "-rule-identity.json", identity)
    if (strict and count <= 0
            or "rules_count" in manifest and count != manifest["rules_count"]
            or "rules_revision" in manifest and revision != manifest["rules_revision"]):
        raise RuntimeError("nonempty frozen rule count/revision mismatch")
    if not set(manifest.get("applicable_rule_versions", [])).issubset(versions):
        raise RuntimeError("selected applicable rule versions are absent from the frozen source")
    return identity


def matching_flows(raw, manifest, case):
    peer_key = "0" * 24 + socket.inet_aton(manifest["peer_host"]).hex()
    protocol = 17 if case.startswith("udp-") else 6
    last_port = manifest["peer_port"] + (63 if protocol == 17 else 0)
    return [row for row in quick.rows(raw, "flow.entry ")
            if int(row.get("uid", -1)) == manifest["uid"]
            and int(row.get("protocol", 0)) == protocol
            and int(row.get("revision", 0)) == manifest["rules_revision"]
            and row.get("decision") == "1"
            and any(row.get("key_" + side) == peer_key
                    and manifest["peer_port"] <= int(row.get("port_" + side, 0)) <= last_port
                    for side in ("a", "b"))]


def read_budget(raw, generation, requested, prefix="root.io "):
    rows = indexed_rows(raw, prefix, "lane", len(LANES))
    if any(row.get("generation") != str(generation) for row in rows):
        raise RuntimeError("Root I/O generation changed or is missing: " + prefix)
    budgets = {counter(row, "read_budget") for row in rows}
    if (len(budgets) != 1 or not 1 <= min(budgets) <= 64
            or requested is not None and budgets != {requested}):
        raise RuntimeError("effective Root read_budget mismatch: " + prefix)
    return budgets.pop()


def tune_read_budget(device, output, generation, budget):
    # Before warmup, with no graph debt; request 0 leaves SO_RCVBUF alone.
    commands = [f"product root io-tuning {lane} {budget} 0" for lane in LANES]
    raw = save(output, "io-tuning.txt", device.cli("root", commands + ["show product root receive"]))
    read_budget(raw, generation, budget, "root.io_tuning ")
    read_budget(raw, generation, budget)


def counter_deltas(before, after, prefix, fields, key="lane", count=len(LANES)):
    """Reject an individual reset even when another lane grew by more."""
    def rows(raw):
        return indexed_rows(raw, prefix, key, count) if key else [one_row(raw, prefix)]

    totals = dict.fromkeys(fields, 0)
    for old, new in zip(rows(before), rows(after)):
        for field in fields:
            delta = counter(new, field) - counter(old, field)
            if delta < 0:
                raise RuntimeError("diagnostic counter moved backwards: " + prefix + field)
            totals[field] += delta
    return totals


def settlement_deltas(old, new, succeeded):
    qualified = new["qualified_succeeded"] - old["qualified_succeeded"]
    allow = new["matched_allow_succeeded"] - old["matched_allow_succeeded"]
    drop = new["matched_drop_succeeded"] - old["matched_drop_succeeded"]
    if qualified <= 0:
        raise RuntimeError("no positive Policy-Qualified SUCCEEDED delta")
    if min(allow, drop) < 0 or allow + drop > qualified:
        raise RuntimeError("invalid matched settlement counters")
    if succeeded < qualified:
        raise RuntimeError("qualified delta exceeds successful Root verdicts")
    return {"policy_qualified_succeeded": qualified,
            "policy_qualified_matched_allow_succeeded": allow,
            "policy_qualified_matched_drop_succeeded": drop,
            "qualified_without_winner": qualified - allow - drop,
            "unqualified_succeeded": succeeded - qualified}


def validate_window(manifest, case, expected, generation, before, after, *, record=None):
    cpus = manifest.get("worker_cpu_ids")
    old, new = batch(before, expected, cpus), batch(after, expected, cpus)
    if old["config"] != new["config"] or thread_layout(before, cpus) != thread_layout(after, cpus):
        raise RuntimeError("batch configuration or VPP thread identity changed")
    identity = resource_identity(before, cpus)
    if resource_identity(after, cpus) != identity or (manifest.get("resource_identity") is not None
                                                      and manifest["resource_identity"] != identity):
        raise RuntimeError("Root resource identity changed or differs from manifest")
    effective_budget = read_budget(before, generation, manifest.get("read_budget"))
    read_budget(after, generation, effective_budget)
    for raw in (before, after):
        for prefix in ("root.receive ", "root.lane ", "primary.status ", "completion.status ",
                       "flow.runtime ", "policy.snapshot ", "policy.worker ", "policy.plan "):
            values = quick.rows(raw, prefix)
            if not values or any(row.get("generation") != str(generation) for row in values):
                raise RuntimeError("capture/policy generation changed or is missing: " + prefix)
        budget = one_row(raw, "rule.budget ")
        if (budget.get("saved") != str(manifest["rules_revision"])
                or budget.get("active") != str(manifest["rules_revision"])
                or budget.get("compile_error") != "0"):
            raise RuntimeError("frozen rule revision is not active")
        snapshot = one_row(raw, "policy.snapshot ")
        if snapshot.get("revision") != str(manifest["rules_revision"]):
            raise RuntimeError("policy snapshot revision mismatch")
        plan = one_row(raw, "policy.plan ")
        if sum(counter(plan, key) for key in ("direct", "factorized", "residual")) <= 0:
            raise RuntimeError("active effective rule plan is empty")
    frozen = lambda raw: {key: one_row(raw, "policy.snapshot ")[key]
                         for key in ("generation", "revision", "snapshot_hash", "sequence", "publications")}
    if frozen(before) != frozen(after):
        raise RuntimeError("policy was republished during the cell")
    lane_delta = counter_deltas(before, after, "root.lane ",
                                ("captured", "submitted", "verdicts", "succeeded", "failed",
                                 "duplicate", "local", "remote"))
    settlements = settlement_deltas(old, new, lane_delta["succeeded"])
    if record is not None:
        record["settlements"] = settlements
    q = settlements["policy_qualified_succeeded"]
    matched_allow = settlements["policy_qualified_matched_allow_succeeded"]
    matched_drop = settlements["policy_qualified_matched_drop_succeeded"]
    if matched_allow <= 0:
        raise RuntimeError("no positive matched Allow SUCCEEDED delta")
    if matched_drop != 0:
        raise RuntimeError("Allow workload has changed or nonzero matched Drop settlements")
    if matched_allow != q:
        raise RuntimeError("Allow workload qualified packets lack complete matching winners")
    process_cpu_ns = new["cpu_ns"] - old["cpu_ns"]
    if old["cpu_ns"] <= 0 or process_cpu_ns <= 0:
        raise RuntimeError("same-barrier VPP process CPU counter did not advance")
    quick.validate_capture_window("root", {"case": case, "bytes": 1}, before, after)
    flow_key = lambda row: tuple(row.get(key) for key in ("worker", "slot", "incarnation"))
    prior = {flow_key(row): counter(row, "packets") for row in matching_flows(before, manifest, case)}
    applicable = [row for row in matching_flows(after, manifest, case)
                  if row.get("policy_generation") == str(generation)
                  and counter(row, "packets") > prior.get(flow_key(row), 0)]
    flow_creates = flow_closed = None
    for row in applicable:
        rule = counter(row, "rule")
        # A reverse packet may have replaced the last winner with NoMatch.
        # A one-way UDP payload flow has no such ambiguity.
        if case == "udp-fixed" and not rule and not counter(row, "reply_packets"):
            raise RuntimeError("unmatched one-way UDP FlowEntry rule_id")
        if rule and rule not in manifest["applicable_rule_versions"]:
            raise RuntimeError("unexpected winning rule_id")
    if case == "tcp-new":
        def tcp_only(raw):
            return "\n".join(line for line in raw.splitlines()
                             if "flow.protocol " in line and "protocol=tcp" in line.split())
        churn = counter_deltas(tcp_only(before), tcp_only(after), "flow.protocol ",
                               ("creates", "closed"), key="worker", count=owner_count(cpus))
        flow_creates, flow_closed = churn["creates"], churn["closed"]
        if flow_creates <= 0 or (flow_closed <= 0 and not applicable):
            raise RuntimeError("TCP churn lacks actual Flow create/end progress")
    elif not applicable:
        raise RuntimeError("load has no progressing app-UID/peer/protocol FlowEntry")
    for raw in (before, after):
        for receive, io in zip(indexed_rows(raw, "root.receive ", "lane", len(LANES)),
                               indexed_rows(raw, "root.io ", "lane", len(LANES))):
            if counter(receive, "datagrams") != counter(io, "callback_datagrams"):
                raise RuntimeError("root.receive datagrams disagree with root.io callback_datagrams")
    receive_delta = counter_deltas(before, after, "root.receive ", (
        "datagrams", "ingress_accepts", "reserve_accepts", "reserve_losses", "identity_losses",
        "pending_full", "pending_duplicate_ids", "ingress_normal", "ingress_envelope",
        "ingress_completion", "ingress_graph"))
    io_delta = counter_deltas(before, after, "root.io ", (
        "callbacks", "empty_callbacks", "budget_exits", "callback_datagrams",
        "recv_calls", "recv_eagain", "recv_eintr", "recv_enobufs"))
    verdict_delta = counter_deltas(before, after, "root.verdict_io ", (
        "sendto_calls", "sendmmsg_calls", "sendmmsg_requested", "sendmmsg_sent", "partial_calls",
        "windows", "window_messages", "packed_calls", "packed_requested", "packed_sent",
        "packed_bytes", "packed_mixed_calls"))
    control_delta = counter_deltas(before, after, "root.control ", ("replies", "errors", "malformed"))
    completion_delta = counter_deltas(before, after, "completion.status ", ("local", "remote"), key=None)
    misses = counter_deltas(before, after, "flow.runtime ", ("capacity_misses",),
                            key="worker", count=owner_count(cpus))
    thread_deltas = []
    for a, b in zip(old["threads"], new["threads"]):
        if a.keys() != b.keys() or "policy_hold_max_ns" not in b:
            raise RuntimeError("missing or changed batch thread counters")
        delta = {key: counter(b, key) - counter(a, key) for key in b if key != "batch.thread"
                 and key != "policy_hold_max_ns"}
        if a["batch.thread"] != b["batch.thread"] or any(value < 0 for value in delta.values()):
            raise RuntimeError("batch thread identity/counters changed")
        thread_deltas.append({"thread": int(b["batch.thread"]), **delta,
                              "policy_hold_max_ns_after": counter(b, "policy_hold_max_ns")})
    totals = {key: sum(row[key] for row in thread_deltas) for key in thread_deltas[0]
              if key not in ("thread", "policy_hold_max_ns_after")} if thread_deltas else {}
    ratios = {name: totals[vectors] / totals[publications] if totals.get(publications) else None
              for name, vectors, publications in (
                  ("admit_vectors_per_frame", "admit_vectors", "admit_frames"),
                  ("prepared_packets_per_window", "prepared_packets", "prepare_windows"),
                  ("primary_vectors_per_publication", "primary_vectors", "primary_publications"),
                  ("policy_packets_per_claim", "policy_packets", "policy_claims"),
                  ("completion_vectors_per_publication", "completion_vectors", "completion_publications"),
                  ("origin_vectors_per_frame", "origin_vectors", "origin_frames"))} if totals else {}
    return {**settlements, "qualification_scope": SCOPE,
            "cpu_us_per_qualified_packet": process_cpu_ns / (1000 * q),
            "observed_rule_ids": sorted({int(row["rule"]) for row in applicable}),
            "vpp_process_cpu_ns_delta": process_cpu_ns,
            "vpp_process_cpu_seconds": process_cpu_ns / 1e9,
            "qualified_boundary_counters": {
                "before": {"policy_qualified_succeeded": old["qualified_succeeded"],
                           "matched_allow_succeeded": old["matched_allow_succeeded"],
                           "matched_drop_succeeded": old["matched_drop_succeeded"], "cpu_ns": old["cpu_ns"]},
                "after": {"policy_qualified_succeeded": new["qualified_succeeded"],
                          "matched_allow_succeeded": new["matched_allow_succeeded"],
                          "matched_drop_succeeded": new["matched_drop_succeeded"], "cpu_ns": new["cpu_ns"]}},
            "qualified_fraction_of_succeeded": q / lane_delta["succeeded"],
            "applicable_flows": applicable, "resource_identity": identity,
            "tcp_churn_flow_creates": flow_creates, "tcp_churn_flow_closed": flow_closed,
            "memory_footprint_before": memory_footprint(before),
            "memory_footprint_after": memory_footprint(after),
            "root_lane_deltas": lane_delta, "root_receive_deltas": receive_delta,
            "read_budget": effective_budget, "root_io_deltas": io_delta,
            "root_verdict_io_deltas": verdict_delta, "root_control_deltas": control_delta,
            "primary_rejected": counter_deltas(before, after, "primary.status ", ("rejected",), key=None)["rejected"],
            "completion_deltas": completion_delta, "flow_capacity_misses": misses["capacity_misses"],
            "batch_thread_deltas": thread_deltas, "batch_totals": totals, "batch_ratios": ratios}


def endpoint(client, peer, case_id):
    """Deduplicate by the peer sequence bitmap, never infer receipt from send()."""
    if integer(peer, "case_id") != case_id or integer(client, "case_id") != case_id:
        raise RuntimeError("peer/client case identity mismatch")
    if integer(peer, "tcp_control_requests") != 2:
        raise RuntimeError("unexpected peer control traffic between reset and readback")
    if any(integer(peer, key) for key in ("sequence_overflow_packets", "tuple_capacity_overflow_packets",
                                          "malformed", "send_errors")):
        raise RuntimeError("invalid or overflowed peer accounting")
    keys = ("p50_upper_us", "p95_upper_us", "p99_upper_us")
    latency = [integer(client, key) for key in keys]
    if (not integer(client, "latency_samples") or integer(client, "latency_overflow_samples")
            or min(latency) <= 0 or latency != sorted(latency)):
        raise RuntimeError("missing, unordered or overflowed latency samples")
    if client["case"] == "udp-fixed" and integer(client, "probe_requests") < client["latency_samples"]:
        raise RuntimeError("more latency samples than transmitted probes")
    result = dict(zip(keys, latency))
    for key in ("errors", "timeouts", "pacing_capacity_missed", "cancelled_at_deadline"):
        integer(client, key)
    if client["case"].startswith("udp-"):
        sent = integer(client, "packets")
        offered = integer(client, "offered_packets")
        received = integer(peer, "udp_received_packets")
        unique = received - integer(peer, "udp_duplicates")
        if (not offered or not 0 <= unique <= sent <= offered
                or sent + integer(client, "udp_send_errors") != offered
                or integer(peer, "udp_received_bytes") != received * 1200
                or integer(client, "bytes") != sent * 1200):
            raise RuntimeError("inconsistent UDP peer delivery")
        seconds = (client["end_monotonic_ns"] - client["start_monotonic_ns"]) / 1e9
        result.update(udp_delivered_packets=unique, udp_delivery_fraction=unique / offered,
                      delivered_pps=unique / seconds, delivered_mbps=unique * 1200 * 8 / seconds / 1e6,
                      udp_loss_packets=offered - unique,
                      delivered_tuples=integer(peer, "underlay_unique_tuples"))
        if result["delivered_tuples"] > min(unique, integer(client, "input_unique_udp_tuples")):
            raise RuntimeError("inconsistent peer tuples")
    elif client["case"] == "tcp-new":
        if not 0 < integer(client, "completed") <= integer(peer, "tcp_requests") <= integer(client, "attempts"):
            raise RuntimeError("inconsistent TCP churn")
    elif not 0 < integer(client, "bytes") <= integer(peer, "tcp_offered_bytes"):
        raise RuntimeError("inconsistent TCP download")
    return result


def kernel_snapshot(raw):
    queues, hooks = {}, {}
    for line in raw.splitlines():
        parts = line.split()
        if not parts:
            continue
        if parts[0] in ("176", "177", "178", "179"):
            if len(parts) != 9 or not all(re.fullmatch(r"[0-9]+", v) for v in parts):
                raise RuntimeError("malformed NFQUEUE counters")
            queue, port, pending, mode, size, dropped, user, sequence, _ = map(int, parts)
            if queue in queues or pending:
                raise RuntimeError("duplicate or nonempty NFQUEUE at boundary")
            queues[queue] = (port, mode, size, dropped, user, sequence)
        if " -A SAKAMOTO_PRODUCT_" in line and " -j NFQUEUE " in line:
            m = re.fullmatch(r"\[([0-9]+):[0-9]+\] (.+ --queue-balance (176:177|178:179)\b.*)", line)
            if not m or m[2] in hooks:
                raise RuntimeError("malformed or duplicate NFQUEUE hook counters")
            hooks[m[2]] = int(m[1])
    if set(queues) != set(range(176, 180)) or not all(
            any(f"SAKAMOTO_PRODUCT_{direction} " in rule and ports in rule for rule in hooks)
            for direction in ("OUTPUT", "INPUT") for ports in ("176:177", "178:179")):
        raise RuntimeError("missing NFQUEUE queues or hook counters")
    return queues, hooks


def kernel_delta(first, last, before, after):
    old, start = kernel_snapshot(first)
    new, end = kernel_snapshot(last)
    if start.keys() != end.keys() or any(end[key] < start[key] for key in start):
        raise RuntimeError("NFQUEUE hooks changed or reset")
    totals = {"queue_dropped": 0, "user_dropped": 0, "id_gap": 0, "hook_gap": 0}
    left, right = (indexed_rows(raw, "root.lane ", "lane", 4) for raw in (before, after))
    for i, (a, b) in enumerate(zip(left, right)):
        queue = 176 + i
        if (counter(a, "queue") != queue or counter(b, "queue") != queue
                or counter(a, "pending") or counter(b, "pending")
                or new[queue][:3] != old[queue][:3]):
            raise RuntimeError("NFQUEUE socket changed or native pending at boundary")
        dropped, user, ids = (x - y for x, y in zip(new[queue][3:], old[queue][3:]))
        if min(dropped, user, ids) < 0:
            raise RuntimeError("NFQUEUE counter moved backwards")
        totals["queue_dropped"] += dropped
        totals["user_dropped"] += user
        # Absolute discrepancies cannot cancel between lanes. ID sequence
        # alone does not include queue-full FAIL_OPEN before ID allocation.
        totals["id_gap"] += abs(ids - (counter(b, "captured") - counter(a, "captured")))
    for q in (176, 178):
        packets = sum(end[key] - start[key] for key in start if f"--queue-balance {q}:{q+1}" in key)
        ids = sum(new[lane][5] - old[lane][5] for lane in (q, q+1))
        totals["hook_gap"] += abs(packets - ids)
    return totals


def capture_kernel(device, output, label):
    return save(output, label + "-nfqueue.txt", device.root(
        "cat /proc/net/netfilter/nfnetlink_queue && iptables-save -c -t mangle && ip6tables-save -c -t mangle"))


def burst_summary(client, samples, layout, phases):
    """The CLI itself wakes workers. Observe return to sleep inside the quiet
    client interval, without a CLI, adb or periodic UDP probe in that interval."""
    send, first, last = (integer(client, key) for key in ("burst_ns", "first_reply_ns", "last_reply_ns"))
    if not client["start_monotonic_ns"] < send <= first <= last <= client["end_monotonic_ns"]:
        raise RuntimeError("invalid burst reply times")
    if client["offered_packets"] != 16 or client["latency_samples"] != 16:
        raise RuntimeError("incomplete single burst")
    before = [s for s in samples if send - 20_000_000 <= s["monotonic_ns"] and s["read_end_ns"] < send]
    after = [s for s in samples if last <= s["monotonic_ns"] and s["read_end_ns"] <= client["end_monotonic_ns"]]
    if len(before) < 2 or len(after) < 2:
        raise RuntimeError("insufficient burst sleep observations")
    sleep_us = {}
    for worker in layout[1:]:
        def sleeping(sample):
            return next(t["state"] for t in sample["threads"] if t["tid"] == worker["tid"]) == "S"
        if not any(map(sleeping, before)):
            raise RuntimeError("worker not idle before burst")
        slept = next((b["read_end_ns"] for a, b in zip(after, after[1:]) if sleeping(a) and sleeping(b)), None)
        sleep_us[worker["name"]] = (slept - last) / 1000 if slept else None
    return {"phases": phases, "first_reply_us": (first - send) / 1000,
            "last_reply_us": (last - send) / 1000, "sleep_observed_upper_us": sleep_us}


def cpu_summary(raw, client, layout):
    samples = [json.loads(line) for line in raw.splitlines() if line.strip()]
    selected = [row for row in samples if client["start_monotonic_ns"] <= integer(row, "monotonic_ns")
                <= integer(row, "read_end_ns") <= client["end_monotonic_ns"]]
    if len(selected) < 2:
        raise RuntimeError("insufficient VPP CPU samples inside actual client start/end")
    expected = {row["tid"]: row["lcore"] for row in layout}
    first = selected[0]
    previous = None
    for row in selected:
        if (row["pid"] != layout[0]["tid"] or integer(row, "clock_ticks") != first["clock_ticks"]
                or not row["clock_ticks"] or not integer(row, "page_size")
                or len(row["threads"]) != len(expected)
                or {thread["tid"]: thread["last_cpu"] for thread in row["threads"]} != expected):
            raise RuntimeError("VPP process/thread CPU sample identity or placement changed")
        values = {t["tid"]: t for t in row["threads"]}
        values["process"] = row
        for key, value in values.items():
            ticks = tuple(integer(value, field) for field in ("utime", "stime"))
            start = integer(value, "start_ticks")
            if previous is not None and (row["monotonic_ns"] <= previous["process"]["read_end_ns"]
                    or start != previous[key]["start_ticks"]
                    or any(v < previous[key][k] for k, v in zip(("utime", "stime"), ticks))):
                raise RuntimeError("VPP process or thread counter moved backwards or identity changed")
        previous = values
    summary = quick.summarize_samples(selected)
    last = selected[-1]
    summary["clock_ticks"] = first["clock_ticks"]
    summary["process_ticks"] = sum(last[k] - first[k] for k in ("utime", "stime"))
    summary["process_cpu_seconds"] = summary["process_ticks"] / first["clock_ticks"]
    for thread in summary["threads"]:
        thread["name"] = next(t["name"] for t in layout if t["tid"] == thread["tid"])
    seconds = (client["end_monotonic_ns"] - client["start_monotonic_ns"]) / 1e9
    summary["coverage_fraction"] = summary["sample_coverage_seconds"] / seconds
    summary["sample_start_monotonic_ns"] = selected[0]["monotonic_ns"]
    summary["sample_end_monotonic_ns"] = selected[-1]["monotonic_ns"]
    summary["estimated_full_client_cpu_seconds"] = summary["cpu_seconds"] / summary["coverage_fraction"]
    if (summary["coverage_fraction"] < .90 or (client.get("case") != "udp-burst"
            and min(summary["cpu_seconds"], summary["process_cpu_seconds"]) <= 0)):
        raise RuntimeError("VPP CPU coverage is below 90% or CPU did not advance")
    if any(row["cpu_seconds"] < 0 for row in summary["threads"]):
        raise RuntimeError("VPP CPU counter moved backwards")
    return summary


def stop_audit(device, output, generation, label=""):
    """Ordinary stop, then independent native-zero and capture-residue evidence."""
    save(output, label + "stop.txt", device.action("--ez", "runtimeStop", "true", cleanup=True))
    stopped = save(output, label + "stopped.json", device.wait_state("stopped", cleanup=True))
    device.wait_process_gone("libvpp_runtime.so", cleanup=True)
    tail = save(output, label + "native-stop.txt", device.command("shell", "run-as", quick.PACKAGE,
                "tail", "-n", "12", "files/product-state/s242-last-stop.log", cleanup=True))
    audit = quick.rows(tail, "s242 event=stop_native_zero ")
    native_zero = len(audit) == 1 and audit[0].get("generation") == str(generation) and all(audit[0].get(key) == "0" for key in ZERO_FIELDS)
    audit_result = {"runtime": stopped, "native_zero": native_zero, **quick.root_residue(device, output, label)}
    save(output, label + "stop-audit.json", audit_result)
    if not all(audit_result[key] for key in ("native_zero", "capture_residue_clean", "product_hooks_absent", "product_queues_absent")):
        raise RuntimeError("ordinary stop failed independent native_zero/capture-residue audit")
    return audit_result


def placement_command(device, script):
    return device.command("shell", "run-as", quick.PACKAGE, "sh", "-c",
                          shlex.quote(script), cleanup=True)


def saved_placement(device):
    """Keep the original bytes, including an absent file or workerCpuIds key."""
    data = placement_command(device, f"""
        [ ! -L {PLACEMENT} ] && [ ! -e {PLACEMENT}.bak ] || exit 1
        if [ -e {PLACEMENT} ]; then base64 {PLACEMENT}; else echo absent; fi
    """).strip()
    if data == "absent":
        return {"xml_base64": None, "values": {}}
    encoded = "".join(data.split())
    root = ET.fromstring(base64.b64decode(encoded, validate=True))
    values = {item.get("name"): item.text for item in root if item.tag == "string"}
    if root.tag != "map" or None in values or len(values) != len(root):
        raise RuntimeError("unrecognized saved worker placement")
    return {"xml_base64": encoded, "values": values}


def restore_placement(device, original, requested):
    # Never close a live service to restore preferences. Once ordinary stop
    # has completed, evict Android's cached SharedPreferences before replacing.
    device.wait_state("stopped", cleanup=True)
    device.wait_process_gone("libvpp_runtime.so", cleanup=True)
    if saved_placement(device) == original:
        return
    device.command("shell", "am", "force-stop", quick.PACKAGE, cleanup=True)
    device.wait_process_gone(quick.PACKAGE + ":runtime", cleanup=True)
    current = saved_placement(device)
    if current["values"] != {**original["values"], "workerCpuIds": requested}:
        raise RuntimeError("unrelated worker placement change; refusing to overwrite it")
    encoded = original["xml_base64"]
    if encoded is None:
        placement_command(device, f"rm {PLACEMENT}")
    else:
        placement_command(device, f"""
            tmp=$(mktemp {PLACEMENT}.XXXXXX) || exit 1
            trap 'rm -f "$tmp"' EXIT
            echo {shlex.quote(encoded)} | base64 -d > "$tmp" && mv "$tmp" {PLACEMENT}
        """)
    if saved_placement(device) != original:
        raise RuntimeError("saved worker placement restoration readback failed")


def manifest_check(manifest, strict=True):
    for key in ("serial", "uid", "apk", "apk_sha256", "rules_path", "rules_sha256",
                "source_sha256",
                "android_binary", "android_sha256", "remote", "peer_host", "peer_port"):
        if key not in manifest:
            raise RuntimeError("missing frozen manifest field: " + key)
    if type(manifest["uid"]) is not int or manifest["uid"] <= 0:
        raise RuntimeError("invalid prepared app UID")
    if type(manifest["peer_port"]) is not int or not 1024 <= manifest["peer_port"] <= 65472:
        raise RuntimeError("invalid peer port")
    socket.inet_pton(socket.AF_INET, manifest["peer_host"])
    if "worker_cpu_ids" in manifest:
        cpus = manifest["worker_cpu_ids"]
        if (not isinstance(cpus, list) or len(cpus) not in (1, 2)
                or any(type(cpu) is not int or not 1 <= cpu < 1024 for cpu in cpus) or len(set(cpus)) != len(cpus)):
            raise RuntimeError("worker_cpu_ids requires one or two ordered CPU IDs in 1..1023")
    if "read_budget" in manifest:
        budget = manifest["read_budget"]
        if type(budget) is not int or not 1 <= budget <= 64:
            raise RuntimeError("read_budget must be an integer in 1..64")
    if not strict:
        return
    if (not isinstance(manifest.get("rules_count"), int) or manifest["rules_count"] <= 0
            or not isinstance(manifest.get("rules_revision"), int) or manifest["rules_revision"] <= 0
            or not manifest.get("applicable_rule_versions")
            or any(not isinstance(version, int) or version <= 0 for version in manifest["applicable_rule_versions"])):
        raise RuntimeError("manifest requires nonempty rules and positive applicable rule identities")


def run(args, peer_control=query_peer):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    started = time.monotonic()
    result = {"schema": 1, "status": "INCOMPLETE", "errors": [], "case": args.case,
              "profile": "root", "expect_batch": args.expect_batch, "started_utc_ns": time.time_ns(),
              "runner_sha256": quick.digest(__file__), "measurement": None}
    device = None
    original_placement = None
    active, generation = False, None
    try:
        manifest = result["manifest"] = json.loads(args.manifest.read_text())
        manifest_check(manifest, strict=not args.inspect)
        cpus = manifest.get("worker_cpu_ids")
        burst_size = manifest.get("udp_burst_size", 1)
        if (not isinstance(burst_size, int) or not 1 <= burst_size <= 16 * manifest.get("threads", 4)
                or burst_size > 1 and (args.case != "udp-fixed" or not manifest.get("offered_rate"))):
            raise RuntimeError("UDP burst requires a frozen paced UDP workload and a bounded burst size")
        result["peer_identity"] = {"transport": manifest.get("transport", "unspecified"),
                                   "traffic_host": manifest["peer_host"], "traffic_port": manifest["peer_port"],
                                   "control_host": manifest.get("peer_control_host", manifest["peer_host"]),
                                   "control_port": manifest.get("peer_control_port", manifest["peer_port"])}
        cell_ms = args.cell_ms or manifest.get("cell_ms", 10000)
        burst = args.case == "udp-burst"
        if burst and (cell_ms != 1200 or manifest.get("threads") != 1 or manifest.get("flows_per_thread") != 16):
            raise RuntimeError("single burst requires 1200 ms, one thread and 16 flows")
        if not burst and not 3000 <= cell_ms <= 60000:
            raise RuntimeError("cell_ms must be 3000..60000 for sufficient CPU coverage")
        if args.cell_ms is not None and manifest.get("cell_ms", cell_ms) != cell_ms:
            raise RuntimeError("--cell-ms differs from the frozen manifest")
        result["cell_ms"] = cell_ms
        device = quick.Device(manifest["serial"], output)
        helper = manifest["remote"] + "/socket-load"
        device.helper = helper
        save(output, "initial-runtime.json", device.state())
        actual_uid = device.command("shell", "run-as", quick.PACKAGE, "id", "-u").strip()
        model = device.command("shell", "getprop", "ro.product.model").strip()
        if actual_uid != str(manifest["uid"]) or model != "Pixel 6a":
            raise RuntimeError("prepared app UID or Pixel 6a device identity mismatch")
        if quick.digest(quick.SOURCE) != manifest["source_sha256"] or quick.digest(manifest["android_binary"]) != manifest["android_sha256"]:
            raise RuntimeError("prepared helper source/artifact changed")
        actual = save(output, "installed-identity.txt", device.root("sha256sum " + shlex.join([manifest["apk"], manifest["rules_path"], helper])))
        if [line.split()[0] for line in actual.splitlines()] != [manifest["apk_sha256"], manifest["rules_sha256"], manifest["android_sha256"]]:
            raise RuntimeError("APK, rule source or installed helper identity mismatch")
        result["rule_identity"] = rule_source(device, manifest, output, "before", strict=not args.inspect)
        if args.inspect:
            state = device.state()
            if state.get("state") == "running" and state.get("profile") == "root":
                diagnostic = save(output, "inspect-cli.txt", device.cli("root", COMMANDS))
                result["resource_identity"] = resource_identity(diagnostic, cpus)
                result["read_budget"] = read_budget(diagnostic, state["generation"], manifest.get("read_budget"))
                result["memory_footprint"] = memory_footprint(diagnostic)
                result["batch"] = batch(diagnostic, args.expect_batch, cpus)
            result["status"] = "INSPECTED"
        else:
            state = device.state()
            if state.get("state") != "stopped" or state.get("mayBeActive") != "false":
                raise RuntimeError("Root batch cell requires initially stopped runtime")
            case_id = manifest.get("case_id", 0)
            if type(case_id) is not int or not 0 <= case_id < 14:
                raise RuntimeError("invalid measured case_id")
            peer_before = peer_control(manifest, case_id, "R")
            save(output, "peer-before.json", peer_before)
            start_args = ["--ez", "runtimeStart", "true", "--es", "runtimeProfile", "root"]
            if cpus is not None:
                requested = ",".join(map(str, cpus))
                start_args.extend(["--es", "runtimeWorkerCpuIds", requested])
                original_placement = save(output, "placement-before.json", saved_placement(device))
                result["original_worker_cpu_ids"] = original_placement["values"].get("workerCpuIds")
                result["placement_restored"] = False
            active = True
            save(output, "start.txt", device.action(*start_args))
            running = save(output, "running.json", device.wait_state("running", "root"))
            generation = result["generation"] = running["generation"]
            pids = device.command("shell", "pidof", "libvpp_runtime.so").strip().split()
            if len(pids) != 1 or not pids[0].isdigit():
                raise RuntimeError("ambiguous VPP PID")
            pid = result["vpp_pid"] = int(pids[0])
            startup = save(output, "startup.conf", device.command("shell", "run-as", quick.PACKAGE, "cat", "files/profiles/root/vpp/startup.conf"))
            result["startup_sha256"] = hashlib.sha256(startup.encode()).hexdigest()
            save(output, "owner.properties", device.command("shell", "run-as", quick.PACKAGE, "cat", "files/profiles/root/vpp/owner.properties"))
            trace = save(output, "trace.txt", device.cli("root", ["product packet-trace limit 0"]))
            if "packet.trace_limit=0" not in trace.splitlines():
                raise RuntimeError("packet trace disable not confirmed")
            if "read_budget" in manifest:
                tune_read_budget(device, output, generation, manifest["read_budget"])
            # Warm the actual workload and UID; warm counters are excluded by the before CLI.
            def client_command(duration, identity):
                argv = [helper, "client", manifest["peer_host"], str(manifest["peer_port"]), str(identity), args.case,
                        str(duration), str(manifest.get("threads", 4)), str(manifest.get("flows_per_thread", 16))]
                if manifest.get("offered_rate") or (args.case == "udp-fixed" and manifest.get("udp_fixed_source_port_base")):
                    argv += [str(manifest.get("udp_fixed_source_port_base", 0) if args.case == "udp-fixed" else 0),
                             str(manifest.get("udp_fixed_source_port_stride", 1))]
                if manifest.get("offered_rate"):
                    argv += [str(manifest["offered_rate"])]
                    if "udp_burst_size" in manifest:
                        argv += [str(burst_size)]
                if burst:
                    argv += [str(manifest["udp_fixed_source_port_base"])]
                    if identity == 14:
                        argv[5] = "udp-fixed"
                        argv.extend(["1", "1000"])
                return ["shell", "su", str(manifest["uid"]), "-c", shlex.quote(shlex.join(argv))]
            warmup_ms = manifest.get("warmup_ms", 2000)
            if not isinstance(warmup_ms, int) or not 100 <= warmup_ms <= 10000:
                raise RuntimeError("warmup_ms must be frozen within 100..10000")
            peer_control(manifest, 14, "R")
            warm = save(output, "warm.json", device.command(*client_command(warmup_ms, 14), timeout=warmup_ms / 1000 + 3))
            if json.loads(warm).get("uid") != manifest["uid"] or not json.loads(warm).get("bytes"):
                raise RuntimeError("actual app-UID workload warmup failed")
            reset = save(output, "peer-reset.json", peer_control(manifest, case_id, "R"))
            if integer(reset, "case_id") != case_id or any(integer(reset, key) for key in
                    ("udp_received_packets", "udp_duplicates", "tcp_requests", "tcp_offered_bytes")):
                raise RuntimeError("peer reset failed")
            if burst:
                time.sleep(.4)
                idle_start = save(output, "idle-start.txt", device.cli("root", COMMANDS))
                time.sleep(.35)
            kernel_before = capture_kernel(device, output, "before")
            before_start = time.monotonic_ns()
            # Keep large flow dumps outside the CPU/Q barrier pair.
            other = [cmd for cmd in COMMANDS if cmd != "show product batch"]
            before = save(output, "before-cli.txt", device.cli("root", other + ["show product batch"]))
            before_end = time.monotonic_ns()
            batch(before, args.expect_batch, cpus)
            layout = thread_layout(before, cpus)
            read_budget(before, generation, manifest.get("read_budget"))
            # A bounded foreground reader exits on its own. No remote sampler
            # files, background PIDs or kill-by-name cleanup.
            monitor = shlex.join([helper, "monitor", str(pid), str(cell_ms + 800),
                                  "1000" if burst else "50000"])
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                sampler = pool.submit(device.root, monitor, timeout=cell_ms / 1000 + 5)
                time.sleep(.1)
                value = save(output, "client.json", device.command(*client_command(cell_ms, case_id),
                                                                    timeout=cell_ms / 1000 + 4))
                after_begin = time.monotonic_ns()
                after = save(output, "after-cli.txt", device.cli("root", ["show product batch"] + other))
                after_end = time.monotonic_ns()
                kernel_after = capture_kernel(device, output, "after")
                if burst:
                    time.sleep(.35)
                    idle_end = save(output, "idle-end.txt", device.cli("root", COMMANDS))
                cpu_raw = save(output, "cpu.jsonl", sampler.result())
            client = json.loads(value)
            if (client["uid"] != manifest["uid"] or client["case"] != args.case
                    or client["requested_ms"] != cell_ms
                    or client["end_monotonic_ns"] - client["start_monotonic_ns"] < cell_ms * 1000000):
                raise RuntimeError("client UID/case/full measurement duration mismatch")
            if manifest.get("offered_rate"):
                offered = manifest["offered_rate"]
                sent = integer(client, "offered_packets" if args.case == "udp-fixed" else "attempts")
                target = (offered * cell_ms + 999) // 1000
                if integer(client, "pacing_scheduled") != target or sent + integer(client, "pacing_missed") != target:
                    raise RuntimeError("paced load does not conserve scheduled tickets")
                if client.get("offered_rate") != offered:
                    raise RuntimeError("client differs from the frozen offered rate")
                if "udp_burst_size" in manifest and client.get("burst_size") != burst_size:
                    raise RuntimeError("client differs from the frozen UDP burst size")
                units = client["packets"] if args.case == "udp-fixed" else client["attempts"]
                actual_rate = units * 1e9 / (client["end_monotonic_ns"] - client["start_monotonic_ns"])
                if not .95 * offered <= actual_rate <= 1.05 * offered:
                    raise RuntimeError("actual offered rate differs from frozen target by more than 5 percent")
            if args.case.startswith("udp-") and (
                    client["fixed_source_port_base"] != manifest.get("udp_fixed_source_port_base", 0)
                    or client["fixed_source_port_stride"] != manifest.get("udp_fixed_source_port_stride", 1)):
                raise RuntimeError("unexpected UDP source port selection")
            if (client["threads"] != manifest.get("threads", 4)
                    or client["flows_per_thread"] != manifest.get("flows_per_thread", 16)):
                raise RuntimeError("client differs from the frozen thread/flow count")
            if args.case == "tcp-new" and client["completed"] <= 0:
                raise RuntimeError("TCP churn has no completed connections")
            memory = capture_memory(device, output, pid)
            final_running = save(output, "after-runtime.json", device.state())
            if any(final_running.get(key) != running.get(key) for key in ("state", "profile", "generation", "protectionRunning")):
                raise RuntimeError("ordinary Root generation/protection changed during cell")
            if device.command("shell", "pidof", "libvpp_runtime.so").strip() != str(pid):
                raise RuntimeError("VPP process changed during cell")
            startup_after = device.command("shell", "run-as", quick.PACKAGE, "cat", "files/profiles/root/vpp/startup.conf")
            if startup_after != startup:
                raise RuntimeError("VPP startup configuration changed during cell")
            peer = save(output, "peer.json", peer_control(manifest, case_id))
            cpu = cpu_summary(cpu_raw, client, layout)
            timing = schedule_delta(before, after, layout)
            wake = None
            if burst:
                phases = {"idle_before": schedule_delta(idle_start, before, layout),
                          "burst": timing, "idle_after": schedule_delta(after, idle_end, layout)}
                for raw, reference in ((idle_start, before), (idle_end, after)):
                    if batch(raw, args.expect_batch, cpus)["qualified_succeeded"] != batch(
                            reference, args.expect_batch, cpus)["qualified_succeeded"]:
                        raise RuntimeError("qualified traffic during idle control")
                wake = burst_summary(client, [json.loads(line) for line in cpu_raw.splitlines()], layout, phases)
            endpoint_score = endpoint(client, peer, case_id)
            kernel = kernel_delta(kernel_before, kernel_after, before, after)
            qualified = validate_window(manifest, args.case, args.expect_batch, generation, before, after,
                                        record=result)
            base_score = quick.score(client, peer, cpu, after, before)
            base_score.update(endpoint_score)
            base_score["root_receive_deltas"] = qualified["root_receive_deltas"]
            q = qualified["policy_qualified_succeeded"]
            process_cpu = qualified["vpp_process_cpu_seconds"]
            result["measurement"] = {"client": client, "peer": peer, "cpu": cpu, **qualified,
                 "memory": memory, "scheduler": timing, "wakeup": wake, "nfqueue": kernel,
                 "diagnostic_host_bounds_ns": {"before_start": before_start, "before_end": before_end,
                                               "after_start": after_begin, "after_end": after_end},
                 "score": {**base_score, "policy_throughput_qualified": True,
                           "qualification": SCOPE, "policy_qualified_succeeded": q,
                           "vpp_cpu_seconds": process_cpu,
                           "vpp_cpu_seconds_per_policy_qualified_succeeded": process_cpu / q,
                           "sampled_client_vpp_cpu_seconds": cpu["cpu_seconds"],
                           "primary_cpu_window": "CLOCK_PROCESS_CPUTIME_ID and Q share before/after batch CLI barriers; diagnostic overhead included",
                           "sampler_cpu_window": "only monitor samples inside actual client start/end; independent observation and coverage",
                           "throughput_latency_window": "actual client start/end",
                           "qualification_window": "before/after batch CLI barriers; includes diagnostic boundary gaps"}}
            save(output, "result.json", result)
            result["stop_audit"] = stop_audit(device, output, generation)
            active = False
            result["status"] = "COMPLETE"
    except Exception as error:
        result["errors"].append(type(error).__name__ + ": " + str(error))
    finally:
        if active and device is not None:
            try:
                if (output / "stopped.json").exists():
                    device.wait_process_gone("libvpp_runtime.so", cleanup=True)
                elif generation is not None:
                    result["cleanup_stop_audit"] = stop_audit(device, output, generation, label="cleanup-")
                else:
                    save(output, "stop.txt", device.action("--ez", "runtimeStop", "true", cleanup=True))
                    save(output, "stopped.json", device.wait_state("stopped", cleanup=True))
                    device.wait_process_gone("libvpp_runtime.so", cleanup=True)
            except Exception as error:
                result["errors"].append("ordinary stop cleanup: " + str(error))
        if original_placement is not None:
            try:
                restore_placement(device, original_placement, requested)
                result["placement_restored"] = True
            except Exception as error:
                result["errors"].append("worker placement restoration: " + str(error))
        if device is not None and "manifest" in result and (output / "before-rules.conf").exists():
            try:
                rule_source(device, result["manifest"], output, "after", strict=not args.inspect)
                result["rules_unchanged"] = True
            except Exception as error:
                result["rules_unchanged"] = False
                result["errors"].append("final rule identity: " + str(error))
        if device is not None and not args.inspect and generation is not None:
            try:
                final = save(output, "final-runtime.json", device.state(cleanup=True))
                processes = save(output, "final-processes.txt", device.command("shell", "pidof", "libvpp_runtime.so", check=False, cleanup=True))
                if final.get("state") != "stopped" or final.get("mayBeActive") != "false" or processes.strip():
                    raise RuntimeError("final ordinary Root state/process audit failed")
                result["final_runtime"] = final
            except Exception as error:
                result["errors"].append("final runtime audit: " + str(error))
        result["elapsed_seconds"] = time.monotonic() - started
        if result["errors"]:
            result["status"] = "INCOMPLETE"
        save(output, "result.json", result)
        print(json.dumps({key: result[key] for key in ("status", "elapsed_seconds", "errors")}, indent=2))
    return 0 if result["status"] in ("COMPLETE", "INSPECTED") else 1


def main():
    def terminate(signum, frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, terminate)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--profile", choices=("root",), default="root")
    parser.add_argument("--case", choices=("udp-fixed", "udp-burst", "tcp-fixed", "tcp-new"), default="udp-fixed")
    parser.add_argument("--expect-batch", choices=("off", "on"), required=True)
    parser.add_argument("--cell-ms", type=int)
    parser.add_argument("--inspect", "--snapshot", dest="inspect", action="store_true")
    return run(parser.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
