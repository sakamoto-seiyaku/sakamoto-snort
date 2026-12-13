#!/usr/bin/env python3
"""Compare two MAX4 campaign directories without contacting the device.

--host BASE.json CANDIDATE.json consumes immutable host benchmark outputs.
--evidence is an integration-owner JSON record: baseline_apk_sha256,
candidate_apk_sha256 and a checks object mapping each external gate name to
{"passed": true, "reference": "report path or URL"}. Missing evidence stays
OPEN. Exit 0 = all gates pass, 1 = failure, 2 = incomplete evidence.
"""
import argparse
import json
from pathlib import Path
import re

import max4_campaign as campaign
from root_batch import BUFFER_MAP, SCOPE, endpoint, integer

HOST_CASES = ("dns_deadline_empty", "dns_deadline_active16", "flow_steady_4k",
              "flow_new_churn", "policy_cache_and_domains", "svi_mix", "packet_parse_and_owner")
EXTERNAL = ("ADR-0002–0010", "host regression", "Linux W1/W2", "Android Root/VPN",
            "flow working set, capacity and recognition", "thermal parity",
            "Standards review", "Spec review")
PASS, FAIL, OPEN = "PASS", "FAIL", "OPEN"
P99_RATIO = 1.25
FIRST_US, LAST_US, SLEEP_US = 20000, 100000, 10000


def verdict(value):
    return PASS if value else FAIL


def read(path):
    return json.loads(path.read_text())


def host_gate(paths):
    if not paths:
        return OPEN
    a, b = map(read, paths)
    return verdict(all(key in a and a[key] == b.get(key) for key in ("seed", "warmup", "observation"))
                   and all(re.fullmatch("[0-9a-f]{16}", a.get(k, {}).get("checksum", ""))
                           and a[k]["checksum"] == b.get(k, {}).get("checksum") for k in HOST_CASES))


def wake_checks(wake, workers):
    phases = wake["phases"]
    stalls = int(not 0 < wake["first_reply_us"] <= FIRST_US
                 or not wake["first_reply_us"] <= wake["last_reply_us"] <= LAST_US)
    sleeping = True
    for worker in workers:
        during = phases["burst"][worker]
        stalls += int(not all(integer(during, k) for k in ("loops", "epolls", "fd_wakeups", "policy_vectors")))
        upper = wake["sleep_observed_upper_us"][worker]
        sleeping &= upper is not None and 0 < upper <= SLEEP_US
        for phase in ("idle_before", "idle_after"):
            idle = phases[phase][worker]
            sleeping &= (integer(idle, "loops") - integer(idle, "epolls") <= 4096
                         and integer(idle, "sleeps") > 0 and not idle.get("policy_vectors", 0))
    return stalls, sleeping


def metrics(name, result, apk):
    case, spec = campaign.workload(name)
    manifest = result["manifest"]
    if (result["status"] != "COMPLETE" or result["errors"] or result["case"] != case
            or manifest["apk_sha256"] != apk or any(manifest[k] != v for k, v in spec.items())):
        raise ValueError(f"{name}: incomplete or mismatched workload: {result['errors']}")
    m = result["measurement"]
    client, peer = m["client"], m["peer"]
    score = endpoint(client, peer, spec["case_id"])
    q = integer(m, "policy_qualified_succeeded")
    ns = integer(m, "vpp_process_cpu_ns_delta")
    lanes, receive, io = m["root_lane_deltas"], m["root_receive_deltas"], m["root_io_deltas"]
    packets = integer(receive, "datagrams")
    if (not q or not ns or not packets or packets != integer(io, "callback_datagrams")
            or client["case"] != case or client["requested_ms"] != spec["cell_ms"]
            or m["read_budget"] != 16 or m["qualification_scope"] != SCOPE):
        raise ValueError(f"{name}: invalid measurement boundary or datagram counters")
    workers = [f"vpp_wk_{i}" for i in range(len(spec["worker_cpu_ids"]))]
    if [t["lcore"] for t in m["resource_identity"]["threads"]] != [0, *spec["worker_cpu_ids"]]:
        raise ValueError(f"{name}: placement mismatch")
    allow = integer(m, "policy_qualified_matched_allow_succeeded")
    drop = integer(m, "policy_qualified_matched_drop_succeeded")
    unmatched = integer(m, "unqualified_succeeded")
    kernel = m["nfqueue"]
    queue_loss = integer(kernel, "queue_dropped") + integer(kernel, "user_dropped")
    gaps = integer(kernel, "id_gap") + integer(kernel, "hook_gap")
    bypass = integer(receive, "ingress_accepts")
    misses = integer(m, "flow_capacity_misses")
    enobufs = integer(io, "recv_enobufs")
    faults = (integer(lanes, "failed") + integer(lanes, "duplicate") + integer(m, "primary_rejected")
              + sum(integer(receive, k) for k in ("reserve_accepts", "reserve_losses", "identity_losses",
                    "pending_full", "pending_duplicate_ids", "ingress_normal", "ingress_envelope",
                    "ingress_completion", "ingress_graph"))
              + sum(integer(m["root_control_deltas"], k) for k in ("errors", "malformed")))
    audit = result["stop_audit"]
    final = result["final_runtime"]
    clean = (all(audit[k] is True for k in ("native_zero", "capture_residue_clean", "product_hooks_absent",
                                           "product_queues_absent"))
             and result["rules_unchanged"] is True and result["placement_restored"] is True
             and final["state"] == "stopped" and final["mayBeActive"] == "false")
    pool = m["memory"]["buffer_pool"]
    rss = integer(m["memory"]["mappings_kib"][BUFFER_MAP], "Rss")
    for field in ("Rss", "Pss", "Private_Dirty"):
        integer(m["memory"]["rollup_kib"], field)
    if not rss:
        raise ValueError(f"{name}: no resident buffer mapping")
    delivery = score.get("udp_delivery_fraction")
    qualified = (q == allow == integer(lanes, "succeeded") and not drop and not unmatched
                 and integer(lanes, "captured") == integer(lanes, "submitted") == integer(lanes, "verdicts") == q)
    if delivery is not None:
        qualified &= q >= client["packets"] and not peer["udp_duplicates"]
    if case == "udp-fixed":
        qualified &= any(rule in manifest["applicable_rule_versions"] for rule in m["observed_rule_ids"])
    if case == "udp-burst":
        qualified &= score["udp_delivered_packets"] == client["latency_samples"] == 16
    if case == "tcp-new":
        qualified &= q >= client["completed"] and client["completed"] >= .95 * client["attempts"]
    if name in campaign.PRESSURE:
        target = spec["threads"] * spec["flows_per_thread"]
        qualified &= (score["delivered_tuples"] == target and client["input_unique_udp_tuples"] == target
                      and len(m["applicable_flows"]) >= target)
    stalls, sleeping = 0, None
    if case == "udp-burst":
        stalls, sleeping = wake_checks(m["wakeup"], workers)
        if len(workers) > 1 and not integer(m["completion_deltas"], "remote"):
            stalls += 1
    if not integer(pool, "total") or not integer(pool, "data_size"):
        raise ValueError(f"{name}: unusable buffer pool")
    return dict(cpu_us=ns / (q * 1000), cpu_ns=ns, qualified_packets=q, matched_allow=allow,
                matched_drop=drop, unqualified=unmatched, qualified=qualified, clean=clean,
                datagrams=packets, queue_loss=queue_loss, boundary_gaps=gaps, bypass=bypass,
                enobufs=enobufs, capacity_misses=misses, faults=faults, stalls=stalls, sleeping=sleeping,
                client_errors=client["errors"] + client["timeouts"] + client["pacing_capacity_missed"],
                offered=client["offered_packets"] if delivery is not None else None,
                completed_cps=m["score"]["completed_cps"], buffer_rss_kib=rss,
                buffers=integer(pool, "total"), data_size=integer(pool, "data_size"),
                rss_kib=m["memory"]["rollup_kib"]["Rss"], memory=m["memory"], cpu=m["cpu"],
                rule_ids=m["observed_rule_ids"],
                scheduler=m["scheduler"], wakeup=m["wakeup"], **score)


def pair(name, baseline, candidate, apks):
    for key in ("serial", "uid", "peer_host", "peer_port", "rules_sha256", "rules_count",
                "rules_revision", "applicable_rule_versions", "source_sha256", "android_sha256"):
        if baseline["manifest"][key] != candidate["manifest"][key]:
            raise ValueError(f"{name}: {key} changed")
    if (baseline["expect_batch"] != candidate["expect_batch"]
            or baseline["peer_identity"] != candidate["peer_identity"]):
        raise ValueError(f"{name}: backend or peer changed")
    a, b = [metrics(name, result, apk) for result, apk in zip((baseline, candidate), apks)]
    gain = 100 * (1 - b["cpu_us"] / a["cpu_us"])
    saving = (a["buffer_rss_kib"] - b["buffer_rss_kib"]) / 1024
    gates = {
        "clean stop and ownership": a["clean"] and b["clean"],
        "complete matched ALLOW": a["qualified"] and b["qualified"],
        "zero loss, gaps, bypass and failures": not any(b[k] for k in
            ("queue_loss", "boundary_gaps", "bypass", "faults", "client_errors")),
        "zero capacity misses and ENOBUFS": not (b["capacity_misses"] or b["enobufs"]),
        "p99 within 1.25×": b["p99_upper_us"] <= a["p99_upper_us"] * P99_RATIO,
        "buffer RSS ≥10 MiB saved": saving >= 10,
        "buffer capacity preserved": b["buffers"] >= a["buffers"] and b["data_size"] >= a["data_size"],
    }
    if "udp_delivery_fraction" in b:
        gates["UDP delivery ≥99.9%"] = b["udp_delivery_fraction"] >= .999
    if name in ("w2-udp24", "w2-tcp200"):
        gates["W2 CPU/Q ≥30% lower"] = (10 * b["cpu_ns"] * a["qualified_packets"]
                                        <= 7 * a["cpu_ns"] * b["qualified_packets"])
    if name.endswith("-burst"):
        gates["zero wakeup stalls"] = b["stalls"] == 0
        gates["return to sleep"] = b["sleeping"]
    return dict(cell=name, baseline=a, candidate=b, cpu_reduction_pct=gain,
                buffer_saved_mib=saving, gates={k: verdict(v) for k, v in gates.items()})


def compare(base, candidate, host=None, evidence=None):
    indices = [read(folder / "campaign.json") for folder in (base, candidate)]
    apks = [x["apk_sha256"] for x in indices]
    rows, gates, errors = [], {}, []
    names = indices[0]["cells"]
    for index in indices:
        if (index["schema"] != "max4-v1" or index["status"] != "COMPLETE"
                or not index["peer_cleanup"] or index["cells"] != index["completed"]
                or sorted(index["cells"]) != sorted(names) or len(set(names)) != len(names)
                or not names or not set(names) <= set(campaign.CELLS)):
            errors.append(f"{index['label']}: incomplete or mismatched campaign")
    if not all(re.fullmatch(r"[a-f0-9]{64}", apk) for apk in apks):
        errors.append("missing or malformed artifact identity")
    if apks[0] == apks[1]:
        errors.append("baseline and candidate APK are identical")
    for name in names:
        if name not in campaign.CELLS:
            continue
        try:
            row = pair(name, read(base / name / "result.json"), read(candidate / name / "result.json"), apks)
            rows.append(row)
            for key, value in row["gates"].items():
                if gates.get(key) != FAIL:
                    gates[key] = value
        except (OSError, KeyError, TypeError, RuntimeError, ValueError, ArithmeticError) as error:
            errors.append(f"{name}: {error}")
    gates["matched campaigns"] = verdict(not errors)
    for gate in ("W2 CPU/Q ≥30% lower", "buffer RSS ≥10 MiB saved", "UDP delivery ≥99.9%",
                 "zero wakeup stalls", "return to sleep", "zero capacity misses and ENOBUFS"):
        gates.setdefault(gate, OPEN)
    gates["decisive W1/W2 matrix"] = PASS if set(campaign.QUICK) <= {r["cell"] for r in rows} else OPEN
    gates["seven host checksums"] = host_gate(host)
    external = read(evidence) if evidence else {}
    if external and [external["baseline_apk_sha256"], external["candidate_apk_sha256"]] != apks:
        raise ValueError("external evidence belongs to a different APK pair")
    for key in EXTERNAL:
        item = external.get("checks", {}).get(key)
        reference = item.get("reference") if isinstance(item, dict) else None
        gates[key] = verdict(item.get("passed") is True) if isinstance(reference, str) and reference.strip() else OPEN
    status = FAIL if FAIL in gates.values() else OPEN if OPEN in gates.values() else PASS
    return dict(status=status, labels=[x["label"] for x in indices], apks=apks, rows=rows,
                gates=gates, errors=errors, external=external)


def markdown(report):
    a, b = report["labels"]
    lines = [f"# MAX4 · {a} → {b} · {report['status']}", "",
             "CPU is VPP process µs per matched policy settlement. Latencies are histogram upper bounds (µs).", "",
             "| Cell | CPU A → B | CPU saved | Buffer MiB saved | Unique UDP / offered | Delivery | p50 / p95 / p99 B | p99 A |",
             "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for r in report["rows"]:
        old, new = r["baseline"], r["candidate"]
        delivery = f"{new['udp_delivery_fraction']:.3%}" if new["offered"] else "—"
        packets = f"{new['udp_delivered_packets']} / {new['offered']}" if new["offered"] else "—"
        lines.append(f"| {r['cell']} | {old['cpu_us']:.3f} → {new['cpu_us']:.3f} | {r['cpu_reduction_pct']:.2f}% "
                     f"| {r['buffer_saved_mib']:.2f} | {packets} | {delivery} | {new['p50_upper_us']} / "
                     f"{new['p95_upper_us']} / {new['p99_upper_us']} | {old['p99_upper_us']} |")
    lines += ["", "## Candidate accounting", "",
              "| Cell | NFQ datagrams | Allow / Drop / unqualified | Queue loss / gaps | Bypass | ENOBUFS | Misses | Failed gates |",
              "|---|---:|---:|---:|---:|---:|---:|---|"]
    for r in report["rows"]:
        n = r["candidate"]
        failed = ", ".join(k for k, v in r["gates"].items() if v == FAIL) or "—"
        lines.append(f"| {r['cell']} | {n['datagrams']} | {n['matched_allow']} / {n['matched_drop']} / {n['unqualified']} "
                     f"| {n['queue_loss']} / {n['boundary_gaps']} | {n['bypass']} | {n['enobufs']} | {n['capacity_misses']} | {failed} |")
    lines += ["", "## Buffer pool and process memory", "",
              "| Cell | Buffers A → B | Buffer RSS MiB A → B | Process RSS MiB A → B | PSS MiB B | Private dirty MiB B |",
              "|---|---:|---:|---:|---:|---:|"]
    for r in report["rows"]:
        old, new = r["baseline"], r["candidate"]
        rollup = new["memory"]["rollup_kib"]
        lines.append(f"| {r['cell']} | {old['buffers']} → {new['buffers']} | {old['buffer_rss_kib']/1024:.2f} → "
                     f"{new['buffer_rss_kib']/1024:.2f} | {old['rss_kib']/1024:.2f} → {new['rss_kib']/1024:.2f} | "
                     f"{rollup['Pss']/1024:.2f} | {rollup['Private_Dirty']/1024:.2f} |")
    if any(r["candidate"]["wakeup"] for r in report["rows"]):
        lines += ["", "## Single burst", "",
                  "Each phase: loops / epolls / sleeps / FD wakeups. First reply ≤20 ms, last ≤100 ms; "
                  "two sleeping samples within 10 ms after the last reply. Idle excess ≤4096 loops.", "",
                  "| Cell | Build | Worker | Idle | Burst | Idle | First / last µs | Sleep observed µs |",
                  "|---|---|---|---|---|---|---:|---:|"]
        for r in report["rows"]:
            for side in ("baseline", "candidate"):
                wake = r[side]["wakeup"]
                if not wake:
                    continue
                for worker, upper in wake["sleep_observed_upper_us"].items():
                    counts = [" / ".join(str(wake["phases"][phase][worker][k])
                              for k in ("loops", "epolls", "sleeps", "fd_wakeups"))
                              for phase in ("idle_before", "burst", "idle_after")]
                    lines.append(f"| {r['cell']} | {side} | {worker} | {' | '.join(counts)} | "
                                 f"{wake['first_reply_us']} / {wake['last_reply_us']} | {upper or 'unobserved'} |")
    lines += ["", "## Acceptance", "", "| Gate | Result |", "|---|---|"]
    lines.extend(f"| {key} | {value} |" for key, value in report["gates"].items())
    lines.extend(["", *report["errors"]])
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog="External checks: " + "; ".join(EXTERNAL))
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--host", type=Path, nargs=2, metavar=("BASE", "CANDIDATE"))
    parser.add_argument("--evidence", type=Path)
    args = parser.parse_args()
    report = compare(args.baseline, args.candidate, args.host, args.evidence)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    (args.out_dir / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False) + "\n")
    (args.out_dir / "report.md").write_text(markdown(report))
    print(report["status"], args.out_dir / "report.md")
    return {PASS: 0, FAIL: 1, OPEN: 2}[report["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
