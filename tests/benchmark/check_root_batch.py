#!/usr/bin/env python3
"""Offline Root qualification checks; never device performance evidence."""
import base64
import json
import math
from pathlib import Path
import re
import shlex
import struct
import tempfile

import root_batch as collector
import max4_campaign as campaign
import max4_report as report

MANIFEST = {"uid": 12632, "peer_host": "192.168.4.5", "peer_port": 40720,
            "rules_count": 1, "rules_revision": 9, "applicable_rule_versions": [65537]}


def diagnostic(step=0, enabled=False, cpus=(1, 2), budget=16):
    count = len(cpus)
    lines = ["0 vpp_main 100 other (0) 0 0 0",
             f"topology.profile=root owner_count={count} vpp_worker_count={count} actual_vpp_workers={count} ready=1",
             "topology.main thread_index=0 actual_core=0",
             "batch.enabled=" + str(int(enabled)),
             f"batch.qualification=1 scope={collector.SCOPE} policy_qualified_succeeded={100 + step * 80} policy_qualified_matched_allow_succeeded={100 + step * 80} policy_qualified_matched_drop_succeeded=0 cpu_ns={1000000000 + step * 2000000000}",
             "capacity.status credits=32 primary_slots=64 completion_slots=128",
             "primary.status generation=1846 published=10 owner_failures=0 rejected=0",
             f"completion.status generation=1846 pending=0 local={240 + step * 240} remote={160 + step * 160}",
             "policy.snapshot generation=1846 revision=9 snapshot_hash=55 sequence=2 publications=1",
             "policy.plan generation=1846 revision=9 hash=55 direct=1 factorized=0 residual=0",
             "rule.budget saved=9 active=9 compile_error=0"]
    for lane in range(4):
        family = 4 if lane < 2 else 6
        worker = (lane % 2) % count
        thread = worker + 1
        n = 100 + step * 100
        lines += [f"root.receive generation=1846 lane={lane} family={family} queue={176 + lane} flags=2 maxlen=1024 allocated=20 datagrams={n} ingress_accepts=1 reserve_accepts=0 reserve_losses=0 identity_losses=0 "
                  "pending_full=0 pending_duplicate_ids=0 ingress_normal=0 ingress_envelope=0 ingress_completion=0 ingress_graph=0",
                  f"root.io generation=1846 lane={lane} read_budget={budget} callbacks={n} empty_callbacks=0 budget_exits=0 "
                  f"callback_datagrams={n} callback_max=8 recv_calls={n + 10} recv_eagain=10 recv_eintr=0 recv_enobufs={step}",
                  f"root.lane generation=1846 lane={lane} family={family} family_lane={lane % 2} worker={worker} thread={thread} "
                  f"callback_thread={thread} callback_tls={thread} cpu={cpus[worker]} queue={176 + lane} pending=0 captured={n} "
                  f"submitted={n} verdicts={n} succeeded={n} failed=0 duplicate=0 local={60 + step * 60} remote={40 + step * 40}",
                  f"root.verdict_io lane={lane} sendto_calls=0 sendmmsg_calls=0 sendmmsg_requested=0 sendmmsg_sent=0 partial_calls=0 "
                  f"windows={n // 4} window_messages={n} packed_calls={n // 4} packed_requested={n} packed_sent={n} "
                  f"packed_bytes={n * 32} packed_mixed_calls=0 packed_max_messages=4",
                  f"root.control lane={lane} replies={step} errors={step} malformed=0"]
    for worker, cpu in enumerate(cpus):
        lines += [f"{worker + 1} vpp_wk_{worker} workers {101 + worker} other (0) {cpu} {cpu} 0",
                  f"topology.owner={worker} thread_index={worker + 1} actual_core={cpu}",
                  f"primary.owner={worker} credit=32 flows=1",
                  f"flow.pool worker={worker} entries=1 wrong_owner=0",
                  f"flow.runtime worker={worker} generation=1846 capacity=1024 allocated_bytes=65536 entry_bytes=64 capacity_misses=0",
                  f"policy.worker worker={worker} generation=1846 revision=9 snapshot_hash=55"]
    lines += [f"flow.entry worker=0 slot=0 incarnation=1 protocol=17 uid=12632 rule=65537 revision=9 policy_generation=1846 decision=1 key_a=000000000000000000000000c0a80405 key_b=000000000000000000000000c0a80402 port_a=40720 port_b=42000 packets={10 + step * 90}"]
    if enabled:
        fields = ("admit_frames", "admit_vectors", "prepare_windows", "prepared_packets", "primary_calls",
                  "primary_publications", "primary_vectors", "primary_failed", "policy_claims",
                  "policy_packets", "policy_hold_ns", "completion_calls", "completion_publications",
                  "completion_vectors", "retry_windows", "origin_frames", "origin_vectors")
        lines += ["batch.thread=" + str(thread) + " " + " ".join(f"{key}={10 + step * 10}" for key in fields)
                  + " policy_hold_max_ns=100" for thread in range(count + 1)]
    return "\n".join(lines) + "\n"


def reject(call, message):
    try:
        call()
    except (RuntimeError, ValueError) as error:
        assert message in str(error), (message, str(error))
    else:
        raise AssertionError("invalid evidence accepted: " + message)


before, after = diagnostic(), diagnostic(1)
validate = lambda final: collector.validate_window(MANIFEST, "udp-fixed", "off", "1846", before, final)
qualified = validate(after)
assert qualified["policy_qualified_succeeded"] == 80
assert qualified["vpp_process_cpu_ns_delta"] == 2000000000
assert qualified["vpp_process_cpu_seconds"] == 2
assert qualified["root_lane_deltas"]["succeeded"] == 400
assert qualified["unqualified_succeeded"] == 320
assert qualified["applicable_flows"][0]["uid"] == "12632"
assert qualified["policy_qualified_matched_allow_succeeded"] == 80
assert qualified["policy_qualified_matched_drop_succeeded"] == 0
assert qualified["batch_ratios"] == {}
partial = collector.settlement_deltas(dict(qualified_succeeded=0, matched_allow_succeeded=0, matched_drop_succeeded=0),
                                      dict(qualified_succeeded=80, matched_allow_succeeded=70, matched_drop_succeeded=5),
                                      100)
assert partial["qualified_without_winner"] == 5 and partial["unqualified_succeeded"] == 20
assert partial["policy_qualified_matched_drop_succeeded"] == 5
assert qualified["read_budget"] == 16
assert qualified["root_io_deltas"]["recv_calls"] == 400
assert qualified["root_io_deltas"]["recv_enobufs"] == 4
assert qualified["root_verdict_io_deltas"]["windows"] == 100
assert qualified["root_verdict_io_deltas"]["window_messages"] == 400
assert qualified["root_verdict_io_deltas"]["packed_calls"] == 100
assert qualified["root_verdict_io_deltas"]["packed_sent"] == 400
assert qualified["root_control_deltas"]["errors"] == 4
assert qualified["completion_deltas"] == {"local": 240, "remote": 160}
assert qualified["root_lane_deltas"]["local"] == 240
assert qualified["root_lane_deltas"]["remote"] == 160
candidate = collector.validate_window(MANIFEST, "udp-fixed", "on", "1846", diagnostic(enabled=True), diagnostic(1, enabled=True))
assert candidate["batch_totals"]["admit_frames"] == 30
assert candidate["batch_ratios"]["primary_vectors_per_publication"] == 1
reject(lambda: validate(before), "no positive")
reject(lambda: validate(after.replace("policy_qualified_succeeded=180", "policy_qualified_succeeded=0")
                       .replace("policy_qualified_matched_allow_succeeded=180", "policy_qualified_matched_allow_succeeded=0")), "no positive")
reject(lambda: validate(after.replace("cpu_ns=3000000000", "cpu_ns=1000000000")), "did not advance")
reject(lambda: validate(after.replace("cpu_ns=3000000000", "cpu_ns=0")), "did not advance")
reject(lambda: validate(after.replace(" cpu_ns=3000000000", "")), "missing same-barrier")
reject(lambda: validate(after.replace("batch.qualification=1", "batch.qualification=0")), "OFF")
reject(lambda: validate(after.replace(collector.SCOPE, "endpoint_receipt")), "scope")
reject(lambda: validate(after.replace("batch.enabled=0", "batch.enabled=1")), "backend")
reject(lambda: validate(after.replace("generation=1846", "generation=1847")), "generation")
reject(lambda: validate(after.replace("active=9", "active=10")), "revision")
reject(lambda: validate(after.replace("direct=1", "direct=0")), "empty")
reject(lambda: validate(after.replace("uid=12632", "uid=2000")), "FlowEntry")
# A Flow row is its last packet's decision, which may be a reverse NoMatch.
# The immutable packet completion must independently prove matching ALLOWs.
assert validate(after.replace("rule=65537", "rule=0 reply_packets=1"))["policy_qualified_succeeded"] == 80
reject(lambda: validate(after.replace("rule=65537", "rule=0 reply_packets=0")), "unmatched")
reject(lambda: validate(after.replace("policy_qualified_matched_allow_succeeded=180", "policy_qualified_matched_allow_succeeded=100")), "no positive matched")
reject(lambda: validate(after.replace(" policy_qualified_matched_allow_succeeded=180", "")), "missing matched")
reject(lambda: validate(after.replace("policy_qualified_matched_allow_succeeded=180", "policy_qualified_matched_allow_succeeded=170")), "lack complete matching")
reject(lambda: validate(after.replace("policy_qualified_matched_allow_succeeded=180", "policy_qualified_matched_allow_succeeded=181")), "exceed qualified")
reject(lambda: validate(after.replace("policy_qualified_matched_allow_succeeded=180", "policy_qualified_matched_allow_succeeded=179").replace("policy_qualified_matched_drop_succeeded=0", "policy_qualified_matched_drop_succeeded=1")), "Drop settlements")
reject(lambda: validate(after.replace("packets=100\n", "packets=10\n")), "FlowEntry")
reject(lambda: validate(after.replace("capacity=1024", "capacity=2048")), "resource")
reject(lambda: validate(after.replace("publications=1", "publications=2")), "republished")
reject(lambda: collector.batch(diagnostic(enabled=True).replace("batch.thread=2", "batch.thread=3"), "on"), "W2")

# The requested order defines the owners, never the number of observed rows.
prepared = {**MANIFEST, **dict.fromkeys(("serial", "apk", "apk_sha256", "rules_path", "rules_sha256",
                                         "source_sha256", "android_binary", "android_sha256", "remote"), "fixture")}
for cpus in ([1], [4], [6], [1, 2], [4, 5], [6, 7], [7, 6]):
    requested = {**prepared, "worker_cpu_ids": cpus, "read_budget": 32}
    collector.manifest_check(requested)
    window = collector.validate_window(requested, "udp-fixed", "on", "1846",
                                       diagnostic(0, True, cpus, 32), diagnostic(1, True, cpus, 32))
    resources = window["resource_identity"]
    assert [row["lcore"] for row in resources["threads"]] == [0, *cpus]
    assert len(resources["flow.runtime"]) == len(cpus)
    assert all(int(row["worker"]) == int(row["family_lane"]) % len(cpus) for row in resources["root.lane"])
    assert window["batch_totals"]["admit_frames"] == (len(cpus) + 1) * 10
    assert window["read_budget"] == 32
for invalid in ([], [1, 2, 3], [0], [1024], [True], "1,2", None):
    reject(lambda: collector.manifest_check({**prepared, "worker_cpu_ids": invalid}), "worker_cpu_ids")
for invalid in (0, 65, "32", False, None):
    reject(lambda: collector.manifest_check({**prepared, "read_budget": invalid}), "read_budget")
reject(lambda: collector.validate_window(MANIFEST, "udp-fixed", "off", "1846",
       diagnostic(cpus=[1]), diagnostic(1, cpus=[1])), "W2")
reject(lambda: collector.validate_window({**MANIFEST, "worker_cpu_ids": [2, 1]}, "udp-fixed", "off",
       "1846", before, after), "placement")
reject(lambda: collector.batch(diagnostic(enabled=True), "on", [1]), "W1")
reject(lambda: validate(after.replace("topology.owner=1 thread_index=2 actual_core=2",
                                     "topology.owner=1 thread_index=2 actual_core=1")), "affinity")
reject(lambda: validate(after.replace("owner_count=2", "owner_count=1")), "owner count")
reject(lambda: validate(after.replace("2 vpp_wk_1", "missing")), "W2")
reject(lambda: validate(after.replace("flow.runtime worker=1", "flow.runtime worker=0")), "flow.runtime")
reject(lambda: validate(after.replace("flow.pool worker=1", "missing")), "flow.pool")
reject(lambda: validate(after.replace("primary.owner=1", "primary.owner=0")), "ownership")
reject(lambda: validate(after.replace("wrong_owner=0", "wrong_owner=1")), "ownership")
reject(lambda: validate(after.replace("flow.entry worker=0", "flow.entry worker=2")), "ownership")
reject(lambda: validate(after.replace("policy.worker worker=1", "missing")), "policy.worker")
reject(lambda: validate(after.replace("family_lane=1 worker=1", "family_lane=1 worker=0")), "mapping")
reject(lambda: validate(after.replace("worker=0 thread=1", "worker=0 thread=2")), "mapping")
reject(lambda: validate(after.replace("callback_tls=2", "callback_tls=1")), "callback")
reject(lambda: validate(after.replace("cpu=1 queue=176", "cpu=2 queue=176")), "callback")
assert validate(after.replace("cpu=1 queue=176", "cpu=4294967295 queue=176"))["read_budget"] == 16
reject(lambda: validate(after.replace("root.io generation=1846", "root.io generation=1847", 1)), "generation")
reject(lambda: validate(after.replace("policy.plan generation=1846", "policy.plan generation=1847")), "generation")
reject(lambda: collector.validate_window({**MANIFEST, "read_budget": 32}, "udp-fixed", "off",
       "1846", before, after), "read_budget")
reject(lambda: validate(after.replace("read_budget=16", "read_budget=32", 1)), "read_budget")
reject(lambda: validate(after.replace("read_budget=16", "read_budget=32")), "read_budget")
reject(lambda: validate(after.replace("root.verdict_io lane=3", "root.verdict_io lane=0")), "root.verdict_io")
reject(lambda: validate(after.replace("recv_enobufs=1", "", 1)), "recv_enobufs")
reject(lambda: validate(after.replace("errors=1", "errors=-1", 1)), "errors")
# Per-lane regressions cannot be masked by a positive aggregate.
reject(lambda: validate(after.replace("recv_calls=210", "recv_calls=109", 1)), "backwards")
reject(lambda: validate(after.replace("packed_sent=200", "packed_sent=99", 1)), "backwards")
reject(lambda: validate(after.replace("windows=50", "windows=24", 1)), "backwards")
reject(lambda: validate(after.replace("remote=320", "remote=159")), "backwards")


class TuningDevice:
    def cli(self, profile, commands):
        assert profile == "root"
        assert commands == [f"product root io-tuning {i} 32 0" for i in range(4)] + ["show product root receive"]
        return "".join(f"root.io_tuning generation=1846 lane={i} read_budget=32\n"
                       for i in range(4)) + diagnostic(budget=self.effective)


with tempfile.TemporaryDirectory() as directory:
    tuning = TuningDevice()
    tuning.effective = 32
    collector.tune_read_budget(tuning, Path(directory), "1846", 32)
    tuning.effective = 16
    reject(lambda: collector.tune_read_budget(tuning, Path(directory), "1846", 32), "read_budget")

# An increased allocator footprint is observable, not increased packet capacity.
larger = after.replace("allocated_bytes=65536", "allocated_bytes=122888").replace("entry_bytes=64", "entry_bytes=120")
memory = validate(larger)
assert memory["resource_identity"] == qualified["resource_identity"]
assert memory["memory_footprint_before"]["flow_allocated_bytes_total"] == 131072
assert memory["memory_footprint_after"]["flow_allocated_bytes_total"] == 245776
assert collector.resource_identity(before.replace("credits=32", "credits=32 generation=1846 in_use=10")) == collector.resource_identity(
    after.replace("credits=32", "credits=32 generation=1847 in_use=20"))
frozen_resources = {**MANIFEST, "resource_identity": collector.resource_identity(before)}
assert collector.validate_window(frozen_resources, "udp-fixed", "on", "1847",
    diagnostic(enabled=True).replace("generation=1846", "generation=1847").replace("allocated_bytes=65536", "allocated_bytes=122888"),
    diagnostic(1, enabled=True).replace("generation=1846", "generation=1847").replace("allocated_bytes=65536", "allocated_bytes=122888"))["resource_identity"] == frozen_resources["resource_identity"]
reject(lambda: validate(after.replace("credits=32", "credits=64")), "resource")
reject(lambda: validate(after.replace("primary_slots=64", "primary_slots=128")), "resource")
reject(lambda: validate(after.replace("completion_slots=128", "completion_slots=256")), "resource")
reject(lambda: validate(after.replace("maxlen=1024", "maxlen=2048")), "resource")
reject(lambda: validate(after.replace("flags=2", "flags=3")), "resource")
reject(lambda: validate(after.replace("allocated=20", "allocated=21")), "resource")

# Ended TCP flows may have left the active table. Their real create/end
# counters and immutable matched-success completions must both advance.
inactive_tcp = "flow.protocol worker=1 protocol=tcp creates=0 closed=0\n"
churn_before = before + inactive_tcp + "\nflow.protocol worker=0 protocol=tcp creates=10 closed=8\n"
churn_after = after + inactive_tcp + "\nflow.protocol worker=0 protocol=tcp creates=30 closed=28\n"
churn = collector.validate_window(MANIFEST, "tcp-new", "off", "1846", churn_before, churn_after)
assert churn["tcp_churn_flow_creates"] == churn["tcp_churn_flow_closed"] == 20
assert not churn["applicable_flows"]
reject(lambda: collector.validate_window(MANIFEST, "tcp-new", "off", "1846", churn_before,
       churn_after.replace("creates=30", "creates=10")), "Flow creates")
reject(lambda: collector.validate_window(MANIFEST, "tcp-new", "off", "1846", churn_before,
       churn_after.replace("closed=28", "closed=8")), "create/end")

# Host control may use a forwarded port; policy/Flow evidence still uses traffic.
loopback = {**MANIFEST, "peer_host": "127.0.0.1", "peer_port": 41320,
            "peer_control_host": "127.0.0.1", "peer_control_port": 41420, "transport": "loopback"}
saved_query = collector.quick.peer_query
collector.quick.peer_query = lambda host, port, case_id, operation: (host, port, case_id, operation)
try:
    assert collector.query_peer(MANIFEST, 2, "R") == ("192.168.4.5", 40720, 2, "R")
    assert collector.query_peer(loopback, 3) == ("127.0.0.1", 41420, 3, "Q")
    host_only = {**MANIFEST, "peer_control_host": "127.0.0.1"}
    assert collector.query_peer(host_only, 4) == ("127.0.0.1", 40720, 4, "Q")
finally:
    collector.quick.peer_query = saved_query
loop_before = before.replace("c0a80405", "7f000001").replace("port_a=40720", "port_a=41320")
loop_after = after.replace("c0a80405", "7f000001").replace("port_a=40720", "port_a=41320")
assert collector.validate_window(loopback, "udp-fixed", "off", "1846", loop_before, loop_after)["policy_qualified_succeeded"] == 80
reject(lambda: collector.validate_window(loopback, "udp-fixed", "off", "1846", loop_before,
    loop_after.replace("port_a=41320", "port_a=41420")), "FlowEntry")

client = {"start_monotonic_ns": 1000000000, "end_monotonic_ns": 11000000000}
layout = collector.thread_layout(before)


def sample(ns, ticks, tids=(100, 101, 102)):
    return {"monotonic_ns": ns, "read_end_ns": ns + 100, "clock_ticks": 100, "page_size": 4096, "pid": 100,
            "utime": 3 * ticks, "stime": 0, "start_ticks": 1,
            "threads": [{"tid": tid, "start_ticks": 1, "state": "S",
                         "utime": ticks, "stime": 0, "rss_pages": 10, "last_cpu": i}
                        for i, tid in enumerate(tids)]}


cpu_rows = [sample(900000000, 0), sample(1100000000, 10), sample(10900000000, 110), sample(11100000000, 99999)]
raw = "\n".join(json.dumps(row) for row in cpu_rows)
cpu = collector.cpu_summary(raw, client, layout)
assert cpu["cpu_seconds"] == cpu["process_cpu_seconds"] == 3
assert cpu["process_ticks"] == 300
reject(lambda: collector.cpu_summary(raw.replace('"utime": 330', '"utime": 1'), client, layout), "backwards")
assert math.isclose(cpu["coverage_fraction"], .98)
assert cpu["sample_count"] == 2
assert cpu["sample_start_monotonic_ns"] == 1100000000
reject(lambda: collector.cpu_summary(json.dumps(cpu_rows[1]), client, layout), "insufficient")
changed = [cpu_rows[1], sample(10900000000, 110, tids=(100, 101, 999))]
reject(lambda: collector.cpu_summary("\n".join(json.dumps(row) for row in changed), client, layout), "identity")
reject(lambda: collector.cpu_summary(raw.replace('"last_cpu": 1', '"last_cpu": 2'), client, layout), "placement")
short = [cpu_rows[1], sample(3100000000, 20)]
reject(lambda: collector.cpu_summary("\n".join(json.dumps(row) for row in short), client, layout), "90%")

# Source parsing proves identities only; VPP supplies actual applicable winners.
payload = b"SKRULE06" + struct.pack("<QIIQ", 9, 1, 1, 65537) + struct.pack("<Q", 65537) + bytes(172)
source_manifest = {**MANIFEST, "rules_path": "/frozen/rules.conf",
                   "rules_sha256": collector.hashlib.sha256(payload).hexdigest()}


class SourceDevice:
    def root(self, command, **kwargs):
        assert command == "base64 /frozen/rules.conf"
        return base64.b64encode(payload).decode()


with tempfile.TemporaryDirectory() as directory:
    output = Path(directory)
    identity = collector.rule_source(SourceDevice(), source_manifest, output, "good")
    assert identity == {"revision": 9, "count": 1, "versions": [65537]}
    reject(lambda: collector.rule_source(SourceDevice(), {**source_manifest, "rules_count": 0}, output, "zero"), "count/revision")
    reject(lambda: collector.rule_source(SourceDevice(), {**source_manifest, "rules_revision": 10}, output, "revision"), "count/revision")
    reject(lambda: collector.rule_source(SourceDevice(), {**source_manifest, "applicable_rule_versions": [65538]}, output, "wrong"), "absent")
    # Check the current C wire layout, including the second row's identity.
    encoder = (collector.quick.ROOT / "src/product/runtime/config/product_rule_config.c").read_text()
    macro, boundary, _ = encoder.split("#define RULE_FIELDS(F)", 1)[1].partition("size_t product_config_encode(")
    assert boundary, "missing product_config_encode after RULE_FIELDS"
    fields = re.findall(r"F\((\w+)\)", macro)
    assert len(fields) == 16
    stride = 2 * 8 + len(fields) * 4 + 2 * 16 + 4 + 64
    assert stride == 180
    header = struct.pack("<QIIQQQ", 9, 2, 3, 65537, 196609, 131073)
    rules = b"".join(struct.pack("<QQ16I", version, 0, 12632, 0, 0, 0, order, 4, 17, 1, 1,
                                 0, 0, 0, 65535, 0, 65535, 0) + bytes(stride - 80)
                     for order, version in enumerate((65537, 131073)))
    for magic, dns_bytes in ((b"SKRULE06", 0), (b"SKRULE07", 32), (b"SKRULE08", 48)):
        # Empty graph and domain tables, two metadata records, disabled DNS.
        payload = magic + header + rules + bytes(12 + 8 + 2 * 192 + dns_bytes)
        two = {**source_manifest, "rules_count": 2, "applicable_rule_versions": [65537, 131073],
               "rules_sha256": collector.hashlib.sha256(payload).hexdigest()}
        assert collector.rule_source(SourceDevice(), two, output, "two")["versions"] == [65537, 131073]
    for payload, reason in (
            (b"SKRULE09" + header + rules, "header"),
            (b"SKRULE07" + header[:15], "header"),
            (b"SKRULE08" + struct.pack("<QII", 0, 0, 0), "header"),
            (b"SKRULE08" + struct.pack("<QII", 9, 257, 257), "header"),
            (b"SKRULE08" + struct.pack("<QII", 9, 2, 4097), "header"),
            (b"SKRULE07" + header + rules[:-1], "truncated"),
            (b"SKRULE08" + header[:-8] + struct.pack("<Q", 131072) + rules, "retained"),
            (b"SKRULE08" + header[:-8] + struct.pack("<Q", 65538) + rules, "retained"),
            (b"SKRULE08" + header + rules[:stride] * 2, "duplicate"),
            (b"SKRULE08" + header + struct.pack("<QQ", 65537, 1) + rules[16:], "version")):
        invalid = {**two, "rules_sha256": collector.hashlib.sha256(payload).hexdigest()}
        reject(lambda: collector.rule_source(SourceDevice(), invalid, output, "bad"), reason)


class StopDevice:
    native = "s242 event=stop_native_zero generation=1846 " + " ".join(key + "=0" for key in collector.ZERO_FIELDS)
    routes = ""
    queues = ""
    hooks = "*mangle\nCOMMIT\n"

    def action(self, *args, **kwargs):
        assert args == ("--ez", "runtimeStop", "true")
        return "ordinary stop requested\n"

    def wait_state(self, state, **kwargs):
        assert state == "stopped"
        return {"state": "stopped", "mayBeActive": "false"}

    def wait_process_gone(self, name, **kwargs):
        assert name == "libvpp_runtime.so"

    def command(self, *args, **kwargs):
        assert "tail" in args
        return self.native

    def root(self, command, **kwargs):
        if command.startswith("ip -6"):
            return self.routes if "route show" in command else ""
        return self.queues if "nfnetlink_queue" in command else self.hooks


with tempfile.TemporaryDirectory() as directory:
    output = Path(directory)
    target = StopDevice()
    assert collector.stop_audit(target, output, "1846")["native_zero"]
    target.native = target.native.replace("pending=0", "pending=1")
    reject(lambda: collector.stop_audit(target, output, "1846", "pending-"), "independent")
    audit = json.loads((output / "pending-stop-audit.json").read_text())
    assert not audit["native_zero"] and audit["capture_residue_clean"]
    target.native = StopDevice.native
    target.routes = "local ::/0 dev lo\n"
    reject(lambda: collector.stop_audit(target, output, "1846", "residue-"), "independent")
    audit = json.loads((output / "residue-stop-audit.json").read_text())
    assert audit["native_zero"] and not audit["capture_residue_clean"]
    target.routes = StopDevice.routes
    target.hooks = "-A SAKAMOTO_PRODUCT_OUTPUT -j NFQUEUE"
    reject(lambda: collector.stop_audit(target, output, "1846", "hooks-"), "independent")
    target.hooks = StopDevice.hooks
    target.queues = "176 0 0 2 4096 0 0 1 1\n"
    reject(lambda: collector.stop_audit(target, output, "1846", "queue-"), "independent")
    target.queues = "42 0 0 2 4096 0 0 1 1\n"
    assert collector.stop_audit(target, output, "1846", "unrelated-")["product_queues_absent"]


class PlacementDevice(StopDevice):
    def __init__(self, xml):
        self.data = base64.b64encode(xml).decode() if xml else "absent"
        self.closed = False

    def wait_process_gone(self, name, **kwargs):
        if name == collector.quick.PACKAGE + ":runtime":
            assert self.closed
        else:
            super().wait_process_gone(name, **kwargs)

    def command(self, *args, **kwargs):
        if args == ("shell", "am", "force-stop", collector.quick.PACKAGE):
            self.closed = True
            return ""
        assert args[:-1] == ("shell", "run-as", collector.quick.PACKAGE, "sh", "-c")
        script, = shlex.split(args[-1])
        if "echo absent" in script:
            return self.data
        assert self.closed
        if script == "rm shared_prefs/worker-placement.xml":
            self.data = "absent"
        else:
            assert 'mv "$tmp" shared_prefs/worker-placement.xml' in script
            self.data = re.search(r"echo (\S+) \| base64 -d", script)[1]
        return ""


saved_xml = b'<map><string name="workerCpuIds">2,1</string><string name="tunIoCpuId">3</string></map>'
for original_xml, current_xml in (
        (saved_xml, saved_xml.replace(b"2,1", b"6")),
        (None, b'<map><string name="workerCpuIds">6</string></map>')):
    original = collector.saved_placement(PlacementDevice(original_xml))
    device = PlacementDevice(current_xml)
    collector.restore_placement(device, original, "6")
    assert collector.saved_placement(device) == original
original = collector.saved_placement(PlacementDevice(saved_xml))
device = PlacementDevice(saved_xml.replace(b"2,1", b"6").replace(b">3<", b">4<"))
reject(lambda: collector.restore_placement(device, original, "6"), "unrelated")

# Two sections describe the same receives, never two sources of packets.
assert qualified["root_receive_deltas"]["datagrams"] == qualified["root_io_deltas"]["callback_datagrams"] == 400
assert qualified["cpu_us_per_qualified_packet"] == 25000
for bad, reason in (("callback_datagrams=200", "datagrams"), ("datagrams=1.5", "datagrams"),
                    ("datagrams=200 datagrams=200", "duplicate"), ("datagrams=+200", "datagrams"),
                    ("datagrams=18446744073709551616", "datagrams")):
    reject(lambda: validate(after.replace(" datagrams=200", " " + bad, 1)), reason)
reject(lambda: validate(after.replace("callback_datagrams=200", "callback_datagrams=199", 1)), "disagree")
reject(lambda: validate(after.replace("callback_datagrams=200", "callback_datagrams=oops", 1)), "callback_datagrams")
reject(lambda: validate(after.replace("cpu_ns=3000000000", "cpu_ns=3_000_000_000")), "cpu_ns")
reject(lambda: validate(after.replace("rule=65537", "rule=1")), "rule_id")
reject(lambda: validate(after.replace("capacity_misses=0", "capacity_misses=-1", 1)), "capacity_misses")


def mapping(name):
    return (f"72ab-72bc rw-p 00000000 00:01 123 {name}\n"
            "Size: 64 kB\nRss: 32 kB\nPss: 20 kB\nPrivate_Dirty: 16 kB\nPss_Dirty: 8 kB\n")


maps = "".join(mapping(name) for name in ("", "[anon:scudo]", "/memfd:buffers-numa-0 (deleted)",
                                          "/data/app/test/lib/libvpp.so", "/memfd:buffers-numa-01"))
groups = collector.parse_smaps(maps)
assert groups["anonymous"] == {"Rss": 64, "Pss": 40, "Private_Dirty": 32}
assert groups[collector.BUFFER_MAP]["Pss"] == 20
assert groups["native .so"]["Rss"] == groups["other"]["Rss"] == 32
reject(lambda: collector.parse_smaps(maps.replace("Rss: 32", "Rss: n/a", 1)), "malformed")
reject(lambda: collector.parse_smaps(maps.replace("Pss: 20 kB", "", 1)), "missing")
pool_line = "default-numa-0 0 0 2304 2048 8192 7800 200 192"
assert collector.buffer_pool(pool_line)["total"] == 8192
reject(lambda: collector.buffer_pool(pool_line.replace("8192", "8100")), "accounting")


def runtime(n, cpus):
    lines = []
    for i, cpu_id in enumerate([0, *cpus]):
        name = f"vpp_wk_{i-1}" if i else "vpp_main"
        lines += [f" {i}\033[0m {name}\033[0m {100+i} {cpu_id} other (0) {524827 + 50*n} {539+10*n} "
                  f"{20+5*n} {17+n} {26+n} {18+n}",
                  f"Thread {i} {name} (lcore {cpu_id})",
                  "Time 3.8, 10.000000 sec internal node vector rate 7.27 loops/sec 2593494.28",
                  f"product-packet-policy active 4607 {100+8*n} 0 5.53e1 6.07"]
    return "\n".join(lines)


for cpus in ([4], [4, 5]):
    first, last = runtime(0, cpus), runtime(1, cpus)
    threads = collector.thread_layout(first, cpus)
    delta = collector.schedule_delta(first, last, threads)
    assert len(delta) == 1 + len(cpus)
    assert delta["vpp_wk_0"] == dict(loops=50, epolls=10, sleeps=5, fd_wakeups=1,
                                     wake_requests=1, wakeups=1, policy_vectors=8)
    reject(lambda: collector.schedule_delta(last, first, threads), "backwards")
    reject(lambda: collector.schedule_delta(first, last.replace("549", "bad", 1), threads), "epolls")
    reject(lambda: collector.schedule_delta(first, last.replace("101 4", "111 4"), threads), "identity")
    reject(lambda: collector.schedule_delta(first, last.replace("loops/sec", "unknown"), threads), "loop rate")


def nfq(n):
    rows = [f"{q} 1000 0 2 65535 0 0 {100*n} 1" for q in range(176, 180)]
    rows += [f"[{100*n}:120000] -A SAKAMOTO_PRODUCT_{direction} -p udp -j NFQUEUE --queue-balance {group} --queue-bypass"
             for direction in ("OUTPUT", "INPUT") for group in ("176:177", "178:179")]
    return "\n".join(rows)


kernel = collector.kernel_delta(nfq(1), nfq(2), before, after)
assert kernel == dict(queue_dropped=0, user_dropped=0, id_gap=0, hook_gap=0)
changed = nfq(2).replace("65535 0 0 200", "65535 1 2 201", 1)
assert collector.kernel_delta(nfq(1), changed, before, after) == dict(queue_dropped=1, user_dropped=2, id_gap=1, hook_gap=1)
reject(lambda: collector.kernel_snapshot(nfq(1).replace("176 1000", "176 ?")), "malformed")
reject(lambda: collector.kernel_snapshot(nfq(1).replace("176 1000 0", "176 1000 2")), "nonempty")
reject(lambda: collector.kernel_snapshot(nfq(1).replace("178 1000", "180 1000")), "missing")
reject(lambda: collector.kernel_delta(nfq(2), nfq(1), before, after), "reset")
assert campaign.selection("quick,little") == [*campaign.QUICK, "little-udp24"]
for name in campaign.PRESSURE:
    case, cell = campaign.workload(name)
    assert case == "udp-fixed" and cell["threads"] * cell["flows_per_thread"] == int(name[-2]) * 1024
for name in campaign.FULL:
    case, cell = campaign.workload(name)
    assert cell["read_budget"] == 16 and cell["worker_cpu_ids"] in ([1], [4], [4, 5])

burst = dict(start_monotonic_ns=0, end_monotonic_ns=1000000000, burst_ns=300000000,
             first_reply_ns=300500000, last_reply_ns=301000000, offered_packets=16, latency_samples=16)
phases = {"burst": delta, "idle_before": {}, "idle_after": {}}
for phase in ("idle_before", "idle_after"):
    phases[phase] = {k: dict(v, policy_vectors=0) for k, v in delta.items()}
wake = collector.burst_summary(burst, [sample(i*1000000, 0) for i in range(280, 310)], threads, phases)
assert wake["first_reply_us"] == 500
assert report.wake_checks(wake, ["vpp_wk_0", "vpp_wk_1"]) == (0, True)
wake["first_reply_us"] = 1000000
wake["sleep_observed_upper_us"]["vpp_wk_1"] = None
assert report.wake_checks(wake, ["vpp_wk_0", "vpp_wk_1"]) == (1, False)
# Raw counters at the three inclusive acceptance thresholds. No device,
# compiler or prepared APK is involved.
def comparison_cell(apk, ns, rss):
    case, spec = campaign.workload("w2-udp24")
    manifest = dict(prepared, **spec)
    manifest["apk_sha256"] = apk
    client = dict(case=case, case_id=3, requested_ms=3000, packets=72000, offered_packets=72000,
                  bytes=86400000, input_unique_udp_tuples=64, probe_requests=200, udp_send_errors=0, latency_samples=200,
                  latency_overflow_samples=0, p50_upper_us=100, p95_upper_us=200, p99_upper_us=400,
                  start_monotonic_ns=1000000000, end_monotonic_ns=4000000000,
                  errors=0, timeouts=0, pacing_capacity_missed=0, cancelled_at_deadline=0)
    peer = dict(case_id=3, tcp_control_requests=2, udp_received_packets=71928, udp_received_bytes=71928*1200, udp_duplicates=0,
                underlay_unique_tuples=64, sequence_overflow_packets=0, tuple_capacity_overflow_packets=0,
                malformed=0, send_errors=0)
    zeroes = {k: 0 for k in qualified["root_receive_deltas"]}
    m = dict(qualified, client=client, peer=peer, vpp_process_cpu_ns_delta=ns,
             policy_qualified_succeeded=73000, policy_qualified_matched_allow_succeeded=73000,
             unqualified_succeeded=0, root_lane_deltas=dict(captured=73000, submitted=73000, verdicts=73000,
                                                           succeeded=73000, failed=0, duplicate=0),
             root_receive_deltas=dict(zeroes, datagrams=73000),
             root_io_deltas=dict(recv_enobufs=0, callback_datagrams=73000),
             root_control_deltas=dict(errors=0, malformed=0), nfqueue=kernel,
             score=dict(completed_cps=None), cpu=cpu, wakeup=None, scheduler=delta,
             resource_identity=collector.resource_identity(diagnostic(cpus=[4, 5]), [4, 5]),
             memory=dict(mappings_kib={collector.BUFFER_MAP: {"Rss": rss}}, rollup_kib={"Rss": 131072, "Pss": 112640, "Private_Dirty": 61440},
                         buffer_pool=collector.buffer_pool(pool_line)))
    return dict(case=case, status="COMPLETE", errors=[], measurement=m, manifest=manifest,
                final_runtime=dict(state="stopped", mayBeActive="false"), rules_unchanged=True,
                placement_restored=True, expect_batch="off", peer_identity={},
                stop_audit=dict(native_zero=True, capture_residue_clean=True,
                                product_hooks_absent=True, product_queues_absent=True))


a, b = comparison_cell("A", 1000000000, 32768), comparison_cell("B", 700000000, 22528)
pair = report.pair("w2-udp24", a, b, ("A", "B"))
assert set(pair["gates"].values()) == {"PASS"}
assert pair["candidate"]["udp_delivery_fraction"] == .999
assert pair["buffer_saved_mib"] == 10
rendered = report.markdown(dict(labels=["A", "B"], rows=[pair], gates=pair["gates"], status="OPEN", errors=[]))
assert "99.900%" in rendered and "30.00%" in rendered and "10.00" in rendered
b = comparison_cell("B", 700000001, 22529)
b["measurement"]["peer"].update(udp_received_packets=71927, udp_received_bytes=71927 * 1200)
b["measurement"]["root_io_deltas"]["recv_enobufs"] = 1
b["measurement"]["flow_capacity_misses"] = 1
b["measurement"]["client"]["p99_upper_us"] = 600
failed = report.pair("w2-udp24", a, b, ("A", "B"))["gates"]
assert {k for k, v in failed.items() if v == report.FAIL} == {
    "W2 CPU/Q ≥30% lower", "buffer RSS ≥10 MiB saved", "UDP delivery ≥99.9%",
    "zero capacity misses and ENOBUFS", "p99 within 1.25×"}
b["manifest"]["rules_revision"] += 1
reject(lambda: report.pair("w2-udp24", a, b, ("A", "B")), "rules_revision")
assert report.host_gate(None) == report.OPEN
print("Root batch qualification / CPU-window regression checks: PASS")
