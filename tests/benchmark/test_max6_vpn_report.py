"""Offline MAX6 contracts; no device, compiler or peer required."""
import unittest
from unittest.mock import Mock, patch

import max6_vpn_campaign as campaign
import max6_vpn_report as report


def cli(n=2, value=10):
    rows = []
    for prefix, fields in report.FIELDS.items():
        key = ("worker" if prefix.startswith("flow.") else
               "owner" if prefix.startswith(("flow_stack.", "tun.return")) else None)
        for i in reversed(range(n if key else 1)):
            data = {k: value * (i + 1) for k in fields.split()}
            if key:
                data[key] = i
            if prefix in ("tun.status", "primary.rejection", "flow_stack.status", "flow.runtime"):
                data.update(generation=41, enabled=1, ready=1, attached=1)
            if prefix == "flow.runtime":
                data.update(capacity=8192, high_watermark=25)
            if prefix == "flow.pool":
                data["entries"] = 20
            if prefix == "flow.protocol":
                data["protocol"] = "tcp"
            if prefix == "flow_stack.tcp_state":
                data.update({k: 100 - value for k in report.STATES})
            rows.append(prefix + " " + " ".join(f"{k}={v}" for k, v in data.items()))
    for i in range(n):
        for fault in ("SESSION_CAPACITY", "PCB_CAPACITY", "OUTPUT_CAPACITY"):
            rows.append(f"flow_stack.failure owner={i} reason={fault} count={value}")
    return "\n".join(rows)


def row(**overrides):
    d = {"flow.runtime.capacity_misses": 0, "write_failed": 0, "runtime_drops": 0,
         "failures": {"SESSION_CAPACITY": 0, "PCB_CAPACITY": 0, "OUTPUT_CAPACITY": 0}}
    return dict(dict(delta=d, p99_upper_us=8000, p50_upper_us=4000, mbps=1500, pps=35000,
                     credit_rate=.00099, errors=0, timeouts=0, timeout_rate=.01, closing_excess=0,
                     tracked_cps=1000, cps=1000, vpp_s_gib=1, sampled_peak_mib=100,
                     tuples=64, duplicates=0, latency_samples=100, delivery=.99, miss_rate=.01,
                     drop_rate=0, rss_mib=80, pss_mib=56, idle_cpu_pct=1), **overrides)


def status(name, **changes):
    rows = report.gates_for(name, [(row(), row(**changes))])
    return {r["metric"]: r["status"] for r in rows}


class Contracts(unittest.TestCase):
    @patch("max5_vpn_campaign.time.sleep")
    def test_successful_but_truncated_pipe_only_retries_read(self, sleep):
        device = campaign.Device.__new__(campaign.Device)
        device.root = Mock(side_effect=["short", "complete\nMAX6_READ_END\n"])
        self.assertEqual(device.inspect("cat state"), "complete\n")
        self.assertEqual(device.root.call_count, 2)
        self.assertEqual(device.root.call_args.kwargs["timeout"], 5)

    def test_schedule(self):
        names = [name for group in report.groups("quick") for name in group]
        self.assertEqual(names, [*report.COLD, *report.old.SEQUENCE, "idle", "idle-burst", "warm-burst"])
        self.assertIn("show product tun", campaign.COMMANDS)
        self.assertEqual(report.groups("close"), [("tcp-new-100",), ("tcp-new-eof",)])
        plain, clean = [report.workload(k, "close") for k in report.CLOSE]
        self.assertEqual(dict(plain, tcp_wait_eof=True), clean)
        self.assertEqual(report.workload("churn-180", "full")["requested_ms"], 180000)
        self.assertEqual(report.workload("udp-24k", "quick")["offered_rate"], 24000)

    def test_placement(self):
        for text in ("1:2", "4:5", "1,2:3", "4,5:2", "1,2,4:3", "1,2,4,5:3"):
            owners, io = report.placement(text)
            self.assertEqual(len(owners), 1 + text.count(","))
            self.assertNotIn(io, owners)
        for text in ("1,2", "0:1", "1,1:2", "2:2", "2:6", "7:1", "1:2:3"):
            with self.assertRaises(ValueError):
                report.placement(text)

    def test_cold_destinations(self):
        ports = report.port_plan(report.groups("full"), 26000)
        tcp = [port for name, port in ports.items() if "tcp" in name or "churn" in name]
        self.assertEqual(len(tcp), len(set(tcp)))
        self.assertNotIn(26000, tcp)
        self.assertEqual(ports["idle-burst"], ports["warm-burst"])
        with self.assertRaises(ValueError):
            report.port_plan(report.groups("quick"), 65473)
        good = "14000: from all to 10.251.99.2 lookup main\n"
        report.verify_direct(good)
        with self.assertRaises(ValueError):
            report.verify_direct(good + "13000: from all lookup tun0")

    def test_listener_alignment_and_extent(self):
        peer = dict(ready=True, bind=report.old.HOST, port=29500, udp_ports=64)
        report.check_listener(peer, 29500)
        for port in (29499, 29503, 29564):
            with self.assertRaises(ValueError):
                report.check_listener(peer, port)
        report.check_listener(dict(peer, udp_ports=128), 29564)
        with self.assertRaises(ValueError):
            report.check_listener(dict(peer, udp_ports=63), 29500)

    def test_port_ledger_separates_inner_outer_and_local(self):
        device = Mock()
        device.inspect.return_value = """32768 60999
          1: 0163FB0A:8100 0263FB0A:9F10 06
          2: 02006F0A:8200 0263FB0A:9F10 06
          3: 0263FB0A:9F10 0163FB0A:9000 06
          4: 0163FB0A:8300 0263FB0A:9F10 01
PORT_END
"""
        data = campaign.port_state(device, 40720)
        self.assertEqual((data["sockets"], data["time_wait"], data["underlay_time_wait"]), (3, 2, 1))

    def test_peer_delivery_not_client_offered(self):
        client = dict(case="udp-fixed", case_id=1, uid=2000, start_monotonic_ns=1,
                      end_monotonic_ns=1000000001, packets=500, offered_packets=500,
                      input_unique_udp_tuples=64, udp_send_errors=0, offered_rate=0,
                      probe_requests=1, errors=0, timeouts=1, pacing_missed=0,
                      latency_samples=0, latency_overflow_samples=0, cancelled_at_deadline=0,
                      p50_upper_us=None, p95_upper_us=None, p99_upper_us=None)
        peer = dict(case_id=1, udp_received_packets=300, udp_duplicates=2,
                    udp_received_bytes=360000, underlay_unique_tuples=64,
                    tuple_capacity_overflow_packets=0, sequence_overflow_packets=0,
                    send_errors=0, malformed=0)
        data = report.old.endpoint(client, peer, 1)
        self.assertEqual(data["delivered_packets"], 298)
        self.assertEqual(data["delivery"], 298 / 500)
        self.assertEqual(status("udp-12k", **data)["duplicates"], "FAIL")

    def test_close_report(self):
        states = {k: [{"tcp_last_ack": v, "tcp_fin_unacked": v}]
                  for k, v in (("before", 0), ("after", 300), ("drain", 1))}
        metric = dict(port=27000, completed=300, tracked_cps=100,
                      port_state=[{}, {"underlay_time_wait": 300}], eof={"seen": 299},
                      capture_minus_unsupported_and_copies=0, closing=states, ct_states={"9/7": 1})
        run = dict(index=dict(label="B", placement="1:2", physical=False),
                   data={"tcp-new-eof": metric}, errors={}, path="B")
        result = dict(runs=[run], gates={}, rows=[], measured="FAIL", status="FAIL", order="B", pairs=0)
        self.assertIn("0 → 300 → 1", report.summary(result))
        self.assertIn("tcp_in.c:1065", report.markdown(result))

    def test_aggregate_counters_not_gauges(self):
        d = report.counter_delta(cli(), cli(value=13), 2)
        self.assertEqual(d["tun.capture_io.callback_ns"], 3)
        self.assertEqual(d["flow_stack.driver.nodes"], 9)
        self.assertEqual(d["owners"][1]["flow_stack.step_timing.ns"], 6)
        self.assertEqual(d["no_credit"], 9)
        self.assertEqual(d["failures"]["PCB_CAPACITY"], 6)
        self.assertNotIn("flow_stack.tcp_state.tcp_last_ack", d)
        self.assertEqual(d["gauges"]["flow_stack.tcp_state"][1][0]["tcp_last_ack"], 87)

    def test_missing_duplicate_reset_and_generation(self):
        text = cli()
        for bad in (text.replace("generation=41", "generation=42"),
                    text.replace("flow_stack.work ", "missing "), cli(value=9),
                    text + "\nflow_stack.tcp_state owner=0",
                    text.replace("owner=1 reason=SESSION_CAPACITY", "owner=2 reason=SESSION_CAPACITY")):
            with self.assertRaises((ValueError, RuntimeError)):
                report.counter_delta(text, bad, 2)

    def test_track_diagnostics_and_gauges(self):
        def extra(value):
            return cli() + "\n" + "\n".join(
                f"flow_stack.tcp_wait owner={i} reason=inner_ack yields=1 wait_ns={value} ready_ns=3\n"
                f"flow_stack.tcp_wake owner={i} origin=ack rounds={value} idle=1\n"
                f"flow_stack.tcp_credit owner={i} tcp_credit_waits={value} tcp_credit_wakes={value}\n"
                f"flow_stack.tcp_wait_buffer owner={i} tcp_wait_ring_full_ns={value} tcp_wait_sndbuf_zero_ns={value}\n"
                f"flow_stack.session_stage owner={i} stage=3 session_stage_live={20-value} session_stage_highwater=20\n"
                f"flow_stack.udp_fast owner={i} udp_fast_ready={20-value} udp_fast_sparse_drains={value} udp_fast_bulk_drains={value}\n"
                f"primary.admission owner={i} published={value} rejected_credit=0 rejected_enqueue=0"
                for i in (0, 1))
        d = report.counter_delta(extra(15), extra(17), 2)
        for field in ("tcp_wait.inner_ack.wait_ns", "tcp_wake.ack.rounds", "tcp_credit.tcp_credit_waits",
                      "tcp_credit.tcp_credit_wakes", "tcp_wait_buffer.tcp_wait_ring_full_ns",
                      "tcp_wait_buffer.tcp_wait_sndbuf_zero_ns", "udp_fast.udp_fast_sparse_drains",
                      "udp_fast.udp_fast_bulk_drains"):
            self.assertEqual(d["flow_stack." + field], 4)
            self.assertEqual(d["owners"][1]["flow_stack." + field], 2)
        self.assertEqual(d["primary.admission.published"], 4)
        self.assertEqual(d["gauges"]["flow_stack.session_stage.3.session_stage_live"]["0"], [5, 3])
        self.assertEqual(d["gauges"]["flow_stack.session_stage.3.session_stage_highwater"]["1"], [20, 20])
        with self.assertRaises(ValueError):
            report.counter_delta(extra(17), extra(15), 2)

    def test_ticks_must_advance_independently(self):
        def stat(user, system):
            return "\n".join(f"{i+1} ({name}) S " + "0 " * 10 + f"{user} {system}" + " 0" * 6 + " 200"
                             for i, name in enumerate(("vpp_main", "vpp_wk_0", "vpp_wk_1")))
        cpu = report.cpu_seconds(stat(5, 9), stat(8, 13), 100)
        self.assertEqual(cpu["ticks"]["vpp_wk_0"], dict(tid=2, start_ticks=200, utime=3, stime=4))
        with self.assertRaises(ValueError):
            report.cpu_seconds(stat(5, 9), stat(4, 13), 100)

    def test_batch_deltas_preserve_threads_and_skip_max(self):
        def batch(value):
            return "\n".join(f"batch.thread={i} policy_packets={i*value} policy_hold_max_ns={100-value}"
                             for i in range(3))
        d = report.graph_delta(batch(10), batch(14), 1)
        self.assertEqual(d["batch.thread2.policy_packets"], 8)
        self.assertEqual(d["batch.policy_packets"], 12)
        self.assertNotIn("batch.policy_hold_max_ns", d)
        with self.assertRaises(ValueError):
            report.graph_delta(batch(14), batch(10), 1)

    def test_native_broker_phase_percentiles_are_not_counters(self):
        def snapshot(total, percentile):
            return (cli(1) + "\nflow_stack.broker_timing owner=0 phase=enqueue count=5 "
                    f"total_ns={total} p50_ns={percentile} max_ns=80 max_session=3")
        d = report.counter_delta(snapshot(200, 50), snapshot(240, 40))
        prefix = "flow_stack.broker_timing.enqueue."
        self.assertEqual(d[prefix + "total_ns"], 40)
        self.assertEqual(d["gauges"][prefix + "p50_ns"]["0"], [50, 40])
        self.assertNotIn(prefix + "max_session", d)
        with self.assertRaises(ValueError):
            report.counter_delta(snapshot(240, 40), snapshot(200, 50))

    def test_cpu_uses_hottest_thread_not_sum_or_mean(self):
        def stat(ticks):
            return "\n".join(f"{i} ({name}) S " + "0 " * 10 + str(v) + " 0" * 7 + " 250"
                for i, (name, v) in enumerate(zip(("vpp_main", "vpp_wk_0", "vpp_wk_1", "vpp_wk_2"), ticks)))
        cpu = report.cpu_seconds(stat([0] * 4), stat([10, 300, 100, 200]), 100, 2)
        self.assertEqual(cpu["owner"], 4)
        self.assertEqual(cpu["io"], 2)
        c = report.cost(dict(cpu_seconds=cpu, delivered_packets=60000, pps=12000), 2)
        self.assertEqual(c["projected"], 20000)
        self.assertEqual(c["worker_us"][0], 50)
        self.assertEqual(c["busiest"], "owner0")
        c = report.cost(dict(cpu_seconds=cpu, delivered_bytes=9940000, mbps=20,
                             delta={"flow_stack.tcp_receive.commits": 1500}), 2)
        self.assertEqual(c["owner_us"], 4000)
        self.assertEqual(c["unit"], "seg")

    def test_gate_boundaries(self):
        self.assertEqual(status("tcp64")["mbps"], "PASS")
        self.assertEqual(status("tcp64", credit_rate=.001)["credit_rate"], "FAIL")
        self.assertEqual(status("tcp64", sampled_peak_mib=106)["sampled_peak_mib"], "FAIL")
        self.assertEqual(status("tcp1", mbps=1199)["mbps"], "FAIL")
        self.assertEqual(status("tcp-new", p99_upper_us=None)["p99_upper_us"], "FAIL")
        self.assertEqual(status("tcp-new", closing_excess=1)["closing_excess"], "FAIL")
        self.assertEqual(status("tcp-new", tracked_cps=None)["tracked_cps"], "FAIL")
        self.assertEqual(status("seq-tcp-new", cps=199)["cps"], "FAIL")
        self.assertEqual(status("udp-24k", delivery=.989)["delivery"], "FAIL")
        self.assertEqual(status("seq-udp-12k", delivery=.995)["delivery"], "PASS")
        self.assertEqual(status("udp-unpaced", pps=34999)["pps"], "FAIL")
        self.assertEqual(status("idle", idle_cpu_pct=1.1)["idle_cpu_pct"], "FAIL")
        self.assertEqual(status("idle", idle_cpu_pct=.2)["idle_cpu_pct"], "PASS")
        self.assertEqual(status("idle", idle_cpu_pct=.201)["idle_cpu_pct"], "FAIL")
        self.assertEqual(status("tcp-new", cancelled_at_deadline=1, max_cancel_age_ns=200000000)
                         ["deadline tail"], "FAIL")

    def test_failure_not_masked_by_speed(self):
        fast = row(mbps=2100)
        fast["delta"]["failures"]["SESSION_CAPACITY"] = 1
        fast["delta"]["flow.runtime.capacity_misses"] = 2
        gates = {r["metric"]: r for r in report.gates_for("tcp64", [(None, fast)])}
        self.assertEqual(gates["SESSION_CAPACITY"]["status"], "FAIL")
        self.assertEqual(gates["flow.runtime.capacity_misses"]["status"], "FAIL")
        self.assertEqual(gates["sampled_peak_mib"]["status"], "OPEN")
        self.assertIsNone(gates["sampled_peak_mib"]["baseline"])

    def test_close_states_keep_unknown_uid_separate(self):
        entry = ("flow.entry worker=0 protocol=6 key_b=" + report.old.PEER_KEY +
                 " origin_is_a=1 port_a=50123 port_b=28000 orig_packets=5 ")
        raw = "\n".join(entry + f"uid={uid} slot={n} incarnation={n}\n"
                        f"flow.tcp worker=0 slot={n} incarnation={n} orig_state=9 reply_state=7"
                        for n, uid in enumerate((2000, 4294967295)))
        client = {"case": "tcp-new", "fixed_source_port_base": 0}
        self.assertEqual(report.flow_progress("", raw, client, 28000), (1, {"9/7": 2}))
        self.assertEqual(report.flow_progress(raw, raw, client, 28000), (0, {}))
        self.assertEqual(report.flow_progress("", raw, client, 28001), (0, {}))
        self.assertEqual(report.flow_progress("", raw, dict(client, dst_port_span=8), 27993),
                         (1, {"9/7": 2}))

    def test_direct_auth_counts_as_cold_authorization(self):
        base = "\n".join(ln for ln in cli(n=1, value=10).splitlines()
                         if not ln.startswith("flow_stack.direct_auth "))
        before = base + "\nflow_stack.direct_auth owner=0 enabled=1 mode=1 epoch=1 hits=0 fallbacks=0 latched=0"
        after_cold = base + "\nflow_stack.direct_auth owner=0 enabled=1 mode=1 epoch=1 hits=16 fallbacks=0 latched=0"
        d_cold = report.counter_delta(before, after_cold, 1)
        self.assertEqual(d_cold.get("flow_stack.direct_auth.hits"), 16)
        self.assertEqual(d_cold.get("flow_stack.direct_auth.fallbacks"), 0)
        d_warm = report.counter_delta(after_cold, after_cold, 1)
        self.assertEqual(d_warm.get("flow_stack.direct_auth.hits"), 0)
        m5_cold = report.old.counter_delta(before, after_cold, live=True)
        self.assertEqual(m5_cold.get("flow_stack.direct_auth.hits"), 16)
        self.assertEqual(m5_cold.get("flow_stack.direct_auth.fallbacks"), 0)
        m5_warm = report.old.counter_delta(after_cold, after_cold, live=True)
        self.assertEqual(m5_warm.get("flow_stack.direct_auth.hits"), 0)
        # Pre-Cut-8 captures omit flow_stack.direct_auth entirely; both reports must stay backward-compatible.
        d_legacy = report.counter_delta(base, base, 1)
        self.assertNotIn("flow_stack.direct_auth.hits", d_legacy)
        m5_legacy = report.old.counter_delta(base, base, live=True)
        self.assertNotIn("flow_stack.direct_auth.hits", m5_legacy)


if __name__ == "__main__":
    unittest.main()
