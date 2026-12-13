"""Offline contracts for the MAX7 capture and replay entry points."""
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import max6_vpn_campaign as campaign
import max6_vpn_report as report
import max7_vpn_limits as limits
import max7_vpn_profile as profile
import max7_vpn_scaling as scaling


def row(**overrides):
    d = dict.fromkeys(limits.ZERO, 0)
    d.update({"failures": dict.fromkeys((*limits.FAULTS, "PACKET_CREDIT"), 0),
              "no_credit": 0, "runtime_drops": 0, "flow_stack.status.broker_requests": 0,
              "tun.capture_pause.pause_pending_full": 0})
    for key in ("stale_accepted", "policy_bypass", "ct_bypass", "svi_bypass"):
        d["test." + key] = 0
    return dict(dict(validity="VALID", delta=d, payload_corruption=0, delivery=.995,
                     p50_upper_us=20000, p99_upper_us=8000, mbps=980, credit_rate=.00099,
                     drop_rate=.01, errors=0, timeouts=0, latency_samples=1000, vpp_s_gib=1,
                     sampled_peak_mib=100, checks={"payload": True}), **overrides)


class Campaign(unittest.TestCase):
    def test_plans_cover_real_listeners_and_all_topologies(self):
        for placement in scaling.CORE + scaling.EXTENDED:
            with self.subTest(placement=placement):
                plan = scaling.plan("full", placement, 13000, bursts=2)
                peer = dict(ready=True, bind=report.old.HOST, port=13000, udp_ports=plan["udp_ports"])
                ports = plan["ports"]
                used = set()
                for name, spec in plan["specs"].items():
                    start = ports[name]
                    if spec["case"].startswith("udp-"):
                        report.check_listener(peer, start)
                    if spec["case"].startswith("tcp"):
                        block = set(range(start, start + spec.get("dst_port_span", 1)))
                        self.assertTrue(used.isdisjoint(block))
                        self.assertLess(max(block), 13000 + plan["tcp_ports"])
                        used.update(block)
                self.assertEqual(ports["idle-burst-1000.0"], ports["warm-burst-1000.0"])
                self.assertNotEqual(ports["udp-unpaced"], ports["udp-12k"])
                self.assertEqual(plan["specs"]["idle"]["requested_ms"], 60000)
                self.assertEqual(plan["specs"]["churn-180"]["requested_ms"], 180000)
                self.assertEqual(plan["specs"]["tcp-new-multi"]["dst_port_span"], 8)
                for k in (8, 12, 16, 24, 32, 48, 64):
                    self.assertEqual(plan["specs"][f"udp-{k}k"]["offered_rate"], 1000*k)
        with self.assertRaises(ValueError):
            scaling.plan("full", "1:2", 65472)

    def test_causal_target_is_verified_independently(self):
        plan = scaling.plan("tcp1-causal", "4,5:2", 21000, owner=1)
        self.assertEqual([len(g) for g in plan["groups"]], [1, 2, 2])
        for i in range(3):
            name = f"F{i}-tcp1"
            self.assertEqual(scaling.predicted_owner(23000, plan["ports"][name], 2), 1)
        def entry(source, owner):
            return (f"flow.entry protocol=6 worker={owner} key_b={report.old.PEER_KEY} origin_is_a=1 "
                    f"port_a={source} port_b=22222 uid=2000 reply_bytes=100\n")
        cli = entry(23001, 0) + entry(23000, 1)
        self.assertEqual(limits.tcp1_owners(cli, 22222, 23000, 2), (1, 0))
        for bad in (entry(23001, 0), cli + entry(23000, 0), cli.replace("uid=2000", "uid=1")):
            with self.assertRaises(ValueError):
                limits.tcp1_owners(bad, 22222, 23000, 2)

    def test_drain_requires_real_transport_state(self):
        text = ("flow_stack.status owner=0 generation=10 ready=1\n"
                "flow_stack.pcb owner=0 tcp_pcb_live=0\n"
                "flow_stack.work owner=0 closing_sessions=0\n"
                "flow_stack.tcp_state owner=0 tcp_connecting=0 tcp_established=0 tcp_closing=0 "
                "tcp_half_closed=0 " + " ".join(f"{key}=0" for key in report.STATES))
        self.assertTrue(scaling.drained(text, 1, 10))
        self.assertFalse(scaling.drained(text.replace("half_closed=0", "half_closed=58"), 1, 10))
        with self.assertRaises(ValueError):
            scaling.drained(text, 1, 11)

    @patch.object(campaign, "execute_once")
    def test_client_close_modes_and_arguments(self, execute):
        device = Mock(helper="/helper")
        plan = scaling.plan("full", "1:2", 26000)
        def command(name):
            campaign.run_client(device, "/result", plan["specs"][name], 1, plan["ports"][name])
            return execute.call_args.args[1]
        self.assertIn("--client-port 23000", command("tcp1"))
        self.assertIn(" tcp-new ", command("tcp-new-100"))
        self.assertNotIn("eof", command("tcp-new-100"))
        self.assertIn(" tcp-new-eof ", command("tcp-new-eof"))
        self.assertIn("--dst-port-span 8", command("churn-60"))

    def test_scheduler_residency_and_rollbacks(self):
        text = ("tid=7\n123 456 12\nCpus_allowed_list: 1\nse.statistics.nr_wakeups : 7\n"
                "freq=/policy0/time_in_state\n100000 1234\nEND\n")
        end = text.replace("1234", "1250").replace("456", "556")
        ticks = {"vpp_main": dict(tid=7)}
        d = limits.scheduler_delta(text, end, ticks)
        self.assertEqual(d["threads"]["7"]["runqueue_ns"], 100)
        self.assertEqual(list(d["frequency_residency_ticks"].values()), [16])
        for bad in (end.replace("tid=7", "tid=8"), end.replace("1250", "1"),
                    end.replace("list: 1", "list: 2"), end.replace("END", "")):
            with self.assertRaises(ValueError):
                limits.scheduler_delta(text, bad, ticks)

    def test_broker_distribution_is_generation_scoped(self):
        text = ("s237 broker_summary generation=7 owner=0 rejected=3\n"
                "s237 broker_summary generation=8 owner=0 concurrency=1 success=5 rejected=0 "
                "queueHighWatermark=2 protectNs={count=5,total=180,p50=32,p95=64,p99=64,max=61,maxSession=3}\n"
                "s237 broker_timing generation=8 owner=0 stage=enqueueNs count=5 total=7 p50=1 p95=4 p99=4 max=3 max_session=4")
        data = limits.broker_summary(text, 8, 1)["0"]
        self.assertEqual(data["java"]["rejected"], 0)
        self.assertEqual(data["protectNs"]["p99"], 64)
        self.assertEqual(data["enqueueNs"]["max_session"], 4)

    def test_broker_property_restored_on_interrupt(self):
        device = Mock()
        device.inspect.side_effect = ["", "", "D", "D", ""]
        with self.assertRaises(KeyboardInterrupt):
            with campaign.broker_timing(device, True, {}):
                raise KeyboardInterrupt
        device.root.assert_called_with("setprop log.tag.SakamotoBrokerTiming ''", cleanup=True)


class Evidence(unittest.TestCase):
    def test_udp_ledger_signed_and_deduplicated(self):
        client = dict(case="udp-fixed", packets=998, offered_packets=1000, input_unique_udp_tuples=64)
        peer = dict(udp_received_packets=920, udp_duplicates=2, underlay_unique_tuples=64)
        d = {"captured": 1001, "primary.status.published": 970, "policy_drops": 1,
             "accepted_originals": 960, "flow_stack.udp_send.datagrams": 940}
        chain = limits.udp_chain(client, peer, d, 1)
        stages = chain["stages"]
        self.assertEqual(len(stages), 9)
        self.assertEqual(stages["tun_captured"]["gap"], -3)
        self.assertEqual(stages["unique_delivered"]["count"], 918)
        self.assertEqual(stages["unique_delivered"]["cpu_us"], 1e6 / 918)
        self.assertTrue(chain["policy_upper_bound"])
        for n in (61, 63, 65):
            with self.assertRaises(ValueError):
                limits.udp_chain(client, dict(peer, underlay_unique_tuples=n), d, 1)

    def test_hard_gates_and_absent_evidence(self):
        good = row()
        self.assertEqual(limits.verdict(limits.gates("tcp64", good)), "PASS")
        for key in limits.ZERO:
            bad = row()
            bad["delta"][key] = 1
            self.assertEqual(limits.verdict(limits.gates("tcp64", bad)), "FAIL", key)
        del good["delta"]["test.svi_bypass"]
        self.assertEqual(limits.verdict(limits.gates("tcp1", good)), "OPEN")
        self.assertFalse(limits.gates("tcp64", row(credit_rate=.001))["credit"])
        self.assertFalse(limits.gates("F1-tcp1", row(p99_upper_us=8001))["p99_upper_us"])
        self.assertFalse(limits.gates("udp-24k", row(delivery=.989))["delivery"])
        bad = row()
        bad["delta"]["failures"]["PACKET_CREDIT"] = 1
        self.assertFalse(limits.gates("seq-udp-12k", bad)["packet_credit"])
        self.assertNotIn("packet_credit", limits.gates("udp-unpaced", bad))

    def test_eof_does_not_cover_ordinary_close_or_deadline_tail(self):
        metric = row(attempts=1000, completed=1000, tracked_cps=100, closing_excess=0,
                     timeout_rate=0, cancelled_at_deadline=0, max_cancel_age_ns=0,
                     eof={"seen": 1000}, ct_states={"9/9": 1000}, closing={"drain": [{"tcp_last_ack": 0}]})
        self.assertTrue(limits.gates("tcp-new-eof", metric)["eof"])
        metric["ct_states"] = {"9/7": 1, "9/9": 999}
        self.assertFalse(limits.gates("tcp-new-eof", metric)["eof"])
        metric.update(closing_excess=1, cancelled_at_deadline=1, max_cancel_age_ns=160000000)
        gates = limits.gates("tcp-new", metric)
        self.assertNotIn("eof", gates)
        self.assertFalse(gates["closing_excess"])
        self.assertFalse(gates["deadline_tail"])
        metric.update(max_cancel_age_ns=1000)
        self.assertIsNone(limits.gates("tcp-new", metric)["deadline_tail"])

    def test_burst_population_not_packets(self):
        a = row(first_us=1000, last_us=2000, latency_samples=16)
        b = dict(a, last_us=2101)
        compare = lambda n: limits.compare_window("warm-burst-1000", [a]*n, [b]*n)
        self.assertEqual(compare(99)["status"], "OPEN")
        self.assertEqual(compare(100)["status"], "FAIL")

    def test_paired_statistics_not_projection(self):
        a = [row(mbps=100)] * 5
        b = [row(mbps=v, cost=dict(projected=1000000, busiest="io")) for v in (97, 99, 103, 104, 1000)]
        result = limits.compare_window("tcp64", a, b)
        metric = result["metrics"]["throughput"]
        self.assertEqual((metric["median"], metric["worst"]), (103, 97))
        self.assertEqual(metric["paired"]["median_delta"], 3)
        self.assertEqual(metric["paired"]["confidence_interval"]["coverage"], .9375)
        self.assertIsNone(limits.paired([1], [2])["confidence_interval"])
        b[0] = dict(validity="INVALID", reason="generation")
        self.assertEqual(limits.compare_window("tcp64", a, b)["validity"], "INVALID")

    def test_profile_normalization_with_untracked_work(self):
        r = row(delivered_bytes=99400)
        r["delta"].update({"copy_bytes": 99400, "flow_stack.copies.bytes": 0,
                           "flow_stack.tcp_receive.commits": 5})
        events = {"cpu-cycles": 5000, "instructions": 10000, "raw_syscalls:sys_enter": 50}
        costs = profile.normalized(events, r, 1000, 20)
        self.assertEqual(costs["cycles_per_effective_tcp_segment"], 500)
        self.assertEqual(costs["off_cpu_ns_per_progress_event"], 200)
        self.assertEqual(profile.events_with_ipc(events)["ipc"], 2)
        r.update(completed=20, tracked_cps=None)
        self.assertIsNone(profile.normalized(events, r, 1, 3)["cycles_per_tracked_connection"])
        r.update(tracked_cps=1)
        self.assertEqual(profile.normalized(events, r, 1, 3)["cycles_per_tracked_connection"], 250)

    def test_f1_pressure_not_inherited_and_recovery_needs_pairs(self):
        data = {}
        for i, mbps in enumerate((1400, 100, 1300)):
            data[f"F{i}-tcp1"] = row(mbps=mbps, generation=i, start_ns=20, status="OPEN",
                tcp1=dict(probe_owner=0, residual=[[dict(tcp_half_closed=58 if i == 1 else 0)], []]))
            if i:
                data[f"F{i}-tcp64"] = row(generation=i, end_ns=10)
                data[f"F{i}-tcp64"]["delta"]["no_credit"] = 1210
        run = dict(data=data)
        self.assertEqual(limits.causal(run)["pending_or_credit_explains_f1"], "EXCLUDED")
        self.assertEqual(limits.causal_contrast([run])["status"], "OPEN")
        self.assertEqual(limits.causal_contrast([run]*5)["status"], "PASS")
        data["F1-tcp1"]["mbps"] = 1700
        self.assertEqual(limits.causal_contrast([run]*5)["status"], "FAIL")

    @patch.object(profile, "read")
    def test_profile_retains_more_than_top_twenty_and_filters_clock(self, read):
        read.side_effect = [dict(jobs={"vpp": [7, []], "runtime": [8, []], "scheduler": [7, []]}),
                            dict(pid=7, service=8)]
        def library(pid, count, event):
            lib = Mock()
            lib.MetaInfo.return_value = {"trace_offcpu": "true", "record_stat": "lost=0"}
            lib.GetNextSample.side_effect = [
                SimpleNamespace(pid=pid, tid=pid, thread_comm="task", in_kernel=bool(i % 2),
                                time=10+i, period=1) for i in range(count)] + [None]
            lib.GetEventOfCurrentSample.side_effect = [
                SimpleNamespace(name="instructions" if event == "cpu-cycles" and i == 0 else event)
                for i in range(count)]
            lib.GetSymbolOfCurrentSample.side_effect = [
                SimpleNamespace(dso_name=f"dso-{i}", vaddr_in_file=i, symbol_name="f") for i in range(count)]
            lib.GetCallChainOfCurrentSample.return_value = SimpleNamespace(nr=0)
            return lib
        factory = Mock(side_effect=[library(7, 26, "cpu-cycles"), library(8, 2, "cpu-cycles"),
                                    library(7, 4, "sched_switch"), library(7, 2, "cpu-clock")])
        data = row(start_ns=10, end_ns=35, delivered_packets=1, delivered_bytes=1200, cpu_khz=[],
                   scheduler={"threads": {}}, cpu_seconds={"runtime_ticks": {},
                   "ticks": {"vpp_wk_0": dict(tid=7, utime=1, stime=3)}})
        data["delta"].update({"copy_bytes": 0, "flow_stack.copies.bytes": 0})
        result = profile.analyze(Path("cell"), data, data, factory, None, {}, 1)
        self.assertEqual(result["processes"]["vpp"]["cpu-cycles"], 24)
        self.assertEqual(result["processes"]["runtime"]["cpu-cycles"], 1)
        self.assertEqual(len(result["dsos"]), 27)
        self.assertEqual(result["cross_check"]["vpp_wk_0"]["proc_system_share"], .75)
        self.assertEqual(result["costs"]["off_cpu_ns_per_progress_event"], 4)


if __name__ == "__main__":
    unittest.main()
