"""Offline MAX5 measurement contracts; never starts a device, peer or VPN."""
import os
from pathlib import Path
import tempfile
import unittest

import max5_vpn_report as report


BASE = Path(os.environ.get("MAX5_VPN_BASELINE",
            Path(__file__).resolve().parents[3] / "v3-perfmax/vpn-baseline"))


def fixture(name):
    return (BASE / name).read_text(errors="replace")


@unittest.skipUnless(BASE.is_dir(), "set MAX5_VPN_BASELINE to the original Pixel vpn-baseline directory")
class PixelBaseline(unittest.TestCase):
    def test_generation_local_counters(self):
        keys = ("generation", "captured", "accepted_originals", "rejected_originals",
                "runtime_drops", "return_packets", "return_submitted", "no_credit",
                "read_pauses", "copy_bytes")
        cases = {
            "p2-tcp64": (3491, 48379, 39914, 0, 8464, 62567, 48677, 13890, 780, 459589876),
            "p2-tcp1": (3491, 18698, 18697, 0, 0, 18903, 18903, 0, 0, 176715588),
            "wl-tcpnew": (3490, 1340, 935, 404, 0, 1205, 1119, 86, 0, 686204),
            "wl-udpfixed": (3490, 803107, 0, 578017, 225090, 294, 208, 86, 12377, 594828),
        }
        for name, expected in cases.items():
            with self.subTest(name=name):
                result = report.counter_delta(fixture(name + "-before.txt"), fixture(name + "-after.txt"))
                self.assertEqual(tuple(result[k] for k in keys), expected)
                self.assertEqual(result["write_failed"], 0)
                self.assertEqual(result["alloc_failures"], 0)
                self.assertEqual(result["policy_drops"], 0)
                self.assertFalse(any("max" in key or "peak" in key for key in result))

    def test_client_time_and_uid(self):
        for name, mbps in (("p2-tcp64", 602.88), ("p2-tcp1", 280.27)):
            client = report.read(BASE / (name + ".json"))
            self.assertAlmostEqual(client["bytes"] * 8 / report.elapsed(client) / 1e6, mbps, delta=.02)
        client = report.read(BASE / "wl-tcpnew.json")
        self.assertAlmostEqual(client["completed"] / report.elapsed(client), 37.28, delta=.01)
        client = report.read(BASE / "p2-tcp64.json")
        before, after = fixture("p2-tcp64-before.txt"), fixture("p2-tcp64-after.txt")
        self.assertEqual(report.flow_progress(before, after, client), 67)
        self.assertEqual(report.flow_progress(after, after, client), 0)

    def test_no_delivery_or_empty_json_is_not_a_control(self):
        with self.assertRaises(ValueError):
            report.read(BASE / "p2-udp12k.json")
        client = report.read(BASE / "wl-udpfixed.json")
        self.assertEqual(client["packets"], 7047440)
        with self.assertRaisesRegex(ValueError, "peer UDP delivery"):
            report.endpoint(client, report.read(BASE / "wl-udpfixed-peer.json"), 5)
        with self.assertRaises(ValueError):
            report.counter_delta(fixture("wl-udpfixed-before.txt"), fixture("p2-tcp1-after.txt"))

    def test_real_proc_samples(self):
        cpu = report.cpu_seconds(fixture("p2-tcp64-stat-before.txt"),
                                 fixture("p2-tcp64-stat-after.txt"), 100)
        self.assertAlmostEqual(cpu["owner"], 2.98)
        self.assertAlmostEqual(cpu["io"], 2.64)
        self.assertAlmostEqual(cpu["vpp"], 5.62)
        memory = report.memory(fixture("smaps-rollup-idle.txt"))
        self.assertEqual(memory, {"rss_mib": 100952 / 1024, "pss_mib": 97733 / 1024})


class AccountingTests(unittest.TestCase):
    def setUp(self):
        self.client = dict(case="udp-fixed", uid=2000, case_id=7, start_monotonic_ns=10,
                           end_monotonic_ns=1000000010, requested_ms=1000, offered_rate=0,
                           packets=100, offered_packets=101, udp_send_errors=1, bytes=120000,
                           errors=1, timeouts=2, cancelled_at_deadline=1, probe_requests=3,
                           input_unique_udp_tuples=64, pacing_missed=0, latency_samples=0,
                           latency_overflow_samples=0, p50_upper_us=None, p95_upper_us=None,
                           p99_upper_us=None)
        self.peer = dict(case_id=7, udp_received_packets=85, udp_received_bytes=102000,
                         udp_duplicates=5, underlay_unique_tuples=64, malformed=0, send_errors=0,
                         tuple_capacity_overflow_packets=0, sequence_overflow_packets=0)

    def test_only_peer_nonduplicates_count(self):
        score = report.endpoint(self.client, self.peer, 7)
        self.assertEqual(score["delivered_bytes"], 96000)
        self.assertEqual(score["mbps"], .768)
        self.assertEqual(score["delivery"], 80 / 101)
        self.assertIsNone(score["p99_upper_us"])
        self.assertEqual(report.endpoint(dict(self.client, bytes=10**12), self.peer, 7), score)

    def test_invalid_evidence(self):
        for change in (dict(uid=0), dict(case_id=3), dict(end_monotonic_ns=10), dict(p99_upper_us=0),
                       dict(latency_samples=1), dict(packets=True), dict(packets=79),
                       dict(offered_rate=12000, pacing_scheduled=12000)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                report.endpoint(dict(self.client, **change), self.peer, 7)
        for bad in (None, {}, dict(self.peer, case_id=8), dict(self.peer, udp_received_bytes=0),
                    dict(self.peer, udp_duplicates=85), dict(self.peer, malformed=1),
                    dict(self.peer, sequence_overflow_packets=1), dict(self.peer, udp_duplicates=-1)):
            with self.subTest(peer=bad), self.assertRaises(ValueError):
                report.endpoint(self.client, bad, 7)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "client.json"
            for raw in ("", " ", "{}", "null", "{"):
                path.write_text(raw)
                with self.assertRaises(ValueError):
                    report.read(path)

    def test_phase_timeouts_exclude_cancellations(self):
        client = dict(self.client, case="tcp-new", attempts=15, completed=10, bytes=240,
                      errors=1, timeouts=3, tcp_connect_timeouts=1, tcp_send_timeouts=0,
                      tcp_echo_timeouts=2, latency_samples=10, p50_upper_us=100,
                      tcp_inflight_at_deadline=1, tcp_attempts_per_interval=[15],
                      tcp_completed_per_interval=[10], tcp_connect_samples=12, tcp_echo_samples=10,
                      tcp_connect_overflow_samples=0, tcp_echo_overflow_samples=0,
                      tcp_connect_p50_upper_us=100, tcp_connect_p95_upper_us=200,
                      tcp_connect_p99_upper_us=200, tcp_echo_p50_upper_us=100,
                      tcp_echo_p95_upper_us=100, tcp_echo_p99_upper_us=100,
                      p95_upper_us=200, p99_upper_us=200)
        peer = dict(self.peer, tcp_requests=12)
        score = report.endpoint(client, peer, 7)
        self.assertEqual(score["timeout_rate"], 3 / 14)
        self.assertEqual(score["cps"], 10)
        for bad in (dict(tcp_send_timeouts=1), dict(attempts=14), dict(bytes=241)):
            with self.assertRaises(ValueError):
                report.endpoint(dict(client, **bad), peer, 7)

    def test_counters_ignore_peaks_and_reject_resets(self):
        raw = ("tun.status generation=41 attached=1 enabled=1 captured=42 policy_drops=0 runtime_drops=3\n"
               "tun.flow_stack accepted_originals=30 rejected_originals=7 return_packets=21 "
               "return_submitted=20 write_failed=0\n"
               "tun.return_detail owner=0 no_credit=1 no_stamp=0 no_buffer=0 max_bytes=1000\n"
               "tun.copies bytes=564\n"
               "tun.capture_capacity alloc_failures=0 read_pauses=2 read_resumes=2\n")
        after = raw.replace("captured=42", "captured=48").replace("max_bytes=1000", "max_bytes=500")
        delta = report.counter_delta(raw, after)
        self.assertEqual(delta["captured"], 6)
        self.assertEqual(delta["no_credit"], 0)
        self.assertNotIn("max_bytes", delta)
        for bad in (after + after, after.replace("no_credit=1", "no_credit=0"),
                    after.replace("generation=41", "generation=42"), after.replace("bytes=564", ""),
                    after.replace("owner=0", "owner=1")):
            with self.assertRaises(ValueError):
                report.counter_delta(raw, bad)

    def test_route_and_recipe(self):
        rules = ("13000: from all fwmark 0x0/0x20000 iif lo uidrange 0-10000 lookup tun0\n"
                 "14000: from all to 10.251.99.2 lookup main\n")
        report.verify_rules(rules)
        for bad in (rules.replace("14000", "100"), rules.replace("0-10000", "2001-10000"),
                    rules + rules, rules.replace("tun0", "wlan0")):
            with self.assertRaises(ValueError):
                report.verify_rules(bad)
        self.assertIn(("seq-tcp64", "seq-tcp-new", "seq-udp-12k"), report.groups("quick"))
        spec = report.workload("seq-udp-12k", "full")
        self.assertEqual((spec["offered_rate"], spec["fixed_source_port_base"], spec["burst_size"]),
                         (12000, 25000, 1))
        self.assertEqual(report.workload("warm-burst-10000", "full")["silence_ms"], 10000)

    def test_burst_and_paired_gates(self):
        result = dict(self.client, case="udp-burst", packets=16, offered_packets=16, errors=0,
                      udp_send_errors=0, latency_samples=16, timeouts=0, p50_upper_us=200,
                      p95_upper_us=500, p99_upper_us=500, input_unique_udp_tuples=16,
                      silence_ms=300, burst_ns=300000010, first_reply_ns=300100010,
                      last_reply_ns=300450010)
        peer = dict(self.peer, udp_received_packets=16, udp_received_bytes=19200,
                    udp_duplicates=0, underlay_unique_tuples=16)
        score = report.endpoint(result, peer, 7)
        score["delta"] = dict(write_failed=0)
        self.assertEqual(score["first_us"], 100)
        self.assertEqual(score["last_us"], 450)
        rows = report.gates_for("idle-burst", [(score, dict(score, last_us=1000000))])
        self.assertEqual([r["metric"] for r in rows if r["status"] == "FAIL"], ["last_us", "p99_last_us"])
        with self.assertRaises(ValueError):
            report.endpoint(dict(result, silence_ms=1000), peer, 7)

    def test_paired_median_and_worst_window_are_distinct(self):
        def row(mbps, drops):
            return dict(mbps=mbps, p99_upper_us=8000, errors=0, timeouts=0, vpp_s_gib=9,
                        delta={"runtime_drops": drops, "write_failed": 0})
        pairs = [(row(100, 0), row(130, 0)), (row(400, 0), row(410, 0)), (row(300, 0), row(360, 1))]
        gates = {r["metric"]: r for r in report.gates_for("tcp1", pairs)}
        self.assertEqual(gates["mbps"]["paired_ratio"], 1.2)
        self.assertEqual(gates["mbps"]["status"], "PASS")
        self.assertEqual(gates["runtime_drops"]["status"], "FAIL")

    def test_paced_delivery_and_idle_memory_gates(self):
        row = dict(tuples=64, duplicates=0, latency_samples=150, miss_rate=0,
                   delivery=.995, vpp_s_gib=10,
                   delta={"write_failed": 0, "failures": {"SESSION_CAPACITY": 0, "PCB_CAPACITY": 0}})
        bad = dict(row, delivery=.994, miss_rate=.02)
        gates = report.gates_for("seq-udp-12k", [(row, bad)])
        self.assertEqual({r["metric"] for r in gates if r["status"] == "FAIL"}, {"delivery", "miss_rate"})
        idle = dict(rss_mib=98.5, pss_mib=95, idle_cpu_pct=.2)
        gates = report.gates_for("idle", [(idle, dict(idle, rss_mib=100.5, pss_mib=97.1))])
        self.assertEqual([r["metric"] for r in gates if r["status"] == "FAIL"], ["pss_mib"])

    def test_seq_and_capacity_miss(self):
        row = dict(cps=210, tracked_cps=210, timeout_rate=.001, p50_upper_us=20000, p99_upper_us=140000,
                   vpp_s_gib=10, delta={"write_failed": 0, "flow.runtime.capacity_misses": 0})
        bad = dict(row, delta={**row["delta"], "flow.runtime.capacity_misses": 1})
        rows = report.gates_for("seq-tcp-new", [(row, bad)])
        self.assertEqual([r["metric"] for r in rows if r["status"] == "FAIL"],
                         ["flow.runtime.capacity_misses"])


if __name__ == "__main__":
    unittest.main()
