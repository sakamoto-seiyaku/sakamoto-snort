#!/usr/bin/env python3
"""Build-free startup source contract and static Pixel diagnostic fixtures."""
from pathlib import Path
import re
import runpy
import unittest


ROOT = Path(__file__).resolve().parents[2]
JAVA = ROOT / "app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime"
SUPERVISOR = (JAVA / "VppProcessSupervisor.java").read_text()
VERIFY = runpy.run_path(str(ROOT / "tests/device/verify-max4-root-buffers.py"))


class RootStartup(unittest.TestCase):
    def test_profile_dispatch(self):
        prepare = SUPERVISOR.split("static void prepareProductCoreProfile(", 1)[1].split("\n    }", 1)[0]
        self.assertIn("int validationBuffers = ENABLE_TEST_FAULTS ? nativeBuffers : 0;", prepare)
        self.assertIn("config += owner.profile == RuntimeProfile.ROOT "
                      "? rootBufferConfig(validationBuffers) "
                      ": vpnPacketProfile.bufferConfig(validationBuffers);", " ".join(prepare.split()))
        self.assertNotIn("VpnPacketProfile.standard()", prepare)
        self.assertNotIn("ROOT_BUFFERS_PER_NUMA", (JAVA / "VpnPacketProfile.java").read_text())

    def test_root_geometry_and_control(self):
        body = SUPERVISOR.split("private static String rootBufferConfig(", 1)[1].split("\n    }", 1)[0]
        self.assertIn("static final int ROOT_BUFFERS_PER_NUMA = 8192;", SUPERVISOR)
        self.assertRegex(body, r"if \(validationBuffers != 0 && validationBuffers != ROOT_BUFFERS_PER_NUMA\)"
                               r"\s+throw new IOException")
        # Match the entire return expression: page-size and virtual-only must
        # be exclusive, with one shared full-capacity count and data size.
        self.assertEqual(re.sub(r"\n +", " ", body[body.index("return "):]),
                         r'return "buffers {\n" '
                         r'+ (validationBuffers == 0 ? "  virtual-only\n" : "  page-size default\n") '
                         r'+ "  buffers-per-numa " + ROOT_BUFFERS_PER_NUMA + "\n" '
                         r'+ "  default data-size 2048\n}\n";')


class PixelEvidence(unittest.TestCase):
    @staticmethod
    def sample(layout, total, rss):
        startup = ("cpu {\n  ordered-workers 4,5\n}\n"
                   f"buffers {{\n  {layout}\n  buffers-per-numa 8192\n  default data-size 2048\n}}\n")
        cli = (f"default-numa-0  0  0  2304  2048  {total}  {total - 320}  32  288\n"
               "vpp# show memory\n  total: 1G, used: 100M, free: 924M, trimmable: 0\n")
        # Keep the mapped size constant so only real RSS can pass the gate.
        smaps = ("10000000-12000000 rw-s 00000000 00:01 1 /memfd:buffers-numa-0 (deleted)\n"
                 f"Size: 32768 kB\nKernelPageSize: 4 kB\nRss: {rss} kB\nPss: 1000 kB\n"
                 "20000000-22000000 rw-p 00000000 00:00 0\nRss: 32768 kB\n")
        result = VERIFY["sample"](startup, cli, smaps)
        if layout == "page-size default":
            result["status"] = "BASELINE"
        return dict(serial="pixel", **result)

    def test_measured_saving(self):
        baseline = self.sample("page-size default", 8191, 32768)
        candidate = self.sample("virtual-only", 8192, 22528)
        self.assertEqual(candidate["free"], 8192 - 288)
        self.assertEqual(VERIFY["compare"](baseline, candidate), 10)
        with self.assertRaisesRegex(ValueError, "RSS saving"):
            VERIFY["compare"](baseline, self.sample("virtual-only", 8192, 22532))

    def test_reject_capacity_loss_and_missing_rss(self):
        with self.assertRaisesRegex(ValueError, "pool capacity"):
            self.sample("virtual-only", 8191, 20480)
        with self.assertRaisesRegex(ValueError, "decreased"):
            VERIFY["compare"](self.sample("page-size default", 8193, 32768),
                              self.sample("virtual-only", 8192, 20480))
        with self.assertRaisesRegex(ValueError, "missing"):
            VERIFY["buffer_mapping"]("1000-2000 rw-p 00000000 00:00 0\nRss: 4 kB\n")


if __name__ == "__main__":
    unittest.main()
