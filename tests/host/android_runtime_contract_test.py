#!/usr/bin/env python3
"""Android source-set contracts for shared service helpers and debug entry points."""
from pathlib import Path
import re
import unittest


SRC = Path(__file__).resolve().parents[2] / "app/android-runtime/src"
PACKAGE = Path("java/com/sakamoto/snort/androidruntime")
MAIN = SRC / "main" / PACKAGE
DEBUG = SRC / "debug" / PACKAGE


class AndroidRuntimeContract(unittest.TestCase):
    def test_helpers_do_not_depend_on_service(self):
        for name in ("ProductCoreReadiness", "ProductRuntimeOwnership",
                     "VppProcessSupervisor", "VpnCaptureSession"):
            with self.subTest(name=name):
                self.assertNotIn("RuntimeService", (MAIN / f"{name}.java").read_text())
        for directory in ("support", "control"):
            for path in (MAIN / directory).rglob("*.java"):
                with self.subTest(path=path):
                    self.assertNotIn("RuntimeService", path.read_text())
        service = (MAIN / "RuntimeService.java").read_text()
        self.assertIn("return ShellArguments.quote(value);", service)
        self.assertIn("return ErrorMessages.messageOf(error);", service)

    def test_notification_gate_shared_by_ui_backend_and_service(self):
        gate = (MAIN / "support/NotificationPermission.java").read_text()
        for token in ("Build.VERSION.SDK_INT >= 33", "Manifest.permission.POST_NOTIFICATIONS",
                      "PackageManager.PERMISSION_GRANTED", "manager.areNotificationsEnabled()"):
            self.assertIn(token, gate)
        check = "NotificationPermission.notificationsReady"
        self.assertIn(f"return {check}(context);", (MAIN / "RuntimeService.java").read_text())
        self.assertIn(f"{check}(this)", (DEBUG / "DebugControlActivity.java").read_text())
        for name in ("RuntimeControlBackend", "DebugRuntimeControlBackend"):
            backend = (DEBUG / f"{name}.java").read_text()
            with self.subTest(name=name):
                self.assertIn(f"if (!{check}(context))", backend)
                self.assertLess(backend.index("StartResult.NOTIFICATION_REQUIRED"),
                                backend.index("return startForeground("))

    def test_debug_command_priority_and_probe_entry(self):
        args = (DEBUG / "debug/control/DebugIntentArgs.java").read_text()
        self.assertEqual(re.findall(r"getBooleanExtra\(EXTRA_RUNTIME_(\w+),", args),
                         ["PAUSE", "RESUME", "STOP", "START", "CLEANUP_FAULT"])
        dispatcher = (DEBUG / "debug/control/DebugCommandDispatcher.java").read_text()
        self.assertIn("debuggable && graph.launch(intent)", dispatcher)
        launcher = (DEBUG / "debug/probe/GraphProbeLauncher.java").read_text()
        self.assertIn('ProtocolFactsProbe.start(context, intent.getStringExtra("t12ProbePlan"))',
                      launcher)
        probe = (DEBUG / "ProtocolFactsProbe.java").read_text()
        self.assertIn("static void start(Context context, String text)", probe)
        self.assertIn("MAX_CONCURRENT_PROBES = 2;", probe)
        # tests/evidence/e01_overlay.py replaces each of these anchors exactly once.
        self.assertEqual(probe.count("    private static void observation(Context app"), 1)
        self.assertEqual(probe.count('if (plan.has("observationFlood")) observation('), 1)


if __name__ == "__main__":
    unittest.main()
