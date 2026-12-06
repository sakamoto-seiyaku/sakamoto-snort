#!/usr/bin/env python3
"""Exercise the device runner's resource contract without an Android device."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import tempfile
import types
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("s332_runner", ROOT / "tests/device/s332-debug-query.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
SELECTOR = "files/observation/t27-test.enabled"
FAST_IDLE_SELECTOR = "files/observation/debug-fast-idle-ms.enabled"
CONTROL_SOCKET = "files/product-control/control.sock"
RULES = "files/rule-configuration"
TEST_STORE = "files/observation/t27-test"
INSTALLED_APK = "/data/app/fixture/base.apk"


class DeviceBoundary(runner.Acceptance):
    """A local app filesystem and bounded Android command responses."""
    def __init__(self, directory, fail_at, *, mode="all"):
        client_bin = directory / "sakamoto-control-arm64"
        client_bin.write_bytes(b"#!/bin/sh\necho ok\n")
        client_bin.chmod(0o755)
        super().__init__(argparse.Namespace(output=directory / "output", serial="fixture",
                         apk=directory / "fixture.apk", client=client_bin, endpoint="192.0.2.1",
                         mode=mode))
        self.device, self.fail_at, self.actions = directory / "device", fail_at, []
        self.uploads = directory / "uploads"
        self.uploads.mkdir(parents=True, exist_ok=True)
        self.written_fast_idle = None
        self.state_reads = 0
        self.rpc_calls = []
        self.imported_documents = []
        self.listener_running = False
        self.socket_inode = 100
        self.args.apk.write_bytes(b"fixture APK")
        self.installed_apk = None
        for name, data in {RULES + "/rules.conf": b"original rules",
                           TEST_STORE + "/previous.sqlite3": b"previous selected data",
                           "files/observation/overall.json": b"original JSON",
                           "files/observation/overall.sqlite3": b"original SQLite",
                           "files/runtime-state/snapshot.properties": b"state=stopped\nmayBeActive=false\ngeneration=1\n"}.items():
            path = self.device / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

    def _upload_path(self, remote):
        return self.uploads / Path(remote).name

    def _adb_exec(self, *args, data=None, expected=0, timeout=60):
        self.actions.append(args)
        stdout = b""
        stderr = b""
        rc = 0
        if args[0] == "push":
            src = Path(args[1])
            dst = self._upload_path(args[2])
            dst.write_bytes(src.read_bytes())
        elif args[:2] == ("shell", "chmod"):
            pass
        elif args[:3] == ("shell", "rm", "-f"):
            self._upload_path(args[3]).unlink(missing_ok=True)
        elif args[:3] == ("shell", "su", "-c"):
            inner = shlex.split(args[3])
            if len(inner) == 1:
                inner = shlex.split(inner[0])
            if inner[:2] == ["am", "startservice"] and "control_listen" in inner:
                self.listener_running = True
                self.socket_inode += 1
                sock = self.device / CONTROL_SOCKET
                sock.parent.mkdir(parents=True, exist_ok=True)
                sock.write_text(f"socket:{self.socket_inode}\n")
            elif inner[:2] == ["am", "stopservice"]:
                self.listener_running = False
                (self.device / CONTROL_SOCKET).unlink(missing_ok=True)
                stdout = b"Service stopped\n"
            else:
                raise AssertionError(inner)
        elif args[:4] == ("shell", "-T", "run-as", runner.PKG):
            sub = args[4:]
            if sub[:2] == ("sh", "-c"):
                script = shlex.split(sub[2])
                if len(script) == 1:
                    script = script[0]
                else:
                    script = sub[2]
                if script.startswith("test ! -e ") and CONTROL_SOCKET in script:
                    sock = self.device / CONTROL_SOCKET
                    if sock.exists() or sock.is_symlink():
                        rc = 1
                        stderr = b"socket exists\n"
                elif script.startswith("test -S "):
                    sock = self.device / CONTROL_SOCKET
                    rc = 0 if (self.listener_running and sock.exists()) else 1
                elif script.startswith("stat -c '%d:%i %a %u' "):
                    stdout = f"42:{self.socket_inode} 600 12632\n12632\n".encode()
                elif script.startswith("stat -c '%d:%i' "):
                    stdout = f"42:{self.socket_inode}\n".encode()
                elif script.startswith("cp ") and "sha256sum" in script:
                    parts = shlex.split(script)
                    src = self._upload_path(parts[1])
                    dst = self.device / parts[2].removeprefix("./")
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    payload = src.read_bytes()
                    dst.write_bytes(payload)
                    stdout = f"{hashlib.sha256(payload).hexdigest()}  {parts[2]}\n".encode()
                elif script.startswith("umask 077; cat > "):
                    rel = shlex.split(script.split("> ", 1)[1])[0]
                    target = self.device / rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(data or b"")
                    self.imported_documents.append(json.loads((data or b"{}").decode("utf-8")))
                elif script.startswith("rm -f "):
                    rel = shlex.split(script)[2].removeprefix("./")
                    (self.device / rel).unlink(missing_ok=True)
                else:
                    raise AssertionError(script)
            elif sub and sub[0] == self.control_client:
                op = sub[5:]
                self.rpc_calls.append(tuple(op))
                stdout = json.dumps(self._handle_rpc(op)).encode("utf-8")
            else:
                raise AssertionError(sub)
        else:
            raise AssertionError(args)
        result = subprocess.CompletedProcess(list(map(str, args)), rc, stdout, stderr)
        if expected is not None and rc != expected:
            raise RuntimeError(f"adb {list(map(str, args))}: expected exit {expected}, got {rc}: {stderr!r}")
        return result

    def _handle_rpc(self, op):
        method = op[0]
        if method == "ping":
            return {"protocol_version": 1, "backend": "android", "server_pid": 4321}
        if method == "rules-export":
            return {
                "stage": "vpp",
                "generation": 1,
                "saved_revision": 4,
                "active_revision": 4,
                "result": 0,
                "save_error": 0,
                "compile_error": 0,
                "error_index": 0,
                "compiler_status": 0,
                "active_versions": [],
                "configuration": {
                    "format": "sakamoto-config-v1",
                    "rules": [],
                    "groups": [],
                    "edges": [],
                    "bindings": [],
                    "lists": [],
                },
                "export_error": None,
            }
        if method == "rules-import":
            expected_rev = int(op[1])
            doc_path = self.device / op[2]
            doc = json.loads(doc_path.read_text())
            exported_rules = []
            versions = []
            for idx, rule in enumerate(doc["rules"]):
                version = str(65537 + idx)
                versions.append(version)
                parts = rule["definition"].split()
                parts[0] = version
                exported_rules.append({
                    "name": rule["name"],
                    "source": rule["source"],
                    "definition": " ".join(parts),
                })
            return {
                "stage": "vpp",
                "generation": 1,
                "saved_revision": expected_rev + 1,
                "active_revision": expected_rev + 1,
                "result": 0,
                "save_error": 0,
                "compile_error": 0,
                "error_index": 0,
                "compiler_status": 0,
                "active_versions": versions,
                "configuration": {
                    "format": "sakamoto-config-v1",
                    "rules": exported_rules,
                    "groups": doc["groups"],
                    "edges": doc["edges"],
                    "bindings": doc["bindings"],
                    "lists": doc["lists"],
                },
                "export_error": None,
            }
        if method == "observations":
            cursor = int(op[1]) if len(op) > 1 else 0
            if cursor == 0:
                return {
                    "schema": 1,
                    "capture_state": "running",
                    "current_flows": {"state": "running", "cursor": 0, "next_cursor": 16, "done": False, "entries": []},
                    "consumer": {
                        "query_fresh": True,
                        "query_error": None,
                        "persistent": {"save_error": None, "recent": {}, "dns": {"recent": {}}},
                    },
                }
            return {
                "schema": 1,
                "current_flows": {"state": "running", "cursor": cursor, "next_cursor": cursor, "done": True, "entries": []},
            }
        raise AssertionError(op)

    def state(self, wanted):
        self.state_reads += 1
        if self.fail_at == "snapshot" and self.state_reads == 1:
            raise RuntimeError("snapshot unavailable")
        return {"state": wanted, "mayBeActive": "false", "generation": "1"}

    def app(self, path, binary=False, check=True):
        data = (self.device / path).read_bytes()
        return data if binary else data.decode()

    def adb(self, *args, **kwargs):
        self.actions.append(args)
        if args[:2] == ("shell", "am"):
            if "runtimeStart" in args:
                raise RuntimeError("start response unavailable")
            return "stopped"
        if args[:2] == ("shell", "rm"):
            return ""
        if args[0] == "install":
            if self.fail_at == "install":
                raise RuntimeError("install unavailable")
            self.installed_apk = args[2].read_bytes()
        if args == ("shell", "pm", "path", runner.PKG):
            if self.installed_apk is None:
                return ""
            return "package:" + INSTALLED_APK
        if args == ("shell", "sha256sum", INSTALLED_APK):
            if self.installed_apk is None:
                return ""
            return hashlib.sha256(self.installed_apk).hexdigest() + "  " + INSTALLED_APK
        return "ok"

    def shell(self, *args, check=True):
        self.actions.append(args)
        if args[:2] == ("sh", "-c"):
            command = shlex.split(args[2])
            if len(command) == 1:
                command = shlex.split(command[0])
            if command[:3] == ["test", "!", "-e"]:
                if (self.device / command[3]).exists():
                    raise RuntimeError("existing resource: " + command[3])
            elif command[:2] == ["printf", "%d\\n"] and len(command) == 5 and command[3] == ">":
                payload = (command[2] + "\n").encode()
                target = self.device / command[4]
                target.write_bytes(payload)
                self.written_fast_idle = payload
                if self.fail_at == "fast idle write":
                    raise RuntimeError("fast idle write interrupted")
            else:
                raise AssertionError(command)
        elif args[:3] == ("su", "-c", "id"):
            return "uid=0"
        elif args == ("id", "-u"):
            return "12632"
        elif args[0] == "mv":
            if self.fail_at == "second move" and args[1] == TEST_STORE:
                raise RuntimeError("second rename unavailable")
            (self.device / args[1]).rename(self.device / args[2])
        elif args[:2] == ("mkdir", "-p"):
            for name in args[2:]:
                (self.device / name).mkdir(parents=True, exist_ok=True)
        elif args[0] == "touch":
            (self.device / args[1]).touch()
        elif args[:2] == ("rm", "-rf"):
            shutil.rmtree(self.device / args[2], ignore_errors=True)
        elif args[:2] == ("rm", "-f"):
            (self.device / args[2]).unlink(missing_ok=True)
        else:
            raise AssertionError(args)
        return ""


class PeerFixture:
    def __init__(self, *args, **kwargs):
        pass

    def close(self):
        pass

    def bind(self, address):
        pass


class OwnershipTests(unittest.TestCase):
    def exercise(self, fail_at, foreign_selector=False):
        with tempfile.TemporaryDirectory() as temporary:
            test = DeviceBoundary(Path(temporary), fail_at)
            marker = test.device / SELECTOR
            if foreign_selector:
                marker.write_bytes(b"prior selection")
            before = {str(path.relative_to(test.device)): path.read_bytes()
                      for path in test.device.rglob("*") if path.is_file()}
            if fail_at == "peer directory":
                (test.out / "peer-http").mkdir()
            error, message = {
                "install": (RuntimeError, "existing resource: " + SELECTOR if foreign_selector else "install unavailable"),
                "snapshot": (RuntimeError, "snapshot unavailable"),
                "second move": (RuntimeError, "second rename unavailable"),
                "peer directory": (FileExistsError, "peer-http"),
                "start": (RuntimeError, "start response unavailable"),
            }[fail_at]
            with mock.patch.object(runner, "load", return_value=types.SimpleNamespace(HttpPeer=PeerFixture)), \
                    mock.patch.object(runner.socket, "socket", return_value=PeerFixture()):
                with self.assertRaisesRegex(error, message):
                    test.run()
            after = {str(path.relative_to(test.device)): path.read_bytes()
                     for path in test.device.rglob("*") if path.is_file()}
            self.assertEqual(before, after)
            starts = [action for action in test.actions if "runtimeStart" in action]
            stops = [action for action in test.actions if "runtimeStop" in action]
            self.assertEqual(len(stops), len(starts))
            self.assertLessEqual(len(starts), 1)
            if foreign_selector:
                self.assertEqual([], starts)
                self.assertFalse(any(action[0] == "install" for action in test.actions))
                self.assertFalse(any(action[:2] == ("shell", "rm") for action in test.actions))
            if fail_at == "snapshot":
                self.assertFalse(starts)
                self.assertFalse(any(action[:2] == ("shell", "rm") for action in test.actions))
            self.assertFalse(test.result.get("cleanup_errors"), test.result)

    def test_existing_selector_is_refused_without_mutation(self):
        self.exercise("install", foreign_selector=True)

    def test_early_snapshot_failure_does_not_stop_or_remove_foreign_state(self):
        self.exercise("snapshot")

    def test_partial_directory_setup_restores_only_acquired_directory(self):
        self.exercise("second move")

    def test_owned_selector_and_directories_are_cleaned_after_setup_failure(self):
        self.exercise("peer directory")

    def test_owned_start_attempt_is_stopped_and_resources_are_restored(self):
        self.exercise("start")

    def test_foreign_fast_idle_selector_is_refused_without_mutation(self):
        with tempfile.TemporaryDirectory() as temporary:
            test = DeviceBoundary(Path(temporary), "start")
            marker = test.device / FAST_IDLE_SELECTOR
            marker.write_bytes(b"2000\n")
            before = {str(path.relative_to(test.device)): path.read_bytes()
                      for path in test.device.rglob("*") if path.is_file()}
            with self.assertRaisesRegex(RuntimeError, "existing resource: " + FAST_IDLE_SELECTOR):
                test.run()
            after = {str(path.relative_to(test.device)): path.read_bytes()
                     for path in test.device.rglob("*") if path.is_file()}
            self.assertEqual(before, after)
            self.assertFalse(any(action[0] == "install" for action in test.actions))

    def test_apk_install_skipped_when_sha256_matches_and_forced_when_requested(self):
        with tempfile.TemporaryDirectory() as temporary:
            test = DeviceBoundary(Path(temporary), "start")
            test.installed_apk = test.args.apk.read_bytes()
            info = test.ensure_apk_installed(test.args.apk, force=False)
            self.assertTrue(info["reused"])
            self.assertEqual(info["local_sha256"], info["device_sha256"])
            self.assertFalse(any(action[0] == "install" for action in test.actions))

            info_forced = test.ensure_apk_installed(test.args.apk, force=True)
            self.assertFalse(info_forced["reused"])
            self.assertTrue(any(action[0] == "install" for action in test.actions))

    def test_fast_idle_explicit_value_written_and_cleaned_even_if_write_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            test = DeviceBoundary(Path(temporary), "fast idle write")
            before = {str(path.relative_to(test.device)): path.read_bytes()
                      for path in test.device.rglob("*") if path.is_file()}
            with self.assertRaisesRegex(RuntimeError, "fast idle write interrupted"):
                test.run()
            self.assertEqual(test.written_fast_idle, f"{runner.DEFAULT_FAST_IDLE_MS}\n".encode())
            self.assertFalse((test.device / FAST_IDLE_SELECTOR).exists())
            after = {str(path.relative_to(test.device)): path.read_bytes()
                     for path in test.device.rglob("*") if path.is_file()}
            self.assertEqual(before, after)
            self.assertFalse(test.result.get("cleanup_errors"), test.result)

    def test_signal_cleanup_guard_swallows_duplicate_and_teardown_signals(self):
        with runner.signal_cleanup_guard() as guard:
            with self.assertRaises(KeyboardInterrupt):
                guard._handle(signal.SIGTERM, None)
            self.assertEqual(guard.received_signum, int(signal.SIGTERM))
            # Duplicate signal after first interruption must not interrupt cleanup.
            guard._handle(signal.SIGTERM, None)
            guard._handle(signal.SIGINT, None)

        with runner.signal_cleanup_guard() as guard:
            guard.enter_teardown()
            # Signals arriving during finally teardown must be absorbed.
            guard._handle(signal.SIGTERM, None)
            guard._handle(signal.SIGINT, None)
            self.assertEqual(guard.received_signum, int(signal.SIGTERM))

    def test_foreign_control_socket_is_refused_and_backups_restored(self):
        with tempfile.TemporaryDirectory() as temporary:
            test = DeviceBoundary(Path(temporary), "start")
            sock = test.device / CONTROL_SOCKET
            sock.parent.mkdir(parents=True, exist_ok=True)
            sock.write_bytes(b"foreign socket")
            before = {str(path.relative_to(test.device)): path.read_bytes()
                      for path in test.device.rglob("*") if path.is_file()}
            with mock.patch.object(runner, "load", return_value=types.SimpleNamespace(HttpPeer=PeerFixture)), \
                    mock.patch.object(runner.socket, "socket", return_value=PeerFixture()):
                with self.assertRaisesRegex(RuntimeError, "socket exists"):
                    test.run()
            after = {str(path.relative_to(test.device)): path.read_bytes()
                     for path in test.device.rglob("*") if path.is_file()}
            self.assertEqual(before, after)
            self.assertFalse(test.control_started_listener)
            self.assertFalse(test.result.get("cleanup_errors"), test.result)

    def test_symlinked_control_client_is_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            test = DeviceBoundary(root, "start")
            link = root / "client-link"
            os.symlink(test.args.client, link)
            test.args.client = link
            with self.assertRaisesRegex(RuntimeError, "refusing symlinked control client"):
                test.resolve_control_client()

    def test_rules_and_query_use_uds_control_endpoint(self):
        with tempfile.TemporaryDirectory() as temporary:
            test = DeviceBoundary(Path(temporary), "none")
            test.setup_control_client()
            try:
                applied = test.rules("root", 12632)
                self.assertEqual(applied["saved_revision"], 5)
                self.assertEqual(applied["active_revision"], 5)
                self.assertEqual(len(applied["active_versions"]), 3)
                self.assertEqual(applied["active_versions"][1], "65538")
                self.assertEqual(len(test.imported_documents), 1)
                doc = test.imported_documents[0]
                self.assertEqual(doc["format"], "sakamoto-config-v1")
                self.assertEqual(len(doc["rules"]), 3)
                self.assertEqual(doc["lists"][0]["syntax"], "native-v1")
                self.assertEqual(doc["lists"][0]["entries"], ["exact blocked.http.test"])
                self.assertIn(("rules-export",), test.rpc_calls)
                self.assertIn(("rules-import", "4", test.control_input), test.rpc_calls)

                page0 = test.query("root-live", 0)
                self.assertTrue(page0["consumer"]["query_fresh"])
                page1 = test.query("root-live", 16)
                self.assertEqual(page1["current_flows"]["cursor"], 16)
                self.assertNotIn("consumer", page1)
                self.assertIn(("observations",), test.rpc_calls)
                self.assertIn(("observations", "16"), test.rpc_calls)
                self.assertFalse(any("completeRuleText" in a or "observationNonce" in a for a in test.actions))
            finally:
                errors = test.teardown_control_client(stop_listener=True)
                self.assertEqual(errors, [])
                self.assertFalse((test.device / CONTROL_SOCKET).exists())
                self.assertFalse((test.device / test.control_input).exists())
                self.assertFalse((test.device / test.control_client.removeprefix("./")).exists())
                self.assertFalse(test._upload_path(test.control_client_upload).exists())

    def test_protocol_windows_comparison_allows_1ulp_and_rejects_drift(self):
        entry_host = {
            "actual_action": 1,
            "counts": {"bytes": [1404, 1968], "packets": [19, 24]},
            "denominator": {"bytes": [1516, 2028], "packets": [21, 25]},
            "key": "http",
            "layer": "l7",
            "minute": 1796554260,
            "protocol_id": 1002,
            "share": {"bytes": [0.9261213720316622, 0.9704142011834319], "packets": [0.9047619047619048, None]},
            "uid": 12632,
        }
        entry_uds_1ulp = {
            **entry_host,
            "share": {"bytes": [0.9261213720316622, 0.970414201183432], "packets": [0.9047619047619048, None]},
        }
        runner.Acceptance._assert_protocol_windows_equal({"k": entry_host}, {"k": entry_uds_1ulp})

        entry_drift = {
            **entry_host,
            "share": {"bytes": [0.9261213720316622, 0.9704142011835], "packets": [0.9047619047619048, None]},
        }
        with self.assertRaises(AssertionError):
            runner.Acceptance._assert_protocol_windows_equal({"k": entry_host}, {"k": entry_drift})

        entry_count_diff = {
            **entry_host,
            "counts": {"bytes": [1404, 1969], "packets": [19, 24]},
        }
        with self.assertRaises(AssertionError):
            runner.Acceptance._assert_protocol_windows_equal({"k": entry_host}, {"k": entry_count_diff})

        entry_none_diff = {
            **entry_host,
            "share": {"bytes": [0.9261213720316622, 0.9704142011834319], "packets": [0.9047619047619048, 0.0]},
        }
        with self.assertRaises(AssertionError):
            runner.Acceptance._assert_protocol_windows_equal({"k": entry_host}, {"k": entry_none_diff})

    def test_control_listener_reattach_partial_failure_clears_stale_identity_and_stops_service(self):
        with tempfile.TemporaryDirectory() as temporary:
            test = DeviceBoundary(Path(temporary), "none")
            test.setup_control_client()
            first_identity = test.control_listener_identity
            self.assertIsNotNone(first_identity)
            self.assertEqual(test.control_listener_pid, 4321)

            # Simulate ACTION_STOP / stopSelf() removing control.sock.
            (test.device / CONTROL_SOCKET).unlink()
            test.listener_running = False
            test.wait_control_socket_absent(timeout=2)
            self.assertIsNone(test.control_listener_identity)
            self.assertIsNone(test.control_listener_pid)

            # Even if stale identity/PID were present, start_control_listener()
            # clears them before re-attaching so a partial failure after the new
            # socket appears still allows teardown to stop RuntimeService cleanly.
            test.control_listener_identity = "1:999"
            test.control_listener_pid = 9999
            orig_app_script = test._app_script

            def fail_on_stat(script, *, data=None, expected=0):
                if "stat -c '%d:%i %a %u'" in script:
                    raise RuntimeError("stat failed during reattach")
                return orig_app_script(script, data=data, expected=expected)

            with mock.patch.object(test, "_app_script", side_effect=fail_on_stat):
                with self.assertRaisesRegex(RuntimeError, "stat failed during reattach"):
                    test.start_control_listener(open_ui=False)

            self.assertIsNone(test.control_listener_identity)
            self.assertIsNone(test.control_listener_pid)
            self.assertTrue((test.device / CONTROL_SOCKET).exists())
            errors = test.teardown_control_client(stop_listener=True)
            self.assertEqual(errors, [])
            self.assertFalse((test.device / CONTROL_SOCKET).exists())
            self.assertFalse(test.listener_running)

    def test_ui_only_preserves_primary_exception_and_guards_ui_dump_rm(self):
        with tempfile.TemporaryDirectory() as temporary:
            test = DeviceBoundary(Path(temporary), "none")
            test.ui_dump_owned = True
            orig_adb = test.adb

            def fail_ui_dump_rm(*args, **kwargs):
                if args[:3] == ("shell", "rm", "-f") and "/sdcard/s332-ui.xml" in args:
                    raise TimeoutError("rm timeout")
                return orig_adb(*args, **kwargs)

            with mock.patch.object(test, "ui_history", side_effect=ValueError("primary ui failure")), \
                    mock.patch.object(test, "teardown_control_client", return_value=["control_listener boom"]), \
                    mock.patch.object(test, "adb", side_effect=fail_ui_dump_rm):
                with self.assertRaises(ValueError) as ctx:
                    test.run_ui_only()
            self.assertEqual(str(ctx.exception), "primary ui failure")
            self.assertEqual(
                test.result["cleanup_errors"],
                ["control_listener boom", "ui_dump TimeoutError('rm timeout')"],
            )
            if hasattr(ctx.exception, "__notes__"):
                self.assertTrue(any("ui-only cleanup errors:" in n for n in ctx.exception.__notes__))

        with tempfile.TemporaryDirectory() as temporary:
            test = DeviceBoundary(Path(temporary), "none")
            test.ui_dump_owned = True
            orig_adb = test.adb

            def fail_ui_dump_rm(*args, **kwargs):
                if args[:3] == ("shell", "rm", "-f") and "/sdcard/s332-ui.xml" in args:
                    raise TimeoutError("rm timeout")
                return orig_adb(*args, **kwargs)

            with mock.patch.object(test, "ui_history", return_value=None), \
                    mock.patch.object(test, "adb", side_effect=fail_ui_dump_rm):
                with self.assertRaisesRegex(RuntimeError, "ui-only cleanup errors: ui_dump TimeoutError"):
                    test.run_ui_only()
            self.assertFalse((test.device / CONTROL_SOCKET).exists())

    def test_mode_selection_dispatches_expected_profiles_and_marks_partial_scope(self):
        cases = (
            ("all", ["root", "vpn"], [], False, "normal Root/VPN Product queries"),
            ("root-only", ["root"], ["vpn"], True, "partial root-only Product query"),
            ("vpn-only", ["vpn"], ["root"], True, "partial vpn-only Product query"),
        )
        for mode, expected_profiles, expected_skipped, expected_partial, expected_source in cases:
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temporary:
                test = DeviceBoundary(Path(temporary), "none", mode=mode)
                dispatched = []

                def fake_run_profile(profile, index, uid, endpoint, peer, previous, previous_generation):
                    dispatched.append((profile, index, previous_generation))
                    generation = 10 + index
                    test.result["runs"].append({"profile": profile, "generation": generation})
                    test.active = False
                    return ({"profile": profile}, generation)

                with mock.patch.object(runner, "load", return_value=types.SimpleNamespace(HttpPeer=PeerFixture)), \
                        mock.patch.object(runner.socket, "socket", return_value=PeerFixture()), \
                        mock.patch.object(test, "_run_profile", side_effect=fake_run_profile):
                    test.run()

                self.assertEqual([p for p, _, _ in dispatched], expected_profiles)
                if mode == "all":
                    self.assertEqual(dispatched, [("root", 0, None), ("vpn", 1, 10)])
                elif mode == "root-only":
                    self.assertEqual(dispatched, [("root", 0, None)])
                else:
                    self.assertEqual(dispatched, [("vpn", 1, None)])

                summary = json.loads((test.out / "summary.json").read_text(encoding="utf-8"))
                device_result = json.loads((test.out / "device-result.json").read_text(encoding="utf-8"))
                self.assertEqual(summary, device_result)
                self.assertEqual(summary["status"], "PASS")
                self.assertEqual(summary["mode"], mode)
                self.assertEqual(summary["partial"], expected_partial)
                self.assertEqual(summary["requested_profiles"], expected_profiles)
                self.assertEqual(summary["skipped_profiles"], expected_skipped)
                self.assertEqual(summary["source"], expected_source)
                self.assertEqual([r["profile"] for r in summary["runs"]], expected_profiles)
                self.assertTrue(summary["restoration"]["original_bytes_unchanged"])
                self.assertTrue(summary["restoration"]["directories_restored"])
                self.assertFalse(test.result.get("cleanup_errors"), test.result)

        # Missing profile run must fail closed instead of writing status=PASS.
        with tempfile.TemporaryDirectory() as temporary:
            test = DeviceBoundary(Path(temporary), "none", mode="all")

            def drop_vpn(profile, index, uid, endpoint, peer, previous, previous_generation):
                if profile == "root":
                    test.result["runs"].append({"profile": profile, "generation": 10})
                test.active = False
                return ({"profile": profile}, 10 + index)

            with mock.patch.object(runner, "load", return_value=types.SimpleNamespace(HttpPeer=PeerFixture)), \
                    mock.patch.object(runner.socket, "socket", return_value=PeerFixture()), \
                    mock.patch.object(test, "_run_profile", side_effect=drop_vpn):
                with self.assertRaises(AssertionError):
                    test.run()
            summary = json.loads((test.out / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["status"], "HOLD")

        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(ValueError):
                runner.Acceptance(argparse.Namespace(
                    output=Path(temporary) / "out",
                    serial="fixture",
                    mode="invalid-mode",
                ))


if __name__ == "__main__":
    unittest.main()
