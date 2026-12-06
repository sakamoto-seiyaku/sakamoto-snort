#!/usr/bin/env python3
"""Scoped normal Root/VPN shared-query and validation-UI acceptance.

Uses an explicitly selected device and isolated existing test-store selector.
The production store/rules are restored byte for byte. Host packet capture is
not claimed: the supplied Host artifact only reopens the same committed store.
"""
import argparse
from contextlib import contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import signal
import socket
import struct
import subprocess
import time
import traceback
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[2]
PKG = "com.sakamoto.snort.androidruntime"
FAST_IDLE_SELECTOR = "files/observation/debug-fast-idle-ms.enabled"
DEFAULT_FAST_IDLE_MS = 2500


class SignalCleanupGuard:
    """Convert first SIGTERM/SIGINT into KeyboardInterrupt and shield teardown from repeat signals."""

    def __init__(self):
        self.received_signum = None
        self.in_teardown = False
        self._previous = {}

    def enter_teardown(self):
        self.in_teardown = True

    def _handle(self, signum, _frame):
        if self.received_signum is not None or self.in_teardown:
            if self.received_signum is None:
                self.received_signum = int(signum)
            return
        self.received_signum = int(signum)
        raise KeyboardInterrupt(f"interrupted by signal {signum}")

    def __enter__(self):
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                self._previous[sig] = signal.getsignal(sig)
                signal.signal(sig, self._handle)
            except (ValueError, OSError):
                pass
        return self

    def __exit__(self, _exc_type, _exc, _tb):
        for sig, prev in self._previous.items():
            try:
                signal.signal(sig, prev)
            except (ValueError, OSError):
                pass


def signal_cleanup_guard():
    return SignalCleanupGuard()


@contextmanager
def device_lock(serial, *, owner="s332-debug-query"):
    lock_mod = load("s332_device_lock", "tests/device/helpers/device_lock.py")
    try:
        with lock_mod.device_lock(
            serial,
            owner=owner,
            checkout=ROOT,
            inherited_fd_env="SAKAMOTO_CORE_DEVICE_LOCK_FD",
        ) as lease:
            yield lease
    except lock_mod.DeviceLockError as exc:
        raise SystemExit(f"S332: {exc}") from None


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Acceptance:
    def __init__(self, args, signal_guard=None):
        self.args, self.out = args, args.output.resolve()
        self.signal_guard = signal_guard
        self.out.mkdir(parents=True, exist_ok=True)
        self.owned, self.moved, self.original, self.peers = [], [], {}, []
        self.active = False
        self.selector_owned = False
        self.fast_idle_owned = False
        self.ui_dump_owned = False
        self._transport = None
        self.result = {"status": "HOLD", "runs": [], "source": "normal Root/VPN Product queries"}

    @property
    def transport(self):
        if self._transport is None:
            ft = load("s332_fast_transport", "tests/device/helpers/fast_transport.py")
            self._transport = ft.FastDeviceTransport(
                self.args.serial,
                adb_fn=self.adb,
                su_fn=self._su_transport,
                remote_ui_xml="/sdcard/s332-ui.xml",
            )
        return self._transport

    def _su_transport(self, script, *, stdout_only=False):
        if stdout_only:
            result = subprocess.run(
                [str(ROOT / "dev/adb"), "-s", self.args.serial, "shell", "su", "-c", shlex.quote(script)],
                capture_output=True,
                timeout=45,
            )
            if result.returncode:
                raise RuntimeError((result.stdout + result.stderr).decode(errors="replace"))
            return result.stdout.decode(errors="replace").replace("\r", "")
        return self.adb("shell", "su", "-c", shlex.quote(script))

    def installed_apk_sha256(self):
        raw = self.adb("shell", "pm", "path", PKG, check=False)
        paths = [line.strip() for line in raw.splitlines() if line.strip().startswith("package:")]
        if len(paths) != 1:
            return None, None
        installed_path = paths[0].removeprefix("package:")
        out = self.adb("shell", "sha256sum", shlex.quote(installed_path), check=False)
        parts = out.split()
        if not parts or not re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
            return installed_path, None
        return installed_path, parts[0].lower()

    def ensure_apk_installed(self, apk_path, *, force=False):
        local_hash = hashlib.sha256(apk_path.read_bytes()).hexdigest()
        print(f"apk.local.sha256={local_hash}", flush=True)
        if not force:
            installed_path, current_hash = self.installed_apk_sha256()
            if current_hash == local_hash:
                print(f"apk.device.sha256={current_hash}", flush=True)
                print("apk.install.skipped=sha256_match", flush=True)
                return dict(
                    local_sha256=local_hash,
                    device_sha256=current_hash,
                    reused=True,
                    installed_path=installed_path,
                )
        self.save("install.txt", self.adb("install", "-r", apk_path))
        paths = self.adb("shell", "pm", "path", PKG).splitlines()
        assert len(paths) == 1 and paths[0].startswith("package:"), paths
        installed_path = paths[0].removeprefix("package:")
        installed_hash = self.adb("shell", "sha256sum", shlex.quote(installed_path)).split()[0].lower()
        print(f"apk.device.sha256={installed_hash}", flush=True)
        assert installed_hash == local_hash, f"installed APK differs: {installed_path}"
        return dict(
            local_sha256=local_hash,
            device_sha256=installed_hash,
            reused=False,
            installed_path=installed_path,
        )

    def save(self, name, value):
        (self.out / name).write_bytes(value if isinstance(value, bytes)
                                    else (json.dumps(value, indent=2) + "\n").encode())

    def adb(self, *args, binary=False, check=True):
        result = subprocess.run([str(ROOT / "dev/adb"), "-s", self.args.serial,
                                 *map(str, args)], capture_output=True, timeout=45)
        with (self.out / "device-operations.jsonl").open("a") as log:
            log.write(json.dumps({"at": time.time(), "args": list(map(str, args)),
                                  "code": result.returncode}) + "\n")
        if check and result.returncode:
            raise RuntimeError((result.stdout + result.stderr).decode(errors="replace"))
        return result.stdout if binary else (result.stdout + result.stderr).decode().replace("\r", "")

    def shell(self, *args, check=True):
        return self.adb("shell", "run-as", PKG, *args, check=check)

    def app(self, path, binary=False, check=True):
        return self.adb("exec-out", "run-as", PKG, "cat", path, binary=binary, check=check)

    @staticmethod
    def properties(raw):
        return dict(line.split("=", 1) for line in raw.splitlines()
                    if "=" in line and not line.startswith("#"))

    def action(self, *args, fresh=False):
        flags = ["-W", "-f", "0x10008000"] if fresh else []
        return self.adb("shell", "am", "start", *flags, "-n", PKG + "/.DebugControlActivity", *args)

    @staticmethod
    def wait(read, predicate, timeout=35, interval=0.10):
        end = time.monotonic() + timeout
        value = None
        while time.monotonic() < end:
            value = read()
            if predicate(value):
                return value
            time.sleep(interval)
        raise RuntimeError("wait deadline: " + str(value)[:2000])

    def state(self, wanted):
        def read():
            value = self.properties(self.app("files/runtime-state/snapshot.properties"))
            if value.get("state") == "error":
                raise RuntimeError("runtime state " + str(value))
            return value
        return self.wait(read, lambda value: value.get("state") == wanted)

    def query(self, label, cursor=0):
        nonce = "s332-" + label + "-" + str(time.monotonic_ns())
        path = "files/product-state/observation-" + nonce + ".json"
        self.owned.append(path)
        self.action("--es", "observationNonce", nonce, "--ei", "observationOperation", 0,
                    "--ei", "observationCursor", cursor)
        def read():
            try:
                return json.loads(self.app(path, binary=True, check=False))
            except (ValueError, UnicodeError):
                return None
        query = self.wait(read, lambda value: value is not None, 20)
        self.save(label + ".json", query)
        assert "error" not in query, query
        consumer = query["consumer"]
        assert consumer["query_fresh"] and consumer["query_error"] is None, consumer
        assert consumer["persistent"]["save_error"] is None, consumer["persistent"]["save_error"]
        return query

    def dump(self):
        raw, root = self.transport.dump_ui()
        if self.transport.ui_dump_owned:
            self.ui_dump_owned = True
        return raw, list(root.iter("node"))

    def tap(self, label):
        for _ in range(12):
            _, nodes = self.dump()
            for node in nodes:
                if label not in (node.get("text"), node.get("content-desc")):
                    continue
                x1, y1, x2, y2 = map(int, re.findall(r"\d+", node.get("bounds")))
                if node.get("enabled") == "true" and y2 - y1 >= 45 and 100 <= y1 and y2 <= 2200:
                    self.transport.click((x1 + x2) // 2, (y1 + y2) // 2)
                    return
            self.transport.swipe(550, 1950, 550, 550, duration_s=0.14)
        raise RuntimeError("missing visible button " + label)

    def ui_query(self, label, history):
        # Existing scrolling scripts could begin below the controls and skip the
        # clipped result. Recreate only the Activity, then inspect actual bounds.
        self.action(fresh=True)
        button = "Query history" if history else "Query health and flows"
        self.tap(button)
        description = "History result" if history else "Health and flow result"
        swipes = 0
        retapped = False
        tap_at = time.monotonic()
        deadline = tap_at + 15.0
        time.sleep(0.25)
        while time.monotonic() < deadline:
            raw, nodes = self.dump()
            node = next((node for node in nodes if node.get("content-desc") == description), None)
            text = "" if node is None else node.get("text", "")
            if text and not text.startswith("Querying"):
                (self.out / (label + "-ui.xml")).write_text(raw)
                (self.out / (label + "-ui.txt")).write_text(text)
                self.transport.screenshot(self.out / (label + "-ui.png"))
                return text
            if node is None:
                if swipes < 12:
                    self.transport.swipe(550, 1950, 550, 550, duration_s=0.14)
                    swipes += 1
                    continue
            elif not text and not retapped and time.monotonic() - tap_at >= 1.5:
                retapped = True
                self.tap(button)
                tap_at = time.monotonic()
            time.sleep(0.25)
        raise RuntimeError("query result not visible: " + description)

    def ui_history(self, label):
        text = self.ui_query(label, True)
        for token in ["Recent Flow / independent Blocked", "Target names / Recognition", "DNS details",
                      "Application statistics", "Rule statistics", "Protocol statistics",
                      "hour statistics", "day statistics", "Coverage:", "Retention limits:"]:
            assert token in text, (token, text)
        assert "query unavailable" not in text.lower() and "query error:" not in text.lower(), text
        # Compare the displayed immutable recent rows with the actual shared
        # query, including u64 values. Python retains their native integer value;
        # Android display must preserve its decimal spelling rather than round.
        persistent = self.query(label + "-display-source")["consumer"]["persistent"]
        for grain in ["hour", "day"]:
            windows = persistent[grain + "_windows"]
            # JSONObject may reorder keys; compare the actual typed flags and
            # limits in that section without relying on object key order.
            line = next(line for line in text.splitlines() if line.startswith(grain + " statistics:"))
            assert " · truncated " + str(windows["truncated"]).lower() in line, line
            assert " · query limit " + str(windows["query_limit"]) in line, line
        source = persistent["recent"]
        def display_value(value):
            if isinstance(value, dict):
                return {key: display_value(item) for key, item in value.items()}
            if isinstance(value, list):
                return [display_value(item) for item in value]
            if isinstance(value, int) and value > 9223372036854775807:
                return str(value)
            return value
        details = text.split("Recent details:", 1)[1].split("\nDNS:", 1)[0]
        displayed = 0
        for line in details.splitlines():
            if " = " not in line:
                continue
            key, raw = line.split(" = ", 1)
            assert json.loads(raw) == display_value(source[key]), (key, raw, source[key])
            displayed += 1
        declared = re.search(r"Recent details: showing ([0-9]+)/([0-9]+) returned records", text)
        assert declared and displayed == int(declared.group(1)) <= 8, displayed
        return text

    def stopped(self, label):
        state = self.state("stopped")
        assert state["mayBeActive"] == state["protectionRunning"] == "false", state
        path = "files/observation/t27-test/overall.sqlite3"
        before = self.app(path, binary=True)
        query = self.query(label)
        assert query["capture_state"] == query["current_flows"]["state"] == "stopped", query
        persistent = query["consumer"]["persistent"]
        assert persistent["visibility"] == "saved_committed" and not persistent["open_session"]
        assert not persistent["persistence"]["pending"]
        assert before == self.app(path, binary=True), "stopped read changed SQLite"
        assert self.state("stopped")["generation"] == state["generation"]
        return query, before

    def host_saved(self, label, data, expected):
        path = self.out / (label + ".sqlite3")
        path.write_bytes(data)
        artifact = self.args.host_artifact.resolve()
        result = subprocess.run([str(artifact / "bin/sakamoto-product-core-host"), "saved-history",
                                 str(path.with_suffix(".json"))],
                                env=dict(os.environ, LD_LIBRARY_PATH=str(artifact / "lib")),
                                capture_output=True, text=True, timeout=20)
        assert result.returncode == 0, result.stderr
        actual = json.loads(result.stdout.split("dashboard.response=", 1)[1])
        self.save(label + "-host.json", actual)
        assert actual["capture_state"] == actual["current_flows"]["state"] == "stopped"
        for field in ["packets", "bytes", "recent", "dns", "minutes", "hour_windows", "day_windows",
                      "application_windows", "protocol_windows", "rule_windows"]:
            assert actual["consumer"]["persistent"][field] == expected["consumer"]["persistent"][field], field
        assert path.read_bytes() == data, "Host saved query changed SQLite"

    def rules(self, label, uid):
        path = "files/product-state/complete-rule-config.properties"
        self.action(fresh=True)
        old = self.properties(self.app(path, check=False)).get("queryElapsedMillis")
        self.tap("Query all rules")
        baseline = self.wait(lambda: self.properties(self.app(path, check=False)),
                             lambda value: value.get("queryElapsedMillis") not in (None, old))
        assert baseline["result"] == "0" and baseline["generation"] == self.state("running")["generation"]
        self.save(label + "-baseline-rules.json", baseline)
        # Ordinary direct rules have an implicit application binding. The UDP
        # rule can refuse before Flow allocation once attribution is available.
        lines = ["lists 1", "domain 0 exact blocked.http.test",
                 f"0 0 {uid} 4294967295 4294967295 5 0 17 0 2 * * 0 65535 44445 44445",
                 f"0 0 {uid} 4294967295 4294967295 10 0 0 0 2 * * 0 65535 0 65535 1100",
                 f"0 0 {uid} 4294967295 4294967295 1000 0 0 0 1 * * 0 65535 0 65535"]
        request = self.out / "controlled-rules.txt"
        request.write_text("\n".join(lines) + "\n")
        remote = "/data/local/tmp/s332-rules.txt"
        self.adb("push", request, remote)
        command = f'am start -n {PKG}/.DebugControlActivity --es completeRuleText "$(cat {remote})"'
        self.adb("shell", "sh", "-c", shlex.quote(command))
        self.adb("shell", "rm", remote)
        old = self.properties(self.app(path, check=False)).get("queryElapsedMillis")
        self.tap("Replace all rules")
        applied = self.wait(lambda: self.properties(self.app(path, check=False)),
                            lambda value: value.get("queryElapsedMillis") not in (None, old))
        self.save(label + "-rules.json", applied)
        assert all(applied[key] == "0" for key in ["transportCode", "result", "saveError", "compileError"]), applied
        assert applied["count"] == applied["activeCount"] == "3", applied
        return applied

    def probe(self, label, plan):
        nonce = "s332-" + label + "-" + str(time.monotonic_ns())
        plan = dict(plan, nonce=nonce, bindDefault=True)
        path = "files/product-state/t12-" + nonce + ".json"
        self.owned.append(path)
        self.save(label + "-plan.json", plan)
        self.action("--es", "t12ProbePlan", shlex.quote(json.dumps(plan)))
        return path

    def probe_result(self, path, phase="finished", timeout=45):
        def read():
            try:
                return json.loads(self.app(path, binary=True, check=False))
            except (ValueError, UnicodeError):
                return None
        result = self.wait(read, lambda value: value is not None and value.get("phase") == phase, timeout)
        assert not result.get("error"), result
        return result

    def selected_flow(self, label, source):
        def read():
            cursor = 0
            while True:
                query = self.query(label, cursor)
                for row in query["current_flows"]["entries"]:
                    if source in (row["port_a"], row["port_b"]):
                        return query, row
                if query["current_flows"]["done"]:
                    return None
                cursor = query["current_flows"]["next_cursor"]
        return self.wait(read, lambda value: value is not None, 15)

    def run(self):
        http = load("s332_http", "tests/device/helpers/s325_http_peer.py")
        endpoint = self.args.endpoint
        # RST leaves the Product's existing TIME_WAIT/CLOSED aging contract in
        # charge. STOP is never used to manufacture an END.
        class HttpPeer(http.HttpPeer):
            def __init__(self, *args, **kwargs):
                self.connections = {}
                super().__init__(*args, **kwargs)

            def serve(self, connection, peer):
                self.connections[peer[1]] = connection
                try:
                    super().serve(connection, peer)
                finally:
                    self.connections.pop(peer[1], None)

            def reset(self, source):
                connection = self.connections.get(source)
                if connection:
                    connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    connection.close()

        started_at = time.monotonic()
        fast_idle_ms = getattr(self.args, "fast_idle_ms", DEFAULT_FAST_IDLE_MS)
        if fast_idle_ms != 0 and not (500 <= fast_idle_ms <= 30000):
            raise ValueError(f"--fast-idle-ms must be 0 or in [500, 30000], got {fast_idle_ms}")
        try:
            self.shell("sh", "-c", shlex.quote("test ! -e files/observation/t27-test.enabled"))
            if fast_idle_ms:
                self.shell("sh", "-c", shlex.quote("test ! -e " + FAST_IDLE_SELECTOR))
            assert self.state("stopped")["mayBeActive"] == "false"
            self.original = {path: self.app(path, binary=True) for path in
                             ["files/observation/overall.json", "files/observation/overall.sqlite3",
                              "files/rule-configuration/rules.conf"]}
            if self.args.apk:
                self.result["apk"] = self.ensure_apk_installed(
                    self.args.apk, force=getattr(self.args, "force_install", False)
                )
            self.adb("shell", "input keyevent 224; wm dismiss-keyguard")
            assert "uid=0" in self.shell("su", "-c", "id"), "KernelSU grant required"
            uid = int(self.shell("id", "-u").strip())
            for path in ["files/rule-configuration", "files/observation/t27-test"]:
                backup = path + ".s332-preserved"
                self.shell("sh", "-c", shlex.quote("test ! -e " + backup))
                self.shell("mv", path, backup)
                self.moved.append((path, backup))
            self.shell("mkdir", "-p", "files/rule-configuration", "files/observation/t27-test")
            self.selector_owned = True
            self.shell("touch", "files/observation/t27-test.enabled")
            if fast_idle_ms:
                self.fast_idle_owned = True
                self.shell("sh", "-c", shlex.quote(f"printf '%d\\n' {int(fast_idle_ms)} > {FAST_IDLE_SELECTOR}"))
                self.result["fast_idle_ms"] = fast_idle_ms
            directory = self.out / "peer-http"
            directory.mkdir()
            peer = HttpPeer([endpoint], directory, time.monotonic() + 900, port=18080)
            self.peers.append(peer)
            sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sink.bind((endpoint, 44445))
            self.peers.append(sink)
            previous = None
            for index, profile in enumerate(["root", "vpn"]):
                self.active = True
                self.action("--ez", "runtimeStart", "true", "--es", "runtimeProfile", profile, fresh=True)
                state = self.state("running")
                generation = int(state["generation"])
                assert state["profile"] == profile and state["protectionRunning"] == "true", state
                if previous:
                    assert generation > int(previous["runtime"]["generation"])
                    baseline = self.query(profile + "-restart")
                    old = previous["consumer"]["persistent"]
                    new = baseline["consumer"]["persistent"]
                    assert all(key in new["recent"] for key in old["recent"])
                    assert all(key in new["dns"]["recent"] for key in old["dns"]["recent"])
                rule = self.rules(profile, uid)
                source = 57200 + index * 10
                request = (f"GET /s332-{profile} HTTP/1.1\r\nHost: allowed.http.test\r\n\r\n").encode()
                client_path = self.probe(profile + "-http", dict(endpoint=endpoint, source=source, port=18080,
                    httpRequests=[request.hex()] * 8, httpSplit=[1] * 8, httpDelayMs=500,
                    httpTimeoutMs=600, httpConnectDelayMs=500 if profile == "vpn" else 0))
                def named_flow():
                    query, row = self.selected_flow(profile + "-live", source)
                    names = row.get("target_names")
                    return (query, row) if names and names["request"]["name"] == "allowed.http.test" else None
                live, flow = self.wait(named_flow, lambda value: value is not None, 12)
                assert flow["recognition"]["state"] == "identified", flow
                assert flow["recognition"]["sequence"] and sum(flow["recognition"]["payload_packets"]) > 0, flow
                dashboard = self.ui_query(profile + "-dashboard", False)
                assert "Target names:" in dashboard and "allowed.http.test" in dashboard and "Recognition:" in dashboard, dashboard
                assert "Rust consumer:" in dashboard and "Current flows:" in dashboard, dashboard
                peer.reset(source)
                http_client = self.probe_result(client_path)
                assert http_client["httpResponses"][0]["status"] == "answered", http_client
                self.save(profile + "-http-result.json", http_client)
                # Real denied target and separate latest target in one supplied
                # request buffer, as qualified by S331. Keep this representative.
                denied = ("GET /s332-denied HTTP/1.1\r\nHost: blocked.http.test\r\n\r\n"
                          "GET http://later.http.test/s332-later HTTP/1.1\r\n\r\n").encode()
                denied_path = self.probe(profile + "-denied", dict(endpoint=endpoint, source=source + 1, port=18080,
                    httpRequests=[denied.hex()], httpTimeoutMs=800, httpHoldMs=300, httpGate=True,
                    httpAfterMs=1000, httpConnectDelayMs=500 if profile == "vpn" else 0))
                denied_client = self.probe_result(denied_path, "http_done")
                assert denied_client["httpResponses"][0]["status"] == "timeout", denied_client
                denied_live, denied_flow = self.selected_flow(profile + "-denied-live", source + 1)
                names = denied_flow["target_names"]
                assert names["request"]["name"] == "later.http.test" and names["denied"]["name"] == "blocked.http.test", names
                assert names["denied_rule"]["winner"] == rule["rule.1.version"], (names, rule)
                peer.reset(source + 1)
                self.action()
                self.probe_result(denied_path)
                # App UDP refusal can be a pre-Flow Blocked record, or a Flow
                # after asynchronous VPN attribution. Preserve their true kind.
                # pauseMs runs BEFORE each send: send step 0 immediately so the
                # socket is live, pause 1500ms for async VPN UID attribution,
                # then send step 1 while the flow is still active (< 2500ms).
                blocked_path = self.probe(profile + "-blocked", dict(endpoint=endpoint, source=source + 2, port=44445,
                    udpSteps=[{"send": "73333332", "pauseMs": 0}, {"send": "73333332", "pauseMs": 1500}], udpTimeoutMs=250))
                blocked_client = self.probe_result(blocked_path)
                assert all(row["status"] == "timeout" for row in blocked_client["udpReplies"]), blocked_client
                self.save(profile + "-blocked-result.json", blocked_client)
                wire = f"{0x3320 + index:04x}" + "01000001000000000000076578616d706c6503636f6d0000010001"
                dns_path = self.probe(profile + "-dns", dict(endpoint="1.1.1.1", source=source + 3, port=53,
                    dnsQueries=[wire], dnsTimeoutMs=3000, dnsInitialDelayMs=500))
                self.adb("shell", "input", "keyevent", "HOME")
                self.state("running")
                dns_client = self.probe_result(dns_path)
                assert dns_client["dnsExchanges"][0].get("replyHex"), dns_client
                self.save(profile + "-dns-result.json", dns_client)
                # The DNS worker finished while the page was in the background;
                # reopen it and read facts from the service-owned observer.
                self.action(fresh=True)
                self.state("running")
                def ended():
                    query = self.query(profile + "-ended")
                    if query["consumer"]["overview"].get("blocked_active", 0) != 0:
                        return None
                    rows = query["consumer"]["persistent"]["recent"]
                    return query if all(any(source_port in row["record"]["ports"]
                           and row["record"]["generation"] == generation
                           for row in rows.values()) for source_port in [source, source + 1, source + 2]) else None
                ended_query = self.wait(ended, lambda value: value is not None, 50)
                persistent = ended_query["consumer"]["persistent"]
                rows = [value["record"] for value in persistent["recent"].values() if value["record"]["generation"] == generation]
                blocked_rows = [row for row in rows if source + 2 in row["ports"]]
                assert blocked_rows, rows
                if profile == "root":
                    assert any(row["blocked"] for row in blocked_rows), blocked_rows
                else:
                    assert any(row["blocked"] or any(fact["valid"] and fact["actual_action"] == 2
                               for fact in row["attribution"]) for row in blocked_rows), blocked_rows
                for source_port in [source, source + 1]:
                    row = next(row for row in rows if source_port in row["ports"])
                    assert not row["blocked"] and row["recognition"]["sequence"], row
                    assert row["target_names"] is not None, row
                dns_rows = [row["record"] for row in persistent["dns"]["recent"].values()
                            if row["record"]["generation"] == generation and row["record"]["source_port"] == source + 3]
                assert {row["stage"] for row in dns_rows} >= {1, 2}, dns_rows
                assert persistent["visibility"] == "live_including_pending"
                assert all(persistent[key] for key in ["minutes", "application_windows", "rule_windows", "protocol_windows"])
                self.ui_history(profile + "-history-live")
                self.action("--ez", "debugExportReleaseDiagnostics", "true", fresh=True)
                diagnostics = self.wait(lambda: self.app("files/debug/release-diagnostics.properties", check=False),
                                        lambda value: "privacy=desensitized_no_payload_no_keys" in value)
                assert "health.category=" in diagnostics and "appDetail.activity" not in diagnostics, diagnostics
                (self.out / (profile + "-diagnostics.txt")).write_text(diagnostics)
                self.action("--ez", "runtimeStop", "true", fresh=True)
                saved, data = self.stopped(profile + "-stopped")
                self.active = False
                assert all(key in saved["consumer"]["persistent"]["recent"] for key in persistent["recent"])
                self.ui_history(profile + "-history-stopped")
                stopped_dashboard = self.ui_query(profile + "-dashboard-stopped", False)
                assert "Current flows: stopped" in stopped_dashboard, stopped_dashboard
                self.host_saved(profile + "-saved", data, saved)
                self.result["runs"].append(dict(profile=profile, generation=generation,
                    ui_current_names_recognition=True, normal_recent_flow_blocked_dns=True,
                    ui_live_and_saved_history=True, page_close_runtime_continues=True,
                    stopped_sqlite_unchanged=True, host_saved_equivalent=True,
                    recent=saved["consumer"]["persistent"]["recent_count"],
                    dns=saved["consumer"]["persistent"]["dns"]["retained_count"]))
                previous = saved
            self.result["status"] = "PASS"
        except BaseException as error:
            self.result.update(error=repr(error), traceback=traceback.format_exc())
            raise
        finally:
            if self.signal_guard is not None:
                self.signal_guard.enter_teardown()
            errors = []
            if self.active:
                try:
                    self.action("--ez", "runtimeStop", "true", fresh=True)
                    self.state("stopped")
                    self.active = False
                except BaseException as error:
                    errors.append("stop " + repr(error))
            for peer in self.peers:
                peer.close()
            if not self.active and (self.original or self.moved or self.owned
                                    or self.selector_owned or self.fast_idle_owned or self.ui_dump_owned):
                try:
                    if self.fast_idle_owned:
                        self.shell("rm", "-f", FAST_IDLE_SELECTOR)
                    if self.selector_owned:
                        self.shell("rm", "-f", "files/observation/t27-test.enabled")
                    for path, backup in reversed(self.moved):
                        self.shell("rm", "-rf", path)
                        self.shell("mv", backup, path)
                    for path, original in self.original.items():
                        assert self.app(path, binary=True) == original, path + " changed"
                    for path in self.owned:
                        self.shell("rm", "-f", path, check=False)
                    if self.ui_dump_owned:
                        self.adb("shell", "rm", "-f", "/sdcard/s332-ui.xml")
                    self.result["restoration"] = dict(original_bytes_unchanged=True,
                        directories_restored=True, final_state=self.state("stopped"))
                except BaseException as error:
                    errors.append("restore " + repr(error))
            if self._transport is not None:
                self.result["transport"] = self._transport.stats()
            self.result["elapsed_s"] = round(time.monotonic() - started_at, 3)
            if errors:
                self.result.update(status="HOLD", cleanup_errors=errors)
            self.save("device-result.json", self.result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--apk", type=Path, help="update an installed test app; default: reuse it")
    parser.add_argument("--force-install", action="store_true",
                        help="reinstall --apk even when installed base.apk SHA-256 already matches")
    parser.add_argument("--fast-idle-ms", type=int, default=DEFAULT_FAST_IDLE_MS,
                        help="debug-only VPP fast idle aging override in ms (0 disables; default: 2500)")
    parser.add_argument("--host-artifact", type=Path)
    parser.add_argument("--endpoint")
    parser.add_argument("--ui-only", action="store_true", help="read stopped validation UI without modifying configuration")
    args = parser.parse_args()
    if not args.ui_only and (not args.host_artifact or not args.endpoint):
        parser.error("full acceptance requires --host-artifact and --endpoint")
    with signal_cleanup_guard() as guard, device_lock(args.serial):
        test = Acceptance(args, signal_guard=guard)
        if args.ui_only:
            assert test.state("stopped")["mayBeActive"] == "false"
            test.ui_history("stopped")
            print("Stopped shared-query validation UI: PASS")
            return
        test.run()
    print(json.dumps(test.result))
    if test.result["status"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
