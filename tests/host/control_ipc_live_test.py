#!/usr/bin/env python3
"""Verify Unix control mutations against a real built Host VPP artifact."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import errno
import json
import os
from pathlib import Path
import shlex
import socket as unix
import sqlite3
import struct
import subprocess
import sys
import time

REPO = Path(__file__).resolve().parents[2]


def wait_ready(path, child):
    deadline = time.monotonic() + 10
    while not path.exists():
        if child.poll() is not None or time.monotonic() >= deadline:
            raise RuntimeError(f"No {path.name} from process {child.pid}: {child.poll()}")
        time.sleep(0.05)


def stop_owned(child, timeout):
    if child is None or child.poll() is not None:
        return "already exited"
    child.terminate()
    try:
        return child.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait(timeout=3)
        raise


def cleanup(output, resources):
    results, errors = {}, []
    for label, child, timeout in resources:
        try:
            results[label] = stop_owned(child, timeout)
        except Exception as error:
            results[label] = repr(error)
            errors.append(error)
    output.mkdir(exist_ok=True)
    (output / "cleanup.json").write_text(json.dumps(results))
    if errors:
        raise ExceptionGroup("Host process cleanup", errors)


def prepare_history(path):
    # Distinct committed counters without capturing machine traffic.
    path.parent.mkdir(mode=0o700)
    with sqlite3.connect(path.with_suffix(".sqlite3")) as db:
        db.execute("""CREATE TABLE observation (kind INTEGER NOT NULL, key TEXT NOT NULL,
                   value BLOB NOT NULL, PRIMARY KEY(kind,key)) WITHOUT ROWID""")
        totals = {"packets": [31, 7], "bytes": [3100, 700]}
        db.execute("INSERT INTO observation VALUES (0,'',?)", (json.dumps({
            "schema": 1, "totals": totals, "evicted": totals,
            "attribution_schema": 1, "attribution_unknown": totals, "evicted_unknown": totals,
            "protocol_schema": 1, "evicted_l4": totals, "l7_unknown": totals,
            "ended": 0, "accepted": 0, "rejected": 0, "gaps": 0,
            "clock_changes": 0, "open_session": False, "recoveries": 0,
        }).encode(),))


def read_exact(connection, count):
    data = b""
    while len(data) < count:
        part = connection.recv(count - len(data))
        if not part:
            raise RuntimeError("Product Core closed before sending the complete VAPI request")
        data += part
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--ctest", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.ctest:
        artifact = os.environ.get("SAKAMOTO_CORE_HOST_ARTIFACT")
        output = os.environ.get("SAKAMOTO_CONTROL_LIVE_OUTPUT")
        if not artifact or not output:
            parser.error("set SAKAMOTO_CORE_HOST_ARTIFACT and SAKAMOTO_CONTROL_LIVE_OUTPUT for the live test")
        args.artifact, args.output = Path(artifact), Path(output)
    if args.artifact is None or args.output is None:
        parser.error("the built Host artifact and a fresh output directory are required")
    sys.path.insert(0, str(REPO / "tests/host/gate"))
    from artifact import verified_artifact
    try:
        artifact = verified_artifact(args.artifact)
    except (ValueError, KeyError, OSError) as exc:
        print(exc, file=sys.stderr)
        raise SystemExit(77) from exc
    output = args.output.resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    binary = artifact / "bin/sakamoto-product-core-host"
    vpp_dir = output / "r"
    vpp_dir.mkdir(mode=0o700)
    vpp_socket = vpp_dir / "api.sock"
    scope = output / "ipc"
    scope.mkdir(mode=0o700)
    socket = scope / "control.sock"
    store = output / "observation" / "overall.json"
    ready = output / "ready"
    main_cpu, owner_cpu, io_cpu = sorted(os.sched_getaffinity(0))[:3]
    assert len(os.fsencode(scope / "handshake-capture.sock")) < 108, "use a shorter output path"
    config_path = output / "vpp.conf"
    config_path.write_text(
        f"cpu {{ main-core {main_cpu} workers 2 ordered-workers {owner_cpu},{io_cpu} }}\n"
        f"unix {{ nodaemon cli-no-pager runtime-dir {vpp_dir} cli-listen {vpp_dir}/cli.sock }}\n"
        f"socksvr {{ socket-name {vpp_socket} }}\n"
        f"plugins {{ path {artifact}/lib/vpp_plugins plugin default {{ disable }} "
        "plugin product_core_plugin.so { enable } }\n")
    policy_dir = output / "policy"
    skimg2_dir = policy_dir / "skimg2"
    skimg2_dir.mkdir(mode=0o750, parents=True, exist_ok=True)
    env = dict(os.environ, SAKAMOTO_PRODUCT_GENERATION="344", SAKAMOTO_RUNTIME_PROFILE="vpn",
               SAKAMOTO_PRODUCT_VPN_PRODUCT="1", SAKAMOTO_PRODUCT_OWNER_COUNT="1",
               SAKAMOTO_PRODUCT_TUN_IO_CPU_ID=str(io_cpu), SAKAMOTO_VPP_RUNTIME_DIR=str(vpp_dir),
               SAKAMOTO_POLICY_CONFIG_PATH=str(policy_dir / "canonical-policy.json"),
               SAKAMOTO_PRODUCT_SKIMG2_DIR=str(skimg2_dir))

    loader = os.environ.get("LD_LIBRARY_PATH")
    env["LD_LIBRARY_PATH"] = str(artifact / "lib") + (":" + loader if loader else "")

    def command(label, args, expected=0):
        result = subprocess.run(args, cwd=REPO, env=env, capture_output=True, timeout=30)
        (output / (label + ".stdout")).write_bytes(result.stdout)
        (output / (label + ".stderr")).write_bytes(result.stderr)
        with (output / "commands.jsonl").open("a") as log:
            log.write(json.dumps({"command": list(map(str, args)), "exit": result.returncode}) + "\n")
        assert result.returncode == expected, (label, result.stdout, result.stderr)
        return result.stdout

    def rpc(label, *args, expected=0):
        return json.loads(command(label, [binary, "control", "--socket", socket, *map(str, args)],
                                  expected))

    def control_daemon(receipt, log, *flags):
        return subprocess.Popen([binary, "serve-control", "--socket", socket,
                                 "--observation-store", store, "--ready-file", receipt,
                                 *flags], env=env, stdout=log, stderr=subprocess.STDOUT)

    def short_vapi_reply(label, partial):
        path, receipt = scope / (label + ".sock"), output / (label + ".ready")
        with (output / (label + ".log")).open("wb") as log:
            daemon = control_daemon(receipt, log, "--vpp-socket", path, "--generation", "345")
            try:
                # The daemon starts offline; the peer first appears for the RPC.
                wait_ready(receipt, daemon)
                with unix.socket(unix.AF_UNIX) as listener, ThreadPoolExecutor(1) as pool:
                    listener.settimeout(4)
                    listener.bind(os.fspath(path))
                    listener.listen(1)

                    def respond():
                        connection, _ = listener.accept()
                        with connection:
                            connection.settimeout(2)
                            header = read_exact(connection, 16)
                            read_exact(connection, struct.unpack("!I", header[8:12])[0])
                            connection.sendall(partial)
                            connection.shutdown(unix.SHUT_WR)

                    peer = pool.submit(respond)
                    start = time.monotonic()
                    assert rpc(label + "-start", "start", expected=1)["error"]["code"] == "vpp_connect_failed"
                    peer.result()
                    # Must fail immediately on EOF rather than waiting for the 2-second deadline.
                    assert time.monotonic() - start < 0.5, label
                assert rpc(label + "-status", "status")["state"] == "error"
                assert stop_owned(daemon, 3) == 0 and not socket.exists()
            finally:
                cleanup(output / label, [("daemon", daemon, 3)])

    def vapi_dispatch_fault(label, handshake_reply, mode):
        path, receipt = scope / (label + ".sock"), output / (label + ".ready")
        with (output / (label + ".log")).open("wb") as log:
            daemon = control_daemon(receipt, log, "--vpp-socket", path, "--generation", "346")
            try:
                wait_ready(receipt, daemon)
                with unix.socket(unix.AF_UNIX) as listener, ThreadPoolExecutor(1) as pool:
                    listener.settimeout(6)
                    listener.bind(os.fspath(path))
                    listener.listen(1)

                    def respond():
                        connection, _ = listener.accept()
                        with connection:
                            connection.settimeout(4)
                            # 1) Complete sockclnt_create using the real VPP message table.
                            header = read_exact(connection, 16)
                            read_exact(connection, struct.unpack("!I", header[8:12])[0])
                            connection.sendall(handshake_reply)
                            # 2) Consume the subsequent generated product_core_status request.
                            header = read_exact(connection, 16)
                            read_exact(connection, struct.unpack("!I", header[8:12])[0])
                            if mode == "body-eof":
                                connection.sendall(struct.pack("!QII", 0, 64, 0) + b"\0" * 5)
                                connection.shutdown(unix.SHUT_WR)
                            elif mode == "unrelated-flood":
                                # Repeated complete frames with an unknown msg_id (0) must not
                                # extend the 2-second overall vapi_dispatch deadline.
                                frame = struct.pack("!QII", 0, 4, 0) + b"\0\0\0\0"
                                end = time.monotonic() + 3.5
                                while time.monotonic() < end:
                                    try:
                                        connection.sendall(frame)
                                    except OSError:
                                        break
                                    time.sleep(0.1)

                    peer = pool.submit(respond)
                    start = time.monotonic()
                    assert rpc(label + "-start", "start", expected=1)["error"]["code"] == "vpp_connect_failed"
                    elapsed = time.monotonic() - start
                    peer.result()
                    if mode == "body-eof":
                        assert elapsed < 0.5, (label, elapsed)
                    else:
                        assert 1.8 <= elapsed < 3.5, (label, elapsed)
                assert rpc(label + "-status", "status")["state"] == "error"
                assert stop_owned(daemon, 3) == 0 and not socket.exists()
            finally:
                cleanup(output / label, [("daemon", daemon, 3)])

    def capture_handshake_reply(real_vpp_socket):
        proxy = scope / "handshake-capture.sock"
        captured = []
        with unix.socket(unix.AF_UNIX) as listener, ThreadPoolExecutor(1) as pool:
            listener.settimeout(5)
            listener.bind(os.fspath(proxy))
            listener.listen(1)

            def relay():
                client, _ = listener.accept()
                with client, unix.socket(unix.AF_UNIX) as upstream:
                    client.settimeout(4)
                    upstream.settimeout(4)
                    upstream.connect(os.fspath(real_vpp_socket))
                    req_hdr = read_exact(client, 16)
                    req_body = read_exact(client, struct.unpack("!I", req_hdr[8:12])[0])
                    upstream.sendall(req_hdr + req_body)
                    rep_hdr = read_exact(upstream, 16)
                    rep_body = read_exact(upstream, struct.unpack("!I", rep_hdr[8:12])[0])
                    captured.append(rep_hdr + rep_body)
                    client.shutdown(unix.SHUT_RDWR)

            peer = pool.submit(relay)
            command("capture-handshake", [binary, "query", proxy, "344"], expected=1)
            peer.result()
        proxy.unlink(missing_ok=True)
        assert len(captured) == 1 and len(captured[0]) > 16, "failed to capture real VPP handshake"
        return captured[0]

    def hook_timeout():
        label = "hook-timeout"
        receipt, hook_pid = output / (label + ".ready"), output / (label + ".pid")
        # Replace the hook shell with the waiting process so the recorded PID
        # identifies the exact child that the daemon must reap.
        hook = f"echo $$ > {shlex.quote(str(hook_pid))}; exec sleep 30"
        with (output / (label + ".log")).open("wb") as log:
            daemon = control_daemon(receipt, log, "--vpp-socket", scope / "hook-unused.sock",
                                    "--start-command", hook, "--stop-command", "true")
            try:
                wait_ready(receipt, daemon)
                start = time.monotonic()
                error = rpc(label, "start", expected=1)["error"]
                assert 7.9 <= time.monotonic() - start < 10, error
                assert error["code"] == "vpp_hook_interrupted", error
                assert "8-second deadline" in error["message"] and "child reaped" in error["message"]
                assert not Path(f"/proc/{int(hook_pid.read_text())}").exists()
                assert stop_owned(daemon, 3) == 0 and not socket.exists()
            finally:
                cleanup(output / label, [("daemon", daemon, 12)])

    prepare_history(store)
    with (output / "vpp.log").open("wb") as vpp_log, (output / "daemon.log").open("wb") as daemon_log:
        vpp = subprocess.Popen([artifact / "bin/vpp", "-c", config_path], cwd=REPO, env=env,
                               stdout=vpp_log, stderr=subprocess.STDOUT)
        daemon = None
        try:
            wait_ready(vpp_socket, vpp)
            # The real production graph publishes this consumer endpoint.
            # No TUN fd is handed off and no Host traffic is captured.
            wait_ready(vpp_dir / "api.sock.obs", vpp)
            wait_ready(vpp_dir / "tun-control.sock", vpp)
            command("legacy-query", [binary, "query", vpp_socket, "344"])
            handshake_reply = capture_handshake_reply(vpp_socket)
            daemon = control_daemon(ready, daemon_log, "--vpp-socket", vpp_socket,
                                    "--generation", "344")
            wait_ready(ready, daemon)
            assert rpc("ping", "ping")["server_pid"] == daemon.pid
            status = rpc("status", "status")
            assert status["state"] == "running" and status["platform"] == "linux"
            assert status["generation"] == 344 and status["core_ready"]
            assert not status["protection_running"]  # no Host capture adapter was started
            assert rpc("external-stop-refused", "stop", expected=1)["error"]["code"] == "unsupported"

            old = rpc("export-before", "rules-export")
            document = old["configuration"]
            name = "S344 Host VPP rule"
            document["rules"].append({
                "name": name, "source": "host-s344",
                "definition": ("0 0 19999 1 4294967295 20 20 17 3 1 "
                               "192.0.2.1/32 192.0.2.2/32 55233 55233 55234 55234"),
            })
            path = output / "import.json"
            path.write_text(json.dumps(document))
            imported = rpc("import", "rules-import", old["saved_revision"], path)
            revision = imported["saved_revision"]
            assert imported["result"] == 0 and revision > old["saved_revision"]
            conflict = rpc("import-conflict", "rules-import", old["saved_revision"], path, expected=1)
            assert conflict["result"] == 2 and conflict["saved_revision"] == revision
            assert rpc("export-imported", "rules-export")["configuration"]["rules"][0]["name"] == name

            dns = rpc("set-dns", "rules-set-dns", revision, "192.0.2.53", 5353)
            assert dns["dns"] == dns["active_dns"] == {"enabled": True, "address": "192.0.2.53", "port": 5353}
            assert dns["saved_revision"] > revision
            gate = rpc("gate-block", "rules-set-network-gate", dns["saved_revision"], 19999, "vpn", "block")
            assert gate["saved_rule_count"] == 2 and gate["active_rule_count"] == 2
            assert gate["saved_revision"] > dns["saved_revision"]
            gate = rpc("gate-unblock", "rules-set-network-gate", gate["saved_revision"], 19999, "vpn", "allow")
            assert gate["saved_rule_count"] == 1 and gate["active_rule_count"] == 1
            cleared = rpc("clear", "rules-clear", gate["saved_revision"])
            assert cleared["saved_rule_count"] == 0 and cleared["active_rule_count"] == 0
            assert rpc("export-cleared", "rules-export")["configuration"]["rules"] == []
            observation = rpc("online", "observations", 0)
            assert observation["vpp"]["generation"] == 344
            assert observation["current_flows"]["source"] == "vpp"
            assert isinstance(observation["current_flows"]["entries"], list)
            assert observation["consumer"]["live"] and observation["capture_state"] == "not_running"

            assert stop_owned(vpp, 8) == 0
            with sqlite3.connect(f"{store.with_suffix('.sqlite3').as_uri()}?mode=ro", uri=True) as db:
                committed = json.loads(db.execute(
                    "SELECT value FROM observation WHERE kind=0 AND key=''").fetchone()[0])["totals"]
            for label in ("after-vpp-exit", "after-vpp-exit-next-query"):
                offline = rpc(label, "observations", 0)
                assert offline["capture_state"] == "stopped" and offline["consumer"]["query_fresh"]
                assert offline["consumer"]["source"] == "rust_saved_store"
                assert offline["consumer"]["persistent"]["packets"] == committed["packets"] == [31, 7]
                assert offline["consumer"]["persistent"]["bytes"] == committed["bytes"] == [3100, 700]
            # Direct wire client omitting params must default cursor to 0.
            with unix.socket(unix.AF_UNIX) as raw:
                raw.settimeout(5)
                raw.connect(os.fspath(socket))
                raw.sendall(b'{"protocol_version":1,"method":"observations.query"}\n')
                line = raw.makefile("rb").readline()
            omitted = json.loads(line)
            assert omitted["outcome"] == "ok" and omitted["result"]["capture_state"] == "stopped", omitted
            assert rpc("same-daemon-after-exit", "ping")["server_pid"] == daemon.pid
            status = rpc("status-after-exit", "status")
            assert status["state"] == "error" and status["error_code"] == "product_core_query_failed"
            assert not status["core_ready"] and not status["adapter_available"]
            assert stop_owned(daemon, 5) == 0 and not socket.exists()
        finally:
            cleanup(output, [("daemon", daemon, 5), ("vpp", vpp, 8)])

    log_path = output / "authorization.log"
    with log_path.open("wb") as log:
        receipt = output / "authorization.ready"
        daemon = control_daemon(receipt, log, "--allowed-uid", str(os.geteuid() + 1))
        try:
            wait_ready(receipt, daemon)
            # The owner passes DAC at mode 0600 but is excluded by the allowlist.
            with unix.socket(unix.AF_UNIX) as peer:
                peer.connect(os.fspath(socket))
            assert rpc("peercred-denied", "ping", expected=1)["error"]["code"] == "unauthorized"
            assert f"rejected peer UID {os.geteuid()}" in log_path.read_text()
            if os.geteuid() == 0:
                outsider = subprocess.run(
                    ["python3", "-c", "import socket, sys; socket.socket(socket.AF_UNIX).connect(sys.argv[1])",
                     str(socket)], user=1, group=1, extra_groups=[], capture_output=True, timeout=3)
                assert outsider.returncode != 0 and b"PermissionError" in outsider.stderr
            else:
                # DAC rejects the same UID before a peer credential can be checked.
                socket.chmod(0)
                with unix.socket(unix.AF_UNIX) as peer:
                    try:
                        peer.connect(os.fspath(socket))
                    except OSError as error:
                        assert error.errno == errno.EACCES
                    else:
                        raise AssertionError("DAC permitted connect to a mode-000 socket")
        finally:
            cleanup(output / "authorization", [("daemon", daemon, 5)])

    short_vapi_reply("partial-header", b"\0" * 7)
    short_vapi_reply("partial-body", struct.pack("!QII", 0, 64, 0) + b"\0" * 7)
    vapi_dispatch_fault("dispatch-body-eof", handshake_reply, "body-eof")
    vapi_dispatch_fault("dispatch-unrelated-flood", handshake_reply, "unrelated-flood")
    hook_timeout()
    print("PASS: real VPP rule round trips, same-daemon SQLite fallback, DAC and SO_PEERCRED, "
          "VAPI handshake/dispatch EOF & deadline, omitted observations params, SIGTERM and hook timeout/reap")


if __name__ == "__main__":
    raise SystemExit(main())
