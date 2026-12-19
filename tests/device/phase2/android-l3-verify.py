#!/usr/bin/env python3
"""Phase 2 L3 Android real-device verification: Root ct-fastpath + Root/VPN local REJECT.

Uses `adb reverse tcp:9000 tcp:9000` to reach the host-side `android-echo-server.py` over loopback
(`127.0.0.1:9000`) from the Root-policed app UID (`run-as` -> OUTPUT hook), verifying zero-escape
policy cutover against the host echo server log. REJECT latency is measured on the phone against
public peers for both Root mode (app UID) and VPN mode (shell UID), plus `observations.activity_page`
assertions confirming `ct_fastpath` and `REJECT` visibility in the control API.
"""
import json
import os
import re
import shlex
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

ADB = "./dev/adb"


def resolve_serial():
    env_serial = os.environ.get("ANDROID_SERIAL", "").strip()
    if env_serial:
        return env_serial
    out = subprocess.check_output([ADB, "devices"], text=True, timeout=15)
    devices = [line.split()[0] for line in out.splitlines()[1:] if line.strip().endswith("\tdevice")]
    if len(devices) == 1:
        return devices[0]
    raise RuntimeError(f"Set ANDROID_SERIAL explicitly (detected devices: {devices})")


SERIAL = resolve_serial()
PKG = "com.sakamoto.snort.androidruntime"
SOCKET = "files/product-control/control.sock"
CLIENT = "./files/p2-control"
PROBE = "/data/local/tmp/phase2-probe"  # aarch64 build of tests/device/phase2/android-probe.c (NDK clang)
LOOP_IP = "127.0.0.1"  # adb reverse tcp:9000 -> host echo server (phone cannot reach host LAN directly)
PORT = 9000
ECHO_LOG = "/tmp/p2-echo.log"  # written by tests/device/phase2/android-echo-server.py 9000 /tmp/p2-echo.log
APP_PROBE = "./files/p2-probe"  # copy of PROBE inside app dir so run-as executes as the Root-policed app uid
OUT_DIR = Path("build-output/phase2-verify")  # evidence only; never tracked
EVIDENCE = {"serial": SERIAL, "steps": {}}


def adb(*args, data=None, expected=0, timeout=90):
    cmd = [ADB, "-s", SERIAL, *map(str, args)]
    r = subprocess.run(cmd, input=data, capture_output=True, timeout=timeout)
    if expected is not None and r.returncode != expected:
        raise RuntimeError(f"cmd={cmd} rc={r.returncode}\nout={r.stdout.decode(errors='replace')[-2000:]}\n"
                           f"err={r.stderr.decode(errors='replace')[-2000:]}")
    return r


def app_sh(script, data=None, expected=0):
    return adb("shell", "-T", "run-as", PKG, "sh", "-c", shlex.quote(script), data=data, expected=expected)


def su(script, expected=0):
    return adb("shell", "su", "-c", shlex.quote(script), expected=expected).stdout.decode(errors="replace")


def rpc(*args, expected=0):
    r = adb("shell", "run-as", PKG, CLIENT, "--socket", SOCKET, "--timeout-ms", "45000", *map(str, args),
            expected=expected)
    txt = r.stdout.decode(errors="replace").strip()
    try:
        return json.loads(txt)
    except Exception as exc:
        raise RuntimeError(f"non-JSON rpc {args}: {txt!r} {r.stderr!r}") from exc


def rule(name, proto, ip, port, action, prio=5, reject=False, uid=None):
    act = 1 if action == "ALLOW" else 2
    uidf = "4294967295" if uid is None else str(uid)
    d = {"name": name, "source": "phase2-l3",
         "definition": f"0 0 {uidf} 4294967295 4294967295 {prio} 0 {6 if proto == 'tcp' else 17} 3 {act} "
                       f"0.0.0.0/0 {ip}/32 0 65535 {port} {port}"}
    if reject:
        d["reject_action"] = True
    return d


def import_rules(rules):
    exp = rpc("rules-export")
    doc = {"format": "sakamoto-config-v1", "rules": rules, "groups": [], "edges": [], "bindings": [], "lists": []}
    app_sh("umask 077; cat > files/p2-import.json", data=json.dumps(doc).encode())
    r = rpc("rules-import", exp["saved_revision"], "files/p2-import.json")
    assert r["stage"] == "vpp" and r["result"] == 0 and r.get("save_error", 0) == 0 and r.get("compile_error", 0) == 0, r
    return r


def chain(name, table="mangle"):
    return su(f"iptables -w -t {table} -L {name} -v -n -x --line-numbers")


def epoch_rule_hits(chain_name, epoch, mask=0xF0000000):
    pat = re.compile(rf"^\s*\d+\s+(\d+)\s+\d+\s+RETURN\s+.*connmark match\s+0x{epoch << 28:x}/0x{mask:x}", re.M)
    out = chain(chain_name)
    return [int(h) for h in pat.findall(out)], out


def server_rx(after_ts=0.0):
    """Host echo-server receive events (ts, seq) newer than after_ts."""
    out = []
    for ln in Path(ECHO_LOG).read_text(errors="replace").splitlines():
        m = re.match(r"(\d+\.\d+) tcp \S+ seq=(\d+) len=\d+", ln)
        if m and float(m.group(1)) > after_ts:
            out.append((float(m.group(1)), int(m.group(2))))
    return out


class Stream:
    """Phone-side app-uid echo stream client; lines are timestamped on the host as they arrive."""

    def __init__(self, count, interval_ms, rcv_ms=300):
        self.lines = []
        self.p = subprocess.Popen([ADB, "-s", SERIAL, "shell", "run-as", PKG, APP_PROBE, "stream", "tcp", LOOP_IP,
                                   str(PORT), str(count), str(interval_ms), str(rcv_ms)],
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        import threading
        self.t = threading.Thread(target=self._pump, daemon=True)
        self.t.start()

    def _pump(self):
        for ln in self.p.stdout:
            try:
                d = json.loads(ln)
            except ValueError:
                continue
            d["host_ts"] = time.time()
            self.lines.append(d)

    def wait(self, timeout=120):
        self.p.wait(timeout=timeout)
        self.t.join(5)

    def stop(self):
        self.p.kill()
        self.p.wait()
        self.t.join(5)


def app_probe(proto, ip, port):
    r = adb("shell", "run-as", PKG, APP_PROBE, "conn", proto, ip, port, expected=None, timeout=20)
    return json.loads(r.stdout.decode(errors="replace").strip().splitlines()[-1])


def probe_conn(proto, ip, port):
    r = adb("shell", PROBE, "conn", proto, ip, port, expected=None, timeout=20)
    return json.loads(r.stdout.decode(errors="replace").strip().splitlines()[-1])


def start_runtime(profile):
    r = rpc("start", profile)
    assert r["state"] == "running" and r["profile"] == profile and r["core_ready"], r
    return r


def step(name, data):
    EVIDENCE["steps"][name] = data
    print(f"[PASS] {name}: {json.dumps(data, default=str)[:1200]}", flush=True)


def wait_hits(chain_name, epoch, timeout=20.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        hits, out = epoch_rule_hits(chain_name, epoch)
        if sum(hits) > 0:
            return hits, out
        time.sleep(0.5)
    return hits, out


def cutover_and_check(stream, new_rules, expect_epoch, label):
    """Hot-swap policy while `stream` is live and promoted; return zero-escape evidence."""
    import_rules(new_rules)
    t_done = time.time()
    _, ch = epoch_rule_hits("SAKAMOTO_PRODUCT_OUTPUT", expect_epoch)
    assert re.search(rf"connmark match\s+0x{expect_epoch << 28:x}/0xf0000000", ch), \
        f"{label}: epoch {expect_epoch} RETURN rule absent (fastpath degraded or epoch not advanced):\n{ch}"
    time.sleep(3.0)
    escaped = server_rx(t_done)
    post = [d for d in stream.lines if d["host_ts"] > t_done + 1.0]
    assert not escaped, f"{label}: ESCAPE {len(escaped)} packets reached server after cutover: {escaped[:5]}"
    assert post and all(d["ok"] == 0 for d in post), f"{label}: client still echoed after cutover: {post[:5]}"
    return {"epoch": expect_epoch, "server_rx_after_cutover": len(escaped), "client_post_cutover_lines": len(post),
            "client_post_errno": sorted({d["errno"] for d in post})}


def main():
    try:
        adb("shell", "am", "force-stop", PKG, expected=None)
        time.sleep(0.5)
        adb("shell", "am", "start", "-W", "-n", f"{PKG}/.MainActivity")
        time.sleep(0.5)
        adb("shell", "su", "-c", shlex.quote(
            f"am startservice --user 0 -n {PKG}/.RuntimeService -a control_listen --ei runtimeControlProtocolVersion 1"))
        for _ in range(100):
            if app_sh(f"test -S {SOCKET}", expected=None).returncode == 0:
                break
            time.sleep(0.15)
        assert rpc("ping")["backend"] == "android"
        rpc("stop", expected=None)  # clear any runtime left by a previous session
        adb("reverse", "tcp:9000", "tcp:9000", expected=None)
        app_sh(f"cp {PROBE} files/p2-probe; chmod 700 files/p2-probe")

        # ===== Root: ct-fastpath slot + promotion + zero-escape hot swap (app-uid flow via adb reverse) =====
        allow = lambda tag: [rule(f"p2-{tag}", "tcp", LOOP_IP, PORT, "ALLOW")]
        drop = lambda tag: [rule(f"p2-{tag}", "tcp", LOOP_IP, PORT, "DROP")]
        import_rules(allow("allow-9000"))
        st = start_runtime("root")
        hits1, ch = epoch_rule_hits("SAKAMOTO_PRODUCT_OUTPUT", 1)
        assert hits1, f"no epoch-1 ct-fastpath RETURN rule (slot 0xf0000000) in OUTPUT chain:\n{ch}"
        marks = re.findall(r"connmark match\s+0x([0-9a-f]+)/0x([0-9a-f]+)", ch)
        assert all(int(m, 16) & 0x000FFFFF == 0 for _, m in marks), f"low-20-bit netd zone touched: {marks}"
        reject_spec = su("iptables -w -t filter -S SAKAMOTO_PRODUCT_REJECT")
        assert "0x20000000" in reject_spec and "-j DROP" in reject_spec, reject_spec
        step("A.root_slot", {"slot_mask": "0xf0000000", "epoch": 1, "connmark_rules": marks, "status": st})

        warm = Stream(300, 5, 400)  # burn past the first-256 graph-packet trace window
        warm.wait()
        assert sum(d["ok"] for d in warm.lines) > 250, warm.lines[-3:]
        c1 = Stream(400, 100, 300)
        hits, ch = wait_hits("SAKAMOTO_PRODUCT_OUTPUT", 1)
        assert sum(hits) > 0, f"flow not promoted (epoch-1 RETURN hits 0):\n{ch}"
        b = {"epoch1_return_hits": hits, "client_ok_lines": sum(d["ok"] for d in c1.lines)}
        step("B.promoted", b)

        ev = cutover_and_check(c1, drop("drop-9000"), 2, "C")
        c1.stop()
        step("C.hotswap_drop_zero_escape", ev)

        # ===== epoch wrap 15 -> 1 through native ctnetlink =====
        cur = 2
        while cur < 15:
            cur += 1
            import_rules(allow(f"e{cur}") if cur % 2 == 1 else drop(f"e{cur}"))
        _, ch15 = epoch_rule_hits("SAKAMOTO_PRODUCT_OUTPUT", 15)
        assert re.search(r"connmark match\s+0xf0000000/0xf0000000", ch15), f"expected epoch 15 rule:\n{ch15}"
        c2 = Stream(400, 100, 300)
        h15, ch15 = wait_hits("SAKAMOTO_PRODUCT_OUTPUT", 15)
        assert sum(h15) > 0, f"c2 not promoted at epoch 15:\n{ch15}"
        step("D1.promoted_at_max_epoch", {"epoch": 15, "return_hits": h15})
        ev = cutover_and_check(c2, drop("wrap-drop"), 1, "D2")
        c2.stop()
        step("D2.epoch_wrap_15_to_1_zero_escape", ev)
        assert su("iptables -w -t filter -S SAKAMOTO_PRODUCT_REJECT") == reject_spec, \
            "persistent REJECT chain changed across epoch switches"
        step("D3.reject_chain_untouched_by_epoch_switch", {"rules": reject_spec.count("-A ")})

        # ===== Root REJECT (client = app uid on phone, local verdict) =====
        import_rules([
            rule("p2-rej-tcp", "tcp", "223.5.5.5", 80, "DROP", prio=1, reject=True),
            rule("p2-rej-udp", "udp", "203.107.6.88", 123, "DROP", prio=2, reject=True),
            rule("p2-drop-tcp", "tcp", "223.5.5.5", 8080, "DROP", prio=3),
        ])
        rej_tcp = app_probe("tcp", "223.5.5.5", 80)
        rej_udp = app_probe("udp", "203.107.6.88", 123)
        drop_tcp = app_probe("tcp", "223.5.5.5", 8080)
        EVIDENCE["root_output_chain_reject"] = chain("SAKAMOTO_PRODUCT_OUTPUT")
        assert rej_tcp["errno"] == 111 and rej_tcp["ms"] < 50, rej_tcp
        # 113 = EHOSTUNREACH from the kernel REJECT icmp-admin-prohibited reply
        assert rej_udp["errno"] in (111, 113) and rej_udp["ms"] < 50, rej_udp
        assert drop_tcp["ok"] == 0 and drop_tcp["errno"] in (110, 115) and drop_tcp["ms"] > 1000, drop_tcp
        time.sleep(0.5)
        obs = rpc("observations")
        ov = (obs.get("consumer") or {}).get("overview") or {}
        all_recs = [r for r in (ov.get("records") or []) + (ov.get("blocked_records") or []) if isinstance(r, dict)]
        ct_fp_recs = [r for r in all_recs if r.get("ct_fastpath") is True]
        rej_recs = [
            r for r in all_recs
            if any(
                isinstance(a, dict) and a.get("valid") and a.get("actual_action") == 3 and a.get("declared_action") == 3
                for a in (r.get("attribution") or [])
            )
        ]
        assert ov.get("rejected", 0) == 0, f"observation store rejected records: {ov}"
        assert ct_fp_recs, f"observations missing sticky ct_fastpath=true record: {ov}"
        assert rej_recs, f"observations missing REJECT (actual_action=3) record: {ov}"
        act_page = rpc("activity-page", "connections", "50")
        assert act_page.get("schema") == 1, act_page
        step("E.root_reject", {
            "tcp": rej_tcp,
            "udp": rej_udp,
            "drop_baseline": drop_tcp,
            "obs_ct_fastpath_records": len(ct_fp_recs),
            "obs_reject_records": len(rej_recs),
            "obs_store_rejected": ov.get("rejected", 0),
        })
        rpc("stop")

        # ===== VPN REJECT (shell-uid probe; the app's own sockets bypass its VPN) =====
        import_rules([
            rule("p2-rej-tcp", "tcp", "223.5.5.5", 80, "DROP", prio=1, reject=True),
            rule("p2-rej-udp", "udp", "203.107.6.88", 123, "DROP", prio=2, reject=True),
            rule("p2-rej-quic", "udp", "223.5.5.5", 443, "DROP", prio=3, reject=True),
            rule("p2-drop-tcp", "tcp", "223.5.5.5", 8080, "DROP", prio=4),
        ])
        stv = start_runtime("vpn")
        time.sleep(1.0)
        v_tcp = probe_conn("tcp", "223.5.5.5", 80)
        v_udp = probe_conn("udp", "203.107.6.88", 123)
        v_quic = probe_conn("udp", "223.5.5.5", 443)
        v_drop = probe_conn("tcp", "223.5.5.5", 8080)
        assert v_tcp["errno"] == 111 and v_tcp["ms"] < 50, v_tcp
        assert v_udp["errno"] == 111 and v_udp["ms"] < 50, v_udp
        assert v_quic["errno"] == 111 and v_quic["ms"] < 50, v_quic
        assert v_drop["ok"] == 0 and v_drop["ms"] > 1000, v_drop
        step("F.vpn_reject", {"tcp": v_tcp, "udp": v_udp, "quic": v_quic, "drop_baseline": v_drop, "status": stv})
        rpc("stop")
        EVIDENCE["status"] = "PASS"
        print("[ALL PASS] Phase 2 Pixel 6a L3 verification succeeded")
    except Exception as exc:
        EVIDENCE["status"] = "FAIL"
        EVIDENCE["error"] = repr(exc)
        print(f"[FAIL] {exc}", file=sys.stderr)
        try:
            EVIDENCE["output_chain_at_failure"] = chain("SAKAMOTO_PRODUCT_OUTPUT")
            rpc("stop", expected=None)
        except Exception:
            pass
        raise
    finally:
        try:
            import_rules([])
        except Exception:
            pass
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        (OUT_DIR / "android-l3-pixel6a-evidence.json").write_text(json.dumps(EVIDENCE, indent=2, default=str))
        app_sh("rm -f files/p2-import.json files/p2-probe", expected=None)
        adb("reverse", "--remove", "tcp:9000", expected=None)


if __name__ == "__main__":
    main()
