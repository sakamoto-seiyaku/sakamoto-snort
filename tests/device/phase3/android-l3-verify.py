#!/usr/bin/env python3
"""Phase 3 L3 live Android real-device verification (Pixel 6a / Android 14+):
  A. `apps.catalog` Android PackageManager live RPC (refresh, search, warm cache latency, direct dispatch)
  B. Offline + Online Encrypted DNS (`rules.set_dns_spec`):
       - Offline save reports `dns_spec_applied == False` with valid digest
       - Start VPN -> `dns_spec_applied == True` with identical digest
       - Live hot-switch to DoH+DoT fallback -> `dns_spec_applied == True` + updated digest
       - Reset to `off`
  C. VPN UID Resolver v2 (1024-slot 4-way cache + FlowEntry fallback + Wire Protocol v2 micro-batch SEQPACKET):
       - Real TCP/UDP traffic bursts through Android VPN TUN
       - Verifies zero `VpnUidBroker` protocol/framing failures in logcat
       - Verifies live `observations.query` resolves real non-Unknown UIDs
  D. Full 18,818-domain `sakamoto-standard` pack live hot-publish on Android VPN (`REJECT` -> `SHADOW` -> restore clean)

Requires:
  - Phase 3 Debug APK installed on device
  - `run-as` + toybox `/system/bin/nc -U` on device (no extra binary or root required)
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
ADB = REPO_ROOT / "dev" / "adb"
PKG = "com.sakamoto.snort.androidruntime"
SOCK_REL = "files/product-control/control.sock"
TSV_PATH = REPO_ROOT / "crates" / "control-ipc" / "assets" / "standard" / "sakamoto-standard-2026.12.tsv"
STANDARD_PACK_SOURCE = "sakamoto-standard"
UID_ANY = 4294967295
WILDCARD_U32 = 4294967295


def detect_serial() -> str:
    env_serial = os.environ.get("ANDROID_SERIAL", "").strip()
    if env_serial:
        return env_serial
    out = subprocess.check_output([str(ADB), "devices"], text=True)
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            return parts[0]
    raise RuntimeError("no online Android device found via ./dev/adb devices")


def adb(
    serial: str,
    *args: str,
    check: bool = True,
    timeout: float = 60.0,
    input_text: str | None = None,
) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(ADB), "-s", serial, *args],
        text=True,
        input=input_text,
        capture_output=True,
        check=check,
        timeout=timeout,
    )


def run_rpc_raw(serial: str, _app_uid: int, req_obj: dict, timeout: float = 45.0) -> dict:
    payload = json.dumps(req_obj, separators=(",", ":")) + "\n"
    res = adb(
        serial,
        "shell",
        "-T",
        f"run-as {PKG} nc -U {SOCK_REL}",
        check=False,
        timeout=timeout,
        input_text=payload,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"nc -U rpc failed rc={res.returncode}: stdout={res.stdout[:400]!r} stderr={res.stderr[:400]!r}"
        )
    raw = res.stdout.strip()
    if not raw:
        raise RuntimeError(f"empty reply for {req_obj.get('method')}: stderr={res.stderr[:400]!r}")
    reply = json.loads(raw)
    if reply.get("outcome") != "ok":
        raise AssertionError(f"RPC {req_obj.get('method')} returned error: {reply}")
    return reply["result"]


def load_standard_domains() -> dict[str, list[str]]:
    cats: dict[str, list[str]] = {"ads": [], "telemetry": [], "tracking": []}
    for line in TSV_PATH.read_text("utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split("\t")
        if len(parts) < 3:
            continue
        cat, mode, dom = parts[0], parts[1], parts[2]
        if mode == "descendants":
            entry = f"descendants {dom}"
        elif mode == "exact":
            entry = f"exact {dom}"
        else:
            raise ValueError(f"unexpected match_mode {mode!r} in {TSV_PATH}")
        cats[cat].append(entry)
    return cats


def build_standard_doc(action: str) -> dict:
    cats = load_standard_domains()
    lists = []
    rules = [{
        "name": "user-allow-example",
        "source": "user",
        "definition": f"0 0 {UID_ANY} {WILDCARD_U32} {WILDCARD_U32} 10 0 6 3 1 0.0.0.0/0 93.184.216.34/32 0 65535 443 443",
        "reject_action": False,
    }]
    edges = []
    bindings = []
    meta = [
        ("ads", "std-ads-v2026.12", "标准规则：广告网络", 50),
        ("telemetry", "std-telemetry-v2026.12", "标准规则：遥测与上报", 51),
        ("tracking", "std-tracking-v2026.12", "标准规则：跨站追踪与归因", 52),
    ]
    for i, (cat_key, list_name, rule_name, prio) in enumerate(meta, start=1):
        lidx = len(lists)
        lists.append({
            "name": list_name,
            "source": STANDARD_PACK_SOURCE,
            "syntax": "native-v1",
            "entries": cats[cat_key],
        })
        ridx = len(rules)
        rules.append({
            "name": rule_name,
            "source": STANDARD_PACK_SOURCE,
            "definition": f"0 0 {UID_ANY} {WILDCARD_U32} {WILDCARD_U32} {prio} {i} 0 3 2 * * 0 65535 0 65535 11{lidx:02x}",
            "reject_action": (action == "reject"),
        })
        if action == "shadow":
            bindings.append([len(bindings) + 1, UID_ANY, 1, ridx, 1])
    return {
        "format": "sakamoto-config-v1",
        "rules": rules,
        "lists": lists,
        "edges": edges,
        "groups": [],
        "bindings": bindings,
    }


def main() -> int:
    serial = detect_serial()
    print(f"Using Android device: {serial}")

    # Resolve package UID (no root needed for debuggable APK)
    uid_out = adb(serial, "shell", f"run-as {PKG} id -u").stdout.strip()
    app_uid = int(uid_out)
    print(f"Package {PKG} uid={app_uid}")

    # Ensure RuntimeService control listener is active
    adb(serial, "shell", f"am start -n {PKG}/.MainActivity")
    for _ in range(30):
        try:
            st = run_rpc_raw(serial, app_uid, {"protocol_version": 1, "method": "status"})
            break
        except Exception:
            time.sleep(0.5)
    else:
        raise RuntimeError(f"control socket never became ready: {SOCK_REL}")

    # Ensure clean stopped baseline
    if st.get("state") in ("running", "starting"):
        run_rpc_raw(serial, app_uid, {"protocol_version": 1, "method": "runtime.stop"})
        time.sleep(1.0)

    # A. apps.catalog (Android PackageManager direct dispatch)
    t0 = time.monotonic()
    cat1 = run_rpc_raw(serial, app_uid, {
        "protocol_version": 1,
        "method": "apps.catalog",
        "params": {"refresh": True, "limit": 500},
    })
    t_cold_ms = (time.monotonic() - t0) * 1000.0
    assert cat1["platform"] == "android", cat1
    assert cat1["source"] == "package_manager", cat1
    assert cat1["total"] >= 20, f"expected >=20 Android apps, got {cat1['total']}"
    assert cat1["revision"], cat1
    # Verify QUERY_ALL_PACKAGES package visibility: non-self user apps (not just system packages) must appear
    user_non_self = [
        it for it in cat1["items"]
        if it.get("kind") == "app" and it.get("package") and it.get("package") != PKG
    ]
    assert len(user_non_self) >= 1, f"expected >=1 non-self user app in apps.catalog (QUERY_ALL_PACKAGES), total={cat1['total']}"

    t1 = time.monotonic()
    cat_search = run_rpc_raw(serial, app_uid, {
        "protocol_version": 1,
        "method": "apps.catalog",
        "params": {"keyword": "sakamoto", "limit": 20},
    })
    t_warm_ms = (time.monotonic() - t1) * 1000.0
    assert cat_search["revision"] == cat1["revision"], (cat_search["revision"], cat1["revision"])
    assert any(it.get("package") == PKG and it["uid"] == app_uid for it in cat_search["items"]), cat_search
    print(
        f"PASS A.apps_catalog_android: total={cat1['total']} user_non_self={len(user_non_self)} "
        f"rev={cat1['revision']} cold_ms={t_cold_ms:.1f} warm_ms={t_warm_ms:.1f}"
    )

    # B1. Offline Encrypted DNS save -> dns_spec_applied == False
    def ipv4_bytes(a: int, b: int, c: int, d: int) -> list[int]:
        return [a, b, c, d] + [0] * 12

    exp0 = run_rpc_raw(serial, app_uid, {"protocol_version": 1, "method": "rules.export"})
    rev = exp0["saved_revision"]
    dot_spec = {
        "kind": "program",
        "endpoints": [{
            "transport": "dot",
            "family": "v4",
            "port": 853,
            "address": ipv4_bytes(1, 1, 1, 1),
            "identity": list(b"cloudflare-dns.com"),
        }],
        "routes": [{"candidates": [0]}],
        "exceptions": [],
    }
    r_dot = run_rpc_raw(serial, app_uid, {
        "protocol_version": 1,
        "method": "rules.set_dns_spec",
        "params": {"expected_saved_revision": rev, "spec": dot_spec},
    })
    rev = r_dot["saved_revision"]
    exp_off_dns = run_rpc_raw(serial, app_uid, {"protocol_version": 1, "method": "rules.export"})
    assert exp_off_dns["dns_spec_applied"] is False, f"offline DNS should report applied=False: {exp_off_dns}"
    dig_dot = exp_off_dns["dns_spec_digest"]
    assert dig_dot, exp_off_dns

    # Clear logcat before starting VPN so we verify zero VpnUidBroker errors cleanly
    adb(serial, "logcat", "-c", check=False)

    # Start VPN runtime
    st_vpn = run_rpc_raw(serial, app_uid, {
        "protocol_version": 1,
        "method": "runtime.start",
        "params": {"profile": "vpn"},
    }, timeout=60.0)
    assert st_vpn["state"] == "running" and st_vpn["profile"] == "vpn", st_vpn

    try:
        # B2. Online verify DoT preloaded and applied on VPN start!
        exp_on_dns = run_rpc_raw(serial, app_uid, {"protocol_version": 1, "method": "rules.export"})
        assert exp_on_dns["dns_spec_applied"] is True, f"online VPN should apply DoT spec: {exp_on_dns}"
        assert exp_on_dns["dns_spec_digest"] == dig_dot, (exp_on_dns["dns_spec_digest"], dig_dot)

        # B3a. Live hot-switch to Cloudflare pure DoH
        doh_spec = {
            "kind": "program",
            "endpoints": [{
                "transport": "doh",
                "family": "v4",
                "port": 443,
                "address": ipv4_bytes(1, 1, 1, 1),
                "identity": list(b"cloudflare-dns.com\x00/dns-query"),
            }],
            "routes": [{"candidates": [0]}],
            "exceptions": [],
        }
        r_doh = run_rpc_raw(serial, app_uid, {
            "protocol_version": 1,
            "method": "rules.set_dns_spec",
            "params": {"expected_saved_revision": rev, "spec": doh_spec},
        })
        rev = r_doh["saved_revision"]
        exp_doh = run_rpc_raw(serial, app_uid, {"protocol_version": 1, "method": "rules.export"})
        assert exp_doh["dns_spec_applied"] is True, exp_doh
        dig_doh = exp_doh["dns_spec_digest"]
        assert dig_doh and dig_doh != dig_dot, (dig_dot, dig_doh)

        # B3b. Live hot-switch to AdGuard DoH+DoT fallback
        fb_spec = {
            "kind": "program",
            "endpoints": [
                {
                    "transport": "doh",
                    "family": "v4",
                    "port": 443,
                    "address": ipv4_bytes(94, 140, 14, 14),
                    "identity": list(b"dns.adguard-dns.com\x00/dns-query"),
                },
                {
                    "transport": "dot",
                    "family": "v4",
                    "port": 853,
                    "address": ipv4_bytes(94, 140, 14, 14),
                    "identity": list(b"dns.adguard-dns.com"),
                },
            ],
            "routes": [{"candidates": [0, 1]}],
            "exceptions": [],
        }
        r_fb = run_rpc_raw(serial, app_uid, {
            "protocol_version": 1,
            "method": "rules.set_dns_spec",
            "params": {"expected_saved_revision": rev, "spec": fb_spec},
        })
        rev = r_fb["saved_revision"]
        exp_fb = run_rpc_raw(serial, app_uid, {"protocol_version": 1, "method": "rules.export"})
        assert exp_fb["dns_spec_applied"] is True, exp_fb
        dig_fb = exp_fb["dns_spec_digest"]
        assert dig_fb and dig_fb != dig_doh, (dig_doh, dig_fb)

        # Reset DNS to off
        r_reset = run_rpc_raw(serial, app_uid, {
            "protocol_version": 1,
            "method": "rules.set_dns_spec",
            "params": {"expected_saved_revision": rev, "spec": {"kind": "off"}},
        })
        rev = r_reset["saved_revision"]
        exp_reset = run_rpc_raw(serial, app_uid, {"protocol_version": 1, "method": "rules.export"})
        assert exp_reset["dns_spec_applied"] is True and exp_reset["dns_spec"]["kind"] == "off", exp_reset
        print(
            f"PASS B.encrypted_dns_android: offline_applied=False online_dot={dig_dot} "
            f"hot_doh={dig_doh} hot_doh_dot={dig_fb} off_applied=True"
        )

        # C. VPN UID Resolver v2 (burst traffic -> real resolved UIDs + zero broker errors)
        # Generate burst TCP + UDP probes from shell (uid 2000) to non-loopback targets
        adb(
            serial,
            "shell",
            "sh -c 'for i in 1 2 3 4 5 6 7 8 9 10 11 12; do "
            "(timeout 2 toybox nc -w 1 1.1.1.1 443 </dev/null >/dev/null 2>&1 || true) & "
            "done; "
            "for i in 1 2 3 4; do "
            "(printf ping | timeout 2 toybox nc -u 1.1.1.1 5353 >/dev/null 2>&1 || true) & "
            "done; wait'",
            check=False,
            timeout=25.0,
        )
        time.sleep(1.5)
        obs = run_rpc_raw(serial, app_uid, {"protocol_version": 1, "method": "observations.query", "params": {"cursor": 0}})
        overview = (obs.get("consumer") or {}).get("overview") or {}
        records = [r for r in (overview.get("records") or []) if isinstance(r, dict)]
        blocked = [r for r in (overview.get("blocked_records") or []) if isinstance(r, dict)]
        flows = [f for f in ((obs.get("current_flows") or {}).get("entries") or []) if isinstance(f, dict)]
        resolved_uids = {
            r.get("uid") for r in (records + blocked + flows)
            if isinstance(r.get("uid"), int) and r.get("uid") != UID_ANY
        }
        logcat = adb(serial, "logcat", "-d", "-s", "SakamotoVpnUid:*", "SakamotoRuntimeService:*", check=False).stdout
        bad_lines = [
            ln for ln in logcat.splitlines()
            if (
                "SakamotoVpnUid" in ln
                and (
                    " E " in ln
                    or " W " in ln
                    or "Failed to send VPN UID response" in ln
                    or "invalid" in ln.lower()
                    or "failed" in ln.lower()
                )
            )
            or ("SakamotoRuntimeService" in ln and "vpn_uid" in ln.lower() and "failed" in ln.lower())
        ]
        assert not bad_lines, f"SakamotoVpnUid/RuntimeService errors in logcat: {bad_lines}"
        assert len(resolved_uids) >= 1, f"expected >=1 resolved non-Unknown UID in VPN observations; records={len(records)} flows={len(flows)}"
        print(f"PASS C.vpn_uid_v2_android: resolved_uids={sorted(resolved_uids)[:8]} broker_errors=0")

        # D. Full 18,818-domain sakamoto-standard hot-publish on live Android VPN (REJECT -> DROP -> SHADOW -> disable -> clear)
        t_imp = time.monotonic()
        doc_rej = build_standard_doc("reject")
        imp_rej = run_rpc_raw(serial, app_uid, {
            "protocol_version": 1,
            "method": "rules.import",
            "params": {"expected_saved_revision": rev, "document": doc_rej},
        }, timeout=45.0)
        t_rej_ms = (time.monotonic() - t_imp) * 1000.0
        assert imp_rej["saved_revision"] > rev, imp_rej
        rev = imp_rej["saved_revision"]
        assert imp_rej["active_revision"] == rev, imp_rej

        t_drop = time.monotonic()
        doc_drop = build_standard_doc("drop")
        imp_drop = run_rpc_raw(serial, app_uid, {
            "protocol_version": 1,
            "method": "rules.import",
            "params": {"expected_saved_revision": rev, "document": doc_drop},
        }, timeout=45.0)
        t_drop_ms = (time.monotonic() - t_drop) * 1000.0
        assert imp_drop["saved_revision"] > rev, imp_drop
        rev = imp_drop["saved_revision"]
        assert imp_drop["active_revision"] == rev, imp_drop

        t_shd = time.monotonic()
        doc_shd = build_standard_doc("shadow")
        imp_shd = run_rpc_raw(serial, app_uid, {
            "protocol_version": 1,
            "method": "rules.import",
            "params": {"expected_saved_revision": rev, "document": doc_shd},
        }, timeout=45.0)
        t_shd_ms = (time.monotonic() - t_shd) * 1000.0
        assert imp_shd["saved_revision"] > rev, imp_shd
        rev = imp_shd["saved_revision"]
        assert imp_shd["active_revision"] == rev, imp_shd

        # Disable standard pack while preserving user rule
        doc_user_only = {
            "format": "sakamoto-config-v1",
            "rules": [doc_shd["rules"][0]],
            "lists": [],
            "edges": [],
            "groups": [],
            "bindings": [],
        }
        imp_dis = run_rpc_raw(serial, app_uid, {
            "protocol_version": 1,
            "method": "rules.import",
            "params": {"expected_saved_revision": rev, "document": doc_user_only},
        }, timeout=30.0)
        assert imp_dis["saved_revision"] > rev and imp_dis["active_revision"] == imp_dis["saved_revision"], imp_dis
        rev = imp_dis["saved_revision"]
        exp_dis = run_rpc_raw(serial, app_uid, {"protocol_version": 1, "method": "rules.export"})
        assert len(exp_dis["configuration"]["rules"]) == 1, exp_dis["configuration"]["rules"]
        assert exp_dis["configuration"]["rules"][0]["name"] == "user-allow-example"

        # Verify rules.clear leaves clean state
        clr = run_rpc_raw(serial, app_uid, {
            "protocol_version": 1,
            "method": "rules.clear",
            "params": {"expected_saved_revision": rev},
        })
        assert clr["saved_revision"] > rev, clr
        print(
            f"PASS D.standard_pack_18k_android: domains=18818 "
            f"reject_ms={t_rej_ms:.1f} drop_ms={t_drop_ms:.1f} shadow_ms={t_shd_ms:.1f} "
            f"disable_preserved_user_rule=True"
        )
    finally:
        try:
            run_rpc_raw(serial, app_uid, {"protocol_version": 1, "method": "runtime.stop"})
        except Exception:
            pass

    print("ALL PHASE 3 ANDROID L3 CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
