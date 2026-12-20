#!/usr/bin/env python3
"""Phase 3 L3 live Linux verification:
  A. `apps.catalog` live UDS RPC (/etc/passwd non-blocking parser, filter, pagination, revision)
  B. Encrypted DNS (`rules.set_dns_spec`) live round-trip (DoT, DoH, DoH+DoT fallback, off) + `dns_spec_applied`/`dns_spec_digest`
  C. Full 18,818-domain `sakamoto-standard` pack hot-publish to live VPP SKIMG002 (REJECT -> SHADOW -> disable, preserving user ALLOW rule)

Run inside an isolated user/net/mount namespace:
  unshare -Urnm python3 -B tests/device/phase3/linux-l3-verify.py
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
HOST_ARTIFACT = Path(
    os.environ.get("SAKAMOTO_HOST_ARTIFACT_DIR", str(REPO_ROOT / "build-output" / "product-vpp-host"))
)
HOST_BIN = HOST_ARTIFACT / "bin" / "sakamoto-product-core-host"
VPP_BIN = Path(
    os.environ.get(
        "SAKAMOTO_VPP_BIN",
        str(
            REPO_ROOT
            / "build-output"
            / "v3-vpp2610-host-stage"
            / "source"
            / "build-root"
            / "install-vpp-native"
            / "vpp"
            / "bin"
            / "vpp"
        ),
    )
)
TSV_PATH = REPO_ROOT / "crates" / "control-ipc" / "assets" / "standard" / "sakamoto-standard-2026.12.tsv"

# Match constants in crates/control-ipc/src/rule_model/standard.rs
STANDARD_PACK_SOURCE = "sakamoto-standard"
UID_ANY = 4294967295
WILDCARD_U32 = 4294967295


def send_rpc(sock_path: Path, method: str, params: dict | None = None) -> dict:
    req: dict = {"protocol_version": 1, "method": method}
    if params is not None:
        req["params"] = params
    payload = (json.dumps(req, separators=(",", ":")) + "\n").encode("utf-8")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(15.0)
        s.connect(str(sock_path))
        s.sendall(payload)
        chunks = []
        while True:
            buf = s.recv(65536)
            if not buf:
                break
            chunks.append(buf)
            if b"\n" in buf:
                break
    raw = b"".join(chunks).decode("utf-8").strip()
    reply = json.loads(raw)
    if reply.get("outcome") != "ok":
        raise AssertionError(f"RPC {method} failed: {reply}")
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


def build_standard_doc(action: str, include_user_allow: bool = True) -> dict:
    cats = load_standard_domains()
    lists = []
    rules = []
    edges = []
    bindings = []
    order = 0
    if include_user_allow:
        rules.append({
            "name": "user-allow-example",
            "source": "user",
            "definition": f"0 0 {UID_ANY} {WILDCARD_U32} {WILDCARD_U32} 10 {order} 6 3 1 0.0.0.0/0 93.184.216.34/32 0 65535 443 443",
            "reject_action": False,
        })
        order += 1

    meta = [
        ("ads", "std-ads-v2026.12", "标准规则：广告网络", 50),
        ("telemetry", "std-telemetry-v2026.12", "标准规则：遥测与上报", 51),
        ("tracking", "std-tracking-v2026.12", "标准规则：跨站追踪与归因", 52),
    ]
    for cat_key, list_name, rule_name, prio in meta:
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
            "definition": f"0 0 {UID_ANY} {WILDCARD_U32} {WILDCARD_U32} {prio} {order} 0 3 2 * * 0 65535 0 65535 11{lidx:02x}",
            "reject_action": (action == "reject"),
        })
        if action == "shadow":
            bindings.append([len(bindings) + 1, UID_ANY, 1, ridx, 1])
        order += 1

    return {
        "format": "sakamoto-config-v1",
        "rules": rules,
        "lists": lists,
        "edges": edges,
        "groups": [],
        "bindings": bindings,
    }


def wait_file(path: Path, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return
        time.sleep(0.05)
    raise TimeoutError(f"timed out waiting for {path}")


def main() -> int:
    assert HOST_BIN.is_file(), f"missing {HOST_BIN}"
    assert VPP_BIN.is_file(), f"missing {VPP_BIN}"
    assert TSV_PATH.is_file(), f"missing {TSV_PATH}"

    if os.geteuid() == 0:
        subprocess.run(["ip", "link", "set", "lo", "up"], check=False)
        subprocess.run(["mount", "-t", "tmpfs", "-o", "mode=0700", "tmpfs", "/run"], check=False)
        work_root = Path("/run/skp3-linux")
    else:
        work_root = REPO_ROOT / "build-output" / "phase3-verify"
    work_root.mkdir(parents=True, exist_ok=True)
    os.chmod(work_root, 0o700)
    tmp = Path(tempfile.mkdtemp(prefix="skp3-linux-", dir=str(work_root)))
    os.chmod(tmp, 0o700)
    vpp_proc = None
    host_proc = None
    vpp_log = None
    host_log = None
    try:
        vpp_dir = tmp / "vpp"
        vpp_dir.mkdir(mode=0o700)
        vpp_sock = vpp_dir / "api.sock"
        cli_sock = vpp_dir / "cli.sock"
        ctl_dir = tmp / "ctl"
        ctl_dir.mkdir(mode=0o700)
        ctl_sock = ctl_dir / "control.sock"
        ready_file = ctl_dir / "ready"
        obs_store = tmp / "obs" / "overall.json"
        obs_store.parent.mkdir(mode=0o700)
        policy_dir = tmp / "policy"
        policy_dir.mkdir(mode=0o700)
        skimg_dir = tmp / "skimg2"
        skimg_dir.mkdir(mode=0o700)

        vpp_conf = tmp / "vpp.conf"
        vpp_conf.write_text(
            f"unix {{\n"
            f"  nodaemon\n"
            f"  cli-listen {cli_sock}\n"
            f"  runtime-dir {vpp_dir}\n"
            f"}}\n"
            f"api-segment {{ prefix skp3_{os.getpid()} }}\n"
            f"socksvr {{ socket-name {vpp_sock} }}\n"
            f"memory {{ main-heap-size 128M main-heap-page-size 4K }}\n"
            f"buffers {{ buffers-per-numa 2048 default data-size 2048 page-size 4K }}\n"
            f"plugins {{\n"
            f"  path {HOST_ARTIFACT / 'lib' / 'vpp_plugins'}\n"
            f"  plugin default {{ disable }}\n"
            f"  plugin product_core_plugin.so {{ enable }}\n"
            f"}}\n",
            encoding="utf-8",
        )

        env = os.environ.copy()
        vpp_lib = str(VPP_BIN.parent.parent / "lib" / "x86_64-linux-gnu")
        vpp_lib_alt = str(VPP_BIN.parent.parent / "lib")
        host_lib = str(HOST_ARTIFACT / "lib")
        env["LD_LIBRARY_PATH"] = f"{host_lib}:{vpp_lib}:{vpp_lib_alt}:" + env.get("LD_LIBRARY_PATH", "")
        env["SAKAMOTO_PRODUCT_CONFIG_DIR"] = str(policy_dir)
        env["SAKAMOTO_PRODUCT_POLICY_DIR"] = str(policy_dir)
        env["SAKAMOTO_PRODUCT_SKIMG2_DIR"] = str(skimg_dir)

        # B0. Offline Encrypted DNS save before VPP starts -> dns_spec_applied == False
        def ipv4_bytes(a: int, b: int, c: int, d: int) -> list[int]:
            return [a, b, c, d] + [0] * 12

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

        off_host_log = open(tmp / "host-offline.log", "wb")
        off_ready = ctl_dir / "ready-offline"
        off_sock = ctl_dir / "control-offline.sock"
        off_proc = subprocess.Popen(
            [
                str(HOST_BIN),
                "serve-control",
                "--socket",
                str(off_sock),
                "--ready-file",
                str(off_ready),
                "--observation-store",
                str(obs_store),
                "--policy-config",
                str(policy_dir / "canonical-policy.json"),
                "--skimg2-dir",
                str(skimg_dir),
                "--vpp-socket",
                str(vpp_sock),
                "--generation",
                "1",
            ],
            env=env,
            stdout=off_host_log,
            stderr=subprocess.STDOUT,
        )
        try:
            wait_file(off_ready, timeout=15.0)
            exp_pre = send_rpc(off_sock, "rules.export")
            r_pre = send_rpc(
                off_sock,
                "rules.set_dns_spec",
                {"expected_saved_revision": exp_pre["saved_revision"], "spec": dot_spec},
            )
            exp_off_dot = send_rpc(off_sock, "rules.export")
            assert exp_off_dot["dns_spec_applied"] is False, exp_off_dot
            dig_dot_offline = exp_off_dot["dns_spec_digest"]
            assert dig_dot_offline, exp_off_dot
            assert r_pre["saved_revision"] == exp_off_dot["saved_revision"]
        finally:
            off_proc.terminate()
            try:
                off_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                off_proc.kill()
                off_proc.wait()
            off_host_log.close()

        vpp_log = open(tmp / "vpp.log", "wb")
        vpp_proc = subprocess.Popen(
            [str(VPP_BIN), "-c", str(vpp_conf)],
            env=env,
            stdout=vpp_log,
            stderr=subprocess.STDOUT,
        )
        wait_file(vpp_sock, timeout=15.0)

        host_log = open(tmp / "host.log", "wb")
        host_proc = subprocess.Popen(
            [
                str(HOST_BIN),
                "serve-control",
                "--socket",
                str(ctl_sock),
                "--ready-file",
                str(ready_file),
                "--observation-store",
                str(obs_store),
                "--policy-config",
                str(policy_dir / "canonical-policy.json"),
                "--skimg2-dir",
                str(skimg_dir),
                "--vpp-socket",
                str(vpp_sock),
                "--generation",
                "1",
            ],
            env=env,
            stdout=host_log,
            stderr=subprocess.STDOUT,
        )
        try:
            wait_file(ready_file, timeout=15.0)
        except TimeoutError:
            host_log.flush()
            vpp_log.flush()
            print("host.log:\n" + (tmp / "host.log").read_text("utf-8", errors="replace"))
            print("vpp.log:\n" + (tmp / "vpp.log").read_text("utf-8", errors="replace"))
            raise

        # A. apps.catalog
        t0 = time.monotonic()
        cat_all = send_rpc(ctl_sock, "apps.catalog", {"refresh": True, "limit": 500})
        t_cat_ms = (time.monotonic() - t0) * 1000.0
        assert cat_all["platform"] == "linux", cat_all
        assert cat_all["source"] == "passwd", cat_all
        assert cat_all["total"] >= 1, cat_all
        assert cat_all["revision"], cat_all
        assert any(it["uid"] == 0 for it in cat_all["items"]), "root (uid=0) missing"

        cat_root = send_rpc(ctl_sock, "apps.catalog", {"keyword": "root", "limit": 10})
        assert any(it["uid"] == 0 and it["label"] == "root" for it in cat_root["items"]), cat_root

        cat_page = send_rpc(ctl_sock, "apps.catalog", {"offset": 0, "limit": 2})
        assert len(cat_page["items"]) <= 2, cat_page
        print(f"PASS A.apps_catalog: total={cat_all['total']} rev={cat_all['revision']} elapsed_ms={t_cat_ms:.1f}")

        # B. Encrypted DNS (Offline DoT preloaded -> Online DoT -> DoH -> DoH+DoT fallback -> Off)
        exp_dot = send_rpc(ctl_sock, "rules.export")
        rev = exp_dot["saved_revision"]
        assert exp_dot["dns_spec_applied"] is True, exp_dot
        dig_dot = exp_dot["dns_spec_digest"]
        assert dig_dot == dig_dot_offline, (dig_dot, dig_dot_offline)
        assert exp_dot["dns_spec"]["endpoints"][0]["transport"] == "dot", exp_dot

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
        r_doh = send_rpc(ctl_sock, "rules.set_dns_spec", {"expected_saved_revision": rev, "spec": doh_spec})
        rev = r_doh["saved_revision"]
        exp_doh = send_rpc(ctl_sock, "rules.export")
        assert exp_doh["dns_spec_applied"] is True, exp_doh
        dig_doh = exp_doh["dns_spec_digest"]
        assert dig_doh and dig_doh != dig_dot, (dig_dot, dig_doh)

        fallback_spec = {
            "kind": "program",
            "endpoints": [
                {
                    "transport": "doh",
                    "family": "v4",
                    "port": 443,
                    "address": ipv4_bytes(9, 9, 9, 9),
                    "identity": list(b"dns.quad9.net\x00/dns-query"),
                },
                {
                    "transport": "dot",
                    "family": "v4",
                    "port": 853,
                    "address": ipv4_bytes(9, 9, 9, 9),
                    "identity": list(b"dns.quad9.net"),
                },
            ],
            "routes": [{"candidates": [0, 1]}],
            "exceptions": [],
        }
        r_fb = send_rpc(ctl_sock, "rules.set_dns_spec", {"expected_saved_revision": rev, "spec": fallback_spec})
        rev = r_fb["saved_revision"]
        exp_fb = send_rpc(ctl_sock, "rules.export")
        assert exp_fb["dns_spec_applied"] is True, exp_fb
        dig_fb = exp_fb["dns_spec_digest"]
        assert dig_fb and dig_fb != dig_doh, (dig_doh, dig_fb)

        r_off = send_rpc(ctl_sock, "rules.set_dns_spec", {"expected_saved_revision": rev, "spec": {"kind": "off"}})
        rev = r_off["saved_revision"]
        exp_off = send_rpc(ctl_sock, "rules.export")
        assert exp_off["dns_spec_applied"] is True, exp_off
        assert exp_off["dns_spec"]["kind"] == "off", exp_off
        print(f"PASS B.encrypted_dns_spec: dot={dig_dot} doh={dig_doh} fallback={dig_fb} off_applied=True")

        # C. Full 18,818-domain sakamoto-standard hot-publish (REJECT -> DROP -> SHADOW -> disable)
        t1 = time.monotonic()
        doc_rej = build_standard_doc("reject", include_user_allow=True)
        user_list = {
            "name": "user-custom-list",
            "source": "user",
            "syntax": "native-v1",
            "entries": ["exact example.org"],
        }
        doc_rej["lists"].append(user_list)
        imp_rej = send_rpc(ctl_sock, "rules.import", {"expected_saved_revision": rev, "document": doc_rej})
        t_rej_ms = (time.monotonic() - t1) * 1000.0
        assert imp_rej.get("result") == 0 and imp_rej.get("saved_revision", 0) > rev, imp_rej
        rev = imp_rej["saved_revision"]
        assert imp_rej["active_revision"] == rev, imp_rej

        exp_rej = send_rpc(ctl_sock, "rules.export")
        std_domains = sum(
            len(l["entries"]) for l in exp_rej["configuration"]["lists"] if l.get("source") == STANDARD_PACK_SOURCE
        )
        assert std_domains == 18818, std_domains
        assert len(exp_rej["configuration"]["rules"]) == 4, exp_rej["configuration"]["rules"]

        t_drop = time.monotonic()
        doc_drop = build_standard_doc("drop", include_user_allow=True)
        doc_drop["lists"].append(user_list)
        imp_drop = send_rpc(ctl_sock, "rules.import", {"expected_saved_revision": rev, "document": doc_drop})
        t_drop_ms = (time.monotonic() - t_drop) * 1000.0
        assert imp_drop["saved_revision"] > rev and imp_drop["active_revision"] == imp_drop["saved_revision"], imp_drop
        rev = imp_drop["saved_revision"]

        t2 = time.monotonic()
        doc_shd = build_standard_doc("shadow", include_user_allow=True)
        doc_shd["lists"].append(user_list)
        imp_shd = send_rpc(ctl_sock, "rules.import", {"expected_saved_revision": rev, "document": doc_shd})
        t_shd_ms = (time.monotonic() - t2) * 1000.0
        assert imp_shd["saved_revision"] > rev, imp_shd
        rev = imp_shd["saved_revision"]
        assert imp_shd["active_revision"] == rev, imp_shd

        # Disable standard pack while preserving BOTH user rule and user domain list
        doc_user_only = {
            "format": "sakamoto-config-v1",
            "rules": [doc_shd["rules"][0]],
            "lists": [user_list],
            "edges": [],
            "groups": [],
            "bindings": [],
        }
        imp_dis = send_rpc(ctl_sock, "rules.import", {"expected_saved_revision": rev, "document": doc_user_only})
        assert imp_dis["saved_revision"] > rev, imp_dis
        exp_dis = send_rpc(ctl_sock, "rules.export")
        assert len(exp_dis["configuration"]["rules"]) == 1, exp_dis["configuration"]["rules"]
        assert exp_dis["configuration"]["rules"][0]["name"] == "user-allow-example"
        assert len(exp_dis["configuration"]["lists"]) == 1 and exp_dis["configuration"]["lists"][0]["name"] == "user-custom-list"
        print(
            f"PASS C.standard_pack_18k: domains={std_domains} "
            f"reject_ms={t_rej_ms:.1f} drop_ms={t_drop_ms:.1f} shadow_ms={t_shd_ms:.1f} "
            f"disable_preserved_user_rule_and_list=True"
        )
        print("ALL PHASE 3 LINUX L3 CHECKS PASSED")
        return 0
    finally:
        for p in (host_proc, vpp_proc):
            if p is not None and p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
        for fh in (host_log, vpp_log):
            if fh is not None:
                try:
                    fh.close()
                except Exception:
                    pass
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
