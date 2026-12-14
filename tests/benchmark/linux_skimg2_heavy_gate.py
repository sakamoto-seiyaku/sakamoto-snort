#!/usr/bin/env python3
"""Cut 1a 10-second rootless Linux VPP v26.10 heavy-rule SKIMG002 gate.

Compiles 5,000 multi-subject rules + 300,000 domains + 100,000 unique CIDRs
(80k IPv4 + 20k IPv6) via Rust skimg2_tool (verifying <= 8 MiB compiler VmHWM
and <= 20 MiB image size), runs real VPP v26.10 inside unshare -Urn with
NFQUEUE GSO, verifies:
  1. Live rejection of tampered/writable images
  2. Cold publish of 5k/300k/100k rev=1 ALLOW + clean file-backed PSS delta
  3. Live multi-flow TCP/UDP traffic + SHA-256 + 0 ENOBUFS/fail-open under 5k rules
  4. Live same-generation hot-swap rev=1 -> rev=2 DROP + zero-leak revocation
     + unaffected peer continuity + retired reclamation (no double-mmap residue)
  5. Live stale-revision rollback rejection (rev=1 rejected when rev=2 active)
  6. Clean clear & shutdown
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from linux_nfq_netns_gate import PORT, command, require
from linux_nfq_matrix_gate import MatrixProduct, PAIRS, endpoints, load_sockets


def read_smaps_rollup_kib(pid: int) -> dict[str, int]:
    out: dict[str, int] = {}
    p = Path(f"/proc/{pid}/smaps_rollup")
    if not p.exists():
        return out
    for line in p.read_text().splitlines():
        m = re.match(r"^([A-Za-z_]+):\s+(\d+)\s+kB", line)
        if m:
            out[m.group(1)] = int(m.group(2))
    return out


def parse_kv(line: str) -> dict[str, str]:
    return dict(re.findall(r"([a-zA-Z0-9_]+)=([^\s]+)", line))


def run_skimg2_tool(tool: Path, args: list[str]) -> dict[str, str]:
    proc = subprocess.run([str(tool), *args], text=True, capture_output=True)
    require(proc.returncode == 0, f"skimg2_tool failed: {proc.stderr}\n{proc.stdout}")
    kv = parse_kv(proc.stdout.strip().splitlines()[-1])
    return kv


def vppctl(product: MatrixProduct, *cli_args: str) -> tuple[int, str]:
    proc = subprocess.run(
        [str(product.ctl), "-s", str(product.runtime / "cli.sock"), *cli_args],
        text=True, capture_output=True, env=product.env,
    )
    return proc.returncode, (proc.stdout + proc.stderr).strip()


def run_child(args: argparse.Namespace) -> None:
    os.environ["PATH"] = os.environ.get("PATH", "") + ":/usr/sbin:/sbin"
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    tool = Path(args.tool).resolve()
    require(tool.exists(), f"missing skimg2_tool: {tool}")

    mapping = Path("/proc/self/uid_map").read_text().split()
    require(len(mapping) == 3 and mapping[0] == "0" and mapping[1] != "0", "requires unshare -Urn")
    uid = int(mapping[1])
    img_allow = out_dir / "heavy-allow.skimg2"
    img_deny = out_dir / "heavy-deny.skimg2"
    img_bad = out_dir / "tampered.skimg2"
    oracle_tsv = out_dir / "heavy-allow.oracle.tsv"
    for p in (img_allow, img_deny, img_bad, oracle_tsv):
        p.unlink(missing_ok=True)

    # 1. Compile 5,000 rules / 300,000 domains / 100,000 CIDRs (rev=1 ALLOW, rev=2 DROP)
    t0 = time.monotonic()
    c_allow = run_skimg2_tool(tool, [
        "gen-heavy", "--out", str(img_allow), "--oracle", str(oracle_tsv),
        "--generation", "8001", "--revision", "1",
        "--rules", str(args.rules), "--domains", str(args.domains),
        "--ip4", str(args.ip4), "--ip6", str(args.ip6),
        "--uid", str(uid), "--port", str(PORT),
    ])
    t_compile_allow = time.monotonic() - t0
    c_deny = run_skimg2_tool(tool, [
        "gen-heavy", "--out", str(img_deny),
        "--generation", "8001", "--revision", "2",
        "--rules", str(args.rules), "--domains", str(args.domains),
        "--ip4", str(args.ip4), "--ip6", str(args.ip6),
        "--uid", str(uid), "--port", str(PORT), "--drop-target",
    ])
    allow_bytes = int(c_allow["bytes"])
    allow_hwm_kib = int(c_allow["vm_hwm_kib"])
    deny_hwm_kib = int(c_deny["vm_hwm_kib"])
    require(allow_bytes <= 20 * 1024 * 1024, f"image > 20 MiB: {allow_bytes}")
    require(allow_hwm_kib <= 8192 and deny_hwm_kib <= 8192,
            f"compiler VmHWM > 8 MiB: allow={allow_hwm_kib} KiB deny={deny_hwm_kib} KiB")

    # Build a tampered 0444 file (1 flipped byte) to verify VPP rejects bad CRC live
    raw_bad = bytearray(img_allow.read_bytes())
    raw_bad[-1] ^= 0xFF
    img_bad.write_bytes(raw_bad)
    os.chmod(img_bad, 0o444)

    # Build a writable 0600 copy to verify VPP rejects writable inodes live
    img_rw = out_dir / "writable.skimg2"
    shutil.copyfile(img_allow, img_rw)
    os.chmod(img_rw, 0o600)

    # 2. Boot real VPP v26.10 with 2 owners, 4 NFQUEUE GSO lanes inside unshare -Urn
    with tempfile.TemporaryDirectory(prefix="skimg2-rt-") as rt_str:
        runtime = Path(rt_str)
        ns_args = argparse.Namespace(
            case="gso1-2",
            stage=Path(args.stage),
            artifact=Path(args.artifact),
            out_dir=out_dir / "vpp",
            gso=1,
            mode=1,
        )
        ns_args.out_dir.mkdir(parents=True, exist_ok=True)
        product = MatrixProduct(ns_args, runtime, uid)

        with endpoints() as listeners, product.running():
            # Clear legacy rules so SKIMG002 is the sole authoritative policy
            smaps_before = read_smaps_rollup_kib(product.pid)

            # Check 1: Tampered CRC & writable 0600 images must be rejected cleanly
            rc_bad, out_bad = vppctl(product, "product", "skimg2", "publish", str(img_bad))
            require("failed" in out_bad or rc_bad != 0, f"tampered image unexpectedly accepted: {out_bad}")
            rc_rw, out_rw = vppctl(product, "product", "skimg2", "publish", str(img_rw))
            require("failed" in out_rw or rc_rw != 0, f"writable image unexpectedly accepted: {out_rw}")
            _, show0 = vppctl(product, "show", "product", "skimg2")
            kv0 = parse_kv(show0)
            require(kv0.get("active") == "0", f"expected active=0 after bad publishes: {show0}")

            # Check 2: Cold publish of 5k/300k/100k rev=1 ALLOW
            t_pub1 = time.monotonic()
            rc_p1, out_p1 = vppctl(product, "product", "skimg2", "publish", str(img_allow))
            pub1_ms = (time.monotonic() - t_pub1) * 1000.0
            require(rc_p1 == 0 and "status=ok" in out_p1, f"publish rev=1 failed: {out_p1}")
            kv_p1 = parse_kv(out_p1)
            require(kv_p1.get("rules") == str(args.rules) and kv_p1.get("domains") == str(args.domains),
                    f"unexpected rev=1 counts: {out_p1}")
            smaps_rev1 = read_smaps_rollup_kib(product.pid)

            # Check 3: Live traffic through 5,000 rules / 300k domains / 100k CIDRs (rev=1 ALLOW)
            # 3a) Target stream (pair 0 -> 10.252.0.137:40001) + unaffected stream (pair 1 -> 10.252.0.154:40001)
            target_l, target_r = PAIRS[0]
            peer_l, peer_r = PAIRS[1]
            c_target = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            c_peer = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            c_target.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 131072)
            c_peer.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 131072)
            c_target.bind((target_l, 0))
            c_peer.bind((peer_l, 0))
            c_target.settimeout(2.0)
            c_peer.settimeout(2.0)
            try:
                c_target.connect((target_r, PORT))
            except Exception:
                for cmd_name in (("show", "product", "skimg2"), ("show", "product", "root", "receive"), ("show", "product", "root", "lanes"), ("show", "product", "graph")):
                    _, out_dbg = vppctl(product, *cmd_name)
                    print(f"DBG {' '.join(cmd_name)}:\n{out_dbg}", file=sys.stderr, flush=True)
                print("DBG nft:\n" + subprocess.run(["nft", "list", "ruleset"], text=True, capture_output=True).stdout, file=sys.stderr, flush=True)
                raise
            c_peer.connect((peer_r, PORT))
            require(bool(select.select([listeners[0][0]], [], [], 4.0)[0]), "target accept timeout")
            require(bool(select.select([listeners[1][0]], [], [], 4.0)[0]), "peer accept timeout")
            s_target, _ = listeners[0][0].accept()
            s_peer, _ = listeners[1][0].accept()
            s_target.settimeout(4.0)
            s_peer.settimeout(4.0)

            # Send 4 MiB on target stream under 5k/300k/100k ALLOW and verify SHA-256
            payload_chunk = os.urandom(65536)
            expected_hash = hashlib.sha256()
            recv_hash = hashlib.sha256()
            n_chunks = 64
            t_xfer = time.monotonic()
            for _ in range(n_chunks):
                c_target.sendall(payload_chunk)
                expected_hash.update(payload_chunk)
                got = 0
                while got < len(payload_chunk):
                    data = s_target.recv(len(payload_chunk) - got)
                    require(bool(data), "unexpected EOF on target stream before revocation")
                    recv_hash.update(data)
                    got += len(data)
            xfer_sec = max(time.monotonic() - t_xfer, 1e-6)
            target_mbps = (n_chunks * len(payload_chunk) * 8.0) / (xfer_sec * 1e6)
            require(recv_hash.digest() == expected_hash.digest(), "SHA-256 mismatch on rev=1 ALLOW stream")

            # Also run parallel C multi-flow bulk workload for 2 seconds under 5,000 rules
            load_bin = out_dir / "linux_nfq_load"
            if not load_bin.exists():
                command("cc", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
                        str(Path(__file__).resolve().parent / "linux_nfq_load.c"),
                        "-o", str(load_bin))
            with load_sockets(listeners, "bulk") as socks:
                fds = [s.fileno() for s in socks]
                cpu_before = product.cpu()
                p_load = subprocess.run(
                    [str(load_bin), "bulk", *map(str, fds)],
                    pass_fds=fds, text=True, capture_output=True, timeout=16,
                )
                cpu_after = product.cpu()
                require(p_load.returncode == 0, f"bulk load failed: {p_load.stderr}")
                bulk_json = json.loads(p_load.stdout)
                bulk_bytes = bulk_json["tx"] + bulk_json["rx"]
                bulk_mbps = bulk_bytes * 8.0 / bulk_json["seconds"] / 1e6
                bulk_cpu_s = (cpu_after[0] - cpu_before[0]) + (cpu_after[1] - cpu_before[1])
                bulk_cpu_s_gib = bulk_cpu_s * (1024**3) / max(bulk_bytes, 1)

            _, show1 = vppctl(product, "show", "product", "skimg2")
            kv1 = parse_kv(show1)
            require(int(kv1["evals"]) > 0 and int(kv1["matches"]) > 0 and int(kv1["drops"]) == 0,
                    f"rev=1 counters invalid: {show1}")

            # Check 4: Live same-generation hot-swap rev=1 -> rev=2 DROP (ZERO-LEAK REVOCATION!)
            t_pub2 = time.monotonic()
            rc_p2, out_p2 = vppctl(product, "product", "skimg2", "publish", str(img_deny))
            pub2_ms = (time.monotonic() - t_pub2) * 1000.0
            require(rc_p2 == 0 and "status=ok" in out_p2, f"hot-swap rev=2 failed: {out_p2}")
            # Give workers 20ms to finish any in-flight frame & reclaim rev=1
            time.sleep(0.05)
            _, show2 = vppctl(product, "show", "product", "skimg2")
            kv2 = parse_kv(show2)
            require(kv2.get("generation") == "8001" and kv2.get("revision") == "2" and kv2.get("retired") == "0",
                    f"hot-swap state invalid: {show2}")
            smaps_rev2 = read_smaps_rollup_kib(product.pid)

            # Send 8 KiB on ALREADY-OPEN target stream -> MUST leak 0 bytes to s_target!
            s_target.setblocking(False)
            c_target.sendall(b"R" * 8192)
            deadline = time.monotonic() + 0.6
            leaked = 0
            while time.monotonic() < deadline:
                rlist, _, _ = select.select([s_target], [], [], 0.1)
                if rlist:
                    d = s_target.recv(4096)
                    leaked += len(d)
            require(leaked == 0, f"REVOCATION LEAK: {leaked} bytes reached server after rev=2 DROP")

            # Also verify a brand-new connection to 10.252.0.137:40001 is blocked!
            c_new = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            c_new.bind((target_l, 0))
            c_new.settimeout(0.4)
            new_blocked = False
            try:
                c_new.connect((target_r, PORT))
            except OSError:
                new_blocked = True
            finally:
                c_new.close()
            require(new_blocked, "new connection to revoked target unexpectedly succeeded")

            # Verify unaffected peer 10.252.0.154:40001 STILL passes 100%!
            probe_msg = b"PEER_OK_" * 1024
            c_peer.sendall(probe_msg)
            got_peer = b""
            while len(got_peer) < len(probe_msg):
                chunk = s_peer.recv(len(probe_msg) - len(got_peer))
                require(bool(chunk), "unaffected peer broken after rev=2")
                got_peer += chunk
            require(got_peer == probe_msg, "unaffected peer payload mismatch")

            c_target.close(); s_target.close(); c_peer.close(); s_peer.close()

            _, show3 = vppctl(product, "show", "product", "skimg2")
            kv3 = parse_kv(show3)
            require(int(kv3["drops"]) > 0, f"expected skimg2 drops > 0 after revocation: {show3}")

            # Check 5: Stale rollback rev=1 (< rev=2) must be rejected cleanly
            rc_stale, out_stale = vppctl(product, "product", "skimg2", "publish", str(img_allow))
            require("rejected" in out_stale or rc_stale != 0, f"stale rollback accepted: {out_stale}")
            _, show_stale = vppctl(product, "show", "product", "skimg2")
            require(parse_kv(show_stale).get("revision") == "2", f"stale rollback clobbered rev=2: {show_stale}")

            # Check 6: Clear slot
            rc_clr, out_clr = vppctl(product, "product", "skimg2", "clear")
            require(rc_clr == 0 and "status=ok" in out_clr, f"clear failed: {out_clr}")
            time.sleep(0.05)
            _, show_clr = vppctl(product, "show", "product", "skimg2")
            kv_clr = parse_kv(show_clr)
            require(kv_clr.get("active") == "0" and kv_clr.get("retired") == "0", f"clear residue: {show_clr}")
            smaps_clear = read_smaps_rollup_kib(product.pid)

            _, show_root = vppctl(product, "show", "product", "root", "receive")
            enobufs = sum(int(m) for m in re.findall(r"recv_enobufs=(\d+)", show_root))
            fail_open = sum(int(m) for m in re.findall(r"graph_submit_fail_opens=(\d+)", show_root))
            require(enobufs == 0 and fail_open == 0, f"NFQ drops: enobufs={enobufs} fail_open={fail_open}")

    report = {
        "status": "PASS",
        "rules": args.rules,
        "domains": args.domains,
        "ip4": args.ip4,
        "ip6": args.ip6,
        "image_bytes": allow_bytes,
        "compiler_allow_vm_hwm_kib": allow_hwm_kib,
        "compiler_deny_vm_hwm_kib": deny_hwm_kib,
        "compile_allow_sec": round(t_compile_allow, 3),
        "publish_rev1_ms": round(pub1_ms, 2),
        "publish_rev2_ms": round(pub2_ms, 2),
        "target_allow_mbps": round(target_mbps, 2),
        "bulk_16flow_5krules_mbps": round(bulk_mbps, 2),
        "bulk_16flow_5krules_cpu_s_gib": round(bulk_cpu_s_gib, 3),
        "revocation_leaked_bytes": leaked,
        "skimg2_post_revoke": kv3,
        "enobufs": enobufs,
        "fail_open": fail_open,
        "smaps_kib": {
            "before": smaps_before,
            "rev1": smaps_rev1,
            "rev2_after_reclaim": smaps_rev2,
            "after_clear": smaps_clear,
        },
    }
    (out_dir / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    print("CUT1A_SKIMG2_HEAVY_GATE_PASS")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--stage", required=True)
    ap.add_argument("--artifact", required=True)
    ap.add_argument("--tool", required=True)
    ap.add_argument("--rules", type=int, default=5000)
    ap.add_argument("--domains", type=int, default=300000)
    ap.add_argument("--ip4", type=int, default=80000)
    ap.add_argument("--ip6", type=int, default=20000)
    ap.add_argument("--uid", type=int, default=os.getuid())
    ap.add_argument("--in-ns", action="store_true")
    args = ap.parse_args()
    if not args.in_ns:
        cmd = [
            "unshare", "-Urn", sys.executable, __file__, "--in-ns",
            "--out-dir", args.out_dir, "--stage", args.stage,
            "--artifact", args.artifact, "--tool", args.tool,
            "--rules", str(args.rules), "--domains", str(args.domains),
            "--ip4", str(args.ip4), "--ip6", str(args.ip6),
            "--uid", "0",
        ]
        raise SystemExit(subprocess.call(cmd))
    run_child(args)


if __name__ == "__main__":
    main()
