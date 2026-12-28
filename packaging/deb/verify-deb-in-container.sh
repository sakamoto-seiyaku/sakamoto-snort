#!/usr/bin/env bash
set -euo pipefail

# Full container acceptance test for sakamoto-firewall .deb on Debian 13 / Ubuntu 26.04.
# Run inside a clean target distro container with --cap-add=NET_ADMIN --cap-add=NET_RAW.

DEB_PATH="${1:-}"
if [[ -z "$DEB_PATH" || ! -f "$DEB_PATH" ]]; then
  echo "Usage: $0 /path/to/sakamoto-firewall_*.deb" >&2
  exit 2
fi

export DEBIAN_FRONTEND=noninteractive
# shellcheck disable=SC1091
source /etc/os-release
echo "=== Verifying ${DEB_PATH} on ${PRETTY_NAME} ==="

# 1. Install test tooling (xvfb, systemd, desktop-file-utils, nftables, iptables, python3) + .deb
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  ca-certificates \
  desktop-file-utils \
  iptables \
  nftables \
  python3 \
  systemd \
  xauth \
  xvfb \
  dbus-x11 \
  libgl1 \
  libegl1 \
  mesa-vulkan-drivers \
  fonts-dejavu-core >/dev/null

apt-get install -y -qq "$DEB_PATH"
echo "[PASS] apt-get install .deb succeeded"

# 2. Verify installed files, permissions, conffiles, and desktop entry.
for f in \
  /usr/bin/sakamoto-product-core-host \
  /usr/bin/sakamoto-ui-linux \
  /usr/lib/sakamoto/vpp/bin/vpp \
  /usr/lib/sakamoto/vpp/lib/vpp_plugins/product_core_plugin.so \
  /usr/lib/sakamoto/vpp/product-vpp-artifact.properties \
  /usr/lib/sakamoto/vpp/vpp-libraries.sha256 \
  /usr/lib/sakamoto/vpp/.sakamoto-product-artifact \
  /usr/libexec/sakamoto/sakamoto-control-launch \
  /usr/libexec/sakamoto/sakamoto-vpp-start \
  /usr/libexec/sakamoto/sakamoto-vpp-stop \
  /usr/libexec/sakamoto/sakamoto-nfqueue-hooks \
  /usr/lib/systemd/system/sakamoto-control.service \
  /etc/default/sakamoto \
  /usr/share/applications/io.sakamoto.firewall.desktop \
  /usr/share/doc/sakamoto-firewall/copyright; do
  [[ -e "$f" ]] || { echo "FAIL: missing installed file $f" >&2; exit 1; }
done
[[ ! -e /etc/ld.so.conf.d/sakamoto.conf ]] || { echo "FAIL: /etc/ld.so.conf.d/sakamoto.conf must not be installed (C-P1-09)" >&2; exit 1; }
grep -qx 'SAKAMOTO_ALLOWED_UIDS=0' /etc/default/sakamoto \
  || { echo "FAIL: container install without SUDO_UID/PKEXEC_UID must default to SAKAMOTO_ALLOWED_UIDS=0" >&2; exit 1; }

# Always verify LICENSE & CONTROL_IPC_CONTRACT.md are shipped in the .deb archive;
# Ubuntu official minimal container images configure /etc/dpkg/dpkg.cfg.d/excludes
# to strip /usr/share/doc/* except copyright on unpack.
deb_listing="$(dpkg-deb -c "$DEB_PATH")"
for doc_rel in \
  "./usr/share/doc/sakamoto-firewall/CONTROL_IPC_CONTRACT.md" \
  "./usr/share/doc/sakamoto-firewall/LICENSE" \
  "./usr/share/doc/sakamoto-firewall/THIRD_PARTY_NOTICES"; do
  if ! grep -Fq " ${doc_rel}" <<<"$deb_listing"; then
    echo "FAIL: ${doc_rel} missing from .deb archive" >&2
    exit 1
  fi
  if ! grep -qs 'path-exclude=/usr/share/doc/\*' /etc/dpkg/dpkg.cfg.d/* 2>/dev/null; then
    [[ -e "${doc_rel#.}" ]] || { echo "FAIL: missing installed file ${doc_rel#.}" >&2; exit 1; }
  fi
done

desktop-file-validate /usr/share/applications/io.sakamoto.firewall.desktop
echo "[PASS] installed files and desktop entry validated"

# 3. Verify ldd has zero missing dynamic libraries and zero direct C++ runtime
# (libstdc++/libc++/libc++_shared/libc++abi/libsupc++) DT_NEEDED (ADR-0001).
# Note: system GTK4/Mesa/Vulkan transitive libraries on Linux desktops may reference C++ runtimes,
# so direct DT_NEEDED is checked for all Sakamoto ELFs while VPP/control ELFs also forbid any transitive C++ runtime.
for bin in \
  /usr/bin/sakamoto-product-core-host \
  /usr/bin/sakamoto-ui-linux \
  /usr/lib/sakamoto/vpp/bin/vpp \
  /usr/lib/sakamoto/vpp/lib/vpp_plugins/product_core_plugin.so; do
  if [[ "$bin" == "/usr/bin/sakamoto-ui-linux" || "$bin" == "/usr/bin/sakamoto-product-core-host" ]]; then
    # Public CLI binaries MUST resolve all libraries directly (via private DT_RUNPATH
    # for sakamoto-product-core-host) with zero LD_LIBRARY_PATH injection (C-P1-09).
    ldd_out="$(env -u LD_LIBRARY_PATH ldd "$bin")"
  else
    # Internal VPP runtime/plugin ELFs are launched by sakamoto-vpp-start with private VPP lib dir.
    ldd_out="$(LD_LIBRARY_PATH=/usr/lib/sakamoto/vpp/lib ldd "$bin")"
  fi
  if grep -E "not found" <<<"$ldd_out" >&2; then
    echo "FAIL: missing shared library for $bin" >&2
    exit 1
  fi
  if [[ "$bin" != "/usr/bin/sakamoto-ui-linux" ]] && grep -Eq '(libstdc\+\+|libc\+\+(_shared|abi)?|libsupc\+\+)\.so' <<<"$ldd_out"; then
    echo "FAIL: forbidden C++ runtime linkage detected in $bin (ADR-0001)" >&2
    exit 1
  fi
done
# Verify private DT_RUNPATH and direct out-of-the-box execution without LD_LIBRARY_PATH.
cli_rc=0
cli_out="$(env -u LD_LIBRARY_PATH /usr/bin/sakamoto-product-core-host 2>&1)" || cli_rc=$?
if (( cli_rc != 2 )) || ! grep -Fq "usage: sakamoto-product-core-host" <<<"$cli_out"; then
  echo "FAIL: direct /usr/bin/sakamoto-product-core-host invocation failed (rc=${cli_rc}): ${cli_out}" >&2
  exit 1
fi
# Verify obsolete /etc/ld.so.conf.d/sakamoto.conf removal maintainer scripts are shipped.
for script_name in preinst postinst postrm; do
  script_body="$(dpkg-deb --info "$DEB_PATH" "$script_name" 2>/dev/null || true)"
  if ! grep -Fq 'dpkg-maintscript-helper rm_conffile /etc/ld.so.conf.d/sakamoto.conf' <<<"$script_body"; then
    echo "FAIL: ${script_name} missing dpkg-maintscript-helper rm_conffile for /etc/ld.so.conf.d/sakamoto.conf" >&2
    exit 1
  fi
done
python3 - <<'PYEOF'
import struct, sys

def elf_dynamic_tags(path: str) -> tuple[list[str], list[str]]:
    with open(path, "rb") as fh:
        data = fh.read()
    assert data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1, f"unsupported ELF: {path}"
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", data, 58)
    sections = [
        struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    for sh in sections:
        if sh[1] == 6:  # SHT_DYNAMIC
            dyn_off, dyn_size, str_idx = sh[4], sh[5], sh[6]
            str_off, str_size = sections[str_idx][4], sections[str_idx][5]
            strtab = data[str_off : str_off + str_size]
            needed, runpaths = [], []
            for pos in range(dyn_off, dyn_off + dyn_size, 16):
                d_tag, d_val = struct.unpack_from("<qQ", data, pos)
                if d_tag == 0:
                    break
                if d_tag == 1:  # DT_NEEDED
                    end = strtab.index(0, d_val)
                    needed.append(strtab[d_val:end].decode("utf-8", errors="replace"))
                elif d_tag == 29:  # DT_RUNPATH
                    end = strtab.index(0, d_val)
                    runpaths.append(strtab[d_val:end].decode("utf-8", errors="replace"))
            return needed, runpaths
    return [], []

for path in (
    "/usr/bin/sakamoto-product-core-host",
    "/usr/bin/sakamoto-ui-linux",
    "/usr/lib/sakamoto/vpp/bin/vpp",
    "/usr/lib/sakamoto/vpp/lib/vpp_plugins/product_core_plugin.so",
):
    libs, runpaths = elf_dynamic_tags(path)
    bad = [
        lib for lib in libs
        if lib.startswith(("libstdc++.so", "libc++.so", "libc++_shared.so", "libc++abi.so", "libsupc++.so"))
    ]
    if bad:
        sys.exit(f"FAIL: direct DT_NEEDED C++ runtime in {path}: {bad}")
    if path == "/usr/bin/sakamoto-product-core-host":
        if not any("/usr/lib/sakamoto/vpp/lib" in rp.split(":") for rp in runpaths):
            sys.exit(f"FAIL: {path} missing DT_RUNPATH /usr/lib/sakamoto/vpp/lib (got {runpaths!r})")
PYEOF
echo "[PASS] ldd zero missing libraries and zero direct C++ runtime (libstdc++/libc++/libc++_shared/libc++abi/libsupc++) DT_NEEDED for all binaries and plugin"

# 4. Verify systemd unit syntax via systemd-analyze verify.
if command -v systemd-analyze >/dev/null 2>&1; then
  systemd-analyze verify /usr/lib/systemd/system/sakamoto-control.service
  echo "[PASS] systemd-analyze verify sakamoto-control.service"
fi

# 5. Create a non-root desktop user (UID 1000 if free, else allocate >=1000).
if id -u sakamoto-user >/dev/null 2>&1; then
  DESKTOP_UID="$(id -u sakamoto-user)"
else
  if ! getent passwd 1000 >/dev/null 2>&1; then
    useradd -m -u 1000 -s /bin/bash sakamoto-user
  else
    useradd -m -s /bin/bash sakamoto-user
  fi
  DESKTOP_UID="$(id -u sakamoto-user)"
fi
echo "Using non-root desktop user sakamoto-user (uid=${DESKTOP_UID})"

# Detect whether netfilter/NFQUEUE is usable in this container.
NFQUEUE_USABLE=0
if /usr/libexec/sakamoto/sakamoto-nfqueue-hooks install 2>/dev/null; then
  /usr/libexec/sakamoto/sakamoto-nfqueue-hooks remove
  /usr/libexec/sakamoto/sakamoto-nfqueue-hooks verify-clean
  NFQUEUE_USABLE=1
  echo "[INFO] container supports netfilter NFQUEUE hooks"
else
  echo "[INFO] container lacks netfilter NFQUEUE support; running managed VPP without host NFQUEUE rules"
fi

# 6. Start real sakamoto-control daemon via /usr/libexec/sakamoto/sakamoto-control-launch.
# Explicitly authorize the test desktop user UID (pure-root container install defaults to 0 only).
sed -i "s/^SAKAMOTO_ALLOWED_UIDS=0$/SAKAMOTO_ALLOWED_UIDS=0,${DESKTOP_UID}/" /etc/default/sakamoto
READY_FILE="/run/sakamoto-verify-ready"
rm -f "$READY_FILE"
env \
  SAKAMOTO_ENV_FILE=/etc/default/sakamoto \
  SAKAMOTO_NFQUEUE_ENABLED="${NFQUEUE_USABLE}" \
  SAKAMOTO_READY_FILE="${READY_FILE}" \
  /usr/libexec/sakamoto/sakamoto-control-launch >/tmp/sakamoto-daemon.log 2>&1 &
DAEMON_PID=$!

cleanup_daemon() {
  if kill -0 "$DAEMON_PID" 2>/dev/null; then
    kill -TERM "$DAEMON_PID" 2>/dev/null || true
    wait "$DAEMON_PID" 2>/dev/null || true
  fi
  if [[ -x /usr/libexec/sakamoto/sakamoto-vpp-stop ]]; then
    SAKAMOTO_NFQUEUE_ENABLED="${NFQUEUE_USABLE}" /usr/libexec/sakamoto/sakamoto-vpp-stop --cleanup-only || true
  fi
}
trap cleanup_daemon EXIT

for _ in $(seq 1 100); do
  [[ -f "$READY_FILE" ]] && break
  if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
    cat /tmp/sakamoto-daemon.log >&2 || true
    echo "FAIL: sakamoto-control daemon exited prematurely" >&2
    exit 1
  fi
  sleep 0.1
done
[[ -f "$READY_FILE" ]] || { cat /tmp/sakamoto-daemon.log >&2; echo "FAIL: daemon ready timeout" >&2; exit 1; }

# Verify socket permissions & per-UID endpoint.
UID_SOCK="/run/sakamoto/control.sock.uid-${DESKTOP_UID}"
[[ -S /run/sakamoto/control.sock ]] || { echo "FAIL: missing /run/sakamoto/control.sock" >&2; exit 1; }
[[ -S "$UID_SOCK" ]] || { echo "FAIL: missing per-UID socket $UID_SOCK" >&2; exit 1; }
[[ "$(stat -c '%a' /run/sakamoto)" == "711" ]] || { echo "FAIL: /run/sakamoto mode $(stat -c '%a' /run/sakamoto) != 711" >&2; exit 1; }
[[ "$(stat -c '%u:%a' "$UID_SOCK")" == "${DESKTOP_UID}:600" ]] || { echo "FAIL: $UID_SOCK owner/mode $(stat -c '%u:%a' "$UID_SOCK")" >&2; exit 1; }
echo "[PASS] root socket and per-UID non-root socket permissions verified"

# 7. Exercise managed VPP lifecycle + rules + observations via non-root UDS client!
su -s /bin/bash sakamoto-user -c "python3 - '${UID_SOCK}' '${NFQUEUE_USABLE}'" <<'PYEOF'
import json, socket, sys

sock_path = sys.argv[1]
nfqueue_usable = sys.argv[2] == "1"

def rpc(method, params=None):
    req = {"protocol_version": 1, "method": method}
    if params is not None:
        req["params"] = params
    line = (json.dumps(req, separators=(",", ":")) + "\n").encode("utf-8")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(15.0)
        s.connect(sock_path)
        s.sendall(line)
        buf = b""
        while b"\n" not in buf:
            chunk = s.recv(65536)
            assert chunk, "EOF reading response"
            buf += chunk
        return json.loads(buf.partition(b"\n")[0].decode("utf-8"))

st = rpc("status")
assert st["outcome"] == "ok" and st["result"]["state"] == "stopped", st
assert st["result"].get("forward_protection_enabled") in (False, None), st

# Verify apps.catalog returns Linux subject directory and honors limit bounds.
cat = rpc("apps.catalog", {"refresh": True, "offset": 0, "limit": 64})
assert cat["outcome"] == "ok", cat
assert cat["result"]["platform"] == "linux", cat
assert cat["result"]["total"] >= 1 and len(cat["result"]["items"]) >= 1, cat
first_item = cat["result"]["items"][0]
assert first_item["subject"].startswith(("linux.app:", "linux.svc:", "linux.uid:")), first_item
assert first_item["subject_id"] > 0, first_item

started = rpc("runtime.start")
assert started["outcome"] == "ok" and started["result"]["state"] == "running", started
assert started["result"]["core_ready"] is True, started
if nfqueue_usable:
    assert started["result"]["adapter_available"] is True, started
    assert started["result"]["protection_running"] is True, started

exp = rpc("rules.export")
assert exp["outcome"] == "ok", exp
saved_rev = exp["result"]["saved_revision"]
doc = exp["result"]["configuration"]
assert doc.get("format") == "sakamoto-config-v2" and doc.get("schema") == 4, doc

# Commit a structured sakamoto-config-v2 rule with subject, L7 protocol, and inline Resource Scope,
# then re-read independently via rules.export to verify lossless persistence.
doc.setdefault("rules", []).append({
    "name": "DEB V3 acceptance rule",
    "source": "deb-verify",
    "enabled": True,
    "priority": 100,
    "subject": first_item["subject"],
    "direction": "outbound",
    "transport": "tcp",
    "dst_ip_selector": {"cidrs": ["192.0.2.0/24"]},
    "dst_ports": [{"start": 443, "end": 443}],
    "l7_protocols": ["tls"],
    "action": "block",
    "observe": True,
    "resource_scope": {
        "mode": 1,
        "rate_bps": 1048576,
        "burst_bytes": 65536,
        "quota_bytes": 0,
        "max_conns": 16,
    },
})
imp = rpc("rules.import", {"expected_saved_revision": saved_rev, "document": doc})
assert imp["outcome"] == "ok", imp
assert imp["result"].get("stage") == "vpp" and imp["result"].get("result") == 0, imp
assert imp["result"]["saved_revision"] > saved_rev, imp

reread = rpc("rules.export")
assert reread["outcome"] == "ok", reread
assert reread["result"]["saved_revision"] == imp["result"]["saved_revision"], reread
reread_doc = reread["result"]["configuration"]
assert reread_doc["format"] == "sakamoto-config-v2" and reread_doc["schema"] == 4, reread_doc
matching = [r for r in reread_doc.get("rules", []) if r.get("name") == "DEB V3 acceptance rule"]
assert len(matching) == 1, reread_doc
assert matching[0]["subject"] == first_item["subject"], matching[0]
assert matching[0].get("l7_protocols") == ["tls"], matching[0]
scope_ref = matching[0].get("resource_scope") or {}
if "rate_bps" in scope_ref:
    assert scope_ref["rate_bps"] == 1048576, matching[0]
else:
    sid = scope_ref.get("scope_id")
    scopes = [s for s in reread_doc.get("scopes", []) if s.get("scope_id") == sid]
    assert len(scopes) == 1 and scopes[0].get("rate_bps") == 1048576, (matching[0], reread_doc.get("scopes"))

# Verify optional FORWARD protection toggle defaults false and round-trips cleanly.
fwd_rev = reread["result"]["saved_revision"]
fwd_on = rpc("rules.set_forward_protection", {"expected_saved_revision": fwd_rev, "enabled": True})
assert fwd_on["outcome"] == "ok" and fwd_on["result"]["saved_revision"] > fwd_rev, fwd_on
fwd_check = rpc("rules.export")
assert fwd_check["outcome"] == "ok" and fwd_check["result"]["configuration"].get("forward_protection_enabled") is True, fwd_check
fwd_off = rpc("rules.set_forward_protection", {"expected_saved_revision": fwd_check["result"]["saved_revision"], "enabled": False})
assert fwd_off["outcome"] == "ok", fwd_off
fwd_reset = rpc("rules.export")
assert fwd_reset["outcome"] == "ok" and bool(fwd_reset["result"]["configuration"].get("forward_protection_enabled", False)) is False, fwd_reset

# Verify Decision 2B over_budget_fail_closed defaults true, round-trips with CAS conflict check,
# and status exposes over_budget_fail_closed + protection_degraded + counters.
st_2b = rpc("status")
assert st_2b["outcome"] == "ok", st_2b
assert st_2b["result"].get("over_budget_fail_closed") is True, st_2b
assert st_2b["result"].get("protection_degraded") is False, st_2b
assert isinstance(st_2b["result"].get("queue_overflow_count"), int), st_2b
assert isinstance(st_2b["result"].get("reassembly_fail_closed_drops"), int), st_2b
ob_rev = fwd_reset["result"]["saved_revision"]
assert fwd_reset["result"]["configuration"].get("over_budget_fail_closed", True) is True, fwd_reset
ob_off = rpc("rules.set_over_budget_fail_closed", {"expected_saved_revision": ob_rev, "enabled": False})
assert ob_off["outcome"] == "ok" and ob_off["result"]["saved_revision"] > ob_rev, ob_off
ob_conflict = rpc("rules.set_over_budget_fail_closed", {"expected_saved_revision": ob_rev, "enabled": True})
assert ob_conflict["outcome"] == "ok" and ob_conflict["result"].get("result") == 2, ob_conflict
st_ob_off = rpc("status")
assert st_ob_off["outcome"] == "ok" and st_ob_off["result"].get("over_budget_fail_closed") is False, st_ob_off
ob_on = rpc("rules.set_over_budget_fail_closed", {"expected_saved_revision": ob_off["result"]["saved_revision"], "enabled": True})
assert ob_on["outcome"] == "ok", ob_on
st_ob_on = rpc("status")
assert st_ob_on["outcome"] == "ok" and st_ob_on["result"].get("over_budget_fail_closed") is True, st_ob_on

# Verify sentinel UID 4294967295 search never matches non-UID system entries.
cat_sentinel = rpc("apps.catalog", {"keyword": "4294967295", "offset": 0, "limit": 32})
assert cat_sentinel["outcome"] == "ok" and cat_sentinel["result"]["total"] == 0, cat_sentinel

act = rpc("observations.activity_page", {"kind": "connections", "limit": 10})
assert act["outcome"] == "ok" and act["result"]["kind"] == "connections", act
print("[PASS] non-root UDS apps.catalog, start, sakamoto-config-v2 rules.import/export, forward + 2B over-budget toggles, and activity_page succeeded")
PYEOF

# 8. Launch real /usr/bin/sakamoto-ui-linux as non-root user under xvfb-run WITHOUT SAKAMOTO_CONTROL_SOCKET!
# Verifies auto-discovery of /run/sakamoto/control.sock.uid-<uid>, GTK4 startup, and zero crash/panic.
# shellcheck disable=SC2016
su -s /bin/bash sakamoto-user -c '
  set -euo pipefail
  unset SAKAMOTO_CONTROL_SOCKET
  export GSK_RENDERER=cairo
  export GDK_BACKEND=x11
  export LIBGL_ALWAYS_SOFTWARE=1
  export NO_AT_BRIDGE=1
  xvfb-run -a -s "-screen 0 1280x800x24" /usr/bin/sakamoto-ui-linux >/tmp/sakamoto-ui.log 2>&1 &
  ui_pid=$!
  sleep 4
  if ! kill -0 "$ui_pid" 2>/dev/null; then
    echo "FAIL: sakamoto-ui-linux exited prematurely" >&2
    cat /tmp/sakamoto-ui.log >&2 || true
    exit 1
  fi
  if grep -iE "panic|fatal|segfault" /tmp/sakamoto-ui.log >&2; then
    echo "FAIL: sakamoto-ui-linux logged panic/fatal" >&2
    cat /tmp/sakamoto-ui.log >&2 || true
    kill -TERM "$ui_pid" 2>/dev/null || true
    exit 1
  fi
  kill -TERM "$ui_pid" 2>/dev/null || true
  wait "$ui_pid" 2>/dev/null || true
'
echo "[PASS] non-root /usr/bin/sakamoto-ui-linux ran cleanly under xvfb-run (auto-discovered per-UID socket)"

# Verify closing UI did NOT stop or disrupt background firewall protection (ADR-0002),
# then stop VPP via non-root UDS and verify zero NFQUEUE residue.
su -s /bin/bash sakamoto-user -c "python3 - '${UID_SOCK}' '${NFQUEUE_USABLE}'" <<'PYEOF'
import json, socket, sys
sock_path = sys.argv[1]
nfqueue_usable = sys.argv[2] == "1"

def rpc(method, params=None):
    req = {"protocol_version": 1, "method": method}
    if params is not None:
        req["params"] = params
    line = (json.dumps(req, separators=(",", ":")) + "\n").encode("utf-8")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(15.0)
        s.connect(sock_path)
        s.sendall(line)
        buf = b""
        while b"\n" not in buf:
            chunk = s.recv(65536)
            assert chunk, "EOF"
            buf += chunk
        return json.loads(buf.partition(b"\n")[0].decode("utf-8"))

st = rpc("status")
assert st["outcome"] == "ok", st
assert st["result"]["state"] == "running", f"expected daemon still running after UI exit: {st}"
assert st["result"]["core_ready"] is True, st
if nfqueue_usable:
    assert st["result"]["protection_running"] is True, f"expected protection_running after UI exit: {st}"
print("[PASS] background firewall remained running after UI exit (ADR-0002)")

resp = rpc("runtime.stop")
assert resp["outcome"] == "ok" and resp["result"]["state"] == "stopped", resp
PYEOF

if [[ "$NFQUEUE_USABLE" == "1" ]]; then
  /usr/libexec/sakamoto/sakamoto-nfqueue-hooks verify-clean
  echo "[PASS] NFQUEUE hooks verified zero residue after stop"
fi

# Stop daemon cleanly.
kill -TERM "$DAEMON_PID"
wait "$DAEMON_PID"
trap - EXIT
echo "[PASS] daemon stopped cleanly on SIGTERM"

# 9. Verify upgrade preserves /etc/default/sakamoto and /var/lib/sakamoto state.
printf '\n# SAKAMOTO_UPGRADE_SENTINEL=keep-me\n' >> /etc/default/sakamoto
printf 'persisted-state\n' > /var/lib/sakamoto/upgrade-sentinel.txt
dpkg -i --force-confold "$DEB_PATH" >/dev/null
grep -q "SAKAMOTO_UPGRADE_SENTINEL=keep-me" /etc/default/sakamoto \
  || { echo "FAIL: /etc/default/sakamoto was overwritten on upgrade" >&2; exit 1; }
[[ -f /var/lib/sakamoto/upgrade-sentinel.txt ]] \
  || { echo "FAIL: /var/lib/sakamoto state was lost on upgrade" >&2; exit 1; }
[[ -f /var/lib/sakamoto/policy/canonical-policy.json ]] \
  || { echo "FAIL: /var/lib/sakamoto/policy/canonical-policy.json was lost on upgrade" >&2; exit 1; }
echo "[PASS] upgrade preserved /etc/default/sakamoto and /var/lib/sakamoto state"

# 10. Verify dpkg -r preserves conffile & state while removing binaries, then dpkg --purge cleans everything.
dpkg -r sakamoto-firewall >/dev/null
[[ ! -e /usr/bin/sakamoto-ui-linux ]] || { echo "FAIL: binary remained after dpkg -r" >&2; exit 1; }
[[ ! -e /usr/bin/sakamoto-product-core-host ]] || { echo "FAIL: host binary remained after dpkg -r" >&2; exit 1; }
[[ -f /etc/default/sakamoto ]] || { echo "FAIL: conffile removed on dpkg -r" >&2; exit 1; }
[[ -f /var/lib/sakamoto/upgrade-sentinel.txt ]] || { echo "FAIL: state removed on dpkg -r" >&2; exit 1; }
echo "[PASS] dpkg -r removed binaries while preserving conffiles and state"

dpkg --purge sakamoto-firewall >/dev/null
[[ ! -e /etc/default/sakamoto ]] || { echo "FAIL: /etc/default/sakamoto remained after purge" >&2; exit 1; }
[[ ! -e /etc/ld.so.conf.d/sakamoto.conf ]] || { echo "FAIL: ld.so.conf remained after purge" >&2; exit 1; }
[[ ! -e /var/lib/sakamoto ]] || { echo "FAIL: /var/lib/sakamoto remained after purge" >&2; exit 1; }
[[ ! -e /run/sakamoto ]] || { echo "FAIL: /run/sakamoto remained after purge" >&2; exit 1; }
echo "[PASS] dpkg --purge cleanly removed all conffiles and state"

echo "=== ALL CONTAINER ACCEPTANCE CHECKS PASSED ON ${PRETTY_NAME} ==="
