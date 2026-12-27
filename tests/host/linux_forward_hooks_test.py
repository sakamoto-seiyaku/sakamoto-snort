#!/usr/bin/env python3
"""Contract test for packaging/linux/sakamoto-nfqueue-hooks opt-in FORWARD protection.

Exercises the real shell script against isolated mock nft / iptables / ip6tables / id
binaries (no root privileges required) and verifies:
1. Default install (SAKAMOTO_FORWARD_PROTECTION unset / 0): zero FORWARD hooks on both
   nft and iptables backends, and active cleanup of any stale SAKAMOTO_PRODUCT_FORWARD.
2. Explicit opt-in (--forward-protection on / set-forward on): installs FORWARD hook
   exempting loopback & REJECT_MARK with zero ct-fastpath bypass.
3. set-epoch preserves current FORWARD protection state.
4. set-forward off cleanly removes FORWARD jump & chain.
5. remove & verify-clean succeed cleanly.
"""

from __future__ import annotations

import os
import stat
import subprocess
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
HOOKS_SCRIPT = REPO_ROOT / "packaging" / "linux" / "sakamoto-nfqueue-hooks"


def write_exec(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def make_common_mocks(mock_bin: Path, include_nft: bool) -> dict[str, Path]:
    log_file = mock_bin.parent / "commands.log"
    nft_file = mock_bin.parent / "nft_table.txt"
    ipt_state = mock_bin.parent / "ipt_state.txt"

    write_exec(
        mock_bin / "id",
        """#!/usr/bin/env bash
if [[ "${1:-}" == "-u" ]]; then
  echo 0
else
  /usr/bin/id "$@"
fi
""",
    )

    if include_nft:
        write_exec(
            mock_bin / "nft",
            f"""#!/usr/bin/env bash
set -euo pipefail
LOG="{log_file}"
STATE="{nft_file}"
echo "nft $*" >>"$LOG"
case "${{1:-}}" in
  -f)
    if [[ "${{2:-}}" == "-" || -z "${{2:-}}" ]]; then
      cat >"$STATE"
    else
      cat "${{2}}" >"$STATE"
    fi
    ;;
  list)
    if [[ "${{2:-}}" == "ruleset" ]]; then
      if [[ -f "$STATE" ]]; then cat "$STATE"; fi
    elif [[ "${{2:-}}" == "table" && "${{3:-}}" == "inet" && "${{4:-}}" == "sakamoto_fw" ]]; then
      if [[ -f "$STATE" ]]; then cat "$STATE"; else exit 1; fi
    fi
    ;;
  delete)
    if [[ "${{2:-}}" == "table" && "${{3:-}}" == "inet" && "${{4:-}}" == "sakamoto_fw" ]]; then
      rm -f "$STATE"
    fi
    ;;
esac
""",
        )

    ipt_script = f"""#!/usr/bin/env bash
set -euo pipefail
TOOL="$(basename "$0")"
TOOL="${{TOOL%.real}}"
LOG="{log_file}"
STATE="{ipt_state}"
echo "$TOOL $*" >>"$LOG"
# Minimal stateful mock tracking chains and rules per tool+table
ARGS=("$@")
TABLE="filter"
CMD=""
CHAIN=""
i=0
while (( i < ${{#ARGS[@]}} )); do
  case "${{ARGS[$i]}}" in
    -w)
      if (( i + 1 < ${{#ARGS[@]}} )) && [[ "${{ARGS[$((i+1))]}}" =~ ^[0-9]+$ ]]; then
        i=$((i+1))
      fi
      ;;
    -t) i=$((i+1)); TABLE="${{ARGS[$i]}}" ;;
    -S|-N|-F|-X|-A|-I|-D|-C|-L)
      CMD="${{ARGS[$i]}}"
      if (( i + 1 < ${{#ARGS[@]}} )); then
        CHAIN="${{ARGS[$((i+1))]}}"
      fi
      break
      ;;
  esac
  i=$((i+1))
done
touch "$STATE"
case "$CMD" in
  -S)
    grep -E "^${{TOOL}}:${{TABLE}}:" "$STATE" | sed "s/^${{TOOL}}:${{TABLE}}://" || true
    ;;
  -N)
    if ! grep -Fqx "${{TOOL}}:${{TABLE}}:-N ${{CHAIN}}" "$STATE"; then
      echo "${{TOOL}}:${{TABLE}}:-N ${{CHAIN}}" >>"$STATE"
    fi
    ;;
  -F)
    grep -Ev "^${{TOOL}}:${{TABLE}}:-A ${{CHAIN}} " "$STATE" >"${{STATE}}.tmp" || true
    mv "${{STATE}}.tmp" "$STATE"
    ;;
  -X)
    grep -Fvx "${{TOOL}}:${{TABLE}}:-N ${{CHAIN}}" "$STATE" >"${{STATE}}.tmp" || true
    mv "${{STATE}}.tmp" "$STATE"
    ;;
  -A|-I)
    # Record rest of rule after -A/-I
    REST=("${{ARGS[@]:$((i+1))}}")
    # Strip optional numeric insert position after chain name; faithfully prepend on -I <chain> 1
    PREPEND=0
    if [[ "$CMD" == "-I" && ${{#REST[@]}} -ge 2 && "${{REST[1]}}" =~ ^[0-9]+$ ]]; then
      if [[ "${{REST[1]}}" == "1" ]]; then
        PREPEND=1
      fi
      RULE="-A ${{REST[0]}} ${{REST[*]:2}}"
    else
      if [[ "$CMD" == "-I" ]]; then
        PREPEND=1
      fi
      RULE="-A ${{REST[*]}}"
    fi
    if [[ "$PREPEND" == "1" ]]; then
      {{ echo "${{TOOL}}:${{TABLE}}:${{RULE}}"; cat "$STATE"; }} >"${{STATE}}.tmp"
      mv "${{STATE}}.tmp" "$STATE"
    else
      echo "${{TOOL}}:${{TABLE}}:${{RULE}}" >>"$STATE"
    fi
    ;;
  -D)
    REST=("${{ARGS[@]:$((i+1))}}")
    RULE="-A ${{REST[*]}}"
    if grep -Fqx "${{TOOL}}:${{TABLE}}:${{RULE}}" "$STATE"; then
      grep -Fvx "${{TOOL}}:${{TABLE}}:${{RULE}}" "$STATE" >"${{STATE}}.tmp" || true
      mv "${{STATE}}.tmp" "$STATE"
      exit 0
    else
      exit 1
    fi
    ;;
  -C)
    REST=("${{ARGS[@]:$((i+1))}}")
    RULE="-A ${{REST[*]}}"
    grep -Fqx "${{TOOL}}:${{TABLE}}:${{RULE}}" "$STATE"
    ;;
  -L)
    if [[ -z "${{CHAIN}}" || "${{CHAIN}}" == -* || "${{CHAIN}}" == "INPUT" || "${{CHAIN}}" == "OUTPUT" || "${{CHAIN}}" == "FORWARD" ]]; then
      exit 0
    fi
    grep -Fqx "${{TOOL}}:${{TABLE}}:-N ${{CHAIN}}" "$STATE"
    ;;
esac
"""
    write_exec(mock_bin / "iptables", ipt_script)
    write_exec(mock_bin / "ip6tables", ipt_script)

    return {"log": log_file, "nft": nft_file, "ipt": ipt_state}


def run_hooks(args: list[str], env: dict[str, str], check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(HOOKS_SCRIPT), *args],
        env=env,
        text=True,
        capture_output=True,
        check=check,
        timeout=15,
    )


def test_nft_backend() -> None:
    with tempfile.TemporaryDirectory(prefix="sakamoto-hooks-nft-") as td:
        root = Path(td)
        mock_bin = root / "bin"
        mock_bin.mkdir()
        files = make_common_mocks(mock_bin, include_nft=True)
        state_file = root / "ct-fastpath.state"

        env = os.environ.copy()
        env["PATH"] = f"{mock_bin}:/usr/bin:/bin"
        env["SAKAMOTO_FIREWALL_BACKEND"] = "nft"
        env["SAKAMOTO_CT_FASTPATH_STATE_FILE"] = str(state_file)
        env["SAKAMOTO_CT_FASTPATH_ENABLED"] = "1"
        env.pop("SAKAMOTO_FORWARD_PROTECTION", None)

        # 1. Default install: ZERO forward chain
        run_hooks(["install"], env)
        nft_text = files["nft"].read_text(encoding="utf-8")
        assert "chain input" in nft_text, "nft input chain missing"
        assert "chain output" in nft_text, "nft output chain missing"
        assert "chain forward" not in nft_text, f"default install MUST NOT mount nft forward chain:\n{nft_text}"
        assert "forward_protection=0" in state_file.read_text(encoding="utf-8")

        # 2. Live set-forward on: mounts forward & forward_reject without ct-fastpath bypass
        run_hooks(["set-forward", "on"], env)
        nft_text = files["nft"].read_text(encoding="utf-8")
        assert "chain forward {" in nft_text, "set-forward on must install nft forward chain"
        assert "chain forward_reject {" in nft_text, "set-forward on must install nft forward_reject chain"
        assert 'iifname "lo" return' in nft_text
        assert 'oifname "lo" return' in nft_text
        # Ensure forward chain has no ct mark fastpath return
        fwd_block = nft_text.split("chain forward {", 1)[1].split("}", 1)[0]
        assert "ct mark" not in fwd_block, f"FORWARD chain must not use ct-fastpath:\n{fwd_block}"
        assert "forward_protection=1" in state_file.read_text(encoding="utf-8")

        # 3. set-epoch 1 preserves forward_protection=1
        run_hooks(["set-epoch", "1"], env)
        nft_text = files["nft"].read_text(encoding="utf-8")
        assert "chain forward {" in nft_text, "set-epoch must preserve nft forward chain"

        # 4. Live set-forward off: cleanly removes forward & forward_reject
        run_hooks(["set-forward", "off"], env)
        nft_text = files["nft"].read_text(encoding="utf-8")
        assert "chain forward" not in nft_text, f"set-forward off must remove forward chain:\n{nft_text}"
        assert "forward_protection=0" in state_file.read_text(encoding="utf-8")

        # 5. remove + verify-clean
        run_hooks(["remove"], env)
        run_hooks(["verify-clean"], env)


def test_iptables_backend() -> None:
    with tempfile.TemporaryDirectory(prefix="sakamoto-hooks-ipt-") as td:
        root = Path(td)
        mock_bin = root / "bin"
        mock_bin.mkdir()
        files = make_common_mocks(mock_bin, include_nft=False)
        state_file = root / "ct-fastpath.state"

        # Seed a stale pre-existing SAKAMOTO_PRODUCT_FORWARD rule to verify default install removes it
        files["ipt"].write_text(
            "iptables:mangle:-N SAKAMOTO_PRODUCT_FORWARD\n"
            "iptables:mangle:-A FORWARD -j SAKAMOTO_PRODUCT_FORWARD\n",
            encoding="utf-8",
        )

        env = os.environ.copy()
        env["PATH"] = f"{mock_bin}:/usr/bin:/bin"
        env["SAKAMOTO_FIREWALL_BACKEND"] = "iptables"
        env["SAKAMOTO_CT_FASTPATH_STATE_FILE"] = str(state_file)
        env["SAKAMOTO_CT_FASTPATH_ENABLED"] = "1"
        env.pop("SAKAMOTO_FORWARD_PROTECTION", None)

        # 1. Default install: zero SAKAMOTO_PRODUCT_FORWARD, stale one removed
        run_hooks(["install"], env)
        ipt_text = files["ipt"].read_text(encoding="utf-8")
        assert "SAKAMOTO_INPUT" in ipt_text
        assert "SAKAMOTO_OUTPUT" in ipt_text
        assert "SAKAMOTO_PRODUCT_FORWARD" not in ipt_text, (
            f"default install must remove stale SAKAMOTO_PRODUCT_FORWARD:\n{ipt_text}"
        )

        # 2. Live set-forward on: mounts SAKAMOTO_PRODUCT_FORWARD on v4 & v6 + filter FORWARD reject
        run_hooks(["set-forward", "on"], env)
        ipt_text = files["ipt"].read_text(encoding="utf-8")
        assert "iptables:mangle:-N SAKAMOTO_PRODUCT_FORWARD" in ipt_text
        assert "ip6tables:mangle:-N SAKAMOTO_PRODUCT_FORWARD" in ipt_text
        assert "iptables:mangle:-A FORWARD -j SAKAMOTO_PRODUCT_FORWARD" in ipt_text
        assert "ip6tables:mangle:-A FORWARD -j SAKAMOTO_PRODUCT_FORWARD" in ipt_text
        assert "iptables:filter:-A FORWARD -j SAKAMOTO_REJECT_LATCH" in ipt_text
        assert "ip6tables:filter:-A FORWARD -j SAKAMOTO_REJECT_LATCH" in ipt_text
        # No ct-fastpath connmark bypass in SAKAMOTO_PRODUCT_FORWARD
        for line in ipt_text.splitlines():
            if "SAKAMOTO_PRODUCT_FORWARD" in line:
                assert "connmark" not in line, f"FORWARD must not use ct-fastpath: {line}"

        # 3. Live set-forward off: cleanly removes FORWARD jump & chain without removing INPUT/OUTPUT
        run_hooks(["set-forward", "off"], env)
        ipt_text = files["ipt"].read_text(encoding="utf-8")
        assert "SAKAMOTO_PRODUCT_FORWARD" not in ipt_text, (
            f"set-forward off must remove SAKAMOTO_PRODUCT_FORWARD:\n{ipt_text}"
        )
        assert "filter:-A FORWARD -j SAKAMOTO_REJECT_LATCH" not in ipt_text
        assert "SAKAMOTO_INPUT" in ipt_text
        assert "SAKAMOTO_OUTPUT" in ipt_text

        # 4. Explicit install --forward-protection on
        run_hooks(["install", "--forward-protection", "on"], env)
        ipt_text = files["ipt"].read_text(encoding="utf-8")
        assert "iptables:mangle:-A FORWARD -j SAKAMOTO_PRODUCT_FORWARD" in ipt_text

        # 5. remove + verify-clean
        run_hooks(["remove"], env)
        run_hooks(["verify-clean"], env)


def test_iptables_ip6tables_failure_rolls_back_v4_forward() -> None:
    with tempfile.TemporaryDirectory(prefix="sakamoto-hooks-ipt-rb-") as td:
        root = Path(td)
        mock_bin = root / "bin"
        mock_bin.mkdir()
        files = make_common_mocks(mock_bin, include_nft=False)
        state_file = root / "ct-fastpath.state"

        env = os.environ.copy()
        env["PATH"] = f"{mock_bin}:/usr/bin:/bin"
        env["SAKAMOTO_FIREWALL_BACKEND"] = "iptables"
        env["SAKAMOTO_CT_FASTPATH_STATE_FILE"] = str(state_file)
        env["SAKAMOTO_CT_FASTPATH_ENABLED"] = "1"
        env.pop("SAKAMOTO_FORWARD_PROTECTION", None)

        run_hooks(["install"], env)
        # Replace ip6tables with a wrapper that fails when touching SAKAMOTO_PRODUCT_FORWARD.
        real_ip6 = mock_bin / "ip6tables.real"
        (mock_bin / "ip6tables").rename(real_ip6)
        write_exec(
            mock_bin / "ip6tables",
            f"""#!/usr/bin/env bash
if [[ "$*" == *"SAKAMOTO_PRODUCT_FORWARD"* && "$*" != *"-D"* && "$*" != *"-F"* && "$*" != *"-X"* ]]; then
  echo "simulated ip6tables FORWARD failure" >&2
  exit 1
fi
exec -a ip6tables "{real_ip6}" "$@"
""",
        )

        res = run_hooks(["set-forward", "on"], env, check=False)
        assert res.returncode != 0, "set-forward on must fail when ip6tables fails"
        ipt_text = files["ipt"].read_text(encoding="utf-8")
        assert "SAKAMOTO_PRODUCT_FORWARD" not in ipt_text, (
            f"IPv4 FORWARD rules MUST be rolled back on ip6tables failure:\n{ipt_text}"
        )
        assert "filter:-A FORWARD -j SAKAMOTO_REJECT_LATCH" not in ipt_text, (
            f"IPv4 filter FORWARD reject jump MUST be rolled back:\n{ipt_text}"
        )


def test_nft_set_forward_preserves_ct_fastpath_epoch_without_state_file() -> None:
    with tempfile.TemporaryDirectory(prefix="sakamoto-hooks-nft-epoch-") as td:
        root = Path(td)
        mock_bin = root / "bin"
        mock_bin.mkdir()
        files = make_common_mocks(mock_bin, include_nft=True)
        state_file = root / "ct-fastpath.state"

        env = os.environ.copy()
        env["PATH"] = f"{mock_bin}:/usr/bin:/bin"
        env["SAKAMOTO_FIREWALL_BACKEND"] = "nft"
        env["SAKAMOTO_CT_FASTPATH_STATE_FILE"] = str(state_file)
        env["SAKAMOTO_CT_FASTPATH_ENABLED"] = "1"
        env.pop("SAKAMOTO_FORWARD_PROTECTION", None)

        run_hooks(["install"], env)
        run_hooks(["set-epoch", "7"], env)
        # Simulate missing state file; set-forward must probe live nft table for epoch 7!
        state_file.unlink()
        run_hooks(["set-forward", "on"], env)
        nft_text = files["nft"].read_text(encoding="utf-8")
        assert "chain forward {" in nft_text
        assert "0x70000000" in nft_text, (
            f"set-forward without state file MUST preserve live nft ct-fastpath epoch 7:\n{nft_text}"
        )
        mode = state_file.stat().st_mode & 0o777
        assert mode == 0o600, f"state file must be 0600, got {oct(mode)}"


def test_root_adapter_forward_reject_and_vpp_stop_cleanup_contracts() -> None:
    adapter = (
        REPO_ROOT / "src" / "product" / "adapters" / "root" / "product_root_nfqueue_adapter.c"
    ).read_text(encoding="utf-8")
    reject_idx = adapter.find("PRODUCT_PACKET_DROP_POLICY_L4_REJECT")
    assert reject_idx != -1, "REJECT_MARK block missing in root adapter"
    reject_window = adapter[reject_idx : reject_idx + 1200]
    assert "PRODUCT_PACKET_DIRECTION_FORWARD" in reject_window, (
        "Root NFQUEUE adapter MUST emit REJECT_MARK for PRODUCT_PACKET_DIRECTION_FORWARD"
    )
    assert "PRODUCT_ROOT_REJECT_MARK_BIT" in reject_window

    vpp_stop = (REPO_ROOT / "packaging" / "linux" / "sakamoto-vpp-stop").read_text(encoding="utf-8")
    assert "SAKAMOTO_LINUX_SOCK_DIAG_EXE_MAP" in vpp_stop, (
        "sakamoto-vpp-stop must clean up SAKAMOTO_LINUX_SOCK_DIAG_EXE_MAP"
    )
    assert "SAKAMOTO_LINUX_SOCK_DIAG_DISCOVERED" in vpp_stop, (
        "sakamoto-vpp-stop must clean up SAKAMOTO_LINUX_SOCK_DIAG_DISCOVERED"
    )


def test_iptables_mid_chain_failure_missing_reject_and_vpp_stop_cleanup_only() -> None:
    with tempfile.TemporaryDirectory(prefix="sakamoto-hooks-r2-") as td:
        root = Path(td)
        mock_bin = root / "bin"
        mock_bin.mkdir()
        files = make_common_mocks(mock_bin, include_nft=False)
        state_file = root / "ct-fastpath.state"

        env = os.environ.copy()
        env["PATH"] = f"{mock_bin}:/usr/bin:/bin"
        env["SAKAMOTO_FIREWALL_BACKEND"] = "iptables"
        env["SAKAMOTO_CT_FASTPATH_STATE_FILE"] = str(state_file)
        env["SAKAMOTO_CT_FASTPATH_ENABLED"] = "1"
        env.pop("SAKAMOTO_FORWARD_PROTECTION", None)

        # 1. Install base chains (forward=off).
        run_hooks(["install"], env)

        # 2. Wrap ip6tables to fail ONLY on `-A SAKAMOTO_PRODUCT_FORWARD` (mid-chain, after -N succeeds).
        # Because set-forward calls `if ipt_install_forward_family ...`, POSIX disables `set -e` inside it,
        # so explicit `|| return 1` chaining MUST abort and roll back both IPv4 and partial IPv6 state!
        real_ip6 = mock_bin / "ip6tables.real"
        (mock_bin / "ip6tables").rename(real_ip6)
        write_exec(
            mock_bin / "ip6tables",
            f"""#!/usr/bin/env bash
if [[ "$*" == *"-A SAKAMOTO_PRODUCT_FORWARD"* ]]; then
  exit 1
fi
exec -a ip6tables "{real_ip6}" "$@"
""",
        )
        res = run_hooks(["set-forward", "on"], env, check=False)
        assert res.returncode != 0, "mid-chain ip6tables -A failure MUST fail set-forward on"
        ipt_text = files["ipt"].read_text(encoding="utf-8")
        assert "SAKAMOTO_PRODUCT_FORWARD" not in ipt_text, (
            f"mid-chain failure MUST roll back BOTH IPv4 and partial IPv6 chains:\n{ipt_text}"
        )
        assert "filter:-A FORWARD -j SAKAMOTO_REJECT_LATCH" not in ipt_text

        # Restore working ip6tables; now delete SAKAMOTO_REJECT_LATCH in filter to verify missing reject chain fails loudly.
        real_ip6.rename(mock_bin / "ip6tables")
        filtered = "\n".join(
            line for line in files["ipt"].read_text(encoding="utf-8").splitlines()
            if "SAKAMOTO_REJECT_LATCH" not in line
        )
        files["ipt"].write_text(filtered + "\n", encoding="utf-8")
        res_missing = run_hooks(["set-forward", "on"], env, check=False)
        assert res_missing.returncode != 0, (
            "set-forward on MUST fail loudly when filter SAKAMOTO_REJECT_LATCH chain is missing"
        )
        assert "SAKAMOTO_PRODUCT_FORWARD" not in files["ipt"].read_text(encoding="utf-8")

        # 2b. Reinstall healthy base chains, then wrap IPv4 iptables to fail mid-chain while ip6tables succeeds:
        # loop MUST break on iptables failure and leave ZERO IPv4 or IPv6 FORWARD residue!
        run_hooks(["install"], env)
        real_ip4 = mock_bin / "iptables.real"
        (mock_bin / "iptables").rename(real_ip4)
        write_exec(
            mock_bin / "iptables",
            f"""#!/usr/bin/env bash
if [[ "$*" == *"-A SAKAMOTO_PRODUCT_FORWARD"* ]]; then
  exit 1
fi
exec -a iptables "{real_ip4}" "$@"
""",
        )
        res_v4_fail = run_hooks(["set-forward", "on"], env, check=False)
        assert res_v4_fail.returncode != 0, "iptables mid-chain failure MUST fail set-forward on"
        ipt_after_v4 = files["ipt"].read_text(encoding="utf-8")
        assert "SAKAMOTO_PRODUCT_FORWARD" not in ipt_after_v4, (
            f"iptables failure MUST NOT leave IPv4 or IPv6 FORWARD residue:\n{ipt_after_v4}"
        )
        assert "filter:-A FORWARD -j SAKAMOTO_REJECT_LATCH" not in ipt_after_v4
        real_ip4.rename(mock_bin / "iptables")

        # 3. Verify sakamoto-vpp-stop --cleanup-only preserves pre-written EXE_MAP, while full stop removes both TSVs.
        rt_dir = root / "runtime"
        rt_dir.mkdir()
        exe_map = rt_dir / "sock-diag-exe-map.tsv"
        disc_tsv = rt_dir / "sock-diag-discovered.tsv"
        exe_map.write_text("/usr/bin/curl\tlinux.app:curl\t0000000000000001\n", encoding="utf-8")
        disc_tsv.write_text("0000000000000001\tlinux.app:curl\n", encoding="utf-8")
        stop_env = env.copy()
        stop_env["SAKAMOTO_VPP_RUNTIME_DIR"] = str(rt_dir)
        stop_env["SAKAMOTO_NFQUEUE_ENABLED"] = "0"
        stop_env["SAKAMOTO_NFQUEUE_HOOKS_HELPER"] = "/nonexistent-hooks"
        stop_env["SAKAMOTO_LINUX_SOCK_DIAG_EXE_MAP"] = str(exe_map)
        stop_env["SAKAMOTO_LINUX_SOCK_DIAG_DISCOVERED"] = str(disc_tsv)
        vpp_stop_bin = REPO_ROOT / "packaging" / "linux" / "sakamoto-vpp-stop"

        subprocess.run([str(vpp_stop_bin), "--cleanup-only"], env=stop_env, check=True, timeout=15)
        assert exe_map.exists(), "sakamoto-vpp-stop --cleanup-only MUST preserve pre-written EXE_MAP"
        assert disc_tsv.exists(), "sakamoto-vpp-stop --cleanup-only should leave TSVs for startup"

        subprocess.run([str(vpp_stop_bin)], env=stop_env, check=True, timeout=15)
        assert not exe_map.exists(), "full sakamoto-vpp-stop MUST remove EXE_MAP"
        assert not disc_tsv.exists(), "full sakamoto-vpp-stop MUST remove DISCOVERED"


def test_iptables_reject_latch_order_preemption_lock_timeout_and_remove_errors() -> None:
    """C-P0-11 contract test:
    1. Filter SAKAMOTO_REJECT_LATCH + head jumps are installed BEFORE mangle interception jumps.
    2. `verify` passes when SAKAMOTO_REJECT_LATCH is head of filter INPUT/OUTPUT/FORWARD,
       and fails loudly (with `status` reporting reject_latch_head=preempted) if another tool
       (Docker/libvirt/ufw) prepends ACCEPT ahead of SAKAMOTO_REJECT_LATCH.
    3. ip6tables xtables lock contention (rc=4) fails install and atomically rolls back IPv4
       instead of silently skipping IPv6.
    4. Genuine kernel IPv6 absence skips IPv6 cleanly while preserving IPv4.
    5. `remove` propagates iptables deletion failures instead of masking them under `|| rc=1`.
    """
    with tempfile.TemporaryDirectory(prefix="skm-c-p0-11-") as td:
        root = Path(td)
        mock_bin = root / "bin"
        mock_bin.mkdir()
        files = make_common_mocks(mock_bin, include_nft=False)
        env = {
            **os.environ,
            "PATH": f"{mock_bin}:{os.environ.get('PATH', '')}",
            "SAKAMOTO_FIREWALL_BACKEND": "iptables",
            "SAKAMOTO_CT_FASTPATH_STATE_FILE": str(root / "ct-fastpath.state"),
        }

        # 1. Install with forward protection and verify ordering in commands.log
        run_hooks(["install", "--forward-protection", "on"], env)
        cmd_lines = files["log"].read_text(encoding="utf-8").splitlines()
        idx_filter_in = next(
            i for i, l in enumerate(cmd_lines)
            if l.startswith("iptables ") and "-t filter -I INPUT 1 -j SAKAMOTO_REJECT_LATCH" in l
        )
        idx_mangle_in = next(
            i for i, l in enumerate(cmd_lines)
            if l.startswith("iptables ") and "-t mangle -I INPUT 1 -j SAKAMOTO_INPUT" in l
        )
        idx_filter_fwd = next(
            i for i, l in enumerate(cmd_lines)
            if l.startswith("iptables ") and "-t filter -I FORWARD 1 -j SAKAMOTO_REJECT_LATCH" in l
        )
        idx_mangle_fwd = next(
            i for i, l in enumerate(cmd_lines)
            if l.startswith("iptables ") and "-t mangle -I FORWARD 1 -j SAKAMOTO_PRODUCT_FORWARD" in l
        )
        assert idx_filter_in < idx_mangle_in, (
            f"filter REJECT_LATCH INPUT jump ({idx_filter_in}) MUST precede mangle INPUT jump ({idx_mangle_in})"
        )
        assert idx_filter_fwd < idx_mangle_fwd, (
            f"filter REJECT_LATCH FORWARD jump ({idx_filter_fwd}) MUST precede mangle FORWARD jump ({idx_mangle_fwd})"
        )

        # 2. verify & status confirm reject_latch_head=ok
        run_hooks(["verify"], env)
        st_ok = run_hooks(["status"], env).stdout
        assert "reject_latch_head=ok" in st_ok, st_ok

        # Simulate Docker/ufw prepending an ACCEPT rule at head of filter INPUT
        prev_state = files["ipt"].read_text(encoding="utf-8")
        files["ipt"].write_text(
            "iptables:filter:-A INPUT -j ACCEPT\n" + prev_state,
            encoding="utf-8",
        )
        res_preempted = run_hooks(["verify"], env, check=False)
        assert res_preempted.returncode != 0, "verify MUST fail when filter INPUT head is preempted"
        st_bad = run_hooks(["status"], env).stdout
        assert "reject_latch_head=preempted" in st_bad, st_bad

        # Restore and clean
        files["ipt"].write_text(prev_state, encoding="utf-8")
        run_hooks(["remove"], env)
        run_hooks(["verify-clean"], env)

        # 3. ip6tables xtables lock contention (exit 4) MUST NOT silently skip IPv6;
        #    it MUST fail install and atomically roll back IPv4 leaving zero residue!
        real_ip6 = mock_bin / "ip6tables.real"
        (mock_bin / "ip6tables").rename(real_ip6)
        write_exec(
            mock_bin / "ip6tables",
            """#!/usr/bin/env bash
echo "Another app is currently holding the xtables lock. Perhaps you want to use the -w option?" >&2
exit 4
""",
        )
        res_lock = run_hooks(["install"], env, check=False)
        assert res_lock.returncode != 0, "ip6tables lock contention MUST fail install loudly"
        assert "SAKAMOTO_INPUT" not in files["ipt"].read_text(encoding="utf-8"), (
            "IPv4 chains MUST be atomically rolled back when ip6tables fails lock contention"
        )
        assert "SAKAMOTO_REJECT_LATCH" not in files["ipt"].read_text(encoding="utf-8")

        # 4. Genuine kernel IPv6 absence skips IPv6 cleanly and keeps IPv4 active
        write_exec(
            mock_bin / "ip6tables",
            """#!/usr/bin/env bash
echo 'ip6tables v1.8.9: can'\''t initialize ip6tables table mangle: Table does not exist (do you need to insmod?)' >&2
exit 3
""",
        )
        run_hooks(["install"], env)
        ipt_v4_only = files["ipt"].read_text(encoding="utf-8")
        assert "iptables:mangle:-A INPUT -j SAKAMOTO_INPUT" in ipt_v4_only
        assert "ip6tables:" not in ipt_v4_only
        run_hooks(["verify"], env)

        # 5. remove MUST propagate deletion error instead of swallowing under `|| rc=1`
        real_ip6.rename(mock_bin / "ip6tables")
        real_dir = root / "real_bin"
        real_dir.mkdir()
        real_ip4 = real_dir / "iptables"
        (mock_bin / "iptables").rename(real_ip4)
        write_exec(
            mock_bin / "iptables",
            f"""#!/usr/bin/env bash
if [[ "$*" == *"-D INPUT -j SAKAMOTO_INPUT"* ]]; then
  echo "simulated delete failure" >&2
  exit 1
fi
exec -a iptables "{real_ip4}" "$@"
""",
        )
        res_rem_fail = run_hooks(["remove"], env, check=False)
        assert res_rem_fail.returncode != 0, "remove MUST propagate failed -D instead of returning 0"
        real_ip4.rename(mock_bin / "iptables")
        run_hooks(["remove"], env)
        run_hooks(["verify-clean"], env)


def test_allowed_uids_1b_and_linux_packaging_hardening() -> None:
    """C-P0-12 (1B decision) & C-P1-09 contract tests."""
    default_file = REPO_ROOT / "packaging" / "linux" / "sakamoto.default"
    launch_script = REPO_ROOT / "packaging" / "linux" / "sakamoto-control-launch"
    postinst = REPO_ROOT / "packaging" / "deb" / "postinst"
    conffiles = REPO_ROOT / "packaging" / "deb" / "conffiles"
    build_deb = REPO_ROOT / "packaging" / "deb" / "build-deb.sh"
    unit_file = REPO_ROOT / "packaging" / "systemd" / "sakamoto-control.service"

    # C-P1-09 assertions (private DT_RUNPATH + obsolete conffile cleanup + ProtectHome=read-only)
    preinst = REPO_ROOT / "packaging" / "deb" / "preinst"
    postrm = REPO_ROOT / "packaging" / "deb" / "postrm"
    verify_deb = REPO_ROOT / "packaging" / "deb" / "verify-deb-in-container.sh"
    assert not (REPO_ROOT / "packaging" / "deb" / "sakamoto.ld.so.conf").exists()
    assert "/etc/ld.so.conf.d/sakamoto.conf" not in conffiles.read_text(encoding="utf-8")
    build_deb_text = build_deb.read_text(encoding="utf-8")
    assert "sakamoto.ld.so.conf" not in build_deb_text
    assert 'install -m 0755 "${DEB_SRC_DIR}/preinst"' in build_deb_text
    assert "RUNPATH" in build_deb_text
    for maint in (preinst, postinst, postrm):
        assert maint.is_file(), f"missing maintainer script: {maint}"
        assert "dpkg-maintscript-helper rm_conffile /etc/ld.so.conf.d/sakamoto.conf" in maint.read_text(
            encoding="utf-8"
        ), f"{maint} missing rm_conffile cleanup"
    verify_deb_text = verify_deb.read_text(encoding="utf-8")
    assert "env -u LD_LIBRARY_PATH ldd" in verify_deb_text
    assert "env -u LD_LIBRARY_PATH /usr/bin/sakamoto-product-core-host" in verify_deb_text
    assert "ProtectHome=read-only" in unit_file.read_text(encoding="utf-8")
    assert "ProtectHome=yes" not in unit_file.read_text(encoding="utf-8")

    # C-P0-12 default template assertion
    default_text = default_file.read_text(encoding="utf-8")
    assert "SAKAMOTO_ALLOWED_UIDS=0" in default_text
    assert "SAKAMOTO_ALLOWED_UIDS=auto" not in default_text
    launch_code_lines = [
        l for l in launch_script.read_text(encoding="utf-8").splitlines()
        if not l.lstrip().startswith("#")
    ]
    assert all("/etc/passwd" not in l for l in launch_code_lines), (
        "sakamoto-control-launch MUST NOT enumerate /etc/passwd"
    )

    with tempfile.TemporaryDirectory(prefix="skm-c-p0-12-") as td:
        root = Path(td)
        fake_host = root / "fake-host"
        write_exec(
            fake_host,
            """#!/usr/bin/env bash
printf '%s\\n' "$@"
""",
        )
        base_launch_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "SAKAMOTO_HOST_BIN": str(fake_host),
            "SAKAMOTO_VPP_MODE": "offline",
            "SAKAMOTO_CONTROL_SOCKET": str(root / "run" / "control.sock"),
            "SAKAMOTO_OBSERVATION_STORE": str(root / "state" / "obs" / "overall.json"),
            "SAKAMOTO_POLICY_CONFIG_PATH": str(root / "state" / "policy" / "canonical.json"),
            "SAKAMOTO_PRODUCT_SKIMG2_DIR": str(root / "state" / "policy" / "skimg2"),
        }

        # Legacy "auto" MUST warn and restrict to owner UID only (never enumerate /etc/passwd)
        auto_env = {**base_launch_env, "SAKAMOTO_ALLOWED_UIDS": "auto"}
        res_auto = subprocess.run(
            [str(launch_script)], env=auto_env, text=True, capture_output=True, check=True
        )
        assert "deprecated" in res_auto.stderr.lower(), res_auto.stderr
        owner_uid = str(os.getuid())
        argv_lines = res_auto.stdout.splitlines()
        allowed_vals = [argv_lines[i + 1] for i, a in enumerate(argv_lines) if a == "--allowed-uid"]
        assert allowed_vals == [owner_uid], f"auto must restrict to owner UID only: {allowed_vals}"

        # Invalid tokens MUST be rejected
        for bad_spec in ["root", "auto,1000", "-1", "4294967295", "1000;id"]:
            bad_env = {**base_launch_env, "SAKAMOTO_ALLOWED_UIDS": bad_spec}
            res_bad = subprocess.run(
                [str(launch_script)], env=bad_env, text=True, capture_output=True, check=False
            )
            assert res_bad.returncode != 0, f"invalid token {bad_spec!r} must be rejected"

        # postinst fresh-install detection of SUDO_UID, PKEXEC_UID, pure-root, and upgrade preservation
        fake_bin = root / "pbin"
        fake_bin.mkdir()
        write_exec(fake_bin / "install", "#!/bin/sh\nexit 0\n")
        write_exec(fake_bin / "systemctl", "#!/bin/sh\nexit 0\n")
        write_exec(fake_bin / "update-desktop-database", "#!/bin/sh\nexit 0\n")

        def run_postinst(conf_content: str, extra_env: dict[str, str], prev_ver: str = "") -> tuple[str, str]:
            conf = root / "sakamoto.default"
            conf.write_text(conf_content, encoding="utf-8")
            penv = {
                "PATH": f"{fake_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "SAKAMOTO_DEFAULT_FILE": str(conf),
                **extra_env,
            }
            args = ["/bin/sh", str(postinst), "configure"]
            if prev_ver:
                args.append(prev_ver)
            r = subprocess.run(args, env=penv, text=True, capture_output=True, check=True)
            return conf.read_text(encoding="utf-8"), r.stdout + r.stderr

        # Fresh install with SUDO_UID=1000 -> 0,1000
        out_conf, _ = run_postinst(default_text, {"SUDO_UID": "1000"})
        assert "SAKAMOTO_ALLOWED_UIDS=0,1000\n" in out_conf, out_conf

        # Fresh install with PKEXEC_UID=1001 -> 0,1001
        out_conf, _ = run_postinst(default_text, {"PKEXEC_UID": "1001"})
        assert "SAKAMOTO_ALLOWED_UIDS=0,1001\n" in out_conf, out_conf

        # Fresh install without SUDO_UID/PKEXEC_UID -> stays 0 with guidance
        out_conf, out_msg = run_postinst(default_text, {})
        assert "SAKAMOTO_ALLOWED_UIDS=0\n" in out_conf, out_conf
        assert "SAKAMOTO_ALLOWED_UIDS" in out_msg

        # Invalid or nobody SUDO_UID -> stays 0
        for bad_uid in ["notanumber", "0", "65534", "4294967295"]:
            out_conf, _ = run_postinst(default_text, {"SUDO_UID": bad_uid})
            assert "SAKAMOTO_ALLOWED_UIDS=0\n" in out_conf, (bad_uid, out_conf)

        # Upgrade (prev_ver non-empty) MUST NOT overwrite even if template value is 0
        out_conf, _ = run_postinst(default_text, {"SUDO_UID": "1000"}, prev_ver="0.1.0")
        assert "SAKAMOTO_ALLOWED_UIDS=0\n" in out_conf, out_conf

        # Pre-seeded custom conffile MUST NOT be overwritten on fresh install
        custom_text = default_text.replace("SAKAMOTO_ALLOWED_UIDS=0", "SAKAMOTO_ALLOWED_UIDS=0,1005,1006")
        out_conf, _ = run_postinst(custom_text, {"SUDO_UID": "1000"})
        assert "SAKAMOTO_ALLOWED_UIDS=0,1005,1006\n" in out_conf, out_conf


def test_iptables_ipv4_only_permission_denied_and_lock_timeout_on_remove_verify_clean() -> None:
    """R2 Item 7: IPv4-only set-forward/set-epoch, Permission denied fail-closed, rc=4 on remove/verify-clean."""
    # 1. IPv4-only host (ip6tables reports Protocol not supported): install, set-forward on, set-epoch 1 MUST succeed!
    with tempfile.TemporaryDirectory(prefix="sakamoto-hooks-v4only-") as td:
        root = Path(td)
        mock_bin = root / "bin"
        mock_bin.mkdir()
        files = make_common_mocks(mock_bin, include_nft=False)
        write_exec(
            mock_bin / "ip6tables",
            """#!/usr/bin/env bash
echo "ip6tables v1.8.10 (legacy): Protocol not supported" >&2
exit 3
""",
        )
        state_file = root / "ct-fastpath.state"
        env = os.environ.copy()
        env["PATH"] = f"{mock_bin}:/usr/bin:/bin"
        env["SAKAMOTO_FIREWALL_BACKEND"] = "iptables"
        env["SAKAMOTO_CT_FASTPATH_STATE_FILE"] = str(state_file)
        env["SAKAMOTO_CT_FASTPATH_ENABLED"] = "1"
        env.pop("SAKAMOTO_FORWARD_PROTECTION", None)

        run_hooks(["install"], env)
        run_hooks(["set-forward", "on"], env)
        ipt_text = files["ipt"].read_text(encoding="utf-8")
        assert "iptables:mangle:-A FORWARD -j SAKAMOTO_PRODUCT_FORWARD" in ipt_text
        run_hooks(["set-epoch", "1"], env)
        run_hooks(["remove"], env)
        run_hooks(["verify-clean"], env)

    # 2. ip6tables Permission denied MUST NOT be misclassified as missing IPv6!
    with tempfile.TemporaryDirectory(prefix="sakamoto-hooks-perm-") as td:
        root = Path(td)
        mock_bin = root / "bin"
        mock_bin.mkdir()
        make_common_mocks(mock_bin, include_nft=False)
        write_exec(
            mock_bin / "ip6tables",
            """#!/usr/bin/env bash
echo "ip6tables v1.8.10 (legacy): can't initialize ip6tables table 'mangle': Permission denied (you must be root)" >&2
exit 3
""",
        )
        env = os.environ.copy()
        env["PATH"] = f"{mock_bin}:/usr/bin:/bin"
        env["SAKAMOTO_FIREWALL_BACKEND"] = "iptables"
        env["SAKAMOTO_CT_FASTPATH_STATE_FILE"] = str(root / "ct.state")
        res = run_hooks(["install"], env, check=False)
        assert res.returncode != 0, (
            "ip6tables Permission denied MUST fail closed instead of skipping IPv6"
        )

    # 3. remove & verify-clean MUST fail loudly when iptables/ip6tables -C or -L hits rc=4 lock timeout!
    with tempfile.TemporaryDirectory(prefix="sakamoto-hooks-rc4-clean-") as td:
        root = Path(td)
        mock_bin = root / "bin"
        mock_bin.mkdir()
        make_common_mocks(mock_bin, include_nft=False)
        env = os.environ.copy()
        env["PATH"] = f"{mock_bin}:/usr/bin:/bin"
        env["SAKAMOTO_FIREWALL_BACKEND"] = "iptables"
        env["SAKAMOTO_CT_FASTPATH_STATE_FILE"] = str(root / "ct.state")

        run_hooks(["install"], env)
        real_ip4 = mock_bin / "iptables.real"
        (mock_bin / "iptables").rename(real_ip4)
        # Fail -C INPUT with rc=4 (xtables lock busy) while table probe (-L INPUT) succeeds.
        write_exec(
            mock_bin / "iptables",
            f"""#!/usr/bin/env bash
if [[ "$*" == *"-C INPUT"* ]]; then
  echo "Another app is currently holding the xtables lock." >&2
  exit 4
fi
exec -a iptables "{real_ip4}" "$@"
""",
        )
        res_rm = run_hooks(["remove"], env, check=False)
        assert res_rm.returncode != 0, "remove MUST fail loudly when -C hits rc=4 lock timeout"
        res_vc = run_hooks(["verify-clean"], env, check=False)
        assert res_vc.returncode != 0, "verify-clean MUST fail loudly when -C hits rc=4 lock timeout"


def test_pure_nft_missing_iptables_tables_filter_independent_remove_and_verify_active_lock() -> None:
    # 1. Pure nft host where legacy iptables reports missing table/module:
    #    remove and verify-clean MUST succeed instead of failing on iptables probe.
    with tempfile.TemporaryDirectory(prefix="sakamoto-nft-no-ipt-") as tmp_str:
        tmp = Path(tmp_str)
        mock_bin = tmp / "bin"
        mock_bin.mkdir()
        make_common_mocks(mock_bin, include_nft=True)
        for tool in ("iptables", "ip6tables"):
            write_exec(
                mock_bin / tool,
                f"""#!/usr/bin/env bash
echo "{tool} v1.8.11 (legacy): can't initialize {tool} table 'mangle': Table does not exist (do you need to insmod?)" >&2
exit 3
""",
            )
        env = os.environ.copy()
        env["PATH"] = f"{mock_bin}:/usr/bin:/bin"
        env["SAKAMOTO_FIREWALL_BACKEND"] = "nft"
        env["SAKAMOTO_CT_FASTPATH_STATE_FILE"] = str(tmp / "ct.state")
        run_hooks(["install"], env)
        run_hooks(["verify"], env)
        run_hooks(["remove"], env)
        run_hooks(["verify-clean"], env)

    # 2. ipt_remove_family cleans filter table independently even when mangle is
    #    absent (returns 0) or locked with rc=4 (still cleans filter and returns != 0).
    with tempfile.TemporaryDirectory(prefix="sakamoto-filter-indep-") as tmp_str:
        tmp = Path(tmp_str)
        mock_bin = tmp / "bin"
        mock_bin.mkdir()
        files = make_common_mocks(mock_bin, include_nft=False)
        env = os.environ.copy()
        env["PATH"] = f"{mock_bin}:/usr/bin:/bin"
        env["SAKAMOTO_FIREWALL_BACKEND"] = "iptables"
        env["SAKAMOTO_CT_FASTPATH_STATE_FILE"] = str(tmp / "ct.state")
        env["SAKAMOTO_FORWARD_PROTECTION"] = "1"
        run_hooks(["install"], env)

        real_ip4 = mock_bin / "iptables.real"
        (mock_bin / "iptables").rename(real_ip4)
        # 2a. mangle absent -> remove must still clean filter table (INPUT/OUTPUT/FORWARD) and return 0.
        write_exec(
            mock_bin / "iptables",
            f"""#!/usr/bin/env bash
if [[ "$*" == *"-t mangle"* ]]; then
  echo "iptables: Table does not exist (do you need to insmod?)" >&2
  exit 3
fi
exec -a iptables "{real_ip4}" "$@"
""",
        )
        run_hooks(["remove"], env)
        ipt_text = files["ipt"].read_text(encoding="utf-8")
        assert "iptables:filter:-N SAKAMOTO_REJECT_LATCH" not in ipt_text, (
            f"filter REJECT_LATCH must be cleaned even when mangle is absent:\n{ipt_text}"
        )

        # Re-install with real iptables, then lock mangle with rc=4 and verify:
        # - verify_active fails loudly on rc=4;
        # - remove fails loudly (rc!=0) YET still cleans filter table!
        real_ip4.rename(mock_bin / "iptables")
        run_hooks(["remove"], env)
        run_hooks(["install"], env)
        (mock_bin / "iptables").rename(real_ip4)
        write_exec(
            mock_bin / "iptables",
            f"""#!/usr/bin/env bash
if [[ "$*" == *"-t mangle"* ]]; then
  echo "Another app is currently holding the xtables lock." >&2
  exit 4
fi
exec -a iptables "{real_ip4}" "$@"
""",
        )
        res_ver = run_hooks(["verify"], env, check=False)
        assert res_ver.returncode != 0, "verify_active MUST fail loudly when mangle probe hits rc=4"
        res_rm = run_hooks(["remove"], env, check=False)
        assert res_rm.returncode != 0, "remove MUST fail loudly when mangle probe hits rc=4"
        ipt_text2 = files["ipt"].read_text(encoding="utf-8")
        assert "iptables:filter:-N SAKAMOTO_REJECT_LATCH" not in ipt_text2, (
            f"filter REJECT_LATCH must still be cleaned when mangle hits rc=4:\n{ipt_text2}"
        )


def main() -> int:
    from concurrent.futures import ThreadPoolExecutor

    tests = [
        test_nft_backend,
        test_iptables_backend,
        test_iptables_ip6tables_failure_rolls_back_v4_forward,
        test_nft_set_forward_preserves_ct_fastpath_epoch_without_state_file,
        test_root_adapter_forward_reject_and_vpp_stop_cleanup_contracts,
        test_iptables_mid_chain_failure_missing_reject_and_vpp_stop_cleanup_only,
        test_iptables_reject_latch_order_preemption_lock_timeout_and_remove_errors,
        test_iptables_ipv4_only_permission_denied_and_lock_timeout_on_remove_verify_clean,
        test_pure_nft_missing_iptables_tables_filter_independent_remove_and_verify_active_lock,
        test_allowed_uids_1b_and_linux_packaging_hardening,
    ]
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(fn) for fn in tests]
        for fut in futures:
            fut.result()
    print("linux_forward_hooks_test: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
