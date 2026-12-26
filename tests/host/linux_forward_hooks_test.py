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
    # Strip optional numeric insert position after chain name
    if [[ "$CMD" == "-I" && ${{#REST[@]}} -ge 2 && "${{REST[1]}}" =~ ^[0-9]+$ ]]; then
      RULE="-A ${{REST[0]}} ${{REST[*]:2}}"
    else
      RULE="-A ${{REST[*]}}"
    fi
    echo "${{TOOL}}:${{TABLE}}:${{RULE}}" >>"$STATE"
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
exec "{real_ip6}" "$@"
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
exec "{real_ip6}" "$@"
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
exec "{real_ip4}" "$@"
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


def main() -> int:
    test_nft_backend()
    test_iptables_backend()
    test_iptables_ip6tables_failure_rolls_back_v4_forward()
    test_nft_set_forward_preserves_ct_fastpath_epoch_without_state_file()
    test_root_adapter_forward_reject_and_vpp_stop_cleanup_contracts()
    test_iptables_mid_chain_failure_missing_reject_and_vpp_stop_cleanup_only()
    print("linux_forward_hooks_test: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
