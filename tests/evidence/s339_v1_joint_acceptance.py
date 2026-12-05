#!/usr/bin/env python3
"""Independent fail-closed verifier for SAKAMOTO-339 v1 Dual-Platform Joint Acceptance.

Re-evaluates retained Linux (Debian 13 & Ubuntu 26.04) and Android (Pixel 6a Root & VPN)
raw artifacts, hashes, upgrade preservation, cross-platform sakamoto-config-v1 portability,
and read-only device attestation without mutating devices or artifacts.

Usage:
  python3 tests/evidence/s339_v1_joint_acceptance.py \
      --s339-dir /path/to/build-output/s339-joint-acceptance \
      --s59-dir  /path/to/build-output/s59-android-release \
      --s334-dir /path/to/build-output/s334-linux-deb \
      [--output  /path/to/verification-result.json]

  python3 tests/evidence/s339_v1_joint_acceptance.py --self-test
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REQUIRED_DISTROS = ("debian13", "ubuntu2604")
EXPECTED_ANDROID_LIST_NAMES = ("sakamoto-ads-v1", "sakamoto-trackers-v1")


class VerificationError(AssertionError):
    """Raised when any joint acceptance invariant fails."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise VerificationError(message)


def require_int(value: Any, name: str) -> int:
    require(isinstance(value, int) and not isinstance(value, bool), f"{name} must be an integer, got {value!r}")
    return value


def read_text_file(path: Path, *, errors: str = "strict") -> str:
    require(not path.is_symlink(), f"refusing symlink as evidence file: {path}")
    require(path.exists() and path.is_file(), f"missing required evidence file: {path}")
    return path.read_text(encoding="utf-8", errors=errors)


def sha256_file(path: Path) -> str:
    require(not path.is_symlink(), f"refusing symlink as evidence file: {path}")
    require(path.exists() and path.is_file(), f"missing required file: {path}")
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_json(path: Path) -> dict[str, Any]:
    raw = read_text_file(path)
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise VerificationError(f"invalid JSON in {path}: {exc}") from exc
    require(isinstance(data, dict), f"expected JSON object in {path}")
    return data


def read_properties(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in read_text_file(path).splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def extract_android_config_from_xml(xml_path: Path) -> dict[str, Any]:
    xml_text = read_text_file(xml_path)
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise VerificationError(f"invalid XML in {xml_path}: {exc}") from exc
    for node in root.iter("node"):
        text = node.attrib.get("text", "")
        if '"sakamoto-config-v1"' in text:
            try:
                doc = json.loads(text)
            except json.JSONDecodeError as exc:
                raise VerificationError(f"invalid sakamoto-config-v1 JSON in {xml_path}: {exc}") from exc
            require(isinstance(doc, dict), "Android XML export did not contain a JSON object")
            return doc
    raise VerificationError(f"sakamoto-config-v1 JSON payload not found in {xml_path}")


def verify_host_artifact(s339_dir: Path) -> dict[str, Any]:
    host_dir = s339_dir / "product-vpp-host"
    props = read_properties(host_dir / "product-vpp-artifact.properties")
    plugin_path = host_dir / "lib" / "vpp_plugins" / "product_core_plugin.so"
    actual_plugin_sha = sha256_file(plugin_path)
    recorded_plugin_sha = props.get("product.plugin.sha256", "")
    require(
        bool(recorded_plugin_sha) and actual_plugin_sha == recorded_plugin_sha,
        f"host plugin sha256 mismatch: actual={actual_plugin_sha} recorded={recorded_plugin_sha}",
    )
    host_core_path = host_dir / "bin" / "sakamoto-product-core-host"
    actual_host_core_sha = sha256_file(host_core_path)
    recorded_host_core_sha = props.get("rust.core.sha256", "")
    require(
        bool(recorded_host_core_sha) and actual_host_core_sha == recorded_host_core_sha,
        f"host core sha256 mismatch: actual={actual_host_core_sha} recorded={recorded_host_core_sha}",
    )
    require(
        props.get("product.host.evidence", "").upper() == "OFF",
        f"host release artifact must have product.host.evidence=OFF, got {props.get('product.host.evidence')!r}",
    )
    require(
        props.get("rust.core.profile", "") == "release",
        f"host release artifact must have rust.core.profile=release, got {props.get('rust.core.profile')!r}",
    )
    require(
        props.get("product.abi.version", "") == "7",
        f"host release artifact must have product.abi.version=7, got {props.get('product.abi.version')!r}",
    )
    return {
        "plugin_path": str(plugin_path),
        "plugin_sha256": actual_plugin_sha,
        "rust_core_path": str(host_core_path),
        "rust_core_sha256": actual_host_core_sha,
        "vpp_revision": props.get("vpp.revision", ""),
        "product_api_identity": props.get("product.api.identity", ""),
        "vpp_source_tree_sha256": props.get("vpp.source.tree.sha256", ""),
    }


def verify_linux_debs_and_logs(
    s339_dir: Path,
    s334_dir: Path,
    joint_checks: dict[str, Any],
    host_plugin_sha: str,
    host_core_sha: str,
) -> dict[str, Any]:
    deb_dir = s339_dir / "deb"
    logs_dir = deb_dir / "logs"
    distros_data = joint_checks.get("distros")
    require(isinstance(distros_data, dict), "joint-checks.json missing 'distros' object")

    android_json_path = s339_dir / "android-exported-rules.json"
    android_json_sha = sha256_file(android_json_path)
    require(
        android_json_sha == joint_checks.get("android_export_sha256"),
        "android-exported-rules.json sha256 does not match joint-checks.json",
    )
    android_doc = load_json(android_json_path)
    require(android_doc.get("format") == "sakamoto-config-v1", "unexpected Android export format")
    require(len(android_doc.get("rules", [])) == 4, "expected 4 rules in Android export")
    require(
        tuple(l.get("name") for l in android_doc.get("lists", [])) == EXPECTED_ANDROID_LIST_NAMES,
        f"unexpected Android domain lists: {android_doc.get('lists')}",
    )

    verified_distros: dict[str, Any] = {}
    for distro in REQUIRED_DISTROS:
        new_deb = deb_dir / f"sakamoto-firewall_0.1.0+{distro}_amd64.deb"
        old_deb = s334_dir / f"sakamoto-firewall_0.1.0+{distro}_amd64.deb"
        new_deb_sha = sha256_file(new_deb)
        old_deb_sha = sha256_file(old_deb)
        require(new_deb_sha != old_deb_sha, f"{distro}: refreshed DEB hash identical to old baseline DEB")

        acc_log = logs_dir / f"verify-{distro}.log"
        acc_text = read_text_file(acc_log, errors="replace")
        for required_marker in (
            "[PASS] apt-get install .deb succeeded",
            "[PASS] ldd zero missing libraries for all binaries and plugin",
            "[PASS] systemd-analyze verify sakamoto-control.service",
            "[PASS] root socket and per-UID non-root socket permissions verified",
            "[PASS] non-root UDS start, rules.import, and observations.activity_page succeeded",
            "[PASS] non-root /usr/bin/sakamoto-ui-linux ran cleanly under xvfb-run",
            "[PASS] background firewall remained running after UI exit (ADR-0002)",
            "[PASS] NFQUEUE hooks verified zero residue after stop",
            "[PASS] upgrade preserved /etc/default/sakamoto and /var/lib/sakamoto state",
            "[PASS] dpkg --purge cleanly removed all conffiles and state",
            "=== ALL CONTAINER ACCEPTANCE CHECKS PASSED ON ",
        ):
            require(required_marker in acc_text, f"{distro}: container acceptance log missing {required_marker!r}")

        d = distros_data.get(distro)
        require(isinstance(d, dict) and d.get("status") == "PASS", f"{distro}: joint check status not PASS")

        # Joint Check A: Populated SQLite + rules in-place upgrade
        ca = d.get("joint_check_a_upgrade")
        require(isinstance(ca, dict) and ca.get("status") == "PASS", f"{distro}: Joint Check A not PASS")
        require(ca.get("old_deb_sha256") == old_deb_sha, f"{distro}: old_deb_sha256 mismatch")
        require(ca.get("new_deb_sha256") == new_deb_sha, f"{distro}: new_deb_sha256 mismatch")
        require(ca.get("plugin_upgraded") is True, f"{distro}: plugin_upgraded must be True")
        require(
            ca.get("old_plugin_sha256") != ca.get("new_plugin_sha256"),
            f"{distro}: old and new plugin sha256 must differ",
        )
        require(
            ca.get("new_plugin_sha256") == host_plugin_sha,
            f"{distro}: upgraded plugin sha256 does not match rebuilt host artifact",
        )
        require(
            bool(ca.get("old_host_sha256")) and ca.get("old_host_sha256") != ca.get("new_host_sha256"),
            f"{distro}: old and new host core sha256 must differ",
        )
        require(
            ca.get("new_host_sha256") == host_core_sha,
            f"{distro}: upgraded host core sha256 does not match rebuilt host artifact",
        )
        require(ca.get("conffile_sentinel_preserved") is True, f"{distro}: conffile sentinel not preserved")
        require(require_int(ca.get("sqlite_bytes"), f"{distro}.sqlite_bytes") > 0, f"{distro}: sqlite_bytes must be > 0")
        require(
            ca.get("sqlite_sha256_preserved_across_dpkg") is True,
            f"{distro}: overall.sqlite3 not preserved byte-for-byte across dpkg upgrade",
        )
        require(
            ca.get("rules_conf_sha256_preserved_across_dpkg") is True,
            f"{distro}: rules.conf not preserved byte-for-byte across dpkg upgrade",
        )
        require(require_int(ca.get("pre_upgrade_allow_udp_echoed"), f"{distro}.pre_upgrade_allow_udp_echoed") >= 3, f"{distro}: pre-upgrade UDP allows < 3")
        require(require_int(ca.get("pre_upgrade_allow_tcp_echoed"), f"{distro}.pre_upgrade_allow_tcp_echoed") >= 1, f"{distro}: pre-upgrade TCP allows < 1")
        require(require_int(ca.get("pre_upgrade_deny_udp_leaks"), f"{distro}.pre_upgrade_deny_udp_leaks") == 0, f"{distro}: pre-upgrade deny leaks != 0")
        require(require_int(ca.get("pre_upgrade_logical_hits"), f"{distro}.pre_upgrade_logical_hits") >= 1, f"{distro}: pre-upgrade logical_hits < 1")
        require(require_int(ca.get("pre_upgrade_actual_drops"), f"{distro}.pre_upgrade_actual_drops") >= 1, f"{distro}: pre-upgrade actual_drops < 1")
        pre_total = require_int(ca.get("pre_upgrade_activity_total"), f"{distro}.pre_upgrade_activity_total")
        post_total = require_int(ca.get("post_upgrade_activity_total"), f"{distro}.post_upgrade_activity_total")
        require(pre_total >= 1 and post_total == pre_total, f"{distro}: activity total mismatch {pre_total}->{post_total}")
        require(ca.get("activity_items_identical") is True, f"{distro}: activity items differed across upgrade")
        pre_dns_total = require_int(ca.get("pre_upgrade_dns_total"), f"{distro}.pre_upgrade_dns_total")
        post_dns_total = require_int(ca.get("post_upgrade_dns_total"), f"{distro}.post_upgrade_dns_total")
        require(pre_dns_total >= 1 and post_dns_total == pre_dns_total, f"{distro}: dns total mismatch {pre_dns_total}->{post_dns_total}")
        require(ca.get("dns_items_identical") is True, f"{distro}: dns activity items differed across upgrade")
        require(require_int(ca.get("post_upgrade_persistent_accepted"), f"{distro}.post_upgrade_persistent_accepted") >= 1, f"{distro}: persistent accepted < 1")
        require(require_int(ca.get("post_upgrade_persistent_packets"), f"{distro}.post_upgrade_persistent_packets") >= 1, f"{distro}: persistent packets < 1")
        require(require_int(ca.get("post_upgrade_persistent_blocked_packets"), f"{distro}.post_upgrade_persistent_blocked_packets") >= 3, f"{distro}: persistent blocked < 3")
        require(
            ca.get("custom_deny_rule_attribution_preserved") is True,
            f"{distro}: custom deny rule attribution lost after upgrade",
        )
        require(ca.get("post_upgrade_ui_xvfb_clean") is True, f"{distro}: post-upgrade NSH UI check failed")
        require(require_int(ca.get("post_upgrade_enforced_deny_udp_leaks"), f"{distro}.post_upgrade_enforced_deny_udp_leaks") == 0, f"{distro}: post-upgrade deny leaks != 0")
        require(ca.get("post_upgrade_nfqueue_verify_clean") is True, f"{distro}: NFQUEUE verify-clean failed")

        # Joint Check B: Cross-platform Android -> Linux rule JSON portability
        cb = d.get("joint_check_b_portability")
        require(isinstance(cb, dict) and cb.get("status") == "PASS", f"{distro}: Joint Check B not PASS")
        require(cb.get("android_source_format") == "sakamoto-config-v1", f"{distro}: wrong portability format")
        expected_list_entries = sum(len(lst.get("entries", [])) for lst in android_doc["lists"])
        require(
            require_int(cb.get("android_rules_count"), f"{distro}.android_rules_count") == len(android_doc["rules"]),
            f"{distro}: rule count mismatch",
        )
        require(
            require_int(cb.get("android_lists_count"), f"{distro}.android_lists_count") == len(android_doc["lists"]),
            f"{distro}: list count mismatch",
        )
        list_entries_total = require_int(cb.get("android_list_entries_total"), f"{distro}.android_list_entries_total")
        require(
            list_entries_total == expected_list_entries,
            f"{distro}: list entry count mismatch {list_entries_total} != {expected_list_entries}",
        )
        require(require_int(cb.get("linux_active_revision"), f"{distro}.linux_active_revision") > 0, f"{distro}: linux active_revision <= 0")
        require(require_int(cb.get("linux_policy_effective_rules"), f"{distro}.linux_policy_effective_rules") >= 1, f"{distro}: no effective rules compiled")
        require(require_int(cb.get("roundtrip_rules_count"), f"{distro}.roundtrip_rules_count") == 4, f"{distro}: roundtrip rules count != 4")
        require(cb.get("roundtrip_rules_lossless") is True, f"{distro}: roundtrip rules not lossless")
        require(cb.get("roundtrip_lists_identical") is True, f"{distro}: roundtrip lists not identical")
        require(
            require_int(cb.get("augmented_linux_rules_count"), f"{distro}.augmented_linux_rules_count") == 5
            and require_int(cb.get("augmented_active_revision"), f"{distro}.augmented_active_revision")
            > require_int(cb.get("linux_active_revision"), f"{distro}.linux_active_revision"),
            f"{distro}: augmented Linux rule import/re-export failed",
        )

        verified_distros[distro] = {
            "os_pretty_name": d.get("os_pretty_name", distro),
            "old_deb_sha256": old_deb_sha,
            "new_deb_sha256": new_deb_sha,
            "sqlite_bytes": ca["sqlite_bytes"],
            "activity_total": post_total,
            "dns_activity_total": post_dns_total,
            "portability_rules_roundtrip": cb["roundtrip_rules_count"],
            "portability_list_entries": cb["android_list_entries_total"],
        }

    return {
        "android_export_sha256": android_json_sha,
        "android_doc": android_doc,
        "distros": verified_distros,
    }


def verify_android_s59_and_attestation(
    s59_dir: Path,
    joint_checks: dict[str, Any],
    android_doc: dict[str, Any],
) -> dict[str, Any]:
    rc_apk = s59_dir / "rc" / "sakamoto-runtime-release-candidate.apk"
    final_apk = s59_dir / "final-release" / "sakamoto-runtime-release.apk"
    rc_apk_sha = sha256_file(rc_apk)
    final_apk_sha = sha256_file(final_apk)

    # Confirm Android export JSON matches retained Pixel 6a Tab 4 XML verbatim.
    xml_doc = extract_android_config_from_xml(s59_dir / "pixel6a-acceptance" / "root-tab4-export.xml")
    require(xml_doc == android_doc, "android-exported-rules.json differs from retained root-tab4-export.xml")

    # Signature, release symbol hygiene, and negative security evidence.
    for sig_rel in ("rc/apksigner-verify.txt", "final-release/apksigner-verify.txt"):
        sig_text = read_text_file(s59_dir / sig_rel, errors="replace")
        require(
            "Verifies" in sig_text and "Verified using v3 scheme (APK Signature Scheme v3): true" in sig_text,
            f"{sig_rel} verification failed",
        )
    rel_sym_plugin = s59_dir / "release-symbols" / "libproduct_core_plugin.so"
    rel_sym_sha = sha256_file(rel_sym_plugin)
    rel_sym_bytes = rel_sym_plugin.read_bytes()
    for forbidden in (b"SAKAMOTO_TEST_FAULT", b"DebugControlActivity"):
        require(forbidden not in rel_sym_bytes, f"forbidden test marker {forbidden!r} found in {rel_sym_plugin}")
    neg_dbg_text = read_text_file(s59_dir / "pixel6a-acceptance" / "neg-debug-activity.txt", errors="replace")
    neg_runas_text = read_text_file(s59_dir / "pixel6a-acceptance" / "neg-run-as.txt", errors="replace")
    require("does not exist" in neg_dbg_text, "neg-debug-activity.txt missing rejection proof")
    require("package not debuggable" in neg_runas_text, "neg-run-as.txt missing rejection proof")

    # S59 Pixel 6a acceptance JSON.
    acc = load_json(s59_dir / "pixel6a-acceptance" / "acceptance-result.json")
    require(acc.get("status") == "PASS", "S59 acceptance-result.json status is not PASS")
    checks = acc.get("checks")
    require(isinstance(checks, dict), "S59 acceptance-result.json missing 'checks' object")
    apk_meta = checks.get("apk", {})
    require(
        apk_meta.get("local_sha256") == rc_apk_sha and apk_meta.get("device_sha256") == rc_apk_sha,
        "S59 APK sha256 mismatch between local file and acceptance-result.json",
    )
    upg = checks.get("upgrade_preservation", {})
    require(upg.get("hashes_identical") is True, "S59 upgrade_preservation.hashes_identical not True")
    require("u:r:ksu:s0" in str(upg.get("kernelsu_preserved", "")), "S59 KernelSU context missing")

    neg = checks.get("negative_security", {})
    require(neg.get("debug_activity_rejected") is True, "S59 debug_activity_rejected not True")
    require(neg.get("run_as_rejected") is True, "S59 run_as_rejected not True")

    for mode_key in ("root_mode", "vpn_mode"):
        m = checks.get(mode_key)
        require(isinstance(m, dict), f"S59 missing {mode_key}")
        ta = m.get("traffic_and_activity")
        require(isinstance(ta, dict), f"S59 {mode_key} missing traffic_and_activity")
        require(require_int(ta.get("http_allow_peer_count"), f"s59.{mode_key}.http_allow_peer_count") >= 1, f"S59 {mode_key} http_allow_peer_count < 1")
        require(require_int(ta.get("http_domain_leaks"), f"s59.{mode_key}.http_domain_leaks") == 0, f"S59 {mode_key} http_domain_leaks != 0")
        require(require_int(ta.get("http_port_leaks"), f"s59.{mode_key}.http_port_leaks") == 0, f"S59 {mode_key} http_port_leaks != 0")
        require(require_int(ta.get("dns_allow_peer_count"), f"s59.{mode_key}.dns_allow_peer_count") >= 1, f"S59 {mode_key} dns_allow_peer_count < 1")
        dns_blk_hdr = (ta.get("dns_block") or {}).get("header") or {}
        require(require_int(dns_blk_hdr.get("rcode"), f"s59.{mode_key}.dns_block.rcode") == 5, f"S59 {mode_key} dns_block rcode != 5")
        require(require_int(ta.get("dns_block_leaks"), f"s59.{mode_key}.dns_block_leaks") == 0, f"S59 {mode_key} dns_block_leaks != 0")
        require(require_int((ta.get("sqlite") or {}).get("denied_domain_conns_flipped"), f"s59.{mode_key}.sqlite.flipped") == 0, f"S59 {mode_key} sqlite flipped != 0")
        require(
            require_int((m.get("post_stop_sqlite_audit") or {}).get("denied_domain_conns_flipped"), f"s59.{mode_key}.post_stop.flipped") == 0,
            f"S59 {mode_key} post-stop sqlite flipped != 0",
        )
        require(require_int(m.get("residual_iptables_chains_after_stop"), f"s59.{mode_key}.residual_iptables") == 0, f"S59 {mode_key} residual iptables != 0")

    ui_kill = checks["root_mode"].get("adr0002_ui_kill", {})
    require(
        ui_kill.get("enforced_while_ui_dead") is True
        and require_int(ui_kill.get("runtime_pid_unchanged"), "s59.runtime_pid") > 0
        and require_int(ui_kill.get("vpp_pid_unchanged"), "s59.vpp_pid") > 0,
        "S59 ADR-0002 UI kill survival assertion failed",
    )
    require(checks["vpn_mode"].get("rules_preserved_on_switch") is True, "S59 VPN switch did not preserve rules")
    require(checks["vpn_mode"].get("residual_tun_interfaces_after_stop") == [], "S59 VPN residual tun interfaces")

    leak_audit = checks.get("cumulative_leak_audit", {})
    require(
        require_int(leak_audit.get("http_allow_unexpected"), "s59.http_allow_unexpected") == 0
        and require_int(leak_audit.get("http_block_total"), "s59.http_block_total") == 0
        and require_int(leak_audit.get("dns_blocked_leaks"), "s59.dns_blocked_leaks") == 0,
        f"S59 cumulative_leak_audit non-zero: {leak_audit}",
    )
    rest = checks.get("restoration", {})
    require(rest.get("files_restored_byte_for_byte") is True, "S59 restoration failed")
    final_may_be_active = rest.get("final_may_be_active")
    require(
        rest.get("final_state") == "stopped"
        and (final_may_be_active is False or final_may_be_active == "false")
        and require_int(rest.get("residual_iptables_chains"), "s59.final_residual_iptables") == 0
        and rest.get("residual_tun_interfaces") == [],
        "S59 final device state not clean stopped",
    )

    # Core regression Pixel 6a result.
    core_candidates = sorted((s59_dir / "core-regression").glob("device.*/device-result.json"))
    require(bool(core_candidates), "S59 core-regression device-result.json missing")
    core_dev = load_json(core_candidates[-1])
    require(core_dev.get("status") == "PASS", "S59 core-regression Pixel 6a status not PASS")
    require(
        core_dev.get("restoration", {}).get("original_bytes_unchanged") is True,
        "S59 core-regression restoration failed",
    )
    core_runs = core_dev.get("runs", [])
    core_profiles = {r.get("profile") for r in core_runs}
    require(core_profiles == {"root", "vpn"}, f"S59 core-regression expected root+vpn profiles, got {core_profiles}")
    for run in core_runs:
        for flag in (
            "ui_current_names_recognition",
            "normal_recent_flow_blocked_dns",
            "ui_live_and_saved_history",
            "page_close_runtime_continues",
            "stopped_sqlite_unchanged",
            "host_saved_equivalent",
        ):
            require(run.get(flag) is True, f"S59 core-regression run {run.get('profile')} flag {flag} not True")

    # Live read-only Pixel 6a ADB attestation from joint-checks.json.
    att = joint_checks.get("pixel6a_readonly_attestation")
    require(isinstance(att, dict) and att.get("status") == "PASS", "Pixel 6a read-only attestation not PASS")
    require(att.get("adb_state") == "device", f"Pixel 6a adb_state != device: {att.get('adb_state')}")
    require(att.get("installed_apk_sha256") == rc_apk_sha, "Pixel 6a installed APK differs from S59 RC APK")
    snap = att.get("runtime_snapshot", {})
    require(
        snap.get("state") == "stopped" and snap.get("mayBeActive") == "false",
        f"Pixel 6a runtime snapshot not clean stopped: {snap}",
    )
    require(require_int(att.get("residual_iptables_chains"), "pixel.residual_iptables") == 0, "Pixel 6a residual iptables != 0")
    require(att.get("residual_tun_interfaces") == [], "Pixel 6a residual tun interfaces non-empty")
    require("u:r:ksu:s0" in str(att.get("kernelsu_id", "")), "Pixel 6a KernelSU id missing u:r:ksu:s0")
    restored_hashes = rest.get("restored_hashes")
    upg_hashes = upg.get("hashes")
    require(isinstance(restored_hashes, dict) and bool(restored_hashes), "S59 restoration.restored_hashes missing or empty")
    require(isinstance(upg_hashes, dict) and restored_hashes == upg_hashes, "S59 restored_hashes != upgrade_preservation.hashes")
    att_hashes = att.get("restored_data_hashes", {})
    require(
        att_hashes == restored_hashes,
        f"Pixel 6a restored data hashes mismatch: {att_hashes} != {restored_hashes}",
    )

    return {
        "rc_apk_sha256": rc_apk_sha,
        "final_release_apk_sha256": final_apk_sha,
        "release_symbols_plugin_sha256": rel_sym_sha,
        "pixel6a_serial": att.get("serial"),
        "root_generation": checks["root_mode"].get("generation"),
        "vpn_generation": checks["vpn_mode"].get("generation"),
        "core_regression_generations": [r.get("generation") for r in core_dev.get("runs", [])],
        "snapshot_generation": snap.get("generation"),
    }


def verify_all(s339_dir: Path, s59_dir: Path, s334_dir: Path) -> dict[str, Any]:
    joint_checks = load_json(s339_dir / "joint-checks.json")
    require(joint_checks.get("status") == "PASS", "joint-checks.json top-level status not PASS")
    host = verify_host_artifact(s339_dir)
    linux = verify_linux_debs_and_logs(s339_dir, s334_dir, joint_checks, host["plugin_sha256"], host["rust_core_sha256"])
    android = verify_android_s59_and_attestation(s59_dir, joint_checks, linux["android_doc"])
    return {
        "schema": "sakamoto-s339-joint-verification/v1",
        "verified_at_utc": datetime.now(timezone.utc).isoformat(),
        "status": "PASS",
        "source_commit": joint_checks.get("source_commit"),
        "host_artifact": host,
        "linux_joint_checks": {
            "android_export_sha256": linux["android_export_sha256"],
            "distros": linux["distros"],
        },
        "android_release_and_attestation": android,
    }


def _build_synthetic_fixture(base: Path) -> tuple[Path, Path, Path]:
    s339 = base / "s339"
    s59 = base / "s59"
    s334 = base / "s334"
    for p in (
        s339 / "product-vpp-host" / "bin",
        s339 / "product-vpp-host" / "lib" / "vpp_plugins",
        s339 / "deb" / "logs",
        s334,
        s59 / "rc",
        s59 / "final-release",
        s59 / "release-symbols",
        s59 / "pixel6a-acceptance",
        s59 / "core-regression" / "device.synthetic",
    ):
        p.mkdir(parents=True, exist_ok=True)

    plugin_file = s339 / "product-vpp-host" / "lib" / "vpp_plugins" / "product_core_plugin.so"
    plugin_file.write_bytes(b"synthetic-new-plugin-6a901f72")
    plugin_sha = sha256_file(plugin_file)
    host_bin = s339 / "product-vpp-host" / "bin" / "sakamoto-product-core-host"
    host_bin.write_bytes(b"synthetic-new-host-core-6a901f72")
    host_core_sha = sha256_file(host_bin)
    (s339 / "product-vpp-host" / "product-vpp-artifact.properties").write_text(
        f"product.plugin.sha256={plugin_sha}\n"
        f"product.host.evidence=OFF\n"
        f"rust.core.profile=release\n"
        f"product.abi.version=7\n"
        f"rust.core.sha256={host_core_sha}\n"
        f"vpp.revision=9258530f\n",
        encoding="utf-8",
    )

    android_doc = {
        "format": "sakamoto-config-v1",
        "rules": [
            {"name": f"r{i}", "source": "sakamoto-standard-v1", "definition": f"0 0 1000 4294967295 4294967295 {i} {i} 0 3 2 * * 0 65535 0 65535"}
            for i in range(4)
        ],
        "groups": [],
        "edges": [],
        "bindings": [],
        "lists": [
            {"name": "sakamoto-ads-v1", "source": "sakamoto-standard-v1", "syntax": "domain", "entries": ["ads.example.com"]},
            {"name": "sakamoto-trackers-v1", "source": "sakamoto-standard-v1", "syntax": "domain", "entries": ["trk.example.com"]},
        ],
    }
    android_json_path = s339 / "android-exported-rules.json"
    android_json_path.write_text(json.dumps(android_doc), encoding="utf-8")
    android_json_sha = sha256_file(android_json_path)

    xml_root = ET.Element("hierarchy")
    ET.SubElement(xml_root, "node", {"text": json.dumps(android_doc)})
    (s59 / "pixel6a-acceptance" / "root-tab4-export.xml").write_text(
        ET.tostring(xml_root, encoding="unicode"), encoding="utf-8"
    )

    rc_apk = s59 / "rc" / "sakamoto-runtime-release-candidate.apk"
    rc_apk.write_bytes(b"synthetic-rc-apk")
    rc_sha = sha256_file(rc_apk)
    (s59 / "final-release" / "sakamoto-runtime-release.apk").write_bytes(b"synthetic-final-apk")

    (s59 / "release-symbols" / "libproduct_core_plugin.so").write_bytes(b"synthetic-release-symbols-elf")
    (s59 / "pixel6a-acceptance" / "neg-debug-activity.txt").write_text(
        "Error: Activity class {...DebugControlActivity} does not exist.\n", encoding="utf-8"
    )
    (s59 / "pixel6a-acceptance" / "neg-run-as.txt").write_text(
        "run-as: package not debuggable: com.sakamoto.snort.androidruntime\n", encoding="utf-8"
    )
    for sig in ("rc/apksigner-verify.txt", "final-release/apksigner-verify.txt"):
        (s59 / sig).write_text("Verifies\nVerified using v3 scheme (APK Signature Scheme v3): true\n", encoding="utf-8")

    before_hashes = {"/data/overall.sqlite3": "aaa", "/data/rules.conf": "bbb"}
    acc = {
        "status": "PASS",
        "checks": {
            "apk": {"local_sha256": rc_sha, "device_sha256": rc_sha},
            "upgrade_preservation": {"hashes_identical": True, "kernelsu_preserved": "u:r:ksu:s0", "hashes": before_hashes},
            "negative_security": {"debug_activity_rejected": True, "run_as_rejected": True},
            "root_mode": {
                "generation": 100,
                "traffic_and_activity": {
                    "http_allow_peer_count": 1,
                    "http_domain_leaks": 0,
                    "http_port_leaks": 0,
                    "dns_allow_peer_count": 1,
                    "dns_block": {"header": {"rcode": 5}},
                    "dns_block_leaks": 0,
                    "sqlite": {"denied_domain_conns_flipped": 0},
                },
                "post_stop_sqlite_audit": {"denied_domain_conns_flipped": 0},
                "residual_iptables_chains_after_stop": 0,
                "adr0002_ui_kill": {"enforced_while_ui_dead": True, "runtime_pid_unchanged": 11, "vpp_pid_unchanged": 12},
            },
            "vpn_mode": {
                "generation": 101,
                "rules_preserved_on_switch": True,
                "traffic_and_activity": {
                    "http_allow_peer_count": 1,
                    "http_domain_leaks": 0,
                    "http_port_leaks": 0,
                    "dns_allow_peer_count": 1,
                    "dns_block": {"header": {"rcode": 5}},
                    "dns_block_leaks": 0,
                    "sqlite": {"denied_domain_conns_flipped": 0},
                },
                "post_stop_sqlite_audit": {"denied_domain_conns_flipped": 0},
                "residual_iptables_chains_after_stop": 0,
                "residual_tun_interfaces_after_stop": [],
            },
            "cumulative_leak_audit": {"http_allow_unexpected": 0, "http_block_total": 0, "dns_blocked_leaks": 0},
            "restoration": {
                "files_restored_byte_for_byte": True,
                "restored_hashes": before_hashes,
                "final_state": "stopped",
                "final_may_be_active": "false",
                "residual_iptables_chains": 0,
                "residual_tun_interfaces": [],
            },
        },
    }
    (s59 / "pixel6a-acceptance" / "acceptance-result.json").write_text(json.dumps(acc), encoding="utf-8")
    (s59 / "core-regression" / "device.synthetic" / "device-result.json").write_text(
        json.dumps({
            "status": "PASS",
            "runs": [
                {
                    "profile": "root",
                    "generation": 98,
                    "ui_current_names_recognition": True,
                    "normal_recent_flow_blocked_dns": True,
                    "ui_live_and_saved_history": True,
                    "page_close_runtime_continues": True,
                    "stopped_sqlite_unchanged": True,
                    "host_saved_equivalent": True,
                },
                {
                    "profile": "vpn",
                    "generation": 99,
                    "ui_current_names_recognition": True,
                    "normal_recent_flow_blocked_dns": True,
                    "ui_live_and_saved_history": True,
                    "page_close_runtime_continues": True,
                    "stopped_sqlite_unchanged": True,
                    "host_saved_equivalent": True,
                },
            ],
            "restoration": {"original_bytes_unchanged": True},
        }),
        encoding="utf-8",
    )

    acc_log_body = "\n".join([
        "[PASS] apt-get install .deb succeeded",
        "[PASS] ldd zero missing libraries for all binaries and plugin",
        "[PASS] systemd-analyze verify sakamoto-control.service",
        "[PASS] root socket and per-UID non-root socket permissions verified",
        "[PASS] non-root UDS start, rules.import, and observations.activity_page succeeded",
        "[PASS] non-root /usr/bin/sakamoto-ui-linux ran cleanly under xvfb-run",
        "[PASS] background firewall remained running after UI exit (ADR-0002)",
        "[PASS] NFQUEUE hooks verified zero residue after stop",
        "[PASS] upgrade preserved /etc/default/sakamoto and /var/lib/sakamoto state",
        "[PASS] dpkg --purge cleanly removed all conffiles and state",
        "=== ALL CONTAINER ACCEPTANCE CHECKS PASSED ON Synthetic ===",
    ])

    distros: dict[str, Any] = {}
    for distro in REQUIRED_DISTROS:
        old_deb = s334 / f"sakamoto-firewall_0.1.0+{distro}_amd64.deb"
        new_deb = s339 / "deb" / f"sakamoto-firewall_0.1.0+{distro}_amd64.deb"
        old_deb.write_bytes(f"old-{distro}".encode())
        new_deb.write_bytes(f"new-{distro}".encode())
        (s339 / "deb" / "logs" / f"verify-{distro}.log").write_text(acc_log_body, encoding="utf-8")
        distros[distro] = {
            "status": "PASS",
            "os_pretty_name": distro,
            "joint_check_a_upgrade": {
                "status": "PASS",
                "old_deb_sha256": sha256_file(old_deb),
                "new_deb_sha256": sha256_file(new_deb),
                "old_plugin_sha256": "0" * 64,
                "new_plugin_sha256": plugin_sha,
                "old_host_sha256": "1" * 64,
                "new_host_sha256": host_core_sha,
                "plugin_upgraded": True,
                "conffile_sentinel_preserved": True,
                "sqlite_bytes": 4096,
                "sqlite_sha256_preserved_across_dpkg": True,
                "rules_conf_sha256_preserved_across_dpkg": True,
                "pre_upgrade_allow_udp_echoed": 3,
                "pre_upgrade_allow_tcp_echoed": 1,
                "pre_upgrade_deny_udp_leaks": 0,
                "pre_upgrade_logical_hits": 3,
                "pre_upgrade_actual_drops": 3,
                "pre_upgrade_activity_total": 4,
                "post_upgrade_activity_total": 4,
                "activity_items_identical": True,
                "pre_upgrade_dns_total": 1,
                "post_upgrade_dns_total": 1,
                "dns_items_identical": True,
                "post_upgrade_persistent_accepted": 4,
                "post_upgrade_persistent_packets": 7,
                "post_upgrade_persistent_blocked_packets": 3,
                "custom_deny_rule_attribution_preserved": True,
                "post_upgrade_ui_xvfb_clean": True,
                "post_upgrade_enforced_deny_udp_leaks": 0,
                "post_upgrade_nfqueue_verify_clean": True,
            },
            "joint_check_b_portability": {
                "status": "PASS",
                "android_source_format": "sakamoto-config-v1",
                "android_rules_count": 4,
                "android_lists_count": 2,
                "android_list_entries_total": 2,
                "linux_active_revision": 2,
                "linux_policy_effective_rules": 1,
                "roundtrip_rules_count": 4,
                "roundtrip_rules_lossless": True,
                "roundtrip_lists_identical": True,
                "augmented_linux_rules_count": 5,
                "augmented_active_revision": 3,
            },
        }

    joint_checks = {
        "status": "PASS",
        "source_commit": "6a901f7205ee143b9efbaee67523a0b9a3a86d98",
        "android_export_sha256": android_json_sha,
        "pixel6a_readonly_attestation": {
            "status": "PASS",
            "serial": "SYNTHETIC",
            "adb_state": "device",
            "installed_apk_sha256": rc_sha,
            "runtime_snapshot": {"state": "stopped", "mayBeActive": "false", "generation": "101"},
            "residual_iptables_chains": 0,
            "residual_tun_interfaces": [],
            "kernelsu_id": "uid=0(root) context=u:r:ksu:s0",
            "restored_data_hashes": before_hashes,
        },
        "distros": distros,
    }
    (s339 / "joint-checks.json").write_text(json.dumps(joint_checks), encoding="utf-8")
    return s339, s59, s334


def _expect_fail(label: str, s339: Path, s59: Path, s334: Path) -> None:
    try:
        verify_all(s339, s59, s334)
    except VerificationError:
        return
    raise AssertionError(f"self-test mutation {label} unexpectedly passed!")


def run_self_test() -> None:
    with tempfile.TemporaryDirectory(prefix="s339-verifier-selftest-") as td:
        base = Path(td)
        s339, s59, s334 = _build_synthetic_fixture(base)
        baseline = verify_all(s339, s59, s334)
        require(baseline["status"] == "PASS", "baseline synthetic fixture must pass")

        jc_path = s339 / "joint-checks.json"
        orig_jc = load_json(jc_path)

        mutations: list[tuple[str, Any]] = [
            ("plugin_sha_mismatch", lambda d: d["distros"]["debian13"]["joint_check_a_upgrade"].update(new_plugin_sha256="f" * 64)),
            ("upgrade_activity_loss", lambda d: d["distros"]["ubuntu2604"]["joint_check_a_upgrade"].update(post_upgrade_activity_total=0)),
            ("post_upgrade_deny_leak", lambda d: d["distros"]["debian13"]["joint_check_a_upgrade"].update(post_upgrade_enforced_deny_udp_leaks=1)),
            ("portability_lossy", lambda d: d["distros"]["ubuntu2604"]["joint_check_b_portability"].update(roundtrip_rules_lossless=False)),
            ("pixel_not_stopped", lambda d: d["pixel6a_readonly_attestation"]["runtime_snapshot"].update(state="running")),
            ("pixel_hash_drift", lambda d: d["pixel6a_readonly_attestation"]["restored_data_hashes"].update({"/data/rules.conf": "tampered"})),
        ]
        for label, mutate in mutations:
            mutated = copy.deepcopy(orig_jc)
            mutate(mutated)
            jc_path.write_text(json.dumps(mutated), encoding="utf-8")
            _expect_fail(label, s339, s59, s334)
        jc_path.write_text(json.dumps(orig_jc), encoding="utf-8")

        # Fail-closed on S59 Android leak mutation and integer-0 final_may_be_active coercion.
        acc_path = s59 / "pixel6a-acceptance" / "acceptance-result.json"
        orig_acc = load_json(acc_path)
        bad_acc = copy.deepcopy(orig_acc)
        bad_acc["checks"]["cumulative_leak_audit"]["http_block_total"] = 1
        acc_path.write_text(json.dumps(bad_acc), encoding="utf-8")
        _expect_fail("s59_leak_mutation", s339, s59, s334)

        bad_acc2 = copy.deepcopy(orig_acc)
        bad_acc2["checks"]["restoration"]["final_may_be_active"] = 0
        acc_path.write_text(json.dumps(bad_acc2), encoding="utf-8")
        _expect_fail("s59_final_may_be_active_int_zero", s339, s59, s334)
        acc_path.write_text(json.dumps(orig_acc), encoding="utf-8")

        # Fail-closed on missing DEB and symlinked DEB.
        deb_file = s339 / "deb" / "sakamoto-firewall_0.1.0+debian13_amd64.deb"
        saved_bytes = deb_file.read_bytes()
        deb_file.unlink()
        _expect_fail("missing_deb", s339, s59, s334)

        outside = base / "outside-deb"
        outside.write_bytes(saved_bytes)
        deb_file.symlink_to(outside)
        _expect_fail("symlinked_deb", s339, s59, s334)
        deb_file.unlink()
        deb_file.write_bytes(saved_bytes)

        # Fail-closed on symlinked text witness (verify-debian13.log).
        log_file = s339 / "deb" / "logs" / "verify-debian13.log"
        saved_log = log_file.read_text(encoding="utf-8")
        outside_log = base / "outside-verify.log"
        outside_log.write_text(saved_log, encoding="utf-8")
        log_file.unlink()
        log_file.symlink_to(outside_log)
        _expect_fail("symlinked_text_witness", s339, s59, s334)
        log_file.unlink()
        log_file.write_text(saved_log, encoding="utf-8")

        # Fail-closed on tampered host binary (sakamoto-product-core-host).
        host_bin = s339 / "product-vpp-host" / "bin" / "sakamoto-product-core-host"
        saved_host_bin = host_bin.read_bytes()
        host_bin.write_bytes(b"tampered-host-core")
        _expect_fail("tampered_host_core_binary", s339, s59, s334)
        host_bin.write_bytes(saved_host_bin)

        # Fail-closed when host artifact enables product.host.evidence=ON.
        props_file = s339 / "product-vpp-host" / "product-vpp-artifact.properties"
        orig_props = props_file.read_text(encoding="utf-8")
        props_file.write_text(orig_props.replace("product.host.evidence=OFF", "product.host.evidence=ON"), encoding="utf-8")
        _expect_fail("host_evidence_on", s339, s59, s334)
        props_file.write_text(orig_props, encoding="utf-8")

    print("[PASS] s339_v1_joint_acceptance self-test passed (1 positive + 13 fail-closed negative cases)")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--s339-dir", type=Path, help="Path to s339-joint-acceptance output directory")
    parser.add_argument("--s59-dir", type=Path, help="Path to s59-android-release output directory")
    parser.add_argument("--s334-dir", type=Path, help="Path to s334-linux-deb baseline output directory")
    parser.add_argument("--output", type=Path, help="Optional path to write verification summary JSON")
    parser.add_argument("--self-test", action="store_true", help="Run fail-closed verifier self-tests")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        if not args.s339_dir:
            return 0

    if not (args.s339_dir and args.s59_dir and args.s334_dir):
        parser.error("--s339-dir, --s59-dir, and --s334-dir are required unless --self-test is used alone")

    result = verify_all(args.s339_dir.resolve(), args.s59_dir.resolve(), args.s334_dir.resolve())
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except VerificationError as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        raise SystemExit(1)
