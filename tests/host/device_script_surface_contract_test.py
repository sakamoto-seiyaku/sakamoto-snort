#!/usr/bin/env python3
"""Sub-second host static cross-check between device scripts, NSH UI, Android runtime, and UDS CLI.

Catches UI label renames, DebugControlActivity contract drift, RuntimeService/UDS
command mismatches, and CLI flag regressions in <1s on host without a device or
writing any __pycache__/.pyc files.
"""
from __future__ import annotations

import ast
import os
from pathlib import Path
import re
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
S59_SCRIPT = ROOT / "tests/device/s59-v1-release-acceptance.py"
S332_SCRIPT = ROOT / "tests/device/s332-debug-query.py"
S344_SCRIPT = ROOT / "tests/device/s344-control-ipc.py"
BUILD_DEBUG_APK = ROOT / "app/android-runtime/scripts/build-debug-apk.sh"
BUILD_RC_APK = ROOT / "app/android-runtime/scripts/build-release-candidate-apk.sh"
UI_SRC_DIR = ROOT / "crates/sakamoto-ui/src"
UI_ANDROID_SRC_DIR = ROOT / "crates/sakamoto-ui-android/src"
CONTROL_IPC_RULE_MODEL_DIR = ROOT / "crates/control-ipc/src/rule_model"
ANDROID_SRC_DIR = ROOT / "app/android-runtime/src"
DEBUG_ACTIVITY = (
    ANDROID_SRC_DIR
    / "debug/java/com/sakamoto/snort/androidruntime/DebugControlActivity.java"
)
RUNTIME_PROTOCOL = (
    ANDROID_SRC_DIR
    / "main/java/com/sakamoto/snort/androidruntime/RuntimeControlProtocol.java"
)
CONTROL_IPC_CLI = ROOT / "crates/control-ipc/src/cli.rs"

# Dynamic runtime-formatted UI strings awaited in s59 and the exact Rust source
# tokens/templates that produce them in crates/sakamoto-ui/src/.
S59_FORMATTED_STATUS_TOKENS: dict[str, tuple[str, ...]] = {
    "running · ok": ("running", " · "),
    "stopped ·": ("stopped", " · "),
    "正常 (backend=android, protocol=v1": ("正常 (backend={}, protocol=v{}",),
}

# Synthetic rule names created by s59 itself via fill_input_by_hint("规则名称", ...).
S59_TEST_CREATED_LITERALS = frozenset({"S59Block18082"})


def _read_tree(directory: Path, pattern: str) -> str:
    files = sorted(directory.rglob(pattern))
    if not files:
        raise AssertionError(f"no {pattern} files found under {directory}")
    return "\n".join(path.read_text(encoding="utf-8") for path in files)


def _call_name(call: ast.Call) -> str:
    fn = call.func
    if isinstance(fn, ast.Attribute):
        return fn.attr
    if isinstance(fn, ast.Name):
        return fn.id
    return ""


def _const_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _const_strings_from_expr(node: ast.AST, local_values: dict[str, set[str]]) -> set[str]:
    """Resolve direct string literals, ternary branches, tuples/lists, f-string prefixes, and simple locals."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return {node.value} if node.value else set()
    if isinstance(node, ast.IfExp):
        return _const_strings_from_expr(node.body, local_values) | _const_strings_from_expr(
            node.orelse, local_values
        )
    if isinstance(node, (ast.Tuple, ast.List)):
        found: set[str] = set()
        for elt in node.elts:
            found |= _const_strings_from_expr(elt, local_values)
        return found
    if isinstance(node, ast.JoinedStr):
        # Capture non-empty constant prefix of f-strings like f"编辑 #{ad_idx}".
        if node.values and isinstance(node.values[0], ast.Constant) and isinstance(node.values[0].value, str):
            prefix = node.values[0].value
            return {prefix} if prefix.strip() else set()
        return set()
    if isinstance(node, ast.Name):
        return set(local_values.get(node.id, ()))
    return set()


def _extract_s59_ui_surfaces(script_path: Path) -> tuple[set[str], set[str]]:
    """Extract literal, ternary, loop-variable, and f-string-prefix UI labels tapped/filled/awaited in s59 via AST."""
    tree = ast.parse(script_path.read_text(encoding="utf-8"), filename=str(script_path))
    exact_labels: set[str] = set()
    awaited_strings: set[str] = set()

    for func in ast.walk(tree):
        if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        local_values: dict[str, set[str]] = {}
        for sub in ast.walk(func):
            if isinstance(sub, ast.Assign) and len(sub.targets) == 1 and isinstance(sub.targets[0], ast.Name):
                vals = _const_strings_from_expr(sub.value, local_values)
                if vals:
                    local_values.setdefault(sub.targets[0].id, set()).update(vals)
            elif isinstance(sub, ast.For) and isinstance(sub.target, ast.Name):
                vals = _const_strings_from_expr(sub.iter, local_values)
                if vals:
                    local_values.setdefault(sub.target.id, set()).update(vals)

        for node in ast.walk(func):
            if not isinstance(node, ast.Call):
                continue
            name = _call_name(node)
            if name in {"tap_tab", "tap_text", "click_text_on_device"}:
                if node.args:
                    exact_labels |= _const_strings_from_expr(node.args[0], local_values)
            elif name == "fill_input_by_hint":
                if node.args:
                    exact_labels |= _const_strings_from_expr(node.args[0], local_values)
            elif name in {"find_clickable_center", "text_exists_on_device", "wait_text_on_device"}:
                for kw in node.keywords:
                    if kw.arg in {"text", "content_desc", "text_contains"}:
                        vals = _const_strings_from_expr(kw.value, local_values)
                        if kw.arg == "text_contains":
                            awaited_strings |= vals
                        else:
                            exact_labels |= vals

    return exact_labels, awaited_strings


def _extract_cli_commands_and_profiles(cli_src: str) -> tuple[set[str], set[str]]:
    """Extract supported subcommands and start profile names from crates/control-ipc/src/cli.rs."""
    commands = set(re.findall(r'\[\s*"([a-z][a-z0-9-]*)"(?:\s*,|\s*\])', cli_src))
    profiles = set(re.findall(r'"(root|vpn|linux_host)"\s*=>\s*RuntimeProfile::', cli_src))
    return commands, profiles


def _extract_rpc_invocations(script_path: Path, method_names: set[str]) -> tuple[set[str], set[str]]:
    """Extract UDS subcommands and start profiles passed to control_rpc/rpc helpers."""
    tree = ast.parse(script_path.read_text(encoding="utf-8"), filename=str(script_path))
    commands: set[str] = set()
    profiles: set[str] = set()

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node)
        if name in method_names and len(node.args) >= 2:
            cmd = _const_str(node.args[1])
            if cmd:
                commands.add(cmd)
                if cmd == "start" and len(node.args) >= 3:
                    profile = _const_str(node.args[2])
                    if profile:
                        profiles.add(profile)
        elif name == "command":
            # Catch direct outsider probe like self.command(..., "ping", ...)
            str_args = [_const_str(arg) for arg in node.args]
            if "--socket" in str_args:
                idx = str_args.index("--socket")
                if idx + 2 < len(str_args) and str_args[idx + 2]:
                    commands.add(str_args[idx + 2])

    return commands, profiles


def _extract_s332_debug_ui_and_intents(
    script_path: Path,
) -> tuple[set[str], set[str], set[str], set[str]]:
    """Extract DebugControlActivity buttons, intent extras, and RuntimeService action/extras."""
    tree = ast.parse(script_path.read_text(encoding="utf-8"), filename=str(script_path))
    ui_labels: set[str] = set()
    intent_extras: set[str] = set()
    service_actions: set[str] = set()
    service_extras: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "ui_query":
            for sub in ast.walk(node):
                if isinstance(sub, ast.IfExp):
                    for branch in (sub.body, sub.orelse):
                        val = _const_str(branch)
                        if val:
                            ui_labels.add(val)
        elif isinstance(node, ast.Call):
            name = _call_name(node)
            if name == "action":
                str_args = [_const_str(a) for a in node.args]
                for i, token in enumerate(str_args):
                    if token in {"--es", "--ez", "--ei"} and i + 1 < len(str_args) and str_args[i + 1]:
                        intent_extras.add(str_args[i + 1])
        elif isinstance(node, ast.List):
            elts = [_const_str(e) for e in node.elts]
            if "startservice" in elts:
                for i, token in enumerate(elts):
                    if token == "-a" and i + 1 < len(elts) and elts[i + 1]:
                        service_actions.add(elts[i + 1])
                    elif token in {"--es", "--ez", "--ei"} and i + 1 < len(elts) and elts[i + 1]:
                        service_extras.add(elts[i + 1])

    return ui_labels, intent_extras, service_actions, service_extras


class DeviceScriptSurfaceContractTest(unittest.TestCase):
    def test_s59_nsh_ui_buttons_tabs_hints_and_status_exist_in_sakamoto_ui(self):
        ui_src = (
            _read_tree(UI_SRC_DIR, "*.rs")
            + "\n"
            + _read_tree(UI_ANDROID_SRC_DIR, "*.rs")
            + "\n"
            + _read_tree(CONTROL_IPC_RULE_MODEL_DIR, "*.rs")
        )
        exact_labels, awaited_strings = _extract_s59_ui_surfaces(S59_SCRIPT)

        # Sanity floors ensure AST extraction cannot silently go empty, including
        # ternary/loop/f-string labels (mode toggles, rule chips, "编辑 #").
        self.assertGreaterEqual(len(exact_labels), 30, f"too few s59 UI labels extracted: {sorted(exact_labels)}")
        self.assertTrue(
            {"Root 模式 (NFQUEUE)", "VPN 模式 (免 Root)", "拦截 (DROP)", "TCP", "出站", "全部网络", "编辑 #"}.issubset(
                exact_labels
            ),
            f"expected dynamic s59 UI labels missing from extraction: {sorted(exact_labels)}",
        )
        self.assertGreaterEqual(len(awaited_strings), 5, f"too few s59 awaited strings extracted: {sorted(awaited_strings)}")

        for label in sorted(exact_labels):
            with self.subTest(s59_label=label):
                self.assertIn(
                    label,
                    ui_src,
                    f"s59 UI label {label!r} not found in crates/sakamoto-ui/src/",
                )

        for awaited in sorted(awaited_strings):
            if awaited in S59_TEST_CREATED_LITERALS:
                continue
            with self.subTest(s59_awaited=awaited):
                if awaited in S59_FORMATTED_STATUS_TOKENS:
                    for token in S59_FORMATTED_STATUS_TOKENS[awaited]:
                        self.assertIn(
                            token,
                            ui_src,
                            f"s59 formatted status token {token!r} (for {awaited!r}) missing from crates/sakamoto-ui/src/",
                        )
                else:
                    self.assertIn(
                        awaited,
                        ui_src,
                        f"s59 awaited UI string {awaited!r} not found in crates/sakamoto-ui/src/",
                    )

    def test_s332_and_s344_debug_ui_runtime_control_and_uds_surfaces_exist(self):
        self.assertIn("class DebugControlActivity", DEBUG_ACTIVITY.read_text(encoding="utf-8"))
        debug_activity_src = _read_tree(ANDROID_SRC_DIR / "debug/java", "*.java")
        android_src = _read_tree(ANDROID_SRC_DIR, "*.java")
        protocol_src = RUNTIME_PROTOCOL.read_text(encoding="utf-8")
        cli_src = CONTROL_IPC_CLI.read_text(encoding="utf-8")

        s332_ui_labels, s332_extras, s332_actions, s332_service_extras = (
            _extract_s332_debug_ui_and_intents(S332_SCRIPT)
        )
        _, _, s344_actions, s344_service_extras = _extract_s332_debug_ui_and_intents(S344_SCRIPT)

        self.assertEqual(
            s332_ui_labels,
            {"Query history", "Query health and flows", "History result", "Health and flow result"},
        )
        for label in sorted(s332_ui_labels):
            with self.subTest(debug_activity_label=label):
                self.assertIn(label, debug_activity_src)

        # Verify section headings asserted by s332 ui_history() / dashboard checks
        # exist in BOTH s332-debug-query.py and the debug Java source set.
        s332_src = S332_SCRIPT.read_text(encoding="utf-8")
        for heading in (
            "Recent Flow / independent Blocked",
            "Target names / Recognition",
            "DNS details",
            "Application statistics",
            "Rule statistics",
            "Protocol statistics",
            "Coverage:",
            "Retention limits:",
            "Target names:",
            "Recognition:",
            "Rust consumer:",
            "Current flows:",
            "Current flows: stopped",
        ):
            with self.subTest(debug_activity_heading=heading):
                self.assertIn(heading, s332_src)
                self.assertIn(heading, debug_activity_src)
        # s332 checks "hour statistics" / "day statistics" against DebugControlActivity's
        # formatted grain + " statistics: bucket width ".
        for grain in ("hour", "day"):
            with self.subTest(debug_activity_grain=grain):
                self.assertIn(f'"{grain} statistics"', s332_src)
                self.assertIn(f'"{grain}"', debug_activity_src)
        self.assertIn('" statistics: bucket width "', debug_activity_src)

        self.assertGreaterEqual(len(s332_extras), 5, f"unexpected s332 extras: {sorted(s332_extras)}")
        for extra in sorted(s332_extras):
            with self.subTest(debug_intent_extra=extra):
                self.assertIn(f'"{extra}"', android_src)

        all_actions = s332_actions | s344_actions
        all_service_extras = s332_service_extras | s344_service_extras
        self.assertIn("control_listen", all_actions)
        self.assertIn("runtimeControlProtocolVersion", all_service_extras)
        for token in sorted(all_actions | all_service_extras):
            with self.subTest(runtime_control_protocol=token):
                self.assertIn(f'"{token}"', protocol_src)

        # Verify UDS CLI commands referenced by s332 and s344 exist in crates/control-ipc/src/cli.rs.
        supported_cmds, supported_profiles = _extract_cli_commands_and_profiles(cli_src)
        self.assertGreaterEqual(len(supported_cmds), 10, supported_cmds)
        s332_cmds, s332_profiles = _extract_rpc_invocations(S332_SCRIPT, {"control_rpc"})
        s344_cmds, s344_profiles = _extract_rpc_invocations(S344_SCRIPT, {"rpc"})
        # s332 also invokes "observations" dynamically via tuple literal in query().
        self.assertIn('"observations"', S332_SCRIPT.read_text(encoding="utf-8"))
        s332_cmds.add("observations")

        referenced_cmds = s332_cmds | s344_cmds
        referenced_profiles = s332_profiles | s344_profiles
        self.assertGreaterEqual(len(referenced_cmds), 9, referenced_cmds)
        self.assertTrue({"root", "vpn"}.issubset(referenced_profiles), referenced_profiles)

        for cmd in sorted(referenced_cmds):
            with self.subTest(uds_cli_command=cmd):
                self.assertIn(cmd, supported_cmds)
        for profile in sorted(referenced_profiles):
            with self.subTest(uds_cli_profile=profile):
                self.assertIn(profile, supported_profiles)

    def test_fast_dev_cli_help_flags_and_zero_bytecode(self):
        tests_dir = ROOT / "tests"
        before_pyc = {
            p for p in tests_dir.rglob("*")
            if p.name == "__pycache__" or p.suffix == ".pyc"
        }
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        for script in (BUILD_DEBUG_APK, BUILD_RC_APK):
            with self.subTest(script=script.name):
                proc = subprocess.run(
                    ["bash", str(script), "--help"],
                    cwd=str(ROOT),
                    env=env,
                    text=True,
                    capture_output=True,
                    timeout=10,
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                combined = proc.stdout + proc.stderr
                self.assertIn("--check-java", combined)

        proc_s332 = subprocess.run(
            [sys.executable, "-B", str(S332_SCRIPT), "--help"],
            cwd=str(ROOT),
            env=env,
            text=True,
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(proc_s332.returncode, 0, proc_s332.stdout + proc_s332.stderr)
        self.assertIn("--mode", proc_s332.stdout)
        self.assertIn("{all,root-only,vpn-only}", proc_s332.stdout)

        proc_s59 = subprocess.run(
            [sys.executable, "-B", str(S59_SCRIPT), "--help"],
            cwd=str(ROOT),
            env=env,
            text=True,
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(proc_s59.returncode, 0, proc_s59.stdout + proc_s59.stderr)
        self.assertIn("--phase", proc_s59.stdout)
        self.assertIn("{all,vpn-only}", proc_s59.stdout)

        after_pyc = {
            p for p in tests_dir.rglob("*")
            if p.name == "__pycache__" or p.suffix == ".pyc"
        }
        self.assertEqual(
            after_pyc - before_pyc,
            set(),
            f"CLI --help checks created bytecode artifacts: {sorted(after_pyc - before_pyc)}",
        )


if __name__ == "__main__":
    unittest.main()
