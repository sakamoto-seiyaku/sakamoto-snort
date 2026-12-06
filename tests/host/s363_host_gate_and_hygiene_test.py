#!/usr/bin/env python3
"""SAKAMOTO-363 host regression gate, optimizer-proof staging, zero-bytecode checks,
read-only host diagnostics, CMake/IDE preset alignment, .rgignore filtering, and
active documentation integrity tests.
"""
from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[2]
STAGE_HEV = ROOT / "tools/product/stage-hev.py"
VENDOR_HEV = ROOT / "tools/product/vendor-hev.py"
S59_CONTRACT = ROOT / "tests/android/s59-v1-release-gate-contract-test.sh"
CMAKE_PRESETS = ROOT / "CMakePresets.json"
VSCODE_SETTINGS = ROOT / ".vscode/settings.json"
RGIGNORE = ROOT / ".rgignore"


class StageHevOptimizerProofTest(unittest.TestCase):
    def test_stage_hev_contains_no_assert_statements(self):
        tree = ast.parse(STAGE_HEV.read_text(encoding="utf-8"), filename=str(STAGE_HEV))
        asserts = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
        self.assertEqual(
            asserts,
            [],
            f"tools/product/stage-hev.py must not use assert (lines {asserts}); python3 -O strips assertions",
        )

    def test_stage_hev_rejects_tampered_upstream_under_python_optimize(self):
        with tempfile.TemporaryDirectory(prefix="s363-stage-hev-opt-") as tmp:
            fake_repo = Path(tmp) / "repo"
            (fake_repo / "tools/product").mkdir(parents=True)
            shutil.copy2(STAGE_HEV, fake_repo / "tools/product/stage-hev.py")
            shutil.copy2(VENDOR_HEV, fake_repo / "tools/product/vendor-hev.py")
            shutil.copytree(ROOT / "third_party/hev", fake_repo / "third_party/hev", symlinks=True)

            # Tamper with an upstream file in the isolated copy.
            upstream_files = sorted(
                p for p in (fake_repo / "third_party/hev/upstream").rglob("*")
                if p.is_file() and not p.is_symlink()
            )
            self.assertTrue(upstream_files, "expected at least one HEV upstream file")
            upstream_files[0].write_bytes(upstream_files[0].read_bytes() + b"\n/* tampered */\n")

            out_root = fake_repo / "build-output/hev-stage"
            out_root.mkdir(parents=True)
            env = {
                **os.environ,
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONOPTIMIZE": "1",
            }
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-O",
                    str(fake_repo / "tools/product/stage-hev.py"),
                    "--output-root",
                    str(out_root),
                ],
                cwd=str(fake_repo),
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertNotEqual(proc.returncode, 0, "python3 -O bypassed HEV upstream verification")
            self.assertIn("RuntimeError", proc.stderr)
            self.assertIn("HEV upstream export was modified", proc.stderr)

    def test_stage_hev_compile_source_rejects_unowned_under_python_optimize(self):
        with tempfile.TemporaryDirectory(prefix="s363-hev-compile-opt-") as tmp:
            fake_repo = Path(tmp) / "repo"
            (fake_repo / "tools/product").mkdir(parents=True)
            shutil.copy2(STAGE_HEV, fake_repo / "tools/product/stage-hev.py")
            shutil.copy2(VENDOR_HEV, fake_repo / "tools/product/vendor-hev.py")

            staging = fake_repo / "build-output/stage"
            snap_source = staging / "snap/v1/source"
            snap_source.mkdir(parents=True)
            (snap_source / "glue.c").write_text("int ok = 1;\n", encoding="utf-8")
            unowned = staging / "compile-inputs"
            unowned.mkdir(parents=True)
            (unowned / "keep.txt").write_text("preserve\n", encoding="utf-8")

            driver = (
                "import importlib.util, json\n"
                "from pathlib import Path\n"
                f"repo = Path({str(fake_repo)!r})\n"
                "spec = importlib.util.spec_from_file_location('stage_hev', repo/'tools/product/stage-hev.py')\n"
                "mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)\n"
                "snap = repo/'build-output/stage/snap/v1/source'\n"
                "(snap.parent/'stage.json').write_text(json.dumps({'files': mod.vendor.inventory(snap)}))\n"
                "mod.compile_source(snap, repo/'build-output/stage/compile-inputs')\n"
            )
            env = {
                **os.environ,
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONOPTIMIZE": "1",
            }
            proc = subprocess.run(
                [sys.executable, "-B", "-O", "-c", driver],
                cwd=str(fake_repo),
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertNotEqual(proc.returncode, 0, "python3 -O bypassed compile_source ownership check")
            self.assertIn("RuntimeError", proc.stderr)
            self.assertIn("unowned", proc.stderr)
            self.assertEqual((unowned / "keep.txt").read_text(encoding="utf-8"), "preserve\n")


class S59ZeroBytecodeContractTest(unittest.TestCase):
    def test_s59_contract_does_not_use_py_compile_or_write_pyc(self):
        script_text = S59_CONTRACT.read_text(encoding="utf-8")
        self.assertNotIn("py_compile", script_text)

        watched_dirs = (ROOT / "tests/android", ROOT / "tests/device")
        before_pyc = {
            p for d in watched_dirs for p in d.rglob("*")
            if p.name == "__pycache__" or p.suffix == ".pyc"
        }
        env_without_pyc_flag = {
            k: v for k, v in os.environ.items() if k != "PYTHONDONTWRITEBYTECODE"
        }
        proc = subprocess.run(
            ["bash", str(S59_CONTRACT)],
            cwd=str(ROOT),
            env=env_without_pyc_flag,
            text=True,
            capture_output=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        after_pyc = {
            p for d in watched_dirs for p in d.rglob("*")
            if p.name == "__pycache__" or p.suffix == ".pyc"
        }
        self.assertEqual(
            after_pyc - before_pyc,
            set(),
            f"s59 contract created bytecode artifacts: {sorted(after_pyc - before_pyc)}",
        )


class ReadOnlyHostDiagnosticsTest(unittest.TestCase):
    def _stage_helpers(self, root: Path) -> Path:
        tools_dir = root / "tools/product"
        tools_dir.mkdir(parents=True)
        for name in (
            "path-helpers.sh",
            "query-host-vpp.sh",
            "host-residue-check.sh",
            "stop-host-vpp.sh",
        ):
            dst = tools_dir / name
            shutil.copy2(ROOT / "tools/product" / name, dst)
            dst.chmod(0o755)
        return tools_dir

    def test_diagnostic_helpers_do_not_create_missing_build_output(self):
        with tempfile.TemporaryDirectory(prefix="s363-ro-missing-") as tmp:
            fake_repo = Path(tmp) / "repo"
            tools_dir = self._stage_helpers(fake_repo)
            build_out = fake_repo / "build-output"
            self.assertFalse(build_out.exists())

            clean_env = {
                k: v for k, v in os.environ.items()
                if not k.startswith(("PRODUCT_", "VPP_"))
            }

            residue = subprocess.run(
                ["bash", str(tools_dir / "host-residue-check.sh")],
                cwd=str(fake_repo),
                env=clean_env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(residue.returncode, 0, residue.stderr)
            self.assertIn("runtime_directory=absent", residue.stdout)
            self.assertIn("residue=clean", residue.stdout)
            self.assertFalse(build_out.exists(), "host-residue-check.sh created build-output/")

            query = subprocess.run(
                ["bash", str(tools_dir / "query-host-vpp.sh")],
                cwd=str(fake_repo),
                env=clean_env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(query.returncode, 2, query.stdout + query.stderr)
            self.assertIn("requires a running artifact generation", query.stderr)
            self.assertFalse(build_out.exists(), "query-host-vpp.sh created build-output/")

            stop = subprocess.run(
                ["bash", str(tools_dir / "stop-host-vpp.sh")],
                cwd=str(fake_repo),
                env=clean_env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(stop.returncode, 2, stop.stdout + stop.stderr)
            self.assertIn("runtime directory is missing", stop.stderr)
            self.assertFalse(build_out.exists(), "stop-host-vpp.sh created build-output/")

    def test_diagnostic_helpers_work_on_readonly_checkout_and_reject_symlink(self):
        with tempfile.TemporaryDirectory(prefix="s363-ro-perm-") as tmp:
            fake_repo = Path(tmp) / "repo"
            tools_dir = self._stage_helpers(fake_repo)
            clean_env = {
                k: v for k, v in os.environ.items()
                if not k.startswith(("PRODUCT_", "VPP_"))
            }

            # Make checkout root read-only without build-output/.
            fake_repo.chmod(0o555)
            try:
                residue = subprocess.run(
                    ["bash", str(tools_dir / "host-residue-check.sh")],
                    cwd=str(fake_repo),
                    env=clean_env,
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(residue.returncode, 0, residue.stderr)
                self.assertIn("residue=clean", residue.stdout)

                query = subprocess.run(
                    ["bash", str(tools_dir / "query-host-vpp.sh")],
                    cwd=str(fake_repo),
                    env=clean_env,
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(query.returncode, 2)
                self.assertNotIn("cannot create product build-output", query.stderr)

                stop = subprocess.run(
                    ["bash", str(tools_dir / "stop-host-vpp.sh")],
                    cwd=str(fake_repo),
                    env=clean_env,
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(stop.returncode, 2)
                self.assertIn("runtime directory is missing", stop.stderr)
                self.assertNotIn("cannot create product build-output", stop.stderr)
            finally:
                fake_repo.chmod(0o755)

            # Symlinked build-output must still fail closed with exit 2.
            outside = Path(tmp) / "outside"
            outside.mkdir()
            (fake_repo / "build-output").symlink_to(outside, target_is_directory=True)
            for helper in ("host-residue-check.sh", "query-host-vpp.sh", "stop-host-vpp.sh"):
                proc = subprocess.run(
                    ["bash", str(tools_dir / helper)],
                    cwd=str(fake_repo),
                    env=clean_env,
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(proc.returncode, 2, f"{helper} did not reject symlinked build-output")


class CMakePresetsAndIdeAlignmentTest(unittest.TestCase):
    def test_presets_and_vscode_settings_are_consistent_and_valid(self):
        presets = json.loads(CMAKE_PRESETS.read_text(encoding="utf-8"))
        settings = json.loads(VSCODE_SETTINGS.read_text(encoding="utf-8"))

        configure = {p["name"]: p for p in presets.get("configurePresets", [])}
        build = {p["name"]: p for p in presets.get("buildPresets", [])}
        test = {p["name"]: p for p in presets.get("testPresets", [])}

        self.assertIn("dev-debug", configure)
        self.assertEqual(
            configure["dev-debug"].get("cacheVariables", {}).get("CMAKE_BUILD_TYPE"),
            "Debug",
        )
        self.assertIn("dev-debug", build)
        self.assertEqual(build["dev-debug"].get("configurePreset"), "dev-debug")
        self.assertIn("dev-debug", test)
        self.assertEqual(test["dev-debug"].get("configurePreset"), "dev-debug")

        self.assertIn(settings.get("cmake.defaultConfigurePreset"), configure)
        self.assertIn(settings.get("cmake.defaultBuildPreset"), build)
        self.assertIn(settings.get("cmake.defaultTestPreset"), test)

        if shutil.which("cmake"):
            cmake_list = subprocess.run(
                ["cmake", "--list-presets"],
                cwd=str(ROOT),
                text=True,
                capture_output=True,
            )
            self.assertEqual(cmake_list.returncode, 0, cmake_list.stderr)
            self.assertIn("dev-debug", cmake_list.stdout)

        if shutil.which("ctest"):
            ctest_list = subprocess.run(
                ["ctest", "--list-presets"],
                cwd=str(ROOT),
                text=True,
                capture_output=True,
            )
            self.assertEqual(ctest_list.returncode, 0, ctest_list.stderr)
            self.assertIn("dev-debug", ctest_list.stdout)


class RipgrepIgnoreFilterTest(unittest.TestCase):
    def test_rgignore_excludes_noise_and_keeps_active_trees_searchable(self):
        self.assertTrue(RGIGNORE.is_file(), ".rgignore must exist at repo root")
        rules = {
            line.strip()
            for line in RGIGNORE.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        }
        for required in ("/docs/reviews/", "/docs/archived/", "/experiments/", "/build-output/"):
            self.assertIn(required, rules)

        if not shutil.which("rg"):
            self.skipTest("ripgrep (rg) is not installed")

        proc = subprocess.run(
            ["rg", "--files"],
            cwd=str(ROOT),
            text=True,
            capture_output=True,
            check=True,
        )
        files = proc.stdout.splitlines()
        self.assertGreater(len(files), 50)

        for excluded in ("docs/reviews/", "docs/archived/", "experiments/", "build-output/"):
            leaked = [f for f in files if f.startswith(excluded)]
            self.assertEqual(leaked, [], f".rgignore leaked files under {excluded}: {leaked[:5]}")

        for expected_file in (
            "AGENTS.md",
            "GLOSSARY.md",
            "Cargo.toml",
            "docs/adr/0002-arch-nsh-ui-and-service-boundary.md",
            "docs/agents/domain.md",
            "docs/agents/build-cache.md",
            "docs/current/README.md",
            "docs/interfaces/CONTROL_IPC_CONTRACT.md",
            "docs/product/PRODUCT_CONSTRAINTS.md",
            "docs/testing/README.md",
            "tests/run-core-regression.sh",
            "tools/product/build-cache.sh",
        ):
            self.assertIn(expected_file, files, f"active file hidden from rg: {expected_file}")

        for active_prefix in ("src/", "crates/", "app/", "tools/", "packaging/", "tests/"):
            self.assertTrue(
                any(f.startswith(active_prefix) for f in files),
                f"active code tree hidden from rg: {active_prefix}",
            )


class ActiveDocsAlignmentTest(unittest.TestCase):
    ALIGNED_DOCS = (
        "AGENTS.md",
        "docs/interfaces/ANDROID_RUNTIME_LIFECYCLE_CONTRACT.md",
        "docs/interfaces/T19_CONFIGURATION_IMPORT.md",
        "docs/interfaces/T23_DIRECTIONAL_ATTRIBUTION.md",
        "docs/interfaces/T29_COMBINED_STRESS.md",
        "docs/agents/domain.md",
        "docs/agents/build-cache.md",
        "docs/agents/verification-tiers.md",
    )

    def test_aligned_active_docs_local_links_resolve(self):
        for rel in self.ALIGNED_DOCS:
            path = ROOT / rel
            text = re.sub(r"\x60{3}.*?\x60{3}", "", path.read_text(encoding="utf-8"), flags=re.S)
            for target in re.findall(r"\[[^\]\n]+\]\(([^)\s]+)\)", text):
                parsed = urlsplit(target)
                if parsed.scheme or parsed.netloc or not parsed.path:
                    continue
                destination = (path.parent / unquote(parsed.path)).resolve()
                with self.subTest(doc=rel, target=target):
                    self.assertTrue(destination.is_relative_to(ROOT), "link escapes repo")
                    self.assertTrue(destination.exists(), f"broken link in {rel}: {target}")

    def test_t19_idna_version_matches_cargo_lock(self):
        cargo_lock = (ROOT / "Cargo.lock").read_text(encoding="utf-8")
        match = re.search(r'name = "idna"\nversion = "([^"]+)"', cargo_lock)
        self.assertIsNotNone(match, "idna package not found in Cargo.lock")
        locked_version = match.group(1)
        t19 = (ROOT / "docs/interfaces/T19_CONFIGURATION_IMPORT.md").read_text(encoding="utf-8")
        self.assertIn(f"`idna` {locked_version}", t19)

    def test_active_docs_reflect_landed_architecture_and_policies(self):
        agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        self.assertNotIn("NSH UI 与 Linux `systemd` 守护服务尚为待建目标", agents)
        self.assertIn("build-output/.cache-v2/", agents)
        self.assertIn("tests/run-core-regression.sh --host", agents)

        lifecycle = (ROOT / "docs/interfaces/ANDROID_RUNTIME_LIFECYCLE_CONTRACT.md").read_text(encoding="utf-8")
        self.assertNotIn("Any future formal `NSH` UI entrypoint", lifecycle)
        self.assertIn("MainActivity", lifecycle)
        self.assertIn("ACTION_CONTROL_LISTEN", lifecycle)
        self.assertIn("control.sock", lifecycle)

        t23 = (ROOT / "docs/interfaces/T23_DIRECTIONAL_ATTRIBUTION.md").read_text(encoding="utf-8")
        self.assertNotIn("ADR-0009/0010", t23)
        self.assertIn("0003-control-unified-rule-priority-and-ownership.md", t23)
        self.assertIn("0004-control-sqlite-bounded-observation.md", t23)

        t29 = (ROOT / "docs/interfaces/T29_COMBINED_STRESS.md").read_text(encoding="utf-8")
        self.assertNotIn("ordinary VPN\nStart still returns `vpn_flow_stack_not_ready`", t29)
        self.assertIn("0006-datapath-vpn-lwip-direct-egress.md", t29)
        self.assertIn("2026-09-28_S289_VPN_NORMAL_START.md", t29)

        domain_doc = (ROOT / "docs/agents/domain.md").read_text(encoding="utf-8")
        self.assertIn("Module-scoped ADR revision rule", domain_doc)
        self.assertIn("Local Control Endpoint", domain_doc)
        self.assertIn("0002-arch-nsh-ui-and-service-boundary.md", domain_doc)

        cache_doc = (ROOT / "docs/agents/build-cache.md").read_text(encoding="utf-8")
        self.assertIn("build-output/.cache-v2/", cache_doc)
        self.assertIn("4 GiB", cache_doc)
        self.assertIn("toolchain-env.sh", cache_doc)
        self.assertIn("tests/run-core-regression.sh --host", cache_doc)

        tiers_doc = (ROOT / "docs/agents/verification-tiers.md").read_text(encoding="utf-8")
        self.assertIn("docs/agents/verification-tiers.md", agents)
        self.assertLessEqual(len(agents.splitlines()), 40)
        for token in ("L1", "L2", "L3", "shellcheck -x", "git diff --check", "__pycache__"):
            self.assertIn(token, tiers_doc)

    def test_host_regression_covers_all_non_ignored_fault_hook_tests(self):
        runner = (ROOT / "tests/run-core-regression.sh").read_text(encoding="utf-8")
        tests_dir = ROOT / "crates/product-core/tests"
        expected: list[tuple[str, str]] = []
        for path in sorted(tests_dir.glob("*.rs")):
            lines = path.read_text(encoding="utf-8").splitlines()
            for idx, line in enumerate(lines):
                if line.strip() != '#[cfg(feature = "test-fault-hooks")]':
                    continue
                attrs: list[str] = []
                fn_name: str | None = None
                for lookahead in lines[idx + 1 :]:
                    stripped = lookahead.strip()
                    if not stripped or stripped.startswith("//"):
                        continue
                    if stripped.startswith("#["):
                        attrs.append(stripped)
                        continue
                    match = re.match(r"(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z0-9_]+)\s*\(", stripped)
                    if match:
                        fn_name = match.group(1)
                    break
                if not fn_name:
                    continue
                if not any(a == "#[test]" for a in attrs):
                    continue
                if any(a.startswith("#[ignore") for a in attrs):
                    continue
                expected.append((path.stem, fn_name))

        self.assertGreaterEqual(len(expected), 5, f"unexpected fault-hook test scan: {expected}")

        array_match = re.search(r"local -a fault_hook_tests=\(([^)]*)\)", runner, re.S)
        self.assertIsNotNone(array_match, "fault_hook_tests array not found in run-core-regression.sh")
        listed_tests = set(array_match.group(1).split())

        cmd_match = re.search(
            r"cargo test(?:[^\n]*\\\n)*[^\n]*--features test-fault-hooks(?:[^\n]*\\\n)*[^\n]*",
            runner,
        )
        self.assertIsNotNone(cmd_match, "test-fault-hooks cargo test command not found")
        fault_cmd = cmd_match.group(0)
        listed_targets = set(re.findall(r"--test\s+([A-Za-z0-9_-]+)", fault_cmd))

        for stem, name in expected:
            with self.subTest(target=stem, fault_hook_test=name):
                self.assertIn(
                    stem,
                    listed_targets,
                    f"missing --test {stem} in run-core-regression.sh test-fault-hooks command",
                )
                self.assertIn(
                    name,
                    listed_tests,
                    f"non-ignored test-fault-hooks test missing from fault_hook_tests: {name}",
                )

    def test_host_regression_cleanup_reaps_bg_process_groups_and_releases_lock(self):
        import fcntl
        import time

        def pid_running(pid: int) -> bool:
            try:
                stat_text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
            except OSError:
                return False
            rparen = stat_text.rfind(")")
            if rparen < 0:
                return False
            return stat_text[rparen + 2 : rparen + 3] not in ("Z", "X")

        runner_text = (ROOT / "tests/run-core-regression.sh").read_text(encoding="utf-8")
        # Extract helper functions before run_host() so we test the real cleanup & runner code.
        prefix = runner_text.split("\nrun_host()", 1)[0]
        self.assertIn("exec {lock_fd}>&-", runner_text)
        self.assertIn("exec setsid", runner_text)
        self.assertIn('kill -TERM -- -"$pid"', runner_text)
        self.assertIn('kill -KILL -- -"$pid"', runner_text)
        self.assertIn("start_new_session=True", runner_text)
        self.assertIn("os.killpg(", runner_text)

        with tempfile.TemporaryDirectory(prefix="s367-cleanup-") as tmp:
            tmp_path = Path(tmp)
            lock_file = tmp_path / ".core-regression.lock"
            bg_pid_file = tmp_path / "bg.pid"
            grandchild_pid_file = tmp_path / "grandchild.pid"
            fake_suite = tmp_path / "hang_suite_test.py"
            fake_suite.write_text(
                "import os, subprocess, unittest\n"
                "from pathlib import Path\n"
                "class HangTest(unittest.TestCase):\n"
                "    def test_hang(self):\n"
                "        p = subprocess.Popen(['sleep', '30'])\n"
                f"        Path({str(grandchild_pid_file)!r}).write_text(str(p.pid), encoding='utf-8')\n"
                "        p.wait()\n",
                encoding="utf-8",
            )
            harness = tmp_path / "harness.sh"
            harness.write_text(
                prefix
                + "\n"
                + f'exec {{lock_fd}}>>"{lock_file}"\n'
                + 'flock -x "$lock_fd"\n'
                + 'trap cleanup_host_run EXIT\n'
                + "trap 'exit 130' INT\n"
                + "trap 'exit 143' TERM\n"
                + 'host_stage_logdir="$(mktemp -d)"\n'
                + '(\n'
                + '    exec {lock_fd}>&-\n'
                + f'    run_python_suites_parallel setsid-exec 2 "{fake_suite}"\n'
                + ') >"$host_stage_logdir/bg.log" 2>&1 &\n'
                + 'bg_pid=$!\n'
                + f'printf "%s" "$bg_pid" >"{bg_pid_file}"\n'
                + 'host_bg_pids+=("$bg_pid")\n'
                + f'for _ in $(seq 1 100); do [[ -s "{grandchild_pid_file}" ]] && break; sleep 0.02; done\n'
                + 'exit 1\n',
                encoding="utf-8",
            )
            proc = subprocess.run(
                ["bash", str(harness)],
                cwd=str(ROOT),
                text=True,
                capture_output=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertTrue(bg_pid_file.is_file(), "bg runner did not start before exit")
            self.assertTrue(grandchild_pid_file.is_file(), "grandchild did not start before exit")
            bg_pid = int(bg_pid_file.read_text(encoding="utf-8").strip())
            grandchild_pid = int(grandchild_pid_file.read_text(encoding="utf-8").strip())

            # Both the background python runner and its grandchild sleep must be terminated.
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and (pid_running(bg_pid) or pid_running(grandchild_pid)):
                time.sleep(0.02)
            self.assertFalse(pid_running(bg_pid), f"orphan bg runner pid {bg_pid} survived cleanup")
            self.assertFalse(
                pid_running(grandchild_pid),
                f"orphan grandchild sleep pid {grandchild_pid} survived cleanup",
            )

            # Verify lock_file is immediately acquirable without blocking.
            with open(lock_file, "a+", encoding="utf-8") as fh:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


if __name__ == "__main__":
    unittest.main()
