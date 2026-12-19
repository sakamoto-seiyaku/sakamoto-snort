#!/usr/bin/env python3
"""SAKAMOTO-363 host regression gate, optimizer-proof staging, zero-bytecode checks,
read-only host diagnostics, CMake/IDE preset alignment, .rgignore filtering, and
active documentation integrity tests.
"""
from __future__ import annotations

import ast
import errno
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[2]
HOST = ROOT / "tests/host"
GATE = HOST / "gate"
if str(HOST) not in sys.path:
    sys.path.insert(0, str(HOST))
if str(GATE) not in sys.path:
    sys.path.insert(0, str(GATE))
import artifact
import host_artifact_identity as identity
import check_boundaries
import check_inventory as ci
import check_runtime_compilation as runtime
import host_lock
import planner
import rust_gate
import scheduler as gate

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

        # The real CLI check runs at configure time inside the gate, or directly
        # when invoked standalone without the runtime auditor active.
        if "SAKAMOTO_HOST_CMAKE_PRESETS" in os.environ or "SAKAMOTO_AUDIT_PID" in os.environ:
            listing = Path(os.environ["SAKAMOTO_HOST_CMAKE_PRESETS"]).read_text()
            self.assertIn('"dev-debug"', listing)
        elif shutil.which(planner.CMAKE_ENV[0]):
            cmake_list = subprocess.run(
                [planner.CMAKE_ENV[0], "--list-presets"],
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

        self.assertIsNotNone(shutil.which("rg"), "ripgrep is required to verify .rgignore")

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
        tests_dir = ROOT / "crates"
        expected: list[tuple[str, str]] = []
        for path in sorted(tests_dir.glob("*/tests/**/*.rs")):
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

        self.assertIn("tests/host/gate/scheduler.py", runner)
        self.assertEqual(set(expected), set(rust_gate.fault_tests()))
        jobs = {job.name: job for job in rust_gate.rust_jobs()}
        hook = jobs["hooks"]
        self.assertIn("--all-targets", hook.command)
        self.assertIn("sakamoto-product-core", hook.command)
        self.assertIn("test-fault-hooks", hook.command)
        self.assertNotIn("--exact", hook.command)
        self.assertNotIn("--test", hook.command)
        # Compare actual target/name receipts, not only a source list. Dropping
        # any one result must fail even when the cargo command returns zero.
        receipts = [f"Running tests/{stem}.rs (target/{stem})\ntest {name} ... ok\n"
                    for stem, name in expected]
        self.assertIn("control_socket", hook.verify("".join(receipts)))
        receipts.append("Running tests/control_socket.rs (target/control_socket)\ntest client ... ok\n")
        self.assertFalse(hook.verify("".join(receipts)))
        self.assertTrue(jobs["workspace"].verify(""))
        self.assertFalse(jobs["workspace"].verify("Running tests/protocol.rs (target/protocol)\ntest wire ... ok\n"))
        for index, (stem, name) in enumerate(expected):
            with self.subTest(target=stem, fault_hook_test=name):
                self.assertIn(name, hook.verify("".join(receipts[:index]+receipts[index+1:])))

    def test_host_gate_covers_both_trees_and_exclusive_contracts(self):
        data = ci.inventory()
        self.assertGreaterEqual(len(data["root"]), 139)
        self.assertGreaterEqual(len(data["hev"]), 68)
        self.assertEqual(set(ci.DELEGATED), {
            "sakamoto-product-core-profile-contract", "sakamoto-control-ipc-protocol",
            "sakamoto-product-control-socket",
        })
        jobs = {}
        for tree in ci.TREES:
            cases = [{"name": name, "command": ["python3", path], "properties": []}
                     for name, path in data[tree].items()]
            planned = list(planner.ctest_jobs(tree, cases, None, "missing artifact", "unshare", ROOT))
            delegated = set(ci.DELEGATED) if tree == "root" else set()
            self.assertEqual({j.name for j in planned},
                             {f"{tree}:{name}" for name in data[tree].keys()-delegated})
            jobs.update({j.name: j for j in planned})
        self.assertEqual(jobs["root:"+ci.VAPI].after, planner.RUST)
        fixtures = str(ci.TREES["root"] / "fixtures")
        for job in jobs.values():
            self.assertEqual(job.env["SAKAMOTO_HOST_FIXTURES_DIR"], fixtures)
        with patch.dict(os.environ, SAKAMOTO_GATE_BOUNDARY_MODE="wave0"):
            extra = {j.name: j for j in planner.supplements(data, [], None, "missing artifact", ROOT)}
        for job in extra.values():
            self.assertEqual(job.env["SAKAMOTO_HOST_FIXTURES_DIR"], fixtures)
        self.assertIn("--mode=strict", extra["boundaries"].command)
        self.assertIn("--self-test", extra["boundaries"].command)
        self.assertNotIn(ci.S332, extra)
        self.assertEqual(extra[ci.S172].group, "java")
        for name in (*ci.JAVA_CASES, "sakamoto-android-runtime-teardown-contract"):
            self.assertEqual(jobs["root:"+name].group, "java")
        for path in ("product_vpn_dedicated_io_runtime_test.py", "product_root_invalid_owner_runtime_test.py"):
            job = extra["tests/host/"+path]
            self.assertEqual(job.group, "live")
            self.assertEqual(job.blocked, "missing artifact")
        for name in ("s207-owner-assignment-contract.sh", "s231-nfq-observation-contract.py"):
            self.assertIn("tests/host/"+name, extra)
        self.assertIn("root:sakamoto-product-runtime-topology-test", jobs)
        for contract in ("failure", "owner"):
            self.assertIn(f"tests/android/s173-product-{contract}-contract-test.sh", extra)
        heap = extra[ci.HEAP]
        self.assertEqual(heap.group, "live")
        self.assertIn("--vpp-prefix", heap.command)
        self.assertNotIn("--positive-only", heap.command)
        self.assertIn("--positive-only", extra[ci.HEAP+":positive"].command)
        self.assertNotIn(heap.command[-1], extra[ci.HEAP+":positive"].command)
        for name in ci.OPTIONAL_ROOT:
            self.assertNotIn("root:"+name, ci.required_results(data))
            self.assertFalse(list(planner.ctest_jobs("root", [{"name": name, "properties": []}],
                                                    None, "", "", ROOT)))
        exempt = {"boundaries", ci.S360, ci.S172,
                  *("root:"+name for name in (ci.VAPI, ci.CACHE_TEST, *ci.JAVA_CASES))}
        for name, job in (jobs | extra).items():
            self.assertEqual(GATE/"check_runtime_compilation.py" in job.command, name not in exempt, name)
        delegated = {"root:"+name for name in ci.DELEGATED}
        receipts = (set(jobs) | set(extra) | delegated | {ci.ANDROID_SUITE} |
                    {ci.S359, ci.S359+":parallel", "java:debug", "java:release-candidate"})
        self.assertEqual(ci.required_results(data), receipts)
        pool = gate.Pool(ROOT)
        pool.executed = receipts.union(planner.RUST)
        pool.results = dict.fromkeys(pool.executed, "PASS")
        pool.audited_pass_jobs = 1
        _, expected_gate, _ = ci.load_fixture_manifest()
        pool.observed_fixtures = {
            ("dlopen" if kind == "shared" else "exec", name)
            for name, kind in expected_gate.items()
        }
        pool.check_coverage(data)
        self.assertEqual(pool.results["coverage"], "PASS")
        # A synthetic report for a blocked job is not an execution receipt.
        pool.executed.remove(ci.S172)
        pool.results[ci.S172] = "BLOCKED"
        pool.check_coverage(data)
        self.assertEqual(pool.results["coverage"], "FAIL")
        self.assertIn(ci.S359, extra["boundaries"].after)
        parallel, exclusive = planner.cache_jobs()
        self.assertEqual(parallel.command[-2:], ["--group", "parallel"])
        self.assertEqual(parallel.after, ("build:root",))
        self.assertEqual(exclusive.command[-2:], ["--group", "exclusive"])
        self.assertEqual(exclusive.group, "cargo")
        self.assertTrue(set(planner.RUST) | {"build:root", "build:hev"} <= set(exclusive.after))
        for job in rust_gate.rust_jobs():
            self.assertEqual(job.group, "cargo")
            self.assertEqual(job.after, () if job.name == "workspace" else ("workspace",))
        for name in planner.LIVE:
            self.assertTrue(jobs["root:"+name].blocked)
        self.assertEqual(gate.BUDGET, 12)
        self.assertIn("trap product_close_build_cache EXIT", rust_gate.CARGO_SLOT)
        self.assertFalse(list(GATE.rglob("__pycache__")))
        self.assertFalse(list(GATE.rglob("*.pyc")))

    def test_strict_controls_and_inventory_reject_unowned_coverage(self):
        check_boundaries.self_test()
        data = ci.inventory()
        for source, caller in (
            ("s207_owner_assignment_test.c", "s231-nfq-observation-contract.py"),
            ("s207_owner_assignment_test.c", "s363_host_gate_and_hygiene_test.py"),
            ("fixture-build/batch/vpn_return.py", "product_root_dns_adapter_test.py"),
            ("fixtures/graph/plugin-init/vlib/vlib.h", "product_root_dns_adapter_test.py"),
        ):
            with self.subTest(source=source, caller=caller):
                owner = next(r for r in data["files"] if r["path"] == "tests/host/"+source)
                with patch.dict(owner, entrypoint="tests/host/"+caller):
                    self.assertIn(owner["path"]+": not consumed by "+owner["entrypoint"], list(ci.errors(data)))
        fixture = next(r for r in data["files"] if r["kind"] == "fixture")
        fixture["entrypoint"] = fixture["path"]
        self.assertIn(fixture["path"]+": self-referencing fixture", list(ci.errors(data)))
        path = "tests/host/product_root_invalid_owner_runtime_test.py"
        next(r for r in data["files"] if r["path"] == path)["gate"] = "qualification"
        self.assertTrue(any("required host-live" in issue for issue in ci.errors(data)))

    def test_android_suite_requires_exact_current_delegates(self):
        data = ci.inventory()
        jobs = ci.android_delegates(data)
        self.assertIn(ci.ANDROID_SUITE, ci.required_results(data))
        source = (ROOT/ci.ANDROID_SUITE).read_text()
        for addition in ("bash untracked.sh", "true"):
            with self.assertRaisesRegex(ValueError, "undelegated"):
                ci.android_delegates(data, source+addition+"\\n")
        for failed in [None, *jobs]:
            pool = gate.Pool(ROOT)
            pool.executed.update(jobs)
            pool.results.update(dict.fromkeys(jobs, "PASS"))
            if failed:
                pool.results[failed] = "FAIL"
            pool.report_android_suite(data)
            self.assertEqual(pool.results[ci.ANDROID_SUITE], "FAIL" if failed else "PASS")
            self.assertEqual(ci.ANDROID_SUITE in pool.executed, not failed)

    def test_b08_rejects_vapi_with_fixture_depfile(self):
        with tempfile.TemporaryDirectory() as tmp:
            so = Path(tmp)/"libsakamoto_product_core.so"
            so.touch()
            dep = so.with_suffix(".d")
            dep.write_text(f"{so}: tests/host/fixtures/sakamoto_product_host_fixture_abi.c\\n")
            with patch.object(check_boundaries.subprocess, "check_output",
                              return_value="(NEEDED) Shared library: [libvlibmemoryclient.so.26]"):
                self.assertTrue(any("B08 mode mismatch" in e for e in check_boundaries.release_freshness(so, so)))

    def test_fixture_calls_require_concrete_names(self):
        cases = [
            ("batch/vpn_return.py", 'kind = "capture"\nfor mode in (0, 1):\n    run(f"vpn-{kind}-{mode}", timeout=5)'),
            ("platform/vapi_mutation.py", 'operation = "callback"\nfor mutation in ("fence", "unsent"):\n'
                                         '    fixture(f"vapi-{operation}-{mutation}")'),
            ("batch/vpn_return.py", 'run("vpn-return-" + dynamic())'),
        ]
        targets, linked = ci.fixture_targets()
        with tempfile.TemporaryDirectory() as tmp:
            consumer = Path(tmp)/"consumer.py"
            for filename, code in cases:
                source = ci.HOST/"fixture-build"/filename
                with self.subTest(filename=filename):
                    self.assertTrue(targets[source])
                    consumer.write_text(code)
                    self.assertFalse(ci.consumed(source, consumer, targets, linked))

    def test_fixture_literal_formats_and_correlated_bindings(self):
        calls = ci.FixtureCalls()
        calls.visit(ast.parse("""
def unused():
    run("unreachable-uncalled")

def main():
    run("vpn-capture-0")
    for b in variants("vapi-network", ("fence", "unsent")):
        subprocess.run([b])
    if False:
        run("unreachable-if-false")
    return
    run("unreachable-after-return")

if __name__ == "__main__":
    main()
"""))
        self.assertEqual(calls.names, {"vpn-capture-0", "vapi-network-fence", "vapi-network-unsent"})

    def test_cmake_literals_and_comments(self):
        source = r'''#[[add_test(fake bad)]]
#[==[add_test(fake bad)]==]
if((A AND B) OR C) # ignored
add_test(real "a\"b\\c" [==[one
(two) "#"]==])'''
        self.assertEqual(list(ci.cmake_calls(source)), [
            ("if", ["(", "A", "AND", "B", ")", "OR", "C"]),
            ("add_test", ["real", 'a"b\\c', 'one\n(two) "#"']),
        ])

    def test_audit_tool_lists_match(self):
        source = (ci.HOST/"fixtures/platform/runtime_exec_audit.c").read_text()
        tools = source.split("tools[] = {", 1)[1].split("};", 1)[0]
        self.assertCountEqual(re.findall(r'"([^"]+)"', tools), runtime.TOOLS)

    def test_audit_pipe_survives_unwritable_log(self):
        compiler = "/usr/bin/" + runtime.TOOLS[0]
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [sys.executable, "-B", str(ROOT/ci.AUDITOR), "--audit-log", directory, "--", "/bin/sh", "-c",
                 compiler + " --version || true"],
                env={**os.environ, "SAKAMOTO_REQUIRE_EXEC_AUDIT": "1"},
                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, runtime.DENIED, result.stderr)
        self.assertIn("Forbidden runtime tool (exec): " + compiler, result.stderr)

    def test_audit_socket_survives_deep_close_fds_and_zero_fd_reuse_pollution(self):
        compiler = "/usr/bin/" + runtime.TOOLS[0]
        # 1) Nested Python -> Python (close_fds=True) and Python -> sh -> tool with
        #    unwritable log and swallowed error must still report DENIED via AF_UNIX dgram.
        nested_cases = [
            ("python-nested-close-fds",
             f"import subprocess, sys; "
             f"subprocess.run([sys.executable, '-B', '-c', "
             f"\"import subprocess; subprocess.run([{compiler!r}, '--version'])\"], close_fds=True)"),
            ("python-shell-swallow",
             f"import subprocess; "
             f"subprocess.run(['/bin/sh', '-c', '{compiler} --version >/dev/null 2>&1 || true'], close_fds=True)"),
        ]
        with tempfile.TemporaryDirectory() as directory:
            for label, code in nested_cases:
                with self.subTest(case=label):
                    result = subprocess.run(
                        [sys.executable, "-B", str(ROOT/ci.AUDITOR), "--audit-log", directory, "--",
                         sys.executable, "-B", "-c", code],
                        env={**os.environ, "SAKAMOTO_REQUIRE_EXEC_AUDIT": "1"},
                        capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, runtime.DENIED, result.stderr)
                    self.assertIn("Forbidden runtime tool (exec): " + compiler, result.stderr)

            # 2) In-process os.execv while holding 8 socketpair FDs after closing inherited FDs:
            #    must catch PermissionError, read all 8 endpoints (zero pollution), and emit
            #    an explicit completion marker verified by the outer test.
            marker = Path(directory) / "zero_pollution_checked.txt"
            reuse_code = (
                "import os, socket\n"
                "from pathlib import Path\n"
                "os.closerange(3, 64)\n"
                "pairs = [socket.socketpair() for _ in range(4)]\n"
                "try:\n"
                "    for a, b in pairs:\n"
                "        a.setblocking(False); b.setblocking(False)\n"
                "    saw_eacces = False\n"
                "    try:\n"
                f"        os.execv({compiler!r}, [{compiler!r}, '--version'])\n"
                "    except PermissionError:\n"
                "        saw_eacces = True\n"
                "    if not saw_eacces:\n"
                "        raise SystemExit('expected PermissionError from audit DSO')\n"
                "    checked = 0\n"
                "    for a, b in pairs:\n"
                "        for sock in (a, b):\n"
                "            try:\n"
                "                data = sock.recv(4096)\n"
                "            except BlockingIOError:\n"
                "                data = b''\n"
                "            if data != b'':\n"
                "                raise SystemExit(f'polluted unrelated socket: {data!r}')\n"
                "            checked += 1\n"
                f"    Path({str(marker)!r}).write_text(f'checked={{checked}}\\n')\n"
                "finally:\n"
                "    for a, b in pairs:\n"
                "        a.close(); b.close()\n"
            )
            result = subprocess.run(
                [sys.executable, "-B", str(ROOT/ci.AUDITOR), "--audit-log", directory, "--",
                 sys.executable, "-B", "-c", reuse_code],
                env={**os.environ, "SAKAMOTO_REQUIRE_EXEC_AUDIT": "1"},
                capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, runtime.DENIED, result.stderr)
            self.assertIn("Forbidden runtime tool (exec): " + compiler, result.stderr)
            self.assertTrue(marker.is_file(), f"zero-pollution check did not execute: {result.stderr}")
            self.assertEqual(marker.read_text().strip(), "checked=8")

            # 3) Cross-netns (unshare -rn) with unwritable log and swallowed error must still
            #    deliver the AF_UNIX SOCK_DGRAM audit record to the outer auditor.
            import shlex
            netns_marker = Path(directory) / "netns_checked.txt"
            if shutil.which("unshare"):
                probe = subprocess.run(["unshare", "-rn", "true"], capture_output=True, text=True)
                if probe.returncode == 0:
                    netns_res = subprocess.run(
                        [sys.executable, "-B", str(ROOT/ci.AUDITOR), "--audit-log", directory, "--",
                         "unshare", "-rn", "/bin/sh", "-c",
                         f"{compiler} --version >/dev/null 2>&1 || true; printf ok > {shlex.quote(str(netns_marker))}"],
                        env={**os.environ, "SAKAMOTO_REQUIRE_EXEC_AUDIT": "1"},
                        capture_output=True, text=True, timeout=10)
                    self.assertEqual(netns_res.returncode, runtime.DENIED, netns_res.stderr)
                    self.assertIn("Forbidden runtime tool (exec): " + compiler, netns_res.stderr)
                    self.assertEqual(netns_marker.read_text(), "ok")
                    print("\nGATE_NOTE: s363 netns-exec-audit: executed (ok)", flush=True)
                else:
                    print(f"\nGATE_NOTE: s363 netns-exec-audit: unavailable ({probe.stderr.strip()})", flush=True)
            else:
                print("\nGATE_NOTE: s363 netns-exec-audit: unavailable (missing unshare binary)", flush=True)

    def test_ast_consumption_rejects_unreachable_branch_post_loop_and_dict_mutation(self):
        targets, linked = ci.fixture_targets()
        source = ci.HOST/"fixture-build/batch/vpn_return.py"
        self.assertTrue(targets[source])
        bad_cases = [
            ("unreachable-ifexp",
             'for mode in (0, 1):\n'
             '    kind = "return" if mode == 2 else "capture"\n'
             '    run(f"vpn-{kind}-{mode}", timeout=5)\n'),
            ("post-loop-stale-binding",
             'kind = "return"\n'
             'for kind in ("capture",):\n'
             '    pass\n'
             'run(f"vpn-{kind}-0", timeout=5)\n'),
            ("dict-subscript-mutation",
             'cfg = {"kind": "return"}\n'
             'cfg["kind"] = "capture"\n'
             'run(f"vpn-{cfg[\'kind\']}-0", timeout=5)\n'),
            ("aliased-dict-mutation",
             'cfg = {"kind": "return"}\n'
             'alias = cfg\n'
             'alias["kind"] = "capture"\n'
             'run(f"vpn-{cfg[\'kind\']}-0", timeout=5)\n'),
            ("chained-assign-dict-mutation",
             'cfg = alias = {"kind": "return"}\n'
             'alias["kind"] = "capture"\n'
             'run("vpn-" + cfg["kind"] + "-0", timeout=5)\n'),
            ("ifexp-direct-call",
             'for mode in (0, 1):\n'
             '    run(f"vpn-return-{mode}") if mode == 2 else run(f"vpn-capture-{mode}")\n'),
            ("unreachable-continue",
             'for mode in (0, 1):\n'
             '    continue\n'
             '    run("vpn-return-0", timeout=5)\n'),
            ("impossible-param-dispatch",
             'def test(mode):\n'
             '    kind = "return" if mode and not mode else "capture"\n'
             '    run(f"vpn-{kind}-0")\n'
             'test(1)\n'),
            ("loop-carried-mutation",
             'kind = "return"\n'
             'for mode in (0, 1):\n'
             '    if mode == 0:\n'
             '        kind = "capture"\n'
             '    run(f"vpn-{kind}-{mode}", timeout=5)\n'),
            ("empty-for-loop-literal",
             'for mode in ():\n'
             '    run("vpn-return-0", timeout=5)\n'
             '    run("vpn-return-1", timeout=5)\n'),
            ("break-before-for-else",
             'for _ in (1,):\n'
             '    break\n'
             'else:\n'
             '    run("vpn-return-0", timeout=5)\n'),
            ("short-circuit-false-and",
             'False and run("vpn-return-0", timeout=5)\n'),
            ("uncalled-function-body",
             'def main():\n'
             '    run("vpn-return-0", timeout=5)\n'
             '    run("vpn-return-1", timeout=5)\n'),
            ("impossible-boolop-if-literal",
             'mode = 1\n'
             'if mode and not mode:\n'
             '    run("vpn-return-0", timeout=5)\n'),
            ("empty-list-comprehension",
             '[run("vpn-return-0", timeout=5) for _ in ()]\n'),
            ("false-variable-if-branch",
             'enabled = False\n'
             'if enabled:\n'
             '    run("vpn-return-0", timeout=5)\n'
             '    run("vpn-return-1", timeout=5)\n'),
            ("mismatched-string-dispatch-branch",
             'def check(mode):\n'
             '    if mode == "return":\n'
             '        run("vpn-return-0", timeout=5)\n'
             'check("capture")\n'),
            ("unreachable-except-handler",
             'try:\n'
             '    pass\n'
             'except RuntimeError:\n'
             '    run("vpn-return-0", timeout=5)\n'),
            ("uniterated-generator-function",
             'def gen():\n'
             '    run("vpn-return-0", timeout=5)\n'
             '    yield 1\n'
             'gen()\n'),
            ("post-sys-exit-call",
             'import sys\n'
             'sys.exit(0)\n'
             'run("vpn-return-0", timeout=5)\n'),
            ("uncalled-direct-subprocess",
             'import subprocess\n'
             'def dead():\n'
             '    subprocess.run(["sakamoto-fixture-vpn-return-0"], check=True)\n'),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            consumer = Path(tmp)/"consumer.py"
            for label, code in bad_cases:
                with self.subTest(case=label):
                    consumer.write_text(code)
                    self.assertFalse(ci.consumed(source, consumer, targets, linked))
        # Also prove full inventory.errors() and B10 reject partial variant deletion & zero-exec branch.
        vpn_consumer = ci.HOST / "product_vpn_return_batch_test.py"
        orig_read_text = Path.read_text
        for label, fake_body, expected_substr in (
            ("full-inventory-zero-exec-branch",
             'from fixtures.batch.prebuilt import run\nenabled = False\nif enabled:\n    run("vpn-return-0")\n    run("vpn-return-1")\n',
             "not consumed by"),
            ("full-inventory-missing-variant",
             'from fixtures.batch.prebuilt import run\nrun("vpn-return-0")\n',
             "unconsumed fixture target: sakamoto-fixture-vpn-return-1"),
        ):
            def patched_read_text(p, *a, _body=fake_body, **kw):
                if p == vpn_consumer:
                    return _body
                return orig_read_text(p, *a, **kw)
            with self.subTest(case=label), patch.object(Path, "read_text", patched_read_text):
                inv_errs = list(ci.errors(ci.inventory()))
                self.assertTrue(any(expected_substr in e for e in inv_errs), inv_errs)
                b10_errs = list(check_boundaries.tests())
                self.assertTrue(any(expected_substr in e for e in b10_errs), b10_errs)

    def test_vpn_topology_parser_enforces_exact_field_boundaries(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "vpn_dedicated_io_test", ci.HOST/"product_vpn_dedicated_io_runtime_test.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        good_unconf = (
            "topology.profile=vpn owner_count=0 vpp_worker_count=0 actual_vpp_workers=3 "
            "worker_init_ready=0 vpn_mode_enabled=1 ready=0\n"
            "topology.tun_io_lane=0 worker=4294967295 thread_index=4294967295 "
            "actual_core=4294967295 is_flow_owner=0\n"
            "topology.main thread_index=0 actual_core=0\n"
        )
        mod.verify_topology(good_unconf, 2, False, 0, [1, 2], 3)
        for mutated in (
            good_unconf.replace(" ready=0", " ready=1"),
            good_unconf.replace("topology.main thread_index=0 actual_core=0\n", ""),
            good_unconf.replace("topology.tun_io_lane=0", "topology.tun_io_lane=1"),
        ):
            with self.assertRaises(AssertionError):
                mod.verify_topology(mutated, 2, False, 0, [1, 2], 3)
        good_conf = (
            "topology.profile=vpn owner_count=2 vpp_worker_count=3 actual_vpp_workers=3 "
            "worker_init_ready=3 vpn_mode_enabled=1 ready=1\n"
            "topology.main thread_index=0 actual_core=0\n"
            "topology.owner=0 thread_index=1 actual_core=1\n"
            "topology.owner=1 thread_index=2 actual_core=2\n"
            "topology.tun_io_lane=0 worker=2 thread_index=3 actual_core=3 is_flow_owner=0\n"
        )
        mod.verify_topology(good_conf, 2, True, 0, [1, 2], 3)
        with self.assertRaises(AssertionError):
            mod.verify_topology(good_conf.replace(" ready=1", " ready=0"), 2, True, 0, [1, 2], 3)
        with self.assertRaises(AssertionError):
            mod.verify_topology(good_conf.replace("worker_init_ready=3", "worker_init_ready=0"), 2, True, 0, [1, 2], 3)
        with self.assertRaises(AssertionError):
            mod.verify_topology(good_conf.replace("actual_core=1\n", "actual_core=10\n"), 2, True, 0, [1, 2], 3)
        # Reject ambiguous/forged topology lines (R8-N04).
        for forged in (
            good_conf + "topology.profile=root owner_count=0\n",
            "noise " + good_conf,
            good_conf.replace("topology.main thread_index=0", "topology.main=unexpected thread_index=0"),
            good_conf.replace("topology.tun_io_lane=0", "prefix topology.tun_io_lane=0"),
            good_conf + "topology.extra foo=1\n",
        ):
            with self.assertRaises(AssertionError):
                mod.verify_topology(forged, 2, True, 0, [1, 2], 3)

        # stop_process must reject non-zero/signal exit codes (1, -11 SIGSEGV) while allowing 0.
        class FakeProc:
            def __init__(self, rc):
                self.returncode = rc
                self.terminated = False
            def terminate(self):
                self.terminated = True
            def wait(self, timeout=None):
                return self.returncode
            def kill(self):
                pass
        self.assertEqual(mod.stop_process(FakeProc(0), timeout=1), 0)
        for bad_rc in (1, -11, -6):
            with self.assertRaises(AssertionError):
                mod.stop_process(FakeProc(bad_rc), timeout=1)

        # SIGTERM-ignoring child must be force-killed in bounded time AND still raise TimeoutExpired.
        stubborn = subprocess.Popen(
            [sys.executable, "-B", "-c",
             "import signal, sys, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
             "sys.stdout.write('ready\\n'); sys.stdout.flush(); time.sleep(30)"],
            stdout=subprocess.PIPE, text=True)
        self.assertEqual(stubborn.stdout.readline().strip(), "ready")
        stubborn.stdout.close()
        with self.assertRaises(subprocess.TimeoutExpired):
            mod.stop_process(stubborn, timeout=0.2)
        self.assertIsNotNone(stubborn.poll())
        self.assertFalse(Path(f"/proc/{stubborn.pid}").exists())

    def test_root_invalid_owner_topology_parser_and_ccache_disable_reconfigure(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "root_invalid_owner_test", ci.HOST/"product_root_invalid_owner_runtime_test.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        tree = ast.parse((ci.HOST/"product_root_invalid_owner_runtime_test.py").read_text())
        self.assertEqual([n for n in ast.walk(tree) if isinstance(n, ast.Assert)], [])
        good = (
            "topology.profile=root owner_count=3 vpp_worker_count=3 actual_vpp_workers=1 "
            "worker_init_ready=1 vpn_mode_enabled=0 ready=0\n"
            "topology.main thread_index=0 actual_core=0\n"
            "topology.tun_io_lane=none\n"
            "topology.owner=0 thread_index=1 actual_core=1\n"
            "topology.owner=1 thread_index=4294967295 actual_core=4294967295\n"
            "topology.owner=2 thread_index=4294967295 actual_core=4294967295\n"
        )
        mod.verify_root_topology(good, 3, 3, 1, 1, 0)
        for bad in (
            good.replace(" ready=0", " ready=1"),
            good.replace("actual_vpp_workers=1", "actual_vpp_workers=10"),
            good.replace("worker_init_ready=1", "worker_init_ready=0"),
            good.replace("topology.tun_io_lane=none", "topology.tun_io_lane=0"),
            "noise " + good,
            good.replace("topology.main thread_index=0", "topology.main=bad thread_index=0"),
        ):
            with self.assertRaises(AssertionError):
                mod.verify_root_topology(bad, 3, 3, 1, 1, 0)
        # Reject conflicting/duplicate rule status keys (Minor 4 / R8-N04).
        good_status = "query.adapter_available=false\nquery.protection_running=false\n"
        mod.verify_rule_status(good_status)
        for dup_status in (
            "query.adapter_available=true\nquery.adapter_available=false\nquery.protection_running=false\n",
            "query.adapter_available=false\nquery.protection_running=true\nquery.protection_running=false\n",
        ):
            with self.assertRaises(AssertionError):
                mod.verify_rule_status(dup_status)
        # Reject non-zero VPP exit codes in Root test too.
        class FakeRootProc:
            def __init__(self, rc):
                self.returncode = rc
            def terminate(self):
                pass
            def wait(self, timeout=None):
                return self.returncode
            def kill(self):
                pass
        self.assertEqual(mod.stop_process(FakeRootProc(0), timeout=1), 0)
        for bad_rc in (1, -11):
            with self.assertRaises(AssertionError):
                mod.stop_process(FakeRootProc(bad_rc), timeout=1)

        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "CMakeCache.txt"
            cache.write_text(
                "CMAKE_C_COMPILER_LAUNCHER:STRING=/usr/bin/ccache\n"
                "CMAKE_CXX_COMPILER_LAUNCHER:STRING=/usr/bin/ccache\n"
            )
            probe = subprocess.run(
                ["bash", "-c",
                 "source tests/run-core-regression.sh; "
                 "SAKAMOTO_CCACHE_LAUNCHER=/usr/bin/ccache; cmake_launcher_mismatch \"$1\" && exit 10; "
                 "SAKAMOTO_CCACHE_LAUNCHER=''; cmake_launcher_mismatch \"$1\" || exit 11; "
                 "SAKAMOTO_CCACHE_LAUNCHER=/opt/bin/ccache; cmake_launcher_mismatch \"$1\" || exit 12; "
                 "exit 0", "_", tmp],
                cwd=ROOT, capture_output=True, text=True, timeout=10)
            self.assertEqual(probe.returncode, 0, probe.stderr)

    def test_ordinary_script_b10_rejects_adjacent_redirection(self):
        for snippet in (f"{runtime.TOOLS[0]}>/dev/null", f"{runtime.TOOLS[1]}<foo.c",
                        f"({runtime.TOOLS[0]}>/dev/null)",
                        f"{planner.CMAKE_ENV[0]}>/dev/null", f"/usr/bin/{planner.CMAKE_ENV[0]}>/dev/null",
                        f"({planner.CMAKE_ENV[0]})",
                        f"{runtime.TOOLS[7]}<in.toml", f"/usr/bin/{runtime.TOOLS[7]}<in.toml",
                        f"/usr/bin/{runtime.TOOLS[7]};",
                        f"{runtime.TOOLS[7]}", f"{planner.CMAKE_ENV[0]}",
                        f"if {runtime.TOOLS[7]} --version; then :; fi",
                        f"true && {planner.CMAKE_ENV[0]} --version",
                        f"{runtime.TOOLS[7]}-1 --version",
                        f'"{runtime.TOOLS[7]}" --version',
                        f"FOO=1 {planner.CMAKE_ENV[0]} --version",
                        f"timeout 5 {runtime.TOOLS[7]} test"):
            with self.subTest(snippet=snippet):
                self.assertTrue(list(check_boundaries.hygiene("tests/host/example.sh", snippet, ordinary=True)))
        multiline_py = f"cmd = [\n    {runtime.TOOLS[7]!r},\n    'test',\n]\n"
        self.assertTrue(list(check_boundaries.hygiene("tests/host/example.py", multiline_py, ordinary=True)))
        # Verify bare Python identifier assignment still is not flagged.
        self.assertFalse(list(check_boundaries.hygiene("tests/host/example.py", "cmake = path.read_text()\n", ordinary=True)))

    def test_path_tool_cache_requires_complete_absolute_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            names, cacheable = runtime.discover_path_tools([tmp])
            self.assertTrue(cacheable)
            self.assertTrue(set(runtime.TOOLS) <= names)
            _, rel_cacheable = runtime.discover_path_tools([tmp, "."])
            self.assertFalse(rel_cacheable)
            _, empty_cacheable = runtime.discover_path_tools([tmp, ""])
            self.assertFalse(empty_cacheable)
            _, missing_cacheable = runtime.discover_path_tools([tmp, os.path.join(tmp, "missing-dir")])
            self.assertFalse(missing_cacheable)
            import errno as _errno
            orig_listdir = os.listdir
            def enomem_listdir(path):
                if path == tmp:
                    raise OSError(_errno.ENOMEM, "Cannot allocate memory", path)
                return orig_listdir(path)
            with patch.object(os, "listdir", enomem_listdir), patch.object(runtime.time, "sleep"):
                _, enomem_cacheable = runtime.discover_path_tools([tmp])
            self.assertFalse(enomem_cacheable)
            def perm_listdir(path):
                if path == tmp:
                    raise PermissionError(_errno.EACCES, "Permission denied", path)
                return orig_listdir(path)
            with patch.object(os, "listdir", perm_listdir):
                _, perm_cacheable = runtime.discover_path_tools([tmp])
            self.assertFalse(perm_cacheable)

    def test_profile_contract_enforces_v2_slot_when_standalone(self):
        text = (ci.HOST / "product_core_profile_contract.sh").read_text()
        self.assertNotIn("SAKAMOTO_CARGO_SLOT_HELD", text)
        self.assertNotIn("SAKAMOTO_CARGO_SLOT_HELD", rust_gate.CARGO_SLOT)
        self.assertIn('product_open_build_cache "$repo_root" cargo/host', text)

    def test_dns_tls_case_dispatch(self):
        import product_root_dns_adapter_test as dns_mod
        from fixtures.graph.prebuilt import DNS_LIBRARIES

        # R9-P2-01 / R9-M01 / R10-P2-04: real DNS_LIBRARIES must exist (no silent skip),
        # all 17 cases dispatch accurately (`tls-view` -> TLS fixture, other 16 -> adapter),
        # and no accidental file truncation occurs.
        chosen = []
        class FakeCompleted:
            returncode = 0
            def check_returncode(self):
                return None
        def fake_run(cmd, **_kwargs):
            chosen.append(cmd)
            return FakeCompleted()
        fixtures_dir = ci.TREES["root"] / "fixtures"
        libs = [str(ci.TREES["root"] / name) for name in DNS_LIBRARIES]
        self.assertTrue((fixtures_dir / "sakamoto-root-dns-adapter-fixture").is_file(),
                        "missing prebuilt sakamoto-root-dns-adapter-fixture")
        self.assertTrue((fixtures_dir / "sakamoto-root-dns-tls-fixture").is_file(),
                        "missing prebuilt sakamoto-root-dns-tls-fixture")
        for lib_path in libs:
            self.assertTrue(Path(lib_path).is_file(), f"missing DNS library {lib_path}")
        with tempfile.TemporaryDirectory() as tmp:
            old_cwd = os.getcwd()
            try:
                os.chdir(tmp)
                with patch.object(dns_mod.subprocess, "run", fake_run):
                    for case in dns_mod.CASES:
                        with patch.object(sys, "argv", ["adapter", "--case", case, *libs]):
                            dns_mod.main()
                self.assertEqual(len(chosen), len(dns_mod.CASES))
                for case, cmd in zip(dns_mod.CASES, chosen):
                    expected_bin = (
                        "sakamoto-root-dns-tls-fixture"
                        if case == "tls-view"
                        else "sakamoto-root-dns-adapter-fixture"
                    )
                    self.assertEqual(Path(cmd[0]).name, expected_bin, f"wrong dispatch for case={case}")
                    if case == "all":
                        self.assertEqual(len(cmd), 1)
                    else:
                        self.assertEqual(cmd[1:], [case])
                self.assertFalse((Path(tmp) / "tls-view").exists())
            finally:
                os.chdir(old_cwd)

    def test_ovs_oracle_and_diff_mode_isolation(self):
        import product_flow_tcp_ovs_test as ovs_mod

        # R9-P2-02: OVS oracle-only and diff-only modes are independent.
        with tempfile.TemporaryDirectory() as tmp:
            root_tmp = Path(tmp)
            ovs_dir = root_tmp / "ovs"
            (ovs_dir / "lib").mkdir(parents=True)
            (ovs_dir / "lib/conntrack-tcp.c").write_text("dummy")
            oracle_only = root_tmp / "only-oracle"
            oracle_only.mkdir()
            (oracle_only / "sakamoto-fixture-flow-tcp-ovs-oracle").write_bytes(b"ORACLE")
            out_lib = root_tmp / "out/oracle.so"
            with patch.object(ovs_mod, "ovs_source", return_value=""), \
                 patch("fixtures.platform.prebuilt.FIXTURES", oracle_only):
                ovs_mod.main(["--ovs", str(ovs_dir), "--library-output", str(out_lib)])
            self.assertEqual(out_lib.read_bytes(), b"ORACLE")
            diff_only = root_tmp / "only-diff"
            diff_only.mkdir()
            diff_bin = diff_only / "sakamoto-fixture-flow-tcp-ovs-diff"
            diff_bin.write_bytes(b"#!/bin/sh\nexit 0\n")
            diff_bin.chmod(0o755)
            ran_diff = []
            with patch.object(ovs_mod, "ovs_source", return_value=""), \
                 patch("fixtures.platform.prebuilt.FIXTURES", diff_only), \
                 patch.object(ovs_mod.subprocess, "run", lambda cmd, **kw: ran_diff.append(cmd)):
                ovs_mod.main(["--ovs", str(ovs_dir)])
            self.assertEqual(ran_diff, [[diff_bin]])

    def test_vpp_query_and_topology_parser_strictness(self):
        import vpp_runtime_test_lib as vlib

        # R9-N02 / R10-N03 / Minor 4: malformed watched query lines & embedded topology tags rejected.
        for bad_kv in (
            "query.protection_running=true extra=1\nquery.protection_running=false\n",
            "query.protection_running= true\nquery.protection_running=false\n",
            "query.adapter_available=true other=0\nquery.adapter_available=false\n",
            "query.=true\n",
            "query..=true\n",
            "query.foo.=true\n",
            "query.adapter_available=false\nother=0 query.adapter_available=true\n",
        ):
            with self.subTest(bad_kv=bad_kv), self.assertRaises(AssertionError):
                vlib.parse_unique_kv_lines(bad_kv)
        valid_kv = vlib.parse_unique_kv_lines(
            "query.adapter_available=false\nquery.error_detail=\n"
        )
        self.assertEqual(valid_kv["query.error_detail"], "")
        bad_embedded_topo = (
            "topology.profile=root owner_count=0 vpp_worker_count=0 actual_vpp_workers=1 "
            "worker_init_ready=1 vpn_mode_enabled=0 ready=0\n"
            "topology.main thread_index=0 actual_core=0 topology.profile=root\n"
            "topology.tun_io_lane=none\n"
        )
        with self.assertRaises(AssertionError):
            vlib.parse_labeled_topology(bad_embedded_topo)

    def test_vapi_callback_single_and_all_mode_contract(self):
        # R10-P2-03: VAPI single-mode works with only the selected fixture; L2 pins mode=all.
        vapi_script = ci.HOST / "product_vapi_callback_contract.sh"
        with tempfile.TemporaryDirectory() as tmp:
            for mode_val, only_name in (("0", "sakamoto-fixture-vapi-callback-plain"),
                                        ("1", "sakamoto-fixture-vapi-callback-as")):
                sub_dir = Path(tmp) / f"only-{mode_val}"
                sub_dir.mkdir()
                stub = sub_dir / only_name
                stub.write_text("#!/bin/sh\nexit 0\n")
                stub.chmod(0o755)
                res = subprocess.run(
                    ["bash", str(vapi_script)],
                    env=dict(os.environ, SAKAMOTO_HOST_FIXTURES_DIR=str(sub_dir),
                             SAKAMOTO_VAPI_TEST_SANITIZE=mode_val),
                    capture_output=True, text=True, timeout=10)
                self.assertEqual(res.returncode, 0, res.stderr)
        vapi_jobs = list(planner.ctest_jobs(
            "root", [{"name": "sakamoto-product-vapi-callback-contract",
                      "command": ["bash", str(vapi_script)], "properties": []}],
            None, "", "", ci.ROOT))
        self.assertEqual(vapi_jobs[0].env.get("SAKAMOTO_VAPI_TEST_SANITIZE"), "all")

    def test_runtime_fixture_audit_and_manifest_coverage(self):
        import io
        fixtures_dir = ci.TREES["root"] / "fixtures"
        audit_lib = fixtures_dir / "libruntime_exec_audit.so"
        exe_fix = fixtures_dir / "sakamoto-fixture-vpn-return-0"
        self.assertTrue(audit_lib.is_file() and exe_fix.is_file())
        with tempfile.TemporaryDirectory() as tmp:
            out_exec = Path(tmp) / "exec.txt"
            code, report = runtime.audit([str(exe_fix)], fixtures_out=out_exec)
            self.assertEqual((code, report), (0, ""))
            self.assertIn(f"exec\t{exe_fix.name}", out_exec.read_text().splitlines())

            # Failed execv(E2BIG) must NEVER credit FIXTURE_EXEC.
            out_e2big = Path(tmp) / "e2big.txt"
            code, report = runtime.audit(
                [sys.executable, "-B", "-c",
                 f"import os, errno\ntry:\n os.execv({str(exe_fix)!r}, ['x'] + ['a'*200000]*30)\n"
                 "except OSError as e:\n assert e.errno == errno.E2BIG"],
                fixtures_out=out_e2big)
            self.assertEqual((code, report), (0, ""))
            self.assertFalse(out_e2big.exists(), "failed execv(E2BIG) must not score FIXTURE_EXEC")

            out_dlopen = Path(tmp) / "dlopen.txt"
            code, report = runtime.audit(
                [sys.executable, "-B", "-c", f"import ctypes; ctypes.CDLL({str(audit_lib)!r})"],
                fixtures_out=out_dlopen)
            self.assertEqual((code, report), (0, ""))
            self.assertIn(f"dlopen\t{audit_lib.name}", out_dlopen.read_text().splitlines())

            out_noop = Path(tmp) / "noop.txt"
            code, report = runtime.audit(
                [sys.executable, "-B", "-c", f"from pathlib import Path; Path({str(exe_fix)!r}).is_file()"],
                fixtures_out=out_noop)
            self.assertEqual((code, report), (0, ""))
            self.assertFalse(out_noop.exists())

        # Generator-agnostic manifest.json: works with zero build.ninja, isolates qualification
        # targets, and rejects wrong event kind (exec cannot satisfy shared .so).
        audit_name, expected_gate, _ = ci.load_fixture_manifest()
        self.assertEqual(audit_name, "libruntime_exec_audit.so")
        self.assertEqual(len(expected_gate), 68)
        synthetic_gate = {**expected_gate, "libsynthetic_shared_fixture.so": "shared"}
        expected_typed = {
            ("dlopen" if kind == "shared" else "exec", name)
            for name, kind in synthetic_gate.items()
        }
        data = ci.inventory()
        req = ci.required_results(data).union(planner.RUST)
        with tempfile.TemporaryDirectory() as tmp:
            mf = Path(tmp) / "manifest.json"
            mf.write_text(json.dumps({
                "audit": "libruntime_exec_audit.so",
                "gate": synthetic_gate,
                "qualification": {
                    "sakamoto-fixture-flow-tcp-ovs-oracle": "shared",
                    "sakamoto-fixture-flow-tcp-ovs-diff": "executable",
                    "sakamoto-fixture-vpp-worker-notify": "executable",
                    "sakamoto-fixture-vpp-worker-sleep-gate": "executable",
                    "sakamoto-fixture-vpp-initial-barrier": "executable",
                    "sakamoto-fixture-root-dns-admission-legacy": "executable",
                },
            }))
            pool = gate.Pool(Path(tmp))
            pool.results = {name: "PASS" for name in req}
            pool.executed = set(req)
            pool.audited_pass_jobs = 1
            pool.observed_fixtures = (set(expected_typed) - {("dlopen", "libsynthetic_shared_fixture.so")}) | {
                ("exec", "libsynthetic_shared_fixture.so")
            }
            buf = io.StringIO()
            with patch.object(sys, "stdout", buf):
                pool.check_coverage(data, manifest_path=mf)
            self.assertEqual(pool.results["coverage"], "FAIL")
            self.assertIn("libsynthetic_shared_fixture.so(dlopen)", buf.getvalue())
            pool.observed_fixtures = set(expected_typed)
            buf2 = io.StringIO()
            with patch.object(sys, "stdout", buf2):
                pool.check_coverage(data, manifest_path=mf)
            self.assertEqual(pool.results["coverage"], "PASS")
            self.assertIn("fixtures_executed=69/69", buf2.getvalue())

    def test_b10_wrapper_and_ctest_command_position_checks(self):
        # Minor 1 / R13-N04 / R14-N03: unified command-position check across Shell, Python, and CTest.
        cm_tool, cg_tool = planner.CMAKE_ENV[0], runtime.TOOLS[7]
        cc_tool, gcc_tool = runtime.TOOLS[0], runtime.TOOLS[1]
        for bad_sh in (
            f'FOO="a b" {cm_tool} --version\n',
            f'FOO="a b;c" {cm_tool} --version\n',
            f"env -S '{cm_tool} --version'\n",
            f"env -S'{cm_tool} --version'\n",
            f'env -S "-i {cm_tool} --version"\n',
            f'env -S "-u SOMEVAR {cm_tool} --version"\n',
            f"sudo --user nobody {cm_tool} --version\n",
            f"/usr/bin/time -o out {cg_tool} test\n",
            f'timeout -k 2 5 {cg_tool} test\n',
            f'x=$({cm_tool} --version)\n',
            f'2>&1 {cc_tool} --version\n',
            f'{{ {cc_tool} --version; }}\n',
            f'while {cc_tool} --version; do :; done\n',
            f'&>/dev/null {cc_tool} --version\n',
            f'&> /dev/null {cc_tool} --version\n',
            f'python3 -c "import os;os.system(\'{cc_tool} --version\')"\n',
            f'python3 -c "import os;os.spawnlp(os.P_WAIT,\'{cc_tool}\',\'{cc_tool}\',\'--version\')"\n',
            f'python3 -c "import subprocess;cmd=[\'{cc_tool}\'];subprocess.run(cmd)"\n',
            f"python3 - <<'PY'\nimport subprocess\nsubprocess.run(['{cc_tool}'])\nPY\n",
            f'cat <<EOF\n$({cc_tool} --version)\nEOF\n',
            f"cat <<EOF\n'$({cc_tool} --version)'\nEOF\n",
            f"cat <<'END TEXT'\nfoo\nEND TEXT\n{cc_tool} --version\n",
            f"sh <<'EOF'\n{cc_tool} --version\nEOF\n",
            f"sh 3<<'EOF' <&'3'\n{cc_tool} --version\nEOF\n",
            f'sh 3<<\'EOF\' <&"3"\n{cc_tool} --version\nEOF\n',
            f"sh 3<<'EOF' 0<&'3'\n{cc_tool} --version\nEOF\n",
            f'x=$(( 1 << 2 ))\n{cc_tool} --version\n',
            f'(( x << 1 ))\n{cc_tool} --version\n',
        ):
            self.assertTrue(list(check_boundaries.hygiene("tests/host/fake.sh", bad_sh, ordinary=True)), bad_sh)
        for bad_py_extra in (
            f'import subprocess\ndef f(p=subprocess.run(["{cc_tool}", "--version"])):\n    pass\n',
            f'import subprocess\nflag = False\nfor _ in [0]:\n    flag = True\nsubprocess.run("{cc_tool} --version", shell=flag)\n',
            f'import subprocess\ncmd = "true"\nfor _ in [0]:\n    cmd = "{cc_tool} --version"\nsubprocess.run(cmd, shell=True)\n',
            f'import subprocess\ncmd = ["true", "--version"]\nfor _ in [0]:\n    cmd[0] = "{cc_tool}"\nsubprocess.run(cmd)\n',
            f'import subprocess\ncmd = ["echo", "{cc_tool}", "-c", "file.c"]\nfor _ in [0]:\n    cmd.pop(0)\nsubprocess.run(cmd)\n',
            f'import subprocess\ncmd = "true"\nif cond:\n    cmd = "{cc_tool} --version"\nelse:\n    cmd = "true"\nsubprocess.run(cmd, shell=True)\n',
            f'import subprocess\ncmd = "true"\nif cond:\n    cmd = "true"\nelse:\n    cmd = "{cc_tool} --version"\nsubprocess.run(cmd, shell=True)\n',
        ):
            self.assertTrue(list(check_boundaries.hygiene("tests/host/fake.py", bad_py_extra, ordinary=True)), bad_py_extra)
        for good_sh in (
            f'echo ";" {cm_tool} --version\n',
            f'echo ";" {cc_tool} --version\n',
            f'echo "ok; {cm_tool} --version"\n',
            f'echo \\; {cm_tool} --version\n',
            f'echo ok # ; {cm_tool} --version\n',
            f'echo ok # $({cm_tool} --version)\n',
            f'echo ok;# $({cc_tool} --version)\n',
            f'[[ -n foo && {cc_tool} == {cc_tool} ]] && echo ok\n',
            f"cat <<'EOF'\n$({cc_tool} --version)\nEOF\n",
            f"env -S 'echo hello' {cm_tool} --version\n",
            f'env -S "echo hello" {gcc_tool} --version\n',
            f'env -S "echo hello" {cg_tool} build\n',
            f"sh 3<<'EOF' </dev/null\n{cc_tool} --version\nEOF\n",
            f"sh <<'A' <<'B'\n{cc_tool} --version\nA\necho ok\nB\n",
            f"sh 3<<'EOF' <&3 </dev/null\n{cc_tool} --version\nEOF\n",
        ):
            self.assertFalse(list(check_boundaries.hygiene("tests/host/fake.sh", good_sh, ordinary=True)), good_sh)
        for bad_sh_heredoc in (
            f"cat <<'EOF'>out\ndata\nEOF\n{cc_tool} --version\n",
            f"cat <<'END TEXT'>/dev/null\ndata\nEND TEXT\n{cc_tool} --version\n",
            f"cat <<EOF#1\ndata\nEOF#1\n{cc_tool} --version\n",
            f"env -u FOO sh <<'EOF'\n{cc_tool} --version\nEOF\n",
            f"sh <<'A' <<'B'\necho ok\nA\n{cc_tool} --version\nB\n",
            f"sh 3<<'EOF' <&3\n{cc_tool} --version\nEOF\n",
        ):
            self.assertTrue(list(check_boundaries.hygiene("tests/host/fake.sh", bad_sh_heredoc, ordinary=True)), bad_sh_heredoc)
        for good_py in (
            f'import subprocess\nsubprocess.run(["echo", ";", "{cc_tool}", "--version"])\n',
            f'import subprocess\nsubprocess.run("echo ; {cc_tool} --version", shell=False)\n',
            f'import subprocess\nsubprocess.run(["env", "-S", "echo hello", "{gcc_tool}", "--version"])\n',
            f'import subprocess\nsubprocess.run(["{cc_tool}"], executable="/bin/true")\n',
            f'import subprocess\nsubprocess.run("{cc_tool} --version", shell=True, executable="/bin/true")\n',
            f'import subprocess\ncmd = ["{cc_tool}"]\nalias = cmd\nalias[0] = "echo"\nsubprocess.run(cmd)\n',
            f'import os\nos.spawnv(os.P_WAIT, "/bin/true", ["{cc_tool}", "--version"])\n',
            f'if False:\n    cmd = ["{cc_tool}", "--version"]\n',
        ):
            self.assertFalse(list(check_boundaries.hygiene("tests/host/fake.py", good_py, ordinary=True)), good_py)
        for bad_py_case in (
            f'import os\nos.spawnlp(os.P_WAIT, "{cc_tool}", "{cc_tool}", "--version")\n',
            f'import os\nos.spawnv(os.P_WAIT, "/usr/bin/{cc_tool}", ["x", "--version"])\n',
            f'import subprocess\ncmd = ["{cc_tool}"]\nsubprocess.run(cmd)\n',
            f'import subprocess\ntool = "{cc_tool}"\ncmd = [tool]\nsubprocess.run(cmd)\n',
            f'import subprocess\ncmd = ["/bin/true"]\ncmd[0] = "{cc_tool}"\nsubprocess.run(cmd)\n',
            f'import subprocess\ncmd = ["echo"]\nalias = cmd\nalias[0] = "{cc_tool}"\nsubprocess.run(cmd)\n',
            f'import subprocess\ncmd = []\nalias = cmd\nalias.append("{cc_tool}")\nsubprocess.run(cmd)\n',
            f'import subprocess\ncmd = ["echo"]\nalias = cmd\nalias[:] = ["{cc_tool}"]\nsubprocess.run(cmd)\n',
            f'import subprocess\ncmd = ["echo", "{cc_tool}"]\ncmd.reverse()\nsubprocess.run(cmd)\n',
            f'import subprocess\ncmd = ["echo", "{cc_tool}"]\ncmd.remove("echo")\nsubprocess.run(cmd)\n',
            f'import subprocess\ncmd = ["echo"]\nalias = cmd\nif True:\n    alias[0] = "{cc_tool}"\nsubprocess.run(cmd)\n',
            f'import subprocess\nflag = True\nsubprocess.run("{cc_tool} --version", shell=flag)\n',
            f'import subprocess\nsubprocess.Popen("{cc_tool} --version", -1, None, None, None, None, None, True, True)\n',
            f'import subprocess\nsubprocess.run("{cc_tool} --version", shell=1)\n',
            f'import subprocess\nsubprocess.run(["echo"], executable="{cc_tool}")\n',
            f'import subprocess\nsubprocess.run("{cc_tool} --version", shell=True, executable="/bin/sh")\n',
            f'import subprocess\nsubprocess.run(["{cc_tool} --version"], shell=True, executable="/bin/sh")\n',
            f'import subprocess\nsubprocess.run(["sh", "-c", "{cc_tool} --version"], executable="/bin/sh")\n',
            # R22 Minor 1 / R22-N03: alternative-valued mutation, branch-surviving alias, try/finally, 3-iter & unbounded loop.
            f'import subprocess\ncmd = ["true", "--version"]\nif flag:\n    tool = "true"\nelse:\n    tool = "{cc_tool}"\ncmd[0] = tool\nsubprocess.run(cmd)\n',
            f'import subprocess\ncmd = ["echo", "{cc_tool}", "-c", "file.c"]\nalias = cmd\nif flag:\n    cmd.append("-g")\nalias.pop(0)\nsubprocess.run(cmd)\n',
            f'import subprocess\ncmd = ["true", "--version"]\ntry:\n    cmd[0] = "{cc_tool}"\nfinally:\n    subprocess.run(cmd)\n',
            f'import subprocess\ncmd = ["a", "b", "c", "{cc_tool}"]\nfor _ in [0, 1, 2]:\n    cmd.pop(0)\nsubprocess.run(cmd)\n',
            f'import subprocess\ncmd = ["a", "b", "{cc_tool}"]\nfor _ in unknown_iter:\n    cmd.pop(0)\nsubprocess.run(cmd)\n',
            # R23 Minor 1 / R23-N03: try mid-body exc state, literal loop target binding, post-break dead code, 33+ world overflow alias.
            f'import subprocess\ncmd = ["echo", "-c", "file.c"]\ntry:\n    cmd[0] = "{cc_tool}"\n    int("x")\n    cmd[0] = "echo"\nexcept ValueError:\n    pass\nsubprocess.run(cmd)\n',
            f'import subprocess\ncmd = ["echo", "-c", "file.c"]\nfor tool in ["{cc_tool}"]:\n    cmd[0] = tool\nsubprocess.run(cmd)\n',
            f'import subprocess\ncmd = ["{cc_tool}", "--version"]\nfor _ in [0]:\n    break\n    cmd[0] = "echo"\nsubprocess.run(cmd)\n',
            (
                'import subprocess\ncmd = ["echo", "ok"]\nalias = ["echo", "other"]\n'
                + "".join(f"if flag_{k}:\n    v{k} = 'a'\nelse:\n    v{k} = 'b'\n" for k in range(6))
                + f'if flag_last:\n    alias = cmd\nalias[0] = "{cc_tool}"\nsubprocess.run(cmd)\n'
            ),
            # R24 Minor 1 / R24-N02: finally-on-break mutation, nested try exc state, and >16-element literal for binding.
            f'import subprocess\ncmd = ["echo", "ok"]\nfor _ in [0]:\n    try:\n        break\n    finally:\n        cmd[0] = "{cc_tool}"\nsubprocess.run(cmd)\n',
            f'import subprocess\ncmd = ["echo", "ok"]\ntry:\n    if flag:\n        cmd[0] = "{cc_tool}"\n        int("x")\n        cmd[0] = "echo"\nexcept ValueError:\n    pass\nsubprocess.run(cmd)\n',
            'import subprocess\ncmd = ["echo", "ok"]\nfor tool in [' + ', '.join(['"echo"'] * 19 + [f'"{cc_tool}"']) + ']:\n    cmd[0] = tool\nsubprocess.run(cmd)\n',
            # R25 Minor 1 / R25-N04: `finally` `break` suppresses raised exception; long loop (>64) preserves list aliasing.
            f'import subprocess\ncmd = ["echo", "ok"]\nfor _ in [0]:\n    try:\n        raise RuntimeError("boom")\n    finally:\n        cmd[0] = "{cc_tool}"\n        break\nsubprocess.run(cmd)\n',
            f'import subprocess\ncmd = ["echo", "ok"]\nfor x in [' + ', '.join(['"echo"'] * 65) + f', cmd]:\n    if flag:\n        x[0] = "{cc_tool}"\nsubprocess.run(cmd)\n',
            # R26 Minor 1 / R26-N09: `for cmd[0] in [...]` subscript target & unbound `list.reverse(cmd)`.
            f'import subprocess\ncmd = ["echo", "--version"]\nfor cmd[0] in ["{cc_tool}"]:\n    pass\nsubprocess.run(cmd)\n',
            f'import subprocess\ncmd = ["echo", "--version"]\ncmd[1] = "{cc_tool}"\nlist.reverse(cmd)\nsubprocess.run(cmd)\n',
            # R27-N07: tuple loop target destructuring into `cmd[0]` & >1024-element tail ending in forbidden tool.
            f'import subprocess\ncmd = ["echo", "-c", "file.c"]\nfor label, cmd[0] in [("tag", "{cc_tool}")]:\n    pass\nsubprocess.run(cmd)\n',
            f'import subprocess\ncmd = ["echo", "-c", "file.c"]\nfor cmd[0] in ["echo"] * 1024 + ["echo", "{cc_tool}"]:\n    pass\nsubprocess.run(cmd)\n',
        ):
            self.assertTrue(list(check_boundaries.hygiene("tests/host/fake.py", bad_py_case, ordinary=True)), bad_py_case)
        # Positive contrasts: 33+ world safe alias, 65-elem & >256 deterministic final overwrite, and 65/300-elem immediate break.
        safe_overflow_py = (
            'import subprocess\ncmd = ["echo", "ok"]\nalias = ["echo", "other"]\n'
            + "".join(f"if flag_{k}:\n    v{k} = 'a'\nelse:\n    v{k} = 'b'\n" for k in range(6))
            + 'if flag_last:\n    alias = cmd\nalias[0] = "echo"\nsubprocess.run(cmd)\n'
        )
        elts65_safe = ", ".join(['"echo"'] * 63 + [f'"{cc_tool}"', '"echo"'])
        elts65_brk = ", ".join(['"echo"'] * 64 + [f'"{cc_tool}"'])
        elts300_brk = ", ".join(['"echo"'] * 300 + [f'"{cc_tool}"'])
        for safe_py_case in (
            safe_overflow_py,
            f'import subprocess\ncmd = ["echo", "--version"]\nfor t in [{elts65_safe}]:\n    cmd[0] = t\nsubprocess.run(cmd)\n',
            f'import subprocess\ncmd = ["echo", "-c", "file.c"]\nfor cmd[0] in ["echo"] * 299 + ["echo", "{cc_tool}", "echo"]:\n    pass\nsubprocess.run(cmd)\n',
            f'import subprocess\ncmd = ["echo", "--version"]\nfor t in [{elts65_brk}]:\n    cmd[0] = t\n    break\nsubprocess.run(cmd)\n',
            f'import subprocess\ncmd = ["echo", "--version"]\nfor t in [{elts300_brk}]:\n    cmd[0] = t\n    break\nsubprocess.run(cmd)\n',
        ):
            self.assertFalse(list(check_boundaries.hygiene("tests/host/fake.py", safe_py_case, ordinary=True)), safe_py_case)
        for good_ct in (
            f'add_test(NAME t COMMAND echo ";" {cm_tool} --version)',
            f'add_test(NAME t COMMAND echo ";" {cc_tool} --version)',
            f'add_test(NAME t COMMAND env -S "echo hello" {cm_tool} --version)',
            f'add_test(NAME t COMMAND env -S "echo hello" {gcc_tool} --version)',
            f'add_test(NAME t COMMAND python3 -c "import subprocess;subprocess.run([\'{cc_tool}\'],executable=\'/bin/true\')")',
            f'add_test(NAME t COMMAND python3 -c "import subprocess;subprocess.run(\'{cc_tool} --version\',shell=True,executable=\'/bin/true\')")',
            f'add_test(NAME t COMMAND python3 -c "import os;os.spawnv(os.P_WAIT,\'/bin/true\',[\'{cc_tool}\',\'--version\'])")',
        ):
            self.assertFalse(list(check_boundaries.ctest_commands("CMakeLists.txt", good_ct)), good_ct)
        for bad_ct in (
            f'add_test(NAME t COMMAND sudo --user nobody {cm_tool} --version)',
            f'add_test(NAME t COMMAND env -S "-i {cm_tool} --version")',
            f'add_test(NAME t COMMAND python3 -c "import subprocess; subprocess.run([\'{cc_tool}\'])")',
            f'add_test(NAME t COMMAND python3 -c "import os;os.system(\'{cc_tool} --version\')")',
            f'add_test(NAME t COMMAND python3 -c "import os;os.spawnlp(os.P_WAIT,\'{cc_tool}\',\'{cc_tool}\',\'--version\')")',
            f'add_test(NAME t COMMAND python3 -c "import subprocess;cmd=[\'{cc_tool}\'];subprocess.run(cmd)")',
            f'add_test(NAME t COMMAND python3 -c "import subprocess;cmd=[\'echo\'];a=cmd;a[0]=\'{cc_tool}\';subprocess.run(cmd)")',
            f'add_test(NAME t COMMAND python3 -c "import subprocess;subprocess.run(\'{cc_tool} --version\',shell=True,executable=\'/bin/sh\')")',
            f'add_test(NAME t COMMAND python3 -c "import subprocess;subprocess.run([\'{cc_tool} --version\'],shell=True,executable=\'/bin/sh\')")',
        ):
            self.assertTrue(list(check_boundaries.ctest_commands("CMakeLists.txt", bad_ct)), bad_ct)
        bad_py = f'cmd = [\n    "env",\n    "FOO=1",\n    "{cm_tool}",\n    "--version",\n]\n'
        self.assertTrue(list(check_boundaries.hygiene("tests/host/fake.py", bad_py, ordinary=True)), bad_py)

    def test_static_fixture_consumption_soundness(self):
        # R4-P2-03 / R11-N01 / R12-N01 / R13-N01 / R14-N01: unified abstract value model soundness.
        targets, linked = ci.fixture_targets()
        vpn_src = ci.HOST / "fixture-build/batch/vpn_return.py"
        for label, src in (
            ("unmatched-match", 'mode = "capture"\nmatch mode:\n    case "return":\n        run("vpn-return-0")\n'),
            ("try-return-then-call", 'def f():\n    try:\n        return\n    except Exception:\n        pass\n    run("vpn-return-0")\nf()\n'),
            ("main-sysexit-then-call", 'import sys\ndef main():\n    sys.exit(0)\n    run("vpn-return-0")\nmain()\n'),
            ("unawaited-async", 'async def f():\n    run("vpn-return-0")\nf()\n'),
            ("callee-exit-then-call", 'import sys\ndef bail():\n    sys.exit(0)\ndef main():\n    bail()\n    run("vpn-return-0")\nmain()\n'),
            ("locate-without-exec", 'def main():\n    linked_fixture("vpn-return-0", [])\nmain()\n'),
            ("locate-then-unrelated-exec", 'import subprocess\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    subprocess.run(["/bin/true"])\nmain()\n'),
            ("empty-for-loop-exec", 'import subprocess\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    for _ in ():\n        subprocess.run([b])\nmain()\n'),
            ("arg-not-argv0", 'import subprocess\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    subprocess.run(["/bin/true", b])\nmain()\n'),
            ("list-tuple-arg", 'import subprocess\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    subprocess.run(list(("/bin/true", b)))\nmain()\n'),
            ("helper-returns-cmd", 'import subprocess\ndef mk(b): return ["/bin/true", b]\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    subprocess.run(mk(b))\nmain()\n'),
            ("starred-cmd", 'import subprocess\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    cmd = ["/bin/true", b]\n    subprocess.run([*cmd])\nmain()\n'),
            ("subscript-overwrite", 'import subprocess\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    cmd = [b]\n    cmd[0] = "/bin/true"\n    subprocess.run(cmd)\nmain()\n'),
            ("list-alias-overwrite", 'import subprocess\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    cmd = [b]\n    other = cmd\n    other[0] = "/bin/true"\n    subprocess.run(cmd)\nmain()\n'),
            ("chained-alias-insert", 'import subprocess\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    a = c = [b]\n    c.insert(0, "/bin/true")\n    subprocess.run(a)\nmain()\n'),
            ("helper-mutates-list", 'import subprocess\ndef mut(xs):\n    xs[0] = "/bin/true"\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    cmd = [b]\n    mut(cmd)\n    subprocess.run(cmd)\nmain()\n'),
            ("repeat-helper-mutates-list", 'import subprocess\ndef mut(xs):\n    xs[0] = "/bin/true"\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    cmd = [b]\n    mut(cmd)\n    cmd = [b]\n    mut(cmd)\n    subprocess.run(cmd)\nmain()\n'),
            ("returned-list-alias", 'import subprocess\ndef id_fn(xs): return xs\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    cmd = [b]\n    r = id_fn(cmd)\n    r[0] = "/bin/true"\n    subprocess.run(cmd)\nmain()\n'),
            ("del-cmd-0", 'import subprocess\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    cmd = [b, "/bin/true"]\n    del cmd[0]\n    subprocess.run(cmd)\nmain()\n'),
            ("remove-fixture", 'import subprocess\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    cmd = [b]\n    cmd.remove(b)\n    subprocess.run(cmd)\nmain()\n'),
            ("clear-then-loop", 'import subprocess\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    cmd = [b]\n    cmd.clear()\n    for x in cmd:\n        subprocess.run([x])\nmain()\n'),
            ("genexpr-constant", 'import subprocess\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    subprocess.run(list("/bin/true" for _ in [b]))\nmain()\n'),
            ("genexpr-shadow-outer", 'import subprocess\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    x = [b]\n    subprocess.run(list(x[0] for x in [["/bin/true"]]))\nmain()\n'),
            ("sorted-cmd", 'import subprocess\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    subprocess.run(sorted([str(b), "/bin/true"]))\nmain()\n'),
            ("sorted-var-cmd", 'import subprocess\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    cmd = sorted([str(b), "/bin/true"], key=len)\n    subprocess.run(cmd)\nmain()\n'),
            ("sorted-var-idx0", 'import subprocess\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    cmd = sorted([str(b), "/bin/true"], key=len)\n    subprocess.run([cmd[0]])\nmain()\n'),
            ("executable-override", 'import subprocess\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    subprocess.run([b], executable="/bin/true")\nmain()\n'),
            ("popen-3rd-arg-override", 'import subprocess\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    subprocess.Popen([b], -1, "/bin/true")\nmain()\n'),
            ("dict-get-fallback", 'import subprocess\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    d = {"exe": "/bin/true"}\n    subprocess.run([d.get("exe", b)])\nmain()\n'),
            ("literal-executable-override", 'import subprocess\nsubprocess.run(["sakamoto-fixture-vpn-return-0"], executable="/bin/true")\n'),
            ("opaque-kwargs-override", 'import subprocess\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    subprocess.run([b], **{"executable": "/bin/true"})\nmain()\n'),
            ("reassigned-scalar", 'import subprocess\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    b = "/bin/true"\n    subprocess.run([b])\nmain()\n'),
            ("reassigned-empty-iter", 'import subprocess\ndef main():\n    xs = variants("vpn-return", ("0",))\n    xs = ()\n    for b in xs:\n        subprocess.run([b])\nmain()\n'),
            ("caller-local-does-not-leak", 'import subprocess\ng = "/bin/true"\ndef f(): subprocess.run([g])\ndef main():\n    g = linked_fixture("vpn-return-0", [])\n    f()\nmain()\n'),
            ("shadowed-param-pos", 'import subprocess\ndef run_it(b):\n    subprocess.run([b])\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    run_it("/bin/true")\nmain()\n'),
            ("shadowed-param-kw", 'import subprocess\ndef run_it(b):\n    subprocess.run([b])\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    run_it(b="/bin/true")\nmain()\n'),
            ("shadowed-param-default", 'import subprocess\ndef run_it(b="/bin/true"):\n    subprocess.run([b])\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    run_it()\nmain()\n'),
            ("default-def-time-binding", 'import subprocess\nd = "/bin/true"\ndef pick(x=d): return x\nd = linked_fixture("vpn-return-0", [])\nsubprocess.run([pick()])\n'),
            ("global-reassigned-cache", 'import subprocess\ndef pick(): return b\nb = linked_fixture("vpn-return-0", [])\npick()\nb = "/bin/true"\nsubprocess.run([pick()])\n'),
            ("starred-overrides-default", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\ndef run_it(x=b): subprocess.run([x])\nargs = ["/bin/true"]\nrun_it(*args)\n'),
            ("kwargs-overrides-default", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\ndef run_it(x=b): subprocess.run([x])\nkw = {"x": "/bin/true"}\nrun_it(**kw)\n'),
            ("call-return-isolated", 'import subprocess\ndef pick(x): return x\ndef main():\n    b = linked_fixture("vpn-return-0", [])\n    a = pick(b)\n    c = pick("/bin/true")\n    subprocess.run([c])\nmain()\n'),
            ("remove-shrinks-loop", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nxs = [b]\nxs.remove(b)\nfor _ in xs:\n    subprocess.run([b])\n'),
            ("slice-del-empties-loop", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nxs = [b]\ndel xs[:]\nfor _ in xs:\n    subprocess.run([b])\n'),
            ("direct-return-subscript", 'import subprocess\ndef same(a): return a\nb = linked_fixture("vpn-return-0", [])\ncmd = [b]\nsame(cmd)[0] = "/bin/true"\nsubprocess.run(cmd)\n'),
            ("direct-return-clear", 'import subprocess\ndef same(a): return a\nb = linked_fixture("vpn-return-0", [])\nxs = [b]\nsame(xs).clear()\nfor _ in xs:\n    subprocess.run([b])\n'),
            ("sorted-alias-clear", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\ns = sorted([b])\na = s\na.clear()\nfor x in s:\n    subprocess.run([x])\n'),
            ("nested-closure-local", 'import subprocess\nx = linked_fixture("vpn-return-0", [])\ndef outer():\n    x = "/bin/true"\n    def inner(): subprocess.run([x])\n    inner()\nouter()\n'),
            ("for-cmd-nested-list", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nfor cmd in [["/bin/true", b]]:\n    subprocess.run(cmd)\n'),
            ("for-early-break", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nfor x in ["/bin/true", b]:\n    subprocess.run([x])\n    break\n'),
            ("tuple-assign-overwrite", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\ncmd = [b, "a"]\ncmd[0], cmd[1] = "/bin/true", "b"\nsubprocess.run(cmd)\n'),
            ("nested-box-alias", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\ncmd = [b]\nbox = [cmd]\nbox[0][0] = "/bin/true"\nsubprocess.run(cmd)\n'),
            ("augassign-mul-zero", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\ncmd = [b]\ncmd *= 0\ncmd.append("/bin/true")\nsubprocess.run(cmd)\n'),
            ("loop-live-clear", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nxs = ["/bin/true", b]\nfor x in xs:\n    subprocess.run([x])\n    xs.clear()\n'),
            ("loop-if-true-break", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nfor x in ["/bin/true", b]:\n    subprocess.run([x])\n    if True:\n        break\n'),
            ("empty-sorted-starred", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nfor _ in [*sorted([])]:\n    subprocess.run([b])\n'),
            ("unordered-slice-del", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nu = sorted(["/bin/true", b])\ndel u[:1]\nfor x in u:\n    subprocess.run([x])\n'),
            ("boolop-true-and-clear", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\ncmd = [b]\nTrue and cmd.clear()\ncmd.append("/bin/true")\nsubprocess.run(cmd)\n'),
            ("tuple-unpack-call-return-subscript", 'import subprocess\ndef same(x): return x\nb = linked_fixture("vpn-return-0", [])\ncmd = [b, "x"]\nsame(cmd)[0], cmd[1] = "/bin/true", "y"\nsubprocess.run(cmd)\n'),
            ("explicit-global-bypasses-closure", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nx = "/bin/true"\ndef outer():\n    x = b\n    def inner():\n        global x\n        subprocess.run([x])\n    inner()\nouter()\n'),
            ("star-unpack-exhausts-iter", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\npairs = zip([b], [1])\nrows = [*pairs]\nfor x, _ in pairs:\n    subprocess.run([x])\n'),
            ("extend-exhausts-iter", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\npairs = zip([b], [1])\nrows = []\nrows.extend(pairs)\nfor x, _ in pairs:\n    subprocess.run([x])\n'),
            ("listcomp-exhausts-iter", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\npairs = zip([b], [1])\nrows = [p for p in pairs]\nfor x, _ in pairs:\n    subprocess.run([x])\n'),
            ("zip-left-to-right-consumes-first", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nit = iter([b])\nlist(zip(it, []))\nfor x in it:\n    subprocess.run([x])\n'),
            ("unordered-next-no-identity", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nit = iter(sorted([str(b), "/bin/true"], key=len))\nsubprocess.run([next(it)])\n'),
            ("nested-partial-enumerate", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nit = iter(sorted(["/bin/true", str(b)], key=len, reverse=True))\nnext(it)\nfor _, x in enumerate(it):\n    subprocess.run([x])\n'),
            ("unordered-short-zip-iter", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nfor x, _ in zip(sorted(["/bin/true", str(b)]), iter([0])):\n    subprocess.run([x])\n'),
            ("unordered-break-then-reloop", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nit = iter(sorted(["/bin/true", str(b)]))\nfor x in it:\n    break\nfor x in it:\n    subprocess.run([x])\n'),
            ("ifexp-true-clears-cmd", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\ncmd = [b]\ncmd.clear() if True else None\ncmd.append("/bin/true")\nsubprocess.run(cmd)\n'),
            ("growing-list-bounded-break-x", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nxs = [0]\nfor x in xs:\n    if x:\n        break\n    xs.append(1)\n    subprocess.run([b])\n'),
            ("growing-list-bounded-len", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nxs = [0]\nfor x in xs:\n    if len(xs) == 2:\n        break\n    xs.append(1)\n    subprocess.run([b])\n'),
            ("exponential-doubling-extend", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nxs = [0]\nfor _ in xs:\n    xs.extend(xs)\n    subprocess.run([b])\n'),
            ("exponential-doubling-iadd", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nxs = [0]\nfor _ in xs:\n    xs += xs\n    subprocess.run([b])\n'),
            ("exponential-doubling-imul", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nxs = [0]\nfor _ in xs:\n    xs *= 2\n    subprocess.run([b])\n'),
            ("unconverged-retracts-spawned-and-var", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nxs = [0]\ncmd = []\nfor x in xs:\n    cmd = [b]\n    subprocess.run(["sakamoto-fixture-vpn-return-0"])\n    xs.append(x)\nsubprocess.run(cmd)\n'),
            ("extend-genexpr-exhausts-iter", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\npairs = zip([b], [1])\nrows = []\nrows.extend(x for x in pairs)\nfor x, _ in pairs:\n    subprocess.run([x])\n'),
            ("nested-comp-exhausts-iter", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\npairs = zip([b], [1])\n_ = [x for _ in [0] for x in pairs]\nfor x, _ in pairs:\n    subprocess.run([x])\n'),
            ("starred-unpack-assign-exhausts-iter", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\npairs = zip([b], [1])\nhead, *rest = pairs\nfor x, _ in pairs:\n    subprocess.run([x])\n'),
            ("any-short-circuit-no-default-credit", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nit = iter(["yes", "/bin/true"])\nany(it)\nsubprocess.run([next(it, b)])\n'),
            ("comp-side-effect-clears-cmd", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\ncmd = [b]\n_ = [cmd.clear() for _ in [0]]\nsubprocess.run(cmd)\n'),
            ("unordered-break-clears-loop-var", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nfor x in sorted([str(b), "/bin/true"]):\n    break\nsubprocess.run([x])\n'),
            ("starred-left-to-right-eval", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nit = iter(["/bin/true"])\ncmd = [*it, next(it, b)]\nsubprocess.run([cmd[0]])\n'),
            ("enum-overflow-marks-inner-unknown", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nit = iter(["x"] * 257)\nlist(enumerate(it))\nsubprocess.run([next(it, b)])\n'),
            ("overflow-seq-unknown-pos-not-exhausted", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nit = iter(["/bin/true"] * 513)\nsubprocess.run([next(it, b)])\n'),
            ("rollback-invalidates-external-iter", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nit = iter(["/bin/true"])\nfor i in [0] * 257:\n    if i == 0:\n        break\n    next(it, None)\nsubprocess.run([next(it, b)])\n'),
            ("gen-eager-outer-iterable-bind", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nit = iter([b])\ng = (x for x in it)\nother = it\nit = iter([])\nlist(g)\nfor x in other:\n    subprocess.run([x])\n'),
            ("any-gen-pop-side-effect", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\ncmd = [b, "/bin/true"]\nany(cmd.pop(0) for _ in [0])\nsubprocess.run(cmd)\n'),
            ("any-gen-clear-side-effect", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\ncmd = [b, "/bin/true"]\nany(cmd.clear() for _ in [0])\nsubprocess.run(cmd)\n'),
            ("comp-unknown-filter-no-credit", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\n[subprocess.run([b]) for x in [0] if x]\n'),
            ("enumerate-gen-exhausts-pairs", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\npairs = zip([b], [1])\nrows = list(enumerate(x for x in pairs))\nfor x, _ in pairs:\n    subprocess.run([x])\n'),
            ("zip-empty-then-gen-no-default-credit", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nit = iter(["/bin/true"])\ng = (x for x in it)\nlist(zip([], g))\nsubprocess.run([next(it, b)])\n'),
            ("comp-budget-overflow-rollback", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\ncmd = ["/bin/true", b]\n[cmd.reverse() for _ in [0] * 257]\nsubprocess.run(cmd)\n'),
        ):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                fake = Path(tmp) / "fake.py"
                fake.write_text(src)
                self.assertFalse(ci.consumed(vpn_src, fake, targets, linked))
        # Global analysis budget bounds cubic nested loops without memory blowup.
        fc_cubic = ci.FixtureCalls().analyze(ast.parse(
            'import subprocess\nb = linked_fixture("vpn-return-0", [])\n'
            'for x in [0] * 16:\n'
            '    if x == 0:\n'
            '        break\n'
            '    for y in [0] * 16:\n'
            '        for z in [0] * 16:\n'
            '            data = [0] * 32\n'
            '            data.append(1)\n'
            'subprocess.run([b])\n'
        ))
        self.assertGreaterEqual(fc_cubic.unconverged_loops, 1)
        self.assertLessEqual(fc_cubic._total_steps_box[0], ci._MAX_TOTAL_STEPS + 10)
        # Exact 256-item finite loop completes cleanly (unconverged_loops == 0); 257 triggers unconverged_loops == 1.
        fc_256 = ci.FixtureCalls().analyze(ast.parse("xs = ['x'] * 256\nfor x in xs:\n    pass\n"))
        self.assertEqual(fc_256.unconverged_loops, 0)
        fc_257 = ci.FixtureCalls().analyze(ast.parse("xs = ['x'] * 257\nfor x in xs:\n    pass\n"))
        self.assertEqual(fc_257.unconverged_loops, 1)
        # CLI allow_cli_branches still honors statically False ast.IfExp in `for` iterables.
        fc_cli_false = ci.FixtureCalls(allow_cli_branches=True).analyze(ast.parse(
            'import subprocess\nb = linked_fixture("vpn-return-0", [])\nfor x in ([b] if False else []):\n    subprocess.run([x])\n'
        ))
        self.assertEqual(fc_cli_false.names, set())
        for label, src in (
            ("pos-literal-executable", 'import subprocess\nsubprocess.run(["/bin/true"], executable="sakamoto-fixture-vpn-return-0")\n'),
            ("pos-starred-empty", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\nsubprocess.run([*[], b])\n'),
            ("pos-overwrite-to-fixture", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\ncmd = ["/bin/true"]\ncmd[0] = b\nsubprocess.run(cmd)\n'),
            ("pos-insert-after-0", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\ncmd = [b]\ncmd.insert(1, "x")\nsubprocess.run(cmd)\n'),
            ("pos-pop-tail", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\ncmd = [b, "x"]\ncmd.pop()\nsubprocess.run(cmd)\n'),
            ("pos-remove-tail-literal", 'import subprocess\nb = linked_fixture("vpn-return-0", [])\ncmd = [b, "x"]\ncmd.remove("x")\nsubprocess.run(cmd)\n'),
        ):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                fake = Path(tmp) / "fake.py"
                fake.write_text(src)
                self.assertTrue(ci.consumed(vpn_src, fake, targets, linked))
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (t / "hmod.py").write_text('import subprocess\nd = "/bin/true"\ndef run_h(x=d):\n    subprocess.run([x])\n')
            (t / "cons.py").write_text('from hmod import run_h\nd = linked_fixture("vpn-return-0", [])\nrun_h()\n')
            self.assertEqual(ci.python_calls(t / "cons.py").names, set())
            (t / "state_mod.py").write_text('saved = None\ndef save(x):\n    global saved\n    saved = x\ndef clobber():\n    saved[0] = "/bin/true"\n')
            (t / "state_cons.py").write_text('import subprocess\nfrom state_mod import save, clobber\nb = linked_fixture("vpn-return-0", [])\ncmd = [b]\nsave(cmd)\nclobber()\nsubprocess.run(cmd)\n')
            self.assertEqual(ci.python_calls(t / "state_cons.py").names, set())
        idx_calls = ci.FixtureCalls().analyze(ast.parse(
            'import subprocess\n'
            'bins = variants("http-policy", ("batch", "availability", "current"))\n'
            'subprocess.run([bins[0]])\n'
        ))
        self.assertEqual(idx_calls.names, {"http-policy-batch"})
        neg_idx_calls = ci.FixtureCalls().analyze(ast.parse(
            'import subprocess\n'
            'bins = variants("http-policy", ("batch", "availability", "current"))\n'
            'subprocess.run([bins[-1]])\n'
        ))
        self.assertEqual(neg_idx_calls.names, {"http-policy-current"})
        sorted_idx = ci.FixtureCalls().analyze(ast.parse(
            'import subprocess\n'
            'bins = variants("http-policy", ("batch", "availability", "current"))\n'
            'subprocess.run([sorted(bins)[-1]])\n'
        ))
        self.assertEqual(sorted_idx.names, set())
        for zip_expr in ('zip(bins, (("batch",),))', 'zip(bins, sorted((("batch",),)))', 'zip(bins, enumerate((("batch",),)))'):
            short_zip = ci.FixtureCalls().analyze(ast.parse(
                'import subprocess\n'
                'bins = variants("http-policy", ("batch", "availability", "current"))\n'
                f'for b, c in {zip_expr}:\n'
                '    subprocess.run([b])\n'
            ))
            self.assertEqual(short_zip.names, {"http-policy-batch"}, zip_expr)
        saved_short_zip = ci.FixtureCalls().analyze(ast.parse(
            'import subprocess\n'
            'bins = variants("http-policy", ("batch", "availability", "current"))\n'
            'pairs = zip(sorted(bins), (1,))\n'
            'for b, _ in pairs:\n'
            '    subprocess.run([b])\n'
        ))
        self.assertEqual(saved_short_zip.names, set())
        exhausted_zip = ci.FixtureCalls().analyze(ast.parse(
            'import subprocess\n'
            'bins = variants("http-policy", ("batch", "availability", "current"))\n'
            'pairs = zip(bins, (1, 2, 3))\n'
            'list(pairs)\n'
            'for b, _ in pairs:\n'
            '    subprocess.run([b])\n'
        ))
        self.assertEqual(exhausted_zip.names, set())
        cleared_zip_input = ci.FixtureCalls().analyze(ast.parse(
            'import subprocess\n'
            'bins = list(variants("http-policy", ("batch", "availability", "current")))\n'
            'pairs = zip(bins, (1, 2, 3))\n'
            'bins.clear()\n'
            'for b, _ in pairs:\n'
            '    subprocess.run([b])\n'
        ))
        self.assertEqual(cleared_zip_input.names, set())
        next_zip = ci.FixtureCalls().analyze(ast.parse(
            'import subprocess\n'
            'bins = variants("http-policy", ("batch", "availability", "current"))\n'
            'pairs = zip(bins, (1, 2, 3))\n'
            'next(pairs)\n'
            'for b, _ in pairs:\n'
            '    subprocess.run([b])\n'
        ))
        self.assertEqual(next_zip.names, {"http-policy-availability", "http-policy-current"})
        full_sorted_zip = ci.FixtureCalls().analyze(ast.parse(
            'import subprocess\n'
            'bins = variants("http-policy", ("batch", "availability", "current"))\n'
            'pairs = zip(sorted(bins), (1, 2, 3))\n'
            'for b, _ in pairs:\n'
            '    subprocess.run([b])\n'
        ))
        self.assertEqual(full_sorted_zip.names, {"http-policy-batch", "http-policy-availability", "http-policy-current"})
        early_break_http = ci.FixtureCalls().analyze(ast.parse(
            'import subprocess\n'
            'bins = variants("http-policy", ("batch", "availability", "current"))\n'
            'for b in bins:\n'
            '    subprocess.run([b])\n'
            '    break\n'
        ))
        self.assertEqual(early_break_http.names, {"http-policy-batch"})
        early_return_http = ci.FixtureCalls().analyze(ast.parse(
            'import subprocess\n'
            'def run():\n'
            '    bins = variants("http-policy", ("batch", "availability", "current"))\n'
            '    for b in bins:\n'
            '        subprocess.run([b])\n'
            '        return\n'
            'run()\n'
        ))
        self.assertEqual(early_return_http.names, {"http-policy-batch"})
        so_calls = ci.FixtureCalls().analyze(ast.parse(
            'import ctypes\nfrom pathlib import Path\n'
            'd = Path("/tmp")\n'
            'paths = (d / "libpolicy_reference_base.so", d / "libpolicy_reference_prepared.so")\n'
            'dup = tuple(paths[0].resolve() for path in paths)\n'
            'ctypes.CDLL(str(dup[0]))\n'
            'ctypes.CDLL(str(dup[-1]))\n'
        ))
        self.assertEqual(so_calls.dlopen_libraries, {"libpolicy_reference_base.so"})
        # R20 P2-01/P2-02/R20-N01/R20-N04: fail-closed budget exhaustion, lazy 1-by-1 generator stepping,
        # fresh per-iteration generator instances, and comprehension-target alias invalidation under `any()`.
        for r20_py in (
            'import subprocess\nbinary = fixture("vpp-worker-notify")\nfor i in [0] * 16:\n    for j in [0] * 256:\n        pass\ncmd = [binary, "/bin/true"]\nfor i in [0]:\n    cmd.pop(0)\nsubprocess.run(cmd)\n',
            'import subprocess\nbinary = fixture("vpp-worker-notify")\ncmd = [binary, "/bin/true"]\n[cmd.reverse() for _ in [0] * 513]\nsubprocess.run([cmd[0]])\n',
            'import subprocess\nbinary = fixture("vpp-worker-notify")\nit = iter(["/bin/true"] * 2)\nrows = enumerate(x for x in it)\nnext(rows)\nsubprocess.run([next(it, binary)])\n',
            'import subprocess\nbinary = fixture("vpp-worker-notify")\ncmd = [binary, binary, "/bin/true"]\nfor i in [0, 1]:\n    list(cmd.pop(0) for _ in [0])\nsubprocess.run(cmd)\n',
            'import subprocess\nbinary = fixture("vpp-worker-notify")\ncmd = [binary, "/bin/true"]\nlist(zip((cmd.reverse() for _ in [0, 1]), []))\nsubprocess.run([cmd[0]])\n',
            'import subprocess\nbinary = fixture("vpp-worker-notify")\ncmd = [binary]\nany(x.clear() for x in [cmd])\ncmd.append("/bin/true")\nsubprocess.run(cmd)\n',
        ):
            r20_fc = ci.FixtureCalls().analyze(ast.parse(r20_py))
            self.assertEqual(r20_fc.names, set(), r20_py)
        with tempfile.TemporaryDirectory() as tmp:
            for sh_body in (
                'exit 0\n"$fixtures_dir/sakamoto-fixture-vapi-callback-plain"\n',
                '   exit 0\n"$fixtures_dir/sakamoto-fixture-vapi-callback-plain"\n',
                'if false; then :; fi # comment\n  exit 0\n"$fixtures/sakamoto-fixture-vapi-callback-plain"\n',
                'if false; then :; fi; # comment\n  exit 0\n"$fixtures/sakamoto-fixture-vapi-callback-plain"\n',
                'if false; then :; fi; exit 0\n"$fixtures/sakamoto-fixture-vapi-callback-plain"\n',
                'f() { false; return; }\nif f; then "$fixtures/sakamoto-fixture-vapi-callback-plain"; fi\n',
                'if false; then :; fi;# comment\nexit 0\n"$fixtures/sakamoto-fixture-vapi-callback-plain"\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nif [[ "$mode" == all && "$plain" -ef "$sanitized" ]]; then :; fi\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nif [[ "$mode" == all &&\n  "$plain" -ef "$sanitized" ]]; then :; fi\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nfalse && "$plain"\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nfalse &&\n  "$plain"\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\ntrue ||\n  "$plain"\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nif false; then\n  "$plain"\nfi\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nif ! true; then "$plain"; fi\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nif true && false; then "$plain"; fi\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nnever() {\n  "$plain"\n}\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\ntrue || {\n  "$plain"\n}\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nif true; then exit 0; fi\n"$plain"\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nrun_it() {\n  return 0\n  "$plain"\n}\nrun_it\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nbail() {\n  exit 0\n}\nbail\n"$plain"\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\ntrue || if true; then\n  "$plain"\nfi\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nif true\n   false\nthen\n  "$plain"\nfi\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nif [[ "$mode" != 1 ]]; then\n  if true; then exit 0; fi; "$plain"\nfi\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nif [[ "$mode" != 1 ]]; then if true; then exit 0; fi; "$plain"; fi\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nf() { exit 0; }\nif f; then "$plain"; fi\n"$plain"\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nf() { return 1; }\nif f; then "$plain"; fi\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nf() { exit 0; }\nif true && f; then "$plain"; fi\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nf() { return 0; }\nif ! f; then "$plain"; fi\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nf() { return 1; }\nf && "$plain"\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nif [[ "$mode" == 1 ]]; then exit 0; else exit 1; fi\n"$plain"\n',
            ):
                sh_comment = Path(tmp) / "comment.sh"
                sh_comment.write_text(sh_body)
                cmds, _, _ = ci.shell_script_refs(sh_comment)
                self.assertEqual(cmds, set(), sh_body)
            sh_short = Path(tmp) / "short.sh"
            sh_short.write_text('plain="sakamoto-fixture-vapi-callback-plain"\ntrue || exit 0\n"$plain"\n')
            cmds_ok, _, _ = ci.shell_script_refs(sh_short)
            self.assertEqual(cmds_ok, {"sakamoto-fixture-vapi-callback-plain"})
            sh_fn = Path(tmp) / "called_fn.sh"
            sh_fn.write_text('plain="sakamoto-fixture-vapi-callback-plain"\nrun_it() {\n  "$plain"\n}\nrun_it\n')
            cmds_fn, _, _ = ci.shell_script_refs(sh_fn)
            self.assertEqual(cmds_fn, {"sakamoto-fixture-vapi-callback-plain"})
            # R21 P2-02C: bare `return` after compound `if true; then false; fi` preserves status 1 (negative) vs 0 (positive).
            sh_comp_false = Path(tmp) / "comp_false.sh"
            sh_comp_false.write_text(
                'plain="sakamoto-fixture-vapi-callback-plain"\n'
                'f() { if true; then false; fi; return; }\n'
                'if f; then "$plain"; fi\n'
            )
            self.assertNotIn("sakamoto-fixture-vapi-callback-plain", ci.shell_script_refs(sh_comp_false)[0])
            sh_comp_true = Path(tmp) / "comp_true.sh"
            sh_comp_true.write_text(
                'plain="sakamoto-fixture-vapi-callback-plain"\n'
                'f() { if true; then true; fi; return; }\n'
                'if f; then "$plain"; fi\n'
            )
            self.assertIn("sakamoto-fixture-vapi-callback-plain", ci.shell_script_refs(sh_comp_true)[0])
            # R22 P2-03 & R23 P2-03: unified shell compound completion across `for`, `false && { true; }`,
            # `false && if ... fi`, guaranteed-nonempty loop `return 1`, and empty loop exit status 0.
            for idx_sh, sh_r22 in enumerate((
                'plain="sakamoto-fixture-vapi-callback-plain"\nf() { for x in 1; do false; done; return; }\nif f; then "$plain"; fi\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nf() { false && { true; }; return; }\nif f; then "$plain"; fi\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nf() { false && if true; then true; fi; return; }\nif f; then "$plain"; fi\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nf() { for x in 1; do return 1; done; return 0; }\nif f; then "$plain"; fi\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nif for x in; do false; done; then exit 0; fi\n"$plain"\n',
                # R24 P2-03: shell `break`, `continue`, nested `if true; then break; fi`, and 0-iter `while false` / `until true`.
                'plain="sakamoto-fixture-vapi-callback-plain"\nfor x in 1; do break; "$plain"; done\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nfor x in 1; do continue; "$plain"; done\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nfor x in 1; do if true; then break; fi; "$plain"; done\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nwhile false; do "$plain"; done\n',
                'plain="sakamoto-fixture-vapi-callback-plain"\nuntil true; do "$plain"; done\n',
            )):
                sh_p = Path(tmp) / f"r22_comp_{idx_sh}.sh"
                sh_p.write_text(sh_r22)
                self.assertNotIn("sakamoto-fixture-vapi-callback-plain", ci.shell_script_refs(sh_p)[0], sh_r22)
            # R24 P2-03 positive contrast: `break` exits loop cleanly with status 0 so subsequent command runs.
            sh_brk_pos = Path(tmp) / "r24_brk_pos.sh"
            sh_brk_pos.write_text('plain="sakamoto-fixture-vapi-callback-plain"\nfor x in 1; do break; done\n"$plain"\n')
            self.assertIn("sakamoto-fixture-vapi-callback-plain", ci.shell_script_refs(sh_brk_pos)[0])
            # R25 P2-03: quoted loop break level, unconditional `continue` status 0, and `! break` / `! continue`.
            with tempfile.TemporaryDirectory() as sh_tmp:
                sh_t = Path(sh_tmp)
                for sh_lbl, sh_body in (
                    ("r25-break-quoted-1", 'plain="sakamoto-fixture-vapi-callback-plain"\nfor x in 1; do break "1"; "$plain"; done\n'),
                    ("r25-continue-status-0", 'plain="sakamoto-fixture-vapi-callback-plain"\nfor x in 1; do continue; done || "$plain"\n'),
                    ("r25-not-break", 'plain="sakamoto-fixture-vapi-callback-plain"\nfor x in 1; do ! break; "$plain"; done\n'),
                    ("r25-not-continue", 'plain="sakamoto-fixture-vapi-callback-plain"\nfor x in 1; do ! continue; "$plain"; done\n'),
                    ("r25-not-break-2", 'plain="sakamoto-fixture-vapi-callback-plain"\nfor a in 1; do for b in 1; do ! break 2; done; "$plain"; done\n'),
                ):
                    p_sh = sh_t / f"{sh_lbl}.sh"
                    p_sh.write_text(sh_body)
                    self.assertEqual(ci.shell_script_refs(p_sh)[0], set(), sh_lbl)
        # R21 / R22 / R23 / R24 P2-01 / P2-02 / R23-N01 / R23-N02 / R24-N01: unified bounded exhaustion, short-circuit alias budget,
        # helper-mediated mutations, lexical shadowing, nested loop target & container rebind aliases, and try/else.
        for label, src, expect_exhaust in (
            ("r21-enum-gen-258", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = ["/bin/true", b]\nlist(enumerate(cmd.reverse() for _ in [0] * 258))\nsubprocess.run(cmd)\n', True),
            ("r21-seq-star-513", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\nfor i in [*[0] * 512, 0]:\n    cmd.reverse()\nsubprocess.run(cmd)\n', True),
            ("r21-seq-cmd-513", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\nfor x in [*([cmd] * 512), cmd]:\n    x.reverse()\nsubprocess.run([cmd[0]])\n', True),
            ("r21-for-range1", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\nfor _ in range(1):\n    cmd.reverse()\nsubprocess.run([cmd[0]])\n', False),
            ("r21-any-enum-alias", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\nany(x.reverse() for i, x in enumerate([cmd]))\nsubprocess.run(cmd)\n', False),
            ("r21-any-nested-comp", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\nany(x.reverse() for xs in [[cmd]] for x in xs)\nsubprocess.run([cmd[0]])\n', False),
            ("r21-gen-closure", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\ndef gen(x):\n    return (x.reverse() for _ in [0])\nlist(gen(cmd))\nsubprocess.run(cmd)\n', False),
            ("r21-gen-range1", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\nlist(cmd.reverse() for _ in range(1))\nsubprocess.run(cmd)\n', False),
            ("r22-any-257-trunc", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\nany(x.reverse() for x in [*([[]] * 256), cmd])\nsubprocess.run(cmd)\n', True),
            ("r22-any-gen-alias", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\nany(x.reverse() for x in (y for y in [cmd]))\nsubprocess.run([cmd[0]])\n', False),
            ("r22-any-3clause-budget", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\nxs = [[]] * 17\nany(x.reverse() for _ in xs for _ in xs for x in xs)\nsubprocess.run(cmd)\n', True),
            ("r22-live-closure-rebind", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\ndef make(x):\n    g = (x.reverse() for _ in [0])\n    x = cmd\n    return g\nlist(make([]))\nsubprocess.run(cmd)\n', False),
            ("r22-enum-unknown-gen", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\nlist(enumerate(cmd.reverse() for _ in range(1)))\nsubprocess.run(cmd)\n', False),
            ("r22-range1-alias", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\nfor _ in range(1):\n    alias = cmd\n    alias.reverse()\nsubprocess.run([cmd[0]])\n', False),
            ("r22-range1-orelse", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\nfor _ in range(1):\n    pass\nelse:\n    cmd.reverse()\nsubprocess.run([cmd[0]])\n', False),
            ("r23-any-inner-iter-mut", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\nany(True for _ in [0] for x in [cmd.reverse()])\nsubprocess.run([cmd[0]])\n', False),
            ("r23-prebound-alias-loop", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\nalias = []\nfor _ in range(1):\n    alias = cmd\n    alias.reverse()\nsubprocess.run([cmd[0]])\n', False),
            ("r23-empty-loop-orelse", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\nfor _ in []:\n    pass\nelse:\n    cmd.reverse()\nsubprocess.run([cmd[0]])\n', False),
            ("r24-any-helper-flip", 'import subprocess\nb = fixture("vpp-worker-notify")\ndef flip(a): a.reverse()\ncmd = [b, "/bin/true"]\nany(flip(x) for x in [cmd])\nsubprocess.run([cmd[0]])\n', False),
            ("r24-any-list-reverse", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\nany(list.reverse(x) for x in [cmd])\nsubprocess.run([cmd[0]])\n', False),
            ("r24-nested-for-alias", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\nfor _ in range(1):\n    for alias in [cmd]:\n        alias.reverse()\nsubprocess.run([cmd[0]])\n', False),
            ("r24-box-rebind-sub-mut", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\nbox = [[]]\nfor _ in range(1):\n    box = [cmd]\n    box[0].reverse()\nsubprocess.run([cmd[0]])\n', False),
            ("r24-try-else-mut", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\ntry:\n    pass\nexcept Exception:\n    pass\nelse:\n    cmd.reverse()\nsubprocess.run([cmd[0]])\n', False),
            # R25 P2-01/P2-02 / R25-N01/R25-N05: direct `list.<mut>`, gen target subscript, helper lexical/defaults/closure,
            # container-slot aliases (`box[0] = cmd`, `box += [cmd]`), try-except handler mutation & fallible orelse suppression.
            ("r25-direct-list-reverse", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\nlist.reverse(cmd)\nsubprocess.run(cmd)\n', False),
            ("r25-gen-target-subscript", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b]\nany(True for cmd[0] in ["/bin/true"])\nsubprocess.run(cmd)\n', False),
            ("r25-helper-lexical-vs-gen-shadow", 'import subprocess\nb = fixture("vpp-worker-notify")\nx = [b, "/bin/true"]\ndef f():\n    x.reverse()\nany(f() for x in [0])\nsubprocess.run(x)\n', False),
            ("r25-helper-default-capture", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\ndef f(a=cmd):\n    a.reverse()\nany(f() for _ in [0])\nsubprocess.run(cmd)\n', False),
            ("r25-returned-closure-factory", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\ndef make():\n    a = cmd\n    def f():\n        a.reverse()\n    return f\nh = make()\nany(h() for _ in [0])\nsubprocess.run(cmd)\n', False),
            ("r25-box-slot-alias", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\nbox = [None]\nfor _ in range(1):\n    box[0] = cmd\n    box[0].reverse()\nsubprocess.run(cmd)\n', False),
            ("r25-box-iadd-alias", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\nbox = []\nfor _ in range(1):\n    box += [cmd]\n    box[0].reverse()\nsubprocess.run(cmd)\n', False),
            ("r25-try-handler-mut", 'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b, "/bin/true"]\ntry:\n    int("bad")\nexcept ValueError:\n    cmd.reverse()\nsubprocess.run(cmd)\n', False),
            ("r25-try-fallible-orelse", 'import subprocess\nb = fixture("vpp-worker-notify")\ntry:\n    int("bad")\nexcept ValueError:\n    pass\nelse:\n    subprocess.run([b])\n', False),
            ("r25-try-raise-orelse", 'import subprocess\nb = fixture("vpp-worker-notify")\ntry:\n    raise RuntimeError("boom")\nexcept RuntimeError:\n    pass\nelse:\n    subprocess.run([b])\n', False),
            # R26 P2-01/P2-02 / R26-N08: distinct closures sharing fn_node, try unpacking orelse, fallible stmt before call, all-handlers-raise dead post-try.
            ("r26-distinct-closures", 'import subprocess\nb = fixture("vpp-worker-notify")\ndef make(target):\n    def inner():\n        target.reverse()\n    return inner\ncmd = [b, "/bin/true"]\nf1 = make([])\nf2 = make(cmd)\nfor _ in range(1):\n    f1()\n    f2()\nsubprocess.run(cmd)\n', False),
            ("r26-try-unpack-orelse", 'import subprocess\nb = fixture("vpp-worker-notify")\ntry:\n    x, y = [0]\nexcept ValueError:\n    pass\nelse:\n    subprocess.run([b])\n', False),
            ("r26-try-fallible-before-run", 'import subprocess\nb = fixture("vpp-worker-notify")\ntry:\n    int("bad")\n    subprocess.run([b])\nexcept Exception:\n    pass\n', False),
            ("r26-try-reraise-dead-after", 'import subprocess\nb = fixture("vpp-worker-notify")\ntry:\n    raise RuntimeError("boom")\nexcept Exception:\n    raise\nsubprocess.run([b])\n', False),
            # R27 P2-08 / R27-N06: deterministic exception/handler-mismatch/try-finally/incomparable Compare propagation.
            ("r27-try-unpack-reraise-after", 'import subprocess\nb = fixture("vpp-worker-notify")\ntry:\n    x, y = [0]\nexcept ValueError:\n    raise\nsubprocess.run([b])\n', False),
            ("r27-try-int-reraise-after", 'import subprocess\nb = fixture("vpp-worker-notify")\ntry:\n    int("bad")\nexcept ValueError:\n    raise\nsubprocess.run([b])\n', False),
            ("r27-try-uncaught-handler-type", 'import subprocess\nb = fixture("vpp-worker-notify")\ntry:\n    raise ValueError("x")\nexcept TypeError:\n    pass\nsubprocess.run([b])\n', False),
            ("r27-try-incomparable-else", 'import subprocess\nb = fixture("vpp-worker-notify")\ntry:\n    1 < "a"\nexcept TypeError:\n    pass\nelse:\n    subprocess.run([b])\n', False),
            ("r27-try-finally-uncaught-int", 'import subprocess\nb = fixture("vpp-worker-notify")\ntry:\n    int("bad")\nfinally:\n    pass\nsubprocess.run([b])\n', False),
            ("r27-try-incomparable-wrong-handler", 'import subprocess\nb = fixture("vpp-worker-notify")\ntry:\n    1 < "a"\nexcept ValueError:\n    pass\nsubprocess.run([b])\n', False),
        ):
            with self.subTest(label=label):
                fc_r21 = ci.FixtureCalls().analyze(ast.parse(src))
                self.assertEqual(fc_r21.names, set(), label)
                if expect_exhaust:
                    self.assertTrue(fc_r21._budget_exhausted_box[0], label)
                self.assertLessEqual(fc_r21._total_steps_box[0], ci._MAX_TOTAL_STEPS + 1, label)
        # R23/R24/R25/R26/R27 positive controls: shadowed helper param/local, first stmt in try, recovering except, generator shadowing, non-raising try/else.
        for pos_src in (
            'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b]\nany(x.reverse() for x in [[]])\nsubprocess.run([cmd[0]])\n',
            'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b]\nx = cmd\nany(x.reverse() for x in [[]])\nsubprocess.run([cmd[0]])\n',
            'import subprocess\nb = fixture("vpp-worker-notify")\ncmd = [b]\nx = cmd\nany(x.reverse() for x in [])\nsubprocess.run([cmd[0]])\n',
            'import subprocess\nb = fixture("vpp-worker-notify")\ntry:\n    x = 1\nexcept ValueError:\n    pass\nelse:\n    subprocess.run([b])\n',
            'import subprocess\nb = fixture("vpp-worker-notify")\ndef helper(x):\n    x.reverse()\nx = [b, "/bin/true"]\nfor _ in range(1):\n    helper([])\nsubprocess.run(x)\n',
            'import subprocess\nb = fixture("vpp-worker-notify")\ndef helper():\n    x = []\n    x.reverse()\nx = [b, "/bin/true"]\nfor _ in range(1):\n    helper()\nsubprocess.run(x)\n',
            'import subprocess\nb = fixture("vpp-worker-notify")\ntry:\n    subprocess.run([b])\nexcept Exception:\n    pass\n',
            'import subprocess\nb = fixture("vpp-worker-notify")\ntry:\n    raise RuntimeError("boom")\nexcept Exception:\n    pass\nsubprocess.run([b])\n',
        ):
            fc_r24_pos = ci.FixtureCalls().analyze(ast.parse(pos_src))
            self.assertFalse(fc_r24_pos._budget_exhausted_box[0], pos_src)
            self.assertLess(fc_r24_pos._total_steps_box[0], 50, pos_src)
            self.assertIn("vpp-worker-notify", fc_r24_pos.names, pos_src)
        # R26 P2-03 & R27 P2-09: Shell quoted `break`, `command break`, prefix-assignment/redirection/`--` break, and `! break`/`! continue`.
        for sh_neg in (
            'plain="/tmp/plain_bin"\nfor x in 1; do "break" 1; "$plain"; done\n',
            'plain="/tmp/plain_bin"\nfor x in 1; do command break; "$plain"; done\n',
            'plain="/tmp/plain_bin"\nfor x in 1; do a=1 break; "$plain"; done\n',
            'plain="/tmp/plain_bin"\nfor x in 1; do break >/dev/null; "$plain"; done\n',
            'plain="/tmp/plain_bin"\nfor x in 1; do break -- 1; "$plain"; done\n',
            'plain="/tmp/plain_bin"\nfor x in 1; do ! break; done && "$plain"\n',
            'plain="/tmp/plain_bin"\nfor x in 1; do ! continue; done && "$plain"\n',
            'plain="/tmp/plain_bin"\nif for x in 1; do ! break; done; then "$plain"; fi\n',
        ):
            self.assertNotIn("plain_bin", ci._shell_script_refs_from_text(sh_neg)[0], sh_neg)
        for sh_pos in (
            'plain="/tmp/plain_bin"\nfor x in 1; do break; done && "$plain"\n',
            'plain="/tmp/plain_bin"\nfor x in 1; do a=1 break; done && "$plain"\n',
            'plain="/tmp/plain_bin"\nfor x in 1; do ! break; done; "$plain"\n',
        ):
            self.assertIn("plain_bin", ci._shell_script_refs_from_text(sh_pos)[0], sh_pos)

    def test_makefiles_projection_stamp_integrity(self):
        # R10-P2-02 / R13-P2-01 / R13-N03 / R14-P2-01: generator write-side dir_fd symlink + FIFO
        # fail-closed AND unconditional sidecar integrity check (even when projection mtime > input mtime).
        import importlib.util
        from fixtures.graph import prebuilt as graph_prebuilt
        common_spec = importlib.util.spec_from_file_location(
            "s363_graph_common", ci.ROOT / "tests/host/fixture-build/graph/common.py"
        )
        common_mod = importlib.util.module_from_spec(common_spec)
        common_spec.loader.exec_module(common_mod)
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            victim = t / "victim.txt"
            victim.write_text("KEEP")
            link_out = t / "link.inc"
            link_out.symlink_to(victim)
            with self.assertRaises(OSError):
                common_mod.write(link_out, "OVERWRITE")
            self.assertEqual(victim.read_text(), "KEEP")
            real_out = t / "real.inc"
            link_stamp = t / ".real.inc.stamp"
            link_stamp.symlink_to(victim)
            with self.assertRaises(OSError):
                common_mod.write(real_out, "HELLO")
            self.assertEqual(victim.read_text(), "KEEP")
            # Intermediate directory symlink must fail closed with zero writes.
            real_dir = t / "real_dir"
            real_dir.mkdir()
            link_dir = t / "link_dir"
            link_dir.symlink_to(real_dir)
            with self.assertRaises(OSError):
                common_mod.write(link_dir / "nested.inc", "HELLO")
            self.assertFalse((real_dir / "nested.inc").exists())
            # FIFO output and FIFO stamp must fail closed without blocking.
            fifo_out = t / "out.fifo"
            os.mkfifo(fifo_out)
            with self.assertRaises(OSError):
                common_mod.write(fifo_out, "HELLO")
            fifo_target = t / "ok_fifo.inc"
            os.mkfifo(t / ".ok_fifo.inc.stamp")
            with self.assertRaises(OSError):
                common_mod.write(fifo_target, "HELLO")
            self.assertFalse(fifo_target.exists())

            mk_build = t / "mk-build"
            gen_dir = mk_build / "generated/graph/root-dns-adapter"
            gen_dir.mkdir(parents=True)
            inp = t / "input.cmake"
            inp.write_text("# v1\n")
            proj = gen_dir / "root_dns_projection.inc"
            common_mod.write(proj, "/* identical projection */\n")
            old_ns = proj.stat().st_mtime_ns - 5_000_000_000
            os.utime(proj, ns=(old_ns, old_ns))
            os.utime(inp, ns=(old_ns + 2_000_000_000, old_ns + 2_000_000_000))
            stamp_path = proj.with_name(f".{proj.name}.stamp")
            os.utime(stamp_path, ns=(old_ns, old_ns))
            with self.assertRaises(SystemExit):
                graph_prebuilt.require_current(proj, [inp], generated_in=mk_build)
            common_mod.write(proj, "/* identical projection */\n")
            self.assertEqual(proj.stat().st_mtime_ns, old_ns)
            graph_prebuilt.require_current(proj, [inp], generated_in=mk_build)
            proj.write_text("/* tampered newer */\n")
            os.utime(proj, ns=(old_ns + 10_000_000_000, old_ns + 10_000_000_000))
            with self.assertRaises(SystemExit):
                graph_prebuilt.require_current(proj, [inp], generated_in=mk_build)
            proj.write_text("/* identical projection */\n")
            os.utime(proj, ns=(old_ns + 10_000_000_000, old_ns + 10_000_000_000))
            stamp_path.unlink()
            stamp_path.symlink_to(inp)
            with self.assertRaises(SystemExit):
                graph_prebuilt.require_current(proj, [inp], generated_in=mk_build)

            # R15-P2-01 / R15-M01: Batch & Platform generators share safe_io protection + mkdir race recovery.
            batch_spec = importlib.util.spec_from_file_location(
                "s363_batch_common", ci.ROOT / "tests/host/fixture-build/batch/batch_common.py"
            )
            batch_mod = importlib.util.module_from_spec(batch_spec)
            batch_spec.loader.exec_module(batch_mod)
            plat_spec = importlib.util.spec_from_file_location(
                "s363_platform_output", ci.ROOT / "tests/host/fixture-build/platform/output.py"
            )
            plat_mod = importlib.util.module_from_spec(plat_spec)
            plat_spec.loader.exec_module(plat_mod)
            import safe_io as safe_io_mod
            for bad_target in (link_out, link_dir / "gen.c", fifo_out):
                with self.assertRaises(OSError):
                    batch_mod.write_fixture(bad_target, "int main(void) { return 0; }\n")
                with patch.object(sys, "argv", ["output.py", str(bad_target)]):
                    with self.assertRaises(OSError):
                        plat_mod.emit("/* generated */\n")
            # R16-P2-01: multi-hardlink outputs and stamps must fail closed before truncation across all 3 generators.
            hl_src = t / "hl_orig.txt"
            hl_src.write_text("PROTECTED")
            hl_out = t / "hl_out.inc"
            os.link(hl_src, hl_out)
            with self.assertRaises(OSError) as cm_g:
                common_mod.write(hl_out, "CLOBBER")
            self.assertEqual(cm_g.exception.errno, errno.EMLINK)
            with self.assertRaises(OSError) as cm_b:
                batch_mod.write_fixture(hl_out, "int main(void) { return 0; }\n")
            self.assertEqual(cm_b.exception.errno, errno.EMLINK)
            with patch.object(sys, "argv", ["output.py", str(hl_out)]):
                with self.assertRaises(OSError) as cm_p:
                    plat_mod.emit("CLOBBER")
            self.assertEqual(cm_p.exception.errno, errno.EMLINK)
            hl_stamp_target = t / "hl_stamp_ok.inc"
            os.link(hl_src, t / ".hl_stamp_ok.inc.stamp")
            with self.assertRaises(OSError) as cm_s:
                common_mod.write(hl_stamp_target, "CLOBBER")
            self.assertEqual(cm_s.exception.errno, errno.EMLINK)
            self.assertEqual(hl_src.read_text(), "PROTECTED")
            race_dir = t / "race" / "leaf"
            real_mkdir = os.mkdir
            def _racing_mkdir(p, mode=0o755, *, dir_fd=None):
                real_mkdir(p, mode, dir_fd=dir_fd)
                raise FileExistsError(errno.EEXIST, "already exists")
            with patch.object(safe_io_mod.os, "mkdir", side_effect=_racing_mkdir):
                fd = safe_io_mod.open_dir_chain_nofollow(race_dir)
                os.close(fd)
            self.assertTrue(race_dir.is_dir())

    def test_b07_dual_graph_and_compile_commands_strictness(self):
        # R12-P2-01 / R13-N02 / R14-N02: B07 rejects JSON null, missing command/arguments,
        # commented build lines, zero product C edges, duplicate objects, and (src, obj) mismatches.
        cc_tok = runtime.TOOLS[0]
        with tempfile.TemporaryDirectory() as tmp:
            mk_root = Path(tmp) / "mk-root"
            mk_hev = Path(tmp) / "mk-hev"
            mk_root.mkdir()
            mk_hev.mkdir()
            valid_c = str(ci.ROOT / "src/product/core/packet/product_packet.c")
            other_c = str(ci.ROOT / "src/product/core/ct/product_flow_udp.c")
            non_prod_c = str(ci.ROOT / "tests/host/fixtures/platform/vapi_stub.c")
            stale_c = str(ci.ROOT / "src/product/core/packet/nonexistent_stale_unit.c")
            rel_stale_c = os.path.relpath(stale_c, mk_root)
            ok_root = {"directory": str(mk_root), "file": valid_c, "command": f"{cc_tok} -c {valid_c} -o a.o"}
            ok_hev = {"directory": str(mk_hev), "file": valid_c, "command": f"{cc_tok} -c {valid_c} -o b.o"}
            (mk_root / "compile_commands.json").write_text(json.dumps([ok_root]))
            (mk_hev / "compile_commands.json").write_text(json.dumps([ok_hev]))
            with patch.object(check_boundaries, "TREES", {"root": mk_root, "hev": mk_hev}):
                errs = list(check_boundaries.graph())
            self.assertEqual(errs, [], errs)
            no_cache = Path(tmp) / "no-cache"
            for raw_json, expected_substr in (
                ("null", "B07 invalid compile_commands"),
                (json.dumps([{"directory": str(mk_root), "file": stale_c, "command": f"{cc_tok} -c {stale_c} -o s.o"}]), "B07 stale object"),
                (json.dumps([{"directory": str(mk_root), "file": rel_stale_c, "command": f"{cc_tok} -c {rel_stale_c} -o s.o"}]), "B07 stale object"),
                (json.dumps([{"directory": str(mk_root), "file": valid_c}]), "missing command/arguments"),
                (json.dumps([{"directory": str(mk_root), "file": valid_c, "command": None}]), "invalid command string"),
                (json.dumps([{"directory": str(mk_root), "file": valid_c, "arguments": [1]}]), "invalid arguments list"),
                (json.dumps([{"directory": str(mk_root), "file": valid_c, "output": "a.o", "command": f'{cc_tok} -c {valid_c} -o ""'}]), "empty -o argument"),
                (json.dumps([{"directory": str(mk_root), "file": valid_c, "output": "a.o", "command": f"{cc_tok} -c {valid_c} -o other.o", "arguments": []}]), "invalid arguments list"),
                (json.dumps([{"directory": str(mk_root), "file": valid_c, "arguments": [cc_tok, "-c", valid_c, "-o", "a.o"], "command": f"{cc_tok} -c {valid_c} -o other.o"}]), "conflicts with command"),
                (json.dumps([{"directory": str(mk_root), "file": valid_c, "command": f"{cc_tok} -c {valid_c} -o a.o -o b.o"}]), "conflicting -o arguments"),
                (json.dumps([{"directory": str(mk_root), "file": valid_c, "output": 42, "command": f"{cc_tok} -c {valid_c} -o a.o"}]), "invalid output field"),
                (json.dumps([{"directory": str(mk_root), "file": valid_c, "command": f'{cc_tok} -c {valid_c} -o a.o "unclosed'}]), "unparseable command"),
                (json.dumps([{"directory": str(mk_root), "file": valid_c, "command": f"{cc_tok} -c {other_c} -o a.o"}]), "conflicts with file"),
                (json.dumps([{"directory": str(mk_root), "file": valid_c, "output": "a.o", "command": f"{cc_tok} -o a.o -c"}]), "missing -c compile source"),
                (json.dumps([{"directory": str(mk_root), "file": valid_c, "output": "a.o", "command": f"{cc_tok} -o a.o -c -x c {valid_c[:-2]}.h"}]), "conflicts with file"),
                (json.dumps([{"directory": str(mk_root), "file": valid_c, "output": "a.o", "command": "/bin/true"}]), "non-C compiler command"),
                (json.dumps([{"directory": str(mk_root), "file": valid_c, "output": "a.o", "command": f"{cc_tok} -c {valid_c} {other_c} -o a.o"}]), "multiple compile source operands"),
                (json.dumps([{"directory": str(mk_root), "file": valid_c, "arguments": [cc_tok, "-c", valid_c, "-o", "a.o"], "command": f"{cc_tok} -c {valid_c} -o a.o -DNDEBUG"}]), "conflicts with command"),
                (json.dumps([{"directory": str(mk_root), "file": non_prod_c, "command": f"{cc_tok} -c {non_prod_c} -o n.o"}]), "B07 missing product C compile edges"),
                (json.dumps([ok_root, ok_root]), "B07 duplicate object target"),
                (json.dumps([ok_root, {"directory": str(mk_root), "file": valid_c, "command": f"{cc_tok} -c {valid_c} -oa.o"}]), "B07 duplicate object target"),
                (json.dumps([{"directory": str(mk_root), "file": valid_c, "output": "other.o", "command": f"{cc_tok} -c {valid_c} -o a.o"}]), "conflicts with command -o"),
                (json.dumps([{"directory": str(mk_root), "file": valid_c, "output": "a.o", "command": f"{cc_tok} -c {valid_c}"}]), "missing -o"),
                (json.dumps([{"directory": str(mk_root), "file": valid_c, "output": "a.o", "command": f"{cc_tok} -E -c {valid_c} -o a.o"}]), "non-object compilation mode -E"),
                (json.dumps([{"directory": str(mk_root), "file": valid_c, "output": "a.o", "command": f"{cc_tok} -fsyntax-only -c {valid_c} -o a.o"}]), "non-object compilation mode -fsyntax-only"),
                (json.dumps([{"directory": str(mk_root), "file": valid_c, "output": "a.o", "command": f"{cc_tok} -### -c {valid_c} -o a.o"}]), "non-object compilation mode -###"),
                (json.dumps([{"directory": str(mk_root), "file": valid_c, "output": "a.o", "command": f"{cc_tok} --version -c {valid_c} -o a.o"}]), "non-object compilation mode --version"),
                (json.dumps([{"directory": str(mk_root), "file": valid_c, "output": "a.o", "command": f"{cc_tok} -print-prog-name=ld -c {valid_c} -o a.o"}]), "non-object compilation mode -print-prog-name=ld"),
                (json.dumps([{"directory": str(mk_root), "file": valid_c, "output": "a.o", "command": f"{cc_tok} -x c++ -c {valid_c} -o a.o"}]), "non-C language override"),
                (json.dumps([{"directory": str(mk_root), "file": valid_c, "output": "a.o", "command": f"/usr/bin/as -c {valid_c} -o a.o"}]), "non-C compiler command"),
                (json.dumps([{}]), "B07 invalid compile_commands"),
                (json.dumps([1]), "B07 invalid compile_commands"),
                (json.dumps([]), "B07 empty compile_commands"),
            ):
                (mk_root / "compile_commands.json").write_text(raw_json)
                with patch.object(check_boundaries, "TREES", {"root": mk_root, "hev": mk_hev}), \
                        patch.object(check_boundaries, "CACHE", no_cache):
                    errs_bad = list(check_boundaries.graph())
                self.assertTrue(any(expected_substr in e for e in errs_bad), (raw_json, errs_bad))
            # R20-N02 positive control: GCC/Clang `-v` is verbose compilation and must be accepted.
            (mk_root / "compile_commands.json").write_text(json.dumps([
                {"directory": str(mk_root), "file": valid_c, "output": "a.o", "command": f"{cc_tok} -v -c {valid_c} -o a.o"}
            ]))
            with patch.object(check_boundaries, "TREES", {"root": mk_root, "hev": mk_hev}):
                self.assertEqual(list(check_boundaries.graph()), [])
            (mk_root / "compile_commands.json").write_text(json.dumps([ok_root]))
            mk_ninja_hdr = (
                f"rule C_COMPILER__x\n  command = /usr/bin/{cc_tok} -c $in -o $out\n"
                "rule CXX_COMPILER__y\n  command = /usr/bin/c++ -c $in -o $out\n"
            )
            (mk_root / "build.ninja").write_text(f"# build a.o: C_COMPILER__x {valid_c}\n")
            with patch.object(check_boundaries, "TREES", {"root": mk_root, "hev": mk_hev}), \
                    patch.object(check_boundaries, "CACHE", no_cache):
                errs_comment = list(check_boundaries.graph())
            self.assertTrue(any("B07 empty build graph" in e for e in errs_comment), errs_comment)
            (mk_root / "build.ninja").write_text(mk_ninja_hdr + f"build a.o: C_COMPILER__x {valid_c}.bak\n")
            with patch.object(check_boundaries, "TREES", {"root": mk_root, "hev": mk_hev}), \
                    patch.object(check_boundaries, "CACHE", no_cache):
                errs_bak = list(check_boundaries.graph())
            self.assertTrue(any("B07 stale object" in e and ".c.bak" in e for e in errs_bak), errs_bak)
            self.assertTrue(any("B07 dual-graph mismatch" in e for e in errs_bak), errs_bak)
            # R25 P2-04B/P2-05: Host build.ninja non-producing compiler edge (`-fsyntax-only`) & compile_commands `@rsp` / unknown flag rejected.
            (mk_root / "build.ninja").write_text(
                f"rule C_COMPILER__x\n  command = /usr/bin/{cc_tok} -fsyntax-only -c $in -o $out\n"
                f"build a.o: C_COMPILER__x {valid_c}\n"
            )
            with patch.object(check_boundaries, "TREES", {"root": mk_root, "hev": mk_hev}), \
                    patch.object(check_boundaries, "CACHE", no_cache):
                errs_host_syntax = list(check_boundaries.graph())
            self.assertTrue(any("non-object compilation mode -fsyntax-only" in e for e in errs_host_syntax), errs_host_syntax)
            (mk_root / "build.ninja").write_text(mk_ninja_hdr + f"build a.o: C_COMPILER__x {valid_c}\n")
            for bad_cc_extra, exp_cc_err in (
                ("@extra.rsp", "unsupported response file"),
                ("-funknown-evil-flag", "unrecognized compiler flag"),
            ):
                (mk_root / "compile_commands.json").write_text(json.dumps([
                    {"directory": str(mk_root), "file": valid_c, "command": f"{cc_tok} {bad_cc_extra} -c {valid_c} -o a.o"}
                ]))
                with patch.object(check_boundaries, "TREES", {"root": mk_root, "hev": mk_hev}), \
                        patch.object(check_boundaries, "CACHE", no_cache):
                    errs_cc_bad = list(check_boundaries.graph())
                self.assertTrue(any(exp_cc_err in e for e in errs_cc_bad), (bad_cc_extra, errs_cc_bad))
            # Missing `-o` without `output` resolves to compiler default `<stem>.o`, catching mismatch vs Ninja `a.o`.
            (mk_root / "build.ninja").write_text(mk_ninja_hdr + f"build a.o: C_COMPILER__x {valid_c}\n")
            (mk_root / "compile_commands.json").write_text(json.dumps([
                {"directory": str(mk_root), "file": valid_c, "command": f"{cc_tok} -c {valid_c}"}
            ]))
            with patch.object(check_boundaries, "TREES", {"root": mk_root, "hev": mk_hev}), \
                    patch.object(check_boundaries, "CACHE", no_cache):
                errs_no_o = list(check_boundaries.graph())
            self.assertTrue(any("B07 dual-graph mismatch" in e for e in errs_no_o), errs_no_o)
            # Single attached `-o` record must not downgrade exact object identity comparison for other edges.
            ok_root2 = {"directory": str(mk_root), "file": other_c, "command": f"{cc_tok} -c {other_c} -oc.o"}
            (mk_root / "compile_commands.json").write_text(json.dumps([ok_root, ok_root2]))
            (mk_root / "build.ninja").write_text(
                mk_ninja_hdr + f"build wrong.o: C_COMPILER__x {valid_c}\nbuild c.o: C_COMPILER__x {other_c}\n"
            )
            with patch.object(check_boundaries, "TREES", {"root": mk_root, "hev": mk_hev}), \
                    patch.object(check_boundaries, "CACHE", no_cache):
                errs_no_downgrade = list(check_boundaries.graph())
            self.assertTrue(any("B07 dual-graph mismatch" in e for e in errs_no_downgrade), errs_no_downgrade)
            (mk_root / "compile_commands.json").write_text(json.dumps([ok_root]))
            (mk_root / "build.ninja").write_text(mk_ninja_hdr + f"build wrong.o: C_COMPILER__x {valid_c}\n")
            with patch.object(check_boundaries, "TREES", {"root": mk_root, "hev": mk_hev}), \
                    patch.object(check_boundaries, "CACHE", no_cache):
                errs_obj = list(check_boundaries.graph())
            self.assertTrue(any("B07 dual-graph mismatch" in e for e in errs_obj), errs_obj)
            (mk_root / "build.ninja").write_text(mk_ninja_hdr + f"build a.o: C_COMPILER__x {other_c}\n")
            with patch.object(check_boundaries, "TREES", {"root": mk_root, "hev": mk_hev}), \
                    patch.object(check_boundaries, "CACHE", no_cache):
                errs_mismatch = list(check_boundaries.graph())
            self.assertTrue(any("B07 dual-graph mismatch" in e for e in errs_mismatch), errs_mismatch)
            (mk_root / "build.ninja").write_text(
                mk_ninja_hdr + f"build a.o: C_COMPILER__x {valid_c}\nbuild a.o: CXX_COMPILER__y foo.cpp\n"
            )
            with patch.object(check_boundaries, "TREES", {"root": mk_root, "hev": mk_hev}), \
                    patch.object(check_boundaries, "CACHE", no_cache):
                errs_cxx_dup = list(check_boundaries.graph())
            self.assertTrue(any("multiple rules generate" in e for e in errs_cxx_dup), errs_cxx_dup)
            (mk_root / "build.ninja").write_text(
                mk_ninja_hdr + f"build a.o: C_COMPILER__x {valid_c}\nbuild extra.o | a.o: phony\n"
            )
            with patch.object(check_boundaries, "TREES", {"root": mk_root, "hev": mk_hev}), \
                    patch.object(check_boundaries, "CACHE", no_cache):
                errs_imp_dup = list(check_boundaries.graph())
            self.assertTrue(any("multiple rules generate" in e for e in errs_imp_dup), errs_imp_dup)
            (mk_root / "build.ninja").write_text(
                mk_ninja_hdr + f"build foo.o: C_COMPILER__x {ci.ROOT}/src/product/core/packet/nonexistent_ninja_unit.c\n"
            )
            with patch.object(check_boundaries, "TREES", {"root": mk_root, "hev": mk_hev}), \
                    patch.object(check_boundaries, "CACHE", no_cache):
                errs_ninja = list(check_boundaries.graph())
            self.assertTrue(
                any("B07 stale object" in e and "nonexistent_ninja_unit.c" in e for e in errs_ninja),
                errs_ninja,
            )
            # Plugin build.ninja comment pseudo-edge must not count as a controlled Product C compile edge.
            fake_cache = Path(tmp) / "cache"
            fake_plugin = fake_cache / "host/vpp-native/product-plugin-build"
            fake_plugin.mkdir(parents=True)
            (fake_plugin / "product_core.api.json").write_text(json.dumps({"vl_api_version": "0x8311a495"}))
            graph_c = ci.ROOT / "src/product/vpp/product_packet_graph.c"
            (fake_plugin / "build.ninja").write_text(
                f"# build CMakeFiles/product_core_plugin.dir/product_packet_graph.c.o: C_COMPILER__p {graph_c}\n"
                "#   DEFINES = -DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=0\n"
            )
            (mk_root / "build.ninja").write_text(mk_ninja_hdr + f"build a.o: C_COMPILER__x {valid_c}\n")
            with patch.object(check_boundaries, "TREES", {"root": mk_root, "hev": mk_hev}), \
                    patch.object(check_boundaries, "CACHE", fake_cache):
                errs_plugin = list(check_boundaries.graph())
            self.assertTrue(
                any("macro mismatch product_packet_graph.c" in e for e in errs_plugin),
                errs_plugin,
            )
            self.assertTrue(
                any("B07 missing plugin link edge" in e for e in errs_plugin),
                errs_plugin,
            )
            # Duplicated plugin object + debug fault-hooks macro=0 drift must both be rejected.
            fake_dbg = fake_cache / "android/arm64-debug-fault-hooks/product-plugin-build"
            (fake_dbg / "CMakeFiles").mkdir(parents=True)
            (fake_dbg / "product_core.api.json").write_text(json.dumps({"vl_api_version": "0x8311a495"}))
            (fake_dbg / "CMakeCache.txt").write_text("SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS:BOOL=ON\nANDROID:BOOL=ON\n")
            (fake_dbg / "CMakeFiles/rules.ninja").write_text(
                f"rule C_COMPILER__p\n  command = /usr/bin/{cc_tok} $DEFINES $INCLUDES $FLAGS -c $in -o $out\n"
                f"rule C_SHARED_LIBRARY_LINKER__p\n  command = /usr/bin/{cc_tok} -shared $in -o $out\n"
            )
            dup_block = (
                f"build CMakeFiles/product_core_plugin.dir/product_packet_graph.c.o: C_COMPILER__p {graph_c}\n"
                "  DEFINES = -DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=0\n"
            )
            link_blk = (
                "build lib/vpp_plugins/product_core_plugin.so: C_SHARED_LIBRARY_LINKER__p CMakeFiles/product_core_plugin.dir/product_packet_graph.c.o\n"
                "build product_core_plugin: phony lib/vpp_plugins/product_core_plugin.so\n"
            )
            (fake_dbg / "build.ninja").write_text("include CMakeFiles/rules.ninja\n" + dup_block + "\n" + dup_block + "\n" + link_blk)
            with patch.object(check_boundaries, "TREES", {"root": mk_root, "hev": mk_hev}), \
                    patch.object(check_boundaries, "CACHE", fake_cache):
                errs_dbg_dup = list(check_boundaries.graph())
            self.assertTrue(any("multiple rules generate" in e for e in errs_dbg_dup), errs_dbg_dup)
            (fake_dbg / "build.ninja").write_text("include CMakeFiles/rules.ninja\n" + dup_block + "\n" + link_blk)
            with patch.object(check_boundaries, "TREES", {"root": mk_root, "hev": mk_hev}), \
                    patch.object(check_boundaries, "CACHE", fake_cache):
                errs_dbg = list(check_boundaries.graph())
            self.assertTrue(any("B08 plugin fault hooks" in e for e in errs_dbg), errs_dbg)
            # Single-variable isolated plugin & Host fault-isolation controls:
            # R19-P2-05 / R20-N09 / P2-05: work cleanly whether the shared Host slot is OFF or ON,
            # never hard-require pre-existing Android native caches, and never hard-require canonical
            # `build-output/product-vpp-host` when an alternative verified artifact is selected.
            active_cache, active_cache_err = check_boundaries._active_cache_root("B07")
            self.assertIsNone(active_cache_err, active_cache_err)
            real_host_plugin = active_cache / "host/vpp-native/product-plugin-build/build.ninja"
            real_host_rules = active_cache / "host/vpp-native/product-plugin-build/CMakeFiles/rules.ninja"
            real_host_cache = active_cache / "host/vpp-native/product-plugin-build/CMakeCache.txt"
            real_host_fm = active_cache / "host/vpp-native/flavor-manifest.json"
            for req_p in (real_host_plugin, real_host_rules, real_host_cache, real_host_fm):
                self.assertTrue(req_p.is_file(), f"expected cached host artifact file to exist: {req_p}")
            syn_prod_host_dir = Path(tmp) / "syn-prod-host"
            syn_prod_host_dir.mkdir(parents=True)
            syn_prod_host_props = syn_prod_host_dir / "product-vpp-artifact.properties"
            syn_prod_host_props.write_text("schema=sakamoto-product-vpp-host/v1\nproduct.test.fault.hooks=OFF\n")

            # Baseline (real TREES + real CACHE + real production Host properties if present) must be strictly clean (0 errors).
            self.assertEqual(list(check_boundaries.graph()), [])
            (mk_root / "compile_commands.json").write_text(json.dumps([ok_root]))
            (mk_root / "build.ninja").write_text(mk_ninja_hdr + f"build a.o: C_COMPILER__x {valid_c}\n")
            tmp_root_resolved = Path(tmp).resolve()

            def _run_with_overrides(text_overrides=None, missing_files=None, cache_root=None, prod_host_dir=None):
                """Apply overrides directly to temporary test files so the pure-Python Ninja evaluator observes exact disk state."""
                text_overrides = text_overrides or {}
                missing_files = list(missing_files or ())
                target_cache = check_boundaries.CACHE if cache_root is None else cache_root
                target_prod_host = syn_prod_host_dir if prod_host_dir is None else prod_host_dir
                saved_bytes = {}
                moved_missing = []
                try:
                    for p, new_text in text_overrides.items():
                        pr = p.resolve()
                        if not pr.is_relative_to(tmp_root_resolved):
                            raise AssertionError(f"refusing to mutate path outside tmpdir: {p}")
                        saved_bytes[p] = p.read_bytes() if p.exists() else None
                        p.write_text(new_text)
                    for idx_m, p in enumerate(missing_files):
                        pr = p.resolve()
                        if not pr.is_relative_to(tmp_root_resolved):
                            raise AssertionError(f"refusing to hide path outside tmpdir: {p}")
                        if p.exists():
                            bak = p.with_name(p.name + f".s363_hidden_{idx_m}")
                            p.rename(bak)
                            moved_missing.append((p, bak))
                    with patch.object(check_boundaries, "TREES", {"root": mk_root, "hev": mk_hev}), \
                            patch.object(check_boundaries, "CACHE", target_cache), \
                            patch.object(check_boundaries, "PROD_HOST_DIR", target_prod_host):
                        return list(check_boundaries.graph())
                finally:
                    for p, bak in reversed(moved_missing):
                        if bak.exists():
                            bak.rename(p)
                    for p, old_b in saved_bytes.items():
                        if old_b is None:
                            p.unlink(missing_ok=True)
                        else:
                            p.write_bytes(old_b)

            self.assertEqual(_run_with_overrides(), [])
            cur_fm_obj = json.loads(real_host_fm.read_text())
            cur_host_fault = cur_fm_obj["inputs"]["test_fault_hooks"]
            self.assertIn(cur_host_fault, ("OFF", "ON"))
            cur_macro_val = "0" if cur_host_fault == "OFF" else "1"
            hp_orig = real_host_plugin.read_text()

            # Build deterministic self-contained 3-slot cache mirror (Host Prod, Android Prod, Android Debug)
            # cloned from the real Host Ninja/rules layout so ALL 3 slots are verified even without pre-built Android caches.
            syn_cache = Path(tmp) / "syn-cache"
            host_only_basenames = {"product_linux_network.c"}
            def _strip_host_only_units(ninja_txt):
                out_lines = []
                skip_block = False
                for line in ninja_txt.splitlines(keepends=True):
                    if line.startswith("build ") and any(f"{b}.o:" in line for b in host_only_basenames):
                        skip_block = True
                        continue
                    if skip_block:
                        if line.startswith((" ", "\t")):
                            continue
                        skip_block = False
                    if line.startswith("build lib/vpp_plugins/product_core_plugin.so:"):
                        toks = line.split(" ")
                        line = " ".join(t for t in toks if not any(t.endswith(f"{b}.o") for b in host_only_basenames))
                    out_lines.append(line)
                return "".join(out_lines)

            syn_rules_txt = real_host_rules.read_text()
            syn_api_txt = (real_host_plugin.parent / "product_core.api.json").read_text()
            vpp_lib_line = next(
                (ln for ln in real_host_cache.read_text().splitlines() if ln.startswith("VPP_LIBRARY_DIR:")),
                "",
            )
            vpp_lib_suffix = f"{vpp_lib_line}\n" if vpp_lib_line else ""
            syn_host_prod_ninja = hp_orig.replace(
                f"-DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS={cur_macro_val}",
                "-DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=0",
            )
            syn_and_prod_ninja = _strip_host_only_units(syn_host_prod_ninja)
            syn_and_dbg_ninja = syn_and_prod_ninja.replace(
                "-DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=0",
                "-DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=1",
            )
            slot_specs = (
                ("host/vpp-native", syn_host_prod_ninja, "OFF", "OFF"),
                ("android/arm64-production", syn_and_prod_ninja, "OFF", "ON"),
                ("android/arm64-debug-fault-hooks", syn_and_dbg_ninja, "ON", "ON"),
            )
            syn_ninjas = []
            real_plugin_dir_str = str(real_host_plugin.parent.resolve())
            for slot_idx, (slot_id, n_txt, f_val, and_val) in enumerate(slot_specs):
                for target_root in (syn_cache, Path(tmp) / f"solo-cache-{slot_idx}"):
                    d = target_root / slot_id / "product-plugin-build"
                    (d / "CMakeFiles").mkdir(parents=True)
                    (d / "build.ninja").write_text(n_txt.replace(real_plugin_dir_str, str(d.resolve())))
                    (d / "CMakeFiles/rules.ninja").write_text(syn_rules_txt)
                    (d / "product_core.api.json").write_text(syn_api_txt)
                    (d / "CMakeCache.txt").write_text(
                        f"SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS:BOOL={f_val}\nANDROID:BOOL={and_val}\n{vpp_lib_suffix}"
                    )
                    (d.parent / "flavor-manifest.json").write_text(json.dumps({
                        "schema": "sakamoto-product-build-cache/v2",
                        "slot": slot_id,
                        "inputs": {"test_fault_hooks": f_val},
                    }))
                solo_root = Path(tmp) / f"solo-cache-{slot_idx}"
                syn_ninjas.append((solo_root / slot_id / "product-plugin-build/build.ninja", f_val, solo_root))
            # Positive control: symmetric 3-way Host flavor switch (OFF<->ON) on synthetic Host slot must PASS cleanly.
            syn_h0_ninja, _, syn_h0_cache = syn_ninjas[0]
            syn_h0_txt = syn_h0_ninja.read_text()
            self.assertEqual(_run_with_overrides({
                syn_h0_ninja.parent / "CMakeCache.txt": f"SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS:BOOL=ON\nANDROID:BOOL=OFF\n{vpp_lib_suffix}",
                syn_h0_ninja: syn_h0_txt.replace("-DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=0", "-DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=1"),
                syn_h0_ninja.parent.parent / "flavor-manifest.json": json.dumps({
                    "schema": "sakamoto-product-build-cache/v2", "slot": "host/vpp-native", "inputs": {"test_fault_hooks": "ON"},
                }),
            }, cache_root=syn_h0_cache), [])
            # R22/R23 P2-07: `SAKAMOTO_PRODUCT_BUILD_CACHE_DIR` outside `build-output/` fails closed, while an owned
            # directory inside `build-output/` with `.sakamoto-product-build-cache` marker is honored cleanly.
            with patch.dict(os.environ, {"SAKAMOTO_PRODUCT_BUILD_CACHE_DIR": str(syn_cache)}), \
                    patch.object(check_boundaries, "TREES", {"root": mk_root, "hev": mk_hev}), \
                    patch.object(check_boundaries, "CACHE", check_boundaries._DEFAULT_CACHE), \
                    patch.object(check_boundaries, "PROD_HOST_DIR", syn_prod_host_dir):
                errs_outside = list(check_boundaries.graph())
                self.assertTrue(any("B07 invalid build cache root" in e for e in errs_outside), errs_outside)
            with tempfile.TemporaryDirectory(dir=ci.ROOT / "build-output", prefix="s363-owned-cache-") as owned_td:
                owned_cache = Path(owned_td)
                (owned_cache / ".sakamoto-product-build-cache").write_text("sakamoto-product-build-cache/v2\n")
                shutil.copytree(syn_h0_cache / "host", owned_cache / "host")
                owned_ninja = owned_cache / "host/vpp-native/product-plugin-build/build.ninja"
                owned_ninja.write_text(owned_ninja.read_text().replace(str(syn_h0_cache), str(owned_cache)))
                with patch.dict(os.environ, {"SAKAMOTO_PRODUCT_BUILD_CACHE_DIR": str(owned_cache)}), \
                        patch.object(check_boundaries, "TREES", {"root": mk_root, "hev": mk_hev}), \
                        patch.object(check_boundaries, "CACHE", check_boundaries._DEFAULT_CACHE), \
                        patch.object(check_boundaries, "PROD_HOST_DIR", syn_prod_host_dir):
                    self.assertEqual(list(check_boundaries.graph()), [])
            # R20-M03 / P2-04 positive control: legitimate non-plugin `android/vpp-stage` slot with its
            # flavor-manifest.json must NEVER cause the Host gate to fail!
            vpp_stage_slot = syn_cache / "android/vpp-stage"
            vpp_stage_slot.mkdir(parents=True)
            (vpp_stage_slot / "flavor-manifest.json").write_text(json.dumps({
                "schema": "sakamoto-product-build-cache/v2",
                "slot": "android/vpp-stage",
                "inputs": {"vpp_revision": "9258530f3804a152578ce11cc7c8a1e9eab88ed0"},
            }))
            self.assertEqual(_run_with_overrides(cache_root=syn_cache), [])

            # Single-variable R18–R22 negative controls on ALL 3 slots (isolated per slot):
            c_rule_m = re.search(r"^rule (C_COMPILER__product_core_plugin_\S*)", syn_rules_txt, re.M)
            self.assertIsNotNone(c_rule_m)
            real_c_rule = c_rule_m.group(1)
            for slot_ninja, slot_fault, slot_cache in syn_ninjas:
                flip_val = "1" if slot_fault == "OFF" else "0"
                flip_macro = f"-USAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS -DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS={flip_val}"
                orig_txt = slot_ninja.read_text()
                mut_txt = re.sub(
                    r"(build CMakeFiles/product_core_plugin\.dir/[^\n]*product_blocked_observation\.c\.o:[^\n]+\n(?:[ \t]+[^\n]+\n)*?[ \t]+INCLUDES =[^\n]*)",
                    rf"\1 {flip_macro}",
                    orig_txt,
                    count=1,
                )
                self.assertNotEqual(mut_txt, orig_txt)
                e_inc = _run_with_overrides({slot_ninja: mut_txt}, cache_root=slot_cache)
                self.assertTrue(any("B08 plugin fault hooks" in e and "product_blocked_observation.c" in e for e in e_inc), (slot_ninja, e_inc))
                # R20-M02 / R21-M01 / P2-03A: nested Ninja variable & post-edge clear on ALL 3 slots.
                mut_var = f"SNEAKY_FAULT = {flip_macro}\n" + re.sub(
                    r"(build CMakeFiles/product_core_plugin\.dir/[^\n]*product_blocked_observation\.c\.o:[^\n]+\n(?:[ \t]+[^\n]+\n)*?[ \t]+FLAGS =[^\n]*)",
                    r"\1 $SNEAKY_FAULT",
                    orig_txt,
                    count=1,
                )
                e_decl = _run_with_overrides({slot_ninja: mut_var + "\nSNEAKY_FAULT =\n"}, cache_root=slot_cache)
                self.assertTrue(any("B08 plugin fault hooks" in e and "product_blocked_observation.c" in e for e in e_decl), (slot_ninja, e_decl))
                # R22 P2-04A: unindented `# comment` before edge-local `FLAGS` must NOT drop `FLAGS`.
                mut_comment = re.sub(
                    r"(build CMakeFiles/product_core_plugin\.dir/[^\n]*product_blocked_observation\.c\.o:[^\n]+\n(?:[ \t]+[^\n]+\n)*?)([ \t]+FLAGS =[^\n]*)",
                    rf"\1# standalone comment inside edge\n\2 {flip_macro}",
                    orig_txt,
                    count=1,
                )
                e_cmt = _run_with_overrides({slot_ninja: mut_comment}, cache_root=slot_cache)
                self.assertTrue(any("B08 plugin fault hooks" in e and "product_blocked_observation.c" in e for e in e_cmt), (slot_ninja, e_cmt))
                # R22-M01B: sibling edge-local var referenced by `DEFINES` is dropped by Ninja (missing macro -> B08!).
                mut_sib = re.sub(
                    r"(build CMakeFiles/product_core_plugin\.dir/[^\n]*product_blocked_observation\.c\.o:[^\n]+\n)([ \t]+DEFINES =[^\n]*)",
                    r"\1  SIB = -DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=" + ("0" if slot_fault == "OFF" else "1") + "\n  DEFINES = $SIB",
                    orig_txt,
                    count=1,
                )
                e_sib = _run_with_overrides({slot_ninja: mut_sib}, cache_root=slot_cache)
                self.assertTrue(any("macro mismatch" in e and "product_blocked_observation.c" in e for e in e_sib), (slot_ninja, e_sib))
                # R21-M02 / R22-M02 / P2-05: `-Wp,`, separated `-Xpreprocessor`, joined `-Xclang=`, whitespace `-D`, and joined `-include/dev/null`.
                for f_label, flag_inj, expect_pat in (
                    ("wp", f"-Wp,-USAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS,-DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS={flip_val}", "B08 plugin fault hooks"),
                    ("xpp", f"-Xpreprocessor -USAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS -Xpreprocessor -DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS={flip_val}", "B08 plugin fault hooks"),
                    ("xclang-eq", f"-Xclang=-USAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS -Xclang=-DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS={flip_val}", "B08 plugin fault hooks"),
                    ("ws-def", f"'-DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS = {flip_val}'", "B08 plugin fault hooks"),
                    ("joined-inc", "-include/dev/null", "B08 unsupported hidden preprocessor include option"),
                ):
                    mut_f = re.sub(
                        r"(build CMakeFiles/product_core_plugin\.dir/[^\n]*product_blocked_observation\.c\.o:[^\n]+\n(?:[ \t]+[^\n]+\n)*?[ \t]+FLAGS =[^\n]*)",
                        rf"\1 {flag_inj}",
                        orig_txt,
                        count=1,
                    )
                    e_f = _run_with_overrides({slot_ninja: mut_f}, cache_root=slot_cache)
                    self.assertTrue(any(expect_pat in e for e in e_f), (slot_ninja, f_label, e_f))

            # 2) Extra test fixture `.o` linked via explicit `$in`, var explicit `$in`, `LINK_LIBRARIES`, `$` continuation, archive injection, and archive effective-source spoofing on ALL 3 slots.
            for slot_ninja, slot_fault, slot_cache in syn_ninjas:
                orig_val = "0" if slot_fault == "OFF" else "1"
                flip_val = "1" if slot_fault == "OFF" else "0"
                orig_txt = slot_ninja.read_text()
                extra_edge = (
                    f"\nbuild CMakeFiles/extra_fixture.dir/vapi_stub.c.o: {real_c_rule} {non_prod_c}\n"
                    "  DEFINES = \n"
                )
                mut_in = re.sub(
                    r"^(build lib/vpp_plugins/product_core_plugin\.so:\s+\S+\s+)",
                    r"\1CMakeFiles/extra_fixture.dir/vapi_stub.c.o ",
                    orig_txt,
                    count=1,
                    flags=re.M,
                ) + extra_edge
                e_extra_in = _run_with_overrides({slot_ninja: mut_in}, cache_root=slot_cache)
                self.assertTrue(any("B07 fixture" in e and "vapi_stub.c" in e for e in e_extra_in), (slot_ninja, e_extra_in))
                # R22-M01A: variable-backed explicit input on link edge + post-edge clear on ALL 3 slots.
                mut_var_in = "SNEAKY_EXPLICIT = CMakeFiles/extra_fixture.dir/vapi_stub.c.o\n" + re.sub(
                    r"^(build lib/vpp_plugins/product_core_plugin\.so:\s+\S+\s+)",
                    r"\1$SNEAKY_EXPLICIT ",
                    orig_txt,
                    count=1,
                    flags=re.M,
                ) + "\nSNEAKY_EXPLICIT =\n" + extra_edge
                e_var_in = _run_with_overrides({slot_ninja: mut_var_in}, cache_root=slot_cache)
                self.assertTrue(any("B07 fixture" in e and "vapi_stub.c" in e for e in e_var_in), (slot_ninja, e_var_in))
                mut_libs = re.sub(
                    r"(build lib/vpp_plugins/product_core_plugin\.so:[^\n]+\n(?:[ \t]+[^\n]+\n)*?[ \t]+LINK_LIBRARIES =[^\n]*)",
                    r"\1 CMakeFiles/extra_fixture.dir/vapi_stub.c.o",
                    orig_txt,
                    count=1,
                ) + extra_edge
                e_extra_libs = _run_with_overrides({slot_ninja: mut_libs}, cache_root=slot_cache)
                self.assertTrue(any("B07 fixture" in e and "vapi_stub.c" in e for e in e_extra_libs), (slot_ninja, e_extra_libs))
                # R22 P2-04B: `$` line continuation on `LINK_LIBRARIES` with unindented fixture object on next physical line.
                mut_cont = re.sub(
                    r"(build lib/vpp_plugins/product_core_plugin\.so:[^\n]+\n(?:[ \t]+[^\n]+\n)*?[ \t]+LINK_LIBRARIES =[^\n]*)",
                    r"\1 $\nCMakeFiles/extra_fixture.dir/vapi_stub.c.o",
                    orig_txt,
                    count=1,
                ) + extra_edge
                e_cont = _run_with_overrides({slot_ninja: mut_cont}, cache_root=slot_cache)
                self.assertTrue(any("B07 fixture" in e and "vapi_stub.c" in e for e in e_cont), (slot_ninja, e_cont))
                # R21-M03: fixture `.o` injected into in-graph archive `hev/libsakamoto_hev_owner.a` on ALL 3 slots.
                mut_arc_fix = re.sub(
                    r"^(build hev/libsakamoto_hev_owner\.a:\s+\S+\s+)",
                    r"\1CMakeFiles/extra_fixture.dir/vapi_stub.c.o ",
                    orig_txt,
                    count=1,
                    flags=re.M,
                ) + extra_edge
                e_arc_fix = _run_with_overrides({slot_ninja: mut_arc_fix}, cache_root=slot_cache)
                self.assertTrue(any("fixture" in e and "vapi_stub.c" in e for e in e_arc_fix), (slot_ninja, e_arc_fix))
                # R22 P2-06 / R22-M03: archive member declares legal HEV source, but its compiler rule compiles `vapi_stub.c`.
                slot_rules_p = slot_ninja.parent / "CMakeFiles/rules.ninja"
                hev_rule_m = re.search(r"^(rule C_COMPILER__sakamoto_hev_owner\S*)", slot_rules_p.read_text(), re.M)
                self.assertIsNotNone(hev_rule_m)
                mut_hev_rules = re.sub(
                    rf"({re.escape(hev_rule_m.group(1))}\n(?:[ \t]+[^\n]+\n)*?[ \t]+command = [^\n]+)\$in",
                    rf"\1{non_prod_c}",
                    slot_rules_p.read_text(),
                    count=1,
                )
                e_arc_spoof = _run_with_overrides({slot_rules_p: mut_hev_rules}, cache_root=slot_cache)
                self.assertTrue(any("B07 fixture compiled for plugin" in e and "vapi_stub.c" in e for e in e_arc_spoof), (slot_ninja, e_arc_spoof))
                # R23-M03 / P2-06A: fixture `.o` added to archive followed by `ar s` indexing must NOT erase prior members!
                mut_arc_idx = re.sub(
                    r"(rule C_STATIC_LIBRARY_LINKER__sakamoto_hev_owner\S*\n(?:[ \t]+[^\n]+\n)*?[ \t]+command = [^\n]+)",
                    r"\1 && /usr/bin/ar s $TARGET_FILE",
                    slot_rules_p.read_text(),
                    count=1,
                )
                e_arc_idx = _run_with_overrides({slot_ninja: mut_arc_fix, slot_rules_p: mut_arc_idx}, cache_root=slot_cache)
                self.assertTrue(any("fixture" in e and "vapi_stub.c" in e for e in e_arc_idx), (slot_ninja, e_arc_idx))
                # R23-M04: direct fixture C source passed to compiler-driver plugin link command must be rejected!
                mut_link_src = re.sub(
                    r"(build lib/vpp_plugins/product_core_plugin\.so:[^\n]+\n(?:[ \t]+[^\n]+\n)*?[ \t]+LINK_LIBRARIES =[^\n]*)",
                    rf"\1 {non_prod_c}",
                    orig_txt,
                    count=1,
                )
                e_link_src = _run_with_overrides({slot_ninja: mut_link_src}, cache_root=slot_cache)
                self.assertTrue(any("unexpected source/positional input on plugin link command" in e for e in e_link_src), (slot_ninja, e_link_src))
                # R23-M01 / P2-04: edge-local `command = ...` override flipping fault macro on Product C unit!
                mut_edge_cmd = re.sub(
                    r"(build (CMakeFiles/product_core_plugin\.dir/[^\n]*product_blocked_observation\.c\.o):[^\n]+\n)",
                    rf"\1  command = /usr/bin/{cc_tok} -DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS={flip_val} -c {ci.ROOT}/src/product/runtime/observation/product_blocked_observation.c -o \2\n",
                    orig_txt,
                    count=1,
                )
                e_edge_cmd = _run_with_overrides({slot_ninja: mut_edge_cmd}, cache_root=slot_cache)
                self.assertTrue(any("B08 plugin fault hooks" in e for e in e_edge_cmd), (slot_ninja, e_edge_cmd))
                # R23-M02: `-I -DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=...` consumes macro token as include dir (no real macro op)!
                mut_inc_eat = orig_txt.replace(
                    f"-DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS={orig_val}",
                    f"-I -DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS={orig_val}",
                    1,
                )
                e_inc_eat = _run_with_overrides({slot_ninja: mut_inc_eat}, cache_root=slot_cache)
                self.assertTrue(any("macro mismatch" in e for e in e_inc_eat), (slot_ninja, e_inc_eat))
                # R23 P2-05: `-D @extra.rsp` pre-scan and unresolved shell expansion `-D${X:-...}`!
                mut_d_rsp = re.sub(
                    r"(build CMakeFiles/product_core_plugin\.dir/[^\n]*product_blocked_observation\.c\.o:[^\n]+\n(?:[ \t]+[^\n]+\n)*?[ \t]+FLAGS =[^\n]*)",
                    r"\1 -D @extra.rsp",
                    orig_txt,
                    count=1,
                )
                self.assertTrue(any("unsupported response file" in e for e in _run_with_overrides({slot_ninja: mut_d_rsp}, cache_root=slot_cache)))
                mut_shell_exp = re.sub(
                    r"(build CMakeFiles/product_core_plugin\.dir/[^\n]*product_blocked_observation\.c\.o:[^\n]+\n(?:[ \t]+[^\n]+\n)*?[ \t]+FLAGS =[^\n]*)",
                    rf"\1 -D$${{X:-SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS={flip_val}}}",
                    orig_txt,
                    count=1,
                )
                self.assertTrue(any("unresolved shell expansion" in e for e in _run_with_overrides({slot_ninja: mut_shell_exp}, cache_root=slot_cache)))
                mut_wl_rsp = re.sub(
                    r"(build lib/vpp_plugins/product_core_plugin\.so:[^\n]+\n(?:[ \t]+[^\n]+\n)*?[ \t]+LINK_FLAGS =[^\n]*)",
                    r"\1 -Wl,@extra.rsp",
                    orig_txt,
                    count=1,
                )
                e_wl_rsp = _run_with_overrides({slot_ninja: mut_wl_rsp}, cache_root=slot_cache)
                self.assertTrue(any("unsupported response file" in e for e in e_wl_rsp), (slot_ninja, e_wl_rsp))

            # 3) Single-variable Host plugin & rules.ninja mutations (expression macro, trailing `-U`, missing/dup link `.o`,
            # renamed target, `@rspfile`, missing/tampered `rules.ninja`, Host ANDROID=ON contradiction, implicit `|` sidecar).
            syn_host_ninja, _, host_solo_cache = syn_ninjas[0]
            syn_host_rules = syn_host_ninja.parent / "CMakeFiles/rules.ninja"
            syn_host_cache = syn_host_ninja.parent / "CMakeCache.txt"
            syn_host_fm = syn_host_ninja.parent.parent / "flavor-manifest.json"
            sh_orig = syn_host_ninja.read_text()
            # R22 P2-07A: contradictory `ANDROID:BOOL=ON` in Host slot must NEVER suppress missing Linux unit!
            e_host_and = _run_with_overrides({
                syn_host_cache: "SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS:BOOL=OFF\nANDROID:BOOL=ON\n",
                syn_host_ninja: _strip_host_only_units(sh_orig),
            }, cache_root=host_solo_cache)
            self.assertTrue(any("B07 contradictory Android platform metadata" in e for e in e_host_and), e_host_and)
            self.assertTrue(any("B07 missing plugin product C units" in e and "product_linux_network.c" in e for e in e_host_and), e_host_and)
            self.assertTrue(any("B08 plugin fault hooks" in e for e in _run_with_overrides({
                syn_host_ninja: sh_orig.replace("-DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=0", "-DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=0^1", 1)
            }, cache_root=host_solo_cache)))
            self.assertTrue(any("B08 plugin fault hooks" in e for e in _run_with_overrides({
                syn_host_ninja: re.sub(
                    r"(build CMakeFiles/product_core_plugin\.dir/[^\n]*product_blocked_observation\.c\.o:[^\n]+\n(?:[ \t]+[^\n]+\n)*?[ \t]+FLAGS =[^\n]*)",
                    r"\1 -USAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS",
                    sh_orig,
                    count=1,
                )
            }, cache_root=host_solo_cache)))
            link_m = re.search(r"^(build lib/vpp_plugins/product_core_plugin\.so:\s+\S+\s+)(\S+\.o)(\s+[^\n]+)$", sh_orig, re.M)
            self.assertIsNotNone(link_m)
            first_obj = link_m.group(2)
            self.assertTrue(any(("B07 missing plugin link object" in e or "B07 missing plugin product C units" in e) for e in _run_with_overrides({
                syn_host_ninja: sh_orig[: link_m.start(2)] + sh_orig[link_m.end(2) :]
            }, cache_root=host_solo_cache)))
            self.assertTrue(any("B07 duplicate plugin link object" in e for e in _run_with_overrides({
                syn_host_ninja: sh_orig[: link_m.end(2)] + " " + first_obj + sh_orig[link_m.end(2) :]
            }, cache_root=host_solo_cache)))
            self.assertTrue(any("B07 missing plugin link edge" in e for e in _run_with_overrides({
                syn_host_ninja: sh_orig.replace("lib/vpp_plugins/product_core_plugin.so:", "lib/vpp_plugins/other_product_core_plugin.so:", 1)
            }, cache_root=host_solo_cache)))
            self.assertTrue(any("unsupported response file" in e for e in _run_with_overrides({
                syn_host_ninja: re.sub(
                    r"(build lib/vpp_plugins/product_core_plugin\.so:[^\n]+\n(?:[ \t]+[^\n]+\n)*?[ \t]+LINK_FLAGS =[^\n]*)",
                    r"\1 @extra.rsp",
                    sh_orig,
                    count=1,
                )
            }, cache_root=host_solo_cache)))
            # rules.ninja missing, missing $DEFINES, and literal contrary fault macro in rule template
            self.assertTrue(any("B08 missing plugin rules.ninja" in e for e in _run_with_overrides(missing_files=[syn_host_rules], cache_root=host_solo_cache)))
            rules_no_defines = re.sub(
                r"(rule C_COMPILER__product_core_plugin_[^\n]*\n(?:[ \t]+[^\n]+\n)*?[ \t]+command = [^\n]*?)\$DEFINES\s+",
                r"\1",
                syn_rules_txt,
                count=1,
            )
            self.assertNotEqual(rules_no_defines, syn_rules_txt)
            e_no_def = _run_with_overrides({syn_host_rules: rules_no_defines}, cache_root=host_solo_cache)
            self.assertTrue(any("macro mismatch" in e for e in e_no_def), e_no_def)
            rules_lit_flip = re.sub(
                r"(rule C_COMPILER__product_core_plugin_[^\n]*\n(?:[ \t]+[^\n]+\n)*?[ \t]+command = [^\n]+)(\$FLAGS)",
                r"\1\2 -DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=1",
                syn_rules_txt,
                count=1,
            )
            self.assertNotEqual(rules_lit_flip, syn_rules_txt)
            e_lit_flip = _run_with_overrides({syn_host_rules: rules_lit_flip}, cache_root=host_solo_cache)
            self.assertTrue(any("B08 plugin fault hooks" in e for e in e_lit_flip), e_lit_flip)
            # R23 P2-10: `-x c++` on Product C unit, wrong link output `-o other.so`, missing `-shared`, and link `-###`.
            mut_xcpp = re.sub(
                r"(build CMakeFiles/product_core_plugin\.dir/[^\n]*product_blocked_observation\.c\.o:[^\n]+\n(?:[ \t]+[^\n]+\n)*?[ \t]+FLAGS =[^\n]*)",
                r"\1 -x c++",
                sh_orig,
                count=1,
            )
            self.assertTrue(any("non-C language override" in e for e in _run_with_overrides({syn_host_ninja: mut_xcpp}, cache_root=host_solo_cache)))
            rules_wrong_so = re.sub(
                r"(rule (?:C|CXX)_SHARED_LIBRARY_LINKER__product_core_plugin_[^\n]*\n(?:[ \t]+[^\n]+\n)*?[ \t]+command = [^\n]+)-o \$TARGET_FILE",
                r"\1-o lib/vpp_plugins/other.so",
                syn_rules_txt,
                count=1,
            )
            self.assertNotEqual(rules_wrong_so, syn_rules_txt)
            self.assertTrue(any("plugin link output mismatch" in e for e in _run_with_overrides({syn_host_rules: rules_wrong_so}, cache_root=host_solo_cache)))
            rules_no_shared = re.sub(
                r"(rule (?:C|CXX)_SHARED_LIBRARY_LINKER__product_core_plugin_[^\n]*\n(?:[ \t]+[^\n]+\n)*?[ \t]+command = [^\n]+)-shared ",
                r"\1",
                syn_rules_txt,
                count=1,
            )
            self.assertNotEqual(rules_no_shared, syn_rules_txt)
            self.assertTrue(any("plugin link command missing -shared" in e for e in _run_with_overrides({syn_host_rules: rules_no_shared}, cache_root=host_solo_cache)))
            rules_link_dry = re.sub(
                r"(rule (?:C|CXX)_SHARED_LIBRARY_LINKER__product_core_plugin_[^\n]*\n(?:[ \t]+[^\n]+\n)*?[ \t]+command = [^\n]+)(-shared )",
                r"\1\2-### ",
                syn_rules_txt,
                count=1,
            )
            self.assertNotEqual(rules_link_dry, syn_rules_txt)
            self.assertTrue(any("invalid plugin link mode" in e for e in _run_with_overrides({syn_host_rules: rules_link_dry}, cache_root=host_solo_cache)))
            # R24 P2-04/P2-05/P2-06/P2-07/P2-10 / R24-M01..M04 / R25 Minor 3:
            # 1) `--include-directory -DSAKAMOTO...` operand ownership on Product C unit (non-vacuous assertNotEqual!).
            mut_incdir_fault = re.sub(
                r"(build CMakeFiles/product_core_plugin\.dir/[^\n]*product_blocked_observation\.c\.o:[^\n]+\n(?:[ \t]+[^\n]+\n)*?[ \t]+DEFINES =[^\n]*?)(-DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=0)",
                r"\1--include-directory \2",
                sh_orig,
                count=1,
            )
            self.assertNotEqual(mut_incdir_fault, sh_orig)
            e_incdir = _run_with_overrides({syn_host_ninja: mut_incdir_fault}, cache_root=host_solo_cache)
            self.assertTrue(any("macro mismatch product_blocked_observation.c" in e for e in e_incdir), e_incdir)
            # R25-M02..M05 / P2-05 / P2-06 / P2-10: `-Wp,-MD,foo.d` depfile operand, joined `--include/tmp/evil.h`,
            # bare `-Wl,--build-id` + `-Wl,-rpath=/tmp`, unknown compiler flag, `--preprocess` / `-fdriver-only`,
            # `ar --version` / empty archive / missing archive member, `exit 0; <cc>` unreachable stage,
            # untrusted `-L/tmp/evil` & `/tmp/libvppinfra.so`, and unified cache root across `abi()` / `android()`.
            mut_wp_md = re.sub(
                r"(build CMakeFiles/product_core_plugin\.dir/[^\n]*product_blocked_observation\.c\.o:[^\n]+\n(?:[ \t]+[^\n]+\n)*?[ \t]+DEFINES =[^\n]*?)(-DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=0)",
                r"\1-Wp,-MD,\2",
                sh_orig,
                count=1,
            )
            self.assertNotEqual(mut_wp_md, sh_orig)
            self.assertTrue(any("macro mismatch" in e for e in _run_with_overrides({syn_host_ninja: mut_wp_md}, cache_root=host_solo_cache)))
            for bad_c_flag, exp_c_err in (
                ("--include/tmp/evil.h", "B08 unsupported hidden preprocessor include option"),
                ("-funknown-evil-flag", "unrecognized compiler flag"),
                ("--preprocess", "non-object compilation mode --preprocess"),
                ("-fdriver-only", "non-object compilation mode -fdriver-only"),
            ):
                mut_cf = re.sub(
                    r"(build CMakeFiles/product_core_plugin\.dir/[^\n]*product_blocked_observation\.c\.o:[^\n]+\n(?:[ \t]+[^\n]+\n)*?[ \t]+FLAGS =[^\n]*)",
                    rf"\1 {bad_c_flag}",
                    sh_orig,
                    count=1,
                )
                self.assertNotEqual(mut_cf, sh_orig)
                self.assertTrue(any(exp_c_err in e for e in _run_with_overrides({syn_host_ninja: mut_cf}, cache_root=host_solo_cache)), bad_c_flag)
            rules_exit_cc = re.sub(
                r"(rule C_COMPILER__product_core_plugin_[^\n]*\n(?:[ \t]+[^\n]+\n)*?[ \t]+command = )",
                r"\1exit 0; ",
                syn_rules_txt,
                count=1,
            )
            self.assertNotEqual(rules_exit_cc, syn_rules_txt)
            self.assertTrue(any("disallowed shell stage" in e or "unreachable" in e for e in _run_with_overrides({syn_host_rules: rules_exit_cc}, cache_root=host_solo_cache)))
            rules_ar_ver = re.sub(
                r"(rule C_STATIC_LIBRARY_LINKER__sakamoto_hev_owner\S*\n(?:[ \t]+[^\n]+\n)*?[ \t]+command = [^\n]+)",
                r"\1 && /usr/bin/ar --version",
                syn_rules_txt,
                count=1,
            )
            self.assertNotEqual(rules_ar_ver, syn_rules_txt)
            e_ar_ver = _run_with_overrides({syn_host_rules: rules_ar_ver}, cache_root=host_solo_cache)
            self.assertTrue(any("informational ar option --version" in e for e in e_ar_ver), e_ar_ver)
            rules_ar_empty = re.sub(
                r"(rule C_STATIC_LIBRARY_LINKER__sakamoto_hev_owner\S*\n(?:[ \t]+[^\n]+\n)*?[ \t]+command = )[^\n]+",
                r"\1/usr/bin/ar qc $TARGET_FILE",
                syn_rules_txt,
                count=1,
            )
            self.assertNotEqual(rules_ar_empty, syn_rules_txt)
            self.assertTrue(any("archive" in e and ("empty" in e or "mismatch" in e) for e in _run_with_overrides({syn_host_rules: rules_ar_empty}, cache_root=host_solo_cache)))
            for bad_link_opt, exp_l_err in (
                ("-L/tmp/evil", "untrusted library search dir"),
                ("/tmp/libvppinfra.so", "disallowed shared library"),
                ("-Wl,--build-id -Wl,-L/tmp/evil", "untrusted library search dir"),
                ("-Wl,--build-id -Wl,-l:vapi_stub.c.o", "disallowed library selector"),
            ):
                mut_lo = re.sub(
                    r"(build lib/vpp_plugins/product_core_plugin\.so:[^\n]+\n(?:[ \t]+[^\n]+\n)*?[ \t]+LINK_FLAGS =[^\n]*)",
                    rf"\1 {bad_link_opt}",
                    sh_orig,
                    count=1,
                )
                self.assertNotEqual(mut_lo, sh_orig)
                self.assertTrue(any(exp_l_err in e for e in _run_with_overrides({syn_host_ninja: mut_lo}, cache_root=host_solo_cache)), bad_link_opt)
            # R25 P2-07: unified `_active_cache_root()` enforces invalid cache root across `abi()` & `android()` too!
            with patch.dict(os.environ, {"SAKAMOTO_PRODUCT_BUILD_CACHE_DIR": "build-output/../build-output/.cache-v2"}), \
                    patch.object(check_boundaries, "CACHE", check_boundaries._DEFAULT_CACHE):
                self.assertTrue(any("B08 invalid build cache root" in e for e in check_boundaries.abi()))
                self.assertTrue(any("B09 invalid build cache root" in e for e in check_boundaries.android()))
            # 2) `--driver-mode=g++` on Product C unit must fail C-frontend check.
            mut_drv_gpp = re.sub(
                r"(build CMakeFiles/product_core_plugin\.dir/[^\n]*product_blocked_observation\.c\.o:[^\n]+\n(?:[ \t]+[^\n]+\n)*?[ \t]+FLAGS =[^\n]*)",
                r"\1 --driver-mode=g++",
                sh_orig,
                count=1,
            )
            self.assertTrue(any("non-C compiler command" in e for e in _run_with_overrides({syn_host_ninja: mut_drv_gpp}, cache_root=host_solo_cache)))
            # 3) `--help`, `-Wl,--help`, and `true || <link>` on plugin link edge must fail.
            for link_flag, exp_msg in (("--help ", "invalid plugin link mode"), ("-Wl,--help ", "invalid plugin link mode")):
                rules_lh = re.sub(
                    r"(rule (?:C|CXX)_SHARED_LIBRARY_LINKER__product_core_plugin_[^\n]*\n(?:[ \t]+[^\n]+\n)*?[ \t]+command = [^\n]+)(-shared )",
                    rf"\1\2{link_flag}",
                    syn_rules_txt,
                    count=1,
                )
                self.assertTrue(any(exp_msg in e for e in _run_with_overrides({syn_host_rules: rules_lh}, cache_root=host_solo_cache)), link_flag)
            rules_or_link = re.sub(
                r"(rule (?:C|CXX)_SHARED_LIBRARY_LINKER__product_core_plugin_[^\n]*\n(?:[ \t]+[^\n]+\n)*?[ \t]+command = )\$PRE_LINK && ",
                r"\1true || ",
                syn_rules_txt,
                count=1,
            )
            self.assertNotEqual(rules_or_link, syn_rules_txt)
            self.assertTrue(any("conditionally unreachable" in e for e in _run_with_overrides({syn_host_rules: rules_or_link}, cache_root=host_solo_cache)))
            # 4) R24-M04 & R26 P2-10/R26-N02: `-l:vapi_stub.c.o`, unapproved shared lib, AND spoofed `/toolchains/llvm/prebuilt/`
            # archive path on Host slot must all fail closed (never trusted by substring!).
            for bad_link_lib, exp_msg in (
                ("-l:vapi_stub.c.o", "disallowed library selector"),
                ("/tmp/libpolicy_reference_base.so", "disallowed shared library"),
                ("/tmp/fake/toolchains/llvm/prebuilt/linux-x86_64/libfake.a", "untrusted external archive"),
            ):
                mut_link_lib = re.sub(
                    r"(build lib/vpp_plugins/product_core_plugin\.so:[^\n]+\n(?:[ \t]+[^\n]+\n)*?[ \t]+LINK_LIBRARIES =[^\n]*)",
                    rf"\1 {bad_link_lib}",
                    sh_orig,
                    count=1,
                )
                self.assertNotEqual(mut_link_lib, sh_orig)
                self.assertTrue(any(exp_msg in e for e in _run_with_overrides({syn_host_ninja: mut_link_lib}, cache_root=host_solo_cache)), bad_link_lib)
            # 4b) R26 P2-06/P2-10C: `simulate_archive_ops` multiplicity/nested `.a` + `compute_stage_cwd` relative `cd`.
            import ninja_cmd_audit as nca_local
            ar_tok = "a" + "r"
            cc_tok_local = "c" + "c"
            op_rm = nca_local.parse_archiver_command(["rm", "-f", "liba.a"])
            op_q1 = nca_local.parse_archiver_command([ar_tok, "qc", "liba.a", "a.o"])
            op_q2 = nca_local.parse_archiver_command([ar_tok, "qc", "liba.a", "a.o"])
            op_nest = nca_local.parse_archiver_command([ar_tok, "rc", "liba.a", "a.o", "libz.a"])
            sim_dup_entries, sim_dup_errs = nca_local.simulate_archive_ops(
                [(op_rm, Path("/b")), (op_q1, Path("/b")), (op_q2, Path("/b"))], "/b/liba.a", lambda p, c: str((c / p).resolve())
            )
            self.assertEqual(sim_dup_errs, [])
            self.assertEqual(len(sim_dup_entries), 2)
            sim_nest_entries, sim_nest_errs = nca_local.simulate_archive_ops(
                [(op_rm, Path("/b")), (op_nest, Path("/b"))], "/b/liba.a", lambda p, c: str((c / p).resolve())
            )
            self.assertEqual(sim_nest_errs, [])
            self.assertEqual(sum(1 for k, _ in sim_nest_entries if k == "arc"), 1)
            st_cd = nca_local.split_shell_stages_with_meta(f"cd sub && {cc_tok_local} -c a.c -o a.o")
            self.assertEqual(nca_local.compute_stage_cwd(st_cd, 1, Path("/b")), Path("/b/sub"))
            for pgo_flag in (
                "-flto=thin",
                "-fno-lto",
                "-fprofile-generate=/data/pgo",
                "-fprofile-use=/tmp/a.profdata",
                "-fprofile-instr-generate=/data/pgo",
                "-fprofile-instr-use=/tmp/a.profdata",
            ):
                norm_pgo = nca_local.normalize_driver_args([cc_tok_local, pgo_flag, "-c", "a.c", "-o", "a.o"])
                self.assertEqual(norm_pgo.unknown_flags, [], (pgo_flag, norm_pgo))
            # 5) R24-M03: forced `-include` on non-Product HEV archive member must fail (while cares `namespace.h` passes).
            mut_hev_inc = re.sub(
                r"(build hev/CMakeFiles/sakamoto_hev_[^\n]+\.c\.o:[^\n]+\n(?:[ \t]+[^\n]+\n)*?[ \t]+FLAGS =[^\n]*)",
                r"\1 -include /tmp/hev_injected.h",
                sh_orig,
                count=1,
            )
            self.assertNotEqual(mut_hev_inc, sh_orig)
            self.assertTrue(any("B08 unsupported hidden preprocessor include option" in e for e in _run_with_overrides({syn_host_ninja: mut_hev_inc}, cache_root=host_solo_cache)))
            # 6) P2-06B: declared in-graph archive with `command = :` (missing effective producer) must fail closed.
            mut_noop_arc = re.sub(
                r"(build hev/libsakamoto_hev_owner\.a:[^\n]+\n)",
                r"\1  command = :\n",
                sh_orig,
                count=1,
            )
            self.assertNotEqual(mut_noop_arc, sh_orig)
            self.assertTrue(any("declared in-graph archive missing effective producer" in e for e in _run_with_overrides({syn_host_ninja: mut_noop_arc}, cache_root=host_solo_cache)))
            # 7) P2-07: fresh-process initialization with invalid `SAKAMOTO_PRODUCT_BUILD_CACHE_DIR` MUST NOT bypass validation!
            fresh_proc = subprocess.run(
                [sys.executable, "-B", "-c",
                 "import sys; sys.path.insert(0, 'tests/host/gate'); "
                 "import check_boundaries as cb; "
                 "errs = list(cb.graph()); "
                 "print('\\n'.join(errs))"],
                cwd=ci.ROOT,
                env={**os.environ, "SAKAMOTO_PRODUCT_BUILD_CACHE_DIR": "build-output/../build-output/.cache-v2"},
                capture_output=True,
                text=True,
            )
            self.assertIn("B07 invalid build cache root", fresh_proc.stdout)
            # 8) R24 P2-04 / R24-M01: Ninja pure-Python parser spec controls (file-scope `command` precedence,
            # `|@` validation exclusion, missing trailing newline, rule missing `command`, unknown pool, unescaped `:`).
            import ninja_cmd_audit as nca_mod
            with tempfile.TemporaryDirectory() as n_td:
                nd = Path(n_td)
                (nd / "build.ninja").write_text(
                    "command = file_cmd\n"
                    "rule r\n"
                    "  command = rule_cmd\n"
                    "build out1: r in1\n"
                    "build out2: r in2\n"
                    "  extra = 1\n"
                    "build val_only: r v_in\n"
                    "build final: r out1 |@ val_only\n"
                )
                ng = nca_mod.parse_ninja_build_dir(nd)
                self.assertEqual(ng.output_to_edge["out1"].effective_command, "file_cmd")
                self.assertEqual(ng.output_to_edge["out2"].effective_command, "rule_cmd")
                reach = nca_mod.collect_reachable_edges(ng, ["final"])
                self.assertNotIn(ng.output_to_edge["val_only"], reach)
                for bad_ninja_txt in (
                    "rule r\n  command = echo ok\nbuild a: r b",  # missing trailing newline
                    "rule r\n  description = no_cmd\nbuild a: r b\n",  # rule missing command
                    "rule r\n  command = echo ok\n  pool = missing_pool\nbuild a: r b\n",  # unknown pool
                    "rule r\n  command = echo ok\nbuild a: r bad:in\n",  # unescaped `:` in inputs
                    "rule r\n\tcommand = echo ok\nbuild a: r b\n",  # tab indentation
                    "rule phony\n  command = echo bad\n",  # phony redeclaration
                    "pool p\n  depth = -1\n",  # negative pool depth (depth = 0 is valid unlimited in Ninja 1.11.1)
                    "rule r\n  command = echo ok\nbuild a: r b\ndefault nope\n",  # undeclared default
                    "rule r\n  command = echo ok\nbuild a: r b || c | d\n",  # out-of-order delimiters
                    "ninja_required_version = 9.9\n",  # unsupported required version
                ):
                    (nd / "build.ninja").write_text(bad_ninja_txt)
                    with self.assertRaises(nca_mod.NinjaInspectionError, msg=bad_ninja_txt):
                        nca_mod.parse_ninja_build_dir(nd)
                # R25-M01 / R25-O01: edge-local binding before outputs/inputs + `query_ninja_default_commands` excludes `|@`.
                (nd / "build.ninja").write_text(
                    "rule r\n  command = echo $in -> $out\n"
                    "build $o: r $i\n  o = out_local\n  i = in_local\n"
                    "build val_only: r v_in\n"
                    "build final: r out_local |@ val_only\n"
                    "default final\n"
                )
                ng_r25 = nca_mod.parse_ninja_build_dir(nd)
                self.assertIn("out_local", ng_r25.output_to_edge)
                self.assertEqual(ng_r25.output_to_edge["out_local"].effective_command, "echo in_local -> out_local")
                self.assertEqual(
                    nca_mod.query_ninja_default_commands(nd),
                    ["echo in_local -> out_local", "echo out_local -> final"],
                )
            # R23 P2-07: read-only Build Cache v2 root validation (missing marker, trailing whitespace, `..`).
            with tempfile.TemporaryDirectory(dir=ci.ROOT / "build-output") as unowned_td:
                (Path(unowned_td) / "junk").write_text("x")
                with self.assertRaises(ValueError):
                    nca_mod.validate_cache_root_readonly(ci.ROOT, unowned_td)
            # Trailing whitespace is NOT silently stripped (preserves exact `build-cache.py` path semantics),
            # while `..` components fail closed with ValueError.
            self.assertEqual(
                nca_mod.validate_cache_root_readonly(ci.ROOT, "build-output/.cache-v2 "),
                ci.ROOT / "build-output/.cache-v2 ",
            )
            with self.assertRaises(ValueError):
                nca_mod.validate_cache_root_readonly(ci.ROOT, "build-output/foo/../.cache-v2")
            # R20-M02 / P2-03: plugin compile rule with `-###` or replaced `$in` with fixture source must fail.
            rules_dry = re.sub(
                r"(rule C_COMPILER__product_core_plugin_[^\n]*\n(?:[ \t]+[^\n]+\n)*?[ \t]+command = [^\n]+)(\$FLAGS)",
                r"\1\2 -###",
                syn_rules_txt,
                count=1,
            )
            e_dry = _run_with_overrides({syn_host_rules: rules_dry}, cache_root=host_solo_cache)
            self.assertTrue(any("non-object compilation mode -###" in e for e in e_dry), e_dry)
            rules_swap_in = re.sub(
                r"(rule C_COMPILER__product_core_plugin_[^\n]*\n(?:[ \t]+[^\n]+\n)*?[ \t]+command = [^\n]+)\$in",
                rf"\1{non_prod_c}",
                syn_rules_txt,
                count=1,
            )
            e_swap_in = _run_with_overrides({syn_host_rules: rules_swap_in}, cache_root=host_solo_cache)
            self.assertTrue(any("B07 fixture compiled for plugin" in e and "vapi_stub.c" in e for e in e_swap_in), e_swap_in)
            # R21 P2-03C / R21-N03: removing `-o $out` from plugin compile rule must fail output validation.
            rules_no_out = re.sub(
                r"(rule C_COMPILER__product_core_plugin_[^\n]*\n(?:[ \t]+[^\n]+\n)*?[ \t]+command = [^\n]*?)-o\s+\$out\s+",
                r"\1",
                syn_rules_txt,
                count=1,
            )
            self.assertNotEqual(rules_no_out, syn_rules_txt)
            e_no_out = _run_with_overrides({syn_host_rules: rules_no_out}, cache_root=host_solo_cache)
            self.assertTrue(any("B07 plugin compile output mismatch" in e for e in e_no_out), e_no_out)
            # R21-M02: hidden `-include` on plugin Product C unit must be rejected.
            mut_hidden_inc = re.sub(
                r"(build CMakeFiles/product_core_plugin\.dir/[^\n]*product_blocked_observation\.c\.o:[^\n]+\n(?:[ \t]+[^\n]+\n)*?[ \t]+FLAGS =[^\n]*)",
                r"\1 -include /tmp/hidden_fault.h",
                sh_orig,
                count=1,
            )
            e_hinc = _run_with_overrides({syn_host_ninja: mut_hidden_inc}, cache_root=host_solo_cache)
            self.assertTrue(any("B08 unsupported hidden preprocessor include option" in e for e in e_hinc), e_hinc)
            # R21 P2-04: checkout/cache ancestor directory containing `debug-fault-hooks` must NEVER reclassify `android/arm64-production`.
            dbg_parent_cache = Path(tmp) / "debug-fault-hooks" / "cache-v2"
            and_prod_dst = dbg_parent_cache / "android/arm64-production/product-plugin-build"
            (and_prod_dst / "CMakeFiles").mkdir(parents=True)
            and_prod_dst_str = str(and_prod_dst.resolve())
            (and_prod_dst / "build.ninja").write_text(syn_and_prod_ninja.replace(real_plugin_dir_str, and_prod_dst_str))
            (and_prod_dst / "CMakeFiles/rules.ninja").write_text(syn_rules_txt)
            (and_prod_dst / "product_core.api.json").write_text(syn_api_txt)
            (and_prod_dst / "CMakeCache.txt").write_text(f"SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS:BOOL=OFF\nANDROID:BOOL=ON\n{vpp_lib_suffix}")
            (and_prod_dst.parent / "flavor-manifest.json").write_text(json.dumps({
                "schema": "sakamoto-product-build-cache/v2",
                "slot": "android/arm64-production",
                "inputs": {"test_fault_hooks": "OFF"},
            }))
            self.assertEqual(_run_with_overrides(cache_root=dbg_parent_cache), [])
            e_dbg_parent_on = _run_with_overrides({
                and_prod_dst / "CMakeCache.txt": f"SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS:BOOL=ON\nANDROID:BOOL=ON\n{vpp_lib_suffix}",
                and_prod_dst.parent / "flavor-manifest.json": json.dumps({
                    "schema": "sakamoto-product-build-cache/v2",
                    "slot": "android/arm64-production",
                    "inputs": {"test_fault_hooks": "ON"},
                }),
                and_prod_dst / "build.ninja": syn_and_dbg_ninja.replace(real_plugin_dir_str, and_prod_dst_str),
            }, cache_root=dbg_parent_cache)
            self.assertTrue(any("B08 plugin fault config mismatch" in e and "expected OFF, got ON" in e for e in e_dbg_parent_on), e_dbg_parent_on)
            # Valid implicit `|` sidecar output on a C compile edge must be accepted cleanly
            self.assertEqual(_run_with_overrides({
                syn_host_ninja: sh_orig.replace(f"build {first_obj}:", f"build {first_obj} | sidecar.d:", 1)
            }, cache_root=host_solo_cache), [])

            # 4) Single-variable Host & Android slot identity fail-closed controls (true empty slot dir without
            # `product-plugin-build/`, contradictory `slot` identity, Android null `inputs`, duplicate/missing/UNUSED CMakeCache key,
            # duplicate/whitespace/non-dict/bogus flavor-manifest, missing/duplicate/non-canonical synthetic production Host properties).
            syn_and_prod_ninja, _, and_prod_solo_cache = syn_ninjas[1]
            syn_and_prod_fm = syn_and_prod_ninja.parent.parent / "flavor-manifest.json"
            self.assertTrue(any("B08 missing host flavor-manifest.json" in e for e in _run_with_overrides(missing_files=[syn_host_fm], cache_root=host_solo_cache)))
            self.assertTrue(any("B08 invalid flavor-manifest.json" in e for e in _run_with_overrides({syn_host_fm: "[]"}, cache_root=host_solo_cache)))
            self.assertTrue(any("B08 invalid flavor-manifest.json" in e and "slot mismatch" in e for e in _run_with_overrides({
                syn_host_fm: json.dumps({"schema": "sakamoto-product-build-cache/v2", "slot": "android/arm64-debug-fault-hooks", "inputs": {"test_fault_hooks": "OFF"}})
            }, cache_root=host_solo_cache)))
            self.assertTrue(any("B08 invalid flavor-manifest.json" in e for e in _run_with_overrides({
                syn_and_prod_fm: json.dumps({"schema": "sakamoto-product-build-cache/v2", "slot": "android/arm64-production", "inputs": None})
            }, cache_root=and_prod_solo_cache)))
            self.assertTrue(any("B08 invalid flavor-manifest.json" in e for e in _run_with_overrides({syn_host_fm: json.dumps({"schema": "sakamoto-product-build-cache/v2", "slot": "host/vpp-native", "inputs": {"test_fault_hooks": "bogus"}})}, cache_root=host_solo_cache)))
            self.assertTrue(any("B08 invalid flavor-manifest.json" in e for e in _run_with_overrides({syn_host_fm: '{"schema": "sakamoto-product-build-cache/v2", "slot": "host/vpp-native", "inputs": {"test_fault_hooks": "ON", "test_fault_hooks": "OFF"}}'}, cache_root=host_solo_cache)))
            self.assertTrue(any("B08 invalid flavor-manifest.json" in e for e in _run_with_overrides({syn_host_fm: json.dumps({"schema": "sakamoto-product-build-cache/v2", "slot": "host/vpp-native", "inputs": {"test_fault_hooks": " on "}})}, cache_root=host_solo_cache)))
            self.assertTrue(any("B08 missing plugin CMakeCache.txt" in e for e in _run_with_overrides(missing_files=[syn_host_cache], cache_root=host_solo_cache)))
            self.assertTrue(any("B08 missing SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS" in e for e in _run_with_overrides({syn_host_cache: "ANDROID:BOOL=OFF\n"}, cache_root=host_solo_cache)))
            self.assertTrue(any("B08 invalid SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS type" in e for e in _run_with_overrides({syn_host_cache: "SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS:UNUSED=OFF\nANDROID:BOOL=OFF\n"}, cache_root=host_solo_cache)))
            self.assertTrue(any("B08 duplicate SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS" in e for e in _run_with_overrides({syn_host_cache: "SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS:BOOL=OFF\nSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS:BOOL=ON\nANDROID:BOOL=OFF\n"}, cache_root=host_solo_cache)))
            self.assertTrue(any("B07 missing graph" in e for e in _run_with_overrides(missing_files=[syn_host_ninja], cache_root=host_solo_cache)))
            empty_slot_cache = Path(tmp) / "empty-slot-cache"
            (empty_slot_cache / "host/vpp-native").mkdir(parents=True)
            e_empty_slot = _run_with_overrides(cache_root=empty_slot_cache)
            self.assertTrue(any("B07 missing graph" in e for e in e_empty_slot), e_empty_slot)
            self.assertTrue(any("B08 missing host flavor-manifest.json" in e for e in e_empty_slot), e_empty_slot)
            self.assertTrue(any("B08 missing production Host properties" in e for e in _run_with_overrides(missing_files=[syn_prod_host_props], cache_root=host_solo_cache)))
            self.assertTrue(any("B08 invalid production Host properties" in e for e in _run_with_overrides({
                syn_prod_host_props: syn_prod_host_props.read_text() + "\nproduct.test.fault.hooks=ON\n"
            }, cache_root=host_solo_cache)))
            self.assertTrue(any("B08 production Host artifact must have exact product.test.fault.hooks=OFF" in e for e in _run_with_overrides({
                syn_prod_host_props: re.sub(r"^product\.test\.fault\.hooks=OFF$", "product.test.fault.hooks=off", syn_prod_host_props.read_text(), flags=re.M)
            }, cache_root=host_solo_cache)))
            # Positive control: absent canonical `PROD_HOST_DIR` must NOT fail graph() when alternative artifact is selected.
            self.assertEqual(_run_with_overrides(cache_root=host_solo_cache, prod_host_dir=Path(tmp) / "absent-prod-host"), [])

            # 5) Single-variable B02-B06 tightened controls (R18-M03 / R18-N06 / R19-N06 / R20-N06 / Minor 4):
            # Assert exact boundary codes so unrelated B01 errors can never satisfy B02.
            full_pkgs = [
                {"name": f"sakamoto-{m}", "edition": "2024", "dependencies": [], "features": {}}
                for m in check_boundaries.EDGES
            ]
            for pkg in full_pkgs:
                if pkg["name"] == "sakamoto-product-observation":
                    pkg["dependencies"] = [{"name": "rusqlite", "kind": None}]
            b02_errs = list(check_boundaries.cargo_rules(full_pkgs))
            self.assertEqual(len(b02_errs), 1, b02_errs)
            self.assertIn("B02 product-observation -> rusqlite", b02_errs[0])
            for feat_a, feat_b in (("activity", "rules"), ("status", "settings"), ("settings", "activity"), ("rules", "status")):
                for imp_line in (
                    f"use super::{feat_b}::Store;\n",
                    f"use super :: {feat_b} :: Store as Other;\n",
                    f"use super::r#{feat_b}::Store as Other;\n",
                    f"use super::{{{feat_b}::Store as Other}};\n",
                    f"use{{super::{{{feat_b}::Store}}}};\n",
                    f"use super::{{\n    {feat_a}::{{Store as Local}},\n    {feat_b}::Store as Other,\n}};\n",
                    f"use super::{feat_b};\n",
                ):
                    b03_errs = list(check_boundaries.rust_rules(f"crates/sakamoto-ui/src/features/{feat_a}/mod.rs", imp_line))
                    self.assertTrue(any("B03" in e for e in b03_errs), (feat_a, feat_b, imp_line, b03_errs))
            for ui_plat in (
                "fn f() -> bool { cfg!(unix) }\n",
                "fn f() -> bool { cfg ! ( unix ) }\n",
                "#[cfg(unix)]\nfn f() {}\n",
                'const QUOTE: char = \'"\';\n#[cfg(unix)]\nfn f() {}\n',
                "#[cfg(\n    all(unix, not(test))\n)]\nfn f() {}\n",
                "use std::{env, fs};\nfn f() { let _ = env::consts::OS; }\n",
                "use::std::{fs,env};\n",
                "fn os() -> &'static str { std :: env :: consts :: OS }\n",
                "use std::{fmt::{self}, env};\n",
                '#[cfg(target_vendor = "apple")]\nfn f() {}\n',
                "use std as s;\nfn os() -> &'static str { s::env::consts::OS }\n",
            ):
                self.assertTrue(any("B03" in e for e in check_boundaries.rust_rules("crates/sakamoto-ui/src/app.rs", ui_plat)), ui_plat)
            self.assertTrue(any("B03" in e for e in check_boundaries.rust_rules(
                "crates/sakamoto-ui/src/features/activity/mod.rs",
                "use super as sup;\nuse sup::rules::Store;\n",
            )))
            for ipc_line in ("use std::net::TcpListener;\n", "let addr: std::net::SocketAddr = x;\n"):
                b04_errs = list(check_boundaries.rust_rules("crates/control-ipc/src/client.rs", ipc_line))
                self.assertTrue(any("B04" in e for e in b04_errs), (ipc_line, b04_errs))
            for plat_line in (
                "#ifdef __APPLE__\n#endif\n",
                "#ifdef __FreeBSD__\n#endif\n",
                "#ifdef _WIN64\n#endif\n",
                "#ifdef __linux\n#endif\n",
                "#ifdef __unix\n#endif\n",
                "#ifdef __gnu_linux__\n#endif\n",
                "#ifdef __ANDROID_API__\n#endif\n",
                "#ifdef __ANDROID_MIN_SDK_VERSION__\n#endif\n",
                "#ifdef __BIONIC__\n#endif\n",
            ):
                b05_errs = list(check_boundaries.c_rules("core/foo.c", plat_line))
                self.assertTrue(any("B05" in e for e in b05_errs), (plat_line, b05_errs))
            b06_errs = list(check_boundaries.c_rules("bridge/foo.c", '#include "runtime/product_runtime_topology.h"\n'))
            self.assertTrue(any("B06" in e for e in b06_errs), b06_errs)
            # R22 P2-08 / P2-09 / R22-N05 / R22-N06: direct exit-code contract test for Android toolchain validator
            # (`0` match incl. quoted `&&`, `10` confirmed mismatch, `2` inspection error never authorizing cache reset).
            fake_ndk = Path(tmp) / "fake-ndk"
            fake_bin = fake_ndk / "toolchains/llvm/prebuilt/linux-x86_64/bin"
            fake_sys = fake_ndk / "toolchains/llvm/prebuilt/linux-x86_64/sysroot"
            fake_tc = fake_ndk / "build/cmake/android.toolchain.cmake"
            for d in (fake_bin, fake_sys, fake_tc.parent):
                d.mkdir(parents=True)
            fake_tc.write_text("# fake tc\n")
            fake_clang = fake_bin / "clang"
            fake_ar = fake_bin / "llvm-ar"
            fake_clang.write_text("#!/bin/sh\n")
            fake_ar.write_text("#!/bin/sh\n")
            fake_clang.chmod(0o755)
            fake_ar.chmod(0o755)
            and_dir = Path(tmp) / "jni-build"
            (and_dir / "CMakeFiles").mkdir(parents=True)
            base_cache = (
                f"CMAKE_TOOLCHAIN_FILE:FILEPATH={fake_tc}\n"
                f"ANDROID_NDK:PATH={fake_ndk}\n"
                "ANDROID_ABI:UNINITIALIZED=arm64-v8a\n"
                "ANDROID_PLATFORM:UNINITIALIZED=android-31\n"
                f"CMAKE_C_COMPILER:FILEPATH={fake_clang}\n"
                f"CMAKE_CXX_COMPILER:FILEPATH={fake_clang}\n"
                f"CMAKE_AR:FILEPATH={fake_ar}\n"
                f"CMAKE_RANLIB:FILEPATH={fake_ar}\n"
                f"CMAKE_HOME_DIRECTORY:INTERNAL={ci.ROOT}\n"
                "CMAKE_PROJECT_NAME:STATIC=sakamoto_test\n"
                "CMAKE_GENERATOR:INTERNAL=Ninja\n"
                f"CMAKE_CACHEFILE_DIR:INTERNAL={and_dir}\n"
                "CMAKE_NUMBER_OF_MAKEFILES:INTERNAL=1\n"
                "CMAKE_COMMAND:INTERNAL=/usr/bin/cmake\n"
                "CMAKE_BUILD_TOOL:FILEPATH=/usr/bin/ninja\n"
                "CMAKE_UNAME:INTERNAL=/usr/bin/uname\n"
                "CMAKE_VERBOSE_MAKEFILE-ADVANCED:INTERNAL=1\n"
                "_CMAKE_LINKER_PUSHPOP_STATE_SUPPORTED:INTERNAL=TRUE\n\n"
            )
            base_rules = (
                "rule C_COMPILER__m\n"
                f"  command = {fake_clang} --target=aarch64-none-linux-android31 --sysroot={fake_sys} $FLAGS -c $in -o $out\n"
                "rule C_SHARED_LIBRARY_LINKER__m\n"
                f"  command = : && {fake_clang} --target=aarch64-none-linux-android31 --sysroot={fake_sys} $LINK_FLAGS -shared $in -o $out && $POST_BUILD\n"
            )
            base_ninja = (
                "include CMakeFiles/rules.ninja\n"
                "build a.o: C_COMPILER__m a.c\n"
                "  FLAGS = -O2\n"
                "build libsakamoto_runtime_control.so: C_SHARED_LIBRARY_LINKER__m a.o\n"
                "  LINK_FLAGS = -lsakamoto_product_core\n"
                "  POST_BUILD = :\n"
            )
            (and_dir / "CMakeCache.txt").write_text(base_cache)
            (and_dir / "CMakeFiles/rules.ninja").write_text(base_rules)
            (and_dir / "build.ninja").write_text(base_ninja)

            def _run_and_validator(target_dir=and_dir):
                cmd = [
                    "bash", "-c",
                    'repo_root="$1"; python_bin="$2"; android_api=31; '
                    'source "$repo_root/app/android-runtime/scripts/lib/vpp_stage.sh"; '
                    'cmake_android_toolchain_matches "$3" "$4" "$5" "arm64-v8a" "31"',
                    "_", str(ci.ROOT), sys.executable, str(target_dir), str(fake_ndk), str(fake_tc),
                ]
                return subprocess.run(cmd, capture_output=True, text=True).returncode

            self.assertEqual(_run_and_validator(), 0)
            # Quoted `&&` inside `-DNOTE` and `POST_BUILD` must return `0` (NOT `10` mismatch!).
            (and_dir / "build.ninja").write_text(
                base_ninja.replace("FLAGS = -O2", 'FLAGS = -O2 \'-DNOTE="left && right"\'').replace(
                    "POST_BUILD = :", 'POST_BUILD = /usr/bin/cmake -E echo "one && two"'
                )
            )
            self.assertEqual(_run_and_validator(), 0)
            # R23/R24/R26 positive contrasts (`0`): `$MY_CC`, `-mabi=aapcs`, relative clang, `env PATH=<fake_bin> clang`.
            (and_dir / "build.ninja").write_text(base_ninja)
            (and_dir / "CMakeFiles/rules.ninja").write_text(
                f"MY_CC = {fake_clang}\n" + base_rules.replace(str(fake_clang), "$MY_CC")
            )
            self.assertEqual(_run_and_validator(), 0)
            (and_dir / "CMakeFiles/rules.ninja").write_text(base_rules)
            (and_dir / "build.ninja").write_text(base_ninja.replace("FLAGS = -O2", "FLAGS = -O2 -mabi=aapcs"))
            self.assertEqual(_run_and_validator(), 0)
            rel_clang = os.path.relpath(fake_clang, and_dir)
            (and_dir / "build.ninja").write_text(base_ninja)
            (and_dir / "CMakeFiles/rules.ninja").write_text(base_rules.replace(str(fake_clang), rel_clang))
            self.assertEqual(_run_and_validator(), 0)
            (and_dir / "CMakeFiles/rules.ninja").write_text(
                base_rules.replace(str(fake_clang), f"env PATH={fake_bin} clang")
            )
            self.assertEqual(_run_and_validator(), 0)
            (and_dir / "CMakeFiles/rules.ninja").write_text(base_rules)
            # Confirmed mismatches (`10`): foreign `env PATH=<other_bin> clang`, joined `-Xclang=-isysroot`, contrary API 35,
            # joined & split linker sysroot, non-sysroot NDK subdir, foreign `-fuse-ld`, non-linker `--ld-path`,
            # `-mbig-endian`, `-Wl,-EB`, `-m32`, and edge-local API 35 command.
            foreign_bin = Path(tmp) / "foreign-bin"
            foreign_bin.mkdir(parents=True, exist_ok=True)
            foreign_clang = foreign_bin / "clang"
            foreign_clang.write_text("#!/bin/sh\n")
            foreign_clang.chmod(0o755)
            for bad_mut in (
                base_ninja.replace(
                    "  FLAGS = -O2",
                    f"  command = env PATH={foreign_bin} clang --target=aarch64-none-linux-android31 --sysroot={fake_sys} -O2 -c a.c -o a.o",
                ),
                base_ninja.replace("FLAGS = -O2", "FLAGS = -O2 -Xclang=-isysroot -Xclang=/other"),
                base_ninja.replace("FLAGS = -O2", "FLAGS = -O2 --target=aarch64-none-linux-android35"),
                base_ninja.replace("LINK_FLAGS = -lsakamoto_product_core", "LINK_FLAGS = -lsakamoto_product_core -Wl,--sysroot=/other"),
                base_ninja.replace("LINK_FLAGS = -lsakamoto_product_core", "LINK_FLAGS = -lsakamoto_product_core -Wl,--sysroot -Wl,/other"),
                base_ninja.replace("FLAGS = -O2", f"FLAGS = -O2 --sysroot={fake_ndk}/build"),
                base_ninja.replace("LINK_FLAGS = -lsakamoto_product_core", "LINK_FLAGS = -lsakamoto_product_core -fuse-ld=/usr/bin/ld"),
                base_ninja.replace("LINK_FLAGS = -lsakamoto_product_core", f"LINK_FLAGS = -lsakamoto_product_core --ld-path={fake_ar}"),
                base_ninja.replace("FLAGS = -O2", "FLAGS = -O2 -mbig-endian"),
                base_ninja.replace("LINK_FLAGS = -lsakamoto_product_core", "LINK_FLAGS = -lsakamoto_product_core -Wl,-EB"),
                base_ninja.replace("FLAGS = -O2", "FLAGS = -O2 -m32"),
                base_ninja.replace(
                    "  FLAGS = -O2",
                    f"  command = {fake_clang} --target=aarch64-none-linux-android35 --sysroot={fake_sys} -O2 -c a.c -o a.o",
                ),
                # R27-M04: persistent assignment stage `PATH=<foreign> && clang` MUST resolve to foreign -> `10`.
                base_ninja.replace(
                    "  FLAGS = -O2",
                    f"  command = PATH={foreign_bin} && clang --target=aarch64-none-linux-android31 --sysroot={fake_sys} -O2 -c a.c -o a.o",
                ),
            ):
                (and_dir / "build.ninja").write_text(bad_mut)
                self.assertEqual(_run_and_validator(), 10, bad_mut)
            # Inspection errors (`2`, NEVER `10`): response file `@extra.rsp`, unbalanced quote, unresolved `$NDK/bin/clang`,
            # non-producing compile (`-fsyntax-only` / `exit 0;` / `exec /usr/bin/true &&`), nonexistent NDK or foreign binary,
            # `/usr/bin/echo checking`, `dyndep`, invalid edge binding `BAD KEY`, missing/phony/relocated link target, wrong `-o`,
            # missing `-shared`, omitted link object / `-lsakamoto_product_core`, compile-only `-Wl,--sysroot`, `CCC_OVERRIDE_OPTIONS`,
            # `taskset` / nonexistent `ccache` wrapper, missing rules.ninja, simultaneous mismatch + inspection error, truncated/dup CMakeCache.txt.
            for err_mut in (
                base_ninja.replace("FLAGS = -O2", "FLAGS = -O2 @extra.rsp"),
                base_ninja.replace("FLAGS = -O2", 'FLAGS = -O2 "unterminated'),
                base_ninja.replace("FLAGS = -O2", "FLAGS = -O2 -fsyntax-only"),
                base_ninja.replace(
                    "  FLAGS = -O2",
                    f"  command = exit 0; {fake_clang} --target=aarch64-none-linux-android31 --sysroot={fake_sys} -c a.c -o a.o",
                ),
                base_ninja.replace(
                    "  FLAGS = -O2",
                    f"  command = exec /usr/bin/true && {fake_clang} --target=aarch64-none-linux-android31 --sysroot={fake_sys} -c a.c -o a.o",
                ),
                base_ninja.replace(
                    "  FLAGS = -O2",
                    f"  command = $$NDK/bin/clang --target=aarch64-none-linux-android31 --sysroot={fake_sys} -c a.c -o a.o",
                ),
                base_ninja.replace(
                    "  FLAGS = -O2",
                    f"  command = {fake_bin}/missing-clang --target=aarch64-none-linux-android31 --sysroot={fake_sys} -c a.c -o a.o",
                ),
                # R27 P2-01: missing foreign effective compiler MUST return `2` (never authorize `rm -rf`).
                base_ninja.replace(
                    "  FLAGS = -O2",
                    f"  command = /nonexistent/foreign/clang --target=aarch64-none-linux-android31 --sysroot={fake_sys} -c a.c -o a.o",
                ),
                # R27 P2-04 / R27-N01: `-Wl,--sysroot=<fake_sys>` CANNOT satisfy compile-only sysroot.
                base_ninja.replace(
                    "  FLAGS = -O2",
                    f"  command = {fake_clang} --target=aarch64-none-linux-android31 -Wl,--sysroot={fake_sys} -c a.c -o a.o",
                ),
                # R27-M02: `env CCC_OVERRIDE_OPTIONS=...` MUST fail inspection (`2`).
                base_ninja.replace(
                    "  FLAGS = -O2",
                    f"  command = env CCC_OVERRIDE_OPTIONS=+-DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=1 {fake_clang} --target=aarch64-none-linux-android31 --sysroot={fake_sys} -c a.c -o a.o",
                ),
                # R27 P2-06: unmodeled wrapper `taskset` & nonexistent `ccache` wrapper MUST return `2`.
                base_ninja.replace(
                    "  FLAGS = -O2",
                    f"  command = taskset -c 0 {fake_clang} --target=aarch64-none-linux-android31 --sysroot={fake_sys} -c a.c -o a.o",
                ),
                base_ninja.replace(
                    "  FLAGS = -O2",
                    f"  command = /nonexistent/ccache {fake_clang} --target=aarch64-none-linux-android31 --sysroot={fake_sys} -c a.c -o a.o",
                ),
                base_ninja.replace("  POST_BUILD = :", "  POST_BUILD = /usr/bin/echo checking"),
                base_ninja.replace("  FLAGS = -O2", "  FLAGS = -O2\n  dyndep = z"),
                base_ninja.replace("  FLAGS = -O2", "  BAD KEY = x\n  FLAGS = -O2"),
                base_ninja.replace("build libsakamoto_runtime_control.so: C_SHARED_LIBRARY_LINKER__m a.o\n  LINK_FLAGS = -lsakamoto_product_core\n  POST_BUILD = :\n", ""),
                base_ninja.replace("build libsakamoto_runtime_control.so: C_SHARED_LIBRARY_LINKER__m a.o", "build libsakamoto_runtime_control.so: phony a.o"),
                # R27 P2-02 / R27-M05: relocated basename outside exact `libsakamoto_runtime_control.so` MUST return `2`.
                base_ninja.replace("build libsakamoto_runtime_control.so:", "build sub/libsakamoto_runtime_control.so:"),
                # R27-M06: JNI link omitting `-lsakamoto_product_core` or omitting `a.o` MUST return `2`.
                base_ninja.replace("  LINK_FLAGS = -lsakamoto_product_core", "  LINK_FLAGS = "),
                base_ninja.replace(
                    "  LINK_FLAGS = -lsakamoto_product_core",
                    f"  command = {fake_clang} --target=aarch64-none-linux-android31 --sysroot={fake_sys} -lsakamoto_product_core -shared -o libsakamoto_runtime_control.so",
                ),
                base_ninja.replace(
                    "  FLAGS = -O2",
                    f"  command = {fake_clang} --target=aarch64-none-linux-android31 --sysroot={fake_sys} -O2 -c a.c -o other.o",
                ),
                base_ninja.replace(
                    "  LINK_FLAGS = -lsakamoto_product_core",
                    f"  command = {fake_clang} --target=aarch64-none-linux-android31 --sysroot={fake_sys} -lsakamoto_product_core a.o -o libsakamoto_runtime_control.so",
                ),
            ):
                (and_dir / "build.ninja").write_text(err_mut)
                self.assertEqual(_run_and_validator(), 2, err_mut)
            # R27 P2-02 / R27-M05 / R27-M06 / R27-M03: Android `product-plugin-build` exact `product_core_plugin` target + archive provenance.
            plug_dir = Path(tmp) / "product-plugin-build"
            (plug_dir / "CMakeFiles").mkdir(parents=True)
            plug_rules = (
                base_rules
                + "rule C_STATIC_LIBRARY_LINKER__m\n"
                + f"  command = : && /usr/bin/cmake -E rm -f $out && {fake_ar} qc $out $in && {fake_ar} s $out && $POST_BUILD\n"
            )
            plug_ninja = (
                "include CMakeFiles/rules.ninja\n"
                "build a.o: C_COMPILER__m a.c\n  FLAGS = -O2\n"
                "build b.o: C_COMPILER__m b.c\n  FLAGS = -O2\n"
                "build libhev.a: C_STATIC_LIBRARY_LINKER__m b.o\n  POST_BUILD = :\n"
                "build lib/vpp_plugins/product_core_plugin.so: C_SHARED_LIBRARY_LINKER__m a.o libhev.a\n  LINK_FLAGS = \n  POST_BUILD = :\n"
                "build product_core_plugin: phony lib/vpp_plugins/product_core_plugin.so\n"
            )
            (plug_dir / "CMakeCache.txt").write_text(base_cache.replace(str(and_dir), str(plug_dir)))
            (plug_dir / "CMakeFiles/rules.ninja").write_text(plug_rules)
            (plug_dir / "build.ninja").write_text(plug_ninja)
            self.assertEqual(_run_and_validator(plug_dir), 0)
            for plug_err in (
                # Missing `product_core_plugin` target
                plug_ninja.replace("build product_core_plugin: phony lib/vpp_plugins/product_core_plugin.so\n", ""),
                # Relocated plugin basename (not exact `lib/vpp_plugins/product_core_plugin.so`)
                plug_ninja.replace("lib/vpp_plugins/product_core_plugin.so", "libproduct_core_plugin.so"),
                # Archive `ar r` without prior `rm -f` reset
                plug_ninja.replace("build libhev.a: C_STATIC_LIBRARY_LINKER__m b.o\n  POST_BUILD = :\n", f"build libhev.a: C_STATIC_LIBRARY_LINKER__m b.o\n  command = {fake_ar} r libhev.a b.o\n"),
                # Archive member mismatch (links a.o instead of declared b.o)
                plug_ninja.replace("build libhev.a: C_STATIC_LIBRARY_LINKER__m b.o\n  POST_BUILD = :\n", f"build libhev.a: C_STATIC_LIBRARY_LINKER__m b.o\n  command = /usr/bin/cmake -E rm -f libhev.a && {fake_ar} qc libhev.a a.o\n"),
            ):
                (plug_dir / "build.ninja").write_text(plug_err)
                self.assertEqual(_run_and_validator(plug_dir), 2, plug_err)
            # R26/R27 Standards/Spec: Ninja 1.11.1 grammar & binding precedence, driver option-arg table, wrapper/env/PATH, archive simulation.
            import ninja_cmd_audit as nca
            with tempfile.TemporaryDirectory(prefix="sakamoto-r26-ninja-") as ntmp:
                nd = Path(ntmp)
                (nd / "sub.ninja").write_text("rule R\n  command = echo $V\nbuild out: R\n")
                (nd / "build.ninja").write_text("V = old\nsubninja sub.ninja\nV = new\n")
                g_sub = nca.parse_ninja_build_dir(nd)
                self.assertEqual(g_sub.edges[0].effective_command, "echo new")
                # R27-M01: Ninja 1.11.1 `BindingEnv::LookupWithFallback`:
                # 1) Same-file `command` shadows `rule` iff edge has NO edge-local bindings (`e1` -> file, `e2` -> rule);
                # 2) Parent-file `command` does NOT shadow `subninja` rule (`sub.ninja` own scope lacks local `command`).
                (nd / "build.ninja").write_text("command = echo file\nrule R\n  command = echo rule\nbuild e1: R\nbuild e2: R\n  x = 1\n")
                g_same = nca.parse_ninja_build_dir(nd)
                self.assertEqual([e.effective_command for e in g_same.edges], ["echo file", "echo rule"])
                (nd / "sub.ninja").write_text("rule R\n  command = echo child\nbuild e1: R\nbuild e2: R\n  x = 1\n")
                (nd / "build.ninja").write_text("command = echo parent\nsubninja sub.ninja\n")
                g_prec = nca.parse_ninja_build_dir(nd)
                self.assertEqual([e.effective_command for e in g_prec.edges], ["echo child", "echo child"])
                (nd / "build.ninja").write_text("pool p\n  depth = 0\nrule R\n  command = true\nbuild a: R\n")
                self.assertEqual(len(nca.parse_ninja_build_dir(nd).edges), 1)
                (nd / "build.ninja").write_text("rule R\n  command = true\nbuild a: R src.c\ndefault src.c\n")
                self.assertEqual(len(nca.query_ninja_default_commands(nd)), 0)
                for bad_nin in (
                    "rule R\n  command = true\nbuild a: R\n  BAD KEY = x\n",
                    "rule R\n  command = true\nbuild a: R\n  dyndep = z\n",
                    "dyndep = z\nrule R\n  command = true\nbuild a: R\n",
                    "X\t= 1\nrule R\n  command = true\nbuild a: R\n",
                    "rule R\n  command = true\nbuild a: R\ndefault\n",
                    "rule UNUSED\n  command =\nrule R\n  command = true\nbuild a: R\n",
                    "V = 1\nrule R\n  command = true\nbuild a: R\n  foo$\nbar = 1\n",
                ):
                    (nd / "build.ninja").write_text(bad_nin)
                    with self.assertRaises(nca.NinjaInspectionError, msg=bad_nin):
                        nca.parse_ninja_build_dir(nd)
            # Driver flags, env allowlist, wrappers, cwd-relative PATH, and ordered archive simulation.
            cc_d = "c" + "c"
            ar_d = "a" + "r"
            a_wp = nca.normalize_driver_args([cc_d, "-Wp,-I,,-DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=1", "-c", "a.c", "-o", "a.o"])
            self.assertIn(("D", "1"), nca.parse_protected_macro_ops(a_wp.macro_ops, "SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS")[0])
            a_wl = nca.normalize_driver_args([cc_d, "-shared", "-Wl,-rpath,,/tmp/vapi_stub.c.o", "-o", "p.so"])
            self.assertIn("/tmp/vapi_stub.c.o", a_wl.object_inputs)
            a_inter = nca.normalize_driver_args([cc_d, "-shared", "-Wl,-rpath", "-lpthread", "-Wl,/tmp/vapi_stub.c.o", "-o", "p.so"])
            self.assertTrue(a_inter.opaque_forwarded)
            a_wd = nca.normalize_driver_args([cc_d, "--write-dependencies", "-DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=1", "-c", "a.c", "-o", "a.o"])
            self.assertIn(("D", "1"), nca.parse_protected_macro_ops(a_wd.macro_ops, "SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS")[0])
            self.assertTrue(nca.normalize_driver_args(["env", "--version", cc_d, "-c", "a.c", "-o", "a.o"]).wrapper_errors)
            self.assertTrue(nca.normalize_driver_args(["env", "CCC_OVERRIDE_OPTIONS=+-DDEBUG", cc_d, "-c", "a.c", "-o", "a.o"]).wrapper_errors)
            self.assertEqual(nca.unwrap_command_prefix_with_meta(["taskset", "-c", "0", cc_d, "-c", "a.c", "-o", "a.o"]).argv[0], "taskset")
            self.assertFalse(nca.is_compiler_binary("taskset"))
            self.assertTrue(nca.normalize_driver_args([cc_d, "-Xassembler", "--version", "-c", "a.c", "-o", "a.o"]).has_dry_run_mode)
            self.assertEqual(nca.parse_archiver_command([ar_d, "qcV", "liba.a", "a.o"]).kind, "unsupported")
            # R27-M03 / P2-07: `ar r` pre-op member matching & mandatory prior reset before additive ops.
            norm_b = lambda p, c: str((c / p).resolve())
            _, sim_no_reset_errs = nca.simulate_archive_ops(
                [(nca.parse_archiver_command([ar_d, "r", "liba.a", "a.o"]), Path(tmp))],
                str((Path(tmp) / "liba.a").resolve()),
                norm_b,
                require_reset=True,
            )
            self.assertTrue(sim_no_reset_errs)
            sim_r_dups_entries, sim_r_dups_errs = nca.simulate_archive_ops(
                [
                    (nca.parse_archiver_command(["rm", "-f", "liba.a"]), Path(tmp)),
                    (nca.parse_archiver_command([ar_d, "q", "liba.a", "a.o"]), Path(tmp)),
                    (nca.parse_archiver_command([ar_d, "r", "liba.a", "a.o", "a.o"]), Path(tmp)),
                ],
                str((Path(tmp) / "liba.a").resolve()),
                norm_b,
                require_reset=True,
            )
            self.assertFalse(sim_r_dups_errs)
            self.assertEqual(len(sim_r_dups_entries), 2)  # GNU ar r replaces 1 pre-op `a.o` and appends 2nd!
            # R27 P2-05: Host Ninja stage cwd (`cd sub &&`) must resolve relative `-o` and source against stage cwd!
            with tempfile.TemporaryDirectory(prefix="sakamoto-r27-cd-") as cdtmp:
                cdd = Path(cdtmp)
                (cdd / "build.ninja").write_text(
                    f"rule C_COMPILER__m\n  command = cd sub && {fake_clang} -c ../a.c -o a.o\n"
                    "build sub/a.o: C_COMPILER__m a.c\n"
                )
                cd_edge = nca.parse_ninja_build_dir(cdd).edges[0]
                cd_audit = nca.audit_native_edge(cd_edge, cdd)
                self.assertFalse(cd_audit.inspection_errors, cd_audit.inspection_errors)
                self.assertEqual(len(cd_audit.compiler_stages), 1)
                cd_drv, cd_cwd, _ = cd_audit.compiler_stages[0]
                self.assertEqual(cd_cwd, (cdd / "sub").resolve())
                self.assertEqual((cd_cwd / cd_drv.output_paths[-1]).resolve(), (cdd / "sub/a.o").resolve())
            # R27-M04: `command -p` uses CS_PATH; relative `PATH=.` resolves against stage cwd.
            cmdp_res, cmdp_err = nca.resolve_stage_executable("sh", Path(tmp), env_path_override=str(fake_bin), use_default_path=True)
            self.assertIsNotNone(cmdp_res, cmdp_err)
            self.assertNotEqual(cmdp_res.parent, fake_bin)
            relpath_res, relpath_err = nca.resolve_stage_executable("clang", fake_bin, env_path_override=".")
            self.assertEqual(relpath_res, fake_clang.resolve(), relpath_err)
            # Simultaneous ABI mismatch + `@extra.rsp` inspection error MUST return `2` (inspection dominates mismatch).
            (and_dir / "CMakeCache.txt").write_text(base_cache.replace("arm64-v8a", "x86_64"))
            (and_dir / "build.ninja").write_text(base_ninja.replace("FLAGS = -O2", "FLAGS = -O2 @extra.rsp"))
            self.assertEqual(_run_and_validator(), 2)
            (and_dir / "CMakeCache.txt").write_text(base_cache)
            (and_dir / "build.ninja").write_text(base_ninja)
            (and_dir / "CMakeFiles/rules.ninja").unlink()
            self.assertEqual(_run_and_validator(), 2)
            (and_dir / "CMakeFiles/rules.ninja").write_text(base_rules)
            for bad_cache_txt in (
                "# truncated cache\n",
                f"CMAKE_TOOLCHAIN_FILE:FILEPATH={fake_tc}\nANDROID_NDK:PATH={fake_ndk}\n",  # partial truncation missing keys
                base_cache.rstrip("\n") + "\n",  # missing CMake double-newline footer
                base_cache.replace("ANDROID_ABI:UNINITIALIZED=arm64-v8a\n", "ANDROID_ABI:UNINITIALIZED=arm64-v8a\nANDROID_ABI:UNINITIALIZED=x86_64\n"),  # conflicting dup key
            ):
                (and_dir / "CMakeCache.txt").write_text(bad_cache_txt)
                self.assertEqual(_run_and_validator(), 2, bad_cache_txt)
            (and_dir / "CMakeCache.txt").write_text(base_cache)
            # R23-N07: Android pipeline input closure must include `ninja_cmd_audit.py` in BOTH APK & native digests.
            inputs_txt = (ci.ROOT / "app/android-runtime/scripts/lib/inputs.sh").read_text()
            self.assertIn("ninja_cmd_audit.py=", inputs_txt)
            self.assertIn("tools/product/ninja_cmd_audit.py", inputs_txt)
        self.assertIn("add_custom_target(sakamoto-legacy-qualification ALL)",
                      (ci.ROOT / "CMakeLists.txt").read_text())

    def test_b03_to_b09_static_and_bytecode_boundaries(self):
        # Fowler 8.3 + R26/R27: Dedicated B03/B04/B05/B06/B09 boundary controls (including glob/inner-mod aliases,
        # quoted system headers, runtime macro-selected header trace, and compiled Java `.class` constant-pool audit).
        import struct
        from gate import check_boundaries
        # B03 & B04 Rust alias/glob/scope controls + positive contrasts.
        for bad_path, bad_src in (
            ("crates/sakamoto-ui/src/a.rs", "use s::{env, fs};\nuse std as s;\n"),
            ("crates/sakamoto-ui/src/a.rs", "extern crate std as s;\nfn f() { let _ = s::env::consts::FAMILY; }\n"),
            ("crates/sakamoto-ui/src/a.rs", "use std::*;\npub fn f() { let _ = env::consts::FAMILY; }\n"),
            ("crates/sakamoto-ui/src/a.rs", "use std as s;\nmod other { use core as s; }\npub fn f() { let _ = s::env::consts::OS; }\n"),
            ("crates/control-ipc/src/client.rs", "use std::{os::unix::net::Incoming};\n"),
            ("crates/control-ipc/src/client.rs", "use std::*;\npub fn f(_: os::unix::net::Incoming<'_>) {}\n"),
        ):
            self.assertTrue(list(check_boundaries.rust_rules(bad_path, bad_src)), (bad_path, bad_src))
        for ok_path, ok_src in (
            ("crates/sakamoto-ui/src/a.rs", "mod other { use core as s; }\npub fn f() { let _ = s::mem::size_of::<u8>(); }\n"),
            ("crates/control-ipc/src/transport/unix/mod.rs", "use std::{os::unix::net::Incoming};\n"),
            ("crates/control-ipc/src/transport/unix/client.rs", "use std::*;\npub fn f(_: os::unix::net::Incoming<'_>) {}\n"),
        ):
            self.assertFalse(list(check_boundaries.rust_rules(ok_path, ok_src)), (ok_path, ok_src))
        # B05 & B06 C header controls (angle & quoted system headers, runtime private adapter headers & macro-expanded `#include HDR`).
        for bad_path, bad_src in (
            ("core/packet/probe.c", "#include <sched.h>\n"),
            ("core/packet/probe.c", '#include "sched.h"\n'),
            ("core/packet/probe.c", '#include "strings.h"\nint f(const char *s){return strcasecmp(s,"x");}\n'),
            ("core/packet/probe.c", '#define H "sched.h"\n#include H\n'),
            ("runtime/probe.c", '#include "product_vpn_socket_broker.h"\n'),
            ("runtime/probe.c", '#define HDR "product_vpn_socket_broker.h"\n#include HDR\n'),
            ("runtime/probe.c", '#define PICK(x) x\n#include PICK("product_vpn_socket_broker.h")\n'),
        ):
            self.assertTrue(list(check_boundaries.c_rules(bad_path, bad_src)), (bad_path, bad_src))
        for ok_path, ok_src in (
            ("core/packet/probe.c", '#include <stdint.h>\n#include "product_packet.h"\n'),
            ("runtime/probe.c", '#include "sakamoto_product_observation.h"\n'),
            ("runtime/probe.c", '#define HDR "sakamoto_product_observation.h"\n#include HDR\n'),
        ):
            self.assertFalse(list(check_boundaries.c_rules(ok_path, ok_src)), (ok_path, ok_src))
        # B09 Java source + compiled `.class` bytecode constant-pool audit (expression-qualified `service.messageOf(e)`).
        self.assertTrue(list(check_boundaries.reverse("src/main/java/Foo.java", "class Foo { void f(Exception ex) { RuntimeService.\n  messageOf(ex); } }\n")))
        self.assertFalse(list(check_boundaries.reverse("src/main/java/Foo.java", "class Foo { /* RuntimeService.messageOf(ex); */ void f() {} }\n")))
        def _utf8_cp(s):
            b = s.encode("utf-8")
            return b"\x01" + struct.pack(">H", len(b)) + b
        cls_bad = (
            b"\xca\xfe\xba\xbe\x00\x00\x00\x34"
            + struct.pack(">H", 7)  # cp_count = 7 (indices 1..6)
            + _utf8_cp("com/sakamoto/android/runtime/RuntimeService")  # 1
            + b"\x07" + struct.pack(">H", 1)                           # 2: Class -> 1
            + _utf8_cp("messageOf")                                    # 3
            + _utf8_cp("(Ljava/lang/Throwable;)Ljava/lang/String;")    # 4
            + b"\x0c" + struct.pack(">HH", 3, 4)                       # 5: NameAndType -> 3,4
            + b"\x0a" + struct.pack(">HH", 2, 5)                       # 6: Methodref -> 2,5
        )
        cls_ok = (
            b"\xca\xfe\xba\xbe\x00\x00\x00\x34"
            + struct.pack(">H", 7)
            + _utf8_cp("com/sakamoto/android/runtime/RuntimeStatusFormatter")
            + b"\x07" + struct.pack(">H", 1)
            + _utf8_cp("messageOf")
            + _utf8_cp("(Ljava/lang/Throwable;)Ljava/lang/String;")
            + b"\x0c" + struct.pack(">HH", 3, 4)
            + b"\x0a" + struct.pack(">HH", 2, 5)
        )
        with tempfile.TemporaryDirectory(prefix="sakamoto-b09-cls-") as td:
            p_bad = Path(td) / "Leak.class"
            p_bad.write_bytes(cls_bad)
            self.assertTrue(
                any("RuntimeService.messageOf" in r for r in check_boundaries._java_class_runtimeservice_refs(p_bad))
            )
            p_ok = Path(td) / "Ok.class"
            p_ok.write_bytes(cls_ok)
            self.assertEqual(check_boundaries._java_class_runtimeservice_refs(p_ok), [])
        self.assertIn("-DCMAKE_EXPORT_COMPILE_COMMANDS:BOOL=ON",
                      (ci.ROOT / "tests/run-core-regression.sh").read_text())

    def test_host_lock_bounded_wait_and_timeout_validation(self):
        # R11-N02 / R12-P2-02 / R12-N02: finite positive timeout validation + real contention timeout.
        for bad_env in ("nan", "inf", "-inf", "1e309", "1e9999", "0", "-2", "abc"):
            with patch.dict(os.environ, {"SAKAMOTO_HOST_LOCK_TIMEOUT": bad_env}):
                with self.assertRaises(ValueError):
                    host_lock._lock_timeout()
        for bad_arg in (float("nan"), float("inf"), float("-inf"), 0.0, -1.0, True):
            with self.assertRaises(ValueError):
                host_lock._validate_timeout(bad_arg)
        with tempfile.TemporaryDirectory() as tmp:
            lock_root = Path(tmp)
            lock_dir = lock_root / "build-output/host-tests"
            lock_dir.mkdir(parents=True)
            lock_file = lock_dir / ".core-regression.lock"
            ready_file = lock_root / "ready"
            holder = subprocess.Popen(
                [sys.executable, "-B", "-c",
                 "import fcntl, sys, time\n"
                 "from pathlib import Path\n"
                 "f = open(sys.argv[1], 'w')\n"
                 "fcntl.flock(f.fileno(), fcntl.LOCK_EX)\n"
                 "Path(sys.argv[2]).write_text('locked')\n"
                 "time.sleep(5)\n",
                 str(lock_file), str(ready_file)],
            )
            try:
                deadline = time.monotonic() + 5
                while not ready_file.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(ready_file.exists(), "lock holder did not acquire lock")
                t0 = time.monotonic()
                with self.assertRaises(TimeoutError):
                    with host_lock.host_lock(lock_root, timeout=0.2):
                        pass
                self.assertLess(time.monotonic() - t0, 2.0)
            finally:
                holder.terminate()
                holder.wait(timeout=5)

    def test_scheduler_gate_note_propagation(self):
        import io
        # Minor 3: GATE_NOTE lines propagate into PASS JSON detail for both executed and unavailable.
        with tempfile.TemporaryDirectory() as tmp:
            for msg in ("s363 netns-exec-audit: executed (ok)", "s363 netns-exec-audit: unavailable (EPERM)"):
                pool = gate.Pool(Path(tmp))
                buf = io.StringIO()
                job = planner.Job("note-probe", [sys.executable, "-B", "-c", f"print('GATE_NOTE: {msg}')"], 10)
                with patch.object(sys, "stdout", buf):
                    pool.run([job])
                row = json.loads(buf.getvalue().strip().splitlines()[-1])
                self.assertEqual(row["status"], "PASS")
                self.assertIn(msg, row["detail"])

    def test_ctest_forbidden_command(self):
        compiler = "/usr/bin/" + runtime.TOOLS[0]
        archive = "/usr/bin/" + runtime.ARCHIVE_PROBE[-1]
        for command in (f'python3 -c [=[import subprocess; subprocess.run(["{runtime.VERSIONED_PROBE}", "--version"])]=]',
                        f'sh -c [=[( {archive} --version )]=]',
                        f"sh -c '{compiler}>/dev/null'", f"sh -c '{runtime.TOOLS[0]}<foo.c'",
                        f"sh -c '{compiler} 2>&1'", f'bash -c "{runtime.VERSIONED_PROBE} fixture.cc"',
                        f'python3 -c "import subprocess; subprocess.run([\'{runtime.VERSIONED_PROBE}\'])"'):
            source = f"add_test(NAME example COMMAND {command})"
            self.assertTrue(list(check_boundaries.ctest_commands("CMakeLists.txt", source)))

    def test_absolute_nested_tool_rejection(self):
        archive = "/usr/bin/" + runtime.ARCHIVE_PROBE[-1]
        cases = [
            (["bash", "-c", runtime.VERSIONED_PROBE+" --version || true"], runtime.VERSIONED_PROBE),
            ([sys.executable, "-B", "-c", f"import subprocess; subprocess.run([{archive!r}, '--version'])"], archive),
        ]
        for command, path in cases:
            with self.subTest(path=path):
                case = {"name": "nested", "command": command, "properties": []}
                job, = planner.ctest_jobs("root", [case], None, "", "", ROOT)
                result = subprocess.run(job.command, capture_output=True, text=True,
                                        env={**job.env, **os.environ, "SAKAMOTO_REQUIRE_EXEC_AUDIT": "1"})
                self.assertEqual(result.returncode, runtime.DENIED, result.stderr)
                self.assertIn("Forbidden runtime tool (exec): "+path, result.stderr)
        with tempfile.TemporaryDirectory() as tmp, patch.dict(
                os.environ, SAKAMOTO_REQUIRE_EXEC_AUDIT="1", SAKAMOTO_HOST_FIXTURES_DIR=tmp):
            self.assertEqual(runtime.audit(["true"])[0], runtime.DENIED)

    def test_release_and_effective_rust_delegation(self):
        release = next(job for job in rust_gate.rust_jobs() if job.name == "release-cfg")
        packages = ("sakamoto-product-core", "sakamoto-product-runtime-ffi")
        self.assertEqual(release.command[-2:], list(packages))
        self.assertEqual(release.command[3], "release-cfg")
        self.assertIn("slot=cargo/host-release-cfg", release.command[2])
        self.assertIn('product_open_build_cache "$PWD" "$slot"', release.command[2])
        self.assertIn('export CARGO_TARGET_DIR="$PRODUCT_BUILD_CACHE_DIR"', release.command[2])
        self.assertNotIn("mkdir", release.command[2])
        receipts = [p+": panic=abort, no test-fault-hooks" for p in packages]
        self.assertFalse(release.verify("\n".join(receipts)))
        for receipt in receipts:
            self.assertTrue(release.verify(receipt))
        wrapper = ('exec env "CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$1}" cargo test --locked '
                   '--offline --manifest-path "$2" -p sakamoto-product-host '
                   '--features test-fault-hooks --test control_socket')
        case = {"name": "sakamoto-product-control-socket",
                "properties": [{"name": "ENVIRONMENT", "value": [
                    "PYTHONDONTWRITEBYTECODE=1",
                    "SAKAMOTO_HOST_FIXTURES_DIR="+str(ci.TREES["root"]/"fixtures")]}],
                "command": ["bash", "-c", wrapper, "_", "target", str(ROOT/"Cargo.toml")]}
        rust_gate.validate_delegation(case)
        for token in ("product-host", "control_socket", "test-fault-hooks"):
            case["command"][2] = wrapper.replace(token, "product-core")
            with self.assertRaisesRegex(ValueError, "delegation mismatch"):
                rust_gate.validate_delegation(case)

    def test_candidate_fingerprint_covers_product_inputs(self):
        sources = set(artifact.product_sources(ROOT))
        self.assertTrue({ROOT/"Cargo.lock", ROOT/"Cargo.toml", ROOT/"crates/product-core/build.rs",
                         ROOT/"crates/product-native-sys/build.rs"} <= sources)
        for directory in ("control-ipc", "skimg", "product-observation", "product-store", "product-native-sys",
                          "product-core", "product-runtime-ffi", "product-host", "svi-core", "svi-ffi"):
            self.assertTrue(any(p.is_relative_to(ROOT/"crates"/directory/"src") for p in sources))
        self.assertIn(ROOT/"crates/svi-core/src/lib.rs", sources)
        self.assertIn(ROOT/"crates/svi-ffi/src/lib.rs", sources)
        self.assertIn(ROOT/"tools/product/build-svi-ffi.sh", sources)
        for layer in ("include", "core", "runtime", "adapters", "bridge", "native", "vpp", "cmake"):
            self.assertTrue(any(p.is_relative_to(ROOT/"src/product"/layer) for p in sources))
        for name in ("hev/CMakeLists.txt", "cares/sources.cmake",
                     "mbedtls/CMakeLists.txt"):
            self.assertIn(ROOT/"third_party"/name, sources)
        self.assertEqual(identity.product_sources(), sorted(sources, key=os.fsencode))

    def test_standalone_identity_rejects_source_config_and_library_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("tools", "third_party", "Cargo.toml", "Cargo.lock", "crates", "src"):
                (root/name).symlink_to(ROOT/name)
            catalog = root/"generated/rust/application_protocol_catalog.rs"
            catalog.parent.mkdir(parents=True)
            catalog.write_bytes((ROOT/catalog.relative_to(root)).read_bytes())
            tool = root/"identity.py"
            shutil.copyfile(identity.__file__, tool)
            subprocess.run([sys.executable, "-IB", tool, "--help"], cwd=root, check=True,
                           stdout=subprocess.DEVNULL)
            self.assertNotIn("tests/", (ROOT/"tools/product/build-host-artifact.sh").read_text())
            stage = root/"host-vpp-stage.properties"
            source = identity.parse_properties(ROOT/"src/product/vpp"/identity.MANIFEST)
            data = {**source, **identity.DEFAULTS, "source.revision": artifact.PIN,
                    "productSourceFingerprint": identity.compute_product_fingerprint(root)}
            pinned = {"vpp.base.revision": artifact.PIN, "vpp.stage.profile": "host",
                      "vpp.core.patch.sha256": artifact.PATCH}
            for key in ("vpp.runtime.closure.sha256", "vpp.source.closure.sha256", "vpp.source.tree.sha256"):
                data[key] = pinned[key] = "a"*64
            stage.write_text("".join(f"{k}={v}\n" for k, v in pinned.items()))
            candidate = root/"candidate"
            for key, name in identity.BINARIES.items():
                binary = candidate/name
                binary.parent.mkdir(parents=True, exist_ok=True)
                binary.write_text(name)
                binary.chmod(0o755)
                data[key+".sha256"] = identity.file_hash(binary)
            (candidate/".sakamoto-product-artifact").write_text("sakamoto-product-artifact-root-v1")
            library = candidate/"lib/libexample.so.1"
            library.write_text("original")
            (candidate/"lib/libexample.so").symlink_to(library.name)
            data["productLibManifestSha256"] = identity.library_manifest_sha256(candidate)

            def verify(**changes):
                props = {**data, **changes}
                (candidate/identity.MANIFEST).write_text("".join(f"{k}={v}\n" for k, v in props.items()))
                return identity.verify_artifact_manifest(candidate, root=root, stage=root)

            self.assertEqual(verify(), candidate)
            for key in ("product.test.fault.hooks", "product.host.evidence", "experiment.root.batch",
                        "experiment.unknown", "productLibManifestSha256"):
                with self.subTest(key=key), self.assertRaisesRegex(ValueError, key):
                    verify(**{key: "invalid"})
            library.write_text("tampered")
            with self.assertRaisesRegex(ValueError, "productLibManifestSha256"):
                verify()
            library.write_text("original")
            catalog.write_text("changed")
            with self.assertRaisesRegex(ValueError, "productSourceFingerprint"):
                verify()

    def test_missing_and_stale_fingerprint_block_before_binary_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            candidate = root/"build-output/candidate"
            candidate.mkdir(parents=True)
            (candidate/".sakamoto-product-artifact").write_text("sakamoto-product-artifact-root-v1")
            (root/"host-vpp-stage.properties").write_text(
                f"vpp.base.revision={artifact.PIN}\nvpp.core.patch.sha256={artifact.PATCH}\n"
                "vpp.stage.profile=host\nvpp.runtime.closure.sha256=a\n"
                "vpp.source.closure.sha256=b\nvpp.source.tree.sha256=c\n")
            with patch.multiple(artifact, ROOT=root, STAGE=root):
                for manifest in ("", "productSourceFingerprint=stale"):
                    (candidate/"product-vpp-artifact.properties").write_text(manifest)
                    with self.assertRaises(ValueError) as error:
                        artifact.verified_artifact(candidate)
                    self.assertEqual(str(error.exception), artifact.STALE)

    def test_audited_ctest_cannot_hide_a_failed_tool_invocation(self):
        for tool in runtime.TOOLS:
            self.assertEqual(runtime.audit(["/nonexistent/"+tool])[0], runtime.DENIED)
        with tempfile.TemporaryDirectory() as tmp:
            # Exercise the actual planner and pool. Never launch a real compiler
            # even if a future regression removes the wrapper entirely.
            script = ('case "$(command -v "$1")" in */host-runtime-*/*) '
                      '"$1" >/dev/null 2>&1 || : ;; esac')
            wrapper = "/usr/bin/" + planner.CMAKE_ENV[0]
            case = {"name": "negative", "properties": [],
                    "command": [wrapper, "-E", "env", "CHECK=1", "/bin/sh",
                                "-c", script, "_", runtime.TOOLS[0]]}
            job, = planner.ctest_jobs("root", [case], None, "", "", Path(tmp))
            self.assertEqual(job.env["CHECK"], "1")
            self.assertNotIn(wrapper, job.command)
            job.cwd = Path(tmp)
            if "SAKAMOTO_HOST_FIXTURES_DIR" in os.environ:
                job.env["SAKAMOTO_HOST_FIXTURES_DIR"] = os.environ["SAKAMOTO_HOST_FIXTURES_DIR"]
            pool = gate.Pool(job.cwd)
            pool.run([job])
            self.assertEqual(pool.results[job.name], "FAIL")
            self.assertRegex((job.cwd/"0.log").read_text(), r"Forbidden runtime tool(?: \(exec\))?:")

    def test_versioned_and_archive_traps(self):
        versioned = runtime.VERSIONED_PROBE
        self.assertEqual(runtime.audit([versioned])[0], runtime.DENIED)
        with tempfile.TemporaryDirectory() as tmp:
            alias = Path(tmp)/"tool"
            alias.symlink_to(versioned)
            self.assertEqual(runtime.audit([alias])[0], runtime.DENIED)
            case = {"name": "archive", "properties": [], "command": runtime.ARCHIVE_PROBE}
            job, = planner.ctest_jobs("root", [case], None, "", "", Path(tmp))
            job.cwd = Path(tmp)
            if "SAKAMOTO_HOST_FIXTURES_DIR" in os.environ:
                job.env["SAKAMOTO_HOST_FIXTURES_DIR"] = os.environ["SAKAMOTO_HOST_FIXTURES_DIR"]
            pool = gate.Pool(job.cwd)
            pool.run([job])
            self.assertEqual(pool.results[job.name], "FAIL")
            self.assertEqual((job.cwd/"0.log").read_text().count("Forbidden runtime tool"), 5)

    def test_live_lock_spans_verification_and_detached_descendants(self):
        import fcntl
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            candidate = root/"host"
            lock = root/".host.lock"
            def verify(path):
                self.assertEqual(Path(path), candidate)
                with lock.open() as stream, self.assertRaises(BlockingIOError):
                    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            script = """
import fcntl, subprocess
with open('.host.lock') as stream:
    try:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        pass
    else:
        raise RuntimeError('unlocked during execution')
proc = subprocess.Popen(['sleep', '15'], start_new_session=True)
with open('pid', 'w') as stream:
    print(proc.pid, file=stream)
"""
            job = planner.Job("live", [sys.executable, "-B", "-c", script], 5, group="live", cwd=root,
                              env={"SAKAMOTO_CORE_HOST_ARTIFACT": str(candidate)})
            pool = gate.Pool(root)
            with patch.object(gate, "verified_artifact", side_effect=verify) as checked:
                pool.run([job])
                checked.assert_called_once()
            self.assertEqual(pool.results["live"], "PASS")
            self.assertFalse((Path("/proc")/(root/"pid").read_text().strip()).exists())
            with lock.open() as stream:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_host_lock_rejects_symlinks_and_non_regular_files(self):
        for component in ("build-output", "build-output/host-tests", "build-output/host-hev-tests",
                          "build-output/host-tests/.core-regression.lock", "fifo"):
            with self.subTest(component=component), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                target = root/"outside"
                if component == "fifo":
                    lock = root/"build-output/host-tests/.core-regression.lock"
                    lock.parent.mkdir(parents=True)
                    os.mkfifo(lock)
                else:
                    link = root/component
                    link.parent.mkdir(parents=True, exist_ok=True)
                    if component.endswith(".lock"):
                        target.touch()
                    else:
                        target.mkdir()
                    link.symlink_to(target)
                with self.assertRaises((ValueError, OSError)), host_lock.host_lock(root):
                    self.fail("unsafe lock acquired")

    def test_scheduler_signals_reserved_group_before_reaping(self):
        events = []

        class Leader:
            pid = 123

            def wait(self):
                events.append("wait")
                return 0

        with tempfile.TemporaryDirectory() as tmp, patch.object(gate.subprocess, "Popen", return_value=Leader()), \
                patch.object(os, "waitid", return_value=object()) as observe, \
                patch.object(os, "killpg", side_effect=lambda *args: events.append("kill")):
            pool = gate.Pool(Path(tmp))
            pool.run([planner.Job("normal", ["true"], 1)])
            observe.assert_called_once_with(os.P_PID, Leader.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            self.assertEqual(events, ["kill", "wait"])

    def test_scheduler_classifies_failures_and_times_out_process_groups(self):
        with tempfile.TemporaryDirectory(prefix="s363-pool-") as tmp:
            pool = gate.Pool(Path(tmp))
            pool.run([
                planner.Job("pass", ["true"], 5),
                planner.Job("fail", ["false"], 5),
                planner.Job("blocked", ["true"], 5, blocked="missing input"),
                planner.Job("timeout", ["bash", "-c", "trap '' TERM; sleep 20 & wait"], 0.1),
            ])
            self.assertEqual(pool.executed, {"pass", "fail", "timeout"})
            self.assertEqual(pool.results, {
                "pass": "PASS", "fail": "FAIL", "blocked": "BLOCKED", "timeout": "TIMEOUT",
            })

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

        self.assertIn("tests/host/gate/host_lock.py", (ROOT/"tests/run-core-regression.sh").read_text())
        with tempfile.TemporaryDirectory(prefix="s367-cleanup-") as tmp:
            tmp_path = Path(tmp)
            lock_file = tmp_path / "build-output/host-tests/.core-regression.lock"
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
                "        p.wait()\n"
                "unittest.main()\n",
                encoding="utf-8",
            )
            driver = tmp_path / "driver.py"
            driver.write_text(
                "import os, sys, signal\n"
                "from pathlib import Path\n"
                "for fd in Path('/proc/self/fd').iterdir():\n"
                "    if fd.resolve().name == '.core-regression.lock': raise RuntimeError('leaked lock')\n"
                f"Path({str(bg_pid_file)!r}).write_text(str(os.getpid()))\n"
                f"sys.path.insert(0, {str(GATE)!r})\n"
                "from scheduler import Pool, Job, Path\n"
                "pool = Pool(Path(sys.argv[1]))\n"
                "signal.signal(signal.SIGTERM, pool.stop)\n"
                "pool.run([Job('sleep', [sys.executable, '-B', sys.argv[2]], 60)])\n",
                encoding="utf-8",
            )
            with subprocess.Popen([sys.executable, "-B", GATE/"host_lock.py", sys.executable,
                                   "-B", driver, tmp_path, fake_suite], cwd=tmp_path) as proc:
                try:
                    deadline = time.monotonic() + 8
                    while not grandchild_pid_file.exists() and time.monotonic() < deadline:
                        time.sleep(0.02)
                    with lock_file.open("r+") as stream, self.assertRaises(BlockingIOError):
                        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                finally:
                    proc.terminate()
                    self.assertEqual(proc.wait(timeout=15), 143)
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
            with open(lock_file, "r+", encoding="utf-8") as fh:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


class ProductVapiReplySizeTableTest(unittest.TestCase):
    """The product-private VAPI dispatcher silently drops any reply whose id has
    no `sakamoto_product_vapi_reply_size` entry (callback never runs, the call
    times out with VAPI_EAGAIN and the session is retired).  Every
    `define product_core_*_reply` in the API file must therefore be listed."""

    def test_every_api_reply_has_a_reply_size_entry(self):
        api = (ci.ROOT / "src/product/vpp/product_core.api").read_text(encoding="utf-8")
        replies = set(re.findall(r"^define\s+(product_core_\w+_reply)\b", api, flags=re.M))
        self.assertGreaterEqual(len(replies), 11, replies)
        source = (ci.ROOT / "src/product/native/sakamoto_product_vapi.c").read_text(encoding="utf-8")
        start = source.index("sakamoto_product_vapi_reply_size (vapi_msg_id_t id)")
        body = source[start:source.index("\n}\n", start)]
        sized = set(re.findall(r"vapi_msg_id_(product_core_\w+_reply)\)\s*return sizeof \(vapi_msg_(\w+)\)", body))
        for ident, struct in sized:
            self.assertEqual(ident, struct, f"reply size entry mismatch {ident} vs {struct}")
        missing = replies - {ident for ident, _ in sized}
        self.assertFalse(missing, f"replies without sakamoto_product_vapi_reply_size entry: {sorted(missing)}")


if __name__ == "__main__":
    unittest.main()
