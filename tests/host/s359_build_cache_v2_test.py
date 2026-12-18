#!/usr/bin/env python3
"""SAKAMOTO-359 contract tests: portable toolchain, two-tier cache v2,
incremental build.rs, deterministic APK bytecode cache, and atomic publish.

Run without arguments for the full suite. The host gate runs --group parallel
alongside builds and --group exclusive only after releasing cargo/host.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
BUILD_CACHE_PY = ROOT / "tools/product/build-cache.py"
BUILD_CACHE_SH = ROOT / "tools/product/build-cache.sh"
APK_BYTECODE_CACHE_PY = ROOT / "tools/product/apk-bytecode-cache.py"
TOOLCHAIN_SH = ROOT / "tools/product/toolchain-env.sh"


def run_bash(script, *, env=None, cwd=None, check=False):
    return subprocess.run(
        ["bash", "-euo", "pipefail", "-c", script],
        cwd=str(cwd or ROOT),
        env=env,
        text=True,
        capture_output=True,
        check=check,
    )


def make_executable(path: Path, content: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)
    return path


class ToolchainResolverTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="s359-toolchain-")
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _create_fake_sdk(self, sdk_root: Path):
        # Create two NDK versions and two build-tools versions to verify highest-version pick.
        for ver in ("27.0.12077973", "29.0.14206865"):
            ndk = sdk_root / "ndk" / ver
            (ndk / "build/cmake").mkdir(parents=True, exist_ok=True)
            (ndk / "build/cmake/android.toolchain.cmake").write_text("# fake\n")
            (ndk / "source.properties").write_text(f"Pkg.Revision = {ver}\n")
            llvm_bin = ndk / "toolchains/llvm/prebuilt/linux-x86_64/bin"
            for tool in (
                "aarch64-linux-android31-clang",
                "llvm-ar",
                "llvm-readelf",
                "llvm-strip",
                "llvm-nm",
                "llvm-objdump",
            ):
                make_executable(llvm_bin / tool, "#!/bin/sh\nexit 0\n")

        for bt_ver in ("34.0.0", "36.0.0"):
            bt = sdk_root / "build-tools" / bt_ver
            for tool in ("aapt2", "d8", "zipalign", "dexdump"):
                make_executable(bt / tool, "#!/bin/sh\nexit 0\n")
            (bt / "lib").mkdir(parents=True, exist_ok=True)
            (bt / "lib/apksigner.jar").write_bytes(b"PK")
            (bt / "lib/d8.jar").write_bytes(b"PK")

        (sdk_root / "platforms/android-36").mkdir(parents=True, exist_ok=True)
        (sdk_root / "platforms/android-36/android.jar").write_bytes(b"PK")
        make_executable(sdk_root / "platform-tools/adb", "#!/bin/sh\necho 'List of devices attached'\n")
        return sdk_root

    def _clean_env(self):
        drop_prefixes = (
            "ANDROID_",
            "SAKAMOTO_ANDROID_",
            "SAKAMOTO_S172_",
            "SAKAMOTO_PYTHON",
            "SAKAMOTO_VPP_PYTHONPATH",
            "PYTHONPATH",
            "SNORT_DEFAULT_ANDROID_SDK_ROOT",
            "ADB",
        )
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(drop_prefixes)
        }
        env["HOME"] = str(self.root / "empty-home")
        (self.root / "empty-home").mkdir(exist_ok=True)
        env["XDG_DATA_HOME"] = str(self.root / "empty-xdg-data")
        return env

    def test_python_ply_auto_selection_skips_broken_path_python(self):
        fake_bin = self.root / "fake-bin"
        # Fake python3 earlier in PATH that fails `import ply`.
        make_executable(
            fake_bin / "python3",
            "#!/bin/sh\nexit 1\n",
        )
        env = self._clean_env()
        env["PATH"] = f"{fake_bin}:{env['PATH']}"
        res = run_bash(
            f'source "{TOOLCHAIN_SH}" && sakamoto_resolve_python_with_ply && printf "%s" "$SAKAMOTO_PYTHON"',
            env=env,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        selected = Path(res.stdout.strip())
        self.assertNotEqual(selected, fake_bin / "python3")
        verify = subprocess.run(
            [str(selected), "-B", "-c", "import ply"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(verify.returncode, 0, verify.stderr)

    def test_python_ply_honors_explicit_override_and_fails_clearly_when_missing(self):
        fake_bin = self.root / "fake-bin"
        good_py = make_executable(
            fake_bin / "custom-py",
            "#!/bin/sh\nexit 0\n",
        )
        env = self._clean_env()
        env["SAKAMOTO_PYTHON"] = str(good_py)
        res = run_bash(
            f'source "{TOOLCHAIN_SH}" && sakamoto_resolve_python_with_ply && printf "%s" "$SAKAMOTO_PYTHON"',
            env=env,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip(), str(good_py))

        # Bare command name in PATH (e.g., SAKAMOTO_PYTHON=python3.11) must resolve via PATH.
        env_bare = dict(env)
        env_bare["PATH"] = f"{fake_bin}:{env['PATH']}"
        env_bare["SAKAMOTO_PYTHON"] = "custom-py"
        res_bare = run_bash(
            f'source "{TOOLCHAIN_SH}" && sakamoto_resolve_python_with_ply && printf "%s" "$SAKAMOTO_PYTHON"',
            env=env_bare,
        )
        self.assertEqual(res_bare.returncode, 0, res_bare.stderr)
        self.assertEqual(res_bare.stdout.strip(), str(good_py))

        bad_py = make_executable(
            fake_bin / "bad-py",
            "#!/bin/sh\nexit 1\n",
        )
        env["SAKAMOTO_PYTHON"] = str(bad_py)
        res_bad = run_bash(
            f'source "{TOOLCHAIN_SH}" && sakamoto_resolve_python_with_ply',
            env=env,
        )
        self.assertNotEqual(res_bad.returncode, 0)
        self.assertIn("ply", res_bad.stderr.lower())

    def test_android_sdk_ndk_and_build_tools_discovery_from_env(self):
        sdk = self._create_fake_sdk(self.root / "sdk")
        env = self._clean_env()
        env["ANDROID_SDK_ROOT"] = str(sdk)
        res = run_bash(
            f'''source "{TOOLCHAIN_SH}"
sakamoto_resolve_android_sdk_root
sakamoto_resolve_android_ndk_root
sakamoto_resolve_android_build_tools
printf 'SDK=%s\nNDK=%s\nBT=%s\nAAPT2=%s\nJAR=%s\nAPKSIGNER=%s\nDEXDUMP=%s\nLLVM=%s\n' \
  "$ANDROID_SDK_ROOT" "$ANDROID_NDK_ROOT" "$SAKAMOTO_ANDROID_BUILD_TOOLS" \
  "$(sakamoto_resolve_android_build_tool aapt2)" \
  "$(sakamoto_resolve_android_jar)" \
  "$(sakamoto_resolve_apksigner_jar)" \
  "$(sakamoto_resolve_android_build_tool dexdump)" \
  "$(sakamoto_resolve_ndk_llvm_bin)"''',
            env=env,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        kv = dict(line.split("=", 1) for line in res.stdout.strip().splitlines())
        self.assertEqual(kv["SDK"], str(sdk))
        self.assertEqual(kv["NDK"], str(sdk / "ndk/29.0.14206865"))
        self.assertEqual(kv["BT"], str(sdk / "build-tools/36.0.0"))
        self.assertEqual(kv["AAPT2"], str(sdk / "build-tools/36.0.0/aapt2"))
        self.assertEqual(kv["JAR"], str(sdk / "platforms/android-36/android.jar"))
        self.assertEqual(kv["APKSIGNER"], str(sdk / "build-tools/36.0.0/lib/apksigner.jar"))
        self.assertEqual(kv["DEXDUMP"], str(sdk / "build-tools/36.0.0/dexdump"))
        self.assertEqual(
            kv["LLVM"],
            str(sdk / "ndk/29.0.14206865/toolchains/llvm/prebuilt/linux-x86_64/bin"),
        )

    def test_missing_android_ndk_emits_clear_error(self):
        env = self._clean_env()
        env["ANDROID_NDK_ROOT"] = str(self.root / "nonexistent-ndk")
        res = run_bash(
            f'source "{TOOLCHAIN_SH}" && sakamoto_resolve_android_ndk_root',
            env=env,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("ANDROID_NDK_ROOT", res.stderr)

    def test_android_ndk_direct_call_with_only_android_home(self):
        sdk = self.root / "direct-ndk-sdk"
        ndk = sdk / "ndk/27.2.12479018"
        (ndk / "build/cmake").mkdir(parents=True)
        (ndk / "build/cmake/android.toolchain.cmake").write_text("# toolchain\n")
        env = self._clean_env()
        env["ANDROID_HOME"] = str(sdk)
        # Call sakamoto_resolve_android_ndk_root directly WITHOUT calling sdk_root first.
        res = run_bash(
            f'source "{TOOLCHAIN_SH}" && sakamoto_resolve_android_ndk_root && '
            'printf "NDK=%s\\nSDK=%s\\n" "$ANDROID_NDK_ROOT" "${ANDROID_SDK_ROOT:-}"',
            env=env,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        kv = dict(line.split("=", 1) for line in res.stdout.strip().splitlines())
        self.assertEqual(kv["NDK"], str(ndk))
        self.assertEqual(kv["SDK"], str(sdk))

    def test_check_release_hygiene_resolves_tools_from_portable_env(self):
        sdk = self._create_fake_sdk(self.root / "sdk")
        env = self._clean_env()
        env["ANDROID_SDK_ROOT"] = str(sdk)
        res = subprocess.run(
            [
                "python3",
                "-B",
                "-c",
                (
                    f"import sys; sys.path.insert(0, {str(ROOT / 'tests/android')!r}); "
                    "import check_release_hygiene as m; "
                    "d, l = m.resolve_default_tools(); "
                    "print(d); print(l)"
                ),
            ],
            env=env,
            text=True,
            capture_output=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        lines = res.stdout.strip().splitlines()
        self.assertEqual(lines[0], str(sdk / "build-tools/36.0.0/dexdump"))
        self.assertEqual(
            lines[1],
            str(sdk / "ndk/29.0.14206865/toolchains/llvm/prebuilt/linux-x86_64/bin"),
        )

    def test_dev_android_device_lib_uses_portable_sdk_root(self):
        sdk = self._create_fake_sdk(self.root / "sdk")
        env = self._clean_env()
        env["ANDROID_SDK_ROOT"] = str(sdk)
        # Ensure dev/adb doesn't shadow SDK adb in this check by overriding PATH to standard + checking source
        res = run_bash(
            f'source "{ROOT / "dev/dev-android-device-lib.sh"}" && printf "%s" "$SNORT_DEFAULT_ANDROID_SDK_ROOT"',
            env=env,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip(), str(sdk))


class TwoTierBuildCacheV2Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="s359-cache-v2-")
        self.repo = Path(self.tmp.name) / "repo"
        (self.repo / "build-output").mkdir(parents=True)
        self.dest = self.repo / "build-output/product-vpp-host"

    def tearDown(self):
        # Ensure any read-only test dirs can be removed cleanly
        for p in self.repo.parent.rglob("*"):
            try:
                if p.is_dir():
                    p.chmod(0o755)
            except OSError:
                pass
        self.tmp.cleanup()

    def _prepare(self, slot, inputs, *, cache_root=None, dest=None):
        cmd = [
            "python3",
            "-B",
            str(BUILD_CACHE_PY),
            "--repo-root",
            str(self.repo),
            "--slot",
            slot,
            "--dest",
            str(dest or self.dest),
        ]
        if cache_root is not None:
            cmd += ["--cache-root", str(cache_root)]
        for k, v in inputs.items():
            cmd += ["--input", f"{k}={v}"]
        return subprocess.run(cmd, text=True, capture_output=True)

    def test_v2_cache_named_slots_and_strict_validation(self):
        expected_slots = (
            "host/vpp-native",
            "android/arm64-production",
            "android/arm64-debug-fault-hooks",
            "android/vpp-stage",
            "apk/bytecode",
            "cargo/host",
            "cargo/android-arm64",
            "cargo/deb-debian13",
            "cargo/deb-ubuntu2604",
        )
        cache_root = self.repo / "build-output/.cache-v2"
        for slot in expected_slots:
            res = self._prepare(slot, {"mode": "test"})
            self.assertEqual(res.returncode, 0, f"slot {slot}: {res.stderr}")
            data = json.loads(res.stdout)
            self.assertEqual(data["cache_root"], str(cache_root))
            self.assertEqual(data["slot"], slot)
            self.assertEqual(data["build_dir"], str(cache_root / slot))
            self.assertTrue((cache_root / slot / "flavor-manifest.json").is_file())

        marker = (cache_root / ".sakamoto-product-build-cache").read_text().strip()
        self.assertEqual(marker, "sakamoto-product-build-cache/v2")

        # Unknown slot must be rejected (prevents unbounded ad-hoc / 64-hex hash dirs).
        bad_slot = self._prepare("host/deadbeef" * 4, {"mode": "bad"})
        self.assertNotEqual(bad_slot.returncode, 0)

        # Legacy v1 marker must be rejected cleanly.
        v1_dir = self.repo / "build-output/legacy-v1-root"
        v1_dir.mkdir(parents=True)
        (v1_dir / ".sakamoto-product-build-cache").write_text("sakamoto-product-build-cache/v1\n")
        bad_v1 = self._prepare("host/vpp-native", {"mode": "test"}, cache_root=v1_dir)
        self.assertNotEqual(bad_v1.returncode, 0)

        # Overlap with legacy build-output/product-build-cache must be rejected.
        legacy_overlap = self._prepare(
            "host/vpp-native",
            {"mode": "test"},
            cache_root=self.repo / "build-output/product-build-cache",
        )
        self.assertNotEqual(legacy_overlap.returncode, 0)

        # Overlap with destination must be rejected.
        dest_overlap = self._prepare(
            "host/vpp-native",
            {"mode": "test"},
            dest=cache_root / "host/vpp-native",
        )
        self.assertNotEqual(dest_overlap.returncode, 0)

        # Path traversal (`..`) in cache-root or dest must be rejected.
        dotdot_cache = self._prepare(
            "host/vpp-native",
            {"mode": "test"},
            cache_root=Path(f"{self.repo}/build-output/../build-output/.cache-v2"),
        )
        self.assertNotEqual(dotdot_cache.returncode, 0)

        # Symlinked slot lock file must be rejected cleanly (O_NOFOLLOW).
        slot_lock = cache_root / "host" / ".vpp-native.lock"
        if slot_lock.exists():
            slot_lock.unlink()
        decoy = self.repo / "build-output/decoy-lock-target"
        decoy.write_text("decoy\n")
        slot_lock.symlink_to(decoy)
        bad_lock = self._prepare("host/vpp-native", {"mode": "test"})
        self.assertNotEqual(bad_lock.returncode, 0)
        slot_lock.unlink()

        # Symlinked init lock must also be rejected cleanly.
        init_lock = self.repo / "build-output/.cache-v2-init.lock"
        if init_lock.exists():
            init_lock.unlink()
        init_lock.symlink_to(decoy)
        bad_init_lock = self._prepare("host/vpp-native", {"mode": "test"})
        self.assertNotEqual(bad_init_lock.returncode, 0)
        init_lock.unlink()

    def test_v2_cache_concurrent_cold_init_serializes_cleanly(self):
        cache_root = self.repo / "build-output/.cache-v2-concurrent"
        procs = []
        for idx in range(5):
            env = dict(os.environ)
            env["SAKAMOTO_PRODUCT_BUILD_CACHE_DIR"] = str(cache_root)
            procs.append(
                subprocess.Popen(
                    [
                        "bash",
                        "-euo",
                        "pipefail",
                        "-c",
                        f'source "{BUILD_CACHE_SH}" && '
                        f'product_open_build_cache "{self.repo}" "host/vpp-native" "" "worker={idx}" && '
                        'printf "STATE=%s DIR=%s\\n" "$PRODUCT_BUILD_CACHE_STATE" "$PRODUCT_BUILD_CACHE_DIR"',
                    ],
                    env=env,
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
            )
        results = [(p.communicate(), p.returncode) for p in procs]
        for (stdout, stderr), rc in results:
            self.assertEqual(rc, 0, f"concurrent cold init failed: {stderr}")
            self.assertIn("DIR=", stdout)
        self.assertEqual(
            (cache_root / ".sakamoto-product-build-cache").read_text().strip(),
            "sakamoto-product-build-cache/v2",
        )

    def test_v2_cache_inplace_reconfigure_no_extra_dirs_and_two_android_slots(self):
        cache_root = self.repo / "build-output/.cache-v2"
        first = json.loads(
            self._prepare("host/vpp-native", {"host_evidence": "OFF", "rev": "aaa"}).stdout
        )
        self.assertEqual(first["state"], "cold")
        sentinel = Path(first["build_dir"]) / "obj.o"
        sentinel.write_text("compiled\n")

        second = json.loads(
            self._prepare("host/vpp-native", {"host_evidence": "OFF", "rev": "aaa"}).stdout
        )
        self.assertEqual(second["state"], "hot")
        self.assertEqual(second["build_dir"], first["build_dir"])
        self.assertTrue(sentinel.is_file())

        third = json.loads(
            self._prepare("host/vpp-native", {"host_evidence": "OFF", "rev": "bbb"}).stdout
        )
        self.assertEqual(third["state"], "reconfigure")
        self.assertEqual(third["build_dir"], first["build_dir"])
        # In-place reconfigure: STILL only the single `vpp-native` dir under host/!
        host_children = sorted(p.name for p in (cache_root / "host").iterdir() if p.is_dir())
        self.assertEqual(host_children, ["vpp-native"])
        manifest = json.loads((Path(third["build_dir"]) / "flavor-manifest.json").read_text())
        self.assertEqual(manifest["inputs"]["rev"], "bbb")
        self.assertEqual(manifest["schema"], "sakamoto-product-build-cache/v2")

        # Android production vs debug-fault-hooks are strictly isolated in 2 slots.
        prod = json.loads(
            self._prepare("android/arm64-production", {"test_hooks": "OFF"}).stdout
        )
        debug = json.loads(
            self._prepare("android/arm64-debug-fault-hooks", {"test_hooks": "ON"}).stdout
        )
        self.assertNotEqual(prod["build_dir"], debug["build_dir"])
        android_children = sorted(p.name for p in (cache_root / "android").iterdir() if p.is_dir())
        self.assertEqual(android_children, ["arm64-debug-fault-hooks", "arm64-production"])

    def test_v2_cache_exclusive_flock_serializes_concurrent_writers(self):
        ready = self.repo / "build-output/lock-ready"
        release = self.repo / "build-output/lock-release"
        acquired = self.repo / "build-output/second-acquired"
        holder_script = f"""
source "{BUILD_CACHE_SH}"
product_open_build_cache "{self.repo}" "host/vpp-native" "{self.dest}" "rev=1"
touch "{ready}"
while [[ ! -e "{release}" ]]; do sleep 0.05; done
"""
        waiter_script = f"""
source "{BUILD_CACHE_SH}"
product_open_build_cache "{self.repo}" "host/vpp-native" "{self.dest}" "rev=1"
touch "{acquired}"
"""
        p1 = subprocess.Popen(["bash", "-euo", "pipefail", "-c", holder_script])
        try:
            deadline = time.time() + 5
            while not ready.exists() and time.time() < deadline:
                time.sleep(0.05)
            self.assertTrue(ready.exists(), "holder did not acquire slot lock")
            p2 = subprocess.Popen(["bash", "-euo", "pipefail", "-c", waiter_script])
            try:
                time.sleep(0.25)
                self.assertFalse(acquired.exists(), "second writer bypassed exclusive flock")
                release.touch()
                self.assertEqual(p2.wait(timeout=5), 0)
                self.assertTrue(acquired.exists())
            finally:
                p2.wait(timeout=5)
        finally:
            release.touch()
            self.assertEqual(p1.wait(timeout=5), 0)

    def test_tier1_ccache_config_and_graceful_fallback(self):
        xdg_cache = self.repo.parent / "xdg-cache"
        env = dict(os.environ)
        env["XDG_CACHE_HOME"] = str(xdg_cache)
        if shutil.which("ccache"):
            res = run_bash(
                f'source "{BUILD_CACHE_SH}" && product_configure_ccache && '
                'printf "LAUNCHER=%s\\nDIR=%s\\nBASEDIR=%s\\nNOHASHDIR=%s\\n" '
                '"$SAKAMOTO_CCACHE_LAUNCHER" "$CCACHE_DIR" "${CCACHE_BASEDIR:-}" "${CCACHE_NOHASHDIR:-}"',
                env=env,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            kv = dict(line.split("=", 1) for line in res.stdout.strip().splitlines())
            self.assertTrue(kv["LAUNCHER"].endswith("ccache"))
            ccache_dir = Path(kv["DIR"])
            self.assertEqual(ccache_dir, xdg_cache / "sakamoto-snort/ccache")
            self.assertEqual(Path(kv["BASEDIR"]).resolve(), ROOT.resolve())
            self.assertEqual(kv["NOHASHDIR"], "1")
            conf = (ccache_dir / "ccache.conf").read_text()
            self.assertIn("max_size = 4.0G" if "4.0G" in conf else "max_size = 4G", conf)
            self.assertIn("compression = true", conf)
            self.assertIn("hash_dir = false", conf)
            self.assertIn("time_macros", conf)

            # Read-only cache dir must degrade gracefully (exit 0, empty launcher).
            ro_parent = self.repo.parent / "ro-xdg"
            ro_parent.mkdir(parents=True)
            ro_parent.chmod(0o555)
            env_ro = dict(env)
            env_ro["XDG_CACHE_HOME"] = str(ro_parent)
            res_ro = run_bash(
                f'source "{BUILD_CACHE_SH}" && product_configure_ccache && '
                'printf "LAUNCHER=%s\n" "${SAKAMOTO_CCACHE_LAUNCHER:-}"',
                env=env_ro,
            )
            self.assertEqual(res_ro.returncode, 0, res_ro.stderr)
            self.assertEqual(res_ro.stdout.strip(), "LAUNCHER=")

        # Missing ccache on PATH must degrade gracefully (exit 0, empty launcher).
        empty_bin = self.repo.parent / "no-ccache-bin"
        empty_bin.mkdir()
        for tool in ("bash", "mkdir", "chmod", "rm", "dirname", "touch"):
            found = shutil.which(tool)
            if found:
                (empty_bin / tool).symlink_to(found)
        env_no_cc = dict(env)
        env_no_cc["PATH"] = str(empty_bin)
        res_no = run_bash(
            f'source "{BUILD_CACHE_SH}" && product_configure_ccache && '
            'printf "LAUNCHER=%s\\n" "${SAKAMOTO_CCACHE_LAUNCHER:-}" && '
            'printf "FLAGS=%s\\n" "${SAKAMOTO_CMAKE_CCACHE_ARGS[*]}"',
            env=env_no_cc,
        )
        self.assertEqual(res_no.returncode, 0, res_no.stderr)
        kv_no = dict(line.split("=", 1) for line in res_no.stdout.strip().splitlines())
        self.assertEqual(kv_no["LAUNCHER"], "")
        self.assertIn("-DCMAKE_C_COMPILER_LAUNCHER=", kv_no["FLAGS"])
        self.assertIn("-DCMAKE_CXX_COMPILER_LAUNCHER=", kv_no["FLAGS"])

        # Explicit SAKAMOTO_DISABLE_CCACHE=1 must emit empty launcher flags to clear CMakeCache.txt.
        env_dis = dict(env)
        env_dis["SAKAMOTO_DISABLE_CCACHE"] = "1"
        res_dis = run_bash(
            f'source "{BUILD_CACHE_SH}" && product_configure_ccache && '
            'printf "LAUNCHER=%s\\n" "${SAKAMOTO_CCACHE_LAUNCHER:-}" && '
            'printf "FLAGS=%s\\n" "${SAKAMOTO_CMAKE_CCACHE_ARGS[*]}"',
            env=env_dis,
        )
        self.assertEqual(res_dis.returncode, 0, res_dis.stderr)
        kv_dis = dict(line.split("=", 1) for line in res_dis.stdout.strip().splitlines())
        self.assertEqual(kv_dis["LAUNCHER"], "")
        self.assertIn("-DCMAKE_C_COMPILER_LAUNCHER=", kv_dis["FLAGS"])
        self.assertIn("-DCMAKE_CXX_COMPILER_LAUNCHER=", kv_dis["FLAGS"])

    def test_apk_bytecode_cache_deterministic_key_across_temp_dirs(self):
        pipeline_script = self.repo.parent / "fake-build-debug-apk.sh"
        pipeline_script.write_text("#!/bin/sh\n# pipeline v1\n")
        android_jar = self.repo.parent / "android.jar"
        android_jar.write_bytes(b"PK-android-v1")
        cache_dir = self.repo / "build-output/.cache-v2/android/apk-debug/bytecode/debug"
        compile_count = 0

        def run_wired_check_record(
            tag,
            *,
            nsh_text="class Nsh {}",
            variant="debug",
            javac_ver="javac 17.0.0",
            d8_ver="D8 8.0.0",
        ):
            nonlocal compile_count
            tmp_build = self.repo.parent / f".sakamoto-runtime-{variant}.build.{tag}"
            app_src = tmp_build / "java-src/com/example"
            nsh_src = tmp_build / "nsh-java/org/nsh"
            app_src.mkdir(parents=True)
            nsh_src.mkdir(parents=True)
            (app_src / "App.java").write_text("class App {}\n")
            (nsh_src / "Nsh.java").write_text(nsh_text + "\n")
            cmd_base = [
                "python3",
                "-B",
                str(APK_BYTECODE_CACHE_PY),
                "--cache",
                str(cache_dir),
                "--pipeline",
                str(pipeline_script),
                "--flavor",
                f"variant={variant}",
                "--flavor",
                f"javacVersion={javac_ver}",
                "--flavor",
                f"d8Version={d8_ver}",
                "--file-hash",
                f"androidJar={android_jar}",
                "--sources",
                f"nsh-java={tmp_build / 'nsh-java'}",
                "--sources",
                f"main-java={tmp_build / 'java-src'}",
            ]
            chk = subprocess.run(cmd_base + ["check"], text=True, capture_output=True)
            if chk.returncode == 0:
                return "reuse", cache_dir / "dex/classes.dex"
            compile_count += 1
            (cache_dir / "classes/pkg").mkdir(parents=True, exist_ok=True)
            (cache_dir / "dex").mkdir(parents=True, exist_ok=True)
            (cache_dir / "classes/pkg/A.class").write_bytes(b"CLASS")
            (cache_dir / "dex/classes.dex").write_bytes(f"DEX-{compile_count}".encode())
            rec = subprocess.run(cmd_base + ["record"], text=True, capture_output=True)
            self.assertEqual(rec.returncode, 0, rec.stderr)
            return "rebuild", cache_dir / "dex/classes.dex"

        state1, dex1 = run_wired_check_record("AAAAAA")
        self.assertEqual(state1, "rebuild")
        self.assertEqual(dex1.read_bytes(), b"DEX-1")
        state = json.loads((cache_dir / "bytecode-state.json").read_text())
        for key in state["inputs"].keys():
            self.assertNotIn(".build.AAAAAA", key)
        self.assertIn("file:androidJar", state["inputs"])

        # Second run in a completely different random temp dir MUST be a hot reuse!
        state2, dex2 = run_wired_check_record("BBBBBB")
        self.assertEqual(state2, "reuse")
        self.assertEqual(dex2.read_bytes(), b"DEX-1")
        self.assertEqual(compile_count, 1)

        # Changing NSH source invalidates cleanly.
        state3, _ = run_wired_check_record("CCCCCC", nsh_text="class Nsh { int x; }")
        self.assertEqual(state3, "rebuild")
        self.assertEqual(compile_count, 2)

        # Changing android.jar content invalidates cleanly via --file-hash.
        android_jar.write_bytes(b"PK-android-v2")
        state4, _ = run_wired_check_record("DDDDDD", nsh_text="class Nsh { int x; }")
        self.assertEqual(state4, "rebuild")
        self.assertEqual(compile_count, 3)

        # Changing javac or d8 version flavor invalidates cleanly.
        state5, _ = run_wired_check_record(
            "EEEEEE",
            nsh_text="class Nsh { int x; }",
            javac_ver="javac 21.0.1",
        )
        self.assertEqual(state5, "rebuild")
        self.assertEqual(compile_count, 4)

    def test_docker_build_script_uses_v2_cargo_slots(self):
        script = (ROOT / "packaging/deb/docker-build-and-verify.sh").read_text()
        self.assertIn(".cache-v2/cargo/deb-", script)
        self.assertNotIn("product-build-cache/deb-cargo", script)
        self.assertIn('VERSION="0.1.0~preview"', script)
        # v2.1 zero-copy symlinks, non-root execution, static sccache mount, parallel/serial control.
        self.assertNotIn("cp -a /host-cargo/", script)
        self.assertIn("ln -s /host-cargo/registry /tmp/cargo-home/registry", script)
        self.assertIn('-u "$(id -u):$(id -g)"', script)
        self.assertIn("/opt/sccache/sccache", script)
        self.assertIn("--parallel", script)
        self.assertIn("--serial", script)

    def test_tier1_sccache_and_mold_env_configuration(self):
        xdg_cache = self.repo.parent / "xdg-cache-rust"
        fake_bin = self.repo.parent / "fake-rust-tools"
        make_executable(fake_bin / "sccache", "#!/bin/sh\necho 'sccache 0.21.0'\n")
        make_executable(fake_bin / "mold", "#!/bin/sh\nexit 0\n")
        make_executable(fake_bin / "clang", "#!/bin/sh\nexit 0\n")

        base_env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(
                (
                    "SCCACHE_",
                    "SAKAMOTO_SCCACHE_",
                    "SAKAMOTO_DISABLE_SCCACHE",
                    "SAKAMOTO_DISABLE_MOLD",
                    "RUSTC_WRAPPER",
                    "CARGO_INCREMENTAL",
                    "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_",
                    "RUSTFLAGS",
                )
            )
        }
        base_env["XDG_CACHE_HOME"] = str(xdg_cache)
        base_env["PATH"] = f"{fake_bin}:{base_env['PATH']}"

        res = run_bash(
            f'source "{TOOLCHAIN_SH}" && sakamoto_configure_rust_build_env host && '
            'printf "WRAPPER=%s\\nDIR=%s\\nMAX=%s\\nINC=%s\\nLINKER=%s\\nFLAGS=%s\\n" '
            '"${RUSTC_WRAPPER:-}" "${SCCACHE_DIR:-}" "${SCCACHE_CACHE_SIZE:-}" '
            '"${CARGO_INCREMENTAL:-}" "${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER:-}" '
            '"${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS:-}"',
            env=base_env,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        kv = dict(line.split("=", 1) for line in res.stdout.strip().splitlines())
        self.assertEqual(kv["WRAPPER"], str(fake_bin / "sccache"))
        self.assertEqual(Path(kv["DIR"]), xdg_cache / "sakamoto-snort/sccache")
        self.assertEqual(kv["MAX"], "8G")
        self.assertEqual(kv["INC"], "0")
        self.assertEqual(kv["LINKER"], str(fake_bin / "clang"))
        self.assertIn("-fuse-ld=mold", kv["FLAGS"])
        self.assertNotIn("--remap-path-prefix", kv["FLAGS"])

        # Cross target configures sccache without host mold flags.
        res_cross = run_bash(
            f'source "{TOOLCHAIN_SH}" && sakamoto_configure_rust_build_env cross && '
            'printf "WRAPPER=%s\\nLINKER=%s\\nFLAGS=%s\\n" '
            '"${RUSTC_WRAPPER:-}" "${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER:-}" '
            '"${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS:-}"',
            env=base_env,
        )
        self.assertEqual(res_cross.returncode, 0, res_cross.stderr)
        kv_cross = dict(line.split("=", 1) for line in res_cross.stdout.strip().splitlines())
        self.assertEqual(kv_cross["WRAPPER"], str(fake_bin / "sccache"))
        self.assertEqual(kv_cross["LINKER"], "")
        self.assertEqual(kv_cross["FLAGS"], "")

        # Explicit opt-outs disable sccache and mold cleanly.
        env_dis = dict(base_env)
        env_dis["SAKAMOTO_DISABLE_SCCACHE"] = "1"
        env_dis["SAKAMOTO_DISABLE_MOLD"] = "1"
        env_dis["RUSTC_WRAPPER"] = str(fake_bin / "sccache")
        res_dis = run_bash(
            f'source "{TOOLCHAIN_SH}" && sakamoto_configure_rust_build_env host && '
            'printf "WRAPPER=%s\\nLINKER=%s\\nFLAGS=%s\\n" '
            '"${RUSTC_WRAPPER:-}" "${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER:-}" '
            '"${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS:-}"',
            env=env_dis,
        )
        self.assertEqual(res_dis.returncode, 0, res_dis.stderr)
        kv_dis = dict(line.split("=", 1) for line in res_dis.stdout.strip().splitlines())
        self.assertEqual(kv_dis["WRAPPER"], "")
        self.assertEqual(kv_dis["LINKER"], "")
        self.assertEqual(kv_dis["FLAGS"], "")

        # Missing sccache/mold on PATH and read-only cache dir degrade gracefully.
        empty_bin = self.repo.parent / "no-rust-accel-bin"
        empty_bin.mkdir()
        for tool in ("bash", "mkdir", "rm", "uname"):
            found = shutil.which(tool)
            if found:
                (empty_bin / tool).symlink_to(found)
        env_missing = dict(base_env)
        env_missing["PATH"] = str(empty_bin)
        res_missing = run_bash(
            f'source "{TOOLCHAIN_SH}" && sakamoto_configure_rust_build_env host && '
            'printf "WRAPPER=%s\\nFLAGS=%s\\n" "${RUSTC_WRAPPER:-}" '
            '"${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS:-}"',
            env=env_missing,
        )
        self.assertEqual(res_missing.returncode, 0, res_missing.stderr)
        kv_missing = dict(line.split("=", 1) for line in res_missing.stdout.strip().splitlines())
        self.assertEqual(kv_missing["WRAPPER"], "")
        self.assertEqual(kv_missing["FLAGS"], "")

        ro_cache = self.repo.parent / "ro-sccache-xdg"
        ro_cache.mkdir()
        ro_cache.chmod(0o555)
        env_ro = dict(base_env)
        env_ro["XDG_CACHE_HOME"] = str(ro_cache)
        res_ro = run_bash(
            f'source "{TOOLCHAIN_SH}" && sakamoto_configure_sccache && '
            'printf "WRAPPER=%s\\n" "${RUSTC_WRAPPER:-}"',
            env=env_ro,
        )
        self.assertEqual(res_ro.returncode, 0, res_ro.stderr)
        self.assertEqual(res_ro.stdout.strip(), "WRAPPER=")

    def test_warm_cargo_target_clone_and_refusals(self):
        git_primary = self.repo.parent / "git-primary"
        git_secondary = self.repo.parent / "git-secondary"
        git_primary.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=str(git_primary), check=True)
        subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(git_primary), check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=str(git_primary), check=True)
        (git_primary / "README.md").write_text("seed\n", encoding="utf-8")
        subprocess.run(["git", "add", "README.md"], cwd=str(git_primary), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(git_primary), check=True)
        subprocess.run(
            ["git", "worktree", "add", "-q", "-b", "wt-test", str(git_secondary)],
            cwd=str(git_primary),
            check=True,
        )

        def open_slot(repo_dir, slot, inputs, *, extra_env=None):
            env = {
                k: v
                for k, v in os.environ.items()
                if k not in ("SAKAMOTO_DISABLE_WARM_CLONE", "SAKAMOTO_PRODUCT_BUILD_CACHE_DIR")
            }
            if extra_env:
                env.update(extra_env)
            cmd = [
                "python3",
                "-B",
                str(BUILD_CACHE_PY),
                "--repo-root",
                str(repo_dir),
                "--slot",
                slot,
            ]
            for k, v in inputs.items():
                cmd += ["--input", f"{k}={v}"]
            return subprocess.run(cmd, env=env, text=True, capture_output=True)

        # 1. Populate warm primary cargo/host slot.
        prim_res = open_slot(git_primary, "cargo/host", {"profile": "primary"})
        self.assertEqual(prim_res.returncode, 0, prim_res.stderr)
        prim_data = json.loads(prim_res.stdout)
        self.assertEqual(prim_data["seed_status"], "skipped_not_worktree")
        prim_slot = Path(prim_data["build_dir"])
        (prim_slot / "debug/deps").mkdir(parents=True)
        (prim_slot / "debug/deps/libwarm_dep.rlib").write_bytes(b"WARM-RLIB")
        (prim_slot / ".cargo-lock").write_text("stale-lock\n", encoding="utf-8")

        # Leave a stale partial seed dir in secondary to verify cleanup before atomic seed.
        sec_cargo_parent = git_secondary / "build-output/.cache-v2/cargo"
        stale_seed = sec_cargo_parent / ".host.seed.99999"
        stale_seed.mkdir(parents=True)
        (stale_seed / "partial.tmp").write_text("partial\n", encoding="utf-8")
        (git_secondary / "build-output/.cache-v2/.sakamoto-product-build-cache").write_text(
            "sakamoto-product-build-cache/v2\n", encoding="utf-8"
        )

        # 2. Secondary worktree opens empty cargo/host -> atomically seeded via cp -a!
        sec_res = open_slot(git_secondary, "cargo/host", {"profile": "secondary"})
        self.assertEqual(sec_res.returncode, 0, sec_res.stderr)
        sec_data = json.loads(sec_res.stdout)
        self.assertEqual(sec_data["state"], "seeded")
        self.assertEqual(sec_data["seed_status"], "seeded")
        self.assertEqual(sec_data["seeded_from"], str(prim_slot))
        sec_slot = Path(sec_data["build_dir"])
        self.assertEqual((sec_slot / "debug/deps/libwarm_dep.rlib").read_bytes(), b"WARM-RLIB")
        self.assertFalse((sec_slot / ".cargo-lock").exists())
        self.assertFalse(stale_seed.exists())
        self.assertEqual(list(sec_cargo_parent.glob(".host.seed.*")), [])
        sec_manifest = json.loads((sec_slot / "flavor-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(sec_manifest["inputs"], {"profile": "secondary"})

        # 3. Subsequent open on secondary is hot and does NOT overwrite secondary artifacts.
        (sec_slot / "debug/deps/libwarm_dep.rlib").write_bytes(b"SECONDARY-MOD")
        sec_hot = json.loads(open_slot(git_secondary, "cargo/host", {"profile": "secondary"}).stdout)
        self.assertEqual(sec_hot["state"], "hot")
        self.assertEqual(sec_hot["seed_status"], "skipped_already_populated")
        self.assertEqual((sec_slot / "debug/deps/libwarm_dep.rlib").read_bytes(), b"SECONDARY-MOD")

        # 4. Primary lock contention refuses without blocking.
        prim_and = json.loads(open_slot(git_primary, "cargo/android-arm64", {"abi": "arm64"}).stdout)
        prim_and_slot = Path(prim_and["build_dir"])
        (prim_and_slot / "release").mkdir(parents=True)
        (prim_and_slot / "release/libcore.so").write_bytes(b"ELF")
        lock_ready = self.repo.parent / "prim-lock-ready"
        lock_release = self.repo.parent / "prim-lock-release"
        holder = subprocess.Popen(
            [
                "bash",
                "-euo",
                "pipefail",
                "-c",
                f'exec 9>"{prim_and["lock_file"]}" && flock -x 9 && touch "{lock_ready}" && '
                f'while [[ ! -e "{lock_release}" ]]; do sleep 0.05; done',
            ]
        )
        try:
            deadline = time.time() + 5
            while not lock_ready.exists() and time.time() < deadline:
                time.sleep(0.05)
            self.assertTrue(lock_ready.exists())
            t0 = time.monotonic()
            locked_res = open_slot(git_secondary, "cargo/android-arm64", {"abi": "arm64"})
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 2.5, "warm clone blocked on locked primary slot")
            self.assertEqual(locked_res.returncode, 0, locked_res.stderr)
            locked_data = json.loads(locked_res.stdout)
            self.assertEqual(locked_data["state"], "cold")
            self.assertEqual(locked_data["seed_status"], "skipped_primary_locked")
            self.assertFalse((Path(locked_data["build_dir"]) / "release/libcore.so").exists())
        finally:
            lock_release.touch()
            holder.wait(timeout=5)

        # 5. Symlinked primary slot must be refused safely without following symlink.
        prim_deb13 = json.loads(open_slot(git_primary, "cargo/deb-debian13", {"distro": "debian13"}).stdout)
        prim_deb13_slot = Path(prim_deb13["build_dir"])
        shutil.rmtree(prim_deb13_slot)
        decoy_dir = self.repo.parent / "decoy-primary-slot"
        decoy_dir.mkdir()
        (decoy_dir / "secret.txt").write_text("do-not-copy\n", encoding="utf-8")
        prim_deb13_slot.symlink_to(decoy_dir, target_is_directory=True)
        sym_res = open_slot(git_secondary, "cargo/deb-debian13", {"distro": "debian13"})
        self.assertEqual(sym_res.returncode, 0, sym_res.stderr)
        sym_data = json.loads(sym_res.stdout)
        self.assertEqual(sym_data["state"], "cold")
        self.assertEqual(sym_data["seed_status"], "skipped_primary_symlink")
        self.assertFalse((Path(sym_data["build_dir"]) / "secret.txt").exists())

        # 6. Corrupt/invalid primary manifest must be refused cleanly.
        prim_ubu = json.loads(open_slot(git_primary, "cargo/deb-ubuntu2604", {"distro": "ubuntu2604"}).stdout)
        prim_ubu_slot = Path(prim_ubu["build_dir"])
        (prim_ubu_slot / "release").mkdir(parents=True)
        (prim_ubu_slot / "release/bin").write_bytes(b"ELF")
        (prim_ubu_slot / "flavor-manifest.json").write_text("{corrupt-json", encoding="utf-8")
        inv_res = open_slot(git_secondary, "cargo/deb-ubuntu2604", {"distro": "ubuntu2604"})
        self.assertEqual(inv_res.returncode, 0, inv_res.stderr)
        inv_data = json.loads(inv_res.stdout)
        self.assertEqual(inv_data["state"], "cold")
        self.assertEqual(inv_data["seed_status"], "skipped_primary_invalid")
        self.assertFalse((Path(inv_data["build_dir"]) / "release/bin").exists())

        # 7. Symlinked partial seed path inside secondary checkout must fail closed!
        evil_seed = sec_cargo_parent / ".host.seed.evil"
        evil_seed.symlink_to(decoy_dir, target_is_directory=True)
        evil_res = open_slot(git_secondary, "cargo/host", {"profile": "secondary"})
        self.assertNotEqual(evil_res.returncode, 0)
        self.assertIn("symlink", evil_res.stderr.lower())
        evil_seed.unlink()


class IncrementalBuildAndAtomicPublishTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="s359-slice3-")
        self.tmp_path = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_build_rs_rerun_if_changed_triggers_rebuild_on_private_header_touch(self):
        # Reuse the checkout's v2 cargo/host slot (with sccache + mold + warm-clone) under
        # its slot flock so this contract runs in <=5s while still proving real build.rs
        # rerun-if-changed emission, Fresh no-op check, and private-header touch rebuild.
        init_proc = subprocess.run(
            [
                "python3",
                "-B",
                str(BUILD_CACHE_PY),
                "--repo-root",
                str(ROOT),
                "--slot",
                "cargo/host",
                "--init-lock-only",
            ],
            text=True,
            capture_output=True,
            check=True,
        )
        lock_file = Path(json.loads(init_proc.stdout)["lock_file"])
        lock_fd = os.open(lock_file, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            prep_proc = subprocess.run(
                [
                    "python3",
                    "-B",
                    str(BUILD_CACHE_PY),
                    "--repo-root",
                    str(ROOT),
                    "--slot",
                    "cargo/host",
                    "--lock-held",
                    "--input",
                    "profile=host-regression",
                ],
                text=True,
                capture_output=True,
                check=True,
            )
            target_dir = Path(json.loads(prep_proc.stdout)["build_dir"])
            env = dict(os.environ)
            env["CARGO_TARGET_DIR"] = str(target_dir)
            rust_env_proc = run_bash(
                f'source "{TOOLCHAIN_SH}" && sakamoto_configure_rust_build_env host && '
                'printf "RUSTC_WRAPPER=%s\\nSCCACHE_DIR=%s\\nSCCACHE_CACHE_SIZE=%s\\n'
                'CARGO_INCREMENTAL=%s\\nCARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=%s\\n'
                'CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=%s\\n" '
                '"${RUSTC_WRAPPER:-}" "${SCCACHE_DIR:-}" "${SCCACHE_CACHE_SIZE:-}" '
                '"${CARGO_INCREMENTAL:-}" "${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER:-}" '
                '"${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS:-}"',
                env=env,
                check=True,
            )
            for line in rust_env_proc.stdout.splitlines():
                key, _, val = line.partition("=")
                if val:
                    env[key] = val

            native = ROOT / "crates/product-native-sys/build.rs"
            self.assertTrue(native.is_file())
            check = ["cargo", "check", "--offline", "--locked", "-p", "sakamoto-product-native-sys"]
            first = subprocess.run(
                [*check, "--message-format=json-render-diagnostics"],
                cwd=str(ROOT),
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(first.returncode, 0, first.stderr)

            # A warm slot can contain stale outputs from other profiles or toolchains.
            events = [json.loads(line) for line in first.stdout.splitlines()]
            package, = (
                event["package_id"] for event in events
                if event["reason"] == "compiler-artifact"
                and Path(event["target"]["src_path"]) == native
            )
            output, = (
                Path(event["out_dir"]).parent / "output" for event in events
                if event["reason"] == "build-script-executed" and event["package_id"] == package
            )
            emitted = output.read_text(encoding="utf-8")
            for required_rel in (
                "src/product/native/product_observation_transport.c",
                "src/product/native/sakamoto_product_vapi.c",
                "src/product/native/product_client_heap.h",
                "src/product/native/sakamoto_product_status.h",
                "src/product/include/sakamoto_product_limits.h",
                "src/product/include/sakamoto_product_abi.h",
                "src/product/include/sakamoto_product_rule_config.h",
            ):
                self.assertIn(
                    f"cargo:rerun-if-changed=",
                    emitted,
                )
                self.assertIn(
                    required_rel,
                    emitted,
                    f"build.rs did not emit rerun-if-changed for {required_rel}",
                )

            # Second check with nothing touched must be Fresh (no rebuild).
            second = subprocess.run(
                [*check, "-vv"],
                cwd=str(ROOT),
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertNotIn("Running `", second.stderr)

            # Touch a private header (restore exact timestamps in finally) and verify Cargo rebuilds!
            private_header = ROOT / "src/product/native/product_client_heap.h"
            orig_stat = private_header.stat()
            try:
                future_ns = max(orig_stat.st_mtime_ns, time.time_ns()) + 3_000_000_000
                os.utime(private_header, ns=(orig_stat.st_atime_ns, future_ns))
                third = subprocess.run(
                    [*check, "-vv"],
                    cwd=str(ROOT),
                    env=env,
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(third.returncode, 0, third.stderr)
                self.assertIn(
                    "Compiling sakamoto-product-native-sys",
                    third.stderr,
                    "touching private header did not trigger sakamoto-product-native-sys rebuild",
                )
            finally:
                os.utime(private_header, ns=(orig_stat.st_atime_ns, orig_stat.st_mtime_ns))
        finally:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)

    def test_build_debug_apk_dry_run_zero_mutation(self):
        script = ROOT / "app/android-runtime/scripts/build-debug-apk.sh"
        vapi_inc = self.tmp_path / "vapi-inc"
        vapi_gen = self.tmp_path / "vapi-gen"
        vpp_stage = self.tmp_path / "vpp-stage"
        vapi_inc.mkdir(parents=True)
        vapi_gen.mkdir(parents=True)
        (vapi_gen / "product_core.api.vapi.h").write_text("/* stub */\n")
        (vapi_inc / "memclnt.api.vapi.h").write_text("/* stub */\n")
        (vapi_inc / "vlib.api.vapi.h").write_text("/* stub */\n")
        make_executable(vpp_stage / "bin/vpp", "#!/bin/sh\nexit 0\n")

        # Case 1: version state file and its parent directory do not exist yet.
        missing_dir = self.tmp_path / "never-created-dir"
        missing_state = missing_dir / "version-code.state"
        env = dict(os.environ)
        env["SAKAMOTO_PRODUCT_VAPI_INCLUDE_DIR"] = str(vapi_inc)
        env["SAKAMOTO_PRODUCT_VAPI_GENERATED_DIR"] = str(vapi_gen)
        env["SAKAMOTO_VPP_STAGE_DIR"] = str(vpp_stage)
        env["SAKAMOTO_ANDROID_VERSION_STATE_FILE"] = str(missing_state)
        res1 = subprocess.run(
            ["bash", str(script), "--dry-run"],
            cwd=str(ROOT),
            env=env,
            text=True,
            capture_output=True,
        )
        self.assertEqual(res1.returncode, 0, res1.stderr)
        self.assertIn("versionCode=", res1.stdout)
        self.assertFalse(missing_state.exists(), "--dry-run must not create version state file")
        self.assertFalse(missing_dir.exists(), "--dry-run must not create version state parent dir")

        # Case 2: version state file already exists -> must NOT be modified!
        existing_state = self.tmp_path / "existing-version.state"
        existing_state.write_text("9999999999\n", encoding="utf-8")
        before_stat = existing_state.stat()
        env["SAKAMOTO_ANDROID_VERSION_STATE_FILE"] = str(existing_state)
        res2 = subprocess.run(
            ["bash", str(script), "--dry-run"],
            cwd=str(ROOT),
            env=env,
            text=True,
            capture_output=True,
        )
        self.assertEqual(res2.returncode, 0, res2.stderr)
        self.assertIn("versionCode=10000000000", res2.stdout)
        self.assertEqual(existing_state.read_text(encoding="utf-8"), "9999999999\n")
        self.assertEqual(existing_state.stat().st_mtime_ns, before_stat.st_mtime_ns)

    def test_build_host_artifact_atomic_publish_preserves_existing_on_failure(self):
        # Create a valid pre-existing artifact inside build-output/product-vpp-host-s359-test
        # and construct a stage that passes ALL preflight validation, then fails inside cmake!
        import hashlib

        build_output = ROOT / "build-output"
        build_output.mkdir(exist_ok=True)
        artifact_name = f"product-vpp-host-s359-atomic-{os.getpid()}"
        artifact_dir = build_output / artifact_name
        isolated_cache = build_output / f".s359-atomic-cache-{os.getpid()}"
        artifact_dir.mkdir(parents=True, exist_ok=True)
        (artifact_dir / ".sakamoto-product-artifact").write_text(
            "sakamoto-product-artifact-root-v1\n", encoding="utf-8"
        )
        sentinel = artifact_dir / "sentinel.txt"
        sentinel.write_text("known-good-host-artifact\n", encoding="utf-8")

        expected_rev = (ROOT / "src/product/vpp/pinned-vpp-revision.txt").read_text().strip()
        props = dict(
            line.split("=", 1)
            for line in (ROOT / "src/product/vpp/product-vpp-artifact.properties").read_text().splitlines()
            if "=" in line and not line.startswith("#")
        )

        stage_dir = self.tmp_path / "fake-vpp-stage"
        vpp_src = stage_dir / "source"
        vpp_prefix = vpp_src / "build-root/install-vpp-native/vpp"
        (vpp_src / ".git").mkdir(parents=True)
        (vpp_src / "src/tools/vppapigen").mkdir(parents=True)
        make_executable(vpp_src / "src/tools/vppapigen/vppapigen", "#!/bin/sh\nexit 0\n")
        (vpp_src / "src/vpp-api/vapi").mkdir(parents=True)
        (vpp_src / "src/vpp-api/vapi/vapi.c").write_text("/* fake */\n")
        (vpp_src / "src/vpp-api/vapi/vapi_c_gen.py").write_text("#!/usr/bin/env python3\n")
        (vpp_src / "src/vpp-api/vapi/vapi_cpp_gen.py").write_text("#!/usr/bin/env python3\n")
        (vpp_prefix / "bin").mkdir(parents=True)
        (vpp_prefix / "lib").mkdir(parents=True)
        (vpp_prefix / "include").mkdir(parents=True)
        make_executable(vpp_prefix / "bin/vpp", "#!/bin/sh\nexit 0\n")
        for lib in ("libvlib.so", "libvppinfra.so", "libvlibmemoryclient.so", "libsvm.so", "libvapiclient.so"):
            (vpp_prefix / "lib" / lib).write_bytes(b"ELF")

        # Compute exact runtime_closure hash matching build-host-artifact.sh!
        rc_proc = run_bash(
            f'''cd "{vpp_prefix}"
while IFS= read -r path; do
  if [[ -L "$path" ]]; then
    printf 'link %s %s\n' "$path" "$(readlink -- "$path")"
  else
    printf 'file %s %s\n' "$path" "$(sha256sum -- "$path" | awk '{{print $1}}')"
  fi
done < <(find . -type f -o -type l | LC_ALL=C sort) | sha256sum | awk '{{print $1}}' ''',
            check=True,
        )
        runtime_closure = rc_proc.stdout.strip()
        empty_diff_sha = hashlib.sha256(b"").hexdigest()

        (stage_dir / ".sakamoto-product-vpp-stage").write_text("sakamoto-product-vpp-stage-v1\n")
        (stage_dir / "host-vpp-stage.properties").write_text(
            "\n".join(
                [
                    f"vpp.base.revision={expected_rev}",
                    "vpp.stage.profile=host",
                    f"vpp.core.patch.count={props['vpp.core.patch.count']}",
                    f"vpp.core.patch.sha256={props['vpp.core.patch.sha256']}",
                    f"vpp.runtime.closure.sha256={runtime_closure}",
                    f"vpp.source.closure.sha256={empty_diff_sha}",
                    f"vpp.source.tree.sha256={empty_diff_sha}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        # Stub git (to satisfy rev-parse HEAD & diff --binary HEAD on fake source)
        # and stub cmake (to fail mid-build AFTER staging begins!).
        stub_bin = self.tmp_path / "stub-bin"
        make_executable(
            stub_bin / "git",
            f'#!/bin/sh\nfor arg in "$@"; do\n'
            f'  if [ "$arg" = "HEAD" ]; then\n'
            f'    case "$*" in *rev-parse*) echo "{expected_rev}"; exit 0;; *diff*) exit 0;; esac\n'
            f'  fi\ndone\nexec /usr/bin/git "$@"\n',
        )
        make_executable(
            stub_bin / "cmake",
            '#!/bin/sh\nif [ "$1" = "--version" ]; then echo "cmake version 3.28.0"; exit 0; fi\n'
            'echo "simulated cmake failure" >&2\nexit 42\n',
        )

        env = dict(os.environ)
        env["PATH"] = f"{stub_bin}:{env['PATH']}"
        env["VPP_HOST_STAGE_DIR"] = str(stage_dir)
        env["PRODUCT_ARTIFACT_DIR"] = str(artifact_dir)
        env["SAKAMOTO_PRODUCT_BUILD_CACHE_DIR"] = str(isolated_cache)

        try:
            res = subprocess.run(
                ["bash", str(ROOT / "tools/product/build-host-artifact.sh")],
                cwd=str(ROOT),
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertNotEqual(res.returncode, 0, "expected build failure with stubbed cmake")
            self.assertIn(
                "simulated cmake failure",
                res.stderr,
                f"build did not reach cmake stage! stderr={res.stderr}",
            )
            self.assertTrue(
                artifact_dir.is_dir(),
                "failed build destroyed existing valid artifact_root!",
            )
            self.assertEqual(
                sentinel.read_text(encoding="utf-8"),
                "known-good-host-artifact\n",
                "failed build mutated existing valid artifact_root contents!",
            )
            leftover_staging = list(build_output.glob(f".{artifact_name}.staging.*"))
            self.assertEqual(
                leftover_staging,
                [],
                f"leftover staging directories found: {leftover_staging}",
            )
        finally:
            shutil.rmtree(artifact_dir, ignore_errors=True)
            shutil.rmtree(isolated_cache, ignore_errors=True)
            lock = build_output / f".{artifact_name}.lock"
            if lock.exists():
                lock.unlink()

    def test_host_artifact_nested_nonexistent_parent_creates_lock_parent(self):
        build_output = ROOT / "build-output"
        build_output.mkdir(parents=True, exist_ok=True)
        nested_root = build_output / f".s359-nested-parent-{os.getpid()}"
        artifact_dir = nested_root / "sub/product-vpp-host"
        isolated_cache = build_output / f".s359-nested-cache-{os.getpid()}"
        expected_rev = (ROOT / "src/product/vpp/pinned-vpp-revision.txt").read_text().strip()
        props = dict(
            line.split("=", 1)
            for line in (ROOT / "src/product/vpp/product-vpp-artifact.properties").read_text().splitlines()
            if "=" in line and not line.startswith("#")
        )
        stage_dir = self.tmp_path / "nested-stage"
        vpp_src = stage_dir / "source"
        vpp_prefix = vpp_src / "build-root/install-vpp-native/vpp"
        (vpp_src / ".git").mkdir(parents=True)
        (vpp_src / "src/tools/vppapigen").mkdir(parents=True)
        make_executable(vpp_src / "src/tools/vppapigen/vppapigen", "#!/bin/sh\nexit 0\n")
        (vpp_src / "src/vpp-api/vapi").mkdir(parents=True)
        (vpp_src / "src/vpp-api/vapi/vapi.c").write_text("/* fake */\n")
        (vpp_src / "src/vpp-api/vapi/vapi_c_gen.py").write_text("#!/usr/bin/env python3\n")
        (vpp_src / "src/vpp-api/vapi/vapi_cpp_gen.py").write_text("#!/usr/bin/env python3\n")
        (vpp_prefix / "bin").mkdir(parents=True)
        (vpp_prefix / "lib").mkdir(parents=True)
        (vpp_prefix / "include").mkdir(parents=True)
        make_executable(vpp_prefix / "bin/vpp", "#!/bin/sh\nexit 0\n")
        for lib in ("libvlib.so", "libvppinfra.so", "libvlibmemoryclient.so", "libsvm.so", "libvapiclient.so"):
            (vpp_prefix / "lib" / lib).write_bytes(b"ELF")
        rc_proc = run_bash(
            f'''cd "{vpp_prefix}"
while IFS= read -r path; do
  if [[ -L "$path" ]]; then
    printf 'link %s %s\n' "$path" "$(readlink -- "$path")"
  else
    printf 'file %s %s\n' "$path" "$(sha256sum -- "$path" | awk '{{print $1}}')"
  fi
done < <(find . -type f -o -type l | LC_ALL=C sort) | sha256sum | awk '{{print $1}}' ''',
            check=True,
        )
        runtime_closure = rc_proc.stdout.strip()
        empty_diff_sha = hashlib.sha256(b"").hexdigest()
        (stage_dir / ".sakamoto-product-vpp-stage").write_text("sakamoto-product-vpp-stage-v1\n")
        (stage_dir / "host-vpp-stage.properties").write_text(
            "\n".join(
                [
                    f"vpp.base.revision={expected_rev}",
                    "vpp.stage.profile=host",
                    f"vpp.core.patch.count={props['vpp.core.patch.count']}",
                    f"vpp.core.patch.sha256={props['vpp.core.patch.sha256']}",
                    f"vpp.runtime.closure.sha256={runtime_closure}",
                    f"vpp.source.closure.sha256={empty_diff_sha}",
                    f"vpp.source.tree.sha256={empty_diff_sha}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        stub_bin = self.tmp_path / "nested-stub-bin"
        make_executable(
            stub_bin / "cmake",
            '#!/bin/sh\nif [ "$1" = "--version" ]; then echo "cmake version 3.28.0"; exit 0; fi\n'
            'echo "reached cmake after lock parent mkdir" >&2\nexit 43\n',
        )
        make_executable(
            stub_bin / "git",
            f'#!/bin/sh\nfor arg in "$@"; do\n'
            f'  if [ "$arg" = "HEAD" ]; then\n'
            f'    case "$*" in *rev-parse*) echo "{expected_rev}"; exit 0;; *diff*) exit 0;; esac\n'
            f'  fi\ndone\nexec /usr/bin/git "$@"\n',
        )
        env = dict(os.environ)
        env["PATH"] = f"{stub_bin}:{env['PATH']}"
        env["VPP_HOST_STAGE_DIR"] = str(stage_dir)
        env["PRODUCT_ARTIFACT_DIR"] = str(artifact_dir)
        env["SAKAMOTO_PRODUCT_BUILD_CACHE_DIR"] = str(isolated_cache)
        try:
            res = subprocess.run(
                ["bash", str(ROOT / "tools/product/build-host-artifact.sh")],
                cwd=str(ROOT),
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("reached cmake after lock parent mkdir", res.stderr)
            self.assertTrue((nested_root / "sub").is_dir())
        finally:
            shutil.rmtree(nested_root, ignore_errors=True)
            shutil.rmtree(isolated_cache, ignore_errors=True)

    def test_offline_cargo_locked_and_v2_cache_wiring_in_entrypoints(self):
        build_host = (ROOT / "tools/product/build-host-artifact.sh").read_text()
        build_apk = (ROOT / "app/android-runtime/scripts/build-debug-apk.sh").read_text()
        build_stage = (ROOT / "src/product/vpp/android/build-stage.sh").read_text()
        stage_nsh = (ROOT / "app/android-runtime/scripts/stage-nsh-java.py").read_text()

        # Portable toolchain sourced in core entrypoints.
        for label, content in (
            ("build-host-artifact.sh", build_host),
            ("build-debug-apk.sh", build_apk),
            ("build-stage.sh", build_stage),
        ):
            self.assertIn("toolchain-env.sh", content, f"{label} missing toolchain-env.sh")
            self.assertIn("build-cache.sh", content, f"{label} missing build-cache.sh")
            self.assertIn("product_configure_ccache", content, f"{label} missing ccache wiring")

        # Named v2 slots wired.
        self.assertIn("host/vpp-native", build_host)
        self.assertIn("cargo/host", build_host)
        self.assertIn("android/arm64-production", build_apk)
        self.assertIn("android/arm64-debug-fault-hooks", build_apk)
        self.assertIn("apk/bytecode", build_apk)
        self.assertIn("cargo/android-arm64", build_apk)
        self.assertIn("android/vpp-stage", build_stage)

        # Deterministic NSH Java staging (no mktemp apk_build_dir/nsh-java).
        self.assertNotIn('nsh_java_stage="$apk_build_dir/nsh-java"', build_apk)
        self.assertIn('nsh_java_stage="$PRODUCT_BUILD_CACHE_DIR/nsh-java"', build_apk)
        self.assertIn("nshGitRev=", build_apk)

        # Every offline cargo build/metadata enforces --locked.
        self.assertIn("--locked", build_host)
        self.assertIn("--locked", build_apk)
        self.assertIn("--locked", stage_nsh)


def group_tests(group):
    exclusive = (
        IncrementalBuildAndAtomicPublishTest
        .test_build_rs_rerun_if_changed_triggers_rebuild_on_private_header_touch
    )
    cases = (ToolchainResolverTest, TwoTierBuildCacheV2Test, IncrementalBuildAndAtomicPublishTest)
    for case in cases:
        for name in unittest.defaultTestLoader.getTestCaseNames(case):
            test_group = "exclusive" if getattr(case, name) is exclusive else "parallel"
            if test_group == group:
                yield f"{case.__name__}.{name}"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    parser.add_argument("--group", choices=("parallel", "exclusive"))
    args, remaining = parser.parse_known_args()
    if args.group:
        if any(not arg.startswith("-") for arg in remaining):
            parser.error("--group cannot be combined with individual test names")
        remaining.extend(group_tests(args.group))
    unittest.main(argv=[sys.argv[0], *remaining])
