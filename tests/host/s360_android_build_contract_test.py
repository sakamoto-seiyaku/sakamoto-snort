#!/usr/bin/env python3
"""Exercise Android stage admission and cache inputs without constructing an APK."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = Path("app/android-runtime/scripts")
TOOLS = Path("tools/product")
ENTRY = SCRIPTS / "build-debug-apk.sh"
MODULES = sorted((ROOT / SCRIPTS / "lib").glob("*.sh"))
HELPERS = [
    SCRIPTS / "merge-debug-manifest.py", SCRIPTS / "stage-nsh-java.py",
    TOOLS / "toolchain-env.sh", TOOLS / "build-cache.sh", TOOLS / "build-cache.py",
    TOOLS / "ninja_cmd_audit.py", TOOLS / "apk-bytecode-cache.py",
    TOOLS / "output_storage.py", TOOLS / "hev-notices.py",
    TOOLS / "build-svi-ffi.sh",
]


VPP = (
    "libvpp_runtime.so", "libsvm.so", "libvapiclient.so", "libvlib.so",
    "libvlibapi.so", "libvlibmemory.so", "libvlibmemoryclient.so",
    "libvnet.so", "libvppinfra.so",
)
DELIVERY = (*VPP, "libsakamoto_product_core.so", "libsakamoto_runtime_control.so",
            "libnsh.so", "libproduct_core_plugin.so")


class AndroidStageContract(unittest.TestCase):
    # Exercise the actual publisher and APK preflight. The payloads only need
    # bytes and the plugin's API markers; ELF architecture is a separate check.
    SETUP = r"""
        ANDROID_RUNTIME_BUILD_VARIANT=$3
        source "$1"
        product_stage=$2
        native_dir="$product_stage/lib/arm64-v8a"
        declare -A native_digests=()
        android_api=31
        expected_revision=$(tr -d '[:space:]' < "$pin_file")
    """

    def stage_command(self, command, variant="release-candidate", *args):
        return subprocess.run(
            ["bash", "-euo", "pipefail", "-c", self.SETUP + command,
             "stage", ROOT / ENTRY, self.stage, variant, *args],
            capture_output=True, text=True, timeout=15,
        )

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="android stage ")
        self.addCleanup(tmp.cleanup)
        self.stage = Path(tmp.name)
        self.native = self.stage / "lib/arm64-v8a"
        self.native.mkdir(parents=True)
        self.manifest = self.stage / "product-stage.properties"
        for name in DELIVERY:
            (self.native / name).write_bytes(name.encode())
        closure = "".join(hashlib.sha256(name.encode()).hexdigest() + "\n" for name in VPP)
        result = self.stage_command(r"""
            nsh_git_rev=$(nsh_java_revision)
            product_stage_candidate=$product_stage
            echo sakamoto-android-product-stage/v1 >"$product_stage/.sakamoto-android-product-stage"
            product_artifact_id=$(strict_manifest_value "$product_source_manifest" artifact.id)
            product_api_identity=$(strict_manifest_value "$product_source_manifest" product.api.identity)
            product_abi_version=$(strict_manifest_value "$product_source_manifest" product.abi.version)
            product_api_version=$(strict_manifest_value "$product_source_manifest" product.api.version)
            printf '%s\n"vl_api_version": "0x%s"\n' "$product_api_identity" "${product_api_identity##*@}" \
                >"$native_dir/$plugin_name"
            vpp_profile=android-api31-arm64
            vpp_patch_series_count=$expected_vpp_patch_series_count
            vpp_patch_series_sha256=$expected_vpp_patch_series_sha256
            vpp_core_patch_series_count=$expected_vpp_core_patch_series_count
            vpp_core_patch_series_sha256=$expected_vpp_core_patch_series_sha256
            vpp_runtime_payload_bytes=1000
            measure_native_digests
            vpp_binary_sha256=${native_digests[libvpp_runtime.so]}
            vpp_runtime_closure_sha256=$4
            write_product_manifest
        """, "release-candidate", hashlib.sha256(closure.encode()).hexdigest())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.original = self.manifest.read_text()
        result = self.stage_command("validate_apk_stage")
        self.assertEqual(result.returncode, 0, result.stderr)

    def rejected(self, reason, variant="release-candidate"):
        result = self.stage_command("validate_apk_stage", variant)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(reason, result.stderr)

    def test_release_identity_and_unique_hooks(self):
        final = self.stage_command("validate_apk_stage", "final-release")
        self.assertEqual(final.returncode, 0, final.stderr)
        self.rejected("testFaultHooks", "debug")

    def test_android_pgo_manifest_metadata(self):
        self.assertIn("androidPgoMode=OFF\n", self.original)
        self.assertIn("androidPgoProfdataSha256=none\n", self.original)
        self.assertIn("pgo.mode=OFF\n", self.original)
        self.assertIn("pgo.profdata.sha256=none\n", self.original)
        self.manifest.write_text(self.original.replace("pgo.mode=OFF", "pgo.mode=USE", 1))
        self.rejected("pgo.mode")
        self.manifest.write_text(self.original)
        profdata = self.stage / "sample.profdata"
        profdata.write_bytes(b"sakamoto-pgo-test-profile-v3")
        expected_sha = hashlib.sha256(profdata.read_bytes()).hexdigest()
        env = dict(os.environ)
        env["SAKAMOTO_ANDROID_PGO_MODE"] = "USE"
        env["SAKAMOTO_ANDROID_PGO_PROFDATA"] = str(profdata)
        res = subprocess.run(
            ["bash", "-euo", "pipefail", "-c",
             self.SETUP + """
                nsh_git_rev=$(nsh_java_revision)
                product_stage_candidate=$product_stage
                product_artifact_id=$(strict_manifest_value "$product_source_manifest" artifact.id)
                product_api_identity=$(strict_manifest_value "$product_source_manifest" product.api.identity)
                product_abi_version=$(strict_manifest_value "$product_source_manifest" product.abi.version)
                product_api_version=$(strict_manifest_value "$product_source_manifest" product.api.version)
                vpp_profile=android-api31-arm64
                vpp_patch_series_count=$expected_vpp_patch_series_count
                vpp_patch_series_sha256=$expected_vpp_patch_series_sha256
                vpp_core_patch_series_count=$expected_vpp_core_patch_series_count
                vpp_core_patch_series_sha256=$expected_vpp_core_patch_series_sha256
                vpp_runtime_payload_bytes=1000
                measure_native_digests
                vpp_binary_sha256=${native_digests[libvpp_runtime.so]}
                vpp_runtime_closure_sha256=$4
                write_product_manifest
                validate_apk_stage
             """,
             "stage", ROOT / ENTRY, self.stage, "release-candidate",
             hashlib.sha256("".join(hashlib.sha256(n.encode()).hexdigest() + "\n" for n in VPP).encode()).hexdigest()],
            capture_output=True, text=True, timeout=15, env=env,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        updated = self.manifest.read_text()
        self.assertIn("pgo.mode=USE\n", updated)
        self.assertIn(f"pgo.profdata.sha256={expected_sha}\n", updated)
        self.assertIn("androidPgoMode=USE\n", updated)
        self.assertIn(f"androidPgoProfdataSha256={expected_sha}\n", updated)
        self.manifest.write_text(self.original.replace("nativeVariant=release", "nativeVariant=debug"))
        self.rejected("nativeVariant")
        for replacement in ("", "testFaultHooks=ON\n", "testFaultHooks=OFF\ntestFaultHooks=ON\n",
                            "testFaultHooks=OFF\ntestFaultHooks=OFF\n"):
            with self.subTest(hooks=replacement):
                self.manifest.write_text(self.original.replace("testFaultHooks=OFF\n", replacement))
                self.rejected("testFaultHooks")

    def test_all_delivered_digests_and_mixed_stage(self):
        for name in DELIVERY:
            with self.subTest(library=name):
                path = self.native / name
                content = path.read_bytes()
                key = "nativeSha256." + name
                self.assertIn(f"{key}={hashlib.sha256(content).hexdigest()}\n", self.original)
                try:
                    path.write_bytes(content + b" another generation")
                    self.rejected("product_artifact_hash_mismatch: " + key)
                finally:
                    path.write_bytes(content)
        (self.native / "libnsh.so").unlink()
        self.rejected("missing or not a regular file: libnsh.so")

    def test_missing_or_changed_digest(self):
        key = "nativeSha256.libsakamoto_product_core.so"
        entry = next(line for line in self.original.splitlines(True) if line.startswith(key + "="))
        for replacement in ("", key + "=" + "0" * 64 + "\n", entry * 2):
            with self.subTest(digest=replacement):
                self.manifest.write_text(self.original.replace(entry, replacement))
                self.rejected(key)

    def test_nsh_java_revision_must_match_native_stage(self):
        entry = next(line for line in self.original.splitlines() if line.startswith("nshGitRev="))
        self.manifest.write_text(self.original.replace(entry, "nshGitRev=" + "0" * 40))
        self.rejected("nshGitRev")

    def test_symlink_boundaries(self):
        link = self.stage / "link"
        for target, reason in (("/tmp", "absolute"), ("missing", "dangling"), ("..", "escapes")):
            with self.subTest(target=target):
                link.symlink_to(target)
                self.rejected(reason)
                link.unlink()


class AndroidBuildContract(unittest.TestCase):
    def test_pipeline_invalidation(self):
        with tempfile.TemporaryDirectory(prefix="android cache ") as tmp:
            root = Path(tmp)
            modules = [path.relative_to(ROOT) for path in MODULES]
            self.assertTrue(modules)
            for path in [ENTRY, *modules, *HELPERS]:
                (root / path.parent).mkdir(exist_ok=True, parents=True)
                shutil.copyfile(ROOT / path, root / path)

            # Exercise discovery as well as today's explicit B09 input list.
            future = SCRIPTS / "lib/extra.sh"
            (root / future).write_text("extra() { :; }\n")
            scripts = [ENTRY, *modules, future]
            cache = root / "bytecode/debug"
            for name in ("classes/A.class", "dex/classes.dex"):
                path = cache / name
                path.parent.mkdir(parents=True)
                path.write_bytes(b"fixture")
            for source in ("nsh-java", "main/java", "debug/java"):
                (root / source).mkdir(parents=True)
                (root / source / "A.java").write_text("class A {}\n")
            (root / "lib").mkdir()
            (root / "lib/modules").write_bytes(b"jdk fixture")

            # Stable stand-ins for compiler binaries; only --version is queried.
            args = subprocess.check_output([
                "bash", "-euc", r"""
                repo_root=$1
                source "$repo_root/app/android-runtime/scripts/lib/inputs.sh"
                java_bin=$2 javac_bin=$2 JDK_JIMAGE_BIN=$2 JDK_JAR_BIN=$2
                d8_command=("$2")
                d8_identity=$2 android_jar=$2 java_home=$1 android_api=31
                PRODUCT_BUILD_CACHE_DIR=$1 source_sets=$1 variant_source_set=debug
                nsh_java_stage=$1/nsh-java
                prepare_bytecode_cache_command
                printf '%s\0' "${bytecode_state_command[@]}"
                """, "cache-args", root, sys.executable,
            ], text=True).split("\0")[:-1]
            self.assertEqual(args[args.index("--pipeline") + 1], str(root / ENTRY))
            hashed = {Path(value.split("=", 1)[1]) for flag, value in zip(args, args[1:])
                      if flag == "--file-hash"}
            for path in scripts + HELPERS:
                self.assertIn(root / path, hashed)

            def native_digest():
                return subprocess.check_output([
                    "bash", "-euo", "pipefail", "-c",
                    'repo_root=$1; source "$2"; native_pipeline_digest',
                    "digest", root, root / SCRIPTS / "lib/inputs.sh",
                ], text=True).strip()

            def check(expected):
                result = subprocess.run([*args, "check"], capture_output=True, text=True)
                self.assertEqual(result.stderr, "")
                self.assertEqual(result.returncode, expected)

            state = cache / "bytecode-state.json"

            def record():
                subprocess.run([*args, "record"], check=True)
                return json.loads(state.read_text())["inputs"]

            baseline = record()
            saved_state = state.read_bytes()
            native = native_digest()
            check(0)
            for path in scripts + HELPERS:
                with self.subTest(script=path):
                    target = root / path
                    original = target.read_bytes()
                    try:
                        target.write_bytes(original + b"\n# cache invalidation\n")
                        check(1)
                        key = f"file:{path.name}"
                        self.assertNotEqual(record()[key], baseline[key])
                        if path in scripts or path in (TOOLS / "ninja_cmd_audit.py", TOOLS / "build-svi-ffi.sh"):
                            self.assertNotEqual(native_digest(), native)
                    finally:
                        target.write_bytes(original)
                        state.write_bytes(saved_state)
            check(0)
            self.assertEqual(native_digest(), native)


if __name__ == "__main__":
    unittest.main()
