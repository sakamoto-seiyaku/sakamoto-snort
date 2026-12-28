#!/usr/bin/env python3
"""Contract tests for SAKAMOTO-340 release documentation and bundle stager."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[2]
DOCS_RELEASE_DIR = ROOT / "docs" / "release"
STAGER_SCRIPT = ROOT / "tools" / "product" / "stage-v1-release-bundle.py"
BUILD_DEB_SCRIPT = ROOT / "packaging" / "deb" / "build-deb.sh"

RELEASE_DOCS = (
    "README.md",
    "INSTALL_AND_QUICKSTART.zh-CN.md",
    "INSTALL_AND_QUICKSTART.en.md",
    "RELEASE_NOTES_v0.1.0-preview.md",
    "FEEDBACK_AND_DIAGNOSTICS.md",
)

FORBIDDEN_TERMS = (
    "Snort C++",
    "Tauri",
    "WebView",
    "sucre-snortd",
    "VPN/root mode",
    "IPRULES",
    "DomainPolicy",
    "DomainRules",
    "ActivityAccumulator",
    "Debug Stream",
    "play.google.com",
    "f-droid.org",
    "snapcraft.io",
    "flathub.org",
)


def strip_fenced_code(text: str) -> str:
    return re.sub(r"```.*?```", "", text, flags=re.S)


def run_stager(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(STAGER_SCRIPT), *args],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )


class ReleaseDocsContractTest(unittest.TestCase):
    def test_release_docs_exist_and_docs_readme_links_release_dir(self) -> None:
        docs_readme = (ROOT / "docs" / "README.md").read_text(encoding="utf-8")
        self.assertIn("(release/README.md)", docs_readme)

        for filename in RELEASE_DOCS:
            path = DOCS_RELEASE_DIR / filename
            with self.subTest(doc=filename):
                self.assertTrue(path.is_file(), f"missing release doc: {path}")
                self.assertGreater(path.stat().st_size, 200)

    def test_all_relative_markdown_links_resolve_inside_repo(self) -> None:
        targets = [ROOT / "docs" / "README.md"] + [DOCS_RELEASE_DIR / name for name in RELEASE_DOCS]
        checked = 0
        for path in targets:
            text = strip_fenced_code(path.read_text(encoding="utf-8"))
            for raw_target in re.findall(r"\[[^\]\n]+\]\(([^)\s]+)\)", text):
                parsed = urlsplit(raw_target)
                if parsed.scheme or parsed.netloc or not parsed.path:
                    continue
                checked += 1
                destination = (path.parent / unquote(parsed.path)).resolve()
                with self.subTest(source=str(path.relative_to(ROOT)), target=raw_target):
                    self.assertTrue(destination.is_relative_to(ROOT), "link escapes repo")
                    self.assertTrue(destination.exists(), "broken local link")
        self.assertGreater(checked, 15, "unexpectedly few relative links scanned")

    def test_zero_forbidden_legacy_terms_or_store_links(self) -> None:
        for filename in RELEASE_DOCS:
            content = (DOCS_RELEASE_DIR / filename).read_text(encoding="utf-8")
            for term in FORBIDDEN_TERMS:
                with self.subTest(doc=filename, forbidden=term):
                    self.assertIsNone(
                        re.search(re.escape(term), content, flags=re.IGNORECASE),
                        f"forbidden term {term!r} found in {filename}",
                    )

    def test_bilingual_quickstart_covers_required_topics(self) -> None:
        zh_text = (DOCS_RELEASE_DIR / "INSTALL_AND_QUICKSTART.zh-CN.md").read_text(encoding="utf-8")
        en_text = (DOCS_RELEASE_DIR / "INSTALL_AND_QUICKSTART.en.md").read_text(encoding="utf-8")

        shared_markers = (
            "arm64-v8a",
            "VpnService",
            "KernelSU",
            "Debian 13",
            "Ubuntu 26.04 LTS",
            "libc6 >= 2.39",
            "libc6 >= 2.43",
            "SAKAMOTO_ALLOWED_UIDS",
            "sakamoto-control.service",
            "sakamoto-ui-linux",
            "sakamoto-standard-v1",
            "Network Gate",
            "SQLite",
            "sakamoto-config-v1",
            "health.ping",
            "am stopservice com.sakamoto.snort.androidruntime/.RuntimeService",
            "SAKAMOTO_PRODUCT_OUTPUT",
            "SAKAMOTO_PRODUCT_INPUT",
            "/usr/libexec/sakamoto/sakamoto-vpp-stop --cleanup-only",
            "apt remove",
            "apt purge",
            "ADR-0004",
            "Domain-IP Association",
            "SAKAMOTO-333",
            "SHA256SUMS",
        )
        for marker in shared_markers:
            with self.subTest(lang="zh-CN", marker=marker):
                self.assertIn(marker, zh_text)
            with self.subTest(lang="en", marker=marker):
                self.assertIn(marker, en_text)

        # Ensure genuine Chinese and English coverage (not duplicate copies).
        self.assertIn("原地覆盖升级", zh_text)
        self.assertIn("切勿先卸载", zh_text)
        self.assertIn("零云端账号", zh_text)
        self.assertIn("In-Place Upgrade", en_text)
        self.assertIn("Never uninstall before upgrading", en_text)
        self.assertIn("Zero Cloud Accounts", en_text)

    def test_release_notes_and_feedback_docs_cover_required_sections(self) -> None:
        notes = (DOCS_RELEASE_DIR / "RELEASE_NOTES_v0.1.0-preview.md").read_text(encoding="utf-8")
        for marker in (
            "## 中文发布说明",
            "## English Release Notes",
            "VPP Packet Runtime",
            "sakamoto-firewall_0.1.0-preview_android_arm64-rc.apk",
            "sakamoto-firewall_0.1.0~preview+debian13_amd64.deb",
            "sakamoto-firewall_0.1.0~preview+ubuntu2604_amd64.deb",
            "8b00b4c2c97e4aa3e7718dfe45d3a74cb315f12c4be087064beb5a33a441563f",
            "bd028a71aab62d7f10ac28cc0b8f6a27ba777706b555fd40861cad3d4a8fb849",
            "85a9ed0ac66aeafe23922e9d2d36d0ce7d09363571ebf6c4b02093354afe1146",
            "sakamoto-config-v2",
            "Resource Scope",
            "ECH",
            "16 KiB",
            "PGO",
            "sha256sum -c SHA256SUMS",
            "apksigner verify",
        ):
            with self.subTest(doc="RELEASE_NOTES", marker=marker):
                self.assertIn(marker, notes)
        self.assertNotIn("待联调产物落地回填", notes)
        self.assertNotIn("backfilled upon joint build", notes)

        feedback = (DOCS_RELEASE_DIR / "FEEDBACK_AND_DIAGNOSTICS.md").read_text(encoding="utf-8")
        for marker in (
            "health.ping",
            "sakamoto-config-v1",
            "dumpsys activity services com.sakamoto.snort.androidruntime",
            "release-symbols/libproduct_core_plugin.so",
            "systemctl status sakamoto-control.service",
            "journalctl -u sakamoto-control.service -n 200 --no-pager",
            "[UX / Understanding]",
            "[Bug / Misblock]",
            "[Feature Request]",
            "SAKAMOTO-341",
            "隐私脱敏核查清单",
            "Privacy Scrubbing Checklist",
        ):
            with self.subTest(doc="FEEDBACK", marker=marker):
                self.assertIn(marker, feedback)


class ReleaseBundleStagerContractTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="s340-bundle-test-")
        self.tmp = Path(self._tmpdir.name)
        self.inputs = self.tmp / "inputs"
        self.inputs.mkdir()
        self.rc_apk = self.inputs / "sakamoto-runtime-release-candidate.apk"
        self.final_apk = self.inputs / "sakamoto-runtime-release.apk"
        self.deb13 = self.inputs / "sakamoto-firewall_0.1.0~preview+debian13_amd64.deb"
        self.deb2604 = self.inputs / "sakamoto-firewall_0.1.0~preview+ubuntu2604_amd64.deb"

        self.rc_apk.write_bytes(b"PK\x03\x04synthetic-android-rc-apk-payload\n")
        self.final_apk.write_bytes(b"PK\x03\x04synthetic-android-final-apk-payload\n")
        self.deb13.write_bytes(b"!<arch>\nsynthetic-debian13-deb-payload\n")
        self.deb2604.write_bytes(b"!<arch>\nsynthetic-ubuntu2604-deb-payload\n")

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_stage_and_verify_positive_and_sha256sum_compat(self) -> None:
        out_dir = self.tmp / "bundle-rc"
        res = run_stager(
            [
                "--android-rc-apk",
                str(self.rc_apk),
                "--debian13-deb",
                str(self.deb13),
                "--ubuntu2604-deb",
                str(self.deb2604),
                "--docs-dir",
                str(DOCS_RELEASE_DIR),
                "--output-dir",
                str(out_dir),
            ]
        )
        self.assertEqual(res.returncode, 0, f"staging failed: {res.stderr}")
        self.assertIn("STAGED_AND_VERIFIED", res.stdout)

        expected_installers = (
            "sakamoto-firewall_0.1.0-preview_android_arm64-rc.apk",
            "sakamoto-firewall_0.1.0~preview+debian13_amd64.deb",
            "sakamoto-firewall_0.1.0~preview+ubuntu2604_amd64.deb",
        )
        for name in expected_installers:
            self.assertTrue((out_dir / name).is_file(), f"missing staged installer {name}")
        for doc in RELEASE_DOCS:
            self.assertTrue((out_dir / "docs" / doc).is_file(), f"missing staged doc {doc}")

        manifest = json.loads((out_dir / "release-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema"], "sakamoto-release-bundle-v1")
        self.assertEqual(manifest["version"], "0.1.0-preview")
        self.assertEqual(len(manifest["installers"]), 3)
        self.assertEqual(len(manifest["docs"]), len(RELEASE_DOCS))

        verify = run_stager(["--output-dir", str(out_dir), "--verify-only"])
        self.assertEqual(verify.returncode, 0, f"--verify-only failed: {verify.stderr}")
        self.assertIn("VERIFIED", verify.stdout)

        sha_check = subprocess.run(
            ["sha256sum", "-c", "SHA256SUMS"],
            cwd=out_dir,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(sha_check.returncode, 0, f"sha256sum -c failed: {sha_check.stderr}")

    def test_stage_with_optional_final_apk(self) -> None:
        out_dir = self.tmp / "bundle-final"
        res = run_stager(
            [
                "--android-rc-apk",
                str(self.rc_apk),
                "--android-final-apk",
                str(self.final_apk),
                "--debian13-deb",
                str(self.deb13),
                "--ubuntu2604-deb",
                str(self.deb2604),
                "--docs-dir",
                str(DOCS_RELEASE_DIR),
                "--output-dir",
                str(out_dir),
            ]
        )
        self.assertEqual(res.returncode, 0, f"staging with final apk failed: {res.stderr}")
        self.assertTrue(
            (out_dir / "sakamoto-firewall_0.1.0-preview_android_arm64-release.apk").is_file()
        )
        verify = run_stager(["--output-dir", str(out_dir), "--verify-only"])
        self.assertEqual(verify.returncode, 0, verify.stderr)

    def test_verify_only_fails_closed_on_tampered_deb_and_apk_and_missing_doc(self) -> None:
        base_out = self.tmp / "bundle-base"
        res = run_stager(
            [
                "--android-rc-apk",
                str(self.rc_apk),
                "--debian13-deb",
                str(self.deb13),
                "--ubuntu2604-deb",
                str(self.deb2604),
                "--docs-dir",
                str(DOCS_RELEASE_DIR),
                "--output-dir",
                str(base_out),
            ]
        )
        self.assertEqual(res.returncode, 0, res.stderr)

        # Case 1: 1-byte tamper in staged .deb
        tampered_deb_dir = self.tmp / "tampered-deb"
        shutil.copytree(base_out, tampered_deb_dir)
        deb_file = tampered_deb_dir / "sakamoto-firewall_0.1.0~preview+debian13_amd64.deb"
        raw = bytearray(deb_file.read_bytes())
        raw[-1] ^= 0x01
        deb_file.write_bytes(bytes(raw))
        v1 = run_stager(["--output-dir", str(tampered_deb_dir), "--verify-only"])
        self.assertNotEqual(v1.returncode, 0, "tampered .deb must fail closed")
        self.assertIn("SHA-256 mismatch", v1.stderr)

        # Case 2: 1-byte tamper in staged .apk
        tampered_apk_dir = self.tmp / "tampered-apk"
        shutil.copytree(base_out, tampered_apk_dir)
        apk_file = tampered_apk_dir / "sakamoto-firewall_0.1.0-preview_android_arm64-rc.apk"
        raw = bytearray(apk_file.read_bytes())
        raw[0] ^= 0xFF
        apk_file.write_bytes(bytes(raw))
        v2 = run_stager(["--output-dir", str(tampered_apk_dir), "--verify-only"])
        self.assertNotEqual(v2.returncode, 0, "tampered .apk must fail closed")
        self.assertIn("SHA-256 mismatch", v2.stderr)

        # Case 3: missing required staged doc
        missing_doc_dir = self.tmp / "missing-doc"
        shutil.copytree(base_out, missing_doc_dir)
        (missing_doc_dir / "docs" / "FEEDBACK_AND_DIAGNOSTICS.md").unlink()
        v3 = run_stager(["--output-dir", str(missing_doc_dir), "--verify-only"])
        self.assertNotEqual(v3.returncode, 0, "missing staged doc must fail closed")
        self.assertIn("missing staged doc", v3.stderr)

    def test_verify_only_fails_closed_on_extra_files_symlinks_mismatch_and_traversal(self) -> None:
        base_out = self.tmp / "bundle-strict-base"
        res = run_stager(
            [
                "--android-rc-apk",
                str(self.rc_apk),
                "--debian13-deb",
                str(self.deb13),
                "--ubuntu2604-deb",
                str(self.deb2604),
                "--docs-dir",
                str(DOCS_RELEASE_DIR),
                "--output-dir",
                str(base_out),
            ]
        )
        self.assertEqual(res.returncode, 0, res.stderr)

        # Case 1: extra untracked non-installer file in bundle root
        extra_root = self.tmp / "extra-root-file"
        shutil.copytree(base_out, extra_root)
        (extra_root / "extra-untracked.txt").write_text("rogue\n", encoding="utf-8")
        v1 = run_stager(["--output-dir", str(extra_root), "--verify-only"])
        self.assertNotEqual(v1.returncode, 0, "extra root file must fail closed")
        self.assertIn("untracked files", v1.stderr)

        # Case 2: extra untracked file in docs/
        extra_doc = self.tmp / "extra-docs-file"
        shutil.copytree(base_out, extra_doc)
        (extra_doc / "docs" / "EXTRA.md").write_text("# rogue\n", encoding="utf-8")
        v2 = run_stager(["--output-dir", str(extra_doc), "--verify-only"])
        self.assertNotEqual(v2.returncode, 0, "extra docs file must fail closed")
        self.assertIn("untracked files", v2.stderr)

        # Case 3: unexpected subdirectory inside bundle
        extra_subdir = self.tmp / "extra-subdir"
        shutil.copytree(base_out, extra_subdir)
        (extra_subdir / "rogue-dir").mkdir()
        v3 = run_stager(["--output-dir", str(extra_subdir), "--verify-only"])
        self.assertNotEqual(v3.returncode, 0, "unexpected subdir must fail closed")
        self.assertIn("unexpected subdirectory", v3.stderr)

        # Case 4: dangling symlink in bundle root
        dangling_link = self.tmp / "dangling-symlink"
        shutil.copytree(base_out, dangling_link)
        (dangling_link / "rogue.apk").symlink_to("/nonexistent/evil.apk")
        v4 = run_stager(["--output-dir", str(dangling_link), "--verify-only"])
        self.assertNotEqual(v4.returncode, 0, "dangling symlink must fail closed")
        self.assertIn("symlink not allowed", v4.stderr)

        # Case 5: release-manifest.json and SHA256SUMS replaced by external symlinks
        outside_dir = self.tmp / "outside-meta"
        outside_dir.mkdir()
        ext_manifest = outside_dir / "release-manifest.json"
        ext_sums = outside_dir / "SHA256SUMS"
        shutil.copy2(base_out / "release-manifest.json", ext_manifest)
        shutil.copy2(base_out / "SHA256SUMS", ext_sums)
        sym_meta = self.tmp / "symlink-meta"
        shutil.copytree(base_out, sym_meta)
        (sym_meta / "release-manifest.json").unlink()
        (sym_meta / "release-manifest.json").symlink_to(ext_manifest)
        v5 = run_stager(["--output-dir", str(sym_meta), "--verify-only"])
        self.assertNotEqual(v5.returncode, 0, "symlinked manifest must fail closed")
        self.assertIn("symlink not allowed", v5.stderr)

        sym_sums = self.tmp / "symlink-sums"
        shutil.copytree(base_out, sym_sums)
        (sym_sums / "SHA256SUMS").unlink()
        (sym_sums / "SHA256SUMS").symlink_to(ext_sums)
        v5b = run_stager(["--output-dir", str(sym_sums), "--verify-only"])
        self.assertNotEqual(v5b.returncode, 0, "symlinked SHA256SUMS must fail closed")
        self.assertIn("symlink not allowed", v5b.stderr)

        # Case 6: symlinked docs/ parent directory
        ext_docs = self.tmp / "outside-docs"
        shutil.copytree(base_out / "docs", ext_docs)
        sym_docs = self.tmp / "symlink-docs"
        shutil.copytree(base_out, sym_docs)
        shutil.rmtree(sym_docs / "docs")
        (sym_docs / "docs").symlink_to(ext_docs)
        v6 = run_stager(["--output-dir", str(sym_docs), "--verify-only"])
        self.assertNotEqual(v6.returncode, 0, "symlinked docs/ dir must fail closed")
        self.assertIn("symlink not allowed", v6.stderr)

        # Case 7: SHA256SUMS vs release-manifest.json digest mismatch
        mismatch_dir = self.tmp / "sums-mismatch"
        shutil.copytree(base_out, mismatch_dir)
        sums_path = mismatch_dir / "SHA256SUMS"
        sums_lines = sums_path.read_text(encoding="utf-8").splitlines()
        bad_digest = "0" * 64
        sums_lines[0] = f"{bad_digest}  {sums_lines[0].split('  ', 1)[1]}"
        sums_path.write_text("\n".join(sums_lines) + "\n", encoding="utf-8")
        v7 = run_stager(["--output-dir", str(mismatch_dir), "--verify-only"])
        self.assertNotEqual(v7.returncode, 0, "SHA256SUMS mismatch must fail closed")
        self.assertIn("SHA256SUMS", v7.stderr)

        # Case 8: ../ path traversal in manifest
        traversal_dir = self.tmp / "traversal-manifest"
        shutil.copytree(base_out, traversal_dir)
        manifest_path = traversal_dir / "release-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["installers"][0]["filename"] = "../escape.apk"
        manifest["installers"][0]["path"] = "../escape.apk"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        v8 = run_stager(["--output-dir", str(traversal_dir), "--verify-only"])
        self.assertNotEqual(v8.returncode, 0, "path traversal must fail closed")
        self.assertIn("path traversal", v8.stderr)

        # Case 9: bool size_bytes rejected & installer filename/path mismatch rejected
        bool_size_dir = self.tmp / "bool-size"
        shutil.copytree(base_out, bool_size_dir)
        m_path = bool_size_dir / "release-manifest.json"
        m = json.loads(m_path.read_text(encoding="utf-8"))
        m["installers"][0]["size_bytes"] = True
        m_path.write_text(json.dumps(m), encoding="utf-8")
        v9 = run_stager(["--output-dir", str(bool_size_dir), "--verify-only"])
        self.assertNotEqual(v9.returncode, 0, "bool size_bytes must fail closed")
        self.assertIn("malformed installer entry", v9.stderr)

        # Case 10: re-staging cleans stale docs/ files and stale root files
        stale_dir = self.tmp / "stale-restage"
        shutil.copytree(base_out, stale_dir)
        (stale_dir / "docs" / "STALE_OLD_RELEASE.md").write_text("old\n", encoding="utf-8")
        (stale_dir / "stale-note.txt").write_text("old\n", encoding="utf-8")
        restage = run_stager(
            [
                "--android-rc-apk",
                str(self.rc_apk),
                "--debian13-deb",
                str(self.deb13),
                "--ubuntu2604-deb",
                str(self.deb2604),
                "--docs-dir",
                str(DOCS_RELEASE_DIR),
                "--output-dir",
                str(stale_dir),
            ]
        )
        self.assertEqual(restage.returncode, 0, f"re-stage cleanup failed: {restage.stderr}")
        self.assertFalse((stale_dir / "docs" / "STALE_OLD_RELEASE.md").exists())
        self.assertFalse((stale_dir / "stale-note.txt").exists())

    def test_stage_fails_closed_on_missing_or_empty_inputs(self) -> None:
        # Missing installer file
        res_missing_deb = run_stager(
            [
                "--android-rc-apk",
                str(self.rc_apk),
                "--debian13-deb",
                str(self.inputs / "nonexistent.deb"),
                "--ubuntu2604-deb",
                str(self.deb2604),
                "--docs-dir",
                str(DOCS_RELEASE_DIR),
                "--output-dir",
                str(self.tmp / "fail-missing-deb"),
            ]
        )
        self.assertNotEqual(res_missing_deb.returncode, 0)
        self.assertIn("missing installer", res_missing_deb.stderr)

        # Empty (0-byte) installer file
        empty_apk = self.inputs / "empty.apk"
        empty_apk.write_bytes(b"")
        res_empty_apk = run_stager(
            [
                "--android-rc-apk",
                str(empty_apk),
                "--debian13-deb",
                str(self.deb13),
                "--ubuntu2604-deb",
                str(self.deb2604),
                "--docs-dir",
                str(DOCS_RELEASE_DIR),
                "--output-dir",
                str(self.tmp / "fail-empty-apk"),
            ]
        )
        self.assertNotEqual(res_empty_apk.returncode, 0)
        self.assertIn("empty (0 bytes)", res_empty_apk.stderr)

        # Missing required doc in --docs-dir
        partial_docs = self.tmp / "partial-docs"
        shutil.copytree(DOCS_RELEASE_DIR, partial_docs)
        (partial_docs / "INSTALL_AND_QUICKSTART.en.md").unlink()
        res_missing_doc = run_stager(
            [
                "--android-rc-apk",
                str(self.rc_apk),
                "--debian13-deb",
                str(self.deb13),
                "--ubuntu2604-deb",
                str(self.deb2604),
                "--docs-dir",
                str(partial_docs),
                "--output-dir",
                str(self.tmp / "fail-missing-doc"),
            ]
        )
        self.assertNotEqual(res_missing_doc.returncode, 0)
        self.assertIn("missing release doc", res_missing_doc.stderr)

    def _make_docs_dir_for_version(self, normalized_version: str) -> Path:
        docs_dir = self.tmp / f"docs-{normalized_version}"
        if docs_dir.exists():
            shutil.rmtree(docs_dir)
        shutil.copytree(DOCS_RELEASE_DIR, docs_dir)
        target_notes = docs_dir / f"RELEASE_NOTES_v{normalized_version}.md"
        if not target_notes.exists():
            shutil.copy2(docs_dir / "RELEASE_NOTES_v0.1.0-preview.md", target_notes)
        return docs_dir

    def _assert_dpkg_version_lt(self, earlier: str, later: str) -> None:
        cmp_res = subprocess.run(
            ["dpkg", "--compare-versions", earlier, "lt", later],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(
            cmp_res.returncode,
            0,
            f"expected Debian version {earlier!r} < {later!r} (stderr={cmp_res.stderr!r})",
        )

    def test_deb_prerelease_tilde_version_mapping_and_dpkg_ordering(self) -> None:
        cases = (
            ("0.1.0-preview", "0.1.0-preview", "0.1.0~preview"),
            ("v0.1.0-preview.1", "0.1.0-preview.1", "0.1.0~preview.1"),
            ("0.1.0-preview.2", "0.1.0-preview.2", "0.1.0~preview.2"),
            ("v0.1.0", "0.1.0", "0.1.0"),
        )
        staged_deb_versions: dict[str, list[str]] = {"debian13": [], "ubuntu2604": []}

        for raw_ver, expected_manifest_ver, expected_deb_base in cases:
            with self.subTest(version=raw_ver):
                docs_dir = self._make_docs_dir_for_version(expected_manifest_ver)
                out_dir = self.tmp / f"bundle-ver-{expected_manifest_ver}"
                res = run_stager(
                    [
                        "--version",
                        raw_ver,
                        "--android-rc-apk",
                        str(self.rc_apk),
                        "--debian13-deb",
                        str(self.deb13),
                        "--ubuntu2604-deb",
                        str(self.deb2604),
                        "--docs-dir",
                        str(docs_dir),
                        "--output-dir",
                        str(out_dir),
                    ]
                )
                self.assertEqual(res.returncode, 0, f"staging {raw_ver} failed: {res.stderr}")
                manifest = json.loads((out_dir / "release-manifest.json").read_text(encoding="utf-8"))
                self.assertEqual(manifest["version"], expected_manifest_ver)

                installers_by_id = {entry["id"]: entry["filename"] for entry in manifest["installers"]}
                deb13_name = f"sakamoto-firewall_{expected_deb_base}+debian13_amd64.deb"
                deb2604_name = f"sakamoto-firewall_{expected_deb_base}+ubuntu2604_amd64.deb"
                self.assertEqual(installers_by_id["linux_debian13_deb"], deb13_name)
                self.assertEqual(installers_by_id["linux_ubuntu2604_deb"], deb2604_name)
                self.assertTrue((out_dir / deb13_name).is_file())
                self.assertTrue((out_dir / deb2604_name).is_file())

                staged_deb_versions["debian13"].append(f"{expected_deb_base}+debian13")
                staged_deb_versions["ubuntu2604"].append(f"{expected_deb_base}+ubuntu2604")

        for distro, versions in staged_deb_versions.items():
            for earlier, later in zip(versions, versions[1:]):
                with self.subTest(distro=distro, earlier=earlier, later=later):
                    self._assert_dpkg_version_lt(earlier, later)

        for bad_ver in ("0.1.0-", "0.1.0~", "0.1.0-preview..1", "vv0.1.0", "invalid"):
            with self.subTest(bad_version=bad_ver):
                bad_res = run_stager(
                    [
                        "--version",
                        bad_ver,
                        "--android-rc-apk",
                        str(self.rc_apk),
                        "--debian13-deb",
                        str(self.deb13),
                        "--ubuntu2604-deb",
                        str(self.deb2604),
                        "--docs-dir",
                        str(DOCS_RELEASE_DIR),
                        "--output-dir",
                        str(self.tmp / "bad-ver-out"),
                    ]
                )
                self.assertNotEqual(bad_res.returncode, 0, f"invalid version {bad_ver!r} must fail")

    def test_build_deb_script_tilde_version_normalization_and_validation(self) -> None:
        true_bin = Path(shutil.which("true") or "/usr/bin/true")
        host_art = self.tmp / "synthetic-host-artifact"
        (host_art / "bin").mkdir(parents=True)
        (host_art / "lib" / "vpp_plugins").mkdir(parents=True)
        (host_art / "share" / "vpp" / "api" / "plugins").mkdir(parents=True)
        (host_art / ".sakamoto-product-artifact").write_text("synthetic\n", encoding="utf-8")
        (host_art / "product-vpp-artifact.properties").write_text("vpp=synthetic\n", encoding="utf-8")
        (host_art / "share" / "vpp" / "api" / "plugins" / "product_core.api.json").write_text(
            "{}\n", encoding="utf-8"
        )
        host_cli = host_art / "bin" / "sakamoto-product-core-host"
        host_cli.write_bytes(
            self._build_minimal_elf64_with_needed(
                "libc.so.6", runpath="$ORIGIN/../lib:/usr/lib/sakamoto/vpp/lib"
            )
        )
        host_cli.chmod(0o755)
        shutil.copy2(true_bin, host_art / "bin" / "vpp")
        shutil.copy2(true_bin, host_art / "lib" / "vpp_plugins" / "product_core_plugin.so")
        dummy_lib = host_art / "lib" / "libdummy.so.0"
        dummy_lib.write_bytes(b"synthetic-shared-lib\n")
        lib_sha = subprocess.check_output(
            ["sha256sum", "libdummy.so.0"], cwd=host_art / "lib", text=True
        )
        (host_art / "vpp-libraries.sha256").write_text(lib_sha, encoding="utf-8")
        ui_bin = self.tmp / "sakamoto-ui-linux"
        shutil.copy2(true_bin, ui_bin)

        deb_out = self.tmp / "built-debs"
        build_cases = (
            ("debian13", None, "0.1.0~preview+debian13"),
            ("debian13", "v0.1.0-preview.1", "0.1.0~preview.1+debian13"),
            ("debian13", "0.1.0~preview.2", "0.1.0~preview.2+debian13"),
            ("debian13", "v0.1.0", "0.1.0+debian13"),
            ("ubuntu2604", "v0.1.0-preview.1", "0.1.0~preview.1+ubuntu2604"),
        )
        debian13_versions: list[str] = []
        for distro, ver_arg, expected_pkg_ver in build_cases:
            with self.subTest(distro=distro, version=ver_arg):
                cmd = [
                    "bash",
                    str(BUILD_DEB_SCRIPT),
                    "--distro",
                    distro,
                    "--host-artifact",
                    str(host_art),
                    "--ui-binary",
                    str(ui_bin),
                    "--output-dir",
                    str(deb_out),
                ]
                if ver_arg is not None:
                    cmd.extend(["--version", ver_arg])
                res = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, check=False)
                self.assertEqual(res.returncode, 0, f"build-deb.sh failed: {res.stderr}")
                expected_deb = deb_out / f"sakamoto-firewall_{expected_pkg_ver}_amd64.deb"
                self.assertTrue(expected_deb.is_file(), f"expected {expected_deb} not created")
                actual_ver = subprocess.check_output(
                    ["dpkg-deb", "-f", str(expected_deb), "Version"], text=True
                ).strip()
                self.assertEqual(actual_ver, expected_pkg_ver)
                actual_depends = subprocess.check_output(
                    ["dpkg-deb", "-f", str(expected_deb), "Depends"], text=True
                ).strip()
                self.assertNotIn("libstdc++6", actual_depends)
                deb_files = subprocess.check_output(
                    ["dpkg-deb", "-c", str(expected_deb)], text=True
                )
                self.assertNotIn("etc/ld.so.conf.d/sakamoto.conf", deb_files)
                for maint in ("preinst", "postinst", "postrm"):
                    maint_text = subprocess.check_output(
                        ["dpkg-deb", "-I", str(expected_deb), maint], text=True
                    )
                    self.assertIn("rm_conffile /etc/ld.so.conf.d/sakamoto.conf", maint_text)
                if distro == "debian13":
                    debian13_versions.append(actual_ver)

        # Negative check (C-P1-09): build-deb.sh must reject sakamoto-product-core-host
        # lacking a private DT_RUNPATH pointing to /usr/lib/sakamoto/vpp/lib.
        shutil.copy2(true_bin, host_cli)
        no_runpath_res = subprocess.run(
            [
                "bash",
                str(BUILD_DEB_SCRIPT),
                "--distro",
                "debian13",
                "--host-artifact",
                str(host_art),
                "--ui-binary",
                str(ui_bin),
                "--output-dir",
                str(deb_out),
            ],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertNotEqual(no_runpath_res.returncode, 0, "missing DT_RUNPATH must be rejected")
        self.assertIn("DT_RUNPATH", no_runpath_res.stderr)
        host_cli.write_bytes(
            self._build_minimal_elf64_with_needed(
                "libc.so.6", runpath="$ORIGIN/../lib:/usr/lib/sakamoto/vpp/lib"
            )
        )
        host_cli.chmod(0o755)

        build_deb_source = BUILD_DEB_SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn("libstdc++6", build_deb_source)
        self.assertIn("libstdc++.so", build_deb_source)

        for earlier, later in zip(debian13_versions, debian13_versions[1:]):
            self._assert_dpkg_version_lt(earlier, later)

        for bad_ver in ("bad version", "0.1.0-", "0.1.0~", "0.1.0+debian13", "../0.1.0", "vv0.1.0"):
            with self.subTest(invalid_deb_version=bad_ver):
                res = subprocess.run(
                    [
                        "bash",
                        str(BUILD_DEB_SCRIPT),
                        "--distro",
                        "debian13",
                        "--version",
                        bad_ver,
                        "--host-artifact",
                        str(host_art),
                        "--ui-binary",
                        str(ui_bin),
                        "--output-dir",
                        str(deb_out),
                    ],
                    cwd=ROOT,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertNotEqual(res.returncode, 0, f"invalid version {bad_ver!r} must be rejected")
                self.assertIn("invalid --version", res.stderr)

    @staticmethod
    def _build_minimal_elf64_with_needed(lib_name: str, runpath: str | None = None) -> bytes:
        """Build a valid minimal 64-bit little-endian ELF ET_DYN with DT_NEEDED (and optional DT_RUNPATH)."""
        ehdr_size = 64
        phdr_size = 56
        phnum = 2
        shdr_size = 64
        shnum = 3

        dyn_off = ehdr_size + phdr_size * phnum  # 176 (8-byte aligned)
        lib_bytes = lib_name.encode("ascii")
        dynstr_parts = [b"\x00", lib_bytes, b"\x00"]
        runpath_off = None
        if runpath is not None:
            runpath_off = sum(len(p) for p in dynstr_parts)
            dynstr_parts.extend([runpath.encode("ascii"), b"\x00"])
        dyn_name_off = sum(len(p) for p in dynstr_parts)
        dynstr_parts.append(b".dynamic\x00")
        str_name_off = sum(len(p) for p in dynstr_parts)
        dynstr_parts.append(b".dynstr\x00")
        dynstr = b"".join(dynstr_parts)

        dyn_entries = [
            (1, 1),  # DT_NEEDED -> offset 1 in .dynstr
        ]
        if runpath_off is not None:
            dyn_entries.append((29, runpath_off))  # DT_RUNPATH
        strtab_idx = len(dyn_entries)
        dyn_entries.append((5, 0))  # DT_STRTAB -> filled below
        strsz_idx = len(dyn_entries)
        dyn_entries.append((10, 0))  # DT_STRSZ -> filled below
        dyn_entries.append((0, 0))  # DT_NULL

        dyn_size = len(dyn_entries) * 16
        str_off = dyn_off + dyn_size
        pad_len = (8 - (len(dynstr) % 8)) % 8
        shoff = str_off + len(dynstr) + pad_len
        total_size = shoff + shdr_size * shnum

        dyn_entries[strtab_idx] = (5, str_off)
        dyn_entries[strsz_idx] = (10, len(dynstr))

        e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
        ehdr = struct.pack(
            "<16sHHIQQQIHHHHHH",
            e_ident,
            3,  # ET_DYN
            62,  # EM_X86_64
            1,  # EV_CURRENT
            0,  # e_entry
            ehdr_size,  # e_phoff
            shoff,  # e_shoff
            0,  # e_flags
            ehdr_size,
            phdr_size,
            phnum,
            shdr_size,
            shnum,
            2,  # e_shstrndx -> .dynstr
        )
        ph_load = struct.pack(
            "<IIQQQQQQ",
            1,  # PT_LOAD
            5,  # PF_R | PF_X
            0,
            0,
            0,
            total_size,
            total_size,
            0x1000,
        )
        ph_dyn = struct.pack(
            "<IIQQQQQQ",
            2,  # PT_DYNAMIC
            6,  # PF_R | PF_W
            dyn_off,
            dyn_off,
            dyn_off,
            dyn_size,
            dyn_size,
            8,
        )
        dyn_bytes = b"".join(struct.pack("<QQ", tag, val) for tag, val in dyn_entries)
        sh_null = b"\x00" * shdr_size
        sh_dyn = struct.pack(
            "<IIQQQQIIQQ",
            dyn_name_off,  # sh_name -> ".dynamic"
            6,  # SHT_DYNAMIC
            3,  # SHF_WRITE | SHF_ALLOC
            dyn_off,
            dyn_off,
            dyn_size,
            2,  # sh_link -> .dynstr
            0,
            8,
            16,
        )
        sh_str = struct.pack(
            "<IIQQQQIIQQ",
            str_name_off,  # sh_name -> ".dynstr"
            3,  # SHT_STRTAB
            2,  # SHF_ALLOC
            str_off,
            str_off,
            len(dynstr),
            0,
            0,
            1,
            0,
        )
        return ehdr + ph_load + ph_dyn + dyn_bytes + dynstr + (b"\x00" * pad_len) + sh_null + sh_dyn + sh_str

    def test_build_deb_rejects_libstdc_needed_even_under_non_english_locale(self) -> None:
        true_bin = Path(shutil.which("true") or "/usr/bin/true")

        host_art = self.tmp / "cpp-guard-host-artifact"
        (host_art / "bin").mkdir(parents=True)
        (host_art / "lib" / "vpp_plugins").mkdir(parents=True)
        (host_art / "share" / "vpp" / "api" / "plugins").mkdir(parents=True)
        (host_art / ".sakamoto-product-artifact").write_text("synthetic\n", encoding="utf-8")
        (host_art / "product-vpp-artifact.properties").write_text("vpp=synthetic\n", encoding="utf-8")
        (host_art / "share" / "vpp" / "api" / "plugins" / "product_core.api.json").write_text(
            "{}\n", encoding="utf-8"
        )
        host_cli = host_art / "bin" / "sakamoto-product-core-host"
        host_cli.write_bytes(
            self._build_minimal_elf64_with_needed(
                "libc.so.6", runpath="$ORIGIN/../lib:/usr/lib/sakamoto/vpp/lib"
            )
        )
        host_cli.chmod(0o755)
        shutil.copy2(true_bin, host_art / "bin" / "vpp")
        dummy_lib = host_art / "lib" / "libdummy.so.0"
        dummy_lib.write_bytes(b"synthetic-shared-lib\n")
        lib_sha = subprocess.check_output(
            ["sha256sum", "libdummy.so.0"], cwd=host_art / "lib", text=True
        )
        (host_art / "vpp-libraries.sha256").write_text(lib_sha, encoding="utf-8")
        ui_bin = self.tmp / "cpp-guard-ui-linux"
        shutil.copy2(true_bin, ui_bin)

        # Synthesize a real minimal ELF64 shared object carrying DT_NEEDED [libstdc++.so.6]
        # in pure Python (zero compiler invocation, compliant with B10).
        bad_plugin = host_art / "lib" / "vpp_plugins" / "product_core_plugin.so"
        bad_plugin.write_bytes(self._build_minimal_elf64_with_needed("libstdc++.so.6"))
        bad_plugin.chmod(0o755)

        # Confirm the synthesized ELF really carries DT_NEEDED [libstdc++.so.6].
        readelf_out = subprocess.check_output(
            ["readelf", "-Wd", "--", str(bad_plugin)],
            env={**os.environ, "LC_ALL": "C", "LANG": "C"},
            text=True,
        )
        self.assertIn("[libstdc++.so.6]", readelf_out)

        deb_out = self.tmp / "cpp-guard-out"
        base_cmd = [
            "bash",
            str(BUILD_DEB_SCRIPT),
            "--distro",
            "debian13",
            "--host-artifact",
            str(host_art),
            "--ui-binary",
            str(ui_bin),
            "--output-dir",
            str(deb_out),
        ]

        # 1. Negative check under both default and non-English (zh_CN.UTF-8) locale.
        for label, extra_env in (
            ("default", {}),
            ("zh_CN.UTF-8", {"LC_ALL": "zh_CN.UTF-8", "LANG": "zh_CN.UTF-8"}),
        ):
            with self.subTest(negative_locale=label):
                env = {**os.environ, **extra_env}
                res = subprocess.run(base_cmd, cwd=ROOT, env=env, text=True, capture_output=True, check=False)
                self.assertNotEqual(res.returncode, 0, f"expected libstdc++ guard failure under {label}")
                combined = res.stdout + res.stderr
                self.assertIn("forbidden C++ runtime dependency", combined)
                self.assertIn("libstdc++.so.6", combined)

        # 2. Defense-in-depth: even if readelf emits localized labels, the regex rejects it,
        # and verify build-deb.sh actually pins LC_ALL=C when invoking readelf.
        fake_bin = self.tmp / "fake-readelf-bin"
        fake_bin.mkdir()
        real_readelf = shutil.which("readelf") or "/usr/bin/readelf"
        locale_log = self.tmp / "readelf-locale.log"
        fake_readelf = fake_bin / "readelf"
        fake_readelf.write_text(
            "#!/usr/bin/env bash\n"
            f'printf "LC_ALL=%s LANG=%s ARGS=%s\\n" "${{LC_ALL:-}}" "${{LANG:-}}" "$*" >> "{locale_log}"\n'
            'if [[ "$1" == "-Wd" ]]; then\n'
            '  printf " 0x0000000000000001 (NEEDED)             共享库：[libstdc++.so.6]\\n"\n'
            "  exit 0\n"
            "fi\n"
            f'exec "{real_readelf}" "$@"\n',
            encoding="utf-8",
        )
        fake_readelf.chmod(0o755)
        env_localized = {
            **os.environ,
            "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}",
            "LC_ALL": "zh_CN.UTF-8",
            "LANG": "zh_CN.UTF-8",
        }
        res_loc = subprocess.run(base_cmd, cwd=ROOT, env=env_localized, text=True, capture_output=True, check=False)
        self.assertNotEqual(res_loc.returncode, 0)
        self.assertIn("forbidden C++ runtime dependency", res_loc.stdout + res_loc.stderr)
        log_text = locale_log.read_text(encoding="utf-8")
        self.assertIn("LC_ALL=C LANG=C ARGS=-Wd", log_text)

        # 3. Positive check: clean ELF without libstdc++ passes under zh_CN.UTF-8 and emits zero libstdc++6 Depends.
        shutil.copy2(true_bin, bad_plugin)
        env_clean = {**os.environ, "LC_ALL": "zh_CN.UTF-8", "LANG": "zh_CN.UTF-8"}
        res_ok = subprocess.run(base_cmd, cwd=ROOT, env=env_clean, text=True, capture_output=True, check=False)
        self.assertEqual(res_ok.returncode, 0, f"clean ELF should pass: {res_ok.stderr}")
        built_deb = deb_out / "sakamoto-firewall_0.1.0~preview+debian13_amd64.deb"
        self.assertTrue(built_deb.is_file())
        actual_depends = subprocess.check_output(
            ["dpkg-deb", "-f", str(built_deb), "Depends"], text=True
        ).strip()
        self.assertNotIn("libstdc++6", actual_depends)

    def test_ownership_marker_written_and_handled_by_verify_only(self) -> None:
        fresh_dir = self.tmp / "bundle-owned-fresh"
        res = run_stager(
            [
                "--android-rc-apk",
                str(self.rc_apk),
                "--debian13-deb",
                str(self.deb13),
                "--ubuntu2604-deb",
                str(self.deb2604),
                "--docs-dir",
                str(DOCS_RELEASE_DIR),
                "--output-dir",
                str(fresh_dir),
            ]
        )
        self.assertEqual(res.returncode, 0, f"fresh stage failed: {res.stderr}")
        marker = fresh_dir / ".sakamoto-release-bundle-root"
        self.assertTrue(marker.is_file() and not marker.is_symlink(), "missing regular ownership marker")
        self.assertEqual(marker.read_text(encoding="utf-8").strip(), "sakamoto-release-bundle-v1")

        sums_text = (fresh_dir / "SHA256SUMS").read_text(encoding="utf-8")
        manifest_text = (fresh_dir / "release-manifest.json").read_text(encoding="utf-8")
        self.assertNotIn(".sakamoto-release-bundle-root", sums_text)
        self.assertNotIn(".sakamoto-release-bundle-root", manifest_text)

        # Staging into an existing empty directory is also permitted.
        empty_dir = self.tmp / "bundle-owned-empty"
        empty_dir.mkdir()
        res_empty = run_stager(
            [
                "--android-rc-apk",
                str(self.rc_apk),
                "--debian13-deb",
                str(self.deb13),
                "--ubuntu2604-deb",
                str(self.deb2604),
                "--docs-dir",
                str(DOCS_RELEASE_DIR),
                "--output-dir",
                str(empty_dir),
            ]
        )
        self.assertEqual(res_empty.returncode, 0, f"empty dir stage failed: {res_empty.stderr}")
        self.assertTrue((empty_dir / ".sakamoto-release-bundle-root").is_file())

        # --verify-only accepts staged bundle with valid marker and distributed copy without dotfile.
        v_with_marker = run_stager(["--output-dir", str(fresh_dir), "--verify-only"])
        self.assertEqual(v_with_marker.returncode, 0, v_with_marker.stderr)

        no_dotfile_dir = self.tmp / "bundle-no-dotfile"
        shutil.copytree(fresh_dir, no_dotfile_dir)
        (no_dotfile_dir / ".sakamoto-release-bundle-root").unlink()
        v_no_marker = run_stager(["--output-dir", str(no_dotfile_dir), "--verify-only"])
        self.assertEqual(v_no_marker.returncode, 0, v_no_marker.stderr)

        # --verify-only rejects tampered or symlinked ownership marker.
        bad_marker_dir = self.tmp / "bundle-bad-marker"
        shutil.copytree(fresh_dir, bad_marker_dir)
        (bad_marker_dir / ".sakamoto-release-bundle-root").write_text("rogue-payload\n", encoding="utf-8")
        v_bad_marker = run_stager(["--output-dir", str(bad_marker_dir), "--verify-only"])
        self.assertNotEqual(v_bad_marker.returncode, 0, "tampered marker must fail verify-only")

        sym_marker_dir = self.tmp / "bundle-symlink-marker"
        shutil.copytree(fresh_dir, sym_marker_dir)
        outside_marker = self.tmp / "outside-marker"
        outside_marker.write_text("sakamoto-release-bundle-v1\n", encoding="utf-8")
        (sym_marker_dir / ".sakamoto-release-bundle-root").unlink()
        (sym_marker_dir / ".sakamoto-release-bundle-root").symlink_to(outside_marker)
        v_sym_marker = run_stager(["--output-dir", str(sym_marker_dir), "--verify-only"])
        self.assertNotEqual(v_sym_marker.returncode, 0, "symlinked marker must fail verify-only")

    def test_stage_refuses_nonempty_unowned_directory_without_modifying_files(self) -> None:
        base_args = [
            "--android-rc-apk",
            str(self.rc_apk),
            "--debian13-deb",
            str(self.deb13),
            "--ubuntu2604-deb",
            str(self.deb2604),
            "--docs-dir",
            str(DOCS_RELEASE_DIR),
        ]

        # Case 1: non-empty directory with no ownership marker at all
        unowned = self.tmp / "unowned-user-dir"
        unowned.mkdir()
        precious = unowned / "precious.txt"
        precious.write_text("do-not-delete\n", encoding="utf-8")
        nested = unowned / "notes" / "keep.txt"
        nested.parent.mkdir()
        nested.write_text("keep-me\n", encoding="utf-8")

        res1 = run_stager([*base_args, "--output-dir", str(unowned)])
        self.assertNotEqual(res1.returncode, 0, "must refuse non-empty directory without ownership marker")
        self.assertIn(".sakamoto-release-bundle-root", res1.stderr)
        self.assertEqual(precious.read_text(encoding="utf-8"), "do-not-delete\n")
        self.assertEqual(nested.read_text(encoding="utf-8"), "keep-me\n")
        self.assertFalse((unowned / ".sakamoto-release-bundle-root").exists())
        self.assertFalse((unowned / "docs").exists())
        self.assertFalse((unowned / "SHA256SUMS").exists())

        # Case 2: non-empty directory with symlinked ownership marker pointing to valid content
        outside_marker = self.tmp / "valid-outside-marker"
        outside_marker.write_text("sakamoto-release-bundle-v1\n", encoding="utf-8")
        sym_unowned = self.tmp / "unowned-symlink-marker"
        sym_unowned.mkdir()
        (sym_unowned / "keep.txt").write_text("intact\n", encoding="utf-8")
        (sym_unowned / ".sakamoto-release-bundle-root").symlink_to(outside_marker)

        res2 = run_stager([*base_args, "--output-dir", str(sym_unowned)])
        self.assertNotEqual(res2.returncode, 0, "must refuse symlinked ownership marker")
        self.assertEqual((sym_unowned / "keep.txt").read_text(encoding="utf-8"), "intact\n")
        self.assertFalse((sym_unowned / "docs").exists())

        # Case 3: non-empty directory with invalid schema text or directory as marker
        wrong_schema = self.tmp / "unowned-wrong-schema"
        wrong_schema.mkdir()
        (wrong_schema / "keep.txt").write_text("intact\n", encoding="utf-8")
        (wrong_schema / ".sakamoto-release-bundle-root").write_text("wrong-schema\n", encoding="utf-8")
        res3 = run_stager([*base_args, "--output-dir", str(wrong_schema)])
        self.assertNotEqual(res3.returncode, 0, "must refuse wrong-schema marker")
        self.assertEqual((wrong_schema / "keep.txt").read_text(encoding="utf-8"), "intact\n")

        dir_marker = self.tmp / "unowned-dir-marker"
        dir_marker.mkdir()
        (dir_marker / "keep.txt").write_text("intact\n", encoding="utf-8")
        (dir_marker / ".sakamoto-release-bundle-root").mkdir()
        res4 = run_stager([*base_args, "--output-dir", str(dir_marker)])
        self.assertNotEqual(res4.returncode, 0, "must refuse directory as ownership marker")
        self.assertEqual((dir_marker / "keep.txt").read_text(encoding="utf-8"), "intact\n")

    def test_staged_docs_are_offline_self_contained_outside_repo(self) -> None:
        out_dir = self.tmp / "bundle-offline-docs"
        self.assertFalse(out_dir.resolve().is_relative_to(ROOT.resolve()))
        res = run_stager(
            [
                "--android-rc-apk",
                str(self.rc_apk),
                "--debian13-deb",
                str(self.deb13),
                "--ubuntu2604-deb",
                str(self.deb2604),
                "--docs-dir",
                str(DOCS_RELEASE_DIR),
                "--output-dir",
                str(out_dir),
            ]
        )
        self.assertEqual(res.returncode, 0, f"staging failed: {res.stderr}")

        # Verify-only and sha256sum -c must pass against the transformed staged docs.
        verify = run_stager(["--output-dir", str(out_dir), "--verify-only"])
        self.assertEqual(verify.returncode, 0, f"--verify-only failed: {verify.stderr}")
        sha_check = subprocess.run(
            ["sha256sum", "-c", "SHA256SUMS"],
            cwd=out_dir,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(sha_check.returncode, 0, f"sha256sum -c failed: {sha_check.stderr}")

        staged_docs_dir = (out_dir / "docs").resolve()
        sibling_links_checked = 0
        for doc_path in sorted(staged_docs_dir.glob("*.md")):
            text = strip_fenced_code(doc_path.read_text(encoding="utf-8"))
            for raw_target in re.findall(r"\[[^\]\n]+\]\(([^)\s]+)\)", text):
                parsed = urlsplit(raw_target)
                if parsed.scheme or parsed.netloc or not parsed.path:
                    continue
                rel_target = unquote(parsed.path)
                with self.subTest(doc=doc_path.name, target=raw_target):
                    self.assertNotIn(
                        "..",
                        PurePosixPath(rel_target).parts,
                        f"escaping relative link remains in staged {doc_path.name}: {raw_target}",
                    )
                    resolved = (doc_path.parent / rel_target).resolve()
                    self.assertTrue(
                        resolved.is_relative_to(staged_docs_dir),
                        f"link escapes staged docs/: {raw_target}",
                    )
                    self.assertTrue(
                        resolved.is_file(),
                        f"broken relative link in staged {doc_path.name}: {raw_target}",
                    )
                    sibling_links_checked += 1

        self.assertGreaterEqual(sibling_links_checked, 10, "expected valid in-bundle sibling links")

        # Internal sibling links remain clickable, while source-tree references remain readable.
        staged_readme = (staged_docs_dir / "README.md").read_text(encoding="utf-8")
        self.assertIn("(INSTALL_AND_QUICKSTART.zh-CN.md)", staged_readme)
        self.assertIn("(INSTALL_AND_QUICKSTART.en.md)", staged_readme)
        self.assertIn("(FEEDBACK_AND_DIAGNOSTICS.md)", staged_readme)
        self.assertIn("GLOSSARY.md", staged_readme)
        self.assertIn("ANDROID_V1_RELEASE_GATE.md", staged_readme)
        self.assertNotIn("(../../GLOSSARY.md)", staged_readme)
        self.assertNotIn("(../product/ANDROID_V1_RELEASE_GATE.md)", staged_readme)

        # Repository source docs must NOT be mutated by staging.
        repo_readme = (DOCS_RELEASE_DIR / "README.md").read_text(encoding="utf-8")
        self.assertIn("(../../GLOSSARY.md)", repo_readme)

        # --verify-only must fail closed if a staged doc contains an escaping relative link,
        # even when SHA256SUMS and release-manifest.json are rewritten to match.
        broken_dir = self.tmp / "bundle-broken-doc-link"
        shutil.copytree(out_dir, broken_dir)
        readme_path = broken_dir / "docs" / "README.md"
        tampered_text = readme_path.read_text(encoding="utf-8") + "\nSee [escape](../../GLOSSARY.md).\n"
        readme_path.write_text(tampered_text, encoding="utf-8")
        new_bytes = readme_path.read_bytes()
        new_sha = hashlib.sha256(new_bytes).hexdigest()

        sums_path = broken_dir / "SHA256SUMS"
        updated_sums = []
        for line in sums_path.read_text(encoding="utf-8").splitlines():
            digest, rel = line.split("  ", 1)
            updated_sums.append(f"{new_sha if rel == 'docs/README.md' else digest}  {rel}")
        sums_text = "\n".join(updated_sums) + "\n"
        sums_path.write_text(sums_text, encoding="utf-8")
        sums_sha = hashlib.sha256(sums_path.read_bytes()).hexdigest()

        manifest_path = broken_dir / "release-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["checksums_sha256"] = sums_sha
        for entry in manifest["docs"]:
            if entry["path"] == "docs/README.md":
                entry["size_bytes"] = len(new_bytes)
                entry["sha256"] = new_sha
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

        v_broken = run_stager(["--output-dir", str(broken_dir), "--verify-only"])
        self.assertNotEqual(v_broken.returncode, 0, "escaping relative link in staged doc must fail verify-only")
        self.assertIn("relative link", v_broken.stderr)


if __name__ == "__main__":
    unittest.main()
