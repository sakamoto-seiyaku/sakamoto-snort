#!/usr/bin/env python3
"""Contract tests for SAKAMOTO-340 release documentation and bundle stager."""

from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[2]
DOCS_RELEASE_DIR = ROOT / "docs" / "release"
STAGER_SCRIPT = ROOT / "tools" / "product" / "stage-v1-release-bundle.py"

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
            "sakamoto-firewall_0.1.0+debian13_amd64.deb",
            "sakamoto-firewall_0.1.0+ubuntu2604_amd64.deb",
            "1043fc7c68a8f29e7d7a6989b415ea9fefae7e4c48c7d8bb483750a15aa51c2b",
            "9271d09355a5c65cfd794b6cbda5dc5fc9f425fa7ce6956bb98ce34b87515ba1",
            "447b042e54477b025336e809da6021f266ce4fe4ce8071862b68e21a7443ee2e",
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
        self.deb13 = self.inputs / "sakamoto-firewall_0.1.0+debian13_amd64.deb"
        self.deb2604 = self.inputs / "sakamoto-firewall_0.1.0+ubuntu2604_amd64.deb"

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
            "sakamoto-firewall_0.1.0+debian13_amd64.deb",
            "sakamoto-firewall_0.1.0+ubuntu2604_amd64.deb",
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
        deb_file = tampered_deb_dir / "sakamoto-firewall_0.1.0+debian13_amd64.deb"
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


if __name__ == "__main__":
    unittest.main()
