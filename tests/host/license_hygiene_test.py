#!/usr/bin/env python3
"""Deterministic host license hygiene guard for Sakamoto (SAKAMOTO-361).

Enforces:
1. Own-authored tracked files under src/, crates/, app/, packaging/, tools/,
   tests/ (outside explicit third-party allowlist) carry no Apache-2.0
   SPDX/license header and use AGPL-3.0-only (no compound expressions) whenever
   an SPDX identifier is present.
2. Explicit third-party allowlist files exist and preserve upstream licenses.
3. Root LICENSE is GNU AGPL v3, root Cargo.toml and every crate Cargo.toml
   under crates/ resolve to AGPL-3.0-only.
4. DEB packaging copyright (DEP-5 completeness & stanza accuracy),
   THIRD_PARTY_NOTICES, build-deb.sh installation, and container verification
   remain complete and aligned.
"""

from __future__ import annotations

from pathlib import Path
import re
import subprocess
import tempfile
import tomllib
import unittest


ROOT = Path(__file__).resolve().parents[2]
OWN_CODE_ROOTS = ("src/", "crates/", "app/", "packaging/", "tools/", "tests/")
EXCLUDED_PATH_SEGMENTS = frozenset({"archive", "experiments", "third_party", "vendor"})
EXPECTED_LICENSE = "AGPL-3.0-only"

# Assemble tag dynamically so this guard file can scan itself under tests/
# without self-exemption or matching its own test-fixture string literals.
SPDX_TAG = "SPDX-License-" + "Identifier"
SPDX_LINE_RE = re.compile(rf"{SPDX_TAG}:\s*(.+?)(?:\s*(?:\*/|-->)\s*)?$")
APACHE_HEADER_RE = re.compile(
    r"Licensed under the Apache License,\s*Version\s*2\.0",
    re.IGNORECASE,
)

# Exact repo-relative paths inside OWN_CODE_ROOTS that intentionally retain an
# upstream third-party license and must NOT be overwritten to AGPL-3.0-only.
THIRD_PARTY_ALLOWLIST: dict[str, dict[str, tuple[str, ...]]] = {
    "src/product/core/ct/product_flow_tcp.c": {
        "required": (
            f"/* {SPDX_TAG}: BSD-2-Clause */",
            "Copyright (c) 2015, 2016 Nicira, Inc.",
            "lib/conntrack-tcp.c (v3.1.0)",
        ),
        "forbidden": (
            f"{SPDX_TAG}: AGPL-3.0",
            f"{SPDX_TAG}: Apache-2.0",
        ),
    },
    "src/product/NOTICE.tcp": {
        "required": (
            f"/* {SPDX_TAG}: BSD-2-Clause */",
            "Open vSwitch v3.1.0",
            "Copyright (c) 2015, 2016 Nicira, Inc.",
        ),
        "forbidden": (
            f"{SPDX_TAG}: AGPL-3.0",
            f"{SPDX_TAG}: Apache-2.0",
        ),
    },
    "packaging/deb/THIRD_PARTY_NOTICES": {
        # Quotes verbatim upstream OVS BSD-2-Clause notice alongside third-party
        # dependency notices installed into /usr/share/doc/sakamoto-firewall/.
        "required": (
            f"/* {SPDX_TAG}: BSD-2-Clause */",
            "Open vSwitch v3.1.0",
            "Copyright (c) 2015, 2016 Nicira, Inc.",
        ),
        "forbidden": (
            f"{SPDX_TAG}: Apache-2.0",
        ),
    },
    "src/product/vpp/android/patches/0007-svm-android-file-backend.patch": {
        # Unified diff patching upstream FD.io VPP (Apache-2.0) src/svm/;
        # hashed by src/product/vpp/android/apply-profile.sh (patchSeriesSha256).
        "required": (
            f"+/* {SPDX_TAG}: Apache-2.0 */",
            "+++ b/src/svm/svm_android_file.c",
            "+++ b/src/svm/svm_android_file.h",
        ),
        "forbidden": (
            f"{SPDX_TAG}: AGPL-3.0",
        ),
    },
}


def list_tracked_files(repo_root: Path) -> list[str]:
    out = subprocess.check_output(
        ["git", "-C", str(repo_root), "ls-files"],
        text=True,
    )
    return [line for line in out.splitlines() if line]


def is_guarded_own_code_path(rel_path: str) -> bool:
    if not rel_path.startswith(OWN_CODE_ROOTS):
        return False
    parts = Path(rel_path).parts
    if any(seg in EXCLUDED_PATH_SEGMENTS for seg in parts):
        return False
    return rel_path not in THIRD_PARTY_ALLOWLIST


def check_source_spdx_headers(repo_root: Path, tracked_files: list[str]) -> list[str]:
    errors: list[str] = []
    for rel_path in tracked_files:
        if not is_guarded_own_code_path(rel_path):
            continue
        full_path = repo_root / rel_path
        if not full_path.is_file():
            continue
        raw = full_path.read_bytes()
        if b"\x00" in raw[:4096]:
            continue
        text = raw.decode("utf-8", errors="replace")
        lines = text.splitlines()

        for lineno, line in enumerate(lines, 1):
            match = SPDX_LINE_RE.search(line)
            if match:
                ident = match.group(1).strip()
                if ident != EXPECTED_LICENSE:
                    errors.append(
                        f"{rel_path}:{lineno}: unexpected {SPDX_TAG} "
                        f"{ident!r} (expected {EXPECTED_LICENSE!r})"
                    )

        for lineno, line in enumerate(lines[:30], 1):
            if APACHE_HEADER_RE.search(line):
                errors.append(
                    f"{rel_path}:{lineno}: Apache-2.0 license header found in own-authored file"
                )
    return errors


def check_third_party_allowlist(repo_root: Path) -> list[str]:
    errors: list[str] = []
    for rel_path, spec in sorted(THIRD_PARTY_ALLOWLIST.items()):
        full_path = repo_root / rel_path
        if not full_path.is_file():
            errors.append(f"{rel_path}: missing allowlisted third-party file")
            continue
        text = full_path.read_text(encoding="utf-8")
        for token in spec["required"]:
            if token not in text:
                errors.append(
                    f"{rel_path}: missing required upstream license marker {token!r}"
                )
        for token in spec["forbidden"]:
            if token in text:
                errors.append(
                    f"{rel_path}: forbidden overwritten license marker {token!r}"
                )
    return errors


def check_root_license_and_cargo_manifests(repo_root: Path) -> list[str]:
    errors: list[str] = []

    license_path = repo_root / "LICENSE"
    if not license_path.is_file():
        errors.append("LICENSE: missing root LICENSE file")
    else:
        license_text = license_path.read_text(encoding="utf-8")
        if "GNU AFFERO GENERAL PUBLIC LICENSE" not in license_text:
            errors.append("LICENSE: does not contain GNU AFFERO GENERAL PUBLIC LICENSE")
        if "Version 3, 19 November 2007" not in license_text:
            errors.append("LICENSE: does not declare Version 3, 19 November 2007")

    root_cargo_path = repo_root / "Cargo.toml"
    workspace_license: str | None = None
    if not root_cargo_path.is_file():
        errors.append("Cargo.toml: missing root Cargo.toml")
    else:
        root_data = tomllib.loads(root_cargo_path.read_text(encoding="utf-8"))
        workspace_license = root_data.get("workspace", {}).get("package", {}).get("license")
        if workspace_license != EXPECTED_LICENSE:
            errors.append(
                f"Cargo.toml: [workspace.package].license is {workspace_license!r} "
                f"(expected {EXPECTED_LICENSE!r})"
            )

    crates_dir = repo_root / "crates"
    crate_manifests = sorted(crates_dir.glob("*/Cargo.toml")) if crates_dir.is_dir() else []
    if not crate_manifests:
        errors.append("crates/: no crate Cargo.toml manifests found")
        return errors

    for manifest_path in crate_manifests:
        rel_path = manifest_path.relative_to(repo_root).as_posix()
        data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        pkg = data.get("package", {})
        raw_license = pkg.get("license")
        if isinstance(raw_license, dict):
            if raw_license.get("workspace") is True:
                resolved = workspace_license
            else:
                errors.append(f"{rel_path}: malformed [package].license table {raw_license!r}")
                continue
        elif isinstance(raw_license, str):
            resolved = raw_license
        else:
            errors.append(f"{rel_path}: missing [package].license")
            continue

        if resolved != EXPECTED_LICENSE:
            errors.append(
                f"{rel_path}: resolved license is {resolved!r} (expected {EXPECTED_LICENSE!r})"
            )

    return errors


def _parse_dep5_stanzas(copyright_text: str) -> list[dict[str, str]]:
    stanzas: list[dict[str, str]] = []
    for raw_block in re.split(r"\n\s*\n", copyright_text.strip()):
        if not raw_block.strip():
            continue
        fields: dict[str, str] = {}
        current_key: str | None = None
        for line in raw_block.splitlines():
            if line.startswith((" ", "\t")):
                if current_key is not None:
                    fields[current_key] = fields[current_key] + "\n" + line
            elif ":" in line:
                key, value = line.split(":", 1)
                current_key = key.strip()
                fields[current_key] = value.strip()
        if fields:
            stanzas.append(fields)
    return stanzas


def _split_dep5_license_tokens(license_first_line: str) -> list[str]:
    tokens = re.split(r"\s+(?:and|or)\s+", license_first_line.strip(), flags=re.IGNORECASE)
    return [tok.strip() for tok in tokens if tok.strip()]


def check_deb_third_party_notices(repo_root: Path) -> list[str]:
    errors: list[str] = []

    copyright_path = repo_root / "packaging" / "deb" / "copyright"
    notices_path = repo_root / "packaging" / "deb" / "THIRD_PARTY_NOTICES"
    build_deb_path = repo_root / "packaging" / "deb" / "build-deb.sh"
    verify_deb_path = repo_root / "packaging" / "deb" / "verify-deb-in-container.sh"

    if not copyright_path.is_file():
        errors.append("packaging/deb/copyright: missing file")
    else:
        copyright_text = copyright_path.read_text(encoding="utf-8")
        if "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/" not in copyright_text:
            errors.append("packaging/deb/copyright: missing DEP-5 Format header")
        if "License: AGPL-3.0-only" not in copyright_text:
            errors.append("packaging/deb/copyright: missing License: AGPL-3.0-only")
        if "Files: usr/lib/sakamoto/vpp/*" in copyright_text:
            errors.append(
                "packaging/deb/copyright: overbroad 'Files: usr/lib/sakamoto/vpp/*' "
                "misattributes Sakamoto's product_core_plugin.so to FD.io VPP"
            )

        stanzas = _parse_dep5_stanzas(copyright_text)
        standalone_licenses: set[str] = set()
        referenced_without_body: set[str] = set()

        for stanza in stanzas:
            lic_field = stanza.get("License")
            if not lic_field:
                continue
            lic_lines = lic_field.splitlines()
            short_expr = lic_lines[0].strip()
            has_body = len(lic_lines) > 1
            if "Files" not in stanza:
                if has_body:
                    standalone_licenses.add(short_expr)
                else:
                    errors.append(
                        f"packaging/deb/copyright: standalone License stanza {short_expr!r} has no body"
                    )
            else:
                if not has_body:
                    for tok in _split_dep5_license_tokens(short_expr):
                        referenced_without_body.add(tok)

            # Scope "any later version" prohibition strictly to AGPL-3.0 stanzas
            # (never flagging LGPL-3.0-or-later, while catching wrapped newlines).
            is_agpl_stanza = (
                stanza.get("Files") == "*"
                or short_expr.startswith("AGPL-3.0")
            )
            if is_agpl_stanza and re.search(r"any\s+later\s+version", lic_field, re.IGNORECASE):
                errors.append(
                    f"packaging/deb/copyright: AGPL stanza ({short_expr!r}) contains "
                    "'any later version' inconsistent with AGPL-3.0-only"
                )

        for tok in sorted(referenced_without_body - standalone_licenses):
            errors.append(
                f"packaging/deb/copyright: missing standalone 'License: {tok}' paragraph"
            )
        for tok in sorted(standalone_licenses - referenced_without_body):
            errors.append(
                f"packaging/deb/copyright: orphan standalone 'License: {tok}' paragraph not referenced by any Files stanza"
            )

        for marker in (
            "product_flow_tcp.c",
            "product_core_plugin.so",
            "BSD-2-Clause",
            "FD.io VPP",
            "4acb320269bc4f3533e35c80afedac38853b2f60",
            "Apache-2.0",
            "hev-socks5-tunnel",
            "lwIP",
            "Mbed TLS",
            "c-ares",
            "Rax",
            "crates/svi-core",
            "crates/svi-ffi",
            "crates/skimg",
            "Longbridge NSH",
            "THIRD_PARTY_NOTICES",
        ):
            if marker not in copyright_text:
                errors.append(f"packaging/deb/copyright: missing required entry {marker!r}")

        for forbidden in (
            "9258530f3804a152578ce11cc7c8a1e9eab88ed0",
            "third_party/libprotoident",
            "97a8efecd257ec09f652374399f27b3a65db7d0a",
            "LGPL-3.0-or-later",
        ):
            if forbidden in copyright_text:
                errors.append(
                    f"packaging/deb/copyright: forbidden retired entry {forbidden!r}"
                )

    if not notices_path.is_file():
        errors.append("packaging/deb/THIRD_PARTY_NOTICES: missing file")
    else:
        notices_text = notices_path.read_text(encoding="utf-8")
        if len(notices_text.strip()) < 1000:
            errors.append("packaging/deb/THIRD_PARTY_NOTICES: file unexpectedly short")
        for marker in (
            "Open vSwitch",
            "3c2bea086ef8912d57331173af266f21d36740a0",
            "BSD-2-Clause",
            "Nicira, Inc.",
            "FD.io VPP",
            "4acb320269bc4f3533e35c80afedac38853b2f60",
            "Apache-2.0",
            "hev-socks5-tunnel",
            "3911f79434d9a27c3ae4e6e07df5cefe2c3d5c70",
            "lwIP",
            "Swedish Institute of Computer Science",
            "Mbed TLS",
            "mbedtls-3.6.7",
            "c-ares",
            "v1.34.8",
            "Daniel Stenberg",
            "Valkey",
            "Redis Ltd.",
            "svi-core",
            "svi-ffi",
            "Longbridge NSH",
            "v0.6.1",
            "Cargo.lock",
        ):
            if marker not in notices_text:
                errors.append(
                    f"packaging/deb/THIRD_PARTY_NOTICES: missing required notice marker {marker!r}"
                )

        for forbidden in (
            "9258530f3804a152578ce11cc7c8a1e9eab88ed0",
            "third_party/libprotoident",
            "97a8efecd257ec09f652374399f27b3a65db7d0a",
            "LGPL-3.0-or-later",
        ):
            if forbidden in notices_text:
                errors.append(
                    f"packaging/deb/THIRD_PARTY_NOTICES: forbidden retired entry {forbidden!r}"
                )

    if not build_deb_path.is_file():
        errors.append("packaging/deb/build-deb.sh: missing file")
    else:
        build_deb_text = build_deb_path.read_text(encoding="utf-8")
        for required_snippet in (
            "/usr/share/doc/sakamoto-firewall/LICENSE",
            "/usr/share/doc/sakamoto-firewall/copyright",
            "/usr/share/doc/sakamoto-firewall/THIRD_PARTY_NOTICES",
        ):
            if required_snippet not in build_deb_text:
                errors.append(
                    f"packaging/deb/build-deb.sh: missing install target {required_snippet!r}"
                )

    if not verify_deb_path.is_file():
        errors.append("packaging/deb/verify-deb-in-container.sh: missing file")
    else:
        verify_deb_text = verify_deb_path.read_text(encoding="utf-8")
        if "./usr/share/doc/sakamoto-firewall/THIRD_PARTY_NOTICES" not in verify_deb_text:
            errors.append(
                "packaging/deb/verify-deb-in-container.sh: missing check for THIRD_PARTY_NOTICES"
            )

    return errors


class RepoLicenseHygieneTest(unittest.TestCase):
    def test_own_authored_source_headers_are_agpl3_only(self) -> None:
        tracked = list_tracked_files(ROOT)
        errors = check_source_spdx_headers(ROOT, tracked)
        self.assertEqual(
            errors,
            [],
            "Found non-AGPL-3.0-only or Apache-2.0 headers in own-authored files:\n"
            + "\n".join(errors[:25])
            + (f"\n... and {len(errors) - 25} more" if len(errors) > 25 else ""),
        )

    def test_explicit_third_party_allowlist_preserves_upstream_licenses(self) -> None:
        errors = check_third_party_allowlist(ROOT)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_root_license_and_all_cargo_manifests_declare_agpl3_only(self) -> None:
        errors = check_root_license_and_cargo_manifests(ROOT)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_deb_copyright_third_party_notices_and_installer_wiring(self) -> None:
        errors = check_deb_third_party_notices(ROOT)
        self.assertEqual(errors, [], "\n".join(errors))


class LicenseGuardNegativeTest(unittest.TestCase):
    """Fail-closed unit tests proving the guard rejects license regressions."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="sakamoto-license-guard-")
        self.tmp = Path(self._tmpdir.name)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_rejects_synthetic_apache2_compound_spdx_and_boilerplate_header(self) -> None:
        bad_spdx = self.tmp / "src" / "product" / "vpp" / "synthetic_bad.c"
        bad_spdx.parent.mkdir(parents=True)
        bad_spdx.write_text(
            f"/* {SPDX_TAG}: Apache-2.0 */\nint x(void) {{ return 0; }}\n",
            encoding="utf-8",
        )
        bad_compound_or = self.tmp / "src" / "product" / "vpp" / "synthetic_or.c"
        bad_compound_or.write_text(
            f"/* {SPDX_TAG}: AGPL-3.0-only OR Apache-2.0 */\nint o(void) {{ return 0; }}\n",
            encoding="utf-8",
        )
        bad_compound_and = self.tmp / "tests" / "host" / "synthetic_and.c"
        bad_compound_and.parent.mkdir(parents=True)
        bad_compound_and.write_text(
            f"/* {SPDX_TAG}: AGPL-3.0-only AND MIT */\nint a(void) {{ return 0; }}\n",
            encoding="utf-8",
        )
        bad_boilerplate = self.tmp / "tools" / "synthetic_boilerplate.py"
        bad_boilerplate.parent.mkdir(parents=True)
        bad_boilerplate.write_text(
            "# Licensed under the Apache License, Version 2.0\nprint('hi')\n",
            encoding="utf-8",
        )
        good_file = self.tmp / "src" / "product" / "vpp" / "synthetic_good.c"
        good_file.write_text(
            f"/* {SPDX_TAG}: AGPL-3.0-only */\nint y(void) {{ return 1; }}\n",
            encoding="utf-8",
        )
        # Archive/experiments paths are excluded from the own-code guard.
        archived_file = self.tmp / "tools" / "archive" / "old.c"
        archived_file.parent.mkdir(parents=True)
        archived_file.write_text(
            f"/* {SPDX_TAG}: Apache-2.0 */\n",
            encoding="utf-8",
        )

        errors = check_source_spdx_headers(
            self.tmp,
            [
                "src/product/vpp/synthetic_bad.c",
                "src/product/vpp/synthetic_or.c",
                "tests/host/synthetic_and.c",
                "tools/synthetic_boilerplate.py",
                "src/product/vpp/synthetic_good.c",
                "tools/archive/old.c",
            ],
        )
        self.assertEqual(len(errors), 4, f"expected exactly 4 errors, got: {errors}")
        self.assertTrue(any("synthetic_bad.c" in e for e in errors), errors)
        self.assertTrue(any("synthetic_or.c" in e for e in errors), errors)
        self.assertTrue(any("synthetic_and.c" in e for e in errors), errors)
        self.assertTrue(any("synthetic_boilerplate.py" in e for e in errors), errors)

    def test_rejects_overwritten_third_party_allowlist_file(self) -> None:
        tcp_file = self.tmp / "src" / "product" / "core" / "ct" / "product_flow_tcp.c"
        tcp_file.parent.mkdir(parents=True)
        tcp_file.write_text(
            f"/* {SPDX_TAG}: AGPL-3.0-only */\n",
            encoding="utf-8",
        )
        errors = check_third_party_allowlist(self.tmp)
        self.assertTrue(
            any("product_flow_tcp.c" in e and "BSD-2-Clause" in e for e in errors),
            errors,
        )
        self.assertTrue(
            any("product_flow_tcp.c" in e and "forbidden overwritten" in e for e in errors),
            errors,
        )

    def test_rejects_missing_or_apache2_cargo_license(self) -> None:
        (self.tmp / "LICENSE").write_text(
            "GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3, 19 November 2007\n",
            encoding="utf-8",
        )
        (self.tmp / "Cargo.toml").write_text(
            '[workspace]\nmembers = ["crates/a"]\n\n[workspace.package]\nlicense = "Apache-2.0"\n',
            encoding="utf-8",
        )
        crate_a = self.tmp / "crates" / "a" / "Cargo.toml"
        crate_a.parent.mkdir(parents=True)
        crate_a.write_text(
            '[package]\nname = "a"\nversion = "0.1.0"\nlicense.workspace = true\n',
            encoding="utf-8",
        )
        crate_b = self.tmp / "crates" / "b" / "Cargo.toml"
        crate_b.parent.mkdir(parents=True)
        crate_b.write_text(
            '[package]\nname = "b"\nversion = "0.1.0"\n',
            encoding="utf-8",
        )

        errors = check_root_license_and_cargo_manifests(self.tmp)
        self.assertTrue(any("Cargo.toml: [workspace.package].license" in e for e in errors), errors)
        self.assertTrue(any("crates/a/Cargo.toml" in e for e in errors), errors)
        self.assertTrue(any("crates/b/Cargo.toml: missing [package].license" in e for e in errors), errors)

    def test_rejects_missing_deb_notices_wrapped_agpl_later_and_missing_verify_script(self) -> None:
        deb_dir = self.tmp / "packaging" / "deb"
        deb_dir.mkdir(parents=True)
        (deb_dir / "copyright").write_text(
            "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n\n"
            "Files: *\n"
            "Copyright: 2026 Sakamoto\n"
            "License: AGPL-3.0-only\n"
            " or (at your option) any\n"
            " later version.\n\n"
            "Files: crates/a/*\n"
            "Copyright: Example\n"
            "License: AGPL-3.0-only and Unicode-3.0\n\n"
            "License: LGPL-3.0-or-later\n"
            " Version 3 or any later version.\n",
            encoding="utf-8",
        )
        (deb_dir / "build-deb.sh").write_text(
            'install -m 0644 "${DEB_SRC_DIR}/copyright" "${PKG_ROOT}/usr/share/doc/sakamoto-firewall/copyright"\n',
            encoding="utf-8",
        )

        errors = check_deb_third_party_notices(self.tmp)
        self.assertTrue(any("THIRD_PARTY_NOTICES: missing file" in e for e in errors), errors)
        self.assertTrue(
            any("AGPL stanza" in e and "any later version" in e for e in errors),
            errors,
        )
        self.assertFalse(
            any("LGPL-3.0-or-later" in e and "any later version" in e for e in errors),
            f"LGPL-3.0-or-later should not be flagged for 'any later version': {errors}",
        )
        self.assertTrue(
            any("missing standalone 'License: Unicode-3.0' paragraph" in e for e in errors),
            errors,
        )
        self.assertTrue(
            any("build-deb.sh: missing install target '/usr/share/doc/sakamoto-firewall/THIRD_PARTY_NOTICES'" in e for e in errors),
            errors,
        )
        self.assertTrue(
            any("verify-deb-in-container.sh: missing file" in e for e in errors),
            errors,
        )

    def test_rejects_orphan_standalone_license_and_retired_deb_markers(self) -> None:
        deb_dir = self.tmp / "packaging" / "deb"
        deb_dir.mkdir(parents=True)
        (deb_dir / "copyright").write_text(
            "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n\n"
            "Files: *\n"
            "Copyright: 2026 Sakamoto\n"
            "License: AGPL-3.0-only\n\n"
            "License: AGPL-3.0-only\n"
            " GNU Affero General Public License, version 3 only.\n\n"
            "License: BSD-3-Clause\n"
            " Unused standalone license paragraph.\n\n"
            "License: LGPL-3.0-or-later\n"
            " Retired LGPL paragraph.\n",
            encoding="utf-8",
        )
        (deb_dir / "THIRD_PARTY_NOTICES").write_text("placeholder\n", encoding="utf-8")
        (deb_dir / "build-deb.sh").write_text("", encoding="utf-8")
        (deb_dir / "verify-deb-in-container.sh").write_text("", encoding="utf-8")

        errors = check_deb_third_party_notices(self.tmp)
        self.assertTrue(
            any("orphan standalone 'License: BSD-3-Clause' paragraph" in e for e in errors),
            errors,
        )
        self.assertTrue(
            any("copyright: forbidden retired entry 'LGPL-3.0-or-later'" in e for e in errors),
            errors,
        )


if __name__ == "__main__":
    unittest.main()
