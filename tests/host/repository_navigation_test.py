#!/usr/bin/env python3
"""Check active navigation and test registration, not historical document links."""

from pathlib import Path
import re
import subprocess
import unittest
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[2]
ENTRIES = (
    "README.md",
    "AGENTS.md",
    "GLOSSARY.md",
    "docs/README.md",
    "docs/adr/0001-arch-vpp-c-datapath-no-cpp.md",
    "docs/adr/0002-arch-nsh-ui-and-service-boundary.md",
    "docs/adr/0003-control-unified-rule-priority-and-ownership.md",
    "docs/adr/0004-control-sqlite-bounded-observation.md",
    "docs/adr/0005-datapath-per-worker-flow-and-conntrack.md",
    "docs/adr/0006-datapath-vpn-lwip-direct-egress.md",
    "docs/adr/0007-dns-application-filtering-and-proxy.md",
    "docs/adr/0008-platform-android-vpn-async-uid.md",
    "docs/adr/0009-datapath-vpp2610-svi-rust-batch-and-4slab.md",
    "docs/adr/0010-control-immutable-skimg-mmap-and-resource-scope.md",
    "docs/adr/0011-control-rust-canonical-policy-authority-and-skimg2-cutover.md",
    "docs/adr/0012-datapath-root-ct-fastpath-and-local-reject.md",
    "docs/adr/0013-platform-windows-wintun-baseline-and-windivert-extension.md",
    "docs/adr/0014-control-cross-platform-subject-config-v2-and-v3-capability-alignment.md",
    "docs/product/README.md",
    "docs/product/PRODUCT_CONSTRAINTS.md",
    "docs/reference/README.md",
    "docs/reference/NAMING_AND_PROVENANCE.md",
    "experiments/README.md",
    "experiments/vpp-nfq-poc/README.md",
    "experiments/vpp-nfq-poc/POC_STATUS.md",
    "experiments/vpp-nfq-poc/archive/README.md",
    "tools/protocol_identification/README.md",
    "docs/current/README.md",
    "docs/INTERFACE_SPECIFICATION.md",
    "docs/interfaces/RUNTIME_PACKET_OWNERSHIP_CONTRACT.md",
    "docs/interfaces/ANDROID_RUNTIME_LIFECYCLE_CONTRACT.md",
    "docs/interfaces/T01_RULE_CONFIGURATION.md",
    "docs/interfaces/E02_SQLITE_OBSERVATION.md",
    "docs/agents/domain.md",
    "docs/agents/issue-tracker.md",
    "docs/agents/triage-labels.md",
    "docs/agents/build-cache.md",
    "docs/agents/verification-tiers.md",
    "docs/reference/PROTOCOL_IDENTIFICATION_STELLAR_LPI_WRAPPER_INVENTORY.md",
    "docs/archived/README.md",
    "docs/archived/adr-legacy/README.md",
    "docs/archived/pre-vpp/README.md",
    "docs/testing/README.md",
    "docs/tooling/README.md",
    "docs/tooling/NDK_DAEMON_BUILD.md",
    "docs/tooling/VSCODE_CMAKE_WORKFLOW.md",
    "dev/README.md",
    "tests/README.md",
    "tests/host/README.md",
    "tests/integration/README.md",
    "tests/archive/README.md",
    "tests/archive/device-legacy-202612/README.md",
    "tests/archive/host-legacy-202612/README.md",
    "tests/archive/pre-vpp/README.md",
    "tests/archive/retired-contracts/README.md",
    "docs/maintenance/2026-09-13_REPOSITORY_ORGANIZATION.md",
    "docs/maintenance/2026-09-13_REFERENCE_AND_POC_ORGANIZATION.md",
    "docs/maintenance/2026-09-13_KISS_CODE_ORGANIZATION.md",
)
RETIRED_CONTRACTS = (
    "s176-root-nfqueue-output", "s189-root-network-gate",
    "s190-vpn-network-gate", "s191-root-tcp4-l4",
)


class RepositoryNavigationTest(unittest.TestCase):
    def test_active_local_markdown_links_exist(self):
        count = 0
        for entry in ENTRIES:
            path = ROOT / entry
            text = re.sub(r"\x60{3}.*?\x60{3}", "", path.read_text(), flags=re.S)
            for target in re.findall(r"\[[^\]\n]+\]\(([^)\s]+)\)", text):
                parsed = urlsplit(target)
                if parsed.scheme or parsed.netloc or not parsed.path:
                    continue
                count += 1
                destination = (path.parent / unquote(parsed.path)).resolve()
                with self.subTest(entry=entry, target=target):
                    self.assertTrue(destination.is_relative_to(ROOT), "link escapes repository")
                    self.assertTrue(destination.exists(), "missing local link target")
        self.assertGreater(count, 50, "link scan unexpectedly empty")

    def test_default_entry_is_short_current_map(self):
        self.assertIn("(docs/current/README.md)", (ROOT / "README.md").read_text())
        self.assertLess(len((ROOT / "docs/current/README.md").read_text().splitlines()), 100)

    def test_registered_current_paths_exist_and_exclude_archive(self):
        cmake = (ROOT / "CMakeLists.txt").read_text()
        optional_paths = set(
            re.findall(
                r'if\(\s*EXISTS\s+"\$\{CMAKE_CURRENT_SOURCE_DIR\}/([^"]+)"\s*\)',
                cmake,
            )
        )
        runtime_cache_paths = set(
            re.findall(
                r'set\(\s*[A-Z0-9_]+\s+"\$\{CMAKE_CURRENT_SOURCE_DIR\}/(build-output/[^"]+)"\s+CACHE\s+PATH',
                cmake,
            )
        )
        paths = re.findall(r'\$\{CMAKE_CURRENT_SOURCE_DIR\}/([^"]+)', cmake)
        self.assertGreater(len(paths), 20)
        for path in paths:
            with self.subTest(path=path):
                self.assertNotIn("/archive/", path)
                if path not in optional_paths and path not in runtime_cache_paths:
                    self.assertTrue((ROOT / path).exists())
        for name in RETIRED_CONTRACTS:
            self.assertNotIn(name + "-contract-test.sh", cmake)

    def test_retired_scripts_are_not_active_or_executable(self):
        for name in RETIRED_CONTRACTS:
            self.assertFalse((ROOT / f"tests/android/{name}-contract-test.sh").exists())
        for root, name in (
            ("device", "s71-dual-profile-closure-gate.sh"),
            ("android", "s71-dual-profile-closure-gate-contract-test.sh"),
            ("device", "s59-final-release-evidence-suite.sh"),
            ("android", "s59-final-release-evidence-suite-contract-test.sh"),
            ("host", "s174-product-vpp-graph-contract.sh"),
            ("host", "s175-product-vpp-fragment-reassembly-contract.sh"),
            ("host", "s175-product-vpp-graph-congestion-contract.sh"),
            ("host", "s175-product-vpp-teardown-generation-contract.sh"),
        ):
            self.assertFalse((ROOT / "tests" / root / name).exists())
        for directory in ("tests/archive/pre-vpp", "tests/archive/retired-contracts",
                          "tests/archive/device-legacy-202612",
                          "tests/archive/host-legacy-202612"):
            for path in (ROOT / directory).rglob("*"):
                if path.is_file() and path.suffix in (".sh", ".py"):
                    with self.subTest(path=str(path.relative_to(ROOT))):
                        self.assertEqual(path.stat().st_mode & 0o111, 0)
        for directory in ("ip", "dx", "diagnostics", "telemetry"):
            # Ignored local raw records/build outputs stay intact after archiving.
            candidates = subprocess.check_output(
                ["git", "ls-files", "--cached", "--others", "--exclude-standard",
                 "-z", "--", f"tests/device/{directory}"], cwd=ROOT,
            ).decode().split("\0")
            self.assertFalse(any(path and (ROOT / path).is_file() for path in candidates))


if __name__ == "__main__":
    unittest.main()
