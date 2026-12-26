#!/usr/bin/env python3
"""Keep Product vocabulary independent without fabricating external identities."""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
REFERENCE = ROOT / "docs/reference"


class ReferenceNamingTest(unittest.TestCase):
    def test_mainline_does_not_define_terms_through_fork_names(self):
        mainline_docs = (
            "GLOSSARY.md",
            "AGENTS.md",
            "docs/product/README.md",
            "docs/current/README.md",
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
        )
        for name in mainline_docs:
            text = (ROOT / name).read_text()
            self.assertNotRegex(text, r"(?i)\bstellar[-_]")
            self.assertNotIn("The protocol-identification baseline reads", text)
            self.assertNotIn("The protocol-identification baseline is", text)

    def test_external_control_names_match_the_existing_probe_contract(self):
        record = (REFERENCE / "PROTOCOL_IDENTIFICATION_VPP_LPI_CONTROL_AND_RUNNER_CONTRACT.md").read_text()
        for identifier in ("stellar_lpi_enable_disable", "set stellar-lpi interface",
                           "VPP_STELLAR_LPI_ROOT", "stellar-tcp-session", "stellar-udp-session"):
            self.assertIn(identifier, record)
        probe = (ROOT / "tools/protocol_identification/vpp_stellar_lpi_wrapper_inventory.sh").read_text()
        self.assertIn("VPP_STELLAR_LPI_ROOT", probe)
        self.assertIn("stellar_lpi_core.c", probe)
        self.assertIn("stellar_lpi.api", probe)

    def test_reference_records_keep_exact_identifiers_and_abstract_only_root(self):
        paths = list(REFERENCE.glob("PROTOCOL_IDENTIFICATION*.md"))
        paths.append(REFERENCE / "FORK_VPP_APPID_NUMBER_ORIGIN.md")
        for path in paths:
            with self.subTest(path=path.name):
                text = path.read_text()
                self.assertNotIn("/home/js/backup/backup/Git/vpp", text)
                self.assertNotRegex(text, r"\breference[-_](?:lpi|session_manager|acl|qdpi_detector)\b")
                self.assertNotIn("<wrapper-inventory-probe>", text)
                self.assertNotIn("<wrapper-host-payload-probe>", text)
                self.assertNotIn("<wrapper-host-pcap-probe>", text)

    def test_neutral_document_name_has_a_stable_redirect(self):
        old = REFERENCE / "PROTOCOL_IDENTIFICATION_STELLAR_LPI_WRAPPER_INVENTORY.md"
        new = REFERENCE / "PROTOCOL_IDENTIFICATION_REFERENCE_LPI_WRAPPER_INVENTORY.md"
        self.assertTrue(new.is_file())
        self.assertIn(f"]({new.name})", old.read_text())
        text = new.read_text()
        self.assertTrue(text.startswith("# Protocol Identification Reference Wrapper Inventory\n"))
        self.assertIn("stellar_lpi_core.h", text)


if __name__ == "__main__":
    unittest.main()
