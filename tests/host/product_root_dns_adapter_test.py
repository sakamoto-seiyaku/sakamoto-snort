#!/usr/bin/env python3
"""Exercise the prebuilt Root DNS adapter with controlled VPP/I/O and optional record export."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
from fixtures.graph.prebuilt import ROOT, linked_fixture, require_current

CASES = (
    "all", "routing", "coalescing", "cache", "cache-resource", "generation",
    "crossover", "reverse-crossover", "vpn-return", "vpn-authority", "idle-health",
    "tcp-proxy", "tcp-unknown", "vpn-tcp-off", "vpn-tcp-view", "shutdown-prefix", "tls-view",
)

# Keep the generator and compile edges separate: a relink cannot repair a
# stale projection, and a regenerated projection still needs to be compiled.
PROJECTION_INPUTS = (
    "tests/host/fixture-build/safe_io.py",
    "tests/host/fixture-build/graph/common.py", "tests/host/fixture-build/graph/registry.cmake",
    "tests/host/fixture-build/graph/root_dns.py",
    "src/product/vpp/product_packet_graph_internal.h",
    "src/product/vpp/product_packet_graph.c",
    "src/product/vpp/dns/product_dns_datapath.c",
    "src/product/bridge/product_dns_bridge.h", "src/product/vpp/dns/product_dns_owner.inc",
    "tests/host/product_root_dns_tls_view_test.inc",
)
ADAPTER_INPUTS = (
    "tests/host/product_root_dns_adapter_test.c", "src/product/vpp/dns/product_dns_owner.inc",
    "src/product/adapters/root/product_root_dns_admission.h", "src/product/bridge/product_dns_bridge.h",
    "src/product/core/graph/product_packet_projection.c", "src/product/core/graph/product_packet_projection.h",
    "src/product/core/graph/product_dns_context.c", "src/product/core/graph/product_dns_context.h",
    "src/product/core/packet/product_packet.c", "src/product/core/packet/product_packet.h",
    "src/product/core/ct/product_flow_udp.c", "src/product/core/ct/product_flow_tracker.h",
)
TLS_INPUTS = ("tests/host/product_root_dns_tls_view_test.inc", "src/product/adapters/root/product_root_dns_io.c")


def adapter_inputs(case):
    return ADAPTER_INPUTS + (TLS_INPUTS if case == "tls-view" else ())


def check_product_archives(archives):
    dns, policy, domains, *_ = archives
    product = ROOT / "src/product"

    def units(*directories):
        return [p for d in directories for p in (product / d).glob("*.c")]

    require_current(dns, [product / "bridge/product_dns_bridge.c", product / "bridge/product_dns_bridge.h",
                          product / "adapters/linux/product_dns_random.c",
                          *units("core/dns", "runtime/dns", "adapters/resolver")])
    require_current(policy, units("core/policy"))
    require_current(domains, units("core/domain", "adapters/memory"))


def _validated_fixture(binary, peer_name, variant, archives, batch, case):
    peer = binary.with_name(peer_name)
    build = binary.parent.parent
    if peer.exists() and binary.samefile(peer):
        raise SystemExit("Root DNS adapter and TLS fixtures must be distinct")
    generated = build / "generated/graph" / f"root-dns-{variant}"
    projection = generated / "root_dns_projection.inc"
    require_current(projection, (ROOT / p for p in PROJECTION_INPUTS), generated_in=build)
    require_current(binary, [projection, generated / "vlib/vlib.h", generated / "vlib/file.h",
                             *(ROOT / p for p in adapter_inputs(case))])
    check_product_archives(archives)
    return binary, archives, batch, projection


def standard_adapter_fixture(libraries, case="all"):
    extra = ("third_party/mbedtls/libsakamoto_quic_crypto.a",)
    binary, archives, batch = linked_fixture("sakamoto-root-dns-adapter-fixture", libraries, extra=extra)
    return _validated_fixture(binary, "sakamoto-root-dns-tls-fixture", "adapter", archives, batch, case)


def tls_adapter_fixture(libraries):
    extra = ("third_party/mbedtls/libsakamoto_quic_crypto.a",)
    binary, archives, batch = linked_fixture("sakamoto-root-dns-tls-fixture", libraries, extra=extra)
    return _validated_fixture(binary, "sakamoto-root-dns-adapter-fixture", "tls", archives, batch, "tls-view")


def adapter_fixture(libraries, case):
    if case == "tls-view":
        return tls_adapter_fixture(libraries)
    return standard_adapter_fixture(libraries, case)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_adapter_case(binary, archives, batch, projection, case, *,
                     records=None, evidence_dir=None, env=None, capture_output=False, timeout=20):
    command = [str(binary)]
    if case != "all":
        command.append(case)
    if records:
        command.append(str(records.resolve()))

    if evidence_dir:
        sources = sorted({*PROJECTION_INPUTS, *adapter_inputs(case),
                          "tests/host/product_root_dns_adapter_test.py", "tests/host/fixtures/graph/prebuilt.py",
                          "src/product/bridge/product_dns_bridge.c"})
        evidence = dict(command=command, binary_sha256=digest(binary), batch=batch,
                        source_sha256={name: digest(ROOT / name) for name in sources},
                        libraries={str(path): digest(path) for path in archives},
                        projection_sha256=digest(projection))
        evidence_dir.mkdir(parents=True, exist_ok=False)
        shutil.copy2(binary, evidence_dir / "test")
        shutil.copy2(projection, evidence_dir / projection.name)
    try:
        result = subprocess.run(command, timeout=timeout, env=env,
                                capture_output=capture_output, text=capture_output)
        if evidence_dir:
            evidence["code"] = result.returncode
        return command, result
    finally:
        if evidence_dir:
            (evidence_dir / "execution.json").write_text(json.dumps(evidence, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("libraries", nargs="*")
    parser.add_argument("--records", type=Path)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--case", choices=CASES, default="all")
    args = parser.parse_args()
    binary, archives, batch, projection = adapter_fixture(args.libraries, args.case)
    _, result = run_adapter_case(binary, archives, batch, projection, args.case,
                                 records=args.records, evidence_dir=args.evidence)
    result.check_returncode()


if __name__ == "__main__":
    main()
