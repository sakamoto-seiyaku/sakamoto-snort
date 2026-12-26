#!/usr/bin/env python3
"""Build-time extractor of real Phase A VPP functions for host unit tests."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common
from policy_batch import function


def extract_dns(out_path: str) -> None:
    src = (common.ROOT / "src/product/vpp/dns/product_dns_datapath.c").read_text()
    life_src = (common.ROOT / "src/product/vpp/graph/product_graph_lifecycle.c").read_text()
    code = "".join((
        "/* Generated at build time from product_dns_datapath.c & product_graph_lifecycle.c */\n",
        function(src, "product_packet_graph_dns_assoc_toggle_invalidate", "void"),
        function(src, "product_packet_graph_publish_dns_config", "product_packet_result_t"),
        function(src, "product_packet_graph_dns_assoc_qualify_fallback", "int"),
        function(life_src, "product_packet_graph_ct_fastpath_config", "int"),
    ))
    common.write(out_path, code)


def extract_scope(out_path: str) -> None:
    src = (common.ROOT / "src/product/vpp/flow/product_flow_scope.c").read_text()
    code = "".join((
        "/* Generated at build time from src/product/vpp/flow/product_flow_scope.c */\n",
        function(src, "product_packet_graph_skimg2_force_drop", "int"),
        function(src, "product_packet_graph_skimg2_record_scope_drop", "void"),
    ))
    common.write(out_path, code)


def main() -> None:
    if len(sys.argv) != 3 or sys.argv[1] not in ("dns", "scope"):
        raise SystemExit(f"usage: {sys.argv[0]} <dns|scope> <output.inc>")
    if sys.argv[1] == "dns":
        extract_dns(sys.argv[2])
    else:
        extract_scope(sys.argv[2])


if __name__ == "__main__":
    main()
