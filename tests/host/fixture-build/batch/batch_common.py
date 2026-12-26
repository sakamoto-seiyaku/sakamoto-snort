"""Emit a build-time projection and identify the inputs actually compiled."""
import hashlib
import json
from pathlib import Path
import re
import sys

FIXTURE_BUILD = Path(__file__).resolve().parents[1]
HOST = FIXTURE_BUILD.parent
ROOT = HOST.parents[1]

PACKET_GRAPH_FILES = (
    "src/product/vpp/product_packet_graph_internal.h",
    "src/product/vpp/product_packet_graph.c",
    "src/product/vpp/graph/product_graph_lifecycle.c",
    "src/product/vpp/flow/product_flow_evaluate.c",
    "src/product/vpp/flow/product_flow_scope.c",
    "src/product/vpp/dns/product_dns_datapath.c",
    "src/product/vpp/diagnostics/product_graph_status.c",
)


def read_packet_graph_sources(root=ROOT):
    return "\n".join((root / rel).read_text() for rel in PACKET_GRAPH_FILES)
for _entry in (str(FIXTURE_BUILD), str(HOST)):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)

from safe_io import write_if_changed_nofollow  # noqa: E402


def write_fixture(output, source, *, sources=None, origin=None):
    # Identify the target, not the filename used to invoke it: a copied or
    # symlinked binary must not count as another variant.
    path = json.dumps(str(origin or ""), ensure_ascii=False)
    lines = [f'puts("fixture=" SAKAMOTO_FIXTURE_NAME "\\t" {path});']
    if "actual_native_enqueue" in (sources or {}):
        lines.append(f'puts("actual_native_enqueue_source=" {path});')
    for label, content in (sources or {}).items():
        digest = hashlib.sha256(content.encode()).hexdigest()
        key = "Product Root source SHA256: " if label == "Product Root source" else label + "_sha256="
        lines.append(f'puts("{key}{digest}");')

    entry = re.compile(r"^int main\(void\) *\{", re.MULTILINE)
    code, count = entry.subn(lambda m: m[0] + "\n  " + "\n  ".join(lines) + "\n", source)
    if count != 1:
        raise ValueError(f"{output}: expected one fixture entry point, got {count}")
    write_if_changed_nofollow(Path(output), code.encode())
