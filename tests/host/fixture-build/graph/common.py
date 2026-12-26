"""Build-time graph fixture utilities."""
import hashlib
import os
from pathlib import Path
import sys

if not __debug__:
    raise RuntimeError("Graph fixture generation requires Python assertions")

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

from safe_io import (  # noqa: E402
    check_existing_regular_nofollow as _check_existing_regular_nofollow,
    check_no_symlink_chain as _check_no_symlink_chain,
    open_dir_chain_nofollow as _open_dir_chain_nofollow,
    read_regular_nofollow as _read_regular_nofollow,
    write_regular_nofollow as _write_regular_nofollow,
)


def write(path, content):
    path = Path(path)
    stamp = path.with_name(f".{path.name}.stamp")
    _check_no_symlink_chain(path)
    _check_no_symlink_chain(stamp)
    dir_fd = _open_dir_chain_nofollow(path.parent)
    try:
        # Validate both output and stamp types before any mutation.
        _check_existing_regular_nofollow(dir_fd, stamp.name, stamp)
        data = content.encode()
        existing = _read_regular_nofollow(dir_fd, path.name, path)
        if existing is None or existing != data:
            _write_regular_nofollow(dir_fd, path.name, path, data)
        # Record a generator-agnostic verified stamp so Makefiles and Ninja both
        # prove inputs were processed even when identical output preserves mtime.
        digest_bytes = (hashlib.sha256(data).hexdigest() + "\n").encode("utf-8")
        _write_regular_nofollow(dir_fd, stamp.name, stamp, digest_bytes)
    finally:
        os.close(dir_fd)
