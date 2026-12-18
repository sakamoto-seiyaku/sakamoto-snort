#!/usr/bin/env python3
"""Execute the pinned VPP pool allocator against real guarded ordinary pages.

Only map/vector/platform plumbing is replaced. Allocation geometry and pool
initialization come verbatim from VPP plus the Product core patch.
"""
import argparse
import os
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
from fixtures.platform.prebuilt import GENERATED, check_inputs, fixture, require_distinct


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-dir", type=Path, default=os.getenv("SAKAMOTO_VPP_SOURCE_DIR")
                        or os.getenv("VPP_SOURCE_DIR"))
    parser.add_argument("--baseline", action="store_true")
    args = parser.parse_args()
    binaries = [
        fixture("vpp-virtual-buffer-64", configure="SAKAMOTO_VPP_SOURCE_DIR"),
        fixture("vpp-virtual-buffer-128", configure="SAKAMOTO_VPP_SOURCE_DIR"),
    ]
    require_distinct(binaries)
    mode = "baseline" if args.baseline else "patched"
    if (GENERATED / "vpp-virtual-buffer.mode").read_text().strip() != mode:
        parser.error("rebuild with SAKAMOTO_VPP_BUFFER_BASELINE=" + ("ON" if args.baseline else "OFF"))
    if args.source_dir:
        check_inputs("vpp-virtual-buffer", args.source_dir)
    for binary in binaries:
        subprocess.run([binary], check=True)


if __name__ == "__main__":
    main()
