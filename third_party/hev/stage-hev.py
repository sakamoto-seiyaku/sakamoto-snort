#!/usr/bin/env python3
"""Bind stable HEV compiler paths to the verified, patched offline export."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys

BASE = Path(__file__).resolve().parent
STAGER = BASE.parents[1] / "tools/product/stage-hev.py"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-root", type=Path, required=True)
    parser.add_argument("--compile-root", type=Path, required=True)
    args = parser.parse_args()

    # The shared stager verifies every upstream entry and the export tool,
    # then applies the reviewed patches or rechecks the cached snapshot.
    snapshot = Path(subprocess.check_output(
        [sys.executable, "-B", STAGER, "--output-root", args.output_root],
        text=True).strip())
    frozen = json.loads((BASE / "upstream-manifest.json").read_text())
    manifest = json.loads((snapshot.parent / "stage.json").read_text())
    stage = runpy.run_path(str(STAGER))
    encode = stage["vendor"].encode
    if (frozen["schema"] != "sakamoto-hev-upstream/v1"
            or manifest["schema"] != "sakamoto-hev-fork/v1"
            or manifest["upstream_tree_sha256"] != frozen["upstream_tree_sha256"]
            or manifest["input_sha256"] != snapshot.parent.name
            or manifest["source_sha256"] != hashlib.sha256(encode(manifest["files"])).hexdigest()):
        raise SystemExit("HEV frozen snapshot identity mismatch")

    # Reuse the ownership checks, per-file atomic replacements, deletion
    # and final byte inventory check. Never copy raw upstream over fork patches.
    if (args.compile_root / "source").is_symlink():
        raise SystemExit("refusing symlink HEV compiler source directory")
    print(stage["compile_source"](snapshot, args.compile_root))


if __name__ == "__main__":
    main()
