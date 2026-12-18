#!/usr/bin/env python3
"""Differential core test against the exact pinned OVS source, not a model.

OVS packet/storage/clock dependencies are test stubs. The three protocol
functions are extracted unchanged. Product INVALID rollback is intentional.
"""
import argparse
from pathlib import Path
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
from fixtures.platform.prebuilt import fixture, ovs_source, require_distinct

def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('--ovs', type=Path, required=True)
    parser.add_argument('--library-output', type=Path)
    args = parser.parse_args(argv)
    ovs_source(args.ovs)
    if args.library_output:
        oracle = fixture("flow-tcp-ovs-oracle", configure="SAKAMOTO_OVS_SOURCE_DIR", shared=True)
        peer_diff = oracle.with_name("sakamoto-fixture-flow-tcp-ovs-diff")
        if peer_diff.is_file():
            require_distinct([oracle, peer_diff])
        args.library_output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(oracle, args.library_output)
    else:
        diff = fixture("flow-tcp-ovs-diff", configure="SAKAMOTO_OVS_SOURCE_DIR", shared=False)
        peer_oracle = diff.with_name("sakamoto-fixture-flow-tcp-ovs-oracle")
        if peer_oracle.is_file():
            require_distinct([peer_oracle, diff])
        subprocess.run([diff], check=True, timeout=15)


if __name__ == "__main__":
    main()
