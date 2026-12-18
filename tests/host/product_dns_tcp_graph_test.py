#!/usr/bin/env python3
"""Actual Root/VPN TCP graph glue + shared DNS core with controlled Flow/VPP dependencies.

This is a Host semantic/integration seam, not NFQUEUE, Android caller or wire proof.
The Product functions and record producer are extracted unchanged at build time.
"""
import argparse
import os
import subprocess
import sys

sys.dont_write_bytecode = True
from fixtures.graph.prebuilt import linked_fixture

parser = argparse.ArgumentParser()
parser.add_argument('libraries', nargs='*')
parser.add_argument('--case', choices=('all', 'uid', 'retained-generic'), default='all')
args = parser.parse_args()
binary, _, batch = linked_fixture("sakamoto-fixture-dns-tcp-graph", args.libraries)
print(f"TCP graph policy ABI: ROOT_BATCH_EXPERIMENT={batch} case={args.case}", flush=True)
subprocess.run([binary], check=True, timeout=15, env=dict(os.environ, SAKAMOTO_TCP_GRAPH_CASE=args.case))
