#!/usr/bin/env python3
"""Actual default Root socket/receive startup; no diagnostic tuning commands."""
import sys

sys.dont_write_bytecode = True
from fixtures.batch.prebuilt import ASAN, TUN, disable_core_dumps, run

disable_core_dumps()
run("root-defaults-startup-as", timeout=15, environment=ASAN)
run("root-defaults-graph", timeout=15, environment=TUN)
