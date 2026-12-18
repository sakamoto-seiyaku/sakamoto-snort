#!/usr/bin/env python3
"""Exercise resize, 128 colliding loans and non-destructive configuration ACK."""
import sys

sys.dont_write_bytecode = True
from fixtures.batch.prebuilt import ASAN, disable_core_dumps, run

disable_core_dumps()
run("root-capacity-as", timeout=15, environment=ASAN)
