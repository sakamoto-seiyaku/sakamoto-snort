#!/usr/bin/env python3
"""Run actual primary/completion/origin batching against native dependencies."""
import sys

sys.dont_write_bytecode = True
from fixtures.batch.prebuilt import disable_core_dumps, run

disable_core_dumps()
run("packet-batch-off", timeout=5)
print("origin_verdict_mode=OFF")
run("packet-batch-1", timeout=5)
print("origin_verdict_mode=1")
run("packet-batch-2", timeout=5)
print("origin_verdict_mode=2")
run("packet-batch-3", timeout=5)
print("origin_verdict_mode=3")
