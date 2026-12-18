#!/usr/bin/env python3
"""Run the actual bounded receive callback and socket tuning with native seams."""
import sys

sys.dont_write_bytecode = True
from fixtures.batch.prebuilt import ASAN, disable_core_dumps, run

disable_core_dumps()
run("root-io-as", timeout=15, environment=ASAN)
