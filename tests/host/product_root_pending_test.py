#!/usr/bin/env python3
"""Real reserve/prepare/finish with out-of-order loans and the actual receive pool."""
import sys

sys.dont_write_bytecode = True
from fixtures.batch.prebuilt import ASAN, disable_core_dumps, run

disable_core_dumps()
run("root-pending-as", timeout=5, environment=ASAN)
