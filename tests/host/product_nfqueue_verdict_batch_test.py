#!/usr/bin/env python3
"""Exercise the actual NFQUEUE verdict preparation, sender and settlement."""
import sys

sys.dont_write_bytecode = True
from fixtures.batch.prebuilt import disable_core_dumps, run

disable_core_dumps()
run("nfqueue-verdict-default", timeout=5)
run("nfqueue-verdict-1", timeout=5)
run("nfqueue-verdict-2", timeout=5)
run("nfqueue-verdict-3", timeout=5)
