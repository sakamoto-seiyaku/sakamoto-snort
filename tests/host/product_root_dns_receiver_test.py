#!/usr/bin/env python3
"""Drive the actual Root recv callback through DNS admission fallbacks."""
import sys

sys.dont_write_bytecode = True
from fixtures.batch.prebuilt import ASAN, disable_core_dumps, run

disable_core_dumps()
run("root-dns-receiver-as", timeout=15, environment=ASAN)
