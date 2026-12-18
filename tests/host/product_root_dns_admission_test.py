#!/usr/bin/env python3
"""Exercise the real Root pre-graph NFQUEUE admission verdict boundary."""
import sys

sys.dont_write_bytecode = True
from fixtures.batch.prebuilt import ASAN, disable_core_dumps, run

disable_core_dumps()
run("root-dns-admission-as", timeout=15, environment=ASAN,
    source_variable="SAKAMOTO_ROOT_ADMISSION_LEGACY_SOURCE")
