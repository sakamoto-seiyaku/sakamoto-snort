#!/usr/bin/env python3
"""Join actual reassembly resource completion to Root NFQUEUE disposition."""
import sys

sys.dont_write_bytecode = True
from fixtures.batch.prebuilt import run

run("root-dns-reassembly-ub", timeout=15)
