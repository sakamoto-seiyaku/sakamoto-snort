#!/usr/bin/env python3
"""Exercise the actual Root error callback at its SO_ERROR/receive seam."""
import sys

sys.dont_write_bytecode = True
from fixtures.batch.prebuilt import disable_core_dumps, run

disable_core_dumps()
run("root-error-progress")
print("Root SO_ERROR/receive-progress seam: PASS")
