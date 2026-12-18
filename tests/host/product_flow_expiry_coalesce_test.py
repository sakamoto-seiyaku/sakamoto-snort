#!/usr/bin/env python3
"""Host unit test for real product_flow_expiry.c frame coalescing & steady-state refresh coalescing."""
import subprocess
import sys

sys.dont_write_bytecode = True
from fixtures.graph.prebuilt import executable

subprocess.run([executable("sakamoto-fixture-flow-expiry-coalesce")], check=True, timeout=10)
