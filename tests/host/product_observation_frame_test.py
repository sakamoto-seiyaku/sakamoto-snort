#!/usr/bin/env python3
"""Host unit test for real product_observation.c frame-anchored monotonic & UTC clock."""
import subprocess
import sys

sys.dont_write_bytecode = True
from fixtures.graph.prebuilt import executable

subprocess.run([executable("sakamoto-fixture-observation-frame")], check=True, timeout=10)
