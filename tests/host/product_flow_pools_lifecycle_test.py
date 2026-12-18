#!/usr/bin/env python3
"""Host unit test for real product_packet_graph.c lazy-mmap flow_scopes/flow_plans lifecycle."""
import os
import subprocess
import sys

sys.dont_write_bytecode = True
from fixtures.graph.prebuilt import executable

env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:handle_segv=0")
subprocess.run([executable("sakamoto-fixture-flow-pools-lifecycle")], check=True, env=env, timeout=15)
