#!/usr/bin/env python3
"""Direct host execution tests for Cut 3f/3g hot paths in
product_flow_consumer_node and product_packet_terminal_node."""
import os
import subprocess
import sys

sys.dont_write_bytecode = True
from fixtures.graph.prebuilt import executable

env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:handle_segv=0")
subprocess.run([executable("sakamoto-fixture-consumer-terminal")], check=True, env=env, timeout=15)
