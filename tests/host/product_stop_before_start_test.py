#!/usr/bin/env python3
"""Actual stop callback: an exit before adapter start has no worker graph."""
import subprocess
import sys

sys.dont_write_bytecode = True
from fixtures.platform.prebuilt import fixture

binary = fixture("stop-before-start")
subprocess.run([binary], check=True)
print('PASS actual stop callback: pre-start exit skips unavailable worker graph; normal stop unchanged')
