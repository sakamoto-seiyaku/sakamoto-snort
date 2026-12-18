#!/usr/bin/env python3
"""Execute actual TUN startup/callback with bounded native/read dependencies."""
import sys

sys.dont_write_bytecode = True
from fixtures.batch.prebuilt import run

run("vpn-capture-0", timeout=5)
run("vpn-capture-1", timeout=5)
