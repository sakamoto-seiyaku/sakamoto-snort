#!/usr/bin/env python3
"""Actual TUN return acceptance/completion with native scheduling dependencies."""
import sys

sys.dont_write_bytecode = True
from fixtures.batch.prebuilt import run

run("vpn-return-0", timeout=5)
run("vpn-return-1", timeout=5)
