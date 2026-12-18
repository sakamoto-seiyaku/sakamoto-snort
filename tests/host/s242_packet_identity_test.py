#!/usr/bin/env python3
"""Exercise the actual adapter parser: zero is an ID, not missing identity.

Only the production function and its packet record are extracted. These are
Host semantic vectors, not live NFQUEUE or kernel sequence-wrap evidence.
"""
import subprocess
import sys

sys.dont_write_bytecode = True
from fixtures.platform.prebuilt import fixture

binary = fixture("s242-packet-identity")
subprocess.run([binary], check=True)
