#!/usr/bin/env python3
"""Exercise the actual VPN UID broker client through its socket/lookup seam.

Only VPP registration, time and the admitted-flow incarnation dependency are
controlled. Real nonblocking SEQPACKET messages carry the Product envelopes.
This is host lifecycle evidence, not Android getConnectionOwnerUid evidence.
"""
import subprocess
import sys

sys.dont_write_bytecode = True
from fixtures.graph.prebuilt import executable

subprocess.run([executable("sakamoto-fixture-vpn-uid-dns")], check=True, timeout=10)
