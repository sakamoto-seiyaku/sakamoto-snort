#!/usr/bin/env python3
"""Execute the actual native completion retry loop with controlled readiness.

Tests the validation-only hold seam's bounded scan, not VPP queue publication.
"""
import subprocess
import sys

sys.dont_write_bytecode = True
from fixtures.platform.prebuilt import fixture

binary = fixture("vpp-completion-hold")
subprocess.run([binary], check=True, timeout=3)
