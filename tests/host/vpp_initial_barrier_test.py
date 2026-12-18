#!/usr/bin/env python3
"""Execute the selected VPP initial-barrier function against a sleeping worker.

Extracts actual source; substitutes only VPP types/clock and worker environment.
This is a timing-seam regression, not proof of the full Android startup path.
"""
import argparse
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
from fixtures.platform.prebuilt import fixture, check_inputs

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--source", type=Path, required=True)
args = parser.parse_args()
binary = fixture("vpp-initial-barrier", configure="SAKAMOTO_ANDROID_VPP_SOURCE_DIR")
check_inputs("vpp-initial-barrier", args.source)
subprocess.run([binary], check=True, timeout=3)
