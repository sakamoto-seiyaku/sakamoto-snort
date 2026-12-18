#!/usr/bin/env python3
"""Execute the real pinned VPP pre-epoll decision with controlled readiness.

The extracted source ends at epoll_wait: this checks the chosen timeout, not
kernel wake behavior. It supplements, never replaces, Pixel integration tests.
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
binary = fixture("vpp-worker-sleep-gate", configure="SAKAMOTO_ANDROID_VPP_SOURCE_DIR")
check_inputs("vpp-worker-sleep-gate", args.source)
raise SystemExit(subprocess.run([binary], timeout=3).returncode)
