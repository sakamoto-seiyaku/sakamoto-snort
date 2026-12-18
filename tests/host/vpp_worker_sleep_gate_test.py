#!/usr/bin/env python3
"""Exercise the Android 26.10 dequeue, notification and pre-epoll decisions.

Use --source <composed-tree>/src/vlib/file.c. Substitute queue payloads and
the timer wheel, not the two dequeue paths or the eventfd latch. Readiness
at the wait boundary is deterministic; scheduler latency needs a device.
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
