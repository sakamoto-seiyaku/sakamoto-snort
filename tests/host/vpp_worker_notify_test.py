#!/usr/bin/env python3
"""Exercise the actual VPP notifier/ack functions with real eventfd and epoll.

Controlled types/publication payload isolate the notification seam. VPP queue
integration, teardown supervision and Android scheduling require device tests.
"""
import shutil
import argparse
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
from fixtures.platform.prebuilt import fixture, check_inputs, GENERATED

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--source", type=Path, required=True)
parser.add_argument("--emit-c", type=Path)
args = parser.parse_args()
binary = fixture("vpp-worker-notify", configure="SAKAMOTO_ANDROID_VPP_SOURCE_DIR")
check_inputs("vpp-worker-notify", args.source)
if args.emit_c:
    shutil.copyfile(GENERATED / "vpp-worker-notify.c", args.emit_c)
subprocess.run([binary], check=True, timeout=10)
