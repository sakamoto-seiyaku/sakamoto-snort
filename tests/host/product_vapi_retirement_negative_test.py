#!/usr/bin/env python3
"""Ensure each missing post-dispatch fence turns the real bridge contract red."""
import subprocess
import sys

sys.dont_write_bytecode = True
from fixtures.platform.prebuilt import fixture, require_distinct

cases = [
    (fixture("vapi-network-fence"), "retired"),
    (fixture("vapi-network-unsent"), "not reclaimed"),
    (fixture("vapi-root-stop-fence"), "retired"),
    (fixture("vapi-root-stop-unsent"), "not reclaimed"),
    (fixture("vapi-status-fence"), "retired"),
    (fixture("vapi-status-unsent"), "not reclaimed"),
    (fixture("vapi-rule-configuration-fence"), "retired"),
    (fixture("vapi-rule-configuration-unsent"), "not reclaimed"),
]
require_distinct(binary for binary, _ in cases)
for binary, diagnostic in cases:
    run = subprocess.run([binary], capture_output=True, text=True, timeout=20)
    if run.returncode == 0 or diagnostic not in run.stderr:
        raise SystemExit(f"{binary.name}: expected rejection containing {diagnostic!r}, "
                         f"got exit {run.returncode}: {run.stderr}")
    print(f"{binary.name}: rejected ({diagnostic})")
print("VAPI retirement mutation checks: PASS")
