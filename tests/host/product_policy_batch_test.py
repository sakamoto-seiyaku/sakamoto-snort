#!/usr/bin/env python3
"""Execute current policy windows, bank protection and qualified completion.

The C functions, private types, atomics and flag statements are extracted from
the product source at build time. VPP buffer operations, Flow observation,
diagnostic recording, domain destruction and send_verdict use controlled seams.
This checks the actual policy/settlement code, not a second host policy model;
it does not claim native queue, real socket or FlowRuntime qualification.
"""
import subprocess
import sys

sys.dont_write_bytecode = True
from fixtures.graph.prebuilt import variants


if __name__ == "__main__":
    failures = []
    for binary in variants("policy-batch", ("off", "on")):
        result = subprocess.run([binary], timeout=10)
        if result.returncode:
            failures.append(binary.name)
    if failures:
        raise SystemExit("policy batch semantic regression failed: " + ", ".join(failures))
