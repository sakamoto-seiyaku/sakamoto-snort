#!/usr/bin/env python3
"""Source-linked owner target policy with real Flow/parser/domains/matcher/cache.

Only VPP buffer access and owner placement are controlled. This uses the same
source extraction as the policy-window test; it proves no native I/O or Android
scheduling. Negative witnesses restore the known batch/availability failures and
remove denial retention, so a passing fixture cannot silently skip those paths.
"""
import argparse
import resource
import subprocess
import sys

sys.dont_write_bytecode = True
from fixtures.graph.prebuilt import HTTP_LIBRARIES, linked_fixture, variants


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("libraries", nargs="*")
    parser.add_argument("--batch", type=int, choices=(0, 1))
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    current, _, batch = linked_fixture("sakamoto-fixture-http-policy-current", args.libraries, HTTP_LIBRARIES)
    experiment = batch == "ON"
    if args.batch is not None and experiment != bool(args.batch):
        raise SystemExit(f"--batch={args.batch} does not match built policy ABI: {batch}")
    cases = (
        ("batch", "pipeline", 71),
        ("availability", "stopped", 72),
        ("denial", "denial", 71),
        ("root-orphan-retransmit", "root_orphan", 71),
        ("current", "all", None),
    )
    binaries = variants("http-policy", ("batch", "availability", "denial", "root-orphan-retransmit", "current"),
                        current.parent)
    for binary, (fault, case, winner) in zip(binaries, cases, strict=True):
        result = subprocess.run([binary, case], capture_output=True, text=True, timeout=10)
        if fault == "current":
            assert result.returncode == 0, result.stdout + result.stderr
            print(result.stdout.strip())
        else:
            expected = f"r.actual_action == PRODUCT_L4_POLICY_ACTION_DROP && r.rule_id == {winner}"
            assert result.returncode == -6 and expected in result.stderr, (fault, result)
            print(f"RED confirmed: {fault.replace('-', '_')} ({'batch' if experiment else 'baseline'})")


if __name__ == "__main__":
    main()
