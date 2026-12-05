#!/usr/bin/env python3
"""Verify complete, ordered dual-stack Product NFQUEUE chains on the device."""
import argparse
import hashlib
import json
from pathlib import Path


OUTPUT = "SAKAMOTO_PRODUCT_OUTPUT"
INPUT = "SAKAMOTO_PRODUCT_INPUT"
MASK = "0x7e00000"
ORPHAN_TCP_MARK = "0x8000000/0x8000000"
BYPASS = "0x40000000/0x40000000"


def expected_rules(family, uid):
    queue = "176:177" if family == "ipv4" else "178:179"
    nfqueue = f"-j NFQUEUE --queue-balance {queue} --queue-bypass"
    output = [f"-p tcp -m tcp --dport 53 -m connmark ! --mark 0x0/{MASK}"
              f" -j CONNMARK --restore-mark --nfmask {MASK} --ctmask {MASK}"]
    for protocol in ("udp", "tcp"):
        dns = f"-p {protocol} -m {protocol} --dport 53"
        output.extend((f"{dns} -m mark ! --mark {BYPASS} {nfqueue}", f"{dns} -j RETURN"))
    echo = (("-p icmp -m icmp --icmp-type 8", "-p icmp -m icmp --icmp-type 0")
            if family == "ipv4" else
            ("-p ipv6-icmp -m icmp6 --icmpv6-type 128", "-p ipv6-icmp -m icmp6 --icmpv6-type 129"))
    matches = ("-p udp", "-p tcp", *echo)
    for match in matches:
        if match == "-p tcp":
            output.append(f"{match} -m owner --uid-owner {uid} -j CONNMARK --set-xmark {ORPHAN_TCP_MARK}")
        output.append(f"{match} -m owner --uid-owner {uid} {nfqueue}")
        if match == "-p tcp":
            output.append(f"{match} -m connmark --mark {ORPHAN_TCP_MARK} {nfqueue}")
            output.append(
                f"{match} -m tcp ! --tcp-flags FIN,SYN,RST,ACK SYN -m conntrack --ctstate INVALID,NEW {nfqueue}"
            )
    return {OUTPUT: output, INPUT: [f"{match} {nfqueue}" for match in matches]}


def read_families(file):
    ipv4, delimiter, ipv6 = file.read_text().partition("\n# ipv6\n")
    assert ipv4.startswith("# ipv4\n") and delimiter, f"{file}: missing family readback delimiters"
    return {"ipv4": ipv4.splitlines()[1:], "ipv6": ipv6.splitlines()}


def check_family(file, family, lines, uid):
    assert not any("SAKAMOTO_PRODUCT_S176_OUTPUT" in line or "SAKAMOTO_PRODUCT_S178_INPUT" in line
                   for line in lines), f"{file}: {family}: legacy chain or jump"
    verified = {}
    for chain, expected in expected_rules(family, uid).items():
        hook = chain.removeprefix("SAKAMOTO_PRODUCT_")
        assert lines.count(f"-N {chain}") == 1, (file, family, chain)
        jumps = [line for line in lines if any(
            pair[0] in ("-j", "-g") and pair[1] == chain
            for pair in zip(line.split(), line.split()[1:]))]
        assert jumps == [f"-A {hook} -j {chain}"], (file, family, jumps)
        prefix = f"-A {chain} "
        actual = [line.removeprefix(prefix) for line in lines if line.startswith(prefix)]
        assert actual == expected, f"{file}: {family} {chain}\nexpected {expected!r}\nactual   {actual!r}"
        verified[chain] = len(actual)
    return verified


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = json.loads((args.run / "result.json").read_text())
    assert result["status"] == "RAW_COMPLETE" and len(set(result["generations"])) == len(result["generations"]) == 4
    report = dict(status="PASS", generations=[], apk_sha256=result["apk_sha256"],
                  native_sha256=result["native_sha256"],
                  runner_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    for index, generation in enumerate(result["generations"]):
        file = args.run / f"g{index}-production-hooks.txt"
        families = {family: check_family(file, family, lines, result["uid"])
                    for family, lines in read_families(file).items()}
        report["generations"].append(dict(generation=generation, verified_families=families,
                                          verified_rules=sum(sum(chains.values()) for chains in families.values()),
                                          readback_sha256=hashlib.sha256(file.read_bytes()).hexdigest()))
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
