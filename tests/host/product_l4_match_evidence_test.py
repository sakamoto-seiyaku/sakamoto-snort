#!/usr/bin/env python3
"""Check actual match recording against an independent byte-serialized hash oracle.

Exercise the Product projection, hashing, match/no-match recording and association
functions verbatim. Only the graph's scalar storage and atomic primitives are
provided by the harness. Count work at the actual match-recording call site.
"""
import argparse
import os
from pathlib import Path
import random
import resource
import shutil
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
from fixtures.graph.prebuilt import ROOT, executable

PRODUCT = ROOT / "src/product"
parser = argparse.ArgumentParser()
parser.add_argument("--source", type=Path, default=PRODUCT / "vpp/product_packet_graph.c")
parser.add_argument("--output", type=Path)
args = parser.parse_args()
binary = executable("sakamoto-fixture-l4-match-evidence-as")
generated = binary.parent.parent / "generated/graph/l4-match-evidence"
origin = (generated / "source.path").read_text().rstrip("\n")
if args.source.resolve(strict=True) != Path(origin):
    raise SystemExit(f"{binary} was built from {origin}; select a build with "
                     f"SAKAMOTO_L4_MATCH_EVIDENCE_SOURCE={args.source.resolve()}")


def hash_bytes(data):
    value = 14695981039346656037
    for byte in data:
        value = ((value ^ byte) * 1099511628211) & ((1 << 64) - 1)
    return value or 1


def serialized_keys(values, addresses):
    policy = hash_bytes(struct.pack(">QQQ", *values[:3]))
    family, protocol, direction, availability = values[6], values[7], values[10], values[11]
    if family == 4:
        addresses = addresses[12:16] + bytes(12) + addresses[28:32] + bytes(12)
    elif family != 6:
        addresses = bytes(32)
    known_direction = direction in (1, 3)
    prefix = struct.pack(">QBB", policy, family, protocol) + addresses
    tail = struct.pack(">IIIBBBBB", *values[3:6], direction if known_direction else 0,
                       bool(availability & 1), bool(availability & 4),
                       bool(availability & 2), known_direction)
    return policy, hash_bytes(prefix + struct.pack(">H", values[8]) + tail), hash_bytes(prefix + tail)


rng = random.Random(0x210)
cases = []
for index in range(4864):
    values = [rng.getrandbits(64) for _ in range(3)] + [rng.getrandbits(32) for _ in range(3)]
    values += [rng.choice((0, 4, 6, 255)), rng.choice((1, 6, 17, 58, 255)),
               rng.getrandbits(16), rng.getrandbits(16), rng.choice((0, 1, 3, 4)), rng.randrange(8),
               rng.randrange(5), rng.choice((0, 1, 2)), rng.choice((1, 2)),
               rng.getrandbits(64), rng.getrandbits(32), rng.randrange(1, 129),
               rng.randrange(129), rng.randrange(129), rng.randrange(2)]
    if index < 768:
        # Cross unknown/known fields, families, direction and boundary values.
        values[:6] = ([0] * 6) if index % 2 == 0 else [2**64-1]*3 + [2**32-1]*3
        values[6] = (4, 6)[index % 2]
        values[8] = (0, 1, 65535)[index // 2 % 3]
        values[10] = (0, 1, 3, 4)[index // 6 % 4]
        values[11] = index // 24 % 8
    addresses = rng.randbytes(32)
    values += serialized_keys(values, addresses)
    cases.append(struct.pack("<24Q32s", *values, addresses))

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
with tempfile.TemporaryDirectory(prefix="product-l4-match-evidence-") as directory:
    out = args.output or Path(directory)
    out.mkdir(parents=True, exist_ok=True)
    (out / "cases.bin").write_bytes(b"".join(cases))
    if args.output:
        shutil.copy2(binary, out / "test")
        shutil.copy2(generated / "test.c", out / "test.c")
        if "#define PRODUCT_PACKET_GRAPH_L4_EVIDENCE_FNV_OFFSET" not in args.source.read_text():
            for unit in ("product_packet_projection.c", "product_match_evidence.c"):
                shutil.copy2(generated / unit, out / unit)
    # These Product functions use only caller-owned scalar and stack storage.
    # Disable LSan's process tracing, which is unavailable in managed sandboxes.
    environment = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:handle_segv=0:abort_on_error=1",
                       UBSAN_OPTIONS="halt_on_error=1")
    subprocess.run([str(binary), str(out / "cases.bin")], env=environment, check=True, timeout=15)
