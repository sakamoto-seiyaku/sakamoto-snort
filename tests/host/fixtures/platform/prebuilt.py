"""Resolve platform fixtures from one host build tree, never from PATH."""
import hashlib
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
FIXTURES = Path(os.environ.get("SAKAMOTO_HOST_FIXTURES_DIR") or
                ROOT / "build-output/host-tests/fixtures").resolve()
GENERATED = FIXTURES.parent / "generated/platform"


def fixture(name, *, configure="", shared=False):
    target = "sakamoto-fixture-" + name
    path = FIXTURES / target
    mode = os.R_OK if shared else os.X_OK
    if not path.is_file() or not os.access(path, mode):
        hint = f"configure {configure} and " if configure else ""
        raise SystemExit(f"Missing prebuilt fixture {path}; {hint}build {target} first")
    return path


def require_distinct(paths):
    seen = {}
    for path in paths:
        stat = path.stat()
        key = stat.st_dev, stat.st_ino
        if key in seen:
            raise SystemExit(f"Fixture variants must be distinct: {seen[key]} and {path}")
        seen[key] = path


def check_inputs(name, *paths):
    record = GENERATED / (name + ".inputs")
    recorded = record.read_text().splitlines() if record.is_file() else []
    if (not all(path.exists() for path in paths)
            or [Path(line).resolve() for line in recorded] != [p.resolve() for p in paths]):
        raise SystemExit(f"Missing or mismatched {record}; rebuild {name} with the requested inputs")


def ovs_source(directory):
    source = (directory / "lib/conntrack-tcp.c").read_text()
    if hashlib.sha256(source.encode()).hexdigest() != "94f0b7379399334824ebfd9fa3ae7ec14545eb252cfea789efbc6ec0ec23fdb1":
        raise SystemExit("OVS conntrack-tcp.c does not match the pinned source")
    return source
