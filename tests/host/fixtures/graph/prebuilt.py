"""Locate graph fixtures and check legacy archive arguments against their Host build."""
import hashlib
import os
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[4]
DNS_LIBRARIES = (
    "libsakamoto_product_dns.a", "libsakamoto_product_l4_policy.a",
    "libsakamoto_product_domains.a", "third_party/cares/libsakamoto_dns_wire.a",
)
HTTP_LIBRARIES = (
    "libsakamoto_product_flow_entry.a", *DNS_LIBRARIES[1:3], DNS_LIBRARIES[0],
    DNS_LIBRARIES[3], "third_party/libprotoident/libsakamoto_lpi.a",
    "third_party/mbedtls/libsakamoto_quic_crypto.a",
)


def fixtures_dir(build=ROOT / "build-output/host-tests"):
    return Path(os.environ.get("SAKAMOTO_HOST_FIXTURES_DIR", build / "fixtures")).resolve()


def executable(name, directory=None):
    if not __debug__:
        raise RuntimeError("Graph fixtures require Python assertions")
    binary = (directory or fixtures_dir()) / name
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise SystemExit(f"Missing executable fixture: {binary}")
    return binary


def variants(prefix, names, directory=None):
    paths = [executable(f"sakamoto-fixture-{prefix}-{name}", directory) for name in names]
    for index, path in enumerate(paths):
        if any(path.samefile(other) for other in paths[:index]):
            raise SystemExit(f"Expected distinct {prefix} variants: {path}")
    return paths


def verify_projection_stamp(output):
    """Unconditionally validate an existing sidecar stamp (type and SHA-256) regardless of mtime."""
    stamp_file = output.with_name(f".{output.name}.stamp")
    if stamp_file.is_symlink():
        raise SystemExit(f"Invalid symlink stamp for {output}: {stamp_file}")
    if not stamp_file.exists():
        return None
    if not stamp_file.is_file():
        raise SystemExit(f"Invalid non-regular stamp for {output}: {stamp_file}")
    expected = stamp_file.read_text(encoding="utf-8").strip()
    actual = hashlib.sha256(output.read_bytes()).hexdigest()
    if expected != actual:
        raise SystemExit(
            f"Projection integrity mismatch for {output}: sidecar stamp digest does not match"
        )
    return stamp_file.stat().st_mtime_ns


def projection_restat(build, output):
    # common.write preserves identical projections and writes a sidecar
    # .<name>.stamp containing the output's SHA-256 digest so both Makefiles
    # and Ninja prove inputs were processed without relying on .ninja_log.
    sidecar = verify_projection_stamp(output)
    if sidecar is not None:
        return sidecar
    log = build / ".ninja_log"
    relative = str(output.relative_to(build))
    stamp = 0
    if log.is_file():
        with log.open() as entries:
            for line in entries:
                fields = line.rstrip().split("\t")
                if len(fields) == 5 and fields[3] == relative:
                    stamp = int(fields[2])
    return stamp


def require_current(output, inputs, *, generated_in=None):
    """Check a build edge without invoking a generator or compiler."""
    if not output.is_file() or output.is_symlink():
        raise SystemExit(f"Missing or invalid build output: {output}")
    stamp = output.stat().st_mtime_ns
    if generated_in is not None:
        sidecar_mtime = verify_projection_stamp(output)
        if sidecar_mtime is not None:
            stamp = max(stamp, sidecar_mtime)
            generated_in = None
    for path in inputs:
        if not path.is_file() or path.is_symlink():
            raise SystemExit(f"Missing or invalid input for {output}: {path}")
        source_stamp = path.stat().st_mtime_ns
        if source_stamp > stamp and generated_in is not None:
            stamp = projection_restat(generated_in, output)
            generated_in = None
        if source_stamp > stamp:
            raise SystemExit(f"Stale {output}: newer input {path}; rebuild the fixture")


def linked_fixture(name, libraries, expected=DNS_LIBRARIES, extra=()):
    if libraries and len(libraries) != len(expected):
        raise SystemExit(f"Expected {len(expected)} Host libraries in link order")
    # S319 can select a non-default Host tree through the policy archive.
    build = Path(libraries[1]).resolve().parent if libraries else ROOT / "build-output/host-tests"
    directory = fixtures_dir(build)
    binary = executable(name, directory)
    build = directory.parent
    archives = [build / item for item in expected]
    if libraries and [Path(item).resolve() for item in libraries] != archives:
        raise SystemExit(f"Library arguments do not match {binary}: expected {archives}")
    archives.extend(build / item for item in extra)
    require_current(binary, archives)
    cache = (build / "CMakeCache.txt").read_text()
    batch = re.search(r"^SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT:BOOL=(ON|OFF)$", cache, re.M)
    if not batch or f"CMAKE_HOME_DIRECTORY:INTERNAL={ROOT}" not in cache.splitlines():
        raise SystemExit(f"Unexpected source tree or missing batch configuration: {build}")
    return binary, archives, batch[1]
