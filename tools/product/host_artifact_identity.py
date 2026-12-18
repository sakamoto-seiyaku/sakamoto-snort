#!/usr/bin/env python3
"""Source and runtime identity of a published Host Product artifact."""
import argparse
import hashlib
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = "product-vpp-artifact.properties"
STAGE = ROOT / "build-output/v3-vpp2610-host-stage"
STALE = "BLOCKED: host artifact productSourceFingerprint mismatch (stale pre-change artifact)"
DEFAULTS = {
    "rust.core.profile": "release",
    "product.test.fault.hooks": "OFF",
    "vpp.stage.profile": "host",
    "product.host.evidence": "OFF",
    "experiment.root.batch": "ON",
    "experiment.vpn.udp.batch": "ON",
    "experiment.vpn.tcp.batch": "OFF",
    "experiment.vpn.tcp.progress": "OFF",
    "experiment.vpn.tcp.rcv.wnd.bytes": "59640",
    "experiment.vpn.tcp.commit.mss": "6",
    "experiment.vpn.tcp.credit.pacing": "1",
    "experiment.vpn.reactor.cadence": "0",
    "experiment.vpn.udp.batch.size": "16",
    "experiment.vpn.tcp.buffer": "ON",
    "experiment.vpn.tcp.buffer.bytes": "262144",
    "experiment.vpn.large.segment": "ON",
    "experiment.vpn.tun.mtu": "10000",
    "experiment.vpn.tcp.mss": "9940",
    "experiment.vpn.buffer.data.bytes": "10240",
    "experiment.vpn.buffer.virtual.only": "ON",
    "experiment.root.verdict.batch": "ON",
    "experiment.root.verdict.mode": "packed",
    "experiment.policy.qualification": "ON",
}
BINARIES = {
    "rust.core": "bin/sakamoto-product-core-host",
    "vpp.binary": "bin/vpp",
    "product.plugin": "lib/vpp_plugins/product_core_plugin.so",
    "generated.api": "share/vpp/api/plugins/product_core.api.json",
}


def product_sources(root=ROOT):
    paths = [root/name for name in ("Cargo.toml", "Cargo.lock", "src/product/NOTICE.tcp",
                                    "generated/rust/application_protocol_catalog.rs")]
    directories = []
    for name in ("control-ipc", "product-observation", "product-store", "product-native-sys",
                 "product-core", "product-runtime-ffi", "product-host", "svi-core", "svi-ffi"):
        crate = root/"crates"/name
        paths.append(crate/"Cargo.toml")
        if (crate/"build.rs").exists():
            paths.append(crate/"build.rs")
        directories.append(crate/"src")
    for layer in ("include", "core", "runtime", "adapters", "bridge", "native", "vpp", "cmake"):
        directories.append(root/"src/product"/layer)
    # Include the pinned forks in full: HEV patches/assembly, LPI .cc units
    # and c-ares' ares_build.h.dist are all build inputs, not just C headers.
    for name in ("rax", "hev", "libprotoident", "mbedtls", "cares", "c-ares"):
        directory = root/"third_party"/name
        if name in {"cares", "c-ares"} and not directory.exists():
            continue
        directories.append(directory)
    if not any((root/"third_party"/d).is_dir() for d in ("cares", "c-ares")):
        raise ValueError("missing c-ares sources")
    for name in ("build-host-artifact.sh", "build-svi-ffi.sh", "host_artifact_identity.py",
                 "path-helpers.sh", "toolchain-env.sh", "build-cache.sh", "build-cache.py",
                 "output_storage.py", "stage-hev.py", "vendor-hev.py", "hev-notices.py",
                 "vendor-cares.py", "vpp-apigen-cache.py"):
        paths.append(root/"tools/product"/name)
    for directory in directories:
        if not directory.is_dir():
            raise ValueError(f"missing production directory: {directory}")
        for parent, _, files in os.walk(directory, onerror=raise_walk_error):
            base = Path(parent)
            paths.extend(base/name for name in files)
    return sorted(paths, key=os.fsencode)


def raise_walk_error(error):
    raise error


def compute_product_fingerprint(root=ROOT):
    digest = hashlib.sha256()
    for path in product_sources(root):
        digest.update(os.fsencode(path.relative_to(root)) + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def parse_properties(path):
    result = {}
    for line in path.read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            key, value = line.split("=", 1)
            if key in result:
                raise ValueError(f"{path}: duplicate {key}")
            result[key] = value
    return result


def artifact_lock_path(artifact):
    path = Path(artifact).absolute()
    return path.with_name(f".{path.name}.lock")


def file_hash(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def library_manifest_sha256(artifact):
    digest = hashlib.sha256()
    hashes = {}
    lib = artifact/"lib"
    paths = []
    for directory in (lib, lib/"vpp_plugins"):
        if directory.resolve(strict=True) != directory:
            raise ValueError(f"unsafe library directory: {directory}")
        paths.extend(p for p in directory.iterdir() if ".so" in p.name)
    for path in sorted(paths, key=os.fsencode):
        # Record each SONAME alias as well, but read large libraries only once.
        target = path.resolve(strict=True)
        if target.parent != path.parent or not target.is_file() or "\n" in path.name:
            raise ValueError(f"unsafe library: {path}")
        if target not in hashes:
            hashes[target] = file_hash(target)
        digest.update(os.fsencode(f"{path.relative_to(artifact)}:{hashes[target]}\n"))
    return digest.hexdigest()


def verify_artifact_manifest(artifact, *, root=ROOT, stage=STAGE, fingerprint=None):
    artifact = Path(artifact).absolute()
    marker = artifact/".sakamoto-product-artifact"
    manifest = artifact/MANIFEST
    if (artifact.resolve(strict=True) != artifact or marker.is_symlink() or manifest.is_symlink()
            or marker.read_text().strip() != "sakamoto-product-artifact-root-v1"):
        raise ValueError(f"invalid artifact root: {artifact}")
    data = parse_properties(manifest)
    if data.get("productSourceFingerprint") != (fingerprint or compute_product_fingerprint(root)):
        raise ValueError(STALE)
    required = parse_properties(root/"src/product/vpp"/MANIFEST)
    pinned = parse_properties(stage/"host-vpp-stage.properties")
    if (pinned["vpp.base.revision"] != required["vpp.revision"]
            or pinned["vpp.core.patch.sha256"] != required["vpp.core.patch.sha256"]
            or pinned["vpp.stage.profile"] != "host"):
        raise ValueError("wrong pinned Host stage")
    required.update(DEFAULTS)
    required["source.revision"] = pinned["vpp.base.revision"]
    for key in ("vpp.runtime.closure.sha256", "vpp.source.closure.sha256", "vpp.source.tree.sha256"):
        required[key] = pinned[key]
    for key, value in required.items():
        if data.get(key) != value:
            raise ValueError(f"{manifest}: mismatch {key}")
    for key in data.keys() - DEFAULTS.keys():
        if key.startswith("experiment."):
            raise ValueError(f"{manifest}: unknown {key}")
    for key, name in BINARIES.items():
        path = artifact/name
        if path.resolve(strict=True) != path or not path.is_file() or file_hash(path) != data[key+".sha256"]:
            raise ValueError(f"invalid artifact file: {name}")
        if key in ("rust.core", "vpp.binary") and not os.access(path, os.X_OK):
            raise ValueError(f"not executable: {name}")
    if data.get("productLibManifestSha256") != library_manifest_sha256(artifact):
        raise ValueError("productLibManifestSha256 mismatch")
    return artifact


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--fingerprint", action="store_true")
    action.add_argument("--verify", type=Path)
    action.add_argument("--lock-path", type=Path)
    action.add_argument("--library-manifest", type=Path)
    args = parser.parse_args()
    try:
        if args.fingerprint:
            print(compute_product_fingerprint())
        elif args.lock_path:
            print(artifact_lock_path(args.lock_path))
        elif args.library_manifest:
            print(library_manifest_sha256(args.library_manifest.absolute()))
        else:
            print(verify_artifact_manifest(args.verify))
    except (OSError, KeyError, ValueError, RuntimeError) as exc:
        sys.exit(str(exc))


if __name__ == "__main__":
    main()
