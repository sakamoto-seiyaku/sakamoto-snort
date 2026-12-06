#!/usr/bin/env python3
"""Deterministic APK Java/DEX incremental bytecode cache (v2).

Avoids leaking random mktemp directory names into cache keys by keying source
files by logical root label (LABEL=PATH, or directory basename when unlabeled)
and relative path inside that root, while fingerprinting the build pipeline,
explicit flavor parameters, and hashed binary/JAR tool inputs (e.g. android.jar).

Usage:
    apk-bytecode-cache.py --cache DIR --pipeline SCRIPT \
        --sources LABEL=DIR [--sources ...] \
        [--flavor KEY=VALUE ...] \
        [--file-hash LABEL=PATH ...] \
        (check|record)
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

BYTECODE_CACHE_SCHEMA = "sakamoto-apk-bytecode-cache/v2"
STATE_FILE_NAME = "bytecode-state.json"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def parse_labeled_path(spec: str, flag_name: str) -> tuple[str, Path]:
    if "=" in spec:
        label, raw_path = spec.split("=", 1)
        if not label or "/" in label or "\\" in label or ".." in label:
            raise ValueError(f"invalid {flag_name} label: {label!r}")
        return label, Path(raw_path).resolve()
    resolved = Path(spec).resolve()
    return resolved.name, resolved


def collect_java_sources(source_roots: list[str]) -> dict[str, str]:
    hashes: dict[str, str] = {}
    seen_labels: set[str] = set()
    for spec in source_roots:
        label, directory = parse_labeled_path(spec, "--sources")
        if label in seen_labels:
            raise ValueError(f"duplicate source-root label: {label}")
        seen_labels.add(label)
        if not directory.is_dir():
            raise FileNotFoundError(f"Java source root does not exist: {directory}")
        for path in sorted(directory.rglob("*.java")):
            rel = path.relative_to(directory).as_posix()
            hashes[f"src:{label}/{rel}"] = sha256_file(path)
    if not hashes:
        raise ValueError("no .java source files found under --sources")
    return hashes


def add_flavors(inputs: dict[str, str], flavors: list[str]) -> None:
    for item in sorted(flavors):
        if "=" not in item:
            raise ValueError(f"invalid --flavor (expected KEY=VALUE): {item}")
        key, value = item.split("=", 1)
        if not key:
            raise ValueError(f"empty --flavor key: {item}")
        inputs[f"flavor:{key}"] = value


def add_file_hashes(inputs: dict[str, str], file_specs: list[str]) -> None:
    seen_labels: set[str] = set()
    for spec in sorted(file_specs):
        label, path = parse_labeled_path(spec, "--file-hash")
        if label in seen_labels:
            raise ValueError(f"duplicate --file-hash label: {label}")
        seen_labels.add(label)
        if not path.is_file():
            raise FileNotFoundError(f"--file-hash target does not exist: {path}")
        inputs[f"file:{label}"] = sha256_file(path)


def build_fingerprint(
    source_hashes: dict[str, str],
    pipeline: Path,
    flavors: list[str],
    file_hashes: list[str],
) -> dict[str, str]:
    inputs: dict[str, str] = {
        "meta:schema": BYTECODE_CACHE_SCHEMA,
        "meta:pipeline_sha256": sha256_file(pipeline.resolve()),
    }
    add_flavors(inputs, flavors)
    add_file_hashes(inputs, file_hashes)
    inputs.update(source_hashes)
    return dict(sorted(inputs.items()))


def load_state(state_path: Path) -> dict | None:
    if not state_path.is_file():
        return None
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or data.get("schema") != BYTECODE_CACHE_SCHEMA:
        return None
    return data


def write_state_atomic(state_path: Path, payload: dict) -> None:
    tmp_state = state_path.parent / f".{state_path.name}.tmp.{os.getpid()}"
    tmp_state.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.replace(tmp_state, state_path)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--pipeline", type=Path, required=True)
    parser.add_argument("--sources", action="append", required=True)
    parser.add_argument("--flavor", action="append", default=[])
    parser.add_argument("--file-hash", action="append", default=[])
    parser.add_argument("action", choices=("check", "record"))
    args = parser.parse_args()

    cache_dir = args.cache
    state_path = cache_dir / STATE_FILE_NAME
    dex_file = cache_dir / "dex" / "classes.dex"
    classes_dir = cache_dir / "classes"

    source_hashes = collect_java_sources(args.sources)
    inputs = build_fingerprint(source_hashes, args.pipeline, args.flavor, args.file_hash)

    if args.action == "check":
        prev = load_state(state_path)
        if (
            prev is not None
            and prev.get("inputs") == inputs
            and dex_file.is_file()
            and prev.get("dex_sha256") == sha256_file(dex_file)
            and classes_dir.is_dir()
            and any(classes_dir.rglob("*.class"))
        ):
            return 0
        return 1

    if not dex_file.is_file():
        raise RuntimeError(f"cannot record bytecode state without {dex_file}")
    cache_dir.mkdir(parents=True, exist_ok=True)
    write_state_atomic(
        state_path,
        {
            "schema": BYTECODE_CACHE_SCHEMA,
            "inputs": inputs,
            "dex_sha256": sha256_file(dex_file),
        },
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
