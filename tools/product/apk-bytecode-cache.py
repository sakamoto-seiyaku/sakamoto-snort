#!/usr/bin/env python3
"""Deterministic APK Java/DEX incremental bytecode cache (v2).

Avoids leaking random mktemp directory names into cache keys by keying source
files by logical root label (LABEL=PATH, or directory basename when unlabeled)
and relative path inside that root.

Supports two invocation modes:
1. State check/record mode (used by build-debug-apk.sh):
   apk-bytecode-cache.py --cache DIR --pipeline SCRIPT --sources LABEL=DIR [--flavor K=V] (check|record)
2. Standalone compile mode (javac + d8):
   apk-bytecode-cache.py --cache-dir DIR --output-dex-dir DIR --javac BIN --d8 BIN \
       --android-jar JAR --min-api N --source-root LABEL=DIR [--flavor K=V]
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

BYTECODE_CACHE_SCHEMA = "sakamoto-apk-bytecode-cache/v2"
STATE_FILE_NAME = "bytecode-state.json"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def parse_source_root(spec: str) -> tuple[str, Path]:
    if "=" in spec:
        label, raw_path = spec.split("=", 1)
        if not label or "/" in label or "\\" in label or ".." in label:
            raise ValueError(f"invalid source-root label: {label!r}")
        return label, Path(raw_path).resolve()
    resolved = Path(spec).resolve()
    return resolved.name, resolved


def collect_java_sources(source_roots: list[str]) -> tuple[list[Path], dict[str, str]]:
    files: list[Path] = []
    hashes: dict[str, str] = {}
    seen_labels: set[str] = set()
    for spec in source_roots:
        label, directory = parse_source_root(spec)
        if label in seen_labels:
            raise ValueError(f"duplicate source-root label: {label}")
        seen_labels.add(label)
        if not directory.is_dir():
            raise FileNotFoundError(f"Java source root does not exist: {directory}")
        for path in sorted(directory.rglob("*.java")):
            rel = path.relative_to(directory).as_posix()
            key = f"src:{label}/{rel}"
            files.append(path)
            hashes[key] = sha256_file(path)
    if not files:
        raise ValueError("no .java source files found under --source-root/--sources")
    return files, hashes


def tool_version(executable: str, flag: str) -> str:
    proc = subprocess.run([executable, flag], text=True, capture_output=True)
    text = (proc.stdout or proc.stderr or "").strip()
    return text.splitlines()[0] if text else ""


def add_flavors(inputs: dict[str, str], flavors: list[str]) -> None:
    for item in sorted(flavors):
        if "=" not in item:
            raise ValueError(f"invalid --flavor (expected KEY=VALUE): {item}")
        k, v = item.split("=", 1)
        inputs[f"flavor:{k}"] = v


def build_check_record_fingerprint(
    source_hashes: dict[str, str],
    pipeline: Path,
    flavors: list[str],
) -> dict[str, str]:
    inputs: dict[str, str] = {
        "meta:schema": BYTECODE_CACHE_SCHEMA,
        "meta:pipeline_sha256": sha256_file(pipeline.resolve()),
    }
    add_flavors(inputs, flavors)
    inputs.update(source_hashes)
    return dict(sorted(inputs.items()))


def build_standalone_fingerprint(
    source_hashes: dict[str, str],
    javac: str,
    d8: str,
    android_jar: Path,
    min_api: str,
    flavors: list[str],
) -> dict[str, str]:
    inputs: dict[str, str] = {
        "meta:schema": BYTECODE_CACHE_SCHEMA,
        "meta:min_api": str(min_api),
        "meta:android_jar_sha256": sha256_file(android_jar),
        "meta:javac_version": tool_version(javac, "-version"),
        "meta:d8_version": tool_version(d8, "--version"),
    }
    add_flavors(inputs, flavors)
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


def copy_dex_outputs(cached_dex_dir: Path, output_dex_dir: Path) -> None:
    output_dex_dir.mkdir(parents=True, exist_ok=True)
    for existing in output_dex_dir.glob("*.dex"):
        existing.unlink()
    dex_files = sorted(cached_dex_dir.glob("*.dex"))
    if not dex_files:
        raise RuntimeError(f"no .dex files produced in {cached_dex_dir}")
    for dex in dex_files:
        shutil.copy2(dex, output_dex_dir / dex.name)


def compile_bytecode(
    java_files: list[Path],
    cache_dir: Path,
    javac: str,
    d8: str,
    android_jar: Path,
    min_api: str,
) -> Path:
    classes_tmp = cache_dir / f".classes.tmp.{os.getpid()}"
    dex_tmp = cache_dir / f".dex.tmp.{os.getpid()}"
    classes_dir = cache_dir / "classes"
    dex_dir = cache_dir / "dex"
    shutil.rmtree(classes_tmp, ignore_errors=True)
    shutil.rmtree(dex_tmp, ignore_errors=True)
    classes_tmp.mkdir(parents=True, exist_ok=True)
    dex_tmp.mkdir(parents=True, exist_ok=True)
    try:
        subprocess.run(
            [
                javac,
                "--release",
                "17",
                "-classpath",
                str(android_jar),
                "-d",
                str(classes_tmp),
                *(str(p) for p in java_files),
            ],
            check=True,
        )
        class_files = sorted(classes_tmp.rglob("*.class"))
        if not class_files:
            raise RuntimeError("javac produced no .class files")
        subprocess.run(
            [
                d8,
                "--min-api",
                str(min_api),
                "--lib",
                str(android_jar),
                "--output",
                str(dex_tmp),
                *(str(p) for p in class_files),
            ],
            check=True,
        )
        shutil.rmtree(classes_dir, ignore_errors=True)
        shutil.rmtree(dex_dir, ignore_errors=True)
        os.replace(classes_tmp, classes_dir)
        os.replace(dex_tmp, dex_dir)
        return dex_dir
    except Exception:
        shutil.rmtree(classes_tmp, ignore_errors=True)
        shutil.rmtree(dex_tmp, ignore_errors=True)
        raise


def run_check_record_mode(args: argparse.Namespace) -> int:
    cache_dir = args.cache
    state_path = cache_dir / STATE_FILE_NAME
    dex_file = cache_dir / "dex" / "classes.dex"
    classes_dir = cache_dir / "classes"

    _, source_hashes = collect_java_sources(args.sources)
    inputs = build_check_record_fingerprint(source_hashes, args.pipeline, args.flavor)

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

    # action == "record"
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


def run_standalone_mode(args: argparse.Namespace) -> int:
    cache_dir = args.cache_dir
    cache_dir.mkdir(parents=True, exist_ok=True)
    state_path = cache_dir / STATE_FILE_NAME
    cached_dex_dir = cache_dir / "dex"

    java_files, source_hashes = collect_java_sources(args.source_root)
    inputs = build_standalone_fingerprint(
        source_hashes,
        args.javac,
        args.d8,
        args.android_jar.resolve(),
        args.min_api,
        args.flavor,
    )

    prev = load_state(state_path)
    if (
        prev is not None
        and prev.get("inputs") == inputs
        and cached_dex_dir.is_dir()
        and any(cached_dex_dir.glob("*.dex"))
    ):
        copy_dex_outputs(cached_dex_dir, args.output_dex_dir)
        print("bytecodeCompile=reuse")
        return 0

    mode = "cold" if prev is None else "changed"
    compile_bytecode(
        java_files,
        cache_dir,
        args.javac,
        args.d8,
        args.android_jar.resolve(),
        args.min_api,
    )
    write_state_atomic(
        state_path,
        {
            "schema": BYTECODE_CACHE_SCHEMA,
            "inputs": inputs,
        },
    )
    copy_dex_outputs(cached_dex_dir, args.output_dex_dir)
    print(f"bytecodeCompile={mode}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    # Mode 1: check/record
    parser.add_argument("--cache", type=Path, default=None)
    parser.add_argument("--pipeline", type=Path, default=None)
    parser.add_argument("--sources", action="append", default=[])
    parser.add_argument("action", nargs="?", choices=("check", "record"))
    # Mode 2: standalone compile
    parser.add_argument("--cache-dir", type=Path, default=None)
    parser.add_argument("--output-dex-dir", type=Path, default=None)
    parser.add_argument("--javac", default=None)
    parser.add_argument("--d8", default=None)
    parser.add_argument("--android-jar", type=Path, default=None)
    parser.add_argument("--min-api", default=None)
    parser.add_argument("--source-root", action="append", default=[])
    # Shared
    parser.add_argument("--flavor", action="append", default=[])
    args = parser.parse_args()

    if args.action is not None:
        if args.cache is None or args.pipeline is None or not args.sources:
            parser.error("check/record mode requires --cache, --pipeline, and --sources")
        return run_check_record_mode(args)

    if (
        args.cache_dir is None
        or args.output_dex_dir is None
        or args.javac is None
        or args.d8 is None
        or args.android_jar is None
        or args.min_api is None
        or not args.source_root
    ):
        parser.error("standalone mode requires --cache-dir, --output-dex-dir, --javac, --d8, --android-jar, --min-api, --source-root")
    return run_standalone_mode(args)


if __name__ == "__main__":
    raise SystemExit(main())
