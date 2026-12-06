#!/usr/bin/env python3
"""Stage the NSH Android Java runtime into a build directory without dev hooks.

Excludes NSH's DevActivity, AppActivity, TestAgent, and unused rustls verifier
so neither Release nor Debug APKs ship NSH dev-server or test-agent classes.
Never mutates the Cargo checkout cache.
"""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys

EXCLUDED_FILES = {
    "DevActivity.java",
    "AppActivity.java",
    "TestAgent.java",
    "CertificateVerifier.java",
}


def locate_nsh_java_dir(manifest_path: Path) -> Path:
    cmd = [
        "cargo",
        "metadata",
        "--manifest-path",
        str(manifest_path),
        "--format-version",
        "1",
        "--locked",
        "--offline",
        "--filter-platform",
        "aarch64-linux-android",
    ]
    raw = subprocess.check_output(cmd, text=True)
    meta = json.loads(raw)
    for pkg in meta.get("packages", []):
        if pkg.get("name") == "nsh-platform-android":
            pkg_root = Path(pkg["manifest_path"]).parent
            java_dir = pkg_root / "java"
            if not java_dir.is_dir():
                raise SystemExit(f"nsh-platform-android java dir missing: {java_dir}")
            return java_dir
    raise SystemExit("nsh-platform-android package not found in cargo metadata")


def strip_dev_hooks(rel_path: str, content: str) -> str:
    if rel_path == "com/longbridge/nsh/Mounter.java":
        needle = "        if (ownsSystemBars) DevActivity.systemBars(SystemUi.activity(context), night);\n"
        if needle not in content:
            raise SystemExit("Expected DevActivity.systemBars hook not found in Mounter.java")
        return content.replace(needle, "        // DevActivity excluded from packaged Sakamoto runtime.\n", 1)
    if rel_path == "com/longbridge/nsh/SystemUi.java":
        needle1 = "            if (TestAgent.shownDialog == d) TestAgent.shownDialog = null;\n"
        needle2 = "        TestAgent.shownDialog = shown;\n"
        if needle1 not in content or needle2 not in content:
            raise SystemExit("Expected TestAgent.shownDialog hooks not found in SystemUi.java")
        content = content.replace(needle1, "", 1)
        content = content.replace(needle2, "", 1)
        return content
    return content


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()

    java_src = locate_nsh_java_dir(args.manifest)
    out_dir = args.output
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    staged_count = 0
    for src_file in sorted(java_src.rglob("*.java")):
        if src_file.name in EXCLUDED_FILES:
            continue
        rel = src_file.relative_to(java_src).as_posix()
        dst_file = out_dir / rel
        dst_file.parent.mkdir(parents=True, exist_ok=True)
        text = src_file.read_text(encoding="utf-8")
        text = strip_dev_hooks(rel, text)
        dst_file.write_text(text, encoding="utf-8")
        staged_count += 1

    if staged_count == 0:
        raise SystemExit("No NSH Java runtime sources were staged")
    return 0


if __name__ == "__main__":
    sys.exit(main())
