#!/usr/bin/env python3
"""Build/run the external T23 public-store fault probe against current Rust."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time

import host_cargo

ROOT = Path(__file__).resolve().parents[2]
p = argparse.ArgumentParser()
p.add_argument("--output", type=Path, required=True)
host_cargo.add_target_argument(p)
a = p.parse_args()
target = host_cargo.host_target(a.target_dir)
out = a.output.resolve()
out.mkdir(parents=True, exist_ok=False)


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


probe = ROOT / "tests/host/t23_store_fault_probe.rs"
paths = host_cargo.store_probe_sources() + [
    str(probe.relative_to(ROOT)), str(Path(__file__).resolve().relative_to(ROOT)),
]
result = dict(status="HOLD", started_ns=time.time_ns(), cargo_target_dir=str(target),
              source_hashes={name: digest(ROOT/name) for name in paths}, commands=[])
for name in paths:
    destination = out / "source" / name
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes((ROOT/name).read_bytes())
env = {k: v for k, v in os.environ.items() if not k.startswith("SAKAMOTO_PRODUCT_VAPI_")}


def run(label, command):
    argv = list(map(str, command))
    with (out / (label + ".log")).open("w") as log:
        proc = subprocess.run(argv, cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)
    result["commands"].append(dict(label=label, argv=argv, code=proc.returncode))
    assert proc.returncode == 0, label


try:
    with host_cargo.locked_cargo(target, out, env):
        host_cargo.build_store_probe(run, probe, out, dependencies=("rusqlite", "serde_json"))
    run("run", [out / "probe", out])
    assert result["source_hashes"] == {name: digest(ROOT/name) for name in paths}
    result["status"] = "PASS"
finally:
    result["completed_ns"] = time.time_ns()
    result["files"] = {str(f.relative_to(out)): digest(f) for f in out.rglob("*") if f.is_file()}
    (out/"result.json").write_text(json.dumps(result, indent=2)+"\n")
print(json.dumps({"status": result["status"]}))
