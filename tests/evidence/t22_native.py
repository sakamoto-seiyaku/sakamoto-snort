#!/usr/bin/env python3
"""Current Product observation transport: Host/native Rust, sanitizer and ARM builds."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import time

import host_cargo

ROOT = Path(__file__).resolve().parents[2]
NATIVE_PREFIX = "runtime::observation_service::live::tests::"
NATIVE_GROUPS = {
    "rust-native-core": (
        "native_tcp_dns_frames_and_continuation_survive_sqlite_reopen",
        "native_vpn_tcp_dns_frames_and_continuation_survive_sqlite_reopen",
        "native_dns_reply_query_and_alias_identities_survive_sqlite_reopen",
        "native_query_timeout_returns_qualified_coherent_view_then_recovers",
        "native_fresh_queries_work_without_new_packets_while_paused_and_concurrently",
        "native_protocol_labels_survive_transport_query_commit_and_restart",
        "native_blocked_and_flow_channels_persist_independent_identities",
        "native_directional_segments_are_atomic_across_transport_and_restart",
        "native_shutdown_preserves_published_dns_and_flow_prefix",
        "native_shutdown_does_not_follow_future_producer_writes",
        "native_shutdown_with_unseen_queued_flow_preserves_a_coverage_gap",
        "native_process_capacity_isolation_end_and_exit",
    ),
    "rust-native-dns-evidence": (
        "native_root_dns_proxy_identity_and_delivery_survive_sqlite_reopen",
        "native_root_tcp_proxy_identity_and_view_failure_survive_sqlite_reopen",
    ),
    "rust-native-shutdown": (
        "native_shutdown_preserves_stopped_dns_at_producer_disconnect",
        "native_shutdown_preserves_source_linked_stopped_dns_records",
    ),
}


def require(cond: bool, message: str) -> None:
    if not cond:
        raise RuntimeError(message)


def check_native_inventory(source):
    ignored = re.findall(r'#\[ignore\b[^\]]*\]\s*fn\s+(native_\w+)\s*\(', source)
    planned = [name for group in NATIVE_GROUPS.values() for name in group]
    if sorted(ignored) != sorted(planned):
        raise RuntimeError(f"Native groups differ: unassigned={set(ignored)-set(planned)}, "
                           f"stale={set(planned)-set(ignored)}, duplicates={len(planned)-len(set(planned))}")


def select_s315_records(source, destination):
    # The current adapter exports the S315 attempts plus one later admission
    # resource event (token 900, no upstream attempt). Keep the raw export and
    # pass the original 31 attempt records, byte-for-byte, to the S315 oracle.
    raw = source.read_bytes()
    require(len(raw) == 32 * 704, f"S315: expected 32 records of 704 bytes, got {len(raw)} bytes")
    attempts = []
    for offset in range(0, len(raw), 704):
        record = raw[offset:offset+704]
        require(struct.unpack_from("<HBB", record) == (704, 8, 16),
                f"S315: invalid length, version or flags at offset {offset}")
        flags, = struct.unpack_from("<I", record, 648)
        if flags == 9:  # PRODUCT_DNS_PROXY_RECORD | PRODUCT_DNS_PROXY_ADMISSION_RESOURCE
            require(struct.unpack_from("<Q", record, 16) == (900,),
                    f"S315: expected admission token 900 at offset {offset}")
            require(struct.unpack_from("<Q", record, 600) == (0,),
                    f"S315: unexpected admission attempt at offset {offset}")
        else:
            attempts.append(record)
    require(len(attempts) == 31, f"S315: expected 31 attempts, got {len(attempts)}")
    destination.write_bytes(b"".join(attempts))


p = argparse.ArgumentParser()
p.add_argument("--output",type=Path,required=True)
p.add_argument("--host-artifact",type=Path,required=True)
p.add_argument("--host-stage",type=Path,required=True)
p.add_argument("--android-stage",type=Path,required=True)
p.add_argument("--android-cc",type=Path,required=True)
host_cargo.add_target_argument(p)
a = p.parse_args()
target = host_cargo.host_target(a.target_dir)
out = a.output.resolve(); out.mkdir(parents=True,exist_ok=False)
artifact = a.host_artifact.resolve(); stage = a.host_stage.resolve(); android = a.android_stage.resolve()
include = stage/"source/build-root/install-vpp-native/vpp/include"
native = ROOT/"src/product/native/product_observation_transport.c"
env = dict(os.environ,LD_LIBRARY_PATH=str(artifact/"lib"))
digest = lambda file:hashlib.sha256(Path(file).read_bytes()).hexdigest()
result = dict(started_ns=time.time_ns(),status="HOLD",commands=[],
              host_artifact=str(artifact),android_stage=str(android),cargo_target_dir=str(target))
sources = host_cargo.rust_sources() + [
           "tests/evidence/t22_native.py", "tests/host/product_observation_wait_gate.c",
           "tests/host/product_root_dns_adapter_test.py", "tests/host/product_root_dns_adapter_test.c",
           "src/product/native/product_observation_transport.c",
           "src/product/include/sakamoto_product_observation.h",
           "src/product/include/sakamoto/product/sakamoto_product_observation.h",
           "tests/host/product_observation_transport_test.c",
           "tests/host/product_observation_handshake_test.c", "tests/host/product_observation_producer.c", "tests/host/t23_query_delay.c"]
result["source_hashes"] = {name:digest(ROOT/name) for name in sources}
for name in sources:
    destination = out/"source"/name; destination.parent.mkdir(parents=True,exist_ok=True)
    destination.write_bytes((ROOT/name).read_bytes())

def run(label,command,environment=env):
    with (out/(label+".log")).open("w") as log:
        completed = subprocess.run(list(map(str,command)),env=environment,cwd=ROOT,
                                   stdout=log,stderr=subprocess.STDOUT)
    result["commands"].append(dict(label=label,argv=list(map(str,command)),exit_code=completed.returncode))
    require(completed.returncode == 0, f"{label}: command exited with {completed.returncode}")

try:
    check_native_inventory((ROOT/"crates/product-core/src/runtime/observation_service.rs").read_text())
    result["native_groups"] = NATIVE_GROUPS
    common = ["cc","-std=gnu11","-Wall","-Wextra","-Werror","-fno-strict-aliasing",
              "-I"+str(ROOT/"src/product/include"),"-isystem",str(include)]
    libraries = ["-L"+str(artifact/"lib"),"-lsvm","-lvppinfra","-lpthread","-ldl","-lm"]
    for name in ("transport_test","handshake_test","producer"):
        run(name+"-build",common+[ROOT/f"tests/host/product_observation_{name}.c",native,
                                  *libraries,"-o",out/name])
    run("transport-test",[out/"transport_test"])
    run("handshake-test",[out/"handshake_test",f"/tmp/t22-handshake-{os.getpid()}.sock"])
    run("query-delay-build", ["cc", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror",
        ROOT/"tests/host/t23_query_delay.c", "-ldl", "-o", out/"query-delay.so"])
    run("poll-gate-build", ["cc", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror",
        ROOT/"tests/host/product_observation_wait_gate.c", "-ldl", "-pthread", "-o", out/"poll-gate.so"])
    # Use the same prebuilt Root adapter and poll boundary as s319_shutdown_prefix.py.
    for label, case, count in (("s315", "all", 32), ("s317", "tcp-proxy", 24),
                               ("s319", "shutdown-prefix", 16)):
        records = out/f"{label}.bin"
        run(label, ["python3", "-B", ROOT/"tests/host/product_root_dns_adapter_test.py",
                    "--case", case, "--records", records, "--evidence", out/label])
        size = records.stat().st_size
        require(size == count * 704, f"{label}: expected {count * 704} bytes, got {size}")
    select_s315_records(out/"s315.bin", out/"s315-attempts.bin")
    live = dict(env,SAKAMOTO_PRODUCT_VAPI_INCLUDE_DIR=str(include),
                SAKAMOTO_PRODUCT_VAPI_SOURCE=str(artifact/"include/vapi-client-source.c"),SAKAMOTO_PRODUCT_VAPI_LIBRARY_DIR=str(artifact/"lib"),
                SAKAMOTO_PRODUCT_VAPI_GENERATED_DIR=str(artifact/"include/vapi"),
                SAKAMOTO_OBSERVATION_PRODUCER=str(out/"producer"))
    live["SAKAMOTO_PRODUCT_VAPI_REQUIRED"] = "1"
    with host_cargo.locked_cargo(target, out, live):
        environments = {
            "rust-native-core": dict(live, LD_PRELOAD=str(out/"query-delay.so"),
                                     SAKAMOTO_QUERY_DELAY_ARM=str(out/"query-delay.arm")),
            "rust-native-dns-evidence": dict(live, SAKAMOTO_DNS_PROXY_RECORDS=str(out/"s315-attempts.bin"),
                                             SAKAMOTO_DNS_TCP_PROXY_RECORDS=str(out/"s317.bin")),
            "rust-native-shutdown": dict(live, LD_PRELOAD=str(out/"poll-gate.so"),
                                         SAKAMOTO_SHUTDOWN_WAIT_DIR=str(out/"poll-gate"),
                                         SAKAMOTO_DNS_STOP_PREFIX_RECORDS=str(out/"s319.bin")),
        }
        for label, names in NATIVE_GROUPS.items():
            tests = [NATIVE_PREFIX + name for name in names]
            run(label, ["cargo", "test", "--offline", "--locked", "-p", "sakamoto-product-core",
                        "--lib", "--", "--ignored", "--exact", *tests, "--nocapture", "--test-threads=1"],
                environments[label])
            log = out / (label + ".log")
            host_cargo.require_rust_tests(log)
            require(f"test result: ok. {len(names)} passed;" in log.read_text(),
                    f"{label}: expected exactly {len(names)} passing tests")
    run("sanitize-build",common+["-g","-fno-omit-frame-pointer","-no-pie","-fsanitize=address,undefined",
        ROOT/"tests/host/product_observation_transport_test.c",native,*libraries,"-o",out/"transport-sanitize"])
    sanitized = dict(env,ASAN_OPTIONS="detect_leaks=1:halt_on_error=1",UBSAN_OPTIONS="halt_on_error=1")
    run("sanitize",[out/"transport-sanitize"],sanitized)
    arm = [str(a.android_cc.resolve()),"-std=gnu11","-Wall","-Wextra","-Werror","-fno-strict-aliasing",
           "-I"+str(ROOT/"src/product/include"),"-isystem",str(android/"include")]
    for name in ("transport_test","handshake_test"):
        run("arm64-"+name+"-build",arm+[ROOT/f"tests/host/product_observation_{name}.c",native,
            "-L"+str(android/"lib"),"-lsvm","-lvppinfra","-ldl","-lm","-o",out/(name+"-arm64")])
    require(result["source_hashes"] == {name:digest(ROOT/name) for name in sources},
            "source changed during checks")
    result["status"] = "PASS"
    result["instrumented"] = "Product C transport and boundary test; pinned shared libraries uninstrumented"
    result["arm64_runtime"] = "not run by this builder"
finally:
    result["completed_ns"] = time.time_ns()
    result["files"] = {str(file.relative_to(out)):digest(file) for file in out.rglob("*") if file.is_file()}
    (out/"result.json").write_text(json.dumps(result,indent=2)+"\n")
print(json.dumps({key:result[key] for key in ("status","instrumented","arm64_runtime")},indent=2))
