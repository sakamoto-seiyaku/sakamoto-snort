"""Run the requested Host variant, including its original failure bounds."""
import os
from pathlib import Path
import resource
import subprocess

ROOT = Path(__file__).resolve().parents[4]
DIRECTORY = Path(os.environ.get(
    "SAKAMOTO_HOST_FIXTURES_DIR", ROOT / "build-output/host-tests/fixtures")).resolve()
# LeakSanitizer cannot walk processes under the ptrace runner.
ASAN = {"ASAN_OPTIONS": "detect_leaks=0:handle_segv=0"}
TUN = {"SAKAMOTO_PRODUCT_TUN_IO_CPU_ID": "3"}


def disable_core_dumps():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def run(name, *, timeout=None, environment=None, source_variable=None):
    binary = DIRECTORY / ("sakamoto-fixture-" + name)
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise SystemExit(f"Missing executable fixture: {binary}")
    result = subprocess.run([binary], timeout=timeout, text=True, stdout=subprocess.PIPE,
                            env={**os.environ, **(environment or {})})
    if result.returncode:
        print(result.stdout, end="", flush=True)
        result.check_returncode()
    header, _, output = result.stdout.partition("\n")
    target, _, origin = header.partition("\t")
    if target != "fixture=" + binary.name:
        raise SystemExit(f"Wrong fixture for {binary}: {header!r}")
    if name == "root-dns-admission-as":
        # The standalone driver may pass the comparison variable. It is
        # never an authority for the production fixture's source identity.
        adapter = ROOT / "src/product/adapters/root/product_root_nfqueue_adapter.c"
        if origin != str(adapter.resolve()):
            raise SystemExit(f"{binary} built from {origin!r}, expected {adapter}")
    elif source_variable:
        configured = os.environ.get(source_variable)
        expected = str(Path(configured).resolve()) if configured else ""
        # A pin-checked native input may have been supplied only at configure
        # time. A legacy adapter, however, must always be explicitly selected.
        if source_variable == "SAKAMOTO_TEST_VPP_BUFFER_FUNCS" and not configured:
            if not origin:
                raise SystemExit(f"Missing pinned VPP source identity: {binary}")
        elif not expected or origin != expected:
            raise SystemExit(f"{binary} built from {origin!r}, expected {source_variable}={expected!r}")
    print(output, end="", flush=True)


if __name__ == "__main__":
    disable_core_dumps()
    run("root-dns-admission-legacy", timeout=15, environment=ASAN,
        source_variable="SAKAMOTO_ROOT_ADMISSION_LEGACY_SOURCE")
