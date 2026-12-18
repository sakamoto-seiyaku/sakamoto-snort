#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo_root"

# Match ControlServer's ancestor checks even when run outside the host gate.
# A private child alone cannot make a writable, non-sticky ancestor trusted.
profile_tmp="$(python3 -B - <<'PY'
import os
from pathlib import Path
import stat
import tempfile

def trusted(directory):
    info = directory.stat()
    if directory == Path("/tmp") and info.st_uid == 0 and info.st_mode & stat.S_ISVTX:
        return True
    return info.st_uid in (0, os.geteuid()) and not info.st_mode & 0o022

for candidate in (os.getenv("TMPDIR"), os.getenv("XDG_RUNTIME_DIR"), "/tmp", Path.home() / ".cache"):
    if not candidate:
        continue
    try:
        base = Path(candidate).resolve(strict=True)
        # Allow 12 bytes for /sk-XXXXXXXX and 73 for the longest session socket.
        if len(os.fsencode(base)) + 12 + 73 > 107:
            continue
        if all(trusted(p) for p in (base, *base.parents) if p != Path("/")):
            print(tempfile.mkdtemp(prefix="sk-", dir=base))
            break
    except OSError:
        continue
else:
    raise SystemExit("Product Core: no short trusted writable TMPDIR for control sockets")
PY
)"
cleanup() {
  product_close_build_cache 2>/dev/null || true
  rm -rf -- "$profile_tmp"
}
trap cleanup EXIT
chmod 0700 "$profile_tmp"
# shellcheck source=tools/product/build-cache.sh
source "$repo_root/tools/product/build-cache.sh"
# shellcheck source=tests/host/gate/sccache_env.sh
source "$repo_root/tests/host/gate/sccache_env.sh"
sakamoto_start_configured_sccache "$repo_root"
export TMPDIR="$profile_tmp"

toolchain=("cargo=$(cargo --version)" "rustc=$(rustc --version)")

# Always acquire the Build Cache v2 slot directly; never trust external target overrides.
product_open_build_cache "$repo_root" cargo/host "" \
  "profile=host-regression" "${toolchain[@]}"
export CARGO_TARGET_DIR="$PRODUCT_BUILD_CACHE_DIR"
sakamoto_configure_rust_build_env host

# The default test profile must compile and run the Rust test harness without
# requiring a caller-supplied profile override.
cargo test --offline --locked --all-targets \
  -p sakamoto-product-core -p sakamoto-product-native-sys \
  -p sakamoto-product-observation -p sakamoto-product-store \
  -p sakamoto-product-host -p sakamoto-product-runtime-ffi -p sakamoto-control-ipc

# Keep rustc's cfg-only dep-info out of the host release artifacts.
product_open_build_cache "$repo_root" cargo/host-release-cfg "" \
  "profile=host-release-cfg" "${toolchain[@]}"
sakamoto_configure_rust_build_env host
export CARGO_TARGET_DIR="$PRODUCT_BUILD_CACHE_DIR"
for package in sakamoto-product-core sakamoto-product-runtime-ffi; do
  panic_cfg="$(cargo rustc --offline --locked --release -p "$package" --lib -- --print cfg)"
  if ! grep -Fxq 'panic="abort"' <<<"$panic_cfg"; then
    echo "release $package must compile with panic=abort" >&2
    exit 1
  fi
done

echo "sakamoto product core profile contract: PASS"
