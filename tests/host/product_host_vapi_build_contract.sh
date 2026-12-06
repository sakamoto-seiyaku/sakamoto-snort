#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
fixture_root="$(mktemp -d "${TMPDIR:-/tmp}/sakamoto-product-host-vapi-build.XXXXXX")"
cleanup() {
  if declare -F product_close_build_cache >/dev/null 2>&1; then
    product_close_build_cache
  fi
  rm -rf -- "$fixture_root"
}
trap cleanup EXIT

# Fixture headers/wrappers remain isolated, but immutable Rust dependencies
# must not be rebuilt into a fresh /tmp target directory for every check.
source "$repo_root/tools/product/build-cache.sh"
product_open_build_cache "$repo_root" cargo/host "$fixture_root" \
  "purpose=vapi-build-contract" \
  "rustc=$(rustc -vV | head -n 1)" \
  "cargo=$(cargo --version)" \
  "compiler=$(cc --version | head -n 1)"

mkdir -p "$fixture_root/include" "$fixture_root/generated/vapi" "$fixture_root/bin"
touch "$fixture_root/vapi-source.c"
# This contract inspects the build invocation; the real patch application is
# covered by the built Host and Android artifacts.
cat >"$fixture_root/bin/patch" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ "$#" == 7 && "$1" == --batch && "$2" == --forward && "$3" == --fuzz=0 &&
   "$4" == -o && "$6" == "$SAKAMOTO_PRODUCT_VAPI_SOURCE" &&
   "$7" == */src/product/vpp/product-vapi-uds.patch && -s "$7" ]]
cp "$6" "$5"
EOF
chmod +x "$fixture_root/bin/patch"

# Exercise the Cargo build-script seam without needing an external VPP tree.
# The compiler wrapper requires Host endian compatibility but rejects warning
# suppressions applied to the whole project-owned translation unit.
cc_wrapper="$fixture_root/cc"
cat >"$cc_wrapper" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
args=" $* "
# Dependencies such as bundled SQLite have their own compiler contract. Keep
# this fixture's fake-header checks scoped to the Product-owned C boundary.
if [[ "$args" == *"/vapi.c "* ]]; then
  # The private upstream object must not export dynamic VAPI entry points.
  required_flags=(-fvisibility=hidden)
elif [[ "$args" != *"/src/product/native/"* ]]; then
  exec "$SAKAMOTO_TEST_REAL_CC" "$@"
else
  required_flags=(-Werror)
  # The observation transport deliberately uses GNU C11; generated VAPI is
  # strict C11 and needs the explicit glibc endian feature switch.
  if [[ "$args" != *"product_observation_transport.c "* ]]; then
    required_flags+=(-D_DEFAULT_SOURCE=1)
  fi
fi
for required in "${required_flags[@]}"; do
  if [[ "$args" != *" $required "* ]]; then
    echo "missing Host generated-VAPI compiler flag: $required" >&2
    exit 1
  fi
done
for forbidden in -Wno-unused-parameter -Wno-sign-compare; do
  if [[ "$args" == *" $forbidden "* ]]; then
    echo "translation-unit-wide generated-VAPI suppression: $forbidden" >&2
    exit 1
  fi
done
output=""
while [[ "$#" -gt 0 ]]; do
  if [[ "$1" == -o && "$#" -ge 2 ]]; then
    output="$2"
    break
  fi
  shift
done
[[ -n "$output" ]] || exit 1
: >"$output"
EOF
chmod +x "$cc_wrapper"

ar_wrapper="$fixture_root/ar"
cat >"$ar_wrapper" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ " $* " != *"libsakamoto_product_"* ]]; then
  exec "$SAKAMOTO_TEST_REAL_AR" "$@"
fi
[[ "$#" -ge 2 ]] || exit 1
: >"$2"
EOF
chmod +x "$ar_wrapper"

CARGO_TARGET_DIR="$PRODUCT_BUILD_CACHE_DIR" \
PATH="$fixture_root/bin:$PATH" \
SAKAMOTO_TEST_REAL_CC="$(command -v cc)" \
SAKAMOTO_TEST_REAL_AR="$(command -v ar)" \
CC="$cc_wrapper" \
AR="$ar_wrapper" \
SAKAMOTO_PRODUCT_VAPI_INCLUDE_DIR="$fixture_root/include" \
SAKAMOTO_PRODUCT_VAPI_GENERATED_DIR="$fixture_root/generated/vapi" \
SAKAMOTO_PRODUCT_VAPI_LIBRARY_DIR="$fixture_root/lib" \
SAKAMOTO_PRODUCT_VAPI_SOURCE="$fixture_root/vapi-source.c" \
SAKAMOTO_PRODUCT_VAPI_REQUIRED=1 \
  cargo check --locked --offline --quiet --manifest-path "$repo_root/Cargo.toml" \
    -p sakamoto-product-core --lib

# Project-owned C must retain -Werror for the same two warning classes emitted
# by generated headers, as well as unrelated compiler diagnostics.
cat >"$fixture_root/owned-unused.c" <<'EOF'
int sakamoto_owned_unused(int value) { return 0; }
EOF
cat >"$fixture_root/owned-sign.c" <<'EOF'
int sakamoto_owned_sign(unsigned left, int right) { return left < right; }
EOF
cat >"$fixture_root/owned-implicit.c" <<'EOF'
int sakamoto_owned_implicit(void) { return undeclared_function(); }
EOF
for warning_source in owned-unused owned-sign owned-implicit; do
  if cc -std=c11 -Wall -Wextra -Werror -D_DEFAULT_SOURCE=1 \
      -c "$fixture_root/$warning_source.c" \
      -o "$fixture_root/$warning_source.o" >/dev/null 2>&1; then
    echo "Host VAPI build weakened -Werror for $warning_source" >&2
    exit 1
  fi
done

echo "sakamoto Product Host generated-VAPI build contract: PASS"
