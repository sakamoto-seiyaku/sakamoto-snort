#!/usr/bin/env bash
set -euo pipefail
repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
fixtures="${SAKAMOTO_HOST_FIXTURES_DIR:-$repo_root/build-output/host-tests/fixtures}"
binary="$fixtures/sakamoto-fixture-s207-owner-assignment"
if [ ! -f "$binary" ] || [ ! -x "$binary" ]; then
  echo "Missing executable fixture: $binary" >&2
  exit 1
fi
output=$("$binary")
printf '%s\n' "$output"
if [ "$output" != "S207 typed owner assignment properties: PASS" ]; then
  echo "Unexpected fixture output: $binary" >&2
  exit 1
fi

python3 -B - "$repo_root" <<'PY_AUDIT'
import re, sys
from pathlib import Path
root=Path(sys.argv[1])
crates = ('product-core', 'product-observation', 'product-store', 'product-native-sys',
          'product-host', 'product-runtime-ffi', 'control-ipc')
for directory in ('src/product', 'app/android-runtime/src/main', *('crates/'+c for c in crates)):
    assert (root/directory).is_dir(), directory
    for p in (root/directory).rglob('*'):
        if p.is_file() and p.suffix in ('.c','.h','.inc','.api','.rs','.java'):
            text=p.read_text()
            assert not re.search(r'flow_domain|FLOW_DOMAIN|FlowDomain',text),p
packet=(root/'src/product/core/packet/product_packet.c').read_text()
assert len(re.findall(r'^product_owner_assign \(',packet,re.M))==1
admit=packet[packet.index('product_packet_admit ('):packet.index('product_packet_owner_guard (')]
assert admit.count('product_owner_assign (')==1
restore=(root/'src/product/vpp/product_packet_graph_internal.h').read_text().split('product_lease_from_metadata (',1)[1].split('invalid_span:',1)[0]
assert not re.search(r'\b(?:product_owner_assign|endpoint_compare|hash_bytes|memcmp)\s*\(',restore)
print('S207 single assignment interface and removed-domain audit: PASS')
PY_AUDIT
