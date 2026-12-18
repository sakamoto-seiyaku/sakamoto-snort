# Product regression tests

From the repository root:

```sh
tests/run-core-regression.sh --host
tests/run-core-regression.sh --pixel6a
```

`tests/run-core-regression.sh --host` is the default Host gate. It locks and reuses
`build-output/host-tests` and `build-output/host-hev-tests` with assertions enabled.
It runs offline tests and doctests for the [11-crate workspace](../Cargo.toml)
with the root [Cargo.lock](../Cargo.lock), separate fault-hook and Release checks,
root and HEV CTest cases, Shell/Python contracts, Android Debug and Release Candidate
Java compilation, and architecture checks.

The [seven C areas](../docs/current/README.md#code-responsibilities) are
`core`, `runtime`, `adapters`, `bridge`, `native`, `vpp` and `include`.
CMake prebuilds the native fixtures. Ordinary [Host tests](host/README.md)
run those binaries; see the [inventory](host/gate/inventory.toml) for test ownership
and the distinction between daily checks and separate qualification runs.

`--pixel6a` targets `28201JEGR0XPAJ`; use `--device SERIAL` for another
prepared Android test device. The [S332 smoke](device/s332-debug-query.py)
starts and stops Root and VPN in sequence, applies rules through the debug UI,
checks allowed/denied HTTP, UDP blocking, DNS query/answer across Activity
backgrounding, and compares stopped UI history with an independent Host read
of the same SQLite store. It restores the original rules and observation data.

Use an unlocked, stopped test device with the debug runtime already initialized,
KernelSU access for the app, and Android VPN consent. The Host peer must be
reachable from the device (TCP 18080 and UDP 44445), and the device needs
UDP DNS access to `1.1.1.1:53`. Set `SAKAMOTO_CORE_PEER_IPV4` if the Host's
route to the device does not select the reachable address. The runner reuses
the installed APK; set `SAKAMOTO_CORE_APK` only for an intentional in-place
update with an existing build. It uses the retained S61 Host artifact in
`build-output/s61-recognition-20261102/product-vpp-host` by default; set
`SAKAMOTO_CORE_HOST_ARTIFACT` to use another compatible Product Host build.
The runner then checks [S344 control IPC](device/s344-control-ipc.py) in the same
session. Set `SAKAMOTO_CORE_CONTROL_CLIENT` to select an existing arm64
`sakamoto-control` binary. The printed evidence directory contains
`s332/device-result.json` and `s344/`. The runner and direct S332 invocations use the same
per-device lock; a second invocation for that serial exits before touching it.

If WSL's Windows ADB bridge times out and a local SDK ADB server already sees
the device, select that server through the same repository wrapper:

```sh
SAKAMOTO_ADB=/home/js/Android/Sdk/platform-tools/adb \
  ADB_SERVER_SOCKET=tcp:127.0.0.1:5037 bash tests/run-core-regression.sh --pixel6a
```

## Test source map

| Directory | Purpose |
| --- | --- |
| [host](host/README.md) | C semantic/ABI tests and source/build contract checks registered by root CMake |
| [android](android/) | Host-side Java/native Android contract checks; not device acceptance by themselves |
| [device](device/) | Core smoke, scoped collectors and fixtures still used by live contracts or independent evidence verifiers |
| [evidence](evidence/) | Independent raw-evidence/source-identity verifiers and negative witnesses |
| [integration](integration/README.md) | Retained migration harnesses and archive routing, not the current acceptance entry |
| [archive](archive/README.md) | Historical non-runnable test/tool records |

Use the [testing evidence map](../docs/testing/README.md) for broader qualification.
The [historical device archive](archive/device-legacy-202612/README.md) holds
one-off scripts that are no longer test entrypoints.

The removed C++ daemon/model is not a fixture or implementation reference.
Device operations must use [`dev/adb`](../dev/adb) and an explicitly scoped device.
Host PASS is not Product/device/release PASS.

The [S319 observation shutdown regression](evidence/s319_shutdown_prefix.py)
generates actual Adapter QUERY/STOPPED records and exercises the real C transport,
consumer close and SQLite reopen with explicit existing Host dependencies and a
persistent Product Cargo cache. Its five native shutdown methods are ignored by
ordinary `cargo test`. From the repository root, with the Host artifact,
pinned VPP stage and configured `build-output/host-tests` tree in place, run:

```sh
rtk proxy python3 -B tests/evidence/s319_shutdown_prefix.py \
  --host-artifact build-output/product-vpp-host \
  --vpp-include build-output/product-vpp-host-stage-s296/source/build-root/install-vpp-native/vpp/include \
  --target-dir build-output/.cache-v2/cargo/host \
  --output "build-output/s319-shutdown-prefix-$(date +%Y%m%d-%H%M%S)"
```

Use a fresh output directory for each run. The
[S319 evidence record](../docs/testing/2026-10-27_S319_DNS_ANSWER_CACHE.md#reproduction-and-retained-evidence)
preserves the historical pre-v2 baseline commands; use the Build Cache v2
target above for current runs.

The [S319 allocation-history regression](evidence/s319_cache_resource.py) uses
the same explicit Host dependency arguments. It injects actual Adapter `malloc`
failures across Root/VPN, UDP/TCP and both address families, then validates all
120 decoded records through normal SQLite close/reopen. Its integration method
is also ignored by ordinary `cargo test`; use the documented runner.

The [S320 coalescing record](../docs/testing/2026-10-27_S320_DNS_COALESCING.md)
qualifies the public Core, real transport and controlled Adapter seams separately
from ordinary App device evidence. Its [capacity reply regression](evidence/test_s320_capacity_reply.py)
checks actual reply IDs, exact same-view cache ages and negative data/source
mutations; the device runner retains complete normal histories and original
failed attempts.

POC source, historical recipes and reference-tool retirement are classified in
the [experiment catalog](../experiments/README.md). Its checks inspect paths and
guards only; they do not run historical experiments.

The [S332 report](../docs/testing/2026-11-02_S332_DEBUG_QUERY.md) records the
original qualification. Producerless Java Activity checks are
[historical records](archive/activity-channel-20261102/README.md).
