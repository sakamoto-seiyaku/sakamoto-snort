# SAKAMOTO-26 RuntimeService APK daemon artifact hash gate

- Plane Page ID: `9fb18ddc-161f-47d7-a0d0-0233e72c8bb5`
- Created: `2026-07-19T13:16:34.109515+08:00`
- Updated: `2026-07-19T13:16:34.109531+08:00`

---

# SAKAMOTO-26 RuntimeService APK daemon artifact hash gate

## Result

Formal Android run passed on Pixel 6a / Android 16 / arm64-v8a:

`experiments/vpp-nfq-poc/results/sakamoto-26-runtime-artifact-hash-20260719-131457/`

- Normal artifact: expected SHA-256 equals actual; RuntimeService starts and stops cleanly.
- Altered same-ABI artifact: expected normal SHA-256 differs from actual; RuntimeService logs `runtime_start_result=fail reason=artifact_hash_mismatch` before `root_launch=started`; no daemon, control socket, or NFQUEUE hook remains.
- Normal artifact recovery: hash pass, HELLO pass, start/stop cleanup pass.

## Implementation

`build-debug-apk.sh` writes the release expected SHA-256 to `assets/daemon.sha256`. `SnortRuntimeService` hashes the extracted native daemon before invoking `/system/bin/su`.

The harness explicitly pins the normal artifact hash while packaging the altered artifact; it does not regenerate the expected hash from the altered input.

## Evidence

- Normal daemon SHA-256: `a755c370246c340ca1f3d1b04737f013b43b6fad0004b9c1bc9bdb17cb9a2cec`
- Altered daemon SHA-256: `4907e34da4dda3c783c1211f01ffae28cb340973617b2e9f90182323c307a3c3`
- HELLO build ID: `ndk-r29-9d8618263743`

## Boundary

This proves the pre-root hash gate for the debug APK path. Release signing/key trust, key rotation, and an attacker replacing both the asset and native library are not covered.

