# SAKAMOTO-24 RuntimeService root permission denial

- Plane Page ID: `402530cf-976d-4068-99cf-fbf1c3650219`
- Created: `2026-07-19T12:16:59.674081+08:00`
- Updated: `2026-07-19T12:16:59.674101+08:00`

---

# SAKAMOTO-24 Android POC: RuntimeService root permission denial boundary

## Result

GO on Pixel 6a / Android 16 / arm64-v8a, formal run `20260719-121337`.

## Evidence

- KernelSU deny (`allow_su=0`) made app-UID `/system/bin/su` unavailable.
- RuntimeService logged `runtime_start_result=fail` with `IOException`, before HELLO/root daemon creation.
- Denied snapshot contained no root daemon, control socket, or IPv4/IPv6 NFQUEUE hook.
- Restoring `allow_su=1` and rebooting allowed fresh start/stop recovery.
- APK SHA-256: `f47c7dd64bae2ddb7af2008a76e2bbc114b9efb29b1e8c4efc0b75256e8ff880`.
- Daemon SHA-256: `8534f859f5cbb79a98e743517c7114043a182a356a28ffa5f1fb312397708f9d`.

Raw evidence: `experiments/vpp-nfq-poc/results/sakamoto-24-runtime-permission-denial-20260719-121337/`.

## Harness note

Run `20260719-115827` proved the denied boundary but its Manager UI coordinate restore failed.
Formal run `20260719-121337` uses the device's KernelSU v3 profile allow byte with a backup and
reboot, then restores the original authorization and verifies recovery.

## Boundary

This proves one debug APK/device deny and restore cycle. User-facing grant UX, live revocation,
service process death, other root managers, and release policy remain unverified.

