# SAKAMOTO-22 supervisor cleanup after daemon SIGKILL

- Plane Page ID: `8f65f2a6-198f-403f-91a4-74a687ff58e5`
- Created: `2026-07-19T11:48:55.670326+08:00`
- Updated: `2026-07-19T11:48:55.670345+08:00`

---

# SAKAMOTO-22 Android POC: supervisor cleanup after daemon SIGKILL

## Result

GO on Pixel 6a / Android 16 / arm64-v8a, formal run `20260719-114641`.

## Evidence

- `SIGTERM`: daemon, control socket, and NFQUEUE hooks cleaned; recovery passed.
- `SIGKILL`: daemon PID `13386` exited; RuntimeService logged `unexpected_root_exit=observed`.
- Supervisor root cleanup logged `unexpected_root_exit_cleanup=pass`.
- Post-cleanup snapshot contained no daemon, control socket, or IPv4/IPv6 NFQUEUE hook.
- Fresh start/stop recovery passed.
- APK SHA-256: `c3b4210e0568024d5ec46e27f52f636fe4b0ab99c31f609d07fbd4dd3d8efcea`.
- Daemon SHA-256: `a62debf145a71c955351742cb10bb441a949f4fe2c45c79ca7e172897f169bfa`.

Raw evidence: `experiments/vpp-nfq-poc/results/sakamoto-22-sigkill-supervisor-20260719-114641/`.

## Failed attempt

Run `20260719-114308` stopped before the signal boundary because Android reported
`BackgroundServiceStartNotAllowedException` during an activity/service transition. The harness
now waits two seconds after `am force-stop` before requesting RuntimeService start. The corrected
formal run passed; the first run remains recorded locally as a harness timing failure.

## Boundary

This proves one SIGKILL recovery on one debug APK/device. Crash backoff, repeated crashes,
concurrent stop/kill, service process death, permission denial, and release behavior remain open.

