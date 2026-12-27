# SAKAMOTO-23 daemon crash and bounded restart

- Plane Page ID: `eafb9ac3-d64e-4563-9465-67d1b471f74b`
- Created: `2026-07-19T11:53:52.998793+08:00`
- Updated: `2026-07-19T11:53:52.998809+08:00`

---

# SAKAMOTO-23 Android POC: daemon crash and bounded restart boundary

## Result

Crash cleanup GO; automatic restart/backoff HOLD on Pixel 6a / Android 16 / arm64-v8a,
formal run `20260719-115143`.

## Evidence

- `SIGTERM` control path cleaned daemon, socket, and NFQUEUE hooks; recovery passed.
- `SIGABRT` terminated daemon PID `14698`.
- RuntimeService logged `unexpected_root_exit=observed` and
  `unexpected_root_exit_cleanup=pass`.
- No daemon, control socket, or IPv4/IPv6 NFQUEUE hook remained after cleanup.
- No automatic restart occurred within the 5-second bounded observation window.
- Fresh manual start/stop recovery passed.
- APK SHA-256: `5d75428849f1d1a548defea024b91c68970154f7d8bf2354a2d15bbfcc990f89`.
- Daemon SHA-256: `17eabcb7e9bdb967e1d968d952109684d99b9a6011060a9f4e84041dc6d39c82`.

Raw evidence: `experiments/vpp-nfq-poc/results/sakamoto-23-daemon-crash-restart-20260719-115143/`.

## Boundary

The current implementation cleans a crash but does not automatically restart the daemon, which
avoids an unbounded restart loop. Repeated crashes/backoff, service process death, concurrent
stop/kill, permission denial, and release behavior remain unverified.

