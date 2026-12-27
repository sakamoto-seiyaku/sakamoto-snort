# SAKAMOTO-28 RuntimeService app process death cleanup

- Plane Page ID: `2a78eada-7cc6-46af-8784-58f4cd6e5cc9`
- Created: `2026-07-19T13:27:54.299735+08:00`
- Updated: `2026-07-19T13:27:54.299757+08:00`

---

# SAKAMOTO-28 RuntimeService app process death cleanup

Formal run: `experiments/vpp-nfq-poc/results/sakamoto-28-runtime-app-process-death-20260719-132635/`

- RuntimeService start passed; root daemon PID 7505 was present.
- Android app PID 7462 was killed directly with `SIGKILL`, without `runtimeStop` or manual root cleanup.
- Daemon exited through the parent-death guard; control socket and NFQUEUE hooks were absent.
- Fresh RuntimeService start/stop recovery passed.

Conclusion: direct app process death is contained by the daemon and does not leave observed network residue. OEM-specific kill reasons and tombstone collection remain open.

