# SAKAMOTO-27 RuntimeService live KernelSU permission revocation

- Plane Page ID: `cec3afe6-82d0-48ac-9e24-841da2fc040c`
- Created: `2026-07-19T13:24:45.738850+08:00`
- Updated: `2026-07-19T13:24:45.738866+08:00`

---

# SAKAMOTO-27 RuntimeService live KernelSU permission revocation

Formal run: `experiments/vpp-nfq-poc/results/sakamoto-27-runtime-live-revocation-20260719-132309/`

- Authorized RuntimeService start passed and root daemon was present.
- KernelSU app allow byte was changed to `0` without reboot.
- App force-stop removed daemon, control socket, and NFQUEUE hooks.
- A new RuntimeService start in the same boot still passed: live revoke was not effective without reboot.
- Restoring the allowlist and rebooting enabled fresh start/stop recovery.

The first run `20260719-132054` hit a reboot-to-activity settling race and is preserved as harness-failure evidence; a 2-second post-reboot wait fixed it.

Conclusion: cleanup is correct, but the current KernelSU allowlist mutation is not an immediate revocation mechanism. Runtime revocation policy remains HOLD.

