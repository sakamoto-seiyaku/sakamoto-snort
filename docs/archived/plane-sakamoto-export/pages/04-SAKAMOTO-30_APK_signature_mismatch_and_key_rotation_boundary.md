# SAKAMOTO-30 APK signature mismatch and key rotation boundary

- Plane Page ID: `706ead12-fc47-4691-81f9-685558fbc40e`
- Created: `2026-07-19T13:36:00.298334+08:00`
- Updated: `2026-07-19T13:36:00.298352+08:00`

---

# SAKAMOTO-30 APK signature mismatch and key rotation boundary

Formal run: `experiments/vpp-nfq-poc/results/sakamoto-30-apk-signature-rotation-20260719-133513/`

- Original debug APK installed successfully.
- Same package signed with alternate key was rejected with `INSTALL_FAILED_UPDATE_INCOMPATIBLE`.
- Original package remained installed.
- Original-signature RuntimeService recovery start/stop passed with no daemon/socket/NFQUEUE residue.

The first harness run `20260719-133246` used a wrong apksigner path and did not reach device verification; the corrected path is recorded in the journal.

Conclusion: same-package key mismatch fails closed. Release signing lineage, staged key migration, and interrupted upgrade recovery remain open.

