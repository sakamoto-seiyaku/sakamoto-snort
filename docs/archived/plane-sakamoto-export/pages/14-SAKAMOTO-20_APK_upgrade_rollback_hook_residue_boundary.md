# SAKAMOTO-20 APK upgrade rollback hook residue boundary

- Plane Page ID: `7b9944c1-e401-4378-a00d-5d57117c041e`
- Created: `2026-07-19T11:16:38.932875+08:00`
- Updated: `2026-07-19T11:16:38.932892+08:00`

---

<h1>SAKAMOTO-20 APK upgrade/rollback hook residue boundary</h1>
<p><strong>Formal run:</strong> <code>20260719-111451</code> on Pixel 6a / Android 16, simulated USB unplug.</p>
<h2>Result</h2>
<ul>
<li>Old APK <code>versionCode=1</code>, <code>0.1-poc-old</code> started RuntimeService with four top-level dual-stack jumps.</li>
<li>Upgrade to new APK <code>versionCode=2</code>, <code>0.2-poc-new</code> while active removed old daemon, control socket, and NFQUEUE hooks automatically.</li>
<li>Rollback to old APK while new RuntimeService was active produced the same clean boundary.</li>
<li>New and old versions each restarted and stopped cleanly; no duplicate jumps were observed.</li>
</ul>
<p><strong>Decision:</strong> upgrade/rollback cleanup GO on this device and debug signing pair. Release key rotation, migration compatibility, interrupted install, and OEM rollout remain unverified.</p>
<p><strong>Evidence:</strong> <code>experiments/vpp-nfq-poc/results/sakamoto-20-apk-upgrade-rollback-20260719-111451/</code></p>

