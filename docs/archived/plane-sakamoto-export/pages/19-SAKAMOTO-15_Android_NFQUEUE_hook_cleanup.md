# SAKAMOTO-15 Android NFQUEUE hook cleanup

- Plane Page ID: `eeb9e726-a075-4e95-b40e-2de1e75de93d`
- Created: `2026-07-19T10:20:27.316109+08:00`
- Updated: `2026-07-19T10:20:27.316125+08:00`

---

<h1>SAKAMOTO-15 Android NFQUEUE hook cleanup</h1>
<p><strong>Status:</strong> PASS / cleanup GO on the tested Android POC path. Product release handoff remains gated by foreground-service, release signing, upgrade/rollback, and crash/tombstone POCs.</p>
<h2>Formal run</h2>
<ul>
<li>Run: <code>20260719-101700</code></li>
<li>Device: Pixel 6a, Android 16, arm64-v8a, package UID 12540</li>
<li>USB power interference: disabled with <code>dumpsys battery unplug</code>; snapshots recorded <code>USB powered: false</code>; reset executed at cleanup</li>
<li>APK SHA-256: <code>31ba5429550070ba7943668fff5613f9b0d55d0a34b08e2d749e9786bd1a2c04</code></li>
<li>Daemon artifact SHA-256: <code>16e45499c0d9aa93af9b720b8c7db21db223fb2a9b34604e4e2f3e003bcdee58</code></li>
<li>HELLO build id: <code>ndk-r29-7e61fe3f68b6</code></li>
</ul>
<h2>Result</h2>
<ul>
<li>Normal RuntimeService start: IPv4/IPv6 chains and NFQUEUE rules present.</li>
<li>Normal stop: daemon absent, control socket absent, hooks/chains absent, cleanup log pass.</li>
<li>APK force-stop without manual root cleanup: daemon and control socket absent; hooks/chains absent; parent monitor and dual-stack cleanup logs present.</li>
<li>Fresh recovery start and stop: passed with no daemon or hook residue.</li>
</ul>
<h2>Implementation</h2>
<p>Added an idempotent IPv4/IPv6 cleanup plan that removes INPUT/OUTPUT jumps, flushes the private chains, and deletes them. Runtime destructors execute cleanup after NFQUEUE workers join. Host NFQUEUE tests pass 13/13.</p>
<h2>Evidence</h2>
<p>Raw local evidence: <code>experiments/vpp-nfq-poc/results/sakamoto-15-runtime-hook-cleanup-20260719-101700/</code></p>
<p>Scope boundary: one Pixel 6a and current KernelSU/root pass-through rules. Partial installation, permission-denied differentiation, release APK, upgrade/rollback, and crash/tombstone collection remain unverified.</p>

