# SAKAMOTO-16 Android RuntimeService repeated lifecycle residue baseline

- Plane Page ID: `a52d8eff-859e-4453-86f3-3b018f33fc51`
- Created: `2026-07-19T10:47:07.040535+08:00`
- Updated: `2026-07-19T10:47:07.040551+08:00`

---

<h1>SAKAMOTO-16 Android RuntimeService repeated lifecycle residue baseline</h1>
<p><strong>Status:</strong> PASS / short lifecycle repeatability GO. Long-run endurance, foreground service, Doze, APK upgrade/rollback, and SIGKILL cleanup remain separate POCs.</p>
<h2>Formal run</h2>
<ul>
<li>Run: <code>20260719-104415</code></li>
<li>Device: Pixel 6a, Android 16, arm64-v8a, package UID 12540</li>
<li>Power: snapshots with <code>USB powered: false</code>; final cleanup snapshot <code>USB powered: true</code></li>
<li>APK SHA-256: <code>170d9623fd85211c9ef076a7c0039b1b2e9b8cf8e6c135c47c7e730c3543c062</code></li>
<li>Daemon SHA-256: <code>44b34d15b601029fe2434f1358939163dc829f6f0d3e27913fa9597c06f52dd0</code></li>
<li>HELLO build id: <code>ndk-r29-93b6441aa676</code></li>
</ul>
<h2>Result</h2>
<ul>
<li>Pre-existing IPv4/IPv6 private chains and four top-level jumps were normalized without duplicate jumps.</li>
<li>Five normal start/stop cycles passed; each active snapshot had exactly four top-level jumps.</li>
<li>Each stop left no daemon, control socket, NFQUEUE rule, or private chain; cleanup log passed.</li>
<li>APK force-stop without manual root cleanup removed daemon/socket/hooks, parent monitor was observed, and fresh recovery passed.</li>
</ul>
<h2>Harness findings</h2>
<p>Three preliminary runs exposed and fixed multiline adb_su quoting, delayed runtimeStop/start ordering, and a stale Activity process before the final force-stop scenario. They remain in local raw result directories and are excluded from the formal result.</p>
<p>Raw local evidence: <code>experiments/vpp-nfq-poc/results/sakamoto-16-runtime-repeat-20260719-104415/</code></p>

