# SAKAMOTO-21 RuntimeService foreground service implementation

- Plane Page ID: `4a612b31-56d0-4c05-94ed-a47171d9abef`
- Created: `2026-07-19T11:40:15.952547+08:00`
- Updated: `2026-07-19T11:40:15.952566+08:00`

---

<h1>SAKAMOTO-21 RuntimeService foreground service implementation</h1>
<p><strong>Formal run:</strong> <code>20260719-113743</code> on Pixel 6a / Android 16, simulated USB unplug.</p>
<h2>Change</h2>
<ul>
<li>Added <code>startForeground</code> before root daemon startup.</li>
<li>Added <code>snort-runtime</code> low-importance notification channel and ongoing notification id 1001.</li>
<li>Declared Android <code>specialUse</code> foreground-service type and required permissions.</li>
<li>Debug harness grants <code>POST_NOTIFICATIONS</code> through shell for this POC.</li>
</ul>
<h2>Result</h2>
<p>Foreground state and notification were present after the short startup window, HOME transition, and 5-second lock screen. Local HTTP probe passed. Controlled stop removed daemon, socket, and NFQUEUE hooks.</p>
<p><strong>Decision:</strong> short foreground-service lifecycle GO. User notification permission flow, release UX, reboot, OEM policy, and long-running limits remain unverified.</p>
<p><strong>Evidence:</strong> <code>experiments/vpp-nfq-poc/results/sakamoto-21-runtime-foreground-implementation-20260719-113743/</code></p>

