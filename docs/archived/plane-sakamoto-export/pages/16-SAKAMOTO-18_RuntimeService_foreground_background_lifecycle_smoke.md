# SAKAMOTO-18 RuntimeService foreground background lifecycle smoke

- Plane Page ID: `ff38b738-ae25-4d98-b083-c165354d77f2`
- Created: `2026-07-19T11:05:41.201143+08:00`
- Updated: `2026-07-19T11:05:41.201164+08:00`

---

<h1>SAKAMOTO-18 RuntimeService foreground/background lifecycle smoke</h1>
<p><strong>Formal run:</strong> <code>20260719-110315</code> on Pixel 6a / Android 16, with simulated USB unplug.</p>
<h2>Result</h2>
<ul>
<li>RuntimeService HELLO passed; daemon, abstract control socket, and dual-stack NFQUEUE hooks remained present after HOME and a 5-second lock-screen interval.</li>
<li>A deterministic <code>adb reverse</code> local HTTP probe returned <code>HTTP/1.0 200 OK</code> in 9 ms.</li>
<li>Controlled stop removed the daemon, socket, and hooks.</li>
<li><code>dumpsys activity services</code> reported <code>startForegroundCount:0</code>; no notification from the app package was observed.</li>
</ul>
<p><strong>Decision:</strong> lifecycle smoke GO; Android foreground-service requirement HOLD.</p>
<p><strong>Evidence:</strong> <code>experiments/vpp-nfq-poc/results/sakamoto-18-runtime-foreground-20260719-110315/</code></p>
<p>First external HTTP target attempt <code>20260719-110053</code> timed out and is retained only as harness/network evidence; it was replaced by the deterministic local reverse probe.</p>

