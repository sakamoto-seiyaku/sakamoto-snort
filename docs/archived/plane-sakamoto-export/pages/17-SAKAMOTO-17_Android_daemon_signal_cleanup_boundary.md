# SAKAMOTO-17 Android daemon signal cleanup boundary

- Plane Page ID: `f22274d9-c971-4e7f-83c3-38152ee85c26`
- Created: `2026-07-19T10:57:36.954375+08:00`
- Updated: `2026-07-19T10:57:36.954394+08:00`

---

<h1>SAKAMOTO-17 Android daemon signal cleanup boundary</h1>
<p><strong>Run:</strong> <code>20260719-105412</code> on Pixel 6a / Android 16 / UID 12540, with simulated USB unplug during observations.</p>
<h2>Result</h2>
<ul>
<li><strong>SIGTERM:</strong> daemon exits, control socket and dual-stack NFQUEUE hooks disappear, and the destructor cleanup log passes.</li>
<li><strong>SIGKILL:</strong> daemon and control socket disappear, but NFQUEUE hooks remain because the destructor cannot run.</li>
<li><strong>Recovery:</strong> explicit root hook cleanup followed by a fresh RuntimeService start/stop passes.</li>
</ul>
<p><strong>Decision:</strong> experiment complete; graceful cleanup is GO, forced-kill automatic cleanup remains HOLD. Production handoff needs an explicit supervisor or root cleanup boundary.</p>
<h2>Evidence</h2>
<p><code>experiments/vpp-nfq-poc/results/sakamoto-17-daemon-signal-boundary-20260719-105412/</code></p>
<p>APK SHA-256: <code>6c1c374af2a7124c95b421f7fc648c7d233f28d74c2784539d2cc1aeb450d7dd</code></p>
<p>Daemon SHA-256: <code>12eaba5c376fdb7a629dce937500faefde3730115cfcee3a42596cfc5719df7f</code></p>

