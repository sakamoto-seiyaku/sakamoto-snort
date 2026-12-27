# SAKAMOTO-19 RuntimeService short Doze differential

- Plane Page ID: `79a9ecec-2158-4281-831b-3cd8badf0fa2`
- Created: `2026-07-19T11:09:59.937142+08:00`
- Updated: `2026-07-19T11:09:59.937163+08:00`

---

<h1>SAKAMOTO-19 RuntimeService short Doze differential</h1>
<p><strong>Formal run:</strong> <code>20260719-110805</code> on Pixel 6a / Android 16, with simulated USB unplug.</p>
<h2>Result</h2>
<ul>
<li>Baseline local HTTP probe passed.</li>
<li><code>dumpsys deviceidle force-idle</code> entered deep Doze: screen off, <code>mWakefulness=Dozing</code>, <code>mState=IDLE</code>.</li>
<li>During 10 seconds of Doze, daemon, control socket, and dual-stack NFQUEUE hooks remained present.</li>
<li>After unforce/wake, the local HTTP probe passed; controlled stop removed all residue.</li>
</ul>
<p><strong>Decision:</strong> short Doze retention and wake recovery GO. This is not long-term battery or natural-Doze certification; SAKAMOTO-18 foreground-service HOLD remains.</p>
<p><strong>Evidence:</strong> <code>experiments/vpp-nfq-poc/results/sakamoto-19-runtime-doze-20260719-110805/</code></p>

