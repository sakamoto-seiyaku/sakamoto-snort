# Android VPP POC S11 Rust persistent client reconnect

- Plane Page ID: `a38291af-8c15-4e48-ba46-4e21e63c8140`
- Created: `2026-07-19T00:11:50.476618+08:00`
- Updated: `2026-07-19T00:11:50.476635+08:00`

---

<h1>SAKAMOTO-11：Android Rust persistent client reconnect</h1><p><strong>状态：</strong>通过，GO。</p><p>Pixel 6a / Android 16 / arm64-v8a / app UID 12540。Rust staticlib 只通过稳定 C ABI opaque client 调用 VAPI；marker 由 run-as 创建，不使用 su；测试前 battery unplug，结束 reset。</p><h2>失败与修正</h2><p>首次运行中 stale_status_rc=-5 正确表示旧连接失效，但 stale_close_rc=-7 使 probe 过早失败。-7 是 VAPI disconnect close error，不是 stale status 假成功；修正为记录并接受该预期断连结果，继续等待 fresh handle。</p><h2>正式结果</h2><ul><li>run_id 20260719-000932；APK SHA ba01c6e898f9c732b50ddbed34ce9c8fadaf71005a622769393f219d63e5bdc5；VPP SHA ebbb2c1bdfe20bbde1123e8182144911fe9ab6a83f01b898ee75b2fc745ff0dd。</li><li>initial PID 7045；initial_open/status rc=0。</li><li>VPP stop 后 stale_status_rc=-5；stale_close_rc=-7（expected disconnect）。</li><li>restart PID 7205；fresh_open/status/close 全部 rc=0。</li><li>USB reset 后 true；无 UID 12540 残留。</li></ul><p>原始证据：<code>experiments/vpp-nfq-poc/results/sakamoto-11-rust-reconnect-20260719-000932/</code>。边界：未定义自动 backoff、health polling、in-flight recovery、command replay 或并发 reconnect ownership。</p>
