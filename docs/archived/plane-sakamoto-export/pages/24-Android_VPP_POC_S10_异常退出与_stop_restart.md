# Android VPP POC S10 异常退出与 stop/restart

- Plane Page ID: `dc91efc0-145c-47ef-b584-0ea558fa38f0`
- Created: `2026-07-18T23:56:29.417045+08:00`
- Updated: `2026-07-18T23:59:52.541779+08:00`

---

<h1>SAKAMOTO-10：Android VPP 异常退出与 stop/restart</h1><p><strong>状态：</strong>通过，GO。</p><p>Pixel 6a / Android 16 / arm64-v8a / app UID 12540。使用 <code>run-as com.sakamoto.snort.vpnlite /system/bin/kill -TERM &lt;vpp-pid&gt;</code>，不使用 su；测试前 <code>dumpsys battery unplug</code>，结束 reset。</p><h2>失败与修正</h2><p>首次运行发现 SIGTERM 后旧 VPP PID 为 <code>State: Z (zombie)</code>，<code>api.sock</code> 残留。原 monitor 只有有限 CLI 轮询，不持续 waitpid，也不清理 runtime socket。最小修复：monitor 持续 waitpid(WNOHANG)，异常退出后回收 child 并清理 api.sock/cli.sock/statseg.sock；stop 对 ECHILD/ESRCH 做幂等处理。</p><p>中间假回归来自 APK 错打入 release-no-multiarch stage（VPP SHA e439...）；正式 stage 必须是 android-vpp-api-stage（VPP SHA ebbb2c1bdfe20bbde1123e8182144911fe9ab6a83f01b898ee75b2fc745ff0dd）。</p><h2>正式结果</h2><ul><li>run_id 20260718-235841；APK SHA c5621f57f44fd496120e747934850f54389d7c0e91442c62f390da73e64bff9e。</li><li>initial VPP PID 5330；app UID SIGTERM accepted；old PID absent，zombie absent，api socket absent。</li><li>异常后 Rust control open_rc=-3，符合 dead-child 边界。</li><li>显式 stop 后 restart VPP PID 5613；Rust typed status/set/clear pass。</li><li>battery reset 后 USB powered=true；无 UID 12540 残留。</li></ul><p>原始证据：<code>experiments/vpp-nfq-poc/results/sakamoto-10-abnormal-restart-20260718-235841/</code>。边界：未覆盖 crash signal、Android service/process death、自动重启策略或 stop/child-exit 并发竞态。</p>
