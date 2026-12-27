# Android VPP POC 技术备忘录

- Plane Page ID: `21956f9d-f7f8-4e05-8052-c09e005bfc3e`
- Created: `2026-07-18T11:37:40.243297+08:00`
- Updated: `2026-07-19T00:50:22.919848+08:00`

---

# Android VPP POC 技术备忘录
用途：记录 Android POC 中可复用的技术坑、失败表现、修正方式和最终边界。Plane 工单记录状态，本地 `ANDROID\\_POC\\_EXECUTION\\_JOURNAL.md` 记录逐步执行，原始日志留在仓库 `results/`。
## 执行规则
\\* 只有一台 Android 真机，一次只运行一个 POC。
\\* 每个 POC 只回答一个问题；成功与失败都必须留下可复现证据。
\\* 先记录现象，再记录尝试，最后才写结论。
\\* 明确区分设备是否 root、ADB shell 身份和 APK/VPP 实际运行 UID。
## SAKAMOTO-2：普通 app UID 无 su 完整 VPN 链路复验
\\*\\*状态：\\*\\*通过。
\\*\\*结论：\\*\\*当前 VpnService -> packaged VPP -> HEV -> SOCKS5 可由普通 app UID 在 SELinux `untrusted\\_app` domain 中运行。无 su harness 的 IPv4/IPv6 TCP/UDP allow/drop 8-case 矩阵全部通过。
### 坑：运行身份与设备历史不是一个问题
手机 bootloader 已解锁且做过 root POC，只说明它不能替代“从未 root 设备”的最终发布复验。当前设备 `ro.boot.flash.locked=0`、verified boot=orange；这个边界必须跟随结论保留。
### 坑：旧 harness 隐含依赖 adb\\\_su
历史数据面进程虽然以 app UID 运行，但辅助脚本用 adb\\\_su 启动本地 SOCKS server、读取 app 私有日志和检查进程。新 harness 改为 shell UID 启动辅助 server、run-as 读取 debug APK 私有日志、ps 记录实际进程身份。
### 坑：不能只看最终 last-uid
TCP allow 中，同一 tuple 的早期 owner 查询返回 UID 12540，连接后期查询可能返回 -1。判断必须联合逐次 resolver 日志、VPP UID verdict counter 和外部流量结果。
### 边界：UDP send 不是 UDP proxy end-to-end
UDP case 证明 app 发送、VPP tuple parse、Android owner UID lookup 和 VPP verdict。当前 smoke server 不实现 UDP ASSOCIATE，因此不声明 HEV UDP proxy end-to-end。
```
APK/VPP/HEV: uid=12540, u:r:untrusted\\_app:s0:...
SOCKS POC server: uid=2000, u:r:shell:s0
Raw evidence: experiments/vpp-nfq-poc/results/sakamoto-2-app-uid-no-su-20260718-113816/
```
## SAKAMOTO-3：VpnService protect() 上游防回环
\\*\\*状态：\\*\\*通过，GO。
\\*\\*结论：\\*\\*HEV 每个 SOCKS 上游 socket 都能在 connect 前交给 app 父进程调用真实 `VpnService.protect(fd)`。3 次 IPv4 和 3 次 IPv6 外部目标请求全部成功；强制失败会快速、显式终止，不继续 connect。
### 坑：127.0.0.1 不能证明防回环
旧 SOCKS endpoint 是 `127.0.0.1`。即使 protect 返回 true，也无法证明上游不会重新进入 VPN。本次 server 监听 `0.0.0.0`，HEV 使用设备 WLAN 地址 `192.168.4.151:41080`。VPP TUN tuple 中没有出现 `:41080`，SOCKS server 恰好收到六次连接。
### 坑：HEV fork 子进程不能直接调用 JVM 对象
上游 socket 创建于 `hev\\_socks5\\_client\\_connect()`。保护时机必须位于 socket 创建之后、bind/connect 之前。HEV 子进程通过 Unix `SOCK\\_SEQPACKET` + `SCM\\_RIGHTS` 把 fd 副本交给 app 父进程；父进程线程调用 Java protect 并返回结果。HEV 保留原 fd ownership，并在成功后才继续 connect。
### 失败路径
创建 `force-protect-failure` 后，Java 返回 false，native 记录 `protect result=0`，HEV 关闭原 socket。app 在 584 ms 收到 Connection reset；SOCKS accept 保持 `6 -> 6`。没有静默黑洞或无限回环。
```
IPv4 external targets: 3 requests / 3 protect success / 3 SOCKS accepts
IPv6 external targets: 3 requests / 3 protect success / 3 SOCKS accepts
Raw evidence: experiments/vpp-nfq-poc/results/sakamoto-3-vpn-protect-20260718-120056/
```
POC SOCKS server 解析外部目标 CONNECT 并返回测试 HTTP 200，但不把 payload 真正中继到公网。本实验验证 protect 边界、IPv4/IPv6 目标承载和非递归；不声明公网 SOCKS relay、并发 broker、动态网络切换或最终生产实现。
## SAKAMOTO-4：VPP/HEV 连续 50 次启停
\\*\\*状态：\\*\\*通过，GO。
\\*\\*结果：\\*\\*固定 APK、普通 app UID、`vpp-hev-owner-resolver` 和单轮 IPv4 HTTP 探针，完整执行 50 次 start/stop。启动返回码、HTTP 和 protect 均为 50/50；关键错误为 0。
### 资源趋势
\\* app RSS：151540 / 153228.5 / 154700 KB；首尾 -1700 KB；fd 固定 120。
\\* VPP RSS：126456 / 126756.4 / 127136 KB；首尾 +28 KB；fd 固定 24。
\\* HEV RSS：45968 / 46075.8 / 46208 KB；首尾 -100 KB；fd 固定 121。
每轮停止后 APK/VPP/HEV 残留进程均为 0，`tun0` 均不存在，Android `ip rule` 50/50 恢复执行前基线。未发现 fd 增长或 RSS 单调增长。
### 坑：测试服务容量也属于实验前提
第一次运行从第 33 轮开始 HTTP 失败，但 protect 和 teardown 正常。根因是 SOCKS POC server 硬编码最多 accept 32 次，第 32 次后正常退出。该次运行废弃；server 改为持续 accept 后从第 1 轮完整重跑，50 次全部通过。不能把 harness 容量耗尽误判为数据面生命周期故障。
```
Valid evidence: experiments/vpp-nfq-poc/results/sakamoto-4-vpp-hev-50-cycle-20260718-121742/
Discarded harness-limit run: experiments/vpp-nfq-poc/results/sakamoto-4-vpp-hev-50-cycle-20260718-121124/
```
边界：本票只覆盖短 IPv4 HTTP 流。长连接、并发流、网络切换、系统杀进程、休眠和长时间运行后的 teardown 仍需独立验证。
## SAKAMOTO-5：网络切换与上游故障恢复
\\*\\*状态：\\*\\*代理故障、短时黑洞、当前 Wi-Fi 断开/恢复通过；第二条真实上游网络未验证。
设备：Pixel 6a / Android 16。当前仅发现一条可控上游：Wi-Fi `Openwrt\\_5G`，IPv4 `192.168.4.151/24`，IPv6 `fd76:d462:c4e3:0:3b9a:e320:779f:e3f1/64`。没有可独立控制的第二条蜂窝、USB tether 或其他 Wi-Fi，因此不外推跨网络 handover。
### 场景结果
\\* 正常 IPv4/IPv6 基线：均 HTTP 200。
\\* 停止 SOCKS server：IPv4 Connection reset，app/VPP PID 保持存活；重启 server 后 IPv4/IPv6 均恢复 HTTP 200。
\\* `kill -STOP` SOCKS server：无 HTTP 响应，后续 timeout 出现在 logcat；app/VPP 存活；`kill -CONT` 后 IPv4 恢复 HTTP 200。
\\* `svc wifi disable`：IPv4/IPv6 route 均为空，IPv4 Connection reset；恢复 Wi-Fi 后 IPv4/IPv6 均 HTTP 200。
所有恢复在同一已安装 APK、同一 VPN service 中完成，不需要重装或人工清理。未发现 VPP/HEV 崩溃、无限重试或失控进程。
```
Evidence: experiments/vpp-nfq-poc/results/sakamoto-5-network-recovery-20260718-123309/
```
边界：第二条真实上游网络切换仍 OPEN。该次脚本早期的毫秒展示字段不可信，判定依据是 app epoch 日志、HTTP 结果、PID、路由和 logcat；脚本已改为秒级 lower-bound。
## SAKAMOTO-6：熄屏空闲与唤醒流量恢复
\\*\\*状态：\\*\\*通过，GO；不是长期功耗认证。
初始尝试发现 USB 供电会污染 Doze 观察；正式实验使用 `dumpsys battery unplug` 模拟断电，确认 AC/USB/Wireless powered=false 后从头重跑。另在前置探针后再次确认亮屏，避免屏幕自动超时造成方向错误。
固定条件：Pixel 6a / Android 16 / 电量 100% / USB 模拟断电 / Wi-Fi 连接。APK SHA-256 `c6f60a59431be006a0d13caa92cf35c97f45b2a003d7b84be86b9f87aecaaf00`；VPP SHA-256 `e439686e741cc9066e0e3ace8392c22df5ad943c075715f786180d2cd91f5d35`。
\\* 熄屏窗口 600 秒；Dozing + screen-off 样本 20/20。
\\* app/VPP/HEV 存活样本 22/22。
\\* 熄屏前 IPv4/IPv6 2/2 HTTP 200；唤醒后 IPv4/IPv6 2/2 HTTP 200。
\\* CPU ticks：app 479 -> 499，VPP 933 -> 971，HEV 1 -> 1。
\\* RSS：app 155252 -> 155464 KB，VPP 127448 KB 固定，HEV 46480 KB 固定。
设备级 batterystats：on battery 13m57s，screen off 12m33s，Device full idling 11m57s，partial wakelock 11.092s。该指标包含启动和唤醒前后，不做单 app 精确功耗归因。
```
Evidence: experiments/vpp-nfq-poc/results/sakamoto-6-idle-wake-20260718-124742/
```
结论：当前 idle profile 可以继续进入下一阶段；它在 Doze 窗口保持数据面进程存活并能在唤醒后恢复 IPv4/IPv6。仍不等同于长期电池认证、不同温度/电量曲线或真实物理拔线实验。
## SAKAMOTO-7：5 分钟持续流量风险基线
\\*\\*状态：\\*\\*测试通过；资源稳定 GO，熄屏 TCP 延迟 HOLD 发版。
Pixel 6a / Android 16，APK `575cf3f2eb23f19dc60614563f3ccd282a998f7a77e4bbd6c47cba85179fc3f3`，VPP `e439686e741cc9066e0e3ace8392c22df5ad943c075715f786180d2cd91f5d35`。每轮前执行 `dumpsys battery unplug` 并确认 `USB powered=false`；测量时屏幕关闭，进入 Doze/IDLE，结束执行 `dumpsys battery reset`。
\\* TCP：3 轮 × 300 秒，`142.251.13.94:80`，HTTP/1.0 短连接循环，warm-up 15 秒，15 秒采样。结果：75/75、76/76、76/76 成功，error=0，p95/p99 分别为 4063/4071、4054/4063、4067/4077 ms。
\\* UDP：3 轮 × 300 秒，`8.8.8.8:53`，25 字节 payload tight loop。结果：6,938,262、6,970,444、6,892,774 包，error=0，574,395.919–580,870.333 B/s。
\\* app/VPP/HEV 存活样本 96/96；温度样本 34.2 C；RSS 无持续增长；结束后 battery reset、屏幕 Awake、无残留进程。
### 关键异常
三轮 TCP 都在熄屏 Doze 场景稳定出现约 4 秒延迟，不能按“请求成功”直接放行发版。当前证据只确认与 Doze/后台条件相关，尚不能区分 Android 调度、HEV、VPP 或 mock SOCKS server；下一步需做屏亮 vs 熄屏、前台 service vs 后台 service 对照。
### 边界与修正
当前 SOCKS smoke server 返回固定 HTTP 200，不是真公网 relay；UDP 未实现 UDP ASSOCIATE，因此吞吐是路径/连接 churn 和 app UID 发包基线，不是公网有效吞吐。冒烟还发现 Activity 未转发 `durationSeconds` 及 WSL2 未引用 `/proc/cpuinfo` 被 Windows adb 改写的问题，均已修正后正式运行。
```
Evidence: experiments/vpp-nfq-poc/results/sakamoto-7-throughput-risk-20260718-131158/
```
\\*\\*判定：\\*\\*VPP/HEV 资源稳定，可继续 Android POC；熄屏后台 TCP 发版 HOLD。
## SAKAMOTO-8：Android 打包 VAPI C ABI 与 typed control
\\*\\*状态：\\*\\*通过，GO。
Pixel 6a / Android 16 / 普通 app UID `12540`。APK 打包 generated VAPI client、C ABI shim 和同源 `tun\\_poc\\_plugin`；VPP 通过 app-private `files/vpp/runtime/api.sock` 提供 socksvr。
首次使用旧优化 stage 时，socket 可连接但 status 返回 `-5`，VPP 报 `msg id 65535`。根因是 plugin/client 不同构建产物，且 Android plugin target 缺少 `vlibmemory` 链接依赖。修正为 overlay 增加依赖，重建 `vapiclient vlibmemoryclient tun\\_poc\\_plugin`，并从同一 configure tree 生成 runtime stage。
\\* 5/5 轮 status 读取、owner policy set、status 确认、clear、status 确认全部 rc=0。
\\* JNI/C shim uid=12540，未使用 `su`；USB 模拟断电有效。
\\* 结束后 battery reset、Awake、无 app/VPP 残留。
```
Evidence: experiments/vpp-nfq-poc/results/sakamoto-8-vapi-control-20260718-230446/
```
边界：仍是 POC build stage；generated headers 尚未进入版本化 Rust SDK、Tauri command 或最终发布包。
### 2026-07-18 23:15 重建复验
为排除构建偶然性，从同一 Android configure tree 重新配置并由 CMake 直接重建 `vapiclient`、`vpp` 和 `tun\\_poc\\_plugin`；overlay 同时固化 Android bionic 不使用独立 `pthread/rt` 链接的差异，不再依赖手工补链。
\\* Pixel 6a / Android 16 / app UID `12540`；USB 模拟断电确认 `USB powered=false`。
\\* typed control 5/5 通过，status/set/clear 全部 rc=0；未使用 `su`。
\\* 结束后 battery reset、Awake、无 app/VPP 残留。
```
APK SHA-256: bf4220c69b3be0dabcd36253538bd12c79d2a640fb7ca38937004b952898a309
VPP SHA-256: ebbb2c1bdfe20bbde1123e8182144911fe9ab6a83f01b898ee75b2fc745ff0dd
Evidence: experiments/vpp-nfq-poc/results/sakamoto-8-vapi-control-20260718-231537/
```
## SAKAMOTO-9：Android 打包 Rust FFI 与 typed control
\\*\\*状态：\\*\\*通过，GO。
Rust 编译为 `aarch64-linux-android` staticlib，放入同一普通 app UID APK；JNI 只负责路径和调度，Rust 只调用稳定 C ABI opaque client，generated VAPI 类型继续隐藏在 C shim 内。
\\* Pixel 6a / Android 16 / app UID `12540`；USB 模拟断电确认 `USB powered=false`。
\\* typed status、owner policy set、回读、clear、回读 5/5 通过，全部 rc=0；未使用 `su`。
\\* 结束后 battery reset、Awake、无 app/VPP 残留。
```
APK SHA-256: 3d9e7f8515f2947f5860c421f150cc04cf86b27ac1713116627d5ff32745d204
VPP SHA-256: ebbb2c1bdfe20bbde1123e8182144911fe9ab6a83f01b898ee75b2fc745ff0dd
Evidence: experiments/vpp-nfq-poc/results/sakamoto-9-rust-control-20260718-232407/
```
### 2026-07-18 23:27 格式化后复验
对 Rust 源文件执行 rustfmt 后重新编译、打包、安装并在同一设备重跑；结果保持 5/5 通过，说明格式化不改变控制链行为。
```
APK SHA-256: e6f8963fbd9ec8d6b8192b2194ad56d4b13f7d42a7baf4f9d3dbda9510bd5973
Evidence: experiments/vpp-nfq-poc/results/sakamoto-9-rust-control-20260718-232721/
```
## SAKAMOTO-10：Android VPP 异常退出与 stop/restart
\\*\\*状态：\\*\\*通过，GO。app UID SIGTERM 后 monitor 回收 VPP child，清理 api.sock/cli.sock/statseg.sock；显式 stop/restart 产生新 PID，Rust typed control 恢复。
原始证据：experiments/vpp-nfq-poc/results/sakamoto-10-abnormal-restart-20260718-235841/
边界：未覆盖 crash signal、Android Service/process death、自动重启策略和 stop/child-exit 并发竞态。
## SAKAMOTO-11：Android Rust persistent client stale-handle reconnect
\\*\\*状态：\\*\\*通过，GO。旧 Rust opaque handle 在 VPP stop 后 status 返回 rc=-5，close rc=-7 作为预期断连接受；新 VPP PID ready 后 fresh handle status 通过。
原始证据：experiments/vpp-nfq-poc/results/sakamoto-11-rust-reconnect-20260719-000932/
边界：未定义 automatic backoff、health polling、in-flight recovery、command replay 或并发 reconnect ownership。
## SAKAMOTO-12：APK-native daemon packaging 与 RuntimeService HELLO gate
\\*\\*状态：\\*\\*通过，GO。debug APK 已承载 staged libsucre\\_snortd.so；KernelSU 显式授权后，普通 APK Service 经 root 启动 daemon，校验 HELLO artifactAbi=arm64-v8a、非空 daemonBuildId 和 snort10-base/nfqueue-pass-through capability，停止后无 root daemon 残留。
关键失败经验：app PATH 没有 su；未授权时 app namespace 看不到 /system/bin/su；harness 需接受时间戳日志和 ps 用户列数字 UID 0；su exec 后必须用 daemon PID 通过 root shell 清理，不能只 destroy Java Process。
正式证据：run\\_id=20260719-004405；APK SHA-256=9309b5d6dcac3509fc4da585a0e33469e720b93ed13d0f68325b401b4cc8a21c；daemon SHA-256=fe2b15dc87d28404e4c6c912ecbc9dea658104b0666e604519b8113a22f00b57；USB unplug/reset 分别确认 false/true。
边界：未覆盖 Android Service/process death、自动重启/backoff、前台服务通知、release signing、升级/回滚和 crash/tombstone 采集。
## SAKAMOTO-13：RuntimeService process-death 与 root daemon orphan boundary

**状态：**实验通过，产品判定 HOLD。am force-stop 会杀掉 APK/Service，但 root daemon 被 reparent 到 PID 1，继续存活；外部 root cleanup 后 fresh RuntimeService 可以恢复。

正式证据：run_id=20260719-004844；baseline daemon PID=11861；recovery daemon PID=12044；USB unplug/reset=false/true。

结论：automatic orphan cleanup/restart 阻塞 Android release handoff。必须先验证 root supervisor、daemon 自清理握手或可接受的系统级 lifecycle 契约；外部 killall 不算产品自动恢复。原始日志：experiments/vpp-nfq-poc/results/sakamoto-13-runtime-process-death-20260719-004844/
