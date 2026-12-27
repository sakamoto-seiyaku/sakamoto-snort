# SAKAMOTO-31 RuntimeService notification permission denial

- Plane Page ID: `9fb10181-8f0f-4735-87a8-1924caa8b321`
- Created: `2026-07-19T13:40:24.135833+08:00`
- Updated: `2026-07-19T13:40:24.135856+08:00`

---

# SAKAMOTO-31 Android POC：RuntimeService notification permission denial

状态：通过

## 正式运行

- 设备：Pixel 6a / Android 16 / arm64-v8a / app UID 12540
- run：`20260719-133843`
- daemon SHA-256：`1ba3d1e8b2302d829473d5a87af792dfdb9d9dc3382b949144d0cdef5b0d614f`
- HELLO build id：`ndk-r29-3b9b1cc0851e`
- 原始日志：`experiments/vpp-nfq-poc/results/sakamoto-31-runtime-notification-denial-20260719-133843/run.log`

## 结果

- `POST_NOTIFICATIONS` 明确为 `granted=false`。
- 拒绝授权时 `foreground_service_start=pass`、`runtime_start_result=pass`，root daemon 存在。
- `dumpsys activity services` 显示 `startForegroundCount=1`、`isForeground=true`；拒绝态 notification snapshot 未出现本包 active notification，但 channel 存在且 importance 为 `NONE`。
- 受控停止后 daemon、control socket、NFQUEUE hook 均消失。
- 恢复通知权限后 fresh RuntimeService start/stop 通过且无残留。

## 结论与边界

在当前 Android 16 Pixel 6a debug 组合下，通知权限拒绝不会阻断当前 foreground-service/root runtime 启动边界。该结论不覆盖 release notification UX、用户授权弹窗、OEM 策略、渠道升级或长时间 FGS 限制。

## 失败/偏差

本轮无 harness 或设备失败；保留 denied-running 与 recovery-running 的 activity/notification/runtime 快照，区分 `startForeground` 成功与通知实际展示状态。

