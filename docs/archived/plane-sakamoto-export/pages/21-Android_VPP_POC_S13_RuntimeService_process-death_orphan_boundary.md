# Android VPP POC S13 RuntimeService process-death orphan boundary

- Plane Page ID: `d7b4cc14-ae87-4af0-9eef-e5a594892cee`
- Created: `2026-07-19T00:50:12.840024+08:00`
- Updated: `2026-07-19T00:50:12.840041+08:00`

---

# Android VPP POC S13：RuntimeService process-death 与 root daemon orphan boundary

**状态：**实验通过；产品判定 HOLD。

## 目标

启动 S12 的 APK-native root daemon，强制停止 APK 进程，确认 daemon 是否随 Service 一起退出；
随后用显式 root cleanup 清理，再验证 RuntimeService 是否可以恢复。

## 正式证据

- Pixel 6a / Android 16 / `arm64-v8a` / package UID `12540`。
- run_id：`20260719-004844`。
- APK SHA-256：`9790f36d93045f5f2843b522553d1a4aad05b0119e7edb9959c688ff74f525e6`。
- daemon SHA-256：`fe2b15dc87d28404e4c6c912ecbc9dea658104b0666e604519b8113a22f00b57`。
- 原始日志：`experiments/vpp-nfq-poc/results/sakamoto-13-runtime-process-death-20260719-004844/`。

## 结果

```text
baseline_root_daemon_pid: 11861
after_force_stop: APK absent; daemon alive, PPID 1
explicit_root_cleanup: no daemon
recovery_root_daemon_pid: 12044
recovered_runtime_stop: no daemon
USB powered after unplug/reset: false/true
```

## 失败边界

`am force-stop com.sakamoto.snort.vpnlite` 会杀掉 APK/Service，但不会杀掉已由
`/system/bin/su` exec 的 root daemon；daemon 被 reparent 到 PID 1，继续占用控制 socket 和
NFQUEUE 相关资源。当前只能依赖外部 root `killall` 清理，随后 fresh RuntimeService 可以恢复。

因此 automatic orphan cleanup/restart 为 **HOLD**，阻塞 Android release handoff。必须先决定
并验证 root supervisor、daemon 自清理握手或可接受的系统级 lifecycle 契约；外部 killall 不算
产品自动恢复。

