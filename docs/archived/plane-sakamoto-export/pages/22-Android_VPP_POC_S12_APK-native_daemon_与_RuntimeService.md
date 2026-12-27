# Android VPP POC S12 APK-native daemon 与 RuntimeService

- Plane Page ID: `d3d23a1b-2594-4fff-999c-93162c638336`
- Created: `2026-07-19T00:42:48.390839+08:00`
- Updated: `2026-07-19T00:44:55.808505+08:00`

---

# Android VPP POC S12：APK-native daemon packaging 与 RuntimeService HELLO gate

**状态：**通过，GO。

## 目标

验证 `build-output/apk-native/lib/arm64-v8a/libsucre_snortd.so` 能进入 APK，普通 APK
Service 能定位 `nativeLibraryDir` 中的 ELF，经 KernelSU root path 启动 daemon，并用
vNext `HELLO` 在报告启动成功前校验 `artifactAbi`、`daemonBuildId` 和 capability。

## 设备与证据

- Pixel 6a / Android 16 / `arm64-v8a` / package UID `12540`。
- 正式运行：`20260719-004405`。
- APK SHA-256：`9309b5d6dcac3509fc4da585a0e33469e720b93ed13d0f68325b401b4cc8a21c`。
- daemon SHA-256：`fe2b15dc87d28404e4c6c912ecbc9dea658104b0666e604519b8113a22f00b57`。
- 原始证据：`experiments/vpp-nfq-poc/results/sakamoto-12-runtime-service-20260719-004405/`。

## 失败链与修正

1. `ProcessBuilder("su", ...)`：app UID 的 PATH 中没有 `su`，返回 `error=2`。
2. 改为 `/system/bin/su`：KernelSU 未授权时，app mount namespace 仍看不到该路径；ADB
   shell 能看到不代表 app 能看到。
3. KernelSU Manager 对 APK 开启 Superuser 后，root launch 与 HELLO 成功。该授权是本轮
   设备前置条件，不是 APK 可绕过的权限。
4. harness 首次按行首匹配启动标记，但 RuntimeService 日志有毫秒前缀；第二次进程用户
   列按 `root` 匹配，但 Android `ps` 输出数字 UID `0`。两次均为 harness 假失败，已修正。
5. 初版停止只 `Process.destroy()/waitFor()`，`su` exec daemon 后无法可靠回收真实进程。
   修正为 root launch 写入 daemon PID，停止时通过 root shell TERM、等待、必要时 KILL。

## 正式结果

```text
root_daemon_pid: 11367
native_library_dir: present, executable
hello_protocol: control-vnext
hello_artifact_abi: arm64-v8a
hello_daemon_build_id: ndk-r29-7c897161e637
hello_capability_snort10_base: true
hello_capability_nfqueue_pass_through: true
hello_result: pass (attempt=12)
runtime_start_result: pass
runtime_stop: pass; no root daemon after stop/cleanup
USB powered after unplug: false
USB powered after reset: true
```

## 边界

本轮只证明 debug APK 的最小 `APK -> KernelSU root -> daemon -> HELLO` 纵向切片。未验证
Android Service/process death、自动重启/backoff、前台服务通知、release signing、升级/回滚
或 crash/tombstone 采集。
