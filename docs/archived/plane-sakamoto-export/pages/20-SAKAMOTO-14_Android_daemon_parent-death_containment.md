# SAKAMOTO-14 Android daemon parent-death containment

- Plane Page ID: `2c419714-f545-41c5-abb1-55a981da4ba0`
- Created: `2026-07-19T09:52:54.259300+08:00`
- Updated: `2026-07-19T09:52:54.259317+08:00`

---

# SAKAMOTO-14：Android daemon parent-death containment

状态：进程回收 GO；NFQUEUE/iptables cleanup HOLD。

## 实验

- 设备：Pixel 6a / Android 16 / `arm64-v8a` / UID `12540`。
- 正式 run：`20260719-094838`；USB 模拟断电，unplug 时 `USB powered=false`，结束 reset 后恢复 `true`。
- APK SHA-256：`14dbf9fa022ba503c7a78b57b0da18d4714fc760b8c062a77439993c4fabe845`。
- daemon SHA-256：`5e2c6da707cf2c8cf2c9a11a5d152cb1b145c2ef3cdd7f1cb7db77db7023c198`。
- HELLO build id：`ndk-r29-f0c2da8f030e`。

## 失败方法

1. 首次 run `20260719-092709` 打包了旧 APK-native artifact，guard 日志缺失；判为构建身份错误，先 `bash dev/dev-build-ndk.sh` 再打 APK，并记录两份 hash。
2. 仅使用 `PR_SET_PDEATHSIG(SIGTERM)`：`092955`、`093442`、`093643` 中 guard 已安装，但 `am force-stop` 后 daemon 仍为 `PPID=1`，未收到 shutdown log。控制 socket poll 改为 250ms 也无效。
3. Java `snort-runtime-start` 在线程中 `ProcessBuilder` 后立即结束；改为 HELLO 后 `Process.waitFor()` 保持线程存活，`094511` 仍失败。临时换 `SIGKILL` 也仍 orphan，排除 SIGTERM handler/loop 作为主因。

## 最终修正

保留 `PR_SET_PDEATHSIG` 作为第一层保护，增加 daemon 内每 100ms 一次的 `getppid()` monitor。记录创建时 parent PID；发现 reparent 到 PID 1 后设置同一 shutdown flag，控制 server、NFQUEUE worker 和 main-owned cleanup 收敛。

## 结果

```text
baseline_root_daemon_pid=21895
baseline_parent_pid=21857
after_force_stop=APK absent
after_force_stop=daemon absent without manual root cleanup
after_force_stop=abstract control socket absent
runtime_log=parent monitor detected reparenting
after_force_stop=sucre-snort_INPUT/OUTPUT and NFQUEUE rules remain
recovery_root_daemon_pid=22123
recovered_runtime_stop=no root daemon
decision=process containment GO; network hook cleanup HOLD
```

原始证据：`experiments/vpp-nfq-poc/results/sakamoto-14-runtime-pdeath-20260719-094838/`。

下一张 Android POC 只验证 daemon shutdown 时的 hook uninstall/rollback、部分安装失败和重复启动幂等性；在通过前，Android release handoff 继续 HOLD。

