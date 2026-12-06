---
status: accepted
---

# 选定 NSH 原生界面目标并与后台持久防护服务解耦

为消除 WebView 运行时内存开销、桥接割裂与移动端生命周期脆弱性，废除 Tauri/WebView 方案，选定 Longbridge 开源的 Rust 原生框架 `NSH`（Native Shell）作为 Linux 与 Android 双端 `Product UI` 的目标架构，界面层不持有权威策略存储或数据面运行态。UI 进程与后台持久特权防护服务（Android 独立前台 `RuntimeService`/`VpnService`、Linux `systemd` 守护服务 `sakamoto-control.service` 及双端最小 4-Tab NSH 原生 UI 均已落地）在生命周期与权限边界上严格解耦，关闭或回收 UI 绝不中断活跃防护，且 IPC 仅传输版本化控制命令与有界状态摘要。Linux 端面向单人桌面个人防火墙建模，默认 `SAKAMOTO_ALLOWED_UIDS=auto` 为本地人类账号（`UID 1000..59999`）提供的 `Local Control Endpoint`（`<socket>.uid-<UID>`，`0600` 权限 + `SO_PEERCRED` 校验）仅作为共享单机防火墙控制面与 `Activity Store` 的免配置本地访问端点，不提供多用户租户隔离；多用户共享主机必须由管理员在 `/etc/default/sakamoto` 显式收紧白名单或置空为仅限 `root`。Android 端可见持续通知就绪门槛、显式初始化与暂停、互斥切换保留配置及 Root 授权撤权与恢复边界仍按现行 [Android 运行时生命周期契约](../interfaces/ANDROID_RUNTIME_LIFECYCLE_CONTRACT.md) 执行。
