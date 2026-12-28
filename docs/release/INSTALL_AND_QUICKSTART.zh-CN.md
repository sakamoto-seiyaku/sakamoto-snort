# Sakamoto 防火墙 `v0.1.0-preview` 安装与快速上手指南

> English version: [`INSTALL_AND_QUICKSTART.en.md`](INSTALL_AND_QUICKSTART.en.md) ｜ 发布说明：[`RELEASE_NOTES_v0.1.0-preview.md`](RELEASE_NOTES_v0.1.0-preview.md) ｜ 诊断与反馈：[`FEEDBACK_AND_DIAGNOSTICS.md`](FEEDBACK_AND_DIAGNOSTICS.md)

Sakamoto 防火墙是一款面向 Android 与 Linux 的本地端侧个人防火墙，采用单一共享的 `VPP Packet Runtime`（基于 VPP `v26.10` 的 VPP-native C 数据面，零 C++ 代码，数据面与控制服务二进制零 `libstdc++`/`libc++` 依赖；Linux GTK4 桌面壳自身零直接 `DT_NEEDED` C++ 运行时依赖，仅由系统 GTK4/Mesa 图形栈传递依赖）、本地特权控制服务（`Local Product Backend`）以及解耦的纯 Rust 原生 `NSH` 4-Tab `Product UI`。

---

## 1. 支持环境

### Android

- **系统与架构**：推荐 **Android 13+**、`arm64-v8a`（最低 `minSdk=31` / Android 12，`targetSdk=36`；全部 13 个原生 `.so` 均满足 16 KiB 页对齐并启用 Release PGO 优化；已在 Pixel 6a Android 16 真机完成双配置验收，OnePlus 13 `9e255120` 待补验）。
- **两种互斥的 `Runtime Profile`**：
  - **`vpn`（免 Root）**：无需 Root（零 `su` 探测或依赖），通过 Android 系统 `VpnService` 与流属主本地 `VPN Flow Stack` 转发放行流量，无需外置代理，底层网络切换时自动执行零重启热 TUN DNS 重连。
  - **`root`（NFQUEUE）**：基于内核 NFQUEUE 与 `iptables` 链挂载，需要 **KernelSU** 超级用户授权；全机拦截第三方普通应用流量，同时双向对称豁免 Sakamoto 自身及关键系统 UID（`0` root、`1000` system、`1051` netd、`1001` radio、`1027` nfc）以防回环死锁，支持 `ct-fastpath` 连接跟踪加速与可选的热点/网络共享 `FORWARD` 转发防护（默认关闭）。

### Linux（`Linux Host Firewall`）

- **发行版与架构**：`amd64` 平台上的 **Debian 13 (trixie)**（`libc6 >= 2.39`）与 **Ubuntu 26.04 LTS (resolute)**（`libc6 >= 2.43`）。
- **运行依赖**：`systemd`、GTK 4.14+（`libgtk-4-1 >= 4.14`）以及 `nftables` 或 `iptables` NFQUEUE 支持。
- **桌面应用识别与系统托盘**：采用零 eBPF 的 Netlink `sock_diag` + `.desktop` / Flatpak / Snap / `systemd` 应用归因；原生 GTK4 桌面壳提供系统托盘图标，点击窗口关闭按钮默认隐藏至系统托盘并在后台持续运行（不中断后台防护）。

---

## 2. 安装与原地升级

所有安装包均通过直链分发（无需应用商店）。安装前请先在同一目录运行摘要校验：

```bash
sha256sum -c SHA256SUMS
```

### 2.1 Android 安装与原地升级

1. **首次安装**：
   - 在手机端通过系统文件管理器直接安装 `sakamoto-firewall_0.1.0-preview_android_arm64-rc.apk`（需临时允许来源应用的“安装未知应用”权限）；
   - 或在电脑端使用命令行安装：
     ```bash
     adb install -r sakamoto-firewall_0.1.0-preview_android_arm64-rc.apk
     ```
     （在仓库开发环境中统一使用 `./dev/adb install -r ...`。）
2. **原地覆盖升级（重要：切勿先卸载）**：
   - 升级同源签名的新版本时，请直接使用 `adb install -r` 或文件管理器覆盖安装。
   - **不要先卸载旧版本**：卸载会清空本地 `sakamoto-config-v2` 持久化策略与 SQLite `Activity Store` 历史记录，并且**会重置 KernelSU 超级用户授权**。如误卸载重装后在 `root` 模式下遇到 `root_authorization_required`，请打开 KernelSU 管理器重新开启 Sakamoto 的超级用户授权。
3. **签名切换迁移提示**：
   - 当前预览包采用 RC 签名密钥；未来迁移到离线生产 keystore 签发的正式包时，Android 系统不允许跨签名覆盖安装。请先在 **Tab 4（设置）** 导出 `sakamoto-config-v2` JSON 备份规则（同时向后兼容导入历史 `sakamoto-config-v1` 备份并自动无损升级），再全新安装正式包并导入恢复（详见 [`ANDROID_V1_RELEASE_GATE.md`](../product/ANDROID_V1_RELEASE_GATE.md)）。

### 2.2 Linux DEB 安装、服务启用与升级

1. **安装对应发行版的 DEB 包**：
   ```bash
   # Debian 13 (trixie)
   sudo apt install ./sakamoto-firewall_0.1.0~preview+debian13_amd64.deb

   # Ubuntu 26.04 LTS (resolute)
   sudo apt install ./sakamoto-firewall_0.1.0~preview+ubuntu2604_amd64.deb
   ```
2. **核对授权桌面用户 UID 白名单（`/etc/default/sakamoto`，决策 1B）**：
   - 首次通过 `sudo apt install` 或 `pkexec` 安装时，`postinst` 会按最小权限原则自动写入 `root` 与安装者自身 UID（例如 `SAKAMOTO_ALLOWED_UIDS=0,1000`）；若以纯 root（未设置 `SUDO_UID`/`PKEXEC_UID`）安装，则默认仅保留 `SAKAMOTO_ALLOWED_UIDS=0`。
   - 查看桌面用户的数字 UID：`id -u`（通常为 `1000`）。如需为额外桌面管理员开放控制面，请显式编辑 `/etc/default/sakamoto` 增补逗号分隔的 UID 列表：
     ```ini
     SAKAMOTO_ALLOWED_UIDS="0,1000"
     ```
   - 控制面会为白名单内每个授权 UID 在 `/run/sakamoto/` 下发布独立 `0600` 权限的 Unix 域套接字（并通过内核 `SO_PEERCRED` 校验对端 UID）。
3. **显式启动后台服务**：
   - 首次安装时，DEB `postinst` 会执行 `systemctl enable sakamoto-control.service`（设为开机自启）与 `systemctl try-restart`，因此**不会在首次安装时立即启动服务**；即便控制服务已启动，VPP/NFQUEUE 流量拦截也保持未激活状态，直到用户在 UI 中显式点击 **`启动防护`**。核对 `/etc/default/sakamoto` 后，立即启动服务：
     ```bash
     sudo systemctl start sakamoto-control.service
     ```
     （如需同时确保开机自启并立即拉起，可执行 `sudo systemctl enable --now sakamoto-control.service`。）
   - 如修改了 `/etc/default/sakamoto`，执行 `sudo systemctl restart sakamoto-control.service` 使配置生效。
4. **启动原生桌面 `Product UI`**：
   - 在系统应用菜单中打开 **Sakamoto 防火墙**（英文菜单名 **Sakamoto Firewall**），或在终端运行：
     ```bash
     sakamoto-ui-linux
     ```
   - 关闭主窗口时默认隐藏至系统托盘（通过托盘菜单可随时重新显示窗口或彻底退出 UI，后台防护服务不受影响）。
5. **原地升级**：
   - 直接运行 `sudo apt install ./sakamoto-firewall_<新版本>_amd64.deb` 即可覆盖升级，已修改的 `/etc/default/sakamoto` 与 `/var/lib/sakamoto` 下的策略文件（`policy/canonical-policy.json`）和 SQLite 历史均自动保留；若从旧版升级，安装脚本会自动移除废弃的 `/etc/ld.so.conf.d/sakamoto.conf` 并切换至私有 `DT_RUNPATH`。

---

## 3. 4-Tab 快速上手

Android 与 Linux 共用相同的纯 Rust 原生 4-Tab `Product UI`，界面进程与后台特权防护服务严格解耦（关闭或强杀 UI 不会中断后台正在运行的防护）。

### Tab 1：`状态开关`（Overview / Status）

1. **选择运行配置（仅 Android）**：
   - 在 `Android 运行模式` 卡片中选择 `VPN 模式 (免 Root)`（`vpn`）或 `Root 模式 (NFQUEUE)`（`root`）。Linux 端自动使用 `linux_host`，不显示此切换器。
2. **完成必要授权（仅 Android）**：
   - 首次启动时，若顶部出现告警横幅，可点击按钮申请通知权限（用于保持独立前台 `:runtime` 服务可见）或系统 `VpnService` 授权；若使用 `root` 模式，请确认已在 KernelSU 管理器授予超级用户权限。
3. **控制防护生命周期、降级告警与查看状态**：
   - 点击 **`启动防护`** 开启包过滤；需要临时排障时点击 **`暂停拦截`**（保持服务待命但放行流量）或 **`恢复拦截`**；彻底退出数据面点击 **`停止防护`**。
   - 卡片实时展示 `Runtime Health`、Unix 域套接字连接状态、当前代次（Generation）、生效策略修订与规则条数、`FORWARD` 转发防护状态、`logical_hits` / `actual_drops` 以及 **`queue_overflow_count` / `reassembly_fail_closed_drops`** 计数。
   - 当数据面出现队列溢出、`ct-fastpath` 降级、`FORWARD` 钩子降级或数据面异常（`protection_degraded = true`）时，Tab 1 顶部（及切到其他标签时的全局状态条）会醒目提示 **「防护已降级」** 与具体原因，并提供一键刷新及诊断入口。

### Tab 2：`规则管理`（Rules）

1. **一键启用标准规则包与结构化 `sakamoto-config-v2` 策略**：
   - 点击 **`应用标准规则包`**，以安全合入方式加载内置 `sakamoto-standard-v1` 标准规则包（不会覆盖已有自定义规则；V3 `PolicyAuthority` 支持最多 `65,536` 条结构化 `PolicyRuleV2` 规则、`1,024` 个 `Resource Scope` 及 `262,144` 条域名条目，并通过离线/在线 `SKIMG002` 编译原子热发布）。
2. **跨平台应用主体、L7 协议识别与 `Resource Scope` 限速配额**：
   - 支持从本机 `apps.catalog` 直接按应用名检索并选中规范跨平台 `Application Subject`（Android `android.app:<pkg>`、Linux `linux.app:<id>` / `linux.svc:<unit>` / `linux.uid:<uid>` 以及热点客户端 `device.ip:` / `subnet:`）。
   - 创建自定义 `ALLOW` / `BLOCK` / `REJECT` 规则时，除 IP CIDR、端口与域名外，还可匹配 **43 项 SVI L7 应用协议**（核心 `1001..=1020` 如 `dns`/`http`/`tls`/`quic`（别名 `http3`）/`ssh`/`openvpn`/`wireguard`/`socks5`/`rdp`/`dtls` 等，扩展 `2001..=2023` 如 `mqtt`/`http2`/`redis`/`mysql`/`postgresql`/`smb`/`bittorrent`/`websocket` 等）与 **`ECH` (`ech-seen`) / `QUIC v2` (`quic-v2-seen`) / `gRPC` (`grpc-seen`) 握手信号**，并附加 **`Resource Scope`**（令牌桶限速 `rate_bps`/`burst_bytes`、流量配额 `quota_bytes`、最大并发连接数 `max_conns`）。
   - 在 **`Network Gate`** 卡片中，可按网络上下文（`Wi-Fi`、`Mobile`、`VPN`）一键开关单个应用的最高优先级阻断规则。
   - 需要重置时可点击 **`清空全部规则`**（需二次弹窗确认，仅清空规则、作用域与域名列表，保留 DNS 配置）。

### Tab 3：`活动记录`（Activity）

1. **分页查看本地历史**：
   - 通过顶部切换 **`连接记录 (Connections)`** 与 **`DNS 查询 (DNS)`**，分页查询本地 SQLite `Activity Store` 中的历史记录；每条连接记录展示归因应用主体、识别到的 SVI L7 协议列表、`ECH` / `QUIC v2` / `gRPC` 标记以及 `Resource Scope` 限流/配额处置原因。
2. **筛选与快捷处置**：
   - 支持按域名、IP、端口、应用主体（`subject`）与 L7 协议（`l7_protocol`）筛选定位条目。
   - 每条记录下方均提供 **`以此创建规则`**、**`允许 (ALLOW)`**、**`拒绝 (REJECT)`**、**`丢弃 (DROP)`** 与 **`观察 (SHADOW)`** 快捷按钮，可直接基于真实观测流量预填规则表单或一键生成处置规则。

### Tab 4：`设置`（Settings）

1. **加密 DNS（DoT / DoH Keep-Alive 连接复用）与可选 `Domain-IP Association` 执法**：
   - 默认使用**系统默认解析器**（直连放行）。
   - 支持在 Tab 4 配置简单 UDP 上游或高级多端点加密 DNS（Plain / **DoT** / **DoH**，支持持久 TLS Keep-Alive 连接池复用、按域名分流路由与例外规则）。
   - 提供独立的 **`Domain-IP Association` 关联执法**开关（对应 `SAKAMOTO-333`，**默认关闭**，开启后将基于近期本地 DNS 解析关联对未解析直连/域名规则执行强制校验）。
2. **超预算防绕过严格拦截（Fail-Closed，默认开启）与可选热点 / 网关 `FORWARD` 转发防护**：
   - **超预算防绕过严格拦截（决策 2B）**：默认**开启**（`over_budget_fail_closed = true`），当分片重组或 TLS ClientHello 跨包探测超出预算上限时直接丢弃异常报文，防止利用超长分片/握手绕过检测；如遇特殊网络兼容性问题可在 Tab 4 切换为关闭（放行超预算流量，但**绝不晋升 `ct-fastpath`**，持续保留审计可见性）。所有策略写操作均受 CAS 修订保护，若与外部修改冲突可一键点击 **`重新同步 / Resync`** 无损拉取最新修订。
   - **可选热点 / 网关 `FORWARD` 转发防护**：提供独立的 **`FORWARD` 转发防护**开关（**默认关闭**，默认不挂载 `FORWARD` 链，零性能与兼容性开销）；开启后（Android Root 模式与 Linux 主机模式）动态挂载 `FORWARD` 链对共享热点/网关转发流量应用规则与 `device.ip:` / `subnet:` 策略，关闭后立即卸载零残留。
3. **JSON 配置导入 / 导出（`sakamoto-config-v2`，兼容 `sakamoto-config-v1`）**：
   - 点击 **`导出 JSON`** 读取当前权威 `sakamoto-config-v2`（`schema = 4`）规则文档用于备份或跨平台迁移；粘贴编辑后的 `sakamoto-config-v2` 或历史 `sakamoto-config-v1` JSON 后点击 **`校验并导入 JSON`**（编译前校验失败会拒绝写入且不破坏已有配置；跨操作系统规则自动保留并标记为 `foreign_platform_inactive`）。
4. **健康检查与平台诊断**：
   - 点击 **`运行健康检查 (health.ping)`** 验证控制套接字路径、后端身份、协议版本与服务端 PID。

---

## 4. 误拦截恢复与紧急停机清理

### 4.1 快速解除误拦截（首选）

- **10 秒全机恢复联网**：打开 **Tab 1（状态开关）**，点击 **`暂停拦截`** 或 **`停止防护`**，流量立即恢复直通。
- **精确放行单个目标**：
  1. 进入 **Tab 3（活动记录）**，搜索被拦截的域名、IP、应用主体或 L7 协议；
  2. 对误拦截条目点击 **`允许 (ALLOW)`**（或点击 **`以此创建规则`** 调整条件后保存）；
  3. 或在 **Tab 2（规则管理）** 中编辑/删除对应自定义规则，调整 `Resource Scope`，或关闭对应的 `Network Gate` 开关。

### 4.2 紧急停机与零残留清理

当 UI 无法打开或怀疑残留防火墙规则影响联网时，按平台执行以下紧急清理：

#### Android

1. **UI 停止或系统强行停止**：优先在 UI Tab 1 点击 **`停止防护`**（注：`:runtime` 前台常驻通知仅用于展示运行状态，不提供通知栏内联停止按钮）；若界面无响应，可在系统 **应用信息 → 强行停止** 中停止应用。
2. **系统 VPN 强制断开（`vpn` 模式）**：前往系统 **设置 → 网络和互联网 → VPN**，断开 Sakamoto VPN 连接。
3. **ADB 命令行强制停机**：
   ```bash
   adb shell am stopservice com.sakamoto.snort.androidruntime/.RuntimeService
   ```
   （仓库开发机使用 `./dev/adb shell am stopservice com.sakamoto.snort.androidruntime/.RuntimeService`。）停机后 `root` 模式会清除 `SAKAMOTO_PRODUCT_OUTPUT` / `SAKAMOTO_PRODUCT_INPUT`（及启用时的 `FORWARD`）`iptables` 链，`vpn` 模式会释放本地 `tun` 接口。

#### Linux

1. **停止系统服务**（`systemd` 会自动通过 `ExecStopPost` 执行幂等清理）：
   ```bash
   sudo systemctl stop sakamoto-control.service
   ```
2. **手动强制零残留清理**（当服务异常中断或需再次核实 NFQUEUE 零残留时）：
   ```bash
   sudo /usr/libexec/sakamoto/sakamoto-vpp-stop --cleanup-only
   ```
3. **卸载与状态保留差异**：
   - **保留配置与历史卸载**：
     ```bash
     sudo apt remove sakamoto-firewall
     ```
     会停止并禁用服务、清理 NFQUEUE 规则并移除二进制程序，但**保留** `/etc/default/sakamoto` 配置文件与 `/var/lib/sakamoto`（已保存的 `policy/canonical-policy.json` 与 SQLite `Activity Store` 历史）。
   - **彻底清除全部本地状态**：
     ```bash
     sudo apt purge sakamoto-firewall
     ```
     除移除程序外，还会删除 `/etc/default/sakamoto`、`/var/lib/sakamoto` 与 `/run/sakamoto` 中的全部本地配置与历史记录。

---

## 5. 隐私与数据边界

- **100% 本地端侧处理**：所有数据包检测、43 项 SVI L7 协议识别、策略编译与加密 DNS 过滤均在设备本地的 `VPP Packet Runtime` 内执行。
- **有界本地存储（[`ADR-0004`](../adr/0004-control-sqlite-bounded-observation.md)）**：连接与 DNS 观测记录仅存于本机 `Local Product Backend` 管理的嵌入式 SQLite `Activity Store` 中，具有明确容量上限与自动有界回收机制，不反压数据包路径。
- **零云端账号、零遥测、零自动上传**：无需注册登录，不含任何遥测埋点、广告 SDK 或自动上报逻辑；规则与流量历史永不自动离开本机。
- **导出完全受用户控制**：仅当您在 Tab 4 手动导出 JSON 配置或主动采集诊断日志并发送给维护者时，相应文本才会离开设备（分享前请参阅 [`FEEDBACK_AND_DIAGNOSTICS.md`](FEEDBACK_AND_DIAGNOSTICS.md) 的隐私脱敏清单）。

---

## 6. `v0.1.0-preview` 已知边界与注意事项

1. **DoH 传输协议范围**：内置加密 DNS 支持 Plain UDP、DoT（TLS Keep-Alive）与基于 HTTP/1.1 Keep-Alive 的 DoH；仅支持 HTTP/2 或 HTTP/3 的 DoH 端点暂不在当前预览版支持范围内。
2. **`Domain-IP Association` 与 `FORWARD` 转发防护默认关闭**：为兼顾保守兼容与零额外开销，`Domain-IP Association`（`SAKAMOTO-333`）自动执法与热点/网关 `FORWARD` 链防护默认均处于关闭状态，需在 Tab 4（设置）中显式开启。
3. **Android 预览签名密钥**：`sakamoto-firewall_0.1.0-preview_android_arm64-rc.apk` 使用预览/RC 签名密钥签发，待正式对外发布时切换为离线生产 keystore（见 [`ANDROID_V1_RELEASE_GATE.md`](../product/ANDROID_V1_RELEASE_GATE.md)）。
4. **Linux DEB 首次安装不会立即启动服务与拦截**：DEB `postinst` 仅执行 `systemctl enable` 与 `try-restart`（设为下次开机自启，但不立即启动服务），且 VPP/NFQUEUE 拦截需核对 `/etc/default/sakamoto`、执行 `sudo systemctl start sakamoto-control.service` 后再由用户在 UI 中点击 `启动防护` 才会激活。
5. **Android `vpn` 模式异步归因窗口**：遵循 [`ADR-0008`](../adr/0008-platform-android-vpn-async-uid.md)，`vpn` 模式下系统服务异步解析连接 UID 存在极短首包窗口。
