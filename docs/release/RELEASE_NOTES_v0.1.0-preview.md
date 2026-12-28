# Sakamoto Firewall `v0.1.0-preview` 发布说明 / Release Notes

- **版本 / Version**: `v0.1.0-preview`
- **分发方式 / Distribution**: 直链安装包 + `SHA256SUMS` 校验（不依赖应用商店 / Direct download + `SHA256SUMS` verification, no app store required）
- **使用指南 / Quickstart**: [`INSTALL_AND_QUICKSTART.zh-CN.md`](INSTALL_AND_QUICKSTART.zh-CN.md) ｜ [`INSTALL_AND_QUICKSTART.en.md`](INSTALL_AND_QUICKSTART.en.md)
- **诊断与反馈 / Diagnostics & Feedback**: [`FEEDBACK_AND_DIAGNOSTICS.md`](FEEDBACK_AND_DIAGNOSTICS.md)

---

## 中文发布说明

### 1. 架构与功能亮点（VPP `v26.10` V3 主线）

- **单一共享 `VPP Packet Runtime`（VPP `v26.10` 原生 C 数据面）**：Android 与 Linux 共享同一套包处理内核、流表、SVI 协议识别器与规则编译器，零 C++ 代码，全部 Android 原生 `.so` 与 Linux 数据面/控制服务二进制零 `libstdc++`/`libc++` 依赖（Linux 桌面壳自身零直接 `DT_NEEDED` C++ 运行时依赖，仅由系统 GTK4/Mesa 图形栈传递依赖，[`ADR-0001`](../adr/0001-arch-vpp-c-datapath-no-cpp.md)）。Android 同时提供互斥的 `root`（NFQUEUE + KernelSU）与免 Root `vpn`（Android `VpnService` + `VPN Flow Stack`，[`ADR-0006`](../adr/0006-datapath-vpn-lwip-direct-egress.md)）两种 `Runtime Profile`；Android RC 安装包启用 Clang PGO（`SAKAMOTO_ANDROID_PGO_MODE=USE`）且全部 13 个原生 `.so` 满足 16 KiB 页对齐（`PT_LOAD p_align >= 0x4000`）与零 `DF_STATIC_TLS`。
- **结构化 `sakamoto-config-v2`（`schema = 4`）与 `Resource Scope`**：VPP 持有权威 `RuleConfiguration`（[`ADR-0003`](../adr/0003-control-unified-rule-priority-and-ownership.md)），支持跨平台 `Application Subject`（`android.app:<pkg>`、`android.uid:<uid>`、`linux.app:<id>`、`linux.svc:<unit>`、`linux.uid:<uid>`、`device.ip:<ip>`、`subnet:<cidr>` 及 64-bit FNV-1a `subject_id`，Linux 侧由 `.desktop`/Flatpak/Snap/`systemd` 发现目录映射至 `linux.app:`/`linux.svc:`）、一键安全合入 `sakamoto-standard-v1` 标准规则包、应用级 `Network Gate` 开关、`Resource Scope` 令牌桶限速/流量配额/并发连接数控制，以及 `sakamoto-config-v2`（兼容导入旧版 `sakamoto-config-v1`）JSON 校验导入/导出（[`ADR-0014`](../adr/0014-control-cross-platform-subject-config-v2-and-v3-capability-alignment.md)）。
- **43 项 SVI L7 应用协议与 `ECH` 识别**：数据面原生识别 [`catalog.tsv`](../../resources/application-protocol-catalog/catalog.tsv) 定义的 43 项应用层协议（核心 20 项 `1001..=1020`：`dns`、`http`、`tls`、`quic`（别名 `http3`）、`ssh`、`mdns`、`smtp`、`ftp-control`/`ftp-data`/`ftps`、`openvpn`、`wireguard`、`socks4`/`socks5`、`rdp`、`stun`、`rtp`/`rtcp`、`sip`、`dtls`；扩展 23 项 `2001..=2023`：`mqtt`、`http2`、`redis`、`mysql`、`postgresql`、`smb`、`ntp`、`bgp`、`modbus`、`bittorrent`、`ldap`、`snmp`、`syslog`、`memcached`、`amqp`、`irc`、`imap`、`pop3`、`kerberos`、`tftp`、`dhcp`、`rtsp`、`websocket`）及 `ECH`（`ech-seen`）、`QUIC v2`（`quic-v2-seen`）、`gRPC`（`grpc-seen`）3 项结构化握手信号，流记录直接写入本地有界 SQLite `Activity Store`（[`ADR-0004`](../adr/0004-control-sqlite-bounded-observation.md)），零云端账号、零遥测。
- **加密 DNS（DoT/DoH Keep-Alive 连接复用）与可选 `Domain-IP Association` 执法**：`Application DNS Filtering` 与可选 `DNS Proxy` 支持基于持久连接复用的 DoT / DoH 加密上游（[`ADR-0007`](../adr/0007-dns-application-filtering-and-proxy.md)），支持 Linux 多证书 CA 信任束加载与主机名 DoT/DoH 上游自动引导 DNS 解析，并在 `Domain-IP Association`（`SAKAMOTO-333`）基础上提供可选 `assoc_enforcement_enabled` 开关（默认 `false`，保持观测安全基线，开启后按 DNS-IP 绑定关系执行策略）。
- **可选热点/网关 `FORWARD` 转发防护**：提供 `rules.set_forward_protection` 开关（默认 `false`，关闭时不挂载内核 `FORWARD` 链，零额外路径开销；开启后动态挂载/卸载 Android Root 与 Linux `FORWARD` NFQUEUE 链，支持热点或网关转发流量防护）。
- **H1–H4 安全与稳定性加固**：
  - **Linux 最小权限控制面与私有库隔离（决策 1B）**：首次安装默认 `SAKAMOTO_ALLOWED_UIDS=0`（通过 `sudo`/`pkexec` 安装时自动加入安装者自身 UID，如 `0,1000`），取代宽泛的 `auto` 用户枚举；移除全局 `/etc/ld.so.conf.d/sakamoto.conf` 并改用私有 `DT_RUNPATH`（旧版平滑升级由 `dpkg-maintscript-helper` 自动清理）。
  - **超预算防绕过 Fail-Closed 开关与「防护已降级」UI 告警（决策 2B）**：分片重组或 TLS ClientHello 超预算默认采用 Fail-Closed 严格阻断（`over_budget_fail_closed = true`），可在 Tab 4 按需切换为放行但绝不晋升 `ct-fastpath`；当发生队列溢出、`ct-fastpath` 降级、`FORWARD` 钩子降级或数据面降级时，全局顶部与 Tab 1 醒目展示「防护已降级」告警原因及 `queue_overflow_count` / `reassembly_fail_closed_drops` 计数。
  - **Android Root 全机普通应用拦截与关键系统 UID 双向对称豁免（决策 4B）**：Root NFQUEUE 拦截全机所有第三方普通应用，同时双向对称豁免 Sakamoto 自身及关键系统 UID（`0` root、`1000` system、`1051` netd、`1001` radio、`1027` nfc），杜绝自身回环与系统网络死锁；免 Root VPN 模式严格零 `su` 审计，并在底层网络切换时支持热 TUN DNS 无重启重连及应用安装/卸载目录实时同步。
  - **4-Tab NSH UI 与非阻塞桌面托盘加固**：修复单栈 CIDR 编辑误锁协议族、严格区分合法 `UID 0` 与 `unknown`/非 UID 主体、搜索过滤哨兵 UID `4294967295`、补齐异步刷新忙态 `pending_refresh` 补刷与 CAS 修订冲突一键「重新同步 / Resync」，并将 Linux 系统托盘 `StatusNotifierWatcher` D-Bus 探针改造为全异步无超时阻塞路径。
- **Linux 零 eBPF 应用识别与解耦的纯 Rust 原生 `NSH` 4-Tab `Product UI`**：Linux 宿主防火墙通过内核 `inet_diag` / `sock_diag` + `/proc` + `.desktop`/Flatpak/Snap/`systemd` 发现目录实现零 eBPF 应用归因（禁止普通用户目录 `.desktop` 覆写特权映射），并支持默认关闭窗口隐藏至系统托盘（`StatusNotifierItem`，托盘不可用时安全退出）；Android 原生界面与 Linux GTK4 桌面界面共用同一套 4-Tab 交互（`状态开关` / `规则管理` / `活动记录` / `设置`），与后台特权服务进程解耦（[`ADR-0002`](../adr/0002-arch-nsh-ui-and-service-boundary.md)），统一经由 `0600` 权限本地 UDS + `SO_PEERCRED` 控制面通信（[`CONTROL_IPC_CONTRACT.md`](../interfaces/CONTROL_IPC_CONTRACT.md)）。

### 2. 交付产物与校验摘要

安装前请始终以随包分发的 `SHA256SUMS` 为准核验每个文件：

| 产物文件名 | 平台 / 架构 | SHA-256（以 `SHA256SUMS` 为准） | 说明 |
| --- | --- | --- | --- |
| `sakamoto-firewall_0.1.0-preview_android_arm64-rc.apk` | Android `arm64-v8a` | `8b00b4c2c97e4aa3e7718dfe45d3a74cb315f12c4be087064beb5a33a441563f` | 零调试后门 PGO RC 安装包（16 KiB 13/13 `.so` 对齐，Pixel 6a Android 16 Root + VPN + 2B 控制面 L3 验收通过） |
| `sakamoto-firewall_0.1.0~preview+debian13_amd64.deb` | Debian 13 (trixie) `amd64` | `bd028a71aab62d7f10ac28cc0b8f6a27ba777706b555fd40861cad3d4a8fb849` | `libc6 >= 2.39`、GTK 4.14+、`systemd`（全新安装、1B 白名单、平滑升级与 2B 容器 L3 验收通过） |
| `sakamoto-firewall_0.1.0~preview+ubuntu2604_amd64.deb` | Ubuntu 26.04 LTS (resolute) `amd64` | `85a9ed0ac66aeafe23922e9d2d36d0ce7d09363571ebf6c4b02093354afe1146` | `libc6 >= 2.43`、GTK 4.14+、`systemd`（全新安装、1B 白名单、平滑升级与 2B 容器 L3 验收通过） |
| `SHA256SUMS` | 全部平台 | — | `sha256sum -c` 兼容摘要清单 |
| `release-manifest.json` | 全部平台 | — | 结构化发布清单 |

### 3. 校验、复验矩阵、升级与恢复摘要

- **本次发布复验矩阵**：
  - **宿主机 L2 核心回归**：`tests/run-core-regression.sh --host` 全量通过（276 PASS / 0 FAIL）。
  - **Linux 双发行版容器 L3**：Debian 13 (trixie) 与 Ubuntu 26.04.1 LTS 全新安装（含 `SUDO_UID=1000` 1B 白名单与无 `SUDO_UID` 纯 root 默认）、从历史包平滑升级（自动清除旧 `/etc/ld.so.conf.d/sakamoto.conf` 并保留 `/etc/default/sakamoto`）、私有 `DT_RUNPATH`、2B `rules.set_over_budget_fail_closed` + CAS 冲突、非 root GTK4 UI `xvfb-run` 启动、ADR-0002 与 NFQUEUE 零残留全绿通过。
  - **Android 真机 L3**：Pixel 6a（`28201JEGR0XPAJ`，Android 16）PGO RC APK 原地升级保留 + KernelSU 保留 + Root 模式（含 4B 自身 UID 豁免与第三方普通应用拦截）+ ADR-0002 UI 强杀重连 + VPN 模式 + 2B 控制面往返与零残留全绿通过；**OnePlus 13（`9e255120`）当前未接入，状态为待补验**。
- **完整性与签名校验**：
  ```bash
  sha256sum -c SHA256SUMS
  apksigner verify --verbose --print-certs sakamoto-firewall_0.1.0-preview_android_arm64-rc.apk
  ```
- **升级注意**：Android 同源升级请直接 `adb install -r` 或原地覆盖安装，**严禁先卸载**（否则清空本地状态并重置 KernelSU 授权）。Linux 直接 `sudo apt install ./sakamoto-firewall_<版本>_amd64.deb`，保留 `/etc/default/sakamoto` 与 `/var/lib/sakamoto`，并自动清理旧版 `/etc/ld.so.conf.d/sakamoto.conf`。
- **误拦截与紧急停机**：Tab 1 点击 `暂停拦截` / `停止防护` 可立即恢复网络；紧急清理见 [`INSTALL_AND_QUICKSTART.zh-CN.md`](INSTALL_AND_QUICKSTART.zh-CN.md) 第 4 节（Android `am stopservice com.sakamoto.snort.androidruntime/.RuntimeService`；Linux `sudo systemctl stop sakamoto-control.service` 及 `sudo /usr/libexec/sakamoto/sakamoto-vpp-stop --cleanup-only`）。
- **原生崩溃符号保留说明**：用户分发的 Android PGO RC APK 内为已剥离二进制；对应的未剥离原生符号文件 `release-symbols/libproduct_core_plugin.so`（SHA-256 `db9e65cbb123dece3e68f5f525aeaceabc560e46d0c512a37abbed232a7ec8e0`）按 [`ANDROID_V1_RELEASE_GATE.md`](../product/ANDROID_V1_RELEASE_GATE.md) 离线留存于发布构建证据中，用于维护者对原生崩溃堆栈进行离线符号化，不随用户安装包分发。
- **已知预览限制**：`Domain-IP Association`（`SAKAMOTO-333`）关联执法开关与热点/网关 `FORWARD` 防护均默认关闭（`false`），需按需显式开启；DoH 仅面向 HTTP/1.1 Keep-Alive（纯 H2/H3-only DoH 端点不在范围内）；本次预览版真机 L3 验收已在 Pixel 6a（Android 16 Root + VPN）全量通过，第二台真机 OnePlus 13（`9e255120`）因本次构建期间未物理接入，状态为**待补验**；Android 预览包使用 RC 签名密钥直至正式生产 keystore 切换；Linux DEB 首次安装时 `postinst` 仅执行 `systemctl enable` 与 `try-restart`（不立即启动服务，且 VPP/NFQUEUE 拦截需核对 `SAKAMOTO_ALLOWED_UIDS`、启动服务并在 UI 点击 `启动防护` 后激活）。

---

## English Release Notes

### 1. Architecture & Feature Highlights (VPP `v26.10` V3 Mainline)

- **Single Shared `VPP Packet Runtime` (VPP `v26.10` native C datapath)**: Android and Linux share one packet-processing core, flow engine, SVI protocol inspector, and rule compiler with zero C++ code and zero `libstdc++`/`libc++` dependencies across all Android `.so` libraries and Linux datapath/control binaries (the Linux GTK4 shell binary itself has zero direct `DT_NEEDED` C++ runtime dependency, with only system GTK4/Mesa GUI libraries pulling transitive `libstdc++`; [`ADR-0001`](../adr/0001-arch-vpp-c-datapath-no-cpp.md)). Android provides mutually exclusive `root` (NFQUEUE + KernelSU) and unrooted `vpn` (`VpnService` + `VPN Flow Stack`, [`ADR-0006`](../adr/0006-datapath-vpn-lwip-direct-egress.md)) `Runtime Profile` options; the Android RC APK is built with Clang PGO (`SAKAMOTO_ANDROID_PGO_MODE=USE`), 16 KiB page alignment (`PT_LOAD p_align >= 0x4000`) across all 13 native `.so` libraries, and zero `DF_STATIC_TLS`.
- **Structured `sakamoto-config-v2` (`schema = 4`) & `Resource Scope`**: VPP owns the authoritative `RuleConfiguration` ([`ADR-0003`](../adr/0003-control-unified-rule-priority-and-ownership.md)), supporting cross-platform `Application Subject` strings (`android.app:<pkg>`, `android.uid:<uid>`, `linux.app:<id>`, `linux.svc:<unit>`, `linux.uid:<uid>`, `device.ip:<ip>`, `subnet:<cidr>` with 64-bit FNV-1a `subject_id`, where Linux `.desktop`/Flatpak/Snap/`systemd` discovery entries map into `linux.app:`/`linux.svc:`), one-tap `sakamoto-standard-v1` preset merge, per-app `Network Gate` toggles, `Resource Scope` rate limits/byte quotas/concurrency caps, and `sakamoto-config-v2` JSON import/export with backward-compatible `sakamoto-config-v1` import ([`ADR-0014`](../adr/0014-control-cross-platform-subject-config-v2-and-v3-capability-alignment.md)).
- **43 SVI L7 Application Protocols & `ECH` Detection**: Native datapath inspection classifies the 43 active L7 protocols defined in [`catalog.tsv`](../../resources/application-protocol-catalog/catalog.tsv) (20 core `1001..=1020`: `dns`, `http`, `tls`, `quic` (alias `http3`), `ssh`, `mdns`, `smtp`, `ftp-control`/`ftp-data`/`ftps`, `openvpn`, `wireguard`, `socks4`/`socks5`, `rdp`, `stun`, `rtp`/`rtcp`, `sip`, `dtls`; 23 extended `2001..=2023`: `mqtt`, `http2`, `redis`, `mysql`, `postgresql`, `smb`, `ntp`, `bgp`, `modbus`, `bittorrent`, `ldap`, `snmp`, `syslog`, `memcached`, `amqp`, `irc`, `imap`, `pop3`, `kerberos`, `tftp`, `dhcp`, `rtsp`, `websocket`) plus 3 handshake telemetry signals (`ech-seen`, `quic-v2-seen`, `grpc-seen`), persisted locally into the bounded embedded SQLite `Activity Store` ([`ADR-0004`](../adr/0004-control-sqlite-bounded-observation.md)) with zero cloud accounts and zero telemetry.
- **Encrypted DNS (DoT/DoH Keep-Alive Reuse) & Optional `Domain-IP Association` Enforcement**: `Application DNS Filtering` and optional `DNS Proxy` support persistent Keep-Alive DoT/DoH upstream connections ([`ADR-0007`](../adr/0007-dns-application-filtering-and-proxy.md)), multi-certificate Linux CA bundle loading, hostname DoT/DoH automatic bootstrap DNS resolution, and an opt-in `assoc_enforcement_enabled` toggle (default `false`) atop `Domain-IP Association` (`SAKAMOTO-333`).
- **Optional Hotspot/Gateway `FORWARD` Protection**: `rules.set_forward_protection` defaults to `false` (no kernel `FORWARD` hooks mounted when disabled); enabling it dynamically attaches/detaches Android Root and Linux `FORWARD` NFQUEUE chains for hotspot or gateway forwarded traffic.
- **H1–H4 Security & Stability Hardening**:
  - **Linux Least-Privilege Control Allowlist & Private Library Isolation (Decision 1B)**: Fresh installs default to `SAKAMOTO_ALLOWED_UIDS=0` (automatically adding the invoking `SUDO_UID`/`PKEXEC_UID`, e.g. `0,1000`), replacing broad `auto` user enumeration; global `/etc/ld.so.conf.d/sakamoto.conf` is replaced by private `DT_RUNPATH` and automatically cleaned on upgrade via `dpkg-maintscript-helper`.
  - **Over-Budget Fail-Closed Toggle & Degraded-Protection UI Alert (Decision 2B)**: Fragment reassembly and TLS ClientHello over-budget inspection defaults to fail-closed blocking (`over_budget_fail_closed = true`), with a Tab 4 toggle to allow over-budget traffic without ever promoting it to `ct-fastpath`. Whenever queue overflow, `ct-fastpath` degradation, `FORWARD` hook degradation, or datapath degradation occurs, a prominent "Protection Degraded" banner surfaces human-readable causes and `queue_overflow_count` / `reassembly_fail_closed_drops` counters globally and in Tab 1.
  - **Android Root Device-Wide App Capture & Symmetric Core System UID Exemption (Decision 4B)**: Root NFQUEUE intercepts all third-party apps device-wide while symmetrically exempting Sakamoto's own UID and core system UIDs (`0` root, `1000` system, `1051` netd, `1001` radio, `1027` nfc) on both INPUT and OUTPUT to prevent loops or system connectivity deadlocks. Unrooted VPN mode skips `su` audits cleanly, supports zero-restart hot TUN DNS reattach on underlay network changes, and invalidates/refreshes the Android app catalog live on package install/uninstall.
  - **4-Tab NSH UI & Non-Blocking Linux System Tray Hardening**: Fixes single-stack CIDR `explicit_family` locking on edit, prevents confusing `unknown` / non-UID subjects with `UID 0` (`root`), filters sentinel UID `4294967295` from app catalog search, adds `pending_refresh` trailing refresh and one-click CAS revision conflict Resync buttons in Rules and Settings, and eliminates unbounded synchronous D-Bus calls from the Linux tray probe path.
- **Linux Zero-eBPF App Attribution & Decoupled Pure-Rust `NSH` 4-Tab `Product UI`**: The Linux host firewall attributes local applications via kernel `inet_diag`/`sock_diag`, `/proc`, and `.desktop`/Flatpak/Snap/`systemd` catalogs without eBPF (blocking untrusted user `.desktop` overrides of privileged maps), and hides to the system tray (`StatusNotifierItem`) on window close by default (exiting cleanly when no tray host exists). Android native UI and Linux GTK4 desktop UI share the 4-Tab workflow (Status, Rules, Activity, Settings) decoupled from the privileged background service ([`ADR-0002`](../adr/0002-arch-nsh-ui-and-service-boundary.md)) over a `0600` local Unix domain socket with `SO_PEERCRED` verification ([`CONTROL_IPC_CONTRACT.md`](../interfaces/CONTROL_IPC_CONTRACT.md)).

### 2. Release Artifacts & Checksums

Always verify downloaded files against the bundled `SHA256SUMS`:

| Artifact Filename | Target | SHA-256 (authoritative in `SHA256SUMS`) | Notes |
| --- | --- | --- | --- |
| `sakamoto-firewall_0.1.0-preview_android_arm64-rc.apk` | Android `arm64-v8a` | `8b00b4c2c97e4aa3e7718dfe45d3a74cb315f12c4be087064beb5a33a441563f` | Zero-debug-backdoor PGO RC APK (13/13 16 KiB `.so`, Pixel 6a Android 16 Root + VPN + 2B control L3 verified) |
| `sakamoto-firewall_0.1.0~preview+debian13_amd64.deb` | Debian 13 (trixie) `amd64` | `bd028a71aab62d7f10ac28cc0b8f6a27ba777706b555fd40861cad3d4a8fb849` | `libc6 >= 2.39`, GTK 4.14+, `systemd` (fresh install, 1B allowlist, smooth upgrade & 2B container L3 verified) |
| `sakamoto-firewall_0.1.0~preview+ubuntu2604_amd64.deb` | Ubuntu 26.04 LTS (resolute) `amd64` | `85a9ed0ac66aeafe23922e9d2d36d0ce7d09363571ebf6c4b02093354afe1146` | `libc6 >= 2.43`, GTK 4.14+, `systemd` (fresh install, 1B allowlist, smooth upgrade & 2B container L3 verified) |
| `SHA256SUMS` | All targets | — | `sha256sum -c` compatible checksum manifest |
| `release-manifest.json` | All targets | — | Structured bundle manifest |

### 3. Verification Matrix, Upgrade & Recovery Summary

- **Verification Matrix**:
  - **Host L2 Core Regression**: `tests/run-core-regression.sh --host` passed (276 PASS / 0 FAIL).
  - **Dual-Distro Linux Container L3**: Debian 13 (trixie) and Ubuntu 26.04.1 LTS passed fresh install (both `SUDO_UID=1000` 1B allowlist and root-only default), smooth upgrade from previous preview `.deb` (removing obsolete `/etc/ld.so.conf.d/sakamoto.conf` while preserving `/etc/default/sakamoto`), private `DT_RUNPATH`, 2B `rules.set_over_budget_fail_closed` + CAS conflict, non-root GTK4 UI launch under `xvfb-run`, ADR-0002 background persistence, and zero NFQUEUE residue.
  - **Android Real-Device L3**: Pixel 6a (`28201JEGR0XPAJ`, Android 16) passed in-place RC PGO APK upgrade & KernelSU preservation, Root mode (incl. Decision 4B own-UID exemption and third-party app enforcement), ADR-0002 UI kill/reconnect, VPN mode, 2B control IPC roundtrip, and zero residue; **OnePlus 13 (`9e255120`) was not physically connected and remains pending supplemental verification**.
- **Integrity & Signature Checks**:
  ```bash
  sha256sum -c SHA256SUMS
  apksigner verify --verbose --print-certs sakamoto-firewall_0.1.0-preview_android_arm64-rc.apk
  ```
- **Upgrade Guidance**: Upgrade Android in place (`adb install -r` or file-manager overwrite) without uninstalling so local rules, SQLite history, and KernelSU authorization remain intact. On Linux, upgrade via `sudo apt install ./sakamoto-firewall_<version>_amd64.deb` to preserve `/etc/default/sakamoto` and `/var/lib/sakamoto` while automatically cleaning any legacy `/etc/ld.so.conf.d/sakamoto.conf`.
- **Recovery & Emergency Teardown**: Pause/Stop protection in Tab 1 for immediate recovery; see Section 4 of [`INSTALL_AND_QUICKSTART.en.md`](INSTALL_AND_QUICKSTART.en.md) for emergency cleanup commands (`am stopservice com.sakamoto.snort.androidruntime/.RuntimeService` on Android; `sudo systemctl stop sakamoto-control.service` and `sudo /usr/libexec/sakamoto/sakamoto-vpp-stop --cleanup-only` on Linux).
- **Retained Native Debug Symbols**: The user-facing Android PGO RC APK ships stripped native libraries; matching unstripped symbols (`release-symbols/libproduct_core_plugin.so`, SHA-256 `db9e65cbb123dece3e68f5f525aeaceabc560e46d0c512a37abbed232a7ec8e0`) are retained offline in release build evidence per [`ANDROID_V1_RELEASE_GATE.md`](../product/ANDROID_V1_RELEASE_GATE.md) for crash symbolication and are not bundled in the APK.
- **Known Preview Limitations**: `Domain-IP Association` (`SAKAMOTO-333`) enforcement and hotspot/gateway `FORWARD` protection default to `false` and must be explicitly enabled when needed; DoH targets HTTP/1.1 Keep-Alive (H2/H3-only DoH endpoints are out of scope); real-device L3 acceptance passed on Pixel 6a (Android 16 Root + VPN), while secondary device OnePlus 13 (`9e255120`) was not physically connected during this preview build and remains **pending supplemental verification**; Android APK uses the preview/RC key until offline production keystore cutover ([`ANDROID_V1_RELEASE_GATE.md`](../product/ANDROID_V1_RELEASE_GATE.md)); Linux DEB `postinst` runs `systemctl enable` + `try-restart` (not started immediately on fresh install, and VPP/NFQUEUE capture stays inactive until the user reviews `SAKAMOTO_ALLOWED_UIDS`, starts `sakamoto-control.service`, and starts protection in the UI).
