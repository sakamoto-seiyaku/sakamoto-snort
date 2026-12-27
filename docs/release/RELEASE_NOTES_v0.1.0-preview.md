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
- **加密 DNS（DoT/DoH Keep-Alive 连接复用）与可选 `Domain-IP Association` 执法**：`Application DNS Filtering` 与可选 `DNS Proxy` 支持基于持久连接复用的 DoT / DoH 加密上游（[`ADR-0007`](../adr/0007-dns-application-filtering-and-proxy.md)），并在 `Domain-IP Association`（`SAKAMOTO-333`）基础上提供可选 `assoc_enforcement_enabled` 开关（默认 `false`，保持观测安全基线，开启后按 DNS-IP 绑定关系执行策略）。
- **可选热点/网关 `FORWARD` 转发防护**：提供 `rules.set_forward_protection` 开关（默认 `false`，关闭时不挂载内核 `FORWARD` 链，零额外路径开销；开启后动态挂载/卸载 Android Root 与 Linux `FORWARD` NFQUEUE 链，支持热点或网关转发流量防护）。
- **Linux 零 eBPF 应用识别与解耦的纯 Rust 原生 `NSH` 4-Tab `Product UI`**：Linux 宿主防火墙通过内核 `inet_diag` / `sock_diag` + `/proc` + `.desktop`/Flatpak/Snap/`systemd` 发现目录实现零 eBPF 应用归因，并支持默认关闭窗口隐藏至系统托盘（`StatusNotifierItem`）；Android 原生界面与 Linux GTK4 桌面界面共用同一套 4-Tab 交互（`状态开关` / `规则管理` / `活动记录` / `设置`），与后台特权服务进程解耦（[`ADR-0002`](../adr/0002-arch-nsh-ui-and-service-boundary.md)），统一经由 `0600` 权限本地 UDS + `SO_PEERCRED` 控制面通信（[`CONTROL_IPC_CONTRACT.md`](../interfaces/CONTROL_IPC_CONTRACT.md)）。

### 2. 交付产物与校验摘要

安装前请始终以随包分发的 `SHA256SUMS` 为准核验每个文件：

| 产物文件名 | 平台 / 架构 | SHA-256（以 `SHA256SUMS` 为准） | 说明 |
| --- | --- | --- | --- |
| `sakamoto-firewall_0.1.0-preview_android_arm64-rc.apk` | Android `arm64-v8a` | `30664852b8f7bfe67b0c729ea7722dd223e489297129e5a5f22ffb82149f596d` | 零调试后门 PGO RC 安装包（16 KiB 13/13 `.so` 对齐，Pixel 6a Android 16 Root + VPN 验收通过） |
| `sakamoto-firewall_0.1.0~preview+debian13_amd64.deb` | Debian 13 (trixie) `amd64` | `758ca8ead2cbaeae8dd9cb75b7677e0e478ce24d3b523858085bddb05d317405` | `libc6 >= 2.39`、GTK 4.14+、`systemd`（V3 容器全链路验收通过） |
| `sakamoto-firewall_0.1.0~preview+ubuntu2604_amd64.deb` | Ubuntu 26.04 LTS (resolute) `amd64` | `c77e3d8749508cb809bb4f2b52c0f2b2b7f7f76e5e84172a97d5de00d2b145e3` | `libc6 >= 2.43`、GTK 4.14+、`systemd`（V3 容器全链路验收通过） |
| `SHA256SUMS` | 全部平台 | — | `sha256sum -c` 兼容摘要清单 |
| `release-manifest.json` | 全部平台 | — | 结构化发布清单 |

### 3. 校验、升级与恢复摘要

- **完整性与签名校验**：
  ```bash
  sha256sum -c SHA256SUMS
  apksigner verify --verbose --print-certs sakamoto-firewall_0.1.0-preview_android_arm64-rc.apk
  ```
- **升级注意**：Android 同源升级请直接 `adb install -r` 或原地覆盖安装，**严禁先卸载**（否则清空本地状态并重置 KernelSU 授权）。Linux 直接 `sudo apt install ./sakamoto-firewall_<版本>_amd64.deb`，保留 `/etc/default/sakamoto` 与 `/var/lib/sakamoto`。
- **误拦截与紧急停机**：Tab 1 点击 `暂停拦截` / `停止防护` 可立即恢复网络；紧急清理见 [`INSTALL_AND_QUICKSTART.zh-CN.md`](INSTALL_AND_QUICKSTART.zh-CN.md) 第 4 节（Android `am stopservice com.sakamoto.snort.androidruntime/.RuntimeService`；Linux `sudo systemctl stop sakamoto-control.service` 及 `sudo /usr/libexec/sakamoto/sakamoto-vpp-stop --cleanup-only`）。
- **原生崩溃符号保留说明**：用户分发的 Android PGO RC APK 内为已剥离二进制；对应的未剥离原生符号文件 `release-symbols/libproduct_core_plugin.so`（SHA-256 `a1e4a3f4414a8050418c4995f063d55673bb730d526396d0118fabe081ed14d8`）按 [`ANDROID_V1_RELEASE_GATE.md`](../product/ANDROID_V1_RELEASE_GATE.md) 离线留存于发布构建证据中，用于维护者对原生崩溃堆栈进行离线符号化，不随用户安装包分发。
- **已知预览限制**：`Domain-IP Association`（`SAKAMOTO-333`）关联执法开关与热点/网关 `FORWARD` 防护均默认关闭（`false`），需按需显式开启；DoH 仅面向 HTTP/1.1 Keep-Alive（纯 H2/H3-only DoH 端点不在范围内）；本次预览版真机 L3 验收已在 Pixel 6a（Android 16 Root + VPN）全量通过，第二台真机 OnePlus 13（`9e255120`）因本次构建期间未物理接入，状态为**待补验**；Android 预览包使用 RC 签名密钥直至正式生产 keystore 切换；Linux DEB 首次安装时 `postinst` 仅执行 `systemctl enable` 与 `try-restart`（不立即启动服务，且 VPP/NFQUEUE 拦截需核对 `SAKAMOTO_ALLOWED_UIDS`、启动服务并在 UI 点击 `启动防护` 后激活）。

---

## English Release Notes

### 1. Architecture & Feature Highlights (VPP `v26.10` V3 Mainline)

- **Single Shared `VPP Packet Runtime` (VPP `v26.10` native C datapath)**: Android and Linux share one packet-processing core, flow engine, SVI protocol inspector, and rule compiler with zero C++ code and zero `libstdc++`/`libc++` dependencies across all Android `.so` libraries and Linux datapath/control binaries (the Linux GTK4 shell binary itself has zero direct `DT_NEEDED` C++ runtime dependency, with only system GTK4/Mesa GUI libraries pulling transitive `libstdc++`; [`ADR-0001`](../adr/0001-arch-vpp-c-datapath-no-cpp.md)). Android provides mutually exclusive `root` (NFQUEUE + KernelSU) and unrooted `vpn` (`VpnService` + `VPN Flow Stack`, [`ADR-0006`](../adr/0006-datapath-vpn-lwip-direct-egress.md)) `Runtime Profile` options; the Android RC APK is built with Clang PGO (`SAKAMOTO_ANDROID_PGO_MODE=USE`), 16 KiB page alignment (`PT_LOAD p_align >= 0x4000`) across all 13 native `.so` libraries, and zero `DF_STATIC_TLS`.
- **Structured `sakamoto-config-v2` (`schema = 4`) & `Resource Scope`**: VPP owns the authoritative `RuleConfiguration` ([`ADR-0003`](../adr/0003-control-unified-rule-priority-and-ownership.md)), supporting cross-platform `Application Subject` strings (`android.app:<pkg>`, `android.uid:<uid>`, `linux.app:<id>`, `linux.svc:<unit>`, `linux.uid:<uid>`, `device.ip:<ip>`, `subnet:<cidr>` with 64-bit FNV-1a `subject_id`, where Linux `.desktop`/Flatpak/Snap/`systemd` discovery entries map into `linux.app:`/`linux.svc:`), one-tap `sakamoto-standard-v1` preset merge, per-app `Network Gate` toggles, `Resource Scope` rate limits/byte quotas/concurrency caps, and `sakamoto-config-v2` JSON import/export with backward-compatible `sakamoto-config-v1` import ([`ADR-0014`](../adr/0014-control-cross-platform-subject-config-v2-and-v3-capability-alignment.md)).
- **43 SVI L7 Application Protocols & `ECH` Detection**: Native datapath inspection classifies the 43 active L7 protocols defined in [`catalog.tsv`](../../resources/application-protocol-catalog/catalog.tsv) (20 core `1001..=1020`: `dns`, `http`, `tls`, `quic` (alias `http3`), `ssh`, `mdns`, `smtp`, `ftp-control`/`ftp-data`/`ftps`, `openvpn`, `wireguard`, `socks4`/`socks5`, `rdp`, `stun`, `rtp`/`rtcp`, `sip`, `dtls`; 23 extended `2001..=2023`: `mqtt`, `http2`, `redis`, `mysql`, `postgresql`, `smb`, `ntp`, `bgp`, `modbus`, `bittorrent`, `ldap`, `snmp`, `syslog`, `memcached`, `amqp`, `irc`, `imap`, `pop3`, `kerberos`, `tftp`, `dhcp`, `rtsp`, `websocket`) plus 3 handshake telemetry signals (`ech-seen`, `quic-v2-seen`, `grpc-seen`), persisted locally into the bounded embedded SQLite `Activity Store` ([`ADR-0004`](../adr/0004-control-sqlite-bounded-observation.md)) with zero cloud accounts and zero telemetry.
- **Encrypted DNS (DoT/DoH Keep-Alive Reuse) & Optional `Domain-IP Association` Enforcement**: `Application DNS Filtering` and optional `DNS Proxy` support persistent Keep-Alive DoT/DoH upstream connections ([`ADR-0007`](../adr/0007-dns-application-filtering-and-proxy.md)), and expose an opt-in `assoc_enforcement_enabled` toggle (default `false`) atop `Domain-IP Association` (`SAKAMOTO-333`).
- **Optional Hotspot/Gateway `FORWARD` Protection**: `rules.set_forward_protection` defaults to `false` (no kernel `FORWARD` hooks mounted when disabled); enabling it dynamically attaches/detaches Android Root and Linux `FORWARD` NFQUEUE chains for hotspot or gateway forwarded traffic.
- **Linux Zero-eBPF App Attribution & Decoupled Pure-Rust `NSH` 4-Tab `Product UI`**: The Linux host firewall attributes local applications via kernel `inet_diag`/`sock_diag`, `/proc`, and `.desktop`/Flatpak/Snap/`systemd` catalogs without eBPF, and hides to the system tray (`StatusNotifierItem`) on window close by default. Android native UI and Linux GTK4 desktop UI share the 4-Tab workflow (Status, Rules, Activity, Settings) decoupled from the privileged background service ([`ADR-0002`](../adr/0002-arch-nsh-ui-and-service-boundary.md)) over a `0600` local Unix domain socket with `SO_PEERCRED` verification ([`CONTROL_IPC_CONTRACT.md`](../interfaces/CONTROL_IPC_CONTRACT.md)).

### 2. Release Artifacts & Checksums

Always verify downloaded files against the bundled `SHA256SUMS`:

| Artifact Filename | Target | SHA-256 (authoritative in `SHA256SUMS`) | Notes |
| --- | --- | --- | --- |
| `sakamoto-firewall_0.1.0-preview_android_arm64-rc.apk` | Android `arm64-v8a` | `30664852b8f7bfe67b0c729ea7722dd223e489297129e5a5f22ffb82149f596d` | Zero-debug-backdoor PGO RC APK (13/13 16 KiB `.so`, Pixel 6a Android 16 Root + VPN verified) |
| `sakamoto-firewall_0.1.0~preview+debian13_amd64.deb` | Debian 13 (trixie) `amd64` | `758ca8ead2cbaeae8dd9cb75b7677e0e478ce24d3b523858085bddb05d317405` | `libc6 >= 2.39`, GTK 4.14+, `systemd` (V3 container-verified) |
| `sakamoto-firewall_0.1.0~preview+ubuntu2604_amd64.deb` | Ubuntu 26.04 LTS (resolute) `amd64` | `c77e3d8749508cb809bb4f2b52c0f2b2b7f7f76e5e84172a97d5de00d2b145e3` | `libc6 >= 2.43`, GTK 4.14+, `systemd` (V3 container-verified) |
| `SHA256SUMS` | All targets | — | `sha256sum -c` compatible checksum manifest |
| `release-manifest.json` | All targets | — | Structured bundle manifest |

### 3. Verification, Upgrade & Recovery Summary

- **Integrity & Signature Checks**:
  ```bash
  sha256sum -c SHA256SUMS
  apksigner verify --verbose --print-certs sakamoto-firewall_0.1.0-preview_android_arm64-rc.apk
  ```
- **Upgrade Guidance**: Upgrade Android in place (`adb install -r` or file-manager overwrite) without uninstalling so local rules, SQLite history, and KernelSU authorization remain intact. On Linux, upgrade via `sudo apt install ./sakamoto-firewall_<version>_amd64.deb` to preserve `/etc/default/sakamoto` and `/var/lib/sakamoto`.
- **Recovery & Emergency Teardown**: Pause/Stop protection in Tab 1 for immediate recovery; see Section 4 of [`INSTALL_AND_QUICKSTART.en.md`](INSTALL_AND_QUICKSTART.en.md) for emergency cleanup commands (`am stopservice com.sakamoto.snort.androidruntime/.RuntimeService` on Android; `sudo systemctl stop sakamoto-control.service` and `sudo /usr/libexec/sakamoto/sakamoto-vpp-stop --cleanup-only` on Linux).
- **Retained Native Debug Symbols**: The user-facing Android PGO RC APK ships stripped native libraries; matching unstripped symbols (`release-symbols/libproduct_core_plugin.so`, SHA-256 `a1e4a3f4414a8050418c4995f063d55673bb730d526396d0118fabe081ed14d8`) are retained offline in release build evidence per [`ANDROID_V1_RELEASE_GATE.md`](../product/ANDROID_V1_RELEASE_GATE.md) for crash symbolication and are not bundled in the APK.
- **Known Preview Limitations**: `Domain-IP Association` (`SAKAMOTO-333`) enforcement and hotspot/gateway `FORWARD` protection default to `false` and must be explicitly enabled when needed; DoH targets HTTP/1.1 Keep-Alive (H2/H3-only DoH endpoints are out of scope); real-device L3 acceptance passed on Pixel 6a (Android 16 Root + VPN), while secondary device OnePlus 13 (`9e255120`) was not physically connected during this preview build and remains **pending supplemental verification**; Android APK uses the preview/RC key until offline production keystore cutover ([`ANDROID_V1_RELEASE_GATE.md`](../product/ANDROID_V1_RELEASE_GATE.md)); Linux DEB `postinst` runs `systemctl enable` + `try-restart` (not started immediately on fresh install, and VPP/NFQUEUE capture stays inactive until the user reviews `SAKAMOTO_ALLOWED_UIDS`, starts `sakamoto-control.service`, and starts protection in the UI).
