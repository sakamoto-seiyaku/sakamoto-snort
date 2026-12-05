# Sakamoto Firewall `v0.1.0-preview` 发布说明 / Release Notes

- **版本 / Version**: `v0.1.0-preview`
- **分发方式 / Distribution**: 直链安装包 + `SHA256SUMS` 校验（不依赖应用商店 / Direct download + `SHA256SUMS` verification, no app store required）
- **使用指南 / Quickstart**: [`INSTALL_AND_QUICKSTART.zh-CN.md`](INSTALL_AND_QUICKSTART.zh-CN.md) ｜ [`INSTALL_AND_QUICKSTART.en.md`](INSTALL_AND_QUICKSTART.en.md)
- **诊断与反馈 / Diagnostics & Feedback**: [`FEEDBACK_AND_DIAGNOSTICS.md`](FEEDBACK_AND_DIAGNOSTICS.md)

---

## 中文发布说明

### 1. 架构与功能亮点

- **单一共享 `VPP Packet Runtime`（VPP-native C 数据面）**：Android 与 Linux 共享同一套包处理内核、流表与规则编译器（[`ADR-0001`](../adr/0001-arch-vpp-c-datapath-no-cpp.md)）。Android 同时提供互斥的 `root`（NFQUEUE + KernelSU）与免 Root `vpn`（Android `VpnService` + `VPN Flow Stack`，[`ADR-0006`](../adr/0006-datapath-vpn-lwip-direct-egress.md)）两种 `Runtime Profile`；Linux 提供基于 `systemd` + NFQUEUE 的 `Linux Host Firewall`。
- **统一 Rust 本地控制面与有界 SQLite 观测**：`Local Product Backend` 通过 `0600` 权限 Unix 域套接字与内核 `SO_PEERCRED` 鉴权暴露统一控制 IPC（[`CONTROL_IPC_CONTRACT.md`](../interfaces/CONTROL_IPC_CONTRACT.md)）；所有连接与 DNS 观测记录异步写入本地有界 SQLite `Activity Store`（[`ADR-0004`](../adr/0004-control-sqlite-bounded-observation.md)），零云端账号、零遥测。
- **解耦的纯 Rust 原生 `NSH` 4-Tab `Product UI`**：Android 原生界面与 Linux GTK4 桌面界面共用同一套 4-Tab 交互（`状态开关` / `规则管理` / `活动记录` / `设置`），与后台特权服务进程解耦（[`ADR-0002`](../adr/0002-arch-nsh-ui-and-service-boundary.md)），关闭或重启 UI 不中断后台防护。
- **统一优先级规则与标准规则包**：VPP 持有权威 `RuleConfiguration`（[`ADR-0003`](../adr/0003-control-unified-rule-priority-and-ownership.md)），支持上限 256 条 `Policy Rule`、一键安全合入 `sakamoto-standard-v1` 标准规则包、应用级 `Network Gate` 开关、`sakamoto-config-v1` JSON 校验导入/导出、应用级 `Application DNS Filtering` 及可选 `DNS Proxy`（[`ADR-0007`](../adr/0007-dns-application-filtering-and-proxy.md)）。

### 2. 交付产物与校验摘要

安装前请始终以随包分发的 `SHA256SUMS` 为准核验每个文件：

| 产物文件名 | 平台 / 架构 | SHA-256（以 `SHA256SUMS` 为准） | 说明 |
| --- | --- | --- | --- |
| `sakamoto-firewall_0.1.0-preview_android_arm64-rc.apk` | Android `arm64-v8a` | `1043fc7c68a8f29e7d7a6989b415ea9fefae7e4c48c7d8bb483750a15aa51c2b` | 零调试后门预览/RC 安装包（Pixel 6a Android 16 双配置验收通过） |
| `sakamoto-firewall_0.1.0+debian13_amd64.deb` | Debian 13 (trixie) `amd64` | `9271d09355a5c65cfd794b6cbda5dc5fc9f425fa7ce6956bb98ce34b87515ba1` | `libc6 >= 2.39`、GTK 4.14+、`systemd`（`6a901f72` 容器验收通过） |
| `sakamoto-firewall_0.1.0+ubuntu2604_amd64.deb` | Ubuntu 26.04 LTS (resolute) `amd64` | `447b042e54477b025336e809da6021f266ce4fe4ce8071862b68e21a7443ee2e` | `libc6 >= 2.43`、GTK 4.14+、`systemd`（`6a901f72` 容器验收通过） |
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
- **原生崩溃符号保留说明**：用户分发的 Android RC APK 内为已剥离二进制；对应的未剥离原生符号文件 `release-symbols/libproduct_core_plugin.so`（SHA-256 `80482325178345a460fb1ed1dcb483e0a5932268a8789828234768bd148a8f02`）按 [`ANDROID_V1_RELEASE_GATE.md`](../product/ANDROID_V1_RELEASE_GATE.md) 离线留存于发布构建证据中，用于维护者对原生崩溃堆栈进行离线符号化，不随用户安装包分发。
- **已知 v1 预览限制**：Tab 4 暂未暴露 DoT/DoH 与多上游有序路由高级编辑器；`Domain-IP Association`（`SAKAMOTO-333`）仅采集观测事实不自动执法；Android 预览包使用 RC 签名密钥直至正式生产 keystore 切换；Linux DEB 首次安装时 `postinst` 仅执行 `systemctl enable` 与 `try-restart`（不立即启动服务，且 VPP/NFQUEUE 拦截需核对 `SAKAMOTO_ALLOWED_UIDS`、启动服务并在 UI 点击 `启动防护` 后激活）。

---

## English Release Notes

### 1. Architecture & Feature Highlights

- **Single Shared `VPP Packet Runtime` (VPP-native C datapath)**: Android and Linux share one packet-processing core, flow engine, and rule compiler ([`ADR-0001`](../adr/0001-arch-vpp-c-datapath-no-cpp.md)). Android provides mutually exclusive `root` (NFQUEUE + KernelSU) and unrooted `vpn` (`VpnService` + `VPN Flow Stack`, [`ADR-0006`](../adr/0006-datapath-vpn-lwip-direct-egress.md)) `Runtime Profile` options; Linux provides the `systemd` + NFQUEUE `Linux Host Firewall`.
- **Unified Rust Local Control & Bounded SQLite Observation**: The `Local Product Backend` exposes a local Unix domain socket (`0600`, `SO_PEERCRED` peer UID verification, [`CONTROL_IPC_CONTRACT.md`](../interfaces/CONTROL_IPC_CONTRACT.md)) and records connections and DNS observations into a bounded local embedded SQLite `Activity Store` ([`ADR-0004`](../adr/0004-control-sqlite-bounded-observation.md)) with zero cloud accounts and zero telemetry.
- **Decoupled Pure-Rust Native `NSH` 4-Tab `Product UI`**: Android native UI and Linux GTK4 desktop UI share the same 4-Tab workflow (Status, Rules, Activity, Settings) while staying strictly decoupled from the background protection service ([`ADR-0002`](../adr/0002-arch-nsh-ui-and-service-boundary.md)).
- **Unified Rule Priority & Standard Preset Pack**: VPP owns the authoritative `RuleConfiguration` ([`ADR-0003`](../adr/0003-control-unified-rule-priority-and-ownership.md)) up to 256 `Policy Rule` entries, supporting one-tap `sakamoto-standard-v1` preset merge, per-app `Network Gate` toggles, `sakamoto-config-v1` JSON import/export, `Application DNS Filtering`, and optional `DNS Proxy` ([`ADR-0007`](../adr/0007-dns-application-filtering-and-proxy.md)).

### 2. Release Artifacts & Checksums

Always verify downloaded files against the bundled `SHA256SUMS`:

| Artifact Filename | Target | SHA-256 (authoritative in `SHA256SUMS`) | Notes |
| --- | --- | --- | --- |
| `sakamoto-firewall_0.1.0-preview_android_arm64-rc.apk` | Android `arm64-v8a` | `1043fc7c68a8f29e7d7a6989b415ea9fefae7e4c48c7d8bb483750a15aa51c2b` | Zero-debug-backdoor preview/RC APK (Pixel 6a Android 16 verified) |
| `sakamoto-firewall_0.1.0+debian13_amd64.deb` | Debian 13 (trixie) `amd64` | `9271d09355a5c65cfd794b6cbda5dc5fc9f425fa7ce6956bb98ce34b87515ba1` | `libc6 >= 2.39`, GTK 4.14+, `systemd` (`6a901f72` container-verified) |
| `sakamoto-firewall_0.1.0+ubuntu2604_amd64.deb` | Ubuntu 26.04 LTS (resolute) `amd64` | `447b042e54477b025336e809da6021f266ce4fe4ce8071862b68e21a7443ee2e` | `libc6 >= 2.43`, GTK 4.14+, `systemd` (`6a901f72` container-verified) |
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
- **Retained Native Debug Symbols**: The user-facing Android RC APK ships stripped native libraries; matching unstripped symbols (`release-symbols/libproduct_core_plugin.so`, SHA-256 `80482325178345a460fb1ed1dcb483e0a5932268a8789828234768bd148a8f02`) are retained offline in release build evidence per [`ANDROID_V1_RELEASE_GATE.md`](../product/ANDROID_V1_RELEASE_GATE.md) for crash symbolication and are not bundled in the APK.
- **Known Preview Limitations**: Tab 4 does not yet expose advanced DoT/DoH or ordered multi-upstream routing editors (H2/H3-only DoH is out of scope); `Domain-IP Association` (`SAKAMOTO-333`) is observation-only without automated enforcement; Android APK uses the preview/RC key until offline production keystore cutover ([`ANDROID_V1_RELEASE_GATE.md`](../product/ANDROID_V1_RELEASE_GATE.md)); Linux DEB `postinst` runs `systemctl enable` + `try-restart` (not started immediately on fresh install, and VPP/NFQUEUE capture stays inactive until the user reviews `SAKAMOTO_ALLOWED_UIDS`, starts `sakamoto-control.service`, and starts protection in the UI).
