# Sakamoto Firewall `v0.1.0-preview` 发布材料索引 / Release Materials Index

本目录包含 Sakamoto 个人防火墙 `v0.1.0-preview`（VPP `v26.10` V3 主线）面向用户的直链分发说明、中英文安装与快速上手指南、发布说明，以及诊断采集与反馈入口。所有安装包均通过直链分发（不依赖第三方应用商店），安装前必须通过 `SHA256SUMS` 校验完整性。

This directory contains user-facing materials for the Sakamoto personal firewall `v0.1.0-preview` (VPP `v26.10` V3 mainline) release: bilingual installation and quickstart guides, release notes, and the diagnostics/feedback guide. All installers are distributed via direct download (no app store required) and must be verified with `SHA256SUMS` before installation.

## 文档导航 / Documentation Map

| 文档 / Document | 语言 / Language | 用途 / Purpose |
| --- | --- | --- |
| [`INSTALL_AND_QUICKSTART.zh-CN.md`](INSTALL_AND_QUICKSTART.zh-CN.md) | 中文 | 支持环境、安装与原地升级（含 1B 安装者 UID 白名单与平滑升级）、V3/H1–H4 4-Tab 快速上手（`sakamoto-config-v2`、43 项 SVI L7 + `ECH`、`Resource Scope`、DoT/DoH Keep-Alive、2B 超预算 Fail-Closed 与防护降级告警、4B Android Root 全机拦截与系统 UID 豁免、可选 DNS-IP 关联执法与热点转发防护、Linux 桌面应用识别与非阻塞托盘）、误拦截恢复与紧急停机清理 |
| [`INSTALL_AND_QUICKSTART.en.md`](INSTALL_AND_QUICKSTART.en.md) | English | Supported environments, installation & in-place upgrade (incl. 1B installer UID allowlist & smooth upgrade), V3/H1–H4 4-Tab quickstart (`sakamoto-config-v2`, 43 SVI L7 protocols + `ECH`, `Resource Scope`, DoT/DoH Keep-Alive, 2B over-budget fail-closed & degraded-protection alert, 4B Android Root device-wide capture with core system UID exemption, optional DNS-IP association enforcement & hotspot `FORWARD` protection, Linux app attribution & non-blocking system tray), misblock recovery & emergency teardown |
| [`RELEASE_NOTES_v0.1.0-preview.md`](RELEASE_NOTES_v0.1.0-preview.md) | 中文 / English | `v0.1.0-preview`（VPP `v26.10` V3 + H1–H4 安全与稳定性加固）架构与能力亮点、交付产物列表与真实 SHA-256 校验值、复验矩阵、升级与恢复说明 |
| [`FEEDBACK_AND_DIAGNOSTICS.md`](FEEDBACK_AND_DIAGNOSTICS.md) | 中文 / English | 诊断信息采集步骤、隐私脱敏核查清单与三类结构化反馈模板（面向小范围试用） |

相关技术契约 / Related Technical References:

- 领域术语表 / Domain glossary: [`GLOSSARY.md`](../../GLOSSARY.md)
- 产品基础约束 / Durable product constraints: [`PRODUCT_CONSTRAINTS.md`](../product/PRODUCT_CONSTRAINTS.md)
- Android 发布门禁与签名契约 / Android release gate & signing contract: [`ANDROID_V1_RELEASE_GATE.md`](../product/ANDROID_V1_RELEASE_GATE.md)
- 本地控制面 IPC 契约 / Local control IPC contract: [`CONTROL_IPC_CONTRACT.md`](../interfaces/CONTROL_IPC_CONTRACT.md)

## 支持平台与硬件矩阵 / Supported OS & Hardware Matrix

| 平台 / Platform | 架构 / Arch | 系统版本与运行前提 / OS & Runtime Requirements | 流量接入方式 / Capture Path |
| --- | --- | --- | --- |
| **Android** | `arm64-v8a` | 推荐 Android 13+（最低 `minSdk=31` / Android 12，`targetSdk=36`；全量 13/13 原生 `.so` 满足 16 KiB 页对齐与 PGO 优化；已在 Pixel 6a Android 16 真机验证，OnePlus 13 `9e255120` 待补验） | 互斥的两种 `Runtime Profile`：`vpn`（免 Root，Android `VpnService` + `VPN Flow Stack`）或 `root`（NFQUEUE + KernelSU 超级用户授权，支持可选热点 `FORWARD` 链防护） |
| **Debian 13 (trixie)** | `amd64` | `libc6 >= 2.39`、`systemd`、GTK 4.14+（`libgtk-4-1 >= 4.14`）、`nftables` 或 `iptables` NFQUEUE | `Linux Host Firewall`（`sakamoto-control.service` + NFQUEUE + 零 eBPF `sock_diag` 应用识别 + `VPP Packet Runtime` + 系统托盘原生 UI） |
| **Ubuntu 26.04 LTS (resolute)** | `amd64` | `libc6 >= 2.43`、`systemd`、GTK 4.14+（`libgtk-4-1 >= 4.14`）、`nftables` 或 `iptables` NFQUEUE | `Linux Host Firewall`（`sakamoto-control.service` + NFQUEUE + 零 eBPF `sock_diag` 应用识别 + `VPP Packet Runtime` + 系统托盘原生 UI） |

## 直链安装包命名规范 / Direct-Download Package Naming

标准发布目录（由 `tools/product/stage-v1-release-bundle.py` 生成）采用如下直链文件名，不依赖任何应用商店：

| 文件名 / Filename | 适用平台 / Target | 说明 / Notes |
| --- | --- | --- |
| `sakamoto-firewall_0.1.0-preview_android_arm64-rc.apk` | Android `arm64-v8a` | 16 KiB 页对齐、PGO 优化、零调试后门预览/RC 安装包（使用预览签名密钥；正式对外签名见 [`ANDROID_V1_RELEASE_GATE.md`](../product/ANDROID_V1_RELEASE_GATE.md)） |
| `sakamoto-firewall_0.1.0-preview_android_arm64-release.apk` | Android `arm64-v8a`（可选 / Optional） | 由离线生产 keystore 签发的正式发布包（注入正式密钥时生成） |
| `sakamoto-firewall_0.1.0~preview+debian13_amd64.deb` | Debian 13 (trixie) `amd64` | 含 `VPP Packet Runtime`（VPP `v26.10`）、`Local Product Backend`、`systemd` 单元与原生 GTK4 + 系统托盘 `Product UI` |
| `sakamoto-firewall_0.1.0~preview+ubuntu2604_amd64.deb` | Ubuntu 26.04 LTS (resolute) `amd64` | 含 `VPP Packet Runtime`（VPP `v26.10`）、`Local Product Backend`、`systemd` 单元与原生 GTK4 + 系统托盘 `Product UI` |
| `SHA256SUMS` | 全部 / All | 标准 `sha256sum -c` 兼容摘要清单，覆盖全部安装包与随包 `docs/` 文档 |
| `release-manifest.json` | 全部 / All | 结构化发布清单（版本、文件大小、SHA-256 与文档索引） |

## 安装前完整性校验 / Pre-Install Integrity Verification

将安装包、`docs/` 与 `SHA256SUMS` 下载至同一目录后执行：

```bash
# 1. 校验发布目录内所有安装包与文档的 SHA-256 摘要
sha256sum -c SHA256SUMS

# 2. （可选）校验 Android APK 签名证书
apksigner verify --verbose --print-certs sakamoto-firewall_0.1.0-preview_android_arm64-rc.apk

# 3. （可选）检查 Linux DEB 元数据与依赖
dpkg-deb --info sakamoto-firewall_0.1.0~preview+debian13_amd64.deb
```

如任何一项摘要校验失败，请立即停止安装并向发布分发方核对文件来源。
