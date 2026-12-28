# 诊断信息采集与反馈入口 / Feedback & Diagnostics Guide

本指南适用于 `v0.1.0-preview` 日常使用与小范围试用阶段（`SAKAMOTO-341`）。Sakamoto 防火墙**不会自动上传任何遥测、规则或流量日志**；所有诊断信息均由用户按需在本地手动采集并脱敏后提交。

This guide applies to `v0.1.0-preview` usage and small-group trials (`SAKAMOTO-341`). Sakamoto Firewall **never uploads telemetry, rules, or traffic logs automatically**; all diagnostics are collected manually on-device and scrubbed by the user before sharing.

---

## 反馈提交渠道 / Feedback Channel

- **渠道占位符 / Channel Placeholder**: `<TRIAL_FEEDBACK_CHANNEL>`（由试用组织者在分发压缩包或邀请说明中填入指定工单入口或私密反馈渠道；本仓库不硬编码任何外部个人联系方式或第三方应用商店链接 / Filled in by the trial organizer when distributing the trial bundle; this repository does not hardcode personal contact info or external store links.）

---

## 1. 诊断信息采集步骤 / Collecting Diagnostics

### 1.1 通用信息（Android 与 Linux / Both Platforms）

1. 打开 **Tab 4（设置 / Settings）**，点击 **`运行健康检查 (health.ping)`**，记录输出中的：
   - 控制 Socket 路径 / Control socket path
   - `health.ping` 结果（`backend`、`protocol_version`、`server_pid`）
   - 平台权限与服务状态摘要（含告警码、`protection_degraded` / `protection_degraded_summary`、`queue_overflow_count`、`reassembly_fail_closed_drops`、`over_budget_fail_closed` 与 `forward_hook_state`，如有）
2. 如涉及规则匹配、L7 协议识别、`Resource Scope` 或误拦截，点击 **Tab 4** 中的 **`导出 JSON`** 获取 `sakamoto-config-v2` 规则配置（历史导出文件为 `sakamoto-config-v1`），并**按第 2 节先完成脱敏**。
3. 记录问题发生的时间点、受影响应用/网站及最小复现步骤。

### 1.2 Android 端补充信息

- 设备型号、Android 系统版本（如 `Pixel 6a / Android 16`）、APK 文件名与版本号（含 APK `assets/product-stage.properties` 中的 `pgo.mode` 与版本信息）。
- 当前使用的 `Runtime Profile`：`root`（NFQUEUE + KernelSU）或 `vpn`（免 Root `VpnService`），以及是否启用了热点 `FORWARD` 转发防护或 `Domain-IP Association` 执法。
- 权限状态：通知权限是否已授予；`vpn` 模式下系统 VPN 图标是否正常显示；`root` 模式下 KernelSU 超级用户开关是否保持开启。
- 如问题无法复现且维护者明确请求服务状态或日志，可在电脑端提取服务快照与最近日志片段（分享前务必按第 2 节脱敏）：
  ```bash
  # 前台服务状态快照 / Foreground service snapshot
  adb shell dumpsys activity services com.sakamoto.snort.androidruntime

  # 最近日志片段 / Recent logcat excerpt
  adb logcat -d -t 200 | grep -iE 'sakamoto|RuntimeService|VpnService'
  ```
- 如遇到原生崩溃，请附带 APK 版本、设备 ABI 与脱敏崩溃堆栈；维护者将对照离线留存的未剥离原生符号（`release-symbols/libproduct_core_plugin.so`）进行符号化定位。

### 1.3 Linux 端补充信息

在终端采集系统版本、服务状态、控制状态与最近 200 行服务日志：

```bash
# 发行版与内核版本 / Distro & kernel version
cat /etc/os-release
uname -r

# 服务运行状态 / Service status
systemctl status sakamoto-control.service --no-pager

# 通过本地控制面查看脱敏状态 / Local control status check
sakamoto-product-core-host control --socket "/run/sakamoto/control.sock.uid-$(id -u)" status

# 最近 200 行控制服务日志 / Recent 200 lines of service logs
journalctl -u sakamoto-control.service -n 200 --no-pager

# 服务配置文件（提交前请核查脱敏）/ Service defaults (scrub before sharing)
cat /etc/default/sakamoto
```

---

## 2. 隐私脱敏核查清单 / Privacy Scrubbing Checklist

在发送任何日志、截图或导出的 JSON 配置前，请逐项核对（redact sensitive values before sharing）：

- [ ] **已脱敏私有/内网域名与敏感访问记录**：将公司内网域名、个人自建域名或敏感站点替换为 `example-private.invalid`。
- [ ] **已脱敏个人公网 IP 与局域网拓扑**：将非示例公网 IP 或敏感内网段替换为 `203.0.113.x` / `192.0.2.x`。
- [ ] **已脱敏本机用户名与主机名**：检查 `journalctl`、控制路径及截图中是否包含个人用户名或主机名。
- [ ] **已脱敏自定义 DNS 上游地址**：若在 Tab 4 配置了私人 Plain / DoT / DoH DNS 服务器，请替换为 `<CUSTOM_DNS_ENDPOINT>`。
- [ ] **未误附原始 SQLite 数据库**：默认**不要**上传 `overall.sqlite3` 原始活动历史库文件，仅摘录与问题直接相关的脱敏条目即可。

---

## 3. 结构化反馈模板 / Structured Feedback Templates

请根据反馈性质选择以下三类标签之一作为标题前缀（便于 `SAKAMOTO-341` 试用归类与追踪）：

### 类别 A：`[UX / Understanding]` — 上手体验与界面理解

```markdown
Title: [UX / Understanding] <简短概括困惑或卡点 / Short summary>

- Platform & Version / 平台与版本: Android (<model>, Android <ver>, profile=<root|vpn>) / Linux (<Debian 13|Ubuntu 26.04>)
- Release Artifact / 安装包版本: v0.1.0-preview
- Where confusion happened / 困惑发生位置: (Install / Tab 1 Status / Tab 2 Rules / Tab 3 Activity / Tab 4 Settings / System Tray / Docs)
- What I expected / 我的预期:
- What actually happened / 实际看到的文案或流程:
- Suggested improvement / 改进建议:
```

### 类别 B：`[Bug / Misblock]` — 缺陷、误拦截或服务异常

```markdown
Title: [Bug / Misblock] <受影响应用或功能 + 现象 / Affected app or feature + symptom>

- Platform & Version / 平台与版本: Android (<model>, Android <ver>, profile=<root|vpn>) / Linux (<Debian 13|Ubuntu 26.04>)
- Release Artifact / 安装包版本: v0.1.0-preview
- Trigger / 触发场景: (e.g. Standard preset `sakamoto-standard-v1` / `sakamoto-config-v2` rule / L7 or ECH / Resource Scope / Network Gate / DoT or DoH / FORWARD protection / Upgrade)
- Reproduction Steps / 复现步骤:
  1.
  2.
  3.
- Expected vs Actual / 预期与实际结果:
- Recovery Result / 恢复方式是否有效: (Tab 1 Pause/Stop / Tab 3 Quick Allow / Emergency teardown)
- Scrubbed Diagnostics / 脱敏诊断摘要:
  - `health.ping` output:
  - Relevant redacted JSON rule or service log excerpt:
- Privacy Scrubbing Confirmed / 已完成隐私脱敏核查: [x] Yes
```

### 类别 C：`[Feature Request]` — 功能需求与场景建议

```markdown
Title: [Feature Request] <期望能力 / Desired capability>

- Target Platform / 目标平台: Android / Linux / Both
- User Scenario / 使用场景:
- Current Workaround / 当前替代方式（如有）:
- Desired Outcome / 期望效果与优先级:
```
