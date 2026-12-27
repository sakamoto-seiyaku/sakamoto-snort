# Plane `SAKAMOTO` Historical Archive (Exported 2026-12-27)

本目录保存 2026-12-27 从原私有 Plane Plus (`SAKAMOTO` 项目) 迁移至 Cartographer (`SKM` 团队) 时的完整只读离线快照，仅供历史溯源，**默认不参与日常开发阅读**。

- Work Items 总计：**380** 条（含 11 条已迁移至 Cartographer `SKM` 的活跃事项，以及 369 条已关闭/取消的历史事项）
- Project Pages 总计：**25** 篇（已逐篇导出至 `pages/`）
- 机器可读快照：`metadata.json`、`work-items.json`、`open-items-comments.json`

## 完整 Work Item 索引（按编号倒序）

| Plane ID | 状态 | 优先级 | 标签 | 标题 |
| --- | --- | --- | --- | --- |
| `SAKAMOTO-385` | Todo | urgent | ready-for-agent | H3：Android RuntimeService、Root 全机应用拦截与免 Root VPN 加固 |
| `SAKAMOTO-384` | Todo | high | ready-for-agent | H4：4-Tab NSH UI 与托盘加固 + 双端全链路 L2/L3 复验与 Release Bundle 刷新 |
| `SAKAMOTO-383` | Todo | urgent | ready-for-agent | H2：Rust 策略/观测存储/控制面 IPC 与 Linux 打包/钩子安全加固 |
| `SAKAMOTO-382` | Todo | urgent | ready-for-agent | H1：C 数据面安全、分片/TLS/SVI、流表归属与加密 DNS 引擎加固 |
| `SAKAMOTO-381` | Todo | urgent | ready-for-agent | V3 全仓深度审查安全与稳定性加固总纲（12 项 P0 + 13 组 P1） |
| `SAKAMOTO-380` | Done | high | ready-for-agent | Phase E：Android PGO 与双真机（Pixel 6a / OnePlus 13）L3 验收、Debian/Ubuntu 容器包验证与发布产物收口 |
| `SAKAMOTO-379` | Done | high | ready-for-agent | Phase D：4-Tab NSH 原生 UI V3 能力升级（结构化规则构建器、L7/ECH 审计、资源限额、开关与 Linux 最小化到托盘） |
| `SAKAMOTO-378` | Done | high | ready-for-agent | Phase C：Linux 零 eBPF NETLINK_SOCK_DIAG 桌面应用识别目录与双端可选热点/网关 FORWARD 防护 |
| `SAKAMOTO-377` | Done | high | ready-for-agent | Phase B：跨平台 Application Subject 64-bit 切换、sakamoto-config-v2 规则模型与 46-bit SVI 协议目录 |
| `SAKAMOTO-376` | Done | high | ready-for-agent | Phase A：C 数据面巨石拆分、DoT/DoH Keep-Alive 连接复用、多 Worker DNS-IP 关联与全协议位图贯通 |
| `SAKAMOTO-375` | Done | high | ready-for-agent | V3 主线全栈对齐总纲：Android/Linux 控制面、C 数据面拆分、4-Tab UI 与发布收口 |
| `SAKAMOTO-374` | Done | high | ready-for-agent | 切片 4：Android Rust 活跃会话槽直连 UDS 管理派发、彻底移除旧控制面与真机联合终验 |
| `SAKAMOTO-373` | Done | high | ready-for-agent | 切片 3：清理 Android 遗留外围入口并将 s332 调试查询门禁迁移至真实 UDS |
| `SAKAMOTO-372` | Done | high | ready-for-agent | 切片 2：拆分 VPP Runtime Health 与按需 Packet Diagnostics（ABI 7 → 8）及统一状态投影 |
| `SAKAMOTO-371` | Done | high | ready-for-agent | 切片 1：统一 sakamoto-control-ipc 规则模型、16 字段编解码与 C/Rust 容量宏守卫 |
| `SAKAMOTO-370` | Done | high | ready-for-agent | 架构深化：顶层跨系统接缝治理（统一 IPC 规则模型、拆分 Runtime Health 镜像与收拢 Android 单轨控制面） |
| `SAKAMOTO-369` | Done | high | ready-for-agent | [Perf Slice 4] Debug-Only VPP Fast-Aging Hook &amp; Unified s332+s344 Pixel 6a Session (306s -&gt; ~45-50s) |
| `SAKAMOTO-368` | Done | high | ready-for-agent | [Perf Slice 3] Native Linux ADB + uiautomator2 Transport + Static Arm64 Probe + Release s59 Pipelined (~90s) |
| `SAKAMOTO-367` | Done | high | ready-for-agent | [Perf Slice 2] Host Core Regression 11x Speedup (203s -&gt; ~15-20s) &amp; Verification Tiers Doc |
| `SAKAMOTO-366` | Done | high | ready-for-agent | [Perf Slice 1] Build Cache v2.1: Cargo debug=0 + mold + sccache + warm target clone + parallel Docker DEB |
| `SAKAMOTO-365` | Done | high | ready-for-agent | [Perf] Build, Host Regression (~15-20s), and Pixel 6a Device Testing Re-architecture |
| `SAKAMOTO-364` | Done | high | ready-for-agent | 切片 6：退役旧 v1 缓存、安全回收历史空间与端到端终验（含真机冒烟） |
| `SAKAMOTO-363` | Done | high | ready-for-agent | 切片 5：默认宿主回归总入口闭合、Preset/校验修复、搜索噪音隔离与活跃文档对齐 |
| `SAKAMOTO-362` | Done | high | ready-for-agent | 切片 4：DEB 预发布 ~ 版本排序与离线自包含 Release Bundle 发布安全 |
| `SAKAMOTO-361` | Done | high | ready-for-agent | 切片 3：全仓自有代码统一 AGPL-3.0-only、DEB 第三方 Notices 与自动化许可证卫兵 |
| `SAKAMOTO-360` | Done | high | ready-for-agent | 切片 2：跨 worktree 宿主机共享设备租约锁与 Release 验收防损备份护栏 |
| `SAKAMOTO-359` | Done | high | ready-for-agent | 切片 1：统一核心工具链探测与两层构建缓存 v2（共享 ccache + 有界命名树 + 原子发布） |
| `SAKAMOTO-358` | Done | high | ready-for-agent | 工程脚手架与合规基线加固：v2 缓存、跨 worktree 设备安全、AGPL-3.0 统一与宿主回归闭合 |
| `SAKAMOTO-357` | Done | medium | ready-for-agent | S340 Slice 2: 本地直接下载分发包归集脚本（SHA256SUMS）与契约测试 |
| `SAKAMOTO-356` | Done | medium | ready-for-agent | S340 Slice 1: 中英文双语安装快速开始、使用恢复、Release Notes 与诊断反馈文档 |
| `SAKAMOTO-355` | Done | high | ready-for-agent | S339 Slice 2: v1 联合验收独立核验器、正式验收报告与主线文档入口同步 |
| `SAKAMOTO-354` | Done | high | ready-for-agent | S339 Slice 1: 同源 6a901f72 Linux DEB 刷新、含 SQLite 历史升级与跨端规则互通验证 |
| `SAKAMOTO-353` | Done | high | ready-for-agent | S59 Slice 2: Pixel 6a 零后门 Release APK 双模式（Root + VPN）NSH UI 真机全链路验收 |
| `SAKAMOTO-352` | Done | high | ready-for-agent | S59 Slice 1: Android 零后门 final-release / RC 构建签名流水线验证与 v1 发布门禁契约 |
| `SAKAMOTO-351` | Done | high | ready-for-agent | S334 Slice 2: Debian 13 / Ubuntu 26.04 amd64 DEB 打包（含 GTK4 NSH UI）与容器安装验收 |
| `SAKAMOTO-350` | Done | high | ready-for-agent | S334 Slice 1: Linux 特权守护运行时封装、systemd 单元与非 root per-UID Socket 接入 |
| `SAKAMOTO-349` | Done | high | ready-for-agent | Phase 3 Slice 4: 双端宿主壳集成（Android NSH APK + Linux GTK4 入口）、Release 卫生与 Pixel 6a 实机闭环 |
| `SAKAMOTO-348` | Done | high | ready-for-agent | Phase 3 Slice 3: 活动记录 Tab（SQLite 分页与快捷建规则）与设置 Tab（DNS、导入导出与服务诊断） |
| `SAKAMOTO-347` | Done | high | ready-for-agent | Phase 3 Slice 2: 规则管理 Tab（统一规则 CRUD、Network Gate 与标准模式默认规则 <=256） |
| `SAKAMOTO-346` | Done | high | ready-for-agent | Phase 3 Slice 1: NSH 纯 Rust 4-Tab 壳、状态开关 Tab 与 SQLite 分页 IPC 底座 |
| `SAKAMOTO-345` | Cancelled | medium | needs-info | v2 总纲：核心引擎硬伤升级与 C 数据面巨石重构 |
| `SAKAMOTO-344` | Done | high | ready-for-agent | v1 Phase 2：Rust product-core 统一本地 Unix Domain Socket 控制面与后端服务封装 |
| `SAKAMOTO-343` | Done | high | ready-for-agent | v1 Phase 1：全链摘除 policy_bundle 旧轨、隔离调试脚手架并精简拆分 Android RuntimeService |
| `SAKAMOTO-342` | Done | high | ready-for-agent | v1 Phase 0：确立最小核心回归集（Host + Pixel 6a）并清理僵尸脚本与仓库杂物 |
| `SAKAMOTO-341` | Todo | medium | needs-triage | 技术预览试用与首轮反馈收敛 |
| `SAKAMOTO-340` | Done | medium | needs-triage | 初版发布准备：使用说明、安装包分发与反馈入口 |
| `SAKAMOTO-339` | Done | high | needs-triage | 初版成品联合测试与发布验收 |
| `SAKAMOTO-338` | Done | high | ready-for-agent | v1 Phase 3：双端 NSH 最简 4-Tab 原生 UI 实现与统一 Unix Socket IPC 接入 |
| `SAKAMOTO-337` | Todo | high | needs-triage | 首批目标用户与试用渠道探索 |
| `SAKAMOTO-336` | Done | high | ready-for-agent | v1 总纲：架构瘦身、统一 Rust 控制面与双端（Android/Linux）NSH 可运行首版 |
| `SAKAMOTO-335` | Backlog | low | needs-info | v2+ 双端产品 UI 深度设计重构（v1 仅用 NSH 4-Tab 最简功能界面） |
| `SAKAMOTO-334` | Done | high | ready-for-agent | v1 Phase 2/3：Linux systemd 守护服务（Unix Socket 控制面）与 DEB 安装包 |
| `SAKAMOTO-333` | Done | none | needs-info | DNS 关联执法及跨 App/profile 使用范围（自 S309 后置） |
| `SAKAMOTO-332` | Done | high | ready-for-agent | 统一调试数据入口并退役失效Activity链 |
| `SAKAMOTO-331` | Done | high | ready-for-agent | 真实目标名称贯通当前连接与近期历史 |
| `SAKAMOTO-330` | Done | high | ready-for-agent | 现有活动数据在运行与停止后可查询 |
| `SAKAMOTO-329` | Done | high | ready-for-agent | PRD: 产品活动数据出口补全（先可用，后重构） |
| `SAKAMOTO-328` | Done | high | ready-for-agent | DNS 19 — DNS 组合场景与常态使用验收 |
| `SAKAMOTO-327` | Done | high | ready-for-agent | DNS 18 — DTLS 真实 SNI 过滤 |
| `SAKAMOTO-326` | Done | high | ready-for-agent | DNS 17 — SOCKS 请求目标过滤 |
| `SAKAMOTO-325` | Done | high | ready-for-agent | DNS 16 — 明文 HTTP 逐请求域名过滤 |
| `SAKAMOTO-324` | Done | high | ready-for-agent | DNS 15 — 域名／IP 关联事实与独立寿命 |
| `SAKAMOTO-323` | Done | high | ready-for-agent | DNS 14 — DoH 与加密解析可用性 |
| `SAKAMOTO-322` | Done | high | ready-for-agent | DNS 13 — DoT 与上游地址引导 |
| `SAKAMOTO-321` | Done | high | ready-for-agent | DNS 12 — 有序主备、解析视图与内网例外 |
| `SAKAMOTO-320` | Done | high | ready-for-agent | DNS 11 — 同问题合并与独立交付 |
| `SAKAMOTO-319` | Done | high | ready-for-agent | DNS 10 — 有效答案缓存 |
| `SAKAMOTO-318` | Done | high | ready-for-agent | DNS 09 — VPN TCP DNS 代理 |
| `SAKAMOTO-317` | Done | high | ready-for-agent | DNS 08 — Root TCP DNS 代理 |
| `SAKAMOTO-316` | Done | high | ready-for-agent | DNS 07 — VPN 可选 UDP DNS 代理 |
| `SAKAMOTO-315` | Done | high | ready-for-agent | DNS 06 — Root 可选 UDP DNS 代理 |
| `SAKAMOTO-314` | Done | high | ready-for-agent | DNS 05 — VPN 原路径 TCP 与首阶段验收 |
| `SAKAMOTO-313` | Done | high | ready-for-agent | DNS 04 — Root 原路径 TCP DNS 完整过滤 |
| `SAKAMOTO-312` | Done | high | ready-for-agent | DNS 03 — UDP 答复对应与 CNAME 过滤 |
| `SAKAMOTO-311` | Done | high | ready-for-agent | DNS 02 — VPN 原路径 UDP 查询过滤 |
| `SAKAMOTO-310` | Done | high | ready-for-agent | DNS 01 — Root 原路径 UDP 查询过滤 |
| `SAKAMOTO-309` | Done | high | needs-info | PRD: Root／VPN 应用 DNS 过滤、代理与域名证据 |
| `SAKAMOTO-308` | Done | high | ready-for-agent | 归因并优化专用 VPN I/O 的逐包 CPU 成本 |
| `SAKAMOTO-307` | Done | high | ready-for-agent | 调校专用 VPN I/O handoff 的有界缓冲、credit 与批量配置 |
| `SAKAMOTO-306` | Done | high | ready-for-agent | 诊断 ADR-0012 VPN I/O→FlowOwner handoff 的 credit 拒绝与 CPU 成本 |
| `SAKAMOTO-305` | Done | medium | ready-for-agent | 修复 Product Host/Android 广泛测试中的退役 S192 契约 |
| `SAKAMOTO-304` | Done | high | ready-for-agent | 新舊 VPN I/O 佈局的效能對照與採用證據 |
| `SAKAMOTO-303` | Done | high | ready-for-agent | Android Root/VPN 可配置拓撲的實機功能驗收 |
| `SAKAMOTO-302` | Done | high | ready-for-agent | VPN quiesce、drain 與跨 generation 重啟 |
| `SAKAMOTO-301` | Done | high | ready-for-agent | 配置、容量與佇列故障的有界結算 |
| `SAKAMOTO-300` | Done | high | ready-for-agent | VPN 任意 N 與共用 CPU 的完整流量路徑 |
| `SAKAMOTO-299` | Done | high | ready-for-agent | VPN N=1 專用 I/O 完整流量閉環 |
| `SAKAMOTO-298` | Done | high | ready-for-agent | VPN 雙 owner 的返程 TUN 寫入閉環 |
| `SAKAMOTO-297` | Done | high | ready-for-agent | VPN 雙 owner 專用 TUN I/O 的阻擋封包閉環 |
| `SAKAMOTO-296` | Done | high | ready-for-agent | Root 任意 N 與共用 CPU 的完整封包路徑 |
| `SAKAMOTO-295` | Done | high | ready-for-agent | Root N=1 NFQUEUE 封包閉環 |
| `SAKAMOTO-294` | Done | high | ready-for-agent | 明確化 Worker Layout 與執行緒角色（保留雙 owner 行為） |
| `SAKAMOTO-293` | Done | high | ready-for-agent | PRD: 可配置 FlowOwner 與 VPN 專用 TUN I/O worker（ADR-0012） |
| `SAKAMOTO-292` | Backlog | high | needs-triage | 诊断 MTU10000 VPN owner 推进与 primary 拒绝成本 |
| `SAKAMOTO-291` | Backlog | high | needs-triage | PRD: Root 整链 VPP 批量执行与预取优化 |
| `SAKAMOTO-290` | Done | medium |  | 集中 VPN UID 归属职责：由 resolver 统一管理身份更新与 Flow incarnation |
| `SAKAMOTO-289` | Done | high | ready-for-agent | 修复普通界面 VPN 启动：用户点击即可实际联网与防护 |
| `SAKAMOTO-288` | Done | high | ready-for-agent | E02 / SQLite观测存储与有界批处理复测 |
| `SAKAMOTO-287` | Done | none | ready-for-agent | T17.5 · 域索引编译失败可恢复路线研究与最小实验 |
| `SAKAMOTO-286` | Done | none | ready-for-agent | R4 · 实时通信协议的有界多包识别与执行 |
| `SAKAMOTO-285` | Done | none | ready-for-agent | R3 · 常用代理、VPN 与远程访问协议规则闭环 |
| `SAKAMOTO-284` | Done | none | ready-for-agent | R2 · SMTP／FTP／FTPS 识别、纠错与规则执行 |
| `SAKAMOTO-283` | Done | none | ready-for-agent | R1 · 统一补充识别路径与 mDNS 规则闭环 |
| `SAKAMOTO-282` | Done | none | ready-for-agent | T30 · 全能力组合成本复验与默认校准 |
| `SAKAMOTO-281` | Done | none | ready-for-agent | T29 · Root／VPN 跨能力组合回归 |
| `SAKAMOTO-280` | Done | none | ready-for-agent | T28 · 常态流表、资源与通道状态可查询 |
| `SAKAMOTO-279` | Done | none | ready-for-agent | T27 · 观测历史压缩、空间预算与重启一致性 |
| `SAKAMOTO-278` | Done | none | ready-for-agent | T26 · 近期历史的名称、版本与旧条件解释 |
| `SAKAMOTO-277` | Done | none | ready-for-agent | T25 · L7 多标签协议流量窗口 |
| `SAKAMOTO-276` | Done | none | ready-for-agent | T24 · 前置 DROP 的轻量阻止观测闭环 |
| `SAKAMOTO-275` | Done | none | ready-for-agent | T23 · 分方向归因与应用／规则窗口 |
| `SAKAMOTO-274` | Done | none | ready-for-agent | E01 · 常态观测端到端成本、时效与缺口实验 |
| `SAKAMOTO-273` | Done | none | ready-for-agent | T22 · 总体分钟窗口与持久消费基线 |
| `SAKAMOTO-272` | Done | none | ready-for-agent | T21 · Flow 累计记录到 Rust 实时查询 |
| `SAKAMOTO-271` | Done | none | ready-for-agent | T20 · 观测 IPC Android 选型实验与结果评审 |
| `SAKAMOTO-270` | Done | none | ready-for-agent | T19 · 配置与域名名单导入保持身份和语义 |
| `SAKAMOTO-269` | Done | none | ready-for-agent | T18 · 域名名单条件进入 TLS／QUIC 规则 |
| `SAKAMOTO-268` | Done | none | ready-for-agent | T17 · 域名匹配 ARM64 选型实验与结果评审 |
| `SAKAMOTO-267` | Done | none | ready-for-agent | T16 · QUIC CRYPTO 分段、重排与预算 |
| `SAKAMOTO-266` | Done | none | ready-for-agent | T15 · 单个完整 QUIC Initial 的 SNI 链路 |
| `SAKAMOTO-265` | Done | none | ready-for-agent | T14 · TCP 分段、乱序和重传下的 SNI |
| `SAKAMOTO-264` | Done | none | ready-for-agent | T13 · TLS ClientHello 的 SNI 事实与确认无 SNI |
| `SAKAMOTO-263` | Done | none | ready-for-agent | T12 · LPI 识别结果进入统一规则与查询 |
| `SAKAMOTO-262` | Done | none | ready-for-agent | T11 · worker 私有完整结果缓存与惰性失效 |
| `SAKAMOTO-261` | Done | none | ready-for-agent | T10 · 大表达式因子化与编译超限 |
| `SAKAMOTO-260` | Done | none | ready-for-agent | T09 · 同 mask 索引与完整 Rank 剪枝 |
| `SAKAMOTO-259` | Done | none | ready-for-agent | T08 · 整条规则自动前后置与早期赢家 |
| `SAKAMOTO-258` | Done | none | ready-for-agent | T07 · CT 条件进入通用匹配真实链路 |
| `SAKAMOTO-257` | Done | none | ready-for-agent | T06 · 静态条件的 AND／OR／NOT 与可用性 |
| `SAKAMOTO-256` | Done | none | ready-for-agent | T05 · 联网禁用切换为普通最高优先级规则 |
| `SAKAMOTO-255` | Done | none | ready-for-agent | T04 · 规则组复用与 enforce／observe 绑定 |
| `SAKAMOTO-254` | Done | none | ready-for-agent | T03 · 启动编译失败仍可在线修复 |
| `SAKAMOTO-253` | Done | none | ready-for-agent | T02 · 完整配置、版本推进与保存失败处理 |
| `SAKAMOTO-252` | Done | none | ready-for-agent | T01 · 单条 L4 规则从 API 到真实包 |
| `SAKAMOTO-251` | Done | none | ready-for-agent | Spec: Unified VPP rule engine, online configuration and bounded normal observability |
| `SAKAMOTO-250` | Done | none | ready-for-agent | 收口参考命名与 POC 目录归属，保持产品及验收证据不变 |
| `SAKAMOTO-249` | Done | medium | ready-for-agent | 仓库整理：当前文档入口、历史归档与测试工具边界 |
| `SAKAMOTO-248` | Backlog | none | ready-for-human | VPP worker 通知协议的正式 CPU/p99 对比验收 |
| `SAKAMOTO-247` | Done | none | ready-for-agent | 实验：输入与输出同时持有时的 pbuf/credit 资源边界 |
| `SAKAMOTO-246` | Done | none | ready-for-agent | 实验：lwIP→VPP 输出 copy 的持有时限与失败清理 |
| `SAKAMOTO-245` | Done | none | ready-for-agent | 实验：VPP→lwIP 输入 copy 后的 buffer 归还与拒收清理 |
| `SAKAMOTO-244` | Done | none | ready-for-agent | 校验当前 source、产物与真机 PASS 的证据链 |
| `SAKAMOTO-243` | Done | none | ready-for-agent | 真实 VPN Flow Stack 的 underlay epoch 与停止恢复闭环 |
| `SAKAMOTO-242` | Done | none | ready-for-agent | Root W2 多 NFQUEUE lane 的 generation 与停止恢复闭环 |
| `SAKAMOTO-241` | Done | none | ready-for-agent | VPN 策略资源 bypass 与 transport 失败边界 |
| `SAKAMOTO-240` | Done | none | ready-for-agent | 真实 HEV/lwIP 双栈 TCP Direct 与返回闭环 |
| `SAKAMOTO-239` | Done | none | ready-for-agent | 真实 HEV/lwIP W2 UDP shard 隔离与跨 lane 返回 |
| `SAKAMOTO-238` | Done | none | ready-for-agent | 真实 HEV/lwIP IPv6 UDP Direct 与返回闭环 |
| `SAKAMOTO-237` | Done | none | ready-for-agent | 真实 HEV/lwIP owner-local IPv4 UDP Direct 与返回闭环 |
| `SAKAMOTO-236` | Done | none | ready-for-agent | 将 TCP 与 ICMP timeout classes 接入统一 expiry scheduler |
| `SAKAMOTO-235` | Done | none | ready-for-agent | Linux 网络事件快照进入真实 policy facts |
| `SAKAMOTO-234` | Done | none | ready-for-agent | FlowEnd 空 buffer 分配耗尽的 Pixel 容量与退出恢复验证 |
| `SAKAMOTO-233` | Done | none | ready-for-agent | NFQUEUE 无监听与入队/ingress 资源不足 fail-open |
| `SAKAMOTO-232` | Done | none | ready-for-agent | Android Root 网络事件快照进入真实 policy facts |
| `SAKAMOTO-231` | Done | none | ready-for-agent | 核实真实 NFQ 分片可达性并固定真机重组测试入口 |
| `SAKAMOTO-230` | Done | none | ready-for-agent | 建立真实 Linux NFQUEUE 双栈 W2 验收入口 |
| `SAKAMOTO-229` | Done | high | ready-for-agent | 双栈重组错误、资源不足与 teardown 真机闭环 |
| `SAKAMOTO-228` | Done | high | ready-for-agent | IPv6 native full-reassembly 真机图成功路径 |
| `SAKAMOTO-227` | Done | high | ready-for-agent | 统一 owner-local expiry scheduler 的 UDP 首个闭环 |
| `SAKAMOTO-226` | Done | high | ready-for-human | Pixel A/B 决定 Flow expiry 的 polling 或 deadline wake |
| `SAKAMOTO-225` | Done | high | ready-for-agent | 建立无首包保留的 FlowEndSignal 图闭环 |
| `SAKAMOTO-224` | Done | high | ready-for-agent | 实现双栈 ICMP Echo session tracker |
| `SAKAMOTO-223` | Done | high | ready-for-agent | 移植 OVS UDP FIRST/MULTIPLE/BIDIR tracker |
| `SAKAMOTO-222` | Done | high | ready-for-agent | 移植 OVS userspace TCP conntrack tracker |
| `SAKAMOTO-221` | Done | high | ready-for-agent | 建立统一 owner-local FlowRuntime table 与 bounded pool |
| `SAKAMOTO-220` | Done | medium | ready-for-agent | 按用户指定顺序绑定 VPP worker 到 CPU |
| `SAKAMOTO-219` | Done | high | ready-for-agent | 双栈重组后按首片恢复平台事实 |
| `SAKAMOTO-218` | Done | high | ready-for-agent | VPN TUN-origin 平台事实与真实 network snapshot |
| `SAKAMOTO-217` | Done | high | ready-for-agent | NFQUEUE 每包 UID、hook 与 Linux ifindex 归一化 |
| `SAKAMOTO-216` | Done | high | ready-for-agent | 在真实图上收敛 typed metadata 并验证完整布局 |
| `SAKAMOTO-215` | Cancelled | high | wontfix | 取消：POC return re-entry 不进入产品图（归入 S201） |
| `SAKAMOTO-214` | Done | high | ready-for-agent | VPN TUN remote packet 经唯一 Primary Handoff 后回 origin completion |
| `SAKAMOTO-213` | Done | high | ready-for-agent | VPN TUN owner-local UDP DROP 进入真实共享图 |
| `SAKAMOTO-212` | Done | high | ready-for-agent | IPv4 native full-reassembly 真机图成功路径 |
| `SAKAMOTO-211` | Cancelled | high | wontfix | 取消：不引入 Corrective Handoff（并入 S205） |
| `SAKAMOTO-210` | Done | high | ready-for-agent | Root Primary Handoff 拥塞 fail-open 与 retained completion |
| `SAKAMOTO-209` | Done | high | ready-for-agent | 移除 FlowEntry packet 热路径全局锁 |
| `SAKAMOTO-208` | Done | high | ready-for-agent | 唯一 assignment 后的 owner-local FlowEntry 与 ORIG/REPLY |
| `SAKAMOTO-207` | Done | high | ready-for-agent | 收敛唯一 Canonical OwnerAssignment 与 ExecutionOwner Selector |
| `SAKAMOTO-206` | Done | high | ready-for-agent | Root 双栈每 family Q2 lanes 固定到 W2 |
| `SAKAMOTO-205` | Done | high | ready-for-agent | Root 单 lane 真实 remote Primary Handoff 闭环 |
| `SAKAMOTO-204` | Done | high | ready-for-agent | Root terminal intent 经 Completion Frame 回送 origin lane |
| `SAKAMOTO-203` | Done | high | ready-for-agent | Root 单 lane 进入真实生产 packet graph |
| `SAKAMOTO-202` | Done | medium | ready-for-human | 汇总 Root/VPN lifecycle 与 evidence 可信度闭环 |
| `SAKAMOTO-201` | Done | high | ready-for-human | 按 ADR-0007 分步产品化 owner-local HEV/lwIP |
| `SAKAMOTO-200` | Done | medium | ready-for-agent | 将 handcrafted VPN Direct bridge 降级并隔离为 POC |
| `SAKAMOTO-199` | Done | high | ready-for-human | 按可验证切片闭合共享 VPP graph 与 FlowRuntime |
| `SAKAMOTO-198` | Done | medium | ready-for-agent | 按 ADR-0007 完成 VPN 共享解析与协议矩阵 |
| `SAKAMOTO-197` | Done | high |  | 审计 active source 中遗留 C++ 标识与不可达死分支 |
| `SAKAMOTO-196` | Done | high | ready-for-agent | 恢复已验证的 Android VPP 发行裁剪与 idle profile |
| `SAKAMOTO-195` | Done | high | ready-for-agent | 审计并关闭 VPP-native Mainline Recovery Baseline |
| `SAKAMOTO-194` | Done | high | ready-for-agent | Fence OUTCOME_UNKNOWN mutation 并 readback/reconcile |
| `SAKAMOTO-193` | Done | high | ready-for-agent | 验证 PASS_NEXT FlowEntry 与 revision 重评估 |
| `SAKAMOTO-192` | Done | high | ready-for-agent | 关闭双栈 TCP/UDP L4 parity 与 deterministic winner |
| `SAKAMOTO-191` | Done | high | ready-for-agent | 跑通一个 Root IPv4 TCP stateless L4 rule |
| `SAKAMOTO-190` | Done | high | ready-for-agent | 在 VPN 复用同一 Gate revision |
| `SAKAMOTO-189` | Done | high | ready-for-agent | 用一个 Root Network Gate rule 控制真实流量 |
| `SAKAMOTO-188` | Done | high | ready-for-agent | 发布并读回 empty immutable policy snapshot |
| `SAKAMOTO-187` | Done | high | ready-for-agent | 固定 worker/core placement 并通过工程 guardrails |
| `SAKAMOTO-186` | Done | high | ready-for-agent | 关闭 Root → VPN → Root generation barrier |
| `SAKAMOTO-185` | Done | high | ready-for-agent | 关闭 VPN fault、revoke、recovery、residue |
| `SAKAMOTO-184` | Done | high | ready-for-agent | 验证 full-device source 与 Wi‑Fi network epoch |
| `SAKAMOTO-183` | Done | high | ready-for-agent | 跑通 VPN TCP6 Direct Egress |
| `SAKAMOTO-182` | Done | high | ready-for-agent | 跑通 VPN UDP6 Direct Egress |
| `SAKAMOTO-181` | Done | high | ready-for-agent | 跑通 VPN TCP4 Direct Egress |
| `SAKAMOTO-180` | Done | high | ready-for-agent | 跑通真实 Android VPN UDP4：TUN → VPP → Flow Stack → LAN → TUN |
| `SAKAMOTO-179` | Done | high | ready-for-agent | 关闭 Root fault、recovery、fail-open、residue |
| `SAKAMOTO-178` | Done | high | ready-for-agent | 关闭 Root 双栈 TCP/UDP INPUT/OUTPUT 矩阵 |
| `SAKAMOTO-177` | Done | high | ready-for-agent | 跨多个独占 Root lanes 返回 origin verdict |
| `SAKAMOTO-176` | Done | high | ready-for-agent | 用单 NFQUEUE lane 跑通 Root IPv4 OUTPUT |
| `SAKAMOTO-175` | Done | high | ready-for-agent | 关闭 Packet Kernel invalid、corrective handoff、congestion、fragment、teardown |
| `SAKAMOTO-174` | Done | high | ready-for-agent | 让有效双栈 packet 经 parser、Primary Distribution、owner、terminal ledger |
| `SAKAMOTO-173` | Done | high | ready-for-agent | 关闭 Product Spine identity、failure、reconnect、residue |
| `SAKAMOTO-172` | Done | high | ready-for-agent | 从真实 debug APK 启动、查询、停止同一 VPP spine |
| `SAKAMOTO-171` | Done | high | ready-for-agent | 跑通 Host Rust → VAPI → 产品 C/VPP control spine |
| `SAKAMOTO-170` | Done | high | ready-for-agent | 规格：恢复 VPP-native 产品主线基线 |
| `SAKAMOTO-169` | Done | high | wayfinder:grilling | 制定主线恢复切片与 blocking 顺序 |
| `SAKAMOTO-168` | Done | high | wayfinder:grilling | 定义主线恢复的能力与证据等价验收规则 |
| `SAKAMOTO-167` | Done | high | wayfinder:grilling | 确定五个架构域的 Module 职责与 seam |
| `SAKAMOTO-166` | Done | high | wayfinder:grilling | 确定五个架构域的恢复范围 |
| `SAKAMOTO-165` | Done | high | wayfinder:research | 盘点当前资产与旧 C++ 受控参考材料的恢复角色 |
| `SAKAMOTO-164` | Done | high | wayfinder:research | 盘点五个架构域的能力与 current-head 证据基线 |
| `SAKAMOTO-163` | Done | high | wayfinder:map | Wayfinder：恢复 VPP-native 产品主线 |
| `SAKAMOTO-162` | Done | high |  | S191: Repair A2-3 graceful native cleanup settlement |
| `SAKAMOTO-161` | Done | high | ready-for-agent | S188: Upgrade and rerun A2-4 lifecycle UID join under S156 guardrails |
| `SAKAMOTO-160` | Done | high | ready-for-agent | S190: Upgrade and rerun A2-6 replay settlement under S156 guardrails |
| `SAKAMOTO-159` | Done | high | ready-for-agent | S189: Upgrade and rerun A2-5 known-UID allow/drop under S156 guardrails |
| `SAKAMOTO-158` | Done | high | ready-for-agent | S187: Revalidate A2-3 controlled return on current artifact |
| `SAKAMOTO-157` | Done | high |  | S186: Revalidate A2-2 cache concurrency under S156 guardrails |
| `SAKAMOTO-156` | Done | high |  | Repair A2-1 UID resolver TCP and per-flow stage correlation |
| `SAKAMOTO-155` | Done | high |  | S155: Repair S152 A2 UID Matrix Fixture and Stage Oracle |
| `SAKAMOTO-154` | Cancelled | high | ready-for-agent | Run Matched Steady-state E2 Performance Decision Slice |
| `SAKAMOTO-153` | Cancelled | high | ready-for-agent | Close Residual E1 Device-state and Lifecycle Resource Trend |
| `SAKAMOTO-152` | Done | high | ready-for-agent | Close Residual Pixel Multi-App UID Lifecycle Matrix |
| `SAKAMOTO-151` | Done | high |  | S185: Prove Bind/Protect/Broker Infrastructure Failure Separation |
| `SAKAMOTO-150` | Done | high |  | S184: Define and Prove Post-SYN TCP Reset Outcome |
| `SAKAMOTO-149` | Cancelled | high | ready-for-agent | Decide Android VPN Engineering Feasibility from Complete Campaign |
| `SAKAMOTO-148` | Cancelled | high | ready-for-agent | Close End-to-end Performance and Device-state Feasibility |
| `SAKAMOTO-147` | Cancelled | high | ready-for-agent | Prove Repeated Real-path Lifecycle and Resource Trend |
| `SAKAMOTO-146` | Done | high | ready-for-agent | Prove Bounded Packet Queue/Credit/Buffer Overload |
| `SAKAMOTO-145` | Done | high | ready-for-agent | Prove Bounded Flow Admission and Transport-resource Exhaustion |
| `SAKAMOTO-144` | Done | high | ready-for-agent | Prove Pixel Final-topology Multi-owner Isolation and Distribution |
| `SAKAMOTO-143` | Done | high | ready-for-agent | Prove Real-traffic Stop/Fault/Bounded Restart Settlement |
| `SAKAMOTO-142` | Done | high | ready-for-agent | Prove a Real Pixel Underlay Epoch Transition |
| `SAKAMOTO-141` | Done | high | ready-for-agent | Close Full-device Policy/Transport/Infrastructure Failure Semantics |
| `SAKAMOTO-140` | Done | high | ready-for-agent | Close Pixel Full-device Dual-stack Direct Egress and DNS |
| `SAKAMOTO-139` | Done | high | ready-for-agent | Close Pixel Multi-App UID Attribution and Policy Foundation |
| `SAKAMOTO-138` | Done | high | ready-for-agent | Define and Prove Nonblocking UID Attribution Contract |
| `SAKAMOTO-137` | Done | high | ready-for-agent | Design the Evidence-Guided Android VPN POC Campaign |
| `SAKAMOTO-136` | Done | high | ready-for-agent | Build the Android VPN Evidence Gap Map |
| `SAKAMOTO-135` | Done | high | ready-for-agent | Consolidate the Cross-POC Finding Ledger |
| `SAKAMOTO-134` | Done | high | ready-for-agent | Recover Owner-inline OI1–OI5 Findings |
| `SAKAMOTO-133` | Done | high | ready-for-agent | Recover External-driver, Packet Boundary, and Real-TUN Findings |
| `SAKAMOTO-132` | Done | high | ready-for-agent | Recover Pre-owner-inline Android VPN Findings |
| `SAKAMOTO-131` | Done | high | ready-for-agent | Seal Android VPN Engineering Feasibility Campaign Contract |
| `SAKAMOTO-130` | Done | high | ready-for-human | POC-OI-5: FlowStack Generation、Underlay Epoch 与 Teardown Closure |
| `SAKAMOTO-129` | Done | high | ready-for-human | POC-OI-4: Per-worker FlowStackShard Replication and Isolation |
| `SAKAMOTO-128` | Done | high | ready-for-human | POC-OI-3: Single-owner Real Direct Egress Functional Closure |
| `SAKAMOTO-127` | Done | high | ready-for-human | POC-OI-2: Async Android Underlay Bind/Protect Socket Broker |
| `SAKAMOTO-126` | Done | high | ready-for-human | POC-OI-1: Owner-inline Scheduler、Wakeup 与 Graph Fairness Closure |
| `SAKAMOTO-125` | Done | high | ready-for-human | Decision Track: Android VPN Owner-inline External Driver Closure |
| `SAKAMOTO-124` | Done | high | ready-for-agent | POC-6: Pixel 6a Real VPN/TUN and Multi-Worker Path |
| `SAKAMOTO-123` | Done | high | ready-for-agent | POC-5: Pixel 6a Packet-Path Cost Attribution |
| `SAKAMOTO-122` | Done | high | ready-for-agent | POC-4: Android 真机 VPP↔HEV/lwIP Packet-Path Performance |
| `SAKAMOTO-121` | Done | high | ready-for-agent | POC-3: VPP↔HEV/lwIP Real Packet Path and Copy Boundary |
| `SAKAMOTO-120` | Done | high | ready-for-agent | POC-2: VPP Worker External-Driver Scheduler API |
| `SAKAMOTO-119` | Done | high | ready-for-agent | POC: 单 VPP Worker 驱动 HEV/lwIP 执行模型与线程事实 |
| `SAKAMOTO-118` | Done | high |  | POC: HEV/lwIP 显式 Owner Context 重构 |
| `SAKAMOTO-117` | Done | high |  | POC: Android 真实 Inline-vs-Paired Execution A/B |
| `SAKAMOTO-116` | Done | high |  | POC: 真实 Flow Stack Envelope、Overload 与 Generation Closure |
| `SAKAMOTO-115` | Done | high | ready-for-agent | POC: 真实 VPP↔Flow Stack C Packet Boundary |
| `SAKAMOTO-114` | Done | high |  | POC: 真实 Pinned HEV/lwIP FlowStackInstance 隔离 |
| `SAKAMOTO-113` | Done | high | ready-for-human, wayfinder:grilling | 确认 Direct Egress 修正决策集可进入 fixed-spec handoff |
| `SAKAMOTO-112` | Done | high | ready-for-human, wayfinder:grilling | 收敛 Direct Egress 的稳定领域术语 |
| `SAKAMOTO-111` | Done | high | ready-for-human, wayfinder:grilling | 确定 Plane evidence、状态与 blocker 修正策略 |
| `SAKAMOTO-110` | Done | high | ready-for-human, wayfinder:grilling | 确定 Direct Egress campaign 的恢复 frontier |
| `SAKAMOTO-109` | Done | high | ready-for-human, wayfinder:grilling | 逐项分类 S98 commits 与 dirty draft |
| `SAKAMOTO-108` | Done | high | ready-for-human, wayfinder:grilling | 重建 S98 的唯一 runnable question 与 evidence contract |
| `SAKAMOTO-107` | Done | high | ready-for-human, wayfinder:grilling | 确定 VPN Userspace Flow Stack 的 VPP-native placement、Interface 与语言边界 |
| `SAKAMOTO-106` | Done | high | ready-for-human, wayfinder:grilling | 选择 HEV/lwIP owner-local 实例隔离策略 |
| `SAKAMOTO-105` | Done | high | ready-for-human, wayfinder:grilling | 明确 Direct Egress 权威生产拓扑与生命周期所有权 |
| `SAKAMOTO-104` | Done | high | ready-for-agent, wayfinder:task | 审计 S83–S97 原问题与实际证据等级 |
| `SAKAMOTO-103` | Done | high | wayfinder:map | Wayfinder: Direct Egress 全链路证据与架构修正 |
| `SAKAMOTO-97` | Done | high | ready-for-agent | POC: Inline 与 Paired-thread Execution A/B |
| `SAKAMOTO-96` | Done | high | ready-for-agent | POC: Shard Overload、Teardown 与 Generation Closure |
| `SAKAMOTO-95` | Done | high | ready-for-agent | POC: 大包、Buffer Chain 与 Reassembly Envelope |
| `SAKAMOTO-94` | Done | high | ready-for-agent | POC: Return Packet VPP-compatible Storage |
| `SAKAMOTO-93` | Done | high | ready-for-agent | POC: Ingress VPP-backed pbuf Ownership |
| `SAKAMOTO-92` | Done | high | ready-for-agent | POC: 多 FlowOwner Egress Shards |
| `SAKAMOTO-91` | Done | high | ready-for-agent | POC: 单 FlowOwner VPN Completion Boundary |
| `SAKAMOTO-90` | Done | high | ready-for-agent | POC: Bounded 非阻塞 Direct Socket Admission |
| `SAKAMOTO-89` | Done | high | ready-for-agent | POC: HEV/lwIP Owner-local 多实例隔离 |
| `SAKAMOTO-88` | Done | high | ready-for-agent | POC: VPN Userspace Flow Stack UDP Packet Interface |
| `SAKAMOTO-87` | Done | high | ready-for-agent | POC: VPN Userspace Flow Stack TCP Packet Interface |
| `SAKAMOTO-86` | Done | high | ready-for-agent | POC: Android Current-Child 双栈 UDP Direct |
| `SAKAMOTO-85` | Done | high | ready-for-agent | POC: Android Current-Child 双栈 TCP Direct 与 bind/protect 顺序 |
| `SAKAMOTO-84` | Done | high | ready-for-agent | POC: Pinned HEV 双栈 UDP Direct Connector |
| `SAKAMOTO-83` | Done | high | ready-for-agent | POC: Pinned HEV 双栈 TCP Direct Connector |
| `SAKAMOTO-82` | Done | none |  | PRD: Android VPN Owner-local lwIP Direct Egress |
| `SAKAMOTO-81` | Done | high | ready-for-agent | POC: ownership closure audit 与 return handoff |
| `SAKAMOTO-80` | Done | high | ready-for-agent | POC: Android 真机 NFQUEUE ownership parity |
| `SAKAMOTO-79` | Done | high | ready-for-agent | POC: Adapter generation teardown 与 residue closure |
| `SAKAMOTO-78` | Done | high | ready-for-agent | POC: capacity fault 与 lane-local Fail-Open Reserve |
| `SAKAMOTO-77` | Done | high | ready-for-agent | POC: exactly-once NFQUEUE completion outcomes |
| `SAKAMOTO-76` | Done | high | ready-for-agent | POC: live-buffer canonical worker round trip |
| `SAKAMOTO-75` | Done | high | ready-for-agent | POC: 双栈 ingress metadata conformance |
| `SAKAMOTO-74` | Done | high | ready-for-agent | POC: Netlink envelope 与 multi-message obligation |
| `SAKAMOTO-73` | Done | high | ready-for-agent | POC: 单包 NFQUEUE 直接物化与 native return |
| `SAKAMOTO-72` | Done | high | ready-for-agent | POC: VPP-native NFQUEUE live-buffer ownership closure |
| `SAKAMOTO-71` | Done | high | needs-triage | Android Functional Closure: 双 Profile Closure Gate |
| `SAKAMOTO-70` | Done | high | needs-triage | Android Functional Closure: Profile 切换与故障恢复 |
| `SAKAMOTO-69` | Done | high | needs-triage | Android Functional Closure: VPN/TUN 最小 Gate+L4 Parity 切片 |
| `SAKAMOTO-68` | Done | high | needs-triage | Android Functional Closure: Root/NFQUEUE 最小 Gate+L4 纵向切片 |
| `SAKAMOTO-67` | Done | high | ready-for-agent | Android Functional Closure: 统一 VPP Runtime 与 Debug Control Shell |
| `SAKAMOTO-66` | Done | high | ready-for-human | Android Functional Closure: 共享 Flow/Lease/Adapter 语义 |
| `SAKAMOTO-65` | Done | high |  | Android Functional Closure: Contract 与 Evidence Matrix |
| `SAKAMOTO-64` | Done | high | ready-for-human | Android Functional Closure: Root + VPN minimal L4 |
| `SAKAMOTO-63` | Cancelled | medium | needs-triage | Android Protocol: 完成 Protocol Identification Release gate |
| `SAKAMOTO-62` | Cancelled | medium | ready-for-agent | Android Protocol: ProtocolRule 端到端识别后执行 |
| `SAKAMOTO-61` | Done | medium | ready-for-agent | 识别顺序与真实识别包数贯通查询 |
| `SAKAMOTO-60` | Done | medium | ready-for-agent | Android Protocol: 建立稳定 Application Protocol Catalog |
| `SAKAMOTO-59` | Done | high | ready-for-agent | v1 Phase 3：Android 正式 Release APK 打包、Pixel 6a 双模式验收与发布准备 |
| `SAKAMOTO-58` | Done | high | ready-for-agent | Android L4: 交付完整 Activity 与 App-first Product UI |
| `SAKAMOTO-57` | Done | high | ready-for-agent | Android: Runtime Profile 初始化、切换与持久化 |
| `SAKAMOTO-56` | Done | high | ready-for-agent | Android VPN: 非阻塞应用归因与共享策略闭环 |
| `SAKAMOTO-55` | Done | high | ready-for-agent | Android VPN: 接入共享 TUN Adapter 与 HEV transport |
| `SAKAMOTO-54` | Done | high | ready-for-agent | Android Root: 交付 Runtime 故障恢复与 Protection Pause |
| `SAKAMOTO-53` | Done | high | ready-for-agent | Android: 交付策略事务、Checkpoint 与导入导出 |
| `SAKAMOTO-52` | Done | high | ready-for-agent | Android Root: 双栈 L4 Traffic Rule 端到端控制 |
| `SAKAMOTO-51` | Done | high | ready-for-agent | Android Root: Network Gate 端到端控制 |
| `SAKAMOTO-50` | Done | high | ready-for-agent | Android: 交付多用户应用目录与 Product Store |
| `SAKAMOTO-49` | Cancelled | high | ready-for-agent | Android: 交付有界 Fragment Steering |
| `SAKAMOTO-48` | Cancelled | high | ready-for-agent | Android Root: 交付 production NFQUEUE PacketLease Adapter |
| `SAKAMOTO-47` | Done | high | ready-for-agent | Android: 建立共享 FlowSteering 与 Adapter conformance |
| `SAKAMOTO-46` | Done | high | ready-for-agent | Android: 启动受监督的单一 VPP Runtime |
| `SAKAMOTO-45` | Done | high | ready-for-agent | PRD: Android L4 Product Release 与 Protocol Identification Release |
| `SAKAMOTO-44` | Done | high | ready-for-agent | POC(Android): NFQUEUE queue and polling topology matrix |
| `SAKAMOTO-43` | Done | high | ready-for-agent | POC(Android): VPN main versus I/O-worker profile |
| `SAKAMOTO-42` | Done | high | ready-for-agent | POC(Android): NFQUEUE fragmented PacketLease completion |
| `SAKAMOTO-41` | Done | high | ready-for-agent | POC(Android): VPN Fragment Owner to Flow Owner |
| `SAKAMOTO-40` | Done | high | ready-for-agent | POC(Android): NFQUEUE two-lane direct distribution |
| `SAKAMOTO-39` | Done | high | ready-for-agent | POC(Android): NFQUEUE congestion preserves lease identity |
| `SAKAMOTO-38` | Done | high | ready-for-agent | POC(Android): NFQUEUE single-lane asynchronous PacketLease |
| `SAKAMOTO-37` | Done | high | ready-for-agent | POC(Android): VPN single-writer backpressure and teardown |
| `SAKAMOTO-36` | Done | high | ready-for-agent | POC(Android): VPN transport-return direct-to-owner |
| `SAKAMOTO-35` | Done | high | ready-for-agent | POC(Android): Owner Guard corrective handoff fault injection |
| `SAKAMOTO-34` | Done | high | ready-for-agent | POC(Android): clib_file selected polling thread |
| `SAKAMOTO-33` | Done | high | ready-for-agent | POC(Android): TUN canonical direct-to-owner smoke |
| `SAKAMOTO-32` | Done | high | ready-for-agent | POC: VPP experimental NFQUEUE plugin audit and hardening |
| `SAKAMOTO-31` | Done | high | ready-for-agent | POC(Android): RuntimeService notification permission denial |
| `SAKAMOTO-30` | Done | high | ready-for-agent | POC(Android): APK signature mismatch and key rotation |
| `SAKAMOTO-29` | Done | high | ready-for-agent | POC(Android): RuntimeService reboot recovery boundary |
| `SAKAMOTO-28` | Done | high | ready-for-agent | POC(Android): RuntimeService app process death cleanup |
| `SAKAMOTO-27` | Done | high | ready-for-agent | POC(Android): live KernelSU permission revocation |
| `SAKAMOTO-26` | Done | high | ready-for-agent | POC(Android): APK daemon artifact hash gate |
| `SAKAMOTO-25` | Done | high | ready-for-agent | POC(Android): daemon artifact ABI mismatch and startup gate |
| `SAKAMOTO-24` | Done | high | ready-for-agent | POC(Android): RuntimeService root permission denial boundary |
| `SAKAMOTO-23` | Done | high | ready-for-agent | POC(Android): daemon crash and bounded restart policy |
| `SAKAMOTO-22` | Done | high | ready-for-agent | POC(Android): supervisor cleanup after daemon SIGKILL |
| `SAKAMOTO-21` | Done | high | ready-for-agent | POC(Android): RuntimeService foreground service implementation |
| `SAKAMOTO-20` | Done | high | ready-for-agent | POC(Android): APK upgrade rollback and hook residue |
| `SAKAMOTO-19` | Done | high | ready-for-agent | POC(Android): short Doze and foreground/background differential |
| `SAKAMOTO-18` | Done | high | ready-for-agent | POC(Android): RuntimeService foreground lifecycle smoke |
| `SAKAMOTO-17` | Done | high | ready-for-agent | POC(Android): daemon crash and SIGKILL cleanup boundary |
| `SAKAMOTO-16` | Done | high | ready-for-agent | POC(Android): RuntimeService repeated lifecycle residue baseline |
| `SAKAMOTO-15` | Done | high |  | POC(Android): NFQUEUE hook cleanup on daemon shutdown |
| `SAKAMOTO-14` | Done | high |  | POC(Android): daemon PR_SET_PDEATHSIG parent-death guard |
| `SAKAMOTO-13` | Done | high |  | POC(Android): RuntimeService process death 与 root daemon orphan boundary |
| `SAKAMOTO-12` | Done | high |  | POC(Android): APK-native daemon packaging 与 RuntimeService HELLO gate |
| `SAKAMOTO-11` | Done | high |  | POC(Android): Rust persistent client stale-handle reconnect |
| `SAKAMOTO-10` | Done | high |  | POC(Android): VpnService TUN fd 异常关闭与 stop/restart |
| `SAKAMOTO-9` | Done | high |  | POC(Android): Rust FFI 调用 packaged VAPI typed control |
| `SAKAMOTO-8` | Done | high |  | POC(Android): packaged VAPI C ABI SDK 与 VPP typed control |
| `SAKAMOTO-7` | Done | high | ready-for-agent | POC(Android): 5 分钟持续流量风险基线 |
| `SAKAMOTO-6` | Done | high | ready-for-agent | POC(Android): 熄屏空闲与唤醒流量恢复 |
| `SAKAMOTO-5` | Done | high | ready-for-agent | POC(Android): 网络切换与上游故障恢复 |
| `SAKAMOTO-4` | Done | high | ready-for-agent | POC(Android): VPP/HEV 连续 50 次启停 |
| `SAKAMOTO-3` | Done | high | ready-for-agent | POC(Android): VpnService protect() 上游防回环 |
| `SAKAMOTO-2` | Done | high | ready-for-agent | POC(Android): 普通 app UID 无 su 完整 VPN 链路复验 |
| `SAKAMOTO-1` | Cancelled | high | ready-for-agent | PRD: VPP 跨平台基础开发后续高影响 POC |
