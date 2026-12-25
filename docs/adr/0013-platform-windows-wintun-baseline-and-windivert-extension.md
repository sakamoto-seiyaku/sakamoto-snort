---
status: accepted
---

# Windows 端全平台统一 VPP 主线、`Wintun` 默认档与外置 `WinDivert` 专业拓展档

在面向普通 Windows 用户、采用“开源基础 + 高级特性商业收费（订阅或买断）”模式且商业化初期暂不配置组织 EV 证书与微软官方内核驱动签名资质的约束下，排除商业化前无法签名的自研内核驱动、免费运行时禁止商业收费用途的 `WinpkFilter`、以及存在不支持 Win10 或 Wi-Fi、HVCI 下仍须自签 `.sys`、闭源许可冲突或无法同步阻断等硬缺陷的 `xdp-for-windows`、`ebpf-for-windows`、`Npcap`、`NetFilter SDK` 与纯用户态静态规则方案，确立以下商业化前架构边界（待后续商业化具备组织 EV 与微软驱动签名资质后，可按同一双向原始包 `Packet Capture Adapter` 边界演进替换自研零策略薄 WFP 驱动）：

1. **全平台统一多 Worker VPP `v26.10` 主线、单服务同进程宿主与托盘驻留交互**：
   - Windows 与 Linux、Android（及后续扩展的 macOS、iOS 等平台）统一采用单一 VPP `v26.10` 核心包图与数据面主线（[ADR-0009](0009-datapath-vpp2610-svi-rust-batch-and-4slab.md)，永久保留 [ADR-0001](0001-arch-vpp-c-datapath-no-cpp.md) 零 C++ 红线），通过受控最小 OS 宿主适配层运行，并保持配置化多 Worker（`N >= 1` 等权 `FlowOwner` 与 `vlib_handoff_*` 跨线程交接，[ADR-0005](0005-datapath-per-worker-flow-and-conntrack.md)）并发架构，不退化为单 Worker。
   - 对标 Android 单服务内嵌模型，特权 Rust 控制面与 VPP 合并在同一常驻后台 Windows 系统服务（SCM）进程内直接调用（不依赖 Linux `/dev/shm` VAPI）；`.skimg` 按版本号使用独立文件名执行只读映射、待 VPP 全线程解绑旧版后再清理磁盘文件，并以受控目录 ACL 替代单文件只读位保护（[ADR-0010](0010-control-immutable-skimg-mmap-and-resource-scope.md)、[ADR-0011](0011-control-rust-canonical-policy-authority-and-skimg2-cutover.md)）。
   - `NSH` 原生 `Product UI` 与常驻后台服务生命周期严格解耦，通过多实例 SDDL 权限控制的本地 Named Pipe `Local Control Endpoint` 通信（[ADR-0002](0002-arch-nsh-ui-and-service-boundary.md)）；桌面主窗口点击关闭按钮默认隐藏窗口驻留系统托盘，仅通过托盘显式退出操作关闭 UI 进程，且退出 UI 不中断后台防护服务。
2. **一步到位跨平台 `Application Subject` 统一身份模型**：
   - 摒弃上层配置、控制协议、VPP 流表/观测、`Activity Store` 与 `Product UI` 硬编码单一整数 `u32 uid` 的假设，一步到位统一为跨平台可读 `Application Subject` 字符串与 64-bit 主体标识（与 `SKIMG002` 64-bit `subject_id` 对齐，兼容 Linux / Android UID 主体，并在 Windows 端区分商店包应用、`svchost` 拆分的具体系统服务及折叠安全目录版本号的常规可执行程序），不采用单机局部 `u32` 映射过渡。
3. **两档捕获模式（不设第三档回退模式）**：
   - **普通用户默认档（`wintun` + 同服务动态用户态 WFP 护栏）**：
     - 默认打包分发官方已获微软认证签名且预编译二进制许可允许商业软件免费分发的 `wintun.dll`（严格遵守未修改二进制与 `wintun.h` API 约定），开箱零杀软误报、零反作弊冲突。
     - **公网与本地局域网单播全量过 VPP**：除默认路由外，动态镜像本机活动局域网及虚拟子网的更高优先级（低 Metric）临时路由，确保本机发往公网与本地局域网的单播流量均先进入 `Wintun → VPP` 裁决；放行流量复用 [ADR-0006](0006-datapath-vpn-lwip-direct-egress.md) 内嵌 `VPN Flow Stack`（`HEV/lwIP`），按目标地址匹配原属网卡绑定出站接口（`IP_UNICAST_IF` / `IPV6_UNICAST_IF`）防环回。
     - **同服务动态用户态 WFP 护栏（`FWPM_SESSION_FLAG_DYNAMIC`，免驱动、服务退出或崩溃由内核自动清空零残留）**：一方面封堵非隧道及非本服务的 53 端口直出流量以防止 Windows 多宿主名称解析（SMHNR）旁路泄漏 DNS；另一方面将策略中的入站规则同步投影至系统入站端口准入层（`ALE_AUTH_RECV_ACCEPT`）保护本机对外开放端口，并订阅入站拦截事件写回 `Activity Store`。
     - **商业化前明确接受的 3 项已知边界**（与 Android `vpn` 模式同源）：① 与主机上其他抢占全局路由的 TUN 类 VPN 互斥；② 遵循 [ADR-0008](0008-platform-android-vpn-async-uid.md) 首包不扣包、异步查系统连接表绑定应用主体（全局域名/IP/端口规则首包即拦，按应用禁网在异步归属命中后立即重置掐断该流）；③ 物理网卡外部入站连接与扫描由上述动态 WFP 执行端口/应用级准入并记日志，原始入站报文不进入 VPP 做七层载荷识别或关闭端口畸形扫描细分。
   - **专业用户拓展档（受控导入 `windivert`）**：
     - 官方安装包不捆绑 `WinDivert` 组件，程序亦不自行安装或加载其内核驱动，且**严禁从外部任意路径盲加载 DLL**：必须经由本软件受控校验并写入仅 `SYSTEM`/管理员可写的受保护目录后方可使用（具体导入交互另行专项设计），同时向用户明牌提示需自行配置杀毒软件白名单、自行准备外部驱动及该公版驱动与大型网游反作弊系统（EAC / BattlEye / Vanguard 等）存在冲突风险。
     - 该双向原始 IP 包进多 Worker VPP 的 `Packet Capture Adapter` 同时作为后续商业化接入自研签名薄 WFP 驱动的无缝演进接口。
