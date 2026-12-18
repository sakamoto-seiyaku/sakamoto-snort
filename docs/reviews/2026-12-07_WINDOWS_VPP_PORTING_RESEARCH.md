# Windows 平台移植可行性与 FD.io VPP 适配深度调研

研究日期：2026-12-07。本文调研在**完整保留 FD.io VPP 数据面核心（不回退、不重写为非 VPP 数据面）**的硬前提下，将 Sakamoto 个人防火墙扩展至 Windows 10/11（x86_64 为主，兼顾 ARM64 约束）的技术可行性、底层改造清单、关键深水区风险及分阶段验证路径。
这是点对点技术调研与架构可行性证据，不是已立项的产品范围变更，不改变当前 Linux / Android 双端交付合同或既有 ADR，也不在未立项前导入任何外部参考源码。

## 证据范围与双轮核验基线

- 仓库源码基线：`master @ 5be085260a9f2c0b64325269e044ba6850afd96e`。
- 锁定 VPP 源码树：`build-output/pinned-vpp-clean`（FD.io VPP `v26.02 @ 9258530f3804a152578ce11cc7c8a1e9eab88ed0`，与 `src/product/vpp/pinned-vpp-revision.txt:1` 一致）及仓内公共补丁集 `src/product/vpp/patches/core/series:1-7`。
- 锁定 UI 框架源码：本地 Cargo 缓存中的 Longbridge NSH `v0.6.1 @ 2f51d861`（`Cargo.lock:1403`，含 `crates/nsh-platform-windows`）。
- 核验方法：
  1. **首轮源码与外部先例审计**：盘点 `src/product/`、`third_party/`、`crates/`、`pinned-vpp-clean` 与 NSH Windows 后端，并检索核实外部 VPP 客户端移植先例（MintFlow / `netox`）、Safing Portmaster Windows 内核驱动（`safing/portmaster-windows-kext`）、`reqrypt/WinDivert`、`piscisaureus/wepoll` 及 DPDK Windows 机制。
  2. **二次独立对抗核查（`gpt-6.2-astra`，`high` 推理强度，只读沙箱）**：对首轮全部七项判断执行源码逐行复核与本机 Clang `x86_64-w64-windows-gnu` / `msvc` 交叉编译代码生成探针（仅输出到标准输出，零落盘改动），修正多项隐藏假设并补齐 P0–P2 验收门禁。
- 边界声明：本文所有结论均基于本地源码、交叉编译目标探针及微软官方 WDK / Win32 规范，**不包含任何声称已在 Windows 实机运行通过的结论**。

---

## 一、核心结论先行

1. **总体判定：完全可行，且不应重写数据面或为迁就 Windows 移植整套 Unix VPP 守护进程生态。**
   正如 Linux `NFQUEUE`（`src/product/vpp/product_root_nfqueue_adapter.c`）与 Android `VpnService TUN`（`src/product/vpp/product_vpn_tun_adapter.c`）只是 Sakamoto 自研的收发包插件一样，Windows 同样应当作为**新的宿主服务 + 新的 L3 包截留与身份适配器**接入现有 `product_packet_graph` 数据面核心。
2. **最可能推翻方案的三个真正生死线（而非“Windows 能不能抓包”）：**
   - **VPP 协程栈切换在 Win64 下的异常展开与系统调用安全**（必须放弃手写汇编硬切 `%rsp`，改用原生 Win32 Fiber）；
   - **每个被截留的数据包能否在满队列、取消、停机、异常退出下恰好结算一次**（严禁漏结算导致断网或静默漏防）；
   - **出/入站首包在作出策略裁决时能否获得可靠且跨重启持久一致的应用身份**（严禁用无状态路径哈希冒充 `u32 uid`，也严禁在入站 L3 死等下游 ALE 事件）。
3. **关键架构减法（避免无谓返工）：**
   - **静态合链单一 `sakamoto_vpp_runtime.dll` + 进程内版本化 C ABI 桥接**：绕过 PE/COFF 跨 DLL `__thread` TLS 限制、ELF 动态插件解析器，以及移植 `svm` / `vlibmemory` / `VAPI` 套接字服务端与 `memfd + SCM_RIGHTS` 观测共享内存第三通道的高昂成本；同时保持 VPP 作为规则与 `revision` 的唯一运行时权威（符合 `docs/interfaces/T01_RULE_CONFIGURATION.md:6-15`）。
   - **收发适配器两阶段演进**：先以 `WinDivert` 在测试机打通“非提权 NSH UI → Named Pipe → Rust SCM 服务 → 进程内 C ABI → 真实 VPP 图 → 外部可观测放行/丢弃 + SQLite 活动落盘”最小闭环；再切换为自研 `WFP Callout` 驱动（参考 `safing/portmaster-windows-kext` 的有界暂存与异步结算模型，但**禁止**照搬其内核 allow cache 跳过后续报文，以免破坏 VPP 有状态 TCP / HTTP / TLS SNI / QUIC / LPI 与流量计数）。

---

## 二、外部先例与公开生态核查

### 1. MintFlow（`netox` / `unixapple`）在 Darwin 上的 VPP 移植经验与现状边界

- **历史技术路径**：开发者 `netox` 在 Medium 技术文章 *"MintFlow NetStack — A new VPN iOS client built upon fd.io VPP"* 中记录了将魔改 `fd.io VPP` 嵌入 `NEPacketTunnelProvider`（`utun`）的核心做法：
  1. 复用 VPP 上游已有的 `FreeBSD` 分支（`build-output/pinned-vpp-clean/src/CMakeLists.txt:236-244`）；
  2. 引入 `jiixyj/epoll-shim` 在 BSD/Darwin `kqueue` 之上提供 `epoll` / `timerfd` / `eventfd` 语义；
  3. 放弃多进程与动态 `.so` 插件扫描，改为单进程静态嵌入，并压缩 heap 与虚拟内存 buffer 池以适应 iOS Network Extension ~50 MB Dirty Pages（Jetsam 统计脏页而非只读 `.text` 代码段）。
- **现状与软件包可得性核查**：
  - `MintFlow`（iOS）与 `MintFlow X`（macOS）均仅通过 Apple App Store 分发（受 Apple FairPlay DRM 加密保护），官网 `galaxnet.dev` 与作者 GitHub（`github.com/unixapple`）均无独立 `.dmg` / `.pkg` / `.ipa` 或 VPP 分支源码。
  - 版本时间线显示：`MintFlow 2.0.0`（2026-09-07）已将底层从 C 语言 `fd.io VPP` 切换为其自研 Rust 核心 `VPPRS`；macOS 版 `MintFlow X 1.0.0`（2026-11-17）首发即基于 `VPPRS`，从未发过包含 C 版 VPP 的 macOS 安装包。
- **对 Windows 的启示与差异**：单进程静态化与软件虚拟 buffer 池思路完全同构（Sakamoto Android 已通过 `src/product/vpp/patches/core/0007-vlib-virtual-buffer-pool.patch` 落地）；但 `epoll-shim` 依赖 `kqueue`，Windows 无 `kqueue` 且为 `LLP64 + PE/COFF + Win32 VM/Winsock`，因此 VPP 平台层需独立编写 `win32` 后端。

### 2. 公开社区 Windows VPP 与驱动参考生态

- **FD.io VPP 上游**：当前 `build-output/pinned-vpp-clean/src/CMakeLists.txt:236-275` 仅支持 `Linux` 与 `FreeBSD`，社区无现成原生 Windows 移植（历史上仅有 WSL2 / Hyper-V Linux VM 运行方式）。DPDK 上游则已支持 Windows（基于 Clang / MinGW-w64 及 `VirtualAlloc2` 占位符机制），证明同代高性能网络 C 代码在 LLVM-MinGW 工具链下具备成熟先例。
- **WinDivert（`reqrypt/WinDivert` v2.2.2，LGPLv3 / GPLv3）**：
  - 优点：自带微软签名 `WinDivert64.sys`，用户态仅需数个 API 即可截留/重注本机 IPv4/IPv6 L3 原始包。
  - 硬伤：(a) `WINDIVERT_LAYER_NETWORK` **不含 `ProcessId`**（PID 仅存在于旁路 `SOCKET` / `FLOW` 层，异步关联无法保证首包因果与短连接零竞态）；(b) 在开启 HVCI（内存完整性）、微软易受攻击驱动拦截列表及 Defender 的硬化 Windows 11 机器上，第三方复用公版 `WinDivert64.sys` 极易遭遇 **Error 1275（驱动被阻止加载）** 或 Defender 误报隔离。因此**仅适合作为阶段一开发/测试闭环后端，不可作为正式零售发布底座**。
- **Safing Portmaster Windows 内核驱动（`safing/portmaster-windows-kext`，GPL-3.0）**：
  - 许可证与仓库现行 `AGPL-3.0-only` 兼容，且微软官方已维护 Rust WDK 绑定（`microsoft/windows-drivers-rs`）。
  - 可借鉴机制：在 WFP `ALE_AUTH_CONNECT_V4/V6`、`ALE_AUTH_RECV_ACCEPT_V4/V6` 与 `IPPACKET` 层结合有界队列暂存、按请求 ID 异步拉取用户态裁决、满队列快速丢弃及注入标记防环。
  - **不可照搬的根本差异**：Portmaster 对已放行流在内核直接走 allow cache 放行后续包；而 Sakamoto 的 `product_packet_graph` 依赖完整 L3 双向报文流驱动 TCP 状态机、HTTP Host、TLS SNI、QUIC/DTLS、LPI 协议识别、DNS 代理与分钟级字节/包统计（`src/product/vpp/product_packet_graph.c:850,903-904,1452`），因此 Windows 适配器必须将流内 L3 报文持续送入 VPP 图，而非仅裁决首包。

---

## 三、仓内现有代码跨平台复用率盘点

| 层级 | 仓内路径与规模 | Windows 直接复用度 | 需新增 / 替换的平台边界 |
|---|---|---|---|
| **原生四 Tab UI** | `crates/sakamoto-ui`（11 文件，5,560 行）+ NSH `crates/nsh-platform-windows` | **~95%** | 新建薄宿主 `crates/sakamoto-ui-windows`；对 `nsh-platform-windows` 显式设 `default-features = false`（关闭默认开启的 `webview`/WebView2 与 `js`，仅保留纯 Rust Win32 + Direct2D + DirectWrite，`nsh-platform-windows/Cargo.toml:15-24`）；补齐 `crates/sakamoto-ui/src/config.rs:25-50` 的 Windows 配置与管道路径。 |
| **控制协议与持久层** | `crates/control-ipc`（6 文件，4,113 行）+ `crates/product-core`（23 文件，20,298 行） | **~85%** | 保留全部 JSON v1 控制帧、2 MiB 上限、`sakamoto-config-v1` 规则模型与 bundled SQLite；将 `UnixStream` + `SO_PEERCRED` + `systemd` 替换为 **Windows SCM 服务 + 本机 Named Pipe + 显式 SDDL DACL / 客户端 SID 鉴权**；将 `flock` / POSIX `rename` 替换为 `LockFileEx` + 同卷临时文件 + `ReplaceFileW`；新增持久化单调 `u32 app_uid` 身份字典。 |
| **产品数据面与协议库** | `src/product/vpp/`（77 个纯 C 业务文件 15,762 行 + 22 个 VPP 节点文件 15,442 行，**0 处 `<vnet/...>` 直接头文件耦合**）+ `third_party/`（`cares`、`mbedtls`、`libprotoident`、`rax`） | **~88%** | 规则编译（`rax`）、流表、TCP 状态机、HTTP/TLS SNI/QUIC/DTLS/LPI 与 DNS 报文状态机跨平台复用；泛化两处硬编码平台分支（`product_packet_graph.c:2500-2513` 终态分发、`product_core_plugin.c:145-173` profile 枚举）；将 DNS 上游 I/O 适配至 Winsock2 + `BCryptGenRandom` + 系统根证书信任；新增 `product_windows_*` 收发适配器。 |
| **锁定 VPP 运行时核心** | `build-output/pinned-vpp-clean/src/{vppinfra,vlib,vnet}` | **核心机制复用，OS 薄层定制** | 修复 LLP64 字宽与句柄宽度、落地 Win32 Fiber 协程调度、Win32 VM + 软件 `pmalloc` packet buffer pool、`wepoll` Winsock 事件唤醒、QPC 单调时间基与 processor group 绑核，并以静态单 DLL 合链绕过 PE TLS 与 ELF 插件加载器。 |

---

## 四、VPP 核心移植 Windows 的七大底层关卡与双轮核验结论

以下每一节均融合首轮源码盘点与 `gpt-6.2-astra`（`high`）二次交叉核查的精确修正（`V/` 指代 `build-output/pinned-vpp-clean/src/`，`P/` 指代 `src/product/vpp/`，`N/` 指代 `src/product/native/`）。

### 1. LLP64（`sizeof(long) == 4`）与句柄双重宽度截断

- **根因确认**：`V/vppinfra/types.h:40-55` 在 `__x86_64__` 与 `__aarch64__` 下将 `i64/u64` 硬编码为 `long/unsigned long`，同时声明 `log2_uword_bits = 6`；`:74-89` 据此定义 `word/uword/clib_address_t`，`:117-131` 用于指针与整数互转。使用本机 Clang 以 `-target x86_64-w64-windows-gnu` 编译探针时，`_Static_assert(sizeof(uword) == sizeof(void *))` 直接失败并在 `:120` 触发指针截断告警。
- **二次核查深化的四个具体地雷**：
  1. **位运算方向不可误改**：`V/vppinfra/clib.h:187-193` 中 `min_log2` 计算 `BITS(uword) - count_leading_zeros(x) - 1`，而 `V/vppinfra/bitops.h:32-47,65-78` 正确使用了 64 位 `__builtin_clzll` / `__builtin_ctzll`；一旦修正 `i64/u64` 为 `int64_t/uint64_t`（`long long`），位运算即恢复自洽，**切勿误把 `clzll` 改成在 Win64 下只有 32 位的 `clzl`**。
  2. **VPP 自有 `format` / `unformat` 不等于 libc `printf`**：`V/vppinfra/format.c:186-204,237-275` 中 `%lu` 固定按 `long`（Win64 仅 4 字节）读取，`%wu` 按 `word` 读取，`%llu` 按 `unsigned long long` 读取；`V/vppinfra/unformat.c:683-698` 更按目标宽度回写内存。仅改 `u64` typedef 而不排查传给 VPP formatter 的 `%lu`（例如 `V/vnet/dev/counters.c:129`）与 `1UL << a`（`V/vnet/flow/flow_cli.c:166`），仍会导致参数错位与 4 字节越界/截断写。
  3. **`dlmalloc.c` 内置 `WIN32` 分支中藏有真指针截断**：`V/vppinfra/dlmalloc.h:548-575` 与 `dlmalloc.c:243-279` 虽自带 `VirtualAlloc/VirtualFree` 支持，但 VPP 扩展的 `mspace_get_aligned`（`dlmalloc.c:4240-4257`、`dlmalloc.h:1452-1455`）使用 `unsigned long searchp` 转换真实指针，在 >4 GiB 地址空间下会直接截断指针（尽管常规 heap 默认走 `mspace_memalign`，该保留接口必须一并修正为 `uword`/`uintptr_t`）。
  4. **独立于 `u64` 的第二重宽度截断（`SOCKET` / `HANDLE` vs `u32` / `int`）**：`V/vppinfra/file.h:23,109` 将 `file_descriptor` 存为 `u32` 并在销毁时调用 `close((int)...)`；`V/vlib/main.h:179-181` 将 epoll 与唤醒句柄存为 `int`。而在 Win64 下，`SOCKET` 是 64 位 `UINT_PTR`（无效值为 `INVALID_SOCKET = ~0ULL`，关闭须调 `closesocket`），内核 `HANDLE` 与 CRT `fd` 亦各有独立生命周期，绝不能混同强转。

### 2. Win64 协程栈切换：放弃手写 30 槽汇编与硬改 TEB，采用原生 Win32 Fiber

- **首轮发现与二次修正**：
  - `V/vppinfra/longjmp.h:11-13,74-86`（8 槽 64B）与 `V/vppinfra/longjmp.S:48-131,874` 使用 SysV x86_64 寄存器（`%rdi/%rsi/%rdx`）及 ELF `.type` / `.note.GNU-stack` 伪指令，COFF 汇编器直接拒绝。
  - 首轮曾探讨在 Win64 下扩充为 30 槽（240B，保存 GPR + `xmm6..xmm15`）或修补 TEB 栈界。**二次核查明确否决手写汇编切 `%rsp` 与硬编码 `GS:[0x08/0x10/0x1478]` 的路径**，原因有三：
    1. **产品 process 节点确实在协程栈上执行深栈与 OS 调用**：`P/product_core_plugin.c:1104-1155` 中的 `product-adapter-start` 是 `VLIB_NODE_TYPE_PROCESS`，显式配置了 **512 KiB** 进程栈（源码注释指明未优化回滚路径超过 282 KiB），并在持 barrier 期间创建套接字、定时器及驱动会话；此外 **thread 0 主循环本身**也通过 `clib_calljmp` 进入（`V/vlib/unix/main.c:742-751`），worker 另有栈区间断言（`V/vlib/threads.c:473-477,524-535`）。
    2. **Win64 栈契约远不止寄存器保存**：手工将 `%rsp` 切往自管虚拟内存不会建立 Windows TEB 栈边界、保护页（Guard Page）按需提交以及 x64 SEH 异常展开契约；私有字段 `DeallocationStack` 更非公开稳定 ABI。
    3. **调度与非局部退出职责分离**：VPP 既有协程挂起/恢复（`V/vlib/main.c:1129-1213`、`V/vlib/node_funcs.h:612-656,820-860`），也有非协程的错误/退出跳转（主循环退出 `V/vlib/main.c:2005`、序列化异常 `V/vppinfra/serialize.c:633`）。
- **收敛方案**：
  - 在每个运行 process 节点的 VPP 调度线程上执行 `ConvertThreadToFiberEx`；每个 `VLIB_NODE_TYPE_PROCESS` 使用 `CreateFiberEx` 创建具备完整操作系统栈界、保护页与 SEH 展开支持的原生 Fiber，通过 `SwitchToFiber` 实现 start / suspend / resume，并在协程退出时显式切回 scheduler fiber 回收（严禁从 fiber 入口自然 return 导致宿主线程退出，严禁跨 VPP worker 线程迁移 fiber）。
  - 非协程局部异常跳转（如 `serialize.c`）保持独立同栈 `setjmp/longjmp` 语义，且严禁跨 Fiber 或跨 Rust / C++ 栈帧跳转。

### 3. PE/COFF 跨 DLL TLS、静态单模块合链三道门槛与进程内 C ABI 桥接

- **TLS 与构造器探针验证**：
  - VPP 核心头文件内联直接访问跨库 `__thread` 全局变量：`__os_thread_index`（`V/vppinfra/os.h:27-39`）、`clib_mem_thread_main`（`V/vppinfra/mem.h:122`）、`my_api_main`（`V/vlibapi/api_common.h:382`）。
  - 本机 Clang 对 `windows-gnu` 与 `windows-msvc` 目标的探针均确认：**PE/COFF 拒绝 `dllimport __thread` 直接数据导入**；而在**同一 PE 模块内部**，默认均生成原生 `.tls$` 段与 `_tls_index`（构造器在 GNU 目标下生成 `.ctors`，MSVC 目标下生成 `.CRT$XCU`）。
- **静态合链必须跨越的三道链接门槛**：
  1. **Archive `.o` 成员抽取先于 Section GC**：`VLIB_REGISTER_NODE`（`V/vlib/node.h:175-193`）、`VLIB_INIT_FUNCTION`（`V/vlib/init.h:90-101,151-161`）仅靠全局构造器副作用自注册；若打包为静态 `.a` 且无外部符号引用，链接器在 GC 前就会整文件丢弃该 `.o`，导致“编译启动成功但实际丢节点成为残图”。必须将选定节点编译为 CMake `OBJECT` 库，或仅对指定注册 archive 成对包裹 `--whole-archive` / `--no-whole-archive`（切勿包裹 CRT 或全量上游插件），并在 Release 构建下做运行时注册表核对。
  2. **同名全局插件描述符碰撞**：`VLIB_PLUGIN_REGISTER()`（`V/vlib/unix/plugin.h:145-147`）生成非静态同名全局变量 `vlib_plugin_registration`（如 `P/product_core_plugin.c:1157`、`V/plugins/acl/acl.c:45`），同模块合链会重定义冲突，且须防止 `V/vlib/main.c:1834-1854` 等 weak 空桩顶替真实实现。
  3. **动态插件加载器内置 ELF 解析**：`V/vlib/unix/plugin.c:160-185,232-242` 在 `dlopen` 之前直接解析 **ELF Section 与重定位表**，并非补一个 `LoadLibrary/GetProcAddress` shim 就能工作；Windows 静态 profile 应直接关闭动态插件扫描，显式链接所需模块与 `P/patches/core/series:1-7` 全部产品核心补丁。
- **关键控制面与观测通道简化（进程内 C ABI 替代 VAPI + SHM）**：
  - 现有 Linux/Android 除 VAPI UDS 控制通道（`N/sakamoto_product_vapi.c:1114-1159`，内部耦合 `vlibmemory/socket_client.c:299-401` 的 `memfd/SSVM` fd 传递）外，还存在**独立的第三条观测通道**：`N/product_observation_transport.c:52-136,247-268` 与 `P/product_observation.c:293-315,366-378` 基于分 owner 的 `svm_msg_q`、sealed `memfd`、`eventfd`、`SCM_RIGHTS` 与 `SOCK_SEQPACKET`。
  - 在 Windows 上，Rust 服务与单一 `sakamoto_vpp_runtime.dll` 位于同一特权服务进程内：应将 `P/product_core_plugin.c:782-807,1009-1048` 的业务执行函数与 `vl_api_*` 解码层解耦，直接通过**进程内版本化 C ABI** 提交 host-order 命令 DTO（完整保留 generation、revision 冲突拒绝、单次应答、`rule_config` 线程安全及 `root_stop` 不持 barrier 死等语义），并将观测导出替换为进程内有界无锁/细粒度多生产者环形队列。
  - 同时，构建脚本必须拦截 `crates/product-core/build.rs:39-73` 在缺少生成 VAPI 头时静默退回 **host fixture** 的机制，防止假后端在 Windows 生产构建中伪装就绪。

### 4. 事件循环、Winsock2 差异、定时器与时间基

- **`wepoll` 与描述符抽象**：`wepoll` 仅封装 `\Device\Afd`（仅支持真实 Winsock `SOCKET`，不支持 `EPOLLET` 边缘触发，不支持 Named Pipe、Event、Timer 或驱动 `HANDLE`，且自身返回 `HANDLE` 需 `epoll_close`）。因此 VPP Windows 事件层需将描述符拓宽为 64 位明确标签联合体，仅将 DNS 上游 `SOCKET`（level-triggered，发送队列清空时及时撤销 `EPOLLOUT` 防空转）与唤醒句柄纳入轮询，超时时间由 VPP 原生 `timer_wheel` / owner 最近到期时间直接驱动。
- **仓内 OS / Socket 调用面精确盘点**（递归统计 `.c/.h/.inc/.cc/.cpp/.hpp` 匹配行数，排除 `.patch`）：

| 调用或常量模式 | `src/product/vpp/`（105 文件） | `third_party/`（1,353 文件，含上游已有分支与未链源） | Windows 适配要点 |
|---|---:|---:|---|
| `socket(` | 10 | 29 | `WSAStartup`、64 位 `SOCKET`、`INVALID_SOCKET`、`closesocket`。 |
| `connect/accept/bind/.../setsockopt(` | 64 | 95 | 失败立即读取 `WSAGetLastError()`，不可读 CRT `errno`。 |
| `fcntl(` / `O_NONBLOCK` | 11 / 3 | 11 / 14 | 替换为 `ioctlsocket(FIONBIO)`。 |
| `EINPROGRESS` / `EAGAIN`、`EWOULDBLOCK` | 2 / 25 | 7 / 40 | Winsock 非阻塞 `connect` 在途返回 **`WSAEWOULDBLOCK`**（非 `EINPROGRESS`），写就绪后读 `SO_ERROR`。 |
| `MSG_NOSIGNAL` / `SO_MARK` | 13 / 2 | 2 / 1 | Windows 无 `SIGPIPE`；上游防环不再靠 Linux `SO_MARK`（`product_root_dns_io.c:106-126`），改由驱动对服务自身 PID / 预授权套接字放行。 |
| `AF_UNIX` / `sendmsg`、`recvmsg` / `SCM_RIGHTS` | 8 / 4 / 5 | 0 / 13 / 0 | 仅存在于 Linux/Android VAPI、观测 SHM 与 Android Socket Broker，进程内 C ABI 下无需移植。 |
| `timerfd_*(` / `clock_gettime(` | 13 / 11 | 0 / 7 | `product_flow_expiry.c:88,128-136` 改为 owner worker 原生 VPP timer；单调时间统一走 `QueryPerformanceCounter/Frequency`，墙钟独立取系统 UTC。 |

- **第三方与加密 DNS 隐藏依赖**：
  - `third_party/cares/ares_config.h:2-27` 当前硬编码了 wire-only POSIX 头配置，Windows 编译需提供对应的最小 Win32 wire-only 头配置，无需引入完整系统 resolver。
  - `P/product_dns_tls.c:62,158-169` 与 `P/product_dns_proxy.c:528` 依赖 Linux `getrandom` 及 Unix/Android CA 根证书路径；Windows 必须接入 `BCryptGenRandom` 与系统根证书信任库（严禁关闭 TLS 证书校验）。
  - `third_party/libprotoident`（`CMakeLists.txt:2-7,545-552`）是 feature-only C++11 静态库（内部含 `std::map` 及未裁剪头文件中的 `<arpa/inet.h>` / `<pthread.h>`，`lib/libprotoident.h:32-39,720-729`），但已通过纯 C `adapter.h:5-17` 完整隔离 STL 与异常。只要将 VPP C 与 LPI C++ 在同一套 **LLVM-MinGW / UCRT（`clang`/`clang++`/`lld` + 同一 `libc++`）** 下合链进 `sakamoto_vpp_runtime.dll`，对外仅暴露纯 C ABI，Rust 服务（无论 `windows-msvc` 或 `windows-gnullvm`）、NSH UI 与 WDK 驱动均不受 C++ ABI 捆绑。
  - 多核绑核（`V/vlib/threads.c:214-267`、`P/product_core_plugin.c:189`）须按 Windows Processor Group + 组内亲和性 API 实现，不可假设单一 64 位掩码或把 OS Thread ID 当作 VPP worker index。

### 5. 虚拟内存后端与软件 Packet Buffer Pool

- **三种内存粒度边界澄清**：
  1. `V/vppinfra/linux/mem.c:92-600`（共 12 个 `clib_mem_*` 接口）及通用层 `V/vppinfra/mem.c:31-70` 在数据区映射后，会在 `base - sys_page_sz` 处放置并保护 `clib_mem_vm_map_hdr_t`。在 Windows 下，独立 `VirtualAlloc(MEM_RESERVE)` 起点受 **64 KiB `dwAllocationGranularity`** 约束，而预留区内部的 `MEM_COMMIT` / `VirtualProtect` 按 **4 KiB 页面粒度**工作，且 `MEM_RELEASE` 必须传入最初的 reservation base。因此普通私有 heap 应**单次整体多预留一段虚拟地址**，在内部对齐切出 data base 并将其前一页（`base - 4096`）单独 commit 为 header 页，由元数据记录原始 reservation base 统一释放。
  2. **修正关于双映射环形缓冲区的误区**：普通 `MapViewOfFile` 虽受 64 KiB 偏移约束，但微软在 Win10 1803+ 的 **`MapViewOfFile3(..., MEM_REPLACE_PLACEHOLDER)` 中明文取消了 `BaseAddress` 与 `Offset` 的 64 KiB 对齐要求**——只要通过 `VirtualAlloc2` 预留 `2R` 并精确拆分为两个相邻的页对齐 `R` 占位符，即可将同一 pagefile-backed section 的同一偏移双映射为无缝环形缓冲区（且首版观测走进程内队列，甚至无需双映射别名环）。
- **真正决定能否启动的隐藏门槛：软件 Packet Buffer Pool**：
  - `V/vlib/buffer.c:669-691` → `V/vlib/physmem.c:31-43` → `V/vppinfra/pmalloc.c:60-69,293-329` 在初始化 VPP 包缓冲池时，即便应用了仓内虚拟缓冲池补丁 `P/patches/core/0007-vlib-virtual-buffer-pool.patch:43-62,94-118`（允许普通页跨页软件 buffer、拒绝 DMA 物理地址查询），**依然会调用 `vlib_physmem_shared_map_create`**。
  - Windows 平台层必须为 `pmalloc` / `physmem` 提供纯软件 `VirtualAlloc` / pagefile section arena 后端（无需大页、`SeLockMemoryPrivilege` 或物理页帧映射），并对 `V/vlib/stats/init.c:69-92` 的 stats 段提供进程内内存后备或显式裁剪外部 stats socket。

### 6. 包截留、L3 规范化与包义务接口（WinDivert → 自研 WFP 驱动）

- **现有数据面的最佳接缝与两处必改硬编码**：
  - `P/product_packet_graph.h:237-267`、`P/product_packet.h:92-108,135-157`（provenance、24B obligation）与 `P/product_packet_completion.h:14-30`（32B completion）已经定义了严谨的所有权契约：`submit` 成功才转移 buffer 所有权，每个报文最终必须回到 origin 结算。
  - 当前 `P/product_packet_graph.c:2500-2513,2598-2604` 终态节点仍直接二选一分支 `NFQUEUE` 或 `VPN TUN`，`P/product_core_plugin.c:145-173` 也仅识别 `root/vpn` 两种 profile。Windows 移植应在此处正式抽象统一的适配器完成回调，**严禁令 Windows 伪装成 `NFQUEUE`**；底层 `NET_BUFFER_LIST`、`WINDIVERT_ADDRESS`、`OVERLAPPED` 等宿主对象保存在适配器的有界 `token` 表中，每个 `(generation, token)` 严格只结算一次（`ALLOW_ORIGINAL` / `DROP` / `CONSUME_AND_SYNTHESIZE_REPLY`）。
- **WFP 阶段二的五条内核工程红线**：
  1. **出/入站首包因果不对称**：出站 `ALE_AUTH_CONNECT` 先于 `OUTBOUND_IPPACKET`（SYN）；**但入站首包先到达 `INBOUND_IPPACKET`，之后才触发接收端 `ALE_AUTH_RECV_ACCEPT`**。若在入站 L3 扣包等待同一报文稍后触发的 ALE 事件，必将死锁！入站首包只能依据已登记监听端点/流表归属，无证据时必须诚实标记 `unknown`。
  2. **NBL 游标起点不对称**：WFP 出站 `IPPACKET` 的 `NET_BUFFER` 数据起点在 IP 头，**入站 `IPPACKET` 的数据起点却在传输层头**——必须按元数据 `ipHeaderSize` 安全回退恢复 L3 起点并妥善处理跨 MDL 链，退回时恢复原始游标。
  3. **异步吸包与重注入所有权**：异步交 VPP 裁决的报文必须在 callout 内克隆/引用后 `BLOCK + ABSORB` 原包立即返回，裁决放行后按原方向、地址族、compartment 与接口执行网络层 send/receive 注入，并通过 `FwpsQueryPacketInjectionState0` 区分自注入防环（不可无条件放行所有第三方驱动注入包）。
  4. **Offload（Checksum / LSO / USO / RSC / URO）规范化**：不能只靠“重算校验和”应付大于 MTU 的 LSO/USO/RSC 聚合 NBL 或 Win11 URO 克隆限制；注册 callout 时须明确声明匹配的 offload 约束，确保进入 VPP `current_length` 的是语义一致的 L3 报文。
  5. **入站分片去重、Loopback 与 IPsec**：WFP 入站四片分片最多可产生 `4 次原包 + 4 次 fragment + 1 次重组` 指示，必须选定单一层承接包义务，严禁对重组副本与原始分片双重计费/裁决；本机回环流量需同时保留双侧端点归属；未解密外层 ESP 报文不可误归属给内层应用。

### 7. 持久化应用身份字典、DNS `Dnscache` / DoH 与 Windows 服务/存储边界

- **`u32 app_uid` 必须采用事务持久化单调身份字典（否决无状态路径哈希）**：
  - 仓内 `P/product_rule_config.c:99,308,391-404,776-791`、`crates/control-ipc/src/rule_model.rs:808,830` 与 `crates/product-core/src/observation_store.rs:405-408,1681,2175-2179` 均以 `u32 uid` 作为持久化规则匹配键与 SQLite 分钟聚合主键（且 `0` 与 `UINT32_MAX` 具有特定语义，`P/product_l4_policy.c:1025-1044`）。
  - 若使用无状态 `hash(exe_path)`，一旦哈希碰撞或重启重算漂移，**历史拦截规则会静默绑定到错误程序，历史活动记录也会串应用**。
  - 正确设计：由 Rust Windows 服务维护**带版本与平台命名空间的持久化身份字典**（桌面程序使用规范化 NT `ALE_APP_ID` 设备路径，UWP/MSIX 同时记录 `PackageSid`/包族名；`svchost.exe` 仅在受支持 owner-module 接口能可靠取得服务名时标注服务来源，否则明示为共享宿主），以事务方式单调分配永不回收的 `u32` ID（避开 `0` 与 `UINT32_MAX` sentinel），先落盘字典再下发给 VPP。
- **DNS 归属可靠性分离**：
  - Windows 应用通常经由系统 `Dnscache`（`svchost.exe`）代发 DNS 请求（缓存命中时甚至无出站 DNS 包，且 Win11 支持系统级 DoH、SMHNR 多宿主并发解析与企业 NRPT 策略）。
  - 仓内 `P/product_packet.h:104-108` 已将 `PRODUCT_PLATFORM_UID_KNOWN` 与 `PRODUCT_PLATFORM_DNS_APP_RELIABLE` 拆分为两个独立标志位：当 `Dnscache` 代查时，应保持 `UID_KNOWN` 为 `Dnscache` 宿主而 `DNS_APP_RELIABLE = false`（不伪造原始请求进程），域名拦截依靠本地 53 端口重定向进入 `product_dns_proxy.c` + v2 `SAKAMOTO-333` 域名→IP 关联表在业务连接建立时联合生效。
- **SCM 服务、Named Pipe 鉴权与 NTFS 原子落盘**：
  - 控制端点采用 `\\.\pipe\sakamoto-control`，开启 `FILE_PIPE_REJECT_REMOTE_CLIENTS` 与 `FILE_FLAG_FIRST_PIPE_INSTANCE` 防远程访问与本地抢名；显式构造 SDDL DACL（仅限 `SYSTEM`、本地管理员与明确授权的交互会话 SID，严禁赋予普通用户创建新 pipe instance 权限），并在读取命令后基于客户端 Token / SID 做服务端二次鉴权。
  - 用户会话中的 NSH Windows UI 退出绝不停止后台 SCM 服务（严格对齐 `docs/adr/0002-arch-nsh-ui-and-service-boundary.md:5-7`）。
  - 存储层：SQLite 使用内置 Win32 VFS 管理 WAL/SHM，并将 `observation_store.rs:1640-1677` 的外部 `flock` 门禁适配为锁文件 `LockFileEx`；策略文件原子持久化（`P/product_rule_config.c:627-652`）采用同卷唯一临时文件写入 + `FlushFileBuffers` + `ReplaceFileW` 原子替换（严禁先删旧文件再改名，严禁对打开中的活库单独拷贝 `.sqlite3` 丢弃 `-wal`）。

---

## 五、按致命程度分级的风险与放行证据矩阵

| 等级 | 核心风险 | 放行所需客观验证证据 |
|---|---|---|
| **P0** | **双重字宽截断**：`u64/uword` 在 LLP64 下退化为 32 位，外加 `SOCKET`/`HANDLE` 被 `u32/int` 截断。 | >4 GiB 高地址指针往返、位 31/32/63、64 位 generation、VPP `format/unformat` 及 C/Rust `sizeof/alignof/offsetof` 门禁全绿；`SOCKET`/`HANDLE`/CRT `fd` 销毁路径彻底隔离。 |
| **P0** | **协程栈展开与系统调用崩溃**：手工切 `%rsp` 破坏 Win64 SEH / Guard Page / TEB 契约，或跨 Fiber 误用 `longjmp`。 | 真实 VPP `process` 节点（含 512 KiB 深栈与 Winsock/OS 调用）基于 Win32 Fiber 反复挂起/恢复、异常栈回溯与受控停机通过；`thread 0` 与非局部退出无跨帧损坏。 |
| **P0** | **静态合链产出“残图”或假后端**：未引用 `.o` 构造器被丢弃、`vlib_plugin_registration` 碰撞、或 `build.rs` 退回 host fixture。 | Release PE 导出运行时 node / init / patch 清单与预期 1:1 一致（含 `0001..0007` 核心补丁）；生产构建对 fixture 回退 fail-closed。 |
| **P0** | **VM 预留释放错位与软件 Packet Pool 缺失**：`base - 4096` 二次释放失败或 `vlib_physmem_shared_map_create` 未实现软件 arena。 | 高地址预留/对齐提交/header 页保护切换/释放零泄漏；无大页与锁页特权下跨页软件 packet buffer 满载分配与回收通过。 |
| **P0** | **首包归属死锁或跨重启 UID 串号**：入站 L3 等待下游 ALE 死锁，或无状态哈希导致旧规则/历史串应用。 | 出/入站首包、短命进程 PID 复用、`svchost` 共享宿主、服务重启前后身份字典与 SQLite/规则绑定一致性测试全绿；缺证据时严格落入 `unknown`。 |
| **P0** | **截留包义务漏结算**：满队列、取消 I/O、迟到裁决或服务崩溃导致断网或静默漏防。 | 满队列压测、强杀/停服务与取消未决 I/O 下，每代每个 `(generation, token)` 唯一终态可核对，停机后未决计数归零。 |
| **P1** | **WFP 报文语义失真**：入站传输头偏移、LSO/RSC/URO offload、入站分片重复指示、Loopback、VPN/IPsec 与 `Dnscache`/DoH。 | 外部独立对端实测双向 IPv4/IPv6、分片、回环、网卡 offload 开启、UDP/TCP 53 与系统 DoH 行为一致，不只看图内计数器。 |
| **P1** | **控制鉴权与 NTFS 持久化竞争**：Named Pipe 抢名/越权，或配置文件/WAL 替换损坏。 | 非授权 SID 拒绝、授权客户端读写一致；文件占用与模拟崩溃重启下旧版或新版完整可辨。 |
| **P1** | **Windows 11 发布合规门槛**：BFE 启动时序、HVCI（内存完整性）、EV + HLK/WHCP 驱动签名及升级回滚。 | 驱动通过静态/动态 HVCI 检查（零可执行可写内存、`NonPagedPoolNx`），安装/升级/卸载事务回滚与故障安全策略明确。 |
| **P2** | **性能空转与 UI 臃肿**：DNS `EPOLLOUT` 空转、高频唤醒、>64 核 processor group 绑核偏差、误开 WebView2 默认特性。 | 空载唤醒与 CPU 占比达标；`nsh-platform-windows` 零 WebView2 依赖启动四 Tab，关闭 UI 后后台防护持续生效。 |

---

## 六、收敛目标架构与五步最小可否决验证路径（POC Roadmap）

### 1. 收敛目标架构图

```mermaid
flowchart TD
    UI["用户会话: NSH Windows 原生四 Tab UI (Win32 / Direct2D, 无 WebView2)"]
    SVC["Windows SCM 特权服务 (Rust: Product Core + 持久身份字典 + SQLite Activity)"]
    DLL["单一静态合链 PE: sakamoto_vpp_runtime.dll (LLVM-MinGW / UCRT)"]
    MAIN["VPP Main 线程: 注册表 + 控制执行 + Win32 Fiber 协程调度"]
    WORK["VPP Origin / Owner Workers: 软件 Buffer Pool + 流表 + Rax 策略 + LPI + DNS 代理"]
    ADAPT["Windows 收发与身份适配器 (统一包义务 Token 契约)"]
    WD["Stage 1 开发验证后端: WinDivert (受控测试机闭环)"]
    WFP["Stage 2 生产发布后端: 自研 HVCI 合规 WFP Callout 驱动"]

    UI -->|"本机 Named Pipe (JSON v1 控制帧 + SDDL / SID 鉴权)"| SVC
    SVC -->|"进程内版本化 C ABI (命令 DTO + 有界观测环)"| DLL
    DLL --> MAIN
    DLL --> WORK
    WORK <-->|"L3 报文批次 / 身份事件 / 单次终态结算"| ADAPT
    ADAPT -.->|"阶段一"| WD
    ADAPT ==>|"阶段二"| WFP
```

### 2. 五步可否决 POC 推进顺序

每一步均设定明确的“足以否决或暴露根因”的硬门槛，绝不在前一步未打通时盲目投入重工期：

1. **Step 1 — 纯用户态真实 PE VPP Core（不接管系统流量）**
   - 固定 `x86_64` LLVM-MinGW/UCRT 工具链，应用 `patches/core/0001..0007` 并补齐 Windows 平台层（LLP64 + 64 位句柄、Win32 Fiber、Win32 VM + 软件 `pmalloc` buffer pool、`wepoll` socket 事件、QPC 时间基、C++ LPI 初始化）。
   - 在真实 Windows 进程中加载 Release 版 `sakamoto_vpp_runtime.dll`：校验全部静态注册 node / init 清单，启动 1 个 main + 1 个 owner worker，在真实 Fiber process node 内触发定时器、Winsock 调用、挂起恢复与干净停机。**仅靠交叉编译通过或 host fixture 绝不进入下一步。**
2. **Step 2 — 最窄端到端真实闭环（首个核心里程碑）**
   - 在可恢复的 Windows 10/11 测试机上，以窄范围 WinDivert 过滤器仅截留受控测试应用流量；打通“普通权限 NSH Windows UI → Named Pipe → Rust SCM 服务（含持久身份字典 + SQLite）→ 进程内 C ABI → VPP 图执行 allow/drop → 外部独立对端核实收发结果 → 独立客户端读回同一 `revision` 与持久 Activity → 关闭 UI 后防护仍持续生效”。
   - 该里程碑一次性检验构造器防丢、真 C ABI 控制提交、观测落盘与服务/UI 解耦边界。
3. **Step 3 — 有界失败压测与全协议覆盖**
   - 压满入队/回包队列、主动取消未决 I/O、注入迟到/重复裁决、测试服务正常停止与强杀恢复，按 `generation` 核对“截留数 == 注入放行数 + 策略丢弃数 + 显式运行时损失数”且停机未决归零。
   - 扩展验证双向 TCP、HTTP Host、TLS SNI、UDP、QUIC/DTLS/LPI、DNS UDP/TCP 代理（含 `BCryptGenRandom` 与系统根证书）及 IPv6/分片；对 WinDivert 缺乏可靠身份的报文诚实执行并展示明定的 `unknown` 策略。
4. **Step 4 — 切换自研 WFP Callout 驱动（仅替换适配器，VPP 图零改动）**
   - 先以只读旁路核对 `ALE` 身份事件与 `IPPACKET` 指示的因果顺序、入站 NBL 传输头偏移及网卡 offload 形态；再切换为单后端吸包/重注入，使用 Step 2/3 同一批外部流量与规则验收图行为一致。
   - 专项验收：入站首包不死锁、UWP/MSIX、`svchost` 共享服务、系统 DoH、Loopback、VPN/IPsec、BFE 重启与第三方防火墙共存。
5. **Step 5 — 零售发布合规门禁**
   - 完成 HVCI / Device Guard 兼容性验证、EV 代码签名与微软 Partner Center HLK / WHCP 驱动认证、安装/升级/回滚事务、驱动失联故障安全恢复，以及 Windows ARM64 原生工具链与内核链路独立验收。

## 七、Windows 11 x64（`10.0.26100.9974`）四轮实机 POC 验证结果与跨平台同源核心实证

在同一调研窗口内，已针对上文第 6 节 **Step 1（纯用户态真实 PE VPP Core + 仓内 33 个真实 `src/product/vpp/` 产品共享单元 + Rust 宿主同进程 C ABI）** 在 Windows 11 24H2 x64（`10.0.26100.9974`，普通非管理员令牌 `-O2` Release 构建）与 Linux x86_64 完成**四轮递进式实机闭环验证**（全部退出码 `0`、零残留进程、虚拟内存页经 `VirtualQuery` 全部回收至 `MEM_FREE`）：

| 轮次 | 实机验证目标 | 关键实测指标（Windows 11 `10.0.26100.9974` + Linux x86_64） |
|---|---|---|
| **Round 1**（`vppinfra`） | PE DLL 构造器防丢、原生 `.tls`、LLP64 >4 GiB 堆、Win32 VM + 双映射环、QPC 时钟 | 全部构造器 **`3/3`** 存活（未包裹 `--whole-archive` 对照组为 `0/3`）；主从线程独立 `.tls` 与 `0x200000000`（>4 GiB）堆零截断；`VirtualAlloc2` + `MapViewOfFile3` 在 **4 KiB 与 64 KiB** 双映射环均 `GetLastError() == 0` 双向写透；QPC `10 MHz` 单调时钟抖动 `< 2 µs` |
| **Round 2**（`vlib_main`） | 真实 `vlib_main` 图循环、`0007` 纯软件包缓冲池、120 行原生 Win32 Fiber 512 KiB 协程、64 位 Winsock 入图 | 首个 process 节点启动 **`1.79~1.82 ms`**，全流程 **`61.2~67.0 ms`**；256 个 `vlib_buffer_t`（`map_fd = -1`）分配 96 个（29 个跨 4 KiB 页）再经图释放 **`256 → 160 → 256 → 256`** 严格守恒；512 KiB Fiber 栈实写 **320 KiB**（Guard Page 自动将提交区从 `16 KiB` 扩至 `340 KiB`，`RtlCaptureStackBackTrace` 回溯 5 帧，Fiber `resume/suspend` 仅 **`0.4~0.8 µs / 0.1~0.2 µs`**）；阻塞 `WSAPoll` 窗口内 64 位 `SOCKET` 并发唤醒收发 6 包 |
| **Round 3**（单 DLL + 双核 + DPI + Rust） | 单 `sakamoto_vpp_runtime.dll`（双物理核 `thread 0` + `worker_0`、`vlib_frame_queue`、barrier 热更新、`rax`/`product_domains` + 540 个 C++ `libprotoident` 源文件）+ Rust `x86_64-pc-windows-gnu` 宿主 + 观测环 + Named Pipe DACL | 全流程 **`44.4~58.6 ms`**；`sakamoto_vpp_runtime.dll` 仅依赖系统 DLL（零外部 MinGW C++ 运行时 DLL 依赖）、精确仅导出版本化 C ABI；`thread 0`（CPU 0）与 `worker_0`（CPU 2，不同物理核）经 `vlib_frame_queue` 跨核移交 6 包；`vlib_worker_thread_barrier_sync` 仅耗时 **`6.0~9.3 µs`** 完成域名表热切，注册 516 个 LPI 模块；Rust 宿主通过 `PIPE_REJECT_REMOTE_CLIENTS` + 仅当前用户/`BA`/`SY` 受保护 DACL 的 Named Pipe 完成 `health.ping` 与 `runtime.status` 往返 |
| **Round 4**（**33 文件真实 `src/product/vpp/` 跨平台同源共享核心双端验证**） | **零分叉同源验证**：同一份打了跨平台薄接缝补丁（28 文件 `+973/-307`）的真实 `src/product/vpp/`（含完整 6,219 行 `product_packet_graph.c`、`mbedtls`、`cares`、`libprotoident`、`rax`，不编译 `libvnet`）同时构建跑通 Windows 11 `sakamoto_vpp_runtime.dll` 与 Linux `product_core_plugin.so` | **Windows 11 实机（`1,092.7~1,107.1 ms`，退出码 `0`）**：`sakamoto_vpp_runtime.dll` 仅导入 `bcrypt/crypt32/kernel32/msvcrt/ntdll/ws2_32`；完整注册 **11 个真实图节点 + 26 个 `VLIB_INIT_FUNCTION` + 516 个 LPI 模块**；从 Windows 系统 `ROOT` 证书库解析 **26 张 CA（83,337 B 预算记账）** 至 `mbedtls`；NTFS 上原子写入并重开核对 `SKRULE08` `rev 1 → 2 → 3`；20 个原始 IP/TCP/UDP 报文经 `worker_0`（物理核 4）真实过图：TCP+HTTP `Host: flip.shared.test` 热切后由 `ACCEPT` 翻转为 `DROP`、TLS `ClientHello` SNI `blocked.tls.test` 拦截、**RFC 9001 加密 QUIC v1 Initial 经 `mbedtls` AES-GCM 解密提取 `quic.shared.test` 拦截**（篡改 GCM Tag 负例不误提 SNI）、L4 规则拦截，共 `15 ACCEPT / 5 DROP`；Rust 原样解包核对 **22 条 `1,688 B` `v13` Flow 记录（含 TCP RST 复用触发的真实 `FlowEnd` `REPLACED`）+ 2 条 `456 B` `v8` Blocked 聚合记录**，包池 **`2,048 → 2,048`**，三项债务（obligation/buffer/handoff）全 `0`。<br>**Linux x86_64 同源构建（`4.35 s`）**：同一源码树构建出含 NFQUEUE/VPN TUN/Linux Network 的完整 `product_core_plugin.so`，**3/3 通过** `sakamoto-product-flow-quic-test`、`sakamoto-product-rule-config-test` 与真实 VPP 进程 `sakamoto-product-http-policy-integration-test` |

### 1. 已实证的“跨平台同源共享核心 vs 平台薄适配层”精确边界

Round 4 证明：**无需分叉数据面，也无需在 Windows 下编译 31 万行的 `src/vnet/*.c`**（产品核心仅引用 `<vnet/...>` 报文头类型，零 `libvnet` C 函数调用）。全部 **33 个既有产品 C 编译单元**由 Linux、Android、Windows 三端 100% 同源共用（由单一 `product_shared_sources.cmake` 统一维护）：

| 职责分层 | 三端 100% 同源共享核心（33 个既有 C 单元 + 4 个三方引擎） | Linux / Android 薄适配层 | Windows 薄适配层 |
|---|---|---|---|
| **包图、流表与 FlowEnd** | `product_packet.c`、`product_fragment.c`、`product_packet_graph.c`（6,219 行）、`product_packet_reassembly_graph.inc`、`product_flow_entry.c`、`product_flow_end.c`、`product_runtime_topology.c` | `product_core_plugin.c`、`product_root_nfqueue_adapter.c`、`product_vpn_tun_adapter.c` 及 `product_vpn_*` | `product_graph_origin.h`（统一包过滤型 origin/provenance 判定）、`product_windows_filter_adapter.{c,h}`（SPSC 裁决环与提交入口） |
| **L4 策略、域名与 DPI** | `product_l4_policy.c`、`product_domains{,_memory,_rax}.c`、`product_flow_{tcp,udp,icmp,lpi,http,sni,quic,dtls}.c`、`product_http_target.c`、`product_socks_target.c` | POSIX 地址头；算法 100% 同源 | `product_platform.h`（Winsock 地址头、`BCryptGenRandom`、QPC/FILETIME 时钟、CRT `_lock_file`）；算法 100% 同源 |
| **DNS 协议栈与 TLS 信任根** | `product_dns{,_tcp,_proxy,_tls,_bootstrap,_http,_assoc}.c`、`product_dns_route.h` | `product_root_dns_adapter.inc`、`product_root_dns_{io,tcp_io}.c`、`/etc/ssl/certs` PEM 加载 | `product_dns_tls_trust_win32.inc`（`CertOpenSystemStoreW(L"ROOT")` DER 直喂现有证书账本 + 原生宽度 `SOCKET` BIO） |
| **规则编译与持久化** | `product_rule_config.c`（`SKRULE08` 二进制格式、编译与激活 100% 同源） | `product_rule_storage_posix.inc`（文件/目录 `fsync` + 同目录 `rename`） | `product_rule_storage_win32.inc`（UTF-16 转换 + 同目录临时文件 + `FlushFileBuffers` + `MoveFileExW`） |
| **网络快照与流老化** | `product_network_snapshot.c`、`product_flow_expiry.c`、`product_flow_fast_aging_hook.c` | Linux `product_linux_network.c` / Android 外部发布；`timerfd` 触发 expiry 中断 | 与 Android 共用外部 `product_network_snapshot_publish`；Win32 `PRE_INPUT` 跟踪同一共享绝对 deadline 触发同一 `product_flow_expiry_node` |
| **二进制观测编码与导出** | `product_observation.c`、`product_blocked_observation.c`、`sakamoto_product_observation.h`（`v13` Flow `1,688 B` / `v8` Blocked `456 B` wire 布局同源） | `product_observation_endpoint_posix.c` + `product_observation_transport.c`（UDS + `memfd` / `svm_msg_q`） | `product_observation_transport_win32.c`（同进程每通道 64 槽 SPSC 环，Rust 原样零转换读取同一二进制记录） |
| **三方引擎闭包** | `third_party/{rax,libprotoident,mbedtls,cares}` | 原编译闭包 | 同一 `rax` 分配器、540 个 LPI TCP/UDP 特征对象、同一产品裁剪 `mbedtls`（AES-GCM/TLS1.2/X.509）与 13 单元 `c-ares` 纯 DNS wire 子集（`CARES_STATICLIB`） |

### 2. 四轮实机踩坑与已验证工程规则（供正式工程化直接复用）

1. **必须使用 LLVM `lld`（`-fuse-ld=lld`），严禁使用 GNU BFD `ld` 链接含 Clang 原生 `.tls` 的 PE DLL**：GNU BFD `ld` 会把 Clang 生成的 COFF `IMAGE_REL_AMD64_SECREL` 误写入 PE `.reloc` 的 `HIGHLOW` 基址重定位项，在 Windows 11 ASLR 加载后首次访问 `__os_thread_index` 即崩溃 `0xC0000005`；改用 `-fuse-ld=lld` 后仅含合法 `DIR64` 重定位，ASLR 下多核 `.tls` 100% 稳定。
2. **PE 导出面须同时配置 `.def` 与 `-DCJSON_HIDE_SYMBOLS`**：`vppinfra/cJSON.h` 在 `_WIN32` 下默认声明 `__declspec(dllexport)`，即使加了 `--exclude-all-symbols` 与 `.def` 仍会额外泄漏 79 个 `cJSON_*` 导出符号；定义 `CJSON_HIDE_SYMBOLS` 后 PE 导出表精确收敛为声明的 C ABI 入口。
3. **构造器防丢与 `vlib_trace_filter` 空链保护**：仅含 `__attribute__((constructor))` 的 VPP 节点/初始化对象若打入静态 `.a` 会在 `--gc-sections` 之前整文件丢弃，须作为 `OBJECT` 库或仅对注册归档包裹 `--whole-archive`；同时在不加载 `vnet` classifier/bpf 插件时，上游 `vlib_trace_filter_function_init` 会解引用空注册链触发 `0xC0000005`，须补齐空链判空保护。
4. **跨栈协程（Win32 Fiber）与同栈错误回滚（64 位 `clib_longjmp`）严格分治**：`VLIB_NODE_TYPE_PROCESS` 统一走 `ConvertThreadToFiberEx` / `CreateFiberEx` / `SwitchToFiber`；而 `vppinfra/serialize.c` 与 `vlib_main_loop_exit` 的非协程 `clib_longjmp` 会传递高于 4 GiB 的 64 位 `clib_error_t *` 指针，不能直接依赖仅传 32 位 `int` 的 Win64 CRT `longjmp`，须在 `clib_longjmp_t` 结构内旁路保存完整 64 位 `uword` 且严禁跨 Fiber 调用。
5. **UCRT / MinGW 头文件顺序与符号隔离清单**：Windows 构建须确保打补丁的 `vlib/vppinfra` include 路径先于上游 VPP（仅从上游补齐 `<vnet/...>` 纯报文结构声明，防止混入 Linux `mman`/TLS 头）；`vppinfra/clib.h` 在 `_WIN32` 下禁定义 `CLIB_UNIX`；`vppinfra/string.h` 自带 4 参数 `strtok_s` 等 `*_s` 函数须通过宏前缀与微软 UCRT 3 参数 `strtok_s` 隔离；日志锁使用 `_lock_file` / `_unlock_file` 替代 POSIX `flockfile`；`dlmalloc.h` 须 `#undef FORCEINLINE` 并将其 `mspace_get_aligned` / `clib_mem_trace` 中的 `unsigned long` 改为 `uword`；`format.c` 须区分有符号/无符号 `va_arg` 防止第 31 位符号扩展污染高 32 位。
6. **新平台包源须同时贯穿 Admission 与 Origin Completion 两端**：仅新增完成回调仍会被 `product_packet_settle()` 与图入口外部 admission 拒收；须通过统一的 `product_graph_origin.h` 将 `WINDOWS_FILTER` provenance/obligation 纳入单包与批量完成协议，共享同一套租约结算、包池释放与三项债务记账。
7. **双线程 Worker 生命周期与 TLS 摘链顺序**：`vlib_frame_queue` 须在 `worker_0` 与两份 `vlib_main_t` 就绪并停在启动 barrier 内之后创建；`thread 0` 独占 `WSAPoll`，`worker_0` 使用独立 auto-reset Event 接收 handoff 与 barrier 唤醒；停机时不能沿用 Unix“永久扣死 barrier”，而应在 barrier 内置退出标志后释放让 worker 自然退出，并在 `worker_0` 线程退出销毁 PE TLS 之前先将其线程堆记录从 VPP 全局堆链表摘除，主线程 `join` 后再统一 `MEM_RELEASE`。
8. **C++ `libprotoident` 静态运行时收敛与 Named Pipe 权限回读**：静态链接 MinGW C++ 运行时可彻底消除 `libstdc++`/`libgcc_s`/`libwinpthread` 外部 DLL 依赖，DLL 卸载前应在 `worker_0` join 后显式清理 LPI 全局注册表而非依赖 CRT `atexit` 顺序；Windows Named Pipe 会将 SDDL 中的 `GA` 映射为文件对象 `FA`，权限自检应按句柄回读受保护 DACL（`D:P` + 当前用户 SID / `BA` / `SY`）与 `PIPE_REJECT_REMOTE_CLIENTS` 校验。
