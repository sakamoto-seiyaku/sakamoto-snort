# Android v1 发布门禁与签名契约（SAKAMOTO-59）

本文档定义 Sakamoto 个人防火墙 Android v1（VPP-native C 数据面 + Rust 原生 `NSH` 4-Tab UI + 独立前台特权服务 `:runtime`）的正式发布门禁、零调试后门校验、双模式真机验收基线，以及对外正式发布时注入生产签名密钥的精确流程。

## 1. v1 Release 交付范围

- **唯一数据面主线（[ADR-0001](../adr/0001-arch-vpp-c-datapath-no-cpp.md)）**：arm64 VPP-native C 插件 `libproduct_core_plugin.so`（`android-api31-arm64` 精简 release profile，`testFaultHooks=OFF`，零测试符号/零 fault hooks）与 Rust `libsakamoto_product_core.so`、JNI 桥接 `libsakamoto_runtime_control.so`。
- **原生 UI 与独立服务解耦（[ADR-0002](../adr/0002-arch-nsh-ui-and-service-boundary.md)）**：`MainActivity`（主进程）承载 Rust 原生 `NSH` 4-Tab 界面（`libnsh.so`），通过应用私有 Unix Domain Socket（`files/product-control/control.sock`，权限 `0600`、`SO_PEERCRED` 同 UID 校验）与独立进程 `:runtime` 内的 `RuntimeService` / `VpnService` 通信；UI 崩溃或强杀不影响后台持续防护。
- **双模式覆盖**：
  - **Root 模式（NFQUEUE）**：KernelSU 授权 + `iptables` `sakamoto_product` 链挂载与停机清零（`residual_chains == 0`）。
  - **VPN 模式（免 Root）**：Android `VpnService` 本地 `tun` 接口 + lwIP direct egress（[ADR-0006](../adr/0006-datapath-vpn-lwip-direct-egress.md)）。
- **控制面与观测面（[ADR-0003](../adr/0003-control-unified-rule-priority-and-ownership.md) / [ADR-0004](../adr/0004-control-sqlite-bounded-observation.md) / [ADR-0007](../adr/0007-dns-application-filtering-and-proxy.md)）**：全序统一优先级规则集（上限 256 条规则 / 256 条域名条目）、内置标准规则包 `sakamoto-standard-v1`、`sakamoto-config-v1` JSON 导入导出、有界 SQLite 分页活动/DNS 记录，以及默认系统解析器 + 可选自定义上游 DNS 代理。

## 2. 构建变体与零调试后门门禁

| 变体 | 构建脚本 | `testFaultHooks` | 签名来源 | 用途 |
| --- | --- | --- | --- | --- |
| `debug` | `app/android-runtime/scripts/build-debug-apk.sh` | `ON` | Lineage `testkey` | 研发调试及 `check_release_hygiene.py` 正向基线对照 |
| `release-candidate` | `app/android-runtime/scripts/build-release-candidate-apk.sh` | `OFF` | Lineage `testkey`（与设备既有测试装同源） | 零调试后门、同源覆盖升级（`adb install -r`）真机验收 |
| `final-release` | `app/android-runtime/scripts/build-final-release-apk.sh` | `OFF` | **强制外部注入生产 keystore**（fail-closed） | 正式对外发布 APK（`sakamoto-runtime-release.apk`） |

`release-candidate` 与 `final-release` 共享 100% 相同的源码、Manifest（`app/android-runtime/src/main/AndroidManifest.xml`，无 `android:debuggable`，无 `DebugControlActivity`）、Release Java 源集与原生库载荷，唯一差异是最终 `apksigner` 签名密钥。

### 强制门禁清单（全部必须通过）

1. **Fail-closed 签名入口**：未提供 `ANDROID_RUNTIME_RELEASE_SIGNING_KEYSTORE`、`ANDROID_RUNTIME_RELEASE_SIGNING_ALIAS`、`ANDROID_RUNTIME_RELEASE_STORE_PASS_FILE` 时，`build-final-release-apk.sh` 必须非零退出且不生成伪密钥或测试签名包。
2. **零调试后门静态卫生检查（`tests/android/check_release_hygiene.py`）**：
   - Release DEX 中 0/24 调试标记，不含 `DebugControlActivity`、`DebugRuntimeControlBackend`、`*Probe`、`ReleaseDiagnosticsExport`、`RuntimeEvidenceFormatter`、`DevActivity`、`TestAgent`；
   - `libnsh.so` 不含 `TestAgent`；
   - `libproduct_core_plugin.so` 与未剥离符号对照通过，0/30 测试标记、0 测试符号、0 `product_vpn_tun_return_held` 调用，且保留真实 Root 标记；
   - `libsakamoto_product_core.so` 不含测试存储标记（`retention-test.json`）。
3. **VPP Release Profile 契约（`tests/android/s196-android-vpp-release-profile-contract-test.sh`）**：确认 `android-api31-arm64` 关闭 server multiarch 与 IPsec、启用 Android idle profile。
4. **签名完整性校验**：`apksigner verify --verbose --print-certs` 对 `sakamoto-runtime-release.apk` 与 `sakamoto-runtime-release-candidate.apk` 全部通过（v2/v3 签名校验通过）。
5. **Pixel 6a 零后门双模式真机全链路验收（`tests/device/s59-v1-release-acceptance.py`）**：
   - 覆盖安装（`install -r`，严禁 `uninstall`）保留既有 `overall.sqlite3`、`rules.conf` 与 KernelSU 授权；
   - 负向安全验证：`am start -n com.sakamoto.snort.androidruntime/.DebugControlActivity` 被系统拒绝，且 `run-as com.sakamoto.snort.androidruntime` 因非 debuggable 被拒绝；
   - Root 模式 + VPN 模式经纯 NSH 4-Tab UI 与宿主机独立 HTTP/DNS 对端流量完成允许/域名阻断/端口阻断/DNS 代理与阻断、Tab 3 连接与 DNS 记录及 SQLite 落库、Tab 4 JSON 导出与 `health.ping`、强杀 UI 进程验证 ADR-0002 `:runtime` + `libvpp_runtime.so` 持续存活与自动重连、停机零残留（`iptables` 链 = 0、无残留 `tun` 接口）及设备数据逐字节还原。

## 3. 本次发布验证实测记录（SAKAMOTO-59）

> [!NOTE]
> 以下为本次发布流水线验证（含临时本地验证 keystore 的 `final-release` 流水线演练与同源 `release-candidate` Pixel 6a 真机双模式验收）的实测摘要。**临时验证 keystore 仅用于验证签名流水线并已在验收后彻底清除，不构成对外正式分发签名。**

- **基线提交**：`0f0e89fb07921caaf5fb707a150bf78738c726ea`（已合入 SAKAMOTO-334；包含本分支 Root 孤儿 TCP 重传双层零泄漏修复 `RootNfqueueFirewallController.java` + `product_packet_graph.c`；VPP 固定源码基线 `9258530f3804a152578ce11cc7c8a1e9eab88ed0`）
- **APK 产物与 SHA-256**（输出目录 `/home/js/Git/sakamoto/sakamoto-snort/build-output/s59-android-release/`）：
  - `rc/sakamoto-runtime-release-candidate.apk` (`versionCode=1796481790`)：`1043fc7c68a8f29e7d7a6989b415ea9fefae7e4c48c7d8bb483750a15aa51c2b`
  - `final-release/sakamoto-runtime-release.apk` (`versionCode=1796481802`，临时本地验证 keystore 签发并已清除私钥)：`cd50579b2251059afab677fdec3db34f7884c4383fd8fe529393fb8fb42c6778`
  - `release-symbols/libproduct_core_plugin.so`：`80482325178345a460fb1ed1dcb483e0a5932268a8789828234768bd148a8f02`
- **Fail-closed 与静态卫生门禁**：
  - `build-final-release-apk.sh` 缺失/非法签名输入校验（`KEYSTORE`、`ALIAS`、`STORE_PASS_FILE`、`KEY_PASS_FILE`）：全部非零退出且不创建任何伪密钥或输出产物（由 `tests/android/s59-v1-release-gate-contract-test.sh` 自动回归验证）
  - `apksigner verify --verbose --print-certs`：**PASS**（`sakamoto-runtime-release-candidate.apk` 与 `sakamoto-runtime-release.apk` 均通过 APK Signature Scheme v3 校验，RSA-2048，1 个签名者；证据见 `rc/apksigner-verify.txt`、`final-release/apksigner-verify.txt`）
  - `tests/android/check_release_hygiene.py`：**PASS**（对照同源 `sakamoto-runtime-debug.apk` `versionCode=1796481777` 双向校验：两份零后门包均为 `Release DEX: 0/24 markers`、`debug classes: 0`、`hook invokes: 0`、`packaged VPP: 0/30 markers`、`Rust retention sidecar markers: 0`、`exact APK match after strip; test symbols=0; return-hold calls=0`；对照 Debug 包检出 `24/24 DEX markers`、`71 debug classes`、`33 hook invokes`、`30/30 VPP markers`、`1 Rust marker`；证据见 `hygiene/final-release-hygiene.txt`、`hygiene/rc-hygiene.txt`）
  - 宿主机与核心回归门禁：**PASS**（`tests/run-core-regression.sh --host`、`sakamoto-product-http-policy-integration-test` 含 `root_orphan_retransmit` 回归、`sakamoto-product-policy-batch-test`、`product_platform_boundary_test.py`、`s233_production_rules_test.py`、`android-runtime-contract-test.sh`、`s172-product-lifecycle-contract-test.sh`、`s196-android-vpp-release-profile-contract-test.sh` 及 `tests/run-core-regression.sh --pixel6a` `gen=3232/3233` 全部通过）
- **Pixel 6a (`28201JEGR0XPAJ`) 真机双模式验收**：
  - 验收脚本：`tests/device/s59-v1-release-acceptance.py --phase all`
  - 证据目录：`/home/js/Git/sakamoto/sakamoto-snort/build-output/s59-android-release/pixel6a-acceptance/`（汇总 `acceptance-result.json`）
  - 验收结论：**PASS**（原地 `adb install -r` 安装 `sakamoto-runtime-release-candidate.apk`，设备安装 SHA-256 与本地逐字节一致，既有 `overall.sqlite3` / `overall.json` / `rules.conf` 与 KernelSU `u:r:ksu:s0` 授权完整保留；负向安全校验确认 `DebugControlActivity` 不存在且 `run-as` 非零退出返回 `package not debuggable`；Root 模式 `gen=3234` 与 VPN 模式 `gen=3235` 均通过纯 NSH 4-Tab UI 完成允许 HTTP / 广告域名 `ads.doubleclick.net` 阻断 / TCP 端口 `18082` 阻断 / 自定义 DNS 代理放行与严格 `REFUSED (rcode=5)` 阻断、Tab 3 连接与 DNS 记录及 SQLite 落库、Tab 4 `sakamoto-config-v1` 导出与 `health.ping`、ADR-0002 强杀 UI 进程（`16484 -> 18595`）期间 `:runtime (16510)` 与 `libvpp_runtime.so (16890)` 持续存活并维持阻断且自动重连、Root 切 VPN 规则完整保留；全链路停机前与停机后双窗口累计零泄漏审计 `http_allow_unexpected=0`、`http_block_total=0`、`dns_blocked_leaks=0`、`denied_domain_conns_flipped=0`（Root 模式 `ads.doubleclick.net` 孤儿重传 13 包全程保持 `uid=12632, actual_action=2 DROP` 且零包穿透对端），停机零残留 `residual_iptables_chains=0` / `residual_tun_interfaces=[]`，设备历史文件已原子校验并逐字节还原）
  - 验收后设备状态：已保留安装 `sakamoto-runtime-release-candidate.apk`（SHA-256 `1043fc7c68a8f29e7d7a6989b415ea9fefae7e4c48c7d8bb483750a15aa51c2b`），处于干净 `state=stopped, mayBeActive=false, residual_iptables_chains=0, residual_tun_interfaces=[]`，验收前备份文件已逐字节恢复。

## 4. 正式对外发布注入生产 Keystore 的精确步骤

严禁将任何生产 keystore、私钥或密码文件提交至 Git 仓库或持久留在 `build-output/` 中。正式对外签发时，由发布操作员在安全环境中准备生产签名材料并执行：

```bash
# 1. 构建零后门 Release 原生 stage 与未剥离对照符号（复用固定 VPP stage 与干净源码）
SAKAMOTO_VPP_STAGE_DIR=/path/to/product-vpp-android-stage \
SAKAMOTO_VPP_SOURCE_DIR=/path/to/pinned-vpp-clean \
SAKAMOTO_VPP_PYTHONPATH=/path/to/ply \
SAKAMOTO_ANDROID_PRODUCT_STAGE_DIR=/path/to/release-stage \
SAKAMOTO_ANDROID_PRODUCT_SYMBOLS_DIR=/path/to/release-symbols \
bash app/android-runtime/scripts/build-release-candidate-apk.sh --stage-only

# 2. 注入生产 keystore 与只读权限（0600）密码文件，运行 fail-closed 正式签名构建
export ANDROID_RUNTIME_RELEASE_SIGNING_KEYSTORE=/secure/path/sakamoto-release.jks
export ANDROID_RUNTIME_RELEASE_SIGNING_ALIAS=sakamoto-release
export ANDROID_RUNTIME_RELEASE_STORE_PASS_FILE=/secure/path/store.pass
# 若 key 密码与 store 密码不同，额外导出：
# export ANDROID_RUNTIME_RELEASE_KEY_PASS_FILE=/secure/path/key.pass

SAKAMOTO_ANDROID_PRODUCT_STAGE_DIR=/path/to/release-stage \
SAKAMOTO_ANDROID_APK_OUTPUT_DIR=/path/to/release-apk-out \
bash app/android-runtime/scripts/build-final-release-apk.sh --apk-only

# 3. 签发后强制校验签名与零调试后门卫生门禁
apksigner verify --verbose --print-certs \
  /path/to/release-apk-out/sakamoto-runtime-release.apk

python3 tests/android/check_release_hygiene.py \
  /path/to/release-apk-out/sakamoto-runtime-release.apk \
  /path/to/debug-apk-out/sakamoto-runtime-debug.apk \
  /path/to/release-symbols/libproduct_core_plugin.so
```

## 5. 已知 v1 边界与限制

- **目标 ABI 与系统版本**：v1 仅交付 `arm64-v8a`，`minSdk=31`（Android 12+），`targetSdk=36`。
- **Root 授权前提**：Root 模式依赖 KernelSU 超级用户授权；如用户卸载重装 APK 可能重置 KernelSU 授权，需在 KernelSU 管理器中重新开启。
- **VPN 异步归因窗口（[ADR-0008](../adr/0008-platform-android-vpn-async-uid.md)）**：Android VPN 模式通过系统服务异步解析连接 UID，首包瞬态窗口遵循 ADR-0008 明确契约。
- **DNS 关联执法边界（[ADR-0007](../adr/0007-dns-application-filtering-and-proxy.md)）**：v1 已支持应用级 DNS 过滤、可选加密/自定义上游代理与协议目标域名（HTTP Host / TLS SNI / QUIC SNI / SOCKS）直接执法；`Domain-IP Association` 当前仅采集有界候选证据，关联执法延后至后续版本。
- **按应用 UID 绑定生效**：VPP 数据面按具体应用 UID 索引并编译生效规则（`UID_ANY` 模板规则需通过应用绑定或在 Tab 2 指定具体 UID 生效）；Root 模式 NFQUEUE 针对已纳管应用 UID 挂载，VPN 模式对全部入 TUN 应用流量生效。
- **签名迁移注意**：从开发/RC（Lineage testkey）迁移到对外生产 keystore 签名的正式包时，因 Android 包签名变更无法 `install -r` 原地覆盖，需先在 Tab 4 导出 `sakamoto-config-v1` JSON 备份规则，再全新安装正式包并导入恢复。
