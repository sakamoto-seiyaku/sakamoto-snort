## 执行与子代理纪律

- 默认由主线程端到端完成任务，对整体正确性、真实验证和最终交付负责。
- 仅当用户明确要求，或当前有效的用户 goal 明确要求启用子代理时，才在相应角色范围内委派；不因任务复杂或技能分工描述自行扩大授权。
- 启用实施子代理时，同一交付任务只有一名端到端实施者，负责代码、测试、构建与真实入口验证，禁止按阶段拆出多名执行者；交付前须基于固定基线与实际候选提交运行全新上下文的双轴（Standards／Spec）只读独立审查，先确认基线与候选有效且差异覆盖本任务全部应审改动，不得把空 diff 当作审查通过，主线程自检亦不得标为独立审查。
- 尽早贯通包含 UI、宿主、控制提交与独立读取的真实最小交付链，不以多轮静态审核或单元通过替代真实链路验收。
- 每个失败先区分产品、断言／脚本与环境问题；修复后须验证同一操作与核心断言，不重放已提交成功的操作，不通过弱化断言制造通过。同类阻塞第 3 轮仍未解决或累计耗时达到 1800 秒（跨脚本、代理与交接单调累计），必须停止局部“修补→构建→补验”循环，转入覆盖共享模块、关联入口与正负场景的统一诊断，收齐根因与共同修复方案后再续行。
- 保留无关未提交改动，遵守数据安全、服务生命周期与信号安全约束，未经要求不擅自 push 或打 tag。
- 探索与实施默认批量并行调用 `read_file`/`edit_file` 与合并只读探针，避免串行单文件/单符号轮次；触发完整 APK 构建或真机全量回归前，必须先跑通对应 L1 快验（`cargo check`/`javac`/单测/契约）。

## 产品与技术边界

- **跨平台范围**：Linux 与 Android 双端个人防火墙同等推进，持久产品原则见 [docs/product/PRODUCT_CONSTRAINTS.md](docs/product/PRODUCT_CONSTRAINTS.md)。
- **数据面唯一主线**：唯一包处理数据面目标是 VPP-native C 主线；旧 Snort C++ 守护进程、宿主模型、测试与构件已彻底移除，严禁恢复、移植、参考任何旧 C++ 组件或添加 C++ 兼容回退；历史 POC 仅作机制证据，不直接导入实验源码。见 [ADR-0001](docs/adr/0001-arch-vpp-c-datapath-no-cpp.md)。
- **原生 UI 与服务边界**：已废除 Tauri/WebView，选定双端 Rust 原生框架 `NSH`（Native Shell）及解耦的后台持久特权服务为目标架构（Android 独立前台 `RuntimeService`/`VpnService` 与 4-Tab NSH 原生 UI、Linux `systemd` 守护服务 `sakamoto-control.service` 与 4-Tab NSH 原生 UI 均已落地，通过本地 UDS `Local Control Endpoint` 通信）。见 [ADR-0002](docs/adr/0002-arch-nsh-ui-and-service-boundary.md)、[GLOSSARY.md](GLOSSARY.md) 与 [Android 生命周期契约](docs/interfaces/ANDROID_RUNTIME_LIFECYCLE_CONTRACT.md)。
- **Android 设备操作**：统一使用仓库内 [`./dev/adb`](dev/adb)，不直接调用外部 `adb.exe` 或依赖兄弟仓库。卸载重装 APK 可能重置 KernelSU 授权，遇到 `root_authorization_required` 先核查并恢复 KernelSU 超级用户开关。见 [dev/README.md](dev/README.md)。

## 编译与空间

- 复用 Build Cache v2（`build-output/.cache-v2/` 命名槽位与跨 worktree 有界 4 GiB `ccache`）与稳定 Host 构建树 `build-output/host-tests`，只构建受影响目标；默认宿主机回归单一入口为 `tests/run-core-regression.sh --host`（覆盖离线 Rust workspace、原生 C/CTest 及 Python 契约套件）；禁止逐任务／轮次重建依赖树、复制 SDK/NDK、例行 `clean` 或整目录删除 `build-output/`。
- 每任务一个输出根，原始采集仅供当前验收／诊断；任务结束保留精简结论、可回溯源码、当前交付及一份恢复基线，用 `tools/product/clean-build-output.py` 先预览再显式 `--keep` 清理临时大文件。见 [docs/agents/build-cache.md](docs/agents/build-cache.md)。
- 验证分层（L1 定向快验 / L2 宿主机门禁 / L3 真机与发布）及提交前自检清单（`shellcheck`、`git diff --check`、边界／信号路径与零 `__pycache__`）见 [docs/agents/verification-tiers.md](docs/agents/verification-tiers.md)。

## Agent skills

### Issue tracker

Issues, Projects/Milestones, `/to-spec` specs, and `/to-tickets` tasks are tracked exclusively in Cartographer (`SKM` team) via the global `cartographer-ops` skill; do not use Plane, maintain repo TODO ledgers, or dual-write specs into `docs/`. Historical Plane `SAKAMOTO-1..380` records and pages are archived read-only under `docs/archived/plane-sakamoto-export/`. See [docs/agents/issue-tracker.md](docs/agents/issue-tracker.md).

### Triage labels

Use the canonical triage and workflow label groups in Cartographer (`SKM` / workspace labels). See [docs/agents/triage-labels.md](docs/agents/triage-labels.md).

### Domain docs

Single-context repo (`GLOSSARY.md` + `docs/adr/`). `docs/archived/` is historical archive only and excluded from default reading. See [docs/agents/domain.md](docs/agents/domain.md).
