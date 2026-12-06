# Verification Tiers & Pre-Commit Self-Check

本仓库采用三级验证分层（Option A：L1 / L2 / L3），在保持断言完整、零 Release 后门的前提下，避免在日常局部迭代中重复执行无关重型验证。

## L1 — 局部定向快验（改动中迭代）

仅运行受当前改动影响的最小目标，复用 [`build-output/.cache-v2/`](build-cache.md) 与 `build-output/host-tests`：

```sh
# 1. Rust 定向编译 / 单测（复用 cargo/host 缓存槽，离线锁定）
CARGO_TARGET_DIR=build-output/.cache-v2/cargo/host cargo check --offline --locked -p <crate>
CARGO_TARGET_DIR=build-output/.cache-v2/cargo/host cargo test --offline --locked -p <crate> [test_filter]

# 2. 仅涉及 test-fault-hooks 测试时显式启用特性（严禁进入默认/Release 构建）
CARGO_TARGET_DIR=build-output/.cache-v2/cargo/host cargo test --offline --locked \
  -p sakamoto-product-core --features test-fault-hooks --test observation_retention -- --exact <test_name>

# 3. 原生 C 测试与 CTest 契约
cmake --build build-output/host-tests --parallel --target <target>
ctest --test-dir build-output/host-tests --parallel "$(nproc)" --output-on-failure -R "^(<regex>)$"

# 4. 单个宿主机 Python 契约或 Android 静态 shell 契约（零字节码）
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest tests/host/<suite>.py
bash tests/android/<contract>.sh
```

## L2 — 宿主机默认回归门禁（提交与交付前必跑）

```sh
bash tests/run-core-regression.sh --host
```

- 覆盖全部离线 Rust workspace 测试、`sakamoto-product-core` 全部非忽略 `test-fault-hooks` 集成测试（含 200ms 真实时钟快速对账测试）、6 个原生 C 测试、8 个 CTest 契约、4 个 Android 静态 shell 契约与 9 个宿主机 Python 契约套件。
- 60 秒真实墙钟对账长跑保留为显式 `--ignored` 浸泡测试，不阻塞日常 `--host` 门禁，发版或修改时钟对账逻辑时可单独复验：

```sh
CARGO_TARGET_DIR=build-output/.cache-v2/cargo/host cargo test --offline --locked \
  -p sakamoto-product-core --test observation_retention -- \
  --ignored --exact real_clock_reconciliation_preserves_fresh_details_across_close_and_generations
```

## L3 — 真机与发布门禁（按变更范围执行）

Host PASS 不等于真机、产品或发布 PASS。涉及 Android 生命周期、数据面、规则/观察闭环或发布产物时，执行真机核心回归或对应专项证据套件（见 [`tests/README.md`](../../tests/README.md) 与 [`docs/testing/README.md`](../testing/README.md)）：

```sh
# 默认 Pixel 6a（或 --device <serial>），经仓库 ./dev/adb 与每设备独占锁执行
bash tests/run-core-regression.sh --pixel6a
bash tests/run-core-regression.sh --device <serial>
```

- 按需通过 `SAKAMOTO_CORE_APK`、`SAKAMOTO_CORE_HOST_ARTIFACT`、`SAKAMOTO_CORE_PEER_IPV4` 指定已有构建与对端地址；若需重装 APK，完成后核查 KernelSU 超级用户授权状态（见 [`dev/README.md`](../../dev/README.md)）。

## 提交前自检清单（Pre-Commit Self-Check）

在提交候选代码进入独立双轴审查（Standards / Spec）前，实施者须完成：

1. **Shell 静态检查**：对所有改动的 `.sh` 脚本运行 `shellcheck -x <script>`（0 告警）。
2. **补丁与空白卫生**：运行 `git diff --check`，确保无尾随空白、冲突标记或多余未跟踪文件。
3. **边界、错误与信号路径**：核查失败退出码、锁释放、`EXIT`/`INT`/`TERM` trap 清理、权限/符号链接失败关闭，以及默认构建下 `cargo check --offline --locked -p sakamoto-product-core`（无 `test-fault-hooks`）无告警且零测试后门泄漏。
4. **零字节码卫生**：所有 Python 入口使用 `PYTHONDONTWRITEBYTECODE=1 python3 -B`，确认工作树内无残留 `__pycache__` 或 `*.pyc`。
