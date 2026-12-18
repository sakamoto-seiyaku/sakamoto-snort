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
  -p sakamoto-product-store --features test-fault-hooks --test observation_retention -- \
  --exact real_clock_reconciliation_preserves_fresh_details_across_close_and_generations_fast

# 3. 原生 C 测试与 CTest 契约
cmake --build build-output/host-tests --parallel --target <target>
ctest --test-dir build-output/host-tests --parallel "$(nproc)" --output-on-failure -R "^(<regex>)$"

# 4. 单个宿主机 Python 契约或 Android 静态 shell 契约（零字节码）
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest tests/host/<suite>.py
bash tests/android/<contract>.sh
```

### Android / 真机 L1 快验决策树（Android / Device L1 Fast-Check Decision Tree）

按改动层先跑秒级 L1 快验，全部全绿后再升级到完整 APK 打包或真机回归：

- **仅 Java 改动**（`--check-java` 仅验证 Java 编译，零 native stage、零 NDK/Rust/VPP 构建、零 `d8`/签名与版本号改动；若涉及 `AndroidManifest.xml` 或资源改动，需在 `--check-java` 通过后再执行 `--apk-only` 验证 `merge-debug-manifest.py` + `aapt2`）：
  ```sh
  # NSH Java 直接读取根 Cargo.lock 锁定的本机 Git 对象（${CARGO_HOME:-$HOME/.cargo}/git/db），无需启动 Cargo。
  # Debug 与 Release-Candidate 双变体 javac 快验（约 3–5s，拦截语法错误与 Debug-only 类泄漏）
  bash app/android-runtime/scripts/build-debug-apk.sh --check-java
  ANDROID_RUNTIME_BUILD_VARIANT=release-candidate bash app/android-runtime/scripts/build-debug-apk.sh --check-java
  # 仅复用同一原生变体、NSH revision 和完整 ELF 摘要匹配的 stage；旧清单需重新 --stage-only
  SAKAMOTO_ANDROID_PRODUCT_STAGE_DIR=<stage> bash app/android-runtime/scripts/build-debug-apk.sh --apk-only
  ```
- **仅 Python 真机脚本改动**（1 秒静检 + 复用已安装 APK 定向单模式联调）：
  ```sh
  # 1. 宿主机 1 秒静态跨层契约检查（NSH UI / DebugControlActivity / UDS CLI / --help）
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest tests/host/device_script_surface_contract_test.py
  # 2. 真机联调：s332 可省略 --apk 复用已安装 Debug APK 并按 --mode 定向单模式（保留设备锁、备份还原与全量断言）
  PYTHONDONTWRITEBYTECODE=1 python3 -B tests/device/s332-debug-query.py --serial <serial> --mode root-only|vpn-only --output <dir> --host-artifact <host_dir> --endpoint <peer_ipv4>
  #    s59 仅支持 --phase all|vpn-only，且必须显式传入 --apk <rc_apk> 与 --endpoint <peer_ipv4>
  PYTHONDONTWRITEBYTECODE=1 python3 -B tests/device/s59-v1-release-acceptance.py --serial <serial> --apk <rc_apk> --endpoint <peer_ipv4> --phase vpn-only --output <dir>
  ```
- **Native C / Rust / JNI 改动**：先跑对应 Rust/C L1 快验，再执行完整构建（`--stage-only` + `--apk-only`）+ L2 宿主机门禁（`bash tests/run-core-regression.sh --host`）+ L3 全量真机门禁（`bash tests/run-core-regression.sh --pixel6a` / `tests/device/s59-v1-release-acceptance.py --phase all`）。
- **诊断取证提示**：排查故障时优先通过一次只读探针收齐当前假设所需的关联状态（如服务状态、日志与进程上下文），避免为逐项读取信息反复串行往返。

## L2 — 宿主机默认回归门禁（提交与交付前必跑）

```sh
bash tests/run-core-regression.sh --host
```

- 在独占锁内复用 Host 与 HEV 构建树，预构建原生 fixture，再运行 CTest 和 Shell/Python 契约。覆盖根 `Cargo.lock` 锁定的 11-crate workspace、文档测试、显式 `test-fault-hooks` 测试（含 Store 的 200ms 快速对账）、Release 配置、Android Debug/RC Java 编译及架构边界。测试归属见 [Host 清单](../../tests/host/gate/inventory.toml)。
- 60 秒真实墙钟对账长跑保留为显式 `--ignored` 浸泡测试，不阻塞日常 `--host` 门禁，发版或修改时钟对账逻辑时可单独复验：

```sh
CARGO_TARGET_DIR=build-output/.cache-v2/cargo/host cargo test --offline --locked \
  -p sakamoto-product-store --test observation_retention -- \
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
