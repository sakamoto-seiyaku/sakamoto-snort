# 编译缓存与空间

## 编译（Build Cache v2.1）

- 使用 Android／Host Product builders 与两级共享编译缓存（Build Cache v2.1，`tools/product/build-cache.sh` / `tools/product/build-cache.py`）：
  - **Tier 1（跨 worktree 共享对象缓存）**：
    - 有界 4 GiB 宿主机 `ccache`（`${XDG_CACHE_HOME:-$HOME/.cache}/sakamoto-snort/ccache`，可通过 `SAKAMOTO_CCACHE_DIR` 覆盖或 `SAKAMOTO_DISABLE_CCACHE=1` 禁用），`product_configure_ccache` 自动导出 `CCACHE_BASEDIR`、`CCACHE_NOHASHDIR=1` 与 `hash_dir=false`，跨 worktree 复用 C/C++ 编译单元。
    - 有界 8 GiB 宿主机 `sccache`（`${XDG_CACHE_HOME:-$HOME/.cache}/sakamoto-snort/sccache`，可通过 `SAKAMOTO_SCCACHE_DIR` / `SAKAMOTO_SCCACHE_MAX_SIZE` 覆盖或 `SAKAMOTO_DISABLE_SCCACHE=1` 禁用），打开 `cargo/*` 槽位时自动导出 `RUSTC_WRAPPER` 与 `CARGO_INCREMENTAL=0`（未安装时无感降级）。
  - **Tier 2（按 checkout 隔离的命名槽位与热目标克隆）**：位于 `<repo_root>/build-output/.cache-v2/`，按固定命名槽位管理并持有排他 `flock` 与单份 `flavor-manifest.json`（如 `cargo/host`、`cargo/android-arm64`、`cargo/deb-debian13`、`cargo/deb-ubuntu2604`、`host/vpp-native`、`android/arm64-production`、`android/arm64-debug-fault-hooks`、`apk/bytecode`、`android/vpp-stage`），不随发布目录变更而重建，避免多 worktree 共享同一 `CARGO_TARGET_DIR` 或 CMake 目录产生指纹乒乓。二级 worktree 首次打开空 `cargo/*` 槽位时，在主 checkout 对应槽位持有非阻塞共享 `flock` 下经 `cp -a --reflink=auto` 拷贝到 `.seed.<pid>` 后原子 rename 完成热克隆（可通过 `SAKAMOTO_DISABLE_WARM_CLONE=1` 关闭；主槽位加锁、符号链接或元数据无效时自动拒绝并回退冷初始化）。
  - **Cargo 开发构建与链接加速**：根 `Cargo.toml` 通过 `[profile.dev.package."*"] debug = 0` 削减第三方依赖调试信息体积；`tools/product/toolchain-env.sh` 在检测到宿主机 `mold` 与 `clang` 时按目标三元组动态启用 `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER` 与 `-C link-arg=-fuse-ld=mold`（可通过 `SAKAMOTO_DISABLE_MOLD=1` 关闭；不影响容器／交叉编译且不注入破坏 `sccache` 的 worktree 路径重映射）。
  - **并行零拷贝双发行版 DEB 构建**：`packaging/deb/docker-build-and-verify.sh` 使用只读宿主机 `CARGO_HOME` 符号链接（免拷贝 `registry`/`git`）、非 root `-u "$(id -u):$(id -g)"`、静态宿主机 `sccache` + 共享 `SCCACHE_DIR` 与持久 `cargo/deb-<distro>` 槽位，多发行版默认 `--parallel` 并行构建与容器验收（可用 `--serial` 回退串行）。
  - **工具链发现**：通过 `tools/product/toolchain-env.sh` 便携解析 Android SDK/NDK/build-tools、`android.jar`、带 `ply` 的 Python 解释器及 Rust `sccache`/`mold` 环境；不硬编码机器路径，也不逐任务复制 SDK/NDK。
  - **Host 回归树**：复用 `build-output/host-tests` 与 `cargo/host` 缓存槽，通过单一入口 `tests/run-core-regression.sh --host` 运行离线 Rust workspace、原生 C/CTest 及宿主机 Python 契约套件。
- 缓存按 checkout、槽位、平台／ABI／API、工具链与 VPP 身份隔离；不以完整业务源码身份或发布路径分键。源文件、生成头和选项变化交由 Ninja／Cargo 跟踪，缓存命中不跳过现有输入与产物校验。
- 只构建受影响目标；不例行 `cargo clean`、`--clean-first` 或删除缓存。冷构建仅用于明确的失效诊断／隔离测试，限定目录并说明原因。
- 保持 HEV 编译输入、生成 VAPI 路径及未变文件时间戳稳定；复用现有 APK 字节码（`apk/bytecode`）、VPP 生成与配置缓存。
- 同槽位写入通过排他 `flock` 串行；Android stage 经临时目录原子发布（atomic staging publish），strip 仅作用于发布副本。相同发布文件由 `output_storage.py` 共享只读副本，更新用新文件原子替换，不链接可变编译输出。
- 自定义缓存仅可位于本 checkout 的 `build-output` 下，遵守 `build-cache.py` 的归属与路径校验。

## 复验

仅构建／缓存机制、缓存身份变化或复用异常时，验证受影响平台：相同输入、不同发布目录，第二次零 Rust 编译、零 Ninja 构建动作，编译文件时间戳及原生产物内容不变。同一机制与身份的有效证明直接复用，不逐票／逐轮重做。

复用检查入口：`tests/run-core-regression.sh --host`、`tests/host/s359_build_cache_v2_test.py`、`tests/host/product_build_cache_test.py`、`tests/android/check_build_cache.py`、`tests/android/check_apk_build_cache.py`；所需 VPP/NDK 输入按当前 builder 提供，只运行受影响项。

## 保留与清理

- 每任务一个输出根；复用已有产物和采集，不重复保存完整 stdout、累计日志或整仓快照。源码优先用提交与必要差异回溯。
- 验收、诊断及恢复未完成前保留必要原件；完成后默认仅留命令、源码／工具链身份、结论、关键测量与失败原因，以及 Git 未覆盖的必要源码。
- 当前交付及依赖、有效编译缓存及依赖、协调锁、一份有效原始数据恢复基线保留。额外原件须有未闭合问题、明确复核或用户要求。
- 默认清理本任务已结束的临时二进制、符号副本、抓包、测试数据库、全量导出与重复备份；不以“证据”为由永久累积。精简文本摘要不承诺历史原始数据的离线重验。
- 使用 `clean-build-output.py`，先预览，再对同一范围加 `--apply`；同根目录中的当前交付及恢复基线须显式 `--keep PATH`。跨任务清理须有相应授权，禁止整删 `build-output`。

```sh
rtk proxy python3 tools/product/clean-build-output.py --root build-output/TASK --finished --keep build-output/TASK/DELIVERABLE --keep build-output/TASK/BASELINE
```

仅在产生／清理输出时测量相关目录的实际分配空间；异常增长先定位。权限受限时保留已完成结果，报告具体路径及处理命令，不追加全盘扫描、重复构建或审计材料。

依据：[Cargo 缓存](https://doc.rust-lang.org/cargo/reference/build-cache.html)、[CMake 构建](https://cmake.org/cmake/help/latest/manual/cmake.1.html#build-a-project)、[GitHub 缓存与产物](https://docs.github.com/en/actions/concepts/workflows-and-actions/dependency-caching#artifacts-versus-dependency-caching)。任务结束后的保留范围为本仓库约定。
