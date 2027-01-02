# 共享 native archive 内容缓存与验收（2027-01-01）

本专题对应 crates/base/build.rs::compile_cached。现有开发工作区与隔离输出可能共用 Cargo build-dir，旧逻辑以 archive mtime 大于所列输入 mtime 作为复用依据；这不是版本身份证据。在旧工作树和不同 feature 的共享缓存互相存在时，尤其会造成源码新、链接原生代码旧，测试断言错误归因业务路径。

## 已确认的实际案例

- 当前等待锁资源239新标签为「等待文件锁释放 / Waiting for file lock to be released」。实际 Rust 集成 exe shell_lifetime-4e04a8faa39a898b.exe 22:46 运行真实 EX，StableUploadSource 返回 Busy，但 239 新标签属性断言失败，0/1 自然101。
- 其主库依赖指纹 6ae5c1682a759ca4 对应 build-script dependency LE a3afe653a15cbae0；实际连接 4d1dbde3685876d6/out/cloudsync_cf_shell.lib（21:59:07，UTF-16 旧 Waiting to upload 存在、新文案不存在）。exe 的 UTF-16 原生旧值而 UTF-8 Rust 测试新值同时存在。不能以源码已改或 Cargo 的主crate编译成功当新产品验证。
- 同一当前正确原生archive daf2446640feb1fe/out/cloudsync_cf_shell.lib（22:35:25，新UTF-16值存在、旧值不存在）实际单独链接MSVC CFAPI+Shell夹具，以不同自有 synthetic root 独立测试 fresh/已带FQID/verbatim 路径：EX 原生错误32、state14 HRESULT0、锁仍保持中精确 id2 + v12模块 -239 + 中文标签、释放后 state15 清除且原 flags513保持。独立冲突 state3 flags641（含0x80），EX 14与清除15均S_FALSE、冲突完整属性JSON不变。四实景原生结果自然0；不是先前 Rust integration PASS。

## 维护契约

- native-source-v1 stamp 绑定声明的全部输入**内容**、准确工作目录/checkout、lib name、目标/宿主/profile/SDK、有效 C/C++ 与 archiver 命令参数和环境、已知编译器环境、工具路径/版本元数据。不按文件修改时间判定 archive 内容；仅精确排除每次变化、只负责并行调度的 CARGO_MAKEFLAGS jobserver token，不跳过真实 codegen 参数。
- 复用必须核对输入 key 和实际 archive BLAKE3（流式读取）。缺失、旧格式、部分写入、unknown 或内容不符的 stamp 不准复用；正常重新编译至所属输出目录，不递归删除他席或外部共享缓存。编译完成后独立重新核对输入内容，防止并发编辑被误记录；仅新编译的实际 archive 写出新stamp。
- Cargo 整个 build script 仍受 Cargo 原生依赖/feature/fingerprint 驱动，因此必须保留对应 rerun-if-changed / cc 真实环境依赖；不能通过 touch/tmp copy 或无来源的 archive 覆盖伪造验证。多个 checkout 如需同时构建，需严格使用各自 Cargo 进程所有权，最终交付产物另核验真实 native label/resource。
- BLAKE3 已是项目内部完整性摘要，新增 build-dependency 复用既有 lock package；不是额外重复文件内容哈希，缓存输入/实际 archive 是不同字节域。

## 实测小工程（隔离，不占共享主构建锁）

以当前精确公共 build helper 实际 MSVC/Cargo+BLAKE3 构建 synthetic C++ 函数，同时执行输出程序验证结果：

1. 同内容仅更新 build.rs mtime 强制重新执行 build script，原 archive 完整SHA/mtime/stamp 不变（真实命中）。
2. 保留原源码 size/mtime，C++ 返回值 11 改22，真实重编且实际执行输出22。
3. 在相同mtime的 archive 翻转一位，真实检测并重编、执行22。
4. 实际 CXXFLAGS 改变，输入key改变且重编/执行22。

4/4 自然0。初始未排除 jobserver 的方案曾产生不必要重编，真实分段摘要锁定仅 CARGO_MAKEFLAGS变化，修正后上述实测通过。这证明公用缓存 helper，不代替完整产品重链/239新集成。保留用例日志、最终manifest与运行程序版本对应关系，修改本维护契约时同步更新 AGENTS.md 导航。

## r4 统一重链实际证据

23:20:22 统一测试 exe cloudsync-835737416cc7e25b.exe（144479232B，SHA256 8F2522BFAE63FB2C20533C07B36A18FAC65491DBD224BA95872A964DB8F5D957）物理UTF-16新文案存在、旧 Waiting to upload 不存在；共享新 native archive 95dcacd7146668fc/out/cloudsync_cf_shell.lib SHA256 C1558EDD84BB298248B65835AB9E2B9C3729BD2DAE00BBD74ADF79D0330CD94A 的新标签存在旧不存在、新content stamp实盘存在。此证明统一主crate已经实际链接新原生库；等待 exact shell_lifetime integration 新程序运行结果，不把主crate新标签误称为完整集成验收。

## 合并 integration 的第二个实际边界

同一获授权合并 debug integration 真实自然0、5m06s，shell_lifetime-e3cf2e4ff885b741.exe SHA E5AD7FFA900E0294792E3B8F8E63A5F1A33A43EF66C43B2C1ECC9AA44827C96E / 43483648B，新UTF16标签存在、旧不存在。实际 test 已证明真EX Busy及新的239属性回读、原CF flags不变，但释放后 open_reader 仍返回错误，最新端到端自然101，0/1（1.64s）；不再是陈旧native标签。

独立同一 25de2cdf722724d6 合并原生archive真实 CF root/EX32 实测，state15清自有钟前后同一held与fresh path的full FileID、size9、links1、tag0、attrs0x20、creation/mtime均不变，真实9字节数据 identical；但 ChangeTime 134432910122002357→134432910127945027、genuine per-file NTFS USN V3 21040156312→21040158072。state15 HR0、239真实撤下、sync_transfer_status513仍在、注销0。说明显示属性自身修改确实使旧源版本令牌失效，而非可以普遍关闭USN检查。后续共用 wrapper 应对已知自己发布的等待状态，在真实共享读重新准入并清钟后的准确物理身份/mtime/size/原作用域匹配前提下新取完整版本证据，上传 actual BLAKE3 及后续USN核验保持。该源码变化待下一完整产品测试，不把原生定位当集成通过。

## OUT-19：跨输出目录真实资格验证与 92 核并发基准（2027-01-02）

### 1. 共享缓存协议与安全边界（基于 `d1f27962`）

- 环境变量：`CLOUDSYNC_NATIVE_CACHE`（显式 opt-in 私有/受信任目录；不自动启用未知全局共享缓存）。
- 单文件封包格式（`.archive-v2`）：`CSNATV2\0`（8 B）+ 64 字符十六进制输入 key + `u64` 小端负载长度（8 B）+ 64 字符十六进制 `BLAKE3` 摘要 + 原始 `.lib`/`.a` 负载（总长必须严格等于 `144 + len`）。裸旧版 `.lib`/`.a` 不具备收据资格。
- 发布与恢复语义：经临时文件写完校验并 `sync_all()` 后通过原子 `hard_link` 发布，**绝不覆盖**已存在的条目（包括损坏或截断的 incumbent）；路径拒绝符号链接与 Windows 重解析点（reparse point）。
- **安全边界（强制说明）**：内置 `BLAKE3` 收据与长度/键绑定仅作为**损坏、截断、部分写入与错键隔离栅栏（integrity/corruption fence）**，**不能防御同一 OS 用户（same-UID）下的恶意篡改**——任何与构建进程同 UID 且对 `CLOUDSYNC_NATIVE_CACHE` 有写权限的恶意进程均可伪造合法 `CSNATV2` 封包。因此 `CLOUDSYNC_NATIVE_CACHE` 必须指向受信任的私有/同信任域目录。

### 2. 真实双输出验证发现并修复的跨目录命中缺陷

- **实测根因**：`cc 1.12.0` 的 `EnvSnapshot::apply` 会把完整进程环境复制到 `compiler.to_command()` 与 `try_get_archiver()`（包含 `OUT_DIR`、`CARGO_TARGET_DIR`、`CARGO_MAKEFLAGS`、`NUM_JOBS`、`CLOUDSYNC_NATIVE_CACHE` 以及 Cargo 注入到 `PATH` 的 `<target-dir>/<profile>` 与 `<target-dir>/<profile>/build/.../out`）。此前 `native_input_key` 遍历哈希整个 `command.get_envs()`（仅跳过 `CARGO_MAKEFLAGS`），导致两个全新 `--target-dir` 在相同源码/工具链下输入 key 不一致、跨目录命中率为 0%。
- **修复（不削弱任何编译器溯源）**：
  - `crates/base/build.rs`：`command.get_envs()` 仅按规范序（`BTreeMap`）哈希工具链/SDK/代码生成/feature 相关键（`PATH`/`INCLUDE`/`EXTERNAL_INCLUDE`/`LIB`/`LIBPATH`/`CL`/`_CL_`/`CFLAGS*`/`CXXFLAGS*`/`CPPFLAGS*`/`ARFLAGS*`/`WindowsSdk*`/`VCTools*`/`VSCMD_*`/`OPT_LEVEL`/`DEBUG`/`PROFILE`/`CARGO_CFG_*`/`CARGO_ENCODED_RUSTFLAGS`/`CARGO_FEATURE_*` 等），排除 `OUT_DIR` 等与代码生成无关的会话环境变量；对 `PATH` 仅在工具程序本身不位于当前 `<profile_dir>` 下时剔除 Cargo 注入的 `<target-dir>/<profile>` 运行时 DLL 路径，保留全部 MSVC/SDK/系统工具链目录顺序及二进制元数据（长度 + mtime）。
  - `crates/base/build.rs` 与 `crates/base/native_archive_cache.rs`：正常冷构建未命中（`NotFound`）与热命中保持静默；对损坏、截断、错键或非普通文件拒绝恢复/拒绝覆盖时，输出明确 `cargo:warning=native archive cache refused ...` 与 `cargo:warning=native archive cache publish refused ...; incumbent preserved` 诊断，并安全回退为本地重建。

### 3. 真实隔离双输出四阶段资格实测（Measured）

测试命令：`cargo test -j 128 --locked --target-dir target/seat19-out19-unit -p cloudsync-base --test native_archive_cache -- --nocapture`（退出码 `0`，`3 passed; 0 failed`，测试执行 `141.98s`）。

其中 `real_two_output_qualification::native_cache_real_isolated_two_output_qualification` 直接驱动真实 `rustc` 编译出的 `build_script_build.exe` 与真实 MSVC `cl.exe` / `lib.exe`，在独立沙盒副本中编译 `cloudsync-base` 全部 4 个缓存原生库（`cloudsync_cf_cloud`、`cloudsync_cf_shell`、`cloudsync_cf_sig`、`cloudsync_os_recycle_lookup`），使用全新私有 `CLOUDSYNC_NATIVE_CACHE`，四阶段均实测通过：

| 阶段 | 验证内容（Measured） | 实测结果 |
|---|---|---|
| **1. Cold** | 全新 `target-out-a` + 空白私有缓存目录 | 4/4 生成 `.o` 与 `.lib`，写出 4 个完整 `CSNATV2` `.archive-v2`（魔数/key/长度/BLAKE3 与 `.lib` 逐字节一致），0 警告 |
| **2. Warm reuse** | 全新 `target-out-b`（不同 `OUT_DIR`、不同模拟 Cargo `PATH`、不同 `CARGO_MAKEFLAGS`） | **0 个 C++ `.o` 编译**，4/4 命中缓存，`.lib` 与 Phase 1 逐字节一致、`.native-source-v1` key+BLAKE3 完全一致，0 警告 |
| **3a. Flag miss** | `CXXFLAGS=/DCLOUDSYNC_QUAL_FLAG_MISS=1` | 4/4 干净未命中，4 个新 key，重新编译并新增 4 个封包（共 8 个），不复用旧产物 |
| **3b. Toolchain miss** | `OPT_LEVEL=2`、`DEBUG=false` | 4/4 干净未命中，4 个新 key（与 1/3a 均不同），新增 4 个封包（共 12 个） |
| **3c. Source miss** | 修改隔离副本 `native/signature.cpp` 新增导出符号 `cloudsync_qual_source_miss_marker_v2` | `cloudsync_cf_sig` 干净未命中并重编出新符号与新 BLAKE3（绝不提供旧产物）；其余 3 个未改库继续 0 `.o` 命中缓存 |
| **4a. Corrupt refusal** | 翻转 `cloudsync_cf_sig` 缓存封包末字节 1 bit | 明确输出 `cargo:warning=native archive cache refused cloudsync_cf_sig (native archive BLAKE3 digest mismatch)` 与 `publish refused ... incumbent preserved`；本地 `cl.exe` 重建干净产物；缓存中损坏条目字节原样保留未覆盖 |
| **4b. Partial refusal** | 截断 `cloudsync_os_recycle_lookup` 缓存封包至 100 B | 明确输出 `cargo:warning=native archive cache refused cloudsync_os_recycle_lookup (truncated native archive receipt header)` 与 `publish refused ... incumbent preserved`；本地重建成功；100 B 截断条目原样保留未覆盖 |
| **4c. Concurrent publish** | 两个真实 `build_script_build.exe` 进程经屏障同步并发写入全新空白缓存目录 | 两进程均自然退出 `0` 且 0 警告；缓存目录仅保留 4 个完整 `.archive-v2`（无残留临时文件）；第 3 个全新输出目录 4/4 热命中并通过完整收据核验 |

### 4. `-j 128` vs `-j 160` 隔离构建基准与完整 Cargo 跨目录实测（Measured under concurrent load）

- **机器实测规格**：Windows x64，`2 × Intel(R) Xeon(R) Platinum 8160T CPU @ 2.10GHz`（46 物理核 / **92 逻辑 CPU**），`412,316,303,360 B`（**384 GiB RAM**），`D:` 约 `763 GiB` 可用空间。
- **并发负载标注**：以下全部数据均在**多席并发负载下实测（under concurrent load）**，每次运行前后宿主机同时存在 `cargo=10..12, cl=5..9, rustc=1..7` 的并行协作者进程。CPU 时间由 Windows Job Object (`QueryInformationJobObject` / `JOBOBJECT_BASIC_ACCOUNTING_INFORMATION`) 精确统计当前构建进程树（含全部子 `rustc`/`cl`/`lib`/`build_script_build`）。
- **命令模板**：`cargo build -j <N> --locked --target-dir <isolated_dir> -p cloudsync-base`（配私有 `CLOUDSYNC_NATIVE_CACHE`）。

| 实测项（Under Concurrent Load） | `-j` | 缓存状态 | 退出码 | 墙钟时间 (s) | 进程树 CPU (s) (User / Kernel) | 平均活跃核 | 派生进程数 | 隔离目标目录 (MiB) | 缓存目录 (MiB) | `D:` 整盘剩余差 (MiB)\* | 锁等待行数 | C++ `.o` 数 | 实测说明 |
|---|---:|---|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---|
| `j128-cold` (`target/seat19-out19-bench-j128`) | 128 | Cold（空私有缓存） | 0 | **140.95** | **2738.64** (`2394.30` / `344.34`) | 19.43 | 910 | 1351.95 (`1,417,623,846 B`) | 16.55 (`17,349,540 B`, 4 封包) | 1835.42 | 0 | 4 | 基准冷构建；并发快照前 `cargo=10,cl=8,rustc=1` 后 `cargo=12,cl=9,rustc=4` |
| `j160-cold` (`target/seat19-out19-bench-j160`) | 160 | Cold（独立空缓存） | 0 | **138.96** | **2759.72** (`2417.97` / `341.75`) | 19.86 | 910 | 1351.96 (`1,417,632,084 B`) | 16.55 (`17,349,540 B`, 4 封包) | 2352.62 | 0 | 4 | 与 `j128-cold` 4 个输入 key 100% 相同；并发快照前 `cargo=12,cl=8,rustc=3` 后 `cargo=12,cl=5,rustc=7` |
| `j128-warm` (`target/seat19-out19-bench-j128-warm`) | 128 | Warm（复用 `j128-cold` 缓存） | 0 | **117.26** | **2648.27** (`2332.88` / `315.39`) | 22.58 | 900 | 1320.55 (`1,384,695,090 B`) | 16.55 (`17,349,540 B`, 4 封包) | 2123.33 | 0 | **0** | 完整 `cargo build` 跨 `--target-dir` 4/4 命中（4 个 stamp key+BLAKE3 与 `j128-cold` 完全一致），0 警告 |

\* 注：`D:` 整盘剩余差同时包含宿主机上其他 10–12 个并发 `cargo` 席位的磁盘写入，仅作并发负载背景记录；单次构建真实落盘占用以「隔离目标目录 + 缓存目录」为准。

- **实测对比与工程判断（区分实测与推断）**：
  - **实测**：`j160-cold` 相对 `j128-cold` 墙钟差 `-1.99s`（`-1.4%`），进程树 CPU 增加 `+21.08s`（`+0.77%`），平均活跃核仅 `19.43` vs `19.86`（远低于 92 逻辑 CPU）。
  - **实测**：`j128-warm` 在全新 `--target-dir` 中跨目录命中 4/4 原生缓存，相对 `j128-cold` 墙钟减少 **`-23.69s`（`-16.8%`）**、CPU 减少 **`-90.37s`**（User `-61.42s` / Kernel `-28.95s`）、少派生 `10` 个原生编译/归档子进程、隔离目标目录减少 **`31.40 MiB`**。
  - **锁等待实测观察**：3 轮隔离基准构建自身 `LockWaitCount = 0`；但在同机运行 `task-70` 期间曾实测观察到 2 次 `Blocking waiting for file lock on package cache`（共享 `~/.cargo` 包缓存锁竞争，而非 `CLOUDSYNC_NATIVE_CACHE` 或独立 `--target-dir` 内部锁）。
  - **推断（Estimated / Engineering Note）**：`cloudsync-base` 单包 DAG 的串行关键路径（C/C++ 依赖、`proc-macro`、`wps365-sdk`、`cloudsync-base` 本身及 `build.rs` 串行调用 `cc::Build`）限制了平均并发度在 ~20 核左右；在 92 逻辑 CPU 且多席并发的机器上，将 `-j` 从 `128` 抬到 `160` 属于超额订阅（1.74× vs 1.39×），无实质墙钟收益（约 1.4% 处于并发负载波动内）且略增 CPU/调度开销；跨全新输出目录的稳定收益来自已验证的 `CLOUDSYNC_NATIVE_CACHE` 热复用，而非进一步拉高 `-j`。

