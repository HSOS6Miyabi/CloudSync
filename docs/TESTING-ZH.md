# 测试分层与 CI

新增测试前先看本文，确定它属于哪一层、放在哪里、由哪个任务运行。CI 任务的实现细节、缓存键和历次验证记录见[构建与验证](build-verification.md#ci-结构与单独运行的用例)。

## 基本规则

- **前提不满足时不得返回成功。**缺少程序、账号、磁盘或环境变量时，测试要么标记 `#[ignore = "原因"]`，要么直接失败。打印 “skipping” 后 `return` 会让 CI 显示通过，实际什么也没有验证。
- CI 任务负责装好测试所需的程序，并在运行前确认它们可用。
- 按名称运行测试时必须核对实际运行的数量。`cargo test` 匹配不到名称时运行 0 项并返回成功。`ctest` 要加 `--no-tests=error`。
- 不得用 `continue-on-error`、放宽断言或删除用例换取通过。暂时不能运行的用例写明原因和负责范围。
- 测试只使用自建的临时目录、回环地址和测试专用注册表键，不得接触真实同步根、账号或用户设置。

### 手动 P0 生产规模（512 MiB）文件传输验收档

日常 CI 仍运行 64 MiB 单元用例，复用的正式规模用例标记为
`#[ignore]`，不会随核心档或完整档自动运行。不回退 CI 提速，也不
把 64 MiB 的结果等价为 512 MiB 的生产规模验收。以下每个明确命名
的用例应单独运行（不使用 `--include-ignored` 或模糊匹配）。
全部生成合成文件和自建本地临时目录，不接真实账户、同步根或外部
服务；GD 使用自有回环服务。Windows WVM 验收时，为每个 Rust
测试进程设置独立临时根并确认已分配充足磁盘和内存（旧、新两个
512 MiB 文件的路径还要容纳测试自身的输入/远端回环夹具，不将其
误算为产品上传/下载暂存），禁止同时跑同一自有目标目录或打断
现有 CI；可采用已核实的编译缓存和 `--locked --offline -j128`。

| Cargo 包（都使用 `--lib`） | 正式规模精确用例 |
|---|---|
| cloudsync-base | `native_replacement::same_parent_replacement_tests::native_target_parent_reserve_bind_seal_512mib_same_stage_and_old_inode` |
| cloudsync-drives | `google_drive::tests::transformed_drive_download_512mib_uses_one_final_stage_and_same_inode` |
| cloudsync-drives | `google_drive::tests::native_existing_transformed_download_512mib_retains_old_inode_and_projects` |
| cloudsync-store | `remote_store::remote_store_parts::tests::local_direct_held_source_512mib_no_input_spool` |
| wps365-sdk | `client::complete_download_no_spool_tests::actual_512mib_wire_to_single_final_logical_file` |
| wps365-sdk | `client::owned_final_download_stage_tests::sdk_owned_final_download_512mib_adaptive_legacy_and_strict_owner` |
| wps365-sdk | `client::transformed_history_single_stage_tests::actual_512mib_transformed_history_one_final_stage` |
| cloudsync-direct | `direct::direct_bidirectional::tests::direct_transformed_pull_512mib_uses_only_final_private_inode` |
| cloudsync-server（Windows only） | `client::client_transfers::out20_single_inode_tests::out20_ordinary_update_512mib_single_inode_zero_copy_and_full_census` |
| cloudsync-server（Windows only） | `client::client_transfers::out20_single_inode_tests::out20_batch_transfer_window_512mib_single_inode_zero_copy_census` |

例（根据上表替换包名和完整用例名）：

```powershell
cargo test --locked --offline -j128 -p cloudsync-base --lib --no-run
cargo test --locked --offline -j128 -p cloudsync-base --lib native_replacement::same_parent_replacement_tests::native_target_parent_reserve_bind_seal_512mib_same_stage_and_old_inode -- --ignored --exact --nocapture --test-threads=1
```

以上是手动档，不是 CI 套件。必须记录实际源码 commit、测试二进制
SHA256、精确用例（列表核实为一项）、自然退出码、耗时以及
实际 `1 passed`，确认原有同 inode/旧 inode 历史、独立 BLAKE3、
无完整 wire/逻辑数据额外暂存阶段、边界及清理断言。真实测试失败或零项不记
PASS。64 MiB 对应入口也要执行以确认两档共用逻辑没有回归，但
同一 fixture 的两档不冒充两个独立产品功能。合成回环通过也不
替代真实供应商资格或 Release GUI 整体验收。

2027-01-02 WVM 独立验收已实际运行本表原有的 8 个 512 MiB 精确入口（不含后来新增的 cloudsync-server 两项），每项
均自然退出 0、实际 1 passed；对应 8 个 64 MiB 普通入口也实际通过。
记录在 `ab75f94b`（base 1）、`b255c9d5`（store 1）、
`0b19f474`（GD 2）、`91e57ac9`（SDK 3）及 `a845d0b4`（Direct 1）
的分项验收中。各测试对应当时独立源码与冻结测试二进制，不代表最新
合并树整体验收，不等于真实供应商资格或产品进程 RAM 上限测试。

555dfb5b 将 OUT20 Windows ordinary/batch 两个 512 MiB 测试从常规档移至显式
手动档，以同一 helper 和断言分别运行默认 64 MiB、显式 ignored 512 MiB。
新增两项与上表原八项属于不同的测试历史：旧 OUT20 双512 MiB真实结果
已有[同级权威账本](COLLABORATOR-WORK-PACKAGES-20270102-ZH.md)（OUT-20
记录），仍是对应旧源码与固定二进制的实证。后续 76e6ea9a 源码图
（client_transfers.rs 383e4b9d…）已独立实际执行拆档后的两个显式512 MiB
入口，build natural0/248.711s（log SHA A3CE0C4391E4D93090D8769ECD5174450D3DE827F1EF0DC8B87901EDFFCDF6B4），
固定 server PE E902B46B277E6DAC500D33239652A90A74D7786FBF547641733D0544885FF63A
/48,654,848 B：ordinary natural0/81.93s（log SHA5A39513D3041EA86D83295166EB99168F736C2F90DF9C9D4D0E71734A3FF5556），
真实旧/新各536870912B，原旧=archive native ID、stage=可见新 ID、B3/ACL/历史1/PhaseProjected/无 pending/stage；
batch natural0/91.18s（log SHA61E74844D6E67471417D5BB9AE6AD6EC1E99D7D2A605F258C0C19583C5946397），
512 MiB 与4 MiB 两个旧/新对 exact 身份、最终census4、两历史/正投影、B3、
无 unmanaged/staging；TEMP0。D NTFS/USN只读资格无改卷，合成 owned local
回环。这里是终态身份census，不宣称全生命周期瞬时峰值或真供应商，
不替代原八项及64 MiB实际普通档（拆档后的64未在本次重跑）。
两项均仅在 Windows test cfg 下编译，Linux/macOS 不会列出；
在 Windows 分别运行：

```powershell
cargo test --locked --offline -j128 -p cloudsync-server --lib --no-run
cargo test --locked --offline -j128 -p cloudsync-server --lib client::client_transfers::out20_single_inode_tests::out20_ordinary_update_512mib_single_inode_zero_copy_and_full_census -- --ignored --exact --nocapture --test-threads=1
cargo test --locked --offline -j128 -p cloudsync-server --lib client::client_transfers::out20_single_inode_tests::out20_batch_transfer_window_512mib_single_inode_zero_copy_census -- --ignored --exact --nocapture --test-threads=1
```

## 分层

用例数是一次完整档中实际运行的数量，取自运行 53202394797（`b5fba9d`，2027-01-02），不含 `ignored`。单元测试和平台集成两行取自推送档运行 53259451472（`ff31fa18`，2027-01-02）。数量只用来判断量级，以任务日志为准。

| 层 | 内容 | 位置 | 任务 | 档 | 用例数 |
|---|---|---|---|---|---|
| 静态检查 | 入库文件、crate 依赖方向、工作流权限、传输 I/O、通知、消息框、菜单清单、安装器启动项、每个脚本和套件都有任务 | `scripts/check_*.py`、`tests/*.ps1` | `tracked-sources`、`source-policy` | 推送 | 11 项 |
| 脚本测试 | CI 范围选择、发布计划、打包 | `tests/test_*.py` | `scripts` | 推送 | 47 |
| 编译检查 | 全部目标 `cargo check` | – | `compile-check` | 推送 | Linux、macOS、Windows ARM64 |
| 单元测试（Rust） | 单个模块 | 源文件的 `mod tests` | Linux 与 macOS：`core` 的 `lib`；Windows：`library` | 推送 | Linux 1546、macOS 1541、Windows x64 2135 |
| 桌面单元与系统测试（C++） | `pure` 只用断言，`system` 使用进程、窗口和测试注册表键 | `pure`、`system` 标签 | `desktop-build`、`desktop` | 改动桌面时、完整 | 66 |
| 平台集成 | 进程、文件系统、Cloud Filter、USN、WPS 回环服务 | `tests/*.rs`、`tests/gated-fixtures.psd1` | `core` 的 `integration`、`wps`，`library` 的 `large-file`、`large-file-rclone` | 推送 | Linux 454、macOS 326、Windows x64 600（另有大文件用例 5 个） |
| 其他语言 | 挂载助手（Go）、Java SDK、验证码识别器 | `mount-helper`、`sdk/java`、`sdk/captcha-yolo` | `components` | 改动这些目录时、完整 | Go 81、Java 60、Python 9 |
| 存储协议 | 程序对接本机 S3、WebDAV、SFTP、FTP、FTPS：Direct、Restic 和锁互斥 | `tests/remote_protocols.py`、`tests/ftps_connection_security_fixture.py` | `storage-protocols` | 推送 | 5 种协议，各 3 段；FTPS 另有证书检查 |
| 程序互通 | README 中的启动命令、网页与 WebDAV/S3 服务、nginx 与 Unix socket、官方 Restic | `tests/readme_start.py`、`tests/serve*.cjs`、`tests/nginx-unix.sh`、`tests/restic-compat.sh` | `linux-interop` | 推送 | 4 + 5 + 2 个脚本 |
| 桌面 | 界面与语言切换、工作区退役、资源管理器联合图标 | `tests/windows-desktop.ps1` 等 | `desktop-behavior` | 完整 | x64 与 ARM64 各 5 段，ARM64 另有 3 段资源管理器用例 |
| 安装器 | 安装、重装、卸载、Cloud Filter 生命周期、正式代理的二进制 IPC | `tests/windows-machine-installer-smoke.ps1` | `installer`、`installer-smoke` | 完整 | x64 与 ARM64 |
| 规模 | 百万级条目、5000 个小文件、退役卷的优化版本 | `.github/workflows/nightly.yml` | `nightly` | 完整 | 5 |
| 手动 | 真实账号、有人值守的桌面、需要维护者批准的用例 | 带 `#[ignore]` 的 `*_live` 用例、需要旧版桌面程序的 `explorer_sync_root_blue_resource_*`、`scripts/check_test_jobs.py` 中的名单 | 无 | – | 40 个脚本 |

推送档始终运行 Linux 与 Windows x64，改动相关时加上 macOS 和 ARM64。完整档运行全部平台。

### 单独登记的套件

名单和运行条件只写在 `tests/gated-fixtures.psd1`。下表只说明在哪里运行：

| 任务 | 套件 |
|---|---|
| `core` `lib`（Linux、macOS） | `usn-off`；Linux 另有 `restic-library` |
| `library` `lib`（Windows） | `retirement-volume`、`unstarted-retirement`、`wps-private`、`preview-archive`，x64 加 `usn-journal-library` |
| `library` `managed`、`sync`（Windows） | 无。只运行单元测试中很慢的模块 |
| `core` `integration` | `storage-quota`、`rclone`；Windows 另有 `native-transport`、`storage-history`、`cloud-filter`、`shell-lifetime`、`usn-journal`，x64 加 `wps-detach`。macOS 的 `wps-namespace` 也在这里 |
| `core` `wps`（Linux、Windows） | `wps-namespace`；Linux 与 Windows x64 另有 `wps-loopback`；Windows 另有 `wps-cloud-files`（其中 5 个用例需要客户端系统，只在 ARM64 上运行），x64 加 `wps-large` |
| `core` `native`（Windows x64） | `native-archives`（用真实 MSVC 编译器验证原生库缓存）；另运行带 `windows-fibers` 特性的 `cloudsync-transfer-io` 单元测试 |
| `library` `extra`（Windows） | `direct_s3_processor_route::runtime` 的单元测试；`usn-off`；完整档加 `managed-preview`（4 个用例各需 1 到 5 分钟）。x64 另有 `wps-recycle`、`wps-sdk` 和标准 S3 上的拆分与打包（`tests/p6_direct_pack_split_live_driver.py`），改动 `mount-helper` 或 `src/vfs_mount` 时加 `mount-helper`（Go 与 Rust 联合用例）。ARM64 另有 `shell-lifetime-library` |
| `library` `large-file`、`large-file-rclone`（Windows x64） | 同名套件，只在改动大文件代码时和完整档运行 |
| `desktop-behavior` `explorer`（ARM64） | `explorer-joint`、`explorer-icons`、`desktop-wps` |
| `nightly` | `small-files`，优化版本（`ci` profile）的 `retirement-volume`、`unstarted-retirement`，以及内置 `rustic_core` 自带的用例 |

- `windows-client` 平台的用例需要 Windows 11。Windows Server 不注册同步根的资源管理器状态，所以只有 ARM64 镜像能运行。
- **没有自动测试覆盖从桌面程序发起的首次上传。**程序只向真实 WPS 地址上传，不会上传到测试用的回环地址，这条安全规则不为测试放宽。`desktop-wps` 因此用首次下载检查真实桌面、代理、传输进度和任务栏。上传本身由 `wps_mock` 在进程内覆盖。

## 新测试放在哪里

- **Rust 单个模块**：写在该模块的 `mod tests`，由 `core`（Windows 上是 `library`）运行，无需登记。
- **耗时超过 5 秒的单元测试**：先缩短。数据量取刚好超过所测限制的大小；要证明“没有第二份完整副本”时取 64 MiB，远大于最大的 8 MiB 缓冲区。多次打开同一个 Restic 仓库的用例用 `init_with_cheap_key` 建仓库，除非测的就是密钥推导。确实需要真实规模或真实系统的，用 `$slow` 或单独的套件分出去。
- **Rust 跨模块或启动进程**：新建 `tests/<名称>.rs`，由 `core` 自动运行。
- **Rust 用例需要特定环境变量、独立进程或专用磁盘**：在 `tests/gated-fixtures.psd1` 登记完整名称，并确认有任务运行该套件。`-Core` 会自动跳过它。同一组用例只共用环境变量时加 `Batch = $true`，整组只启动一次进程，仍逐项核对结果。
- **其他工作区 crate**：放在该 crate 内即可，CI 用 `--workspace` 运行所有成员，无需登记。很慢的模块由 `tests/gated-fixtures.ps1` 的 `$slow` 分给 `managed`、`sync` 和 `extra`。模块改名或移走后，`library-build` 会因用例太少而失败，此时同步更新 `$slow`。根目录的 `cargo test` 不带 `--workspace` 时只运行 `default-members`。
- **把模块移到另一个 crate**：同一次提交内更新 `gated-fixtures.psd1` 中的完整名称。名称不再匹配任何用例时 CI 会失败。
- **C++**：源文件放在 `tests/` 或 `windows/`，在 `windows/CMakeLists.txt` 用 `cloudsync_test_program` 声明程序并用 `cloudsync_test` 登记。只用断言和临时文件的选 `pure`，使用进程、窗口、回环端口或测试注册表键的选 `system`，需要 `cloudsync.exe` 的选 `agent`。这些目标保留 `assert`，Release 配置下同样生效。
- **Go**：`mount-helper` 内的 `*_test.go`。
- **Java**：`sdk/java/src/test`，并在 `AllTests` 中调用。未被 `AllTests` 调用的类不会运行。
- **Python 与 Node**：放在 `tests/`，并在 `ci.yml` 的对应任务中加一行（不需要程序的放 `scripts`，启动程序的放 `linux-interop`），没有自动发现。
- **启动桌面程序的脚本**：在 `desktop-behavior` 任务中加一步。它使用 `library-build` 的测试代理。必须检查正式代理时放进 `installer-smoke`。不要放进 `desktop`，否则失败时安装器任务会被跳过。
- **源码文本约束**：PowerShell 脚本放在 `tests/`，在 `source-policy` 任务中加一行，并确认能在 Linux 的 `pwsh` 下运行。

新增文件后先 `git add`，再运行 `python3 scripts/check_tracked_sources.py` 和 `python3 scripts/check_test_jobs.py`。后者要求每个测试脚本和套件都有任务运行，或写明只能手动运行的原因。

## 本机运行

先跑与改动直接相关的测试，不必在本机重复完整 CI。

| 范围 | 命令 |
|---|---|
| 是否能编译 | `cargo check --locked --all-targets` |
| 单个 Rust 用例 | `cargo test --locked --lib <完整名称> -- --exact` |
| 一个 crate 的单元测试（构建最快） | `cargo test --locked -p cloudsync-wps --lib` |
| 所有 crate 的单元测试 | `pwsh tests/gated-fixtures.ps1 -Core lib`（Linux 或 macOS） |
| 所有 crate 的全部目标 | `pwsh tests/gated-fixtures.ps1 -Core all`（Linux 或 macOS） |
| 单独登记的套件 | `pwsh tests/gated-fixtures.ps1 -Suite usn-off`，加 `-List` 只看名单 |
| SDK crate | `cargo test --locked --workspace --exclude cloudsync` |
| C++ | 见下方 |
| Go | 在 `mount-helper` 中运行 `go vet ./...` 和 `go test ./...`（`CGO_ENABLED=0`） |
| Java | 在 `sdk/java` 中运行 `bash build.sh test`，需要 JDK 17 或更高版本 |
| 发布脚本 | `python tests/test_package_release.py`，另有 `test_release_transport.py` 和 `test_release_plan.py` |
| 验证码识别器 | 安装 `sdk/captcha-yolo/requirements.txt` 后运行 `python sdk/captcha-yolo/tests/test_recognizer.py` |
| README 中的启动命令 | `python3 tests/readme_start.py target/debug/cloudsync`（Linux 或 macOS） |
| 网页、WebDAV 与 S3 服务 | 先 `cargo build`，再运行 `node tests/serve.cjs`、`serve_stream.cjs`、`serve_sync_drive.cjs` 和 `node crates/serve/src/serve/blake3.test.cjs`。`serve_ui.cjs` 需要 Chrome |

SDK 的转换测试需要 rclone v1.76.1。已知 1.60.1 和 1.71.2 无法通过 zstd 对照。用环境变量 `RCLONE_BIN` 指定路径。

```powershell
cmake -S windows -B windows/build -A x64
cmake --build windows/build --config Release --parallel --target CloudSyncTests_pure
ctest --test-dir windows/build -C Release -L pure --no-tests=error --output-on-failure
```

把 `pure` 换成 `system` 或 `agent` 可运行另外两组。`system` 中的 `CloudSyncShellTest`、`CloudSyncThumbnailTest` 和 `CloudSyncWorkspaceNameReuse` 会写入 HKCU，只在 CI 或一次性环境中运行。`agent` 需要先把 `cloudsync.exe` 复制到 `windows/build/Release`。

## CI 分档

推送和拉取请求运行推送档，每晚、手动和签名发布运行完整档。`scripts/ci_scope.py` 按改动路径增减任务，只改文档时不编译。两档的内容、缓存和实现约束见[构建与验证](build-verification.md#ci-结构与单独运行的用例)。

- 先看 `compile-check`，它最早给出结论。每个 `core` 和 `library` 任务的摘要列出最慢的 20 个用例。
- 改动了平台专有代码但推送档没有选中该平台时，手动运行 `ci.yml` 可得到完整档。

### 为带 `[skip ci]` 的提交启动运行

按[多人协作与增量提交](MAINTAINER-DETAILED-RULES-ZH.md#多人协作与增量提交)，提交消息一律包含 `[skip ci]`，GitHub 因此不启动任何运行。推送一组提交后手动启动一次；数据安全修复推送后立即启动：

```bash
gh workflow run untested-main.yml --ref main
```

- 它启动推送档，范围从上一个测过的提交算起，所以跳过的提交不会漏测。main 已测过或正在测时立即结束。
- 依赖文件有改动时，它同时启动 `warm-cache.yml`。
- 手动启动会取代仍在运行的推送档，所以先确认没有人在等那次结果。
- 每 30 分钟的定时检查只补漏，不取代正在进行的运行。
- `release.yml` 在推送时的预检也会被跳过，CI 改为只读检查版本和来源。提升版本号不会自动发布，签名发布须由维护者手动启动或推送版本标签。
