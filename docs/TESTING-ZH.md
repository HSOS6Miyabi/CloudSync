# 测试分层与 CI

新增测试前先看本文，确定它属于哪一层、放在哪里、由哪个任务运行。CI 任务的实现细节、缓存键和历次验证记录见[构建与验证](build-verification.md#ci-结构与单独运行的用例)。

## 基本规则

- **前提不满足时不得返回成功。**缺少程序、账号、磁盘或环境变量时，测试要么标记 `#[ignore = "原因"]`，要么直接失败。打印 “skipping” 后 `return` 会让 CI 显示通过，实际什么也没有验证。
- CI 任务负责装好测试所需的程序，并在运行前确认它们可用。
- 按名称运行测试时必须核对实际运行的数量。`cargo test` 匹配不到名称时运行 0 项并返回成功。`ctest` 要加 `--no-tests=error`。
- 不得用 `continue-on-error`、放宽断言或删除用例换取通过。暂时不能运行的用例写明原因和负责范围。
- 测试只使用自建的临时目录、回环地址和测试专用注册表键，不得接触真实同步根、账号或用户设置。

## 分层

| 层 | 内容 | 位置 | 运行时机 |
|---|---|---|---|
| 静态检查 | 构建输入是否入库、传输 I/O、通知、消息框、安装器启动项 | `scripts/check_tracked_sources.py`、`tests/*-policy.ps1` 等 | 每次推送 |
| 单元测试 | 单个模块，无外部服务 | Rust 在源文件的 `mod tests`，C++ 为 `pure` 标签，Python 在 `tests/test_*.py` | 每次推送 |
| 平台集成 | 进程、文件系统、Cloud Filter、USN、桌面 | `tests/*.rs`、`tests/gated-fixtures.psd1`、C++ 的 `system` 标签 | 每次推送运行 Linux 与 Windows x64，其余平台每晚或改动相关时 |
| 存储协议 | 用 release 程序对接本机 S3、WebDAV、SFTP、FTP 服务 | `tests/remote_protocols.py` | 每次推送 |
| 实机与安装 | Explorer、Restic 实机、安装器、桌面界面、C++ 的 `agent` 标签 | `ci.yml` 的完整档 | 每晚、手动和签名发布前 |
| 规模测试 | 百万级条目、内存上限、退役卷 release 版本 | `.github/workflows/nightly.yml` | 同上 |
| 实盘测试 | 需要真实账号 | 带 `#[ignore]` 的 `*_live` 用例 | 仅手动 |

目前没有 CI 任务的测试：`mount-helper`（Go）、`sdk/java`、验证码识别器和需要浏览器的 Serve 脚本。改动这些目录时先在本机运行。

## 新测试放在哪里

- **Rust 单个模块**：写在该模块的 `mod tests`，由 `core` 运行，无需登记。
- **Rust 跨模块或启动进程**：新建 `tests/<名称>.rs`，由 `core` 自动运行。
- **Rust 用例需要特定环境变量、独立进程或专用磁盘**：在 `tests/gated-fixtures.psd1` 登记完整名称，并确认有任务运行该套件。`-Core` 会自动跳过它。同一组用例只共用环境变量时加 `Batch = $true`，整组只启动一次进程，仍逐项核对结果。
- **其他工作区 crate**：放在该 crate 内即可，CI 用 `--workspace` 运行所有成员，无需登记。根目录的 `cargo test` 不带 `--workspace` 时只运行 `default-members`。
- **把模块移到另一个 crate**：同一次提交内更新 `gated-fixtures.psd1` 中的完整名称。名称不再匹配任何用例时 CI 会失败。
- **C++**：源文件放在 `tests/` 或 `windows/`，在 `windows/CMakeLists.txt` 用 `cloudsync_test_program` 声明程序并用 `cloudsync_test` 登记。只用断言和临时文件的选 `pure`，使用进程、窗口、回环端口或测试注册表键的选 `system`，需要 `cloudsync.exe` 的选 `agent`。这些目标保留 `assert`，Release 配置下同样生效。
- **Go**：`mount-helper` 内的 `*_test.go`。
- **Java**：`sdk/java/src/test`，并在 `AllTests` 中调用。未被 `AllTests` 调用的类不会运行。
- **Python 与 Node**：放在 `tests/`，并在 `ci.yml` 的 `scripts` 任务中加一行，没有自动发现。
- **源码文本约束**：PowerShell 脚本放在 `tests/`，在 `source-policy` 任务中加一行，并确认能在 Linux 的 `pwsh` 下运行。

新增文件后先 `git add`，再运行 `python3 scripts/check_tracked_sources.py`。

## 本机运行

先跑与改动直接相关的测试，不必在本机重复完整 CI。

| 范围 | 命令 |
|---|---|
| 是否能编译 | `cargo check --locked --all-targets` |
| 单个 Rust 用例 | `cargo test --locked --lib <完整名称> -- --exact` |
| 所有 crate 的单元测试 | `pwsh tests/gated-fixtures.ps1 -Core lib`（Linux 或 macOS） |
| 所有 crate 的全部目标 | `pwsh tests/gated-fixtures.ps1 -Core all`（Linux 或 macOS） |
| 单独登记的套件 | `pwsh tests/gated-fixtures.ps1 -Suite usn-off`，加 `-List` 只看名单 |
| SDK crate | `cargo test --locked --workspace --exclude cloudsync` |
| C++ | 见下方 |
| Go | 在 `mount-helper` 中运行 `go vet ./...` 和 `go test ./...`（`CGO_ENABLED=0`） |
| Java | 在 `sdk/java` 中运行 `bash build.sh test`，需要 JDK 17 或更高版本 |
| 发布脚本 | `python tests/test_package_release.py`，另有 `test_release_transport.py` 和 `test_release_plan.py` |
| Serve 脚本 | `node src/serve/blake3.test.cjs` 和 `node tests/serve_sync_drive.cjs` |

SDK 的转换测试需要 rclone v1.76.1。已知 1.60.1 和 1.71.2 无法通过 zstd 对照。用环境变量 `RCLONE_BIN` 指定路径。

```powershell
cmake -S windows -B windows/build -A x64
cmake --build windows/build --config Release --parallel --target CloudSyncTests_pure
ctest --test-dir windows/build -C Release -L pure --no-tests=error --output-on-failure
```

把 `pure` 换成 `system` 或 `agent` 可运行另外两组。`system` 中的 `CloudSyncShellTest`、`CloudSyncThumbnailTest` 和 `CloudSyncWorkspaceNameReuse` 会写入 HKCU，只在 CI 或一次性环境中运行。`agent` 需要先把 `cloudsync.exe` 复制到 `windows/build/Release`。

## CI 分档

推送和拉取请求运行推送档，每晚、手动和签名发布运行完整档。`scripts/ci_scope.py` 按改动路径增减任务，只改文档时不编译。两档的内容、缓存和实现约束见[构建与验证](build-verification.md#ci-结构与单独运行的用例)。

- 先看 `compile-check`，它最早给出结论。每个 `core` 任务的摘要列出最慢的 20 个用例。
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
