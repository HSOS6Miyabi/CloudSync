# 本地构建环境与验证记录

x64 构建必须启用 AVX2。代理、桌面端、Explorer 扩展和安装器的分项验证见[指令集、对齐与性能验收](CPU-ACCELERATION-ZH.md)。不要用单独的 `RUSTFLAGS` 覆盖工作区目标配置。

新版补充见 [0.1.4 普通权限启动、PDB 匹配、WER 转储与桌面复测](WINDOWS-CLOUD-RECOVERY-V14-ZH.md)。

[同步处理按钮与清单的增量验证](SYNC-ONE-CLICK-RECOVERY-ZH.md#增量验证)单列回环服务、真实 Cloud Filter、WinUI、构建与未验证的边界。开发目标 `CloudSyncRecoveryUiTest` 必须独立构建，不得随正式桌面端分发。相同产品版本须用配套核心、桌面与安装包哈希区分。

本轮 WPS 上传、桌面提醒及 Explorer 的[回归入口与结果](WPS-UPLOAD-RECOVERY-AND-EXPLORER-ZH.md)按测试范围分别记录。打包前核对本轮 x64 核心的 profile 和桌面端 Release 来源，禁止启用 `owned-wps-loopback-fixture`。旧版本的账号、安装或图标验收不能直接沿用。

本机（Windows x64）已配置并验证 Rust 与 WinUI 桌面端工具链。以下命令在 PowerShell 中执行。

- **本地编译提速**（2027-01-01）：`.cargo/config.toml` 统一固定 `--cfg reqwest_unstable`，避免切换 `--features webdav-http3` 时使依赖缓存失效；`Cargo.toml` 为 `dev`/`test` 启用 `line-tables-only` 并剥离依赖调试信息（不影响 `release` / `release-fast`）；切换 `CARGO_TARGET_DIR` 时可先 dot-source `. ./scripts/use-prebuilt-openssl.ps1` 复用已有静态 OpenSSL（跳过 Perl/`nmake` 全量重编）。WinUI 侧 `windows/CMakeLists.txt` 已启用 `/MP` 并为 `CloudSyncDesktop`、`CloudSyncRecoveryUiTest`、`CloudSyncDesktopFirstUseTest` 共享 `windows/pch.h`（已包含不可变 WinRT Automation 头）。

## CI 结构与单独运行的用例

测试分层、新测试放在哪里和本机命令见[测试分层与 CI](TESTING-ZH.md)。本节记录任务的实现约束。

- `ci.yml` 分两档，由 `scripts/ci_scope.py` 根据触发方式和改动路径选择任务：

| 档 | 触发 | 内容 |
|---|---|---|
| 推送 | main 推送、拉取请求 | 静态检查、脚本测试、Linux / macOS / ARM64 编译检查、Linux 与 Windows x64 的 `core`、Windows x64 的 `library`、`linux-release`、程序互通和存储协议。改动桌面输入时加 `desktop-build` |
| 完整 | 每晚、手动、签名发布 | 全部平台的 `core` 和 `library`、`macos-release`、`desktop`（x64 与 ARM64）、安装器、Explorer、Restic 实机用例、规模测试和打包 |

- 改动涉及 ARM64 或 macOS 专有代码（汇编、`build.rs`、`.cargo`、`fiber.rs`，或改动行附近有对应的 `cfg`）时，推送档也运行该平台的 `core` 和 `library`。只改文档时不编译。规则的测试是 `tests/test_ci_scope.py`。
- 改动范围从上一个真正跑过平台任务的提交算起。被取消、被跳过或没有编译成功的运行不算，所以其中的改动不会漏测。只移动、未修改的文件不会触发其他平台。
- 平台任务只等待 `tracked-sources`。策略检查和编译检查失败不会隐藏平台结果，但仍会阻止打包。
- 新推送会取消同一分支上尚未结束的推送运行。每晚、手动和签名运行各自分组，不会被取消。
- `core` 在每个平台拆成并行任务：`lib`（单元测试，Linux 和 macOS）、`integration`（其余目标）、`wps`（带夹具特性的 WPS 用例，Linux 和 Windows）和 `native`（两组只需要少量代码的慢用例，Windows x64）。它们编译的目标不同，拆分不会重复编译。测试一律不加 `--target`，否则同一批代码会在第二个目标目录里重新编译。
- Windows 的单元测试每种 CPU 编译一次：x64 由 `library-build`，ARM64 由 `library-build-arm64`。`library` 和 `library-arm64` 的各部分直接运行这些程序，不再编译。两条链分开，因为 GitHub 让任务等待整个矩阵，而 ARM64 的编译要多几分钟。`scripts/test-programs.mjs` 负责打包、解包和运行。库里只有 Windows 测试版本带夹具特性（x64 为 `owned-wps-loopback-fixture` 与 `owned-wps-recycle-fixture`，ARM64 只有前者），Linux 和 macOS 用不带特性的库运行同样的用例。正式程序始终不带夹具特性。
- `library-build` 用 `gated-fixtures.ps1 -Parts` 核对 `lib`、`managed`、`sync` 和 `extra` 合起来正好是全部单元测试：没有遗漏，没有重复，每部分不少于下限。各部分运行后再核对实际启动的数量。
- `desktop-agent` 构建正式代理（ThinLTO），`desktop-build` 同时构建桌面端并运行 C++ 测试，`desktop` 只负责打包。安装器、`installer-smoke` 和更新测试使用的就是这个正式代理。
- 只需要一个可用代理的任务不等待 ThinLTO 链接：`linux-interop` 和存储协议使用 `linux-agent` 的开发版本，`desktop-behavior` 使用 `library-build` 的程序。它们失败时不会跳过其他任务，但签名发布仍需要 `linux-interop` 和 `desktop-behavior` 通过。
- `nightly` 的规模测试和退役卷测试使用 `ci` profile：优化级别与 release 相同，没有调试断言，也没有 LTO。
- 测试程序崩溃或提前退出时不会报告失败的用例。`scripts/with-test-times.mjs` 因此把结果与程序宣布的数量比较，并以 `no result:` 列出没有结果的用例，任务随之失败。
- 各测试二进制按顺序运行。同时运行四个可以省一分钟左右，但部分用例对负载敏感，每轮都有不同的用例失败。
- `tracked-sources` 运行 `python3 scripts/check_tracked_sources.py`，核对 CMake、C++、`build.rs`、`include!`、`#[path]`、安装器、脚本和工作流引用的文件是否已加入 git。新增文件后在本机先运行一次，未 `git add` 的文件会直接列出引用位置。
- 各测试任务先编译（`compile` 步骤），编译失败时跳过后续用例，只留下编译错误。
- 需要单独运行的用例只登记在 `tests/gated-fixtures.psd1`。`tests/gated-fixtures.ps1 -Core <lib|managed|sync|integration|all>` 据此跳过。`-Suite <名称>` 逐个运行，并要求恰好运行 1 项、通过 1 项、忽略 0 项。标有 `Batch` 的条目整组只启动一次进程，要求每个名称都已启动，且通过数等于名单长度。`Filter` 条目按名称片段选择，至少要有一项实际运行。加 `-List` 只输出名单，不运行测试。

### CI 缓存

`.github/actions/rust-deps` 先恢复缓存，再用 `scripts/prewarm-deps.mjs` 补齐第三方依赖，并**立即保存**，之后才编译本仓库代码。这样任务后来失败或被取消都不影响缓存。`warm-cache.yml` 在依赖、工具链配置或该 action 变化时于 main 上补齐所有缺失的缓存，每天另外检查两次，且不会被后续推送取消。

| 键 | 内容 |
|---|---|
| `check` | `cargo check` 依赖：Linux、macOS、Windows ARM64 |
| `dev` | 开发和测试依赖，四个平台各一份。Windows x64 用 `rust-lld` 链接测试程序 |
| `ci` | 没有 LTO 的优化测试依赖：Linux、Windows x64、Windows ARM64 |
| `release-h3` | release 加 HTTP/3 依赖，四个平台各一份 |
| `native-*` | `crates/base` 的 C++ 静态库，由 `build.rs` 按全部输入的摘要存取（仅 Windows） |
| `windows-app-sdk-*` | WinApp CLI 与 Windows App SDK |

- 每个键对应的编译参数只写在 action 里，调用方只传 `key`。实际的键还包含系统、CPU、工具链、编译变量、第三方依赖图（`node scripts/prewarm-deps.mjs --graph`）和内置第三方源码（`--vendored`，即根 `Cargo.toml` 中 `exclude` 的目录）的摘要。修改内置源码后，第一次运行从旧缓存恢复其余依赖，只重新编译这一部分。把代码和依赖移到新的工作区成员不会改变键。除 C++ 静态库外，本仓库的编译产物和测试结果从不缓存。
- GitHub 的缓存上限是 10 GB，超出后会删除仍在使用的条目。`warm-cache.yml` 的 `prune` 任务只保留每种键、系统和 CPU 的最新一份。
- 只有 main 写入，拉取请求只恢复。新增任务优先复用已有的键。
- 签名发布的 `linux-release`、`macos-release`、`desktop-agent` 和 `desktop-build` 不恢复任何缓存，发布文件也不使用 `rust-lld`。
- 预热和编译步骤在 Windows 上必须用 `pwsh`。`bash` 会优先找到 Git 自带的 Perl，它缺少模块，无法编译 OpenSSL。
- 检出换行由 `.gitattributes` 固定，PowerShell 脚本为 CRLF，其余文本为 LF。安装器脚本的长度和 BLAKE3 固定值按 CRLF 计算，不受本机 `core.autocrlf` 影响。

## Rust 第三方依赖预编译

在仓库根目录执行。日常直接用 `cargo fast` 即可，首次缺少的依赖由 Cargo 自动编译。希望在开始开发前先准备依赖时才需要 Node.js 预热脚本。

```powershell
node scripts/prewarm-deps.mjs
cargo fast --target-dir target/candidate-01
cargo fast --target-dir target/candidate-02
```

`cargo fast` 使用 `--locked --profile release-fast --features webdav-http3 --bins`。可执行文件分别放在各输出目录的 `release-fast` 下。它和 `cargo cached-build`、`cargo cached-test` 都把中间产物留在本工作区的 `target`，由 Cargo 根据源码、工具链、目标、特性和编译选项判断能否复用。保留该目录，清理候选包时只清理对应的输出目录。相同配置的并发构建可能等待同一把 Cargo 锁。要求完全隔离的任务继续用原生 `cargo build` 或 `cargo test` 和独立目录。

并发席位若持续等待同一个 Cargo 中间目录锁，仅换 `--target-dir` 不够。可以明确使用各席自己长期保留的中间目录（`--build-dir` 必须为本工作区 `target` 下独立、绝对、非链接的直接子目录）。首次需独立冷预热；后续同工具链、目标、配置、特性的串行构建可复用该席缓存。不同席不要指向同一可写目录，不复制/硬链接正在写入的其他 Cargo 缓存，也不要绕过 Cargo 锁。

```powershell
$buildDir = Join-Path (Get-Location).Path 'target\seat-cache-qa01'
$buildConfig = 'build.build-dir=' + (ConvertTo-Json ($buildDir.Replace('\','/')) -Compress)
node scripts/prewarm-deps.mjs --build-dir $buildDir --tests --features= -j 48
cargo test --locked --lib --config $buildConfig --target-dir target/qa01-output -j 48 --no-run
```

上述为独立 `test` 配置示例；如果预热启用了 HTTP/3、显式 target 或非默认 linker，实际构建须使用相同设置。已有默认 `cargo fast` / `cached-build` / `cached-test` 用法不变，仍复用共享可写中间目录。

其他配置按需选择一对命令。显式使用 `--target` 时两条命令都要带上相同的目标。预热支持 `--offline`、`-j` 和 `--json`，`--check` 为 `cargo check` 准备依赖，不带 HTTP/3 时传 `--features=`。

```powershell
node scripts/prewarm-deps.mjs --profile dev
cargo cached-build --features webdav-http3

node scripts/prewarm-deps.mjs --tests
cargo cached-test --features webdav-http3 --lib --no-run

node scripts/prewarm-deps.mjs --profile release
cargo cached-build --release --features webdav-http3
```

预热脚本通过 `cargo metadata --no-deps` 获取工作区成员，复制清单与锁文件，在临时目录中为本地包改名并生成空源码，保留第三方依赖及特性合并关系。内置第三方源码通过目录链接保持相对路径。真实 WPS SDK、协议摘要库、传输库和核心代码只在正常构建时参与编译。离线回归用 `node tests/prewarm-deps.mjs`，需要本机已有 `cc` 和 `itoa` 的 Cargo 源码缓存。

### 0.1.4 缓存复用实测

Windows x64、Cargo 1.101.0、`release-fast`、`webdav-http3`，离线验证。源码和编译配置保持不变，连续两次用 `cargo fast` 指向不同的新输出目录，均成功生成 `cloudsync.exe`。两次构建分别耗时 **1.77 秒**和 **1.56 秒**。按 Cargo JSON 的 `compiler-artifact` 记录统计，两次均复用了 448 个第三方包的全部 514 个产物（`fresh: true`），包括 `sdk/vendor` 下的第三方库。

上述耗时仅适用于已有缓存且本地代码也无需重编的情况。预热命令用时 12 分 49 秒，包含等待其他任务释放 Cargo 锁的时间，无法据此推算冷编译耗时。隔离回归另外验证了空缓存预热、修改 WPS SDK 后重新编译 SDK 并复用第三方依赖，以及开发和测试构建的缓存复用。

## 0.1.4 增量验证

复核[桌面进程管道和退出顺序](desktop-ipc.md#desktop-pipe-ownership-in-014)。正式构建不含隔离测试入口。桌面测试程序需核对二进制事件按批次读取、取消与断连、媒体服务有限重试。读取 WPS 归档源时，拒绝发布和正常完成后都应保留约定的源句柄位置。Windows 目录恢复需要实际注册的测试根，使用[桌面修复与复测](DESKTOP-RECOVERY-V13-ZH.md)中的范围与检查步骤。

## 0.1.3 增量验证

核对[桌面修复与回归场景](DESKTOP-RECOVERY-V13-ZH.md)中的重启、多文件调度及 UI，并检查 WinUI 历史窗口、管道关闭、菜单过滤和媒体快照不可用时的反馈。测试介质必须是自建隔离目录。运行前后检查目录注册与普通退出。测试进程不能访问真实云盘或把测试注册保留给下一次启动。

## 0.1.2 增量验证

本轮以 [共享传输与启动修复](TRANSFER-RECOVERY-AND-NAMES-V12-ZH.md) 记录批次、实测和仍需复核的范围。运行 `pwsh -NoProfile -File tests/transfer-io-policy.ps1` 和 `pwsh -NoProfile -File tests/no-classic-notifications.ps1`。前者检查仓库内部分已知的阻塞调用和并发边界，不能替代依赖检查、真实 IOCP 读写和取消用例。旧的 WPS 账号上传、旧目录截图以及其他存储驱动的验收回执不能当作本轮通过。

开发目标 `CloudSyncRecoveryUiTest` 用于检查设置中的扩展名映射、并发建议和[最近活动的系统图标](windows-explorer-status-acceptance-zh.md#最近活动的文件类型图标)。运行隔离测试后应检查实际截图，确认缩放、长路径、按钮行距以及图标异步回填。安装包只包含生产组件。

## 配套分发与校验

新构建的 Windows 安装包配套 `.exe.blake3`，便携包使用 `portable.blake3`。记录格式为小写 64 位十六进制 BLAKE3 摘要、两个空格和文件名。首次构建需有 Cargo 和可用的主机工具链，离线机器须预先缓存 `scripts/release-hash/Cargo.lock` 锁定的依赖。构建机从受信任的源代码生成校验程序，不能运行下载包内的程序来证明该包自身的完整性。

旧版更新器仅识别 `.sha256` 时，需先手动安装新版。新更新器读取 `.blake3`，下载时同时核对 GitHub 返回的可选 SHA-256 摘要。桌面端从更新结果的 `blake3` 字段读取预期值，在启动安装器前锁定文件再次核对。Windows 签名和发布者证书仍须独立验证。

```powershell
. ./scripts/Get-ReleaseBlake3.ps1
$package = 'dist/installer/CloudSync-Setup-0.1.4-x64.exe'
$observed = Get-ReleaseBlake3 -LiteralPath $package
$record = (Get-Content -LiteralPath "$package.blake3" -Raw).TrimEnd([char]13,[char]10)
if ($record -cne "$observed  $([IO.Path]::GetFileName($package))") { throw '安装包 BLAKE3 或文件名不匹配' }
```

### 生产产物保留策略（仅保留最新版）

生产 `cloudsync.exe` 与安装包 `CloudSync-Setup-*.exe` **永远只保留最新版本**。每次完成新版生产构建或打包核验后，运行：

```powershell
pwsh -NoProfile -File scripts/prune-old-builds.ps1 -WhatIf
pwsh -NoProfile -File scripts/prune-old-builds.ps1
```

当前脚本是只读退休证据规划器，默认 **HOLD、零删除**。旧脚本用修改时间判断“最新版”和活跃目录，可能误删已通过验收的旧交付物、同级正在编译的深层目录，以及被空新哈希目录误判为已替代的 Cargo 产物。`-MinAgeMinutes` 仅保留调用兼容，并非退休资格。`-WhatIf` 和普通调用均不改磁盘、不触碰构建缓存。

实际验收/构建 owner 可由受信任的交接渠道独立提供下面两份明确版本的 JSON 与其 BLAKE3 固定值；任意同目录 `.blake3`、`verified:true`、mtime 或锁状态均不是验收或退休权威。规划器不自动生成这些收据，也不将内容匹配视作物理删除许可。

- `cloudsync-production-acceptance-v1`：`schema`、实际 `source_commit`（40 位）、`artifacts`（每项 `role` 为 `installer` 或 `production-exe`、仓库内相对 `path`、`bytes`、`blake3`），及 `checks`（每项真实 `name`、退出码 `exit_code=0`、独立验收记录 `receipt_blake3`）。每种角色至多一个明确的已核验新版。
- `cloudsync-build-owner-retirement-v1`：`schema`、对应 `acceptance_blake3`、实际终止 owner 提供的 `retired_files`（同样的 `role/path/bytes/blake3`）、仍活跃的 `active_roots`（仓库内相对目录）。不能仅凭缺少活动条目推断所有权终结，且普通构建任务不需额外领取锁。

```powershell
pwsh -NoProfile -File scripts/prune-old-builds.ps1 -WhatIf `
  -AcceptanceReceiptPath <receipt> -AcceptanceReceiptBlake3 <trusted-pin> `
  -OwnerRetirementReceiptPath <receipt> -OwnerRetirementReceiptBlake3 <trusted-pin> `
  -HashToolPath <trusted-host-release-hash-exe> -HashToolSha256 <trusted-bootstrap-pin>
```

上面的 verifier 必须来自已核验的本仓库 `scripts/release-hash` 主机工具构建，**不是从待清理产物执行代码**；SHA-256 仅为该工具供应链 bootstrap 的固定信任校验，产物和收据只算 BLAKE3。脚本不会在 WhatIf 中编译工具。所有明确路径须为实际普通文件／目录，祖先和目标均拒绝 reparse；候选仅限既有正式交付物叶文件，不能指向任意目录、缓存或代码。

即使两份真实收据和已有产物均严格匹配，只输出 `[HOLD-EXACT-RETIREMENT-EVIDENCE]`；尚未具备原生 held-identity 删除和完整退休目录权威，不进行路径递归删除、不跨 shell 或 fallback。受保护已验收版本、离线运行库、CMake、第三方及其他未知/活动路径继续保留。后续明确 qualified 物理清理后才恢复自动清理目标。

下方旧批次记录仅作历史回执留档，对应旧安装包与旧构建目录在被新版替代后不再保留于磁盘。

### 旧批次 SHA-256 回执

本轮 `0.1.4` 使用 `release-fast` 核心和 Release 桌面端。目标目录为 `target/p0-20261231/win-package-dist-shared-v14-fast/`。`0.1.3` 位于同级 `win-package-dist-shared-v13-fast/`，不含后续桌面进程管道、退出顺序和归档源句柄修复。旧 `0.1.2` 保留在同级 `win-package-dist-shared-v12-fast/`，含测试连接和小文件并发的已知问题。`0.1.1` 预览包保留在同级 `win-package-dist-shared-v12-preview/`，不含最近活动系统图标和后续的 I/O 修复。各版本使用原有的 x64 机器级安装方式。核对版本、安装包、同名校验文件和各自的交付摘要。发布步骤不应打开测试客户端、卸载现有安装、强制注销根或清空用户索引。

历史批次 `0.1.0` 的回执在 `target/p0-20261230/`。首个 v11 候选包的旧打包脚本曾复制辅助模块的测试文件、编译缓存和两个本地检测程序。v11b 起改用运行资源、模型、依赖说明、许可证和指定运行脚本的清单。核对时区分本项目的测试程序和第三方组件随运行包携带的文件。

```powershell
$package = 'target/p0-20261231/win-package-dist-shared-v14-fast/CloudSync-Setup-0.1.4-x64.exe'
$expected = ((Get-Content -LiteralPath "$package.sha256" -Raw).Trim() -split '\s+')[0]
$observed = (Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash
if ($observed -ne $expected) { throw '安装包与随附的摘要不一致' }
$observed
```

同目录校验用于查出取错版本或文件损坏。安装包的发布者签名需要单独核实。测试回环功能和 `CloudSyncRecoveryUiTest` 都不能混入正式包。打包后还要逐一比较暂存文件与已核对的正式核心、WinUI 主程序和 Shell 组件。

### Windows x64 打包注意事项

- 用 PowerShell 7（`pwsh`）运行 `windows/installer/build.ps1`。Windows PowerShell 5.1 中的 `ProcessStartInfo` 缺少 `ArgumentList`，会在正式核心传输能力检查时失败。
- 先创建新的 `BuildDirectory`，再指定它的直接子目录 `installer-stage-批次` 作为 `StageDirectory`。暂存目录本身必须尚不存在。输出使用独立的 `OutputDirectory`。复用已有桌面编译产物时显式给出 `GuiArtifactDirectory`，同时检查 `AgentPath` 指向本批核心。
- 变更 `app.rc.in` 或图标生成脚本时重新配置 CMake。打包前读回桌面程序内的图标组及尺寸，尤其是附加状态图标。压缩后核对暂存与生成组件、安装程序、校验文件及编译选项。不能只核对产品版本号。

### 交互回归和打包前检查

1. Windows 端运行 `tests/no-classic-notifications.ps1`、`CloudSyncNotificationPayloadTest`、`CloudSyncNotificationRoutingTest`、`CloudSyncRecoveryGuidanceTest`。CI 同步检查禁用气泡和内容路由。
2. 在独立测试身份运行 `CloudSyncNotificationLiveTest --live` 和 `--live-sta`。核对通知历史中的实际操作、工作区路由和旧动作拒绝。退出时仅清理测试组。系统不支持或通知被关闭时记录为跳过，不计为通过。
3. 在独立用户界面测试目录构建 `CloudSyncRecoveryUiTest` 并运行 `--smoke-sync-recovery-only`。核对截图中的长文件名、行距、保护说明、单项操作、混合按钮和冲突选择，记录终态和选择掩码。不要把测试专用身份或截图功能加入生产程序。
4. 让 LUNA 复核实际截图。测试进程设置 `CLOUDSYNC_UI_TEST_VISUAL_REVIEW=1`，`CLOUDSYNC_UI_TEST_VISUAL_DIR` 指向新的绝对路径。仅截取使用合成数据的测试窗口。记录 DPI、尺寸和截图批次，检查高缩放下的单项、混合四项、冲突版本、核对与缺失并存等状态。长文字允许换行，不能丢失文件名末尾或让按钮数量独占一行。核对受保护的原因是否在对应行内，检查最下面的按钮是否可以完整操作。
5. 只检查“上传临时改为逐片发送”时，在上述测试目标的独立进程设置 `CLOUDSYNC_UI_TEST_CONTENTION_ONLY=1`，同时启用 `CLOUDSYNC_UI_TEST_VISUAL_REVIEW=1` 和绝对路径 `CLOUDSYNC_UI_TEST_VISUAL_DIR`。该分支只打开 440 × 640 有效像素的窄窗口，用 `RenderTargetBitmap` 渲染生产传输设置卡片。检查上传原因完整、多文件和分段下载仍可用，回执带有 DPI 和布局信息。此项不能代替完整桌面、系统通知、菜单或 Explorer 的截图。

**列表空白的已知原因**。不能在 `ContainerContentChanging` 中直接替换 `ListViewItem.Content` 来绘制行。WinUI 再次准备容器时可能只剩勾选框，操作仍能发出正确的选择。这次首轮候选包因此被拒用。缺失和冲突列表共用固定的 `DataTemplate`，通过 `ContentTemplateRoot` 填充文件名、父目录与保护原因。容器复用时重置隐藏字段。测试必须在列表内部查找已经排版的 `TextBlock`，检查文字与实际宽高，再复核截图。不得用外部预览区、`Items` 数量、`SelectedItems` 或自动化名称代替。

### Windows x64 增量验证（shared-v11b-fast）

[WPS 上传实测与资源管理器进度](WPS-EXE-AND-SHARED-PROGRESS-V11-ZH.md)记录了 v11 实测条件、微软接口、临时降低并发的边界和未验收范围。以下均为 `target/p0-20261230/` 下不同批次独立回执。v10 的菜单与范围缓存增量包含在 v11b 中。

| 范围 | 本轮验证与记录 |
|---|---|
| 同账号 WPS 验证 | `wps-exe-v11/check{1,2,3}.log` 与 `write{1..7}.log`。读取两份已有云端对象并比对本机副本。关闭秒传，用旧版 3 个 EXE 在独立目录复现分块故障。修复后，约 69 MiB、248 MiB 两次都出现 PUT 409，程序只补发被拒片段。完整回读 SHA-256、索引、重开及清理均通过。采用调试验证入口和真实 WPS，未执行安装或写入正式同步目录。 |
| 旧文件启动刷新 | `cfapi-evidence/v9-pre-fod-held-read-exe-cfapi-v3.log`。在实际 NTFS 根启用按需文件，故意让第三个文件上传失败，验证已上传两文件转换后进度、图标、内容和上传次数。两组分别无占用、只共享读取，都通过，均正常解除注册。前两次夹具初始化位置和无连接断开条件不对，未计入通过。 |
| 缓存、右键与排除 | `rust-dev-evidence/wps-v10-exclusions-observed.log` 5 项，`win-evidence/v10-shell-hints-20261230T1957Z/test-results.json` 3 项。对 4 个路径进行 10,000 次菜单状态查询，匹配规则约 6.76 µs/次，已扫描缓存约 0.71 µs/次。仅代表测试查询耗时。 |
| 桌面端 | `win-evidence/v11-validation/pure-tests-results.json` 中通知内容、路由和错误处理提示 3 项通过。另验证经典通知禁用检查。 |
| 分块拒绝与断线 | `rust-dev-evidence/wps-v29-block-part-409-once.log`、`wps-v21-block-part-409-persistent.log`、`wps-v19-block-part-disconnect.log` 3 项通过。一次拒绝时等同批结束，只补发被拒片段，其余转单路，合并和提交各一次。持续拒绝或断线都不得合并或提交。v17 夹具的线程数为 3，与断言设定的 2 不同，修正后重新实测。 |
| 选择范围 | `cfapi-evidence/v10-v11-selected-team-scope-cfapi.log`。只选一个团队目录，真实 NTFS 根下放入范围外 EXE 和目录，验证不会上传、显示范围外状态，移入范围后清除附加属性 9001，正常解除测试注册。 |
| 文件与父目录上传进度 | `cfapi-evidence/v10-v11-progress-normal-cfapi.log` 通过。实际注册的按需根、8 MiB 新文件，上传过程中同时读到文件和目录的不同中间值，完成后两者均清空。目录和子项排除、再纳入及移动均在同一用例。 |
| 真实 Windows 通知中心 | `win-evidence/v11-validation/live_silent.stdout.log` 与 `live_sta_silent.stdout.log`。两种线程模型和独立测试进程，使用随机通知组，普通用户权限，禁用测试弹屏。验证 Windows 通知历史中的删除 3 项、恢复 4 项、详情、冲突五选项、核对、重试和激活路由，STA 显示返回 S_OK。已清理测试组并解绑本次事件，保留其他应用通知。未在实际工作区执行点击或重现原先通知失败的系统环境。 |
| 模拟批量 EXE | `rust-dev-evidence/wps-v28-synthetic-exe-batch.log` 通过。使用 5,888、21,309 和 60,231 KiB 三份合成内容，4 个上传票据请求同时在途。共 8 次数据发送，2 次合并，3 次提交。核对每个文件的进度和完整字节，重启无重复传输。早期用例先后修正了调试版摘要耗时、控制请求与数据请求屏障位置、创建请求字段名、重开时仅有同步摘要的断言。未延长正式超时，未将失败用例计作通过。 |
| 测试主进程意外退出 | 一次观察脚本在 PowerShell 线程回调中提前退出。专属测试目录当时尚未上传，核实身份、清单、本地内容、模拟数据和零笔未确认记录后正常脱离。见 `cfapi-evidence/v10-v11-progress-failure-nKIS0V-read-only-normal-detach-v2.log`，未计入上传验收。 |
| 上传进度资源 | `win-evidence/icon-250-260-visual/desktop-icon-resource-verification.json` 和 `upload-progress-contact-sheet.png`。独立 Release 应用包含 #250 至 #260，每组 8 个图像尺寸。使用 100% 至 200% 缩放查看，16 px 时相邻约 10% 区别只有 1–2 px。实拍程序和打包程序独立构建，按数据资源模式核对两者的 11 组及全部 88 张图像内容，均一致。见 `win-evidence/v11-package-candidate/v11b-vs-observer-icon-resource-comparison.json`。 |
| 上传附加图标及清除 | `cfapi-evidence/v10-v11-progress-9002-normal-resource-assertion.log`。将带资源的桌面端放到精确测试程序同目录，以 `CLOUDSYNC_CFAPI_REQUIRE_PROGRESS_BADGE=1` 在上传中读取到 9002、正在上传 12%、资源 251。校验 8 MiB 文件同步完成，文件和父目录均无进度值及残留图标，正常退出并解除注册。未放资源时单测只验了字节和清理。 |
| 实窗拍摄过程 | [Windows 详细信息视图](windows-explorer-status-acceptance-zh.md#上传中的真实状态列)。初次观察只见系统箭头，添加进度资源后 `cfapi-evidence/v10-v11-progress-visual-observe-v2.log` 对应画面出现上箭头和横条。长时间暂停和脚本行尾不匹配曾造成两轮超时，两次均不计作完整通过。通过产品核对接口处理各自隔离根中唯一一笔测试记录，恢复合成内容，正常解除注册。回执分别为 `cfapi-evidence/v10-v11-progress-failure-5HGrGu-reviewed-clear-detach-v2.log`、`cfapi-evidence/v10-v11-progress-failure-uTgloL-reviewed-clear-detach-v2.log`。 |
| 实拍及全流程 | `cfapi-evidence/v10-v11-progress-visual-observe-v4.log` 与 `win-evidence/cfapi-progress-visual/run-20261230-2216-8s/`。改为 8 秒内自动截图和应答，真实 Windows 视图中出现原生上传长条，项目属性 9002 和进度向量有效，12%、25%、38% 三档可读。各阶段回执均收到，正常传完并清除文件及父目录进度，解除注册后比对字节通过。 |
| 临时降低并发的提示 | 初次用桌面截图失败，未计入。独立渲染合成 WinUI 窗口，`win-evidence/ui-transfer-settings-narrow-part-contention/contention-only-trace.log` 通过。LUNA 复核 `contention-only-visual/transfer-settings-narrow-part-contention-xaml.png`，175% 缩放、770 × 1120，上传说明换两行，未截断。四个选择器对齐且可用，下载说明、线程数和底部提示完整。测试窗口下方有空白。 |
| 启动诊断和公共进度逻辑 | `rust-dev-evidence/wps-v31-*.log` 共 11 项，每个用例均按完整名称运行并通过。覆盖诊断脱敏、失败类型、跨轮次回调、移动、目录总数及重验条件。v30 过滤条件未匹配到测试，未计入。 |
| 发布组件 | `luna-rust-release-fast-shared-v11-meter.log` 与 `source-diff-shared-v11-meter.json`。编译有警告，构建前后 398 个核心源文件一致。Windows 正式版与安装包构建使用单独日志 `win-evidence/v11-package-candidate/`，最终回执在 `win-package-dist-shared-v11b-fast/package-verify-shared-v11b-fast.json`。 |

本次安装程序 260,793,992 字节，x64 应用，未签名。7 个随包 EXE 和清单内 DLL 均为 x64，核心、辅助程序、WinUI 和 Shell 摘要与构建输出匹配，Windows App Runtime 安装程序签名有效。未混入本机编译缓存、项目测试用例、回环夹具或 EXE 调试探针。第三方依赖按分发包保留，含少量包内测试脚本。没有在目标机器运行安装程序，也没有把其他供应商的端到端测试计入本轮。

| 文件 | SHA-256 |
|---|---|
| CloudSync-Setup-0.1.0-x64.exe | `2CDCD84F6FD7D51C2B1BFA758A15B7AFE6951A9515F188E10815A1A01256D2CF` |
| CloudSyncDesktop.exe | `E4DAB8874ACB1EECF658533C18E296A2717F369FCAA68B92A38132C01FDC7446` |
| CloudSyncShell.dll | `54ACB5AAEFF36840D8CDCB3FDE9789E3ECDCE934EC000DD53936AFBB6DCCD2DB` |
| cloudsync.exe | `BA3BCF9CC92BC15F5296457D82879EA8D1F1839EDE15426EFC587590EAB11995` |
| nwafu-captcha.exe | `754C59B5DAEE4A238E0B0EA305619D84B97A782C3025DFBCEBDDD911628CC706` |

### Windows x64 增量验证（shared-v9-fast）

本批的使用说明、调度公式、适配器矩阵和验收步骤见[传输并行度与资源管理器](TRANSFER-AND-EXPLORER-V9-ZH.md)。以下是独立工作目录 `target/p0-20261230/` 下的增量回执，之前版本的结果保留在各自记录里。

| 范围 | 本轮验证与记录 |
|---|---|
| WPS 回环 HTTP | 8 个新用例。并行下载 3 个同级文件、多个上传含一个失败、把在途上限设为 2、新建文件多个 PUT、断片不合并也不提交、206 并发返回后按序核对、200 改用完整读取、小文件单次传输。前期两个用例遇到模拟服务会话未初始化，补齐夹具后分别通过。见 `rust-dev-evidence/wps-multipart-v16-parallel.log` 中的 4 个通过项及 `wps-multipart-v19-{parallel-limit,parallel-upload-failure,range-fallback,small-direct}.log`。 |
| 动态调度 | `rust-dev-evidence/wps-multipart-v19-transfer-units.log` 中 5 项通过。包含精确阈值、极大文件、自定义倍率和封顶、分段输出顺序和短读拒绝。21,309 KiB 的并行 PUT 测试显式将起点调为 4 MiB、上限调为 2，三片按序结算。 |
| 重启时清除蓝箭头 | `cfapi-evidence/v9-v10-wps_fod_restart_clears_stale_queue_after_dirty_placeholder_write_and_retrofits_legacy.log` 通过。实际 NTFS 根，先核对旧普通文件，再在有服务的情况下完整读取另一文件。断开后写回相同内容、设置未完成进度并重开。验证内容、状态、进度、无重复提交、正常解除注册。此前离线测试对仍为仅联机的文件写入，Windows 返回 362，该次不计通过。 |
| 资源管理器与按需文件 | `cfapi-evidence/v9-v9-wps_fod_{failure_severity_restart_and_recovery_clear_transfer,selected_team_scope_badges_outside_entries_then_clears_on_move}.log` 通过。另见 v5 的 `uploaded_ordinary_files_become_in_sync_placeholders_and_pins_reconcile`、v6 的 `exclusion_and_folder_operations_preserve_real_files`、`v9-team-propagation` 的冲突选择回执。验证红黄级别、上级目录、作用域移动、目录与释放。完整清除既要检查排除位又要检查附加属性 9001。 |
| 桌面显示 | `win-evidence/v9-final-ui-20261230T1926Z/run-20261230T1930Z/` 下 `CloudSyncRecoveryUiTest --smoke-sync-recovery-only` 通过。LUNA 在 175% 缩放复核窄窗口、按需活动和多操作、支持与不支持两类文案、示例和开关。`ui-for-package` 下 10 张 PNG 与原 BMP 像素一致，禁用经典气泡检查通过。后续改动仅涉及菜单匹配和对应测试。 |
| 回执和状态单测 | `rust-dev-evidence/wps-multipart-v19-{sdk-journal-exact,cloud-issue-tree,cloud-cache-progress}.log` 各 1 项通过。前一次不带模块名的日志命中 0 项，未计入通过数。 |
| Shell 最终构建 | `win-evidence/luna-shell-glob-final-v9-20261230T1939Z-{main,processor-policy-only,titles-only}.log` 通过，覆盖 14 个动作、5 个开关、精确手动排除、范围外、目录通配符与挂载提示。10,000 次同步根外快速查询共 216,440 µs，带活动挂载提示 575,029 µs。这个数据不代表资源管理器整体响应时间。 |
| 发行包 | `luna-rust-release-fast-shared-v9.log`、`win-evidence/cli-parameter-validation-shared-v9-fast.json`、`win-package-dist-shared-v9-fast/package-verify-shared-v9-fast.json`。正式核心构建通过，有编译警告。独立核对 7 个暂存组件、38 个资源、生成的 Shell、四项 CLI 参数和测试功能未混入。未运行安装程序。 |

下表为 `shared-v9-fast` 的文件摘要。安装包大小 260,672,885 字节，未签名。Inno 引导程序的 PE 类型与随包的 x64 应用分开检查。没有拿真实工作区、租户、网络或其他存储驱动做验收。

| 文件 | SHA-256 |
|---|---|
| CloudSync-Setup-0.1.0-x64.exe | `280564B68B03CD5174AB5429A90C2F234C7752FC6517F2FE5E54B58720CC00C0` |
| CloudSyncDesktop.exe | `DE66F28A8149CECB59FD523B98ADF2FD9115408D18003A86BC44DB93C9794529` |
| CloudSyncShell.dll | `8404BD917A0A9C03C4A57F6814A38002E891F737F681116481D4E337BA600482` |
| cloudsync.exe | `666466F5527B86461285FFC648EBF2D3B8880789C21D73D0318FE299C473BA73` |
| nwafu-captcha.exe | `09D2A637AE1C08431C88D1384AED35E24E1B74CC23D04D704C7F9053AC4ADA30` |

### Windows x64 历史回执（shared-v8-fast）

`shared-v8-fast` 的状态栏、缺失清单和冲突清单使用同一轮 Release 桌面源码。第一次生成的候选包发现列表文字空白，已标记为拒用。当时分发的是下列第二次构建。请核对摘要与同目录的校验文件。

| 文件 | SHA-256 |
|---|---|
| CloudSync-Setup-0.1.0-x64.exe（260,369,515 字节） | `2AA5FD0A313B99A45798EDCF8032B3260E3C1F57794CA1B69747C3A92F6B9F71` |
| CloudSyncDesktop.exe | `1AA005D31810648DDF010F5ED647792F53F38095DCAE1E8B8D07F957592B3CEE` |
| cloudsync.exe | `4AA461B3C276B847641ED44010FEE1EF4790CC235C111893AEC8B68CA09B4CF0` |

标准 Inno 安装引导程序为 32 位，内含的桌面、同步、辅助和 Shell 组件均为 x64。组件摘要与打包暂存路径逐项一致。此包未签名，未实际安装或升级，也未连接生产 WPS。以下工具链历史记录中的版本和摘要仅对应原批次。

## 工具链

- Rust：stable 1.100.1，`rustc 1.100.1 (20ddd0171 2026-11-25)`、`cargo 1.100.1 (3acc79c0c 2026-11-05)`、rustup 1.29.4，target `x86_64-pc-windows-msvc`。
  - 安装位置：`D:\Users\azusa\.cargo\bin`、`D:\Users\azusa\.rustup`；已加入用户 PATH。
- OpenSSL vendored 构建（`ssh2` 依赖）需要 Perl 与 `Text::Template`。Git 自带 Perl 缺模块，因此使用官方 Strawberry Perl 5.42.3.2 便携版，位于 `D:\Users\azusa\tools\strawberry-perl`，其 `perl\bin`、`c\bin` 已加入用户 PATH。NASM 无需安装：openssl-src 在缺少 NASM 时自动使用 no-asm 构建。
- C++/WinUI：Visual Studio Enterprise 2026（MSVC 19.52.37032.0、Windows SDK 10.0.26100.0）、VS 自带 CMake 4.3.1-msvc1、Windows App SDK 1.8.260317003 及 WinApp CLI 0.8.0（CMake 自动下载并 restore 至 `windows/.winapp`）。
- Node.js 用于浏览器测试辅助，不是 CloudSync 运行时依赖。

当前终端若未继承最新 PATH，请显式设置：

```powershell
$env:PATH='D:\Users\azusa\.cargo\bin;D:\Users\azusa\tools\strawberry-perl\perl\bin;D:\Users\azusa\tools\strawberry-perl\c\bin;'+$env:PATH
```

## Rust 基线

```powershell
cargo build --all-targets
cargo test --all-targets
```

加入 WPS 前基线（保留在 `target/baseline-evidence/`）：构建成功；17 个测试二进制 **106 passed, 0 failed, 2 ignored**（million-record scale 两项显式 ignored）。`-race`/Miri 未运行；Rust 稳定版 race detector 不可用。

WPS 集成（含 Files On-Demand、原生事件提示、冲突策略及独立审查后的安全修复）后最终 `cargo test --all-targets --no-fail-fast` 退出 0：**139 passed、0 failed、3 ignored**（3 个 ignored 为两个百万级规模测试和一个需要真实 Cookie 的 live range 测试）。其中 `src` 内 WPS 单元测试 8 项、`tests/wps_mock.rs` 7 项、`tests/wps_cloud_files.rs` 15 passed/1 ignored（含分页 fail-closed、远端排除/隐藏、范围校验、上传 commit/下载 SHA-1 校验、删除/重命名确认、扫描竞态、冲突策略、事件唤醒、真实 Cloud Filter 生命周期与 detach）、`tests/direct_webdav.rs` 1 项以及既有原生 Cloud Filter 集成测试 23 项均通过；完整日志为 `target/wps-fod-review-all-targets.log`、`target/wps-fod-live-batch2.log`、`target/wps-fod-review-all-ungated.log`、`target/wps-fod-review-wpsmock.log`。

## Windows 桌面构建注意

本机环境中同时存在大小写不同的代理变量（例如 `NO_PROXY` 与 `no_proxy`），MSBuild 18 可能报 MSB6001 “已添加项”。配置 CMake 时只在子进程中清除小写变量，保留大写代理供依赖下载：

```powershell
cmd.exe /d /c "set http_proxy=& set https_proxy=& set no_proxy=& \"C:\Program Files\Microsoft Visual Studio\18\Enterprise\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe\" -S windows -B windows/build -A x64"
cmd.exe /d /c "set http_proxy=& set https_proxy=& set no_proxy=& \"C:\Program Files\Microsoft Visual Studio\18\Enterprise\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe\" --build windows/build --config Release"
Copy-Item target/release/cloudsync.exe windows/build/Release/
```

基线 C++ Release 构建成功：`CloudSyncDesktop.exe`、`CloudSyncShell.dll`、`CloudSyncShellHost.exe`、`CloudSyncShellTest.exe`；`CloudSyncShellTest.exe CloudSyncShell.dll` 退出 0（Explorer 命令工厂、workspace/folder 过滤、Restic history 可见性通过）。

桌面端需让 `cloudsync.exe` 与 `CloudSyncDesktop.exe` 位于同一目录（含 `Microsoft.Web.WebView2.Core.dll` 与 `WebView2Loader.dll`；构建自动复制）。Inno Setup 6.7.4 已从官方发布页下载并校验 Pyrsys B.V. 的 Authenticode 签名后安装到 `D:\Users\azusa\AppData\Local\Programs\Inno Setup 6\ISCC.exe`。运行 `windows/installer/build.ps1 -InnoCompiler ...` 成功生成最终 `dist/installer/CloudSync-Setup-0.1.0-x64.exe`（246,921,408 字节，SHA-256 `E150A8EDF2F2EB86F85D9F8150318A3F5882BB2FA5A8AAD6A0959D4BD3347C36`），内含离线 Windows App Runtime、CRT、WebView2 Core/Loader、shell（7 个 Explorer 命令）、release agent、WinFsp helper、`nwafu-captcha.exe`、内嵌登录/本地化/新图标/最新协议实现的桌面程序与卸载后清理/卸载前解除挂载逻辑；安装包在构建阶段确认组件并做 PE 架构检查，未配置签名证书，因此安装包/二进制未 Authenticode 签名。

最终桌面 Release 构建成功（含应用内 WPS WebView2 登录、简体中文、Fluent 新图标和任务栏同步状态）：`windows/build/Release/CloudSyncDesktop.exe` 1,357,824 字节，SHA-256 `06A279E63650AC7DEF992743B0D512E39CE7711DD01745B5E75C7D57C0761462`。最终 `CLOUDSYNC_UI_LANGUAGE=zh-CN` 与 `en-US` 的 `--smoke-test` 均 PASS；官方 `tests/windows-desktop.ps1`（zh-CN）也 PASS，包含 WPS 365 面板、向导布局、Cookie 清理、范围保护、Files-On-Demand、FOD 注册保护、冲突策略、taskbar overlay。`CLOUDSYNC_UI_TEST_WEBVIEW=1` 初始化测试 PASS：打开内嵌 WebView2 登录窗口、CoreWebView2 成功初始化并正常关闭；未自动完成真实 WPS 密码/Geetest 登录。默认中文会话日志已由静态审计确认所有静态 UI 字面量都映射（无冲突重复/繁体残留）；`ui_language.h` 支持英文/简体中文切换并在 About 页持久化 `UiLanguage`。WPS 向导包含 4 步引导、应用内官方登录或浏览器/粘贴兜底、账号验证、整盘/文件夹树选择、规则/删除/冲突说明、只读或写测试；Cookie 仅以 DPAPI 管理的环境引用保存，未写入日志。旧 DPAPI 存储凭据在配置成功发布后清理；`--cleanup-storage-secrets` 清理默认及所有 profile 的托管密钥并接入卸载器。BMP 像素截图在本 RDP 会话无法 BitBlt，未作为已人工目视确认项（测试脚本已要求 WPS 截图产物并强制 zh-CN smoke）；切换语言会重建窗口并从注册表加载，未保存的表单改动/滚动位置会重置。新应用/文件夹图标为蓝渐变圆角方形+白云+绿色对勾（已查看 256px 渲染预览）；托盘/任务栏 overlay 状态图标生成与 `ITaskbarList3` 设置通过 smoke，但像素截图未人工目视确认。WebView2 登录配置目录 `%LOCALAPPDATA%\CloudSync\WpsLogin` 持久化浏览器配置，卸载时暂未清理。安装器文字仍为英文，未签名。

Rust Release 最终构建成功（包含 SDK 抽取、NWAFU 直登+自动滑块验证码识别、FOD/事件/冲突策略、安全修复、内置图标、rapid、原生历史版本、multipart block 上传、CloudPush connector/EncryptInfo/Auth probe、rclone/OpenList 兼容透明压缩加密、WPS 原生云缩略图/云属性与缩略图策略、WinFsp 虚拟磁盘挂载/缓存/自动调优/容量查询、**直接远程 WPS 树挂载、**WPS 原生邮箱密码登录（Rust/Go/Java SDK + Node/Playwright helper）**、**YOLO11n 图形验证码（captchaSwitch=1，原生 ONNX Runtime CPU/DirectML/CUDA；无 Python 主路径；推理后释放 session 并 EmptyWorkingSet，working set ~47→0.14 MiB）**、**GeeTest v4 拖动验证码 SlotNet ML**）：`target/release/cloudsync.exe` 34,437,120 字节，SHA-256 `32935FADC7C8C9E245E17F35FAAA99E7B29FD55BFB38E1DD1D93A99668F472CE`，已复制到 `windows/build/Release/cloudsync.exe` 并重新打包进安装器。配套 `nwafu-captcha.exe` 1,124,864 字节 SHA-256 `D257394CE36C4BF7358C15B81D724E17E565F873B965E3BC1AB4CEC5BE3877CB`、`mount-helper/cloudsync-mount-helper.exe` 12,210,176 字节 SHA-256 `7CC4916FBAC16B3EF6BB920E49AD021A9D3E27CFC9D2AF8AB2F0C973AFA3E5C4` 均随安装器分发。最终全量 workspace 回归 `target/final-all-features-tests2.log` 为 **296 passed / 0 failed / 4 ignored**（含 vfs_mount 40 项、新增 safe WPS rename/remove 回归）；Go mount-helper `go test ./...` 通过；GUI zh-CN/en-US smoke 与 `CloudSyncShellTest` PASS；真实 WinFsp E2E（默认网络驱动器、local/direct-local 读写、双挂载卸载后状态保留、`--network-mode=false` 本地盘、**直接 WPS 远程挂载只读读取 4.5MB PDF**、`cmd rd /s /q` 递归目录删除和非空目录错误码 145）通过；真实 NWAFU 滑块验证码识别+登录/自动重登 live 通过；**WebDAV/FTP/SFTP/S3/FTPS 真实本地协议服务器 + WinFsp 端到端挂载 5/5 全部 PASS**（`tests/remote_bridge_live.py`；FTPS 绕开 OpenSSL TLS1.3 上传通道重置并固定 TLS1.2 后 PASS；FTP 安全备份改名、S3 `dir/` 目录修正）；GUI WPS 云媒体 HTTP 伴随服务 + 预览面板（`CloudSyncDesktop.exe` 2,695,680 字节 SHA-256 `480A46CE61C57272C537E0FD63DCF0600AD223C31AA7D40AB46CD3AF40E60CA9`）真实进程 E2E、zh-CN/en-US smoke PASS；Java SDK 30 tests、原生 YOLO switch=1 与 WPS 邮箱登录测试通过；**CFAPI FOD 图标/云操作修复**（上传后所有文件转 InSync、旧文件补标、Pin 水合/取消固定释放空间、NOTIFY_DEHYDRATE Ack）真实 Cloud Filter live 测试通过；**Explorer IThumbnailProvider**（17 扩展、云端缩略图不走原文件下载、失败回退系统处理器）COM/IshellItemImageFactory 测试通过；**全功能设置向导**（Server/直连/WPS/Restic + 安全步骤，zh/en smoke）、**WPS 文件夹 lazy-load**、**二进制命名管道 IPC**（warm p50 1.27ms vs spawn 51.7ms，40×）及 **紧凑托盘弹窗**（410×700 DIP）全部验证通过；WinML 实际推理 5/5 与 native DML `provider_used=dml`（warm 3.05ms，working set 释放至 0.14MiB）通过；GeeTest SlotNet v2 增加 silhouette snap，page-flow 12 例 11 exact 且 live 复测 2 次登录成功。未将构建产物或临时凭据写入 Git（`target/`、`windows/build/` 均在 `.gitignore`；`mount-helper/cloudsync-mount-helper.exe` 为随仓库分发的 helper）。

## 本机 Files On-Demand 支持验证

- 系统：Microsoft Windows Server 2025 Datacenter，10.0.26100，x64 QEMU 虚拟机；D: 为 NTFS 且健康。
- 服务：`cldflt` / `CldFlt` 均 `Running`、自动启动；Cloud Filter API 已存在，**不需要额外安装 Windows 可选功能或开启 Developer Mode**。
- 用 release `cloudsync.exe server`（127.0.0.1）与 `client --cloud-files --notify poll` 在本机 D: 临时目录实际注册同步根并同步 `hello.txt`：
  - 同步后 `fsutil reparsepoint query` 显示 reparse tag `0x9000401a`（Cloud Files provider placeholder），`attrib` 为 `A O`（离线），`fsutil file queryextents` 显示 `LCN: 0xffffffffffffffff`（未分配本地簇）。
  - 在常驻 client 运行期间读取 `hello.txt`，Cloud Filter range callback 被调用，返回内容 `hello fod`；读取后 `attrib` 离线标记消失，`queryextents` 显示实际 LCN 已分配，证明按需水合可用。
  - 仅 `--once` 结束后 provider 进程退出，离线占位符在下次启动 agent 前不能水合，这是 Cloud Filter provider 的正常语义；常驻 `client`/`wps` 进程保持可用。
- 结论：本机原生 Files On-Demand 已经可用且被实际启用验证；WPS 可选 FOD 不受系统条件阻塞，并已进一步用真实 WPS 账号完成离线占位符、按需水合、远端更新不水合与原生事件唤醒、detach 恢复的端到端验证（详见 [wps-sync.md](wps-sync.md) 与 `target/fod-live-verifier.log`）。测试目录已清理。

## WPS 实盘验证

实盘使用临时授权账号 Cookie，全部存活于系统临时目录、未进入仓库。成功与负向结果见 [wps-sync.md](wps-sync.md)。WPS 会话随后由账户侧重置过，所以重启实盘前需重新登录/粘贴 Cookie；这一事实也验证了失效会话的正确报错路径。

最终测试数量、UI 截图/冒烟及 release 构建结果在交付时补记于本节末尾。



