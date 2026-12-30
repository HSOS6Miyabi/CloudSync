# AGENTS.md — CloudSync 维护与代理导航

本文件仅作**高层引导与红线速查**。详细不变量、踩坑记录与新后端接入步骤已拆至 `docs/`，按任务直接查阅对应文档即可。

## 文档导航（按任务查阅）

| 你要做什么 | 必读文档 |
|---|---|
| **理解 IPC、CFAPI、UI、安装器踩坑与详细工程规范** | [docs/MAINTENANCE_AND_GOTCHAS.md](docs/MAINTENANCE_AND_GOTCHAS.md) |
| **新增或改造存储后端**（Rust 核心 + 二进制 IPC + WinUI 3 + 验收清单） | [docs/ADDING_A_STORAGE_BACKEND.md](docs/ADDING_A_STORAGE_BACKEND.md) |
| **查看 2026-12-30 数据安全与同步死锁审计报告** | [docs/AUDIT-CRITICAL-FIXES-20261230-ZH.md](docs/AUDIT-CRITICAL-FIXES-20261230-ZH.md) |
| **使用或维护 `cloudsync serve` Web 文件服务器与透明前处理器** | [docs/serve.md](docs/serve.md) |
| **核查 CI 测试环境前提与流程** | [.github/workflows/ci.yml](.github/workflows/ci.yml)、[tests/hosted-core-temp.ps1](tests/hosted-core-temp.ps1) |

## 目录速览

- `src/` — Rust 核心同步引擎与 CLI（`cloudsync.exe`）；含 `src/serve/`（`cloudsync serve` 网页/WebDAV/S3 共享服务）、共享组合原语（`src/sync_runtime.rs`、`src/sync_protocol.rs`、`src/workspace_paths.rs`）与常驻多实例管道（`src/desktop_ipc.rs`）。
- `sdk/rust/` — `wps365-sdk` 与 `nwafu-captcha`（另含 `sdk/java/`、`sdk/captcha/`）。
- `native/` — CFAPI 占位符桥接（`cloud.cpp`）、签名校验、Explorer 云端缩略图 COM 提供程序（`shell_thumbnail.cpp`）。
- `windows/` — **WinUI 3 桌面端源码直接在此目录下**（`main.cpp`、`shell_command.cpp`、`desktop_ipc.h`、`binary_event_pipe.h`、`process_runner.h`、`provider_registry.h`、`ui_guards.h`、`ui_language.h`、`assets/make-assets.ps1`）。
- `windows/installer/` — 机器级安装包（`CloudSyncMachine.iss`、`build.ps1`）及哈希钉死的注册脚本。
- `mount-helper/` — Go WinFsp 虚拟盘挂载辅助进程。
- `tests/` — 集成测试、安装器冒烟与哈希校验脚本。

## 核心架构原则（一句话版）

1. **组合优先，不丢特性**：用正交共享模块（`sync_runtime`、`sync_protocol`、`workspace_paths`、`process_runner.h`、`provider_registry.h`、`ui_guards.h`）消除重复bug，禁止强行抽象“最小公分母”大 Trait。
2. **全面走多管道二进制 IPC**：
   - 桌面热路径短请求（配额、前处理器策略、WPS 检查、挂载/选中态查询）→ 常驻 `cloudsync.exe ipc-server` 的 **`CSIP`/`CSRP` v1** 双通道多实例管道（opcodes `1..=8`）；
   - 长驻同步守护进程事件 → **`CSAE` v1** 命名事件管道（`CLOUDSYNC_EVENT_PIPE`）+ `CSAP` v2 传输进度管道；`stderr` 仅作日志；
   - Explorer 缩略图 → 命名管道 `\\.\pipe\cloudsync-media-<hex>`（TCP `127.0.0.1` 仅留给 WebView2/媒体 Range 预览）；
   - 极少数隔离边界子进程（如 `CLOUDSYNC_MANAGED_MASTER` / 退场清理）→ 必须经 `windows/process_runner.h`（禁手写 `CreateProcessW`/`PeekNamedPipe`）。
   - **严禁静默回退 `stdout`**：桌面端所有二进制命名管道 IPC 必须 fail-closed——管道创建/连接/读写失败时直接报错，禁止降级为拉起 CLI 解析 `stdout`。仅当终端独立运行 CLI（未设置 `CLOUDSYNC_EVENT_PIPE`）时才输出人类可读 `stdout`。

## 不可触碰的红线

- **严禁提交**任何凭据、Cookie、Token、私钥、个人路径。
- **哈希钉死脚本**：`windows/installer/Validate-ShellGeneration.ps1`、`register-shell-machine.ps1`、`Initialize-MachineRegistration.ps1` 按 SHA-256 锁定，以防止管理员安装器执行期间发生脚本篡改或 TOCTOU 提权；修改它们或向 `CloudSyncMachine.iss` 加 `[Files]` 时，必须同步更新哈希钉死值并通过 `windows-machine-stream-hash.ps1` 与 `windows-machine-installer-smoke.ps1`。
- **严禁提权强杀/重启 `explorer.exe`**；重装必须保留 `MachineRegistrationV1\S-*\*.pending` 见证；外层 `SetupLdr` 必须保持 `requireAdministrator`。
- **CFAPI 铁律**：本地监听（`Observer`）必不可少；新建目录及选定根目录必须在 Pass-1 标记 `InSync`（`FILE_SHARE_DELETE`）；父目录用 `!rules.excludes(p)`；`<root>\.cloudsync-work\index` 走 `workspace_paths.rs`。
- **WinUI 铁律**：仅用 `ThemeResource` 画刷；每个 `ContentDialog::ShowAsync()` 必须持 `ModalDialogGuard`/`BoolScopeGuard`；单一顶部 `InfoBar` 报错且不露原始 `[stage/code]`；不得出现没有“强制移除”兜底的死胡同窗口；`ui_language.h` 零重复键；保留图标资源 `#101` 与 `#201–#245` 及 `Assert-ExplorerBounds`；修改 `.ico` 依赖须保持 `app.rc` 的 `OBJECT_DEPENDS`。
- **大文件分块（V2 Split）自定义大小**：分片大小必须为 `4 MiB` 的正整数倍（`4 MiB ..= 4 GiB`），且触发阈值 `>=` 分片大小。

## 常用构建与验证命令

```powershell
# Rust（webdav-http3 必须带 reqwest_unstable）
$env:RUSTFLAGS = '--cfg reqwest_unstable'
$env:CLOUDSYNC_USN_ACCESS = 'off'   # 51 项 owned fixture 测试必需
cargo test --lib --features webdav-http3 -- sync_runtime sync_protocol workspace_paths desktop_ipc

# Rust 本地快速并行 Release（正式发布不设 CODEGEN_UNITS/LTO 覆盖）
$env:CARGO_PROFILE_RELEASE_CODEGEN_UNITS = '48'; $env:CARGO_PROFILE_RELEASE_LTO = 'off'
cargo build --release --features webdav-http3 --bins

# C++ / WinUI 3（需在 vcvars64.bat 环境中）
cmake --build windows/build-release --config Release

# 安装器自测（不改本机注册表）
pwsh -NoProfile -ExecutionPolicy Bypass -File tests/windows-machine-installer-smoke.ps1 -SelfTest
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests/windows-machine-stream-hash.ps1
```

更完整的命令、参数、C++ 测试入参与 CI `TEMP` ACL 前置说明见 [docs/MAINTENANCE_AND_GOTCHAS.md §6](docs/MAINTENANCE_AND_GOTCHAS.md#6-安装程序安全红线与构建ci-注意事项)。

## 当前交接速查（2026-12-30）

- [维护者交接与用户需求](docs/MAINTAINER-HANDOFF-20261230-ZH.md)、[综合交接](docs/HANDOFF-ZH.md)、[构建验证](docs/build-verification.md)；详细验收分模块见交接内索引。原有维护规范及红线保持。
- 已交外包团队，核实在用分支与工作树，保留他人的工作及历史证据；其他人员已验收的同版本、同范围不重复。用户明确 x64 全局安装足够，ARM64 不作验收阻塞。
- 每次改动持续更新对应详细文档、进度和验收范围，再同步维护本 AGENTS.md 的精简索引；不用长篇实现说明替代专项文档。
