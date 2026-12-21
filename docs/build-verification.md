# 本地构建环境与验证记录

本机（Windows x64）已配置并验证 Rust 与 WinUI 桌面端工具链。以下命令在 PowerShell 中执行。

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

WPS 集成（含 Files On-Demand、原生事件提示与冲突策略）后最终 `cargo test --all-targets --no-fail-fast` 退出 0：20 个顶层测试目标全部通过，**133 passed、0 failed、3 ignored**（`storage_mutex` 的自启动子进程结果不重复计数；ignored 为两个百万级规模测试和一个需要真实 Cookie 的 live range 测试）。其中 `src` 内 WPS 单元测试 8 项、`tests/wps_mock.rs` 7 项、`tests/wps_cloud_files.rs` 9 passed/1 ignored（内置 mock 的真实 Cloud Filter 生命周期，含冲突策略、事件唤醒、detach）、`tests/direct_webdav.rs` 1 项以及既有原生 Cloud Filter 集成测试 23 项均通过；完整日志为 `target/wps-fod-all-targets-final3.log`、`target/wps-fod-live-final.log`、`target/wps-fod-native-cfapi-final.log`。

## Windows 桌面构建注意

本机环境中同时存在大小写不同的代理变量（例如 `NO_PROXY` 与 `no_proxy`），MSBuild 18 可能报 MSB6001 “已添加项”。配置 CMake 时只在子进程中清除小写变量，保留大写代理供依赖下载：

```powershell
cmd.exe /d /c "set http_proxy=& set https_proxy=& set no_proxy=& \"C:\Program Files\Microsoft Visual Studio\18\Enterprise\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe\" -S windows -B windows/build -A x64"
cmd.exe /d /c "set http_proxy=& set https_proxy=& set no_proxy=& \"C:\Program Files\Microsoft Visual Studio\18\Enterprise\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe\" --build windows/build --config Release"
Copy-Item target/release/cloudsync.exe windows/build/Release/
```

基线 C++ Release 构建成功：`CloudSyncDesktop.exe`、`CloudSyncShell.dll`、`CloudSyncShellHost.exe`、`CloudSyncShellTest.exe`；`CloudSyncShellTest.exe CloudSyncShell.dll` 退出 0（Explorer 命令工厂、workspace/folder 过滤、Restic history 可见性通过）。

桌面端需让 `cloudsync.exe` 与 `CloudSyncDesktop.exe` 位于同一目录。正式打包可再运行 `windows/installer/build.ps1`（需要 Inno Setup；本机当前未安装时不作为已执行项）。

最终桌面 Release 构建成功：`windows/build/Release/CloudSyncDesktop.exe` 1,019,904 字节，SHA-256 `F311031A02AB25C5E9C9E96A6B12A073670D9F658A863D9F1E4EE05F7CE95E50`。官方 `tests/windows-desktop.ps1` 最终冒烟退出 0，结果 `PASS: settings navigation, activity center, real layout, event rendering, WPS 365 panel, wizard layout, cookie hygiene, scope guard`。WPS 向导包含 4 步引导、账号验证、整盘/文件夹树选择、规则/删除/冲突说明、只读或写测试；Cookie 仅以 DPAPI 管理的环境引用保存，未写入日志。旧 DPAPI 存储凭据在配置成功发布后清理；`--cleanup-storage-secrets` 清理默认及所有 profile 的托管密钥并接入卸载器。卸载器未在本机未安装 Inno Setup 的情况下实际编译；BMP 像素截图在本 RDP 会话无法 BitBlt，未作为已人工目视确认项（测试脚本已要求新增 WPS 截图产物以供正常桌面 CI 复核）。

Rust Release 最终构建成功（包含 FOD/事件/冲突策略与内置图标）：`target/release/cloudsync.exe` 30,208,512 字节，SHA-256 `49FFDD691D2BEF6C02134E8B083FD420DE9B9D34DFE1A87854FFE860B7BE2369`，已复制到 `windows/build/Release/cloudsync.exe`。使用新获取的有效会话对 **这一版 release 二进制**复验：`--version` 输出 `cloudsync 0.1.0`；`wps-inspect` 退出0，返回账号 1662033382、4 个空间、depth≤2 共18个可选文件夹/空间、truncated=false；`wps-detach --help` 正常。此前一版 release 的 `storage-test --write` 已退出0完成 WPS 登录、列表、唯一临时文件上传、回读和删除；本版真实 WPS FOD live 验证见下节/独立日志。未将构建产物或临时凭据写入 Git（`target/`、`windows/build/` 均在 `.gitignore`）。

## 本机 Files On-Demand 支持验证

- 系统：Microsoft Windows Server 2025 Datacenter，10.0.26100，x64 QEMU 虚拟机；D: 为 NTFS 且健康。
- 服务：`cldflt` / `CldFlt` 均 `Running`、自动启动；Cloud Filter API 已存在，**不需要额外安装 Windows 可选功能或开启 Developer Mode**。
- 用 release `cloudsync.exe server`（127.0.0.1）与 `client --cloud-files --notify poll` 在本机 D: 临时目录实际注册同步根并同步 `hello.txt`：
  - 同步后 `fsutil reparsepoint query` 显示 reparse tag `0x9000401a`（Cloud Files provider placeholder），`attrib` 为 `A O`（离线），`fsutil file queryextents` 显示 `LCN: 0xffffffffffffffff`（未分配本地簇）。
  - 在常驻 client 运行期间读取 `hello.txt`，Cloud Filter range callback 被调用，返回内容 `hello fod`；读取后 `attrib` 离线标记消失，`queryextents` 显示实际 LCN 已分配，证明按需水合可用。
  - 仅 `--once` 结束后 provider 进程退出，离线占位符在下次启动 agent 前不能水合，这是 Cloud Filter provider 的正常语义；常驻 `client`/`wps` 进程保持可用。
- 结论：本机原生 Files On-Demand 已经可用且被实际启用验证；WPS 可选 FOD 不再受系统条件阻塞（见 `wps-sync.md` if present）。测试目录已清理。

## WPS 实盘验证

实盘使用临时授权账号 Cookie，全部存活于系统临时目录、未进入仓库。成功与负向结果见 [wps-sync.md](wps-sync.md)。WPS 会话随后由账户侧重置过，所以重启实盘前需重新登录/粘贴 Cookie；这一事实也验证了失效会话的正确报错路径。

最终测试数量、UI 截图/冒烟及 release 构建结果在交付时补记于本节末尾。
