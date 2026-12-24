# 本地构建环境与验证记录

> 下列版本、命令与测试数量是历史构建记录，需结合各自二进制 SHA 和对应源码。它们不构成当前版本的发布证明；本轮签名安装、实际用户 WPS 连接、真实 Windows 11 资源管理器集成及最终产品完整验收仍需单独完成。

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



