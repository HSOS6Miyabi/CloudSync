# CloudSync 0.1.4 · 普通权限启动与同步故障排查

同时查阅 [0.1.3 的目录与文件历史排查](DESKTOP-RECOVERY-V13-ZH.md)、[安装后以普通用户身份启动](WINDOWS-INSTALLER-USER-LAUNCH-ZH.md)和 [IPC 协议](desktop-ipc.md)。

## 普通权限启动和转储

用户报告 0.1.3 在启动或「保存并重新连接」时退出。最后一条界面消息是「正在准备按需文件」。普通权限能触发，管理员运行未触发。事件中的进程是 `cloudsync.exe`，退出码 3221226505 对应 `0xC0000409`。这是 Windows [快速失败](https://learn.microsoft.com/en-us/cpp/intrinsics/fastfail?view=msvc-170)的异常代码。判断原因需要异常参数、异常上下文和匹配的调用栈。仅凭 `ucrtbase.dll+0xa527e` 无法断言是访问被拒、缓冲区损坏或 WPS 登录失败。

1. 安装需要管理员权限，日常启动、资源管理器和同步代理应在同一用户的普通权限会话中运行。不要把「始终以管理员身份运行」当作修复。不同完整性级别会影响窗口消息和通知激活。
2. 安装包给 `cloudsync.exe` 单独配置 [Windows Error Reporting 本地转储](https://learn.microsoft.com/en-us/windows/win32/wer/collecting-user-mode-dumps)。已安装 0.1.3 时也可只运行 `CloudSync-Enable-CrashDumps-x64.exe`。默认目录为 `%LOCALAPPDATA%\CloudSync\CrashDumps`，保留最近三份小型转储。已有程序专用策略会保留，实际路径可能不同。系统策略、调试器或保存失败都可能阻止生成。启用前的崩溃无法补录。
3. 普通权限重新连接。若再次退出，记录版本、时间、进程号、十六进制退出码和最后检查点，再匹配 `cloudsync.exe.<进程号>.dmp`。转储可能含用户数据，只保存在本机。不要把文件传到公开问题单或运行记录。
4. 校验 EXE 的 CodeView GUID 和 Age 与归档 PDB 匹配。使用 x64 调试器读取 `.exr -1`、`.ecxr`、`kn` 和 `lmvm cloudsync`。禁止使用其他构建的同名 PDB 推断行号。不能用测试宿主的转储解释同步代理崩溃。

| 最后检查点 | 接下来检查 |
| --- | --- |
| `volume`、`owner`、`events` | 文件系统支持、根目录身份、桌面事件管道和回调初始化 |
| `root`、`shell`、`filter` | 已有同步根归属、当前用户的 Shell 注册和 Cloud Filter 连接 |
| `connected`、`scope`、`ready` | 回调上下文所有权、选择性同步状态发布与就绪交接 |
| `restore`、`capabilities`、`watch` | 既有状态恢复、能力通知和进入监听阶段 |

检查点仅说明最后到达的位置。桌面仅接收固定标签，避免把任意 stderr、路径或凭据当作诊断信息。异常退出后保留手动重连入口，避免排队中的重连立刻重复启动。WPS 连接一旦成功便由对象持有回调上下文，后续初始化失败时先关闭连接再释放。原生注册边界把异常转换为错误值。缓存事件与范围反馈由 Tokio 等待唤醒。

## 资源管理器命令和密钥

- 文件历史适用于有历史能力的文件。挂载只适用于合格的目录。菜单枚举读有界快照，执行前重新核对工作区、路径、范围和策略。快捷方式始终指向选中的链接本身。最近活动通过扩展名和文件属性查询 Shell 图标，不能打开真实内容或跟随链接。
- Shell 命令异步交给桌面进程。接收端先排队再唤起界面，避免在消息回调内等待 XAML 或网络。未连接、需要配置或格式不支持时提供对应处理入口。禁用经典气泡通知。查看详情、删除、恢复与冲突处理共用相同的工作区和批次校验。
- 「前处理器」内可设置内容密码、可选的第二密码并导入或导出受密码保护的 `.cskey`。备份密码需 12–1,024 个 UTF-8 字节。请把备份保存在同步根目录外。备份仅含内容密钥资料，不含 WPS 登录信息。Windows 本机配置继续使用 DPAPI。备份格式版本 1 使用独立随机盐和随机 nonce，经 scrypt 派生并用 AES-256-GCM 认证加密。
- 已绑定的 WPS 工作区必须核对原有密钥。普通未加密且无规则的工作区允许预先配置密钥。预先配置不会把旧文件自动转换为加密格式。不可就地改变的格式需提示原因。禁止用错误密码覆盖原有密钥。
- 压缩等级随算法变化。Gzip 1–9，推荐 6。Zstd 1–22，推荐 3，20–22 级提示内存开销。默认、目录和文件规则保留各自的继承语义。调整等级只影响后续写入。历史副本按实际剩余空间校验，避免把 NTFS 分配取整误判为空间不足。

## 范围外项目和父目录

只选 MoeTeam 时，根目录中其他纯本地项目不上传。仅发布临时状态可能仍显示「等待上传」。对属于本应用同步根、卷号与文件 ID 核实一致的普通本地文件和目录，使用可逆的本地排除标记。移回选中目录时撤销该标记，保留真实手工排除规则。不得修改其他提供程序、身份不明项或已有远端占位符。对 `.lnk` 等快捷方式不调用会解析目标的 [StorageFile](https://learn.microsoft.com/en-us/uwp/api/windows.storage.storagefile) 路径接口。

启动核对覆盖多个兄弟分支和共同祖先，先处理子项，再检查父目录自身。保留尚未完成、冲突或错误的路径及其上级反馈。只根据可核实的本地、远端和索引证据恢复正常状态，不为消除蓝色箭头伪造上传成功。对仅联机文件只检查元数据。

## 系统和桌面进度

上传由共享观察器接收实际字节数。按传输标识记录累计值，向各级祖先增量更新已知大小和已传字节，不扫描兄弟目录。每次更新经过的节点数量随路径深度增长，Shell 发布另行节流。目录进度仅覆盖已知的活动传输。最后一个传输结束时撤下临时状态，恢复前重新核对目录身份和变更。未知总量与失败不能显示为 100%。

下载由 Windows 指定读取范围。压缩包软件可能只要文件尾的 160 KiB，复制程序也可能把 678 MiB 文件拆成多个独立请求。桌面显示当前请求量，Windows 复制窗口按目标已写入的字节统计。[CfReportProviderProgress2](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/nf-cfapi-cfreportproviderprogress2) 可用时使用请求进程的会话，不可用时回退到 [CfReportProviderProgress](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/nf-cfapi-cfreportproviderprogress)。只计算请求范围内的进度，跳读偏移和对齐填充不计作已完成。首段尽早交给 Windows，取消时停止提交。按需下载与释放空间的完成事件独立于同步周期。

### 复测步骤

1. 在普通权限、已接通 CSAE 的进程中首次连接临时 NTFS 根，退出后保留占位符，再重连三次。检查每次都能按需读取，最后正常断开。禁止清索引、强制注销或让测试操作用户目录。
2. 在同一个资源管理器视图观察大文件上传开始、1%、5%、8%、中段、末段和结束。禁止 F5、重开、切换选择或强制重绘。分别记录文件属性、目录汇总和窗口画面。
3. 先读 ZIP 尾部，再复制完整文件。分别记录 Cloud Files 接口结果、已提交的数据、桌面事件、Windows 自动下载通知和复制窗口。接口成功不能代替可见进度验收。
4. 对文件和目录分别从 Explorer 发起历史、排除、压缩、加密和挂载。验证有响应、命令适用性、无配置入口和失败后可重试。中英文界面检查长文件名、行距和按钮。检查导出后使用正确和错误的备份密码恢复。

### 验收边界

本轮以隔离的 WPS 回环服务、真实 Windows Cloud Files 和桌面测试为主。发行包禁止启用测试专用回环功能。用户现场安装、该账号与机器上的普通权限崩溃以及不同 Windows 版本的外观需单独验证。其他存储驱动按要求只列入待办，优先复测公共路径、能力降级和进度。Linux Serve 的后续工作见 [同步盘交接](SERVE-LINUX-SYNC-DRIVE-HANDOFF-ZH.md)。

## 0.1.4 的本机回执

证据目录以 `target/p0-20261231/` 为起点。安装包与自动化测试程序分开核对。

| 项目 | 结果和复查位置 |
| --- | --- |
| 安装包 | `win-package-dist-shared-v14-fast/CloudSync-Setup-0.1.4-x64.exe`，262,121,635 字节，SHA-256 为 `130498548706cabb7f854aece6d49b2471b167890ac2cb2fc1ab771cb60d3227`。未签名，未在测试机执行安装。 |
| 构建 | `package-verify-shared-v14-fast.json` 与安装包同目录。Rust release-fast、WinUI Release、Shell、宿主、缩略图和 Inno 均编译成功。构建前后核对 566 个输入。未启用测试专用 WPS 回环特性，未把项目测试程序和符号打包。 |
| 调试符号 | `v14-final-build/rc7-symbols/cloudsync.pdb`，GUID `79FCEBBD-5004-4758-9576-5968A661DD21`，Age 1。0.1.3 对应 `crash-tools/symbols/0.1.3/cloudsync.pdb`，GUID `28DBC605-1BF5-42E3-82C5-699C88D6F84A`，Age 1。 |
| 桌面回归 | `agent-pipe-replay-p0/run.log` 检查异常退出、检查点过滤和管道收尾。`luna-shell-menu-p0/invoke-only.log` 和 `luna-shell-activation-live/run.log` 分别检查菜单调用和跨进程激活。界面回执在 `win-evidence/v14-iocp/`。 |
| Rust 与 SDK | `rust-dev-evidence/luna-latest-shared-public-v014-summary.log` 的 21 项通过，含压缩等级、密钥、历史副本、目录汇总和下载。另见 `luna-latest-bin-path-v014-summary.log`、`luna-sdk-hydration-range-v014.log` 和 `luna-transfer-io-lib-v014.log`。 |
| 普通权限启动 | `cfapi-evidence-v12/v12-desktop-reconnect-v30-v014.log` 使用普通中完整性令牌和临时 NTFS 根。首次打开后连续三次重新连接，每次先到达 ready，再从新的仅联机文件读取 524,401 字节、核对内容和桌面起止事件，最后正常断开。测试运行在开发目录，不覆盖 Program Files 的安装准入或用户机器上的注册记录。 |
| 目录与范围 | `cfapi-evidence-v12/v12-directory-chain-media-v27-rc4-private-temp.log` 覆盖两个兄弟分支和共同祖先。`v12-scope-shortcut-link-badge-novisual.log` 与实窗截图 `explorer-early/scope-f424bab9d321433b90983be83109a23e/scope-view-baseline.bmp`、`scope-view-team-selected.bmp` 覆盖普通文件、目录和 `.lnk` 快捷方式：三者均读回 `9001 / 未在同步范围内 / CloudSyncDesktop.exe,-231` 且在状态列可见排除图标（⊖），`shortcut_opened=false`，移入 `Team/` 后自动清除并仅上传链接本身。 |
| 进度汇总 | `cfapi-evidence-v12/v12-exclusion-folder-progress-v29-current.log` 中一个兄弟文件已传 2,345 字节，另一个传 65,536 字节。父目录读回 67,881 / 8,390,953，随后正常结束。 |

## 0.1.4 后续补验回执（`.lnk` 徽章修复、988 MiB 无 F5 上传与复制边界）

本轮修改了 `native/shell.cpp`（对 `.lnk`/`.url`/`.wsh` 改为通过 `IShellItem2::GetPropertyStore(GPS_READWRITE | GPS_EXTRINSICPROPERTIESONLY)` 直接写入/清除 `PKEY_StorageProviderCustomStates`，不调用会解析目标的 `StorageFile::GetFileFromPathAsync`）和 `tests/support/wps_scope_shortcut.rs`（收紧断言要求 `.lnk` 同样读回 `9001` 排除徽章），并在 `AGENTS.md` 中记录了模型代称消歧说明。`native/cloud.cpp`（`CF_HYDRATION_POLICY_PROGRESSIVE`）保持不变。

| 项目 | 结果和复查位置 |
| --- | --- |
| 新安装包（含 `.lnk` 徽章修复） | `win-package-dist-shared-v14-lf/CloudSync-Setup-0.1.4-x64.exe`，262,124,407 字节，SHA-256 为 `6B703BB5F8AD92A5C6E0F485E3E6F35B1083A4DAE2795C569C9050FEC31B6F52`（未签名，未在测试机执行安装；原 `win-package-dist-shared-v14-fast` 原样保留）。暂存 755 个文件，0 个 `.pdb`，0 个项目测试程序。 |
| 核心程序与 PDB | `cloudsync.exe`（`release-fast`，未启用 `owned-wps-loopback-fixture`）：81,184,256 字节，SHA-256 `171B133585A7A06E5BE64530178BB4B5EC98427FEB220AAF4F63C466683AED6E`。匹配 PDB：`v14-linkfix-symbols/cloudsync.pdb`（166,621,184 字节，SHA-256 `78C01E867DFFDD394A92216D10FCEF2D3BD27B0B51C27B5D61A936B039AB415B`），PE CodeView 与 PDB 流 1 均为 `{68D86D02-2649-49BC-A5AA-394D6012BB75}` Age 1。 |
| 静态策略检查 | `tests/transfer-io-policy.ps1`、`tests/no-classic-notifications.ps1`、`tests/windows-installer-launch.ps1` 均返回 0。 |
| 范围外 `.lnk` 实窗图标 | 非视觉：`cfapi-evidence-v12/v12-scope-shortcut-link-badge-novisual.log`（`TEST_EXIT=0`）。实窗：`explorer-early/scope-f424bab9d321433b90983be83109a23e/manifest.json`（`OBS_EXIT=0`，`1 passed; 0 failed`），`Snow Shot`、`compare.txt`、`outside-folder` 均可见排除图标（⊖），`Team` 显示云朵，`shortcut_opened=false`。测试二进制：`rust-opt-tests/debug/build/cloudsync/0a2f8ebf212d902f/out/wps_cloud_files-0a2f8ebf212d902f.exe`。 |
| 988 MiB 无 F5 上传进度 | `explorer-early/upload-ed756818-4dbb-4f16-887d-bc2e7ab620ab/manifest.json`（使用预编优化测试二进制 `95a82b898e1267ed`，耗时 136 秒，`1 passed; 0 failed`）。同一未选中窗口、无 F5 下，`sample-01`（1.41% / 14.6 MB）即出现蓝色进度条，`sample-08`（8.10%）、`sample-50`（50.87%）持续推进，`sample-100` 切为绿勾并清除进度。父目录 `Team` 独立读回 `progress_u32=50,100`、`sync_status=1540`（`team-parent-transfer-50.txt`）。 |
| 在线 ZIP 外部复制（`IFileOperation` 与 `CopyFileExW` 边界） | `IFileOperation` 复测通过：`cfapi-evidence-v12/v12-zip-shell-copy-post-link-fix.log`（二进制 `0a2f8ebf212d902f`，`TEST_EXIT=0`，`sink=true`，进度 1024..2050/2050）。在 Windows Server 2025 24H2（Build 26100.33650）上，`CopyFileExW` 仅在「预读 160 KiB 尾段 + 文件尾未 4 KiB 对齐（`32 MiB + 118 B`）+ `CF_HYDRATION_POLICY_PROGRESSIVE`」组合下于 `33,554,432 / 33,554,550` 处返回 `os error 379`（所有 `cf-fetch` 均返回 `hr=00000000`，报错后文件属性已转为 `0x20`，同文件再次 `CopyFileExW`、`fs::copy` 与尾段直读均立即成功）；无尾段预读的全在线 `32 MiB + 118 B` 文件和精确 4 KiB 对齐的 `32 MiB` 预读尾段文件下，`CopyFileExW` 均直接通过。 |

## 0.1.4 `cloudsync.exe.53412.dmp` 崩溃根因与修复

通过匹配 `v14-linkfix-symbols/cloudsync.pdb`（PE 时间戳 `6B363738`）分析 `cloudsync.exe.53412.dmp`（PID `53412`，检查点 `shell`，退出码 `0xC0000409`）：

1. `cloudsync!cs_connect`（`native/cloud.cpp`）调用 `cs_shell_register_with_outcome`（`native/shell.cpp`）进入 WinRT `StorageProviderSyncRootManager::Register(info)`。
2. `windows.storage.dll!CSyncRootManagerStatics::Register`（`onecoreuap\shell\windows.storage\storageproviderregistration.cpp`）在 `0x30d` 行挂起 `wil::ScopeExit` 回滚 lambda（调用 `RemoveStorageProviderInfo(id)` 并带 `THROW_IF_FAILED`）。
3. `0x311` 行调用 `CSyncRootManagerCache::SetUserSyncRoot(id, path)` 返回 `0x80070005`（`E_ACCESSDENIED`，可能源于当前用户 SID 下存在重叠 `UserSyncRoots` / `PendingRedirectionUserSyncRoots` 项，或此前提权注册留下的键对普通用户无写/删权限）。
4. 栈展开期间 `~ScopeExitFn` 调用 `RemoveStorageProviderInfo(id)` 再次返回 `0x80070005` 并抛异常，触发 `std::terminate()` → `ucrtbase!abort()` → `int 29h`（`0xC0000409`）。C++ `try/catch` 无法捕获析构期的 `std::terminate()`。

修复措施：

- 在 `native/shell.cpp` 新增 `sync_root_register_preflight`，并接入 `cs_shell_register_with_outcome` 与 `native/shell_joint_v3_production.inc` 的 fresh/rejoin `Register()` 之前：
  - 先检查 `HKLM\Software\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager` 的建子键权限及已有同名键整棵子树的写/删权限；
  - 仅读取当前用户 SID 在其他子键 `UserSyncRoots` / `PendingRedirectionUserSyncRoots` 下的值（不枚举或读取其他用户 SID），以路径边界安全的词法与最终路径/文件 ID 校验重叠同步根；
  - 检测到重叠时跳过 WinRT `Register()` 并返回 `E_ACCESSDENIED`（避免 `0xC0000409`；自身旧键重叠时保留现有 CFAPI 回退，外部重叠与显式 V2 严格拒绝）。
- 检测到 `ExistingKeyLocked` 或 `ParentAccessDenied` 时，`try_auto_elevated_sync_root_acl_repair` 在非提权、交互会话、正式 `cloudsync.exe`（排除测试/CI 环境及 `CLOUDSYNC_NO_AUTO_ELEVATE`）下每键仅发起一次 UAC，运行隐藏子命令 `repair-sync-root-acl --root ... --sid ...`（`cs_shell_repair_sync_root_acl`），仅给 `CloudSync!<SID>!<vol>-<fileId>` 键补授当前用户 SID 权限，不改写父键 DACL，不让桌面端或同步代理长期提权。
- 同步将桌面端所有 WebView2 实例统一配置为共享 `%LOCALAPPDATA%\CloudSync\WpsLogin`（`EBWebView`，为兼容保留原目录名），在 `windows/main.cpp` 的 `wWinMain` 启动时统一调用 `configure_shared_webview2_user_data_folder()`，并已写入 `AGENTS.md` 与 `docs/MAINTENANCE_AND_GOTCHAS.md`。

验证回执：

- `windows_cloud::wps_shell_register_overlap_preflight_returns_access_denied_without_crash`：通过（0.93 s，确认重叠子目录在 V1/V2 下均返回 `0x80070005` 且无崩溃、无残留键，前缀相似兄弟目录 `workspace2` 正常注册并注销，非提权下 `repair_sync_root_acl` 拒绝系统 SID 与普通调用且不弹 UAC）。
- `windows_cloud::wps_desktop_reconnect_existing_placeholders`：通过（3.57 s，普通权限首次连接 + 3 次重连并正常断开）。
- `tests/serve.cjs` 与 `tests/serve_stream.cjs`：均返回 0。
- `tests/transfer-io-policy.ps1`、`tests/no-classic-notifications.ps1`、`tests/windows-machine-installer-smoke.ps1 -SelfTest`（91 项）：均返回 0。
- `CloudSyncDesktop.exe` Release（含统一 WebView2 数据目录）：VS18 CMake 增量重编通过（`GUI_BUILD_EXIT=0`，9,685,504 字节）。
- 边界说明：本机隔离环境不弹 UAC，实际提权修复流程及用户原机 `SyncRootManager` 残留键仍需在用户机上用新安装包验证。
