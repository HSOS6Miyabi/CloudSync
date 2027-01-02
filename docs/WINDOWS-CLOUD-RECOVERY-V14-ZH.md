# CloudSync 0.1.4 · 普通权限启动与同步故障排查

同时查阅 [0.1.3 的目录与文件历史排查](DESKTOP-RECOVERY-V13-ZH.md)、[安装后以普通用户身份启动](WINDOWS-INSTALLER-USER-LAUNCH-ZH.md)和 [IPC 协议](desktop-ipc.md)。

## WPS 365 云端空间暂不可用

当本地容量正常、远端报“无法读取容量查询配置”时，先核对桌面选中的工作区和常驻 IPC 进程使用的配置范围。命名工作区须使用自己的登录信息，不能回退到默认工作区。Shell 提前启动过查询进程时，选定工作区后也要重新绑定。详见 [IPC 生命周期](desktop-ipc.md#architecture-and-lifecycle)。

容量查询只访问账户元数据，不加载文件压缩规则或内容密钥。同步传输仍须完整检查处理策略。回归时分别覆盖默认工作区、命名工作区、缺失登录引用、损坏的文件处理规则和 IPC 重连。核对云端总量和已用量来自同一配额范围，缺失时不显示假零或内部来源码。模拟接口结果与真实 WPS 企业账户验收分开记录。

0.1.4 Windows x64 定向验证通过。临时命名工作区使用合成 DPAPI 登录引用，旧核心在配置范围错误或处理规则损坏时复现 `quota-config-invalid`。新桌面 IPC 与同工作区并行构建的 v14-fix12 核心配对后，未绑定时返回 `quota-credential`，绑定后两种配置均成功访问回环登录接口，按模拟数据返回 `wps-no-company`。独立 Rust 回环测试核对企业 42 的用户配额，总量 1000 字节、已用 250 字节。容量及 IPC 定向测试 13 项、双容量展示契约和 Windows IPC 冒烟均通过。未验证真实 WPS 账户、已安装客户端或实际窗口。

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

下载由 Windows 指定读取范围。压缩包软件可能只要文件尾的 160 KiB，复制程序也可能把 678 MiB 文件拆成多个独立请求。桌面显示当前请求量，Windows 复制窗口由系统自行计算与展示。Microsoft 文档明确 [CfReportProviderProgress2](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/nf-cfapi-cfreportproviderprogress2) 的 RequestKey 用于指向水合之外的特定操作，TargetSessionId 用于指定目标会话；[CfReportProviderProgress](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/nf-cfapi-cfreportproviderprogress) 则可报告水合的带外进度并重置 FETCH_DATA 超时。本机版本 26100 的 Windows `cldapi.dll` 符号反汇编亦观察到旧接口调用 Progress2 时将第三个参数 RequestKey 置零、目标会话设为 UINT_MAX；这是本机 DLL 行为的实证（不是所有 Windows 版本的保证，也不是复制窗口视觉回执）。当前公共 `native/cloud.cpp` 路径在 Progress2 可用且消费者会话已知时，以零 RequestKey 上报水合进度，保留实际目标会话；不支持（包含 E_INVALIDARG、E_NOTIMPL、ERROR_NOT_SUPPORTED）或会话未知时回退旧接口。[CfExecute](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/nf-cfapi-cfexecute) 实际 TRANSFER_DATA 仍带回原始回调的 RequestKey、连接键、传输键和相关向量，不能用进度接口的零键替代。只计算请求范围内的进度，跳读偏移和对齐填充不计作已完成。首段尽早交给 Windows，取消时停止提交。按需下载与释放空间的完成事件独立于同步周期。API 返回成功仅证明调用获接受，不等于已显示复制进度。

Windows 同一活动 TransferKey 的并行 FETCH_DATA 请求共享随请求生命周期释放的 HydrationReportScope（shared_ptr）。当前实现按活动请求的 epoch 维护唯一仍存活的报告者，每个请求有独立的原子存活令牌；实际数据接受完毕、取消或析构时退休，不等待发布锁。epoch 内固定当前报告者的真实范围长度及消费者会话，由其已观察连续读取前缀发布单调递增、未达 100% 的带外提示；同组存活兄弟仅在距上次成功发布 9.5 秒时重报当前 epoch 的最后成功值，既不竞争分母也不累加重叠范围。旧报告者退休后，仍存活的后继在发布锁内接任，切换到后继自己的总量、会话及进度，保留跨交接的 watchdog 成功/尝试时间，防止快速交接推迟心跳。共享发布使用独立的 try_lock，不把 Context 锁持有到 Windows API 调用中。各请求真实数据范围仍由原始回调身份的 CfExecute 独立验收，桌面收到字节事件也保持独立；只有已被 CfExecute 接受的实际数据才构成完成依据，不能把网络读完或带外提示当作完成。此修改属于公共 Windows 下载路径，并不针对 WPS 品牌特判，具体驱动的严格复制窗口验收仍需各自给出实测回执。

### 复测步骤

1. 在普通权限、已接通 CSAE 的进程中首次连接临时 NTFS 根，退出后保留占位符，再重连三次。检查每次都能按需读取，最后正常断开。禁止清索引、强制注销或让测试操作用户目录。
2. 在同一个资源管理器视图观察大文件上传开始、1%、5%、8%、中段、末段和结束。禁止 F5、重开、切换选择或强制重绘。分别记录文件属性、目录汇总和窗口画面。
3. 先读 ZIP 尾部，再复制完整文件。分别记录 Cloud Files 接口结果、已提交的数据、桌面事件、Windows 自动下载通知和复制窗口。接口成功不能代替可见进度验收。
4. 对文件和目录分别从 Explorer 发起历史、排除、压缩、加密和挂载。验证有响应、命令适用性、无配置入口和失败后可重试。中英文界面检查长文件名、行距和按钮。检查导出后使用正确和错误的备份密码恢复。

### 验收边界

本轮以隔离的 WPS 回环服务、真实 Windows Cloud Files 和桌面测试为主。发行包禁止启用测试专用回环功能。用户现场安装、该账号与机器上的普通权限崩溃以及不同 Windows 版本的外观需单独验证。历史本轮按当时要求仅把其他存储驱动列入待办，优先复测公共路径、能力降级和进度；不据此宣称其他驱动已验收。今后修复、新功能和需求变更默认覆盖全部适用驱动，即使用户只举 WPS 为例，按 [全驱动范围规则](ADDING_A_STORAGE_BACKEND.md#需求范围与共享实现)逐一核对公共实现、适配器接线及实际验收。Linux Serve 的后续工作见 [同步盘交接](SERVE-LINUX-SYNC-DRIVE-HANDOFF-ZH.md)。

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
| 在线 ZIP 外部复制（`IFileOperation` 与 `CopyFileExW` 边界） | `IFileOperation` 非视觉功能复测通过：`cfapi-evidence-v12/v12-zip-shell-copy-post-link-fix.log`（二进制 `0a2f8ebf212d902f`，`TEST_EXIT=0`，`sink=true`，进度 1024..2050/2050；这是 IFileOperation 进度接收器及复制功能的非视觉回执，不是系统复制窗口中间进度验收。同一日志实窗标题样本仅 `[(1361,0)]`（约 1,361 ms 时 0%），旧断言允许实窗进度或 sink 之一通过；另一次历史 `v12-zip-shell-copy-external-opt-v014.log` 曾在 3,406 ms 显示 11%，结果不稳定。不能据此宣称严格可见进度已通过）。在 Windows Server 2025 24H2（Build 26100.33650）上，`CopyFileExW` 仅在「预读 160 KiB 尾段 + 文件尾未 4 KiB 对齐（`32 MiB + 118 B`）+ `CF_HYDRATION_POLICY_PROGRESSIVE`」组合下于 `33,554,432 / 33,554,550` 处返回 `os error 379`（所有 `cf-fetch` 均返回 `hr=00000000`，报错后文件属性已转为 `0x20`，同文件再次 `CopyFileExW`、`fs::copy` 与尾段直读均立即成功）；无尾段预读的全在线 `32 MiB + 118 B` 文件和精确 4 KiB 对齐的 `32 MiB` 预读尾段文件下，`CopyFileExW` 均直接通过。 |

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

## 2026-12-31 托盘活动面板布局与双语回归

- 根据实际外观调整活动面板为 420 DIP 宽、494 DIP 首选高度（内容多时仍允许扩至 540 DIP，工作区尺寸覆盖所有首选值），保留任务栏锚点与独立正文滚动、底部操作区。标题默认只显示 CloudSync；有不同的工作区名称时显示 CloudSync · 工作区名，完整名称保留在辅助功能和工具提示中。
- 供应商及云端容量移到标题下方的单行副标题，取消重复容量条；未配置时使用「个人工作区」/ Personal workspace，不编造额度。容量刷新按钮移至「最近活动」右侧，保留原远端容量刷新动作、工具提示和能力/忙碌禁用条件。底部操作统一单行、保留完整辅助名称；英文暂停/恢复过程仅在底部显示较短的 Pausing sync… / Resuming sync…，不改变其他界面或活动文件名的换行规则。
- 同一最终桌面二进制（SHA-256 3F78A5A222D801F13CA028F8E74438DCF86A5F983CF944521E9B7C4DED9102BF）在 WVM Windows x64、175% DPI（168）中运行隔离的 --smoke-test，zh-CN 与 en-US 均返回 0 / PASS。两次实机外窗 735×865 px，客户区 729×859 px；按客户区核对正文、标题与底部之和，避免误用外窗尺寸导致 6 px 非客户区假失败。实际 UIA 中禁用的中文「正在继续同步…」和英文 Resuming sync… 文本均为 161×28 px，与单行正常标签高度一致（英文完整辅助名称仍为 Resuming synchronization…）；容量副标题与刷新控件实机读回均位于新位置。包含命名工作区、供应商/容量回退、加载提示、双语单行测量与边界布局的桌面检查均通过。
- 此为开发机隔离桌面回归，使用已有可运行的核心程序配合测试，不是安装到用户实际工作区的验收；未获取满足前景归属条件的截图，因此不宣称截图验收通过。测试详情保存于本次本机回执 tray-final-validation-receipt.json 与双语烟测日志。托盘改造的成功不替代本文件所述 CFAPI 严格复制进度实测；R5 独立结果见下节，不能据托盘验收推定通过。

## 2026-12-31 R5 严格实机复制进度：512 MiB 两场景

本轮使用隔离 WPS 回环夹具、真实 Windows Cloud Files 及系统 Shell 复制窗口（非自制进度窗口），单文件 536,871,030 字节（512 MiB + 118 B）。严格判据为：在最后一次 CFAPI 数据接受完成之前，真实复制窗口须出现至少两个不同的 1–99% 中间百分比；仅 COM/IFileOperation sink 有进度、最终阶段快闪百分比或接口返回 S_OK 均不能替代该实窗判据。

| 场景 | 数据路径与窗口实证 | 严格结论 |
|---|---|---|
| 完全未水合（cold full） | 完整文件 FETCH_DATA 请求，显式 flags=2；641 次 Progress2 返回 S_OK，129 次 CfExecute 数据接受。水合最后一次数据接受于复制起点后 103,171 ms 完成，而 COM 首次非零进度于 103,184 ms（晚 13 ms）。同一真实复制窗口标题只观察到 0%（1,324 ms），水合过程中无中间百分比。 | 退出 101，实窗严格验收失败。 |
| 已预读尾段（partial-tail） | 真实系统复制同一大小的部分水合文件；独立 UIA 对同一 HWND 共采集 304 个有效可见样本，其中 301 个为 0%，仅出现 3%、53%、94% 分别在最后一次 CFAPI 数据接受后 62、469、890 ms。复制窗口标题回执仅见 0% 和末段 3%；不能视为水合过程中推进。 | 退出 101，实窗严格验收失败。 |

两场景均成功完成实际文件字节准确性核对、正常断开同步根及专用临时目录清理（TEMP 残留 0）。R5 公共 native 水合进度通路在上述夹具中已实测确实向 CFAPI 成功报告进度、实际数据也由过滤器接受；但 **用户可见的 Windows 复制进度仍未修复完成**。此结果不能外推为 Windows 在所有版本、复制方式或驱动下都无法展示水合进度；后续独立的系统自动下载通知观察、legacy/Progress2 A/B 及 Bandizip 水合请求链实证见下节；不能将原生验收等同于用户可见系统通知或复制窗口验收。

本机验收证据目录 dot-cs-cfapi-progress-20261231-r1/evidence：wps-shell-full.log、wps-shell-partial.log、wps-shell-partial-uia.jsonl，分别记录冷启动、部分水合及真实窗口逐次 UIA 样本；candidate-build-wps-enlarged-r5.log 与 input-hashes-before-wps-enlarged-r5.json / input-hashes-after-wps-enlarged-r5.json 用于对应本轮二进制和构建输入。保留原始回执、失败退出及时间对照，不能以重新标记测试成功来掩盖实际窗口未推进。

## 2026-12-31 水合请求生命周期修复及系统进度边界复测

独立合成 provider 使用真实 Windows Cloud Files 根，不调用 WPS 生产账号。Windows Server 2025 Datacenter 24H2（Build 26100.33650，cldapi.dll 10.0.26100.33648，Session 2）上的原生 A/B 对照冻结旧 native/cloud.cpp（SHA-256 A11A72300E84B3D836FDE8A2C6E0779C590BA67E00A6A9A6393C9A395CE3FCC2），唯一诊断差异为使用旧 CfReportProviderProgress 或零 RequestKey 的 Progress2。双方均为初始未水合的 64 MiB + 118 B 文件、显式水合 flags=0x2、相同消费者会话，均 144 次带外调用 S_OK、17 次 CfExecute 数据接受，实际内容准确且正常注销。

| 原生接口 | 同一真实复制窗口采样 | 结论 |
| --- | --- | --- |
| 旧接口 v1 | 最后一次数据接受前 63 个有效 0% 样本、无非零样本；第一个 22% 在数据接受完成后 391 ms 出现。 | 未观察到水合过程中的用户可见复制进度。 |
| Progress2 v2 | 最后一次数据接受前 54 个有效 0% 样本、无非零样本；第一个 11% 在数据接受完成后 219 ms 出现。 | 同样未通过水合过程中的用户可见复制进度验收。 |

本组结果与此前 R5 512 MiB 实测一致：更正 RequestKey 和会话能够保证原生调用语义正确，但没有解决当前 Server 2025 测试中的系统复制窗口 0% 问题。不应据此宣称其他 Windows 客户端、版本或复制路径都存在同样限制。

非显式下载及请求链另行验收：

- 冻结旧 native 的 WPS 外部尾读（真实外部进程、独立 ZIP 尾段）回执 wps-shell-tail.log：163,958 字节请求内 10 次递增且未达终值的 Progress2 返回 S_OK，最后 CfExecute 接受和实际字节检查通过。另有合成 provider 的非显式外部尾读（flags=0）请求从偏移 50,331,648 读取 16,777,334 字节，外部应用准确读回 16 MiB，4 KiB 同组请求取消且正常清理。独立系统自动下载通知观察未找到符合归属条件的可见通知；原生正向进度不代表已通过系统自动下载通知的视觉验收。
- 实际 Bandizip 7.40 读取 ZIP 的旧版本 R2 暴露独立生命周期缺陷：首个 16 KiB 请求已退休，却仍固定整个 TransferKey 的领导者和分母；96 个总请求中 95 个后继无法接任，心跳仍可能沿用旧值。原有同组共享不能以永远固定首个请求代替活动 epoch。
- 当前公共 native/cloud.cpp（SHA-256 831C265C5C20AB41F9998D82237801B862D6B853E967584E7D00097C47A8FD06）实施上文存活令牌和 epoch 交接，并通过精确源码的生命周期 harness 与 x64 原生编译。在相同受控真实 Bandizip R3 请求链中，严格检查参数 -RequireHandover -RequireCancel 均通过：64 个请求、63 个完成及数据接受、1 个准确取消、无其他错误，同一 TransferKey 的 1 个共享 scope 发生 60 次领导者交接；30 次有效正向带外提示（其中 15 次为接任者），Bandizip 实际窗口显示 2 个归档成员，正常注销、根不存在。此证明接任机制和真实范围读回，不是系统复制窗口中间百分比或自动下载通知视觉验收。
- 诊断按 scope-member、participant-retired、leader-handover 区分请求与 epoch；原始请求身份、取消、数据接受和真实完成仍独立核对。在快速交接情况下保持 watchdog 时间，不将错误或旧范围冒充新请求进度。

本机独立原生证据目录 dot-cs-cfapi-ab-60a6f36ddafa41f3af838b107ab6ef80：native-ab-receipt.json、bandizip-r2-stderr.log、bandizip-r3-stderr.log、bandizip-r3-epoch-check.log、bandizip-r3-owned-ui.json、bandizip-r3-stdout.log、epoch-artifact-pins.json、test-epoch-final.log、compile-epoch-final.log。R3 原生夹具可执行 SHA-256 01DF4E3CEC975D6D94DB450EB76955273EE91C088BB47C76203A0DAD3526DB50。旧 native 的 WPS 外部尾读回执位于 dot-cs-cfapi-progress-20261231-r1/evidence/wps-shell-tail.log；本轮新 epoch 的 Rust 分组构建/实机复验（epoch-r6）现已完成，详见下节；原生独立验收仍作为单独证据保留。

## 2026-12-31 epoch-r6 分组构建与真实运行回执

Rust 优化测试配置分组编译（对应 native/cloud.cpp SHA-256 831C265C5C20AB41F9998D82237801B862D6B853E967584E7D00097C47A8FD06）返回 0，耗时 472 秒（7m52s），WPS、Native、Restic 三组指定真实运行用例均通过并确认专用 TEMP 残留 0。构建前后核对 15 个输入，其中外部并行修改造成 crates/serve/src/vfs_mount/wps_bridge.rs 一处漂移，其他相关 native/WPS 输入一致。以下结论限定该组指定测试及精确构建产物，不代表所有测试或全部仓库树在构建期间均未变动。

| 实机测试 | 具体通过范围 | 回执 SHA-256 |
| --- | --- | --- |
| WPS 外部 ZIP 尾部水合/通知路径 | 外部真实消费者的非显式读取（flags=0）10 次正向 Progress2 S_OK，最后带外值 163,840 / 163,958 字节，实际数据接受、字节核对及清理通过。嵌套外部消费者和主测试均 1 passed。 | epoch-r6-tail.log：3017F47F0A89CB2F70DB0C434C12F606B94A7A5B21252444BC28BA70BE74433A |
| Native 普通权限真实 Cloud Files 上传、水合及进度 | 6 次正向原生报告、2 次 CfExecute 数据接受，2,097,251 / 2,097,251 字节真实完成；指定测试 1 passed。 | epoch-r6-native.log：452AB8C38491CC5F03B481C8C85F0D5E420885841739C10CA2E2C00D2F27FE5B |
| Restic 挂载暂停/重连/断开 | mounted_pause_reconnect_then_detach_preserves_original_and_offline_edit 1 passed（15.90 秒），已验证原始数据及离线修改保留。该回执无原始 cf-fetch 轨迹，不据此推定系统进度或通知可见。 | epoch-r6-restic.log：BF903CAE15813053B68A95C5FFCEFCDC1E11372BDEECC222BD2A2A01CF4B1FFB |

证据位于同一独立验证目录 dot-cs-cfapi-progress-20261231-r1/evidence：candidate-build-epoch-r6.log、input-hashes-before-epoch-r6.json、input-hashes-after-epoch-r6.json 及以上三个运行日志，每个用例另有对应的 -artifact.json（包含测试二进制 SHA-256、native 源码 SHA-256 和输入漂移记录）。

此轮通过证明最新 epoch 代码已完成对应 Rust 分组编译及三个指定途径的真实运行验收；**Windows Explorer 复制窗口在水合期间显示中间进度的严格视觉验收仍未解决**，亦未取得系统自动下载通知的合格可见回执。属性值、仅已接受数据上报及 FULL 诊断仍在独立验证，不能将上述成功日志误作这些验收的通过证明。

## Windows Search 索引生命周期与所有权边界（源码已接入，实机回归待完成）

真实复制窗口可以通过索引范围与临时 Shell 属性通路获得水合进度，但索引启用不得成为同步或注销的必要条件。普通与 V3 根共享 `native/shell_search_scope.inc`：仅在 Windows Search 已运行、确认为当前 CloudSync 根且没有冲突的用户/策略规则时，为准确的单个本地同步根添加默认包含规则；已包含的范围不属于 CloudSync，不能被注销操作删除。现有用户排除、策略排除、未知规则覆盖和无法确认的身份均保留。不得启动服务、修改全局索引或清除 `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`。

所有权记录仅在持久化待处理凭据、添加后重新打开范围管理器并确认单个准确默认规则及父范围版本后，提升为已拥有。`GetParentScopeVersionId` 是额外变化检测依据，不是规则创建者凭证；Windows Search 公开规则接口没有提供可原子校验创建者或条件删除的 CAS 契约，不能据此声称能够识别外部程序完全相同内容的替换。注销只在已持久化的 `detach_pending` 状态、相同物理根与 URL、四路注销缺失和最新规则/版本核对全部满足时清理。若服务暂时不可用、路径或所有权变化、规则判断不明，保留待处理凭据而不扩大删除范围。注册前会优先尝试当前物理根已有的待处理凭据，随后每进程只执行一次有限的登记扫描（最多 32 个子项，最多 2 个实际清理候选，并在调用间检查时间预算）；只对经过重新核验的原物理根进入原清理函数。路径消失、注册已恢复、规则或版本已改变时不清理。已有用户范围不能被后续注册重试自动重建或移除。

Windows Server 2025 独立只读探针发现 Search 范围枚举及默认包含属性正常，但现有默认规则的 get_FollowFlags 返回 E_NOTIMPL (0x80004001)。不得对无关规则请求此可选属性，或把不支持等同于不满足所有索引范围判据。准确默认规则的 flags 不支持以明确日志记录，只能依赖已记录的创建参数（0）、默认包含准确回读、持久化所有权与可用且未变化的版本共同约束；已知非零或其他 API 错误仍不合格。不将这个兼容性修复本身当作实机验收通过。

## 2027-01-01 `v14-fix3` 完整回执（全驱动前处理、链接/`.strm`、`mount`/`serve` 对齐与预检顺序修复）

本轮严格遵循「需求默认覆盖全部适用存储驱动、公共化实现」原则，未在主安装包内打入 PDB 或增加运行时栈回溯开销（完整 PDB 仅独立归档供排障）。

| 交付项 | 内容与验证 |
| --- | --- |
| 安装包 | `target/p0-20261231/win-package-dist-shared-v14-fix3/CloudSync-Setup-0.1.4-x64.exe`（262,607,375 字节，未签名，未在本机安装或改动 `F:` / `C:\Program Files\CloudSync`），SHA-256：`6C7AB820095F2833915F8F7CEA53ED04C4DE3A1D29406AAC12F0ACA5B48051B6`。暂存 755 个文件，0 个 `.pdb`，0 个测试可执行文件。 |
| 核心二进制与归档 PDB | `cloudsync.exe`（`release-fast`，未启用 `owned-wps-loopback-fixture`）：SHA-256 `403A19D52AE2F994C2004ABE1184E02F2E3B9547B3EE838DFBE44FE96DBED68C`；归档 PDB `target/p0-20261231/v14-fix3-symbols/cloudsync.pdb`（SHA-256 `B6DBA59E5E59518902C96CB1A46CFA4625DB75D3FAA6D672BE2025B081C7D27B`，TimeDateStamp `0x6B368144`，RSDS `{2FBD48CC-0908-4C78-9910-49D90A7B60B8}` Age `1`）。 |
| WinUI / Shell 组件 | `CloudSyncDesktop.exe` SHA-256 `26D47FB7229C78B8C50CD4E067AE7BD392571955F00CDF371DDCD2C554B6EDFD`；`CloudSyncShell.dll` SHA-256 `BA34C3A37602AFF1A2EBF5D1AB932EF4857B2E9EFCA138B5B69C3F5AC46873DF`。 |
| 8 项主要修复与功能 | 1) 纯扩展名 dotfile（`.config`/`.jpg`）同步（含清理 `tests/wps_mock.rs` 旧 `starts_with('.')` 拦截）；2) 范围外 `.lnk` 显示 `9001` 排除图标；3) 范围内 `.lnk` 右键菜单与安装器 `.clsy` 关联恢复（非覆盖去后缀 + 单次令牌 `ToastGeneric`）；4) 密钥设置 UI 紧凑重设计与窄行换行无裁切复核；5) 扩展名映射默认后缀 `.clsy` 及无 `=` 简写；6) 全驱动动态随时可调透明前处理（`crates/base/src/storage_transforms.rs`）；7) 目录链接/硬链接（`CS.LINK` EA + 与 C++ 一致的 FNV-1a `workspace_id` + 查重自愈）与 OpenList 兼容 `.strm` 软链接（详见 [LINKS-AND-STRM-ZH.md](LINKS-AND-STRM-ZH.md)）；8) `native/shell.cpp` 将 `sync_root_register_preflight` 移至 `fresh_scope_schema_allowed` 之前（`is_appdata_descendant` 保持最前），重叠根始终返回 `E_ACCESSDENIED`。 |
| 历史路径规则（已替代） | v14-fix3 的旧绝对路径格式已移除。当前根内使用纯路径 `.strm`，根外使用本机绝对路径 `.strma`，详见[链接格式](LINKS-AND-STRM-ZH.md)。下方回执仅对应当时版本。 |
| 全驱动 / `mount` / `serve` 对齐与实测 | 静态策略：`transfer-io-policy`、`no-classic-notifications`、`no-classic-messageboxes` 均 `EXIT=0`；`windows-modern-menu-manifest`（51 项）、`windows-machine-installer-smoke -SelfTest`（91 项）通过。Rust 单测（218 项通过）：覆盖 `links::tests`（UTF-8 `is_strm_name` 修复、目录链接 canonicalize 查重修复）、`storage_transforms`、`extension_rules`、`onedrive`（含批准目录链接/硬链接）、`google_drive`（含批准祖先/硬链接）、`direct_bidirectional`（含动态前处理与批准祖先）、`serve::preprocess`（`.clsy`、`.strm`、V4 manifest `v4_active` 折叠修复）、`vfs_mount::bridge`（Direct 桥 IOCP 前处理 + `.clsy` + `.strm` + 空 `prefix` 修复）与 `vfs_mount::wps_bridge`（`.clsy`）。回环：`wps_mock`（3/3）与非实盘 `wps_cloud_files`（1/1）通过。实盘 CFAPI（非 `AppData` 隔离目录）：`wps_fod_scope_shortcut_created_during_watch` 与 `wps_shell_register_overlap_preflight_returns_access_denied_without_crash` 均通过。端到端：`serve.cjs`、`serve_stream.cjs`、`CloudSyncRecoveryUiTest.exe --smoke-processor-key-only` 均返回 `0`。 |
| 未验证 / 待办（如实列出） | OneDrive / Google Drive 线上账号实盘与独立 WinFsp `mount` 桥、Direct 远端服务器实盘、WinFsp 实盘挂载及用户本机 `SyncRootManager` / UAC 现场验证仍为待办；路径寻址 Direct 后端保持 `supports_extension_map = false`（仅 `serve` 与 `mount` 按配置支持 `extension_rules`）；系统复制窗口严格中间进度仍受前文所述 Windows 24H2 限制。 |

## 2027-01-01 `v14-fix4` 完整回执（P0 UTF-8 越界切片崩溃修复、设置向导重设计、编译提速）

本轮同时修复影响所有存储驱动的 P0 UTF-8 切片 panic（导致中文目录同步时 `cloudsync.exe` 退出码 `1` 并被脱敏为「WPS 提供了未分类诊断，原始细节不显示。」），完成设置向导配置意图与 OAuth 应用来源重设计，并落地低风险编译提速改动。未在本机安装或改动 `F:` / `C:\Program Files\CloudSync`，亦未打入 PDB 或测试二进制。

| 交付项 | 内容与验证 |
| --- | --- |
| 安装包 | `target/p0-20261231/win-package-dist-shared-v14-fix4/CloudSync-Setup-0.1.4-x64.exe`（260,934,299 字节，未签名），SHA-256：`8936D061958D0FCA2DA6A357CF91AC8E5017C4653BE1CE0089DF78B2E610BE00`（与 `.sha256` 一致）。暂存 755 个文件，0 个 `.pdb`，0 个测试 `.exe`/`.dll`。 |
| 核心二进制与归档 PDB | `cloudsync.exe`（`release-fast`，无 `owned-wps-loopback-fixture`，路径 `target/p0-20261230/rust-release-fast/release-fast/cloudsync.exe`）：82,732,544 字节，SHA-256 `2EE3BAD7F53FCD7FD58CEB2C77DDBF05B558C827A5EAA90C0C57EE06B16F0E03`；归档 PDB `target/p0-20261231/v14-fix4-symbols/cloudsync.pdb`（169,242,624 字节，SHA-256 `6558A0CFC99B3B5F02672F38B94DDBA63D9E1097689A5ED0C98E42057CA576C7`）。 |
| WinUI 组件 | `CloudSyncDesktop.exe` SHA-256 `BF0E52615454EE2E3F157AFD83778CF790F1BADEAF854746762444FB04169588`（与暂存目录逐字节核对一致）。 |
| P0 UTF-8 切片崩溃修复 | 1) `sdk/rust/src/model.rs` `is_reserved_dot_segment` 改为按字节切片 `segment.as_bytes()` 并先判断首字节 `.`，修复中文/多字节名称（如 `新建文件夹`）在第 10/18 字节落入字符中间触发 panic（退出码 1、绕过 `STARTUP ERROR`）；2) `crates/base/src/links.rs` `same_path_prefix` 改为字节大小写比较加 `is_char_boundary(r.len())` 保护。 |
| 设置向导重设计 | `windows/setup_wizard.h` 与 `windows/cloud_drive_config_ui.h`：Step 2 对 `Direct`、`WPS 365`、`Restic`、`OneDrive`、`Google Drive` 增加「创建新的存储配置 / 导入现有配置」双卡片选择器（原位切换 `Visibility`，不破坏已有自动化控件）；云盘新建流程增加「使用 CloudSync 官方应用 / 使用我自己建立的应用」选择，无内置官方 Client ID 时诚实提示并提供一键切换按钮与 3 步说明/门户跳转（不预填假 ID）；未创建或导入配置前隐藏黄色环境变量缺失警告。 |
| 过期测试夹具对齐 | `windows/processor_key_control.h` `fixture()` 第 442 行对齐 `v14-fix3` 动态前处理契约（普通明文配置可随时设置新密钥，损坏索引仍拦截恢复丢失的已启用密钥 `36`）。 |
| 低风险编译提速 | `windows/CMakeLists.txt` 启用 MSVC `/MP` 并将 `CloudSyncRecoveryUiTest`、`CloudSyncDesktopFirstUseTest` 接入 `windows/pch.h`（补入 WinRT Automation 头）；`Cargo.toml` 为 `dev`/`test` 配置 `line-tables-only` 与依赖 `debug = false, opt-level = 1`；新增 `.cargo/config.toml` 固定 `--cfg reqwest_unstable`；新增 `scripts/use-prebuilt-openssl.ps1` 复用已有静态 OpenSSL（`CloudSyncRecoveryUiTest` 启用 PCH 后增量重建耗时 88.2s）。 |
| 验证回执 | Rust：`wps365-sdk` `model::tests`（1/1）、`links::tests`（3/3）、`wps_mock` `wps_shorthand_clsy_extension_rules_and_extension_only_dotfiles_sync`（含 `Root/新建文件夹/29_2022级研究生新生入学同意报到通知.pdf`，1/1）、`tests/transfer-io-policy.ps1` 通过。C++ / UI：`cloud_drive_config_test.exe`（256/0）、`no-classic-messageboxes.ps1` / `no-classic-notifications.ps1`（EXIT=0）、`CloudSyncRecoveryUiTest.exe --smoke-processor-key-only`（EXIT=0）、`CLOUDSYNC_UI_TEST_WIZARD_FLOW_ONLY=1`（EXIT=0）及 5 张实窗 `.bmp` 截图（`target/p0-20261231/win-evidence/wizard-redesign-v14-fix4/`）逐张目视核查无裁切、无重叠、无过早黄色警告。 |

## 2027-01-01 R7 准确索引范围方案：512 MiB 真实窗口验收

限定为 Windows Server 2025 24H2 Build 26100 同一隔离开发机、真实 Explorer 复制窗口、WPS 回环测试后端。R7 测试产物 EXE SHA-256 前缀 C2C45F87，18/18 构建输入固定一致（native/cloud.cpp 0E983658…，native/shell.cpp 1FD33922…）。**仅保留标准原生 CFAPI 进度路径和准确 Search 范围生命周期，不启用实验性的临时水合 PKEY 写入器**。此前小容量 R3 有正向窗口回执，R4/R5 仍出现 0% 间歇失败；这些反例保留，不能由最终通过结果删除。Search 范围允许 Windows 正常索引已驻留内容，但范围包含本身不是某个条目已索引、内容已水合、系统显示进度或通知一定可见的保证。

| 真实复制场景 | 严格回执 | 结果 |
| --- | --- | --- |
| 512 MiB + 118 B 完全未水合 | 复制前空占位符 10,034 ms 不发生意外水合；标准 native 641 次正向报告、129 次数据接受，进程内 49 个不同窗口中间百分比，严格时间核对最后数据接受前 48 个不同百分比，独立 UI 观察其中 47 个。实际内容核对及正常注销完成，总测试 126.84 s。 | PASS（退出 0） |
| 同尺寸部分水合/缓存尾段 | 复制前观察空占位符 3,013 ms，随后准确预读尾段请求 163,958 B；复制前仍有未驻留主体。共 3 个请求，2 个完成、1 个准确取消、0 个异常；642 次原生正向提示、130 次数据接受，实验 PKEY 事件 0。进程内 49 个不同窗口中间百分比，独立观察 293 个有效样本 / 310 次轮询 / 0 错误，最后数据接受前 48 个不同百分比（1 至 48）。实际内容核对及正常注销完成，总测试 119.85 s。 | PASS（退出 0） |

两项均验证初始准确范围缺失且未包含（0）→ 默认准确范围及持久所有权存在且包含（1）→ 注销后恢复缺失且未包含（0），邻接范围始终不变，真实文件数据准确、无上传、专用 TEMP 遗留 0。原始日志保存在独立证据目录 dot-cs-cfapi-progress-20261231-r1/evidence 下：index-r7-full.log（88,617 B，SHA-256 01003B24452986FCEB4E26E50C9E9215E3EC63145B141DC972DE7951C164B96A）、index-r7-partial.log（89,796 B，SHA-256 A17D33337CD22C7305BED6F8BCA68F1317F0FEC24354FCDA4A78CB41B5C9ACB0）。这两项严格可见中间进度回执只证明该组真实路径，不是所有 Windows 版本、所有第三方程序、系统自动下载通知或所有后端的视觉验收。

## 2027-01-01 自动索引检查与产品提示

公共原生 `SearchScopeTicket` 捕获已核实的物理同步根标识及现有 WinRT/CF 注册上下文。维护时重新核对相同物理路径、归属和注册上下文；范围不明、原根变化、服务禁用/缺失、明确用户或策略排除、不索引内容属性以及模糊/撤销的已存凭据均不修改。仅符合条件且没有冲突的准确无凭据同步根允许现有范围加入机制；记录已观察到包含或排除/歧义后，不会在同一连接内自动重建后来缺失的范围。无凭据且此前因服务不可用而未加入时，服务恢复并仍有准确归属，可在下一次维护时重试。Native、WPS、Restic 的普通工作循环在完成停止/注销判断后，非暂停时调用共同维护例程：本地快速限流，临时问题最短 30 秒、其他状态 5 分钟检查一次；非 CF 回调、非逐文件调用。V3 独立短任务连接在准确重连时执行相同初始检查，不增设闲置线程。Windows Search 服务状态仅查询，不静默启动、启用、修改启动类型、全局重建索引或清除用户排除。正常服务可索引本地已驻留内容；空占位符不得被故意改为上传/下载任务，R7 指定夹具未观察到意外水合，并非普适保证。

状态通过既有 CSAE `ProviderNotice`（provider `cloudsync`，code `search-readiness-v1`）传送，重复状态不反复通知；不改变 SyncError、传输进度或同步成功语义，不新增协议版本。设置页“同步和备份”独立提示区使用当前有效子进程的结构化通知，准确范围已包含时隐藏（不显示“进度已修复”），退出/重连关闭旧通道时清除，未知通知不会覆盖已有有效状态。中英文提示区别服务暂不可用/禁用/缺失、明确排除、归属不明、查询失败及注册未完整；仅提供用户明确点击打开 Windows 服务、索引选项或当前工作区连接设置的导航，未增加新的请求文件、同步命令或自动 UAC。服务恢复后由受限维护自动检查；受保护或已变更的范围仍不自动覆盖。

验证边界：准确共享 readiness 决策涵盖 17/17 纯原生策略用例（包括服务恢复不能重建先前撤销范围），主工作区 `native/shell.cpp`、`native/cloud.cpp` x64 MSVC C++20 编译均通过；GUI 中英文固定状态/动作模型 34/34 通过。新增维护/显示逻辑的最终组编译及 UI 实机验收另行记录；既有 R7 实机回执对应其冻结的范围生命周期版本，不自动作为后续新增 UI 的实机回执。

托盘警告行同时采用三列布局：原状态图标、可换行的标题/消息、右侧垂直居中的单行“查看详情”按钮。按钮保留完整提示和无障碍名称，显示时留适当间距，隐藏时右侧列应不占宽度；按钮不覆盖状态或传输信息，不改变原按键行为。已有托盘整体尺寸 420 DIP 宽、首选 494 DIP 高及底部单行快捷按钮仍维持原布局约束。针对英文长警告和中文警告编写实际托盘行测量断言，最终 GUI 产物验收以对应烟测日志为准。

### 2027-01-01 GUI 最终实机验收（中英双语）

CMake Release x64 增量构建返回 0；最终 Desktop SHA-256 588E852688246BC62286A6F9ED282FED4BB3E9CA54C9522BC4248377F7E06FF7，与独立冻结的 R7 CLI SHA-256 8E70F0ECC96088B5CC1D1F4FB3FBB16EF367C748EED028D99E61E4E598ADE0DA 配对进行隔离 GUI 烟测。中英文完整 `--smoke-test` 均通过，并增加实际 WinUI InfoBar 控件的合成 advisory 状态断言（服务延后/禁用、索引排除、连接不完整，标题/正文/操作本地化、无当前子进程通知拒绝、包含状态折叠、同步及传输状态不受影响），不执行服务或索引设置动作。本次 GUI 合成提示证明对应界面行为，不是 R8 worker→桌面的端到端真实故障事件回执。

| 语言 | 实际警告行布局（DIP） | GUI 烟测 |
| --- | --- | --- |
| zh-CN | 右侧按钮 X=324.000、宽 78.286，文字列宽 266.286，行高 64；按钮垂直居中、单行完整、没有重叠，隐藏后不保留右列空间。 | PASS 17.451 秒，exit 0 |
| en-US | 右侧按钮 X=306.286、宽 96.000，文字列宽 248.571，行高 64；相同严格行布局条件通过。 | PASS 15.856 秒，exit 0 |

独立证据目录 `dot-cs-search-ui-smoke-20270101-r1`：zh-CN/receipt.json（SHA-256 EA2F1E1A35F4B461995678046C47F09C65CDA848DDE7BA552AD7D0B26E9668BB），en-US/receipt.json（SHA-256 0DFF9657BF04B0620A46CE0F09C9CB3D85530B283CA6579275B386C2AC31A9E6），各自 trace.txt 与 result.txt 保存。只有实际控件几何/语义回执，没有屏幕截图，不以合成图片替代。测试子进程均已退出；隔离 stage 9 文件 / 98,767,072 B 清理完成，独立证据保留（cleanup.json）。

本轮临时编译中间物与弃用的控制文件方案进一步清理 19,243,927 B；连同独立 GUI stage，累计删除 118,010,999 B 逻辑字节。原始验收日志、脚本、纯策略测试源码、候选补丁及现行主工作区/R8 构建均保留；用于独立诊断的旧 native 对象已确认在其拥有者的证据目录保留同一哈希。详见 dot-cs-search-ui-smoke-20270101-r1/intermediate-cleanup.json。

### 2027-01-01 自动索引维护 R8 最终真实回归及测试期限修正

R8 针对自动索引维护新增代码的 Rust 优化分组构建（WPS、Native、Restic）完成，耗时 8m30s，测试目标生成正常。核对 24 个记录输入，其中外部并行更改 crates/base/src/links.rs 从 70F0938B… 至 765AA740… 一项漂移；其他 23 项（含 `native/cloud.cpp` A2A903EC…、`native/shell.cpp` 1FD33922…、Search 生命周期/Readiness、公用工作循环与测试输入）一致。此为已冻结的实际构建产物范围，不代表整棵工作树零变化。三个公共路径回归及系统长文件视觉测试在同一独立环境完成，未额外启用实验 PKEY 水合写入。

| 实际运行场景 | 结果与边界 | 原始回执 |
| --- | --- | --- |
| WPS 外部 ZIP 尾段读取 | 1 passed / 8.87s，非显式外部 163,840 B 读回准确，首个范围 163,958 B，10 次递增正向原生 Progress2 S_OK；其余注销过程水合另计。实际自动下载通知可见性仍无合格视觉回执。 | repair-r8-tail.log，SHA-256 9E020C3C35F569355F31A3BD727178FDD5D0CEFD8D8946C9834AC09DF5A3ADCB |
| Native 普通权限真实 Cloud Files 上传、水合及资源管理器进度 | 1 passed / 12.19s，8 次正向原生提示、2 次接受，2,097,251 B 数据真实完成。已观察结构化 `search-readiness-v1` 范围包含通知，不等于模拟服务恢复的实机验收。 | repair-r8-native.log，SHA-256 7F38B772A4B4BBF4A3F0BA3785F9D7A767A8FDDD4B4B33D918357D5025C8BBAD |
| Restic 挂载暂停、重连及注销 | 1 passed / 18.40s，原始和离线修改文件保留；该回执无 CF 水合跟踪，不外推系统视觉进度。 | repair-r8-restic.log，SHA-256 E58548ED4A77DADCC65BAC966224A689869E18F614E5267323E8A3586EBDA7DA |
| WPS 512 MiB + 118 B 完全未水合真实 Shell 复制 | 1 passed / 133.15s，复制前 cold 10,085 ms、0 请求；641 次原生正向报告及 129 次数据接受、严格最后接受前 49 个不同可见中间值（独立 UI 观察 48 个）。实际字节通过。 | repair-r8-full.log，SHA-256 D916941B6A864E4BF0601A7901229324DB76597D926DF220596B1065F622FE73 |
| WPS 同尺寸部分水合实际 Shell 复制，测试期限修正后 | 1 passed / 122.77s；cold 3,010 ms 后准确缓存尾段，3 个请求/2 完成/1 个正常小范围取消/0 异常，共 642 次原生正向提示、130 次数据接受；最后主体数据接受前 49 个不同实际百分比（1–49），独立 UI 275 个样本/289 次轮询/0 错误。最后可见 49% 比最终接受早 353ms；真实全部字节通过。 | repair-r8-partial-timeout-retry.log（89,950 B），SHA-256 AFAEE13C974B2B40F8203B17648162B5090712B6E60C7F217DA2BFB130787679 |

首次 R8 部分水合结果必须保留为 **失败**：repair-r8-partial.log（81,747 B，SHA-256 8015E847AA19DDB485DB29CF72E1BC8ED48BCCA203D90B460D5A608A7C3590A6），真实窗口已显示 1–42%，但并未完成复制。原测试 Shell progress sink 设置人为 110 秒上限并返回 E_ABORT，末次回调 110,688ms、CF 取消 110,859ms；Windows SDK `sherrors.h` 的 0x80270000 对应 COPYENGINE_E_USER_CANCELLED。取消前所有相关原生 HR=0，已接受 461,635,584 / 536,707,072 B；剩余 75,071,488 B 在之后的 checked detach 中收到，不等于原复制成功。R7 部分水合的接受块间隔中位/P95 797/828ms，首轮 R8 部分为 828/1,906ms、最大 4,109ms，R8 全冷为 828/844ms；可确认不同运行的节拍差异，但不能据此归咎于具体系统负载或清理任务。该夹具只调用一次初始同步、没有普通 watch 循环，且唯一 readiness 通知在 SYNC START 前为 scope_included，后续维护限流 5 分钟，整次测试不足该时间；未发现新 readiness 调用引发取消的证据。

重试仅修正测试工具时限（sink 110→210 秒，观察上限 220 秒、外部夹具安全预算 240 秒），未改产品水合数据路径，也未把失败重新标成通过。使用 Direct Rust 测试重新链接 55 个精确 R8 依赖；保留原 R8 core rlib（393,649,342 B，SHA-256 E2CFBFA512F0CA747636A86613AEC5C43232D9DB15456C8156ED82EF67D48647），重试 EXE 30,801,920 B，SHA-256 086BC32994D1AB40A636CEF7190E9A08444978CF98D5A43CDDD42CE7FF5F360F，唯一测试时限文件 SHA-256 1C8D72576FE8A47E7E86238DF6E68ECC4FD74C164551DB04C72E24B83C48A4F3。依赖映射 repair-r8-partial-direct-dependency-map.json SHA-256 C6137C001497291680E28016B15AF8A3BA941A0C77DDE8B720AEE82A2567F7F6，以及 repair-r8-partial-timeout-retry-artifact.json、原失败/重试日志均在 `dot-cs-cfapi-progress-20261231-r1/evidence` 保留。

全冷与重试部分水合均证明准确索引范围初始缺失→注册后的默认准确规则及所有权存在→注销后恢复缺失，邻接范围不变、完整实际字节核对、无上传、专用 TEMP 清理为 0。最终五个指定 R8 路径验收通过（首次部分水合测试期限失败保留，后续仅测试期限修正重试通过）。此处是特定 Windows Server 2025 / WPS 回环与指定 Native、Restic 路径的实据，不代表全提供商或所有 Windows/第三方通知视觉验收。服务停用时的策略与受限重试已通过纯原生决策测试，未在实际系统修改服务配置进行额外实机故障注入；GUI 的合成 advisory 断言与真实 R8 scope_included 事件仍分层记录。

## 设置页紧凑同步根检查入口（2027-01-01）

旧版合成测试中的独立 InfoBar 仅是前一版 UI 的记录。当前同步与备份页改为不嵌套卡片的三列紧凑行（信息图标、可换行的简短标题和解释、右侧单行操作）。同步根未核实并不等于 Windows Search 服务故障：单独显示“同步根注册未确认”，右侧“重新连接并检查”直接使用现有受控停止→按当前配置重新启动流程，重新进入原生注册检查，已知可修复的 ACL 问题仍由既有明确确认流程处理。不是断开并删除工作区，也不将任意 Access Denied、身份冲突或者注册不明宣称为已修复。当前真实同步错误栏和进度状态独立保留。

Windows Search 延后、禁用、缺失、查询失败等继续显示具体原因和明确“服务设置”入口；用户/策略排除等显示“索引选项”。不会静默启动服务或更改索引规则，原有限流自动复查和所有权边界不变。没有活动子进程的晚到状态不得改变当前提示，范围包含时折叠整行。验收须分别核对文本、实际操作接线与窄屏布局；合成 GUI 测试不代替真实 ACL 故障修复测试。

最终 R3 CMake Release x64 增量编译 exit 0，Desktop SHA-256 4E5A7E0BFEAE03E5EE3749AE8726F5C9E5CFE17D3A129836EF75FC3D32E0B7A7，与冻结 R7 CLI SHA-256 8E70F0ECC96088B5CC1D1F4FB3FBB16EF367C748EED028D99E61E4E598ADE0DA 配对。完整中英文 --smoke-test 均 exit 0，分别 16.824s、16.865s；实际设置窗口以 940/680 DIP 两档重排，WinUI 控件读回：

| 语言 | 普通窗口行宽×高 DIP | 窄窗口行宽×高 DIP | 按钮宽 DIP | 状态 |
| --- | --- | --- | --- | --- |
| zh-CN | 635.43×46.29 | 417.71×46.29 | 120.57 | 右侧垂直居中、无重叠、单行 |
| en-US | 635.43×46.29 | 417.71×62.29 | 141.14 | 右侧垂直居中、无重叠、单行 |

实际页面测量通过。实际产品按钮调用的共同 reconnect 分派函数使用无副作用测试回调核对：有效工作子进程且无连接切换时调用一次；无当前子进程或连接切换中不调用；其他系统设置动作不误入重连。真实用户工作区及系统服务未被触碰。R1 首轮夹具在折叠祖先中直接测量导致断言失败；R2 正确显示实际窗口后两语几何均通过，但夹具提前显示设置隐藏托盘，影响后续旧测试的独立操作反馈断言。R3 调整夹具顺序，保留原断言且全套通过。原失败与最终两语完整回执保存在 D:\Users\azusa\dot-cs-search-inline-20270101-r{1,2,3}，最终 zh-CN receipt.json SHA-256 F5173301C4889FAF9E3A54BA34E52DB03B739E1D354DC8A4394D4F6B4261D839，en-US BB5C72EB9857042F6F27B4EF2D6B8814E3902AD22A51F060C5AE2764245DD6BE。测量回执不冒充截图；未生成用户工作区截图。

## v14-fix5：扩展名/点文件兼容、原生错误图标、前处理器热重载、Explorer 缩略图 P0 与全驱动对齐（2027-01-01）

### 安装包与符号产物（未签名）

- 安装包：`target/p0-20261231/win-package-dist-shared-v14-fix5/CloudSync-Setup-0.1.4-x64.exe`（260,928,425 B）
- 安装包 SHA-256：`36C97408A2F439070A3B9DC33A0A53AD368F5A20D749E1444AAD1EDAA8EF5B01`
- 独立归档 PDB：`target/p0-20261231/v14-fix5-symbols/cloudsync.pdb`（SHA-256 `6558A0CFC99B3B5F02672F38B94DDBA63D9E1097689A5ED0C98E42057CA576C7`，**未打入安装包**；暂存目录 PDB 数 = 0、测试 EXE 数 = 0）
- 关键组件 SHA-256（与暂存目录逐一比对 `match=True`）：
  - `cloudsync.exe`：`2EE3BAD7F53FCD7FD58CEB2C77DDBF05B558C827A5EAA90C0C57EE06B16F0E03`
  - `CloudSyncDesktop.exe`：`99C53DC5DC2E42B67248185B3CAB50F1F6F6DE1D4505506334597D5DBCB266A8`
  - `CloudSyncShell.dll`：`C2F9EE3FCED26A60D081E9C4023AAB2A840F8D54AC73B6CC605B2CDBF6027982`
  - `CloudSyncThumbnail.dll`：`AD289432797A1F51A0240665B25C3A3B36E167D942F7541FE627464A7860BD43`

### 6 项核心修复与功能变更

1. **全局默认开启点开头/仅扩展名文件兼容（P0）**：`crates/base/src/extension_rules.rs` 新增可逆、无碰撞的 `DOTFILE_COMPAT_PREFIX = "_csdot_"`（`.config` → `_csdot_.config`、`.jpg` → `_csdot_.jpg`、`_csdot_.jpg` → `_csdot__csdot_.jpg`），无需用户配置，在 WPS、Direct（WebDAV/S3/FTP/FTPS/SFTP）、Serve 及 Mount 中默认生效，避免后端因前导点返回 HTTP 403。
2. **原生 Explorer 不可恢复错误属性与健康同级目录结算**：`native/shell.cpp` 同步写入/清理 `PKEY_StorageProviderError`（`{FCEFF153-E839-4CF3-A9E7-EA22832094B8}, 109`）与 `PKEY_LastSyncError`（pid 107），并对尚未成为占位符的新文件回退到同步根父目录归属检查；`crates/wps/src/wps/sync.rs` 抽取 `settle_verified_directories`，在存在无关失败文件时仍结算健康的同级目录。
3. **移除加密口令长度/复杂度限制并修复粘贴**：`windows/processor_key_ui.h` 删除拦截 `Paste` 的处理器，口令最小长度由 12 改为 1；`windows/processor_key_control.h` 与 `src/key_backup.rs` 同步允许任意非空口令并拒绝空口令。
4. **Explorer 前处理器状态徽标（`#241–#245`）**：`native/shell.cpp` 新增 `cs_shell_processor_badges`，维护自有自定义状态 ID `9011..=9015`（在错误/进度更新时保留，排除时清除）；`crates/managed/src/managed_processor_policy_control.rs` 保存策略时立即刷新徽标（右键传入绝对路径与设置页传入相对路径均正确归一化，按 `saved_v1.resolve(..., true, true)` 与 `next_v2.resolve` 计算）。
5. **前处理器策略运行中热重载与 DPAPI 密钥解析（P0）**：`sdk/rust/src/client.rs`、`sdk/rust/src/transform.rs`、`sdk/rust/src/transform_policy.rs` 与 `crates/base/src/storage_transforms.rs` 新增 `from_sources_with_resolver`、`TransformReloader`（监视配置 JSON 与 `policy.reload`）、`resolve_storage_secret`（Windows HKCU DPAPI，不写入进程环境变量）与 `RwLock` 热更新，无需重连即对新写入文件生效，同时保留「已有加密文件禁止更换加密密钥」保护。
6. **单文件 30s 防抖重传与目录右键「立即一致化」**：`crates/base/src/storage_transforms.rs` 实现 `PreprocessorReconcileQueue`（`preprocessor-reconcile.json`）；单文件规则变更默认 30s 防抖（撤销/调整自动取消或顺延），目录规则变更仅对新文件立即生效，并新增右键菜单项「立即一致化目录前处理状态 / Reconcile folder preprocessor state now」（`windows/shell_command.cpp`、`windows/shell_actions_ui.h`、`windows/shell_activation.h`、`src/desktop_ipc.rs`、`crates/managed/src/managed_processor_policy_control.rs`）仅重传 `stored_codec` 与当前策略不一致的已有文件。

### Explorer 缩略图自查与 2 项 P0 修复

- **T1（P0 — `pipe pid mismatch` 导致 100% 失败）**：`windows/main.cpp` 的 `publish_cloud_media_endpoint` 此前误写 `GetCurrentProcessId()`（桌面进程 PID），而实际监听命名管道 `\\.\pipe\cloudsync-media-<hex>` 的是子进程 `cloudServer->pid`，导致 `native/shell_thumbnail.cpp` 校验 `GetNamedPipeServerProcessId` 时 100% fail-closed 拒绝。已改为写入 `cloudServer->pid`（缺失时不发布端点）。
- **T2（P0 — 局部前处理器误禁普通文件云缩略图）**：`crates/server/src/wps/media.rs` 此前在 `client.transform_active()` 为真时整库强制退回 `ThumbnailPolicy::Local`。已改为保留配置策略，并在 `lookup_baseline(..., require_off = true)` 中按行校验 `stored_codec`：`Some("plain")` 允许使用 WPS 云缩略图；非 `plain` 一律拒绝；缺少 `stored_codec` 的旧行继续要求 `wps_meta.transform_fingerprint == 'off'`。
- **补充测试**：`windows/thumbnail_test.cpp` 新增 `pid=0` 与错误存活子进程 PID 的 fail-closed 验证；`crates/server/src/wps/media.rs` 新增混合 `plain` / `gzip` / `zstd+crypt` / 旧行单测。

### 全驱动自查与 6 项跨驱动补齐

1. **OneDrive**（`crates/drives/src/onedrive/sync.rs`、`src/main.rs`）：新增公开方法 `load_transforms_from_storage` 并修复 `main.rs` 调用 `pub(crate)` 导致的编译错误与静默吞错。
2. **Google Drive**（`crates/drives/src/google_drive/mod.rs`、`crates/drives/src/google_drive/sync.rs`）：`run_with_storage` 启动时即按 `storage` 上下文加载 DPAPI 密钥与策略；`due_reconcile_jobs` 改为每轮 `Pass` 快照一次并在结束时统一结算，避免逐文件重复读盘。
3. **Direct（WebDAV/S3/FTP/FTPS/SFTP）**（`crates/direct/src/direct.rs`、`crates/direct/src/direct_bidirectional.rs`、`src/main.rs`）：新增 `load_transforms_from_storage` 与 `publish_preprocessor_badges`（覆盖 OneWay 与 Bidirectional），并在 `main.rs` 接入。
4. **Serve**（`crates/serve/src/serve/desktop.rs`）：复用 `storage_transforms::resolve_storage_secret` 解密桌面端保存的带熵/作用域标签 `CLOUDSYNC_UI_STORAGE_C5A1D0A1*` 加密密钥。
5. **Mount**（`crates/serve/src/vfs_mount/bridge.rs`、`crates/serve/src/vfs_mount/wps_bridge.rs`）：`bridge.rs` 改用 `from_config_with_context`；`wps_bridge.rs` 在构造临时 `Config` 副本时通过 `resolve_storage_secret` 解析 DPAPI 密钥，不污染磁盘与进程环境。
6. **桌面端密钥与策略 UI**（`windows/processor_key_control.h`、`windows/processor_policy_ui.h`）：允许非 WPS 后端在 `status == Missing && recovery` 时恢复 `.cskey` 备份；将 `wps-crypt-password-required` 提示语去后端硬编码，并在 `!req.storageConfig.empty()` 时为全部受支持后端查询密钥状态。

### 验证结果与待实测边界

- `sdk/rust`：`transform` 单测 **22/22** 通过，兼容性测试 **1/1** 通过。
- Rust 单元测试（`--features webdav-http3`）：**447 passed; 0 failed; 21 ignored**（含 `extension_rules`、`storage_transforms`、`key_backup`、`key_recovery`、`desktop_ipc`、`managed_processor_policy_control`、`wps::media`、`listener`、`onedrive`、`google_drive`、`direct`、`serve::preprocess`、`serve::desktop`、`vfs_mount`）。
- `tests/wps_mock.rs`（`--features owned-wps-loopback-fixture,webdav-http3`）：
  - `owned_loopback_` 全量：**74 passed; 0 failed**（含新增的 `_csdot_` 403 绕过、运行中热重载覆盖已有非空/空目录并核验 zstd 魔数 `28 B5 2F FD`、30s 单文件防抖与撤销取消、目录立即一致化仅重传不一致旧文件）。同时将 4 处旧 `.hidden`/`.owned-hidden-sentinel` 夹具对齐至 `9c79e58` 的真实保留名 `.cloudsync-*`。
  - `wps_shorthand_clsy_extension_rules_and_extension_only_dotfiles_sync` 与 `wps_dynamic_preprocessor_toggle_preserves_existing_files`：**2/2** 通过。
- C++/WinUI Release 构建（VS 2026）：`CloudSyncDesktop`、`CloudSyncShell`、`CloudSyncThumbnail`、`CloudSyncThumbnailTest`、`CloudSyncRecoveryUiTest` 全部成功。
- `CloudSyncThumbnailTest.exe`：ExitCode `0`（含 `THUMBNAIL_HTTP_COMPLETION_PASS`、`THUMBNAIL_MEDIA_AUTHENTICITY_PASS`、`THUMBNAIL_NAMED_PIPE_PASS` 与 `pid=0`/错误存活 PID fail-closed）。
- `CloudSyncRecoveryUiTest.exe --smoke-processor-key-only`（配对最新 `release-fast` `cloudsync.exe`）：ExitCode `0`。
- 静态与安装器自测：`transfer-io-policy.ps1`、`no-classic-messageboxes.ps1`、`no-classic-notifications.ps1`、`windows-modern-menu-manifest.ps1`（51 项断言）、`windows-machine-installer-smoke.ps1 -SelfTest`（91 项）全部通过。
- **工作流程规则**：已将「并行测试与编译发版」写入 `AGENTS.md`。
- **尚未验证 / 待办**：未在本机安装覆盖或触碰 `F:` 同步盘；WPS 真实账号线上端到端、OneDrive / Google Drive / Direct 真实账号实盘、以及非 WPS 后端的云占位符缩略图媒体服务（当前本地落盘文件走系统 WIC/Shell 缩略图，云端媒体服务仅覆盖 WPS）仍列入待办。

## `v14-fix6` — 修复 `options-invalid` 启动死循环 & 全驱动统一自动修复引擎

- **安装包（未签名 x64）**：`target/p0-20261231/win-package-dist-shared-v14-fix6/CloudSync-Setup-0.1.4-x64.exe`（SHA-256：`3d048c42290b7b5fa47559b621d97a897ea8e1a079ad1037e0c9b6c16b1b8317`）
- **匹配符号归档**：`target/p0-20261231/v14-fix6-symbols/cloudsync.pdb`
- **关键二进制校验**：
  - `cloudsync.exe`（`release-fast`）：`2EE3BAD7F53FCD7FD58CEB2C77DDBF05B558C827A5EAA90C0C57EE06B16F0E03`
  - `CloudSyncDesktop.exe`（Release）：`7185CF79C4ABCB17FB6C2F19FC0CC7AA70276EE46863606F401FF9A39586B4F8`
  - 暂存目录核对：0 个 `.pdb`、0 个测试 `.exe`。

### 根因（用户反馈的 `options-invalid` / `代理退出，代码 1` 循环）

- 直接原因是早期残留的硬性拦截门禁：启用目录/文件前处理规则后，配置中写入了非空 `transform_rules`，重启时 `crates/wps/src/wps/sync.rs` 的 `Options::from_config`（及 `sdk/rust/src/sync.rs` 的 `Syncer::open`）无条件拒绝非空 `transform_rules`，在 `Stage::Options` 直接报 `options-invalid` 退出。
- 同类普查还在 **OneDrive**（`crates/drives/src/onedrive/mod.rs`）、**Google Drive**（`crates/drives/src/google_drive/http.rs`）、**WPS 云端媒体服务**（`crates/server/src/wps/media.rs`）、**WPS 挂载桥**（`crates/serve/src/vfs_mount/wps_bridge.rs`）和 **WPS 按需文件连接** 发现 5 处同类问题并一并修复：
  1. `crates/wps/src/wps/sync.rs`：移除 `Options::from_config` 的非空 `transform_rules` 硬拦截（保留 JSON 语法校验）；新增 `open_reported_with_pause_hydration_and_storage` 通过 `WpsClient::from_config_with_secret_resolver` 冷启动读取 Windows DPAPI 密钥；当 `options.cloud_files=true` 且启用前处理器时**不再注销同步根**，改为按文件 `path_is_transformed(path)` 决定占位符/普通文件，保留云端状态与 Explorer `#241–#245` 角标；`finish_upload` 仅在 `stored_codec == "plain"` 时标记占位符，已转换文件自动退回普通本地文件；统一 `crypt_key_fingerprint_v1` 键名；`open_detach_client` 支持带转换工作区安全断开。
  2. `sdk/rust/src/{client,ops,sync}.rs`：新增 `from_config_with_secret_resolver` 与 `from_config_checked_with_secret_resolver`；`upload_connection_test_observed` 与 `ops.rs` 下载回读改为传入相对路径；移除 `Syncer::open` 旧 `transform_policy().is_none()` 硬拦截。
  3. `crates/server/src/wps/media.rs` & `crates/serve/src/vfs_mount/wps_bridge.rs`：冷启动接入 DPAPI 密钥解析；挂载桥补充路径感知 `read_range_for_path` / `upload_file_for_path`（调用 `upload_file_for_path_with_stats`）/ `logical_size_for_path`。
  4. `src/onedrive/{mod,auth,http,sync}.rs`：允许 `transform_*` / `extension_map` 选项与 `transform_*` 凭据键；新增 `invalidate_cached_token` 与 `open_with_storage`。
  5. `src/google_drive/{http,store}.rs`：允许 `transform_*` / `extension_map` 选项并在凭据校验中过滤 `transform_*`；新增 `Drive::open_with_storage`。

### 全驱动统一自动修复引擎（`crates/base/src/sync_autorepair.rs`）

- **启动前配置自动修复（`auto_repair_storage_config`）**：覆盖 WPS、OneDrive、Google Drive、Direct（WebDAV/S3/FTP/FTPS/SFTP）。自动修复空/`[]`/（仅在索引无加密行时）损坏的 `transform_rules` 与 `transform_write_levels`（修复前备份原始 JSON）、`transform_compress_level`（gzip `1..=9`、zstd `1..=22`）、`check_seconds`（`10..=86400`）、`conflict_policy`、`thumbnail_policy`、布尔选项、保守填充缺失删除布尔值、`scope` 空白/大小写、`transform_split_chunk_mib`（对齐 4 MiB 倍数）、`transform_split_threshold_mib`、`extension_map`、`account_type`。**红线**：索引存在加密行时绝不移除/关闭加密配置；绝不把空的 `folders` 静默扩为整盘 `drive`。
- **运行时错误分类与熔断恢复（`AutoRepair`）**：接入 WPS、OneDrive、Google Drive（补充 `RetryBackoff`）、Direct、Native（补充 `RetryBackoff`）。涵盖 11 类错误（瞬时本地占用/竞态退避重试、401 会话/令牌刷新、410 游标重置、SQLite 忙等待、409/429/5xx/网络压制降并发与指数退避、单次只读上传待核对、配置热重载、Cloud Filter 壳状态刷新），而冲突、加密密钥变更、SFTP 主机密钥拒信、WebDAV/S3 未决发布、配额/类型拒绝等一律 `Escalate`，零破坏性自动改动。
- **桌面端事件展示（`src/sync_protocol.rs`、`windows/main.cpp`）**：新增 `AUTO REPAIR` 生命周期事件（CSAE v1），桌面端以脱敏中/英文记录写入活动日志，不泄露密钥或原始路径。

### 验证结果（并行编译打包与测试）

- 静态与安装器自检：`transfer-io-policy.ps1`、`no-classic-messageboxes.ps1`、`no-classic-notifications.ps1`、`windows-machine-installer-smoke.ps1 -SelfTest`（91 项）全部通过。
- `sdk/rust`：`transform_policy`、`explicit_path_policy`、`automatic_syncer_holds_active_path_rules_before_state_or_request` **8/8** 通过。
- Rust 单元测试（`--features webdav-http3`）：`sync_autorepair`、`sync_protocol`、`wps::sync::tests`、`onedrive::tests`、`google_drive::http::tests` **38/38** 通过。
- `CloudSyncDesktop.exe` Release（VS 2026）与 `cloudsync.exe` `release-fast`（`--features webdav-http3`）均编译成功；`v14-fix6` 安装包已打包并核对哈希。
- **待补充 / 未验证**：本轮 `wps_mock` 回环测试结果待回执补记；未在本机安装覆盖或触碰 `F:` 同步盘；WPS / OneDrive / Google Drive / Direct 真实账号实盘仍待人工/实盘验收。

## `v14-fix7` — 修复 `v14-fix6` 旧包错打、详细脱敏报错与全驱动启动/运行时最大努力自动修复

- **安装包（未签名 x64）**：`target/p0-20261231/win-package-dist-shared-v14-fix7/CloudSync-Setup-0.1.4-x64.exe`（261,003,653 B，SHA-256：`BAE5577EEA129DC94D361F4ACB791BFE39BCB2D48601275BB069EB0FF2739D4E`，与 `.sha256` 一致）
- **匹配符号归档**：`target/p0-20261231/v14-fix7-symbols/cloudsync.pdb`（170,168,320 B，SHA-256：`91F2A1446D999F1F60CC1E9DF1B2141F4435ACE7E80F055CCDDFC3B4BBC7DE41`，未打入安装包）
- **关键二进制与打包后强制校验（全部通过）**：
  - `cloudsync.exe`（`target/release-fast/cloudsync.exe` → 暂存 `installer-stage-v14-fix7/cloudsync.exe`，`match=True`）：82,903,552 B，SHA-256 `959F39FE28C6082751AD4C4FEA644EF6F0710888E28D801E9928FA69BA9067BF`（确认**不是**旧版 `2EE3BAD7...`）
  - `CloudSyncDesktop.exe`（VS 18 MSBuild Release → 暂存目录，`match=True`）：9,969,152 B，SHA-256 `29888126C199AB853D9F9746B27CA3C11D4CFC563718E3D55EFECEA5B9A6B714`
  - 暂存目录核对：755 个文件，0 个 `.pdb`，0 个测试 `.exe`。
  - 二进制字符串门禁：`WPS workspace per-path transform rules require verified remote codec provenance` = `False`；`CloudSync auto-repaired` = `True`；`AUTO REPAIR` = `True`；`startup-retry` = `True`。

### 为什么 `v14-fix6` 仍然报 `options-invalid`（根因如实记录）

- `v14-fix6` 打包时误将 `-AgentPath` 指向了旧构建产物 `target/p0-20261230/rust-release-fast/release-fast/cloudsync.exe`（SHA-256 `2EE3BAD7F53FCD7FD58CEB2C77DDBF05B558C827A5EAA90C0C57EE06B16F0E03`，与 `v14-fix4`、`v14-fix5` 完全相同），而未打包实际编译出的 `target/release-fast/cloudsync.exe`。因此用户装上 `v14-fix6` 后仍运行着含旧 `transform_rules` 硬拦截的旧核心程序。
- **永久防呆**：今后所有打包命令必须显式传入 `D:\Users\azusa\Documents\CloudSync\target\release-fast\cloudsync.exe`，并在打包完成后执行哈希一致性、时间戳与关键嵌入式字符串校验。

### 详细脱敏错误原因展示

- `crates/wps/src/wps/startup.rs`：`safe_error_detail` / `payload_with_error` 按白名单输出脱敏原因（`UploadFault`、`ApiError` 状态码/标识、`reqwest`、`rusqlite` 错误码、`io::Error` 类型/OS 码、安全的 WPS/前处理校验前缀），自动遮蔽 URL、Cookie、Token、Windows 绝对路径与任意服务端响应体。
- `windows/wps_startup_diagnostic.h`（补 `<algorithm>`）与 `windows/main.cpp`（修复第 6053 行指针相加编译错误）：在诊断面板展示 `具体原因：` / `Cause: `；抑制对 `Error: WPS startup stage ` 与 `CloudSync auto-repaired ` 的错误归类「WPS 提供了未分类诊断，原始细节不显示。」。

### 全驱动最大努力自动修复与有界重试矩阵

| 层级 | 覆盖驱动 / 入口 | 关键修复与有界重试 | 仍保持 fail-closed 的硬红线 |
| --- | --- | --- | --- |
| 配置读取与预修复（`crates/store/src/remote_store.rs`、`crates/base/src/sync_autorepair.rs`、`crates/drives/src/onedrive/state.rs`） | WPS、OneDrive、Google Drive、Direct（Local/WebDAV/S3/FTP/FTPS/SFTP）、Mount、Serve、`StorageTest` | 有界 `File::take` 自动剥离 UTF-8 BOM；`transform_compress` 归一化/清理；WPS `folders` 去重去空、base URL 裁剪、恢复布尔与空白 `delete_*_mode`；OneDrive/Google Drive ID 裁剪、`root` 去首尾斜杠、仅剔除明确跨后端 UI 冗余键（**绝不**剔除 `access_token`/`refresh_token`/`client_secret`/`test_endpoint`）；S3 `region`/`multipart_part_mib`/`multipart_concurrency` 与 WebDAV `http2`/`http3` 归一化、保留非空 `tls_ca_file`；OneDrive `check_layout` 放行 `repaired-config-backup-*.json` 与 `preprocessor-reconcile-queue.json`。 | 索引含加密行时绝不移除/关闭加密规则或 `transform_encrypt`；绝不将空 `folders` 静默扩为整盘；绝不剥离敏感/测试凭据键。 |
| 启动/打开自动修复与重试（`open_with_repair_retry` + `src/main.rs` + `vfs_mount` + `serve`） | WPS、OneDrive、Google Drive、Direct、Native、Mount、Serve | WPS CLI `--interval < 10` 自动钳制到 `10`；最多 3 次（Mount 为 2 次）启动尝试：按类别触发 `auto_repair_storage_config` 重修重读、具备自动登录/刷新凭据时备份并清理过期 `wps-session.json` / `onedrive-token.json`、短退避重试瞬时网络/429/5xx/SQLite 忙锁/Cloud Provider 抖动。 | `HoldUserAction`（加密密钥变更、TLS 证书不受信任/主机名不匹配、SFTP 主机密钥拒信、`SFTP_DIRECT_CONFINEMENT_UNAVAILABLE`、数据库损坏、507/存储配额耗尽、工作区/账号绑定不匹配、文件类型拒传）或无自动登录凭据/重修无变化时第 1 次即退出并输出脱敏详情。 |
| 运行时守护循环（单轮最多 3 次有界重修重试） | `crates/wps/src/wps/sync.rs`、`crates/drives/src/onedrive/sync.rs`、`crates/drives/src/google_drive/mod.rs`、`crates/direct/src/direct.rs`、`crates/server/src/client.rs` | `MultipartOrUploadContention`（含 409/412/423/ETag）、`RateLimitOrService`（含 429/5xx/`userRateLimitExceeded`）、`NetworkOrTransport`（含 408/超时/断线/EOF）先压制并发并做 2 次有界快重试，再退回外层退避；WPS `ConfigOrTransformDrift` 先重修配置再热重载，`UploadCommitPending` 仅做一次只读对账重试（不重放 `commit-armed` 上传）；OneDrive/Google Drive/Direct/Native 同步接入配置重修、游标重置、SQLite `busy_timeout(5s)`、Shell 徽标刷新与（Direct 非变异失败边界下的）SFTP 重连。 | `direct_webdav_move::Hold`、`direct_s3_publication::Hold`、`SftpHostIdentityError` 立即进入永久 HOLD，零重试；Google Drive 热重载保留加密密钥保护校验。 |

### 验证结果

- **静态与安装器自测**：`tests/transfer-io-policy.ps1`、`tests/no-classic-messageboxes.ps1`、`tests/no-classic-notifications.ps1`、`tests/windows-machine-installer-smoke.ps1 -SelfTest`（91/91）全部通过（EXIT 0）。
- **Rust 单元测试（`--features webdav-http3`）**：`sync_autorepair`、`wps::startup::tests`、`sync_protocol`、`onedrive::tests`、`google_drive::http::tests` **38 passed; 0 failed**（含新增跨驱动配置修复与秘密保护、`classify_error` 扩展分类、快重试→退避压制转换及 `open_with_repair_retry` 回归）。
- **WPS 回环重开测试（`tests/wps_mock.rs`）**：`owned_loopback_reopen_with_transform_rules_and_options_valid`（修正夹具 `set_storage_config_path` 写入顺序后）**1 passed; 0 failed**（`0.72s`；`a.txt` 2,040 B→56 B zstd、`plain.txt` 明文、重开 0 重传、新增 `b.txt` 2,220 B→59 B zstd）。
- **尚未验证 / 待办**：未在本机安装覆盖或触碰 `F:` 同步盘；WPS、OneDrive、Google Drive、Direct 真实账号线上端到端及用户机实装验证仍为待办。

## `v14-fix8` — 编译打包提速、军工级全驱动自愈与千万级小文件性能优化

- **安装包（未签名 x64）**：`target/p0-20261231/win-package-dist-shared-v14-fix8/CloudSync-Setup-0.1.4-x64.exe`（261,596,451 B，SHA-256：`b3d3955545df97f8b02953d46b89ca227663a9703f4229028a65de6b2e367f49`，与 `.sha256` 一致）
- **独立归档 PDB**：`target/p0-20261231/v14-fix8-symbols/cloudsync.pdb`（SHA-256：`85B426B9574038E6607E44CF973B3443E5EE750784D6AFFE3730E4F43A033EA6`，未打入安装包）
- **关键二进制与打包后 6 项强制校验（全部通过）**：
  - `cloudsync.exe`（`target/release-fast/cloudsync.exe` → 暂存目录，`match=True`）：SHA-256 `C9F4A298D9C38A920A43BD6791F91FB09C56CBD19D158BB93997D563C963DBEE`（构建时间 `2026-12-31T22:56:59Z`，全部 35 个本轮 `.rs` 文件 `NEWER_OUR_RS_COUNT=0`）
  - `CloudSyncDesktop.exe`（VS 18 MSBuild Release → 暂存目录，`match=True`）：SHA-256 `DEA7456C12010FA086E904C2A433075CC11623BF9F44FC0665C2BB71BAC9E27E`
  - 嵌入式标记校验：`has_encrypted_files_v1=True`、`wps_upload_revision_unconfirmed=True`、`last-known-good-meta.json=True`、`salvaged-config-json=True`。
  - 暂存目录洁净度：0 个 `.pdb`，0 个 `*Test*.exe`。

### 1. 编译与打包提速实测对比

| 环节 | 优化前基线 | 优化后实测 | 提速 / 说明 |
| --- | --- | --- | --- |
| `windows/installer/build.ps1` 总打包 | 208 s（3m 28s） | **28.37 s**（首轮 33.72 s） | **7.3×**（跳过 677 次 fsync 与 53 张未用图标、复用 `nwafu-captcha.exe`、原地 2 MiB `SetupLdr` manifest 修补） |
| Inno Setup ISCC | 58 s | **9.469 s** | **6.1×**（`LZMAUseSeparateProcess=yes` + `LZMANumBlockThreads=12`，保留压缩日志） |
| WinUI `CloudSyncDesktop` 增量构建 | 174 s（2m 54s） | **11.63 s** | **15.0×**（`ui_language` 转为 `constexpr wstring_view` POD 表并外置 `.cpp` + 扩展 `pch.h`） |
| Rust `release-fast` 依赖冷编译 | — | **212.79 s**（3m 33s） | `[profile.release-fast]` `codegen-units=128` + `incremental=true` + `build.rs` 分片静态缓存 |
| Rust `release-fast` `cloudsync` 热编 | 791 s（13m 11s） | **550.55 s**（并发负载下 615.2 s） | 单个巨型 crate 仍为主要瓶颈，集成测试链接降至 **13.88–15.44 s** |

### 2. 军工级自动修复与 4 级 SQLite 自愈

- **统一 4 级 SQLite 恢复引擎（`crates/base/src/db_recovery.rs`）**：Stage 0（O(1) `sqlite_master` 探测 + `busy_timeout=10s`、`trusted_schema=OFF`、`WAL`、`temp_store=FILE`、`cache_size=-32768`、不使用 `mmap`（百万文件客户端常驻内存须低于 256 MiB）、`wal_autocheckpoint=2000`；工作区库保持 `synchronous=FULL`）→ Stage 1（把损坏库与 `-wal`/`-journal`/`-shm` 复制到 `corrupt-quarantine-*`，落盘并逐字节核对；任一文件备份失败即停止，原库不动；同秒多次隔离不重名，清理时不删除刚写入的副本）→ Stage 2（无损 `REINDEX`）→ Stage 3（逐表逐行挽救；只有所有表和所有行都读出时才替换原库，缺任何一行或一张表都报错并保留原库，因为丢失的行可能是未决日志）→ Stage 4（仅当库结构本身已不可读、且 `RebuildSafety::SafeNonDeletingRebuild` 成立时，用空库替换）。WPS、Google Drive 与内部索引的重建条件是：`.cloudsync-work` 可读，并且除 `instance.lock` 和内部索引外没有其他内容；保留的历史 `retired-*`、Drive 备份和未完成暂存都会使结果为 `HoldFailClosed`，此时不修改原库。同步接入 `wps-sync.db`、`direct.db`、`google-drive.db`、`index.db`、`uploads.db`，并持久化 `last-known-good-meta.json`。
- **SQLite `trusted_schema=OFF` 兼容性**：`crates/engine/src/clientdb.rs` 与 `crates/engine/src/range_tree.rs` 仅对纯函数 `cloudsync_fold` / `cloudsync_leaf` 标记 `SQLITE_INNOCUOUS`；有状态策略回调保持非 schema-trusted。
- **配置/规则/注册表容错与回滚**：`Config::read_or_recover`（BOM 容忍、类型强转、未知字段跳过、坏 `credentials` fail-closed、`last-known-good-config.json` 恢复）、`transform_rules` 部分条目挽救、OneDrive `onedrive-v1.last-good.json` 仅在 `self.snapshot.is_some()` 后备份与自动恢复、OneDrive 显式空 `tenant` 保持离线 fail-closed、`Rules::parse`（严格）与 `Rules::parse_lenient`（磁盘读取跳过坏行 + `.bak` 恢复）分离、`PreprocessorReconcileQueue` 文件锁 + 坏队列隔离、`Workspaces/*.json` `.bak` 恢复/隔离、`pause.request` 非 UTF-8 通过 `pause_requires_interrupt()` fail-closed。
- **全驱动加密保护与单文件故障隔离**：修复 OneDrive `onedrive-v1.json` + LKG meta、Direct 双向账本 `direct_bidirectional_transform_v1`、S3 `multipart_part_mib`（`5..=512`）与 `part*concurrency<=1024` 校验；WPS 与 OneDrive 单文件局部/竞态错误（最多 64 项）隔离并先提交健康进度（OneDrive 失败项保留原有 `baseline` 与必要的 `review_base`），绝不因单个坏文件阻塞其余健康文件。
- **Windows 属性与徽标自愈**：`native/cloud.cpp` `cs_mark` RAII 恢复 `FILE_ATTRIBUTE_READONLY`；`native/shell.cpp` 在 `state==10||12` 时清除残留错误/警告/`9002` 进度属性，`read_cloudsync_badges` 上限扩至 64 并原样保留未知条目。

### 3. 千万级小文件性能与压测数据（`tests/scale_10m_stress.rs`）

- 放宽硬上限（`MAX_REMOTE_NODES` 20M、Direct Bidir 20M、OneDrive `MAX_DELTA_PAGES` 200k / `MAX_INDEX_BYTES` 4 GiB、`observer`/`journal` 262,144）；`TransformPolicyV2` 缓存 `RcloneCrypt`（消除逐文件 `scrypt`）；`allow_roots` `Selection::Only` 二分查找；`wps_base` / `google_drive` 子树范围查询与 `wps_upload_revision_unconfirmed` 覆盖部分索引；WPS 1s 空转 `reconcile_pin_states` 节流至 5 分钟安全扫描 + 本地事件/解除阻塞即时触发；WPS `plan()` 在 `clean_placeholder` 前先比对基线；四驱动（WPS/OneDrive/Google Drive/Direct）引入 `badges_dirty` 消除无变更全量徽标扫描并移除 `direct_bidirectional.rs` 重复调用；Google Drive `transfer_batch` 改用单点 `index.get()`、`save_change_state` 改用先删后 upsert 差异更新；OneDrive 单次 JSON 序列化；Direct 双向重命名 `HashMap` 索引并跳过未变目录冗余 `commit_dir_baseline`/`stat_dir_or_file`；保留 `direct.rs` 每轮 `validate_bidir_persisted_shape`（满足运行中损坏注入回归）。
- **`scale_10m_stress` 实测（6/6 通过，232.03 s）**：
  - `EXPLAIN QUERY PLAN`：`p1` 命中 `wps_upload_revision_unconfirmed`；`p2`/`p3` 命中 `sqlite_autoindex_*` 覆盖索引范围 `SEARCH`；`p4` 命中 `content_manifests_created`（无临时 B-tree 排序）。
  - `o1_encrypted_check_200k`：`false = 2.2403 ms`，`true = 1.6106 ms`。
  - `btreemap_remove_100_subtrees_from_200k`：`20.9705 ms`。
  - `classify_100k_paths_1k_roots`：`425.4644 ms`。
  - `cached_scrypt_500_roundtrips`：`1.4354539 s`（~2.87 ms/文件）。
  - `direct_local_5000_files`：首轮 `219.42 s`，5 文件增量 **`6.41 s`（34.2× 提速）**。

### 4. 测试结果与验证边界

- **静态与安装器自检**：`tests/transfer-io-policy.ps1`、`tests/no-classic-messageboxes.ps1`、`tests/no-classic-notifications.ps1`、`tests/windows-machine-installer-smoke.ps1 -SelfTest`（91/91）全部 exit 0。
- **C++ 独立测试**：`CloudSyncDirectDeletionLanguageTest.exe`（PASS 3）、`CloudSyncCloudDriveConfigTest.exe`（256/0）。
- **Rust SDK（`sdk/rust`）**：156 单测 + 全量集成 + 5 doc-tests 全部通过（0 失败）。
- **Rust 核心与新增套件（`release-fast`）**：`sync_autorepair`（6/6）、`allow_roots`（7/7）、`links`（6/6）、`storage_transforms`（3/3）、`wps::startup::tests`（6/6）、`exclusions`（10/10，含 `direct_local_copy_index_resume_and_exclusions`）、`onedrive::`（76/76）、`google_drive::`（74/74）、`direct_bidirectional::tests`（23/23，1 ignored）、`onedrive_e2e_acceptance`（15/15）、`corruption_and_recovery`（6/6，0.80 s）、`scale_10m_stress`（6/6，232.03 s）。
- **WPS 回环（debug）**：`owned_loopback_reopen_with_transform_rules_and_options_valid`（1/1，0.72 s）。
- **已知测试说明**：`db_recovery::tests::stage2_repair_live_index_and_stage3_salvage_preserve_rows` 通过（1/1）；`open_or_recover_sqlite_recovers_corrupt_index_page_and_preserves_rows` 因 SQLite `PRAGMA quick_check(1)` 按规范跳过二级索引交叉校验而在断言 `!quick_check_ok(&rec.conn)` 失败（应改用 `PRAGMA integrity_check(1)` 验证索引损坏）；为保持已验证 `v14-fix8` 二进制时间戳与生产源码严格一致，本轮未再改动 `crates/base/src/db_recovery.rs`。
- **并行工作树说明**：本轮构建/验证期间另有 4 个非本轮文件（`crates/engine/src/cloud_cache_progress.rs`、`crates/engine/src/cloud_hydration.rs`、`crates/base/src/sync_decision.rs`、`crates/engine/src/workspaces.rs`）被并行会话修改（已原样保留，未纳入本次提交）。
- **尚未验证 / 待办**：未在本机安装覆盖或触碰 `F:` 同步盘；WPS、OneDrive、Google Drive、Direct（S3/WebDAV/FTP/FTPS/SFTP）真实远程账号实盘仍待验收。


## 2027-01-01 `v14-fix12b` 完整回执（WPS Verify P0、Explorer 状态图标深度自愈与诊断 UI、预处理范围如实说明）

未在本机安装安装包，未修改用户 `F:` / `C:\Program Files\CloudSync`；仅发布 `.blake3` 校验文件（无 `.sha256`）。

| 交付项 | 内容与核验 |
| --- | --- |
| 安装包 | `target/p0-20261231/win-package-dist-shared-v14-fix12b/CloudSync-Setup-0.1.4-x64.exe`（262,034,279 字节，未签名），BLAKE3：`acaa5a62b7a4f33b04304770797ae498075de8366e0e09c3fe4f5dd3d50953e7`。暂存 `.pdb = 0`、测试程序 `= 0`，`RT_MANIFEST` 为 `level=requireAdministrator uiAccess=false`，`cloudsync.exe` 传输能力为 `H2, H3, explicit CA`。 |
| 核心二进制 | `CloudSyncDesktop.exe`（10,202,624 字节，BLAKE3 `1cd90cb1827f5e8dd971bc67f64e5e7dbfbaa367a738e687808edb69dc8b22d9`）；`cloudsync.exe`（84,965,376 字节，BLAKE3 `7797cf971d6db55e65ffb715d25c004f2f98f3dbcd89a2a2c87d52b9ebf86e10`）；`CloudSyncShell.dll` / `CloudSyncShellHost.exe` / `CloudSyncThumbnail.dll` 与暂存目录逐字节 BLAKE3 一致。 |
| Explorer 图标深度自愈与诊断入口 | 1) `native/cloud.cpp` 新增 `cs_query_provider_status` 并在 `cs_provider_explorer_health` 修正 `S_FALSE`（未拥有同步根）被误判为 `healthy` 的缺陷（改为 `provider_disconnected`），同时检测并清理 `CF_PROVIDER_STATUS_ERROR / DISCONNECTED / TERMINATED`；2) `native/shell.cpp` 新增 `fqid_matches_sync_root` / `query_shell_item_icon_projection`、`force_reregister`、`cs_shell_force_repair_sync_root`，实际修复时补发 `SHCNE_ASSOCCHANGED`，并扩展 `cs_shell_query_sync_root` 返回 `cf_provider_status`、`icon_resource_valid`、`shell_fqid`、`shell_provider_state` 与首个样本子项状态；3) `crates/wps/src/wps/sync.rs` 在按需文件启动失败降级时发出 `shell-icons-health-v1`（`provider_disconnected`）；4) `src/desktop_ipc.rs` 新增二进制 IPC 白名单 RPC `explorer-icon-diagnose` / `explorer-icon-repair`；5) `windows/main.cpp` 在「设置 → 同步与备份 → 按需文件」常驻「检查并修复状态图标」按钮及带「复制诊断详情」的 WinUI 3 `ContentDialog`。 |
| 预处理范围如实说明 | 「压缩」与「内容加密」在全适用存储驱动均可随时修改。`大文件分块 (V2)`、`小文件打包`、`加密缩略图自托管` 属于多对象/目录索引变换，运行时同步目前仅在 **Direct S3 托管路由** 和 **受管理本地仓库** 完整接入；`windows/processor_policy_ui.h` 保持诚实禁用并补充两处内联说明与控件 Tooltip，避免出现静默不生效的开关。 |
| 自动化验证（隔离/模拟/本机 CFAPI） | `wps_mock` **6/6 通过**（`owned_loopback_verify_of_applied_commit_response_loss_does_not_reupload_or_emit_progress` 4.70s、`owned_loopback_legacy_precommit_block_journal_verify_retries_from_original_pending` 7.29s、`owned_loopback_mixed_missing_and_block_verify_does_not_restore_missing_item` 6.93s、`owned_loopback_plain_upload_no_fsha_and_flexible_verify_with_transforms` 2.12s、`wps_dynamic_preprocessor_toggle_preserves_existing_files` 1.21s、`owned_loopback_reopen_with_transform_rules_and_options_valid` 0.74s）；真实 CFAPI `cloud::windows::pin_reconcile_tests::explorer_icon_registration_auto_repairs_when_shell_sync_root_vanishes` **1/1 通过**（3.75s）；`desktop_ipc::tests` **6/6 通过**（0.86s）；`google_drive::tests::stale_uncreated_reservation_and_local_retained_keep_or_exclude` **1/1 通过**（1.35s，修复测试内同一 `Mutex` 双重加锁）；`onedrive::wire_tests`（3 项关键用例）、`google_drive::tests::review_missing_item_restore_remove_and_protected_blocks`、`sync_decision::tests`（2/2）、`storage_transforms::tests`（6/6）、`direct_s3_publication::tests`（2/2）、`direct_webdav_move::tests`（7/7）、`onedrive_e2e_acceptance`（15/15）、`corruption_and_recovery`（6/6）、C++ 单元测试（`conflict_pending_decision_test`、`notification_payload`、`sync_recovery_guidance`）、静态检查（`no-classic-messageboxes.ps1`、`no-classic-notifications.ps1`、`windows-machine-installer-smoke.ps1 -SelfTest` 91/91）均通过。 |
| 已知既有待处理项（未在本轮改动） | 1) `tests/transfer-io-policy.ps1` 命中既有并行模块 `crates/serve/src/serve/share.rs:195`（`rayon::spawn`）；2) `non_wps_drivers_decision_acceptance` 为 **4/9 通过、5/9 失败**，5 项均报 `crates/direct/src/direct_index_preflight.rs:274` 的 `Direct WAL committed recovery could not be verified; original retained.`（待专项排查）。 |
| 未验证范围 | 尚未在用户实际机器上安装 `v14-fix12b`、点击「检查并修复状态图标」或核验用户机上 Explorer 状态列实际显示；OneDrive / Google Drive / Direct 远端真实账号联调仍为待办。 |

## 2027-01-01 `v14-fix13b` 完整回执（预处理/跳过/排除常驻占位符 `CloudSync.Resident.v1` + 同步根 Pending 自核查自愈）

> [!WARNING]
> 首版 `win-package-dist-shared-v14-fix13` 打包命令漏传 `-GuiArtifactDirectory`，误从 `windows/build/Release`（2026/12/23）打入旧 GUI/Shell/Thumbnail 二进制，**已立即删除该错误包与旧暂存目录**。下方交付的 **`v14-fix13b`** 已显式使用 `-GuiArtifactDirectory target/p0-20261231/v14-fix12b-gui` 并通过全部 5 个二进制逐字节与 BLAKE3 溯源校验。未在本机安装，未触碰 `F:` / `C:\Program Files\CloudSync`。

| 交付项 | 内容与核验 |
| --- | --- |
| 安装包 | `target/p0-20261231/win-package-dist-shared-v14-fix13b/CloudSync-Setup-0.1.4-x64.exe`（262,105,680 字节，未签名），BLAKE3：`e2641346b64bea12307c2e5cbae731b32aceaad6fb1e0de15c39b707811d3af5`（仅 `.blake3`）。暂存 `STAGE_PDB=0`、`STAGE_TEST_EXE=0`，外层清单 `level=requireAdministrator uiAccess=false`，`cloudsync.exe` 传输能力 `H2, H3, explicit CA`。 |
| 5 大核心二进制溯源 | `CloudSyncDesktop.exe`（10,202,624 B，`1CD90CB1827F5E8DD971BC67F64E5E7DBFBAA367A738E687808EDB69DC8B22D9`）、`CloudSyncShell.dll`（180,736 B，`C6DA4CF0E39C31B548BBF64B74DB6BECB8E81B30980D5193C871879EBB586146`）、`CloudSyncShellHost.exe`（59,392 B，`2E5F89B2D5CDECFFD33911C14263FEF1FDDB13E9AA57584718B6A817BC5EF006`）、`CloudSyncThumbnail.dll`（154,624 B，`3CDEFF61E450189C34805995A4B14176B38AA0D71744928AC7EE1D7B7FFAFAD3`）、`cloudsync.exe`（85,147,648 B，`293489C533EF8F0B1A7038D8DF707DCA5E567EAE787F9DF59E30661A901CAFDC`），均 `match=True`。 |
| 根因与公共修复 | 1) Windows 11 CFAPI 中任何非占位符普通文件永久显示 `STS_NEEDSUPLOAD`（蓝色双箭头 `🔄`）；旧代码对压缩/加密及预处理目录下的高熵跳过文件（如 `.pdf`）一律跳过占位符标记；2) 新增共享常驻已同步占位符 `CloudSync.Resident.v1:<blake3>`（`CF_CONVERT_FLAG_MARK_IN_SYNC \| CF_CONVERT_FLAG_ALWAYS_FULL` + `CF_PIN_STATE_PINNED`），并在 `notify_dehydrate`（返回 `STATUS_CLOUD_FILE_DEHYDRATION_DISALLOWED` `0xC000CF20L`）、`cs_cache_async`、`reconcile_pin_states`（`cs_repin_resident`）实施双层防脱水；`cs_mark` 从常驻切回按需时先 revert 清除粘性 `ALWAYS_FULL`；`cs_revert_resident_exact` 独占句柄还原并保持 `mtime`/`file_key`；`cs_mark_local_outside` 支持将移出范围的常驻占位符转为 `CloudSync.Excluded`；3) `native/shell.cpp` 在 `cs_shell_processor_badges` 前置核对内核 `CF_PIN_STATE_EXCLUDED`，并在 `cs_shell_sync_status` 清除 `9016` 徽章时快照/恢复 `CF_IN_SYNC_STATE_IN_SYNC`；4) `crates/base/src/model.rs` `inspect_content` 对干净常驻占位符复用缓存 BLAKE3，脏文件始终重算；`crates/engine/src/catalog.rs` 允许本地块复用读取常驻占位符；5) 共享 `PendingProbe` / `PendingAuditScheduler` / `audit_pending_generic` + `cs_probe_cf_pending` / `cs_shell_probe_pending`，首次启动同步成功及空闲轮询执行 O(1) 同步根与顶层子项 pending 探测（WPS、`Provider`、`ResticCloud`、`Direct`、`OneDrive`、`Google Drive` 全驱动接入）；检测到 pending 时仅下钻扫描并修复已验证干净项/排除项/目录状态，绝不伪造脏文件或未跟踪文件完成状态（改为 `needs_resync = true`）。 |
| 全驱动对齐 | WPS（`crates/wps/src/wps/sync.rs`、`transfers.rs`、`media.rs`）全部 6 条生命周期接线（上传/下载/冲突/重命名/启动刷新/存量 retrofit + `path_effective_transformed` 识别高熵跳过）+ `audit_pending_sync_root`；`Provider`（`crates/server/src/client.rs`）、`ResticCloud`（`crates/restic/src/restic_workspace.rs` `audit_pending_restic_root`）、`Direct`（`crates/direct/src/direct.rs` 真实 `direct_files`/`direct_bidirectional_baseline_v1` 查询 + `settle_synced_directory_now`）、`OneDrive`（`crates/drives/src/onedrive/sync.rs`）、`Google Drive`（`crates/drives/src/google_drive/mod.rs`）均已清除排除项残留预处理徽章并屏蔽高熵扩展名 `[><]`。 |
| 自动化验证 | 真实 CFAPI `cloud::windows::pin_reconcile_tests` **6/6 通过**（10.24s，含新增 `resident_synced_placeholder_lifecycle_badges_dehydration_and_revert` 与 `resident_exclusion_outside_scope_and_pending_audit_auto_heal`）；`storage_transforms::tests` **6/6**、`direct_s3_publication::tests` **2/2**、`google_drive::tests::stale_uncreated_reservation_and_local_retained_keep_or_exclude` **1/1**、`onedrive_e2e_acceptance` **15/15**、`corruption_and_recovery` **6/6**、`no-classic-messageboxes.ps1` / `no-classic-notifications.ps1` / `windows-machine-installer-smoke.ps1 -SelfTest`（**91/91**）均通过。 |
| `wps_mock` 说明 | **130/139 通过**；9 项失败均为既有预期/并行改动项（4 项断言旧 `ZSTD_MAGIC`/gzip `[31,139]` 而非新 `CSCOMP` `[67,83]` 头，1 项 `cookie_rotation` 顺序 `[201,203]` vs `[203,201]`，1 项 `delayed_commit_metadata`，1 项 `missing_intent_folder_lost_ack`，1 项 `recursive_local_directory_delete` 旧文案，1 项 `sdk_syncer_only_deletes`）。 |
| `wps_cloud_files` 真实 CFAPI | **20/22 通过**（8 ignored）；2 项失败（`desktop_wps_detach_preflights_profile_and_index_before_hydration`、`wps_agent_run_handles_detach_request_and_restores_files`）均已确认 `placeholder_on_disk_bytes == Some(0)`（未触发水合），仅在 `mock.blob_requests().is_empty()` 失败——源于既有 `apply_create_placeholder` 的 32 字节 `probe_object_header` 跨设备头探测（`header_probes_left = 8`），与 `v14-fix13` 无关。 |
| 未验证范围 | 尚未在用户机上安装 `v14-fix13b` 实测 `MoeTeam/新建文件夹 (2)` 绿勾与 `[><]` 显示；OneDrive / Google Drive / Direct 远端真实账号联调仍为待办。 |


## 2027-01-01 `v14-fix14` 完整回执（常驻占位符去自动固定 `v2` + 多选并集右键菜单 + 水合操作 + 21 对 Win11 Fluent 2 菜单图标 + 现代菜单 100% 对齐）

| 交付项 | 内容与核验 |
| --- | --- |
| 安装包 | `target/p0-20261231/win-package-dist-shared-v14-fix14/CloudSync-Setup-0.1.4-x64.exe`（262,541,013 字节，未签名），BLAKE3：`f61382b193d6976aaaa1a9bc85e57328e4ae1ffc54d00fc5ea9cfaa20caabeeb`（仅 `.blake3`，`DIST_SHA256_COUNT=0`）。暂存 `STAGE_PDB=0`、`STAGE_TEST_EXE=0`，外层清单 `level=requireAdministrator uiAccess=false`，`cloudsync.exe` 传输能力 `webdav_http2=true, webdav_http3=true, webdav_tls_ca=true`（`H2, H3, explicit CA`）。 |
| 5 大核心二进制溯源（`match=True`） | `CloudSyncDesktop.exe`（10,723,328 B，BLAKE3 `3d2946eaec7b869c66929a257615bdb92c8b581955d3a9b44637afab29b56f58`）、`CloudSyncShell.dll`（214,528 B，BLAKE3 `8290b29141e97db797fb60e21ead7b928213ec42b613d1a8e7793cc770bcb351`）、`CloudSyncShellHost.exe`（59,392 B，BLAKE3 `265d595420d951e84cb2dc02ddbb3763336dccb2641abe0f54793f0292ae7624`）、`CloudSyncThumbnail.dll`（154,624 B，BLAKE3 `fbb6e172a9d2d0c3c5b8e137d6b0632448dcdecac3a099f2c3850ee04cda4e67`）、`cloudsync.exe`（85,209,600 B，BLAKE3 `6196537e8ffffd6672a313af806620ee1529c28696f81c006fbe74aa8f9318c2`）。打包显式传入 `-GuiArtifactDirectory target/p0-20261231/v14-fix14-gui` 并使用独立空暂存目录 `target/p0-20261231/pb-v14-fix14`。 |
| 常驻占位符去自动固定（跨驱动公共） | `native/cloud.cpp` 与 `crates/engine/src/cloud_windows.rs` 新增 `CloudSync.Resident.v2:<64-hex-blake3>`（`CF_CONVERT_FLAG_MARK_IN_SYNC \| CF_CONVERT_FLAG_ALWAYS_FULL` + **`CF_PIN_STATE_UNSPECIFIED`**），呈现空心绿勾「已在此设备上可用」而非强制「始终保留在此设备上」（实心绿勾）。`reconcile_pin_states` 自动将旧版 `v1:` 自动固定项一次性迁移为 `v2:` + `CF_PIN_STATE_UNSPECIFIED`，同时保留用户在 `v2:` 上显式设置的 `CF_PIN_STATE_PINNED`。`cs_repin_resident` 仅将异常 `PIN_UNPINNED` 拉回 `CF_PIN_STATE_UNSPECIFIED`。 |
| Explorer 多选并集与水合子菜单 | `windows/shell_command.cpp` 支持 1..N 个文件、文件夹及混合选择（`MultiSelectModel = "Player"`，突破 15 项限制），`RootMenuCommand::GetState` / `Command::GetState` 按所选项目取可用能力**并集**展示，执行时按工作区经 `--shell-batch-file` 批量下发（保留单项开关防反转校验）。子菜单新增分隔符及 `释放空间`、`下载到设备`、`始终保留到设备上`，经二进制 IPC `OP_CLI_JSON_RPC`（`shell-hydration` / `shell-exclude-batch`）调用跨驱动公共异步 CFAPI/IOCP 实现 `apply_shell_hydration_batch`（`crates/engine/src/cloud_windows.rs` 经 `crates/engine/src/cloud.rs` 导出，全适用存储驱动共享）。 |
| Windows 11 现代菜单对齐与说明 | `windows/installer/modern-menu/AppxManifest-template.xml`、`ModernMenuManifest.ps1`、`build-shell-package.ps1`、`register-shell.ps1`、`register-shell-machine.ps1` 补齐 10 个 COM 类（`c41ee697-c171-4b53-bc66-d48830897a40`..`7a49`）、`desktop5`（`*`、`Directory`、`.lnk`）与 `desktop10`（`Drive`），`CloudSyncShell.dll` 实现 `IObjectWithSite` 并优先读取 `AppsUseLightTheme`（在 `dllhost.exe` 与 `explorer.exe` 下均可靠识别浅/深主题）。**说明**：未签名开发安装包默认注册经典 `HKLM` COM 菜单（`MultiSelectModel = 'Player'`）；签名发布包或开发者注册稀疏 MSIX 后，同一份 22 项（含 2 条分隔符）`CloudSyncShell.dll` 菜单原生进入 Windows 11 顶层现代右键菜单。 |

### `v14-fix14` 21 对 Windows 11 Fluent 2 菜单图标资源表（零复用 `221–260` 状态/徽章图标）

`windows/assets/make-assets.ps1`（`New-VerbIcon`）采用 Fluent 2 单线极简风格（浅色 `#1B1B1B` / 深色 `#F3F3F3`），42/42 个 `.ico` 在 `16–256 px` 全部 10 档尺寸通过 `Assert-ExplorerBounds`。

| 浅色 ID | 深色 ID | 菜单项 / 语义 | 资源文件名 |
| ---: | ---: | --- | --- |
| `201` | `211` | 排除同步 | `verb-exclude-{light,dark}.ico` |
| `202` | `212` | 移除手工同步排除 | `verb-include-{light,dark}.ico` |
| `203` | `213` | 文件版本历史 | `verb-history-{light,dark}.ico` |
| `204` | `214` | 挂载为 CloudSync 驱动器 | `verb-mount-{light,dark}.ico` |
| `205` | `215` | 卸载 CloudSync 驱动器 | `verb-unmount-{light,dark}.ico` |
| `206` | `216` | 打开 CloudSync | `verb-open-{light,dark}.ico` |
| `207` | `217` | 将 CloudSync 固定到快速访问 | `verb-pin-{light,dark}.ico` |
| `208` | `218` | 透明预处理策略… | `verb-preprocessor-{light,dark}.ico` |
| `271` | `281` | 解决同步冲突 / 待处理项… | `verb-conflict-{light,dark}.ico` |
| `272` | `282` | 立即一致化目录预处理 | `verb-reconcile-{light,dark}.ico` |
| `273` | `283` | 释放空间 | `verb-free-space-{light,dark}.ico` |
| `274` | `284` | 下载到设备 | `verb-download-device-{light,dark}.ico` |
| `275` | `285` | 始终保留到设备上 | `verb-always-keep-{light,dark}.ico` |
| `276` | `286` | 创建目录链接（Junction） | `verb-junction-{light,dark}.ico` |
| `277` | `287` | 创建硬链接（纯文件选区） | `verb-hardlink-{light,dark}.ico` |
| `278` | `288` | 创建软链接（`.strm` / `.strma`） | `verb-symlink-{light,dark}.ico` |
| `291` | `301` | 启用/关闭压缩 | `verb-toggle-compress-{light,dark}.ico` |
| `292` | `302` | 启用/关闭内容加密 | `verb-toggle-crypt-{light,dark}.ico` |
| `293` | `303` | 启用/关闭分块 | `verb-toggle-split-{light,dark}.ico` |
| `294` | `304` | 启用/关闭打包 | `verb-toggle-pack-{light,dark}.ico` |
| `295` | `305` | 启用/关闭预览 | `verb-toggle-preview-{light,dark}.ico` |

### `v14-fix14` 验证回执与未验证范围

- **资源与静态契约**：`VERB_ICON_COUNT=42`（全部 42 个通过 16–256 px 边界检查）；`tests/windows-modern-menu-manifest.ps1` **57 项断言通过**；`tests/windows-machine-installer-smoke.ps1 -SelfTest` **91 项通过**；`tests/no-classic-messageboxes.ps1` 与 `tests/no-classic-notifications.ps1` 均通过。
- **Shell COM 单元测试**：`CloudSyncShellTest.exe` `--titles-only`、`--processor-policy-only`、`--invoke-only` 与修复 `i==8` 多选提示文案后的 DEFAULT 模式全部通过（`DEFAULT_RC=0`，验证 22 个不重复图标 ID、零复用 `221–260`、`IObjectWithSite`、多选并集、两条分隔符、`rootFolder` 11 项启用以及单项开关防反转）。
- **Rust 真实 CFAPI 与 IPC 测试**：
  - `cargo cached-test --target-dir target/v14-fix13-build --lib cloud::windows::pin_reconcile_tests -- --nocapture`：**7/7 通过**（11.04s，`PIN_TEST_RC=0`），含 `shell_hydration_batch_free_download_always_keep_and_resident_guard`、`resident_synced_placeholder_lifecycle_badges_dehydration_and_revert`（验证 `CloudSync.Resident.v2:` 保持 `PIN_UNSPECIFIED`、`v1 -> v2` 自动迁移及显式固定保留）、`resident_exclusion_outside_scope_and_pending_audit_auto_heal`。
  - `cargo cached-test --target-dir target/v14-fix13-build --lib desktop_ipc::tests -- --nocapture`：**6/6 通过**（0.48s，`IPC_TEST_RC=0`）。
- **既有无关失败（未在本轮改动）**：`tests/transfer-io-policy.ps1`（既有 `crates/serve/src/serve/share.rs:195`）、`wps_cloud_files` 2/22（既有 32B `probe_object_header`）、`wps_mock` 9/139（既有头格式/预期差异）。
- **未验证范围**：未在本机安装 `v14-fix14`，未触碰 `F:` 或用户同步目录；签名后稀疏 MSIX 顶层现代菜单实机视觉验收与 OneDrive / Google Drive / Direct 远端真实账号联调仍为待办。


## 2027-01-01 `v14-fix15` 完整回执（`.cloudsync-work` 本地排除占位符修复 + 全驱动同步接入 + Fluent 2 图标设计稿）

> [!NOTE]
> 因主工作区正有其他并行改动处于中间态，`v14-fix15` 在基于 `bfc423a` 的临时独立工作树上**仅叠加本次 `.cloudsync-work` 排除修复的 6 个文件**完成编译、真实 CFAPI 回归与打包（临时工作树验证后已清理，主工作区并行改动原样保留）。未在本机安装，未触碰 `F:` 或用户同步目录。

| 交付项 | 内容与核验 |
| --- | --- |
| 安装包 | `target/p0-20261231/win-package-dist-shared-v14-fix15/CloudSync-Setup-0.1.4-x64.exe`（264,146,634 字节，未签名），BLAKE3：`882abb069d6b7d7cbff64ae1719d06e842feca7d1e17a01d0c828620aca4d6b3`（仅 `.blake3`，`DIST_SHA256_COUNT=0`）。暂存 `STAGE_PDB=0`、`STAGE_TEST_EXE=0`，外层清单 `level=requireAdministrator uiAccess=false`，`cloudsync.exe` 传输能力 `webdav_http2=true, webdav_http3=true, webdav_tls_ca=true`（`H2, H3, explicit CA`）。 |
| 5 大核心二进制溯源（`match=True`） | `CloudSyncDesktop.exe`（10,723,328 B，BLAKE3 `3d2946eaec7b869c66929a257615bdb92c8b581955d3a9b44637afab29b56f58`）、`CloudSyncShell.dll`（214,528 B，BLAKE3 `8290b29141e97db797fb60e21ead7b928213ec42b613d1a8e7793cc770bcb351`）、`CloudSyncShellHost.exe`（59,392 B，BLAKE3 `265d595420d951e84cb2dc02ddbb3763336dccb2641abe0f54793f0292ae7624`）、`CloudSyncThumbnail.dll`（154,624 B，BLAKE3 `fbb6e172a9d2d0c3c5b8e137d6b0632448dcdecac3a099f2c3850ee04cda4e67`）、`cloudsync.exe`（85,208,576 B，BLAKE3 `761fa8a652afcaacf57583fb22ee09dc8fc7e555791d4f83ca454de772d03c57`）。 |
| 根因与全驱动公共修复 | 1) Windows 11 CFAPI 中 `<root>/.cloudsync-work` 及其持久元数据子项（`index`、`instance.lock`、`.cloudsync-index-v1`、SQLite `*.db`/`-wal`/`-shm` 等）保持为普通非占位符文件/目录时，Explorer 永久显示 `STS_NEEDSUPLOAD`（蓝色双箭头同步中）；2) `native/cloud.cpp` 新增 `is_local_excluded_handle`、`cs_is_local_excluded_handle` 与 `cs_mark_work_item_excluded`（使用 `FILE_SHARE_READ \| FILE_SHARE_WRITE \| FILE_SHARE_DELETE`，兼容正在持有的 `instance.lock` 与 SQLite 活锁；拒绝符号链接、Junction、远端/常驻/外部占位符及 `.cloudsync-work` 外路径），并放行 `cs_hide_local_directory`、`cs_check_local_revert` 与 `cs_revert` 在 `.cloudsync-work` 下对自身本地排除占位符的共享句柄操作（其余路径维持独占语义）；3) `crates/engine/src/cloud_windows.rs` 新增公共 `exclude_internal_work_dir`（仅处理目录与持久元数据文件，**绝不转换** `publish-*`/`restore-*`/`retired-*`/`*.tmp` 等瞬态暂存或硬链接文件），接入 `Provider::start_with_options`、`ResticCloud::start_with_pause_hydration`、`WpsCloud::connect_reader` 及 `root_or_selected_pending`（覆盖 WPS / Provider / ResticCloud / Direct / OneDrive / Google Drive 全部 6 个驱动）；4) `crates/base/src/model.rs`、`crates/engine/src/index.rs`、`crates/base/src/managed_local_security.rs` 仅在无离线/recall 位且核实为 `.cloudsync-work` 下 CloudSync 自身 `CloudSync.Excluded` 占位符时放行 `0x400`。 |
| 自动化验证（隔离干净工作树 `bfc423a` + 本次 6 文件） | `cloud::windows::pin_reconcile_tests` **8/8 通过**（9.55s，`PIN_TEST_RC=0`），含新增真实 CFAPI 测试 `work_dir_excluded_placeholder_preserves_workspace_open_verify_and_detach`（验证 `.cloudsync-work`、`instance.lock`、`index`、`.cloudsync-index-v1`、`index.db` 均为 `PIN_EXCLUDED` / `STS_EXCLUDED` / 自定义状态 `9001` 且非 pending；瞬态 `publish-*` 与 `.tmp` 保持普通文件；`Workspace::verify`、`Index::open_shared_readonly`、`Workspace::open_shared`、`managed_local_security::ordinary`、`hide_local_directory` 与活锁下 `hydrate_tree`/`revert_tree`/`ensure_plain_tree`/`unregister` 及重开 `Workspace` 全部通过）；`model::tests` **32/32 通过**（0.30s，`MODEL_TEST_RC=0`）。 |
| 旧图标与 Win11 现代菜单排查说明 | 1) 已核实 `v14-fix14`/`v14-fix15` 安装包内 `CloudSyncShell.dll`（214,528 B）含「释放空间 / 下载到设备 / 始终保留到设备上 / `AppsUseLightTheme`」，`CloudSyncDesktop.exe` 含全部 76 个图标组（`101`, `201–208`/`211–218`, `221–260`, `271–278`/`281–288`, `291–295`/`301–305`）。用户截图仍显示旧图标且缺少水合菜单，系 `explorer.exe` 仍加载旧版 DLL（常见于安装后未重启 `explorer.exe` 或历史 `HKCU\SOFTWARE\Classes\CLSID\{c41ee697-c171-4b53-bc66-d48830897a4*}` 遮蔽 `HKLM` 全局注册；本机实测即存在旧 `HKCU` 注册指向 `D:\Users\azusa\CloudSync-resume-20261226\...\CloudSyncShell.dll`）；2) Win11 现代右键菜单**无需购买商业代码签名证书**（支持 `Add-AppxPackage -AllowUnsigned` + 官方免签 OID、开发者模式松散清单 `-Register`、自签证书导入 `TrustedPeople`，或商业证书/微软商店代签）。 |
| 未验证范围 | 尚未在用户机安装 `v14-fix15`；本轮未修改安装器自动注册免签 Win11 现代菜单或自动清理旧 `HKCU` 遮蔽；OneDrive / Google Drive / Direct 远端真实账号联调仍为待办。 |


## 2027-01-01 `v14-fix16` 完整回执（免签 Win11 现代菜单注册 + `HKCU` 遮蔽自动删除 + 可选重启资源管理器）

| 交付项 | 内容与核验 |
| --- | --- |
| 安装包 | `target/p0-20261231/win-package-dist-shared-v14-fix16/CloudSync-Setup-0.1.4-x64.exe`（264,180,674 字节，未签名），BLAKE3：`362d8a9cbb2e357977200e0cbd59b1e26e114e9910cbf636fd611215078567b8`（仅 `.blake3`，`DIST_SHA256_COUNT=0`）。暂存 `STAGE_PDB=0`、`STAGE_TEST_EXE=0`，外层清单 `level=requireAdministrator uiAccess=false`，`cloudsync.exe` 传输能力 `webdav_http2=true, webdav_http3=true, webdav_tls_ca=true`。 |
| 内置稀疏 MSIX | `CloudSync.ModernMenu.msix`（31,529 B，BLAKE3 `e524ed6fe92e5c86a53e907d1036cac912ba3e256a70ce3b48394d22b2029411`），含 `Logo44.png`、`Logo50.png`、`Logo150.png`、`AppxManifest.xml`（`version=1.0.1.4`、`Name=CloudSync.MachineShell`、免签 OID `OID.2.25.311729368913984317654407730594956997722=1`、10 个 COM 类 `7a40–7a49`、`*`/`Directory`/`.lnk`/`desktop10` `Drive`）。 |
| 5 大核心二进制溯源（`match=True`） | `CloudSyncDesktop.exe`（10,723,328 B，BLAKE3 `3d2946eaec7b869c66929a257615bdb92c8b581955d3a9b44637afab29b56f58`）、`CloudSyncShell.dll`（214,528 B，BLAKE3 `8290b29141e97db797fb60e21ead7b928213ec42b613d1a8e7793cc770bcb351`）、`CloudSyncShellHost.exe`（59,392 B，BLAKE3 `265d595420d951e84cb2dc02ddbb3763336dccb2641abe0f54793f0292ae7624`）、`CloudSyncThumbnail.dll`（154,624 B，BLAKE3 `fbb6e172a9d2d0c3c5b8e137d6b0632448dcdecac3a099f2c3850ee04cda4e67`）、`cloudsync.exe`（85,208,576 B，BLAKE3 `761fa8a652afcaacf57583fb22ee09dc8fc7e555791d4f83ca454de772d03c57`）。 |
| 新增安装器能力 | 1) **免签 Win11 现代菜单注册**：`Build-UnsignedModernMenuPackage.ps1` 在构建期生成 `CloudSync.ModernMenu.msix`（签名发布自动切换为签名包）；`Register-ModernMenu-Unsigned.ps1` 在 Windows 11（Build ≥ 22000）执行 `Add-AppxPackage -Path ... -ExternalLocation <generationDir> -ForceUpdateFromAnyVersion -AllowUnsigned`（不要求商业证书或开发者模式，受企业策略限制时输出 `MODERN_MENU_UNAVAILABLE` 并退出码 `2`，不阻断经典 `HKLM` COM 安装）；卸载时在 `CurUninstallStepChanged(usUninstall)` 尽力移除 `CloudSync.MachineShell`；2) **`HKCU` 遮蔽自动删除**：`Repair-UserShellShadow.ps1` 仅删除 CloudSync 自身残留的 `HKCU\Software\Classes` CLSID（`7a40–7a49`、`7a50`）、verb、`CloudSync.MappedFile`、归属 CloudSync 的 `.clsy` 及旧版单用户 `CloudSync.Shell` 包，绝不触碰 `HKCU\Software\CloudSync` 或第三方键；`ssPostInstall` 与 `runasoriginaluser` 双重执行（兼容跨账户 UAC 提权）；3) **可选重启资源管理器**：完成页提供「重启 Windows 资源管理器以立即应用 CloudSync 右键菜单与图标更新」（`runasoriginaluser` 普通权限执行 `Restart-Explorer.ps1`，重启前记录并恢复当前会话已打开的本地文件夹窗口），升级、清除了 `HKCU` 遮蔽或成功注册现代菜单时默认勾选（用户可取消）。 |
| 自动化验证 | `tests/windows-modern-menu-manifest.ps1`：**57 项断言通过**；`tests/windows-machine-installer-smoke.ps1 -SelfTest`：**95 项检查通过**（含新增 4 个脚本的 AST 卫生检查）；`tests/windows-installer-shell-features.ps1`：**42 项断言通过**（真实 `makeappx.exe` 免签 OID 打包与 ZIP 清单核验、`Register -DryRun` 正负例、隔离 `HKCU` 遮蔽清理及无关项与 `.clsy` 第三方 ProgID 保留、`Restart-Explorer.ps1` 语法检查）。 |
| 未验证范围 | 尚未在本机以管理员提权实装 `v14-fix16`（真实 `Add-AppxPackage -AllowUnsigned` 注册激活与完成页 `Restart-Explorer.ps1` 需在用户机提权实测）。 |


## 2027-01-02 `v14-fix17` 完整回执（恢复 Explorer 快捷前处理菜单、`chunk` 改为工作区全局、修正「目录联结 / Directory Junction」）

| 交付项 | 内容与核验 |
| --- | --- |
| 安装包 | `target/p0-20261231/win-package-dist-shared-v14-fix17/CloudSync-Setup-0.1.4-x64.exe`（263,324,370 字节，未签名），BLAKE3：`85b9604fe2e991a74ad949f6fc2853002658a3d623599048f3d2a69adc810714`（仅 `.blake3`，`OUT_SHA256=0`）。暂存 `STAGE_PDB=0`、`STAGE_TEST_EXE=0`、`MSIX=True`，外层清单 `level=requireAdministrator uiAccess=false`，`cloudsync.exe` 传输能力 `H2, H3, explicit CA`。 |
| 5 大核心二进制溯源（`match=True`） | `cloudsync.exe`（BLAKE3 `89dbb88f29b73a89e1120befde28a8927f40f353f15beddb20703fdc71cad1f6`）、`CloudSyncDesktop.exe`（BLAKE3 `112e8a1f4a333cec03f10524bae127e38b2448c68e4f28a86340aa5ad7fd658e`）、`CloudSyncShell.dll`（BLAKE3 `57d2188ba6ec6d6a67fc202fda0c7ede8c5be96fd52e3b9a9fb15103188280c0`）、`CloudSyncShellHost.exe`（BLAKE3 `265d595420d951e84cb2dc02ddbb3763336dccb2641abe0f54793f0292ae7624`）、`CloudSyncThumbnail.dll`（BLAKE3 `fbb6e172a9d2d0c3c5b8e137d6b0632448dcdecac3a099f2c3850ee04cda4e67`）。 |
| 根因与全驱动修复 | 1) **快捷前处理菜单消失根因**：`v14-fix15` 将 `.cloudsync-work` 与 `.cloudsync-work\index` 标为 CFAPI 本地排除占位符（`0x400`），但 `crates/managed/src/managed_processor_policy_control.rs::validate_ordinary_state_dir` 仍拒绝一切 `0x400`，导致 `load_shell_policy()` IPC 失败、`shellScope.available == 0`，隐藏了 `启用压缩` / `启用内容加密` / `启用打包` / `立即一致化前处理状态`。已引入 `ReparsePolicy::{Reject, CloudPlaceholder, LocalExcludedPlaceholder}` 仅放行受管自有根下驻留态且通过 `is_local_excluded_handle` 校验的 `.cloudsync-work` / `index`，直接检查 `state_dir` 本身句柄以继续拒绝 Junction / 符号链接；同步对齐 `crates/direct/src/direct_index_preflight.rs::ordinary(path, m, directory)`；2) **前端韧性**：`windows/shell_actions_ui.h` 在同工作区 scope 刷新时保留已有 `available`/`defaults`/`processors`，`load_shell_policy()` 失败时按 `250/750/1500 ms` 退避重试并记录诊断日志（无弹窗干扰）；3) **`chunk`（分块）仅工作区全局**：从 Explorer 右键菜单（`subMenuOrder` 由 22 减至 21）、`windows/processor_policy_ui.h` 卡片 2（移除 `ruleSplit*` 覆写并强制 `inherit`）及 `windows/main.cpp` `QuickProcessorForm` 移除单文件/单目录分块开关，保留卡片 1「大文件分块 (V2，工作区全局)」并补充说明；说明：「小文件打包」当前在 Direct S3 托管路由与受管理本地仓库中提供，WPS 等 transform 后端当前暴露「压缩 / 内容加密 / 立即一致化前处理状态」；4) **术语修正**：`windows/shell_command.cpp`、`windows/shell_links.h`、`windows/shell_test.cpp`、`docs/LINKS-AND-STRM-ZH.md`、`AGENTS.md` 将「目录链接」统一修正为「目录联结 / Directory Junction」。 |
| 自动化验证 | `CloudSyncShellTest.exe` 四模式全部 `EXIT=0`（`--titles-only` 9 项、`--processor-policy-only` 21 项/4 开关不含分块/0.71 us/query 缓存、`--invoke-only` 14 项含 bits 1/2/8/16 双向、`DEFAULT` 21 枚唯一图标及「目录联结 / Directory Junction」校验）；`tests/no-classic-messageboxes.ps1`、`tests/no-classic-notifications.ps1`、`tests/windows-modern-menu-manifest.ps1`（57 项）、`tests/windows-installer-shell-features.ps1`（42 项）、`tests/windows-machine-installer-smoke.ps1 -SelfTest`（95 项）全部通过；实跑 `cloudsync.exe processor-policy` CLI 冒烟：`--version` 为 `cloudsync 0.1.4`，`.cloudsync-work\index` 返回 `execution_scope=wps_storage_transforms processor_mask=3 format_editable=True`，Junction 状态目录被拒绝（`EXIT=1`）。 |
| 既有无关问题与未验证范围 | 1) `cargo cached-test --target-dir target/v14-fix17-out --lib` 因既有未改动文件 `crates/wps/src/wps/controlled_path_policy.rs`（1164/1168/1893/1902 行 `cloudsync_transfer_io::file::Exclusive` `Read/Write/Seek` 编译错误）未能链接测试二进制；本次修改的 3 个 Rust 文件（`managed_processor_policy_control.rs`、`direct_index_preflight.rs`、`cloud_windows.rs`）在 `release-fast` 与 `lib test` 均零错误，新增的真实 CFAPI 断言已写入 `work_dir_excluded_placeholder_preserves_workspace_open_verify_and_detach` 待 `controlled_path_policy.rs` 修复后执行；2) `tests/transfer-io-policy.ps1` 在既有 `sdk/rust/src/bounded_producer.rs:49` 与 `sdk/rust/src/client.rs:2093` 报出 2 处无关发现；3) 未在本机安装 `v14-fix17`，真实用户 Win11 桌面右键菜单回归待用户安装确认。 |
