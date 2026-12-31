# CloudSync 交接手册（2026-12-26）

**2026-12-31 并行收口更新（基线 `f238e83` 之上）**：已完成 OneDrive/Google Drive（含修复 Windows IOCP 临时上传 `os error 32` 与 Google Drive 空目录删除日志）、CloudSync Server/Direct/双本地/Restic 决策回环验收、Linux `cloudsync serve` 同步盘 WebUI + `/_cloudsync/sync/v1` API + `systemd` 示例、`PIPE=2` 与 Linux `io_uring` 加固以及 Windows 安装器/契约自检。仍待外部物理环境的项目：本机普通权限崩溃 `0xC0000409` 转储分析、干净 Windows 虚拟机全局安装/升级/卸载/降权启动、真实云账号与外部 SSH/FTP 服务、Linux 实机 `io_uring` / `systemd` 运行、签名 Resident Worker 打包及最终代码签名发行，另记录既有失败 `server_shared_companion_multiprocess::multiprocess_wps_memory_companion_no_durable_index_and_hold`（退出码 `81` `WpsMediaHold::Waiting`）。

最新 WPS 分块、真实 EXE 样本与公共上传进度见[故障复盘和接口说明](WPS-EXE-AND-SHARED-PROGRESS-V11-ZH.md)。分块的明确拒绝、未收到响应和提交待核对必须分别处理。

后续变更见[传输并行度、按需进度、父目录警告与按状态显示的菜单](TRANSFER-AND-EXPLORER-V9-ZH.md)。涉及并发、能力和验收范围时以后续记录为准。

**交互处理更新**　配套的 Windows 常驻进程通过[公共决策协议](desktop-ipc.md#shared-desktop-decisions)汇总本地缺失和文件冲突。默认在完整清点后再通知。其他驱动已接入的范围及尚未执行的测试统一看[驱动范围和待办](SYNC-ONE-CLICK-RECOVERY-ZH.md#驱动范围和待办)。下文旧版的自动保留冲突副本说明仍适用于独立命令行。

**后续修正**　出现 `remote-directory-delete-hold`、同步中断或本地文件消失时，按[处理按钮与批量确认](SYNC-ONE-CLICK-RECOVERY-ZH.md)处理。配套桌面仅在无法确定删除意图时合并提问。运行中明确观察到的删除按已启用的传播策略处理。通知使用现代交互式按钮和下拉选择，禁止经典气泡。其他项目可继续同步。版本、验证和维护约束见[本轮交接](MAINTAINER-HANDOFF-20261230-ZH.md)。

**2026-12-30 WPS 补记**　遇到上传进度已满、启动时提示未确认操作、Explorer 状态不更新或反复通知，先看[故障处理与验证范围](WPS-UPLOAD-RECOVERY-AND-EXPLORER-ZH.md)。保留原始索引与归档，先进行只读核对。下方各批次验收仅覆盖其对应版本。

[第 29 批十个工作包的合并记录与剩余验收](HANDOFF-W29-MERGE-ZH.md)

[Explorer 注册身份、图标读回及 A1 跨进程实机验收通过](windows-explorer-enabled-processor-glyphs-zh.md)。旧登记不自动迁移。四视图完整验收另行跟踪。

[A、D、F1、F2 已合入主线，查看测试结果和待验收项](HANDOFF-20261227-A-D-F1-F2-ZH.md)。

**最新进度**　[B2 已完成并合入主线](HANDOFF-20261227-B2-ZH.md)；[B3、C、G 已完成并合入主线](HANDOFF-20261227-B3-C-G-ZH.md)。其他工作包及原始分工见[暂停交接补记](HANDOFF-20261227-PAUSE-ZH.md)。

## 接手先读

截至 2026-12-26，产品基线为 [4e715c6](https://github.com/HSOS6Miyabi/CloudSync/commit/4e715c65f2907e4bc267a60f880e6fade8aa49cb)，已推送 GitHub `main`。从 `d0f739a` 到此版本共 78 个提交。后续文档提交不改变程序。项目许可证见 [MITNC-1.0](../LICENSE)。当前交付为 Windows x64 Debug 试用版，**尚未完成发行验收**。下文旧提交、旧安装包及 Release 命令保留作历史复现依据。

**2026-12-27 更新**　Windows x64 普通工作区的移除已通过中英文桌面和独立 CLI 验收。按需文件、Restic 和安装器仍需分别验证。不要结束用户进程、清空登录配置或删除锁文件来取得通过结果。

| 用户操作 | 应有行为 | 已有证据和缺口 |
| --- | --- | --- |
| 断开同步 | 停止当前同步，保留文件、索引和凭据，下次启动不自动重连。仍需手动连接。 | 中文桌面已验证暂停、断开、重连、恢复与目录替换拦截。断开不会主动下载全部云端文件。 |
| 保留本地文件并反注册 | 将占位文件还原成普通文件，解除 Cloud Filter 和资源管理器登记。遇到占用、身份不符或未决操作时停止。 | 真实 WPS 运行中分离、停止后独立反注册和重复反注册均通过。三份文件各 131385 字节，哈希一致。 |
| 移除工作区 | 停用同步任务和自启，保留退役记录、文件、索引、凭据和云端数据。符合条件的 WPS 工作区可选择把核实过的副本移至恢复目录。 | 首次连接失败相关的 29 项单元和 7 项 Windows 集成测试通过。取消和占用时保留原状已通过。空闲移除、同名重建和旧设置清理均已在普通工作区验证。 |
| 点击通知 | 只向发出通知且仍存活的工作区转发“查看活动”或“打开文件夹”。 | 运行中和 COM 独立激活共四次系统通知中心操作通过。使用独立测试程序，未操作真实同步目录。 |

### 2026-12-27 第二轮验收补记

- 桌面自动测试在临时工作区中模拟配置丢失、同步忙和移除失败。自 `050a8fe` 起，设置窗口标题带“自动测试，请勿操作”。本机中文 busy 测试确认窗口正常响应、移除被阻止、文件保留、索引未变，退出后对应临时注册表项已清理。
- WPS 连接测试文件名采用 16 位小写十六进制编号。自 `15ec89c` 起，桌面端的只读状态查询与 SDK 一致。17 项 Debug 路由检查通过。查询结果 0 表示该名称在所选目录中不存在，10 表示存在，11 表示冲突。其他退出码不能证明清理成功。
- WPS 离线恢复冲突、同名替换及单次漏报保护 3 项回环测试通过。使用 `tests/wps-restore-conflict.ps1` 复验。跨工作树共用 Cargo 输出目录曾导致旧库和新测试混用，复验脚本使用新目录并检查本轮实际编译记录。
- Native 普通传输的成功、无变化重跑、提交前拒绝和新目录双向进度已有回环测试。Windows 新下载暂存文件、局部修改、两端并发冲突及两项中断重试共 5 项通过。Managed Local 同内容不同文件身份的两种竞态已在受保护的 NTFS 临时目录通过。
- Direct 的 `--sync-local-updates --once` 仅支持 Windows Local。方向、冲突与移除、发布期间竞争和数据库提交失败 4 项验证通过。该模式不传播删除。S3 和 WebDAV 的新增同步不代表已有文件可双向更新。
- 全局安装与卸载中断恢复（B3）：`Initialize-MachineRegistration.ps1` 与 `register-shell-machine.ps1` 覆盖 `PREPARED`、`CLOSED_INTENT`（COM 与空 witness 清理前后）、Finalizer 残留全层级（Suffix 0 `LOCK_ONLY` 含待移除/双标记/待升级/半途文件提取崩溃、Suffix 1 `EMPTY_BASE`、Suffix 2 `EMPTY_PARENT`、Suffix 3 `ABSENT` + `MachineInstallV1`、Suffix 4 空 `Software\CloudSync` 父键）、持锁子进程异常终止（断电/强杀模拟）、`0.1.0` 同版维护修复及 `0.0.99 -> 0.1.0` 跨版接管与再次卸载。`tests/windows-machine-installer-smoke.ps1 -SelfTest` 91 项合成与 AST 自检通过；`review/hosted-b3-recovery-*` 首次推送触发 6 作业双代跨机核验与一次性 Windows x64 虚拟机 16 场景恢复矩阵（运行 `52092780305` 全部退出 0 并导出完整前后快照制品）。

### 取得代码与本地 Debug 构建

从 GitHub 新建工作目录。已有仓库可用独立 worktree，避免把旧试验修改带入验收。以下命令使用 PowerShell 7.4+、Rust MSVC x64、VS 2026 C++ 工具链、Windows SDK、CMake 和 WinApp CLI。需预备锁定的 Cargo 依赖和 Windows App SDK 资产。缺少缓存时先按项目依赖清单恢复，CMake 配置可能联网。96 为并行上限，内存不足时降低。

```powershell
$ErrorActionPreference = 'Stop'
git clone https://github.com/HSOS6Miyabi/CloudSync.git CloudSync-takeover
if ($LASTEXITCODE) { throw 'clone failed' }
Set-Location CloudSync-takeover
git merge-base --is-ancestor 4e715c65f2907e4bc267a60f880e6fade8aa49cb HEAD
if ($LASTEXITCODE) { throw 'missing handoff baseline' }
git status --short
# 先按本节下方账本约定选定本席位的独立构建目录。
if ([string]::IsNullOrWhiteSpace($env:CS_BUILD_ROOT) -or -not [IO.Path]::IsPathFullyQualified($env:CS_BUILD_ROOT)) { throw '请先设置本席位的绝对构建路径 CS_BUILD_ROOT' }
$out = [IO.Path]::GetFullPath($env:CS_BUILD_ROOT)
$env:CARGO_TARGET_DIR = "$out/rust"
$env:CARGO_PROFILE_DEV_OPT_LEVEL = '0'
cargo build --locked -j 96 -p cloudsync -p wps365-sdk --bin cloudsync --bin nwafu-captcha
if ($LASTEXITCODE) { throw 'cargo build failed' }
cmake -S windows -B "$out/gui" -G 'Visual Studio 18 2026' -A x64
if ($LASTEXITCODE) { throw 'configure failed' }
cmake --build "$out/gui" --config Debug --parallel 96 --target CloudSyncDesktop CloudSyncNotificationPayloadTest CloudSyncNotificationRoutingTest CloudSyncNotificationLiveTest
if ($LASTEXITCODE) { throw 'desktop build failed' }
```

这是默认功能的开发构建入口，未在空白机器完整重演。Rust 代理位于 `$out/rust/debug`，桌面程序位于 `$out/gui/Debug`。运行桌面工作区测试时应使用含同版代理、辅助程序及运行库的完整目录。单独生成的 GUI 文件不能代替整套程序。安装包依赖见下文“Windows 安装包依赖验收”。

### 隔离构建目录与收尾账本

- 每个席位先指定独立的绝对目录；按任务/席位命名，不要每次构建无记录地新增 GUID 目录。需要新隔离时记录原因。已有目录只有在源码提交、树和构建配置一致、责任人确认且目标锁空闲时才复用，不把不同工作树的验收编译混用。
- 每次启动前，在独立验收记录目录（不在待清理的 target 内）建立 `build-location.json`。记录责任人、源码提交与树、构建配置和命令、规范化源码/target/build/TEMP 路径及所在卷、开始时间；启动后立即补记进程 PID/创建时间，结束时补记自然退出码/时间、冻结产物和验收记录的绝对路径、SHA-256、大小。尚未自然结束的构建不得标记为可清理。
- 交付件、冻结的验收程序和原始记录单独保存。收尾时逐项检查旧 target／临时文件是否还有进程、控制器、其他席位或验收依赖；只删除已确认可再生、明确列出的中间文件，不用通配符或强制递归删除，不移动或删除正式产物和用户文件。
- 退役 worktree 先核对 Git 干净状态（包括未跟踪和忽略文件）、无活跃引用及 HEAD 仍由主线或明确保留的分支引用；只用正常 `git worktree remove -- <绝对路径>` 移除已确认不用的物理副本，不强制、不删分支。未合并但有保留引用的候选仍是归档候选，不记成已合并。
- 账本最后记录清理的具体路径、文件数、逻辑字节数及同一卷清理前后实际空闲字节变化；有其他并行写入或清理时两者不等，不把卷净变化全部算到本批。

### 首轮验收顺序

1. 在隔离的 Windows 交互桌面，将 `$app` 设为配套程序目录。每项单独检查退出码。保留脚本打印的 Evidence 路径。CLI 返回 77 代表被占用或跳过，不能记为成功。
2. 先完成以下三项。通过条件包括原文件和索引内容不变、退役状态明确、旧配置无法重连、同名新工作区使用独立标识。若失败，记录提交、系统版本、命令、退出码和脱敏日志。
3. 再验证下文的 WPS 分离和通知按钮。真实 WPS 使用独立测试目录，保存登录配置，禁止把凭据、会话或用户索引提交到仓库。已保存 WPS 存储的连接检查采用只读路径，不能据此判定上传、回收或还原成功。

```powershell
pwsh -NoProfile -File tests/workspace-retire-idle.ps1 -Cli "$app/cloudsync.exe"
pwsh -NoProfile -File tests/workspace-retire-idle.ps1 -Cli "$app/cloudsync.exe" -VerifyUnstarted
pwsh -NoProfile -File tests/workspace-retire-desktop.ps1 -Executable "$app/CloudSyncDesktop.exe" -Expected idle -Language zh-CN
```

### 修改入口与交付边界

- 桌面动作与启动分派从 [windows/main.cpp](../windows/main.cpp) 查起。工作区登记、目录身份和退役逻辑见 [src/workspaces.rs](../src/workspaces.rs)。命令入口见 [src/main.rs](../src/main.rs)。Windows 分离流程见 [src/cloud_windows.rs](../src/cloud_windows.rs)，系统反注册调用见 [native/cloud.cpp](../native/cloud.cpp)。通知见 [desktop_notifications.h](../windows/desktop_notifications.h)。
- 本次桌面 Debug 重编后通过隔离 `--smoke-test`。其余打包组件沿用上一轮 `8c7b278` 的输入。安装器编译完成，SHA-256 为 `BBD4C191F0784B51EF0A52D56EE45BE51338B975C22281DD79AEB79B998ECB42`。未签名，未在真实机器安装、升级或卸载。旧版安装包的成员核对结果仅适用于旧版。
- 原开发机主目录还有 7 个已跟踪文件的本地修改和 69 个未跟踪文件，含实验代码、文档、证据文件和临时锁。它们未进入上述产品基线。接手时逐项对照主线审查，分支验证后再合并，不要整目录覆盖或执行 `git clean`。
- 空闲移除之后，优先完成真实 WPS 长期续期与跨设备恢复、回收和还原，以及干净机器安装升级卸载。资源管理器、缩略图、协议和签名工作按文末待办推进。

## 工作区生命周期和按需文件

- “断开”记录手动断开意图，保留文件、索引和凭据。下次启动不自动连接。用户发起连接并成功启动代理后解除这个限制。停止期间禁止重连和分离并发排队。
- 桌面端启动连接前会运行只读命令 `workspace-check-reconnect --profile <内部标识> --root <同步目录> --state <索引目录>`。目录核对失败时不会执行本次启动的设置保存、外部索引创建或旧停止指令清理。请配套更新桌面与代理。代理正式登记时在登记锁内再次检查，命令行直接连接也受保护。
- 普通工作区允许移动原有目录，只要同步根和索引的文件系统身份都保持不变。原路径下新建空文件夹、仅复用原索引或仅复用原同步根会被拒绝。请恢复原目录，或选择与旧目录互不重叠的全新目录对。单独移动原索引时应保留原文件系统身份。跨卷复制不会保留目录身份。此检查不会自动迁移索引，也不代替各存储后端的绑定检查。
- 状态查询和重连可能同时访问工作区登记文件。遇到登记锁竞争时单次最多等待约两秒，其他错误直接返回。工作区实际运行锁依旧拒绝第二个代理。桌面端若无法清除遗留的停止或分离指令则中止启动，避免重连后意外执行旧请求。
- “暂停”在代理确认后生效，断开和重连保留暂停标记。暂停时收到的手动刷新请求保留至允许同步的下一轮。普通双向目录、WPS、Restic 备份和挂载均在开始处理时接收请求，不在上一轮结束时删除后来到达的请求。桌面重连只清理旧的停止和分离信号。刷新是合并同类请求的唤醒标记，不代表已传输成功。暂停时是否允许新的按需下载仍由对应策略决定。
- 可用 `cargo test --locked --test direct_pause_status --test ordinary_pause_reconnect --test restic_pause_reconnect --test wps_mock pause -- --test-threads=1` 复查。WPS 使用本机回环服务，Restic 使用新建本地仓库。Windows 桌面验收脚本的 busy 和 idle 两种模式均在移除前执行一次暂停、断开、重连和恢复，并比对服务器收到的内容。
- Restic 在已挂载工作区暂停重连时会延后仓库恢复。首次挂载中断且已有刷新或发布记录时，也会保留恢复状态。在等待恢复期间发出的分离请求会被明确拒绝，不会等恢复完成后自行分离。请先恢复同步，确认完成后再分离。分离成功后旧仓库绑定、对应的证书信任标记和延期下载标记在同一个本地事务中清除。此操作保留原始存储配置和仓库快照。
- Windows 验收可在私有 NTFS 临时目录下设置 `CLOUDSYNC_CFAPI_TEST=1`、`CLOUDSYNC_USN_ACCESS=off`，运行 `cargo test --locked --test restic_pause_reconnect mounted_pause_reconnect_then_detach_preserves_original_and_offline_edit -- --ignored --exact --nocapture --test-threads=1`。测试保留合成仓库和目录。若中途失败，先核实注册状态，切勿直接删除仍挂载的测试目录。
- “保留本地文件并断开”先下载和还原占位文件。分离回执、代理退出状态和管道读取均正常后，桌面端才清除登记。遇到无法核实的 Cloud Filter 根、Explorer 登记或替换目录时保留现场。
- 首次连接可能已写入工作区登记，但在创建两处 instance.lock 前失败。此时先完成反注册，再选择保留本地文件移除。没有任何实例锁时，必须核实同步根无 Cloud Filter 和资源管理器登记，文件树均为普通文件。外部索引须为空，保留工作目录须不存在或为空。内部索引只允许原有的有效 .cloudsync-index-v1 标记，不能有其他工作元数据。Direct 仅在成功打开后才登记，不能按未启动工作区处理。
- 仅剩一把锁、两把锁缺失但存在数据库或日志、标记异常时，保留原登记和文件。不要手动删除锁或索引。上述例外只用于保留文件的移除、无须下载的 WPS 分离及卸载前检查，不授权移动文件到本地恢复目录。工作区退役仍需通过全机空闲检查。
- 在独立 Windows 环境运行 `pwsh -NoProfile -File tests/workspace-retire-idle.ps1 -Cli <cloudsync.exe 路径> -VerifyUnstarted` 可验证原生首次连接缺少令牌、反注册、保留文件移除和拒绝旧配置重连。退出码 77 表示进程占用，脚本会核对登记和本地文件未变，不能计为成功退役。

- 桌面单独启动反注册命令时，先核对工作区名称、同步类型、同步根及索引的实际目录身份。WPS 和 Restic 还要核对传入索引路径。命中其他工作区的目录或索引时拒绝操作，即使请求的名称没有登记。无桌面配置参数的独立 CLI 保持原有行为。
- Windows 实测 `desktop_wps_detach_preflights_profile_and_index_before_hydration` 使用真实 Cloud Filter 和回环 WPS。错误索引、其他工作区名和错误同步类型没有下载文件。模拟传输截断后保留原登记，改写本地未同步文件，再用新进程成功分离并重试，下载文件与本地编辑内容均正确。
- WPS 运行中分离、独立反注册和移除工作区都会核对索引中的回收、还原及云端删除记录。发现未决操作、重复对象、还原记录与原基线不符或日志结构异常时，保留原登记并停止操作。请保留索引和文件，不要手动删除日志来绕过检查。尚未创建索引数据库且无残留日志的工作区可以继续移除。
- WPS 独立分离在第一次需要下载时，以只读方式核对原索引的账号、同步范围及转换设置。核对成功之前，临时登录不会改写已保存会话。全部内容已在本地时无需联网下载。工作区退役后的保留文件流程仍要求验证原配置。
- 读取 WPS 占位文件时，每段数据请求前后均核对文件 ID、组、版本、长度及已有校验值。这会增加元数据请求。若远端在同步前更新，即使文件长度相同，旧占位文件也可能暂时无法读取。应恢复原账号与原同步范围，先同步更新占位文件，再打开或分离。此检查不等于云端原子版本锁定。
- 保留文件移除会保留原目录、索引、加密配置和已退役记录，不删除远端内容。原内部标识继续保留，旧快捷方式和通知不能指向新工作区。新移除流程使用跨进程保护。中断后可从工作区选择器手动复核。仅当保护已释放、后台明确返回 active 且标记精确匹配时解除停用。旧标记、状态不明或仍有子进程时不会自动解除。
- 在工作区选择器或设置页使用“创建新工作区”或“继续设置”时，可以输入已移除工作区的原显示名称。仅适用于普通命名工作区，默认标识 default 不参与。系统逐一核对原配置及同名后续配置的移除标记和后台退役状态，存在未完成、仍在使用或无法核实的配置时拒绝复用。成功后，新工作区仅保存显示名称，使用新内部标识，必须单独设置同步目录、索引和存储。新工作区不会继承旧配置的凭据。命令行、通知路由和快捷方式继续使用内部标识。尚未完成向导时应在列表中打开已创建的工作区，不能重复创建。
- 工作区选择器底部的“已移除工作区的设置”可单独清除旧命名工作区的连接参数、存储配置路径、向导记录和通知等偏好。选择对应名称和内部 ID 后需确认，默认取消。该操作不可撤销。它不删除登录凭据、存储配置文件、索引、目录绑定、云端文件或本地文件，不复用内部标识。默认工作区、受管理的手动配置、后台无法确认已退役或仍有待处理登记的配置不得清理。清理按已知设置名逐项执行。中断后可能只完成部分操作，可重新打开选择器重试。
- 桌面 WPS 验收命令按 CMake Debug 配置启用，支持使用 /MD 的无优化构建。Release 收到 `--wps-probe-folder` 或任一构建收到格式不正确的 WPS 诊断参数时，退出码为 64，不进入向导或自动连接。Debug 的有效探针若查不到配置返回 65，代理回执不完整返回 66。用 `tests/wps-desktop-probe-routing.ps1 -Executable <程序路径> -Configuration Debug` 或 Release 检查命令路由，无需登录。
- 使用 `tests/wps-desktop-placeholder-live.ps1 -Executable <Debug桌面程序> -Profile <已有配置> -Folder <专用空文件夹名>` 执行真实验收。脚本会向该文件夹上传一份随机文件，由代理核对后删除该文件。测试记录保留在输出的 Evidence 目录中。
- Debug 桌面命令 `--profile <已有配置> --wps-probe-folder CloudSync-Acceptance-<32位十六进制> sync-placeholder` 仅适用于专用空目录。测试 A 上传随机内容，B 必须创建匹配该版本且本地数据为零字节的占位文件。B 对同一远端版本执行重叠、跨 4 KiB 和 64 KiB 边界以及文件末尾的签名分段读取，确认占位文件仍未下载。B 在运行中分离并核对普通文件字节。C 再创建同版本零驻留占位文件，释放同步实例后，在同一进程中从原索引独立分离，随后重复分离。两次均检查登记已解除、文件树已恢复为普通文件且内容完全一致。A 重开后核验远端身份与内容再清理。使用独立的 TEMP 和 TMP，保留现场以免自动删除尚未注销的同步根。失败后先检查阶段和注册状态，不要对非空目录重复操作。

### WPS 普通同步的云端单文件删除

- 这是远端删除开启时由本地文件消失触发的同步操作。新建桌面配置默认关闭双向删除，旧配置省略布尔字段时相应方向默认开启。断开连接、反注册、保留文件移除工作区均不触发这一操作。
- 删除前重新核对原始父目录、对象、版本及本地缺失状态。每个索引只允许一条待核实的删除记录，先持久化，再提交一次。确认原对象及同名对象均不存在且本地仍缺失后，在同一事务中清除基线和记录。
- 遇到请求结果不明、服务端仍列出对象、同名替换、本地恢复或结算失败，后续同步和重启都不会自动重发。未决期间保留相关基线，推迟其他远端删除，独立文件仍可上传。请核对两端文件和原版本，勿手动删除索引或待核实记录。若原对象一直存在，当前没有自动解除途径。
- 旧接口没有服务端条件删除保证，最后一次核对到提交之间仍有竞争窗口。该机制不提供回收站恢复保证，独立 Rust SDK 的 Syncer 使用单独的索引和删除日志。

### Windows 目录改名保护

- WPS 保存登录后的专用验证流程在操作期间持有原同步根、工作目录、索引及其祖先目录，并保护两个实例锁的文件名。选中目录和归档目录也使用相同的目录打开方式。这里只验证普通 NTFS 目录，不能据此判断 Cloud Filter 占位文件可用性。
- Direct 本地存储的新文件发布和按原文件身份删除会保留父目录句柄。Windows 仅请求读取属性时不能阻止改名，因此目录还需列目录权限，锁文件还需读取数据权限。允许共享读写以支持目录内的文件发布，不共享删除。任一路径权限不足时停止操作。
- 用 `cargo test --locked --lib -- saved_seed_only direct_gap_native::held_directory remote_store::direct_local workspaces:: --test-threads=1` 复查。测试仅使用临时文件，覆盖持有期间改名、释放后改名、子文件发布及同内容替换。需要单独环境的回收测试仍默认忽略。

### 独立 Rust SDK 的同步删除

- 每个状态目录仅允许一个同步实例。索引同时绑定规范化路径和目录身份（Windows 卷序列号和文件 ID，Unix 设备号和 inode）。已有索引的根目录缺失或身份变化时停止同步，请恢复原目录。Windows 还会在实例存活期间禁止共享删除。
- 旧索引首次升级必须使用原目录。有同步基线但没有目录身份记录时，至少要有一个原路径的文件或目录仍与原类型一致。此检查可以拦截空目录替换，无法证明部分同名内容属于原目录。文件系统在目录删除后也可能复用 ID。
- 删除前检查完整父目录、对象、版本和本地缺失状态。删除文件夹前还需确认未过滤列表为空，避免递归删除隐藏项。提交前记录意图，失败和重启后只核对结果，原对象或同名替换仍在时不重发。服务端不支持原子条件删除，最后一次检查到提交之间仍存在竞争窗口。
- 使用 `cargo test --locked --features owned-wps-loopback-fixture --test wps_mock sdk_syncer_ -- --test-threads=1` 复查 503、重启、同名替换、结算回滚、隐藏项、索引占用、原目录丢失、同路径替换及旧索引升级。测试只访问本地回环服务。

### Windows 本地回收站与 WPS 索引联合测试

在非管理员 Windows 桌面、当前用户主目录位于本地 NTFS 卷时运行。以下第一条命令只跑常规测试。第二条命令输出测试二进制的位置，第三条需显式传入该位置。最后一步在新的私有目录创建合成文件、备份及持久化操作记录，向 Windows 回收站提交一次并还原一次，不读取现有工作区。不要把带测试特性的二进制打入发布包。

```powershell
cargo test --locked --features owned-wps-recycle-fixture --lib recycle
cargo test --locked --features owned-wps-recycle-fixture --lib --no-run
pwsh -NoProfile -File tests/wps-local-recycle-round-trip.ps1 -TestBinary <上一步输出的测试程序路径>
```

- 本机使用真实 Windows Shell 和合成 WPS 文件版本，回收后重开 SQLite 索引，再用本次操作返回的 Shell 项标识还原。核对原句柄、卷号、完整文件标识、内容和备份。拒绝用变化后的模拟版本确认还原，再用原版本记录审计结果。重开后原基线与保护记录仍保留。
- 发生超时或结果不明时保留测试现场，不能从记录摘要推导还原目标，也不自动重放。该测试不涉及云端回收站或进程重启后还原。正式版仍不启用 WPS 的显式回收和恢复选项。

### 真实同步引擎删除与工作区移除验收

- Debug 探针先将 A 端随机测试文件移至隔离备份位置，再以仅允许远端文件删除的配置重开 A。计划必须只有该文件的删除操作，且组、父目录、名称、对象和版本匹配。确认提交后基线及待核实记录均为空，以关闭删除的配置再次重开同步，并从云端回读空目录。
- 实测 sync-placeholder 和 sync-revision 均通过，前者分离后 B 端内容与 A 端备份 SHA-256 一致，后者确认同一文件 ID 版本递增后再删除。仅覆盖同机两套工作区及常规删除成功路径。超时、重启和结算失败由隔离回环覆盖。
- 新建桌面工作区、独立反注册及 WPS 选择恢复目录时，会将目标和已有上级目录的文件系统身份与其他工作区的同步根和索引进行比对。原目录改名后，其他配置不能接管该目录或它的子目录。此检查仍依赖同卷保留目录身份，无法识别复制到新目录的数据。
- 执行 `pwsh -NoProfile -File tests/workspace-retire-idle.ps1 -Cli <cloudsync.exe 路径> -VerifyRenameOnly`，可单独验证 Direct 预检。在隔离环境同步后改名，分别尝试接管原同步根的子目录和在原索引中初始化新索引，核验拒绝原因和原文件哈希。此模式不执行移除。
- 在 PowerShell 7.4+ 运行 `pwsh -NoProfile -File tests/workspace-retire-idle.ps1 -Cli <cloudsync.exe 路径>`。脚本使用独立本地 Direct 目录，保留测试现场。退出 77 表示机器繁忙且登记及文件核验未变，本机已观察到此结果。只有退出 0 才表示完成 CLI 退役和拒绝重连验收，不能据此认定桌面界面已通过。

### 桌面移除确认框验收

2026-12-27 本机 x64 使用桌面源码 `2cd952b`（对应主线 `d91305e` 的桌面和脚本）与 `764304e` 代理。zh-CN 和 en-US 分别执行 busy、idle、reuse、cleanup，共 8 次。应用和外层脚本均退出 0，测试前后程序摘要一致。独立 CLI 的 idle、VerifyUnstarted、VerifyRenameOnly 也均退出 0。前两项分别确认普通工作区和首次连接失败后保留文件移除、拒绝旧配置重连。原机记录在 `CloudSync-resume-20261226/wave27-b2-evidence-2cd952b` 的 matrix.md、paired-artifacts.json 和 cli-*.log。未在该矩阵中运行真实 WPS 账户、Restic 挂载或 ARM64。

在 Windows 上使用 PowerShell 7.4 或更新版本运行，桌面程序与配套代理需位于同一目录。测试使用独立临时配置，连接本机临时服务器后断开，在未同步文件存在时先取消，再次点击移除并确认。日志保留在脚本输出的 Evidence 目录。

```powershell
pwsh -NoProfile -File tests/workspace-retire-desktop.ps1 -Executable <CloudSyncDesktop.exe路径> -Expected cleanup -Language en-US
pwsh -NoProfile -File tests/workspace-retire-desktop.ps1 -Executable <CloudSyncDesktop.exe路径> -Expected reuse -Language zh-CN
pwsh -NoProfile -File tests/workspace-retire-desktop.ps1 -Executable <CloudSyncDesktop.exe路径> -Expected busy -Language zh-CN
pwsh -NoProfile -File tests/workspace-retire-desktop.ps1 -Executable <CloudSyncDesktop.exe路径> -Expected idle -Language en-US
```

- cleanup 使用临时注册表中的已退役存档和同名新配置，打开选择器，先取消、再确认清除旧设置。检查原存储配置文件仍存在，同名新配置未变化，两个内部标识的后台状态保持不变。
- reuse 在临时注册表和独立本地目录内构造已移除的工作区存档，由配套 CLI 判定状态，在同一测试进程中预留新标识并走桌面首次启动路径。检查向导欢迎页已实际显示、旧设置没有转移、列表选择和隐藏窗口寻址使用新标识。该用例不执行移除，也不操作真实工作区。
- busy 和 idle 都从全机空闲开始，串行执行。busy 在向导内启动专用回环服务，核对其进程在确认移除时仍然存活，并确认该服务在结束时退出。idle 在确认前关闭专用服务。还会验证受阻工作区的名称不可复用。两次操作后均核对未同步文件内容、索引数据库原始字节、工作区活动状态及无待处理和退役标记。
- idle 要求无阻塞进程，确认后必须收到退役结果，界面和代理均报告已退役，未同步文件和索引数据库内容不变，并在测试注册表中用相同显示名称创建独立标识，拒绝重复创建。已接入 Windows x64 和 ARM64 的 desktop CI 任务，本地 x64 已通过。隔离测试不会启动外部工作区选择器，真实重新启动与旧名称拒绝重连另行验收。
- 测试使用普通本机回环工作区，按需文件下载和反注册由其他测试覆盖。不要通过终止现有进程或跳过进程检查改变结果。

### 7ecd22c 及回归测试

- 实测 Windows Cloud Filter 离线拒绝分离、在线下载并反注册、重试分离、拒绝对子目录误操作。Explorer 原登记已核实存在，分离后其对应注册项消失。WinRT 在本机返回全零 ProviderId 时，必须同时满足 SID 映射、根 ID、目录路径、原始注册上下文和 Cloud Filter 文件身份检查。自定义状态写入仍要求完整提供程序 GUID。
- 真实 WPS 按需文件分离已通过。使用启用 _DEBUG 的测试桌面程序和与安装包相同的 Rust 代理，单独的 /MD 便携桌面程序不提供该测试命令。未证实真实 WPS 云端回收站原件还原或跨设备行为。
- Windows 下运行 WPS 回环上传回归需在独立临时目录设定 CLOUDSYNC_CFAPI_TEST=1，并执行 `cargo test --locked --features owned-wps-loopback-fixture --test wps_cloud_files --test wps_mock`。该特性只用于测试，不可用于安装包。普通配置指向本机模拟地址不能授权写对象。两组分别通过 21 和 47 项，包含 8 项启用真实 Cloud Filter 的测试。需要单独会话文件的旧测试未运行。新版 Debug 探针已通过真实 WPS 分段读取，131385 字节的 A、B 副本经独立 SHA-256 比对一致，远端测试目录复查为空。
- Windows 工作区模块 11 项通过。隔离测试在分离登记后分别持有同步目录锁和索引锁，两次移除均失败且原记录逐字节不变。释放后通过真实文件树检查并退役，本地文件和索引保留。此测试单独验证文件系统与登记阶段，不覆盖全机进程检查。
- 新版桌面查询进程在本机保留专用版本化管道。移除检查使用 Windows 返回的服务端 PID 与进程快照逐项比对。只放行已核实的查询进程。旧版、同步代理、挂载助手和无法核实的进程均继续阻止移除。当前窗口仍需先结束自身 IPC，卸载检查保持不变。IPC 查询挂载状态不再刷新 state.json，挂载、卸载和 CLI 状态命令仍刷新它。
- 工作区、IPC 和挂载状态共 17 项测试通过。真实查询进程连续 12 次核验成功，退出后以及同名管道由其他进程持有时均拒绝。设置 CS_EXPECT_RETIRE_CENSUS=busy 运行 workspace_ipc_retirement 中的 query_role_is_bound 测试，已验证旧版进程并存时始终阻止移除。后续空闲移除记录见上节。

### 独立 WPS 分离和按用户卸载

- 独立 WPS 分离在检查操作日志前独占同步根和索引的 instance.lock，直到占位文件还原和反注册完成。确认是 CloudSync 注册的精确同步根时，允许根目录具备 Cloud Filter 的重解析属性。索引和内部工作目录仍须为普通目录。任意一把锁正被占用或仅缺一把时，保留登记。
- 登记早于第一次同步启动。若两把锁都还没创建，仅在 Windows 和 Explorer 确认无登记、整棵目录均为普通文件时允许完成已分离状态核实，不会为此创建锁或开始下载。未决恢复、云端删除、回收日志仍会阻止清理。
- 按用户卸载在变动首个云工作区前逐项检查主进程、辅助进程、工作区和索引锁、绑定目录身份、WPS 日志和待恢复状态。遇到未完成的退役恢复时不能自动清除云登记。预检还会逐个核对占位文件身份和 Windows 报告的本地可用状态，尝试独占打开已驻留的占位文件，随后立即关闭。请先关闭占用文件的应用并确认有写入权限。存在仍须下载的文件时，先重新连接对应工作区并将全部内容保留在本地，然后重试。此检查不下载数据、不改变固定状态、不还原占位文件。通过预检后仍逐项分离，后续操作失败不能自动撤销之前已完成的反注册。整机安装使用单独的卸载流程。
- 设置 CLOUDSYNC_CFAPI_TEST=1 和 CLOUDSYNC_USN_ACCESS=off，在私有 NTFS 临时目录运行 `cargo test --locked --lib --test wps_cloud_files -- workspaces:: detach --nocapture --test-threads=1`。其中卸载预检使用临时登记目录，不会启动系统卸载程序。双工作区用例在独立进程使用回环 WPS 和真实 Cloud Filter，验证两个已注册同步根中，后一工作区含在线文件或已下载的文件被打开时两份登记均不改变。补齐文件并解除占用后可重新执行预检和分离。

### 分离请求的占用保护

- Windows 桌面发出分离请求后，运行中的 WPS、原生和 Restic 代理必须先成功移除索引里的 detach.request 普通文件。遇到共享冲突时每隔 25 毫秒重试，最多重试 10 次。请求已取消时不分离，持续占用或目录冒充文件时返回失败，保留登记。桌面重连会先清除旧标记，清除失败则拒绝启动。独立 CLI 重新启动前须核实残留的分离请求，仍存在的有效请求会被处理。
- 在隔离 NTFS 临时目录设置 CLOUDSYNC_CFAPI_TEST=1 和 CLOUDSYNC_USN_ACCESS=off 后，运行 `cargo test --locked --test wps_cloud_files detach -- --test-threads=1`。回环 WPS 配合真实 Windows Cloud Filter 检查拒绝删除共享时未下载占位文件、未反注册，解除占用并撤销旧请求后新请求能成功保留文件并分离。

### 移除前检查和暂停恢复

- 用户确认移除时，桌面端先取得独占保护，在后台检查进程占用和工作区活动状态。检查结束后重新核对选中的工作区、同步路径、索引、存储配置及按需登记。已知占用时不写入待处理标记。实际变更前仍保留 IPC 停止确认、登记复核和代理侧锁定检查。
- Direct 本地回归覆盖暂停期间产生本地文件和手动请求、正常断开、重用索引重连、继续暂停、恢复后传输以及第二次暂停和恢复。WebDAV 回归检查拒绝不安全删除并保持基线。

## Windows 安装包依赖验收

Windows 本地 Debug 出包时，CMake 配置需指定 `-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreadedDLL`，构建仍使用 `--config Debug`。打包和验收时均检查应用组件的直接导入表，拒绝依赖开发机专用 Debug 运行库的程序。

打包前须在隔离源码目录按 tools/wps-email-login/package-lock.json 准备完整运行时依赖。仅解开 Git 归档可能只有 playwright-core。构建脚本会在调用 Inno 前执行 windows/installer/Assert-WpsRuntime.ps1，包含本机库 PE 架构检查。完成打包后用 tests/verify-machine-package-inputs.ps1 核对锁文件、已安装模块版本、目标架构 ONNX 文件和 Inno 编译输入。本机已验证缺件样本被拒绝，补齐后 721 项输入与前版相比仅 cloudsync.exe 哈希发生变化。此检查不代替安装测试。

## 桌面通知与许可证

- 项目与 WPS Rust SDK 使用 [MITNC-1.0](../LICENSE)。单独声明许可的组件沿用各自条款。Windows 安装包在安装目录写入 LICENSE。
- Windows 交互通知提供“查看活动”和“打开文件夹”。前者展开当前工作区的诊断与活动日志，后者打开同步目录。通知只路由到发出提醒且仍在运行的工作区。退出时请求清理本次通知。
- 保留每个工作区原有的通知开关。同步完成提醒静音，每分钟至多一次。每个工作区按通知显示的标题和正文独立去重，30 秒内记录最近 64 条不同警告。交替出现的相同警告也会被抑制，重复事件不会延长等待时间。系统禁用应用通知时尊重该设置，现代接口不可用时回退托盘提醒。
- 系统以独立进程激活通知时，在工作区选择、自动连接和单实例转发之前通过 Windows App SDK 取得操作参数。只将活动或目录操作转交仍持有对应随机标识的窗口。原窗口已关闭则不打开其他工作区。实现依据见 [Windows App SDK 激活示例](https://learn.microsoft.com/en-us/windows/apps/develop/notifications/app-notifications/app-notifications-quickstart) 和 [未打包应用的激活开关](https://github.com/microsoft/WindowsAppSDK/blob/main/dev/AppNotifications/AppNotificationUtility.h)。
- 可单独构建 CloudSyncNotificationPayloadTest、CloudSyncNotificationRoutingTest 和 CloudSyncNotificationLiveTest。前两个测试已通过，覆盖中英文 XML、跨进程向两个隐藏窗口传递按钮、错误动作、低 32 位相同的标识以及窗口退出后同名新窗口拒绝接收旧通知。桌面 --smoke-test 使用隔离配置检查活动按钮和错误目标拒绝，不发送系统通知。
- CloudSyncNotificationLiveTest --live 只注册独立测试程序，发送一条合成的静音通知，从系统历史的 XML 读取两个按钮的标签、激活类型和参数。通过应用自己的分发函数验证两条消息到达对应测试窗口，然后移除测试组和注册。本机已通过。--click 和 --click-folder 分别需要在 30 秒内点击“查看活动”和“打开文件夹”。在 Windows 11 本机通知中心已实测两个按钮，运行中回调与独立进程转发共四项通过。独立激活时实测 COM 在激活开关后追加 -Embedding，桌面程序兼容这两种启动形式，拒绝额外参数。
- 在空闲的交互桌面执行 `pwsh -NoProfile -File tests/notification-center-live.ps1 -Executable <CloudSyncNotificationLiveTest.exe 路径>`，再追加 `-Relay` 重跑。脚本通过系统通知中心操作带随机测试标识的按钮。后者先撤销测试进程的监听，同时要求收到新进程回执和原窗口的正确消息。两种测试均使用独立测试程序，不会打开实际工作区或触发同步。

## 2026-12-26 增量验收

本节记录本地集成至 80b8d37 及随后双工作区验证的状态。下方 f7bb 表格保留为旧试用包的历史记录。

- 真实 WPS 已通过保存的桌面配置完成登录检查、空间列表、指定空子目录直传、提交身份确认、独立下载比对、删除和再次确认目录为空。检查过关闭和开启秒传两种配置。重复的 256 KiB 文件走普通直传。使用两个同内容、不同名称的 5 MiB 文件，首份回读后等待 8 秒，服务端实际命中秒传。两份均验证身份、回读和清理。
- WPS 保存卡片和主向导第 5 步只验证登录和空间列表。写测要求明确选中一个非根文件夹。KS3 仅接受签名直传中已验证的两种额外指令。若文件详情没有删除标志，须取得完整列表并匹配存活行、文件身份、目录、名称、版本、长度及哈希。
- 同一台 Windows 设备上的两个独立普通文件工作区通过真实 WPS 完成首传、第二工作区下载、原工作区重开且无重复发布。第二工作区修改内容后，第一个工作区重新打开并拉取更新，文件 ID 不变且版本递增。核对两个版本的字节、ID 和版本后清理测试文件，并确认空目录。此验证没有启用占位符、自动续期或删除传播。
- Windows 自有临时文件的回收及原件还原测试已通过。测试使用回收操作返回的 PIDL，核实还原后的卷、文件 ID、字节和备份。此测试未启用生产删除传播，也未证明 WPS 云端原件还原。
- Direct 在归档和发布两个阶段退出子进程后均可重新打开并保持待核对状态。反向发布仍需单独启用和验收。
- SDK 库测试 110 通过、2 忽略。WPS 合成回环 47 通过，默认配置 20 通过，独立目录路由测试 6 通过。以上分批验证，未执行签名发行。

## 历史版本与交付边界（f7bb8e6）

- 本次整合的产品源码：`f7bb8e6a2363ddea9efde9fb452c22ffab77c172`（同源 Windows x64 试用安装包）。
- Java SDK：`41852f7745dde8cf993be29b3faa52b19bc531df`，合入提交 `05e245602b03136abbcc6da43de56b3b9bea0b74`。Java 两项独立测试通过；合并后的整树尚未重新出包。
- 主工作目录保留了此前未提交变更；未审定候选没有被批量加入主线。
- 试用包版本 `0.1.0`，249,591,738 字节，SHA-256 `A2A66BBB93A82D58A7ABC1EA7623EE460F8082333EC101436706A3B8275A7FF6`。未签名、未用于实际全局安装验收，也不含可选 Resident Worker 和 sparse MSIX。

## 历史验收记录（以文首增量为准）

| 验收 | 结果及范围 |
|---|---|
| Rust Release CLI2、WinUI GUI7 | 同一 f7bb Git 树完成构建，两阶段均退出 0 |
| CLI 解析测试 | 3/3：版本、capabilities、WPS help |
| Inno 全局安装包 | 编译退出 0，720/720 编译输入唯一、完整；非安装生命周期验收 |
| 标准协议 | SFTP、严格 WebDAV H2 Direct、S3 最终新版合成回环 3/3；非真实云账户 |
| 普通同步 | 14 次真实 CLI（12 正向、2 预期拒绝），Direct 单向上传和重连、退役隔离、普通 Local 双向初始与重连；非 CF 注册/真实 WPS |
| 最终 GUI | 12/12，含首次向导、宽窄屏、四个工作区路径保护、独立 WPS 向导，三个 Desktop/IPC 组自然退出 0；未使用真实 WPS 账户 |
| Server 数据完整性 | R4 特定 3/3 及补充 4/4 合成测试通过（SQLite 历史、上传失败恢复、共享刷新、恢复边界） |
| Java SDK | 已独立测试可选秒传和 NIO 缓冲区优化；保留旧 API/默认配置/会话契约 |

## 历史 Release 构建入口

- 同步引擎、IPC、HTTP Server、索引：`src/`、`native/`、根目录 `Cargo.toml`。
- 桌面及 Explorer：`windows/CMakeLists.txt`、`windows/main.cpp`、`windows/setup_wizard.h`、`native/shell.cpp`。
- 全局安装器：`windows/installer/CloudSyncMachine.iss` 及 `windows/installer/build.ps1`。现行 M1 设计采用 Program Files、管理员 UAC、不迁移旧用户、不强制关闭/重启 Explorer。旧 per-user 说明不可作为现行规范。
- WPS SDK 位于 `sdk/rust/` 和 `sdk/java/`。Java 已测试构建使用 JDK 17 或以上；Rust 针对 MSVC x64。
- 构建优先使用独立的新目标目录、经验证的缓存和锁文件；不覆盖当前产物或未知测试根。

正式交付的 Linux/macOS/Windows agent 应显式启用 `cloudsync/webdav-http3`，并在编译步骤设置 `--cfg reqwest_unstable`；这不改变 H2 运行时默认值或 SDK 默认特性。正常 `windows/installer/build.ps1` 只接受已有的准确 `AgentPath`，在创建包暂存目录前核实其只读 `transport-capabilities` 中 H2、H3 和自定义 CA 均为 true，不会自动替换或重编 agent。该能力门禁只是编译功能证明，不能替代真实 HTTP/3 回环验收。

在经确认的干净源码树、已配置 Visual Studio/MSVC x64、Windows SDK、WinApp SDK 及离线依赖的 PowerShell 环境中运行（以下是后续复现命令，不是对当前合并树的重新构建凭证）。先确认构建工具、依赖以及源码目录下的 `windows/.winapp`。实际 f7bb 构建沿用了预先核验的 1,714 份 WinApp SDK 资产；没有在 CMake 配置时下载/恢复它们。Cargo 的 `--offline` 不约束 CMake 或 WinApp CLI。如缺失，请先独立恢复并确认 SDK 版本、来源和资产，再运行配置；勿覆盖其他人正在使用的 checkout。

```powershell
$src = (Resolve-Path .).Path
$buildRoot = Join-Path (Split-Path $src -Parent) ("cloudsync-build-" + (Get-Date -Format yyyyMMdd-HHmmss))
$rustTarget = Join-Path $buildRoot 'rust'
$guiTarget = Join-Path $buildRoot 'gui'
$packageBuild = Join-Path $buildRoot 'package-build'
$packageOutput = Join-Path $buildRoot 'installer'
if (Test-Path -LiteralPath $buildRoot) { throw 'Choose a new build root' }
New-Item -ItemType Directory -Path $buildRoot,$packageBuild | Out-Null

# 在启用 webdav-http3 时，reqwest 0.13.5 要求编译 opt-in。
# 本版实际构建使用 --cfg reqwest_unstable；保留其他既有 RUSTFLAGS。
if ($env:RUSTFLAGS -notmatch '\breqwest_unstable\b') {
    $env:RUSTFLAGS = ("$env:RUSTFLAGS --cfg reqwest_unstable").Trim()
}
cargo build --release --locked --offline --jobs 64 --target x86_64-pc-windows-msvc -p cloudsync -p wps365-sdk --bin cloudsync --bin nwafu-captcha --features cloudsync/webdav-http3,cloudsync/resident-preview-worker --target-dir $rustTarget
if ($LASTEXITCODE -ne 0) { throw 'Rust build failed' }

$winapp = (Get-Command winapp.exe -ErrorAction Stop).Source
if (!(Test-Path -LiteralPath (Join-Path $src 'windows/.winapp/include/winrt/Microsoft.UI.Xaml.h'))) {
    throw 'Restore and verify Windows App SDK assets in this isolated source tree first'
}
cmake -S (Join-Path $src 'windows') -B $guiTarget -G 'Visual Studio 18 2026' -A x64 "-DWINAPP_CLI=$winapp"
if ($LASTEXITCODE -ne 0) { throw 'CMake configure failed' }
cmake --build $guiTarget --config Release --target CloudSyncDesktop CloudSyncShell CloudSyncShellHost CloudSyncThumbnail --parallel 8 -- /nr:false
if ($LASTEXITCODE -ne 0) { throw 'GUI build failed' }

# 在同一 target 下检查两个 Rust 文件，并核对七个 GUI 文件与同源 PE。
# 不允许 build.ps1 因找不到 helper 自动启动另一个 Cargo 构建。
$agentPath = Join-Path $rustTarget 'x86_64-pc-windows-msvc/release/cloudsync.exe'
$captchaPath = Join-Path (Split-Path $agentPath -Parent) 'nwafu-captcha.exe'
if (!(Test-Path -LiteralPath $agentPath -PathType Leaf) -or !(Test-Path -LiteralPath $captchaPath -PathType Leaf)) {
    throw 'Agent and captcha helper must come from the same Rust target'
}
$guiArtifacts = Join-Path $guiTarget 'Release'
$guiFiles = @('CloudSyncDesktop.exe','CloudSyncShell.dll','CloudSyncShellHost.exe','CloudSyncThumbnail.dll','Microsoft.WindowsAppRuntime.Bootstrap.dll','WebView2Loader.dll','Microsoft.Web.WebView2.Core.dll')
foreach ($name in $guiFiles) {
    if (!(Test-Path -LiteralPath (Join-Path $guiArtifacts $name) -PathType Leaf)) { throw "Missing GUI artifact: $name" }
}

# 选择已校验的 x64 Windows App Runtime 安装程序及实际 Inno Setup 6.7.4 编译器。
$runtimeInstaller = (Resolve-Path -LiteralPath (Read-Host 'Verified Windows App Runtime installer path')).Path
$innoCompiler = (Resolve-Path -LiteralPath (Read-Host 'Verified ISCC.exe path')).Path
pwsh -File windows/installer/build.ps1 -BuildDirectory $packageBuild -AgentPath $agentPath -GuiArtifactDirectory $guiArtifacts -OutputDirectory $packageOutput -RuntimeInstaller $runtimeInstaller -InnoCompiler $innoCompiler -Architecture x64
if ($LASTEXITCODE -ne 0) { throw 'Installer build failed' }
```

按原始哈希和架构验证同一提交的 CLI/GUI、合格运行库、依赖和实际安装包成员。上述参数与 M1 包装器一致，实际 f7bb 出包采用了同源阶段清单及独立编译输入核验；它不会因文档修复而成为新 main 的构建。默认普通包不包括 Worker/MSIX。`resident-preview-worker` 编译 feature 不表示 Worker 可执行文件已安装。实际完整命令与验收记录见本地详细手册。

### 后续验收原则

仅使用经确认的专用测试账户、独立空测试目录、标准回环服务与合成文件；真实账户和普通合成测试分开记录。同步删除需检验回收、匹配对象 ID/版本、还原和失败行为；任何未知注册或不确定状态不得通过删除或强制结束进程来获得绿灯。保留原文件和失败证据，不自动重放不确定上传。

## 待办事项（按业务优先级）

1. **真实 WPS365：** 继续验证长期续期、跨设备恢复、回收站双向删除和原件还原。上述直传结果不能代替同步引擎或回收站验收。
2. **实际全局安装/升级/卸载：** 新的独立干净 Windows、正常 UAC、卸载取消不改变系统、活动根正确阻断，已加载 Explorer DLL 的代际升级、真实根与叶子占位符脱离、隐藏辅助控制台、无强制重启。独立 R4 卸载诊断候选与安装器纯解析 18/18 不能代替 Inno 真正运行。旧根必须确认归属，不能为通过卸载强制移除。
3. **Explorer：** 实际刷新和同文件状态图标组合（详细/大/中/小视图），排除、失败、冲突；每文件四种预处理器图标的 R4 C++ 静态断言已通过，但真实 WinRT 发布、ID2/多图标注册、进度列、Win11 现代菜单和清除语义仍待实际测试。
4. **跨设备 PDF/MP4 等缩略图：** 接入可信签名 Worker、真实认证 managed session、目录/版本/renderer 策略与共享发布授权、密钥和撤销生命周期；第二设备冷读只取缩略图，不下载原文件。缺授权默认拒绝。独立 Worker 打包 R6 和认证目录元数据 R3 未编译或合并，现有包不包含 Worker，不宣称跨机验证。
5. **协议及数据安全：** 新版 SFTP/H2/S3 已回环通过；其他协议配置、通用 Direct 反向同步、暂停/退出续传、并发读写、失败恢复、Windows 回收/还原需逐项验证。通用 Direct 既有单向契约不应误改为双向；普通 Local 已独立验证双向。所有真正的覆盖或删除操作需要准确对象及版本。
6. **SDK / OpenList：** 保持旧调用方和序列化契约；安全存储作为可选扩展，不随意迁移或去掉旧会话持久化。延续数据完整性与防重复提交测试。性能以实际数据为准，不能把减少 framing/内存复制等局部优化称为网络吞吐改进。
7. **最终发行：** 待关键真实验收全部满足，从最终 Git 提交重新构建、验证安装包成员和实际生命周期，签名与可追溯交付。独立未编译候选须在单独分支验收后再合并，不整目录覆盖主线。

本手册只描述已验证的范围及下一步。完整本地交接手册和实际证据由项目接手者从原工作机取得。

## 同步目录或索引被手动删除

- 若先前移除结果未确认，先在工作区页复核移除状态。仍有同步、挂载或后台任务时先停止它们。
- 同步目录不存在时，移除工作区可选择仅移除同步任务。CLI 使用显式的 workspace-retire --missing-root，核对已保存的路径、仍存在的目录身份、进程空闲与租约后，仅写入本地停用记录。不重建目录、不移动文件、不访问远端。原按需注册保留为 retired_pending，不能据此认定 Windows 已反注册。
- 本地同步目录或索引丢失时，可以使用“重建工作区”。选择父目录后可生成新名称、Files 和 Index 空目录。再次核对目录独立性后进入新工作区向导。原配置和旧索引不被修改，需在向导中确认存储和原远端位置。已删除且未上传的内容不能从云端恢复。此流程不会尝试原地修复已损坏但仍存在的索引。
