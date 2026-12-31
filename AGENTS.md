# AGENTS.md — CloudSync 维护与代理导航

本文件仅作**高层引导与红线速查**。详细不变量、踩坑记录与新后端接入步骤已拆至 `docs/`，按任务直接查阅对应文档即可。

接手前先核对当前分支和实际工作树。先读[维护者交接与用户需求](docs/MAINTAINER-HANDOFF-20261230-ZH.md)，再看下表的综合交接和构建验证。保留他人未提交的修改与历史回执。仅补测本轮变更或尚未验收的范围，交接时标明版本、测试环境和未验证的部分。

**模型代称消歧**　若当前运行环境为 Gemini / Antigravity，`ASTRA` 指代 `Neon`，`LUNA` 指代 `Helium`。若当前运行环境为 Codex，`Neon` 指代 `ASTRA`，`Helium` 指代 `LUNA`。

**并行测试与编译发版**　编译发版与自动化测试并行执行，禁止串行等待测试跑完才开始编译打包、拖慢人工测试交付；若后续测试检出问题，修复后再重新编译发版即可。

**I/O 硬性要求**　所有后端的文件并发、单文件分块并发均指有界异步任务，网络使用共享 Tokio，Windows 文件数据使用重叠 I/O 与 IOCP。禁止用阻塞 I/O 配合每文件/每块线程、Rayon、`spawn_blocking` 或包装它们的线程池模拟并发。审查第三方库和 `tokio::fs` 的实际实现。计算密集型线程池仅用于内存计算。新增路径必须检查实际 I/O 调用链、错误回退、在途任务收尾和线程数。改动后运行 [传输静态检查](tests/transfer-io-policy.ps1)。不允许只在外层加 `async`，也不允许为了通过检查取消文件独占或落盘确认。

## 文档导航（按任务查阅）

| 你要做什么 | 必读文档 |
|---|---|
| **普通权限崩溃、转储、右键无响应、密钥备份、范围外快捷方式、系统下载进度和同步根检查** | [0.1.4 Windows 故障与验收](docs/WINDOWS-CLOUD-RECOVERY-V14-ZH.md) · [安装后普通权限启动](docs/WINDOWS-INSTALLER-USER-LAUNCH-ZH.md) · [外层安装清单验收（待验证）](docs/WINDOWS-INSTALLER-MANIFEST-VERIFICATION-ZH.md) |
| **目录链接、硬链接、OpenList `.strm` 软链接与同步区外右键菜单** | [目录链接与 `.strm` 软链接](docs/LINKS-AND-STRM-ZH.md) |
| **目录蓝箭头、版本历史、压缩等级、挂载菜单和媒体服务启动** | [0.1.3–0.1.4 桌面修复与复测](docs/DESKTOP-RECOVERY-V13-ZH.md) |
| **代码维护、模块职责与渐进重构** | [代码维护优先级](docs/CODE-MAINTENANCE-PRIORITIES-ZH.md) |
| **预处理策略、编码布局与受管同步事务** | [存储策略维护指南](docs/STORAGE-POLICY-MAINTAINER-ZH.md) |
| **传输 I/O、协程调度、降并发、扩展名映射、旧文件启动恢复** | [共享传输与启动修复](docs/TRANSFER-RECOVERY-AND-NAMES-V12-ZH.md) |
| **大文件或 EXE 报错、分块 409、上传进度、旧文件蓝箭头** | [故障阶段、复测与公共接口](docs/WPS-EXE-AND-SHARED-PROGRESS-V11-ZH.md) |
| **接手项目、选择构建和验收范围** | [综合交接](docs/HANDOFF-ZH.md) · [构建验证](docs/build-verification.md) · [维护注意事项](docs/MAINTENANCE_AND_GOTCHAS.md) |
| **调整并发、查询各驱动能力、排查启动蓝箭头/按需活动/父目录图标或动态菜单** | [设置、传输矩阵、验收与待办](docs/TRANSFER-AND-EXPLORER-V9-ZH.md) · [桌面能力事件](docs/desktop-ipc.md#shared-transfer-and-shell-events) |
| **修改 IPC、预处理、选择性同步或缩略图** | [IPC](docs/desktop-ipc.md) · [大文件预处理](docs/LARGE-FILE-STREAMING-CHUNK-P5-CONTRACT-ZH.md) · [选择性同步](docs/MANAGED-ACTIVE-SELECTION-ENTRY-CONTRACT.md) · [缩略图](docs/windows-cloud-thumbnails.md) |
| **排查 WPS 上传卡在 100%、重启提示待核对、Explorer 蓝箭头或重复通知** | [排障与验收速查](docs/WPS-UPLOAD-RECOVERY-AND-EXPLORER-ZH.md) · [WPS 同步](docs/wps-sync.md) · [Explorer 验收边界](docs/windows-explorer-status-acceptance-zh.md) |
| **修改处理按钮、合并提问、冲突下拉框或删除确认** | [处理按钮与批量确认](docs/SYNC-ONE-CLICK-RECOVERY-ZH.md) · [事件与选择协议](docs/desktop-ipc.md#shared-desktop-decisions) · [驱动范围及待办](docs/SYNC-ONE-CLICK-RECOVERY-ZH.md#驱动范围和待办) |
| **新增或改造存储后端**（Rust 核心 + 二进制 IPC + WinUI 3 + 验收清单） | [docs/ADDING_A_STORAGE_BACKEND.md](docs/ADDING_A_STORAGE_BACKEND.md) |
| **查看 2026-12-30 数据安全与同步死锁审计报告** | [docs/AUDIT-CRITICAL-FIXES-20261230-ZH.md](docs/AUDIT-CRITICAL-FIXES-20261230-ZH.md) |
| **使用或维护 `cloudsync serve`，扩展 Linux WebUI 同步盘** | [当前 Serve](docs/serve.md) · [Linux 接手范围、接口草案、TODO 与验收](docs/SERVE-LINUX-SYNC-DRIVE-HANDOFF-ZH.md) |
| **核查 CI 测试环境前提与流程** | [.github/workflows/ci.yml](.github/workflows/ci.yml)、[tests/hosted-core-temp.ps1](tests/hosted-core-temp.ps1) |

## 共享实现与后端能力

- 普通权限测试应先接通桌面事件管道，再打开已有同步根并重连。记录最后检查点，保留与发行程序匹配的 PDB。禁止靠提权、清空索引或强制注销来掩盖崩溃。转储只留本机，未经授权不得上传。
- 分开验收字节回调、Windows 属性读回、无 F5 的同一窗口和系统复制窗口。快捷方式只处理自身，按扩展名取图标，不解析目标或触发下载。Gzip 和 Zstd 分别检查 1–9、1–22 级，密钥和导出密码禁止进入日志和命令行。

- **需求默认覆盖全部存储驱动，通用功能必须公共化**。用户以 WPS 或其他驱动举例，不代表仅限该驱动；修复、新功能及需求变更均须同步覆盖全部适用驱动，禁止在单一驱动中硬编码可抽象的功能。只有用户明确限定范围或协议固有差异才例外；按统一能力接口处理差异（未声明不猜测、不误启用），逐驱动验收，未覆盖或未实测项列为待办并注明原因。[实施规则](docs/ADDING_A_STORAGE_BACKEND.md#需求范围与共享实现)。
- Windows 桌面命令、同步事件和进度管道共用 [IOCP 接入规则](docs/desktop-ipc.md#desktop-pipe-ownership-in-014)。禁止每路建线程、轮询窥读或借用临时缓冲区。同步代理先退出时，媒体服务、已排队事件和取消完成包仍须收尾。按工作区核对只读媒体快照，禁止另建写入索引。
- 资源管理器进度复用 `transfer::explorer` 和 `transfer::FileProgress`。驱动只汇报真实字节与已核对结果。普通上传不得冒充 Cloud Files 取数，水合报告按活动 TransferKey 的存活 epoch 交接，禁止累加重叠范围或用 API 成功冒充系统进度视觉验收；列图标和进度条需在已注册的独立同步根截图复核。
- 文件并行和单文件并行分开限制。按物理对象大小计算协程并发阶梯，分块按成员计，打包按整包计。未声明能力要说明原因，禁止静默把并行分片当成跨版本增量上传。上传回执和索引由协调者顺序结算。压力退让只影响后续任务。连续失败只提醒一次，永久修改参数必须由用户确认。
- **透明前处理器随时可调、全驱动公共生效**。WPS、OneDrive、Google Drive、Direct（WebDAV/S3/FTP/FTPS/SFTP）、Serve 统一走 `src/storage_transforms.rs` 与 `TransformPolicyV2::decode_auto_file`；已同步工作区不锁定格式，通过按文件 `stored_codec` 与魔数自动识别解码兼容已有明文/旧密文文件。仅在已有加密文件且更换了加密密钥时拦截，防止数据无法解开。
- 扩展名映射默认关闭，默认/示例用短后缀 `.clsy`（支持直接写扩展名如 `exe` 自动追加 `.clsy`，或显式 `exe=自定义后缀`，兼容旧配置 `=csy`），不得推荐与 C# 源码关联的 `.cs` 或冗长的默认后缀。安装器自动关联 `.clsy` 至 `CloudSyncDesktop.exe --restore-mapped-file`，安全去后缀且不覆盖同名文件，并通过仅携带单次随机令牌的 `ToastGeneric` 通知询问是否打开。仅按用户配置处理普通文件，目录、加密文件名和已经绑定的名称均需保护。保留物理名与逻辑名，按 ID 核验，禁止双重映射或覆盖同名对象。
- 启动修复要早于无关上传。旧 FileID、占位符合成摘要、相同大小或进度 100% 都不能证明业务提交。只做状态修正时禁止上报新的上传活动。进度回调应合并，禁止按样本启动进程。后台 Windows 子进程检查 `STARTF_FORCEOFFFEEDBACK`。
- **按成本选择一致性。** 图标、菜单、容量和中间进度允许短暂滞后。复用扫描或问题汇总的计算结果，按变更更新，移动时重算新旧位置和祖先。规则改变、事件断档或重启后再核对，禁止逐次刷新做全树扫描。删除、覆盖、权限、范围与最终提交在执行时按有效证据复核。
- [最近活动的图标](docs/windows-explorer-status-acceptance-zh.md#最近活动的文件类型图标)由各驱动共用。后台按扩展名和文件夹属性取 Shell 图标，用合成名称和 `SHGFI_USEFILEATTRIBUTES`，禁止探测实际路径、读取缩略图或为每行创建线程。右侧保留独立的同步状态。
- Explorer 菜单显示和枚举必须轻量、非阻塞。只读本机内存快照，不联网、不扫目录、不打开所选文件、不等待同步进程。执行命令时由工作区重新核验范围、状态和配置。未配置的前处理器用现代交互通知引导配置。

## Windows 通知和交互红线

- **禁用经典消息框**。有有效 WinUI 3 窗口与 XamlRoot 时使用 ContentDialog；无有效上下文（启动、命令行、Shell Host、安装器）使用现代 TaskDialog。保留合适的本地化标题、说明、严重程度及默认按钮，不允许退回经典消息框。运行 [经典消息框检查](tests/no-classic-messageboxes.ps1)。
- **绝对禁用经典 Windows 气泡通知**。仅使用现代 Windows 交互式应用通知（ToastGeneric）。同步、通知测试、资源管理器菜单等所有入口都禁止使用 `NIF_INFO`、`NIIF_*`、`NIN_BALLOON*`、`ShowBalloonTip`。托盘图标仅负责图标、菜单和工具提示。通知不可用时保留应用内入口，记录原因，禁止降级弹气泡。
- **通知本身必须能解决问题**。缺失项给「同步删除 N 项 / 恢复 N 项 / 查看详情」，冲突给五项下拉框和「确定」，上传给「核对上传并继续」，可重试的错误给「立即重试」。登录、容量、权限等给出对应动作。不要只换通知 API，禁止用「查看详情」代替能直接完成的操作。改动后运行 [禁用气泡检查](tests/no-classic-notifications.ps1)、通知内容与路由测试、WinUI 选择测试。实测通知中心可用 `--live-silent` 和 `--live-sta-silent` 避免弹屏。
- **同一问题只能有一个处理窗口**。设置、托盘、活动、资源管理器和通知正文共用同一清单及动作。点击通知里的明确选择直接后台执行，不弹设置、不再问一次。保留工作区、当轮版本、范围和进程存活校验。不得用用户可见路径充当命令。
- **新增 UI 请让 LUNA 做实窗设计复核**。按[截图验收步骤](docs/build-verification.md#交互回归和打包前检查)看行距、按钮对齐、窄窗口、长文件名和保护说明。核对列表内实际可见的文字。只看点击结果或辅助功能名称会漏掉整行空白。单项无需勾选，多项标明可执行数量，同一问题只展示一次。
- 只有未观察到的消失才合并提问。程序运行中明确捕获的删除沿用已启用的同步删除策略。重命名、重建、断档和失效通知都不算删除授权。受保护项必须单独说明原因，不能阻断其他项目。

## 同步故障速查

| 现场信号 | 先做这一步 | 避免踩坑 |
|---|---|---|
| 子项已完成，父目录仍在转 | 从底到顶核对所有兄弟目录和选定根。目录展示判断自身范围，不能因子项排除而跳过 | 保留删除类 `intersects` 保护。只清已核实且无在途后代的目录进度。自有已同步与外部/排除都可能返回 `S_FALSE` |
| 启动像在重新传文件 | 对照真实请求、提交数和驻留字节。更名、建云端条目与按需下载分别记录 | 仅有名称、版本和逻辑大小时用 `entry-moved` 或 `cloud-entry-synced`，禁止显示为上传或下载正文 |
| 本地删除后仍称路径被占用 | 检查 `Exclusive::reader()`、写游标和在途完成包是否仍持有句柄 | 先释放游标，保留所有者至身份与权限复核完成。最后关闭后再确认路径消失，不能忽略后来者 |
| 打开文件历史没反应 | 先给加载反馈，UI 线程取值后按值传入协程。核对窗口生命周期和跨实例转发结果 | 禁用捕获临时闭包跨挂起点，禁止在 Explorer 线程等待对话框。普通文件与混选不能挂载 |
| 小文件批量上传卡住 | 核对 `FileWindow` 的同伴传输在等待确认期间仍能推进。同步测试连接也要在 Tokio 内调用 `send()` | 不按文件启动线程，不放大超时掩盖饥饿，不重放未知提交 |
| EXE 上传、分块 409 | 对照相同文件的逐片和并行结果，查 `stage=part-send` 与实际 HTTP 码 | 未经用户配置禁止自动为 EXE 改名。禁止把分块补发套到合并、提交或失联请求 |
| 断开时排除项报 `placeholder changed` | 查[排除与正常断开](docs/DESKTOP-RECOVERY-V13-ZH.md#含排除项的工作区断开失败)，确认完整驻留、独占校验和普通退出 | 已排除的本地文件不能请求下载，不能绕过校验强制注销 |
| 上传时只有蓝箭头 | 同时检查原生字节向量、状态列和附加上传图标 9002。不同缩放下用 LUNA 实窗复核 | 开始时置零，使用真实字节更新，完成、出错和重新核对后清除。禁止覆盖其他标记或伪造下载 |
| 已传完，仍在等结果 | 查 `upload-confirm` 和 `field`，交叉核对提交身份与完整父目录 | 不能凭同名、相同长度或进度 100% 确认，不能重发提交 |
| 大文件卡核对，后续文件不动 | 分清分块日志中是否已经写入 `commit-armed`，单文件故障继续处理独立文件。核对与恢复使用独立事件 | 仅在能证明未提交且目标不存在时重排。不能删除日志重试或重放未知结果 |
| 启动提示有未确认操作 | 上传先点「核对上传并继续」。其他意图用 `wps-pending-inspect` 区分 | 保留索引和归档。`wps-pending-clear` 按工作区批量清理，核对 `review_digest`，禁止循环调用 |
| 上传后第一次编辑就生成冲突副本 | 看 `fsha` 是否由空变成摘要，复核同一版本的已确认归档 | 遇到干净占位符须保留上传历史。不能只比较文件大小或忽略不一致的摘要 |
| 失败后仍显示同步中 | 核对 `native/shell.cpp` 的传输位、进度和真实状态列 | 严重错误红叉，冲突和暂时中断黄色警告。系统状态 `8` 可能仍画绿勾，须刷新。主图标未切换才追加 ID 2 |
| 启用按需文件后无法回读 | 核对注册根、目录占位符身份和私有读回目录 | 仅允许当前已验证的注册根。不得全局放行重解析点或强制注销同步根 |
| `remote-directory-delete-hold` 或本地项目消失 | 先核对监听事件与删除设置。未观察到的消失在清点后合并提问，父目录含子项只问一次 | 不把消失当成同意。保护有变化或未选的内容，删除确认按当轮身份复核，结果不明只观察 |
| 批量清单与操作不一致 | 核对 `repair-items-v1` 和 `repair-held-v1` 的会话、偏移、总数及首 20 项 | 最近活动仅为预览。清单收齐且收到终态后静默 5 秒，禁用旧通知和不完整选择 |
| 文件两端都有更改 | 看 `src/sync_decision.rs` 与 `windows/sync_conflict_ui.h`。完整的 `conflict-held-v1` 和本轮统计一致才可决定 | 正文默认只看详情。逐文件比新旧，同秒或时间未知都保留。旧通知、改名后同名项和冲突副本均不授权覆盖 |
| 选择远端后 Explorer 仍在转圈 | 核对 WPS 按需目录、下载暂存文件的物理身份、提交后的基线和警告归属 | 保留原文件。只允许当前 WPS 注册根下已核对的目录，不能放宽普通文件替换规则或凭路径清除红叉 |
| 新驱动接入 | 复用 `Review` 或 `Control<T>`，声明能否安全替换或删除，用原驱动提交并复核 | 不能套用 WPS 的删除语义。其他驱动实测列入待办，不能把编译成功记为验收通过 |
| 每分钟重复通知 | 查 `NotificationThrottle` 与 `SYNC OK` | 连续失败按工作区和类别去重，别用标题变化、定时器或 `SYNC START` 重置 |

## 目录速览

- `src/` — Rust 核心同步引擎与 CLI（`cloudsync.exe`）；含 `src/serve/`（`cloudsync serve` 网页/WebDAV/S3 共享服务）、共享组合原语（`src/sync_runtime.rs`、`src/sync_protocol.rs`、`src/workspace_paths.rs`）与常驻多实例管道（`src/desktop_ipc.rs`）。
- `sdk/rust/` — `wps365-sdk` 与 `nwafu-captcha`（另含 `sdk/java/`、`sdk/captcha/`）。
- `native/` — CFAPI 占位符桥接（`cloud.cpp`）、Explorer 状态列与更新通知（`shell.cpp`）、签名校验、Explorer 云端缩略图 COM 提供程序（`shell_thumbnail.cpp`）。
- `windows/` — **WinUI 3 桌面端源码直接在此目录下**（`main.cpp`、`shell_command.cpp`、`desktop_ipc.h`、`binary_event_pipe.h`、`process_runner.h`、`provider_registry.h`、`ui_guards.h`、`ui_language.h`、`assets/make-assets.ps1`）。
- `windows/installer/` — 机器级安装包（`CloudSyncMachine.iss`、`build.ps1`）及哈希钉死的注册脚本。
- `mount-helper/` — Go WinFsp 虚拟盘挂载辅助进程。
- `tests/` — 集成测试、安装器冒烟与哈希校验脚本。

## 核心架构原则（一句话版）

**代码可维护性与注释**　优先清晰的小型共享实现；消除重复判定和不必要的间接层，但不得为重构改变现有协议、存储格式、错误语义或公开接口。对容易误改的不变量，在实现处说明为什么如此、依赖的系统/协议契约、所有权与锁顺序、失败及恢复边界；不要用注释复述显然的代码。详细设计可链接 `docs/`，同步维护文档与本索引。

1. **组合优先，不丢特性**：用正交共享模块（`sync_runtime`、`sync_protocol`、`sync_decision`、`workspace_paths`、`process_runner.h`、`provider_registry.h`、`ui_guards.h`）消除重复bug，禁止强行抽象“最小公分母”大 Trait。
2. **全面走多管道二进制 IPC**：
   - 桌面热路径短请求（配额、前处理器策略、WPS 检查、挂载/选中态查询）→ 常驻 `cloudsync.exe ipc-server` 的 **`CSIP`/`CSRP` v1** 双通道多实例管道（opcodes `1..=8`）；
   - 长驻同步守护进程事件 → **`CSAE` v1** 命名事件管道（`CLOUDSYNC_EVENT_PIPE`）+ `CSAP` v2 传输进度管道；`stderr` 仅作日志；
   - Explorer 缩略图 → 命名管道 `\\.\pipe\cloudsync-media-<hex>`（TCP `127.0.0.1` 仅留给 WebView2/媒体 Range 预览）；
   - 极少数隔离边界子进程（如 `CLOUDSYNC_MANAGED_MASTER` / 退场清理）→ 必须经 `windows/process_runner.h`（禁手写 `CreateProcessW`/`PeekNamedPipe`）。
   - **严禁静默回退 `stdout`**：桌面端所有二进制命名管道 IPC 必须 fail-closed——管道创建/连接/读写失败时直接报错，禁止降级为拉起 CLI 解析 `stdout`。仅当终端独立运行 CLI（未设置 `CLOUDSYNC_EVENT_PIPE`）时才输出人类可读 `stdout`。

## 不可触碰的红线

- **严禁提交**任何凭据、Cookie、Token、私钥、个人路径。
- **发行包** 用 PowerShell 7 和新的暂存目录，按[打包检查](docs/build-verification.md#windows-x64-打包注意事项)核对产物。不能递归打入开发脚本目录、测试样本、`.winml-build` 或 `__pycache__`。先核对随包文件和资源，再发给用户。
- **哈希钉死脚本**：`windows/installer/Validate-ShellGeneration.ps1`、`register-shell-machine.ps1`、`Initialize-MachineRegistration.ps1` 按 SHA-256 锁定，以防止管理员安装器执行期间发生脚本篡改或 TOCTOU 提权；修改它们或向 `CloudSyncMachine.iss` 加 `[Files]` 时，必须同步更新哈希钉死值并通过 `windows-machine-stream-hash.ps1` 与 `windows-machine-installer-smoke.ps1`。
- **严禁提权强杀/重启 `explorer.exe`**；重装必须保留 `MachineRegistrationV1\S-*\*.pending` 见证；外层 `SetupLdr` 必须保持 `requireAdministrator`。
- **CFAPI 铁律**：本地监听（`Observer`）必不可少；新建目录及选定根目录必须在 Pass-1 标记 `InSync`（`FILE_SHARE_DELETE`）；父目录用 `!rules.excludes(p)`；`<root>\.cloudsync-work\index` 走 `workspace_paths.rs`。
- **WinUI 铁律**：仅用 `ThemeResource` 画刷；每个 `ContentDialog::ShowAsync()` 必须持 `ModalDialogGuard`/`BoolScopeGuard`；单一顶部 `InfoBar` 报错且不露原始 `[stage/code]`；不得出现没有“强制移除”兜底的死胡同窗口；`ui_language.h` 零重复键；保留图标资源 `#101`、`#201–#245`、`#250–#260` 及 `Assert-ExplorerBounds`；修改 `.ico` 依赖须保持 `app.rc` 的 `OBJECT_DEPENDS`；**所有 WebView2 实例（当前及以后新增）必须统一复用共享数据目录 `%LOCALAPPDATA%\CloudSync\WpsLogin`（其下 `EBWebView`，为兼容性保留目录名 `WpsLogin`），启动时统一调用 `configure_shared_webview2_user_data_folder()`，禁止为单个实例或功能另建数据目录**。
- **大文件分块（V2 Split）自定义大小**：分片大小必须为 `4 MiB` 的正整数倍（`4 MiB ..= 4 GiB`），且触发阈值 `>=` 分片大小。

## 常用构建与验证命令

```powershell
# Rust（webdav-http3 必须带 reqwest_unstable）
$env:RUSTFLAGS = '--cfg reqwest_unstable'
$env:CLOUDSYNC_USN_ACCESS = 'off'   # 隔离测试不依赖管理员 USN 权限
cargo test --lib --features webdav-http3 -- sync_runtime sync_protocol workspace_paths desktop_ipc

# 本地快速编译使用项目自带配置，正式发布仍用 --release
cargo build --locked --profile release-fast --features webdav-http3 --bins

# WPS 模拟测试须使用独立 TEMP，发布产物禁止启用 owned-wps-loopback-fixture
$env:CLOUDSYNC_CFAPI_TEST = '0'     # 真实注册根只运行排障文档中的精确单例
cargo test --locked -p cloudsync --features owned-wps-loopback-fixture,webdav-http3 --test wps_mock owned_loopback_ -- --test-threads=1

# C++ / WinUI 3（需在 vcvars64.bat 环境中）
cmake --build windows/build-release --config Release

# 安装器自测（不改本机注册表）
pwsh -NoProfile -ExecutionPolicy Bypass -File tests/windows-machine-installer-smoke.ps1 -SelfTest
# windows-machine-stream-hash.ps1 限定专用目录与参数，先查维护注意事项 §6.1
```

更完整的命令、参数、C++ 测试入参与 CI `TEMP` ACL 前置说明见 [docs/MAINTENANCE_AND_GOTCHAS.md §6](docs/MAINTENANCE_AND_GOTCHAS.md#6-安装程序安全红线与构建ci-注意事项)。
