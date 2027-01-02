# 详细维护契约与故障速查

本页由根 AGENTS.md 的现有详细规则迁入，仅为分层导航；不改变任何契约、验收要求、产品行为或权威历史记录。涉及对应模块的维护者必须读相应章节，并以各专题文档的最新实机边界为准。修改规则时同步更新本页、对应专题以及根 [AGENTS.md](../AGENTS.md) 的索引。

## 多人协作与增量提交

- 协作者包括 Dot、Antigravity Gemini 和 Codex GPT。Antigravity 与 Codex：简单任务交 LUNA，复杂任务交 ASTRA；Antigravity Gemini 读者将 LUNA 理解为 Helium、ASTRA 理解为 Neon。Dot：简单任务交 Astra low，复杂任务交 Astra ultra。简单任务包括常规编译/验收、机械 Git 提交与推送、清理；复杂任务包括复杂开发、架构、疑难排查和冲突语义合并。开发席只负责开发；不得用机械选边代替语义合并。根据任务动态轮转，保持 7 个席位有实际工作。
- 直接在主线协作，不创建开发分支。每个有意义的小进展，只要实际编译通过，即由提交席及时提交并推送主线，提交消息一律包含 `[skip ci]`；不要求功能完整或所有验收完成后才提交。保留现有他人工作，合并前确认实际工作树与远端，避免遗漏、覆盖或丢弃他人提交。
- 编译通过不等于功能通过或发布。尚不可用、尚未闭合、未验收以及编译失败的部分须如实记录并持续修复；不得弱化已有数据安全门槛来换取通过。

## 哈希复用硬性要求

核心、驱动、SDK、桌面、Serve 和发行工具都必须遵守[哈希选择、复用与迁移](HASH-POLICY-ZH.md)。新增摘要前先找上游已验证的结果。同一受控字节流的同一种摘要只计算一次，禁止为同一目的重新遍历文件或给已有/必算 BLAKE3 的路径追加辅助摘要。内部仅在确有需要、可量化收益且确认整条调用链不会再计算 BLAKE3 等第二次内容哈希时，非安全快速筛选优先 XXH3-128；最终复核使用已有可信证据或原值比较，不再算内容哈希。否则从一开始只用 BLAKE3，不得新增扫描或替代持久 BLAKE3 身份、完整性与安全授权；QuickXorHash 仅 OneDrive 等明确外部协议所需。分块按原始偏移顺序更新整文件摘要，单块直接复用。独立回读、重开复核和不同字节域的验证必须保留。评审时说明摘要的消费者、复用边界和兼容性影响。

仍需 SHA / MD 的调用也强制执行[指令检测与加速验收](CPU-ACCELERATION-ZH.md#必要的-sha-与-md)。Rust 统一接入共享协议摘要库，Java、桌面和系统工具核查各自的提供程序。未验证的硬件路径不得标为实测通过。

## I/O 硬性要求

**I/O 硬性要求**　所有后端的文件并发、单文件分块并发均指有界异步任务，网络使用共享 Tokio，Windows 文件数据使用重叠 I/O 与 IOCP，Linux 用 io_uring，macOS 用系统的 `dispatch_io`。禁止用阻塞 I/O 配合每文件/每块线程、Rayon、`spawn_blocking` 或包装它们的线程池模拟并发。审查第三方库和 `tokio::fs` 的实际实现。计算密集型线程池仅用于内存计算。新增路径必须检查实际 I/O 调用链、错误回退、在途任务收尾和线程数。改动后运行 [传输静态检查](../tests/transfer-io-policy.ps1)。不允许只在外层加 `async`，也不允许为了通过检查取消文件独占或落盘确认。

## 共享实现与后端能力

- 普通权限测试应先接通桌面事件管道，再打开已有同步根并重连。记录最后检查点，保留与发行程序匹配的 PDB。禁止靠提权、清空索引或强制注销来掩盖崩溃。转储只留本机，未经授权不得上传。
- 分开验收字节回调、Windows 属性读回、无 F5 的同一窗口和系统复制窗口。快捷方式只处理自身，按扩展名取图标，不解析目标或触发下载。Gzip 和 Zstd 分别检查 1–9、1–22 级，密钥和导出密码禁止进入日志和命令行。

- **需求默认覆盖全部存储驱动，通用功能必须公共化**。用户以 WPS 或其他驱动举例，不代表仅限该驱动；修复、新功能及需求变更均须同步覆盖全部适用驱动，禁止在单一驱动中硬编码可抽象的功能。只有用户明确限定范围或协议固有差异才例外；按统一能力接口处理差异（未声明不猜测、不误启用），逐驱动验收，未覆盖或未实测项列为待办并注明原因。[实施规则](ADDING_A_STORAGE_BACKEND.md#需求范围与共享实现)。
- Windows 桌面命令、同步事件和进度管道共用 [IOCP 接入规则](desktop-ipc.md#desktop-pipe-ownership-in-014)。禁止每路建线程、轮询窥读或借用临时缓冲区。同步代理先退出时，媒体服务、已排队事件和取消完成包仍须收尾。按工作区核对只读媒体快照，禁止另建写入索引。
- 资源管理器进度复用 `transfer::explorer` 和 `transfer::FileProgress`。驱动只汇报真实字节与已核对结果。普通上传不得冒充 Cloud Files 取数，水合报告按活动 TransferKey 的存活 epoch 交接，禁止累加重叠范围或用 API 成功冒充系统进度视觉验收；列图标和进度条需在已注册的独立同步根截图复核。
- 文件并行和单文件并行分开限制。按物理对象大小计算协程并发阶梯，分块按成员计，打包按整包计。未声明能力要说明原因，禁止静默把并行分片当成跨版本增量上传。上传回执和索引由协调者顺序结算。压力退让只影响后续任务。连续失败只提醒一次，永久修改参数必须由用户确认。
- **透明前处理器随时可调、全驱动公共生效**。WPS、OneDrive、Google Drive、Direct（WebDAV/S3/FTP/FTPS/SFTP）、Serve 统一走 `crates/base/src/storage_transforms.rs` 与 `TransformPolicyV2::decode_auto_file`；已同步工作区不锁定格式，通过按文件 `stored_codec` 与魔数自动识别解码兼容已有明文/旧密文文件。仅在已有加密文件且更换了加密密钥时拦截，防止数据无法解开。
- 扩展名映射默认关闭，默认/示例用短后缀 `.clsy`（支持直接写扩展名如 `exe` 自动追加 `.clsy`，或显式 `exe=自定义后缀`，兼容旧配置 `=csy`），不得推荐与 C# 源码关联的 `.cs` 或冗长的默认后缀。安装器自动关联 `.clsy` 至 `CloudSyncDesktop.exe --restore-mapped-file`，安全去后缀且不覆盖同名文件，并通过仅携带单次随机令牌的 `ToastGeneric` 通知询问是否打开。仅按用户配置处理普通文件，目录、加密文件名和已经绑定的名称均需保护。保留物理名与逻辑名，按 ID 核验，禁止双重映射或覆盖同名对象。
- 启动修复要早于无关上传。旧 FileID、占位符合成摘要、相同大小或进度 100% 都不能证明业务提交。只做状态修正时禁止上报新的上传活动。进度回调应合并，禁止按样本启动进程。后台 Windows 子进程检查 `STARTF_FORCEOFFFEEDBACK`。
- **按成本选择一致性。** 图标、菜单、容量和中间进度允许短暂滞后。复用扫描或问题汇总的计算结果，按变更更新，移动时重算新旧位置和祖先。规则改变、事件断档或重启后再核对，禁止逐次刷新做全树扫描。删除、覆盖、权限、范围与最终提交在执行时按有效证据复核。
- [最近活动的图标](windows-explorer-status-acceptance-zh.md#最近活动的文件类型图标)由各驱动共用。后台按扩展名和文件夹属性取 Shell 图标，用合成名称和 `SHGFI_USEFILEATTRIBUTES`，禁止探测实际路径、读取缩略图或为每行创建线程。右侧保留独立的同步状态。
- Explorer 菜单显示和枚举必须轻量、非阻塞。只读本机内存快照，不联网、不扫目录、不打开所选文件、不等待同步进程。执行命令时由工作区重新核验范围、状态和配置。未配置的前处理器用现代交互通知引导配置。

## Windows 通知和交互红线

- **禁用经典消息框**。有有效 WinUI 3 窗口与 XamlRoot 时使用 ContentDialog；无有效上下文（启动、命令行、Shell Host、安装器）使用现代 TaskDialog。保留合适的本地化标题、说明、严重程度及默认按钮，不允许退回经典消息框。运行 [经典消息框检查](../tests/no-classic-messageboxes.ps1)。
- **绝对禁用经典 Windows 气泡通知**。仅使用现代 Windows 交互式应用通知（ToastGeneric）。同步、通知测试、资源管理器菜单等所有入口都禁止使用 `NIF_INFO`、`NIIF_*`、`NIN_BALLOON*`、`ShowBalloonTip`。托盘图标仅负责图标、菜单和工具提示。通知不可用时保留应用内入口，记录原因，禁止降级弹气泡。
- **通知本身必须能解决问题**。缺失项给「同步删除 N 项 / 恢复 N 项 / 查看详情」，冲突给五项下拉框和「确定」，上传给「核对上传并继续」，可重试的错误给「立即重试」。登录、容量、权限等给出对应动作。不要只换通知 API，禁止用「查看详情」代替能直接完成的操作。改动后运行 [禁用气泡检查](../tests/no-classic-notifications.ps1)、通知内容与路由测试、WinUI 选择测试。实测通知中心可用 `--live-silent` 和 `--live-sta-silent` 避免弹屏。
- **同一问题只能有一个处理窗口**。设置、托盘、活动、资源管理器和通知正文共用同一清单及动作。点击通知里的明确选择直接后台执行，不弹设置、不再问一次。保留工作区、当轮版本、范围和进程存活校验。不得用用户可见路径充当命令。
- **新增 UI 请让 LUNA 做实窗设计复核**。按[截图验收步骤](build-verification.md#交互回归和打包前检查)看行距、按钮对齐、窄窗口、长文件名和保护说明。核对列表内实际可见的文字。只看点击结果或辅助功能名称会漏掉整行空白。单项无需勾选，多项标明可执行数量，同一问题只展示一次。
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
| 断开时排除项报 `placeholder changed` | 查[排除与正常断开](DESKTOP-RECOVERY-V13-ZH.md#含排除项的工作区断开失败)，确认完整驻留、独占校验和普通退出 | 已排除的本地文件不能请求下载，不能绕过校验强制注销 |
| 上传时只有蓝箭头 | 同时检查原生字节向量、状态列和附加上传图标 9002。不同缩放下用 LUNA 实窗复核 | 开始时置零，使用真实字节更新，完成、出错和重新核对后清除。禁止覆盖其他标记或伪造下载 |
| 已传完，仍在等结果 | 查 `upload-confirm` 和 `field`，交叉核对提交身份与完整父目录 | 不能凭同名、相同长度或进度 100% 确认，不能重发提交 |
| 大文件卡核对，后续文件不动 | 分清分块日志中是否已经写入 `commit-armed`，单文件故障继续处理独立文件。核对与恢复使用独立事件 | 仅在能证明未提交且目标不存在时重排。不能删除日志重试或重放未知结果 |
| 启动提示有未确认操作 | 上传先点「核对上传并继续」。其他意图用 `wps-pending-inspect` 区分 | 保留索引和归档。`wps-pending-clear` 按工作区批量清理，核对 `review_digest`，禁止循环调用 |
| 上传后第一次编辑就生成冲突副本 | 看 `fsha` 是否由空变成摘要，复核同一版本的已确认归档 | 遇到干净占位符须保留上传历史。不能只比较文件大小或忽略不一致的摘要 |
| 失败后仍显示同步中 | 核对 `native/shell.cpp` 的传输位、进度和真实状态列 | 严重错误红叉，冲突和暂时中断黄色警告。系统状态 `8` 可能仍画绿勾，须刷新。主图标未切换才追加 ID 2 |
| 启用按需文件后无法回读 | 核对注册根、目录占位符身份和私有读回目录 | 仅允许当前已验证的注册根。不得全局放行重解析点或强制注销同步根 |
| `remote-directory-delete-hold` 或本地项目消失 | 先核对监听事件与删除设置。未观察到的消失在清点后合并提问，父目录含子项只问一次 | 不把消失当成同意。保护有变化或未选的内容，删除确认按当轮身份复核，结果不明只观察 |
| 批量清单与操作不一致 | 核对 `repair-items-v1` 和 `repair-held-v1` 的会话、偏移、总数及首 20 项 | 最近活动仅为预览。清单收齐且收到终态后静默 5 秒，禁用旧通知和不完整选择 |
| 文件两端都有更改 | 看 `crates/base/src/sync_decision.rs` 与 `windows/sync_conflict_ui.h`。完整的 `conflict-held-v1` 和本轮统计一致才可决定 | 正文默认只看详情。逐文件比新旧，同秒或时间未知都保留。旧通知、改名后同名项和冲突副本均不授权覆盖 |
| 选择远端后 Explorer 仍在转圈 | 核对 WPS 按需目录、下载暂存文件的物理身份、提交后的基线和警告归属 | 保留原文件。只允许当前 WPS 注册根下已核对的目录，不能放宽普通文件替换规则或凭路径清除红叉 |
| 新驱动接入 | 复用 `Review` 或 `Control<T>`，声明能否安全替换或删除，用原驱动提交并复核 | 不能套用 WPS 的删除语义。其他驱动实测列入待办，不能把编译成功记为验收通过 |
| 每分钟重复通知 | 查 `NotificationThrottle` 与 `SYNC OK` | 连续失败按工作区和类别去重，别用标题变化、定时器或 `SYNC START` 重置 |

## 目录速览

- `src/` — Rust 核心同步引擎与 CLI（`cloudsync.exe`）；含 `src/serve/`（`cloudsync serve` 网页/WebDAV/S3 共享服务）、共享组合原语（`crates/base/src/sync_runtime.rs`、`crates/base/src/workspace_paths.rs`）与常驻多实例管道（`src/desktop_ipc.rs`）。
- `crates/` — 从引擎拆出的 workspace crate。`crates/base/`（`cloudsync-base`）是最底层，含文件身份与普通文件访问 `model.rs`、事件协议 `sync_protocol.rs`、传输、策略、Explorer 与 CFAPI 基础调用和分块格式，并用 `crates/base/build.rs` 编译 `native/`。带 `#[doc(hidden)]` 的条目只供引擎内部的 crate 使用，不属于 `cloudsync` 的公共接口。`test-fixtures` 特性只能由 dev-dependencies 启用。上层 crate 的测试编译下层时没有 `cfg(test)`，下层程序代码里的 `#[cfg(test)]` 与 `cfg!(test)` 分支对它不生效。`cargo test` 也会给集成测试启动的程序打开这个特性，所以特性本身不得放开任何检查，要由测试显式调用夹具函数，见 `allow_legacy_projection_in_this_test`。`crates/drives/`（`cloudsync-drives`）是 OneDrive 与 Google Drive 同步引擎，只依赖 `cloudsync-base` 与 SDK，单独测试用 `cargo test -p cloudsync-drives`。`crates/formats/`（`cloudsync-formats`）是存储格式：不可变数据包、大文件分块、预览包与仓库密钥，不含存储客户端与索引。需要完整仓库或 S3 存储的测试留在 `crates/managed/src/preview_pack_repository_tests.rs` 与 `crates/managed/src/immutable_pack_store_tests.rs`，模块路径不变。`crates/store/`（`cloudsync-store`）是存储客户端 `Store`，覆盖本地目录、SFTP、FTP、WebDAV、S3 与网盘，不含工作区与同步逻辑。Direct 的 S3 数据包与分块上传留在 `crates/direct/src/remote_store_direct.rs` 声明的模块中。`crates/engine/`（`cloudsync-engine`）是各同步方式共用的引擎：索引、工作区注册、按需文件、处理器家族准入、历史与回收站日志。工作区退役要先查 WPS 日志，因此留在 `src/workspaces_retirement.rs`。`crates/wps/`（`cloudsync-wps`）是 WPS 同步，单独测试用 `cargo test -p cloudsync-wps`。供本机媒体服务使用的预览留在 `crates/server/src/wps/media.rs`。`crates/direct/`（`cloudsync-direct`）是 Direct 同步及其 S3 分包路径，单独测试用 `cargo test -p cloudsync-direct`。`crates/server/`（`cloudsync-server`）是自建服务端、其客户端与本机媒体预览服务。`crates/managed/`（`cloudsync-managed`）是托管仓库及其分包、分块与流式目录。`crates/restic/`（`cloudsync-restic`）是 Restic 备份与仓库工作区。`crates/serve/`（`cloudsync-serve`）是 `cloudsync serve` 共享服务与虚拟盘挂载。依赖方向由 `scripts/check_crate_layers.py` 检查，新增 crate 须在其中登记。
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
- **发行包** 用 PowerShell 7 和新的暂存目录，按[打包检查](build-verification.md#windows-x64-打包注意事项)核对产物。不能递归打入开发脚本目录、测试样本、`.winml-build` 或 `__pycache__`。先核对随包文件和资源，再发给用户。
- **哈希钉死脚本**：`windows/installer/Validate-ShellGeneration.ps1`、`register-shell-machine.ps1`、`Initialize-MachineRegistration.ps1`、`selection-settings-package-guard.ps1` 和 `InstallerBlake3.ps1` 按 BLAKE3 锁定，以防止管理员安装器执行期间发生脚本篡改或 TOCTOU 提权；修改它们或向 `CloudSyncMachine.iss` 加 `[Files]` 时，必须同步更新哈希钉死值并通过 `windows-machine-stream-hash.ps1` 与 `windows-machine-installer-smoke.ps1`。
- **机器安装与历史升级**　`build.ps1` 先对最终文件计算 BLAKE3，经 ISCC 宏写入安装器。Inno 自带的 SHA-256 仅用来在启动前验证 BLAKE3 工具自身。安装和卸载均在私有临时目录中核验，卸载结束前保留工具与适配脚本供最终清理使用。Windows PowerShell 5.1 通过带标头的二进制标准输入传递原始流，不能经文本管道或重新打开已锁定的路径。
- 新清单使用 `CS-SHELL-GENERATION-2-BLAKE3`，选择设置外部回执为 `Schema=2`、`*Blake3`，参数为 `-SelectionSettingsReceiptBlake3`。仅已有 v1 清单、待退役的旧回执和旧机器根见证读取历史摘要。新摘要失败必须停止，不能改用旧算法重试。相同根同时有两种见证时保留两份并拒绝删除。
- **严禁提权强杀/重启 `explorer.exe`**；重装必须保留 `MachineRegistrationV1\S-*\*.pending` 见证；外层 `SetupLdr` 必须保持 `requireAdministrator`。
- **CFAPI 铁律**：本地监听（`Observer`）必不可少；新建目录及选定根目录必须在 Pass-1 标记 `InSync`（`FILE_SHARE_DELETE`）；父目录用 `!rules.excludes(p)`；`<root>\.cloudsync-work\index` 走 `workspace_paths.rs`。
- **WinUI 铁律**：仅用 `ThemeResource` 画刷；每个 `ContentDialog::ShowAsync()` 必须持 `ModalDialogGuard`/`BoolScopeGuard`；单一顶部 `InfoBar` 报错且不露原始 `[stage/code]`；不得出现没有“强制移除”兜底的死胡同窗口；`ui_language.h` 零重复键；保留图标资源 `#101`、`#201–#245`、`#250–#260` 及 `Assert-ExplorerBounds`；修改 `.ico` 依赖须保持 `app.rc` 的 `OBJECT_DEPENDS`；**所有 WebView2 实例（当前及以后新增）必须统一复用共享数据目录 `%LOCALAPPDATA%\CloudSync\WpsLogin`（其下 `EBWebView`，为兼容性保留目录名 `WpsLogin`），启动时统一调用 `configure_shared_webview2_user_data_folder()`，禁止为单个实例或功能另建数据目录**。
- **大文件分块（V2 Split）自定义大小**：分片大小必须为 `4 MiB` 的正整数倍（`4 MiB ..= 4 GiB`），且触发阈值 `>=` 分片大小。

## 常用构建与验证命令

【强制】遵守[指令集、对齐与性能验收](CPU-ACCELERATION-ZH.md)。无法直接对齐时，记录调用方、地址和步长约束、替代路径、对照测试与实测。禁止仅凭编译开关判定已加速。

```powershell
# 从仓库根目录运行。由 .cargo/config.toml 同时提供 reqwest_unstable 和 x64 AVX2。
# 单独设置 RUSTFLAGS 会覆盖这些参数。见 CPU-ACCELERATION-ZH.md。
$env:CLOUDSYNC_USN_ACCESS = 'off'   # 隔离测试不依赖管理员 USN 权限
cargo test --lib --features webdav-http3 -- sync_runtime sync_protocol workspace_paths desktop_ipc

# 可选，提前构建第三方依赖，排除 WPS SDK 源码。无需在每次构建前执行。
node scripts/prewarm-deps.mjs
# 日常快速编译。可加 --target-dir 指定独立输出目录，仍共享工作区缓存。
cargo fast
# 自定义构建和测试用 cargo cached-build / cargo cached-test，正式发布仍用 --release。
# 缓存隔离、配置匹配和实测记录见 build-verification.md 的“Rust 第三方依赖预编译”。

# WPS 模拟测试须使用独立 TEMP，发布产物禁止启用 owned-wps-loopback-fixture
$env:CLOUDSYNC_CFAPI_TEST = '0'     # 真实注册根只运行排障文档中的精确单例
cargo test --locked -p cloudsync --features owned-wps-loopback-fixture,webdav-http3 --test wps_mock owned_loopback_ -- --test-threads=1

# C++ / WinUI 3（需在 vcvars64.bat 环境中）
cmake --build windows/build-release --config Release

# 安装器自测（不改本机注册表）
pwsh -NoProfile -ExecutionPolicy Bypass -File tests/windows-machine-installer-smoke.ps1 -SelfTest
# windows-machine-stream-hash.ps1 限定专用目录与参数，先查维护注意事项 §6.1
```

更完整的命令、参数、C++ 测试入参与 CI `TEMP` ACL 前置说明见 [docs/MAINTENANCE_AND_GOTCHAS.md §6](MAINTENANCE_AND_GOTCHAS.md#6-安装程序安全红线与构建ci-注意事项)。
