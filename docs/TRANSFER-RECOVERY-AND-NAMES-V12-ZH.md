# 共享传输、旧文件恢复和扩展名规则 · 0.1.2

新版补充见 [0.1.4 共享进度、快捷方式和恢复边界](WINDOWS-CLOUD-RECOVERY-V14-ZH.md)。

本页说明 2026-12-31 对 Windows x64 桌面与共用 Rust 传输层的修改。旧版 [WPS EXE 排查记录](WPS-EXE-AND-SHARED-PROGRESS-V11-ZH.md) 保留原样，其中的真云端回执只适用于当次构建。

**后续修复**　[0.1.3 桌面修复与复测](DESKTOP-RECOVERY-V13-ZH.md)补充目录状态、连接测试、批量上传、压缩等级、文件历史和媒体服务。0.1.2 的原始 PUT 测试和多文件调度存在已复现的问题，优先使用后续构建。

## 遇到类似问题时

| 现象 | 程序采取的操作 | 需要用户决定的事 |
|---|---|---|
| 旧文件在启动前后一直显示同步中 | 对已列出的同一对象核对本地内容、文件身份和远端版本，在处理后续失败文件之前修复可证实的状态。未发生传输时不记一条“已上传” | 一般无需操作。当前工作区应保持已连接 |
| 上传字节已到总量，服务端确认未返回 | 保留待核对记录和原件。先查收据与当前版本，证据足够时直接结算。需要时只读下载并比较完整内容 | 若仍提示“核对上传并继续”，直接使用通知或同一个处理入口。无需删除索引，也无需先清空记录 |
| 服务拒绝或无法识别上传票据 | 将确定性拒绝显示为错误，保留原文件和诊断阶段。网络瞬断、暂时限流、冲突等待决定按警告显示 | 根据具体提示重试、重新登录或更新客户端。更改文件名不能解决权限、网络或签名票据问题 |
| 频繁遇到限流、超时或并发分块失败 | 先降低后续任务的并发上限，连续遇到压力时合并提示 | “降低并发并保存”使用当前工作区已保存的值生成建议，或者打开传输设置手工调整 |
| 启动时发现文件或文件夹不见了 | 扫描完成后汇总询问。连续观察到且身份、权限、删除策略都允许的正常删除不重复询问 | 可在通知里选择删除或恢复，也可查看详情再选部分项目。不要把父目录提示当作删除整棵树的授权 |

已核对过的真实 WPS 上传包含直接以原名上传并读回的 EXE。大文件曾遇到部分分块返回 HTTP 409。以上不能推出所有租户都接受任意类型或大小的文件。具体要看上传票据、分块、合并和文件提交的阶段记录。Windows 对本地文件的访问拒绝、共享冲突和防护拦截也应单独处理。

## 并发设置与协议边界

| 设置 | CLI | 默认值 | 允许范围 |
|---|---|---|---|
| 同时传输的文件 | `--parallel-files` | 4 | 1–8 |
| 单文件并行分块上限 | `--file-threads` | 8 | 1–16 |
| 开始增加并发的大小 | `--thread-threshold-mib` | 32 MiB | 1–4096 MiB |
| 下一档的大小倍率 | `--thread-growth` | 4 | 2–16 |

旧参数中的 `threads` 仅用于兼容已有配置。并发单位是协程中的**在途请求**。物理对象小于阈值时使用 1 路，每跨过一次阈值乘倍率就增加 1 路，上限还受分块数量、后端能力和临时退让影响。在默认设置下，1、100、1000、10000 MiB 对应 1、2、4、6 路。分拆后的独立成员可以各占一个文件名额，每个成员再按自己的大小计算分块上限。多个逻辑文件放入同一包只占一个物理对象，包内条目不会各开一组网络请求。压缩、加密连续流和有序会话不能在任意偏移并发写。

| 后端 | 单个文件上传 | 单个文件下载 |
|---|---|---|
| CloudSync 原生 | 可独立寻址的数据块 | 可独立校验的数据块 |
| WPS 365 | 符合条件的新分块上传，受服务分块协议和会话状态限制 | 对可锁定版本且返回严格区间的普通文件并发读取 |
| OneDrive、Google Drive | 恢复会话按服务要求顺序发送 | 满足版本和区间条件时并行 |
| S3 | 具备条件的 multipart 对象 | 可确认对象版本和区间时并行 |
| WebDAV | 单对象请求 | 取决于服务器和版本条件 |
| 本地、FTP、FTPS、SFTP 和归档 | 保留各自的对象复制、流、独占会话或仓库语义 | 保留各自读取约束 |

以运行时 `transfer-capabilities-v1` 与 [逐驱动矩阵](TRANSFER-AND-EXPLORER-V9-ZH.md) 为准。多文件并行、单文件分块并行、断点续传和跨版本只传改动块分别判断。驱动无法保证安全并行时要在设置中说明原因。除 WPS 和共享组件外，其余后端的联调按要求列为待办。

### 遇到失败

- `crates/base/src/transfer/backoff.rs` 分开限制文件和单文件分块。可识别的网络压力只影响以后调度的工作，逐档减半，最低为 1。自最近一次压力起 15 分钟后，下次查询恢复配置上限。不会在后台永久修改偏好。
- WPS 新建上传的并行分块被 409 拒绝时，先等同组请求结束，只串行补发明确拒绝的块一次。已成功的块不重发。后续同一会话的上传暂时串行，下载保持自己的上限。断连、提交结果不明、内容变化不能套用此规则。
- 若服务端忽略 Range，废弃当前不可靠的组合结果。只有驱动能从同一版本安全重读时才走顺序读取。大对象不能为了回退全部读入内存。超时、取消、权限和内容校验失败不能统一当作“可以重试”。
- `transfer-backoff-v1` 传递生效中的上限、是否建议保存及是否暂时串行上传。一个压力周期只提醒一次。用户确认前验证工作区、通知令牌和配置，保存时不得覆盖未提交的其他编辑。

## 更改扩展名

这项功能默认关闭。示例使用三字符后缀 `.csy`，每个命中名称只多四个字符（含点）。可自选后缀，使用前应检查目标端的文件关联、长度限制和已有文件。在“前处理器”里打开“更改扩展名”，输入 `exe=csy,msi=csy`，保存并重新连接。命令行传 `--extension-map "exe=csy,msi=csy"`。相同工作区的其他设备也要使用相同规则。

| 本地名称 | 云端名称 | 说明 |
|---|---|---|
| `Setup.EXE` | `Setup.EXE.csy` | 保留原名称和大小写 |
| `Setup.EXE.csy` | `Setup.EXE.csy.csy` | 原名已经带有后缀时再追加一次，反向只去掉一层 |
| `folder.exe/readme.txt` | `folder.exe/readme.txt` | 仅处理文件的最后一段 |
| 已由名称加密器生成的文件名 | 原加密结果 | 不再追加后缀 |

每条规则的两端均为 1–24 个 ASCII 字母、数字、下划线或连字符，首字符为字母或数字，可写前导点。扩展名匹配忽略大小写。最多 32 条，重复的源名、会再次触发规则的后缀、目录分隔符和过长结果均应拒绝。映射只影响远端名称，内容、校验、排除、冲突处理和本地活动使用原来的逻辑文件。仅加密内容仍可映射。名称已经加密则由 `NameMode` 或该存储布局直接跳过。此功能不提供加密或访问控制。

共享规则在 `crates/base/src/extension_rules.rs`。桌面按 `supports_extension_map` 开放 WPS、OneDrive 和 Google Drive 的普通文件工作区。启动前和后端接收参数后各校验一次。保留已绑定的对象 ID、父目录、真实远端名和本地名，停用规则不会批量重命名或重传。**初次连接另一台没有基线的设备时**，云端已有的 `a.exe.csy` 与规则生成的名称本身无法区分。启用前检查现有同名对象。两个云端条目映射到同一路径时应停止该操作，禁止猜测、覆盖或删除。按对象路径寻址、备份和内部布局要先补全反向寻址与旧映射迁移，不能只把后缀拼进上传请求。

## 旧文件状态与 Explorer

1. 重新枚举后先比对对象、原有版本、大小和内容。失配的旧 FileID、普通文件与云文件之间转换时留下的合成摘要，都不能独自证明文件改过或未改过。只有可信的同一对象才可重绑。已排除、有冲突或正在等待确认的路径要保留其独立状态。
2. WPS 旧记录可能显示原版本且没有新版尝试标记。核对本地锁定内容、私有归档、同版本云端全量读取和第二次元数据观察一致后，可记录为观察到的版本。不能凭大小或文件名确认成功，不能伪造一次新的业务提交。重连时旧记录的核对与其它文件的上传失败互不遮盖。
3. 普通文件传输统一经过 `crates/base/src/transfer/file_progress.rs` 和 `crates/base/src/transfer/explorer.rs`。每个文件按原生身份缓存，开始、首个有效的中间样本、结束和错误分别处理。中间进度合并，发布失败不能写入“已发送”缓存。失败和完成均清理本次临时进度，替换过的目标不能继承旧对象的错误。
4. [微软 CloudMirror 示例](https://github.com/microsoft/Windows-classic-samples/blob/main/Samples/CloudMirror/CloudMirror/Utilities.cpp#L520-L578) 示范了易失属性 `PKEY_StorageProviderTransferProgress` 和 `PKEY_SyncTransferStatus`。本项目按“已完成、总量”发布，不伪造 Cloud Files 取数回调。进度可见性受 Explorer 版本、视图和状态列宽度影响。保留状态属性 9002 的上传百分比及资源 250–260，已核对的文件显示正常系统状态。验证必须同时看实际 Explorer 视图和 Shell 属性。
5. 资源管理器刷新使用 [SHChangeNotify](https://learn.microsoft.com/en-us/windows/win32/api/shlobj_core/nf-shlobj_core-shchangenotify) 合并通知。后台子进程创建使用 [STARTF_FORCEOFFFEEDBACK](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/ns-processthreadsapi-startupinfow) 避免触发 Windows 启动反馈。禁止为每次进度刷新启动辅助进程。单次发现系统忙碌光标不构成具体进程的归因。

## I/O 审查清单

- `sdk/transfer-io` 提供共享 Tokio 调度、异步 HTTP、文件句柄和子进程输出。文件批次和分块均采用有界协程。保留借用式 SDK 回调时，通过同一所有者上的协程挂起等待。禁止每文件或每块创建线程、用 Rayon 做 I/O 或在阻塞池里跑同步网络和普通文件读写。仅允许已读入内存的哈希、压缩等纯计算使用计算池。持有普通互斥锁时不得挂起等待另一个依赖该锁的任务。
- 稳定版 [Tokio 文件接口](https://docs.rs/tokio/latest/tokio/fs/index.html) 的常规文件读写使用阻塞池。Windows 传输数据使用 `FILE_FLAG_OVERLAPPED`，通过 [CreateThreadpoolIo](https://learn.microsoft.com/en-us/windows/win32/api/threadpoolapiset/nf-threadpoolapiset-createthreadpoolio) 绑定系统完成端口。每次 [StartThreadpoolIo](https://learn.microsoft.com/en-us/windows/win32/api/threadpoolapiset/nf-threadpoolapiset-startthreadpoolio) 后按提交结果区分回调和立即失败。请求持有自己的缓冲区、偏移和文件所有权，取消等待也不能提前释放。共享读写按原句柄重开，独占或禁止回取的路径从首次打开就使用重叠句柄，不能放松共享锁或改按路径重开。
- Cloud Files 取数回调必须复制借用数据并持有连接活动引用，队列满时完成失败，不能等待空位。固定、释放空间和重新下载使用重叠操作与完成通知。参考 [CfHydratePlaceholder](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/nf-cfapi-cfhydrateplaceholder) 和 [CfSetPinState](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/nf-cfapi-cfsetpinstate)。实际缓存操作的进度和终态分别记入桌面，队列与普通文件并发名额分开。
- 连接、重试、计时器和区间响应使用 Tokio。SFTP 配合 [libssh2 的阻塞方向](https://docs.rs/ssh2/latest/ssh2/struct.Session.html#method.block_directions) 和 [TcpStream 读写就绪](https://docs.rs/tokio/latest/tokio/net/struct.TcpStream.html#method.try_io)，只在返回暂时不可读写时继续原操作。Windows 进程输出和桌面通知事件用 [Tokio 命名管道](https://docs.rs/tokio/latest/tokio/net/windows/named_pipe/struct.ServerOptions.html)。事件管道故障不允许切到 stdout，界面也不允许切回经典气泡。
- Linux 文件传输路径使用 Tokio 驱动的 io_uring 队列。系统或沙箱拒绝时应报告不可用。不得悄悄切到一组阻塞线程。跨平台交接见 [Serve 待办](SERVE-LINUX-SYNC-DRIVE-HANDOFF-ZH.md)。
- macOS 文件传输路径使用系统的 `dispatch_io`（`sdk/transfer-io/src/macos_file.rs`）。Darwin 没有磁盘文件的完成队列：POSIX AIO 不能通知 kqueue，默认每进程只允许 16 个请求。`dispatch_io` 由系统调度，每块磁盘同一时刻只执行一个操作，本项目不创建线程。通道持有句柄的独立副本，完成通知到达前不释放缓冲区。通道会把创建时的文件游标加到每个偏移上，实现中已抵消，改动时保留 `contract_tests` 的非零游标用例。
- macOS 同一磁盘一次只向系统提交一个请求。某个请求以 `EBADF` 失败时（访问模式不符，或网络共享丢失句柄），系统会结束该磁盘上排队的所有请求，并把它们报告为成功：丢失的写入看似完成，丢失的读取看似文件结束。完成回调无法识别这种情况，因为系统此时不给出剩余数据。排队由完成通知推进，不依赖等待者被轮询。不要为了并发放宽这一限制；契约测试 `failing_requests_leave_other_files_alone` 检查它。
- 协议提交、SQLite 索引事务、身份和 ACL 复核、系统元数据、持久化屏障、Shell/COM 调用与外部库需要分别审查。本次数据通道改造不能推导出进程所有系统调用都不会阻塞。禁止用异步外层签名代替真实调用链检查，也不能为了“全异步”删掉原有持久化或身份检查。

Windows 桌面端接收事件与子进程标准管道的所有权和取消约定见 [0.1.4 进程管道](desktop-ipc.md#desktop-pipe-ownership-in-014)。`Exclusive::reader()` 和 `writer()` 都持有 IOCP 文件对象的强引用。完成最后一次读写后须释放游标，再通过原持有者复核身份和权限并执行受保护的操作。Windows 按句柄删除时，最后一个引用关闭前文件名可能仍存在。禁止用延时、重复删除或忽略路径占用来掩盖引用未释放。

### 协程和监听回归

- 共享调度入口是 `sdk/transfer-io/src/coop.rs`。在已有 Tokio 任务中直接 `await`，需要调用同步 SDK 回调时用有界的 `task` 或 `dispatch` 入口。同步入口的 `wait`、`wait_on` 可挂起含同步访问者的 Future。只有内部的无回调文件读写允许使用 `wait_file` 快速路径，它在系统完成通知到达前只停住调用线程，因此可在已驱动 Tokio 运行时的线程上调用，但会占住该线程，异步代码仍应优先用 `task` 或 `dispatch`。`wait`、`wait_on` 依赖运行时推进网络和定时器，不要在另一个 Tokio 任务里直接调用这类同步最外层入口。
- `corosensei 0.3.4` 启动协程时对传入对象有 1024 字节限制。含内部缓冲区的子进程或网络 Future 可能超过这个大小。借用的 Future 在调用端固定，转交指针。拥有的闭包或批次成员使用堆分配。新增入口要复测 8 KiB 捕获、嵌套调用、取消、异常展开和线程局部状态恢复。取消等待不会撤销已提交的写请求，确认在途写入已收尾后才能发布文件。
- 监听回调将路径和删除证据与单槽唤醒信号分开保存。锁争用、监控断档和监听溢出会使删除证据失效。唤醒用 `try_send` 合并，消费者只清一个信号，突发变化仍服从最长等待和取消。监听器失效时要等满剩余轮询间隔，禁止对已断开的接收端反复立即重试。
- 同一执行器上的两个请求不能同步等待对方持有的锁。Restic 按需读在会话忙时让出执行器。更新会话先在锁内替换，解锁后再释放旧会话，防止释放逻辑反过来等待同一个执行器。
- 活动面板按[文件类型取图标](windows-explorer-status-acceptance-zh.md#最近活动的文件类型图标)。仅将简单扩展名、文件夹标志和显示尺寸送入共享缓存。上传进度、同步问题和文件类型图标互相独立。静态检查拒绝把实际文件、内嵌图标或缩略图作为这条路径的数据源。

### 仍需单独迁移和验收的部分

1. 外部索引程序（`crates/server/src/indexer_pipe.rs`、`crates/server/src/document_indexer.rs`）：**2026-12-31 已加固 `PIPE=2` 环境变量 fail-closed（`select_pipe_env`）并补齐 4 项 Windows IOCP `PIPE=2` 集成测试**（`tests/document_indexer.rs` 5 passed，lib 21 passed）。旧版 `PIPE=1` 仍隔离在 `legacy` 模块中，与外部真实 DocumentIndexer 父进程联调仍待办。
2. Linux `io_uring`（`sdk/transfer-io/src/linux_file.rs`）：**2026-12-31 已修复初始化静默失败（改为同步握手 fail-closed 并保留真实 errno）、新增 `validate_range` 边界校验、取消跳过与异步 `close().await`**；Windows `cloudsync-transfer-io` 14 passed，`cargo check --target x86_64-unknown-linux-gnu -p cloudsync-transfer-io` 零错误通过，Linux 实机运行待验收。
3. `rustic_core 0.13.0`：CloudSync 自有读写/锁/导出/校验路径已确认全部经由 `sdk/transfer-io` 与共享 Tokio（`CLOUDSYNC_RESTIC_NO_CACHE=1` 可关闭上游缓存），但上游 `rustic_core` 内部无 `async fn`/`tokio`，`archiver.rs`、`blob/{packer,tree}.rs`、`backend/{cache,decrypt,ignore,local_destination}.rs`、`commands/{check,copy,prune,repair,restore}.rs`、`index/binarysorted.rs`、`repository/warm_up.rs` 仍使用 `std::thread::spawn`/`rayon`/同步 `std::fs`。
4. Windows 文件身份和安全描述符查询、SQLite 事务、落盘屏障、Shell/COM 及系统名称解析需要单独衡量。这里的检查约束应用实现的传输工作，不承诺整个进程完全没有同步系统调用。真实云账号与 Linux 部署的端到端验收仍为待办。

## 2026-12-31 的增量验收

证据以工作树内 `target/p0-20261231/` 为起点。隔离回环使用合成文件和受控响应。正式包不能开启 `owned-wps-loopback-fixture`。

- `win-evidence/recent-shell-icons-20261231T0542Z/` 记录 175% 缩放下的六种系统图标、面板重开、释放空间和重新下载的起止状态。另含长路径混合选择、窄窗口、扩展名映射和降低并发建议。保存建议以已保存的设置为依据，保留更低的未保存选择。查看 `trace.log` 与同名 BMP，不要用测试窗口判断云服务连接结果。
- `rust-dev-evidence/luna-transfer-io-lib-v5.log` 中的 12 项已通过，包括 128 个嵌套任务重叠、子进程双管道、独占句柄、追加记录、回调重入及大对象传递。v3 中子进程测试暴露了初始栈对象过大，v4 的泛型递归导致编译失败。v5 同时覆盖两处修复。
- `win-evidence/post-shell-icon-regression/` 保存了经典通知禁用、后台启动准入和传输检查。扩充托盘图标规则后再次运行的结果在 `v12-preflight-dev-transfer-io-policy-final.log`。
- `win-evidence/notification-live-v12/{mta,sta}/` 的 `stdout.txt` 和 `exit-code.txt` 记录了两种线程模型下的 Windows 通知中心实测。独立测试身份使用静默投递，均退出 0。检查了混合删除清单、冲突下拉菜单、上传核对、重试、过期选择和路由，清理各自的测试组。STA 的 `Show` 返回 0。此项不证明真实工作区在管理员启动、系统禁用通知或账号受组织策略限制时也能投递。投递失败时只保留应用内的统一处理入口。
- `v12-preflight-dev-cargo-check-configured.log` 在设置 `RUSTFLAGS=--cfg reqwest_unstable` 后通过 Windows x64 的 `--lib --bins --features webdav-http3,resident-preview-worker` 检查。常驻预览组件在核对内容时从已持有的只读句柄按位置读取，不能移动交给预览进程的游标。
- `0.1.1` 预览安装包只有早期改动，SHA-256 为 `8fdd62a6c97cf10dfa4a57eeeb751e9c93a30a499d63f74c37a42ca373e8ebb9`。其回执保存在 `v12-preview-build/package-verify.json`。请按[版本和校验说明](build-verification.md#配套分发与校验)区分两个批次。

## 维护者速查：进度、取消、提交与 IPC

- `crates/base/src/sync_runtime.rs` 公共同步循环：停止、断开、暂停变化、手动同步四类唤醒有固定业务优先级。暂停时仍保留手动请求，不由观察函数消费；由当前循环的所有者决定何时确认/消费。等待前后共用同一判断，防止唤醒和防抖阶段分叉。
- `crates/base/src/transfer/file_progress.rs` 的累计最高水位与 UI 的 250 ms 节流独立。首次、完成事件不应被节流隐藏；按实际写入字节计数，短写、重试、收到响应和服务端完成是不同证据。`file_window.rs` 降低有效并发只影响后续入场，已入场工作仍须收尾。释放窗口并不能证明远端取消或提交。
- `sdk/transfer-io` 的 IOCP 请求对象和缓冲区必须活到内核完成通知，包括提前返回、取消与调用者不再等待；流式 HTTP 的块大小只是单次提供边界，非总内存上限或远端接收回执。普通 `flush` 与持久化屏障不同，提交前依据实际阶段的 `sync_all` 及协议确认，不能用一个字节计数代替二者。
- `windows/desktop_ipc.h` 有快速通道和并发辅助通道，锁顺序固定 fast→shared；慢 I/O 不占用通用共享锁。退出时使用单独的退休请求对象，头部短读写共享一个截止时间；CancelIoEx 返回不等于操作已完成，保留管道、OVERLAPPED、事件和缓冲区，直到观察到内核完成。IPC 失败只证明未取得响应，不证明写请求未执行，按具体操作的 revision/receipt 决定是否回退重试。
- 共享逻辑调整须同时检查 Direct、WPS、Google Drive、OneDrive 等适配器的使用边界，不复制一套仅供应商专用的通用策略。历史测试是原版本范围证据，不自动覆盖本次工作树。此次公共唤醒、恢复布局及规则匹配新增定向测试；完整当前树编译和实机回归仍须补齐。修改接口或设计细节时同步维护本文件和 AGENTS.md。
