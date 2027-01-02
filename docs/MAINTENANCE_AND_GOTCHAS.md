# CloudSync 维护注意事项、核心不变量与踩坑指南

本文记录 CloudSync 跨 **Rust 同步引擎 / 原生 Win32 & CFAPI / 多管道二进制 IPC / WinUI 3 桌面端 / 机器级安装程序 / CI 构建** 的全部硬性不变量与实测踩坑经验。日常入口导航见 [AGENTS.md](../AGENTS.md)，新增存储后端步骤见 [ADDING_A_STORAGE_BACKEND.md](ADDING_A_STORAGE_BACKEND.md)，2026-12-30 关键缺陷审计见 [AUDIT-CRITICAL-FIXES-20261230-ZH.md](AUDIT-CRITICAL-FIXES-20261230-ZH.md)。

---

## 1. 可组合共享层（组合优先于最小公分母 Trait — 零特性损失）

禁止强行将所有后端塞进一个大一统 Storage Trait。WPS 的 Cookie 续期与 KS3/OBS 票据、OneDrive Graph delta、Google Drive Changes API、S3 条件写与分片路由、Restic 加密 pack 锁均需完整保留；跨驱动能力通过正交原语组合复用：

### 1.1 Rust 共享原语

| 模块 | 核心导出符号与职责 |
|---|---|
| `crates/base/src/sync_runtime.rs` | - `ControlFiles`：统一消费 `stop.request` / `sync.request` / `pause.request` / `detach.request`。内置 Windows `ERROR_SHARING_VIOLATION (32)` 重试（10 × 25 ms）、暂停期间保留 `sync.request`、`pause_requires_interrupt()` 读失败 fail-closed 中断。禁止裸调 `fs::remove_file(&stop)`。<br>- `RetryBackoff`：带上限指数退避（`record_ok` / `record_err` / `next_wait`）。<br>- `wait_until_next_pass` + `WaitConfig` + `WaitHooks`（`external_stop` / `poll_remote_hint` / `on_idle_tick` / `confirm_local_change`）：统一本地防抖监听、控制文件检查、远端变更提示与空闲维护。<br>- `classify_missing_side` + `ThreeWayDeletePolicy` + `MissingSideAction`：三向缺失/删除纯函数分类器，防止禁删时“僵尸复活”（`RetainBaselineNoResurrect`），双端缺失时清理陈旧基线（`ClearBothMissingBaseline`）。<br>- `parse_retry_after` / `parse_retry_after_at`（秒数与 RFC 9110 日期）与 `jittered_backoff`。 |
| `crates/base/src/sync_protocol.rs` | 守护进程 → 桌面端事件唯一真源：`CSAE` v1 二进制命名事件管道（`CLOUDSYNC_EVENT_PIPE` 启用时 fail-closed，失败严禁回退 `stdout`）；独立终端 CLI（未设 `CLOUDSYNC_EVENT_PIPE`）输出人类可读 `stdout`；含 `EventKind (1..=6)`、`ItemKind::{File, Dir}`、`EventSink`。 |
| `crates/base/src/workspace_paths.rs` | 路径规范化与重叠校验唯一真源：`strip_verbatim_prefix`（剥离 `\\?\UNC\` 与 `\\?\`）、`paths_overlap`（双向、组件级、Windows 大小写不敏感）、`is_reserved_internal_index`、`validate_ordinary_state_layout`（仅允许外部独立 `StateLayout::External` 或精确 `<root>/.cloudsync-work/index` 即 `StateLayout::ReservedInternal`）。 |

### 1.2 C++ 共享原语（`windows/`，纯 Win32/C++20 + STL，零 WinUI 依赖）

- `windows/desktop_ipc.h`：常驻多实例命名管道二进制 RPC 客户端（`CSIP`/`CSRP` v1，Channel A + Channel B 池化）。
- `windows/binary_event_pipe.h`：`CSAE` v1 命名事件管道服务端与流式增量帧解码器 `FrameDecoder`。
- `windows/process_runner.h`：唯一允许的子进程运行器（`UniqueHandle`、`quote_windows_arg`、`SanitizedEnvBlock`、`StderrMode::SeparatePipe`、并发读取与退出后全量排空）。
- `windows/provider_registry.h`：唯一规范的 `constexpr` 存储后端能力表（`WorkspaceMode`、`ProviderDescriptor`；注意持久化整数 `4` 为故意保留的空洞）。
- `windows/ui_guards.h`：`BoolScopeGuard`（RAII 作用域布尔锁）、`GenerationGuard`（单调 `uint64_t` 异步代数取消令牌）、`strip_verbatim_prefix`、诊断与日志密钥脱敏。

---

## 2. 强制多管道二进制 IPC 规范与踩坑

### 2.1 控制/查询类 RPC：常驻 `cloudsync.exe ipc-server`（`CSIP`/`CSRP` v1）

- **协议位置**：`src/desktop_ipc.rs` <-> `windows/desktop_ipc.h`。
- **帧格式**（全小端，UTF-8 字符串前导 `u32` 长度，布尔 `u8`，请求最大 `64 KiB`，响应最大 `4 MiB`，最多 `MAX_CONCURRENT_CLIENTS = 16`）：
  - 请求头（12B）：`CSIP` + `version=1` + `op` + `reserved=0 (u16)` + `payload_len (u32)`。
  - 响应头（12B）：`CSRP` + `version=1` + `status (0=OK,1=ERROR,2=UNKNOWN_OP,3=BAD_REQUEST)` + `op` echo + `reserved=0 (u8)` + `payload_len (u32)`。
- **Opcode 表**：

| Opcode | 常量 | 说明 |
|---:|---|---|
| `1` | `OP_MOUNT_STATUS` | 空请求 → 二进制 `updated_at`、活跃与陈旧挂载列表（Channel A） |
| `2` | `OP_SHELL_LOOKUP` | 路径 → 二进制 `ShellSelectionWire`（Channel A） |
| `3` | `OP_STORAGE_USAGE` | 仅本地 `root` → 二进制容量报告（Channel A，兼容旧调用） |
| `4` | `OP_QUIT` | 广播关闭信号，优雅退出所有空闲实例 |
| `5` | `OP_STORAGE_USAGE_V2` | `root`/`storage`/`state`/`StorageUsageKind`/`server_url`/`restic_repo`/瞬态 `secret` → UTF-8 JSON `UsageReport`（Channel B） |
| `6` | `OP_PROCESSOR_POLICY` | 普通工作区 `processor-policy` JSON 请求/响应（Channel B） |
| `7` | `OP_WPS_INSPECT` | WPS 空间/目录树巡检 JSON 请求/响应（Channel B） |
| `8` | `OP_CLI_JSON_RPC` | 严格白名单结构化 RPC 派发（禁任意 Shell 执行，Channel B） |

- **并发与锁序（零队头阻塞）**：
  - **Channel A**（`g_fast_mutex`）：持久化快速通道，专供毫秒级元查询。
  - **Channel B**（`g_mutex`）：池化并发通道（`g_aux_pool` 上限 `4` + `g_inflight_aux` 计数）；**实际管道读写 I/O 不持有任何互斥锁**，慢速网络 RPC 永不阻塞 Channel A。
  - **严格锁序**：同时需要两把锁时必须 **先 `g_fast_mutex` 后 `g_mutex`**，严禁反向加锁。
- **安全与退场踩坑**：
  - 同用户 DACL、`reject_remote_clients(true)`、`first_pipe_instance(true)`（仅首个监听实例；后续多实例 `false`）。
  - 服务端进程剥离环境敏感变量；单次请求瞬态密钥在 Rust 端用 `Zeroizing`、C++ 端用 `SecureZeroMemory` 立即擦除。`CLOUDSYNC_MANAGED_MASTER` 绝不进入公共 `ipc-server`。
  - 工作区退场前必须调用 `desktop_ipc::quiesce_for_retirement()`（返回 `ready` / `busy` / `uncertain`），检查 `g_inflight_aux`。
  - **OVERLAPPED 栈释放竞争**：`CancelIoEx(pipe, &ov)` 后必须调用 `GetOverlappedResult(pipe, &ov, &ignored, TRUE)` 等待异步 I/O 彻底收敛后才允许函数返回释放栈上的 `OVERLAPPED`！

### 2.2 长驻同步守护进程事件（`CSAE` v1 + `CSAP` v2）

- **`CSAE` v1**（`crates/base/src/sync_protocol.rs` <-> `windows/binary_event_pipe.h`，环境变量 `CLOUDSYNC_EVENT_PIPE`）：
  - 12B 小端头：`CSAE` + `version=1` + `kind` (`1=SyncLifecycle`, `2=SyncError`, `3=SyncSummary`, `4=Activity`, `5=Transfer`, `6=ProviderNotice`) + `flags=0 (u16)` + `length (u32, <=4 MiB)` + UTF-8 JSON。
  - `Activity` **必须**携带显式 `"kind": "file" | "dir"` 以及删除前的真实文件大小（`l.size.max(b.size)`），否则桌面端会把无扩展名已删文件误渲染成文件夹、把带点目录误渲染成文件。
  - WPS 的 `wps-pending-upload` 记录本轮失败后仍有未确认上传的路径，`wps-upload-verified` 表示该路径已通过独立核对。后者仅撤销同路径的旧待确认提示。完整同步通过后才能发 `SYNC OK`。不要把活动记录中的最后一个路径套到另一个错误上。
  - **`stderr` 只做人类可读诊断日志**；**全面禁止回退 `stdout`**——只要设置了 `CLOUDSYNC_EVENT_PIPE`，管道连接或写入失败必须 fail-closed 直接报错（记录诊断日志至 `stderr` 并保持断开失败态），严禁静默降级打印协议行到 `stdout`。仅未设置 `CLOUDSYNC_EVENT_PIPE` 的独立终端 CLI 才打印人类可读 `stdout`。禁止把 `SYNC STATUS` / `SYNC ERROR` 分开写到 `stdout` 和 `stderr`。
- **`CSAP` v2**：独立传输进度建议管道（`crates/server/src/transfer_advisory_v2_writer.rs` <-> `windows/transfer_advisory_v2/`），不阻塞 `CSAE` 控制事件。

### 2.3 隔离短生命周期子进程（`windows/process_runner.h`）

- 仅允许用于 `CLOUDSYNC_MANAGED_MASTER` 密钥隔离与 post-quiesce 退场清理（**禁止**作为桌面端常驻二进制管道失败时的 `stdout` 回退）。
- **严禁手写 `CreateProcessW` + `PeekNamedPipe`**，避免历史上反复出现的 3 个 bug：
  1. `hStdError` 合并到 `hStdOutput` 导致警告日志污染 JSON（必须用 `StderrMode::SeparatePipe`）；
  2. 子进程秒退时未继续排空管道导致尾部 JSON 截断（必须在 `WAIT_OBJECT_0` 后继续 `PeekNamedPipe`+`ReadFile` 直至 `ERROR_BROKEN_PIPE`）；
  3. 命令行尾部反斜杠与双引号转义错误（必须用 `CommandLineToArgvW` 兼容的 `quote_windows_arg`）。

### 2.4 Explorer Shell 与缩略图命名管道

- **资源管理器状态列**。失败终态需结束字节进度并写 `PKEY_SyncTransferStatus`。资源管理器主图标另由 `PKEY_LastSyncError` 和 `PKEY_LastSyncWarning` 等属性决定。不要把 `StorageProviderState` 当成可写的传输位。严重错误用 `STS_HASERROR` 红叉，冲突、表示待核对及暂时中断用 `STS_HASWARNING` 黄色警告。私有状态码 `7` 为重试警告，`8/9` 分别解除已核对的错误或重试警告。普通成功使用的 `0` 只清传输位。不要用 `6` 清掉其他发布者的诊断。系统汇总状态 `8` 在真实 Explorer 中仍可能只画绿勾。再次发布安全可写的空诊断属性组可刷新主警告。主图标不能呈现故障时才追加 ID 2 红叉或黄色警告，避免双图标。必须保留同一对象的其他徽标。详见 [Explorer 验收边界](windows-explorer-status-acceptance-zh.md)。
- **Explorer 右键冲突/待处理决策**：`CloudSyncShell.dll` 提供子命令 `解决同步冲突 / 待处理项…`（`--shell-conflict-decision`，`WM_COPYDATA 0x43534836`），在桌面端弹出独立 WinUI 3 窗口（`windows/quick_conflict_decision_window.h`）直接完成保留副本/归档、复制核对与 WPS 待确认记录清理恢复。
- **安装完成启动 `admission.lock` 竞态**：`windows/installer/CloudSyncMachine.iss` 在 `CurStep = ssDone` 立即调用 `ReleaseAdmission()`（避免 `[Run]` 启动 `CloudSyncDesktop.exe` 时仍被锁住），同时 `windows/machine_install_admission.h::lease::acquire()` 在 `ERROR_SHARING_VIOLATION`/`ERROR_LOCK_VIOLATION` 上执行 25 × 200 ms 有界重试。
- **`CloudSyncShell.dll::GetState`**：直读 `HKCU\Software\CloudSync\Desktop` 与本地状态文件（~0.2 ms，零 Desktop/Agent 往返）；本地路径使用零 I/O 规范化。
- **`CloudSyncShell.dll::Invoke`**：仅在用户点击菜单时通过 `CloudSyncDesktop.exe --shell-*` 唤醒现有实例（`WM_COPYDATA`）并中转。
- **`CloudSyncThumbnail.dll`（`native/shell_thumbnail.cpp`）**：
  - 优先连接命名管道 `\\.\pipe\cloudsync-media-<32hex>`（`crates/engine/src/listener.rs` / `crates/server/src/server.rs` `--pipe` 与 `--listen` 可同时运行）：同用户 + `SYSTEM` 受保护 DACL、低完整性标签 `S:(ML;;NW;;;LW)`（允许低权限 COM Surrogate 连接）、`reject_remote_clients(true)`、客户端验证 `GetNamedPipeServerProcessId == endpoint.pid` + DPAPI `CloudMediaToken` Bearer 头。
  - **Fail-Closed**：只要 `cloud-media.endpoint.json` 含 `"pipe"` 字段，管道连接或 PID 校验失败必须直接报错，严禁静默回退到 WinHTTP `127.0.0.1`（TCP 仅在旧版桌面端完全不含 `"pipe"` 字段时兼容使用）。
  - 回环 TCP `127.0.0.1` **仅**留给需要 HTTP URL 与 `Range` 的 WebView2 / 媒体预览面板。
  - 纯云端占位符在远端缩略图失败时**严禁**打开本地文件解码（会意外触发 CFAPI 水化下载）。

---

## 3. Windows CFAPI 与跨驱动同步踩坑

1. **CFAPI 不会为新建普通本地文件/目录派发通用回调**：必须接入 `crates/base/src/observer.rs::Observer`（`ReadDirectoryChangesW`）+ `debounce_wakeup`（350–1500 ms），并在比较前剥离 `\\?\` / `\\?\UNC\` 驱动器前缀以稳定过滤 `.cloudsync-work`。
2. **空目录卡蓝圈同步中（`🔄`）**：
   - `native/cloud.cpp::cs_mark_synced_directory` 必须以 `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE` 打开目录（缺失 `FILE_SHARE_DELETE` 会与 Explorer 发生 `ERROR_SHARING_VIOLATION`）。
   - 新建远端目录、新建本地目录以及**已选定的顶层根文件夹本身**必须在 **Pass-1** 即调用 `mark_synced_directory`（不要依赖创建前的旧 snapshot）。
   - 判定是否跳过目录标记时必须用 `!rules.excludes(p)`，**严禁**在父目录上使用 `intersects`。
3. **路径布局与 CFAPI 重解析点**：
   - 所有普通工作区（WPS / Direct / Native / OD / GD / Restic）默认把状态目录放在 `<root>\.cloudsync-work\index`，必须经 `crates/base/src/workspace_paths.rs` 放行，禁止另写 `disjoint()` 误拒。
   - Cloud Filter 占位符自带 `FILE_ATTRIBUTE_REPARSE_POINT (0x400)`（标签掩码 `0x9000_001A`）；仅允许放行 Cloud Filter 标签，符号链接与 Junction 仍必须严格拒绝。
4. **各驱动典型踩坑清单**：
   - **WPS 365**：
     - 线上 WPS 365 会按请求将直传票据负载均衡到 `ks3` 或 `obscn`；`sdk/rust/src/client.rs` 白名单仅对已签名的 `Ks3`/`BigKs3` 放行 `"x-kss-meta-skipcrr"` 与 `"x-kss-auto-compress"`（取值严格 `"true"|"false"`，缺 `Authorization` 仍报 `SignatureFieldsIncomplete`），并仅对 URL 签名的 `Obscn`（无 `Authorization`）放行 `"x-obs-meta-skipcrr"`（取值 `"true"|"false"`）；`bigks3` 分片合并阶段额外放行空串 `"Content-MD5": ""`。预上传票据校验失败必须在 `wps_upload_revision` 未传输任何字节前清理脏行。
     - 线上 `PUT /api/v3/groups/{group}/files/{id}`（重命名）直接返回 HTTP 200 及更新后的文件/目录对象，**不包含** `"result": "ok"`；`rename_node_once` 走 `validate_rename_ack`（仅在缺失 `result` 且 `id`/`groupid`/`fname` 精确匹配且 `deleted != true` 时放行，保留 `failed*`/重复键校验），而 `move_node_once`（`batch/move` 返回 `{"result":"ok","fileids":[...]}`）仍严格要求 `"result":"ok"`。
     - 空目录删除/重命名需通过 `observe_folder_empty()` 证明远端为空后执行单次删除；非空目录递归删除必须继续 hold。
     - `crates/wps/src/wps/startup.rs` 必须保留安全脱敏后的真实错误分类（如 `StorageTicketHeaderFault` → `RequestFailed`），避免被 `synchronization-failed` 吞没；`windows/wps_watch_diagnostic.h::parse_cycle_error` 与 `windows/main.cpp` 需保留安全的 `detail=WPS upload ...` 与 `detail=WPS sync ...`（限定 ASCII 白名单与长度上限 160，总长 384）以便在活动记录与 `技术详情` 中直接定位阶段、存储与原因。
     - **提交后检查**。请读 [WPS 待核对处理](WPS-UPLOAD-RECOVERY-AND-EXPLORER-ZH.md)。元数据缺字段时可由同一版本的完整目录证据补齐。普通提交确认的 8 次 GET 尝试共用 30 秒预算。仅凭进度、同名文件或内容相同不得给旧记录补写提交身份。跨重启恢复应复核目录、回执、原件和私有归档。
     - **通知里的冲突选择**　使用[公共决策协议](desktop-ipc.md#shared-desktop-decisions)。正文、无效的下拉值和「查看详情」只能打开详情。只以仍在运行的工作区及当前完整清单为准。删除和文件冲突的通知标识分开保存，不能串批。用户手选「保留最新的」时，同秒和未知时间要都保留。其他后端验收见[待办](SYNC-ONE-CLICK-RECOVERY-ZH.md#驱动范围和待办)。
     - **按需目录中的同名替换**　Windows 会将同步根和已同步目录标为重解析点。普通文件的替换保护必须继续拒绝未知重解析点。已连接的 WPS 走专用路径，核对当前根、祖先、源文件和版本，保留旧内容，发布前再检查，禁止覆盖刚出现的文件。资源管理器的状态可能沿用旧路径，清理时需有新文件身份和原告警归属。
     - **收到删除提问**。桌面先完整扫描，再按顶层缺失项合并。收齐全部页、校验计数和身份、接收本轮终态，最后静默 5 秒才发通知。禁止按活动列表的前 20 项拼接一批删除。关闭提醒不会清理记录。参见[一键处理与批量确认](SYNC-ONE-CLICK-RECOVERY-ZH.md)。
     - **判断恢复与删除**。恢复只补缺失内容，先落恢复意图。明确选择删除时必须重查包括隐藏项在内的完整目录，校验目标和子树身份后才允许单次提交。结果不确定时停止，不得自动重发。删除许可不能保存在文件或重启后沿用。
     - **待确认清理**。只读入口为 `wps-pending-inspect`。显式清理须独占该工作区并经用户确认，作用于指定类别的全部未确认记录，并尝试清理相关归档。禁止把 `wps-pending-clear` 用作自动恢复。严格区分上传、远端移动与本地替换。
   - **OneDrive**：默认禁删模式下禁止“僵尸复活”（走 `classify_missing_side`）；轮换后的 `refresh_token` 必须原子持久化；令牌刷新与幂等 GET/HEAD 需支持 429/503/瞬断退避重试。
   - **Google Drive**：双端均已删除的目录必须清理基线（否则重建同名文件夹永久报 `"synchronized folder was replaced"`）；读请求需启用 `allow_401_refresh=true`，且任何 HTTP 401（含续传分片）必须使缓存 token 失效。
   - **Direct S3 / WebDAV / SFTP**：`Direct::run_internal` 需挂载 `Observer`；SFTP 在轮次边界遇到传输断连错误时应允许重连而非永久锁死 `sftp_reconnect_safe=false`；单向 `--delete-remote` 遇到暂不支持的远端删除时不能卡死 `client_pending` 队列阻塞后续文件。
   - **Restic**：`Observer::start` 失败严禁 `.ok()` 静默退化为 900s `Scan::Unchanged`（必须告警并回退 `Scan::Full(false)`）；`backup_changed` 返回 `Ok(None)` 时仍需对受影响父目录收敛 `mark_synced_directory`。
   - **Native CloudSync Server**：上传轮次需确保已推送目录不因 `client_pending` 等回声而延迟一轮才标记 `InSync`；SSE/WS 监听应防半开连接永久挂死。

---

## 4. 安装态（`Program Files`）与机器登记见证踩坑

- **`C:\Program Files\CloudSync` 对普通用户只读**：辅助脚本（如 `tools/wps-email-login/wps-email-login.mjs`）和原生 DLL（`native/shell_thumbnail.cpp`）**严禁**默认在自身所在目录写调试截图或日志；调试捕获仅在显式环境变量开启时写入，诊断日志回退 `%TEMP%`。
- **随包工具自动发现**：`nwafu-captcha-yolo` 在未显式配置环境变量时自动探测 `<exe_dir>\tools\captcha-yolo\bin\`。
- **根治 `cloud-provider-unavailable` 死锁**：
  - 安装程序交互式重置 `C:\ProgramData\CloudSync` 时，必须备份并按原 canonical 3-ACE 受保护 ACL（`Owner=<SID>`, `SYSTEM`, `Administrators` `FullControl`）恢复 `MachineRegistrationV1\S-*\*.pending`。
  - 当已知根仍注册在 CFAPI 且 `verify_root()` 确认归属自身但 `.pending` 丢失时，通过 `MachineWitness::arm_adopting_verified_owned` 安全补写见证，避免四向死锁。
- 以管理员身份运行时，系统默认把新建文件的所有者设为 `Administrators`，随后的所有权检查会拒绝 CloudSync 自己的文件。`cloudsync::own_created_objects()` 在进程启动时把默认所有者改为当前用户，临时文件与 SQLite 数据库同样生效。不要放宽所有权检查来接受 `Administrators`，也不要修改已有对象的所有者。

---

## 5. WinUI 3 Fluent 桌面端注意事项

- **重复错误通知**。每个工作区用 `NotificationThrottle` 记录连续失败期间已经提醒的 `SyncIssue`。相同错误只提醒一次，新类别可立即提醒。仅在收到 `SYNC OK` 或切换工作区后重置。请勿依据本地化标题、重试次数、`SYNC START` 或同根重连重新通知。Windows 只使用现代交互式应用通知，绝对禁止任何经典气泡或气泡降级。清单、冲突选择和核对必须能在通知上直接完成，系统关闭通知时保留应用内同一处理窗口。用 `tests/no-classic-notifications.ps1` 避免复发。活动日志仍要更新。

- **主题与深色模式**：只使用 WinUI `ThemeResource` 画刷（禁止硬编码微软蓝与亮色固定色）；`settings.Content(...)` 和 `panel.Content(...)` 挂载后**立即**刷新一次主题并监听 `ActualThemeChanged`；标题栏用 `PreferredTheme` + `DWMWA_USE_IMMERSIVE_DARK_MODE`，托盘原生 `HMENU` 加载 `uxtheme.dll` 序号 `135`/`136` 跟随深色。
- **WebView2 统一用户数据目录**：当前及未来所有 WebView2 实例必须共享 `%LOCALAPPDATA%\CloudSync\WpsLogin`（其下 `EBWebView`，为兼容现有登录态保留目录名 `WpsLogin`）。桌面端启动时在 `wWinMain` 中统一调用 `configure_shared_webview2_user_data_folder()` 设置 `WEBVIEW2_USER_DATA_FOLDER`，禁止为单个 WebView2 实例或新功能另建独立数据目录。
- **DPI 与滚动布局**：窗口按客户区（`AdjustWindowRectExForDpi`）并钳制到 `MONITORINFO::rcWork` 设置尺寸，在 `Activate()` 后与 `XamlRoot.Changed` 时复核；所有纵向滚动容器统一使用 `make_vertical_scroll`（同时禁用 `HorizontalScrollBarVisibility` 与 `HorizontalScrollMode`）。
- **生命周期与崩溃防护**：
  - `quit()` 置位后，`timer.Tick` 在 `self->child != nullptr` 时**必须继续执行 `poll()`**，否则 `finish_quit()` 永不触发造成僵尸进程。
  - `finish_quit()` 销毁 `trayHwnd` 前清零 `GWLP_USERDATA`；`tray_proc` 检查 `quitting`/`rebuilding`/空 `mountPoint`；异步/窗口事件回调一律使用 `get_weak()`。
  - **每次 `ContentDialog::ShowAsync()` 必须持有 `ModalDialogGuard` 或 `ui_guards::BoolScopeGuard`**（同一 XamlRoot 并发两个弹窗直接抛 `0x80000019`）。
- **UX 底线**：
  - 错误反馈收敛到页面顶部单一 `InfoBar`，主文案剔除原始 `[stage/code]` 与 `诊断代码：`（详情收进可折叠的诊断弹窗）；**禁止**在底栏堆叠重复的“查看详情”按钮或悬停白框 `ToolTip`。
  - **禁止死胡同**：已保存工作区与待处理恢复界面均必须提供带二次确认的**强制移除（忽略风险）**入口；报错时必须清除“检查中…”/进度圈等过期加载态。
  - 托盘同步面板移除本地磁盘大卡片，主空间留给可滚动的最近活动（按 `Activity.kind` 渲染文件夹/文件图标，空列表不留 240px 空白）。
  - 后端能力统一查表 `windows/provider_registry.h`（保留整数空洞 `4`）；文案统一进 `windows/ui_language.h`（零重复键）；图标由 `windows/assets/make-assets.ps1` 生成（保留资源 `#101` 与 `#201–245` 及 `Assert-ExplorerBounds`）。

---

## 5.5 `cloudsync serve` 透明前处理器、Web 文件服务器与自定义分块规范

- **复用原则**：`src/serve/` 必须直接复用主程序的 `remote_store::Store`、`wps365_sdk::transform`（`gzip`/`zstd` 与 `RcloneCrypt`）、`TransformPolicyV2`、`large_file_streaming_chunk`、`immutable_pack` 与 `vfs_mount::capacity`，严禁另写第二套存储或加密实现。
- **双模式配置**：支持 `--profile <id>` 与桌面端共享 `StorageConfig`、DPAPI 凭据（解密进 `Zeroizing`）、状态目录（默认 `<root>\.cloudsync-work\index`）与策略 JSON；也支持独立 `--storage`/`--root` + CLI/环境变量覆盖（`--policy`、`--crypt-password`/`CLOUDSYNC_SERVE_CRYPT_PASSWORD`、`--crypt-salt`/`CLOUDSYNC_SERVE_CRYPT_SALT`、`--compression`、`--split-mode`、`--pack`）。
- **安全不变量**：
  - 经过透明前处理转换的路径**必须禁用**原始上游 S3/WebDAV 预签名重定向，确保客户端拿到明文解码结果。
  - 加密策略或密文存在但无密钥时**必须 fail-closed**，严禁把密文或凭据泄露到日志/`summary_json()`。
  - 浏览器上传的 `.html`/`.htm`/`.xhtml`/`.svg`/`.svgz`/`.js`/`.mjs`/`.cjs` **强制** `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff`；`crates/serve/src/serve/index.html` 严禁 `innerHTML`/`outerHTML`/`document.write`/`insertAdjacentHTML`。
  - 公开分享链接（`crates/serve/src/serve/share.rs`）持久化至 `--state/shares.json`，token 与密码均加盐哈希并通过 `subtle::ConstantTimeEq` 恒定时间比对；流式 ZIP（`crates/serve/src/serve/zip_stream.rs`）采用有界分块与 UTF-8 标志位，严禁整包缓冲进内存。
- **大文件分块（V2 Split）自定义分片大小**：
  - 全链路（Rust CLI `--split-part-mib`/`--split-threshold-mib`、`OP_PROCESSOR_POLICY` 二进制 IPC、WinUI 3 `前处理器` 页、`cloudsync serve`）统一校验：**分片大小必须是 `4 MiB` 的正整数倍（`4 MiB ..= 4 GiB`），且触发阈值 `>=` 分片大小**。UI 不得写死 `1 GiB / 256 MiB` 提示，须实时显示当前配置值。

---

## 6. 安装程序、安全红线与构建/CI 注意事项

### 6.1 安装程序红线

- **区分两个安装器测试**。`windows-machine-installer-smoke.ps1 -SelfTest` 可在当前工作树运行。[流式哈希测试](../tests/windows-machine-stream-hash.ps1) 要求 Windows PowerShell 5.1、专用 `-RootGo` 值和固定父路径下的全新空 `-Scope`。脚本当前绑定历史工作区，未传参数直接运行会等待输入或拒绝执行。只获授权使用当前工作树、没有可用的专用范围时，请记录未运行及原因，不要改写路径检查或将安装器自测当成这项验证。
- **哈希钉死脚本（防提权篡改 / TOCTOU）**：`windows/installer/Validate-ShellGeneration.ps1`、`register-shell-machine.ps1`、`Initialize-MachineRegistration.ps1` 由 `CloudSyncMachine.iss` 与 `tests/windows-machine-stream-hash.ps1` 按 SHA-256 锁定，原因是在高权（Administrator）安装器执行期间，若无字节级校验，脚本或被替换的 `[Files]` 可能被篡改并导致本地提权或 TOCTOU 竞态。如需修改上述脚本或向 `CloudSyncMachine.iss` 新增 `[Files]` 条目，必须同步更新哈希钉死值并通过 `tests/windows-machine-stream-hash.ps1` 与 `tests/windows-machine-installer-smoke.ps1 -SelfTest`。
- 管理员安装器**绝对禁止**杀掉/重启 `explorer.exe`；Restart Manager 扫描必须排除 `shell-generations\`；外层 `SetupLdr` 必须保留 `requireAdministrator` manifest 与 PE 校验和；内嵌 PowerShell 辅助脚本必须兼容 **Windows PowerShell 5.1**。
- **绝不提交**任何个人凭据、Cookie、Token、私钥或个人机器路径。

### 6.2 构建与测试环境坑
- **WPS 复现入口**见[上传与 Explorer 排障](WPS-UPLOAD-RECOVERY-AND-EXPLORER-ZH.md)。同一 Cargo 目标目录务必保持 MSVC 环境一致，避免切换 `vcvars64` 触发 OpenSSL 重编。WinUI 提示页脚本使用 PowerShell 的 `System.Drawing` 类型截图。在 PowerShell 7 中把这些类型内联到 `Add-Type` 的 C# 源码里，可能因引用转发缺少 `System.Drawing.Common` 而在启动应用前失败。
- **WebDAV HTTP/3** 依赖 `--cfg reqwest_unstable`。仓库的 `.cargo/config.toml` 已包含它和 [x64 必需的 AVX2](CPU-ACCELERATION-ZH.md)。仅设置前者会覆盖目标指令集。
- **Release 编译速度**：正式 `Cargo.toml` 使用 `lto = "thin"` + `codegen-units = 1`（单核优化极慢），且 Cargo 默认关闭 Release 增量编译。本地快速优化迭代直接使用新增的 `[profile.release-fast]`（`opt-level = 2`、`lto = false`、`codegen-units = 64`、`incremental = true`、`debug = false`，不改动正式 `[profile.release]`）：
  ```powershell
  cargo build --profile release-fast --features webdav-http3
  ```
  如仍需编 `--release` 目标目录，可同时加 `$env:CARGO_INCREMENTAL = '1'` 与：
  ```powershell
  $env:CARGO_PROFILE_RELEASE_CODEGEN_UNITS = '48'
  $env:CARGO_PROFILE_RELEASE_LTO = 'off'
  $env:CARGO_PROFILE_RELEASE_DEBUG = '0'
  $env:CARGO_BUILD_JOBS = '48'
  ```
  注：`rustc 1.101.0` 的 `-C linker-features=+lld` 仍属 nightly `-Z unstable-options`，暂不写入仓库 `.cargo/config.toml`。
- **C++ WinUI 3 PCH 提速**：`windows/pch.h` 仅保留稳定 Windows SDK / STL / WinRT / WinUI 3 头文件（不放易变项目头），`windows/CMakeLists.txt` 默认启用 `CLOUDSYNC_USE_PCH=ON`（覆盖 Debug 与 Release）；实测 `CloudSyncDesktop` Release 增量重编由 **221 s** 降至 **137.3 s**（提速约 38%）。
- **Rust 全量库测试两大 CI 前置条件**（缺一会误报 52 项失败）：
  1. 51 项 owned fixture 测试要求显式设置 `$env:CLOUDSYNC_USN_ACCESS = 'off'`；
  2. `managed_sync_held_ack_same_bytes_different_file_id_race` 要求 `TEMP`/`TMP` 为仅当前用户独占 ACL 的受保护 NTFS 目录（参见 `tests/hosted-core-temp.ps1`）。
- **C++ / WinUI 3 构建**：必须在 `vcvars64.bat` 初始化的环境中调用 CMake + Ninja（`windows/build-release`）；运行 `CloudSyncIpcTest.exe <cloudsync.exe>`、`CloudSyncShellTest.exe <CloudSyncShell.dll>`、`CloudSyncThumbnailTest.exe <CloudSyncThumbnail.dll> <png>` 时需传入对应产物路径。
- **图标资源 `app.rc.res` 陈旧陷阱（Ninja）**：`app.rc` 通过 `configure_file` 生成，若未声明 `OBJECT_DEPENDS` 列出 `cloudsync.ico` 与全部 `state-*.ico`，即使 `make-assets.ps1` 重新生成了新图标，Ninja 也不会重编 `app.rc.res`，导致窗口与托盘仍嵌着旧图标。`windows/CMakeLists.txt` 已补齐 `OBJECT_DEPENDS`；若手动替换过资产，确认 `app.rc.res` 时间戳晚于 `cloudsync.ico`。
- **Go 挂载辅助测试**：`mount-helper/` 使用 `go test ./...`。

## Windows 消息弹窗准则

经典消息框不用于产品及安装器。仅当当前活动 WinUI 3 窗口有有效 XamlRoot 且可安全显示非阻塞对话框时使用 ContentDialog；启动之前、窗口销毁后、无 WinUI 上下文的 Shell Host/原生入口和安装器使用 TaskDialog（Inno Setup 使用内置 TaskDialog API）。保留错误/警告/确认语义、本地化标题和说明，有取消或拒绝语义时不得默认执行。静默安装不弹窗，保留既有退出码。现代弹窗失败时记录或通过已有应用内入口报告，不退回经典消息框。维护 UI 时同步更新本文件和 AGENTS.md，并运行 tests/no-classic-messageboxes.ps1。

涉及已有一次性 SyncRootManager 权限修复时，先用原生 TaskDialog 的命令链接说明目的；修复操作呈现 Windows 盾牌图标，将「修复并继续」置于首位、醒目盾牌并设为默认焦点，「暂不修复」作为次要选项；选择继续后仍需系统 UAC 的独立确认。UAC 被拒绝或无法完成时给对应的现代警告；不再自动循环提权，不把一般失败误报为用户拒绝。无 WinUI 上下文的原生 Rust/C++ 调用同样需要嵌入 Common Controls v6 激活清单。

安装器结束进程确认默认收起具体进程清单，正文保留数量、操作后果及不能自动结束进程的警告。只有明确选择继续才执行既有结束进程逻辑。交互安装在 PrepareToInstall 预检全过程显示实际阶段和不确定时长的活动条，退出或发生错误后隐藏；不得伪造百分比，也不为静默安装增加 UI。
