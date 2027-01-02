# 新增存储后端接入指南（Adding a Storage Backend）

**接入前核对 [0.1.3–0.1.4 目录收尾和写入策略](DESKTOP-RECOVERY-V13-ZH.md)与 [0.1.2 传输约束](TRANSFER-RECOVERY-AND-NAMES-V12-ZH.md)**　文件与分块分别限流，共用 `sdk/transfer-io` 的有界协程和 Tokio 网络。Windows 文件数据必须走重叠 I/O 与 IOCP。逐层检查第三方库、失败回退、取消后在途请求的收尾和线程数，禁止用 `tokio::fs`、阻塞池、Rayon 或每项一个线程模拟异步。接入退让时保留原提交边界。仅在能按对象身份双向解析名称、保留旧绑定并拒绝重名时开放 `supports_extension_map`，复用 `crates/base/src/extension_rules.rs`。

**必查**　[共享传输和菜单能力](TRANSFER-AND-EXPLORER-V9-ZH.md)与[桌面协议](desktop-ipc.md#shared-transfer-and-shell-events)。必须先复用共享层，按当前工作区发布文件并发、上传方式、下载方式、作用域和处理器能力。若协议不支持并发，返回明确的限制原因。目录与删除、索引和回执必须保持安全的先后关系。界面不得按供应商品牌自行猜测能力。

本文提供在 CloudSync 中端到端接入一个新存储后端的完整工程步骤与强制验收清单，覆盖 **Rust 同步核心 → 二进制 IPC → WinUI 3 桌面端 → Shell/测试验证**。阅读前请先熟悉仓库根目录的导航 [AGENTS.md](../AGENTS.md) 与详细不变量/踩坑手册 [MAINTENANCE_AND_GOTCHAS.md](MAINTENANCE_AND_GOTCHAS.md)。

---

### 文件传输进度

新增驱动优先接入 [公共进度接口](WPS-EXE-AND-SHARED-PROGRESS-V11-ZH.md#公共进度和资源管理器)。独立文件用 `crate::transfer::FileProgress`。整批总量已知时复用 `ExplorerPlan`，在工作区协调线程按结果终结。发送成功的分片、已校验的可复用块和下载写入量分别计数，不把扫描、压缩或回读核对算成第二次上传。未注册的普通目录使用应用内进度。资源管理器的易失属性写入需要核对注册状态和实际读回。

## 需求范围与共享实现

- **按目录单文件上传大小上限与强制分块（`DirectoryUploadLimit`）**：
  - 所有适用存储驱动（`Store`、WPS、OneDrive、Google Drive、自建 Server 客户端及新增驱动）须实现公共 trait `cloudsync_base::storage_capability::DirectoryUploadLimit` 的 `max_single_file_upload_bytes(&self, rel_dir: &str) -> u64`。
  - 默认实现返回 `UNLIMITED_SINGLE_FILE_UPLOAD_BYTES`（`i64::MAX as u64` / `LONG_MAX`）；**当前所有生产存储驱动均返回 `LONG_MAX`**，不在驱动内硬编码任何有限生产上限。
  - **禁止全局询问**：必须在每次上传前按**目标父目录（`parent_dir_of_rel_path(rel_path)`）**单独查询，因为虚拟目录或聚合目录树下的不同子目录可能映射到不同底层存储与不同上限。
  - 当某目录上报有限上限（`< LONG_MAX`）且待上传文件大小 `file_bytes >= driver_max` 时，共享中间件（`resolve_forced_chunk_plan` / `LargeFileSplitPolicyV2::resolve_for_upload`）会自动隐式执行分块前处理器（无论用户是否开启分块），分块大小取保守值 `min(用户配置的分块大小, driver_max - 4 KiB)`；若上报上限过小（`<= 4 KiB + 1023 B`）或当前上传路径无合格分块写入器，则 fail-closed 拒绝（`ForcedSplitRouteUnqualified`），绝不静默截断或绕过。
  - **保持驱动层精简**：驱动只负责如实上报按目录单文件上限，严禁在驱动内重复实现切块、拼装或分片策略逻辑。
  - **Restic 家族除外**：Restic 仓库原生自带分块，不接入 CloudSync 强制分块中间件。

- **默认覆盖全驱动**：用户描述修复、新功能、需求变更时，若只拿 WPS、OneDrive、Google Drive、S3、WebDAV、SFTP 等某个存储驱动作为示例，视为同一类问题或需求的举例，不得自行收窄为该驱动专属任务。除非用户明确要求只处理某驱动，或者功能确实依赖该供应商协议独有语义，否则本轮工作需覆盖所有适用存储驱动。
- **先共用后接入**：先核查所有当前驱动及其调用链、公共接口、能力矩阵、现有行为与测试，再确定共享 Rust 核心、同步状态/决策/调度/进度、桌面/服务端 IPC 与交互等实现位置。可抽象的共同功能由共享层统一实现，禁止将其硬编码于单一驱动，或在多个驱动里复制同一套逻辑；各适配器仅负责协议差异、原生特性和必要的能力映射。
- **保留真实边界**：供应商不支持某能力时，通过统一能力接口明确表达限制与合理降级，不伪造能力，不把某品牌作为通用逻辑的特判。用户确实限定范围或协议固有限制时，应在变更说明中写出例外及适用范围。
- **交付须按驱动核对**：逐驱动记录实现/接线状态、能力差异与对应验收；共享层测试之外，对适用驱动验证实际入口和结果，失败或未验证项须列出原因及后续事项。只修复或测试示例驱动，不能宣称跨驱动需求已完成。变更涉及共通契约、能力矩阵或接线时，同步更新本指南、相关详细文档以及简要 AGENTS.md 索引/速查规则。

## 0. 架构定位：先判断接入层级

CloudSync 遵循 **“组合优先于最小公分母 Trait — 零特性损失”** 原则。在写代码前，先决定新后端属于哪一类：

1. **通用对象/文件协议（S3 / WebDAV / SFTP / FTP / Local 变体）**
   - 接入 `src/remote_store/`，复用 `direct`（直连同步）与 `restic`（加密备份仓库）管线；仅需在 `Config`、连接测试 `storage-test` 与容量查询 `crates/serve/src/vfs_mount/capacity.rs` 中补充协议分支。
2. **独立云盘 / 专有 API 后端（类比 `crates/drives/src/onedrive/`、`crates/drives/src/google_drive/`、`src/wps/`）**
   - 在 `src/<backend>/` 建立独立模块，保留其原生特性（如 delta cursor、对象 ID 追踪、远端回收站语义、原生秒传/分片上传、OAuth/Cookie 刷新等），同时**组合复用** `crates/base/src/sync_runtime.rs`、`crates/base/src/sync_protocol.rs`、`crates/base/src/workspace_paths.rs`、`crates/base/src/exclusions.rs` 等共享原语。

下文以**独立云盘/专有同步后端**为例展开全链路步骤（通用协议后端可跳过独立子命令与独立 `WorkspaceMode` 步骤）。

---

## Step 1：Rust 配置模型、凭据隔离与协议客户端

1. **新建模块并导出**
   - 在 `src/<backend>/mod.rs` 创建协议客户端、基线数据库（SQLite，存放于独立 `state_dir`，**绝不**向用户远端目录写入私有元数据文件）与同步主循环。
   - 在 `src/lib.rs` 中导出 `pub mod <backend>;`，在 `src/main.rs` 注册 CLI 子命令（如 `cloudsync <backend> --root <dir> --state <state> --storage <config.json> [--once]`）。
2. **配置文件与凭据分离（严禁明文落盘）**
   - JSON 配置采用与现有后端一致的结构：
     ```json
     {
       "backend": "<backend_id>",
       "options": { "root": "/Documents" },
       "credentials": { "access_token": "CLOUDSYNC_<BACKEND>_TOKEN" }
     }
     ```
   - `credentials` 仅保存**环境变量名**，运行时从进程环境变量读取真实秘钥，并在内存中用 `zeroize::Zeroizing<String>` 包装；日志与错误信息中严禁打印 Token、Cookie、刷新令牌或密码。
3. **连通性检查（`storage-test`）**
   - 接入 `cloudsync storage-test --storage <config.json>`（只读列举验证）及 `--write`（临时唯一对象写 → 读回校验 → 删除清理），确保不初始化同步索引、不污染用户目录。
4. **诚实容量上报（`crates/serve/src/vfs_mount/capacity.rs`）**
   - 在 `crates/serve/src/vfs_mount/capacity.rs` 中返回真实的 `UsageReport`（`total_bytes` / `used_bytes` / `free_bytes` / `percent_used` / `workspace_bytes`）。
   - 若远端 API 无法提供总配额或剩余配额，对应字段**必须返回 `None`**，严禁用 `free + used` 合成虚假总量。

---

## Step 2：组合共享同步运行时与安全不变量

严禁复制粘贴其他后端的轮询循环、控制文件读取或删除判断逻辑；必须直接组合以下共享模块：

1. **路径与状态目录校验（`crates/base/src/workspace_paths.rs`）**
   - 启动时调用 `validate_ordinary_state_layout(&root_canon, &state_abs)`，确保状态目录与工作区完全分离（`StateLayout::External`）或位于唯一允许的 `<root>/.cloudsync-work/index`（`StateLayout::ReservedInternal`）。
   - 所有路径比较优先经过 `strip_verbatim_prefix` / `paths_overlap`，杜绝 Windows `\\?\` 前缀或大小写差异导致的误判。
2. **控制文件与主等待循环（`crates/base/src/sync_runtime.rs`）**
   - 用 `ControlFiles::new(&state_dir)` 统一处理 `stop.request`、`sync.request`、`pause.request`、`detach.request`（自动处理 Windows `ERROR_SHARING_VIOLATION` 重试及 pause fail-closed 中断）。
   - 用 `RetryBackoff` 管理连续失败退避，用 `parse_retry_after` + `jittered_backoff` 处理 HTTP `429`/`503` 限流。
   - 实现 `WaitHooks`（仅覆盖后端需要的钩子，如 `poll_remote_hint` 拉取远端事件游标、`on_idle_tick` 执行 CFAPI pin 状态维护），并调用 `wait_until_next_pass(&controls, paused, observer.as_ref(), &wake_rx, &wait_cfg, &mut hooks)`。
3. **本地监听与排除规则**
   - 必须挂载 `crates/base/src/observer.rs::Observer`（Windows 下基于 `ReadDirectoryChangesW`），因为 CFAPI 不提供通用本地创建/修改回调。
   - 选择性同步排除判断一律使用 `!rules.excludes(rel_path)`，**严禁**在父目录上使用 `intersects`。
4. **删除安全与冲突保护**
   - 桌面双向常驻端接入 [`sync_decision`](../crates/base/src/sync_decision.rs)。在每轮观察前调用 `Review::begin(state, observer)`，传入覆盖相同同步根的实时监听器。仅在驱动允许同步删除、监听连续且重新核实原始对象与范围后使用一次性删除事件。离线消失、重命名和同名重建都不得自动删除。等待时轮询 `requested()`，按完整的本地、远端及原基线身份提交 `file` 或 `missing`，通过 `summary` 收口。需要专属审核数据的驱动可组合 `Control<T>`，参考 [WPS](../crates/wps/src/wps/sync/conflict_review.rs)。
   - 桌面入口统一复用处理清单和现代交互式通知。通知必须携带可直接完成的动作，禁止经典气泡。删除按钮动态显示可处理的数量，受保护的行只影响自己。
   - 对未确认项保留基线、跳过受保护子树，允许无关项目继续。选择后以本轮新快照核对，并沿用驱动原来的写前校验、日志和回读。缺少条件写或不可核实目录范围时收窄选项。不得将超时、字节相同、旧通知或文本日志当成授权。[协议](desktop-ipc.md#shared-desktop-decisions) · [支持范围及新增用例](SYNC-ONE-CLICK-RECOVERY-ZH.md#驱动范围和待办)
   - 双向同步遇到基线存在但单侧/双侧缺失的条目时，**必须**调用 `classify_missing_side(had_baseline, has_local, has_remote, is_dir, is_empty_dir, policy)`：
     - 策略禁止删除或非空目录 → `RetainBaselineNoResurrect`（绝不重新下载/上传复活已删对象）；
     - 双侧均缺失 → `ClearBothMissingBaseline`（清理陈旧基线）；
     - 默认关闭远端/本地删除传播（opt-in），且对非空目录禁止盲目递归删除。
   - 并发双边修改默认保留远端原路径，并将本地改动保存为冲突副本或进入显式待决状态，禁止静默覆盖用户数据。
5. **Windows CFAPI 集成（若启用 Files On-Demand）**
   - Pass-1 必须对新建本地/远端目录及**选定同步根文件夹本身**调用 `cs_mark_synced_directory`（`native/cloud.cpp`），并遵守 `IO_REPARSE_TAG_CLOUD_BASE = 0x9000_001A` 重解析点检查。
   - 必须实现 `detach.request`（与对应 CLI `detach` 命令），在所有纯云端占位符水化回普通文件后再注销同步根。

---

## Step 3：接入结构化事件与常驻二进制 IPC

### 3.1 同步守护进程事件（`crates/base/src/sync_protocol.rs`）

在同步循环的关键节点调用全局发射器（设置 `CLOUDSYNC_EVENT_PIPE` 时强制走 `CSAE` v1 二进制命名管道且失败直接报错、严禁回退 `stdout`；仅终端独立 CLI 运行时输出人类可读 `stdout`）：

- 同步轮次：`emit_sync_start()`、`emit_sync_ok()`、`emit_sync_summary(files, bytes, extra)`
- 暂停/恢复：`emit_sync_paused(paused)`
- 活动记录：`emit_activity(path, action, ItemKind::File | ItemKind::Dir, size, unix_time)`（必须明确传 `ItemKind`）
- 传输进度：`emit_transfer(path, phase, direction, completed, total, reused)`（高频进度可同时接入 `CSAP` v2 管道）
- 错误与退场：`emit_sync_error(msg)`、`emit_sync_status_error(state, reason, msg)`、`emit_startup_error(&json)`、`emit_detach_start()` / `emit_detach_ok()` / `emit_detach_error(msg)`
- 后端特有通知：`emit_provider_notice("<backend_id>", code, &payload)`
- 所有诊断日志只写 `stderr`，绝不直接向 `stdout` 打印非协议文本。

### 3.2 控制/查询 RPC（`src/desktop_ipc.rs` <-> `windows/desktop_ipc.h`）

- 容量查询优先复用现有 `OP_STORAGE_USAGE_V2 = 5`（携带 `StorageUsageKind::StorageConfig` 及 `Zeroizing` 瞬态秘钥）。
- 若新后端需要桌面端向导/设置页做热路径交互（如浏览远端文件夹树、验证 OAuth 会话）：
  1. 优先复用 `OP_CLI_JSON_RPC = 8` 白名单结构化派发，或在 `src/desktop_ipc.rs` 与 `windows/desktop_ipc.h` 同步新增专用 Opcode（保持 `CSIP`/`CSRP` v1 帧头与严格长度上限）。
  2. 慢速网络查询走桌面端 **Channel B 并发工作通道池**，避免阻塞 Channel A 的 UI 快速查询。
  3. 瞬态凭据在 C++ 侧发送完毕后立刻 `wipe_bytes`/`wipe_string`（`SecureZeroMemory`），在 Rust 侧用 `Zeroizing` 包裹且不落盘。
- **严禁**为了 UI 交互冷启动 `cloudsync.exe` 并解析 stdout/stderr。

---

## Step 4：WinUI 3 桌面端接入

1. **注册后端能力描述符（`windows/provider_registry.h`）**
   - 在 `WorkspaceMode` 枚举新增持久化整数值（**必须跳过保留值 `4`**，从当前最大值之后递增）。
   - 在 `kProviders` 表中补充完整的 `ProviderDescriptor`：
     - `combo_index`、`wizard_card_order`、`is_cloud_drive`、`cli_subcommand`、`backend_id`、`default_config_filename`
     - 中英文名称 (`display_name_en` / `display_name_zh`)
     - 精确能力标志：`supports_cloud_files`、`supports_detach`、`supports_remote_quota`、`supports_selective_sync`、`supports_processor_policy`、`supports_file_history`、`uses_storage_json`、`requires_restic_password`、`supports_web_portal`、`deletion_propagation_opt_in`
     - 诚实的回收站能力说明 (`recycle_bin_en` / `recycle_bin_zh`)，未验证的原对象回收能力必须明确标注。
   - 更新 `static_assert(all_providers().size() == ...)` 并在 `windows/shared_infra_test.cpp` 中增加对应断言。
2. **中英双语文案（`windows/ui_language.h`）**
   - 所有新增 UI 字符串必须同时提供英文与简体中文翻译，**严禁重复键**。
   - 严禁在面向用户的 `InfoBar` 标题中暴露 `[stage/code]` 类内部错误标签。
3. **向导、设置页与安全交互（`windows/main.cpp`）**
   - 凭据使用 Windows DPAPI 加密存入当前用户的 HKCU profile；启动守护进程时经 `windows/process_runner.h` 的 `SanitizedEnvBlock` 注入环境变量并立即清零临时缓冲区。
   - 遵循 WinUI 3 规范：仅用 `ThemeResource` 画刷并响应 `ActualThemeChanged`；窗口经 `fit_settings` 适配 `rcWork`；长表单使用 `make_vertical_scroll`；每次 `ContentDialog::ShowAsync()` 持有 `ModalDialogGuard` / `ui_guards::BoolScopeGuard`；异步回包绑定 `ui_guards::GenerationGuard` 防止切换配置后陈旧回包覆盖界面。
   - 必须提供**强制移除（Force Remove）**退路，绝不制造断连死胡同。

---

## Step 5：Explorer Shell、缩略图与 WinFsp（按能力选配）

- **Explorer 右键菜单 (`windows/shell_command.cpp`)**：若新后端支持版本历史或选择性同步，确认 `GetState` 根据 `HKCU\Software\CloudSync\Desktop` 中的 `Mode` 正确显示/隐藏对应子菜单，保持 ~0.2 ms 纯本地读取，绝不引入跨进程 IPC。
- **云端缩略图 (`native/shell_thumbnail.cpp`)**：仅当后端支持无水化云端缩略图接口时接入 `\\.\pipe\cloudsync-media-<hex>` 路由，且严格遵守同用户 DACL + PID 校验 + DPAPI `CloudMediaToken` + 占位符禁止本地回退水化规则。
- **WinFsp 虚拟盘 (`src/vfs_mount/`)**：若支持 `cloudsync mount`，在自动调优表中配置合理的目录/属性缓存 TTL 与分块读默认参数，并确保 `mount-status --json` 与 `OP_MOUNT_STATUS` 语义一致。
- **`cloudsync serve` 共享与透明前处理器 (`src/serve/`)**：确认 `crates/serve/src/serve/desktop.rs` 能按 `--profile` 读取新后端的 `StorageConfig`、DPAPI 凭据与策略；支持大文件分块时验证自定义 `4 MiB` 整数倍分片大小（`4 MiB ..= 4 GiB`，`threshold >= part`）在 CLI、`OP_PROCESSOR_POLICY` 与桌面 `前处理器` 页一致生效。

---

## Step 6：强制验收清单（Mandatory Acceptance Checklist）

合并 PR 前，以下每一项均须验证通过：

### Rust 核心与协议
- [ ] 使用本地 loopback mock（不依赖外网真实账号）覆盖：首次同步、增量上传/下载、冲突保留、重命名、限流 `Retry-After` 退避、断连重试。
- [ ] 覆盖三向删除安全：`classify_missing_side` 禁止默认复活已删文件、双侧均删时清理陈旧基线、非空目录拒绝递归删除。
- [ ] `crates/base/src/workspace_paths.rs` 路径校验已接入，拒绝 `root == state`、嵌套路径及非法内部路径。
- [ ] `crates/base/src/sync_protocol.rs` `CSAE` v1 二进制事件帧（含断管不回退 `stdout`）与独立 CLI 输出均通过单测，`Activity` 包含 `kind: "file" | "dir"`，`stderr` 无协议事件混入。
- [ ] `cloudsync storage-test`（只读与 `--write`）与 `cloudsync storage-usage`（诚实 `None` 配额）通过验证。
- [ ] 所有凭据均通过环境变量引用 + `Zeroizing` 处理，日志与配置文件零明文泄露。

### 二进制 IPC 与进程边界
- [ ] 所有桌面端热路径查询均走 `cloudsync.exe ipc-server`（`CSIP`/`CSRP` v1），无冷启动 `cloudsync.exe` 轮询。
- [ ] 慢速网络 RPC 走 Channel B 并发池，验证不阻塞 Channel A 快速查询，且严格遵守 `g_fast_mutex` → `g_mutex` 锁序。
- [ ] `quiesce_for_retirement()` 行为未被破坏，临时秘钥在 C++ 侧均经 `SecureZeroMemory` 清零。
- [ ] 未手写原始 `CreateProcessW` / `PeekNamedPipe`，所有隔离短子进程均走 `windows/process_runner.h`。

### WinUI 3 桌面端与资源
- [ ] `windows/provider_registry.h` 已注册完整 `ProviderDescriptor`（未占用保留整数 `4`），`shared_infra_test` 全部通过。
- [ ] `windows/ui_language.h` 无重复键，中英双语完整，单一顶部 `InfoBar` 无 `[stage/code]` 原始前缀。
- [ ] 亮色/暗色主题切换正常（全 `ThemeResource`），高 DPI 下 `fit_settings` + `make_vertical_scroll` 无裁切。
- [ ] 所有 `ContentDialog::ShowAsync()` 均受 `ModalDialogGuard` / `BoolScopeGuard` 保护，提供 Force Remove 退路。

### 安全与构建门禁
- [ ] 未修改哈希钉死的 `Validate-ShellGeneration.ps1`、`register-shell-machine.ps1`、`Initialize-MachineRegistration.ps1`，未在未更新哈希校验前改动 `CloudSyncMachine.iss` 的 `[Files]`。
- [ ] 未提交任何个人凭据、Cookie、Token、私钥或测试账号信息。
- [ ] 已实现 `cloudsync_base::storage_capability::DirectoryUploadLimit`（按目标父目录查询，禁止全局查询；默认返回 `UNLIMITED_SINGLE_FILE_UPLOAD_BYTES` / `LONG_MAX`，不在驱动内重复实现分块逻辑；Restic 家族除外）。
- [ ] 若支持大文件分块，已验证自定义分片大小（`4 MiB` 正整数倍）与触发阈值校验在 Rust / IPC / Desktop UI 一致。
- [ ] 若接入 `cloudsync serve`，已验证透明前处理器（压缩/加密/分块/打包）与分享/流式 ZIP 端到端正常且无敏感信息泄露。
- [ ] 从仓库根目录执行 `cargo build --release --features webdav-http3` 与 `cargo test`（含 `CLOUDSYNC_USN_ACCESS=off` 隔离用例），保留[目标编译参数](CPU-ACCELERATION-ZH.md)。
- [ ] CMake Release 构建通过，`CloudSyncIpcTest`、`CloudSyncShellTest`、`CloudSyncThumbnailTest`、`shared_infra_test` 及 `tests/windows-machine-installer-smoke.ps1 -SelfTest` 全部通过。
