# 同步问题的处理按钮、批量删除确认与冲突选择

适用于 Windows x64 普通桌面同步。以下行为需要同一版的桌面端和同步核心。[上传回执与 Explorer 排障](WPS-UPLOAD-RECOVERY-AND-EXPLORER-ZH.md)另列上传核对、状态列、旧版回执和手工维护命令。

## 用户看到的流程

程序运行时，在删除同步已启用且监听器连续工作时，明确观察到的文件或文件夹删除经身份和范围复核后直接同步。停机、暂停或事件丢失期间发现的缺失，以及无法证明为删除的变化，在完整清点后合并提问。程序不会因超时而替用户选择。

- **通知上直接处理。** 只有一项时问「你删除了文件『示例.jpg』吗？」，提供「是，同步删除」「没有，恢复」「查看详情」。多项按实际数量显示「同步删除 N 项」「恢复 M 项」「查看详情」。点击明确动作就执行，无需打开设置或进行第二次确认。删除会同步到其他设备，整夹删除包含子项。
- **保护逐项生效。** 如果 4 项中有 1 项含未选择的内容或云端发生变化，提供「同步删除 3 项」和「恢复 4 项」。选删除时保留受保护的那一项。全部受保护时只提供恢复和详情，逐项显示原因。驱动仅支持删除空文件夹时同样处理。
- **只有一份清单。** 点击通知正文、详情、托盘、设置或资源管理器当前批次入口，都进入同一个选择窗口。文件名和目录分别换行，受保护的行列明原因。单项无需勾选。多项可以全选、取消全选或逐项勾选。操作按钮显示可处理数量，保护项不计入可删除数。未勾选、关闭通知或选「稍后决定」不改变文件。
- **恢复。** 已有文件不会被覆盖。按需文件恢复后先显示，打开时下载。普通模式或需要转换内容的文件会下载所需数据。
- **通知不可用。** 保留应用内处理入口并记录失败。严禁使用经典 Windows 气泡，包括测试、资源管理器菜单和故障降级。只有用户明确选择查看、登录或配置等需要窗口的操作才切换界面。

## 冲突选择

两个端点分别改过同一文件，且内容不同，桌面端会先保留两个版本。清点结束后，「同步与备份」列出待处理项。Windows 交互通知的下拉框默认选择「查看详情」。点击通知正文也只进入详情。可在详情里逐个查看路径、两端大小和修改时间，最后选定**整批**的处理方式。资源管理器里的「解决同步冲突」也能打开当前清单。选中同时包含两类问题的父文件夹时，设置页会分别列出两个入口。

| 通知选项 | 执行结果 |
|---|---|
| 查看详情 | 仅打开清单。关闭、取消或选择稍后决定均不会改写文件 |
| 都保留 | 保留两个版本。WPS 版本沿用原名，本地修改另存一份，下一轮按正常规则同步。其他驱动使用各自的保留副本方式 |
| 保留最新的 | 每个文件分别比较两端的修改时间。只比较整秒，时间相同或未知时都保留。详情先预览保留本地、保留远端和都保留的文件数。电脑时钟不准确时建议先核对时间 |
| 只保留远端 | 以本轮核对过的远端版本替换本地版本 |
| 只保留本地 | 把核对过的本地版本提交给另一端 |

通知里选择具体操作并点「确定」才会提交。若其中一项不支持安全替换远端，整批隐藏「保留最新的」和「只保留本地」。已选的 WPS 自动策略继续生效。默认 `copy` 通过桌面常驻进程询问，显式 `latest` 仍按原规则自动取新，同秒取本地。独立命令行保留原语义。文件与目录的类型冲突、历史副本和未完成的写入各自走原来的保护流程。

## 各类问题的操作

在「同步与备份」顶部先显示当前可以执行的操作。「查看详情」提供受影响项目和进一步说明。敏感诊断和文件路径不作为按钮命令。无法在本机自行取得的权限、登录授权、额外存储空间和版本取舍仍需用户或管理员决定。

| 现场情况 | 优先操作与实际效果 |
|---|---|
| WPS 上传等待结果、重启提示未确认 | 「核对上传并继续」重查提交回执、当前版本、原件和归档。没有可用回执时，可下载完整内容比对。匹配后自动继续。核对和缺失项选择相互独立。只有证明从未提交的分块上传才可重新安排 |
| WPS 上次删除没有收到结果、重命名或本地替换没有完成 | 「只读检查待处理项」核对当前状态。已发送的删除不得自动重发。删除结果仍不确定时保留记录 |
| 冲突副本已妥善保留 | 「保留两份并继续」启动下一轮同步。尚未确认保留两份时，进入待处理项或查看本地文件，不能将冲突静默当作完成 |
| 网络断开、服务暂不可用、文件占用或正在变化 | 「重新检查并同步」重新发起检查。连接已断开时可重新连接。服务端限流保留退避，避免连续请求 |
| WPS 或受支持的网盘需要登录 | 「重新登录」正常断开当前工作区并打开授权入口。登录由账号持有人完成 |
| 访问被拒、云端范围或上传权限异常 | 已保存且可检查的账户用「检查访问权限并重试」做只读访问检查，检查通过并确认工作区未切换后再同步。其他入口定位到连接设置 |
| 本机或云端空间不足 | 「检查可用空间」刷新并展开容量详情，不自动清理文件 |
| 按需文件服务异常、进程通信中断 | 在连接状态允许时「重新连接并同步」。保留原目录和索引 |
| 配置、账号绑定、证书或主机身份不符 | 进入连接设置核对。禁止自动信任陌生身份或重建索引 |
| 前处理设置有变化 | 「检查前处理设置」定位到配置页，保留现有文件 |
| 本机目录有保留内容、其他后端无法确认移动或发布、内容校验失败 | 按后端的保护状态打开待处理项、本地文件或活动。不能自动删除、覆盖、跳过校验或再次提交 |
| 未分类错误 | 展示当前允许的重试、连接检查或详情。旧版非结构化错误只能用于选择帮助文案，不能授权数据操作 |

## 防止重复打扰

1. 桌面端按轮次收集全部清单。每页最多 64 项，最近活动仅展示前 20 项。末页校验总数、页序和当前会话后，再等扫描终态。缺页、混入其他会话或不完整列表都不能操作。
2. 设置页在本轮清点完成后展示结果。通知额外等待 5 秒。期间收到新一轮开始事件则重新清点，先排空已到达的事件，再判断是否应通知。相同清单的短轮询保留原定时点。缺失和文件冲突同时出现时分两类询问，第二条再延后 2 秒。
3. 首次通知后，相同项目重扫、只剩原清单中的部分项目、重复轮询都不重新弹出。即使前 20 项没变，后续批次新增的路径也能被发现。清单清零后再次消失才是新事件。旧通知在清单或工作区切换后失效。
4. 一般同步错误按工作区及故障类别去重，连续失败和启动新一轮都不重置，成功后才重新允许同类提醒。去重状态只保留在当前进程中。

5. 清单换了会话但没有新增项目时，静默更新通知中心的操作。重扫时点击仅暂存到下一个终态，最多 90 秒。工作区、原通知或清单已失效时不执行。只在清单连续相同且原操作仍有效时保留选择。不要在每轮开始时重置去重状态。

## WPS 维护边界

- Windows 桌面常驻进程在完整快照里筛选本地缺少、基线有记录、云端仍存在的非根项目。只有相同物理文件身份和内容等信息能证明改名时，才从缺失清单排除。不同文件仅内容相同仍需提问。首次出现的云端新文件按原规则同步。服务器上消失的项目遵守原来的反向删除设置。独立命令行没有这组交互按钮。
- 过去的 `remote-directory-delete-hold` 表示不应自行删除的目录。桌面现在保留相应子树与基线，统计缺失文件和文件夹，完成其他正常动作。若同时存在待核对上传、删除或别的失败，不能报整轮成功。独立命令行仍保留非空目录保护。
- 本轮显式删除只针对选择中的可删除对象。点击通知「同步删除 N 项」相当于选择本轮全部可删除项。它独立于自动删除设置，不会修改 `delete_remote`。同步根不能成为删除目标。到达实际删除前重新核实登录和工作区绑定、选择范围、本地仍缺失、完整子树、同一对象及版本、无重叠待处理操作、未暂停或退出。子树逐层枚举未过滤内容。普通目录删除只向 WPS 提交一次原目录 ID，禁止逐个遍历删除孩子。
- 每个删除目标先写入持久化意图，确认云端缺失后才能在同一事务中结算索引。未收到确定结果时停止本批，保留证据，重启只能重新观察。多个独立目标没有跨项目事务，前面已完成的选择可能已经生效。WPS 没有可依赖的原子条件删除，最后一次核对到提交之间仍存在并发变化窗口，也不保证可从回收站撤销。
- 恢复前在 `wps_meta.restore_missing_directories_v1` 保存原目标身份。中途退出后重新核对身份并补齐缺少的部分，跳过已存在的内容。恢复结束后重新清点，再恢复常规同步。该记录不携带删除权限。
- 有回执的上传先按原目标和版本自动核对。分块上传已到提交阶段且云端出现原目标时，每进程每记录允许一次自动完整读回。其他没有有效回执的新尝试由用户触发核对，限定本次展示的待处理上传记录，最多 20 条。成功后将原记录和证据原子移入 `wps_meta.observed_upload_v1_<id>`，保留归档。不能用内容一致虚构提交回执或绕过明确的矛盾回执。没有合法证据时继续保留，不能自动清表。
- 用户选择远端版本时，普通工作区使用原文件替换日志。在 Windows 按需目录内，先核对已注册根、父目录和原文件身份，完整验证新旧内容。私有目录 `.cloudsync-work/wps-conflict-<id>/` 内的 `original` 和 `source.json` 用于保留原件及路径证据。临时文件只可发布到空出的原名，后来出现的同名文件不得被覆盖。变更后须用下载文件的新身份核实同步基线及 Explorer 状态，不能给旧传输重新绑定到其他文件。
- 面向用户只说明「恢复后先显示文件，打开时再下载」。底层 CFAPI 标识、页码、信号和诊断码只用于开发排障。严重故障红叉，冲突和暂时中断黄色警告。原生蓝箭头可能和补充标记并存，必须另查传输标志和进度是否清零。

代码入口见[同步计划](../crates/wps/src/wps/sync.rs)、[批量选择与意图绑定](../crates/wps/src/wps/sync/retained.rs)、[删除结算](../crates/wps/src/wps/sync/remote_delete.rs)、[上传核对](../crates/wps/src/wps/sync/upload_confirmation.rs)、[桌面操作映射](../windows/sync_recovery_guidance.h)、[清单和按钮](../windows/sync_recovery_ui.h)、[文件选择](../crates/wps/src/wps/sync/conflict_review.rs)、[冲突比较窗口](../windows/sync_conflict_ui.h)及[事件协议](desktop-ipc.md#shared-desktop-decisions)。

## 驱动范围和待办

公共层位于 [sync_decision.rs](../crates/base/src/sync_decision.rs)。桌面常驻工作区共享批次、延迟通知、清单、按钮和选择信号。每个驱动负责识别自身的冲突和未观察到的本地缺失，重新核对身份及执行读写。桌面端只传递动作和已显示的序号。普通错误分类、处理入口和通知去重由 [Windows 桌面](../windows/sync_recovery_guidance.h)统一提供。

| 驱动与模式 | 已接入的范围 | 验收状态 |
|---|---|---|
| WPS 365 普通文件与按需文件 | 批量询问文件、目录和文件冲突。可恢复、选择版本，确认后按对象身份提交删除。有上传回执和无回执的核对路径各自独立 | 本轮验证 WPS 和公共桌面路径，详见下节 |
| [CloudSync Server](../crates/server/src/client.rs) | 临时同步计划把缺失项、文件冲突隔离出来。按现有版本和工作区状态重新规划。非空目录保护 | 待实测 |
| [OneDrive](../crates/drives/src/onedrive/sync.rs) | 保留待决定前的基线，避免增量游标前移把冲突变成单边修改。使用对象 ID 和版本核对 | 待实测 |
| [Google Drive](../crates/drives/src/google_drive/sync.rs) | 清点缺失和文件冲突，按当前对象重查。「都保留」先保存另一版本，再处理原名 | 待实测 |
| [Direct 双向](../crates/direct/src/direct_bidirectional.rs) 的本地目录、S3、WebDAV、SFTP | 普通文件计划共用选择策略。是否可覆盖、删除取决于存储目标能力及当前对象身份，不能确认时保留副本 | 待实测 |
| [双本地目录](../src/ordinary_local_pair.rs) | 普通文件冲突与左侧已跟踪文件、目录缺失。保留副本及空目录保护 | 待实测 |
| [Direct 单向镜像](../crates/direct/src/direct_missing_review.rs) | 仅在启用向目标传播删除且有索引时询问缺失。恢复文件需与上次发布内容完全一致。不会发现并下载其他目标端文件 | 待实测 |
| 快照、只增不删、托管或打包仓库、只读入口 | 沿用各自保存或验证流程。没有双方可写的同名文件时不提供二选一覆盖，也不会将本地消失解释为删除历史版本 | 仅公共状态提示。各模式检查待办 |

按本轮要求，**以下已补齐隔离回环/本地自动化验收**；真实云账号、外部 SFTP/FTP 服务、干净 Windows 虚拟机与按需文件交互联调仍为待办。编译和回环测试不能代替真实云端验收。

- [x] **CloudSync Server（隔离回环）**：`tests/non_wps_drivers_decision_acceptance.rs::server_conflict_missing_review_nonempty_dir_and_reconnect`、`sync` (31/31)、`client_cursor` (2/2)。既有失败：`server_shared_companion_multiprocess::multiprocess_wps_memory_companion_no_durable_index_and_hold` 退出码 `81`（`WpsMediaHold::Waiting`），待单独排查。
- [x] **OneDrive / Google Drive（隔离回环 + 修复）**：修复上传暂存 Windows `ERROR_SHARING_VIOLATION`（改用 `Exclusive::create_temp`）与 Google Drive 空目录删除日志缺陷；`onedrive::` + `google_drive::` lib **145 passed**、`onedrive_e2e_acceptance` **15 passed**、`google_drive_e2e_acceptance` **11 passed**、`od_gd_decision_and_range_acceptance` **4 passed**（含多页游标保留、403、并发 Range 206 与 200 回退、Google Docs 边界、冲突五选一与缺失保护）。
- [x] **Direct（Local / S3 / WebDAV / SFTP 约束）**：`direct_pause_status` (1/1)、`direct_webdav` (3/3)、`w29_direct_matrix` (6/6, 1 ignored)、`w29_s3_conditional` (10/10, 1 ignored) 及 `tests/non_wps_drivers_decision_acceptance.rs` 覆盖弱 ETag / 429 限流 / `If-Match` PUT、单向镜像精确哈希恢复、WebDAV 隐藏危险操作与 SFTP 越界 fail-closed。
- [x] **双本地目录与 Restic 受限模式（隔离本地）**：`ordinary_pause_reconnect` (1/1)、`restic_pause_reconnect` (1/1, 1 ignored)、`ordinary_local_batch_conflict_nonempty_dir_and_readonly_dest`、`restic_watch_never_offers_delete_or_overwrite_decisions` 均通过。
- [ ] 真实 CloudSync Server 按需文件交互决策、真实 Microsoft Graph / Google Drive 账号、真实 S3/WebDAV/FTP/SFTP 服务（含 `w29_sftp_acceptance` 7 项外部 SSH 与 `w29_direct_external_storage_universal_matrix`）。

## 增量验证

### 历史验证（shared-v8-fast）

新一轮的菜单互斥、作用域防护、按需活动、错误向父目录汇总和动态并发另见[v9 验收范围](TRANSFER-AND-EXPLORER-V9-ZH.md#验收与待办)。

本次仍是 0.1.0，基于 `1ced051`。用[构建与校验说明](build-verification.md#配套分发与校验)区分同名安装包。桌面和同步核心须同时更新。

| 场景 | 结果和边界 |
|---|---|
| 核心回归 | `wps::sync::` 99 项通过、3 项忽略、0 失败。WPS 冲突回环 7 项通过。监听删除、公共决策、错误事件顺序 4 项通过。与旧批次范围有重叠 |
| WPS 分块上传 | 本地服务模拟 21,309 KiB 文件，正常分块合并并与两个同目录文件分别提交。第二块取票失败后小文件仍完成，重启新建会话再传。服务端已提交但回包丢失，下一轮读回一致，未重复提交 |
| 旧记录和混合动作 | 在隔离目录构造提交前留下的第二块取票记录。点击 Verify 后重新上传，待处理记录归零，实际发布一次。缺失项同时存在时仍留在清单，云端和本地均未被该动作改动 |
| 清单中的删除 | `owned_loopback_missing_intent_` 6 项通过。已确认整夹删除可包含一个已核对的子项。验证跨页保留未选项、远端内容有变化时拒绝旧选择、单次消费、响应丢失后只观察和关闭清单时不推断意图 |
| 运行中与离线删除 | 真实 NTFS 按需文件测试根，在同步删除开启时在线删除一个文件及一个带子项的文件夹，服务端收到两个删除请求，无再次确认。停止监听后删除的文件在重启时要求确认，云端和基线保留 |
| Explorer 状态 | 真实 Shell 属性中，失败图片主状态为 4，另有唯一 ID 2 红叉「同步错误」，无活动进度。两份同级文件均为 2，无错误或传输标记。重启核对后待处理归零、没有重发，正常脱离 |
| Windows 通知 | 独立测试身份运行生产通知代码，分别在 STA 和 MTA 查询真实 Windows 通知历史。覆盖混合清单的三个动作、冲突下拉框、上传核对、重试、路由和过期拒绝。历史记录和模拟激活不等于用户已在安装版上亲手点过 |
| WinUI | 用隔离进程、合成文件名和真实事件对象测试清单选择、受保护行、统一详情、独立核对与冲突选择。175% 缩放下复核五张实窗截图，四行的文件名、路径、保护原因和「同步删除 3 项 / 恢复 4 项」均可见。单项不要求勾选。冲突清单显示版本和预览。上传核对、缺失项与详情按钮在 760 DIP 宽度排成一行，460 DIP 宽度分两行。测试体与逐行文字检查均通过 |

测试证据按类型放在 `target/p0-20261230/` 的 `rust-dev-evidence`、`cfapi-evidence` 和 `win-evidence`。没有在本机安装或升级正式应用，没有接入用户生产 WPS 账号或修改其同步目录。其他存储驱动只记录接入与待办。不要用已有 WPS 和桌面结果替代其他后端实测。

### 此前的验证记录（shared-v7）

以下内容仅保留历史验收范围。当前交互以本文上方的流程为准。此前配套构建标识为 `shared-v7`，基于 `1ced051`。产品版本仍为 0.1.0。分发时应同时提供安装包和同目录的 SHA-256 校验文件，用户可按[本地构建说明](build-verification.md)区分此前的同名包。

本轮使用独立临时目录、本地模拟 WPS 服务和独立的 Windows 测试工作区。没有连接生产账号、操作用户目录或在本机安装新版本。Windows 系统实际通知展示取决于通知注册、系统设置和勿扰状态，自动化验证覆盖通知内容、激活路由与设置窗口。

### 验证记录

以下按改动范围记录，多个批次有交集。每次增量的通过数不得再次相加。仓库中的 `target/p0-20261230/` 存放本次构建日志，未纳入源码补丁。

| 范围 | 实际结果 |
|---|---|
| 公共决策单测 | `sync_decision::tests` 2 项通过。覆盖目录边界，以及按文件比较时间、同秒或时间未知时保留两份 |
| WPS 回环服务 | 缺失确认 6 项、一键恢复 4 项、冲突 6 项共 16 项通过。含 66 项缺失的跨页勾选、取消后恢复、丢失删除响应后只观察、相同长度但内容不同的拒绝、重命名与复制区分。按需替换调整后冲突 6 项再验通过 |
| WPS 跨页冲突 | 新增 65 项清单。第 65 项在用户作出选择前被远端改动，整批旧操作失效。保留所有本地内容和新的远端版本，服务端没有收到写请求 |
| WPS 删除意图 | `wps::sync::remote_delete` 7 项通过。包含持久化后重开、重复记录、索引变化与无权限时拒绝 |
| Windows 按需文件恢复 | 已存在的远端副本恢复后为 0 字节驻留，未下载内容、未提交上传。正常脱离后校验 131,385 字节原文。保护含隐藏子项的目录时，另两个上传可以完成，11,518 KiB 图片只需一次校验回读，没有重复提交 |
| Windows 按需文件冲突 | 「只保留远端」「都保留」「只保留本地」各一项通过。同步前显示警告，执行后核对两端字节，警告位、活动进度及补充图标已清除。「只保留本地」只提交一次 |
| Windows「保留最新的」 | 一批三份文件分别测试本地较新、远端较新与时间相同。连续四轮的未决数为 3、0、0、0，累计提交数为 0、1、2、2。第二次提交为同秒编辑保留的独立副本。最后三个原路径均已同步，系统返回的提供程序状态为 2。所有测试根均已正常脱离 |
| 桌面交互 | `CloudSyncRecoveryGuidanceTest`、`CloudSyncNotificationPayloadTest`、`CloudSyncNotificationRoutingTest`、`CloudSyncWpsExistingEditContractTest` 通过。WinUI 专用目标实际打开清单，验证勾选恢复、受保护项禁删、二次确认、全部恢复、同时显示两类提问、受限选项、取消与旧通知失效。模拟 Explorer 入口使用当前清单，未执行文件操作。最终增量验证了最新版本计数预览、处于同一秒的版本都保留、子进程已结束时两类选择均不可执行 |

### 怎样复现

1. 准备隔离的 NTFS 临时目录，给测试进程设置 `TEMP`、`TMP` 和 `CLOUDSYNC_USN_ACCESS=off`。按[本地环境说明](build-verification.md)准备编译器，使用仓库根目录的 Cargo 配置。
2. 在 `cargo test --locked -p cloudsync --features owned-wps-loopback-fixture,webdav-http3` 后追加下列目标和过滤器。使用单线程。名称以 `owned_loopback_` 开头的测试需要本地模拟服务，禁止对着真实账号重放。
3. 在独立临时目录中执行 Windows 按需文件用例，先 `--test wps_cloud_files --no-run` 构建测试专用程序。只对需要的精确单例设置 `CLOUDSYNC_CFAPI_TEST=1`，保持 `CLOUDSYNC_CFAPI_OBSERVE` 未设置。逐项使用 `--exact --nocapture --test-threads=1`。核对实际运行了测试体和子进程，确认注册与脱离。未设置环境变量时测试可能直接跳过。
4. 仅在开发构建中显式指定 CMake 目标 `CloudSyncRecoveryUiTest`。以 `--smoke-sync-recovery-only` 启动隔离进程，等待进程退出，检查退出码和 trace 末尾的 PASS。发布包不得携带此程序、开发开关或回环服务功能。

过滤器和单例名如下。

```text
--lib sync_decision::tests -- --test-threads=1
--lib wps::sync::remote_delete -- --test-threads=1
--test wps_mock -- wps_conflict_review:: owned_loopback_one_click_ owned_loopback_missing_intent_ --nocapture --test-threads=1

windows_cloud::wps_fod_ask_for_missing_item_and_restore_without_downloading
windows_cloud::wps_fod_directory_retention_preserves_hidden_child_and_settles_siblings
windows_cloud::wps_fod_batch_conflict_keep_remote_replaces_only_after_choice
windows_cloud::wps_fod_batch_conflict_keep_both_preserves_local_edit
windows_cloud::wps_fod_batch_conflict_keep_local_updates_once
windows_cloud::wps_fod_batch_latest_three_files_stable_after_two_rescans
```

## 本地保留目录一键处理（`v14-fix10` · 全双端驱动公共契约）

云端已删除某目录但本地仍残留内容（如已排除项、未确认子项、隐藏/重解析点或删除失败项）时，不再触发全局 `local-directory-delete-hold` 中断整个工作区，也不会再设置导致 Explorer 全盘隐藏状态图标的 `CF_PROVIDER_STATUS_ERROR`（`native/cloud.cpp` 已改为 `CF_PROVIDER_STATUS_IDLE`，逐项使用 `PKEY_LastSyncWarning = 0x80070179` 黄色警告三角并向上传播至父目录）。

- **公共协议（`crates/base/src/sync_decision.rs`）**：通过分页通知 `local-retained-items-v1` / `local-retained-v1` 与一次性 Win32 共享内存/事件（`Local\CloudSync-LocalRetained-Selection-<id>`、`Local\CloudSync-LocalRetained-Apply-<id>`）传递受限清单，支持 `count_local_dir_children`（标记符号链接/重解析点/隐藏/系统项为 `reparse-or-symlink`）、`move_dir_to_recycle_bin`（Windows `SHFileOperationW` `FOF_ALLOWUNDO`，拒绝受保护项）与 `exclude_local_dir`（复用 `exclusions::set_manual` 原子写入）。
- **三个一键选项（WinUI `ContentDialog` & Explorer 右键）**：
  1. **保留本地并重新上传**（掩码 `1`）：重建远端目录并重新上传保留内容；
  2. **仅保留本地（加入排除）**（掩码 `3`）：原子写入手工排除规则并保留本地内容；
  3. **移至系统回收站**（掩码 `2`）：仅对非受保护目录生效；含符号链接/重解析点/隐藏/系统项的目录在界面标注「已保护」并在批处理时自动跳过（保持 `0` Held）。
- **共存规则**：当本地保留目录与待核对上传、缺失项同时存在时，`Fix::Verify` 优先作为主恢复按钮，同时保留「处理保留目录…」（`settingsLocalRetainedButton`）与「处理缺失项（N）」（`settingsMissingButton`）按钮并行可见，避免互相遮挡。
- **WPS 规划与复核修复（`crates/wps/src/wps/sync.rs`）**：`plan()` 在发射 `Action::DeleteLocalDir` 时不再跳过自身子树（允许 Phase 3 先清理未变动的已同步子项，使真正变空的目录在 Phase 4 被安全移除）；`verify_remote_absence_for_local_delete` 向上回溯到父目录仍存在于远端（或为已选根）的最浅缺失祖先；非空或受保护目录仅按单路径记为 `retained_local_directory` 并在 Explorer 标黄警告，其余文件继续同步。
- **覆盖驱动**：WPS（`crates/wps/src/wps/sync.rs`）、OneDrive（`crates/drives/src/onedrive/sync.rs`）、Google Drive（`crates/drives/src/google_drive/sync.rs`）、Direct 双向（`crates/direct/src/direct_bidirectional.rs`）统一接入；CloudSync Server（`crates/server/src/client.rs`）现有 `remove_dir` 仅用于目录改文件的单层替换，不存在非空本地目录删除路径。



## `v14-fix12b` 增量修复（WPS Verify P0、通知点击与卡片布局）

- **WPS `Verify` 两处 P0 修复（`crates/wps/src/wps/sync/upload_confirmation.rs`）**：
  1. `verify_remote_absent_for_pending`：未确认新文件上传的 `expected_id == 0`，旧代码直接调用 `observe_delete_target`（要求 `id > 0`）导致核对 100% 失败；现对 `id == 0` 改为通过最新父目录列表（`observe_reviewed_children` / `list_children`）确认无同名非删除项后再归档。
  2. `recheck_pending_uploads`：将 `check_block_attempt` 前移到 `strict_eligible` 之前，确保远端目标缺失时仍能执行 `BlockCheck::Replan` 清理提交前分块日志；同时保留 `block_valid` 保护，未决的已提交分块上传在严格和灵活两条路径下均保持 fail-closed。
- **通知激活与卡片布局（已合入 `v14-fix12` / `v14-fix12b`）**：
  - `windows/desktop_notifications.h` 采用 8 槽最近令牌环并补充 `AllowSetForegroundWindow`，`windows/main.cpp` 激活时执行 `ShowWindow(SW_RESTORE/SW_SHOW)` 与 `SetForegroundWindow`，避免点击通知无反应。
  - `windows/conflict_pending_decision_ui.h` 改为自适应换行 `Grid`，WPS 仅上传核对场景隐藏无关的本地替换按钮，主按钮聚焦「核对并清理记录…」，收到 `SYNC OK` 后及时重置旧横幅状态。
- **自动化验证**：`wps_mock` 6/6、`conflict_pending_decision_test`、`notification_payload`、`sync_recovery_guidance`、`onedrive::wire_tests` 冲突五选一/缺失保护/保留目录、`google_drive::tests` 缺失保护/保留目录（`stale_uncreated_reservation_and_local_retained_keep_or_exclude` 已修复测试内 `Mutex` 双重加锁并通过）及 `sync_decision::tests` 2/2 均通过。
