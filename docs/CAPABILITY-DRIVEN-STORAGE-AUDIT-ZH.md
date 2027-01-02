# 存储驱动轻量化与能力驱动公共层审计

2027-01-02 00:55–00:59 用户明确要求清查所有应公共化但实际未公共化的生产实现，普通 Data Pack 的目录索引、版本发布、成员读取、增删改是第一处确认的设计缺口。用户明确要求尽量轻量化驱动，由驱动上报能力，公共层选择不同工作流。本文是实际源码初筛、改造约束与待补清单；不把候选、独立测试或能力声明冒充生产验收。对应共享 I/O 红线见 [SHARED-UPLOAD-AND-IO-BOUNDARIES-ZH.md](SHARED-UPLOAD-AND-IO-BOUNDARIES-ZH.md)。

## 强制的抽象边界

- 业务核心统一管理逻辑路径/目录索引、版本及成员标识、变更计划、增删改/冲突/删除语义、预处理、共享源和实际 BLAKE3、目录/成员的提交与恢复、索引/回执、错误分类、用户状态与回收条件。避免在 Driver A/B 重写同一套业务流程。常用流程必须共享，不只是复用 codec。
- 驱动实现最薄的协议原语：认证和令牌续期、命名和协议分类、对象/目录获取、范围读取、实际写入/会话/分块需求、协议强制摘要、特定版本/条件发布和实际回执、原生事务能力与错误证据。不规定所有驱动必须实现一个庞大 Storage trait；利用已有正交能力与窄接口组合。
- 能力是有证据的类型化合同：版本条件写、不可变唯一对象建立、可确认的正向写入证据、绑定真实版本的范围读取、原生同卷重命名、服务端复制、快照、multipart/compose、目录枚举完整性、认证主体与作用域。区分未支持、未知/未验证、已验证和已确认失败。不能因 API 或返回码名字推测强保证；不按 WPS/S3 等后端名称散落业务分叉。
- 公共层按能力选择原子 CAS、同卷原子发布、追加式目录头与明确冲突保护等策略。WPS 缺少服务端 CAS 不等于不能共享逻辑目录，但也不能假套 CAS 或把同名文件视为已提交。未知提交及多父分支必须保存有界元数据回执，不自动选赢家、重放或清理。能力不足不静默回退到完整业务文件复制。
- 遵循已有协议和有效历史数据格式。为了共享不要自行破坏公开 SDK、有效远端布局或合法用户配置；逐步抽出现有真实生产入口，重复工作流只保留一个权威实现，测试和旧只读格式支持不与活动实现混为一谈。

## 已确认第一批生产入口

| 范围 | 当前源码证据 | 公共化整改 |
|---|---|---|
| Data Pack | `immutable_pack.rs::PackStore` (约335/445–525/540) 已涵盖本地 manifest/entry 读取、generation append/relocate/delete/prune；`direct_s3_pack_split.rs` (约2377–2404/2843+) 重写目录 generation/revision/tombstone/成员选择；Managed catalog 多入口使用 PackStore；WPS普通传输逐文件，无 Data Pack | 提取纯目录/成员/generation planner + authenticated member selector + durable publication state；原有 S3 conditional/ETag 和本地原子发布作为窄 adapter；追加式头/无 CAS 由能力选择公共策略，而非 WPS 专有文件系统 |
| WPS Packing 能力 | `windows/processor_policy_ui.h` 约1697/2648明确仅 Direct S3、Managed Local；`managed_processor_policy_control.rs` 约1833–1858拒 WPS pack规则变化；`wps/remote_preview_pack.rs` 约1–16/3178拒 Domain::Data，Preview非业务 Pack | 先统一上层 catalog；WPS适配验证原生版本绑定范围、唯一对象创建/正向回执/追加式头，无 CAS 不假称原子；无需另写 Pack 编码器 |
| Serve/VFS rename | `serve/backend.rs:260–322` native move失败后可能递归 copy-delete 或整临时文件；VFS已有不同的native-only约束 | 公共 NativeMoveOutcome/rename流程，unsupported 不执行复制代替；explicit copy 真正目的文件与中间副本区分；unknown不当absent |
| 存储存在性 | `remote_store.rs:1754–1759` S3 fallback parent list `if let Ok(entries)`失败可当作 None | 公共存在性结果 Present/Absent/Unknown，条件提交必须有正证；驱动只映射具体底层失败 |
| Durable状态 | `restic_publication.rs:5–10,35` 独立sqlite开/创建，has_pending亦可能创建；用户明确要shared state.db | 公共模块化持久状态、noncreating检查、缺失unknown HOLD与严格一次导入；派生可重建index与不可丢提交回执分开 |
| WinFsp | `mount-helper/vfs.go:723` 常规sync无条件Create overwrite=true；`acquireWrite`整写stage再backend stage，变换再次整落盘 | 公共 owner-bound random-write session，仅唯一必要seek stage和实际final representation，能力选择同volume发布/直接流向协议，未知保metadata receipts |
| WPS本地与SDK | Host和 SDK standalone `sync.rs:765/853,886/900` 不同同步工作流，独立 full source stage与下载后copy；部分 old helper仅证摘要仍下载整份 | 公共 StableSource+proof 与唯一final publish、共享metadata observation，不改变显式公开SDK契约；区分实际 public one-shot unknown-length 格式约束和生产可复用已知长度入口 |

审计过程中记录每项真实可达的caller、当前公共模块与重复逻辑、行为不变量、能力证据、迁移 & 至少一个真实故障/正常回归，先消除真实P0，再逐步归并业务编排层。各层整体验收应检查多设备/重启、条件竞争、未知回执、没有全量磁盘中间副本和原有有效远端格式读取。当前仅初筛；完整分驱动清单及每项验证随本轮推进追加。


## 01:02 第一轮扩展：已有公共原语必须接入实际业务路径

- `src/storage_capability.rs::Capabilities::measured` 与 `plan_transaction` 已有绑定 exact endpoint scope 的实测条件写/Multipart/协调唯一发布证据及纯决策。实际全 `src` 搜索只找到本模块定义和测试，没有生产调用者。优先扩展和接入这个公共证据/策略层（补 append-only revision/range/read/list/native move/server-copy/ownership 等正交能力），而不是每个驱动再定义自己的业务能力分支，或把已有纯测试误报成生产已使用。
- `sync_runtime.rs` 已有 ControlFiles、重试退避、缺失侧判定，`sync_decision.rs` 已有冲突选择和保留目录操作。真实 `client.rs:1759`、Restic `restic_workspace.rs:818`、WPS `sync.rs:7560` 使用公共 control，GD/OD 各有完整 sync_once 并复用部分三方判定/用户冲突助手，Direct/GD/OD/WPS 又分别实现 KeepAndUpload/ExcludeLocal/RecycleLocal/Hold 的执行分派（约2537–2884、451–492、1142–1193、4659–4697）。缺口不是所有 watcher 都重写，而是共同决策结果仍由每驱动重复开展业务步骤；下一步抽公共 typed action executor/目录事务，保各协议真实授权、远端版本、同名冲突而非用通用弱条件替代。
- Windows `cloud_windows.rs` Provider/ResticCloud/WpsCloud 各有 native connect/maintain/pause/disconnect/Drop、callback guard、Search/rollback；`audit_pending_generic`（约393/477）合法 identity parse 被当成 current baseline，Restic 独立 `restic_workspace.rs:173/219` clean refresh 未核 exact DB ref，而 WPS 独立 `sync.rs:6537` 计算实际 hash/size。公共 traversal、ancestor blocked/incomplete预算 policy 和 provider proof adapter 必须要求真实 VerifiedCurrent（不能合法格式即同步完成），保真实 CF/version语义。CS Server `client.rs:497` batch progress delta 与共同 ExplorerPlan 的 witness 模型不一致；公共化进度/flag ownership receipts，保底层协议实际差异。
- `src/direct_s3_preflight` 一类工作流不能按名称硬承诺已资格。任何 catalog publish 能力需由真实 endpoint+source/remote identity 证据支撑；Direct S3 普通自动打包前置 owner/census、WPS 无 expected fver 的 commit primitive、Managed Local same-inode publish 都只是该公共目录事务的不同执行策略。
- Native CS `client_transfers.rs:223/277` remote cache hit/Missing为空等 no-body upload路径只复核metadata，无法证明同长度、同mtime映射改写的原源完整BLAKE3。统一 shared no-body content proof；partial subset仍需同actual source proof。`Direct source_for_upload`手写B3及 Direct/CS/Restic源资格 wrapper 重复，抽公共 Workspace source admission policy，绝不放宽CF或明确批准的双链证据。
- `crates/engine/src/workspace_policy_state.rs` 约229/291 自己探测DB/witness/legacy，遗漏孤立 initializer candidate；SDK `state_journal.rs:385 has_evidence_for_rebuild` 也存在同类旁路，须复用共享不创建 authority probe，错误/HOLD保留证据。
- WPS `sync.rs:5517–5524` 普通替换进入 `local_replace.rs:230–253,267` 把 SDK 已经完整下载的 logical stage 再复制到 private stage；seed-only 下载1338同类。正确复用已有 HistoryPrivateStage 单物理 final sink，适配共享持久本地替换而非再增加完整文件。旧 archive verify-only 已收敛为纯摘要观察的方向，普通原件共享读资格仍需核对。
- Share/Serve/Store 审计继续：transform-enabled `serve/preprocess.rs:2297–2430` 可能先删旧目标再调用移动，若原生能力不足会破坏旧目标；真实 public capability preflight 必须早于 mkdir/delete，unknown 不能执行破坏性步骤。无需为能力不足创建完整副本或假回滚。

以上是源代码与既有实际证据，不是声称所有发现都已经复现或修复。R11 编译已真实通过（文档变更不影响源 pin）；实际 Pack 原先重入死锁修正后逐项 bounded loopback 6/6（五个旧 Pack + 新 Split session），非 WPS 普通 Data Pack 实现证明。继续逐项以共享核心 + 能力适配闭合，不再将纯枚举/单位能力测试当产品已接入。


## 01:07 原先提出的 Restic 驱动例外方案（01:08 已撤回，不作为当前要求）

Restic 自己管理仓库格式、压缩和加密。这是唯一允许绕开 CS 公共内容预处理的后端：CS 的预处理配置界面只提供 Restic 原生压缩和加密配置，不提供或额外实施 CS 的小文件 Packing、大文件分片、内容变换等开关。原生仓库内部 pack、压缩、加密及其有效版本格式保持由 Restic 负责。其状态、上传/下载源证据、未确认业务事务、目录逻辑、恢复、错误和用户反馈仍应尽量共用；不能扩张此例外到整个业务生命周期。除 Restic 外，所有存储驱动都依据共享能力合同管理内容处理，而非另开专属预处理路径。协议本身必需的摘要、认证、网络传输格式和版本条件仍属薄协议适配，不是例外预处理。现需检查所有 UI 填充/保存、后端校验及旧配置未知字段，确保显示和运行一致；不能只隐藏开关却在实际路径执行叠加预处理。


## 01:08 用户撤回前述方案，重新审视 Restic 层级（后续 01:10 已定稿）

用户明确撤回把 Restic 视为特殊存储驱动的前案，提出 Restic 应是另一种中间层，而非实际存储驱动。暂不修改 Restic UI 或运行模式，也不把前述例外继续作为实现约束。待审视实际 `restic.rs` / `restic_workspace.rs` 与底层 Local/S3/WebDAV 等提供者能力、工作区注册及配置的耦合：底层实际存储能力、仓库层的快照/去重/加密/压缩，以及 CS 统一同步/呈现工作流是不同职责。不能将该分层假设误称为所有底层驱动已支持 Restic，新中间层的能力、格式与迁移需实证。其持久业务状态公共化、源内容证明及 no-copy 约束继续适用，不因此另开任意驱动专属业务例外。


## 01:10–01:11 用户正式定稿：两种不可变前处理器大类 + 独立加密页

- 底层存储驱动（真实 backend、能力与协议）与前处理器大类是两个正交维度。前处理器大类仅 CloudSync 与 Restic；新建存储时向导独立一步选择，默认 CloudSync。选定并创建后不可更改，不能靠 UI 隐藏开关伪造不可变性；后端保存、绑定、重连与 CLI 必须验证一致。
- 共享序列化约定：`ProcessorFamily { CloudSync, Restic }`；配置与注册工作区顶层 required `processor_family` 值 `cloudsync` / `restic`，创建时显式默认 CloudSync，已有配置缺失/非法值不得自动默认为新类型。真实 `backend` 与 runtime route/mode 区分；Restic 是 repository preprocessor layer 而非 transport backend。用户明确允许内部结构 breaking、无旧模式兼容迁移；旧配置不能解释时说明/拒绝，不因此删除旧工作区或已有仓库。公开协议和 valid remote data 不随意改变。
- 两种大类都须有独立「加密」向导页。Restic 的原生仓库加密强制，创建必须输入并确认仓库密码，连接已有仓库需真实授权解锁；无取消加密开关，不额外叠加 CS 加密。CloudSync 提供可选加密复选框，默认不勾选；勾选后填写并确认密码，沿共同内容加密策略。不得将密钥/密码暴露进日志或普通状态回执。
- CloudSync 大类承载统一普通前处理器（压缩、加密、Packing、分片等），Restic 大类按其原生仓库快照、去重、压缩、加密策略执行。两者均继续使用公共源/状态/权限/工作流及底层实际驱动能力。不能因为新增 family 就假称所有底层已支持 Restic；未具备 common Store adapter、仓库锁或真实版本语义的组合须显式未资格，不显示为可用。现有合法已资格 Restic 运行路径应保留其实际能力。
- 向导前置选择真实 driver，family 独立页及 encryption 独立页必须进入 actual welcome/configure/folder/safety/review/result 的导航和校验。Review显示真实 storage+family+加密（只状态、不显示密码）。运行时与管理 UI 分别派生路由，严格验证创建后 immutable family，不允许通过编辑或 CLI 参数改变。所有实际入口与桌面/CLI/host schema fixture同步；源码修改后必须创建、拒不支持组合、拒旧配置、拒更换 family、必填加密与默认未勾选等真实测试。
