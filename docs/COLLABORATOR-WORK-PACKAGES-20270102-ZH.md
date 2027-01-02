# CloudSync 同级协作工作包与任务账本（2027-01-02）

仓库：[HSOS6Miyabi/CloudSync](https://github.com/HSOS6Miyabi/CloudSync) · 主线：`main`。编制依据：2027-01-02 12:30 时点源码 `c306376270b37714d7cf3cdbd1e88eb5ac1ba65e`；主线持续推进，执行前请核对更新后的实际代码、文档、提交与测试，不把旧候选当成当前缺陷。

## 0. 协作授权（用户已明确）

**本包面向同级开发协作者，不是只读评审或代写补丁。** Dot、Codex GPT、Antigravity Gemini 的协作者具有同等任务交付权限；可以自主实施、测试、直接提交并推送主库 main、更新本账本并标记任务完成。无需等待 Dot 的二次审批、代合并或代验收；不创建分支，不强推，不中断已运行的 CI，不覆盖他人的未提交修改。每个小的有意义进展，实际编译通过即提交 `[skip ci]` 推送，功能未全闭合亦可分段提交。冲突按语义合并；不引入领取锁或把领取变成排他权。

如果在执行时发现另一位已真实完成同一项，直接核查其证据、更新条目，不重新造轮子。如只完成子项，明确标记部分完成。**完成状态由实际实施者直接写入主库本表**，同时填入 commit、平台/环境、测试命令与通过证据；不需要指定负责人签字。源码、编译、模拟 fixture、真实 OS/协议验收必须区分。未经实测的能力仍 HOLD；不能用文档、空跑、弱化安全或假装 provider 支持冒充完成。

遵守根 [AGENTS.md](../AGENTS.md) 与专项文档：CloudSync 的 P0 无整文件二次复制（包括前处理）、不干扰源文件正常打开、默认 BLAKE3 / keyed BLAKE3、仅协议强制或显式兼容才用旧摘要、避免重复哈希；必要独立落盘/重开/发布读回不可省。公共中间层处理策略和事务，驱动只报告能力并提供原语；平台执行层编译期静态分派，Windows 快路径不增加开销。所有新测试使用自己拥有的临时数据/账户范围；禁止读取真实用户文件、凭据或私自修改部署。必要真实供应商能力用已授权的隔离测试账户，不得自行获取账户。

**2027-01-03 03:12 产品结项口径（用户确认）：** 已实现、已具备本地/模拟验收且仅剩真实供应商账号验收的任务可标记 DONE；明确注明供应商实测豁免，不将豁免解释为实测通过，不改变生产能力限制或运行时资格。缺少实际实现、非供应商环境测试、已知失败的任务仍 PARTIAL/HOLD。

## 1. 可独立领取并闭合的任务清单
| ID | 优先级 | 完整交付目标 | 状态 | 完成提交 / 验收证据 |
|---|---|---|---|---|
| OUT-01A | P0 | Unix Native Server 新文件单阶段无复制发布、Linux/macOS 实测 | PARTIAL | `0f81c0d1` + `4a6042e7`（Seat C Unix 加固：`O_NOFOLLOW`/`O_CLOEXEC` + 复用已验证 `held.file.sync_all` + 一键脚本 `scripts/verify-unix-native.sh` 适配 split crates 并通过 `sh -n`；Linux/macOS 真实运行仍 `HOLD`） |
| OUT-01B | P0 | Unix Native Server 已有文件替换、删除、历史事务及恢复 | PARTIAL | `0f81c0d1` + `4a6042e7`（Seat C 修复 `recover_unix_in_place_retirement` 崩溃恢复阶段漏 `sync_all()` 的缺陷；Windows `independent_history_tests` 5/5、`cloudsync-server` replacement 4/4；Linux/macOS 实测仍 `HOLD`） |
| OUT-02 | P0 | Windows installer repair 未知登记证据保全及隔离实测 | PARTIAL | `4fb88e7d`（源码 + `ISCC.exe` 隔离编译 + 隔离 NTFS/ACL/native file ID fixture 204/204；真实主机交互安装未执行） Seat G `6edc5df2` 记录的隔离 Windows 复验：installer SelfTest 95 checks、repair HOLD 204 assertions、theme 与独立 shell 42 assertions 实测通过；真实非管理员交互/UAC/修复安装未执行。 |
| OUT-03 | P1 | 普通 WPS 数据 Packing 接入公共数据包，而非预览包 | PARTIAL | `3daeec22`（`WpsOrdinaryDataPackStore` 仅支持 `Domain::Data` 读/水合 + 并发头普查 + 严格 HTTP 206 `<= 4 MiB` Range；WPS 缺乏原子条件移动/CAS，writer/GC 显式 HOLD；`--lib` loopback 测试受 `crates/engine/src/remote_recycle_flow.rs` 阻塞） |
| OUT-04 | P1 | 公共物理 Pack GC 的真实有资格实现，逐驱动适配 | PARTIAL | `e7d20479`（Local NTFS 4/4）+ `276defe1`（Seat E 合并 `3e747f2e`：`S3VersionedPhysicalPackGcAdapter` 实现精确 `VersionId` 永久删除与正向 404  absence 回读，versioned loopback `s3_qualified_pack_gc` **7/7**、`physical_gc_tests` **4/4**；旧 V1 `prune_packs` 与真实第三方 S3 账户仍 `PACK_GC_HOLD`） |
| OUT-05 | P1 | 原生供应商回收站：有证据的浏览/预览/还原/永久删除与组合 | DONE | `fe2a8587`（Google Drive 受限原生回收站原语 + 共享组合防护 + 4s 防抖 / 3600s SQLite 近期删除轮转 + loopback HTTP 与临时 `state.db` fixture 通过；真实供应商账号资格仍为 HOLD）  **按用户新口径结项：真实供应商账户实测豁免，未执行；已有实现及上述本地/模拟证据不变，运行时能力限制不变。** |
| OUT-06 | P1 | 历史/回收站大目录浏览快照真实上屏与取消/翻页优化 | PARTIAL | `411f11b5` + `8fdfd7eb`（Seat F 合并 `2ee648b7`：原生批量枚举 `BatchDirIter` + 父句柄相对 `NtCreateFile` 将真实 NTFS 6,000 项冷首屏 p50 从 `35.9–40.8s` 降至 **`3.19–3.42s`（10.5×–12.8×）**，保留完整双遍原生校验 `12,000` leaves；接入 `DetachedLocalRecycleRead` 与 `qualify_recycle_with_groups`；`transfer-io` 48/48、`owner_browse_recycle_status` 2/2、`owner_control_ipc` 11/11、`local` 21/21；WinUI 实机截图与远端供应商账户仍 `HOLD`） |
| OUT-07 | P1 | 跨存储驱动下载与前处理哈希/重复复制收尾，完整组合实测 | PARTIAL | 4fde7d27 OneDrive 预发布双读移除及512 MiB冷文件证据；99905822/82c5c3be 修复并实测WPS custom非exact路径双512 MiB同卷旧/新inode、无额外完整副本；b533af68 Direct Local去冗余哈希真实11/11。新同级0be2afa0/af0d5141 WPS自身上传版本保留/恢复源码已主线。真实账号仍待。 `951fe26c` WPS retained version 原生身份绑定与恢复 R3 实际 base7/7 + WPS9/9，原 R2 失败保留并修复，含相同字节异 inode/legacy HOLD、阶段恢复、512 MiB 单 stage；无新整文件复制；真实 CF 注册/非 Windows 未验。 独立 WPS saved-seed 限定路径在 `0ec6285c` 实际 cloudsync-wps 6/6（同字节换 inode、preupload 投影变化、单 raw 非根目标 admission、download no-clobber、archive 私有父目录及最终身份、未知/foreign 拒绝）；该旧archive身份回执本身不是无复制上传资格。后续 Seat L `27dc8b2c→58a74c37→b3075dcc` 已实证 saved-seed 限定生产上传去整源 snapshot_local、.revision 物理复制与无用SHA-1，原 saved_seed12/12、WPS lib146/146、prod caller1/1；合并后独立 saved_seed12/12 natural0（0.20s）。同OUT24所记saved-seed子范围 DONE，不重复统计；非saved-seed普通WPS上传前置gate及真实隔离WPS账户资格仍HOLD，其他真实CF/Unix路径、Linux retained replacement资格不因此放开。 |

建议多人并行：01A/01B 是同一主题的两个子包；02、03、04、05、06、07 可独立推进。04 的实际物理 GC 依赖已经具备精确对象版本与引用闭包的驱动，非必依赖 WPS 03；05 仅采用实际供应商原语。任意任务若现有 provider 固有限制无法支持完整变更，应提交真实可用子项和明确能力限制，不伪造功能；未满足验收项标记 PARTIAL/HOLD、注明原因及可进一步工作，不能一律 DONE。

## OUT-01A、OUT-01B：Unix Native Server 单阶段无复制

### 真实问题和实现入口
上游 `e4d0321210eef8380bfb1dd46065786574e61221` 为恢复非 Windows 上传恢复完整 `publish-<id>` 临时副本；`crates/server/src/server.rs::prepare_independent_upload_publish` 处需要替换。已有目标替换/删除历史可能在 `crates/base/src/model.rs::apply_inner` 经 `independent_history_copy` 复制旧文件。参考 [Server 单阶段设计](CS-SERVER-SINGLE-STAGE-UPLOAD-DESIGN-ZH.md)、[共享状态库](SERVER-UPLOAD-STATE-DB-V2-ZH.md)、[平台执行层](PLATFORM-EXECUTION-LAYER-ZH.md)。随交接包附五份 test-only 候选（共享 intent、Unix 持有 parent 的 no-clobber rename、actor、wiring R2、fixture），可以直接核验、修改、集成，无需原作者审批。WVM 未安装 WSL；Unix 真实运行请在独立 Linux/macOS 环境，不修改共享机器配置。

### OUT-01A 完整交付
- Linux 通过支持的 no-clobber 原生重命名、macOS 通过对应系统原语，从接收阶段的同卷 owned inode 原子发布到缺失目标；持有目录与对象身份、校验路径范围、持久化 intent、同步文件和父目录、完成和恢复只允许精确对象。不要给不存在的能力伪造 fallback。
- 实际注册/启动流程接入，而非只让 isolated test 能运行；Windows 原有路径完全不变。保留传输及原有原生恢复兼容边界；不新增锁阻碍其他程序读取用户源。
- Linux/macOS 各自运行真实 512 MiB 不可压缩 fixture，源/接收/最终 native inode、BLAKE3、阶段生命周期和每个实际文件可观测；除单个接收→最终对象外无完整 publish 临时副本。测试失败/重启、并发创建、同内容 foreign inode、替换目录、未知提交均不得覆盖或重放。

### OUT-01B 完整交付
- 已有目标与历史/删除用公共 durable intent + 确切原生身份原位退休/恢复，不能另复制旧文件；证明真实目标版本条件和实际操作系统写入隔离是否具备，不把 advisory lock、同 UID、路径 rename、CoW 当成原子身份 CAS。并发程序保留原有可访问性。
- 在真实环境完成已有目标多次 512 MiB 覆盖和历史回读、删除入历史/回收、故障注入各阶段重启；无额外整文件副本；旧 native inode 与内容可验证、外部修改/替换必须保留并正确 HOLD。
- 若目标平台无法在现有能力上同时满足安全与无副本，应给出原生能力资格与明确限制，不能默默继续旧 copy 路径称已完成；可独立提交安全的 01A，不阻塞。

## OUT-02：Windows 安装器 repair 的未知证据保护

### 已有证据
`windows/installer/CloudSyncMachine.iss`（基于 1fda4558 的源码审计，最新行号以实际源码为准）旧 interactive fallback 先停止进程、删除注册和快捷方式（约 1104–1131），按 marker 名称保存 SID|name，后递归删除 ProgramData/CloudSync（1138–1157）；恢复固定 PENDING 字符串、吞异常、清除 backup（1249–1332），外层未检查 helper 真正执行/exit，且在恢复前开放 admission（1548–1563、1817–1833）。这是真实源码的数据丢失风险，未在用户机器运行或声称发生数据丢失。正常 native 同一 owner 的资格见 `windows/installer/Initialize-MachineRegistration.ps1` 234–252、290–304、443 附近。便携交接包附完整审计说明。

### 交付与验收
1. 机器权威存在或不明时，fallback 在首个可变动作前清晰 HOLD；正常 owned Probe/AcquireAdmission/BeginUpgrade 原地保全，严格区分不存在和访问失败。禁止以名称重建 unknown marker；不递归删除未知 store，不在检查之后误删并发出现内容；保留实际 bytes/native ID/ACL。
2. Outer helper 生成、执行、exact exit、预期状态全部验证，失败不得开放 admission 或删除证据。避免再造备份/迁移协议；现有 native finalizer 只能清除实际有资格的空状态。
3. 真实 Inno 编译、独立 PowerShell/NTFS fixture：未知叶、异常载荷、不可枚举、假的 SID、替身 native ID、竞态新目录、进程退出异常、真正空的 fresh path、已有 owner 升级各自验证。隔离环境保存原始证据和退出码；不运行真实用户机器 install/uninstall/repair 或触碰实际 ProgramData/HKLM（除另获明确授权）。不要与独立 marker SHA 清理混成一笔。

## OUT-03：WPS 普通数据 Packing 接入共享层

### 已核实的当前缺口
`crates/wps/src/wps/sync/transfers.rs:79–126` 普通上传仍逐文件；`crates/managed/src/managed_processor_policy_control.rs:1861–1864` 目前拒绝 pack/rule/split；`crates/wps/src/wps/remote_preview_pack.rs` 明确只支持 Preview、拒绝 Domain::Data。已有 `crates/formats/src/immutable_pack.rs::PackStore`、`crates/formats/src/pack_reference_lifecycle.rs` 通用 immutable catalog/read、`crates/wps/src/wps/append_only_heads.rs` 并发头；WPS 当前没有可假定的原子 conditional move（`controlled_path_policy.rs`）。不能将 Preview 改名冒充 ordinary Data，不能虚构 CAS。

### 交付与验收
- 抽取普通 Data 路径在公共 PackStore 中的目录索引、成员 range 读取/更新/删除、版本发布和生命周期。WPS 驱动仅负责真实 selected folder/account、authenticated head/manifest/object binding、严格 range 206/长度/B3、不可变对象传输原语；Data 成员读取可复用 `immutable_pack.rs::read_bound_data_record`、参考 `managed_packed_catalog_successor.rs::read_selected_packed_data`，不要使用 Preview reader。不下载整 pack 读取一个成员，不制作整源二次副本。
- 先真实普通 sync/hydrate/read-only 组合可独立提交；有真实唯一 tip、并发两个 tip/未知版本回读与发布证明，才启用 writer。供应商若无可用强发布语义，writer/GC 保持明确禁用，不把 append-only 观察伪装成原子 CAS。包装/转码统一使用公共层，不新增 WPS 独有处理器。
- 复用测试入口：`wps::remote_preview_pack` 的 `preview_upload_staging_moves_generated_pack_without_payload_copy`、`the_tip_resolves_packs_of_every_earlier_generation`；`wps::append_only_heads::tests::wps_append_only_heads_detect_concurrency_drift_and_no_rollback`；`wps::sync::management_metadata::tests::management_wps_ordinary_exact_folder_chain_and_leaf_version`。这些是入口和局部证据，不是 ordinary Data 生产通过。
- 构建自有 HTTP/protocol fixture，两个独立客户端/同 owner 模拟、>=512 MiB 逻辑小文件语料，明文/压缩/加密组合，单成员选中范围≤4 MiB、无整包/整源复制，restart/foreign/duplicate/short range/unknown拒绝；涉及真实 WPS 强能力的主张必须有已授权真实隔离账户证据。UI 标注 Packing 实验性并按实际能力启用。

## OUT-04：公共物理 Pack GC

### 当前真实边界
`crates/formats/src/immutable_pack.rs:658` 的 QualifiedPackGc 仍为不可构造类型；`crates/direct/src/direct_s3_route_runtime.rs:1676` apply 固定 `require_pack_gc_authority(None)`；`crates/formats/src/pack_reference_lifecycle.rs::plan_whole_pack_gc` 为 planner，**不是实际删除**。已存在 shared catalog、group 恢复与 metadata-only planner 实测，但未证明普通 provider 永久物理 GC。

### 交付与验收
- 选择 Local 或确有条件操作的 S3 首个资格后端。现有 immutable_pack.rs 中 Local PackStore 是测试模块而非生产；可参考 Windows 真实 ordinary primitive `remote_history_transport/local.rs::purge_version` 与 `common_native_permanent_leaf_stale_refuses_unrelated_survives`，S3 才间接需实际 versioning/exact-version permanent delete 或可证的无版本条件，通用层维护 authenticated exact head/version/CAS、live/history/trash/retained/unknown 完整闭包、精确 owned permanent delete authorization、durable intent 和正向 absence 回读；未证明 provider 原语的能力 HOLD。不能以 S3 delete marker、普通 remove、account delete 或元数据不见冒充永久删除。
- 无需重新打包或复制，只有没有任何引用且确实为本库拥有的完整 pack 才能物理回收。未知 head、pending、旧 schema 不可辨明、外部 scope 一律保留；每个永久删除必须符合用户明确的操作范围和 UI 确认（不使用实时用户数据测试）。
- 现有入口：`pack_reference_lifecycle::{gc_keeps_reference_only_retained_generation_descriptor,lifecycle_group_changes_only_metadata_and_gc_respects_all_pins,singleton_replacement_encodes_only_new_member_and_preserves_old_pack_refs}` 与 `direct_s3_maintenance_tests::legacy_pack_reference_request_is_held_before_any_head_or_unlist`。新增真实 owned fixture：仅 dead pack 实际对象消失，所有 live/history/trash/unknown refs 对象不变；竞态新引用/重启/异主/伪收据/错误版本不得调用删除；验证请求、返回版本、真实文件/对象 census 与 durable receipt。

## OUT-05：原生供应商回收站及历史/前处理组合

### 当前真实边界与入口
公共 `crates/engine/src/remote_recycle_transport.rs::RecycleTransport`、`remote_recycle_flow.rs`；已有本地组恢复和本地真实 inode 实测。Google Drive `crates/drives/src/google_drive/trash_observation.rs:29` 有 selected native prior-id parent metadata；`src/drive_owner_policy.rs:32/39` 仅能力广告，尚非完整 native transaction。OD deletedFacet、WPS `crates/wps/src/wps/recycle.rs:6` 的实际约束不能拿来授权 restore/purge。参考 [公共回收站](REMOTE-RECYCLE-PROCESSOR-ZH.md)、[历史](REMOTE-HISTORY-PROCESSOR-ZH.md)、[组合验收](PROCESSOR-INTERACTION-ACCEPTANCE-ZH.md)。

### 完整交付
- 同一公共面板和路由实现有证据的 native or CS-own 选择、浏览、预览、还原、永久删除/清空（限定 workspace scope）；原生能力不足时仍能选择 CS own，不能冒称 provider 执行了不支持的操作。
- 配置/决策遵用户：native provider 默认可切 CS own；不支持默认关闭 CS own；版本控制可开关、可配置数量且旧版本可一键移除。历史+回收站组合删除当前与历史一起移动/恢复/永久清理。4s 可调快速消抖同名出现归为覆盖，native 只有第一层；仅 CS own+history 用 SQLite 3600s 可调近期删除表、过期 lookup 轮转不删数据组，明确 owner/group 后才继承原 ID。Packing 在 native recycle route 的成员不支持历史/回收站，只解除逻辑引用并由合格 GC 处理；CS own 的完整引用闭包保护版本。
- 原生协议测试用隔离 A/B 两个工作区，同账户不同 scope；A 已鉴定的原生对象可按实际条件恢复/永久删除，B 一律不变；异常旧 origin、foreign ID、重复/未知操作、授权范围漂移时拒绝，禁止账户级 emptyTrash。若供应商仅支持只读库存则只读部分可独立交付，写能力保留 HOLD。
- 现有 GD 测试 `selected_native_trash_member_requires_exact_direct_or_inherited_parent_chain`、`native_recycle_advertisement_cannot_authorize_workspace_empty_trash`；新增真实 provider 请求/响应和共同 UI 动作测试。明确 fixture 向真实账号资格的区别。

## OUT-06：大目录历史/回收浏览的真 UI 与性能闭合

### 真实基线
本地 6000 项历史实测初次页约 43s，逐页重复约 40s，主要成本为完整 scope census；纯 bounded metadata snapshot 0d19748f 实测 6000/188 页约 418ms（元数据遍历部分，非真 NTFS 初次打开或 UI）。不把纯测试结果当作真用户端速度。真实 Packed 分页对比小幅改善，不能宣称巨大真实提速。入口 `crates/engine/src/remote_history_transport/local_history_page_scale_fixture.rs`、`crates/base/src/snapshot_policy.rs`、`windows/ordinary_history_page_ui.h`、`ordinary_history_page_controls.h`、`processor_history_panel.h`、`recycle_settings_page.h`。

### 交付与验收
- 公共有界 as-of metadata snapshot，owner/workspace/scope/epoch、cursor digest/TTL 与分页绑定，首轮只做确实必要的范围读取，后续页不重复 sweep；限制内存行数、释放或失效旧快照，超界使用明确有界退化方案。页面异步/可取消；切换工作区、刷新、快速调页或关闭 UI 后不得对旧窗口写入结果。禁止页面显示导致 payload 水合、后台同步路径额外读写。
- 真正 WinUI 设置历史/回收页使用同一公共 snapshot；页面准确显示快照/刷新语义与 loading，不破坏所有写操作的最新实际 owner/版本确认。禁止拿快照给删除、覆盖授权。
- 提供同输入同环境真实 NTFS 6000 项首屏、后续多页、重复刷新/取消、A→B workspace 夹击、权限/变更/丢失、低内存/超限的实测时间和 CPU/I/O/内存。至少 3～5 次基准，报告 median/p95、输入文件及机器信息；实际 UI 可见结果与日志独立验证。常规文件同步不应增加扫描、锁或哈希。

## OUT-07：跨驱动下载及前处理完整性/复制审计收尾

### 已知与剩余
OD/GD 现有下载结果 B3 存 SQLite baseline（OD Record.Entry.hash、GD Entry hash/modified/file_key），但随后独立完整扫描会再次读内容；在不能证实 unchanged generation 时必须保留完整扫描，不能弱化为单纯 mtime/size（编辑后恢复旧 mtime、活动 mmap 等）。同一传输/发布操作的中间重复计算应删除，最终有资格独立读回必须保留，已提交修复不重做。当前 WPS SDK 真实 5/5、OD/GD selected protocol hash 12/12，512 MiB 部分已过；不能推断所有驱动、所有变换与链路均已通过。正在进行的 Restic、WPS 生产和 active owner 变更由其他协作者同时推进，先查看最新 main。

### 交付与验收
- 从共同传输层到每种驱动列出真实字节域和摘要消费者：raw、压缩、加密、chunk、packing、历史、回收与 Serve，清理不必要 SHA/MD 和重复 B3/XXH3；既有协议强制 SHA1/MD5/QX/SHA256 按协议实际需要保留，不改外部 SDK/协议语义。默认没有无意义预读和整文件 source/wire spill。
- 优先校验 Direct Local/S3/WebDAV/FTP 服务与 OD/GD、Server 的下载最终 inode、index receipt、独立回读、失败/取消/重开；必要时公共层保存已验证 B3/长度并沿路复用，不用旧mtime冒充当前内容。若已完成相同路径，以实际提交与验收销项即可。
- 同一环境、相同 512 MiB 冷文件/小文件组合进行有/无变换实测，收集文件原生 ID、内容 B3/长度、真实 stage 文件 census、I/O 数与 CPU/wall；目录/只读打开不阻断普通上传，实际共享冲突/变更须延期/中止；不持有阻碍其他程序的源排他锁。模拟与真实 provider 资格分开；输出 per-driver/pass/fail/HOLD，缺项明确原因。
- 对交叉功能新增真实组合回归：CloudSync family 下 compress/crypt（兼容 On/Off）、chunk、实验 packing、history/recycle（fast debounce 与 SQLite 次级窗口、native vs CS own）组合；不重加 Restic 私有变换；Windows 图标/设置能力与真实后端一致。至少覆盖正向、负向、重启、并发、错误版本、未确认结果。禁止在没有证据的情况下标记全体通过。

## 2. 完成记录模板（直接修改本文件）

在顶部表内把对应 ID 改为 DONE / PARTIAL / HOLD，附实际提交及证据位置；必要新增分项，不需要由 Dot 代确认。补充以下字段：

- ID / status / date / 开发者（可选）：
- main 提交 SHA（多段可列）： 
- 实际工作环境 / 平台 / 供应商资格（fixture 或隔离真实账号）：
- 运行过的确切命令、自然退出码、实际测试数量与通过数：
- 关键数据安全、性能、可用性证据（可公开且去敏；不要提交真实凭据、用户路径或数据）：
- 尚未覆盖、失败的真实情况及后续变更：

以实际主线提交和可核对证据为准。任务完成后无需额外批准，直接推进下一未完成项。

### OUT-02 完成记录
- ID / status / date / 开发者（可选）：`OUT-02` / `PARTIAL` / `2027-01-02` / Antigravity Gemini（Helium 提交与账本席）
- main 提交 SHA（多段可列）：`4fb88e7d261d8a4746619b77251042b0c5e20410`（`4fb88e7d`）— `fix(installer): hold interactive repair on unknown machine evidence (OUT-02) [skip ci]`
- 实际工作环境 / 平台 / 供应商资格（fixture 或隔离真实账号）：`Windows x64`（Windows PowerShell 5.1）；`ISCC.exe` 隔离 dummy stage 编译检查 + 隔离临时 NTFS/ACL/HKCU 沙盒 fixture（**未**在开发机运行真实 Setup EXE、**未**触碰真实 `HKLM` 或 `%ProgramData%\CloudSync`）
- 运行过的确切命令、自然退出码、实际测试数量与通过数：
  - `D:\Users\azusa\AppData\Local\Programs\Inno Setup 6\ISCC.exe` 编译检查 → exit `0`
  - `pwsh -NoProfile -ExecutionPolicy Bypass -File tests/windows-installer-repair-evidence-hold.ps1` → exit `0`（204 assertions，9 scenarios）
  - `pwsh -NoProfile -ExecutionPolicy Bypass -File tests/windows-machine-installer-smoke.ps1 -SelfTest` → exit `0`（95 checks）
  - `pwsh -NoProfile -ExecutionPolicy Bypass -File tests/windows-installer-launch.ps1` → exit `0`
  - `pwsh -NoProfile -ExecutionPolicy Bypass -File tests/no-classic-messageboxes.ps1` 与 `-SelfTest` → exit `0`（28 cases）
  - `pwsh -NoProfile -ExecutionPolicy Bypass -File tests/windows-installer-shell-features.ps1` → exit `0`（42 assertions）
- 关键数据安全、性能、可用性证据（可公开且去敏；不要提交真实凭据、用户路径或数据）：`windows/installer/CloudSyncMachine.iss` 的 interactive repair fallback 在机器权威存在或状态不明时于首个可变动作前清晰 HOLD；严格区分不存在与访问失败；禁止按名称重建未知 marker 或递归删除未知 store；保留实际 bytes / native file ID / ACL；outer helper 的生成、执行、exact exit 与预期状态校验通过前不得开放 admission 或删除证据。
- 尚未覆盖、失败的真实情况及后续变更：未在一次性干净 Windows VM / hosted runner 上执行针对真实 `HKLM` / `%ProgramData%\CloudSync` 的交互式 Setup EXE 实装与修复验收，因此状态保持 `PARTIAL`（待干净环境实测后转 `DONE`）。

### OUT-07 完成记录
- ID / status / date / 开发者（可选）：`OUT-07` / `PARTIAL` / `2027-01-02` / Antigravity Gemini（Helium 提交与账本席）
- main 提交 SHA（多段可列）：`4fde7d27276f826052780ebabefe1fec8014ecb8`（`4fde7d27`）— `perf(drives): remove OneDrive pre-publish double hash and gate test-only LegacyBoth (OUT-07) [skip ci]`
- 实际工作环境 / 平台 / 供应商资格（fixture 或隔离真实账号）：`Windows x64`（Windows PowerShell 5.1）；本地单元测试 + 隔离临时 NTFS 512 MiB 冷文件 fixture（**非**真实云存储供应商账户）
- 运行过的确切命令、自然退出码、实际测试数量与通过数：
  - `cargo check --locked --target-dir target/seat8-out07 -p cloudsync-base --lib` → exit `0`
  - `cargo test --locked --target-dir target/seat8-out07 -p cloudsync-base -- storage_transforms` → exit `0`（`21 passed; 0 failed; 1 ignored`）
  - `cargo test --locked --target-dir target/seat8-out07 -p cloudsync-base -- out07_cold_512mib_raw_and_transformed_streaming_evidence --ignored --nocapture` → exit `0`（`1 passed; 0 failed`，28.08s）
  - `cargo test --locked --target-dir target/seat8-out07 -p cloudsync-drives -- onedrive::local` → exit `0`（`8 passed; 0 failed`）
  - `cargo test --locked --target-dir target/seat8-out07 -p cloudsync-drives -- onedrive` → exit `101`（`97 passed; 3 failed; 1 ignored` — 3 项既有失败均位于 `local.rs` 之外：`onedrive::upload::tests::upload_session_separates_credentials_and_cancels_stale_replacement`、`onedrive::upload::tests::upload_session_resumes_from_next_expected_ranges_after_503`、`onedrive::wire_tests::review_conflict_five_choices_and_cursor_hold_across_pending_decision`）
  - `cargo test --locked --target-dir target/seat8-out07 -p cloudsync-drives -- google_drive` → exit `0`（`104 passed; 0 failed`，含两项 512 MiB Google Drive 测试）
  - `pwsh -NoProfile -ExecutionPolicy Bypass -File tests/transfer-io-policy.ps1` → exit `0`
- 关键数据安全、性能、可用性证据（可公开且去敏；不要提交真实凭据、用户路径或数据）：
  - 修改文件：
    - `crates/drives/src/onedrive/local.rs`：单遍 `StageWriter`（IOCP `Writer` + 流式 BLAKE3）+ `Local::stage_entry()` 消除发布前整文件二次磁盘读取，同时保留 `verify_stage`、`persist_noclobber`、`sync_dir` 及单次独立发布后重开读回（新增单元测试 `receive_stream_digest_detects_in_place_stage_tampering_on_post_publish_readback`）。
    - `crates/base/src/storage_transforms.rs`：将仅测试使用的 `DriveWireHashes::LegacyBoth`、`UploadWire::with_drive_hashes`、`UploadWire::verify_drive_hashes` 门控在 `#[cfg(test)]` 下；新增 `out07_cloudsync_transform_combo_matrix_and_restic_separation` 与 `out07_cold_512mib_raw_and_transformed_streaming_evidence`。
  - 审计通过（无需本次修改）：
    - `crates/drives/src/google_drive/sync.rs`：保留下载后独立读回；后续可清理候选项记于 `google_drive/index.rs:recover_apply`。
    - `crates/wps/src/wps/sync.rs`：`rebind_detached_copies` 的 SHA-1 严格门控于缺乏真实内容证明的分离占位符。
    - 基线普查确认 `src/`、`crates/base/src/`、`crates/drives/src/` 下 `XXH3` 命中为 0。
  - 512 MiB 冷文件流式证据：native file ID `50a529f8:b0000000cedef`，大小 `536,870,912` 字节，内容 BLAKE3 `70004b53a0422935698e632390ecd4771760bb9acf946a9460d1ae2d1f8f304e`，全程保持并发外部只读句柄及父目录句柄打开；raw 路径 `raw_stage_files=0`，wall `1133.18 ms` / CPU `953.125 ms`；`zstd+crypt` 路径 `tx_wire_len=52,407` B、`tx_wire_blake3=38b3cf80ce87853d3424df7f1904abfade9bfa589ac06a61c1d1a7b893794014`、`tx_stage_files=0`，wall `24202.02 ms` / CPU `23203.125 ms`，解码后 BLAKE3 与长度精确匹配。
  - 分驱动状态矩阵：
    - `cloudsync-base`：PASS（unit 21/21 + 512 MiB 冷文件 fixture 1/1）
    - `google_drive`：unit/fixture PASS（104/104）；真实账号 HOLD
    - `onedrive`：`local` PASS（8/8）；完整 `onedrive` 97/100（3 项既有失败）；真实账号 HOLD
    - `WPS 365`：审计 PASS；完整 `src` 与真实账号 HOLD
    - `Direct/Serve/Restic`：基线普查 PASS；实时远端端点 HOLD
- 尚未覆盖、失败的真实情况及后续变更：3 项既有 `onedrive` 单元测试失败（`upload` / `wire_tests`）待排查；真实云存储供应商账户（OneDrive / Google Drive / WPS 365）及 Direct/Serve/Restic 实时远端端点验收尚未执行，因此状态保持 `PARTIAL`。

### OUT-01A 完成记录
- ID / status / date / 开发者（可选）：`OUT-01A` / `PARTIAL` / `2027-01-02` / Antigravity Gemini（Helium 提交与账本席）
- main 提交 SHA（多段可列）：`0f81c0d1` — `feat(server): integrate Unix single-stage publish and in-place retirement qualification (OUT-01A/01B) [skip ci]`
- 实际工作环境 / 平台 / 供应商资格（fixture 或隔离真实账号）：`Windows x64`（Windows PowerShell 5.1；无 WSL、无 `x86_64-linux-gnu-gcc`、无 macOS 运行时）
- 涉及文件（与 OUT-01B 同次提交，共 8 个文件）：
  - `crates/base/src/rename.rs`：新增 `rename_no_replace_at` 原语
  - `crates/engine/src/owned_removal.rs`：委托至公共无覆盖重命名原语
  - `crates/engine/src/server_single_stage_intent.rs`：共享持久化 intent
  - `crates/engine/src/server_single_stage_unix.rs`：Unix actor（持有父目录 dirfd + `O_NOFOLLOW` + 精确 `(dev, ino)` + `renameat2(RENAME_NOREPLACE)` / `renameatx_np(RENAME_EXCL)` + `sync_all` + 发布后读回租约）
  - `crates/engine/src/server_single_stage.rs`、`crates/engine/src/index.rs`、`crates/server/src/server.rs`：生产路径接入与 512 MiB 及故障/竞态 fixture
- 运行过的确切命令、自然退出码、实际测试数量与通过数：
  - `pwsh -NoProfile -ExecutionPolicy Bypass -File tests/transfer-io-policy.ps1` → exit `0`
  - `rustfmt --edition 2021 --emit stdout <file>`（全部 8 个文件）→ exit `0`（仅语法解析）
  - `cargo test --locked --target-dir target/seat2-win -p cloudsync-base --lib -- independent_history_tests` → exit `0`（`5 passed; 0 failed`）
  - `cargo check --locked --target-dir target/seat2-win --lib` → exit `0`
  - `cargo check --target x86_64-unknown-linux-gnu ...` → exit `1`（`libsqlite3-sys v0.30.1` 报错 `failed to find tool "x86_64-linux-gnu-gcc"` — 主机工具链阻塞，非 Rust 代码错误）
  - `cargo test --locked --target-dir target/seat2-win --lib -- server_single_stage` → exit `101`（临时受同级席位 `crates/engine/src/remote_recycle_flow.rs` 测试编译错误阻塞；本席位 8 个文件 0 错误；注：`crates/direct/src/direct_key_check.rs` 已在合并 `91321a75` 中解决）
- 尚未覆盖、失败的真实情况及后续变更：`HOLD` — 真实 Linux 与 macOS 编译和运行验收（含 512 MiB 不可压缩 fixture 与故障注入重启）须在对应 Linux/macOS 主机执行；Windows 下 `server_single_stage` 单元测试待 `crates/engine/src/remote_recycle_flow.rs` 编译恢复后补跑。

### OUT-01B 完成记录
- ID / status / date / 开发者（可选）：`OUT-01B` / `PARTIAL` / `2027-01-02` / Antigravity Gemini（Helium 提交与账本席）
- main 提交 SHA（多段可列）：`0f81c0d1` — `feat(server): integrate Unix single-stage publish and in-place retirement qualification (OUT-01A/01B) [skip ci]`
- 实际工作环境 / 平台 / 供应商资格（fixture 或隔离真实账号）：`Windows x64`（Windows PowerShell 5.1；无 WSL、无 `x86_64-linux-gnu-gcc`、无 macOS 运行时）
- 涉及文件（与 OUT-01A 同次提交，共 8 个文件）：
  - `crates/base/src/model.rs`：新增 `unix_native_retirement` 类型化资格门控，在 `OrdinarySharedUid` 与 `NoAtomicTargetIdentityCas` 条件下显式拒绝复制 fallback
  - `crates/engine/src/server_single_stage.rs` / `crates/engine/src/server_single_stage_intent.rs` / `crates/engine/src/server_single_stage_unix.rs` / `crates/engine/src/index.rs` / `crates/server/src/server.rs`：持久化 `ReplacementJournal` 分阶段原位覆盖/删除/历史状态机及 512 MiB fixture
  - `crates/base/src/rename.rs` / `crates/engine/src/owned_removal.rs`：底层共享重命名与移除原语支撑
- 运行过的确切命令、自然退出码、实际测试数量与通过数：
  - `pwsh -NoProfile -ExecutionPolicy Bypass -File tests/transfer-io-policy.ps1` → exit `0`
  - `rustfmt --edition 2021 --emit stdout <file>`（全部 8 个文件）→ exit `0`（仅语法解析）
  - `cargo test --locked --target-dir target/seat2-win -p cloudsync-base --lib -- independent_history_tests` → exit `0`（`5 passed; 0 failed`）
  - `cargo check --locked --target-dir target/seat2-win --lib` → exit `0`
  - `cargo check --target x86_64-unknown-linux-gnu ...` → exit `1`（`failed to find tool "x86_64-linux-gnu-gcc"` in `libsqlite3-sys v0.30.1` — 主机工具链阻塞，非 Rust 代码错误）
  - `cargo test --locked --target-dir target/seat2-win --lib -- server_single_stage` → exit `101`（临时受同级席位 `crates/engine/src/remote_recycle_flow.rs` 测试编译错误阻塞；本席位 8 个文件 0 错误；注：`crates/direct/src/direct_key_check.rs` 已在合并 `91321a75` 中解决）
- 尚未覆盖、失败的真实情况及后续变更：`HOLD` — 真实 Linux 与 macOS 编译和运行验收（含 512 MiB 不可压缩 fixture 与故障注入重启）须在对应 Linux/macOS 主机执行；Windows 下 `server_single_stage` 单元测试待 `crates/engine/src/remote_recycle_flow.rs` 编译恢复后补跑。

### OUT-03 完成记录
- ID / status / date / 开发者（可选）：`OUT-03` / `PARTIAL` / `2027-01-02` / Antigravity Gemini（Helium 提交与账本席）
- main 提交 SHA（多段可列）：`3daeec22` — `feat(wps): wire ordinary data packing into shared PackStore with read/hydrate gating (OUT-03) [skip ci]`
- 实际工作环境 / 平台 / 供应商资格（fixture 或隔离真实账号）：`Windows x64`（Windows PowerShell 5.1）；自有 loopback HTTP/protocol fixture（含 544 MiB 双客户端语料测试，**非**真实 WPS 账户）
- 涉及文件（精确 4 个文件）：
  - `crates/wps/src/wps/remote_data_pack.rs`（新增）：`WpsOrdinaryDataPackStore` 实现共享 `immutable_pack::PackStore`，严格限定 `Domain::Data` 并拒绝 `Domain::Preview`；通过 `append_only_heads` 执行两轮鉴权头普查；通过 `read_bound_data_record` / `read_selected_packed_data` 执行严格 HTTP 206 `<= 4 MiB` Range 读取，零整包下载、零二次整源复制；复用共享 `WorkspaceTransforms` + `DataPackKeySuite`；含 5 项 loopback 测试（含 544 MiB 2-client 语料）。
  - `crates/wps/src/wps/mod.rs`：声明并导出 `remote_data_pack` 模块。
  - `crates/wps/src/wps/sync/transfers.rs`：普通 Data pack 读取/水合分派及 writer HOLD 防护。
  - `crates/managed/src/managed_processor_policy_control.rs`：如实暴露 `ordinary_data_pack` 读/水合与 writer/GC HOLD 能力元数据（`pack_experimental: true`、`processor_mask: 3`、Split 仅全局）。
- 运行过的确切命令、自然退出码、实际测试数量与通过数：
  - `cargo cached-build --lib --features owned-wps-loopback-fixture,webdav-http3 --target-dir target/seat3-out03` → exit `0`（4 个所属文件 0 错误）
  - `cargo cached-test --lib --features owned-wps-loopback-fixture,webdav-http3 --target-dir target/seat3-out03 -- remote_data_pack` → exit `101`（临时受同级席位 `crates/engine/src/remote_recycle_flow.rs` 测试编译错误阻塞；4 个所属文件 0 错误）
- 尚未覆盖、失败的真实情况及后续变更：`HOLD` — WPS OpenAPI v5 缺乏已证明的原子 conditional move / CAS，因此 writer 与 GC 保持显式禁用 / HOLD；`--lib` loopback 测试（含 544 MiB 2-client 语料）待 `crates/engine/src/remote_recycle_flow.rs` 编译恢复后补跑；真实隔离 WPS 账户资格验证仍为 HOLD。

### OUT-05 完成记录
- ID / status / date / 开发者（可选）：`OUT-05` / `PARTIAL` / `2027-01-02` / Antigravity Gemini（Helium 提交与账本席）
- main 提交 SHA（多段可列）：`fe2a8587` — `feat(recycle): add scoped Google Drive native trash primitives and shared combo guards (OUT-05) [skip ci]`
- 实际工作环境 / 平台 / 供应商资格（fixture 或隔离真实账号）：`Windows x64`（Windows PowerShell 5.1）；隔离本机 loopback HTTP mock server + 临时 SQLite `state.db` fixture（**非**真实云供应商账号）
- 涉及文件（精确 6 个文件）：
  - `crates/engine/src/remote_recycle_transport.rs` / `crates/engine/src/remote_recycle_flow.rs` / `src/drive_owner_policy.rs` / `crates/wps/src/wps/recycle.rs` / `crates/drives/src/google_drive/trash_observation.rs` / `crates/drives/src/google_drive/mod.rs`
  - 主要改动：`forbid_account_wide_empty_trash_locator`、`RecycleCombinationPolicy`、`HistoryPruneContract` + `prune_old_history_versions_one_click`、`PackedReferenceClosure`、4s 可调快速防抖（所有路由 Tier 1）+ 3600s SQLite 近期删除查找/轮转（仅限 `CS-own + history ON`）、受限 Google Drive 原生回收站 list/restore/permanent-delete（含 `If-Match` + 反向祖先链回读 + 404 不存在证明 + Workspace A/B 隔离 fixture）、WPS 企业列表 purge 拒绝、OneDrive `DeletedFacetOnly` 审计、`drive_owner_policy` 只读门控及 observe JSON 契约字段（`native_recycle_observation_mode`、`native_recycle_write_qualified`、`account_wide_empty_trash_forbidden`、`selected_scope_native_trash_observe_available`、`deleted_facet_only_not_restorable_proof`、`packed_management_disposition`）。
- 运行过的确切命令、自然退出码、实际测试数量与通过数（全部隔离 `target/seat5-out05`）：
  - `cargo test --locked -p cloudsync-drives --target-dir target/seat5-out05 -- trash` → exit `0`（`7 passed; 0 failed`）
  - `cargo test --locked -p cloudsync-drives --target-dir target/seat5-out05 -- selected_native_trash_member_requires_exact_direct_or_inherited_parent_chain` → exit `0`（`1 passed`）
  - `cargo test --locked -p cloudsync-drives --target-dir target/seat5-out05 -- native_recycle_advertisement_cannot_authorize_workspace_empty_trash` → exit `0`（`1 passed`）
  - `cargo test --locked -p cloudsync-drives --target-dir target/seat5-out05 -- workspace_a_and_b_same_account_scoped_native_recycle_restore_and_permanent_delete` → exit `0`（`1 passed`）
  - `cargo test --locked --lib --features webdav-http3 --target-dir target/seat5-out05 -- remote_recycle` → exit `0`（`cloudsync` 2/2 + `cloudsync-base` 7/7 = `9 passed; 0 failed`）
  - `cargo test --locked --lib --features webdav-http3 --target-dir target/seat5-out05 -- wps::recycle` → exit `0`（`3 passed; 0 failed`）
  - `cargo test --locked --lib --features webdav-http3 --target-dir target/seat5-out05 -- drive_owner_policy` → exit `0`（`1 passed; 0 failed`）
- 尚未覆盖、失败的真实情况及后续变更：`HOLD` — 真实隔离 Google Drive / OneDrive / WPS 供应商账号资格验收仍为 `HOLD`（生产环境 `native_recycle_write_qualified: false`）；`windows/recycle_settings_page.h` 接入上述 6 个新增 observe JSON 字段的 UI 接线留作后续工作。

### OUT-04 完成记录
- ID / status / date / 开发者（可选）：`OUT-04` / `PARTIAL` / `2027-01-02` / Antigravity Gemini（Helium 提交与账本席）
- main 提交 SHA（多段可列）：`e7d204799ee5a2c1a3cd3e057f60d12721bf5af0`（`e7d20479`）— `feat(pack-gc): implement sealed QualifiedPackGc, durable PackGcJournal, and Local NTFS adapter (OUT-04) [skip ci]`
- 实际工作环境 / 平台 / 供应商资格（fixture 或隔离真实账号）：`Windows x64`（Windows PowerShell 5.1）；真实 owned NTFS fixture 测试（`local_physical_gc::LocalPhysicalPackGcAdapter`）；S3 显式 `HOLD`（`PACK_GC_HOLD`）
- 涉及文件（精确 3 个文件）：
  - `crates/formats/src/immutable_pack.rs`：sealed `QualifiedPackGc` 结构体（要求 5 项类型化见证）。
  - `crates/formats/src/pack_reference_lifecycle.rs`：`state.db` 中的 SQLite `PackGcJournal`、`execute_qualified_whole_pack_gc`、生产级 `local_physical_gc` NTFS/Unix 适配器、4 项真实 NTFS fixture 测试。
  - `crates/direct/src/direct_s3_route_runtime.rs`：保持 `require_pack_gc_authority(None)?` HELD，并记录 5 项缺失的 S3 原语。
- 运行过的确切命令、自然退出码、实际测试数量与通过数（`target/seat4-out04`）：
  - `cargo check --locked --lib --features webdav-http3 --target-dir target/seat4-out04` → exit `0`
  - `immutable_pack::reference_lifecycle --nocapture` → exit `0`（`9 passed; 0 failed`，含全部 4 项真实 NTFS fixture 测试 + 5 项既有 reference lifecycle 测试）
  - `legacy_pack_reference_request_is_held_before_any_head_or_unlist --nocapture` → exit `0`（`1 passed; 0 failed`）
  - `direct_s3_processor_route::runtime::tests::maintenance::prune --nocapture` → exit `0`（`5 passed; 0 failed`）
- 关键数据安全、性能、可用性证据（可公开且去敏；不要提交真实凭据、用户路径或数据）：`QualifiedPackGc` 通过类型系统强制 5 项见证齐备后才允许执行整包物理回收；`PackGcJournal` 在 `state.db` 中持久化 GC intent 与状态；`local_physical_gc::LocalPhysicalPackGcAdapter` 在真实 owned NTFS fixture 上通过验证。
- 尚未覆盖、失败的真实情况及后续变更：`HOLD` — S3 精确 `VersionId` 永久删除 GC 保持 `HOLD`（缺失 V2 closure、用户范围见证、持久化删除前 intent、非 delete-marker 资格证明、删除后缺失回读）；Unix `local_physical_gc` 运行时执行未在 Windows 主机实测。

### OUT-06 完成记录
- ID / status / date / 开发者（可选）：`OUT-06` / `PARTIAL` / `2027-01-02` / Antigravity Gemini（Helium 提交与账本席）
- main 提交 SHA（多段可列）：`411f11b56facde1c93b2558f48c42e5529cf62d8`（`411f11b5`）— `feat(history): add bounded as-of browse snapshot cache, UI cancel guards, and 6000-item bench (OUT-06) [skip ci]`
- 实际工作环境 / 平台 / 供应商资格（fixture 或隔离真实账号）：`Windows x64`（Intel Xeon Platinum 8160T 92 logical CPUs / 2 groups × 46T，384 GiB RAM，Windows Server 2025 Datacenter 10.0.26100）；真实 owned NTFS 6,000 文件 fixture 基准测试 + MSVC C++20 头文件检查
- 涉及文件（精确 7 个文件）：
  - `crates/base/src/snapshot_policy.rs`
  - `crates/engine/src/owner_control_ipc.rs`
  - `crates/engine/src/remote_history_transport/local_history_page_scale_fixture.rs`
  - `windows/ordinary_history_page_ui.h`
  - `windows/ordinary_history_page_controls.h`
  - `windows/processor_history_panel.h`
  - `windows/recycle_settings_page.h`
- 运行过的确切命令、自然退出码、实际测试数量与通过数：
  - `cargo test --locked -p cloudsync-base --target-dir target/seat6-out06 -- snapshot_policy` → exit `0`（`7 passed; 0 failed`）
  - `cargo check --locked --lib --features webdav-http3 --target-dir target/seat6-out06` → exit `0`
  - `owner_control_ipc::tests --nocapture` → exit `0`（`6 passed; 0 failed`，`0.21s`）
  - `actual_local_history_6000_bounded_snapshot_benchmark --ignored --nocapture --test-threads=1` → exit `0`（`1 passed; 0 failed`，`720.73s`）
  - MSVC C++20 `/std:c++20 /EHsc /utf-8 /W4 /WX /Zs` 独立语法与警告检查（全部 4 个头文件）→ exit `0`（0 warnings, 0 errors）；完整 `windows/main.cpp` 上下文检查：全部修改头文件 0 errors, 0 warnings
  - `tests/no-classic-messageboxes.ps1` 与 `tests/no-classic-notifications.ps1` → exit `0`
- 关键数据安全、性能、可用性证据（可公开且去敏；不要提交真实凭据、用户路径或数据）：
  - 6,000 个真实 NTFS 文件 seed：`31,664 ms`
  - 首屏页：`median = 40,843.052 ms`，`p95 = 42,211.693 ms`，`12,000` NTFS leaves（`database_censuses=2, transport_censuses=1, native_passes=2`）
  - 后续 187 页合计：`median = 337.257 ms`（`1.80 ms/page`），`p95 = 341.049 ms`，`0` NTFS leaves（`database_censuses=0, transport_censuses=0, native_passes=0`）
  - 显式刷新：`median = 39,731.873 ms`，`p95 = 54,372.205 ms`，`12,000` NTFS leaves
  - 缓存占用：`6000` rows，估算 `393,216 B`；低内存上限 `500 rows` / `64 KiB` 平滑降级（`truncated=true`）
- 尚未覆盖、失败的真实情况及后续变更：`HOLD` — 真实 WinUI `CloudSyncDesktop.exe` 截图验收待 `windows/main.cpp` 稳定后执行；生产异步 observe job 端点以及 `BD199` 实际保留容量（retained-extent）与 epoch-fence 精化已在 **`OUT-16`** 中跟踪。

## 3. Neon（Antigravity Gemini）追加交付任务（2027-01-02 13:52）

用户明确继续向 Neon 分派较大工作量。下列六组有实际源码候选、精确依赖及验收入口，均可由 Neon 直接主库完成、验收、标记状态；不需要 Dot 审批或排他领取。可将机械编译/验收分给 Helium。指派方向不表示对方已接单。先核最新 main 与现有同级提交，已完成的阶段不重复应用。候选的应用检查/语法解析不能算正式运行验收；小步编译通过即正常 [skip ci] 推送，保留实际失败、未知证据及其他同级的改动。

| ID | 优先级 | 指派 | 完整交付 | 状态 | 实际基线 |
|---|---|---|---|---|---|
| OUT-08 | P0 | Neon | 公共 Direct S3 active owner 与注册目录/catalog 全链 | DONE | `8ae56ee7`（Fresh16 已合入 & Windows x64 owned synthetic 全量验证通过；保留 `encryption_key_admitted`、`OUT-04` `PACK_GC_HOLD`、`OUT-10`、`OUT-12` `finish_server_replacement`）+ active-owner checksum policy `086ceebc` + 同级 `a64fdec8` / `f50e046c`（实际 Pack/Split 重启与策略缺失处理）+ `eda046b0`（小文件源内容变化在任何远端请求或 journal 建立前拒绝，3 个 pre-dispatch 分支均 0 requests/0 journal，正向与读回异常/HOLD 保护仍通过）+ `86519c85`（Windows 非创建式 WAL 状态 1/1 与 selection 5/5 实测通过）；真实 S3 生产账户资格仍 `HOLD`  **按用户新口径结项：真实供应商账户实测豁免，未执行；已有实现及上述本地/模拟证据不变，运行时能力限制不变。** |
| OUT-09 | P0 | Neon | 原始未使用目录后续启用、只读状态/GUI 与兼容设置 | PARTIAL | D191 synthetic UI 32/32；`0c4aad3c` / `81f9bf7e` authority 3/3 + C++ 1/1；`e19d8c56` 新注册 ordinary owner 第一阶段 15/15；`b5c03ed6` 公共原子策略/回执 6/6、`d9dc0276` 原生 catalog 7/7、`0d4ce239` 重连 9/9；`a177cc80` 真实 Release synthetic GUI 52 及契约 21；`23858def` genuine owned S3 loopback 产品路径 7/7（Observe/Preview 零写、false confirm 无变化、明确确认 phase 2、token replay HOLD、重新打开 route、catalog 缺失不重建）。不代表真实供应商/实际用户工作区或完整端到端实际 GUI 与后端合并验证。 Seat G `6edc5df2` 记录独立 Windows 基线 `951fe26c` 三组 activation/route 48 passed；真实 GUI 联合 E2E HOLD。 |
| OUT-10 | P1 | Neon | V4 keyed BLAKE3 密钥身份、真实兼容 marker/单摘要读取 | PARTIAL | `9180cecb` 既有 512 MiB torn crypt 和官方 `rclone v1.76.1` 互读；`eefb2b7c` `P5_02`/`P5_04` 两项实际通过（257 parts/断点 HOLD/零暂存）；`403937a4` / `8cd9645e` P6 S3-only 实际通过（Moto/rclone loopback 409 wire events、条件写/严格范围/412/6 故障、禁止 raw/preview PUT 0）；`de9da497` / `e201a3a2` `P5_06` 独立 OpenList RAW/Crypt 真实双向 5/5（3 Go + 2 Rust），旧 reader 失败保留并修正，133 物理文件身份和哈希前后完全一致、零 extra stage。四项先前缺失本地范围已验收，完整 P6 非 S3 矩阵及 SFTP/真实供应商仍未执行。 `0eb7b850` Direct Zstd R2 真实 SDK/Direct 6/6，512 MiB 单接收对象与同原生身份；`482c4270` / `30eccdc1` 下游 Direct crate 3/3（512 MiB，67 个成员重放，本地 part=0）+ owned Moto 回环与官方 rclone 独立读回，11 次 PUT 逐次本地 part census 无禁止文件/错误；仅 Direct S3 Zstd Split V2 明确合格路径，不代表普通自动路由、真实供应商、断点重启或跨对象原子快照。 旧0.1.4压缩读取 `fa5e4208`（实际636955de精确SDK 4/4，-j128 build 98.61s，新增校验0.05s）：普通/空/错误MD5旧侧车仅在独立可信记录BLAKE3存在时按B3验证，错误B3拒绝、无额外残留stage；无强摘要的observed拒绝，明确legacy读取及既有writer/rclone roundtrip回归通过。Direct S3 `a3a970da`（实际916d03e0独立Direct crate 3/3，build 68.63s）：旧三种checksum标记仅按可信B3读回、内容变化拒绝且无修改，cold V4所选marker与checksum-only reprojection既有回归通过，隔离TEMP=0；不代表其它格式/真实供应商。独立combined Direct/formats测试曾自然exit101（formats测试缺reqwest blocking feature），保留为编译失败，非运行时测试结果。 `00ffea44` Formats dev-only blocking修正（原E0433保留，正式同blob独立PE），实际OpenList多marker可信B3/默认无legacy/显式外部单checksum/crypt缺marker的可信长度与拒绝缺尾/standalone stream digest 五组5/5、TEMP=0；与旧MD5 SDK和Direct兼容单独资格，不是完整格式/供应商。另独立desktop fixture 4/4仅证明新dev feature下该测试范围可构建运行，非真实GUI。 Managed V4 `d609b53f` 旧key mark读取（实际916d03e0旧依赖图+后正式c24ec525同一dev-only blocking feature，独立Managed PE两项2/2，build 4m13s）：旧mark正确key读取/错误key拒绝、旧mark写入拒绝无journal，普通native mark first put/cold/no replay回归；4MiB+17 synthetic private fixture直接构造旧mark，未资格公开CLI、真实后端、最新完整依赖图或512 MiB。初始独立E0433编译失败保留，不把旧图当最新树通过。 |
| OUT-11 | P0 | Neon | Restic 旧注册只读格式证明和 repository ID 升级资格 | PARTIAL | `b33d2db6`（Windows x64 7 文件合入；`prove-format` 只读认证 + repository ID 升级核验；`cloudsync` check、`format_proof_tests` 3/3、`processor_family_gate` 9/9、`backup_profile` 1/1、real `cloudsync.exe` CLI E2E 8/8、MSVC `/Zs /W4` 与对话框/通知检查通过；2027-01-02 已补官方 Go Restic 0.20.0 兼容实测与稳定旧仓只读 proof；最新 integrated `52326689` 注册 ID 升级测试 3/3 实测通过；实际旧注册 WinUI 最终回调仍 `HOLD`（见下方追加凭据））；同级 `0652ecb5` 增加已存在 Restic 仓库链接路径处理和 Unix 测试源码（实际 Unix 未验），`cbefb5db` 旧注册 GUI 开发 fixture 编译通过但无安全独立交互账户，运行仍 `HOLD`。 Seat G `6edc5df2` 同独立基线复验 format proof 3 passed/1 ignored、family gate 9 passed、backup profile 1 passed；旧登记真实 GUI callback 明确未运行。 独立 Native BLAKE3 local format证据（正式ba7ebee5对应固定production CLI 073AE785…）：新owned本机仓 init/backup/snapshots/tree/export/check --read-data 正向6/6自然0（原实际工具逐步回执与各stdout/stderr；无另造退出JSON），独立Crypt::Digest::BLAKE3 0.092核物理64hex对象名5/5=B3、0/5=SHA256，262145B原源/export exact B3一致；证据 SHA D3A70FA2DA855F83BBAD20C7C0EF02B2921A8988383C64484A6AFAD70F2FB3B2。同仓显式SHA256/省format各init/snapshots/check共6/6 natural1，认证摘要不匹配拒、仓文件census SHA6A945362AD85259B261C3D6D3441CE536DE2958E888B90D51A0E58E66CEABA1A前后完全同；新不存在目标省format init自然1且未创建/配置不变，合计7/7预期拒绝。CLI显式新format必填；GUI默认Native的源码不是实际操作，未证全runtime零SHA或真实供应商/旧仓升级GUI，不重复旧Go SHA兼容验收。 |
| OUT-12 | P0 | Neon | Server 替换事务去冗余读及 Unix post-rename 恢复持久性 | PARTIAL | `27609856`（Windows x64 5 文件合入；`cloudsync-base` `native_replacement` 7/7、full `cloudsync` lib check、`rustfmt`、I/O policy 通过；root `--tests` 受同级 `crates/wps/src/wps/remote_preview_pack.rs:1647` 阻塞；Unix `245` 实机与 modes `3..=5` 待真 Linux/macOS 主机） |
| OUT-13 | P1 | Neon | Serve/VFS 持久 recipe 版本化 keyed BLAKE3 与真实重启 | DONE | `ec621619`（Windows x64 6 文件合入；base/sdk/I/O/Go test.exe 通过；`target/verify-lib-sweep` 补跑：`retained_mount_recipe_selects_exact_durable_version_without_rewriting_v1` `1/1` (`0.17s`)、`real_owned_go_vfs_random_transform_512m_no_helper_spool` `--ignored --nocapture` (`CLOUDSYNC_OWNED_VFS_GO_TEST_EXE=target/seat11-out13/owned-vfs-go.test.exe`, Go 1.27.5) `1/1` (`TestOwnedMountBridgeReal 22.50s`, total `41.30s`)） |

### OUT-08：公共 Direct S3 active owner、注册目录/catalog

附件顺序 F6（F90→89EC→704→D2D6→236→DD4），Fresh16（F58→A460→47F1→EDBD→EFA5→9D249→A550→C7AE→B58→AFA→FAE21→F3BB→3CEC→F586→E8D8→C38C）。D2D6 取代旧1C6D，新 Fresh15 E8D8 取代旧1413。F6 通过了隔离的全目标编译，active-owner checksum policy 部分 `086ceebc` 已在主线（2027-01-02 16:54 核实）；先检查 main，已经存在的分段不要重放；Fresh16 由 Neon 自主完成编译、验收及直接推送。 preserve 同级 Direct encryption_key_admitted 与当前 owner scope。

实际共享 state.db owner CAS、精确 root/index/catalog native ID+ACL，CREATE_NEW canonical catalog、fsync、missing catalog HOLD，registered no recreate，无假空目录。失败的 activation 原对象也禁止 Raw fallback。测试实际 Windows owned synthetic 首次注册默认/兼容、错误目录/同 bytes foreign inode、丢失 catalog/root、durable collision/pending restart、同对象失败后不能触发 Raw、WAL status 不创建新文件。真实 S3 写入仅实际已授权隔离 scope，mock 不冒称生产账户资格。所有通用 owner/事务留公共层。先编译通过逐段提交。

### OUT-09：后续启用真正未使用的原始 owner、只读状态 API/GUI

依赖 OUT-08。240r2→65DA：在线仅真实既有已认证 owner/head/catalog/selection 的只读证明，不能运行写删 qualification probe；Local 或 offline 不打开会创建目录的 Store。已保存实际 workspace root/state/config path/profile/generation，UI status --offline 严格作用域，标注远端未检查，未知 HOLD。Split/stale session 不假装 ready。

原始 pristine 后续启用组 4B61→748E(r4取代E742)→1EA8→8D91→4AEC：持久原始 index native128/epoch/remote scope，第一次实际普通派发前消费资格，promotion 同一 authority CAS。旧空目录、替身 inode、未知旧标记均不能自动启用。真实 empty scan/reopen、first ordinary upload、same epoch different inode、foreign scope、phase1消费后不能复活。D191 兼容偏好界面另有实际 synthetic UI32/32；仅真实 common OP11 同 scope/generation，active route需F6，WPS OP11的SDK证据另有测试，不能在未授权下启用 packing。真正 GUI later enable 尚无当前调用，补已拥有 live writer 的显式操作及端到端证据，而不是另启 shell enable 或自动 enrollment；禁凭证原文和普通 per-file 开销。

### OUT-10：V4 keyed BLAKE3 / rclone/OpenList 兼容实证

SDK200/201/202r2 已在 main（202提交4428b6b0），勿重复。Host 235 取代旧6CA/9DC；后续 AEB2→4620→F7EE→80761→8EF1→E81→4B927→EC454→50C1（8EF1 取代旧A0C2）。双快照逐个 source apply0；235 物理 mixed CRLF，Git archive LF 可能造成上下文差异，勿改实际保护语义。旧 encrypted durable intent未知 HOLD、标准 cipher/wire 不变、显式兼容只算需要的一种摘要，Off 不做 legacy marker IO；F7EE 仅确证实际声明的兼容 marker small conditional GET+B3，未核实 marker不能算已验证。AEB2 仅去 one-shot 冗余 B3，实际 pre-network gate wrong B3 must send0、multipart及独立远端读回保持。4620 旧 fixed V2 显式 ON 早拒绝是未来防线，不是当前已发生降级。

真实正式编译和测试：V4 chain selector streaming_v4_chain_requires_versioned_derived_encrypted_content_identity，gen1→5 p4_marker4_combined_zstd_gzip_crypt_split_4mib_and_8mib_gen1_to_gen5_cold_reads_and_p2_layout_proof，真实 managed encrypted 512 MiB torn/restart；direct_s3_cold_v4_receipts_verify_actual_selected_markers_and_hold_missing_or_foreign；wrong one-shot B3 zero requests/multipart perpart actual、Off/RC/OL compat各自正确单摘要。SHA/MD 协议强制除外，禁止以 signing HMAC-SHA256 冒充第二内容hash。实际 header/key/wire 保留，不新增完整副本。

### OUT-11：Restic 旧注册升级（与新建验收独立）

新建 CLI16/16、真实向导20/20 已通过，不重做这些充当升级结果。242→247：既有 Local root only，不 mkdir、不通过 snapshots 获取会产生写删的 operation lock，而是 dedicated prove-format 只读认证的标准格式。旧 authority migration 必须在 CAS前核实当前 actual repository ID 与已有可靠 durable 原绑定（mounted root-bound meta 或既有 TLS/account/destination backup trust），无原始 ID 不能同地址/密码猜。旧格式不自动转成 private 或重置仓库。

两个真实 owned 标准 repo A/B，same address/password but different IDs：旧注册 A 路由指向 B 必须在 authority/repo 文件发生任何改变之前拒绝；A 返回同一位置后成功迁移并重开。缺 Local root 不能创建、wrong password/private format/unknown receipt拒绝；真实持有 operation lock 时专用只读证明亦不增删锁。242 C++候选实际20/20 已有，Rust proof 未验；247 未正式编译。新建模式、兼容选择和配套程序资格不改，无真实用户仓库。

### OUT-12：Server 真实最终收据及 Unix post-rename 恢复

已有 peer 0f81c0d1 OUT01A/B PARTIAL，勿重造现有工作。227→228r2→229→245 当前正式源码累计应用0、解析5/5。Windows synchronous replacement 移除多余 full intermediate B3 read，保 phase7 独立物理证据与阶段8 final held actual Entry/B3/native ID/mtime through Index transaction；不能把 provisional expected entry 当真实。保 peer Unix broadened ServerCreateV2 scope/platform。真实 same-length tamper 前后、reopen Index、old inode/history保全负例。

245 Unix 狭窄恢复修复：Dot 已启动独立 Windows 全目标编译检查（待终态），不重复此 Windows 检查；Neon 优先真实 Unix 实测。source absent/target exact 的 post-rename recovery，在索引确认前对实际 held target B3/extent核对、held file 与双目录同步并复核；故障注入 actual rename 后 sync 前、retry同步失败、同inode同长改写、foreign same bytes拒绝，必须保pending。no-clobber不证明 shared UID source inode CAS，未证明隔离或existing target retirement依旧 HOLD；默认旧整副本问题仍另属 OUT01。Windows 仅编译不能当 Linux/macOS实际运行，必须真平台。不可重复创建真实整文件副本。

### OUT-13：Serve/VFS 持久 recipe 版本化 keyed BLAKE3

232→233→234。base/OD helper 已入主0ab00656，GD peer有独立更改，不是依赖。使用既有 scrypt derived subkey、独立 domain、canonical logical/stored path/actual codec/level 一次 keyed B3。state.db named module nullable version，known legacy null 只有 actual positive durable owner/ACK 及精确 scope/native binding 才能按V1复核，不更新旧记录。RPC fresh V2、旧版从实际有资格 journal metadata 决定，不信任 IPC caller版本、未知HOLD。普通 write-at/truncate/raw 无额外 per-file I/O。

tests mounted_source_v2_keyed_recipe_binds_actual_path_codec_and_key、local_ingress_journal::tests::retained_mount_recipe_selects_exact_durable_version_without_rewriting_v1、vfs_mount::bridge::tests::real_owned_go_vfs_random_transform_512m_no_helper_spool。真实 512 MiB Go/Rust、fault/reopen/legacy ack/foreign/missing/version negative，旧兼容独立明确，实际无新完整副本。

**分派建议**：OUT-08、11、12优先并行，09依赖08，10和13可独立。OUT-11/12约30–90分钟工作量，OUT-08/09/10约1–3小时，OUT-13约45–120分钟，仅粗略任务规模，不能承诺 Neon/Helium 的实际耗时。各执行者在本表或任务备注注明预计完成度与预计剩余时间、真实通过数及实际 commit。证据充分就继续开发、直接推 main、自行销项。


## 4. 超过 20 分钟的剩余工作：追加分派（2027-01-02 14:29）

用户明确：Dot 本席预计超过 20 分钟无法完成的工作，继续交同级开发者，Neon 优先；Dot 主要处理预计 20 分钟内可完成的真实编译/验收、小修复和增量提交。超过阈值或实际失败导致超时，应立即在本账本说明剩余范围、当前证据及依赖，允许同级直接接手、主线提交和自行完成状态，不等待 Dot 审批、不设排他领取锁。此前 OUT-01A/B、02–13 的长任务继续有效，**不是重复领取要求**；下面将尚未闭合或新增发现的长分支具体独立列出。未确认接单不代表已经有人执行。完成度为执行方估计，实测数量单列；预计时间区间为工作量，不承诺固定截止。

| ID | 优先级 | 指派 | 完整交付范围 | 状态 | 预计工作量 |
|---|---|---|---|---|---|
| OUT-14 | P0 | Neon | OUT-03 后续：WPS DataPack 真生产读/水合权限与共享密钥资格 | PARTIAL | `b7c4000f`（Windows x64 2 文件合入；full ancestor fence + 真实生产读/水合调用方 + `scrypt-datapack-v2` KDF + 共享 `state.db` 锚点 + 独立回读通过；544 MiB 2-client loopback fixture 7/7 + 2/2 + 1/1；真实 WPS 账号、writer 与 GC 仍 `HOLD`） |
| OUT-15 | P0 | Neon | OUT-05 后续：原生供应商回收站真实 mutation 授权及 durable receipts | DONE | `84723072` + `e770a934` 已合入；`dfbdb7f0` 新增已知正收据重启本地结算，真实 9/9 测试含13组SQLite切点：4可信正结算、9缺失或无效证据HOLD、重复派发0。真实隔离供应商资格仍HOLD。  **按用户新口径结项：真实供应商账户实测豁免，未执行；已有实现及上述本地/模拟证据不变，运行时能力限制不变。** |
| OUT-16 | P1 | Neon | OUT-06 后续：真实有界快照缓存、owner worker、UI 取消和性能验收 | PARTIAL | 9eb03f83 base25/25、owner pipe9/9；31319a70 IPC转发、d4148ff8 parity66/66；fc9b7a2a历史48/48、a7e257c5回收站44/44；d3cc732a detach22/22、aca81bff Local Direct owner34/34。e78a2328 6000文件实际NTFS Debug性能2/2（冷p50 35.92s、187缓存页总p50 343.76ms、零再次扫描）；34e25673主动取消修复真实Release WinUI synthetic52、契约21和Rust4/4。 Seat F 同 OUT-06 实测 `8fdfd7eb→2ee648b7` / `d803d905`：真实 Local NTFS 6,000 项冷首屏 p50 3.19–3.42s（原35.9–40.8s，10.5×–12.8×），仍完整双遍12,000 leaves；detached Local recycle/group及owner route有限实测（transfer-io48/48、owner_browse_recycle_status2/2、owner_control_ipc11/11、local21/21；同OUT06不重复统计）。Local detached/group子范围已推进，其他provider/真实Release生产与真实WinUI上屏端到端仍HOLD。 |
| OUT-17 | P1 | Neon | WPS 公共 OP11 真实 owner 执行链及外部 checksumless/Preview 协议验收 | PARTIAL | 60263932 OUT-17A实际4/4、70cf0e24 OUT-17B实际9/9，均主线；844cccd8 独立公共前处理组合复验10/10（native packed bypass/CS自管引用、SQLite消抖、WPS verified wire receipt、20代历史、302文件加密共享pack），只算合成/本地联动，不是供应商资格。隔离真实 WPS V5 账户及普通pack writer/GC仍HOLD，atomic_provider_cas=false。 `0ec6285c` saved-seed 本地边界实际6/6，仅合成 owner/身份与私有归档保护；saved-seed upload 仍明确 HOLD，非普通 WPS upload/供应商资格。 |
| OUT-18 | P0 | Neon | Unix 在线 SQLite 只读 authority：WAL sidecar 消失竞态及真实重启 | PARTIAL | 3b76815a Windows x64 38/38；同级495693a6 Unix WAL重启保护及6be2c005避免重开SQLite清除POSIX锁，已在主线，后者增加真实跨进程测试源码；尚未有本轮Unix实际执行收据，Linux/macOS实测仍HOLD。 |
| OUT-19 | P1 | Neon | 92 逻辑核下跨席原生构建缓存真实资格和并行效率测量 | DONE | `ce5d7021`（Windows x64 真实双输出隔离资格 & `-j 128`/`-j 160` 基准通过；warm 0 `.o` `-16.8%` wall） |
| OUT-20 | P0 | Neon | Native Client 普通已有文件替换时旧历史单 inode 归档与共享事务 | PARTIAL | `17fcd72f`（旧版真实双 512 MiB 产生 3 个不同 inode、1.5 GiB 逻辑基线）+ `0324d04e` / `afddf1d4`（现已语义合入并推送主线；Windows x64 `native_client_replacement` 共享 `ReplacementJournal` 单旧 inode 归档修复，base 12/12 + host 13/13 及真实 512 MiB ordinary + batch 单 inode 验证通过；另有同级独立对照 5/5 15.57s/max 2 inode）；固定 CF 及真实 Linux/macOS 运行时仍 `HOLD` `f082c470` pinned 冲突 R4 本地合成 16/16（server5/engine2/base8/CLI1）；`646a4aac` / `39ba038f` 证据文档追加普通外部 hardlink 同一 selector 五个独立进程全部真实通过，旧 integration E0624 构建失败保留且不计测试；真实 CF 注册、固定占位文件及 Unix 运行仍 HOLD。 Seat G `6edc5df2` 记录独立基线 ordinary/batch 双512 MiB 5 passed 及其他替换 regressions；非新增 CF 运行资格。 |

### OUT-14 — WPS DataPack 的真实 production caller 与资格（扩展 OUT-03）

已入主的 3daeec22 是部分完成：严格 HTTP206 单成员、有界范围和 Data domain 读取适配器，writer/GC HOLD；实际普通 WPS sync/Hydrate 路径尚未调用该适配器。Dot 对准确3365版本的4条短回环测试在只读控制通道先失败（0/4，保留旧失败），已准备 **仅 fixture socket** 的254修正并安排低席真实复验（这段预计≤20分钟保留内部）；另有252 对外能力区分 raw adapter implemented/production read-hydrate unqualified 正在真实测试。以上不是生产授权。

请直接完成较长的实际接线与资格：
- 原生选定已注册账号/公司/group/folder 到 pack root→head/object 祖先链实际前后复核。仅末端 parent 与登录账号不足；同账号移出选定根、head/obj IDs不变，应在 range 请求/最终交付前拒绝。真实 owner/catalog/path/entry/version/native target 绑定需要由当前已鉴定的 catalog 和实际普通生产调用方提供，而非忽略 node/path 的任意 entry+pack。
- 读取的实际来源及输出：Data/Preview 严格隔离；成员 strict206、exact length/content-range、条件版本、B3与实际 scope；拒绝全包下载、完整二次文件复制；最终独立盘字节/inode与后置 owner fence。读回属性不能从 manifest 直接冒充。已认证旧 head prior anchor 持久化于 shared state.db；不以 caller 可传 None 冒充重启防回滚。
- 不使用裸密码 BLAKE3 derive_key 当密码 KDF；公共 DataPackKeySuite 的 memory-hard RcloneCrypt/scrypt 派生 + domain-separated keyed B3；旧不明密钥格式 HOLD/明确迁移。真实外部 WPS 必要 SHA保留，未知/Off 不增旧摘要，同一 immutable buffer 的重复B3用 typed receipt 复用但独立读取信任边界保留。
- 真实两个隔离客户端、选定/另一目录、同账号祖先移动、陈旧 catalog、错误 path/foreign member、restart/two tips/rollback、short/excessive range、压缩/加密/512 MiB 小文件语料实读，生产 sync/hydration 实际调用才可报告；无强原子发布/删除资格就 writer/GC 保持 HOLD。没有已授权真实账户就保留明确未核资格，不应猜 WPS 能力。
- 参考随包详细只读源码审计，不将其中未提交源的风险冒称已发生事件；最新同级已修正的部分直接验收、不要重复。

### OUT-15 — Native 回收站生产授权与真实供应商资格（扩展 OUT-05）

fe2a8587 部分实现及账本已有 scoped synthetic fixtures。Dot 独立已有 3/3 mock 隔离；251 生产无资格 GD mutation 薄层 HOLD 已实际2/2并推，250 整批先检查、managed 合法文件名、4s/3600s 组语义 2/2真实已过并推 b858b795。**这些短项不交付重复开发**。真正长期范围是有能力的 provider 的共用 production mutation authority。

- 只能从实际 registered workspace owner/account/current selected root/old origin + durable group receipt 发行 opaque、一次性操作许可，不能用 public cloneable in-memory guard、raw request bool、广告能力/DeletedFacetOnly 当授权。共享 policy 保持以能力分派。有旧 origin 的条目不随新策略自动搬移。
- Restore/purge 要实际 backend 条件变更原语（exact leaf/version/conditional metadata and parent/complete descendants），缺或不明 ETag 禁止无条件实际写，leaf ETag 也不能假装全 ancestor/递归 group scope 的原子CAS。范围/账户不确定后HOLD，未知提交持久记录可恢复但不能自动重放；404 或 delete marker 必须有实际正确对象及范围前后证明，非账户级 emptyTrash。实际无此能力可独立交只读浏览/预览及 CS-own，共同 UI按能力反映。
- 全批预检及每个实际成员资格都保留，逐对象原子不声称整批在所有供应商天然原子。真实隔离同账号 A/B，ancestor drift、same name、foreign acct/group/parent、子树完整性、conditional failure、unknown result/restart、旧 route switch、native+packing跳过历史/回收、CS own+historical group一起恢复/永久清除。真实供应商账户资格另验；mock 通过不能宣称提供真正 native 写权限。用户操作确认正常保留。

### OUT-16 — As-of 目录浏览真实生产接线、容量与取消（扩展 OUT-06）

当前共享 manager 源曾在实际 dirty 快照发现：并无真实 production Observe/IPC caller，旧普通历史仍每页完整 census；UI refresh 指令尚未连 owner；内存误按页面 rows 计算，filtered 1/6000 可能charge1却 retain6000；每snapshot≤32MiB 不能替代总cache≤64MiB；旧 epoch可能驱逐新 epoch；oversize 原 raw cursor 后续不能接受。随包 BD199 候选修真实 retained extents、epoch及无效cursor，仅基于当时稳定 peer snapshot，**先检查同级正式提交是否已修，不能盲用旧 patch**。

请完成真正公共 owner-scoped asynchronous observe job endpoint、同一绑定 canonical envelope（ordinary_history metadata fields/readonly/origin/binding exact owner），实际 workspace generation/epoch monotonic admission，快速切换/刷新/退出取消与结果 fencing，快照过期/超限提供明确受支持的 fallback 或不可继续而非假游标，按实际 Vec capacity/owned strings/nested记录计量全cache、不序列化/重hash整inventory。所有写从fresh actual receipt核对范围及权限，不借as-of状态授权。
真实 NTFS 6000 项历史与回收页实测 first page、后续页、反复切换刷新、故障/多窗口和旧代次、内存/CPU/I/O median/p95（纯438ms元数据测试不能当实际首屏）。保持常规同步路径无额外扫描/分配。UI可见结果实际验收，非只有合同JSON。

### OUT-17 — WPS live owner OP11 与真实外部协议的长验收

SDK55418账号见证1/1 已推、Host AE52实测2/2（scope foreign/stale、shared actual CAS）并推 f2fe131a，不重复小补丁；普通 WPS registered owner live mailbox接线代码只有确切 current slot/root/account/safe pass 边界才可用；seed/restore/nonregistered全拒，不启Packing。真正后端 live process 与同级 UI D191 新设置联动尚无端到端 provider证据。

- 使用真实 owned live worker fixture，现有公共 VerifiedProcessorFamily/OwnerControlQueue/OP11 及 strict wrk account bound GET + persisted root selection witness，实际 GUI/IPC请求 On/Off、generation stale、foreign owner/cookie、切换scope和重启再打开，验证共同 CAS、旧请求拒绝、不给 unsupported pack readiness；正常 per-file 不加请求。
- SDK7580 已真实2/2，Host 1F63 同内容分支成功，差异上传在隐藏旧 file_sha1 时 mock strict HTTP400；249明确synthetic capable vs strict denied两模式，保真实上传内容 SHA1/SHA256、无提交/无重放防线。该三场景已由 Dot 低席独立实测1/1通过，短提交正在推进。**真实 WPS V5 create_update 缺 prior file_sha1 的供应商合同尚未证实**；新 capability 必须依实际隔离账户/已授权协议证据判定，不能把合成 capable mock 冒充真实供应商，也不能为猜 prior checksum再算旧数据。
- Preview 6/6实际通过（NTFS同 inode、typed receipt、分离协议SHA），实际 WPS 远端 preview publication/strict listing 回读尚未测。做真实 owned HTTP/provider fixture或已授权隔离账号，逐条核对实际 wire receipt与远端对象 scope/version，未知失败保HOLD；不得复制源或新增重复摘要。只读/真实生产资格各自标示。

### OUT-18 — Unix SQLite live WAL/SHM 只读无副作用及恢复资格

Windows A500 已实际36/36并入主：真实 native share violation、同时SQLite writer进展、killed-owner恢复、orphan/alias/foreign no create，不重做。Unix peer live WAL只读目前用 symlink_metadata dev:ino pre/post以避免POSIX close释放SQLite fcntl锁，仍有在校验后/打开前 sidecar被移除时 SQLite普通 READ_ONLY 可能重新创建 -shm/-wal 的风险；postcheck HOLD不能证明未产生文件。用户要求共享 state.db 权威和索引可重建、状态查询不得创造垃圾。

提供真正只读/不创建 VFS或实际独占/只读资格；仅当 checkpointed且无活跃writer真实证明时使用 immutable URI；live证据不全、orphan/竞态未知 HOLD而不是创建、恢复或重复写。Linux/macOS 实机合成 SQLite/WAL，正常reader+writer进展、kill→reopen、sidecar disappearance race 真实负例（文件前后 census）、symlink/root substitution拒绝、unknown receipt no replay。Windows fast path不增加健康操作或新task lock。没有Linux/mac环境明确HOLD，不能用Windows parser冒充实测。

### OUT-19 — 原生构建缓存真实并行资格与性能测量

用户已升级 WVM 到92逻辑 CPU，要求新 Rust -j128以上。246 独立 build.build-dir 选项已实际合成测试通过并入主；Cargo最终 target-dir 本身不能避开中间build-dir互斥，首次各席cold之后可串行同cache复用，禁止复制正在写的 Cargo target。253R2 单一完整 receipt+bundle、BLAKE3 extent/key、private output验证、atomic no-clobber及collision no overwrite，已合成测试2/2通过并推 d1f27962（没启用真实共享缓存）。不要重复这些短合成测试当真正式性能。

真正验证实际编译工具/SDK/source/target/flags/native cache key与内容receipt，在完全隔离两个构建输出上测试cold→same-config warm reuse→changed source/flag/toolchain miss→corrupt/partial/concurrent publication拒绝，基准测 CPU/wall/磁盘/锁等待。仅可信配置的必要cache可复用，B3 receipt不是防恶意同UID伪造；不启用未知共享cache、不复制或清理活动目录，不杀任何他人build/CI。可给 -j128/-j160 的同源可重复基准和资源影响，实测证据和估计分开。不要为速度放宽 compiler provenance 或产品完整性测试。

此前 OUT01/02/03/04/05/06/07、OUT08–13 的预计超过20分钟剩余项一律继续由同级完整推进；Dot 不规定对方领取锁，也不等待对方审批。进度和预计剩余时间按真实每组完成范围填写，外部未确认环境到位时明确阻塞/未知 ETA。


### OUT-03 / OUT-14 独立隔离验收补记（2027-01-02 14:50）
Dot 对 `3365d4fc` + 254 test-only fixture 修订（SHA256 `1D708EBFFFB4E875565F16074DD29F06BCE9753F164FC6A5CB347B0E3597D42A`）使用正常 test profile、`-j128` 独立实际编译 14m05.60s / exit0，6/6 真实合成 localhost 通过：原四失败全复验成功、新增 delayed-fragment HTTP、512 MiB 双客户端语料（10.3277s），PE SHA256 `A46D1D81C0178E585CA077A215C5530742F9065FF2ACA1EF673BF4785A4A611D`，TEMP0。旧失败证据仍保留。该修订仅修合成测试已接受 socket 的阻塞模式及边界，不改变生产权限或真实供应商合同；运行通过不等于普通生产水合接线及实际账号资格。当前同级正在修改 remote_data_pack fixture，原254的重叠 hunk不再可直接应用；请在当前同级版本保留等价的显式阻塞 accepted socket、有限超时及实际 fixture 错误日志/分段测试，若已独立实现则不要再应用254。此补记不改变原任务状态或要求同级经 Dot 审批。

### OUT-18 完成记录
- ID / status / date / 开发者（可选）：`OUT-18` / `PARTIAL` / `2027-01-02` / Antigravity Gemini（Helium 提交与账本席）
- main 提交 SHA（多段可列）：`3b76815a` — `fix(workspace-state): add non-creating Unix read-only SQLite wrapper VFS for WAL/SHM races (OUT-18) [skip ci]`
- 实际工作环境 / 平台 / 供应商资格（fixture 或隔离真实账号）：`Windows x64`（Windows PowerShell 5.1；无 WSL、无 macOS、无 `x86_64-linux-gnu-gcc`）
- 涉及文件（精确 2 个文件）：
  - `sdk/workspace-state/src/unix_ro_vfs.rs`（新增）：自定义非默认 `"cs_unix_ro_nocreate"` SQLite wrapper VFS，剥离 `SQLITE_OPEN_CREATE`/RW 标志，强制 `readonly_shm=1` 与 `O_RDONLY|O_NOFOLLOW`，拒绝 `bExtend != 0`/write/truncate/sync/delete，`PinnedDir`（`O_DIRECTORY|O_NOFOLLOW` + `(dev, ino)` + `st_nlink==1`），严格 checkpointed `immutable=1` 证明；含 7 项 `#[cfg(all(test, unix))]` 测试（含 SIGKILL 重开、pre-connect 与 post-stat sidecar 消失竞态、churn、symlink/root 替换、unknown receipt 不重放）。
  - `sdk/workspace-state/src/lib.rs`：接入 Unix wrapper VFS（Windows A500 快路径未改动）。
- 运行过的确切命令、自然退出码、实际测试数量与通过数：
  - `cargo test -j 128 --locked --target-dir target/seat18-out18 -p cloudsync-workspace-state` → exit `0`（`38 passed; 0 failed; 0 ignored`）
  - `rustfmt --edition 2021 --emit stdout`（上述 2 个文件）→ exit `0`
  - `cargo check --target x86_64-unknown-linux-gnu -p cloudsync-workspace-state` → blocked（`libsqlite3-sys` C build script 缺少 `x86_64-linux-gnu-gcc`，主机工具链缺口）
- 尚未覆盖、失败的真实情况及后续变更：`HOLD` — 真实 Linux 与 macOS 编译及执行 `unix_ro_vfs::tests` + `live_wal_observation_tests` 待对应 Linux/macOS 主机验收。

### OUT-19 完成记录
- ID / status / date / 开发者（可选）：`OUT-19` / `DONE` / `2027-01-02` / Antigravity Gemini（Helium 提交与账本席）
- main 提交 SHA（多段可列）：`ce5d7021` — `perf(build): fix cross-target-dir native cache key and record OUT-19 92-core benchmarks [skip ci]`
- 实际工作环境 / 平台 / 供应商资格（fixture 或隔离真实账号）：`Windows x64`（`2 × Xeon Platinum 8160T`，46C/92 逻辑 CPU，384 GiB RAM，`D:` 约 763 GiB 可用）；完全隔离双输出构建目录与私有 `CLOUDSYNC_NATIVE_CACHE`（基准测试期间存在并行席位负载：`cargo=10..12`）
- 涉及文件（精确 4 个文件）：
  - `crates/base/build.rs`：修复 `cc 1.12.0` `EnvSnapshot` 跨 `--target-dir` 0% 命中 bug（仅对工具链/SDK/codegen/feature 相关 env key 计算哈希，并从 `PATH` 中剔除 per-target `<profile_dir>`，同时保留完整 provenance 与清晰的 `cargo:warning` 拒绝诊断）。
  - `crates/base/native_archive_cache.rs`：细粒度 `InvalidData` 诊断信息。
  - `crates/base/tests/native_archive_cache.rs`：真实隔离双输出 4 阶段资格测试。
  - `docs/NATIVE-ARCHIVE-CONTENT-CACHE-ZH.md`：更新缓存契约与 92 核基准结果。
- 运行过的确切命令、自然退出码、实际测试数量与通过数：
  - `cargo test -j 128 --locked --target-dir target/seat19-out19-unit -p cloudsync-base --test native_archive_cache -- --nocapture` → exit `0`（`3 passed; 0 failed`：cold 4/4 → warm 4/4 0 `.o` → flag/profile/source miss → 1-bit 损坏与 100B 截断拒绝 → 并发 barrier publish 4/4 clean）
  - `cargo build -j 128 --locked --target-dir target/seat19-out19-bench-j128 -p cloudsync-base`（cold）→ exit `0`（`140.95s` wall，`2738.64s` tree CPU，`1351.95 MiB`，4 个 C++ `.o`）
  - `cargo build -j 160 --locked --target-dir target/seat19-out19-bench-j160 -p cloudsync-base`（cold）→ exit `0`（`138.96s` wall，`2759.72s` tree CPU，`1351.96 MiB`，4 个 C++ `.o`）
  - `cargo build -j 128 --locked --target-dir target/seat19-out19-bench-j128-warm -p cloudsync-base`（warm 复用 `j128-cold` 私有 `CLOUDSYNC_NATIVE_CACHE`）→ exit `0`（`117.26s` wall **`-16.8%`**，`2648.27s` tree CPU **`-90.37s`**，`1320.55 MiB`，**0 个 C++ `.o`**）
- 安全与测量边界：BLAKE3 receipt 仅防损坏/截断/key 不匹配，**不**防御恶意同 UID 篡改；基准运行于并行席位负载下（`cargo=10..12`）；Linux/macOS 原生归档缓存复用仍为后续独立验证项。

### OUT-13 完成记录
- ID / status / date / 开发者（可选）：`OUT-13` / `DONE` / `2027-01-02` / Antigravity Gemini（Helium 提交与账本席）
- main 提交 SHA（多段可列）：`ec621619` — `feat(vfs): persist versioned keyed BLAKE3 mounted source recipe without rewriting V1 (OUT-13) [skip ci]`
- 实际工作环境 / 平台 / 供应商资格（fixture 或隔离真实账号）：`Windows x64`（Windows PowerShell 5.1）；Go `D:\Users\azusa\tools\go\bin\go.exe`（`go1.27.5 windows/amd64`）；WinFsp runtime present
- 涉及文件（精确 6 个文件，`232 → 233 → 234`，保留 `0ab00656`、`4fde7d27`、`61028442`）：
  - `crates/base/src/storage_transforms.rs`
  - `sdk/rust/src/transform.rs`
  - `sdk/rust/src/transform_policy.rs`
  - `crates/engine/src/local_ingress_journal.rs`
  - `crates/serve/src/vfs_mount/owned_write.rs`
  - `crates/serve/src/vfs_mount/bridge.rs`
- 运行过的确切命令、自然退出码、实际测试数量与通过数（`target/seat11-out13` & `target/verify-lib-sweep`）：
  - `cargo test --locked --target-dir target/seat11-out13 -p cloudsync-base --lib -- mounted_source_v2_keyed_recipe_binds_actual_path_codec_and_key` → exit `0`（`1 passed; 0 failed`）
  - `cargo test --locked --target-dir target/seat11-out13 -p cloudsync-base --lib -- storage_transforms` → exit `0`（`23 passed; 0 failed; 1 ignored`）
  - `cargo test --locked --target-dir target/seat11-out13 -p wps365-sdk --lib -- transform` → exit `0`（`62 passed; 0 failed`）
  - `pwsh -NoProfile -ExecutionPolicy Bypass -File tests/transfer-io-policy.ps1` → exit `0`
  - `D:\Users\azusa\tools\go\bin\go.exe test -c -o target\seat11-out13\owned-vfs-go.test.exe .` → exit `0`
  - `cargo test -j 128 --locked --target-dir target/verify-lib-sweep --lib --features owned-wps-loopback-fixture,webdav-http3 -- local_ingress_journal::tests::retained_mount_recipe_selects_exact_durable_version_without_rewriting_v1` → exit `0`（`1 passed; 0 failed`，`0.17s`）
  - `cargo test -j 128 --locked --target-dir target/verify-lib-sweep --lib --features owned-wps-loopback-fixture,webdav-http3 -- vfs_mount::bridge::tests::real_owned_go_vfs_random_transform_512m_no_helper_spool --ignored --nocapture`（`CLOUDSYNC_OWNED_VFS_GO_TEST_EXE=target/seat11-out13/owned-vfs-go.test.exe`, Go 1.27.5）→ exit `0`（`1 passed; 0 failed`，`TestOwnedMountBridgeReal 22.50s`，total `41.30s`）
- 尚未覆盖、失败的真实情况及后续变更：无阻塞项；Windows x64 全部单元、持久化 V1 保留兼容及 512 MiB Go/Rust 真实挂载桥接测试已通过，状态提升为 `DONE`。

### OUT-12 完成记录
- ID / status / date / 开发者（可选）：`OUT-12` / `PARTIAL` / `2027-01-02` / Antigravity Gemini（Helium 提交与账本席）
- main 提交 SHA（多段可列）：`27609856` — `feat(server): reuse held replacement receipt and harden Unix post-rename recovery (OUT-12) [skip ci]`
- 实际工作环境 / 平台 / 供应商资格（fixture 或隔离真实账号）：`Windows x64`（无 WSL/Linux/macOS）
- 涉及文件（精确 5 个文件，`227 → 228r2 → 229 → 245`，保留 `0f81c0d1` Unix `ServerCreateV2` 扩宽；修复 2 处候选编译错误：`crates/engine/src/index.rs:1057` `E0599` 与 `crates/engine/src/server_replacement_stage.rs:404` `E0382`）：
  - `crates/base/src/native_replacement.rs`
  - `crates/engine/src/index.rs`
  - `crates/server/src/server.rs`
  - `crates/engine/src/server_replacement_stage.rs`
  - `crates/engine/src/server_single_stage_unix.rs`
- 运行过的确切命令、自然退出码、实际测试数量与通过数（`target/seat10-out12`）：
  - `cargo test --locked --target-dir target/seat10-out12 -p cloudsync-base --lib -- native_replacement` → exit `0`（`7 passed; 0 failed`）
  - `cargo check -j 128 --locked --target-dir target/seat10-out12 --lib` → exit `0`（full `cloudsync` lib 0 错误）
  - `rustfmt --edition 2021 --emit stdout crates/engine/src/server_single_stage_unix.rs > $null` → exit `0`
  - `pwsh -NoProfile -ExecutionPolicy Bypass -File tests/transfer-io-policy.ps1` → exit `0`
  - `cargo check -j 128 --locked --target-dir target/seat10-out12 --lib --tests` → exit `101`（全部 5 个所属文件 0 错误；仅受 1 处同级席位测试行 `crates/wps/src/wps/remote_preview_pack.rs:1647` 阻塞）
- 尚未覆盖、失败的真实情况及后续变更：`HOLD` — root `server_replacement` 单元测试执行已排队，待 `crates/wps/src/wps/remote_preview_pack.rs:1647` 清除后补跑；`245` Unix post-rename 恢复实机运行及 modes `3..=5` 仍为 `HOLD`，待真实 Linux/macOS 主机验收。

### OUT-15A 完成记录
- ID / status / date / 开发者（可选）：`OUT-15A`（`OUT-15` 子项） / `PARTIAL` / `2027-01-02` / Antigravity Gemini（Helium 提交与账本席）
- main 提交 SHA（多段可列）：`847230722317890826f8eb985d42276b5fba9550`（`84723072`）— `feat(recycle): enforce single-use RecycleMutationPermit and durable unknown-commit fence (OUT-15A) [skip ci]`（已合并并推送主线，2027-01-02 16:44 核实）
- 实际工作环境 / 平台 / 供应商资格（fixture 或隔离真实账号）：`Windows x64`（Windows PowerShell 5.1）；本地单元测试 + 隔离临时 SQLite `state.db` fixture（**非**真实云存储供应商账户）
- 涉及文件（精确 2 个文件，保留 Dot 的 `b858b795`）：
  - `crates/engine/src/remote_recycle_transport.rs`（`+758/-40`）
  - `crates/engine/src/remote_recycle_flow.rs`（`+996/-27`）
  - 主要改动：opaque、不可克隆、单次消费 `RecycleMutationPermit`；`VerifiedRecycleOwnerContext`；`AuthenticatedNativeTrashCensus`（拒绝 `DeletedFacetOnly`）；`ConditionalObjectPrecondition`（强单 ETag，leaf-only）；`IrreversiblePurgeApproval`；`preflight_recycle_mutation_batch`；SQLite `remote_recycle_mutation_fence` v1 表（`ArmedUnknown` / `ConfirmedSettled` / `ReconciledHeld`）；`PackedReferenceClosure` 与策略切换原 origin 保留语义。
- 运行过的确切命令、自然退出码、实际测试数量与通过数（`target/seat14-out15a`）：
  - `cargo check -j 128 --locked -p cloudsync --lib --features webdav-http3 --target-dir target/seat14-out15a` → exit `0`
  - `cargo test -j 128 --locked --lib --features webdav-http3 --target-dir target/seat14-out15a -- remote_recycle` → exit `0`（`cloudsync` 8/8 + `cloudsync-base` 8/8 = `16 passed; 0 failed`）
  - `cargo test -j 128 --locked -p cloudsync --lib --features webdav-http3 --target-dir target/seat14-out15a -- local_owned_purge` → exit `0`（`2 passed; 0 failed`）
- 尚未覆盖、失败的真实情况及后续变更：`HOLD` — 将外部调用方（`direct_management_{purge,restore}.rs`、`drive_owner_policy.rs`、`remote_history_journal.rs`）接线到 `*_with_permit` 入口（`OUT-15B`）以及真实隔离供应商账户资格验收仍为 `HOLD`。该提交已在主线；未覆盖资格不变。

### OUT-15B 完成记录
- ID / status / date / 开发者（可选）：`OUT-15B`（`OUT-15` 子项） / `PARTIAL` / `2027-01-02` / Antigravity Gemini（Helium 提交与账本席）
- main 提交 SHA（多段可列）：`e770a934` — `feat(recycle): enforce opaque single-use GD native trash authority and durable unknown-commit store (OUT-15B) [skip ci]`（已合并并推送主线，2027-01-02 16:44 核实）
- 实际工作环境 / 平台 / 供应商资格（fixture 或隔离真实账号）：`Windows x64`（Windows PowerShell 5.1）；隔离本机 loopback HTTP Workspace A/B mock fixture（**非**真实 Google Drive 账户）
- 涉及文件（精确 3 个文件，保留 Dot 的 `056f86dd` 生产 HOLD）：
  - `crates/drives/src/google_drive/trash_observation.rs`
  - `crates/drives/src/google_drive/mod.rs`
  - `src/drive_owner_policy.rs`
  - 主要改动：opaque、不可克隆、单次消费 `NativeTrashAuthorityPermit`；严格强叶节点 `If-Match`/ETag（拒绝缺失/空/通配符/弱/未知/重复 ETag，显式 `leaf_etag_is_whole_subtree_cas: false`）；提交前后完整祖先链与空文件夹子树校验；持久化 SQLite `NativeTrashUnknownCommitStore`（`PRAGMA synchronous=FULL`，即使更换新 `op_id` 也拒绝盲目重放）；删除强制 HTTP 404 不存在回读与完整祖先链复核；禁止账户级 `emptyTrash`；生产保持 `native_recycle_write_qualified: false`。
- 运行过的确切命令、自然退出码、实际测试数量与通过数（`target/seat15-out15b`，`-j 128 --locked`）：
  - `cargo check -j 128 --locked -p cloudsync-drives --target-dir target/seat15-out15b` → exit `0`
  - `cargo test -j 128 --locked -p cloudsync-drives --target-dir target/seat15-out15b -- trash` → exit `0`（`10 passed; 0 failed; 0 ignored`）
  - `cargo test -j 128 --locked --lib --features webdav-http3 --target-dir target/seat15-out15b -- drive_owner_policy` → exit `0`（`1 passed; 0 failed; 0 ignored`）
- 尚未覆盖、失败的真实情况及后续变更：`HOLD` — 真实隔离 Google Drive / OneDrive / WPS 供应商账户写操作资格验收仍为 `HOLD`。该提交已在主线；未覆盖资格不变。

### OUT-14 完成记录
- ID / status / date / 开发者（可选）：`OUT-14` / `PARTIAL` / `2027-01-02` / Antigravity Gemini（Helium 提交与账本席）
- main 提交 SHA（多段可列）：`b7c4000f` — `feat(wps): wire production DataPack caller, full ancestor fence, scrypt KDF, and durable state.db anchor (OUT-14) [skip ci]`（合并上游 `3fedd55a` 形成 `ea30ca39`，`19fdf60b` 的阻塞 socket 修正保留单份无重复）
- 实际工作环境 / 平台 / 供应商资格（fixture 或隔离真实账号）：`Windows x64`（Windows PowerShell 5.1）；自有 IPv4 `127.0.0.1` loopback HTTP/protocol fixture（含 544 MiB 2-client 语料测试，**非**真实 WPS 账户）
- 涉及文件（精确 2 个文件；`crates/managed/src/managed_processor_policy_control.rs` 未改动，保留 Dot 的 `e33d8c5c`）：
  - `crates/wps/src/wps/remote_data_pack.rs`
  - `crates/wps/src/wps/sync/transfers.rs`
  - 主要改动：range 读取及最终交付前后的完整祖先链校验；接入真实生产普通 WPS sync/hydrate 调用方并绑定 catalog/node/path/entry/version/native target；`RcloneCrypt` scrypt KDF + 域分离 keyed BLAKE3（`scrypt-datapack-v2`）；共享 `state.db` 中的持久化 `WpsDataPackAnchorStore`（区分 `InitialRegistration` 与 `RequireExisting`，无 `None` 绕过）；类型化收据复用 + 交付后独立磁盘/inode 回读；writer 与 GC 严格保持 `HOLD`。
- 运行过的确切命令、自然退出码、实际测试数量与通过数（`target/seat13-out14`，`-j 128 --locked`）：
  - `cargo check -j 128 --locked -p cloudsync --lib --features owned-wps-loopback-fixture,webdav-http3 --target-dir target/seat13-out14` → exit `0`
  - `cargo test -j 128 --locked -p cloudsync --lib --features owned-wps-loopback-fixture,webdav-http3 --target-dir target/seat13-out14 -- remote_data_pack --nocapture` → exit `0`（`7 passed; 0 failed`，含 544 MiB 2-client 语料）
  - `cargo test -j 128 --locked -p cloudsync --lib --features owned-wps-loopback-fixture,webdav-http3 --target-dir target/seat13-out14 -- ordinary_data_pack_transfer_tests --nocapture` → exit `0`（`2 passed; 0 failed`）
  - `cargo test -j 128 --locked -p cloudsync --lib --features owned-wps-loopback-fixture,webdav-http3 --target-dir target/seat13-out14 -- wps_ordinary_data_pack_capabilities_gate_read_vs_writer_gc_hold --nocapture` → exit `0`（`1 passed; 0 failed`）
- 尚未覆盖、失败的真实情况及后续变更：`HOLD` — 真实隔离 WPS 账户验证、普通 WPS DataPack writer（缺乏已证明的原子 CAS）以及物理 GC 仍保持 `HOLD`。

### OUT-17B 完成记录
- ID / status / date / 开发者（可选）：`OUT-17B`（`OUT-17` 子项） / `PARTIAL` / `2027-01-02` / Antigravity Gemini（Helium 提交与账本席）
- main 提交 SHA（多段可列）：`70cf0e24` — `feat(wps): add remote preview publication loopback fixture and remove duplicate staging digest (OUT-17B) [skip ci]`（已合并并推送主线，2027-01-02 16:44 核实）
- 实际工作环境 / 平台 / 供应商资格（fixture 或隔离真实账号）：`Windows x64`（Windows PowerShell 5.1）；自有 `127.0.0.1` HTTP/protocol loopback fixture（**非**真实 WPS 账户）
- 涉及文件（精确 1 个文件）：
  - `crates/wps/src/wps/remote_preview_pack.rs`（`+2395/-132`）
  - 主要改动：精确 owner 绑定与完整文件夹祖先链校验；`upload_owned_raw_bytes_b3_observed` 严格提交核验（分离 64-hex BLAKE3 与 40-hex `fsha` SHA-1）；消除重复 pack staging 摘要遍历；新增 `StorageApprovalMode`；新增 3 项端到端 loopback 测试，覆盖 Gen1→Gen2 冷严格 HTTP 206 回读、未知/丢失提交 HOLD（零重放）、异主/异对象/祖先移动/双 tip/回读损坏拒绝。
- 运行过的确切命令、自然退出码、实际测试数量与通过数（`target/seat17-out17b`，`-j 128 --locked`）：
  - `cargo check -j 128 --locked -p cloudsync --lib --features webdav-http3 --target-dir target/seat17-out17b` → exit `0`
  - `cargo test -j 128 --locked --lib --features owned-wps-loopback-fixture,webdav-http3 --target-dir target/seat17-out17b -- remote_preview_pack` → exit `0`（`9 passed; 0 failed`，`5.39s`）
- 尚未覆盖、失败的真实情况及后续变更：`HOLD` — 真实隔离 WPS 账户资格验收仍保持 `HOLD`（`atomic_provider_cas: false`）；`OUT-17` 整体保持 `PARTIAL`，待 `OUT-17A` 与真实隔离 WPS 账户验收闭合。

### OUT-17A 完成记录
- ID / status / date / 开发者（可选）：`OUT-17A`（`OUT-17` 子项） / `PARTIAL` / `2027-01-02` / Antigravity Gemini（Helium 提交与账本席）
- main 提交 SHA（多段可列）：`60263932` — `test(wps): add live-worker OP11 named-pipe fixture and checksumless create_update audit (OUT-17A) [skip ci]`（已合并并推送主线，2027-01-02 16:44 核实）
- 实际工作环境 / 平台 / 供应商资格（fixture 或隔离真实账号）：`Windows x64`（Windows PowerShell 5.1）；自有 live-worker loopback fixture，经真实 Windows Named Pipe 执行 `OP_OWNER_POLICY_EDIT` / OP11（**非**真实 WPS 账户）
- 涉及文件（精确 1 个文件，保留 Dot 的 `f2fe131a`）：
  - `crates/wps/src/wps/sync.rs`（`+1916`）
  - 主要改动：新增 `out17a_live_owner_op11_toggle_cas_guards_restart_and_zero_extra_file_http`、`out17a_op11_refuses_nonregistered_standalone_seed_and_restore_workspaces` 及 `out17a_checksumless_create_update_same_content_strict_denied_and_synthetic_capable_audit`（覆盖 `StrictDenied` 与 `SyntheticCapableMockOnly`）。
- 运行过的确切命令、自然退出码、实际测试数量与通过数（`target/seat16-out17a`，`-j 128 --locked`）：
  - `cargo test -j 128 --locked -p cloudsync --lib --features owned-wps-loopback-fixture,webdav-http3 --target-dir target/seat16-out17a -- wps::sync::out17a_ wps::sync::checksum_preference_scope_refuses_foreign_account_or_stale_roots --nocapture` → exit `0`（`4 passed; 0 failed; 0 ignored`，`6.17s`）
- 尚未覆盖、失败的真实情况及后续变更：`HOLD` — 真实 WPS V5 live-account 下 `create_update` 省略 prior `file_sha1` 的供应商合同仍未证实（`HOLD`）；更广泛的 `wps::sync` 集合中 107 passed + 12 项既有环境门控失败（`CLOUDSYNC_USN_ACCESS=off` 11 项、volume-reserve 1 项）。该提交已在主线；未覆盖资格不变。

### 解锁复验清扫回执（target/verify-lib-sweep，2027-01-02）
- 统一命令基线：`cargo test -j 128 --locked --target-dir target/verify-lib-sweep --lib --features owned-wps-loopback-fixture,webdav-http3 -- <filter>`
- 汇总结果：**9/9 filters / `20 passed; 0 failed` / 全部 exit `0`**（`Windows x64`）。
  - `server_single_stage`（`OUT-01A/01B` Windows）：exit `0`（`4 passed; 0 failed`，`21.02s`）
  - `server_replacement`（`OUT-12` Windows）：exit `0`（`3 passed; 0 failed`，`1.83s`）
  - `remote_data_pack`（`OUT-03`/`OUT-14`）：exit `0`（`7 passed; 0 failed`，`24.19s`）
  - `preview_upload_staging_moves_generated_pack_without_payload_copy`：exit `0`（`1 passed; 0 failed`，`0.12s`）
  - `the_tip_resolves_packs_of_every_earlier_generation`：exit `0`（`1 passed; 0 failed`，`0.03s`）
  - `wps_append_only_heads_detect_concurrency_drift_and_no_rollback`：exit `0`（`1 passed; 0 failed`，`0.03s`）
  - `management_wps_ordinary_exact_folder_chain_and_leaf_version`：exit `0`（`1 passed; 0 failed`，`0.00s`）
  - `local_ingress_journal::tests::retained_mount_recipe_selects_exact_durable_version_without_rewriting_v1`（`OUT-13`）：exit `0`（`1 passed; 0 failed`，`0.17s`）
  - `vfs_mount::bridge::tests::real_owned_go_vfs_random_transform_512m_no_helper_spool`（`OUT-13`，`--ignored --nocapture`，`CLOUDSYNC_OWNED_VFS_GO_TEST_EXE=target/seat11-out13/owned-vfs-go.test.exe`，Go 1.27.5）：exit `0`（`1 passed; 0 failed`，`TestOwnedMountBridgeReal 22.50s`，total `41.30s`）
- 状态保持边界：`OUT-13` 已由 `PARTIAL` 提升为 **`DONE`**；`OUT-01A/01B` 与 `OUT-12` 保持 `PARTIAL`（真实 Linux/macOS 运行时仍 `HOLD`）；`OUT-03` 保持 `PARTIAL`（WPS CAS writer/GC 及真实隔离账户仍 `HOLD`）。

### OUT-11 完成记录
- ID / status / date / 开发者（可选）：`OUT-11` / `PARTIAL` / `2027-01-02` / Antigravity Gemini（Helium 提交与账本席）
- main 提交 SHA（多段可列）：`b33d2db6` — `feat(restic): add read-only prove-format and repository ID upgrade verification (OUT-11) [skip ci]`
- 实际工作环境 / 平台 / 供应商资格（fixture 或隔离真实账号）：`Windows x64`（Windows PowerShell 5.1）；自有本地标准（`restic_sha256`）与私有（`native_blake3`）仓库，经原生 `rustic_core` 与构建出的 `cloudsync.exe` 实测（主机未安装外部 Go `restic.exe`）
- 涉及文件（精确 7 个文件，`242 → 247` + 边界升级测试）：
  - `src/main.rs`
  - `crates/engine/src/processor_family_gate.rs`
  - `crates/store/src/remote_store.rs`
  - `crates/restic/src/restic.rs`
  - `crates/restic/src/restic_backup_profile.rs`
  - `crates/restic/src/restic_workspace.rs`
  - `windows/main.cpp`
- 运行过的确切命令、自然退出码、实际测试数量与通过数（`target/seat9-out11`，`-j 128 --locked`）：
  - `cargo check -j 128 --locked --target-dir target/seat9-out11 --bin cloudsync` → exit `0`
  - `cargo test -j 128 --locked --target-dir target/seat9-out11 --lib restic::format_proof_tests -- --nocapture` → exit `0`（`3 passed; 0 failed`）
  - `cargo test -j 128 --locked --target-dir target/seat9-out11 --lib processor_family_gate::` → exit `0`（`9 passed; 0 failed`）
  - `cargo test -j 128 --locked --target-dir target/seat9-out11 --lib restic::backup_profile` → exit `0`（`1 passed; 0 failed`）
  - Real `cloudsync.exe` CLI `prove-format` E2E → exit `0`（`8/8 checks passed`，`FILES_UNCHANGED=True`，`LOCKS_MTIME_UNCHANGED=True`，`PARENT_EXISTS=False`）
  - MSVC C++20 `/Zs /W4` on `windows/main.cpp` → exit `0`
  - `tests/no-classic-messageboxes.ps1` & `tests/no-classic-notifications.ps1` → exit `0`
- 尚未覆盖、失败的真实情况及后续变更：`HOLD` — 主机未安装外部 Go `restic.exe` 二进制交叉互操作验证，且完整 WinUI GUI 向导 EXE 链接与运行未在此主机执行。

### OUT-10 完成记录
- ID / status / date / 开发者（可选）：`OUT-10` / `PARTIAL` / `2027-01-02` / Antigravity Gemini（Helium 提交与账本席）
- main 提交 SHA（多段可列）：`9180cecb` — `feat(v4): integrate keyed BLAKE3 identity, cold marker receipts, and single-digest compat reads (OUT-10) [skip ci]`
- 实际工作环境 / 平台 / 供应商资格（fixture 或隔离真实账号）：`Windows x64`（Windows PowerShell 5.1）；实机互操作使用官方 `rclone v1.76.1`（`D:\Users\azusa\cs-rclone-official-v1.76.1-x64-qualification-r1\rclone.exe`）
- 涉及文件（精确 26 个文件；应用 `01-34FA4A2F` .. `10-50C1EF7F` 共 10 份补丁）：保留 `086ceebc`（`F6`）与 `e7d20479`（`OUT-04` `PACK_GC_HOLD`）；在 `ContentSecret` 上恢复 `password`/`salt` 用于 detached worker 环境变量传递，同时保持 `ContentKeyMaterial::new` 仅接受派生密钥。
- 运行过的确切命令、自然退出码、实际测试数量与通过数（`target/seat20-out10`，`-j 128`）：
  - `tests/transfer-io-policy.ps1` → exit `0`
  - `cargo check --target-dir target/seat20-out10 -j 128 -p cloudsync --lib --tests` → exit `0`
  - `cargo test -p cloudsync-base large_file_chunk` → exit `0`（`7 passed; 0 failed`）
  - `cargo test -p cloudsync --lib -- <14 OUT-10 tests>` → exit `0`（`13 passed; 0 failed; 1 ignored`）
  - `managed_atomic_promotion_torn_crypt_member_512m_actual --ignored` → exit `0`（`1 passed`，`bytes=536870929`，`reused=2`，`retransmitted=31`，`125.94s`）
  - `p5_05_openlist_combined_compress_crypt_chunk_beyond_1gib_and_bridge` → exit `0`（`1 passed`，`351.77s`）
  - `p5_01` + `p5_03`（实机官方 `rclone v1.76.1` 双向 >1 GiB）→ exit `0`（`2 passed`，`470.83s`）
  - `p6_direct_pack_split_acceptance` → exit `0`（`2 passed; 0 failed; 1 ignored`，`3.02s`）
- 尚未覆盖、失败的真实情况及后续变更：本轮未运行 `p5_02`、`p5_04`、`p5_06`（外部 Go OpenList bridge）与 `p6_live_standard_s3_pack_split_faults_concurrency_and_backend_matrix`（Moto 5.2.2），因此状态保持 `PARTIAL`。

### OUT-16 完成记录
- ID / status / date / 开发者（可选）：`OUT-16` / `PARTIAL` / `2027-01-02` / Antigravity Gemini（Helium 提交与账本席）
- main 提交 SHA（多段可列）：`9eb03f83`（`9eb03f83fc8d2a1fe4debd082f9dce255939444c`）— `feat(history): apply BD199 retained-extent/epoch fence and wire async browse observe pipe (OUT-16) [skip ci]`
- 实际工作环境 / 平台 / 供应商资格（fixture 或隔离真实账号）：`Windows x64`（Windows PowerShell 5.1）；`target/seat22-out16`，`-j 128`
- 涉及文件（精确 8 个文件）：
  - `crates/base/src/snapshot_policy.rs`
  - `crates/base/src/remote_history.rs`
  - `crates/base/src/remote_recycle.rs`
  - `crates/engine/src/owner_control_ipc.rs`
  - `windows/ordinary_history_page_ui.h`
  - `windows/ordinary_history_page_controls.h`
  - `windows/processor_history_panel.h`
  - `windows/recycle_settings_page.h`
  - 主要改动：`BD199` 补丁干净应用 + `BrowseObserveCoordinator` / 纯异步 `BrowseObserveFuture` / `OwnerBrowseObserveServer` named pipe（含 flush+EOF drain）+ UI `refresh` / 单调 epoch fencing；修复 `max_blocking_threads(1)` 死锁及 `DisconnectNamedPipe` 未读缓冲截断问题。
- 运行过的确切命令、自然退出码、实际测试数量与通过数（`target/seat22-out16`，`-j 128`）：
  - `git apply .../OUT06-snapshot-retained-extent-and-epoch-fence-r1.patch` → exit `0`
  - `cargo test -j 128 --locked --target-dir target/seat22-out16 -p cloudsync-base -- snapshot_policy remote_history remote_recycle` → exit `0`（`25 passed; 0 failed`）
  - `cargo check -j 128 --locked --lib --features webdav-http3 --target-dir target/seat22-out16` → exit `0`
  - `cargo test -j 128 --locked --lib --features webdav-http3 --target-dir target/seat22-out16 -- owner_control_ipc --nocapture` → exit `0`（`9 passed; 0 failed`，`1.79s`）
  - `tests/transfer-io-policy.ps1`、`tests/no-classic-messageboxes.ps1`、`tests/no-classic-notifications.ps1` → 全部 exit `0`
  - MSVC C++20 `/std:c++20 /EHsc /utf-8 /W4 /WX /Zs` 独立检查 `ordinary_history_page_ui.h` + `ordinary_history_page_controls.h` → exit `0`（0 errors, 0 warnings）；完整 `main.cpp` 包含上下文 → 全部 4 个头文件 0 errors
- 尚未覆盖、失败的真实情况及后续变更：`HOLD` — `src/desktop_ipc.rs` 转发与实机 WinUI `CloudSyncDesktop.exe` 截图验收待 `windows/main.cpp` / `OUT-09` 稳定后跟进。
### OUT-08 完成记录
- ID / status / date / 开发者（可选）：`OUT-08` / `PARTIAL` / `2027-01-02` / Antigravity Gemini（Helium 提交与账本席）
- main 提交 SHA（多段可列）：`8ae56ee7`（`8ae56ee723b021376ec567995069baca56d48c44`）— `feat(direct): integrate Fresh16 active owner, fresh catalog enrollment, and non-creating WAL status (OUT-08) [skip ci]`
- 实际工作环境 / 平台 / 供应商资格（fixture 或隔离真实账号）：`Windows x64`（Windows PowerShell 5.1）；mock/synthetic/local Windows NTFS fixtures（**非**真实 S3 生产账户）
- 涉及文件（精确 10 个文件；应用 `08-owner/07..22` Fresh16，跳过已在 `086ceebc` 入主的 F6 `01..06`；保留 `encryption_key_admitted`、`OUT-04` `PACK_GC_HOLD`、`OUT-10` 及 `OUT-12` `finish_server_replacement`）：
  - `crates/base/src/processor_policy.rs`
  - `crates/direct/src/direct.rs`
  - `crates/direct/src/direct_s3_maintenance_tests.rs`
  - `crates/direct/src/direct_s3_route_cli.rs`
  - `crates/direct/src/direct_s3_route_runtime.rs`
  - `crates/engine/src/direct_selection.rs`
  - `crates/engine/src/external_config_edit.rs`
  - `crates/engine/src/external_config_edit_native.rs`
  - `crates/engine/src/index.rs`
  - `crates/engine/src/workspace_policy_state.rs`
- 运行过的确切命令、自然退出码、实际测试数量与通过数（`target/seat23-out08`，`-j 128`）：
  - `cargo check -j 128 --locked -p cloudsync --lib --tests` → exit `0`
  - `direct_s3_processor_route::` → exit `0`（`43 passed; 0 failed`）
  - `external_config_edit::` → exit `0`（`2 passed; 0 failed`）
  - `external_config_edit_native::` → exit `0`（`4 passed; 0 failed`）
  - `workspace_policy_state::` → exit `0`（`7 passed; 0 failed`）
  - `direct_s3_route_cli::` → exit `0`（`4 passed; 0 failed`）
  - `direct_selection::` → exit `0`（`5 passed; 0 failed; 1 ignored`）
  - `actual_direct_status_live_wal_checkpointed_and_orphan_holds_without_sidecar_create` → exit `0`（`1 passed; 0 failed`）
  - `real_registered_direct_activation_failure_holds_same_live_object_no_raw_fallback` → exit `0`（`1 passed; 0 failed`）
  - `direct::` → `135 passed` + 3 child-fixture tests with `CLOUDSYNC_USN_ACCESS=off` → exit `0`（`138 passed; 0 failed`）
  - `cloudsync-base -- processor_policy::` → exit `0`（`11 passed; 0 failed`）
  - `tests/transfer-io-policy.ps1` → exit `0`
- 尚未覆盖、失败的真实情况及后续变更：`HOLD` — 真实 S3 生产账户资格验收仍保持 `HOLD`。

### OUT-20 — Native Client 普通下载替换中旧历史不再复制（P0）

与 OUT-01B/12 的 **Server** 端 Unix retirement 不同，本包处理 **Native Client** 及其共享 `Workspace::apply_inner` 路由。2027-01-02 17:12 在实际主线 `bd74142d` / `eda046b0` 的横向静态审计发现：`crates/server/src/client_transfers.rs:407–443`（`retired-{new_id}`，批次调用约 `536–545`）进入 `crates/base/src/model.rs::apply_fresh_client_download` / `apply`（约 1586–1595）。`crates/base/src/history_id.rs:2–7` 为该 ID 派生独立历史；`model.rs::apply_inner` 约 1761–1818 对旧文件存在且内容变化没有用户历史开关前置约束，先 `independent_history_copy[_inner]`（约 1493、1566）全读旧内容并创建新历史 inode，然后又将原旧 inode 移至 backup。新下载 stage 通过 hardlink 发布，本身无第二份新内容；**问题是完整旧历史数据形成两份物理副本**。Windows ordinary 与 Unix ordinary 均可达；Unix 仅显式 `CLOUDSYNC_SERVER_REQUIRE_SINGLE_STAGE_V2` 时限制此路径，CF-only hydration 另有路径，不能混称。以上是实际源码证据，不是已运行用户数据的证明。原始内容和回滚/历史证据不可删除以“消除复制”。

交付目标：

1. 优先复用公共原生 replacement/retirement 的已鉴定目录、实际文件 native identity、durable transaction intent 及 same-volume 原 inode 移动能力（参考共享 `native_replacement.rs:921/940/963` 和 Managed `remote_replace_from` 的旧→quarantine→archive 流程）。明确旧文件归档的单物理 inode 生命周期、独立 durable readback 证明和失败恢复语义，保留旧内容、ACL、baseline、历史 ID、no-clobber、pending/unknown HOLD、并发外部访问及写入事件；不新增全量备份或完整二次复制，不制造虚假的原子 CAS 或验证。新文件仍一次接收写到单一 owned 最终 stage。历史关闭时按现有用户策略处理，不能借此丢弃未经确认的旧证据；有真实既有历史者需证明其 owner/id/path，避免碰撞。跨卷不能默默退回 copy；明确资格/支持的路径和 HOLD。
2. 接入 Native Client 真正 ordinary + batch 的生产调用方；按 Windows-first 维持既有快路径的无额外 dispatch/IO/alloc 开销，抽公共策略和轻量平台静态原语；Linux/macOS 可以分段提交有资格部分，真实平台验收分别标识。不要重做或覆盖同级 OUT-01B/12 Server 修复。
3. 在独立 owned synthetic Windows x64、以及可用的真实 Linux/macOS 验收至少 512 MiB 旧文件和 512 MiB 新文件，记录物理同卷/native inode、每一步实际 stage/rollback/history/active 路径、大小、BLAKE3 与实测读写/复制证据，旧原 inode 归档、新接收 inode 发布，整个流程不得有任何额外完整 old/new 内容副本。测试普通更新及 batch、同内容、历史开关、外部替换/变更、错 ACL/跨卷、失败注入/重启和未知提交，保原旧文件/待处理证据；保真实独立读回，严禁用打印或纯模型测试冒称真实磁盘验收。用同一共享 state.db/既有 journal，不再建随机旁路DB。
4. 遵守同级授权：每一可编译小步直接 main `[skip ci]` 正常提交推送；记录具体 commit、实际 test exit、耗时、通过/失败及剩余范围。若暂时只有安全限定平台，标 PARTIAL，未资格的其余路径 HOLD。禁止实际用户文件、真实供应商账户及无授权生产操作。
**17:19 独立实际旧行为复现（修复前历史基线；`17fcd72f`）**：Windows NTFS 自有临时 `Workspace::apply_fresh_client_download`，旧、新各 512 MiB，完整 BLAKE3 校验。原旧 inode 与 rollback 相同，另有独立旧 history inode，两者 hardlink count 均1；new stage/visible 同 inode。三份不同 inode 的实际逻辑 payload 总长 1,610,612,736 B；不声称物理块占用计数或真实供应商/Unix验收。实际 build 141s / test 21.80s / natural exit0 / 1/1，TEMP0。测试仅用于复现旧错误，生产修复后已将断言改成合理的单旧 inode + 单新 inode，不把“旧 copy 必须出现”的诊断断言永久加入测试套件。

- 隔离复现补丁：[OUT20-NATIVE-CLIENT-COPY-WITNESS.zip](OUT20-NATIVE-CLIENT-COPY-WITNESS.zip) 内的 `out20-copy-witness-test-only.diff`（3729 B，SHA256 `2BE480F524C037B66B737DFBE8B34C293FB99040C0B2C1FAD3AB461ED947D2B5`，对基准 `52873d8a` 独立副本 `git apply -p2 --check --whitespace=error` 再 apply）。
- 同一证据包内 `out20-copy-witness-receipt.json`：确切测试命令、selector、实际退出、合成内容 BLAKE3、原始/回滚/历史/最终 native IDs、binary 与 log digest。不要运行真实用户工作区。

### OUT-20 完成记录
- ID / status / date / 开发者（可选）：`OUT-20` / `PARTIAL` / `2027-01-02` / Antigravity Gemini（Helium 提交与账本席）
- main 提交 SHA（多段可列）：`0324d04e` — `feat(client): retire old history using single original inode via shared ReplacementJournal (OUT-20) [skip ci]`
- 实际工作环境 / 平台 / 供应商资格（fixture 或隔离真实账号）：`Windows x64` NTFS（Windows PowerShell 5.1）；隔离真实 owned NTFS 512 MiB ordinary 与 batch fixture（无真实 Linux/macOS 运行时）
- 涉及文件（精确 3 个文件）：
  - `crates/base/src/history_id.rs`
  - `crates/base/src/model.rs`（`native_client_replacement` 复用 `state.db` 共享 `ReplacementJournal`；零改动 `native_replacement.rs` / `native_replacement_journal.rs`，保留 `OUT-01B`）
  - `crates/server/src/client_transfers.rs`（ordinary + batch `Plan::ReceiveNativeReplace` + 5 项真实 NTFS 测试）
- 运行过的确切命令、自然退出码、实际测试数量与通过数（`target/seat27-out20`，`-j 128`）：
  - `tests/transfer-io-policy.ps1` → exit `0`
  - `rustfmt --edition 2021 --emit stdout`（上述 3 个文件）→ exit `0,0,0`
  - `cargo test -j 128 --locked --target-dir target/seat27-out20 -p cloudsync-base --lib -- independent_history_tests native_replacement` → exit `0`（`12 passed; 0 failed`）
  - `cargo test -j 128 --locked --target-dir target/seat27-out20 --lib -- out20_ server_replacement server_single_stage actual_same_native_stamp_mmap_no_body_commit_never_dispatches --nocapture` → exit `0`（`13 passed; 0 failed`，`87.36s`）
- 关键数据安全、性能、可用性证据（真实 512 MiB inode / BLAKE3 / census）：
  - Ordinary（`512 MiB` old + `512 MiB` new）：`old_active_inode == archived_history_inode`（`f850a56450a529f8:b29f4000000009000000000000000000`），`received_stage_inode == new_active_inode`（`f850a56450a529f8:86ae400000000f000000000000000000`），精确 2 个文件（`unmanaged_bytes=0`，`staging_bytes=0`）。
  - Batch（`512 MiB` + `4 MiB`）：精确 4 个文件（2 active + 2 archived），`unmanaged_bytes=0`，`staging_bytes=0`。
- 尚未覆盖、失败的真实情况及后续变更：`HOLD` — Unix（Linux/macOS）shared-UID 退休路径仍保持 `HOLD`（`NoAtomicTargetIdentityCas`，无复制 fallback），待真实 Linux/macOS 运行时验收。

### OUT-11 补充实际资格（2027-01-02，仍 PARTIAL）
- 官方 Go Restic 0.20.0 Windows x64：官方 SHA256SUMS 中 ZIP SHA256 `BBA9061C3DCE081701AB353EC8CB73A78BE73B71A538AAD560F2D1067602B7FE`，实际重核一致；此前 GPG GOODSIG/VALIDSIG fingerprint `CF8F18F2844575973F79D4E191A6868BD3F7A907`（未信任签名链），从该 ZIP 新解出的 PE SHA `2683EB2B061F11568B9132AC0242F183BA4B3A0ED7630F1186A57E889C82A0E2`。CS 实际 D1 product CLI PE `C17AB2C8F2FC44B6BB1F9DF5137B664DE2AD896C1D076CAEF676E2C7F26EA8CB`，旧 proof/restic.rs 模块与当前一致，不宣称最新完整产品重编。
- Windows x64 本地 owned Go repo A/B/C `init --repository-version 2`、`backup` 自然 exit 0；CS legacy `prove-format` exit 0、stdout `restic_sha256`。初次 A/B census 异常及 B/C pre-proof baseline locks 目录时间戳变化保留：fresh C 在任何 proof 前观察到仅 locks timestamp 变动；待连续两次完整 census 相同才运行 proof，立即后和延迟复核 delta 均 0，locks mtime `639344792105200640` 不变。stable before/after/after2 SHA 同为 `D8C1223955774E65B218B6FEB59BA054CC83357EDB276A1127A75C2987A7D025`。不冒称首次均无差异。
- CS Go 备份 `snapshots`、`check --read-data`、`tree`、`export` 全 exit 0，导出 256B SHA 与原始相等；CS 标准 `init` → Go backup/check → CS check 全 exit 0。先前实际 official interop fixture 1/1（14.63s）已证 CS 写入 payload 后 Go snapshots/check/restore、Go 写入后 CS read/export，private 被 Go 拒且 270 对象不变；不与新 proof 重复计数。
- stable wrong password exit 1、census delta0；missing parent exit1 且未创建；private native BLAKE3 init exit0，legacy proof/官方 Go snapshots 皆 exit1 且稳定前后 delta0。新 integrated `52326689` + test-only D1 fix PE `EC4445E59C6ACF1665606C41F63FBF5F1A66CD204F6BFE075B6D664D1BF7306B` 实际 `restic::format_proof_tests::` 3/3 PASS、natural0、12.78s、TEMP0（log SHA `1B25F6B6901314CABC948203A6395C8D20B3241AFA1C883B4F0DF3181451F72D`），含实际独立旧挂载注册不同 ID 拒绝/原 A 成功迁移与重开及真实持有 operation lock 的 proof。
- **HOLD**：`windows/main.cpp` 约 10868–10880 实际 final callback `run_agent(... prove-format)` + 伴随程序身份与精确 stdout 认证 + 配置字段写回，现有 synthetic wizard-only fixture 未跑完整旧注册 GUI 最终回调。需独立真实 Go A/B + durable 旧 owner，验证同地址/密码不同 ID 拒绝、恢复 A 成功、拒绝时 config/authority/repository 不变；不把新建 GUI 或后台 ID 测试冒称旧 GUI。全部本地 owned fixture，无真实用户数据/账户。完整复现记录 SHA256 `EDC521984BF4A0E5B5556CAA9C6E98EE14003B523A9B00660C59DFA6FEF2060E`。

## 19:16 慢任务追加及发包索引（2027-01-02）

详见 [慢任务分发包](COLLABORATOR-SLOW-WORK-PACKAGES-20270102-1916-ZH.md)。既有工作包对应上表唯一状态；同级协作者有权直接完成真实验收、正常推送主线、修改对应行并标记 DONE，不需 Dot 二次审批。以下仅新增真正独立范围。

| ID | 优先级 | 完整交付目标 | 状态 | 完成提交 / 验收证据 |
|---|---|---|---|---|
| OUT-21 | P0 | Serve 远端 S3 转换单程上传与公共 multipart 持久权威 | PARTIAL | `37be6010` 旧 W29 基线 1/1 + `e4b56f2a`（Seat A 合并 `78783a0f`：`state.db` `multipart_authority` v1 **5/5** + Native S3 强 ETag/412/`Unknown`/`If-Match` 读回 + `serve::parts` 启动保护 **12/12**；独立 512 MiB 不可压缩 65 段与可压缩 1 段混合 `crypt+zstd` 单程 MPU 均 `0` 个 `>1 MiB` 临时文件 + 官方 `rclone v1.76.1 serve s3` 资格通过；真实第三方 S3 与独立 Moto 仍 `HOLD`） |
| OUT-22 | P0 | Serve 非 S3 远端及公共 split/pack 路径去除额外全文件暂存 | PARTIAL | 公共 Direct Zstd Split V2 明确资格子范围已验：`0eb7b850` / `482c4270` / `30eccdc1` / `2c564c16` + `825df687`（Seat B 合并 `0e7cf5bb`：共享 `ProviderUploadCapabilities` `5/5` + `store_upload_capabilities` `1/1` + 已知长度 WebDAV 单程加密与 `serve_webdav_move_v1` 持久回执 **512 MiB `extra_temp_copies=0`** + Split V4 Zstd 无下游 part 文件 **512 MiB `parts=17, extra_part_files=0`** + 合并后 `serve::stream`+`preprocess` **30/30**，7 ignored）+ `3ceee5dd`（Seat K 合并 `3fe06f34`：移除非原生 COPY `NamedTempFile` 全量回退，改为条件流式传输与 `RemoteCopyUnqualified` `HOLD`，512 MiB loopback S3 `client_tmp_files=0, client_tmp_bytes=0`，合并 `b3075dcc` 后 `serve::backend::` **13/13**、`storage_capability` **5/5**）+ `5773cc49`（Seat I 合并 `d00728b3`：Windows 已登记 VFS 原始已有文件 `O_TRUNC` 同 inode 替换子范围 DONE，清除长 `share_mode(0)` 扫描锁，真实 512+512 MiB Rust+Go `TestOwnedMountBridgeRawReplaceReal` PASS；合并 `b3075dcc` 后 `native_replacement` **11/11**、`local_ingress` **18/18**、`vfs_mount` **65/65**、Go `mount-helper` PASS；真实第三方远端账户、WebDAV 未知长度压缩、FTP/SFTP 条件发布、非 raw/非 `O_TRUNC` VFS 写及 Unix VFS 仍 `HOLD`） |
| OUT-23 | P1 | Linux mini monitor 挂载生命周期、按需水合停机保护和真实隔离原型 | PARTIAL | `9ae8739d`（Windows x64 合成状态机与协议原型 `linux_mount_monitor` 10/10 + `platform::tests` 2/2 + `rustfmt` 通过；零 Windows 热路径开销；真实 Linux 内核 `fanotify` UAPI / mount namespace 实测待对应主机 `HOLD`） |
| OUT-24 | P0 | 跨驱动尚未闭合的全文件复制及重复摘要真实审计与共享修正 | PARTIAL | 慢任务 H 第二部分；不重复已实测修复或在途 P0 源码，逐条生产路径+实际512证据。 已闭合部分本地范围：`c43e5074` Serve strict 默认单程压缩 SDK4/4、当前 Serve crate 5/5（真实512 MiB 单 inode；保留旧3个实际失败并纠正解码）；`b6868fc0` 本地仅压缩路径6/6，含真实 512 MiB 压缩及 raw fallback 单 inode，各约15秒。仅 >256 MiB 合法 single-object 及现有明确本地资格，小文件 pair、其他 remote/组合仍 HOLD；不关闭 OUT-21/22 或 OUT-24 全范围。 `2c564c16` raw Legacy Windows Local VFS 实际3/3（既有512 MiB 目标 body 未轮询且原 inode/ACL/B3 保持；fresh 单接收/最终 inode；alias/race、4类磁盘故障、真实重启），仅 absent target 合格，existing overwrite HOLD，非真实 mount/Unix/remote。独立 `0ec6285c` WPS saved-seed 本地6/6（身份/投影/单目标 admission、no-clobber、私有 archive、foreign拒绝）；upload 前置 gate 明确 HOLD，旧 archive copy 非 no-copy 证明。 Seat H `35aa0b80`（合并 `8cd33a37`，语义保留 `origin/main` 的 `close()`+`NotFound` 校验）修复 `streaming_object.rs` 解码多层中间临时文件/sidecar 重复哈希与 `transform_streaming_large.rs` 回退双倍峰值；复验 `wps365-sdk transform::` 61/61、`streaming_object` 3/3、512 MiB census `live_files=1, reads=1`。 Seat J `8fd864bd`（合并 `0a6e220e`，PARTIAL）移除双向远端归档 Unix Local/SFTP 全文件复制回退并显式 `HOLD`，512 MiB NTFS `same_inode=true, peak_work_large_files=0`（`38.91s`），合并 `b3075dcc` 后 `remote_archive_` **2/2**。 Seat L `27dc8b2c`（合并 `58a74c37`，saved-seed 子范围 DONE）消除 WPS saved-seed 上传 `snapshot_local`/`.revision` 复制与无用 SHA-1，合并 `b3075dcc` 后 `saved_seed` **12/12**（原全量 `cloudsync-wps --lib` 146/146）。 Seat K `3ceee5dd`（合并 `3fe06f34`，PARTIAL）消除非原生远程 COPY `NamedTempFile` 全量暂存，512 MiB S3 `client_tmp_files=0, client_tmp_bytes=0`，合并 `b3075dcc` 后 `serve::backend::` **13/13**、`storage_capability` **5/5**。 Seat I `5773cc49`（合并 `d00728b3`，Windows 已登记 VFS raw `O_TRUNC` 子范围 DONE）清除长 `share_mode(0)` 扫描锁并实现同 inode 替换，512+512 MiB Rust+Go `TestOwnedMountBridgeRawReplaceReal` PASS（`19.19s`，1,898 RO opens / 0 failures，`max_stage_inodes=1`），合并 `b3075dcc` 后 `native_replacement` **11/11**、`local_ingress` **18/18**、`vfs_mount` **65/65**、Go `mount-helper` PASS。 独立 `0b0015b5` SDK 512 MiB encode raw fallback 回退资格1/1（18.81s，独立witness SHA954527C1B9D773157C31F4B3051DD306F99BA38783FC272E5CA1D1BBE554B7E3）：1618 metadata samples，两个不同wire stage顺次、观测明确零stage间隙，peak 1 file/536870912B，无同时stage或残留；源唯一native ID/长度/mtime一致，fixture最终B3通过。仅此encode fallback双阶段顺次范围，不等于zero-temp、通用单源读或真实供应商，不替代Seat H独立decode512资格。 `d3cfdf1a` SDK fail-closed cleanup 3 个 test-only 负例独立真实3/3（receipt SHA8FBB66F7E6BF55C41C879D7884ED81EEBF50D3D065A63ACD286CB6A20E8DDC65）：真实 Windows sharing error32、post-close foreign sentinel 保留、synthetic PermissionDenied；每例单 pass 8MiB、initial rewind=1、payload name=1、禁止 raw 再分配，隔离TEMP归零。生产 NotFound guard 不变；仅故障决策证据，不等价新全 inode/512 资格或其它上传路径。 `8ab27061` Managed 首次 typed repository read 失败分类、移除错误后 diagnostic replay 实际3/3（-j128 build 395.16s0；坏对象 fresh/replacement 32.90s0；512 MiB 253.71s0；baseline26.70s0，alias_available=false）：真实512相位 read attempts 0/1/1、successful wire0/0/537002304（成功计数不是零实际I/O），健康 sibling 最终536870912B/B3 fe0674a669f1d955bb529f05b29040b23a8d502f215597f7f9370dc6cc4365c5；late replacement读取1次、旧native ID/B3保全。只闭合首次内容读取错误来源判定/去诊断重放，独立最终stage/readback仍保留。旧c24跨pass坏新版 partial65536+Planned 在后续 ordinary/preview回退conflict 的真实FAIL仍HOLD（R2另在实测），不代表整个同步/最新图/真实供应商已闭合。 `6d7f07ca` 重复坏对象ordinary/preview production CLI真实2/2（20 subprocess exact expected，坏fresh/newer1/newer2自然1，健康兄弟及原nativeID/B3/ACL保全，修复自然0且同旧ID单历史）；`7fdb1f00` test-only nonzero实际1/1 21.57s，三遍实际partial131072/262145B、失败candidate尝试1/阶段观察1、ordinary source1、preview独立合法I/O不合并计数，修复exact旧native history ID。仅已知live未发布失败清理、避免重复诊断及恢复的这个Managed范围；旧c24真实FAIL与初轮harness误判FAIL保留，未知重启/外部改写HOLD，不代表全部无复制或其他驱动合格。详见CI-D补包。 |

### OUT-23 完成记录（2027-01-02，PARTIAL）
- ID / status / date / 开发者：`OUT-23` / `PARTIAL` / `2027-01-02` / Antigravity Gemini（Seat D Neon，主线合入 `6f149520`）
- main 提交 SHA：`9ae8739d4a80347c20a0a6dfdbe002adb1bd559b`（`9ae8739d`）— `feat(base): add Linux mini monitor mount lifecycle & fail-closed placeholder prototype (OUT-23) [skip ci]`
- 新增/修改文件：`crates/base/src/lib.rs`、`crates/base/src/linux_mount_monitor.rs`、`crates/base/src/linux_mount_monitor_linux.rs`（`platform.rs` 未改动，零 Windows 热路径开销、无 `dyn` vtable 分派、零新增依赖）。
- 实际工作环境 / 平台：Windows x64（无 Linux 主机或交叉编译工具链，仅合成状态机/协议验证）。
- 合并后复验命令与自然退出码：
  - `cargo test -p cloudsync-base --lib linux_mount_monitor --target-dir D:\Users\azusa\Documents\CloudSync\target\slow-d-out23 -j 64` → exit `0`（10 passed; 0 failed; 0 ignored）
  - `cargo test -p cloudsync-base --lib platform::tests --target-dir D:\Users\azusa\Documents\CloudSync\target\slow-d-out23 -j 64` → exit `0`（2 passed; 0 failed; 0 ignored）
  - `rustfmt --check crates/base/src/linux_mount_monitor.rs crates/base/src/linux_mount_monitor_linux.rs` → exit `0`
- 关键实现与安全证据：持久 `WorkspaceRegistration` 与 `ActiveMountBinding` 分离；三类独立事件组（挂载拓扑 / 普通 FID 变更 / 按需水合权限），拒绝非法标志组合；运行时 UAPI 探测区分 `FAN_PRE_ACCESS`（v6.14）与 `FAN_REPORT_MNT`/`FAN_MARK_MNTNS`（v6.15）并支持 `/proc/self/mounts` + `/proc/self/mountinfo`（含八进制转义、bind/overlay）回退，不按 `uname` 猜测；卸载仅暂停不传播删除；重挂核对 `mntns`/`fsid`/`fs_type`/`root_ino`/`root_subpath`，错身份拒绝；队列溢出/断连/停机/超时对未水合占位 fail-closed（不阻断已水合普通文件）；零持久挂载点目录 FD（`EBUSY` 对照覆盖）。
- 尚未覆盖 / HOLD：真实 Linux 内核 `fanotify_init`/`fanotify_mark` UAPI 探测、mount namespace attach/detach、真实 `umount` 与持 FD `EBUSY` 对照及 FS FID/pre-content 实测需在授权隔离 Linux 主机执行。

### Seat G 隔离 Windows 复验与缺口矩阵（2027-01-02，基线 `951fe26c`）
- 执行者：Antigravity Gemini（Seat G Helium，纯验证无源码改动，`--target-dir target/slow-g-win-qual -j 32`，未安装安装包、未修改 `HKLM`/`HKCU`、未读取真实凭据或 `D:\WPS`/`F:\`）。
- 已通过项：
  - `OUT-02`：`tests/windows-machine-installer-smoke.ps1 -SelfTest` → exit `0`（95 checks，`6.30s`）；`tests/windows-installer-repair-evidence-hold.ps1` → exit `0`（204 assertions，`16.81s`）；`tests/windows-theme-colors.ps1 -IncludeDeferred` → exit `0`（`8.08s`）；父工作区短路径复跑 `tests/windows-installer-shell-features.ps1` → exit `0`（42 assertions，规避隔离工作树 265 字符 `MAX_PATH` `LNK1104`）。
  - `OUT-09`：`cargo test --lib --features webdav-http3`（`direct_initial_route_activation` / `real_registered_direct_activation_failure` / `direct_s3_processor_route::`）→ exit `0`（48 passed; 0 failed; 0 ignored）。
  - `OUT-11`：`restic::format_proof_tests::` → exit `0`（3 passed; 1 ignored：`actual_gui_registered_legacy_final_callback`）；`processor_family_gate` → exit `0`（9 passed）；`backup_profile` → exit `0`（1 passed）。
  - `OUT-20`：`independent_history_tests` → exit `0`（5 passed）；`out20_`（含双 **512 MiB** `out20_ordinary_update_512mib_single_inode_zero_copy_and_full_census` 与 `out20_batch_transfer_window_512mib_single_inode_zero_copy_census`）→ exit `0`（5 passed）；`server_replacement` → exit `0`（3 passed）；`native_replacement` → exit `0`（9 passed; 1 ignored：`native_target_parent_reserve_bind_seal_512mib_same_stage_and_old_inode`）。
  - 汇总：根 `cloudsync --lib` **69 passed; 0 failed; 1 ignored**（`102.77s`），`cloudsync-base` **14 passed; 0 failed; 1 ignored**。
- 缺口矩阵（均需授权隔离测试 VM / 非管理员交互 SID，保持 `HOLD`）：
  - `OUT-02`：真实机器非管理员启动、UAC 确认/拒绝、TaskDialog shield UI、真实交互修复/更新/卸载与注册表/ACL 日志验证。
  - `OUT-09`：真实 WinUI 3 + 在线 owner 后端联合 E2E（及独立 CMake C++ 目标 `CloudSyncR27WorkspaceOptionsTest`）。
  - `OUT-11`：`cbefb5db` `actual_gui_registered_legacy_final_callback`（依赖 `CLOUDSYNC_TEST_DISPOSABLE_SID` 与本机未安装的独立签名 `restic.exe` v0.20.0）。
  - `OUT-20`：真实隔离 Cloud Files 同步根下的 pinned CF 原生替换 E2E（预固定、共享读冲突延期、卸载/重固定、崩溃重启、512+512 MiB）。

### Seat C Unix 原生事务加固与一键验证脚本（2027-01-02，PARTIAL）
- ID / status / date / 开发者：`OUT-01A/B`、`OUT-12`、`OUT-18`、`OUT-20 Unix` / `PARTIAL` / `2027-01-02` / Antigravity Gemini（Seat C Neon）
- 提交 SHA：`4a6042e7c837621fb21169bba47825fa8340ab67`（`4a6042e7`，主线合入 `2ef82d45`）— 另补齐 `origin/main` 拆分遗留的 `crates/server/Cargo.toml` dev-dependency `reqwest` `blocking` feature，并更新 `scripts/verify-unix-native.sh` 为 split crates 选择器（`-p cloudsync-engine`/`cloudsync-server`/`cloudsync-restic`）。
- 关键加固（全部 `#[cfg(unix)]` / `#[cfg(any(target_os = "linux", target_os = "macos"))]`，零 Windows 开销）：
  - `crates/base/src/model.rs`：`recover_unix_in_place_retirement` 三处崩溃恢复分支补齐 `sync_all()`；`internal_marker` 与 `instance.lock` 补齐 `O_NOFOLLOW | O_CLOEXEC`。
  - `sdk/workspace-state/src/lib.rs`：Linux/macOS `publish_new` 改用原子单硬链接 `renameat2(RENAME_NOREPLACE)` / `renamex_np(RENAME_EXCL)`，消除 `persist_noclobber` 崩溃留下 `st_nlink == 2` 的隐患；候选打开补齐 `O_NOFOLLOW | O_CLOEXEC`。
  - `crates/server/src/server.rs`：`copy_restore_stage_file` / `SharedIndexLease::open` 补齐 `O_NOFOLLOW | O_CLOEXEC`；`commit_mutation` 直接复用 `held.file.sync_all()` 避免无 `O_NOFOLLOW` 重开。
  - 新增 `scripts/verify-unix-native.sh`（纯 LF，`sh -n` exit `0`）一键覆盖 Linux/macOS 原生验证。
- 合并后复验（Windows x64，`--target-dir target/slow-c-unix`）：
  - `cloudsync-workspace-state --lib` → exit `0`（39 passed; 0 failed; 0 ignored，`2.22s`）
  - `cloudsync-base --lib independent_history_tests` → exit `0`（5 passed; 0 failed; 0 ignored）
  - `cloudsync-server --lib replacement` → exit `0`（4 passed; 0 failed; 0 ignored，`0.85s`）
  - 既有失败记录（未改动）：`server::independent_upload_publish_fault_windows_retain_original_and_refuse_replay` 在 `crates/server/src/server.rs:2511:69` 报 `NotFound`（`fs::metadata(&original)`），待单独排查。
- `HOLD`：真实 Linux / macOS 内核运行与 512 MiB 实测须在对应授权主机执行 `sh scripts/verify-unix-native.sh`。

### Seat H `OUT-10` P6 非 S3 矩阵 & `OUT-24` 无复制/重复摘要审计（2027-01-02，PARTIAL）
- ID / status / date / 开发者：`OUT-10` P6 非 S3、`OUT-24` / `PARTIAL` / `2027-01-02` / Antigravity Gemini（Seat H Neon）
- 提交 SHA：`35aa0b80`（`OUT-24` 共享层三处修复）、`f650a64b`（`OUT-10` Local+WebDAV+FTP loopback 矩阵，主线合入 `8cd33a37`）；另补齐 `origin/main` 拆分遗留的 `crates/formats/Cargo.toml` dev-dep `reqwest` `blocking` feature，并将 `sdk/rust/src/transform_streaming_large.rs` 语义合并为 `if let Some(old_stage) = stage.take()` + `close()` + `NotFound` 确认后再分配 `raw`。
- 合并后复验（Windows x64，`--target-dir target/slow-h-p6-out24`）：
  - `wps365-sdk --lib transform::` → exit `0`（61 passed; 0 failed; 1 ignored，`7.26s`）
  - `cloudsync-formats --lib streaming_object` → exit `0`（3 passed; 0 failed; 1 ignored，`1.40s`）
  - `cargo test --locked --test p6_direct_pack_split_acceptance p6_direct_non_s3_owned_loopback_matrix_local_webdav_ftp` → exit `0`（1 passed; 0 failed，`3.22s`，`local=PASS webdav=PASS ftp=PASS(port=60996,cmds=374) sftp=HOLD(no_in_process_ssh_server_crate)`）
  - 独立 512 MiB census（Seat H，`35aa0b80`）：`streaming_object_decode_512m_census_zero_intermediate_copies_and_exact_digests` → exit `0`（`147.37s`，Raw/Crypt fallback 与 direct 均 `live_files=1, reads=1, blake3=da387339...`）。
- `HOLD`：SFTP P6 缺乏进程内 SSH/SFTP 服务端 dev-dep（`russh`/`russh-sftp`），未触碰主机 `sshd` 或真实 `USERNAME`；剩余 `OUT-24` 条目（`serve/backend.rs:308`、`direct_bidirectional.rs:1747/1772`、`wps` `snapshot_local`）由 Seats J/K/L 独立推进。

### Seat M `OUT-09` & Fluent 主题 C++20 独立资格（2027-01-02，基线 `5f7c33fa`）
- 执行者：Antigravity Gemini（Seat M Helium，纯验证无源码改动，VS 18 x64 `cl.exe` `/std:c++20 /EHsc /utf-8 /W4 /WX /UNDEBUG /arch:AVX2 /O2`）。
- 已通过（4/4）：`CloudSyncR27WorkspaceOptionsTest`（`0.04s`）、`CloudSyncDualCapacityViewTest`（`0.03s`）、`CloudSyncCloudDriveConfigTest`（453/453，`0.12s`）、`CloudSyncOdGdUiUxAuditTest`（`0.15s`）全 exit `0`。
- 检出 1 处静态误报：`tests/windows-theme-colors.ps1 -IncludeDeferred` 命中 `windows/theme_brush_real_ui_fixture.h:77`（`->Windows::UI::Color{` lambda 返回类型触发 `\bColor\s*\{` 正则），其余文件 0 违规。
- `HOLD`：完整 WinUI `--smoke-theme-brushes-only` 运行与真实桌面 Light/Dark 像素截图待授权交互式桌面会话。

### Seat F `OUT-06/16` 6,000 项冷首屏加速与 detached 回收站组 owner 路由（2027-01-02，PARTIAL）
- ID / status / date / 开发者：`OUT-06/16` / `PARTIAL` / `2027-01-02` / Antigravity Gemini（Seat F Neon）
- 提交 SHA：`8fdfd7ebe92cd47525962fa819a47e496d3d493d`（`8fdfd7eb`，主线语义合并 **`2ee648b7`**，适配 `crates/engine` 与 `crates/direct`）。
- 关键改动：
  - `sdk/transfer-io/src/source.rs`：新增 `ordinary_identity_and_generation_handle` 单次句柄同时返回 `(native_id, generation_digest, logical_len)`。
  - `crates/engine/src/remote_history_transport/local.rs` & `local_browse_read.rs`：引入 64 KiB 对齐 `BatchDirIter`（`GetFileInformationByHandleEx`）与父句柄相对 `NtCreateFile`，消除每文件 ~25+ 冗余系统调用；新增 `DetachedLocalRecycleRead` / `CompletedLocalRecycleRead`；完整保留双遍原生校验（`12,000` leaves）。
  - `crates/engine/src/owner_browse_recycle_status.rs`、`owner_control_ipc.rs`、`crates/direct/src/direct_management_dispatch.rs`、`direct.rs`：接入 `DetachedRecycleBrowsePlan`、`qualify_recycle_with_groups`（`managed`/`native` 严格匹配）与 `service_with_recycle`。
- 5 次真实 NTFS 6,000 项基准（Seat F `8fdfd7eb`，Debug）：
  - 同步冷首屏 p50/p95：`35,920–40,843 ms` → **`3,421.2 / 3,545.2 ms`**（**10.5×–11.9×**）。
  - 异步 detached 冷首屏 p50/p95：**`3,188.5 / 3,272.4 ms`**（**11.3×–12.9×**）；300 项冷首屏 **`222.1 ms`**。
  - 缓存第 2..188 页总计 p50：`337.5 ms`（同步）/ `321.7 ms`（异步），0 次 NTFS leaf 访问；显式刷新 p50 **`3,303.7 ms`**；active cancel（epoch 20→21）保留兄弟回收站缓存与 `workspace_generation`。
- 合并后复验（`--locked --target-dir target/slow-f-out06-16 -j 64`）：`cloudsync-transfer-io` **48/48**、`owner_browse_recycle_status` **2/2**、`owner_control_ipc::tests` **11/11**、`remote_history_transport::local` **21/21**（3 ignored）、`cloudsync-direct --lib --no-run` exit `0`。
- `HOLD`：真实交互式 Release WinUI 桌面截图及非 Local 远端供应商账户资格。

### Seat A `OUT-21` Serve/S3 单程 MPU 与 `state.db` 持久权威（2027-01-02，PARTIAL）
- 提交 SHA：`e4b56f2a`（主线语义合并 **`78783a0f`**，保留 `origin/main` Local crypt/compression-only 路径）。
- 合并后复验（`--locked --target-dir target/slow-a-out21 -j 64`）：`cloudsync-workspace-state` `multipart_authority` **5/5**（`0.90s`）；`cloudsync-serve` `serve::native::` + `serve::parts::` + `out21_s3_single_pass_mpu_known_unknown_412_unknown_orphan_and_startup_sweep` **12/12**（`4.93s`）。
- Seat A 512 MiB / `rclone` 资格（`e4b56f2a`）：不可压缩混合 `crypt+zstd`（`537,002,016` B wire, 65×8 MiB）与可压缩混合（`49,322` B wire, 1 段）均 `0` 个 `>1 MiB` 临时文件、独立解密 BLAKE3 全匹配；官方 `rclone v1.76.1 serve s3` 单程 crypt-only PASS（`144.64s`）。
- `HOLD`：真实第三方 S3 账户与独立 Moto loopback。

### Seat B `OUT-22` 公共上传能力矩阵、WebDAV 单程加密与 Split V4 无下游暂存（2027-01-02，PARTIAL）
- 提交 SHA：`14abcbc9`、`2dd32b27`、`825df687`（主线语义合并 **`0e7cf5bb`**，与 Seat A 共享 `Transfers` 并保留 `CS_COMP_MAGIC` 防护）。
- 合并后复验（`--locked --target-dir target/slow-b-out22 -j 64`）：`cloudsync-base` `storage_capability` **5/5**（`0.01s`）；`cloudsync-store` `store_upload_capabilities_classify_local_and_webdav_honestly` **1/1**（`0.00s`）；`cloudsync-serve` `serve::stream::tests::` + `serve::preprocess::tests::` **30/30**（7 ignored，`121.96s`）。
- Seat B 512 MiB 证据（`825df687`）：WebDAV 加密单程 `extra_temp_copies=0`（`80.49s`、`serve_webdav_move_v1` committed、独立解密 BLAKE3 一致）；Split V4 Zstd `parts=17, extra_part_files=0`（`18.52s`）。
- `HOLD`：真实第三方远端账户、WebDAV 未知长度压缩、FTP/SFTP 条件发布。

### Seat E `OUT-03/04/05/14/15/17` S3 版本化精确 `VersionId` Pack GC 与回收站组合（2027-01-02，PARTIAL）
- 提交 SHA：`276defe1`（主线语义合并 **`3e747f2e`**，移入 `crates/direct/src/s3_qualified_pack_gc.rs` 与 `crates/engine/src/remote_recycle_combo_tests.rs`，新增 `crates/engine/src/wps_contract.rs::require_ordinary_gc_qualified` 保持严格分层）。
- 合并后复验（`--locked --target-dir target/slow-e-pack-gc -j 64`）：`cloudsync-formats` `physical_gc_tests` **4/4**（`0.17s`）；`cloudsync-engine` `remote_history_journal::recycle_flow::` **14/14**（`8.53s`）；`cloudsync-direct` `s3_qualified_pack_gc` **7/7**（`1.42s`）。
- Seat E 512 MiB 无 spool 证据：`logical_bytes=536870912, wire_bytes=536870912, ws_files=1, state_files=4`（`2,337 ms`）。
- `HOLD`：真实第三方 S3/WPS/OD/GD 账户、WPS 普通 DataPack writer/GC、Windows OS 回收站原生 move-only 复用。

### Seat N 拆分后 512 MiB 原生替换、W29 与分层卫生审计（2027-01-02，基线 `5f7c33fa`）
- `tests/transfer-io-policy.ps1` → exit `0`（`8.0s`，`4c9a1ec4` 清零）；`native_target_parent_reserve_bind_seal_512mib_same_stage_and_old_inode` → exit `0`（`14.65s`，同父目录 stage / inode / ACL / journal 全通过）；`w29_s3_exact_5mib_boundary_and_complete_error_preserves_bidir_pending` → exit `0`（`3.47s`）；纯 PowerShell 分层审计 → **16 manifests / 135 依赖边 / 498 源文件 / 0 错误 / 0 孤儿**（exit `0`）。

### Seat J `OUT-24` 双向远端归档去除 Unix Local / SFTP 全文件复制回退（2027-01-02，PARTIAL）
- 提交 SHA：`8fd864bd`（主线合并 **`0a6e220e`**，语义合入 `origin/main` 于 **`b3075dcc`**）。
- 关键改动：`crates/direct/src/direct_bidirectional.rs` 移除 Unix Local 与 SFTP 双向远端归档的全文件复制回退，缺乏原生无复制原子资格时显式 `HOLD` 并保留前驱与持久化 journal。
- 实测与合并后复验（Windows x64，`--locked --target-dir target/slow-j-direct-archive -j 64`）：
  - Seat J 原验证（`8fd864bd`）：`direct_bidirectional` **30/30** + 512 MiB NTFS `same_inode=true, peak_work_large_files=0`（`38.91s`）。
  - 合并 `b3075dcc` 后复验：`cloudsync-direct --lib -- remote_archive_` → exit `0`（**2 passed; 0 failed**，`1.65s`）。
- `HOLD`：Unix Local 与 SFTP 原生无复制远端归档保持 `HOLD`（待对应原生平台/服务端原语资格验证）。

### Seat L `OUT-24` WPS saved-seed 上传消除整源快照、`.revision` 复制与无用 SHA-1（2027-01-02，saved-seed 子范围 DONE）
- 提交 SHA：`27dc8b2c`（主线合并 **`58a74c37`**，语义合入 `origin/main` 于 **`b3075dcc`**）。
- 关键改动：`crates/wps/src/wps/sync.rs` 与 `crates/wps/src/wps/sync/transfers.rs` 消除 saved-seed 上传中的 `snapshot_local` 整源拷贝、`.revision` 物理归档拷贝及无用 SHA-1 计算，改为持有源句柄与仅元数据版本记录。
- 实测与合并后复验（Windows x64，`CLOUDSYNC_USN_ACCESS=off`，`--locked --target-dir target/slow-l-wps-seed -j 64`）：
  - Seat L 原验证（`27dc8b2c`）：`saved_seed` **12/12**、全量 `cloudsync-wps --lib` **146/146**、`wps_transfers_prod_caller` **1/1**。
  - 合并 `b3075dcc` 后复验：`cloudsync-wps --lib -- saved_seed` → exit `0`（**12 passed; 0 failed**，`0.20s`）。
- `HOLD`：非 saved-seed 生产普通 WPS 上传前置 gate 与真实隔离 WPS 账户资格仍保持 `HOLD`。

### Seat K `OUT-22/OUT-24` 非原生远程 COPY 消除 `NamedTempFile` 全量暂存（2027-01-02，PARTIAL）
- 提交 SHA：`3ceee5dd`（主线合并 **`3fe06f34`**，语义合入 `origin/main` 于 **`b3075dcc`**）。
- 关键改动：`crates/serve/src/serve/backend.rs`、`crates/store/` 与 `crates/base/src/storage_capability.rs` 移除非原生远程 COPY 的 `NamedTempFile` 全量本地暂存回退，对 S3/WebDAV 改为条件流式传输，未达资格的跨端/协议组合显式返回 `RemoteCopyUnqualified` `HOLD`。
- 实测与合并后复验（Windows x64，`--locked --target-dir target/slow-k-serve-copy -j 64`）：
  - Seat K 原验证（`3ceee5dd`）：512 MiB loopback S3 `client_tmp_files=0, client_tmp_bytes=0`（`9.90s`），`serve::backend::` **13/13**，`storage_capability` **4/4**（合入 Seat B 后 **5/5**）。
  - 合并 `b3075dcc` 后复验：`cloudsync-serve --lib -- serve::backend:: --test-threads=1` → exit `0`（**13 passed; 0 failed**，`22.60s`）；`cloudsync-base --lib -- storage_capability` → exit `0`（**5 passed; 0 failed**，`0.01s`）。
- `HOLD`：未获条件流式资格的远端 COPY 协议组合（`RemoteCopyUnqualified`）与真实第三方远端账户仍保持 `HOLD`。

### Seat I `OUT-22/OUT-24` Windows 已登记 VFS 原始已有文件 `O_TRUNC` 同 inode 替换（2027-01-02，Windows 已登记 raw `O_TRUNC` 子范围 DONE）
- 提交 SHA：`5773cc49`（主线合并 **`d00728b3`**，语义合入 `origin/main` 于 **`b3075dcc`**，保留 `507ee6c1` Administrators ACL 修复）。
- 关键改动：`crates/base/src/native_replacement.rs` 清除扫描阶段长期 `share_mode(0)` 排他锁（改为 share-all 证据采集 + 仅短原生名称交换期复核），`crates/engine/src/local_ingress*.rs`、`crates/serve/src/vfs_mount/{owned_write,bridge}.rs` 与 `mount-helper/*.go` 实现已登记 Windows Local VFS raw 已有文件 `O_TRUNC` 直接写唯一目标父目录原生候选并同 inode 投影提交。
- 实测与合并后复验（Windows x64，`--locked --target-dir target/slow-i-vfs-raw-replace -j 64`）：
  - Seat I 原验证（`5773cc49`）：`native_replacement` **11/11**、`local_ingress` **18/18**、`cloudsync-serve --lib` **131/131**、Go `mount-helper` PASS、真实 512+512 MiB Rust+Go `TestOwnedMountBridgeRawReplaceReal` PASS（`19.19s`，1,898 RO opens / 0 failures，`max_stage_inodes=1`，0 helper spool）、v1 512 MiB transformed 回归 PASS（`42.26s`）。
  - 合并 `b3075dcc` 后复验：`cloudsync-base --lib -- native_replacement` → exit `0`（**11 passed; 0 failed; 1 ignored**，`2.79s`）；`cloudsync-engine --lib -- local_ingress` → exit `0`（**18 passed; 0 failed**，`5.96s`）；`cloudsync-serve --lib -- vfs_mount` → exit `0`（**65 passed; 0 failed; 4 ignored**，`6.43s`）；`mount-helper` `go test -v ./...` → exit `0`（PASS）；`scripts/check_crate_layers.py` → exit `0`（16 manifests / 502 sources / 0 errors）。
- `HOLD`：非 `O_TRUNC` 局部编辑/append、压缩/加密已有文件替换、`PromoteOriginal` raw 降级替换、未登记 legacy 覆盖、跨卷/非 Windows 平台仍保持 `HOLD`。

### Seat T `RESTORE-P0` 交叉索引（关联 `OUT-12`/`OUT-20`/`OUT-24`，不计入 25 项分母，2027-01-02，PARTIAL）
- **状态**：**PARTIAL（Windows owned NTFS + 真实 USN 已完成 `DONE`；非 USN 卷与 Unix/macOS 保持 `HOLD`）**；详细回执见 [慢任务分发包 RESTORE-P0 节](COLLABORATOR-SLOW-WORK-PACKAGES-20270102-1916-ZH.md#新增独立-restore-p0-工作包native-server-历史恢复覆盖当前文件的无副本事务)。
- **提交 SHA**：主线合并 **`94adf183`**（源 Seat T 提交 `32cecde2`，零冲突合入 `121a7fa1`）；`check_crate_layers.py` 16 manifests / 504 sources / 0 errors。
- **合并后核心实测**：`server_replacement_stage` **3/3**（`1.33s`）、`server_restore_no_copy` **5/5**（`4.26s`）、真实 512 MiB NTFS `server_restore_no_copy_512mib_real_ntfs_census` **1/1**（`85.90s`，`O->archived` 同 inode `b21f4200...`、`N` 同 stage inode `3f962c00...`、`census_512mib_count=3, staging=0`、幂等回放）、`ordinary_server_tagged_restore` (`USN=off`) **2/2**（`0.52s`）、`ordinary_server_fresh_restore`（真实 USN **1/1** `0.60s` + `USN=off` **1/1** `0.19s`）。
- **`HOLD`**：非 USN 卷（无复制回退，显式 HOLD）及 Unix/macOS 原生实测保持 `HOLD`。
