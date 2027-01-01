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
