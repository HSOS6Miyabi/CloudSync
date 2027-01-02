# 存储策略与受管同步维护速查

本篇解释实现中的身份、顺序和失败语义；各后端支持范围、实机回执和 HOLD 仍按相应验收文档，不因有共同接口便宣称全后端已实现或全部通过。

## 1. 预处理策略不是远端格式

- crates/base/src/processor_policy.rs 的 Policy 是**希望未来写入使用的规则**，不是已有对象的实际编码记录，也不是远端读写许可。根 Binding、授权范围和所需密钥独立检查；不得用策略开关变化重新解释已有远端字节。
- checked() 规范化逻辑路径并拒绝相同逻辑路径的重复规则，排序是持久化规范及 policy digest 的一部分。祖先规则总短于子路径；resolution 按广→窄对每个字段独立继承。名称、内容加密、压缩、打包、自托管预览等互相独立；子规则只改变压缩时，不清除祖先的其他字段。规则路径需要完整分隔符边界，data 不匹配 database；单文件规则不能影响同名目录的 compression_level 查询。公共 resolve 仍为文件语义。
- compression_level 查最近显式算法，再按 WriteLevels 读取相应强度；不应把仅改其他字段的更窄规则当作算法覆盖。强度为编码器参数，与算法或内容格式不是一回事；只有显式证明的 level-only 修订可兼容已记录写入修订，禁止推广到算法、名称、密钥/加密、打包和范围变动。新写入才使用新强度，现有对象按实际格式读。
- ManagedWriteRecipe 冻结 verified Binding/revision/digest、有效路径、压缩与内容加密等请求，刻意不赋予普通 external sidecar 两文件的原子提交能力。真实布局、range/manifest 和 committed actor 所有权必须另行验证。压缩→内容加密→分片顺序由实际 wire recipe 所约束；小文件 pack 与大文件 split 是不同机制，不能由开关推断 Explorer 实际 ID5/ID7。
- **按目录强制分块（`DirectoryUploadLimit`）**：上传前按目标父目录查询驱动单文件大小上限（`crates/base/src/storage_capability.rs`，当前所有生产驱动默认返回 `LONG_MAX`）。若某目录返回有限上限且 `file_bytes >= driver_max`，共享中间件自动隐式执行分块前处理器（分块大小取 `min(用户分块大小, driver_max - 4 KiB)`，详见 [P5 大文件分块契约](LARGE-FILE-STREAMING-CHUNK-P5-CONTRACT-ZH.md#5-按目录单文件上限与强制分块契约mandatory-per-directory-forced-chunking) 与 [新增存储后端指南](ADDING_A_STORAGE_BACKEND.md#需求范围与共享实现)）。该机制仅适用于 CloudSync 处理器家族，不接入原生分块的 Restic 家族。
- 公共策略和 SDK 接口兼容要求：保留旧字段/Serde/状态，扩展用明确新增版本或选择，不突改旧对象和默认 session 持久化语义。示例只提到一个驱动的共同功能，先检查所有驱动，抽象通用处理，特有协议差异保留在适配层。

## 2. 受管同步的入场、观测、写入和确认

- managed_local_sync.rs 的 selected_fresh_batch 使用有限的初始鲜项快照，不是普通完整双向同步。active_selection_store / preflight 校验当前选择代次、父目录与已核实的同步端。同代 fresh map、父目录本地 FileID/远端逻辑 ID、peer map 都有意义；不能先过滤不在范围的对象再将缺失误认为需要删/重建。每项完成后才从 fresh 转至已验证 peer，继续前重新核对同一 epoch、generation、全部已选 peers 和父目录。新到项、目录变化、待核对 outbox 或身份漂移需 HOLD，而不是部分场景自动重试。
- 上传先保存候选 outbox，再调用受约束提交；只有确切 commit、目录/版本/源身份和 baseline CAS 全部重新验证后才完成一项并更新统计。若已发生提交但回执/本地状态更新失败，保留 outbox，不盲重放。下载先验证远端对象和解码后 digest/长度，物化前保证目标空且同一父绑定，物化后核对实际 FileID 和内容，再提交 baseline。不能用路径字符串相等代替物理身份。
- report 的 complete_fresh_only 只承诺该有限初始鲜项；ordinary_full_sync_complete 仍 false。批量中断保留已验证终态，不能把前项成功改为未尝试，不能将最后观测失败装成全量成功。普通内容同步和后续预览分别持 scope fence，防止两次之间的选择变动造成越范围读取。

## 3. Direct/S3 的独立物理命名域

- direct_s3_namespace_cas.rs 负责类型化 DataPack/DataSplit/Preview/Raw 命名域和确切 identity/revisions 绑定的不可变 manifest/conditional head；处理器不写普通 files 或其他域，也不擅自回退 Raw。S3 只使用经验证的强 ETag 与条件读写，HTTP 412 属冲突而不是无条件 put；若结果不明，先核现状和原承诺，不盲重复提交。
- direct_processor_catalog_v2.rs 是独立 physical-v2 SQLite catalog；它的本地 WitnessRef 只保存引用，不是授权凭据。物理 journal E 的 issuer witness 必须真实、按相同 journal sequence 连续；SQL durable ACK CAS 和 journal final witness 都存在前，不能宣称完成。两个持久化域之间没有单一原子事务，跨域中断的处理是精确检查/HOLD，而非自动重建或对旧 v1 做静默迁移。
- 维护者若新增共享字段或事务边界，优先加到已有共同模型/协议层，再补各驱动适配与真实测试；依次验证身份变化、旧对象重新打开、无变化同步、冲突/重试、拒绝路径、真实最终回执。不要仅根据单一内存 mock 或 HTTP 成功宣称向用户显示的状态正确。

### Data Pack 的中断恢复与容量

- 每次处理开始时先处理上次中断的发布。依据只有远端 head 和本地日志：head 就是本次提交，则补写本地基线并直接登记文件，不再上传；head 已离开原前驱，条件写入不可能再生效，则结束日志并采用当前修订号；没有 head 发送标记，说明请求从未发出或已被明确拒绝，结束日志并在下次处理时重新上传。其余情况（标记存在且 head 未变）仍为 HOLD，之后每次处理都会重新读取 head，提示中写明原因和服务器的回答。
- 明确拒绝：无法建立连接、HTTP 4xx（408 和 499 除外，代理可能在不知道结果时返回它们）。此时撤销标记。结果不明：HTTP 5xx、超时、发送后连接中断。此时保留标记，不重发。
- 大文件分块使用同样的标记。日志中的 `marks_head_request` 表示该版本会写标记；旧版本的日志没有此字段，缺少标记不能证明请求未发出，因此保持 HOLD。
- 大文件上传失败而 head 确定未变时，只有该文件等待下次处理，小文件继续上传，处理结束时仍报告错误。同一次处理不再尝试其他大文件，因为每次尝试都会重新上传全部分块。失败的尝试留下的分块不会自动清理。
- 源文件在上传期间被改动时，发布在发送 head 之前停止，并撤销发送标记。保留标记会被误认为结果不明的提交，使之后的上传全部停止。
- 新代次的 manifest 和 head 只列出仍有记录的包。旧代次、旧 manifest 和旧包对象都不删除，历史读取不受影响。
- head 上限 64 KiB。超过 44 KiB 时，下次发布前先把同一目录的小包合并，直到低于 34 KiB。合并只搬移已存字节，不重新编码，也不改变逻辑修订号，而且会增加远端占用，所以只为腾出容量。策略在 `crates/formats/src/pack_maintenance.rs`。
- 同一目录内合并仍不够时（目录太多），同一上级目录下不超过 1 MiB 的小目录共用一个包。`eb91082` 版本可以读取和更新这种包。上级目录各不相同的大量小目录仍会达到上限并保持 HOLD。
- 一个代次最多包含 8 个目录、64 MiB。除上述合并外，一个包只含一个目录。
- 本地已删除的文件只在启用 `delete_remote` 时从新代次移除，远端对象和旧代次都保留。整次处理须已完成、没有延后的文件、工作区至少还有一个文件，且路径未被规则排除、也不是刚改过规则。发送 head 前会再次确认文件仍然缺失。桌面监控运行时，只有实时看到的删除或用户确认的删除才会生效，其余进入缺失项目清单，可以恢复。
- 没有桌面监控时不限制数量。因此升级后的第一次处理会让多年来已删除的所有文件同时离开当前代次；日志记录数量和前 10 个名称。移除失败不影响本次已完成的上传，下一次处理会重试。
- 重命名先上传新名称，成功后才移除旧名称；新名称尚未上传（例如目录中只有一个文件）时保留旧名称。移除不写 tombstone，因为记录 ID 由路径算出，tombstone 会使同一路径以后无法上传。
- 旧包目前只能查看，不能删除：`cloudsync direct-s3-route --root … --state … --storage … prune` 列出只被旧代次使用的包。`--apply` 一律被拒绝，因为还无法证明历史版本和回收站不再需要这些包；因此远端占用会一直增长。目的地已在包内保存历史或回收站时，报告也会拒绝。以下关于删除的规则在重新开放后适用。报告中 `lost_files` 是清理后再也无法恢复的文件数（主要是已删除的文件），`lost_versions` 是仍存在的文件的旧版本数。清单中只有记录 ID，没有文件名。
- 始终保留：当前代次、被取代不足 `--keep-days`（默认 30）天的代次、本地目录仍在读取的代次，以及不足该天数的包。清单文件和 head 从不删除。有未决上传、需保留的清单无法通过认证、代次或所需的包不在列表中时，拒绝执行。删除前逐个核对键、长度和 ETag；存储桶有版本时只删除该确切版本。
- 存在无法读取的旧清单时，只能报告，不能删除，因为无法说明会丢失哪些文件。删除时以本机时间和存储时间（刚写入的目标锁的修改时间）中较早者为准；取不到存储时间或两者相差超过 1 小时则拒绝。只报告时使用本机时钟。
- 只参考本机目录。仅被其他设备的本地目录引用的旧版本也会被删除，那台设备将无法再读取；`--exclusive` 不能发现这种情况。
- 没有版本的存储桶使用 `If-Match` 条件删除。若服务商忽略该条件，核对与删除之间仍有极短间隔，由目标锁保证此时没有其他写入者。
- 分块文件有各自的 head，格式没有删除标记，因此只保留。head 必须至少列出一个包，所以最后一个已合包的文件也保留。

## 4. 本次窄重构和验收入口

共享 Rule::applies_to 统一原来的两处路径匹配；reverse algorithm resolution 与 forward field application 保持原执行顺序及范围。新增 shared_rule_applicability_respects_path_boundaries_and_file_kind 测试；本地源精确提取 helper 和原/新匹配表达式独立对比 2/2 Rust 单测通过（非完整 CloudSync crate 验收）。完整 crate 与集成回归由维护者基于当前共同工作树执行，不能以此替代。相关文档：MANAGED-ACTIVE-SELECTION-ENTRY-CONTRACT.md、DIRECT-PACK-SPLIT-P6-ACCEPTANCE-20261228-ZH.md、DIRECT-S3-QUALIFIED-RECOVERY-DESIGN-HOLD.md、PACKED-DATA-STREAMING-V4-FIRST-ACCEPTANCE-20261228-ZH.md。代码或支持边界变化时更新本文和 AGENTS.md 的简短索引，详细实机证据留各具体验收文档。

## 5. `v14-fix9` 自描述压缩封装与跨端透明识别（已获用户批准的兼容破坏性变更）

- **单对象压缩封装 `CSCOMP\0\x01`**：`sdk/rust/src/transform_entropy.rs` 为单对象透明压缩引入 24 字节自描述头部（魔数 `CSCOMP\0\x01` + codec/flags/预留字段）。**兼容破坏说明**：该封装变更与外部直接上传的裸 gzip/zstd 对象不互通（已获用户批准）；解码端仍向下兼容读取旧版裸 gzip/zstd 对象。
- **纯加密保持 rclone 兼容**：仅启用 `crypt`（无压缩）的对象不添加 `CSCOMP\0\x01` 头部，保持与 rclone 100% 互通；`compress + crypt` 组合时，`CSCOMP\0\x01` 位于加密载荷内部（先压缩后加密）。
- **高熵黑名单与三层自适应压缩门禁**：内置 253 个常见高熵/已压缩扩展名黑名单（`windows/incompressible_extensions.h` 与 `sdk/rust/src/transform_entropy.rs` 同步；Shell 右键菜单通过零 I/O `constexpr` 二分查找直接置灰）。写入时依次执行：1) 扩展名黑名单或 `< 128 B` 直接跳过压缩；2) `<= 64 KiB` IOCP 采样香农熵 `> 7.5 bits/byte` 直接跳过压缩；3) 实际压缩暂存结果须满足 `comp_len < plain_len && comp_len <= plain_len * 0.95`（节省至少 5%），否则回退存储明文。
- **无条件 `.clsy` 与 `_csdot_` 还原**：无论当前工作区是否开启扩展名映射或 dotfile 兼容开关，读取/下载侧均无条件识别并剥离 `.clsy` 与 `_csdot_` 前缀，确保另一端启用前处理写入的文件在本端可靠还原。
- **解密失败视觉与通知契约（方案 A）**：缺少密钥或密钥错误时设置 `PKEY_LastSyncError = 0x80071771`、`SyncTransferStatus = 0x00000010` 及自定义红色划掉锁徽标 `9016`（`CloudSyncDesktop.exe,-246`），并在访问时弹出 `decrypt-key-required-v1` 交互式通知引导前往「前处理器」输入密钥；密钥恢复后仅清除错误与 `9016`，保留其余前处理器徽标（如 `9011`）。同步冲突仍沿用 `PKEY_LastSyncWarning = 0x80070179` 与黄色警告三角。

## 受管预览 Pack 的发布与整理

- 预览发布只由手动操作触发（`sync-once --publish-previews`）。一次发布只读取一次 Catalog；预览按批提交，每批最多 128 项或 8 MiB，并至少每 30 秒提交一次。中途停止时，已提交的批次仍然有效。
- 授权检查仍在每次存储操作前进行，并比对最新 Catalog 代次。代次文件不可变，所以代次相同时不再重新读取 Catalog。
- 仅移动过的文件不重新渲染：读取已有预览，并按新目录重新加密。每次发布会核对被引用 Pack 的内容摘要；损坏的 Pack 中的预览会重新渲染。
- 收尾时最多再写一代：移除已删除文件的条目，合并小 Pack，清理不再使用的 Pack 描述。移除条目不写 tombstone，因此恢复的文件可以再次获得预览。收尾本身不删除 Pack。报告中的 `cleanup_complete` 表示收尾是否成功。
- 不再使用的预览 Pack 在收尾后按以下条件删除，任何一项不确定就保留：头部既不引用也不再列出它；从首次记录为未使用起的所有代次都没有引用它；累计等待满 7 天，且至少经过 3 次间隔 1 小时以上的运行，其间头部已前进；从第 1 代到头部的清单全部能读取并通过认证；文件名、长度、文件标识和内容摘要都一致；删除前头部没有变化。每次最多删除 256 个或 256 MiB。
- 等待记录保存在本机状态目录的 `state.db`（组件 `preview_reclaim`）。两次运行的间隔最多计 3 天；时钟后退或间隔超过 30 天则重新等待。正被读取或无法删除的 Pack 留待下次，不影响同步结果。
- 只处理本地受管仓库中的预览 Pack，不删除代次文件、tombstone、Marker2/V4 数据或任何远端对象。
- V4 普通通道最多保存 8 个版本。达到上限后，`ordinary-status` 的 `changes_hold_reason` 为 `generation_limit_hold`，此后的修改不再上传。
