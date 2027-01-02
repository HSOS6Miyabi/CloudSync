# 跨驱动上传证明与工作区内部状态持久化审计

> 2027-01-01 维护审计：这是当前源码的只读检查及渐进设计建议，并非产品功能已完成、实际账户上传验收或实际用户数据库迁移的声明。所有路径均相对于 CloudSync 工作树。后续修改实现时同步更新本页及 AGENTS.md 的导航。

## 一、共同红线与证据语义

- 普通用户源不允许整文件上传快照、整文件中间复刻、排他锁或妨碍其他程序的访问。Windows 源共享 READ/WRITE/DELETE；实际占用、变化或无法核实的文件暂缓，其他健康文件继续；不把不确定性当作删除、永久错误或同步完成。
- 逻辑明文与线上表示分别记录长度、BLAKE3；需要协议规定的 SHA/MD 等摘要时保留其协议语义，并复用一次有意义的读取。不能仅凭 QuickXor、mtime、长度、文件身份或 USN 宣布最终内容一致。
- sdk/transfer-io/src/source.rs 的 StableSource 持有源句柄、文件身份、长度、mtime/ctime、可用时的 USN，并重新核对路径/身份。Windows USN 事件可能合并，可用性也不保证；只有两次 USN 都存在时才可比较。共享可写源不存在绝对同一时刻原子读取保证，ABA/修改后恢复不可完全排除。禁止通过加排他锁或落盘快照伪造该保证。
- 能证明的目标是：传输字节等于已独立观察并校验的内容意图，已观察到的身份/属性变化拒绝继续，未确认远端结果不重放或误报成功。若业务需要严格瞬时同代，必须另有可信写入者协作机制或一致性协议；当前不引入违反用户要求的机制。

## 二、当前上传路径矩阵

| 驱动 | 当前普通源与证明 | 变换、重试与提交接口 | 可公共化/仍需补足 |
|---|---|---|---|
| OneDrive | crates/drives/src/onedrive/local.rs 持有 StableUploadSource；upload.rs 按实际发送字节对扫描 B3、核验源并检查末块。 | sync.rs 共享 prepared transform；小文件有界内存，Graph upload session 分块重试，核验目标 eTag、协议 checksum/必要时远端 B3。 | 尚无独立普通分块证明表；与 GD 重复源读取、完成判断和重放逻辑。 |
| Google Drive | crates/drives/src/google_drive/media.rs、writes.rs 持有源，核验扫描 B3、实际上传 SHA256/MD5、最终源/EOF；局部错误通过 StableReceipt 保留类型。 | 可恢复 session 的部分 ACK、状态探测、末块检查及 ID/revision/协议 checksum 为特有边界；变换走共享 UploadWire。 | 统一普通分块证明与 bounded replay；保留服务端接受前缀语义及错误脱敏。 |
| Direct | crates/direct/src/direct.rs:878–910 真实源可选预哈希，核验 file_key/modified/len/B3，无整文件源副本；remote_store.rs:2401+ 传输及发布检查。 | Local/SFTP/FTP/WebDAV/S3 的 staged/conditional publish 各异；crates/store/src/remote_store_parts.rs 管理变换读流与相关发布，S3 journal 等需保留恢复语义。 | 普通预读/实际校验可共用证明；协议支持 CAS 与否不得混同。链接投影目前仍有小型生成 tmp（direct.rs:883–891），应改有界内存，非用户源快照。 |
| WPS | crates/wps/src/wps/sync/transfers.rs:284+ 已读真实源 B3+SHA1；SDK client.rs:5865 再 hash_held_reader_exact，随后实际发送；:6233+ 在块提交前比 B3、再核实源。 | rapid/ticket、声明 SHA1、条件 SHA256/MD5、block session、fver、commit 及不明结果恢复为协议边界。SDK prepared transformed stream 已有分组证明。 | 普通预读应合并；特殊 saved-seed transfers.rs:272 → sync.rs:4885 snapshot_local 仍整文件落盘，不能宣称所有路径已无副本，需单独重审且保旧兼容。 |
| Restic | crates/restic/src/restic.rs:91 将 immutable BytesList 交 Store::publish_parts，remote_store_parts.rs:160–164 在不可变内存部分上计算计划 B3。 | 复用各后端发布协议，不能合并整 pack 为新 Vec 或做全文件 spool。 | OD/GD from_parts 还可重复预哈希（CPU 不是磁盘复制）；由不可变所有权提供公共 proof，后端适配器保留协议确认。 |
| CS Server 客户端与服务端 | crates/server/src/client_transfers.rs:218–224 复用/创建 content Manifest，:81 发送前 read_chunk 校验每块；crates/base/src/model.rs:802 按块 B3 先验证。 | 可并行上传缺失内容块，:277 commit 前再查源；服务端 upload stage 是目的对象，保留恢复与提交事务。 | 已有每块内容证明雏形；可复用 catalog manifest，普通 chunk changed 应由明确来源映射为 typed Changed，而非泛化所有 I/O。 |

表中结论依据当前源码路径，版本迭代后须重查，不将旧构建产物或单测结果当新版本全路径验收。

## 三、建议的最小共享 API（设计，不改旧 SDK）

将下列能力放在公共 transfer-io / SDK 可复用层，应用层仅传入工作区批准的源和逻辑内容意图：

1. PreparedPlainProof::build(source, expected_logical_blake3, expected_len, DigestRequest)：一个有界读取 pass，核验源前后身份/属性并比较已知明文 B3；输出分组 B3、总长度、整体 B3 与真正需要的协议摘要。已合格 catalog Manifest 能转换/复用时不重新扫描。分组大小动态 1–64MiB、对齐 IO/加密边界，最多 262144 个 32B digest（约 8MiB 元数据，不是文件副本）。
2. VerifiedReader：每组在释放给 transport 前完整检查；可观察身份/属性变化即暂缓。实际逻辑总长/B3/EOF 检查必须完成。普通及变换路径都消费相同明文意图；变换计划另记录 wire_len/wire_B3/codec，单次确定 nonce；不可把重新加密的一段当同一协议重试字节。
3. ReplayWindow：仅保留当前有界请求字节，按实际 ACK 前缀推进，不能将未知偏移视为已成功。Server 内容寻址块经原 proof 再核可重读，不等于顺序 session 的字节重放。
4. TransferVerified 由完整验证流程才生成，最终发送/提交前需要该证明和 source guard，提交后只依据后端可靠回执更新 anchor。已提交后源变化不能误报“未提交”并重放；远端结果未知另设恢复状态。
5. WPS 预声明原有协议摘要与分组 proof 同一次计算；Graph/GD 只在协议需要时按实际发送唯一字节计算其 checksum。Direct/Restic B3 共用；不为无需求路径附加 SHA1。普通 I/O、权限和网络故障不是 typed Busy/Changed。

协议适配器应只负责 Graph session/eTag，GD ACK/revision，WPS rapid/ticket/fver，CS manifest/chunk/commit，Direct S3 条件提交与非 CAS 协议的真实限制，Restic repository publication。旧 SDK 路径签名、响应和格式继续可用，以 additive API 迁移；不强制持有额外整文件或重复编码。

## 四、现有数据库/JSON 与迁移边界

| 驱动 | 当前权威与辅助状态 | 建议边界 |
|---|---|---|
| OneDrive | crates/drives/src/onedrive/state.rs:14  onedrive-v1.json；绑定 root/local_id/drive_id/root_id；单一 checksum 包含 snapshot 和 baseline。snapshot 含 cursor/items/logical_names/review_base/resync_upload/retained_remote_missing；baseline 含 local_id/hash/size/codec/stored_size。onedrive-v1.last-good.json 独立 LKG；onedrive-token.json 是凭据缓存。 | 适合将内部索引整体迁入 SQLite；绑定、cursor、remote items、review/基线、representation 必须同一事务，LKG 留在独立备份边界；凭据不混入普通业务索引。 |
| Google Drive | crates/drives/src/google_drive/index.rs:122+ google-drive.db，binding、baseline、creates、journal、change_state、remote_cache；:244+ 游标及远端缓存事务 diff-update。 | 扩展既有 schema，不另建重复业务索引；保留独立 staged work 文件，非空或不明恢复须 HOLD。 |
| Direct | crates/direct/src/direct.rs:408 direct.db / shared Index，bidirectional/mode gate、WebDAV MOVE/S3 publication journal、pending/dirty 状态；必要的临时发布和回执恢复物理证据。 | 已有 SQL，继续统一本地状态。协议事务、stage 文件与所有权证据不可直接抹掉；不允许强制迁移掩盖 unresolved journal。 |
| WPS | wps-sync.db 与已有会话/恢复记录；SDK 仍有路径、state_dir、JSON 缓存兼容契约。 | 将可控的业务事务和会话状态逐步放 SQL；旧 SDK 外部缓存必须 additive 兼容，credential 安全存储独立，保存不明 remote commit 证据。 |
| Restic | crates/restic/src/restic.rs:942 restic-watch.sqlite，共享 Index/changes；restic-cache 是 rustic repository protocol cache；远端 repository 自己拥有 pack、snapshot、metadata。 | watcher/本地队列可共享 SQL，协议缓存及仓库格式不是普通业务 DB，不将 pack BLOB 或 repository metadata 擅自改造。 |
| CS Server | client/server index.db（client.rs:696、server.rs:1078）；clientdb 现有 pending/cache_requests/cloud_remark/scan_deferred/move_origins。Server upload-{id} data + .json description（server.rs:1366–1407），Serve 另有 uploads.db（db_recovery.rs）。 | 客户端已有 SQL；Server manifest/上传意图可迁 SQL，但原外部 data stage 照留，独立存在性证据/恢复协议必须同改；缺失、孤立、半提交仍 fail-closed。 |

普通内部业务状态可以入 SQL；OS 文件锁/控制信号、目录所有权标识、手工配置与 exclusions.manual.txt、独立可恢复 LKG/备份、待提交 payload stage、标准第三方协议缓存不能盲目塞入数据库。凭据按专用安全存储契约；不要把 token、密码、签名上传 URL 或敏感 HTTP 元数据直接写进可读诊断表。

## 五、SQLite 渐进 schema 及安全迁移（建议）

- 每 workspace 现有 DB 内 additive tables（OD 新 DB 候选须显式迁移）：workspace_binding、sync_generation、remote_item(provider/id/generation/parent/metadata)、local_anchor(path/file_key/logical hash/size/wire representation)、remote_cursor(provider/generation/opaque token)、pending_operation(id/type/phase/source proof/expected wire/remote revision/receipt)、deferred_path(key/reason/first/last)。provider-specific 字段可用受版本约束的 JSON payload，不能无谓拆散或硬编码某驱动。
- OD 旧格式精确为 (digest,(Binding,Option<Snapshot>,Baseline))（state.rs:292+），先校验 checksum、物理 root/owner、remote scope、完整 schema、基线/cursor 联动。旧 JSON 空 baseline 且无 cursor 须为独立允许状态，不可把解析失败当初始化。
- 在拥有合格工作区锁、无未解恢复的情况下，将旧索引输入新 DB 的单一事务；原 JSON 与独立 LKG 不覆盖。检查 row count、唯一身份、referential integrity、canonical field digest/等价读回和 SQLite integrity_check，然后才原子切换 authority。不长期双写；失败保旧authority与证据。使用 SQLite 合格备份机制，而非随手复制活动 WAL 数据库。
- 覆盖旧 state.rs:130 strict layout、:309+ LKG 恢复、sync_autorepair.rs:136+ JSON probe、workspaces.rs:672 fresh 判断。旧程序无法识别新 DB 时不能继续用陈旧 JSON 写远端；保留旧文件不等于已经具备 downgrade，须明确防旧 writer 或安全回滚/export 的协议。
- GD 已验证的设计思想：index.rs:244+ diff-update，先删除被移动的旧 path/id 再 upsert，避免 UNIQUE 冲突和全清重写导致大型工作区 WAL 膨胀。OD 也只更新变化项，但必须保整个 generation 的 cursor+baseline+tree 原子一致。
- Server 的 payload stage 不是源快照；迁移 description/manifest 前先设计 missing DB、missing stage、orphan stage、committed receipt、reboot/crash 的状态机。禁止基于新表不存在即删除外部 stage 或重放远端。
- 必须先在独立合成工作区验证旧正常/坏 checksum/未知格式/错 binding/中断/双 writer/恢复/回滚/大索引差分；禁止在实际用户数据库上试迁移。此文仅为提案，待真实当前统一构建与用户授权后才开始修改迁移实现。

## 六、验收边界

本轮未运行任何真实用户账户上传、未修改产品源、未迁移实际数据库、未启动编译或占共享构建锁。未来跨驱动回归至少覆盖共享读写源、真实共享拒绝、两轮同长度内容变化、源身份替换、短读/增长、部分 ACK 和重试、最终提交前检测、已提交后不误重放，以及大文件冷读无副本。记录运行实际 executable/source pin、合成 fixture 和未验证服务端能力；不得把同代的理论不可能性包装成测试通过结论。
