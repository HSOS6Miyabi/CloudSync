# P0 无复制 I/O：公共层与驱动协议边界

2027-01-01 用户明确要求无复制、激进共享读取、EX 等待释放、BLAKE3 最终核验，并询问为何按驱动开任务。**本功能是共享机制，不是各驱动分别实现的功能**。分配给驱动的工作是接线、删除旧重复路径、验证其独有的协议提交能力；新共用行为必须进入共同实现或由现有接口复用。

| 共同能力 | 共同所有者 | 不应由驱动重复实现 |
|---|---|---|
| 原文件读取及观测 | `cloudsync-transfer-io::source::StableSource`；核心 `crates/base/src/upload_source.rs` 包装工作区/CFAPI/授权硬链接及 Shell | Windows 共享读写删除标志、文件身份证明、有效 USN 元数据、Linux 文件身份、实际共享错误分类 |
| 安全扫描及重新尝试 | `crates/base/src/model.rs` guarded census、`crates/engine/src/clientdb.rs` 持久延期、`src/deferred_scan_paths.rs` | 把不可读当缺失、按 PID 假阻塞、重复祖先/子树保护；真实 EX 和源变化不等同错误/删除 |
| 流式上传/预处理 | SDK `TransformV2::plan_streaming_upload` / exact 策略 / PreparedStreamingUpload、PreparedBlake3StreamingUpload；核心 `crates/base/src/storage_transforms.rs` | 明文 staging 复制、压缩加密临时全文、重复计算已验证摘要、相同 nonce 加密不同内容 |
| 有界请求与重试 | 核心 `storage_transforms` 共享 UploadWire / 分块 reader / Store 共享能力 | 自己实现所有文件缓存、对未知提交重放、为了旧路径接口创建全文临时文件 |
| 身份、发布与恢复 | 共同 typed 源错误、实际 BLAKE3、受控私有 stage no-clobber/receipt 机制 | 无身份路径删除、缺失视作成功、真实数据变化忽略、把未知提交当未提交 |
| 用户状态 | `crates/base/src/sync_protocol.rs` 的 `sync_deferred`；`crates/engine/src/cloud.rs` 和 Explorer 资源 239 | EX 特有等待图标、译文、伪造整个同步完成、擦除其它冲突/错误状态 |

驱动应只保留其已有的原生协议适配：认证、能力、分块大小/范围请求、原生必需哈希、上传会话、提交与版本条件、实际响应验证、错误翻译。例如 WPS 需要预先声明 wire SHA-1，因此复用共用的 replay proof 方案；不要求预声明其它哈希的驱动使用 BLAKE3-only 版本，不重复计算 SHA-1。不同系统的原生上传/事务保证确实不同，无法用同一套 HTTP 请求替代，故仍分别执行真实适配测试。

待公共化的下载/文件操作见 [Serve/VFS 共同无复制流](SERVE-VFS-STREAMING-NO-COPY-ZH.md)：同一个有界精确源 Reader、认证解密/解压 Reader、精确 EOF/逻辑 BLAKE3、RangeSink/唯一最终 stage、版本条件及无覆盖发布。历史、旧格式及不支持可靠原子提交的协议须明确能力边界，禁止静默回旧全文复制或丢弃保护。当前为持续收敛，已有测试通过不等于所有生产入口通过。

发版验收：先执行公共机制的实际单元、原生 x64 文件共享及 ≥512 MiB 磁盘占用/完整性验证，再以同一构建产物对各驱动协议适配做现有兼容/故障/提交与实际能力回归。报告按公共机制、剩余公共路径、驱动适配矩阵组织，不因七席并行误导为七份实现。

## 持久状态与 SQLite 边界（2027-01-01，用户询问）

WPS 分块会话此前由 `retain_unpublished_block` 将未提交错误的 canonical journal 改名为随机 `.unpublished-*`；watch 重试退避可达 960 秒且无收敛回收，因此持续积累。目标应是共用、事务化的有界 SQLite 会话与收据生命周期，而非每次重试产生新文件。允许合并明确未提交的已验证证据；完整未知提交、损坏或不明确的状态不得丢失，也不得据此盲目重放。旧 SDK、现有用户数据与版本兼容迁移必须有精确的验证和重启恢复。

- 适合 SQLite：内部同步索引（含 OneDrive JSON 索引）、源/远端身份和版本、上传会话、分块及提交收据、错误/重试/恢复队列、应用生成的处理策略与版本、自动排除状态。默认以已有工作区 DB 或少量职责明确的公共 DB 为基础，不按文件/驱动失控增设 DB。跨 SDK/host 使用须保留旧 SDK 契约及安全恢复边界。
- 留在 DB 外：`.cloudsync-index-v1` 独立目录身份、手工编辑的 `exclusions.manual.txt`、操作系统实际持有的 `*.lock`、主库损坏时仍能使用的 `last-known-good-*` 恢复依据及数量有界的配置备份。凭据优先受保护凭据存储（旧 `wps-session.json` 兼容性需保留），不是任意明文 DB。大块业务文件、缓存媒体和最终传输数据不应存 SQLite BLOB。
- 上述为设计边界；未完成迁移与真实接受测试之前，不能宣称已有 JSON 已安全替换或回收。特别注意 host `check_block_attempt` 的 rev.id 命名历史证据与 SDK 随机归档不同，不依据文件名或年龄单独删除。
源码核对补充：`sync_autorepair.rs` 当前已有 `MAX_STAGING_BACKUP_FILES=5` 及成功回读修复配置后执行旧备份回收，截图中的 3 个 `repaired-config-backup-*` 本身不是 WPS 随机 session 同类无限增长。原配置的 `Config` 真实含 `credentials` map，故独立 LKG/修复备份亦可能包含凭据；不得将其称作非秘密数据或暴露内容，移到 SQLite 也不会自动消除凭据泄露风险。保护其权限、最小留存，且不得删去唯一恢复证据。
**2027-01-01 22:49–22:50 用户已确认实际实施，不考虑内部 JSON 布局向后兼容。** 每个工作区最多两个主要职责：可重建的既有同步索引 DB，以及单一共享 durable `state.db`（所有驱动共用）。后者保存无法通过扫描恢复的会话、未确认提交、内部策略、队列；不得被 index repair 自动重建。旧 JSON 只进行一次性严格验证/导入，**不做旧格式业务双活或降级回读**。未知提交和数据安全证据保留，不能把“无需兼容”误解为允许丢失用户设置或重放未知提交。既有其他业务 DB 逐步归并，不急于一次搬迁所有数据。公开 SDK API/协议兼容要求仍与内部状态布局分开。

`cloudsync-workspace-state` 公共 crate（host 与 SDK 同时依赖）使用独立 application_id、每模块 `schema_versions`、私有首次初始化/原子无覆盖发布、WAL+FULL、短事务与不重建错误。`open_existing` 用于已经初始化的权威；不得因缺失或者损坏默认为 fresh。WPS、Server 等使用模块前缀独立表，不能占用全库 `user_version`。跨索引库和 state.db 不依赖 WAL ATTACH 的跨库原子性：事务证据先持久；确认远端/物理提交后，索引进行幂等投影且回读验证，才可回收已确定的 state receipt。重启只补索引，不重新发送未知远端提交。

真实隔离 opener 6/6 包含四并发首次初始化且无旧候选残留、两模块同库、回滚、损坏/外来主库拒重建、缺主库而有 WAL HOLD、普通重新打开要求既有 authority。最新 unified r2 主构建 22:53 通过，但 SQLite 接入和 policy pair 的新版代码须在 r3 真正编译/故障验证；没有动任何实际用户工作区的 DB。
23:22 r4 exact unified product test executable SHA256 `8F2522BFAE63FB2C20533C07B36A18FAC65491DBD224BA95872A964DB8F5D957` / 144,479,232B compiled natural0. Actual new workspace_policy_state::tests **2/2** (typed legacy pair once, atomic SQLite pair failure intact) and existing processor_policy_control::tests **18/18** (34.28s, includes actual WPS seeded external transform settings, Direct S3 route owner preserved and mixed managed policy sync), both exit0. Current verified behavior is not final cross-file crash atomicity; next add common authority witness (isolated native 10/10 including readonly seal), CAS (11/11 incl synthetic typed policy), legacy stable-identity retirement (12/12 incl native file move) and external intent. User confirmed not doing old JSON active compatibility; exact migrated non-receipt internal inputs should eventually be retired/cleaned without indefinite archived duplicates, no unknown commit evidence deletion. CFAPI owned internal directory/DB exclusion tag is actual, qualification should use exact owned scope and same-handle evidence only; SQLite NOFOLLOW actual tagged-owner behavior still needs specific fixture.
23:30 真实统一 integration 产物与 P0 验收：普通 WPS 512MiB 合成协议 loopback 测试 natural0，536,870,912B 文件真实 NTFS，远端/本地完整 BLAKE3 相同，pending metadata-only，无 `.revision` 全文归档；5ms监测额外 TEMP 与内部工作区双见证峰值828,152B（SQLite WAL），4816 samples /46.77s。`wps_mock-f51593277c1eae40.exe` SHA256 `C2C5ED4D6268EF6AB99D02FB8E6038A1C7E64B07C70C1B69F1C178EF5FC8D827`，用户真实WPS账号未用。变换512MiB实际未提交、exit101，120秒合成会话过期（计划wire268811413B，暂存峰值131872B，不能计PASS）；仅对该合成测试加入固定600s有界期限、真实阶段耗时日志，不能改生产认证规则。当前编码预处理的三次全量压缩（adaptive计长、wire proof、实际流）可以在下一轮将首两次安全合并，不得降低实际BLAKE3/EOF及加密nonce证明。

R4 OD/GD 合成协议/真实本地文件 170/170，Direct/Restic/Server 34/35、额外 DAV 回归3/3，WPS单元43/44（唯一protected private stage缺陷源码已修），Serve/VFS相关17/17。仍需 R5 完整统一验收。跨所有驱动公共实现是共享源/内容证明/状态事务/流式处理；适配层验证具体协议。不能把上一快照的PASS冒充新源通过。
## 后续性能收敛：同一流完成 adaptive 判断与 replay proof

现 WPS/Direct 的 `plan_streaming_upload` 自适应压缩先全文件读取到计数 sink 确定压缩率/长度，选中后再 `prepare_replay` 全压缩+加密+proof/协议摘要，实际 `start` 再压缩发送。因此选中压缩会经历三遍；普通512MiB已真通过，而合成变换测试在120s预处理期间过期，不能把此称为生产连接故障。R5加入合成专用600s TTL和分阶段日志，下一轮按以下有界共享设计优化：

* 新增 additive `prepare_streaming_upload`，入参为明确的 `ReplayDigestRequirements` 而不是现有必需先取得 wire_len 的旧 API；公开旧 SDK 方法保持原契约，默认业务调用逐步切换到新证明入口。adaptive 是否尝试仍复用 `should_attempt_compression_for_file`。
* 压缩试探首遍同一真实 `stream_compressed` 输出计数、逐有界 precrypt proof group、如需要则用本次新 nonce 进行 crypt 流、更新 wire BLAKE3 和必要协议摘要。不落 payload；压缩有效则直接返回 PreparedStreamingUpload（已有真实 wire_len、precrypt_len、组 proof、nonce、wire摘要），实际开始时只需要再压缩一次；复用nonce前每组先比较实际前置数据，任何漂移必须失败，保持 logical BLAKE3/EOF 约束。
* 组大小根据原始长度的保守上界（仅当压缩结果小于原长度才选用压缩）决定；试探压缩达到失败上限只允许 typed CompressionRejected 触发退回，所有源/真实 I/O/完整性错误必须传播。若压缩拒绝，废弃全部试探 proof、摘要和 nonce，raw crypt 路径另外使用新nonce并重新确认真实逻辑内容，不允许同 nonce 加密不同内容。无 crypt 时可以回到原普通直接上传。不能为了性能减少真实预期 B3 与实际流比较。
* WPS SHA1 按协议必要；SHA256/MD5 只需 direct/rapid ticket。对既有替换或启用秒传是 Always；新对象未启用秒传则 wire<20MiB 才需 extra digests，可在同一 pass 算到 threshold，达到阈值立即丢弃额外 contexts，不再对整个大对象算无意义 SHA256/MD5。BLAKE3-only 后端不创建任何 protocol contexts。保留旧 API 独立哈希参数，不能为了省hash破坏真实remote协议。
* 先做 512MiB 同实际内容、gzip/zstd+crypt/未变换/高熵拒绝、空内容、同长度并发 mmap 改写、known planned group mismatch、threshold两边协议 digest等强回归，再读分阶段wall、CPU、实际disk scratch上限。优化必须覆盖所有需要预声明wire摘要的驱动共同入口，而不是另写WPS特例。

此段为下一轮实现计划；r5 冻结的产品仍按原 proof 路径运行。
23:42 实际独立 release Rust 原型 `target/adaptive-replay-single-preflight-r1`（flate2 + crypto_secretbox + BLAKE3），真实非稀疏 536,870,912B 混合随机/零数据，压缩后269,312,192B、crypt wire269,377,984B、257组。旧三遍路径实测测量14.035s、总preflight29.935s、总48.913s；新合并首两遍实测preflight18.504s、总36.051s（约−38.2%/−26.3%，缓存与此fixture特定，非生产网络）。所有组proof与wire BLAKE3 byte-identical；实际源同长度修改后在复用nonce前拒绝；目录只有唯一原文件，没有wire/decoded临时副本。自然0。该原型用标准gzip+同类XSalsa20Poly1305 framing，不是生产CSCOMP封装或WPS SHA/MD5路径，正式SDK需保留完整现格式/协议和实际整合接受标准。

## 2027-01-02 P0 复审：普通上传通过并不等于公共抽象完整

已实测 WPS 普通与 gzip+Crypt 512 MiB 上传均通过，额外 SQLite WAL 仅是会话/收据等元数据，而非文件载荷。后续源码复审明确发现以下绕开公共抽象的实际路径，仍为 P0，不可标为验收完成：

- Direct S3 自动 Pack/Split：`direct_s3_route_runtime.rs` 原 `hold_and_stage_local_source` 全量写出 `held-*.bin`，并存在压缩探测的完整 wire stage；末端 `direct_s3_pack_split` 完整 PackBuilder / Split 导出再发布。仅把临时路径改成真实原件路径并不正确，必须把已持有、可复核的源能力传递到发布端，不得重新打开路径后假定仍为同一内容。
- Managed 变换及分片：`streaming_object.rs` 的整份 wire stage 与 `large_file_chunk_prepare_v2.rs` 的分片落盘；显式 Direct Zstd Split first-pass 也有同类重复路径。
- Serve/VFS：HTTP 入站不可重读时允许其唯一必要的原始持有 stage，但 `serve/preprocess.rs` 压缩/加密及 `vfs_mount/bridge.rs` 不得再写第二份完整载荷。可直接流式生成目标；若本地目标需原子发布，唯一实际最终字节 stage 同一物理身份发布。

共同契约：业务入口交付带身份和逻辑 BLAKE3 的共享源能力；流式编码按既有远端格式生成可重放的 plan（wire 长度、BLAKE3、必要协议摘要、有界内存 proof/sidecar），上传或发布实际消费同一受控源及 proof，分片按有界流或经过验证的范围重放。最终 EOF/长度、实际 wire BLAKE3 和源的实时有效性核验必须在提交前完成；未知远端提交仅保存有界元数据收据。不得为只接受 Path 的旧 API 生成整份文件；该 API 本身必须增加公共流式入口。硬盘不可用于存储额外完整明文、完整 wire 或全部临时分片。已有用户文件或最终不可变目标原件不属于第二份暂存；需要为删除/覆盖保存的旧历史应按同一物理文件移动而非复制。

验收必须对实际生产入口单独证明无重复磁盘载荷（至少 512 MiB、监测所有数据暂存位置、可恢复故障/提交证据），不仅验证普通上传适配器。当前这些路径正在收敛，未完成共用 Publisher 与跨协议实测之前不声称已修复。


## 2027-01-02 00:45 R9 真实验证与下一轮边界

统一 x64 测试产物构建成功（6m46s；本地 HEAD `8904d293` 和 11 个同时存在的外部修改路径在构建前后实际 SHA256 相同，非纯提交构建）。lib test EXE SHA256 `0B59994A24C558664461F588D0CC3D0C6078626B8145C912ED1A75FE61A5E634`，实际 1608 项；wps_mock SHA256 `8AE46AA794AC966A755F61DF62E1056B96BFBF04217328471192B43E441BB97A`，实际 145 项。以下仅列实际运行范围，不表示全套通过：

- WPS 512 MiB 变换上传：原始 536,870,912 B、wire 268,811,413 B，实际源和独立解码完整性通过，295.81 秒；27,979 次 5ms 采样，单个额外文件峰值 560,352 B WAL，全部额外文件峰值 836,406 B，属于 SQLite 会话初始化及其他小型元数据，无业务载荷或旧 `.revision` 全文副本。合成协议 loopback 非用户账号。真实同 wire 512 MiB 下载范围及逻辑元数据测试 301.07 秒，两个高位窗口、强 SHA 单次 GET、无 SHA 两次 wire 证明、chunked export、短流/错误密钥拒绝均通过，私有 TEMP 创建数 0。
- 新 Direct S3 自动 Pack/Split：共享准备与逐角色流式发布已接入；实际 S3 条件 loopback 新 Split 测试通过（5 part、marker、head、cold readback；原源实际变化阻止 head，仅保留待确认证据，无本地完整 part）；另外 Pack 回归组中有一项真实挂起，未计 PASS，须继续定位。独立真实新旧 Pack/Split oracle 与实际 512 MiB bounded role replay 已过，但不能替代该生产回归。
- Managed：R9 13/13 真实通过，其中三项先因测试私有 TEMP 路径超公开 240 限制失败，后在短名、仍有实际受保护 ACL 的目录重跑成功；未修改产品限制。已接入共享变换源和分片 cursor。历史真实 512 MiB+17 旧验收保留旧物理 FileID、仅新旧两份最终数据，短破坏写入保护 R7 及 R9 实际通过。新增 R9 大文件实跑仍在进行。
- Restic R9 3/3 真实（161.61s）：512 MiB 同长度同 mtime 的 mmap 改写必须新快照，两版仓库流独立 BLAKE3，未变化时不新增快照；挂载的排除对象保留。Server 之前失败的受控双链接收据重启恢复 R9 3/3，普通硬链接仍拒绝；实际覆盖/历史移动事务仍待实现。状态库 R9：真实 CFAPI 旧收据导入原失败现 PASS 1/1（4.74s，非跳过），状态/数据库恢复另 30/30 真实通过；首初始化 witness 可见、主 DB 尚未发布的并发窗口仍须统一已有数据库短等待，真实业务重试不会重复提交。
- Serve 新 LocalIngress R9 6/6、原生路由 1/1、VFS 变换/链接回归 1/1；注意 WinFsp 常态随机写进入旧 writeSession 再 backend.Create(overwrite=true)，并非已经使用这条 fresh create 路径。必须把唯一可随机写 stage 的所有权交给共享持久事务，不能保存另外完整 raw/wire。普通随机写需要 seekable 数据源，不能为其额外复制；覆盖原件和不可变历史须共享最终短 fence、同物理移动、持久收据。通用未知 multipart 几何仍待真实能力处理。
- 预先存在的 Gzip level 1 nonfinal block flush 损坏已独立复现（旧半高熵 512 MiB 两次真实失败、标准解码器拒绝）；新旧编码入口已共用完整 Sync/Finish，保持用户等级 1–9，完整/分块标准解码、末尾/空值实际测试通过。实际高熵512 MiB历史下载新路径，wire269,987,237B，独立最终 BLAKE3 完全匹配，仅唯一实际最终文件（私有 stage 同一物理身份发布），4181个采样额外文件峰值0；R9 host实际六codec受保护stage数与失败清理1/1通过。

以上不能宣称“任何文件操作”验收完成。仍应收敛 explicit Direct ZstdSplit、部分 V2/V3 admission 与特殊 Get/History/Proposal、受控 PathPolicy、独立 SDK Syncer、WinFsp 常态随机写/变换、任意分片和跨文件配置，均复用既有公共 reader/codec/metadata intent。有效历史 LegacySingle 格式不能因取消临时文件而无必要地 HOLD，应增加 bounded reader+完整 proof，不能改旧有效格式。既有真实合并远端提交与跳过 CI 的记录不等于新本地提交已发布。
