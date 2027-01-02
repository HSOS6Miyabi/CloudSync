# Serve / 非 WPS VFS Mount 流式文件操作 P0（2027-01-01）

本轮为实际工作树只读审计与最小共用改造计划，**尚未落生产修复或实际后端验收**。未使用真实用户文件、真实云账号或网络。用户要求所有后端不得以整文件快照、完整明文/编码副本、长期归档代替稳定直接读取；允许共享读时不因目录或只读句柄阻止，真实共享冲突或文件变化才延期。完整性使用实际字节 BLAKE3；QuickXorHash 仅快速筛选。必要协议摘要及独立目标读回不得省略。

## 生产可达性与阻断

Serve CLI 实际启动 crates/serve/src/serve/mod.rs:324,345-347 加载 Preprocessor、将 Store 与 preprocess 放 Backend；HTTP 上传/下载由 crates/serve/src/serve/stream.rs 调其方法。VFS 的非 WPS Direct/Storage bridge 由 crates/serve/src/vfs_mount/mod.rs:813-815 启动 bridge::start，与 WPS 单独的 wps_bridge::start（840）严格区分。本审计不声称 WPS、CS Server 独立通道或测试原型的状态。

| 真实入口与源码锚点 | 现状 | P0 影响 |
|---|---|---|
| Serve 普通 HTTP stream.rs:328-452 | Local 直接写目标同目录唯一 temp，commit 后 persist；S3 native multipart/OpenDAL bounded writer；SFTP/FTP/WebDAV 写远程唯一临时对象，确认后 native move | 没有额外完整本地源副本。保留 body 完整长度、NewOnly/条件、commit/取消；独占的是本事务自有候选而非用户原件；不得退回二次 spool。 |
| Serve preprocess HTTP stream.rs:298-324 → preprocess.rs:2133-2261 | body完整落系统temp，再 write_logical_file；compress+encrypt 同时有整源、comp_spool、crypt tmp，最终 Store.publish；compression skip 又回raw。Local Store.publish（remote_store.rs:2400-2431）还创建目标同目录完整stage后persist | 明文+整压缩+整密文可并存；Local原始或编码阶段随后重复落盘，真实 P0。 |
| Serve rclone pair / split preprocess.rs:2162-2204,2284-2352 | pair（≤256MiB）整明文 Vec + 双对象压缩结果；旧data sibling先删除再写data/meta；split为每个part整temp再publish，part可接近文件长度且Local又复制part | 不许用整文件内存或整part临时磁盘规避有界要求；保留既有格式及明文BLAKE3，旧pair/分块数据不可在新逻辑提交独立确认前删除。 |
| Serve Single/自描述下载 preprocess.rs:1832-1855,1909-1924,2093-2118 | 下载整raw临时文件，再整解码到另一个temp；decoded_size_cached（1814）甚至为取得大小做全解码落盘。cache仅256MiB（57,199）；更大对象无法入cache，下一个range又整下载/解码 | 两份整文件，历史无效cache key仅path+size+modified；大文件每小块range重复全扫描、反复落盘。 |
| Serve rclone pair 下载 preprocess.rs:1955-1987 | read_all data+metadata，整明文Vec，再整明文缓存磁盘 | 大块内存+整磁盘明文；现有明文长度限制不是分块I/O保障。 |
| Serve V4 下载 preprocess.rs:1997-2089 | 整member wire汇总temp→加密且压缩另建整dec temp→整plaintext temp；cache仅manifest stat；循环只看member size读长度，最终只比logical size | P0多个整副本；V4记录实际提供 member bytes/BLAKE3、wire digest、logical digest（large_file_streaming_chunk.rs:442-489），应逐成员严格验证并核对wire/logical摘要，不能以长度或manifest stat代理数据身份。 |
| 非 WPS VFS stat/read bridge.rs:222-325,502-565 | header peek后 decode_to_temp 从整个store下载raw temp，再整个decoded temp；即使codec判plain也可能已做全下载；logical_file_size无头时重复；每次HTTP range read独立解码（仅size cache） | 挂载场景不同range访问重复整raw+plaintext写入，用户随机打开大文件严重放大。现有raw loop遇空块break，未在同处要求exact stat.size；应严格短EOF拒绝。 |
| 非 WPS VFS write bridge.rs:609-659, mod.rs:113-139 | stage_http_body完整body temp→WorkspaceTransforms::encode_for_path额外whole wire stage→Store.publish；Local再抄目标stage。即使raw也系统temp→Local目标temp，重复整文件 | HTTP ingress是网络源，若必须adaptive预声明可有一次事务自有可重放输入，但不允许下游再建整wire spool或重复raw stage。 |
| Serve MOVE/COPY backend.rs:218-322 | MOVE先cap/native rename；Local file COPY一次最终sibling temp，但只检查源size/stat，无同物理ID/actual BLAKE3；remote cap.copy不支持时读完整local tmp再publish；copy+delete fallback删除源前仅size/stat | Local路径需共享源guard和目标独立BLAKE3/readback；remote fallback不应下载全本地，不能在源或目标身份未确认时删除。 |
| 非 WPS VFS rename bridge.rs:719-844 | 无native rename尝试，文件一律 download完整tmp→publish→delete；目录替换先copy_tree到远端staged目录，再删除旧目标，再copy_tree从stage到最终目录；失败保留stage但最终可能部分替换 | 可原子rename时却复制，目录替换双全量复制且先删旧目标，需优先native能力；不能安全发布则保留旧源/目标，明确拒绝，不随意退回危险copy-delete。 |

Serve Backend::write / remote_commit 的 Tokio writer lock 与 Direct .cloudsync-direct/write.lock（backend.rs:167-195, stream.rs:262-292）是发布者协作锁，不是占用用户源文件的数据排他锁。协议提交/namespace互斥不可随意删；应缩短为实际发布边界、不能在用户原件长持deny-share。已有 Store::serve_write_stream（remote_store.rs:2150-2171）专供SFTP/FTP，不是所有驱动的stream API；serve_native_move（2179-2195）按驱动能力判断，返回false代表缺乏保证，不是失败后重试信号。

## 最小共用修复顺序（拟实施）

1. **统一 bounded Store reader 与 decoder**：增加无完整临时文件的受控 Read 适配器，限定来源path/version、offset、length，按已有4/8 MiB或更小缓冲取range；exact短读拒绝/overflow拒绝，前后核对实际source identity或合法强远端generation、已有摘要。Local普通真实源复用共享 StableUploadSource，已授权hardlink/CFAPI按原scope，其他存储只采用当前能力，不凭stat等同强身份。任何变化不得给出错误成功。该reader不打开未授权link，不枚举额外目录。复用现有 TransformV2::decode_reader_bounded（SDK transform.rs:1654；解密后直接流向解压，不再有中间dec file）、统一 auto/self-description头探测及实际长度/协议。保持legacy codec/CSCOMP/Rclone格式兼容，缺密钥/验证失败不得降级raw。
2. **直接HTTP ingress与最终候选**：普通无变换Local使用现有同目录唯一候选，远程用existing multipart/conditional writer或认证远程临时对象+native move；VFS共享同一个目标stage helper，而非系统tmp→Local再复制。变换遇不可重放的一次性网络body时，只有在adaptive压缩预声明确实需要重放时保留唯一事务拥有的输入stage（并非已存在用户原文件的额外快照）；读此同一受控源一次计算实际明文BLAKE3，复用SDK streaming plan/PreparedStreamingUpload的有界证明与同nonce replay、直写唯一最终wire对象，不产生comp_spool、密文tmp、再publish复制。若要求完全无输入spool，则必须可重放的客户端协议或已声明codec；现有一次性HTTP无法先知道整文件压缩率又在末尾无副本改回raw，不可静默改变codec或无认证重放。rclone pair/split各成员以有界reader直接进最终候选，保现行data/meta/manifest语义，目标独立回读成功后才能提交逻辑指针；不可删除旧组后才尝试新组。暂不扩权V4写（现有生产直连catalog专用，Serve明示unsupported）。
3. **下载和随机访问**：Serve/VFS共同使用同一stream decoder。普通明文直接range；raw crypt若现有实现支持按block验证可安全直接解密指定范围，否则显式有界顺序解码；gzip及非seekable zstd随机定位天然需重新解码前缀或有索引，不能声称 O(1) 随机访问。首步 RangeSink 仅保请求区间，完整解码至EOF以验证长度/校验/MAC及现有逻辑BLAKE3，完成才返回，不写全plaintext；避免旧大文件每段都整落盘。顺序HTTP下载进一步用单decoder/session与有界stream，若必须首字节之前全对象确认，应先复核整内容再在不可变generation上replay或有逐块认证；不得默默改成先响应未验证整段。真实VFS可对顺序句柄保decoder/chunk cache（明确字节上限、generation绑定）；随机range允许有限重解码或seekableframe索引，绝不为了性能生成整raw/decoded文件。stat的CSCOMP头长度、crypt可推导长度及pair/V4元数据可直接使用；未知长度只计数不落盘，必要清楚报unsupported。
4. **MOVE/COPY**：共享 Store 安全复制/移动能力分派。优先已经验证native rename/copy，不在unknown信号后重复同一操作。Local COPY直接持原source guard流式写目标同卷唯一stage，actual BLAKE3与现有源/目标规则核对、真实读回，最终no-clobber/条件替换；不是再外部tmp。远端读取到远端临时/最终对象用 bounded StoreReader→writer；S3/WebDAV/FTP/SFTP/OD/GD依真实条件、native原子移动、提交证明选择。若不支持安全目录替换/源版本条件，先明确Unsupported、保留旧源和旧目标，不以stage树双copy+先delete作为回退。文件copy-delete只有目标实际完整内容确认和源同身份/当前generation仍匹配才删源；远端无法提供删除前版本绑定时保持pending/manual，不能由size或时间猜。
5. **公共边界**：优先共享 crates/base/src/storage_transforms.rs decoder/replay 与 remote_store.rs checked read/stream publish adapter，Serve与非WPS VFS只保各自协议入口、认证、scope、状态和条件。与CS Server、WPS bridge维护者避免并发重复写同模块。无全文件tmp仅是P0数据路径，不删除原有合法历史/未确认对象，也不取消产品由用户选择的外部rclone VFS cache策略；如外部客户端仍完整缓存，那是明确独立能力/压力测试，不冒称整个mount端到端零缓存。

## 验收要求

- 真实隔离 Local + 至少512MiB非稀疏源，统计实际目录峰值字节、进程文件读写计数、原件不创建额外快照、唯一最终stage同inode发布；可共享RO/RW闲置/目录允许，实际EX冲突延期，late edit拒绝，不阻止其他程序。
- Serve 与非WPS VFS合成真实HTTP PUT/GET/range/rename：raw、仅crypt、gzip/zstd、压缩skip、pair、split/V4读；断体/超长/短读、错误MAC/manifest member digest、目标冲突、scope变化、删除前源换inode、旧目录目标保留。独立真实后端仓位（仅合成授权fixture）再验特定能力；源与目标实际BLAKE3一致，未知结果保留证据。
- 多range：>256MiB压缩对象顺序/随机读取，记录峰值内存/磁盘、真实重复解码次数；无完整raw/decoded tempfile，绝不能只因fixture小就假称通过。无索引随机访问的性能和支持边界明确。
- 不将只读源码审计、生成夹具或跨编译宣称为真实网络/Explorer端验收；当前所有上述P0阻断均未实际修复。

实盘审计针脚：backend.rs 5B1BD202…/12165; stream.rs FE5981FB…/18441; preprocess.rs 6C84A2BC…/144894; vfs_mount/bridge.rs C4CE82D5…/49316; vfs_mount/mod.rs D4446DAF…/69659; remote_store.rs 939E27B4…/275273; storage_transforms.rs 01976A41…/60680; V4 manifest 7CDBA3EC…/182919; SDK transform ECC1E5C6…/160089。

### 独立候选实测（不是产品接入）

通用 ExactRead（callback 按已授权源/版本取精确range，Read实现限制每次≤8MiB，实际fixture≤1MiB）、RangeSink（只保请求区间，整逻辑流计数/BLAKE3/上界/EOF完成才返回）的隔离测试3/3：短读取、错误摘要/超界/overflow拒绝、准确交叉块range通过。隔离 Release 实际生成唯一 gzip wire 文件 537336972 B（非稀疏伪随机源直接生成，不先存整明文），使用实际共享 StableSource + ExactRead + MultiGzDecoder + RangeSink 解码逻辑 536870912 B；请求137MiB+17位置的2097183 B，整流长度/BLAKE3及range逐字节相符，结束源身份/USN及精确wire EOF通过，目录只有一个wire文件，未建raw/decoded临时副本。读取/解码3.523秒为本机写后缓存，不是冷盘、真实远端、所有codec或产品真实接口性能。该候选保留原先整对象验证后的range返回边界；随机跳转仍须实际重解码，不能冒称O(1)随机访问。

## r3 单对象读取主树窄接（2027-01-01 夜间）
- SDK additive `decode_self_describing_reader_bounded` 已实际 WPS SDK 定向编译/运行3/3（raw gzip保留、explicit legacy、CSCOMP/crypt多块认证、坏头/截断/尾缀/错误密钥与budget拒绝），旧 path API保留。新增 `TransformPolicyV2::decode_auto_reader_bounded` 与原path方法共享选择legacy提示、真实cached key及recorded crypt不能回落明文的原契约；新policy入口同独立测试定义待统一编译，本轮不另抢编译锁。
- `crates/base/src/store_stream_decode.rs` 共同 StoreRange callback reader 固定每4MiB最多一请求，bounded proof metadata（每4MiB 32B BLAKE3 pin，上限2M个、对应8TiB wire/64MiB proof）；first pass真实全部wire及完整逻辑解码/BLAKE3/EOF，保存的不是全文数据。第二次读取逐实际wire块校验，返回private slice前必须完整验证原全部raw block pins，或给相同已验证逻辑流做逐块pin replay、核对实际完整logical BLAKE3/len/codec/前后stat。弱stat（包含mtime空/相同）不能当作强generation，也不宣称排除对抗式ABA。现有Store::read必须按请求返回确切字节，短读拒绝。没有整文件磁盘副本，解码工作窗口由SDK预算限住；不把gzip/zstd随机范围说成原生O(1)。
- Serve 单对象 active/self-describing nonactive 的 `decode_single_to_temp` 两层临时文件移除。仅保留请求private range（最多128MiB，与原Store::read上限一致），独立验证wire后返回；逻辑大小走同计划和wire核验，不进旧完整明文磁盘cache。V4与rclone pair的历史cache/解码路径仍需单独改造。普通 raw fast path保持原有Range方式。Serve压缩随机访问仍需从开头解码，每个HTTP小range可能重复全流，后续一响应共享session或外部验证索引，不能暗示已经快。
- 非WPS VFS `decode_plan` 替代原raw+decoded两临时文件。小范围完整pin replay后返回private Vec；大范围先全stream验证再pin replay，固定1MiB BufWriter和2-slot channel，不缓存整个逻辑对象，SFTP序列化锁只包单个store read，不跨输出backpressure；最后非空chunk留置至最终proof/stat通过，失败丢弃，使Content-Length无法误报完成。原plain fast path保留。旧 `decode_to_temp` 测试已改用plan/replay。
- 实际隔离编入新生产adapter文件验证2/2自然0：真实512MiB合成非稀疏伪随机gzip sole wire537368257B，range2097183B；first full decode、独立wire回读和second decode replay（测试比较两种读取流程）墙7.320s，目录仅一个wire文件且范围字节精确。另真实同size/缺mtime的wire变化与短读都拒绝。该fixture用本地产生的gzip及真实本地 range closure，尚非完整Serve/VFS route/远端provider现场证据；SDK最新policy、core生产接线待下一统一构建与旧集成测试。
- 仍未闭合：Serve preprocess upload ingress/encode/publish重复磁盘副本、VFS普通 transformed writes 和目录rename临时副本、Pair/V4完整wire/plaintext spill；不得以单对象读取模块完成替代这些。

## 一次性 HTTP 输入默认严格单 stage（P0 无全量副本）

原有 exact-adaptive 压缩判断需要预先得到完整输入实际节约率是否达到 5%；真实可重读原文件仍使用公共 SDK `StreamingUploadPlan` 精确全流计数/验证，再流向最终表示，不新建一份逻辑源。不可重读 HTTP 输入若为了相同决策先完整保存 body，会产生逻辑源及最终表示两份全量文件，违反 P0；不再提供这类生产回退。

一次性已知长度输入默认 `bounded-prefix`（`serve --one-shot-compression bounded-prefix` 或公共配置 `transform_one_shot_compression: bounded-prefix`），最多缓冲 64 KiB 首部，按原扩展名/熵规则选择压缩或不压缩；选定后不再按整流节约率回退，因此首部可能不代表后段。`always` 显式固定压缩；两者采用公共 SDK known-length CSCOMP + rclone crypt，wire framing 与既有 decoder 兼容，不默开/关加密。显式 `exact-adaptive` 配置仍能解析，但需要独立已存在的可重读输入：一次性压缩请求直接 HOLD，禁止通过建全量临时源绕过；未配置压缩的 raw/crypt-only 路由不需要做压缩选择，不受影响。

目前严格单 stage 接入范围：Windows Local 的 fresh 单对象 crypt-only / compression+crypt，以及逻辑长度 >256 MiB 且物理名保持原样的 compression-only 单对象。普通 PUT 即使允许覆盖，也仅在实际目标不存在、原请求条件满足且实际物理目标/逻辑别名无冲突时走同一 native no-clobber；commit 再核验，竞争者不会被覆盖。压缩 HTTP 无准确 Content-Length 时 HOLD，不伪造或后改加密头、也不静默降级；crypt-only 无需明文长度头，保持已有能力。现存 transformed 目标替换、≤256 MiB compression-only（现有 rclone 数据/元数据 pair）、transformed multipart 的 begin/part/complete、pack/split/别名及其余未具备实际单 stage 发布能力的路由 HOLD，保留现存文件/会话，不回落完整逻辑 body NamedTempFile。未受转换影响的 raw 路径不变。

资格验收需实际 SDK 编码/解码，与真实原文件 exact-adaptive（包括小于 5% 的真实 fallback）分别验证，Local 512 MiB implicit-default body 中途/终态 native ID、最终逻辑 BLAKE3、唯一有效 receipt 和实际 temp/root census 全部通过；不能据此宣称全后端、替换、compression-only、split/pack、VFS/CF、Unix 等全部闭合。

若首部本身命中CSCOMP保留标识、RCLONE标识或当前legacy压缩codec标识，原始回退在透明解码时会产生歧义，因此已启用压缩的 bounded-prefix 使用已配置CSCOMP包裹原始内容（即使一般扩展名/熵规则跳过）；不重复读body，不改wire format。crypt-only 不静默启用压缩；其明文CSCOMP保留magic目前明确HOLD，避免发布后误解码，后续需共同codec元数据解除歧义。

### compression-only 大文件现有单对象格式

原 Serve 在未加密且选择压缩、逻辑大小 ≤256 MiB 时使用 rclone 数据+json pair；此片不借用 CSCOMP 改写小文件布局，仍需公共多对象原子发布及恢复资格。>256 MiB 原本是同名 CSCOMP 单对象或原始回退，已知 Content-Length、无别名/文件名转换/packing/split、fresh Windows Local 目标时复用上述唯一 encoded native inode。无压缩选择时独立验证 exact raw 长度；压缩时用已知逻辑长度明示 CSCOMP 头，原始保留标识按严格策略处理。commit 前完整 body、编码、wire seal/readback 已经证明逻辑长度与 final wire，commit 仍要求原条件、同一目标及实际 native receipt，随后精确 Single 映射/extent/加密标志；不在全局写入互斥范围再次完整解压和哈希只为了取已知长度。512 MiB 压缩命中与不命中必须分别以实际 body、旧decoder的 verified auto 路由、独立BLAKE3、阶段内与最终同FileID、实际临时文件census确认；阈值边缘及旧small pair明确HOLD并无journal stage。
