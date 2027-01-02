# CloudSync 哈希选择、复用与迁移

适用于核心、存储驱动、Rust/Java SDK、Serve、挂载助手、桌面和打包链。对应 0.1.4 开发树，本轮包含破坏性变更。下列规则覆盖旧验收记录中的算法选择，历史第三方对照结果仅代表当时版本。

## 强制规则

1. **绝对禁止无意义地重复计算哈希。** 先明确结果的消费者、字节范围、顺序、版本与文件句柄。优先复用同一份已验证的回执。仅凭路径、时间戳或长度相同不能把旧摘要当作独立的提交凭据。
2. **2027-01-04 用户修订：内部默认只用 BLAKE3。** QuickXorHash 仅 OneDrive 实际服务端声明/协议所需，不再作为内部快速筛选首选。实际源码审查未发现自有采样 QuickHash 路径；不要为符合本条而新增扫描、抽样或辅助摘要。确有可量化收益且能用已有可信证据或原值比较完成最终独立复核、并确认整条链路不会再算 BLAKE3 或其他第二次内容哈希的自用非安全指纹，优先完整 XXH3-128（不作持久 ID、内容身份、认证或提交依据），并记录具体用途、完整调用链没有第二次内容哈希的依据和实际等价性/性能证据。若任何后续阶段仍须计算 BLAKE3 或其他内容哈希，则从一开始只用 BLAKE3，不先加快速筛选；最终复核使用既有可信证据或原值对照，不再另算内容哈希。任何非安全指纹相等都不能授权覆盖、删除、发布或免除验证。内容寻址、去重、完整性、恢复、提交、发布校验继续使用 BLAKE3。
3. 对相同字节域只算一次。单块复用整文件摘要。多块在同一遍读取中更新整文件和各块的摘要，按原始偏移顺序喂给整文件哈希。明文、压缩结果、密文、分块和打包对象可能属于不同字节域，不得用其中一个代替另一个。重开、恢复、独立远端回读、检测暂存文件被换掉等有独立证据价值的检查必须保留。
4. MD/SHA 默认不计算，仅限实际外部协议强制、签名/系统信任、确有安全理由的工具 bootstrap 限制、用户显式选中的兼容格式或有确切来源的历史格式读验/迁移。必须写清消费者，没声明就不初始化；SHA-1/MD5 不可被用于新的自有安全身份。禁止用老字段装新算法、伪造占位摘要、按长度推断历史算法或摘要失败后换算法重试。原有密码派生、签名、认证标签及第三方标准格式自带的 CRC、帧校验不属于可替换的内部指纹；Crypt 自用独立摘要如确有独立域必要性使用 keyed BLAKE3，不替代标准 AEAD/KDF/密钥约定。

5. 例外路径也**强制检测指令集并启用适用加速**。Rust 代码统一使用 [protocol-digest](../sdk/protocol-digest/src/lib.rs)。其他运行时和系统提供程序按[必要的 SHA 与 MD](CPU-ACCELERATION-ZH.md#必要的-sha-与-md)分别核实，不要在调用方重复探测或跳过校验。

## 用户已定的兼容选项与范围（需求，不等于全部实现已验收）

- CloudSync 新建向导询问 rclone/OpenList 兼容，默认不勾选；开启后 rclone 选 **MD5 或 SHA-1 之一**、OpenList 固定 SHA-256，只对实际写入格式附加对应一种外部摘要，同时保留 BLAKE3 权威身份。工作区建成后可修改未来写入偏好，但不得更改已有对象的真实格式、既有授权或旧对象读语义。已有配置不以默认 Off 偷换，未核验的 owner/write 能力应禁用或 HOLD；创建 seed 仅新配置一次性使用，运行时由实际 owner 的持久状态/CAS 授权，不从 Config seed 或外部自报字段推断权限。
- Restic 前处理器大类独立：创建向导询问是否兼容标准 Restic 工具，默认 Off。Off 为 **CloudSync 专用 BLAKE3 新仓库格式**，不可用标准 Restic 工具；On 为 **标准 Restic SHA-256 格式**。两种均强制仓库加密和密码，格式建成后不可切换。既有仓库只能通过真实格式、认证和身份确认后解锁，不静默转换、猜测或从 BLAKE3 回退标准格式。当前 native/standard 实现资格须分别验证；未完成时清楚提示不能创建对应格式。
- Serve/S3 默认使用 BLAKE3 或已核验的等价逻辑版本作为 opaque ETag，不为了生成 ETag 额外计算 MD5 或重读字节。实际 Content-MD5 请求、SigV4 所需 SHA-256、上游真实协议仍按规定核验。旧 multipart 仅依明确历史 schema/持久算法继续恢复；不得按 ETag 长度自动试算，未知保留。默认 native 压缩/分块读要求真实 BLAKE3；显式授权的历史外部格式读端才使用对应旧算法，先判定权限再读取 payload。相关实现与回归须按真实产物记录，不能由本策略文档宣称通过。
- Windows Installer 的 Inno 编译器与 Pascal 现无已验证的内置 BLAKE3，引导校验器自身仍由可信安装包内编译期 SHA-256 固定并在执行前核验。不能让尚未获信的校验器自证、用弱 CRC 替换或只比较 Publisher 名称。只有未来可信编译器内置 BLAKE3 等经等价验收后才移除该限例。Authenticode 签名/时间戳/证书指纹仍遵循系统信任协议；旧安装所有权/退役用确切历史 schema，不参与新安装默认路径。

## CloudSync 兼容偏好所有权与回执（维护契约）

- 统一值域是 `ExternalHashCompatibility`：`off`、`rclone_md5_open_list_sha256`、`rclone_sha1_open_list_sha256`。新建 CloudSync 配置的 `cloudsync_checksum_compatibility_seed` 是一次性创建输入，不是动态配置源。新建已真实注册的 Windows owner 在同一个 state.db family enrollment 事务中写入完整 policy + split generation 1；不可变 family 绑定保留创建 seed 证据，旧字段缺失不会在重启时推断为新创建，更不会覆盖已经保存的 split。实际运行唯一可写 authority 是同一 state.db 的 `LargeFileSplitPolicyV2.checksum_compatibility`。临时未入主线或未验收的 consumer 不得宣称可编辑。
- Direct S3 Route JSON 保留自己的实际 selection/catalog Binding、repo ID、owner incarnation、remote epoch 和 revision。它只是 owner 的完整 policy/split 投影：分别验证实际物理 owner 和 catalog Binding，比较全部政策字段（不仅兼容开关），绝不把一个 Binding 当另一个。已有对象由其耐久对象格式和实际回执解释；默认 Off 不是迁移命令。
- 未来写入偏好改变不等于内容或 split geometry 改变。`checksum_only_since` 的持久范围只可由确切 checksum-only CAS 推导，独立规则/格式/阈值修改清除。仅在实际不变 committed 对象的既有源 BLAKE3/身份复核时兼容原 revision；新写入、待决提交和其他授权仍使用当前确切 revision。不得为更改兼容开关重写老三标记/重传旧文件。
- 编辑已活动的 Direct S3 投影须复用既有 owner 写入边界及 external_config_edit 回执：实际 P6 catalog 原字节/物理 ID 和无待决证明，并保留原 route/config 的实际 native ID/ACL、旧新完整 bundle digest/代际和选择值。先保留持久 pending 并写唯一 metadata stage，再 no-clobber 按同父目录确认实际新旧文件，最后同一个 SQLite receipt 事务 CAS state.db 并清 pending。已有旧文件仅保留其原 inode 作证据，不复制用户 payload。任何未知、冲突、旧 provider 证据或读回失败均 HOLD，不能重新生成/覆盖证据。稀有明确编辑只短时间使用既有远端 writer 和内部 metadata lease；普通未启用分块同步路径不能新增每文件锁或哈希。
- 已获真实 native BLAKE3 内容/成员/清单证据时，不凭 MD/SHA 字段猜权限；旧外部格式确切选中一种算法才核对该声明，实际错误声明仍必须拒绝。历史多种兼容标记没有明确选中来源时 HOLD，不初始化多种摘要，也不删除既有数据。真正外部兼容读与自有 native 默认读分开。Crypt 自用 V4 key identity 为派生密钥上的版本化 keyed BLAKE3（用途分离），不能持久化快速口令哈希；旧加密未知回执保留待明确迁移。标准 Rclone crypt 的 scrypt、密文和 AEAD 不变。
- 本节说明目标实现边界，非全部路径已验收证明。验收必须分别记录真实新建 owner、SQLite CAS 与 native metadata 跨文件故障、现有 P6 真实 loopback 不重传、未知 pending 负例，以及对旧对象/外部格式的明确读取证据。无实际生产支持或资格时 UI 保持 HOLD。

## 代码路径与选择

| 路径 | 实际用途与处理 |
|---|---|
| [扫描与清单](../crates/base/src/model.rs)、[索引](../crates/engine/src/index.rs)、[对象打包](../crates/formats/src/immutable_pack.rs) | 未变化条目按原身份规则复用，避免为读取摘要触发按需文件下载。内容、清单及对象 ID 用 BLAKE3。单块在确认 EOF 后直接复用块摘要。打包时成员与包体分别验证。 |
| [OneDrive](../crates/drives/src/onedrive/hashes.rs) | Graph 提供的 QuickXorHash 按流更新，只核算服务端实际声明的摘要。强身份仍由独立的 BLAKE3 或受信版本证据提供。 |
| [Compress 编解码](../sdk/rust/src/transform.rs)、[流式编码](../sdk/rust/src/transform_streaming_large.rs) | 新元数据保存明文 `blake3`。读旧 `MD5` 仅限明确的外部兼容或可信旧格式授权，沿用其约束；缺失、歧义和不匹配拒绝，native 默认不回退。无预先内容身份的新锁定源可边压缩边生成 BLAKE3，已知身份入口始终对照调用方提供的值。压缩无收益需重新生成原始暂存文件时，复核第二次读取。Crypt 的密钥派生、加密与分块认证未改。 |
| [Chunker](../crates/base/src/large_file_chunk.rs)、[流式导入导出](../crates/formats/src/large_file_streaming_chunk.rs) | 默认关闭额外的 MD5/SHA-1。受管对象用清单记录 BLAKE3，独立 CloudSync 分块可用元数据 `blake3`。重组器同时检查外部声明与可信预期，外部自报摘要不会提升为可信凭据。兼容模式显式请求的 rclone 或 OpenList 标记按需计算。物理成员、组和逻辑回执不再都附带 SHA-256。 |
| [V2 准备](../crates/formats/src/large_file_chunk_prepare_v2.rs)、[V2 回读](../crates/formats/src/large_file_chunk_read_v2.rs)、[Direct 冷读](../crates/direct/src/direct_s3_split_readonly_digest_v2.rs) | 保留范围、长度、块、标记、BLAKE3、文件身份与远端版本验证。校验一种兼容算法不再连带计算全部三种。 |
| [Rust SDK](../sdk/rust/src/client.rs)、[WPS](../crates/wps/src/wps/sync.rs) | 上传体证明、分块会话与读取回执复用 BLAKE3。WPS 文件 SHA-1、秒传请求、直传票据和分块 Content-MD5 按接口要求计算。无需秒传的普通新文件分块路径跳过整文件 MD5 和 SHA-256。 |
| [Java SDK](../sdk/java/README.md) | 本地同步状态 v2 保存 BLAKE3，WPS 比对所需的 SHA-1 随相同读取更新。旧本地状态只有通过本地内容校验才迁移。 |
| [Serve](../src/serve/)、[挂载](../src/vfs_mount/)、[Go 助手](../mount-helper/) | 新分享令牌、浏览器续传指纹、缓存与虚拟标识用 BLAKE3。分享口令使用独立的 scrypt。S3 ETag 为 opaque，不要求默认 MD5；实际 Content-MD5 / SigV4 按协议。Restic 根据不可变的真实仓库格式选择 BLAKE3 或标准 SHA-256；第三方格式要求仅在明确兼容授权下保留。局部随机读取无法宣称验证了整个对象。 |
| [发行](../scripts/package_release.py)、[更新](../src/update.rs)、[安装器](../windows/installer/) | 发布文件用 BLAKE3。更新时同一次下载校验发布摘要及 GitHub 提供的独立摘要，执行前仍核验签名和发布者。Inno 的引导验证器由内置 SHA-256 固定，后续内部文件由该验证器计算 BLAKE3。 |

### S3 协议例外的实际依赖边界

- 锁定 OpenDAL S3 0.59.5：`checksum_algorithm`（同义配置 `aws_checksum_algorithm`）未设置时默认 None，不为普通或 multipart 对象体计算额外 MD5、SHA 或 CRC；显式支持的单选为 CRC32C 或 MD5，MD5 不适用于 multipart。Serve 原生 multipart 不忽略上述明确配置。来源：依赖 `backend.rs:900`、`core.rs:372/1014`。
- 锁定 reqsign-aws-v4 3.5.0 接收请求头而不读取请求体；未指定 `x-amz-content-sha256` 时既有行为为 `UNSIGNED-PAYLOAD`，SigV4 请求认证仍需 HMAC-SHA256。此为 [AWS S3 签名协议](https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sig-v4-header-based-auth.html) 支持的模式，不代表所有兼容服务或 [要求签名内容的 bucket policy](https://docs.aws.amazon.com/AmazonS3/latest/developerguide/bucket-policy-s3-sigv4-conditions.html) 都支持。现有显式 HTTP endpoint 路由不是 TLS 资格；未新增弱化签名、协议或 TLS 的自动切换。真实服务能力未探测，不满足请求时不得偷偷回退。
- OpenDAL 的 DeleteObjects 请求对小 XML 控制体计算 [协议要求的 Content-MD5](https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjects.html)，不等于计算对象内容的 MD5。AWS 服务端自行生成的 CRC64NVME 不代表客户端新增哈希。用户请求的 CloudSync 内容 BLAKE3、独立回读及对象身份条件保持原样，不能用 opaque ETag 或签名代替内容证明。
## 兼容性与升级顺序

- 先升级所有读端，再允许写入新格式。新旧软件混用可能导致旧读端拒绝元数据或无法确认其完整性。升级前用旧版本完成或核对未完成的提交，保留原始数据、工作区状态和回执，禁止通过删除日志消除阻塞。
- `RcloneObjectMetadata.md5` 由字符串变为可选值，新增可选 `blake3`。新写入不使用 `MD5` 字段。独立分块的 `RcloneMetadata` 增加可选 `blake3`。公共 `Plan::reassemble` 的 `hashes` 只返回外部声明的算法，整文件摘要读 `blake3`。不承诺第三方工具识别新的 BLAKE3 字段。
- 流式 V4 公开类型、Direct 回执、受管数据证明及测试流的返回值移除了冗余 MD/SHA 字段。旧严格清单、旧 Direct 证明和部分旧选择记录无法直接复用，不能手改字段继续提交。涉及这些对象的现有仓库在升级前需要旧版导出可验证的原始数据并另行验证新版导入，未实现全库自动迁移。旧格式的历史压缩文件可读不等于旧仓库清单可直接恢复。
- Rust WPS 回读、分块会话及回收站接口的自有内容摘要改为 BLAKE3。旧的同作用域未决分块日志或无法判定的旧记录会阻止重放。Java 状态 v2 不能依赖旧客户端读取。详见 [Rust SDK](../sdk/rust/README.md) 和 [Java SDK](../sdk/java/README.md)。
- 新安装包校验文件为 `.exe.blake3`，便携包为 `portable.blake3`。旧更新器只查找 `.sha256`，首次升级需要手动安装经验证的新版本。旧版渲染器授权、部分选择回执须重建。Windows 安装器仅在明确受拥有者验证的旧 generation/退役 schema 保留历史验证路径；正常新安装 v2 BLAKE3 不回退。请勿把旧校验文件改名冒充新格式。
- Serve 的旧分享保留读取验证。浏览器旧续传缓存未带新版指纹时需重新上传对应分片。挂载缓存只复用可确认归属的历史恢复目录，缺少归属证据时应保留原目录并单独处理。

## 性能证据与回归

Windows Server 2025 x64，Xeon Platinum 8160T，未暴露 SHA-NI。32 MiB 内存输入按 64 KiB 更新，9 次取中位数。QuickXorHash 2.943 ms，BLAKE3 8.201 ms，MD5 78.085 ms，SHA-1 77.987 ms，SHA-256 201.849 ms。128 B 小输入下 QuickXorHash 418.3 ns，BLAKE3 233.8 ns。这些是历史合成 CPU 测量，不代表端到端同步加速比，也不是继续把 QuickXorHash 当内部筛选算法的建议。尚无 XXH3-128 的实际自用热点证据，不据此新增计算。原始本地回执位于 `target/avx-audit/crypto-bench-v10.log`。

测试应覆盖空文件、单块、多块、跨缓冲边界、声明的摘要组合、损坏和截断、暂存重开、跨语言向量、旧记录拒绝重放。新增调用先确认是否已有同一份结果，先验证字节域与来源，再决定复用或独立计算。

### 0.1.4 开发树本地验收

Windows Server 2025 x64 的 `release-fast` 主程序及 Windows 桌面目标构建通过。核心定向用例去重后通过 60 项，另有 3 项按原要求跳过。受管导出按短临时路径运行。Rust 协议固定向量和独立 MD5 通用版对照通过。P5、P6、Direct 性能、R2.3、R2.4 五个集成目标只做了 `--no-run` 编译。没有执行真实云端提交、历史仓库全量迁移、安装升级、正式签名或 ARM64 实机验证。
