# CloudSync 哈希选择、复用与迁移

适用于核心、存储驱动、Rust/Java SDK、Serve、挂载助手、桌面和打包链。对应 0.1.4 开发树，本轮包含破坏性变更。下列规则覆盖旧验收记录中的算法选择，历史第三方对照结果仅代表当时版本。

## 强制规则

1. **绝对禁止无意义地重复计算哈希。** 先明确结果的消费者、字节范围、顺序、版本与文件句柄。优先复用同一份已验证的回执。仅凭路径、时间戳或长度相同不能把旧摘要当作独立的提交凭据。
2. 内部只选 QuickXorHash 或 BLAKE3。快速排除不相同的大对象且有后续复核时优先 QuickXorHash。需要确认相等、内容寻址、去重、恢复、提交、发布校验时选 BLAKE3。已有 BLAKE3 或必算 BLAKE3 时禁止再加一遍快速筛选。QuickXorHash 相等不能授权覆盖、删除、发布或跳过验证。
3. 对相同字节域只算一次。单块复用整文件摘要。多块在同一遍读取中更新整文件和各块的摘要，按原始偏移顺序喂给整文件哈希。明文、压缩结果、密文、分块和打包对象可能属于不同字节域，不得用其中一个代替另一个。重开、恢复、独立远端回读、检测暂存文件被换掉等有独立证据价值的检查必须保留。
4. MD/SHA 限于外部强制协议、签名、系统信任与旧格式读验。必须写清消费者，没声明就不初始化。禁止用老字段装新算法、伪造占位摘要或对失败结果降级放行。原有密码派生、签名、认证标签及第三方格式自带的 CRC、帧校验不属于可替换的内部指纹。

5. 例外路径也**强制检测指令集并启用适用加速**。Rust 代码统一使用 [protocol-digest](../sdk/protocol-digest/src/lib.rs)。其他运行时和系统提供程序按[必要的 SHA 与 MD](CPU-ACCELERATION-ZH.md#必要的-sha-与-md)分别核实，不要在调用方重复探测或跳过校验。

## 代码路径与选择

| 路径 | 实际用途与处理 |
|---|---|
| [扫描与清单](../crates/base/src/model.rs)、[索引](../src/index.rs)、[对象打包](../src/immutable_pack.rs) | 未变化条目按原身份规则复用，避免为读取摘要触发按需文件下载。内容、清单及对象 ID 用 BLAKE3。单块在确认 EOF 后直接复用块摘要。打包时成员与包体分别验证。 |
| [OneDrive](../crates/drives/src/onedrive/hashes.rs) | Graph 提供的 QuickXorHash 按流更新，只核算服务端实际声明的摘要。强身份仍由独立的 BLAKE3 或受信版本证据提供。 |
| [Compress 编解码](../sdk/rust/src/transform.rs)、[流式编码](../sdk/rust/src/transform_streaming_large.rs) | 新元数据保存明文 `blake3`。读旧 `MD5` 时沿用其约束，缺失、歧义和不匹配拒绝。无预先内容身份的新锁定源可边压缩边生成 BLAKE3，已知身份入口始终对照调用方提供的值。压缩无收益需重新生成原始暂存文件时，复核第二次读取。Crypt 的密钥派生、加密与分块认证未改。 |
| [Chunker](../crates/base/src/large_file_chunk.rs)、[流式导入导出](../src/large_file_streaming_chunk.rs) | 默认关闭额外的 MD5/SHA-1。受管对象用清单记录 BLAKE3，独立 CloudSync 分块可用元数据 `blake3`。重组器同时检查外部声明与可信预期，外部自报摘要不会提升为可信凭据。兼容模式显式请求的 rclone 或 OpenList 标记按需计算。物理成员、组和逻辑回执不再都附带 SHA-256。 |
| [V2 准备](../src/large_file_chunk_prepare_v2.rs)、[V2 回读](../src/large_file_chunk_read_v2.rs)、[Direct 冷读](../src/direct_s3_split_readonly_digest_v2.rs) | 保留范围、长度、块、标记、BLAKE3、文件身份与远端版本验证。校验一种兼容算法不再连带计算全部三种。 |
| [Rust SDK](../sdk/rust/src/client.rs)、[WPS](../src/wps/sync.rs) | 上传体证明、分块会话与读取回执复用 BLAKE3。WPS 文件 SHA-1、秒传请求、直传票据和分块 Content-MD5 按接口要求计算。无需秒传的普通新文件分块路径跳过整文件 MD5 和 SHA-256。 |
| [Java SDK](../sdk/java/README.md) | 本地同步状态 v2 保存 BLAKE3，WPS 比对所需的 SHA-1 随相同读取更新。旧本地状态只有通过本地内容校验才迁移。 |
| [Serve](../src/serve/)、[挂载](../src/vfs_mount/)、[Go 助手](../mount-helper/) | 新分享令牌、浏览器续传指纹、缓存与虚拟标识用 BLAKE3。分享口令使用独立的 scrypt。S3 兼容 ETag、restic 对象名以及第三方文件格式要求单独保留。局部随机读取无法宣称验证了整个对象。 |
| [发行](../scripts/package_release.py)、[更新](../src/update.rs)、[安装器](../windows/installer/) | 发布文件用 BLAKE3。更新时同一次下载校验发布摘要及 GitHub 提供的独立摘要，执行前仍核验签名和发布者。Inno 的引导验证器由内置 SHA-256 固定，后续内部文件由该验证器计算 BLAKE3。 |

## 兼容性与升级顺序

- 先升级所有读端，再允许写入新格式。新旧软件混用可能导致旧读端拒绝元数据或无法确认其完整性。升级前用旧版本完成或核对未完成的提交，保留原始数据、工作区状态和回执，禁止通过删除日志消除阻塞。
- `RcloneObjectMetadata.md5` 由字符串变为可选值，新增可选 `blake3`。新写入不使用 `MD5` 字段。独立分块的 `RcloneMetadata` 增加可选 `blake3`。公共 `Plan::reassemble` 的 `hashes` 只返回外部声明的算法，整文件摘要读 `blake3`。不承诺第三方工具识别新的 BLAKE3 字段。
- 流式 V4 公开类型、Direct 回执、受管数据证明及测试流的返回值移除了冗余 MD/SHA 字段。旧严格清单、旧 Direct 证明和部分旧选择记录无法直接复用，不能手改字段继续提交。涉及这些对象的现有仓库在升级前需要旧版导出可验证的原始数据并另行验证新版导入，未实现全库自动迁移。旧格式的历史压缩文件可读不等于旧仓库清单可直接恢复。
- Rust WPS 回读、分块会话及回收站接口的自有内容摘要改为 BLAKE3。旧的同作用域未决分块日志或无法判定的旧记录会阻止重放。Java 状态 v2 不能依赖旧客户端读取。详见 [Rust SDK](../sdk/rust/README.md) 和 [Java SDK](../sdk/java/README.md)。
- 新安装包校验文件为 `.exe.blake3`，便携包为 `portable.blake3`。旧更新器只查找 `.sha256`，首次升级需要手动安装经验证的新版本。旧版渲染器授权、部分选择回执须重建。Windows 安装器保留历史版本验证路径。请勿把旧校验文件改名冒充新格式。
- Serve 的旧分享保留读取验证。浏览器旧续传缓存未带新版指纹时需重新上传对应分片。挂载缓存只复用可确认归属的历史恢复目录，缺少归属证据时应保留原目录并单独处理。

## 性能证据与回归

Windows Server 2025 x64，Xeon Platinum 8160T，未暴露 SHA-NI。32 MiB 内存输入按 64 KiB 更新，9 次取中位数。QuickXorHash 2.943 ms，BLAKE3 8.201 ms，MD5 78.085 ms，SHA-1 77.987 ms，SHA-256 201.849 ms。128 B 小输入下 QuickXorHash 418.3 ns，BLAKE3 233.8 ns。这些是合成 CPU 测量，不代表端到端同步加速比。原始本地回执位于 `target/avx-audit/crypto-bench-v10.log`。

测试应覆盖空文件、单块、多块、跨缓冲边界、声明的摘要组合、损坏和截断、暂存重开、跨语言向量、旧记录拒绝重放。新增调用先确认是否已有同一份结果，先验证字节域与来源，再决定复用或独立计算。

### 0.1.4 开发树本地验收

Windows Server 2025 x64 的 `release-fast` 主程序及 Windows 桌面目标构建通过。核心定向用例去重后通过 60 项，另有 3 项按原要求跳过。受管导出按短临时路径运行。Rust 协议固定向量和独立 MD5 通用版对照通过。P5、P6、Direct 性能、R2.3、R2.4 五个集成目标只做了 `--no-run` 编译。没有执行真实云端提交、历史仓库全量迁移、安装升级、正式签名或 ARM64 实机验证。
