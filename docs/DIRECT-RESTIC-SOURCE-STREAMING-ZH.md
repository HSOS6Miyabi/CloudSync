# Direct / Restic 无原始文件全文副本（实施与验收边界）

这份文档描述2027-01-01 WVM当前改动和实际证据。后续维护请同步更新本文件与AGENTS.md简短索引。请勿将源代码接线、旧快照PASS与最新全量或各个真实后端验收相混淆。

## 共享源和用户文件占用

- `upload_source::StableUploadSource` 是所有存储后端共用的真实文件版本防线：实际 Windows 句柄共享 READ/WRITE/DELETE，不获取排他的原文件快照、不强制用户关闭应用、不以存在只读/兼容句柄或未知PID为由阻断。数据从同一已验证物理对象读取；身份、元数据、源路径与已确认逻辑BLAKE3/大小不一致才延迟。
- 实际 sharing/读冲突由 typed UploadSourceError 传播（Busy/Changed/真实未知身份等）；普通I/O、远端不明确结果、权限和协议错误不被偷换成等待。Direct watch/Restic watch/CFAPI mounted通过共享 SYNC DEFERRED反馈暂缓重试，不发误导修复提示。
- Native Client、Direct 的公共 `clientdb` 部分观测保留不可读取旧path、祖先后代保护；缺失旧名可能是当前不可读的新rename目标，不完整census冻结absence导出的删除/rename/type removal，不影响独立合格新增/更新。Direct按pending排序游标逐页处理，未成功项保留，正常批次和独立成功项结算。
- Restic保持完整快照原子性，source typed wait不会生成缺少该文件的新快照；已经产生的健康pack可复用。现有 full/delta 都不发布未验证快照。未来若要先发布健康增量，必须只更改可证明存在的部分并保留blocked旧节点及精准pending，不能使用完整的changes::complete吞掉部分失败。

## Direct 上传

原 `verified_source` 把每个完整原文件复制到工作目录，再读取临时文件传输。现普通文件走 shared held source 而不是输入temp，读取实际payload时匹配已有scan的BLAKE3。只有显式将已有远端目录替换为文件的旧契约需要先完整验证内容；日常普通上传不会为了metadata admission额外全文读。可授权hardlink/自家完全驻留CF placeholder走相同接口和对应资格限制，不任意放宽reparse。STRM是新生成的小投影内容，不是原文件全副本。

压缩+加密的旧 `encode_for_path` 整文件编码副本已从Direct上传调用移除。共享 `WorkspaceTransforms::prepare_upload_for_path` 由SDK predeclared BLAKE3 streaming plan产生planned size/codec/digest；同一计划按B3 proof验证原始字节后单次流式重放，避免相同nonce加密未经验证变更内容；每次传输出站最多bounded window。协议预声明B3是Direct S3/WebDAV crash journal的重要证据，不能造假的预声明digest，也不能重新产生不同nonce的第二流来冒充原计划。

- Local新建使用实际目的地candidate inode，stage完整校验后精确无覆盖move；替换也直接写唯一目的地candidate。旧版peer归档原inode，而非先建立普通上传明文副本。
- FTP：原源或prepared wire直接STOR candidate，实际发送B3及已验证candidate readback，源再查后rename；不重新上传已消费proof的未知stream。
- WebDAV：bounded request body直接PUT远端candidate，stage B3强核验后通过原MOVE journal提交。旧WebDAV MOVE未决及S3 durable ambiguity仍真实HOLD，不用typed source wait掩盖。
- S3：小对象native条件请求，较大对象按bounded part逐流写，完整B3/源检查后完成原multipart；bidirectional保留conditional ETag及原journal和最终独立readback。历史备份旧远端对象不再完整下载到本地temp：按原强ETag读取有界range，同时条件PUT目标history，源强ETag/长度及完整digest检查并读回history receipt。
- SFTP Direct普通访问仍受原本global trusted confinement资格gate限制。未获真实remote confinement，不因为no-copy修改而放宽；prepared wire未资格的路径不回落旧全量temp。

## Restic和通用存储

Rustic已生成的加密immutable BytesList段不再额外写完整TEMP然后上传。Store::publish_parts复用 Bytes引用，不组装另一完整文件或全量Vec；Local实际目标candidate、FTP/SFTP remote candidate、WebDAV authenticated stage、S3 multipart、OD/GD native resumable transport分别使用原有合法目标提交边界。已验证原目标强digest和各协议必要独立读回仍保留，不用B3取代不等价的provider校验；实际B3对计划B3。OD/GD普通Store发布经共享held源，零字节/小投影probe不需输入temp。

Restic fully-resident自有CF placeholder通过exact source gate；clean自有placeholder使用现有repo reference复用，不下载。Dirty partial placeholder目前保守hold，未加入合法单文件hydration+identity binding，不整树自动recall/任意reparse读取。

## 尚未闭合

- Direct双向下载的known transformed wire_tmp→plain dec_tmp→actual stage，以及auto CSCOMP的旧多阶段逻辑仍需统一SDK bounded decode流式直接输出实际目的地stage。不能标记所有读写无copy。
- 未决random FTP/WebDAV stage可能因错误重试形成未绑定远端候选；需要首次写前持久绑定及仅清理准确own stage。绝不无条件扫描/删远端陌生stage。
- NAS/Server Windows fresh absent-file单stage创建、typed index/receipt及native relative rename验证见CS-SERVER-SINGLE-STAGE-UPLOAD-DESIGN-ZH.md；general replacement历史ACL/未知结果需继续资格，旧兼容路径不能计作P0发行通过。
- 新版统一源码目前仍有共享Cargo lock及最新runtime验收待完成；以上每个后端实际远端E2E不是由本地回归自动证明。

## 已实际验证（旧快照，不夸最新）

整库测试二进制 exact SHA256
`FD9311BDE40770C32D3EAEC56ED01280CACD12F5E9901AF1A90B2EFCD30271AF`（142624768B）。执行实测：
- 7/7合并：Direct stale EOF/byte drift原文件/无发布；512MiB真实Direct held源/单目的地；Local immutable parts两项；Server owner-private prototype 512MiB同inode及old移history/三个故障窗口/陌生同字节identity冲突。49.99秒。
- Direct真实双向动态压缩/转换roundtrip 1/1（2.93秒）。
- Restic真实Local incremental encrypted repo/旧排除保留1项通过；版本1外部CLI fixture未找到restic命令，不计外部oracle验收。
- Direct same metadata但B3变化真实上传、同字节不同generation重启HOLD、Local peer old archive保护3/3（4.05秒）。
- remote multipart/FTP digest长度与mismatch拒rename/S3 abortunknown/SFTP host pin等组件本地回归15/15（0.18秒，非真实endpoint）。

新增真实Direct shared read conflict/邻居继续/释放后retry，Restic delta保留旧完整快照/释放后恢复，Server一般fresh create typed pending/receipt故障恢复和512MiB exact quota测试定义待下一份最新exe。不得把旧快照成绩当作这些新增测试实跑结果。

## 2027-01-01 23:24 真回归及下步
r4统一exe SHA8F2522BFAE63FB2C20533C07B36A18FAC65491DBD224BA95872A964DB8F5D957，本席34/35实际通过，含Direct6/6、Local parts3/3（512MiB）、Restic8/8（其中512MiB实际源mmap守卫、增量及旧完整快照恢复、相同快照不重复、排除）、Server native relative rename/typed state metadata/512MiB实际生产absent-create。唯一失败为旧Server fixture直接普通inspect误拒受控双alias，仍须窄修实测。真实Restic typed error r2 fail在r4已PASS。独立512MiB mmap实测同文件ID和mtime不变但actual consumed B3与独立重阅B3不同；当前产品r4对实际streamed本地源保留compact generation token＋真实consumed B3，再重新合格源读取核验。Delta明确force=true避免已知dirty path metadata-only reuse；full path仍有旧parent-metadata reuse待收敛，清洁repo reference不应强制hydrate。Direct双向下载仍有wire/decoded两层中间文件，下一轮共用StoreDecodePlan完整wire B3与logical B3后，直接replay唯一最终私有stage，不能把该方案写成r4完成。

## 23:31–23:41 R5源改变与独立实际Rustic证明
Direct双向下载源已用公共StoreDecodePlan先sink计算精确wire B3（与prior DirectRemoteObservation对比）、logical B3/size先固定既有journal，再replay直接写唯一私有最终stage并readback；旧wire_tmp/dec_tmp两个全文文件代码移除。仅Direct使用已有4GiB logical上限，在公共bounded decoder实际展开中限制，而非结束后才判；其余合法调用保旧。新512MiB真实Local backend zstd/Crypt pull fixture将观察唯一stage峰值，等待同版实际编译/运行，不能提前宣称完成。当前预声明journal要求两次变换远端流读，无本地副本；后续可用durable owned UNBOUND→logical identity bind→publish 统一一次decode，避免额外网络读取。Remote range协议/真正第三方endpoint仍需验收。

Restic完整备份metadata parent shortcut真实重现：独立Rust使用同实际rustic_core 0.13.0（9079…）和合成512MiB共享RW mmap源，自然0；force unchanged处理真实repo tree相等并丢私有pending（snapshots=1）；修改同一文件映射内容且mtime不变，旧parent metadata匹配实际skip；force读取新真实内容并设置exact parent/parents，保存私有snapshot后发布（snapshots=2），实际repo恢复数据B3 10760af8…→46892ab1…。exe SHA56A3B24EE5D8A86D3A92526EFF280F0E8B5FA2B1AC09A1B11F04E33F3B3B1DAA；日志 SHA1772347A8371B0630173D64BF7C9D6B9C10D565E4203B69E6FC6FC598824F9D9。该真实Rustic独立原型证明修法及旧漏洞，不是产品full源码已改：当前R6冻结，仍需下一轮接force/full consumed proof并验证clean reference、排除/no-op和原发布恢复。
