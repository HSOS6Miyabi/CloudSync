# WPS 普通上传无全量本地副本（2027-01-01 P0）

## 问题与旧数据边界
旧普通 WPS 上传先将用户源文件写入 work 临时文件，再全量复制到 `index/wps-upload-history-v1/<32hex UUID>.revision`；成功只确认 SQLite row，不删除归档。归档通常是明文原始逻辑字节，不是可随意清空的下载缓存。在未确认上传、远端版本争用、基线落盘中断时它可能是唯一恢复证据。旧文件和旧索引记录不迁移、不清理。

## 新普通上传
- `crates/base/src/upload_source.rs` 共享非干扰源资格：允许共享读写删除、不干扰外部程序；已知实际分享冲突/身份变化延迟，不将只读、目录句柄或占用探测不确定本身当成绝对拒绝；同一真实文件身份与元数据重新检查。批准硬链接、真实本产品完全驻留 CFAPI placeholder 使用专门资格；任意重解析点不可放行。
- `crates/wps/src/wps/sync/transfers.rs` 普通源从该句柄按流预计算 BLAKE3/SHA-1，不写全文件快照。虚拟 .strm/.strma 内容是生成表示，不是用户文件复制；现直接有界内存（16KiB本地投影上限）走原自适应 codec，SDK实际提交前再检查投影bytes及file_key，不再写投影临时文件。已存在的同字节远端对象仍按原身份规则采纳。SDK 输入真实源，提交前及返回后再检查。
- `sdk/rust/src/client.rs` additive live-source API 保持老方法签名。普通 direct 实际发送流的 BLAKE3 与长度必须匹配；rapid、direct、block 在最终可见提交前调用源验证。串行 block 每段预读和实际传输都比较 BLAKE3、MD5及长度；并行段窗口持有不可变字节。
- 变换时先以 `StreamingUploadPlan::prepare_replay` 完整校验逻辑输入、产生确定的 wire digest/长度与有界 proof 元数据，再以一次 consuming 第二遍流传输，无 plaintext/wire 文件副本。加密重演只有逐组压缩后明文字节证明相等才允许同 nonce 加密，变化即拒绝；不借 nonce 重新编码不同明文。direct 最终 chunk 前强制验证 EOF；block 窗口限定 64MiB，wire BLAKE3/完整 EOF 后才 merge/commit；提供者需要超出窗口的单段则 HOLD。Rapid hit 以已完整预飞证据及最终源资格为准。
- `wps_upload_revision` 原 DDL 不变；新增 `wps_meta.upload_source_v2_<id>` 与短小独占 `wps-upload-source-v2/<id>.json` witness，先于可见提交；成功和明确未提交在事务完成后仅退休该实际归属、逐字节匹配的 v2 证据文件，错误保留。DB loss 时 pending witness 禁止盲目重建。新 `upload_wire_v2_<id>` 区分逻辑明文 digest 和实际 stored codec、size、SHA1、真正 remote file/version。新 baseline 仍引用元数据 revision，不伪装物理归档。
- 旧物理归档仍被旧恢复路径保护。新 pending 要求实际 commit receipt、当前逻辑源精确内容、远端身份及 checksum 独立复验才结算；未知保留，不重放。纯明文缺 checksum 可用 SDK exact current version readback 直接流入 digest sink；变换或其它未知条件若缺资格则 HOLD。metadata-only 历史不冒充 legacy archive。
- 本机上传后未再修改、云端又有更新版本时：下载前先查 WPS 历史中是否仍有本机上传的版本（版本号与存储 SHA-1）。有则正常替换；完整列表中确实没有、或服务端没有历史接口，则把本地旧文件同卷改名（不覆盖）为 `.cloudsync-retained` 下可见的冲突副本，再放入新版本；请求失败或列表不完整时本轮不替换、不下载，下轮重试，不影响其他文件。每次替换都有一条持久记录，可用 `wps-replaced` 查看；记录和旧版本都不会自动删除，中断后重启会完成或撤销。上传后本机又修改过的，按普通冲突处理（修改内容成为冲突副本）；本机已删除的，只有云端更新的版本才会下载。不产生第二份整文件副本。
- 显式 saved-seed 测试写入模式旧专用双落盘资格未迁移，当前新上传 fail-closed；已存在的历史下载/恢复不删、不改。Standalone 老 SDK 普通 path/held/memory 兼容入口亦已迁移；当前源级实现与实际整体验收分开，不能仅凭代码称通过。

## 其他实际可达路径（22:25 源级）
- SDK standalone Path 入口共享 StableSource::open_caller_path，保留普通 hardlink 兼容、拒绝重解析，普通无变换由既有协议单次 prehash + 实际 body proof；变换走原 relative_path 规则及可选压缩流。同一 held-stage 旧 API 复制句柄而不是字节副本，保留双 digest 资格。正响应后发现源变化返回显式 PostCommitSourceUncertain，携带真实候选响应、不链接 pre-commit deferred 错误，调用方须核对而非重发。
- SDK 内存 upload_bytes 和 connection-test 直接走独立 Memory variant；已有输入是内存，不增加整对象磁盘临时文件。大内存输入仍使用 multipart、保 bounded part window 和确认；seed-only 权限路径独立。
- 受控 per-path policy（显式 opt-in）：原 clear archive 和 wire-stage 两份全量落盘均取消，严格 codec plan 不使用普通 adaptive entropy 跳过；新 metadata arm 在 DB 事务内保存源身份、逻辑及 wire digest，正响应与远端精确 ID/version 绑定；cold-readback 经 digest sink 不写 wire 文件。历史 .revision 恢复保留；新 metadata-only 复启需要原源同身份/同字节与已保存正响应、远端独立 exact wire equality，缺则 HOLD 不 replay。原 cross-policy remote reencode move 未有严格远端流式输入资格，先 HOLD、保源不删除，不恢复旧完整 clear stage。
- Remote preview pack 是真实新生成输出，但旧 LocalStagingPackStore 确实曾再次全量复制 sealed pack。已改用共享 owned Stage 契约，Windows 同卷 no-clobber move + 物理 ID/digest复核，Linux no-clobber hardlink 同inode，不产生第二份物理 payload。原 Stage Drop只清旧名，不删已移动对象。已在内存的 sealed manifest/head 直接 raw SDK upload_bytes，取消仅供上传的额外临时文件。原 preview 业务的远端证据与发布契约保留。
- WPS WinFsp bridge 真实 SDK adapter 直接使用最终用户写 stage（不是再复制），其未知正响应不能触发旧 404/409 mutation retry；真实 WinFsp 全链未验收。
- WPS 普通扫描使用公共 deferred map：真实占用不伪装文件消失，保 exact、祖先、子树和可能的 strm/strma 投影；独立健康文件仍可传输，暂停依赖完整视图的重命名、删除、恢复及复杂 namespace 变更。公共 waiting/clear hook 只清先前真实 Busy 且再验证同身份/大小的记录。

## 验收
- 本文不代表已发布。22:02前 WVM cargo check --offline --locked --lib --features webdav-http3 -j64 自然0（含锁等待13m25s，362 warnings）；后续已知长度接口及最新变换解码需重编。SDK EOF单测实际自然0 1/1（此前22:12构建），首次512MiB/metadata test编译曾分别被共享Ioctl feature及其他席 moved object错误阻断；已通知负责席，22:28 SDK复编实际自然0、EOF单测1/1（172 filtered，22:21 binary早于最后postcommit/memory/scan变更）；同轮全树check natural101，仅因邻席未写完 server_single_stage 模块 E0583，无当前SDK编译错误。最新完整 check/Windows owned-loopback 两个512MiB（plain block、半压缩+crypt block）需在邻席模块完成后重新运行，仍未称实际上传成功；测试覆盖5ms scratch high-water观察与归档缺席。禁止调用真实账户做测试。
- 真实 CFAPI 驻留编辑、跨进程 Busy 等待及竞态、provider 缺 checksum、远端更新冲突和失败恢复的全链实际检查仍应单独记录。