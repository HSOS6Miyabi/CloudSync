# OneDrive / Google Drive 不落盘上传约束

本设计针对 Windows 上真实文件锁冲突时上传延期、源文件不能因 CloudSync 被排他锁住、不得先在工作区或缓存完整复制一份原文件再上传的要求。普通源由公共 `upload_source::StableUploadSource` 管理；读取允许其他进程读、写、删除，不修改 ACL，不要求管理员权限，不试图关闭占用程序。兼容的只读、共享读写或目录打开本身不是 Busy，未知外部 PID 也不是等待依据；真实读失败/分享或区间锁冲突、无法确认源身份、实际已变化才分别处理。不要将「分享模式允许写」理解成原子快照：最终提交必须再确认实际传输的数据身份与源状态。

## 不复制的数据路径

- 普通未变换文件：已登记内容身份→共享源句柄→有界请求块→服务端。OneDrive 按实际请求块累积 BLAKE3、SHA1、SHA256、QuickXor，最后一个自动提交 PUT 前比较源登记 BLAKE3，再检查源及远端版本；服务器返回哈希或读回验证实际传输字节。Google Drive multipart 流最后一个数据块及尾部前检查 BLAKE3，resumable 则比较已确认前缀与最后待提交块，总体 BLAKE3 必须和登记身份相同。收到错误、提前完成或不可能的 offset 不得视作提交成功。
- 透明压缩/加密：`WorkspaceTransforms::stream_upload_for_path`/`prepare_upload_for_path` 共用 SDK additive `plan_streaming_upload` 与 `prepare_replay_blake3_only`，保留旧 SDK 路径接口；压缩自适应仅统计长度/比例，不产生压缩文件；已知源长直接写 CSCOMP header。准备流得到计划 wire BLAKE3 和 nonce 重放所需的有界块证明，按预加密长度动态选择 1–64 MiB、64 KiB 对齐的证明组，最大 262144 组（预加密流 16 TiB 上限），不预算 Drive 不需要的 SHA1。实际发送只消费一遍重放流，每个块必须匹配证明才可进入对应 nonce 加密。不能以相同 nonce 重新加密已变化的源。`UploadWire` 在最终区段返回给 HTTP 之前必须额外读 EOF、验证 producer 已完成，并比较原始计划与实际 wire BLAKE3；之后仍检查源身份。普通文件不产生原文或编码后的临时实体。
- `UploadWire` 仅保存最近一个请求区段的字节，单次窗口硬上限 64 MiB（OD 10 MiB、GD 8 MiB），重试/部分确认仅允许该窗口，不回放旧区段、不无限积累。Google Drive 变换及不可重放的分块来源走 resumable，即使体积较小，因为 multipart boundary 探测及请求重试可能重复读取。Google Drive 的 SHA256/MD5 来自同一输出流的实际新字节，重试不重复计入。
- `.strm`/`.strma` 不是真实普通文件上传快照，而是生成链接投影文本；最多 64 KiB 原文，采用内存自适应变换 API，不创建临时投影文件。超出上限明确延期/报错而不是落盘。
- Restic `BytesList` 已有的不可变内存分片可经 `UploadSource::from_parts` 共享；不拼接为一个完整 Vec，不落盘；相同的有界网络窗口及原生服务端校验仍适用。

## 占用与异常扫描

真实 Windows sharing/lock violation 与公共类型 Busy、Unknown、Changed 可延期；普通权限、网络和任意 I/O 不是占用证据。初始扫描单独记录不可读文件路径，不伪造摘要、不列为缺失。扫描不全时守住已知祖先、同物理身份的移动两端、已有基线的缺边，禁用不完整本地 census 上的 rename 优化；若同时遇到远端 ID 改路径或 Graph 强制 resync，先保留旧 cursor/基线，不做有歧义的结构操作。正常独立项仍可提交；延期项不完成变换重整任务，不触发 `sync_error` / 自动修复，用 `sync_deferred` 生命周期，在正常轮询中重新检查。

Google Drive multipart 的 HTTP 层会故意隐藏请求异常原细节，不能依靠其错误文本推断文件占用。仅实际本地请求体读失败、明确长度/原文摘要不符所产生的 typed deferred 证据，经同一请求内共享状态传回；真实服务端错误仍按原规则处理。用于预加密重放的 wire proof 不一致仍为独立完整性错误，不能一概诬成源变更。

## 维护与验收

勿为让旧 path-only API 能接入而放宽私有工作文件共享方式，勿在任何驱动悄悄退回全文件临时复制。若需要修改共同策略，请同时更新公共源 API 与所有驱动，保留存储格式、SDK 签名和用户数据安全边界。测试只使用合成文件及本地模拟 transport；真实账号的云端并发行为仍需要独立、明确授权的端到端验收。修改设计时更新本说明和 AGENTS.md 的导航项。

建议在 x64 Windows 常规工作树缓存执行：

```powershell
cargo cached-test --offline --features webdav-http3 --lib -j64 -- onedrive:: google_drive:: storage_transforms::upload_wire_tests deferred_scan_paths::tests
```

其中 `occupied_scan_leaf_is_explicitly_deferred_not_absent` 各后端测试使用隔离 NTFS 临时目录、合成内容和真实 Windows 禁共享文件句柄，不接触用户工作区；`held_source_*` 验证实际发送数据摘要与源身份不同步时拒绝最终数据；`sent_receipt_hashes_exact_blocks_with_optional_wire_blake3_reuse` 验证 Graph 的原生校验和与本地 wire BLAKE3 可一遍复用。单靠源码审阅或 SDK 测试不构成真实 Drive 服务验收。
