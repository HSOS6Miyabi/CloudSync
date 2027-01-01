# Managed Local 上传临时存储与非干扰源校验

此页记录普通对象及 Marker2/3/4 的 P0 整文件冗余落盘收敛。本文是实现边界说明，不是尚未完成的端到端验收报告。

* 普通对象：用户文件通过共享 StableUploadSource 打开，不持有拒绝其他程序写入、删除的独占句柄。原始未变换文件直接写入唯一目标 stage；变换输出在本候选的同卷对象目录生成，按物理身份无覆盖发布。需要压缩时先用有界 hash sink 测量是否值得压缩，复读并校验同一逻辑 digest，只生成选中输出；crypt writer 按 64KiB 块将压缩流直接加密，不落中间明文整文件。实际最终兼容单对象/双对象读回复用流式校验，双对象 sidecar 有显式内存上限，不再为发布前校验生成完整解码副本。
* Marker2：生成的 pack 是操作拥有、RAII 管理的 stage；本地同卷 repository 将同一物理 pack 无覆盖 rename 发布（必须持续保持单 NTFS link，避免触发既有防别名校验）。其他后端保留原有 PackStore 接口默认行为。异常回执不发生自动覆盖重放；外部用户源改由 StableUploadSource 观测。
* Marker3 当前受限选择路径：Raw 物理部件使用原源上的有界 offset/extent 读取，不产生全套独立准备部件；实际候选仍须写入其必要不可变目标文件。最终候选 Raw 认证条件下复查实际 marker、每个 part、whole wire/logical 强摘要到 sink，不重构整个临时逻辑文件。显式 Local Raw 读取复用同一 StreamingObjectStore 内部受控 immutable handle 能力：完整逐 marker/part/whole 认证后持原物理句柄回放，不重构全文 wire stage。泛型不提供 held reader / 非 Raw V2 尚保留内部 wire stage/decoder；不要把该分支描述为全部零中间落盘。
* Marker4：生成部件在同一卷以无覆盖 rename 发布，实际最终件独立回读摘要与 FileID。不同卷 journal 当前预检拒绝，不回退整文件复制。压缩选择的首遍输出进入 hash sink，第二遍只向最终分片 writer 写选中表示，crypt 直接位于压缩与 slicer 之间。发布候选的独立解码用共享原 importer 的 sink 模式，仍验证实际物理成员/分片/逻辑 EOF 与强摘要；对外显式读取 API 仍返回真实目标输出文件、FileID 和原 ImportReceipt。旧的物理输出证据 digest 域不变，新无落盘候选证据域独立标识，不能假装存在读回文件。
* 源安全：Busy/Unknown/Changed 都是延期/HOLD；事务边界完整复验，块级检查只核身份和原生元数据。内部生成且确证归属的 stage/不可变成员可持有保护句柄，不得将内部锁用于用户文件。若外部使用或修改发生在提交时，不能把旧观察写成新源已同步。
* 中断与兼容边界：同卷 rename 后 journal 中该部件不再有第二个物理副本；无效已占用目标不会因为缺少 stage 而被盲删；新增 journal 所有的部件 FileID 与公开 crypt header nonce，支持原始/压缩数据 wire 的有界损坏范围重生成，只改由已记录 FileID 证明属于本操作的部件，不重建全文；旧 journal 无充分所有权或 nonce 时仍 HOLD。在无法证实安全恢复时 HOLD。不同卷和旧恢复/异常分支需要持续隔离验收，不能仅凭源码推断恢复成功。只清理当次拥有且身份可复验的临时文件/空目录，不能递归清扫未知历史缓存或用户数据。

维护说明：验证应包括真实 NTFS 的 FileID、stage 数量、实际磁盘写入、busy/修改/截断、候选发布与异常恢复、不覆盖旧目标、Raw/Crypt/Gzip/Zstd、无中间全文，以及至少 512 MiB 的冷源生产规模验收。修改此契约时同时更新本页与 AGENTS.md 的导航；保留公开 Rust/Java SDK 旧接口和既有 wire format。
## 接收与历史替换的同对象发布约束（后续验收）

普通接收已采用消费式 `VerifiedObject`：转移原私有已核验临时名，关闭旧解码句柄、重新打开同一物理候选并核对 File ID、ACL、BLAKE3，再执行无覆盖句柄 rename；不是另建 `verified-decoded-copy`。仅移除该候选的 `TEMPORARY` 属性，保留其余属性；rename 派发前解除旧 `TempPath` 的盲路径清除。兼容格式替换可直接从真实不可变对象解码至同父目录、具有预期 ACL 的最终候选；读取期间不长时间握住用户现有目标的排他句柄，发布前短时重新核验旧对象。无法直接解码的旧格式或不符合所有权的候选不应回退到整文件复制。最新接收路径仍需完整真实回归。

历史替换的旧 `verified_history` 路径尚有整文件副本，不能视为 P0 通过。只对本身已验证具备私有 ACL、与私有 history 同卷、原始身份及摘要确切的对象，另行设计带代际标记的新事务：持久记录预期原 ID、ACL、BLAKE3、新候选 ID、父目录与 history 名；将原对象原子无覆盖移动到最终 history，再发布新候选。新目标未出现时仅在旧 history 仍是 exact old ID、内容与 ACL 严格匹配时回滚原位；新目标出现时确认两端身份后才更新基线。不能通过删除未知新编辑或重占路径完成恢复。既有旧 pending 仍按既有合同恢复，不混用新事务判断。无法直接安全移动的非私有 ACL 或不同卷应继续明确标为未闭合能力，不得悄悄以一次新全文副本冒充修复，也不得为消除副本而放宽历史访问控制。本段为实现/故障注入待办，不是已通过的新恢复协议。

阶段性真实验证（并非最新整合产物）：SDK transform 31/31 实际通过。旧共享 FD9311BD… 二进制中 Marker2 0/1（双link触发原有防别名校验）、Marker3 0/3（旧wire临时名校验与旧残留断言）、Marker4 0/3（旧只读句柄Flush导致发布前止步）。均如实保留失败证据；修正后最新统一二进制仍待编译及实测。
### 新历史事务的进一步收敛（2027-01-01 23:02，r3 后实现）

同卷历史替换应将旧文件原 inode 从工作区移至同父 quarantine，写完并核实新的唯一 stage 后才发布新文件；此时用户的旧 inode 仍完整，非额外复制。新建 `history_move` 事务有精确 FileID/ACL/BLAKE3/目标父目录与 history 父目录身份；不能先用旧 `verified_history` 生成副本。未发布新文件的中断只允许将未改 ACL 的精确旧 quarantine 原 inode 无覆盖回原位。发布新文件后，必须确认新目的 FileID/ACL/BLAKE3，再将精确旧 inode 移入最终归档，保留原内容，基线仅在两端都获证后更新。原有旧 journal 路径仍为保全已有证据所需，而非新操作选择旧全文复制。

已私有的旧对象可直接使用共用 `managed_local_security::rename_into_verified_directory` 到已验证同卷私有 history parent；后验再次验证物理 ID/内容/ACL。广 ACL 的原件不能直接移入私有目录假定目录足以保护子文件（绕过遍历权限时仍可能读到可访问的子对象）。设计为：在新目的已经验证发布之后，仅对确切旧 quarantine 的持有句柄执行私有 ACL 过渡，先持久记录动作及预期原/目标描述符，保护 owner/group，不改用户仍在使用的现行文件 ACL。实际私有 ACL/物理 ID/完整内容均获证，才移动到私有 history；否则保留旧原 inode 并 HOLD，不以旧 copy 回退。新目的被外部替换时不回滚覆盖、不删 quarantine；需要真实中断注入、ACL 自继承和非私有 ACL 的原生验证。上述仍是待实现的设计，而非 r2 已通过行为。
## 真机 r2 回执（2027-01-01 22:53:14 WVM）

统一 lib-test 二进制 SHA256 18C8EB734A62BB119023216B0AC3432F6D48A9287F7A972ACC014328ABF10797，143644672 B，统一编译自然退出 0。15 条针对性用例自然结束：14 PASS、1 FAIL（小型 torn-recovery fixture 错用 2MiB part 低于 standard min 4MiB，未发生产品数据修改；r3 已仅调整该测试参数 32MiB+17/8MiB，待重新运行）。重复执行的快速 Marker2/Marker4 子集不重复累计。

明确真实接受项：
- Marker2 首次真实本地 pack 提交与两种未知 ACK：同一 NTFS FileID 的发布、单链接、旧 stage 名消失、禁止重放，PASS。
- Marker3 本地 Raw 的 4MiB/8MiB 显式 profile、认证 selection、首次 baseline、冷读、no-clobber，以及私有组失败后清理和陌生同名/未知目录保留，PASS。8MiB 全链 debug 验收耗时较长，不能据此声称高性能。
- Marker4 Gzip+Crypt split、压缩后低于分片门槛、首次 attach 中断不重放，3/3 PASS（22.48s）；发布候选不创建全文 scratch readback.bin。另真实持有输出身份隔离检查通过。
- 生产规模 512MiB+17（536870929 B）crypt split 中断和 torn-part 恢复，独立实际 1/1 PASS（406.12s debug）。3 件已发布中破坏一件，复用两件、补发31件，按原拥有 FileID 重生成该损坏范围而不重建整份 wire stage；最终独立解密/逻辑摘要验证通过；现场仅最终33 data part+marker与小 journal 元数据，stage目录无残留。
- 生成 stage 原踪迹改占用测试：原 final 同 FileID 保留，旧临时名另一 FileID 的 sentinel 同样不被清理，PASS。
- 普通 Managed 上传真实首次移动/恢复身份不重复及 frozen recipe/unknown outbox 两专项 2/2 PASS（17.14s）。
上述测试均使用独立 synthetic NTFS fixture，不是生产用户数据。SDK独立实际 transform 31/31 PASS（既有 rclone格式与新 single-stage压缩/crypt回放）；此 SDK 结果绑定其相应独立二进制快照，不能替代后续统一 r3 验收。
独立 Windows NTFS ACL 原生方案实测（2027-01-01 23:11，未接生产）：`target/managed-history-move-acl-prototype-r1/acl-history-prototype.ps1` 实际自然 0、3/3。先在合成旧文件授予额外 Users 读取 ACE，移动到 quarantine 后模拟发布前中断并回滚，原完整 128-bit FileID、原 ACL 和内容摘要未变；重新移动旧原件、发布新文件，再对确切旧持有句柄执行 `SetKernelObjectSecurity` 仅改 DACL 为私有，实际完整 FileID、内容 SHA256、owner+group 始终不变；外部重新打开 old history 后仍是原物理身份/内容，整个目录只存在新文件和旧归档两个必要对象。该小型原生证据证明 DACL 过渡可行，不是生产 BLAKE3/持句柄相对 rename/完整 journal 中断验收；生产仍需用共享相对移动 API 与持久化精确条件，不接受任意路径并发覆盖。
23:17 临时独立 ACL 源规模继续升到实际非稀疏 536,870,912B：同一原生方案3/3自然0，实际 wall 18.26s（含随机源生成/多次 SHA256读取/身份和 ACL 验证）。真实只有新目标和旧原 inode 最终归档；未复制源，完全独立于产品构建缓存。日志 `target/managed-history-move-acl-prototype-r1/actual-512MiB.log`，不是全产品恢复事务已验收。
### 2027-01-01 晚：r4 实际回执与历史 MOVE r5 边界

单一统一 lib r4 `cargo cached-test --lib --features webdav-http3 -j64 --no-run` 自然退出 0（10m54s），真实产物 `target/debug/build/cloudsync/835737416cc7e25b/out/cloudsync-835737416cc7e25b.exe`，144479232 B，SHA256 `8F2522BFAE63FB2C20533C07B36A18FAC65491DBD224BA95872A964DB8F5D957`。更正原先小型 fixture 低于分块下限的测试配置，实际 NTFS 32MiB+17（33554449 B）原子分块提升/中断恢复 1/1 PASS、26.17 s、复用 2、仅重建/发送 3、无残留 stage。这不重复累计之前 512MiB+17 的独立实测。

历史 MOVE r5 主源码已实际合入，**尚未统一编译或运行集成故障矩阵**。新 Pending 元数据附加可选 history_move 计划（旧无字段 journal 仍可读）；Planned → PublishDispatched → NewVerified，提交后新件已不可逆地进入发布栅栏。新目标真实共享 reader 复验 ID/B3/ACL/当前 generation，才允许旧 quarantine 仅修改 DACL，不能改变 O/G。归档相对 held 私有 parent 不覆盖任何现存目标，旧完整 native 128-bit FileID、旧 B3 和 O/G/DACL 必须实物吻合。历史仅 MOVE，旧 inode 不删除；旧位置与 archive 同时存在、未知或不一致均 HOLD。真实用户文件始终 shared READ|WRITE|DELETE，待确认新件的内部独占 stage handle 一旦发布立即释放；内部 quarantine/archive 复用公共 StableSource，不将内部等待状态写入 Shell。旧 journal 只可读取已经存在的且认证的 archive，缺目标不再生成新整文件复制；恢复发现旧内容在原位才可清除对应未决项。Busy、Unknown、Changed 按共享 typed deferred，其他冲突保留实物不自动消除。

新增真实 NTFS fixture 定义分别断在 old MOVE 前、old MOVE后、new publish 后未知、DACL修改后、archive MOVE后 ACK前；每相位核对 baseline、原 ACL或预测私有ACL、旧/新完整 FileID、bytes、各路径；另将同内容不同 FileID 的两种并发 race 改为共享 rename 可成功但不能 ACK，不以阻止其他程序为通过条件。**仅定义与源码已落盘，仍待 r5 同一二进制验证**。

独立极小 native SDDL 对照（与上面的512MiB原型不同，不能替代真实产品测试）2/2 自然退出0：D:P 与 D:AI 初始 broad DACL，GetSecurityInfo(SE_FILE_OBJECT, O/G/D) 与 ConvertSecurityDescriptorToStringSecurityDescriptorW 同生产契约，预计算完整UTF16 356 B 与 SetKernelObjectSecurity(0x80000004) 后实物输出逐字节相同，实际 DACL control=P，O/G 保持、完整 FileID 与内容保持。证据：
`D:/Users/azusa/dot-cs-managed-history-move-scratch-20270101-r2/native-sddl/exact-sddl.ps1` 与 `actual-r3.log`。若任何真实平台/ACL 场景不满足完全匹配，必须保留 journal 与旧证据 HOLD，不降低校验。后续先运行五相位和既有真实 race/legacy 测试，再做本产品路径至少512MiB完整冷文件物理分配与 ID 证明，不重复为同一操作创造旧内容副本。
