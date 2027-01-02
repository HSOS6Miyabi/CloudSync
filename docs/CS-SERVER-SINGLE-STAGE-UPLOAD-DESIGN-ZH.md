# CS Server 单数据阶段无全文中间复制：P0待验证方案

状态：实际Windows私有同ACL目录单inode primitive已落 `crates/engine/src/server_single_stage.rs`，SQLite FULL durable intent/receipt与native无覆盖move；并已源码接入Windows native fresh absent-create的typed Index pending/receipt。一般replacement及WebDAV仍未闭合，最新集成实际编译/测试待独立验收，**不宣称P0闭合**。
上传阶段不得再创建全文副本。保留旧版本、准确识别提交结果，不能因优化而丢弃恢复语义。

## 当前阻断
- `server.rs::prepare_independent_upload_publish`（约1379行）将完整 `upload-<id>` 生成独立 `publish-<id>`。这不是最终目的地，明确是冗余副本。
- `model.rs::independent_upload_publish_copy` 及 `apply` 中 retired 阶段独立历史复制；旧契约测试 `independent_upload_publish_fault_windows_retain_original_and_refuse_replay`（server.rs 2162起）故意在候选发布/被其他软件改写的场景验证原upload仍可恢复。普通硬链接、rename后继续认可原上传副本会违反既有测试和语义。
- 同卷两文件 extent clone 实测：WVM D: NTFS、allocation 4096、Windows build26100，两个自造1MiB文件同卷对齐，FSCTL_DUPLICATE_EXTENTS_TO_FILE 返回 Win32 50（不支持）。已清理该合成夹具。且 COW 即便支持也不是无第二文件逻辑。
- 直接绕过候选 ACL/身份/错误保护、盲目覆盖目标不是修复。
- WebDAV/FTP/通用远端随机 stage 在写入前未一律建立持久 intent，若重试会留下不能安全归属的候选，不应无条件扫除。

## Additive v2 新数据路径与恢复约束
1. 上传ID对应一个实际数据 inode，完成所有块的blake3、长度、清单核验及fsync。记录native file identity、物理卷、目标父路径身份和预期版本；目标保留。
2. 持久化独立版本的提交意图（新 schema/version，不迁移旧未决记录）：稳定 upload ID、mutation/path、old/new revision、stage volume+file ID、已校验 digest/size、目标前版本 ID、预期安全属性/ACL、历史目标 ID 和随机命名。所有路径受原有工作区拥有权约束。禁止远端传入自由路径。
3. 若存在目标旧版本，需要保留历史时，将已验证旧 inode 移入私有、已拥有的 history 目的地。只读共享打开或未知PID探测不单独阻断；对实际分享/读写争用、身份或内容漂移等待/HOLD，而非剥夺用户应用访问。重命名必须不覆盖；成功后当前old位置是history，同一物理 inode，无第二old备份。Windows 上若旧文件属于 Administrators 组且进程已提升权限，替换预留时其所有者先改为当前用户（权限不变），因此保留的旧版本也属于当前用户，而不是原所有者。
4. 将唯一完整 upload inode 原子无覆盖移入最终目标。发布候选的最终ACL、所有者、继承与Unix权限要按此前原生Server/WebDAV各自语义安全设定。若不能不复制地实现该元数据迁移，保守HOLD（不破坏旧版）。
5. 两次 move 之间若出现其他应用新建目标，禁止覆盖；保留历史和仍然存在的upload，报告冲突并等待用户决策。Windows短暂变更句柄需共享READ|WRITE|DELETE；不能将其他应用锁在外面。实际读写/rename被拒或不能核实同一身份/完整BLAKE3才等待；单纯目录/只读打开或探测未知不能作为占用证据。目录或卷变化同理。
6. 成功后凭准确file-ID、长度和实际digest/readback确认最终目标且历史确切；持久提交 receipt 并使索引/版本事务结算。此后不再需要保留已消耗的原上传路径。其他应用后续合法编辑是新generation，不可被迟到重放覆盖。
7. 恢复未完成 intent 必须区分：只在stage、old只在目标、old只在history、stage已在目标、目标存在陌生ID、未知或损坏。只在确切物理身份及完整验证支持的状态推进；其他状态HOLD并保留所有实际可证内容。历史旧版仍可通过原有版本功能使用。已提交 receipt 以 upload ID/revision 精确重放，不重传数据。不将仅字节相同的不同 inode 当成同一版本。
8. 旧 upload/publish/retired pending 保持原方案和恢复行为；不静默迁移或清理。v2 的协议测试、真实磁盘Windows/Unix验收通过后才启用。

## 故障注入矩阵
每项均要真实独立工作区、至少512MiB随机生成物理文件，验证源文件没有临时完整副本（传输中监控工作目录），真实文件ID、长度、BLAKE3、目标原/新版本、receipt、重启两次。
- 分块前/中/后、size/hash错误、EOF增长、同名替换、重复块、错误manifest。
- 持久intent前、intent提交后、old move前/后、stage move前/后、receipt前/后、版本事务前/后中止。
- 外部进程开放共享read/write/delete、独占另一进程占用、释放后自动恢复、身份替换、mtime固定但字节改变。助手进程不能中止其他程序、夺锁或重置ACL。
- 目标/历史路径已占用或被换成相同字节不同inode、跨卷、目录重解析、ACL变化、源自不同本地账号。
- 错误返回但rename实际已生效、重启时外部编辑已发布文件、老代pending、客户端请求同ID、同ID不同manifest；不可自动重复最终发布。
- TLS/远端响应不明的客户端重试：旧版本和未知候选不被普遍删除。随机候选要在首次写前持久绑定，明确对象物理归属，才能精确清理确认未提交对象；既有未绑定stage只能人工审查。
- WebDAV条件保护、S3条件保护、Server native 三条协议分别验证允许范围及拒绝行为。
- 独立核查历史读取、旧客户端兼容、原来的保护测试不弱化。新增契约需要明确替代独立原上传副本的预期，不把兼容测试删掉作为修复。

## 已有实际测试证据（2027-01-01 22:14 WVM）
整库测试二进制 SHA256 `FD9311BDE40770C32D3EAEC56ED01280CACD12F5E9901AF1A90B2EFCD30271AF`，大小142624768 bytes，运行实际 7/7（49.99s），含Server三条（512MiB完整链路、初始/retired/published三故障点、同字节陌生inode拒绝、已提交再编辑不覆盖）与Direct/Restic四条。原upload physical ID == 最终对象；旧physical ID == history；目标、history是唯二校验后文件。此证据在新增RO兼容测试与deferred改动之前的快照，不把后续版本算已测；当时Server general index/ACL还未启用。后来actual absent-create接入typed Index的源码及测试定义，不把它算作旧7/7。

## 新建集成与发行门（当前代码）
Windows native Server fresh absent-file 走 `single-stage-v2-<id>`，typed nested durable Pending 及对应 receipt；不调用原独立全文 candidate。目标父目录实际原生identity和完整祖先链验证，通过 native NtSetInformationFile/FileRenameInformation 相对父目录句柄/no-replace rename；同upload inode/完整BLAKE3/ACL、旧历史路由保持。ACL 对照是0字节临时探针，绝非第二份数据。 WVM合成真机另证：Win32 SetFileInformationByHandle相对非空RootDirectory返回87；native NtSetInformationFile类10成功status0且同inode/同bytes/原名消失；occupied目标返回C0000035/183，源与目标哨兵字节不变。
已有非此typed格式 Pending 仍按既有恢复协议。Fresh replacement/其他平台未完整验证，兼容旧行为不是P0新发行路线。设置发行门环境变量 `CLOUDSYNC_SERVER_REQUIRE_SINGLE_STAGE_V2` 时明确拒绝尚未合格的 fresh replacement/其他平台全文件阶段复制；启用P0严格发行前必须补足该路由，不宣称当前默认模式全部达标。

## 验收边界
最终合法目的地和用户要求的可访问历史版本不是冗余本地上传spool。若后端不能安全原子移入或确认未知结果，继续HOLD，勿静默退回全文临时副本或谎报成功。需要人工确认协议迁移/旧未决处理策略后再启用；续维护时更新AGENTS.md索引和本文件。

## 2027-01-01 23:24 实际后续版本
Windows普通 absent-create v2 现在已获r2/r4真实通过：即使精确512MiB配额只容纳一个stage，真正提交保持同一inode；初次提交、move前/后恢复、同字节外国目标、实际共享reader兼容均通过。r4统一可执行SHA8F2522BFAE63FB2C20533C07B36A18FAC65491DBD224BA95872A964DB8F5D957，本席34/35实测（唯一仍失败是旧fixture自己误用普通inspect核受控双alias），不是所有后端、普通replacement或历史ACL资格全过。

用户随后确认：每工作区一份共享 state.db（权威业务状态）＋可重建 index.db。Server上传描述已接真实state.db，持久native128 FileID+ACL绑定后才授权同名stage，旧JSON不作正式兼容读写；unknown旧stage保留。详见 SERVER-UPLOAD-STATE-DB-V2-ZH.md。Index旧Pending/receipt目前仍在原位置，尚未完成权威迁移；不能把跨WAL DB写入称原子。

下一步 final guard：实际readback最终BLAKE3应尽量紧靠提交交易，而不能把metadata fence当完整性证据（真实RW mmap同ID/mtime/USN也能改字节）。公共 full native FileID 正协调到 transfer-io 与 managed_local_security 薄wrapper；相对parent no-clobber native rename已于r4真测试。任何一般replace/旧history移动必须保持exact ACL与原inode保护，否则HOLD。
