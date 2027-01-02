# 上传 staging 与工作区内部缓存

## 用户目标和范围（2027-01-01）

用户指出 `.cloudsync-work/index/wps-upload-history-v1` 中存在大量数百 MiB 至近 1 GiB 的 `.revision` 文件，并将其定性为 **P0 DESIGN ERROR**。21:41 的明确指令：任何文件操作包括预处理都不得导致整文件二次复制；上传时不创建完整源快照或长期第二份上传归档。文件被程序打开则延期并显示新的独立状态，不能持有排他锁导致其它程序无法打开或正常使用文件。此约束覆盖所有适用驱动、普通及受管工作区、SDK、预处理、Serve 和本地传输。不得把 WPS 的具体现场误作仅 WPS 需要遵守的性能要求。合法的最终目标数据写入不是重复中间副本；但不得为写入目标额外保留一份完整中间文件。

不要把整个 `.cloudsync-work` 当可删除缓存：它可能包含数据库、事务/未确认上传、冲突恢复、保留的旧字节以及状态绑定。区分已证实过期的可丢弃临时物、未完成事务证据、正在被基线/恢复引用的字节、真正用户历史。不能凭文件名、年龄或大小直接删除。

## WPS 现场调查

- `crates/wps/src/wps/sync.rs` 的 `snapshot_local` 从本地源完整读取并写入 `.cloudsync-work` 临时文件，同时计算协议及内容摘要；`stage_upload_revision` 的旧普通上传路径再把整份快照写进 `wps-upload-history-v1` 下的私有归档临时文件，校验后发布为 `<32hex>.revision`，写入 SQLite `wps_upload_revision` 行。
- 旧 `crates/wps/src/wps/sync/transfers.rs` 的上传调用仍从第一份快照读取。两个相同明文整文件在同一次上传期间同时占用磁盘；原始文件另计。不能以多算一次哈希或增加线程解决这一问题。
- `confirm_upload_revision` 只标记已确认 ID/版本并清除 attempt 元数据；上传成功不是归档文件的回收条件。`preserve_upload_revision` 可能需要上一已确认基线的字节以保留并发覆盖冲突；`adopt_observed_upload_revision` 需要中断后的确切归档证据。未确认、无法核对、基线引用或损坏索引均不得按普通垃圾回收。
- 代码中没有相应的常规已确认 WPS 归档 TTL/总量回收；只在明确未传输或显式已处理特殊恢复路径删除。归档先发布、DB 后插入或行先删除、文件后删除的中断/拒绝，也可能留下无法自动判定的孤儿。DB 恢复还会因发现归档文件而保守 HOLD。
- 用户截图显示这些文件及大小，但 WVM 的项目源码目录没有同名工作目录；不能据此声称已读取用户实际归档内容或核对其每条数据库引用。

## 共用实现原则

1. 直接从源文件只读共享句柄读取或流式变换，不能稳定读取时延期，**不得改用整文件快照作为回退**。Windows 源文件读取允许其他程序读、写、删除；占用探测不可阻止其他程序使用。占用检测是时点观察，不是持续锁；必须核对打开句柄和路径的文件身份、大小、修改时间等，必要时校验实际传出的字节，检测变化则安全中止或待核对。可共享读取即允许进行上传；只读、目录句柄、占用类别未知或可选通知不可用不能单独阻塞读取，但不宣称文件无人写入。
2. 预处理必须使用有界分块或流处理，按最终目的地或同一最终可发布对象写入；禁止全文中间明文快照、压缩 spool 再整份复制、同时留存多份完整中间表示。能安全原子转移最终对象时用同卷 no-clobber 发布，不应静默降级为额外复制。不得牺牲既有协议编码、提交身份、密钥边界和独立核验。变换重试须保持同事务字节一致性，源变更或提交结果不明必须暂停核对。
3. 清理必须能辨认自己的文件及具体事务身份，核实 DB 和文件状态；未确认、当前基线、pending intent、恢复/冲突证据、外部占用、未知所有权、损坏或不完整元数据均 HOLD。报告可回收与受保护字节，不能把全部归档容量标成垃圾。容量预算、剩余空间、写入上界及异常退出清理必须显式验证。
4. 测试至少包括真实 x64 大文件（≥512 MiB）、同卷发布前后文件身份、峰值 staging 字节、源只读共享句柄与其他应用同时打开/写入不受干扰、占用时不发送、正常成功和故障注入（源改变、文件已发布/DB 尚未提交、磁盘空间不足、网络结果未知、重启、外部文件占用）。用自有隔离工作区；不要用用户实际归档执行删除测试。不能把 mock 或源码分析当实际远端传输验证。

## 状态和恢复边界

共享源访问应区分可实际共享读取、真实共享/字节锁冲突、源身份不可核实、实际文件已经变化和普通 I/O 错误。真实共享/字节锁冲突时状态显示“文件正在使用，等待上传”，采用专用 Explorer 图标与本地化文字，既有状态编号保持兼容；不能假称 CloudSync 锁住了文件。文件释放后自动重试。源变更和不明确提交必须显式延期/核对，不应自动重放会造成远端重复写入的请求。旧 WPS `.revision` 在迁移/证据核对前只读保留；新上传不得生成整文件归档。已有 WPS 历史 API 的 `id` 与 `fver` 不等同，远端历史保留保证及原始逻辑摘要尚不能凭列表推断，因此不可据此直接删除旧本地证据。

本专题记录源码调查及维护动机；实现、验收和存量回收规则在实际完成后更新本文及 `AGENTS.md` 索引。不要擅自更改既有持久化格式或 Rust/Java SDK 公共契约。

## 2027-01-01 公共源读取契约（22:04 最新用户明确激进共享读取策略）

`crates/base/src/upload_source.rs::StableUploadSource` 供所有驱动复用，不能替代后端远端提交确认。22:04 用户明确：**目录被打开、文件被其他程序仅只读打开都不得阻止上传；可实际共享读即允许，不以外部 PID 存在、查询不支持或无法判定其访问种类一律 HOLD**。这是对先前粗粒度“无人访问”策略的明确更新，并非新的排他锁策略。用户随后自行以 PowerShell 做真实 OneDrive RO、共享 RW、EX 三组测试，报告“除了EX onedirive都直接进行了上传”。该用户亲测行为与允许共享读取的方向一致；并非 CloudSync 助手独立重演、未检查远端日志，也不据此推断 OneDrive 内部算法。

- `open` 只接收普通、单链接、实际身份可核实文件；`open_approved_hardlink` 必须复用已授权的工作区链接标签；`open_qualified_resident_placeholder` 只接收物理路径在本产品已拥有 CFAPI 同步根内、已知 CloudSync 文件身份、非排除、完整驻留且无召回可用的 Cloud 家族标签文件。未知目标、外部根、部分驻留或联机-only 不得放行。不能触发下载来满足上传准入。
- Windows 保留 FILE_READ_ATTRIBUTES 句柄作为原身份凭证，实际数据读取/短暂测试打开都允许 FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE，不持拒绝共享锁。另一个程序兼容读取/读写和打开父目录并不阻止传输；实际 sharing/lock violation 才是 Busy。未知其他进程是否持有写句柄不代表文件空闲，也不因未知而单独暂停。用户程序自己要求完全独占时，与正在进行的读句柄依 Windows 原生共享语义可能冲突；不得为占用探测专门 deny share 或干预其他程序。
- FileProcessIdsUsingFileInformation 只有 PID，不能区分只读和写入访问，旧“所有外部 PID 均 Busy”逻辑已删除。可选非阻塞 Read oplock 只能作为真实写入/可写映射 break 正向证据（不可用不阻塞、不需 ACK、不使用 oplock handle/write caching）。独立 NTFS 24 组实测只读与闲置 RW 均不触发 break；普通写触发无 ACK；Level2 漏可写映射，Read 对已有可写映射可拒绝 grant，后建映射可触发 break。不能据 grant 失败声称 Busy，不能据未 break 声称没有写入。独立 Rust 实机另做 64 轮 Read pending 取消：CancelIoEx 后等终态再释放固定缓冲/Event/句柄，逐轮外部式独占打开成功；4 个真实跨进程 RO/RW 交错，RO 0.123/0.173ms 打开无 break；RW 0.105/0.093ms 打开，write+flush 24.975/20.060ms，Read→0、ACK_REQUIRED=0。此 Read advisory 尚未接入生产路径；已添加更小且无额外长持句柄的可选 per-file USN 查询。只查询已持有文件的 FSCTL_READ_FILE_USN_DATA（V2/V3 长度校验，不开卷、不扫描全盘 journal），仅两个实际有效 USN 不同才 Changed；未提供 USN 仍按普通身份、可读性与最终 BLAKE3 fencing。每块轻量 fence 不重复 USN。
- 同一源句柄及路径重开核对 128-bit File ID + volume、长度、LastWriteTime、ChangeTime、创建时间、链接数/CF tag；数据句柄读前和实际提交前短探测验证身份及可读性，源在传输期间可被更新，不能像锁一样保证之后不变。`legacy_file_key` 和 `modified_ns` 直接复用该句柄取得旧 Entry 身份格式，`open_reader` 获得独立 seek 游标。`verify_identity_only` 只作流内小块身份核验，不替代完整操作结束/远端最终发布前 `verify_unchanged`，不重复 provider/root 查询。
- **最终完整性使用 BLAKE3**：实际发送字节与已有扫描/传输意图内容身份或合法强协议摘要严格一致才可确认。QuickXorHash 只做快速筛选，不能取代最终 BLAKE3。活跃写入（包括可写映射）可能在 mtime/ChangeTime 不变时改变字节，因此不能只凭时间戳；检测实际源变化应中止，提交结果不明须保留 pending，不能为 guard 无意义重复 hash。源读取成功只排除当时真实共享阻塞，不保证写入从未发生。
- Busy 只由真实共享/字节范围锁冲突触发独立等待上传状态，完全源身份与可共享读取成功才清自身状态。Changed/Unknown（例如必需身份不可用）/普通 I/O 错误分别处理。未知占用类别与身份真的未知不是同一回事。
- CFAPI 数据打开实机发现带 OPEN_NO_RECALL 的 ReOpenFile 返回 Win32 87，因此采用同路径 no-follow + NO_RECALL CreateFile，真实打开身份一致后读取；不能取消 NO_RECALL 或放行任意 reparse。

### 已取得与未取得的证据

旧策略实测曾证明 NTFS 每文件 PID 查询确能观察其他进程 RO/RW，这只是旧策略实验；**当前新策略**实际生产源模块隔离编译 8/8（包含实际 mmap 写入时 USN 在原 FILE_READ_ATTRIBUTES 句柄上变化，但全部 native identity/mtime/ChangeTime 未变化，完整 verify 正确 Changed）：跨进程共享 RO、共享 RW 闲置、父目录打开均不阻止实际读取；独占共享冲突 Busy，释放后成功；属性句柄仍允许他程序独占数据打开；数据共享读取期间其他进程可共享打开写；同长度写入并恢复 mtime、路径替换均拒绝；独立游标、不创建第二份原件、未授权硬链接拒绝、typed deferred 错误分类正确。

实际注册连接独立 Cloud Filter 合成根：引用生产源模块及真实 CFAPI 元数据 oracle，干净完整驻留 40/40 B、修改后 dirty 40/40 B 均逐字节正确读取；共享外部只读句柄保持打开时仍能从 dirty placeholder 读取，释放后依旧成功。8192 B online-only placeholder 源准入明确 Unknown/HOLD，前后 on-disk=0，无召回。测试结束 revert/disconnect/unregister 均自然成功。孤立模块证据不是完整生产云包装/真实后端或网络上传通过，已有 resident lifecycle fixture 仍须统一构建执行。

### 非 Windows / 其他文件系统能力

根据 22:04 更新，其他平台不再因没有 PID 占用调查统一 Unknown；Unix 普通源使用 O_NOFOLLOW | O_NONBLOCK、同一 dev/ino/长度/mtime/ctime、真实可读性与实际流摘要 fence，不声称无人访问。真正文件身份或可读性无法取得仍须相应拒绝/延期；缺少可选写通知本身不阻塞。Unix 平台当前仅完成共享源码语义调整，尚无真实 Linux 运行证据；不要报告全平台通过。未来允许增加 fanotify 等非权限型写变更观察，不能使用阻塞 permission events、强制 lease 或排他锁，也不能将 advisory 数据当作占用权威或内容校验替代。远程卷可能缺少完整可信源身份；必须按实际 identity 能力，不以“可读”掩盖缺失必要文件身份。

### 共享层下一步及普通 LocalPair 的边界

Windows 源模块独立实测更新 8/8，含 typed 错误包装、真实扫描 Win32 32/33 与无关 5/网络 WouldBlock 分离，以及活跃 writable mmap + FlushViewOfFile 导致 USN 变化但 native metadata 不动；完整 verify 拒绝。真实 512 MiB 交错三轮 Release BLAKE3 局部对比（非稀疏文件，写后缓存，不清系统缓存、无真实网络）：旧双stage真实各同步落盘，wall 4.635/6.540/5.907s，CPU 2.062/3.172/3.141s，OS process ReadTransfer 1.5GiB/WriteTransfer 1GiB，峰值额外1GiB；新共享源直接 hash（每1MiB轻量身份 fence、完整事务尾核验）wall .455/.447/.438s，CPU .438/.453/.438s，OS ReadTransfer 512MiB/WriteTransfer 0、额外0。各轮实际 BLAKE3 相符；OS I/O 计数是请求字节，不等同物理SSD计数，也不是冷盘/后端吞吐。

普通本地双向（`OrdinaryLocal`）的候选 stage 是最终目标文件同一个物理 inode：no-clobber hard-link 后销毁临时名，不再复制至另一目标文件。保留原始源共享 guard 至发布前，旧目标归档前也复核源；实测互锁/晚变更不得推进到错误成功，typed deferred 应继续其他健康文件。接收网络对象的最终目标 stage 没有用户原始本地源，不适用源占用检测。旧 `managed_tree_executor`（仅 internal candidate，无产品入口）仍有 source snapshot→durable archive→重复 snapshot，不得冒称完成，后续接入任何产品路由前先移除重复归档。旧历史数据不随这些检查删掉。

SDK 共享层已窄落：`sdk/transfer-io/src/source.rs` 提供 `StableSource` 与统一 typed `UploadSourceError`、平台 shared-read/no-follow 句柄、源身份及 per-file USN、实际读/流内/提交前核验。默认普通单链接源；独立 SDK 旧调用者显式提供的普通路径保留历史硬链接支持（open_caller_path，核对同一真实inode、链接数、大小/时间/USN和最终BLAKE3，不跟随reparse），不能对核心工作区放宽 approved-hardlink 根策略；`open_special` 显式种类仅允许真实多 link 或 Cloud 家族单链接，并持 caller scope 回调反复验证。核心 `crates/base/src/upload_source.rs` 仅包装公共权限、物理同步根/CFAPI真实驻留、approved hardlink、Explorer等待状态回调及早期扫描错误分类，保留所有原签名和错误 re-export；SDK/core无循环依赖。旧核心源精确回滚备份保留于本轮隔离迁移目录，代码尚未发布。

Windows实际独立 `cargo test --offline --locked -p cloudsync-transfer-io --lib` 24/24（全共享I/O包）；其中源护栏10项，自然0；包含独立SDK正常hardlink alias与同bytes换inode拒绝、真实跨进程共享RO/RW/目录、独占共享冲突、mmap元数据不变的USN变化、授权hardlink scope在打开后撤销立即阻止reader/commit。候选 core wrapper+真实CFAPI隔离注册根复验成功，完整生产集成仍待统一构建。实际 whole transfer-io cross-target x86_64-unknown-linux-gnu check 自然0，未在Linux系统执行。当前同一既有 windows-sys0.59 增加系统调用 feature，Cargo.lock仅加入workspace已有 libc、tempfile依赖引用。SDK旧Path API与 File-held兼容入口的无副本接入另由SDK席同步，必须通过该席真实验收，不能把底层10/10或共享包24/24当作所有SDK上传路径已通过。
等待上传状态恢复：核心 wrapper 记录本进程真实共享冲突的精确绝对路径及观测代数。成功普通叶扫描只有此前实际Busy记录才短共享读取、核对扫描物理legacy key和大小，再清唯一等待码15；未知、缺失、旧物理ID或期间更新的Busy记录不清。未跟踪健康文件不触发文件打开、COM或通知，普通source完整准入也只能清观测期间未被后来Busy更新的状态。等待 tracker 的独立真实文件/物理ID/模拟时序测试通过；UI hook 是测试stub，不是Explorer视觉验收。进程重启遗留volatile属性使用窄 resolve_observed_waiting：只有上一轮持久 scanner deferred EXACT路径或已有实际 badge readback 的调用点才查当前 legacy ID2、单语言等待标签及资源 -239，再实共享读取、同物理key/size、无后来Busy代数，调用native专有15再次校验owned exact icon/label。不能从内存缺席推断已清，不能全健康文件逐个COM；Joint V3独立vector仍由其权属writer负责。没有持久旧deferred记录的后端尚不能保证重启时立即发现所有孤立旧徽章。

### 追加实机证据：同一长期写句柄与内容代际（P0）

独立 Windows NTFS 合成源64 MiB，生产 `sdk/transfer-io/src/source.rs` 原样编入 Release 隔离 fixture，另一个真实子进程以 READ|WRITE|DELETE 共享读写打开。子进程先同长度写1 MiB并真实 FlushFileBuffers，在上传者 admission 与预计划 BLAKE3 后，上传者读到33 MiB时同一持有句柄再覆盖32–34 MiB并实际 flush，进程持句柄至验证完成。USN 合并，始终21013127664；LastWrite 和 ChangeTime 从134432880088222510变为134432880089176362，轻量、完整和最后三种身份核验均 Changed。

再以同一长期可写映射及 FlushViewOfFile 重演、保持同一外部 RW 句柄和映射：**USN 同为21013543384，LastWrite/ChangeTime 同为134432880520594534，三个身份核验竟均 Ok。** 两次实测预计划 BLAKE3 19e5b205c319fd0e215542b4d65df48d8aff9e2090a44f4abcafdf065b991b7e，故意继续读取展示混代的流 BLAKE3 eb93ac7eea00dc93e5b94e6c7c6412060236b766ad5cab7bae4593905ffc831a，最终重新独立读取 694e3b1c1b9b3148e7da93b91d08f9d9e911fa7dee323d9a85ecd880ba400af4，严格不等。实际独立 byte-range exclusive case：源共享 open 成功，但读取锁定4096字节时报 Win32 33，typed Busy；不同于 EX deny-share Open error32。上述两个程序均自然退出0，无远端发布/真实用户文件/独占源探测。代码 fixture 是独立实证，不等于公用全后端测试已经接入。

后续共同接口要求（本轮 r2 源冻结，尚未接入）：公共 `StableSource` 应提供一次可复用内容最终证据核验。已存在可信的真实扫描/预计划 BLAKE3（组 manifest 则完整组/成员 proof）时，核对实际传出逻辑流 BLAKE3 与字节数严格一致，无需再读一遍只为普通身份护栏；没有可信预摘要才独立重开同一已核实源、以固定小缓冲再读取一遍 BLAKE3，与实际传出流摘要及长度对比，再作完整 native fence。两种方式均无全文件副本、无排他/deny-share；一个共享读取或者 USN/mtime 全不变不能证明同代。两次共享读取也不是排他快照的数学保证，不宣称对抗式写入不存在。QuickXor 不作为可信最终摘要。协议可以在 finalize 前校验时，失败不得提交候选；若后端在请求自然成功时已可见，后验源不一致为提交可能已发生，保留正向远端回执和 pending/reconcile，不以 Changed 当作未提交/盲重试/删除。维护者必须更新共享接口与所有调用点，不复制每个驱动的底层逻辑。

补充接口隔离验收：避免直接接受可任意构造的“actual Digest”。候选新增 opaque ActualConsumedContent，只能经公共 ContentProofObserver 对实际逻辑流逐字节 observe，检查溢出、超过声明长度与未完整消费；一旦超限即 sticky failure，不能继续 finish 获得 witness。ExpectedContentDigest 仍是可信计划输入，不得当作已传输。秒传/全去重等未实际传出源字节的分支必须进入独立 verify_no_body_content(expected)，无 mode 可选择 known shortcut；对准确源真实共享重开、固定1MiB上限读取、严格长度/EOF/BLAKE3和最终原生 guard。上述候选在独立 Windows 64MiB fixture 再测，长期 writable mmap 真实同长二次写、USN/mtime/ctime 全未变，native 全 Ok，但 actual witness 与 expected/readback 两分支皆 Changed，no-body 已知旧摘要亦 Changed；活跃但无更改的共享RW以及无人写情况下正常 witness 和 no-body 均通过，真正 byte-range 锁导致独立读回 Busy；observer 长度不足、超限后 finish 仍失败，短/长 Reader严格 EOF拒绝。此 API 是字节证据边界，不会从预设摘要造出字节实证；调用方仍必须把真正传出的逻辑字节交给 observer，而非网络重传时累加重复块或伪造内容。两遍共享一致读取和真实流证明仍不是排他快照，无法排除对抗式 ABA（变化后恢复相同内容，或精心交织让两次观察同样的混合），不能以任何成功返回保证源始终未变。当前主树 r2 冻结，候选尚未合并。

长目录/Restic 类协议如果必须先读所有文件再 finalize snapshot，不得永久保留每个源句柄。公共候选 SourceGenerationToken 仅保存原绝对路径、完整 native file ID（Windows128位+volume / Unix dev+ino）、时间/大小/链接/CF tag、原可选USN及原授权种类和回调（核心只捕获 workspace root 路径）。不能凭legacy 64-bit file key或相同BLAKE3认定换路径/换inode仍是原源。每个已实际读取文件记录 compact token+实际流BLAKE3/len，释放原guard；最终提交前重新按正常/approved hardlink/qualified resident Cloud各自真实准入，再 verify_generation_content(token,expected)：比原native身份、重新执行原和现授权、独立实际BLAKE3及EOF、再次确认scope。token不自行保持源文件handle，不能绕过新准入；旧scope callback撤销必须阻止即使新callback允许。真实隔离 Windows测试18/18，含相同bytes替换inode拒绝、相同物理硬链不同名拒绝、旧scope撤销拒绝、同一源重开通过和真实mmap元数据全不变时释放旧guard后重开实际digest不符拒绝。此为主源码镜像上的实际合成验证，非真实Restic网络snapshot，也非正式主树已合并。对抗式ABA局限仍适用。
