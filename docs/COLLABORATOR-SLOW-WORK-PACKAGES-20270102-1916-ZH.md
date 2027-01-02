# CloudSync 慢任务分发包（2027-01-02 19:16，UTC+08）

项目根：D:\Users\azusa\Documents\CloudSync。基线以接手时实际 origin/main 为准；本包整理时已核对 88b91d13/2f77a35c。根 AGENTS.md 以及 [同级工作包及权威账本](COLLABORATOR-WORK-PACKAGES-20270102-ZH.md) 优先。

**这些是同级自主交付包，不是请人帮 Dot 写补丁。** 任何实施者可以直接在主线完成代码、编译、真实验收、正常推送及更新对应账本行；满足验收标准即直接标记 DONE，无须等 Dot 二次审核、验收或合并。只完成子项则写 PARTIAL；缺实际资格则 HOLD，提供具体原因。每个有意义的编译通过小步立即提交并用 [skip ci] 正常 push；不要新建分支、强推、打断现有 CI、覆盖其他人代码或引入领取锁。语义冲突自行正确解决。Antigravity/Codex 复杂研发、冲突用 ASTRA（Antigravity 对应 Neon）；简单测试、提交用 LUNA（对应 Helium）。不设置 Antigravity/Codex 的思考强度。

所有工作共同红线：任何上传/下载/前处理不得额外整文件复制或临时双 spool，不持长期排他源锁、RO/shared 可读时尽量上传，实际不可读/变化才延期；内部 BLAKE3、Crypt keyed BLAKE3、XXH3 仅无后续哈希且必要的快筛，协议强制/显式兼容才 SHA/MD；必要最终独立读回不能删。共享中间层负责策略、状态库和 durable receipt，provider 薄接口只报告真实能力。平台静态分派、Windows-first 无额外热路径开销。state.db 统一权威；旧未知回执保留，不盲重发或清空。测试只对自己的临时文件、隔离测试账户、loopback/in-memory mock；实际第三方账户/管理员/注册/清除任务必须已有合法明确授权的隔离空间，不能使用真实用户数据、凭据或系统配置。不能安全执行时就说明缺少何种环境。

## 截至22:00：避免重复工作的交叉索引（2027-01-02，UTC+08）

以最新[权威账本](COLLABORATOR-WORK-PACKAGES-20270102-ZH.md)所列各项提交、范围及真实回执为准；本次核对主线 23da4ba9，25项（2 DONE、23 PARTIAL）。本页不重复统计子项，也不改变分工或验收授权。以下优先**补缺口，不重做已验切片**；旧正文中的“正在做”“未实测”与本索引冲突时，以本索引和更新的账本、[CI失败追加工作包](CI-RED-FOLLOWUP-WORK-PACKAGES-20270102-ZH.md)为准。各同行可独立完成范围并直接更新权威账本，无需 Dot 复验或领取锁。

| 原包 / 子范围 | 已验切片（精确提交与回执见账本） | 仍须推进 / HOLD |
|---|---|---|
| A / OUT-21 | Seat A 78783a0f / e4b56f2a：公共 MPU authority 5/5、Serve 12/12、真实512 MiB 单程 multipart 与官方 rclone S3；旧 W29 基线已单验。 | **实际服务端已经条件 Complete 并发布、响应丢失**，重启同一 state.db 后零二次 Complete/Abort/覆盖；仅独立 exact owner/operation/version 证据方可结算，同字节异对象 HOLD（见本页21:40精确 DoD）。独立 Moto 真资格及隔离第三方 S3 仍待；不重复已验512或提交前503/坏XML。 |
| B / OUT-22 | 825df687 / 0e7cf5bb 已知长度 WebDAV 单程加密512、Split V4 Zstd 512 17段无下游 part 文件、合并30/30；0eb7b850 / 482c4270 / 30eccdc1 Direct physical-v2 Zstd 限定资格（含 Moto），非普通 Direct 全路；Seat K 3ceee5dd / b3075dcc 条件流式远程 COPY 512 S3 无 client tmp、13/13+5/5。 | WebDAV 未知长度压缩、FTP/SFTP 条件发布/未知长度与真实远端能力，缺失身份/版本/发布资格继续 HOLD；普通 split/pack 各组合、真实供应商及非 raw/非 O_TRUNC、Unix VFS 未闭合。 |
| C / OUT-01A/B、12、18、20 | 4a6042e7 / 2ef82d45 Unix 加固及一键脚本已主线但不等于运行资格；Windows ordinary/batch 双512 native inode、隔离回执测试已验。Seat J 8fd864bd / b3075dcc 移除 Unix Local/SFTP 完整归档复制回退，Windows 512 same inode＋remote_archive 2/2。 | 真 Linux/macOS native transaction、Unix 同 inode 号重用/真实不同对象负例、WAL/SHM 跨进程/重启等；无真正 CAS 资格保持 HOLD。真实 pinned CF 转 G；切勿以 Windows/脚本或旧 CI inode 重用误判为 Unix 普遍通过。 |
| D / OUT-23 | 9ae8739d / 6f149520 Windows 编译的 mini-monitor 状态机10/10＋platform2/2，零已知新 Windows 热路径。 | 真实 Linux kernel fanotify/mount namespace、卸载与 EBUSY 对照、worker/monitor 重启和未水合权限保护；需有授权隔离主机。 |
| E / OUT-03/04/05/14/15/17 | WPS ordinary pack 读/水合（含544 MiB）已验；276defe1 / 3e747f2e 版本化 S3 精确 VersionId GC 7/7、common GC4/4、recycle14/14；dfbdb7f0 正收据恢复9/9。 | 真实供应商 GC/version 删除资格、WPS ordinary writer/GC、S3/WPS/OD/GD 真实隔离账户、原生回收站各项 mutation 以及 Windows OS 回收站同 inode move-only 还原。无证不授权删除，不松开引用闭包。 |
| F / OUT-06/16 | 8fdfd7eb / 2ee648b7 / d803d905 Local 6000冷首屏 p50 3.19–3.42s（10.5–12.8×），保留双遍12,000 leaves；detached Local recycle/group/owner 有限实测。 | 真 Release WinUI 冷首屏/截图、生产其他 owner/provider 及组合；不重做已验本地扫描、缓存与主动取消。 |
| G / OUT-02/09/11/20 | 标准 Go Restic 双向已验；ba7ebee5 Native BLAKE3 Local 6正/7预期拒绝，正式物理5个对象独立 B3；7daa Measure Win x64/ARM 对应资格通过；4d8e57fb registered CF detach fixture仅真实编译通过。 | 真隔离非管理员安装/GUI callback、各 CF/pinned/owner 端到端、旧注册资格、真实远端；编译与有限 hosted run 不能算全部 CF，勿对真实用户环境注册。 |
| H / OUT-10/07/24 | Seat H 35aa0b80 / 8cd33a37 decode512 census 单 stage/单 read，Local+WebDAV+FTP owned P6 交叉矩阵已验；本地 strict/preprocess、Managed R1/R2 已知 live 失败、Direct/SDK/Formats legacy marker 等独立实证见账本与 CI-D。 | 本 P6 SFTP 仍缺进程内合法 fixture（勿动真 sshd）；全驱动真实普通上传/下载、前处理 pair/split/pack、未知恢复和剩余重复摘要/全量 spool 逐链路按512 census清查。不可删除独立 final/readback；有实际残留才修，不重复下面 I/L/J/K 已完成范围。 |
| I / OUT-22/24 子范围 DONE | 5773cc49 / b3075dcc：Windows 已登记 VFS raw existing O_TRUNC 同 inode，真实双512 Rust+Go 19.19s、1,898 RO opens/0失败、max stage inode=1；回归11/11、18/18、65/65及Go。 | 仅该已登记 Windows raw O_TRUNC 范围 DONE，非 raw/非 O_TRUNC、Unix、远端和实际 CF/pinned 仍 HOLD；详见[原工作包](VFS-OWNED-RAW-REPLACEMENT-WORK-PACKAGE-20270102-ZH.md)。 |
| L / OUT-07/24 子范围 DONE | 27dc8b2c / 58a74c37 / b3075dcc：WPS saved-seed 限定生产上传已消除整源 snapshot_local、.revision 物理复制与无用 SHA-1；合并 saved_seed12/12（原 WPS lib146/146）。 | 仅 saved-seed 上传 DONE；非 saved-seed 普通 WPS 上传前置 gate、真实隔离 WPS 账户及 Unix retained replacement 并不因此合格；18d9c2bb prefetch 前置 gate Windows3/3，旧 hosted Ubuntu GET计数失败保留、真实 Linux 待验。 |

当前 CI 剩余的精确红项、短修及环境缺口单独见 CI 补包，勿将旧基线的失败和后续限定通过混作当前全图结论。

## 0. 分派导航（建议至少三位同行并行）

| 工作包 | 对应权威账本 | 优先级 | 建议复杂度 | 预估独立工时 | 不与当前 Dot 重复 |
|---|---|---|---|---|---|
| A. Serve/S3 单程流水线与公共 MPU 权威 | OUT-21 | P0 | ASTRA | 45–100 分钟 | Dot 当前做 Local 加密/压缩候选，外部负责远端 S3 |
| B. Serve 非 S3 远端及 split/pack 无全量暂存 | OUT-22 | P0 | ASTRA | 60–120 分钟 | 不实现另一套 A 的 journal，按公共 capability 接线 |
| C. Unix 原生事务及真实 Linux/macOS 验收 | OUT-01A/B、OUT-12、OUT-18、OUT-20 Unix | P0 | ASTRA | 40–100 分钟+主机 | Dot 已有 Windows 普通替换/回执，勿重造 |
| D. Linux mini monitor 挂载/占位设计和隔离原型 | OUT-23 | P1 | ASTRA | 60–120 分钟 | Windows 不受影响；非本轮 Windows P0 |
| E. 公共 DataPack writer/GC 与供应商历史/回收站资格 | OUT-03/04/05/14/15/17 | P0/P1 | ASTRA | 60–120 分钟 | WPS retained-version 普通替换 R3 由 Dot 实测 |
| F. 历史/回收站冷首屏及其他 owner 路由 | OUT-06/16 | P1 | ASTRA | 40–80 分钟 | 52 项主动取消 UI 已真通过，不重复 |
| G. 隔离 Windows CF/Installer/Restic 真机验收 | OUT-02/09/11/20 pinned | P0 | ASTRA＋LUNA | 45–90 分钟+环境 | 源码已推进；Dot 继续编译/合成，不执行真实账户 |
| H. 完整 P6 非 S3 全矩阵和跨驱动剩余 P0 审计 | OUT-10/07/24 | P0/P1 | ASTRA | 45–90 分钟 | S3-only 与 P5 已实测，不再重跑全量 |

优先 A、B、C、E（可各自推进），F/G/H 独立补齐。D 是用户关注的长期跨平台方向，有合适 Linux 环境则并行；否则先设计和隔离 fixture。可领取任意一个或多个，不存在排他领取。已有人实际完成的切片直接引用其准确提交/回执；不要重做。

## A. OUT-21 — Serve/S3 单程转换上传与公共 multipart 权威（P0）

**真实问题**：`crates/serve/src/serve/stream.rs` 的 non-raw 上传会把完整网络逻辑体写到 NamedTempFile；`crates/serve/src/serve/preprocess.rs` 的 compress+crypt 路径又可能完整写 comp_spool、完整写 encrypted tmp，随后 Store.publish 产生额外目的暂存。Local crypt-only、adaptive、strict opt-in 是 Dot 正在验收的独立片，不代表此远端路径已解决。对完整重读源不能再复制用户源，对一次性网络流不能在不改变压缩策略的情况下保证全局 5% 回退又没有全量 replay；严格 P0 选择明确的单趟有界策略/能力不足 HOLD，不能用假成功或隐蔽 spool 解决。

**具体交付：**
1. 公共中间层在 state.db 设计 metadata-only MPU authority/recovery（独立模块使用 module schema version）：Reserve exact workspace/owner/recipe/target、绑定实际 upload ID、每段长度和 ETag + 单流 BLAKE3、完整 wire size/digest seal、Arm、独立实际 conditional commit/读回、正回执/无副作用/UNKNOWN、terminal/GC。未知 complete 不能盲 abort/retry 或用旧 pending 猜测，更不能自动删除外部对象。经证明确认未发送或实际 412 才可精确清理此 upload ID。
2. 以真实 Native S3 transport 资格为准；OpenDAL 的既有 conditional 测试不是 Native 同能力的证据。查 Native.begin/part/complete、`Store::publish_direct_wire`、`direct_s3_conditional_publish_checked` 等现有接口；复用公共 `StreamingUploadPlan` / held-source prepared wire，不建立 driver-specific 副本策略。对于可重读源直接以绑定的 source 生成 wire 并有界传输；一次性流有界 multipart（实际每段例如 8–16 MiB，依据协议限制），每段固定 CONTENT-LENGTH，整流摘要一次，conditional complete/读回后才发完成。长度未知的兼容压缩不能假造 header 或补写已认证密文；用真实协议能力或明确拒绝/有限前缀策略。
3. 正常 WebDAV/S3/Serve 输入和普通同步源是不同种类，勿把 Direct S3 已授权的 owner/namespace 原语直接假定 Serve 任意路径也可用；绑定共同注册 owner、recipe、remote scope。现存 `Store::publish_direct_wire` 对 Local/FTP/S3 等为真正 reusable source 的能力，需精确调用边界。
4. 只在已实际资格的 remote capability 开启生产 route；无法证明 overwrite/no-clobber、VersionId、明确终态和 unknown 的 backend HOLD。Local 实现由 Dot 验收后再做必要共享接口衔接。

**验收：** 实际 512 MiB 非压缩高熵 + 可压缩混合输入、known/unknown length 及阈值边界、失败后重启/丢 response/条件冲突/race/孤立 metadata；真实 loopback Moto 与官方 rclone S3 两种能力（随机凭据，仅本地），记录每类 wire 请求、真实 part count/大小/独立 remote digest/receipt、全生命周期私有文件 logical bytes+native identities，源不新增副本、无完整逻辑/压缩/额外 wire stage、内存有界。真实第三方 S3 只在授权隔离 scope 后另验。给出 commit 和每个准确 selector 的自然退出。不能用 S3-only 的通过宣称其他驱动资格。完成 OUT-21 对应的真实范围后更新权威账本。

## B. OUT-22 — 非 S3 Serve 远端、通用 split/packing、可重读源（P0）

**目标**：与 A 共用 authority/receipt 协议和中间层 wire plan，不另写每存储商自己的前处理器。扫 `Store::publish_direct_wire`、direct_webdav_stage_wire/direct_webdav_finish、FTP/SFTP、OneDrive、Google Drive、WPS SDK、OpenList/rclone 等路由及 Serve/VFS；明确哪些是可重读真实源、一次性 body、协议确需总长度或原生 multipart。
- WebDAV 已有 staging wire expected BLAKE3/size 实际回读 + durable callback + exact MOVE；将受限长度的 crypt-only 等可证明单程路由接共享 authority；compress 输出未知长度仅在实际 server 支持 chunked 等能力且能安全发布时启用。FTP/SFTP 若 conditional/no-clobber/回执无法证明，不伪造 rename 成功；云盘 per-part 内存 immutable chunks 不能冒称支持无限 streaming，WPS 等协议旧摘要仅协议实际强制。
- 实际 split/packing 不能再先全 spool logical，再产生全 compressed，再把完整 wire 切成所有 final parts。采用有界 part/最终唯一 representation；已存在被绑定真实源时直接重读，不创建源副本。小文件 Packing 是实验性：native 回收站方案下 packed 跳过 history/recycle，CS 自管稳定引用闭包+GC，勿删共享成员。
- Direct explicit physical-v2 Zstd qualification 当前 Dot 正做 SDK strict-to-writer 与 single LEAF/顺序 fallback；不要重做这片。可独立定位 **downstream aggregate full wire →所有最终 parts** 的剩余 duplication，并设计同一绑定 source/recipe直接分段输出或安全 disposal，保 marker/version/partial/unknown receipts。绝不把 qualifier 当作普通 Direct 已实现路径。
- 根据实际 factory/route capability 公共化供各 driver 使用；避免动态每文件 dispatch、构造新独占锁。需要新增公共API时保持外部 SDK 已有公开契约兼容，新增明确类型及验证。

**验收：** 每种适用 provider 至少 owned loopback qualifies 或明确 HOLD；实际 512 MiB 已知长度及未知长度、加密/压缩/分块/组合、没有额外完整临时文件/双逻辑副本，故障注入阶段证据真实且不盲重发；封装格式三方兼容测试，条件冲突不覆盖。分别记本地/真实供应商资格。对外提交每个 provider 实际独立小片，不必等全矩阵。

### B/Q 补充：真实按目录强制分块生产公共化（OUT-22，PARTIAL）

预计 ASTRA/Neon 60–120 分钟开发 + 实际资格时间。基准 691624f9/abd3ca83，Base 2、Formats 1、Direct 1 不同合成普通 selector 已实际4/4；不必重复纯 planner 或旧512验收。当前生产驱动报告 LONG_MAX，只表示尚无已报告的有限目录单对象上限，并非供应商实际无限能力证明。未指定或资格化真实有限 cap 的供应商，故真实有限 provider／生产 Serve／完整物理 payload 仍 HOLD。完整只读设计原稿另有 SHA23A9E1106F50A74377B3D9DF4790E5262F7434802149D4951A39F6106297D6F1 /6272B；本小节即后续工作的正常功能及验收摘要。

- 公共层将已核实目录能力、实际 post-transform wire size、分块方案与既有 owner、版本确认及恢复机制一致管理；驱动仅报告目录能力、提供合格的存储操作，Restic 原生分块独立。保持用户已保存的分块设置不被临时能力覆盖，默认 LONG_MAX 行为不变。不得把逻辑 size 或普通规划结果误认作实际远端尺寸。
- 复用 `PreparedRemoteSplitV4`、`RemoteSplitReplay` 和现有已封闭 Zstd stage，而非先复制源、完整 wire 再另建所有分片。现 Direct publisher 是其 catalog/session 特定执行端，正式 Serve ingress 还未完整消费统一 effective recipe；legacy cfg(test) writer 不是生产证据。按正规架构接公共准备及合格发行，不修改原安全资格或未知结果保护，不引入驱动各自 journal，不使用临时复制兜底。
- Packing 保持实验性及其历史、回收站、GC、压缩/加密现有约束；在真正发布前校验每个最终物理对象完整 sealed size（包括包 header/index/footer、part、marker、manifest、metadata），不可只核单个逻辑成员。有限 cap 下无合格 Pack 策略则明确 HOLD，不静默丢配置、不额外复制完整包。
- **实际 DoD：** 仅在授权 owned Local/loopback 的真实有限额 fixture，走正式产品入口，覆盖两个不同目录有限/无限与 below/at/above cap；实际分块、目录 scope、每个最终物理对象长度证据与普通无限路由回归。覆盖 raw、crypt、压缩后 wire 阈值、已有唯一 Zstd stage、组合与 Pack 整包，确认 listing/stat/readback 与独立 BLAKE3、一致的正常恢复和未知结果保全。至少新512MiB覆盖真正尚未验有限路径，实际 native identity/extent/生命周期证据表明唯一最终阶段及无完整 source/wire/part 冗余磁盘副本，无不必要重复 hash/re-encode；不能以最终目录观察、纯合成或 legacy writer 替代。无真实条件明确 HOLD；真实供应商仅在另有授权后验收，不擅自探测。同行按实际子范围直接正常主线 `[skip ci]` 交付和记账，不新增25项分母。

## C. OUT-01A、OUT-01B、OUT-12、OUT-18、OUT-20 Unix — 原生事务及真正 Unix 平台验证（P0）

现有多项 Windows 实际证据、Unix 源码和 cfg gate 已在主线。新 peer 6be2c005 提供 POSIX fcntl/SQLite 重开锁保护及跨进程 fixture 源码；0652ecb5 提供已存在 Restic 仓库 linked folder 处理及只读测试。**这些不等于实际 Linux/macOS 测试。** WVM 当前不是合适 Unix 运行主机，不私自改变其系统配置。请在已有授权的独立 Linux/macOS 主机/虚拟机/CI sandbox 做以下：
- 真实 native server 新文件：唯一 stage 原子发布、512 MiB raw+变换、实际 IO、同卷、设备/文件 inode、长度/摘要、异常 crash 与重启；旧 version 替换/删除/历史沿用原 inode，不独立复制，原子 no-clobber/旧证据证明失败则 HOLD。定位 `crates/base/src/native_replacement.rs`、`model.rs`、`crates/server/src/server.rs`、`server_single_stage.rs`、`client_transfers.rs`。
- Unix 原子源文件身份 CAS 并非通用 POSIX rename；不能靠先 stat 再无条件 path rename 伪造安全。若缺真实能力保护竞争者，明确 HOLD，原始对象保持；不要伪加排他源锁，Windows 快路径丝毫不增加开销。Dot 已将普通 Client Windows 替换与未知 generic copy fallback 修复推进到主线 2f77a35c；仅补 Unix真实能力和缺失路径，保现有 receipt。
- Unix SQLite authority：真实 WAL/SHM 消失/被替换、并行开闭连接不释放 fcntl 锁、进程崩溃重启、pending/unknown、与共享 state.db schema，至少实际有两个独立进程验证锁、数据库文件 native IDs 和不造 sidecar/fake empty。真实 Unix source mutation/NOFOLLOW/身份校验。仅元数据 index复制不同于用户 payload，说明磁盘预算。
- 同时实测 Restic linked folder 仅已有 canonical target 格式证明及缺失不得创建，避免将源路径重新解析作为写入 authority。核对挂载、FS/capability实际证据、macOS/arm64与Linux区别。

**验收：** 按每个既有 OUT 的实际缺口逐项补完整命令、OS/kernel/FS/编译版本、自然结果、512实际 file ID/extent/digest/census，真实失败保留。无环境则交具体复现与条件，状态写 PARTIAL/HOLD；已通过模块不需要等剩余平台才提交。

## D. OUT-23 — Linux mini monitor 挂载生命周期与占位保护（P1，独立研发）

参考 [平台执行层](PLATFORM-EXECUTION-LAYER-ZH.md) 最新19点前文档与用户讨论：小监视器自 systemd early boot 启动直至系统关机，独立于同步 worker；worker可退出，按需取回/停机时不能让未水合文件被当空数据读写。先明确设计和合法隔离原型，不强制安装到用户真实机器。Windows依旧主要产品，平台静态编译选择，不添加现有Windows overhead。
- 挂载拓扑、普通 FID/目录项变更、按需水合权限分开。运行时 probe flag、实际 Linux kernel UAPI 与 FS，不以版本猜：v6.14 上游有 FAN_PRE_ACCESS，但 FAN_REPORT_MNT/FAN_MARK_MNTNS 在 v6.15 header 才有；无 mount event 时 poll /proc/self/mounts + 重读 /proc/self/mountinfo。FAN_MARK_MOUNT 不适用 FID create/move/attrib 类，拓扑 group 不能与内容权限 group/targetFID混合。
- 持久注册≠活跃挂载绑定。正常卸载不等同文件删除，不传播虚假删除，不重写旧 state。重挂同路径重新核对 mount namespace、mount id、fsid/root identity，数据缺失/队列溢出补扫。mark 本身不是持续打开目录FD，但传统事件/FD可能导致EBUSY，及时释放；不使用 force/lazy unmount 作为正常解决。
- Mini monitor 仅薄 OS 执行和事件转发，业务决策留共享层。只在真实验证占位集、权限和内核/filesystem capability时进行按需水合保护；monitor 停机/worker unavailable 明确拒绝访问未水合对象，不对普通源文件权限事件长期持有。不要把设备文件替换方案当作已支持所有文件语义。需要原型时用单独临时 mount namespace/合成卷与已获授权的测试主机，不修改真实 systemd/内核全局。

**验收：** 普通 mount/unmount while monitor active、故意打开FD busy对照、同路径换卷重挂错身份拒绝、worker/monitor restart、权限请求和超时、队列溢出、重启补扫以及正常普通文件无干扰。实际记录内核 flags/event/return；不支持可做明确部分闭合。没有实机不要声称完整 Linux 原生实现。

## E. OUT-03/04/05/14/15/17 — 公共 DataPack writer/GC、原生历史/回收站真实资格（P0/P1）

WPS Data ordinary pack **读/水合** 与 preview pack 已有真实 owned 544 MiB 证据。WPS 普通 writer/GC 缺实际 provider conditional publication/CAS；不可拿 preview pack 或 append-only head 字段伪造。最新 WPS 自身版本 retained/native proof 修复由 Dot 测，别重复这次候选。
- 公共 immutable pack/article manifest 及 stable refs：实现/审计普通 data pack 目录索引、版本发布、成员精确 Range、更新/删除、cache重建、provider capability + revision publication。WPS exact unique current head/真实 conditional 若不能以主协议证明，采用明确封闭字节域与严格 owner-preserving append-only unique-tip（只有足够证据时）或 HOLD，不弱化 CAS、不越权发布。原生 WPS 协议要求的 hash 例外注明，内部仍 BLAKE3。
- GC 必须使用完整 live/history/trash/pending/unknown 逻辑引用闭包、版本及 generation fence，真实精确 carrier VersionId 对应条件永久删除。S3 PACK_GC_HOLD 已有诸多真实保护测试但未取得真实版本删除资格；对其他 provider 同样不能借用 S3/Local 的虚假语义。旧writer generation有引用不得碰，绝不为了GC删除不明对象。
- 原生回收站和历史动作用实际 provider API/能力：浏览、预览、restore、permanent delete、clear，需 exact phase/receipt/old group identity；CS自管策略支持并保留独立原先route。4s/3600s 消抖/复现组合、packing原生模式跳过history/trash和GC、CS own stable ref group、删除历史连同对象、OS recycle可用同卷原inode验证再恢复，不能生成额外完整副本。已有 OUT15 positive receipt recovery 9/9（13切点），不要重造该修复，也别把新provider复验承诺成真已通过。

**验收：** 使用授权隔离 provider 测试账户/自己建的精确 scope 或真实官方协议 loopback；必要实际并发发布竞争、旧版本清理、跨 provider 组合 crypt/zstd/chunk/packing/recycle/history、unknown requery & 0 replay、range exact version/metadata/B3、真实 512 payload 不额外 spool。没真实安全 delete authority 持续HOLD，允许子项DONE，不为满足任务发无条件 DELETE。

## F. OUT-06/16 — 6000 项冷首屏与其他真实 owner 路由（P1）

e78a2328 有真实NTFS Debug 6000项完整两遍census，冷首轮p50 35.92秒；缓存187页总p50 343.76ms（中位单页1.84ms），后续无重复扫描。34e25673 主动取消真实WinUI52/契约21/Rust4，旧票据/epoch fence 不再影响新页。不要重复写取消逻辑。
- 缓存未命中生产链在 owner async observe 后仍等全量 census 才能返回 first page，UI线程没挂 ≠ 首屏快。检查 `owner_control_ipc.rs`、`owner_browse_recycle_status.rs`、`direct_management_dispatch.rs`、`ordinary_history_page_ui.h`、`processor_policy_ui.h`。优先利用真实原生批量 enumerate/元数据索引减少重复打开与 I/O，但保留 unique scoped authority、两遍可信 native verification、bounded cache/epoch。若先展示未完整核验的临时只读 metadata，要明显标注非正式快照，不能返回正式可操作 cursor、不能授予 purge/restore/delete 权限；完成权威扫描才升级实际条目。
- 补其他真实 provider 和回收站 group 的读-only owner 接线、跨 workspace/share conflict、取消与刷新，继续使用同一公共中间层（非特定驱动 own browser）。不要通过删检查或延长120/150s时限来骗快。
- 真Release GUI 端到端截图/操作延迟应区分冷、增量、缓存命中、切页/主动取消处理；当前只有Debug 6000与合成UI，尚未完整生产provider qualification。

**验收：** 相同6000项合成真实FS目录/回收站 group，5+实际重复样本 p50/p95、workspace/owner/epoch、真实请求数/访问/缓存字节；小结果、300/6000混合、切页取消令牌下真正owner job结束且不reset其他任务、缓存后续页0额外全扫；真实Release界面截图在authorized disposable环境。证明 cold UI首次有效数据时间降低但业务授权和结果不退化。

## G. OUT-02/09/11/20 pinned — 真 Windows 隔离环境验收包（P0）

Dot 的当前 Windows WVM 没有已认证的独立 disposable 非管理员交互 SID，不能拿真实用户 azusa 做注册、安装/修复、回退/挂载等实测。这里需要合作方已有的明确授权隔离 Windows VM/测试账户（不要临时改用户本机账户或凭据）。
- Installer repair：4fb88e7d 隔离ISCC及 NTFS/ACL/native ID 204/204。补真实机器非管理员启动、UAC确认/拒绝、旧未知登记/误登记证据保留、重启、更新/卸载，从真实日志/registry/文件权限证明不存在遗留/假修复。原 UI要求 TaskDialog shield主按钮，不弹PowerShell；只检测自己安装的测试 artefacts。
- OUT09 live owner：e19d8c56 phase1 15/15；d9dc0276 native7/7；0d4ce239 reconnect9/9；a177cc80 Release synthetic GUI52+21；23858def实际本地拥有的 S3 loopback OP11产品 path7/7。补 real WinUI + actual backend同次完整流程：Observe、Preview无修改、Cancel/false confirm、后续开启实际唯一资格、nonce expiry/replay、重连和缺catalog HOLD。不要重新做已经通过的底层代码。
- OUT11 Restic 标准 Go 0.20.0双向已真实通过，cbefb5db developer旧注册GUI fixture已编译未运行。补真实旧注册只读 proof、旧ID升级及最终GUI callback/重开，错误密码/缺失/foreign保持无变更。以上现有真实仓库只可用 owned临时 repo，不扫描用户真实数据。
- OUT20 pinned CF：Windows普通+batch peer源码与安全补丁已主库 2f77a35c（真实基线及恢复通过）；固定 CF 原生路径独立同旧inode归档候选由 Dot 开发和编译，等当时最新主线/候选确认后，在授权隔离工作区实测原已pin、持有共享读者冲突立即延期、回退/重新固定、崩溃重启/unknown、原旧history inode+接收新inode，以及真实 512+512、旧标记保留。CF 原生回退已有本地短独占+旧B3校验，不能声称零持有时间；不在数据上传期持排他锁，无网络或等待。无安全环境则保持运行资格HOLD。

**验收：** 明确 test SID、isolated temporary namespace、OS/SDK版本与实际非管理员交互会话证据（不在账本记录真实账户凭据或不必要身份信息），真实测试二进制版本/截图/日志及自然结果；完成对应范围直接标记，不能用合成代替实机。

## H. OUT-10 完整 P6 非 S3 矩阵 / OUT-24 公共无复制与摘要残留清查（P0/P1）

OUT-10 P5_02/04/06 已真实通过（Go+Rust独立BLAKE3，133 producer files before/after identical）；P6 S3-only 403937a4 已通过，**完整非S3矩阵未跑**，现 fixture 会启动 Windows sshd 并使用当前 USERNAME。只在合法独立 disposable SID/真实测试主机，或独立完全 synthetic SSH server 的保留等价断言的 fixture 上，补 FTP/SFTP/WebDAV/Local full matrix：保原现有 Stage assertions、protocol/remote version/失败与 key 规则，不以 S3-only 代替，不读真实 SFTP host config/authorized_keys/密码。不需要重复已经实测的 S3-only/P5 结果。
- 独立追查所有 driver/Serve/SDK/native paths 的剩余完整物料副本与重复摘要：有真实全量 source copy/complete transformed temp/第二份同源stage 的，先给明确 生产路径（不能把 sink digest read 当磁盘副本），实际过512合成 census，修公共 upstream。实际 sourced memory 不受 disk-copy规则影响但内存须有界。新 YiFangYun 驱动正在其他协作者开发（可读已提交源码、不要覆盖其未提交文件），同样遵循公共中间层。
- 已正在 Dot 开发/验收的 P0 不重复：OUT20 ordinary safety/pinned、WPS retained R3、Serve Local crypt/strict+adaptive、Direct physical-v2 Zstd SDK→LEAF 第一段。可以独立做其他 provider、split downstream 或真实环境 qualification；遇同scope先同步现有 evidence，无需排他锁。真实 compact checksum字段和版本证据不要重复计算实际 byte stream；旧协议 required SHA/MD、独立 final/native proof 是合法例外。
- 给每个有证据的残留创建可执行小切片，不能用 P0 泛泛承诺关闭本任务。逐个真实验证，跨 provider 无条件能力宣传禁止。只有各自 production no-copy 路径、故障保护与所需真实运行都达标才能标记 DONE；其他明确 PARTIAL 和未验证范围。

## 交付回执（可直接复制进权威账本）

- 任务 ID / 子范围、实际 main commit、平台/文件系统/环境和准确构建命令。
- 每个实际执行 selector/命令：自然退出码、真实 pass/fail/ignored（未执行 ignored 不算 PASS）、实际时间和具体错误。编译 / 静态 / owned loopback / 实际第三方或真实 GUI 分列。
- 512 MiB 生产规模应保留现已提交八项手动档的习惯；64 MiB 为快速单测，不能替代真验收。记录文件 native ID、实际逻辑长度与阶段采样范围，同时避免把 logical length 当物理分配或 RSS；必要实际独立读回。
- 更新根 AGENTS.md 简索引和相应设计/验收文档；新任务记录到本表引用的权威账本。执行者同级直接标记验收 DONE：不要仅写“待 Dot 验收/待合并”。真实资格缺失就留 PARTIAL/HOLD并说明需何种环境。


## 19:20 追加进展与 A/B 的共享接口边界

- Dot 的 Local fresh crypt-only R2 已真实编译运行并正常主线 6c681aaa：3/3，显式 512 MiB 80.04s、logical 536870912 B、wire 537002016 B、midstream 持久 native ID 和最终 receipt 同 inode、独立解码 BLAKE3、没有旧逻辑/中间 wire 文件。不要再研发这一已验片。Local one-shot strict bounded-prefix/always 的下一层候选及默认策略校正由 Dot 继续；保已知长度/明确未知拒绝，不将完整 logical+wire 两表示当作无复制。
- A 的共享 MPU metadata journal 应在现有 state.db additive module 建立 reserve-before-begin（失去 upload_id 未知 HOLD）、绑定确切 provider upload ID；实际有序 part ETag + 长度（S3 <10000，非末段至少5 MiB）、单流 wire BLAKE3/extent、持久 CAS Armed 后只一次 conditional complete；实际经资格的 412 与 network/5xx/invalid XML 未知区分，已知 positive 强 ETag 独立绑定 bounded readback，只有精确已确认无副作用/abort positive 才清理。Native complete 目前可能 unquote ETag 和泛化失败；不得用猜测/随意标准化冒充符合 strong validator，务必实际 Native transport 资格，而非借用 OpenDAL 测试结果。旧 Serve parts.unfinished 的启动 blanket abort 绝不能清理新 Armed/unknown 记录。
- B 的共享 API 优先复用 WorkspaceTransforms/SDK plan_streaming_upload + prepare_replay_blake3_only；Direct 已存在 verified reusable source 的原语，VFS 本来随机写入 source 必须可重读，但 wire 应唯一最终 stage。Serve rename/copy 和跨策略转码属于独立资格，不要误报普通用户本地源额外创建了 copy。Direct physical-v2 Zstd SDK→LEAF 第一片另由 Dot；它之后从唯一已封存 compressed LEAF 切所有 member 的 aggregate disk copy，优先复用已有 RemoteSplitReplay / PreparedRemoteSplitV4 / remote_measure(None)，用实际源/sidecar/成员 digest 及 bounded member body 直接发布、保 typed intent/head CAS。
- OUT20 普通及安全恢复已真实主线 2f77a35c；CF 后续语义重基候选由 Dot 编译合成部分。G 主要负责已授权真实隔离系统的运行验收，C 主要负责真实 Unix 能力；不要求合作方重新实现 Windows 普通链。

## 19:46 路径迁移与远端故障实测导航（同一工作包，无需重新领取）

主线近期 split 成 engine/direct/server/serve 等 crate。接手时以当前实际 git tree 为准，不重新创建已经迁走的旧 src 文件：

- Serve 上传：crates/serve/src/serve/stream.rs、preprocess.rs（工作包 A/B）。
- Native Client：crates/server/src/client_transfers.rs（C/H）；Server/Client 生产模块位于 crates/server。
- Direct 路线、预检、成员与 streaming split：crates/direct/src/direct_index_preflight.rs、direct_s3_member_upload.rs、direct_s3_pack_split.rs、direct_s3_split_stream.rs；共同 authority 位于 crates/engine，持久共享 native replacement 仍在 crates/base。迁移不等于真实新版本测试通过。

OUT-21 可复用现有独立受控 S3 fault fixture tests/w29_s3_conditional.rs::w29_s3_exact_5mib_boundary_and_complete_error_preserves_bidir_pending 的实际 5 MiB/5 MiB+1、HTTP 200 内嵌 XML Error 与 409 ConditionalRequestConflict 故障回包模式，保该fixture的 owned-root/private-profile/无环境凭据检查。新 Serve/Native multipart 必须在自己的 route 上实际验证这些故障和响应截断/丢失：200 status 不是完成证明，真正成功须验证完整 CompleteMultipartUploadResult 的强 validator + 独立同版本 wire readback；未知不重派、不盲 abort，保 pending/authority。旧 Direct/Store fixture 只是可复用故障模式，不能替代新 route 实测资格。

## 19:54 补充 H/C/B：新发现的独立无复制残留（静态定位，未实机验收）

- Direct 双向本地远端历史归档：crates/direct/src/direct_bidirectional.rs::archive_remote_before_mutation（Unix Local 分支约1744–1760）创建完整 NamedTempFile，从 verified predecessor 复制全部内容再 persist_noclobber。与 Native Server/Client 已修的旧 inode 问题不同，是双向 Direct 自有远端归档。纳入 C/H，复用公共旧 inode 同卷移动、持久事务、源目标身份、正回执；在无法证明原子质量的 UNIX 目标上 HOLD，不造完整副本。SFTP 同一函数在没有已验证 server-side copy 时下载前驱全份到工作目录再上传归档，属于 B/H 的附加条件路径；不能以全量本地 spool 做回退，需实际有资格的服务器原语或有界远端流+准确 durable receipt。保原始对象/竞争者/未知状态。
- Serve 非原生远端 COPY：crates/serve/src/serve/backend.rs::transfer 约285–320；copy capability 不支持时下载整份到 NamedTempFile 再 publish(destination,tmp.path)，这是必要目的对象以外额外磁盘副本，不是普通业务 COPY 本身的问题。B/H 复用现有有界、条件化 remote source stream 到唯一目标发布与强版本 readback，不支持真实条件/长度/所有权时 HOLD。MOVE 原生能力另行处理，不降低其资格。对已有必要 multipart recovery parts，不要为降低占用提前删除独立正回执或未知状态来源。
- VFS raw Local 已有文件 overwrite：crates/serve/src/vfs_mount/bridge.rs 约720–791，Windows fresh 已用唯一 target sibling，但 raw overwrite 仍完整 stage_http_body 到 system temp .part 后 Store::publish，crates/store/src/remote_store.rs 约2560–2587 Local 再完整复制到独立最终 sibling。Unix Local 新文件也要核此路径。这不是已分派的 Serve transformed fresh path；纳入 B/H，使用共享 NativeReplacement/唯一目标 stage，保证前驱、no-clobber、unknown receipt 和真正 source identity。已拒绝的 transformed overwrite/remote 不冒称现在已成功；实际合成512验证全过程≤必要新/旧inode。
- WPS saved-seed 资格独立小范围：当前 WPS crate 的 snapshot_local seed_only（小于20 MiB）仍复制整源；这是资格 seed-only 路径，不是 ordinary WPS upload。先确认当前实际文件路径及调用范围，去掉额外整份副本或明确不资格，勿把已通过 WPS R3 ordinary 16/16 的生产修复重做。所有上述为实际源码发现，尚未测旧/新真实512时不要宣称验收。

### 追加 B/H 子包：已登记 VFS Local raw 已有文件替换（P0）

详见 [VFS 已登记 raw existing O_TRUNC 原生替换工作包](VFS-OWNED-RAW-REPLACEMENT-WORK-PACKAGE-20270102-ZH.md)，适用 OUT-22 / OUT-24 剩余资格。当前真实 owned v1 Go/Rust 仍 fresh-only，已有对象 O_TRUNC HOLD；未登记旧 HTTP 入口不允许借机自动 enrollment 或 full-body-copy 回退。该独立慢任务共同实现原 native final candidate、真实 prior owner/receipt 与 raw same-inode projection/恢复，旧原文件 share-all B3 + 可信 kernel 见证与尽可能短 rename 资格，真实 old/new 各 512 MiB 以及 actual Go→Rust、冲突/断点/unknown 联动。同行可直接验收推送与更新对应账本子范围，无需 Dot 审核；不将旧 bridge fresh 子项或 transformed engine-only fixture 冒称 existing raw production 完成。

### 20:12 追加 A：已验旧 Store/Direct S3 基线（非新 Serve Native 资格）

详见 [既有 Store/Direct S3 条件上传真实基线](SERVE-REMOTE-S3-BASELINE-ACCEPTANCE-20270102-ZH.md)：f57aa2d6 独立实际 1/1（2.97s），5 MiB 与 5 MiB+1 分段、Complete 内嵌 200 错误及 409 条件冲突保留 PENDING/旧基线/实际数据，实际脱敏 wire 证据。A 不必重复该旧 fixture；新 Serve Native transport、持久 MPU/未知状态/条件提交仍需独立实现和真实资格，不可替代 OUT-21。

### 21:40 追加 A / OUT-21：Complete 已发布但响应丢失的严格恢复尚未实证

Seat A 已实测 5/5 multipart authority、Serve 12/12、512 MiB 与官方 rclone S3 等已记录范围不重复。当前 `crates/serve/src/serve/stream.rs:1776–1819` mock 的 HTTP503/InvalidXml200 在移除 upload、创建/发布 destination object 之前直接返回；:2136–2159 只验证 Unknown、未 Abort、upload ID 受启动 sweep 保护，且解除 fault 同 target 仍 HOLD。该回执不是服务端已成功提交但客户端未收到响应的真实资格。

**新增实测 DoD（当前尚无独立达到此条件的真实已声明回执，OUT-21 PARTIAL）：** 在严格 owned 隔离 S3 fixture，服务器实际先完成条件 Complete、发布精确目标版本并真实丢失客户端响应（不可用仅在提交之前返回的503或bad XML代替）；记录服务器实际版本/目标身份/owner与源流摘要和请求序列。客户端必须保留 durable Unknown，重启应用，复开同一 state.db 及同一个注册 owner/recipe/target/operation；实际确认零第二次 Complete、零 Abort、零覆盖目标或重建同一事务。只有独立的、与该次 operation/owner绑定的精确提交版本/identity证据（而非仅MD5、长度、ETag或相同B3字节）才能本地结算；同名同字节异对象、foreign/unknown identity、缺失或不一致证据一概HOLD，不自动结算/覆盖/重试或清理。实际证明正向exact版本恢复和独立同字节异对象拒绝负例，同时保既有条件冲突和未知语义。保存服务器真实已经提交的持久证据、重启前后数据库receipt与完整 wire census，实际两分支自然退出及被保全的旧目标/版本。不得用已验的512MiB/rclone写入、别的Direct catalog lost-response或单次mock Unknown替代此新增验收。


## 新增独立 RESTORE-P0 工作包：Native Server 历史恢复覆盖当前文件的无副本事务

**当前状态：PARTIAL（Windows owned NTFS + 真实 USN 已完成 `DONE`；非 USN 卷与 Unix/macOS 保持 `HOLD`）。** 这是原 A–H/H 的跨驱动无复制任务发现的新增子范围，关联 OUT-12/20/24（及历史/回收站相关的 OUT-15），不改变权威账本25项分母。

### Seat T 交付与合并后真实 512 MiB NTFS 验收回执（2027-01-02）
- **提交 SHA**：主线合并 **`94adf183a01e4268c12bc27c6c63874d11ee0229`**（`94adf183`，零冲突合入 `121a7fa1`），源 Seat T 提交 **`32cecde21c2465a2a7abb5a5ef819ca509837459`**（`32cecde2`）。
- **改动范围**：`crates/engine/src/server_replacement_stage.rs`、`crates/engine/src/index.rs`、`crates/server/src/server.rs`、`crates/server/src/lib.rs`、`crates/server/src/server_restore_no_copy_tests.rs`。复用共享 `ReplacementJournal` 与单 stage 原生替换路径，覆盖当前旧文件 `O` 时直接将 `O` 同 inode 归档为新历史，禁止 `independent_history_copy_inner` 复制回退；无真实 USN / 非资格卷显式 `HOLD`。
- **静态与分层检查（`merge-restore-p0`）**：
  - 冲突标记扫描（`crates/ src/ sdk/ tests/ scripts/ docs/ windows/`，排除 `InnoSetup-LICENSE.txt`）：**0**。
  - `C:\miniconda3\python.exe scripts/check_crate_layers.py` → exit `0`（**16 manifests and 504 sources checked, 0 errors**）。
- **合并后实测命令、自然退出码与耗时（Windows x64 NTFS，`--target-dir D:\Users\azusa\Documents\CloudSync\target\slow-t-restore-p0 -j 48`）**：
  - `cargo test -p cloudsync-engine --lib server_replacement_stage` → exit `0`（**3 passed; 0 failed; 0 ignored**，`1.33s`）
  - `cargo test -p cloudsync-server --lib server_restore_no_copy -- --nocapture` → exit `0`（**5 passed; 0 failed; 1 ignored**，`4.26s` — 覆盖 `usn_off_holds_without_copy_fallback`、`live_o_modified_or_foreign_inode_holds`、`quota_refusal_leaves_zero_stage`、`prune_history_and_corrupt_h_abandon`、`crash_recovery_all_phases`）
  - `cargo test -p cloudsync-server --lib server_restore_no_copy -- --ignored --nocapture` → exit `0`（**1 passed; 0 failed; 0 ignored**，`85.90s`）
  - `CLOUDSYNC_USN_ACCESS=off` + `cargo test -p cloudsync-server --lib ordinary_server_tagged_restore` → exit `0`（**2 passed; 0 failed**，`0.52s`）
  - 真实 USN + `cargo test -p cloudsync-server --lib ordinary_server_fresh_restore` → exit `0`（**1 passed; 0 failed**，`0.60s`）
  - `CLOUDSYNC_USN_ACCESS=off` + `cargo test -p cloudsync-server --lib ordinary_server_fresh_restore` → exit `0`（**1 passed; 0 failed**，`0.19s`）
- **真实 512 MiB NTFS 普查证据（`server_restore_no_copy_512mib_real_ntfs_census`，`total=85.6028665s`，`restore=11.6575144s`）**：
  - 卷标识：`f850a56450a529f8`（NTFS，真实 `USN JOURNAL enabled`）
  - 原历史源 `H`：`id=f850a56450a529f8:f3220d0000000e000000000000000000`，`acl=abef463c7bde295c5b217b32becc408673ccd68f854ffa261377d20b21854e71`，`len=536870912`，`b3=0c128554ec20a85f2e3f9cf86c9ef994a8cb6ebbd4e9f3ce0a8aabaaa99628eb`（恢复前后不变）
  - 被覆盖当前文件 `O -> archived`：`orig_id == archived_id = f850a56450a529f8:b21f4200000016000000000000000000`（同 inode 归档，零额外历史副本），`priv_acl=abef463c7bde295c5b217b32becc408673ccd68f854ffa261377d20b21854e71`，`len=536870912`，`b3=3263d5fd8c91d3bc79a1c289840438da7831d8a66b238aa7436d55e99d5d4165`
  - 恢复成品 `N`：`stage_id == final_id = f850a56450a529f8:3f962c0000000f000000000000000000`（唯一 stage 直转可见目标），`acl=32195a657be6e29ea74e88ed38b3a58ce8933b7cf1cc6eea92ad42cd88d57576`（与 `orig_O_acl` 一致），`len=536870912`，`b3=0c128554ec20a85f2e3f9cf86c9ef994a8cb6ebbd4e9f3ce0a8aabaaa99628eb`（与 `H` 一致）
  - 全量普查与配额：`census_512mib_count=3`，`staging=0`，`usage=Usage { live_bytes: 536870947, history_bytes: 1073741824, staging_bytes: 0, unmanaged_bytes: 0 }`；重复恢复请求命中已提交正回执幂等返回（零二次发布）。
- **显式 `HOLD` 边界**：非 USN 卷（显式拒绝且不退回复制）与 Unix/macOS 原生恢复替换（需对应平台真实原生 CAS 与实机 512 MiB 验收）继续保持 `HOLD`。

**区分必要写入与实际冗余（源审计基线 76e6ea9a，行号随主线迁移）：**

- `crates/server/src/server.rs::restore` 约1810–1817 使用已验证的历史源 handle，经 `copy_restore_stage_file` 生成一个 owned 恢复成品，再通过 Index `prepare_and_apply_restore`/ `finish_restore`，发布阶段 hardlink 到可见目标，stage/可见目标同一 inode。原历史版本必须保留，故从历史源读到唯一最终恢复成品是必要物理写入，不是要求删除历史源，也不是必须全部“无写入”。临时名称不得导致第二个独立完整恢复 inode。
- 真正冗余是**被本次 Restore 覆盖的当前旧文件**：`crates/base/src/model.rs::apply_fresh_server_restore` → `apply_inner(a,true)`，约1867 `independent_history_copy_inner` 创建与旧文件不同的完整历史 inode，而约1877将原旧 inode 移到 rollback/backup；这形成两份相同旧内容的独立完整文件。旧 pending 恢复路径亦须逐条审计避免再生成同样历史副本。静态确认调用链，不声称当前真实卷已观察到这份复制。历史源的独立验证和唯一目的成品的必要完整写入仍应保留，不能把 sink digest 读取算成磁盘副本。
- CI 53310379318 Windows storage 4/15 与 gated restore 0/1 的旧真实红均卡在第一次 /v1/commit 的 actual native generation USN unavailable（见[CI补包](CI-RED-FOLLOWUP-WORK-PACKAGES-20270102-ZH.md)），尚未到各自恢复/配额断言。不得以该结果宣称 Restore 业务实际失败或已证明磁盘重复；不要启用/改变真实卷 journal，也不能伪造 generation 来通过门禁。

**实施及接口交付：**

1. 复用共享 Native replacement 的 old-as-archive 和唯一 owned final inode，不能单设每种 backend 的复制策略。安全目标：原历史源 H 身份/字节/B3/权限不变；当前旧 O 直接成为同一 native ID 的新历史归档（rollback 与 history 对该旧 payload 不可同时有不同完整 inode）；恢复成品 N 从 private stage 到可见名保持同一 ID，仅一次必要完整写。至少在 512 MiB H/O/N真实census中证明任何一刻无第四个同旧内容的完整 payload、无第二个恢复 stage、没有额外 source snapshot；源不可被修改或删去。源或目标外部可读/争用需遵循原有 share-all/nonexclusive 策略，无法证明精确 native/conditional 资格则 HOLD。
2. 横跨 `crates/engine/src/index.rs::prepare_and_apply_restore`/ `finish_restore` 的 typed Restore pending/receipt 与 recovery，审查 server Restore API（真实 version id、目标path、operation id、epoch、basis、history组、quota/owner）、`model.rs` 的 restore/native replacement、以及 server storage 的 history projection/GC。使用同一持久事务与现有共享 receipt，不创建临时无权威副本；同卷原旧 inode 归档并实现可靠回滚的命名/阶段切换，归档、rollback 和 index 投影由 exact identity 与已知阶段决定，旧 pending/unknown 不盲迁移、清理、重发 Restore 或覆盖竞争者。
3. 保保留数量、空间配额（live/stage/history）及回收站/版本组真实语义。历史记录、原版本来源、实际引用、恢复成品、未知事务须按各自 authority 管理，GC 仅清理确知无引用且有资格的 exact owned 对象/名称，不因为要消除复制删原历史。仅做独立一次目的内容写入/必要独立 final verification；审计完整源/旧对象的重复摘要，若同一可信 held-source/receipt 已有整流 B3 则复用；正确性所需独立最终读回不删，不把用户源全量写作前处理。
4. 先在 Windows owned NTFS/isolated root 实现可信共享迁移，验证可真实获得 native generation USN；不可用的卷保持明确 HOLD，不能替换成伪测试值。Unix/macOS 需要各自原生 no-clobber/identity/CAS、真实文件系统和运行资格，能力不足不落回全量 copy；不更改普通 Windows 热路径或外部协议。

**独立真实验收 DoD（不以64MiB假代512）：** 真实历史源H与被覆盖当前O各512 MiB高熵或显著不同已知B3，恢复N为相应唯一成品；实际记录每个阶段 native file ID/volume/ACL/length/B3/路径与完整 payload census、历史投影、quota及源/目标权限。单次成功、旧 pending恢复、断电/进程重启/阶段失败、返回丢失已知正收据、条件冲突/foreign同字节不同对象/unknown HOLD、quota不足回退、GC引用保留均需独立证据。真实正收据必须重复恢复请求时零第二次发布；未知不盲重发、不清理外方。真实历史源不变、归档O原ID同一、最终N与唯一stage同ID、必要独立最终读回/旧 ACL 和健康兄弟保全。另保至少两个相同的非恢复普通替换基线回归，不反复重跑已验子项。只在授权自有本地 fixture/回环、有资格真实测试主机执行，不碰真实用户存储或未知历史。同行可按实际成功阶段独立标注 PARTIAL/子范围DONE，缺真实USN/Unix/故障恢复的继续HOLD，并在原账本对应行写精确实际commit、selector、自然结果/耗时、完整census/回执hash。


## 新增独立 MANAGED-PREVIEW-OWNER 工作包：Managed HTTP preview 的单 owner 合法生命周期

**状态：产品合法 owner 生命周期设计/实现及真实 HTTP 验收 HOLD。** 对应已有 Managed/Preview 与 owner 资格（权威账本 OUT-09/17 等相关子范围，不新设25项分母；不重做已验 WPS/普通预览 metadata 功能）。预计 ASTRA/Neon 60–120分钟＋验收，建议独立同行直接在主线开发、按实际范围验收标记，不必待 Dot 二次验证；分阶段可编译小步正常 `[skip ci]` 推送，保当前正在运行 CI。先设计并明确作用域，再选择真实授权实现，而不是针对测试绕过互斥。

### 两次真实红点与当前技术边界

- 广 CI 53310379318 head a13421df Windows x64 integration job165096082188 的 `readonly_receiver_png_cold_warm_http_206_lifecycle_and_revocation_without_worker`（tests/cross_device_preview_acceptance.rs）实际 Error: registered CloudSync family route required；旧 fixture 使用生产依赖中无条件拒绝的 legacy Managed `run/open/open_with_preview_host`，尚未到 HTTP 206。
- 独立 Low 在 pin74e47c7d 仅迁移这一 selector，真实隔离 registry + registered Managed preflight、A/B 两独立 root/state/profile 同repo、Init/Attach明确fresh、existing 不重登记。候选仅该test文件，post4fab2c76、patch SHA5704A5DC1D1D746ADBF0280E71AAB20160A4B32E8207B335445559E203AC6132（未提交）；实际 `cargo test --locked --offline -j128 --test cross_device_preview_acceptance --no-run` natural0，24m15s/1456.129s wall（build log SHA30FD97D09458E8713D13F87102DFACCA788603213F352DE2BB325FB953EA7F11），PE9C33F7173D542B885E213146475B0494E6DD94714591BF02B8C32304014CCD71 /45,230,592B。exact 自有临时目录/本地回环测试实际101（25.37s，wall25.45s，TEMP0），日志 SHA D8EB26EC220AFCAC75D96AE4F2ACE9D3F845E5221772D4B14DAC6FF13819DE16：通过此前 registered-family gate 后得到 INDEX STARTUP/SCAN，真实 `workspace or index already in use: workspace-b/.cloudsync-work/instance.lock` Windows os33。候选未修改生产，**不算修后通过或 HTTP206 已验**。
- 静态当前链：`ManagedSession::open_registered` 对该 workspace 持合法唯一 owner/lease；`Server::open` 同root也需要独占或合格授权的生命周期。旧 `into_resident_thumbnail_http_host`（crates/managed/src/managed_preview_sync.rs）要求 server.workspace.root 与 session.profile.workspace 精确一致，之后 observe/stamp/header/HTTP host。当前未发现用于 Managed 这一组合的正式共享 HTTP owner 生命周期入口；已登记 WPS media companion 的共享观察权限不适用于 Managed，不能借用其他 family、伪造另一个root、手造 registry/state.db、放宽锁或隐藏重复owner来使测试变绿。

### 交付与安全约束

1. 在正式 Managed owner/processor-family 体系内定义并实现合法单 owner 的带授权 HTTP 预览生命周期。中间层持有一份明确的 workspace state/index/repository identity 权威，通过正式经验证的 owner/context 供合格 read-only 预览观察；HTTP router/preview 生命周期必须从该权威取得对应范围、generation、read policy和 revocation，不能创建第二个独立并存 writer/owner。保现有 outward route/协议鉴权、身份绑定、读取授权和禁止无grant mutation。平台执行层及存储驱动保持轻量。
2. 审查 `ManagedFamilyPreflight`、`ManagedFamilyLease`、`RegisteredWorkspaceRoute`、`ManagedSession`、`ThumbnailServer` 和现有 authenticated HTTP host/receipt。给出明确创建、复用、退出/revoke、HTTP router任务关闭与所有lease引用消失、重新打开/恢复以及未知状态 HOLD 的状态机，不能提前释放 owner、削弱instance.lock或引入长期排他 payload锁。外部和不同账户、同路径异身份、不同family及 stale/revoked generation 一律不授予读写能力。别将 native/CF/WPS 特例泛化。
3. 按现有用例真实启动合法 owned registry/本地repo/同repo独立A/B root，与实际 token-authenticated loopback HTTP入口联动。保原 hash/metadata/no-grant/旧代或外方拒绝、root identity、range/digest、冷/warm/rename/move/update/revocation、独立回读、B不水合及原有assert，不把实际 Server HTTP 替换成无授权的伪服务。若需要独立结构测试，新测试不能替代原真实 server/HTTP fixture 及其端到端断言。真实设备/第三方账户须另有授权，现未执行。

### 实际验收 DoD

- 独立 Windows owned TEMP + 隔离 registry，先 scoped `cargo test --locked --offline -j128 --test cross_device_preview_acceptance --no-run`；真实完整 `readonly_receiver_png_cold_warm_http_206_lifecycle_and_revocation_without_worker -- --exact --nocapture --test-threads=1` natural0/1 passed。证明实际生产合法登记/owner identity 和只有一个授权 owner（不绕instance.lock），实际 HTTP 206 唯一范围、size/BLAKE3、正确 PNG bytes/dimensions、pack range 与 no original hydration/read，warm reuse、rename/revoke、no grant/foreign/disabled gate 的既有负例与 IO=0 断言保持。若该条件不全，保持HOLD。
- 附加合法生命周期故障/重启：并行请求/取消、已撤销旧gate或过期scope拒绝、失效/持久未知证据保留、关闭HTTP工作后相同owner合法重新打开、没有 stale grant/second owner；原内容/metadata/ACL/历史和回执不误改。记录真实源commit、固定PE、准确selector自然结果、计时、安全授权/owner生命周期和原失败log；不以纯策略测试、孤立metadata或 Windows编译替代实际 HTTP/跨设备资格。
- 当前81a98edd metadata/no-grant owned fixture 1/1是独立已有通过范围，勿重复；不同的 receiver 实际101仍保留。仅在真实通过对应子范围后更新正式账本及CI补包，未覆盖外部/实际多设备/真实CF仍HOLD。
