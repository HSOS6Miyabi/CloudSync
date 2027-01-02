# 代码维护优先级与渐进拆分路线

本页记录当前 Rust 核心模块的维护性快照和下一步建议，而不是一次大规模重写授权。文件行数、函数数、内嵌测试数是当前源码的粗略计量；内嵌测试数不代表完整覆盖率，跨文件集成测试、平台条件及实机验收需另查。不得仅因代码长或格式紧凑就修改已通过验收的行为。

## 优先级（独立工作包）

| 优先级 | 当前模块规模（行） | 建议边界与验收门槛 |
|---|---:|---|
| P0 | `index.rs` 2098；`client.rs` 2174 | 将持久化索引、只读共享索引、普通提交/恢复/移动及快照与游标视为不同边界。首先统一纯数据编码、读写协议重复逻辑。保持 range digest 的 wire 字节、排序、`Entry::wire` 去除本机 file_key、revision/object_id 和 checkpoint 语义。故障注入覆盖部分提交、已结束但丢失回执、只读 owner 不改库、客户端回放与不同步基线。 |
| P0 | `local_managed_repository.rs` 2687（约335个函数）；`managed_local_profile.rs` 1409；`managed_streaming_catalog_v4_chain.rs` 1441 | 先绘制 owner/session/generation/physical identity 状态转换，再将纯校验和具体数据库、文件提交分开。保持现有 marker、journal、CAS、物理锁及 readback 的先后。每次只抽一个可用等价测试证明的边界；断电/异常退出后不得把不确定记录变成成功或重新授权。 |
| P0 | `direct_s3_host_catalog_sqlite.rs` 3192；`direct_s3_pack_split.rs` 3832；`direct_s3_route_runtime.rs` 2992；`direct_s3_reconciliation.rs` 2466 | 现有 typed witness/版本边界继续保留。SQL 状态、远端可见布局及本地物理 journal 不是同一个事务。拆分读取投影、规划和执行时保留有界读取、精确版本/所有权、明确 HOLD。按阶段 crash/reopen 和正负向真实后端测试后才能合并；不把模拟服务回执当真云验收。 |
| P1 | `remote_store.rs` 4213；`server.rs` 3573 | 后端适配层过大，宜先按配置/能力、传输、读取目录、条件写入/删除、远端版本回执分组。只把真正等价的共享能力抽取，不能用通用实现掩盖不同 S3/WebDAV/SFTP/Local 语义或改变兼容契约；用现有各后端集成验收矩阵。 |
| P1 | `immutable_pack.rs` 1363（约169个函数）；`preview_pack.rs` 1540（约170个函数）；`large_file_streaming_chunk.rs` 4148 | 文件格式、预处理器顺序、流式 IO、存储索引、布局证明分层。先冻结公开格式黄金向量和旧版读取兼容，再用小步拆分，保证透明压缩、加密、pack/split 身份和原子恢复。不能把配置开关展示为实际已经提交的布局。 |
| P1 | `explorer_joint_v3_publisher.rs` 5429；`managed_packed_catalog_desktop.rs` 4312 | 以 root owner/lifecycle、可视布局读取、发布计划、平台调用及确认回执做职责分层。不把 Explorer 状态当作上传完成依据；保留 Windows 注册代次、物理对象确认、取消和过期状态拒绝。需要可见实机 UI 与重新注册原始数据无损验收。 |

## 小步实施规范

1. 先检查当前 `git status` 和并行人员负责的路径。已有未提交修改不覆盖，禁止整仓格式化或一次搬迁所有大文件。每个补丁记录来源、保留的错误/异常语义、测试与回执范围。
2. 优先抽纯算法、无 IO 的状态映射、重复编码和局部查询，不改变锁持有时间、SQL 和文件动作顺序；不随意更换持久化 schema、公共 SDK、用户默认行为、错误文案或协议。
3. 文件移动、临时状态、私有表和日志必须有可恢复的真实物理证明；未知、缺失、冲突原样保留，不能自动删旧版本。不要用新的标志替换既有所有权证明。
4. 为每次提取补旧/新等价用例、边界和失败用例；涉及格式/协议时先验证既有向量及外部实现。单独编译一个 helper 或实际 SQLite 的等价验证不等于完整 crate、端到端或线上验收。系统性编译和测试应由统筹端统一执行，避免并行重复依赖构建。
5. 维护本页与具体模块维护文档；`AGENTS.md` 仅索引/速查，不复制这里的完整设计细节。涉及任一存储驱动的共享需求时，核查其他驱动并尽可能统一公共实现，不随意修改既有契约。

相关文档：`STORAGE-POLICY-MAINTAINER-ZH.md`（选择性同步、预处理器与真实布局）；`WINDOWS-CLOUD-RECOVERY-V14-ZH.md`（Windows 业务故障、CFAPI 与实际验收边界）。

## Rust crate 拆分：顺序与依据（2027-01-02）

现有 crate 与职责见 [目录速览](MAINTAINER-DETAILED-RULES-ZH.md#目录速览)。目标是改一行 wps、direct、server 或 managed 时只重新编译该部分，并让 CI 并行编译各 crate。

- **计划中的拆分已全部合入**。`src/` 由约 21.6 万行降到约 1.9 万行，保留 `main.rs`、`desktop_ipc.rs`、`explorer_joint_v3_*`，以及需要同时用到多个 crate 的测试。
- **自下而上**。原先 52 个模块共约 19.1 万行互相循环依赖，所以先拆共同的下层，再拆各个引擎。合入顺序如下：
  1. `formats`（`cdf591f1`）：数据包、大文件分块、预览与仓库密钥的格式。
  2. `store`（`0b25f8c3`）：`remote_store`、`ssh_io`、`sftp_native`。Direct 专用的 S3 分包上传不在此层。
  3. `engine`（`27f916a0`）：索引、工作区注册、按需文件、处理器家族准入、历史与回收站日志。
  4. `wps`（`32561f36`）、`direct`（`3c988392`）、`server`（`43ad1508`）、`managed`（`a0169195`）、`restic`（`d18dd98b`）、`serve`（`c068afdf`）。`managed` 的测试要用 `server`，所以排在其后。
- **每步只移动代码**。行为、格式、默认值与公共接口不变，测试名不变（只有 crate 前缀不同）。跨 crate 才需要的 `pub` 标记 `#[doc(hidden)]`。需要上层的测试留在 `src/`，用 `#[path]` 保持原模块路径。
- **单独测试一个部分**用 `cargo test -p cloudsync-<crate> --lib`。

拆分前（`52873d8a`）改一行后的耗时，Linux，单位秒，拆分后的同组测量尚未进行：

| 改动位置 | 检查 | 该部分的单测构建 | 主程序 | 全部测试构建 |
|---|---:|---:|---:|---:|
| wps | 22.0 | 43.3 | 54.3 | 79.9 |
| direct | 22.1 | 43.6 | 38.6 | 73.4 |
| server | 22.6 | 44.3 | 37.8 | 78.9 |
| managed | 23.3 | 44.0 | 38.3 | 76.4 |

只清除本仓库的 crate 后重新构建：检查 26.9 秒，全部测试 95.7 秒。

## 2027-01-01 维护性改进的验证边界

本轮在当前工作树渐进修整，不借机改变公开 SDK 数据结构、远端格式或默认行为。实际复现并修复的边界包括：

- `workspace_paths.rs`：扩展路径解析不能在 UTF-8 字符内部切片。`.strm`（`links.rs`）、监听器（`observer.rs`）及 WinFsp 挂载点（`vfs_mount/status.rs`）共享不区分大小写的 UNC 词法识别。词法等价不表示物理文件身份；WinFsp 仍只接受本地挂载点，扩展 UNC 不能被解释为当前目录的相对路径。针对各原逻辑的隔离重现失败、新逻辑回归通过；这不是实际挂载或远端文件操作的证据。
- `sketch.rs`：恢复页必须整页验证成功后才推进游标或追加 cell，不能因页面后部出错而留下半更新状态。内存和磁盘恢复共享验证逻辑，保持成功路径与 wire 格式。隔离的实际源码回归原版失败、新版通过；全 crate 测试单独验收。
- Java `Wps365Path`：`startsWith` 要求根类别相同，绝对 `endsWith` 必须匹配完整绝对路径，只有相对后缀按组件匹配；不同文件系统不匹配。回收站分页下一个 offset 超过 int 上限必须返回既有 `invalidResponse`，不可抛出未分类的溢出异常或发出后续请求。两个问题均先复现并新增回归，不变更公开签名。
- `index.rs` 与 `clientdb.rs`：共享范围摘要的既有 wire 字节、远端位置与 checkpoint SQL 写入顺序；范围树补最后叶删除和远端 scope 隔离测试。独立 SQLite 实测与源等价检查为局部证据，合并构建后再运行 crate 测试。
- C++ Windows Search 纯状态策略以 MSVC C++17 `/W4 /WX` 实际构建执行退出 0，另有 2,560 状态组合与 11 项重试/修复映射；桌面 IPC 头文件 MSVC C++20 `/EHsc /W4 /WX` 语法检查退出 0。这些不等于 CFAPI、Explorer 或 WinUI 实机端到端验收。
- Java SDK 已修复 strict-only JSON 语法检查，旧宽松 `parse` 契约与调用点保持不变；无效 GET/POST 响应继续按既有业务错误分类，未知 POST 结果不自动重放。当前本地/合成 loopback 选择性运行 40/40 组、正常退出 0；71 个源文件编译前后及随后核对指纹不变。另 17 个 NWAFU/email 外部或环境集成组没有运行，不计为通过。完整测试回执保存在本地维护验收日志（`test.log`）中，提交文档不包含与开发者账号绑定的绝对路径。

第一次 Rust x64 核心库测试构建使用 `cargo test --locked --offline -p cloudsync --features owned-wps-loopback-fixture,webdav-http3 --lib --no-run -j64`。`target/audit/quality-20270101-unified/` 保留构建日志、退出标志、改动文件启动后指纹和 MSVC 纯测试证据。最新多包命令为 `cargo test --locked --offline -p cloudsync -p wps365-sdk -p cloudsync-transfer-io --features cloudsync/owned-wps-loopback-fixture,cloudsync/webdav-http3 --lib --no-run -j64`。OpenSSL 的 MSVC `nmake / _build_libs` 是原生构建步骤；Cargo jobs=64 不保证此子构建实际并行。构建和测试完成前，不把旧版或其他并行人员的产物当作当前工作树已通过。

第一次统一 x64 编译已实际完成；固定二进制实跑 CloudSync 核心选定 50/50、Rust WPS SDK 选定 38/38、transfer-io 全部 14/14，均正常退出 0。日志、精确过滤器和二进制身份位于 `target/audit/quality-20270101-unified/`。其后并行人员仍对当前工作树进行了修改，故这些回执绑定第一次编译，不代表最终工作树或全仓测试已通过。当前最新多包编译及最终指纹核对另行完成。最新构建曾发现 E0425：非 test 的 `owned-wps-loopback-fixture` 调用既有 resolver，但其定义仅受 `cfg(test)` 控制；单行改为 `cfg(any(test, feature = "owned-wps-loopback-fixture"))`，保留默认生产行为和公共契约，修正后的构建仍在验证。核对最新编译启动时的 1500 个源文件指纹发现 17 个后续并行变更，SDK 修正文件保持一致；不可用这一快照的编译结果证明后续工作树通过。

### 自动修复的维护边界（后续专项）

`sync_autorepair.rs` 注释应与实际调用路径和副作用一致：区分启动配置修复、启动时受限重试和运行时恢复三层。并行人员已将启动重试扩展到 Mount/Serve 等入口，但不能据此假定所有模式都执行了每种配置修复或运行时恢复。加密索引检测的查询失败处理、备份返回状态与配置替换顺序、临时文件清理的所有权证明及预算判定顺序均需针对现有模式逐项验证。特别是，不应把名称和年龄等启发式判定注释为已证明孤儿，也不应把尽力备份注释为成功持久化保证。此处为源码核查发现的待复核契约边界，不代表已修复或已发生实际数据损坏。专项应以独立夹具验证不确定状态、异常退出、并发和恢复前后内容完整性，且避免无条件重写正在由他人维护的模块。
OneDrive 的当前源码差异：`onedrive/state.rs` 以 `onedrive-v1.json` 保存状态；新的并行修改已在严格布局中允许配置备份、last-known-good 元数据及会话备份命名，旧命名冲突在源码层面已处理，尚无受控实测。`sync_autorepair.rs` 已不再仅探测 SQLite：新增 LKG 正向加密标记和 OneDrive JSON 分块探测；但仍需验证真实状态校验、读取错误、SQLite 查询错误和缓存阴性标记是否保守。原分块读取以 lossy UTF-8 字符串按字节截取 64 字节尾部，可能在非 ASCII 字符内截断并异常退出。已改为同样的 64 KiB 读取及 64 字节重叠的有界字节扫描，保留原 ASCII 标记组合，修正文件打开类型引用；读取失败按原保守意图返回保护状态，不把启发式匹配等同于完整状态解析。实际使用从当前源码原样提取的 helper 和新增源码测试，以及独立生成的中途读取失败夹具，直接 Rust x64 单测编译和执行均退出 0、2/2 通过（跨中文边界、两种跨块标记、普通标记阴性和读取错误保护判定），回执 `target/audit/quality-20270101-unified/onedrive-marker-utf8/{build,test}.{log,exit}`；只证明该局部函数与合成字节输入，尚不代表整 crate、真实 OneDrive 状态或数据恢复验证。备份失败返回值、配置替换顺序和会话文件删除前备份检查仍待专项处理；通用临时文件清理先于重试预算或适配器决定时，不能声称拒绝重试必定零副作用。并行人员当前正在修改自动修复与启动路径，旧补丁不能直接覆盖；用真实状态格式、独立生成夹具和当前版本复核。以上是源码观察，并未证实实际用户数据损坏。

### SDK 单元回归与启动代码后续变化

修正后的 Rust WPS SDK 已独立完成本地 x64 单测回归：Cargo 单测产物 `wps365_sdk-670a7989754e2e14.exe`（SHA-256 `9B7AB684867D9AF5CEE6C15419A15BDA45F17E97EB04AC20058137C1BA055A84`），对应 Cargo 单测指纹 `B66C68B87C2D285389BB3459DCB9632B72FCD9CD5A1C54D0CD2AC6BC855F97C6`、启用 `owned-wps-loopback-fixture`，`rustflags` 包含 `--cfg reqwest_unstable`。51 个 SDK 源文件指纹已核对，按既有精确筛选清单实际运行 38/38 通过、0 失败、0 忽略、137 项未筛选；退出 0。相对回执 `target/audit/quality-20270101-unified/post-fixture-gate-sdk-unit-targeted.log`（SHA-256 `24FEA51F1F5EE43D1AA43124D9BE575CBDBA968F9EA3403AE27B205DB4B1CB2E`）及同名 `.exit`。此为已完成的 SDK 单元产物专项证明，不是完整多包构建结束、CLI 二进制验收或实际云账户验收。

启动入口并行修改已将共享配置捕获改为 `RefCell`，源码中打开路径以短期不可变借用读取配置、重试回调用可变借用替换配置，缓解此前双闭包捕获冲突；尚未形成实际 CLI 二进制编译验收。核心库 `--lib` 测试不能替代 `--bin cloudsync` 编译，应分别验证默认无测试夹具的路径与启用夹具的构建路径。

### 修正后统一多包编译和定向回归结果

上述最新多包 x64 `--lib --no-run` 构建已正常完成，25 分 52 秒，退出 0。实际回执 `target/audit/quality-20270101-unified/post-fixture-gate-lib-no-run.log`（SHA-256 `645790E1AA547D0C23EFF925E004E6548E7BA4433657590230AEB94BA92CF059`）及同名 `.exit`，其中 Cargo 明确输出三个单测产物路径。使用固定产物独立运行：

- CloudSync 核心库 `cloudsync-393345ec14765bd6.exe`（139,908,608 字节，SHA-256 `2A807E6937035350BEC86C08DBEBCA72F891D97EEE3C97DA0AD9212FEA037318`），定向 50/50 通过、0 失败、0 忽略、1374 项未筛选；`post-fixture-gate-core-unit-targeted.log`（`EC35872E869EA9C241E84C8714044B83AFC4FE8BB54DEFD74B06CA727588DFAC`），退出 0。
- Rust WPS SDK 38/38 通过、137 项未筛选，退出 0；统一构建输出的 SDK 单测产物与上节单元专项验证的 `670a7989754e2e14` 为同一哈希。
- `cloudsync-transfer-io` 单测产物 `cloudsync_transfer_io-3b521f1e3c928163.exe`（3,704,320 字节，SHA-256 `3D4DEDE1725780FEE0DD44A367D7AADEE533E1BF4055EBDD1481F7D8D0B35CFE`），全部 14/14 通过、0 失败、0 忽略、0 未筛选；`post-fixture-gate-transfer-unit-targeted.log`（`1337CF07147CBFA1A63C20EC4334314BC7A7A069C975473210EE91A5CC7D60C2`），退出 0。以上回执均在相同相对审计目录，分别绑定三份实际单测产物。

范围说明：本轮核对构建开始时 1500 个源文件指纹发现 17 处外部并行改动，不能把编译成功和定向测试外推为逐字节覆盖最终当前树、整仓测试通过或所有供应商验收。SDK 单点修复文件保持一致；编译结果只代表实际产生的产物和列明的回归范围。当前另有 CLI 二进制编译检查（`--bin cloudsync`）已启动，尚不计作通过；安装器、真实云账户和完整同步场景也不在这些单测结果内。

已完成启用测试夹具及 HTTP/3 的实际 CLI 类型检查：`cargo check --locked --offline -p cloudsync --bin cloudsync --no-default-features --features owned-wps-loopback-fixture,webdav-http3`，3 分 18 秒、退出 0。相对回执 `target/audit/quality-20270101-unified/bin-check-fixture-h3.log`（SHA-256 `7979BACEA41B4817FAE02EA2B53F83EDC1E81A3D33CDFB46142A08296C13CF7D`）及同名 `.exit`；该次 CLI 检查所用 1500 项源文件快照 `bin-check-source-pins-before-build.json`（`8CC756F438786105DA401E1438B1FBFAA7211D21E5631AEC2D44483A7525D53F`），完成后独立复核零修改、零缺失、零新增。该配置的 CLI 入口已通过编译与类型检查，未执行程序运行时或真实供应商同步；日志仍含编译警告。无测试夹具/无额外 feature 的独立 CLI 类型检查也已正常完成：`cargo check --locked --offline -p cloudsync --bin cloudsync --no-default-features`，2 分 43 秒，退出 0。相对回执 `target/audit/quality-20270101-unified/bin-check-no-features.log`（SHA-256 `739AF6C5ED092AC591B6FE737B0D901D34D7845D19E5E8E0E3060F4FE08CD2B7`）及同名 `.exit`；完成后再次独立核对同一份 1500 项源文件指纹 `8CC756F438786105DA401E1438B1FBFAA7211D21E5631AEC2D44483A7525D53F`，零修改、零缺失、零新增。两种 CLI 配置均仅为编译与类型检查通过，均仍有编译警告，不是运行时或全流程验收。不得用此前另一份源码快照的核心库单元测试替代这里的入口检查或反过来外推。

### 定向清理无效编译警告（本轮新增）

本轮新增的 10 个源码文件改动仅限明确可证实的私有测试辅助代码与导入。SDK 的同步参考读取器、进度节流判定、分块证明参考读取器、缓存分块几何验证及旧哈希基准函数仍保留在 `cfg(test)` 下；删去一个无调用的私有构造函数和一个无用导入。首次新编译暴露遗漏的跨模块依赖：`parallel_parts.rs` 通过父模块导入实际引用了 `BlockPartProof`，它是生产发送路径共享的长度和 MD5 证明，不能受 `cfg(test)` 限制。已恢复生产可见性，并将测试参考读取器的注释移到相应类型旁。重新核查整个 SDK 后，其余辅助类型及函数仅有测试引用。实际异步传输、上传证明、分块会话、公开类型与协议不变；修正版本尚待新统一构建验证。忽略的本地基准仍保留，不当作本轮已执行验收。

CloudSync 核心涉及 `cloud.rs`、`cloud_windows.rs`、`extension_rules.rs`、`moves.rs`、`exclusions.rs`、`logical_object.rs`、`large_file_chunk_prepare_v2.rs`、`large_file_chunk_fresh_descriptor_v2.rs`。仅按真实引用条件限制非 Windows 或测试专用导入，移除两个确定无引用的导入；不删除未知用途的类型、witness 或接口，不用全局 `allow` 压制警告。十个文件修改前后逐字节核对，包括两个原有混合换行格式文件，未顺手格式化其他代码。

本轮新统一编译仍在进行，暂不宣称警告消除或回归通过。此前实际 Rust 定向 102/102、Java 本地 40/40，以及两种 CLI feature 配置的类型检查已完成，均绑定当时的产物与源快照，不覆盖本轮这十个新增变更。

### 自动修复：中断写入与重试顺序（待专项验证）

此项仅为当前源码观察与测试建议，尚未实测复现实际用户数据损坏。现有配置替换已使用同目录临时文件、写入同步与原子替换，应保留；需要复核原文件读取失败、备份失败及同秒命名碰撞时是否仍继续替换，以及配置在内存中是否在持久化成功前已经改变。建议先准备独立配置候选、持久化唯一且不可覆盖的备份，再替换文件，成功后才更新内存并报告完成；历史备份清理应在新备份确认之后。会话文件备份和删除也遵守先确认备份、再删除的顺序，不改变旧缓存契约。OneDrive 的状态发布实现已展示文件同步、提交及内存更新的先后边界；需保持其严格状态目录布局约束。

专项使用独立生成的临时目录和确定性错误注入：备份创建失败、备份后替换失败、同秒两次保存，分别核对原文件、备用副本和内存状态，不能只检查返回值。旧 staging 文件超过年龄不能证明其无所有者；启动重试回调拒绝、运行恢复预算耗尽、持有租约或仍在 journal 引用的长任务应保留相应临时文件，仅有实际所有权和生命周期证据的孤儿允许清理。验证时用隔离模拟故障和生成的时间戳，不接触用户真实同步状态。先核对并行人员当前版本再局部修复，避免覆盖其已有改动。

### 共享传输退避与 Windows 生命周期（本轮后续）

`transfer/backoff.rs` 两套 HTTP 客户端错误类型共用原来完全相同的状态码压力判定，仅抽取私有函数，仍保留 408、429、502、503、504 五个状态码、超时及现有其他 typed error 判定，不扩大至其他 HTTP 错误。批量错误数仅用于累计提示阈值，每次报告最多降低一个准入档位；静默窗口自最后一次压力事件起算。上传串行提示不是实际调度授权，仍由具体适配器控制受影响的会话；调度锁在发送展示事件之前释放。新增正负状态码表测试，等待修正后的统一编译及定向回归，尚未计作通过。

Windows 已原地补充小范围生命周期说明，仅修改注释，不改变既有操作顺序：`managed_picker_coordinator.h` 明确协程帧从 admit 到自然返回的所有权转移、子帧生命周期及 apartment 初始化归具体 owner，协调器退出等待已接受任务，不等于 UI 取消；`child_pipe_iocp.h` 明确借用输入和回调缓冲区有效期、异步取消后仍须持有 Pump 直至实际 drain，阻塞 drain 不应放到 UI 定时器路径；`decision_process.h` 明确 transport_error 为空不等于业务成功，还须核对进程退出和操作回执。三个头文件原始及目标逐字节指纹均已核对，全部非注释行（含换行）完全一致；此注释变更晚于本轮 Rust 统一编译启动快照，不是 Rust 行为变更。

此三头文件已实际通过 MSVC x64 14.52 C++20 `/EHsc /utf-8 /W4 /WX /Zs` 三项最小语法检查：独立 coordinator 头文件、`shared_infra_test.cpp`、独立 `decision_process.h` 头文件，各退出 0；另 `tests/transfer-io-policy.ps1` 源策略检查退出 0。回执位于 `target/audit/quality-20270101-unified/windows-lifetime-comments/`，分别为 `coordinator-syntax.verified.log`、`shared-infra-syntax.verified.log`、`decision-process-syntax.verified.log`、`transfer-io-policy.log` 及同名退出回执。这是语法与源策略检查，不是运行时测试或真实 WinUI 验收。尝试的既有可选完整 UI 头文件测试 `conflict_pending_decision_test.cpp` 未通过编译，报错位于未修改的 `conflict_pending_decision_ui.h`（缺失 Windows::Data::Json 声明、MockApp 方法与 sync_recovery 相关声明）；原失败日志 `conflict-decision-syntax.log` 保留。随后已确认为可选测试夹具缺少生产代码已有的 include 与 MockApp 接口，修正仅在 `CLOUDSYNC_VERIFY_CONFLICT_DECISION_UI_HEADER` 内增加 11 行测试专用代码，未改动生产 UI 头文件或 main.cpp。修正后同样的严格 MSVC x64 /Zs 可选 WinUI 头文件检查和普通夹具 /Zs 检查均实际退出 0，无编译警告或错误；新回执 `conflict-fixture-corrected.log`、`conflict-fixture-plain.log` 及各自 .exit 保留在同一相对目录。原失败已在该夹具范围解决，但这不是完整 GUI 编译或实际运行时验收。

### SQLite 恢复与 Serve 上传暂存保护（已实施，定向回归通过）

新共享数据库恢复路径原先在部分 salvage 或重建后返回连接，Serve 随后的 journal 初始化和孤儿分片清理可能把遗失元数据误认为上传已无主，从而移除仍可恢复的暂存文件。未观察到真实用户数据损坏；这是源码确认的条件性风险。本轮只在当前工作树实施明确的窄范围保护：

- SQLite 恢复仅由明确的 DatabaseCorrupt/NotADatabase 类型触发，不将 IO、锁协议或 API 错误直接视为库损坏。行值转换保持合法 TEXT、BLOB、数字与 NULL 语义；无效 UTF-8 TEXT 返回转换错误，不发生 panic 或有损替换。现有调用方安全门槛在 Stage1 之前检查，HOLD 不执行后续隔离、SHM 清理、REINDEX、salvage 或重建；其他调用方 SafeNonDeletingRebuild 原有恢复分支保留。WAL 元数据读取出错不再视为文件不存在。
- Serve 在已有独占 journal 锁的边界内，缺失/零长度数据库且存在历史痕迹时停止初始化。历史痕迹包括暂存分片、数据库旁文件、恢复候选以及上次锁文件；远端 multipart 会话可能仅有数据库元记录，没有本地分片。独立审查指出历史锁的判断刻意保守：首次启动如刚建立锁就中止，也可能造成歧义，不能自动删锁或以空数据库覆盖来消除提示，需依据实际状态核对。无历史的全新空目录仍允许初始化。
- 对非空既有数据库或有历史的目录，必须先确认预期 journal 表，才允许普通 bootstrap 和清理。不能把损坏库重建或 partial salvage 的回执当作原 journal；遇到此类恢复结果，必须在清理前停止。检查文件叶类型时不跟随符号链接或 reparse 对象，拒绝无效暂存名称；此为保守叶检查，不宣称已新增完整物理祖先或外部并发所有权证明。

定向测试新增缺失数据库与暂存、缺失数据库与旧锁、损坏数据库与暂存、不完整表与暂存、无旧锁但既有不完整表、全新初始化及重新打开六项，同时保留正常重启配额回归。随后当前实际 Cargo 定向测试正常退出 0，7/7 通过（六项新增保护与既有重启配额回归）。精确日志 serve-journal-protection-targeted.log SHA-256 3F9835C9AFBB6A600AAAEE0267E95A353F11397F2BA3A46146D655186469BAD7。绑定的核心 x64 单测二进制 SHA-256 F773DA76AAD0EE5C9380BE161B4086328F02499317DC99FBDB5E9F46C0E6B387，140134400 字节；owned-wps-loopback-fixture + webdav-http3 配置。这里只证明定向生成夹具，不代表全套测试、真实服务器断电、全部驱动恢复或用户数据已验收。补丁落地时目标 SHA-256 为 `db_recovery.rs` 的 `F72E28E3E9BB535C85F0CA3F30A9AE2B088B330F8707E2002D16FF5EC5B9342A` 与 `serve/parts.rs` 的 `EB4F94264ED7DABE794B68F9610788982393CC06984F3810FE4481ED8A8CF0F2`。随后并行人员再次修改 db_recovery，复核时为 `288FF2752A5B4E64F47CE5EE81C0C9FF2552ED322EA5B76BA6D238F69FEEEFF1`；上述安全门槛、类型判定和文本转换仍存在，Serve 指纹不变。最终验收必须绑定实际编译输入，不能仅凭落地指纹声称整个工作树通过。

同一固定核心二进制独立运行并行 owner 后增的两个 SQLite 合成回归：stage2_repair_live_index_and_stage3_salvage_preserve_rows 1/1 正常退出 0（日志 FD511A6BAF5678AC9172D5DE3E9922919FE2DAA4793D2E11D110F8EAF4AF8DEC）；open_or_recover_sqlite_recovers_corrupt_index_page_and_preserves_rows 0/1 退出 101（日志 43D9EFF3682A1D5BF7115A964F1C18D10A8697C2E02EE433B073DE3DB384A1C1），db_recovery.rs:575 的 quick_check_ok 断言失败。前者仅覆盖直接 Stage2/Stage3 夹具；后者显示当前 O(1) Stage0 schema 探测可能未发现索引页损坏即返回连接。尚未证明在已识别 typed corruption 后越过 HOLD 门槛。此已记录为未解决的独立异常，不能标为通过或据此宣称实际用户数据库受损。需由 owner 明确健康快路径的探测范围、使用时机及恢复测试口径；回执位于同一维护日志目录 db-recovery-owner-*.log 及其 .exit。
仍待独立 owner 审查：隔离备份返回值与真实持久化证明、旧备份保留策略、其他后端 partial salvage 的应用 schema/binding/journal 完整性与非原子替换，以及多个暂存清理动作前完整查询预检。这些未随本轮修正；已有恢复策略不得仅因接口名称而视为安全，先验证真实状态、回执与异常路径，避免直接覆盖并行维护者源码。
### 工作区注册表与配置恢复：待实施的窄范围保护

以下为当前源码复核后的独立候选补丁，均仅完成适用性检查，尚未合入、编译或运行；不计入已修复项。继续使用现有公开 Result/配置格式，不把维护性整理扩大为后端契约变更。

- 注册表 workspaces.rs：共享锁下的枚举必须是只读操作，不可恢复备份或静默省略失效的规范注册记录，否则重叠检查可能被误导。候选补丁将此情况明确返回 workspace registration {profile} is unreadable or invalid; retained，保留原文件与现有备份；健康注册、快照、连接保持原行为。两项待跑的隔离回归覆盖有可读备份仍只读 HOLD、独立路径原本可连接但损坏规范记录出现后阻止新注册，均核对目录项和文件内容不变。
- 远端配置 remote_store.rs：普通严格读取及 BOM、已有字符串映射行为不变。只有进入格式错误恢复路径时，才按已知后端的明确可规范化标量清单生成完整候选；重复键、未知字段、无效映射或未知标量需要复核，而不是丢弃。输入与规范化输出都受原 1 MiB 上限约束，写入前准备唯一、同步并精确读回的原始备份及严格解析成功的候选，替换后再核对实际内容。缺失、IO 错误和越限不是自动使用旧配置的证据；last-known-good 激活须由具体 owner 验证目标及绑定关系。候选补丁及测试尚未运行，不能据此宣称所有原恢复路径已安全。
- 启动配置选项修复 sync_autorepair.rs：保留原选项修复规则和 dry-run 行为，但先在独立配置副本计算，持久化成功且普通文件句柄精确读回验证后才更新调用者；失败不提前修改内存。修复阶段应拒绝重复的嵌套键，普通读取契约不变。与调用者内存语义相等并不能证明较早的文件代次；实际文件指纹只从修复时开始，替换前重查不是 OS 原子 CAS。唯一备份确认后才允许替换，候选不自动清理来源未证明的旧备份。尤其需要明确区分提交前错误与原子替换已经执行、随后同步或读回失败的情况：后者必须停止并重新读取、核对当前文件及其绑定，不可忽略错误后继续使用旧内存配置，也不可自动重放。当前部分启动入口和运行时回调忽略 Result，须由相应 owner 协调停止、重读或恢复策略；仅修复共享函数并不能证明整个启动/运行流程安全。

本次复核时 Serve 定向测试正在编译，随后已按上节完成7/7；serve/parts.rs 输入为 EB4F9426...，db_recovery.rs 并行 owner 扩展后为 288FF275...；上述注册表/远端配置/启动配置候选原始指纹分别为 3D865243...、8819664D...、F9EDDD4B...，均未改动。此前 Rust 102/102、Java 40/40 与两种 CLI 类型检查仍仅绑定此前源快照；不得用 Serve 定向结果预支新增配置及注册表回归结果。

### 2027-01-01 06:10：当前核心回归与恢复边界

并行修改后的核心定向测试曾出现 13 个失败（原 50 项中 37 通过）。其中 12 项源于 SQLite `trusted_schema=OFF` 与持久 schema 中的纯函数标记不一致。仅给不依赖外部状态的 `cloudsync_fold` / `cloudsync_leaf` 增加 `SQLITE_INNOCUOUS`，保留确定性标记、原函数语义、可信 schema 关闭以及状态依赖的规则函数限制；新增表达式索引、部分索引/触发器与不允许状态函数进入持久 schema 的定向测试。损坏暂停标记保留严格 `Result` 错误、阻断同步、保留原文件，不以“已修复”替代错误处理。四文件原地应用并精确读回，其中 `db_recovery.rs` 此批仅修改注释。

实际 x64 Rust 编译在 `owned-wps-loopback-fixture + webdav-http3` 配置下退出 0，耗时 2 分 13 秒；同一固定单测程序重跑原 50 项与新增 1 项，51/51 通过，另 Serve 定向 7/7 通过。核心程序指纹 F8917406A5FD8E1749F90C17B425F790CFFEE217ACB2B24AD6A1D74FD59AFC45，140149248 字节；回执日志 CORE-REGRESSION-0609-PRIOR50-PLUS1.log（B05D65ECB5C4B4EC696A5819126C324BC9636D937A13801BE98090C48E39FDB2）和 CORE-REGRESSION-0611-SERVE7.log（DEAFC7E71229F9FE3CBE8E7FDFF345EEBDB52531804F3278197B234BAAF5CC4C）。编译前 1714 源文件指纹在编译期间有六个并行改动，三个回归修正文件保持精确不变；不得把该定向结果当作所有当前文件、GUI 或真实服务的完整验收。

另一个独立数据库专项在该二进制仍有 1/2 通过、1 项 quick_check_ok 失败（CORE-REGRESSION-0611-DB-OWNER2.log，AD6B19F80E407E60FBD79C4A707BFBB286A2F467D9EA3D46D828A4AADF6049D2）。随后并行维护者将该测试改成明确验证 Stage0 仅做 schema 快速探测、索引损坏不保证被发现，再主动调用已具备所有权的 REINDEX 并核对 200 行。目前生产路径仍须分别厘清应用函数注册时机、真实绑定与安全门槛、Stage3 完整 schema/行/约束证明；不能以修改测试期待代替生产恢复，也不要引入每次健康打开全表扫描。注册表、分页和水合注释候选须在独立编译空窗应用并真实验证，未应用的候选仍不计入完成。

### 2027-01-01 06:23：独立统一构建与定向回执

工作区注册表只读HOLD与同步决策分页原地落地，`workspaces.rs` 35CF2770C5F23CD19A79A4C617C16A053B5416C57D735230A194AA6F9180504E/80076B，`sync_decision.rs` 81253F849147CA1F4CFC184558E0BBB83D096BF9331E73BBF844DD948EA43BEC/31939B。注册表不把损坏规范记录静默省略，也不在共享锁枚举过程中恢复备份；分页保持终页与原顺序。水合三源 `crates/engine/src/cloud_hydration.rs`、`native/cloud.cpp`、`crates/engine/src/cloud_cache_progress.rs` 与专题文档 `docs/EXPLORER-PROGRESS-PREREQUISITES-ZH.md` 精确落地，仅说明有界片段累计、取消和进度边界；另 `windows/modern_dialog.h`、`windows/installer/CloudSyncMachine.iss` 现有行为说明落地。上述六文件为5源+1文档，不代表新行为或真实UI已验收；额外 `crates/engine/src/cloud_windows.rs` 诊断注释候选仍未应用。九警告精确三文件候选遇活跃cargo/cl未写入，保持待处理。

本次x64 Rust构建2m59s，退出0，`owned-wps-loopback-fixture+webdav-http3`；固定产物 CDA04E608F6409A944D3EEC7E5FB82FA1AD49EBB3A2148DC50FF8CA391E088D6/140165632B。1714项源指纹编译期漂移0（CORE-REGRESSION-0623-POST-SOURCE-DRIFT.json SHA92F59420B1758D18409C81B3C06E525C818612215AF0095288F5C2DAA205BD10）。原51/51，注册表6+分页/冲突3合计9/9，Serve7/7全部自然退出0。回执：CORE-REGRESSION-0623-prior51.log SHA45DD5F328BBC0EE551B0530783EA892B6B4D444D907F0B63DC8F1A3A38F9DC55；CORE-REGRESSION-0623-registry6-paging3.log SHA4A2864685A220C519FCDA1E08D76A9142AB554004F5BEB9EAC1E3C9140B7861C；CORE-REGRESSION-0623-serve7.log SHAF86F3538C94E0A3E0383DFD12D430714F6E85E2D7B3D0E222C411D2E2F285E94。仍有113编译警告；不能把固定定向回归替代全量crate、实机Explorer/WinUI或线上多驱动、断电恢复验证。

数据库专项仍1/2，新的真实失败是 `crates/base/src/db_recovery.rs:578` 的 `repair_live_index(&rec.conn,"wps")` 返回false，而不是旧quick_check断言；日志 CORE-REGRESSION-0623-db-owner2.log SHA398C4DDEB7D518A260315235EFD53B58DB1ED147D6BB3998D32D4924DF523AC0。一般Stage2/3夹具通过，不说明实际损坏索引恢复100%；健康Stage0只做schema探测；Stage2/3 UDF注册与完整DDL/约束/行证明仍待owner，不自动重建或删暂存，也不通过改变测试预期掩盖失败。配置恢复两候选亦仍未验收。保留用户数据与公共契约不变。
 
独立生成的临时 SQLite 3.51.0 夹具复现相同结构性损坏：schema 快速探测成功，实际二级索引叶页单元越界，普通 REINDEX 和指定该二级索引的 REINDEX 都返回 SQLITE_CORRUPT，而表读取仍有 200 条记录。另一个物理结构完整但表达式索引语义不一致的夹具，quick_check 可返回 ok，完整 integrity_check 检出缺失索引行，命名 REINDEX 后 integrity_check 及精确查询恢复。此证据说明恢复方式必须区分索引结构损坏与语义不一致；REINDEX 不保证修复前者，quick_check 也不是应用级完整性证明。真实生产调用尚无 repair_live_index 的自动调用入口，共享只读连接不能自动修复。针对确认的结构损坏，应独立证明所有者、租约、待提交状态、归档、原始行值与完整 schema，再决定恢复，不得直接删除、盲重建或重放未确认写入。

Windows 现有经典消息框防回归扫描自测 28 项、全源扫描、安装器桌面启动静态检查分别实际退出 0。这些为静态检查，不代表安装器真实运行或完整 GUI 验收。另对8个选定 Rust 模块进行只读 rustfmt 检查，7个存在格式差异共147个 diff hunk，8个输入字节均未修改；并行开发期间不整仓格式化覆盖其他维护者，后续按独立小模块逐步清理。


### 2027-01-01 07:15：配置恢复与回执所有权（后续候选，尚未应用）

最新并行源码修订将一个索引损坏夹具改为在索引根页固定偏移处写入字节。独立生成的 SQLite 3.51.0 夹具显示该固定位置可能落在空闲区域，完整性检查仍可通过；这不是当前绑定 SQLite 环境的正式验收。另一确定性生成夹具针对实际活动 B-tree 单元验证了真实索引读取失败以及表数据完整可读，两类问题应分开：物理结构损坏可使 REINDEX 直接失败，逻辑索引不一致可能通过完整性检查后修复。历史失败回执保留，不能通过改变测试期待宣称生产已修复。

配置恢复代码的后续审查发现：远端配置的规范化候选、内存中的可解析旧配置以及实际已持久化配置目前未明确区分。合法格式兼容、BOM、字符串映射与有效的标量规范化必须保留。建议增加内部来源回执，只有经过真实所有者目标绑定与完整性确认、原始备份确实写入、候选持久化后重新严格读回，才能报告修复成功；仅内存候选不能自证旧配置属于当前工作区。启动修复的四个 bool 重试回调在错误时已停止再次打开，问题是丢失类型化错误原因，不应误称已发生自动重放。其他直接忽略 Result 的入口需要明确停止、保留待处理或重新读取；尤其不能把提交后尚未验证的状态当成旧内存配置继续正常业务。

预处理器配置重载前置读取与应用确认需分开：准备阶段不消费重载标记，不更新已接受的配置指纹；待具体驱动所有者验证、应用和必要的持久化/索引步骤完成，且严格读回的配置与预期一致，才能确认。仅内存候选、所有者拒绝、源配置或标记变化时保留待处理状态。所有路径保持既有公开 SDK 与驱动能力差异，实际所有者绑定、已接受的启动配置和标记跨进程原子所有权仍需分别核对，不能把文件字节复核等同于原子 CAS。当前候选仅覆盖内部准备/确认机制，未迁移现有调用者，因此不是生产修复。

本轮另有 Explorer 诊断读取与严格发布回执说明、REINDEX 限制说明，以及 Registry 私有函数可读性排版候选。前两者为注释，第三者保持函数检查、分支、字符串及语法 token 顺序不变。以上均需在真实编译空窗按精确源指纹应用与验收；不得整仓格式化覆盖并行修改，不将候选适用性检查当作实际编译或产品通过。


## 编译警告维护候选（2027-01-01 07:30）

本记录仅为只读审查及后续候选，不代表已改源码或执行新测试。依据 0620 固定 no-run 日志（SHA-256 `1581C1E53FD0159FE68EE7B20E088058187D7D9B87F86E2FFC88968978D6450E`），113 条 `lib test` 警告类别逐条计数：dead-code 类 58、unused import 29、unused mut 16、private interface 6、unused assignment 2、unused variable 1、Copy 值 drop 1。编译目标包含测试及生产源，**不能仅靠该日志可靠区分全部生产/测试数量**；这些不是113个业务故障，也不是全 feature/平台的完整警告总数。例如 `managed_streaming_catalog_v4_session.rs:812` 的 `drop(sync)` 只是测试夹具内 Copy closure，不是生产资源泄漏。

### 后续优先处置（均未应用）

1. **共享文件应用契约（高维护成本）**：`crates/base/src/local_apply_contract.rs:84–89`，审查源 SHA `A91E4CE74E4ECDA881537198D72DF5BD28D546DD9BC19AA767928D609215FD89`。`LocalMoveIntent`、`valid`、`decide_scoped_move` 没有发现生产调用，实际 executor 引用现行 `decide`；`decide_move` 已有测试引用。只展开这一小段过密生命周期判断，注明 scoped move 目前未接入真实执行器，并为纯判断补同父路径授权、单边授权失败、代次改变、目的地冲突的测试。不将未接入契约直接接入真实移动，也不删现有证据结构。保持各判断顺序、结果及可见性。
2. **共享预处理策略入口（较低风险）**：`crates/managed/src/managed_processor_policy_control.rs:15,377–384`，审查源 SHA `4F1004C96DD6890058561839E24BEB976E38A9D515167181AC93732D43449437`。`resolve_preview_route` 别名及默认 `false` 的私有 `canonical_relative_rule_path` 包装仅见定义，生产调用直接使用带 `allow_cloud_reparse` 的版本。复核所有 feature/cfg/include 与当前所有者改动后，可删除旧包装和导入；不改变显式普通/托管路径差异、路径验证顺序或公共契约。回归至少包含 `desktop_bound_plain_wps_refuses_inert_rules_and_strength`、`direct_s3_route_processor_policy_updates_in_place_preserving_owner_identity`、`managed_session_per_subfolder_and_file_processor_rules_execute_mixed_sync_and_put`。
3. **Serve 公共启动分派（低风险）**：`crates/serve/src/serve/mod.rs:193,199–236,388`，审查源 SHA `664F01148CFC258A01BC6F2CD1837E4ADE05A83D73B86AFC003DC3D054456293`。`source_kind` 的默认 `local` 值没有读者，每个正常执行分支均确定赋值 `root`、`storage` 或 `profile:<mode>`，非Windows profile 路径直接返回错误；最终字段由 `serve/browser.rs:353` 使用。可仅变更为 `let source_kind: String;`，保留每个分支原赋值，避免伪默认。验证 x64/非Windows CLI 类型检查及 `serve::tests`、`serve::parts::tests`（只使用合成 fixture）；本项绝不顺带更改配置、容量、修复逻辑及错误文案。

### 不应为了消警告而修改的边界

`private_interfaces` 涉及 OneDrive `Sync::set_transforms` 与 crate-private `WorkspaceTransforms`、`CatalogV2::prepare` 的内部 layout/source、`ConflictResolutionChoice::to_decision_choice` 与内部 `Choice`、公开记录里内部 `SourceWitness` 等。改变公共签名或把内部证明类型随意公开都可能破坏既有 API、构造不变量或序列化行为。先列清外部使用者、feature/cfg、FFI/生成代码、include! 和测试接入关系，再决定是否仅做内部重命名或后续可兼容的增量 API；不能靠 blanket allow 或删除隐藏这些信号。尚未接入的 proof/restore/registration 模型不能依据当前 dead-code 警告盲删，更不能把其存在误当作功能已完成。后续每批次需重新固定源快照，协调并行所有者及编译窗口；按具体变更跑实际测试，不进行全仓 rustfmt，也不宣称尚未验收的候选已通过。

补充：local_apply_contract 模块并非整体脱离生产调用；reserved 子契约已由 cloud_windows、direct、managed 消费，只有 scoped-move 当前未接真实执行器，应区分两者。上述三处目前均未应用。07:17 已另行完成 cloud_windows.rs 的诊断快照说明、db_recovery.rs 的 REINDEX 限制说明、workspaces.rs 的 check_pair 局部可读性修订，保留其生产行为不变；07:18 启动的整合回归编译尚未完成，最近已实测仍为 68/69，不能将新版本标为已验收。

## 07:40 整合回归结果（2027-01-01，已执行）

- 07:18 启动的 x64 `cargo test --lib --no-run -j64` 实际完成，耗时 20m33s（原生 OpenSSL 编译占主要时间，随后 Rust 编译与链接完成）。前后 1714 个源文件固定指纹无漂移；113 条 `lib test` 编译警告仍在，不能等同于业务故障数。
- 对同一生成二进制的固定副本执行精确 73 个测试：既有 51/51、工作区注册 6/6、分页/决策 3/3、Serve multipart 7/7、新增配对与 Explorer 诊断 4/4；数据库恢复专项 1/2。合计 **72/73**，完整回执 `F9572977E3A2F39FA89B07287C14BC7BDCFEF3004AC1D24891C057B507EF90B2`，二进制 `454C00E5429C800011D74A84E21F5635CED37920D0A99373DD752DFB2A064EE6`。固定副本测试结束后已删，原始构建文件保留。
- 唯一失败 `db_recovery::tests::open_or_recover_sqlite_recovers_corrupt_index_page_and_preserves_rows`，本次在 `crates/base/src/db_recovery.rs:590` 的 `!quick_check_ok(&rec.conn)` **破坏前置条件断言**失败；没有进入所期望的真正索引损坏恢复验证。不得把未破坏的测试页、不触发错误或另一个通过的 `REINDEX` 用例视为结构性损坏恢复已经成功。保留严格断言，需独立构造能证实损坏类型的合成夹具，并分别验证逻辑索引重建与物理结构损坏的保护/恢复语义。不能降低数据完整性门槛，也无需假定真实用户已经发生数据丢失。
- 尚未应用的纯注释候选：`sync_runtime.rs` 的请求消耗不等于操作完成、共享等待函数未全面接线；`local_apply_contract.rs` 的保留名称辅助函数已实际生产使用，但 scoped move 尚未接执行器；`local_apply_executor.rs` 的单分支执行可能有多个持久化步骤而不是一次原子写入。避免将生命周期标记描述为最终成功或强行统一后端各自合法的准入条件。

07:41 上述三处纯注释候选已在当前工作树应用；逐文件原非注释字节保持一致，原有 CRLF 格式保留，未调整执行行为或公共接口。72/73 是应用这三处新注释前的实际结果；下轮构建再验证最新源码。

## 07:52 最新维护批次与扩展回归（2027-01-01，已执行）

- 在同一工作树完成三处纯注释和两处可独立核验的私有清理。`serve/mod.rs` 取消无读者的默认赋值，`managed_processor_policy_control.rs` 删除无引用的私有导入/包装；不改变分支结果和公开 API。范围内 `git diff --check` 通过。
- 新 x64 no-run 编译自然结束 0，6m26s；1714 个源文件指纹无漂移。对照前次固定日志，113→110 条 `lib test` 编译警告，恰好消除上述未使用导入、无读者初始化、死私有包装三条，未新增警告标题。
- 扩展回归 82 项（旧 73 + 策略 5 + Serve 启动 1 + LocalApply 3），实测 **80/82 通过**。旧范围仍 72/73；新加 8/9，唯一新增被执行的非通过项 `desktop_bound_plain_wps_refuses_inert_rules_and_strength`。在维护改动前的固定原二进制上，又隔离重测此项，也得到相同 true/false 断言失败，因此该失败已经存在，不是本次私有清理造成的回归。保留测试及行为，不因预期与当前实现不符而随意修改接口或断言；后续应核对产品功能规格和兼容契约。DB 项仍在损坏前置条件断言失败。
- 82 项的真实结果回执为 `66578B47AE2FE16F8403FBB2B43690CDAB7343EEDBE11731BC3C91700A0F3D43`，原二进制隔离重测日志 `976B93F243170D96A34D196D61E60C81C9FF46785AF59738812BB9C36E248B63`；固定副本测试结束后已清理，原始构建文件保留。不得以 80/82 代替全项目、全后端或线上验收。

## 07:58 合成数据库语义索引回归（2027-01-01，已执行）

- 新增独立单元测试 `semantic_stale_expression_index_reindex_restores_exact_rows`，只操作自身临时目录中的合成数据库；原生产代码及结构性损坏测试断言完整保留。以同名确定性函数的语义版本差异构成可验证的过期索引，修复前检查完整性和强制索引/非索引查询不一致，修复后分别核验完整性、逐行值、索引与全表查询结果，并在关闭、重开后复核。该测试通过，未涉及真实账号、配置或数据。
- 最新产物统一扩展到 **83 项，实测 81/83**：原82项结果不变，新合成语义失配测试通过，DB 专项现在 2/3。本次编译成功（2m15s、110 条混合 `lib test` 警告），1714 份源指纹无漂移；精确回执 `45E66945EF3B4481819087A8A2854CEEC6A437298E8E7685E045D0F042886EAE`，生成二进制 `2C26B99BE269A5A9D3C9B322A3F4BFFF812859ECE010BB999AF45FDE24B2004C`。固定副本已清理，原始构建产物保留。
- 结构性索引损坏恢复仍没有通过真实破坏前置条件的验收；实际生产恢复还需所有权、完整数据和持久化资格。另一个预先存在的 WPS 功能断言失败也仍保留。不得将语义索引测试通过视为上述失败解除、任意结构损坏可修复，或已经正式上线。

## 08:11 局部代码可读性批次与最新验证（2027-01-01）

- `local_apply_contract.rs` 原本将结构字段、验证、策略分支与移动决策压缩在极少行中。已将 `LocalMoveIntent`、`valid`、`decide_scoped_move`、`decide_move` 展开为分层可阅读结构，保留短路顺序和有效性/准入逻辑。范围外字节完全保留；原文件与修改后除空白外的字节完全相同，仍为 CRLF，不修改可见性、公共语义或接线状态。
- 最新 x64 构建成功，1m16s，110 条混合 `lib test` 警告；独立 LocalApply 契约 3/3 实际通过。前后 1714 个源指纹完全一致。对同一个生成产物扩大实际精确集合至 85 项，**83/85 通过**（前一批83所含结果均保留，新增两个契约测试通过）。新回执 `DE4F3D816DE06AE3BBFD4A0A10231A7FE659ADB008FF689E2A8AC049E79915B3`；二进制 `3BA68B9BF70F58EC04CB9F64336CE7B725C1DAE1B57A5DBB518C866188F9D596`。首次测试脚本因自己的固定副本名称门禁未执行测试；明确绑定本轮唯一副本后实际执行，固定副本测试终止后已删除。
- 原有 SQLite 结构损坏前置断言和 WPS 功能规格断言仍未通过，已受理为既存待解决项，不随意修改预期结果。新增逻辑/语义索引测试仍通过。源代码可读性改善不能代替实际线上、大规模和跨平台验收。

## 08:18 单模块整理完成后的回归（2027-01-01）

- 最终仅对 `crates/base/src/local_apply_contract.rs` 这一原本高度压缩的模块运行项目 Rust 工具链的格式化（非全仓），展开结构、枚举、匹配及各分支。其 3923 个非格式标记序列（包括标识符、字面量和注释）与整理前一致，Rustfmt 增删的标记仅限括号/逗号/分号等格式标记；保持原 CRLF，差异检查通过。没有更改接口、选择策略、执行顺序的设计意图，也没有把未接线的 move 接口启用。
- 当前产物 x64 编译成功（1m26s、110条混合测试警告），LocalApply 契约实际 3/3。对同一固定产物重跑 85 项，**83/85 通过**，前批结果完全一致，源指纹 1714 项无漂移。回执 `58D72CFF2D0D7FEABC6FA071DBF1A59FDDCADB1B61B9FA1FC76A7C77D24DFB0C`，产物 `E89BFE2847AE9517AE96BD7A209C5CF4ABAAB6222A62D054C5695872FE7EF25D`；临时副本已清理，原始构建保留。
- 剩余两项已知失败（既有 WPS 功能断言、结构损坏测试前置条件）保留原样，单模块格式整理并没有使它们通过，也未出现新失败。后续代码重构应以小范围变更、正确性先行、必要的自动化验证及同一公共抽象为基础；不能以减少警告或行数代替质量目标。

## 08:44 可读性现状和第二个高密度模块的整理验收（2027-01-01）

- 对同一已固定源清单的核心 Rust、SDK、Windows/native 文件执行只读行密度计数（不输出源内容）。按非空、非注释行统计超240字符：核心 Rust 349文件、216624行中1429行；Windows/native 207文件、79292行中890行；Rust SDK 49文件、24998行中47行；Java SDK 68文件、14191行中4行。行长只是定位维护热点的信号，绝不等同于缺陷数、复杂度或安全性，生成代码或测试也可能计入。已在只读回执 `C478FAD3175AB2D2C8E77A79AD47BE0327D7BCB25661AA569B26C2CFF7927441` 保存具体清单。
- 对 `managed_typed_directory.rs`、`managed_packed_catalog_batch_cli.rs`、`managed_packed_catalog_next.rs` 三个高密度模块分别只读生成 Rustfmt 候选；只有 `managed_packed_catalog_batch_cli.rs` 的非格式标记序列全部相同，其他两份和前述 executor/journal 因词序检查不等而保持原样，不为减少行长强推。已在当前工作树对这一单模块实际整理（78→747行，原5149非格式标记一致，CRLF保留，差异检查通过）。未改变公共接口、执行逻辑或业务规则。
- 最新 x64 编译成功，110条混合测试警告，1714源指纹无漂移。对同一产物精确运行 **86项，84/86通过**；新增独立的本地显式文件夹批处理、两个包滚动/单文件未提交测试通过，之前85项结果一致，同两项既有失败保留。回执 `6DEBB8BCFC5690EBD5F902FE758EBBDEBBB4DB2A5CC105446AC23EE5DFC08B76`；产物 `A2A45156C8DCCBE17FDBD29E7C4A86343028154E63BE4F5189C99DB09D1E2E19`。本轮测试明确指定独占临时夹具目录，已先校验无重解析点，再移除31个本轮夹具文件（53559044字节）及固定测试副本（138491392字节），保留原始构建文件。


### 2027-01-01 08:57：Pack 代次及共享传输契约的维护性补充

- `managed_packed_catalog_replacement.rs`、`managed_packed_catalog_replacement_cli.rs` 按标准 Rustfmt 局部整理，保留所有非格式 token（分别 5,326 / 9,137）；未通过同一检查的其他候选不纳入。整理后 1,714 个源文件对照前批，只有这两个预期变动；x64 Debug `cargo test -p cloudsync --lib --no-run --locked --offline -j64` 通过，110 条混合编译提示。编译产物随后执行 88 项精确测试：86 通过、2 项已知失败、0 跳过，最后新增的两项 Pack replacement 回归均通过（合计 430.90s）。
- 在该已编译源的基础上另行补充四文件的纯注释并逐行核对非注释代码完全一致：`transfer/ranges.rs` 的半开区间与 HTTP inclusive 末端区别、计划步长与尾片；`transfer/file_progress.rs` 的逻辑/实际传输字节口径、顺序 writer 共用累计位置以及避免重复报告；Pack generation-2 目录头与单项 manifest 代次独立，显式前台唤醒移交既有 owner 生命周期，批量回调逐项观察而非原子事务。两组均通过针对文件的 `git diff --check`。这不是业务逻辑变更，也没有将两个旧失败改成通过。

- 09:05 完整验收回执：`CORE-REGRESSION-0851-EXACT88/receipt.json`（SHA-256 `07a50671b2a82e459613105b1525f8da22aa49cad3f3f09a68078f003dbf720c`）。86/88 两项旧失败仍原样保留，不以改断言取得通过；编译后源差异仅四个已核实纯注释文件，两次独立语义读回均通过。测试专用冻结副本 138,491,392 B 和隔离临时样本 79 文件/53,864,993 B 已清理，原编译产物与验收回执保留。此为本轮维护性、针对性回归结论，不是全产品实机验收或发行声明。


### 构建速度排查备忘（2027-01-01 09:44，只读核实）

当前 WVM 工作树 `7e0635c` 的 `Cargo.toml` 已配置 release 16 CGU / thin LTO、release-fast 128 CGU / 无 LTO，后者的 CloudSync crate 为 opt-level 1 和 line tables；`.cargo/config.toml` 已统一 `--cfg reqwest_unstable`。核实时本次进程未设置 `RUSTFLAGS` 或 `CARGO_ENCODED_RUSTFLAGS`，不代表此前所有席位和外部构建进程均相同。`ssh2` 仍启用 vendored OpenSSL（锁定 openssl-src 300.6.1+3.6.3、openssl-sys 0.9.118）；HTTP 使用的 TLS 实现不等于 SSH 的构建依赖。最近一次 1m41s 的维护性 warm test build 日志没有 `Compiling openssl-sys`、`nmake` 或 openssl-sys dirty/fingerprint 记录，因此不能据此定位历史冷构建的原生子进程耗时。

下一次**确实需要**构建时，复用当前工作树、合适的已有 target、相同工具链、目标三元组、profile、features 和有效 Rust flags；记录实际命令及 Cargo `--timings`，仅在重复异常重编时保留首条 fingerprint dirty 原因和实际原生构建子进程名称。MSVC 的 nmake recipe 并非 Rust codegen，不能只靠再提高 `-j64` 解决其串行段。若是配置/flag 漂移，应先恢复可比较的调用；若证据显示 Rust 编译或链接才是关键路径，则分别优化。不要为了这个备忘另做冷构建、删除当前缓存、迁移 profiles 或更改 TLS 依赖。历史完整构建耗时不是 OpenSSL 单独计时；86/88 是独立维护回归结果。
