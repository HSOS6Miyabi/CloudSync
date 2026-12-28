# 外部分派验收报告合入索引（2026-12-28，Windows x64）

本索引汇总用户已经接受的独立 P1/P2/P3/P5/P6 实际验收，区分被测产物、源码合入及待完成范围。保留各报告原判定，不重复执行已完成项目。编制基线为本地修正候选 5be4f88f5d75652f5002a2e066745a4d37e5a8d0（树 60dc20589dd7f02ea7038b6812e6c098b017af32）；其祖先 240dce9 为已交付 x64 常规包源码。第一批独立报告源码已普通合入 main f0f4e00544102f939283b4c79755e7faa0238c6c（树 215d90889cd452ff93ed8c306b3077138d9f9a97）；本次第二批是新增 P2 x64 Step8 与 P6 透明名称外部验收的选择性源码及报告增补，本索引不证明该第二批已重新打包。ARM64 按用户要求跳过。

## 摘要

| 分派 | 用户接受的实际范围 | 当前源码及边界 |
|---|---|---|
| P1 | 干净 Win11 x64 全局安装、0.0.99→0.1.0 中文交互升级、Explorer 四视图/状态属性、精确卸载；独立冲突/观察器修复与二级菜单/快路径验收 | 旧冻结包与外部补丁对应的实际验收，不代表后来修改后的全部 Shell/安装器已重跑；需保留补丁窄范围及卸载保护 |
| P2 | Device A/B 跨设备加密缩略图包，步骤 1–8 x64 已接受；MP4 实际 Shell 缩略图与 WPS 在线包另有边界 | 步骤 8 的两幅场景四张真实截图及原件不下载证据已接受；MP4 系统默认图标、WPS 在线包仍 HOLD。仅合入测试源码，不提交生成包或 ARM64 自动工作流 |
| P3 | WPS 三大实盘场景、SDK Rust/Java 回归 | 独立 provider 恢复与本地原对象恢复保持各自契约；5be 含 P3 选择性合入及本地纯测试修复，当前组合新测试未全部完成 |
| P5 | 10 份超过 1 GiB 流式切块、rclone/OpenList 双向互操作及故障恢复实际回执 | 八个源码/文档/测试路径已在 4fc237c 精确合入；保留旧 V1/V2/V3 契约和默认 Off，不声明目录自动同步或 Explorer ID7 |
| P6 | D1–D7、D8b 已独立实测接受；ProgramFiles ACL B1、C++ COM 生命周期 B2 修正；新增可选透明目录名称解密实测通过 | 五路径合入 e3734b9，现 5be 仍逐字节一致。普通 helper 专用窗口的干净机联调 D10 尚待匹配常规三件套；D9 首版不支持持续/删除/移动/建目录等 |

## P1：安装、Shell 状态、Explorer 二级菜单

- 原测试冻结源码 f0dd727，实际 x64 常规安装/中文交互升级无额外控制台，原包与升级清理路径均已验收。Explorer 四视图、状态栏及文件属性原生身份/数值与真实截图对应，单次根脱离及最终干净全局卸载已接受。最终卸载回执 SHA-256 65A6120A5CBD44ABB234DFB90E36D98B3C6C1CDD903620DD3F49648C7B16B982。
- 独立发现单文件并发编辑冲突未显示黄色警告三角 -233；已实测精确 post-pull identity 修复/Rust 验证与真实截图。c1243384 观察器纯测试参数修复已用 PowerShell 5.1/7.7.1 验收。不得把该修复前的现象改写为成功。
- 追加真实二级菜单及非 CloudSync 目录快路径：实际菜单 File 5 / Subfolder 5 / Root 3 / Outside 0。200 次外部目录循环，旧六动词平均 43,880.03 µs → 新单根 16.75 µs（同机该基准约 2620.5×）；51/51 manifest 与 91/91 installer 自测接受，无 SDK/CF 公共接口改动。该倍率仅限所测路径，不代表通用系统性能。
- 证据：P1-ACCEPTANCE-REPORT-20261228.md 当前报告 SHA-256 BA4C743890CA943F46DC8C936732EC62E040A0974B67392B729AA034367DEBCE / 30,366 B（原先最终摘要固定的早期报告版本另保留）；p1-final-summary SHA-256 A75DFCB67737188CC5D4F85B065C84F4F6BDAF01E0E206E1E28E7D92FE503FDB / 645 B。二级菜单源码补丁 E034172… / 104,119 B，实际菜单/性能回执 2DF2A647… / 1,736 B。新目标选择性候选 adcc7e462d35eaf3f91c77bc7b7b1e05ea864a29（树 8bb61204b8b075cf4c51eecd79faf98192a4a68c，直接基于 5be）含 19 个路径；恢复 c124 严格观察器与缺失纯测试，保留原对象冲突修复与现有 reinclude，二级菜单/快路径及清理 hunk 不覆盖 P6 当前安装器保护。此候选尚非 main，安装/真实 UI 需按后续确切产物范围验收。

## P2：跨设备缩略图包

- 独立源码基线 0180661，最终外部版本 73136f3d646bdce8c7d3ae3a39c5a0c6ac8fcdc8，六个独立测试提交。用户已接受 Device A/B 步骤 1–7，包括已资格化的跨设备包链路；之后 x64 Step 8 实机视觉也已接受，均不重新执行。
- 选择性源码目标仅 tests/p2_cross_device_thumbnail_pack_acceptance.rs 与 tests/p2-hosted-device-b-explorer.ps1；不提交外部生成的 tests/fixtures/p2-device-a-bundles.zip 与自启动/含 ARM64 的 .github/workflows/p2-device-b-acceptance.yml。后续独立 x64 Step 8 已有实际 Windows Server 2025 托管桌面 Explorer 证据（run 52251055121，x64 job 成功；整体 ARM64 失败按用户要求跳过）。旧捕图控制修正不作为替代证据。
- 保持既有缩略图运输/包加密证据与 Explorer 实际展现证据分开，已完成链路不重复。现存旧缓存不得代替新接收端实际证据；x64 实际证据见下。其中已独立核验的 Device A 回执 SHA-256 A1DD0B2077E6D580AC56FBC9684174D062F0540DDEB58788B48FA2C1CF0BCACC / 20,701 B，Device B x64 回执 F4A413BFFF63076A448327FF986C4C5BD3EAE46C323A47C99147B7E4C71D72E8 / 11,468 B，DLL 矩阵 FC62E5C6DD010DAEA4BA575727DD9261DD4B078C6AB146FCA7FF233E50C42085 / 659 B；x64 14 张 PNG 摘要吻合、原件字节 0、无本地 Worker，错误授权/密钥/旧代次不混用通过。后续 x64 Step 8 已实际通过下列限定视觉范围。前瞻的测试守卫候选 1ec68fe5803cca2e416fe543337a44cfc6d040a6（树 a7148073aeebbf4404f95a3ec33df891c5508527）仅两个测试文件，拒绝占用的 Device A bundle 路径并要求前瞻 Device B 明确 fresh disposable x64；不改外部实际回执的归属。

- 新增 Step 8 实际 x64 Device B 回执 SHA-256 106C4E49B56B740CD61C99A89AF34A2EF0AB2640FFD8F0A64C1DF622F6E6AC03 / 11,513 B，实际 Explorer 视觉回执 692BF488FE03B3354CE516352B2E76477B890CD54400187468693D540F924969 / 40,963 B。正常 Explorer 256px、100% DPI，两个真实场景各七个 UIA 条目/对象，四张实际截图独立核对全哈希；原件读取字节两组均为0，包范围请求11/10，本机 resident Worker 不存在。四张窗口/桌面截图 SHA-256（场景1窗口、场景1桌面、场景2窗口、场景2桌面）：1DD164B2DEA4234DD327D3CD45ACFAA01187FF7C846E6A844FDCCA173B321155、A5C8F9D868CA40C37CD45082EBA8CD24AA678A17FD4AC94F21C33F738E7A0F1F、54339E7FE1E49FA235356677048186706EABD0C5482BF427C4851F61648C946A、34CA4A0068E532D28D06216223E78E9F2EF7BD735D1DA187A458718CBC5C109D。
- 视觉范围边界：MP4 当前系统 ProgID/默认图标，不据此声称系统 Explorer 原生视频缩略图通过；WPS 在线包实际验收仍 HOLD。外部源码 3db2d9b0284108267e85f87023ef33475a512aef（树 da80afcae2702acebb39c6cf0c5df47adc5a08aa），后续选择性候选 0569595c60be02be889b30ea0d237a261d083ac4（树 fbc55b186b25aef9f8bfc876294fe76337f96a2d，直接 f0f4）仅 X64 视觉脚本区分 UIA 可用性及实际截图/哈希证据，未修改核心传输或重跑旧对象。保留前瞻 disposable host 守卫。
## P3：WPS 原对象恢复、双端并发、秒传控制

- 外部源码 690913c5ade642d963a72b62580708b10f872a19，基于 0180661；实盘三场景已接受：同名不同代原对象精确回收恢复/重复与占用冲突；A/B 删除编辑并发与跨代隔离；启用/关闭秒传对照、普通 2 MiB+137 B 单请求及 21 MiB+37 B 三分片 bigks3、失败保留与不自动重放。历史六步 WPS 结果未重复。Rust SDK 136 + live 1、Java SDK 45 实测通过。
- 技术修复四项：file/delfile 与 folder/delfolder 类型规范化；文件/目录恢复 wire groupids 为空；HTTP200 的 faillist 不能当成功；bigks3 合并票据继承会话 store 且合并阶段空 MD5 签名槽位保留，分片/直传仍核对 MD5。没有主动增加旧 SDK 破坏性 API，也不把服务端无 CAS 的预/后读回变成原子承诺。
- 本地选择性源码 33b1c30（15 条路径，含 SDK、独立 provider CLI、测试及文档），新补充 cea97e5 独立纯校验拒绝跨组重复数字 file_id（wire 无 group 区分），3ee4e52 仅文档字符修复；5be4f88 中 cfg(test) make_client 修正为现有 SDK 合成 option builder，生产路由未改。组合当前新纯 SDK 测试不是 P3 原验收，不重复实盘。后端已有本地 track_original_recovery / restore_returned_original 明确默认 Off 的物理同对象和持久化单次尝试路径；独立 Provider wps-recycle 命令不取得工作区锁、不改本地 SQLite，不能把 P3 实测直接算为该本地自动路线的真实验收。
- P3-ACCEPTANCE-REPORT-20261228.md SHA-256 42A36C399236FC5908A19D153598701D9A40155F8F21FE3E67495B31E5AB8CEE / 21,762 B；p3-live-wps-acceptance SHA-256 6F519CC28F289E8F2B3C0B538A638E3FD74CED46F64867F39CC15247CDEFFC0B / 22,519 B。详细契约见 docs/wps-recycle-sdk-contract-g.md 与 docs/wps-sync.md。

## P5：大文件透明流式切块及组合互操作

- 外部源码 29869fcafc596f72cf65715d28a5880c3cf5dd76（树 aca460416f362ab8a625d53cfca95f9cb5b8749c，基线 2f66edd）。10 个实际回执全部接受：01 兼容及组合顺序；02 阈值±1及 257 分片；03 官方 rclone v1.76.1 双向超过 1 GiB；04 恢复/故障/错密钥/并发；05 OpenList 组合压缩加密切块；06 OpenList→CS 流式导入；06a 外部 producer/consumer；06b CS→OpenList 导出；06c OpenList 读取 CS raw/crypt；06d OpenList Crypt+Chunk producer。OpenList 812488e2，公开格式和实际摘要/字节回读保留。
- 4fc237c 已逐 blob 精确合入八条路径：docs/LARGE-FILE-STREAMING-CHUNK-P5-CONTRACT-ZH.md、sdk/rust/README.md、sdk/rust/src/transform.rs、sdk/rust/src/transform_streaming_large.rs、src/large_file_streaming_chunk.rs、src/lib.rs、tests/interop/openlist-chunk/cs_p5_bidirectional_large_test.go、tests/p5_large_file_streaming_acceptance.rs。核查 5be 时六条仍逐 blob 一致；SDK README 仅后续 P3 增补、src/lib.rs 仅新增另一个 V4 模块，P5 模块声明仍在。无需重应用。保留默认 Off、V1/V2/V3 原界面和内容先压缩再加密最后切块；auto_sync_directory_registered=false，未声明 Explorer ID7、Cloud Filter 自动目录接入或常规后台透明切块已实现。
- P5-LARGE-FILE-CHUNK-INTEROP-ACCEPTANCE-20261228.md SHA-256 3DE209FFA0D0F2AE4D7C6169EEA4E8CD3C76EAB5A24BF6FDD6059C74E624723A / 16,279 B；p5-master-summary SHA-256 4ACB2D01F47CD6E4CB9A07D7E062FB7C61B0337AA598947D0220D4E0E21AF0AD / 3,806 B，含全部十个实际回执指纹与尺寸。后续透明目录接入要另作验收。

## P6：选择性同步及专用窗口

- 原实际 f0dd727 常规 Release CLI/341f476 在研候选、冻结 5f471d Rust lib。D1 installer 配对回执元数据守卫通过；D2 四种压缩/加密组合 × 281 根目录、三页分页（65 独立进程 natural0），实际峰值工作集28.527–28.574 MiB；D3 290 目录+875文件全量基线 PASS（耗时约464 s，保留性能瓶颈）；D4 4 进程并发隔离、2.811 s；D5 远端 generation 漂移/本地邻居变化拒绝；D6 非法 ACL、错误 key、分页边界拒绝；D7 默认未配置双向同步不变。D8b 新 Rust 4/4 + Core8 中已接受 4/4，C++ 回执纯契约 PASS，B2 COM lifetime 初始崩溃后作用域修正实际退出0。不得重复前述四个 Rust 新跑或旧 Core8。
- B1 ProgramFiles inherited ACL 修复保留保护回执/严格 machine marker，B2 COM 生命周期及 batch-only 测试入口。受控补丁 SHA-256 1046D5C9ABD1E667705AD223D14024753B32BF17BA345F8C62EDD5F6395754A9 / 17,864 B；合入 e3734b9 五路径 docs/MANAGED-SELECTION-DEDICATED-HOST.md、windows/installer/Initialize-MachineRegistration.ps1、windows/machine_install_admission.h、windows/managed_selection_settings_installed.h、windows/managed_workspace_picker_active_contract_test.cpp，在 5be 逐 blob 均保持一致。修改后的当前批量纯契约保留旧 B2 作用域，不重复应用补丁。
- 原 D9 已明确不支持持续后台选择同步、自动建目录、删除/移动/替换、V3 附件。其后当前 240d 普通 CLI 新增明确确认后的 selected-sync-fresh-batch（仅已有父目录的新单向独有文件，至多128，非自动）；另有独立 21 条真实常规 CLI 命令 PASS 18×0、3 个预期拒绝，混合上传1/下载1、Restore All rev2 无自动同步、独立内容读回，结果 SHA-256 4C615C39A6CFF9198B78486A6C6A2EAE4229DB7E6ADADA31DBE676B380DBC7BD / 2,192 B。此新增结果不代表完整 D9 或 D10 窗口真实安装通过。
- D10 干净机同源码常规 Desktop/CLI/SelectionSettings helper 专用窗口实际 Confirm、关闭拦截、批量、Restore All 待验：240d 当时常规可选 helper target 编译 RED，默认交付包明确不包含它；后续独立可选 helper 编译候选已实际 PASS，但未纳入该默认包或做实际安装，不能把该次独立编译当生产安装资格。保持普通默认 All 与现有策略，不自动同步未选范围。
- P6-ACCEPTANCE-REPORT-20261228.md SHA-256 10A26FF05B78432BE306428D2D2F671A4F018AFE3988D6FB8822FB64BB81613C / 23,585 B。报告外部执行脚本/原始环境回执仅作验收证据，不原样作为仓库活跃脚本；其中主机/配置专属值不应随源码合入。独立报告源码补丁已完整保留。

### P6 新增实测：透明加密目录名称可选解密显示

- 新外部源码 fa194edfa83c7e6e9ce4e6a770b452146987c7a4（树 7e8bf5b445574c27e587e83f91e15956754e474b，基线 4fc237c），21 路径 +3039/-37；统一补丁 SHA-256 9F7058124675502452CA4288CC2F05AED285108465F3D859DF922E193B25F084 / 211,829 B，实际总回执 5644B61404C9868D7B244BCD8476B0B1F26A85B54A5638218087C1FF105C97EA / 3,031 B；更新后完整 P6 报告 SHA-256 F2E94EE07E898F024234E4A910A0FB882044388EDA379024EA276D01106B6BBD / 26,828 B，前述旧报告指纹仍作为原验收锚点。
- 已接受实际验收：官方 rclone v1.76.1 十二组真值（Standard Base32/Base64+salt/Base32768/Obfuscate）；Rust SDK 新 name_crypt 2/2、Direct remote selection 4/4；C++ CNG /W4 /WX oracle、Managed Active 契约、WPS 中文 existing editor 14 项全部通过。独立常规 Release Desktop/SelectionSettings 编译通过；三类模型契约与实际 WinUI 3 UIA/PrintWindow 1540×1575 HiDPI 验收 PASS，三张实际截图展示无密钥原样、可选解密的混合目录、清除密钥恢复原样。不能把该独立产物自动算为已安装的当前默认包。
- 可选名称解密只是瞬态显示/搜索投影，不改任何保存配置路径或对象身份。Direct 原始相对路径/cursor，WPS group_id:file_id，Managed row path/choice key/selection roots 的规范身份不变。不输入或清除密钥时保留原样；明文与无法匹配名称原样显示，不改变同步内容、自动启动或旧 V1/V2/V3 的默认加密策略。SDK 扩展为公开新增类型，无 Java/CF 原生差异。详细契约 docs/SELECTIVE-SYNC-TRANSPARENT-NAME-CRYPT-CONTRACT-ZH.md。
- 选择性合入候选 1a4ac9afe3ef54c092fe81f9709bcff3a8bc21ed（树 a01ccf719c98204b5b646a847e8b597db982ef26，直接 f0f4），无冲突，21 外部路径中一条 helper wWinMain 已完全一致，故20实际变化；保留 P3 SDK README/client、P5 streaming、Direct owner marker、容量文案和可选 helper WinRT 修复。旧桌面 DirectSelection --profile 本地 helper 仍只支持原 Request 集合，新 set_name_cipher 搜索处理位于独立 DirectRemoteSelectionSession；故当前已接受的显示投影和独立远端 selector 测试不等于旧桌面 helper 的解密搜索或远端独有目录可用。该兼容性缺口单独补充，不阻断外部已验收源码合入，不自动切换到可能写入状态的远端入口。
## 当前额外本地界面验收（非外部报告替代）

- 240d x64 常规 Desktop + CLI 真实独立合成配置：WPS 六个实际控件状态（Off/Off、开启记录后自动开关可用、显式自动、关闭记录清除自动、FoD 禁用两项、恢复 ordinary）已接受；专属进程后来普通 Quit 自然0，原控制器超时与第一次视觉 HOLD 保留，未保存或连接 provider，不代表远端实际恢复。
- 同一正常配对的实际独立视觉 700/940 DIP 两个路径输入且 Browse 无重叠；700 两张容量折叠/展开；940 最初 blank HOLD 后仅补充 940 两张真实截图，结果 SHA-256 7415C6962563AFF2079C3051E8950C746C66A58429A6E5564BB44E33ADCF498E / 905 B。实测未连接提示，不是已连接账户容量；未配置的按需暂停和真实近期文件名不适用。
- 正式包、后续源码校正、当前外部报告源码并入必须各自保留真实版本证据；新组合测试仅新增/修改范围，已通过接受的外部实际项目不因报告汇总再执行。