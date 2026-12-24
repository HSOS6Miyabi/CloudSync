# CloudSync 功能收尾执行清单

**状态：功能未全部接通，最终安全验收未执行。** 本清单用于确保已有候选收尾，不把未注册的纯合同、旧发行版证据、局部仿真或设计说明当作真实产品功能。完成全部适用项目后，才执行 [最终数据安全验收门](FINAL_DATA_SAFETY_ACCEPTANCE.md) 及 [合成写入失败夹具](SYNTHETIC_WRITE_FAILURE_FIXTURE.md)（含 Q0–Q10）。

## 共用前提

唯一正式项目、唯一构建窗口。每轮核对依赖锁、源码及最终 CLI/Native SHA，记录实际输出及退出码。上一次主 CLI 构建退出 101，不能将旧 CLI 冒称本轮新产物；先诊断首个真实错误，最窄修复并获取新的正式产物。不得接入真实账户、真实文件、生产库或外部服务；功能验证使用全新可丢弃合成工作区和正常隔离本机标准协议服务。未知对象及历史不可被悄悄覆盖、删除或改写。任何未接通/不支持/未验项保持明确标记。

## 1. 先完成已有实际功能回归

- [ ] 新的正式 CLI 构建通过、核验可执行 SHA 和准确能力开关后，运行 `tests/ordinary_pause_exit_candidate.py`（曾仅通过 AST 解析，尚未实际运行）。该脚本以固定 CLI SHA、全新专用临时父目录创建双端合成文件；核暂停期间两端真实增删改名/冲突、退出重开、恢复/历史、范围外不变及最终无回声。不得将旧版普通 Local 1/1局部实际测试替代此闭环。
- [ ] 运行已存在的 Restic `actual_watch_pause.py` 独立合成夹具（证据 SHA 21A9B46C5603584F6597B0318FCFFE0A1F34CD326B47BDB3F7E1042C799FDAEF；独立旧夹具不作为正式项目新入口）。旧正常文件操作及历史有实际证据，新版本实际暂停 ACK 仍待验。核 exact CLI SHA、正常退出重启保存暂停、复验实际文件。
- [ ] 正常真实 Direct `tests/direct_pause_status.rs`；WPS 本机合成 `tests/wps_mock.rs` 原14项历史证据及新增 receipt/direction用例 `wps_missing_checksum_verifies_bytes_and_restart_keeps_receipt`、`wps_unavailable_receipt_readback_preserves_pending_and_recovers_without_echo`、`wps_transfer_direction_matches_real_file_actions` 在实际最终版逐项重跑。旧 WPS 局部证据不代表真实用户账户已验。
- [ ] 每遇红点先最小修复，再重跑同组，避免继续堆叠候选而无可用产品。

## 2. LocalApply 新文件与持久恢复

- [x] 已实际通过局部合成 NTFS：`src/local_apply_contract.rs` / `src/local_apply_executor.rs` 的真实组 `local_apply_executor::actual_local_apply::` **8/8**；`managed_local_profile::managed_sync_tests::local_apply_reserved_workspace_names_preserve_unknown_content` **1/1**；`src/local_apply_journal.rs` 的 `local_apply_journal::actual_fresh_journal::` **3/3**。它们验证了独立保护与 journal，尚未完整接入真实同步调用链。
- [ ] `src/local_apply_fresh_v2_contract.rs` **8 个**纯用例未注册/未编；依赖正式 crate（serde、blake3、local_apply_contract/model），经唯一 Cargo 窗口验收，不用替身接口冒验。
- [ ] 最窄真实 caller：仅新文件，稳定已授权 profile/root/远端实例、精确 generation/logical ID/manifest/source digest，持久已知暂存身份及权限，验证结果后基线读回确认；跨独立状态库确认幂等，未知队列、写入中断、授权撤销或外部变化保持待处理，不自动回传或覆盖。
- [ ] 保旧 replace/delete/pending/index，禁止自动迁旧；未知内部名称不得认作自己的缓存或自动删除。真实 A/B 合成创建、中断恢复、重启和无回声通过后，才标记此 caller 可用。

## 3. 普通双向与协议

- [ ] 逐一依据支持的产品功能，用实际本机标准协议服务与合成双端文件验证创建、更新、改名、合法删除、历史、冲突、选择范围及恢复。此前真实局部证据覆盖 Local/Direct、成熟 AsyncSSH SFTP、FTP/FTPS、S3 Moto multipart、WsgiDAV、自有 CS HTTP；不等于所有后端完整双向/自动同步。OpenSSH 特定验证、最终 feature-enabled H3/H1/H2/TLS 验收未完成，旧发行版结果不能替代。
- [ ] 通过已知实际条件写入/版本契约保留旧状态，不能把未知提交、无条件写入、缓冲进度或旧缓存认作成功。对不支持的能力明确标记，不借改权限或降低协议安全来使测试变绿。

## 4. 三类缓存选择适配及 UI

以下均有真实纯 rustc 合成证据，但 **未挂 lib、未接生产**，总计 **14/14**：

| 候选 | 合成入口 | 已验/待接线 |
|---|---|---|
| `src/server_cached_selection.rs` SHA 063ABA9C3225FFA65B3EC768156C600D3587DE3C4119D568CA0BE6D1BE36D774 | `tests/windows_server_cached_selection.ps1` | 4/4；只已绑定缓存、目录 only，不是全量目录。现工作区登记先于认证，尚缺当前远端实例/授权连接代的可信绑定，不得直接暴露目录。 |
| `src/restic_cached_selection.rs` SHA 54447E3751B7A36BE57A6D193E331B7830ACBD5CDE9EDFC9F7E12D531557521A | `tests/windows_restic_cached_selection.ps1` | 5/5；当前快照/repo/root/epoch逐行绑定，仍需真实可信来源与授权保存。 |
| `src/wps_selection_contract.rs` SHA C23B57EC89B7E6661CD0150C35D2E8C0B2F477C3CA6C42F5E12AB2DF8717F147 | `tests/windows_wps_selection_contract.ps1` | 5/5；已验证 ID、未加载旧选保留；云根草案独立于本地过滤，真实绑定与授权流程待接。 |

- [ ] 正式适配时各自保留原范围语义与旧选择；未知/过期/无授权缓存不显示，不将局部缓存冒称完整。不能把 Direct 选择模型机械套用其他 providers；每个真实保存入口分别验收。
- [ ] Direct 独立原生选择窗口513行、真实 resize>380 等实际通过，正式 desktop build 曾退出0；没有隔离正式产品入口实际端到端，仍需用合法合成配置验证最终产品。

## 5. 前处理器、历史与跨设备预览

- [ ] 首先保护可信策略 revision floor、当前 profile/root 身份与已有历史，不因 metadata 缺失降低策略。原 `src/processor_policy.rs` 为现有策略；独立 guard_v3（SHA 52C73713A64E7AB5734DB17799FDC3FED954597217DE629562D23750C503D337）与 route_v2（SHA E5300951AA9C27DEF2379CCBFF82E5A69D4BC3AF04474056B95A1D2DAACA72D8）尚未注册或实际编。 `src/processor_policy_floor_contract_candidate.rs` **8 个**用例，正式 crate 依赖，同样未注册/编。
- [ ] 经唯一窗口接真实授权、持久 floor 及对象条件发布，把目录/文件继承、Compress-only 及缺 key 行为与历史原格式实际验，旧对象命名、layout、key 代际严格按授权的原 Manifest 读取；不自动迁移，不用当前策略猜旧格式。旧 rclone Zstd 修复局部2/2不能代替最终双向官方格式互操作。真实目录/文件策略发布尚未完成。
- [x] `src/preview_renderer_contract_candidate.rs` **8/8** 已用固定正版 rustc 独立实际执行（编译退出0、测试退出0，纯测试产物已清理）。仅验证授权/版本、可用格式、尺寸期限及加密读取证据合同；没有调用渲染器、文件、密钥或网络。
- [ ] `src/preview_pack.rs` 旧正式真实加密包7/7、PNG/PDF/H264 MP4 可信渲染及跨设备胶水有独立实际局部证据；`src/desktop_preview.rs` 是独立代理合同，不是生产入口。当前 WPS cloud media 启动须实际首次 SYNC OK；不能据此宣其他 providers 支持。
- [ ] 真实调用者需使用有界的可信 WIC/PDF/MF H264 读取已完整驻留且经核验的专用合成源；未知 Office/codec 正常不可用，不调用未知 handler 或宏，不水合，不因失败下载原件。加密包跨设备读取验证确切版本/key/scope及实际解码，之后接受控 Shell/CLI 入口，逐格式实际验。

## 6. 进度、托盘、Explorer 与 Win11

- [ ] `src/transfer_event_contract_candidate.rs` **9 个**纯合成用例，依赖正式 serde/serde_json、model/local_apply_contract，未注册/编。现 WPS transfer 实际生产者不代表 Direct、Local、CS、S3、WebDAV、SFTP、FTP/FTPS 或 Restic 都有真实字节事件。逐一绑定实际确认的上传/下载字节、本地写入及未知来源，禁止缓存/扫描量冒进度。
- [ ] 实际使用 Native 合成账户/工作区，核普通文件真实操作与状态刷新、任务栏进度、托盘/退出、暂停恢复、范围/排除图标、冲突及失败；每项应与正确后端实际状态同步。不能凭源代码 UI 构建通过冒实用体验。
- [ ] Win11 正常签装、现代菜单、实际 Explorer/CFAPI 状态是独立实测门，未签装/不受支持则明确待验；不改真实全局注册或依赖未知私有入口。

## 当前固定候选证据（版本变化须重新核对）

| 路径 | SHA256 |
|---|---|
| src/local_apply_contract.rs | E9834D4A74E641154DA5B081E5554FEC0E50225794EF42826062D837E0DBE4F7 |
| src/local_apply_executor.rs | 29A7D8E8A7D9E342C286F327137B214929200AAE62819931DFF8B83CE703D63D |
| src/local_apply_journal.rs | 8E9A6A0492D67341D8802D486D5AD9C767B657CB580FBB7A999E056863087B8A |
| src/local_apply_fresh_v2_contract.rs | F4D9E578D0BA6BBF076AC4BC9A1215B7D49CD9385AB425857C25204B0397035F |
| src/transfer_event_contract_candidate.rs | 6A7E75C6BCF68859CD58C23EEBD0B0D4971FF84AC8CA5F40E40C8FBB15CFF6E0 |
| src/processor_policy_floor_contract_candidate.rs | 8168D82EB3A32253E3BD56057C2BA8E70A405AF9EF6E0C8FDCA3B8C92E3AC7E1 |
| src/preview_renderer_contract_candidate.rs | 5A7FF82032BEDCA6A54E0754A8B633374F517BF58E2C41BC4E4F0EFA1C703D40 |
| src/preview_pack.rs | 13001117DBB24BF994B892D9D235ECE3E1C94D6CC0CDAA4EEDF5D1B9F15D1483 |
| src/desktop_preview.rs | BE00AE7A85621D1C9585D1AEB4E7EB8AEAE37DB24566FD58143FC654FB65F638 |
| tests/ordinary_pause_exit_candidate.py | F74FA5F457748FEC7C351427184EF50C4726F0770D8C5D73BE3C7D8B9F410E4C |
| tests/direct_pause_status.rs | A1B674D04241BE0D9052BDCD0C4CC593E75EE442C19C33B21A1A2EBC4AA13592 |
| tests/wps_mock.rs | BD266D898489089F21D7FED1FAFC96467E79E14C2422FA7014FC5B3FA486C7C4 |

只有各组真实产品功能完成、适用入口均通过且未完项明确处置，才进入最终安全复查与极端测试。当前无最终通过声明。

## 用户追加收尾项：2026-12-23 14:05（UTC+08）

- [ ] **待实现、待验：暂停同步时的按需文件。** 两档为「允许按需下载」（默认）和「拒绝按需下载」。仅在隔离的合成云文件工作区，用真实第三方应用只读打开完全本地、仅联机及部分缓存文件：允许档可在连接可用时按需读取；拒绝档的已本地字节仍可读，任何缺失范围均须在预先规定的测试时限内明确返回错误，不挂起、不请求新下载。两档后台同步均不执行上传、远端变更接收、传播删除或补偿重试；区分按需读取与后台活动。核同一工作区的配置持久化、实际代理 ACK 与 UI 状态吻合，未确认不显示为已生效；测试手动恢复、定时到期、应用及代理重启、工作区隔离，以及旧配置没有该字段时维持默认允许且不误阻断读取。以最终固定版本和实际 ACK、读取耗时/错误、合成双方数据与动作对照为证；不触真实文件，不以仅 UI、模拟回执或上一版通过代替。

## 实绩附录：固定 CLI 96AAB89E（2026-12-23，UTC+08）

以下是固定 Windows 调试 CLI（58,990,592 B；SHA-256 96AAB89EE34FAE2CB8BAF8CBB983CC1562B2AA736C351A12EC00B82856F7C0ED）的真实隔离测试。回执 SHA-256 已逐项回读。只写实测范围，不将它们替代正文最终验收门。

| 测试 | 实绩与边界 | 回执 SHA-256 |
|---|---|---|
| S3 分片真实线协议（本机 Node 隔离服务，不是云） | 12,582,925 B，三个实际分片 5,242,880 / 5,242,880 / 2,097,165 B；7 次真实 CLI 退出码 0/0/0/1/0/0/0（第四次故意失败），串行峰值 1，限并行和重试峰值 2。分片 2 失败触发一次对应 Abort，未新增 Complete、未留未完成上传；旧内容即时及有限排空后不变，重试、改名、删除通过，协议错误 0。2 秒排空观察后同步到正式脚本，未重复跑另一轮线协议。 | FFDA17D5521432D5FE68B96A9F7E92767E2CE46B55E817C816B77148CBE86851 |
| 普通本地双端真实进程 | 7.686 秒，退出 0；暂停与重启有真实 ACK，暂停时显式唤醒也未同步。恢复后两端增删改名、冲突保双方、独立旧版本、范围外保全、末轮无重复操作均通过。仅普通本地双端，不是网络后端或按需文件。 | C8DFEAAC04CF7471D6F4CE7EBA414D363217E362F8BD29B0AF9DD781CD518029 |
| WebDAV（WsgiDAV/Cheroot） | 14.369 秒，退出 0，真实本机标准后端 Direct 选择/排除。 | A5CE8BBB9D20BE0340A02D9E8A6E23DE41F8F0234C1B7AE6A0444DDB38BA1F5B |
| FTP（pyftpdlib） | 4.622 秒，退出 0，真实本机明文 FTP 夹具。 | D64C7EB8B85B5908F43C44B12DC6EA46ABEC714115B2C34C5EA098DD553D1544 |
| S3（Moto 模拟器） | 7.454 秒，退出 0；实际本机 S3 API 选择试验，与上面的分片线协议是不同测试。 | C2F72A7B4D35B0CEA2055CA2920074E84C4724B8FF740C7BDA0A83DC1151D974 |
| SFTP（AsyncSSH） | 12.378 秒，退出 0；本机真实标准 SFTP 实现，不是 OpenSSH 服务。 | 8BE8BA026A039B6B2CBA062C3BEC2E08FAAE6905E51C1BD3B64B581E312883FF |
| FTPS（pyftpdlib 显式 TLS） | 7.053 秒，退出 0；控制与数据通道要求 TLS，使用进程私有合成 CA，保持校验，不改系统信任库。 | 31091A51CFBA0F8677165C0ACA017A3C0211F78C7CB5F30BAC0E16F2B00E1DF0 |

标准后端选择 5/5 的共同范围：真实创建并上传种子、预览取消不改索引、保存只提交一次并回读、排除区本地删除及新文件不破坏目标端原文件或目标端独有文件、选中对象的编辑字节实际上传。**这不是五种协议的双向同步、选中项远端删除、真实云或发布验收。新增「暂停时拒绝按需下载」没有在这些测试中验证；其他正在测试的项目不计入。**

**受管理本地仓库（固定 CLI 96AAB89E，同一回执基线）：真实隔离手动流程 6/6 通过，一次退出 0。** 已存在的状态目录拒绝重复挂接，原仓库与公开配置指纹不变，新工作根仍为空；两端手动往返同步均逐字节正确；同路径双端改动报告冲突并保留双方原始字节；按首版稳定版本另存通过，拒绝覆盖当前原件和已存在的另存目标，再次读回历史字节与版本列表不变。回执日志 SHA-256 FA2061146BE7BB34683D82E04D5DC50B25087C00BBD85E67F4A7DC23903985B6。这不是持续后台同步、WinUI、崩溃回退或最终数据安全门通过。
