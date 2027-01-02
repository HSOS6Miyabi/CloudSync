# WPS 上传待核对、Explorer 图标与重复通知排障

**后续修复**　已有文件重启后仍为蓝箭头、上级文件夹红黄状态、范围外标记和按需下载进度，参见[v9 状态与并发说明](TRANSFER-AND-EXPLORER-V9-ZH.md)。当前批次的正式组件摘要以[构建验证](build-verification.md)为准。

适用于从 `1ced051` 起修复的 Windows WPS 普通同步路径。有关原有配置、分片和冲突策略，请参阅 [WPS 365 双向同步](wps-sync.md)。回执与验收范围见文末。

新版本增加[同步问题处理按钮和合并确认清单](SYNC-ONE-CLICK-RECOVERY-ZH.md)。旧版 `remote-directory-delete-hold` 指本地找不到云端仍有的目录，不能据此判断用户要删除它。请勿通过清理上传记录来处理这个问题。

## 桌面批量确认更新

本地已同步文件消失、文件夹受保护和两端同时修改时，优先看[处理按钮与冲突清单](SYNC-ONE-CLICK-RECOVERY-ZH.md)。右键打开当前批次时应先显示选择界面。下文的清理确认仅用于维护旧版未结算记录，不适用于批量冲突。原图标、上传回执与安装器记录保留原验收范围。新构建的配套范围见[增量验证](SYNC-ONE-CLICK-RECOVERY-ZH.md#增量验证)。

大 EXE 在并行分块时失败、`part-send`、通知 `0x80070032` 和启动时旧文件未刷新，参阅 [v11 排障与支持边界](WPS-EXE-AND-SHARED-PROGRESS-V11-ZH.md)。

## 先分辨故障阶段

| 现象 | 先看什么 | 应当看到的行为 |
|---|---|---|
| 进度已满，显示「等待 WPS 确认上传结果」 | 活动记录中查 `stage=upload-confirm` | 正文已经发完。等待提交结果、元数据或回读期间，禁止再发一次上传 |
| 出现 `reason=metadata-mismatch` | 看 `field`，再对照回执和当前文件信息 | 只重试读取。版本或身份矛盾持续存在时保留待确认项 |
| 启动即提示有未确认操作 | 先检查记录类型、路径和当前选定范围 | 上传、移动、重命名、本地替换各有独立的核对流程。不得把所有提示归到最近一次上传 |
| 一个文件故障，其他文件一直转圈 | 检查每个文件的动作、基线和物理身份 | 受保护的目标跳过，独立文件仍能同步。存在未解决的记录时，本轮不能报告全局成功 |
| 失败后仍有蓝箭头 | 查同一文件的状态位和传输进度，确认路径有没有被替换 | 失败文件应结束传输。严重错误红叉，冲突和暂时中断黄色警告 |
| 每分钟弹相同的通知 | 对照 `SYNC START`、`SYNC STATUS`、`SYNC ERROR`、`SYNC OK` | 同一工作区连续失败期间，每个故障类别只提醒一次。面板标题改变、重试或重连同一根均不重新提醒 |

旧版日志的 `metadata-mismatch` 只能定位到提交后核对阶段，无法据此判定哪个字段缺失或不符。新日志的字段来自固定集合 `file-id`、`version`、`group`、`parent`、`name`、`size`、`kind`、`live`、`mtime`、`update-id`、`update-version`。技术详情只记录字段名和诊断码，不输出服务端原文、外链、Cookie 或凭据。

| 诊断码 | 维护者下一步 |
|---|---|
| `receipt-mismatch`、`commit-identity-absent` | 核对提交响应是否有正 ID 和版本，是否含有彼此矛盾的字段。不要根据稍后的同名对象推算回执 |
| `listing-unconfirmed` | 检查父目录、终止页、同名项、文件类型和版本，任一不确定均需保留记录 |
| `checksum-mismatch`、`readback-unverified` | 确认内容摘要、可用空间、精确长度和读前读后版本。失败的回读不能用目录摘要替代 |
| `remote-version-mismatch`、`local-identity-unverified` | 复核当前文件及其父目录的物理身份、云端版本、按需文件的驻留状态和选定范围 |

### 先让桌面完成核对

重开后等第一轮自动检查。若提示未确认上传，点「核对上传并继续」。也可直接在通知上核对，不打开窗口。恢复、删除和核对上传各自独立。用户点击只授权核对当轮展示的上传目标，最多 20 条。没有回执时需要完整读取同一云端版本。云端内容、身份或原件仍不匹配时会保留证据，不能清表后让它自动再传。

### 分块上传与后续文件

- WPS 创建普通大文件时先分块，再合并，最后提交。正文传输达 100% 不能作为回执。SDK 会区分尚未发送最终提交的失败与可能已发送的失败。前者保留分块日志并允许重新安排，后者保留待确认记录，禁止盲目重发。文件级失败不阻断其他独立文件，认证和工作区级错误仍需停止。
- 旧索引中 20 MiB 以上未转换的新文件没有回执时，核对原件、归档、目标及本次分块日志的完整顺序。已经写入 `commit-armed` 且相同目标可见，每个进程对同一记录可自动完整读回一次。响应中有 ID 和版本就必须一致。
- 只有用户选择核对，且能证明从未进入提交、原件未变、目标目录完整、没有同名项和旧基线时，才可另存分块日志并把记录移入 `wps_meta.unpublished_upload_v1_<id>` 后重新安排。日志缺失、截断、版本冲突或结果未知时不能猜测成功或重复提交。

### 维护者只读检查

直接使用设置中的「待处理项」，或将下面的变量替换为**同一工作区**实际绑定的同步根与索引目录。外置索引和内置索引都可能存在，不能凭路径习惯猜测。

```powershell
cloudsync wps-pending-inspect --root $root --state $state --json
```

1. 保留原件、`wps-sync.db`、`wps-upload-history-v1` 和分片会话。先让修复版完成一次完整扫描和只读核对。
2. 逐项确认本地与云端版本，尤其要检查手工修改、不同设备的新版本、同名对象和选择性同步规则。显示「已核对云端文件」表示已有内容通过核对，不表示本轮又上传了文件。
3. 证据不足时先保留记录。若明确决定放弃旧意图，先停止该工作区，核对所有受影响的记录，才可在桌面二次确认清理。命令行 `wps-pending-clear` 需要独占工作区及 `--confirm-user-decision`。其中 `--kind upload-revision` 作用于该索引的全部未确认上传，`--kind all-unconfirmed` 还覆盖未完成的远端重命名或移动。两者均不会结算本地替换。
4. 显式清理会删除所选未确认记录，并尝试清理对应的私有上传归档。它保留用户本地文件、远端文件和已确认基线。清理后可能根据冲突策略产生新的同步动作。禁止把清理命令写进定时重试，也不要手动删库或强制注销同步根。

### 为什么从右键打开也要核对整个清单

Explorer 右键和设置优先打开同一份实时清单。维护旧记录时统一从设置进入清理入口，按工作区执行批量清理。清理记录仍需二次确认，默认取消。确认框只列出本次可清理的上传、重命名和移动记录。处理步骤如下。

1. `wps-pending-inspect --json` 在同一只读事务中列出记录，随结果返回 `review_digest`。摘要覆盖清单、工作区绑定、上传目标与版本、回执标记和未完成的远端移动意图。即使名称与大小没变，晚到的提交回执也会使旧确认失效。摘要不能充当文件摘要或上传回执。
2. 桌面端向配套的 `cloudsync.exe` 传递 `--review-digest`。清理命令取得工作区独占锁，在写事务内重算摘要。若清单已变化，整批中止。应重新打开窗口检查最新清单，不能自动用新摘要补签。
3. 无摘要的旧版命令行仍兼容显式清理。新桌面和旧核心混用时缺少摘要，桌面不开放清理。排查安装问题时同时核对两个程序的版本和路径，不要只替换桌面程序。

## 上传确认的边界

| 阶段 | 可用证据与允许的操作 |
|---|---|
| 取得票据前后 | 新上传先写私有归档，在同一事务中登记 `wps_upload_revision` 与 `wps_meta.upload_attempt_v1_<id>`。仅当 SDK 的类型化票据错误证明文件正文尚未发出时，撤销该次记录 |
| 提交后 | 必须有正文件 ID、正版本和无矛盾的显式回执。更新必须保持对象 ID 且版本前进。首次读取元数据前将已验证的提交身份写入标记，避免在等待期间退出后丢失。上传正文已满、同名、同大小都不足以确认提交 |
| 元数据不完整 | 请求父 ID 只用于选择 GET 范围。完整翻页后由同组、同父、同 ID、同版本、唯一名称、未删除的文件行补证。团队根 `parentid=0` 有效。共享文件类型需目录中的普通文件行佐证。禁止用请求值或 DTO 缺省值填空，也不能覆盖显式矛盾 |
| 元数据暂时滞后 | 最多 8 次读取，共享 30 秒请求与退避预算，包含补证分页。该预算不涵盖正文上传、单独计时的完整回读以及操作系统调用。只读核对不得重放 PUT 或提交 |
| 摘要缺失 | 可使用已交叉核对的目录摘要。若仍缺失，按准确大小、磁盘余量和期限限制完整回读，核对读前读后元数据及归档摘要。进入必需的完整回读前会取消仅凭回执恢复的资格。返回错误摘要时禁止绕过校验 |
| 首次未返回 SHA-1，后续列表才补上 | Windows 普通文件只有在组、父目录、名称、文件 ID、版本、大小、修改时间均一致时，才能用已确认的同一份归档复核 BLAKE3 和新摘要，补齐基线。否则按原有的变更或冲突规则处理。再次遇到干净占位符时仍需保留对应的已确认上传记录 |
| 重开后有可靠回执 | 在当前选定范围的完整快照上核对目标、目录、版本、文件键、本地内容和归档。成功后将确认身份、基线和标记清理放入同一 SQLite 事务。新记录没有可靠回执、回读失败或证据冲突时继续保留。原文件已编辑、删除或被另一文件替换时，仅 Windows 完整读回回执指定的云端版本并与归档比对，相符才结算原上传。之后的本地编辑另作新版本上传，不沿用该回执 |
| 新记录有尝试标记但无有效回执 | 除下述分块日志的自动读回外，在明确选择核对后，按当前记录 ID、文件身份及完整回读路径检查。成功时把原行连同尝试标记保存到 `observed_upload_v1_<id>`，保留归档及原始空确认字段。明确的回执矛盾不能降级为无回执 |
| 旧索引缺少回执标记 | 仅 Windows 未转换的普通内容可走独立核对。要求原件与归档分别持有，身份不同，读取前后身份及内容稳定，并完整下载同一云端版本，比对长度、BLAKE3、SHA-1、SHA-256。成功后将原待确认行连同证据移到 `wps_meta` 的 `observed_upload_v1_<id>`，保留归档。原回执的两个确认字段仍为空，基线不挂虚构的上传版本 |
| 已经显式清理 | 更新前先确认当前版本是否已具有相同内容。有摘要时需交叉核对。无摘要时在同一版本下按精确长度读取，比较实际内容并复查版本。相同则沿用已观察版本，更新按需文件身份。长度相同但内容不同仍按正常冲突或更新策略处理 |

**已开启按需文件时**，Windows 会将注册根标为重解析点，完成过同步的团队文件夹本身也可能是目录占位符。普通回读目录的检查会验证上一级目录，因此不能直接把注册根下的 `.cloudsync-work` 当成普通目录使用。按需文件模式在已核实的私有 `wps-upload-history-v1` 下创建独占的临时回读子目录，按该目录所在卷计算可用空间和保留空间。临时文件释放后会验证子目录为空。创建目录与打开句柄之间存在间隙，不能证明最初创建的就是当前目录，所以会保留已验证的空目录 `wps-commit-readback-*`。空目录本身不表示有待处理上传，禁止按前缀递归删除。

旧记录恢复在当前已连接的根下逐级验证目录标记。遇到占位文件还必须是同一路径、同组、同旧文件 ID 和旧版本的 WPS 文件，且本地数据完整可用。使用禁止召回的打开参数并复验文件句柄与路径。不可把任意重解析点当成普通目录，也不要全局放宽原先的普通文件或私有归档校验。

核心代码见 [SDK 元数据读取](../sdk/rust/src/client.rs)、[普通同步与计划](../crates/wps/src/wps/sync.rs) 和 [待确认项核对](../crates/wps/src/wps/sync/upload_confirmation.rs)。新建、更新和冲突分支都须保留待确认保护。规划时一次建立路径、远端名称和已知 ID 的索引，写入前仍要做相应的身份与范围检查。

## 图标和通知如何验收

| 状态 | Explorer 标准属性 | 补充资源与触发条件 |
|---|---|---|
| 严重错误 | 清除 `STS_TRANSFERRING (0x04)`，置 `STS_HASERROR (0x10)` | 红叉，Explorer `#232`、托盘 `#222`。已落库待核对、明确拒绝访问等需要干预的错误 |
| 冲突或次级异常 | 清除传输位，置 `STS_HASWARNING (0x80)` | 黄色警告，Explorer `#233/#234`、托盘 `#223/#224`。冲突副本、暂时中断或云端已确认但按需表示未完成 |
| 已核对 | 结束传输并清除本次有权解除的错误位 | 保留独立警告和 `STS_EXCLUDED (0x100)`。仅清空进度不代表文件已同步 |

Windows 的传输进度和状态列主图标是两条独立路径。只写传输位时，真实窗口中曾同时出现蓝色待上传箭头与黄色警告。维护时按以下顺序核对。

1. 在 `GPS_VOLATILEPROPERTIESONLY` 清空活动字节进度，结束传输并发布相应的 `STS_*` 位。不要直接给 `PKEY_StorageProviderState` 赋值，本机探针返回 `E_NOTIMPL`。严禁为改变图标而把未确认对象标记为已同步。
2. 只在已核实的 CloudSync 注册根下，通过 [`GPS_EXTRINSICPROPERTIESONLY`](https://learn.microsoft.com/windows/win32/api/propsys/ne-propsys-getpropertystoreflags) 访问 [`PKEY_LastSyncError`](https://learn.microsoft.com/windows/win32/properties/props-system-lastsyncerror) 或 `PKEY_LastSyncWarning`。使用 `VT_UI4` 的失败 HRESULT，清除时使用 `VT_EMPTY`。值为 `1`、写入返回成功、甚至只读到 `STS_HASWARNING` 都不能证明主图标变黄。检查存储值时要从相同属性存储读取，再单独读系统派生的主状态。实现入口见 [原生状态桥](../native/shell.cpp)。
3. 严重错误投影为系统状态 `7` 时使用主红叉。冲突和暂时中断投影为 `8` 时使用主黄色警告。在可安全更新的自定义属性组内，即使已无旧徽标，也要为主警告重新发布空的旧式诊断向量来刷新显示。未刷新时曾观察到系统报告 `8`，9 秒后仍只显示绿勾。无条件追加又曾出现两个警告图标。只有主状态未切换时才追加 ID 2 红叉或黄色警告。若仍有待上传箭头，须同时确认传输位为零、无活动进度并实际看见附加图标。恢复后验证旧图标消失，其他属性不变。

- 右键「清除资源管理器警告标记」通过 `shell-clear-warning --path` 解除警告，随后通知文件及父目录刷新。单独调用 `shell_clear_warning` 曾出现原生状态已恢复为 `2`、实际窗口仍显示黄色三角的现象。回归时要运行完整命令，另看清除后 2、4、9 秒的状态列。右键清警告不得解除红叉或删除上传记录。无法读取待确认项时应提示状态未知，不能展示空清单。
- 检查同一文件和父目录，失败后应无活动的字节进度。迟到回调不得把图标改回「同步中」。原文件被换掉、身份不明或已移除时只请求刷新，不能把先前失败写给新对象。
- `StorageProviderItemProperties::SetAsync` 会替换整组自定义属性。发现选择范围、前处理器或无法识别的现有组合时，保留它们，继续写标准状态位。自定义图标和标准位均不得作为提交成功的依据。
- 逐一验证首次失败、相同错误重试、严重程度升级、同根重连、另一个工作区、真正成功后的再次失败。仅用现代交互式通知，严禁回退到气泡。应直接验证按钮、冲突下拉选择、同组静默更新和过期拒绝，重试仍需留下活动记录。应用进程退出后内存去重状态不持久化。
- [Explorer 验收边界](windows-explorer-status-acceptance-zh.md)区分状态位、图标资源和真实窗口渲染。只有在真实 Explorer 窗口确认实际文件的图标、无残留进度和无需 F5 刷新时，才可记录视觉通过。不要重启 Explorer 伪造刷新。

## 回归入口

遵循[构建验证说明](build-verification.md)。[CI 的 TEMP 脚本](../tests/hosted-core-temp.ps1)只供一次性 GitHub 托管 Windows runner 使用。本机应在固定 NTFS 卷创建新的独占测试目录，在创建时仅授予当前用户权限，将测试进程的 `TEMP`、`TMP` 指向它。不要修改现有临时目录权限或伪装成托管 runner。保持同一 Cargo 目标目录的 MSVC 环境一致，尤其是 `INCLUDE`、`LIB` 和 `VCINSTALLDIR`。跨命令切换环境可能触发底层依赖全量重编。

| 范围 | 关键用例或入口 |
|---|---|
| SDK 元数据 | `partial_commit_requires_exact_live_directory_even_with_deleted_false`、`missing_live_state_requires_an_exact_unambiguous_directory_row` |
| 本机模拟 WPS | [wps_mock.rs](../tests/wps_mock.rs) 中 `owned_loopback_partial_upload_metadata`、`owned_loopback_delayed_commit_metadata`、`owned_loopback_legacy_pending`、`owned_loopback_late_checksum` 开头的用例，并保留缺回执及回读失败跨重启的反例 |
| 常驻同步 | `owned_loopback_watch_rechecks_pending_without_user_intervention` 从带有未确认记录的工作区启动真实 `WpsSync::run`，检查重试、同目录文件和成功后才建立的事件游标 |
| 清理后防重复上传 | [wps_cloud_files.rs](../tests/wps_cloud_files.rs) 中 `explicit_upload_clear_does_not_resubmit_identical_content_under_local_policy`、`upload_commit_metadata_is_verified_before_baseline` |
| Windows 内置索引 | `windows_cloud::wps_fod_internal_index_rechecks_receipt_and_finishes_siblings`。检查 `<root>/.cloudsync-work/index` 下的待核对记录、兄弟文件、重开后回读和正式脱离 |
| Windows 原生状态 | `windows_cloud::wps_fod_failure_severity_restart_and_recovery_clear_transfer`。只在支持 CFAPI 的专用测试环境启用 `CLOUDSYNC_CFAPI_TEST=1` 并精确筛选用例。必须确认实际进入了测试体，完成正规 detach 并确认注册消失。未设置开关时提前返回不能算通过 |
| 桌面通知 | [notification_payload.cpp](../tests/notification_payload.cpp) 中连续 120 轮重试、不同故障类别、恢复与重连。另验收中文和英文 WPS 提醒文案 |

在已初始化 MSVC x64 环境和上述临时目录的独立 PowerShell 中，从仓库根执行以下离线回归。这里的「离线」指 WPS 接口使用本机模拟服务，Cargo 首次还原依赖可能需要网络。

```powershell
# 在仓库根目录运行，保留 .cargo/config.toml 中的 reqwest_unstable 和 x64 AVX2。
$env:CLOUDSYNC_USN_ACCESS = 'off'
$env:CLOUDSYNC_CFAPI_TEST = '0'
$features = 'owned-wps-loopback-fixture,webdav-http3'
cargo test --locked -p wps365-sdk --lib
cargo test --locked -p cloudsync --features $features --lib wps::
cargo test --locked -p cloudsync --features $features --lib cloud::shell_feedback_tests
cargo test --locked -p cloudsync --features $features --test wps_mock owned_loopback_ -- --test-threads=1
cargo test --locked -p cloudsync --features $features --test wps_cloud_files explicit_upload_clear_does_not_resubmit_identical_content_under_local_policy -- --exact
```

普通模拟上传需要 `owned-wps-loopback-fixture`，只可用于本机隔离测试。发布产物不得带此测试特性。真实 CFAPI 单例另行运行，不能打开 `CLOUDSYNC_CFAPI_TEST` 后不加筛选地跑整个测试集。保留失败目录和测试日志。只对本次创建且身份已核实的根执行正常脱离。

上表两个 Windows 用例会注册真实的临时同步根。仅在已确认可用的隔离 NTFS 环境下，从独立终端按需选择其中一项，例如内置索引用例。

```powershell
$env:CLOUDSYNC_CFAPI_TEST = '1'
try {
    cargo test --locked -p cloudsync --features $features --test wps_cloud_files windows_cloud::wps_fod_internal_index_rechecks_receipt_and_finishes_siblings -- --exact --nocapture --test-threads=1
} finally {
    $env:CLOUDSYNC_CFAPI_TEST = '0'
}
```

### 观察真实 Explorer 窗口

观察错误和恢复时，在 `windows_cloud::wps_fod_failure_severity_restart_and_recovery_clear_transfer` 的专用进程中额外设置 `CLOUDSYNC_CFAPI_OBSERVE=1`。将与发布包配套的 `CloudSyncDesktop.exe` 放在测试程序旁，检查的是此次构建的图标资源。观察端需保持标准输入开启，收到 `OBSERVE_READY <stage>` 后在 45 秒内记录结果并回送 `continue <stage>`。依次核实同一窗口内 `photo.jpg` 的 `retry`、`recovered`、`conflict`、`conflict-cleared`、`held`、`restart`、`settled`，再检查 `legacy.jpg` 的 `held-new` 和 `settled-new`。对 `conflict` 另存 2、4、9 秒的状态列截图，排除短暂变化或重复图标。最后的 `close` 只关闭本次打开的测试窗口。超时、未看到对应文件、无法确认窗口身份、只看到了属性值等情况不能记为视觉通过。不要改动用户窗口或正式工作区。

验证[上传进度图标](windows-explorer-status-acceptance-zh.md#上传中的真实状态列)时，单独选择 `windows_cloud::wps_fod_exclusion_and_folder_operations_preserve_real_files`。需要原生回读和完成后清除断言时，设置 `CLOUDSYNC_CFAPI_REQUIRE_PROGRESS_BADGE=1`，确认 `CloudSyncDesktop.exe` 的上传图标在运行测试的同目录，先不启用停顿观察。需要实际拍摄时，另加 `CLOUDSYNC_CFAPI_OBSERVE=1`。测试依次等待 `excluded`、`upload`、`rename`、`included`、`close`。其中上传只停 8 秒，观察进程须预先就绪，自动核实指定文件和视图后拍摄并正常关闭测试视图。此阶段接受标准输入的 `continue upload`，也接受 `CLOUDSYNC_CFAPI_OBSERVE_UPLOAD_ACK_FILE` 指定的全新测试文件写入相同文本。回执文件不得复用。不要对共享工作区运行。非拍摄测试不应启用此开关。

### 防止测试假通过

- 先查日志里的测试名、运行数量和 `ignored`、`filtered out`。传入 `--exact` 时必须给出完整模块路径，只有前缀会得到成功退出的零项结果。
- `wps_cloud_files` 中用于 Cloud Filter 的本机模拟服务只覆盖普通上传。20 MiB 以上的分块发送另用 `wps_mock` 中的 `owned_loopback_parallel_block_part_` 系列和 `owned_loopback_three_synthetic_exe_batch_parallel_progress_reopens_quietly`。旧的大图用例覆盖 11,518 KiB 加两份小文件，不能据此宣称 20 MiB 以上的分块协议通过。票据拒绝用例必须实际走入 SDK 的类型化校验并证明正文未传输，不能只断言任意错误。
- 禁止给 `wps_base` 或 `wps_meta` 安装触发器来模拟结算中断。既有完整性检查会在扫描前拒绝它们。隔离测试在移出旧上传行后中断，并核实已经完成一次回读、返回指定故障、原行和归档仍在、没有半写入的证据或基线。
- 只有本轮夹具创建的 `workspace` 可以在重开时带已验证的同步根标记。夹具外层目录和独立 `state` 必须仍是普通目录。测试退出后核验注册消失、文件树普通且原件字节不变，再释放测试目录。
- 观察程序通过标准输入传递 `continue` 时建议使用不带 BOM 的 UTF-8。写进管道不代表测试端收到，应逐步核对测试进程在标准错误流输出的 `OBSERVE_ACK`，遗漏任何阶段都需注明。PowerShell 测试脚本不要在没有运行空间的线程池回调里执行脚本块。可用 `ReadToEndAsync` 先排空标准输出，在主循环逐行处理标准错误流里的观测信号。观察端要读取到标准输出和错误流都到达 EOF。测试进程退出时，已完成的 `ReadLineAsync` 仍可能含有尚未处理的最后一行。
- 分开记录三种值。原生桥接参数 `7/8/9` 分别请求“重试警告、解除自有错误、解除自有警告”。`PKEY_SyncTransferStatus` 是[微软定义的位掩码](https://learn.microsoft.com/windows/win32/api/shobjidl_core/ne-shobjidl_core-sync_transfer_status)。`PKEY_StorageProviderState` 是系统汇总状态，其 `6/7/8` 分别指传输中、错误、警告。同一个数字在不同接口的含义不同。

## 本轮验证范围

2026-12-30，基于 `1ced051` 的本轮修复工作树，在 Windows x64 上验证。下表按实际执行的用例统计，未累计构建、中间失败的轮次、重复运行和零匹配结果。

| 范围 | 本轮结果 |
|---|---|
| WPS SDK 单元测试 | 146 项通过，3 项按配置忽略 |
| 同步核心单元测试 | `wps::` 137 项通过、3 项忽略，`cloud::shell_feedback_tests` 2 项通过 |
| WPS 模拟服务 | `owned_loopback_` 36 项通过（原批次 35 项，加下行的常驻同步单例）。另有 4 项独立用例通过，覆盖缺摘要重启、回读失败保留、双端编辑保留冲突副本、CLI 实际传输方向 |
| 常驻同步单例 | 1 秒重试间隔。实测连续 3 轮 `reconciliation-required` 和 `stage=reconcile reason=remote-version-mismatch`。期间同目录文件上传成功。当服务恢复正确版本时，原文件出现 `wps-upload-verified`，之后全程仅一次 `SYNC OK`。两个文件合计申请两次上传票据、提交两次，未发立即同步或清理请求 |
| WPS 普通文件 | 元数据校验、显式清理后防重复提交、两项冲突策略共 4 项通过。清理测试实际调用核心 CLI，验证只读 JSON 与清单摘要、缺少用户确认时拒绝、正式确认后不重复提交。另在库层验证清单变化时拒绝旧摘要 |
| Windows 内置索引与按需文件 | 真实 NTFS 临时同步根，11,518 KiB 图片传完后模拟错误版本。图片结束传输并标错，另外两份文件完成上传且状态正常。重开后恢复正确版本但省略摘要，只完整回读一次。三份文件合计提交 3 次，后续稳定扫描无新提交，原件、云端字节和索引身份核对通过。正常脱离后注册消失、目录恢复普通状态 |
| Windows 桌面 | x64 Release 构建通过。通知载荷、待处理项决策、WPS 既有编辑契约三个测试程序均返回 0。通知测试模拟连续 120 次每分钟重试、错误升级、工作区切换、同根重连及真正成功后再次失败。WPS 提示页 UI 自动化通过并正常退出 |
| Windows 外置索引、按需文件和 Explorer | [实测状态列截图](windows-explorer-status-acceptance-zh.md)。临时根的既有占位符显示主红叉或单个黄警告，未转换的新文件在待上传箭头旁追加对应图标。9 个可见阶段及 6 次延时采样均完成，10 个观察点含关闭均已确认，全程未按 F5。配套 CLI 清除冲突后恢复绿勾，不能解除严重错误。旧版新建文件与已编辑占位符各回读一次，均无重复提交。已正常脱离并验证注册消失 |
| 图标资源 | 从本轮 `CloudSyncDesktop.exe` 提取并检查 6 个图标。桌面端 SHA-256 为 `BC5FF5857BB43B63FFDE5D4B0970AAD8FFFE4E2D6761CF307A99E7931078BEAB`。资源检查不包含系统通知弹出实测 |
| 安装器自测 | `windows-machine-installer-smoke.ps1 -SelfTest` 91 项通过，未安装或改写系统注册。独立的 `windows-machine-stream-hash.ps1` 受限于历史工作树和专用路径，本轮未运行。未修改安装器及其固定哈希脚本 |
| 观察程序 | `owned_observation_gate_requires_exact_stage_and_releases_on_timeout` 已通过。命令流首字节允许 UTF-8 BOM，中途出现的 BOM、错序、超时和 EOF 均不视为对应阶段已确认 |

本轮使用本地模拟 WPS 服务和合成文件，未访问用户账号、同步目录或索引。真实租户返回的具体差异字段尚未确认。系统通知去重可用模拟时钟验证，不能据此宣称已连续观察真实系统通知两小时。
