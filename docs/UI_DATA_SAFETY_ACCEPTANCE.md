# CloudSync Windows UI 最终数据安全验收附录

**状态：验收计划，尚未执行。** 下表的“已有”仅指此前的源码审查或隔离合成回归，不能代替最终统一二进制验收。建议最终归入唯一正式项目 docs，待主控协调源码窗口。

## 隔离与留证

仅使用可丢弃的 Windows 用户/VM、专用空目录、虚构文件和临时测试账户、本机合成服务。禁止真实同步账户、现有注册的同步根、用户文件、真实凭据和共享资料；禁止在真实用户配置或注册表上执行测试。包括已有 smoke flag 在内，可能使用全局 test registry key 的入口只允许在可丢弃用户/VM 中运行。禁止其他席位同时占用 GUI 或正式构建。先记录源码版本、CLI/Native EXE SHA、固定测试编号；执行前后核对文件路径、大小、内容 SHA、索引/版本、运行状态与未知对象；保留失败原样，不删现场以换取通过。任何越界、丢失、错误清除或显示虚假成功均立刻停止；不允许用较弱的检查替代实际结果。

## U01–U12

| 门 | 真实通过判据 | 已有 / 最终未验 |
|---|---|---|
| U01 首次使用及安全默认 | 中英文及宽/窄屏从上到下阅读；首次焦点在非破坏性、可操作元素，Tab 顺序正常；Enter/Space 不隐式开删除或覆盖；Server/Restic 固定项真实反映模式，不能假装可修改；取消不写配置。 | 已源码定位焦点缺陷；Safety detached patch 已 apply-check，未应用/编译/验。 |
| U02 配置与连接生命周期 | 配置错误、取消、跳过、关闭、连接失败均无完成标记；停止后有真实子进程状态；只有正常同步确证后显示完成。 | 已有本机 first-use 合成回归入口；统一最终未验。 |
| U03 Review 与可选测试 | Direct/WPS 临时写入、读回、尝试删除前明示副作用；Server/Restic 仅按实有探测操作说明。分别实际验证成功、创建失败、读回失败、清理失败和停止，残留未知明示，绝不称只读、正式同步成功或已清除。 | Review detached patch 与只走到 Review 的测试已 apply-check；未编；实际访问与失败清理待独立合成测试。 |
| U04 选定范围 | 520 条、三态、子级覆盖、分页、陈旧 generation、确认预览和取消；提交范围与预览完全相符，范围缩小不删除既有数据；重新纳入前核真实差异。不使未选路径被访问。 | 已有 Direct selector/UI/CLI 合成测试及历史真实回归；最终跨 provider 统一未验。 |
| U05 暂停、退出、重启 | 区分暂停请求与确认；所有触发方式停止后无新动作；保持 pending；重启按已确认回执恢复，不重传未知提交，不误示已恢复。 | 现 first-use pause / pause-restart 入口；旧合成回归有证，最终未验。 |
| U06 普通双向 | 两根真实合成文件及目录新增、改、移、删，历史不会互相污染；冲突保双方、未知时延期；明确区分可见文件树/受管模式/老单向；范围与重启真实核验。 | 普通 Local 两根 CLI/GUI 有历史实证；其他通用协议完整双向、迁移及历史强化未最终验。 |
| U07 受管模式 | fresh root/独立密钥/错密钥；历史、读取、恢复均精确内容，恢复遇占用不覆盖。未支持 backend/配置明确拒绝，旧普通模式不自动迁移。 | 独立 Local 产品合成回归曾通过；跨协议全链、最终集成未验。 |
| U08 WPS | 本机合成实际协议、scope/身份/版本核验；失败不 commit、保留 Pending 与本地原字节；旧版可恢复；无真正 CAS 的行为不伪装强 CAS。 | 本机标准 mock/历史与原生 GUI 有此前真实回归；真实 WPS 用户服务及强 CAS 未证，禁止用真实用户资料验收。 |
| U09 通用协议能力 | WebDAV 保留目录语义可见，实际 TLS 负例严格拒绝；SFTP 实际广告、fallback、失败保留，不宣称虚假强 CAS；每个协议以实际成熟本机服务的真实能力与已提交内容为准。 | 曾有成熟 loopback 各协议实验；SFTP OpenSSH 主验及六协议完整双向、最终 UI 均未证。 |
| U10 设置保存错误 | zh/en、窄屏、长路径、隐藏类别输入失败后：可见标题、正确类别/字段、焦点与读屏可达；明确未保存，不改验证/保存/CA/rebind，保原配置；以虚构敏感输入核日志及UI无泄漏。 | 仅静态定位错误没有适当焦点/类别；窄屏实际裁切未证。方案未改共享源。 |
| U11 恢复、覆盖、冲突 | 准确显示受影响的目标、已有文件保护、来源版本；撤销/确认不偷换；无证据或无原子能力保两版及待确认，不称恢复成功；本机历史独立字节完整。 | 部分旧合成回归有证；统一极端失败、别名/历史完整性未验。 |
| U12 最终一致性 | 同一正式源码/CLI/GUI SHA，原始 fixture、before/after 实际文件与索引/版本、子进程及原生 UI 状态相互印证；故障、未知、重试、重启不可假清空；禁止删弱断言。 | 计划，尚无最终一次通过证据。 |

已有入口（须先核最终版本真实参数和隔离条件）：`--first-use-local-test`、`--first-use-direct-selection-test`、`--first-use-pause-test`、`--first-use-pause-restart-test`、`tests/windows_direct_selection_product.py`、`tests/windows_direct_selection_providers.py`、`selection_dialog_test.cpp`。其余真实模式以最终产品提供的隔离合成入口验收，不发起真实账户连接。

## Explorer 上传进度补充门（仍未验）

- 原生 hydration：微软明确 Explorer inline 进度显示用于水合下载，`CfReportProviderProgress` 的 total/completed 对应 FETCH_DATA。保持真实下载与正常按需读取，不借其伪装上传。
- `CfReportProviderProgress2` 文档说明 RequestKey 能用于非 hydration 的某个操作，但计数参数仍用 FETCH_DATA 解释，未承诺普通后台上传得到同样逐行进度条；API 成功不等于 Explorer 渲染成功。不得伪造请求/键或注入、挂钩、改系统注册。
- `System.SyncTransferStatus` 是公开状态列属性，待上传、待下载、传输、暂停、错误并非百分比，也没有保证一般 provider 可直接写该系统属性。CFAPI in-sync 仅在真实同步后更新。服务专属附加自定义状态文本/图标可在实际支持的系统上验证；不得替换或掩盖原生失败红×、冲突或下载状态。
- 应用自身进度面板应以实际任务身份、方向、确认字节/总量为准；若只知道发出的字节则明确“已发送/待确认”；未知总量使用不定状态。发送完成但未确认提交显示“正在确认”，不提前变绿。任务栏进度仅代表应用窗口的补充，非 Explorer 列。
- 最终验证：隔离慢上传已确认字节单调且不重复计数；未知总量、暂停/续传、失败、重启、重复回执、并行下载均独立核真实状态；错误仍可见，成功只在实际远端提交/版本校验后出现。如果未取得 Explorer 实际渲染证据，不称“上传进度与下载一样”。

官方依据：[Cloud Files shell integration](https://learn.microsoft.com/en-us/windows/win32/cfApi/build-a-cloud-file-sync-engine)；[CfReportProviderProgress](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/nf-cfapi-cfreportproviderprogress)；[CfReportProviderProgress2](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/nf-cfapi-cfreportproviderprogress2)；[SyncTransferStatus enum](https://learn.microsoft.com/en-us/windows/win32/api/shobjidl_core/ne-shobjidl_core-sync_transfer_status)；[CfSetInSyncState](https://learn.microsoft.com/windows/win32/api/cfapi/nf-cfapi-cfsetinsyncstate)；[Custom item properties](https://learn.microsoft.com/en-us/uwp/api/windows.storage.provider.storageprovideritemproperty)；[Taskbar extensions](https://learn.microsoft.com/en-us/windows/win32/shell/taskbar-extensions)。

UI指导：[WinUI focus navigation](https://learn.microsoft.com/en-us/windows/apps/develop/input/focus-navigation)；[Dialog controls](https://learn.microsoft.com/en-us/windows/apps/develop/ui/controls/dialogs-and-flyouts/dialogs)；[Accessible information](https://learn.microsoft.com/en-us/windows/apps/design/accessibility/basic-accessibility-information)；[InfoBar](https://learn.microsoft.com/en-us/windows/apps/develop/ui/controls/infobar)；[Windows progress UX](https://learn.microsoft.com/en-us/windows/win32/uxguide/progress-bars)（Cancel 仅用于能无副作用回退的操作，否则须如实说明停止及遗留状态）。

## 暂停策略 UI 补充门（2026-12-23 14:05，UTC+08）

- [ ] **待实现、待验。** 只在支持并启用按需文件的工作区显示「暂停同步时的按需文件」及允许／拒绝两档；无按需文件时不显示。保存新偏好须标明「下次连接生效」，当前运行连接不假切换策略或暂停状态。仅在收到与当前连接、工作区及实际策略相符的代理 ACK 后才显示已生效；未确认、旧代理或断线状态明确提示未知或未生效。拒绝时已下载文件应仍能普通只读打开，仅联机文件须及时返回明确错误而不挂起。恢复应用或重连应保留尚未到期的暂停，不得自行恢复后台同步；只有用户明确恢复或到期，并得到实际代理确认后才改为已恢复。只用合成工作区留证；详细数据门沿用两份主清单。
