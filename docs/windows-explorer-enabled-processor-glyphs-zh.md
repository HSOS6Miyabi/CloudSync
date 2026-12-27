# Explorer 单文件 / 文件夹已启用处理器图标：接入约束

## 第 29 批 A1 更新

主线已有联合发布器。A1 负责恢复 Windows 工作区已记录的属性发布状态。处理器图标表示该对象启用的策略，不能据此推断上传、加密或预览任务已经完成。

- 仅在策略文件验证通过且原生注册资格检查成功后打开队列。首次创建时在索引目录写入 `explorer-joint-queue.owner-v1`，绑定同步根、索引目录、队列和标记文件的物理标识。发布器在 SQLite 连接关闭前一直持有独占标记句柄。
- 重启时仅接受归属匹配、结构正确的回滚日志模式数据库。遇到缺失标记的旧库、文件替换、硬链接、残留日志或不一致回执，保留原文件并停止自动发布。不要手动清空数据库或重建标记。
- 已确认的同一版本不重复写入。未确认的尝试保持待核实。已重开的队列不会仅凭缺行认定某项从未发布。新对象首次发布仍需单独证明其创建来源。
- 写入确认前重查任务版本、文件身份、策略摘要、控制代次和密钥就绪状态。策略变化或文件被替换时，保留未确认状态。

复测命令为 `cargo test --locked --offline -j 96 --lib --features owned-wps-loopback-fixture,resident-preview-worker -- explorer_ joint_ --test-threads=1`。跨进程测试使用真实 Windows 文件和 SQLite，替换了 Shell 写入和图标读回。注册 GUID、实际图标和四视图截图分别由 A2、A3 验收。以下保留历史基线，当前队列行为以上述更新为准。

## A1 真实 Windows 复验未通过

在隔离 NTFS 同步根上用两个进程先后连接。Windows 按 ID 和文件夹查询均能读回同一注册与属性定义 1–6。枚举、按 ID、按文件夹查询均得到空 ProviderId。两次连接的发布资格检查都返回 false，文件和目录自定义状态为空，发布器没有创建队列。因此真实重复发布抑制与第二代回执尚未验证。测试保留正向身份要求。

Windows Explorer 详细信息视图中，首次截图没有状态列，重连后可见系统同步箭头。两张截图均由 explorer.exe 的 CabinetWClass 窗口取得，UIA 找到 vault。系统箭头不能证明自定义图标生效。文件内容和物理标识未变化，退出后注册表、CFAPI、WinRT 均确认该根已移除。

复测环境需设置 CLOUDSYNC_CFAPI_TEST=1、CLOUDSYNC_EXPLORER_TEST=1，并用 CLOUDSYNC_DESKTOP_ICON_EXE 指向包含图标资源的 CloudSyncDesktop.exe。使用独立 NTFS 临时目录。以下命令单独执行真实用例，默认测试不触碰桌面注册。

```powershell
cargo test --locked --features owned-wps-loopback-fixture,resident-preview-worker --test explorer_joint_restart -- --ignored --exact registered_joint_queue_survives_provider_process_restart --nocapture --test-threads=1
```

通过条件包括两个进程连接同一物理根，首次发布目录和文件的 ID 1、3、4、5、6，重连不重复发布，切换排除后两条记录均推进到第 2 代并持有有效回执，最终反注册且保留原始字节。另须重跑 shell_lifetime 的完整真实同步用例。

## 历史基线与显示验收要求

本说明对应 92160c8 源码。用户需要显示当前对象**包含、启用的处理器**，不是声称其内容已成功处理、预览已生成或已上传。真实 Explorer 四种视图验收仍为 0/4；以下不是注册、运行或截图回执。

| 属性 | 语义与图像资源 | 当前执行状态 |
| --- | --- | --- |
| ID1 | 选择范围：排除 231 / 纳入 202 | 已有原生发布路径；须正向验证 provider GUID、精确注册、当前根/文件身份及范围。 |
| ID2 | 经验证的实际不可恢复失败 232 / 冲突 233 | 仅模型。必须使用当前精确对象/版本的类型化业务事实，不能从 Windows 状态位、文案或缺少记录推断。 |
| ID3–6 | 加密（内容或名称）241、压缩 242、打包 243、自托管加密预览 244 | 仅资源及纯有效策略映射；无生产联合发布者。预览需满足现有密钥就绪约束，不等于预览已生成。 |

标准 Windows SyncTransferStatus/TransferProgress 状态列由现有 provider 负责，不得由这些自定义属性代写或清除。PE 资源已有真实核对；资源编号不是 Windows 属性编号，也不证明图标实际可见。

## 生产接入前置

1. 复用 LocalManagedRepository::current_processor_config 与 ProcessorControlReader 认证读取：当前 catalog/immutable record、精确路径授权、sealed activation pointer、canonical policy body、有效策略解析和前后 generation/digest 一致。现有 verified_policy_state 要求记录与 active policy revision 匹配，不能擅自取消该门；配置语义不要求虚构处理成功回执。生产 DurableProcessorActivationOwner/ProcessorControlGrant 与 JointOwner 尚未证实，当前仅测试实现，缺失视为 unknown。
2. 同一独占根发布者必须正向绑定当前 Windows 物理根/对象身份、逻辑 ID、路径、owner epoch、catalog/activation/policy generation 与 digest，持有真实授权和生命周期租约；禁止以全局设置、路径名称、旧记录或未知状态替代。当前原生 ID1 仅接收文件（StorageFile），仓库当前对象读取是 catalog.files；文件夹须独立建立同等鉴权目录身份及作用规则解析，不通过枚举/水合真实子树猜测，不直接复用文件接口。
3. 仅在正式新 schema 与精确当前 provider/根/用户资格成立时允许单一全向量发布：ID1 不退化、ID2 类型化独立、ID3–6 为有效配置。现有仅 ID1 的注册及 scope_definition 必须继续工作，不在旧 root/其他发布者上擅自补定义。GUID_NULL 生命周期兼容不等于属性发布权。
4. 发布前持久化 exact vector+generation+attempt，提交后需同一对象/版本/owner 回执及重新验证。未知、失配、旧路径复用、旧代或不确定 SetAsync 结果一律保持已有属性并 HOLD，不从缺少 DB 行推出未发布。删除某位需独立合格清除契约；不准部分 SetAsync 覆盖其他属性。通知只针对已验证项目，异步 SHChangeNotify 不是视觉确认。

## 验收顺序

- 纯策略：单项、组合、零位、未知、错误/冲突与配置独立；两个同名不同逻辑/物理对象、旧 policy/catalog/owner epoch、路径移用和密钥缺失均拒绝旧状态。已有真实合成配置读取测试通过，不等于生产接入。
- 真实受控所有者：独立合成文件、目录与嵌套不同策略；无需读取正文或水合，核实际属性定义、完整向量、正常状态不被覆盖；旧代/未知/其他所有者和重启不确定负控。先合格注册和生命周期后才能执行。
- 真实显示：唯一新 Explorer 窗口在 Details、大/中/小图标实际视图验证当前对象，只读取实际显示内容，不用 F5；记录更新前后、窗口/对象身份及真实截图。失败保留独立证据；正常脱离后验证字节及本根注册缺席。当前无四视图通过截图。

生产接入及真实显示仍 HOLD；本轮只记录工程边界。
