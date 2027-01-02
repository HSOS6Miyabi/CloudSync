# WPS 本地替换事务：只读前置门（未启用替换）

此候选仅新增未来保留的版本化表识别和拒绝动作。既有普通 WPS、SDK、上传/下载、偏好设置和旧数据库契约保持不变。没有事务写入者、迁移、自动创建新表、恢复、发布或清理实现。不能将合成事务阶段测试通过视为生产替换已解决。

## 版本化 schema

- 仅识别精确的 wps_local_replace_pending_v1 和 wps_local_replace_receipt_v1 两张表。DDL 在 crates/wps/src/wps/local_replace_guard.rs 固定为 guard-only 锚点，尚不是未来写入者的完整数据契约。
- 两张表及其保留命名空间均无对象时，返回旧有流程；两张精确表均空，也不创建/改变任何数据。
- 半表、其他版本、未知形状、关联额外索引/触发器、临时同名对象、两表任意一条记录，均拒绝业务操作并保留数据。即使看似成功的 receipt，也尚无法由本版本确认。
- 有精确表时，额外拒绝 baseline/meta 的触发器及临时 shadow。无保留表的旧库不因本新增检查承担该额外限制。
- 只读取 SQLite schema 与 EXISTS，不读取事务内容、凭据或文件数据。SQL 错误不被解释为“无待处理事务”。当前 Workspace 锁与既有生命周期准入是前提；不是对无关外部 SQLite 写入者的原子 CAS。

## 当前接点及限制

1. WpsSync::open_staged_inner 原有数据库打开后、任何该处 PRAGMA/schema 写入和 Cloud Filter 连接前进行检查。原有 Workspace 锁、客户端构造、账号认证/续期、空间读取发生在这一数据库打开之前；因此未决事务仍**可能先有原有认证网络及缓存活动**，但本检查阻止随后业务同步、数据库初始化/迁移及 provider 连接。该候选不声称零外部访问。
2. sync_pass 首项检查，早于 baseline pruning、目录扫描、远端快照、事件动作和普通文件传输。原有成功/失败路径不另改。
3. reconcile_pin_states 检查失败不启动新的 WPS pin/水合/去水合动作；普通已排除/暂停语义不改；不能声称能撤回已在飞行的 Cloud Filter 回调或阻止不受 Workspace 锁的外部数据库变更。
4. require_resolved_journals 接点覆盖当前活跃/独立 detach 与由 check_removal_journals 调用的既有 retirement/卸载/恢复流程。失败不自动清理、不转为已完成、不回退旧目录/账号。
5. 当前精确 saved-seed pending 查看使用已固定的原只读快照，不是通用替换恢复入口；并未修改其旧接口。

## 不引入提前 SQLite 访问的原因

既有 WPS 数据库使用 WAL / synchronous FULL。提前新开 READ_ONLY SQLite 连接不保证文件系统无副作用：普通 WAL 处理可能需要 WAL/SHM；immutable=1 虽避免锁与辅助文件，但有 WAL 数据时可能漏读已提交事务。直接用它判断“没有待办”不安全。此候选保留原打开时序，不新开 DB、不为缺失路径创建提前检查库，不改变旧 WAL 恢复错误顺序。

将来若要提前至认证前进行检查，单独资格：
- 仅已被 Workspace 锁精确绑定的普通、无重解析、无多链接、本地数据库路径，稳定父/文件完整 native identity；缺失库保持旧有行为。
- 明确区分无 sidecar 的稳定回滚/已 checkpoint 库和存在 WAL/SHM/journal 的库；不得盲用 immutable 忽略 WAL。持有只读、拒绝写/删除的文件与主体父目录，并验证同一原始文件的路径身份以及前后 sidecar 状态。
- 用新建纯合成库分别验证 WAL 中尚未 checkpoint 的 marker、读-only 打开是否创建侧车、缺失/错误/未知 sidecar、被替换路径、并行锁、旧库无表时原行为与无网络的先期拒绝。未明确通过前不改变真实启动时序。

## 验收边界

合成 tests:
- wps::local_replace_guard::tests::empty_legacy_and_exact_empty_schema_are_read_only
- wps::local_replace_guard::tests::partial_unknown_shadow_trigger_and_nonempty_journals_hold

它们在内存中构造并读取匿名数据库，不需要真实 WPS 登录或本地用户配置；待统一编译实跑。前阶段摘要：持有同父原件与暂存身份、SQL 原始字节原子确认、未知保留名、真实合成 quarantine 后迟到冲突、发布后确认前模拟重开均有已验收的独立 fixture；最终清理是纯资格模型，绝不实际删除。真实进程崩溃/WAL、原始 WPS Baseline、扫描/事件及账号作用域闭环仍需验证。现有 persist(&dest) 路径覆盖风险并未由本 guard 修复。
