# 共同前处理器组合验收计划（2027-01-02）

用户要求功能接入后新增独立验收组。此文是待执行计划，不是测试回执；开发人员只提交真实产品入口与 fixture 定义，编译通过后另由 Astra low 实际独立执行，记录实际版本/环境、自然退出、失败、HOLD 和未覆盖项。旧测试、纯策略 oracle 或静态编译不能冒充此次真实组合验收。

## 共同中间层与薄驱动边界

驱动只报告真实 scoped capability，并实现已有基本 API、精确身份/版本、no-clobber/native move/permanent delete、条件提交及独立 readback；不自行决定策略、不另造 SQLite/队列/manifest/history/trash/group、retention 或 GC。实际 owner 资格、策略路由与互斥、4 秒延迟和 3600 秒近期索引、history/recycle group 生命周期、pack member refs/GC、压缩/加密/preview 组合全部由共享中间层决定。新后端只接共同接口，不复制 WPS/OD/GD/Direct 的业务逻辑，也不能以 capability 广告替代真实操作资格。实际每个 driver 的 fixture 还须证明经过同一 common policy/owner/ledger/plan path，任何 provider 私有 fallback 或重复业务实现均为失败。

## 实际前处理器盘点与覆盖口径

当前共同策略源以真实 crates/base/src/processor_policy.rs 的 Effective 为准：content_crypt、name（Plain / StandardBase32 / StandardBase64，文件名编码不是内容加密；不得自动修改用户既有名称配置）、compress（Off / Gzip / Zstd）、pack（Experimental）、self_preview，并加入独立可调 history 与 recycle。大型 Split 是现有存储布局/实际传输能力，作为独立 fixture 维度；不要误把它当成另一个任意开关。按实际 effective/default/path override、真实 driver capabilities 及各自 scope owner 验证。Restic 为另一不可变 family（原生加密/快照等自身语义），不能把普通 CS 组合混入；原生文件历史与原生回收站能力分别观察，禁止根据供应商名字推测。

先在共同纯策略表覆盖名义全笛卡儿组合：compression 3 × content_crypt 2 × name 3 × pack 2 × self_preview 2 × history 2 × recycle 4（native on/off、CS own on/off）= 576；额外 provider-default、native presence present/absent/unknown、actual capability qualified/advertised/unsupported/unknown、history native warning/confirmation、同一路径规则覆盖、可变开关/策略切换、缺密钥、不可变 family mismatch。生成每个 case 的确切合法/support/HOLD/非法预期，**实际不支持的组合不是 PASS**，证明拒绝才算 negative PASS。native/CS 自管只看实际选择与实际 scope，unsupported 默认 CS OFF，native present 默认 native，CS explicit 需实际独立资格；provider 强制 recycle 且无可靠 permanent bypass 的 off 明确限制。旧 origin 独立读/恢复/清理。

| 类别 | 合法实际行为 | 关键 negative |
|---|---|---|
| 普通文件，history OFF/ON，各 recycle route | 4 秒内同路径删除重现按 Replace；历史 ON 旧 current 原生归档；真删除按选择处理 current+其已存在 CS 历史组 | 不凭原始 watcher 删除；独立其它路径继续；未知 arm 不重放；不可证明 native 永久删不降级 |
| CS own recycle + history ON | 实际完整回收后唯一同 ownership/路径且未过期 3600s SQLite 索引命中，整个旧组移回历史，旧 current 新 timestamp，继承逻辑 ID，随后新 current+按 cap 永久清理 | native selected 无第二层；history OFF 无迁回；过期或合法新对象新逻辑 ID；多个/未决/alias/外部变动 HOLD；只轮转 lookup metadata，不动真实 trash |
| CS history only / recycle only / both OFF | history only 覆盖归历史、确切永久删除 current+旧 CS history；recycle only 普通 Replace 不创建历史，真删回收（包括旧 CS history）；关闭不清除现有归档 | 旧历史仍可管理；关闭时没有完整无归档证据不能跳过；当前和旧历史不得双归档 |
| Packed + native selected | 无 history/recycle；同一逻辑成员 unlist/replace，严格 GC；普通文件仍原 native/历史 | 不将 whole pack 或虚拟成员清单送 native bin；不能按成员删整包；仍有邻居/旧引用/未知保留；无安全永久删除不释放物理 |
| Packed + CS own | live/history/trash 成员引用共用 manifest generation，restore/cap/purge 仅修改精确逻辑引用；both active 才有第二层 | 同 pack 混合 live/history/trash；unknown commit 和旧代际强保留；条件提交缺证 HOLD；无邻居破坏、无整包复制 |
| 压缩/加密与名称编码 | 各实际存储布局/旧 codec 可读，历史/recycle 保原 stored representation、必要 crypt key 指向/transform metadata、logical B3 | 禁止旧 payload 解密再复制或重复加密；密钥缺失/错误/不兼容 layout HOLD；保明文名称策略，未知 name mode 不猜 |
| self_preview 组合 | 实际 preview 绑定明确 logical file/version，所需自托管/加密策略独立，不把 Preview Pack 当普通 Data Pack | stale/current mismatch、旧历史或 trash 不意外泄漏 preview；未知不返回他人 preview；普通 pack 与 preview domain 边界保持 |
| Split / 大文件 | exact manifest/part+sidecar 原表示、原生安全组 move 或共同引用事务，至少 512 MiB 实际冷文件 | 任一 part 未确认/缺失、错误 wire/B3、源变化或占用按旧约束 HOLD；不重新组装完整临时 wire/decoded stage |
| Restic | 独立 family 原生 snapshots/repository 语义 | CloudSync history/recycle/pack/codec 被拒绝，不转换已有仓库，不伪装快照普通回收站 |

## 实际端到端 fixture 契约（独立验收席）

1. 每个实际支持 driver 用隔离测试 root/workspace 与合成 fixture。Provider operations 必须有实际 positive/no-clobber stale/source/negative proof，明确 capability 未验证的组合 HOLD。真实 CloudSync 入口（非 planner-only）对上述合法表做全组合 automation，必要时以分类有效等价覆盖减少昂贵 512 MiB 重复，但列出未执行场景和理由；开发 fixture 必须包含所有边界。
2. 普通文件至少一份 512 MiB 冷数据（compressible/incompressible, crypt on/off 及实际不同 codec 功能组合）。捕获原 logical BLAKE3/size、stored wire digest/length、native/provider exact object identity/version、必要 metadata/key binding、最终同 inode/native move 证明。监视实际 open handles/磁盘路径/I/O stage：不允许第二完整源或 wire/decoded/temp copy；单一必要最终接收 stage 与历史原生移动可接受。512 MiB 不是纯内存伪造或 32 MB 小文件替代。
3. 小文件真实 Data Pack：至少三个不同逻辑成员，同 pack 保留一个 live、一个 history、一个 trash 及一个 unknown 保护；更新其中一员、恢复旧版本、降低 cap、history-only purge、whole group purge 与路由切换。逐次记录 manifest revision/actual head proof、pack ID/member ID/offset/len/stored codec/B3、每成员读取全匹配、物理引用 census（live/history/trash/unknown + retained generations）。确认 mixed pack 不删，最后一个引用确切解除且真实可永久删除后才物理 GC；无资格显示 HOLD。逻辑删除数不等于物理 byte reclamation。Native selected 的 packed history/trash 必须真实跳过且不能整包进供应商 bin。
4. 4 秒持久 per-path due fixture：设置短可调/默认4，删除重写于窗口内、后于窗口、另一无关路径、重启、时钟回拨/未知状态。确认实际远端派发前重新观察同旧版本和本地缺失。3600 秒索引只在确切 CS 自管+history on 且真实回收确认创建；调小/调大、过期轮转、重复匹配、原路由切换、native no lookup、history off。观察 SQLite 索引与实际 group proof，不加载整个表/内存 LRU，轮转只删 aux lookup。
5. 逐步注入中断：准备/arm 前、原生 move 已提交但响应未知、member 部分成功、全部 archive 已确认新 current 还未 dispatch、new current 提交响应丢失、GC 永久删除未知。独立重启验证 durable state.db 各阶段/receipt 一致，未决不重新出发/不输出伪装成功、真实已完成仅精确 reconcile；恢复 target 已存在、explicit alternate、旧 origin 切换待操作禁止。关闭/开启保留旧历史和回收记录。
6. 验收报告分开记录纯策略 576 cases、实际本地/远端合成 productive entrypoint、真实 provider scope qualification、真实 UI settings 保存与二次确认；记录每条自然退出、时间、源提交/二进制 SHA、完整实际 case 列表、真实失败及 unknown 未测范围。现有 CI 不取消、不触用户真实数据。更新本文件与 AGENTS.md 索引，只有实际结果才更改验收状态。
