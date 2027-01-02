# Packing 隔离探针的凭据资格边界

状态：**生产 HOLD**。只读设计与自有 loopback 验收定义不是实际供应商凭据资格。未调用 STS、未读取或保存真实凭据、未修改或创建账户/IAM 角色/Access Grants、未操作真实远程对象。

## 当前源码实际边界

- 当前锁定 OpenDAL / opendal-service-s3 0.59.5、reqsign-aws-v4 3.5.0（见 Cargo.lock）。
- `windows/storage_settings.h` 的 S3 配置支持普通访问密钥、可选 session token、assume-role ARN；`crates/store/src/remote_store.rs::open_store` 将普通 options 与已配置 credential reference 解析为 OpenDAL S3 Operator。它不携带经过可信签发且已验证的隔离前缀凭据收据。不要为了资格再解析或读取秘密；只读诊断仅观察配置**键名是否存在**，不读取其值，不从主机名猜 AWS 能力。
- 锁定的 `opendal-service-s3-0.59.5/src/config.rs` 具有 role_arn、session token、role session name、external ID、duration、tags；`backend.rs` 的 AssumeRoleCredentialProvider 传这些普通角色设置，但没有传入精确随机探针前缀的 inline session Policy/PolicyArns 或返回经验证的 effective-scope receipt。底层 reqsign 3.5.0 的 AssumeRoleGrant 确有 policy API；它没有接到 CloudSync 此产品入口，不能据此宣称产品已支持。Native 快速路径 `crates/serve/src/serve/native.rs::Native::open` 对 advanced role 等选项直接退回现有路径，静态 credential/session token 本身也不证明权限范围。
- `crates/direct/src/direct_s3_active_grant.rs::literal_fixture_config` 仅准许明确的 127.0.0.1、合成访问密钥、固定受控 fixture；禁止把该 grant 移用于真实账户。旧 `open_prequalified` 也不能凭任意 repository ID 取得真实隔离所有者授权。P6 已有强 ETag、条件创建/更新/拒绝、206 readback 证明只证协议行为，不证凭据有效权限。
- 当前实际 owner 只读 readiness / namespace consent 可保留明确 literal namespace、当前 owner/head、操作、期限、一次性确认及 marker plan；缺真实隔离凭据即 HOLD，**不 arm 生产 SQLite phase1，不写 marker，不开放任何 restore/purge 能力**。

## AWS 官方能力及拒绝边界

仅对真正 AWS 且未来经显式配置、授权、实际资格的 driver 才考虑以下路径；不能套用到通用 S3 兼容供应商，更不能靠试探真实账户其它对象或越界 key 来验证。

1. AWS STS AssumeRole 可带 session policy 限制角色会话权限，但 AWS IAM 的同账户资源策略可以直接对 role-session principal 授权，session policy 的隐式拒绝不一定约束这类直接授权。仅有 Allow-only 前缀策略、普通 role ARN、临时 token、短 expiry、客户端 path guard，均不构成已证明的 provider-enforced boundary。必须由实际受信签发流程证明完整有效限权边界；需要显式拒绝的范围/操作不得缺失，禁止在真实账户主动尝试越界。
2. STS GetCallerIdentity 只返回实际调用者身份信息，不返回有效权限证明；即使调用被显式拒绝也能返回该身份信息。不可用它代替 scope receipt。
3. AWS S3 Access Grants 的 GetDataAccess 在已有受权 grant 下，显式 Minimal 可把返回的临时凭据缩小到实际 target；Default 可能比请求范围大。它是仅 AWS 的未来选项，不是当前 OpenDAL/CloudSync 的已接能力。reqsign 3.5.0 有 S3AccessGrantsGrant / S3AccessGrantsGranter（typed Minimal），但当前产品没有该输入/已注册 grant 选择/受信签发 owner 绑定，且此 granter 返回 Credential（不是包含全部 MatchedGrantTarget / Grantee / 受信签发证据的产品 receipt）。不得把临时 Credential 单独提升为授权。
4. Access Grants READWRITE 划定数据访问级别，并不自动证明本项目所需的全部操作限制、条件 PUT/版本删除（或永久删除）能力。未来逐项以实际语义和正证限定，不使用大范围列表或越界探测。不自动创建/注册 grant、角色、账户，不自动执行 STS，不另存用户秘密。

官方依据：
- [AWS STS AssumeRole](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html)
- [AWS IAM 权限边界及直接会话主体授权](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)
- [AWS IAM 策略评估逻辑](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html)
- [AWS STS GetCallerIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html)
- [Amazon S3 GetDataAccess](https://docs.aws.amazon.com/AmazonS3/latest/API/API_control_GetDataAccess.html)
- [Amazon S3 Access Grants 缩小目标范围](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-grants-credentials.html)
- [Amazon S3 Access Grants 各访问级别的动作](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-grants-get-data.html)

## 未来最小准入契约

共同中间层保持 owner / operation / current authenticated live Head / 随机独立 probe repository / consent subject / state.db intent 的绑定；薄 driver 只提供真实 provider 原语与正证。拟增加真实 provider-isolated grant 时必须独立绑定：明确支持的供应商、经过认证的实际 endpoint/账户区域、已授权 role/grant 身份及实际范围、确切 bucket 和独立随机 object-prefix（无 sibling / live / user key 权限）、允许动作及有效边界、实际受信签发 receipt 和 expiry、此次 dispatch 实际使用的同一个 scoped credential。凭据仅在必须期间使用，不记录在 SQLite/日志/IPC，不用 UI 输入的 scope 字符串生成凭证，不凭 root/path/HTTP success 认定隔离。

实际 positive grant 尚不存在，因此没有可授权的 production constructor。只有未来服务端真实提供的 scope proof 与上述绑定全部一致，才允许同一现有 probe ledger 先 durable arm、精确 If-None-Match:* marker create、独立 exact conditional readback（owner/repo/current generation/nonce/bytes/BLAKE3/strong ETag），然后在隔离且明确自有的范围继续实际 operation-specific 验收：restore 必须有当前成员有界 range + 独立唯一 native final-stage readback；purge 仅元数据、零 payload copy / physical pack delete。未知结果保留 pending，不自动重复/删除；仅有 exact 已认证 owned receipt 的对象才可进入明确清理。任何资格未证明则相应功能继续 HOLD。

现有 owned loopback 只测原语和状态失败/成功隔离，不是用户真实供应商成功验收。正式运行、结果和源码快照须分开记录。保持 Windows-first：该检查只在用户显式资格动作中，不添加普通同步扫描、锁、额外网络请求、复制或运行时抽象。
