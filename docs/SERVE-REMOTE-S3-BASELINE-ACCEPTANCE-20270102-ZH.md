# Serve 远端 S3 共享基础：既有 Store/Direct 条件上传验收（2027-01-02）

适用于慢任务 A / OUT-21 复用既有故障模式。**这是 Store/Direct 既有受控回环测试，不是新 Serve → Native S3 单程上传或持久 MPU 权威资格；不能据此标记 OUT-21 完成。**

## 实际运行

- 源码：`f57aa2d6de27c98ebb11988c83569f54e2ecdea6`，独立源码树；Windows x64，锁定依赖、offline、`-j128`，构建自然退出 0，4 分 38 秒。
- 构建：`cargo test --locked --offline -j128 -p cloudsync --test w29_s3_conditional --features webdav-http3 --no-run`。
- 冻结测试 PE：47,175,680 B，SHA256 `F96B46047488257469A8B79DE6617EDC8CD243BE2AB2AAD2DEC8896A14D72864`。
- 仅当有合法新建、ACL 隔离的测试根和假用户 profile 时执行，环境中无真实 AWS、S3 账户或代理凭据；仅在 127.0.0.1 随机端口启动自有 S3。测试本身要求明确 GO、TEMP 与私有根身份一致，HOME/USERPROFILE/APPDATA/LOCALAPPDATA/HOMEDRIVE/HOMEPATH 等严格匹配。不可绕过该门禁。
- 实际通过冻结 PE 执行 `--ignored --exact w29_s3_exact_5mib_boundary_and_complete_error_preserves_bidir_pending --nocapture --test-threads=1`：自然退出 0，实际 1 passed、0 failed，2.97s。
- 日志成功标记：`OWNED_S3_5MIB_BOUNDARY_COMPLETE_200_ERROR_409_PENDING_PRESERVED`。

## 实际协议与持久状态证据

| 场景 | 实际 wire 和持久化验收 |
|---|---|
| 精确 5 MiB | 请求体 5,242,880 B 的单 PUT，未启动 MPU；实际独立读回内容相同。 |
| 5 MiB + 1 字节 | 单个 MPU，实际分段 5,242,880 B + 1 B，part number 1/2、同一 upload ID，Complete 200 恰好一次，实际读回一致。 |
| Complete HTTP 200 内嵌 InternalError | 目标请求两段长度仍精确、Complete 使用 If-Match，错误响应后 Abort 204；实际结果拒绝结算。 |
| Complete HTTP 409 ConditionalRequestConflict | 同样两段及 If-Match，Complete 409 后 Abort 204；实际结果拒绝结算。 |

后两个故障分别使用独立目标与预先提交的旧版本/邻文件。测试实际打开原 owner 关闭后拷出的自有 SQLite 数据库快照检测基线及 journal，并对原 DB/WAL/SHM 存在性和字节摘要做前后验证。观察到原基线不推进、恰好新增一个 PENDING PUSH_UPDATE（精确旧/新 BLAKE3 和长度）、旧 journal 历史不变；本地新文件、远端旧文件和两端邻文件实际内容均保持。此处保留观察证据用的小型 SQLite 副本不是上传 payload 暂存。

## 固定回执（SHA256）

| 证据 | 大小 | SHA256 |
|---|---:|---|
| 构建日志 | — | `773B43088320CFCA8798155BA26E36C5177CC6E6BC134C18BA70DA91B1CBC488` |
| 实际测试日志 | — | `C4DD949BD9E60D0F65F5EE06C8BC0AFB768ADCA73A4FF56D2E365CBA1E614A31` |
| boundary-wire.json（11 个实际事件） | 2,912 B | `FA808C5218D3FF14FEB0F9EC63E8E2EF71592F82BF525ACF35C8C28FF22D6AB2` |
| embedded/sanitized-wire.json（139 个实际事件） | 42,747 B | `BFCA40736466DB50D7756676D790BDFC042BDC4774BEC5F9CEB67E031539A873` |
| conflict/sanitized-wire.json（139 个实际事件） | 42,768 B | `023050B323E7595AC72886C8E15D808E43C544D6CA856EF22BE99E758C7EB40A` |

脱敏 wire 仅记录测试事件、响应状态、条件头及实际请求体长度等，不含真实账户凭据。测试为当时独立源码与冻结产物，不代表随后最新合并树整体通过。

## 对慢任务 A 的使用边界

不再重复这项已执行的 Store/Direct 基线。后续实现须按新 Serve Native transport 实际资格验证相同协议边界，另外完成真实 MPU upload ID、持久 typed part receipt、准确有序 ETag/长度、Armed/positive/unknown state、条件 Complete 和不重复提交；明确保留未知状态，不能把旧 OpenDAL/Direct 结果等价为新 Serve 路径 PASS。本文不读取或写入真实供应商，也不声明新 Serve 的数据缓冲/RSS、无副本或全对象原子资格。
