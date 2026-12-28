# DAV PUT 持久化阶段接线要求（源码候选，尚未接入）

- 锁定 dav-server 0.8.0。保留原有处理器的 URI、If/If-Match/If-None-Match、DAV LOCK 与 Content-Range 语义，只针对本次选定 PUT 的写入 open 使用独立暂存文件。
- `flush` 仅同步暂存；上游在 flush 后才核对完整请求长度，只有实际返回 201/204 才可封存本轮暂存字节。原处理器非成功状态原样保留，不发布。暂存 ETag/Last-Modified 不得作为响应。
- 局部 PUT 保留精确前身内容：独立私有副本、原件物理身份及内容核对，按原处理器 seek/write 更新，保留未修改区间。暂存增长之前检查现有阶段配额和可用空间。失败暂存保持，不按名称重新采用。
- 下一阶段须在已有 `s.writes` 串行域中绑定实际 Index epoch/revision、原文件物理身份、完整暂存 manifest，复用现有上传 Pending/Workspace apply/Index finish 及持久 receipt，而不是单独发明重放流程。只有确认同一个已提交 receipt、当前原路径内容与实际文件元数据才给出成功响应和真实 ETag/Last-Modified；不返回暂存元数据。没有成功 receipt 时不删历史、不自动重试、不自动回滚。
- 未解决的兼容边界：现有 Workspace 发布将候选文件链接成目标文件，最终 ACL/mode 来自候选，不等同于 DAV 原来就地覆盖。替换必须独立验证原有写权限与最终文件 ACL/owner/group/mode 完全保持；新文件须证明与目标父目录原有创建/继承语义一致，不能把 work 私有暂存 ACL 当作目标 ACL。现有普通独立复制可核验旧文件 ACL，但继承不一致时会拒绝；当前不具备对任意合法新建/替换路径完整保留权限语义的证明。本候选不注册、不覆盖现有接口，不能标记 DAV 持久化验收通过。

## 后续精确本地验收矩阵（未执行）

1. 全量 PUT 新建和替换，原 201/204、当前文件 ETag/Last-Modified；独立 GET/HEAD/Index/receipt 一致，历史旧字节可读。
2. Content-Range 修改中间区间、原 EOF 内覆盖和扩展，未修改区间、实际最终长度及完整摘要一致，原来支持的范围响应不退化。
3. 正文短读/超长/取消、写入/flush 失败、配额或空间拒绝；未发布，原命名内容和身份不变，暂存可区分。源级现有两项测试涵盖局部复制与上游 flush 后短读拒绝，尚未编译。
4. If-Match、If-None-Match、DAV 锁 token 正反例，原条件/锁拒绝状态保持；没有未通过检查的写入。
5. 暂存完整但 pending/原件更改/发布/数据库 finish/响应丢失各窗口，旧数据与恢复证据保留；冷重开确认同一已提交 receipt 或明确 HOLD，无重复提交。
6. Windows 既有不同 ACL/owner/group/只读文件、目标父目录继承，新建与替换均与现有权限语义一致；Unix 等价 uid/gid/mode。未证明的权限场景不开启新路径。
7. 不涉及其他 DAV 方法、远端提供方、实际用户文件或 SDK 契约改动；本地自有合成 fixture 即可。
