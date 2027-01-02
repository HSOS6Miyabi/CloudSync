# DAV PUT 持久化阶段接线与验收记录

## 架构与实现边界

- 锁定 `dav-server 0.8.0`，模块 `crates/server/src/server_dav_put_stage.rs` 已作为 `server::dav_put_stage` 正式注册编译，并在 `crates/server/src/server.rs` 的 `/dav` `PUT` 链路接入（目录目标仍沿用原处理器拒绝语义，其他 DAV 方法与既有 UI / 公开 API 不变）。
- 完整保留既有处理器对 URI、`If` / `If-Match` / `If-None-Match`、DAV `LOCK`（`MemLs`）、`Content-Range` 与声明长度（`Content-Length` / `X-Expected-Entity-Length`）的校验语义；只针对本次选定 `PUT` 写入 `open` 路由到私有暂存文件（`upload-<id>`）。
- 严格区分 `flush` 与发布：`DavStagedFile::flush` 仅同步私有暂存，绝不提前发布；仅在 `dav-server` 完成完整请求体长度校验并返回 `201 Created` / `204 No Content` 后才封存暂存并进入提交。任何中断、短读、断连、条件/锁冲突或配额拒绝均保持原命名文件内容、物理身份、ACL 与历史不变，失败暂存留存且不可被后续上传采纳。
- 在既有 `s.writes` 串行域内绑定当前 `Index` epoch/revision、原文件物理身份（`file_key` / `modified` / 摘要）与完整暂存 `Manifest`，构造 `publish-<id>` 候选并复用既有 `Pending`、`Workspace::apply` / `apply_fresh_server_upload`、`Index::finish` 与持久化 `receipts` 表完成原子提交与独立私有历史归档；仅在确认同一已提交 `receipt`、索引条目及实际落盘文件后，才从实盘句柄派生并返回真实 `ETag` 与 `Last-Modified`（绝不返回暂存元数据）。
- Windows 权限与继承边界：
  - 私有暂存 `upload-<id>` 始终以受保护私有 DACL（当前用户 / `SYSTEM` / `Administrators`）创建，不依赖工作区根目录 ACL；
  - 替换既有文件前校验真实写权限（含 `READONLY` 与 DACL），并通过 `GetSecurityInfo` + `SetKernelObjectSecurity`（保留 `SE_DACL_PROTECTED` / `SE_DACL_AUTO_INHERITED`）精确复制原文件 `Owner + Group + DACL`，回读 SDDL 逐字比对一致后才写入；
  - 新建文件通过目标父目录 `AccessCheck(FILE_ADD_FILE)` 与 `CreatePrivateObjectSecurityEx(..., SEF_DACL_AUTO_INHERIT)` 按目标父目录真实继承语义构造候选安全描述符（对齐父目录 `SE_DACL_AUTO_INHERITED` 标志），逐字比对后才发布，绝不将 `.cloudsync-work` 私有暂存 ACL 泄露给新建目标；
  - 无法完整保留权限/属主的场景 fail-closed 拒绝，不静默降级。Unix 侧保留既有 `uid/gid/mode` 核验与新建 `0o600` 兼容。

## 本地实测验收矩阵（Windows x64，已执行通过）

1. **全量 PUT 新建/替换/同内容/空文件与冷重开**（`tests/dav_put_stage_durability.rs::live_http_dav_put_create_replace_headers_history_and_receipt_reopen`）：真实 `127.0.0.1` HTTP 监听，校验 `201`/`204`、真实 `ETag`/`Last-Modified` 与独立 `HEAD`/`GET` 一致、历史旧版本 `/v1/history/file` 可读、`receipts` 持久化、staging 清零及冷重开一致。
2. **`Content-Range` 中间修改、尾段覆盖、超 EOF 扩展与非法范围拒绝**（`live_http_dav_put_content_range_middle_eof_and_invalid_ranges`）：未修改区间、最终长度/哈希、实时响应头、索引与回执一致；非法 `Content-Range`（`400` / `416`）不污染既有文件与历史。
3. **截断断连与配额拒绝不提前发布**（`live_http_dav_put_truncated_disconnect_and_quota_never_publish` + 单元 `dav_put_detached_partial_and_rejected_complete_preserve_live_bytes`）：原始 TCP 发送声明长度 32 仅写 10 字节后断连，以及超出 `workspace_bytes` / `staging_bytes`（`507`），原文件字节/身份/时间戳/历史零变更，未发布且保留失败暂存。
4. **`If-Match`、`If-None-Match` 与 DAV `LOCK` token 正反例**（`live_http_dav_put_if_match_if_none_match_and_lock_tokens` + 单元 `dav_put_original_handler_conditions_and_body_completion_stay_unpublished`）：`412`/`423` 拒绝状态保持、无未授权写入，持有正确 ETag / 锁 token 的请求正常提交并更新实时头。
5. **崩溃恢复与预发布 HOLD 窗口**（`dav_put_pending_crash_recovery_and_preapply_hold_preserve_integrity`）：覆盖 `prepare` + `apply` 后未 `finish` 崩溃冷重开自动补齐唯一持久化 `receipt` 与历史、二次冷重开幂等无重复提交，以及预发布阶段损坏候选触发 HOLD 保留原文件且不发回执。
6. **Windows 真实 ACL 保留、目标父目录继承与只读拒绝**（`live_http_dav_put_windows_acl_preservation_parent_inheritance_and_readonly_refusal` + 单元 `dav_publish_candidate_preserves_custom_replace_acl_and_parent_inheritance`）：自定义继承子目录新建文件与原生文件 SDDL 逐字一致（与 `.cloudsync-work` 不同）；受保护自定义显式 ACL 文件经全量 PUT 与 `Content-Range` PUT 替换后 SDDL 逐字不变；只读文件返回 `403` 且无变更。
7. **既有回归**：`server::`（40/40）、`webdav` lib（23/23）、`managed_local_security`（6/6）、`storage`（21/21）、`direct_webdav`（3/3）、`webdav_large_stage`（1/1）、`sync` DAV/WebDAV（3/3）全部通过，0 新增编译告警。
