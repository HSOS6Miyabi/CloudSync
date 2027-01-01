# 客户端局部扫描、共享源读取与 EX 延期（2027-01-01）

## 不变量

- 所有现有使用 `Workspace::inspect_content` 的实际文件内容扫描（包括 clientdb、observer、index 及驱动调用）均使用 `upload_source::StableUploadSource`，与上传共享 SDK 的物理身份、共享读取与 USN 证据。一次实际字节流同时产生 BLAKE3 / Manifest，不生成整文件副本，不为同一摘要再读一次数据。
- 普通路径用普通准入；仅已批准的真实硬链接进入专用作用域，云占位对象只准入已验证本工作区完整 resident 文件。扫描不得因 dirty partial/foreign 占位对象强制整树召回。已有可信不变摘要及 clean placeholder 身份分支不制造额外读取；真正 dirty partial 后续只能由所属驱动明确单文件 hydration 与版本证据流程处理，不可冒称完整 resident。
- 初次现场已见的文件随后打开、读取或复验期间消失/换身份属于 Changed，不等同于删除。未确定物理身份、云驻留或许可的 Unknown 不显示 EX。
- RO、共享 RW、目录打开本身不是锁冲突。只有真实 Win32 32/33 或统一 typed Busy 启用 239 等待钟；释放后可重试，钟清除不能清除其它独立诊断。

## 局部 census 的提交边界

`clientdb::observe_filtered_deferred` 返回按逻辑路径定位的 typed hold；保留旧 `observe_filtered -> Result<()>` 签名供已有客户端使用。与读取无关的错误或不可归属的根错误不降格为局部 hold。旧路径完整观察记录、Manifest 关联与 durable `client_scan_deferred` 同一 SQLite 事务维护。

一次扫描存在 hold 时，不从缺失项推导远端删除、移动起点或目录替换。对同时观察到真实消失的旧端（已遵循工作区路径安全、未被排除、没有同folded健康stage且物理 symlink_metadata NotFound）一并持久HOLD，防止远端并发编辑在被锁rename的旧端重建无关文件。旧已知整树/别名保留，排除 held 自身、祖先、后代及潜在不确定结构。独立健康文件可以继续真实进度。后续 plan / move / settle 也必须读取 hold；不能只过滤扫描回调名单。

锁释放未必生成 watcher 事件。上一轮 hold 强制重新观察全树结构；若 watcher 否认变化，仅强制实际重读上次 hold 精确路径或其后代，正常健康 sibling 复用可信旧摘要。若本轮真实 watcher paths/Full(true)，执行完整强制校验。持久 hold 仅在完整的新观察事务成功后替换。重启后旧 EX 钟清除需要先前 exact hold + 真实属性 readback + 相同物理 identity/size + 共用可读证据；普通健康文件禁止每叶额外 COM。

服务端本地索引发布仍是原有 strict transaction：探测到源异常拒绝整次发布而非生成错误 tombstone，其 revision/tombstone 的独立部分提交不等同于客户端上传规划。唯一例外是未打标的硬链接（`UploadSourceError::Linked`）：文件确实存在且物理身份已知，因此只保留该文件及其移动前名称的旧条目，其余路径正常发布。暂停名单存于 `meta.server_held_files`，与扫描结果同一事务提交，每轮都会重新检查。

## 验收与维护

- Windows fixture: `clientdb::deferred_source_observation_tests::real_windows_shared_read_conflict_is_not_missing_and_healthy_paths_progress`，FULL 与 incremental 两路径真实 Exclusive 句柄；已有旧数据、不可读 rename 新路径、防删除/防move/独立健康计划、真实释放后 Unchanged 重试且共享 RO 不阻断。22:53 r2 实盘统一测试 exe SHA256 18C8EB734A62BB119023216B0AC3432F6D48A9287F7A972ACC014328ABF10797 自然0、1/1（4.66s，内部FULL/Paths两轮）。后续补真实缺失旧rename端 hold 与远端并发编辑、独立健康远端 sibling，r4 实盘统一测试 exe SHA256 8F2522BFAE63FB2C20533C07B36A18FAC65491DBD224BA95872A964DB8F5D957 自然0、1/1（3.27s，两个实际模式均覆盖旧名远端更新被HOLD、健康本地上传与健康远端下载同时进入计划、释放后兼容RO重试）。
- Explorer fixture: `tests/shell_lifetime.rs::explorer_waiting_upload_from_actual_shared_read_conflict`，需明确启用测试隔离真实 CF root，239 property label/readback、实际释放清理及其它冲突诊断保持。实际测试结果单独记入图标验收文档。
- 更改公共契约时同步更新 AGENTS.md 的上传/共享源导航与本文件，不重复扩散每个驱动的同类状态逻辑。
