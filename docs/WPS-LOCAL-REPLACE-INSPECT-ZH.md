# WPS 普通文件替换未确认操作：只读检查

新显式命令 cloudsync wps-local-replace-inspect --root <原工作区> --state <原索引> --inspect，默认核验至多 1 GiB 已记录数据，可用 --max-bytes 显式提高预算（上限 1 TiB）。先停止工作区；必须为已经存在、可独占取得当前实例锁的普通本地 NTFS 工作区。仅允许冷索引（数据库存在，WAL/SHM/journal 全部不存在）；检查可只读拒绝仍有辅助日志的崩溃状态，不删除辅助日志、不启动 SQLite 恢复、不应用不完整快照。

结果只报告确定存在的未决记录阶段、源路径、原文件隔离路径、下载暂存路径的状态、当前基线绑定是否一致。记录中的物理 FileID、ACL、大小、摘要、时间戳全部相符才报告 recorded_original 或 recorded_download。同名未知文件仅报告未知身份，不读取内容；保留所有数据，超过读取预算时不进行后续核验。精确已发布且旧文件保留、无暂存路径、基线仍一致时，仅标示 already_published_candidate，没有结算权限，不清理待处理记录。

尚无可写恢复命令：已发布候选仍需证明与普通同步一致的上传版本来源及独立用户确认的基线 CAS；待处理各阶段均不得自动重放、覆盖、删除或清理。返回 keep_workspace_stopped_preserve_all_paths_and_index，可据此联系维护者；不应删除索引、移动或替换任何保留文件。普通同步与旧 SDK 不变，不访问 WPS 账户、网络或新建索引。