
# Managed Local（独立受管仓库）

这一模式与普通 Local / Direct 文件树完全分离。只用于用户明确创建的新空工作目录和新受管仓库，不自动迁移既有 profile/数据。当前入口为手动 CLI，不是自动双向同步守护进程、CFAPI 按需文件或 Explorer 扩展。

## 支持范围

- Windows 当前用户拥有的本地固定 NTFS 卷，要求持久 ACL 与硬链接能力。
- 受管仓库和状态目录必须新建、互不嵌套；新仓库和状态目录使用受保护的 DACL，仅当前用户、SYSTEM 和管理员有访问权。工作目录已存在且初次必须为空，状态与工作目录在同一卷。
- 共享 master 必须由受管进程安全提供。桌面端应从当前 profile 的 DPAPI 保护存储解密，只为该子进程注入 `CLOUDSYNC_MANAGED_MASTER`，普通模式、诊断、能力查询及其他子进程都不继承。不要在参数、配置 JSON、日志或命令行中传递 master；不要把设备 DPAPI blob 当跨机凭据。另一个授权空 workspace 需输入相同共享 master；当前本地 NTFS 模式不代表跨机器网络存储已接通。
- 初始化公开的 repository ID 和 KDF salt 不是密码。配置不存 master。首次发布的空 catalog 即经过认证，因此空仓库也能验证错误 master。
- 内容压缩 raw/gzip/zstd 可选，默认 raw；`--content-crypt` 可选。Catalog/版本元数据始终认证加密；受管存储对象名是 opaque ID，不是普通可见的 rclone/OpenList 文件树。当前内容上限 1 GiB。
- 暂不支持 SMB/网络盘、未经验证供应商、现有文件树的自动迁移、自动双向连接、远端自动删除旧物理对象或正式 Shell 预览入口。

## 独立操作

下面使用占位路径；state 和 repository 在 init 时尚不存在，workspace 已存在且为空。由已授权的受管进程提供 master，不在命令中包含凭据。

```
cloudsync managed-local --state <state> init --workspace <workspace> --repository <repository> --compression zstd --content-crypt
cloudsync managed-local --state <state> list
cloudsync managed-local --state <state> put --path docs/example.txt --expected <generation>
cloudsync managed-local --state <state> get --path docs/example.txt
cloudsync managed-local --state <state> make-directory --path empty --expected <generation>
cloudsync managed-local --state <state> rename --from docs --to renamed --expected <generation>
cloudsync managed-local --state <state> delete --path renamed --expected <generation>
cloudsync managed-local --state <state> history --generation <generation> --id <logical-id> --output recovered/old.txt
cloudsync managed-local --state <state> proposal --id <proposal-id> --output recovered/conflict.txt
```

另一个空 workspace 和新 state 可使用 attach 连接同一个授权私有仓库：

```
cloudsync managed-local --state <new-state> attach --workspace <new-empty-workspace> --repository <existing-managed-repository>
```

list 返回当前认证 generation、稳定 ID、路径、大小和摘要。put/rename/delete/make-directory 显式使用预期 generation；竞争上传的内容保存在独立不可变候选，响应 `conflict_retained` 时可用 proposal 恢复。历史重放可能返回原提交 generation；当前视图请重新 list，不能据旧响应复活墓碑。

get/history/proposal 将验证后的完整数据材料化；目标存在且内容不同则拒绝，不覆盖本地改动。rename/delete/make-directory 是受管仓库命名空间操作，不会隐式重命名或删除本地工作目录。删除提交逻辑墓碑，旧版本和竞争内容保持可读；没有启用物理 GC。

## 显式一次同步

`cloudsync managed-local --state <state> sync-once` 仅针对已经明确初始化或附加的受管 Local profile，主动执行一次保守同步。它不安装后台同步进程、CFAPI 或定时任务，不自动转换普通 Direct 或旧配置。

同步状态使用工作区私有隐藏的 `.cloudsync-managed-state`（保留名称，不上传），通过独占本地锁、SQLite 基线和持久 outbox 恢复中断。已认证的候选内容可恢复提交，不重新上传随机密文；本地更新先保留历史，再验证新内容。两端同时改动保留两份并报告冲突。已见文件或目录的删除、改名和不明确身份默认报告 deferred，不自动传播，不复活旧路径；不影响无冲突的独立路径。根据报告人工处理冲突或显式执行既有受管仓库操作。

`transport-capabilities` 提供三个独立字段：`managed_local_manual`、`managed_local_sync_once`、`managed_local_continuous_auto`。未知或未支持时界面应保守禁用，并且手动模式或一次同步能力不等于持续同步。此模式依旧仅限已验证的本地 NTFS，不表示任意云服务已经接通。
### Windows 文件权限与恢复

普通继承 DACL 的本地文件更新要求新暂存文件从同一父目录继承的 owner、group 和完整 DACL 与旧文件完全一致；特殊显式 ACL、非当前用户拥有、其他进程持有写入/删除冲突、硬链接或无法验证的对象均延期处理，不修改现有权限。不会请求额外权限读取 SACL。旧内容在私有索引历史区保存独立且校验完成的副本；同父目录只在持久事务期间出现不可同步的保留暂存名 `.cloudsync-managed-stage-<opaque>.tmp` 与 `.cloudsync-managed-quarantine-<opaque>.tmp`。暂存与原件采用相同已核权限，无覆盖移动，重启按本地事务证据恢复；冲突不删除任何不明文件。处理完成后清理精确匹配的事务对象，不执行目录级删除。

首次上传 outbox 会保存物理 FileID。如果已认证候选完成但本地文件在收到回执前改名或移动，会记录已提交历史的稳定身份并延期处理新路径，而不是自动重复上传；仍支持无冲突的独立文件。受管 mode 持续后台同步仍未启用。
### 私有历史的链接与重解析边界

私有文件和普通继承 DACL 文件的替换统一走持久同父事务：原件必须是普通、当前用户名下、单链接的真实 NTFS 文件，锁定期间核验最终路径、稳定 FileID、大小、BLAKE3 和权限指纹；受保护 DACL 的私有新文件用原安全描述符创建全新的空候选，未保护 DACL 的私有或普通新文件使用同父继承，均须在写入前与原 owner/group/DACL 精确相等。不会修改旧文件权限。旧历史不是原文件的移动别名，而是在私有历史目录内独立复制、同步并核验的单链接文件。历史目录与打开句柄都经过边界校验，恢复时不跟随符号链接或任何重解析点；已存在硬链接别名、重解析、身份变化、内容损坏或目标冲突均保守保留并报告，不静默覆盖、转移或修复不明历史。

旧版持久事务读取仍兼容，但其历史文件如果不能证明单链接私有、路径正确和原有记录认证字节一致，则不自动恢复。解除冲突后，恢复的是具有原记录可核验字节及原归档 DACL 的独立本地副本，原历史保持不变。
