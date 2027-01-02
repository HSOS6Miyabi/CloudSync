# 目录联结、硬链接与 `.strm` / `.strma` 软链接

CloudSync 在公共层 [crates/base/src/links.rs](../crates/base/src/links.rs) 与桌面层 [windows/shell_links.h](../windows/shell_links.h) 提供统一的链接语义，默认覆盖全部适用存储驱动以及 `serve` / WinFsp `mount`：

## 1. 两种链接的语义区别

| 类型 | 行为 | 唯一性 | 移动行为 |
| --- | --- | --- | --- |
| **目录联结（Directory Junction）** | 将外部目录内容**直接加入同步**（递归上传/同步目录内文件） | 同一份物理实体只能存在**一份**目录联结 | 在同步区内移动目录联结等价于**递归移动远端文件夹**（保留对象 ID，不重复上传） |
| **硬链接（Hard Link）** | 将同卷外部普通文件**直接加入同步** | 同一份物理实体只能存在**一份**硬链接 | 同步区内移动/重命名同步远端文件 |
| **软链接** | 仅同步链接文本，根内用 `.strm`，根外用 `.strma` | 可重复指向同一目标 | 移动后重新判断目标位置与格式 |

## 2. 唯一性校验与 NTFS 扩展属性（`CS.LINK`）

- 创建目录联结或硬链接时，CloudSync 在目标实体上写入 NTFS 扩展属性 **`CS.LINK`**，内容格式：
  `v1|<workspace_id>|<vol_hex>:<file_id_hex>|<rel_path>`
- 对于不支持扩展属性（`STATUS_EAS_NOT_SUPPORTED`）的文件系统，自动回退至 `%LOCALAPPDATA%\CloudSync\linked-entities-v1.json`。
- **O(1) 查重与自愈**：再次尝试为同一实体创建目录联结/硬链接时直接通过扩展属性拦截，并弹出**现代对话框**询问是否**「改为创建软链接」**。若原链接已被删除或替换，自动清理过期标记并允许重新创建。
- **安全边界**：未打标（非 CloudSync 创建）的重解析点和硬链接**仍然严格拒绝**。未打标的硬链接只暂停该文件本身，同一目录的其他文件继续同步：
  - 已同步过的文件保留索引条目、历史和各端副本，不发送删除，也不接受远端覆盖或删除；新文件不发布。
  - 暂停期间文件被移动时，索引保留旧名称，解除后按移动处理并保留对象 ID。
  - 服务端打印 `FILE ON HOLD <路径>` 及原因，客户端事件 `sync_deferred` 的 `held_links` 列出文件，桌面显示文件名和原因。
  - Restic 快照照常保存其他文件；暂停的文件沿用上一快照中的版本，没有旧版本则不写入。运行输出逐个列出文件，快照说明（`description`）标明不完整及文件名。
  - 删除另一个链接后，下一轮检查自动恢复，无需重启或修改文件。
  - 仅新增链接而内容未变时没有待上传内容，客户端不暂停；修改内容后才暂停。
  - 客户端存在暂停文件时，其他删除和移动会等到解除后再同步，见[局部扫描约定](CLIENT-PARTIAL-CENSUS-SOURCE-FENCE-ZH.md)。
- **内部路径**：`.cloudsync-work`、索引、状态、锁和配置文件路径永远禁止放宽。目录联结会校验目标不能是同步根目录或其祖先，防止无限递归。

## 3. 软链接文本格式

以文件后缀区分两种含义。生成时写入一行 UTF-8 文本，末尾附加 LF。根据解析后的目标位置选择格式，创建链接时传入绝对路径也遵循相同规则。

| 目标位置 | 云端文件 | 文本示例 |
| --- | --- | --- |
| 链接父目录下，优先父相对 | `Video.strm` | `电影 01/100%20.mkv` |
| 同步根内的其他位置 | `Video.strm` | `/媒体/电影 01.mkv` |
| 同步根外，Windows | `Video.strma` | `D:\媒体\电影 01.mkv` 或 `\\server\share\电影.mkv` |
| 同步根外，POSIX | `Video.strma` | `/mnt/媒体/电影 01.mkv` |

- **自建 .strm** 只把 `\` 换成 `/`。开头的 `/` 表示同步根。普通路径读写均不做 URL 编解码，中文、空格、`%20`、`%2F`、`#` 和 `?` 保留字面含义。
- **外部 OpenList URL** 仅在检测到 HTTP(S) URL 时，移除来源、查询参数、片段和可选的 `/d/` 或 `/p/` 前缀，对路径执行一次 UTF-8 百分号解码。例如 `https://pan.example/d/电影%2001/%2520.mkv?sign=1` 对应根内的 `电影 01/%20.mkv`。拒绝路径穿越，不向 URL 发起请求。
- **.strma** 只存本机绝对路径。Windows 使用 `\`，POSIX 使用 `/`，不转换分隔符，不做 URL 编解码。它不具备跨主机可移植性，也不承诺 OpenList 兼容。
- **不向后兼容**。旧文件 URI、裸盘符及 UNC 绝对路径不再作为 `.strm` 目标解析，不自动迁移。需从本机软链接重新生成。
- **Serve 与 Mount** 只跟随根内 `.strm`，最多 8 跳并检测环路。`.strma` 始终按文本列出、统计和分段读取，绝不打开其指向的本机目标。

## 4. Windows 开发者模式检测与引导

Windows 普通权限创建原生软链接需要开启「开发者模式」（`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock\AllowDevelopmentWithoutDevLicense = 1`）或持有 `SeCreateSymbolicLinkPrivilege`。

- 通过右键创建软链接时，CloudSync 自动检测上述条件。
- 若未开启，弹出**现代对话框**引导用户开启，提供**「打开开发者设置」**（`ms-settings:developers`）、**「已开启，重试」**与**「取消」**。
- 本地物化辅助函数按后缀解析目标，权限不足、目标不存在或名称被占用时保留文本。同步下载不会自动跟随根外目标。

## 5. 资源管理器右键菜单

在 `CloudSync >` 子菜单底部新增分隔符与两个新命令：

- **「创建目录联结」**（选中文件夹时）/ **「创建硬链接」**（选中文件时）
- **「创建软链接」**

**作用域行为**：

- **同步区内**：正常显示工作区命令 + 分隔符 + 两个创建链接命令。
- **同步区外**（任意本地盘普通文件或文件夹，排除盘符根目录和 `.cloudsync-work`）：隐藏全部工作区命令及分隔符，**仅显示**这两个创建链接命令。
- 根据选中的是目录还是文件自动弹出对应的原生保存对话框（默认定位到已配置的同步目录并预填名称）。

## 6. 跨驱动支持范围

验收状态列保留既有回执，不代表新格式已完成全部实盘验证。原生客户端与服务端也通过共享扫描与分块清单传输链接文本。

| 驱动 / 组件 | 已批准目录联结 / 硬链接 | 软链接 `.strm` / `.strma` 投影与解析 | 透明前处理 / `.clsy` 扩展名映射 | 验收状态 |
| --- | --- | --- | --- | --- |
| **共享核心 (`crates/base/src/links.rs`)** | `CS.LINK` EA + 回退注册表 + 查重/自愈/环路防护 + 与 C++ 一致的 FNV-1a `workspace_id` | 根内纯路径、根外原生绝对路径。只有 HTTP(S) URL 解码一次 | `crates/base/src/storage_transforms.rs` + `crates/base/src/extension_rules.rs`（默认 `.clsy`） | `links::tests`、`storage_transforms`、`extension_rules` 通过 |
| **WPS 365** | 经 `crates/base/src/model.rs` 公共扫描接入 | 经 `crates/base/src/model.rs` + `snapshot_local` 物化上传接入 | 动态前处理 + 简写 `.clsy` + 纯扩展名 dotfile | `wps_mock` + 非实盘/实盘 CFAPI 复测通过 |
| **OneDrive** | `crates/drives/src/onedrive/local.rs`（`hold_directory` + `open_approved_hardlink`） | `crates/drives/src/onedrive/local.rs`（`scan_included` + `verify_file` + `stage`） | 动态前处理 + 扩展名映射 | `onedrive` 单测/线缆测试通过（线上账号待办） |
| **Google Drive** | `crates/drives/src/google_drive/sync.rs` + `media.rs`（批准祖先/硬链接） | `crates/drives/src/google_drive/sync.rs` + `media.rs`（`read_local`） | 动态前处理 + 扩展名映射 | `google_drive` 单测/线缆测试通过（线上账号待办） |
| **Direct（单向 / 双向）** | `crates/base/src/model.rs` + `crates/direct/src/direct_bidirectional.rs`（`ensure_local_parents`） | `crates/base/src/model.rs` + `crates/direct/src/direct.rs`（`verified_source`）+ `crates/direct/src/direct_bidirectional.rs` | 动态前处理（路径寻址后端 `supports_extension_map = false`） | `direct_bidirectional` 单测全通过（远端实盘待办） |
| **`cloudsync serve`** | `crates/serve/src/serve/backend.rs`（`Store::Local` 放行已批准目录联结） | `crates/serve/src/serve/backend.rs` 投影 + `crates/serve/src/serve/preprocess.rs`（`list`/`stat`/`read`） | 全阶段透明编解码 + V4 manifest 折叠修复 + `extension_rules`（`.clsy`） | `serve::preprocess` 单测 + `serve.cjs` + `serve_stream.cjs` 通过 |
| **WinFsp `mount`（Direct & WPS）** | —（仅挂载后端） | `crates/serve/src/vfs_mount/bridge.rs`、`wps_bridge.rs`（`stat`/`list`/`read`） | Direct 桥接入 `WorkspaceTransforms`（IOCP 临时文件编解码 + 逻辑大小缓存）+ `.clsy`；WPS 桥接入 `.clsy` | `vfs_mount::bridge` 单测通过（实盘挂载与 OneDrive/GDrive 独立挂载桥待办） |
