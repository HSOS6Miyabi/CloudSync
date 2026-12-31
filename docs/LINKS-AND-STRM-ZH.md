# 目录链接、硬链接与 OpenList 兼容 `.strm` 软链接

CloudSync 在公共层 [src/links.rs](../src/links.rs) 与桌面层 [windows/shell_links.h](../windows/shell_links.h) 提供统一的链接语义，默认覆盖全部适用存储驱动以及 `serve` / WinFsp `mount`：

## 1. 两种链接的语义区别

| 类型 | 行为 | 唯一性 | 移动行为 |
| --- | --- | --- | --- |
| **目录链接（NTFS Junction）** | 将外部目录内容**直接加入同步**（递归上传/同步目录内文件） | 同一份物理实体只能存在**一份**目录链接 | 在同步区内移动目录链接等价于**递归移动远端文件夹**（保留对象 ID，不重复上传） |
| **硬链接（Hard Link）** | 将同卷外部普通文件**直接加入同步** | 同一份物理实体只能存在**一份**硬链接 | 同步区内移动/重命名同步远端文件 |
| **软链接（Symbolic Link / `.strm`）** | 在云端保存为一个 **OpenList 兼容的 `.strm` 快捷方式文件**，**不**把目标实体内容当成普通文件上传 | 无数量限制（可指向同一目标创建多份） | 移动软链接仅移动 `.strm` 文件本身 |

## 2. 唯一性校验与 NTFS 扩展属性（`CS.LINK`）

- 创建目录链接或硬链接时，CloudSync 在目标实体上写入 NTFS 扩展属性 **`CS.LINK`**，内容格式：
  `v1|<workspace_id>|<vol_hex>:<file_id_hex>|<rel_path>`
- 对于不支持扩展属性（`STATUS_EAS_NOT_SUPPORTED`）的文件系统，自动回退至 `%LOCALAPPDATA%\CloudSync\linked-entities-v1.json`。
- **O(1) 查重与自愈**：再次尝试为同一实体创建目录链接/硬链接时直接通过扩展属性拦截，并弹出**现代对话框**询问是否**「改为创建软链接」**。若原链接已被删除或替换，自动清理过期标记并允许重新创建。
- **安全边界**：未打标（非 CloudSync 创建）的重解析点和硬链接**仍然严格拒绝**；`.cloudsync-work`、索引、状态、锁和配置文件路径永远禁止放宽。目录链接会校验目标不能是同步根目录或其祖先，防止无限递归。

## 3. OpenList 兼容 `.strm` 格式与 URL 自动处理

CloudSync 生成的 `.strm` 文件**不带 HTTP URL 前缀**，并遵循**非必要不使用绝对路径**原则（统一 `/` 分隔）：

| 优先级 | 场景 | `.strm` 文件名示例 | 文件内容示例 | 说明 |
| --- | --- | --- | --- | --- |
| 1 | 位于链接所在父目录内 | `Video.strm` | `Video` | 优先使用相对路径（即使创建时传入的是绝对路径也会自动相对化） |
| 2 | 位于同步根目录内（跨子目录） | `Video.strm` | `/kuake_open/Video` | **`/` 始终表示当前同步根目录，绝不表示系统根目录** |
| 3 | 跨磁盘 / 位于同步根目录之外（无法相对化） | `Downloads.strm` | `file:///C:/Users/Kenvix/Downloads` | 仅在无法相对化时使用 `file:///` 绝对路径（Linux/POSIX 为 `file:///mnt/data/Video`，UNC 为 `file://server/share/path`） |

**兼容读取规则**：

- **旧版裸盘符绝对路径**：读取时仍向下兼容 `F:/KenvixPrivateData`、`D:\Videos\clip.mp4` 等不带 `file:///` 的写法；新生成的 `.strm` 统一使用 `file:///`。
- **OpenList 生成的 URL 式 `.strm`**：解析任何以 `http://` 或 `https://` 开头的 `.strm`（无论域名是 `localhost` 还是自定义域名/IP/端口）时，自动剥离 `<scheme>://<host[:port]>` 及可选的 `/d/` 或 `/p/` 前缀，并按需执行 UTF-8 URL 解码（例如 `https://pan.example.com:8443/d/kuake_open/Video/%E7%94%B5%E5%BD%B1%2001.mkv?sign=1` → `kuake_open/Video/电影 01.mkv`）。
- 严格校验 `..` 与空段，防止路径穿越。
- **`serve` 与 `mount`**：在目录浏览、`stat`、`read`/Range 流式下载中自动解析指向根目录内的 `.strm`（最多 8 跳，带环路检测）；指向根目录外的绝对路径（如 `file:///C:/...` 或 `file:///mnt/...`）**绝不在服务端文件系统上打开**，仅返回原始 `.strm` 元数据/文本，防止越界读取。

## 4. Windows 开发者模式检测与引导

Windows 普通权限创建原生软链接需要开启「开发者模式」（`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock\AllowDevelopmentWithoutDevLicense = 1`）或持有 `SeCreateSymbolicLinkPrivilege`。

- 通过右键创建软链接时，CloudSync 自动检测上述条件。
- 若未开启，弹出**现代对话框**引导用户开启，提供**「打开开发者设置」**（`ms-settings:developers`）、**「已开启，重试」**与**「取消」**。
- 下载远端 `.strm` 时，若本机允许免特权软链接且目标存在则尽量物化为 OS 软链接，否则安全保留 `.strm` 文件，不中断同步。

## 5. 资源管理器右键菜单

在 `CloudSync >` 子菜单底部新增分隔符与两个新命令：

- **「创建目录链接」**（选中文件夹时）/ **「创建硬链接」**（选中文件时）
- **「创建软链接」**

**作用域行为**：

- **同步区内**：正常显示工作区命令 + 分隔符 + 两个创建链接命令。
- **同步区外**（任意本地盘普通文件或文件夹，排除盘符根目录和 `.cloudsync-work`）：隐藏全部工作区命令及分隔符，**仅显示**这两个创建链接命令。
- 根据选中的是目录还是文件自动弹出对应的原生保存对话框（默认定位到已配置的同步目录并预填名称）。

## 6. 跨驱动支持范围

| 驱动 / 组件 | 已批准目录链接 / 硬链接 | 软链接 `.strm` 投影与解析 | 透明前处理 / `.clsy` 扩展名映射 | 验收状态 |
| --- | --- | --- | --- | --- |
| **共享核心 (`src/links.rs`)** | `CS.LINK` EA + 回退注册表 + 查重/自愈/环路防护 + 与 C++ 一致的 FNV-1a `workspace_id` | 相对优先（父相对 → `/同步根` → 跨卷/根外才用 `file:///`）+ 兼容旧裸盘符与任意域名 `http(s)://` 自动去前缀/URL 解码/原始 `..` 拦截 + 8 跳环路防护 | `src/storage_transforms.rs` + `src/extension_rules.rs`（默认 `.clsy`） | `links::tests`、`storage_transforms`、`extension_rules` 通过 |
| **WPS 365** | 经 `src/model.rs` 公共扫描接入 | 经 `src/model.rs` + `snapshot_local` 物化上传接入 | 动态前处理 + 简写 `.clsy` + 纯扩展名 dotfile | `wps_mock` + 非实盘/实盘 CFAPI 复测通过 |
| **OneDrive** | `src/onedrive/local.rs`（`hold_directory` + `open_approved_hardlink`） | `src/onedrive/local.rs`（`scan_included` + `verify_file` + `stage`） | 动态前处理 + 扩展名映射 | `onedrive` 单测/线缆测试通过（线上账号待办） |
| **Google Drive** | `src/google_drive/sync.rs` + `media.rs`（批准祖先/硬链接） | `src/google_drive/sync.rs` + `media.rs`（`read_local`） | 动态前处理 + 扩展名映射 | `google_drive` 单测/线缆测试通过（线上账号待办） |
| **Direct（单向 / 双向）** | `src/model.rs` + `src/direct_bidirectional.rs`（`ensure_local_parents`） | `src/model.rs` + `src/direct.rs`（`verified_source`）+ `src/direct_bidirectional.rs` | 动态前处理（路径寻址后端 `supports_extension_map = false`） | `direct_bidirectional` 单测全通过（远端实盘待办） |
| **`cloudsync serve`** | `src/serve/backend.rs`（`Store::Local` 放行已批准目录链接） | `src/serve/backend.rs` 投影 + `src/serve/preprocess.rs`（`list`/`stat`/`read`） | 全阶段透明编解码 + V4 manifest 折叠修复 + `extension_rules`（`.clsy`） | `serve::preprocess` 单测 + `serve.cjs` + `serve_stream.cjs` 通过 |
| **WinFsp `mount`（Direct & WPS）** | —（仅挂载后端） | `src/vfs_mount/bridge.rs`、`wps_bridge.rs`（`stat`/`list`/`read`） | Direct 桥接入 `WorkspaceTransforms`（IOCP 临时文件编解码 + 逻辑大小缓存）+ `.clsy`；WPS 桥接入 `.clsy` | `vfs_mount::bridge` 单测通过（实盘挂载与 OneDrive/GDrive 独立挂载桥待办） |
