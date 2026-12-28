# Windows GUI：OneDrive 风格 Shell 集成、Cloud drive 与存储容量

本文说明 CloudSync Windows 桌面端（`windows/main.cpp`、`CloudSyncShell.dll`、安装器）中的
OneDrive 风格集成。WinFsp 挂载核心与 CLI 契约见 [winfsp-mount.md](winfsp-mount.md)（由挂载核心维护）。

## 1. Cloud drive（虚拟磁盘）GUI

位置：**设置 → 同步与备份 → Cloud drive**；托盘右键菜单提供“打开云盘 / 卸载 Cloud drive /
挂载或卸载 Cloud drive…”。挂载核心需要通过 `cloudsync.exe` 与同目录的
`cloudsync-mount-helper.exe` 提供（安装器已随包分发；二维码/释放构建还附带可选的
`nwafu-captcha.exe`）。

- **挂载源自动跟随当前同步模式**（只读当前配置，不复制凭据）：
  - CloudSync server / Restic：`local:<CloudSync 文件夹>`（Restic 仓库不是文件树，挂载其本地同步文件夹）；
  - Direct storage：`--storage <config.json>`（核心通过本地回环桥接远端文件树）；
  - WPS 365：`--storage <wps.json> --root <本地同步文件夹> [--state <索引>]`（本地 WPS 工作区模式）。
  - 源缺失或不合法时，挂载按钮禁用并在“挂载源”行说明原因（如尚未配置、文件夹不存在）。
- **挂载点**：默认为下一个空闲盘符（从 `Z:` 向下寻找），推荐网络驱动器；也可输入一个**尚不存在**的文件夹路径
  （WinFsp 本地联接；网络模式只适用于盘符，文件夹挂载会自动使用 `--network-mode=false`，且目录必须尚不存在）。
  “下一个可用盘符”和“浏览…”按钮用于修改盘符；浏览选择的是已存在目录，用于缓存目录或源文件夹。盘符已占用、
  已有 CloudSync 盘或文件夹已存在时会给出明确错误。
- **网络驱动器默认开启**（盘符挂载使用 `--network-mode=true`，WinFsp 网络盘，资源管理器“此电脑”下显示为网络位置）；
  可在高级选项改为本地磁盘（`--network-mode=false`）。
- **缓存与高级选项**（简单可选）：缓存模式默认 `Auto — tuned per backend`（`--vfs-cache-mode auto`），
  可选 `off/minimal/writes/full`；缓存上限默认自动（留空或 `Auto`，由后端决定，如远端 10Gi），
  手动值如 `20G`、`500M`；缓存目录默认自动（`%LOCALAPPDATA%\CloudSync\mount-cache`）；
  只读挂载（`--read-only`）。设置随“应用”保存到当前工作区配置（`MountPoint`、`MountCacheMode`、
  `MountCacheSize`、`MountCacheDir`、`MountReadOnly`、`MountNetwork`）。
- **生命周期**：挂载调用 `cloudsync mount --background --json ...`（GUI 在后台线程等待其就绪或失败，
  不阻塞 UI）；卸载调用 `cloudsync unmount <mountpoint> --json`。界面 5 秒轮询
  `cloudsync mount-status --json`，展示生效状态：盘符、网络驱动器/本地磁盘、缓存模式/上限、只读、
  后端；解析失败或核心不支持时显示“云盘状态不可用”并给出原因。`stale` 条目不会当作已挂载。
  卸载对象：输入框中已挂载的盘符优先，否则第一个已挂载的 CloudSync 盘。
- 挂载不会启动/停止同步代理，也不修改同步配置；需要已配置的存储/文件夹。错误会显示在设置底部状态栏，
  并保持可重试。

核心 CLI 契约（由挂载核心锁定）：

```text
cloudsync mount --background --json --storage <config> [--root <dir>] [--state <dir>] <mountpoint>
cloudsync mount --background --json local:<dir> <mountpoint>       # 本地同步文件夹
cloudsync mount-status --json
cloudsync unmount <mountpoint> --json
cloudsync storage-usage --storage <config> [--root <dir>] [--state <dir>] --json
cloudsync storage-usage --root <dir> [--state <dir>] --json          # 无 storage 配置时
```

`mount-status` 状态文件：`%LOCALAPPDATA%\CloudSync\mounts\state.json`（可用
`CLOUDSYNC_MOUNT_STATE_DIR` 覆盖），Shell 扩展与托盘用它做轻量状态判断。

## 2. OneDrive 风格资源管理器集成

`CloudSyncShell.dll`（`IExplorerCommand`，CLSID 前缀 `c41ee697-c171-4b53-bc66-d48830897a4*`）将全部资源管理器右键动作收纳到单一顶层二级菜单 **`CloudSync >`**（根容器 CLSID `...40`，`ECF_HASSUBCOMMANDS` + `EnumSubCommands`）下，避免在顶层经典/现代菜单平铺多条动词，并对非 CloudSync 目录执行零磁盘/零卷查询同步快速隐藏：

> Explorer 默认云端缩略图（WPS FOD 云独占 JPG/PDF/Office 等无需下载即显示 WPS 云缩略图）由
> `CloudSyncThumbnail.dll`（`IThumbnailProvider`）提供，注册与回退细节见
> [windows-cloud-thumbnails.md](windows-cloud-thumbnails.md)。

| 菜单层级 / Verb | CLSID 尾号 | 显示条件 | 动作 |
| --- | --- | --- | --- |
| **CloudSync**（顶层二级菜单容器） | `...40` | 选中单个文件系统对象且位于 CloudSync 工作区根/其下或活动挂载点内；非 CloudSync 本地路径在快速查询阶段直接内存判定 `ECS_HIDDEN`（不触发 `E_PENDING` 后台线程与子命令枚举） | 展开二级子菜单（图标 `CloudSyncDesktop.exe,-101`） |
| File version history / 文件版本历史 | `...43` | 二级菜单项：Restic/WPS 工作区内的文件 | `--profile <p> --shell-history <path>` |
| Exclude from synchronization / 排除同步 | `...41` | 二级菜单项：工作区内的文件或子文件夹 | `--profile <p> --shell-exclude <path>` |
| Remove manual sync exclusion / 移除手工同步排除 | `...42` | 二级菜单项：工作区内的文件或子文件夹 | `--profile <p> --shell-include <path>` |
| Mount as CloudSync drive / 挂载为 CloudSync 驱动器 | `...44` | 二级菜单项：选中项位于 CloudSync 工作区根/其下，且不在已挂载云盘内 | `CloudSyncDesktop.exe --profile <p> --shell-mount <path>`，桌面端打开设置 → 同步页并挂载到下一空闲盘符 |
| Unmount CloudSync drive / 卸载 CloudSync 驱动器 | `...45` | 二级菜单项：选中项在当前活动 CloudSync 挂载点内（盘符或文件夹），或回退检测到卷标为 `CloudSync` 的网络盘 | `--shell-unmount <mountpoint>`，直接调用核心 `unmount`（不要求 UI 已打开） |
| Pin CloudSync to Quick Access / 将 CloudSync 固定到快速访问 | `...47` | 二级菜单项：工作区或已挂载云盘内的文件夹/盘符根 | `--shell-pin <path>`，调用 Shell `pintohome` 固定到快速访问（导航窗格） |
| Open CloudSync / 打开 CloudSync | `...46` | 二级菜单项：工作区内或已挂载云盘内 | `--profile <p> --shell-open`，已运行时通过 `WM_COPYDATA` 打开设置同步页 |

- 全部 7 个子命令的原有可见性语义与独立 CLSID（`...41`–`...47`）保持兼容。
- 已挂载的 Cloud drive 会作为网络驱动器出现在资源管理器导航窗格“此电脑”下；工作区的
  Files On-Demand（`StorageProviderSyncRootManager` 同步根，见 `native/shell.cpp`）仍按原机制出现在导航窗格。
  `Pin CloudSync to Quick Access` 可把工作区/已挂载驱动器固定到快速访问，接近 OneDrive 的导航入口。
- `register-shell-machine.ps1`、`register-shell.ps1` 与 MSIX 清单（`build-shell-package.ps1` / `AppxManifest-template.xml`）仅在 `*`/`Directory`/`Drive` 下注册单一顶层 `CloudSync`（`...40`）二级菜单入口，并在升级或重注册时自动清理历史平铺的 `CloudSync.<Verb>` 顶层键；`-Remove` 清理全部条目。
- 子菜单标题按系统 UI 语言自适应 `zh-CN` / `en-US`；非 CloudSync 目录借助 `RegNotifyChangeKeyValue` 驱动的进程内工作区快照缓存、`mounts/state.json` 元数据时间戳缓存及 `GetDriveTypeW == DRIVE_REMOTE` 前置守卫，彻底消除常规目录右键时的多配置注册表全表扫描与本地卷 `GetVolumeInformationW` 开销。

### 安全/健壮性

- Shell DLL 只做状态判定与启动桌面端，不读取凭据、不执行挂载；状态文件解析限制 1 MiB，按 `mounts` 段读取，
  忽略 `stale`；路径匹配大小写不敏感并做目录边界判断（`C:\Data\Cloud` 不匹配 `C:\Data\Cloud2`）。
- 无状态文件时，卸载仅回退到卷标 `CloudSync` 且 `DriveType=DRIVE_REMOTE` 的驱动器。
- 菜单动作沿用现有工作区 `ShellRoot`/`RegisteredRoot` 校验；工作区外不显示。

## 3. OneDrive 风格存储容量

位置：**设置 → 账户 → Storage** 顶部卡片，以及 **同步面板**状态区下方的紧凑卡片（二者状态同源、同步刷新）。

- 数据来自 `cloudsync storage-usage --json`，绝不伪造：本地/同步文件夹显示所在卷的 `used/total/free/percent`
  （`backend=local, source=local-volume`）；WPS 等提供配额的后端使用 provider quota；S3 等不报告配额时
  `state=unknown`，显示“存储用量不可用”+工作区用量（若有），**不画进度条**；失败时显示红色错误与重试提示。
- `state=ok` 且有总量/已用：进度条 + “12.5 GB of 100 GB used”（中文“已使用 …，共 …”）+
  “87.5 GB free · 12.5% used”（中文“可用 … · 已使用 12.5%”）+ 来源行；只读/未知/错误/加载中均有独立状态。
- 刷新：卡片右上角刷新按钮（`AutomationId`: `SettingsStorageRefresh` / `PanelStorageRefresh`）；打开设置/面板或
  30 秒可见轮询自动刷新；加载时显示进度环并禁用刷新，按 `AutomationProperties` 暴露“Storage used”与实时状态。
- 可访问性/测试锚点：`SettingsStorageSummary`、`PanelStorageSummary`、`CapacityBarSettings`、`CapacityBarPanel`、
  挂载控件 `MountPoint`、`MountNetworkMode`、`MountCacheMode`、`MountCacheSize`、`MountCacheDir`、`MountReadOnly`、
  `MountDrive`、`UnmountDrive`、`MountRefresh`。
- 后端契约字段：`version,state(ok|unknown|unsupported|error),backend,source,total_bytes,used_bytes,free_bytes,
  percent_used,workspace_bytes,detail,error,collected_at`；仅 `state=error` 时非零退出（GUI 仍解析其 JSON）。
- 本地/远端边界：进度条只使用后端明确给出的 total/used（缺少其一但有 free 时可从 total-free 推导并标注）；
  `workspace_bytes` 仅代表工作区占用，不当作配额总量。

## 4. 测试与验证

- `windows/shell_test.cpp`（`CloudSyncShellTest.exe`）：根二级菜单容器 `...40`（`ECF_HASSUBCOMMANDS`、`EnumSubCommands`、非工作区同步 `S_OK + ECS_HIDDEN` 快速路径、`RegNotifyChangeKeyValue` 实时缓存失效）以及 7 个子命令 COM 类工厂/标题、原工作区/文件夹/Restic 过滤、挂载/卸载/打开/固定可见性、活动挂载状态、缺失状态回退、目录边界。
- `windows/main.cpp` `--smoke-test` 新增：容量 `ok/unknown/error/loading` 解析与两处 UI 同步、
  无假进度条、可访问性 ID/名称、百分比与 free 文本、挂载状态解析、盘符/目录边界、默认网络盘参数、
  手动缓存/只读/本地盘覆盖、direct storage 参数、缓存大小校验、卸载按钮状态、zh-CN 映射存在性。
  `en-US` 与 `zh-CN` 均需 PASS（结果见 `target/ui-smoke-*.txt`）。
- 真实挂载链路由挂载核心 E2E（`target/debug/cloudsync.exe` + `cloudsync-mount-helper.exe`，R: 网络盘）验证；
  GUI 的 `--shell-mount` / `--shell-unmount` 路径走同一 CLI。发布前请用新核心重建
  `target/release/cloudsync.exe` 并复制到 `windows/build/Release/`（连同 helper），再运行完整安装器测试。
- 安装器：`windows/installer/build.ps1` 将 `mount-helper/cloudsync-mount-helper.exe` 与
  `nwafu-captcha.exe` 一起加入 staging、PE 架构校验与（配置签名时）签名；`CloudSync.iss` 随包安装。
  `nwafu-captcha.exe` 如未在 agent 旁构建，构建脚本会以相同 target 执行
  `cargo build --release -p wps365-sdk --bin nwafu-captcha` 后打包，仍缺失则失败。
- 升级/卸载清理：`windows/installer/unmount-drives.ps1`（随安装包分发）由 `PrepareToInstall` 与
  `InitializeUninstall` 在替换/删除文件前调用：读取 `%LOCALAPPDATA%\CloudSync\mounts\state.json`
  （或 `CLOUDSYNC_MOUNT_STATE_DIR`）并逐一执行 `cloudsync unmount <mountpoint> --json`；状态文件不可用时
  只回退到卷标为 `CloudSync` 的网络盘。卸载为 best-effort（失败只记录日志，Inno 仍可安排重启），
  不会触碰非 CloudSync 盘。该脚本已用真实 WinFsp 挂载验证（挂载 → 脚本卸载 → `mount-status` 为空）。
- ARM64：`mount-helper/cloudsync-mount-helper.exe` 当前是 x64 PE；ARM64 安装包允许该 helper 以
  Windows 11 x64 模拟运行（PE 校验明确接受 x64/ARM64 两种，其余失败），并与其他可执行文件使用同一
  发布证书签名；`nwafu-captcha.exe` 按 ARM64 target 构建并做 ARM64 校验。
- 菜单 "Open CloudSync" 归属：GUI 成功挂载后在
  `HKCU\Software\CloudSync\Desktop\MountOwners\<mountpoint>` 记录所属 profile（卸载时删除）；Shell 扩展
  优先读取该值，缺失时按挂载的 `remote`/`root`（`local:<dir>`、`storage:<config>`、`wps:<config>`）与各
  profile 的 `Root`/`ShellRoot`/`StorageConfig` 匹配；都找不到才回退默认 profile。
- 托盘菜单使用后台轮询缓存（可见 5 s / 隐藏 15 s）构建，不在 UI 线程同步执行 `mount-status`；
  “挂载或卸载 Cloud drive…”仍打开设置页进行完整操作。

## 5. 已知限制

- GUI 未内置 WinFsp 安装器：挂载依赖系统已安装 WinFsp（核心返回明确错误时 GUI 原样展示）。
- WPS 365 以本地同步文件夹模式挂载；WPS 远端文件树直挂、Restic 仓库直挂仍由核心文档说明。
- 挂载核心是独立进程；应用退出时不会自动卸载云盘（与 OneDrive 不同），可通过托盘/资源管理器/CLI 卸载。
- 文件夹挂载点必须是尚不存在的路径（WinFsp 联接语义，见 [winfsp-mount.md](winfsp-mount.md)）；盘符挂载无此限制。
- Quick Access 固定依赖 Explorer `pintohome` 动词，个别策略环境下可能不可用，会弹出失败提示。
- MSIX 菜单条目与本地化标题仅做了静态/清单级验证，未在干净 Windows 11 交互桌面上逐项点选截图。
- 容量轮询为可见时 30s；后端未提供配额时只能显示未知/工作区用量。
- WPS 模式的 **WPS cloud preview**（云端缩略图/云端属性）由 WPS 同步代理旁的仅回环认证服务提供，位于设置→账户；它不依赖 WinFsp 挂载。其接线、安全边界、测试与限制见 [wps-sync.md](wps-sync.md) 的「桌面 GUI 集成（WPS 模式）」。
