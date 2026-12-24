# Windows Explorer 缩略图（WPS FOD）

用户报告：在资源管理器中，WPS 365 Files On-Demand 的云独占文件（JPG/PPTX/PDF 等）显示通用图标；
CloudSync 的 GUI 预览面板虽有 `/v1/thumbnail`，但 Explorer 默认缩略图没有接入。本文说明新增的
Explorer `IThumbnailProvider`（`CloudSyncThumbnail.dll`）及其注册、回退、安全边界与测试。

## 行为

- 当前 Explorer 实现对已完整下载的普通本地文件先尝试本地缩略图（图片 WIC 优先，再委托可用的原处理器；Office 视已安装处理器而定）。本地失败且文件属于已连接 WPS 工作区时才尝试云媒体服务。
- 仅在线占位文件在所属 WPS 媒体服务可用时尝试版本绑定的云端缩略图（最大边长 256），不为生成缩略图主动读取原文件。
- 非 CloudSync 文件仍尝试委托原处理器；由于现有注册是每用户扩展关联且图片 WIC 优先，实际展示结果可能与安装前不同。这不是仅限同步根的 Windows 11 注册。
- 云独占占位文件（`FILE_ATTRIBUTE_OFFLINE` / `RECALL_ON_OPEN` / `RECALL_ON_DATA_ACCESS`）
  在云端失败时不读取本地内容，避免 Explorer 为生成缩略图而触发整文件水合/下载；此时显示通用图标。
- 仅实现缩略图；Explorer 详细信息面板的云属性（`IPropertyStore`）未实现，云属性仍在 GUI 预览面板。

## 组件

| 组件 | 说明 |
| --- | --- |
| `native/shell_thumbnail.cpp`、`windows/shell_thumbnail.def` | `CloudSyncThumbnail.dll`（CLSID `{c41ee697-c171-4b53-bc66-d48830897a50}`）：`IThumbnailProvider` + `IInitializeWithItem` + `IInitializeWithFile`。 |
| `windows/main.cpp` | WPS 云端媒体服务就绪后写 `cloud-media.endpoint.json`（仅端口、pid、profile、root），停止/退出时删除；访问令牌仍为 profile 注册表键下的 DPAPI `CloudMediaToken`。 |
| `windows/installer/register-shell.ps1` | 为 17 个常见类型写每用户 `HKCU\Software\Classes\.ext\ShellEx\{e357fccd-a995-4576-b01f-234630154e96}`；保存原处理器/系统回退；注册/清理机器级 COM 类；`SHChangeNotify` 刷新。 |
| `windows/installer/register-thumbnail-class.ps1` | 非提权安装时以 `RunAs` 写/删 `HKLM\Software\Classes\CLSID\{...}` 的提权助手。 |
| `windows/installer/build.ps1`、`CloudSync.iss` | 打包/签名/安装/分发 `CloudSyncThumbnail.dll` 与注册助手。 |
| `windows/thumbnail_test.cpp` | `CloudSyncThumbnailTest`：回环 mock WPS 服务 + 直接 COM + 可选 `--live` Shell 路径测试。 |
| `tests/windows-thumbnail-registration.ps1` | 注册/重复注册/保留原处理器/卸载恢复/`-Remove` 清理与既有 7 个上下文菜单保留测试。 |

### 为什么不是普通的进程外缩略图处理器

Explorer 的缩略图流水线对 `IThumbnailProvider` 的**进程外隔离宿主**只使用
`IInitializeWithStream`（会先打开文件流，云占位文件可能因此水合），而 `IInitializeWithItem`
只在进程内/同步根 `ThumbnailProvider` 路径使用（`CloudMirror`/OneDrive 做法）。本实现通过
`DisableProcessIsolation = 1` 让 Explorer 在进程内加载处理器，从而拿到 `IShellItem` 路径、用
`/v1/snapshot` + `/v1/thumbnail` 取云端图，不打开占位文件内容。副作用是处理器运行在 Explorer
进程内：必须无崩溃、短超时；升级 DLL 前需重启 Explorer（文件被加载时会锁定）。

此外，实测 Windows 11 的 `IShellItemImageFactory`/`IThumbnailCache` 只从 **HKLM**
`Software\Classes\CLSID` 解析缩略图处理器的 CLSID（仅 HKCU 注册会得到 `REGDB_E_CLASSNOTREG`）；
因此 `register-shell.ps1` 同时写 HKLM 类（无管理员权限时通过 `register-thumbnail-class.ps1`
触发一次 UAC；失败仅警告，不破坏原有的每用户上下文菜单注册）。

## 云端请求流程

1. 读取 `HKCU\Software\CloudSync\Desktop` 及 `Profiles\*`：`Root`/`ShellRoot`/`RegisteredRoot`、
   `State`/`RegisteredState`；只处理位于这些 WPS 同步根内的文件（大小写不敏感、目录边界安全）。
2. 在该 profile 的 `State` 目录读取 `cloud-media.endpoint.json`：
   `{"version":1,"port":N,"pid":P,"profile":"...","root":"..."}`。要求 PID 仍存活、root 包含文件路径、
   endpoint 的 profile 与目录所属 profile 一致；多 profile 时取最长 root。
3. 从对应 profile 键（默认 `Software\CloudSync\Desktop`，否则 `...\Profiles\<profile>`）读取
   DPAPI 二进制值 `CloudMediaToken` 并 `CryptUnprotectData`；仅走 `127.0.0.1:<port>`，无代理；
   令牌只出现在 WinHTTP `Authorization: Bearer` 头中，不写日志/不落盘明文。
4. `GET /v1/snapshot`（≤64 MiB，WinHTTP 超时 1.2s/1.2s/3s/4s）→ 按相对路径（先精确、再大小写
   不敏感）找条目，取 `hash`/`modified`/`size`；`GET /v1/thumbnail?...&max_edge=256`
   （≤8 MiB）→ 校验 200 与 `image/*` → WIC 解码/缩放（不放大，最大 256；≤8 MiB、源码尺寸上限
   16384）→ `HBITMAP` + `WTSAT_ARGB/RGB`。
5. 服务端按 WPS 存储配置的 `thumbnail_policy`（GUI 启动服务时会注入
   `CLOUDSYNC_WPS_THUMBNAIL_POLICY=cloud_first`，除非配置显式指定 `local`/`local_first`）决定来源；
   响应头 `x-cloudsync-thumbnail-source` 为 `cloud` 或 `local`，两者都可作为 Explorer 缩略图返回。
6. 对非占位文件首先 WIC（图片），再尝试记录的原处理器或系统回退（原处理器不存在时），最后尝试原 Office extractor。属于 CloudSync 的仅在线占位文件跳过本地处理。

#### 安全边界

- 只把已注册同步根内的相对路径发给本机回环端口；不跟随任意外部 URL；不调用 WPS 令牌以外的网络。
- 云端响应的字节与尺寸有上限；WIC 解码失败/非图片视为云失败；不把响应内容/令牌写入日志。
- 路径先规范化（`\\?\`、`/`→`\`、短名转长名、去尾斜线）；`C:\Data\Cloud` 不匹配 `C:\Data\Cloud2`。
- 现有注册会改每用户扩展关联（并记录可识别的原值）以及本产品 COM 类，因此可能影响非同步根文件。回退与精确恢复仍需分别验收；不能据此保证其他应用行为不变。
- 可选诊断：`HKCU\Software\CloudSync\Thumbnail\Diag=1` 时在 DLL 旁写
  `cloudsync-thumbnail-diag.log`（只含路径/阶段，无令牌）；默认关闭。

### 注册的扩展（17）

图片：`.jpg .jpeg .jpe .jfif .png .webp .bmp .gif .tif .tiff`；
文档：`.pdf .pptx .docx .xlsx .ppt .doc .xls`。WPS 是否对某类型提供云缩略图由 WPS 决定；
不支持的返回 404 时走本地回退或通用图标。

## 注册 / 卸载

```powershell
# 安装器在安装/修复时调用（elevated 时直接写 HKLM；否则弹出一次 UAC 运行助手）
powershell -NoProfile -ExecutionPolicy Bypass -File windows\installer\register-shell.ps1 -InstallDirectory <安装目录>
# 卸载（恢复原有每用户处理器；删除 HKLM 类仅当它仍指向本安装目录的 DLL）
powershell -NoProfile -ExecutionPolicy Bypass -File windows\installer\register-shell.ps1 -InstallDirectory <安装目录> -Remove
```

- 重复运行是幂等的：已保存的 `Original`（安装前每用户处理器）不会被覆盖；`Fallback`/`ExtractImage`
  会在系统默认变化时更新；卸载只删除仍指向本 DLL 的注册，不覆盖后来被其他应用接管的关联。
- 安装/卸载后调用 `SHChangeNotify(SHCNE_ASSOCCHANGED)`，并对登记的工作区根发
  `SHCNE_UPDATEITEM`/`SHCNE_UPDATEDIR`。Explorer 若仍显示旧缩略图，重启 Explorer 或清理
  `%LOCALAPPDATA%\Microsoft\Windows\Explorer\thumbcache_*.db` 即可。
- 升级 `CloudSyncThumbnail.dll` 前先关闭/重启 Explorer（或先 `-Remove`），因为进程内处理器会锁定 DLL。
- 当前 `PrivilegesRequired=lowest` 的安装器能正常使用每用户上下文菜单；缩略图类需要 HKLM 写权限，
  安装时会有一次 UAC（用户取消则缩略图不生效并给出警告，其他 Shell 集成不受影响）。

## 历史测试记录（2026-12-23，本机 Windows 11 x64）

以下是仓库原记录，非当前候选重新运行结论；不能据此认定最新签名安装包、现代右键或真实 WPS 工作区已验收。

```text
> windows\build\Release\CloudSyncThumbnailTest.exe windows\build\Release\CloudSyncThumbnail.dll tests\fixtures\cloud_thumbnail_test.png
PASS: cloud thumbnail fetch (snapshot + version-bound 256px request), bearer auth, offline-placeholder no-hydration failure, local WIC fallback, cloud-failure local fallback

> tests\windows-thumbnail-registration.ps1 -InstallDirectory windows\build\Release
PASS: thumbnail handler registration (17 types), machine class + in-proc isolation, saved previous/Office/image fallback, existing verbs preserved, repeat registration idempotent, uninstall restored previous handler and removed CloudSync keys

> (register then) CloudSyncThumbnailTest.exe ... --live
PASS: ... 
PASS: live IShellItemImageFactory used the registered CloudSync thumbnail handler for a cloud-only placeholder (64x32 bitmap from mock WPS cloud)
```

- 单元测试使用回环 mock 云端媒体服务，验证：`/v1/snapshot` 读取、Bearer 令牌、`max_edge=256`、
  `hash` 版本绑定、WIC 解码/缩放/像素、无本地图片的云失败、带本地有效图片的**离线占位符**云失败时
  拒绝本地回退（不水合）、本地图片 WIC 回退、云失败时本地文件回退。
- `--live` 经注册的每扩展处理器由 Shell 的 `IShellItemImageFactory::GetImage` 实际调用
  （Explorer 缩略图提取路径），返回 mock WPS 云端图（64x32，实测 `S_OK`）。
- `CloudSyncShellTest`（既有 7 个上下文菜单）在未改动的 `shell_command.cpp` 上仍通过（CI 同跑）。
- 注册测试验证了原 `.bmp` 处理器保留/恢复、`Original`/`Fallback`/`ExtractImage` 记录、
  HKLM/HKCU 类、`DisableProcessIsolation`、重复注册幂等、`-Remove` 清理及 7 个上下文菜单保留。

### 未验证 / 边界

- **真实 WPS 账号的云端缩略图 live 测试未执行**：本机会话没有已配置的 WPS 工作区/`wps-sync.db`
  与运行中的云端媒体服务，故 live 测试用回环 mock 严格模拟 GUI 所用 HTTP 契约。实际链路
  `/v1/thumbnail` 的 WPS 云端能力由云端媒体服务自身的测试与文档覆盖；本 provider 只消费该 HTTP API。
- GUI 必须在运行且 WPS 模式已连接（云端媒体服务启动）时才提供 endpoint；GUI 未运行或服务启动中时，
  云端占位文件退回通用图标（本地普通文件仍走原处理器），不会为了缩略图启动整文件下载。
- 云端媒体服务若配置了显式 `thumbnail_policy=local`，provider 尊重服务端策略（云端独占文件可能
  404/回退）；默认 GUI 注入 `cloud_first`。
- 自托管缩略图在本地独立合成加密 pack 中已有跨设备读回证据，尚未接通全部 provider 的生产同步/Explorer 路径；不能把 PNG/PDF/MP4 系统测试当作任意格式的支持。
- 本次验收仅覆盖原始源码审查、独立合成渲染及相应固定 COM/loopback 证据；当前用户真实 WPS 连接尚未成功，signed MSIX 未实际安装，不能宣称实际 Explorer 状态刷新或完整下载/仅在线切换验收通过。
- 未实现 `IPropertyStore` 云属性、未注册 `.heic`/`.wps`/`.et`/`.dps` 等其余类型；未在 ARM64 实机
  或 signed MSIX 安装包上验证缩略图（MSIX 构建仍使用同一 HKCU 关联 + HKLM 类注册方式；
  `build-shell-package.ps1` 未新增 `ThumbnailHandler` 清单项）。
- 每次缓存未命中都会拉取完整 `/v1/snapshot`（上限 64 MiB）；无跨进程请求合并/缓存；处理器在
  Explorer 进程内同步执行，最坏约 Connect 1.2s + Send 1.2s + Receive 3s/4s 后回退，Explorer 缩略图
  工作线程可能等待数秒。
- `IInitializeWithStream` 未实现：依赖 `DisableProcessIsolation=1` 的进程内 `IInitializeWithItem`
  路径（已由 `--live` 验证）。若系统策略强制进程外隔离，需要另实现流式初始化。
- 本地 `.pdf` 回退依赖原关联处理器；当前机器 .pdf 无 `IThumbnailProvider`/`IExtractImage`，
  因此本地 PDF 仍可能显示通用图标（与安装前一致）；WPS 工作区内云端 PDF 由 WPS 云缩略图覆盖。
- 注册脚本需要管理员（UAC）才能完成 HKLM 类注册；非交互/拒绝 UAC 时仅警告，测试环境为已提权会话。
