# Windows Explorer 默认云端缩略图（WPS FOD）

用户报告：在资源管理器中，WPS 365 Files On-Demand 的云独占文件（JPG/PPTX/PDF 等）显示通用图标；
CloudSync 的 GUI 预览面板虽有 `/v1/thumbnail`，但 Explorer 默认缩略图没有接入。本文说明新增的
Explorer `IThumbnailProvider`（`CloudSyncThumbnail.dll`）及其注册、回退、安全边界与测试。

## 行为

- **本地已落盘文件严格本地优先（`local_first`）**：当文件本地已完整存在（非云占位符）时，`CloudSyncThumbnail.dll` 优先尝试本地缩略图链路（图片走内置 WIC 解码，文档/视频走保存的原始/系统处理器或只读系统 ProgID 发现 + 真实性校验），不会在本地已有可用缩略图/缓存时去云端重复拉取或重新下载原文件；仅当本地无可用缩略图且位于已注册的 CloudSync 同步根内时，才回退到本机回环云端媒体服务。
- 当文件为**云独占占位文件**（`FILE_ATTRIBUTE_OFFLINE` / `RECALL_ON_OPEN` / `RECALL_ON_DATA_ACCESS` 或 CFAPI `PARTIAL`/`PARTIALLY_ON_DISK`）且位于已注册的 CloudSync 同步根下时，跳过本地解码，直接调用本机回环服务的 `/v1/snapshot` + `/v1/thumbnail`（`max_edge = min(cx, 1024)`，范围夹紧 `[16, 1024]`），**绝不下载/水合原文件**；云端失败时直接返回失败由 Explorer 显示通用图标，不触发本地水合。
- 文件不在 CloudSync 同步根时，回退到安装前保存的缩略图处理器（图片：WIC / 系统 `Photo Thumbnail Provider`；视频/文档：原 `IThumbnailProvider` 或 `IExtractImage` 处理器），不会改变非 CloudSync 文件的原有缩略图行为。
- 仅实现缩略图；Explorer 详细信息面板的云属性（`IPropertyStore`）未实现，云属性仍在 GUI 预览面板。

## 组件

| 组件 | 说明 |
| --- | --- |
| `native/shell_thumbnail.cpp`、`windows/shell_thumbnail.def` | `CloudSyncThumbnail.dll`（CLSID `{c41ee697-c171-4b53-bc66-d48830897a50}`）：`IThumbnailProvider` + `IInitializeWithItem` + `IInitializeWithFile`。 |
| `windows/main.cpp` | WPS 云端媒体服务就绪后写 `cloud-media.endpoint.json`（仅端口、pid、profile、root），停止/退出时删除；访问令牌仍为 profile 注册表键下的 DPAPI `CloudMediaToken`。 |
| `windows/installer/register-shell.ps1` | 为 18 个常见类型写每用户 `HKCU\Software\Classes\.ext\ShellEx\{e357fccd-a995-4576-b01f-234630154e96}`；保存原处理器/系统回退；注册/清理机器级 COM 类；`SHChangeNotify` 刷新。 |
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
   不敏感）找条目，取 `hash`/`modified`/`size`；`GET /v1/thumbnail?...&max_edge=<min(cx, 1024)>`
   （`cx` 先夹紧到 `[16, 1024]`；响应体 ≤8 MiB）→ 校验 HTTP 200、`Content-Type: image/*`、
   `x-cloudsync-thumbnail-source` 与真实位图内容 → WIC 解码/缩放（不放大，源码尺寸上限
   16384）→ `HBITMAP` + `WTSAT_ARGB/RGB`。
5. 服务端按存储配置决定缩略图策略：Desktop 与 `windows/wps_thumbnail_policy.h` 默认策略为
   **`local_first`**（除非显式配置 `cloud_first` / `local`）。客户端在
   `shell_thumbnail_dispatch.h::classify_cloud_source` 中严格仅接受
   `x-cloudsync-thumbnail-source` 为 **`cloud`**、**`local`** 或 **`managed`**（大小写不敏感、
   去首尾 ASCII 空白）；明确拒绝 `icon`、`default_icon`、`fallback`、缺失头或任何未知值。
6. 本地优先 / 失败回退顺序（`shell_thumbnail.cpp::try_local_fallback`）：
   - 非占位符（完整本地文件）先尝试本地链路：图片先走 WIC 本地解码；非图片（视频/文档）依次尝试
     已保存的原始 HKCU 处理器（`Thumbnail\Original`）→ 已保存的系统回退处理器（`Thumbnail\Fallback`；
     若两者皆空则在只读模式下查询 `HKLM` / `SystemFileAssociations` / `UserChoice\ProgId` / `HKCR\<ProgId>`，
     **不写入注册表、不修改用户默认关联**）→ Office `IExtractImage`（`Thumbnail\ExtractImage`）。
     每次外部处理器返回的位图都必须通过反默认图标与非空白真实性校验（`verify_bitmap_authenticity`）。
   - 若本地链路失败且文件位于已注册同步根，再请求本机回环云端服务。
   - 云独占占位符直接走云端服务，云端失败时直接返回失败，跳过一切本地打开/回退，绝不触发水合。

#### 安全边界

- 只把已注册同步根内的相对路径发给本机回环端口；不跟随任意外部 URL；不调用 WPS 令牌以外的网络。
- 云端响应的字节与尺寸有上限；WIC 解码失败/非图片视为云失败；不把响应内容/令牌写入日志。
- 路径先规范化（`\\?\`、`/`→`\`、短名转长名、去尾斜线）；`C:\Data\Cloud` 不匹配 `C:\Data\Cloud2`。
- 注册只改每用户扩展关联（并保存原值）与一个固定 CLSID 的机器类；不修改其他应用的关联。
- 可选诊断：`HKCU\Software\CloudSync\Thumbnail\Diag=1` 时在 DLL 旁写
  `cloudsync-thumbnail-diag.log`（只含路径/阶段，无令牌）；默认关闭。

### 注册的扩展（18）

共在 `windows/installer/register-shell.ps1` 注册 **18** 个扩展：
- 图片（10）：`.jpg .jpeg .jpe .jfif .png .webp .bmp .gif .tif .tiff`
- 视频（1）：`.mp4`
- 文档（7）：`.pdf .pptx .docx .xlsx .ppt .doc .xls`

纯文本 `.txt` 及未授权扩展不注册为缩略图处理器，也由 `classify_preview_media_support` 明确归类为不支持，避免误把默认图标当作缩略图。

## R2-6：文档与视频缩略图（Windows 11 / Server 2025 x64 + 跨设备自托管 HTTP 206 Range）

### 1. 文档与视频 Windows Shell 关联及渲染支持矩阵

| 媒体类型 | 扩展名 | 本地 Shell 关联/回退策略（不改 `UserChoice` / 系统 ProgID） | 自托管 Preview Pack 原生渲染器（`CloudSyncResidentWorker.exe`，零能力 AppContainer） | 预期行为与边界 |
| --- | --- | --- | --- | --- |
| PDF 文档 | `.pdf` | 仅写每用户 `HKCU\Software\Classes\.pdf\ShellEx\{e357fccd-...}`；本地优先只读查询 `Original` / `Fallback` / `UserChoice` ProgID，绝不修改用户默认 PDF 打开方式 | 支持（`Windows.Data.Pdf`，首页面渲染） | 真实页面内容通过真实性校验后返回；空白/纯白或系统默认图标一律拒绝 |
| OOXML 文档 | `.docx`（及 `.xlsx`/`.pptx`） | 仅写每用户扩展 `ShellEx`；本地优先尝试已保存处理器与 `IExtractImage` | 支持（受限有界 OOXML 渲染器） | 真实文档渲染图通过真实性校验；不调用 Office COM 进程外自动化 |
| 纯文本 | `.txt` | **不注册** Shell 缩略图处理器 | **显式不支持**（`PreviewMediaSupport::Unsupported { reason: "plain_text_no_native_renderer" }`） | 在进入暂存/打开原文件之前即被拒绝（0 次原文件打开），不发布假缩略图 |
| 旧版二进制 Office | `.doc` / `.xls` / `.ppt` | 保留每用户 `ShellEx` 代理与本地/云端回退 | **显式不支持**自托管原生渲染（`legacy_binary_office_unsupported`） | 不进入 AppContainer 渲染；仅可消费合法本地/云端已有缩略图 |
| MP4 视频 | `.mp4` | 仅写每用户扩展 `ShellEx`；本地优先尝试系统 `SystemFileAssociations\video` / 已保存处理器 | 支持（Media Foundation `IMFSourceReader` H.264 解码首帧） | 真实视频画面通过真实性校验；损坏视频（`video-corrupt.mp4`）或全黑帧干净失败，绝不产出空白/默认图标 PNG |

> **零关联篡改约束**：`register-shell.ps1` 与 `shell_thumbnail.cpp::discover_readonly_system_provider` 均只做**只读**查询 `HKCU\...\Explorer\FileExts\.ext\UserChoice\ProgId`、`HKCR\<ProgId>`、`HKLM\Software\Classes\SystemFileAssociations\*`，绝不写入或篡改全局默认应用关联（`UserChoice`）或任何第三方/系统 ProgID。

### 2. 严格反默认图标与非空白位图真实性策略

为防止 OS 默认图标、ProgID 图标回退、解码失败的全黑视频帧或全白空白页冒充真实缩略图，R2-6 在 C++ Shell 侧与 Rust 渲染/打包侧同时实施强制闸门：

1. **Shell 端（`native/shell_thumbnail_dispatch.h::assess_bgra_bitmap` + `native/shell_thumbnail.cpp::verify_bitmap_authenticity`）**：
   - 拒绝未授权扩展（`MediaKind::Unsupported`）、非法尺寸、全透明/空白位图（`BlankOrTransparent`）。
   - 对 `Video` 与 `Document` 拒绝单色/近似单色位图（RGB 最大通道极差 `spread <= 2` → `UniformColor`）。
   - 通过只读 `SHGetFileInfoW(..., SHGFI_USEFILEATTRIBUTES)`（不打开原文件、不触发水合）提取该扩展的 32px / 48px / 256px 系统默认图标，对比整图像素、16×16 特征网格 MAD 及不透明包围盒（捕获居中/留白的默认图标），命中即判 `MatchesDefaultIcon` 并丢弃位图。
   - HTTP 响应头 `x-cloudsync-thumbnail-source` 仅允许 `cloud` / `local` / `managed`，任何 `icon`/`default_icon`/`fallback` 或缺失头均在解码前拒绝。
2. **Rust 原生渲染与发布端（`crates/formats/src/preview_pack.rs::validate_native_rendered_preview` + `crates/formats/src/native_preview_renderer.rs`）**：
   - 每次 `CloudSyncResidentWorker.exe` 返回 PNG 后立即解码像素统计 `visible_pixels`、`luma_min`、`luma_max`、`luma_spread`、`luma_stddev`。
   - 对 `mp4`/`pdf`/`docx`/`xlsx`/`pptx` 强制 `visible_pixels > 0` 且 `luma_spread > 2`，全黑视频帧、纯白空白文档帧与全透明图在打包前即被拒绝，永远不会进入加密 Preview Pack。

### 3. 跨设备自托管 HTTP 206 Range 消费契约

由 `tests/r2_6_doc_video_cross_device_thumbnail_acceptance.rs` 在 Windows x64 上端到端验证：

- **Device A（发布端）**：通过 `QualifiedWorkerDeployment::provision_fresh` 启动零能力 AppContainer `CloudSyncResidentWorker.exe`，渲染 `doc-report.pdf`、`doc-handbook.docx`、`video-sample.mp4`，校验帧真实性后加密打包为目录分组 `Domain::Preview` 不可变包与密封清单；确认密文无 `%PDF-` / `PK\x03\x04` / `ftyp` / `\x89PNG` 与明文文件名泄漏。
- **受控自托管 HTTP 206 Range 后端**：仅暴露 `GET /manifest/<gen>`（`200 OK`，`Content-Encoding: identity`）与 `GET /pack/<pack_id>`（严格 `Range: bytes=<start>-<end>` → `206 Partial Content`、`Content-Range`、`Content-Encoding: identity`），非 206 全包响应与篡改字节均被客户端拒绝。
- **Device B（第二台 x64 只读消费端）**：
  - **零原文件下载、零本地 Worker**：Device B 无本地原文件、无本地 `CloudSyncResidentWorker.exe`（`current_native_worker_local_reference == None`），仅凭共享只读发布引用（`SharedNativePublicationGrant::shared_reference()`）与仓库密钥即可解码验证全部缩略图，与 Device A 逐字节 SHA-256 一致。
  - **精确单片 Range 传输**：单条读取 `video-sample.mp4` 时，HTTP 206 传输字节数严格等于该条记录的加密切片长度且严格小于整个目录包大小；批量读取视口时仅拉取清单一次与合并后的连续 206 区间。
  - **本地缓存优先**：Device B 二次读取命中本地缩略图缓存时产生 **0 次 HTTP 请求、0 网络字节、0 原文件打开/下载**。
  - **安全失败关闭**：错误密钥、过期/不存在 generation、吊销授权、非法 HTTP 200 全包响应、1 bit 密文篡改均拒绝且不泄漏任何缩略图字节。

### 4. 与 R2-5 及 R2-7 的接口边界

- **与 R2-5（WPS 在线加密 Preview Pack 发布）的边界**：
  - WPS 云端 Preview Pack 的在线发布流程由 **R2-5** 负责，R2-6 不重复实现 WPS 云端发布逻辑。
  - R2-6 仅以只读方式消费 `crates/formats/src/wps_preview_read_bridge.rs`（`WpsManagedPreviewReadBridge` / `read_explicit_wps_managed_preview`）与 `wps365_sdk::client::StrictRawRangeGrantV2` / `ExpectedRawObjectV2` / `ApprovedRawStorageV2` 的严格 HTTP 206 输出契约：当授权过期、内容版本变更或权柄吊销时，明确返回 HOLD / `Failure::Unavailable`，**绝不静默回退到第三方厂商缩略图或触发原文件下载**。
- **与 R2-7（最终机器级安装包）的边界与核对项**：
  - 核查发现 `windows/installer/register-shell-machine.ps1` 当前在 `Assert-Shape`（第 184 行）中校验 `HKLM\Software\Classes\CLSID\{c41ee697-c171-4b53-bc66-d48830897a50}` 允许 `DisableProcessIsolation` 值，但在实际写入阶段（第 200–202 行）遗漏了写入 `DisableProcessIsolation = 1`（`DWord`）。
  - R2-6 不跨轨修改机器级安装脚本；**R2-7 在产出最终全局安装包时需同步补齐 `register-shell-machine.ps1` 的 `DisableProcessIsolation = 1` 写入，并与 `tests/windows-machine-stream-hash.ps1` 对齐校验**，确保机器级安装下 Explorer 同样走进程内 `IInitializeWithItem` 路径（与 `register-shell.ps1` / `register-thumbnail-class.ps1` 保持一致）。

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

## 测试与证据（2026-12-23，本机 Windows 11 x64）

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
- 云端媒体服务若配置了显式 `thumbnail_policy=local` 或 `cloud_first`，provider 尊重服务端策略；
  Desktop 与 `windows/wps_thumbnail_policy.h` 默认策略为 `local_first`（本地已完整落盘文件优先本地
  缩略图，云独占占位符走云端缩略图且失败时不水合）。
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
