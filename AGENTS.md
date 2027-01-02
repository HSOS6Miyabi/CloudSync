# AGENTS.md — CloudSync 维护与代理导航

本文件仅作**高层引导与红线速查**。详细不变量、踩坑记录与新后端接入步骤已拆至 `docs/`，按任务直接查阅对应文档即可。

接手前先核对当前分支和实际工作树。先读[维护者交接与用户需求](docs/MAINTAINER-HANDOFF-20261230-ZH.md)，再按任务查[最新 Windows 0.1.4 故障与验收](docs/WINDOWS-CLOUD-RECOVERY-V14-ZH.md)、[当前代码维护优先级](docs/CODE-MAINTENANCE-PRIORITIES-ZH.md)及下表的构建验证。保留他人未提交的修改与历史回执。仅补测本轮变更或尚未验收的范围，交接时标明版本、测试环境和未验证的部分。

**跨平台协作与模型代称**　协作者包括 Dot、Antigravity Gemini 和 Codex GPT。Antigravity 与 Codex 按任务复杂度派工：简单任务交 `LUNA`，复杂任务交 `ASTRA`；Antigravity Gemini 读者将 `LUNA` 理解为 `Helium`、`ASTRA` 理解为 `Neon`。Dot 则使用 Astra low 处理简单任务，Astra ultra 处理复杂任务。

**多人协作与增量提交**　简单任务包括常规编译、验收、提交、推送、清理；复杂任务包括复杂开发、架构、疑难排查与冲突语义合并。开发席只负责开发，按复杂度选择本平台对应模型；冲突必须做语义合并。动态轮转保持 7 个席位有事做；直接在主线工作，不新建分支，每小步编译通过即以 `[skip ci]` 提交推送，不等完整验收。[详细协作规则](docs/MAINTAINER-DETAILED-RULES-ZH.md#多人协作与增量提交) 同级协作者可自行完成交付、直接推主库以及更新任务完成状态，无需其他协作者二次批准；不设排他领取锁。[同级工作包与任务账本](docs/COLLABORATOR-WORK-PACKAGES-20270102-ZH.md)。

**并行测试与编译发版**　编译发版与自动化测试并行执行，禁止串行等待测试跑完才开始编译打包、拖慢人工测试交付；若后续测试检出问题，修复后再重新编译发版即可。

**生产 EXE 与安装包仅保留最新版**　每次产出新版生产 EXE 或安装包并核验后，立即清理旧版生产 EXE、旧安装包与旧暂存目录，只保留最新一版交付物、离线运行库、活跃 CMake 目录及第三方依赖预编译缓存；可执行 `pwsh -NoProfile -File scripts/prune-old-builds.ps1`（支持 `-WhatIf`）。

**[Rust 第三方依赖预编译](docs/build-verification.md#rust-第三方依赖预编译)**　日常用 `cargo fast`，更换输出目录用 `cargo fast --target-dir <目录>`。可提前运行 `node scripts/prewarm-deps.mjs`，预热排除 WPS SDK 源码。自定义构建和测试用 `cargo cached-build`、`cargo cached-test`。保留工作区 `target` 缓存，要求隔离的任务仍用原生 Cargo 命令和独立目录。正式发布仍用 `--release`。

**完整维护规则（涉及具体实现前必读）**：[详细维护契约与故障速查](docs/MAINTAINER-DETAILED-RULES-ZH.md)。本索引不重复具体状态、事件、资源编号或命令；详细规则仍是现有契约，不因移至文档而降低约束。

## 核心红线速查

- **【强制】连接安全策略属于公共配置**：所有存储驱动、适用的 SDK / 原生 Server 连接及向导探测必须遵循同一公共连接配置，尽量复用公共客户端和策略实现；无法复用时仍按同一配置语义实现，不得各自保存、覆盖或绕过。连接安全区为两列四个复选框：忽略 TLS 证书错误（`ignore_tls_certificate_errors`）、跟随重定向（`follow_redirects`）、允许重定向到外域（`allow_cross_domain_redirects`）、允许转发凭据（`allow_credential_forwarding`）。默认跟随重定向开启，其余三项关闭（保持 TLS 证书校验）；跨域跳转与凭据转发独立，用户明确同时允许跟随、跨域和凭据转发后，不再限制重定向目标域名白名单，UI 须清楚提示风险。未允许凭据转发时，重定向请求不得附带认证头、Cookie 或其他凭据；匿名跳转后不得从原始请求重新附加凭据。不得以重定向配置放宽未知提交、非幂等请求重放、降级传输或供应商协议的完整性约束；SFTP / SSH 复用忽略 TLS 证书错误开关，其语义为允许远程主机密钥指纹变更，默认关闭时严格校验；用户界面按 SSH 场景提示指纹变更风险。HTTP 重定向相关项对非 HTTP 协议标注不适用，其他不适用项不做虚假支持。添加驱动必须核查四项配置、公共生效和真实隔离回归，避免向导探测、保存、重连和运行时策略不一致。

- **【强制】仍需 SHA / MD 的地方也必须检测指令集并加速**　所有驱动、SDK、Serve、桌面与发布链一律适用。优先由共享库、系统提供程序或运行时按算法缓存分派，禁止在每块、每文件或 Explorer 菜单中重复探测。SHA-1/256 核查 x86 SHA-NI 与 ARM64 SHA 扩展，SHA-512 单独核查。MD5 不适用 SHA-NI，须核查平台优化实现及独立消息批处理条件。缺少可用加速时必须记录具体原因、正确性及性能证据。禁止强开可选指令、改变协议摘要、重复读取或以 AVX2 编译标志代替运行验证。[算法分派与验收](docs/CPU-ACCELERATION-ZH.md#必要的-sha-与-md)

- **【强制】绝对禁止无意义地重复计算哈希**　覆盖核心、所有驱动、SDK、Serve、桌面、安装器及打包发布。内部默认 BLAKE3，QuickXorHash 仅 OneDrive 实际协议要求；仅在确认整条链路不会再计算 BLAKE3 等第二次内容哈希、确有必要且可用已有可信证据或原值对照复核的非安全快速指纹，优先 XXH3-128；否则从一开始只用 BLAKE3，不新增扫描或替代持久 BLAKE3 身份。先找已有结果，同一受控字节流同一算法只算一次，跨层传递已验证结果。Compress 复用明文摘要，Chunker 单块复用整文件摘要，多块单次读取并行更新。不得给必算 BLAKE3 的路径再加非必要摘要。MD/SHA 默认不计算，仅限实际协议强制、签名/系统信任、已明确的工具 bootstrap 限制或用户显式兼容/已辨明旧格式迁移；注明消费者，未知证据保留，不静默回退。新建向导的 rclone/OpenList 校验兼容默认 Off；Restic 仓库兼容 Off 为新 CloudSync 专用 BLAKE3 格式、On 为标准 SHA-256 格式，格式固定且两者强制加密；未实现或未验收的能力须 HOLD。不得省略独立落盘回读、重开后核验、提交确认或不同字节域的验证。[摘要使用与兼容性](docs/HASH-POLICY-ZH.md)

- **【强制】硬件加速与内存对齐**　x64 以 **AVX2** 为最低要求，安装器预检不通过须在启动任何产品程序前拒装。Explorer 不重复探测硬件，ARM64 单独编译。涉及批量字节、哈希、压缩、图像、位图和大块复制时，核查 AVX2/AVX-512、BMI1/2、POPCNT、LZCNT/TZCNT、AES-NI/VAES、PCLMULQDQ/VPCLMULQDQ、CRC32、SHA-NI 与非临时存储（`vmovntdq` / `_mm256_stream_si256`）。矩阵与点积另查 Intel AMX、VNNI 和 Arm SME。适用的热点必须启用加速，额外扩展按能力分派。向量热循环必须保证对齐（AVX2 32 B、AVX-512 64 B），处理头尾和错位输入。无法对齐或未采用加速，必须给出具体约束和验证依据。区分源码、产物和实机执行，保留等价性、基准和回归证据。[指令集与性能验收](docs/CPU-ACCELERATION-ZH.md)

- **【强制】工作区内部版本号与显式 Upgrade 机制（禁止运行时兼容代码）**：每个工作区必须在注册记录（`Workspaces/<profile>.json` 的 `schema_version`）与共享 `state.db`（`schema_versions.module = 'workspace_schema'`）中显式记载内部版本号。工作区启动后及所有运行时路径（配置/注册反序列化、状态库加载、同步循环等）**严禁**保留任何旧版条件兼容或 `serde(default)` 兜底逻辑；所有旧数据结构迁移一律收敛到独立的显式 `upgrade` 链（先备份原文件再原子升级到当前版本并回读校验）。若版本不匹配或该架构变更未提供 `upgrade` 路径，一律拒绝启动并清晰展示检测到的内部版本、当前要求版本及具体原因（严禁吞错报成模糊故障），同时尽量保留用户已保存的凭据、原本地文件、旧索引及已知可读取的非损坏设置供重建复用。
- **软链接格式**　所有适用驱动共用 [链接协议](docs/LINKS-AND-STRM-ZH.md) 和 `crates/base/src/links.rs`。根内 `.strm` 只将 `\` 换成 `/`，普通路径禁止 URL 编解码，仅外部 HTTP(S) URL 的路径解码一次。根外 `.strma` 使用本机绝对路径，保留原生分隔符。禁止恢复旧绝对路径兼容或在 Serve / Mount 跟随 `.strma`。
- 用户举例默认覆盖全部适用存储驱动，共享功能公共化，存储驱动层尽量薄，只上报确证能力并提供原生协议原语，公共层按能力而非后端名称统一管理工作流、目录、事务、错误和恢复；**前处理器大类（用户已定）**：底层存储驱动独立；新建存储向导须独立选择 CloudSync（默认）或 Restic 大类，建成后不可切换。两者均有独立加密页，CloudSync 默认不勾选，Restic 强制原生仓库加密/密码；不得叠加两套预处理。内部配置架构允许不兼容旧模式，拒绝旧配置时保留原数据；不得新增其他特殊驱动例外。不得擅改公共 SDK、远端格式、持久化语义或用户默认行为。2027-01-01 用户明确批准内部业务状态迁移到共享 state.db + 既有可重建索引，无旧 JSON 运行兼容；严谨迁入并保护未确认提交证据，外部 SDK/协议契约不因此改变。[后端接入](docs/ADDING_A_STORAGE_BACKEND.md#需求范围与共享实现) · [代码维护](docs/CODE-MAINTENANCE-PRIORITIES-ZH.md)
- 所有文件与分块并发用有界异步任务，网络共享 Tokio、Windows 文件 IOCP；禁止线程模拟 I/O 或取消落盘确认来通过测试。[I/O 与共享实现](docs/MAINTAINER-DETAILED-RULES-ZH.md#io-硬性要求) · [传输静态检查](tests/transfer-io-policy.ps1)
- **【P0 强制】禁止任何文件操作产生整文件二次复制，包括上传、预处理**：所有后端共用非干扰源读取与有界分块/流式管线，禁止整文件快照、归档或变换中间副本。该公共层必须覆盖打包、分片、压缩、加密、下载、Serve/VFS 和受管历史等文件操作，禁止通过旧 Path 型接口绕过公共数据源而复制或重新打开原件；驱动只实现协议差异。采用激进乐观策略：共享读取成功即继续，目录或只读打开、无法判定的占用不能单独阻断上传；仅真实共享冲突、实际写入/身份内容变化等证据触发延期或中止，并显示等待状态。不得持有阻止其他程序打开或使用原文件的排他锁；完整性及提交前验证不得省略，未知提交不得错误确认或重传，不擅删既有恢复证据。[上传与缓存维护](docs/UPLOAD-STAGING-AND-WORKSPACE-CACHE-ZH.md)
- 桌面热路径与事件使用共享二进制 IPC，管道失败不得回退为拉起 CLI 解析 stdout。[IPC 契约](docs/desktop-ipc.md) · [架构细节](docs/MAINTAINER-DETAILED-RULES-ZH.md#核心架构原则一句话版)
- Windows 有有效 WinUI 3 上下文用 ContentDialog，否则 TaskDialog；通知只用现代交互式 ToastGeneric，实际可见 UI 与系统进度必须分别验收。[Windows 交互规则](docs/MAINTAINER-DETAILED-RULES-ZH.md#windows-通知和交互红线) · [V14 故障与验收](docs/WINDOWS-CLOUD-RECOVERY-V14-ZH.md)
- **【强制】所有图标禁止外部白边和额外透明边界/留白**：应用、任务栏、托盘、Explorer、安装器与各平台资源一律适用。按每档实际像素尺寸紧贴有效轮廓绘制，不能以缩放插值制造白色 halo；非矩形图形保留自身轮廓的透明区域，不人为增加 padding。检查实际 ICO/PNG 每帧 alpha、有效边界及浅色/深色 Shell 实尺效果。[图标资源验收](docs/WINDOWS-STATUS-CLOUD-ICONS-ZH.md)
- 删除、覆盖、远端提交、权限、身份与同步根必须按有效证据复核；不明结果不得重放或强制注销。安装器、CFAPI、WinUI 与密钥约束见[不可触碰的红线](docs/MAINTAINER-DETAILED-RULES-ZH.md#不可触碰的红线)。
- 先检查当前工作树并保留他人改动，记录真实回执范围。实机与模拟验收不混称；修改契约/入口时同步更新专题文档及本索引，实现在易踩坑处写明不变量、原因、所有权和恢复边界。

## 文档导航（按任务查阅）

| 你要做什么 | 必读文档 |
|---|---|
| **普通权限崩溃、转储、右键无响应、密钥备份、范围外快捷方式、系统下载进度和同步根检查** | [0.1.4 Windows 故障与验收](docs/WINDOWS-CLOUD-RECOVERY-V14-ZH.md) · [安装后普通权限启动](docs/WINDOWS-INSTALLER-USER-LAUNCH-ZH.md) · [外层安装清单验收（待验证）](docs/WINDOWS-INSTALLER-MANIFEST-VERIFICATION-ZH.md) |
| **目录联结、硬链接、软链接与同步区外右键菜单** | [目录联结与 `.strm` / `.strma` 软链接](docs/LINKS-AND-STRM-ZH.md) |
| **目录蓝箭头、版本历史、压缩等级、挂载菜单和媒体服务启动** | [0.1.3–0.1.4 桌面修复与复测](docs/DESKTOP-RECOVERY-V13-ZH.md) |
| **代码维护、模块职责与渐进重构** | [代码维护优先级](docs/CODE-MAINTENANCE-PRIORITIES-ZH.md) |
| **新增 Rust 源文件、选择所属 crate** | [目录与 crate 分层](docs/MAINTAINER-DETAILED-RULES-ZH.md#目录速览)：不依赖存储客户端、索引、同步驱动或桌面的协议、记录与格式放 `crates/base/src/`，OneDrive 与 Google Drive 放 `crates/drives/src/`，分包、大文件分块、预览与仓库密钥的存储格式放 `crates/formats/src/`，存储客户端放 `crates/store/src/`，索引、工作区注册、按需文件、处理器家族准入以及历史与回收站日志放 `crates/engine/src/`，WPS 同步放 `crates/wps/src/`，Direct 同步及其 S3 分包路径放 `crates/direct/src/`，自建服务端、其客户端与媒体预览服务放 `crates/server/src/`，托管仓库放 `crates/managed/src/`，Restic 仓库与工作区放 `crates/restic/src/`，共享服务与虚拟盘放 `crates/serve/src/`，其余放 `src/`。新模块须由上级模块声明。提交前运行 `python3 scripts/check_crate_layers.py`，检查依赖方向和未声明的源文件 |
| **应用品牌、任务栏与托盘状态云图标** | [状态云图标与 Windows 句柄契约](docs/WINDOWS-STATUS-CLOUD-ICONS-ZH.md) · [内部索引目录装饰](docs/WINDOWS-INDEX-FOLDER-PRESENTATION-ZH.md) |
| **工作区桌面快捷方式、启动路由与任务栏入口** | [桌面快捷方式生命周期](docs/WINDOWS-WORKSPACE-DESKTOP-SHORTCUTS-ZH.md) |
| **Rust/Java SDK 公共接口、会话缓存兼容与回归** | [Rust SDK 契约](sdk/rust/README.md) · [Java SDK 契约](sdk/java/README.md) · [本轮 SDK 回归范围](docs/CODE-MAINTENANCE-PRIORITIES-ZH.md#sdk-单元回归与启动代码后续变化) |
| **公共远端历史前处理器、保留/恢复** | [原生历史优先、无复制远端历史契约](docs/REMOTE-HISTORY-PROCESSOR-ZH.md) |
| **公共回收站前处理器、组恢复和永久删除** | [公共回收站、历史组合、实验性 Packing 引用与 GC 契约](docs/REMOTE-RECYCLE-PROCESSOR-ZH.md) · [共同前处理器组合验收计划](docs/PROCESSOR-INTERACTION-ACCEPTANCE-ZH.md) · [Packing 隔离探针凭据资格边界](docs/PACKED-PROBE-ISOLATION-ZH.md) |
| **预处理策略、编码布局与受管同步事务** | [存储策略维护指南](docs/STORAGE-POLICY-MAINTAINER-ZH.md) · [跨端策略同步与自动感知设计](docs/CROSS-DEVICE-POLICY-SYNC-DESIGN-ZH.md) · [受管工作区流式 staging](docs/MANAGED-LOCAL-STREAMING-STAGES-ZH.md) |
| **传输 I/O、协程调度、降并发、扩展名映射、旧文件启动恢复** | [共享传输与启动修复](docs/TRANSFER-RECOVERY-AND-NAMES-V12-ZH.md) |
| **调查上传重复整文件落盘、内部工作目录和归档回收** | [P0 公共 I/O 与驱动适配边界](docs/SHARED-UPLOAD-AND-IO-BOUNDARIES-ZH.md) · [跨驱动上传与状态架构](docs/CROSS-DRIVER-UPLOAD-STATE-ARCHITECTURE-ZH.md) · [公共扫描与源完整性](docs/CLIENT-PARTIAL-CENSUS-SOURCE-FENCE-ZH.md) · [上传 staging 与工作区内部缓存](docs/UPLOAD-STAGING-AND-WORKSPACE-CACHE-ZH.md) · [WPS 无复制](docs/WPS-LIVE-UPLOAD-NO-COPY-P0-ZH.md) · [OD/GD 流式上传](docs/OD-GD-STREAMING-UPLOAD-ZH.md) · [Direct/Restic 共享流式源](docs/DIRECT-RESTIC-SOURCE-STREAMING-ZH.md) · [Server 单阶段待实现设计](docs/CS-SERVER-SINGLE-STAGE-UPLOAD-DESIGN-ZH.md) · [Server 共享状态库](docs/SERVER-UPLOAD-STATE-DB-V2-ZH.md) |
| **大文件或 EXE 报错、分块 409、上传进度、旧文件蓝箭头** | [故障阶段、复测与公共接口](docs/WPS-EXE-AND-SHARED-PROGRESS-V11-ZH.md) |
| **接手项目、选择构建和验收范围** | [综合交接](docs/HANDOFF-ZH.md) · [构建验证](docs/build-verification.md) · [原生缓存内容签名](docs/NATIVE-ARCHIVE-CONTENT-CACHE-ZH.md) · [维护注意事项](docs/MAINTENANCE_AND_GOTCHAS.md) |
| **调整并发、查询各驱动能力、排查启动蓝箭头/按需活动/父目录图标或动态菜单** | [设置、传输矩阵、验收与待办](docs/TRANSFER-AND-EXPLORER-V9-ZH.md) · [桌面能力事件](docs/desktop-ipc.md#shared-transfer-and-shell-events) |
| **修改 IPC、预处理、选择性同步或缩略图** | [IPC](docs/desktop-ipc.md) · [大文件预处理](docs/LARGE-FILE-STREAMING-CHUNK-P5-CONTRACT-ZH.md) · [选择性同步](docs/MANAGED-ACTIVE-SELECTION-ENTRY-CONTRACT.md) · [缩略图](docs/windows-cloud-thumbnails.md) |
| **平台执行层、条件编译与跨平台能力** | [共享业务中间层 / 静态平台执行接口](docs/PLATFORM-EXECUTION-LAYER-ZH.md) |
| **工作区任务栏 Jump List、Shell 启动与应用身份** | [工作区 Jump List 生命周期](docs/WINDOWS-WORKSPACE-JUMP-LIST-ZH.md) |
| **排查 WPS 上传卡在 100%、重启提示待核对、Explorer 蓝箭头或重复通知** | [排障与验收速查](docs/WPS-UPLOAD-RECOVERY-AND-EXPLORER-ZH.md) · [WPS 同步](docs/wps-sync.md) · [Explorer 验收边界](docs/windows-explorer-status-acceptance-zh.md) |
| **修改处理按钮、合并提问、冲突下拉框或删除确认** | [处理按钮与批量确认](docs/SYNC-ONE-CLICK-RECOVERY-ZH.md) · [事件与选择协议](docs/desktop-ipc.md#shared-desktop-decisions) · [驱动范围及待办](docs/SYNC-ONE-CLICK-RECOVERY-ZH.md#驱动范围和待办) |
| **新增或改造存储后端**（Rust 核心 + 二进制 IPC + WinUI 3 + 验收清单） | [docs/ADDING_A_STORAGE_BACKEND.md](docs/ADDING_A_STORAGE_BACKEND.md) |
| **查看 2026-12-30 数据安全与同步死锁审计报告** | [docs/AUDIT-CRITICAL-FIXES-20261230-ZH.md](docs/AUDIT-CRITICAL-FIXES-20261230-ZH.md) |
| **使用或维护 `cloudsync serve`，扩展 Linux WebUI 同步盘** | [当前 Serve](docs/serve.md) · [Serve/VFS 共用无复制流式路径](docs/SERVE-VFS-STREAMING-NO-COPY-ZH.md) · [Linux 接手范围、接口草案、TODO 与验收](docs/SERVE-LINUX-SYNC-DRIVE-HANDOFF-ZH.md) |
| **新增测试、选择测试层次、本机运行与 CI 阶段** | [测试分层与 CI](docs/TESTING-ZH.md) |

| **核查 CI 测试环境前提与流程** | [.github/workflows/ci.yml](.github/workflows/ci.yml)、[tests/hosted-core-temp.ps1](tests/hosted-core-temp.ps1) |

## 常用速查

- [WPS 云端空间查询与工作区绑定](docs/WINDOWS-CLOUD-RECOVERY-V14-ZH.md#wps-365-云端空间暂不可用)
- [同步故障速查表（20 个现场信号）](docs/MAINTAINER-DETAILED-RULES-ZH.md#同步故障速查)
- [目录与模块入口](docs/MAINTAINER-DETAILED-RULES-ZH.md#目录速览)
- [常用构建与验证命令](docs/MAINTAINER-DETAILED-RULES-ZH.md#常用构建与验证命令) · [构建验证](docs/build-verification.md)
