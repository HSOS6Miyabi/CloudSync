# CloudSync 交接手册（2026-12-26）

## 源码版本与交付边界

- 本次整合的产品源码：`f7bb8e6a2363ddea9efde9fb452c22ffab77c172`（同源 Windows x64 试用安装包）。
- Java SDK：`41852f7745dde8cf993be29b3faa52b19bc531df`，合入提交 `05e245602b03136abbcc6da43de56b3b9bea0b74`。Java 两项独立测试通过；合并后的整树尚未重新出包。
- 主工作目录保留了此前未提交变更；未审定候选没有被批量加入主线。
- 试用包版本 `0.1.0`，249,591,738 字节，SHA-256 `A2A66BBB93A82D58A7ABC1EA7623EE460F8082333EC101436706A3B8275A7FF6`。未签名、未用于实际全局安装验收，也不含可选 Resident Worker 和 sparse MSIX。

## 当前实际验证

| 验收 | 结果及范围 |
|---|---|
| Rust Release CLI2、WinUI GUI7 | 同一 f7bb Git 树完成构建，两阶段均退出 0 |
| CLI 解析测试 | 3/3：版本、capabilities、WPS help |
| Inno 全局安装包 | 编译退出 0，720/720 编译输入唯一、完整；非安装生命周期验收 |
| 标准协议 | SFTP、严格 WebDAV H2 Direct、S3 最终新版合成回环 3/3；非真实云账户 |
| 普通同步 | 14 次真实 CLI（12 正向、2 预期拒绝），Direct 单向上传和重连、退役隔离、普通 Local 双向初始与重连；非 CF 注册/真实 WPS |
| 最终 GUI | 12/12，含首次向导、宽窄屏、四个工作区路径保护、独立 WPS 向导，三个 Desktop/IPC 组自然退出 0；未使用真实 WPS 账户 |
| Server 数据完整性 | R4 特定 3/3 及补充 4/4 合成测试通过（SQLite 历史、上传失败恢复、共享刷新、恢复边界） |
| Java SDK | 已独立测试可选秒传和 NIO 缓冲区优化；保留旧 API/默认配置/会话契约 |

## 开发和构建入口

- 同步引擎、IPC、HTTP Server、索引：`src/`、`native/`、根目录 `Cargo.toml`。
- 桌面及 Explorer：`windows/CMakeLists.txt`、`windows/main.cpp`、`windows/setup_wizard.h`、`native/shell.cpp`。
- 全局安装器：`windows/installer/CloudSyncMachine.iss` 及 `windows/installer/build.ps1`。现行 M1 设计采用 Program Files、管理员 UAC、不迁移旧用户、不强制关闭/重启 Explorer。旧 per-user 说明不可作为现行规范。
- WPS SDK 位于 `sdk/rust/` 和 `sdk/java/`。Java 已测试构建使用 JDK 17 或以上；Rust 针对 MSVC x64。
- 构建优先使用独立的新目标目录、经验证的缓存和锁文件；不覆盖当前产物或未知测试根。

在经确认的干净源码树、已配置 Visual Studio/MSVC x64、Windows SDK、WinApp SDK 及离线依赖的 PowerShell 环境中运行（以下是后续复现命令，不是对当前合并树的重新构建凭证）：

```powershell
cargo build --release --locked --offline --jobs 64 --target x86_64-pc-windows-msvc -p cloudsync -p wps365-sdk --bin cloudsync --bin nwafu-captcha --features cloudsync/webdav-http3,cloudsync/resident-preview-worker --target-dir <新独立Rust输出目录>
cmake -S windows -B <新独立GUI输出目录> -A x64
cmake --build <新独立GUI输出目录> --config Release --parallel 8 --target CloudSyncDesktop CloudSyncShell CloudSyncShellHost CloudSyncThumbnail
```

按 `windows/installer/build.ps1` 的现有参数选择同一提交的 CLI/GUI 产物、合格运行库和 Inno 编译器，创建新独立输出目录；默认普通包不包括 Worker/MSIX。`resident-preview-worker` 编译 feature 不表示 Worker 可执行文件已安装。实际工具链、完整命令与验收记录见交接人提供的本地详细手册。

### 后续验收原则

仅使用经确认的专用测试账户、独立空测试目录、标准回环服务与合成文件；真实账户和普通合成测试分开记录。同步删除需检验回收、匹配对象 ID/版本、还原和失败行为；任何未知注册或不确定状态不得通过删除或强制结束进程来获得绿灯。保留原文件和失败证据，不自动重放不确定上传。

## 待办事项（按业务优先级）

1. **真实 WPS365：** 通过正常 UI 登录/续期、明确选择专用非根文件夹，实际上传、与独立下载逐字节比对，秒传开关、恢复、回收站双向删除和还原；不能以 mock 验收代替。保存卡片通用测试可能回落至首目录，后续只读修复候选已独立提交 `99dc780085944ae502474ff9bc0eca95bd451c06`（未编译/未合入本主线）；写测应从明确选择单个目录的向导进行。
2. **实际全局安装/升级/卸载：** 新的独立干净 Windows、正常 UAC、卸载取消不改变系统、活动根正确阻断，已加载 Explorer DLL 的代际升级、真实根与叶子占位符脱离、隐藏辅助控制台、无强制重启。独立 R4 卸载诊断候选与安装器纯解析 18/18 不能代替 Inno 真正运行。旧根必须确认归属，不能为通过卸载强制移除。
3. **Explorer：** 实际刷新和同文件状态图标组合（详细/大/中/小视图），排除、失败、冲突；每文件四种预处理器图标的 R4 C++ 静态断言已通过，但真实 WinRT 发布、ID2/多图标注册、进度列、Win11 现代菜单和清除语义仍待实际测试。
4. **跨设备 PDF/MP4 等缩略图：** 接入可信签名 Worker、真实认证 managed session、目录/版本/renderer 策略与共享发布授权、密钥和撤销生命周期；第二设备冷读只取缩略图，不下载原文件。缺授权默认拒绝。独立 Worker 打包 R6 和认证目录元数据 R3 未编译或合并，现有包不包含 Worker，不宣称跨机验证。
5. **协议及数据安全：** 新版 SFTP/H2/S3 已回环通过；其他协议配置、通用 Direct 反向同步、暂停/退出续传、并发读写、失败恢复、Windows 回收/还原需逐项验证。通用 Direct 既有单向契约不应误改为双向；普通 Local 已独立验证双向。所有真正的覆盖或删除操作需要准确对象及版本。
6. **SDK / OpenList：** 保持旧调用方和序列化契约；安全存储作为可选扩展，不随意迁移或去掉旧会话持久化。延续数据完整性与防重复提交测试。性能以实际数据为准，不能把减少 framing/内存复制等局部优化称为网络吞吐改进。
7. **最终发行：** 待关键真实验收全部满足，从最终 Git 提交重新构建、验证安装包成员和实际生命周期，签名与可追溯交付。独立未编译候选须在单独分支验收后再合并，不整目录覆盖主线。

本手册只描述已验证的范围及下一步。完整本地交接手册和实际证据由项目接手者从原工作机取得。
