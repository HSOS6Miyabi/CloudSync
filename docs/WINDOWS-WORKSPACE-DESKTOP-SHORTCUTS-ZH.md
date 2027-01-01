# Windows 工作区桌面快捷方式（每用户、每代）

## 契约

- 当前 Windows 用户的 Desktop Known Folder（允许用户正常目录重定向），而非同步目录或 Public Desktop。不提升权限，不绕过安全软件。
- Target 为当前 Desktop 安装目录的 CloudSyncDesktop.exe；四个 Windows argv 为 --profile <immutable-profile-id> --workspace-entry <32-lowercase-hex-generation>。产品 AUMID 固定 CloudSync.Desktop，图标为 EXE 主图标（index 0）。展示名称只供人阅读，启动永远使用稳定 ID 和 generation。
- generation 由共享 workspace_entry_route.h 从现有 profile 的 HKCU key 取得或首次初始化；启动仅只读核对。强制移除再用相同 ID 时，新代有独立 token；旧链接即便未能清除也不可打开新代。
- workspace_desktop_shortcut.h 使用真实 Windows Shell Link COM，在内存序列化后以 CREATE_NEW 原子保留文件名。首选 CloudSync - <display name>.lnk，冲突时加稳定 ID（必要时序号）；不覆盖任何现有文件，不解析或运行其他快捷方式的目标。
- HKCU 产品设置下 WorkspaceDesktopShortcutsV1 保存以 id.generation 为键的文件 ID（卷序列号和 128 位文件身份）及自身完整快捷方式字节。删除只按当前用户 Desktop 内 .lnk 原文件身份与字节核对，通过同一个禁止替换的句柄删除；不按文件名猜测，不跟随重解析点，不删多硬链接文件，不触碰用户改写/替换/复制的 .lnk。Desktop 内重命名不影响身份；移出 Desktop、迁移跨卷或修改内容后保留，不扩大扫描范围。
- 软件阻止创建、文件打开、写入或删除时完全最佳努力、静默失败：无 UAC、无弹窗、无重试或防护绕过，不影响工作区真实保存/移除结果。不把快捷方式视作 workspace 成功或同步状态的证据。
- 普通 workspace 经完整持久化的首次手工配置或成功首次设置向导后创建；不在未完成的向导草稿、取消、保守 HOLD 时创建。托管本地和 marker2 Data Pack 认证并实际保存成功后共用该方法。确认退役/待处理移除完成后清除原代链接。强制移除先捕获原代 generation，在原配置 key 确认移除（default 特例核对 generation 和 Root 值消失）后再最佳努力清理；不在 pending/uncertain 状态擅自移除。
- 本功能不修改对端或本地同步数据，也不自动遍历已有用户的工作区迁移。测试构建/隔离 smoke 不写真实桌面快捷方式。

## 实际测试

CloudSyncWorkspaceDesktopShortcutTest 使用独立合成 HKCU profile、真实当前用户 Desktop 和真实 Shell Link COM；覆盖同名 sentinel 保护、实际目标/Windows argv 和 AUMID 读回、改名后不重复创建、模拟安全软件占用不影响返回且释放后可删、强删重建同 ID 的 generation 隔离、只删旧代确属自己的改名链接、重复删除、同文件 ID 但用户改写内容时保留。测试不创建或删除任何真实业务工作区、不执行目标 EXE，最后仅清理自身随机命名的夹具。2027-01-01 WVM MSVC x64 /std:c++20 /W4 独立编译，测试实际自然退出 0。完整 Desktop 编译和实际业务向导操作需要独立验收，不将模块入口验收冒充真实业务工作区端到端删建。
