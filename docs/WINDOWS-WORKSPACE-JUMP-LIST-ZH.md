# Windows 工作区 Jump List 生命周期与验收（2027-01-01）

## 统一契约

- 产品进程、窗口（继承进程身份）、原生 Jump List、安装器品牌快捷方式、工作区桌面快捷方式共用稳定非版本化 AUMID：`CloudSync.Desktop`。它与安装器 AppId GUID、工作区 ID、Appx 包身份不是一回事。
- 目标为实际 `CloudSyncDesktop.exe`，按参数数组构建链接；工作区入口使用 `--profile <stable_id> --workspace-entry <generation>`。generation 是 `workspace_entry_route.h` 实际现有 profile key 的 32 位小写十六进制保留代标记。既有 ID 仍可能在彻底删除后复用；旧代快捷方式必须拒绝，不可新建或误入其他代。运行中同代工作区走现有隔离 IPC 打开设置，冷启动走正常工作区流程。
- User Tasks 固定为「新建工作区」/ `--new-workspace`（聚焦现有新建名称输入，不提交）及「管理所有工作区」/ `--workspace-chooser`。管理入口覆盖 Shell 可见条目上限或组策略不显示自定义类别时的剩余工作区。应用提交全体有效工作区，不以最近使用截断；Windows 实际显示数量由系统决定，不等同 BeginList 返回的最小槽位。

## 维护边界

`windows/workspace_jump_list.h` 只读全体本地工作区公开登记元数据，不读密码、Token 或实际同步内容。共有 `workspace_entry_route::default_saved_metadata` 资格逻辑：base key 仅有 UI 语言、Mode 或 generation 不代表真实已保存默认工作区；不把 chooser 的可新建占位当实际登记。已有命名工作区采用不可变 ID、已登记显示名、合法 generation，不纳入退役或退役待复核条目。无法初始化 generation 的项目暂不出现在 Shell 入口。通过原 profile key 留存句柄回读 generation，避免枚举过程中同名删除后重新创建时把旧标题与新身份拼接。名字清单枚举发生变化或注册表读失败时保留之前列表，稍后重新采集；入口另行独立验证当前 generation 和实际退役状态。

所有正常 Desktop/Chooser 进程持有同一启动/停止生命周期，等待后台 STA 使用按当前用户 SID 区分的全局 owner mutex。只有 owner 提交，定期短间隔（1.2 秒）读取元数据；快照不变不重复 COM 提交，跨进程创建、删除、重命名、退役和语言切换能自然刷新；owner 退出时其他实例接力。组策略拒绝自定义目的地时保留任务并退避重试；COM 出错不阻断正常 UI。无 CLI、无远端操作，隔离 smoke/first-use runner 禁止发布产品 Jump List。Shell 提供的被用户明确移除的条目以 ID+generation 为键保存于 `HKCU\Software\CloudSync\JumpList`（非 workspace 配置，无凭据）；拒绝非本产品规范 argv。新增明确移除写入并刷盘后才允许 Shell CommitList 清空自己的 removed 列表；写入失败 AbortList。新 generation 不继承旧同名 ID 的抑制。

## 安装器和升级

传统 `CloudSync.iss` 新快捷方式使用 [Icons] AppUserModelID。机器安装器的顺序为：可信机器根、生成件校验、Shell 注册、创建缺失的公共快捷方式、`Initialize-MachineRegistration.ps1 -Mode Complete` 收紧快捷方式 ACL，最后才调用可选 stamp。stamp 不得提前：新建的公共快捷方式会继承 Windows 授予登录用户的删除权限，脚本会拒绝这样的文件，首次安装就得不到 AUMID。`register-shell-machine.ps1 -StampOwnedShortcutIdentity` 仅对两个固定公共 CloudSync.lnk 路径、可信 ACL、非重解析点、确证当前安装 exe 及空 argv 的已拥有链接写 property store AUMID，再重开回读。已有不同显式身份不覆盖；stamp 失败日志提示，不阻断原本合法安装。不枚举、迁移、删除或重新固定用户已有任务栏快捷方式；旧未带显式 AUMID 的 pin 可能需要用户重新固定当前安装的 CloudSync，实际老用户升级视觉须另测。禁止将机器安装器 shortcut 写入移到安全预检之前。

## 本轮真实验证范围

- WVM x64 /W4 /WX /std:c++20 /utf-8：`windows/workspace_jump_list_lifecycle_test.cpp` 独立 HKCU 合成命名空间和真实 Shell COM；测试自身唯一 AUMID，退出只删除自身 synthetic registry 与 Jump List。启动、创建、重命名、default 资格、pending 排除、删除、同名复用代切换、旧代用户移除、不变不重发、双进程式竞争 owner/接力。8 次实际 Commit 成功，Shell 最小槽位10，任务必有2个；这是实际 COM/注册表，不是实际用户任务栏截图。
- Windows PowerShell 5.1 隔离临时 .lnk：机器安装器同一 C# property-store stamp 成功、重开读取同值、重复执行幂等、目标/空参数保持。未运行真实机器安装器或改变实际系统快捷方式。
- WVM 当前固定 common Start/Menu、common Desktop 和用户任务栏 CloudSync.lnk 三路径均不存在，任务栏 pin 目录也不存在。没有可供验证的老 pin；不声称老用户升级视觉兼容已验证。正式安装包、真实任务栏视觉以及其他账户实际 UI 待对应席位实测。

修改入口、身份、缓存或安装安全边界后同步更新此专题和 [AGENTS.md](../AGENTS.md) 简短导航。
