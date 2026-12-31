# 0.1.4 全局安装完成后的桌面启动

完成页勾选「启动 CloudSync」后，安装器只向已安装的桌面程序传递固定参数 `--installer-launch`。安装器继续要求管理员权限，桌面程序继续使用 `asInvoker`。静默安装跳过此入口。升级参数 `/RESTARTAPP=1` 本身不能证明有重启行为。

外层 SetupLdr 在运行 Inno 脚本前已经要求提升。[Inno Setup 的 runasoriginaluser 说明](https://jrsoftware.org/ishelp/topic_runsection.htm)指出，安装器从已提升的进程启动时可能无法还原普通用户身份。提升后的桌面进程既受 [Windows 消息完整性限制](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-sendmessagew)，也无法使用 [Windows App SDK 应用通知](https://learn.microsoft.com/en-us/windows/apps/develop/notifications/app-notifications/app-notifications-quickstart)。这只是现场问题的一种可能原因。通知日志中的 `elevated` 和 `support` 可对应同一个错误码。

## 两次启动分别检查什么

1. `windows/main.cpp` 先执行原有的机器安装准入。仅正式桌面入口且已通过机器准入时处理单个内部参数。安装器启动的第一进程在 WinUI、工作区互斥量和通知注册之前退出。
2. `windows/installer_launch.h` 用桌面 Shell 窗口确定 Explorer，核对系统目录中的映像、用户 SID、非零会话、普通中完整性、未提升和无 UIAccess。保持 Explorer 进程句柄，并在调用前再次核对桌面窗口和进程存活。
3. 使用[微软的桌面 Shell 委托方式](https://devblogs.microsoft.com/oldnewthing/20131118-00/?p=2643)，从实际桌面视图取得 `IShellDispatch2`。只允许打开当前已准入的桌面程序，参数固定为 `--installer-user-launch`。第二进程重新执行机器准入和 Explorer 身份检查，还必须确认自身是普通中完整性、无 UIAccess、未提升的同一用户进程，才可继续正常启动。
4. Explorer 不可用、管理员凭据属于另一账户、完整性检查失败或 COM 委托报错时停下，提示从开始菜单正常打开。没有提权重试、令牌复制、消息过滤例外或重启 Explorer。原有安装维护锁拒绝启动时仍沿用维护提示。

## 验证范围

`pwsh -NoProfile -File tests/windows-installer-launch.ps1` 只核对源码中的接线、固定参数和权限约束。Shell 接受请求不能证明桌面窗口成功出现。该流程也不会替换已有的高权限工作区实例。

在独立 Windows 测试机上待验以下场景。

- 普通用户首次安装及同一账户批准 UAC 的升级。完成页勾选启动后，确认常驻桌面进程与 Explorer 的 SID、会话和中完整性一致，启动代理已退出。检查设置、文件历史、可执行通知及点击后的工作区归属。
- 换用其他管理员凭据、桌面 Shell 不可用、提升的 Explorer 或 COM 失败。确认没有启动高权限工作区，查看中英文提示和开始菜单入口。
- 不勾选启动、静默安装、传入额外参数、便携目录运行内部参数。确认没有启动工作区。保留正常手工启动、通知 COM 激活和既有隔离测试入口。
