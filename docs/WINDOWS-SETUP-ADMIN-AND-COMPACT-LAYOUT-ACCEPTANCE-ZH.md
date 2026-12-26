# 机器级安装管理员入口与紧凑设置页验收补充

## 安装器：已经证实的提示修复，不等于提升成功

机器级安装仍固定使用受保护的 Program Files，`windows/installer/CloudSyncMachine.iss` 的 `PrivilegesRequired=admin`、禁止权限 override、不复用历史权限选择均保留。`LanguageDetectionMethod=uilanguage`、`ShowLanguageDialog=yes`、`UsePreviousLanguage=no` 支持中文 Windows 默认简体中文，并保留英文选择。

- Inno Setup 6.7.4 的标准 loader 自行请求正常 UAC，内部 Setup 检查实际管理员组令牌。对应权限缺失检查在项目 Pascal `InitializeSetup` 之前，因此不能用项目回调接管或改变原生权限判定。官方 [`Setup.MainFunc.pas`](https://raw.githubusercontent.com/jrsoftware/issrc/is-6_7_4/Projects/Src/Setup.MainFunc.pas) 和 [PrivilegesRequired](https://jrsoftware.org/inno-setup/documentation/topic_setup_privilegesrequired.htm) 为依据。
- 该原生错误的消息 ID 为 `AdminPrivilegesRequired`；官方 [Messages](https://jrsoftware.org/inno-setup/documentation/topic_messagessection.htm) 支持在 ISS 的 `[Messages]` 中按语言覆盖。当前确有中文和英文诊断文字，告知有效管理员令牌未获交付及正常检查方向，而非误导用户关闭 UAC。Windows 自身的 UAC 对话框、策略拒绝及更早的 loader 错误不由这条消息控制。
- `e8a151a` 实际本地未签名试用 Setup（SHA-256 `BAA7889FE299B535A3764C9C0EE222A2171D980719048542767A51F7F4E8EA19`，255235319 B）编译及嵌入的两种语言、诊断文字已核验（见 `HANDOFF-WINDOWS-e8a151a-TRIAL-ZH.md`）。内外原生 PE manifest 均为官方 `asInvoker`；这与上述标准自提升机制并不矛盾。未启动真实 Setup，用户机器普通双击和右键管理员都失败的实际原因仍未确认。禁止补写 PE、改变 UAC 策略或改成非管理员安装来掩盖问题。
- 实际编译的有人工参与无安装诊断：`CloudSync-Elevation-Diagnostic-NO-INSTALL.exe`，SHA-256 `BE825D0B7757EECBBC31592A8F052D6DA1F86415CC86771F75408A4DEC5BB929`，2100760 B。源码 `tests/windows-setup-elevation-noop.iss` 只在通过原生管理员门后显示诊断标记并中止，不包含应用安装项目；`tests/windows-setup-token-diagnostic.ps1` 仅输出当前进程的三个令牌状态字段。详见 `WINDOWS-SETUP-ATTENDED-ELEVATION-DIAGNOSTIC-ZH.md`，由用户本人决定是否接受标准 UAC，不自动执行。此实际无安装 EXE 未运行；若策略阻止，保留阻断，不绕过。

另有严格卸载 census 源码候选：只有可靠 schema/一致状态、捕获成功且原生 exit 0 才允许继续；26 个纯解析用例确实通过，不证明真实同步根已反注册，也不证明实际安装、系统注册、加载中 Explorer DLL 升级或签名安装通过。

## 紧凑窗口：纯断言与真实 GUI 验收分别记录

`2f55588` 修正小型工作区选择/恢复窗口的最小尺寸超过请求尺寸，以及狭窄账户页 Connect/Disconnect 固定双列问题。原 WPS 登录 action grid 仍使用原有 440 DIP 规则；账户页复用相同机制，原按钮实例、可访问名称、已有 AutomationId、子节点顺序以及点击动作不变。`tests/settings_window_layout.cpp` 的 8 个纯布局断言实际通过；不代表 WinUI 视觉、焦点或屏幕缩放已经验收。

正常 GUI 验收（使用根主控确认的最新同源 CLI、GUI 与运行时；不得借用旧桌面或操作真实用户配置）：

1. 在已知合格的独立正常构建目录增量构建 `cmake --build <gui> --config Debug --target CloudSyncDesktop --parallel 8 -- /nr:false`；确认产物、当前 source commit 和依赖身份。安装器构建不代替 GUI 测试。
2. 在明确隔离的可交互测试会话使用自有未配置工作区；940×740 与 700×540 DIP 下分别检查 Settings/Workspaces。以实际已配置的 125%/200% DPI 会话复测，不变更真实主机 DPI。Tab / Shift+Tab 应按逻辑顺序访问连接与其他控制（禁用按钮依法跳过）；跨实际 action container 的 440 DIP 阈值缩放、观察按钮矩形、可见性、名称、焦点与滚动，不能仅截图猜焦点。
3. 首次向导的 `WizardLocalFolder` 和 `WizardIndexFolder` 都应可直接输入/粘贴真实单一路径，Browse 仅可选；确认自定义外置索引不被自动推荐路径覆盖。仅测试自有模拟路径，不点击保存/连接、不登录，不接受真实 WPS 或按需文件根的系统操作。正常退出；超时保留证据并停止，不强制结束其他进程。
4. 普通产品 `--profile` 使用真实注册表命名空间，不可在共享用户会话中以改环境变量假装隔离。既有经过验收的 `--smoke-test` / `tests/workspace-retire-desktop.ps1` 则真实使用独立临时/volatile registry 和 loopback 合成同步，包含合成保存、连接、断开和移除；这不是只读 UI 布局测试。如明确批准该更广合成范围，可验证普通产品回归、自然退出，但不能将其结果冒称上述键盘/UIA 验收。单独 test-only 交互入口应复用独立隔离、禁止自动连接，且绝不进入发布安装包。

目前 `599abc2` 的正常 Desktop/Thumbnail 已完成编译（由主控提供实际产物证据）；真实专属布局 GUI、管理员本人诊断、安装/卸载、Explorer loaded 升级和真实 WPS 仍须各自验收，不因为合成 smoke、纯 parser 或包成员检查通过而转绿。
