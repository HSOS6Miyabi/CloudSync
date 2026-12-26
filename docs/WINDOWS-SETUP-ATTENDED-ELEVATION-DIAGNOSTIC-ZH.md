# Windows Setup 管理员令牌：有人参与的无安装诊断

范围：此前用户报告 CloudSync 机器级安装器普通双击与右键管理员均出现 `You must be logged in as an administrator when installing this program.`。官方 Inno Setup 6.7.4 `Setup.MainFunc.pas` 2767 读取 `IsAdminLoggedOn`；3488–3499 需要时按正常路径重新启动提升后的 Setup；3675–3681 原生拒绝没有有效管理员组令牌的进程，早于项目 `InitializeSetup`。`Shared.CommonFunc.pas` 1180–1183 使用 `CheckTokenMembership`。这不是 CloudSync 自定义错误。用户机器上为何提升后仍失败目前未知；官方正常 loader 与内部 Setup 仍为 `asInvoker`，不能改写外层 PE 得出虚假的修复结论。

## 无安装测试材料

- `tests/windows-setup-token-diagnostic.ps1`：只读当前进程有效 Administrators 组、TokenElevation、TokenElevationType，输出 3 个字段和 schema。不显示用户名、SID、密码、令牌句柄或任何秘密；不自动提升、不修改系统。开发 WVM 当前普通 PowerShell 实测为 `effectiveAdministrators=false`, `tokenElevated=false`, `tokenElevationType=Limited`；这**不是用户机器的结果**。
- `tests/windows-setup-elevation-noop.iss`：同官方编译器、标准 `PrivilegesRequired=admin`，不允许 override、不记忆权限选择，双语。没有文件/注册表/目录/命令/卸载项；`InitializeSetup` 无条件 `Result := False` 并显示明确「Inno Setup 原生管理员检查已通过；不会安装任何产品」标记。原生权限检查先于此标记。因此看见标记而后退出是期望结果，非真正安装失败、也不是安装成功。编译器/loader 在正常运行中仍会使用自己的临时文件，并非宣称零磁盘写入；无应用目录、COM、服务或用户数据修改。
- WVM 真实编译仅 1.140 秒、ISCC exit 0：`D:\Users\azusa\CloudSync-resume-20261226\inno-attended-noop-diagnostic-r1\CloudSync-Elevation-Diagnostic-NO-INSTALL.exe`，2,100,760 B，SHA256 `BE825D0B7757EECBBC31592A8F052D6DA1F86415CC86771F75408A4DEC5BB929`。本地 unsigned diagnostic；未启动、未提示 UAC。仅在确认来源与哈希后由用户本人执行；若组织策略阻止未签名 EXE，记录并停止，不绕过。

## 同一台机器上的人工步骤

1. 普通本地 PowerShell 启动，确认读取的是受信任项目中的诊断脚本；执行 `pwsh -NoProfile -File .\tests\windows-setup-token-diagnostic.ps1`。只记录三字段。不要修改 ExecutionPolicy，正常策略拦截就记录。
2. 由用户右键正常 **以管理员身份运行** PowerShell，亲自操作标准 UAC（若显示）。执行同一脚本，记录三字段。若 UAC 被拒绝或组织策略阻止，按本次结果停止，不尝试替代账户、凭据或提升方法。
3. 普通双击已核哈希无安装 EXE；如 UAC 出现，由用户本人决定允许或取消。取消时不应显示「原生管理员检查已通过」。允许时观察实际语言、原生管理员提示还是诊断通过标记。不要运行真正 CloudSync Setup 来测试此门。
4. 只有若第三步没有出现预期标记且用户同意，可单次右键 **以管理员身份运行** 同一个无安装 EXE，重复记录是否原生报错或通过标记；不反复尝试。无需记录用户身份、密码、UAC 输入内容或完整系统日志。

| 真实观测 | 可支持的判断 |
|---|---|
| 普通 token `Limited` / Administrators false；正常管理员 PowerShell `Full` / true；无安装 EXE 经正常 UAC 到达标记 | Windows 在这一诊断路径正常交付管理员令牌，Inno 原生门正常；如果真正安装器仍在相同条件报错，再核对实际运行的 EXE 哈希/版本/启动路径，不能认为产品其余安装逻辑已通过。 |
| 用户取消 UAC，无通过标记 | 正常取消路径，未证明提升或安装成功；不改变政策。 |
| 管理员 PowerShell 仍未启用 Administrators 或 token 非提升，而且无安装 EXE 原生管理员拒绝 | 用户的有效提升/系统授权路径未获管理员令牌；拒绝符合原生门，需管理员查账户/组织策略。不是可通过给项目安装脚本添加特权绕过来修的错误。 |
| 管理员 PowerShell 有有效组；无安装 EXE（同官方 loader）仍原生拒绝，尤其右键同样失败 | 这不支持仅归因于 CloudSync 程序；实际 Setup 子进程的 token 并未由 PowerShell 脚本直接观察，需用户现场按正常系统诊断精确查自提升及平台策略。保持 HOLD，不声称已定位。 |
| 无安装 EXE 显示通过标记；真实 Setup 出现同一原生管理员错误 | 重点核对用户究竟运行了哪个 Setup，是否与已验证产物相同，以及相同启动方式/账户/系统上下文；仅诊断对照，不假设原因。 |
| no-op 标记未出现且没有原生错误，只遇签名/信誉/组织策略阻止 | 正常策略阻断，原因未归结到管理员令牌，继续 HOLD；不绕过。 |

`Default` 表示非分离令牌，不直接等同管理员。判断要结合 `effectiveAdministrators` 和 `tokenElevated`。此脚本观察的是自身进程，而 Inno 标记证明真实 Setup 通过它自己的原生 gate；两者不能相互代替。禁止用自动提升、禁用 UAC、修改注册表/兼容层或补丁改写 PE manifest。已安装状态、COM、卸载和数据安全仍需独立实际验收。
