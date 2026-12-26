# 最新 Windows 中文 Debug 试用安装器（e32c29d）

实际冻结产品源码 `e32c29dd24173867633f3827df16a835881873fc`，协同发布记录已核实远端 main 同一提交；标准 H3 普通产品构建自然退出 0，WPS 修正后的独立 mock 复验 7/7 PASS（非真实账号）。本页只记录此次实际出包与当前安全边界；先前 `8c95884` 试用包与记录不覆盖、不删除。

## 产物和证据

- `D:\Users\azusa\CloudSync-resume-20261226\package-normal-e32c29d-debug-r1\installer\CloudSync-Setup-0.1.0-x64.exe`
- SHA256 `24C3CC03E06961ECD7AEDBFA0D5768EA7AFA486D896C82A3A50AD18B352D5B79`；255,191,844 B；实际 sidecar 匹配。普通 x64 Debug，GUI `/MD`，unsigned developer trial，无 Worker/MSIX；未实际安装或运行。
- 同一 `package-normal-e32c29d-debug-r1`：`build.terminal.json` SHA `2CBE80F2DEC6E6BABCAA5834B93C69D0F954BA75E22AAF08F5F195F599270C88`/1123，PID12552 自然0、结束 UTC 2026-12-26T16:17:53.2846175Z，实际 ISCC 56.828s，stdout SHA `A8C3EA048169B646F1017962BF68ABB7A69AA513A554224014F308555B78189D`，stderr 0。
- `stage-membership.json` SHA `ADAA703667AA5E4CEB651494E5D0D4AC1A7C8A847EB7C0144AC093BC4801B556`/543948：758/758 文件、448,935,825 B、无缺失/额外/字节差异，10/10 x64 PE；`compiler-membership.json` SHA `573BA1436BFCB8E2E00598982B361BA63166823E1CDBC0BBFE7BB6EA88E40650`/229200：721/721 压缩输入。输入证据不等于已安装或 COM 生效。
- `dependency-postrestore.json` 696/696 真实重新核对无差异（SHA `AF8C1AC326989D18ED8AD62EA337282A441ED8CFF5B334B63B8CB054CCDD23E5`），GUI7 与 SDK CRT10 重新核对原 pin，全新 stage/output、无 fallback Cargo 或旧产品 PE；源码 tracked clean。同先前手册的正常 build.ps1 命令，仅将 agent/captcha 目录切换为 `D:\Users\azusa\CloudSync-resume-20261226\root-build-17153f9\h3-artifacts-e32c29d`，新建另一独立 output；GUI7、已核 runtime、ISCC 6.7.4 路径相同。
- `cloudsync.exe` SHA `0E4C66688282A1363024EB534A528CC61ABBBD12D8491307894A26DDCB0349F5`/64904704，`nwafu-captcha.exe` SHA `33C2BD46D57AFCC7F43B4F410363EA399EC528A0FC0A2E10497BBDE2F17B8AE8`/8041984；两者均是当前 exact immutable build 的文件。
- 实际嵌入 PE proof `actual-inner-PE-proof-r2/actual-embedded-setup-resource-proof.json` SHA `92B1F6907A66685D0CDC3D078A3573212487BC89834ECBC41DF92ACF774FC015`/1185；外层、内层 manifest 皆标准 Inno `asInvoker`/`uiAccess=false`。实际 metadata proof `actual-language-data-proof-r1/actual-language-data-proof.json` SHA `844045717AB6A8702D2740AF93105CF38005BFA294C4F96A080331CFD42A2715`/1247，真实中英文、简体中文管理员令牌提示与桌面快捷方式文案存在。未观察实际向导。

## 安装期间弹窗与加载代际审查（e32 真实源码）

- `windows/installer/CloudSyncMachine.iss` 332–333、343–344、372–373、390–391：正常安装/卸载所有 PowerShell 调用均为绝对 Windows PowerShell 路径、`-NoProfile -NonInteractive`、`SW_HIDE`、等待自然退出；卸载 helper 捕获输出仅写固定 stage/exit。461 runtime 为 `--quiet`、`SW_HIDE`；514–515 原生 machine census 也为 `SW_HIDE`。没有普通 `[Run]` / `[UninstallRun]` 启动 UI 的分支。辅助脚本中存在 Windows PowerShell `Add-Type` 编译等运行时行为，静态 `SW_HIDE` 不证明任何子窗口从未闪现。没有发现一个可确证的当前正常 PowerShell 显窗调用，因此不盲加参数、不改变控制台权限或强制进程结束；现场应持续观察 Setup 进程树与所有控制台实际窗口，包括子进程，记录真实窗口出现的进程归属与时刻。
- 普通非 MSIX `[Files]` 184–188 将 Shell/Host/Thumbnail/CRT 写入不可变 `shell-generations/<manifest SHA>`，`onlyifdoesntexist`、锁文件删除允许自然重启；`CloseApplications=no`/`RestartApplications=no`。预检 `Validate-ShellGeneration.ps1` 对现有同代文件/根 CRT 精确 hash，不覆盖未知字节；`register-shell-machine.ps1` 先验证旧/当前登记所有权，再切换机器 COM 路径；旧代可保留用于已加载对象，不能因新代切换就声称旧 Explorer 已卸载或清理完成。
- 实际 8c 与 e32 这两份安装包拥有**完全相同** Shell generation manifest SHA `2184C6DA3AB233A5DE107E13E4064F9E2BCF14C09E7F37080573C6E345DA0AE5`/1500。两包互装只能测试同代升级（CLI 改动），不能测试 Explorer 已加载 DLL 的真实跨代升级。实际跨代必须源于两个已验证不同 generation manifest 和各自正常 package；保留 old raw/module 路径，用户不必结束 Explorer，实际机器 COM 切换且无数据/root 变化。只能在用户批准的专用可弃 Windows 系统做；未知残留/锁或待重启保持 HOLD，不递归删旧代/未知文件。
- 现有卸载 `InitializeUninstall` 非变更；确认后 `usUninstall` 才检查 exact helper/agent、原 marker、exclusive admission、census、COM owner，随后变更；拒绝须真实日志和前后 raw 验证。既有签名跨代 gate 尚未完成，不能以脚本/合成 PASS 替代。

仍未验证：用户右键管理员失败的真实 token/UAC、正式签名/安装/卸载及取消、加载中的 Explorer 不同代切换、跨设备缩略图、真实 WPS 账号与外部服务。参照独立管理员无安装诊断与主交接。不得绕过 UAC、手工修改 PE、结束用户 Explorer 或删除未知用户根以制造成功。
