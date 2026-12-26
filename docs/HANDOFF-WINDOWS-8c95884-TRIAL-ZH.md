# Windows 中文 Debug 试用安装器交接（8c95884）

此页描述 **实际产物**，不是签名发布或用户机器安装验收记录。源码 `8c958845bb19095c5a3cc57b1ad36261a12186c2`；当前更晚的测试候选不在此产物中。保持原 `HANDOFF-ZH.md` 的正式 Release 构建约定；这里仅给此次 Debug 复现路径。

## 安装器与已完成证据

- WVM：`D:\Users\azusa\CloudSync-resume-20261226\package-normal-8c95884-debug-r1\installer\CloudSync-Setup-0.1.0-x64.exe`
- 255,193,170 字节；SHA256 `BCB42D9EABE27C40A601035CFAFFF587798AFD12241C9ADB3B937AA355DBB380`，同目录 `.sha256` 已核对。
- 普通机器级 MSI 之外的 Inno Setup EXE 路径，x64 Debug（GUI `/MD`）；无签名、无启用可选 Worker/Sparse MSIX，未运行安装器；未访问真实账号。不得将其作为正式签名发布。
- `build.terminal.json`：PID 22692 自然退出 0，最终时间 2026-12-26T16:11:02.8130889Z，ISCC 实际编译 57.844 秒；stderr 0。`build.stdout.log` SHA256 `398994828EC1B291F9C901FFC79D2AD16C2C9D55D04489D48635F6FEB228D50F`。
- 同一 `package-normal-8c95884-debug-r1` 下：`stage-membership.json`（SHA `39F899B0C160579EF6F9781DE4483BE0D4C349EB1082D13B8038C6C0949A00C0`）实际 758 文件、448,937,873 字节，缺失/额外/变化均 0，PE x64 10/10；`compiler-membership.json`（SHA `F961D9BF4732C818DAB5757FD09770168DB4D88474CB12109349AB49423AE8D1`）实际 ISCC 压缩输入 721/721 精确通过。此为输入成员验证，不等于实际安装提取或 Explorer 注册验收。
- `dependency-postrestore.json`（SHA `AF8C1AC326989D18ED8AD62EA337282A441ED8CFF5B334B63B8CB054CCDD23E5`）：696/696 原先已验证的依赖/辅助资源一致；仅补齐缺失的 531 个 ignored npm 成员，逐项 CreateNew、无覆盖、无网络，验现有 `package-lock.json`；没有复用旧应用 PE。SDK CRT 10/10 原哈希一致；Git tracked clean。
- `actual-language-data-proof-r1/actual-language-data-proof.json`（SHA `CDCF6EBE637F7DD3048D5262EB702F9B8DD1487BA7FE7A3ED61B2D2BE1D5CDC2`）经真实编译器元数据块 CRC 与解压核查，英语、简体中文、中文管理员令牌诊断、中文桌面快捷方式均存在；ISS 由 Windows UI 语言选择，中文系统默认简体中文，英语可选。实际安装向导显示仍未执行。

## 管理员诊断和 UAC 边界

`windows/installer/CloudSyncMachine.iss` 明确机器级 `PrivilegesRequired=admin`，不允许 privilege override，不沿用上次安装权限选择。使用官方 Inno Setup 6.7.4 正常 loader。实际 `actual-inner-PE-proof-r2/actual-embedded-setup-resource-proof.json`（SHA `808BD40EFB6E8E846727538848973E3B123430BB6F574653BFF3DDADFBBCE37C`）验证外层及内嵌 Setup PE 的 manifest 都为 `asInvoker`、`uiAccess=false`，内层 SHA `300D21BF12B0012B3794E84584274ADA242753794FB920100B7653A61376EF09`，与原官方编译器 seed 相同。

官方机制是 loader/内部 Setup 在需要时通过标准 UAC 自行提升，而不是手工改写编译后外层 PE。用户报告的英文 `You must be logged in as an administrator when installing this program.` 出自官方 Inno `Setup.MainFunc.pas` 初始化管理员检查（6.7.4 源码 3679–3680 行，早于项目 `InitializeSetup`），`Shared.CommonFunc.pas` 检查有效 Administrators 组成员令牌。已经本地化提示并给出有效令牌诊断；但**用户右键以管理员身份执行仍失败的真实系统原因未确认**。请在用户可参与的隔离 Windows 机器验普通启动的 UAC、接受/取消、接受后实际有效管理员令牌与退出码；不要禁用 UAC、修改兼容层、静默提升或后补 PE manifest。未引入不受信任 payload 的提权 launcher。参考官方机制：https://jrsoftware.org/inno-setup/documentation/topic_securitymeasures.htm 。

## 原正常 Debug 复现（使用现有已核同源构建产物）

先确认 `integration` 仍处于上文 exact HEAD 且 tracked clean，以下 CLI2 必须均存在/哈希相符，禁止因缺 captcha 触发 fallback Cargo；七个 GUI 必须来自已证同一构建链 (GUI 源在后续 8c 版本未改动，Shell 已重建)。现有旧 stage 只提供已核 Microsoft runtime 和之前按锁核对的依赖，不使用旧产品 EXE/DLL。安装器脚本会检查实际 shipping `transport-capabilities` H2/H3/CA。

```powershell
$base = 'D:\Users\azusa\CloudSync-resume-20261226'
$src = Join-Path $base 'integration'
$cli = Join-Path $base 'root-build-17153f9/h3-artifacts-8c95884'
$gui = Join-Path $base 'root-build-17153f9/gui/Debug'
$runtime = 'D:\Users\azusa\cs-package-4e715c6-debug\build\installer-stage\WindowsAppRuntimeInstall-x64.exe'
$iscc = 'D:\Users\azusa\AppData\Local\Programs\Inno Setup 6\ISCC.exe'
$package = Join-Path $base ('package-normal-8c95884-debug-' + [guid]::NewGuid().ToString('N'))
if (Test-Path -LiteralPath $package) { throw 'Fresh output required' }
New-Item -ItemType Directory -Path $package | Out-Null
$build = Join-Path $package 'build'
New-Item -ItemType Directory -Path $build | Out-Null
# In this dedicated build process only, ensure signing variables are absent; no signing for this trial.
Remove-Item Env:CLOUDSYNC_SIGNING_PFX_BASE64,Env:CLOUDSYNC_SIGNING_PASSWORD -ErrorAction SilentlyContinue
Set-Location -LiteralPath $src
./windows/installer/build.ps1 -BuildDirectory $build -AgentPath (Join-Path $cli 'cloudsync.exe') -GuiArtifactDirectory $gui -OutputDirectory (Join-Path $package 'installer') -RuntimeInstaller $runtime -InnoCompiler $iscc -Architecture x64
```

CLI pins: `cloudsync.exe` 64,906,752 B SHA `695F26A3F4D5A551A78D0848F81EF5D15EF3BC22F26D40A48D4938EAAD10EFFC`; `nwafu-captcha.exe` 8,041,984 B SHA `33C2BD46D57AFCC7F43B4F410363EA399EC528A0FC0A2E10497BBDE2F17B8AE8`. `gui7-preflight.json` 保存其余逐项完整 pin。用 `tests/verify-machine-package-inputs.ps1` 复核实际输出、sidecar 和 ISCC stdout；不能在旧 stage 上覆盖/清空后继续。

## 仍需真实机器验收（不得记作已完成）

1. 用户参与的普通启动/管理员提升、取消 UAC 不产生变化、提示/语言正确；不使用无人值守 UAC。
2. 全机固定目录、没有旧用户迁移、实际新安装、同代重装、已加载 Explorer DLL 的不同代升级；COM 代际一致，不结束用户 Explorer，不强制重启。
3. 卸载用户选 No 后原 COM/文件/注册根不变；活跃根/owner witness 时必须拒绝，确权后才能逐根反注册；本地原叶/占位符和内容完整。无 PowerShell 辅助黑窗；不得删除真实同步目录来制造通过。
4. 仅在已明确授权的干净 GH-hosted/disposable machine 运行实际 `tests/windows-machine-installer-smoke.ps1 -RunDisposableMachine ...`（新 test-only 候选另行集成），`-CloudFilesLifecycle` 为独立真实 CF 门，非完整发布门。纯 28/35/17 组检查不是实际安装；签名跨代升级未合格时应明确 HOLD，不能用无签名 smoke 代替。
5. 实际 WPS 登录/上传/下载、真实 Explorer 状态、自托管跨设备缩略图仍依主交接待办，不因本次封包而自动 PASS。更晚的测试/功能提交需按真实新源码再构建。
