[Setup]
AppName=CloudSync Crash Diagnostics
AppVersion=0.1.4
AppPublisher=CloudSync
DefaultDirName={autopf}\CloudSync
CreateAppDir=no
Uninstallable=no
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
MinVersion=10.0.17763
DisableProgramGroupPage=yes
DisableDirPage=yes
DisableReadyPage=no
DisableWelcomePage=no
DisableFinishedPage=yes
CloseApplications=no
RestartApplications=no
UsePreviousLanguage=no
OutputBaseFilename=CloudSync-Enable-CrashDumps-x64
SetupMutex=Global\CloudSync.Setup
WizardStyle=modern

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "chinesesimplified"; MessagesFile: "languages\ChineseSimplified.isl"

[Messages]
english.WelcomeLabel1=Enable CloudSync crash diagnostics
chinesesimplified.WelcomeLabel1=启用 CloudSync 崩溃转储
english.WelcomeLabel2=Windows will save up to three small crash dumps per user for cloudsync.exe in %LOCALAPPDATA%\CloudSync\CrashDumps. Dumps may contain private data. CloudSync does not upload them.%n%nNo application files or sync settings will change. Existing custom settings are preserved.
chinesesimplified.WelcomeLabel2=Windows 将只为 cloudsync.exe 在每个用户的 %LOCALAPPDATA%\CloudSync\CrashDumps 中保留最近 3 份小型转储。转储可能包含隐私数据，CloudSync 不会自动上传。%n%n不会替换程序或更改同步设置。已有的专用转储策略会保留。
english.ButtonInstall=&Enable
chinesesimplified.ButtonInstall=启用(&E)

[CustomMessages]
english.DialogDiagnosticsEnabled=CloudSync crash diagnostics enabled
chinesesimplified.DialogDiagnosticsEnabled=已启用 CloudSync 崩溃转储
english.DialogDiagnosticsPreserved=Existing crash diagnostics preserved
chinesesimplified.DialogDiagnosticsPreserved=已保留现有崩溃转储配置
english.Enabled=Enabled. Reproduce the crash under your normal Windows account. Look for cloudsync.exe.*.dmp in %LOCALAPPDATA%\CloudSync\CrashDumps.
chinesesimplified.Enabled=已启用。请按平时的普通权限重新连接。若再次崩溃，在 %LOCALAPPDATA%\CloudSync\CrashDumps 查看 cloudsync.exe.*.dmp。
english.Existing=Existing custom settings for cloudsync.exe have been preserved. The configured location may differ.
chinesesimplified.Existing=检测到 cloudsync.exe 已有专用配置，已保留原设置。转储位置可能不同。
english.Failed=Could not confirm the Windows Error Reporting settings.
chinesesimplified.Failed=无法确认 Windows 错误报告设置。

[Code]
#include "AgentCrashDumps.iss.inc"

procedure CurStepChanged(CurStep: TSetupStep);
var
  State: Integer;
begin
  if CurStep <> ssPostInstall then Exit;
  State := ConfigureCloudSyncDumpPolicy();
  if State = 0 then RaiseException(CustomMessage('Failed'));
  if not WizardSilent then
  begin
    if State = 1 then TaskDialogMsgBox(CustomMessage('DialogDiagnosticsEnabled'), CustomMessage('Enabled'), mbInformation, MB_OK, [], 0)
    else TaskDialogMsgBox(CustomMessage('DialogDiagnosticsPreserved'), CustomMessage('Existing'), mbInformation, MB_OK, [], 0);
  end;
end;
