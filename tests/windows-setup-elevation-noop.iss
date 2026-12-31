; Attended diagnostic only; never execute on an absent user's desktop.
; No [Files], [Registry], [Run], [Dirs], [Icons], or uninstall sections.
[Setup]
AppName=CloudSync elevation diagnostic (NO INSTALL)
AppVersion=1.0
CreateAppDir=no
Uninstallable=no
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=
UsePreviousPrivileges=no
DisableStartupPrompt=yes
OutputBaseFilename=CloudSync-Elevation-Diagnostic-NO-INSTALL
[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "chinesesimplified"; MessagesFile: "..\windows\installer\languages\ChineseSimplified.isl"
[CustomMessages]
english.DialogNativeAdminGatePassed=Administrator check passed
chinesesimplified.DialogNativeAdminGatePassed=管理员检查已通过
english.NativeAdminGatePassed=The native Inno Setup administrator check passed. No product will be installed. Click OK to finish the diagnostic.
chinesesimplified.NativeAdminGatePassed=Inno Setup 原生管理员检查已通过。不会安装任何产品，点击确定结束诊断。
[Code]
function InitializeSetup(): Boolean;
begin
  Result := False; // never proceed, even after native privilege check succeeds
  TaskDialogMsgBox(CustomMessage('DialogNativeAdminGatePassed'), CustomMessage('NativeAdminGatePassed'), mbInformation, MB_OK, [], 0);
end;
