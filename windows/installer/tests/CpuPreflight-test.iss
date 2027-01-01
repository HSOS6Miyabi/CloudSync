[Setup]
AppName=CloudSync CPU preflight test
AppVersion=1
CreateAppDir=no
Uninstallable=no
PrivilegesRequired=lowest
OutputBaseFilename=cpu-preflight-{#AppArch}
ShowLanguageDialog=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "chinesesimplified"; MessagesFile: "..\languages\ChineseSimplified.isl"

#include "..\CpuPreflight.iss.inc"

function InitializeSetup(): Boolean;
begin
  Result := False; { Never install or register anything. }
  if not WizardSilent then exit;
#if AppArch == "x64"
  if CheckAvx2Support(17763, False) then exit;
  if CheckAvx2Support(19040, True) then exit;
  if CheckAvx2Support(19041, False) then exit;
  if not CheckAvx2Support(19041, True) then exit;
  Log('CS_CPU_TEST host=' + IntToStr(Ord(InstallerCpuSupported())));
#else
  if not InstallerCpuSupported() then exit;
#endif
  Log('CS_CPU_TEST passed {#AppArch}');
end;
