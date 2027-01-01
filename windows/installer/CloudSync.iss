#ifndef AppVersion
#define AppVersion "0.1.4"
#endif
#ifndef StageDir
#error StageDir is required
#endif
#ifndef OutputDir
#error OutputDir is required
#endif

#ifndef AppArch
#define AppArch "x64"
#endif
#if AppArch == "arm64"
#define AllowedArch "arm64"
#else
#define AllowedArch "x64os"
#endif

[Setup]
#ifdef SignBuild
SignTool=CloudSyncSign
SignedUninstaller=yes
SignedUninstallerDir={#StageDir}
#endif
AppId={{649CE53D-E7A9-4555-A2E9-7C18DD7C64E8}
AppName=CloudSync
AppVersion={#AppVersion}
AppVerName=CloudSync {#AppVersion}
AppPublisher=CloudSync
AppPublisherURL=https://github.com/HSOS6Miyabi/CloudSync
AppSupportURL=https://github.com/HSOS6Miyabi/CloudSync/issues
AppUpdatesURL=https://github.com/HSOS6Miyabi/CloudSync/releases
DefaultDirName={localappdata}\Programs\CloudSync
DefaultGroupName=CloudSync
DisableProgramGroupPage=yes
DisableDirPage=auto
PrivilegesRequired=lowest
ArchitecturesAllowed={#AllowedArch}
ArchitecturesInstallIn64BitMode={#AllowedArch}
MinVersion=10.0.17763
SetupMutex=Local\CloudSync.Setup
CloseApplications=no
RestartApplications=no
UninstallDisplayName=CloudSync
UninstallDisplayIcon={app}\CloudSyncDesktop.exe
OutputDir={#OutputDir}
OutputBaseFilename=CloudSync-Setup-{#AppVersion}-{#AppArch}
SetupIconFile={#StageDir}\cloudsync.ico
WizardImageFile={#StageDir}\wizard.bmp
WizardSmallImageFile={#StageDir}\wizard-small.bmp
WizardStyle=modern
Compression=lzma2/fast
SolidCompression=yes
VersionInfoVersion={#AppVersion}
VersionInfoDescription=CloudSync Desktop Setup
VersionInfoCompany=CloudSync
VersionInfoProductName=CloudSync
Uninstallable=yes
SetupLogging=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked
#ifndef IsolatedPackageStage
Name: "autostart"; Description: "Start CloudSync when I sign in to Windows"; Flags: unchecked
#endif

[Files]
Source: "{#StageDir}\CloudSyncDesktop.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\cloudsync.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\cloudsync-mount-helper.exe"; DestDir: "{app}"; Flags: ignoreversion
#ifdef CaptchaAvailable
Source: "{#StageDir}\nwafu-captcha.exe"; DestDir: "{app}"; Flags: ignoreversion
#endif
#ifdef EmailHelperAvailable
Source: "{#StageDir}\tools\wps-email-login\*"; DestDir: "{app}\tools\wps-email-login"; Flags: ignoreversion recursesubdirs createallsubdirs
#endif
#ifdef YoloAvailable
Source: "{#StageDir}\tools\captcha-yolo\*"; DestDir: "{app}\tools\captcha-yolo"; Flags: ignoreversion recursesubdirs createallsubdirs
#endif
Source: "{#StageDir}\CloudSyncShell.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\CloudSyncShellHost.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\CloudSyncThumbnail.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\register-shell.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\register-thumbnail-class.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\unmount-drives.ps1"; DestDir: "{app}"; Flags: ignoreversion
#ifdef ShellPackage
Source: "{#StageDir}\CloudSync.Shell.msix"; DestDir: "{app}"; Flags: ignoreversion
#endif
Source: "{#StageDir}\Microsoft.WindowsAppRuntime.Bootstrap.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\WebView2Loader.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\Microsoft.Web.WebView2.Core.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\crt\*.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\WindowsAppRuntimeInstall-{#AppArch}.exe"; Flags: dontcopy

[Icons]
Name: "{autoprograms}\CloudSync"; Filename: "{app}\CloudSyncDesktop.exe"; WorkingDir: "{app}"; AppUserModelID: "CloudSync.Desktop"
Name: "{autodesktop}\CloudSync"; Filename: "{app}\CloudSyncDesktop.exe"; WorkingDir: "{app}"; Tasks: desktopicon; AppUserModelID: "CloudSync.Desktop"

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: none; ValueName: "CloudSync"; Flags: uninsdeletevalue
Root: HKCU; Subkey: "Software\CloudSync\Desktop"; ValueType: none; ValueName: "Token"; Flags: uninsdeletevalue

Root: HKCU; Subkey: "Software\CloudSync\Desktop\Profiles"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\CloudSync\Desktop\MountOwners"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\CloudSync\Desktop"; ValueType: none; ValueName: "RepositoryPassword"; Flags: uninsdeletevalue

[Run]
#ifndef IsolatedPackageStage
Filename: "{app}\CloudSyncDesktop.exe"; Description: "Open CloudSync"; Flags: nowait postinstall skipifsilent unchecked
Filename: "{app}\CloudSyncDesktop.exe"; Parameters: "--restart-profiles --background"; Flags: nowait skipifnotsilent; Check: RestartAfterUpdate
#endif

#define CloudSyncEnglishOnly
#include "CpuPreflight.iss.inc"

[Code]
const
  DesktopMutex = 'Local\CloudSync.Desktop';
  SettingsKey = 'Software\CloudSync\Desktop';
  RunKey = 'Software\Microsoft\Windows\CurrentVersion\Run';

var
  ShellRegistrationFailed: Boolean;

function InitializeSetup(): Boolean;
begin
  Result := InstallerCpuSupported();
end;

function GetCustomSetupExitCode(): Integer;
begin
  if ShellRegistrationFailed then Result := 9 else Result := 0;
end;

function RestartAfterUpdate(): Boolean;
begin
  Result := ExpandConstant('{param:RESTARTAPP|0}') = '1';
end;

function StopDesktop(): Boolean;
var
  ExitCode, Attempt: Integer;
  Exe: String;
begin
  Result := True;
  if not CheckForMutexes(DesktopMutex) then exit;
  Exe := ExpandConstant('{app}\CloudSyncDesktop.exe');
  if not FileExists(Exe) then
  begin
    Result := False;
    exit;
  end;
  if not Exec(Exe, '--shutdown', ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, ExitCode) then
  begin
    Result := False;
    exit;
  end;
  if ExitCode <> 0 then
  begin
    Result := False;
    exit;
  end;
  for Attempt := 1 to 600 do
  begin
    if not CheckForMutexes(DesktopMutex) then exit;
    Sleep(250);
  end;
  Result := not CheckForMutexes(DesktopMutex);
end;

function ConfigureShell(Remove: Boolean): Boolean;
var
  Args, Script: String;
  ExitCode: Integer;
begin
  Script := ExpandConstant('{app}\register-shell.ps1');
  if not FileExists(Script) then
  begin
    Result := Remove;
    exit;
  end;
  Args := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + Script +
    '" -InstallDirectory "' + ExpandConstant('{app}') + '"';
  if Remove then Args := Args + ' -Remove';
  Result := ExecAndLogOutput(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Args,
    ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, ExitCode, nil) and (ExitCode = 0);
  if not Result then Log('Explorer registration exit code: ' + IntToStr(ExitCode));
end;

function UnmountCloudDrives(): Boolean;
var
  Script, Args: String;
  ExitCode: Integer;
begin
  Result := True;
  Script := ExpandConstant('{app}\unmount-drives.ps1');
  if not FileExists(Script) then
  begin
    Log('Cloud drive cleanup script is not installed; skipping mount cleanup.');
    exit;
  end;
  Args := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + Script +
    '" -InstallDirectory "' + ExpandConstant('{app}') + '"';
  Result := ExecAndLogOutput(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Args,
    ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, ExitCode, nil) and (ExitCode = 0);
  Log('Cloud drive unmount cleanup exit code: ' + IntToStr(ExitCode));
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ExitCode: Integer;
begin
  Result := '';
#ifdef IsolatedPackageStage
  Result := 'Isolated identity staging is packaging-only; actual installation requires a separately authorized acceptance package.';
  exit;
  { This package is only for a separately authorized fresh Windows principal.
    Refuse upgrades or existing CloudSync settings before any stop/unmount or
    shell-registration action. Merely building this package does not install it. }
  if CheckForMutexes(DesktopMutex) or RegKeyExists(HKCU, SettingsKey) or
     RegValueExists(HKCU, RunKey, 'CloudSync') or DirExists(ExpandConstant('{app}')) or
     (CompareText(ExpandConstant('{app}'), ExpandConstant('{localappdata}\Programs\CloudSync')) <> 0) then
  begin
    Result := 'Isolated CloudSync package requires a fresh Windows principal and the default empty install location.';
    exit;
  end;
#else
  if not StopDesktop() then
  begin
    Result := 'CloudSync is still synchronizing. Allow it to finish and quit it from the notification area, then run Setup again.';
    exit;
  end;
  if FileExists(ExpandConstant('{app}\cloudsync.exe')) then
  begin
    if not Exec(ExpandConstant('{app}\cloudsync.exe'), 'check-agent-idle', ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, ExitCode) or (ExitCode <> 0) then
    begin
      Result := 'Quit the running CloudSync agent before upgrading.';
      exit;
    end;
  end;
  { Unmount CloudSync WinFsp drives before replacing the mount helper and
    binaries; the helper process can otherwise keep its exe locked. }
  if not UnmountCloudDrives() then
    Log('Some Cloud drives could not be unmounted before upgrade; continuing.');
  if not ConfigureShell(True) then
  begin
    Result := 'Could not unregister CloudSync Explorer integration before upgrade.';
    exit;
  end;
#endif
  WizardForm.StatusLabel.Caption := 'Installing Windows App Runtime 1.8...';
  ExtractTemporaryFile('WindowsAppRuntimeInstall-{#AppArch}.exe');
  if not Exec(ExpandConstant('{tmp}\WindowsAppRuntimeInstall-{#AppArch}.exe'), '--quiet',
    ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ExitCode) then
  begin
    Result := 'Could not start the Windows App Runtime installer.';
    exit;
  end;
  if (ExitCode <> 0) and (ExitCode <> 3010) then
  begin
    Result := 'Windows App Runtime installation failed (code ' + IntToStr(ExitCode) + ').';
    exit;
  end;
  if ExitCode = 3010 then NeedsRestart := True;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Autostart: String;
begin
  if CurStep = ssPostInstall then
  begin
    if not ConfigureShell(False) then
    begin
      ShellRegistrationFailed := True;
      RaiseException('Could not register CloudSync Explorer integration.');
    end;
#ifndef IsolatedPackageStage
    if WizardIsTaskSelected('autostart') then
      RegWriteStringValue(HKCU, SettingsKey, 'Autostart', '1');
    if RegQueryStringValue(HKCU, SettingsKey, 'Autostart', Autostart) and (Autostart = '1') then
      RegWriteStringValue(HKCU, RunKey, 'CloudSync',
        '"' + ExpandConstant('{app}\CloudSyncDesktop.exe') + '" --all-profiles --background');
#endif
  end;
end;

function InitializeUninstall(): Boolean;
var
  ExitCode: Integer;
begin
  Result := False;
  if not StopDesktop() then
  begin
    Log('CloudSync desktop is still running.');
    if not UninstallSilent then
      TaskDialogMsgBox('CloudSync is still synchronizing', 'CloudSync is still synchronizing. Wait for it to finish and quit it, then uninstall again.', mbError, MB_OK, [], 0);
    exit;
  end;
  Log('Checking installed agent and Files On-Demand workspace.');
  { Unmount CloudSync WinFsp drives and stop their helpers before removing or
    replacing the mount helper executable. Best effort: Setup continues even if
    a drive cannot be unmounted, and Inno can schedule a restart if a file is
    still locked. }
  if not UnmountCloudDrives() then
    Log('Some Cloud drives could not be unmounted before uninstall; continuing.');
  if not Exec(ExpandConstant('{app}\cloudsync.exe'), 'prepare-uninstall',
    ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, ExitCode) then
  begin
    Log('Unable to run CloudSync maintenance command.');
    if not UninstallSilent then
      TaskDialogMsgBox('Could not verify the CloudSync folder', 'Could not check the CloudSync folder. Reinstall CloudSync before uninstalling.', mbError, MB_OK, [], 0);
    exit;
  end;
  Log('CloudSync maintenance exit code: ' + IntToStr(ExitCode));
  if ExitCode <> 0 then
  begin
    if not UninstallSilent then
      TaskDialogMsgBox('CloudSync cannot be safely uninstalled yet', 'Quit any running CloudSync agents. If online-only files remain, open CloudSync, connect to the server, and select Keep files locally and disconnect in Account settings before uninstalling.',
        mbError, MB_OK, [], 0);
    exit;
  end;
  if not ConfigureShell(True) then exit;
  Result := True;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ExitCode: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    Log('Removing CloudSync startup registration and stored credentials.');
    { DPAPI storage secrets (Direct storage, WPS 365 cookies and profile
      overrides) are per-user registry values; the desktop helper removes
      every CLOUDSYNC_UI_STORAGE_* value for the default and all profiles. }
    if FileExists(ExpandConstant('{app}\CloudSyncDesktop.exe')) then
    begin
      if not Exec(ExpandConstant('{app}\CloudSyncDesktop.exe'), '--cleanup-storage-secrets',
        ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, ExitCode) then
        Log('Could not start the storage credential cleanup helper.')
      else
        Log('Storage credential cleanup exit code: ' + IntToStr(ExitCode));
    end;
    RegDeleteValue(HKCU, RunKey, 'CloudSync');
    RegDeleteValue(HKCU, SettingsKey, 'Token');
    RegDeleteValue(HKCU, SettingsKey, 'WpsInterval');
    RegWriteStringValue(HKCU, SettingsKey, 'RegisteredRoot', '');
    RegWriteStringValue(HKCU, SettingsKey, 'RegisteredEndpoint', '');
    RegWriteStringValue(HKCU, SettingsKey, 'Cloud', '0');
    RegWriteStringValue(HKCU, SettingsKey, 'Autostart', '0');
  end;
end;
