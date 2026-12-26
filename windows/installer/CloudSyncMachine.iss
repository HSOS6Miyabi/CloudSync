#ifndef AppVersion
#define AppVersion "0.1.0"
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

#ifdef ShellPackage
#error Machine installer uses native HKLM COM; sparse per-user package must not be supplied
#endif
#ifndef ShellGeneration
#error ShellGeneration is required for unsigned installer
#endif
#ifndef ShellGenerationManifest
#error ShellGenerationManifest is required for unsigned installer
#endif
#define GenerationDir "{app}\shell-generations\" + ShellGeneration
#define MachineRootHash0 GetSHA256OfFile(StageDir + "\CloudSyncDesktop.exe")
#define MachineRootHash1 GetSHA256OfFile(StageDir + "\cloudsync.exe")
#define MachineRootHash2 GetSHA256OfFile(StageDir + "\cloudsync-mount-helper.exe")
#define MachineRootHash3 GetSHA256OfFile(StageDir + "\Microsoft.WindowsAppRuntime.Bootstrap.dll")
#define MachineRootHash4 GetSHA256OfFile(StageDir + "\WebView2Loader.dll")
#define MachineRootHash5 GetSHA256OfFile(StageDir + "\Microsoft.Web.WebView2.Core.dll")
#ifdef ResidentWorkerAvailable
#ifndef SignBuild
#error Resident Worker requires production signing
#endif
#define MachineRootHash6 GetSHA256OfFile(StageDir + "\CloudSyncResidentWorker.exe")
#endif
#define MachineLicenseHash GetSHA256OfFile(SourcePath + "..\..\LICENSE")
#define MachineProvisionHash GetSHA256OfFile(SourcePath + "Initialize-MachineRegistration.ps1")
#define MachineRegistrationHash GetSHA256OfFile(SourcePath + "register-shell-machine.ps1")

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
DefaultDirName={autopf}\CloudSync
UsePreviousAppDir=no
DefaultGroupName=CloudSync
DisableProgramGroupPage=yes
DisableDirPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed={#AllowedArch}
ArchitecturesInstallIn64BitMode={#AllowedArch}
MinVersion=10.0.17763
SetupMutex=Global\CloudSync.Setup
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
Name: "desktopicon"; Description: "Create a desktop shortcut for all users"; Flags: unchecked

[Files]
Source: "{#StageDir}\CloudSyncDesktop.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\cloudsync.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\cloudsync-mount-helper.exe"; DestDir: "{app}"; Flags: ignoreversion
#ifdef ResidentWorkerAvailable
Source: "{#StageDir}\CloudSyncResidentWorker.exe"; DestDir: "{app}"; Flags: ignoreversion
#endif
#ifdef CaptchaAvailable
Source: "{#StageDir}\nwafu-captcha.exe"; DestDir: "{app}"; Flags: ignoreversion
#endif
#ifdef EmailHelperAvailable
Source: "{#StageDir}\tools\wps-email-login\*"; DestDir: "{app}\tools\wps-email-login"; Flags: ignoreversion recursesubdirs createallsubdirs
#endif
#ifdef YoloAvailable
Source: "{#StageDir}\tools\captcha-yolo\*"; DestDir: "{app}\tools\captcha-yolo"; Flags: ignoreversion recursesubdirs createallsubdirs
#endif
#ifdef ShellPackage
Source: "{#StageDir}\CloudSyncShell.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\CloudSyncShellHost.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\CloudSyncThumbnail.dll"; DestDir: "{app}"; Flags: ignoreversion
#else
Source: "{#StageDir}\CloudSyncShell.dll"; DestDir: "{#GenerationDir}"; Flags: onlyifdoesntexist ignoreversion uninsrestartdelete
Source: "{#StageDir}\CloudSyncShellHost.exe"; DestDir: "{#GenerationDir}"; Flags: onlyifdoesntexist ignoreversion uninsrestartdelete
Source: "{#StageDir}\CloudSyncThumbnail.dll"; DestDir: "{#GenerationDir}"; Flags: onlyifdoesntexist ignoreversion uninsrestartdelete
Source: "{#StageDir}\crt\*.dll"; DestDir: "{#GenerationDir}"; Flags: onlyifdoesntexist ignoreversion uninsrestartdelete
Source: "{#ShellGenerationManifest}"; DestDir: "{#GenerationDir}"; DestName: "shell-generation.manifest"; Flags: onlyifdoesntexist ignoreversion
Source: "{#ShellGenerationManifest}"; DestDir: "{tmp}"; DestName: "shell-generation-preflight.manifest"; Flags: dontcopy
Source: "Validate-ShellGeneration.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "Validate-ShellGeneration.ps1"; DestDir: "{tmp}"; Flags: dontcopy
#endif
Source: "register-shell-machine.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "register-shell-machine.ps1"; DestDir: "{tmp}"; Flags: dontcopy
Source: "Initialize-MachineRegistration.ps1"; DestDir: "{tmp}"; Flags: dontcopy
Source: "Initialize-MachineRegistration.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\unmount-drives.ps1"; DestDir: "{app}"; Flags: ignoreversion
#ifdef ShellPackage
Source: "{#StageDir}\CloudSync.Shell.msix"; DestDir: "{app}"; Flags: ignoreversion
#endif
Source: "{#StageDir}\Microsoft.WindowsAppRuntime.Bootstrap.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\WebView2Loader.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\Microsoft.Web.WebView2.Core.dll"; DestDir: "{app}"; Flags: ignoreversion
#ifdef ShellPackage
Source: "{#StageDir}\crt\*.dll"; DestDir: "{app}"; Flags: ignoreversion
#else
Source: "{#StageDir}\crt\*.dll"; DestDir: "{app}"; Flags: onlyifdoesntexist ignoreversion
#endif
Source: "{#StageDir}\WindowsAppRuntimeInstall-{#AppArch}.exe"; Flags: dontcopy

[Code]
type
  TCSFileInformation = record
    Attributes: DWORD;
    CreationTime, LastAccessTime, LastWriteTime: TFileTime;
    VolumeSerial, SizeHigh, SizeLow, Links, IndexHigh, IndexLow: DWORD;
  end;
var
  ShellRegistrationFailed: Boolean;
  MachineExisting: Boolean;
  AdmissionHandle: THandle;
  AdmissionLocked: Boolean;
  MachineRemovalStarted: Boolean;

function CSCreateFile(Name: String; DesiredAccess, ShareMode: DWORD; SecurityAttributes: THandle; CreationDisposition, Flags: DWORD; TemplateFile: THandle): THandle;
external 'CreateFileW@kernel32.dll stdcall';
function CSGetFileInformation(Handle: THandle; var Info: TCSFileInformation): LongInt;
external 'GetFileInformationByHandle@kernel32.dll stdcall';
function CSLockFile(Handle: THandle; OffsetLow, OffsetHigh, LengthLow, LengthHigh: DWORD): LongInt;
external 'LockFile@kernel32.dll stdcall';
function CSUnlockFile(Handle: THandle; OffsetLow, OffsetHigh, LengthLow, LengthHigh: DWORD): LongInt;
external 'UnlockFile@kernel32.dll stdcall';
function CSCloseHandle(Handle: THandle): LongInt;
external 'CloseHandle@kernel32.dll stdcall';

procedure ReleaseAdmission();
begin
  if AdmissionLocked then
  begin
    CSUnlockFile(AdmissionHandle, 0, 0, 1, 0);
    CSCloseHandle(AdmissionHandle);
    AdmissionLocked := False;
  end;
end;

function AcquireAdmission(): Boolean;
var
  Info: TCSFileInformation;
begin
  Result := False;
  AdmissionHandle := CSCreateFile(ExpandConstant('{commonappdata}\CloudSync\MachineRegistrationV1\admission.lock'), $C0000000, 3, 0, 3, $00200000, 0);
  if AdmissionHandle = THandle(-1) then exit;
  if CSGetFileInformation(AdmissionHandle, Info) = 0 then
  begin
    CSCloseHandle(AdmissionHandle);
    exit;
  end;
  if ((Info.Attributes and $410) <> 0) or (Info.SizeHigh <> 0) or
     (Info.SizeLow <> 0) or (Info.Links <> 1) then
  begin
    CSCloseHandle(AdmissionHandle);
    exit;
  end;
  if CSLockFile(AdmissionHandle, 0, 0, 1, 0) = 0 then
  begin
    CSCloseHandle(AdmissionHandle);
    exit;
  end;
  AdmissionLocked := True;
  Result := True;
end;

{ Inno may reboot unattended /VERYSILENT when a deferred file deletion or
  runtime restart is necessary. Never enter any silent maintenance unless
  the caller explicitly disabled setup/uninstall restart. Interactive
  restart prompts remain normal; locked owned files may wait for restart. }
function SilentMaintenanceMayProceed(Silent: Boolean): Boolean;
var
  I: Integer;
begin
  Result := True;
  if not Silent then exit;
  Result := False;
  for I := 1 to ParamCount do
    if CompareText(ParamStr(I), '/NORESTART') = 0 then
    begin
      Result := True;
      exit;
    end;
  Log('Silent CloudSync maintenance requires /NORESTART; no machine changes were started.');
end;

function InitializeSetup(): Boolean;
begin
  Result := SilentMaintenanceMayProceed(WizardSilent);
end;

procedure DeinitializeSetup();
begin
  ReleaseAdmission();
end;

procedure DeinitializeUninstall();
begin
  ReleaseAdmission();
end;

function GetCustomSetupExitCode(): Integer;
begin
  if ShellRegistrationFailed then Result := 9 else Result := 0;
end;

function VerifyShellGeneration(Preflight: Boolean): Boolean;
var
  Args, Script, Manifest: String;
  ExitCode: Integer;
begin
  if Preflight then
  begin
    ExtractTemporaryFile('Validate-ShellGeneration.ps1');
    ExtractTemporaryFile('shell-generation-preflight.manifest');
    Script := ExpandConstant('{tmp}\Validate-ShellGeneration.ps1');
    Manifest := ExpandConstant('{tmp}\shell-generation-preflight.manifest');
  end else begin
    Script := ExpandConstant('{tmp}\Validate-ShellGeneration.ps1');
    Manifest := ExpandConstant('{#GenerationDir}\shell-generation.manifest');
  end;
  Args := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + Script +
    '" -InstallDirectory "' + ExpandConstant('{app}') + '" -Generation "{#ShellGeneration}" -Architecture "{#AppArch}" -ManifestPath "' + Manifest + '"';
  if Preflight then Args := Args + ' -Preflight';
  Result := ExecAndLogOutput(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Args,
    ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ExitCode, nil) and (ExitCode = 0);
end;

{ The captured child output is not logged: a failed helper or census may
  contain local context. Log only a fixed stage, launch result and exit code. }
function RunUninstallHelper(ScriptArgs, Stage: String): Boolean;
var ExitCode: Integer; Output: TExecOutput; Started: Boolean;
begin
  Result := False; Started := False; ExitCode := -1;
  try
    Started := ExecAndCaptureOutput(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), ScriptArgs,
      ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ExitCode, Output);
  except
    Log('CS_UNINSTALL helper_capture_exception stage=' + Stage);
    exit;
  end;
  if not Started then begin Log('CS_UNINSTALL helper_start_failed stage=' + Stage); exit; end;
  Log('CS_UNINSTALL helper_exit stage=' + Stage + ' code=' + IntToStr(ExitCode));
  if Output.Error then Log('CS_UNINSTALL helper_capture_unavailable stage=' + Stage);
  Result := ExitCode = 0;
end;

function ConfigureMachineShell(Preflight, Removing: Boolean): Boolean;
var
  Script, Args: String;
  ExitCode: Integer;
begin
  if IsUninstaller then Script := ExpandConstant('{app}\register-shell-machine.ps1') else begin
    if Preflight then ExtractTemporaryFile('register-shell-machine.ps1');
    Script := ExpandConstant('{tmp}\register-shell-machine.ps1');
  end;
  Args := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + Script +
    '" -InstallDirectory "' + ExpandConstant('{app}') + '" -ShellGeneration "{#ShellGeneration}" -Architecture "{#AppArch}"';
  if Preflight then Args := Args + ' -Preflight';
  if MachineExisting then Args := Args + ' -Existing';
  if Removing then Args := Args + ' -Remove';
  if IsUninstaller then begin
    if Removing then Result := RunUninstallHelper(Args, 'com-remove') else
      Result := RunUninstallHelper(Args, 'com-probe');
  end else Result := ExecAndLogOutput(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Args,
    ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ExitCode, nil) and (ExitCode = 0);
end;

function ConfigureMachineAdmission(Mode: String): Boolean;
var
  Script, Args: String;
  ExitCode: Integer;
begin
  if IsUninstaller then begin
    if Mode = 'FinishRemove' then Script := ExpandConstant('{tmp}\machine-registration-finalize.ps1') else
      Script := ExpandConstant('{app}\Initialize-MachineRegistration.ps1');
  end else begin
    Script := ExpandConstant('{tmp}\Initialize-MachineRegistration.ps1');
    if (Mode = 'Probe') and not FileExists(Script) then ExtractTemporaryFile('Initialize-MachineRegistration.ps1');
  end;
  Args := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + Script + '" -InstallDirectory "' + ExpandConstant('{app}') + '" -Generation "{#ShellGeneration}" -Mode ' + Mode;
  if IsUninstaller then Result := RunUninstallHelper(Args, 'admission-' + Mode) else
    Result := ExecAndLogOutput(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Args,
      ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ExitCode, nil) and (ExitCode = 0);
end;

function VerifyMachineFile(Name, Expected: String): Boolean;
var
  Path: String;
begin
  Result := False;
  Path := ExpandConstant('{app}\') + Name;
  try
    if FileExists(Path) then Result := CompareText(GetSHA256OfFile(Path), Expected) = 0;
  except
    Result := False;
  end;
end;

function VerifyMachineRoot(): Boolean;
begin
  Result := VerifyMachineFile('CloudSyncDesktop.exe', '{#MachineRootHash0}') and
    VerifyMachineFile('cloudsync.exe', '{#MachineRootHash1}') and
    VerifyMachineFile('cloudsync-mount-helper.exe', '{#MachineRootHash2}') and
    VerifyMachineFile('Microsoft.WindowsAppRuntime.Bootstrap.dll', '{#MachineRootHash3}') and
    VerifyMachineFile('WebView2Loader.dll', '{#MachineRootHash4}') and
    VerifyMachineFile('LICENSE', '{#MachineLicenseHash}') and
    VerifyMachineFile('Microsoft.Web.WebView2.Core.dll', '{#MachineRootHash5}');
#ifdef ResidentWorkerAvailable
  Result := Result and VerifyMachineFile('CloudSyncResidentWorker.exe', '{#MachineRootHash6}');
#endif
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ExitCode: Integer;
begin
  Result := '';
  if CompareText(ExpandConstant('{app}'), ExpandConstant('{autopf}\CloudSync')) <> 0 then
  begin
    Result := 'CloudSync machine setup requires the protected Program Files installation directory.';
    exit;
  end;
  MachineExisting := RegKeyExists(HKLM64, 'Software\CloudSync\MachineInstallV1');
  if not ConfigureMachineAdmission('Probe') then
  begin
    Result := 'Machine ownership or admission state is not qualified.';
    exit;
  end;
  if MachineExisting then
  begin
    if not AcquireAdmission() or not ConfigureMachineAdmission('Probe') then
    begin
      ReleaseAdmission();
      Result := 'CloudSync is in use or its machine admission lock is not ready.';
      exit;
    end;
  end;
  if not ConfigureMachineShell(True, False) or not VerifyShellGeneration(True) then
  begin
    ReleaseAdmission();
    Result := 'Machine generation preflight failed. Close CloudSync normally or resolve conflicting runtime files.';
    exit;
  end;
  if MachineExisting and not ConfigureMachineAdmission('BeginUpgrade') then
  begin
    ReleaseAdmission();
    Result := 'Could not safely enter machine maintenance.';
    exit;
  end;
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
begin
  if CurStep = ssPostInstall then
  begin
    if not VerifyMachineRoot() or not VerifyShellGeneration(False) or not ConfigureMachineShell(False, False) then
    begin
      ShellRegistrationFailed := True;
      RaiseException('Machine Explorer registration did not complete; existing component generations retained.');
    end;
    if not FileExists(ExpandConstant('{commonprograms}\CloudSync.lnk')) then
      CreateShellLink(ExpandConstant('{commonprograms}\CloudSync.lnk'), 'CloudSync', ExpandConstant('{app}\CloudSyncDesktop.exe'), '', ExpandConstant('{app}'), '', 0, SW_SHOWNORMAL);
    if WizardIsTaskSelected('desktopicon') and not FileExists(ExpandConstant('{commondesktop}\CloudSync.lnk')) then
      CreateShellLink(ExpandConstant('{commondesktop}\CloudSync.lnk'), 'CloudSync', ExpandConstant('{app}\CloudSyncDesktop.exe'), '', ExpandConstant('{app}'), '', 0, SW_SHOWNORMAL);
    if not ConfigureMachineAdmission('Complete') then
    begin
      ShellRegistrationFailed := True;
      RaiseException('Machine registration admission provisioning failed. The machine app remains unavailable until setup is qualified.');
    end;
  end;
end;

#include "MachineUninstallDiagnostics.iss.inc"

{ Do not change the prior success criterion (started and exit 0). Structured
  stdout is solely for diagnosis on refusal and cannot permit a nonzero exit. }
function RunMachineUninstallCensus(var Reason: String): Boolean;
var ExitCode, OwnerCount, ShellCount: Integer; Output: TExecOutput;
  Started, Parsed, Idle, Clear: Boolean;
begin
  Result := False; Started := False; ExitCode := -1;
  Reason := 'Could not verify sync roots and process state. Uninstall paused. Keep the workspaces and contact an administrator. / 无法核实同步根及进程状态，卸载已暂停。请保留工作区并联系管理员。';
  try
    Started := ExecAndCaptureOutput(ExpandConstant('{app}\cloudsync.exe'), 'machine-uninstall-census',
      ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, ExitCode, Output);
  except
    Log('CS_UNINSTALL census_capture_exception'); exit;
  end;
  if not Started then begin Log('CS_UNINSTALL census_start_failed'); exit; end;
  Log('CS_UNINSTALL census_exit code=' + IntToStr(ExitCode));
  Parsed := False;
  if not Output.Error and (GetArrayLength(Output.StdOut) = 1) then
    Parsed := ParseMachineCensus(Output.StdOut[0], OwnerCount, ShellCount, Idle, Clear);
  if Parsed then begin
    Log('CS_UNINSTALL census ' + MachineCensusSummary(OwnerCount, ShellCount, Idle));
    if (ExitCode <> 0) and not Clear then Reason := MachineCensusHoldMessage(OwnerCount, ShellCount, Idle);
  end else Log('CS_UNINSTALL census_structure_unavailable');
  Result := MachineCensusProcessSucceeded(Started, ExitCode);
end;

procedure MachineRemovalBlocked(Code, Reason: String);
begin
  ReleaseAdmission();
  Log('CS_UNINSTALL blocked stage=' + Code);
  if not UninstallSilent then MsgBox(Reason, mbError, MB_OK);
end;
function PrepareConfirmedMachineRemoval(): Boolean;
var Prior, Reason: String;
begin
  Result := False;
  if MachineRemovalStarted then exit; { Never replay a mutation phase. }
  MachineExisting := True;
#ifdef ResidentWorkerAvailable
  if not VerifyMachineFile('CloudSyncResidentWorker.exe', '{#MachineRootHash6}') then
  begin
    if not UninstallSilent then MsgBox('Resident Worker differs from this installer. Shared binaries were not removed.', mbError, MB_OK);
    exit;
  end;
#endif
  if not VerifyMachineFile('Initialize-MachineRegistration.ps1', '{#MachineProvisionHash}') or
     not VerifyMachineFile('register-shell-machine.ps1', '{#MachineRegistrationHash}') or
     not VerifyMachineFile('cloudsync.exe', '{#MachineRootHash1}') then begin
    MachineRemovalBlocked('maintenance-files', 'Maintenance components do not match this installation. Shared files were not removed; use the matching installer. / 维护组件与当前安装不一致。共享程序文件未移除，请使用匹配的安装程序。'); exit;
  end;
  if not RegQueryStringValue(HKLM64, 'Software\CloudSync\MachineInstallV1', 'ShellGeneration', Prior) or
     (Prior <> '{#ShellGeneration}') then begin
    MachineRemovalBlocked('generation', 'Could not verify ownership of this installation generation. Shared files were not removed. / 无法确认当前安装代际的所有权。共享程序文件未移除。'); exit;
  end;
  if not ConfigureMachineAdmission('Probe') then begin
    MachineRemovalBlocked('owner-probe-before-lock', 'Could not verify machine registration ownership or record integrity. Keep existing workspaces and contact an administrator. / 无法核实机器注册所有权或记录完整性。请保留工作区并联系管理员。'); exit;
  end;
  if not AcquireAdmission() then begin
    MachineRemovalBlocked('exclusive-admission', 'Could not acquire exclusive uninstall admission. CloudSync may still be running, or the lock could not be verified. Exit CloudSync normally before retrying. / 无法取得安全卸载专用锁。应用可能仍在运行，或锁文件无法核实。请正常退出后重试。'); exit;
  end;
  if not ConfigureMachineAdmission('Probe') then begin
    MachineRemovalBlocked('owner-probe-after-lock', 'Machine registration ownership could not be verified after exclusive admission. Shared files were not removed. / 取得专用锁后，机器注册所有权仍无法核实。共享程序文件未移除。'); exit;
  end;
  if not RunMachineUninstallCensus(Reason) then begin
    MachineRemovalBlocked('census', Reason); exit;
  end;
  if not ConfigureMachineShell(True, False) then begin
    MachineRemovalBlocked('com-probe', 'Could not verify Explorer component or shortcut ownership. Uninstall paused; shared files were not removed. / 无法确认资源管理器组件或快捷方式的所有权。卸载已暂停，共享程序文件未移除。'); exit;
  end;
  if not FileCopy(ExpandConstant('{app}\Initialize-MachineRegistration.ps1'), ExpandConstant('{tmp}\machine-registration-finalize.ps1'), True) or
     (CompareText(GetSHA256OfFile(ExpandConstant('{tmp}\machine-registration-finalize.ps1')), '{#MachineProvisionHash}') <> 0) then begin
    MachineRemovalBlocked('finalizer-copy', 'Could not verify the machine registration finalizer. Shared files were not removed. / 无法核实机器注册清理组件。共享程序文件未移除。'); exit;
  end;
  if not ConfigureMachineAdmission('BeginRemove') then begin
    MachineRemovalBlocked('begin-remove', 'Machine registration could not safely enter removal. Existing files are retained; do not manually delete unknown records. / 机器注册无法安全进入移除阶段，现有文件保留。请勿手动删除未知记录。'); exit;
  end;
  if not ConfigureMachineShell(False, True) then begin
    MachineRemovalBlocked('com-remove', 'Explorer component removal did not complete. Existing files remain; user workspace data was not removed. / 资源管理器组件移除未完成。现有文件保留，未移除用户工作区数据。'); exit;
  end;
  { Retain the exclusive admission handle through file removal. }
  MachineRemovalStarted := True;
  Result := True;
end;
{ Inno 6.7.4 invokes InitializeUninstall BEFORE the standard confirmation
  and mutex cancellation prompts. Keep this startup callback non-mutating.
  usUninstall follows that confirmation and app mutex check and immediately
  precedes PerformUninstall. Abort is fatal in usUninstall per Inno docs. }
function InitializeUninstall(): Boolean;
begin
  Result := SilentMaintenanceMayProceed(UninstallSilent);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    { Same exact file/ownership/exclusive/census/COM preflight and removal.
      There is no direct owned-root unregister or cross-user data operation. }
    if not PrepareConfirmedMachineRemoval() then
    begin
      Log('Confirmed machine removal could not proceed safely; file removal aborted.');
      Abort;
    end;
  end;
  if (CurUninstallStep = usPostUninstall) and MachineRemovalStarted then
  begin
    ReleaseAdmission();
    if not ConfigureMachineAdmission('FinishRemove') then
    begin
      Log('Machine state cleanup pending; admission remains closed and no unknown entries were removed.');
      if not UninstallSilent then MsgBox('CloudSync components were unregistered, but machine state cleanup could not be completed safely. Some owned files may also remain until a natural Windows restart.', mbInformation, MB_OK);
    end;
  end;
end;
