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
; ISPP has no BLAKE3. The sole platform bootstrap pin authenticates
; the verifier itself. All payload and script pins come from build.ps1.
#define MachineEnginePin GetSHA256OfFile(MachineBlake3Tool)
#ifdef ResidentWorkerAvailable
#ifndef SignBuild
#error Resident Worker requires production signing
#endif
#endif
#ifdef SelectionSettingsAvailable
#ifndef SelectionSettingsPairReceipt
#error Exact externally qualified selection settings receipt required
#endif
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
DefaultDirName={autopf}\CloudSync
UsePreviousAppDir=no
DefaultGroupName=CloudSync
DisableProgramGroupPage=yes
DisableDirPage=yes
PrivilegesRequired=admin
ChangesAssociations=yes
; Machine installer patches the outer SetupLdr manifest to requireAdministrator in build.ps1.
; Never offer a per-user/non-admin override for this machine installer.
PrivilegesRequiredOverridesAllowed=
UsePreviousPrivileges=no
LanguageDetectionMethod=uilanguage
ShowLanguageDialog=yes
UsePreviousLanguage=no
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
LZMAUseSeparateProcess=yes
LZMANumBlockThreads=12
VersionInfoVersion={#AppVersion}
VersionInfoDescription=CloudSync Desktop Setup
VersionInfoCompany=CloudSync
VersionInfoProductName=CloudSync
Uninstallable=yes
SetupLogging=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "chinesesimplified"; MessagesFile: "languages\ChineseSimplified.isl"

[Messages]
english.AdminPrivilegesRequired=Windows did not supply an enabled administrator token after the elevation request. Setup cannot proceed. If you already approved the Windows prompt, check the account elevation policy or contact your administrator. Do not disable User Account Control.
chinesesimplified.AdminPrivilegesRequired=Windows 未提供有效的管理员令牌，安装无法继续。如果您已同意系统权限提升提示，请核实账户提升策略或联系管理员。请勿关闭用户账户控制。

[CustomMessages]
english.DialogCloseOccupying=Close the listed CloudSync processes?
chinesesimplified.DialogCloseOccupying=关闭列出的 CloudSync 占用进程？
english.DialogCloseOccupyingTitle=CloudSync Setup
chinesesimplified.DialogCloseOccupyingTitle=CloudSync 安装程序
english.DialogOccupancyExpand=Show process details
chinesesimplified.DialogOccupancyExpand=查看进程详情
english.DialogOccupancyCollapse=Hide process details
chinesesimplified.DialogOccupancyCollapse=收起进程详情
english.DialogOccupancyUnavailable=Could not open the process confirmation. No processes were terminated. Close the occupying programs manually and try again.
chinesesimplified.DialogOccupancyUnavailable=无法打开进程确认窗口，未终止任何进程。请手动关闭占用程序后重试。
english.DialogUninstallPaused=CloudSync removal paused
chinesesimplified.DialogUninstallPaused=CloudSync 卸载已暂停
english.DialogRemovalPending=CloudSync cleanup is pending
chinesesimplified.DialogRemovalPending=CloudSync 清理尚未完成
english.ProtectedPath=CloudSync machine setup requires the protected Program Files installation directory.
chinesesimplified.ProtectedPath=CloudSync 全局安装必须使用受保护的 Program Files 安装目录。
english.OwnerAdmission=Machine ownership or admission state is not qualified.
chinesesimplified.OwnerAdmission=无法核实计算机安装所有权或准入状态，安装已暂停。
english.BusyAdmission=CloudSync is in use or its machine admission lock is not ready.
chinesesimplified.BusyAdmission=CloudSync 正在使用，或计算机级准入锁尚未就绪。请正常退出后重试。
english.GenerationPreflight=Machine generation preflight failed. Close CloudSync normally or resolve conflicting runtime files.
chinesesimplified.GenerationPreflight=安装代际预检失败。请正常退出 CloudSync 或处理冲突的运行时文件。
english.OccupancyPromptHeader=Detected %1 processes using CloudSync or locking its files.
chinesesimplified.OccupancyPromptHeader=检测到 %1 个正在使用 CloudSync 或占用其文件的进程。
english.OccupancyPromptAsk=Setup can close these processes (force-stop when needed) and continue. Select No to cancel.
chinesesimplified.OccupancyPromptAsk=安装程序可以关闭这些进程（必要时强制结束）后继续安装。选择“否”可取消。
english.OccupancyNonKillNote=(System process such as explorer.exe will not be auto-killed; please close its open folder or restart it if needed.)
chinesesimplified.OccupancyNonKillNote=（注：explorer.exe 等系统进程不会自动强杀，如仅其占用请先关闭对应文件夹窗口或手动处理。）
english.OccupancyUserDeclined=Installation canceled because occupying processes are still running:
chinesesimplified.OccupancyUserDeclined=已取消安装，以下占用进程仍在运行：
english.OccupancyKillFailed=Some occupying processes could not be terminated automatically. Please close them manually and retry:
chinesesimplified.OccupancyKillFailed=以下占用进程未能自动结束，请手动关闭后重试：
english.PreflightDetailPrefix=Details:
chinesesimplified.PreflightDetailPrefix=详细原因：
english.PreflightTitle=Preparing CloudSync installation
chinesesimplified.PreflightTitle=正在准备 CloudSync 安装
english.PreflightDescription=Please wait while setup checks the installation and required components.
chinesesimplified.PreflightDescription=正在检查安装环境和所需组件，请稍候。
english.PreflightPath=Checking the installation directory…
chinesesimplified.PreflightPath=正在检查安装目录…
english.PreflightOccupancy=Checking for running processes and occupied files…
chinesesimplified.PreflightOccupancy=正在检查运行中的进程及文件占用…
english.PreflightClosing=Closing the approved processes…
chinesesimplified.PreflightClosing=正在关闭已确认的占用进程…
english.PreflightOccupancyRecheck=Checking whether files are still occupied…
chinesesimplified.PreflightOccupancyRecheck=正在复查文件占用…
english.PreflightAcl=Checking installation permissions…
chinesesimplified.PreflightAcl=正在检查安装路径权限…
english.PreflightAclFix=Repairing installation permissions…
chinesesimplified.PreflightAclFix=正在修复安装路径权限…
english.PreflightAdmission=Checking machine installation ownership…
chinesesimplified.PreflightAdmission=正在检查计算机级安装所有权…
english.PreflightLock=Checking the installation lock…
chinesesimplified.PreflightLock=正在检查安装准入锁…
english.PreflightShell=Checking File Explorer integration…
chinesesimplified.PreflightShell=正在检查资源管理器组件…
english.PreflightGeneration=Checking installed component versions…
chinesesimplified.PreflightGeneration=正在检查已安装组件版本…
english.PreflightCleanup=Cleaning obsolete installation components…
chinesesimplified.PreflightCleanup=正在清理旧版安装组件…
english.PreflightMaintenance=Preparing to replace installation components…
chinesesimplified.PreflightMaintenance=正在准备更新安装组件…
english.PreflightWait=This step may take a few moments.
chinesesimplified.PreflightWait=此步骤可能需要一点时间。
english.AclFixFailed=Setup could not automatically fix all path permission issues:
chinesesimplified.AclFixFailed=安装程序未能自动修复全部路径权限问题：
english.RootCrtTransition=This installer contains a different app-local Visual C++ runtime from the existing installation. Setup has not overwritten it. Closing CloudSync and retrying alone will not resolve this mismatch. Use a matching installer or request a supported runtime transition.
chinesesimplified.RootCrtTransition=此安装包的应用专用 Visual C++ 运行库与现有安装不同。安装程序未覆盖该运行库；仅退出 CloudSync 后重试无法解决此差异。请使用匹配的安装包，或申请受支持的运行库过渡方案。
english.BeginMaintenance=Could not safely enter machine maintenance.
chinesesimplified.BeginMaintenance=无法安全进入计算机级维护状态。
english.RuntimeInstalling=Installing Windows App Runtime 1.8...
chinesesimplified.RuntimeInstalling=正在安装 Windows App Runtime 1.8…
english.RuntimeStartFailed=Could not start the Windows App Runtime installer.
chinesesimplified.RuntimeStartFailed=无法启动 Windows App Runtime 安装程序。
english.RuntimeFailed=Windows App Runtime installation failed (code %1).
chinesesimplified.RuntimeFailed=Windows App Runtime 安装失败（退出码 %1）。
english.ExplorerRegistrationFailed=Machine Explorer registration did not complete; existing component generations retained.
chinesesimplified.ExplorerRegistrationFailed=资源管理器组件注册未完成，现有组件代际已保留。
english.AdmissionProvisionFailed=Machine registration admission provisioning failed. The machine app remains unavailable until setup is qualified.
chinesesimplified.AdmissionProvisionFailed=计算机级注册准入配置失败；安装得到核实前，应用仍不可用。
english.CensusUnknown=Could not verify sync roots and process state. Uninstall paused. Keep the workspaces and contact an administrator.
chinesesimplified.CensusUnknown=无法核实同步根及进程状态，卸载已暂停。请保留工作区并联系管理员。
english.WorkerMismatch=Resident Worker differs from this installer. Shared binaries were not removed.
chinesesimplified.WorkerMismatch=Resident Worker 与此安装器不一致，共享程序文件未移除。
english.MaintenanceFiles=Maintenance components do not match this installation. Shared files were not removed; use the matching installer.
chinesesimplified.MaintenanceFiles=维护组件与当前安装不一致。共享程序文件未移除，请使用匹配的安装程序。
english.GenerationUnknown=Could not verify ownership of this installation generation. Shared files were not removed.
chinesesimplified.GenerationUnknown=无法确认当前安装代际的所有权，共享程序文件未移除。
english.OwnerProbe=Could not verify machine registration ownership or record integrity. Keep existing workspaces and contact an administrator.
chinesesimplified.OwnerProbe=无法核实计算机级注册所有权或记录完整性。请保留工作区并联系管理员。
english.ExclusiveAdmission=Could not acquire exclusive uninstall admission. CloudSync may still be running, or the lock could not be verified. Exit CloudSync normally before retrying.
chinesesimplified.ExclusiveAdmission=无法取得安全卸载专用锁。应用可能仍在运行，或锁文件无法核实。请正常退出后重试。
english.OwnerProbeLocked=Machine registration ownership could not be verified after exclusive admission. Shared files were not removed.
chinesesimplified.OwnerProbeLocked=取得专用锁后仍无法核实计算机级注册所有权，共享程序文件未移除。
english.COMProbe=Could not verify Explorer component or shortcut ownership. Uninstall paused; shared files were not removed.
chinesesimplified.COMProbe=无法确认资源管理器组件或快捷方式的所有权。卸载已暂停，共享程序文件未移除。
english.FinalizerCopy=Could not verify the machine registration finalizer. Shared files were not removed.
chinesesimplified.FinalizerCopy=无法核实计算机级注册清理组件，共享程序文件未移除。
english.BeginRemoveFailed=Machine registration could not safely enter removal. Existing files are retained; do not manually delete unknown records.
chinesesimplified.BeginRemoveFailed=计算机级注册无法安全进入移除阶段，现有文件保留。请勿手动删除未知记录。
english.COMRemoveFailed=Explorer component removal did not complete. Existing files remain; user workspace data was not removed.
chinesesimplified.COMRemoveFailed=资源管理器组件移除未完成，现有文件保留，未移除用户工作区数据。
english.FinishRemovePending=CloudSync components were unregistered, but machine state cleanup could not be completed safely. Some owned files may also remain until a natural Windows restart.
chinesesimplified.FinishRemovePending=CloudSync 组件已反注册，但无法安全完成计算机级状态清理。部分已确认归属的文件可能需等待 Windows 自然重启后移除。
english.CensusPaused=Uninstall paused. Shared application files have not been removed.
chinesesimplified.CensusPaused=卸载已暂停，共享程序文件尚未移除。
english.CensusShell=Explorer sync root registrations remaining: %1. Each owning user should open CloudSync and safely disconnect the workspace.
chinesesimplified.CensusShell=仍有 %1 个 CloudSync 资源管理器同步根注册。请由对应用户打开 CloudSync，安全断开其工作区。
english.CensusOwner=Pending registration owner records: %1. The owning users should finish disconnecting or recovering; do not delete unknown workspaces.
chinesesimplified.CensusOwner=仍有 %1 个待处理的注册所有者记录。请由原用户完成断开或恢复，不要删除未知工作区。
english.CensusBusy=CloudSync processes are still running. Exit the application, sync and mount processes normally.
chinesesimplified.CensusBusy=仍有 CloudSync 进程运行。请正常退出应用、同步和挂载进程。
english.RepairEvidenceHold=Existing or unverifiable CloudSync machine registration evidence was detected. Setup paused without deleting or overwriting existing records. Keep existing workspaces and resolve or complete the prior installation before retrying.
chinesesimplified.RepairEvidenceHold=检测到现有或无法核实的 CloudSync 计算机级注册证据。安装已暂停，未删除或覆盖任何现有记录。请保留现有工作区，并在处理或完成原有安装后重试。
english.RepairCleanupFailed=Legacy installation cleanup could not be verified. Setup paused without modifying machine registration state.
chinesesimplified.RepairCleanupFailed=无法核实旧版安装清理结果，安装已暂停，未修改计算机级注册状态。
english.DesktopShortcut=Create a desktop shortcut for all users
chinesesimplified.DesktopShortcut=为所有用户创建桌面快捷方式
english.LaunchAfterInstall=Launch CloudSync
chinesesimplified.LaunchAfterInstall=启动 CloudSync
english.RestartExplorerAfterInstall=Restart Windows Explorer to apply CloudSync context menu and icon changes
chinesesimplified.RestartExplorerAfterInstall=重启 Windows 资源管理器以立即应用 CloudSync 右键菜单与图标更新

[Tasks]
Name: "desktopicon"; Description: "{cm:DesktopShortcut}"; Flags: unchecked

[Files]
Source: "{#StageDir}\CloudSyncDesktop.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\cloudsync.exe"; DestDir: "{app}"; Flags: ignoreversion
#ifdef SelectionSettingsAvailable
Source: "{#StageDir}\CloudSyncSelectionSettings.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SelectionSettingsPairReceipt}"; DestDir: "{tmp}"; DestName: "selection-settings-pair.txt"; Flags: dontcopy
#endif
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
Source: "{#MachineBlake3Tool}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#MachineBlake3Tool}"; DestDir: "{tmp}"; Flags: dontcopy
Source: "InstallerBlake3.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "InstallerBlake3.ps1"; DestDir: "{tmp}"; Flags: dontcopy
Source: "Validate-ShellGeneration.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "Validate-ShellGeneration.ps1"; DestDir: "{tmp}"; Flags: dontcopy
#endif
Source: "register-shell-machine.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "register-shell-machine.ps1"; DestDir: "{tmp}"; Flags: dontcopy
Source: "Initialize-MachineRegistration.ps1"; DestDir: "{tmp}"; Flags: dontcopy
Source: "Initialize-MachineRegistration.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "selection-settings-package-guard.ps1"; DestDir: "{tmp}"; Flags: dontcopy
Source: "selection-settings-package-guard.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\unmount-drives.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "Repair-UserShellShadow.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "Repair-UserShellShadow.ps1"; DestDir: "{tmp}"; Flags: dontcopy
Source: "Restart-Explorer.ps1"; DestDir: "{app}"; Flags: ignoreversion
#ifdef ModernMenuPackageAvailable
Source: "{#StageDir}\CloudSync.ModernMenu.msix"; DestDir: "{app}"; Flags: ignoreversion
Source: "Register-ModernMenu-Unsigned.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "Register-ModernMenu-Unsigned.ps1"; DestDir: "{tmp}"; Flags: dontcopy
#endif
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

[Run]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File ""{app}\Repair-UserShellShadow.ps1"" -Quiet"; Flags: runhidden waituntilterminated runasoriginaluser skipifsilent
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File ""{app}\Restart-Explorer.ps1"""; Description: "{cm:RestartExplorerAfterInstall}"; Flags: runhidden waituntilterminated postinstall runasoriginaluser skipifsilent unchecked
Filename: "{app}\CloudSyncDesktop.exe"; Parameters: "--installer-launch"; Description: "{cm:LaunchAfterInstall}"; Flags: nowait postinstall runasoriginaluser skipifsilent

#include "CpuPreflight.iss.inc"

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
  HkcuShadowCleaned: Boolean;
  ModernMenuRegistered: Boolean;
  AdmissionHandle: THandle;
  AdmissionLocked: Boolean;
  MachineRemovalStarted: Boolean;
  SetupFailureHelper: String;
  SetupFailureChildExit: Integer;
  SetupFailureDetail: String;
  PreflightPage: TOutputMarqueeProgressWizardPage;
  PreflightVisible: Boolean;

function CSGetCurrentProcessId(): DWORD;
external 'GetCurrentProcessId@kernel32.dll stdcall';

function CSGetFileAttributes(Name: String): DWORD;
external 'GetFileAttributesW@kernel32.dll stdcall';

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
  Result := InstallerCpuSupported();
  if not Result then exit;
  Result := SilentMaintenanceMayProceed(WizardSilent);
end;

procedure InitializeWizard();
begin
  if not WizardSilent then
    PreflightPage := CreateOutputMarqueeProgressPage(CustomMessage('PreflightTitle'),
      CustomMessage('PreflightDescription'));
end;

{ The existing synchronous Inno child calls pump wizard messages while
  waiting. Paint the phase before each child starts; the marquee conveys
  unknown duration, not an invented completion percentage. }
procedure SetPreflightStatus(MessageKey: String);
begin
  if not PreflightVisible then exit;
  PreflightPage.SetText(CustomMessage(MessageKey), CustomMessage('PreflightWait'));
  PreflightPage.Msg1Label.Refresh;
  PreflightPage.Msg2Label.Refresh;
  WizardForm.Update;
end;

procedure BeginPreflightProgress();
begin
  if WizardSilent then exit;
  PreflightVisible := True;
  PreflightPage.SetText(CustomMessage('PreflightPath'), CustomMessage('PreflightWait'));
  PreflightPage.Show;
  PreflightPage.Animate;
  PreflightPage.Msg1Label.Refresh;
  PreflightPage.Msg2Label.Refresh;
  PreflightPage.ProgressBar.Refresh;
  WizardForm.Update;
end;

procedure EndPreflightProgress();
begin
  if not PreflightVisible then exit;
  PreflightVisible := False;
  PreflightPage.Hide;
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

{ Install preparation diagnostic only; the existing helper execution and
  success criterion are unchanged. Record only the first failed helper. }
procedure ResetSetupFailure();
begin
  SetupFailureHelper := 'none';
  SetupFailureChildExit := -1;
  SetupFailureDetail := '';
end;

procedure LogSetupBlocked(Stage: String);
begin
  Log('CS_SETUP blocked stage=' + Stage + ' helper=' + SetupFailureHelper + ' child_exit=' + IntToStr(SetupFailureChildExit));
end;

procedure CaptureSetupHelperLine(const S: String; const Error, FirstLine: Boolean);
var
  Trimmed: String;
begin
  Log(S);
  Trimmed := Trim(S);
  if (Trimmed <> '') and (SetupFailureDetail = '') then
  begin
    if Error or (Pos('CS_GENERATION_VERIFY_FAILURE', Trimmed) > 0) or (Pos('At ', Trimmed) <> 1) then
      SetupFailureDetail := Trimmed;
  end;
end;

function RunSetupHelper(Args, Helper: String): Boolean;
var ExitCode: Integer; Started: Boolean;
begin
  ExitCode := -1;
  SetupFailureDetail := '';
  Started := ExecAndLogOutput(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Args,
    ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ExitCode, @CaptureSetupHelperLine);
  Result := Started and (ExitCode = 0);
  if not Result and (SetupFailureHelper = 'none') then
  begin
    SetupFailureHelper := Helper;
    if Started then SetupFailureChildExit := ExitCode;
  end;
end;

function WriteOccupancyHelperScript(ScriptPath: String): Boolean;
var
  S: String;
begin
  S :=
    'param([string]$Action="Scan",[string]$InstallDir="",[string]$Pids="",[int]$InstallerPid=0)' + #13#10 +
    '$ErrorActionPreference="SilentlyContinue"' + #13#10 +
    '$critical=@("system","idle","smss","csrss","wininit","winlogon","services","lsass","svchost","dwm","registry","memory compression")' + #13#10 +
    '$ownNames=@("cloudsyncdesktop","cloudsyncshellhost","cloudsync","cloudsync-mount-helper","nwafu-captcha","cloudsyncselectionsettings","cloudsyncresidentworker")' + #13#10 +
    'if($Action -eq "Kill"){' + #13#10 +
    '  $targets=@($Pids.Split(",") | ForEach-Object { $n=0; if([int]::TryParse($_.Trim(),[ref]$n) -and $n -gt 4 -and $n -ne $PID -and $n -ne $InstallerPid){ $n } } | Sort-Object -Unique)' + #13#10 +
    '  $procs=@()' + #13#10 +
    '  foreach($id in $targets){' + #13#10 +
    '    $p=Get-Process -Id $id -ErrorAction SilentlyContinue' + #13#10 +
    '    if($p -and ($critical -notcontains $p.ProcessName.ToLowerInvariant()) -and $p.ProcessName.ToLowerInvariant() -ne "explorer"){' + #13#10 +
    '      try{ [void]$p.CloseMainWindow() }catch{}' + #13#10 +
    '      $procs+=$p' + #13#10 +
    '    }' + #13#10 +
    '  }' + #13#10 +
    '  if($procs.Count){ Start-Sleep -Milliseconds 1200 }' + #13#10 +
    '  foreach($p in $procs){' + #13#10 +
    '    try{ if(-not $p.HasExited){ Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }catch{}' + #13#10 +
    '  }' + #13#10 +
    '  $deadline=[DateTime]::UtcNow.AddSeconds(5)' + #13#10 +
    '  while([DateTime]::UtcNow -lt $deadline){' + #13#10 +
    '    $alive=@($procs | Where-Object { try{ -not $_.HasExited }catch{ $false } })' + #13#10 +
    '    if($alive.Count -eq 0){ break }' + #13#10 +
    '    Start-Sleep -Milliseconds 200' + #13#10 +
    '  }' + #13#10 +
    '  $left=@($targets | Where-Object { $null -ne (Get-Process -Id $_ -ErrorAction SilentlyContinue) })' + #13#10 +
    '  if($left.Count -eq 0){ Write-Output "KILLED_OK" } else { Write-Output ("STILL_ALIVE|" + ($left -join ",")) }' + #13#10 +
    '  exit 0' + #13#10 +
    '}' + #13#10 +
    '$found=@{}' + #13#10 +
    'function Add-Hit([int]$id,[string]$name,[string]$tag,[string]$path){' + #13#10 +
    '  if($id -le 4 -or $id -eq $PID -or $id -eq $InstallerPid){ return }' + #13#10 +
    '  $low=if($name){ $name.ToLowerInvariant() }else{ "" }' + #13#10 +
    '  if($critical -contains $low){ return }' + #13#10 +
    '  if(-not $path){ try{ $p=Get-Process -Id $id -ErrorAction SilentlyContinue; if($p){ if(-not $name){$name=$p.ProcessName}; $path=$p.MainModule.FileName } }catch{} }' + #13#10 +
    '  if(-not $name){ $name="pid-$id" }' + #13#10 +
    '  $killable=if($name.ToLowerInvariant() -eq "explorer"){"NONKILL"}else{"KILLABLE"}' + #13#10 +
    '  $cleanPath=if($path){ ($path -replace "[\r\n|]"," ") }else{ "" }' + #13#10 +
    '  if($found.ContainsKey($id)){' + #13#10 +
    '    if($found[$id].Tags -notcontains $tag){ $found[$id].Tags += $tag }' + #13#10 +
    '    if((-not $found[$id].Path) -and $cleanPath){ $found[$id].Path = $cleanPath }' + #13#10 +
    '  }else{' + #13#10 +
    '    $found[$id]=[pscustomobject]@{ Id=$id; Name=($name -replace "[\r\n|]"," "); Killable=$killable; Tags=@($tag); Path=$cleanPath }' + #13#10 +
    '  }' + #13#10 +
    '}' + #13#10 +
    'foreach($p in @(Get-Process -Name "CloudSyncDesktop","CloudSyncShellHost","cloudsync","cloudsync-mount-helper","nwafu-captcha","CloudSyncSelectionSettings","CloudSyncResidentWorker" -ErrorAction SilentlyContinue)){' + #13#10 +
    '  $ep=""; try{$ep=$p.MainModule.FileName}catch{}' + #13#10 +
    '  Add-Hit $p.Id $p.ProcessName "CLOUDSYNC" $ep' + #13#10 +
    '}' + #13#10 +
    '$base=if($InstallDir){ [IO.Path]::GetFullPath($InstallDir).TrimEnd("\") }else{ "" }' + #13#10 +
    '$genPrefix=if($base){ $base + "\shell-generations\" }else{ "" }' + #13#10 +
    '$lockFiles=[Collections.Generic.List[string]]::new()' + #13#10 +
    'if($base -and (Test-Path -LiteralPath $base -PathType Container)){' + #13#10 +
    '  foreach($f in @(Get-ChildItem -LiteralPath $base -File -ErrorAction SilentlyContinue | Select-Object -First 128)){ $lockFiles.Add($f.FullName) }' + #13#10 +
    '  $toolsDir=Join-Path $base "tools"' + #13#10 +
    '  if(Test-Path -LiteralPath $toolsDir -PathType Container){' + #13#10 +
    '    foreach($f in @(Get-ChildItem -LiteralPath $toolsDir -File -Recurse -ErrorAction SilentlyContinue | Select-Object -First 128)){ $lockFiles.Add($f.FullName) }' + #13#10 +
    '  }' + #13#10 +
    '  foreach($w in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)){' + #13#10 +
    '    if($w.ExecutablePath -and $w.ExecutablePath.StartsWith($base + "\", [StringComparison]::OrdinalIgnoreCase)){' + #13#10 +
    '      Add-Hit ([int]$w.ProcessId) ([IO.Path]::GetFileNameWithoutExtension($w.Name)) "INSTALL_DIR" $w.ExecutablePath' + #13#10 +
    '    }' + #13#10 +
    '  }' + #13#10 +
    '}' + #13#10 +
    '$admLock=Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)) "CloudSync\MachineRegistrationV1\admission.lock"' + #13#10 +
    'if(Test-Path -LiteralPath $admLock -PathType Leaf){ $lockFiles.Add($admLock) }' + #13#10 +
    'if($lockFiles.Count -gt 0){' + #13#10 +
    '  try{' + #13#10 +
    '    $rmSrc=@"' + #13#10 +
    'using System; using System.Collections.Generic; using System.Runtime.InteropServices;' + #13#10 +
    'public static class CsRmProbe {' + #13#10 +
    '  [StructLayout(LayoutKind.Sequential)] struct RM_UNIQUE_PROCESS { public int dwProcessId; public System.Runtime.InteropServices.ComTypes.FILETIME ProcessStartTime; }' + #13#10 +
    '  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct RM_PROCESS_INFO { public RM_UNIQUE_PROCESS Process; [MarshalAs(UnmanagedType.ByValTStr, SizeConst=256)] public string strAppName; [MarshalAs(UnmanagedType.ByValTStr, SizeConst=64)] public string strServiceShortName; public int ApplicationType; public uint AppStatus; public uint TSSessionId; [MarshalAs(UnmanagedType.Bool)] public bool bRestartable; }' + #13#10 +
    '  [DllImport("rstrtmgr.dll", CharSet=CharSet.Unicode)] static extern int RmStartSession(out uint h, int f, string k);' + #13#10 +
    '  [DllImport("rstrtmgr.dll")] static extern int RmEndSession(uint h);' + #13#10 +
    '  [DllImport("rstrtmgr.dll", CharSet=CharSet.Unicode)] static extern int RmRegisterResources(uint h, uint nFiles, string[] rgsFilenames, uint nApps, RM_UNIQUE_PROCESS[] rgApps, uint nSvc, string[] rgsSvc);' + #13#10 +
    '  [DllImport("rstrtmgr.dll")] static extern int RmGetList(uint h, out uint needed, ref uint count, [In, Out] RM_PROCESS_INFO[] info, ref uint reasons);' + #13#10 +
    '  public static int[] FindLockers(string[] paths){' + #13#10 +
    '    uint h=0; if(RmStartSession(out h,0,Guid.NewGuid().ToString("N"))!=0) return new int[0];' + #13#10 +
    '    try{' + #13#10 +
    '      if(RmRegisterResources(h,(uint)paths.Length,paths,0,null,0,null)!=0) return new int[0];' + #13#10 +
    '      uint needed=0,count=0,reasons=0; int rc=RmGetList(h,out needed,ref count,null,ref reasons);' + #13#10 +
    '      if(rc==234 && needed>0){ count=needed; var arr=new RM_PROCESS_INFO[count]; if(RmGetList(h,out needed,ref count,arr,ref reasons)==0){ var list=new List<int>(); for(int i=0;i<count;i++) list.Add(arr[i].Process.dwProcessId); return list.ToArray(); } }' + #13#10 +
    '      return new int[0];' + #13#10 +
    '    }finally{ RmEndSession(h); }' + #13#10 +
    '  }' + #13#10 +
    '}' + #13#10 +
    '"@' + #13#10 +
    '    Add-Type -TypeDefinition $rmSrc -ErrorAction Stop' + #13#10 +
    '    foreach($lid in [CsRmProbe]::FindLockers($lockFiles.ToArray())){' + #13#10 +
    '      $p=Get-Process -Id $lid -ErrorAction SilentlyContinue' + #13#10 +
    '      $nm=if($p){$p.ProcessName}else{"pid-$lid"}' + #13#10 +
    '      if($p -and $nm.ToLowerInvariant() -eq "dllhost" -and $base){' + #13#10 +
    '        $hasGenMod=$false; $hasRootMod=$false' + #13#10 +
    '        try{' + #13#10 +
    '          foreach($m in @($p.Modules)){' + #13#10 +
    '            $fn=$m.FileName' + #13#10 +
    '            if($fn -and $fn.StartsWith($base + "\", [StringComparison]::OrdinalIgnoreCase)){' + #13#10 +
    '              if($fn.StartsWith($genPrefix, [StringComparison]::OrdinalIgnoreCase)){ $hasGenMod=$true }else{ $hasRootMod=$true; break }' + #13#10 +
    '            }' + #13#10 +
    '          }' + #13#10 +
    '        }catch{}' + #13#10 +
    '        if($hasGenMod -and -not $hasRootMod){ continue }' + #13#10 +
    '      }' + #13#10 +
    '      $ep=""; try{if($p){$ep=$p.MainModule.FileName}}catch{}' + #13#10 +
    '      Add-Hit $lid $nm "FILE_LOCK" $ep' + #13#10 +
    '    }' + #13#10 +
    '  }catch{}' + #13#10 +
    '}' + #13#10 +
    'if($found.Count -eq 0){ Write-Output "NONE"; exit 0 }' + #13#10 +
    'foreach($item in ($found.Values | Sort-Object { if($_.Killable -eq "KILLABLE"){0}else{1} }, Name, Id)){' + #13#10 +
    '  Write-Output ("{0}|{1}|{2}|{3}|{4}" -f $item.Id,$item.Name,$item.Killable,($item.Tags -join ","),$item.Path)' + #13#10 +
    '}' + #13#10 +
    'exit 0' + #13#10;
  Result := SaveStringToFile(ScriptPath, S, False);
end;

procedure ParseOccupancyLines(const Lines: TArrayOfString; var Count: Integer; var KillablePids, DisplayList: String; var HasNonKill: Boolean);
var
  I, P1, P2, P3, P4, Shown: Integer;
  Line, Rest, PidStr, NameStr, KillFlag, TagStr, PathStr: String;
begin
  Count := 0;
  Shown := 0;
  KillablePids := '';
  DisplayList := '';
  HasNonKill := False;
  for I := 0 to GetArrayLength(Lines) - 1 do
  begin
    Line := Trim(Lines[I]);
    if (Line = '') or (Line = 'NONE') then continue;
    P1 := Pos('|', Line);
    if P1 <= 0 then continue;
    PidStr := Copy(Line, 1, P1 - 1);
    Rest := Copy(Line, P1 + 1, Length(Line));
    P2 := Pos('|', Rest);
    if P2 <= 0 then continue;
    NameStr := Copy(Rest, 1, P2 - 1);
    Rest := Copy(Rest, P2 + 1, Length(Rest));
    P3 := Pos('|', Rest);
    if P3 <= 0 then continue;
    KillFlag := Copy(Rest, 1, P3 - 1);
    Rest := Copy(Rest, P3 + 1, Length(Rest));
    P4 := Pos('|', Rest);
    if P4 <= 0 then continue;
    TagStr := Copy(Rest, 1, P4 - 1);
    PathStr := Copy(Rest, P4 + 1, Length(Rest));
    Count := Count + 1;
    if KillFlag = 'KILLABLE' then
    begin
      if KillablePids <> '' then KillablePids := KillablePids + ',';
      KillablePids := KillablePids + PidStr;
    end else
      HasNonKill := True;
    { The 15-row cap is display-only: +N denotes omitted rows, while
      KillablePids still includes every killable entry from the scan. }
    if Shown < 15 then
    begin
      Shown := Shown + 1;
      if DisplayList <> '' then DisplayList := DisplayList + #13#10;
      DisplayList := DisplayList + '• ' + NameStr + ' (PID ' + PidStr + ') [' + TagStr + ']';
      if PathStr <> '' then
        DisplayList := DisplayList + #13#10 + '   ' + PathStr;
    end;
  end;
  if Count > Shown then
    DisplayList := DisplayList + #13#10 + '... (+' + IntToStr(Count - Shown) + ')';
end;

{ Inno Setup 6 is a 32-bit process even in 64-bit install mode.
  TASKDIALOGCONFIG is packed in the Windows SDK: 24 DWORD slots, 96 bytes
  in x86. Keep the full native record and fail closed for another ABI. }
type
  TCSOccupancyTaskDialog = record
    cbSize, Owner, Instance, Flags, CommonButtons, Title, MainIcon,
    Instruction, Content, ButtonCount, Buttons, DefaultButton,
    RadioCount, RadioButtons, DefaultRadio, Verification, ExpandedInfo,
    ExpandedText, CollapsedText, FooterIcon, Footer, Callback, CallbackData,
    Width: DWORD;
  end;

function CSDialogAlloc(Flags, Bytes: DWORD): DWORD;
  external 'LocalAlloc@kernel32.dll stdcall';
function CSDialogFree(Memory: DWORD): DWORD;
  external 'LocalFree@kernel32.dll stdcall';
function CSDialogCopyText(Destination: DWORD; Text: String): DWORD;
  external 'lstrcpyW@kernel32.dll stdcall';
function CSOccupancyTaskDialog(var Config: TCSOccupancyTaskDialog;
  var Button: Integer; Radio, Verification: DWORD): LongInt;
  external 'TaskDialogIndirect@comctl32.dll stdcall delayload';

function CSDialogString(Text: String): DWORD;
begin
  Result := CSDialogAlloc(0, (Length(Text) + 1) * 2);
  if Result = 0 then RaiseException('TaskDialog string allocation failed');
  try
    if CSDialogCopyText(Result, Text) = 0 then
      RaiseException('TaskDialog string copy failed');
  except
    CSDialogFree(Result);
    RaiseException('TaskDialog string copy failed');
  end;
end;

function ConfirmOccupancyDetails(Owner: HWND; Instruction, Summary, Details: String;
  var Available: Boolean): Boolean;
var
  Config: TCSOccupancyTaskDialog;
  Button: Integer;
begin
  Result := False;
  Available := False;
  if (SizeOf(Owner) <> 4) or (SizeOf(Config) <> 96) then exit;
  { Explicitly initialize every native slot: no callback or hidden state. }
  Config.cbSize := SizeOf(Config);
  Config.Owner := Owner;
  Config.Instance := 0;
  Config.Flags := $0008; { TDF_ALLOW_DIALOG_CANCELLATION; initially collapsed }
  Config.CommonButtons := $0006; { TDCBF_YES_BUTTON or TDCBF_NO_BUTTON }
  Config.Title := 0;
  Config.MainIcon := $FFFF; { TD_WARNING_ICON (MAKEINTRESOURCEW(-1)) }
  Config.Instruction := 0;
  Config.Content := 0;
  Config.ButtonCount := 0;
  Config.Buttons := 0;
  Config.DefaultButton := IDNO;
  Config.RadioCount := 0;
  Config.RadioButtons := 0;
  Config.DefaultRadio := 0;
  Config.Verification := 0;
  Config.ExpandedInfo := 0;
  Config.ExpandedText := 0;
  Config.CollapsedText := 0;
  Config.FooterIcon := 0;
  Config.Footer := 0;
  Config.Callback := 0;
  Config.CallbackData := 0;
  Config.Width := 0;
  try
    try
      Config.Title := CSDialogString(CustomMessage('DialogCloseOccupyingTitle'));
      Config.Instruction := CSDialogString(Instruction);
      Config.Content := CSDialogString(Summary);
      Config.ExpandedInfo := CSDialogString(Details);
      Config.ExpandedText := CSDialogString(CustomMessage('DialogOccupancyCollapse'));
      Config.CollapsedText := CSDialogString(CustomMessage('DialogOccupancyExpand'));
      Button := IDNO;
      Available := CSOccupancyTaskDialog(Config, Button, 0, 0) = 0;
      Result := Available and (Button = IDYES);
    except
      Available := False;
      Result := False;
      Log('CloudSync: native occupancy confirmation unavailable.');
    end;
  finally
    if Config.Title <> 0 then CSDialogFree(Config.Title);
    if Config.Instruction <> 0 then CSDialogFree(Config.Instruction);
    if Config.Content <> 0 then CSDialogFree(Config.Content);
    if Config.ExpandedInfo <> 0 then CSDialogFree(Config.ExpandedInfo);
    if Config.ExpandedText <> 0 then CSDialogFree(Config.ExpandedText);
    if Config.CollapsedText <> 0 then CSDialogFree(Config.CollapsedText);
  end;
end;

function ResolveOccupyingProcessesInteractive(var AbortReason: String): Boolean;
var
  ScriptPath, Args, KillablePids, DisplayList, PromptText: String;
  ExitCode, FoundCount, AfterCount: Integer;
  HasNonKill, AfterNonKill, DialogAvailable: Boolean;
  Output: TExecOutput;
begin
  Result := True;
  AbortReason := '';
  if WizardSilent then exit;
  ScriptPath := ExpandConstant('{tmp}\cs-occupancy-check.ps1');
  if not WriteOccupancyHelperScript(ScriptPath) then exit;
  SetPreflightStatus('PreflightOccupancy');
  try
    Args := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ScriptPath +
      '" -Action Scan -InstallDir "' + ExpandConstant('{app}') + '" -InstallerPid ' + IntToStr(CSGetCurrentProcessId());
    ExitCode := -1;
    if not ExecAndCaptureOutput(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Args,
      ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ExitCode, Output) or (ExitCode <> 0) then exit;
    ParseOccupancyLines(Output.StdOut, FoundCount, KillablePids, DisplayList, HasNonKill);
    if FoundCount = 0 then exit;
    if KillablePids = '' then
    begin
      AbortReason := CustomMessage('OccupancyKillFailed') + #13#10#13#10 + DisplayList + #13#10#13#10 + CustomMessage('OccupancyNonKillNote');
      Result := False;
      exit;
    end;
    PromptText := FmtMessage(CustomMessage('OccupancyPromptHeader'), [IntToStr(FoundCount)]) + #13#10#13#10 +
      CustomMessage('OccupancyPromptAsk');
    if HasNonKill then
      PromptText := PromptText + #13#10#13#10 + CustomMessage('OccupancyNonKillNote');
    if not ConfirmOccupancyDetails(WizardForm.Handle, CustomMessage('DialogCloseOccupying'), PromptText, DisplayList, DialogAvailable) then
    begin
      if DialogAvailable then
        AbortReason := CustomMessage('OccupancyUserDeclined') + #13#10#13#10 + DisplayList
      else
      begin
        AbortReason := CustomMessage('DialogOccupancyUnavailable');
        TaskDialogMsgBox(CustomMessage('DialogCloseOccupying'), AbortReason, mbError, MB_OK, [], 0);
      end;
      Result := False;
      exit;
    end;
    SetPreflightStatus('PreflightClosing');
    Args := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ScriptPath +
      '" -Action Kill -Pids "' + KillablePids + '" -InstallerPid ' + IntToStr(CSGetCurrentProcessId());
    ExitCode := -1;
    ExecAndCaptureOutput(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Args,
      ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ExitCode, Output);
    SetPreflightStatus('PreflightOccupancyRecheck');
    Args := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ScriptPath +
      '" -Action Scan -InstallDir "' + ExpandConstant('{app}') + '" -InstallerPid ' + IntToStr(CSGetCurrentProcessId());
    ExitCode := -1;
    if ExecAndCaptureOutput(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Args,
      ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ExitCode, Output) and (ExitCode = 0) then
    begin
      ParseOccupancyLines(Output.StdOut, AfterCount, KillablePids, DisplayList, AfterNonKill);
      if KillablePids <> '' then
      begin
        AbortReason := CustomMessage('OccupancyKillFailed') + #13#10#13#10 + DisplayList;
        Result := False;
        exit;
      end;
    end;
  finally
    DeleteFile(ScriptPath);
  end;
end;

function WriteAclPreflightHelperScript(ScriptPath: String): Boolean;
var
  S: String;
begin
  S :=
    'param([string]$Action="Scan",[string]$InstallDir="")' + #13#10 +
    '$ErrorActionPreference="Stop"' + #13#10 +
    '$trusted=@("S-1-5-18","S-1-5-32-544","S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")' + #13#10 +
    '$adminSid=[Security.Principal.SecurityIdentifier]::new("S-1-5-32-544")' + #13#10 +
    '$systemSid=[Security.Principal.SecurityIdentifier]::new("S-1-5-18")' + #13#10 +
    '$usersSid=[Security.Principal.SecurityIdentifier]::new("S-1-5-32-545")' + #13#10 +
    '$writeMask=[Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership' + #13#10 +
    '$writeBits=([int]$writeMask) -bor 0x50000000' + #13#10 +
    '$readExec=[Security.AccessControl.FileSystemRights]::ReadAndExecute -bor [Security.AccessControl.FileSystemRights]::Synchronize' + #13#10 +
    '$secAll=[Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group -bor [Security.AccessControl.AccessControlSections]::Access' + #13#10 +
    '$secOwner=[Security.AccessControl.AccessControlSections]::Owner' + #13#10 +
    '$secAccess=[Security.AccessControl.AccessControlSections]::Access' + #13#10 +
    '$base=[IO.Path]::GetFullPath($InstallDir).TrimEnd("\")' + #13#10 +
    '$parent=[IO.Path]::GetDirectoryName($base)' + #13#10 +
    '$shortcutPaths=@((Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonPrograms)) "CloudSync.lnk"),(Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonDesktopDirectory)) "CloudSync.lnk"))' + #13#10 +
    '$paths=[Collections.Generic.List[string]]::new()' + #13#10 +
    '$seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)' + #13#10 +
    'function Add-Target([string]$tp){ if($tp -and (Test-Path -LiteralPath $tp) -and $seen.Add($tp)){ $paths.Add($tp) } }' + #13#10 +
    'Add-Target $parent' + #13#10 +
    'Add-Target $base' + #13#10 +
    'if(Test-Path -LiteralPath $base -PathType Container){' + #13#10 +
    '  foreach($m in @(Get-ChildItem -LiteralPath $base -Force -ErrorAction SilentlyContinue)){' + #13#10 +
    '    if(-not ($m.Attributes -band [IO.FileAttributes]::ReparsePoint) -and -not [string]::Equals($m.Name,"shell-generations",[StringComparison]::OrdinalIgnoreCase)){ Add-Target $m.FullName }' + #13#10 +
    '  }' + #13#10 +
    '}' + #13#10 +
    '$genRoot=Join-Path $base "shell-generations"' + #13#10 +
    'Add-Target $genRoot' + #13#10 +
    'if(Test-Path -LiteralPath $genRoot -PathType Container){' + #13#10 +
    '  foreach($g in @(Get-ChildItem -LiteralPath $genRoot -Force -ErrorAction SilentlyContinue)){' + #13#10 +
    '    if(-not ($g.Attributes -band [IO.FileAttributes]::ReparsePoint)){' + #13#10 +
    '      Add-Target $g.FullName' + #13#10 +
    '      if($g.PSIsContainer){' + #13#10 +
    '        foreach($f in @(Get-ChildItem -LiteralPath $g.FullName -Force -ErrorAction SilentlyContinue)){' + #13#10 +
    '          if(-not ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)){ Add-Target $f.FullName }' + #13#10 +
    '        }' + #13#10 +
    '      }' + #13#10 +
    '    }' + #13#10 +
    '  }' + #13#10 +
    '}' + #13#10 +
    'foreach($sp in $shortcutPaths){ Add-Target $sp }' + #13#10 +
    'function Get-PathAcl($item,$sec){' + #13#10 +
    '  if($PSVersionTable.PSEdition -eq "Desktop"){ return $item.GetAccessControl($sec) }' + #13#10 +
    '  return [IO.FileSystemAclExtensions]::GetAccessControl($item,$sec)' + #13#10 +
    '}' + #13#10 +
    'function Set-PathAcl($item,$acl){' + #13#10 +
    '  if($PSVersionTable.PSEdition -eq "Desktop"){ $item.SetAccessControl($acl) }' + #13#10 +
    '  else{ [IO.FileSystemAclExtensions]::SetAccessControl($item,$acl) }' + #13#10 +
    '}' + #13#10 +
    'function Test-BadAce($ace){' + #13#10 +
    '  if($ace.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow){ return $false }' + #13#10 +
    '  $sid=$ace.IdentityReference.Value' + #13#10 +
    '  if($trusted -contains $sid){ return $false }' + #13#10 +
    '  $inhOnly=($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0' + #13#10 +
    '  if($inhOnly -and $sid -eq "S-1-3-0"){ return $false }' + #13#10 +
    '  return (([int]$ace.FileSystemRights) -band $writeBits) -ne 0' + #13#10 +
    '}' + #13#10 +
    'function Find-Issues([string]$p){' + #13#10 +
    '  $out=[Collections.Generic.List[string]]::new()' + #13#10 +
    '  $item=Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue' + #13#10 +
    '  if($null -eq $item -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){ return $out }' + #13#10 +
    '  $acl=Get-PathAcl $item $secAll' + #13#10 +
    '  $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value' + #13#10 +
    '  if($trusted -notcontains $owner){' + #13#10 +
    '    $nm=try{ ([Security.Principal.SecurityIdentifier]::new($owner)).Translate([Security.Principal.NTAccount]).Value }catch{ $owner }' + #13#10 +
    '    $out.Add(("OWNER|{0}|{1} ({2})|Owner" -f $p,$nm,$owner))' + #13#10 +
    '  }' + #13#10 +
    '  foreach($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){' + #13#10 +
    '    if(Test-BadAce $ace){' + #13#10 +
    '      $sid=$ace.IdentityReference.Value' + #13#10 +
    '      $nm=try{ $ace.IdentityReference.Translate([Security.Principal.NTAccount]).Value }catch{ $sid }' + #13#10 +
    '      $out.Add(("WRITE|{0}|{1} ({2})|{3}" -f $p,$nm,$sid,$ace.FileSystemRights))' + #13#10 +
    '    }' + #13#10 +
    '  }' + #13#10 +
    '  return $out' + #13#10 +
    '}' + #13#10 +
    'if($Action -eq "Scan"){' + #13#10 +
    '  $all=[Collections.Generic.List[string]]::new()' + #13#10 +
    '  foreach($p in $paths){ foreach($line in (Find-Issues $p)){ $all.Add($line) } }' + #13#10 +
    '  if($all.Count -eq 0){ Write-Output "CLEAN" } else { foreach($l in $all){ Write-Output $l } }' + #13#10 +
    '  exit 0' + #13#10 +
    '}' + #13#10 +
    '$privSrc=@"' + #13#10 +
    'using System; using System.Runtime.InteropServices;' + #13#10 +
    'public static class CsAclPriv {' + #13#10 +
    '  [StructLayout(LayoutKind.Sequential, Pack=1)] struct LUID { public uint Low; public int High; }' + #13#10 +
    '  [StructLayout(LayoutKind.Sequential, Pack=1)] struct TP { public int Count; public LUID Luid; public int Attr; }' + #13#10 +
    '  [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr p, uint acc, out IntPtr tok);' + #13#10 +
    '  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool LookupPrivilegeValue(string host, string name, out LUID luid);' + #13#10 +
    '  [DllImport("advapi32.dll", SetLastError=true)] static extern bool AdjustTokenPrivileges(IntPtr tok, bool dis, ref TP tp, int len, IntPtr prev, IntPtr ret);' + #13#10 +
    '  [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();' + #13#10 +
    '  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);' + #13#10 +
    '  public static void Enable(string name){' + #13#10 +
    '    IntPtr tok; if(!OpenProcessToken(GetCurrentProcess(), 0x28, out tok)) return;' + #13#10 +
    '    try { LUID l; if(!LookupPrivilegeValue(null, name, out l)) return; TP tp = new TP{ Count=1, Luid=l, Attr=2 }; AdjustTokenPrivileges(tok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero); }' + #13#10 +
    '    finally { CloseHandle(tok); }' + #13#10 +
    '  }' + #13#10 +
    '}' + #13#10 +
    '"@' + #13#10 +
    'try{ Add-Type -TypeDefinition $privSrc -ErrorAction Stop; [CsAclPriv]::Enable("SeTakeOwnershipPrivilege"); [CsAclPriv]::Enable("SeRestorePrivilege"); [CsAclPriv]::Enable("SeSecurityPrivilege") }catch{}' + #13#10 +
    '$targetExe=Join-Path $base "CloudSyncDesktop.exe"' + #13#10 +
    'function Test-OwnedShortcut([string]$sp){' + #13#10 +
    '  $isShort=$false; foreach($cand in $shortcutPaths){ if([string]::Equals($cand,$sp,[StringComparison]::OrdinalIgnoreCase)){ $isShort=$true; break } }' + #13#10 +
    '  if(-not $isShort){ return $false }' + #13#10 +
    '  try{' + #13#10 +
    '    $ws=New-Object -ComObject WScript.Shell' + #13#10 +
    '    try{' + #13#10 +
    '      $lnk=$ws.CreateShortcut($sp)' + #13#10 +
    '      try{ return ([string]::Equals($lnk.TargetPath,$targetExe,[StringComparison]::OrdinalIgnoreCase) -and -not $lnk.Arguments) }' + #13#10 +
    '      finally{ [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($lnk) }' + #13#10 +
    '    }finally{ [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($ws) }' + #13#10 +
    '  }catch{ return $false }' + #13#10 +
    '}' + #13#10 +
    'foreach($p in $paths){' + #13#10 +
    '  if((Find-Issues $p).Count -eq 0){ continue }' + #13#10 +
    '  try{' + #13#10 +
    '    $item=Get-Item -LiteralPath $p -Force' + #13#10 +
    '    if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){ continue }' + #13#10 +
    '    $origOwner=(Get-PathAcl $item $secOwner).GetOwner([Security.Principal.SecurityIdentifier])' + #13#10 +
    '    $restoreOwner=if($trusted -contains $origOwner.Value){ $origOwner }else{ $adminSid }' + #13#10 +
    '    $tookOwner=$false' + #13#10 +
    '    if($origOwner.Value -ne $adminSid.Value){' + #13#10 +
    '      try{' + #13#10 +
    '        $ownAcl=if($item.PSIsContainer){ [Security.AccessControl.DirectorySecurity]::new() }else{ [Security.AccessControl.FileSecurity]::new() }' + #13#10 +
    '        $ownAcl.SetOwner($adminSid)' + #13#10 +
    '        Set-PathAcl $item $ownAcl' + #13#10 +
    '        $tookOwner=$true' + #13#10 +
    '      }catch{}' + #13#10 +
    '    }' + #13#10 +
    '    if(-not $item.PSIsContainer -and (Test-OwnedShortcut $p)){' + #13#10 +
    '      $newSec=[Security.AccessControl.FileSecurity]::new()' + #13#10 +
    '      $newSec.SetAccessRuleProtection($true,$false)' + #13#10 +
    '      foreach($entry in @(@($systemSid,0x1f01ff),@($adminSid,0x1f01ff),@($usersSid,0x1200a9))){' + #13#10 +
    '        $newSec.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($entry[0],[Security.AccessControl.FileSystemRights]$entry[1],[Security.AccessControl.InheritanceFlags]::None,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow))' + #13#10 +
    '      }' + #13#10 +
    '      Set-PathAcl $item $newSec' + #13#10 +
    '    }else{' + #13#10 +
    '      $dacl=Get-PathAcl $item $secAccess' + #13#10 +
    '      $inhBad=@($dacl.GetAccessRules($false,$true,[Security.Principal.SecurityIdentifier]) | Where-Object { Test-BadAce $_ })' + #13#10 +
    '      if($inhBad.Count -gt 0 -and -not $dacl.AreAccessRulesProtected){' + #13#10 +
    '        $dacl.SetAccessRuleProtection($true,$true)' + #13#10 +
    '        Set-PathAcl $item $dacl' + #13#10 +
    '        $dacl=Get-PathAcl $item $secAccess' + #13#10 +
    '      }' + #13#10 +
    '      $expBad=@($dacl.GetAccessRules($true,$false,[Security.Principal.SecurityIdentifier]) | Where-Object { Test-BadAce $_ })' + #13#10 +
    '      if($expBad.Count -gt 0){' + #13#10 +
    '        $needUsersRead=$false' + #13#10 +
    '        foreach($br in $expBad){' + #13#10 +
    '          [void]$dacl.RemoveAccessRuleSpecific($br)' + #13#10 +
    '          $raw=[int]$br.FileSystemRights' + #13#10 +
    '          $hadRead=(($raw -band 0x30020089) -ne 0) -or ($raw -lt 0)' + #13#10 +
    '          if($hadRead){' + #13#10 +
    '            if($br.IdentityReference.Value -in @("S-1-5-32-545","S-1-15-2-1","S-1-15-2-2")){' + #13#10 +
    '              $ro=[Security.AccessControl.FileSystemAccessRule]::new($br.IdentityReference,$readExec,$br.InheritanceFlags,$br.PropagationFlags,[Security.AccessControl.AccessControlType]::Allow)' + #13#10 +
    '              $dacl.AddAccessRule($ro)' + #13#10 +
    '            }else{ $needUsersRead=$true }' + #13#10 +
    '          }' + #13#10 +
    '        }' + #13#10 +
    '        if($needUsersRead){' + #13#10 +
    '          $hasUsers=@($dacl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object { $_.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and $_.IdentityReference.Value -eq "S-1-5-32-545" -and -not ($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and (([int]$_.FileSystemRights) -band 0x1200a9) -eq 0x1200a9 }).Count -gt 0' + #13#10 +
    '          if(-not $hasUsers){' + #13#10 +
    '            $iflags=if($item.PSIsContainer){ [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit }else{ [Security.AccessControl.InheritanceFlags]::None }' + #13#10 +
    '            $dacl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($usersSid,$readExec,$iflags,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow))' + #13#10 +
    '          }' + #13#10 +
    '        }' + #13#10 +
    '        Set-PathAcl $item $dacl' + #13#10 +
    '      }' + #13#10 +
    '    }' + #13#10 +
    '    if($tookOwner -and $restoreOwner.Value -ne $adminSid.Value){' + #13#10 +
    '      try{' + #13#10 +
    '        $ownBack=if($item.PSIsContainer){ [Security.AccessControl.DirectorySecurity]::new() }else{ [Security.AccessControl.FileSecurity]::new() }' + #13#10 +
    '        $ownBack.SetOwner($restoreOwner)' + #13#10 +
    '        Set-PathAcl $item $ownBack' + #13#10 +
    '      }catch{}' + #13#10 +
    '    }' + #13#10 +
    '  }catch{' + #13#10 +
    '    $msg=($_.Exception.Message -replace "[\r\n|]+"," ")' + #13#10 +
    '    Write-Output ("ERR|{0}|FixError|{1}" -f $p,$msg)' + #13#10 +
    '  }' + #13#10 +
    '}' + #13#10 +
    '$rem=[Collections.Generic.List[string]]::new()' + #13#10 +
    'foreach($p in $paths){ foreach($line in (Find-Issues $p)){ $rem.Add($line) } }' + #13#10 +
    'if($rem.Count -eq 0){ Write-Output "FIXED_OK" } else { foreach($l in $rem){ Write-Output $l } }' + #13#10 +
    'exit 0' + #13#10;
  Result := SaveStringToFile(ScriptPath, S, False);
end;

procedure ParseAclIssueLines(const Lines: TArrayOfString; var Count: Integer; var DisplayList: String);
var
  I, P1, P2, P3, Shown: Integer;
  Line, Rest, KindStr, PathStr, AcctStr, RightsStr: String;
begin
  Count := 0;
  Shown := 0;
  DisplayList := '';
  for I := 0 to GetArrayLength(Lines) - 1 do
  begin
    Line := Trim(Lines[I]);
    if (Line = '') or (Line = 'CLEAN') or (Line = 'FIXED_OK') then continue;
    P1 := Pos('|', Line);
    if P1 <= 0 then continue;
    KindStr := Copy(Line, 1, P1 - 1);
    Rest := Copy(Line, P1 + 1, Length(Line));
    P2 := Pos('|', Rest);
    if P2 <= 0 then continue;
    PathStr := Copy(Rest, 1, P2 - 1);
    Rest := Copy(Rest, P2 + 1, Length(Rest));
    P3 := Pos('|', Rest);
    if P3 <= 0 then continue;
    AcctStr := Copy(Rest, 1, P3 - 1);
    RightsStr := Copy(Rest, P3 + 1, Length(Rest));
    Count := Count + 1;
    if Shown < 15 then
    begin
      Shown := Shown + 1;
      if DisplayList <> '' then DisplayList := DisplayList + #13#10;
      DisplayList := DisplayList + '• ' + PathStr + #13#10 + '   [' + KindStr + '] ' + AcctStr + ' — ' + RightsStr;
    end;
  end;
  if Count > Shown then
    DisplayList := DisplayList + #13#10 + '... (+' + IntToStr(Count - Shown) + ')';
end;

function AutoTightenMachineAclsSilent(var AbortReason: String): Boolean;
var
  ScriptPath, Args, DisplayList: String;
  ExitCode, IssueCount, AfterCount: Integer;
  Output: TExecOutput;
begin
  Result := True;
  AbortReason := '';
  if WizardSilent then exit;
  SetPreflightStatus('PreflightAcl');
  ScriptPath := ExpandConstant('{tmp}\cs-acl-check.ps1');
  if not WriteAclPreflightHelperScript(ScriptPath) then exit;
  try
    Args := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ScriptPath +
      '" -Action Scan -InstallDir "' + ExpandConstant('{app}') + '"';
    ExitCode := -1;
    if not ExecAndCaptureOutput(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Args,
      ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ExitCode, Output) or (ExitCode <> 0) then exit;
    ParseAclIssueLines(Output.StdOut, IssueCount, DisplayList);
    if IssueCount = 0 then exit;
    SetPreflightStatus('PreflightAclFix');
    Args := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ScriptPath +
      '" -Action Fix -InstallDir "' + ExpandConstant('{app}') + '"';
    ExitCode := -1;
    if not ExecAndCaptureOutput(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Args,
      ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ExitCode, Output) or (ExitCode <> 0) then
    begin
      AbortReason := CustomMessage('AclFixFailed') + #13#10#13#10 + DisplayList;
      Result := False;
      exit;
    end;
    ParseAclIssueLines(Output.StdOut, AfterCount, DisplayList);
    if AfterCount > 0 then
    begin
      AbortReason := CustomMessage('AclFixFailed') + #13#10#13#10 + DisplayList;
      Result := False;
      exit;
    end;
  finally
    DeleteFile(ScriptPath);
  end;
end;

function WriteCleanPriorInstallHelperScript(ScriptPath: String): Boolean;
var
  S: String;
begin
  { Strictly fresh/legacy Program Files cleanup ONLY.
    Before any mutation (process stop, registry delete, shortcut delete, or
    Program Files delete), strictly verify that BOTH HKLM64 machine authority
    (Software\CloudSync\MachineInstallV1 and Software\CloudSync) AND
    ProgramData\CloudSync are genuinely absent. Any existing item, reparse
    point, non-directory, or read/enumeration/security failure emits
    HOLD|<reason> and exits 41 with zero mutations. ProgramData\CloudSync is
    NEVER deleted here; absence is re-verified right before RESET_OK. }
  S :=
    'param(' + #13#10 +
    '  [string]$InstallDir="",' + #13#10 +
    '  [switch]$FixtureMode,' + #13#10 +
    '  [string]$FixtureRoot="",' + #13#10 +
    '  [string]$FixtureProgramDataRoot="",' + #13#10 +
    '  [string]$FixtureRegistryParentPath="",' + #13#10 +
    '  [string]$FixtureRaceCreateProgramData=""' + #13#10 +
    ')' + #13#10 +
    '$ErrorActionPreference="Stop"' + #13#10 +
    'function Emit-Hold([string]$Reason){' + #13#10 +
    '  Write-Output ("HOLD|" + $Reason)' + #13#10 +
    '  exit 41' + #13#10 +
    '}' + #13#10 +
    'if(-not $InstallDir){ Emit-Hold "install_dir_missing" }' + #13#10 +
    '$base=[IO.Path]::GetFullPath($InstallDir).TrimEnd("\")' + #13#10 +
    'if($FixtureMode){' + #13#10 +
    '  if(-not $FixtureRoot -or -not $FixtureProgramDataRoot -or -not $FixtureRegistryParentPath){ Emit-Hold "fixture_args_missing" }' + #13#10 +
    '  $tempRoot=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd("\") + "\"' + #13#10 +
    '  $fixRoot=[IO.Path]::GetFullPath($FixtureRoot).TrimEnd("\")' + #13#10 +
    '  if(-not $fixRoot.StartsWith($tempRoot,[StringComparison]::OrdinalIgnoreCase)){ Emit-Hold "fixture_root_outside_temp" }' + #13#10 +
    '  $fixItem=Get-Item -LiteralPath $fixRoot -Force -ErrorAction Stop' + #13#10 +
    '  if(-not $fixItem.PSIsContainer -or ($fixItem.Attributes -band [IO.FileAttributes]::ReparsePoint)){ Emit-Hold "fixture_root_invalid" }' + #13#10 +
    '  $fixPrefix=$fixRoot + "\"' + #13#10 +
    '  $pd=[IO.Path]::GetFullPath($FixtureProgramDataRoot).TrimEnd("\")' + #13#10 +
    '  if(-not $base.StartsWith($fixPrefix,[StringComparison]::OrdinalIgnoreCase) -or -not $pd.StartsWith($fixPrefix,[StringComparison]::OrdinalIgnoreCase)){ Emit-Hold "fixture_path_outside_root" }' + #13#10 +
    '  $authorityParentPath=$FixtureRegistryParentPath.Trim().Trim("\")' + #13#10 +
    '  if(-not $authorityParentPath.StartsWith("Software\CloudSyncRepairTest\",[StringComparison]::OrdinalIgnoreCase) -or $authorityParentPath.Contains("..")){ Emit-Hold "fixture_registry_outside_sandbox" }' + #13#10 +
    '  $authorityKeyPath=$authorityParentPath + "\MachineInstallV1"' + #13#10 +
    '  $regHive=[Microsoft.Win32.RegistryHive]::CurrentUser' + #13#10 +
    '  $expected=$base' + #13#10 +
    '}else{' + #13#10 +
    '  if($FixtureRoot -or $FixtureProgramDataRoot -or $FixtureRegistryParentPath -or $FixtureRaceCreateProgramData){ Emit-Hold "unexpected_fixture_args" }' + #13#10 +
    '  $expected=[IO.Path]::GetFullPath((Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)) "CloudSync")).TrimEnd("\")' + #13#10 +
    '  if(-not [string]::Equals($base,$expected,[StringComparison]::OrdinalIgnoreCase)){ Emit-Hold "install_dir_outside_program_files" }' + #13#10 +
    '  $pd=[IO.Path]::GetFullPath((Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)) "CloudSync")).TrimEnd("\")' + #13#10 +
    '  $regHive=[Microsoft.Win32.RegistryHive]::LocalMachine' + #13#10 +
    '  $authorityParentPath="Software\CloudSync"' + #13#10 +
    '  $authorityKeyPath="Software\CloudSync\MachineInstallV1"' + #13#10 +
    '}' + #13#10 +
    'function Assert-AuthorityAbsent([string]$Phase){' + #13#10 +
    '  $hiveKey=$null' + #13#10 +
    '  try{' + #13#10 +
    '    $hiveKey=[Microsoft.Win32.RegistryKey]::OpenBaseKey($regHive,[Microsoft.Win32.RegistryView]::Registry64)' + #13#10 +
    '  }catch{' + #13#10 +
    '    Emit-Hold ($Phase + "_registry_hive_unreadable")' + #13#10 +
    '  }' + #13#10 +
    '  try{' + #13#10 +
    '    $ak=$null' + #13#10 +
    '    try{' + #13#10 +
    '      $ak=$hiveKey.OpenSubKey($authorityKeyPath,$false)' + #13#10 +
    '    }catch{' + #13#10 +
    '      Emit-Hold ($Phase + "_machine_authority_unreadable")' + #13#10 +
    '    }' + #13#10 +
    '    if($null -ne $ak){' + #13#10 +
    '      $ak.Dispose()' + #13#10 +
    '      Emit-Hold ($Phase + "_machine_authority_exists")' + #13#10 +
    '    }' + #13#10 +
    '    $pk=$null' + #13#10 +
    '    try{' + #13#10 +
    '      $pk=$hiveKey.OpenSubKey($authorityParentPath,$false)' + #13#10 +
    '    }catch{' + #13#10 +
    '      Emit-Hold ($Phase + "_machine_authority_parent_unreadable")' + #13#10 +
    '    }' + #13#10 +
    '    if($null -ne $pk){' + #13#10 +
    '      $pk.Dispose()' + #13#10 +
    '      Emit-Hold ($Phase + "_machine_authority_parent_exists")' + #13#10 +
    '    }' + #13#10 +
    '  }finally{' + #13#10 +
    '    if($null -ne $hiveKey){ $hiveKey.Dispose() }' + #13#10 +
    '  }' + #13#10 +
    '}' + #13#10 +
    'function Assert-ProgramDataAbsent([string]$Phase){' + #13#10 +
    '  $pdParent=[IO.Path]::GetDirectoryName($pd)' + #13#10 +
    '  $pdLeaf=[IO.Path]::GetFileName($pd)' + #13#10 +
    '  if(-not $pdParent -or -not $pdLeaf){ Emit-Hold ($Phase + "_programdata_path_invalid") }' + #13#10 +
    '  $parentItem=$null' + #13#10 +
    '  try{' + #13#10 +
    '    $parentItem=Get-Item -LiteralPath $pdParent -Force -ErrorAction Stop' + #13#10 +
    '  }catch{' + #13#10 +
    '    Emit-Hold ($Phase + "_programdata_parent_unreadable")' + #13#10 +
    '  }' + #13#10 +
    '  if(-not $parentItem.PSIsContainer -or ($parentItem.Attributes -band [IO.FileAttributes]::ReparsePoint)){' + #13#10 +
    '    Emit-Hold ($Phase + "_programdata_parent_invalid")' + #13#10 +
    '  }' + #13#10 +
    '  try{' + #13#10 +
    '    $parentEntries=@(Get-ChildItem -LiteralPath $pdParent -Force -ErrorAction Stop)' + #13#10 +
    '  }catch{' + #13#10 +
    '    Emit-Hold ($Phase + "_programdata_parent_unenumerable")' + #13#10 +
    '  }' + #13#10 +
    '  foreach($pe in $parentEntries){' + #13#10 +
    '    if([string]::Equals($pe.Name,$pdLeaf,[StringComparison]::OrdinalIgnoreCase)){' + #13#10 +
    '      if($pe.Attributes -band [IO.FileAttributes]::ReparsePoint){ Emit-Hold ($Phase + "_programdata_reparse_point") }' + #13#10 +
    '      if(-not $pe.PSIsContainer){ Emit-Hold ($Phase + "_programdata_not_directory") }' + #13#10 +
    '      Emit-Hold ($Phase + "_programdata_exists")' + #13#10 +
    '    }' + #13#10 +
    '  }' + #13#10 +
    '  $pdItem=$null' + #13#10 +
    '  try{' + #13#10 +
    '    $pdItem=Get-Item -LiteralPath $pd -Force -ErrorAction Stop' + #13#10 +
    '  }catch [System.Management.Automation.ItemNotFoundException]{' + #13#10 +
    '    return' + #13#10 +
    '  }catch{' + #13#10 +
    '    Emit-Hold ($Phase + "_programdata_unreadable")' + #13#10 +
    '  }' + #13#10 +
    '  if($null -ne $pdItem){' + #13#10 +
    '    if($pdItem.Attributes -band [IO.FileAttributes]::ReparsePoint){ Emit-Hold ($Phase + "_programdata_reparse_point") }' + #13#10 +
    '    if(-not $pdItem.PSIsContainer){ Emit-Hold ($Phase + "_programdata_not_directory") }' + #13#10 +
    '    Emit-Hold ($Phase + "_programdata_exists")' + #13#10 +
    '  }' + #13#10 +
    '}' + #13#10 +
    'Assert-AuthorityAbsent "precheck"' + #13#10 +
    'Assert-ProgramDataAbsent "precheck"' + #13#10 +
    '$baseItem=$null' + #13#10 +
    'try{' + #13#10 +
    '  $baseItem=Get-Item -LiteralPath $base -Force -ErrorAction Stop' + #13#10 +
    '}catch [System.Management.Automation.ItemNotFoundException]{' + #13#10 +
    '  $baseItem=$null' + #13#10 +
    '}catch{' + #13#10 +
    '  Emit-Hold "install_dir_unreadable"' + #13#10 +
    '}' + #13#10 +
    'if($null -ne $baseItem -and ($baseItem.Attributes -band [IO.FileAttributes]::ReparsePoint)){' + #13#10 +
    '  Emit-Hold "install_dir_reparse_point"' + #13#10 +
    '}' + #13#10 +
    'if(-not $FixtureMode){' + #13#10 +
    '  foreach($pn in @("CloudSyncDesktop","CloudSyncShellHost","cloudsync","cloudsync-mount-helper","CloudSyncSelectionSettings","CloudSyncResidentWorker")){' + #13#10 +
    '    Get-Process -Name $pn -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue' + #13#10 +
    '  }' + #13#10 +
    '  $reg=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)' + #13#10 +
    '  try{' + #13#10 +
    '    foreach($s in @("40","41","42","43","44","45","46","47","48","50")){ $reg.DeleteSubKeyTree("Software\Classes\CLSID\{c41ee697-c171-4b53-bc66-d48830897a"+$s+"}",$false) }' + #13#10 +
    '    foreach($t in @("*","Directory","Drive","lnkfile")){ $reg.DeleteSubKeyTree("Software\Classes\"+$t+"\shell\CloudSync",$false) }' + #13#10 +
    '    $clsyKey=$reg.OpenSubKey("Software\Classes\.clsy",$false); if($clsyKey){ try{ if($clsyKey.GetValue("") -ieq "CloudSync.MappedFile"){ $reg.DeleteSubKeyTree("Software\Classes\.clsy",$false) } }finally{ $clsyKey.Dispose() } }' + #13#10 +
    '    $reg.DeleteSubKeyTree("Software\Classes\CloudSync.MappedFile",$false)' + #13#10 +
    '    $verbs=@{Exclude=@("*","Directory");Include=@("*","Directory");History=@("*");Mount=@("*","Directory");Unmount=@("Drive","Directory");Open=@("*","Directory","Drive");Pin=@("Directory","Drive");ProcessorPolicy=@("*","Directory")}' + #13#10 +
    '    foreach($vn in $verbs.Keys){ foreach($vt in $verbs[$vn]){ $reg.DeleteSubKeyTree("Software\Classes\"+$vt+"\shell\CloudSync."+$vn,$false) } }' + #13#10 +
    '    $reg.DeleteSubKeyTree("Software\Microsoft\Windows\CurrentVersion\Uninstall\{649CE53D-E7A9-4555-A2E9-7C18DD7C64E8}_is1",$false)' + #13#10 +
    '  }finally{ $reg.Dispose() }' + #13#10 +
    '  foreach($sp in @((Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonPrograms)) "CloudSync.lnk"),(Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonDesktopDirectory)) "CloudSync.lnk"))){' + #13#10 +
    '    if(Test-Path -LiteralPath $sp){ try{ Remove-Item -LiteralPath $sp -Force -ErrorAction Stop }catch{} }' + #13#10 +
    '  }' + #13#10 +
    '}' + #13#10 +
    'if($null -ne $baseItem){' + #13#10 +
    '  if($FixtureMode){' + #13#10 +
    '    Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction Stop' + #13#10 +
    '  }else{' + #13#10 +
    '    try{' + #13#10 +
    '      Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction Stop' + #13#10 +
    '    }catch{' + #13#10 +
    '      Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction SilentlyContinue' + #13#10 +
    '      if(Test-Path -LiteralPath $base){' + #13#10 +
    '        $delaySrc=@"' + #13#10 +
    'using System; using System.Runtime.InteropServices;' + #13#10 +
    'public static class CsDelayDelete {' + #13#10 +
    '  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] public static extern bool MoveFileExW(string src, string dst, uint flags);' + #13#10 +
    '}' + #13#10 +
    '"@' + #13#10 +
    '        Add-Type -TypeDefinition $delaySrc -ErrorAction Stop' + #13#10 +
    '        $winTemp=Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)) "Temp"' + #13#10 +
    '        $retireDir=Join-Path $winTemp ("cs-retired-" + [Guid]::NewGuid().ToString("N"))' + #13#10 +
    '        $retireSec=[Security.AccessControl.DirectorySecurity]::new()' + #13#10 +
    '        $retireSec.SetAccessRuleProtection($true,$false)' + #13#10 +
    '        $oiCi=[Security.AccessControl.InheritanceFlags]::ObjectInherit -bor [Security.AccessControl.InheritanceFlags]::ContainerInherit' + #13#10 +
    '        foreach($s in @("S-1-5-18","S-1-5-32-544")){' + #13#10 +
    '          $retireSec.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($s),[Security.AccessControl.FileSystemRights]::FullControl,$oiCi,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow))' + #13#10 +
    '        }' + #13#10 +
    '        [void][IO.Directory]::CreateDirectory($retireDir,$retireSec)' + #13#10 +
    '        $idx=0' + #13#10 +
    '        foreach($lf in @(Get-ChildItem -LiteralPath $base -File -Recurse -Force -ErrorAction SilentlyContinue)){' + #13#10 +
    '          $idx++' + #13#10 +
    '          $dest=Join-Path $retireDir ("{0}-{1}" -f $idx,$lf.Name)' + #13#10 +
    '          [IO.File]::Move($lf.FullName,$dest)' + #13#10 +
    '          [void][CsDelayDelete]::MoveFileExW($dest,$null,4)' + #13#10 +
    '        }' + #13#10 +
    '        if(Test-Path -LiteralPath $base){' + #13#10 +
    '          try{' + #13#10 +
    '            Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction Stop' + #13#10 +
    '          }catch{' + #13#10 +
    '            $fallbackDir=Join-Path $retireDir "dir"' + #13#10 +
    '            [IO.Directory]::Move($base,$fallbackDir)' + #13#10 +
    '            foreach($rf in @(Get-ChildItem -LiteralPath $fallbackDir -File -Recurse -Force -ErrorAction SilentlyContinue)){' + #13#10 +
    '              [void][CsDelayDelete]::MoveFileExW($rf.FullName,$null,4)' + #13#10 +
    '            }' + #13#10 +
    '            foreach($rd in @(Get-ChildItem -LiteralPath $fallbackDir -Directory -Recurse -Force -ErrorAction SilentlyContinue | Sort-Object { $_.FullName.Length } -Descending)){' + #13#10 +
    '              [void][CsDelayDelete]::MoveFileExW($rd.FullName,$null,4)' + #13#10 +
    '            }' + #13#10 +
    '            [void][CsDelayDelete]::MoveFileExW($fallbackDir,$null,4)' + #13#10 +
    '          }' + #13#10 +
    '        }' + #13#10 +
    '        [void][CsDelayDelete]::MoveFileExW($retireDir,$null,4)' + #13#10 +
    '      }' + #13#10 +
    '    }' + #13#10 +
    '  }' + #13#10 +
    '}' + #13#10 +
    'if($FixtureMode -and $FixtureRaceCreateProgramData -eq "1"){' + #13#10 +
    '  [void][IO.Directory]::CreateDirectory($pd)' + #13#10 +
    '  [IO.File]::WriteAllText((Join-Path $pd "race-sentinel.txt"),"concurrent-evidence",[Text.UTF8Encoding]::new($false))' + #13#10 +
    '}' + #13#10 +
    'Assert-AuthorityAbsent "concurrent"' + #13#10 +
    'Assert-ProgramDataAbsent "concurrent"' + #13#10 +
    'Write-Output "RESET_OK"' + #13#10 +
    'exit 0' + #13#10;
  Result := SaveStringToFile(ScriptPath, S, False);
end;

function CheckProgramDataCloudSyncAbsence(var HoldCode: String): Boolean;
var
  PdPath: String;
  Attrs: DWORD;
  LastErr: LongInt;
begin
  Result := False;
  HoldCode := '';
  PdPath := ExpandConstant('{commonappdata}\CloudSync');
  Attrs := CSGetFileAttributes(PdPath);
  if Attrs <> $FFFFFFFF then
  begin
    if (Attrs and $400) <> 0 then
      HoldCode := 'outer_programdata_reparse_point'
    else if (Attrs and $10) = 0 then
      HoldCode := 'outer_programdata_not_directory'
    else
      HoldCode := 'outer_programdata_exists';
    exit;
  end;
  LastErr := DLLGetLastError();
  if (LastErr <> 2) and (LastErr <> 3) then
  begin
    HoldCode := 'outer_programdata_unreadable_' + IntToStr(LastErr);
    exit;
  end;
  Result := True;
end;

procedure ParseResetPriorOutput(const Lines: TArrayOfString; var HasResetOk, HasHold: Boolean; var HoldReason: String);
var
  I: Integer;
  Line: String;
begin
  HasResetOk := False;
  HasHold := False;
  HoldReason := '';
  for I := 0 to GetArrayLength(Lines) - 1 do
  begin
    Line := Trim(Lines[I]);
    if Line = '' then continue;
    if Pos('HOLD|', Line) = 1 then
    begin
      HasHold := True;
      if HoldReason = '' then
        HoldReason := Copy(Line, 6, Length(Line));
    end else if Line = 'RESET_OK' then
      HasResetOk := True;
  end;
end;

{ Keep a verified private copy through FinishRemove, after the app directory is removed. }
function MachineBlake3(Path: String): String;
var Engine: String; ExitCode: Integer; Output: TExecOutput;
begin
  Engine := ExpandConstant('{tmp}\cloudsync-release-hash.exe');
  if not FileExists(Engine) then begin
    if IsUninstaller then begin
      if not FileCopy(ExpandConstant('{app}\cloudsync-release-hash.exe'), Engine, True) then
        RaiseException('Cannot stage BLAKE3 verifier');
    end else ExtractTemporaryFile('cloudsync-release-hash.exe');
  end;
  if CompareText(GetSHA256OfFile(Engine), '{#MachineEnginePin}') <> 0 then
    RaiseException('BLAKE3 verifier changed');
  if not ExecAndCaptureOutput(Engine, '"' + Path + '"', ExpandConstant('{tmp}'),
      SW_HIDE, ewWaitUntilTerminated, ExitCode, Output) or (ExitCode <> 0) or
      Output.Error or (GetArrayLength(Output.StdOut) <> 1) then
    RaiseException('BLAKE3 verification failed');
  Result := Output.StdOut[0];
  if Length(Result) <> 64 then RaiseException('Invalid BLAKE3 digest');
end;

function VerifyMachineScript(Script, Expected: String): Boolean;
var Adapter: String;
begin
  Result := False;
  Adapter := ExtractFilePath(Script) + 'InstallerBlake3.ps1';
  if not FileExists(Adapter) and not IsUninstaller then ExtractTemporaryFile('InstallerBlake3.ps1');
  if not FileExists(Adapter) then exit;
  Result := (CompareText(MachineBlake3(Adapter), '{#MachineAdapterHash}') = 0) and
    (CompareText(MachineBlake3(Script), Expected) = 0);
end;

function VerifyShellGeneration(Preflight: Boolean): Boolean;
var
  Args, Script, Manifest: String;
  ExitCode: Integer;
begin
  if Preflight then
  begin
    SetPreflightStatus('PreflightGeneration');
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
  Result := VerifyMachineScript(Script, '{#MachineValidatorHash}') and RunSetupHelper(Args, 'generation_verify');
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
  if Preflight and not IsUninstaller then SetPreflightStatus('PreflightShell');
  if IsUninstaller then Script := ExpandConstant('{app}\register-shell-machine.ps1') else begin
    if Preflight then ExtractTemporaryFile('register-shell-machine.ps1');
    Script := ExpandConstant('{tmp}\register-shell-machine.ps1');
  end;
  Args := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + Script +
    '" -InstallDirectory "' + ExpandConstant('{app}') + '" -ShellGeneration "{#ShellGeneration}" -Architecture "{#AppArch}"';
  if not VerifyMachineScript(Script, '{#MachineRegistrationHash}') then begin Result := False; exit; end;
  if Preflight then Args := Args + ' -Preflight';
  if MachineExisting then Args := Args + ' -Existing';
  if Removing or IsUninstaller then Args := Args + ' -Remove';
  if IsUninstaller then begin
    if Removing then Result := RunUninstallHelper(Args, 'com-remove') else
      Result := RunUninstallHelper(Args, 'com-probe');
  end else Result := RunSetupHelper(Args, 'shell_configure');
end;

{ Post-install only, after ConfigureMachineAdmission('Complete') has protected
  the common shortcuts. Windows lets signed-in users delete a new one through an
  inherited entry, and the script refuses such a file. This is optional
  presentation metadata, not an admission gate. }
function StampMachineShortcutIdentity(): Boolean;
var
  Script, Args: String;
  ExitCode: Integer;
begin
  Result := False;
  Script := ExpandConstant('{tmp}\register-shell-machine.ps1');
  if not VerifyMachineScript(Script, '{#MachineRegistrationHash}') then exit;
  Args := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + Script +
    '" -InstallDirectory "' + ExpandConstant('{app}') + '" -ShellGeneration "{#ShellGeneration}" -Architecture "{#AppArch}" -StampOwnedShortcutIdentity';
  if MachineExisting then Args := Args + ' -Existing';
  try
    if ExecAndLogOutput(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Args,
      ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ExitCode, nil) then
      Result := ExitCode = 0;
  except
    Log('CS_INSTALL shortcut stamp exception');
  end;
end;

function ConfigureMachineAdmission(Mode: String): Boolean;
var
  Script, Args, Guard: String;
  ExitCode: Integer;
begin
  if not IsUninstaller then begin
    if Mode = 'Probe' then SetPreflightStatus('PreflightAdmission')
    else SetPreflightStatus('PreflightMaintenance');
  end;
  if IsUninstaller then begin
    if Mode = 'FinishRemove' then Script := ExpandConstant('{tmp}\machine-registration-finalize.ps1') else
      Script := ExpandConstant('{app}\Initialize-MachineRegistration.ps1');
  end else begin
    Script := ExpandConstant('{tmp}\Initialize-MachineRegistration.ps1');
    if not FileExists(Script) then ExtractTemporaryFile('Initialize-MachineRegistration.ps1');
  end;
  Args := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + Script + '" -InstallDirectory "' + ExpandConstant('{app}') + '" -Generation "{#ShellGeneration}" -Mode ' + Mode;
  if IsUninstaller then Guard := ExpandConstant('{app}\selection-settings-package-guard.ps1') else begin
    Guard := ExpandConstant('{tmp}\selection-settings-package-guard.ps1');
    if not FileExists(Guard) then ExtractTemporaryFile('selection-settings-package-guard.ps1');
  end;
  if not VerifyMachineScript(Script, '{#MachineProvisionHash}') then begin Result := False; exit; end;
  if (Mode <> 'FinishRemove') and (not FileExists(Guard) or (CompareText(MachineBlake3(Guard), '{#MachineSelectionGuardHash}') <> 0)) then begin
    Result := False;
    exit;
  end;
  Args := Args + ' -SelectionSettingsGuardBlake3 "{#MachineSelectionGuardHash}" -SelectionSettingsArchitecture "{#AppArch}"';
#ifdef SelectionSettingsAvailable
  if not IsUninstaller and (Mode = 'Complete') then begin
    ExtractTemporaryFile('selection-settings-pair.txt');
    Args := Args + ' -SelectionSettingsReceiptPath "' + ExpandConstant('{tmp}\selection-settings-pair.txt') + '" -SelectionSettingsReceiptBlake3 "{#MachineSelectionReceiptHash}"';
  end;
#endif
  if IsUninstaller then Result := RunUninstallHelper(Args, 'admission-' + Mode) else
    Result := RunSetupHelper(Args, 'admission');
end;

function VerifyMachineFile(Name, Expected: String): Boolean;
var
  Path: String;
begin
  Result := False;
  Path := ExpandConstant('{app}\') + Name;
  try
    if FileExists(Path) then Result := CompareText(MachineBlake3(Path), Expected) = 0;
  except
    Result := False;
  end;
end;

function VerifyMachineRoot(): Boolean;
begin
  Result := VerifyMachineFile('InstallerBlake3.ps1', '{#MachineAdapterHash}') and
    VerifyMachineFile('cloudsync-release-hash.exe', '{#MachineToolHash}') and
    VerifyMachineFile('Validate-ShellGeneration.ps1', '{#MachineValidatorHash}') and
    VerifyMachineFile('CloudSyncDesktop.exe', '{#MachineRootHash0}') and
    VerifyMachineFile('cloudsync.exe', '{#MachineRootHash1}') and
    VerifyMachineFile('cloudsync-mount-helper.exe', '{#MachineRootHash2}') and
    VerifyMachineFile('Microsoft.WindowsAppRuntime.Bootstrap.dll', '{#MachineRootHash3}') and
    VerifyMachineFile('WebView2Loader.dll', '{#MachineRootHash4}') and
    VerifyMachineFile('LICENSE', '{#MachineLicenseHash}') and
    VerifyMachineFile('Microsoft.Web.WebView2.Core.dll', '{#MachineRootHash5}');
#ifdef SelectionSettingsAvailable
  Result := Result and VerifyMachineFile('CloudSyncSelectionSettings.exe', '{#MachineSelectionHelperHash}');
#endif
#ifdef ResidentWorkerAvailable
  Result := Result and VerifyMachineFile('CloudSyncResidentWorker.exe', '{#MachineRootHash6}');
#endif
end;

function PrepareInteractiveInstallEnvironment(var AbortReason: String): Boolean;
var
  ResetScript, Args, IgnoredAclAbort, OuterHoldReason, HelperHoldReason: String;
  ExitCode: Integer;
  Started, HasResetOk, HasHold: Boolean;
  Output: TExecOutput;
begin
  Result := True;
  AbortReason := '';
  if WizardSilent then exit;
  IgnoredAclAbort := '';
  AutoTightenMachineAclsSilent(IgnoredAclAbort);
  MachineExisting := RegKeyExists(HKLM64, 'Software\CloudSync\MachineInstallV1') and FileExists(ExpandConstant('{commonappdata}\CloudSync\MachineRegistrationV1\admission.lock'));
  ResetSetupFailure();
  if ConfigureMachineAdmission('Probe') and ConfigureMachineShell(True, False) and VerifyShellGeneration(True) then
  begin
    ResetSetupFailure();
    exit;
  end;
  { Never invoke destructive fallback cleanup when machine registry authority or
    ProgramData\CloudSync exists or cannot be verified absent. Existing owned
    installations stay on the normal Probe/AcquireAdmission/BeginUpgrade path;
    damaged, unknown, or unreadable registration evidence must HOLD in-place. }
  if (SetupFailureHelper = 'generation_verify') and (SetupFailureChildExit = 23) then
  begin
    Log('CS_SETUP interactive_repair_hold reason=root_crt_transition');
    AbortReason := CustomMessage('RootCrtTransition');
    Result := False;
    exit;
  end;
  OuterHoldReason := '';
  if RegKeyExists(HKLM64, 'Software\CloudSync\MachineInstallV1') then
    OuterHoldReason := 'outer_machine_authority_exists'
  else if RegKeyExists(HKLM64, 'Software\CloudSync') then
    OuterHoldReason := 'outer_machine_authority_parent_exists'
  else if not CheckProgramDataCloudSyncAbsence(OuterHoldReason) then
  begin
    if OuterHoldReason = '' then
      OuterHoldReason := 'outer_programdata_unverifiable';
  end;
  if OuterHoldReason <> '' then
  begin
    Log('CS_SETUP interactive_repair_hold reason=' + OuterHoldReason);
    AbortReason := CustomMessage('RepairEvidenceHold') + #13#10#13#10 +
      CustomMessage('PreflightDetailPrefix') + ' ' + OuterHoldReason;
    if SetupFailureDetail <> '' then
      AbortReason := AbortReason + #13#10 + SetupFailureDetail;
    Result := False;
    exit;
  end;
  { Only when both HKLM machine authority and ProgramData\CloudSync are absent
    may interactive mode clean legacy Program Files / COM / shortcut residue. }
  ResetSetupFailure();
  SetPreflightStatus('PreflightCleanup');
  ResetScript := ExpandConstant('{tmp}\cs-reset-prior.ps1');
  if not WriteCleanPriorInstallHelperScript(ResetScript) then
  begin
    Log('CS_SETUP interactive_repair_hold reason=helper_write_failed');
    AbortReason := CustomMessage('RepairCleanupFailed') + #13#10#13#10 +
      CustomMessage('PreflightDetailPrefix') + ' helper_write_failed';
    Result := False;
    exit;
  end;
  Started := False;
  ExitCode := -1;
  HasResetOk := False;
  HasHold := False;
  HelperHoldReason := '';
  try
    Args := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ResetScript +
      '" -InstallDir "' + ExpandConstant('{app}') + '"';
    try
      Started := ExecAndCaptureOutput(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Args,
        ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ExitCode, Output);
    except
      Started := False;
    end;
  finally
    DeleteFile(ResetScript);
  end;
  if not Started then
  begin
    Log('CS_SETUP interactive_repair_hold reason=helper_start_failed');
    AbortReason := CustomMessage('RepairCleanupFailed') + #13#10#13#10 +
      CustomMessage('PreflightDetailPrefix') + ' helper_start_failed';
    Result := False;
    exit;
  end;
  if not Output.Error then
    ParseResetPriorOutput(Output.StdOut, HasResetOk, HasHold, HelperHoldReason);
  if (ExitCode <> 0) or Output.Error or HasHold or (not HasResetOk) then
  begin
    if HelperHoldReason <> '' then
    begin
      Log('CS_SETUP interactive_repair_hold reason=' + HelperHoldReason + ' exit=' + IntToStr(ExitCode));
      AbortReason := CustomMessage('RepairEvidenceHold') + #13#10#13#10 +
        CustomMessage('PreflightDetailPrefix') + ' ' + HelperHoldReason;
    end else begin
      Log('CS_SETUP interactive_repair_hold reason=helper_failed exit=' + IntToStr(ExitCode));
      AbortReason := CustomMessage('RepairCleanupFailed') + #13#10#13#10 +
        CustomMessage('PreflightDetailPrefix') + ' exit=' + IntToStr(ExitCode);
    end;
    Result := False;
    exit;
  end;
  if not AutoTightenMachineAclsSilent(AbortReason) then
  begin
    if AbortReason = '' then
      AbortReason := CustomMessage('RepairCleanupFailed');
    Result := False;
    exit;
  end;
  ResetSetupFailure();
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ExitCode: Integer;
  OccupancyAbort: String;
begin
  Result := '';
  try
  BeginPreflightProgress();
  ResetSetupFailure();
  if CompareText(ExpandConstant('{app}'), ExpandConstant('{autopf}\CloudSync')) <> 0 then
  begin
    LogSetupBlocked('protected_path');
    Result := CustomMessage('ProtectedPath');
    exit;
  end;
  SetPreflightStatus('PreflightOccupancy');
  if not ResolveOccupyingProcessesInteractive(OccupancyAbort) then
  begin
    Result := OccupancyAbort;
    exit;
  end;
  if not PrepareInteractiveInstallEnvironment(OccupancyAbort) then
  begin
    Result := OccupancyAbort;
    exit;
  end;
  MachineExisting := RegKeyExists(HKLM64, 'Software\CloudSync\MachineInstallV1') and FileExists(ExpandConstant('{commonappdata}\CloudSync\MachineRegistrationV1\admission.lock'));
  if not ConfigureMachineAdmission('Probe') then
  begin
    LogSetupBlocked('owner_probe_before');
    Result := CustomMessage('OwnerAdmission');
    exit;
  end;
  ResetSetupFailure();
  if MachineExisting then
  begin
    SetPreflightStatus('PreflightLock');
    if not AcquireAdmission() or not ConfigureMachineAdmission('Probe') then
    begin
      ReleaseAdmission();
      LogSetupBlocked('existing_admission');
      Result := CustomMessage('BusyAdmission');
      exit;
    end;
  end;
  ResetSetupFailure();
  if not ConfigureMachineShell(True, False) or not VerifyShellGeneration(True) then
  begin
    ReleaseAdmission();
    LogSetupBlocked('generation_preflight');
    if (SetupFailureHelper = 'generation_verify') and (SetupFailureChildExit = 23) then
      Result := CustomMessage('RootCrtTransition')
    else if (not WizardSilent) and (SetupFailureDetail <> '') then
      Result := CustomMessage('GenerationPreflight') + #13#10#13#10 + CustomMessage('PreflightDetailPrefix') + ' ' + SetupFailureDetail
    else Result := CustomMessage('GenerationPreflight');
    exit;
  end;
  { Runtime failure must not enter machine maintenance before product files
    can be installed. Keep existing exclusive admission through this prerequisite. }
  ResetSetupFailure();
  SetPreflightStatus('RuntimeInstalling');
  WizardForm.StatusLabel.Caption := CustomMessage('RuntimeInstalling');
  ExtractTemporaryFile('WindowsAppRuntimeInstall-{#AppArch}.exe');
  if not Exec(ExpandConstant('{tmp}\WindowsAppRuntimeInstall-{#AppArch}.exe'), '--quiet',
    ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ExitCode) then
  begin
    ReleaseAdmission();
    LogSetupBlocked('runtime_start');
    Result := CustomMessage('RuntimeStartFailed');
    exit;
  end;
  if (ExitCode <> 0) and (ExitCode <> 3010) then
  begin
    ReleaseAdmission();
    SetupFailureHelper := 'runtime'; SetupFailureChildExit := ExitCode;
    LogSetupBlocked('runtime_exit');
    Result := FmtMessage(CustomMessage('RuntimeFailed'), [IntToStr(ExitCode)]);
    exit;
  end;
  if ExitCode = 3010 then NeedsRestart := True;
  { Requalify ownership after the external prerequisite, without releasing
    the existing lock. Do not convert a fresh install into an upgrade. }
  ResetSetupFailure();
  if ((RegKeyExists(HKLM64, 'Software\CloudSync\MachineInstallV1') and FileExists(ExpandConstant('{commonappdata}\CloudSync\MachineRegistrationV1\admission.lock'))) <> MachineExisting) or
     (MachineExisting and not AdmissionLocked) or not ConfigureMachineAdmission('Probe') then
  begin
    ReleaseAdmission();
    LogSetupBlocked('owner_probe_after');
    Result := CustomMessage('OwnerAdmission');
    exit;
  end;
  ResetSetupFailure();
  if MachineExisting and not ConfigureMachineAdmission('BeginUpgrade') then
  begin
    ReleaseAdmission();
    LogSetupBlocked('begin_maintenance');
    Result := CustomMessage('BeginMaintenance');
    exit;
  end;
  ResetSetupFailure();
  if not MachineExisting and RegKeyExists(HKLM64, 'Software\CloudSync') and not ConfigureMachineAdmission('RetireFinalizerResidue') then
  begin
    ReleaseAdmission();
    LogSetupBlocked('begin_maintenance');
    Result := CustomMessage('BeginMaintenance');
    exit;
  end;
  finally
    EndPreflightProgress();
  end;
end;

#include "AgentCrashDumps.iss.inc"

procedure CleanUserShellShadow();
var
  Script, Args, Line: String;
  ExitCode: Integer;
  Output: TExecOutput;
begin
  Script := ExpandConstant('{tmp}\Repair-UserShellShadow.ps1');
  if not FileExists(Script) then ExtractTemporaryFile('Repair-UserShellShadow.ps1');
  if not FileExists(Script) then begin Log('CS_INSTALL hkcu_shadow_script_missing'); exit; end;
  if CompareText(MachineBlake3(Script), '{#MachineShadowRepairHash}') <> 0 then
  begin
    Log('CS_INSTALL hkcu_shadow_script_mismatch');
    exit;
  end;
  Args := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + Script + '"';
  ExitCode := -1;
  try
    if ExecAndCaptureOutput(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Args,
        ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ExitCode, Output) and
       (ExitCode = 0) and (not Output.Error) and (GetArrayLength(Output.StdOut) >= 1) then
    begin
      Line := Trim(Output.StdOut[GetArrayLength(Output.StdOut) - 1]);
      Log('CS_INSTALL hkcu_shadow_result ' + Line);
      if (Pos('HKCU_SHADOW_CLEANED removed=', Line) = 1) and
         (Line <> 'HKCU_SHADOW_CLEANED removed=0') then
        HkcuShadowCleaned := True;
    end else
      Log('CS_INSTALL hkcu_shadow_exit code=' + IntToStr(ExitCode));
  except
    Log('CS_INSTALL hkcu_shadow_exception');
  end;
end;

#ifdef ModernMenuPackageAvailable
function ConfigureModernMenu(Removing: Boolean): Boolean;
var
  Script, Args, Line, PkgPath: String;
  ExitCode: Integer;
  Output: TExecOutput;
begin
  Result := False;
  if Removing then
    Script := ExpandConstant('{app}\Register-ModernMenu-Unsigned.ps1')
  else begin
    Script := ExpandConstant('{tmp}\Register-ModernMenu-Unsigned.ps1');
    if not FileExists(Script) then ExtractTemporaryFile('Register-ModernMenu-Unsigned.ps1');
  end;
  if not FileExists(Script) then begin Log('CS_MODERN_MENU script_missing'); exit; end;
  if CompareText(MachineBlake3(Script), '{#MachineModernMenuScriptHash}') <> 0 then
  begin
    Log('CS_MODERN_MENU script_mismatch');
    exit;
  end;
  if not Removing then
  begin
    PkgPath := ExpandConstant('{app}\CloudSync.ModernMenu.msix');
    if not FileExists(PkgPath) or (CompareText(MachineBlake3(PkgPath), '{#MachineModernMenuPackageHash}') <> 0) then
    begin
      Log('CS_MODERN_MENU package_mismatch');
      exit;
    end;
  end;
  Args := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + Script +
    '" -InstallDirectory "' + ExpandConstant('{app}') + '" -Architecture "{#AppArch}"';
  if Removing then
    Args := Args + ' -Remove'
  else begin
    Args := Args + ' -ShellGeneration "{#ShellGeneration}"';
#ifdef SignBuild
    Args := Args + ' -SignedPackage';
#endif
  end;
  ExitCode := -1;
  try
    if ExecAndCaptureOutput(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Args,
        ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ExitCode, Output) then
    begin
      Line := '';
      if (not Output.Error) and (GetArrayLength(Output.StdOut) >= 1) then
        Line := Trim(Output.StdOut[GetArrayLength(Output.StdOut) - 1]);
      Log('CS_MODERN_MENU exit=' + IntToStr(ExitCode) + ' status=' + Line);
      if (ExitCode = 0) and (Pos('MODERN_MENU_REGISTERED', Line) = 1) then
        Result := True
      else if Removing and (ExitCode = 0) then
        Result := True;
    end else
      Log('CS_MODERN_MENU start_failed');
  except
    Log('CS_MODERN_MENU exception');
  end;
end;
#endif

procedure CurPageChanged(CurPageID: Integer);
var
  I: Integer;
  TargetLabel: String;
begin
  if (CurPageID = wpFinished) and (not WizardSilent) and
     (MachineExisting or HkcuShadowCleaned or ModernMenuRegistered) then
  begin
    TargetLabel := CustomMessage('RestartExplorerAfterInstall');
    for I := 0 to WizardForm.RunList.Items.Count - 1 do
    begin
      if WizardForm.RunList.ItemCaption[I] = TargetLabel then
      begin
        WizardForm.RunList.Checked[I] := True;
        break;
      end;
    end;
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  { Inno generates the uninstall log for this particular installation.
    Emit its digest after commit for independent readback by disposable tests.
    Diagnostic failure must never change the outcome of a real install. }
  if CurStep = ssDone then
  begin
    try
      Log('CS_INSTALL completed generation={#ShellGeneration} uninstaller=' +
          MachineBlake3(ExpandConstant('{app}\unins000.exe')) + ' data=' +
          MachineBlake3(ExpandConstant('{app}\unins000.dat')));
    except
      Log('CS_INSTALL uninstall digest unavailable');
    end;
    ReleaseAdmission();
  end;
  if CurStep = ssPostInstall then
  begin
    if not VerifyMachineRoot() or not VerifyShellGeneration(False) or not ConfigureMachineShell(False, False) then
    begin
      ShellRegistrationFailed := True;
      RaiseException(CustomMessage('ExplorerRegistrationFailed'));
    end;
    if not FileExists(ExpandConstant('{commonprograms}\CloudSync.lnk')) then
      CreateShellLink(ExpandConstant('{commonprograms}\CloudSync.lnk'), 'CloudSync', ExpandConstant('{app}\CloudSyncDesktop.exe'), '', ExpandConstant('{app}'), '', 0, SW_SHOWNORMAL);
    if WizardIsTaskSelected('desktopicon') and not FileExists(ExpandConstant('{commondesktop}\CloudSync.lnk')) then
      CreateShellLink(ExpandConstant('{commondesktop}\CloudSync.lnk'), 'CloudSync', ExpandConstant('{app}\CloudSyncDesktop.exe'), '', ExpandConstant('{app}'), '', 0, SW_SHOWNORMAL);
    if not ConfigureMachineAdmission('Complete') then
    begin
      ShellRegistrationFailed := True;
      RaiseException(CustomMessage('AdmissionProvisionFailed'));
    end;
    if not StampMachineShortcutIdentity() then
      Log('CS_INSTALL optional common shortcut AppUserModelID stamp unavailable; existing shortcut target retained');
    ConfigureCloudSyncDumpPolicy();
    CleanUserShellShadow();
#ifdef ModernMenuPackageAvailable
    ModernMenuRegistered := ConfigureModernMenu(False);
#endif
  end;
end;

#include "MachineUninstallDiagnostics.iss.inc"

{ Require the prior native success criterion (started and exit 0) AND exact
  clear stdout. A capture/schema failure or contradiction must never authorize. }
function LocalizedCensusHoldMessage(OwnerCount, ShellCount: Integer; Idle: Boolean): String;
begin
  Result := CustomMessage('CensusPaused');
  if ShellCount > 0 then Result := Result + #13#10 + FmtMessage(CustomMessage('CensusShell'), [IntToStr(ShellCount)]);
  if OwnerCount > 0 then Result := Result + #13#10 + FmtMessage(CustomMessage('CensusOwner'), [IntToStr(OwnerCount)]);
  if not Idle then Result := Result + #13#10 + CustomMessage('CensusBusy');
end;

function ProbeMachineRemovalPhase(Stage: String; var Phase: String): Boolean;
var Script, Args: String; ExitCode: Integer; Output: TExecOutput; Started: Boolean;
begin
  Result := False; Phase := ''; Started := False; ExitCode := -1;
  Script := ExpandConstant('{app}\Initialize-MachineRegistration.ps1');
  Args := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + Script + '" -InstallDirectory "' + ExpandConstant('{app}') + '" -Generation "{#ShellGeneration}" -Mode ProbeRemove';
  try
    Started := ExecAndCaptureOutput(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Args,
      ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ExitCode, Output);
  except
    Log('CS_UNINSTALL helper_capture_exception stage=' + Stage); exit;
  end;
  if not Started then begin Log('CS_UNINSTALL helper_start_failed stage=' + Stage); exit; end;
  Log('CS_UNINSTALL helper_exit stage=' + Stage + ' code=' + IntToStr(ExitCode));
  if Output.Error then begin Log('CS_UNINSTALL helper_capture_unavailable stage=' + Stage); exit; end;
  if (ExitCode <> 0) or (GetArrayLength(Output.StdOut) <> 1) then exit;
  Result := ParseMachineRemovalPhase(Output.StdOut[0], Phase);
  if Result then Log('CS_UNINSTALL removal_phase stage=' + Stage + ' phase=' + Phase)
  else Log('CS_UNINSTALL removal_phase_unknown stage=' + Stage);
end;

function RunMachineUninstallCensus(ClosedIntent: Boolean; var Reason: String): Boolean;
var ExitCode, OwnerCount, ShellCount: Integer; Output: TExecOutput;
  Started, Parsed, Idle, Clear: Boolean; CensusArgs: String;
begin
  Result := False; Started := False; ExitCode := -1;
  Reason := CustomMessage('CensusUnknown');
  if ClosedIntent then CensusArgs := 'machine-uninstall-census --closed-removal-generation {#ShellGeneration}'
  else CensusArgs := 'machine-uninstall-census';
  try
    Started := ExecAndCaptureOutput(ExpandConstant('{app}\cloudsync.exe'), CensusArgs,
      ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, ExitCode, Output);
  except
    Log('CS_UNINSTALL census_capture_exception'); exit;
  end;
  if not Started then begin Log('CS_UNINSTALL census_start_failed'); exit; end;
  Log('CS_UNINSTALL census_exit code=' + IntToStr(ExitCode));
  Parsed := False; Clear := False;
  if not Output.Error and (GetArrayLength(Output.StdOut) = 1) then
    Parsed := ParseMachineCensus(Output.StdOut[0], OwnerCount, ShellCount, Idle, Clear);
  if Parsed then begin
    Log('CS_UNINSTALL census ' + MachineCensusSummary(OwnerCount, ShellCount, Idle));
    if not Clear then Reason := LocalizedCensusHoldMessage(OwnerCount, ShellCount, Idle);
  end else Log('CS_UNINSTALL census_structure_unavailable');
  Result := MachineCensusProcessSucceeded(Started, ExitCode, Parsed, Clear);
end;

procedure MachineRemovalBlocked(Code, Reason: String);
begin
  ReleaseAdmission();
  Log('CS_UNINSTALL blocked stage=' + Code);
  if not UninstallSilent then TaskDialogMsgBox(CustomMessage('DialogUninstallPaused'), Reason, mbError, MB_OK, [], 0);
end;
function PrepareConfirmedMachineRemoval(): Boolean;
var Prior, Reason, PhaseBefore, Phase: String;
begin
  Result := False;
  if MachineRemovalStarted then exit; { Never replay a mutation phase. }
  MachineExisting := True;
#ifdef ResidentWorkerAvailable
  if not VerifyMachineFile('CloudSyncResidentWorker.exe', '{#MachineRootHash6}') then
  begin
    if not UninstallSilent then TaskDialogMsgBox(CustomMessage('DialogUninstallPaused'), CustomMessage('WorkerMismatch'), mbError, MB_OK, [], 0);
    exit;
  end;
#endif
  if not VerifyMachineFile('InstallerBlake3.ps1', '{#MachineAdapterHash}') or
     not VerifyMachineFile('cloudsync-release-hash.exe', '{#MachineToolHash}') or
     not VerifyMachineFile('Validate-ShellGeneration.ps1', '{#MachineValidatorHash}') or
     not VerifyMachineFile('Initialize-MachineRegistration.ps1', '{#MachineProvisionHash}') or
     not VerifyMachineFile('register-shell-machine.ps1', '{#MachineRegistrationHash}') or
     not VerifyMachineFile('selection-settings-package-guard.ps1', '{#MachineSelectionGuardHash}') or
     not VerifyMachineFile('cloudsync.exe', '{#MachineRootHash1}') then begin
    MachineRemovalBlocked('maintenance-files', CustomMessage('MaintenanceFiles')); exit;
  end;
  if not RegQueryStringValue(HKLM64, 'Software\CloudSync\MachineInstallV1', 'ShellGeneration', Prior) or
     (Prior <> '{#ShellGeneration}') then begin
    MachineRemovalBlocked('generation', CustomMessage('GenerationUnknown')); exit;
  end;
  if not ProbeMachineRemovalPhase('owner-probe-before-lock', PhaseBefore) then begin
    MachineRemovalBlocked('owner-probe-before-lock', CustomMessage('OwnerProbe')); exit;
  end;
  if not AcquireAdmission() then begin
    MachineRemovalBlocked('exclusive-admission', CustomMessage('ExclusiveAdmission')); exit;
  end;
  if not ProbeMachineRemovalPhase('owner-probe-after-lock', Phase) or (Phase <> PhaseBefore) then begin
    MachineRemovalBlocked('owner-probe-after-lock', CustomMessage('OwnerProbeLocked')); exit;
  end;
  if not RunMachineUninstallCensus(Phase = 'CLOSED_INTENT', Reason) then begin
    MachineRemovalBlocked('census', Reason); exit;
  end;
  if not ConfigureMachineShell(True, False) then begin
    MachineRemovalBlocked('com-probe', CustomMessage('COMProbe')); exit;
  end;
  if not FileCopy(ExpandConstant('{app}\InstallerBlake3.ps1'), ExpandConstant('{tmp}\InstallerBlake3.ps1'), True) or
     not FileCopy(ExpandConstant('{app}\Initialize-MachineRegistration.ps1'), ExpandConstant('{tmp}\machine-registration-finalize.ps1'), True) or
     (CompareText(MachineBlake3(ExpandConstant('{tmp}\machine-registration-finalize.ps1')), '{#MachineProvisionHash}') <> 0) then begin
    MachineRemovalBlocked('finalizer-copy', CustomMessage('FinalizerCopy')); exit;
  end;
  if Phase = 'ACTIVE' then begin
    if not ConfigureMachineAdmission('PrepareRemove') then begin
      MachineRemovalBlocked('prepare-remove', CustomMessage('BeginRemoveFailed')); exit;
    end;
    Phase := 'PREPARED';
  end;
  if Phase = 'PREPARED' then begin
    if not ConfigureMachineAdmission('BeginRemove') then begin
      MachineRemovalBlocked('begin-remove', CustomMessage('BeginRemoveFailed')); exit;
    end;
    Phase := 'CLOSED_INTENT';
  end;
  if Phase <> 'CLOSED_INTENT' then begin
    MachineRemovalBlocked('begin-remove', CustomMessage('BeginRemoveFailed')); exit;
  end;
  if not ConfigureMachineAdmission('CleanEmptyOwners') then begin
    MachineRemovalBlocked('clean-empty-owners', CustomMessage('BeginRemoveFailed')); exit;
  end;
  if not ConfigureMachineShell(False, True) then begin
    MachineRemovalBlocked('com-remove', CustomMessage('COMRemoveFailed')); exit;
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
#ifdef ModernMenuPackageAvailable
    ConfigureModernMenu(True);
#endif
  end;
  if (CurUninstallStep = usPostUninstall) and MachineRemovalStarted then
  begin
    RemoveCloudSyncDumpPolicy();
    ReleaseAdmission();
    if not ConfigureMachineAdmission('FinishRemove') then
    begin
      Log('Machine state cleanup pending; admission remains closed and no unknown entries were removed.');
      if not UninstallSilent then TaskDialogMsgBox(CustomMessage('DialogRemovalPending'), CustomMessage('FinishRemovePending'), mbInformation, MB_OK, [], 0);
    end;
  end;
end;
