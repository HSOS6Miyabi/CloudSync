# Static regression only. Never invoke Setup, the desktop, COM or a real shell.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
function Read-LaunchSource([string]$name) {
    [IO.File]::ReadAllText((Join-Path $root $name))
}
function Assert-LaunchSource([string]$content, [string]$pattern) {
    if ($content -cnotmatch $pattern) { throw "Missing installer launch guard $pattern" }
}
$iss = Read-LaunchSource 'windows/installer/CloudSyncMachine.iss'
foreach ($setup in @($iss, (Read-LaunchSource 'windows/installer/CloudSync.iss'))) {
    Assert-LaunchSource $setup '(?m)^#include "CpuPreflight\.iss\.inc"\s*$'
    Assert-LaunchSource $setup 'function InitializeSetup\(\): Boolean;\s*begin\s*Result := InstallerCpuSupported\(\);\s*(if not Result then exit;|end;)'
}
$header = Read-LaunchSource 'windows/installer_launch.h'
$main = Read-LaunchSource 'windows/main.cpp'
Assert-LaunchSource (Read-LaunchSource 'windows/installer/build.ps1') 'level="requireAdministrator"'
Assert-LaunchSource (Read-LaunchSource 'windows/app.manifest') 'level="asInvoker" uiAccess="false"'
Assert-LaunchSource $iss '(?m)^RestartApplications=no\s*$'
$entries = @($iss -split '\r?\n' | Where-Object { $_ -match '^Filename:.*CloudSyncDesktop\.exe' })
if ($entries.Count -ne 1) { throw 'Expected exactly one desktop launch entry' }
Assert-LaunchSource $entries[0] '^Filename: "\{app\}\\CloudSyncDesktop\.exe"; Parameters: "--installer-launch"; Description: "\{cm:LaunchAfterInstall\}"; Flags: nowait postinstall runasoriginaluser skipifsilent$'
Assert-LaunchSource $main '(?s)machineAdmission\.acquire\(.+?cloudsync_installer_launch::handle\(\s*machineState\s*==\s*machine_install_admission::outcome::admitted\s*\).+?SmokeIsolation isolation'
foreach ($guard in @(
    'GetShellWindow()', 'GetSystemWindowsDirectoryW', 'QueryFullProcessImageNameW',
    'EqualSid(caller.sid(),explorer.sid())', 'caller.session==explorer.session',
    'caller.read(GetCurrentProcess(),child)', 'explorer.read(process.value,true)',
    'level.TokenIsElevated', 'SECURITY_MANDATORY_MEDIUM_RID', 'TokenUIAccess',
    'FindWindowSW', 'SWC_DESKTOP', 'SID_STopLevelBrowser', 'SVGIO_BACKGROUND',
    'GetModuleFileNameW(nullptr,image', 'args(L"--installer-user-launch")',
    'count!=2||!admitted', 'if(child)return std::nullopt', 'shell->ShellExecute(',
    'ERROR_NOT_SUPPORTED', '开始菜单'
)) {
    Assert-LaunchSource $header ([regex]::Escape($guard))
}
if ($header -match 'CreateProcess|ShellExecute(?:Ex)?[AW]\s*\(|ChangeWindowMessageFilter|DuplicateToken|AdjustTokenPrivileges|\brunas\b') {
    throw 'Unexpected launch fallback or permission change'
}
Write-Output 'PASS machine installer desktop launch static guards'
