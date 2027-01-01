#requires -Version 7.4
# Observe only the operator-selected visible window. Never launch or dismiss it.
[CmdletBinding()]
param(
 [Parameter(Mandatory)][switch]$AttendedDisposableMachine,
 [Parameter(Mandatory)][string]$ExpectedComputerName,
 [Parameter(Mandatory)][ValidateSet('ChineseSetup','ChineseUninstall','Desktop')][string]$Phase,
 [Parameter(Mandatory)][ValidateRange(1,2147483647)][int]$ActorPid,
 [Parameter(Mandatory)][long]$ActorBirthFileTime,
 [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedImageBlake3
)
. (Join-Path $PSScriptRoot '../windows/installer/InstallerBlake3.ps1')
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if(!$IsWindows -or !$AttendedDisposableMachine -or $env:COMPUTERNAME -cne $ExpectedComputerName){throw 'Explicit attended disposable machine required'}
$session=(Get-Process -Id $PID).SessionId
$actor=Get-Process -Id $ActorPid
try{
 if(!$session -or $actor.SessionId -ne $session -or $actor.StartTime.ToUniversalTime().ToFileTimeUtc() -ne $ActorBirthFileTime){throw 'Interactive actor mismatch'}
 $path=$actor.Path
 if(!$path -or (Get-InstallerBlake3 -Path $path) -ine $ExpectedImageBlake3){throw 'UI process image mismatch'}
 if($Phase -eq 'Desktop'){
  $desktop=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'CloudSync\CloudSyncDesktop.exe'
  if($path -ine $desktop){throw 'Unexpected Desktop path'}
 }
 $actor.Refresh()
 $window=$actor.MainWindowHandle
 $title=$actor.MainWindowTitle
 if(!$window.ToInt64() -or !$actor.Responding -or [string]::IsNullOrWhiteSpace($title)){throw 'Responsive main window required'}
 if($Phase -eq 'ChineseSetup' -and $title -cnotmatch '^安装 - CloudSync(?:\s|$)'){throw 'Expected Chinese Setup title'}
 if($Phase -eq 'ChineseUninstall' -and $title -cnotmatch '^CloudSync(?:\s.*)? 卸载$'){throw 'Expected Chinese uninstall title'}
 $actor.Refresh()
 if($actor.HasExited -or $actor.MainWindowHandle -ne $window -or $actor.MainWindowTitle -cne $title){throw 'Window changed during observation'}
 # Do not include raw window text, potentially containing user data.
 [ordered]@{phase=$Phase;actorPid=$ActorPid;actorBirthFileTime=$ActorBirthFileTime;imageBlake3=$ExpectedImageBlake3
  responsiveWindow=$true;chineseCaptionChecked=($Phase -ne 'Desktop');noMutation=$true}|ConvertTo-Json
}finally{$actor.Dispose()}
