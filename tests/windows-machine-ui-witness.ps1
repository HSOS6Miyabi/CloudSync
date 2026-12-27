#requires -Version 7.4
# Observe only the operator-selected visible window. Never launch or dismiss it.
[CmdletBinding()]
param(
 [Parameter(Mandatory)][switch]$AttendedDisposableMachine,
 [Parameter(Mandatory)][string]$ExpectedComputerName,
 [Parameter(Mandatory)][ValidateSet('ChineseSetup','ChineseUninstall','EnglishSetup','EnglishUninstall','Desktop')][string]$Phase,
 [Parameter(Mandatory)][ValidateRange(1,2147483647)][int]$ActorPid,
 [Parameter(Mandatory)][long]$ActorBirthFileTime,
 [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedImageSha256
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if(!$IsWindows -or !$AttendedDisposableMachine -or $env:COMPUTERNAME -cne $ExpectedComputerName){throw 'Explicit attended disposable machine required'}
if(!('CsUiWitnessWin32' -as [type])){
 Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class CsUiWitnessWin32 {
 public delegate bool EnumProc(IntPtr h, IntPtr l);
 [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc cb, IntPtr l);
 [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
 [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
 [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetWindowTextW(IntPtr h, StringBuilder sb, int cap);
 [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern IntPtr SendMessageTimeoutW(IntPtr h, uint msg, UIntPtr w, IntPtr l, uint flags, uint timeout, out UIntPtr res);
 public static string Title(IntPtr h) { var sb = new StringBuilder(512); int n = GetWindowTextW(h, sb, sb.Capacity); return n > 0 ? sb.ToString(0, n) : ""; }
 public static bool Responsive(IntPtr h) { UIntPtr r; return SendMessageTimeoutW(h, 0, UIntPtr.Zero, IntPtr.Zero, 2, 3000, out r) != IntPtr.Zero; }
 public static IntPtr FindProcessVisibleWindow(uint targetPid) {
  IntPtr found = IntPtr.Zero;
  EnumWindows((h, l) => {
   if (!IsWindowVisible(h)) return true;
   uint pid; GetWindowThreadProcessId(h, out pid);
   if (pid != targetPid) return true;
   string t = Title(h);
   if (!string.IsNullOrWhiteSpace(t)) { found = h; return false; }
   return true;
  }, IntPtr.Zero);
  return found;
 }
}
"@
}
$session=(Get-Process -Id $PID).SessionId
$actor=Get-Process -Id $ActorPid
try{
 if(!$session -or $actor.SessionId -ne $session -or $actor.StartTime.ToUniversalTime().ToFileTimeUtc() -ne $ActorBirthFileTime){throw 'Interactive actor mismatch'}
 $path=$actor.Path
 if(!$path -or (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ine $ExpectedImageSha256){throw 'UI process image mismatch'}
 if($Phase -eq 'Desktop'){
  $desktop=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'CloudSync\CloudSyncDesktop.exe'
  if($path -ine $desktop){throw 'Unexpected Desktop path'}
 }
 $actor.Refresh()
 $window=$actor.MainWindowHandle
 $title=$actor.MainWindowTitle
 $usedFallback=$false
 if(!$window.ToInt64() -or [string]::IsNullOrWhiteSpace($title)){
  $window=[CsUiWitnessWin32]::FindProcessVisibleWindow([uint32]$ActorPid)
  if($window.ToInt64()){
   $title=[CsUiWitnessWin32]::Title($window)
   $usedFallback=$true
  }
 }
 $responding=if($usedFallback){[CsUiWitnessWin32]::Responsive($window)}else{$actor.Responding}
 if(!$window.ToInt64() -or !$responding -or [string]::IsNullOrWhiteSpace($title)){throw 'Responsive main window required'}
 if($Phase -eq 'ChineseSetup' -and $title -cnotmatch '^安装 - CloudSync(?:\s|$)'){throw 'Expected Chinese Setup title'}
 if($Phase -eq 'ChineseUninstall' -and $title -cnotmatch '^CloudSync(?:\s.*)? 卸载$'){throw 'Expected Chinese uninstall title'}
 if($Phase -eq 'EnglishSetup' -and $title -cnotmatch '^Setup - CloudSync(?:\s|$)'){throw 'Expected English Setup title'}
 if($Phase -eq 'EnglishUninstall' -and $title -cnotmatch '^CloudSync(?:\s.*)? Uninstall$'){throw 'Expected English uninstall title'}
 $actor.Refresh()
 $afterWindow=if($usedFallback){$window}else{$actor.MainWindowHandle}
 $afterTitle=if($usedFallback){[CsUiWitnessWin32]::Title($window)}else{$actor.MainWindowTitle}
 if($actor.HasExited -or $afterWindow -ne $window -or !(if($usedFallback){[CsUiWitnessWin32]::IsWindowVisible($window)}else{$true}) -or $afterTitle -cne $title){throw 'Window changed during observation'}
 # Do not include raw window text, potentially containing user data.
 [ordered]@{phase=$Phase;actorPid=$ActorPid;actorBirthFileTime=$ActorBirthFileTime;imageSha256=$ExpectedImageSha256
  responsiveWindow=$true;chineseCaptionChecked=($Phase -in 'ChineseSetup','ChineseUninstall');englishCaptionChecked=($Phase -in 'EnglishSetup','EnglishUninstall');noMutation=$true}|ConvertTo-Json
}finally{$actor.Dispose()}
