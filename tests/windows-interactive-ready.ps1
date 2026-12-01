$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_ACTIONS -ne 'true') {
    throw 'Interactive desktop initialization is limited to isolated hosted runners.'
}
$os = Get-CimInstance Win32_OperatingSystem
if ($os.ProductType -ne 1 -or [int]$os.BuildNumber -lt 22000) { return }
if (-not ('CloudSyncOobe' -as [type])) {
    Add-Type @'
using System;
using System.Collections.Generic;
using System.Text;
using System.Runtime.InteropServices;
public static class CloudSyncOobe {
  public delegate bool EnumProc(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] private static extern bool EnumWindows(EnumProc callback,IntPtr l);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindow(string cls,string title);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr window,out uint process);
  [DllImport("user32.dll")] public static extern bool ShowWindowAsync(IntPtr h,int command);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr window);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] private static extern int GetClassName(IntPtr h,StringBuilder name,int length);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] private static extern int GetWindowText(IntPtr h,StringBuilder name,int length);
  public static IntPtr[] VisibleWindows() {
    var windows = new List<IntPtr>();
    EnumWindows((h,l) => { if (IsWindowVisible(h)) windows.Add(h); return true; }, IntPtr.Zero);
    return windows.ToArray();
  }
  public static string ClassName(IntPtr h) { var b = new StringBuilder(256); GetClassName(h,b,b.Capacity); return b.ToString(); }
  public static string Title(IntPtr h) { var b = new StringBuilder(256); GetWindowText(h,b,b.Capacity); return b.ToString(); }
}
'@
}
function Hide-CloudSyncFirstLogon {
    foreach ($handle in [CloudSyncOobe]::VisibleWindows()) {
        [uint32]$ownerId = 0
        [void][CloudSyncOobe]::GetWindowThreadProcessId($handle,[ref]$ownerId)
        $proc = Get-Process -Id $ownerId -ErrorAction SilentlyContinue
        if (-not $proc -or -not $proc.Path) { continue }
        $image = $proc.Path
        $class = [CloudSyncOobe]::ClassName($handle)
        $title = [CloudSyncOobe]::Title($handle)
        $isExplorerOobe = $class -eq 'UserOOBEWindowClass' -and $image -ieq (Join-Path $env:WINDIR 'explorer.exe')
        $isSystemHost = $image.StartsWith($env:WINDIR + '\',[StringComparison]::OrdinalIgnoreCase) -and
            ([IO.Path]::GetFileName($image) -in 'CloudExperienceHost.exe','CloudExperienceHostBroker.exe','UserOOBEBroker.exe','msoobe.exe' -or
             $image -like "$env:WINDIR\SystemApps\Microsoft.Windows.CloudExperienceHost_*\*")
        $isPrivacyPage = $image -ieq (Join-Path $env:WINDIR 'System32\WWAHost.exe') -and
            $title -in 'Microsoft account','Choose privacy settings for your device'
        if ($isExplorerOobe -or $isSystemHost -or $isPrivacyPage) {
            Write-Host "Hide first-logon window: $class ($title), $image"
            [void][CloudSyncOobe]::ShowWindowAsync($handle,0)
        }
    }
}
$key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OOBE'
New-Item -Path $key -Force | Out-Null
$previous = Get-ItemProperty -Path $key -Name DisablePrivacyExperience -ErrorAction SilentlyContinue
New-ItemProperty -Path $key -Name DisablePrivacyExperience -PropertyType DWord -Value 1 -Force | Out-Null
# Explorer must load the policy even when the first-logon window has not yet appeared.
if (-not $previous -or $previous.DisablePrivacyExperience -ne 1) {
    Get-Process explorer -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Process (Join-Path $env:WINDIR 'explorer.exe')
}
$deadline = [DateTime]::UtcNow.AddSeconds(30)
do {
    Hide-CloudSyncFirstLogon
    $tray = [CloudSyncOobe]::FindWindow('Shell_TrayWnd',$null)
    if ($tray -ne [IntPtr]::Zero -and [CloudSyncOobe]::IsWindowVisible($tray)) { break }
    Start-Sleep -Milliseconds 500
} while ([DateTime]::UtcNow -lt $deadline)
if ($tray -eq [IntPtr]::Zero -or -not [CloudSyncOobe]::IsWindowVisible($tray)) { throw 'Windows desktop shell did not become ready' }
