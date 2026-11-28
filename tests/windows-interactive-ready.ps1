$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_ACTIONS -ne 'true') {
    throw 'Interactive desktop initialization is limited to isolated hosted runners.'
}
$os = Get-CimInstance Win32_OperatingSystem
if ($os.ProductType -ne 1 -or [int]$os.BuildNumber -lt 22000) { return }
$key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OOBE'
New-Item -Path $key -Force | Out-Null
New-ItemProperty -Path $key -Name DisablePrivacyExperience -PropertyType DWord -Value 1 -Force | Out-Null
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class CloudSyncOobe {
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindow(string cls,string title);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr window,out uint process);
  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h,uint m,IntPtr w,IntPtr l);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr window);
}
'@
for ($attempt=0; $attempt -lt 8; $attempt++) {
    $h = [CloudSyncOobe]::FindWindow('UserOOBEWindowClass',$null)
    if ($h -eq [IntPtr]::Zero -or -not [CloudSyncOobe]::IsWindowVisible($h)) { return }
    [uint32]$owner = 0
    [void][CloudSyncOobe]::GetWindowThreadProcessId($h,[ref]$owner)
    $proc = Get-Process -Id $owner -ErrorAction SilentlyContinue
    if (-not $proc -or $proc.Path -ine (Join-Path $env:WINDIR 'explorer.exe')) { throw 'Unexpected first-logon window owner' }
    [void][CloudSyncOobe]::PostMessage($h,0x0010,[IntPtr]::Zero,[IntPtr]::Zero)
    Start-Sleep -Milliseconds 500
}
# Explorer can recreate its first-logon window until the process reloads policy.
Get-Process explorer -ErrorAction Stop | Stop-Process -Force
Start-Process (Join-Path $env:WINDIR 'explorer.exe')
Start-Sleep -Seconds 3
$h = [CloudSyncOobe]::FindWindow('UserOOBEWindowClass',$null)
if ($h -ne [IntPtr]::Zero -and [CloudSyncOobe]::IsWindowVisible($h)) { throw 'Windows privacy experience remains visible' }
