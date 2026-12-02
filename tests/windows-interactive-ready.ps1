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
  [DllImport("user32.dll")] private static extern bool EnumChildWindows(IntPtr parent,EnumProc callback,IntPtr l);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindow(string cls,string title);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr window,out uint process);
  [DllImport("user32.dll")] public static extern bool ShowWindowAsync(IntPtr h,int command);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr window);
  [DllImport("user32.dll")] private static extern IntPtr GetAncestor(IntPtr window,uint flags);
  [DllImport("user32.dll")] private static extern int GetSystemMetrics(int index);
  [StructLayout(LayoutKind.Sequential)] private struct POINT { public int X,Y; }
  [DllImport("user32.dll")] private static extern IntPtr WindowFromPoint(POINT point);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] private static extern int GetClassName(IntPtr h,StringBuilder name,int length);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] private static extern int GetWindowText(IntPtr h,StringBuilder name,int length);
  [DllImport("kernel32.dll")] private static extern IntPtr OpenProcess(uint access,bool inherit,uint id);
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode)] private static extern bool QueryFullProcessImageName(IntPtr process,uint flags,StringBuilder name,ref uint length);
  [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
  public static IntPtr[] VisibleWindows() {
    var windows = new HashSet<IntPtr>();
    EnumWindows((h,l) => { if (IsWindowVisible(h)) windows.Add(h); return true; }, IntPtr.Zero);
    int width=GetSystemMetrics(0),height=GetSystemMetrics(1);
    for(int y=1;y<=3;y++)for(int x=1;x<=3;x++) {
      var h=WindowFromPoint(new POINT { X=width*x/4, Y=height*y/4 });
      var root=GetAncestor(h,2);
      if(root!=IntPtr.Zero)windows.Add(root);
    }
    return new List<IntPtr>(windows).ToArray();
  }
  public static IntPtr[] Descendants(IntPtr root) {
    var windows = new List<IntPtr>(); windows.Add(root);
    EnumChildWindows(root,(h,l) => { windows.Add(h); return true; },IntPtr.Zero);
    return windows.ToArray();
  }
  public static string ClassName(IntPtr h) { var b = new StringBuilder(256); GetClassName(h,b,b.Capacity); return b.ToString(); }
  public static string Title(IntPtr h) { var b = new StringBuilder(256); GetWindowText(h,b,b.Capacity); return b.ToString(); }
  public static string ImagePath(IntPtr h) {
    uint id; GetWindowThreadProcessId(h,out id);
    var process=OpenProcess(0x1000,false,id); if(process==IntPtr.Zero)return "";
    try { uint n=32768;var b=new StringBuilder((int)n);return QueryFullProcessImageName(process,0,b,ref n)?b.ToString():""; }
    finally { CloseHandle(process); }
  }
  public static string SetupChild(IntPtr root) {
    var windows=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
    foreach(var h in Descendants(root)) {
      var image=ImagePath(h);var name=System.IO.Path.GetFileName(image);var title=Title(h);
      if(!image.StartsWith(windows+"\\",StringComparison.OrdinalIgnoreCase))continue;
      if(image.Equals(windows+"\\System32\\SystemPropertiesPerformance.exe",StringComparison.OrdinalIgnoreCase) && ClassName(root)=="#32770" && Title(root)=="System Properties")return image;
      if(ClassName(h)=="UserOOBEWindowClass" && image.Equals(windows+"\\explorer.exe",StringComparison.OrdinalIgnoreCase))return image;
      if(name.Equals("CloudExperienceHost.exe",StringComparison.OrdinalIgnoreCase) || name.Equals("CloudExperienceHostBroker.exe",StringComparison.OrdinalIgnoreCase) || name.Equals("UserOOBEBroker.exe",StringComparison.OrdinalIgnoreCase) || name.Equals("msoobe.exe",StringComparison.OrdinalIgnoreCase))return image;
      if(image.IndexOf("\\SystemApps\\Microsoft.Windows.CloudExperienceHost_",StringComparison.OrdinalIgnoreCase)>=0)return image;
      if(image.Equals(windows+"\\System32\\WWAHost.exe",StringComparison.OrdinalIgnoreCase) && (title.Equals("Microsoft account",StringComparison.OrdinalIgnoreCase) || title.Equals("Choose privacy settings for your device",StringComparison.OrdinalIgnoreCase)))return image;
    }
    return "";
  }
}
'@
}
function Hide-CloudSyncFirstLogon {
    foreach ($handle in [CloudSyncOobe]::VisibleWindows()) {
        $content = [CloudSyncOobe]::SetupChild($handle)
        if ($content) {
            Write-Host "Hide first-logon window: $([CloudSyncOobe]::ClassName($handle)) ($([CloudSyncOobe]::Title($handle))), $content"
            [void][CloudSyncOobe]::ShowWindowAsync($handle,0)
        }
    }
}
function Write-CloudSyncDesktopWindows {
    foreach ($handle in [CloudSyncOobe]::VisibleWindows()) {
        foreach ($child in [CloudSyncOobe]::Descendants($handle)) {
            Write-Host ("WINDOW root={0} handle={1} class={2} title={3} image={4}" -f $handle,$child,[CloudSyncOobe]::ClassName($child),[CloudSyncOobe]::Title($child),[CloudSyncOobe]::ImagePath($child))
        }
    }
}
$key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OOBE'
New-Item -Path $key -Force | Out-Null
$previous = Get-ItemProperty -Path $key -Name DisablePrivacyExperience -ErrorAction SilentlyContinue
New-ItemProperty -Path $key -Name DisablePrivacyExperience -PropertyType DWord -Value 1 -Force | Out-Null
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
if ($tray -eq [IntPtr]::Zero -or -not [CloudSyncOobe]::IsWindowVisible($tray)) { Write-CloudSyncDesktopWindows; throw 'Windows desktop shell did not become ready' }
