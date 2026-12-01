param([Parameter(Mandatory=$true)][string]$Executable,[switch]$CustomCommands)
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Explorer UI validation requires an isolated GitHub-hosted Windows runner' }
$os = Get-CimInstance Win32_OperatingSystem
if ([int]$os.BuildNumber -lt 22000 -or $os.ProductType -ne 1) { throw 'Windows 11 client is required' }
. "$PSScriptRoot/windows-interactive-ready.ps1"
$exe = (Resolve-Path $Executable).Path
$out = [IO.Path]::GetFullPath('dist/explorer-review')
New-Item -ItemType Directory -Path $out -Force | Out-Null
Remove-Item (Join-Path $out 'result.txt') -ErrorAction SilentlyContinue
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes,System.Drawing,System.Windows.Forms
if (-not ('ExplorerInput' -as [type])) {
    Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class ExplorerInput {
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hwnd);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hwnd,int command);
  [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr hwnd,IntPtr after,int x,int y,int cx,int cy,uint flags);
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x,int y);
  [DllImport("user32.dll")] public static extern void mouse_event(uint flags,uint dx,uint dy,uint data,UIntPtr extra);
  [DllImport("user32.dll")] public static extern IntPtr SetThreadDpiAwarenessContext(IntPtr context);
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern IntPtr GetAncestor(IntPtr window,uint flags);
  [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X,Y; }
  [DllImport("user32.dll")] private static extern IntPtr WindowFromPoint(POINT point);
  public static IntPtr RootAt(int x,int y) { return GetAncestor(WindowFromPoint(new POINT {X=x,Y=y}),2); }
}
'@
}
[void][ExplorerInput]::SetThreadDpiAwarenessContext([IntPtr](-4))
function Wait-Until([scriptblock]$Condition,[string]$Label,[int]$Seconds=60) {
    $deadline = [DateTime]::UtcNow.AddSeconds($Seconds)
    do {
        $value = & $Condition
        if ($value) { return $value }
        Start-Sleep -Milliseconds 400
    } while ([DateTime]::UtcNow -lt $deadline)
    $foreground = [ExplorerInput]::GetForegroundWindow()
    Write-Host "TIMEOUT $Label expected=$hwnd foreground=$foreground class=$([CloudSyncOobe]::ClassName($foreground)) title=$([CloudSyncOobe]::Title($foreground)) image=$([CloudSyncOobe]::ImagePath($foreground))"
    Write-CloudSyncDesktopWindows
    throw "Timed out: $Label"
}
function Capture([string]$Name) {
    $b = [Windows.Forms.Screen]::PrimaryScreen.Bounds
    $image = New-Object Drawing.Bitmap $b.Width,$b.Height
    $g = [Drawing.Graphics]::FromImage($image)
    try {
        $g.CopyFromScreen($b.Location,[Drawing.Point]::Empty,$b.Size)
        $image.Save((Join-Path $out "$Name.png"),[Drawing.Imaging.ImageFormat]::Png)
    } finally { $g.Dispose();$image.Dispose() }
}
function Attr([string]$Name) { return [int][IO.File]::GetAttributes((Join-Path $local $Name)) }
function Is-Online([string]$Name) { return ((Attr $Name) -band 0x401000) -ne 0 }
function Start-Agent([string]$Arguments,[string]$Name) {
    Start-Process -FilePath $exe -ArgumentList $Arguments -RedirectStandardOutput (Join-Path $out "$Name.stdout.log") -RedirectStandardError (Join-Path $out "$Name.stderr.log") -PassThru -WindowStyle Hidden
}
function Find-Item([System.Windows.Automation.AutomationElement]$Root,[string]$Name) {
    $condition = New-Object System.Windows.Automation.PropertyCondition ([System.Windows.Automation.AutomationElement]::ControlTypeProperty),([System.Windows.Automation.ControlType]::ListItem)
    foreach ($item in $Root.FindAll([System.Windows.Automation.TreeScope]::Descendants,$condition)) {
        try { if ($item.Current.Name -like "$Name*" -and -not $item.Current.IsOffscreen) {return $item} } catch {}
    }
    return $null
}
function Find-Menu([string]$Name) {
    $condition = New-Object System.Windows.Automation.PropertyCondition ([System.Windows.Automation.AutomationElement]::NameProperty),$Name
    $root = [System.Windows.Automation.AutomationElement]::RootElement
    foreach ($item in $root.FindAll([System.Windows.Automation.TreeScope]::Descendants,$condition)) {
        try { if (-not $item.Current.IsOffscreen -and $item.Current.IsEnabled) { return $item } } catch {}
    }
    return $null
}
function Open-Menu([string]$Name) {
    $item = Wait-Until { Find-Item $ui $Name } "Explorer list item $Name"
    $r = $item.Current.BoundingRectangle
    if ($r.Width -lt 5 -or $r.Height -lt 5) { throw 'Invalid Explorer item rectangle' }
    $x = [int]($r.Left+8); $y = [int]($r.Top+$r.Height/2)
    $null = Wait-Until {
        Hide-CloudSyncFirstLogon
        [void][ExplorerInput]::SetForegroundWindow($hwnd)
        [ExplorerInput]::RootAt($x,$y) -eq $hwnd
    } 'unobstructed Explorer list item' 15
    [void][ExplorerInput]::SetCursorPos($x,$y)
    [ExplorerInput]::mouse_event(2,0,0,0,[UIntPtr]::Zero)
    [ExplorerInput]::mouse_event(4,0,0,0,[UIntPtr]::Zero)
    $null = Wait-Until { [ExplorerInput]::GetForegroundWindow() -eq $hwnd } 'Explorer activation after selecting the item' 15
    [ExplorerInput]::mouse_event(8,0,0,0,[UIntPtr]::Zero)
    [ExplorerInput]::mouse_event(16,0,0,0,[UIntPtr]::Zero)
    Start-Sleep -Milliseconds 500
}
function Invoke-Menu($Item) {
    $r = $Item.Current.BoundingRectangle
    [void][ExplorerInput]::SetCursorPos([int]($r.Left+$r.Width/2),[int]($r.Top+$r.Height/2))
    [ExplorerInput]::mouse_event(2,0,0,0,[UIntPtr]::Zero)
    [ExplorerInput]::mouse_event(4,0,0,0,[UIntPtr]::Zero)
}
$testBase = Join-Path $env:LOCALAPPDATA 'CloudSync\Tests'
New-Item -ItemType Directory -Path $testBase -Force | Out-Null
$testVolume = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($testBase))
if ($testVolume.DriveFormat -ne 'NTFS') { throw "Cloud Files tests require NTFS: $($testVolume.Name) uses $($testVolume.DriveFormat)" }
Write-Host "Cloud Files workspace volume: $($testVolume.Name) $($testVolume.DriveFormat)"
$testRoot = Join-Path $testBase ("cloudsync-explorer-"+[Guid]::NewGuid())
$remote = Join-Path $testRoot 'server'
$local = Join-Path $testRoot 'workspace'
$serverState = Join-Path $testRoot 'server-state'
$clientState = Join-Path $testRoot 'client-state'
foreach ($p in $remote,$local,$serverState,$clientState) { New-Item -ItemType Directory -Path $p -Force | Out-Null }
$previousToken = $env:CLOUDSYNC_TOKEN
$previousProfile = $env:CLOUDSYNC_DESKTOP_PROFILE
$profile = 'explorer-test-' + [Guid]::NewGuid().ToString('N')
$profileKey = "HKCU:\Software\CloudSync\Desktop\Profiles\$profile"
if ($CustomCommands) {
    $env:CLOUDSYNC_DESKTOP_PROFILE = $profile
    New-Item -Path $profileKey -Force | Out-Null
    New-ItemProperty -Path $profileKey -Name ShellRoot -Value $local -Force | Out-Null
    New-ItemProperty -Path $profileKey -Name Mode -Value '0' -Force | Out-Null
}
$env:CLOUDSYNC_TOKEN = [Guid]::NewGuid().ToString('N')
$server = $null; $client = $null; $window = $null
try {
    Hide-CloudSyncFirstLogon
    $bytes = New-Object byte[] 1048576
    (New-Object Random 15).NextBytes($bytes)
    foreach ($n in 'online.cloudsyncdemo','cached.cloudsyncdemo','pinned.cloudsyncdemo') {
        [IO.File]::WriteAllBytes((Join-Path $remote $n),$bytes)
    }
    [IO.File]::WriteAllText((Join-Path $local 'excluded.cloudsyncdemo'),'Local-only test data')
    [IO.File]::WriteAllText((Join-Path $clientState 'exclusions.txt'),"excluded.cloudsyncdemo"+[Environment]::NewLine,(New-Object Text.UTF8Encoding $false))
    $listener = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Loopback),0
    $listener.Start();$port = $listener.LocalEndpoint.Port;$listener.Stop()
    $url = "http://127.0.0.1:$port"
    $server = Start-Agent ('server --root "{0}" --state "{1}" --listen 127.0.0.1:{2} --interval 1' -f $remote,$serverState,$port) 'server'
    $null = Wait-Until { if ($server.HasExited) {throw "Server exited with code $($server.ExitCode)"}; try { $tcp = New-Object Net.Sockets.TcpClient; try { $tcp.Connect("127.0.0.1",$port); $tcp.Connected } finally { $tcp.Dispose() } } catch { $false } } 'server TCP readiness'
    $client = Start-Agent ('client --root "{0}" --state "{1}" --server {2} --cloud-files --notify poll --interval 1' -f $local,$clientState,$url) 'client'
    $null = Wait-Until { if ($client.HasExited) {throw "Synchronization agent exited with code $($client.ExitCode)"}; (Test-Path (Join-Path $local 'online.cloudsyncdemo')) -and (Select-String -Path (Join-Path $out 'client.stdout.log') -Pattern '^SYNC OK' -Quiet) } 'initial synchronization'
    if (-not (Is-Online 'online.cloudsyncdemo')) {throw 'Expected an online-only file'}
    $actual = [IO.File]::ReadAllBytes((Join-Path $local 'cached.cloudsyncdemo'))
    if ([Convert]::ToBase64String($actual) -ne [Convert]::ToBase64String($bytes)) {throw 'Hydrated bytes differ'}
    & attrib.exe +P -U (Join-Path $local 'pinned.cloudsyncdemo')
    if ($LASTEXITCODE -ne 0) {throw 'Pin request failed'}
    $null = Wait-Until { ((Attr 'pinned.cloudsyncdemo') -band 0x80000) -and -not (Is-Online 'pinned.cloudsyncdemo') } 'pinned file hydration'
    if (Test-Path (Join-Path $remote 'excluded.cloudsyncdemo')) {throw 'Excluded file reached the server'}
    Start-Process explorer.exe -ArgumentList ('"{0}"' -f $local)
    $shell = New-Object -ComObject Shell.Application
    $window = Wait-Until {
        foreach ($w in @($shell.Windows())) {
            try { if ($w.Document.Folder.Self.Path -eq $local) {return $w} } catch {}
        }
    } 'Explorer workspace window'
    $window.Document.CurrentViewMode = 4
    $hwnd = [IntPtr]([long]$window.HWND)
    [void][ExplorerInput]::ShowWindow($hwnd,3)
    [void][ExplorerInput]::SetWindowPos($hwnd,[IntPtr](-1),0,0,0,0,0x43)
    $ui = [System.Windows.Automation.AutomationElement]::FromHandle($hwnd)
    $null = Wait-Until {
        Hide-CloudSyncFirstLogon
        [void][ExplorerInput]::SetForegroundWindow($hwnd)
        $item = Find-Item $ui 'online'
        if ($item) {
            $r = $item.Current.BoundingRectangle
            if ($r.Width -gt 5 -and $r.Height -gt 5 -and
                [ExplorerInput]::RootAt([int]($r.Left+8),[int]($r.Top+$r.Height/2)) -eq $hwnd) { return $item }
        }
    } 'unobstructed Explorer details view'
    Capture '01-availability-states'
    Open-Menu 'online'
    $null = Wait-Until { Find-Menu 'Show more options' } 'Windows 11 primary context menu' 15
    $pin = Wait-Until { Find-Menu 'Always keep on this device' } 'native pin command in primary context menu' 15
    Capture '02-windows11-context-menu'
    Invoke-Menu $pin
    $null = Wait-Until { ((Attr 'online.cloudsyncdemo') -band 0x80000) -and -not (Is-Online 'online.cloudsyncdemo') } 'pin through Explorer menu'
    Capture '03-pinned-through-menu'
    Open-Menu 'online'
    $free = Wait-Until { Find-Menu 'Free up space' } 'native free-space command in primary context menu' 15
    Capture '04-free-space-menu'
    Invoke-Menu $free
    $null = Wait-Until { Is-Online 'online.cloudsyncdemo' } 'release space through Explorer menu'
    Capture '05-online-through-menu'
    if (-not (Test-Path (Join-Path $remote 'online.cloudsyncdemo'))) {throw 'Release removed server content'}
    if ([IO.File]::ReadAllText((Join-Path $local 'excluded.cloudsyncdemo')) -ne 'Local-only test data') {throw 'Excluded content changed'}
    if ([Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $local 'online.cloudsyncdemo'))) -ne [Convert]::ToBase64String($bytes)) {throw 'Released file failed to hydrate'}
    if ($CustomCommands) {
        function Custom-Menu([string]$Title) {
            Open-Menu 'online'
            $null = Wait-Until { Find-Menu 'Show more options' } 'primary context menu'
            $command = Find-Menu $Title
            if (-not $command) {
                $group = Wait-Until { Find-Menu 'CloudSync' } 'CloudSync command group' 15
                Invoke-Menu $group
                $command = Wait-Until { Find-Menu $Title } $Title 15
            }
            return $command
        }
        $exclude = Custom-Menu 'Exclude from synchronization'
        Capture '06-cloudsync-exclusion-command'
        Invoke-Menu $exclude
        $manual = Join-Path $clientState 'exclusions.manual.txt'
        $null = Wait-Until { (Test-Path $manual) -and ((Get-Content $manual -Raw) -match 'path:online.cloudsyncdemo') } 'exclusion from Explorer'
        $include = Custom-Menu 'Include in synchronization'
        Invoke-Menu $include
        $null = Wait-Until { (Test-Path $manual) -and ((Get-Content $manual -Raw) -notmatch 'path:online.cloudsyncdemo') } 're-inclusion from Explorer'
        if (-not (Test-Path (Join-Path $remote 'online.cloudsyncdemo'))) {throw 'Exclusion removed remote content'}
    }
    $window.Quit();$window = $null
    New-Item -ItemType File -Path (Join-Path $clientState 'detach.request') -Force | Out-Null
    if (-not $client.WaitForExit(60000)) {throw 'Restoring local files did not finish'}
    if ($client.ExitCode -ne 0) {throw "Restoring local files failed with code $($client.ExitCode)"}
    if (-not (Select-String -Path (Join-Path $out 'client.stdout.log') -Pattern '^DETACH OK$' -Quiet)) {throw 'Agent did not confirm successful detachment'}
    foreach ($name in 'online.cloudsyncdemo','cached.cloudsyncdemo','pinned.cloudsyncdemo') {
        if ((Attr $name) -band 0x400) {throw "Placeholder remained after detachment: $name"}
        if ([Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $local $name))) -ne [Convert]::ToBase64String($bytes)) {throw "Detached file content differs: $name"}
    }
    if ([IO.File]::ReadAllText((Join-Path $local 'excluded.cloudsyncdemo')) -ne 'Local-only test data') {throw 'Detached excluded file content differs'}
    'PASS: native Windows 11 menu, pin, release, exclusions, and complete local file restoration' | Set-Content (Join-Path $out 'result.txt')
} catch {
    Capture 'failure-desktop'
    Get-ChildItem -LiteralPath $out -Filter '*.log' | ForEach-Object { Write-Host "=== $($_.Name) ==="; Get-Content $_.FullName -Tail 30 | Write-Host }
    throw
} finally {
    if ($window) {try {$window.Quit()} catch {}}
    if ($client -and -not $client.HasExited) {
        New-Item -ItemType File -Path (Join-Path $clientState 'detach.request') -Force | Out-Null
        if (-not $client.WaitForExit(30000)) { $client.Kill();$client.WaitForExit() }
    }
    if ($server -and -not $server.HasExited) {$server.Kill();$server.WaitForExit()}
    $env:CLOUDSYNC_TOKEN = $previousToken
    $env:CLOUDSYNC_DESKTOP_PROFILE = $previousProfile
    if ($CustomCommands) {
        Remove-Item -LiteralPath $profileKey -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath (Join-Path $env:LOCALAPPDATA "CloudSync\Workspaces\$profile.json") -Force -ErrorAction SilentlyContinue
    }
}
