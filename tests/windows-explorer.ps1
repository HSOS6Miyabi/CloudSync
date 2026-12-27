param([Parameter(Mandatory=$true)][string]$Executable,[switch]$CustomCommands,[switch]$VerifyNativeStatusRefresh)
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Explorer UI validation requires an isolated GitHub-hosted Windows runner' }
$os = Get-CimInstance Win32_OperatingSystem
if ([int]$os.BuildNumber -lt 22000 -or $os.ProductType -ne 1) { throw 'Windows 11 client is required' }
. "$PSScriptRoot/windows-interactive-ready.ps1"
$exe = (Resolve-Path $Executable).Path
$out = [IO.Path]::GetFullPath('dist/explorer-review')
if ($VerifyNativeStatusRefresh) {
    foreach ($artifact in 'native-status-refresh.json','status-online.png','status-pinned.png','status-released.png') {
        if (Test-Path -LiteralPath (Join-Path $out $artifact)) {
            throw "HOLD: prior $artifact exists. Use a fresh isolated artifact directory"
        }
    }
}
New-Item -ItemType Directory -Path $out -Force | Out-Null
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes,WindowsBase,System.Drawing,System.Windows.Forms
if ($VerifyNativeStatusRefresh) { . "$PSScriptRoot/windows-explorer-native-status-observation.ps1" }
if (-not ('ExplorerInput' -as [type])) {
    Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class ExplorerInput {
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hwnd);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hwnd,int command);
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x,int y);
  [DllImport("user32.dll")] public static extern void mouse_event(uint flags,uint dx,uint dy,uint data,UIntPtr extra);
  [DllImport("user32.dll")] public static extern IntPtr SetThreadDpiAwarenessContext(IntPtr context);
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hwnd,out uint process);
  [DllImport("user32.dll")] public static extern void keybd_event(byte key,byte scan,uint flags,UIntPtr extra);
  [DllImport("user32.dll")] public static extern IntPtr GetAncestor(IntPtr window,uint flags);
  [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X,Y; }
  [DllImport("user32.dll")] private static extern IntPtr WindowFromPoint(POINT point);
  public static IntPtr RootAt(int x,int y) { return GetAncestor(WindowFromPoint(new POINT {X=x,Y=y}),2); }
}
'@
}
$oldDpi = [ExplorerInput]::SetThreadDpiAwarenessContext([IntPtr](-4))
function Wait-Until([scriptblock]$Condition,[string]$Label,[int]$Seconds=60) {
    $deadline = [DateTime]::UtcNow.AddSeconds($Seconds)
    do {
        $value = & $Condition
        if ($value) { return $value }
        Start-Sleep -Milliseconds 400
    } while ([DateTime]::UtcNow -lt $deadline)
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
    $process = Start-Process -FilePath $exe -ArgumentList $Arguments -RedirectStandardOutput (Join-Path $out "$Name.stdout.log") -RedirectStandardError (Join-Path $out "$Name.stderr.log") -PassThru -WindowStyle Hidden
    # Retain the OS handle so Windows PowerShell can read the exit status after termination.
    $null = $process.Handle
    return $process
}
function Find-Menu([string]$Name) {
    $condition = New-Object System.Windows.Automation.PropertyCondition ([System.Windows.Automation.AutomationElement]::NameProperty),$Name
    $root = [System.Windows.Automation.AutomationElement]::RootElement
    foreach ($item in $root.FindAll([System.Windows.Automation.TreeScope]::Descendants,$condition)) {
        try {
            if ($item.Current.IsOffscreen -or -not $item.Current.IsEnabled -or $item.Current.ProcessId -ne $ui.Current.ProcessId) { continue }
            $node = $item
            while ($node -and $node.Current.ProcessId -eq $ui.Current.ProcessId) {
                if ($node.Current.ControlType -eq [System.Windows.Automation.ControlType]::MenuItem) { return $node }
                $node = [System.Windows.Automation.TreeWalker]::ControlViewWalker.GetParent($node)
            }
        } catch [System.Windows.Automation.ElementNotAvailableException] {}

    }
    return $null
}
function Select-ExplorerFile([string]$Name) {
    $target = $window.Document.Folder.ParseName($Name)
    if (-not $target -or $target.Path -ine (Join-Path $local $Name)) { throw "Explorer cannot resolve $Name" }
    # Select, deselect other items, bring into view and set keyboard focus.
    $window.Document.SelectItem($target,29)
    $displayNames = @($target.Name,$Name,[IO.Path]::GetFileNameWithoutExtension($Name)) | Select-Object -Unique
    $point = Wait-Until {
        Hide-CloudSyncFirstLogon
        [void][ExplorerInput]::SetForegroundWindow($hwnd)
        $selected = $window.Document.SelectedItems()
        if ($selected.Count -ne 1 -or $selected.Item(0).Path -ine $target.Path) { return }
        foreach ($display in $displayNames) {
            $condition = New-Object System.Windows.Automation.PropertyCondition ([System.Windows.Automation.AutomationElement]::NameProperty),$display
            foreach ($item in $ui.FindAll([System.Windows.Automation.TreeScope]::Descendants,$condition)) {
                try {
                    $p = $item.GetClickablePoint()
                    if ([ExplorerInput]::RootAt([int]$p.X,[int]$p.Y) -eq $hwnd) { return $p }
                } catch [System.Windows.Automation.NoClickablePointException] {} catch [System.Windows.Automation.ElementNotAvailableException] {}
            }
        }
    } "visible selected file $Name"
    return $point
}
function Open-Menu([string]$Name) {
    $point = Select-ExplorerFile $Name
    if (-not [ExplorerInput]::SetCursorPos([int]$point.X,[int]$point.Y) -or [ExplorerInput]::RootAt([int]$point.X,[int]$point.Y) -ne $hwnd) { throw 'Explorer file is no longer visible' }
    [ExplorerInput]::mouse_event(8,0,0,0,[UIntPtr]::Zero)
    [ExplorerInput]::mouse_event(16,0,0,0,[UIntPtr]::Zero)
    $null = Wait-Until { Find-Menu 'Show more options' } 'Windows 11 primary context menu' 15
}
function Send-MenuKey([byte]$Key) {
    [uint32]$processId=0
    [void][ExplorerInput]::GetWindowThreadProcessId([ExplorerInput]::GetForegroundWindow(),[ref]$processId)
    if ($processId -ne $ui.Current.ProcessId) { throw "Explorer menu lost foreground focus to process $processId" }
    [ExplorerInput]::keybd_event($Key,0,0,[UIntPtr]::Zero)
    [ExplorerInput]::keybd_event($Key,0,2,[UIntPtr]::Zero)
    Start-Sleep -Milliseconds 120
}
function Invoke-Menu($Item) {
    $name = $Item.Current.Name
    $traceFile = Join-Path $out 'menu-input.txt'
    "Target: $name, bounds: $($Item.Current.BoundingRectangle)" | Add-Content $traceFile
    Send-MenuKey 0x24
    for ($i=0;$i -lt 40;$i++) {
        $node=[System.Windows.Automation.AutomationElement]::FocusedElement
        if ($node) { "Focus: $($node.Current.Name), $($node.Current.ClassName)" | Add-Content $traceFile }
        while ($node -and $node.Current.ProcessId -eq $ui.Current.ProcessId) {
            if ($node.Current.Name -eq $name -and $node.Current.ControlType -eq [System.Windows.Automation.ControlType]::MenuItem) {
                if ($name -eq 'CloudSync') { Send-MenuKey 0x27 } else { Send-MenuKey 0x0D }
                return
            }
            $node=[System.Windows.Automation.TreeWalker]::ControlViewWalker.GetParent($node)
        }
        Send-MenuKey 0x28
    }
    throw "Explorer did not focus the menu command: $name"
}
# Windows 11 StorageProviderSyncRootManager omits AppData roots from ById/ByFolder
# readback (0x80070490). Place Explorer workspaces under the NTFS UserProfile root.
$testBase = Join-Path ([Environment]::GetFolderPath('UserProfile')) '.cloudsync-explorer-tests'
$detached = $false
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
    $null = Wait-Until { try { $tcp = New-Object Net.Sockets.TcpClient; try { $tcp.Connect("127.0.0.1",$port); $tcp.Connected } finally { $tcp.Dispose() } } catch { $false } } 'server TCP readiness'
    $client = Start-Agent ('client --root "{0}" --state "{1}" --server {2} --cloud-files --notify poll --interval 1' -f $local,$clientState,$url) 'client'
    $null = Wait-Until { if ($client.HasExited) {throw "Synchronization agent exited with code $($client.ExitCode)"}; (Test-Path (Join-Path $local 'online.cloudsyncdemo')) -and (Select-String -Path (Join-Path $out 'client.stdout.log') -Pattern '^SYNC OK' -Quiet) } 'initial synchronization'
    if (-not (Is-Online 'online.cloudsyncdemo')) {throw 'Expected an online-only file'}
    $actual = [IO.File]::ReadAllBytes((Join-Path $local 'cached.cloudsyncdemo'))
    if ([Convert]::ToBase64String($actual) -ne [Convert]::ToBase64String($bytes)) {throw 'Hydrated bytes differ'}
    & attrib.exe +P -U (Join-Path $local 'pinned.cloudsyncdemo')
    if ($LASTEXITCODE -ne 0) {throw 'Pin request failed'}
    $null = Wait-Until { ((Attr 'pinned.cloudsyncdemo') -band 0x80000) -and -not (Is-Online 'pinned.cloudsyncdemo') } 'pinned file hydration'
    if (Test-Path (Join-Path $remote 'excluded.cloudsyncdemo')) {throw 'Excluded file reached the server'}
    $shell = New-Object -ComObject Shell.Application
    $beforeExplorerHwnds = @($shell.Windows() | Where-Object { try { $_.FullName -like '*\explorer.exe' } catch { $false } } | ForEach-Object { [long]$_.HWND })
    Start-Process explorer.exe -ArgumentList '::{20D04FE0-3AEA-1069-A2D8-08002B30309D}'
    $window = Wait-Until {
        foreach ($w in @($shell.Windows())) {
            try {
                if (($w.FullName -like '*\explorer.exe') -and ($beforeExplorerHwnds -notcontains [long]$w.HWND)) { return $w }
            } catch {}
        }
    } 'Explorer window'
    $window.Navigate($local)
    $null = Wait-Until {
        try { $window.Document.Folder.Self.Path -ieq $local } catch { $false }
    } 'Explorer workspace window'
    $window.Document.CurrentViewMode = 4
    $hwnd = [ExplorerInput]::GetAncestor([IntPtr]([long]$window.HWND),2)
    [void][ExplorerInput]::ShowWindow($hwnd,3)
    $ui = [System.Windows.Automation.AutomationElement]::FromHandle($hwnd)
    $null = Select-ExplorerFile 'online.cloudsyncdemo'
    Capture '01-availability-states'
    if ($VerifyNativeStatusRefresh) {
        $statusPid=[uint32]$ui.Current.ProcessId
        $baselineStatus=Wait-NativeStatusObservation $window $hwnd $statusPid $local 'online.cloudsyncdemo' {param($s) $s.source -eq 'table' -or $s.text -ceq 'blue-cloud'}
        $onlineFrame=Save-NativeStatusFrame $window $hwnd $statusPid $local $baselineStatus (Join-Path $out 'status-online.png')
    }
    Open-Menu 'online.cloudsyncdemo'
    Capture '02-windows11-context-menu'
    $pin = Wait-Until { Find-Menu 'Always keep on this device' } 'native pin command in primary context menu' 15
    if ($VerifyNativeStatusRefresh) { $pinStart=[Diagnostics.Stopwatch]::GetTimestamp() }
    Invoke-Menu $pin
    $null = Wait-Until { ((Attr 'online.cloudsyncdemo') -band 0x80000) -and -not (Is-Online 'online.cloudsyncdemo') } 'pin through Explorer menu'
    if ($VerifyNativeStatusRefresh) {
        $pinNative=[Diagnostics.Stopwatch]::GetTimestamp()
        $pinStatus=Wait-NativeStatusObservation $window $hwnd $statusPid $local 'online.cloudsyncdemo' {param($s) $s.source -eq $baselineStatus.source -and $s.header -ceq $baselineStatus.header -and $s.text -cne $baselineStatus.text}
        $pinnedFrame=Save-NativeStatusFrame $window $hwnd $statusPid $local $pinStatus (Join-Path $out 'status-pinned.png')
    }
    Capture '03-pinned-through-menu'
    Open-Menu 'online.cloudsyncdemo'
    Capture '04-free-space-menu'
    $free = Wait-Until { Find-Menu 'Free up space' } 'native free-space command in primary context menu' 15
    if ($VerifyNativeStatusRefresh) { $freeStart=[Diagnostics.Stopwatch]::GetTimestamp() }
    Invoke-Menu $free
    $null = Wait-Until { Is-Online 'online.cloudsyncdemo' } 'release space through Explorer menu'
    if ($VerifyNativeStatusRefresh) {
        $freeNative=[Diagnostics.Stopwatch]::GetTimestamp()
        $freeStatus=Wait-NativeStatusObservation $window $hwnd $statusPid $local 'online.cloudsyncdemo' {param($s) $s.source -eq $baselineStatus.source -and $s.header -ceq $baselineStatus.header -and $s.text -ceq $baselineStatus.text}
        $releasedFrame=Save-NativeStatusFrame $window $hwnd $statusPid $local $freeStatus (Join-Path $out 'status-released.png')
        $nativeStatusReceipt=[ordered]@{
            result=$(if ($baselineStatus.source -eq 'pixels') { 'NATIVE_STATUS_GLYPH_ROUNDTRIP' } else { 'NATIVE_STATUS_TEXT_ROUNDTRIP' });view='Details';statusColumn=$baselineStatus.header
            hwnd=[long]$hwnd;explorerPid=$statusPid;frames=@($onlineFrame,$pinnedFrame,$releasedFrame)
            baseline=$baselineStatus.text;pinned=$pinStatus.text;released=$freeStatus.text
            pinNativeMs=(Get-NativeStatusElapsed $pinStart $pinNative);pinObservedMs=(Get-NativeStatusElapsed $pinStart $pinStatus.tick)
            releaseNativeMs=(Get-NativeStatusElapsed $freeStart $freeNative);releaseObservedMs=(Get-NativeStatusElapsed $freeStart $freeStatus.tick)
            baselineSpacingMs=$baselineStatus.observationSpacingMs;pinnedSpacingMs=$pinStatus.observationSpacingMs;releasedSpacingMs=$freeStatus.observationSpacingMs
            consecutiveVisibleObservations=2;minimumSpacingMs=200
            manualRefresh=$false;customPropertyIdsVerified=$false;glyphPixelAssertion=($baselineStatus.source -eq 'pixels')
        }
    }
    Capture '05-online-through-menu'
    if (-not (Test-Path (Join-Path $remote 'online.cloudsyncdemo'))) {throw 'Release removed server content'}
    if ([IO.File]::ReadAllText((Join-Path $local 'excluded.cloudsyncdemo')) -ne 'Local-only test data') {throw 'Excluded content changed'}
    if ([Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $local 'online.cloudsyncdemo'))) -ne [Convert]::ToBase64String($bytes)) {throw 'Released file failed to hydrate'}
    if ($CustomCommands) {
        function Custom-Menu([string]$Title) {
            Open-Menu 'online.cloudsyncdemo'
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
        $null = Wait-Until { (Test-Path $manual) -and ((Get-Content $manual -Raw) -match 'path:online\.cloudsyncdemo') } 'exclusion from Explorer'
        $include = Custom-Menu 'Include in synchronization'
        Invoke-Menu $include
        $null = Wait-Until { (Test-Path $manual) -and (([IO.File]::ReadAllText($manual)) -notmatch 'path:online\.cloudsyncdemo') } 're-inclusion from Explorer'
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
    $detached = $true
    if ($VerifyNativeStatusRefresh) {
        $nativeStatusReceipt['detachConfirmedByAgent']=$true
        # Exclusive creation also refuses a receipt that appeared after the
        # initial check. Never overwrite evidence from another attempt.
        $receiptPath=Join-Path $out 'native-status-refresh.json'
        $receiptBytes=[Text.UTF8Encoding]::new($false).GetBytes(($nativeStatusReceipt | ConvertTo-Json -Depth 5))
        $receiptFile=[IO.File]::Open($receiptPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try { $receiptFile.Write($receiptBytes,0,$receiptBytes.Length) } finally { $receiptFile.Dispose() }
    }
    'PASS: native Windows 11 menu, pin, release, exclusions, and complete local file restoration' | Set-Content (Join-Path $out 'result.txt')
} catch {
    $_ | Out-String | Set-Content (Join-Path $out 'failure.txt')
    foreach ($file in Get-ChildItem -LiteralPath $local -File) {
        $row = '{0} attributes=0x{1:X8}' -f $file.Name,([int]$file.Attributes)
        $row | Add-Content (Join-Path $out 'failure.txt')
    }
    Capture 'failure-desktop'
    Get-ChildItem -LiteralPath $out -Filter '*.log' | ForEach-Object { Write-Host "=== $($_.Name) ==="; Get-Content $_.FullName -Tail 15 | Write-Host }
    Write-Host "Explorer handle: $hwnd, foreground: $([ExplorerInput]::GetForegroundWindow())"
    Write-CloudSyncDesktopWindows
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
    if ($oldDpi -ne [IntPtr]::Zero) { [void][ExplorerInput]::SetThreadDpiAwarenessContext($oldDpi) }
    if ($detached -and (Test-Path -LiteralPath $testRoot)) {
        Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
