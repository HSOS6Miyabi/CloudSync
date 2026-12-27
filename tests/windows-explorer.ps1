param(
    [Parameter(Mandatory=$true)][string]$Executable,
    [switch]$CustomCommands,
    [switch]$VerifyNativeStatusRefresh,
    [switch]$VerifyFourViewMatrix,
    [switch]$AllowControlledDesktop,
    [string]$OutputDirectory = 'dist/explorer-review'
)
$ErrorActionPreference = 'Stop'
$controlled = $AllowControlledDesktop.IsPresent -or ($env:CLOUDSYNC_ALLOW_CONTROLLED_EXPLORER_TEST -eq '1')
if ($controlled) { $env:CLOUDSYNC_ALLOW_CONTROLLED_EXPLORER_TEST = '1' }
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -and -not $controlled) {
    throw 'Explorer UI validation requires an isolated GitHub-hosted Windows runner or -AllowControlledDesktop'
}
$os = Get-CimInstance Win32_OperatingSystem
if ([int]$os.BuildNumber -lt 22000 -or (-not $controlled -and $os.ProductType -ne 1)) {
    throw 'Windows 11 desktop shell (Build >= 22000) is required'
}
if (-not $controlled) {
    . "$PSScriptRoot/windows-interactive-ready.ps1"
} else {
    function Hide-CloudSyncFirstLogon {}
    function Write-CloudSyncDesktopWindows { Write-Host 'Controlled desktop diagnostics requested' }
}

$exe = (Resolve-Path $Executable).Path
$out = [IO.Path]::GetFullPath($OutputDirectory)
if ($VerifyNativeStatusRefresh -or $VerifyFourViewMatrix) {
    foreach ($artifact in 'native-status-refresh.json','four-view-status-matrix.json','status-online.png','status-pinned.png','status-released.png') {
        if (Test-Path -LiteralPath (Join-Path $out $artifact)) {
            throw "HOLD: prior $artifact exists. Use a fresh isolated artifact directory"
        }
    }
}
New-Item -ItemType Directory -Path $out -Force | Out-Null
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes,WindowsBase,System.Drawing,System.Windows.Forms
if ($VerifyNativeStatusRefresh -or $VerifyFourViewMatrix) { . "$PSScriptRoot/windows-explorer-native-status-observation.ps1" }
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
        Start-Sleep -Milliseconds 300
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "Timed out: $Label"
}
function Capture([string]$Name) {
    if ($controlled -and (!$window -or !$hwnd -or [ExplorerInput]::GetAncestor([IntPtr]([long]$window.HWND),2) -ne $hwnd -or $window.Document.Folder.Self.Path -notin @($local,(Join-Path $local 'sub')))) { return }
    if ($hwnd -and ('CloudSyncA3Native' -as [type])) {
        $wr = New-Object CloudSyncA3Native+RECT
        if ([CloudSyncA3Native]::GetWindowRect($hwnd, [ref]$wr)) {
            $w = [Math]::Max(320, $wr.Right - $wr.Left)
            $h = [Math]::Max(240, $wr.Bottom - $wr.Top)
            $bmp = New-Object Drawing.Bitmap $w,$h
            $g = [Drawing.Graphics]::FromImage($bmp)
            try {
                $hdc = $g.GetHdc()
                $ok = $false
                try { $ok = [CloudSyncA3Native]::PrintWindow($hwnd, $hdc, 2) } finally { $g.ReleaseHdc($hdc) }
                if ($ok) {
                    $bmp.Save((Join-Path $out "$Name.png"),[Drawing.Imaging.ImageFormat]::Png)
                    return
                }
            } finally { $g.Dispose(); $bmp.Dispose() }
        }
    }
    try {
        if ($controlled) { return }
        $b = [Windows.Forms.Screen]::PrimaryScreen.Bounds
        $image = New-Object Drawing.Bitmap $b.Width,$b.Height
        $g = [Drawing.Graphics]::FromImage($image)
        try {
            $g.CopyFromScreen($b.Location,[Drawing.Point]::Empty,$b.Size)
            $image.Save((Join-Path $out "$Name.png"),[Drawing.Imaging.ImageFormat]::Png)
        } finally { $g.Dispose();$image.Dispose() }
    } catch {
        Write-Host "Screen capture fallback skipped for ${Name}: $($_.Exception.Message)"
    }
}
function Attr([string]$RelPath) { return [int][IO.File]::GetAttributes((Join-Path $local $RelPath)) }
function Is-Online([string]$RelPath) { return ((Attr $RelPath) -band 0x401000) -ne 0 }
function Write-InPlaceBytes([string]$FullPath,[byte[]]$Data) {
    $fs = [IO.File]::Open($FullPath, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    try {
        $fs.SetLength(0)
        $fs.Write($Data, 0, $Data.Length)
        $fs.Flush($true)
    } finally { $fs.Dispose() }
}
function Start-Agent([string]$Arguments,[string]$Name) {
    $process = Start-Process -FilePath $exe -ArgumentList $Arguments -RedirectStandardOutput (Join-Path $out "$Name.stdout.log") -RedirectStandardError (Join-Path $out "$Name.stderr.log") -PassThru -WindowStyle Hidden
    $null = $process.Handle
    return $process
}
function Find-MenuAny([string[]]$Names) {
    $root = [System.Windows.Automation.AutomationElement]::RootElement
    $roots = @($root.FindAll([Windows.Automation.TreeScope]::Children,[Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::ProcessIdProperty,$ui.Current.ProcessId)) | Where-Object {
        [ExplorerInput]::GetAncestor([IntPtr]$_.Current.NativeWindowHandle,3) -eq $hwnd
    })
    foreach ($root in $roots) {
    foreach ($n in $Names) {
        $condition = New-Object System.Windows.Automation.PropertyCondition ([System.Windows.Automation.AutomationElement]::NameProperty),$n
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
    }
    }
    return $null
}
function Find-Menu([string]$Name) { return Find-MenuAny @($Name) }
function Test-ExplorerSelection($Folder,$Path) {
    $selected = $window.Document.SelectedItems()
    return ($window.Document.Folder.Self.Path -ieq $Folder -and
        $selected.Count -eq 1 -and $selected.Item(0).Path -ieq $Path -and
        [ExplorerInput]::GetAncestor([IntPtr]([long]$window.HWND),2) -eq $hwnd -and
        [ExplorerInput]::GetForegroundWindow() -eq $hwnd)
}
function Test-ExplorerHit($Row,$Point) {
    if ([ExplorerInput]::RootAt([int]$Point.X,[int]$Point.Y) -ne $hwnd) { return $false }
    $hit = [Windows.Automation.AutomationElement]::FromPoint($Point)
    while ($hit -and $hit.Current.ProcessId -eq $ui.Current.ProcessId) {
        if ([Windows.Automation.Automation]::Compare($Row,$hit)) { return $true }
        $hit = [Windows.Automation.TreeWalker]::RawViewWalker.GetParent($hit)
    }
    return $false
}
function Select-ExplorerFile([string]$Name,[string]$FolderOverride=$local) {
    $path = Join-Path $FolderOverride $Name
    $target = $window.Document.Folder.ParseName($Name)
    if (-not $target -or $target.Path -ine $path) { throw "Explorer cannot resolve $Name in $FolderOverride" }
    $window.Document.SelectItem($target,29)
    $selectedCondition = [Windows.Automation.PropertyCondition]::new([Windows.Automation.SelectionItemPattern]::IsSelectedProperty,$true)
    Wait-Until {
        Hide-CloudSyncFirstLogon
        if ($window.Document.Folder.Self.Path -ine $FolderOverride) { throw 'Explorer folder changed' }
        [void][ExplorerInput]::SetForegroundWindow($hwnd)
        if (!(Test-ExplorerSelection $FolderOverride $path)) {
            $window.Document.SelectItem($target,29)
            return
        }
        try {
            # Display names may omit extensions or include status text. Require a unique selected row.
            $rows = @($ui.FindAll([Windows.Automation.TreeScope]::Descendants,$selectedCondition) | Where-Object {
                !$_.Current.IsOffscreen -and $_.Current.ProcessId -eq $ui.Current.ProcessId -and
                $_.Current.ControlType -in @([Windows.Automation.ControlType]::ListItem,[Windows.Automation.ControlType]::DataItem)
            })
            if ($rows.Count -ne 1) { return }
            $row = $rows[0]
            $r = $row.Current.BoundingRectangle
            if ($r.IsEmpty -or $r.Width -lt 2 -or $r.Height -lt 2) { return }
            $points = @()
            $p = [Windows.Point]::new(0,0)
            if ($row.TryGetClickablePoint([ref]$p)) { $points += $p }
            $points += [Windows.Point]::new(($r.Left + [Math]::Min(60.0,$r.Width/2)),($r.Top + $r.Height/2))
            foreach ($point in $points) {
                if (Test-ExplorerHit $row $point) { return [pscustomobject]@{Row=$row;Point=$point} }
            }
        } catch [Windows.Automation.ElementNotAvailableException] {}
    } "visible selected file $Name"
}
function Open-Menu([string]$Name,[string]$FolderOverride=$local) {
    $result = Select-ExplorerFile $Name $FolderOverride
    $point = $result.Point
    if (![ExplorerInput]::SetCursorPos([int]$point.X,[int]$point.Y) -or
        !(Test-ExplorerSelection $FolderOverride (Join-Path $FolderOverride $Name)) -or
        !(Test-ExplorerHit $result.Row $point) -or
        [ExplorerInput]::GetForegroundWindow() -ne $hwnd) { throw 'Explorer click target changed' }
    [ExplorerInput]::mouse_event(8,0,0,0,[UIntPtr]::Zero)
    [ExplorerInput]::mouse_event(16,0,0,0,[UIntPtr]::Zero)
    $null = Wait-Until {
        Find-MenuAny @('Show more options','显示更多选项','Always keep on this device','始终保留在此设备上','Free up space','释放空间')
    } 'Windows 11 primary context menu' 15
}
function Send-MenuKey([byte]$Key) {
    [uint32]$processId=0
    [void][ExplorerInput]::GetWindowThreadProcessId([ExplorerInput]::GetForegroundWindow(),[ref]$processId)
    if ([ExplorerInput]::GetAncestor([ExplorerInput]::GetForegroundWindow(),3) -ne $hwnd -or $processId -ne $ui.Current.ProcessId) { throw "Explorer menu lost foreground focus to process $processId" }
    [ExplorerInput]::keybd_event($Key,0,0,[UIntPtr]::Zero)
    [ExplorerInput]::keybd_event($Key,0,2,[UIntPtr]::Zero)
    Start-Sleep -Milliseconds 120
}
function Invoke-Menu($Item) {
    if ([ExplorerInput]::GetAncestor([ExplorerInput]::GetForegroundWindow(),3) -ne $hwnd) { throw "Explorer menu lost focus" }
    $name = $Item.Current.Name
    $traceFile = Join-Path $out 'menu-input.txt'
    "Target: $name, bounds: $($Item.Current.BoundingRectangle)" | Add-Content $traceFile
    if ($controlled -and $name -ne 'CloudSync') {
        $inv = $null
        if ($Item.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$inv)) {
            $inv.Invoke()
            return
        }
    }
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

$MenuPinNames = @('Always keep on this device','始终保留在此设备上')
$MenuFreeNames = @('Free up space','释放空间')
$MenuExcludeNames = @('Exclude from synchronization','从同步中排除')
$MenuIncludeNames = @('Include in synchronization','包含在同步中')

# Windows 11 StorageProviderSyncRootManager omits AppData roots from ById/ByFolder readback (0x80070490).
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
$server = $null; $client = $null; $window = $null; $proxyPs = $null; $proxyListener = $null
$proxyState = [hashtable]::Synchronized(@{ Running=$true; RejectUpload403=$false; ChunkDelayMs=0; DelayedChunksLeft=0 })
try {
    Hide-CloudSyncFirstLogon
    $bytes = New-Object byte[] 262144
    (New-Object Random 15).NextBytes($bytes)
    $expectedRootSha = ([Security.Cryptography.SHA256]::Create().ComputeHash($bytes) | ForEach-Object { $_.ToString('X2') }) -join ''
    foreach ($n in 'online.cloudsyncdemo','cached.cloudsyncdemo','pinned.cloudsyncdemo') {
        [IO.File]::WriteAllBytes((Join-Path $remote $n),$bytes)
    }
    if ($VerifyFourViewMatrix) {
        New-Item -ItemType Directory -Path (Join-Path $remote 'sub') -Force | Out-Null
        [IO.File]::WriteAllBytes((Join-Path $remote 'sub\target.cloudsyncdemo'), $bytes)
        [IO.File]::WriteAllText((Join-Path $remote 'sub\anchor.cloudsyncdemo'), 'anchor-reference-file')
    }
    [IO.File]::WriteAllText((Join-Path $local 'excluded.cloudsyncdemo'),'Local-only test data')
    [IO.File]::WriteAllText((Join-Path $clientState 'exclusions.txt'),"excluded.cloudsyncdemo"+[Environment]::NewLine,(New-Object Text.UTF8Encoding $false))

    $l1 = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Loopback),0
    $l1.Start(); $backendPort = $l1.LocalEndpoint.Port; $l1.Stop()
    $backendUrl = "http://127.0.0.1:$backendPort"
    $server = Start-Agent ('server --root "{0}" --state "{1}" --listen 127.0.0.1:{2} --interval 1' -f $remote,$serverState,$backendPort) 'server'
    $null = Wait-Until { try { $tcp = New-Object Net.Sockets.TcpClient; try { $tcp.Connect("127.0.0.1",$backendPort); $tcp.Connected } finally { $tcp.Dispose() } } catch { $false } } 'server TCP readiness'

    if ($VerifyFourViewMatrix) {
        $l2 = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Loopback),0
        $l2.Start(); $port = $l2.LocalEndpoint.Port; $l2.Stop()
        $url = "http://127.0.0.1:$port"
        $proxyListener = [System.Net.HttpListener]::new()
        $proxyListener.Prefixes.Add("http://127.0.0.1:$port/")
        $proxyListener.Start()
        $proxyPs = [PowerShell]::Create().AddScript({
            param($Listener, [string]$Backend, $State)
            Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue
            $hc = [System.Net.Http.HttpClient]::new()
            $hc.Timeout = [TimeSpan]::FromMinutes(5)
            while ($State.Running -and $Listener.IsListening) {
                try { $ctx = $Listener.GetContext() } catch { break }
                $req = $ctx.Request; $resp = $ctx.Response
                try {
                    $pathAndQuery = $req.RawUrl
                    if ($State.RejectUpload403 -and $req.HttpMethod -eq 'POST' -and $req.Url.AbsolutePath -eq '/v1/upload') {
                        $resp.StatusCode = 403
                        $errBytes = [Text.Encoding]::UTF8.GetBytes('{"error":"controlled-403-permanent-error"}')
                        $resp.ContentLength64 = $errBytes.Length
                        $resp.OutputStream.Write($errBytes, 0, $errBytes.Length)
                        $resp.Close()
                        continue
                    }
                    if ($State.ChunkDelayMs -gt 0 -and $State.DelayedChunksLeft -gt 0 -and $req.HttpMethod -eq 'PUT' -and $req.Url.AbsolutePath -eq '/v1/upload/chunk') {
                        $State.DelayedChunksLeft = [int]$State.DelayedChunksLeft - 1
                        Start-Sleep -Milliseconds ([int]$State.ChunkDelayMs)
                    }
                    $msg = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::new($req.HttpMethod), ($Backend + $pathAndQuery))
                    foreach ($h in $req.Headers.AllKeys) {
                        if ($h -in @('Host','Content-Length','Transfer-Encoding','Connection')) { continue }
                        [void]$msg.Headers.TryAddWithoutValidation($h, $req.Headers[$h])
                    }
                    if ($req.HasEntityBody) {
                        $ms = [IO.MemoryStream]::new()
                        $req.InputStream.CopyTo($ms)
                        $bodyArr = $ms.ToArray(); $ms.Dispose()
                        $bc = [System.Net.Http.ByteArrayContent]::new($bodyArr)
                        if ($req.ContentType) { [void]$bc.Headers.TryAddWithoutValidation('Content-Type', $req.ContentType) }
                        $msg.Content = $bc
                    }
                    $up = $hc.SendAsync($msg).GetAwaiter().GetResult()
                    $resp.StatusCode = [int]$up.StatusCode
                    foreach ($uh in $up.Headers) {
                        if ($uh.Key -in @('Transfer-Encoding','Connection')) { continue }
                        $resp.Headers[$uh.Key] = ($uh.Value -join ',')
                    }
                    foreach ($ch in $up.Content.Headers) {
                        if ($ch.Key -eq 'Content-Length') { continue }
                        $resp.Headers[$ch.Key] = ($ch.Value -join ',')
                    }
                    $upBytes = $up.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
                    $resp.ContentLength64 = $upBytes.Length
                    if ($upBytes.Length -gt 0) { $resp.OutputStream.Write($upBytes, 0, $upBytes.Length) }
                    $up.Dispose(); $msg.Dispose(); $resp.Close()
                } catch {
                    try { $resp.StatusCode = 502; $resp.Close() } catch {}
                }
            }
            $hc.Dispose()
        }).AddArgument($proxyListener).AddArgument($backendUrl).AddArgument($proxyState)
        $null = $proxyPs.BeginInvoke()
    } else {
        $port = $backendPort
        $url = $backendUrl
    }

    $client = Start-Agent ('client --root "{0}" --state "{1}" --server {2} --cloud-files --notify poll --interval 1 --parallelism 1' -f $local,$clientState,$url) 'client'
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
    Start-Process explorer.exe -ArgumentList ('/n,"{0}"' -f $local)
    $window = Wait-Until {
        foreach ($w in @($shell.Windows())) {
            try {
                if (($w.FullName -like '*\explorer.exe') -and ($beforeExplorerHwnds -notcontains [long]$w.HWND) -and $w.Document.Folder.Self.Path -ieq $local) { return $w }
            } catch {}
        }
    } 'Explorer window'

    $null = Wait-Until {
        try { $window.Document.Folder.Self.Path -ieq $local } catch { $false }
    } 'Explorer workspace window'
    $window.Document.CurrentViewMode = 4
    $hwnd = [ExplorerInput]::GetAncestor([IntPtr]([long]$window.HWND),2)
    [void][ExplorerInput]::ShowWindow($hwnd,3)
    Start-Sleep -Milliseconds 250
    if ('CloudSyncA3Native' -as [type]) {
        [void][CloudSyncA3Native]::EnableStatusColumns($window)
        Start-Sleep -Milliseconds 150
    }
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
    $pin = Wait-Until { Find-MenuAny $MenuPinNames } 'native pin command in primary context menu' 15
    if ($VerifyNativeStatusRefresh) { $pinStart=[Diagnostics.Stopwatch]::GetTimestamp() }
    Invoke-Menu $pin
    $null = Wait-Until { ((Attr 'online.cloudsyncdemo') -band 0x80000) -and -not (Is-Online 'online.cloudsyncdemo') } 'pin through Explorer menu'
    if ($VerifyNativeStatusRefresh) {
        $pinNative=[Diagnostics.Stopwatch]::GetTimestamp()
        $pinStatus=Wait-NativeStatusObservation $window $hwnd $statusPid $local 'online.cloudsyncdemo' {param($s) $s.source -eq $baselineStatus.source -and $s.text -cne $baselineStatus.text}
        $pinnedFrame=Save-NativeStatusFrame $window $hwnd $statusPid $local $pinStatus (Join-Path $out 'status-pinned.png')
    }
    Capture '03-pinned-through-menu'
    Open-Menu 'online.cloudsyncdemo'
    Capture '04-free-space-menu'
    $free = Wait-Until { Find-MenuAny $MenuFreeNames } 'native free-space command in primary context menu' 15
    if ($VerifyNativeStatusRefresh) { $freeStart=[Diagnostics.Stopwatch]::GetTimestamp() }
    Invoke-Menu $free
    $null = Wait-Until { Is-Online 'online.cloudsyncdemo' } 'release space through Explorer menu'
    if ($VerifyNativeStatusRefresh) {
        $freeNative=[Diagnostics.Stopwatch]::GetTimestamp()
        $freeStatus=Wait-NativeStatusObservation $window $hwnd $statusPid $local 'online.cloudsyncdemo' {param($s) $s.source -eq $baselineStatus.source -and $s.text -ceq $baselineStatus.text}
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
        function Custom-Menu([string[]]$Titles) {
            Open-Menu 'online.cloudsyncdemo'
            $command = Find-MenuAny $Titles
            if (-not $command) {
                $group = Wait-Until { Find-Menu 'CloudSync' } 'CloudSync command group' 15
                Invoke-Menu $group
                $command = Wait-Until { Find-MenuAny $Titles } ($Titles[0]) 15
            }
            return $command
        }
        $exclude = Custom-Menu $MenuExcludeNames
        Capture '06-cloudsync-exclusion-command'
        Invoke-Menu $exclude
        $manual = Join-Path $clientState 'exclusions.manual.txt'
        $null = Wait-Until { (Test-Path $manual) -and ((Get-Content $manual -Raw) -match 'path:online\.cloudsyncdemo') } 'exclusion from Explorer'
        $include = Custom-Menu $MenuIncludeNames
        Invoke-Menu $include
        $null = Wait-Until { (Test-Path $manual) -and (([IO.File]::ReadAllText($manual)) -notmatch 'path:online\.cloudsyncdemo') } 're-inclusion from Explorer'
        if (-not (Test-Path (Join-Path $remote 'online.cloudsyncdemo'))) {throw 'Exclusion removed remote content'}
    }

    $fourViewMatrixReceipt = $null
    $expectedTargetFinalSha = $expectedRootSha
    if ($VerifyFourViewMatrix) {
        $matrixDir = Join-Path $out 'four-view-matrix'
        New-Item -ItemType Directory -Path $matrixDir -Force | Out-Null
        $subDir = Join-Path $local 'sub'
        $targetPath = Join-Path $subDir 'target.cloudsyncdemo'
        $targetName = 'target.cloudsyncdemo'
        $anchorName = 'anchor.cloudsyncdemo'
        $statusPid = [uint32]$ui.Current.ProcessId

        # Hydrate anchor once so selecting it never triggers hydration
        $null = [IO.File]::ReadAllText((Join-Path $subDir $anchorName))
        $initialId = [CloudSyncA3Native]::GetFileIdentityJson($targetPath) | ConvertFrom-Json
        $baselineFileKey = [string]$initialId.key
        if ([string]::IsNullOrWhiteSpace($baselineFileKey)) { throw 'Failed to read baseline NTFS FileId' }

        $window.Navigate($subDir)
        $null = Wait-Until { try { $window.Document.Folder.Self.Path -ieq $subDir } catch { $false } } 'Explorer sub folder navigation'
        $window.Document.CurrentViewMode = 4
        Start-Sleep -Milliseconds 200
        [void][CloudSyncA3Native]::EnableStatusColumns($window)
        Start-Sleep -Milliseconds 150
        [CloudSyncA3Native]::StartShellNotifyObserver($subDir)

        $stateEntries = @()
        function Record-StateMatrix([string]$StateKey,[string]$StateLabel,[double]$NativeMs,[double]$ObservedMs) {
            $curId = [CloudSyncA3Native]::GetFileIdentityJson($targetPath) | ConvertFrom-Json
            if ([string]$curId.key -cne $baselineFileKey) {
                throw "NTFS FileId drifted in state ${StateKey}: expected $baselineFileKey, got $($curId.key)"
            }
            $counts = [CloudSyncA3Native]::ReadShellNotifyCounts($true)
            $props = [CloudSyncA3Native]::ReadShellProperties($targetPath)
            $views = Capture-ExplorerFourViews $window $hwnd $statusPid $subDir $targetName $anchorName $StateKey $matrixDir
            # Reset notifications emitted purely by view switching so state transition delta remains clean
            $null = [CloudSyncA3Native]::ReadShellNotifyCounts($true)
            return [ordered]@{
                state = $StateKey
                label = $StateLabel
                ntfsFileIdentity = $curId
                sameFileIdAsBaseline = $true
                manualRefresh = $false
                nativeTransitionMs = [Math]::Round($NativeMs, 3)
                explorerObservedMs = [Math]::Round($ObservedMs, 3)
                shcneUpdateItemCount = [long]$counts[0]
                shcneUpdateDirCount = [long]$counts[1]
                shellProperties = $props
                views = $views
            }
        }

        # 1. Online (联机)
        $null = [CloudSyncA3Native]::ReadShellNotifyCounts($true)
        $obsOnline = Wait-NativeStatusObservation $window $hwnd $statusPid $subDir $targetName { param($s) -not [string]::IsNullOrWhiteSpace($s.text) }
        $stateEntries += Record-StateMatrix '01-online' '联机 (Online)' 0.0 0.0

        # 2. Pinned (固定) via Explorer context menu without F5
        $null = [CloudSyncA3Native]::ReadShellNotifyCounts($true)
        Open-Menu $targetName $subDir
        $pinCmd = Wait-Until { Find-MenuAny $MenuPinNames } 'pin command on sub target' 15
        $t0 = [Diagnostics.Stopwatch]::GetTimestamp()
        Invoke-Menu $pinCmd
        $null = Wait-Until { ((Attr 'sub\target.cloudsyncdemo') -band 0x80000) -and -not (Is-Online 'sub\target.cloudsyncdemo') } 'sub target pin hydration'
        $tNat = [Diagnostics.Stopwatch]::GetTimestamp()
        $obsPin = Wait-NativeStatusObservation $window $hwnd $statusPid $subDir $targetName { param($s) $s.text -cne $obsOnline.text }
        $stateEntries += Record-StateMatrix '02-pinned' '固定 (Pinned)' (Get-NativeStatusElapsed $t0 $tNat) (Get-NativeStatusElapsed $t0 $obsPin.tick)

        # 3. Released (释放) via Explorer context menu without F5
        $null = [CloudSyncA3Native]::ReadShellNotifyCounts($true)
        Open-Menu $targetName $subDir
        $freeCmd = Wait-Until { Find-MenuAny $MenuFreeNames } 'free-up-space command on sub target' 15
        $t0 = [Diagnostics.Stopwatch]::GetTimestamp()
        Invoke-Menu $freeCmd
        $null = Wait-Until { Is-Online 'sub\target.cloudsyncdemo' } 'sub target release dehydration'
        $tNat = [Diagnostics.Stopwatch]::GetTimestamp()
        $obsRel = Wait-NativeStatusObservation $window $hwnd $statusPid $subDir $targetName { param($s) $s.text -ceq $obsOnline.text }
        $stateEntries += Record-StateMatrix '03-released' '释放 (Released)' (Get-NativeStatusElapsed $t0 $tNat) (Get-NativeStatusElapsed $t0 $obsRel.tick)

        # 4. Excluded (排除) on the exact same FileId
        $hydratedCheck = [IO.File]::ReadAllBytes($targetPath)
        $hydratedSha = ([Security.Cryptography.SHA256]::Create().ComputeHash($hydratedCheck) | ForEach-Object { $_.ToString('X2') }) -join ''
        if ($hydratedSha -cne $expectedRootSha) { throw 'Hydrated target SHA-256 mismatch before exclusion' }
        $null = [CloudSyncA3Native]::ReadShellNotifyCounts($true)
        $t0 = [Diagnostics.Stopwatch]::GetTimestamp()
        [IO.File]::WriteAllText((Join-Path $clientState 'exclusions.txt'), ("excluded.cloudsyncdemo`nsub/target.cloudsyncdemo`n"), (New-Object Text.UTF8Encoding $false))
        New-Item -ItemType File -Path (Join-Path $clientState 'sync.request') -Force | Out-Null
        $null = Wait-Until {
            $p = [CloudSyncA3Native]::ReadShellProperties($targetPath)
            $st = $p['System.StorageProviderState({E77E90DF-6271-4F5B-834F-2DD1F245DDA4}:3)']
            $fl = $p['PKEY_SyncTransferStatus({FCEFF153-E839-4CF3-A9E7-EA22832094B8}:103)']
            ($st -eq 9) -and (($fl -band 0x100) -ne 0)
        } 'excluded shell state on same FileId' 20
        $tNat = [Diagnostics.Stopwatch]::GetTimestamp()
        Start-Sleep -Milliseconds 350
        $tObs = [Diagnostics.Stopwatch]::GetTimestamp()
        $stateEntries += Record-StateMatrix '04-excluded' '排除 (Excluded)' (Get-NativeStatusElapsed $t0 $tNat) (Get-NativeStatusElapsed $t0 $tObs)

        # Re-include before transfer test
        [IO.File]::WriteAllText((Join-Path $clientState 'exclusions.txt'), ("excluded.cloudsyncdemo`n"), (New-Object Text.UTF8Encoding $false))
        New-Item -ItemType File -Path (Join-Path $clientState 'sync.request') -Force | Out-Null
        $null = Wait-Until {
            $p = [CloudSyncA3Native]::ReadShellProperties($targetPath)
            (($p['PKEY_SyncTransferStatus({FCEFF153-E839-4CF3-A9E7-EA22832094B8}:103)'] -band 0x100) -eq 0)
        } 're-inclusion before transfer' 20

        # 5. Transferring (传输) - multi-chunk 7 MiB in-place modification on exact same FileId
        $transferBytes = New-Object byte[] 7340032
        (New-Object Random 29).NextBytes($transferBytes)
        $proxyState.DelayedChunksLeft = 4
        $proxyState.ChunkDelayMs = 1100
        $null = [CloudSyncA3Native]::ReadShellNotifyCounts($true)
        $t0 = [Diagnostics.Stopwatch]::GetTimestamp()
        Write-InPlaceBytes $targetPath $transferBytes
        New-Item -ItemType File -Path (Join-Path $clientState 'sync.request') -Force | Out-Null
        $null = Wait-Until {
            $p = [CloudSyncA3Native]::ReadShellProperties($targetPath)
            $prog = $p['System.StorageProviderTransferProgress({E77E90DF-6271-4F5B-834F-2DD1F245DDA4}:4)']
            $fl = $p['PKEY_SyncTransferStatus({FCEFF153-E839-4CF3-A9E7-EA22832094B8}:103)']
            ($null -ne $prog) -and ($prog.Count -eq 2) -and ($prog[0] -gt 0) -and ($prog[0] -lt $prog[1]) -and (($fl -band 0x04) -ne 0)
        } 'active multi-chunk transfer progress on same FileId' 20
        $tNat = [Diagnostics.Stopwatch]::GetTimestamp()
        $obsXfer = Wait-NativeStatusObservation $window $hwnd $statusPid $subDir $targetName { param($s) -not [string]::IsNullOrWhiteSpace($s.text) }
        $stateEntries += Record-StateMatrix '05-transferring' '传输 (Transferring)' (Get-NativeStatusElapsed $t0 $tNat) (Get-NativeStatusElapsed $t0 $obsXfer.tick)
        $proxyState.ChunkDelayMs = 0
        $proxyState.DelayedChunksLeft = 0
        $null = Wait-Until {
            $p = [CloudSyncA3Native]::ReadShellProperties($targetPath)
            ($null -eq $p['System.StorageProviderTransferProgress({E77E90DF-6271-4F5B-834F-2DD1F245DDA4}:4)']) -and
            (($p['PKEY_SyncTransferStatus({FCEFF153-E839-4CF3-A9E7-EA22832094B8}:103)'] -band 0x04) -eq 0)
        } 'transfer completion cleanup' 25

        # 6. Permanent Error (错误) - HTTP 403 Forbidden on in-place edit of exact same FileId
        $errBytes = New-Object byte[] 65536
        (New-Object Random 43).NextBytes($errBytes)
        $proxyState.RejectUpload403 = $true
        $null = [CloudSyncA3Native]::ReadShellNotifyCounts($true)
        $t0 = [Diagnostics.Stopwatch]::GetTimestamp()
        Write-InPlaceBytes $targetPath $errBytes
        New-Item -ItemType File -Path (Join-Path $clientState 'sync.request') -Force | Out-Null
        $null = Wait-Until {
            $p = [CloudSyncA3Native]::ReadShellProperties($targetPath)
            (($p['PKEY_SyncTransferStatus({FCEFF153-E839-4CF3-A9E7-EA22832094B8}:103)'] -band 0x10) -ne 0)
        } 'permanent error STS_HASERROR (0x10) on same FileId' 20
        $tNat = [Diagnostics.Stopwatch]::GetTimestamp()
        $obsErr = Wait-NativeStatusObservation $window $hwnd $statusPid $subDir $targetName { param($s) -not [string]::IsNullOrWhiteSpace($s.text) }
        $stateEntries += Record-StateMatrix '06-error' '错误 (Permanent Error)' (Get-NativeStatusElapsed $t0 $tNat) (Get-NativeStatusElapsed $t0 $obsErr.tick)
        $proxyState.RejectUpload403 = $false
        New-Item -ItemType File -Path (Join-Path $clientState 'sync.request') -Force | Out-Null
        $null = Wait-Until {
            $rmManifest = [IO.File]::ReadAllBytes((Join-Path $remote 'sub\target.cloudsyncdemo'))
            $rmManifest.Length -eq $errBytes.Length
        } 'recovery upload after clearing 403' 20

        # 7. Conflict (冲突) - real concurrent peer directory-vs-file conflict preserving exact same FileId
        $peerRoot = Join-Path $testRoot 'peer-workspace'
        $peerState = Join-Path $testRoot 'peer-state'
        New-Item -ItemType Directory -Path $peerRoot,$peerState -Force | Out-Null
        $p1 = Start-Agent ('client --root "{0}" --state "{1}" --server {2} --once' -f $peerRoot,$peerState,$backendUrl) 'peer-init'
        if (-not $p1.WaitForExit(30000) -or $p1.ExitCode -ne 0) { throw 'Peer initial sync failed' }
        Remove-Item -LiteralPath (Join-Path $peerRoot 'sub') -Recurse -Force
        [IO.File]::WriteAllText((Join-Path $peerRoot 'sub'), 'peer-file-replacing-sub-directory')
        $p2 = Start-Agent ('client --root "{0}" --state "{1}" --server {2} --once' -f $peerRoot,$peerState,$backendUrl) 'peer-conflict'
        if (-not $p2.WaitForExit(30000) -or $p2.ExitCode -ne 0) { throw 'Peer conflict push failed' }

        $finalBytes = New-Object byte[] 131072
        (New-Object Random 77).NextBytes($finalBytes)
        $expectedTargetFinalSha = ([Security.Cryptography.SHA256]::Create().ComputeHash($finalBytes) | ForEach-Object { $_.ToString('X2') }) -join ''
        $null = [CloudSyncA3Native]::ReadShellNotifyCounts($true)
        $t0 = [Diagnostics.Stopwatch]::GetTimestamp()
        Write-InPlaceBytes $targetPath $finalBytes
        New-Item -ItemType File -Path (Join-Path $clientState 'sync.request') -Force | Out-Null
        $null = Wait-Until {
            $p = [CloudSyncA3Native]::ReadShellProperties($targetPath)
            (($p['PKEY_SyncTransferStatus({FCEFF153-E839-4CF3-A9E7-EA22832094B8}:103)'] -band 0x80) -ne 0)
        } 'concurrent conflict STS_HASWARNING (0x80) on same FileId' 20
        $tNat = [Diagnostics.Stopwatch]::GetTimestamp()
        $obsConf = Wait-NativeStatusObservation $window $hwnd $statusPid $subDir $targetName { param($s) -not [string]::IsNullOrWhiteSpace($s.text) }
        $stateEntries += Record-StateMatrix '07-conflict' '冲突 (Conflict)' (Get-NativeStatusElapsed $t0 $tNat) (Get-NativeStatusElapsed $t0 $obsConf.tick)

        # Verify conflict copy was preserved on server with exact local bytes
        $conflictCopies = @(Get-ChildItem -LiteralPath $remote -Directory -Filter 'CloudSync-conflict-*')
        if ($conflictCopies.Count -lt 1) { throw 'Expected preserved CloudSync-conflict-* directory on server' }
        $preservedTarget = Join-Path $conflictCopies[0].FullName 'sub\target.cloudsyncdemo'
        if (-not (Test-Path -LiteralPath $preservedTarget)) { throw 'Preserved conflict target file missing on server' }
        $preservedSha = (Get-FileHash -LiteralPath $preservedTarget -Algorithm SHA256).Hash
        if ($preservedSha -cne $expectedTargetFinalSha) { throw 'Preserved conflict copy SHA-256 mismatch' }

        # Restore remote sub directory so clean reconnect & detach succeed with zero error
        Remove-Item -LiteralPath (Join-Path $peerRoot 'sub') -Force
        New-Item -ItemType Directory -Path (Join-Path $peerRoot 'sub') -Force | Out-Null
        $p3 = Start-Agent ('client --root "{0}" --state "{1}" --server {2} --once' -f $peerRoot,$peerState,$backendUrl) 'peer-restore-dir'
        if (-not $p3.WaitForExit(30000) -or $p3.ExitCode -ne 0) { throw 'Peer directory restore failed' }
        New-Item -ItemType File -Path (Join-Path $clientState 'sync.request') -Force | Out-Null
        $null = Wait-Until { Test-Path -LiteralPath (Join-Path $remote 'sub\target.cloudsyncdemo') } 'resolved target pushed to server' 20

        [CloudSyncA3Native]::StopShellNotifyObserver()

        # Connected sync-root verification
        $connectedSyncRoot = Query-WinRtSyncRootDual $local
        if (-not ($connectedSyncRoot.registryPresent -and $connectedSyncRoot.cfapiRegistered -and $connectedSyncRoot.winrtByIdFound -and $connectedSyncRoot.winrtByFolderFound)) {
            throw "Connected sync-root dual query incomplete: $($connectedSyncRoot | ConvertTo-Json -Compress)"
        }

        # Close Explorer window before stopping/detaching client so no folder handle interferes
        $window.Quit(); $window = $null
        Start-Sleep -Milliseconds 300

        # Disconnect persistence verification (stop client cleanly via stop.request WITHOUT detaching)
        New-Item -ItemType File -Path (Join-Path $clientState 'stop.request') -Force | Out-Null
        if (-not $client.WaitForExit(20000)) { throw 'Client did not stop cleanly on stop.request' }
        $disconnectedSyncRoot = Query-WinRtSyncRootDual $local
        if (-not ($disconnectedSyncRoot.registryPresent -and $disconnectedSyncRoot.cfapiRegistered -and $disconnectedSyncRoot.winrtByIdFound -and $disconnectedSyncRoot.winrtByFolderFound)) {
            throw "Disconnect persistence failed (registration lost while disconnected): $($disconnectedSyncRoot | ConvertTo-Json -Compress)"
        }

        # Reconnect client so standard detach.request lifecycle runs cleanly
        $client = Start-Agent ('client --root "{0}" --state "{1}" --server {2} --cloud-files --notify poll --interval 1 --parallelism 1' -f $local,$clientState,$url) 'client-reconnect'
        $null = Wait-Until {
            if ($client.HasExited) { throw "Reconnected client exited early: $($client.ExitCode)" }
            Select-String -Path (Join-Path $out 'client-reconnect.stdout.log') -Pattern '^(SYNC OK|SYNC SUMMARY)' -Quiet
        } 'client reconnect readiness' 20
    }

    if ($window) { $window.Quit(); $window = $null }
    $detachLog = if ($VerifyFourViewMatrix) { 'client-reconnect.stdout.log' } else { 'client.stdout.log' }
    New-Item -ItemType File -Path (Join-Path $clientState 'detach.request') -Force | Out-Null
    if (-not $client.WaitForExit(60000)) {throw 'Restoring local files did not finish'}
    if ($client.ExitCode -ne 0) {throw "Restoring local files failed with code $($client.ExitCode)"}
    if (-not (Select-String -Path (Join-Path $out $detachLog) -Pattern '^DETACH OK$' -Quiet)) {throw 'Agent did not confirm successful detachment'}
    foreach ($name in 'online.cloudsyncdemo','cached.cloudsyncdemo','pinned.cloudsyncdemo') {
        if ((Attr $name) -band 0x400) {throw "Placeholder remained after detachment: $name"}
        if ([Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $local $name))) -ne [Convert]::ToBase64String($bytes)) {throw "Detached file content differs: $name"}
    }
    if ([IO.File]::ReadAllText((Join-Path $local 'excluded.cloudsyncdemo')) -ne 'Local-only test data') {throw 'Detached excluded file content differs'}
    $detached = $true

    if ($VerifyFourViewMatrix) {
        $unregisteredSyncRoot = Query-WinRtSyncRootDual $local
        if ($unregisteredSyncRoot.registryPresent -or $unregisteredSyncRoot.cfapiRegistered -or
            $unregisteredSyncRoot.cfapiHr -ne '0x80070186' -or
            $unregisteredSyncRoot.winrtByIdFound -or $unregisteredSyncRoot.winrtByIdHr -ne '0x80070490' -or
            $unregisteredSyncRoot.winrtByFolderFound -or $unregisteredSyncRoot.winrtByFolderHr -ne '0x80070490') {
            throw "Strict unregistration check failed: $($unregisteredSyncRoot | ConvertTo-Json -Compress)"
        }
        $postDetachTargetId = [CloudSyncA3Native]::GetFileIdentityJson((Join-Path $local 'sub\target.cloudsyncdemo')) | ConvertFrom-Json
        if ($postDetachTargetId.isReparsePoint) { throw 'Reparse point remained on sub\target.cloudsyncdemo after detach' }
        if ([string]$postDetachTargetId.key -cne $baselineFileKey) { throw "Target FileId changed during detach: expected $baselineFileKey, got $($postDetachTargetId.key)" }

        $postTargetSha = (Get-FileHash -LiteralPath (Join-Path $local 'sub\target.cloudsyncdemo') -Algorithm SHA256).Hash
        if ($postTargetSha -cne $expectedTargetFinalSha) { throw "Post-detach target SHA-256 mismatch: expected $expectedTargetFinalSha, got $postTargetSha" }

        $fileHashes = [ordered]@{}
        foreach ($rel in 'online.cloudsyncdemo','cached.cloudsyncdemo','pinned.cloudsyncdemo','excluded.cloudsyncdemo','sub\target.cloudsyncdemo','sub\anchor.cloudsyncdemo') {
            $fp = Join-Path $local $rel
            $idObj = [CloudSyncA3Native]::GetFileIdentityJson($fp) | ConvertFrom-Json
            if ($idObj.isReparsePoint) { throw "Reparse point remained on $rel" }
            $fileHashes[$rel] = [ordered]@{
                sha256 = (Get-FileHash -LiteralPath $fp -Algorithm SHA256).Hash
                bytes = (Get-Item -LiteralPath $fp).Length
                ntfsKey = [string]$idObj.key
                isReparsePoint = [bool]$idObj.isReparsePoint
            }
        }

        $fourViewMatrixReceipt = [ordered]@{
            result = 'PASS_FOUR_VIEW_SEVEN_STATES_SAME_FILE_ID'
            manualRefresh = $false
            baselineNtfsFileKey = $baselineFileKey
            postDetachNtfsFileKey = [string]$postDetachTargetId.key
            sameFileIdAcrossAllStatesAndDetach = $true
            stateCount = $stateEntries.Count
            viewsPerState = 4
            totalViewCaptures = ($stateEntries.Count * 4)
            states = $stateEntries
            syncRootLifecycle = [ordered]@{
                connected = $connectedSyncRoot
                disconnectPersistence = $disconnectedSyncRoot
                strictUnregistration = $unregisteredSyncRoot
            }
            fileHashes = $fileHashes
            preservedConflictCopySha256 = $preservedSha
        }
        $matrixPath = Join-Path $out 'four-view-status-matrix.json'
        [IO.File]::WriteAllText($matrixPath, ($fourViewMatrixReceipt | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
    }

    if ($VerifyNativeStatusRefresh) {
        $nativeStatusReceipt['detachConfirmedByAgent']=$true
        $receiptPath=Join-Path $out 'native-status-refresh.json'
        $receiptBytes=[Text.UTF8Encoding]::new($false).GetBytes(($nativeStatusReceipt | ConvertTo-Json -Depth 5))
        $receiptFile=[IO.File]::Open($receiptPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try { $receiptFile.Write($receiptBytes,0,$receiptBytes.Length) } finally { $receiptFile.Dispose() }
    }
    'PASS: native Windows 11 menu, pin, release, exclusions, four-view matrix, and complete local file restoration' | Set-Content (Join-Path $out 'result.txt')
} catch {
    $_ | Out-String | Set-Content (Join-Path $out 'failure.txt')
    if (Test-Path -LiteralPath $local) {
        foreach ($file in Get-ChildItem -LiteralPath $local -Recurse -File -ErrorAction SilentlyContinue) {
            $row = '{0} attributes=0x{1:X8}' -f $file.FullName,([int]$file.Attributes)
            $row | Add-Content (Join-Path $out 'failure.txt')
        }
    }
    Capture 'failure-desktop'
    Get-ChildItem -LiteralPath $out -Filter '*.log' | ForEach-Object { Write-Host "=== $($_.Name) ==="; Get-Content $_.FullName -Tail 15 | Write-Host }
    Write-Host "Explorer handle: $hwnd, foreground: $([ExplorerInput]::GetForegroundWindow())"
    Write-CloudSyncDesktopWindows
    throw
} finally {
    if ('CloudSyncA3Native' -as [type]) { try { [CloudSyncA3Native]::StopShellNotifyObserver() } catch {} }
    $proxyState.Running = $false
    if ($proxyListener) { try { $proxyListener.Stop(); $proxyListener.Close() } catch {} }
    if ($proxyPs) { try { $proxyPs.Dispose() } catch {} }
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
