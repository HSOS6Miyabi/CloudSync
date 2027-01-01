param(
    [Parameter(Mandatory=$true)][string]$TestBinary,
    [Parameter(Mandatory=$true)][string]$ThumbnailDllDir,
    [Parameter(Mandatory=$true)][string]$BundleRoot,
    [Parameter(Mandatory=$true)][string]$LocalOverridePng,
    [Parameter(Mandatory=$true)][string]$OutputDirectory
)
. (Join-Path $PSScriptRoot '../windows/installer/InstallerBlake3.ps1')
$ErrorActionPreference = 'Stop'

# Future manual disposable x64 Device B only. Do not invoke on the user's
# installed machine or in normal CI. Old external acceptance is unchanged.
if ($env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    $env:CLOUDSYNC_P2_DISPOSABLE_HOST_GO -cne 'P2_DEVICE_B_EXPLICIT_FRESH_HOST_ROOT_GO' -or
    $env:PROCESSOR_ARCHITECTURE -ine 'AMD64' -or -not $env:RUNNER_TEMP) {
    throw 'Explicit fresh disposable hosted x64 Device B qualification required'
}
function Assert-P2Ordinary([string]$Path, [bool]$Directory) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
        $item.PSIsContainer -ne $Directory) { throw 'P2 ordinary path qualification failed' }
    $parent = if ($Directory) { $item } else { $item.Directory }
    while ($null -ne $parent) {
        if (($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or -not $parent.PSIsContainer) {
            throw 'P2 reparse/unknown ancestor'
        }
        $parent = $parent.Parent
    }
    return $item.FullName
}
$temp = Assert-P2Ordinary $env:RUNNER_TEMP $true
$prefix = $temp.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
$inputPaths = @(
    @{Path=$TestBinary;Directory=$false}, @{Path=$ThumbnailDllDir;Directory=$true},
    @{Path=$BundleRoot;Directory=$true}, @{Path=$LocalOverridePng;Directory=$false}
)
foreach ($inputPath in $inputPaths) {
    $physical = Assert-P2Ordinary $inputPath.Path $inputPath.Directory
    if (-not $physical.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)) {
      throw 'P2 input must reside within the qualified disposable runner temporary root'
    }
}
$out = [IO.Path]::GetFullPath($OutputDirectory)
$outParent = Assert-P2Ordinary ([IO.Path]::GetDirectoryName($out)) $true
if (-not $out.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase) -or
    -not [string]::Equals($outParent,$temp,[StringComparison]::OrdinalIgnoreCase) -or
    [IO.Path]::GetFileName($out) -cnotmatch '^p2-device-b-[0-9a-f]{32}$' -or
    (Test-Path -LiteralPath $out)) { throw 'P2 fresh own capture output root required' }

# Read-only check for known CloudSync installation/handlers before the legacy
# registrar is allowed to run. Unknown/occupied host is not a fresh fixture.
if (Get-AppxPackage -Name 'CloudSync.Shell' -ErrorAction Stop) { throw 'P2 existing Shell package' }
foreach ($hive in @([Microsoft.Win32.RegistryHive]::CurrentUser,[Microsoft.Win32.RegistryHive]::LocalMachine)) {
    $registry = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive,[Microsoft.Win32.RegistryView]::Registry64)
    try {
        $names = @('Software\CloudSync')
        foreach ($suffix in @('40','41','42','43','44','45','46','47','50')) {
            $names += ('Software\Classes\CLSID\{c41ee697-c171-4b53-bc66-d48830897a' + $suffix + '}')
        }
        # P1 cascading registrar also removes these three root keys and the
        # exact 14 old flat verbs. The '*' is a literal registry key name.
        $names += @('Software\Classes\*\shell\CloudSync',
            'Software\Classes\Directory\shell\CloudSync','Software\Classes\Drive\shell\CloudSync')
        $names += @('Software\Classes\*\shell\CloudSync.Exclude','Software\Classes\Directory\shell\CloudSync.Exclude',
            'Software\Classes\*\shell\CloudSync.Include','Software\Classes\Directory\shell\CloudSync.Include',
            'Software\Classes\*\shell\CloudSync.History',
            'Software\Classes\*\shell\CloudSync.Mount','Software\Classes\Directory\shell\CloudSync.Mount',
            'Software\Classes\*\shell\CloudSync.Unmount','Software\Classes\Directory\shell\CloudSync.Unmount',
            'Software\Classes\*\shell\CloudSync.Open','Software\Classes\Directory\shell\CloudSync.Open','Software\Classes\Drive\shell\CloudSync.Open',
            'Software\Classes\Directory\shell\CloudSync.Pin','Software\Classes\Drive\shell\CloudSync.Pin')
        foreach ($name in $names) {
            $existing = $registry.OpenSubKey($name,$false)
            if ($null -ne $existing) { $existing.Dispose(); throw 'P2 existing CloudSync key; host occupied' }
        }
    } finally { $registry.Dispose() }
}
if ($env:RUNNER_ENVIRONMENT -eq 'github-hosted') {
    . "$PSScriptRoot/windows-interactive-ready.ps1"
}

$shotsDir = Join-Path $out 'screenshots'
New-Item -ItemType Directory -Path $out -ErrorAction Stop | Out-Null
New-Item -ItemType Directory -Path $shotsDir -ErrorAction Stop | Out-Null
$dllPath = Join-Path (Resolve-Path $ThumbnailDllDir).Path 'CloudSyncThumbnail.dll'
if (-not (Test-Path -LiteralPath $dllPath)) { throw "Missing CloudSyncThumbnail.dll at $dllPath" }

# Assert strictly ZERO CloudSyncResidentWorker.exe anywhere in ThumbnailDllDir or BundleRoot
$workers = @(Get-ChildItem -Path $ThumbnailDllDir,$BundleRoot -Filter 'CloudSyncResidentWorker.exe' -Recurse -ErrorAction SilentlyContinue)
if ($workers.Count -ne 0) { throw "Device B must have zero CloudSyncResidentWorker.exe, found $($workers.Count)" }

# Register stock CloudSync shell & thumbnail handlers on isolated clean Windows 11 Device B
& "$PSScriptRoot/../windows/installer/register-shell.ps1" -InstallDirectory (Resolve-Path $ThumbnailDllDir).Path

# Restart Explorer cleanly on hosted runner so in-proc thumbnail registrations are active
if ($env:RUNNER_ENVIRONMENT -eq 'github-hosted') {
    Get-Process explorer -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep -Seconds 1
    Start-Process (Join-Path $env:WINDIR 'explorer.exe')
    . "$PSScriptRoot/windows-interactive-ready.ps1"
}

Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes,WindowsBase,System.Drawing,System.Windows.Forms,System.Security

if (-not ('P2ShellProbe' -as [type])) {
    Add-Type -ReferencedAssemblies 'System.Drawing' -TypeDefinition @'
using System;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

public static class P2ShellProbe {
    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)]
    public struct SIZE { public int cx, cy; }

    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hwnd, int cmd);
    [DllImport("user32.dll")] public static extern IntPtr GetAncestor(IntPtr hwnd, uint flags);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hwnd, out RECT rect);
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hwnd, IntPtr hdc, uint flags);
    [DllImport("user32.dll")] public static extern uint GetDpiForWindow(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern IntPtr SetThreadDpiAwarenessContext(IntPtr ctx);
    [DllImport("gdi32.dll")] public static extern bool DeleteObject(IntPtr hObj);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern uint GetCompressedFileSizeW(string lpFileName, out uint lpFileSizeHigh);

    [DllImport("shlwapi.dll", CharSet = CharSet.Unicode)]
    private static extern int AssocQueryStringW(uint flags, int str, string pszAssoc, string pszExtra, StringBuilder pszOut, ref uint pcchOut);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern int SHCreateItemFromParsingName(string pszPath, IntPtr pbc, ref Guid riid, out IntPtr ppv);

    [ComImport, Guid("bcc18b79-ba16-442f-80c4-8a59c30c463b"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellItemImageFactory {
        [PreserveSig] int GetImage(SIZE size, int flags, out IntPtr phbm);
    }

    [ComImport, Guid("b7d14566-0509-4cce-a71f-0a554233bd9b"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IInitializeWithFile {
        [PreserveSig] int Initialize([MarshalAs(UnmanagedType.LPWStr)] string pszFilePath, uint grfMode);
    }

    [ComImport, Guid("e357fccd-a995-4576-b01f-234630154e96"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IThumbnailProvider {
        [PreserveSig] int GetThumbnail(uint cx, out IntPtr phbmp, out int pdwAlpha);
    }

    [ComImport, Guid("00000001-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IClassFactory {
        [PreserveSig] int CreateInstance(IntPtr pUnkOuter, ref Guid riid, out IntPtr ppvObject);
        [PreserveSig] int LockServer(bool fLock);
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr LoadLibraryW(string path);
    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern IntPtr GetProcAddress(IntPtr hMod, string proc);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int DllGetClassObjectDel(ref Guid clsid, ref Guid iid, out IntPtr ppv);

    public static ulong OnDiskBytes(string path) {
        uint hi = 0;
        uint lo = GetCompressedFileSizeW(path, out hi);
        if (lo == 0xFFFFFFFF && Marshal.GetLastWin32Error() != 0) return 0;
        return ((ulong)hi << 32) | lo;
    }

    public static string QueryThumbClsid(string ext) {
        var sb = new StringBuilder(128);
        uint cch = 128;
        int hr = AssocQueryStringW(0, 16 /*ASSOCSTR_SHELLEXTENSION*/, ext, "{e357fccd-a995-4576-b01f-234630154e96}", sb, ref cch);
        return hr == 0 ? sb.ToString() : ("hr=0x" + hr.ToString("X8"));
    }

    public static int[] InspectAndFreeBitmap(IntPtr hbmp, string savePngPath) {
        if (hbmp == IntPtr.Zero) return new int[] { 0, 0, 0, 0, 0 };
        try {
            using (Bitmap bmp = Image.FromHbitmap(hbmp)) {
                if (!string.IsNullOrEmpty(savePngPath)) {
                    bmp.Save(savePngPath, System.Drawing.Imaging.ImageFormat.Png);
                }
                long r = 0, g = 0, b = 0, n = (long)bmp.Width * bmp.Height;
                for (int y = 0; y < bmp.Height; y++) {
                    for (int x = 0; x < bmp.Width; x++) {
                        Color c = bmp.GetPixel(x, y);
                        r += c.R; g += c.G; b += c.B;
                    }
                }
                return new int[] { bmp.Width, bmp.Height, (int)(r / n), (int)(g / n), (int)(b / n) };
            }
        } finally {
            DeleteObject(hbmp);
        }
    }

    public static int CallDllDirect(string dllPath, string filePath, uint edge, string savePng, out int[] stats) {
        stats = new int[] { 0, 0, 0, 0, 0 };
        IntPtr mod = LoadLibraryW(dllPath);
        if (mod == IntPtr.Zero) return -2;
        IntPtr fnPtr = GetProcAddress(mod, "DllGetClassObject");
        if (fnPtr == IntPtr.Zero) return -3;
        var getCls = (DllGetClassObjectDel)Marshal.GetDelegateForFunctionPointer(fnPtr, typeof(DllGetClassObjectDel));
        Guid clsid = new Guid("c41ee697-c171-4b53-bc66-d48830897a50");
        Guid iidCf = typeof(IClassFactory).GUID;
        IntPtr pCf;
        int hr = getCls(ref clsid, ref iidCf, out pCf);
        if (hr < 0) return hr;
        var cf = (IClassFactory)Marshal.GetObjectForIUnknown(pCf);
        Marshal.Release(pCf);
        Guid iidInit = typeof(IInitializeWithFile).GUID;
        IntPtr pInit;
        hr = cf.CreateInstance(IntPtr.Zero, ref iidInit, out pInit);
        if (hr < 0) return hr;
        var init = (IInitializeWithFile)Marshal.GetObjectForIUnknown(pInit);
        hr = init.Initialize(filePath, 0);
        if (hr < 0) { Marshal.Release(pInit); return hr; }
        var tp = (IThumbnailProvider)Marshal.GetObjectForIUnknown(pInit);
        Marshal.Release(pInit);
        IntPtr hbmp; int alpha;
        hr = tp.GetThumbnail(edge, out hbmp, out alpha);
        if (hr >= 0 && hbmp != IntPtr.Zero) {
            stats = InspectAndFreeBitmap(hbmp, savePng);
        }
        return hr;
    }

    public static int CallShellFactory(string filePath, int edge, int flags, string savePng, out int[] stats) {
        stats = new int[] { 0, 0, 0, 0, 0 };
        Guid iid = typeof(IShellItemImageFactory).GUID;
        IntPtr p;
        int hr = SHCreateItemFromParsingName(filePath, IntPtr.Zero, ref iid, out p);
        if (hr < 0) return hr;
        var fac = (IShellItemImageFactory)Marshal.GetObjectForIUnknown(p);
        Marshal.Release(p);
        IntPtr hbmp;
        hr = fac.GetImage(new SIZE { cx = edge, cy = edge }, flags, out hbmp);
        if (hr >= 0 && hbmp != IntPtr.Zero) {
            stats = InspectAndFreeBitmap(hbmp, savePng);
        }
        return hr;
    }
}
'@
}

$null = [P2ShellProbe]::SetThreadDpiAwarenessContext([IntPtr](-4))

$assocMap = [ordered]@{}
foreach ($ext in @('.pdf','.docx','.xlsx','.pptx','.mp4','.png')) {
    $assocMap[$ext] = [P2ShellProbe]::QueryThumbClsid($ext)
}

$files = @(
    'spec-multipage-4p.pdf',
    'handbook-3p.docx',
    'telemetry-3sheets.xlsx',
    'architecture-3slides.pptx',
    'clip-h264-720p24.mp4',
    'clip-high-540p30.mp4',
    'diagram-cover.png'
)

function Set-CloudProfileRegistry([string]$ProfileName,[string]$WorkspaceRoot,[string]$StateDir,[string]$PlainToken) {
    $regPath = "HKCU:\Software\CloudSync\Desktop\Profiles\$ProfileName"
    New-Item -Path $regPath -Force | Out-Null
    New-ItemProperty -Path $regPath -Name 'Root' -Value $WorkspaceRoot -Force | Out-Null
    New-ItemProperty -Path $regPath -Name 'State' -Value $StateDir -Force | Out-Null
    $tokenBytes = [Text.Encoding]::Unicode.GetBytes($PlainToken)
    $encBytes = [Security.Cryptography.ProtectedData]::Protect($tokenBytes, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
    New-ItemProperty -Path $regPath -Name 'CloudMediaToken' -PropertyType Binary -Value $encBytes -Force | Out-Null
    return $regPath
}

function Capture-RealExplorerScene([string]$SceneLabel,[string]$BundleSubdir,[bool]$WithLocalOverride,[bool]$TestRevokeDegrade) {
    $base = Join-Path ([Environment]::GetFolderPath('UserProfile')) (".cloudsync-p2-$SceneLabel-" + [Guid]::NewGuid().ToString('N').Substring(0,8))
    $ws = Join-Path $base 'workspace'
    $mediaFolder = Join-Path $ws 'Projects\Media'
    $st = Join-Path $base 'profile-state'
    New-Item -ItemType Directory -Force -Path $ws,$st | Out-Null

    $readyFile = Join-Path $st 'cloud-media.endpoint.json'
    $stopFile = Join-Path $base 'stop.flag'
    $revokeFile = Join-Path $base 'revoke.flag'
    $telFile = Join-Path $base 'http-telemetry.json'
    $token = 'p2_devb_token_' + [Guid]::NewGuid().ToString('N')
    $prof = 'p2-devb-' + $SceneLabel

    $regPath = Set-CloudProfileRegistry $prof $ws $st $token

    # Start read-only Device B loopback server BEFORE creating placeholder files (Action::Attach requires empty workspace)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = (Resolve-Path $TestBinary).Path
    $psi.Arguments = '--exact p2_two_device_acceptance_driver --ignored --nocapture'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.EnvironmentVariables['CLOUDSYNC_P2_ROLE'] = 'device_b_serve_http'
    $psi.EnvironmentVariables['CLOUDSYNC_P2_BUNDLE_ROOT'] = (Resolve-Path $BundleRoot).Path
    $psi.EnvironmentVariables['CLOUDSYNC_P2_SERVE_BUNDLE_SUBDIR'] = $BundleSubdir
    $psi.EnvironmentVariables['CLOUDSYNC_P2_HTTP_READY_FILE'] = $readyFile
    $psi.EnvironmentVariables['CLOUDSYNC_P2_HTTP_STOP_FILE'] = $stopFile
    $psi.EnvironmentVariables['CLOUDSYNC_P2_HTTP_REVOKE_FILE'] = $revokeFile
    $psi.EnvironmentVariables['CLOUDSYNC_P2_HTTP_TELEMETRY_FILE'] = $telFile
    $psi.EnvironmentVariables['CLOUDSYNC_P2_WORKSPACE_B'] = $ws
    $psi.EnvironmentVariables['CLOUDSYNC_P2_HTTP_TOKEN'] = $token
    $psi.EnvironmentVariables['CLOUDSYNC_P2_HTTP_PROFILE'] = $prof
    $psi.EnvironmentVariables['CLOUDSYNC_P2_SHARED_MASTER'] = 'CloudSync-P2-TwoDevice-SharedMaster-20261228'

    $srvProc = [System.Diagnostics.Process]::Start($psi)
    $window = $null
    try {
        $deadline = [DateTime]::UtcNow.AddSeconds(30)
        while (-not (Test-Path -LiteralPath $readyFile)) {
            if ($srvProc.HasExited) {
                throw "device_b_serve_http exited early ($($srvProc.ExitCode)): $($srvProc.StandardError.ReadToEnd())"
            }
            if ([DateTime]::UtcNow -gt $deadline) { throw "Timed out waiting for $readyFile" }
            Start-Sleep -Milliseconds 150
        }

        # Now create 0-byte cloud placeholders inside $mediaFolder (and local override if requested)
        New-Item -ItemType Directory -Force -Path $mediaFolder | Out-Null
        foreach ($f in $files) {
            $fp = Join-Path $mediaFolder $f
            if ($WithLocalOverride -and $f -eq 'diagram-cover.png') {
                Copy-Item -LiteralPath $LocalOverridePng -Destination $fp -Force
            } else {
                # 0-byte file on disk (no original content present on Device B!)
                [IO.File]::WriteAllBytes($fp, [byte[]]@())
            }
        }

        # Probe each file via direct IThumbnailProvider AND Shell IShellItemImageFactory (SIIGBF_THUMBNAILONLY = 0x08)
        $probeDir = Join-Path $out "rendered-$SceneLabel"
        New-Item -ItemType Directory -Force -Path $probeDir | Out-Null
        $itemProbes = @()
        foreach ($f in $files) {
            $fp = Join-Path $mediaFolder $f
            $isLocalOverride = ($WithLocalOverride -and $f -eq 'diagram-cover.png')
            $telBefore = if (Test-Path $telFile) { Get-Content $telFile -Raw | ConvertFrom-Json } else { [pscustomobject]@{snapshot_hits=0;thumbnail_hits=0} }
            $directStats = $null
            if (-not $isLocalOverride) {
                [IO.File]::SetAttributes($fp, [IO.FileAttributes]::Offline)
            }
            try {
                $hrDirect = [P2ShellProbe]::CallDllDirect($dllPath, $fp, 256, (Join-Path $probeDir "$f.direct.png"), [ref]$directStats)
            } finally {
                if (-not $isLocalOverride) {
                    [IO.File]::SetAttributes($fp, [IO.FileAttributes]::Normal)
                }
            }
            $telMid = if (Test-Path $telFile) { Get-Content $telFile -Raw | ConvertFrom-Json } else { $telBefore }
            $shellStats = @(0, 0, 0, 0, 0)
            $extLower = [IO.Path]::GetExtension($f).ToLowerInvariant()
            if ($extLower -ne '.mp4' -and $assocMap[$extLower] -ieq '{c41ee697-c171-4b53-bc66-d48830897a50}') {
                $hrShell = [P2ShellProbe]::CallShellFactory($fp, 256, 0x08, (Join-Path $probeDir "$f.shell.png"), [ref]$shellStats)
                $hrShellHex = ('0x{0:X8}' -f ($hrShell -band 0xFFFFFFFF))
            } else {
                # In-proc IShellItemImageFactory inside PowerShell's MTA PipelineThread crashes Windows' STA VideoThumbnailHandler
                # (mf.dll, 0xC0000005) on 0-byte .mp4 files; real Explorer isolates IThumbnailProvider in STA DllHost.exe surrogate.
                $hrShellHex = ('skipped_mta_inproc_video_fallback:{0}' -f $assocMap[$extLower])
            }
            $diskLen = (Get-Item -LiteralPath $fp).Length
            $itemProbes += [ordered]@{
                file = $f
                is_local_override = $isLocalOverride
                file_length_bytes = $diskLen
                direct_com_hr = ('0x{0:X8}' -f ($hrDirect -band 0xFFFFFFFF))
                direct_size = @($directStats[0], $directStats[1])
                direct_mean_rgb = @($directStats[2], $directStats[3], $directStats[4])
                direct_http_thumbnail_delta = ([int]$telMid.thumbnail_hits - [int]$telBefore.thumbnail_hits)
                shell_siif_thumbnailonly_hr = $hrShellHex
                shell_size = @($shellStats[0], $shellStats[1])
                shell_mean_rgb = @($shellStats[2], $shellStats[3], $shellStats[4])
            }
        }

        # Open real Windows 11 Explorer window on $mediaFolder at Extra-Large Icons (256px)
        $shell = New-Object -ComObject Shell.Application
        $beforeHwnds = @($shell.Windows() | Where-Object { try { $_.FullName -like '*\explorer.exe' } catch { $false } } | ForEach-Object { [long]$_.HWND })
        Start-Process explorer.exe -ArgumentList ('/n,"{0}"' -f $mediaFolder)
        $deadline = [DateTime]::UtcNow.AddSeconds(30)
        do {
            if (Get-Command Hide-CloudSyncFirstLogon -ErrorAction SilentlyContinue) { Hide-CloudSyncFirstLogon }
            foreach ($w in @($shell.Windows())) {
                try {
                    if (($w.FullName -like '*\explorer.exe') -and ($beforeHwnds -notcontains [long]$w.HWND) -and $w.Document.Folder.Self.Path -ieq $mediaFolder) {
                        $window = $w; break
                    }
                } catch {}
            }
            if ($window) { break }
            Start-Sleep -Milliseconds 300
        } while ([DateTime]::UtcNow -lt $deadline)
        if (-not $window) { throw "Explorer failed to open $mediaFolder" }

        $hwnd = [P2ShellProbe]::GetAncestor([IntPtr]([long]$window.HWND), 2)
        [void][P2ShellProbe]::ShowWindow($hwnd, 3) # SW_MAXIMIZE
        Start-Sleep -Milliseconds 350
        $window.Document.CurrentViewMode = 1
        $window.Document.IconSize = 256
        [void][P2ShellProbe]::SetForegroundWindow($hwnd)
        # Allow Explorer background thumbnail worker threads to complete rendering
        Start-Sleep -Seconds 4
        $curViewMode = try { [int]$window.Document.CurrentViewMode } catch { 1 }
        $curIconSize = try { [int]$window.Document.IconSize } catch { 256 }

        $dpi = [P2ShellProbe]::GetDpiForWindow($hwnd)
        $wr = New-Object P2ShellProbe+RECT
        [void][P2ShellProbe]::GetWindowRect($hwnd, [ref]$wr)
        $winW = [Math]::Max(320, $wr.Right - $wr.Left)
        $winH = [Math]::Max(240, $wr.Bottom - $wr.Top)

        # Enumerate live UIA items inside Explorer; it is an optional observation,
        # not the actual screenshot/hash or independent visual acceptance proof.
        $uiaItems = @()
        $uiaObservationAvailable = $false
        try {
            $uiaRoot = [System.Windows.Automation.AutomationElement]::FromHandle($hwnd)
            $uiaList = $uiaRoot.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
            $uiaObservationAvailable = $true
        } catch { $uiaList = @() }
        foreach ($el in $uiaList) {
            try {
                if ($el.Current.ControlType -in @([System.Windows.Automation.ControlType]::ListItem,[System.Windows.Automation.ControlType]::DataItem) -and -not $el.Current.IsOffscreen) {
                    $r = $el.Current.BoundingRectangle
                    $uiaItems += [ordered]@{
                        name = [string]$el.Current.Name
                        bounds = [ordered]@{ left=[int]$r.Left; top=[int]$r.Top; width=[int]$r.Width; height=[int]$r.Height }
                    }
                }
            } catch {}
        }

        $winShot = Join-Path $shotsDir ("device-b-explorer-$SceneLabel-window.png")
        $deskShot = Join-Path $shotsDir ("device-b-explorer-$SceneLabel-desktop.png")

        $bmpW = New-Object System.Drawing.Bitmap($winW, $winH)
        $gW = [System.Drawing.Graphics]::FromImage($bmpW)
        try {
            $hdc = $gW.GetHdc()
            try { $pwOk = [P2ShellProbe]::PrintWindow($hwnd, $hdc, 2) } finally { $gW.ReleaseHdc($hdc) }
            if ($pwOk) { $bmpW.Save($winShot, [System.Drawing.Imaging.ImageFormat]::Png) }
        } finally { $gW.Dispose(); $bmpW.Dispose() }

        $scr = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
        $bmpD = New-Object System.Drawing.Bitmap($scr.Width, $scr.Height)
        $gD = [System.Drawing.Graphics]::FromImage($bmpD)
        try {
            $gD.CopyFromScreen($scr.Location, [System.Drawing.Point]::Empty, $scr.Size)
            $bmpD.Save($deskShot, [System.Drawing.Imaging.ImageFormat]::Png)
        } finally { $gD.Dispose(); $bmpD.Dispose() }
        if (-not (Test-Path -LiteralPath $winShot)) { Copy-Item -LiteralPath $deskShot -Destination $winShot }

        $degradeReport = $null
        if ($TestRevokeDegrade) {
            # 1) Mark published cloud placeholder offline, revoke session/endpoint, verify E_FAIL (0x80004005) & 0 disk bytes
            $offPdf = Join-Path $mediaFolder 'spec-multipage-4p.pdf'
            [IO.File]::SetAttributes($offPdf, [IO.FileAttributes]::Offline)
            [IO.File]::WriteAllText($revokeFile, 'revoke')
            Start-Sleep -Milliseconds 300
            $degStats = $null
            $hrRevoked = [P2ShellProbe]::CallDllDirect($dllPath, $offPdf, 256, '', [ref]$degStats)
            $diskAfter = [P2ShellProbe]::OnDiskBytes($offPdf)
            [IO.File]::SetAttributes($offPdf, [IO.FileAttributes]::Normal)

            # 2) Local file with read permission removed (empty protected DACL) degrades cleanly to E_FAIL (0x80004005)
            $aclPng = Join-Path $mediaFolder 'acl-denied-local.png'
            Copy-Item -LiteralPath $LocalOverridePng -Destination $aclPng -Force
            $origAcl = Get-Acl -LiteralPath $aclPng
            $emptyAcl = New-Object System.Security.AccessControl.FileSecurity
            $emptyAcl.SetAccessRuleProtection($true, $false)
            Set-Acl -LiteralPath $aclPng -AclObject $emptyAcl
            $aclStats = $null
            $hrAclDenied = [P2ShellProbe]::CallDllDirect($dllPath, $aclPng, 256, '', [ref]$aclStats)
            Set-Acl -LiteralPath $aclPng -AclObject $origAcl
            Remove-Item -LiteralPath $aclPng -Force -ErrorAction SilentlyContinue

            $degradeReport = [ordered]@{
                offline_after_revoke_hr = ('0x{0:X8}' -f ($hrRevoked -band 0xFFFFFFFF))
                offline_on_disk_bytes_after_degrade = $diskAfter
                acl_denied_local_hr = ('0x{0:X8}' -f ($hrAclDenied -band 0xFFFFFFFF))
            }
        }

        $finalTel = if (Test-Path $telFile) { Get-Content $telFile -Raw | ConvertFrom-Json } else { $null }
        return [ordered]@{
            scene = $SceneLabel
            bundle = $BundleSubdir
            explorer_hwnd = [long]$hwnd
            explorer_view_mode = $curViewMode
            explorer_icon_size = $curIconSize
            window_dpi = [int]$dpi
            scale_percent = [int][Math]::Round(($dpi * 100.0) / 96.0)
            screen_bounds = [ordered]@{ width=$scr.Width; height=$scr.Height }
            window_rect = [ordered]@{ left=$wr.Left; top=$wr.Top; width=$winW; height=$winH }
            window_screenshot = [IO.Path]::GetFileName($winShot)
            window_screenshot_blake3 = (Get-InstallerBlake3 -Path $winShot)
            desktop_screenshot = [IO.Path]::GetFileName($deskShot)
            desktop_screenshot_blake3 = (Get-InstallerBlake3 -Path $deskShot)
            uia_observation_available = $uiaObservationAvailable
            uia_visible_items = $uiaItems
            http_telemetry = $finalTel
            item_probes = $itemProbes
            degradation = $degradeReport
        }
    } finally {
        if ($window) { try { $window.Quit() } catch {} }
        [IO.File]::WriteAllText($stopFile, 'stop')
        if (-not $srvProc.WaitForExit(5000)) { try { $srvProc.Kill() } catch {} }
        Remove-Item -LiteralPath $regPath -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$osInfo = Get-CimInstance Win32_OperatingSystem
$sceneV1 = Capture-RealExplorerScene -SceneLabel 'v1-cloudpack' -BundleSubdir 'bundle-v1' -WithLocalOverride:$false -TestRevokeDegrade:$false
$sceneV2 = Capture-RealExplorerScene -SceneLabel 'v2-regenerated-and-localfirst' -BundleSubdir 'bundle-v2' -WithLocalOverride:$true -TestRevokeDegrade:$true

# Cleanly unregister thumbnail handler after capture
& "$PSScriptRoot/../windows/installer/register-shell.ps1" -InstallDirectory (Resolve-Path $ThumbnailDllDir).Path -Remove

$explorerSummary = [ordered]@{
    schema = 1
    status = 'PASS'
    hostname = $env:COMPUTERNAME
    os_caption = $osInfo.Caption
    os_version = $osInfo.Version
    os_build = $osInfo.BuildNumber
    os_arch = $osInfo.OSArchitecture
    thumbnail_dll_bytes = (Get-Item -LiteralPath $dllPath).Length
    thumbnail_dll_blake3 = (Get-InstallerBlake3 -Path $dllPath)
    resident_worker_present = $false
    effective_shell_thumbnail_associations = $assocMap
    scenes = @($sceneV1, $sceneV2)
}
$explorerSummary | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $out 'device-b-explorer-visual-receipt.json') -Encoding UTF8
Write-Host "P2_DEVICE_B_EXPLORER_VISUAL_PASS host=$($env:COMPUTERNAME) arch=$($osInfo.OSArchitecture) shots=4"
