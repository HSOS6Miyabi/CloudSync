# Independent x64 acceptance harness for CloudSyncDesktop --smoke-wps-attention-only.
# Verifies:
# 1. Exact owned process & unique top-level WinUI window (PID + NativeWindowHandle)
# 2. Independent Windows UI Automation (UIAutomationClient) live topology & visibility
#    for WizardBodyScroll, WizardErrorDetailScroll, WizardError, WizardCancel
# 3. Real owned-window PNG capture via PrintWindow(PW_RENDERFULLCONTENT) + SHA256
# 4. In-process WinUI live-tree topology masks & natural exit code 0 (no forced kill)
param(
    [Parameter(Mandatory = $true)]
    [string]$DesktopExe,
    [Parameter(Mandatory = $true)]
    [string]$EvidenceDir,
    [int]$TimeoutSeconds = 30
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $DesktopExe)) {
    throw "Desktop executable not found: $DesktopExe"
}

$resolvedExe = (Resolve-Path -LiteralPath $DesktopExe).Path
New-Item -ItemType Directory -Force -Path $EvidenceDir | Out-Null
$resolvedEvidence = (Resolve-Path -LiteralPath $EvidenceDir).Path

$runTemp = Join-Path $resolvedEvidence ("smoke-tmp-" + [Guid]::NewGuid().ToString("N").Substring(0, 12))
New-Item -ItemType Directory -Force -Path $runTemp | Out-Null

Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing

Add-Type -TypeDefinition @"
using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;

public static class WpsAttentionWin32 {
    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int Left, Top, Right, Bottom; }

    [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hWnd, IntPtr hdcBlt, uint nFlags);
    [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("dwmapi.dll")] public static extern int DwmFlush();

    public static readonly IntPtr HWND_TOPMOST = new IntPtr(-1);
    public const uint SWP_NOMOVE = 0x0002;
    public const uint SWP_NOSIZE = 0x0001;
    public const uint SWP_SHOWWINDOW = 0x0040;
    public const uint PW_RENDERFULLCONTENT = 0x00000002;

    public static int CapturePng(IntPtr hWnd, string outputPath, out int width, out int height) {
        RECT r;
        if (!GetWindowRect(hWnd, out r)) throw new InvalidOperationException("GetWindowRect failed");
        width = r.Right - r.Left;
        height = r.Bottom - r.Top;
        if (width < 200 || height < 150) throw new InvalidOperationException("Invalid window bounds");
        using (var bmp = new Bitmap(width, height, PixelFormat.Format32bppArgb)) {
            using (var g = Graphics.FromImage(bmp)) {
                IntPtr hdc = g.GetHdc();
                bool ok = false;
                try { ok = PrintWindow(hWnd, hdc, PW_RENDERFULLCONTENT); }
                finally { g.ReleaseHdc(hdc); }
                if (!ok) throw new InvalidOperationException("PrintWindow failed");
            }
            var colors = new System.Collections.Generic.HashSet<int>();
            for (int y = 0; y < height; y += 3) {
                for (int x = 0; x < width; x += 3) {
                    colors.Add(bmp.GetPixel(x, y).ToArgb() & 0x00FFFFFF);
                    if (colors.Count >= 64) break;
                }
                if (colors.Count >= 64) break;
            }
            bmp.Save(outputPath, ImageFormat.Png);
            return colors.Count;
        }
    }
}
"@ -ReferencedAssemblies System.Drawing

$nonce = [Guid]::NewGuid().ToString("N").Substring(0, 16)
$readyEventName = "Local\CloudSync-WpsAttention-Ready-$nonce"
$continueEventName = "Local\CloudSync-WpsAttention-Continue-$nonce"
$tracePath = Join-Path $resolvedEvidence "wps-attention-trace.log"
if (Test-Path -LiteralPath $tracePath) { Remove-Item -LiteralPath $tracePath -Force }

$readyEvent = New-Object System.Threading.EventWaitHandle($false, [System.Threading.EventResetMode]::ManualReset, $readyEventName)
$continueEvent = New-Object System.Threading.EventWaitHandle($false, [System.Threading.EventResetMode]::ManualReset, $continueEventName)

$uiaReport = [ordered]@{
    desktop_exe = $resolvedExe
    expected_title = "CloudSync WPS typed attention fixture"
    uia_verified = $false
    error = $null
}

$proc = $null
try {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $resolvedExe
    $psi.Arguments = "--smoke-wps-attention-only"
    $psi.WorkingDirectory = Split-Path -Parent $resolvedExe
    $psi.UseShellExecute = $false
    $psi.EnvironmentVariables["TEMP"] = $runTemp
    $psi.EnvironmentVariables["TMP"] = $runTemp
    $psi.EnvironmentVariables["CLOUDSYNC_UI_TEST_TRACE"] = $tracePath
    $psi.EnvironmentVariables["CLOUDSYNC_WPS_ATTENTION_READY_EVENT"] = $readyEventName
    $psi.EnvironmentVariables["CLOUDSYNC_WPS_ATTENTION_CONTINUE_EVENT"] = $continueEventName
    $psi.EnvironmentVariables.Remove("CS_EXPECT_RETIRE_CENSUS")

    $proc = [System.Diagnostics.Process]::Start($psi)
    $uiaReport["owner_pid"] = $proc.Id

    $signaled = $readyEvent.WaitOne($TimeoutSeconds * 1000)
    if (-not $signaled) {
        if ($proc.HasExited) {
            throw "Desktop exited early before READY event (exitCode=$($proc.ExitCode))"
        }
        throw "Timed out waiting for READY event from --smoke-wps-attention-only"
    }

    # Exact owner PID top-level window query via independent Windows UI Automation
    $pidCond = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::ProcessIdProperty,
        [int]$proc.Id
    )
    $windows = [System.Windows.Automation.AutomationElement]::RootElement.FindAll(
        [System.Windows.Automation.TreeScope]::Children,
        $pidCond
    )
    if ($windows.Count -ne 1) {
        throw "Expected exactly 1 top-level window for PID $($proc.Id), found $($windows.Count)"
    }
    $win = $windows[0]
    $hwndInt = [int]$win.Current.NativeWindowHandle
    $hwnd = [IntPtr]$hwndInt
    [uint32]$winPid = 0
    [void][WpsAttentionWin32]::GetWindowThreadProcessId($hwnd, [ref]$winPid)
    if ([int]$winPid -ne $proc.Id) {
        throw "HWND owner PID mismatch: $winPid vs $($proc.Id)"
    }
    if ($win.Current.Name -ne "CloudSync WPS typed attention fixture") {
        throw "Unexpected window title: '$($win.Current.Name)'"
    }
    if (-not [WpsAttentionWin32]::IsWindowVisible($hwnd) -or [WpsAttentionWin32]::IsIconic($hwnd)) {
        throw "Owned fixture window is not visible or is minimized"
    }

    # Ensure window is topmost & flushed before independent UIA + screenshot
    [void][WpsAttentionWin32]::SetWindowPos($hwnd, [WpsAttentionWin32]::HWND_TOPMOST, 0, 0, 0, 0,
        [WpsAttentionWin32]::SWP_NOMOVE -bor [WpsAttentionWin32]::SWP_NOSIZE -bor [WpsAttentionWin32]::SWP_SHOWWINDOW)
    [void][WpsAttentionWin32]::BringWindowToTop($hwnd)
    [void][WpsAttentionWin32]::SetForegroundWindow($hwnd)
    [void][WpsAttentionWin32]::DwmFlush()

    $winRect = $win.Current.BoundingRectangle
    if ([double]::IsInfinity($winRect.Width) -or [double]::IsNaN($winRect.Width) -or $winRect.Width -le 0 -or $winRect.Height -le 0) {
        throw "Invalid owner window UIA BoundingRectangle"
    }

    function Find-UniqueUia([System.Windows.Automation.AutomationElement]$root, [string]$automationId) {
        $cond = New-Object System.Windows.Automation.PropertyCondition(
            [System.Windows.Automation.AutomationElement]::AutomationIdProperty,
            $automationId
        )
        $matches = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $cond)
        if ($matches.Count -ne 1) {
            throw "Expected unique AutomationId '$automationId', found $($matches.Count)"
        }
        $el = $matches[0]
        $r = $el.Current.BoundingRectangle
        if ($el.Current.IsOffscreen) {
            throw "Control '$automationId' reports IsOffscreen=true"
        }
        if ([double]::IsInfinity($r.Width) -or [double]::IsNaN($r.Width) -or $r.Width -le 0 -or $r.Height -le 0) {
            throw "Control '$automationId' has non-positive or non-finite bounds"
        }
        if ($r.Left -lt ($winRect.Left - 2) -or $r.Top -lt ($winRect.Top - 2) -or
            $r.Right -gt ($winRect.Right + 2) -or $r.Bottom -gt ($winRect.Bottom + 2)) {
            throw "Control '$automationId' bounds fall outside exact owner window"
        }
        return [ordered]@{
            automation_id = $automationId
            control_type = $el.Current.ControlType.ProgrammaticName
            name = $el.Current.Name
            is_enabled = $el.Current.IsEnabled
            is_offscreen = $el.Current.IsOffscreen
            process_id = $el.Current.ProcessId
            bounds = [ordered]@{
                left = [math]::Round($r.Left, 2)
                top = [math]::Round($r.Top, 2)
                width = [math]::Round($r.Width, 2)
                height = [math]::Round($r.Height, 2)
            }
        }
    }

    $bodyInfo = Find-UniqueUia $win "WizardBodyScroll"
    $detailScrollInfo = Find-UniqueUia $win "WizardErrorDetailScroll"
    $errorInfo = Find-UniqueUia $win "WizardError"
    $cancelInfo = Find-UniqueUia $win "WizardCancel"

    if (-not $cancelInfo.is_enabled) {
        throw "WizardCancel is not enabled"
    }
    if ($errorInfo.process_id -ne $proc.Id -or $cancelInfo.process_id -ne $proc.Id -or $bodyInfo.process_id -ne $proc.Id) {
        throw "UIA control ProcessId mismatch"
    }
    $expectedPaused = [regex]::Unescape("\u6b64\u5de5\u4f5c\u533a\u540c\u6b65\u6682\u505c")
    $expectedIncomplete = [regex]::Unescape("\u540c\u6b65\u5c1a\u672a\u5b8c\u6210")
    $expectedRetained = [regex]::Unescape("\u539f\u6587\u4ef6\u3001\u6682\u5b58\u6587\u4ef6\u3001\u65b0\u6587\u4ef6\u4e0e\u7d22\u5f15\u5df2\u4fdd\u7559")
    $expectedNotGlobalSuccess = [regex]::Unescape("\u65e0\u5f85\u5904\u7406\u6216\u672a\u77e5\u72b6\u6001\u4e0d\u4ee3\u8868\u5168\u5c40\u540c\u6b65\u6210\u529f")
    if ([string]::IsNullOrWhiteSpace($errorInfo.name) -or
        (-not $errorInfo.name.Contains($expectedPaused)) -or
        (-not $errorInfo.name.Contains($expectedIncomplete)) -or
        (-not $errorInfo.name.Contains($expectedRetained)) -or
        (-not $errorInfo.name.Contains($expectedNotGlobalSuccess))) {
        throw "WizardError UIA Name did not match expected WPS Reconcile pause/retention copy: '$($errorInfo.name)'"
    }
    if ($errorInfo.bounds.top + 1 -lt ($bodyInfo.bounds.top + $bodyInfo.bounds.height)) {
        throw "WizardError is not positioned below WizardBodyScroll"
    }
    if ($errorInfo.bounds.top -ge $cancelInfo.bounds.top) {
        throw "WizardError is not positioned above WizardCancel"
    }

    # Independent PNG capture of the exact owned HWND
    $pngPath = Join-Path $resolvedEvidence "wps-attention-reconcile-zh-uia.png"
    $capW = 0
    $capH = 0
    $distinctColors = [WpsAttentionWin32]::CapturePng($hwnd, $pngPath, [ref]$capW, [ref]$capH)
    if ($distinctColors -lt 16) {
        throw "Captured window PNG appears blank (distinct_colors=$distinctColors)"
    }
    $pngHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $pngPath).Hash
    $pngBytes = (Get-Item -LiteralPath $pngPath).Length

    $uiaReport["owner_hwnd_hex"] = ("0x{0:X}" -f $hwnd.ToInt64())
    $uiaReport["window_title"] = $win.Current.Name
    $uiaReport["window_bounds"] = [ordered]@{
        left = [math]::Round($winRect.Left, 2)
        top = [math]::Round($winRect.Top, 2)
        width = [math]::Round($winRect.Width, 2)
        height = [math]::Round($winRect.Height, 2)
    }
    $uiaReport["controls"] = [ordered]@{
        body = $bodyInfo
        error_detail_scroll = $detailScrollInfo
        error = $errorInfo
        cancel = $cancelInfo
    }
    $uiaReport["screenshot_png"] = [ordered]@{
        path = $pngPath
        bytes = $pngBytes
        sha256 = $pngHash
        width = $capW
        height = $capH
        distinct_colors = $distinctColors
    }
    $uiaReport["uia_verified"] = $true
}
catch {
    $uiaReport["error"] = $_.Exception.Message
}
finally {
    [void]$continueEvent.Set()
    $readyEvent.Dispose()
    $continueEvent.Dispose()
}

if ($null -ne $proc) {
    $exited = $proc.WaitForExit($TimeoutSeconds * 1000)
    $uiaReport["natural_exit"] = $exited
    if ($exited) {
        $uiaReport["exit_code"] = $proc.ExitCode
    } else {
        $uiaReport["exit_code"] = $null
        try { $proc.Kill() } catch {}
    }
}

# Locate in-process result JSON and owned BMPs inside runTemp\cloudsync-smoke-*
$resultFile = Get-ChildItem -LiteralPath $runTemp -Recurse -Filter "wps-attention-result.json" -ErrorAction SilentlyContinue | Select-Object -First 1
if ($null -ne $resultFile) {
    $destResult = Join-Path $resolvedEvidence "wps-attention-result.json"
    Copy-Item -LiteralPath $resultFile.FullName -Destination $destResult -Force
    $uiaReport["in_process_result_json"] = $destResult
    $uiaReport["in_process_result"] = Get-Content -LiteralPath $destResult -Raw -Encoding UTF8 | ConvertFrom-Json

    foreach ($bmpName in @("wps-attention-reconcile-zh.bmp", "wps-attention-sign-in-zh.bmp")) {
        $srcBmp = Join-Path $resultFile.DirectoryName $bmpName
        if (Test-Path -LiteralPath $srcBmp) {
            $dstPng = Join-Path $resolvedEvidence ([IO.Path]::ChangeExtension($bmpName, ".png"))
            $img = [System.Drawing.Image]::FromFile($srcBmp)
            try { $img.Save($dstPng, [System.Drawing.Imaging.ImageFormat]::Png) }
            finally { $img.Dispose() }
            $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $dstPng).Hash
            $len = (Get-Item -LiteralPath $dstPng).Length
            $uiaReport["in_process_" + ([IO.Path]::GetFileNameWithoutExtension($bmpName))] = [ordered]@{
                path = $dstPng
                bytes = $len
                sha256 = $hash
            }
        }
    }
}

$reportPath = Join-Path $resolvedEvidence "wps-attention-uia-report.json"
($uiaReport | ConvertTo-Json -Depth 12) | Set-Content -LiteralPath $reportPath -Encoding UTF8
Write-Output ("REPORT_PATH=" + $reportPath)
Write-Output ("UIA_VERIFIED=" + $uiaReport["uia_verified"])
Write-Output ("NATURAL_EXIT=" + $uiaReport["natural_exit"])
Write-Output ("EXIT_CODE=" + $uiaReport["exit_code"])

if (-not $uiaReport["uia_verified"] -or -not $uiaReport["natural_exit"] -or $uiaReport["exit_code"] -ne 0 -or
    $null -eq $resultFile -or (-not $uiaReport["in_process_result"].passed)) {
    Write-Error ("WPS attention UI smoke failed: " + ($uiaReport["error"] | Out-String))
    exit 1
}
exit 0
