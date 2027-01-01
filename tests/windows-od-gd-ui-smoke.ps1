# Independent Windows WinUI 3 UI Automation & Screenshot Verification Harness
# for OneDrive (Mode 6) & Google Drive (Mode 5) Desktop Integration.
#
# Compatible with Windows PowerShell 5.1 and PowerShell 7+.
#
# Phases:
#   Phase 1 - Built-in `CloudSyncDesktop.exe --smoke-test` in en-US and zh-CN
#             (validates Google Drive mode 5 & OneDrive mode 6 visibility,
#             interval controls, storageTestNote, and WinUI 3 ListView checks).
#   Phase 2 - Isolated OneDrive profile (Mode = "6", external State, external
#             onedrive.json): UIA verification of Settings window, visible
#             OneDriveInterval, collapsed GoogleDriveInterval, Dual Capacity
#             sidebar (honest Remote + Local slots, no raw placeholder leak,
#             no crash offline), plus real PNG screenshots.
#   Phase 3 - Isolated Google Drive profile (Mode = "5", external State,
#             external drive.json): UIA verification of visible
#             GoogleDriveInterval, collapsed OneDriveInterval, Dual Capacity
#             sidebar slots, plus real PNG screenshots.
#   Phase 4 - Workspace Chooser (`--workspace-chooser`): verifies both the
#             OneDrive and Google Drive temp workspaces appear cleanly as
#             WinUI 3 Fluent ListView cards, plus real PNG screenshot.
#   Phase 5 - Guaranteed cleanup in `finally`: terminates all spawned test
#             processes, removes temporary HKCU profiles and temp directories,
#             and asserts 0 residual processes/profiles/directories.
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$DesktopExe,

    [string]$AgentExe = '',

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$EvidenceDir,

    [ValidateSet('en-US', 'zh-CN')]
    [string[]]$Languages = @('en-US', 'zh-CN'),

    [ValidateRange(10, 600)]
    [int]$SmokeTimeoutSeconds = 90,

    [ValidateRange(5, 180)]
    [int]$UiTimeoutSeconds = 30
)

. (Join-Path $PSScriptRoot '../windows/installer/InstallerBlake3.ps1')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# 0. Strict parameter & binary validation (before touching HKCU or spawning)
# ---------------------------------------------------------------------------
if (-not (Test-Path -LiteralPath $DesktopExe -PathType Leaf)) {
    throw "Desktop executable not found: $DesktopExe"
}
$desktopItem = Get-Item -LiteralPath $DesktopExe -Force
if ($desktopItem.PSIsContainer -or ($desktopItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw "DesktopExe must be an ordinary executable file (not a directory or reparse point): $DesktopExe"
}
if ($desktopItem.Name -ine 'CloudSyncDesktop.exe') {
    throw "DesktopExe must point to CloudSyncDesktop.exe (got '$($desktopItem.Name)'): $DesktopExe"
}
$resolvedDesktopExe = $desktopItem.FullName

if ([string]::IsNullOrWhiteSpace($AgentExe)) {
    $AgentExe = Join-Path $desktopItem.DirectoryName 'cloudsync.exe'
}
if (-not (Test-Path -LiteralPath $AgentExe -PathType Leaf)) {
    throw "Agent executable not found: $AgentExe"
}
$agentItem = Get-Item -LiteralPath $AgentExe -Force
if ($agentItem.PSIsContainer -or ($agentItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw "AgentExe must be an ordinary executable file (not a directory or reparse point): $AgentExe"
}
$resolvedAgentExe = $agentItem.FullName

# Deduplicate languages while preserving caller order.
$orderedLanguages = New-Object 'System.Collections.Generic.List[string]'
foreach ($lang in $Languages) {
    if (-not $orderedLanguages.Contains($lang)) {
        $orderedLanguages.Add($lang)
    }
}
if ($orderedLanguages.Count -eq 0) {
    throw "At least one language ('en-US' or 'zh-CN') must be provided."
}
$uiLanguage = $orderedLanguages[0]

New-Item -ItemType Directory -Force -Path $EvidenceDir | Out-Null
$evidenceItem = Get-Item -LiteralPath $EvidenceDir -Force
if (-not $evidenceItem.PSIsContainer -or ($evidenceItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw "EvidenceDir must be an ordinary directory: $EvidenceDir"
}
$resolvedEvidence = $evidenceItem.FullName

# ---------------------------------------------------------------------------
# 1. Load UIA + System.Drawing + Win32 helper (PS 5.1 & PS 7 compatible)
# ---------------------------------------------------------------------------
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing

if (-not ('OdGdUiSmokeWin32' -as [type])) {
    $win32Code = @"
using System;
using System.Runtime.InteropServices;

public static class OdGdUiSmokeWin32 {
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
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern bool PostMessageW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);
    [DllImport("dwmapi.dll")] public static extern int DwmFlush();

    public static readonly IntPtr HWND_TOPMOST = new IntPtr(-1);
    public static readonly IntPtr HWND_NOTOPMOST = new IntPtr(-2);
    public const uint SWP_NOMOVE = 0x0002;
    public const uint SWP_NOSIZE = 0x0001;
    public const uint SWP_SHOWWINDOW = 0x0040;
    public const uint PW_RENDERFULLCONTENT = 0x00000002;
    public const uint WM_CLOSE = 0x0010;

    public static bool SendClose(IntPtr hWnd) {
        if (hWnd == IntPtr.Zero || !IsWindow(hWnd)) return false;
        return PostMessageW(hWnd, WM_CLOSE, IntPtr.Zero, IntPtr.Zero);
    }
}
"@
    Add-Type -TypeDefinition $win32Code
}

# ---------------------------------------------------------------------------
# 2. Localized string constants (pure ASCII escapes for PS 5.1 / PS 7 parity)
# ---------------------------------------------------------------------------
$STR_ZH_WORKSPACES    = [regex]::Unescape('\u5de5\u4f5c\u533a')                       # zh-CN: Workspaces
$STR_ZH_SYNC          = [regex]::Unescape('\u540c\u6b65\u4e0e\u5907\u4efd')           # zh-CN: Sync and backup
$STR_ZH_SETTINGS      = [regex]::Unescape('\u8bbe\u7f6e')                             # zh-CN: Settings
$STR_ZH_CHOOSER_TITLE = [regex]::Unescape('CloudSync \u5de5\u4f5c\u533a')             # zh-CN: CloudSync workspaces
$STR_ZH_CHECKING      = [regex]::Unescape('\u6b63\u5728\u67e5\u8be2')                 # zh-CN: Checking...
$STR_ZH_BG_ADVANCED   = [regex]::Unescape('\u540e\u53f0\u4e0e\u9ad8\u7ea7\u8bbe\u7f6e') # zh-CN: Background and advanced settings

# ---------------------------------------------------------------------------
# 3. Helpers: JSON writing, sanitized process launch, UIA queries & screenshots
# ---------------------------------------------------------------------------
function Write-Utf8NoBom {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Content
    )
    $parent = Split-Path -Parent $Path
    if (-not [string]::IsNullOrWhiteSpace($parent) -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

function Get-Blake3Hex {
    param([Parameter(Mandatory = $true)][string]$Path)
    return (Get-InstallerBlake3 -Path $Path)
}

function Get-OrdinaryTempBase {
    $candidates = @([IO.Path]::GetTempPath(), [Environment]::GetFolderPath('LocalApplicationData'))
    foreach ($candidate in $candidates) {
        if ([string]::IsNullOrWhiteSpace($candidate)) { continue }
        $trimmed = $candidate.TrimEnd('\')
        if (-not (Test-Path -LiteralPath $trimmed -PathType Container)) { continue }
        $item = Get-Item -LiteralPath $trimmed -Force -ErrorAction SilentlyContinue
        if ($null -eq $item -or -not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
        try {
            $drive = New-Object IO.DriveInfo($item.FullName)
            if ($drive.DriveType -eq [IO.DriveType]::Fixed) {
                return $item.FullName
            }
        } catch {}
    }
    throw "Unable to locate an ordinary fixed-drive temporary directory."
}

$script:SpawnedProcesses = New-Object 'System.Collections.Generic.List[System.Diagnostics.Process]'
$script:SpawnedPids = New-Object 'System.Collections.Generic.List[int]'

function Start-SanitizedDesktop {
    param(
        [Parameter(Mandatory = $true)][string]$Arguments,
        [hashtable]$ExtraEnv = @{},
        [string]$WorkingDirectory = ''
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $resolvedDesktopExe
    $psi.Arguments = $Arguments
    $psi.WorkingDirectory = if ([string]::IsNullOrWhiteSpace($WorkingDirectory)) { Split-Path -Parent $resolvedDesktopExe } else { $WorkingDirectory }
    $psi.UseShellExecute = $false

    # Strip ambient CloudSync / Restic variables so host state never leaks into tests.
    $existingKeys = @()
    foreach ($k in $psi.EnvironmentVariables.Keys) {
        $existingKeys += [string]$k
    }
    foreach ($k in $existingKeys) {
        if ($k -match '^(CLOUDSYNC_|CS_|RESTIC_)') {
            $psi.EnvironmentVariables.Remove($k)
        }
    }

    $psi.EnvironmentVariables['CLOUDSYNC_USN_ACCESS'] = 'off'
    foreach ($k in $ExtraEnv.Keys) {
        $psi.EnvironmentVariables[[string]$k] = [string]$ExtraEnv[$k]
    }

    $proc = [System.Diagnostics.Process]::Start($psi)
    if ($null -eq $proc) {
        throw "Failed to start $resolvedDesktopExe $Arguments"
    }
    $script:SpawnedProcesses.Add($proc)
    $script:SpawnedPids.Add($proc.Id)
    return $proc
}

function Get-ChildProcessIds {
    param([int]$ParentPid)
    $ids = @()
    try {
        $children = Get-CimInstance -ClassName Win32_Process -Filter "ParentProcessId = $ParentPid" -ErrorAction SilentlyContinue
        foreach ($c in $children) {
            $ids += [int]$c.ProcessId
        }
    } catch {
        try {
            $children = Get-WmiObject -Class Win32_Process -Filter "ParentProcessId = $ParentPid" -ErrorAction SilentlyContinue
            foreach ($c in $children) {
                $ids += [int]$c.ProcessId
            }
        } catch {}
    }
    return $ids
}

function Stop-OwnedDesktopProcess {
    param(
        [System.Diagnostics.Process]$Process,
        [IntPtr]$WindowHandle = [IntPtr]::Zero,
        [int]$GracefulMs = 4000
    )
    if ($null -eq $Process) { return }
    try {
        if (-not $Process.HasExited -and $WindowHandle -ne [IntPtr]::Zero) {
            [void][OdGdUiSmokeWin32]::SendClose($WindowHandle)
            [void]$Process.WaitForExit($GracefulMs)
        }
    } catch {}

    try {
        $childPids = Get-ChildProcessIds -ParentPid $Process.Id
        foreach ($cid in $childPids) {
            try { Stop-Process -Id $cid -Force -ErrorAction SilentlyContinue } catch {}
        }
    } catch {}

    try {
        if (-not $Process.HasExited) {
            $Process.Kill()
            [void]$Process.WaitForExit(5000)
        }
    } catch {}
}

function Wait-OwnedTopLevelWindow {
    param(
        [Parameter(Mandatory = $true)][System.Diagnostics.Process]$Process,
        [string[]]$PreferredTitleSubstrings = @(),
        [int]$TimeoutSeconds = 30
    )
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    $pidCond = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::ProcessIdProperty,
        [int]$Process.Id
    )

    while ([DateTime]::UtcNow -lt $deadline) {
        if ($Process.HasExited) {
            throw "CloudSyncDesktop.exe (PID $($Process.Id)) exited unexpectedly before window appeared (exitCode=$($Process.ExitCode))."
        }
        $candidates = [System.Windows.Automation.AutomationElement]::RootElement.FindAll(
            [System.Windows.Automation.TreeScope]::Children,
            $pidCond
        )
        $visibleMatches = @()
        for ($i = 0; $i -lt $candidates.Count; $i++) {
            $el = $candidates[$i]
            try {
                $hwndInt = [int]$el.Current.NativeWindowHandle
                if ($hwndInt -eq 0) { continue }
                $hwnd = [IntPtr]$hwndInt
                if (-not [OdGdUiSmokeWin32]::IsWindow($hwnd)) { continue }
                if (-not [OdGdUiSmokeWin32]::IsWindowVisible($hwnd)) { continue }
                if ([OdGdUiSmokeWin32]::IsIconic($hwnd)) { continue }

                [uint32]$ownerPid = 0
                [void][OdGdUiSmokeWin32]::GetWindowThreadProcessId($hwnd, [ref]$ownerPid)
                if ([int]$ownerPid -ne $Process.Id) { continue }

                $rect = New-Object OdGdUiSmokeWin32+RECT
                if (-not [OdGdUiSmokeWin32]::GetWindowRect($hwnd, [ref]$rect)) { continue }
                $w = $rect.Right - $rect.Left
                $h = $rect.Bottom - $rect.Top
                if ($w -lt 400 -or $h -lt 300) { continue }

                $title = [string]$el.Current.Name
                $preferred = $false
                foreach ($hint in $PreferredTitleSubstrings) {
                    if (-not [string]::IsNullOrEmpty($hint) -and $title.IndexOf($hint, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                        $preferred = $true
                        break
                    }
                }
                $visibleMatches += [pscustomobject]@{
                    Element   = $el
                    Hwnd      = $hwnd
                    Title     = $title
                    Width     = $w
                    Height    = $h
                    Preferred = $preferred
                }
            } catch {}
        }

        if ($visibleMatches.Count -gt 0) {
            $chosen = $visibleMatches | Where-Object { $_.Preferred } | Select-Object -First 1
            if ($null -eq $chosen) {
                $chosen = $visibleMatches | Select-Object -First 1
            }
            # Bring window cleanly to front and let DWM settle.
            [void][OdGdUiSmokeWin32]::SetWindowPos(
                $chosen.Hwnd,
                [OdGdUiSmokeWin32]::HWND_TOPMOST,
                0, 0, 0, 0,
                [OdGdUiSmokeWin32]::SWP_NOMOVE -bor [OdGdUiSmokeWin32]::SWP_NOSIZE -bor [OdGdUiSmokeWin32]::SWP_SHOWWINDOW
            )
            [void][OdGdUiSmokeWin32]::BringWindowToTop($chosen.Hwnd)
            [void][OdGdUiSmokeWin32]::SetForegroundWindow($chosen.Hwnd)
            [void][OdGdUiSmokeWin32]::DwmFlush()
            Start-Sleep -Milliseconds 350
            return $chosen
        }
        Start-Sleep -Milliseconds 200
    }
    throw "Timed out after ${TimeoutSeconds}s waiting for visible top-level WinUI 3 window for PID $($Process.Id)."
}

function Find-UiaByAutomationId {
    param(
        [Parameter(Mandatory = $true)][System.Windows.Automation.AutomationElement]$Root,
        [Parameter(Mandatory = $true)][string]$AutomationId
    )
    $cond = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::AutomationIdProperty,
        $AutomationId
    )
    $found = $Root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $cond)
    $arr = New-Object System.Collections.Generic.List[System.Windows.Automation.AutomationElement]
    if ($null -ne $found) {
        for ($i = 0; $i -lt $found.Count; $i++) {
            $arr.Add($found[$i])
        }
    }
    return ,($arr.ToArray())
}

function Wait-UniqueUiaByAutomationId {
    param(
        [Parameter(Mandatory = $true)][System.Windows.Automation.AutomationElement]$Root,
        [Parameter(Mandatory = $true)][System.Diagnostics.Process]$Process,
        [Parameter(Mandatory = $true)][string]$AutomationId,
        [int]$TimeoutSeconds = 12
    )
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    while ([DateTime]::UtcNow -lt $deadline) {
        if ($Process.HasExited) {
            throw "Desktop process exited unexpectedly while waiting for AutomationId '$AutomationId' (exitCode=$($Process.ExitCode))."
        }
        $matches = Find-UiaByAutomationId -Root $Root -AutomationId $AutomationId
        if ($matches.Count -eq 1) {
            return $matches[0]
        }
        Start-Sleep -Milliseconds 150
    }
    $final = Find-UiaByAutomationId -Root $Root -AutomationId $AutomationId
    throw "Expected unique AutomationId '$AutomationId', found $($final.Count) after ${TimeoutSeconds}s."
}

function Invoke-ScrollIntoViewIfSupported {
    param([Parameter(Mandatory = $true)][System.Windows.Automation.AutomationElement]$Element)
    try {
        $pat = $null
        if ($Element.TryGetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern, [ref]$pat)) {
            $pat.ScrollIntoView()
            Start-Sleep -Milliseconds 180
        }
    } catch {}
}

function Get-UiaElementText {
    param([Parameter(Mandatory = $true)][System.Windows.Automation.AutomationElement]$Element)
    $name = ''
    try { $name = [string]$Element.Current.Name } catch {}
    $val = ''
    try {
        $vp = $null
        if ($Element.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$vp)) {
            $val = [string]$vp.Current.Value
        }
    } catch {}
    if (-not [string]::IsNullOrWhiteSpace($val)) { return $val }
    return $name
}

function Get-UiaElementInfo {
    param(
        [Parameter(Mandatory = $true)][System.Windows.Automation.AutomationElement]$Element,
        [string]$AutomationId = ''
    )
    $r = $Element.Current.BoundingRectangle
    $boundsValid = (-not [double]::IsInfinity($r.Width)) -and (-not [double]::IsNaN($r.Width)) -and
                   (-not [double]::IsInfinity($r.Height)) -and (-not [double]::IsNaN($r.Height)) -and
                   ($r.Width -gt 0) -and ($r.Height -gt 0)
    $val = $null
    try {
        $vp = $null
        if ($Element.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$vp)) {
            $val = [string]$vp.Current.Value
        }
    } catch {}
    return [ordered]@{
        automation_id = if ([string]::IsNullOrEmpty($AutomationId)) { [string]$Element.Current.AutomationId } else { $AutomationId }
        control_type  = [string]$Element.Current.ControlType.ProgrammaticName
        name          = [string]$Element.Current.Name
        value         = $val
        is_enabled    = [bool]$Element.Current.IsEnabled
        is_offscreen  = [bool]$Element.Current.IsOffscreen
        process_id    = [int]$Element.Current.ProcessId
        bounds_valid  = $boundsValid
        bounds        = if ($boundsValid) {
            [ordered]@{
                left   = [math]::Round($r.Left, 2)
                top    = [math]::Round($r.Top, 2)
                width  = [math]::Round($r.Width, 2)
                height = [math]::Round($r.Height, 2)
            }
        } else { $null }
    }
}

function Assert-UiaControlVisible {
    param(
        [Parameter(Mandatory = $true)][System.Windows.Automation.AutomationElement]$Root,
        [Parameter(Mandatory = $true)][System.Diagnostics.Process]$Process,
        [Parameter(Mandatory = $true)][string]$AutomationId,
        [switch]$RequireEnabled,
        [int]$TimeoutSeconds = 12
    )
    $el = Wait-UniqueUiaByAutomationId -Root $Root -Process $Process -AutomationId $AutomationId -TimeoutSeconds $TimeoutSeconds
    if ([int]$el.Current.ProcessId -ne $Process.Id) {
        throw "Control '$AutomationId' belongs to unexpected PID $($el.Current.ProcessId) (expected $($Process.Id))."
    }
    Invoke-ScrollIntoViewIfSupported -Element $el
    [void][OdGdUiSmokeWin32]::DwmFlush()
    $info = Get-UiaElementInfo -Element $el -AutomationId $AutomationId
    if (-not $info.bounds_valid) {
        throw "Control '$AutomationId' has invalid or zero-area BoundingRectangle."
    }
    if ($info.is_offscreen) {
        # Try scrolling parent scroll container once more if still offscreen.
        Invoke-ScrollIntoViewIfSupported -Element $el
        Start-Sleep -Milliseconds 200
        $info = Get-UiaElementInfo -Element $el -AutomationId $AutomationId
        if ($info.is_offscreen) {
            throw "Control '$AutomationId' reports IsOffscreen=true after ScrollIntoView."
        }
    }
    if ($RequireEnabled -and (-not $info.is_enabled)) {
        throw "Control '$AutomationId' is not enabled."
    }
    return $info
}

function Assert-UiaControlCollapsed {
    param(
        [Parameter(Mandatory = $true)][System.Windows.Automation.AutomationElement]$Root,
        [Parameter(Mandatory = $true)][string]$AutomationId
    )
    $matches = Find-UiaByAutomationId -Root $Root -AutomationId $AutomationId
    if ($matches.Count -eq 0) {
        return [ordered]@{
            automation_id = $AutomationId
            collapsed     = $true
            reason        = 'absent-from-uia-control-view'
            match_count   = 0
        }
    }
    for ($i = 0; $i -lt $matches.Count; $i++) {
        $el = $matches[$i]
        try {
            $r = $el.Current.BoundingRectangle
            $hasPositiveArea = (-not [double]::IsInfinity($r.Width)) -and (-not [double]::IsNaN($r.Width)) -and
                               (-not [double]::IsInfinity($r.Height)) -and (-not [double]::IsNaN($r.Height)) -and
                               ($r.Width -gt 0) -and ($r.Height -gt 0)
            if ($hasPositiveArea -and (-not $el.Current.IsOffscreen)) {
                throw "Control '$AutomationId' expected collapsed, but found visible with bounds $($r.Width)x$($r.Height)."
            }
        } catch [System.Windows.Automation.ElementNotAvailableException] {
            continue
        }
    }
    return [ordered]@{
        automation_id = $AutomationId
        collapsed     = $true
        reason        = 'zero-area-or-offscreen'
        match_count   = $matches.Count
    }
}

function Assert-NoRawPlaceholderLeak {
    param(
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $true)][string]$Text
    )
    if ([string]::IsNullOrWhiteSpace($Text)) {
        throw "Dual Capacity text '$Label' is empty or whitespace."
    }
    $forbiddenPatterns = @(
        '\{\d+\}',
        '\$\{[^}]+\}',
        '%\d*\.?\d*[sdifu]',
        '(?i)\b(TODO|FIXME|PLACEHOLDER|TBD|NaN|undefined)\b',
        '(?i)^quota-(command|network|timeout|invalid|config-invalid|credential|service|unsupported)$'
    )
    foreach ($pattern in $forbiddenPatterns) {
        if ($Text -match $pattern) {
            throw "Raw placeholder or internal code leaked in '$Label': '$Text' (matched '$pattern')."
        }
    }
}

function Select-SettingsNavItem {
    param(
        [Parameter(Mandatory = $true)][System.Windows.Automation.AutomationElement]$Window,
        [Parameter(Mandatory = $true)][System.Diagnostics.Process]$Process,
        [Parameter(Mandatory = $true)][string[]]$CandidateNames
    )
    $listItemCond = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
        [System.Windows.Automation.ControlType]::ListItem
    )
    $items = $Window.FindAll([System.Windows.Automation.TreeScope]::Descendants, $listItemCond)
    for ($i = 0; $i -lt $items.Count; $i++) {
        $item = $items[$i]
        $itemName = ''
        try { $itemName = [string]$item.Current.Name } catch {}
        foreach ($cand in $CandidateNames) {
            if ($itemName -ieq $cand -or $itemName.IndexOf($cand, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                $selPat = $null
                if ($item.TryGetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern, [ref]$selPat)) {
                    $selPat.Select()
                    Start-Sleep -Milliseconds 350
                    return $true
                }
                $invPat = $null
                if ($item.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$invPat)) {
                    $invPat.Invoke()
                    Start-Sleep -Milliseconds 350
                    return $true
                }
            }
        }
    }
    return $false
}

function Expand-UiaExpanderById {
    param(
        [Parameter(Mandatory = $true)][System.Windows.Automation.AutomationElement]$Window,
        [Parameter(Mandatory = $true)][System.Diagnostics.Process]$Process,
        [Parameter(Mandatory = $true)][string]$AutomationId,
        [int]$TimeoutSeconds = 10
    )
    $exp = Wait-UniqueUiaByAutomationId -Root $Window -Process $Process -AutomationId $AutomationId -TimeoutSeconds $TimeoutSeconds
    Invoke-ScrollIntoViewIfSupported -Element $exp

    $ecPat = $null
    if ($exp.TryGetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern, [ref]$ecPat)) {
        if ($ecPat.Current.ExpandCollapseState -ne [System.Windows.Automation.ExpandCollapseState]::Expanded) {
            $ecPat.Expand()
            Start-Sleep -Milliseconds 350
        }
        return $true
    }

    # Fallback: expand via inner ToggleButton / Button inside Expander header.
    $btnCond = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
        [System.Windows.Automation.ControlType]::Button
    )
    $btns = $exp.FindAll([System.Windows.Automation.TreeScope]::Descendants, $btnCond)
    for ($i = 0; $i -lt $btns.Count; $i++) {
        $b = $btns[$i]
        $bEc = $null
        if ($b.TryGetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern, [ref]$bEc)) {
            if ($bEc.Current.ExpandCollapseState -ne [System.Windows.Automation.ExpandCollapseState]::Expanded) {
                $bEc.Expand()
                Start-Sleep -Milliseconds 350
            }
            return $true
        }
        $bTog = $null
        if ($b.TryGetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern, [ref]$bTog)) {
            if ($bTog.Current.ToggleState -ne [System.Windows.Automation.ToggleState]::On) {
                $bTog.Toggle()
                Start-Sleep -Milliseconds 350
            }
            return $true
        }
        $bInv = $null
        if ($b.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$bInv)) {
            $bInv.Invoke()
            Start-Sleep -Milliseconds 350
            return $true
        }
    }
    throw "Could not expand Expander '$AutomationId' via ExpandCollapse, Toggle, or Invoke pattern."
}

function Expand-UiaExpanderByHeaderName {
    param(
        [Parameter(Mandatory = $true)][System.Windows.Automation.AutomationElement]$Window,
        [Parameter(Mandatory = $true)][string[]]$HeaderHints
    )
    $all = $Window.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
    for ($i = 0; $i -lt $all.Count; $i++) {
        $el = $all[$i]
        $n = ''
        try { $n = [string]$el.Current.Name } catch {}
        if ([string]::IsNullOrWhiteSpace($n)) { continue }
        $matched = $false
        foreach ($h in $HeaderHints) {
            if ($n.IndexOf($h, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $matched = $true; break }
        }
        if (-not $matched) { continue }

        $ec = $null
        if ($el.TryGetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern, [ref]$ec)) {
            if ($ec.Current.ExpandCollapseState -ne [System.Windows.Automation.ExpandCollapseState]::Expanded) {
                $ec.Expand()
                Start-Sleep -Milliseconds 350
            }
            return $true
        }
        $tog = $null
        if ($el.TryGetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern, [ref]$tog)) {
            if ($tog.Current.ToggleState -ne [System.Windows.Automation.ToggleState]::On) {
                $tog.Toggle()
                Start-Sleep -Milliseconds 350
            }
            return $true
        }
    }
    return $false
}

function Capture-WindowEvidence {
    param(
        [Parameter(Mandatory = $true)][IntPtr]$Hwnd,
        [Parameter(Mandatory = $true)][string]$FileName
    )
    $outPath = Join-Path $resolvedEvidence $FileName
    [void][OdGdUiSmokeWin32]::SetForegroundWindow($Hwnd)
    [void][OdGdUiSmokeWin32]::DwmFlush()
    Start-Sleep -Milliseconds 200

    $rect = New-Object OdGdUiSmokeWin32+RECT
    if (-not [OdGdUiSmokeWin32]::GetWindowRect($Hwnd, [ref]$rect)) {
        throw "GetWindowRect failed while capturing '$FileName'."
    }
    [int]$w = $rect.Right - $rect.Left
    [int]$h = $rect.Bottom - $rect.Top
    if ($w -lt 200 -or $h -lt 150) {
        throw "Invalid window bounds (${w}x${h}) while capturing '$FileName'."
    }

    [void][OdGdUiSmokeWin32]::DwmFlush()
    $bmp = New-Object System.Drawing.Bitmap($w, $h, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $distinct = 0
    try {
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        try {
            $hdc = $g.GetHdc()
            $ok = $false
            try {
                $ok = [OdGdUiSmokeWin32]::PrintWindow($Hwnd, $hdc, [OdGdUiSmokeWin32]::PW_RENDERFULLCONTENT)
            } finally {
                $g.ReleaseHdc($hdc)
            }
            if (-not $ok) {
                throw "PrintWindow(PW_RENDERFULLCONTENT) failed while capturing '$FileName'."
            }
        } finally {
            $g.Dispose()
        }

        $colors = New-Object 'System.Collections.Generic.HashSet[int]'
        $stepX = [Math]::Max(1, [int][Math]::Floor($w / 28))
        $stepY = [Math]::Max(1, [int][Math]::Floor($h / 28))
        for ($y = 0; $y -lt $h -and $colors.Count -lt 64; $y += $stepY) {
            for ($x = 0; $x -lt $w -and $colors.Count -lt 64; $x += $stepX) {
                [void]$colors.Add($bmp.GetPixel($x, $y).ToArgb() -band 0x00FFFFFF)
            }
        }
        $distinct = $colors.Count
        $bmp.Save($outPath, [System.Drawing.Imaging.ImageFormat]::Png)
    } finally {
        $bmp.Dispose()
    }

    if ($distinct -lt 16) {
        throw "Captured screenshot '$FileName' appears blank/unrendered (distinct_colors=$distinct)."
    }
    $bytes = (Get-Item -LiteralPath $outPath).Length
    if ($bytes -le 0) {
        throw "Captured screenshot '$FileName' is 0 bytes."
    }
    return [ordered]@{
        path            = $outPath
        bytes           = $bytes
        blake3          = (Get-Blake3Hex -Path $outPath)
        width           = $w
        height          = $h
        distinct_colors = $distinct
    }
}

function Verify-DualCapacitySidebar {
    param(
        [Parameter(Mandatory = $true)][System.Windows.Automation.AutomationElement]$Window,
        [Parameter(Mandatory = $true)][IntPtr]$Hwnd,
        [Parameter(Mandatory = $true)][System.Diagnostics.Process]$Process,
        [Parameter(Mandatory = $true)][string]$ScreenshotFileName
    )
    $requiredIds = @(
        'SettingsStorageSummary',
        'CapacityRefreshButton',
        'DualCapacityRemoteTitle',
        'DualCapacityRemoteSummary',
        'DualCapacityLocalTitle',
        'DualCapacityLocalSummary',
        'SettingsStorageDetails'
    )

    # Wait briefly for Local disk slot to settle out of initial "Checking..." state.
    $settleDeadline = [DateTime]::UtcNow.AddSeconds(8)
    while ([DateTime]::UtcNow -lt $settleDeadline) {
        if ($Process.HasExited) {
            throw "Desktop crashed while loading Dual Capacity sidebar (exitCode=$($Process.ExitCode))."
        }
        $localSumMatches = Find-UiaByAutomationId -Root $Window -AutomationId 'DualCapacityLocalSummary'
        if ($localSumMatches.Count -eq 1) {
            $localText = Get-UiaElementText -Element $localSumMatches[0]
            if (-not [string]::IsNullOrWhiteSpace($localText) -and
                ($localText.IndexOf('Checking', [StringComparison]::OrdinalIgnoreCase) -lt 0) -and
                ($localText.IndexOf($STR_ZH_CHECKING, [StringComparison]::Ordinal) -lt 0)) {
                break
            }
        }
        Start-Sleep -Milliseconds 250
    }

    $controls = [ordered]@{}
    foreach ($id in $requiredIds) {
        $el = Wait-UniqueUiaByAutomationId -Root $Window -Process $Process -AutomationId $id -TimeoutSeconds 10
        if ([int]$el.Current.ProcessId -ne $Process.Id) {
            throw "Dual Capacity control '$id' PID mismatch ($($el.Current.ProcessId) vs $($Process.Id))."
        }
        Invoke-ScrollIntoViewIfSupported -Element $el
        $info = Get-UiaElementInfo -Element $el -AutomationId $id
        if (-not $info.bounds_valid) {
            throw "Dual Capacity control '$id' has invalid or zero BoundingRectangle."
        }
        $controls[$id] = $info
    }

    # Check optional container card if exposed in UIA ControlView.
    $cardMatches = Find-UiaByAutomationId -Root $Window -AutomationId 'DualCapacityCard'
    if ($cardMatches.Count -eq 1) {
        $controls['DualCapacityCard'] = Get-UiaElementInfo -Element $cardMatches[0] -AutomationId 'DualCapacityCard'
    }

    # Honest Remote + Local copy checks (zero raw placeholders or internal error codes).
    Assert-NoRawPlaceholderLeak -Label 'DualCapacityRemoteTitle'   -Text ([string]$controls['DualCapacityRemoteTitle'].name)
    Assert-NoRawPlaceholderLeak -Label 'DualCapacityRemoteSummary' -Text ([string]$controls['DualCapacityRemoteSummary'].name)
    Assert-NoRawPlaceholderLeak -Label 'DualCapacityLocalTitle'    -Text ([string]$controls['DualCapacityLocalTitle'].name)
    Assert-NoRawPlaceholderLeak -Label 'DualCapacityLocalSummary'  -Text ([string]$controls['DualCapacityLocalSummary'].name)

    if ($Process.HasExited) {
        throw "Desktop crashed after inspecting Dual Capacity sidebar (exitCode=$($Process.ExitCode))."
    }

    $shot = Capture-WindowEvidence -Hwnd $Hwnd -FileName $ScreenshotFileName
    return [ordered]@{
        verified   = $true
        controls   = $controls
        screenshot = $shot
    }
}

function Invoke-ProfileSettingsPhase {
    param(
        [Parameter(Mandatory = $true)][string]$PhaseName,
        [Parameter(Mandatory = $true)][string]$ProfileId,
        [Parameter(Mandatory = $true)][string]$ExpectedVisibleIntervalId,
        [Parameter(Mandatory = $true)][string]$ExpectedCollapsedIntervalId,
        [Parameter(Mandatory = $true)][string]$CapacityScreenshotName,
        [Parameter(Mandatory = $true)][string]$SettingsScreenshotName
    )
    $phaseReport = [ordered]@{
        phase                    = $PhaseName
        profile_id               = $ProfileId
        expected_visible_id      = $ExpectedVisibleIntervalId
        expected_collapsed_id    = $ExpectedCollapsedIntervalId
        passed                   = $false
        owner_pid                = $null
        window_title             = $null
        dual_capacity            = $null
        visible_interval         = $null
        collapsed_interval       = $null
        storage_mode_control     = $null
        storage_config_control   = $null
        settings_screenshot      = $null
        error                    = $null
    }

    $proc = $null
    $hwnd = [IntPtr]::Zero
    try {
        $proc = Start-SanitizedDesktop -Arguments ("--profile " + $ProfileId) -ExtraEnv @{
            'CLOUDSYNC_UI_LANGUAGE' = $uiLanguage
        }
        $phaseReport['owner_pid'] = $proc.Id

        $winObj = Wait-OwnedTopLevelWindow -Process $proc -PreferredTitleSubstrings @($ProfileId, 'Settings', $STR_ZH_SETTINGS) -TimeoutSeconds $UiTimeoutSeconds
        $win = $winObj.Element
        $hwnd = $winObj.Hwnd
        $phaseReport['window_title'] = $winObj.Title

        # 1. Verify Dual Capacity sidebar (persistent left-bottom card) + capture PNG.
        $phaseReport['dual_capacity'] = Verify-DualCapacitySidebar -Window $win -Hwnd $hwnd -Process $proc -ScreenshotFileName $CapacityScreenshotName

        # 2. Navigate to Workspaces page and expand WorkspaceConnectionDetails.
        $switched = Select-SettingsNavItem -Window $win -Process $proc -CandidateNames @('Workspaces', $STR_ZH_WORKSPACES)
        if (-not $switched) {
            # Fallback: click SyncPageSyncNow ("Open connection settings") button.
            $syncNowMatches = Find-UiaByAutomationId -Root $win -AutomationId 'SyncPageSyncNow'
            if ($syncNowMatches.Count -eq 1) {
                $inv = $null
                if ($syncNowMatches[0].TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$inv)) {
                    $inv.Invoke()
                    Start-Sleep -Milliseconds 400
                    $switched = $true
                }
            }
        }
        if (-not $switched) {
            throw "Could not navigate to the Workspaces settings page."
        }

        [void](Expand-UiaExpanderById -Window $win -Process $proc -AutomationId 'WorkspaceConnectionDetails' -TimeoutSeconds 10)
        Start-Sleep -Milliseconds 300

        # Capture optional StorageMode / StorageConfigPath diagnostics if present.
        $modeMatches = Find-UiaByAutomationId -Root $win -AutomationId 'SettingsStorageMode'
        if ($modeMatches.Count -eq 1) {
            $phaseReport['storage_mode_control'] = Get-UiaElementInfo -Element $modeMatches[0] -AutomationId 'SettingsStorageMode'
        }
        $cfgMatches = Find-UiaByAutomationId -Root $win -AutomationId 'SettingsStorageConfigPath'
        if ($cfgMatches.Count -eq 1) {
            $phaseReport['storage_config_control'] = Get-UiaElementInfo -Element $cfgMatches[0] -AutomationId 'SettingsStorageConfigPath'
        }

        # Check if interval control lives inside WorkspaceConnectionDetails (primary)
        # or on the Sync -> Background and advanced settings expander (fallback).
        $visMatches = Find-UiaByAutomationId -Root $win -AutomationId $ExpectedVisibleIntervalId
        if ($visMatches.Count -eq 0) {
            $syncSwitched = Select-SettingsNavItem -Window $win -Process $proc -CandidateNames @('Sync and backup', $STR_ZH_SYNC)
            if ($syncSwitched) {
                [void](Expand-UiaExpanderByHeaderName -Window $win -HeaderHints @('Background and advanced settings', $STR_ZH_BG_ADVANCED))
                Start-Sleep -Milliseconds 300
            }
        }

        # 3. Strictly assert expected interval is VISIBLE and counterpart interval is COLLAPSED.
        $phaseReport['visible_interval'] = Assert-UiaControlVisible -Root $win -Process $proc -AutomationId $ExpectedVisibleIntervalId -RequireEnabled -TimeoutSeconds 10
        $phaseReport['collapsed_interval'] = Assert-UiaControlCollapsed -Root $win -AutomationId $ExpectedCollapsedIntervalId

        if ($proc.HasExited) {
            throw "Desktop process crashed during $PhaseName verification (exitCode=$($proc.ExitCode))."
        }

        # 4. Capture real PNG screenshot of Settings showing visible provider interval.
        $phaseReport['settings_screenshot'] = Capture-WindowEvidence -Hwnd $hwnd -FileName $SettingsScreenshotName
        $phaseReport['passed'] = $true
    } catch {
        $phaseReport['error'] = $_.Exception.Message
        throw
    } finally {
        Stop-OwnedDesktopProcess -Process $proc -WindowHandle $hwnd
    }

    return $phaseReport
}

# ---------------------------------------------------------------------------
# 4. Provision isolated temp directories, configs & HKCU profiles
# ---------------------------------------------------------------------------
$nonce = [Guid]::NewGuid().ToString('N').Substring(0, 8).ToLowerInvariant()
$odProfileId = "od-ui-smoke-$nonce"
$gdProfileId = "gd-ui-smoke-$nonce"

$profilesBaseRegPath = 'HKCU:\Software\CloudSync\Desktop\Profiles'
$odRegPath = Join-Path $profilesBaseRegPath $odProfileId
$gdRegPath = Join-Path $profilesBaseRegPath $gdProfileId

if ((Test-Path -LiteralPath $odRegPath) -or (Test-Path -LiteralPath $gdRegPath)) {
    throw "Collision detected on isolated HKCU test profile keys ($odProfileId / $gdProfileId)."
}

$tempBase = Get-OrdinaryTempBase
$tempRoot = Join-Path $tempBase ("cs-odgd-ui-smoke-$nonce")
if (Test-Path -LiteralPath $tempRoot) {
    throw "Temp root already exists: $tempRoot"
}

$odSyncDir    = Join-Path $tempRoot 'od-root'
$odStateDir   = Join-Path $tempRoot 'od-state'
$odConfigDir  = Join-Path $tempRoot 'od-config'
$odConfigPath = Join-Path $odConfigDir 'onedrive.json'

$gdSyncDir    = Join-Path $tempRoot 'gd-root'
$gdStateDir   = Join-Path $tempRoot 'gd-state'
$gdConfigDir  = Join-Path $tempRoot 'gd-config'
$gdConfigPath = Join-Path $gdConfigDir 'drive.json'

$smokeDiagRoot = Join-Path $tempRoot 'smoke-diag'

$report = [ordered]@{
    started_utc     = [DateTime]::UtcNow.ToString('o')
    powershell      = $PSVersionTable.PSVersion.ToString()
    desktop_exe     = $resolvedDesktopExe
    desktop_blake3  = (Get-Blake3Hex -Path $resolvedDesktopExe)
    agent_exe       = $resolvedAgentExe
    agent_blake3    = (Get-Blake3Hex -Path $resolvedAgentExe)
    evidence_dir    = $resolvedEvidence
    languages       = @($orderedLanguages.ToArray())
    temp_profiles   = @($odProfileId, $gdProfileId)
    phase1_smoke    = [ordered]@{ passed = $false; runs = @() }
    phase2_onedrive = $null
    phase3_gdrive   = $null
    phase4_chooser  = $null
    phase5_cleanup  = [ordered]@{
        passed             = $false
        residual_processes = -1
        residual_profiles  = -1
        residual_temp_dir  = $true
        error              = $null
    }
    overall_passed  = $false
    error           = $null
}

$mainFailure = $null

try {
    # Create isolated local sync folders, external State dirs, and safe JSON configs.
    foreach ($dir in @($tempRoot, $odSyncDir, $odStateDir, $odConfigDir, $gdSyncDir, $gdStateDir, $gdConfigDir, $smokeDiagRoot)) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
    }

    Write-Utf8NoBom -Path (Join-Path $odSyncDir 'onedrive-smoke-fixture.txt') -Content "CloudSync OneDrive UI smoke fixture ($nonce)`n"
    Write-Utf8NoBom -Path (Join-Path $gdSyncDir 'gdrive-smoke-fixture.txt')   -Content "CloudSync Google Drive UI smoke fixture ($nonce)`n"

    $odConfigJson = [ordered]@{
        backend     = 'onedrive'
        processor_family = 'cloudsync'
        options     = [ordered]@{
            root       = '/CloudSyncSmoke'
            drive_type = 'personal'
            client_id  = '00000000-0000-0000-0000-000000000000'
        }
        credentials = [ordered]@{
            refresh_token = 'CLOUDSYNC_SMOKE_ONEDRIVE_REFRESH_TOKEN'
        }
    } | ConvertTo-Json -Depth 6
    Write-Utf8NoBom -Path $odConfigPath -Content $odConfigJson

    $gdConfigJson = [ordered]@{
        backend     = 'drive'
        processor_family = 'cloudsync'
        options     = [ordered]@{
            root      = '/CloudSyncSmoke'
            client_id = 'smoke-test-client.apps.googleusercontent.com'
        }
        credentials = [ordered]@{
            refresh_token = 'CLOUDSYNC_SMOKE_GDRIVE_REFRESH_TOKEN'
            client_secret = 'CLOUDSYNC_SMOKE_GDRIVE_CLIENT_SECRET'
        }
    } | ConvertTo-Json -Depth 6
    Write-Utf8NoBom -Path $gdConfigPath -Content $gdConfigJson

    # Provision isolated HKCU test profiles (never modifying real user profiles).
    New-Item -Path $odRegPath -Force | Out-Null
    $odSettings = [ordered]@{
        Mode                 = '6'
        Root                 = $odSyncDir
        State                = $odStateDir
        StorageConfig        = $odConfigPath
        OneDriveInterval     = '60'
        SetupWizardCompleted = '1'
        ManualDisconnectV1   = '1'
        Autostart            = '0'
        NotifyError          = '0'
        NotifyComplete       = '0'
        UiLanguage           = $uiLanguage
    }
    foreach ($k in $odSettings.Keys) {
        New-ItemProperty -LiteralPath $odRegPath -Name $k -Value ([string]$odSettings[$k]) -PropertyType String -Force | Out-Null
    }

    New-Item -Path $gdRegPath -Force | Out-Null
    $gdSettings = [ordered]@{
        Mode                 = '5'
        Root                 = $gdSyncDir
        State                = $gdStateDir
        StorageConfig        = $gdConfigPath
        GoogleDriveInterval  = '60'
        SetupWizardCompleted = '1'
        ManualDisconnectV1   = '1'
        Autostart            = '0'
        NotifyError          = '0'
        NotifyComplete       = '0'
        UiLanguage           = $uiLanguage
    }
    foreach ($k in $gdSettings.Keys) {
        New-ItemProperty -LiteralPath $gdRegPath -Name $k -Value ([string]$gdSettings[$k]) -PropertyType String -Force | Out-Null
    }

    # -----------------------------------------------------------------------
    # PHASE 1: Built-in `CloudSyncDesktop.exe --smoke-test` in en-US & zh-CN
    # -----------------------------------------------------------------------
    $phase1Runs = @()
    $allSmokePassed = $true
    foreach ($lang in $orderedLanguages) {
        $langDiagDir = Join-Path $smokeDiagRoot $lang
        New-Item -ItemType Directory -Force -Path $langDiagDir | Out-Null
        $resultPath = Join-Path $langDiagDir 'result.txt'
        $tracePath  = Join-Path $langDiagDir 'trace.txt'

        $runInfo = [ordered]@{
            language       = $lang
            pid            = $null
            exit_code      = $null
            timed_out      = $false
            classification = 'MISSING'
            result_blake3  = $null
            trace_lines    = 0
            passed         = $false
            error          = $null
        }

        $smokeProc = $null
        try {
            $smokeProc = Start-SanitizedDesktop -Arguments '--smoke-test' -ExtraEnv @{
                'TEMP'                     = $langDiagDir
                'TMP'                      = $langDiagDir
                'CLOUDSYNC_UI_LANGUAGE'    = $lang
                'CLOUDSYNC_UI_TEST_RESULT' = $resultPath
                'CLOUDSYNC_UI_TEST_TRACE'  = $tracePath
            }
            $runInfo['pid'] = $smokeProc.Id

            $exited = $smokeProc.WaitForExit($SmokeTimeoutSeconds * 1000)
            if (-not $exited) {
                $runInfo['timed_out'] = $true
                Stop-OwnedDesktopProcess -Process $smokeProc
                throw "Phase 1 (--smoke-test, $lang) timed out after ${SmokeTimeoutSeconds}s."
            }
            $runInfo['exit_code'] = $smokeProc.ExitCode

            if (Test-Path -LiteralPath $tracePath -PathType Leaf) {
                $destTrace = Join-Path $resolvedEvidence ("phase1-smoke-$lang-trace.txt")
                Copy-Item -LiteralPath $tracePath -Destination $destTrace -Force
                $traceLines = @(Get-Content -LiteralPath $tracePath -Encoding UTF8 -ErrorAction SilentlyContinue)
                $runInfo['trace_lines'] = $traceLines.Count
            }

            if (-not (Test-Path -LiteralPath $resultPath -PathType Leaf)) {
                throw "Phase 1 (--smoke-test, $lang) did not write result.txt (exitCode=$($smokeProc.ExitCode))."
            }
            $destResult = Join-Path $resolvedEvidence ("phase1-smoke-$lang-result.txt")
            Copy-Item -LiteralPath $resultPath -Destination $destResult -Force
            $resultText = [IO.File]::ReadAllText($resultPath, [Text.UTF8Encoding]::new($false)).TrimStart([char]0xFEFF).Trim()
            $runInfo['result_blake3'] = Get-Blake3Hex -Path $resultPath
            $runInfo['classification'] = if ($resultText.StartsWith('PASS:', [StringComparison]::Ordinal)) {
                'PASS'
            } elseif ($resultText.StartsWith('FAIL:', [StringComparison]::Ordinal)) {
                'FAIL'
            } else {
                'UNKNOWN'
            }

            if ($smokeProc.ExitCode -ne 0 -or $runInfo['classification'] -ne 'PASS') {
                throw "Phase 1 (--smoke-test, $lang) failed (exitCode=$($smokeProc.ExitCode), classification=$($runInfo['classification']))."
            }
            $runInfo['passed'] = $true
        } catch {
            $allSmokePassed = $false
            $runInfo['error'] = $_.Exception.Message
            $phase1Runs += $runInfo
            $report['phase1_smoke']['runs'] = $phase1Runs
            throw
        }
        $phase1Runs += $runInfo
    }
    $report['phase1_smoke']['runs'] = $phase1Runs
    $report['phase1_smoke']['passed'] = $allSmokePassed

    # -----------------------------------------------------------------------
    # PHASE 2: Isolated OneDrive Profile (Mode = "6") UIA + Screenshots
    # -----------------------------------------------------------------------
    $report['phase2_onedrive'] = Invoke-ProfileSettingsPhase `
        -PhaseName 'phase2_onedrive' `
        -ProfileId $odProfileId `
        -ExpectedVisibleIntervalId 'OneDriveInterval' `
        -ExpectedCollapsedIntervalId 'GoogleDriveInterval' `
        -CapacityScreenshotName 'phase2-onedrive-dual-capacity.png' `
        -SettingsScreenshotName 'phase2-onedrive-settings.png'

    # -----------------------------------------------------------------------
    # PHASE 3: Isolated Google Drive Profile (Mode = "5") UIA + Screenshots
    # -----------------------------------------------------------------------
    $report['phase3_gdrive'] = Invoke-ProfileSettingsPhase `
        -PhaseName 'phase3_gdrive' `
        -ProfileId $gdProfileId `
        -ExpectedVisibleIntervalId 'GoogleDriveInterval' `
        -ExpectedCollapsedIntervalId 'OneDriveInterval' `
        -CapacityScreenshotName 'phase3-gdrive-dual-capacity.png' `
        -SettingsScreenshotName 'phase3-gdrive-settings.png'

    # -----------------------------------------------------------------------
    # PHASE 4: Workspace Chooser Fluent ListView Verification + Screenshot
    # -----------------------------------------------------------------------
    $chooserReport = [ordered]@{
        passed            = $false
        owner_pid         = $null
        window_title      = $null
        list_control      = $null
        found_onedrive    = $false
        found_gdrive      = $false
        onedrive_card     = $null
        gdrive_card       = $null
        visible_items     = @()
        screenshot        = $null
        error             = $null
    }
    $chooserProc = $null
    $chooserHwnd = [IntPtr]::Zero
    try {
        $chooserProc = Start-SanitizedDesktop -Arguments '--workspace-chooser' -ExtraEnv @{
            'CLOUDSYNC_UI_LANGUAGE' = $uiLanguage
        }
        $chooserReport['owner_pid'] = $chooserProc.Id

        $chooserWinObj = Wait-OwnedTopLevelWindow -Process $chooserProc -PreferredTitleSubstrings @('CloudSync workspaces', $STR_ZH_CHOOSER_TITLE, 'CloudSync') -TimeoutSeconds $UiTimeoutSeconds
        $chooserWin = $chooserWinObj.Element
        $chooserHwnd = $chooserWinObj.Hwnd
        $chooserReport['window_title'] = $chooserWinObj.Title

        $listEl = Wait-UniqueUiaByAutomationId -Root $chooserWin -Process $chooserProc -AutomationId 'WorkspaceChooserList' -TimeoutSeconds $UiTimeoutSeconds
        $chooserReport['list_control'] = Get-UiaElementInfo -Element $listEl -AutomationId 'WorkspaceChooserList'

        # Wait for async populate_workspace_chooser to render both temp workspaces.
        $listItemCond = New-Object System.Windows.Automation.PropertyCondition(
            [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
            [System.Windows.Automation.ControlType]::ListItem
        )
        $textCond = New-Object System.Windows.Automation.PropertyCondition(
            [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
            [System.Windows.Automation.ControlType]::Text
        )

        $chooserDeadline = [DateTime]::UtcNow.AddSeconds($UiTimeoutSeconds)
        $odCard = $null
        $gdCard = $null
        $observedSet = New-Object 'System.Collections.Generic.List[string]'
        $scrollStep = 0

        while ([DateTime]::UtcNow -lt $chooserDeadline) {
            if ($chooserProc.HasExited) {
                throw "Workspace Chooser process exited unexpectedly while populating workspaces (exitCode=$($chooserProc.ExitCode))."
            }
            $items = $listEl.FindAll([System.Windows.Automation.TreeScope]::Descendants, $listItemCond)

            for ($i = 0; $i -lt $items.Count; $i++) {
                $it = $items[$i]
                $cardInfo = Get-UiaElementInfo -Element $it
                $haystack = [string]$cardInfo.name
                try {
                    $texts = $it.FindAll([System.Windows.Automation.TreeScope]::Descendants, $textCond)
                    for ($t = 0; $t -lt $texts.Count; $t++) {
                        $haystack += ' ' + [string]$texts[$t].Current.Name
                    }
                } catch {}
                if (-not [string]::IsNullOrWhiteSpace($cardInfo.name) -and (-not $observedSet.Contains($cardInfo.name))) {
                    $observedSet.Add($cardInfo.name)
                }

                if ($haystack.IndexOf($odProfileId, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                    Invoke-ScrollIntoViewIfSupported -Element $it
                    $odCard = Get-UiaElementInfo -Element $it
                }
                if ($haystack.IndexOf($gdProfileId, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                    Invoke-ScrollIntoViewIfSupported -Element $it
                    $gdCard = Get-UiaElementInfo -Element $it
                }
            }

            if ($null -ne $odCard -and $null -ne $gdCard -and $odCard.bounds_valid -and $gdCard.bounds_valid) {
                break
            }

            # WinUI 3 ListView virtualizes items below the fold when many workspaces exist;
            # scroll any vertically scrollable container (ListView or enclosing ScrollViewer) to realize them.
            $scrollStep++
            $pct = [Math]::Min(100.0, ($scrollStep % 6) * 20.0)
            $scrolled = $false
            foreach ($scrollHost in @($listEl, $chooserWin)) {
                $sp = $null
                try {
                    if ($scrollHost.TryGetCurrentPattern([System.Windows.Automation.ScrollPattern]::Pattern, [ref]$sp) -and $sp.Current.VerticallyScrollable) {
                        $sp.SetScrollPercent([System.Windows.Automation.ScrollPattern]::NoScroll, $pct)
                        $scrolled = $true
                        break
                    }
                } catch {}
            }
            if (-not $scrolled) {
                $svCond = New-Object System.Windows.Automation.PropertyCondition(
                    [System.Windows.Automation.AutomationElement]::IsScrollPatternAvailableProperty,
                    $true
                )
                $scrollers = $chooserWin.FindAll([System.Windows.Automation.TreeScope]::Descendants, $svCond)
                for ($s = 0; $s -lt $scrollers.Count; $s++) {
                    $sp = $null
                    try {
                        if ($scrollers[$s].TryGetCurrentPattern([System.Windows.Automation.ScrollPattern]::Pattern, [ref]$sp) -and $sp.Current.VerticallyScrollable) {
                            $sp.SetScrollPercent([System.Windows.Automation.ScrollPattern]::NoScroll, $pct)
                            break
                        }
                    } catch {}
                }
            }
            Start-Sleep -Milliseconds 300
        }
        $observedNames = $observedSet.ToArray()

        $chooserReport['visible_items']  = $observedNames
        $chooserReport['found_onedrive'] = ($null -ne $odCard -and $odCard.bounds_valid)
        $chooserReport['found_gdrive']   = ($null -ne $gdCard -and $gdCard.bounds_valid)
        $chooserReport['onedrive_card']  = $odCard
        $chooserReport['gdrive_card']    = $gdCard

        if (-not $chooserReport['found_onedrive']) {
            throw "Workspace Chooser ListView did not display OneDrive workspace '$odProfileId' (observed: $($observedNames -join ', '))."
        }
        if (-not $chooserReport['found_gdrive']) {
            throw "Workspace Chooser ListView did not display Google Drive workspace '$gdProfileId' (observed: $($observedNames -join ', '))."
        }

        # Verify primary chooser action controls are present.
        foreach ($chooserCtrlId in @('WorkspaceChooserOpen', 'WorkspaceChooserNewName', 'WorkspaceChooserCreate')) {
            [void](Wait-UniqueUiaByAutomationId -Root $chooserWin -Process $chooserProc -AutomationId $chooserCtrlId -TimeoutSeconds 5)
        }

        $chooserReport['screenshot'] = Capture-WindowEvidence -Hwnd $chooserHwnd -FileName 'phase4-workspace-chooser.png'
        $chooserReport['passed'] = $true
    } catch {
        $chooserReport['error'] = $_.Exception.Message
        $report['phase4_chooser'] = $chooserReport
        throw
    } finally {
        Stop-OwnedDesktopProcess -Process $chooserProc -WindowHandle $chooserHwnd
    }
    $report['phase4_chooser'] = $chooserReport
} catch {
    $mainFailure = $_
    $report['error'] = $_.Exception.Message
} finally {
    # -----------------------------------------------------------------------
    # PHASE 5: Guaranteed cleanup & zero-residual verification
    # -----------------------------------------------------------------------
    $cleanupErrors = New-Object 'System.Collections.Generic.List[string]'

    # 5a. Terminate every spawned desktop process (and any spawned child agent).
    foreach ($p in $script:SpawnedProcesses) {
        try {
            Stop-OwnedDesktopProcess -Process $p
        } catch {
            $cleanupErrors.Add("Failed stopping PID $($p.Id): $($_.Exception.Message)")
        }
        try { $p.Dispose() } catch {}
    }

    # 5b. Remove ONLY our temporary HKCU test profiles (never real user profiles).
    foreach ($regPath in @($odRegPath, $gdRegPath)) {
        if (Test-Path -LiteralPath $regPath) {
            try {
                Remove-Item -LiteralPath $regPath -Recurse -Force
            } catch {
                $cleanupErrors.Add("Failed removing HKCU profile '$regPath': $($_.Exception.Message)")
            }
        }
    }

    # 5c. Remove temporary directory with short retry for Windows handle release.
    if (Test-Path -LiteralPath $tempRoot) {
        $removed = $false
        for ($attempt = 0; $attempt -lt 10 -and (-not $removed); $attempt++) {
            try {
                Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction Stop
                $removed = $true
            } catch {
                Start-Sleep -Milliseconds 250
            }
        }
        if (-not $removed -and (Test-Path -LiteralPath $tempRoot)) {
            $cleanupErrors.Add("Failed removing temporary directory '$tempRoot'.")
        }
    }

    # 5d. Explicitly assert 0 residual processes, 0 residual test profiles, 0 temp dir.
    $residualProcs = 0
    foreach ($trackedPid in $script:SpawnedPids) {
        $alive = Get-Process -Id $trackedPid -ErrorAction SilentlyContinue
        if ($null -ne $alive) {
            $residualProcs++
            $cleanupErrors.Add("Residual test process still running: PID $trackedPid ($($alive.ProcessName)).")
        }
    }

    $residualProfiles = 0
    foreach ($regPath in @($odRegPath, $gdRegPath)) {
        if (Test-Path -LiteralPath $regPath) {
            $residualProfiles++
            $cleanupErrors.Add("Residual temp HKCU profile still exists: $regPath")
        }
    }

    $residualTempDir = Test-Path -LiteralPath $tempRoot
    if ($residualTempDir) {
        $cleanupErrors.Add("Residual temp directory still exists: $tempRoot")
    }

    $report['phase5_cleanup'] = [ordered]@{
        passed             = ($residualProcs -eq 0 -and $residualProfiles -eq 0 -and (-not $residualTempDir) -and $cleanupErrors.Count -eq 0)
        residual_processes = $residualProcs
        residual_profiles  = $residualProfiles
        residual_temp_dir  = $residualTempDir
        error              = if ($cleanupErrors.Count -gt 0) { ($cleanupErrors -join '; ') } else { $null }
    }

    $report['finished_utc'] = [DateTime]::UtcNow.ToString('o')
    $report['overall_passed'] = (
        $null -eq $mainFailure -and
        $report['phase1_smoke']['passed'] -and
        $null -ne $report['phase2_onedrive'] -and $report['phase2_onedrive']['passed'] -and
        $null -ne $report['phase3_gdrive']   -and $report['phase3_gdrive']['passed'] -and
        $null -ne $report['phase4_chooser']  -and $report['phase4_chooser']['passed'] -and
        $report['phase5_cleanup']['passed']
    )

    $reportPath = Join-Path $resolvedEvidence 'od-gd-ui-smoke-report.json'
    try {
        Write-Utf8NoBom -Path $reportPath -Content ($report | ConvertTo-Json -Depth 12)
    } catch {
        Write-Warning "Failed writing report JSON to '$reportPath': $($_.Exception.Message)"
    }

    Write-Output ("REPORT_PATH=" + $reportPath)
    Write-Output ("PHASE1_SMOKE=" + $report['phase1_smoke']['passed'])
    Write-Output ("PHASE2_ONEDRIVE=" + $(if ($null -ne $report['phase2_onedrive']) { $report['phase2_onedrive']['passed'] } else { $false }))
    Write-Output ("PHASE3_GDRIVE=" + $(if ($null -ne $report['phase3_gdrive']) { $report['phase3_gdrive']['passed'] } else { $false }))
    Write-Output ("PHASE4_CHOOSER=" + $(if ($null -ne $report['phase4_chooser']) { $report['phase4_chooser']['passed'] } else { $false }))
    Write-Output ("PHASE5_CLEANUP=" + $report['phase5_cleanup']['passed'])
    Write-Output ("OVERALL_PASSED=" + $report['overall_passed'])
}

if (-not $report['overall_passed']) {
    $msg = if ($null -ne $mainFailure) {
        $mainFailure.Exception.Message
    } elseif (-not $report['phase5_cleanup']['passed']) {
        "Phase 5 cleanup assertion failed: $($report['phase5_cleanup']['error'])"
    } else {
        "One or more verification phases failed."
    }
    Write-Error "OneDrive & Google Drive Desktop UI smoke harness failed: $msg"
    exit 1
}

exit 0
