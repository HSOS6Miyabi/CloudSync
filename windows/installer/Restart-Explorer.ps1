[CmdletBinding()]
param()
$ErrorActionPreference = 'SilentlyContinue'

$folders = New-Object 'System.Collections.Generic.List[string]'
$seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)

try {
    $shellApp = New-Object -ComObject Shell.Application
    try {
        $windows = $shellApp.Windows()
        foreach ($win in $windows) {
            if ($folders.Count -ge 32) { break }
            try {
                $fullName = [string]$win.FullName
                if ([string]::IsNullOrWhiteSpace($fullName)) { continue }
                if (-not [IO.Path]::GetFileName($fullName).Equals('explorer.exe', [StringComparison]::OrdinalIgnoreCase)) { continue }
                $folderPath = [string]$win.Document.Folder.Self.Path
                if ([string]::IsNullOrWhiteSpace($folderPath)) { continue }
                if (-not (Test-Path -LiteralPath $folderPath -PathType Container)) { continue }
                if ($seen.Add($folderPath)) {
                    $folders.Add($folderPath)
                }
            } catch {
            }
        }
    } finally {
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($shellApp)
    }
} catch {
}

$mySession = (Get-Process -Id $PID).SessionId
$explorers = @(Get-Process -Name 'explorer' -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $mySession })
foreach ($proc in $explorers) {
    try {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    } catch {
    }
}

$respawned = $false
for ($waitIdx = 0; $waitIdx -lt 30; $waitIdx++) {
    Start-Sleep -Milliseconds 100
    $alive = @(Get-Process -Name 'explorer' -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $mySession })
    if ($alive.Count -gt 0) {
        $respawned = $true
        break
    }
}

if (-not $respawned) {
    try {
        Start-Process -FilePath 'explorer.exe'
    } catch {
    }
    for ($waitIdx = 0; $waitIdx -lt 50; $waitIdx++) {
        Start-Sleep -Milliseconds 100
        $alive = @(Get-Process -Name 'explorer' -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $mySession })
        if ($alive.Count -gt 0) { break }
    }
}

try {
    if (-not ('CloudSyncExplorerRestartNotify' -as [type])) {
        Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class CloudSyncExplorerRestartNotify { [DllImport("shell32.dll")] public static extern void SHChangeNotify(int wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2); }'
    }
    [CloudSyncExplorerRestartNotify]::SHChangeNotify(0x08000000, 0, [IntPtr]::Zero, [IntPtr]::Zero)
} catch {
}

foreach ($dirPath in $folders) {
    try {
        Start-Process -FilePath 'explorer.exe' -ArgumentList ('"' + $dirPath + '"')
    } catch {
    }
}

exit 0
