param([Parameter(Mandatory=$true)][string]$InstallDirectory)
# Best-effort cleanup of CloudSync WinFsp drives before an upgrade or uninstall.
# Mount helpers may keep cloudsync-mount-helper.exe (and the mount point) busy,
# so unmount every active CloudSync drive and wait briefly for it to disappear.
# Never touches non-CloudSync drives; always exits 0 so Setup can continue.
$ErrorActionPreference = 'Continue'
$cli = Join-Path $InstallDirectory 'cloudsync.exe'
if (-not (Test-Path -LiteralPath $cli -PathType Leaf)) { exit 0 }
$stateDir = $env:CLOUDSYNC_MOUNT_STATE_DIR
if (-not $stateDir) { $stateDir = Join-Path $env:LOCALAPPDATA 'CloudSync\mounts' }
$statePath = Join-Path $stateDir 'state.json'
$mounts = @()
if (Test-Path -LiteralPath $statePath -PathType Leaf) {
    try {
        $state = Get-Content -LiteralPath $statePath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        $mounts = @($state.mounts | ForEach-Object { $_.mountpoint } | Where-Object { $_ })
    } catch { Write-Host "Cloud drive state could not be read: $($_.Exception.Message)" }
}
if ($mounts.Count -eq 0) {
    # Fallback: WinFsp mounts created with --volname CloudSync. Only network
    # drives are considered here; state.json remains the primary source.
    try {
        $mounts = @(Get-CimInstance Win32_LogicalDisk -ErrorAction Stop |
            Where-Object { $_.VolumeName -eq 'CloudSync' -and $_.DriveType -eq 4 } |
            ForEach-Object { $_.DeviceID })
    } catch { }
}
foreach ($point in $mounts) {
    Write-Host "Unmounting CloudSync drive $point"
    try { & $cli unmount $point --json 2>&1 | Out-Null } catch { Write-Host "Unmount failed for ${point}: $($_.Exception.Message)" }
}
if ($mounts.Count -gt 0) {
    for ($attempt = 0; $attempt -lt 20; $attempt++) {
        Start-Sleep -Milliseconds 300
        $remaining = @()
        if (Test-Path -LiteralPath $statePath -PathType Leaf) {
            try {
                $state = Get-Content -LiteralPath $statePath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
                $remaining = @($state.mounts | ForEach-Object { $_.mountpoint } | Where-Object { $_ })
            } catch { }
        }
        if ($remaining.Count -eq 0) { break }
    }
    # The helper exits after unmount; give it a moment to release its exe.
    Start-Sleep -Milliseconds 400
}
exit 0
