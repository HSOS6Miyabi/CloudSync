param(
    [switch]$WhatIf,
    [int]$MinAgeMinutes = 120
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$cutoff = (Get-Date).AddMinutes(-$MinAgeMinutes)
$driveLetter = (Split-Path -Qualifier $root).TrimEnd(':')

function Get-FreeBytes([string]$letter) {
    return (Get-PSDrive -Name $letter -PSProvider FileSystem).Free
}

function Get-ItemBytes([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return 0L }
    $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    if (-not $item) { return 0L }
    if (-not $item.PSIsContainer) { return [long]$item.Length }
    $m = Get-ChildItem -LiteralPath $path -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object Length -Sum
    if ($null -eq $m -or -not $m.PSObject.Properties['Sum'] -or $null -eq $m.Sum) { return 0L }
    return [long]$m.Sum
}

function Get-NewestWriteTime([System.IO.DirectoryInfo]$dir) {
    $newest = $dir.LastWriteTime
    $childMax = (Get-ChildItem -LiteralPath $dir.FullName -Force -ErrorAction SilentlyContinue | Measure-Object LastWriteTime -Maximum).Maximum
    if ($childMax -and $childMax -gt $newest) { $newest = $childMax }
    return $newest
}

$script:removedDirs = 0
$script:removedFiles = 0
$script:skippedRecent = 0
$script:skippedLocked = 0
$script:estimatedBytes = 0L

function Remove-OldPath([string]$path, [string]$reason) {
    if (-not (Test-Path -LiteralPath $path)) { return }
    $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    if (-not $item) { return }
    $newest = if ($item.PSIsContainer) { Get-NewestWriteTime $item } else { $item.LastWriteTime }
    if ($newest -gt $cutoff) {
        $script:skippedRecent++
        Write-Host "[KEEP-RECENT] $path ($reason, mtime=$($newest.ToString('yyyy-MM-dd HH:mm')))"
        return
    }
    $bytes = Get-ItemBytes $path
    if ($WhatIf) {
        $script:estimatedBytes += $bytes
        if ($item.PSIsContainer) { $script:removedDirs++ } else { $script:removedFiles++ }
        Write-Host ("[WHATIF-RM] {0:N3} GB  {1}  ({2})" -f ($bytes / 1GB), $path, $reason)
        return
    }
    if ($item.PSIsContainer) {
        cmd /c rd /s /q "$path" 2>$null | Out-Null
        if (Test-Path -LiteralPath $path) {
            Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction SilentlyContinue
        }
        if (-not (Test-Path -LiteralPath $path)) {
            $script:removedDirs++
            $script:estimatedBytes += $bytes
            Write-Host ("[REMOVED-DIR] {0:N3} GB  {1}  ({2})" -f ($bytes / 1GB), $path, $reason)
        } else {
            $script:skippedLocked++
            Write-Host "[LOCKED-DIR] $path ($reason)"
        }
    } else {
        Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        if (-not (Test-Path -LiteralPath $path)) {
            $script:removedFiles++
            $script:estimatedBytes += $bytes
            Write-Host ("[REMOVED-FILE] {0:N3} GB  {1}  ({2})" -f ($bytes / 1GB), $path, $reason)
        } else {
            $script:skippedLocked++
            Write-Host "[LOCKED-FILE] $path ($reason)"
        }
    }
}

$freeBefore = Get-FreeBytes $driveLetter
Write-Host ("=== CloudSync prune-old-builds (WhatIf={0}, MinAgeMinutes={1}, {2}: free={3:N2} GB) ===" -f $WhatIf, $MinAgeMinutes, $driveLetter, ($freeBefore / 1GB))

$targetDir = Join-Path $root 'target'
$p0Dirs = @()
if (Test-Path -LiteralPath $targetDir) {
    $p0Dirs = @(Get-ChildItem -LiteralPath $targetDir -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'p0-*' })
}

# 1. Installers: keep ONLY the single newest CloudSync-Setup-*.exe across dist/installer and target/p0-*/win-package-dist-*.
$installerCandidates = @()
$distDir = Join-Path $root 'dist\installer'
if (Test-Path -LiteralPath $distDir) {
    $installerCandidates += @(Get-ChildItem -LiteralPath $distDir -File -Filter 'CloudSync-Setup-*.exe' -Force -ErrorAction SilentlyContinue)
}
foreach ($p0 in $p0Dirs) {
    Get-ChildItem -LiteralPath $p0.FullName -Directory -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -like 'win-package-dist-*' } |
        ForEach-Object {
            $installerCandidates += @(Get-ChildItem -LiteralPath $_.FullName -File -Filter 'CloudSync-Setup-*.exe' -Force -ErrorAction SilentlyContinue)
        }
}
$newestInstaller = $installerCandidates | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if ($newestInstaller) {
    Write-Host ("[KEEP-LATEST-INSTALLER] {0} (mtime={1})" -f $newestInstaller.FullName, $newestInstaller.LastWriteTime.ToString('yyyy-MM-dd HH:mm'))
    $keepDistDir = $newestInstaller.Directory.FullName
    foreach ($p0 in $p0Dirs) {
        Get-ChildItem -LiteralPath $p0.FullName -Directory -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -like 'win-package-dist-*' -and $_.FullName -ne $keepDistDir } |
            ForEach-Object { Remove-OldPath $_.FullName 'superseded installer dist dir' }
    }
    if (Test-Path -LiteralPath $distDir) {
        Get-ChildItem -LiteralPath $distDir -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -like 'CloudSync-Setup-*' -and -not $_.Name.StartsWith($newestInstaller.BaseName) } |
            ForEach-Object { Remove-OldPath $_.FullName 'superseded dist/installer package' }
    }
    # Also remove any superseded installer files inside the kept dist dir.
    Get-ChildItem -LiteralPath $keepDistDir -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -like 'CloudSync-Setup-*' -and $_.Name -ne $newestInstaller.Name -and $_.Name -ne ($newestInstaller.Name + '.blake3') -and $_.Name -ne ($newestInstaller.Name + '.sha256') } |
        ForEach-Object { Remove-OldPath $_.FullName 'superseded installer sibling' }
}

# 2. Packaging staging & temporary build dirs under target/ and target/p0-*.
#    Preserve WindowsAppRuntimeInstall-x64.exe, newest v*-gui, and newest *-cmake.
$allGuiDirs = @()
$allCmakeDirs = @()
foreach ($p0 in $p0Dirs) {
    $children = @(Get-ChildItem -LiteralPath $p0.FullName -Directory -Force -ErrorAction SilentlyContinue)
    $allGuiDirs += @($children | Where-Object { $_.Name -like 'v*-gui' })
    $allCmakeDirs += @($children | Where-Object { $_.Name -like '*-cmake' })
}
$keepGui = $allGuiDirs | Sort-Object LastWriteTime -Descending | Select-Object -First 1
$keepCmake = $allCmakeDirs | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if ($keepGui) { Write-Host "[KEEP-LATEST-GUI] $($keepGui.FullName)" }
if ($keepCmake) { Write-Host "[KEEP-LATEST-CMAKE] $($keepCmake.FullName)" }

foreach ($p0 in $p0Dirs) {
    Get-ChildItem -LiteralPath $p0.FullName -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $name = $_.Name
        if ($keepGui -and $_.FullName -eq $keepGui.FullName) { return }
        if ($keepCmake -and $_.FullName -eq $keepCmake.FullName) { return }
        if ($name -like 'win-package-dist-*') { return }
        if ($name -like 'pb-*') {
            $rtFile = Get-ChildItem -LiteralPath $_.FullName -Recurse -File -Filter 'WindowsAppRuntimeInstall-x64.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($rtFile) {
                $keepSet = @{}
                $curr = $rtFile.FullName
                while ($curr -and $curr.Length -ge $_.FullName.Length) {
                    $keepSet[$curr] = $true
                    $curr = Split-Path -Parent $curr
                }
                Write-Host "[KEEP-RUNTIME] $($rtFile.FullName)"
                $toTrim = @()
                foreach ($subDir in @($keepSet.Keys | Where-Object { $_ -ne $rtFile.FullName })) {
                    Get-ChildItem -LiteralPath $subDir -Force -ErrorAction SilentlyContinue | ForEach-Object {
                        if (-not $keepSet.ContainsKey($_.FullName)) { $toTrim += $_.FullName }
                    }
                }
                foreach ($trimPath in $toTrim) { Remove-OldPath $trimPath 'old pb-* staging entry' }
            } else {
                Remove-OldPath $_.FullName 'old pb-* staging dir'
            }
            return
        }
        if ($name -like 'win-package-build-*' -or $name -like 'v*-out' -or $name -like 'v*-agent' -or
            $name -like 'v*-symbols' -or $name -like 'v*-cargo' -or $name -like 'v*-test' -or
            $name -like 'v*-gui' -or $name -like '*-cmake') {
            Remove-OldPath $_.FullName 'superseded build/staging dir'
        }
    }
}

if (Test-Path -LiteralPath $targetDir) {
    Get-ChildItem -LiteralPath $targetDir -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $name = $_.Name
        if ($name -in @('debug', 'release-fast', 'release') -or $name -like 'p0-*') { return }
        if ($name -like 'pb-*' -or $name -like 'win-package-build-*' -or $name -like 'v*-out' -or
            $name -like 'v*-agent' -or $name -like 'v*-symbols' -or $name -like 'v*-cargo' -or $name -like 'v*-test') {
            Remove-OldPath $_.FullName 'old target/ temporary build dir'
        }
    }
}

# 3. Old local cloudsync crate artifact dirs ONLY (never touch third-party crate caches!).
$prodExes = @()
foreach ($prof in @('debug', 'release-fast', 'release')) {
    $csBuild = Join-Path $targetDir "$prof\build\cloudsync"
    if (Test-Path -LiteralPath $csBuild) {
        $hashDirs = @(Get-ChildItem -LiteralPath $csBuild -Directory -Force -ErrorAction SilentlyContinue |
            Sort-Object { Get-NewestWriteTime $_ } -Descending)
        if ($hashDirs.Count -gt 0) {
            $keepHash = $hashDirs[0]
            Write-Host ("[KEEP-LATEST-CS-BUILD] {0} (mtime={1})" -f $keepHash.FullName, (Get-NewestWriteTime $keepHash).ToString('yyyy-MM-dd HH:mm'))
            if ($prof -in @('release-fast', 'release')) {
                $exe = Join-Path $keepHash.FullName 'out\cloudsync.exe'
                if (Test-Path -LiteralPath $exe) { $prodExes += Get-Item -LiteralPath $exe }
            }
            for ($i = 1; $i -lt $hashDirs.Count; $i++) {
                Remove-OldPath $hashDirs[$i].FullName "superseded $prof cloudsync build hash"
            }
        }
    }
    if ($prof -in @('release-fast', 'release')) {
        $topExe = Join-Path $targetDir "$prof\cloudsync.exe"
        if (Test-Path -LiteralPath $topExe) { $prodExes += Get-Item -LiteralPath $topExe }
    }
}
$winReleaseExe = Join-Path $root 'windows\build\Release\cloudsync.exe'
if (Test-Path -LiteralPath $winReleaseExe) { $prodExes += Get-Item -LiteralPath $winReleaseExe }

$newestProdExe = $prodExes | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if ($newestProdExe) {
    Write-Host ("[KEEP-LATEST-PROD-EXE] {0} (mtime={1})" -f $newestProdExe.FullName, $newestProdExe.LastWriteTime.ToString('yyyy-MM-dd HH:mm'))
    foreach ($candidate in @(
        (Join-Path $root 'windows\build\Release\cloudsync.exe'),
        (Join-Path $targetDir 'release\cloudsync.exe'),
        (Join-Path $targetDir 'release-fast\cloudsync.exe')
    )) {
        if (-not (Test-Path -LiteralPath $candidate)) { continue }
        $ci = Get-Item -LiteralPath $candidate -Force
        if ($ci.FullName -ne $newestProdExe.FullName -and $ci.LastWriteTime -lt $newestProdExe.LastWriteTime) {
            Remove-OldPath $ci.FullName 'superseded top-level production cloudsync.exe'
        }
    }
}

# 4. Old Cargo incremental caches.
foreach ($prof in @('debug', 'release-fast')) {
    $incDir = Join-Path $targetDir "$prof\incremental"
    if (-not (Test-Path -LiteralPath $incDir)) { continue }
    Get-ChildItem -LiteralPath $incDir -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
        Remove-OldPath $_.FullName "stale $prof incremental cache"
    }
}

$freeAfter = Get-FreeBytes $driveLetter
$reclaimedGb = ($freeAfter - $freeBefore) / 1GB
Write-Host ("=== Summary: removedDirs={0} removedFiles={1} skippedRecent={2} skippedLocked={3} est={4:N3} GB ===" -f $script:removedDirs, $script:removedFiles, $script:skippedRecent, $script:skippedLocked, ($script:estimatedBytes / 1GB))
if (-not $WhatIf) {
    Write-Host ("=== {0}: free after={1:N2} GB (delta={2:+0.00;-0.00;0.00} GB) ===" -f $driveLetter, ($freeAfter / 1GB), $reclaimedGb)
}
