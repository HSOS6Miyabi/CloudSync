[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$InstallDirectory,
    [string]$ShellGeneration = '',
    [ValidateSet('x64', 'arm64')][string]$Architecture = 'x64',
    [switch]$SignedPackage,
    [switch]$Remove,
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'

$osBuild = [Environment]::OSVersion.Version.Build
if ($osBuild -lt 22000) {
    Write-Output "MODERN_MENU_SKIPPED os_build=$osBuild"
    exit 0
}

$packageName = 'CloudSync.MachineShell'
$unsignedPublisher = 'CN=CloudSync, OID.2.25.311729368913984317654407730594956997722=1'

if ($Remove.IsPresent) {
    $removed = 0
    $existing = @(Get-AppxPackage -Name $packageName -ErrorAction SilentlyContinue)
    foreach ($pkg in $existing) {
        if (-not $DryRun.IsPresent) {
            Remove-AppxPackage -Package $pkg.PackageFullName -ErrorAction SilentlyContinue
        }
        $removed++
    }
    Write-Output "MODERN_MENU_REMOVED count=$removed"
    exit 0
}

if ($ShellGeneration -cnotmatch '^[0-9a-f]{64}$') {
    throw 'Valid 64-char lowercase hex ShellGeneration is required'
}

$baseDir = [IO.Path]::GetFullPath($InstallDirectory).TrimEnd('\')
$pkgPath = Join-Path $baseDir 'CloudSync.ModernMenu.msix'
$genDir = Join-Path (Join-Path $baseDir 'shell-generations') $ShellGeneration

$pkgItem = Get-Item -LiteralPath $pkgPath -Force -ErrorAction Stop
if ($pkgItem.PSIsContainer -or ($pkgItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'CloudSync.ModernMenu.msix must be an ordinary non-reparse file'
}
$genItem = Get-Item -LiteralPath $genDir -Force -ErrorAction Stop
if (-not $genItem.PSIsContainer -or ($genItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Shell generation directory must be an ordinary non-reparse directory'
}

$expectedPublisher = ''
if (-not $SignedPackage.IsPresent) {
    $expectedPublisher = $unsignedPublisher
}

if ($DryRun.IsPresent) {
    $unsignedFlag = -not $SignedPackage.IsPresent
    Write-Output "MODERN_MENU_DRYRUN package=$pkgPath external=$genDir unsigned=$unsignedFlag"
    exit 0
}

try {
    $existing = @(Get-AppxPackage -Name $packageName -ErrorAction SilentlyContinue)
    foreach ($pkg in $existing) {
        $samePublisher = $true
        if (-not $SignedPackage.IsPresent) {
            $samePublisher = [string]::Equals($pkg.Publisher, $expectedPublisher, [StringComparison]::Ordinal)
        }
        $switchingKind = ($SignedPackage.IsPresent -and ($pkg.SignatureKind -eq 'None')) -or
                         ((-not $SignedPackage.IsPresent) -and ($pkg.SignatureKind -ne 'None'))
        if (-not $samePublisher -or $switchingKind) {
            Remove-AppxPackage -Package $pkg.PackageFullName -ErrorAction Stop
        }
    }

    if ($SignedPackage.IsPresent) {
        Add-AppxPackage -Path $pkgPath -ExternalLocation $genDir -ForceUpdateFromAnyVersion -ErrorAction Stop
    } else {
        Add-AppxPackage -Path $pkgPath -ExternalLocation $genDir -ForceUpdateFromAnyVersion -AllowUnsigned -ErrorAction Stop
    }

    $verify = @(Get-AppxPackage -Name $packageName -ErrorAction SilentlyContinue)
    if ($verify.Count -eq 0) {
        Write-Output 'MODERN_MENU_UNAVAILABLE code=0x80070490'
        exit 2
    }
    Write-Output "MODERN_MENU_REGISTERED name=$packageName"
    exit 0
} catch {
    $hr = 0x80004005
    if ($_.Exception -and $_.Exception.HResult -ne 0) {
        $hr = $_.Exception.HResult
    }
    $hex = '0x{0:X8}' -f ($hr -band 0xFFFFFFFFL)
    Write-Output "MODERN_MENU_UNAVAILABLE code=$hex"
    exit 2
}
