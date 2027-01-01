#requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$StageDirectory,
    [Parameter(Mandatory = $true)][string]$Version,
    [Parameter(Mandatory = $true)][ValidateSet('x64', 'arm64')][string]$Architecture,
    [string]$Publisher = 'CN=CloudSync, OID.2.25.311729368913984317654407730594956997722=1',
    [string]$SignTool = '',
    [string[]]$SigningArguments = @()
)
$ErrorActionPreference = 'Stop'

function ConvertTo-MsixVersion([string]$AppVersion) {
    $parts = @($AppVersion.Trim().Split('.') | ForEach-Object {
        $n = 0
        if (-not [int]::TryParse($_, [ref]$n) -or $n -lt 0 -or $n -gt 65535) {
            throw "Invalid numeric version component in '$AppVersion'"
        }
        $n
    })
    if ($parts.Count -lt 2) { throw "Version must contain at least major.minor: '$AppVersion'" }
    $p0 = $parts[0]
    $p1 = $parts[1]
    $p2 = if ($parts.Count -ge 3) { $parts[2] } else { 0 }
    $p3 = if ($parts.Count -ge 4) { $parts[3] } else { 0 }
    if ($p0 -eq 0) {
        return "1.0.$p1.$p2"
    }
    return "$p0.$p1.$p2.$p3"
}

$sdkRoot = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
$makeAppx = Get-ChildItem -LiteralPath $sdkRoot -Directory -ErrorAction Stop |
    Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
    Sort-Object { [version]$_.Name } -Descending |
    ForEach-Object { Join-Path $_.FullName 'x64\makeappx.exe' } |
    Where-Object { Test-Path -LiteralPath $_ } |
    Select-Object -First 1
if (-not $makeAppx) { throw 'Windows SDK x64 makeappx.exe not found' }

$stageFull = [IO.Path]::GetFullPath($StageDirectory)
if (-not (Test-Path -LiteralPath $stageFull -PathType Container)) {
    throw "StageDirectory not found: $stageFull"
}
$msixVersion = ConvertTo-MsixVersion $Version
$workRoot = Join-Path ([IO.Path]::GetTempPath()) ('cs-modern-menu-' + [guid]::NewGuid().ToString('N'))
$manifestDir = Join-Path $workRoot 'manifest'
$packDir = Join-Path $workRoot 'pack'
$logoSourceDir = $stageFull
$outMsix = Join-Path $stageFull 'CloudSync.ModernMenu.msix'

[void](New-Item -ItemType Directory -Path $workRoot -Force)
try {
    $missingLogo = $false
    foreach ($logo in @('Logo44.png', 'Logo50.png', 'Logo150.png')) {
        if (-not (Test-Path -LiteralPath (Join-Path $stageFull $logo) -PathType Leaf)) {
            $missingLogo = $true
            break
        }
    }
    if ($missingLogo) {
        $logoSourceDir = Join-Path $workRoot 'assets'
        $makeAssets = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\assets\make-assets.ps1'))
        if (-not (Test-Path -LiteralPath $makeAssets -PathType Leaf)) {
            throw "Missing required MSIX logos in stage directory and make-assets.ps1 not found: $makeAssets"
        }
        & $makeAssets -OutputDirectory $logoSourceDir | Out-Null
    }

    $modernScript = Join-Path $PSScriptRoot 'ModernMenuManifest.ps1'
    $null = & $modernScript -EnableModernMenu -OutputDirectory $manifestDir -Publisher $Publisher -Version $msixVersion -Architecture $Architecture

    [void](New-Item -ItemType Directory -Path $packDir -Force)
    Copy-Item -LiteralPath (Join-Path $manifestDir 'AppxManifest.xml') -Destination (Join-Path $packDir 'AppxManifest.xml') -Force
    foreach ($logo in @('Logo44.png', 'Logo50.png', 'Logo150.png')) {
        Copy-Item -LiteralPath (Join-Path $logoSourceDir $logo) -Destination (Join-Path $packDir $logo) -Force
    }

    if (Test-Path -LiteralPath $outMsix) {
        Remove-Item -LiteralPath $outMsix -Force
    }
    $packOutput = & $makeAppx pack /o /nv /d $packDir /p $outMsix 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "makeappx pack failed ($LASTEXITCODE): $($packOutput -join [Environment]::NewLine)"
    }
    if (-not (Test-Path -LiteralPath $outMsix -PathType Leaf)) {
        throw 'makeappx did not produce CloudSync.ModernMenu.msix'
    }

    $isSigned = $false
    if (-not [string]::IsNullOrWhiteSpace($SignTool)) {
        & $SignTool @SigningArguments $outMsix
        if ($LASTEXITCODE -ne 0) { throw "Modern menu MSIX signing failed ($LASTEXITCODE)" }
        & $SignTool verify /pa $outMsix
        if ($LASTEXITCODE -ne 0) { throw "Modern menu MSIX signature verification failed ($LASTEXITCODE)" }
        $isSigned = $true
    }

    [pscustomobject]@{
        Path      = $outMsix
        Version   = $msixVersion
        Publisher = $Publisher
        Signed    = $isSigned
    }
} finally {
    if (Test-Path -LiteralPath $workRoot) {
        Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
