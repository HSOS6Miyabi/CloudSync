# Dot-source this script to reuse an already-built static OpenSSL from target/
# instead of spending 5-10 minutes rebuilding vendored OpenSSL via Perl/nmake
# whenever switching CARGO_TARGET_DIR.
#
# Usage:
#   . ./scripts/use-prebuilt-openssl.ps1

$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$candidates = [System.Collections.Generic.List[string]]::new()

$preferredFast = Join-Path $repoRoot 'target\release-fast'
if (Test-Path -LiteralPath $preferredFast) {
    $candidates.Add($preferredFast)
}
$preferredRelease = Join-Path $repoRoot 'target\release'
if (Test-Path -LiteralPath $preferredRelease) {
    $candidates.Add($preferredRelease)
}
$preferred = Join-Path $repoRoot 'target\p0-20261230\rust-release-fast'
if (Test-Path -LiteralPath $preferred) {
    $candidates.Add($preferred)
}
$targetDir = Join-Path $repoRoot 'target'
if (Test-Path -LiteralPath $targetDir) {
    $candidates.Add($targetDir)
}

$found = $null
foreach ($base in $candidates) {
    $sslLibs = Get-ChildItem -LiteralPath $base -Recurse -Filter 'libssl.lib' -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTimeUtc -Descending
    foreach ($lib in $sslLibs) {
        $libDir = $lib.DirectoryName
        $installDir = Split-Path -Parent $libDir
        $cryptoLib = Join-Path $libDir 'libcrypto.lib'
        $header = Join-Path $installDir 'include\openssl\ssl.h'
        if ((Test-Path -LiteralPath $cryptoLib -PathType Leaf) -and (Test-Path -LiteralPath $header -PathType Leaf)) {
            $found = $installDir
            break
        }
    }
    if ($found) { break }
}

if ($found) {
    $env:OPENSSL_NO_VENDOR = '1'
    $env:OPENSSL_STATIC = '1'
    $env:OPENSSL_DIR = $found
    Write-Host "Using prebuilt static OpenSSL: $found"
} else {
    Write-Host "No prebuilt static OpenSSL found under target/; leaving vendored OpenSSL build enabled."
}
