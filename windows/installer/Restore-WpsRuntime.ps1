#requires -Version 7.0
# Restore locked WPS email-login Node runtime dependencies without mutating
# package-lock.json or the git-vendored playwright-core tree.
param(
    [string]$RepositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path,
    [ValidateSet('x64','arm64')][string]$Architecture = 'x64'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repo = (Resolve-Path -LiteralPath $RepositoryRoot).Path
$helperDir = Join-Path $repo 'tools/wps-email-login'
$lockFile = Join-Path $helperDir 'package-lock.json'
if (!(Test-Path -LiteralPath $lockFile -PathType Leaf)) {
    throw "Missing WPS helper lockfile: $lockFile"
}
$originalBytes = [IO.File]::ReadAllBytes($lockFile)
$originalHash = (Get-FileHash -LiteralPath $lockFile -Algorithm SHA256).Hash

$npmCmd = (Get-Command npm -ErrorAction Stop).Source
$PSNativeCommandUseErrorActionPreference = $false
& $npmCmd ci --prefix $helperDir --ignore-scripts --no-audit --no-fund
$npmExit = $LASTEXITCODE
if ($npmExit -ne 0) {
    Write-Warning "Primary npm ci exited $npmExit; retrying via registry.npmjs.org with exact lockfile SHA-512 integrity pins"
    $rawLock = [Text.UTF8Encoding]::new($false, $true).GetString($originalBytes)
    $mirrored = $rawLock.Replace('https://mirrors.tencent.com/npm/', 'https://registry.npmjs.org/')
    try {
        [IO.File]::WriteAllBytes($lockFile, [Text.UTF8Encoding]::new($false).GetBytes($mirrored))
        & $npmCmd ci --prefix $helperDir --ignore-scripts --no-audit --no-fund
        $npmExit = $LASTEXITCODE
    } finally {
        [IO.File]::WriteAllBytes($lockFile, $originalBytes)
    }
    if ($npmExit -ne 0) {
        throw "Failed to restore tools/wps-email-login dependencies from package-lock.json (exit $npmExit)"
    }
}

if ((Get-FileHash -LiteralPath $lockFile -Algorithm SHA256).Hash -cne $originalHash) {
    [IO.File]::WriteAllBytes($lockFile, $originalBytes)
    throw 'package-lock.json digest changed unexpectedly'
}

# Restore exact git-tracked playwright-core line endings/bytes so the checkout stays clean.
$gitDir = Join-Path $repo '.git'
if (Test-Path -LiteralPath $gitDir) {
    & git -C $repo checkout -- tools/wps-email-login/node_modules/playwright-core
    if ($LASTEXITCODE -ne 0) {
        throw 'Failed to restore git-tracked playwright-core files'
    }
}

$lock = Get-Content -LiteralPath $lockFile -Raw | ConvertFrom-Json -AsHashtable
foreach ($key in $lock.packages.Keys) {
    if (!$key) { continue }
    $manifest = Join-Path $helperDir "$key/package.json"
    if (!(Test-Path -LiteralPath $manifest -PathType Leaf)) {
        throw "Missing restored WPS dependency manifest: $key"
    }
    $installed = Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json -AsHashtable
    if ($installed.version -cne $lock.packages[$key].version) {
        throw "Restored WPS dependency version mismatch for $key"
    }
}
$expectedMachine = if ($Architecture -eq 'arm64') { 0xaa64 } else { 0x8664 }
foreach ($dll in 'onnxruntime_binding.node','onnxruntime.dll') {
    $native = Join-Path $helperDir "node_modules/onnxruntime-node/bin/napi-v6/win32/$Architecture/$dll"
    if (!(Test-Path -LiteralPath $native -PathType Leaf)) {
        throw "Missing $Architecture native ONNX binary: $native"
    }
    $stream = [IO.File]::OpenRead($native)
    try {
        $pe = [Reflection.PortableExecutable.PEReader]::new($stream)
        try {
            if (!$pe.PEHeaders.IsDll -or [int]$pe.PEHeaders.CoffHeader.Machine -ne $expectedMachine) {
                throw "Unexpected PE architecture in $native"
            }
        } finally { $pe.Dispose() }
    } finally { $stream.Dispose() }
}
Write-Host "Restored and verified locked WPS runtime dependencies for $Architecture (lock SHA256=$originalHash)"
