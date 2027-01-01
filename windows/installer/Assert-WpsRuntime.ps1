#requires -Version 7.0
# Validate the staged runtime offline. Git archives omit ignored node_modules.
param(
    [Parameter(Mandatory)][string]$Stage,
    [Parameter(Mandatory)][string]$InstallerSource,
    [Parameter(Mandatory)][ValidateSet('x64','arm64')][string]$Architecture
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-WpsFile([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer -or !$item.Length) { throw "Expected nonempty WPS file: $Path" }
    for ($p = $item.FullName; $p; $p = [IO.Path]::GetDirectoryName($p)) {
        if ([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint) {
            throw "Linked WPS input: $p"
        }
    }
    $item.FullName
}

$helper = 'tools\wps-email-login'
$sourceHelper = Join-Path (Split-Path (Split-Path $InstallerSource)) $helper
$stagedHelper = Join-Path $Stage $helper
$lockPath = Get-WpsFile (Join-Path $sourceHelper 'package-lock.json')
$stagedLock = Get-WpsFile (Join-Path $stagedHelper 'package-lock.json')
. (Join-Path $PSScriptRoot '../../scripts/Get-ReleaseBlake3.ps1')
if ((Get-ReleaseBlake3 -LiteralPath $lockPath) -cne (Get-ReleaseBlake3 -LiteralPath $stagedLock)) {
    throw 'WPS helper lockfile differs from source'
}
$lock = Get-Content -LiteralPath $lockPath -Raw | ConvertFrom-Json -AsHashtable
foreach ($name in 'playwright-core','onnxruntime-node') {
    if (!$lock.packages.Contains("node_modules/$name")) { throw "Missing WPS lock entry: $name" }
}
foreach ($key in $lock.packages.Keys) {
    if (!$key) { continue }
    if ($key -cnotmatch '\Anode_modules/(?:@[\w-][\w.-]*/)?[\w-][\w.-]*(?:/node_modules/(?:@[\w-][\w.-]*/)?[\w-][\w.-]*)*\z' -or
        $key -match '\.(?:/|$)') {
        throw "Unexpected WPS package path: $key"
    }
    $manifest = Join-Path $stagedHelper "$key/package.json"
    if (!(Test-Path -LiteralPath $manifest -PathType Leaf)) { throw "Missing WPS runtime dependency: $key" }
    $installed = Get-Content -LiteralPath (Get-WpsFile $manifest) -Raw | ConvertFrom-Json -AsHashtable
    $version = $lock.packages[$key].version
    if ($version -isnot [string] -or [string]::IsNullOrWhiteSpace($version) -or
        $installed.version -isnot [string] -or $installed.version -cne $version) {
        throw "WPS package version mismatch: $key"
    }
}
foreach ($file in 'package.json','wps-email-login.mjs','slotnet.mjs','node_modules\playwright-core\index.js') {
    [void](Get-WpsFile (Join-Path $stagedHelper $file))
}
$machine = if ($Architecture -eq 'arm64') { 0xaa64 } else { 0x8664 }
foreach ($file in 'onnxruntime_binding.node','onnxruntime.dll') {
    $native = Get-WpsFile (Join-Path $stagedHelper "node_modules\onnxruntime-node\bin\napi-v6\win32\$Architecture\$file")
    $stream = [IO.File]::OpenRead($native)
    try {
        $reader = [Reflection.PortableExecutable.PEReader]::new($stream)
        try {
            if (!$reader.PEHeaders.IsDll -or [int]$reader.PEHeaders.CoffHeader.Machine -ne $machine) {
                throw "Expected $Architecture WPS runtime DLL: $native"
            }
        } finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
}
