#requires -Version 7.0
# Read-only acceptance for a default worker-free CloudSyncMachine build.
# Example: ./tests/verify-machine-package-inputs.ps1 -Stage D:\build\installer-stage -Log D:\package.log -InstallerSource D:\source\windows\installer -Setup D:\out\CloudSync-Setup-0.1.0-x64.exe
# Emits current input hashes, not an extraction or proof of installed state.
param(
    [Parameter(Mandatory)][string]$Stage,
    [Parameter(Mandatory)][string]$Log,
    [Parameter(Mandatory)][string]$InstallerSource,
    [Parameter(Mandatory)][string]$Setup
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-OrdinaryPath([string]$Path, [switch]$Directory) {
    $Path = $Path.Replace('/', '\')
    if ($Directory) { $Path = $Path.TrimEnd('\') }
    if ($Path -notmatch '^[A-Z]:\\[^:]+$' -or $Path -match '[. ](\\|$)' -or
        [IO.Path]::GetFullPath($Path) -cne $Path) { throw "Noncanonical absolute path: $Path" }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer -ne $Directory.IsPresent) { throw "Wrong input type: $Path" }
    for ($p = $Path; $p; $p = [IO.Path]::GetDirectoryName($p)) {
        if ([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint) {
            throw "Reparse point: $p"
        }
    }
    $item.FullName
}

$Stage = Get-OrdinaryPath $Stage -Directory
$InstallerSource = Get-OrdinaryPath $InstallerSource -Directory
$Log = Get-OrdinaryPath $Log
$Setup = Get-OrdinaryPath $Setup
$sidecar = Get-OrdinaryPath "$Setup.sha256"
$name = [IO.Path]::GetFileName($Setup)
if ($name -notmatch '^CloudSync-Setup-[\w.-]+-(x64|arm64)\.exe$') { throw "Unexpected installer: $name" }
$arch = $Matches[1]
$digest = (Get-FileHash -LiteralPath $Setup).Hash.ToLowerInvariant()
if ([IO.File]::ReadAllText($sidecar).TrimEnd([char]13,[char]10) -cne "$digest  $name") { throw 'Installer sidecar mismatch' }

$expected = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$license = Get-OrdinaryPath (Join-Path (Split-Path (Split-Path $InstallerSource)) 'LICENSE')
[void]$expected.Add($license)
foreach ($member in @(
    'CloudSyncDesktop.exe', 'cloudsync.exe', 'cloudsync-mount-helper.exe',
    'CloudSyncShell.dll', 'CloudSyncShellHost.exe', 'CloudSyncThumbnail.dll',
    'crt\vcruntime140.dll', 'crt\msvcp140.dll', 'unmount-drives.ps1',
    'Microsoft.WindowsAppRuntime.Bootstrap.dll', 'WebView2Loader.dll',
    'Microsoft.Web.WebView2.Core.dll', "WindowsAppRuntimeInstall-$arch.exe"
)) { [void]$expected.Add("$Stage\$member") }
foreach ($member in 'Validate-ShellGeneration.ps1','register-shell-machine.ps1','Initialize-MachineRegistration.ps1') {
    [void]$expected.Add("$InstallerSource\$member")
}
# Expand only the [Files] wildcards. Icons and wizard artwork are build resources.
foreach ($item in Get-ChildItem -LiteralPath $Stage -Force -Recurse) {
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Linked stage entry: $item" }
    if ($item.Name -match 'resident[-_]?worker') { throw "Worker in ordinary stage: $item" }
    if ($item.PSIsContainer) { continue }
    $relative = $item.FullName.Substring($Stage.Length + 1)
    if ($relative -match '^(crt\\[^\\]+\.dll|tools\\(wps-email-login|captcha-yolo)\\.+|nwafu-captcha\.exe|CloudSync\.Shell\.msix)$') {
        [void]$expected.Add($item.FullName)
    }
}

# A Git archive can contain the helper but omit ignored runtime dependencies.
# Check the source lock against the staged dependency graph without running Node.
$helper = 'tools\wps-email-login'
$sourceHelper = Join-Path (Split-Path (Split-Path $InstallerSource)) $helper
if (Test-Path -LiteralPath $sourceHelper -PathType Container) {
    $lockPath = Get-OrdinaryPath (Join-Path $sourceHelper 'package-lock.json')
    $lock = Get-Content -LiteralPath $lockPath -Raw | ConvertFrom-Json -AsHashtable
    $stagedHelper = Join-Path $Stage $helper
    $stagedLock = Get-OrdinaryPath (Join-Path $stagedHelper 'package-lock.json')
    if ((Get-FileHash -LiteralPath $lockPath).Hash -ne (Get-FileHash -LiteralPath $stagedLock).Hash) {
        throw 'WPS helper lockfile differs from source'
    }
    foreach ($key in $lock.packages.Keys) {
        if (!$key) { continue }
        if ($key -notmatch '^node_modules/(?:@[\w.-]+/)?[\w-][\w.-]*(?:/node_modules/(?:@[\w.-]+/)?[\w-][\w.-]*)*$') {
            throw "Unexpected WPS package path: $key"
        }
        $manifest = Join-Path $stagedHelper "$key/package.json"
        if (!(Test-Path -LiteralPath $manifest -PathType Leaf)) { throw "Missing WPS runtime dependency: $key" }
        $installed = Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json -AsHashtable
        if ($installed.version -cne $lock.packages[$key].version) { throw "WPS package version mismatch: $key" }
    }
    foreach ($file in @('wps-email-login.mjs','slotnet.mjs','node_modules\playwright-core\index.js',
            "node_modules\onnxruntime-node\bin\napi-v6\win32\$arch\onnxruntime_binding.node",
            "node_modules\onnxruntime-node\bin\napi-v6\win32\$arch\onnxruntime.dll")) {
        [void]$expected.Add((Join-Path $stagedHelper $file))
    }
}

$lines = [IO.File]::ReadAllLines($Log)
$success = @($lines -match '^Successful compile .*Resulting Setup program filename is:$')
if ($success.Count -ne 1 -or $lines[-4] -cne $success[0] -or $lines[-3] -ne $Setup -or
    $lines[-2] -ne "Installer: $Setup" -or $lines[-1] -ne "SHA256: $digest") { throw 'Build log output mismatch' }

$proofPattern = '^' + [regex]::Escape([IO.Path]::GetDirectoryName($Setup)) +
    '\\shell-generation-proof-[a-f0-9]{32}\\shell-generation-([a-f0-9]{64})\.manifest$'
$proof = $null
$members = foreach ($line in $lines) {
    if ($line -notmatch '^\s*Compressing:') { continue }
    $path = ($line -replace '^\s*Compressing:\s*','') -replace '\s+\(\d+(\.\d+){3}\)$',''
    # Inno logs the literal relative LICENSE source. Accept only this exact spelling.
    if ($path -ceq "$InstallerSource\..\..\LICENSE") { $path = $license }
    if ($path -match $proofPattern -and !$proof) {
        $proof = $Matches[1]
    } elseif (!$expected.Remove($path)) {
        throw "Unexpected or duplicate compiler input: $path"
    }
    $file = Get-OrdinaryPath $path
    $hash = (Get-FileHash -LiteralPath $file).Hash.ToLowerInvariant()
    if ($file -match $proofPattern -and $hash -ne $proof) { throw 'Generation manifest hash mismatch' }
    [ordered]@{ path = $file; bytes = [IO.FileInfo]::new($file).Length; sha256 = $hash }
}
if (!$proof) { throw 'Missing shell generation manifest' }
if ($expected.Count) { throw "Missing compiler inputs: $($expected -join ', ')" }
[ordered]@{
    setup = $Setup
    sha256 = $digest
    log = $Log
    logSha256 = (Get-FileHash -LiteralPath $Log).Hash.ToLowerInvariant()
    count = $members.Count
    members = $members
} | ConvertTo-Json -Depth 4
