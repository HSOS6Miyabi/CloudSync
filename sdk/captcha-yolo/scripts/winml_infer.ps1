# winml_infer.ps1 - build + run the Windows ML inference probe (winml_infer.cs).
#
# Compiles scripts/winml_infer.cs with the .NET Framework C# compiler against
# the Windows SDK WinMD projection (no NuGet, no Python, no admin rights) and
# runs actual Windows.AI.MachineLearning.LearningModelSession.Evaluate on a
# captcha image.  This is real inference, not only LearningModel.LoadFromFilePath
# (the load-only probe remains scripts/winml_probe.ps1).
#
# Examples:
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\winml_infer.ps1 `
#     -Device cpu -Images data\yolo\images\test\img_0058.jpg
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\winml_infer.ps1 `
#     -Device directx-high -Images img1.jpg,img2.jpg -OutFile reports\winml_dml.json -Repeat 10
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\winml_infer.ps1 -Device list-adapters
#
# Devices: cpu | default | directx | directx-high | directx-min  (WinML device kinds;
# directx* are the DirectML-backed Direct3D12 path).  On an unequipped VM or
# without the WinML runtime the probe emits {"ok":false,"error":"...HRESULT..."}
# and exits 1 instead of pretending inference happened.
#
# Python tests / scripts remain untouched; this file only creates its own build
# output under scripts/.winml-build/ (git-ignored).

[CmdletBinding()]
param(
    [ValidateSet('cpu', 'default', 'directx', 'directx-high', 'directx-min', 'list-adapters')]
    [string]$Device = 'cpu',
    [Alias('Image')]
    [string[]]$Images = @(),
    [string]$Model = '',
    [string]$OutFile = '',
    [int]$Repeat = 1,
    [int]$RawValues = 16,
    [switch]$Rebuild,
    [switch]$Text
)

$ErrorActionPreference = 'Stop'
$scriptDir = $PSScriptRoot
$root = Split-Path -Parent $scriptDir
if (-not $Model) { $Model = Join-Path $root 'models\nwafu-captcha-yolo.onnx' }
$buildDir = Join-Path $scriptDir '.winml-build'
$exe = Join-Path $buildDir 'winml_infer.exe'
$src = Join-Path $scriptDir 'winml_infer.cs'

function Find-Csc {
    $candidates = @(
        (Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'),
        (Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe')
    )
    foreach ($c in $candidates) { if (Test-Path $c) { return $c } }
    throw 'csc.exe (.NET Framework 4.x C# compiler) not found; install the .NET Framework 4.8 developer pack or Windows SDK.'
}

function Find-WinMd {
    $roots = @(
        'C:\Program Files (x86)\Windows Kits\10\UnionMetadata',
        'C:\Program Files\Windows Kits\10\UnionMetadata'
    )
    foreach ($r in $roots) {
        if (Test-Path $r) {
            $hit = Get-ChildItem $r -Directory -ErrorAction SilentlyContinue |
                Sort-Object { try { [version]$_.Name } catch { [version]'0.0' } } -Descending |
                ForEach-Object { Join-Path $_.FullName 'Windows.winmd' } |
                Where-Object { Test-Path $_ } | Select-Object -First 1
            if ($hit) { return $hit }
        }
    }
    throw 'Windows.winmd not found under Windows Kits\10\UnionMetadata; install the Windows 10/11 SDK.'
}

function Find-FacadeDir {
    $base = 'C:\Program Files (x86)\Reference Assemblies\Microsoft\Framework\.NETFramework'
    foreach ($v in @('v4.8', 'v4.7.2', 'v4.7.1', 'v4.7', 'v4.6.2', 'v4.6.1')) {
        $d = Join-Path $base "$v\Facades"
        if (Test-Path (Join-Path $d 'System.Runtime.dll')) { return $d }
    }
    throw '.NET Framework 4.8 (or 4.7.x) reference assemblies (Facades\System.Runtime.dll) not found.'
}

function Build-Probe {
    $csc = Find-Csc
    $winmd = Find-WinMd
    $facades = Find-FacadeDir
    $rt = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\System.Runtime.WindowsRuntime.dll'
    if (-not (Test-Path $rt)) { $rt = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\System.Runtime.WindowsRuntime.dll' }
    if (-not (Test-Path $rt)) { throw 'System.Runtime.WindowsRuntime.dll not found under %WINDIR%\Microsoft.NET.' }
    New-Item -ItemType Directory -Force -Path $buildDir | Out-Null
    $argsList = @(
        '/nologo', '/target:exe', '/platform:x64', '/optimize+', '/nowarn:1701',
        "/out:$exe",
        "/r:$winmd",
        "/r:$rt",
        "/r:$(Join-Path $facades 'System.Runtime.dll')",
        "/r:$(Join-Path $facades 'System.Runtime.InteropServices.WindowsRuntime.dll')",
        "/r:$(Join-Path $facades 'System.Threading.Tasks.dll')",
        '/r:System.Drawing.dll', '/r:System.Core.dll',
        $src
    )
    & $csc @argsList
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $exe)) { throw "winml_infer.cs compilation failed (csc exit $LASTEXITCODE)." }
    Set-Content -Path (Join-Path $buildDir 'build_info.json') -Encoding UTF8 -Value ([ordered]@{
        built_at = (Get-Date).ToString('o'); csc = $csc; winmd = $winmd; facades = $facades
    } | ConvertTo-Json)
}

$needBuild = $Rebuild -or -not (Test-Path $exe) -or ((Get-Item $src).LastWriteTimeUtc -gt (Get-Item $exe).LastWriteTimeUtc)
if ($needBuild) { Build-Probe }

if ($Device -eq 'list-adapters') {
    & $exe --list-adapters
    exit $LASTEXITCODE
}

# Accept both PowerShell arrays (-Images a,b) and comma-joined strings from
# cmd.exe / `powershell -File` callers.
$expandedImages = @()
foreach ($item in $Images) {
    foreach ($part in ($item -split ',')) {
        $p = $part.Trim().Trim('"')
        if ($p) { $expandedImages += $p }
    }
}
$Images = $expandedImages

if (-not $Images -or $Images.Count -eq 0) {
    Write-Error 'No images given. Usage: winml_infer.ps1 -Device cpu -Images <path>[,<path>...]'
    exit 2
}

$exeArgs = @('--model', $Model, '--device', $Device, '--repeat', "$Repeat", '--raw-values', "$RawValues")
if ($OutFile) { $exeArgs += @('--out', $OutFile) }
if ($Text) { $exeArgs += '--text' }
$exeArgs += $Images
& $exe @exeArgs
exit $LASTEXITCODE
