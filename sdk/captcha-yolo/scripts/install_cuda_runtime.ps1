# install_cuda_runtime.ps1 - install ONLY the NVIDIA userland runtime DLLs needed
# by the native ONNX Runtime 1.31 CUDA EP (CUDA 13.x + cuDNN 9.x) into a private
# directory OUTSIDE the repository.  No GPU driver is installed or touched.
#
# Verified combination (2026-12-23, NVIDIA RTXA5000-4Q / driver 597.30 / CUDA 13.2):
#   nvidia-cublas==13.2.2.2       (cublas64_13.dll, cublasLt64_13.dll)
#   nvidia-cuda-runtime==13.2.86  (cudart64_13.dll)
#   nvidia-cudnn-cu13==9.17.1.4   (cudnn64_9.dll + cudnn_*64_9.dll)
#   nvidia-cuda-nvrtc==13.1.115   (nvrtc64_130_0.dll + nvrtc-builtins64_131.dll;
#                                  ORT 1.31's CUDA bundle was built with CUDA 13.1
#                                  and looks for this exact DLL name)
# Downloaded wheels ~740 MB; unpacked DLLs ~1.03 GB.  Keep out of git.
#
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\install_cuda_runtime.ps1 `
#       -Python C:\path\to\python.exe            # any Python 3.10+ with pip
#   # then (this shell):
#   $env:NWAFU_CUDA_RUNTIME = "$env:TEMP\nwafu-cuda13-runtime"
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\cuda_evidence.ps1
#
# The runtime is loaded only by the helper process (via PATH); nothing is written
# to the repo, the registry or CUDA's default install directory.

param(
    [string]$Destination = (Join-Path $env:TEMP 'nwafu-cuda13-runtime'),
    [string]$Python = '',
    [switch]$Force
)
$ErrorActionPreference = 'Stop'

if (-not $Python) { $Python = $env:NWAFU_CUDA_PYTHON }
if (-not $Python) {
    $cmd = Get-Command py -ErrorAction SilentlyContinue
    if ($cmd) { $pyprefix = @('-3') }
    else {
        $cmd = Get-Command python -ErrorAction SilentlyContinue
        if (-not $cmd) {
            throw 'No Python found. Pass -Python <path-to-python.exe> (needs pip); e.g. the captcha-yolo venv at %TEMP%\captcha-yolo-venv\Scripts\python.exe.'
        }
        $pyprefix = @()
    }
} else {
    if (-not (Test-Path -LiteralPath $Python)) { throw "Python not found: $Python" }
    $cmd = $null
    $pyprefix = @()
}

if (Test-Path -LiteralPath $Destination) {
    $existing = @(Get-ChildItem -LiteralPath $Destination -Force -ErrorAction SilentlyContinue)
    if ($existing.Count -gt 0 -and -not $Force) {
        throw "Destination is not empty: $Destination. Re-run with -Force to replace it, or pick a new -Destination."
    }
    if ($Force) {
        # Only delete the exact resolved destination under the temp dir or a caller-chosen path.
        $resolved = (Resolve-Path -LiteralPath $Destination).Path
        Write-Host "Removing existing runtime directory: $resolved"
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
New-Item -ItemType Directory -Force -Path $Destination | Out-Null

$packages = @(
    'nvidia-cublas==13.2.2.2',
    'nvidia-cuda-runtime==13.2.86',
    'nvidia-cudnn-cu13==9.17.1.4',
    'nvidia-cuda-nvrtc==13.1.115'
)

Write-Host "Installing CUDA 13 userland runtime (no driver) into $Destination"
Write-Host "Packages: $($packages -join ', ')"

if ($cmd) {
    $pipArgs = @($pyprefix + @('-m', 'pip', 'install', '--disable-pip-version-check', '--no-deps', '--target', $Destination) + $packages)
    & $cmd.Source @pipArgs
} else {
    & $Python -m pip install --disable-pip-version-check --no-deps --target $Destination @packages
}
if ($LASTEXITCODE -ne 0) { throw "pip install failed with exit code $LASTEXITCODE" }

$dlls = @(Get-ChildItem -LiteralPath $Destination -Recurse -Filter '*.dll')
$total = ($dlls | Measure-Object Length -Sum).Sum
Write-Host ("Installed {0} DLLs, {1:N0} bytes ({2:N2} GiB)" -f $dlls.Count, $total, ($total / 1GB))
Write-Host ''
Write-Host 'Use it (private to the helper process):'
Write-Host "  `$env:NWAFU_CUDA_RUNTIME = '$Destination'"
Write-Host '  powershell -NoProfile -ExecutionPolicy Bypass -File scripts\cuda_evidence.ps1'
Write-Host 'or, for a single call:'
Write-Host "  `$env:PATH = '$Destination\nvidia\cu13\bin\x86_64;$Destination\nvidia\cudnn\bin;' + `$env:PATH"
Write-Host '  bin\nwafu-captcha-yolo.exe captcha.jpg --provider cuda --json'
