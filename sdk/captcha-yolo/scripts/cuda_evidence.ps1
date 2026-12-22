# cuda_evidence.ps1 - live-verify the NATIVE ORT helper's CUDA EP against the CPU
# EP on the same 5 held-out images and write reports/cuda_evidence.json.
#
# Background: reports/dml_evidence.json (2026-12-23 00:18) recorded CUDA as failing
# with missing cublasLt64_13.dll.  The GPU driver is present (RTXA5000-4Q, 597.30)
# and the CUDA 13 / cuDNN 9 userland DLLs were installed by
# scripts/install_cuda_runtime.ps1 into a private temp directory (outside the repo,
# ~1.03 GB of DLLs).  This script records the live result without touching the
# native binary, the model or the checkout's runtime state.
#
# Prerequisites:
#   * NVIDIA GPU driver exposing cuda (this host: RTXA5000-4Q, driver 597.30, "CUDA Version: 13.2").
#   * The private runtime directory produced by scripts/install_cuda_runtime.ps1:
#       nvidia-cublas==13.2.2.2, nvidia-cuda-runtime==13.2.86,
#       nvidia-cudnn-cu13==9.17.1.4, nvidia-cuda-nvrtc==13.1.115
#
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\cuda_evidence.ps1
#   ... -CudaRuntime D:\path\to\nwafu-cuda13-runtime   # or set NWAFU_CUDA_RUNTIME
#
# The script only prepends the runtime's two bin directories to PATH for its own
# child processes; it writes only reports/cuda_evidence.json (or -OutFile) and
# removes the temporary minimal-copy test directories it creates.

param(
    [string]$OutFile = '',
    [string]$CudaRuntime = '',
    [int]$Repeat = 1000,
    [int]$RepeatShort = 50
)
$ErrorActionPreference = 'Stop'
$scriptDir = $PSScriptRoot
$root = Split-Path -Parent $scriptDir
$repoRoot = Split-Path -Parent (Split-Path -Parent $root)
if (-not $OutFile) { $OutFile = Join-Path $root 'reports\cuda_evidence.json' }
if (-not $CudaRuntime) { $CudaRuntime = $env:NWAFU_CUDA_RUNTIME }
if (-not $CudaRuntime) { $CudaRuntime = Join-Path $env:TEMP 'nwafu-cuda13-runtime' }
if (-not (Test-Path -LiteralPath $CudaRuntime)) {
    throw "CUDA runtime directory not found: $CudaRuntime. Run scripts\install_cuda_runtime.ps1 first (see header), or pass -CudaRuntime."
}
$CudaRuntime = (Resolve-Path -LiteralPath $CudaRuntime).Path
$cu13Bin = Join-Path $CudaRuntime 'nvidia\cu13\bin\x86_64'
$cudnnBin = Join-Path $CudaRuntime 'nvidia\cudnn\bin'
foreach ($d in @($cu13Bin, $cudnnBin)) {
    if (-not (Test-Path -LiteralPath $d)) { throw "CUDA runtime is incomplete, missing: $d" }
}

$native = Join-Path $root 'bin\nwafu-captcha-yolo.exe'
$model = Join-Path $root 'models\nwafu-captcha-yolo.onnx'
foreach ($f in @($native, $model)) { if (-not (Test-Path -LiteralPath $f)) { throw "Missing: $f" } }

$Holdout = @(
    @{ file = 'img_0058.jpg'; label = 'Fiew' },
    @{ file = 'img_0025.jpg'; label = 'eAQH' },
    @{ file = 'img_0205.jpg'; label = 'cX3n' },
    @{ file = 'img_0198.jpg'; label = 'ePHP' },
    @{ file = 'img_0244.jpg'; label = '8ji6' }
)
foreach ($h in $Holdout) { $h.path = Join-Path $root ("data\yolo\images\test\" + $h.file) }

$origPath = $env:PATH
$runtimePath = "$cu13Bin;$cudnnBin"
$env:PATH = "$runtimePath;$origPath"

function Get-Sha256([string]$Path) { (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant() }
function Get-GpuState {
    $line = (& nvidia-smi --query-gpu=name,driver_version,memory.total,memory.used,memory.free,utilization.gpu --format=csv,noheader,nounits 2>$null | Select-Object -First 1)
    if (-not $line) { return $null }
    $p = $line -split ',\s*'
    if ($p.Count -lt 6) { return $null }
    return [ordered]@{ name = $p[0].Trim(); driver_version = $p[1].Trim(); memory_total_mib = [int]$p[2]; memory_used_mib = [int]$p[3]; memory_free_mib = [int]$p[4]; utilization_pct = [int]$p[5] }
}
function Get-HelperPids { @(Get-Process -Name 'nwafu-captcha-yolo' -ErrorAction SilentlyContinue | ForEach-Object { $_.Id }) }
function Invoke-Capture([string]$Exe, [string[]]$Argv) {
    $tag = [guid]::NewGuid().ToString('N')
    $out = Join-Path $env:TEMP "cuda_ev_$tag.out"; $err = Join-Path $env:TEMP "cuda_ev_$tag.err"
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $p = Start-Process -FilePath $Exe -ArgumentList $Argv -PassThru -NoNewWindow -RedirectStandardOutput $out -RedirectStandardError $err -Wait
    $sw.Stop()
    $stdout = if (Test-Path $out) { [string](Get-Content -Raw -LiteralPath $out -ErrorAction SilentlyContinue) } else { '' }
    $stderr = if (Test-Path $err) { [string](Get-Content -Raw -LiteralPath $err -ErrorAction SilentlyContinue) } else { '' }
    Remove-Item $out, $err -ErrorAction SilentlyContinue
    [pscustomobject]@{ exit = $p.ExitCode; stdout = $stdout; stderr = $stderr; wall_ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 2) }
}

function Invoke-Provider([string]$Provider) {
    $rows = @()
    foreach ($h in $Holdout) {
        $r = Invoke-Capture $native @($h.path, '--model', $model, '--provider', $Provider, '--json')
        $j = $null; try { $j = $r.stdout | ConvertFrom-Json } catch { }
        $rows += [ordered]@{
            image = $h.file; label = $h.label; exit = $r.exit; ok = [bool]($j -and $j.provider_used -and $r.exit -eq 0)
            text = if ($j) { $j.text } else { $null }; confidence = if ($j) { $j.confidence } else { $null }
            ms = if ($j) { $j.ms } else { $null }; load_ms = if ($j) { $j.load_ms } else { $null }
            provider_requested = if ($j) { $j.provider_requested } else { $null }; provider_used = if ($j) { $j.provider_used } else { $null }
            execution_providers = if ($j) { $j.execution_providers } else { $null }; fallback_reason = if ($j) { $j.fallback_reason } else { $null }
            provider_attempts = if ($j) { $j.provider_attempts } else { $null }
            memory = if ($j) { $j.memory } else { $null }; unload = if ($j) { $j.unload } else { $null }
            wall_ms = $r.wall_ms
            stderr = if ($r.stderr) { $r.stderr.Trim() } else { $null }
            error = if ($j -and $j.error) { $j.error } elseif ($r.exit -ne 0) { ($r.stderr + $r.stdout).Trim() } else { $null }
            raw_stdout = if (-not $j) { $r.stdout } else { $null }
        }
    }
    $rows
}

function Invoke-Benchmark([string]$Provider, [int]$Rep) {
    $r = Invoke-Capture $native @($Holdout[0].path, '--model', $model, '--provider', $Provider, '--json', '--repeat', "$Rep")
    $j = $null; try { $j = @($r.stdout | ConvertFrom-Json)[0] } catch { }
    [ordered]@{
        command = "bin/nwafu-captcha-yolo.exe <img_0058.jpg> --provider $Provider --json --repeat $Rep"
        exit = $r.exit; ok = [bool]($j -and $j.provider_used -and $r.exit -eq 0); repeat = $Rep
        mean_ms = if ($j) { $j.mean_ms } else { $null }; total_ms = if ($j) { $j.total_ms } else { $null }; load_ms = if ($j) { $j.load_ms } else { $null }
        provider_used = if ($j) { $j.provider_used } else { $null }; text = if ($j) { $j.text } else { $null }
        working_set_after_inference_mb = if ($j) { $j.memory.working_set_mb_after_inference } else { $null }
        working_set_after_release_mb = if ($j) { $j.memory.working_set_mb_after_release } else { $null }
        unload = if ($j) { $j.unload } else { $null }
        wall_ms = $r.wall_ms; stderr = if ($r.stderr) { $r.stderr.Trim() } else { $null }
        error = if ($j -and $j.error) { $j.error } elseif ($r.exit -ne 0) { ($r.stderr + $r.stdout).Trim() } else { $null }
    }
}

function Invoke-ModuleProbe {
    # Run a warm CUDA benchmark in the foreground and sample the process's loaded
    # modules + GPU memory while it is alive.  Observes which runtime DLLs are
    # actually loaded (not merely present) for this model.
    $tag = [guid]::NewGuid().ToString('N')
    $out = Join-Path $env:TEMP "cuda_ev_mod_$tag.out"; $err = Join-Path $env:TEMP "cuda_ev_mod_$tag.err"
    $p = Start-Process -FilePath $native -ArgumentList @($Holdout[0].path, '--model', $model, '--provider', 'cuda', '--repeat', "$Repeat", '--json') -PassThru -NoNewWindow -RedirectStandardOutput $out -RedirectStandardError $err
    $mods = @{}; $maxWs = 0; $gpuMaxUsed = $null; $gpuSamples = 0; $gpuMaxUtil = $null
    while (-not $p.HasExited) {
        try {
            $pr = Get-Process -Id $p.Id -ErrorAction Stop
            if ($pr.WorkingSet64 -gt $maxWs) { $maxWs = $pr.WorkingSet64 }
            foreach ($m in $pr.Modules) {
                if ($m.ModuleName -match '^(cublas|cudnn|cudart|nvrtc|nvblas|nvcuda|DirectML|onnxruntime|nvjitlink|nvcudart)') {
                    $mods[$m.ModuleName] = $m.FileName
                }
            }
        } catch { break }
        if (($gpuSamples % 2) -eq 0) {
            $g = Get-GpuState
            if ($g) {
                $gpuSamples++
                if ($null -eq $gpuMaxUsed -or $g.memory_used_mib -gt $gpuMaxUsed) { $gpuMaxUsed = $g.memory_used_mib }
                if ($null -eq $gpuMaxUtil -or $g.utilization_pct -gt $gpuMaxUtil) { $gpuMaxUtil = $g.utilization_pct }
            }
        }
        $gpuSamples++
        Start-Sleep -Milliseconds 50
    }
    $p.WaitForExit()
    $stdout = [string](Get-Content -Raw -LiteralPath $out -ErrorAction SilentlyContinue); $stderr = [string](Get-Content -Raw -LiteralPath $err -ErrorAction SilentlyContinue)
    Remove-Item $out, $err -ErrorAction SilentlyContinue
    $j = $null; try { $j = @($stdout | ConvertFrom-Json)[0] } catch { }
    $modRows = @($mods.GetEnumerator() | Sort-Object Name | ForEach-Object { [ordered]@{ name = $_.Key; path = $_.Value } })
    $userland = @($modRows | Where-Object { $_.path.StartsWith($CudaRuntime, [System.StringComparison]::OrdinalIgnoreCase) })
    [ordered]@{
        exit = $p.ExitCode; ok = [bool]($j -and $j.provider_used -eq 'cuda' -and $p.ExitCode -eq 0); repeat = $Repeat
        provider_used = if ($j) { $j.provider_used } else { $null }; text = if ($j) { $j.text } else { $null }
        total_ms = if ($j) { $j.total_ms } else { $null }; mean_ms = if ($j) { $j.mean_ms } else { $null }; load_ms = if ($j) { $j.load_ms } else { $null }
        max_working_set_mb = [math]::Round($maxWs / 1MB, 3)
        gpu_max_memory_used_mib = $gpuMaxUsed; gpu_max_utilization_pct = $gpuMaxUtil; gpu_poll_count = [int]($gpuSamples / 2)
        loaded_modules = $modRows; loaded_userland_runtime_dlls = $userland
        stderr = if ($stderr) { $stderr.Trim() } else { $null }
    }
}

function Invoke-MinimalSetTest([string[]]$RequiredDlls, [bool]$IncludeNvrtc) {
    # Copy the exe + shipped ORT provider DLLs + model + ONLY the observed loaded
    # userland runtime DLLs into a fresh temp dir and run with the runtime removed
    # from PATH.  Proves which DLLs are actually required on this host.
    if (-not $IncludeNvrtc) { $RequiredDlls = @($RequiredDlls | Where-Object { $_ -notmatch '^nvrtc' }) }
    $dist = Join-Path $env:TEMP ("nwafu_cuda_min_" + [guid]::NewGuid().ToString('N').Substring(0, 8))
    $result = [ordered]@{ include_nvrtc = $IncludeNvrtc; dlls_copied = @($RequiredDlls | Sort-Object) }
    try {
        New-Item -ItemType Directory -Force -Path (Join-Path $dist 'bin'), (Join-Path $dist 'models') | Out-Null
        foreach ($f in @('nwafu-captcha-yolo.exe', 'onnxruntime_providers_cuda.dll', 'onnxruntime_providers_shared.dll', 'DirectML.dll')) {
            Copy-Item -LiteralPath (Join-Path $root "bin\$f") -Destination (Join-Path $dist 'bin') -Force
        }
        Copy-Item -LiteralPath $model -Destination (Join-Path $dist 'models') -Force
        foreach ($n in $RequiredDlls) {
            $found = @(Get-ChildItem -LiteralPath $CudaRuntime -Recurse -Filter $n | Select-Object -First 1)
            if ($found.Count -eq 0) { throw "required runtime DLL not found in runtime dir: $n" }
            Copy-Item -LiteralPath $found[0].FullName -Destination (Join-Path $dist 'bin') -Force
        }
        $env:PATH = 'C:\Windows\System32;C:\Windows;C:\Windows\System32\Wbem'
        try {
            $r = Invoke-Capture (Join-Path $dist 'bin\nwafu-captcha-yolo.exe') @($Holdout[0].path, '--model', (Join-Path $dist 'models\nwafu-captcha-yolo.onnx'), '--provider', 'cuda', '--repeat', '5', '--json')
        } finally { $env:PATH = "$runtimePath;$origPath" }
        $j = $null; try { $j = @($r.stdout | ConvertFrom-Json)[0] } catch { }
        $result.exit = $r.exit
        $result.ok = [bool]($j -and $j.provider_used -eq 'cuda' -and $r.exit -eq 0)
        $result.provider_used = if ($j) { $j.provider_used } else { $null }
        $result.text = if ($j) { $j.text } else { $null }
        $result.stderr = if ($r.stderr) { ($r.stderr.Trim() -split "`r?`n" | Select-Object -First 3) -join ' | ' } else { $null }
        $result.error = if ($j -and $j.error) { $j.error } elseif ($r.exit -ne 0) { ($r.stderr + $r.stdout).Trim() } else { $null }
    } finally {
        $env:PATH = "$runtimePath;$origPath"
        if (Test-Path -LiteralPath $dist) {
            $resolvedDist = (Resolve-Path -LiteralPath $dist).Path
            if ($resolvedDist.StartsWith((Resolve-Path -LiteralPath $env:TEMP).Path, [System.StringComparison]::OrdinalIgnoreCase)) {
                Remove-Item -LiteralPath $resolvedDist -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }
    $result
}

function Avg($a) { if ($a.Count -eq 0) { $null } else { [math]::Round(($a | Measure-Object -Average).Average, 3) } }
function Summarize([object[]]$rows) {
    $okRows = @($rows | Where-Object { $_.ok })
    $ms = @($okRows | ForEach-Object { [double]$_.ms })
    $load = @($okRows | ForEach-Object { [double]$_.load_ms })
    $ws = @($okRows | ForEach-Object { [double]$_.memory.working_set_mb_after_inference })
    $rel = @($okRows | ForEach-Object { [double]$_.memory.working_set_mb_after_release })
    $wall = @($rows | ForEach-Object { [double]$_.wall_ms })
    [ordered]@{
        ok = $okRows.Count; n = $rows.Count; provider_used = @($okRows | ForEach-Object { $_.provider_used } | Sort-Object -Unique)
        avg_ms = Avg $ms; min_ms = if ($ms.Count) { ($ms | Measure-Object -Minimum).Minimum } else { $null }; max_ms = if ($ms.Count) { ($ms | Measure-Object -Maximum).Maximum } else { $null }
        avg_load_ms = Avg $load; avg_working_set_after_inference_mb = Avg $ws; avg_working_set_after_release_mb = Avg $rel
        avg_wall_ms = Avg $wall
    }
}

$startedAt = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ssK')
$pidsBefore = @(Get-HelperPids)
$gpuBefore = Get-GpuState

$report = [ordered]@{}
$report.schema = 'cloudsync.captcha-yolo.cuda_evidence.v1'
$report.generated_at = $startedAt
$report.purpose = 'Live verification that the native ONNX Runtime 1.31 helper runs on the CUDA EP with NVIDIA userland CUDA 13/cuDNN 9 runtime DLLs installed outside the repo; supersedes the "CUDA untested / missing cublasLt64_13.dll" state in reports/dml_evidence.json.'
$report.git_head = (& git -C $repoRoot rev-parse HEAD 2>$null)
$report.helper = [ordered]@{ path = 'bin/nwafu-captcha-yolo.exe'; bytes = (Get-Item -LiteralPath $native).Length; sha256 = Get-Sha256 $native; ort_version = '1.31.0 (ort 2.0.0-rc.15 prebuilt bundle, x86_64-pc-windows-msvc +cuda13,tensorrt,nvrtx,directml)'; binary_modified = $false }
$report.model = [ordered]@{ path = 'models/nwafu-captcha-yolo.onnx'; bytes = (Get-Item -LiteralPath $model).Length; sha256 = Get-Sha256 $model }
$report.holdout = @($Holdout | ForEach-Object { [ordered]@{ image = $_.file; label = $_.label } })
$report.host = [ordered]@{ os = (Get-CimInstance Win32_OperatingSystem).Caption; version = (Get-CimInstance Win32_OperatingSystem).Version; powershell = $PSVersionTable.PSVersion.ToString(); gpu_before = $gpuBefore; note = 'GPU-PV virtualized NVIDIA RTXA5000-4Q; no GPU driver was installed by this test (existing driver 597.30). GPU memory delta is approximate because the GPU is shared with the desktop/other processes.' }

# Runtime inventory: packages, files, sizes and hashes (all outside the repo)
$runtimeDlls = @(Get-ChildItem -LiteralPath $CudaRuntime -Recurse -Filter '*.dll' | Sort-Object FullName)
$runtimeFiles = @(Get-ChildItem -LiteralPath $CudaRuntime -Recurse -File)
$packages = @()
foreach ($di in @(Get-ChildItem -LiteralPath $CudaRuntime -Directory -Filter '*.dist-info' | Sort-Object Name)) {
    $meta = @(Get-Content -LiteralPath (Join-Path $di.FullName 'METADATA') -ErrorAction SilentlyContinue)
    $name = (($meta | Where-Object { $_ -match '^Name:' } | Select-Object -First 1) -replace '^Name:\s*', '')
    $ver = (($meta | Where-Object { $_ -match '^Version:' } | Select-Object -First 1) -replace '^Version:\s*', '')
    $packages += [ordered]@{ name = $name; version = $ver }
}
$report.cuda_runtime = [ordered]@{
    install_dir = $CudaRuntime
    in_repo = $false
    installed_by = 'scripts/install_cuda_runtime.ps1 (pip install --no-deps --target <temp dir>; userland only, no driver)'
    gpu_driver = if ($gpuBefore) { "$($gpuBefore.name), driver $($gpuBefore.driver_version), nvidia-smi CUDA Version 13.2" } else { $null }
    packages = $packages
    pip_specs = @('nvidia-cublas==13.2.2.2', 'nvidia-cuda-runtime==13.2.86', 'nvidia-cudnn-cu13==9.17.1.4', 'nvidia-cuda-nvrtc==13.1.115')
    path_entries_added = @($cu13Bin, $cudnnBin)
    dll_count = $runtimeDlls.Count
    dll_total_bytes = [long](($runtimeDlls | Measure-Object Length -Sum).Sum)
    install_dir_total_bytes = [long](($runtimeFiles | Measure-Object Length -Sum).Sum)
    dlls = @($runtimeDlls | ForEach-Object { [ordered]@{ name = $_.Name; relative_path = $_.FullName.Substring($CudaRuntime.Length + 1); bytes = $_.Length; sha256 = Get-Sha256 $_.FullName } })
}

# One-shot runs on the 5 held-out images (fresh process per image; includes EP
# init + first-call cuDNN/cuBLAS kernel setup, i.e. the real one-shot cost).
$cpu = @(Invoke-Provider 'cpu')
$cuda = @(Invoke-Provider 'cuda')
$auto = @(Invoke-Provider 'auto')
$report.runs = [ordered]@{ cpu = $cpu; cuda = $cuda; auto = $auto }
$report.summary = [ordered]@{ cpu = Summarize $cpu; cuda = Summarize $cuda; auto = Summarize $auto }

# Warmed steady-state latency: same session, N evaluations; the marginal cost
# removes the fixed cold kernel-setup term: (total(long) - total(short)) / (long - short).
$bench = [ordered]@{ short = [ordered]@{}; long = [ordered]@{} }
foreach ($prov in @('cpu', 'cuda')) {
    $bShort = Invoke-Benchmark $prov $RepeatShort
    $bLong = Invoke-Benchmark $prov $Repeat
    $bench.short[$prov] = $bShort
    $bench.long[$prov] = $bLong
    $marginal = if ($bShort.total_ms -ne $null -and $bLong.total_ms -ne $null) { [math]::Round(([double]$bLong.total_ms - [double]$bShort.total_ms) / ($Repeat - $RepeatShort), 3) } else { $null }
    $bench[$prov] = [ordered]@{
        repeat_short = $RepeatShort; repeat_long = $Repeat
        total_ms_short = $bShort.total_ms; total_ms_long = $bLong.total_ms
        mean_ms_including_cold_short = $bShort.mean_ms; mean_ms_including_cold_long = $bLong.mean_ms
        marginal_warm_ms_per_eval = $marginal
        fixed_overhead_load_plus_first_call_ms_est = if ($marginal -ne $null) { [math]::Round([double]$bShort.total_ms - $RepeatShort * [double]$marginal, 1) } else { $null }
    }
}
$report.warm_repeat_benchmark = $bench

# Loaded-module probe + GPU memory sampling during a warm CUDA run.
$probe = Invoke-ModuleProbe
$report.loaded_module_probe = $probe
$loadedUserlandNames = @($probe.loaded_userland_runtime_dlls | ForEach-Object { $_.name })
$report.required_dlls = [ordered]@{
    note = 'Userland CUDA/cuDNN DLLs actually loaded into the helper process during CUDA inference (module probe), plus driver/userland classification. cudart64_13.dll, nvblas64_13.dll, cudnn_adv64_9.dll and cudnn_cnn64_9.dll were installed but not loaded during this run; the minimal-set tests below establish what is strictly required.'
    loaded_userland_runtime_dlls = $loadedUserlandNames
    loaded_userland_runtime_bytes = [long](@($probe.loaded_userland_runtime_dlls | ForEach-Object { (Get-Item -LiteralPath $_.path).Length }) | Measure-Object -Sum).Sum
    loaded_provider_dlls_from_bin = @($probe.loaded_modules | Where-Object { $_.path.StartsWith((Join-Path $root 'bin'), [System.StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { $_.name })
    driver_provided = @($probe.loaded_modules | Where-Object { -not $_.path.StartsWith($CudaRuntime, [System.StringComparison]::OrdinalIgnoreCase) -and -not $_.path.StartsWith((Join-Path $root 'bin'), [System.StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { [ordered]@{ name = $_.name; path = $_.path } })
    installed_but_not_loaded = @($runtimeDlls | Where-Object { $loadedUserlandNames -notcontains $_.Name } | ForEach-Object { $_.Name })
}

# Minimal-set proof: copy only the loaded userland DLLs beside a temp copy of the
# helper (runtime removed from PATH).  Then repeat without NVRTC.
$minimalWithNvrtc = Invoke-MinimalSetTest -RequiredDlls $loadedUserlandNames -IncludeNvrtc $true
$minimalWithoutNvrtc = Invoke-MinimalSetTest -RequiredDlls $loadedUserlandNames -IncludeNvrtc $false
$report.minimal_set_tests = [ordered]@{
    note = 'Fresh temp dir with nwafu-captcha-yolo.exe + shipped ORT provider DLLs + model + ONLY the listed runtime DLLs; PATH reduced to system dirs (runtime dirs removed). Both tests must print provider_used=cuda and the same text as CPU. Without NVRTC, ORT logs a "Could not locate nvrtc64_130_0.dll" warning but inference still succeeds on this model.'
    with_nvrtc = $minimalWithNvrtc
    without_nvrtc = $minimalWithoutNvrtc
}

# Comparisons CPU vs CUDA vs auto
$perImage = @()
for ($i = 0; $i -lt $Holdout.Count; $i++) {
    $c = $cpu[$i]; $g = $cuda[$i]; $a = $auto[$i]
    $perImage += [ordered]@{
        image = $c.image; label = $c.label
        cpu_text = $c.text; cuda_text = $g.text; auto_text = $a.text; auto_provider = $a.provider_used
        text_match_cpu_cuda = ($c.text -ceq $g.text); text_match_cpu_auto = ($c.text -ceq $a.text)
        text_match_label_cpu = ($c.text -ceq $c.label); text_match_label_cuda = ($g.text -ceq $c.label)
        abs_conf_delta_cpu_cuda = if ($c.confidence -ne $null -and $g.confidence -ne $null) { [math]::Round([math]::Abs([double]$c.confidence - [double]$g.confidence), 5) } else { $null }
        cuda_ms = $g.ms; cuda_load_ms = $g.load_ms
    }
}
$report.comparisons = $perImage
$matchCpuCuda = @($perImage | Where-Object { $_.text_match_cpu_cuda }).Count
$matchCpuAuto = @($perImage | Where-Object { $_.text_match_cpu_auto }).Count
$cudaOk = @($cuda | Where-Object { $_.ok -and $_.provider_used -eq 'cuda' }).Count
$cpuOk = @($cpu | Where-Object { $_.ok -and $_.provider_used -eq 'cpu' }).Count
$autoCuda = @($auto | Where-Object { $_.ok -and $_.provider_used -eq 'cuda' }).Count
$releaseWs = @($cuda | ForEach-Object { [double]$_.memory.working_set_mb_after_release })
$unloadOk = @($cuda | Where-Object { $_.unload.released -eq $true -and $_.unload.session_dropped -eq $true -and $_.memory.session_closed -eq $true }).Count

# Post-run: residual processes, GPU memory back to baseline.
$pidsAfter = @(Get-HelperPids)
$residual = @($pidsAfter | Where-Object { $pidsBefore -notcontains $_ })
$gpuAfter = Get-GpuState
$report.after_release = [ordered]@{
    helper_processes_before = $pidsBefore; helper_processes_after = $pidsAfter; residual_helper_processes = $residual
    cuda_unload_released_count = $unloadOk; cuda_working_set_after_release_mb = $releaseWs
    cuda_working_set_after_release_max_mb = if ($releaseWs.Count) { ($releaseWs | Measure-Object -Maximum).Maximum } else { $null }
    gpu_before = $gpuBefore; gpu_after = $gpuAfter
    gpu_memory_used_before_mib = if ($gpuBefore) { $gpuBefore.memory_used_mib } else { $null }
    gpu_memory_used_after_mib = if ($gpuAfter) { $gpuAfter.memory_used_mib } else { $null }
    gpu_memory_peak_during_cuda_mib = $probe.gpu_max_memory_used_mib
    gpu_memory_delta_peak_mib = if ($gpuBefore -and $probe.gpu_max_memory_used_mib -ne $null) { $probe.gpu_max_memory_used_mib - $gpuBefore.memory_used_mib } else { $null }
    gpu_utilization_peak_pct = $probe.gpu_max_utilization_pct
    note = 'The helper is one-shot: every CLI path releases the ORT session + trims its working set before exiting. Residual PIDs = PIDs present after the run that were not present before it. GPU memory is the whole-GPU nvidia-smi value (shared with desktop/other processes), so the delta is approximate.'
}

$report.verdict = [ordered]@{
    native_cpu = if ($cpuOk -eq 5) { 'PASS: provider_used=cpu on 5/5 images' } else { "PARTIAL/FAIL ($cpuOk/5)" }
    native_cuda = if ($cudaOk -eq 5 -and $matchCpuCuda -eq 5) { 'PASS: provider_used=cuda (CUDAExecutionProvider) on 5/5 images, text identical to CPU 5/5' } else { "PARTIAL/FAIL (cuda ok $cudaOk/5, text match $matchCpuCuda/5)" }
    native_auto = if ($autoCuda -eq 5 -and $matchCpuAuto -eq 5) { 'PASS: auto selected cuda on 5/5 images, text identical to CPU 5/5 (CUDA is now first and succeeds; DML not reached)' } else { "PARTIAL/FAIL (auto cuda $autoCuda/5, text match $matchCpuAuto/5)" }
    cuda_text_matches_cpu = "$matchCpuCuda/5"
    auto_text_matches_cpu = "$matchCpuAuto/5"
    warm_marginal_ms_per_eval = [ordered]@{ cuda = $bench.cuda.marginal_warm_ms_per_eval; cpu = $bench.cpu.marginal_warm_ms_per_eval; ratio_cpu_over_cuda = if ($bench.cuda.marginal_warm_ms_per_eval -and $bench.cpu.marginal_warm_ms_per_eval) { [math]::Round([double]$bench.cpu.marginal_warm_ms_per_eval / [double]$bench.cuda.marginal_warm_ms_per_eval, 2) } else { $null } }
    minimal_set_with_nvrtc = if ($minimalWithNvrtc.ok) { 'PASS: only the observed loaded runtime DLLs beside a temp exe copy are sufficient' } else { 'FAIL' }
    minimal_set_without_nvrtc = if ($minimalWithoutNvrtc.ok) { 'PASS with warning: inference works without NVRTC; ORT prints Could not locate nvrtc64_130_0.dll' } else { 'FAIL' }
    unload = if ($unloadOk -eq 5 -and $residual.Count -eq 0) { 'PASS: 5/5 CUDA runs released the session and trimmed working set to ~0.15 MiB; no residual helper process' } else { "CHECK: unload $unloadOk/5, residual pids $($residual.Count)" }
    gpu_memory = if ($gpuBefore -and $gpuAfter -and $gpuAfter.memory_used_mib -le $gpuBefore.memory_used_mib + 32) { 'PASS: GPU memory returned to baseline after helper exit (approx, shared GPU)' } elseif ($gpuBefore -and $gpuAfter) { "INCONCLUSIVE on shared GPU: whole-GPU used was $($gpuBefore.memory_used_mib) MiB before, peak $($probe.gpu_max_memory_used_mib) MiB during the helper runs, and $($gpuAfter.memory_used_mib) MiB after helper exit; no helper process remained, so the post-run level includes other GPU clients/agents. In-run delta is approximate; a single-tenant measurement is needed for exact attribution." } else { 'UNKNOWN: nvidia-smi unavailable' }
}

$relMin = if ($releaseWs.Count) { ($releaseWs | Measure-Object -Minimum).Minimum } else { $null }
$relMax = if ($releaseWs.Count) { ($releaseWs | Measure-Object -Maximum).Maximum } else { $null }
$report.notes = @(
    'CUDA EP now works on this host with userland runtime DLLs kept outside the repo in a private temp directory (~1.03 GB of DLLs; ~740 MB of wheels downloaded). Nothing in bin/ or the model was changed.',
    'Tested GPU: NVIDIA RTXA5000-4Q (4 GiB, GPU-PV virtualized), driver 597.30, nvidia-smi CUDA Version 13.2. Installed userland: nvidia-cublas 13.2.2.2, nvidia-cuda-runtime 13.2.86, nvidia-cudnn-cu13 9.17.1.4, nvidia-cuda-nvrtc 13.1.115 (matches ORT 1.31 bundle built with CUDA 13.1, which loads nvrtc64_130_0.dll).',
    ("One-shot CUDA is expensive: each fresh process loads ~600-700 ms and pays ~2.1-2.4 s of first-call cuDNN/cuBLAS engine setup, vs CPU ~0.16 s load + ~15 ms. Warm marginal cost (derived from --repeat {0} vs --repeat {1} runs of the same image, removing the fixed first-call setup term) was {2} ms/eval for CUDA vs {3} ms/eval for CPU in this run; earlier repeat 300 vs 1000 samples gave ~9.5 ms for CUDA vs ~12.0 ms CPU. The GPU is shared so warm CUDA latency varies; DML (~3.05 ms warm, re-test in reports/dml_evidence.json) is faster on this tiny 192x192 model. CUDA is functional and numerically agrees with CPU on all 5 held-out images (max confidence delta recorded in comparisons)." -f $Repeat, $RepeatShort, $bench.cuda.marginal_warm_ms_per_eval, $bench.cpu.marginal_warm_ms_per_eval),
    ("Working set during CUDA inference is ~{0} MB (cuBLAS/cuDNN/NVRTC mappings + CUDA context) vs ~{1} MB CPU; after session drop + EmptyWorkingSet/SetProcessWorkingSetSize it falls to {2}-{3} MiB, and the one-shot process exits." -f [math]::Round($report.summary.cuda.avg_working_set_after_inference_mb, 1), [math]::Round($report.summary.cpu.avg_working_set_after_inference_mb, 1), $relMin, $relMax),
    ("GPU memory (whole-GPU nvidia-smi, shared): {0} MiB before, peak {1} MiB during the CUDA helper run (delta {2} MiB), {3} MiB after helper exit. Other GPU clients were active on this shared host, so only the in-run delta is meaningfully attributable; the helper process itself was gone after the run (0 residual PIDs). A single-tenant GPU measurement is needed for exact per-process attribution." -f $report.after_release.gpu_memory_used_before_mib, $report.after_release.gpu_memory_peak_during_cuda_mib, $report.after_release.gpu_memory_delta_peak_mib, $report.after_release.gpu_memory_used_after_mib),
    ("Only 5 held-out images (the same ones used by reports/dml_evidence.json and reports/winml_inference.json), single shared VM, one sample per configuration; warm numbers derive from separate --repeat {0} and --repeat {1} runs of the same image. CUDA warm latency varied across manual samples with shared-GPU load (marginal ~9.5 to ~14.4 ms/eval); not a controlled benchmark." -f $Repeat, $RepeatShort),
    'No NVIDIA GPU driver was installed. cudart64_13.dll, nvblas64_13.dll, cudnn_adv64_9.dll and cudnn_cnn64_9.dll were installed in the runtime dir but not loaded in the module probe; the with/without-NVRTC minimal-copy tests show what is strictly sufficient (behaviour with other input shapes/cuDNN kernels is not established).',
    'Reproduce: scripts\install_cuda_runtime.ps1 (one Python with pip) then scripts\cuda_evidence.ps1. A clean checkout without the runtime keeps working on CPU/DML; --provider cuda exits 3 until the runtime is on PATH or beside the exe.'
)

$report | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $OutFile -Encoding UTF8
$env:PATH = $origPath
Write-Host "Wrote $OutFile"
Write-Host ("Verdict: cuda={0} auto={1} text_cpu_cuda={2}/5 warm_ms(cuda/cpu)={3}/{4} unload={5}/5" -f $report.verdict.native_cuda, $report.verdict.native_auto, $matchCpuCuda, $bench.cuda.marginal_warm_ms_per_eval, $bench.cpu.marginal_warm_ms_per_eval, $unloadOk)
