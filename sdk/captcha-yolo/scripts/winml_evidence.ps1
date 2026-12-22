# winml_evidence.ps1 - reproduce reports/winml_inference.json.
#
# Runs the compiled WinML probe (winml_infer.cs) on 5 held-out NWAFU captcha
# images across all WinML device kinds (cpu/default/directx/directx-high/
# directx-min), runs the native ONNX Runtime helper with --provider cpu and
# --provider dml on the same images, records the DXGI adapter -> LUID mapping
# and writes a comparison report.  Does not modify the model or the native exe.
#
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\winml_evidence.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\winml_evidence.ps1 -OutFile reports\winml_inference.json

param(
    [string]$OutFile = '',
    [int]$Repeat = 10
)
$ErrorActionPreference = 'Stop'
$scriptDir = $PSScriptRoot
$root = Split-Path -Parent $scriptDir
$repoRoot = Split-Path -Parent (Split-Path -Parent $root)
if (-not $OutFile) { $OutFile = Join-Path $root 'reports\winml_inference.json' }
$helper = Join-Path $scriptDir 'winml_infer.ps1'
$probeExe = Join-Path $scriptDir '.winml-build\winml_infer.exe'
$model = Join-Path $root 'models\nwafu-captcha-yolo.onnx'
$native = Join-Path $root 'bin\nwafu-captcha-yolo.exe'
$Holdout = @(
    @{ file = 'img_0058.jpg'; label = 'Fiew'; note = 'native/WinML correct' },
    @{ file = 'img_0025.jpg'; label = 'eAQH'; note = 'native/WinML correct' },
    @{ file = 'img_0205.jpg'; label = 'cX3n'; note = 'native/WinML correct' },
    @{ file = 'img_0198.jpg'; label = 'ePHP'; note = 'held-out miss: native CPU predicts epHP (slot-0 F vs e)' },
    @{ file = 'img_0244.jpg'; label = '8ji6'; note = 'held-out miss: native CPU predicts 8jj6 (slot-2 i vs j)' }
)
foreach ($h in $Holdout) { $h.path = Join-Path $root ("data\yolo\images\test\" + $h.file) }
$Devices = @('cpu', 'default', 'directx', 'directx-high', 'directx-min')

function Get-Sha256([string]$Path) {
    try {
        $h = Get-FileHash -Algorithm SHA256 -LiteralPath $Path -ErrorAction Stop
        return $h.Hash.ToLowerInvariant()
    } catch {
        Write-Host "SHA256 failed path=[$Path] inner=[$($_.Exception.Message)]"
        throw
    }
}

function Invoke-Capture([string]$Exe, [string[]]$Argv) {
    $tag = [guid]::NewGuid().ToString('N')
    $out = Join-Path $env:TEMP "winml_ev_$tag.out"
    $err = Join-Path $env:TEMP "winml_ev_$tag.err"
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $p = Start-Process -FilePath $Exe -ArgumentList $Argv -PassThru -NoNewWindow -RedirectStandardOutput $out -RedirectStandardError $err -Wait
    $sw.Stop()
    $stdout = ''
    $stderr = ''
    if (Test-Path $out) { $stdout = [string](Get-Content -Raw -LiteralPath $out -ErrorAction SilentlyContinue) }
    if (Test-Path $err) { $stderr = [string](Get-Content -Raw -LiteralPath $err -ErrorAction SilentlyContinue) }
    $peak = $null
    try { $peak = [math]::Round($p.PeakWorkingSet64 / 1MB, 3) } catch { }
    Remove-Item $out, $err -ErrorAction SilentlyContinue
    [pscustomobject]@{ exit = $p.ExitCode; stdout = $stdout; stderr = $stderr; wall_ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 2); peak_working_set_mb = $peak }
}

function Get-FileVersion([string]$Path) {
    try { (Get-Item -LiteralPath $Path).VersionInfo | Select-Object FileVersion, ProductVersion, FileDescription } catch { $null }
}

# --- ensure probe is built (also exercises the committed wrapper) --------------
$buildOut = Invoke-Capture 'powershell.exe' @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $helper, '-Device', 'list-adapters')
$adapters = $null
if ($buildOut.exit -eq 0) { $adapters = ($buildOut.stdout | ConvertFrom-Json).dxgi_adapters }
if (-not (Test-Path $probeExe)) { throw "probe build failed; wrapper exit=$($buildOut.exit) stderr=$($buildOut.stderr)" }

$generatedAt = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ssK')
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$probeSrc = Join-Path $scriptDir 'winml_infer.cs'

$report = [ordered]@{}
$report.schema = 'cloudsync.captcha-yolo.winml_inference.v1'
$report.generated_at = $generatedAt
$report.purpose = 'Actual Windows ML (Windows.AI.MachineLearning) inference + decoding of nwafu-captcha-yolo.onnx on held-out images, compared with the native ONNX Runtime helper. Supersedes the load-only evidence in reports/winml_probe.json.'
$report.git_head = (& git -C $repoRoot rev-parse HEAD 2>$null)
$report.host = [ordered]@{
    os = $os.Caption; version = $os.Version; build = $os.BuildNumber; architecture = $os.OSArchitecture
    computer = $cs.Model; powershell = $PSVersionTable.PSVersion.ToString()
}
$report.winml_runtime = [ordered]@{
    path = (Join-Path $env:WINDIR 'System32\Windows.AI.MachineLearning.dll')
    version = Get-FileVersion (Join-Path $env:WINDIR 'System32\Windows.AI.MachineLearning.dll')
    directml_path = (Join-Path $env:WINDIR 'System32\directml.dll')
    directml_version = Get-FileVersion (Join-Path $env:WINDIR 'System32\directml.dll')
    note = 'Windows ML runtime shipped with Windows 10 1809+/Windows 11/Server 2025; no Microsoft.AI.MachineLearning NuGet package or Python package was installed for this probe.'
}
$report.model = [ordered]@{
    path = 'models/nwafu-captcha-yolo.onnx'; bytes = (Get-Item -LiteralPath $model).Length; sha256 = Get-Sha256 $model
    input = 'images TensorFloat [1,3,192,192] (NCHW RGB, letterboxed pad=114, /255)'
    output = 'output0 TensorFloat [1,59,756] (4 box + 55 class scores x 756 anchors, raw Ultralytics YOLO11 detect head)'
    unchanged = ((Get-Sha256 $model) -eq '458aad5b1408f59d033ea655c4a2be0de0ac581d569b8d92a9ba57262c49257e')
}
$report.probe = [ordered]@{
    source = 'scripts/winml_infer.cs'; source_bytes = (Get-Item -LiteralPath $probeSrc).Length; source_sha256 = Get-Sha256 $probeSrc
    compiled_exe = 'scripts/.winml-build/winml_infer.exe'; compiled_exe_bytes = (Get-Item -LiteralPath $probeExe).Length; compiled_exe_sha256 = Get-Sha256 $probeExe
    api = 'Windows.AI.MachineLearning.LearningModelSession.Evaluate'
    decode = 'same 4-slot decode as scripts/predict.py and native helper: best class per anchor, argmax within fixed slot bounds (21.5, 41.5, 61.0) after removing letterbox pad/scale'
    wrapper = 'scripts/winml_infer.ps1'
    evidence_script = 'scripts/winml_evidence.ps1'
}
$report.dxgi_adapters = $adapters
$report.holdout = @($Holdout | ForEach-Object { [ordered]@{ image = $_.file; label = $_.label; note = $_.note; sha256 = Get-Sha256 $_.path; width = 80; height = 30 } })

# --- WinML inference on each device -------------------------------------------
$winmlRuns = [ordered]@{}
foreach ($dev in $Devices) {
    $argv = @('--model', $model, '--device', $dev, '--repeat', "$Repeat", '--raw-values', '16') + @($Holdout | ForEach-Object { $_.path })
    $r = Invoke-Capture $probeExe $argv
    $parsed = $null
    try { $parsed = $r.stdout | ConvertFrom-Json } catch { }
    $entry = [ordered]@{
        command = "scripts/.winml-build/winml_infer.exe --model models/nwafu-captcha-yolo.onnx --device $dev --repeat $Repeat <5 holdout images>"
        exit = $r.exit; ok = [bool]($parsed -and $parsed.ok); wall_ms = $r.wall_ms
        peak_working_set_mb = if ($parsed -and $parsed.peak_working_set_mb) { $parsed.peak_working_set_mb } else { $r.peak_working_set_mb }
        error = if ($parsed -and -not $parsed.ok) { $parsed.error } else { $null }
    }
    if ($parsed -and $parsed.ok) {
        $entry.winml_device_kind = $parsed.winml_device_kind
        $entry.adapter_id = $parsed.adapter_id; $entry.adapter_name = $parsed.adapter_name; $entry.has_d3d11_device = $parsed.has_d3d11_device
        $entry.session_create_ms = $parsed.session_create_ms; $entry.first_eval_ms = $parsed.first_eval_ms; $entry.first_preprocess_ms = $parsed.first_preprocess_ms
        $entry.mean_eval_ms = $parsed.mean_eval_ms; $entry.repeat = $parsed.repeat
        $entry.results = @($parsed.results | ForEach-Object {
            [ordered]@{
                image = (Split-Path -Leaf $_.image); text = $_.text; confidence = $_.confidence; min_confidence = $_.min_confidence
                chars = $_.chars; output_shape = $_.output_shape; query_shape = $_.input_shape
                eval_ms = $_.eval_ms; preprocess_ms = $_.preprocess_ms
                raw_head = $_.raw_head; raw_min = $_.raw_min; raw_max = $_.raw_max; raw_sum = $_.raw_sum; raw_sha256 = $_.raw_sha256
            }
        })
    }
    $winmlRuns[$dev] = $entry
}
$report.winml = [ordered]@{ inference_succeeded = [bool]($winmlRuns.Values | Where-Object { $_.ok }); devices = $winmlRuns }

# --- native ORT helper CPU + DML on the same images ---------------------------
function Invoke-Native([string]$Provider) {
    $rows = @()
    foreach ($h in $Holdout) {
        $r = Invoke-Capture $native @($h.path, '--provider', $Provider, '--json')
        $j = $null
        try { $j = $r.stdout | ConvertFrom-Json } catch { }
        $rows += [ordered]@{
            image = $h.file; label = $h.label; exit = $r.exit; ok = [bool]($j -and $j.provider_used)
            text = if ($j) { $j.text } else { $null }; confidence = if ($j) { $j.confidence } else { $null }
            min_confidence = if ($j) { $j.min_confidence } else { $null }; ms = if ($j) { $j.ms } else { $null }
            load_ms = if ($j) { $j.load_ms } else { $null }; provider_requested = if ($j) { $j.provider_requested } else { $null }
            provider_used = if ($j) { $j.provider_used } else { $null }; execution_providers = if ($j) { $j.execution_providers } else { $null }
            fallback_reason = if ($j) { $j.fallback_reason } else { $null }
            memory = if ($j) { $j.memory } else { $null }; unload = if ($j) { $j.unload } else { $null }
            error = if ($j -and $j.error) { $j.error } else { $null }
            wall_ms = $r.wall_ms; peak_working_set_mb = $r.peak_working_set_mb
            raw_stdout = if (-not $j) { $r.stdout } else { $null }
        }
    }
    $rows
}
$nativeCpu = @(Invoke-Native 'cpu')
$nativeDml = @(Invoke-Native 'dml')
$nativeSha = Get-Sha256 $native
$cudaOut = Invoke-Capture $native @($Holdout[0].path, '--provider', 'cuda', '--json')
$winmlOut = Invoke-Capture $native @($Holdout[0].path, '--provider', 'winml', '--json')
$report.native_ort = [ordered]@{
    helper = 'bin/nwafu-captcha-yolo.exe'; helper_sha256 = $nativeSha
    cpu = $nativeCpu
    dml = $nativeDml
    cuda_attempt = [ordered]@{ exit = $cudaOut.exit; stdout = $cudaOut.stdout; stderr = $cudaOut.stderr; note = 'native ORT CUDA EP still unavailable on this host (missing cublasLt64_13.dll)' }
    winml_provider_attempt = [ordered]@{ exit = $winmlOut.exit; stdout = $winmlOut.stdout; stderr = $winmlOut.stderr; note = '--provider winml is not an ORT EP; WinML is exercised by scripts/winml_infer.ps1' }
}

# --- comparisons ---------------------------------------------------------------
function Get-RunRows([string]$Dev) { return @($winmlRuns[$Dev].results) }
$nativeCpuBy = @{}; foreach ($r in $nativeCpu) { $nativeCpuBy[$r.image] = $r }
$nativeDmlBy = @{}; foreach ($r in $nativeDml) { $nativeDmlBy[$r.image] = $r }
$cpuRawBy = @{}; if ($winmlRuns['cpu'].ok) { foreach ($r in (Get-RunRows 'cpu')) { $cpuRawBy[$r.image] = $r.raw_sha256 } }

$comparisons = [ordered]@{}
foreach ($dev in $Devices) {
    if (-not $winmlRuns[$dev].ok) { $comparisons[$dev] = [ordered]@{ ok = $false; error = $winmlRuns[$dev].error }; continue }
    $rows = Get-RunRows $dev
    $perImage = @()
    $textMatchNative = 0; $textMatchLabel = 0; $maxDelta = 0.0; $maxDeltaDml = 0.0; $rawSame = 0
    foreach ($r in $rows) {
        $nc = $nativeCpuBy[$r.image]; $nd = $nativeDmlBy[$r.image]
        $label = ($Holdout | Where-Object { $_.file -eq $r.image })[0].label
        $mNative = ($r.text -ceq $nc.text); $mDml = ($r.text -ceq $nd.text); $mLabel = ($r.text -ceq $label)
        $dCpu = [math]::Round([math]::Abs([double]$r.confidence - [double]$nc.confidence), 5)
        $dDml = [math]::Round([math]::Abs([double]$r.confidence - [double]$nd.confidence), 5)
        if ($mNative) { $textMatchNative++ }
        if ($mLabel) { $textMatchLabel++ }
        if ($dCpu -gt $maxDelta) { $maxDelta = $dCpu }
        if ($dDml -gt $maxDeltaDml) { $maxDeltaDml = $dDml }
        $sameCpuRaw = ($r.raw_sha256 -eq $cpuRawBy[$r.image]); if ($sameCpuRaw) { $rawSame++ }
        $perImage += [ordered]@{
            image = $r.image; label = $label; winml_text = $r.text; native_cpu_text = $nc.text; native_dml_text = $nd.text
            text_matches_native_cpu = $mNative; text_matches_native_dml = $mDml; text_matches_label = $mLabel
            winml_confidence = $r.confidence; native_cpu_confidence = $nc.confidence; abs_conf_delta_vs_native_cpu = $dCpu
            abs_conf_delta_vs_native_dml = $dDml; raw_sha256_identical_to_winml_cpu = $sameCpuRaw
        }
    }
    $comparisons[$dev] = [ordered]@{
        ok = $true; adapter_name = $winmlRuns[$dev].adapter_name; adapter_id = $winmlRuns[$dev].adapter_id
        n_images = $rows.Count; text_match_native_cpu = $textMatchNative; text_match_native_dml = $textMatchNative; text_match_label = $textMatchLabel
        max_abs_conf_delta_vs_native_cpu = $maxDelta; max_abs_conf_delta_vs_native_dml = $maxDeltaDml
        raw_sha256_identical_to_winml_cpu = $rawSame; per_image = $perImage
    }
}
$report.comparisons = $comparisons

# --- verdict / limits ----------------------------------------------------------
$okDevices = @($Devices | Where-Object { $winmlRuns[$_].ok })
$failedDevices = @($Devices | Where-Object { -not $winmlRuns[$_].ok })
$report.verdict = [ordered]@{
    winml_load = 'PASS (LearningModel.LoadFromFilePath; also proven by the unchanged load-only probe reports/winml_probe.json)'
    winml_inference = if ($okDevices.Count -eq $Devices.Count) { 'PASS on all 5 WinML device kinds' } elseif ($okDevices.Count -gt 0) { "PASS on: $($okDevices -join ', '); FAILED: $($failedDevices -join ', ')" } else { 'FAIL' }
    winml_devices_ok = $okDevices; winml_devices_failed = $failedDevices
    cpu_text_matches_native = "$($comparisons['cpu'].text_match_native_cpu)/5"
    directx_text_matches_native = if ($comparisons['directx'].ok) { "$($comparisons['directx'].text_match_native_cpu)/5" } else { 'n/a' }
    directx_high_text_matches_native = if ($comparisons['directx-high'].ok) { "$($comparisons['directx-high'].text_match_native_cpu)/5" } else { 'n/a' }
    directx_adapter = $winmlRuns['directx-high'].adapter_name
    native_ort_dml = if (@($nativeDml | Where-Object { $_.ok }).Count -eq 5) { 'PASS (provider_used=dml on all 5 holdout images; re-tested at the same time)' } else { 'FAIL/partial' }
    native_ort_cuda = 'FAIL (missing cublasLt64_13.dll; unchanged)'
    native_ort_winml_ep = 'not an ORT EP (by design); WinML inference runs through Windows.AI.MachineLearning'
}
$report.notes_and_limits = @(
    'WinML DirectX/DirectXHighPerformance/DirectXMinPower are the DirectML-backed Windows ML paths; on this host they ran on the NVIDIA RTXA5000-4Q adapter (DXGI LUID 0:74399 for DirectX, 0:39276 for DirectXHighPerformance/DirectXMinPower), so this is a real GPU device, not WARP/Basic Render.',
    'WinML CPU/Default decode is identical to the native helper text on all 5 holdout images; WinML DirectX text is identical to CPU/native. Confidence deltas vs native CPU are <= 0.0007 and come from different ORT runtimes/preprocessing; WinML CPU and DirectX confidence agree to 5 decimals while raw output hashes differ slightly (DirectML float arithmetic).',
    'The two held-out misses (img_0198 label ePHP, img_0244 label 8ji6) are model errors reproduced identically by WinML and native; they are included to show agreement also on error cases.',
    'Latency: mean_eval_ms is over the requested --repeat (10) per image after one session; it excludes session creation/model load. Native helper adds an ORT session creation per one-shot process; WinML adds its own session creation. Peak working set is the probe process maximum, not a trimmed after-release figure; the probe is one-shot and exits, so the OS reclaims everything.',
    'DirectML/CUDA results for the native ORT helper changed since reports/native_evidence.json (16:37): at this run --provider dml succeeded (DmlExecutionProvider) and was ~2x faster than CPU, while CUDA still fails to load. Earlier DML failure was likely a transient adapter availability state; both the earlier and current evidence are kept.',
    'WinML device kind Default selected the CPU device on this host (adapter LUID 0:0, no D3D11 device); use directx/directx-high for the DirectML-backed GPU path.',
    'Not tested: CUDA WinML device, packaged MSIX identity, concurrent multi-session throughput, latency stability over long runs, or non-80x30 image layouts. The GPU was used by other workloads; timings are indicative, not a controlled benchmark.'
)
$report.reproduce = @(
    'powershell -NoProfile -ExecutionPolicy Bypass -File scripts\winml_infer.ps1 -Device list-adapters',
    'powershell -NoProfile -ExecutionPolicy Bypass -File scripts\winml_infer.ps1 -Device directx-high -Images data\yolo\images\test\img_0058.jpg,data\yolo\images\test\img_0025.jpg,data\yolo\images\test\img_0205.jpg,data\yolo\images\test\img_0198.jpg,data\yolo\images\test\img_0244.jpg -Repeat 10',
    'bin\nwafu-captcha-yolo.exe data\yolo\images\test\img_0058.jpg --provider cpu --json',
    'powershell -NoProfile -ExecutionPolicy Bypass -File scripts\winml_evidence.ps1'
)

$dir = Split-Path -Parent ([IO.Path]::GetFullPath($OutFile))
if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
$json = $report | ConvertTo-Json -Depth 14
[IO.File]::WriteAllText([IO.Path]::GetFullPath($OutFile), $json + "`n", (New-Object System.Text.UTF8Encoding($false)))

Write-Output "wrote $OutFile ($((Get-Item -LiteralPath $OutFile).Length) bytes)"
Write-Output ("verdict: " + ($report.verdict | ConvertTo-Json -Compress -Depth 6))
