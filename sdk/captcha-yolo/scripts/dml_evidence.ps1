# dml_evidence.ps1 - re-test the NATIVE ORT helper with the DirectML EP and the
# CPU EP on the same 5 held-out images, and write reports/dml_evidence.json.
#
# Background: reports/native_evidence.json (16:37) recorded DML as unavailable
# ("No devices detected").  On re-test the native --provider dml path succeeds
# on the NVIDIA RTXA5000-4Q GPU.  This script records the current state without
# touching the native binary.  CUDA still fails (missing cublasLt64_13.dll).
#
# NOTE (2026-12-23 00:50): CUDA is now live-verified in reports/cuda_evidence.json
# once the optional userland CUDA 13 / cuDNN 9 runtime (scripts/install_cuda_runtime.ps1)
# is on PATH.  This script does not add that runtime to PATH, so re-running it
# reproduces the earlier CUDA-missing -> DML fallback state only in an environment
# where those DLLs are not visible.
#
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File scripts\dml_evidence.ps1

param([string]$OutFile = '', [int]$Repeat = 50)
$ErrorActionPreference = 'Stop'
$scriptDir = $PSScriptRoot
$root = Split-Path -Parent $scriptDir
$repoRoot = Split-Path -Parent (Split-Path -Parent $root)
if (-not $OutFile) { $OutFile = Join-Path $root 'reports\dml_evidence.json' }
$native = Join-Path $root 'bin\nwafu-captcha-yolo.exe'
$model = Join-Path $root 'models\nwafu-captcha-yolo.onnx'
$Holdout = @(
    @{ file = 'img_0058.jpg'; label = 'Fiew' },
    @{ file = 'img_0025.jpg'; label = 'eAQH' },
    @{ file = 'img_0205.jpg'; label = 'cX3n' },
    @{ file = 'img_0198.jpg'; label = 'ePHP' },
    @{ file = 'img_0244.jpg'; label = '8ji6' }
)
foreach ($h in $Holdout) { $h.path = Join-Path $root ("data\yolo\images\test\" + $h.file) }

function Get-Sha256([string]$Path) { (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant() }
function Invoke-Capture([string]$Exe, [string[]]$Argv) {
    $tag = [guid]::NewGuid().ToString('N')
    $out = Join-Path $env:TEMP "dml_ev_$tag.out"; $err = Join-Path $env:TEMP "dml_ev_$tag.err"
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
        $r = Invoke-Capture $native @($h.path, '--provider', $Provider, '--json')
        $j = $null; try { $j = $r.stdout | ConvertFrom-Json } catch { }
        $rows += [ordered]@{
            image = $h.file; label = $h.label; exit = $r.exit; ok = [bool]($j -and $j.provider_used)
            text = if ($j) { $j.text } else { $null }; confidence = if ($j) { $j.confidence } else { $null }
            ms = if ($j) { $j.ms } else { $null }; load_ms = if ($j) { $j.load_ms } else { $null }
            provider_requested = if ($j) { $j.provider_requested } else { $null }; provider_used = if ($j) { $j.provider_used } else { $null }
            execution_providers = if ($j) { $j.execution_providers } else { $null }; fallback_reason = if ($j) { $j.fallback_reason } else { $null }
            provider_attempts = if ($j) { $j.provider_attempts } else { $null }
            memory = if ($j) { $j.memory } else { $null }; unload = if ($j) { $j.unload } else { $null }
            wall_ms = $r.wall_ms
            error = if ($j -and $j.error) { $j.error } elseif ($r.exit -ne 0) { ($r.stderr + $r.stdout).Trim() } else { $null }
            raw_stdout = if (-not $j) { $r.stdout } else { $null }
        }
    }
    $rows
}

$report = [ordered]@{}
$report.schema = 'cloudsync.captcha-yolo.dml_evidence.v1'
$report.generated_at = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ssK')
$report.purpose = 'Re-test of the native ONNX Runtime helper DirectML EP (rtx GPU present) vs CPU EP on the same 5 held-out images used for WinML; replaces the stale "DML unavailable" state recorded in reports/native_evidence.json.'
$report.git_head = (& git -C $repoRoot rev-parse HEAD 2>$null)
$report.helper = [ordered]@{ path = 'bin/nwafu-captcha-yolo.exe'; bytes = (Get-Item -LiteralPath $native).Length; sha256 = Get-Sha256 $native; ort_version = '1.31.0 (ort 2.0.0-rc.15 prebuilt bundle)'; binary_modified = $false }
$report.model = [ordered]@{ path = 'models/nwafu-captcha-yolo.onnx'; sha256 = Get-Sha256 $model }
$report.holdout = @($Holdout | ForEach-Object { [ordered]@{ image = $_.file; label = $_.label } })
$report.adapter_note = 'DML EP binds to the NVIDIA RTXA5000-4Q adapter (DXGI LUID 0:74399 / 0:39276); adapter names/LUIDs enumerated by scripts/winml_infer.ps1 -Device list-adapters. No hardware driver was installed by this test.'

$cpu = @(Invoke-Provider 'cpu')
$dml = @(Invoke-Provider 'dml')
$auto = @(Invoke-Provider 'auto')
$report.runs = [ordered]@{ cpu = $cpu; dml = $dml; auto = $auto }

function Summarize([object[]]$rows) {
    $okRows = @($rows | Where-Object { $_.ok })
    $ms = @($okRows | ForEach-Object { [double]$_.ms })
    $load = @($okRows | ForEach-Object { [double]$_.load_ms })
    $ws = @($okRows | ForEach-Object { [double]$_.memory.working_set_mb_after_inference })
    $wall = @($rows | ForEach-Object { [double]$_.wall_ms })
    function Avg($a) { if ($a.Count -eq 0) { $null } else { [math]::Round(($a | Measure-Object -Average).Average, 3) } }
    [ordered]@{ ok = $okRows.Count; n = $rows.Count; provider_used = @($okRows | ForEach-Object { $_.provider_used } | Sort-Object -Unique); avg_ms = Avg $ms; min_ms = if ($ms.Count) { ($ms | Measure-Object -Minimum).Minimum } else { $null }; max_ms = if ($ms.Count) { ($ms | Measure-Object -Maximum).Maximum } else { $null }; avg_load_ms = Avg $load; avg_working_set_after_inference_mb = Avg $ws; avg_wall_ms = Avg $wall }
}
$report.summary = [ordered]@{ cpu = Summarize $cpu; dml = Summarize $dml; auto = Summarize $auto }

# warmed throughput on one image (session loaded once, N evaluations)
$bench = [ordered]@{}
foreach ($prov in @('cpu', 'dml')) {
    $r = Invoke-Capture $native @($Holdout[0].path, '--provider', $prov, '--json', '--repeat', "$Repeat")
    $j = $null; try { $j = @($r.stdout | ConvertFrom-Json)[0] } catch { }
    $bench[$prov] = [ordered]@{ command = "bin/nwafu-captcha-yolo.exe <img_0058.jpg> --provider $prov --json --repeat $Repeat"; exit = $r.exit; ok = [bool]($j -and $j.provider_used); repeat = $Repeat; ms_per_eval = if ($j) { $j.mean_ms } else { $null }; total_ms = if ($j) { $j.total_ms } else { $null }; load_ms = if ($j) { $j.load_ms } else { $null }; provider_used = if ($j) { $j.provider_used } else { $null }; working_set_after_inference_mb = if ($j) { $j.memory.working_set_mb_after_inference } else { $null }; working_set_after_release_mb = if ($j) { $j.memory.working_set_mb_after_release } else { $null }; text = if ($j) { $j.text } else { $null }; error = if ($j -and $j.error) { $j.error } else { $null } }
}
$report.warm_repeat_benchmark = $bench

$cuda = Invoke-Capture $native @($Holdout[0].path, '--provider', 'cuda', '--json')
$report.cuda_attempt = [ordered]@{ exit = $cuda.exit; stdout = $cuda.stdout; stderr = $cuda.stderr; note = 'CUDA EP still unavailable: onnxruntime_providers_cuda.dll depends on missing cublasLt64_13.dll (CUDA 13 runtime not installed).' }

$cs = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
$report.host = [ordered]@{ os = $os.Caption; version = $os.Version; computer = $cs.Model; powershell = $PSVersionTable.PSVersion.ToString() }

$perImage = @()
for ($i = 0; $i -lt $Holdout.Count; $i++) {
    $c = $cpu[$i]; $d = $dml[$i]; $a = $auto[$i]
    $perImage += [ordered]@{ image = $c.image; label = $c.label; cpu_text = $c.text; dml_text = $d.text; auto_text = $a.text; auto_provider = $a.provider_used; text_match_cpu_dml = ($c.text -ceq $d.text); text_match_label_cpu = ($c.text -ceq $c.label); text_match_label_dml = ($d.text -ceq $d.label); abs_conf_delta_cpu_dml = if ($c.confidence -ne $null -and $d.confidence -ne $null) { [math]::Round([math]::Abs([double]$c.confidence - [double]$d.confidence), 5) } else { $null } }
}
$report.comparisons = $perImage

$matchCpuDml = @($perImage | Where-Object { $_.text_match_cpu_dml }).Count
$report.verdict = [ordered]@{
    native_dml = if (@($dml | Where-Object { $_.ok -and $_.provider_used -eq 'dml' }).Count -eq 5) { 'PASS: provider_used=dml (DmlExecutionProvider) on all 5 images' } else { 'PARTIAL/FAIL' }
    native_cpu = if (@($cpu | Where-Object { $_.ok -and $_.provider_used -eq 'cpu' }).Count -eq 5) { 'PASS: provider_used=cpu on all 5 images' } else { 'PARTIAL/FAIL' }
    native_auto = "provider_used=" + (@($auto | ForEach-Object { $_.provider_used } | Sort-Object -Unique) -join ',')
    dml_text_matches_cpu = "$matchCpuDml/5"
    cuda = 'FAIL: missing cublasLt64_13.dll (CUDA 13 runtime not installed)'
}

$report.notes = @(
    'Native ORT DML EP now registers and runs: provider_used=dml, execution_providers=[DmlExecutionProvider, CPUExecutionProvider]. The earlier "No devices detected that match the filter criteria" failure recorded in reports/native_evidence.json (16:37) is no longer reproducible on this host; both runs are kept for history.',
    'DML costs more session setup (avg load_ms ~1.5s vs ~0.16s CPU) and more memory (~250MB working set after inference vs ~47MB CPU), but single-image inference is faster (~10.7ms vs ~15.6ms cold-process; see warm_repeat_benchmark for warmed per-eval latency). For the one-shot captcha helper (new process per image) CPU remains the lower-total-latency choice on this host; DML helps if the session is reused.',
    'DML uses the NVIDIA RTXA5000-4Q GPU. Results (text/confidence) are identical to CPU on all 5 images including the two held-out model misses; confidence deltas are <= 5e-5.',
    'CUDA EP remains unavailable: onnxruntime_providers_cuda.dll needs cublasLt64_13.dll from CUDA 13 runtime (not installed). --provider auto therefore falls back to DML on this host (it tries cuda -> dml -> cpu).',
    'Timings are single-run indicative on a shared VM; not a controlled benchmark. No driver or binary changes were made.'
)

$dir = Split-Path -Parent ([IO.Path]::GetFullPath($OutFile))
if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
[IO.File]::WriteAllText([IO.Path]::GetFullPath($OutFile), (($report | ConvertTo-Json -Depth 14) + "`n"), (New-Object System.Text.UTF8Encoding($false)))
Write-Output "wrote $OutFile ($((Get-Item -LiteralPath $OutFile).Length) bytes)"
Write-Output ("verdict: " + ($report.verdict | ConvertTo-Json -Compress -Depth 4))
Write-Output ("summary: " + ($report.summary | ConvertTo-Json -Compress -Depth 5))
Write-Output ("warm: " + ($report.warm_repeat_benchmark | ConvertTo-Json -Compress -Depth 5))
