# Native NWAFU image-captcha YOLO11n helper (ONNX Runtime, no Python)

`nwafu-captcha-yolo.exe` (in `../bin/`) is a self-contained native Windows CLI
that loads the existing `models/nwafu-captcha-yolo.onnx` (YOLO11n, opset 12,
static `1x3x192x192` -> `1x59x756`) with ONNX Runtime 1.31 and prints the same
JSON as `scripts/predict.py`.  It is the **primary** captchaSwitch=1 helper; the
Python script remains an API-compatible fallback.

* No Python, no `onnxruntime` pip package, no cloud API, no network at runtime.
* Rust source: `native/src/lib.rs` (decoder, provider selection, unload) and
  `native/src/main.rs` (CLI).  The YOLO slot/NMS decode, letterbox and charset
  are a direct port of `scripts/predict.py`.
* Binary: `bin/nwafu-captcha-yolo.exe` (24.2 MB, ORT core statically linked).
* Optional accelerator DLLs beside the exe: `bin/DirectML.dll` (17.7 MB, for
  DirectML), `bin/onnxruntime_providers_cuda.dll` (89.5 MB) +
  `bin/onnxruntime_providers_shared.dll` (for CUDA).  CPU needs none of them.
* `bin/nwafu-captcha-yolo.cmd` now runs the native exe when present and only
  falls back to Python when the exe is missing.  The Rust NWAFU hook
  (`NWAFU_CAPTCHA_YOLO_CMD=...\bin\nwafu-captcha-yolo.cmd` or the exe directly)
  inherits `NWAFU_CAPTCHA_YOLO_PROVIDER`; no Rust change is required.

## Usage

```powershell
# native, no Python
sdk\captcha-yolo\bin\nwafu-captcha-yolo.exe captcha.jpg --provider cpu
sdk\captcha-yolo\bin\nwafu-captcha-yolo.exe captcha.jpg --provider auto
$env:NWAFU_CAPTCHA_YOLO_PROVIDER = "cpu"   # or auto|cpu|dml|cuda
sdk\captcha-yolo\bin\nwafu-captcha-yolo.exe captcha.jpg --text
Get-Content captcha.jpg -AsByteStream | sdk\captcha-yolo\bin\nwafu-captcha-yolo.exe --stdin
sdk\captcha-yolo\bin\nwafu-captcha-yolo.exe captcha.jpg --repeat 100   # warm benchmark, released once at end
```

JSON adds to the Python contract (`text`, `confidence`, `min_confidence`,
`chars`, `mode`, `charset`, `ms`, `model`):
`provider_requested`, `provider_used`, `execution_providers`,
`providers_available` (EPs compiled into ORT), `provider_attempts`,
`fallback_reason`, `load_ms`, `input_shape`, `output_shape`, `memory`
(working set at start/load/inference/release), `unload` (release report).
`provider_used` is set only after the EP registration actually succeeded.
Exit codes: 0 ok; 2 usage error or incomplete slot decode (`--stdin`); 3
provider/model setup error; 1 runtime error.

`--provider` / `NWAFU_CAPTCHA_YOLO_PROVIDER`: `auto` (default; CUDA -> DirectML
-> CPU), `cpu`, `dml`, `cuda`, `winml`.  Explicit `dml`/`cuda` are strict: if
the EP cannot be registered the CLI exits 3 with an error and
`"provider_used": null` (it never labels a CPU run as GPU).  `auto` records
every failed attempt in `fallback_reason` and only then uses the next EP.

## Compatibility evidence (this build, 2026-12-22, Windows x64 VM)

Model unchanged: `models/nwafu-captcha-yolo.onnx` sha256
`458aad5b1408f59d033ea655c4a2be0de0ac581d569b8d92a9ba57262c49257e`
(matches `models/metadata.json`, 10,523,880 bytes).

| Check | Result |
|---|---|
| ONNX checker (`scripts/onnx_check.py`, onnx 1.24.0, `full_check=True`) | **PASS**; IR 7, opset `ai.onnx` 12, input `images` `[1,3,192,192]` f32, output `output0` `[1,59,756]` f32, 353 nodes, ops `Add, Concat, Constant, Conv, Div, Gather, MatMul, MaxPool, Mul, Reshape, Resize, Shape, Sigmoid, Slice, Softmax, Split, Sub, Transpose`; producer pytorch 2.16.0 |
| WinML model load (`scripts/winml_probe.ps1` -> `reports/winml_probe.json`) | **PASS** — `Windows.AI.MachineLearning.LearningModel.LoadFromFilePath` returns model `main_graph`, input `images:Tensor`, output `output0:Tensor`. Load-only probe; actual inference is covered by the next row. |
| WinML actual inference (`scripts/winml_infer.ps1` -> `reports/winml_inference.json`, 2026-12-23 00:15) | **PASS on all 5 WinML device kinds** (`cpu`, `default`, `directx`, `directx-high`, `directx-min`): `LearningModelSession.Evaluate` on real letterboxed (192x192, pad=114, RGB/255, NCHW) images + 4-slot YOLO decode. Text matches the native CPU helper **5/5** on 5 held-out images, including both model misses (`ePHP -> epHP`, `8ji6 -> 8jj6`). `directx*` ran on the **NVIDIA RTXA5000-4Q** (DXGI LUID `0:74399` for DirectX; `0:39276` for DirectXHighPerformance/MinPower; D3D11 device present), warmed ~1.9 ms/image vs WinML CPU ~12.6 ms; max confidence delta vs native CPU 0.0007. Raw output hashes differ slightly on DML (float accumulation order) while text and confidence agree to 5 decimals. `default` selected CPU on this host. |
| Native ONNX Runtime CPU, 30 held-out images | **118/120 chars (98.3%)**, **28/30 full strings (93.3%)** — identical to the Python evaluator; same two errors (`ePHP -> epHP`, `8ji6 -> 8jj6`). Inference 16.51 ms mean (15.14–22.24) across fresh processes; warm `--repeat 100` 12.6–12.9 ms mean; cold process wall ~321 ms. |
| DirectML EP | Compiled and shipped (`DirectML.dll`); ONNX Runtime 1.31 reports `DmlExecutionProvider` available. **Re-test 2026-12-23 00:15: PASS on this host** — `--provider dml` gives `provider_used:"dml"` and `execution_providers:["DmlExecutionProvider","CPUExecutionProvider"]` on 5/5 held-out images with text identical to CPU. Cold single image 10.0–11.3 ms vs CPU 14.7–15.9 ms; warm `--repeat 50` **3.05 ms** vs 12.5 ms; session load 1.36 s / ~250 MB working set vs 0.16 s / ~48 MB. The earlier 16:37 `native_evidence.json` recorded `No devices detected that match the filter criteria`; that registration failure is **not reproducible now** (an NVIDIA RTXA5000-4Q is exposed). Evidence: `reports/dml_evidence.json`. |
| CUDA EP | Compiled; `onnxruntime_providers_cuda.dll` + shared DLL shipped. A virtualized NVIDIA RTXA5000-4Q is present, but provider loading still fails because `cublasLt64_13.dll` is missing (CUDA 13/cuDNN 9 runtime not installed). `--provider cuda` exits 3; `auto` falls back to DML. **CUDA acceleration is untested on this host**; deploy needs an NVIDIA driver plus CUDA 13/cuDNN 9 runtime DLLs. |
| WinML as `--provider` | Not selectable: WinML is a separate `Windows.AI.MachineLearning` API, not an ORT execution provider. `--provider winml` exits 3 with an explicit error pointing at `scripts/winml_infer.ps1` (actual WinML inference, verified above) and `--provider dml` (the accelerator behind WinML). |
| `auto` on this VM (re-test) | `provider_attempts`: cuda failed, dml ok; `provider_used: "dml"`; `execution_providers: ["DmlExecutionProvider","CPUExecutionProvider"]`. |

Raw evidence: `reports/onnx_compatibility.json`, `reports/winml_probe.json`,
`reports/winml_inference.json` (WinML actual inference), `reports/dml_evidence.json`
(native DML/CPU/auto re-test), `reports/native_evidence.json` (earlier CPU/unload run; its
DML-unavailable section reflects 16:37).  Regenerate with `scripts/winml_evidence.ps1`,
`scripts/dml_evidence.ps1` and `python scripts/native_evidence.py`.

## RAM unload semantics

*Library (`CaptchaRecognizer`)*: `release()` / `close()` takes `Option<Session>`,
drops it (ONNX Runtime `ReleaseSession` frees weights and arena), then on
Windows calls `EmptyWorkingSet(GetCurrentProcess())` and
`SetProcessWorkingSetSize(-1, -1)` to trim the working set.  It is idempotent
(second call: `released:false, already_closed:true`); `Drop` releases if not
already done; after release `recognize*` raises/returns
`captcha recognizer is closed ...` — it does not silently reload.  A fresh
`CaptchaRecognizer` can be created in the same process; the small ORT
`Environment` is kept for the process lifetime.

*One-shot CLI*: every inference path (JSON, `--text`, `--ndjson`, `--stdin`,
`--repeat`, and error paths) calls `release()` before returning, then the
process exits — the OS reclaims all remaining pages.  `--repeat N` loads the
session once, runs N inferences, and releases once at the end.

Measured on this VM (CPU, fresh process, `reports/native_evidence.json`):

| Point | Working set |
|---|---|
| process start | 8.34 MiB |
| after session load | 41.81 MiB |
| after inference | 47.07 MiB |
| after `release()` + trim | **0.14 MiB** (unload report: before 46.81 MiB -> after 0.12 MiB, freed 46.69 MiB, `trimmed: true`) |

`--repeat 20`: mean 12.60 ms, after release 0.141 MiB.  `--repeat 100`: mean
12.93 ms, after release 0.145 MiB.  After the one-shot runs `tasklist` shows no
`nwafu-captcha-yolo.exe` process.  Working set is the resident share reported
by `GetProcessMemoryInfo`; trimming evicts pages to the OS (private commit may
be higher until process exit), and the one-shot exit is the ultimate guarantee.
This is the same mechanism mirrored by the Python fallback's `release()`
(`gc.collect()` + ctypes `EmptyWorkingSet`).

## Build

```powershell
cd sdk\captcha-yolo\native
cargo build --release     # needs network: ort-sys downloads ORT 1.31 prebuilt bundle
cargo test --release      # 4 unit + 5 integration tests (CPU assumed; CPU-only is the only EP exercised on the VM)
```

`ort = "=2.0.0-rc.15"` with `download-binaries`, `directml`, `cuda`,
`lax-feature-matching` selects Microsoft's ORT 1.31
`x86_64-pc-windows-msvc +cuda13,tensorrt,nvrtx,directml` prebuilt bundle from
`cdn.pyke.io`; `ort-sys` caches it under
`%LOCALAPPDATA%\ort.pyke.io\dfbin` and puts symlinks in `target\release`.
The exe statically links the ORT core; the accelerator provider DLLs are
loaded from next to the exe.  Copy `nwafu-captcha-yolo.exe` (and as needed
`DirectML.dll` / `onnxruntime_providers_*.dll`) from `target\release` into
`..\bin\`.

Licenses: native code MIT (same as `sdk/captcha-yolo` scripts); `ort` crate
MIT/Apache-2.0; ONNX Runtime MIT; DirectML/CUDA provider binaries from the ORT
prebuilt bundle (see `../NOTICE.md`).  CUDA runtime itself is not bundled.

## Limits

* DirectML acceleration is now measured on this build VM (NVIDIA RTXA5000-4Q):
  `--provider dml` and `auto` use `DmlExecutionProvider`; warm 3.05 ms/image vs
  12.5 ms CPU, but session setup 1.36 s / ~250 MB vs 0.16 s / ~48 MB, so one-shot
  CPU is lower total latency.  The earlier `No devices detected` failure remains
  in `reports/native_evidence.json`; current state is in `reports/dml_evidence.json`.
  CUDA remains untested/unavailable here (missing `cublasLt64_13.dll`).
* WinML: actual `LearningModelSession.Evaluate` inference is verified in
  `reports/winml_inference.json` across all five WinML device kinds (DirectX on
  the RTX GPU); `--provider winml` remains an explicit error because WinML is
  not an ORT EP.  The old load-only probe `scripts/winml_probe.ps1` is kept.
* Same fixed 80x30, four-slot, 55-class charset limits as the Python model;
  only the ONNX artifact is shipped (weights unchanged).
* `--provider cuda` assumes the CUDA 13 + cuDNN 9 runtime that ORT 1.31's GPU
  bundle requires; install matching NVIDIA runtime DLLs on the target machine.
* Working-set trimming is Windows-specific; on other OSes `trimmed:false` and
  the session drop still frees model memory (process exit frees the rest).
