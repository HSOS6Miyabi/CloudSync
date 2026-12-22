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
  CUDA additionally needs NVIDIA's userland CUDA 13 / cuDNN 9 runtime (not in
  git; verified on this VM, see "CUDA EP runtime" below — without it
  `--provider cuda` exits 3).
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
| CUDA EP | **Live PASS (2026-12-23 00:50, `reports/cuda_evidence.json`)** — after installing only userland CUDA 13 / cuDNN 9 DLLs outside the repo (`scripts/install_cuda_runtime.ps1`, ~1.03 GB; driver 597.30 unchanged), `--provider cuda` and `--provider auto` return `provider_used:"cuda"` (`execution_providers:["CUDAExecutionProvider","CPUExecutionProvider"]`) on all 5 held-out images with text identical to CPU (5/5; max abs conf delta 0.00041). Cold one-shot: load 0.59–0.70 s + 2.19–2.28 s first-call cuDNN/cuBLAS setup (wall ~4.24 s/image); warmed marginal **8.40 ms/image** vs CPU 12.02 ms (`--repeat 1000` vs `50`; shared-GPU samples varied ~9.5–14.4 ms). Working set 843 MB vs 47 MB CPU, falls to ~0.15 MiB after release; no residual process; whole-GPU memory +246 MiB peak, back to baseline after exit. The earlier missing-`cublasLt64_13.dll` state remains in `reports/dml_evidence.json` / `reports/native_evidence.json` as history. See "CUDA EP runtime" below. |
| WinML as `--provider` | Not selectable: WinML is a separate `Windows.AI.MachineLearning` API, not an ORT execution provider. `--provider winml` exits 3 with an explicit error pointing at `scripts/winml_infer.ps1` (actual WinML inference, verified above) and `--provider dml` (the accelerator behind WinML). |
| `auto` on this VM (re-test) | With the CUDA userland runtime on PATH: cuda ok, `provider_used: "cuda"` on 5/5 (`CUDAExecutionProvider` + CPU fallback); DML is not reached. Without the runtime (clean checkout) `auto` falls back to dml as before. Old DML re-test: `reports/dml_evidence.json`; current: `reports/cuda_evidence.json`. |

Raw evidence: `reports/onnx_compatibility.json`, `reports/winml_probe.json`,
`reports/winml_inference.json` (WinML actual inference), `reports/dml_evidence.json`
(native DML/CPU/auto re-test before CUDA runtime existed), `reports/cuda_evidence.json`
(live CUDA/CPU/auto + minimal-DLL-set re-test), `reports/native_evidence.json` (earlier
CPU/unload run; its DML-unavailable section reflects 16:37).  Regenerate with
`scripts/winml_evidence.ps1`, `scripts/dml_evidence.ps1`, `scripts/cuda_evidence.ps1`
and `python scripts/native_evidence.py`.

## CUDA EP runtime (optional; userland only, kept outside the repo)

The CUDA EP now runs on this build VM (NVIDIA RTXA5000-4Q, driver 597.30,
nvidia-smi CUDA Version 13.2).  The shipped CUDA provider DLLs in `bin/` are not
enough by themselves: ONNX Runtime's CUDA EP also needs NVIDIA's CUDA 13
cuBLAS / CUDA runtime / cuDNN 9 userland DLLs.  No GPU driver was installed; only
userland libraries were added under `%TEMP%\nwafu-cuda13-runtime`:

```powershell
python -m pip install --no-deps --target "$env:TEMP\nwafu-cuda13-runtime" `
    nvidia-cublas==13.2.2.2 nvidia-cuda-runtime==13.2.86 `
    nvidia-cudnn-cu13==9.17.1.4 nvidia-cuda-nvrtc==13.1.115
# or: powershell -NoProfile -ExecutionPolicy Bypass -File scripts\install_cuda_runtime.ps1 -Python <python.exe>
```

pip downloads ~740 MB of wheels; unpacked: 14 DLLs, 1,027,870,240 bytes
(~1.03 GB decimal / 980 MiB; install dir 1,040,432,531 bytes).  **Not committed
to the repo.**  Make it visible only to the helper, either on PATH:

```powershell
$rt = "$env:TEMP\nwafu-cuda13-runtime"
$env:PATH = "$rt\nvidia\cu13\bin\x86_64;$rt\nvidia\cudnn\bin;$env:PATH"
bin\nwafu-captcha-yolo.exe captcha.jpg --provider cuda --json
```

or copy the DLLs below beside the exe.  `scripts/cuda_evidence.ps1` sets PATH,
re-runs CPU/CUDA/auto on the 5 held-out images, tests the minimal DLL set and
writes `reports/cuda_evidence.json`.

**DLLs actually loaded into the helper process during CUDA inference** (also the
set proven sufficient when copied beside a temp exe with the runtime removed from
PATH — the "minimal set" test):

| DLL | bytes | MiB |
|---|---:|---:|
| `cublasLt64_13.dll` | 449,240,688 | 428.43 |
| `cudnn_engines_precompiled64_9.dll` | 199,498,864 | 190.26 |
| `cudnn_heuristic64_9.dll` | 54,165,104 | 51.66 |
| `cublas64_13.dll` | 51,572,336 | 49.18 |
| `cudnn_ops64_9.dll` | 37,130,864 | 35.41 |
| `cudnn_engines_runtime_compiled64_9.dll` | 24,582,768 | 23.44 |
| `nvrtc64_130_0.dll` | 95,446,640 | 91.03 |
| `nvrtc-builtins64_131.dll` | 4,475,504 | 4.27 |
| `cudnn_graph64_9.dll` | 2,323,568 | 2.22 |
| `cudnn64_9.dll` | 273,008 | 0.26 |
| **total, 10 loaded** | **918,709,344** | **876.15** |

Installed in the runtime dir but **not** observed loaded in this run (the minimal
copy test passes without them): `cudart64_13.dll` (555,120 B),
`nvblas64_13.dll` (220,784 B), `cudnn_adv64_9.dll` (106,852,976 B),
`cudnn_cnn64_9.dll` (1,532,016 B).

NVRTC: `nvrtc64_130_0.dll` + `nvrtc-builtins64_131.dll` come from
`nvidia-cuda-nvrtc==13.1.115` (ORT 1.31's bundle was built with CUDA 13.1 and
looks for that DLL name).  Without them inference still succeeds on this model,
but ORT prints `Could not locate nvrtc64_130_0.dll. Please make sure it is in
your library path!`; keep them for a warning-free run.  Driver-provided modules
(not from pip): `nvcuda.dll`, `nvcuda64.dll`, `nvcudart_hybrid64.dll` under
System32 / DriverStore.

Measured on the 5 held-out images (`reports/cuda_evidence.json`, 2026-12-23 00:50):

| Metric | CUDA | CPU |
|---|---:|---:|
| `provider_used` | `cuda` 5/5 (`auto` also `cuda` 5/5) | `cpu` 5/5 |
| text vs CPU | 5/5 identical (`Fiew`, `eAQH`, `cX3n`, `epHP`, `8jj6`); max abs conf delta 0.00041 | — |
| one-shot `load_ms` | 0.59–0.70 s | ~0.16 s |
| one-shot inference `ms` (includes first-call cuDNN/cuBLAS setup) | 2.19–2.28 s | 15.1–15.8 ms |
| one-shot process wall | ~4.24 s | ~1.04 s |
| warmed marginal (`--repeat 1000` vs `50`) | **8.40 ms/eval** | 12.02 ms/eval |
| working set after inference | ~843 MB | ~47 MB |
| working set after `release()` + trim | 0.141–0.168 MiB | ~0.14 MiB |
| whole-GPU nvidia-smi memory (shared) | 1908 → peak 2154 (+246) → 1899 MiB after exit | — |

Caveats: one shared VM, 5 images, one run per configuration; shared-GPU load made
warm CUDA samples vary between ~8.4 and ~14.4 ms/eval.  DML remains faster on
this tiny 192×192 model (warm 3.05 ms, load 1.36 s) and CPU has the lowest
one-shot total; CUDA pays a multi-second first-call kernel setup per process.
Only the static 192×192 slot model was tested; other input shapes or cuDNN
algorithms are unverified.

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
cargo test --release      # 4 unit + 5 integration tests (CPU-only tests; DML/CUDA EP paths are covered by the scripts/reports)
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
prebuilt bundle (see `../NOTICE.md`).  CUDA runtime itself is not bundled or
committed; `scripts/install_cuda_runtime.ps1` installs the optional userland
DLLs outside the repo.

## Limits

* DirectML acceleration is measured on this build VM (NVIDIA RTXA5000-4Q):
  `--provider dml` and `auto` use `DmlExecutionProvider`; warm 3.05 ms/image vs
  12.5 ms CPU, but session setup 1.36 s / ~250 MB vs 0.16 s / ~48 MB, so one-shot
  CPU is lower total latency.  The earlier `No devices detected` failure remains
  in `reports/native_evidence.json`; current state is in `reports/dml_evidence.json`.
  CUDA is now live-verified too (8.40 ms warm marginal, ~4.24 s one-shot,
  843 MB working set, ~0.15 MiB after release; `reports/cuda_evidence.json`) —
  it needs the optional userland runtime described above, which is not in git.
* WinML: actual `LearningModelSession.Evaluate` inference is verified in
  `reports/winml_inference.json` across all five WinML device kinds (DirectX on
  the RTX GPU); `--provider winml` remains an explicit error because WinML is
  not an ORT EP.  The old load-only probe `scripts/winml_probe.ps1` is kept.
* Same fixed 80x30, four-slot, 55-class charset limits as the Python model;
  only the ONNX artifact is shipped (weights unchanged).
* `--provider cuda` needs the CUDA 13.x + cuDNN 9.x userland runtime that ORT
  1.31's GPU bundle requires (tested: cublas 13.2.2.2, cuda-runtime 13.2.86,
  cudnn-cu13 9.17.1.4, nvrtc 13.1.115 ON TOP OF an NVIDIA driver; no driver is
  installed by the setup script).  Without those DLLs `--provider cuda` exits 3
  and `auto` falls back to DML.  The target driver must support CUDA 13.x; other
  driver/CUDA/cuDNN combinations were not tested.
* Working-set trimming is Windows-specific; on other OSes `trimmed:false` and
  the session drop still frees model memory (process exit frees the rest).
