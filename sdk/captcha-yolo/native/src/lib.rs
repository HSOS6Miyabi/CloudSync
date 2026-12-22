//! Native (no Python) ONNX Runtime inference for the NWAFU CAS image captcha.
//!
//! YOLO11n detector exported by `scripts/export_onnx.py` (opset 12, static
//! 192x192 NCHW input, raw `[1, 4+55, N]` detection head, 55-character
//! charset).  The decoder is a direct port of `scripts/predict.py` so the
//! native binary and the optional Python helper produce the same JSON shape:
//! `{text, confidence, min_confidence, chars, mode, charset, ms, model}`.
//!
//! Accelerators: ONNX Runtime 1.31 prebuilt bundle with CPU, DirectML and
//! CUDA 13 execution providers.  `Provider::Auto` tries CUDA -> DirectML ->
//! CPU and records every failed attempt in `fallback_reason`; `provider_used`
//! is only ever set to an EP whose registration succeeded.
//!
//! Memory: [`CaptchaRecognizer::release`] / [`CaptchaRecognizer::close`] drop
//! the ONNX Runtime session and then trim the process working set on Windows
//! (`EmptyWorkingSet` / `SetProcessWorkingSetSize(-1, -1)`); the one-shot CLI
//! process exits afterwards, so the OS reclaims everything even if a caller
//! forgets.  Calling inference after `release()` returns a clear error.
//!
//! `--provider winml` is a compatibility diagnostic: WinML is NOT an ONNX
//! Runtime execution provider in the prebuilt ORT (the Python `onnxruntime`
//! package cannot select it either).  Model loading through
//! `Windows.AI.MachineLearning.LearningModel.LoadFromFilePath` is verified
//! separately by `scripts/winml_probe.ps1`; the accelerator behind WinML is
//! DirectML, which this binary exposes as `--provider dml`.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Instant;

use anyhow::{anyhow, bail, Context, Result};
use image::imageops::FilterType;
use image::{DynamicImage, Rgb, RgbImage};
use ort::environment::Environment;
use ort::ep::{self, ExecutionProvider, ExecutionProviderDispatch};
use ort::session::Session;
use ort::value::Tensor;
use serde_json::{json, Value};

pub const CHARSET: &str = "23456789abcdefghijkmnpqrstuvwxyABCDEFGHIJKLMNPQRSTUVWXY";
pub const INPUT_SIZE: usize = 192;
pub const SLOT_CENTERS: [f32; 4] = [11.5, 31.5, 51.5, 70.5];
pub const SLOT_BOUNDS: [f32; 3] = [21.5, 41.5, 61.0];
pub const PROVIDER_ENV: &str = "NWAFU_CAPTCHA_YOLO_PROVIDER";
pub const MODEL_ENV: &str = "NWAFU_CAPTCHA_YOLO_MODEL";

// ---------------------------------------------------------------------------
// provider selection
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    Auto,
    Cpu,
    Dml,
    Cuda,
    Winml,
}

impl Provider {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Provider::Auto),
            "cpu" => Ok(Provider::Cpu),
            "dml" | "directml" => Ok(Provider::Dml),
            "cuda" => Ok(Provider::Cuda),
            "winml" => Ok(Provider::Winml),
            other => bail!("unknown provider `{other}` (expected auto|cpu|dml|cuda|winml)"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Provider::Auto => "auto",
            Provider::Cpu => "cpu",
            Provider::Dml => "dml",
            Provider::Cuda => "cuda",
            Provider::Winml => "winml",
        }
    }

    pub fn ep_name(self) -> &'static str {
        match self {
            Provider::Cpu => "CPUExecutionProvider",
            Provider::Dml => "DmlExecutionProvider",
            Provider::Cuda => "CUDAExecutionProvider",
            Provider::Auto | Provider::Winml => "",
        }
    }
}

/// Resolve the requested provider from an explicit CLI value and/or the
/// `NWAFU_CAPTCHA_YOLO_PROVIDER` environment variable.  CLI wins; default is
/// `auto`.  Kept pure so selection can be unit-tested without a GPU.
pub fn provider_from_sources(cli: Option<&str>, env: Option<&str>) -> Result<Provider> {
    match cli.map(str::trim).filter(|s| !s.is_empty()) {
        Some(v) => Provider::parse(v),
        None => match env.map(str::trim).filter(|s| !s.is_empty()) {
            Some(v) => Provider::parse(v),
            None => Ok(Provider::Auto),
        },
    }
}

/// Order in which providers should be attempted.
///
/// * `auto`: CUDA -> DirectML -> CPU, skipping EPs not compiled into the ORT
///   build; CPU is the final fallback.
/// * explicit `cpu`/`dml`/`cuda`: only that EP (strict: if it cannot be
///   registered the caller gets an error, never a silent CPU run).
/// * `winml`: not selectable here; returns the documented explanation.
pub fn plan_providers(requested: Provider, compiled: &[Provider]) -> Result<Vec<Provider>> {
    match requested {
        Provider::Auto => {
            let mut plan = Vec::new();
            if compiled.contains(&Provider::Cuda) {
                plan.push(Provider::Cuda);
            }
            if compiled.contains(&Provider::Dml) {
                plan.push(Provider::Dml);
            }
            plan.push(Provider::Cpu);
            Ok(plan)
        }
        Provider::Cpu => Ok(vec![Provider::Cpu]),
        Provider::Dml | Provider::Cuda => {
            if compiled.contains(&requested) {
                Ok(vec![requested])
            } else {
                bail!(
                    "provider `{}` is not compiled into this ONNX Runtime build (compiled: {})",
                    requested.as_str(),
                    compiled.iter().map(|p| p.as_str()).collect::<Vec<_>>().join(", ")
                )
            }
        }
        Provider::Winml => bail!(
            "provider `winml` is not an ONNX Runtime execution provider in this build; \
             WinML is a separate Windows.AI.MachineLearning API (model load verified by \
             scripts/winml_probe.ps1 via LearningModel.LoadFromFilePath). Its accelerator is \
             DirectML: use --provider dml for accelerated ORT inference, or --provider auto / cpu"
        ),
    }
}

/// Providers compiled into the linked ONNX Runtime (queried from ORT).
pub fn compiled_providers() -> Vec<Provider> {
    let mut out = Vec::new();
    if ep::CUDA::is_available().unwrap_or(false) {
        out.push(Provider::Cuda);
    }
    if ep::DirectML::is_available().unwrap_or(false) {
        out.push(Provider::Dml);
    }
    out.push(Provider::Cpu);
    out
}

#[derive(Debug, Clone)]
pub struct ProviderAttempt {
    pub provider: Provider,
    pub ok: bool,
    pub error: Option<String>,
    /// True when this EP was skipped at the plan stage (not compiled).
    pub skipped: bool,
}

impl ProviderAttempt {
    pub fn to_json(&self) -> Value {
        json!({
            "provider": self.provider.as_str(),
            "ok": self.ok,
            "skipped": self.skipped,
            "error": self.error,
        })
    }
}

// ---------------------------------------------------------------------------
// working-set helpers (Windows)
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod winmem {
    use std::ffi::c_void;

    type Handle = *mut c_void;

    #[repr(C)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn SetProcessWorkingSetSize(
            process: Handle,
            minimum_working_set_size: usize,
            maximum_working_set_size: usize,
        ) -> i32;
    }

    #[link(name = "psapi")]
    extern "system" {
        fn GetProcessMemoryInfo(
            process: Handle,
            counters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
        fn EmptyWorkingSet(process: Handle) -> i32;
    }

    pub fn working_set_bytes() -> Option<u64> {
        unsafe {
            let mut counters: ProcessMemoryCounters = std::mem::zeroed();
            counters.cb = std::mem::size_of::<ProcessMemoryCounters>() as u32;
            let handle = GetCurrentProcess();
            if GetProcessMemoryInfo(handle, &mut counters, counters.cb) != 0 {
                Some(counters.working_set_size as u64)
            } else {
                None
            }
        }
    }

    /// Trim this process' working set.  `EmptyWorkingSet` evicts as many pages
    /// as possible; `SetProcessWorkingSetSize(-1, -1)` is the documented
    /// fallback and does the same for the current process.
    pub fn trim_working_set() -> bool {
        unsafe {
            let handle = GetCurrentProcess();
            let emptied = EmptyWorkingSet(handle) != 0;
            let sized = SetProcessWorkingSetSize(handle, usize::MAX, usize::MAX) != 0;
            emptied || sized
        }
    }
}

#[cfg(not(windows))]
mod winmem {
    pub fn working_set_bytes() -> Option<u64> {
        None
    }
    pub fn trim_working_set() -> bool {
        false
    }
}

fn working_set_mb() -> Option<f64> {
    winmem::working_set_bytes().map(|b| round3(b as f64 / (1024.0 * 1024.0)))
}

/// Current process working set in MiB (Windows `GetProcessMemoryInfo`); `None`
/// on platforms without a working-set implementation.
pub fn working_set_mb_public() -> Option<f64> {
    working_set_mb()
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[derive(Debug, Clone)]
pub struct ReleaseReport {
    pub released: bool,
    pub already_closed: bool,
    pub session_dropped: bool,
    pub trim_requested: bool,
    pub trimmed: bool,
    pub working_set_before_mb: Option<f64>,
    pub working_set_after_mb: Option<f64>,
    pub working_set_freed_mb: Option<f64>,
}

impl ReleaseReport {
    pub fn to_json(&self) -> Value {
        json!({
            "released": self.released,
            "already_closed": self.already_closed,
            "session_dropped": self.session_dropped,
            "trim_requested": self.trim_requested,
            "trimmed": self.trimmed,
            "working_set_before_mb": self.working_set_before_mb,
            "working_set_after_mb": self.working_set_after_mb,
            "working_set_freed_mb": self.working_set_freed_mb,
        })
    }
}

// ---------------------------------------------------------------------------
// environment
// ---------------------------------------------------------------------------

/// ONNX Runtime allows one environment per process; keep it alive for the
/// process lifetime.  `release()` drops the session (the big allocation), not
/// the tiny environment handle, so a new recognizer can be created afterwards.
fn ort_env() -> Result<&'static Environment> {
    static ENV: OnceLock<Result<Environment, String>> = OnceLock::new();
    match ENV.get_or_init(|| {
        ort::init()
            .with_name("nwafu-captcha-yolo")
            .build()
            .map_err(|e| format!("initialise ONNX Runtime: {e}"))
    }) {
        Ok(env) => Ok(env),
        Err(e) => bail!("{e}"),
    }
}

/// Load ONNX Runtime's DLLs / providers before any ORT API call.
pub fn init_runtime() -> Result<()> {
    ort_env().map(|_| ())
}

// ---------------------------------------------------------------------------
// recognizer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Slot,
    Nms,
}

impl Mode {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "slot" => Ok(Mode::Slot),
            "nms" => Ok(Mode::Nms),
            other => bail!("unknown mode `{other}` (expected slot|nms)"),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Slot => "slot",
            Mode::Nms => "nms",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CharResult {
    pub char: String,
    pub confidence: f64,
    pub slot: Option<usize>,
    pub bbox: Option<[f64; 4]>,
}

#[derive(Debug, Clone)]
pub struct Recognition {
    pub text: String,
    pub confidence: f64,
    pub min_confidence: f64,
    pub chars: Vec<CharResult>,
    pub mode: Mode,
    pub ms: f64,
    pub model: String,
}

impl Recognition {
    /// JSON contract shared with `scripts/predict.py` / the Rust NWAFU hook.
    pub fn to_json(&self) -> Value {
        let chars: Vec<Value> = self
            .chars
            .iter()
            .map(|c| match self.mode {
                Mode::Slot => json!({
                    "char": c.char,
                    "confidence": c.confidence,
                    "slot": c.slot,
                    "bbox": c.bbox,
                }),
                Mode::Nms => json!({
                    "char": c.char,
                    "confidence": c.confidence,
                    "bbox": c.bbox,
                }),
            })
            .collect();
        let mut obj = json!({
            "text": self.text,
            "confidence": self.confidence,
            "chars": chars,
            "mode": self.mode.as_str(),
            "ms": self.ms,
            "model": self.model,
        });
        if self.mode == Mode::Slot {
            obj["min_confidence"] = json!(self.min_confidence);
            obj["charset"] = json!(CHARSET);
        }
        obj
    }
}

#[derive(Debug, Clone)]
pub struct LoadReport {
    pub provider_requested: Provider,
    pub provider_used: Provider,
    pub execution_providers: Vec<String>,
    pub providers_available: Vec<String>,
    pub provider_attempts: Vec<ProviderAttempt>,
    pub fallback_reason: Option<String>,
    pub ort_version: String,
    pub load_ms: f64,
    pub input_shape: Vec<i64>,
    pub output_shape: Vec<i64>,
}

impl LoadReport {
    pub fn to_json(&self) -> Value {
        json!({
            "provider_requested": self.provider_requested.as_str(),
            "provider_used": self.provider_used.as_str(),
            "execution_providers": self.execution_providers,
            "providers_available": self.providers_available,
            "provider_attempts": self.provider_attempts.iter().map(ProviderAttempt::to_json).collect::<Vec<_>>(),
            "fallback_reason": self.fallback_reason,
            "ort_version": self.ort_version,
            "load_ms": self.load_ms,
            "input_shape": self.input_shape,
            "output_shape": self.output_shape,
        })
    }
}

/// Loaded YOLO11n captcha recognizer.  Owns one ONNX Runtime session; call
/// [`release`](Self::release) (or [`close`](Self::close), or just drop it) to
/// free the session and trim the process working set.  No inference is
/// possible after release: `recognize*` returns an error instead of silently
/// reloading.
pub struct CaptchaRecognizer {
    session: Option<Session>,
    names: Vec<String>,
    model_path: PathBuf,
    model_name: String,
    provider_used: Provider,
    load_report: LoadReport,
    closed: bool,
    released: bool,
}

impl CaptchaRecognizer {
    /// Load the ONNX model.  `provider` is the requested provider (use
    /// [`Provider::Auto`] for CUDA -> DirectML -> CPU).
    pub fn load(
        model_path: &Path,
        provider: Provider,
        intra_op_threads: usize,
    ) -> Result<Self> {
        let env = ort_env()?;
        let load_start = Instant::now();
        if !model_path.is_file() {
            bail!("ONNX model not found: {}", model_path.display());
        }
        let compiled = compiled_providers();
        let compiled_names: Vec<&str> = compiled.iter().map(|p| p.as_str()).collect();
        let plan = plan_providers(provider, &compiled)?;

        let mut attempts: Vec<ProviderAttempt> = Vec::new();
        let mut selected: Option<(Provider, Session)> = None;
        let mut last_error: Option<String> = None;
        for (i, candidate) in plan.iter().copied().enumerate() {
            match create_session(env, model_path, candidate, intra_op_threads) {
                Ok(session) => {
                    attempts.push(ProviderAttempt {
                        provider: candidate,
                        ok: true,
                        error: None,
                        skipped: false,
                    });
                    selected = Some((candidate, session));
                    break;
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    attempts.push(ProviderAttempt {
                        provider: candidate,
                        ok: false,
                        error: Some(msg.clone()),
                        skipped: false,
                    });
                    last_error = Some(msg);
                    // Explicit provider (single-entry plan): strict, never silently CPU.
                    if provider != Provider::Auto && i + 1 == plan.len() {
                        let hint = if provider == Provider::Cpu {
                            ""
                        } else {
                            "; use --provider auto to fall back to CPU/DirectML"
                        };
                        bail!(
                            "requested provider `{}` could not be registered/loaded: {}{}",
                            candidate.as_str(),
                            last_error.clone().unwrap_or_default(),
                            hint
                        );
                    }
                }
            }
        }
        let (provider_used, session) = selected.ok_or_else(|| {
            anyhow!(
                "failed to create an ONNX Runtime session with providers {:?}: {}",
                plan.iter().map(|p| p.as_str()).collect::<Vec<_>>(),
                last_error.unwrap_or_else(|| "unknown error".to_string())
            )
        })?;

        if session.inputs().is_empty() {
            bail!("model has no input");
        }
        if session.outputs().is_empty() {
            bail!("model has no output");
        }
        let input_shape = input_shape_of(&session);
        let output_shape = output_shape_of(&session);

        // Prefer the class names embedded in the ONNX metadata (same as Python).
        let mut names: Vec<String> = CHARSET.chars().map(|c| c.to_string()).collect();
        if let Ok(meta) = session.metadata() {
            if let Some(raw) = meta.custom("names") {
                if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
                    let parsed_names = match parsed {
                        Value::Object(map) => {
                            let mut pairs: Vec<(usize, String)> = map
                                .iter()
                                .filter_map(|(k, v)| {
                                    Some((k.parse::<usize>().ok()?, v.as_str()?.to_string()))
                                })
                                .collect();
                            pairs.sort_by_key(|(i, _)| *i);
                            Some(pairs.into_iter().map(|(_, v)| v).collect::<Vec<_>>())
                        }
                        Value::Array(items) => Some(
                            items
                                .iter()
                                .filter_map(|v| v.as_str().map(str::to_string))
                                .collect::<Vec<_>>(),
                        ),
                        _ => None,
                    };
                    if let Some(n) = parsed_names {
                        if !n.is_empty() {
                            names = n;
                        }
                    }
                }
            }
        }
        if names.len() != 55 {
            // The model head is fixed at 55 classes; fall back to the bundled
            // charset rather than mis-decoding with a malformed metadata map.
            names = CHARSET.chars().map(|c| c.to_string()).collect();
        }

        let fallback_reason = {
            let failed: Vec<String> = attempts
                .iter()
                .filter(|a| !a.ok && !a.skipped)
                .map(|a| format!("{}: {}", a.provider.as_str(), a.error.clone().unwrap_or_default()))
                .collect();
            if failed.is_empty() {
                None
            } else {
                Some(failed.join("; "))
            }
        };
        let execution_providers = match provider_used {
            Provider::Cuda => vec!["CUDAExecutionProvider".to_string(), "CPUExecutionProvider".to_string()],
            Provider::Dml => vec!["DmlExecutionProvider".to_string(), "CPUExecutionProvider".to_string()],
            _ => vec!["CPUExecutionProvider".to_string()],
        };
        let load_ms = round2(load_start.elapsed().as_secs_f64() * 1000.0);
        let load_report = LoadReport {
            provider_requested: provider,
            provider_used,
            execution_providers,
            providers_available: compiled_names.iter().map(|s| s.to_string()).collect(),
            provider_attempts: attempts,
            fallback_reason,
            ort_version: ort_version(),
            load_ms,
            input_shape,
            output_shape,
        };
        let model_name = model_path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "nwafu-captcha-yolo.onnx".to_string());
        Ok(Self {
            session: Some(session),
            names,
            model_path: model_path.to_path_buf(),
            model_name,
            provider_used,
            load_report,
            closed: false,
            released: false,
        })
    }

    pub fn provider_used(&self) -> Provider {
        self.provider_used
    }
    pub fn load_report(&self) -> &LoadReport {
        &self.load_report
    }
    pub fn model_path(&self) -> &Path {
        &self.model_path
    }
    pub fn is_closed(&self) -> bool {
        self.closed
    }
    pub fn working_set_mb(&self) -> Option<f64> {
        working_set_mb()
    }

    /// Drop the ONNX Runtime session and trim this process' working set.
    /// Idempotent: a second call reports `already_closed: true` and does not
    /// touch the session again.  The returned report is always safe to print.
    pub fn release(&mut self) -> ReleaseReport {
        let before = working_set_mb();
        let already_closed = self.closed;
        let session_dropped = self.session.take().is_some();
        if session_dropped {
            // `Session` Drop calls OrtApi::ReleaseSession; all allocations owned
            // by the session (weights, arenas) are freed before returning.
            self.closed = true;
            self.released = true;
        }
        let trim_requested = session_dropped;
        let trimmed = if trim_requested {
            winmem::trim_working_set()
        } else {
            false
        };
        let after = working_set_mb();
        let freed = match (before, after) {
            (Some(b), Some(a)) => Some(round3(b - a)),
            _ => None,
        };
        ReleaseReport {
            released: session_dropped,
            already_closed,
            session_dropped,
            trim_requested,
            trimmed,
            working_set_before_mb: before,
            working_set_after_mb: after,
            working_set_freed_mb: freed,
        }
    }

    /// Alias for [`release`](Self::release), mirroring Python's `close()`.
    pub fn close(&mut self) -> ReleaseReport {
        self.release()
    }

    fn ensure_open(&self) -> Result<()> {
        if self.closed || self.session.is_none() {
            bail!(
                "captcha recognizer is closed (ONNX Runtime session was released); \\
                 create a new CaptchaRecognizer or call release() only after inference"
            );
        }
        Ok(())
    }

    pub fn recognize_path(
        &mut self,
        path: &Path,
        mode: Mode,
        conf_threshold: f32,
        iou_threshold: f32,
    ) -> Result<Recognition> {
        self.ensure_open()?;
        let bytes = std::fs::read(path)
            .with_context(|| format!("read captcha image {}", path.display()))?;
        self.recognize_bytes(&bytes, mode, conf_threshold, iou_threshold)
    }

    pub fn recognize_bytes(
        &mut self,
        bytes: &[u8],
        mode: Mode,
        conf_threshold: f32,
        iou_threshold: f32,
    ) -> Result<Recognition> {
        self.ensure_open()?;
        let img = image::load_from_memory(bytes).context("decode captcha image (JPEG/PNG)")?;
        self.recognize_image(&img, mode, conf_threshold, iou_threshold)
    }

    pub fn recognize_image(
        &mut self,
        image: &DynamicImage,
        mode: Mode,
        conf_threshold: f32,
        iou_threshold: f32,
    ) -> Result<Recognition> {
        if self.closed {
            bail!(
                "captcha recognizer is closed (ONNX Runtime session was released); \
                 create a new CaptchaRecognizer or call release() only after inference"
            );
        }
        let session = self
            .session
            .as_mut()
            .ok_or_else(|| anyhow!("captcha recognizer is closed"))?;
        let t0 = Instant::now();
        let (data, scale, pad_x, pad_y, src_w, src_h) = preprocess(image);
        let input = Tensor::<f32>::from_array(([1usize, 3, INPUT_SIZE, INPUT_SIZE], data))
            .map_err(|e| anyhow!("create input tensor: {e}"))?;
        let outputs = session
            .run(ort::inputs![input])
            .map_err(|e| anyhow!("ONNX Runtime inference failed on provider `{}`: {e}", self.provider_used.as_str()))?;
        let (shape, values) = outputs[0]
            .try_extract_tensor::<f32>()
            .map_err(|e| anyhow!("extract output tensor: {e}"))?;
        let dims: Vec<usize> = shape.iter().map(|&d| d as usize).collect();
        let anchors: Vec<Anchor> = decode_anchors(&dims, values, self.names.len())?;
        let nc = self.names.len();
        let elapsed_ms = round2(t0.elapsed().as_secs_f64() * 1000.0);

        match mode {
            Mode::Slot => {
                let mut chars: Vec<CharResult> = Vec::with_capacity(4);
                for slot in 0..SLOT_CENTERS.len() {
                    let mut best: Option<&Anchor> = None;
                    for a in &anchors {
                        let cx_src = (a.cx - pad_x as f32) / scale;
                        let mut s = 0usize;
                        while s < SLOT_BOUNDS.len() && cx_src >= SLOT_BOUNDS[s] {
                            s += 1;
                        }
                        if s != slot {
                            continue;
                        }
                        if best.map(|b| a.best_score > b.best_score).unwrap_or(true) {
                            best = Some(a);
                        }
                    }
                    match best {
                        Some(a) => chars.push(CharResult {
                            char: self.names[a.best_idx].clone(),
                            confidence: round5(a.best_score as f64),
                            slot: Some(slot),
                            bbox: Some(to_source_bbox(a, scale, pad_x, pad_y, src_w, src_h)),
                        }),
                        None => chars.push(CharResult {
                            char: "?".to_string(),
                            confidence: 0.0,
                            slot: Some(slot),
                            bbox: None,
                        }),
                    }
                }
                let confs: Vec<f64> = chars.iter().map(|c| c.confidence).collect();
                let text: String = chars.iter().map(|c| c.char.as_str()).collect();
                let avg = if confs.is_empty() {
                    0.0
                } else {
                    confs.iter().sum::<f64>() / confs.len() as f64
                };
                let min_conf = confs.iter().cloned().fold(f64::INFINITY, f64::min);
                Ok(Recognition {
                    text,
                    confidence: round5(avg),
                    min_confidence: round5(if min_conf.is_finite() { min_conf } else { 0.0 }),
                    chars,
                    mode,
                    ms: elapsed_ms,
                    model: self.model_name.clone(),
                })
            }
            Mode::Nms => {
                let selected = nms(&anchors, conf_threshold, iou_threshold);
                let chars: Vec<CharResult> = selected
                    .iter()
                    .map(|a| CharResult {
                        char: self.names[a.best_idx].clone(),
                        confidence: round5(a.best_score as f64),
                        slot: None,
                        bbox: Some(to_source_bbox(a, scale, pad_x, pad_y, src_w, src_h)),
                    })
                    .collect();
                let text: String = chars.iter().map(|c| c.char.as_str()).collect();
                let avg = if chars.is_empty() {
                    0.0
                } else {
                    chars.iter().map(|c| c.confidence).sum::<f64>() / chars.len() as f64
                };
                let _ = nc;
                Ok(Recognition {
                    text,
                    confidence: round5(avg),
                    min_confidence: round5(avg),
                    chars,
                    mode,
                    ms: elapsed_ms,
                    model: self.model_name.clone(),
                })
            }
        }
    }
}

impl Drop for CaptchaRecognizer {
    fn drop(&mut self) {
        if self.session.is_some() {
            let _ = self.release();
        }
    }
}

fn ort_version() -> String {
    // ort exposes the runtime version via `ort::api()`? Keep a safe static:
    // the prebuilt bundle linked here is ONNX Runtime 1.31.0 (ort rc.15).
    "1.31.0 (ort 2.0.0-rc.15 prebuilt bundle)".to_string()
}

fn round5(v: f64) -> f64 {
    (v * 100000.0).round() / 100000.0
}

fn input_shape_of(session: &Session) -> Vec<i64> {
    use ort::value::ValueType;
    let dtype = session.inputs().first().map(|i| i.dtype().clone());
    match dtype {
        Some(ValueType::Tensor { shape, .. }) => shape.iter().copied().collect(),
        _ => Vec::new(),
    }
}

fn output_shape_of(session: &Session) -> Vec<i64> {
    use ort::value::ValueType;
    let dtype = session.outputs().first().map(|i| i.dtype().clone());
    match dtype {
        Some(ValueType::Tensor { shape, .. }) => shape.iter().copied().collect(),
        _ => Vec::new(),
    }
}

fn create_session(
    env: &Environment,
    model_path: &Path,
    provider: Provider,
    intra_op_threads: usize,
) -> Result<Session> {
    let mut eps: Vec<ExecutionProviderDispatch> = Vec::new();
    match provider {
        Provider::Cuda => eps.push(ep::CUDA::default().build().error_on_failure()),
        // `DeviceFilter::Any` lets DirectML consider every adapter Windows exposes
        // (GPU / NPU; on GPU-less VMs WARP if DirectML enumerates it) instead of
        // only hardware GPUs.  Whether a usable device exists is still verified
        // by ORT at registration time; failures surface as errors.
        Provider::Dml => eps.push(
            ep::DirectML::default()
                .with_device_filter(ep::directml::DeviceFilter::Any)
                .build()
                .error_on_failure(),
        ),
        Provider::Cpu => {}
        other => bail!("unsupported provider for session creation: {}", other.as_str()),
    }
    if provider != Provider::Cpu {
        // Keep CPU as fallback for any node the accelerator EP cannot take.
        eps.push(ep::CPU::default().build());
    }
    let builder = Session::builder(env).map_err(|e| anyhow!("create session builder: {e}"))?;
    let builder = builder
        .with_intra_threads(intra_op_threads.max(1))
        .map_err(|e| anyhow!("set intra-op threads: {e}"))?
        .with_inter_threads(1)
        .map_err(|e| anyhow!("set inter-op threads: {e}"))?
        .with_optimization_level(ort::session::builder::GraphOptimizationLevel::All)
        .map_err(|e| anyhow!("set graph optimization level: {e}"))?
        .with_execution_providers(&eps)
        .map_err(|e| anyhow!("register {} execution provider: {e}", provider.as_str()))?;
    let mut builder = builder;
    builder
        .commit_from_file(model_path)
        .map_err(|e| anyhow!("load ONNX model {}: {e}", model_path.display()))
}

#[derive(Debug, Clone, Copy)]
struct Anchor {
    cx: f32,
    cy: f32,
    w: f32,
    h: f32,
    best_idx: usize,
    best_score: f32,
}

/// Decode the raw YOLO11 detection head.  Accepts `[1, 4+nc, N]` (the exported
/// layout) and `[1, N, 4+nc]`; boxes are cx,cy,w,h in letterboxed pixels.
fn decode_anchors(dims: &[usize], values: &[f32], nc: usize) -> Result<Vec<Anchor>> {
    let ch = 4 + nc;
    let anchor_major = match dims {
        [n, c] => {
            if *c == ch && *n != ch {
                false
            } else if *n == ch && *c != ch {
                true
            } else {
                bail!("unexpected output shape {dims:?} for {nc} classes")
            }
        }
        [_b, c, n] => {
            if *c == ch {
                false
            } else if *n == ch {
                true
            } else {
                bail!("unexpected output shape {dims:?} for {nc} classes")
            }
        }
        other => bail!("unexpected output rank {other:?} for YOLO head"),
    };
    let anchor_count = if anchor_major {
        values.len() / ch
    } else {
        values.len() / ch
    };
    if anchor_count == 0 || anchor_count * ch != values.len() {
        bail!(
            "output tensor has {} floats, not divisible by {} channels",
            values.len(),
            ch
        );
    }
    let raw_score = |k: usize, c: usize| -> f32 {
        if anchor_major {
            values[k * ch + 4 + c]
        } else {
            values[(4 + c) * anchor_count + k]
        }
    };
    let box_of = |k: usize| -> [f32; 4] {
        if anchor_major {
            [
                values[k * ch],
                values[k * ch + 1],
                values[k * ch + 2],
                values[k * ch + 3],
            ]
        } else {
            [
                values[k],
                values[anchor_count + k],
                values[2 * anchor_count + k],
                values[3 * anchor_count + k],
            ]
        }
    };
    // The exported head already applies sigmoid.  Guard for raw logits (same
    // heuristic as scripts/predict.py).
    let mut s_min = f32::INFINITY;
    let mut s_max = f32::NEG_INFINITY;
    for k in 0..anchor_count {
        for c in 0..nc {
            let v = raw_score(k, c);
            if v < s_min {
                s_min = v;
            }
            if v > s_max {
                s_max = v;
            }
        }
    }
    let apply_sigmoid = s_max > 1.5 || s_min < -0.01;
    let mut out = Vec::with_capacity(anchor_count);
    for k in 0..anchor_count {
        let b = box_of(k);
        let mut best_idx = 0usize;
        let mut best_score = f32::NEG_INFINITY;
        for c in 0..nc {
            let mut s = raw_score(k, c);
            if apply_sigmoid {
                s = 1.0 / (1.0 + (-s.clamp(-60.0, 60.0)).exp());
            }
            if s > best_score {
                best_score = s;
                best_idx = c;
            }
        }
        out.push(Anchor {
            cx: b[0],
            cy: b[1],
            w: b[2],
            h: b[3],
            best_idx,
            best_score,
        });
    }
    Ok(out)
}

fn to_source_bbox(a: &Anchor, scale: f32, pad_x: i32, pad_y: i32, w: u32, h: u32) -> [f64; 4] {
    let x0 = (a.cx - a.w / 2.0 - pad_x as f32) / scale;
    let y0 = (a.cy - a.h / 2.0 - pad_y as f32) / scale;
    let x1 = (a.cx + a.w / 2.0 - pad_x as f32) / scale;
    let y1 = (a.cy + a.h / 2.0 - pad_y as f32) / scale;
    [
        round2(x0.clamp(0.0, w as f32) as f64),
        round2(y0.clamp(0.0, h as f32) as f64),
        round2(x1.clamp(0.0, w as f32) as f64),
        round2(y1.clamp(0.0, h as f32) as f64),
    ]
}

fn nms(anchors: &[Anchor], conf_threshold: f32, iou_threshold: f32) -> Vec<Anchor> {
    let mut order: Vec<usize> = (0..anchors.len())
        .filter(|&i| anchors[i].best_score >= conf_threshold)
        .collect();
    order.sort_by(|&a, &b| {
        anchors[b]
            .best_score
            .partial_cmp(&anchors[a].best_score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let mut selected: Vec<usize> = Vec::new();
    for i in order {
        if selected.len() >= 100 {
            break;
        }
        let ai = &anchors[i];
        let (ax0, ay0, ax1, ay1) = (
            ai.cx - ai.w / 2.0,
            ai.cy - ai.h / 2.0,
            ai.cx + ai.w / 2.0,
            ai.cy + ai.h / 2.0,
        );
        let area_i = (ax1 - ax0) * (ay1 - ay0);
        let mut ok = true;
        for &j in &selected {
            let aj = &anchors[j];
            if ai.best_idx != aj.best_idx {
                continue;
            }
            let (bx0, by0, bx1, by1) = (
                aj.cx - aj.w / 2.0,
                aj.cy - aj.h / 2.0,
                aj.cx + aj.w / 2.0,
                aj.cy + aj.h / 2.0,
            );
            let xx1 = ax0.max(bx0);
            let yy1 = ay0.max(by0);
            let xx2 = ax1.min(bx1);
            let yy2 = ay1.min(by1);
            let inter = (xx2 - xx1).max(0.0) * (yy2 - yy1).max(0.0);
            let area_j = (bx1 - bx0) * (by1 - by0);
            if inter / (area_i + area_j - inter).max(1e-9) > iou_threshold {
                ok = false;
                break;
            }
        }
        if ok {
            selected.push(i);
        }
    }
    let mut out: Vec<Anchor> = selected.into_iter().map(|i| anchors[i]).collect();
    out.sort_by(|a, b| a.cx.partial_cmp(&b.cx).unwrap_or(std::cmp::Ordering::Equal));
    out
}

/// PIL-compatible letterbox: aspect-preserving bilinear resize, centered on a
/// 114-gray 192x192 canvas, RGB -> NCHW, /255.
fn preprocess(image: &DynamicImage) -> (Vec<f32>, f32, i32, i32, u32, u32) {
    let rgb: RgbImage = image.to_rgb8();
    let (w, h) = rgb.dimensions();
    let scale = (INPUT_SIZE as f32 / w as f32).min(INPUT_SIZE as f32 / h as f32);
    let nw = ((w as f32 * scale).round() as u32).max(1).min(INPUT_SIZE as u32);
    let nh = ((h as f32 * scale).round() as u32).max(1).min(INPUT_SIZE as u32);
    let resized = image::imageops::resize(&rgb, nw, nh, FilterType::Triangle);
    let mut canvas = RgbImage::from_pixel(INPUT_SIZE as u32, INPUT_SIZE as u32, Rgb([114, 114, 114]));
    let px = (INPUT_SIZE as u32 - nw) / 2;
    let py = (INPUT_SIZE as u32 - nh) / 2;
    image::imageops::overlay(&mut canvas, &resized, px as i64, py as i64);
    let plane = INPUT_SIZE * INPUT_SIZE;
    let mut data = vec![0.0f32; 3 * plane];
    for (i, pixel) in canvas.pixels().enumerate() {
        data[i] = pixel[0] as f32 / 255.0;
        data[plane + i] = pixel[1] as f32 / 255.0;
        data[2 * plane + i] = pixel[2] as f32 / 255.0;
    }
    (data, scale, px as i32, py as i32, w, h)
}

/// Resolve the model path: explicit arg > `NWAFU_CAPTCHA_YOLO_MODEL` >
/// `<exe dir>/../models/nwafu-captcha-yolo.onnx` > `<exe dir>/models/...` >
/// `./models/...`.  This lets the binary live in `sdk/captcha-yolo/bin/`.
pub fn resolve_model_path(explicit: Option<&Path>, env: Option<&str>, exe: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    if let Some(v) = env.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(v));
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(exe) = exe {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("../models/nwafu-captcha-yolo.onnx"));
            candidates.push(dir.join("models/nwafu-captcha-yolo.onnx"));
        }
    }
    candidates.push(PathBuf::from("models/nwafu-captcha-yolo.onnx"));
    candidates.push(PathBuf::from("../models/nwafu-captcha-yolo.onnx"));
    candidates.into_iter().find(|p| p.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_parse_and_env_precedence() {
        assert_eq!(provider_from_sources(None, None).unwrap(), Provider::Auto);
        assert_eq!(provider_from_sources(Some("CPU"), None).unwrap(), Provider::Cpu);
        assert_eq!(provider_from_sources(Some("dml"), Some("cuda")).unwrap(), Provider::Dml);
        assert_eq!(provider_from_sources(None, Some("cuda")).unwrap(), Provider::Cuda);
        assert_eq!(provider_from_sources(None, Some(" winml ")).unwrap(), Provider::Winml);
        assert_eq!(provider_from_sources(Some("directml"), None).unwrap(), Provider::Dml);
        assert!(provider_from_sources(Some("tpu"), None).is_err());
        assert!(provider_from_sources(None, Some("gpu")).is_err());
    }

    #[test]
    fn auto_order_is_cuda_dml_cpu_and_skips_uncompiled() {
        let all = [Provider::Cuda, Provider::Dml, Provider::Cpu];
        assert_eq!(plan_providers(Provider::Auto, &all).unwrap(), vec![Provider::Cuda, Provider::Dml, Provider::Cpu]);
        assert_eq!(plan_providers(Provider::Auto, &[Provider::Dml, Provider::Cpu]).unwrap(), vec![Provider::Dml, Provider::Cpu]);
        assert_eq!(plan_providers(Provider::Auto, &[Provider::Cpu]).unwrap(), vec![Provider::Cpu]);
        assert_eq!(plan_providers(Provider::Auto, &[]).unwrap(), vec![Provider::Cpu]);
    }

    #[test]
    fn explicit_provider_is_strict_and_winml_is_documented_unsupported() {
        let all = [Provider::Cuda, Provider::Dml, Provider::Cpu];
        assert_eq!(plan_providers(Provider::Cuda, &all).unwrap(), vec![Provider::Cuda]);
        assert_eq!(plan_providers(Provider::Dml, &all).unwrap(), vec![Provider::Dml]);
        assert_eq!(plan_providers(Provider::Cpu, &all).unwrap(), vec![Provider::Cpu]);
        // Explicit CUDA on a CPU-only ORT build must error, not pretend.
        assert!(plan_providers(Provider::Cuda, &[Provider::Cpu]).is_err());
        let err = plan_providers(Provider::Winml, &all).unwrap_err().to_string();
        assert!(err.contains("LearningModel.LoadFromFilePath"), "{err}");
        assert!(err.contains("--provider dml"), "{err}");
    }

    #[test]
    fn model_path_resolution_prefers_explicit_then_env() {
        let explicit = Path::new("custom.onnx");
        assert_eq!(
            resolve_model_path(Some(explicit), Some("env.onnx"), None),
            Some(PathBuf::from("custom.onnx"))
        );
        assert_eq!(
            resolve_model_path(None, Some("env.onnx"), None),
            Some(PathBuf::from("env.onnx"))
        );
    }
}
