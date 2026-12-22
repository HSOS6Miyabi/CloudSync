//! Native CLI for the NWAFU image-captcha YOLO11n ONNX detector.
//!
//! One-shot: load model -> recognize image(s) -> drop ONNX Runtime session,
//! trim working set -> exit.  Same JSON contract as `scripts/predict.py`.

use std::io::Read;
use std::path::PathBuf;
use std::time::Instant;

use nwafu_captcha_yolo::{
    compiled_providers, plan_providers, provider_from_sources, resolve_model_path, CaptchaRecognizer,
    Mode, Provider, ReleaseReport, MODEL_ENV, PROVIDER_ENV,
};
use serde_json::{json, Value};

const HELP: &str = "\
nwafu-captcha-yolo - native ONNX Runtime NWAFU 80x30 image-captcha recognizer (YOLO11n)

USAGE:
    nwafu-captcha-yolo <IMAGE>... [OPTIONS]
    nwafu-captcha-yolo --stdin [OPTIONS]          # raw JPEG/PNG bytes -> JSON

OPTIONS:
    --provider <auto|cpu|dml|cuda|winml>  auto: cuda > directml > cpu (default; env NWAFU_CAPTCHA_YOLO_PROVIDER)
    --model <PATH>                        ONNX model (default: ../models/nwafu-captcha-yolo.onnx next to exe;
                                          env NWAFU_CAPTCHA_YOLO_MODEL)
    --mode <slot|nms>                     slot: fixed 4-slot decode (default); nms: generic class-aware NMS
    --threshold <F>                       score threshold for --mode nms (default 0.0)
    --iou <F>                             IoU threshold for --mode nms (default 0.5)
    --threads <N>                         ONNX Runtime intra-op threads (default 1)
    --repeat <N>                          run inference N times per image (benchmark; session released once at end)
    --text                                print only the 4-character text (one line per image)
    --ndjson                              one JSON object per image
    --json                                force JSON output (default)
    --stats                               print memory/provider summary on stderr in --text/--ndjson modes
    -h, --help / -V, --version

PROVIDERS (native ONNX Runtime 1.31 prebuilt bundle: CPU + DirectML + CUDA 13):
    cpu    CPUExecutionProvider only
    dml    DirectMLExecutionProvider (+ CPU fallback for unsupported nodes); Windows only
    cuda   CUDAExecutionProvider (+ CPU fallback); needs an NVIDIA GPU driver + CUDA 13/cuDNN 9 runtime DLLs
    auto   try CUDA, then DirectML, then CPU; failed attempts are reported in fallback_reason
    winml  not an ORT execution provider in this build; WinML model load is verified separately by
           scripts/winml_probe.ps1 via Windows.AI.MachineLearning LearningModel.LoadFromFilePath.
           Use dml (the accelerator behind WinML) or auto/cpu.

OUTPUT (default JSON): {text, confidence, min_confidence, chars, mode, charset, ms, model,
  provider_requested, provider_used, execution_providers, providers_available, provider_attempts,
  fallback_reason, load_ms, input_shape, output_shape, memory, unload}
EXIT: 0 ok; 2 usage error or incomplete slot decode (--stdin); 3 provider/model setup error; 1 runtime error.
";

struct Args {
    images: Vec<PathBuf>,
    model: Option<PathBuf>,
    provider: Option<String>,
    mode: Mode,
    threshold: f32,
    iou: f32,
    threads: usize,
    text: bool,
    json: bool,
    ndjson: bool,
    stdin: bool,
    repeat: usize,
    stats: bool,
    help: bool,
    version: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        images: Vec::new(),
        model: None,
        provider: None,
        mode: Mode::Slot,
        threshold: 0.0,
        iou: 0.5,
        threads: 1,
        text: false,
        json: false,
        ndjson: false,
        stdin: false,
        repeat: 1,
        stats: false,
        help: false,
        version: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut need = |name: &str| -> Result<String, String> {
            it.next().ok_or_else(|| format!("option {name} needs a value"))
        };
        match arg.as_str() {
            "-h" | "--help" => args.help = true,
            "-V" | "--version" => args.version = true,
            "--text" => args.text = true,
            "--json" => args.json = true,
            "--ndjson" => args.ndjson = true,
            "--stdin" => args.stdin = true,
            "--stats" => args.stats = true,
            "--provider" => args.provider = Some(need("--provider")?),
            "--model" => args.model = Some(PathBuf::from(need("--model")?)),
            "--mode" => args.mode = Mode::parse(&need("--mode")?).map_err(|e| e.to_string())?,
            "--threshold" => {
                args.threshold = need("--threshold")?
                    .parse::<f32>()
                    .map_err(|_| "--threshold must be a number".to_string())?
            }
            "--iou" => {
                args.iou = need("--iou")?
                    .parse::<f32>()
                    .map_err(|_| "--iou must be a number".to_string())?
            }
            "--threads" | "--intra-op" => {
                args.threads = need("--threads")?
                    .parse::<usize>()
                    .map_err(|_| "--threads must be a positive integer".to_string())?
                    .max(1)
            }
            "--repeat" => {
                args.repeat = need("--repeat")?
                    .parse::<usize>()
                    .map_err(|_| "--repeat must be a positive integer".to_string())?
                    .max(1)
            }
            other if other.starts_with("--provider=") => {
                args.provider = Some(other["--provider=".len()..].to_string())
            }
            other if other.starts_with("--model=") => {
                args.model = Some(PathBuf::from(&other["--model=".len()..]))
            }
            other if other.starts_with("--mode=") => {
                args.mode = Mode::parse(&other["--mode=".len()..]).map_err(|e| e.to_string())?
            }
            other if other.starts_with("--repeat=") => {
                args.repeat = other["--repeat=".len()..]
                    .parse::<usize>()
                    .map_err(|_| "--repeat must be a positive integer".to_string())?
                    .max(1)
            }
            other if other.starts_with('-') && other != "-" => {
                return Err(format!("unknown option `{other}` (see --help)"))
            }
            other => args.images.push(PathBuf::from(other)),
        }
    }
    Ok(args)
}

fn error_json(message: &str, extra: Value) -> Value {
    let mut obj = json!({ "error": message });
    if let (Some(map), Some(extra)) = (obj.as_object_mut(), extra.as_object()) {
        for (k, v) in extra {
            map.insert(k.clone(), v.clone());
        }
    }
    obj
}

fn providers_available_names() -> Vec<String> {
    if nwafu_captcha_yolo::init_runtime().is_ok() {
        compiled_providers().iter().map(|p| p.as_str().to_string()).collect()
    } else {
        Vec::new()
    }
}

fn main() {
    let code = run();
    std::process::exit(code);
}

fn run() -> i32 {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{}", error_json(&e, json!({})));
            return 2;
        }
    };
    if args.help {
        print!("{HELP}");
        return 0;
    }
    if args.version {
        println!("nwafu-captcha-yolo {}", env!("CARGO_PKG_VERSION"));
        return 0;
    }
    let env_provider = std::env::var(PROVIDER_ENV).ok();
    let requested = match provider_from_sources(args.provider.as_deref(), env_provider.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{}", error_json(&e.to_string(), json!({"provider_requested": args.provider})));
            return 2;
        }
    };
    let env_model = std::env::var(MODEL_ENV).ok();
    let exe = std::env::current_exe().ok();
    let model = match resolve_model_path(args.model.as_deref(), env_model.as_deref(), exe.as_deref()) {
        Some(p) => p,
        None => {
            eprintln!(
                "{}",
                error_json(
                    "ONNX model not found; pass --model or set NWAFU_CAPTCHA_YOLO_MODEL",
                    json!({"provider_requested": requested.as_str()})
                )
            );
            return 3;
        }
    };

    // WinML is not an ORT EP in the prebuilt bundle; give the documented error
    // with the compiled provider list, before loading anything.
    if requested == Provider::Winml {
        let available = providers_available_names();
        let compiled: Vec<Provider> = available
            .iter()
            .filter_map(|s| Provider::parse(s).ok())
            .collect();
        let msg = plan_providers(requested, &compiled)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_else(|| "winml is unsupported".to_string());
        eprintln!(
            "{}",
            error_json(
                &msg,
                json!({"provider_requested": "winml", "provider_used": null, "providers_available": available, "winml_load_probe": "scripts/winml_probe.ps1"})
            )
        );
        return 3;
    }

    let start_ws = nwafu_captcha_yolo::working_set_mb_public();
    let mut rec = match CaptchaRecognizer::load(&model, requested, args.threads) {
        Ok(r) => r,
        Err(e) => {
            let available = providers_available_names();
            eprintln!(
                "{}",
                error_json(
                    &format!("{e:#}"),
                    json!({"provider_requested": requested.as_str(), "provider_used": null, "providers_available": available})
                )
            );
            return 3;
        }
    };
    let load_report = rec.load_report().clone();
    let after_load_ws = rec.working_set_mb();

    // ---- inference phase (always followed by release) ---------------------
    enum Output {
        Stdin((Value, bool)),
        Results(Vec<(Option<String>, Value, bool)>),
        Text(Vec<String>),
        Ndjson(Vec<Value>),
    }

    let outcome: Result<Output, (String, i32)> = if args.stdin {
        let mut buf = Vec::new();
        match std::io::stdin().read_to_end(&mut buf) {
            Ok(_) => match rec.recognize_bytes(&buf, args.mode, args.threshold, args.iou) {
                Ok(r) => {
                    let incomplete = r.text.contains('?');
                    Ok(Output::Stdin((r.to_json(), incomplete)))
                }
                Err(e) => Err((format!("{e:#}"), 1)),
            },
            Err(e) => Err((format!("read stdin: {e}"), 1)),
        }
    } else {
        if args.images.is_empty() {
            Err(("provide image path(s) or --stdin".to_string(), 2))
        } else {
            let mut results: Vec<(Option<String>, Value, bool)> = Vec::new();
            let mut texts: Vec<String> = Vec::new();
            let mut ndjson: Vec<Value> = Vec::new();
            let mut err: Option<(String, i32)> = None;
            for p in &args.images {
                if !p.is_file() {
                    eprintln!("error: no such image: {}", p.display());
                    continue;
                }
                let file = p.to_string_lossy().to_string();
                if args.repeat > 1 {
                    let mut last: Option<(String, f64)> = None;
                    let mut timings: Vec<f64> = Vec::new();
                    let mut total_err: Option<String> = None;
                    let t0 = Instant::now();
                    for _ in 0..args.repeat {
                        match rec.recognize_path(p, args.mode, args.threshold, args.iou) {
                            Ok(r) => {
                                timings.push(r.ms);
                                last = Some((r.text.clone(), r.confidence));
                            }
                            Err(e) => {
                                total_err = Some(format!("{e:#}"));
                                break;
                            }
                        }
                    }
                    if let Some(e) = total_err {
                        err = Some((e, 1));
                        break;
                    }
                    let mean = if timings.is_empty() {
                        0.0
                    } else {
                        timings.iter().sum::<f64>() / timings.len() as f64
                    };
                    let total_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;
                    let (text, confidence) = last.unwrap_or_else(|| (String::new(), 0.0));
                    let obj = json!({
                        "file": file,
                        "text": text,
                        "confidence": confidence,
                        "repeat": args.repeat,
                        "mean_ms": (mean * 100.0).round() / 100.0,
                        "total_ms": total_ms,
                    });
                    results.push((Some(file), obj, false));
                } else {
                    match rec.recognize_path(p, args.mode, args.threshold, args.iou) {
                        Ok(r) => {
                            let text = r.text.clone();
                            let incomplete = text.contains('?');
                            let obj = r.to_json();
                            if args.text {
                                texts.push(text);
                            } else if args.ndjson {
                                ndjson.push(obj.clone());
                            }
                            results.push((Some(file), obj, incomplete));
                        }
                        Err(e) => {
                            err = Some((format!("{e:#}"), 1));
                            break;
                        }
                    }
                }
            }
            if let Some(e) = err {
                Err(e)
            } else if results.is_empty() {
                Err(("no readable input images".to_string(), 2))
            } else if args.text {
                Ok(Output::Text(texts))
            } else if args.ndjson {
                Ok(Output::Ndjson(ndjson))
            } else {
                Ok(Output::Results(results))
            }
        }
    };

    let after_inference_ws = rec.working_set_mb();
    // Explicit unload: drop the ORT session, then trim the working set.  This
    // runs on every path (success or error); the process exits right after.
    let release: ReleaseReport = rec.release();
    let closed_after_release = rec.is_closed();
    let after_release_ws = rec.working_set_mb();

    let memory = json!({
        "working_set_mb_at_start": start_ws,
        "working_set_mb_after_load": after_load_ws,
        "working_set_mb_after_inference": after_inference_ws,
        "working_set_mb_after_release": after_release_ws,
        "session_closed": closed_after_release,
        "trim_mechanism": if cfg!(windows) { "EmptyWorkingSet + SetProcessWorkingSetSize(-1,-1)" } else { "none (non-Windows)" },
    });
    let unload = release.to_json();

    let decorate = |mut obj: Value| -> Value {
        if let Some(map) = obj.as_object_mut() {
            if let Some(lr) = load_report.to_json().as_object() {
                for (k, v) in lr {
                    map.insert(k.clone(), v.clone());
                }
            }
            map.insert("memory".to_string(), memory.clone());
            map.insert("unload".to_string(), unload.clone());
        }
        obj
    };

    match outcome {
        Ok(Output::Stdin((value, incomplete))) => {
            println!("{}", decorate(value));
            if incomplete {
                2
            } else {
                0
            }
        }
        Ok(Output::Text(texts)) => {
            for t in texts {
                println!("{t}");
            }
            if args.stats {
                eprintln!(
                    "{}",
                    decorate(json!({"mode": "text", "provider_used": load_report.provider_used.as_str()}))
                );
            }
            0
        }
        Ok(Output::Ndjson(values)) => {
            for v in values {
                println!("{}", decorate(v));
            }
            if args.stats {
                eprintln!(
                    "{}",
                    decorate(json!({"mode": "ndjson", "provider_used": load_report.provider_used.as_str()}))
                );
            }
            0
        }
        Ok(Output::Results(results)) => {
            let mut decorated: Vec<Value> = results
                .into_iter()
                .map(|(_, obj, _)| decorate(obj))
                .collect();
            if decorated.len() == 1 && args.repeat <= 1 {
                println!("{}", decorated.remove(0));
            } else {
                println!("{}", Value::Array(decorated));
            }
            0
        }
        Err((e, code)) => {
            let available = providers_available_names();
            eprintln!(
                "{}",
                error_json(
                    &e,
                    json!({
                        "provider_requested": load_report.provider_requested.as_str(),
                        "provider_used": load_report.provider_used.as_str(),
                        "providers_available": available,
                        "memory": memory,
                        "unload": unload,
                    })
                )
            );
            code
        }
    }
}
