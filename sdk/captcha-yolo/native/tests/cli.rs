//! End-to-end tests for the native YOLO11n ONNX recognizer.
//!
//! Run with:  cargo test --release
//! CPU is the only provider assumed; DML/CUDA tests accept the honest
//! "provider unavailable" outcome and assert the fallback/error is explicit.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use nwafu_captcha_yolo::{CaptchaRecognizer, Mode, Provider, CHARSET};
use serde_json::Value;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn model() -> PathBuf {
    root().join("models/nwafu-captcha-yolo.onnx")
}

fn image(name: &str) -> PathBuf {
    root().join("data/raw").join(name)
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_nwafu-captcha-yolo")
}

fn run(args: &[&str]) -> (i32, Value, String) {
    let out: Output = Command::new(bin()).args(args).output().expect("spawn native CLI");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let json = serde_json::from_str::<Value>(&stdout)
        .or_else(|_| serde_json::from_str::<Value>(&stderr))
        .unwrap_or(Value::Null);
    (code, json, stderr)
}

#[test]
fn closed_recognizer_rejects_inference_and_release_is_idempotent() {
    let mut rec = CaptchaRecognizer::load(&model(), Provider::Cpu, 1).expect("load CPU session");
    assert_eq!(rec.provider_used(), Provider::Cpu);
    assert!(!rec.is_closed());
    let r = rec
        .recognize_path(&image("img_0058.jpg"), Mode::Slot, 0.0, 0.5)
        .expect("first inference");
    assert_eq!(r.text, "Fiew");
    assert_eq!(r.chars.len(), 4);
    assert_eq!(CHARSET.len(), 55);
    assert!(r.chars.iter().all(|c| c.slot.is_some() && c.bbox.is_some()));

    let report = rec.release();
    assert!(report.released, "session must be dropped");
    assert!(report.session_dropped);
    assert!(!report.already_closed);
    assert!(rec.is_closed());
    assert!(report.trim_requested);
    if cfg!(windows) {
        assert!(report.trimmed, "working-set trim should succeed on Windows");
        let before = report.working_set_before_mb.expect("working set before");
        let after = report.working_set_after_mb.expect("working set after");
        assert!(after < before, "working set should shrink after release: {before} -> {after}");
    }

    // Closed state: inference must fail clearly, not silently reload.
    let err = rec
        .recognize_path(&image("img_0058.jpg"), Mode::Slot, 0.0, 0.5)
        .expect_err("inference after release must error");
    assert!(err.to_string().contains("closed"), "unexpected error: {err}");
    let err2 = rec
        .recognize_bytes(b"not an image", Mode::Nms, 0.0, 0.5)
        .expect_err("closed check must run first");
    assert!(err2.to_string().contains("closed"), "unexpected error: {err2}");

    // Idempotent second release: no session to drop, already closed reported.
    let again = rec.close();
    assert!(!again.released);
    assert!(again.already_closed);
    assert!(!again.session_dropped);
    // Drop after explicit release must be a no-op (no double free / panic).

    // A fresh recognizer in the same process can load again (session was only dropped).
    let mut rec2 = CaptchaRecognizer::load(&model(), Provider::Cpu, 1).expect("reload after release");
    let r2 = rec2.recognize_path(&image("img_0058.jpg"), Mode::Slot, 0.0, 0.5).unwrap();
    assert_eq!(r2.text, "Fiew");
    drop(rec2);
}


#[test]
fn cli_cpu_json_contract_provider_and_explicit_unload() {
    let sample = image("img_0058.jpg");
    let out = Command::new(bin()).args([sample.to_str().unwrap(), "--provider", "cpu"]).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).expect("JSON stdout");
    assert_eq!(v["text"], "Fiew");
    assert_eq!(v["mode"], "slot");
    assert_eq!(v["model"], "nwafu-captcha-yolo.onnx");
    assert_eq!(v["provider_requested"], "cpu");
    assert_eq!(v["provider_used"], "cpu");
    assert_eq!(v["execution_providers"], serde_json::json!(["CPUExecutionProvider"]));
    assert!(v["providers_available"].as_array().unwrap().iter().any(|p| p == "cpu"));
    assert!(v["fallback_reason"].is_null());
    assert!(v["input_shape"] == serde_json::json!([1, 3, 192, 192]));
    assert!(v["output_shape"] == serde_json::json!([1, 59, 756]));
    assert!(v["confidence"].as_f64().unwrap() > 0.9);
    assert!(v["ms"].as_f64().unwrap() > 0.0);
    assert_eq!(v["chars"].as_array().unwrap().len(), 4);
    // Explicit unload evidence: session dropped + working set trimmed after inference.
    assert_eq!(v["unload"]["released"], true);
    assert_eq!(v["unload"]["session_dropped"], true);
    assert_eq!(v["unload"]["already_closed"], false);
    assert_eq!(v["memory"]["session_closed"], true);
    if cfg!(windows) {
        assert_eq!(v["unload"]["trimmed"], true);
        let after_inf = v["memory"]["working_set_mb_after_inference"].as_f64().unwrap();
        let after_rel = v["memory"]["working_set_mb_after_release"].as_f64().unwrap();
        assert!(after_rel < after_inf, "expected trim: {after_inf} -> {after_rel}");
        assert!(after_rel < 16.0, "working set should be tiny after release, got {after_rel} MiB");
    }
    // (One-shot child has exited; no lingering helper process by construction.)

}

#[test]
fn cli_text_stdin_ndjson_repeat_and_missing_file() {
    let sample = image("img_0058.jpg");
    let s = sample.to_str().unwrap();

    let text = Command::new(bin()).args([s, "--provider", "cpu", "--text"]).output().unwrap();
    assert_eq!(text.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&text.stdout).trim(), "Fiew");

    let bytes = std::fs::read(&sample).unwrap();
    let mut child = Command::new(bin())
        .args(["--stdin", "--provider", "cpu"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    child.stdin.take().unwrap().write_all(&bytes).unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["text"], "Fiew");
    assert_eq!(v["unload"]["released"], true);

    let nd = Command::new(bin()).args([s, s, "--provider", "cpu", "--ndjson"]).output().unwrap();
    assert_eq!(nd.status.code(), Some(0));
    let lines: Vec<Value> = String::from_utf8_lossy(&nd.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert!(lines.iter().all(|v| v["text"] == "Fiew" && v["unload"]["released"] == true));

    let rep = Command::new(bin()).args([s, "--provider", "cpu", "--repeat", "5"]).output().unwrap();
    assert_eq!(rep.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&rep.stdout).unwrap();
    let arr = v.as_array().expect("repeat output is an array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["repeat"], 5);
    assert_eq!(arr[0]["text"], "Fiew");
    assert!(arr[0]["mean_ms"].as_f64().unwrap() > 0.0);
    assert_eq!(arr[0]["unload"]["released"], true);
    assert_eq!(arr[0]["memory"]["session_closed"], true);

    // Missing files are reported and skipped; no readable image => non-zero, no panic.
    let miss = Command::new(bin()).args(["data/raw/__definitely_missing_captcha__.jpg", "--provider", "cpu"]).output().unwrap();
    assert_eq!(miss.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&miss.stderr).contains("no such image"));
}

#[test]
fn cli_provider_selection_fallback_and_env() {
    let sample = image("img_0058.jpg");
    let s = sample.to_str().unwrap();

    // Environment variable is honored when --provider is absent.
    let envout = Command::new(bin()).args([s]).env("NWAFU_CAPTCHA_YOLO_PROVIDER", "cpu").output().unwrap();
    assert_eq!(envout.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&envout.stdout).unwrap();
    assert_eq!(v["provider_used"], "cpu");
    assert_eq!(v["provider_requested"], "cpu");

    // CLI overrides the environment.
    let cli = Command::new(bin()).args([s, "--provider", "cpu"])
        .env("NWAFU_CAPTCHA_YOLO_PROVIDER", "cuda").output().unwrap();
    assert_eq!(cli.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&cli.stdout).unwrap();
    assert_eq!(v["provider_requested"], "cpu");
    assert_eq!(v["provider_used"], "cpu");

    // Invalid env value: explicit error, no inference.
    let bad = Command::new(bin()).args([s]).env("NWAFU_CAPTCHA_YOLO_PROVIDER", "tpu").output().unwrap();
    assert_eq!(bad.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("unknown provider"));

    // auto: cuda > dml > cpu; if the accelerator is unavailable, fallback is explicit.
    let auto = Command::new(bin()).args([s, "--provider", "auto"]).output().unwrap();
    assert_eq!(auto.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&auto.stderr));
    let v: Value = serde_json::from_slice(&auto.stdout).unwrap();
    let used = v["provider_used"].as_str().unwrap().to_string();
    assert!(["cuda", "dml", "cpu"].contains(&used.as_str()), "unexpected provider_used {used}");
    assert_eq!(v["text"], "Fiew");
    assert_eq!(v["unload"]["released"], true);
    let avail: Vec<String> = v["providers_available"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
    if used == "cpu" {
        assert_eq!(v["execution_providers"], serde_json::json!(["CPUExecutionProvider"]));
        if avail.iter().any(|p| p == "cuda" || p == "dml") {
            let reason = v["fallback_reason"].as_str().expect("auto fallback must explain why");
            assert!(reason.contains("cuda") || reason.contains("dml"), "reason: {reason}");
        }
    } else if used == "dml" {
        assert!(v["execution_providers"].as_array().unwrap().iter().any(|x| x == "DmlExecutionProvider"));
    } else {
        assert!(v["execution_providers"].as_array().unwrap().iter().any(|x| x == "CUDAExecutionProvider"));
    }

    // Explicit dml/cuda: either succeed on that EP or fail loudly (exit 3), never claim another EP.
    for p in ["dml", "cuda"] {
        let out = Command::new(bin()).args([s, "--provider", p]).output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        match out.status.code() {
            Some(0) => {
                let v: Value = serde_json::from_slice(&out.stdout).unwrap();
                assert_eq!(v["provider_used"], p);
                assert!(v["execution_providers"].as_array().unwrap().iter().any(|x| x.as_str().unwrap().to_ascii_lowercase().contains(p)));
                assert_eq!(v["text"], "Fiew");
            }
            Some(3) => {
                assert!(stderr.contains("provider"), "expected provider error, got: {stderr}");
                assert!(stderr.contains(p), "error should name the provider: {stderr}");
                assert!(stderr.contains("\"provider_used\":null"), "provider_used must be null on failure: {stderr}");
            }
            other => panic!("unexpected exit code {other:?} for --provider {p}; stderr: {stderr}"),
        }
    }

    // winml is documented as a separate API, not silently mapped to another EP.
    let w = run(&[s, "--provider", "winml"]);
    assert_eq!(w.0, 3);
    let msg = w.2;
    assert!(msg.contains("winml") && msg.contains("LearningModel.LoadFromFilePath"), "stderr: {msg}");
    assert!(msg.contains("--provider dml"), "stderr: {msg}");
}

#[test]
fn native_accuracy_matches_python_on_holdout() {
    let split = std::fs::read_to_string(root().join("data/split.csv")).unwrap();
    let test_rows: Vec<(String, String)> = split
        .lines()
        .skip(1)
        .filter_map(|l| {
            let cols: Vec<&str> = l.split(',').collect();
            if cols.len() >= 3 && cols[2] == "test" {
                Some((cols[0].to_string(), cols[1].to_string()))
            } else {
                None
            }
        })
        .collect();
    assert_eq!(test_rows.len(), 30);
    let mut rec = CaptchaRecognizer::load(&model(), Provider::Cpu, 1).unwrap();
    let mut correct_chars = 0usize;
    let mut correct_full = 0usize;
    let mut errors = Vec::new();
    let mut latencies = Vec::new();
    for (file, label) in &test_rows {
        let r = rec.recognize_path(&image(file), Mode::Slot, 0.0, 0.5).unwrap();
        latencies.push(r.ms);
        for (a, b) in r.text.chars().zip(label.chars()) {
            if a == b {
                correct_chars += 1;
            }
        }
        if &r.text == label {
            correct_full += 1;
        } else {
            errors.push(format!("{file}: {label} -> {}", r.text));
        }
    }
    let _ = rec.release();
    let char_acc = correct_chars as f64 / 120.0;
    let full_acc = correct_full as f64 / 30.0;
    println!(
        "native holdout: char {correct_chars}/120 ({:.1}%), full {correct_full}/30 ({:.1}%); errors: {errors:?}",
        char_acc * 100.0,
        full_acc * 100.0
    );
    assert!(char_acc >= 0.95, "char accuracy regressed: {char_acc:.3}");
    assert!(full_acc >= 0.80, "full accuracy regressed: {full_acc:.3}");
}

