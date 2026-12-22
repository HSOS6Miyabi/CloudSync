#!/usr/bin/env python3
"""Re-measure native YOLO helper evidence (CPU inference, providers, unload).

Run from sdk/captcha-yolo:  python scripts/native_evidence.py
Writes reports/native_evidence.json.  Only CPU is assumed available; DML/CUDA
outcomes on the build VM are recorded verbatim (they are unavailable there).
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXE = ROOT / "bin" / "nwafu-captcha-yolo.exe"
IMG = ROOT / "data" / "raw" / "img_0058.jpg"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(args: list[str], env: dict | None = None, timeout: int = 90) -> dict:
    e = dict(os.environ)
    e.pop("NWAFU_CAPTCHA_YOLO_PROVIDER", None)
    if env:
        e.update(env)
    t0 = time.perf_counter()
    p = subprocess.run([str(EXE)] + args, capture_output=True, text=True, timeout=timeout, env=e, cwd=str(ROOT))
    wall_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    def parse(s: str):
        try:
            return json.loads(s.strip())
        except Exception:  # noqa: BLE001
            return None
    return {"exit": p.returncode, "wall_ms": wall_ms, "stdout": parse(p.stdout), "stderr": parse(p.stderr),
            "stderr_text": p.stderr.strip()[:600]}


def compact_provider(r: dict) -> dict:
    o = r["stdout"] or r["stderr"] or {}
    return {
        "exit": r["exit"], "wall_ms": r["wall_ms"],
        "provider_requested": o.get("provider_requested"), "provider_used": o.get("provider_used"),
        "execution_providers": o.get("execution_providers"), "providers_available": o.get("providers_available"),
        "provider_attempts": [{k: a.get(k) for k in ("provider", "ok")} for a in o.get("provider_attempts", [])],
        "fallback_reason": o.get("fallback_reason"),
        "error": (r["stderr"] or {}).get("error") if r["exit"] != 0 else None,
        "text": o.get("text"),
    }


def main() -> int:
    out: dict = {"exe": str(EXE.relative_to(ROOT)), "exe_sha256": sha256(EXE), "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    out["artifacts"] = {p.name: {"bytes": p.stat().st_size, "sha256": sha256(p)} for p in sorted((ROOT / "bin").iterdir()) if p.is_file()}
    out["model"] = {"file": "models/nwafu-captcha-yolo.onnx", "bytes": (ROOT / "models/nwafu-captcha-yolo.onnx").stat().st_size,
                    "sha256": sha256(ROOT / "models/nwafu-captcha-yolo.onnx"), "unchanged": True}
    out["model"]["matches_metadata"] = out["model"]["sha256"] == json.loads((ROOT / "models/metadata.json").read_text())["onnx_sha256"]

    # CPU single run, unload working set (fresh process).
    cpu_runs = []
    for _ in range(3):
        r = run([str(IMG), "--provider", "cpu"])
        o = r["stdout"] or {}
        cpu_runs.append({"exit": r["exit"], "wall_ms": r["wall_ms"], "text": o.get("text"), "ms": o.get("ms"),
                         "provider_used": o.get("provider_used"), "execution_providers": o.get("execution_providers"),
                         "memory": o.get("memory"), "unload": o.get("unload")})
    out["cpu_single_fresh_process"] = cpu_runs

    # Warm repeated inference: session loaded once, inference repeated, then released.
    reps = []
    for n in (20, 100):
        r = run([str(IMG), "--provider", "cpu", "--repeat", str(n)])
        a = (r["stdout"] or [{}])[0] if isinstance(r["stdout"], list) else {}
        reps.append({"repeat": n, "wall_ms": r["wall_ms"], "text": a.get("text"), "mean_ms": a.get("mean_ms"),
                     "total_ms": a.get("total_ms"), "unload": a.get("unload"),
                     "working_set_mb_after_release": (a.get("memory") or {}).get("working_set_mb_after_release")})
    out["cpu_repeat"] = reps

    # Provider probes on this machine.
    auto = run([str(IMG), "--provider", "auto"])
    out["providers"] = {
        "auto": compact_provider(auto),
        "cpu": compact_provider(run([str(IMG), "--provider", "cpu"])),
        "dml_explicit": compact_provider(run([str(IMG), "--provider", "dml"])),
        "cuda_explicit": compact_provider(run([str(IMG), "--provider", "cuda"])),
        "winml_explicit": compact_provider(run([str(IMG), "--provider", "winml"])),
    }
    env_cpu = run([str(IMG)], env={"NWAFU_CAPTCHA_YOLO_PROVIDER": "cpu"})
    out["env_provider_cpu"] = compact_provider(env_cpu)
    out["winml_load_probe"] = json.loads((ROOT / "reports/winml_probe.json").read_text(encoding="utf-8-sig"))
    out["onnx_checker"] = {k: json.loads((ROOT / "reports/onnx_compatibility.json").read_text())[k]
                           for k in ("sha256", "onnx_checker", "opset_imports", "ir_version", "inputs", "outputs", "node_count", "op_types")}
    out["onnx_checker"]["op_types"] = sorted(out["onnx_checker"]["op_types"])

    # Accuracy + cold-start latency across the 30 held-out test images.
    rows = [r for r in csv.DictReader((ROOT / "data/split.csv").open(encoding="utf-8")) if r["split"] == "test"]
    correct_chars = 0
    correct_full = 0
    errors = []
    ms = []
    wall = []
    for r in rows:
        x = run([str(ROOT / "data/raw" / r["file"]), "--provider", "cpu"])
        o = x["stdout"] or {}
        t = o.get("text", "")
        ms.append(o.get("ms", 0.0))
        wall.append(x["wall_ms"])
        correct_chars += sum(a == b for a, b in zip(t, r["label"]))
        correct_full += int(t == r["label"])
        if t != r["label"]:
            errors.append(f"{r['file']}: {r['label']} -> {t}")
    n = len(rows)
    out["holdout_cpu"] = {
        "n": n, "chars": f"{correct_chars}/{4 * n}", "char_accuracy": round(correct_chars / (4 * n), 4),
        "full": f"{correct_full}/{n}", "full_accuracy": round(correct_full / n, 4), "errors": errors,
        "inference_ms_mean": round(sum(ms) / n, 2), "inference_ms_min": round(min(ms), 2), "inference_ms_max": round(max(ms), 2),
        "cold_process_wall_ms_mean": round(sum(wall) / n, 1),
    }
    # No lingering helper process after one-shot runs.
    tl = subprocess.run(["tasklist", "/FI", "IMAGENAME eq nwafu-captcha-yolo.exe", "/NH"], capture_output=True, text=True)
    out["lingering_processes"] = [] if "nwafu-captcha-yolo.exe" not in tl.stdout else [ln.strip() for ln in tl.stdout.splitlines() if "nwafu-captcha-yolo.exe" in ln]
    out["limits"] = [
        "Build VM: no NVIDIA GPU (nvidia-smi absent) and no DirectML device (ORT: 'No devices detected that match the filter criteria'); CPU is the only provider executed here.",
        "WinML was verified as model load only (LearningModel.LoadFromFilePath); no WinML inference was run, and WinML is not selectable as an ORT EP.",
        "DML/CUDA acceleration latency is therefore not measured here; provider registration/fallback paths were exercised and are reported verbatim.",
    ]
    (ROOT / "reports/native_evidence.json").write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: out[k] for k in ("artifacts", "holdout_cpu", "cpu_repeat", "lingering_processes")}, ensure_ascii=False, indent=2))
    print("providers:", json.dumps({k: (v.get("provider_used"), v.get("exit")) for k, v in out["providers"].items()}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
