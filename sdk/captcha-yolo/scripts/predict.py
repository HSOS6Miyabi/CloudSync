#!/usr/bin/env python3
"""Offline NWAFU image-captcha recognizer (YOLO11n ONNX) -- Python fallback.

Reads an 80x30 JPEG/PNG captcha (e.g. from GET /authserver/getCaptcha.htl),
runs the bundled YOLO detector with ONNX Runtime, and prints the 4-character
answer plus per-character confidence / boxes as JSON.  No network access, no
cloud OCR API, no account credentials.

The primary implementation is the native, Python-free CLI in `native/`
(`bin/nwafu-captcha-yolo.exe`).  This script is kept as an API-compatible
fallback.  Provider selection: `--provider auto|cpu|dml|cuda|winml` or env
`NWAFU_CAPTCHA_YOLO_PROVIDER` (default auto: cuda > dml > cpu based on the
installed onnxruntime wheel).  `winml` is not an ONNX Runtime execution
provider; it returns a clear error and points at `scripts/winml_probe.ps1`.
`CaptchaRecognizer.release()` / `close()` drop the session, gc-collect, and
trim the Windows working set; `recognize()` after release raises.

Usage:
    python scripts/predict.py captcha.jpg
    python scripts/predict.py captcha.jpg --text
    python scripts/predict.py caps/*.jpg --json
    python scripts/predict.py --stdin < captcha.jpg      # raw image bytes -> JSON

The model is trained with four fixed slot-aligned boxes (one per glyph), so
decoding picks the best-scoring detection for each slot.  `--mode nms` is
available for generic YOLO-style NMS decoding and returns every detection.
"""
from __future__ import annotations

import argparse
import ctypes
import gc
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MODEL = ROOT / "models" / "nwafu-captcha-yolo.onnx"
CHARSET = "23456789abcdefghijkmnpqrstuvwxyABCDEFGHIJKLMNPQRSTUVWXY"
INPUT_SIZE = 192
SLOT_CENTERS = (11.5, 31.5, 51.5, 70.5)
SLOT_BOUNDS = (21.5, 41.5, 61.0)
PROVIDER_ENV = "NWAFU_CAPTCHA_YOLO_PROVIDER"
PROVIDER_CHOICES = ("auto", "cpu", "dml", "cuda", "winml")
_EP_BY_PROVIDER = {"cpu": "CPUExecutionProvider", "dml": "DmlExecutionProvider", "cuda": "CUDAExecutionProvider"}
WINML_ERROR = (
    "provider `winml` is not an ONNX Runtime execution provider; WinML is a separate "
    "Windows.AI.MachineLearning API (model load verified by scripts/winml_probe.ps1 via "
    "LearningModel.LoadFromFilePath). Its accelerator is DirectML: use --provider dml for "
    "accelerated ONNX Runtime inference, or --provider auto / cpu"
)


class ProviderError(RuntimeError):
    """Requested ONNX Runtime execution provider is unavailable."""


def resolve_provider(cli_value: str | None = None, env_value: str | None = None) -> str:
    """CLI wins over env; default auto. Kept pure for unit tests."""
    raw = (cli_value if cli_value not in (None, "") else env_value) or "auto"
    raw = str(raw).strip().lower()
    if raw == "directml":
        raw = "dml"
    if raw not in PROVIDER_CHOICES:
        raise ProviderError(f"unknown provider `{raw}` (expected auto|cpu|dml|cuda|winml)")
    return raw


def plan_providers(requested: str, available_eps) -> list[str]:
    """Return the provider attempt order given the EP names compiled in ORT.

    auto: cuda > dml > cpu (only compiled EPs); explicit cpu/dml/cuda is
    strict (not compiled -> ProviderError); winml is documented unsupported.
    """
    avail = set(available_eps or ())
    if requested == "winml":
        raise ProviderError(WINML_ERROR)
    if requested == "auto":
        plan = [p for p in ("cuda", "dml") if _EP_BY_PROVIDER[p] in avail]
        plan.append("cpu")
        return plan
    if requested == "cpu":
        return ["cpu"]
    if _EP_BY_PROVIDER[requested] not in avail:
        hint = {
            "dml": "install onnxruntime-directml (replaces onnxruntime) on Windows",
            "cuda": "install onnxruntime-gpu plus a matching CUDA/cuDNN runtime",
        }.get(requested, "")
        raise ProviderError(
            f"provider `{requested}` is not available in this onnxruntime build "
            f"(available: {', '.join(sorted(avail)) or 'none'}); {hint}"
        )
    return [requested]


def _working_set_mb() -> float | None:
    """Current process working set (Windows psapi); None elsewhere."""
    try:
        from ctypes import wintypes

        class _PMC(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        psapi = ctypes.WinDLL("psapi")
        kernel32 = ctypes.WinDLL("kernel32")
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PMC), wintypes.DWORD]
        psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
        c = _PMC()
        c.cb = ctypes.sizeof(_PMC)
        if psapi.GetProcessMemoryInfo(kernel32.GetCurrentProcess(), ctypes.byref(c), c.cb):
            return round(c.WorkingSetSize / (1024.0 * 1024.0), 3)
    except Exception:  # noqa: BLE001 - non-Windows / restricted ctypes
        return None
    return None


def _trim_working_set() -> bool:
    """Ask Windows to evict this process' working set (empty + (-1,-1))."""
    try:
        from ctypes import wintypes

        psapi = ctypes.WinDLL("psapi")
        kernel32 = ctypes.WinDLL("kernel32")
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        handle = kernel32.GetCurrentProcess()
        emptied = bool(psapi.EmptyWorkingSet(handle))
        sized = bool(kernel32.SetProcessWorkingSetSize(handle, ctypes.c_size_t(-1), ctypes.c_size_t(-1)))
        return emptied or sized
    except Exception:  # noqa: BLE001
        return False


def letterbox(img: Image.Image, size: int = INPUT_SIZE) -> tuple[np.ndarray, float, int, int]:
    """Resize keeping aspect, pad with 114 (same convention as Ultralytics train)."""
    w, h = img.size
    scale = min(size / w, size / h)
    nw, nh = max(1, round(w * scale)), max(1, round(h * scale))
    resized = img.resize((nw, nh), Image.BILINEAR)
    canvas = Image.new("RGB", (size, size), (114, 114, 114))
    px, py = (size - nw) // 2, (size - nh) // 2
    canvas.paste(resized, (px, py))
    arr = np.asarray(canvas, dtype=np.float32) / 255.0
    return np.ascontiguousarray(arr.transpose(2, 0, 1)[None]), scale, px, py


class CaptchaRecognizer:
    """ONNX Runtime session with explicit provider selection and release().

    The session holds the model in RAM until `release()`/`close()` (or `with`
    exit) drops it; `recognize()` after release raises RuntimeError.
    """

    def __init__(self, model_path: Path | str = DEFAULT_MODEL, threads: int | None = None,
                 intra_op: int | None = None, provider: str | None = None):
        import onnxruntime as ort

        self.closed = False
        self.release_report: dict[str, Any] | None = None
        self.model_path = str(model_path)
        self.provider_requested = resolve_provider(provider, os.environ.get(PROVIDER_ENV))
        available_eps = list(ort.get_available_providers())
        self.ort_available_providers = available_eps
        self.providers_available = [p for p in ("cuda", "dml", "cpu") if _EP_BY_PROVIDER[p] in available_eps]
        plan = plan_providers(self.provider_requested, available_eps)

        def make_options():
            so = ort.SessionOptions()
            so.intra_op_num_threads = int(intra_op or threads or 1)
            so.inter_op_num_threads = 1
            so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
            so.log_severity_level = 3
            return so

        attempts: list[dict[str, Any]] = []
        failures: list[str] = []
        chosen = None
        for p in plan:
            ep = _EP_BY_PROVIDER[p]
            provs = [ep, "CPUExecutionProvider"] if p != "cpu" else ["CPUExecutionProvider"]
            try:
                sess = ort.InferenceSession(self.model_path, sess_options=make_options(), providers=provs)
                sess_provs = list(sess.get_providers())
                if ep not in sess_provs:
                    raise RuntimeError(f"{ep} was not registered by ONNX Runtime (session providers: {sess_provs})")
                attempts.append({"provider": p, "ok": True, "error": None})
                chosen = (p, sess, sess_provs)
                break
            except Exception as exc:  # noqa: BLE001 - provider load errors are runtime-dependent
                msg = str(exc)
                attempts.append({"provider": p, "ok": False, "error": msg})
                failures.append(f"{p}: {msg}")
                if self.provider_requested != "auto":
                    raise ProviderError(
                        f"requested provider `{p}` could not be registered/loaded: {msg}; "
                        "use --provider auto to fall back") from exc
        if chosen is None:
            raise ProviderError(f"failed to create an ONNX Runtime session with providers {plan}: {'; '.join(failures)}")
        self.provider_used, self.session, self.execution_providers = chosen
        self.provider_attempts = attempts
        self.fallback_reason = "; ".join(failures) if failures else None
        self.input_name = self.session.get_inputs()[0].name
        self.output_name = self.session.get_outputs()[0].name
        meta = self.session.get_modelmeta().custom_metadata_map or {}
        self.names: list[str] = list(CHARSET)
        if meta.get("names"):
            try:
                parsed = json.loads(meta["names"]) if isinstance(meta["names"], str) else meta["names"]
                if isinstance(parsed, dict):
                    self.names = [parsed[str(i)] if str(i) in parsed else parsed[i] for i in range(len(parsed))]
                elif isinstance(parsed, list):
                    self.names = [str(x) for x in parsed]
            except Exception:  # noqa: BLE001
                pass
        self.input_size = INPUT_SIZE

    # ---- provider / lifecycle ------------------------------------------------
    def provider_info(self) -> dict[str, Any]:
        return {
            "provider_requested": self.provider_requested,
            "provider_used": self.provider_used,
            "execution_providers": list(self.execution_providers),
            "providers_available": list(self.providers_available),
            "provider_attempts": list(self.provider_attempts),
            "fallback_reason": self.fallback_reason,
        }

    def working_set_mb(self) -> float | None:
        return _working_set_mb()

    def is_closed(self) -> bool:
        return self.closed

    def release(self) -> dict[str, Any]:
        """Drop the ONNX Runtime session, gc, and trim the Windows working set."""
        before = _working_set_mb()
        already_closed = self.closed
        dropped = self.session is not None
        trimmed = False
        if dropped:
            self.session = None
            gc.collect()
            self.closed = True
            trimmed = _trim_working_set()
        after = _working_set_mb()
        report = {
            "released": dropped,
            "already_closed": already_closed,
            "session_dropped": dropped,
            "trim_requested": dropped,
            "trimmed": trimmed,
            "working_set_before_mb": before,
            "working_set_after_mb": after,
            "working_set_freed_mb": (round(before - after, 3) if before is not None and after is not None else None),
        }
        self.release_report = report
        return report

    def close(self) -> dict[str, Any]:
        return self.release()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.release()
        return False

    def __del__(self):
        try:
            if getattr(self, "session", None) is not None:
                self.release()
        except Exception:  # noqa: BLE001 - interpreter shutdown
            pass

    # ---- raw YOLO head decode -------------------------------------------------
    def _raw(self, img: Image.Image) -> tuple[np.ndarray, dict[str, Any]]:
        t0 = time.perf_counter()
        arr, scale, px, py = letterbox(img, self.input_size)
        out = self.session.run([self.output_name], {self.input_name: arr})[0]
        t1 = time.perf_counter()
        out = np.asarray(out)[0]  # (4+nc, N) or (N, 4+nc)
        nc = len(self.names)
        if out.shape[0] == 4 + nc and out.shape[1] != 4 + nc:
            out = out.T
        boxes = out[:, :4].astype(np.float32)  # cx, cy, w, h in letterboxed input pixels
        scores = out[:, 4:4 + nc].astype(np.float32)
        # Ultralytics exported detection heads already apply sigmoid; guard for logits.
        if float(scores.max()) > 1.5 or float(scores.min()) < -0.01:
            scores = 1.0 / (1.0 + np.exp(-np.clip(scores, -60, 60)))
        info = {"preprocess_ms": round((t1 - t0) * 1000 - 0, 2), "scale": scale, "pad": (px, py), "ms": round((t1 - t0) * 1000, 2)}
        return np.concatenate([boxes, scores], axis=1), info

    @staticmethod
    def _to_source(box: np.ndarray, scale: float, px: int, py: int, w: int, h: int) -> list[float]:
        cx, cy, bw, bh = [float(v) for v in box]
        x0 = (cx - bw / 2 - px) / scale
        y0 = (cy - bh / 2 - py) / scale
        x1 = (cx + bw / 2 - px) / scale
        y1 = (cy + bh / 2 - py) / scale
        return [round(max(0.0, min(w, x0)), 2), round(max(0.0, min(h, y0)), 2),
                round(max(0.0, min(w, x1)), 2), round(max(0.0, min(h, y1)), 2)]

    # ---- decoding -------------------------------------------------------------
    def recognize(self, image: Image.Image | str | Path | bytes, mode: str = "slot",
                  conf_threshold: float = 0.0, iou_threshold: float = 0.5) -> dict[str, Any]:
        if self.closed or self.session is None:
            raise RuntimeError("captcha recognizer is closed (ONNX Runtime session was released); "
                               "create a new CaptchaRecognizer or call release() only after inference")
        if isinstance(image, (str, Path)):
            img = Image.open(image).convert("RGB")
        elif isinstance(image, bytes):
            from io import BytesIO
            img = Image.open(BytesIO(image)).convert("RGB")
        else:
            img = image.convert("RGB")
        w, h = img.size
        raw, info = self._raw(img)
        t0 = time.perf_counter()
        nc = len(self.names)
        boxes = raw[:, :4]
        scores = raw[:, 4:4 + nc]
        best_idx = scores.argmax(axis=1)
        best_score = scores[np.arange(scores.shape[0]), best_idx]

        if mode == "nms":
            dets = self._nms(boxes, scores, best_idx, best_score, conf_threshold, iou_threshold)
            chars = [{"char": self.names[int(d[5])], "confidence": round(float(d[4]), 5),
                      "bbox": self._to_source(d[:4], info["scale"], *info["pad"], w, h)} for d in dets]
            text = "".join(c["char"] for c in chars)
            return {"text": text, "confidence": round(float(np.mean([c["confidence"] for c in chars])) if chars else 0.0, 5),
                    "chars": chars, "mode": "nms", "ms": round(time.perf_counter() - t0 + info["ms"], 2),
                    "model": Path(self.model_path).name, **self.provider_info()}

        # Slot decoding: one glyph per fixed slot (the generator always writes 4).
        cx_src = (boxes[:, 0] - info["pad"][0]) / info["scale"]
        slot_of = np.digitize(cx_src, SLOT_BOUNDS)
        chars = []
        for slot in range(len(SLOT_CENTERS)):
            sel = np.where(slot_of == slot)[0]
            if sel.size == 0:
                chars.append({"char": "?", "confidence": 0.0, "slot": slot, "bbox": None})
                continue
            k = sel[int(np.argmax(best_score[sel]))]
            chars.append({
                "char": self.names[int(best_idx[k])],
                "confidence": round(float(best_score[k]), 5),
                "slot": slot,
                "bbox": self._to_source(boxes[k], info["scale"], *info["pad"], w, h),
            })
        confs = [c["confidence"] for c in chars]
        text = "".join(c["char"] for c in chars)
        avg = float(np.mean(confs)) if confs else 0.0
        elapsed = time.perf_counter() - t0 + info["ms"] / 1000
        return {"text": text, "confidence": round(avg, 5), "min_confidence": round(min(confs), 5) if confs else 0.0,
                "chars": chars, "mode": "slot", "charset": "".join(CHARSET),
                "ms": round(elapsed * 1000, 2), "model": Path(self.model_path).name, **self.provider_info()}

    def _nms(self, boxes, scores, best_idx, best_score, conf_threshold, iou_threshold):
        keep = np.where(best_score >= conf_threshold)[0]
        order = keep[np.argsort(-best_score[keep])]
        selected: list[int] = []
        boxes_xyxy = np.column_stack([boxes[:, 0] - boxes[:, 2] / 2, boxes[:, 1] - boxes[:, 3] / 2,
                                      boxes[:, 0] + boxes[:, 2] / 2, boxes[:, 1] + boxes[:, 3] / 2])
        for i in order:
            if len(selected) >= 100:
                break
            ok = True
            for j in selected:
                # class-aware NMS
                if best_idx[i] != best_idx[j]:
                    continue
                xx1 = max(boxes_xyxy[i, 0], boxes_xyxy[j, 0]); yy1 = max(boxes_xyxy[i, 1], boxes_xyxy[j, 1])
                xx2 = min(boxes_xyxy[i, 2], boxes_xyxy[j, 2]); yy2 = min(boxes_xyxy[i, 3], boxes_xyxy[j, 3])
                inter = max(0.0, xx2 - xx1) * max(0.0, yy2 - yy1)
                a = (boxes_xyxy[i, 2] - boxes_xyxy[i, 0]) * (boxes_xyxy[i, 3] - boxes_xyxy[i, 1])
                b = (boxes_xyxy[j, 2] - boxes_xyxy[j, 0]) * (boxes_xyxy[j, 3] - boxes_xyxy[j, 1])
                if inter / max(1e-9, a + b - inter) > iou_threshold:
                    ok = False
                    break
            if ok:
                selected.append(int(i))
        out = []
        for i in selected:
            out.append(np.concatenate([boxes[i], [float(best_score[i]), float(best_idx[i])]]))
        out = sorted(out, key=lambda d: float(d[0]))
        return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Recognize an NWAFU CAS 80x30 image captcha offline (YOLO11n ONNX, Python fallback).")
    ap.add_argument("images", nargs="*", type=Path, help="captcha image path(s); omitted with --stdin")
    ap.add_argument("--model", type=Path, default=DEFAULT_MODEL)
    ap.add_argument("--mode", choices=["slot", "nms"], default="slot")
    ap.add_argument("--threshold", type=float, default=0.0, help="only for --mode nms")
    ap.add_argument("--threads", type=int, default=1, help="ONNX Runtime intra-op threads (default 1 = best for tiny batch)")
    ap.add_argument("--provider", choices=list(PROVIDER_CHOICES), default=None,
                    help="auto|cpu|dml|cuda|winml (default auto; env NWAFU_CAPTCHA_YOLO_PROVIDER; auto = cuda > dml > cpu)")
    ap.add_argument("--text", action="store_true", help="print only the 4-character text, one line per image")
    ap.add_argument("--json", action="store_true", help="force JSON output (default for a single image)")
    ap.add_argument("--ndjson", action="store_true", help="one JSON object per line")
    ap.add_argument("--stdin", action="store_true", help="read one raw image from stdin and print JSON")
    ap.add_argument("--repeat", type=int, default=1, help="repeat inference N times (benchmarking)")
    ap.add_argument("--stats", action="store_true", help="print provider/memory/unload summary on stderr in --text/--ndjson modes")
    args = ap.parse_args(argv)

    try:
        requested = resolve_provider(args.provider, os.environ.get(PROVIDER_ENV))
    except ProviderError as exc:
        print(json.dumps({"error": str(exc), "provider_requested": args.provider or os.environ.get(PROVIDER_ENV)},
                         ensure_ascii=False), file=sys.stderr)
        return 2
    ws_start = _working_set_mb()
    try:
        rec = CaptchaRecognizer(args.model, threads=args.threads, provider=requested)
    except ProviderError as exc:
        extra = {"provider_requested": requested, "provider_used": None}
        if requested == "winml":
            extra["winml_load_probe"] = "scripts/winml_probe.ps1"
        print(json.dumps({"error": str(exc), **extra}, ensure_ascii=False), file=sys.stderr)
        return 3
    ws_load = rec.working_set_mb()
    output_kind = "json"
    payload: Any = None
    texts: list[str] = []
    ndjson_objs: list[dict[str, Any]] = []
    code = 0
    try:
        if args.stdin:
            data = sys.stdin.buffer.read()
            payload = rec.recognize(data, mode=args.mode, conf_threshold=args.threshold)
            code = 0 if "?" not in payload["text"] else 2
        elif not args.images:
            print(json.dumps({"error": "provide image path(s) or --stdin"}), file=sys.stderr)
            return 2
        else:
            results: list[dict[str, Any]] = []
            for p in args.images:
                if not p.is_file():
                    print(f"error: no such image: {p}", file=sys.stderr)
                    continue
                if args.repeat > 1:
                    last = None
                    timings = []
                    t0 = time.perf_counter()
                    for _ in range(args.repeat):
                        last = rec.recognize(p, mode=args.mode, conf_threshold=args.threshold)
                        timings.append(last["ms"])
                    results.append({"file": str(p), "text": last["text"], "confidence": last["confidence"],
                                    "repeat": args.repeat, "mean_ms": round(sum(timings) / len(timings), 2),
                                    "total_ms": round((time.perf_counter() - t0) * 1000, 1)})
                    continue
                result = rec.recognize(p, mode=args.mode, conf_threshold=args.threshold)
                result["file"] = str(p)
                results.append(result)
                if args.text:
                    texts.append(result["text"])
                elif args.ndjson:
                    ndjson_objs.append(result)
            if not results:
                print(json.dumps({"error": "no readable input images"}), file=sys.stderr)
                return 2
            if args.text:
                output_kind = "text"
            elif args.ndjson:
                output_kind = "ndjson"
            elif args.repeat > 1:
                payload = results
            else:
                payload = results[0] if len(results) == 1 else results
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(json.dumps({"error": str(exc), "provider_requested": rec.provider_requested,
                          "provider_used": rec.provider_used}, ensure_ascii=False), file=sys.stderr)
        return 1
    finally:
        ws_inference = rec.working_set_mb()
        unload = rec.release()
        ws_release = rec.working_set_mb()

    memory = {
        "working_set_mb_at_start": ws_start,
        "working_set_mb_after_load": ws_load,
        "working_set_mb_after_inference": ws_inference,
        "working_set_mb_after_release": ws_release,
        "session_closed": rec.is_closed(),
        "trim_mechanism": "EmptyWorkingSet + SetProcessWorkingSetSize(-1,-1)" if sys.platform == "win32" else "none (non-Windows)",
    }
    info = rec.provider_info()

    def decorate(obj: dict[str, Any]) -> dict[str, Any]:
        d = dict(obj)
        d.update(info)
        d["memory"] = memory
        d["unload"] = unload
        return d

    if output_kind == "text":
        for t in texts:
            print(t)
        if args.stats:
            print(json.dumps(decorate({"mode": "text"}), ensure_ascii=False), file=sys.stderr)
        return 0
    if output_kind == "ndjson":
        for obj in ndjson_objs:
            print(json.dumps(decorate(obj), ensure_ascii=False))
        if args.stats:
            print(json.dumps(decorate({"mode": "ndjson"}), ensure_ascii=False), file=sys.stderr)
        return 0
    if isinstance(payload, list):
        print(json.dumps([decorate(x) for x in payload], ensure_ascii=False))
    else:
        print(json.dumps(decorate(payload), ensure_ascii=False))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
