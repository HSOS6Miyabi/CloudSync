#!/usr/bin/env python3
"""Offline NWAFU image-captcha recognizer (YOLO11n ONNX, CPU only).

Reads an 80x30 JPEG/PNG captcha (e.g. from GET /authserver/getCaptcha.htl),
runs the bundled YOLO detector with ONNX Runtime, and prints the 4-character
answer plus per-character confidence / boxes as JSON.  No network access, no
cloud OCR API, no account credentials.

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
import json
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
    """Lazy ONNX Runtime session; thread-safe for read-only inference."""

    def __init__(self, model_path: Path | str = DEFAULT_MODEL, threads: int | None = None,
                 intra_op: int | None = None):
        import onnxruntime as ort

        so = ort.SessionOptions()
        so.intra_op_num_threads = int(intra_op or threads or 1)
        so.inter_op_num_threads = 1
        so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        self.session = ort.InferenceSession(str(model_path), sess_options=so, providers=["CPUExecutionProvider"])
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
        self.model_path = str(model_path)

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
                    "model": Path(self.model_path).name}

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
                "ms": round(elapsed * 1000, 2), "model": Path(self.model_path).name}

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
    ap = argparse.ArgumentParser(description="Recognize an NWAFU CAS 80x30 image captcha offline (YOLO11n ONNX).")
    ap.add_argument("images", nargs="*", type=Path, help="captcha image path(s); omitted with --stdin")
    ap.add_argument("--model", type=Path, default=DEFAULT_MODEL)
    ap.add_argument("--mode", choices=["slot", "nms"], default="slot")
    ap.add_argument("--threshold", type=float, default=0.0, help="only for --mode nms")
    ap.add_argument("--threads", type=int, default=1, help="ONNX Runtime intra-op threads (default 1 = best for tiny batch)")
    ap.add_argument("--text", action="store_true", help="print only the 4-character text, one line per image")
    ap.add_argument("--json", action="store_true", help="force JSON output (default for a single image)")
    ap.add_argument("--ndjson", action="store_true", help="one JSON object per line")
    ap.add_argument("--stdin", action="store_true", help="read one raw image from stdin and print JSON")
    ap.add_argument("--repeat", type=int, default=1, help="repeat inference N times (benchmarking)")
    args = ap.parse_args(argv)

    rec = CaptchaRecognizer(args.model, threads=args.threads)
    if args.stdin:
        data = sys.stdin.buffer.read()
        result = rec.recognize(data, mode=args.mode, conf_threshold=args.threshold)
        print(json.dumps(result, ensure_ascii=False))
        return 0 if "?" not in result["text"] else 2
    if not args.images:
        ap.error("provide image path(s) or --stdin")
    results = []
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
            print(result["text"])
        elif args.ndjson:
            print(json.dumps(result, ensure_ascii=False))
    if args.text or args.ndjson:
        return 0
    if args.repeat > 1:
        print(json.dumps(results, ensure_ascii=False))
        return 0
    print(json.dumps(results[0] if len(results) == 1 else results, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
