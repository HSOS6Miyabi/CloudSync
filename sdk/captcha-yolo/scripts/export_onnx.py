#!/usr/bin/env python3
"""Export the trained YOLO11n captcha detector to ONNX and publish artifacts.

Usage: python scripts/export_onnx.py --weights data/runs/yolo11n-192/weights/best.pt
Outputs: models/nwafu-captcha-yolo.onnx, models/nwafu-captcha-yolo.pt, models/metadata.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHARSET = "23456789abcdefghijkmnpqrstuvwxyABCDEFGHIJKLMNPQRSTUVWXY"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--weights", type=Path, default=ROOT / "data/runs/yolo11n-192/weights/best.pt")
    ap.add_argument("--imgsz", type=int, default=192)
    ap.add_argument("--out", type=Path, default=ROOT / "models")
    args = ap.parse_args()
    os.environ.setdefault("YOLO_VERBOSE", "false")
    from ultralytics import YOLO

    args.out.mkdir(parents=True, exist_ok=True)
    model = YOLO(str(args.weights))
    t0 = time.time()
    exported = model.export(format="onnx", imgsz=args.imgsz, opset=12, simplify=False, dynamic=False, nms=False)
    exported = Path(exported)
    onnx_out = args.out / "nwafu-captcha-yolo.onnx"
    pt_out = args.out / "nwafu-captcha-yolo.pt"
    shutil.copy2(exported, onnx_out)
    # `best.pt` from a training run embeds optimizer/EMA state (~26 MB).
    # `YOLO.save()` writes an inference checkpoint (~5.5 MB) for distribution.
    try:
        model.save(str(pt_out))
    except Exception:  # noqa: BLE001 - fall back to the raw training checkpoint
        shutil.copy2(args.weights, pt_out)
    n_params = sum(p.numel() for p in YOLO(str(pt_out)).model.parameters())
    metadata = {
        "name": "nwafu-captcha-yolo",
        "task": "detect",
        "base_model": "Ultralytics YOLO11n (yolo11n.pt COCO pretrained, fine-tuned)",
        "parameters": int(n_params),
        "input_size": args.imgsz,
        "input_layout": "NCHW RGB, letterbox to 192x192, pad=114, /255",
        "output_layout": "raw YOLO11 detection head [1, 4+55, N] (xywh in letterboxed pixels, class scores)",
        "classes": len(CHARSET),
        "charset": CHARSET,
        "onnx_bytes": onnx_out.stat().st_size,
        "onnx_sha256": sha256(onnx_out),
        "pt_bytes": pt_out.stat().st_size,
        "pt_sha256": sha256(pt_out),
        "export_seconds": round(time.time() - t0, 1),
        "trained_on": "260 live NWAFU getCaptcha.htl samples; 200 train / 30 val / 30 test",
        "ultralytics_version": __import__("ultralytics").__version__,
        "torch_version": __import__("torch").__version__,
        "onnxruntime_version": __import__("onnxruntime").__version__,
        "exported_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "license": "model weights: AGPL-3.0 (Ultralytics YOLO11n fine-tune); see NOTICE.md",
    }
    (args.out / "metadata.json").write_text(json.dumps(metadata, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(metadata, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
