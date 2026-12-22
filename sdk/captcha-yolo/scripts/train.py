#!/usr/bin/env python3
"""Fine-tune a compact Ultralytics YOLO detector on the NWAFU image captcha.

The detector predicts four slot-aligned character boxes (55 classes).  The
pretrained COCO weights (yolo11n.pt, 2.62M params) are only an initialisation;
the dataset never leaves this machine.

Usage:
    python scripts/train.py --epochs 100 --imgsz 256 --batch 16 --name yolo11n-256
Requires: pip install -r requirements-train.txt
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", type=Path, default=ROOT / "data/yolo/dataset.yaml")
    ap.add_argument("--model", default="yolo11n.pt")
    ap.add_argument("--imgsz", type=int, default=256)
    ap.add_argument("--epochs", type=int, default=100)
    ap.add_argument("--batch", type=int, default=16)
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--device", default="cpu")
    ap.add_argument("--seed", type=int, default=20261222)
    ap.add_argument("--name", default="yolo11n-256")
    ap.add_argument("--project", type=Path, default=ROOT / "data/runs")
    ap.add_argument("--patience", type=int, default=40)
    ap.add_argument("--optimizer", default="auto")
    ap.add_argument("--lr0", type=float, default=0.01)
    ap.add_argument("--close-mosaic", type=int, default=15)
    ap.add_argument("--resume", action="store_true")
    args = ap.parse_args()
    os.environ.setdefault("YOLO_VERBOSE", "false")
    from ultralytics import YOLO

    model = YOLO(args.model)
    model.train(
        data=str(args.data),
        imgsz=args.imgsz,
        epochs=args.epochs,
        batch=args.batch,
        device=args.device,
        workers=args.workers,
        project=str(args.project),
        name=args.name,
        seed=args.seed,
        deterministic=True,
        patience=args.patience,
        optimizer=args.optimizer,
        lr0=args.lr0,
        cos_lr=True,
        warmup_epochs=3.0,
        weight_decay=0.0005,
        cache=True,
        pretrained=True,
        val=True,
        plots=False,
        save=True,
        save_period=-1,
        verbose=True,
        exist_ok=True,
        resume=args.resume,
        # captcha-specific augmentation: characters are never mirrored/flipped
        degrees=6.0,
        translate=0.05,
        scale=0.15,
        shear=2.0,
        perspective=0.0,
        flipud=0.0,
        fliplr=0.0,
        hsv_h=0.02,
        hsv_s=0.35,
        hsv_v=0.35,
        mosaic=0.2,
        mixup=0.0,
        erasing=0.15,
        close_mosaic=args.close_mosaic,
    )


if __name__ == "__main__":
    main()
