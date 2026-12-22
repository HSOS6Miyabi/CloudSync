#!/usr/bin/env python3
"""Build a YOLO detection dataset from the manually transcribed NWAFU captchas.

The NWAFU generator draws four glyphs into four fixed 20x30 px slots
(left offsets 3/23/43/63).  We therefore use one template box per slot and
let the detector learn which of the 55 characters occupies each slot.  The
slot templates are derived from the measured column/row ink profiles of all
collected samples (see README, "Label method").

Usage: python scripts/build_dataset.py
Outputs: data/yolo/{images,labels}/{train,val,test}, data/yolo/dataset.yaml, data/split.csv
"""
from __future__ import annotations

import argparse
import csv
import random
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# 55 observed characters (digits 2-9, lowercase except l/o/z, uppercase except O/Z; "I" occurs).
CHARSET = "23456789abcdefghijkmnpqrstuvwxyABCDEFGHIJKLMNPQRSTUVWXY"
assert len(CHARSET) == 55 and len(set(CHARSET)) == 55

# Slot template boxes in pixels: (x0, y0, x1, y1), 80x30 source image.
SLOT_BOXES = [(1, 1, 22, 25), (21, 1, 42, 25), (41, 1, 62, 25), (61, 1, 80, 25)]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", type=Path, default=ROOT / "data/raw")
    ap.add_argument("--labels", type=Path, default=ROOT / "data/labels.csv")
    ap.add_argument("--out", type=Path, default=ROOT / "data/yolo")
    ap.add_argument("--seed", type=int, default=20261222)
    ap.add_argument("--train", type=int, default=200)
    ap.add_argument("--val", type=int, default=30)
    ap.add_argument("--test", type=int, default=30)
    args = ap.parse_args()

    rows = []
    with args.labels.open(encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            rows.append((row["file"], row["label"]))
    assert len(rows) == args.train + args.val + args.test, len(rows)
    assert all(len(lbl) == 4 for _, lbl in rows)
    rng = random.Random(args.seed)
    rng.shuffle(rows)
    splits = {
        "train": rows[: args.train],
        "val": rows[args.train : args.train + args.val],
        "test": rows[args.train + args.val :],
    }
    if args.out.exists():
        shutil.rmtree(args.out)
    for split, items in splits.items():
        img_dir = args.out / "images" / split
        lbl_dir = args.out / "labels" / split
        img_dir.mkdir(parents=True, exist_ok=True)
        lbl_dir.mkdir(parents=True, exist_ok=True)
        for name, label in items:
            shutil.copy2(args.raw / name, img_dir / name)
            lines = []
            for slot, ch in enumerate(label):
                x0, y0, x1, y1 = SLOT_BOXES[slot]
                cx = (x0 + x1) / 2 / 80
                cy = (y0 + y1) / 2 / 30
                w = (x1 - x0) / 80
                h = (y1 - y0) / 30
                lines.append(f"{CHARSET.index(ch)} {cx:.6f} {cy:.9f} {w:.6f} {h:.9f}")
            (lbl_dir / f"{Path(name).stem}.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    names = [c if c.isdigit() or c.isupper() else c for c in CHARSET]
    # YOLO names are plain strings; keep them exactly as the character itself.
    yaml_lines = [
        f"path: {args.out.resolve().as_posix()}",
        "train: images/train",
        "val: images/val",
        "test: images/test",
        "nc: 55",
        "names:",
    ]
    yaml_lines += [f"  {i}: '{c}'" for i, c in enumerate(names)]
    (args.out / "dataset.yaml").write_text("\n".join(yaml_lines) + "\n", encoding="utf-8")
    with (ROOT / "data/split.csv").open("w", encoding="utf-8", newline="\n") as fh:
        w = csv.writer(fh)
        w.writerow(["file", "label", "split"])
        for split, items in splits.items():
            for name, label in items:
                w.writerow([name, label, split])
    print(f"dataset built: train={len(splits['train'])} val={len(splits['val'])} test={len(splits['test'])} at {args.out}")
    print(f"classes: {CHARSET}")


if __name__ == "__main__":
    main()
