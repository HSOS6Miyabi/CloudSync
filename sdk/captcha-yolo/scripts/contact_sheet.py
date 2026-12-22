#!/usr/bin/env python3
"""Render enlarged captcha contact sheets for human/vision-assisted labelling.

Usage:
    python scripts/contact_sheet.py --raw data/raw --out data/sheets --start 0 --end 260 --per-sheet 20
"""
from __future__ import annotations

import argparse
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

SCALE = 6
CAP_W, CAP_H = 80 * SCALE, 30 * SCALE
PAD = 14
LABEL_H = 30
COLS = 3
ROWS = 6


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", type=Path, default=Path("data/raw"))
    ap.add_argument("--out", type=Path, default=Path("data/sheets"))
    ap.add_argument("--start", type=int, default=0)
    ap.add_argument("--end", type=int, default=260)
    ap.add_argument("--per-sheet", type=int, default=18)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    files = sorted(args.raw.glob("img_*.jpg"))[args.start:args.end]
    try:
        font = ImageFont.truetype("C:/Windows/Fonts/consola.ttf", 24)
    except OSError:
        font = ImageFont.load_default()
    cell_w = CAP_W + PAD * 2
    cell_h = CAP_H + LABEL_H + PAD * 2
    try:
        font = ImageFont.truetype("C:/Windows/Fonts/consolab.ttf", 26)
    except OSError:
        font = ImageFont.load_default()
    for sheet_idx in range(0, len(files), args.per_sheet):
        batch = files[sheet_idx:sheet_idx + args.per_sheet]
        rows = (len(batch) + COLS - 1) // COLS
        sheet = Image.new("RGB", (cell_w * COLS, cell_h * rows), (245, 245, 245))
        draw = ImageDraw.Draw(sheet)
        for k, f in enumerate(batch):
            r, c = divmod(k, COLS)
            x0, y0 = c * cell_w + PAD, r * cell_h + PAD
            draw.text((x0, y0 - 3), f.stem, fill=(200, 0, 0), font=font)
            im = Image.open(f).convert("RGB")
            im = im.resize((CAP_W, CAP_H), Image.LANCZOS)
            sheet.paste(im, (x0, y0 + LABEL_H))
            draw.rectangle([x0 - 1, y0 + LABEL_H - 1, x0 + CAP_W, y0 + LABEL_H + CAP_H], outline=(180, 180, 180))
        out = args.out / f"sheet_{args.start + sheet_idx:03d}_{args.start + sheet_idx + len(batch) - 1:03d}.png"
        sheet.save(out)
        print(out, sheet.size)


if __name__ == "__main__":
    main()
