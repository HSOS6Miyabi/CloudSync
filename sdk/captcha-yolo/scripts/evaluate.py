#!/usr/bin/env python3
"""Evaluate the YOLO captcha recognizer on the held-out split.

Reports character accuracy, full 4-character accuracy, per-class accuracy,
confusions and latency.  Optionally compares with the ddddocr teacher models
(only used for data cross-checking; not a runtime dependency).

Usage:
    python scripts/evaluate.py --splits val,test
    python scripts/evaluate.py --splits test --teacher --out data/eval.json
"""
from __future__ import annotations

import argparse
import csv
import json
import time
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

from predict import CaptchaRecognizer, DEFAULT_MODEL

ROOT = Path(__file__).resolve().parent.parent


def load_split(split: str) -> list[tuple[str, str]]:
    rows = []
    with (ROOT / "data/split.csv").open(encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            if r["split"] == split:
                rows.append((r["file"], r["label"]))
    return rows


def score(preds: list[str], truths: list[str]) -> dict:
    n = len(truths)
    char_ok = sum(1 for p, t in zip(preds, truths) for a, b in zip(p.ljust(4, "?"), t) if a == b)
    full_ok = sum(1 for p, t in zip(preds, truths) if p == t)
    per_class = defaultdict(lambda: [0, 0])
    confusions = Counter()
    wrong = []
    for p, t in zip(preds, truths):
        for i, (a, b) in enumerate(zip(p.ljust(4, "?"), t)):
            per_class[b][1] += 1
            if a == b:
                per_class[b][0] += 1
            else:
                confusions[f"{b}->{a}"] += 1
        if p != t:
            wrong.append({"truth": t, "pred": p, "pos": [i for i, (a, b) in enumerate(zip(p, t)) if a != b]})
    return {
        "n_images": n,
        "n_chars": 4 * n,
        "char_correct": char_ok,
        "char_accuracy": round(char_ok / max(1, 4 * n), 4),
        "full_correct": full_ok,
        "full_accuracy": round(full_ok / max(1, n), 4),
        "per_class": {k: {"correct": v[0], "support": v[1], "acc": round(v[0] / v[1], 3)} for k, v in sorted(per_class.items())},
        "confusions_top": [{"pair": k, "count": v} for k, v in confusions.most_common(20)],
        "wrong": wrong,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", type=Path, default=DEFAULT_MODEL)
    ap.add_argument("--splits", default="val,test")
    ap.add_argument("--out", type=Path, default=ROOT / "data/eval.json")
    ap.add_argument("--teacher", action="store_true", help="also evaluate ddddocr default + beta (diagnostic only)")
    ap.add_argument("--threads", type=int, default=1)
    args = ap.parse_args()
    rec = CaptchaRecognizer(args.model, threads=args.threads)
    report: dict = {"model": str(args.model), "model_bytes": args.model.stat().st_size, "splits": {}}
    for split in args.splits.split(","):
        rows = load_split(split)
        preds, truths, confs, lat, wrong_ids = [], [], [], [], []
        for name, truth in rows:
            t0 = time.perf_counter()
            r = rec.recognize(ROOT / "data/raw" / name)
            lat.append((time.perf_counter() - t0) * 1000)
            preds.append(r["text"])
            truths.append(truth)
            confs.append(r["confidence"])
            if r["text"] != truth:
                wrong_ids.append({"file": name, "truth": truth, "pred": r["text"], "confidence": r["confidence"],
                                  "chars": [{k: c[k] for k in ("char", "confidence")} for c in r["chars"]]})
        s = score(preds, truths)
        s.update({
            "latency_ms": {"mean": round(float(np.mean(lat)), 2), "median": round(float(np.median(lat)), 2),
                           "p95": round(float(np.percentile(lat, 95)), 2)},
            "confidence_mean": round(float(np.mean(confs)), 4),
            "wrong_detail": wrong_ids,
        })
        report["splits"][split] = s
        print(f"[{split}] images={s['n_images']} char_acc={s['char_accuracy']:.4f} ({s['char_correct']}/{s['n_chars']}) "
              f"full_acc={s['full_accuracy']:.4f} ({s['full_correct']}/{s['n_images']}) "
              f"latency_mean={s['latency_ms']['mean']}ms")
        if s["confusions_top"]:
            print("  confusions:", ", ".join(f"{c['pair']}x{c['count']}" for c in s["confusions_top"][:8]))
        if s["wrong"]:
            print("  wrong:", ", ".join(f"{w['truth']}->{w['pred']}@{w['pos']}" for w in s["wrong"][:10]))

    if args.teacher:
        try:
            import ddddocr
        except Exception as exc:  # noqa: BLE001
            print("teacher unavailable:", exc)
        else:
            for split in args.splits.split(","):
                rows = load_split(split)
                for beta in (False, True):
                    ocr = ddddocr.DdddOcr(show_ad=False, beta=beta)
                    preds = [ocr.classification((ROOT / "data/raw" / n).read_bytes()) for n, _ in rows]
                    truths = [t for _, t in rows]
                    s = score(preds, truths)
                    report.setdefault("teacher_ddddocr", {}).setdefault(f"beta={beta}", {})[split] = {
                        "char_accuracy": s["char_accuracy"], "full_accuracy": s["full_accuracy"],
                        "char_correct": s["char_correct"], "full_correct": s["full_correct"], "n_images": s["n_images"],
                    }
                    print(f"[teacher ddddocr beta={beta} {split}] char_acc={s['char_accuracy']:.4f} full_acc={s['full_accuracy']:.4f}")
    args.out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print("wrote", args.out)


if __name__ == "__main__":
    main()
