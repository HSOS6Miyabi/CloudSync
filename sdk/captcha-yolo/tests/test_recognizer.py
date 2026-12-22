#!/usr/bin/env python3
"""Offline regression tests for the bundled NWAFU YOLO image-captcha model.

Run:  python -m unittest discover -s tests -v
Requires only `requirements.txt` (numpy, pillow, onnxruntime) + the files in
this directory. No network access.
"""
from __future__ import annotations

import csv
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from predict import CHARSET, DEFAULT_MODEL, CaptchaRecognizer  # noqa: E402

TEST_SPLIT = [r for r in csv.DictReader((ROOT / "data/split.csv").open(encoding="utf-8")) if r["split"] == "test"]


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class RecognizerContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rec = CaptchaRecognizer(DEFAULT_MODEL)

    def test_model_artifacts_and_metadata(self) -> None:
        meta = json.loads((ROOT / "models/metadata.json").read_text(encoding="utf-8"))
        onnx_path = ROOT / "models/nwafu-captcha-yolo.onnx"
        self.assertTrue(onnx_path.is_file())
        self.assertLess(onnx_path.stat().st_size, 16 * 1024 * 1024, "model should stay compact")
        self.assertEqual(meta["onnx_sha256"], sha256(onnx_path))
        self.assertEqual(meta["charset"], CHARSET)
        self.assertEqual(len(CHARSET), 55)
        self.assertEqual(len(set(CHARSET)), 55)
        self.assertEqual(meta["input_size"], 192)
        self.assertNotIn("0", CHARSET)
        self.assertNotIn("1", CHARSET)

    def test_single_image_contract_and_determinism(self) -> None:
        name, truth = TEST_SPLIT[0]["file"], TEST_SPLIT[0]["label"]
        r1 = self.rec.recognize(ROOT / "data/raw" / name)
        r2 = self.rec.recognize(ROOT / "data/raw" / name)
        self.assertEqual(r1["text"], r2["text"])
        self.assertEqual(len(r1["text"]), 4)
        self.assertEqual(len(r1["chars"]), 4)
        self.assertAlmostEqual(r1["confidence"], sum(c["confidence"] for c in r1["chars"]) / 4, places=4)
        for i, ch in enumerate(r1["chars"]):
            self.assertEqual(ch["slot"], i)
            self.assertIn(ch["char"], CHARSET)
            self.assertGreaterEqual(ch["confidence"], 0.0)
            self.assertLessEqual(ch["confidence"], 1.0)
            x0, y0, x1, y1 = ch["bbox"]
            self.assertTrue(0 <= x0 < x1 <= 80 and 0 <= y0 < y1 <= 30, ch["bbox"])
        self.assertAlmostEqual(r1["confidence"], r1["min_confidence"], delta=0.2)
        self.assertEqual(r1["text"], truth, "sample 0 should be recognized")

    def test_holdout_accuracy(self) -> None:
        correct_chars = 0
        correct_full = 0
        errors = []
        for row in TEST_SPLIT:
            r = self.rec.recognize(ROOT / "data/raw" / row["file"])
            correct_chars += sum(a == b for a, b in zip(r["text"], row["label"]))
            correct_full += int(r["text"] == row["label"])
            if r["text"] != row["label"]:
                errors.append(f"{row['file']}: {row['label']} -> {r['text']}")
        n = len(TEST_SPLIT)
        char_acc = correct_chars / (4 * n)
        full_acc = correct_full / n
        print(f"\nholdout: char {correct_chars}/{4*n} ({char_acc:.1%}), full {correct_full}/{n} ({full_acc:.1%}); errors: {errors}")
        self.assertGreaterEqual(char_acc, 0.95, f"character accuracy regressed: {char_acc:.3f}")
        self.assertGreaterEqual(full_acc, 0.80, f"full-string accuracy regressed: {full_acc:.3f}")

    def test_cli_json_text_and_stdin(self) -> None:
        name, truth = TEST_SPLIT[0]["file"], TEST_SPLIT[0]["label"]
        img = ROOT / "data/raw" / name
        py = sys.executable
        script = ROOT / "scripts/predict.py"
        out = subprocess.run([py, str(script), str(img)], capture_output=True, text=True, timeout=120)
        self.assertEqual(out.returncode, 0, out.stderr)
        obj = json.loads(out.stdout)
        self.assertEqual(obj["mode"], "slot")
        self.assertEqual(obj["text"], truth)
        self.assertIn("confidence", obj)
        self.assertIn("ms", obj)
        text = subprocess.run([py, str(script), str(img), "--text"], capture_output=True, text=True, timeout=120)
        self.assertEqual(text.returncode, 0)
        self.assertEqual(text.stdout.strip(), truth)
        stdin = subprocess.run([py, str(script), "--stdin"], input=img.read_bytes(), capture_output=True, timeout=120)
        self.assertEqual(stdin.returncode, 0)
        self.assertEqual(json.loads(stdin.stdout)["text"], truth)


if __name__ == "__main__":
    unittest.main()
