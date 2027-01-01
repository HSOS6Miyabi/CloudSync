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
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from predict import (  # noqa: E402
    CHARSET, DEFAULT_MODEL, PROVIDER_ENV, ProviderError, CaptchaRecognizer, plan_providers, resolve_provider,
)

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

    @classmethod
    def tearDownClass(cls) -> None:
        cls.rec.release()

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

    def test_cli_reports_provider_and_explicit_unload(self) -> None:
        name, truth = TEST_SPLIT[0]["file"], TEST_SPLIT[0]["label"]
        img = ROOT / "data/raw" / name
        py = sys.executable
        script = ROOT / "scripts/predict.py"
        env = dict(os.environ)
        env[PROVIDER_ENV] = "cpu"
        out = subprocess.run([py, str(script), str(img)], capture_output=True, text=True, timeout=120, env=env)
        self.assertEqual(out.returncode, 0, out.stderr)
        obj = json.loads(out.stdout)
        self.assertEqual(obj["text"], truth)
        self.assertEqual(obj["provider_requested"], "cpu")
        self.assertEqual(obj["provider_used"], "cpu")
        self.assertEqual(obj["execution_providers"], ["CPUExecutionProvider"])
        self.assertIn("cpu", obj["providers_available"])
        self.assertEqual(obj["unload"]["released"], True)
        self.assertEqual(obj["unload"]["session_dropped"], True)
        self.assertEqual(obj["memory"]["session_closed"], True)
        if sys.platform == "win32":
            before = obj["memory"]["working_set_mb_after_inference"]
            after = obj["memory"]["working_set_mb_after_release"]
            self.assertIsNotNone(before)
            self.assertIsNotNone(after)
            self.assertLess(after, before, f"working set should shrink after release: {before} -> {after}")
        # --repeat always returns a JSON array and still releases once at the end.
        rep = subprocess.run([py, str(script), str(img), "--provider", "cpu", "--repeat", "3"],
                             capture_output=True, text=True, timeout=120)
        self.assertEqual(rep.returncode, 0, rep.stderr)
        arr = json.loads(rep.stdout)
        self.assertIsInstance(arr, list)
        self.assertEqual(arr[0]["repeat"], 3)
        self.assertEqual(arr[0]["text"], truth)
        self.assertEqual(arr[0]["unload"]["released"], True)

    def test_winml_and_unavailable_explicit_provider_are_explicit_errors(self) -> None:
        name = TEST_SPLIT[0]["file"]
        img = ROOT / "data/raw" / name
        py = sys.executable
        script = ROOT / "scripts/predict.py"
        winml = subprocess.run([py, str(script), str(img), "--provider", "winml"], capture_output=True, text=True, timeout=120)
        self.assertEqual(winml.returncode, 3)
        # onnxruntime can print warnings about the hardware first.
        err = json.loads(winml.stderr[winml.stderr.index("{"):])
        self.assertIn("LearningModel.LoadFromFilePath", err["error"])
        self.assertIn("--provider dml", err["error"])
        self.assertEqual(err["provider_requested"], "winml")
        self.assertIsNone(err["provider_used"])
        # On a CPU-only onnxruntime wheel, --provider cuda/dml must fail clearly (never claim CPU as cuda).
        import onnxruntime as ort
        avail = ort.get_available_providers()
        for p, ep in (("cuda", "CUDAExecutionProvider"), ("dml", "DmlExecutionProvider")):
            out = subprocess.run([py, str(script), str(img), "--provider", p], capture_output=True, text=True, timeout=180)
            if ep in avail:
                self.assertEqual(out.returncode, 0, out.stderr)
                obj = json.loads(out.stdout)
                self.assertEqual(obj["provider_used"], p)
                self.assertIn(ep, obj["execution_providers"])
            else:
                self.assertEqual(out.returncode, 3, out.stderr)
                err = json.loads(out.stderr[out.stderr.index("{"):])
                self.assertIn(p, err["error"])
                self.assertIsNone(err["provider_used"])


class ProviderSelectionAndLifecycle(unittest.TestCase):
    def test_provider_resolution_env_and_cli_precedence(self) -> None:
        self.assertEqual(resolve_provider(None, None), "auto")
        self.assertEqual(resolve_provider("CPU", None), "cpu")
        self.assertEqual(resolve_provider("dml", "cuda"), "dml")
        self.assertEqual(resolve_provider(None, "cuda"), "cuda")
        self.assertEqual(resolve_provider(" directml ", None), "dml")
        with self.assertRaises(ProviderError):
            resolve_provider("tpu", None)
        with mock.patch.dict(os.environ, {PROVIDER_ENV: "cuda"}, clear=False):
            self.assertEqual(resolve_provider(None, os.environ.get(PROVIDER_ENV)), "cuda")
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(resolve_provider(None, os.environ.get(PROVIDER_ENV)), "auto")

    def test_plan_auto_order_and_strict_explicit_provider(self) -> None:
        all_eps = ["CUDAExecutionProvider", "DmlExecutionProvider", "CPUExecutionProvider"]
        self.assertEqual(plan_providers("auto", all_eps), ["cuda", "dml", "cpu"])
        self.assertEqual(plan_providers("auto", ["DmlExecutionProvider", "CPUExecutionProvider"]), ["dml", "cpu"])
        self.assertEqual(plan_providers("auto", ["CPUExecutionProvider"]), ["cpu"])
        self.assertEqual(plan_providers("cuda", all_eps), ["cuda"])
        self.assertEqual(plan_providers("dml", all_eps), ["dml"])
        self.assertEqual(plan_providers("cpu", all_eps), ["cpu"])
        # Explicit CUDA on a CPU-only wheel errors instead of silently running CPU.
        with self.assertRaises(ProviderError) as ctx:
            plan_providers("cuda", ["CPUExecutionProvider"])
        self.assertIn("onnxruntime-gpu", str(ctx.exception))
        with self.assertRaises(ProviderError) as ctx:
            plan_providers("dml", ["CPUExecutionProvider"])
        self.assertIn("onnxruntime-directml", str(ctx.exception))
        with self.assertRaises(ProviderError) as ctx:
            plan_providers("winml", all_eps)
        self.assertIn("LearningModel.LoadFromFilePath", str(ctx.exception))
        self.assertIn("--provider dml", str(ctx.exception))

    def test_closed_recognizer_raises_and_release_is_idempotent(self) -> None:
        rec = CaptchaRecognizer(DEFAULT_MODEL, provider="cpu")
        self.assertEqual(rec.provider_used, "cpu")
        self.assertIsNone(rec.fallback_reason)
        name = TEST_SPLIT[0]["file"]
        r = rec.recognize(ROOT / "data/raw" / name)
        self.assertEqual(r["text"], TEST_SPLIT[0]["label"])
        self.assertEqual(r["provider_used"], "cpu")
        first = rec.release()
        self.assertTrue(first["released"])
        self.assertTrue(first["session_dropped"])
        self.assertFalse(first["already_closed"])
        self.assertTrue(rec.is_closed())
        self.assertIsNone(rec.session)
        with self.assertRaises(RuntimeError) as ctx:
            rec.recognize(ROOT / "data/raw" / name)
        self.assertIn("closed", str(ctx.exception))
        with self.assertRaises(RuntimeError):
            rec.recognize(b"not an image")
        second = rec.close()
        self.assertFalse(second["released"])
        self.assertTrue(second["already_closed"])
        self.assertFalse(second["session_dropped"])
        # Context manager releases on exit; session is gone afterwards.
        with CaptchaRecognizer(DEFAULT_MODEL, provider="cpu") as rec2:
            self.assertEqual(rec2.recognize(ROOT / "data/raw" / name)["text"], TEST_SPLIT[0]["label"])
            self.assertFalse(rec2.is_closed())
        self.assertTrue(rec2.is_closed())
        self.assertIsNone(rec2.session)


if __name__ == "__main__":
    unittest.main()
