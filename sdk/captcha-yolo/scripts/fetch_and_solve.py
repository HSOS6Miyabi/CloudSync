#!/usr/bin/env python3
"""Fetch fresh captchas from NWAFU's public endpoint and recognize them.

No credentials / cookies are stored. Each sample uses a fresh cookie jar.
Useful as a live smoke test for the bundled YOLO model.

    python scripts/fetch_and_solve.py --count 5 [--save-dir data/live] [--model ...]
"""
from __future__ import annotations

import argparse
import http.cookiejar
import json
import ssl
import time
import urllib.request
from pathlib import Path

from predict import CaptchaRecognizer, DEFAULT_MODEL

ENDPOINT = "https://authserver.nwafu.edu.cn/authserver/getCaptcha.htl"
REFERER = "https://authserver.nwafu.edu.cn/authserver/login?service=https%3A%2F%2Faccount.wps.cn%2Fpermit%2Fssoafterlogin.html"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"


def fetch() -> tuple[bytes, float]:
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
    )
    req = urllib.request.Request(ENDPOINT, headers={"User-Agent": UA, "Referer": REFERER, "Cache-Control": "no-cache"})
    t0 = time.perf_counter()
    with opener.open(req, timeout=20) as resp:
        body = resp.read()
    return body, (time.perf_counter() - t0) * 1000


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=5)
    ap.add_argument("--model", type=Path, default=DEFAULT_MODEL)
    ap.add_argument("--save-dir", type=Path, default=None)
    args = ap.parse_args()
    rec = CaptchaRecognizer(args.model)
    if args.save_dir:
        args.save_dir.mkdir(parents=True, exist_ok=True)
    for i in range(args.count):
        body, fetch_ms = fetch()
        if not body.startswith(b"\xff\xd8"):
            print(f"#{i}: unexpected response ({len(body)} bytes)")
            continue
        r = rec.recognize(body)
        if args.save_dir:
            (args.save_dir / f"live_{i:02d}.jpg").write_bytes(body)
        print(json.dumps({"i": i, "text": r["text"], "confidence": r["confidence"],
                          "min_confidence": r["min_confidence"], "inference_ms": r["ms"],
                          "fetch_ms": round(fetch_ms, 1), "bytes": len(body)}, ensure_ascii=False))
        time.sleep(0.4)


if __name__ == "__main__":
    main()
