#!/usr/bin/env python3
"""Collect fresh NWAFU CAS image-captcha samples from the public endpoint.

No credentials are used. Every worker uses its own cookie jar and rotates it
for every request, so no session state or cookie is written to disk.

Usage:
    python scripts/collect.py --count 260 --out data/raw
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import hashlib
import http.cookiejar
import json
import random
import ssl
import time
import urllib.request
from pathlib import Path

ENDPOINT = "https://authserver.nwafu.edu.cn/authserver/getCaptcha.htl"
REFERER = "https://authserver.nwafu.edu.cn/authserver/login?service=https%3A%2F%2Fwps.cn"
UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


def fetch_one(index: int, out_dir: Path, timeout: float) -> dict:
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
    )
    req = urllib.request.Request(
        ENDPOINT,
        headers={
            "User-Agent": UA,
            "Referer": REFERER,
            "Accept": "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8",
            "Cache-Control": "no-cache",
            "Pragma": "no-cache",
        },
    )
    t0 = time.time()
    with opener.open(req, timeout=timeout) as resp:
        body = resp.read()
        ctype = resp.headers.get("Content-Type", "")
        status = resp.status
    dt = time.time() - t0
    if status != 200 or not body.startswith(b"\xff\xd8"):
        raise RuntimeError(f"bad response status={status} ctype={ctype!r} bytes={len(body)}")
    name = f"img_{index:04d}.jpg"
    (out_dir / name).write_bytes(body)
    return {
        "file": name,
        "bytes": len(body),
        "sha256": hashlib.sha256(body).hexdigest(),
        "collected_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "latency_ms": round(dt * 1000, 1),
        "source": ENDPOINT,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=260)
    ap.add_argument("--out", type=Path, default=Path("data/raw"))
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--start", type=int, default=0)
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument("--seed", type=int, default=20261222)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(args.seed)
    indices = list(range(args.start, args.start + args.count))
    records = []
    failures = 0
    with cf.ThreadPoolExecutor(max_workers=args.workers) as pool:
        futs = {pool.submit(fetch_one, i, args.out, args.timeout): i for i in indices}
        for fut in cf.as_completed(futs):
            i = futs[fut]
            try:
                rec = fut.result()
                records.append(rec)
                if len(records) % 25 == 0:
                    print(f"collected {len(records)}/{len(indices)}", flush=True)
            except Exception as exc:  # noqa: BLE001
                failures += 1
                print(f"FAILED index={i}: {exc}", flush=True)
            time.sleep(rng.uniform(0.03, 0.12))
    records.sort(key=lambda r: r["file"])
    manifest = args.out / "manifest.jsonl"
    with manifest.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    print(f"done: ok={len(records)} failed={failures} manifest={manifest}")


if __name__ == "__main__":
    main()
