#!/usr/bin/env python3
"""SlotNet inference CLI for GeeTest v4 "slide" (WPS account login).

Usage:
  python infer.py --bg 0000_bg.png --slice 0000_slice.png --ypos 93 [--model model/slotnet.onnx] [--json]

Output: JSON {dx, dy, prob, source, candidates:[{score,prob,dx,dy}], latency_ms}
`dx`/`dy` are in natural 300x200 image pixels (translation of the 80x80 slice
frame to the matching gap; dx is the horizontal slide answer). The browser
helper converts dx to CSS px via dx * bgDisplayWidth / 300.

This is the reference Python implementation of the same preprocessing that
tools/wps-email-login/slotnet.mjs runs in pure JS for the Node helper:
  1. darkness map D = max(0, GaussianBlur(gray, sigma=12) - gray)
  2. silhouette matched filter over dy=ypos+-4, dx=0..220; top-6 NMS candidates
  3. SlotNet CNN (9x80x80 input) re-scores candidates; argmax = answer.

Requires: numpy, Pillow, onnxruntime (pip install onnxruntime).
"""
import argparse
import json
import sys
import time

import numpy as np
from PIL import Image, ImageFilter

W, H, SW, SH = 300, 200, 80, 80


def blur_gray(a, sigma=12):
    """Gaussian blur. Matches PIL ImageFilter.GaussianBlur(sigma) used in training."""
    return np.array(Image.fromarray(np.clip(a, 0, 255).astype(np.uint8)).filter(ImageFilter.GaussianBlur(sigma))).astype(np.float32)


def xcorr_valid(A, T):
    HA, WA = A.shape
    HT, WT = T.shape
    HH, WW = HA + HT - 1, WA + WT - 1
    out = np.fft.irfft2(np.fft.rfft2(A, (HH, WW)) * np.fft.rfft2(T[::-1, ::-1], (HH, WW)), (HH, WW))
    return out[HT - 1:HA, WT - 1:WA]


def win_sum(M, sh, sw):
    c = np.zeros((M.shape[0] + 1, M.shape[1] + 1), np.float64)
    c[1:, 1:] = M.cumsum(0).cumsum(1)
    return c[sh:, sw:] - c[:-sh, sw:] - c[sh:, :-sw] + c[:-sh, :-sw]


def prepare(bg_rgb, slice_rgba, ypos, top_k=6):
    g = bg_rgb.astype(np.float32).mean(2)
    a = slice_rgba[:, :, 3]
    amask = a >= 200
    aa = amask.astype(np.float32)
    A = float(aa.sum())
    Dm = np.clip(blur_gray(g, 12) - g, 0, None)

    # interior = alpha>=200 eroded 2x; ring = dilate(alpha>=200, 4) \ alpha>=200
    m2 = aa.copy()
    for _ in range(2):
        mm = m2.copy()
        mm[1:-1, 1:-1] = m2[1:-1, 1:-1] * m2[:-2, 1:-1] * m2[2:, 1:-1] * m2[1:-1, :-2] * m2[1:-1, 2:]
        m2 = mm
    dil = amask.copy()
    for _ in range(4):
        dd = dil.copy()
        dd[1:-1, 1:-1] = dil[1:-1, 1:-1] | dil[:-2, 1:-1] | dil[2:, 1:-1] | dil[1:-1, :-2] | dil[1:-1, 2:]
        dil = dd
    ring = (dil & ~amask).astype(np.float32)
    T = m2 / m2.sum() - ring / ring.sum()
    ts = xcorr_valid(Dm, T)  # (121, 221)
    y0 = max(0, min(H - SH, int(round(ypos)) - 4))
    y1 = max(0, min(H - SH, int(round(ypos)) + 4))
    band = ts[y0:y1 + 1, :].copy()
    cands = []
    for _ in range(top_k):
        k = np.unravel_index(np.argmax(band), band.shape)
        y, x = int(k[0]), int(k[1])
        if band[y, x] < -1e8:
            break
        cands.append({'dx': x, 'dy': y0 + y, 'score': round(float(band[y, x]), 2)})
        band[max(0, y - 8):y + 9, max(0, x - 8):x + 9] = -1e9

    patches = []
    for c in cands:
        dx, dy = c['dx'], c['dy']
        b = bg_rgb[dy:dy + SH, dx:dx + SW, :].astype(np.float32) / 255.0
        s = slice_rgba[:, :, :3].astype(np.float32) / 255.0
        al = a[..., None].astype(np.float32) / 255.0
        d = np.clip(Dm[dy:dy + SH, dx:dx + SW, None] / 64.0, 0, 1)
        x = np.concatenate([b, b.mean(2)[..., None], s, al, d], axis=2).astype(np.float32)
        patches.append(x.transpose(2, 0, 1))
    return cands, np.stack(patches)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--bg', required=True)
    ap.add_argument('--slice', required=True)
    ap.add_argument('--ypos', type=int, required=True, help='natural-px y of slice top (from GeeTest load / DOM*300/bgWidth)')
    ap.add_argument('--model', default=None)
    ap.add_argument('--json', action='store_true', help='accepted; output is always JSON')
    args = ap.parse_args()
    import os
    model = args.model or os.path.join(os.path.dirname(os.path.abspath(__file__)), 'model', 'slotnet.onnx')
    bg = np.array(Image.open(args.bg).convert('RGB'))
    sl = np.array(Image.open(args.slice).convert('RGBA'))
    t0 = time.time()
    cands, patches = prepare(bg, sl, args.ypos)
    import onnxruntime as ort
    sess = ort.InferenceSession(model, providers=['CPUExecutionProvider'])
    logits = sess.run(None, {'patches': patches})[0].reshape(-1)
    probs = 1.0 / (1.0 + np.exp(-logits.astype(np.float64)))
    best = int(np.argmax(probs))
    for c, p in zip(cands, probs):
        c['prob'] = round(float(p), 4)
    for i, c in enumerate(cands):
        c['_i'] = i
    out = {'dx': cands[best]['dx'], 'dy': cands[best]['dy'], 'prob': round(float(probs[best]), 4),
           'source': 'ml', 'candidates': [{k: v for k, v in c.items() if k != '_i'} for c in cands],
           'latency_ms': round((time.time() - t0) * 1000, 1), 'model': model}
    print(json.dumps(out, ensure_ascii=False))


if __name__ == '__main__':
    main()
