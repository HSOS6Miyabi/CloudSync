#!/usr/bin/env python3
"""Analyze freshly collected page-flow puzzles: current SlotNet, matched filter,
content correlation, binary-silhouette IoU. Writes candidates.json + review overlays.
Run from CloudSync root:
  python sdk/slider-ml/tools/analyze_pageflow.py sdk/slider-ml/data/pageflow/run-xxxx [--overlay]
"""
import argparse, glob, json, os, sys
import numpy as np
from PIL import Image, ImageDraw, ImageFilter

ROOT = 'sdk/slider-ml'
W, H, SW, SH = 300, 200, 80, 80


def blur_gray(a, sigma=12):
    return np.array(Image.fromarray(np.clip(a, 0, 255).astype(np.uint8)).filter(ImageFilter.GaussianBlur(sigma))).astype(np.float32)


def xcorr_valid(A, T):
    HA, WA = A.shape; HT, WT = T.shape
    HH, WW = HA + HT - 1, WA + WT - 1
    out = np.fft.irfft2(np.fft.rfft2(A, (HH, WW)) * np.fft.rfft2(T[::-1, ::-1], (HH, WW)), (HH, WW))
    return out[HT - 1:HA, WT - 1:WA]


def win_sum(M, sh, sw):
    c = np.zeros((M.shape[0] + 1, M.shape[1] + 1), np.float64)
    c[1:, 1:] = M.cumsum(0).cumsum(1)
    return c[sh:, sw:] - c[:-sh, sw:] - c[sh:, :-sw] + c[:-sh, :-sw]


def peaks(score, n=5, rad=8, y0=0):
    s = score.copy(); out = []
    for _ in range(n):
        k = np.unravel_index(np.argmax(s), s.shape)
        y, x = int(k[0]), int(k[1])
        if s[y, x] < -1e8: break
        out.append({'dx': x, 'dy': y0 + y, 'score': float(s[y, x])})
        s[max(0, y - rad):y + rad + 1, max(0, x - rad):x + rad + 1] = -1e9
    return out


def prepare(bg_rgb, slice_rgba, ypos, top_k=8):
    g = bg_rgb.astype(np.float32).mean(2)
    a = slice_rgba[:, :, 3]
    amask = a >= 200
    aa = amask.astype(np.float32)
    Dm = np.clip(blur_gray(g, 12) - g, 0, None)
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
    ts = xcorr_valid(Dm, T)
    y0 = max(0, min(H - SH, int(round(ypos)) - 4)); y1 = max(0, min(H - SH, int(round(ypos)) + 4))
    band = ts[y0:y1 + 1, :].copy()
    cands = []
    for _ in range(top_k):
        k = np.unravel_index(np.argmax(band), band.shape)
        y, x = int(k[0]), int(k[1])
        if band[y, x] < -1e8: break
        cands.append({'dx': x, 'dy': y0 + y, 'score': round(float(band[y, x]), 2)})
        band[max(0, y - 8):y + 9, max(0, x - 8):x + 9] = -1e9
    patches = []
    for c in cands:
        dx, dy = c['dx'], c['dy']
        b = bg_rgb[dy:dy + SH, dx:dx + SW, :].astype(np.float32) / 255.0
        s = slice_rgba[:, :, :3].astype(np.float32) / 255.0
        al = a[..., None].astype(np.float32) / 255.0
        d = np.clip(Dm[dy:dy + SH, dx:dx + SW, None] / 64.0, 0, 1)
        patches.append(np.concatenate([b, b.mean(2)[..., None], s, al, d], axis=2).astype(np.float32).transpose(2, 0, 1))
    return cands, np.stack(patches)


def content_maps(bg_rgb, slice_rgba):
    """Return dict of NCC maps over full translation range for signal families."""
    g = bg_rgb.astype(np.float32).mean(2)
    a = slice_rgba[:, :, 3]
    sg = slice_rgba[:, :, :3].astype(np.float32).mean(2)
    # mask A: eroded alpha>=250 (same as legacy correlation)
    m = a >= 250
    er = m.copy()
    for _ in range(3):
        o = np.zeros_like(er); o[1:-1, 1:-1] = er[1:-1, 1:-1] & er[:-2, 1:-1] & er[2:, 1:-1] & er[1:-1, :-2] & er[1:-1, 2:]; er = o
    # mask B: eroded alpha>=200 (less strict)
    m2 = a >= 200
    er2 = m2.copy()
    for _ in range(2):
        o = np.zeros_like(er2); o[1:-1, 1:-1] = er2[1:-1, 1:-1] & er2[:-2, 1:-1] & er2[2:, 1:-1] & er2[1:-1, :-2] & er2[1:-1, 2:]; er2 = o
    out = {}
    for name, mask in (('er250', er), ('er200', er2)):
        n = int(mask.sum())
        if n < 10: continue
        vals = sg[mask]
        if vals.std() < 1: continue
        sv = (vals - vals.mean()) / vals.std()
        tmap = np.zeros((SH, SW), np.float32); tmap[mask] = sv
        sumg = xcorr_valid(g, mask.astype(np.float32)); sumg2 = xcorr_valid(g * g, mask.astype(np.float32)); dot = xcorr_valid(g, tmap)
        bstd = np.sqrt(np.maximum(0, sumg2 / n - (sumg / n) ** 2))
        out['gray_' + name] = np.where(bstd > 1, dot / (n * np.maximum(bstd, 1e-6)), -1.0)
        # local-contrast / high-pass version: subtract local gaussian mean of both bg and slice
        ghp = g - blur_gray(g, 6)
        shp = sg - blur_gray(sg, 6)
        v2 = shp[mask]
        if v2.std() > 1e-3:
            sv2 = (v2 - v2.mean()) / v2.std()
            t2 = np.zeros((SH, SW), np.float32); t2[mask] = sv2
            sumh = xcorr_valid(ghp, mask.astype(np.float32)); sumh2 = xcorr_valid(ghp * ghp, mask.astype(np.float32)); doth = xcorr_valid(ghp, t2)
            bstd2 = np.sqrt(np.maximum(0, sumh2 / n - (sumh / n) ** 2))
            out['hp_' + name] = np.where(bstd2 > 0.5, doth / (n * np.maximum(bstd2, 1e-6)), -1.0)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('dir')
    ap.add_argument('--overlay', action='store_true')
    ap.add_argument('--model', default=ROOT + '/model/slotnet.onnx')
    args = ap.parse_args()
    man = [json.loads(l) for l in open(os.path.join(args.dir, 'manifest.jsonl'), encoding='utf8') if l.strip()]
    import onnxruntime as ort
    sess = ort.InferenceSession(args.model, providers=['CPUExecutionProvider'])
    results = []
    for rec in man:
        if rec.get('bg_path') is None: continue
        bg = np.array(Image.open(os.path.join(args.dir, rec['bg_path'])).convert('RGB'))
        sl = np.array(Image.open(os.path.join(args.dir, rec['slice_path'])).convert('RGBA'))
        ypos = rec.get('yposNatural') if rec.get('yposNatural') is not None else rec.get('ypos')
        cands, patches = prepare(bg, sl, ypos, 8)
        logits = sess.run(None, {'patches': patches})[0].reshape(-1)
        probs = 1.0 / (1.0 + np.exp(-logits.astype(np.float64)))
        for c, p in zip(cands, probs): c['prob'] = round(float(p), 4)
        cmaps = content_maps(bg, sl)
        y0 = max(0, min(H - SH, int(round(ypos)) - 4)); y1 = max(0, min(H - SH, int(round(ypos)) + 4))
        content_peaks = {}
        for k, cm in cmaps.items():
            # peaks across full map and restricted band
            content_peaks[k + '_full'] = peaks(cm, 4, 6)
            content_peaks[k + '_band'] = peaks(cm[y0:y1 + 1], 3, 6, y0)
        # binary silhouette IoU
        g = bg.astype(np.float32).mean(2)
        Dm = np.clip(blur_gray(g, 12) - g, 0, None)
        aa = (sl[:, :, 3] >= 200).astype(np.float32); A = float(aa.sum())
        iou_maps = {}
        for t in (12, 16, 20, 24, 28, 32, 36, 40):
            dm = (Dm > t).astype(np.float32)
            inter = xcorr_valid(dm, aa); ws = win_sum(dm, SH, SW)
            iou_maps[t] = inter / (A + ws - inter)
        iou_best = (-1, 0, 0, 0)
        for t, im in iou_maps.items():
            sub = im[y0:y1 + 1]
            k = np.unravel_index(np.argmax(sub), sub.shape)
            if sub[k] > iou_best[0]: iou_best = (float(sub[k]), int(k[1]), y0 + int(k[0]), t)
        iou_band = {}
        for t, im in iou_maps.items():
            iou_band[t] = peaks(im[y0:y1 + 1], 2, 6, y0)
        ml_best = int(np.argmax(probs))
        out = {'id': rec['id'], 'ypos': ypos, 'bg_sha256': rec.get('bg_sha256'), 'slice_sha256': rec.get('slice_sha256'),
               'ml': {'dx': cands[ml_best]['dx'], 'dy': cands[ml_best]['dy'], 'prob': round(float(probs[ml_best]), 4), 'cands': cands},
               'content_peaks': content_peaks, 'iou_best': {'iou': round(iou_best[0], 3), 'dx': iou_best[1], 'dy': iou_best[2], 'threshold': iou_best[3]},
               'iou_band': iou_band}
        results.append(out)
        row = f"{rec['id']} ypos={ypos} ml={out['ml']['dx']} p={out['ml']['prob']} iou_best={iou_best[1]},{iou_best[2]}({iou_best[0]:.2f})"
        for k in ('gray_er250_band', 'hp_er250_band', 'gray_er200_band', 'hp_er200_band'):
            pk = content_peaks.get(k, [])
            if pk: row += f" {k}->" + ','.join(f"{p['dx']}:{p['score']:.2f}" for p in pk[:3])
        print(row)
        if args.overlay:
            # montage: bg 2x with candidates annotated + slice
            S = 2
            m = Image.new('RGB', (W * S + 110, H * S + 20), (255, 255, 255))
            m.paste(Image.fromarray(bg).resize((W * S, H * S), Image.LANCZOS), (0, 0))
            m.paste(Image.fromarray(sl).resize((80, 80), Image.LANCZOS), (W * S + 10, 10), Image.fromarray(sl).resize((80, 80), Image.LANCZOS))
            dr = ImageDraw.Draw(m)
            # mark ML candidates cyan with index, content peaks magenta, iou best yellow
            for i, c in enumerate(cands[:6]):
                dr.rectangle((c['dx'] * S, c['dy'] * S, (c['dx'] + SW) * S, (c['dy'] + SH) * S), outline=(0, 200, 255), width=1)
                dr.text((c['dx'] * S + 2, c['dy'] * S + 1), f"M{i} {c['dx']}", fill=(0, 0, 0))
            for k, col in (('gray_er250_full', (255, 0, 255)), ('hp_er250_full', (255, 120, 0))):
                for i, p in enumerate(content_peaks.get(k, [])[:4]):
                    dr.rectangle((p['dx'] * S, p['dy'] * S, (p['dx'] + SW) * S, (p['dy'] + SH) * S), outline=col, width=1)
                    dr.text((p['dx'] * S + 2, p['dy'] * S + 12), f"C{i} {p['dx']} {p['score']:.2f}", fill=col)
            dr.rectangle((iou_best[1] * S, iou_best[2] * S, (iou_best[1] + SW) * S, (iou_best[2] + SH) * S), outline=(255, 220, 0), width=2)
            dr.text((10, H * S - 14), f"id={rec['id']} ypos={ypos} ml={out['ml']['dx']} p={out['ml']['prob']} iou={iou_best[1]},{iou_best[2]}", fill=(255, 255, 0))
            m.save(os.path.join(args.dir, rec['id'] + '_review.png'))
    json.dump(results, open(os.path.join(args.dir, 'analysis.json'), 'w'), indent=1)
    print('wrote', os.path.join(args.dir, 'analysis.json'))


if __name__ == '__main__':
    main()
