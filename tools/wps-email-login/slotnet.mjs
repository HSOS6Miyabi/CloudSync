/**
 * SlotNet — ML gap localizer for GeeTest v4 "slide" (WPS account login captcha).
 *
 * Pipeline (pure JS preprocessing + ONNX Runtime inference):
 *   1. darkness map: D = max(0, GaussianBlur(gray, sigma=12) - gray). GeeTest draws
 *      the correct gap as a darkened copy of the slice silhouette; decoys are
 *      differently shaped puzzle overlays.
 *   2. silhouette matched filter over all (dx, dy=ypos+-3): mean(D[alpha>=200]) -
 *      mean(D[ring around alpha]) — returns the top-6 distinct candidates. The
 *      y position `ypos` comes from the GeeTest load response / DOM (slice top).
 *   3. SlotNet CNN (326k params, 9x80x80 input = bg RGB+gray, slice RGB+alpha,
 *      darkness map) re-scores the candidates; argmax = predicted gap dx.
 *
 * Output dx is in natural 300x200 image pixels; caller converts to CSS px by
 * bgDisplayWidth/300. Falls back to the matched-filter top-1 if onnxruntime-node
 * or the model file is unavailable (caller may also fall back to legacy CV).
 *
 * Model: sdk/slider-ml/model/slotnet.onnx (Ultralytics not used; PyTorch+ONNX,
 * model artifacts MIT / see sdk/slider-ml/README.md).
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_MODEL = path.join(HERE, 'model', 'slotnet.onnx');
const W = 300, H = 200, SW = 80, SH = 80, CH = 9;

function grayFromRGBA(data, n) {
  const g = new Float32Array(n);
  for (let i = 0, j = 0; i < n; i++, j += 4) g[i] = (data[j] + data[j + 1] + data[j + 2]) / 3;
  return g;
}

// Separable Gaussian blur, sigma=12 (PIL ImageFilter.GaussianBlur(12) equivalent support 3*sigma).
function blurGray(src, w, h, sigma = 12) {
  const rad = Math.ceil(3 * sigma);
  const k = new Float64Array(2 * rad + 1);
  let ks = 0;
  for (let i = -rad; i <= rad; i++) { const v = Math.exp(-(i * i) / (2 * sigma * sigma)); k[i + rad] = v; ks += v; }
  for (let i = 0; i < k.length; i++) k[i] /= ks;
  const tmp = new Float32Array(w * h), out = new Float32Array(w * h);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      let s = 0;
      for (let d = -rad; d <= rad; d++) {
        let xx = x + d; if (xx < 0) xx = 0; else if (xx >= w) xx = w - 1;
        s += src[y * w + xx] * k[d + rad];
      }
      tmp[y * w + x] = s;
    }
  }
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      let s = 0;
      for (let d = -rad; d <= rad; d++) {
        let yy = y + d; if (yy < 0) yy = 0; else if (yy >= h) yy = h - 1;
        s += tmp[yy * w + x] * k[d + rad];
      }
      out[y * w + x] = s;
    }
  }
  return out;
}

export function silenceLogits(logits) { return 1 / (1 + Math.exp(-logits)); }

/** Softmax over candidate logits (relative confidence; unlike per-patch sigmoid). */
export function softmaxLogits(logits) {
  let mx = -Infinity;
  for (let i = 0; i < logits.length; i++) if (logits[i] > mx) mx = logits[i];
  const ex = new Float64Array(logits.length); let sum = 0;
  for (let i = 0; i < logits.length; i++) { ex[i] = Math.exp(logits[i] - mx); sum += ex[i]; }
  for (let i = 0; i < logits.length; i++) ex[i] /= sum;
  return ex;
}

/**
 * Prepare matched-filter candidates + CNN input patches from decoded RGBA images.
 * @param {{bg:{w:number,h:number,data:number[]|Uint8Array}, slice:{w:number,h:number,data:number[]|Uint8Array}}} imgs
 * @param {number} ypos slice y position (natural px, from GeeTest load / DOM)
 * @param {number} topK number of distinct candidates to keep (default 6)
 */
export function prepareCandidates(imgs, ypos, topK = 6) {
  const bg = imgs.bg.data, sl = imgs.slice.data;
  if (imgs.bg.w !== W || imgs.bg.h !== H || imgs.slice.w !== SW || imgs.slice.h !== SH) {
    throw new Error(`unexpected image size bg=${imgs.bg.w}x${imgs.bg.h} slice=${imgs.slice.w}x${imgs.slice.h}`);
  }
  const gray = grayFromRGBA(bg, W * H);
  const blurred = blurGray(gray, W, H, 12);
  const D = new Float32Array(W * H);
  for (let i = 0; i < W * H; i++) { const v = blurred[i] - gray[i]; D[i] = v > 0 ? v : 0; }

  const alpha = new Uint8Array(SW * SH);
  for (let i = 0; i < SW * SH; i++) alpha[i] = sl[i * 4 + 3];
  // interior = alpha>=200 eroded 2x (4-neighbour); ring = dilate(alpha>=200,4) \ alpha>=200
  let mask = new Uint8Array(SW * SH);
  for (let i = 0; i < SW * SH; i++) mask[i] = alpha[i] >= 200 ? 1 : 0;
  for (let it = 0; it < 2; it++) {
    const o = new Uint8Array(SW * SH);
    for (let y = 1; y < SH - 1; y++) for (let x = 1; x < SW - 1; x++) {
      const i = y * SW + x;
      o[i] = (mask[i] && mask[i - SW] && mask[i + SW] && mask[i - 1] && mask[i + 1]) ? 1 : 0;
    }
    mask = o;
  }
  let dil = new Uint8Array(SW * SH);
  for (let i = 0; i < SW * SH; i++) dil[i] = alpha[i] >= 200 ? 1 : 0;
  for (let it = 0; it < 4; it++) {
    const o = dil.slice();
    for (let y = 1; y < SH - 1; y++) for (let x = 1; x < SW - 1; x++) {
      const i = y * SW + x;
      if (dil[i] || dil[i - SW] || dil[i + SW] || dil[i - 1] || dil[i + 1]) o[i] = 1;
    }
    dil = o;
  }
  const innerIdx = [], ringIdx = [];
  for (let y = 0; y < SH; y++) for (let x = 0; x < SW; x++) {
    const i = y * SW + x;
    if (mask[i]) innerIdx.push(y * W + x);
    else if (dil[i] && alpha[i] < 200) ringIdx.push(y * W + x);
  }
  if (!innerIdx.length || !ringIdx.length) throw new Error('degenerate slice alpha mask');

  // Matched filter over dy in ypos+-4, dx in [0, W-SW]
  const y0 = Math.max(0, Math.min(H - SH, Math.round(ypos) - 4));
  const y1 = Math.max(0, Math.min(H - SH, Math.round(ypos) + 4));
  const bw = W - SW + 1, bh = y1 - y0 + 1;
  const score = new Float32Array(bh * bw);
  for (let dy = y0; dy <= y1; dy++) {
    for (let dx = 0; dx < bw; dx++) {
      let si = 0, sr = 0;
      for (let k = 0; k < innerIdx.length; k++) si += D[innerIdx[k] + dy * W + dx];
      for (let k = 0; k < ringIdx.length; k++) sr += D[ringIdx[k] + dy * W + dx];
      score[(dy - y0) * bw + dx] = si / innerIdx.length - sr / ringIdx.length;
    }
  }
  // Top-K distinct peaks (NMS radius 8 in dx/dy)
  const cands = [];
  const work = score.slice();
  for (let n = 0; n < topK; n++) {
    let bi = -1, bv = -1e9;
    for (let i = 0; i < work.length; i++) if (work[i] > bv) { bv = work[i]; bi = i; }
    if (bi < 0 || bv < -1e8) break;
    const py = Math.floor(bi / bw), px = bi - py * bw;
    cands.push({ dx: px, dy: y0 + py, score: Math.round(bv * 100) / 100 });
    for (let yy = Math.max(0, py - 8); yy <= Math.min(bh - 1, py + 8); yy++)
      for (let xx = Math.max(0, px - 8); xx <= Math.min(bw - 1, px + 8); xx++) work[yy * bw + xx] = -1e9;
  }

  // Build [K,9,80,80] patches
  const K = cands.length;
  const data = new Float32Array(K * CH * SH * SW);
  for (let c = 0; c < K; c++) {
    const { dx, dy } = cands[c];
    for (let y = 0; y < SH; y++) for (let x = 0; x < SW; x++) {
      const bi = ((dy + y) * W + (dx + x)) * 4, si = (y * SW + x) * 4, o = (y * SW + x);
      const base = c * CH * SH * SW;
      const r = bg[bi] / 255, g = bg[bi + 1] / 255, b = bg[bi + 2] / 255;
      const sr = sl[si] / 255, sg = sl[si + 1] / 255, sb = sl[si + 2] / 255, sa = sl[si + 3] / 255;
      const d = Math.min(1, D[(dy + y) * W + (dx + x)] / 64);
      data[base + 0 * SH * SW + o] = r;
      data[base + 1 * SH * SW + o] = g;
      data[base + 2 * SH * SW + o] = b;
      data[base + 3 * SH * SW + o] = (r + g + b) / 3;
      data[base + 4 * SH * SW + o] = sr;
      data[base + 5 * SH * SW + o] = sg;
      data[base + 6 * SH * SW + o] = sb;
      data[base + 7 * SH * SW + o] = sa;
      data[base + 8 * SH * SW + o] = d;
    }
  }
  return { candidates: cands, patchData: data, K };
}

let _ort = null, _session = null, _modelPath = null;
async function getSession(modelPath) {
  if (_session && _modelPath === modelPath) return _session;
  if (!_ort) _ort = await import('onnxruntime-node');
  _session = await _ort.InferenceSession.create(modelPath, { executionProviders: ['cpu'], graphOptimizationLevel: 'all' });
  _modelPath = modelPath;
  return _session;
}

/**
 * Second-pass silhouette alignment ("SilhouetteSnap").
 *
 * SlotNet picks *which* gap; the answer GeeTest checks is the exact integer dx of
 * the darkened silhouette drawn on the bg. The matched-filter/teacher label and
 * the slice content are both 1-3 px noisy wrt that boundary (confirmed live: ML
 * 185 / shape 188-style drift; dragging one pixel off fails). This searches the
 * local +-rad neighbourhood of the selected candidate and maximises binary IoU
 * between the slice alpha silhouette (alpha>=200) and the darkness map D at
 * thresholds 10..40, i.e. it snaps dx/dy to the dark gap's own boundary.
 *
 * Only applied when the fit is reasonable (IoU >= minIou) and strictly improves
 * on the ML alignment (gain >= minGain); otherwise the ML result is kept.
 */
export function refineBySilhouette(imgs, dx0, dy0, opts = {}) {
  const radX = opts.radX ?? 3, radY = opts.radY ?? 3;
  const minIou = opts.minIou ?? 0.50, minGain = opts.minGain ?? 0.002;
  const bg = imgs.bg.data, sl = imgs.slice.data;
  const gray = grayFromRGBA(bg, W * H), blurred = blurGray(gray, W, H, 12);
  const D = new Float32Array(W * H);
  for (let i = 0; i < W * H; i++) { const v = blurred[i] - gray[i]; D[i] = v > 0 ? v : 0; }
  const alpha = new Uint8Array(SW * SH);
  for (let i = 0; i < SW * SH; i++) alpha[i] = sl[i * 4 + 3];
  const idx = [];
  for (let y = 0; y < SH; y++) for (let x = 0; x < SW; x++) if (alpha[y * SW + x] >= 200) idx.push(y * W + x);
  const A = idx.length;
  if (!A) return { dx: dx0, dy: dy0, iou: 0, before_iou: 0, gain: 0, changed: false };
  const thresholds = [10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30, 32, 36, 40];
  // Saturation counts per threshold; compute IoU for every (dx,dy) in the local window.
  const xs = [], ys = [];
  const cx0 = Math.max(0, dx0 - radX), cx1 = Math.min(W - SW, dx0 + radX);
  const cy0 = Math.max(0, dy0 - radY), cy1 = Math.min(H - SH, dy0 + radY);
  for (let dy = cy0; dy <= cy1; dy++) for (let dx = cx0; dx <= cx1; dx++) { xs.push(dx); ys.push(dy); }
  const iouGrid = new Float64Array(xs.length);
  for (const t of thresholds) {
    const m = new Uint8Array(W * H);
    for (let i = 0; i < W * H; i++) m[i] = D[i] > t ? 1 : 0;
    const integ = new Int32Array((W + 1) * (H + 1));
    for (let y = 0; y < H; y++) {
      let row = 0;
      for (let x = 0; x < W; x++) { row += m[y * W + x]; integ[(y + 1) * (W + 1) + x + 1] = integ[y * (W + 1) + x + 1] + row; }
    }
    for (let k = 0; k < xs.length; k++) {
      const dx = xs[k], dy = ys[k];
      let inter = 0;
      for (let q = 0; q < A; q++) { const p = idx[q]; if (m[p + dy * W + dx]) inter++; }
      const wsum = integ[(dy + SH) * (W + 1) + dx + SW] - integ[dy * (W + 1) + dx + SW] - integ[(dy + SH) * (W + 1) + dx] + integ[dy * (W + 1) + dx];
      const iou = inter / (A + wsum - inter);
      if (iou > iouGrid[k]) iouGrid[k] = iou;
    }
  }
  let best = -1, bi = 0;
  for (let k = 0; k < xs.length; k++) if (iouGrid[k] > best) { best = iouGrid[k]; bi = k; }
  // IoU of the ML alignment itself (best over the same dy range, fixed dx0).
  let before = 0;
  for (let k = 0; k < xs.length; k++) if (xs[k] === dx0 && iouGrid[k] > before) before = iouGrid[k];
  const gain = best - before;
  const use = best >= minIou && gain >= minGain;
  return { dx: use ? xs[bi] : dx0, dy: use ? ys[bi] : dy0, iou: Math.round(best * 1000) / 1000,
           before_iou: Math.round(before * 1000) / 1000, gain: Math.round(gain * 1000) / 1000, changed: use && xs[bi] !== dx0 };
}

/**
 * Predict correct gap translation (natural px). Returns {dx, dy, prob, source, candidates}.
 * Throws if ONNX runtime/model unavailable; caller can use `matchedFilterTop` fallback.
 */
export async function predictSlotNet(imgs, ypos, opts = {}) {
  const modelPath = opts.modelPath || process.env.WPS_SLOTNET_MODEL || DEFAULT_MODEL;
  const topK = opts.topK || 6;
  const { candidates, patchData, K } = prepareCandidates(imgs, ypos, topK);
  const t0 = Date.now();
  const session = await getSession(modelPath);
  const ort = _ort;
  const tensor = new ort.Tensor('float32', patchData, [K, CH, SH, SW]);
  const out = await session.run({ patches: tensor });
  const logits = out.logits.data;
  const probs = [];
  for (let i = 0; i < K; i++) probs.push(silenceLogits(Number(logits[i])));
  const logitArr = Array.from(logits, Number);
  const soft = softmaxLogits(logitArr);
  let best = 0;
  for (let i = 1; i < K; i++) if (probs[i] > probs[best]) best = i;
  const outCands = candidates.map((c, i) => ({ ...c, prob: Math.round(probs[i] * 1000) / 1000, soft: Math.round(soft[i] * 1000) / 1000, logit: Math.round(logitArr[i] * 100) / 100 }));
  return {
    dx: candidates[best].dx, dy: candidates[best].dy, prob: outCands[best].prob,
    soft: outCands[best].soft, logit: outCands[best].logit,
    source: 'ml', candidates: outCands, ms: Date.now() - t0,
  };
}

/** Pure-JS fallback: matched-filter top-1 (no ML weights needed). */
export function matchedFilterTop(imgs, ypos) {
  const { candidates } = prepareCandidates(imgs, ypos, 1);
  return { dx: candidates[0].dx, dy: candidates[0].dy, prob: 1, source: 'matched-filter', candidates, ms: 0 };
}
