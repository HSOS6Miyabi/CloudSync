// Evaluate three solver stages on (a) direct-load held-out 28, (b) fresh page-flow 10,
// (c) fresh live captures 2:
//   A. ml_only             - SlotNet top candidate
//   B. old_content_refine  - old helper: content corr >=0.86 within +-4 overrides ML (even if confident)
//   C. new_silhouette_snap - content override only if ML sigmoid<0.5, then local silhouette IoU snap
// Run from CloudSync root: node sdk/slider-ml/tools/eval_pipeline.mjs
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
const ROOT = 'sdk/slider-ml';
const { chromium } = await import(pathToFileURL(path.resolve('tools/wps-email-login/node_modules/playwright-core/index.mjs')).href);
const { predictSlotNet, refineBySilhouette } = await import(pathToFileURL(path.resolve('tools/wps-email-login/slotnet.mjs')).href);
const exe = ['C:/Program Files/Google/Chrome/Application/chrome.exe', 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe'].find(p => fs.existsSync(p));
const browser = await chromium.launch({ executablePath: exe, headless: true, args: ['--no-first-run'] });
const page = await browser.newPage();
async function decode(bgBuf, slBuf) {
  return await page.evaluate(async ({ b, s }) => { const ld = (x) => new Promise((res, rej) => { const i = new Image(); i.onload = () => { const c = document.createElement('canvas'); c.width = i.naturalWidth; c.height = i.naturalHeight; const g = c.getContext('2d', { willReadFrequently: true }); g.drawImage(i, 0, 0); res({ w: c.width, h: c.height, data: Array.from(g.getImageData(0, 0, c.width, c.height).data) }); }; i.onerror = rej; i.src = 'data:image/png;base64,' + x; }); return { bg: await ld(b), slice: await ld(s) }; }, { b: bgBuf.toString('base64'), s: slBuf.toString('base64') });
}
// Old helper content-correlation candidates (same algorithm as wps-email-login.mjs correlationCandidates).
function oldCorr(imgs) {
  const W = 300, H = 200, SW = 80, SH = 80; const bg = imgs.bg.data, sl = imgs.slice.data;
  const gray = (d) => { const n = d.length >> 2, g = new Float64Array(n); for (let i = 0, j = 0; i < n; i++, j += 4) g[i] = (d[j] + d[j + 1] + d[j + 2]) / 3; return g; };
  const bgGray = gray(bg), sliceGray = gray(sl);
  let m = new Uint8Array(SW * SH);
  for (let i = 0; i < SW * SH; i++) if (sl[i * 4 + 3] >= 250) m[i] = 1;
  for (let it = 0; it < 3; it++) { const o = new Uint8Array(SW * SH); for (let y = 1; y < SH - 1; y++) for (let x = 1; x < SW - 1; x++) { const i = y * SW + x; if (m[i] && m[i - SW] && m[i + SW] && m[i - 1] && m[i + 1]) o[i] = 1; } m = o; }
  const iy = [], ix = [], vals = []; let mean = 0;
  for (let y = 0; y < SH; y++) for (let x = 0; x < SW; x++) if (m[y * SW + x]) { iy.push(y); ix.push(x); vals.push(sliceGray[y * SW + x]); mean += sliceGray[y * SW + x]; }
  const n = vals.length; if (!n) return []; mean /= n; let vs = 0; for (let j = 0; j < n; j++) vs += (vals[j] - mean) ** 2; const std = Math.sqrt(vs / n);
  const sv = new Float64Array(n); for (let j = 0; j < n; j++) sv[j] = (vals[j] - mean) / std;
  let ymax = 0, xmax = 0; for (let j = 0; j < n; j++) { if (iy[j] > ymax) ymax = iy[j]; if (ix[j] > xmax) xmax = ix[j]; }
  const maxDy = Math.min(170, H - ymax), maxDx = Math.min(240, W - xmax); const res = [];
  for (let dy = 0; dy < maxDy; dy++) for (let dx = 0; dx < maxDx; dx++) {
    let sum = 0, sumSq = 0, dot = 0;
    for (let j = 0; j < n; j++) { const v = bgGray[(iy[j] + dy) * W + (ix[j] + dx)]; sum += v; sumSq += v * v; dot += v * sv[j]; }
    const bm = sum / n, bs = Math.sqrt(Math.max(0, sumSq / n - bm * bm)); if (bs < 1) continue;
    res.push([(dot - sum * 0) / (n * bs), dx, dy]);
  }
  res.sort((a, b) => b[0] - a[0]);
  const out = [];
  for (const [corr, dx, dy] of res) { if (out.every(o => Math.abs(dx - o.dx) > 3 || Math.abs(dy - o.dy) > 3)) out.push({ corr, dx, dy }); if (out.length >= 5) break; }
  return out;
}
async function runSample(bgBuf, slBuf, ypos) {
  const imgs = await decode(bgBuf, slBuf);
  const ml = await predictSlotNet(imgs, ypos);
  const corrs = oldCorr(imgs);
  // B: old helper
  const rc = corrs.find(c => c.corr >= 0.86 && Math.abs(c.dx - ml.dx) <= 4 && Math.abs(c.dy - ml.dy) <= 4);
  const oldDx = rc ? rc.dx : ml.dx;
  // C: new helper
  let chosen = ml.dx, src = 'ml';
  if (ml.prob < 0.5) { const r2 = corrs.find(c => c.corr >= 0.86 && Math.abs(c.dx - ml.dx) <= 4 && Math.abs(c.dy - ml.dy) <= 4); if (r2) { chosen = r2.dx; src = 'ml+corr_refine'; } }
  const snap = refineBySilhouette(imgs, chosen, ml.dy, { radX: 3, radY: 3, minIou: 0.5, minGain: 0.002 });
  if (snap.changed) { chosen = snap.dx; src = src === 'ml' ? 'ml+silhouette' : src + '+silhouette'; }
  return { ml_dx: ml.dx, ml_prob: ml.prob, ml_soft: ml.soft, ml_dy: ml.dy, old_dx: oldDx, old_src: rc ? 'ml+corr_refine' : 'ml', old_corr: rc ? rc.corr : null, new_dx: chosen, new_src: src, snap, corr_top: corrs[0] };
}
function stats(rows, key, labelKey) { let ex = 0, w1 = 0, w3 = 0, err = 0; for (const r of rows) { const e = Math.abs(r[key] - r[labelKey]); err += e; if (e === 0) ex++; if (e <= 1) w1++; if (e <= 3) w3++; } return { exact: ex, within1: w1, within3: w3, mae: +(err / rows.length).toFixed(2), n: rows.length }; }
const out = {};
// (a) heldout
const ds = JSON.parse(fs.readFileSync(ROOT + '/data/dataset.json', 'utf8')); const test = ds.rows.filter(r => r.split === 'test');
const testRes = [];
for (const r of test) { const bg = fs.readFileSync(ROOT + '/data/geetest_v4/' + r.bg_path), sl = fs.readFileSync(ROOT + '/data/geetest_v4/' + r.slice_path); const o = await runSample(bg, sl, r.ypos); testRes.push({ id: r.id, label: r.label.dx, audit: r.id === 'e571b67f3c13' ? 123 : r.id === '5e4b1a51b3de' ? 194 : r.label.dx, ...o }); console.log('test', r.id, 'label', r.label.dx, 'ml', o.ml_dx, 'old', o.old_dx, 'new', o.new_dx, 'snap', JSON.stringify(o.snap)); }
out.heldout = { n: test.length, vs_teacher_label: { ml_only: stats(testRes, 'ml_dx', 'label'), old_content_refine: stats(testRes, 'old_dx', 'label'), new_silhouette_snap: stats(testRes, 'new_dx', 'label') }, vs_live_audited_label: { ml_only: stats(testRes, 'ml_dx', 'audit'), old_content_refine: stats(testRes, 'old_dx', 'audit'), new_silhouette_snap: stats(testRes, 'new_dx', 'audit') }, details: testRes };
// (b) pageflow
const pfDir = ROOT + '/data/pageflow/run-1223-0001'; const labels = JSON.parse(fs.readFileSync(ROOT + '/data/pageflow/labels.json', 'utf8')); const man = fs.readFileSync(pfDir + '/manifest.jsonl', 'utf8').trim().split('\n').map(JSON.parse); const pfRes = [];
for (const lab of labels.samples) { const rec = man.find(m => m.id === lab.id); if (!rec) continue; const o = await runSample(fs.readFileSync(pfDir + '/' + rec.bg_path), fs.readFileSync(pfDir + '/' + rec.slice_path), rec.yposNatural); pfRes.push({ id: rec.id, label: lab.label_dx, ...o }); console.log('pageflow', rec.id, 'label', lab.label_dx, 'ml', o.ml_dx, 'old', o.old_dx, 'new', o.new_dx, 'snap', JSON.stringify(o.snap)); }
const liveDir = ROOT + '/data/pageflow/live-1223'; const liveMan = fs.readFileSync(liveDir + '/manifest.jsonl', 'utf8').trim().split('\n').map(JSON.parse); const liveLabs = { 'livefail-001': 185, 'livepass-001': 101 };
for (const rec of liveMan) { const o = await runSample(fs.readFileSync(liveDir + '/' + rec.bg_path), fs.readFileSync(liveDir + '/' + rec.slice_path), rec.yposNatural); pfRes.push({ id: rec.id, label: liveLabs[rec.id], outcome: rec.outcome, dragged: rec.pred_natural, ...o }); console.log('live', rec.id, 'label', liveLabs[rec.id], 'ml', o.ml_dx, 'old', o.old_dx, 'new', o.new_dx, 'snap', JSON.stringify(o.snap)); }
out.pageflow_live = { n: pfRes.length, vs_curated_label: { ml_only: stats(pfRes, 'ml_dx', 'label'), old_content_refine: stats(pfRes, 'old_dx', 'label'), new_silhouette_snap: stats(pfRes, 'new_dx', 'label') }, details: pfRes };
fs.writeFileSync(ROOT + '/model/eval_pipeline.json', JSON.stringify(out, null, 1));
console.log(JSON.stringify({ heldout_teacher: out.heldout.vs_teacher_label, heldout_audited: out.heldout.vs_live_audited_label, pageflow_live: out.pageflow_live.vs_curated_label }, null, 1));
await browser.close();
