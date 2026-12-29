#!/usr/bin/env node
/**
 * WPS native email/password login helper (Playwright-core + system Chrome/Edge).
 *
 * Usage:
 *   WPS_EMAIL='...' WPS_PASSWORD='...' node wps-email-login.mjs --cookie-out cookies.txt
 * Options:
 *   --cookie-out <path>   write raw Cookie header value (all .wps.cn cookies) atomically
 *   --headed              run visible Chrome/Edge (fallback if headless is challenged)
 *   --keep-browser        leave browser open (headless=false / debugging); normally closes
 *   --timeout-ms <ms>     overall wait for captcha/login (default 45000)
 *   --json                accepted; stdout is always one stable JSON summary line
 * Env:
 *   WPS_EMAIL, WPS_PASSWORD   required
 *   WPS_BROWSER_PATH          optional Chrome/Edge executable
 *   WPS_DRAG_DX               override computed drag dx in CSS px (debug only)
 *   WPS_USE_ML=0              disable SlotNet ML gap localizer (legacy CV only)
 *   WPS_SLOTNET_MODEL         override path to slotnet.onnx
 *
 * Gap localizer: SlotNet ML (ONNX Runtime; see slotnet.mjs + model/slotnet.onnx)
 * scores silhouette-matched candidates and is the primary path. Legacy pure-JS
 * shape/correlation CV remains as automatic fallback (also when onnxruntime-node
 * or the model file is unavailable, or WPS_USE_ML=0 / --no-ml).
 * Images are decoded by the browser canvas and analysed with Node typed arrays.
 * Prints one JSON object: {result,email,userid,loginmode,cookie_bytes,solver}
 * (Never prints password or cookie values; --cookie-out is the only cookie sink.)
 */
import { chromium } from 'playwright-core';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { predictSlotNet, refineBySilhouette } from './slotnet.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
const flag = (n) => argv.includes(n);
const opt = (n, d = null) => { const i = argv.indexOf(n); return i >= 0 && i + 1 < argv.length ? argv[i + 1] : d; };
const email = process.env.WPS_EMAIL, password = process.env.WPS_PASSWORD;
if (!email || !password) { console.error('WPS_EMAIL and WPS_PASSWORD env vars are required'); process.exit(2); }
const cookieOut = opt('--cookie-out');
const headed = flag('--headed') || process.env.WPS_HEADLESS === '0';
const keepBrowser = flag('--keep-browser');
const timeoutMs = Number(opt('--timeout-ms', '45000'));
const useML = !flag('--no-ml') && process.env.WPS_USE_ML !== '0';
let lastSolver = null;

function browserPath() {
  if (process.env.WPS_BROWSER_PATH && fs.existsSync(process.env.WPS_BROWSER_PATH)) return process.env.WPS_BROWSER_PATH;
  const cands = [
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
  ];
  return cands.find(p => fs.existsSync(p));
}

// ---------------------------------------------------------------------------
// Pure-JS CV (port of geetest_offset.py). Pixels arrive from page canvas; no
// Python / Pillow / numpy / native image dependency at runtime.
// ---------------------------------------------------------------------------
function grayFromRGBA(data) {
  const n = data.length >> 2, g = new Float64Array(n);
  for (let i = 0, j = 0; i < n; i++, j += 4) g[i] = (data[j] + data[j + 1] + data[j + 2]) / 3;
  return g;
}

function shapeCandidates(bgGray, W, H, sliceAlpha, SW, SH, ypos) {
  // slice silhouette (alpha >= 200) and its bbox
  let smArea = 0, sminX = SW, sminY = SH, smaxX = 0, smaxY = 0;
  const sxs = [], sys = [];
  for (let y = 0; y < SH; y++) for (let x = 0; x < SW; x++) {
    if (sliceAlpha[y * SW + x] >= 200) { sxs.push(x); sys.push(y); smArea++; if (x < sminX) sminX = x; if (x > smaxX) smaxX = x; if (y < sminY) sminY = y; if (y > smaxY) smaxY = y; }
  }
  const masks = [];
  for (const thr of [140, 150, 160, 170]) {
    const m = new Uint8Array(W * H), seen = new Uint8Array(W * H);
    for (let i = 0; i < W * H; i++) if (bgGray[i] < thr) m[i] = 1;
    for (let start = 0; start < W * H; start++) {
      if (!m[start] || seen[start]) continue;
      const stack = [start], pts = []; seen[start] = 1;
      while (stack.length) {
        const p = stack.pop(); pts.push(p);
        const y = Math.floor(p / W), x = p - y * W;
        if (y > 0 && m[p - W] && !seen[p - W]) { seen[p - W] = 1; stack.push(p - W); }
        if (y < H - 1 && m[p + W] && !seen[p + W]) { seen[p + W] = 1; stack.push(p + W); }
        if (x > 0 && m[p - 1] && !seen[p - 1]) { seen[p - 1] = 1; stack.push(p - 1); }
        if (x < W - 1 && m[p + 1] && !seen[p + 1]) { seen[p + 1] = 1; stack.push(p + 1); }
      }
      if (pts.length <= 800) continue;
      let hminX = W, hminY = H, hmaxX = 0, hmaxY = 0;
      for (const p of pts) { const y = Math.floor(p / W), x = p - y * W; if (x < hminX) hminX = x; if (x > hmaxX) hmaxX = x; if (y < hminY) hminY = y; if (y > hmaxY) hmaxY = y; }
      // A gap only matters in the slice's vertical band (the slice is moved horizontally only).
      if (Math.abs((hminY - sminY) - ypos) > 14) continue;
      const hm = new Uint8Array(W * H);
      for (const p of pts) hm[p] = 1;
      masks.push({ thr, hm, area: pts.length });
    }
  }
  const all = [];
  for (const { thr, hm, area } of masks) {
    for (let dy = ypos - 12; dy <= ypos + 12; dy++) {
      if (dy < 0 || dy + smaxY >= H) continue;
      for (let dx = 0; dx < W - smaxX; dx++) {
        let inter = 0;
        for (let j = 0; j < sxs.length; j++) {
          if (hm[(sys[j] + dy) * W + (sxs[j] + dx)]) inter++;
        }
        if (!inter) continue;
        const iou = inter / (smArea + area - inter);
        all.push({ iou: Math.round(iou * 1000) / 1000, dx, dy, threshold: thr });
      }
    }
  }
  all.sort((a, b) => b.iou - a.iou);
  const out = [];
  for (const r of all) {
    if (out.every(o => Math.abs(r.dx - o.dx) > 2 || Math.abs(r.dy - o.dy) > 2)) out.push(r);
    if (out.length >= 5) break;
  }
  return out;
}

function correlationCandidates(bgGray, W, H, sliceGray, sliceAlpha, SW, SH) {
  // alpha >= 250, then 3 iterations of 4-neighbour erosion (same as PIL/numpy solver)
  let m = new Uint8Array(SW * SH);
  for (let i = 0; i < SW * SH; i++) if (sliceAlpha[i] >= 250) m[i] = 1;
  for (let it = 0; it < 3; it++) {
    const o = new Uint8Array(SW * SH);
    for (let y = 1; y < SH - 1; y++) for (let x = 1; x < SW - 1; x++) {
      const i = y * SW + x;
      if (m[i] && m[i - SW] && m[i + SW] && m[i - 1] && m[i + 1]) o[i] = 1;
    }
    m = o;
  }
  const iy = [], ix = [], vals = [];
  let mean = 0;
  for (let y = 0; y < SH; y++) for (let x = 0; x < SW; x++) {
    if (m[y * SW + x]) { iy.push(y); ix.push(x); const v = sliceGray[y * SW + x]; vals.push(v); mean += v; }
  }
  const n = vals.length; if (!n) return [];
  mean /= n; let varSum = 0;
  for (let j = 0; j < n; j++) varSum += (vals[j] - mean) ** 2;
  const std = Math.sqrt(varSum / n);
  const sv = new Float64Array(n); let svSum = 0;
  for (let j = 0; j < n; j++) { sv[j] = (vals[j] - mean) / std; svSum += sv[j]; }
  let ymax = 0, xmax = 0;
  for (let j = 0; j < n; j++) { if (iy[j] > ymax) ymax = iy[j]; if (ix[j] > xmax) xmax = ix[j]; }
  const maxDy = Math.min(170, H - ymax), maxDx = Math.min(240, W - xmax);
  const res = [];
  for (let dy = 0; dy < maxDy; dy++) {
    for (let dx = 0; dx < maxDx; dx++) {
      let sum = 0, sumSq = 0, dot = 0;
      for (let j = 0; j < n; j++) {
        const v = bgGray[(iy[j] + dy) * W + (ix[j] + dx)];
        sum += v; sumSq += v * v; dot += v * sv[j];
      }
      const bmean = sum / n, bstd = Math.sqrt(Math.max(0, sumSq / n - bmean * bmean));
      if (bstd < 1) continue;
      const corr = (dot - sum * svSum / n) / (n * bstd);
      res.push([corr, dx, dy]);
    }
  }
  res.sort((a, b) => b[0] - a[0]);
  const out = [];
  for (const [corr, dx, dy] of res) {
    if (out.every(o => Math.abs(dx - o.dx) > 3 || Math.abs(dy - o.dy) > 3)) out.push({ corr: Math.round(corr * 1000) / 1000, dx, dy });
    if (out.length >= 5) break;
  }
  return out;
}

async function decodeImagesViaCanvas(page, bgBuf, sliceBuf) {
  // Decode PNGs in the browser's own canvas from data: URLs (no CORS taint).
  const res = await page.evaluate(async ({ b64bg, b64slice }) => {
    const load = (b64) => new Promise((resolve, reject) => {
      const img = new Image();
      img.onload = () => {
        const c = document.createElement('canvas'); c.width = img.naturalWidth; c.height = img.naturalHeight;
        const g = c.getContext('2d', { willReadFrequently: true }); g.drawImage(img, 0, 0);
        resolve({ w: img.naturalWidth, h: img.naturalHeight, data: Array.from(g.getImageData(0, 0, c.width, c.height).data) });
      };
      img.onerror = () => reject(new Error('canvas image decode failed'));
      img.src = 'data:image/png;base64,' + b64;
    });
    return { bg: await load(b64bg), slice: await load(b64slice) };
  }, { b64bg: bgBuf.toString('base64'), b64slice: sliceBuf.toString('base64') });
  return res;
}

const captureRoot = process.env.WPS_LOGIN_CAPTURE_DIR ? path.resolve(process.env.WPS_LOGIN_CAPTURE_DIR) : null;

function createCaptureDir(prefix) {
  if (!captureRoot) return null;
  try {
    const dir = path.join(captureRoot, `${prefix}-${Date.now()}`);
    fs.mkdirSync(dir, { recursive: true });
    return dir;
  } catch {
    return null;
  }
}

function writeCaptureFile(dir, name, data) {
  if (!dir) return;
  try {
    fs.writeFileSync(path.join(dir, name), data);
  } catch {}
}

async function computeOffset(page, bgUrl, sliceUrl, ypos, bgDisplayWidth) {
  const capDir = createCaptureDir('run');
  const [rb, rs] = await Promise.all([fetch(bgUrl), fetch(sliceUrl)]);
  if (!rb.ok || !rs.ok) throw new Error(`image fetch failed bg=${rb.status} slice=${rs.status}`);
  const bgBuf = Buffer.from(await rb.arrayBuffer()), sliceBuf = Buffer.from(await rs.arrayBuffer());
  writeCaptureFile(capDir, 'geetest_bg.png', bgBuf);
  writeCaptureFile(capDir, 'geetest_slice.png', sliceBuf);
  const imgs = await decodeImagesViaCanvas(page, bgBuf, sliceBuf);
  const W = imgs.bg.w, H = imgs.bg.h, SW = imgs.slice.w, SH = imgs.slice.h;
  const bgGray = grayFromRGBA(imgs.bg.data), sliceGray = grayFromRGBA(imgs.slice.data);
  const sliceAlpha = new Uint8Array(SW * SH);
  for (let i = 0; i < SW * SH; i++) sliceAlpha[i] = imgs.slice.data[i * 4 + 3];
  const shapes = shapeCandidates(bgGray, W, H, sliceAlpha, SW, SH, ypos);
  const corrs = correlationCandidates(bgGray, W, H, sliceGray, sliceAlpha, SW, SH);
  let chosen = null, source = null;
  // Primary: SlotNet ML (matched-filter candidates + CNN verifier via ONNX Runtime).
  let ml = null;
  if (useML) {
    try {
      ml = await predictSlotNet(imgs, ypos);
      chosen = ml.dx; source = 'ml';
      // (a) Content-correlation override ONLY when SlotNet is not confident
      // (per-patch sigmoid prob < 0.5). Live evidence: a confident ML 185
      // (p=1.0) was moved 1 px to 184 by a 0.956 content-correlation peak and
      // failed; a low-confidence ML 121 (p=0.001) needed the content peak
      // (e571: content 122 / silhouette 123, live drag at 121 failed).
      if (ml.prob < 0.5) {
        const rc = corrs.find(c => c.corr >= 0.86 && Math.abs(c.dx - ml.dx) <= 4 && Math.abs(c.dy - ml.dy) <= 4);
        if (rc) { chosen = rc.dx; source = 'ml+corr_refine'; ml.content_refine = { from_dx: ml.dx, dx: rc.dx, dy: rc.dy, corr: rc.corr }; }
      }
      // (b) Second-pass silhouette alignment ("SilhouetteSnap"): the live check
      // wants the exact integer gap boundary (a 1 px miss fails). SlotNet picks
      // the gap; this snaps dx/dy to the local alpha-vs-darkness IoU peak within
      // ±3 px, only when the fit is reasonable (IoU>=0.50) and strictly better
      // (gain>=0.002). Otherwise the chosen dx is kept unchanged.
      try {
        const snap = refineBySilhouette(imgs, chosen, ml.dy, { radX: 3, radY: 3, minIou: 0.5, minGain: 0.002 });
        ml.snap = snap;
        if (snap.changed) { chosen = snap.dx; source = source === 'ml' ? 'ml+silhouette' : source + '+silhouette'; }
      } catch (e) { ml.snap_error = e.message; }
      ml.final_dx = chosen;
      writeCaptureFile(capDir, 'ml.json', JSON.stringify(ml, null, 2));
      console.error(JSON.stringify({ ml: { dx_natural: ml.dx, final_dx: chosen, prob: ml.prob, soft: ml.soft, ms: ml.ms, snap: ml.snap, candidates: ml.candidates } }));
    } catch (e) {
      console.error(JSON.stringify({ ml_error: e.message, fallback: 'legacy_cv' }));
      ml = null;
    }
  }
  // Fallback: legacy heuristic shape IoU -> content correlation.
  if (chosen == null && shapes.length && shapes[0].iou >= 0.90 && Math.abs(shapes[0].dy - ypos) <= 5) { chosen = shapes[0].dx; source = 'shape'; }
  else if (chosen == null && corrs.length && corrs[0].corr >= 0.85) { chosen = corrs[0].dx; source = 'correlation'; }
  const j = { shape: shapes, correlation: corrs, recommended_source: source, recommended_dx_natural: chosen, recommended_drag_dx_css: chosen == null ? null : Math.round(chosen * bgDisplayWidth / 300 * 10) / 10 };
  if (ml) j.ml = { dx_natural: ml.dx, final_dx: ml.final_dx, prob: ml.prob, soft: ml.soft, ms: ml.ms, snap: ml.snap, candidates: ml.candidates };
  if (chosen == null) j.warning = 'no confident match; inspect images/candidates manually';
  writeCaptureFile(capDir, 'offset.json', JSON.stringify(j, null, 2));
  console.error(JSON.stringify({ cv: { recommended_source: j.recommended_source, recommended_dx_natural: j.recommended_dx_natural, recommended_drag_dx_css: j.recommended_drag_dx_css, shape_top: j.shape?.[0], correlation_top: j.correlation?.[0], capture_dir: capDir } }));
  lastSolver = source;
  if (j.recommended_drag_dx_css == null) throw new Error(capDir ? 'CV could not confidently locate the gap; inspect ' + capDir : 'CV could not confidently locate the gap');
  return Number(j.recommended_drag_dx_css);
}

async function dragSlider(page, btn, targetMove) {
  const bb = await btn.boundingBox();
  if (!bb) throw new Error('slider handle bounding box unavailable');
  const sx = bb.x + bb.width * 0.36, sy = bb.y + bb.height / 2;
  await page.mouse.move(sx, sy); await page.waitForTimeout(120);
  await page.mouse.down(); await page.waitForTimeout(100);
  const steps = 34;
  for (let i = 1; i <= steps; i++) {
    const t = i / steps;
    const ease = t < 0.55 ? 0.5 * Math.pow(t / 0.55, 1.5) : 0.5 + 0.5 * (1 - Math.pow(1 - (t - 0.55) / 0.45, 2));
    const x = sx + targetMove * ease + (i < steps ? Math.sin(i * 1.9) * 0.65 : 0);
    const y = sy + Math.sin(i * 0.55) * 1.4;
    await page.mouse.move(x, y, { steps: 2 }); await page.waitForTimeout(17 + (i % 5) * 4);
  }
  await page.mouse.move(sx + targetMove, sy, { steps: 3 });
  await page.waitForTimeout(220);
  await page.mouse.up();
}

async function isLoggedIn(ctx) {
  try { const r = await ctx.request.get('https://account.wps.cn/api/v3/islogin', { timeout: 15000 }); let j; try { j = await r.json(); } catch { return null; } return j?.result === 'ok' ? j : null; } catch { return null; }
}

let activeBrowser = null;
async function runOnce(headlessMode) {
  const exe = browserPath();
  if (!exe) throw new Error('Chrome/Edge not found; set WPS_BROWSER_PATH');
  const browser = await chromium.launch({
    executablePath: exe, headless: headlessMode,
    args: ['--no-first-run', '--no-default-browser-check', '--window-size=1366,900', '--disable-blink-features=AutomationControlled'],
  });
  activeBrowser = browser;
  try {
    const ctx = await browser.newContext({ viewport: { width: 1366, height: 900 }, locale: 'zh-CN' });
    const page = await ctx.newPage();
    await page.goto('https://account.wps.cn/v1/accountlogin?keeponline=true&loginpageiframe=true', { waitUntil: 'domcontentloaded', timeout: 30000 });
    await page.locator('#email').waitFor({ state: 'visible', timeout: 10000 });
    await page.locator('#email').click(); await page.locator('#email').fill('');
    await page.locator('#email').pressSequentially(email, { delay: 30 });
    await page.locator('#password').click(); await page.locator('#password').fill('');
    await page.locator('#password').pressSequentially(password, { delay: 40 });
    await page.waitForTimeout(250);
    await page.locator('#login').click();
    const deadline = Date.now() + timeoutMs;
    let solved = false;
    while (Date.now() < deadline) {
      await page.waitForTimeout(600);
      const btn = page.locator('.geetest_btn').first();
      if (await btn.count() && await btn.isVisible().catch(() => false)) {
        const st = await page.evaluate(() => {
          const q = s => document.querySelector(s);
          const bg = q('.geetest_bg'), sb = q('.geetest_slice_bg'), btn = q('.geetest_btn'), sl = q('.geetest_slice:not(.geetest_slice_bg):not(.geetest_slice_animate)');
          const r = e => { if (!e) return null; const x = e.getBoundingClientRect(); return { x: x.x, y: x.y, width: x.width, height: x.height }; };
          const url = e => e ? (getComputedStyle(e).backgroundImage.match(/url\("?([^"\)]+)"?\)/) || [])[1] : null;
          return { bgUrl: url(bg), sliceUrl: url(sb), bgBox: r(bg), sliceBox: r(sl), btnBox: r(btn), text: document.body.innerText.slice(-300) };
        });
        if (!st.bgUrl || !st.sliceUrl || !st.bgBox || !st.sliceBox) throw new Error('Geetest DOM present but bg/slice not resolvable');
        // DOM boxes are CSS px while the captcha images are 300x200 natural px
        // (widget may be CSS-scaled, e.g. 286.7px wide → 0.9557). Convert ypos to
        // natural px so the ML candidate band and template search are aligned.
        const yposCss = st.sliceBox.y - st.bgBox.y;
        const ypos = Math.round(yposCss * 300 / st.bgBox.width);
        console.error(JSON.stringify({ captcha: { bgBox: st.bgBox, sliceBox: st.sliceBox, yposCss: Math.round(yposCss * 100) / 100, yposNatural: ypos } }));
        let dx = process.env.WPS_DRAG_DX ? Number(process.env.WPS_DRAG_DX) : null;
        if (dx == null || !Number.isFinite(dx)) dx = await computeOffset(page, st.bgUrl, st.sliceUrl, ypos, st.bgBox.width);
        await dragSlider(page, btn, dx);
        solved = true;
        console.error(JSON.stringify({ dragged_css_dx: dx }));
        break;
      }
      const logged = await isLoggedIn(ctx);
      if (logged) return { ctx, browser, logged, captchaSolved: false };
      const txt = await page.locator('body').innerText().catch(() => '');
      if (/密码错误|账号格式|锁定|冻结|频繁|账号不存在|密码不正确/.test(txt)) throw new Error('WPS login error: ' + txt.slice(0, 200));
      if (!page.url().includes('/v1/accountlogin')) { /* page changing; verify below */ }
    }
    if (!solved) {
      const logged = await isLoggedIn(ctx);
      if (logged) return { ctx, browser, logged, captchaSolved: false };
      throw new Error('No Geetest slider appeared and session is not logged in (page=' + page.url() + ')');
    }
    // Wait for redirect chain: verifycallbackapp -> chooseaccount/loginCallbackApp -> usercenter.
    let logged = null, lastTxt = '';
    const after = Date.now() + 15000;
    while (Date.now() < after) {
      await page.waitForTimeout(700);
      logged = await isLoggedIn(ctx);
      if (logged && /usercenter/.test(page.url())) break;
      lastTxt = await page.locator('body').innerText().catch(() => '');
      if (Date.now() > after - 26000) console.error(JSON.stringify({ progress: { url: page.url().slice(0, 160), text: lastTxt.replace(/\s+/g, ' ').slice(-220) } }));
    }
    if (!logged) {
      let ss = null;
      if (captureRoot) {
        try {
          fs.mkdirSync(captureRoot, { recursive: true });
          ss = path.join(captureRoot, `timeout-${Date.now()}.png`);
          await page.screenshot({ path: ss }).catch(() => { ss = null; });
        } catch {
          ss = null;
        }
      }
      throw new Error('Captcha drag completed but WPS login did not finish (url=' + page.url() + (ss ? '; screenshot=' + ss : '') + '; text=' + lastTxt.replace(/\s+/g, ' ').slice(-240) + ')');
    }
    return { ctx, browser, logged, captchaSolved: true, pageUrl: page.url() };
  } catch (e) {
    // Caller closes activeBrowser before retry / exit.
    throw e;
  }
}

const sleep = ms => new Promise(r => setTimeout(r, ms));
let result = null, lastErr = null;
try {
  result = await runOnce(!headed);
  if (result.captchaSolved === false) console.error('[helper] no captcha appeared; session was already logged in');
} catch (e) {
  lastErr = e;
  console.error('[helper] attempt failed:', e.message);
  if (activeBrowser) { await activeBrowser.close().catch(() => {}); activeBrowser = null; }
  if (!headed) {
    console.error('[helper] retrying with non-headless browser fallback...');
    await sleep(1500);
    try { result = await runOnce(false); } catch (e2) { lastErr = e2; console.error('[helper] headed retry failed:', e2.message); if (activeBrowser) { await activeBrowser.close().catch(() => {}); activeBrowser = null; } }
  }
}
if (!result) { console.error('[helper] login failed: ' + (lastErr?.message || 'unknown')); process.exit(1); }
try {
  const ctx = result.ctx;
  const wps = (await ctx.cookies()).filter(c => c.domain === 'wps.cn' || c.domain.endsWith('.wps.cn'));
  // Refresh islogin to make sure jar is valid at extraction time.
  const r = await ctx.request.get('https://account.wps.cn/api/v3/islogin', { timeout: 15000 });
  const ij = await r.json().catch(() => ({}));
  if (ij.result !== 'ok') throw new Error('islogin not ok at extraction: ' + JSON.stringify(ij).slice(0, 200));
  const raw = wps.map(c => `${c.name}=${c.value}`).join('; ');
  if (cookieOut) {
    const abs = path.resolve(cookieOut); fs.mkdirSync(path.dirname(abs), { recursive: true });
    const tmp = abs + '.tmp-' + process.pid; fs.writeFileSync(tmp, raw, 'utf8'); fs.renameSync(tmp, abs);
  }
  console.log(JSON.stringify({ result: ij.result, email: email, userid: ij.userid, loginmode: ij.loginmode, cookie_bytes: Buffer.byteLength(raw), solver: lastSolver || 'cloudflare-none' }));
} catch (e) {
  console.error('[helper] cookie extraction/verification failed:', e.message);
  process.exit(1);
} finally {
  if (!keepBrowser) { try { await result.browser.close(); } catch {} }
}
