// Collect GeeTest v4 slide challenges exactly as served to the WPS email-login page.
// Unlike collect_geetest_load.mjs (direct /load endpoint), this drives the real login
// page with Playwright, stops at the captcha, and saves bg/slice + DOM geometry WITHOUT
// dragging (so no validation attempt is consumed). No credentials/cookies are written.
//
// Usage: WPS_EMAIL=... WPS_PASSWORD=... node sdk/slider-ml/tools/collect_pageflow.mjs <outdir> <n> [headless=1]
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';

const OUT = process.argv[2];
const N = Number(process.argv[3] || 8);
const HEADLESS = (process.argv[4] || '1') !== '0';
const email = process.env.WPS_EMAIL, password = process.env.WPS_PASSWORD;
if (!email || !password || !OUT) { console.error('usage: WPS_EMAIL/WPS_PASSWORD + <outdir> <n>'); process.exit(2); }
const { chromium } = await import(pathToFileURL(path.resolve('tools/wps-email-login/node_modules/playwright-core/index.mjs')).href);
const exe = ['C:/Program Files/Google/Chrome/Application/chrome.exe', 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe'].find(p => fs.existsSync(p));
fs.mkdirSync(OUT, { recursive: true });
const manifest = path.join(OUT, 'manifest.jsonl');
const sleep = ms => new Promise(r => setTimeout(r, ms));
const sha = b => crypto.createHash('sha256').update(b).digest('hex');
let ok = 0, fail = 0;

async function one(i) {
  const browser = await chromium.launch({ executablePath: exe, headless: HEADLESS, args: ['--no-first-run', '--no-default-browser-check', '--window-size=1366,900', '--disable-blink-features=AutomationControlled'] });
  try {
    const ctx = await browser.newContext({ viewport: { width: 1366, height: 900 }, locale: 'zh-CN' });
    const page = await ctx.newPage();
    await page.goto('https://account.wps.cn/v1/accountlogin?keeponline=true&loginpageiframe=true', { waitUntil: 'domcontentloaded', timeout: 30000 });
    await page.locator('#email').waitFor({ state: 'visible', timeout: 10000 });
    await page.locator('#email').click(); await page.locator('#email').fill('');
    await page.locator('#email').pressSequentially(email, { delay: 25 });
    await page.locator('#password').click(); await page.locator('#password').fill('');
    await page.locator('#password').pressSequentially(password, { delay: 35 });
    await page.waitForTimeout(200);
    await page.locator('#login').click();
    const deadline = Date.now() + 25000;
    let st = null;
    while (Date.now() < deadline) {
      await page.waitForTimeout(500);
      const btn = page.locator('.geetest_btn').first();
      if (await btn.count() && await btn.isVisible().catch(() => false)) {
        st = await page.evaluate(() => {
          const q = s => document.querySelector(s);
          const bg = q('.geetest_bg'), sb = q('.geetest_slice_bg'), btn = q('.geetest_btn'), sl = q('.geetest_slice:not(.geetest_slice_bg):not(.geetest_slice_animate)');
          const r = e => { if (!e) return null; const x = e.getBoundingClientRect(); return { x: x.x, y: x.y, width: x.width, height: x.height }; };
          const url = e => e ? (getComputedStyle(e).backgroundImage.match(/url\("?([^"\)]+)"?\)/) || [])[1] : null;
          const parent = btn ? btn.parentElement : null;
          return {
            bgUrl: url(bg), sliceUrl: url(sb), bgBox: r(bg), sliceBox: r(sl), btnBox: r(btn),
            bgStyle: bg ? { backgroundSize: getComputedStyle(bg).backgroundSize, transform: getComputedStyle(bg).transform, w: bg.naturalWidth, h: bg.naturalHeight } : null,
            parentClass: parent ? parent.className : null,
            htmlClasses: Array.from(document.querySelectorAll('[class*="geetest"]')).slice(0, 25).map(e => e.className).filter(c => typeof c === 'string'),
            text: (document.body.innerText || '').slice(-240),
          };
        });
        break;
      }
      const txt = await page.locator('body').innerText().catch(() => '');
      if (/密码错误|账号格式|锁定|冻结|频繁|账号不存在|密码不正确/.test(txt)) throw new Error('login error text: ' + txt.slice(0, 160));
      const logged = await ctx.request.get('https://account.wps.cn/api/v3/islogin', { timeout: 10000 }).then(r => r.json()).catch(() => null);
      if (logged && logged.result === 'ok') throw new Error('login already succeeded without captcha');
    }
    if (!st || !st.bgUrl || !st.sliceUrl || !st.bgBox || !st.sliceBox) throw new Error('no captcha/DOM: ' + JSON.stringify(st));
    const ts = Date.now();
    const [rb, rs] = await Promise.all([fetch(st.bgUrl), fetch(st.sliceUrl)]);
    if (!rb.ok || !rs.ok) throw new Error(`image fetch failed ${rb.status}/${rs.status}`);
    const bg = Buffer.from(await rb.arrayBuffer()), sl = Buffer.from(await rs.arrayBuffer());
    const id = `${String(i).padStart(3, '0')}-${ts}`;
    fs.writeFileSync(path.join(OUT, id + '_bg.png'), bg);
    fs.writeFileSync(path.join(OUT, id + '_slice.png'), sl);
    // Screenshot of the captcha widget (CSS pixels) for distribution/overlay diagnostics.
    try {
      const x = Math.max(0, Math.floor(st.bgBox.x - 10)), y = Math.max(0, Math.floor(st.bgBox.y - 10));
      await page.screenshot({ path: path.join(OUT, id + '_widget.png'), clip: { x, y, width: Math.min(1366 - x, Math.ceil(st.bgBox.width + 20)), height: Math.min(900 - y, Math.ceil(st.sliceBox.y + st.sliceBox.height + 70 - y)) } });
    } catch {}
    const yposCss = st.sliceBox.y - st.bgBox.y;
    const yposNatural = Math.round(yposCss * 300 / st.bgBox.width);
    const rec = { id, ts: new Date(ts).toISOString(), label: null, yposCss: +yposCss.toFixed(2), yposNatural, bgBox: st.bgBox, sliceBox: st.sliceBox, bgUrl: st.bgUrl, sliceUrl: st.sliceUrl, bgStyle: st.bgStyle, parentClass: st.parentClass, htmlClasses: st.htmlClasses, bg_path: id + '_bg.png', slice_path: id + '_slice.png', bg_sha256: sha(bg), slice_sha256: sha(sl), bg_bytes: bg.length, slice_bytes: sl.length, source: 'wps_login_page_oracle' };
    fs.appendFileSync(manifest, JSON.stringify(rec) + '\n');
    console.log(JSON.stringify({ id, yposCss: rec.yposCss, yposNatural, w: st.bgBox.width, h: st.bgBox.height, bg_bytes: bg.length, slice_bytes: sl.length }));
    return rec;
  } finally { await browser.close().catch(() => {}); }
}

for (let i = 0; i < N; i++) {
  try { await one(i); ok++; } catch (e) { fail++; console.error(`sample ${i} failed: ${e.message}`); }
  await sleep(700 + Math.random() * 500);
}
console.log(JSON.stringify({ ok, fail, out: OUT }));
