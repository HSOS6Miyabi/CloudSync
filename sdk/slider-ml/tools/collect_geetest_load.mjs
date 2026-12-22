// Collect fresh GeeTest v4 slide challenges for WPS captcha_id directly from the
// public GeeTest load endpoint (the same request gt4.js makes on account.wps.cn).
// Saves bg/slice PNGs + challenge metadata (ypos, lot_number, payload length) per sample.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
const OUT = process.argv[2];
const N = Number(process.argv[3] || 120);
const CONC = Number(process.argv[4] || 3);
const CAPTCHA_ID = '703298677ada65c569195d173645cde7';
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36';
fs.mkdirSync(OUT, { recursive: true });
const manifestPath = path.join(OUT, 'manifest.jsonl');
const sleep = ms => new Promise(r => setTimeout(r, ms));
let done = 0, fail = 0;
async function one(i) {
  const cb = 'geetest_' + (Date.now() + i);
  const challenge = crypto.randomUUID();
  const url = `https://gcaptcha4.geetest.com/load?callback=${cb}&captcha_id=${CAPTCHA_ID}&challenge=${challenge}&client_type=web&lang=zho`;
  const r = await fetch(url, { headers: { Referer: 'https://account.wps.cn/', 'User-Agent': UA, Accept: '*/*' }, signal: AbortSignal.timeout(20000) });
  const txt = await r.text();
  const m = txt.match(/^[^(]*\((.*)\)\s*;?\s*$/s);
  if (!m) throw new Error('bad jsonp: ' + txt.slice(0, 120));
  const j = JSON.parse(m[1]);
  if (j.status !== 'success' || !j.data?.bg || !j.data?.slice) throw new Error('load failed: ' + txt.slice(0, 160));
  const d = j.data;
  const bu = 'https://static.geetest.com/' + d.bg, su = 'https://static.geetest.com/' + d.slice;
  const [rb, rs] = await Promise.all([fetch(bu, { signal: AbortSignal.timeout(20000) }), fetch(su, { signal: AbortSignal.timeout(20000) })]);
  if (!rb.ok || !rs.ok) throw new Error(`img fetch ${rb.status}/${rs.status}`);
  const bg = Buffer.from(await rb.arrayBuffer()), sl = Buffer.from(await rs.arrayBuffer());
  const id = String(i).padStart(4, '0');
  fs.writeFileSync(path.join(OUT, `${id}_bg.png`), bg);
  fs.writeFileSync(path.join(OUT, `${id}_slice.png`), sl);
  return { id, ts: new Date().toISOString(), ypos: d.ypos, lot_number: d.lot_number, captcha_type: d.captcha_type, challenge, bg_path: d.bg, slice_path: d.slice, bg_sha256: crypto.createHash('sha256').update(bg).digest('hex'), slice_sha256: crypto.createHash('sha256').update(sl).digest('hex'), bg_bytes: bg.length, slice_bytes: sl.length, payload_len: d.payload?.length, source: 'geetest_load_direct' };
}
let next = 0; const results = [];
async function worker() {
  while (next < N) {
    const i = next++;
    try { const rec = await one(i); results.push(rec); done++; if (done % 20 === 0) console.log(`collected ${done}/${N} fail=${fail}`); }
    catch (e) { fail++; console.error(`sample ${i} failed: ${e.message}`); }
    await sleep(60 + Math.random() * 140);
  }
}
await Promise.all(Array.from({ length: CONC }, () => worker()));
results.sort((a, b) => a.id.localeCompare(b.id));
fs.writeFileSync(manifestPath, results.map(r => JSON.stringify(r)).join('\n') + '\n');
console.log(JSON.stringify({ ok: results.length, fail, out: OUT }));
