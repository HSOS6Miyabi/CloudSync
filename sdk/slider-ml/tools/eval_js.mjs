// Offline check: JS preprocessing + ONNX inference on held-out split (PNG decoded in Chrome canvas).
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
const ROOT='sdk/slider-ml';
const { chromium } = await import(pathToFileURL(path.resolve('tools/wps-email-login/node_modules/playwright-core/index.mjs')).href);
const { predictSlotNet, prepareCandidates } = await import(pathToFileURL(path.resolve('tools/wps-email-login/slotnet.mjs')).href);
const rows=JSON.parse(fs.readFileSync(ROOT+'/data/dataset.json','utf8')).rows.filter(r=>r['split']==='test');
const exe=['C:/Program Files/Google/Chrome/Application/chrome.exe','C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe'].find(p=>fs.existsSync(p));
const browser=await chromium.launch({executablePath:exe,headless:true,args:['--no-first-run']});
const page=await browser.newPage();
async function decode(bgBuf,slBuf){
  return await page.evaluate(async ({b,s})=>{ const ld=(x)=>new Promise((res,rej)=>{const i=new Image();i.onload=()=>{const c=document.createElement('canvas');c.width=i.naturalWidth;c.height=i.naturalHeight;const g=c.getContext('2d');g.drawImage(i,0,0);res({w:c.width,h:c.height,data:Array.from(g.getImageData(0,0,c.width,c.height).data)})};i.onerror=rej;i.src='data:image/png;base64,'+x}); return {bg:await ld(b),slice:await ld(s)}}, {b:bgBuf.toString('base64'),s:slBuf.toString('base64')});
}
let ok=0,ok1=0,errs=[],lat=[],probOk=[]; let baseOk=0;
for (const r of rows){
  const imgs=await decode(fs.readFileSync(ROOT+'/data/geetest_v4/'+r.bg_path),fs.readFileSync(ROOT+'/data/geetest_v4/'+r.slice_path));
  const t0=performance.now(); const out=await predictSlotNet(imgs,r.ypos); lat.push(performance.now()-t0);
  const err=Math.abs(out.dx-r.label.dx); errs.push(err); if(err<=3) ok++; if(err<=1) ok1++;
  if(r.baseline.dx!==null && Math.abs(r.baseline.dx-r.label.dx)<=3) baseOk++;
  // teacher candidate agreement JS vs Python
  const tdx=r.teacher.candidates[0].dx;
  probOk.push({id:r.id,label:r.label.dx,ml:out.dx,err,t1:out.candidates[0].dx,t1score:out.candidates[0].score,prob:out.prob,conf:r.label_confidence});
  console.log(r.id,'label',r.label.dx,'ml',out.dx,'err',err,'prob',out.prob,'src',out.source,'ms',out.ms,'top1js',out.candidates[0].dx,'top1py',tdx);
}
lat.sort((a,b)=>a-b);
const res={n:rows.length,ml_within_1px:ok1,ml_within_3px:ok,ml_acc_3px:+(ok/rows.length).toFixed(4),baseline_within_3px:baseOk,baseline_acc_3px:+(baseOk/rows.length).toFixed(4),mae_dx_px:+(errs.reduce((a,b)=>a+b,0)/errs.length).toFixed(2),latency_ms:{mean:+(lat.reduce((a,b)=>a+b,0)/lat.length).toFixed(1),median:+lat[Math.floor(lat.length/2)].toFixed(1),max:+lat[lat.length-1].toFixed(1)},details:probOk};
fs.writeFileSync(ROOT+'/model/eval_js.json',JSON.stringify(res,null,1));
console.log(JSON.stringify({...res,details:undefined},null,1));
await browser.close();
