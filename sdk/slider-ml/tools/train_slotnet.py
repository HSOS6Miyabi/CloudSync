"""Train SlotNet: compact CNN verifier that re-scores GeeTest v4 gap candidates.
Candidates come from the silhouette matched filter (darkness map x slice alpha);
the CNN sees [bg patch | slice | darkness] and predicts whether the candidate is
the true slot. Evaluated on a held-out split; exported to ONNX."""
import json, os, math, time, random
import numpy as np
from PIL import Image, ImageFilter
import torch, torch.nn as nn
ROOT='sdk/slider-ml'; D=ROOT+'/data/geetest_v4'
rows=json.load(open(ROOT+'/data/dataset.json'))['rows']
torch.set_num_threads(8); torch.manual_seed(20261222); np.random.seed(20261222); random.seed(20261222)
def blur(a,r): return np.array(Image.fromarray(np.clip(a,0,255).astype(np.uint8)).filter(ImageFilter.GaussianBlur(r))).astype(float)
def down64(x):  # x: (80,80[,C]) -> (64,64[,C]) area average
    if x.ndim==2: return x.reshape(16,4,16,4).mean(axis=(1,3))
    return x.reshape(16,4,16,4,x.shape[2]).mean(axis=(1,3))
cache={}
for r in rows:
    bg=np.array(Image.open(D+'/'+r['bg_path']).convert('RGB')).astype(np.float32)
    sl=np.array(Image.open(D+'/'+r['slice_path']).convert('RGBA')).astype(np.float32)
    g=bg.mean(2); Dm=np.clip(blur(g,12)-g,0,None)
    cache[r['id']]=(bg,sl,Dm)
def patch(rid,dx,dy):
    bg,sl,Dm=cache[rid]; H,W=g_.shape if False else (200,300)
    dx=int(np.clip(dx,0,W-80)); dy=int(np.clip(dy,0,H-80))
    b=bg[dy:dy+80,dx:dx+80,:]/255.0; s=sl[:,:,:3]/255.0; a=sl[:,:,3:4]/255.0; d=Dm[dy:dy+80,dx:dx+80,None]/64.0
    x=np.concatenate([b, b.mean(2)[...,None], s, a, np.clip(d,0,1)],axis=2)  # 9 ch
    return x.astype(np.float32).transpose(2,0,1)
def build_split(split):
    X=[]; y=[]; meta=[]
    for r in rows:
        if r['split']!=split: continue
        lx,ly=r['label']['dx'],r['label']['dy']; yp=r['ypos']; rid=r['id']
        cands=[]
        if split=='train':
            for u in (-1,0,1):
                for v in (-1,0,1):
                    cands.append((1.0,lx+u,ly+v))
            for c in r['teacher']['candidates']:
                if abs(c['dx']-lx)>4 or abs(c['dy']-ly)>3: cands.append((0.0,c['dx'],c['dy']))
            for _ in range(6):
                ddx=random.randint(0,220); ddy=random.randint(max(0,yp-2),min(120,yp+2))
                if abs(ddx-lx)>8: cands.append((0.0,ddx,ddy))
            for off in (-9,-6,5,7,10):
                cands.append((0.0,lx+off,ly))
        else:
            for c in r['teacher']['candidates']: cands.append((None,c['dx'],c['dy']))
        for lab,dx,dy in cands:
            X.append(patch(rid,dx,dy)); y.append(lab); meta.append((rid,dx,dy,lab,lx,ly))
    return np.stack(X), np.array(y,dtype=np.float32), meta
Xtr,ytr,mtr=build_split('train'); Xte,yte,mte=build_split('test')
print('train patches',Xtr.shape,'pos',int(ytr.sum()),'neg',int((1-ytr).sum()),'| test candidates',Xte.shape)
class SlotNet(nn.Module):
    def __init__(self):
        super().__init__()
        self.features=nn.Sequential(
            nn.Conv2d(9,24,3,2,1), nn.ReLU(inplace=True),
            nn.Conv2d(24,48,3,2,1), nn.ReLU(inplace=True),
            nn.Conv2d(48,64,3,2,1), nn.ReLU(inplace=True),
            nn.Conv2d(64,96,3,2,1), nn.ReLU(inplace=True),
        )
        self.head=nn.Sequential(nn.Flatten(), nn.Linear(96*5*5,96), nn.ReLU(inplace=True), nn.Dropout(0.1), nn.Linear(96,1))
    def forward(self,x): return self.head(self.features(x)).squeeze(1)
model=SlotNet(); print('params',sum(p.numel() for p in model.parameters()))
opt=torch.optim.AdamW(model.parameters(),lr=1.5e-3,weight_decay=1e-4)
sched=torch.optim.lr_scheduler.CosineAnnealingLR(opt,T_max=28)
lossfn=nn.BCEWithLogitsLoss(pos_weight=torch.tensor([2.0]))
Xtr_t=torch.from_numpy(Xtr); ytr_t=torch.from_numpy(ytr); Xte_t=torch.from_numpy(Xte)
bs=32; n=len(Xtr); hist=[]; t0=time.time()
for ep in range(28):
    model.train(); idx=torch.randperm(n); tot=0.0
    for i in range(0,n,bs):
        j=idx[i:i+bs]; xb=Xtr_t[j].clone(); yb=ytr_t[j]
        # cheap augmentation: channel gain jitter on bg rgb channels only
        if ep<24 and random.random()<0.7:
            gain=0.88+0.24*torch.rand(len(j),1,1,1); xb[:,:4]*=gain
        opt.zero_grad(); loss=lossfn(model(xb),yb); loss.backward(); opt.step(); tot+=float(loss)*len(j)
    sched.step()
    if ep%4==3 or ep==27:
        model.eval()
        with torch.no_grad(): pr=torch.sigmoid(model(Xte_t)).numpy()
        hist.append({'epoch':ep+1,'loss':round(tot/n,4),'elapsed_s':round(time.time()-t0,1)})
        print(hist[-1],flush=True)
# eval on held-out: rerank teacher candidates per sample
model.eval()
with torch.no_grad(): prob=torch.sigmoid(model(Xte_t)).numpy()
by={}
for p,(rid,dx,dy,lab,lx,ly) in zip(prob,mte): by.setdefault(rid,[]).append((float(p),dx,dy,lx,ly))
def score(rs,tol):
    ok=0; errs=[]
    for rid,c in by.items():
        best=max(c); dxp=best[1]; lx=best[3]; errs.append(abs(dxp-lx))
        if abs(dxp-lx)<=tol: ok+=1
    return ok,len(by),errs
out={}
for tol in (1,3,5):
    o,nn_,e=score(by,tol); out[f'within_{tol}px']=round(o/nn_,4)
    print(f'ML test within +-{tol}px: {o}/{nn_} = {o/nn_:.1%}')
out['mae_dx_px']=round(float(np.mean(score(by,3)[2])),2); out['n_test']=len(by); out['n_train']=len(set(r['id'] for r in rows if r['split']=='train'))
# teacher top1 (label definition) and baseline on same test split
te=[r for r in rows if r['split']=='test']
out['teacher_top1_within_3px']=sum(1 for r in te if abs(r['teacher']['candidates'][0]['dx']-r['label']['dx'])<=3)/len(te)
out['baseline_within_3px']=sum(1 for r in te if r['baseline']['dx'] is not None and abs(r['baseline']['dx']-r['label']['dx'])<=3)/len(te)
out['baseline_within_5px']=sum(1 for r in te if r['baseline']['dx'] is not None and abs(r['baseline']['dx']-r['label']['dx'])<=5)/len(te)
out['model']={'file':'slotnet.onnx','input':'[N,9,80,80] float32: bg RGB, bg gray, slice RGB, slice alpha, darkness map','params':sum(p.numel() for p in model.parameters()),'epochs':28,'train_patches':int(len(Xtr)),'test_candidates':int(len(Xte))}
out['history']=hist
os.makedirs(ROOT+'/model',exist_ok=True)
torch.save(model.state_dict(),ROOT+'/model/slotnet.pt')
model.eval(); dummy=torch.randn(6,9,80,80)
torch.onnx.export(model,dummy,ROOT+'/model/slotnet.onnx',input_names=['patches'],output_names=['logits'],opset_version=17,dynamic_axes={'patches':{0:'batch'},'logits':{0:'batch'}},do_constant_folding=True)
import onnx, onnxruntime as ort
onnx.checker.check_model(onnx.load(ROOT+'/model/slotnet.onnx'))
sess=ort.InferenceSession(ROOT+'/model/slotnet.onnx',providers=['CPUExecutionProvider'])
op=sess.run(None,{'patches':Xte[:6].astype(np.float32)})[0]
with torch.no_grad(): tp=model(torch.from_numpy(Xte[:6])).numpy()
print('onnx vs torch max diff',float(np.abs(op-tp).max()))
out['onnx_sha256']=__import__('hashlib').sha256(open(ROOT+'/model/slotnet.onnx','rb').read()).hexdigest()
out['onnx_bytes']=os.path.getsize(ROOT+'/model/slotnet.onnx')
json.dump(out,open(ROOT+'/model/metrics.json','w'),indent=1)
print(json.dumps({k:v for k,v in out.items() if k!='history'},indent=1))


