"""Build GeeTest v4 slider dataset: dedupe raw captures, derive high-confidence
slot labels with a silhouette matched filter, compute original-helper baseline."""
from PIL import Image, ImageFilter
import numpy as np, json, os, glob, hashlib, collections, random, sys
ROOT='sdk/slider-ml'
RAW=[f'{ROOT}/data/raw/geetest_v4', f'{ROOT}/data/raw/geetest_v4_b']
OUT=f'{ROOT}/data/geetest_v4'
def blur(a,r): return np.array(Image.fromarray(np.clip(a,0,255).astype(np.uint8)).filter(ImageFilter.GaussianBlur(r))).astype(float)
def xcorr_valid(A,T):
    HA,WA=A.shape; HT,WT=T.shape; H=HA+HT-1; W=WA+WT-1
    return np.fft.irfft2(np.fft.rfft2(A,(H,W))*np.fft.rfft2(T[::-1,::-1],(H,W)),(H,W))[HT-1:HA,WT-1:WA]
def win_sum(M,SH,SW):
    c=np.zeros((M.shape[0]+1,M.shape[1]+1),np.float64); c[1:,1:]=M.cumsum(0).cumsum(1)
    return c[SH:,SW:]-c[:-SH,SW:]-c[SH:,:-SW]+c[:-SH,:-SW]
def distinct_peaks(score, n=5, rad=8):
    s=score.copy(); out=[]
    for _ in range(n):
        k=np.unravel_index(np.argmax(s),s.shape); y,x=int(k[0]),int(k[1])
        if s[y,x] < -1e8: break
        out.append((float(s[y,x]),x,y))
        s[max(0,y-rad):y+rad+1,max(0,x-rad):x+rad+1]=-1e9
    return out
records=[]; seen=set()
for rd in RAW:
    mp=rd+'/manifest.jsonl'
    if not os.path.exists(mp): continue
    for line in open(mp,encoding='utf8'):
        m=json.loads(line)
        if m['bg_sha256'] in seen: continue
        bgp=f"{rd}/{m['id']}_bg.png"; slp=f"{rd}/{m['id']}_slice.png"
        if not os.path.exists(bgp) or not os.path.exists(slp): continue
        bg=Image.open(bgp); sl=Image.open(slp)
        if bg.size!=(300,200) or sl.size!=(80,80): continue
        seen.add(m['bg_sha256']); m['_bg']=bgp; m['_slice']=slp; m['_rd']=rd; records.append(m)
print('unique samples',len(records))
rng=random.Random(20261222)
rows=[]
for i,m in enumerate(records):
    bg=np.array(Image.open(m['_bg']).convert('RGB')).astype(float); g=bg.mean(2)
    sla=np.array(Image.open(m['_slice']).convert('RGBA')).astype(float); a=sla[:,:,3]
    amask=a>=200; ys,xs=np.where(amask); ypos=int(m['ypos']); H,W=g.shape
    aa=amask.astype(np.float32); A=float(aa.sum())
    Dm=np.clip(blur(g,12)-g,0,None)
    m2=amask.astype(np.float32)
    for _ in range(2):
        mm=m2.copy(); mm[1:-1,1:-1]=m2[1:-1,1:-1]*m2[:-2,1:-1]*m2[2:,1:-1]*m2[1:-1,:-2]*m2[1:-1,2:]; m2=mm
    dil=amask.copy()
    for _ in range(4):
        dd=dil.copy(); dd[1:-1,1:-1]=dil[1:-1,1:-1]|dil[:-2,1:-1]|dil[2:,1:-1]|dil[1:-1,:-2]|dil[1:-1,2:]; dil=dd
    ring=(dil&~amask).astype(np.float32); T=m2/m2.sum()-ring/ring.sum()
    ts=xcorr_valid(Dm,T)   # (121,221)
    # teacher search: dy in ypos+-3
    y0=max(0,ypos-3); y1=min(H-80,ypos+3)
    band=ts[y0:y1+1,:]
    pk=distinct_peaks(band,n=6,rad=8)
    top=pk[0]; tp_score, tdx, tdy=top[0],top[1],y0+top[2]
    second=pk[1][0] if len(pk)>1 else 0.0
    margin=(tp_score-second)/max(1.0,abs(tp_score))
    # binary-IoU silhouette match (ensemble diagnostic) at teacher location & global max
    biou_at=0.0; biou_best=(-1,0,0)
    for t in (10,14,18,22,26,30,36):
        dm=(Dm>t).astype(np.float32); inter=xcorr_valid(dm,aa); ws=win_sum(dm,80,80); iou=inter/(A+ws-inter)
        biou_at=max(biou_at,float(iou[tdy,tdx]))
        sub=iou[max(0,ypos-4):min(H-80,ypos+4)+1,:]; k=np.unravel_index(np.argmax(sub),sub.shape)
        if sub[k]>biou_best[0]: biou_best=(float(sub[k]),int(k[1]),max(0,ypos-4)+int(k[0]))
    # content correlation at teacher location
    sg=sla[:,:,:3].mean(2)[amask]; bv=g[tdy:tdy+80,tdx:tdx+80][amask]
    corr=float(np.corrcoef(bv,sg)[0,1]) if bv.std()>1 and sg.std()>1 else 0.0
    # ---- original helper baseline (shape thresholds then content correlation) ----
    shape_best=(-1,0,0)
    for thr in (140,150,160,170):
        mk=g<thr; inter=xcorr_valid(mk.astype(np.float32),aa); ws=win_sum(mk.astype(np.float32),80,80)
        iou=inter/(A+ws-inter)
        yy0=max(0,ypos-12); yy1=min(H-80,ypos+12); sub=iou[yy0:yy1+1,:]
        k=np.unravel_index(np.argmax(sub),sub.shape); v=float(sub[k]); dy=yy0+int(k[0]); dx=int(k[1])
        if v>shape_best[0]: shape_best=(v,dx,dy)
    bdx=None; bsrc=None; bconf=None
    if shape_best[0]>=0.90 and abs(shape_best[2]-ypos)<=5:
        bdx=shape_best[1]; bsrc='shape'; bconf=shape_best[0]
    else:
        m250=a>=250; er=m250.copy()
        for _ in range(3):
            o=np.zeros_like(er); o[1:-1,1:-1]=er[1:-1,1:-1]&er[:-2,1:-1]&er[2:,1:-1]&er[1:-1,:-2]&er[1:-1,2:]; er=o
        ey,ex=np.where(er); n=len(ey)
        if n>10:
            vals=sla[:,:,:3].mean(2)[er]; mean=vals.mean(); std=vals.std()
            sv=(vals-mean)/std
            svmap=np.zeros((80,80),np.float32); svmap[er]=sv
            g2=g*g
            sum_g=xcorr_valid(g,er.astype(np.float32)); sum_g2=xcorr_valid(g2,er.astype(np.float32)); dot=xcorr_valid(g,svmap)
            bstd=np.sqrt(np.maximum(0,sum_g2/n-(sum_g/n)**2)); cmap=np.where(bstd>1,(dot-sum_g*sv.sum()/n)/(n*np.maximum(bstd,1e-6)),-1)
            ymax=int(ey.max()); xmax=int(ex.max()); mdy=min(170,H-80); mdx=min(240,W-80)
            csub=cmap[:mdy+1,:mdx+1]; k=np.unravel_index(np.argmax(csub),csub.shape); cv=float(csub[k]); cdx=int(k[1]); cdy=int(k[0])
            if cv>=0.85: bdx=cdx; bsrc='correlation'; bconf=cv
    row={'id':m['bg_sha256'][:12],'source_id':(m['_rd'].split('_')[-1]+'-'+m['id']),'bg_sha256':m['bg_sha256'],'slice_sha256':m['slice_sha256'],'bg_path':m['_bg'],'slice_path':m['_slice'],'ypos':ypos,
         'label':{'dx':int(tdx),'dy':int(tdy),'bbox_xyxy':[int(tdx+int(xs.min())),int(tdy+int(ys.min())),int(tdx+int(xs.max())),int(tdy+int(ys.max()))],'slot_frame_xywh':[int(tdx),int(tdy),80,80]},
         'teacher':{'score':round(tp_score,2),'second_score':round(second,2),'margin':round(margin,3),'candidates':[{'score':round(float(s),2),'dx':int(x),'dy':int(y0+yy)} for s,x,yy in pk],
                    'binary_iou_at_label':round(biou_at,3),'binary_iou_best':{'iou':round(biou_best[0],3),'dx':biou_best[1],'dy':biou_best[2]},'content_corr_at_label':round(corr,3)},
         'baseline':{'dx':bdx,'source':bsrc,'conf':None if bconf is None else round(float(bconf),3)},
         'alpha_bbox':[int(xs.min()),int(ys.min()),int(xs.max()),int(ys.max())]}
    # confidence
    agree=abs(biou_best[1]-tdx)<=3 and abs(biou_best[2]-tdy)<=4
    row['label_confidence']='high' if (margin>=0.20 and (biou_at>=0.6 or agree) and tp_score>=14) else ('medium' if margin>=0.08 and tp_score>=10 else 'low')
    rows.append(row)
# deterministic split by hash (unique samples only)
for r in rows:
    h=int(hashlib.sha256((r['bg_sha256']+'slider-ml-v1').encode()).hexdigest()[:8],16)
    r['split']='test' if h%5==0 else 'train'
os.makedirs(OUT,exist_ok=True)
for r in rows:
    for k in ('bg','slice'):
        p=r[k+'_path']; nid=r['bg_sha256'][:10]; base='bg' if k=='bg' else 'slice'
        dst=f'{OUT}/{base}/{nid}.png' if False else None
    os.makedirs(f'{OUT}/bg',exist_ok=True); os.makedirs(f'{OUT}/slice',exist_ok=True)
    import shutil; nid=r['bg_sha256'][:12]
    shutil.copyfile(r['bg_path'],f'{OUT}/bg/{nid}.png'); shutil.copyfile(r['slice_path'],f'{OUT}/slice/{nid}.png')
    r['bg_path']=f'bg/{nid}.png'; r['slice_path']=f'slice/{nid}.png'
# stats
cnt=collections.Counter(r['label_confidence'] for r in rows); print('confidence',cnt)
print('split',collections.Counter(r['split'] for r in rows))
def acc(rs,fn,tol=3):
    ok=[r for r in rs if r['baseline']['dx'] is not None and abs(r['baseline']['dx']-r['label']['dx'])<=tol]
    return len(ok),len(rs)
for sp in ('train','test','all'):
    rs=rows if sp=='all' else [r for r in rows if r['split']==sp]
    o,n=acc(rs,None); print(f'baseline {sp}: {o}/{n} within 3px = {o/max(1,n):.1%}')
allb=collections.Counter(r['baseline']['source'] for r in rows); print('baseline sources',allb)
json.dump({'schema':'geetest-v4-slider-dataset-v1','created':'2026-12-22','n':len(rows),'capture':'gcaptcha4.geetest.com/load captcha_id=703298677ada65c569195d173645cde7 (WPS account login)','label_method':'silhouette matched-filter (darkness map x slice alpha template), dy constrained to ypos+-3; confidence from margin & independent binary-IoU agreement','rows':rows},open(f'{ROOT}/data/dataset.json','w'),indent=1)
print('wrote dataset',len(rows))


