use crate::{cloud::Provider,index::*,model::*,server::{Missing,Upload},observer::{Observer,Scan},transfer};
use anyhow::{ensure,Context,Result};
use reqwest::blocking::{Client as Http,Response};
use serde::de::DeserializeOwned;
use std::{collections::{BTreeSet,HashMap},fs::{self,File,OpenOptions},io::{BufRead,BufReader},path::{Path,PathBuf},sync::mpsc,time::Duration};

pub struct Client{pub w:Workspace,pub db:Index,http:Http,endpoint:String,token:String,id:String,cloud:Option<Provider>,parallelism:usize,idle:Option<(String,u64,u64,u64)>}
impl Client{
    pub fn open(root:&Path,state:&Path,endpoint:String,token:String,cloud:bool)->Result<Self>{
        ensure!(token.len()>=16,"token must contain at least 16 characters");
        let u=reqwest::Url::parse(&endpoint)?;
        ensure!(matches!(u.scheme(),"http"|"https")&&u.host().is_some()&&u.username().is_empty()&&u.password().is_none()&&u.query().is_none()&&u.fragment().is_none(),"invalid endpoint");
        let endpoint=endpoint.trim_end_matches('/').to_string();
        let w=Workspace::open(root,state)?;let mut db=Index::open(&w.state.join("index.db"),&w.root)?;
        let old:Option<String>=db.db.query_row("SELECT value FROM meta WHERE key='endpoint'",[],|r|r.get(0)).optional_value()?;
        if let Some(v)=old{ensure!(v==endpoint,"state belongs to another server");}else{db.db.execute("INSERT INTO meta VALUES ('endpoint',?1)",[&endpoint])?;}
        let id=db.epoch()?;
        let provider=if cloud{Some(Provider::start(&w.root,endpoint.clone(),token.clone())?)}else{None};
        db.recover(&w)?;
        let http=Http::builder().pool_max_idle_per_host(32).connect_timeout(Duration::from_secs(10)).timeout(Duration::from_secs(120)).redirect(reqwest::redirect::Policy::none()).build()?;
        Ok(Self{w,db,http,endpoint,token,id,cloud:provider,parallelism:transfer::DEFAULT_PARALLELISM,idle:None})
    }
    pub fn set_parallelism(&mut self,n:usize)->Result<()>{ensure!((1..=transfer::MAX_PARALLELISM).contains(&n),"parallelism must be 1 to 32");self.parallelism=n;Ok(())}
    fn req(&self,method:reqwest::Method,route:&str)->reqwest::blocking::RequestBuilder{self.http.request(method,format!("{}{route}",self.endpoint)).bearer_auth(&self.token)}
    fn get<T:DeserializeOwned>(&self,route:&str,q:&[(&str,String)])->Result<T>{Ok(self.req(reqwest::Method::GET,route).query(q).send()?.error_for_status()?.json()?)}
    fn post<T:DeserializeOwned>(&self,route:&str,b:&impl serde::Serialize)->Result<T>{Ok(self.req(reqwest::Method::POST,route).json(b).send()?.error_for_status()?.json()?)}
    fn snapshot_pages(&self,epoch:&str,seq:u64)->Result<Snapshot>{
        let mut entries=Entries::new();let mut after=String::new();
        loop{
            let response=self.req(reqwest::Method::GET,"/v1/snapshot/page").query(&[("epoch",epoch.into()),("seq",seq.to_string()),("after",after.clone()),("limit","1024".into())]).send()?;
            if after.is_empty()&&response.status()==reqwest::StatusCode::NOT_FOUND{return self.get("/v1/snapshot",&[]);}
            let page:SnapshotPage=response.error_for_status()?.json()?;
            ensure!(page.epoch==epoch&&page.seq==seq&&page.entries.len()<=1024,"invalid snapshot page");
            for(p,e)in page.entries{
                ensure!(p>after&&valid_path(&p)&&e.valid()&&e.exists(),"invalid snapshot entry");
                ensure!(entries.insert(p,e).is_none(),"duplicate snapshot entry");
            }
            match page.next{
                None=>break,
                Some(next)=>{ensure!(next>after&&entries.last_key_value().is_some_and(|(p,_)|p==&next),"invalid snapshot continuation");after=next;}
            }
        }
        Ok(Snapshot{epoch:epoch.into(),seq,entries})
    }
    pub fn fetch(&self,s:&mut ClientState)->Result<()>{
        loop{
            let p:Page=self.get("/v1/changes",&[("epoch",s.epoch.clone()),("after",s.seq.to_string())])?;
            ensure!(s.epoch.is_empty()||p.epoch==s.epoch&&p.seq>=s.seq,"remote history changed; keep local files and recover from backup");
            if p.reset{
                let (epoch,seq,remote)=if s.epoch.is_empty(){
                    let v=self.snapshot_pages(&p.epoch,p.seq)?;
                    ensure!(v.epoch==p.epoch&&v.seq>=p.seq,"invalid snapshot identity");
                    (v.epoch,v.seq,v.entries)
                }else{
                    let r:Ranges=self.get("/v1/ranges",&[])?;ensure!(r.epoch==s.epoch&&r.seq>=s.seq,"history changed");
                    let own=summaries(&s.remote);
                    let diff:BTreeSet<u8>=own.keys().chain(r.groups.keys()).copied().filter(|k|own.get(k)!=r.groups.get(k)).collect();
                    let sketch=if s.remote.len()>=1024&&!diff.is_empty(){
                        match self.sketch_recover(&s.remote,&r){
                            Ok(next)=>Some(next),
                            Err(e)=>{eprintln!("Sketch recovery will use partition summaries: {e:#}");None}
                        }
                    }else{None};
                    if let Some(next)=sketch{(r.epoch,r.seq,next)}
                    else if diff.len()>128{
                        let v=self.snapshot_pages(&r.epoch,r.seq)?;
                        ensure!(v.epoch==s.epoch&&v.seq>=s.seq,"history changed");
                        (v.epoch,v.seq,v.entries)
                    }else{
                        let mut remote=Entries::new();
                        for (path,e) in &s.remote{if !diff.contains(&prefix(path)){remote.insert(path.clone(),e.clone());}}
                        for k in diff{
                            let part:Entries=self.get("/v1/bucket",&[("epoch",r.epoch.clone()),("seq",r.seq.to_string()),("bucket",k.to_string())])?;
                            for(p,e)in part{ensure!(prefix(&p)==k,"invalid range");remote.insert(p,e);}
                        }
                        ensure!(summaries(&remote)==r.groups,"range verification failed");
                        (r.epoch,r.seq,remote)
                    }
                };
                ensure!(remote.iter().all(|(p,e)|valid_path(p)&&e.valid()&&e.exists()),"invalid remote index");
                self.db.save_remote(&s.remote,&remote,&epoch,seq)?;
                s.epoch=epoch;s.seq=seq;s.remote=remote;return Ok(());
            }
            ensure!(p.epoch==s.epoch,"history changed");
            let mut seq=s.seq;
            for ch in &p.changes{
                ensure!(ch.seq==seq.checked_add(1).context("journal sequence overflow")?&&ch.seq<=p.seq&&valid_path(&ch.path)&&ch.entry.valid(),"invalid change");
                seq=ch.seq;
            }
            ensure!(seq>s.seq||seq==p.seq,"journal page did not advance");
            if !p.changes.is_empty(){
                self.db.apply_remote_page(&p.epoch,s.seq,&p.changes)?;
                for ch in p.changes{if ch.entry.exists(){s.remote.insert(ch.path,ch.entry);}else{s.remote.remove(&ch.path);}}
                s.seq=seq;
            }
            if seq==p.seq{return Ok(());}
        }
    }
    fn stream_snapshot(&self,epoch:&str,seq:u64,visit:&mut dyn FnMut(String,Entry)->Result<()>)->Result<()>{
        let mut after=String::new();
        loop{
            let response=self.req(reqwest::Method::GET,"/v1/snapshot/page").query(&[("epoch",epoch.into()),("seq",seq.to_string()),("after",after.clone()),("limit","1024".into())]).send()?;
            if after.is_empty()&&response.status()==reqwest::StatusCode::NOT_FOUND{
                let v:Snapshot=self.get("/v1/snapshot",&[])?;
                ensure!(v.epoch==epoch&&v.seq==seq,"snapshot changed");
                for(p,e)in v.entries{visit(p,e)?;}return Ok(());
            }
            let page:SnapshotPage=response.error_for_status()?.json()?;
            ensure!(page.epoch==epoch&&page.seq==seq&&page.entries.len()<=1024,"invalid snapshot page");
            let mut last=after.clone();
            for(p,e)in page.entries{
                ensure!(p>last&&valid_path(&p)&&e.valid()&&e.exists(),"invalid snapshot entry");
                last=p.clone();visit(p,e)?;
            }
            match page.next{
                None=>return Ok(()),
                Some(next)=>{ensure!(next==last&&next>after,"invalid snapshot continuation");after=next;}
            }
        }
    }
    fn fetch_index(&self)->Result<(String,u64)>{
        use crate::clientdb as d;
        let (mut epoch,mut seq)=d::cursor(&self.db)?;
        loop{
            let p:Page=self.get("/v1/changes",&[("epoch",epoch.clone()),("after",seq.to_string())])?;
            ensure!(epoch.is_empty()||p.epoch==epoch&&p.seq>=seq,"remote history changed; keep local files and recover from backup");
            if p.reset{
                if epoch.is_empty(){
                    d::replace_remote(&self.db,&p.epoch,p.seq,None,|visit|self.stream_snapshot(&p.epoch,p.seq,visit))?;
                    return Ok((p.epoch,p.seq));
                }
                let r:Ranges=self.get("/v1/ranges",&[])?;
                ensure!(r.epoch==epoch&&r.seq>=seq,"history changed");
                let own=d::remote_summaries(&self.db)?;
                let diff:BTreeSet<u8>=own.keys().chain(r.groups.keys()).copied().filter(|k|own.get(k)!=r.groups.get(k)).collect();
                if !diff.is_empty()&&d::count(&self.db,1)? >=1024{
                    match self.sketch_recover_index(&r){
                        Ok(())=>return Ok((r.epoch,r.seq)),
                        Err(e)=>eprintln!("Sketch recovery will use partition summaries: {e:#}"),
                    }
                }
                if diff.is_empty(){
                    d::apply_sketch(&self.db,&r.epoch,r.seq,&[],&Entries::new(),&r.groups)?;
                }else if diff.len()>128{
                    d::replace_remote(&self.db,&r.epoch,r.seq,Some(&r.groups),|visit|self.stream_snapshot(&r.epoch,r.seq,visit))?;
                }else{
                    d::replace_remote(&self.db,&r.epoch,r.seq,Some(&r.groups),|visit|{
                        d::for_remote(&self.db,|p,e|{if !diff.contains(&prefix(&p)){visit(p,e)?;}Ok(())})?;
                        for k in &diff{
                            let part:Entries=self.get("/v1/bucket",&[("epoch",r.epoch.clone()),("seq",r.seq.to_string()),("bucket",k.to_string())])?;
                            for(p,e)in part{ensure!(prefix(&p)==*k,"invalid range");visit(p,e)?;}
                        }
                        Ok(())
                    })?;
                }
                return Ok((r.epoch,r.seq));
            }
            ensure!(p.epoch==epoch,"history changed");
            let mut next=seq;
            for ch in &p.changes{
                ensure!(ch.seq==next.checked_add(1).context("journal sequence overflow")?&&ch.seq<=p.seq&&valid_path(&ch.path)&&ch.entry.valid(),"invalid change");
                next=ch.seq;
            }
            ensure!(next>seq||next==p.seq,"journal page did not advance");
            if !p.changes.is_empty(){self.db.apply_remote_page(&epoch,seq,&p.changes)?;}
            seq=next;epoch=p.epoch;
            if seq==p.seq{return Ok((epoch,seq));}
        }
    }
    fn sketch_recover_index(&self,summary:&Ranges)->Result<()>{
        use std::io::Read;
        use crate::sketch::{DiskRecovery,Lookup,CELL_BYTES,MAX_CELLS};
        let mut dec=DiskRecovery::new(&self.db)?;
        let mut start=0usize;let mut count=64usize;
        while start<MAX_CELLS{
            count=count.min(MAX_CELLS-start);
            let r=self.req(reqwest::Method::GET,"/v1/sketch").query(&[("epoch",summary.epoch.clone()),("seq",summary.seq.to_string()),("start",start.to_string()),("count",count.to_string())]).send()?.error_for_status()?;
            let mut bytes=Vec::with_capacity(count*CELL_BYTES);
            r.take((count*CELL_BYTES+1) as u64).read_to_end(&mut bytes)?;
            start+=count;
            if dec.add(&bytes,count)?{
                let (removed,ids)=dec.finish(&self.db)?;
                let received=if ids.is_empty(){Entries::new()}else{self.post("/v1/sketch/lookup",&Lookup{epoch:summary.epoch.clone(),seq:summary.seq,tokens:ids.clone()})?};
                crate::sketch::verify_lookup(&ids,&received)?;
                return crate::clientdb::apply_sketch(&self.db,&summary.epoch,summary.seq,&removed,&received,&summary.groups);
            }
            count*=2;
        }
        anyhow::bail!("snapshot difference exceeded sketch budget")
    }
    fn sketch_recover(&self,old:&Entries,summary:&Ranges)->Result<Entries>{
        use std::io::Read;
        use crate::sketch::{Recovery,Lookup,CELL_BYTES,MAX_CELLS};
        let mut dec=Recovery::new(old)?;
        let mut start=0usize;let mut count=64usize;
        while start<MAX_CELLS{
            count=count.min(MAX_CELLS-start);
            let r=self.req(reqwest::Method::GET,"/v1/sketch").query(&[("epoch",summary.epoch.clone()),("seq",summary.seq.to_string()),("start",start.to_string()),("count",count.to_string())]).send()?.error_for_status()?;
            let mut bytes=Vec::with_capacity(count*CELL_BYTES);
            r.take((count*CELL_BYTES+1) as u64).read_to_end(&mut bytes)?;
            start+=count;
            if dec.add(&bytes,count)?{
                let (next,ids)=dec.finish(old)?;
                let received=if ids.is_empty(){Entries::new()}else{self.post("/v1/sketch/lookup",&Lookup{epoch:summary.epoch.clone(),seq:summary.seq,tokens:ids.clone()})?};
                return crate::sketch::complete(next,&ids,received,summary);
            }
            count*=2;
        }
        anyhow::bail!("snapshot difference exceeded sketch budget")
    }
    pub fn manifest(&self,p:&str,e:&Entry)->Result<Manifest>{
        let m:Manifest=self.get("/v1/manifest",&[("path",p.into()),("hash",e.hash.clone())])?;
        ensure!(m.valid()&&m.entry().same(e),"invalid manifest");Ok(m)
    }
    fn push(&self,s:&ClientState,p:&str,source:&str,e:&Entry,r:&Entry)->Result<Entry>{
        let m=self.db.operation(&s.epoch,p,r.revision,e)?;
        if e.kind=="file"{
            let source=self.w.path(source)?;
            let mf=match crate::catalog::manifest_for(&self.db.db,&e.hash)?{Some(m)=>m,None=>manifest(File::open(&source)?)?};
            ensure!(mf.entry().same(e),"local file changed");
            crate::catalog::store(&self.db.db,std::slice::from_ref(&mf))?;
            let missing:Missing=self.post("/v1/upload",&Upload{mutation:m.clone(),manifest:mf.clone()})?;
            if let Some(v)=missing.committed{return Ok(v);}
            let http=&self.http;let url=format!("{}/v1/upload/chunk",self.endpoint);let token=&self.token;
            transfer::parallel(missing.missing.len(),self.parallelism,|n|{
                let i=missing.missing[n];
                let c=mf.chunks.get(i).context("invalid missing chunk")?;
                let b=read_chunk(&mut File::open(&source)?,c)?;
                let compressed=zstd::bulk::compress(&b,1)?;
                let req=http.put(&url).bearer_auth(token).query(&[("id",m.id.clone()),("index",i.to_string())]);
                let res=if compressed.len()+64<b.len(){req.header("x-cloudsync-encoding","zstd").body(compressed)}else{req.body(b)};
                res.send()?.error_for_status()?;Ok(())
            })?;
        }
        let out:Entry=self.post("/v1/commit",&m)?;ensure!(out.same(e),"commit mismatch");Ok(out)
    }
    fn download(&self,p:&str,e:&Entry,l:&Entry)->Result<String>{
        let mf=self.manifest(p,e)?;
        let stage=format!("download-{}",digest(format!("{p}\0{}",e.hash).as_bytes()));
        let mut out=OpenOptions::new().read(true).write(true).create(true).truncate(false).open(self.w.work.join(&stage))?;
        let mut reuse=HashMap::new();
        let mut local=if l.kind=="file"{
            let path=self.w.path(p)?;
            let m=match crate::catalog::manifest_for(&self.db.db,&l.hash)?{Some(m)=>m,None=>manifest(File::open(&path)?)?};
            if m.hash==l.hash{for c in m.chunks{reuse.insert(c.hash.clone(),c);}Some(File::open(path)?)}else{None}
        }else{None};
        let mut missing=Vec::new();
        for (i,c) in mf.chunks.iter().enumerate(){
            if read_chunk(&mut out,c).is_ok(){continue;}
            if let (Some(f),Some(src))=(&mut local,reuse.get(&c.hash)){if let Ok(b)=read_chunk(f,src){write_chunk(&mut out,c,&b)?;continue;}}
            let sources=crate::catalog::candidates(&self.db.db,c)?;
            if let Some(data)=crate::catalog::reuse(&self.w,c,sources){write_chunk(&mut out,c,&data)?;continue;}
            missing.push(i);
        }
        out.set_len(e.size)?;drop(local);drop(out);
        let stage_path=self.w.work.join(&stage);
        let http=&self.http;let url=format!("{}/v1/chunk",self.endpoint);let token=&self.token;
        transfer::parallel(missing.len(),self.parallelism,|n|{
            let c=&mf.chunks[missing[n]];
            let response=http.get(&url).bearer_auth(token).header("x-cloudsync-accept-encoding","zstd").query(&[("path",p.to_string()),("hash",e.hash.clone()),("offset",c.offset.to_string()),("len",c.len.to_string()),("chunk_hash",c.hash.clone())]).send()?.error_for_status()?;
            let b=bounded_chunk(response,c)?;
            write_chunk(&mut OpenOptions::new().write(true).open(&stage_path)?,c,&b)
        })?;
        OpenOptions::new().write(true).open(&stage_path)?.sync_all()?;
        verify_manifest(&self.w.work.join(&stage),&mf)?;crate::catalog::store(&self.db.db,std::slice::from_ref(&mf))?;sync_dir(&self.w.work)?;Ok(stage)
    }
    fn pull(&mut self,p:&str,e:&Entry,l:&Entry)->Result<()>{
        ensure!(self.w.inspect(p,None,true)?.same(l),"local file changed");
        if l.same(e){return Ok(());}
        if let Some(c)=&self.cloud{
            if l.kind=="file"&&e.kind=="dir"&&c.install(&self.w.root,p,l,&Entry::default())?{
                fs::create_dir(self.w.path(p)?)?;return Ok(());
            }
            if l.kind=="dir"&&e.kind=="file"{
                fs::remove_dir(self.w.path(p)?)?;
                ensure!(c.install(&self.w.root,p,&Entry::default(),e)?,"could not create placeholder");
                return Ok(());
            }
            if c.install(&self.w.root,p,l,e)?{return Ok(());}
        }
        let stage=if e.kind=="file"{self.download(p,e,l)?}else{String::new()};
        let op=Pending{apply:Apply{path:p.into(),old:l.clone(),new:e.clone(),stage:stage.clone(),backup:format!("retired-{}",new_id())},mutation:None};
        self.db.prepare(&op)?;self.w.apply(&op.apply)?;self.db.finish(&op,e.clone(),&self.w)?;
        if !stage.is_empty(){let _=fs::remove_file(self.w.work.join(stage));}
        if let Some(c)=&self.cloud{if e.kind=="file"{c.mark(&self.w.root,p,e)?;}}
        Ok(())
    }
    fn preserve_tree_indexed(&self,epoch:&str,root:&str)->Result<()>{
        use crate::clientdb as d;
        let mut h=blake3::Hasher::new();h.update(self.id.as_bytes());h.update(root.as_bytes());
        let mut after=String::new();let mut found=false;
        loop{
            let rows=d::changed_local(&self.db,root,&after)?;
            if rows.is_empty(){break;}
            for(p,e)in rows{
                found=true;h.update(&(p.len() as u64).to_le_bytes());h.update(p.as_bytes());h.update(e.kind.as_bytes());h.update(e.hash.as_bytes());after=p;
            }
        }
        if !found{return Ok(());}
        let cp=format!("CloudSync-conflict-{}-{}",&self.id[..8],&h.finalize().to_hex().as_str()[..20]);
        let state=ClientState{epoch:epoch.into(),..ClientState::default()};
        let ensure_dir=|name:&str|->Result<()>{
            ensure!(valid_path(name),"conflict directory exceeds supported path length");
            if d::remember_conflict_dir(&self.db,name)?{
                let e=d::entry(&self.db.db,1,name)?;
                ensure!(!e.exists()||e.kind=="dir","conflict destination occupied: {name}");
                if !e.exists(){self.push(&state,name,"",&Entry::directory(),&e)?;}
            }
            Ok(())
        };
        ensure_dir(&cp)?;
        after.clear();
        loop{
            let rows=d::changed_local(&self.db,root,&after)?;
            if rows.is_empty(){break;}
            for(p,e)in rows{
                let dest=format!("{cp}/{p}");ensure!(valid_path(&dest),"conflict destination exceeds supported path length");
                for(i,_)in dest.match_indices('/'){ensure_dir(&dest[..i])?;}
                if e.kind=="dir"{ensure_dir(&dest)?;}
                else{
                    let remote=d::entry(&self.db.db,1,&dest)?;
                    ensure!(!remote.exists()||remote.same(&e),"conflict destination occupied: {dest}");
                    if !remote.same(&e){self.push(&state,&dest,&p,&e,&remote)?;self.activity(&dest,"conflict",e.size);}
                }
                after=p;
            }
        }
        eprintln!("Preserved concurrent directory changes: {cp}");Ok(())
    }
    fn finish_reconcile(&self,s:&mut ClientState,p:&str,l:&Entry,b:&Entry,result:Entry,action:&str)->Result<()>{
        let actual=self.w.inspect(p,Some(&result),false)?;
        self.db.save_reconciled(p,&result,Some(&actual))?;
        if actual.exists(){s.observed.insert(p.into(),actual);}else{s.observed.remove(p);}
        if !action.is_empty()&&(result.kind=="file"||l.kind=="file"||b.kind=="file"){self.activity(p,action,result.size);}
        if result.exists(){s.base.insert(p.into(),result);}else{s.base.remove(p);}Ok(())
    }
    fn reconcile_forced(&mut self,s:&mut ClientState,p:&str,l:Entry,side:crate::reconcile::Side)->Result<()>{
        let b=s.base.get(p).cloned().unwrap_or_default();
        let r=s.remote.get(p).cloned().unwrap_or_default();
        use crate::reconcile::Side;
        let (result,action)=if l.same(&r){
            if let Some(c)=&self.cloud{if r.kind=="file"&&(!b.same(&r)||b.revision!=r.revision){c.mark(&self.w.root,p,&r)?;}}
            (r,"")
        }
        else if side==Side::Remote{
            self.pull(p,&r,&l)?;
            let action=if r.exists(){"downloaded"}else{"removed"};(r,action)
        }else{
            let e=self.push(s,p,p,&l,&r)?;
            if let Some(c)=&self.cloud{if e.kind=="file"{c.mark(&self.w.root,p,&e)?;}}
            let action=if l.exists(){"uploaded"}else{"removed"};(e,action)
        };
        self.finish_reconcile(s,p,&l,&b,result,action)
    }
    fn reconcile(&mut self,s:&mut ClientState,p:&str,l:Entry)->Result<()>{
        let b=s.base.get(p).cloned().unwrap_or_default();let r=s.remote.get(p).cloned().unwrap_or_default();
        let mut action="";
        let result=if l.same(&r){
            if let Some(c)=&self.cloud{if r.kind=="file"&&(!b.same(&r)||b.revision!=r.revision){c.mark(&self.w.root,p,&r)?;}}
            r
        }else if l.same(&b){action=if r.exists(){"downloaded"}else{"removed"};self.pull(p,&r,&l)?;r}
        else if r.same(&b){
            action=if l.exists(){"uploaded"}else{"removed"};
            let e=self.push(s,p,p,&l,&r)?;
            if let Some(c)=&self.cloud{if e.kind=="file"{c.mark(&self.w.root,p,&e)?;}}
            e
        }else{
            ensure!(l.kind!="dir"&&r.kind!="dir"&&b.kind!="dir","directory conflict");
            if l.kind=="file"{
                let (parent,name)=p.rsplit_once('/').map_or(("",p),|(a,b)|(a,b));
                let cp=format!("{}{}.conflict-{}-{}",if parent.is_empty(){String::new()}else{format!("{parent}/")},if name.len()<80{name.to_string()}else{digest(name.as_bytes())[..16].to_string()},&self.id[..8],&l.hash[..12]);
                let prior=crate::clientdb::entry(&self.db.db,1,&cp)?;
                ensure!(!prior.exists()||prior.same(&l),"conflict destination occupied");
                if !prior.same(&l){self.push(s,&cp,p,&l,&prior)?;}
                self.activity(&cp,"conflict",l.size);
                eprintln!("Preserved concurrent version: {cp}");
            }
            action=if r.exists(){"downloaded"}else{"removed"};self.pull(p,&r,&l)?;r
        };
        self.finish_reconcile(s,p,&l,&b,result,action)
    }
    fn activity(&self,p:&str,action:&str,size:u64){
        let a=Activity{path:p.into(),action:action.into(),size,time:unix_seconds()};
        if let Err(e)=self.db.record_activity(&a){eprintln!("Activity history: {e:#}");}
        if let Ok(line)=serde_json::to_string(&a){println!("ACTIVITY {line}");}
    }
    pub fn sync_once(&mut self,force:bool)->Result<()>{self.sync_scan(Scan::Full(force),None,false)}
    /// Process an explicit batch of filesystem notifications and remote changes.
    pub fn sync_paths(&mut self,paths:std::collections::BTreeMap<String,bool>)->Result<()>{
        self.sync_scan(if paths.is_empty(){Scan::Unchanged}else{Scan::Paths(paths)},None,true)
    }
    /// Refresh the persisted remote index without changing local files.
    pub fn fetch_persisted(&self)->Result<(String,u64)>{self.fetch_index()}
    fn reconcile_moves_indexed(&self,mut epoch:String,mut seq:u64)->Result<(String,u64)>{
        use crate::clientdb as d;
        use crate::moves::{MoveRequest,MoveReceipt};
        let mut pushed=false;
        let mut after=String::new();
        d::begin_moves(&self.db)?;
        loop{
            let rows=d::move_candidates(&self.db,true,&after)?;
            if rows.is_empty(){break;}
            for(from,to)in rows{
                after=from.clone();
                if d::move_handled(&self.db,&from)?{continue;}
                if !d::clean_move(&self.db,1,2,&from,&to)?{continue;}
                let basis=d::tree_digest(&self.db,1,&from,true)?;
                if d::tree_digest(&self.db,0,&from,true)?!=basis{continue;}
                if let Some((p,_))=to.rsplit_once('/'){if d::entry(&self.db.db,1,p)?.kind!="dir"{continue;}}
                if !d::verify_tree(&self.w,&self.db,&to)?{continue;}
                let id=digest(&serde_json::to_vec(&(&self.id,&epoch,&from,&to,&basis.1))?);
                let request=MoveRequest{id,epoch:epoch.clone(),source:from.clone(),destination:to,basis:basis.1};
                let response=self.req(reqwest::Method::POST,"/v1/move").json(&request).send()?;
                if matches!(response.status(),reqwest::StatusCode::NOT_FOUND|reqwest::StatusCode::NOT_IMPLEMENTED){return Ok((epoch,seq));}
                let _:MoveReceipt=response.error_for_status()?.json()?;
                pushed=true;d::mark_move_handled(&self.db,&from)?;
            }
        }
        if pushed{(epoch,seq)=self.fetch_index()?;}
        after.clear();d::begin_moves(&self.db)?;
        loop{
            let rows=d::move_candidates(&self.db,false,&after)?;
            if rows.is_empty(){break;}
            for(from,to)in rows{
                after=from.clone();
                if d::move_handled(&self.db,&from)?{continue;}
                if !d::clean_move(&self.db,2,1,&from,&to)?{continue;}
                if let Some((p,_))=to.rsplit_once('/'){if d::entry(&self.db.db,2,p)?.kind!="dir"{continue;}}
                if !d::verify_tree(&self.w,&self.db,&from)?{continue;}
                crate::moves::rename_no_replace(&self.w.path(&from)?,&self.w.path(&to)?)?;
                d::observe(&self.w,&self.db,Scan::Paths(std::collections::BTreeMap::from([(from.clone(),true),(to,true)])))?;
                d::mark_move_handled(&self.db,&from)?;
            }
        }
        Ok((epoch,seq))
    }
    fn sync_scan(&mut self,mode:Scan,observer:Option<&Observer>,resume:bool)->Result<()>{
        use crate::clientdb as d;
        if matches!(mode,Scan::Unchanged)&&resume&&self.db.pending()?.is_none()&&!d::has_pending(&self.db)?&&crate::journal::idle(&self.w,&self.db)?{
            if let Some((epoch,seq,count,bytes))=&self.idle{
                self.w.verify()?;
                let p:Page=self.get("/v1/changes",&[("epoch",epoch.clone()),("after",seq.to_string())])?;
                if !p.reset&&p.epoch==*epoch&&p.seq==*seq&&p.changes.is_empty(){
                    println!("SYNC SUMMARY {}",serde_json::json!({"files":count,"bytes":bytes}));return Ok(());
                }
            }
        }
        self.idle=None;
        let recovered=self.db.pending()?.is_some();
        self.db.recover(&self.w)?;
        let mode=if recovered{Scan::Full(true)}else{mode};
        let (mode,cursor)=crate::journal::plan_client(&self.w,&self.db,mode,resume&&!recovered)?;
        let scrub=matches!(mode,Scan::Full(true));
        if let Err(e)=d::observe(&self.w,&self.db,mode){
            if let Some(o)=observer{o.invalidate();}return Err(e);
        }
        crate::journal::save(&self.db,cursor.as_ref())?;
        if scrub{crate::catalog::prune(&self.db.db)?;crate::storage::cleanup_client(&self.w,&self.db,&crate::storage::Policy::default())?;}
        let (epoch,seq)=self.fetch_index()?;
        let (epoch,seq)=match self.reconcile_moves_indexed(epoch,seq){
            Ok(v)=>v,Err(e)=>{if let Some(o)=observer{o.invalidate();}return Err(e);}
        };
        d::prepare(&self.db)?;
        let mut after=String::new();
        while let Some(root)=d::next_preserve(&self.db,&after)?{
            self.preserve_tree_indexed(&epoch,&root)?;after=root;
        }
        d::adopt_matching(&self.db,self.cloud.is_some())?;
        let mut errors=Vec::new();let mut started=false;
        loop{
            let work=d::work(&self.db)?;
            if work.is_empty(){break;}
            for(p,side)in work{
                let (mut state,local)=d::path_state(&self.db,&epoch,seq,&p)?;
                if !started{println!("SYNC START");started=true;}
                let outcome=match side{
                    Some(side)=>self.reconcile_forced(&mut state,&p,local,side),
                    None=>self.reconcile(&mut state,&p,local),
                };
                if let Err(e)=outcome{
                    if let Some(o)=observer{o.invalidate();}errors.push(format!("{p}: {e}"));
                }
                d::done(&self.db,&p)?;
                if errors.len()>=32{break;}
            }
            if errors.len()>=32{break;}
        }
        d::settle(&self.db)?;
        ensure!(errors.is_empty(),"{}",errors.join("\n"));
        let (count,bytes)=d::summary(&self.db)?;
        if !d::has_pending(&self.db)?{self.idle=Some((epoch,seq,count,bytes));}
        println!("SYNC SUMMARY {}",serde_json::json!({"files":count,"bytes":bytes}));Ok(())
    }
    pub fn run(&mut self,interval:Duration,mode:&str)->Result<()>{
        let (tx,rx)=mpsc::sync_channel(1);
        let signal=tx.clone();
        let observer=match Observer::start(&self.w.root,move||{let _=signal.try_send(());}){
            Ok(o)=>Some(o),Err(e)=>{eprintln!("Filesystem notifications unavailable: {e:#}");None}
        };
        if mode!="poll"{
            let endpoint=self.endpoint.clone();let token=self.token.clone();let mode=mode.to_string();
            std::thread::spawn(move||loop{
                if mode=="websocket"{
                    let rt=tokio::runtime::Runtime::new().unwrap();
                    rt.block_on(async{
                        use futures_util::StreamExt;
                        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
                        let url=if let Some(x)=endpoint.strip_prefix("https://"){format!("wss://{x}/v1/ws")}else{format!("ws://{}/v1/ws",endpoint.trim_start_matches("http://"))};
                        if let Ok(mut req)=url.into_client_request(){
                            if let Ok(value)=format!("Bearer {token}").parse(){req.headers_mut().insert("authorization",value);}
                            if let Ok((mut socket,_))=tokio_tungstenite::connect_async(req).await{while let Some(Ok(msg))=socket.next().await{if msg.is_text(){let _=tx.try_send(());}}}
                        }
                    });
                }else{
                    if let Ok(h)=Http::builder().connect_timeout(Duration::from_secs(10)).build(){
                        if let Ok(response)=h.get(format!("{endpoint}/v1/events")).bearer_auth(&token).send().and_then(Response::error_for_status){
                            for line in BufReader::new(response).lines().map_while(Result::ok){if line.starts_with("data: "){let _=tx.try_send(());}}
                        }
                    }
                }
                std::thread::sleep(Duration::from_secs(3));
            });
        }
        let mut last=std::time::Instant::now();let mut first=true;
        let stop=self.w.state.join("stop.request");let sync=self.w.state.join("sync.request");let pause=self.w.state.join("pause.request");let detach=self.w.state.join("detach.request");
        for a in self.db.recent_activity()?{println!("ACTIVITY {}",serde_json::to_string(&a)?);}
        let mut paused=false;
        loop{
            if stop.exists(){fs::remove_file(&stop)?;return Ok(());}
            if detach.exists(){
                fs::remove_file(&detach)?;
                if self.cloud.is_some(){
                    println!("DETACH START");
                    match crate::cloud::revert_tree(&self.w.root,true){
                        Ok(())=>{
                            drop(self.cloud.take());
                            match crate::cloud::revert_tree(&self.w.root,false).and_then(|_|crate::cloud::unregister(&self.w.root)){
                                Ok(())=>{println!("DETACH OK");return Ok(());}
                                Err(e)=>{eprintln!("DETACH ERROR: {e:#}");return Err(e);}
                            }
                        }
                        Err(e)=>eprintln!("DETACH ERROR: {e:#}"),
                    }
                }else{eprintln!("DETACH ERROR: Cloud Filter is not connected");}
            }
            if pause_active(&pause)?{
                if !paused{println!("SYNC PAUSED");paused=true;}
                let _=rx.recv_timeout(Duration::from_millis(250));continue;
            }
            if paused{println!("SYNC RESUMED");paused=false;}
            let manual=sync.exists();if manual{let _=fs::remove_file(&sync);}
            let force=manual||last.elapsed()>Duration::from_secs(900);
            let mode=observer.as_ref().map(|o|o.take(force||first)).unwrap_or(Scan::Full(force||first));
            let resume=!force;
            first=false;if force{last=std::time::Instant::now();}
            match self.sync_scan(mode,observer.as_ref(),resume){
                Ok(())=>{println!("SYNC OK");}
                Err(e)=>eprintln!("SYNC ERROR: {e:#}"),
            }
            let deadline=std::time::Instant::now()+interval;
            while std::time::Instant::now()<deadline&&!stop.exists()&&!sync.exists()&&!pause.exists()&&!detach.exists(){if rx.recv_timeout(Duration::from_millis(250)).is_ok(){break;}}
            std::thread::sleep(Duration::from_millis(150));while rx.try_recv().is_ok(){}
        }
    }
}
pub(crate) fn bounded_chunk(r:Response,c:&Chunk)->Result<Vec<u8>>{
    use std::io::Read;
    let compressed=r.headers().get("x-cloudsync-encoding").is_some_and(|v|v=="zstd");
    let mut b=Vec::new();r.take(c.len as u64+1).read_to_end(&mut b)?;
    ensure!(b.len()<=c.len as usize,"chunk response too large");
    if compressed{b=zstd::bulk::decompress(&b,c.len as usize)?;}
    ensure!(b.len()==c.len as usize&&digest(&b)==c.hash,"chunk verification failed");Ok(b)
}
trait OptionalValue<T>{fn optional_value(self)->rusqlite::Result<Option<T>>;}
impl<T> OptionalValue<T> for rusqlite::Result<T>{fn optional_value(self)->rusqlite::Result<Option<T>>{use rusqlite::OptionalExtension;self.optional()}}

fn unix_seconds()->u64{std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()}
pub fn pause_active(path:&Path)->Result<bool>{
    let value=match fs::read_to_string(path){Ok(v)=>v,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(false),Err(e)=>return Err(e.into())};
    // An empty file is also a pause request, which makes a concurrent write safe.
    let until=value.trim().parse::<u64>().unwrap_or(0);
    if until==0||until>unix_seconds(){return Ok(true);}
    match fs::remove_file(path){Ok(())=>{},Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},Err(e)=>return Err(e.into())}
    Ok(false)
}
