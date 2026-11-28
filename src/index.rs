use crate::model::*;
use anyhow::{ensure,Context,Result};
use rusqlite::{params,Connection,OptionalExtension,Transaction};
use serde::{Deserialize,Serialize};
use std::{collections::BTreeMap,path::Path};

pub const RETENTION:u64=65536;
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Change{pub seq:u64,pub path:String,pub entry:Entry}
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Snapshot{pub epoch:String,pub seq:u64,pub entries:Entries}
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Page{pub epoch:String,pub seq:u64,pub floor:u64,pub reset:bool,pub changes:Vec<Change>}
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Ranges{pub epoch:String,pub seq:u64,pub groups:BTreeMap<u8,String>}
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Mutation{pub id:String,pub path:String,pub epoch:String,pub basis:u64,pub entry:Entry}
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Pending{pub apply:Apply,pub mutation:Option<Mutation>}
#[derive(Clone,Debug,Default,Serialize,Deserialize)]
pub struct ClientState{pub epoch:String,pub seq:u64,pub base:Entries,pub remote:Entries,pub observed:Entries}
pub struct Index{pub db:Connection}
fn json<T:Serialize>(x:&T)->Result<String>{Ok(serde_json::to_string(x)?)}
fn meta(c:&Connection,k:&str)->Result<Option<String>>{Ok(c.query_row("SELECT value FROM meta WHERE key=?1",[k],|r|r.get(0)).optional()?)}
fn set(c:&Connection,k:&str,v:&str)->Result<()>{c.execute("INSERT INTO meta VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",params![k,v])?;Ok(())}
fn number(c:&Connection,k:&str)->Result<u64>{Ok(meta(c,k)?.unwrap_or_default().parse().unwrap_or_default())}
fn get_entry(c:&Connection,p:&str)->Result<Entry>{
    let v:Option<String>=c.query_row("SELECT entry FROM entries WHERE path=?1",[p],|r|r.get(0)).optional()?;
    Ok(v.map(|x|serde_json::from_str(&x)).transpose()?.unwrap_or_default())
}
fn entries(c:&Connection)->Result<Entries>{
    let mut stmt=c.prepare("SELECT path, entry FROM entries ORDER BY path")?;
    let mut rows=stmt.query([])?;let mut out=Entries::new();
    while let Some(r)=rows.next()?{let p:String=r.get(0)?;let s:String=r.get(1)?;out.insert(p,serde_json::from_str(&s)?);}
    Ok(out)
}
fn update(t:&Transaction,p:&str,mut e:Entry)->Result<Entry>{
    let old=get_entry(t,p)?;
    if e.exists(){
        if old.kind==e.kind&&!old.object_id.is_empty(){e.object_id=old.object_id.clone();}
        if e.object_id.is_empty(){e.object_id=new_id();}
    }
    if old.same(&e)&&old.object_id==e.object_id{
        e.revision=old.revision;
        if e.exists()&&e!=old{t.execute("UPDATE entries SET entry=?1 WHERE path=?2",params![json(&e)?,p])?;}
        return Ok(e);
    }
    let n=number(t,"seq")?+1;e.revision=n;
    if e.exists(){t.execute("INSERT INTO entries(path, entry, bucket) VALUES (?1,?2,?3) ON CONFLICT(path) DO UPDATE SET entry=excluded.entry",params![p,json(&e)?,prefix(p) as i64])?;}
    else{t.execute("DELETE FROM entries WHERE path=?1",[p])?;}
    t.execute("INSERT INTO changes VALUES (?1,?2,?3)",params![n as i64,p,json(&e.wire())?])?;
    set(t,"seq",&n.to_string())?;
    if n>RETENTION{let floor=n-RETENTION;t.execute("DELETE FROM changes WHERE seq<=?1",[floor as i64])?;set(t,"floor",&floor.to_string())?;}
    t.execute("INSERT OR IGNORE INTO dirty_groups VALUES (?1)",[prefix(p) as i64])?;
    Ok(e)
}
fn flush_groups(t:&Transaction)->Result<()>{
    let groups:Vec<i64>={let mut s=t.prepare("SELECT bucket FROM dirty_groups")?;let v=s.query_map([],|r|r.get(0))?.collect::<rusqlite::Result<_>>()?;v};
    for g in groups{
        let mut s=t.prepare("SELECT path,entry FROM entries WHERE bucket=?1 ORDER BY path")?;
        let mut rows=s.query([g])?;let mut e=Entries::new();
        while let Some(r)=rows.next()?{let p:String=r.get(0)?;let x:String=r.get(1)?;e.insert(p,serde_json::from_str(&x)?);}
        if let Some(h)=summaries(&e).get(&(g as u8)){t.execute("INSERT INTO groups VALUES (?1,?2) ON CONFLICT(bucket) DO UPDATE SET hash=excluded.hash",params![g,h])?;}
        else {t.execute("DELETE FROM groups WHERE bucket=?1",[g])?;}
    }
    t.execute("DELETE FROM dirty_groups",[])?;Ok(())
}
impl Index{
    pub fn open(path:&Path,root:&Path)->Result<Self>{
        let db=Connection::open(path)?;
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);CREATE TABLE IF NOT EXISTS entries(path TEXT PRIMARY KEY,entry TEXT NOT NULL,bucket INTEGER NOT NULL);CREATE INDEX IF NOT EXISTS bucket_index ON entries(bucket,path);CREATE TABLE IF NOT EXISTS changes(seq INTEGER PRIMARY KEY,path TEXT,entry TEXT);CREATE TABLE IF NOT EXISTS receipts(id TEXT PRIMARY KEY,mutation TEXT NOT NULL,entry TEXT NOT NULL);CREATE TABLE IF NOT EXISTS groups(bucket INTEGER PRIMARY KEY,hash TEXT);CREATE TABLE IF NOT EXISTS dirty_groups(bucket INTEGER PRIMARY KEY);")?;
        let name=root.to_string_lossy();
        if let Some(old)=meta(&db,"root")?{ensure!(old==name,"state belongs to another root");}
        else{set(&db,"root",&name)?;}
        if meta(&db,"epoch")?.is_none(){set(&db,"epoch",&new_id())?;}
        Ok(Self{db})
    }
    pub fn epoch(&self)->Result<String>{meta(&self.db,"epoch")?.context("missing epoch")}
    pub fn seq(&self)->Result<u64>{number(&self.db,"seq")}
    pub fn entry(&self,p:&str)->Result<Entry>{get_entry(&self.db,p)}
    pub fn local_entries(&self)->Result<Entries>{entries(&self.db)}
    pub fn snapshot(&self)->Result<Snapshot>{Ok(Snapshot{epoch:self.epoch()?,seq:self.seq()?,entries:entries(&self.db)?.into_iter().map(|(p,e)|(p,e.wire())).collect()})}
    pub fn observe(&mut self,now:Entries)->Result<bool>{
        let old=entries(&self.db)?;let before=self.seq()?;
        let mut ids=std::collections::HashMap::new();
        for (p,e) in &old{if !e.file_key.is_empty()&&!now.contains_key(p){let v=ids.entry(e.file_key.clone()).or_insert(Some(e.object_id.clone()));if v.as_ref()!=Some(&e.object_id){*v=None;}}}
        let t=self.db.transaction()?;
        for (p,mut e) in now{
            if let Some(Some(id))=ids.get(&e.file_key){if !old.contains_key(&p){e.object_id=id.clone();}}
            update(&t,&p,e)?;
        }
        let current=entries(&t)?;
        // Compare against the observed names, including deletions. The caller supplies them separately through scan.
        drop(current);
        // Existing paths absent in a scan are removed by observe_scan.
        flush_groups(&t)?;t.commit()?;Ok(self.seq()?>before)
    }
    pub fn observe_scan(&mut self,mut now:Entries)->Result<bool>{
        let old=entries(&self.db)?;let before=self.seq()?;
        let mut src:std::collections::HashMap<String,Vec<&Entry>>=std::collections::HashMap::new();
        for (p,e) in &old{if !now.contains_key(p)&&!e.file_key.is_empty(){src.entry(e.file_key.clone()).or_default().push(e);}}
        let mut counts=std::collections::HashMap::new();
        for e in now.values(){*counts.entry(e.file_key.clone()).or_insert(0usize)+=1;}
        for (p,e) in &mut now{if !old.contains_key(p)&&counts.get(&e.file_key)==Some(&1){if let Some(v)=src.get(&e.file_key){if v.len()==1{e.object_id=v[0].object_id.clone();}}}}
        let t=self.db.transaction()?;
        for p in old.keys(){if !now.contains_key(p){update(&t,p,Entry::default())?;}}
        for (p,e) in now{update(&t,&p,e)?;}
        flush_groups(&t)?;t.commit()?;Ok(self.seq()?>before)
    }
    pub fn page(&self,epoch:&str,after:u64)->Result<Page>{
        let mut page=Page{epoch:self.epoch()?,seq:self.seq()?,floor:number(&self.db,"floor")?,reset:false,changes:Vec::new()};
        page.reset=page.epoch!=epoch||after<page.floor||after>page.seq;
        if !page.reset{
            let mut s=self.db.prepare("SELECT seq,path,entry FROM changes WHERE seq>?1 ORDER BY seq LIMIT 1024")?;
            let mut rows=s.query([after as i64])?;while let Some(r)=rows.next()?{let seq:i64=r.get(0)?;let path:String=r.get(1)?;let e:String=r.get(2)?;page.changes.push(Change{seq:seq as u64,path,entry:serde_json::from_str(&e)?});}
        }Ok(page)
    }
    pub fn ranges(&self)->Result<Ranges>{
        let mut s=self.db.prepare("SELECT bucket,hash FROM groups")?;
        let rows=s.query_map([],|r|Ok((r.get::<_,i64>(0)? as u8,r.get::<_,String>(1)?)))?;
        Ok(Ranges{epoch:self.epoch()?,seq:self.seq()?,groups:rows.collect::<rusqlite::Result<_>>()?})
    }
    pub fn bucket(&self,epoch:&str,seq:u64,g:u8)->Result<Entries>{
        ensure!(epoch==self.epoch()?&&seq==self.seq()?,"snapshot changed");
        let mut s=self.db.prepare("SELECT path,entry FROM entries WHERE bucket=?1 ORDER BY path")?;
        let mut rows=s.query([g as i64])?;let mut out=Entries::new();while let Some(r)=rows.next()?{let p:String=r.get(0)?;let e:String=r.get(1)?;let e:Entry=serde_json::from_str(&e)?;out.insert(p,e.wire());}Ok(out)
    }
    pub fn receipt(&self,m:&Mutation)->Result<Option<Entry>>{
        let row:Option<(String,String)>=self.db.query_row("SELECT mutation,entry FROM receipts WHERE id=?1",[&m.id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        if let Some((a,b))=row{ensure!(a==json(m)?,"operation identifier reused");return Ok(Some(serde_json::from_str(&b)?))}Ok(None)
    }
    pub fn prepare(&self,p:&Pending)->Result<()>{ensure!(meta(&self.db,"pending")?.is_none(),"pending operation");set(&self.db,"pending",&json(p)?)}
    pub fn pending(&self)->Result<Option<Pending>>{Ok(meta(&self.db,"pending")?.map(|v|serde_json::from_str(&v)).transpose()?)}
    pub fn finish(&mut self,p:&Pending,e:Entry)->Result<Entry>{
        let t=self.db.transaction()?;
        let e=if p.mutation.is_some(){let e=update(&t,&p.apply.path,e)?;flush_groups(&t)?;e}else{e};
        if let Some(m)=&p.mutation{t.execute("INSERT INTO receipts VALUES (?1,?2,?3)",params![m.id,json(m)?,json(&e.wire())?])?;}
        t.execute("DELETE FROM meta WHERE key='pending'",[])?;t.commit()?;Ok(e)
    }
    pub fn recover(&mut self,w:&Workspace)->Result<()>{
        if let Some(p)=self.pending()?{w.apply(&p.apply)?;self.finish(&p,p.apply.new.clone())?;if !p.apply.stage.is_empty(){let _=std::fs::remove_file(w.work.join(&p.apply.stage));}}Ok(())
    }
    pub fn client_state(&self)->Result<ClientState>{Ok(meta(&self.db,"client")?.map(|v|serde_json::from_str(&v)).transpose()?.unwrap_or_default())}
    pub fn save_client(&self,s:&ClientState)->Result<()>{set(&self.db,"client",&json(s)?)}
}
