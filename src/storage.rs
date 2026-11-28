//! Retention of retired ordinary files and bounded staging storage.
use crate::{index::{Index,Pending},model::*};
use anyhow::{ensure,Context,Result};
use rusqlite::{params,Connection,OptionalExtension};
use serde::{Deserialize,Serialize};
use std::{fs::{self,File},path::Path,time::{SystemTime,UNIX_EPOCH}};

#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Policy{
    pub history_days:u64,
    pub history_bytes:u64,
    pub staging_days:u64,
    pub staging_bytes:u64,
    pub workspace_bytes:u64,
}
impl Default for Policy{
    fn default()->Self{Self{history_days:30,history_bytes:10*1024*1024*1024,staging_days:7,staging_bytes:0,workspace_bytes:0}}
}
impl Policy{
    pub fn validate(&self)->Result<()>{
        ensure!(self.history_days<=36500&&(1..=36500).contains(&self.staging_days),"invalid retention period");
        ensure!([self.history_bytes,self.staging_bytes,self.workspace_bytes].iter().all(|&n|n<=i64::MAX as u64),"storage limit exceeds supported range");Ok(())
    }
}
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Version{pub id:String,pub path:String,pub entry:Entry,pub created:u64}
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Usage{
    pub live_bytes:u64,pub history_bytes:u64,pub staging_bytes:u64,pub unmanaged_bytes:u64,
}
pub fn now()->u64{SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()}
pub fn init(db:&Connection)->Result<()>{
    db.execute_batch("CREATE TABLE IF NOT EXISTS history(id TEXT PRIMARY KEY,path TEXT NOT NULL,entry TEXT NOT NULL,created INTEGER NOT NULL,size INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS history_path ON history(path,created DESC,id);CREATE INDEX IF NOT EXISTS history_age ON history(created,id);
        CREATE TABLE IF NOT EXISTS usage(id INTEGER PRIMARY KEY CHECK(id=1),bytes INTEGER NOT NULL);
        INSERT OR IGNORE INTO usage VALUES(1,0);
        CREATE TRIGGER IF NOT EXISTS entries_usage_insert AFTER INSERT ON entries BEGIN
          UPDATE usage SET bytes=bytes+CAST(json_extract(new.entry,'$.size') AS INTEGER) WHERE id=1;
        END;
        CREATE TRIGGER IF NOT EXISTS entries_usage_delete AFTER DELETE ON entries BEGIN
          UPDATE usage SET bytes=bytes-CAST(json_extract(old.entry,'$.size') AS INTEGER) WHERE id=1;
        END;
        CREATE TRIGGER IF NOT EXISTS entries_usage_update AFTER UPDATE OF entry ON entries BEGIN
          UPDATE usage SET bytes=bytes+CAST(json_extract(new.entry,'$.size') AS INTEGER)-CAST(json_extract(old.entry,'$.size') AS INTEGER) WHERE id=1;
        END;")?;
    let init:Option<String>=db.query_row("SELECT value FROM meta WHERE key='usage_version'",[],|r|r.get(0)).optional()?;
    if init.as_deref()!=Some("1"){
        let t=db.unchecked_transaction()?;
        t.execute("UPDATE usage SET bytes=COALESCE((SELECT SUM(CAST(json_extract(entry,'$.size') AS INTEGER)) FROM entries),0) WHERE id=1",[])?;
        t.execute("INSERT INTO meta VALUES('usage_version','1') ON CONFLICT(key) DO UPDATE SET value=excluded.value",[])?;t.commit()?;
    }
    Ok(())
}
fn valid_id(id:&str)->bool{id.len()==32&&id.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn backup_id(name:&str)->Option<&str>{name.strip_prefix("retired-").filter(|s|valid_id(s))}
pub fn record(db:&Connection,p:&Pending,w:&Workspace)->Result<()>{
    if p.apply.old.kind!="file"{return Ok(());}
    let Some(id)=backup_id(&p.apply.backup)else{return Ok(());};
    let path=w.work.join(&p.apply.backup);
    if !fs::symlink_metadata(path).is_ok_and(|m|m.is_file()&&!m.file_type().is_symlink()){return Ok(());}
    record_version(db,id,&p.apply.path,&p.apply.old)
}
pub fn record_version(db:&Connection,id:&str,p:&str,e:&Entry)->Result<()>{
    ensure!(valid_id(id)&&valid_path(p)&&e.kind=="file"&&e.valid()&&e.size<=i64::MAX as u64,"invalid history version");
    db.execute("INSERT OR IGNORE INTO history VALUES (?1,?2,?3,?4,?5)",params![id,p,serde_json::to_string(&e.wire())?,now() as i64,e.size as i64])?;Ok(())
}
pub fn version(db:&Index,id:&str)->Result<Version>{
    ensure!(valid_id(id),"invalid history identifier");
    let (p,e,t):(String,String,u64)=db.db.query_row("SELECT path,entry,created FROM history WHERE id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
    Ok(Version{id:id.into(),path:p,entry:serde_json::from_str(&e)?,created:t})
}
pub fn list(db:&Index,path:Option<&str>,before:Option<&str>,limit:usize)->Result<Vec<Version>>{
    ensure!((1..=512).contains(&limit)&&path.is_none_or(valid_path)&&before.is_none_or(valid_id),"invalid history query");
    let key=before.map(|id|version(db,id)).transpose()?;
    let time=key.as_ref().map_or(i64::MAX,|x|x.created as i64);
    let id=key.as_ref().map_or("~",|x|x.id.as_str());
    let mut q=db.db.prepare_cached("SELECT id,path,entry,created FROM history WHERE (?1 IS NULL OR path=?1) AND (created<?2 OR (created=?2 AND id<?3)) ORDER BY created DESC,id DESC LIMIT ?4")?;
    let mut rows=q.query(params![path,time,id,limit as i64])?;let mut out=vec![];
    while let Some(r)=rows.next()?{out.push(Version{id:r.get(0)?,path:r.get(1)?,entry:serde_json::from_str(&r.get::<_,String>(2)?)?,created:r.get(3)?});}
    Ok(out)
}
pub fn file(w:&Workspace,v:&Version)->Result<File>{
    w.verify()?;ensure!(valid_id(&v.id),"invalid version identifier");
    let path=w.work.join(format!("retired-{}",v.id));
    let m=fs::symlink_metadata(&path)?;ensure!(m.is_file()&&!m.file_type().is_symlink(),"invalid historical file");
    verify_file(&path,&v.entry)?;
    Ok(File::open(path)?)
}
pub fn capture_tree(w:&Workspace,db:&Index,root:&str)->Result<()>{
    let entries=crate::moves::scan(w,root)?;
    for (path,mut e) in entries{
        if e.kind!="file"{continue;}
        let old=db.entry(&path)?;
        if old.same(&e){e.revision=old.revision;e.object_id=old.object_id;}
        let duplicate:bool=db.db.query_row("SELECT EXISTS(SELECT 1 FROM history WHERE path=?1 AND json_extract(entry,'$.hash')=?2 AND json_extract(entry,'$.revision')=?3)",params![path,e.hash,e.revision],|r|r.get(0))?;
        if duplicate{continue;}
        let id=new_id();
        let backup=w.work.join(format!("retired-{id}"));
        let mut from=File::open(w.path(&path)?)?;
        let mut to=fs::OpenOptions::new().create_new(true).write(true).open(&backup)?;
        let result=(||->Result<()>{
            std::io::copy(&mut from,&mut to)?;to.sync_all()?;drop(to);
            verify_file(&backup,&e)?;sync_dir(&w.work)?;
            record_version(&db.db,&id,&path,&e)
        })();
        if result.is_err(){let _=fs::remove_file(&backup);}
        result?;
    }
    Ok(())
}
pub fn live(db:&Index)->Result<u64>{Ok(db.db.query_row("SELECT bytes FROM usage WHERE id=1",[],|r|r.get(0))?)}
pub fn check_live(db:&Index,policy:&Policy,removed:u64,added:u64)->Result<()>{
    if policy.workspace_bytes==0{return Ok(());}
    let used=live(db)?;
    let target=used.saturating_sub(removed).checked_add(added).context("workspace size overflow")?;
    ensure!(target<=policy.workspace_bytes||target<=used,"workspace storage quota exceeded");
    Ok(())
}
fn stage_name(name:&str)->bool{
    name.strip_prefix("upload-").is_some_and(|s|valid_hash(s)||s.strip_suffix(".json").is_some_and(valid_hash))
        ||name.strip_prefix("download-").is_some_and(valid_hash)
        ||name.strip_prefix("meta-").is_some_and(valid_id)
        ||name.strip_prefix("restore-").is_some_and(valid_id)
}
pub fn staging(w:&Workspace)->Result<u64>{
    let mut bytes=0u64;
    for e in fs::read_dir(&w.work)?{
        let e=e?;let name=e.file_name();let Some(name)=name.to_str()else{continue;};
        if stage_name(name)&&!name.ends_with(".json")&&!name.starts_with("meta-"){let m=e.metadata()?;if m.is_file(){bytes=bytes.checked_add(m.len()).context("staging size overflow")?;}}
    }Ok(bytes)
}
pub fn check_stage(w:&Workspace,policy:&Policy,previous:u64,requested:u64)->Result<()>{
    if policy.staging_bytes==0{return Ok(());}
    let used=staging(w)?;
    let next=used.saturating_sub(previous).checked_add(requested).context("staging size overflow")?;
    ensure!(next<=policy.staging_bytes||next<=used,"staging storage quota exceeded");Ok(())
}
pub fn usage(w:&Workspace,db:&Index)->Result<Usage>{
    let history:u64=db.db.query_row("SELECT COALESCE(SUM(size),0) FROM history",[],|r|r.get(0))?;
    let mut unmanaged=0u64;
    for e in fs::read_dir(&w.work)?{
        let e=e?;let name=e.file_name();let Some(name)=name.to_str()else{continue;};
        if let Some(id)=backup_id(name){
            let known:bool=db.db.query_row("SELECT EXISTS(SELECT 1 FROM history WHERE id=?1)",[id],|r|r.get(0))?;
            if !known{unmanaged=unmanaged.saturating_add(e.metadata()?.len());}
        }
    }
    Ok(Usage{live_bytes:live(db)?,history_bytes:history,staging_bytes:staging(w)?,unmanaged_bytes:unmanaged})
}
pub fn old_enough(path:&Path,seconds:u64)->bool{
    fs::symlink_metadata(path).is_ok_and(|m|m.is_file()&&!m.file_type().is_symlink()&&m.modified().is_ok_and(|t|SystemTime::now().duration_since(t).is_ok_and(|d|d.as_secs()>=seconds)))
}
// Do not prune an unverified retired file: a still-open writer may have
// changed it after the original namespace operation.
pub fn prune_history(w:&Workspace,db:&Index,policy:&Policy)->Result<usize>{
    w.verify()?;
    let mut total:u64=db.db.query_row("SELECT COALESCE(SUM(size),0) FROM history",[],|r|r.get(0))?;
    let cutoff=now().saturating_sub(policy.history_days.saturating_mul(86400));let mut removed=0;
    let mut cursor:(u64,String)=(0,String::new());
    loop{
        let rows={
            let mut q=db.db.prepare("SELECT id,path,entry,created FROM history WHERE created>?1 OR (created=?1 AND id>?2) ORDER BY created,id LIMIT 128")?;
            let rows=q.query_map(params![cursor.0,cursor.1],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,u64>(3)?)))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        if rows.is_empty(){break;}
        for(id,path,e,created)in rows{
            cursor=(created,id.clone());
            if created>cutoff&&(policy.history_bytes==0||total<=policy.history_bytes){return Ok(removed);}
            let v=Version{id:id.clone(),path,entry:serde_json::from_str(&e)?,created};
            let p=w.work.join(format!("retired-{id}"));
            if !p.exists(){db.db.execute("DELETE FROM history WHERE id=?1",[&id])?;total=total.saturating_sub(v.entry.size);continue;}
            if let Ok(f)=file(w,&v){drop(f);}
            else{continue;}
            if fs::remove_file(&p).is_ok(){db.db.execute("DELETE FROM history WHERE id=?1",[&id])?;total=total.saturating_sub(v.entry.size);removed+=1;}
        }
    }
    Ok(removed)
}
pub fn cleanup_client(w:&Workspace,db:&Index,policy:&Policy)->Result<()>{
    prune_history(w,db,policy)?;
    if db.pending()?.is_some(){return Ok(());}
    for e in fs::read_dir(&w.work)?{
        let e=e?;let name=e.file_name();let Some(name)=name.to_str()else{continue;};
        if name.strip_prefix("download-").is_some_and(valid_hash)&&old_enough(&e.path(),policy.staging_days*86400){
            let _=fs::remove_file(e.path());
        }
    }
    Ok(())
}
