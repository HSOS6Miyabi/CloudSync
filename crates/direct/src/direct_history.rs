//! Direct-owned durable history operation journal; no remote mutation or
//! conditional capability is assumed by this data-only helper.
use anyhow::{ensure,Result};
use rusqlite::{Connection,params,OptionalExtension,TransactionBehavior};
use cloudsync_base::{ordinary_file::{Identity,valid_digest},model};
#[derive(Clone,Debug,PartialEq,Eq)]pub(crate) struct HistoryJob{pub id:String,pub target:String,pub archive:String,pub old:Identity,pub new:Identity}
#[derive(Clone,Debug,PartialEq,Eq)]pub(crate) enum Observed{Missing,File(Identity),Unknown}
#[derive(Clone,Debug,PartialEq,Eq)]pub(crate) enum Disposition{Before,ArchivedOld,Committed,Conflict}
impl HistoryJob{
 pub(crate) fn disposition(&self,target:&Observed,history:&Observed)->Disposition{
   match(target,history){
      (Observed::File(t),Observed::Missing)if t==&self.old=>Disposition::Before,
      (Observed::File(t),Observed::File(h))if t==&self.old&&h==&self.old=>Disposition::ArchivedOld,
      (Observed::File(t),Observed::File(h))if t==&self.new&&h==&self.old=>Disposition::Committed,
      _=>Disposition::Conflict
   }
 }
 pub(crate) fn remote_metadata(&self)->serde_json::Value{
    serde_json::json!({"version":1,"operation":self.id,"target":self.target,"archive":self.archive,"old_digest":self.old.digest,"old_size":self.old.size,"new_digest":self.new.digest,"new_size":self.new.size})
 }
}
fn path_allowed(p:&str)->bool{
  if let Some(rel)=p.strip_prefix("files/"){model::valid_path(rel)}
  else if let Some(rel)=p.strip_prefix(".cloudsync-direct/index/"){model::valid_path(rel)&&!rel.contains('/')}
  else{false}
}
pub(crate) fn ensure_schema(db:&Connection)->Result<()>{
 db.execute_batch("CREATE TABLE IF NOT EXISTS direct_history_jobs(id TEXT PRIMARY KEY,target TEXT NOT NULL,archive TEXT NOT NULL UNIQUE,old_hash TEXT NOT NULL,old_size INTEGER NOT NULL,new_hash TEXT NOT NULL,new_size INTEGER NOT NULL,committed INTEGER NOT NULL DEFAULT 0);CREATE UNIQUE INDEX IF NOT EXISTS direct_history_ongoing ON direct_history_jobs(target) WHERE committed=0;")?;Ok(())
}
#[doc(hidden)] pub fn begin(db:&Connection,target:&str,old:&Identity,new:&Identity)->Result<HistoryJob>{
 ensure!(path_allowed(target)&&valid_digest(&old.digest)&&valid_digest(&new.digest),"invalid owned history operation");
 ensure!(old!=new,"unchanged object does not need replacement history");
 ensure_schema(db)?;
 let tx=rusqlite::Transaction::new_unchecked(db,TransactionBehavior::Immediate)?;
 let previous:Option<(String,String,String,i64,String,i64)>=tx.query_row("SELECT id,archive,old_hash,old_size,new_hash,new_size FROM direct_history_jobs WHERE target=?1 AND committed=0",[target],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).optional()?;
 let job=if let Some((id,archive,oh,os,nh,ns))=previous{
    ensure!(id.len()==32&&id.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))&&archive==format!(".cloudsync-direct/history/{id}.bin"),"invalid history journal allocation");
    let prior_old=Identity{digest:oh,size:u64::try_from(os)?};let prior_new=Identity{digest:nh,size:u64::try_from(ns)?};
    ensure!(&prior_old==old&&&prior_new==new,"ongoing history operation differs; preserve conflict");
    HistoryJob{id,target:target.into(),archive,old:prior_old,new:prior_new}
 }else{
    let id=uuid::Uuid::new_v4().simple().to_string();let archive=format!(".cloudsync-direct/history/{id}.bin");
    tx.execute("INSERT INTO direct_history_jobs(id,target,archive,old_hash,old_size,new_hash,new_size) VALUES(?1,?2,?3,?4,?5,?6,?7)",params![id,target,archive,old.digest,i64::try_from(old.size)?,new.digest,i64::try_from(new.size)?])?;
    HistoryJob{id,target:target.into(),archive,old:old.clone(),new:new.clone()}
 };
 tx.commit()?;Ok(job)
}
pub(crate) fn complete(db:&Connection,job:&HistoryJob,target:&Observed,archive:&Observed)->Result<bool>{
 if job.disposition(target,archive)!=Disposition::Committed{return Ok(false)}
 let tx=rusqlite::Transaction::new_unchecked(db,TransactionBehavior::Immediate)?;
 let n=tx.execute("UPDATE direct_history_jobs SET committed=1 WHERE id=?1 AND target=?2 AND archive=?3 AND old_hash=?4 AND old_size=?5 AND new_hash=?6 AND new_size=?7 AND committed=0",params![job.id,job.target,job.archive,job.old.digest,i64::try_from(job.old.size)?,job.new.digest,i64::try_from(job.new.size)?])?;
 let exists=if n==1{true}else{tx.query_row("SELECT EXISTS(SELECT 1 FROM direct_history_jobs WHERE id=?1 AND target=?2 AND archive=?3 AND old_hash=?4 AND old_size=?5 AND new_hash=?6 AND new_size=?7 AND committed=1)",params![job.id,job.target,job.archive,job.old.digest,i64::try_from(job.old.size)?,job.new.digest,i64::try_from(job.new.size)?],|r|r.get::<_,bool>(0))?};
 tx.commit()?;Ok(exists)
}
/// A previously committed operation may only be reused for reconciliation
/// when actual target already equals the requested new bytes and history
/// still matches. Never use it to replay a new old->new transition.
pub(crate) fn recent_committed(db:&Connection,target:&str,old:&Identity,new:&Identity)->Result<Option<HistoryJob>>{
 ensure!(path_allowed(target),"invalid owned target");ensure_schema(db)?;
 let row:Option<(String,String)>=db.query_row("SELECT id,archive FROM direct_history_jobs WHERE target=?1 AND old_hash=?2 AND old_size=?3 AND new_hash=?4 AND new_size=?5 AND committed=1 ORDER BY rowid DESC LIMIT 1",params![target,old.digest,i64::try_from(old.size)?,new.digest,i64::try_from(new.size)?],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
 row.map(|(id,archive)|{
    ensure!(id.len()==32&&id.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))&&archive==format!(".cloudsync-direct/history/{id}.bin"),"invalid committed history allocation");
    Ok(HistoryJob{id,target:target.into(),archive,old:old.clone(),new:new.clone()})
 }).transpose()
}
#[cfg(test)]mod tests{
 use super::*;use std::{fs,io};use cloudsync_base::ordinary_file::copy_checked;
 fn observe(p:&std::path::Path)->Observed{match fs::File::open(p){Ok(mut f)=>Observed::File(copy_checked(&mut f,&mut io::sink(),1024).unwrap()),Err(e)if e.kind()==io::ErrorKind::NotFound=>Observed::Missing,Err(_)=>Observed::Unknown}}
 fn id(o:Observed)->Identity{match o{Observed::File(i)=>i,_=>panic!("file missing")}}
 #[test]fn actual_owned_history_journal_recovers_after_lost_response_and_preserves_external(){
    let t=tempfile::tempdir().unwrap();let dbp=t.path().join("state");let target=t.path().join("target");let source=t.path().join("source");
    fs::write(&target,b"old complete version").unwrap();fs::write(&source,b"new complete version").unwrap();
    let old=id(observe(&target));let new=id(observe(&source));let mut db=Connection::open(&dbp).unwrap();
    let j=begin(&mut db,"files/file",&old,&new).unwrap();assert_eq!(begin(&mut db,"files/file",&old,&new).unwrap(),j);
    assert!(begin(&mut db,"unowned/file",&old,&new).is_err());
    let history=t.path().join(&j.id);assert_eq!(j.disposition(&observe(&target),&observe(&history)),Disposition::Before);
    fs::copy(&target,&history).unwrap();assert_eq!(j.disposition(&observe(&target),&observe(&history)),Disposition::ArchivedOld);
    // A completed actual synthetic write followed by a lost acknowledgement.
    fs::copy(&source,&target).unwrap();drop(db);let mut db=Connection::open(&dbp).unwrap();
    assert_eq!(begin(&mut db,"files/file",&old,&new).unwrap(),j);assert!(complete(&mut db,&j,&observe(&target),&observe(&history)).unwrap());
    assert_eq!(fs::read(&history).unwrap(),b"old complete version");
    assert!(complete(&db,&j,&observe(&target),&observe(&history)).unwrap());assert_eq!(recent_committed(&db,"files/file",&old,&new).unwrap(),Some(j));
    fs::write(&source,b"next version").unwrap();let next=id(observe(&source));let j=begin(&mut db,"files/file",&new,&next).unwrap();
    let history2=t.path().join(&j.id);fs::copy(&target,&history2).unwrap();fs::write(&target,b"external uncooperative edit").unwrap();
    assert_eq!(j.disposition(&observe(&target),&observe(&history2)),Disposition::Conflict);
    assert!(!complete(&mut db,&j,&observe(&target),&observe(&history2)).unwrap());
    assert_eq!(fs::read(&target).unwrap(),b"external uncooperative edit");assert_eq!(fs::read(&history2).unwrap(),b"new complete version");assert_eq!(fs::read(&source).unwrap(),b"next version");
 }
}


/// Owned transfer contract. Failed/ambiguous operations are reconciled only by readback.
pub(crate) trait OwnedTransfer {
    fn observe(&self,path:&str,limit:u64)->Result<Observed>;
    fn stage_fresh(&self,path:&str,source:&std::path::Path,expected:&Identity)->Result<()>;
    fn publish_new(&self,stage:&str,target:&str,expected:&Identity)->Result<()>;
    fn archive_replace(&self,job:&HistoryJob,stage:&str)->Result<()>;
}
fn stage_path(target:&str,id:&str)->String{
    match target.rsplit_once('/'){Some((parent,_))=>format!("{parent}/.cloudsync-upload-{id}"),None=>format!(".cloudsync-upload-{id}")}
}
pub(crate) fn pending_for(db:&Connection,target:&str)->Result<Option<HistoryJob>>{
    ensure!(path_allowed(target),"invalid owned target");ensure_schema(db)?;
    let row:Option<(String,String,String,i64,String,i64)>=db.query_row("SELECT id,archive,old_hash,old_size,new_hash,new_size FROM direct_history_jobs WHERE target=?1 AND committed=0",[target],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).optional()?;
    row.map(|(id,archive,oh,os,nh,ns)|{
       ensure!(id.len()==32&&id.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))&&archive==format!(".cloudsync-direct/history/{id}.bin")&&valid_digest(&oh)&&valid_digest(&nh),"invalid history pending record");
       Ok(HistoryJob{id,target:target.into(),archive,old:Identity{digest:oh,size:u64::try_from(os)?},new:Identity{digest:nh,size:u64::try_from(ns)?}})
    }).transpose()
}
pub(crate) fn reconcile_owned(db:&Connection,backend:&impl OwnedTransfer,target:&str,source:&std::path::Path,old:Option<&Identity>,new:&Identity)->Result<()>{
    ensure!(path_allowed(target)&&valid_digest(&new.digest),"invalid owned publish target or digest");
    let limit=old.map_or(new.size,|v|v.size.max(new.size));
    let actual=backend.observe(target,limit)?;
    if let Some(old)=old{
        if old==new{
            ensure!(actual==Observed::File(new.clone()),"owned target not exact");return Ok(())
        }
        let job=if let Some(pending)=pending_for(db,target)?{
           ensure!(&pending.old==old&&&pending.new==new,"different pending operation; preserve both versions");
           pending
        }else if actual==Observed::File(new.clone()){
           recent_committed(db,target,old,new)?.ok_or_else(||anyhow::anyhow!("new bytes exist but original history not established"))?
        }else{
           ensure!(actual==Observed::File(old.clone()),"external divergence; preserve old candidate and current object");
           begin(db,target,old,new)?
        };
        let history=backend.observe(&job.archive,old.size)?;
        match job.disposition(&actual,&history){
            Disposition::Committed=>{ensure!(complete(db,&job,&actual,&history)?,"cannot confirm journal");return Ok(())},
            Disposition::Before|Disposition::ArchivedOld=>{},
            Disposition::Conflict=>anyhow::bail!("history/target no longer match journal; both versions preserved")
        }
        let stage=stage_path(target,&job.id);
        backend.stage_fresh(&stage,source,new)?;
        let apply=backend.archive_replace(&job,&stage);
        let actual=backend.observe(target,limit)?;
        let history=backend.observe(&job.archive,old.size)?;
        if complete(db,&job,&actual,&history)?{return Ok(())}
        if let Err(e)=apply{return Err(e.context("owned replacement pending; existing and candidate bytes retained"))}
        anyhow::bail!("owned replacement unconfirmed; retain journal and candidate")
    }else{
        ensure!(pending_for(db,target)?.is_none(),"previous replacement pending");
        if actual==Observed::File(new.clone()){return Ok(())}
        ensure!(actual==Observed::Missing,"new target already contains different bytes");
        let id=model::digest(format!("owned-new-v1\0{target}\0{}\0{}",new.digest,new.size).as_bytes());
        let stage=stage_path(target,&id[..32]);
        backend.stage_fresh(&stage,source,new)?;
        let result=backend.publish_new(&stage,target,new);
        if backend.observe(target,new.size)?==Observed::File(new.clone()){return Ok(())}
        result?;
        anyhow::bail!("owned create unconfirmed; keep candidate")
    }
}
#[cfg(test)]mod owned_transfer_tests{
 use super::*;use std::{cell::Cell,fs,io,path::{Path,PathBuf}};use cloudsync_base::ordinary_file::copy_checked;
 struct Fixture{root:PathBuf,fault:Cell<u8>,replace_calls:Cell<u32>}
 impl Fixture{
  fn path(&self,p:&str)->PathBuf{assert!(model::valid_path(p));self.root.join(p)}
  fn bytes(p:&Path)->Identity{copy_checked(&mut fs::File::open(p).unwrap(),&mut io::sink(),1024).unwrap()}
 }
 impl OwnedTransfer for Fixture{
  fn observe(&self,p:&str,limit:u64)->Result<Observed>{let path=self.path(p);match fs::File::open(&path){Ok(mut f)=>Ok(Observed::File(copy_checked(&mut f,&mut io::sink(),limit)?)),Err(e)if e.kind()==io::ErrorKind::NotFound=>Ok(Observed::Missing),Err(_)=>Ok(Observed::Unknown)}}
  fn stage_fresh(&self,p:&str,source:&Path,e:&Identity)->Result<()>{let target=self.path(p);if self.observe(p,e.size)?==Observed::File(e.clone()){return Ok(())}ensure!(!target.exists(),"existing staging bytes differ");fs::create_dir_all(target.parent().unwrap())?;let mut f=fs::OpenOptions::new().create_new(true).write(true).open(&target)?;ensure!(copy_checked(&mut fs::File::open(source)?,&mut f,e.size)?==*e,"fixture source drift");f.sync_all()?;Ok(())}
  fn publish_new(&self,stage:&str,target:&str,_:&Identity)->Result<()>{fs::hard_link(self.path(stage),self.path(target))?;Ok(())}
  fn archive_replace(&self,job:&HistoryJob,stage:&str)->Result<()>{
   self.replace_calls.set(self.replace_calls.get()+1);
   let target=self.path(&job.target);let archive=self.path(&job.archive);fs::create_dir_all(archive.parent().unwrap())?;
   if !archive.exists(){fs::hard_link(&target,&archive)?;}
   ensure!(Self::bytes(&archive)==job.old,"old history differs");
   if self.fault.get()==1{anyhow::bail!("fixture rejected before commit")}
   std::fs::rename(self.path(stage),&target)?;
   if self.fault.get()==2{anyhow::bail!("fixture lost success response after commit")}
   Ok(())
  }
 }
 #[test]fn actual_owned_transfer_retry_commit_external_preservation(){
   let t=tempfile::tempdir().unwrap();let remote=t.path().join("remote");fs::create_dir(&remote).unwrap();
   let source=t.path().join("source");fs::write(&source,b"v1").unwrap();let v1=Fixture::bytes(&source);let dbp=t.path().join("journal.sqlite");let db=Connection::open(&dbp).unwrap();
   let f=Fixture{root:remote,fault:Cell::new(0),replace_calls:Cell::new(0)};
   reconcile_owned(&db,&f,"files/demo",&source,None,&v1).unwrap();assert_eq!(Fixture::bytes(&f.path("files/demo")),v1);
   fs::write(&source,b"version two").unwrap();let v2=Fixture::bytes(&source);f.fault.set(1);
   assert!(reconcile_owned(&db,&f,"files/demo",&source,Some(&v1),&v2).is_err());
   let p=pending_for(&db,"files/demo").unwrap().unwrap();assert_eq!(f.observe(&p.archive,v1.size).unwrap(),Observed::File(v1.clone()));assert_eq!(f.observe("files/demo",v1.size).unwrap(),Observed::File(v1.clone()));assert_eq!(f.observe(&stage_path(&p.target,&p.id),v2.size).unwrap(),Observed::File(v2.clone()));
   drop(db);let db=Connection::open(&dbp).unwrap();f.fault.set(2);
   reconcile_owned(&db,&f,"files/demo",&source,Some(&v1),&v2).unwrap();assert!(pending_for(&db,"files/demo").unwrap().is_none());assert_eq!(f.replace_calls.get(),2);
   reconcile_owned(&db,&f,"files/demo",&source,Some(&v1),&v2).unwrap();assert_eq!(f.replace_calls.get(),2);
   fs::write(f.path("files/demo"),b"external").unwrap();fs::write(&source,b"third local").unwrap();let v3=Fixture::bytes(&source);
   assert!(reconcile_owned(&db,&f,"files/demo",&source,Some(&v2),&v3).is_err());assert_eq!(f.replace_calls.get(),2);assert_eq!(fs::read(f.path("files/demo")).unwrap(),b"external");assert_eq!(fs::read(f.path(&p.archive)).unwrap(),b"v1");
 }
}
