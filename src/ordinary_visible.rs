//! Ordinary visible remote-file-tree mode, separate from managed manifest mode.
//! A provider must prove exact conditional publication/removal per profile and
//! path. A normal overwriting PUT/rename is never treated as CAS.
use anyhow::{ensure,Context,Result};
use std::io::Read;
use crate::{model,ordinary_file::{Identity,Stage,StagingArea},ordinary_reconcile::{plan,Seen,Side,DeletePolicy,Plan}};
#[derive(Clone,Debug,PartialEq,Eq)]pub(crate) struct Version{pub content:Identity,pub opaque:String}
#[derive(Clone,Debug,PartialEq,Eq)]pub(crate) enum Observation{Known(Version),Absent,Unknown,Excluded}
impl Observation{
 fn state(&self)->Seen{match self{Self::Known(v)=>Seen::File(v.content.clone()),Self::Absent=>Seen::Missing,Self::Unknown=>Seen::Unknown,Self::Excluded=>Seen::Excluded}}
 fn exact(&self)->Option<Option<&Version>>{match self{Self::Known(v)=>Some(Some(v)),Self::Absent=>Some(None),_=>None}}
}
#[derive(Clone,Copy,Debug,Default)]pub(crate) struct Capabilities{pub create_if_absent:bool,pub replace_if_exact:bool,pub archive_remove_if_exact:bool,pub atomic_move_if_exact:bool}
#[derive(Clone,Debug,PartialEq,Eq)]pub(crate) enum Mutation{Done,Conflict}
#[derive(Clone,Debug,PartialEq,Eq)]pub(crate) enum Reconcile{Equal(Option<Identity>),Updated(Option<Identity>),Conflict,Deferred}
pub(crate) trait VisibleBackend{
 fn permits(&self,_path:&str)->bool{false}
 fn capabilities(&self,_path:&str)->Capabilities{Capabilities::default()}
 fn observe(&self,path:&str)->Result<Observation>;
 /// A normal read must be bound to the exact observed revision. Even with
 /// mutable remote storage the caller verifies bytes and rechecks that version.
 fn open_version(&self,path:&str,expected:&Version)->Result<Box<dyn Read>>;
 /// Never overwrite if the exact revision (or absence) does not hold atomically.
 fn put_if_version(&self,_path:&str,_expected:Option<&Version>,_stage:&Stage)->Result<Mutation>{Ok(Mutation::Conflict)}
 /// Removal must archive the exact old version durably before committing.
 fn archive_remove_if_version(&self,_path:&str,_expected:&Version)->Result<Mutation>{Ok(Mutation::Conflict)}
}
pub(crate) fn reconcile_visible(path:&str,base:Option<&Identity>,left:&impl VisibleBackend,right:&impl VisibleBackend,area:&StagingArea,limit:u64,deletes:&DeletePolicy)->Result<Reconcile>{
 ensure!(model::valid_path(path),"invalid visible path");if !left.permits(path)||!right.permits(path){return Ok(Reconcile::Deferred)}
 let l=left.observe(path)?;let r=right.observe(path)?;let action=plan(base,&l.state(),&r.state(),deletes);
 match action{
    Plan::Adopt(v)=>Ok(Reconcile::Equal(v)),Plan::Conflict=>Ok(Reconcile::Conflict),Plan::Deferred=>Ok(Reconcile::Deferred),
    Plan::Copy{from,content,expected:_}=>{
       fn transfer(path:&str,src:&impl VisibleBackend,dst:&impl VisibleBackend,source:&Observation,target:&Observation,content:Identity,area:&StagingArea,limit:u64)->Result<Reconcile>{
          let version=source.exact().flatten().context("copy source revision missing")?;
          let expected=target.exact().context("copy destination unknown")?;
          ensure!(version.content==content&&content.size<=limit,"invalid copy content or size");
          let cap=dst.capabilities(path);
          if expected.is_none()&&!cap.create_if_absent||expected.is_some()&&!cap.replace_if_exact{return Ok(Reconcile::Conflict)}
          let mut data=src.open_version(path,version)?;
          let stage=area.receive(&mut data,&content,limit)?;
          if src.observe(path)?!=*source||dst.observe(path)?!=*target||!src.permits(path)||!dst.permits(path){return Ok(Reconcile::Conflict)}
          if dst.put_if_version(path,expected,&stage)?!=Mutation::Done{return Ok(Reconcile::Conflict)}
          if dst.observe(path)?.state()!=Seen::File(content.clone())||src.observe(path)?!=*source{return Ok(Reconcile::Conflict)}
          Ok(Reconcile::Updated(Some(content)))
       }
       match from{Side::Local=>transfer(path,left,right,&l,&r,content,area,limit),Side::Remote=>transfer(path,right,left,&r,&l,content,area,limit)}
    }
    Plan::Delete{side,expected}=>{
       fn remove(path:&str,src:&impl VisibleBackend,dst:&impl VisibleBackend,source:&Observation,target:&Observation,expected:Identity)->Result<Reconcile>{
          let v=target.exact().flatten().context("delete target version missing")?;
          ensure!(v.content==expected&&source==&Observation::Absent,"invalid delete plan");
          if !dst.capabilities(path).archive_remove_if_exact{return Ok(Reconcile::Conflict)}
          if src.observe(path)?!=*source||dst.observe(path)?!=*target||!src.permits(path)||!dst.permits(path){return Ok(Reconcile::Conflict)}
          if dst.archive_remove_if_version(path,v)?!=Mutation::Done{return Ok(Reconcile::Conflict)}
          if src.observe(path)?!=Observation::Absent||dst.observe(path)?!=Observation::Absent{return Ok(Reconcile::Conflict)}
          Ok(Reconcile::Updated(None))
       }
       match side{Side::Local=>remove(path,right,left,&r,&l,expected),Side::Remote=>remove(path,left,right,&l,&r,expected)}
    }
 }
}
#[cfg(test)]mod tests{
 use super::*;
 use std::{path::PathBuf,fs,io};
 use crate::ordinary_file::copy_checked;
 // Actual ordinary local filesystem with only create-if-absent proven. It
 // intentionally advertises no replacement/removal CAS, like weak provider.
 struct CreateOnly{root:PathBuf,inject_collision:bool}
 impl VisibleBackend for CreateOnly{
   fn permits(&self,path:&str)->bool{path=="fixture"}
   fn capabilities(&self,_:&str)->Capabilities{Capabilities{create_if_absent:true,..Default::default()}}
   fn observe(&self,path:&str)->Result<Observation>{
      ensure!(self.permits(path),"outside fixture scope");
      match fs::File::open(self.root.join(path)){
       Ok(mut f)=>{let content=copy_checked(&mut f,&mut io::sink(),1024*1024)?;Ok(Observation::Known(Version{opaque:content.digest.clone(),content}))},
       Err(e)if e.kind()==io::ErrorKind::NotFound=>Ok(Observation::Absent),Err(_)=>Ok(Observation::Unknown)
      }
   }
   fn open_version(&self,path:&str,v:&Version)->Result<Box<dyn Read>>{
      ensure!(self.observe(path)?==Observation::Known(v.clone()),"source version changed");Ok(Box::new(fs::File::open(self.root.join(path))?))
   }
   fn put_if_version(&self,path:&str,expected:Option<&Version>,stage:&Stage)->Result<Mutation>{
      ensure!(self.permits(path)&&expected.is_none(),"weak provider replacement prohibited");
      let area=StagingArea::create(&self.root.parent().context("fixture root parent")?.join(format!("private-stage-{}",uuid::Uuid::new_v4().simple())))?;
      let dest=self.root.join(path);
      let candidate=area.receive(&mut std::io::Cursor::new({let mut b=Vec::new();stage.read_verified(&mut b)?;b}),stage.identity(),1024*1024)?;
      if self.inject_collision{fs::write(&dest,b"independent writer")?;}
      match area.publish_new(candidate,&dest){Ok(())=>Ok(Mutation::Done),Err(e)=>{
         if dest.exists(){Ok(Mutation::Conflict)}else{Err(e)}
      }}
   }
 }
 #[test]fn ordinary_visible_preserves_actual_data_when_native_conditional_write_absent(){
    let t=tempfile::tempdir().unwrap();let l=t.path().join("L");let r=t.path().join("R");fs::create_dir(&l).unwrap();fs::create_dir(&r).unwrap();
    let stage=StagingArea::create(&t.path().join("stage")).unwrap();let a=CreateOnly{root:l,inject_collision:false};let mut b=CreateOnly{root:r,inject_collision:false};
    fs::write(a.root.join("fixture"),b"first").unwrap();
    let deletes=DeletePolicy{local:true,remote:true};
    let base=match reconcile_visible("fixture",None,&a,&b,&stage,1024,&deletes).unwrap(){Reconcile::Updated(Some(v))=>v,x=>panic!("unexpected {x:?}")};
    assert_eq!(fs::read(b.root.join("fixture")).unwrap(),b"first");
    fs::write(a.root.join("fixture"),b"changed").unwrap();
    assert_eq!(reconcile_visible("fixture",Some(&base),&a,&b,&stage,1024,&deletes).unwrap(),Reconcile::Conflict);
    assert_eq!(fs::read(b.root.join("fixture")).unwrap(),b"first");
    assert_eq!(fs::read(a.root.join("fixture")).unwrap(),b"changed");
    fs::write(a.root.join("fixture"),b"first").unwrap();fs::remove_file(a.root.join("fixture")).unwrap();
    assert_eq!(reconcile_visible("fixture",Some(&base),&a,&b,&stage,1024,&deletes).unwrap(),Reconcile::Conflict);
    assert_eq!(fs::read(b.root.join("fixture")).unwrap(),b"first");
    fs::remove_file(b.root.join("fixture")).unwrap();fs::write(a.root.join("fixture"),b"new source").unwrap();b.inject_collision=true;
    assert_eq!(reconcile_visible("fixture",None,&a,&b,&stage,1024,&deletes).unwrap(),Reconcile::Conflict);
    assert_eq!(fs::read(b.root.join("fixture")).unwrap(),b"independent writer");
    assert_eq!(fs::read(a.root.join("fixture")).unwrap(),b"new source");
 }
}

// Visible mode durable client journal; no remote authority or native CAS is granted.
mod durable {
 use super::*;
 use rusqlite::{Connection,params,OptionalExtension,TransactionBehavior};
 #[derive(Clone,Debug,PartialEq,Eq)]pub(crate) struct PendingVisible{pub id:String,pub path:String,pub policy:u64,pub left:String,pub right:String,pub desired:Option<Identity>}
 #[derive(Debug,PartialEq,Eq)]pub(crate) enum Recovery{Completed,BeforeConditionalOperation,Conflict}
 pub(crate) struct Journal{db:Connection}
 fn encode(v:&Observation)->Result<String>{match v{
   Observation::Known(v)=>{ensure!(crate::ordinary_file::valid_digest(&v.content.digest)&&!v.opaque.is_empty()&&v.opaque.len()<=512,"invalid exact revision");Ok(serde_json::json!({"revision":v.opaque,"hash":v.content.digest,"size":v.content.size}).to_string())},
   Observation::Absent=>Ok("{\"absent\":true}".into()),_=>anyhow::bail!("unknown/excluded version cannot authorize operation")
 }}
 fn desired(d:Option<String>,n:Option<i64>)->Result<Option<Identity>>{match(d,n){(None,None)=>Ok(None),(Some(digest),Some(size))=>{ensure!(crate::ordinary_file::valid_digest(&digest),"invalid digest");Ok(Some(Identity{digest,size:u64::try_from(size)?}))},_=>anyhow::bail!("invalid committed identity")}}
 fn content(v:&Observation)->Option<Option<Identity>>{match v{Observation::Known(v)=>Some(Some(v.content.clone())),Observation::Absent=>Some(None),_=>None}}
 impl Journal {
   pub(crate) fn open(path:&std::path::Path,binding:&str)->Result<Self>{
     ensure!(!binding.is_empty()&&binding.len()<=1024,"invalid visible binding");
     if path.exists(){let md=std::fs::symlink_metadata(path)?;ensure!(md.is_file()&&!md.file_type().is_symlink(),"invalid journal");#[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(md.file_attributes()&0x400==0,"reparse journal");}}
     if path.exists(){
       let prior=Connection::open_with_flags(path,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
       for (k,v) in [("representation","visible-ordinary-v1"),("binding",binding)]{
          let old:Option<String>=prior.query_row("SELECT value FROM identity WHERE key=?1",[k],|r|r.get(0)).optional()?;
          ensure!(old.as_deref()==Some(v),"unknown journal or different binding");
       }
     }
     let mut db=Connection::open(path)?;
     db.execute_batch("PRAGMA journal_mode=WAL;PRAGMA synchronous=FULL;CREATE TABLE IF NOT EXISTS identity(key TEXT PRIMARY KEY,value TEXT NOT NULL);CREATE TABLE IF NOT EXISTS baseline(path TEXT PRIMARY KEY,digest TEXT NOT NULL,size INTEGER NOT NULL);CREATE TABLE IF NOT EXISTS pending(path TEXT PRIMARY KEY,id TEXT NOT NULL,policy INTEGER NOT NULL,left_seen TEXT NOT NULL,right_seen TEXT NOT NULL,desired_digest TEXT,desired_size INTEGER);")?;
     let tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;
     for (k,v) in [("representation","visible-ordinary-v1"),("binding",binding)]{
       let old:Option<String>=tx.query_row("SELECT value FROM identity WHERE key=?1",[k],|r|r.get(0)).optional()?;
       if let Some(prior)=old{ensure!(prior==v,"journal belongs to different binding or representation")}else{tx.execute("INSERT INTO identity VALUES(?1,?2)",params![k,v])?;}
     }
     tx.commit()?;Ok(Self{db})
   }
   fn load(db:&Connection,path:&str)->Result<Option<PendingVisible>>{
     ensure!(model::valid_path(path),"invalid journal path");
     let row:Option<(String,i64,String,String,Option<String>,Option<i64>)>=db.query_row("SELECT id,policy,left_seen,right_seen,desired_digest,desired_size FROM pending WHERE path=?1",[path],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).optional()?;
     row.map(|(id,policy,left,right,d,n)|Ok(PendingVisible{id,path:path.into(),policy:u64::try_from(policy)?,left,right,desired:desired(d,n)?})).transpose()
   }
   pub(crate) fn pending(&self,path:&str)->Result<Option<PendingVisible>>{Self::load(&self.db,path)}
   pub(crate) fn begin(&mut self,path:&str,policy:u64,left:&Observation,right:&Observation,wanted:Option<&Identity>)->Result<PendingVisible>{
     ensure!(model::valid_path(path),"invalid operation path");
     let next=PendingVisible{id:uuid::Uuid::new_v4().simple().to_string(),path:path.into(),policy,left:encode(left)?,right:encode(right)?,desired:wanted.cloned()};
     let n=wanted.map(|v|i64::try_from(v.size)).transpose()?;let d=wanted.map(|v|v.digest.as_str());if let Some(d)=d{ensure!(crate::ordinary_file::valid_digest(d),"invalid desired digest");}
     let tx=self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
     let result=if let Some(old)=Self::load(&tx,path)?{
        ensure!(old.policy==next.policy&&old.left==next.left&&old.right==next.right&&old.desired==next.desired,"pending differs; preserve conflict");old
     }else{
        tx.execute("INSERT INTO pending VALUES(?1,?2,?3,?4,?5,?6,?7)",params![path,next.id,i64::try_from(policy)?,next.left,next.right,d,n])?;next
     };tx.commit()?;Ok(result)
   }
   pub(crate) fn recover(&mut self,p:&PendingVisible,policy:u64,left:&Observation,right:&Observation,selected:bool)->Result<Recovery>{
     if !selected||policy!=p.policy{return Ok(Recovery::Conflict)}
     let tx=self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
     if Self::load(&tx,&p.path)?.as_ref()!=Some(p){return Ok(Recovery::Conflict)}
     if content(left).as_ref()==Some(&p.desired)&&content(right).as_ref()==Some(&p.desired){
       if let Some(v)=&p.desired{tx.execute("INSERT INTO baseline VALUES(?1,?2,?3) ON CONFLICT(path) DO UPDATE SET digest=excluded.digest,size=excluded.size",params![p.path,v.digest,i64::try_from(v.size)?])?;}
       else{tx.execute("DELETE FROM baseline WHERE path=?1",[&p.path])?;}
       tx.execute("DELETE FROM pending WHERE path=?1 AND id=?2",params![p.path,p.id])?;tx.commit()?;Ok(Recovery::Completed)
     }else if encode(left).ok().as_ref()==Some(&p.left)&&encode(right).ok().as_ref()==Some(&p.right){
       // A caller may retry only through the same native conditional primitive.
       Ok(Recovery::BeforeConditionalOperation)
     }else{Ok(Recovery::Conflict)}
   }
 }
 #[cfg(test)]mod tests{
 use super::*;use std::{fs,io};use crate::ordinary_file::copy_checked;
 fn actual(p:&std::path::Path)->Observation{match fs::File::open(p){Ok(mut f)=>{let content=copy_checked(&mut f,&mut io::sink(),1024).unwrap();Observation::Known(Version{opaque:content.digest.clone(),content})},Err(e)if e.kind()==io::ErrorKind::NotFound=>Observation::Absent,Err(_)=>Observation::Unknown}}
 #[test]fn actual_visible_pending_idempotence_restart_preserves_external_edit(){
    let t=tempfile::tempdir().unwrap();let l=t.path().join("L");let r=t.path().join("R");let db=t.path().join("state");
    fs::write(&l,b"source ordinary").unwrap();let source=actual(&l);let want=content(&source).unwrap().unwrap();
    let mut j=Journal::open(&db,"test-visible-pair").unwrap();let p=j.begin("ordinary",7,&source,&actual(&r),Some(&want)).unwrap();
    assert_eq!(j.begin("ordinary",7,&source,&actual(&r),Some(&want)).unwrap(),p);assert!(j.begin("ordinary",8,&source,&actual(&r),Some(&want)).is_err());
    assert_eq!(j.recover(&p,7,&source,&actual(&r),true).unwrap(),Recovery::BeforeConditionalOperation);
    // A response lost after actual write, before local index commit.
    fs::copy(&l,&r).unwrap();drop(j);let mut j=Journal::open(&db,"test-visible-pair").unwrap();
    assert_eq!(j.recover(&p,8,&actual(&l),&actual(&r),true).unwrap(),Recovery::Conflict);
    assert_eq!(j.recover(&p,7,&actual(&l),&actual(&r),false).unwrap(),Recovery::Conflict);
    assert_eq!(j.recover(&p,7,&actual(&l),&actual(&r),true).unwrap(),Recovery::Completed);
    assert!(j.pending("ordinary").unwrap().is_none());assert!(Journal::open(&db,"other-pair").is_err());
    fs::write(&l,b"new incoming").unwrap();let want=content(&actual(&l)).unwrap().unwrap();let p=j.begin("ordinary",7,&actual(&l),&actual(&r),Some(&want)).unwrap();
    fs::write(&r,b"external writer").unwrap();
    assert_eq!(j.recover(&p,7,&actual(&l),&actual(&r),true).unwrap(),Recovery::Conflict);assert_eq!(j.pending("ordinary").unwrap(),Some(p));
    assert_eq!(fs::read(&r).unwrap(),b"external writer");assert_eq!(fs::read(&l).unwrap(),b"new incoming");
 }
 }
}
