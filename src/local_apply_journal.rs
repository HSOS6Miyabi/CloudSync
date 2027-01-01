//! Durable fresh-file LocalApply journal. Not connected to the product caller.
//! Only new-file receipts; no replacement, removal, baseline adoption or migration.
#![cfg(windows)]
use anyhow::{ensure,Context,Result};
use rusqlite::{params,Connection,OpenFlags,OptionalExtension};
use serde::{Deserialize,Serialize};
use std::{fs,io::{Read,Write},path::{Path,PathBuf}};
use crate::{managed_local_security as security,local_apply_executor::LocalApplyScope,local_apply_contract::{self as contract,ApplyRecord,Desired,Expected,LocalApplyJournal,LocalExact,LocalIntent}};
const DB:&str="fresh-apply-v1.sqlite";
const LOCK:&str="fresh-apply-v1.lock";
const MARKER:&str="fresh-apply-v1.marker.json";
const MAX:usize=65536;
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Marker{schema:u32,binding:String,revision:u64,root_id:String,history_id:String,db_id:String,lock_id:String}
fn absent(p:&Path)->Result<bool>{match fs::symlink_metadata(p){Ok(_)=>Ok(false),Err(e)if e.kind()==std::io::ErrorKind::NotFound=>Ok(true),Err(e)=>Err(e.into())}}
fn no_sidecars(history:&Path)->Result<()>{for suffix in ["-journal","-wal","-shm"]{ensure!(absent(&history.join(format!("{DB}{suffix}")))?,"unknown or interrupted SQLite sidecar retained; revalidation required");}Ok(())}
fn marker_read(path:&Path)->Result<(Marker,String)>{let mut f=security::private_archive_locked(path)?;let id=security::locked_id(&f)?;ensure!(f.metadata()?.len()<=MAX as u64,"journal marker size bound");let mut v=Vec::new();(&mut f).take(MAX as u64+1).read_to_end(&mut v)?;ensure!(v.len()<=MAX,"journal marker size bound");Ok((serde_json::from_slice(&v)?,id))}
fn marker_write(path:&Path,m:&Marker)->Result<String>{#[cfg(test)] crate::local_apply_executor::bootstrap_diag::stage(crate::local_apply_executor::bootstrap_diag::Stage::JournalMarkerWrite);let v=serde_json::to_vec(m)?;ensure!(v.len()<=MAX,"journal marker size bound");let mut f=security::open_move_locked(path,true)?;#[cfg(test)] crate::local_apply_executor::bootstrap_diag::stage(crate::local_apply_executor::bootstrap_diag::Stage::JournalMarkerAcl);security::private_file_locked(&f)?;f.write_all(&v)?;f.sync_all()?;security::locked_id(&f)}
fn checked_file(path:&Path)->Result<String>{let f=security::private_archive_locked(path)?;security::locked_id(&f)}
fn encode<T:Serialize>(v:&T)->Result<String>{let s=serde_json::to_string(v)?;ensure!(s.len()<=MAX,"journal record size bound");Ok(s)}
fn epoch(v:u64)->Result<i64>{Ok(i64::try_from(v)?)}
pub(crate) struct FreshJournal<'a>{scope:&'a LocalApplyScope,history:PathBuf,marker:Marker,marker_id:String,lock:fs::File,db:Connection}
impl<'a> FreshJournal<'a>{
 pub(crate) fn open(scope:&'a LocalApplyScope,initialize:bool)->Result<Self>{
  scope.verify()?;#[cfg(test)] crate::local_apply_executor::bootstrap_diag::stage(crate::local_apply_executor::bootstrap_diag::Stage::JournalCensus);let history=scope.history().to_owned();security::private_dir(&history)?;let binding=history.file_name().and_then(|s|s.to_str()).context("missing journal binding")?.to_string();ensure!(contract::hex(&binding),"invalid journal binding");
  let db_path=history.join(DB);let lock_path=history.join(LOCK);let marker_path=history.join(MARKER);let missing=(absent(&db_path)?,absent(&lock_path)?,absent(&marker_path)?);let fresh=missing==(true,true,true);ensure!((fresh&&initialize)||missing==(false,false,false),"unknown or incomplete journal ownership; retained");no_sidecars(&history)?;
  #[cfg(test)] crate::local_apply_executor::bootstrap_diag::stage(crate::local_apply_executor::bootstrap_diag::Stage::JournalLockOpen);let lock=security::open_move_locked(&lock_path,fresh)?;#[cfg(test)] crate::local_apply_executor::bootstrap_diag::stage(crate::local_apply_executor::bootstrap_diag::Stage::JournalLockAcl);security::private_file_locked(&lock)?;ensure!(lock.metadata()?.len()==0,"unknown journal lock contents");let lock_id=security::locked_id(&lock)?;
  #[cfg(test)] crate::local_apply_executor::bootstrap_diag::stage(crate::local_apply_executor::bootstrap_diag::Stage::JournalDbOpen);let db_id=if fresh{let f=security::open_move_locked(&db_path,true)?;#[cfg(test)] crate::local_apply_executor::bootstrap_diag::stage(crate::local_apply_executor::bootstrap_diag::Stage::JournalDbAcl);security::private_file_locked(&f)?;let id=security::locked_id(&f)?;drop(f);id}else{#[cfg(test)] crate::local_apply_executor::bootstrap_diag::stage(crate::local_apply_executor::bootstrap_diag::Stage::JournalDbAcl);checked_file(&db_path)?};
  let marker=Marker{schema:1,binding,revision:scope.revision(),root_id:security::identity(scope.root(),true)?,history_id:security::identity(&history,true)?,db_id,lock_id};
  let marker_id=if fresh{None}else{#[cfg(test)] crate::local_apply_executor::bootstrap_diag::stage(crate::local_apply_executor::bootstrap_diag::Stage::JournalMarkerRead);let (old,id)=marker_read(&marker_path)?;ensure!(old==marker,"journal scope/identity mismatch; retained");Some(id)};
  // The marker and exact private DB identity are verified BEFORE opening an existing DB.
  // Unknown hot sidecars are never silently replayed; recovery is limited to durable steps.
  #[cfg(test)] crate::local_apply_executor::bootstrap_diag::stage(crate::local_apply_executor::bootstrap_diag::Stage::JournalSqlOpen);let db=Connection::open_with_flags(&db_path,OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
  db.busy_timeout(std::time::Duration::from_secs(5))?;
  db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;")?;
  #[cfg(test)] crate::local_apply_executor::bootstrap_diag::stage(crate::local_apply_executor::bootstrap_diag::Stage::JournalSqlSchema);if fresh{db.execute_batch("PRAGMA journal_mode=DELETE; BEGIN IMMEDIATE; CREATE TABLE fresh_ops(id TEXT PRIMARY KEY, path_key TEXT NOT NULL UNIQUE, epoch INTEGER NOT NULL CHECK(epoch>0), record TEXT NOT NULL CHECK(length(record)<=65536), receipt TEXT CHECK(receipt IS NULL OR length(receipt)<=65536), cleaned INTEGER NOT NULL DEFAULT 0 CHECK(cleaned IN (0,1))); PRAGMA user_version=1; COMMIT;")?;}else{let v:i64=db.query_row("PRAGMA user_version",[],|r|r.get(0))?;ensure!(v==1,"unknown journal schema");}
  let mode:String=db.query_row("PRAGMA journal_mode",[],|r|r.get(0))?;ensure!(mode.eq_ignore_ascii_case("delete"),"unsupported journal mode");no_sidecars(&history)?;
  let marker_id=match marker_id{Some(id)=>id,None=>marker_write(&marker_path,&marker)?};let j=Self{scope,history,marker,marker_id,lock,db};j.verify()?;Ok(j)
 }
 fn verify(&self)->Result<()>{self.scope.verify()?;#[cfg(test)] crate::local_apply_executor::bootstrap_diag::stage(crate::local_apply_executor::bootstrap_diag::Stage::JournalVerifyScope);security::private_dir(&self.history)?;ensure!(security::identity(&self.history,true)?==self.marker.history_id&&security::identity(self.scope.root(),true)?==self.marker.root_id,"journal directory identity changed");#[cfg(test)] crate::local_apply_executor::bootstrap_diag::stage(crate::local_apply_executor::bootstrap_diag::Stage::JournalVerifyLock);security::private_file_locked(&self.lock)?;ensure!(security::locked_id(&self.lock)?==self.marker.lock_id,"journal lock changed");#[cfg(test)] crate::local_apply_executor::bootstrap_diag::stage(crate::local_apply_executor::bootstrap_diag::Stage::JournalVerifyMarker);let (m,i)=marker_read(&self.history.join(MARKER))?;ensure!(m==self.marker&&i==self.marker_id,"journal marker changed");#[cfg(test)] crate::local_apply_executor::bootstrap_diag::stage(crate::local_apply_executor::bootstrap_diag::Stage::JournalVerifyDb);let db=self.history.join(DB);security::private_file(&db)?;ensure!(security::identity(&db,false)?==self.marker.db_id,"journal DB identity changed");no_sidecars(&self.history)}
 fn intent_ok(&self,i:&LocalIntent)->bool{i.valid()&&i.binding==self.marker.binding&&i.revision==self.marker.revision&&matches!(&i.expected,Expected::Missing)&&matches!(&i.desired,Desired::File(_))&&!i.remove_approved}
 fn row(&self,id:&str)->Result<Option<(ApplyRecord,Option<LocalExact>,bool)>>{
  self.verify()?;ensure!(contract::hex(id),"invalid journal id");
  let r:Option<(i64,String,Option<String>,i64,String)>=self.db.query_row("SELECT epoch,record,receipt,cleaned,path_key FROM fresh_ops WHERE id=?",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
  r.map(|(e,s,receipt,cleaned,path_key)|{ensure!(s.len()<=MAX&&receipt.as_ref().is_none_or(|v|v.len()<=MAX)&&matches!(cleaned,0|1),"journal row invalid");let record:ApplyRecord=serde_json::from_str(&s)?;let actual:Option<LocalExact>=receipt.as_deref().map(serde_json::from_str).transpose()?;ensure!(record.valid()&&self.intent_ok(&record.intent)&&record.intent.id==id&&path_key==record.intent.relative.to_lowercase()&&epoch(record.epoch)?==e&&record.committed==actual.is_some()&&actual.as_ref().is_none_or(|x|record.stage.as_ref()==Some(x))&&(cleaned==0||record.committed),"journal row/receipt mismatch");Ok((record,actual,cleaned==1))}).transpose()
 }
}
// Persist each bounded state transition before its physical effect is allowed
// to advance. CAS/readback is not interchangeable with the actual file receipt:
// the caller requalifies the physical object under its scope before committing.
// This fresh-only journal is a separate staged primitive, not authority to
// overwrite or delete existing files.
impl LocalApplyJournal for FreshJournal<'_>{
 fn load(&self,id:&str)->Result<Option<ApplyRecord>>{Ok(self.row(id)?.map(|r|r.0))}
 fn begin(&mut self,i:&LocalIntent)->Result<ApplyRecord>{self.verify()?;ensure!(self.intent_ok(i),"fresh journal supports new-file intent only");if let Some(r)=self.load(&i.id)?{ensure!(r.intent==*i,"existing intent differs");return Ok(r)};let record=ApplyRecord{intent:i.clone(),epoch:1,stage_file_id:None,stage_acl:None,archive_file_id:None,stage:None,archive:None,committed:false};ensure!(record.valid(),"invalid intent");ensure!(self.db.execute("INSERT INTO fresh_ops(id,path_key,epoch,record) VALUES(?1,?2,1,?3)",params![i.id,i.relative.to_lowercase(),encode(&record)?])?==1,"fresh journal insert failed");ensure!(self.load(&i.id)?==Some(record.clone()),"insert readback mismatch");Ok(record)}
 fn compare_advance(&mut self,id:&str,e:u64,next:&ApplyRecord)->Result<()>{let (old,receipt,cleaned)=self.row(id)?.context("missing prior record")?;ensure!(old.epoch==e&&next.epoch==e.checked_add(1).context("epoch overflow")?&&old.intent==next.intent&&next.valid()&&!old.committed&&!next.committed&&receipt.is_none()&&!cleaned,"bad journal advance");
  let reserve=old.stage_file_id.is_none()&&next.stage_file_id.is_some()&&next.stage.is_none();let record=old.stage_file_id.is_some()&&old.stage.is_none()&&next.stage.is_some()&&next.stage_file_id==old.stage_file_id&&next.stage_acl==old.stage_acl;ensure!(reserve||record,"illegal fresh stage transition");
  ensure!(self.db.execute("UPDATE fresh_ops SET epoch=?1,record=?2 WHERE id=?3 AND epoch=?4 AND receipt IS NULL AND cleaned=0",params![epoch(next.epoch)?,encode(next)?,id,epoch(e)?])?==1,"journal CAS conflict");ensure!(self.load(id)?==Some(next.clone()),"advance readback mismatch");Ok(())}
 fn commit_actual(&mut self,id:&str,e:u64,actual:Option<&LocalExact>)->Result<()>{let (mut old,receipt,cleaned)=self.row(id)?.context("missing commit row")?;let actual=actual.context("fresh create requires exact new file receipt")?;ensure!(old.epoch==e&&!old.committed&&receipt.is_none()&&!cleaned&&old.stage.as_ref()==Some(actual),"invalid fresh commit");old.committed=true;old.epoch=e.checked_add(1).context("epoch overflow")?;ensure!(old.valid(),"invalid committed row");ensure!(self.db.execute("UPDATE fresh_ops SET epoch=?1,record=?2,receipt=?3 WHERE id=?4 AND epoch=?5 AND receipt IS NULL AND cleaned=0",params![epoch(old.epoch)?,encode(&old)?,encode(actual)?,id,epoch(e)?])?==1,"commit CAS conflict");ensure!(self.row(id)?==Some((old,Some(actual.clone()),false)),"receipt readback mismatch");Ok(())}
 fn finish_cleanup(&mut self,id:&str,e:u64)->Result<()>{let (old,receipt,cleaned)=self.row(id)?.context("missing cleanup row")?;ensure!(old.epoch==e&&old.committed&&receipt.is_some(),"invalid cleanup receipt");if !cleaned{ensure!(self.db.execute("UPDATE fresh_ops SET cleaned=1 WHERE id=?1 AND epoch=?2 AND receipt IS NOT NULL AND cleaned=0",params![id,epoch(e)?])?==1,"cleanup CAS conflict");}ensure!(self.row(id)?==Some((old,receipt,true)),"cleanup readback mismatch");Ok(())}
}
#[cfg(test)]mod actual_fresh_journal{
 use super::*;use crate::local_apply_contract::{ApplyReceipt,LocalBytes,RunKind};
 const NEW:&[u8]=b"fresh synthetic data";
 fn allow(_: &str,revision:u64)->bool{revision==7}
 fn fixture()->Result<(tempfile::TempDir,LocalApplyScope)>{let t=tempfile::Builder::new().prefix("dot-cs-fresh-journal-").tempdir()?;let root=t.path().join("root");let state=t.path().join("state");fs::create_dir(&root)?;fs::create_dir(&state)?;let scope=LocalApplyScope::open(&root,&state,&"a".repeat(64),7,true)?;Ok((t,scope))}
 fn intent(s:&LocalApplyScope,id:&str,path:&str)->Result<LocalIntent>{Ok(LocalIntent{id:id.repeat(64),binding:"a".repeat(64),relative:path.into(),revision:7,parent_id:security::identity(s.root(),true)?,expected:Expected::Missing,desired:Desired::File(LocalBytes{size:NEW.len() as u64,digest:blake3::hash(NEW).to_hex().to_string()}),remove_approved:false})}
 #[test]fn owned_bootstrap_stage_diagnostic()->Result<()>{
  use crate::local_apply_executor::bootstrap_diag::{OwnedTrace,Stage,stage};
  let _trace=OwnedTrace::begin();
  let result=(||->Result<()>{
   let(t,s)=fixture()?;
   drop(FreshJournal::open(&s,true)?);
   let reopened=LocalApplyScope::open(&t.path().join("root"),&t.path().join("state"),&"a".repeat(64),7,false)?;
   drop(FreshJournal::open(&reopened,false)?);
   Ok(())
  })();
  ensure!(result.is_ok(),"owned bootstrap failed; fixed stage observed above");
  stage(Stage::Complete);Ok(())
 }
 #[test]fn actual_fresh_create_restart_and_idempotent_receipt()->Result<()>{let(t,s)=fixture()?;let i=intent(&s,"1","file.txt")?;let p=s.incoming_path(&"2".repeat(64),&allow,&i.relative)?;security::fixture_write_owned_file(&p,NEW)?;let desired=match &i.desired{Desired::File(x)=>x,_=>unreachable!()};let incoming=s.accept_stage(&"2".repeat(64),&i.relative,desired,&allow)?;
  {let mut j=FreshJournal::open(&s,true)?;assert!(FreshJournal::open(&s,false).is_err());assert_eq!(s.execute_one(&i,Some(&incoming),&mut j,RunKind::Normal,&allow,4096)?,ApplyReceipt::Pending);let row=j.load(&i.id)?.unwrap();assert!(row.stage.is_some()&&!row.committed);assert!(!s.root().join("file.txt").exists());}
  let mut done=None;for _ in 0..8{let reopened=LocalApplyScope::open(&t.path().join("root"),&t.path().join("state"),&"a".repeat(64),7,false)?;let mut j=FreshJournal::open(&reopened,false)?;let r=reopened.execute_one(&i,Some(&incoming),&mut j,RunKind::Normal,&allow,4096)?;if matches!(&r,ApplyReceipt::Committed(Some(_))){done=Some(r);break;}assert_eq!(r,ApplyReceipt::Pending);}
  let committed=done.context("fresh apply never finished")?;let file=s.root().join("file.txt");let actual=security::identity(&file,false)?;assert_eq!(fs::read(&file)?,NEW);let mut j=FreshJournal::open(&s,false)?;assert_eq!(s.execute_one(&i,None,&mut j,RunKind::Normal,&allow,4096)?,committed);assert_eq!(security::identity(&file,false)?,actual);assert!(j.row(&i.id)?.unwrap().2);assert!(j.begin(&intent(&s,"3","FILE.TXT")?).is_err());Ok(())}
 #[test]fn actual_unknown_journal_and_sidecar_preserved()->Result<()>{let(_t,s)=fixture()?;let p=s.history().join(DB);fs::write(&p,b"unknown database bytes")?;assert!(FreshJournal::open(&s,true).is_err());assert_eq!(fs::read(&p)?,b"unknown database bytes");fs::remove_file(&p)?;drop(FreshJournal::open(&s,true)?);let side=s.history().join(format!("{DB}-journal"));fs::write(&side,b"unknown sidecar")?;assert!(FreshJournal::open(&s,false).is_err());assert_eq!(fs::read(&side)?,b"unknown sidecar");Ok(())}
 #[test]fn actual_conflict_and_scope_epoch_refused()->Result<()>{let(t,s)=fixture()?;let i=intent(&s,"1","file.txt")?;fs::write(s.root().join("file.txt"),b"user owned")?;let mut j=FreshJournal::open(&s,true)?;assert_eq!(s.execute_one(&i,None,&mut j,RunKind::Normal,&allow,4096)?,ApplyReceipt::Conflict);let old=j.load(&i.id)?.unwrap();assert!(j.compare_advance(&i.id,old.epoch,&old).is_err());assert_eq!(j.load(&i.id)?,Some(old));let mut remove=intent(&s,"3","other.txt")?;remove.desired=Desired::Remove;remove.remove_approved=true;assert!(j.begin(&remove).is_err());assert_eq!(fs::read(s.root().join("file.txt"))?,b"user owned");drop(j);let different=LocalApplyScope::open(&t.path().join("root"),&t.path().join("state"),&"a".repeat(64),8,false)?;assert!(FreshJournal::open(&different,false).is_err());Ok(())}
}
