//! Crash-safe, metadata-only ownership records for fresh native Local ingress.
//! Reuse the shared state.db authority. No payload bytes or per-part database.
use anyhow::{ensure,Context,Result};
use rusqlite::{params,Connection,OptionalExtension,TransactionBehavior};
use std::{fs::File,path::{Path,PathBuf},sync::{Arc,Mutex}};
use crate::managed_local_security as security;
const RESERVED:i64=0;const CREATED:i64=1;const SEALED:i64=2;const ARMED:i64=3;const COMMITTED:i64=4;const ABANDONED:i64=5;const CLEANUP_ARMED:i64=6;
pub(crate) struct RawJournal{conn:Mutex<Connection>,scope:String,root:PathBuf,root_id:String}
struct Row{op:String,root_id:String,parent_id:String,target:String,stage:String,phase:i64,native:Option<String>,len:Option<u64>,b3:Option<String>}
fn present(path:&Path)->Result<bool>{match path.symlink_metadata(){Ok(_)=>Ok(true),Err(e)if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(e.into())}}
fn same_native(f:&File,id:&str)->Result<bool>{Ok(crate::remote_store::direct_local_file_id(f)?==id)}
impl RawJournal{
 pub(crate) fn open(state:&Path,root:&Path,prefix:&str,scope:&str)->Result<Arc<Self>>{
  ensure!(crate::model::valid_hash(scope),"raw ingress store scope invalid");
  let root=root.canonicalize()?;security::local_ntfs(&root)?;let root_id=security::identity(&root,true)?;
  let exported=crate::remote_store::local_path(&root,prefix)?.canonicalize()?;
  let state=state.canonicalize()?;
  ensure!(!state.starts_with(&exported),"raw ingress metadata state overlaps exported tree");
  let mut conn=cloudsync_workspace_state::open(&state)?;
  cloudsync_workspace_state::ensure_schema(&mut conn,"serve_raw_ingress",1,|tx|{
   tx.execute_batch("CREATE TABLE local_ingress_intent(op TEXT PRIMARY KEY,scope TEXT NOT NULL,root_id TEXT NOT NULL,parent_id TEXT NOT NULL,target TEXT NOT NULL,target_guard TEXT NOT NULL,stage TEXT NOT NULL,stage_guard TEXT NOT NULL,native TEXT,len INTEGER,b3 TEXT,phase INTEGER NOT NULL CHECK(phase BETWEEN 0 AND 6),UNIQUE(scope,stage)); CREATE UNIQUE INDEX local_ingress_active_target ON local_ingress_intent(scope,target_guard) WHERE phase NOT IN (4,5);")?;Ok(())
  })?;ensure!(conn.query_row("SELECT count(*) FROM sqlite_schema WHERE type='table' AND name='local_ingress_intent'",[],|r|r.get::<_,i64>(0))?==1,"raw ingress schema incomplete");
  let journal=Arc::new(Self{conn:Mutex::new(conn),scope:scope.into(),root,root_id});
  journal.recover()?;Ok(journal)
 }
 pub(crate) fn verify_root(&self,root:&Path)->Result<()>{ensure!(root.canonicalize()?==self.root&&security::identity(&self.root,true)?==self.root_id,"raw ingress root generation changed");Ok(())}
 pub(crate) fn reserve(&self,root:&Path,target:&str,stage:&str,parent_id:&str)->Result<String>{
  self.verify_root(root)?;let target_path=crate::remote_store::local_path(&self.root,target)?;let stage_path=crate::remote_store::local_path(&self.root,stage)?;
  ensure!(target_path!=stage_path&&target_path.parent()==stage_path.parent()&&!present(&stage_path)?&&!present(&target_path)?,"raw ingress exact namespace occupied");
  let op=crate::model::new_id();let mut c=self.conn.lock().unwrap_or_else(|e|e.into_inner());let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
  tx.execute("INSERT INTO local_ingress_intent VALUES(?1,?2,?3,?4,?5,?6,?7,?8,NULL,NULL,NULL,0)",params![op,self.scope,self.root_id,parent_id,target,target.to_lowercase(),stage,stage.to_lowercase()])?;tx.commit()?;Ok(op)
 }
 pub(crate) fn created(&self,op:&str,native:&str)->Result<()>{self.cas("UPDATE local_ingress_intent SET native=?3,phase=1 WHERE op=?1 AND scope=?2 AND phase=0",params![op,self.scope,native])}
 pub(crate) fn seal(&self,op:&str,native:&str,len:u64,b3:&str)->Result<()>{self.cas("UPDATE local_ingress_intent SET len=?4,b3=?5,phase=2 WHERE op=?1 AND scope=?2 AND phase=1 AND native=?3",params![op,self.scope,native,len,b3])}
 pub(crate) fn arm(&self,op:&str,native:&str,len:u64,b3:&str)->Result<()>{self.cas("UPDATE local_ingress_intent SET phase=3 WHERE op=?1 AND scope=?2 AND phase=2 AND native=?3 AND len=?4 AND b3=?5",params![op,self.scope,native,len,b3])}
 pub(crate) fn commit(&self,op:&str,native:&str,len:u64,b3:&str)->Result<()>{self.cas("UPDATE local_ingress_intent SET phase=4 WHERE op=?1 AND scope=?2 AND phase=3 AND native=?3 AND len=?4 AND b3=?5",params![op,self.scope,native,len,b3])}
 /// Local caller positively knows the held native stage has never published
 /// (or a typed syscall rejection). Recovery never assumes that from phase 3.
 pub(crate) fn arm_cleanup_known_unpublished(&self,op:&str,native:&str,rejected_dispatch:bool)->Result<()>{self.cas("UPDATE local_ingress_intent SET phase=6 WHERE op=?1 AND scope=?2 AND native=?3 AND (phase IN (1,2,6) OR (phase=3 AND ?4))",params![op,self.scope,native,rejected_dispatch])}
 pub(crate) fn cleanup_done(&self,op:&str,native:&str)->Result<()>{self.cas("UPDATE local_ingress_intent SET phase=5 WHERE op=?1 AND scope=?2 AND native=?3 AND phase=6",params![op,self.scope,native])}
 pub(crate) fn cancel_uncreated(&self,op:&str,stage:&str)->Result<()>{ensure!(!present(&crate::remote_store::local_path(&self.root,stage)?)?,"uncreated stage occupied; intent held");self.cas("UPDATE local_ingress_intent SET phase=5 WHERE op=?1 AND scope=?2 AND phase=0 AND stage=?3",params![op,self.scope,stage])}
 fn cas(&self,sql:&str,args:impl rusqlite::Params)->Result<()>{let mut c=self.conn.lock().unwrap_or_else(|e|e.into_inner());let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;ensure!(tx.execute(sql,args)?==1,"raw ingress durable phase/receipt mismatch");tx.commit()?;Ok(())}
 pub(crate) fn owns_exact_pending(&self,relative:&str)->Result<bool>{
   let c=self.conn.lock().unwrap_or_else(|e|e.into_inner());let native:Option<String>=c.query_row("SELECT native FROM local_ingress_intent WHERE scope=?1 AND stage_guard=?2 AND phase IN(1,2,3,6) AND native IS NOT NULL",params![self.scope,relative.to_lowercase()],|r|r.get(0)).optional()?;drop(c);
   let Some(native)=native else{return Ok(false)};let path=crate::remote_store::local_path(&self.root,relative)?;if !present(&path)?{return Ok(false)}
   self.verify_root(&self.root)?;Ok(same_native(&open_attributes(&path)?,&native)?)
 }
 fn recover(&self)->Result<()>{
  let rows=(||->Result<Vec<Row>>{let c=self.conn.lock().unwrap_or_else(|e|e.into_inner());let mut q=c.prepare("SELECT op,root_id,parent_id,target,stage,phase,native,len,b3 FROM local_ingress_intent WHERE scope=?1 AND phase NOT IN(4,5)")?;let it=q.query_map([&self.scope],|r|Ok(Row{op:r.get(0)?,root_id:r.get(1)?,parent_id:r.get(2)?,target:r.get(3)?,stage:r.get(4)?,phase:r.get(5)?,native:r.get(6)?,len:r.get(7)?,b3:r.get(8)?}))?;Ok(it.collect::<rusqlite::Result<_>>()?)})();
  for row in rows?{if let Err(e)=self.recover_one(&row){eprintln!("raw ingress {} retained for verification: {e:#}",row.op);}}Ok(())
 }
 fn recover_one(&self,row:&Row)->Result<()>{
  self.verify_root(&self.root)?;ensure!(row.root_id==self.root_id,"raw ingress old root generation held");
  let target=crate::remote_store::local_path(&self.root,&row.target)?;let stage=crate::remote_store::local_path(&self.root,&row.stage)?;ensure!(stage.parent()==target.parent(),"raw ingress saved parent mismatch");
  let parent=target.parent().context("raw ingress parent")?;ensure!(security::identity(parent,true)?==row.parent_id,"raw ingress old parent held");
  // Before CREATE_NEW a live caller may have reserved an intent but not yet
  // opened a stage. Absence is not evidence that another owner is gone.
  // Only that original caller can cancel a known-uncreated attempt.
  if row.phase==RESERVED {anyhow::bail!("raw ingress reserve without native receipt held; original owner may still be active")}
  let native=row.native.as_deref().context("raw ingress native receipt missing")?;
  if row.phase==ARMED{
   ensure!(!present(&stage)?&&present(&target)?,"raw ingress armed outcome unknown; preserve candidates");
   let len=row.len.context("raw ingress sealed length missing")?;let b3=row.b3.as_deref().context("raw ingress sealed digest missing")?;
   let source=cloudsync_transfer_io::source::StableSource::open(&target)?;let reader=source.open_reader()?;ensure!(same_native(&reader,native)?,"raw ingress final is a different native instance");
   let expected=cloudsync_transfer_io::source::ContentDigest::new(len,blake3::Hash::from_hex(b3)?);source.verify_no_body_content(expected)?;ensure!(!present(&stage)?,"raw ingress stage reappeared");return self.commit(&row.op,native,len,b3)
  }
  if row.phase==CLEANUP_ARMED&&!present(&stage)?{return self.cleanup_done(&row.op,native)}
  ensure!(matches!(row.phase,CREATED|SEALED|CLEANUP_ARMED)&&present(&stage)?,"raw ingress candidate missing or unqualified");
  // Open only the exact unpublished stage, not user destination/source. An
  // already-live writer/other instance refuses this owned stage handle.
  let mut owned=security::open_move_locked(&stage,false)?;ensure!(same_native(&owned,native)?,"raw ingress stage replaced; do not delete");security::locked_path_matches(&owned,&stage)?;
  if let(Some(len),Some(b3))=(row.len,row.b3.as_deref()){let actual=crate::ordinary_file::copy_checked(&mut owned,&mut std::io::sink(),len)?;ensure!(actual.digest==b3,"raw ingress sealed candidate differs");}
  self.arm_cleanup_known_unpublished(&row.op,native,false)?;
  let(_,parents)=crate::remote_store::direct_local_path_lease(&self.root,&row.stage)?.context("raw ingress cleanup parent missing")?;
  ensure!(crate::model::ordinary_handle_identity(parents.last().context("raw ingress cleanup parent")?,true)?==row.parent_id&&same_native(&owned,native)?,"raw ingress cleanup generation changed");security::locked_path_matches(&owned,&stage)?;
  security::delete_locked(&owned)?;drop(owned);drop(parents);ensure!(!present(&stage)?,"raw ingress cleanup result unknown");self.cleanup_done(&row.op,native)
 }
}
fn open_attributes(path:&Path)->Result<File>{use std::os::windows::fs::OpenOptionsExt;use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES,FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE,FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_OPEN_NO_RECALL};Ok(std::fs::OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(path)?)}


#[cfg(test)] mod tests{
 use super::*;use std::io::Write;
 fn setup()->Result<(tempfile::TempDir,PathBuf,PathBuf,String)>{let d=tempfile::tempdir()?;let root=d.path().join("data");let state=d.path().join("metadata");std::fs::create_dir(&root)?;std::fs::create_dir(&state)?;let scope=blake3::hash(b"synthetic raw ingress authority").to_hex().to_string();Ok((d,root,state,scope))}
 fn phase(j:&RawJournal,op:&str)->Result<i64>{Ok(j.conn.lock().unwrap().query_row("SELECT phase FROM local_ingress_intent WHERE op=?1",[op],|r|r.get(0))?)}
 #[test]fn real_restart_only_exact_unpublished_native_cleanup()->Result<()>{
  let(_d,root,state,scope)=setup()?;let j=RawJournal::open(&state,&root,"",&scope)?;let parent=security::identity(&root,true)?;
  let op=j.reserve(&root,"target","stage",&parent)?;let f=security::open_move_io(&root.join("stage"),true)?;let native=crate::remote_store::direct_local_file_id(&f)?;j.created(&op,&native)?;f.writer().write_all(b"partial")?;f.sync_all()?;assert!(j.owns_exact_pending("stage")?);drop(f);drop(j);
  std::fs::write(root.join("target"),b"unrelated target")?;let j=RawJournal::open(&state,&root,"",&scope)?;assert_eq!(phase(&j,&op)?,ABANDONED);assert!(!root.join("stage").exists());assert_eq!(std::fs::read(root.join("target"))?,b"unrelated target");Ok(())
 }
 #[test]fn real_restart_armed_final_native_readback_reconciles_without_retry()->Result<()>{
  let(_d,root,state,scope)=setup()?;let j=RawJournal::open(&state,&root,"",&scope)?;let parent=security::identity(&root,true)?;let op=j.reserve(&root,"target","stage",&parent)?;
  let f=security::open_move_io(&root.join("stage"),true)?;let native=crate::remote_store::direct_local_file_id(&f)?;j.created(&op,&native)?;f.writer().write_all(b"owned body")?;f.sync_all()?;let h=blake3::hash(b"owned body").to_hex().to_string();j.seal(&op,&native,10,&h)?;j.arm(&op,&native,10,&h)?;security::rename_locked(&f,&root.join("target"))?;drop(f);drop(j);
  let j=RawJournal::open(&state,&root,"",&scope)?;assert_eq!(phase(&j,&op)?,COMMITTED);assert!(!root.join("stage").exists());assert_eq!(crate::remote_store::direct_local_file_id(&File::open(root.join("target"))?)?,native);assert_eq!(std::fs::read(root.join("target"))?,b"owned body");Ok(())
 }
 #[test]fn real_restart_foreign_same_bytes_and_unknown_stage_not_hidden_or_deleted()->Result<()>{
  let(_d,root,state,scope)=setup()?;let j=RawJournal::open(&state,&root,"",&scope)?;let parent=security::identity(&root,true)?;
  let op=j.reserve(&root,"target","stage",&parent)?;let f=security::open_move_io(&root.join("stage"),true)?;let native=crate::remote_store::direct_local_file_id(&f)?;j.created(&op,&native)?;f.writer().write_all(b"same bytes")?;f.sync_all()?;let h=blake3::hash(b"same bytes").to_hex().to_string();j.seal(&op,&native,10,&h)?;drop(f);drop(j);
  std::fs::rename(root.join("stage"),root.join("original"))?;std::fs::write(root.join("stage"),b"same bytes")?;let j=RawJournal::open(&state,&root,"",&scope)?;assert_eq!(phase(&j,&op)?,SEALED);assert!(!j.owns_exact_pending("stage")?);assert_ne!(crate::remote_store::direct_local_file_id(&File::open(root.join("stage"))?)?,native);assert_eq!(std::fs::read(root.join("stage"))?,b"same bytes");assert_eq!(std::fs::read(root.join("original"))?,b"same bytes");Ok(())
 }
 #[test]fn real_parallel_startup_does_not_cancel_uncreated_reserve()->Result<()>{
  let(_d,root,state,scope)=setup()?;let owner=RawJournal::open(&state,&root,"",&scope)?;let parent=security::identity(&root,true)?;
  let op=owner.reserve(&root,"target","stage",&parent)?;let other=RawJournal::open(&state,&root,"",&scope)?;assert_eq!(phase(&other,&op)?,RESERVED);assert!(!root.join("stage").exists());
  let f=security::open_move_io(&root.join("stage"),true)?;let id=crate::remote_store::direct_local_file_id(&f)?;owner.created(&op,&id)?;assert_eq!(phase(&other,&op)?,CREATED);assert!(other.owns_exact_pending("stage")?);drop(f);Ok(())
 }
}
